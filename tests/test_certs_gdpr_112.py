"""1.12 certificates and GDPR (B): reduced local index, "Lokale Kopie löschen", OTS/onion wiring of the app API."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from privchain import anchor, crypto, p2p
from privchain.explorer import WriteApi
from privchain.node import DataDir
from tests.helpers import FAST_KDF

PW = {"wallet_password": "walletpass1"}
HOLDER, DETAILS = "Maxima Mustermann", "Note 1,3 vertraulich"


class FakeNet:
    def __init__(self, socks=None, error=None):
        self.socks, self.error, self.calls = socks, error, []

    def ots_socks_port(self):
        if self.error:
            raise p2p.PeerError(self.error)
        return self.socks

    def start(self):
        self.calls.append("start")

    def stop(self):
        self.calls.append("stop")

    def status(self):
        return {"peers": [{"address": "x", "conflict": True, "outdated": True}]}


class CertGdprTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.dd = DataDir(self.home / "data")
        self.net = FakeNet()
        self.api = WriteApi(self.dd, self.home / "backups", export_dir=self.home / "Nachweise", network=self.net)
        self.call("/api/init", {"node_password": "nodepass1", **PW})

    def tearDown(self):
        self._kdf.stop()
        self._tmp.cleanup()

    def call(self, path, body=None):
        st, r = self.api.handle(path, body or {})
        self.assertEqual(st, 200, r)
        return r

    def issue(self):
        return self.call("/api/cert/issue", {"issuer_name": "Verein", "title": "Kurs", "holder": HOLDER,
                                             "details": DETAILS, **PW})

    @staticmethod
    def text_under(d: Path) -> str:
        return "".join(f.read_text(encoding="utf-8", errors="ignore") for f in d.rglob("*") if f.is_file())

    def test_issue_keeps_no_names_locally(self):
        r = self.issue()
        salt = r["doc"]["content"]["salt"]
        local = self.text_under(self.dd.certs)
        for secret in (HOLDER, DETAILS, "Verein", salt):
            self.assertNotIn(secret, local)
        self.assertIn('"title": "Kurs"', local)
        js, pdf = map(Path, r["paths"])                       # the full certificate is handed out once
        self.assertEqual(json.loads(js.read_text(encoding="utf-8"))["content"]["holder"], HOLDER)
        self.assertTrue(pdf.read_bytes().startswith(b"%PDF"))
        self.assertNotIn("Maxima", js.name)                   # export names carry no holder
        self.call("/api/block", {"node_password": "nodepass1"})
        self.assertNotIn(HOLDER, self.text_under(Path(self.call("/api/backup")["path"])))
        c = self.call("/api/cert/issued")["certs"][0]
        self.assertEqual((c["holder"], c["legacy_plaintext"], c["status"], c["title"]), (None, False, "valid", "Kurs"))

    def test_delete_local_removes_own_exports_keeps_index(self):
        r = self.issue()
        other = self.home / "Nachweise" / "Fremd.json"
        other.write_text(json.dumps({"format": "privchain-certificate", "tx": "ab" * 32}), encoding="utf-8")
        d = self.call("/api/cert/delete-local", {"tx": r["tx"]})
        self.assertEqual((d["reduced"], sorted(d["deleted"])), (True, sorted(r["paths"])))
        self.assertTrue(other.exists() and (self.dd.certs / f"{r['tx']}.json").exists())   # index stays
        self.assertEqual(self.call("/api/cert/delete-local", {"tx": r["tx"]}), {"reduced": True, "deleted": []})
        self.assertEqual(self.call("/api/cert/issued")["certs"][0]["tx"], r["tx"])          # still listed
        self.call("/api/block", {"node_password": "nodepass1"})
        self.call("/api/cert/revoke", {"tx": r["tx"], **PW})                                # and revocable
        self.call("/api/block", {"node_password": "nodepass1"})
        self.assertEqual(self.call("/api/cert/issued")["certs"][0]["status"], "revoked")
        self.assertEqual(self.api.handle("/api/cert/delete-local", {"tx": "../x"})[0], 400)

    def test_legacy_copy_listed_and_reduced(self):
        r = self.issue()
        (self.dd.certs / f"{r['tx']}.json").write_text(json.dumps(r["doc"]), encoding="utf-8")   # pre-1.12 full copy
        legacy_export = self.home / "Nachweise" / f"Zertifikat Kurs - {HOLDER}.json"
        legacy_export.write_text(json.dumps(r["doc"]), encoding="utf-8")
        legacy_export.with_suffix(".pdf").write_bytes(b"%PDF")
        c = self.call("/api/cert/issued")["certs"][0]
        self.assertEqual((c["holder"], c["legacy_plaintext"]), (HOLDER, True))   # listed, not auto-deleted
        d = self.call("/api/cert/delete-local", {"tx": r["tx"]})
        self.assertTrue(d["reduced"])
        self.assertFalse(legacy_export.exists() or legacy_export.with_suffix(".pdf").exists())
        self.assertNotIn(HOLDER, self.text_under(self.dd.certs))
        c = self.call("/api/cert/issued")["certs"][0]
        self.assertEqual((c["holder"], c["legacy_plaintext"], c["status"]), (None, False, "valid"))  # status still resolves from the index

    def test_ots_refresh_all_over_tor_when_network_on(self):
        self.net.socks = 9150
        with mock.patch.object(anchor, "refresh_all") as ra:
            self.assertEqual(self.call("/api/anchor/refresh"), {"started": True, "count": 0})
            self.api._ots_thread.join(5)
        ra.assert_called_once_with(self.api.anchors, 9150)
        with mock.patch.object(anchor, "stamp", return_value=(b"", [])) as st, \
                mock.patch.object(anchor, "info", return_value={}), mock.patch.object(self.api.anchors, "put"):
            self.call("/api/anchor", {"sha256": "cd" * 32})
        cal = st.call_args.kwargs["calendar"]("https://alice.btc.calendar.opentimestamps.org")
        self.assertIsInstance(cal, anchor.TorCalendar)
        self.net.error = "Tor ist nicht bereit"                # network on, Tor not ready: no direct fallback
        self.assertEqual(self.api.handle("/api/anchor/refresh", {})[0], 400)

    def test_net_enable_publish_onion_and_peer_flags(self):
        r = self.call("/api/net/enable", {"enabled": True, "publish_onion": True})
        self.assertIs(self.dd.config()["publish_onion"], True)
        self.assertEqual(self.net.calls, ["stop", "start"])
        self.assertTrue(r["peers"][0]["conflict"] and r["peers"][0]["outdated"])
        self.assertEqual(self.api.handle("/api/net/enable", {"enabled": True, "publish_onion": "ja"})[0], 400)


if __name__ == "__main__":
    unittest.main()
