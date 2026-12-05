import hashlib
import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from privchain import anchor, crypto
from privchain.explorer import WriteApi, make_server
from privchain.node import DataDir
from tests.helpers import FAST_KDF

TOKEN = "t" * 43
PW = {"node_password": "nodepass1", "wallet_password": "walletpass1"}
SHA = "ab" * 32


class ExtApiTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        home = Path(self._tmp.name)
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.dd = DataDir(home / "data")
        self.dd.root.mkdir(parents=True)
        self.dd.update_config(ext_port=0)  # free port in tests; the app uses 8766
        self.export_dir = home / "exports"
        self.w = WriteApi(self.dd, home / "backups", export_dir=self.export_dir)
        self.srv = make_server(self.dd, port=0, write=self.w, token=TOKEN)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.assertEqual(self.app("/api/init", PW)[0], 200)

    def tearDown(self):
        self.w.ext_stop()
        self.srv.shutdown()
        self.srv.server_close()
        self._kdf.stop()
        self._tmp.cleanup()

    @staticmethod
    def _req(port, method, path, body, headers):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request(method, path, body=json.dumps(body) if body is not None else None,
                  headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json", **headers})
        r = c.getresponse()
        data = json.loads(r.read())
        c.close()
        return r.status, data

    def app(self, path, body=None, headers=None):
        return self._req(self.port, "POST", path, body or {}, headers if headers is not None else {"X-PrivChain-Token": TOKEN})

    def ext(self, method, path, body=None, key=None):
        key = key or self.key
        return self._req(self.w._ext_srv.server_address[1], method, path, body if method == "POST" else None,
                         {"Authorization": f"Bearer {key}"} if key != "-" else {})

    def create_key(self):
        st, r = self.app("/api/extkey/create")
        self.assertEqual(st, 200, r)
        self.key = r["key"]
        return r["key"]

    def mine(self):
        self.assertEqual(self.app("/api/block", {"node_password": "nodepass1"})[0], 200)

    def test_key_lifecycle(self):
        self.assertEqual(self.app("/api/extkey/status")[1]["exists"], False)
        self.assertIsNone(self.w._ext_srv)
        key = self.create_key()
        self.assertRegex(key, r"^pck_[A-Za-z0-9_-]{43}$")
        cfg_text = self.dd.config_path.read_text()
        self.assertNotIn(key, cfg_text)
        self.assertEqual(self.dd.config()["ext_key_sha256"], hashlib.sha256(key.encode()).hexdigest())
        st = self.app("/api/extkey/status")[1]
        self.assertTrue(st["exists"] and st["running"] and st["created"])
        self.assertNotIn("key", st)
        self.assertEqual(self.ext("GET", "/ext/v1/status")[0], 200)
        new = self.create_key()  # recreate invalidates the old key
        self.assertEqual(self.ext("GET", "/ext/v1/status", key=key)[0], 401)
        self.assertEqual(self.ext("GET", "/ext/v1/status", key=new)[0], 200)
        port = self.w._ext_srv.server_address[1]
        self.assertEqual(self.app("/api/extkey/delete")[1]["running"], False)
        self.assertIsNone(self.w._ext_srv)
        with self.assertRaises(OSError):
            self._req(port, "GET", "/ext/v1/status", None, {"Authorization": f"Bearer {new}"})

    def test_busy_port_reported(self):
        self.dd.update_config(ext_port=self.port)  # taken by the main server
        self.create_key()
        st = self.app("/api/extkey/status")[1]
        self.assertFalse(st["running"])
        self.assertIn("nicht verfügbar", st["error"])

    def test_auth_separation_and_routes(self):
        self.create_key()
        self.assertEqual(self.ext("GET", "/ext/v1/status", key="-")[0], 401)
        self.assertEqual(self.ext("GET", "/ext/v1/status", key="pck_wrong")[0], 401)
        self.assertEqual(self.ext("GET", "/ext/v1/status", key=TOKEN)[0], 401)  # session token is no ext key
        self.assertEqual(self._req(self.w._ext_srv.server_address[1], "GET", "/ext/v1/status", None,
                                   {"X-PrivChain-Token": TOKEN})[0], 401)
        self.assertEqual(self.app("/api/extkey/status", headers={"Authorization": f"Bearer {self.key}"})[0], 403)
        self.assertEqual(self.app("/api/extkey/create", headers={"X-PrivChain-Token": self.key})[0], 403)
        for m, p in (("GET", "/"), ("GET", "/api/status"), ("POST", "/api/tx"), ("POST", "/api/extkey/create"),
                     ("GET", "/ext/v1/cert/issue"), ("POST", "/ext/v1/status"), ("GET", "/ext/v1/notary/xyz")):
            self.assertEqual(self.ext(m, p, {})[0], 404, (m, p))
        port = self.w._ext_srv.server_address[1]
        st, _ = self._req(port, "GET", "/ext/v1/status", None,
                          {"Authorization": f"Bearer {self.key}", "Host": "evil.example"})
        self.assertEqual(st, 403)
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("OPTIONS", "/ext/v1/status", headers={"Host": f"127.0.0.1:{port}", "Origin": "http://x"})
        r = c.getresponse()
        r.read()
        self.assertEqual(r.status, 405)
        self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))
        c.close()

    def test_locked_without_dev_mode(self):
        self.create_key()
        st, r = self.ext("GET", "/ext/v1/status")
        self.assertEqual((st, r["wallet_ready"], r["node_ready"], r["height"]), (200, False, True, 0))
        for p, body in (("/ext/v1/cert/issue", {"title": "t", "holder": "h", "wallet_password": "walletpass1"}),
                        ("/ext/v1/cert/revoke", {"tx": "00" * 32}), ("/ext/v1/notarize", {"sha256": SHA})):
            self.assertEqual(self.ext("POST", p, body), (423, {"error": "locked"}), p)

    def test_issue_verify_revoke_notarize(self):
        self.create_key()
        self.assertEqual(self.app("/api/dev/enable", {"wallet_password": "walletpass1"})[0], 200)
        self.assertTrue(self.ext("GET", "/ext/v1/status")[1]["wallet_ready"])
        st, r = self.ext("POST", "/ext/v1/cert/issue", {"title": "Kurs", "holder": "Max", "details": "d"})
        self.assertEqual(st, 200, r)
        doc = r["doc"]
        self.assertEqual((r["tx"], doc["content"]["issuer_name"]), (doc["tx"], "PrivChain"))
        self.assertFalse(self.export_dir.exists())  # no PDF/JSON exports from the ext API
        self.mine()
        self.assertEqual(self.ext("POST", "/ext/v1/cert/verify", {"doc": doc})[1]["status"], "valid")
        st, r = self.ext("POST", "/ext/v1/cert/revoke", {"tx": doc["tx"]})
        self.assertEqual(st, 200, r)
        self.mine()
        self.assertEqual(self.ext("POST", "/ext/v1/cert/verify", {"doc": doc})[1]["status"], "revoked")

        self.assertEqual(self.ext("GET", f"/ext/v1/notary/{SHA}")[1],
                         {"found": False, "confirmed": False, "height": None, "time": None, "tx": None, "bitcoin": None})
        self.assertEqual(self.ext("POST", "/ext/v1/notarize", {"sha256": SHA, "bitcoin": "yes"})[0], 400)
        with mock.patch.object(anchor, "stamp", side_effect=OSError("offline")):
            st, n = self.ext("POST", "/ext/v1/notarize", {"sha256": SHA, "bitcoin": True})
        self.assertEqual(st, 200, n)
        self.assertEqual(n["bitcoin"]["state"], "error")
        r = self.ext("GET", f"/ext/v1/notary/{SHA}")[1]
        self.assertEqual((r["found"], r["confirmed"], r["tx"]), (True, False, n["id"]))
        self.mine()
        r = self.ext("GET", f"/ext/v1/notary/{SHA}")[1]
        self.assertEqual((r["confirmed"], r["height"], r["bitcoin"]), (True, 3, None))
        self.assertIsInstance(r["time"], int)

        self.app("/api/dev/lock")
        self.assertEqual(self.ext("POST", "/ext/v1/notarize", {"sha256": SHA})[0], 423)

    def test_auto_block_step(self):
        self.assertEqual(self.app("/api/tx", {"text": "x", "wallet_password": "walletpass1"})[0], 200)
        self.assertIsNone(self.w.auto_block_step())  # disabled
        st, r = self.app("/api/settings", {"auto_blocks": True})
        self.assertTrue(r["auto_blocks"])
        self.assertEqual(self.app("/api/settings", {"auto_blocks": "on"})[0], 400)
        self.assertIsNone(self.w.auto_block_step())  # node password not held
        self.app("/api/dev/enable", {"wallet_password": "walletpass1"})
        self.assertIsNone(self.w.auto_block_step())  # wallet password alone is not enough
        self.app("/api/dev/enable", {"node_password": "nodepass1"})
        r = self.w.auto_block_step()
        self.assertEqual((r["height"], r["tx_count"]), (1, 1))
        self.assertIsNone(self.w.auto_block_step())  # mempool empty now
        st = self.app("/api/extkey/status")[1]["auto_blocks"]
        self.assertEqual((st["enabled"], st["last_block"], st["last_error"]), (True, 1, None))
        self.app("/api/tx", {"text": "y", "wallet_password": "walletpass1"})
        self.dd.node_key.unlink()  # not the creator
        self.assertIsNone(self.w.auto_block_step())


if __name__ == "__main__":
    unittest.main()
