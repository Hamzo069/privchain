import hashlib
import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from privchain import crypto, updater
from privchain import tx as txm
from privchain.explorer import WriteApi, make_server
from privchain.node import DataDir
from privchain.wallet import NODE_PATH, Wallet, seed, user_path
from tests.helpers import FAST_KDF

TOKEN = "t" * 43


class AppApiTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        home = Path(self._tmp.name)
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._ckdf = mock.patch.object(txm, "CONSENSUS_KDF", FAST_KDF)  # sealed v2 payloads in this test
        self._ckdf.start()
        self._kdf.start()
        self.dd = DataDir(home / "data")
        self.installed = []
        self.srv = make_server(self.dd, port=0, write=WriteApi(self.dd, home / "backups", self.installed.append),
                               token=TOKEN)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self._kdf.stop()
        self._ckdf.stop()
        self._tmp.cleanup()

    def req(self, method, path, body=None, token=TOKEN, ctype="application/json", host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": host or f"127.0.0.1:{self.port}", "Content-Type": ctype}
        if token:
            headers["X-PrivChain-Token"] = token
        c.request(method, path, body=json.dumps(body or {}) if body is not None or method == "POST" else None,
                  headers=headers)
        r = c.getresponse()
        data = json.loads(r.read())
        c.close()
        return r.status, data

    def test_full_flow(self):
        self.assertEqual(self.req("GET", "/api/status")[1]["initialized"], False)
        st, r = self.req("POST", "/api/init", {"node_password": "nodepass1", "wallet_password": "walletpass1"})
        self.assertEqual(st, 200, r)
        self.assertEqual(self.req("POST", "/api/init", {"node_password": "nodepass1", "wallet_password": "walletpass1"})[0], 400)
        st, tx = self.req("POST", "/api/tx", {"text": "hallo", "wallet_password": "walletpass1"})
        self.assertEqual(st, 200, tx)
        st, enc = self.req("POST", "/api/tx", {"text": "geheim", "wallet_password": "walletpass1", "passphrase": "passphrase1"})
        self.assertEqual(st, 200, enc)
        self.assertEqual(self.req("POST", "/api/tx", {"text": "x", "wallet_password": "wrong-pass"})[0], 400)
        self.assertEqual(self.req("POST", "/api/block", {"node_password": "wrong-pass"})[0], 400)
        st, b = self.req("POST", "/api/block", {"node_password": "nodepass1"})
        self.assertEqual((st, b["tx_count"]), (200, 2))
        st, d = self.req("POST", "/api/decrypt", {"id": enc["id"], "passphrase": "passphrase1"})
        self.assertEqual(d["text"], "geheim")
        self.assertEqual(self.req("POST", "/api/decrypt", {"id": enc["id"], "passphrase": "nope-nope"})[0], 400)
        self.assertTrue(self.req("GET", "/api/validate")[1]["ok"])
        st, bk = self.req("POST", "/api/backup")
        self.assertTrue((Path(bk["path"]) / "chain.db").exists())
        self.assertIsNone(self.req("POST", "/api/settings")[1]["update_check"])
        self.assertTrue(self.req("POST", "/api/settings", {"update_check": True})[1]["update_check"])
        self.assertEqual(self.req("POST", "/api/settings", {"update_check": "yes"})[0], 400)

    def test_notarize_flow(self):
        import hashlib
        self.req("POST", "/api/init", {"node_password": "nodepass1", "wallet_password": "walletpass1"})
        h = hashlib.sha256(b"vertrag").hexdigest()
        self.assertEqual(self.req("GET", f"/api/notary/{h}")[1]["records"], [])
        st, r = self.req("POST", "/api/notarize", {"sha256": h, "wallet_password": "walletpass1"})
        self.assertEqual(st, 200, r)
        self.assertEqual(self.req("GET", f"/api/notary/{h}")[1]["records"][0]["status"], "pending")
        self.req("POST", "/api/block", {"node_password": "nodepass1"})
        res = self.req("GET", f"/api/notary/{h}")[1]
        self.assertTrue(res["chain_valid"])
        self.assertEqual((res["records"][0]["status"], res["records"][0]["block_height"]), ("confirmed", 1))
        view = self.req("GET", f"/api/tx/{r['id']}")[1]
        self.assertEqual((view["notary_sha256"], view["tx"]["version"]), (None, 2))  # v2: only a salted commitment
        self.assertEqual(view["notary_commit"], txm.notary_commit(r["salt"], h))
        self.assertEqual(res["records"][0]["salt"], r["salt"])
        self.assertEqual(self.req("POST", "/api/notarize", {"sha256": "XYZ", "wallet_password": "walletpass1"})[0], 400)
        self.assertEqual(self.req("GET", "/api/notary/abc")[0], 404)

    def test_anchor_flow(self):
        import hashlib
        from privchain import anchor
        from tests.test_anchor import FakeCalendar, fake_calendars
        h = hashlib.sha256(b"vertrag").hexdigest()
        self.req("POST", "/api/init", {"node_password": "nodepass1", "wallet_password": "walletpass1"})
        self.assertIsNone(self.req("GET", f"/api/notary/{h}")[1]["anchor"])
        with fake_calendars():
            st, r = self.req("POST", "/api/anchor", {"sha256": h})
            self.assertEqual((st, r["complete"], r["calendars_accepted"]), (200, False, 3))
            self.assertEqual(self.req("POST", "/api/anchor", {"sha256": h})[0], 400)       # already anchored
            self.assertFalse(self.req("POST", "/api/anchor/refresh", {"sha256": h})[1]["anchors"][0]["complete"])
            FakeCalendar.ready = True
            self.assertEqual(self.req("POST", "/api/anchor/refresh")[1], {"started": True, "count": 1})  # background
            for _ in range(100):
                if self.req("GET", "/api/anchors")[1]["anchors"][0]["complete"]:
                    break
                time.sleep(0.05)
            self.assertTrue(self.req("GET", "/api/anchors")[1]["anchors"][0]["complete"])
        self.assertEqual(self.req("GET", f"/api/notary/{h}")[1]["anchor"]["bitcoin_heights"], [870123])
        self.assertEqual(len(self.req("GET", "/api/anchors")[1]["anchors"]), 1)
        st, ex = self.req("POST", "/api/export", {"sha256": h, "name": "../Vertrag (2026).pdf"})
        self.assertEqual(st, 200, ex)
        pdf, ots = map(Path, ex["paths"])
        self.assertTrue(all(p.parent == Path(ex["folder"]) for p in (pdf, ots)))          # no path traversal
        self.assertEqual(pdf.name, "Vertrag (2026).pdf - Nachweis.pdf")
        self.assertTrue(pdf.read_bytes().startswith(b"%PDF-1.4"))
        self.assertEqual(anchor.info(ots.read_bytes())["file_sha256"], h)
        self.assertEqual(self.req("POST", "/api/export", {"sha256": "ee" * 32})[0], 400)    # neither notarized nor anchored
        st, bk = self.req("POST", "/api/backup")
        self.assertTrue((Path(bk["path"]) / "ots" / f"{h}.ots").exists())                   # proofs are backed up
        self.assertEqual(self.req("POST", "/api/anchor/open-folder")[0], 400)               # no folder opener in tests
        self.assertEqual(self.req("POST", "/api/anchor", {"sha256": "nothex"})[0], 400)

    def test_recovery_words_flow(self):
        st, r = self.req("POST", "/api/init", {"node_password": "nodepass1", "wallet_password": "walletpass1"})
        words = r["words"]
        self.assertEqual(len(words.split()), 24)
        self.assertTrue(self.req("POST", "/api/settings")[1]["recovery_words"])
        both = {"wallet_password": "walletpass1", "node_password": "nodepass1"}
        self.assertEqual(self.req("POST", "/api/words/show", both)[1]["words"], words)
        self.assertEqual(self.req("POST", "/api/words/show", {**both, "wallet_password": "wrongpass"})[0], 400)
        # creator: the wallet password alone must not reveal the words (they derive the authority key)
        self.assertEqual(self.req("POST", "/api/words/show", {"wallet_password": "walletpass1"})[0], 400)
        self.assertEqual(self.req("POST", "/api/words/show", {**both, "node_password": "wrongpass"})[0], 400)
        self.assertIsNone(Wallet.load(self.dd.user_wallet, "walletpass1").words)
        self.assertEqual(self.req("POST", "/api/words/setup", {"wallet_password": "walletpass1"})[0], 400)  # already set
        tx = self.req("POST", "/api/tx", {"text": "a", "wallet_password": "walletpass1"})[1]
        self.req("POST", "/api/block", {"node_password": "nodepass1"})
        self.req("POST", "/api/dev/enable", both)
        bad = " ".join(words.split()[:-1] + ["abandon"])
        self.assertEqual(self.req("POST", "/api/words/recover", {"words": bad, "wallet_password": "newpass12"})[0], 400)
        st, rec = self.req("POST", "/api/words/recover", {"words": words.upper(), "wallet_password": "newpass12",
                                                           "node_password": "newnode12"})
        self.assertEqual((st, rec), (200, {"keys_recovered": 1, "node_key_recovered": True}))
        self.assertFalse(self.req("POST", "/api/dev/status", {})[1]["dev_mode"])  # stale passwords dropped
        self.assertEqual(self.req("POST", "/api/block", {"node_password": "newnode12"})[0], 200)  # recovered node key works
        self.assertEqual(self.req("POST", "/api/tx", {"text": "b", "wallet_password": "newpass12"})[0], 200)
        self.assertTrue(list(self.dd.root.glob("user.wallet.before-recovery-*")))  # old file kept
        self.assertTrue(self.req("GET", "/api/validate")[1]["ok"])
        self.assertTrue(tx["address"])

    def test_words_show_migrates_old_creator_wallet(self):
        words = self.req("POST", "/api/init", {"node_password": "nodepass1", "wallet_password": "walletpass1"})[1]["words"]
        self.dd.user_wallet.unlink()  # 1.4–1.8 layout: words in user.wallet, node.wallet without words
        old = Wallet.create(self.dd.user_wallet, "walletpass1", words=words)
        k0 = old.new_key()
        self.dd.node_key.unlink()
        Wallet.create(self.dd.node_key, "nodepass1").add_key(crypto.derive_key(seed(words), NODE_PATH), "authority")
        both = {"wallet_password": "walletpass1", "node_password": "nodepass1"}
        self.assertEqual(self.req("POST", "/api/words/show", both)[1]["words"], words)
        w = Wallet.load(self.dd.user_wallet, "walletpass1")
        self.assertIsNone(w.words)
        self.assertEqual(Wallet.load(self.dd.node_key, "nodepass1").words, words)
        self.assertEqual(w.key_for(k0.public_hex).public_hex, k0.public_hex)
        self.assertEqual(w.new_key().public_hex, crypto.derive_key(seed(words), user_path(1)).public_hex)  # same keys
        self.assertEqual(self.req("POST", "/api/words/show", both)[1]["words"], words)

    def test_token_flow(self):
        self.req("POST", "/api/init", {"node_password": "nodepass1", "wallet_password": "walletpass1"})
        pw = {"wallet_password": "walletpass1"}
        st, r = self.req("POST", "/api/token/create", {"symbol": "PUNKT", "name": "Punkte", "supply": 500, **pw})
        self.assertEqual(st, 200, r)
        self.assertEqual(self.req("POST", "/api/token/create", {"symbol": "x", "name": "y", "supply": 1, **pw})[0], 400)
        self.assertEqual(self.req("POST", "/api/token/create", {"symbol": "ZWEI", "name": "y", "supply": "9", **pw})[0], 400)
        self.req("POST", "/api/block", {"node_password": "nodepass1"})
        to = self.req("POST", "/api/token/receive", pw)[1]["address"]
        self.assertTrue(to.startswith("pc1"))
        self.assertEqual(self.req("POST", "/api/token/send", {"symbol": "PUNKT", "to": to, "amount": 501, **pw})[0], 400)
        st, s = self.req("POST", "/api/token/send", {"symbol": "PUNKT", "to": to, "amount": 120, **pw})
        self.assertEqual((st, len(s["ids"])), (200, 1))
        self.req("POST", "/api/block", {"node_password": "nodepass1"})
        res = self.req("POST", "/api/token/balances", pw)[1]
        bal = res["tokens"][0]
        self.assertEqual([(h["amount"], h["direction"]) for h in res["history"]], [(500, "in")])  # self-send nets 0
        self.assertEqual((bal["symbol"], bal["confirmed"]), ("PUNKT", 500))  # sent to own address -> still 500
        self.assertEqual(self.req("GET", f"/api/address/{to}")[1]["balances"], [{"symbol": "PUNKT", "balance": 120}])
        self.assertEqual(self.req("GET", "/api/tokens")[1]["tokens"][0]["holders"], 2)
        tx = self.req("GET", f"/api/tx/{s['ids'][0]}")[1]
        self.assertEqual(sorted(o["amount"] for o in tx["token"]["outputs"]), [120, 380])  # v2: rest is an output
        self.assertNotIn("change", tx["token"])
        self.assertTrue(self.req("GET", "/api/validate")[1]["ok"])

    def test_auto_backup_settings(self):
        self.req("POST", "/api/init", {"node_password": "nodepass1", "wallet_password": "walletpass1"})
        target = Path(self._tmp.name) / "usb"
        self.assertEqual(self.req("POST", "/api/backup/now")[0], 400)                          # no folder set
        for bad in ("relative/path", str(target), str(self.dd.root.parent)):                     # missing / contains data
            self.assertEqual(self.req("POST", "/api/settings", {"auto_backup_dir": bad})[0], 400, bad)
        target.mkdir()
        st = self.req("POST", "/api/settings", {"auto_backup_dir": str(target)})[1]
        self.assertEqual(st["auto_backup_dir"], str(target))
        st, r = self.req("POST", "/api/backup/now")
        self.assertEqual(st, 200, r)
        self.assertTrue((Path(r["path"]) / "chain.db").exists())
        self.assertIsNotNone(self.req("POST", "/api/settings")[1]["last_auto_backup"])
        self.assertIsNone(self.req("POST", "/api/settings", {"auto_backup_dir": ""})[1]["auto_backup_dir"])

    def test_cert_flow(self):
        self.req("POST", "/api/init", {"node_password": "nodepass1", "wallet_password": "walletpass1"})
        pw = {"wallet_password": "walletpass1"}
        st, r = self.req("POST", "/api/cert/issue", {"issuer_name": "Verein", "title": "Kurs/../bestanden",
                                                     "holder": "Max", "details": "", **pw})
        self.assertEqual(st, 200, r)
        js, pdf = map(Path, r["paths"])
        self.assertTrue(js.parent == pdf.parent == Path(r["folder"]))               # no path traversal
        self.assertTrue(pdf.read_bytes().startswith(b"%PDF"))
        doc = json.loads(js.read_text(encoding="utf-8"))
        self.assertEqual(self.req("POST", "/api/cert/verify", {"doc": doc})[1]["status"], "unknown")  # not in a block yet
        self.req("POST", "/api/block", {"node_password": "nodepass1"})
        self.assertEqual(self.req("POST", "/api/cert/verify", {"doc": doc})[1]["status"], "valid")
        self.assertEqual(self.req("POST", "/api/cert/verify", {"doc": "nonsense"})[0], 400)
        self.assertEqual(self.req("POST", "/api/cert/issued")[1]["certs"][0]["status"], "valid")
        self.assertEqual(self.req("POST", "/api/cert/revoke", {"tx": doc["tx"], **pw})[0], 200)
        self.req("POST", "/api/block", {"node_password": "nodepass1"})
        self.assertEqual(self.req("POST", "/api/cert/verify", {"doc": doc})[1]["status"], "revoked")
        self.assertEqual(self.req("POST", "/api/cert/issue", {"issuer_name": "", "title": "t", "holder": "h", **pw})[0], 400)
        st, bk = self.req("POST", "/api/backup")
        self.assertTrue((Path(bk["path"]) / "certs").exists())                     # issued copies are backed up

    def test_write_protection(self):
        body = {"node_password": "nodepass1", "wallet_password": "walletpass1"}
        self.assertEqual(self.req("POST", "/api/init", body, token=None)[0], 403)
        self.assertEqual(self.req("POST", "/api/init", body, token="x" * 43)[0], 403)
        self.assertEqual(self.req("POST", "/api/init", body, ctype="text/plain")[0], 415)  # CSRF-style simple request
        self.assertEqual(self.req("POST", "/api/init", body, host="evil.example")[0], 403)
        self.assertFalse(self.dd.initialized)

    def test_install_requires_checked_update(self):
        self.assertEqual(self.req("POST", "/api/update/install")[0], 400)
        self.assertEqual(self.installed, [])

    def test_dev_mode(self):
        self.req("POST", "/api/init", {"node_password": "nodepass1", "wallet_password": "walletpass1"})
        off = {"dev_mode": False, "wallet": False, "node": False}
        self.assertEqual(self.req("POST", "/api/dev/status"), (200, off))
        self.assertEqual(self.req("POST", "/api/tx", {"text": "a"})[0], 400)  # no dev mode: password required
        # token required, read-only GET side has no dev endpoints
        for p in ("/api/dev/enable", "/api/dev/lock", "/api/dev/status", "/api/password"):
            self.assertEqual(self.req("POST", p, {"wallet_password": "walletpass1"}, token=None)[0], 403)
            self.assertEqual(self.req("GET", p)[0], 404)
        # wrong password (alone or next to a right one) stores nothing
        self.assertEqual(self.req("POST", "/api/dev/enable", {"wallet_password": "wrongpass"})[0], 400)
        st, r = self.req("POST", "/api/dev/enable", {"wallet_password": "walletpass1", "node_password": "wrongpass"})
        self.assertEqual(st, 400)
        self.assertNotIn("wrongpass", json.dumps(r))
        self.assertEqual(self.req("POST", "/api/dev/status")[1], off)
        self.assertEqual(self.req("POST", "/api/dev/enable", {})[0], 400)
        # right passwords: write actions work without asking again; no password in any response
        responses = [self.req("POST", "/api/dev/enable", {"wallet_password": "walletpass1"}),
                     self.req("POST", "/api/dev/enable", {"node_password": "nodepass1"})]
        self.assertEqual(responses[-1], (200, {"dev_mode": True, "wallet": True, "node": True}))
        responses += [self.req("POST", "/api/tx", {"text": "a"}), self.req("POST", "/api/block", {}),
                      self.req("POST", "/api/token/create", {"symbol": "DEV", "name": "d", "supply": 5}),
                      self.req("POST", "/api/words/show", {}), self.req("POST", "/api/dev/status")]
        self.assertEqual([st for st, _ in responses], [200] * len(responses))
        self.assertNotIn("pass1", json.dumps([r for _, r in responses]))
        # an explicitly supplied password still wins
        self.assertEqual(self.req("POST", "/api/tx", {"text": "b", "wallet_password": "wrongpass"})[0], 400)
        # change password in dev mode: memory follows, old password is gone
        self.assertEqual(self.req("POST", "/api/password", {"which": "wallet", "new_password": "short"})[0], 400)
        st, r = self.req("POST", "/api/password", {"which": "wallet", "new_password": "walletpass2"})
        self.assertEqual((st, r), (200, {"changed": "wallet"}))
        Wallet.load(self.dd.user_wallet, "walletpass2")
        self.assertEqual(self.req("POST", "/api/tx", {"text": "c"})[0], 200)
        self.assertEqual(self.req("POST", "/api/tx", {"text": "c", "wallet_password": "walletpass1"})[0], 400)
        # lock clears both
        self.assertEqual(self.req("POST", "/api/dev/lock"), (200, off))
        self.assertEqual(self.req("POST", "/api/tx", {"text": "d"})[0], 400)
        self.assertEqual(self.req("POST", "/api/block", {})[0], 400)
        # change password outside dev mode needs the current one and stores nothing
        body = {"which": "node", "node_password": "nodepass1", "new_password": "nodepass2"}
        self.assertEqual(self.req("POST", "/api/password", body)[0], 200)
        self.assertEqual(self.req("POST", "/api/dev/status")[1], off)
        self.assertEqual(self.req("POST", "/api/block", {"node_password": "nodepass2"})[0], 200)

    def test_vendored_jsqr_pinned(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("GET", "/jsQR.js", headers={"Host": f"127.0.0.1:{self.port}"})
        r = c.getresponse()
        body = r.read()
        c.close()
        self.assertEqual((r.status, r.getheader("Content-Type")), (200, "text/javascript; charset=utf-8"))
        # jsqr@1.4.0 dist/jsQR.js; change only together with docs/SECURITY.md
        self.assertEqual(hashlib.sha256(body).hexdigest(),
                         "bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859")
        self.assertEqual(self.req("GET", "/jsQR.LICENSE.txt")[0], 404)  # whitelist stays a whitelist

    def test_weak_token_rejected(self):
        with self.assertRaises(ValueError):
            make_server(self.dd, port=0, write=WriteApi(self.dd, Path(".")), token="short")


class UpdaterTest(unittest.TestCase):
    def setUp(self):
        self.key = crypto.SigningKey()
        self.data = b"installer-bytes"

    def test_signature_binds_file_and_version(self):
        sig = updater.sign_release(self.key, "1.2.0", self.data)
        pub = self.key.public_hex
        self.assertTrue(updater.verify_release("1.2.0", self.data, sig, pub))
        self.assertFalse(updater.verify_release("1.2.0", self.data + b"x", sig, pub))   # modified file
        self.assertFalse(updater.verify_release("1.3.0", self.data, sig, pub))          # replay as other version
        self.assertFalse(updater.verify_release("1.2.0", self.data, sig, crypto.SigningKey().public_hex))
        self.assertFalse(updater.verify_release("1.2.0", self.data, sig, ""))           # unconfigured build

    def test_versions(self):
        self.assertGreater(updater.parse_version("v1.10.0"), updater.parse_version("1.9.9"))
        with self.assertRaises(updater.UpdateError):
            updater.parse_version("1.0")

    def test_check_and_download(self):
        sig = updater.sign_release(self.key, "9.0.0", self.data)
        release = {"tag_name": "v9.0.0", "body": "notes", "assets": [
            {"name": "PrivChain-Setup-9.0.0.exe", "browser_download_url": "https://x/a.exe"},
            {"name": "PrivChain-Setup-9.0.0.exe.sig", "browser_download_url": "https://x/a.exe.sig"}]}
        files = {"https://x/a.exe": self.data, "https://x/a.exe.sig": sig.encode()}

        def fake_get(url, limit):
            return json.dumps(release).encode() if "api.github.com" in url else files[url]

        with mock.patch.object(updater, "UPDATE_PUBKEY", self.key.public_hex), \
                mock.patch.object(updater, "_get", fake_get):
            info = updater.check("1.1.0")
            self.assertTrue(info["available"])
            path = updater.download_verified(info, "1.1.0")
            self.assertEqual(path.read_bytes(), self.data)
            self.assertFalse(updater.check("9.0.0")["available"])
            files["https://x/a.exe"] = b"malware"
            with self.assertRaisesRegex(updater.UpdateError, "Signatur ungültig"):
                updater.download_verified(info, "1.1.0")

    def test_unconfigured_build_never_connects(self):
        with mock.patch.object(updater, "UPDATE_PUBKEY", ""), \
                mock.patch.object(updater, "_get", side_effect=AssertionError("network!")):
            with self.assertRaises(updater.UpdateError):
                updater.check()

    def test_rejects_plain_http(self):
        with self.assertRaises(updater.UpdateError):
            updater._get("http://example.com", 10)


if __name__ == "__main__":
    unittest.main()
