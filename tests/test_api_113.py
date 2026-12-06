"""1.13 P-API: wave-1 modules wired into the app API (cached validation, join gate, restore, inputs)."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from privchain import crypto, node
from privchain.explorer import Api, WriteApi
from privchain.extapi import ExtApi, key_hash
from privchain.storage import SQLiteStorage
from tests.helpers import FAST_KDF

PW = {"node_password": "nodepass1", "wallet_password": "walletpass1"}
SHA = "cd" * 32


class ApiTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.dd = node.DataDir(self.home / "data")
        self.w = WriteApi(self.dd, self.home / "backups", export_dir=self.home / "out")
        self.api = Api(self.dd)
        self.api.write = self.w  # as make_server wires it
        self.assertEqual(self.post("/api/init", PW)[0], 200)

    def tearDown(self):
        self._kdf.stop()
        self._tmp.cleanup()

    def post(self, path, body=None):
        return self.w.handle(path, body or {})

    def get(self, path, **query):
        return self.api.handle(path, {k: [v] for k, v in query.items()})

    def test_status_uses_caches_and_validate_full_on_demand(self):
        with mock.patch.object(SQLiteStorage, "integrity_check", autospec=True, return_value="ok") as ic:
            for _ in range(3):
                st, r = self.get("/api/status")
            self.assertLessEqual(ic.call_count, 1)  # 1.12: one full integrity check per status call
        self.assertEqual(st, 200)
        self.assertIsNone(r["join_pending"])
        self.assertTrue(r["validated"]["ok"])
        self.assertTrue(r["validated"]["cached"])
        st, r = self.get("/api/validate")
        self.assertTrue(r["ok"] and r["cached"])
        st, r = self.get("/api/validate", full="1")
        self.assertEqual((st, r["ok"], r["cached"], r["integrity"]), (200, True, False, "ok"))

    def test_address_accepts_uppercase(self):
        addr = self.post("/api/token/receive", PW)[1]["address"]
        st, r = self.get("/api/address/" + addr.upper())
        self.assertEqual((st, r["address"]), (200, addr))

    def test_notarize_duplicate_is_409_and_again_allowed(self):
        st, first = self.post("/api/notarize", {**PW, "sha256": SHA})
        self.assertEqual(st, 200, first)
        with mock.patch("privchain.wallet.Wallet.new_key") as nk:
            st, r = self.post("/api/notarize", {**PW, "sha256": SHA})
        self.assertEqual(st, 409)
        self.assertIn("bereits notarisiert", r["error"])
        self.assertEqual(r["existing"], [first["id"]])
        nk.assert_not_called()  # no key derived for a refused request
        self.assertEqual(self.post("/api/notarize", {**PW, "sha256": SHA, "again": "ja"})[0], 400)
        self.assertEqual(self.post("/api/notarize", {**PW, "sha256": SHA, "again": True})[0], 200)

    def test_ext_api_keeps_allowing_duplicates(self):  # D5
        self.dd.update_config(ext_key_sha256=key_hash("pck_k"))
        self.w._dev["wallet_password"] = PW["wallet_password"]
        ext = ExtApi(self.w)
        for _ in range(2):
            st, r = ext.handle("POST", "/ext/v1/notarize", "Bearer pck_k", {"sha256": SHA})
            self.assertEqual(st, 200, r)

    def test_whitespace_and_field_limits(self):
        st, r = self.post("/api/tx", {**PW, "text": "   \n"})
        self.assertEqual(st, 400)
        cert = {**PW, "issuer_name": "Schule", "title": "Kurs", "holder": "Max"}
        self.assertEqual(self.post("/api/cert/issue", {**cert, "title": "  "})[0], 400)
        st, r = self.post("/api/cert/issue", {**cert, "holder": "x" * 121})
        self.assertEqual(st, 400)
        self.assertIn("höchstens 120", r["error"])
        self.assertEqual(self.post("/api/cert/issue", {**cert, "details": "d" * 1001})[0], 400)
        st, r = self.post("/api/cert/issue", {**cert, "title": " Kurs/../A "})
        self.assertEqual(st, 200, r)
        self.assertTrue(all(Path(p).parent == self.home / "out" for p in r["paths"]))

    def test_words_show_uses_wallet_helper(self):
        with mock.patch("privchain.explorer.show_words", return_value="w " * 24) as sw:
            self.assertEqual(self.post("/api/words/show", PW)[0], 200)
        self.assertEqual(sw.call_args[0][:3], (self.dd.user_wallet, self.dd.node_key, PW["wallet_password"]))
        self.assertEqual(sw.call_args[0][3](), PW["node_password"])

    def test_join_pending_gate_confirm_cancel(self):
        self.assertEqual(self.post("/api/join/confirm")[0], 409)
        self.assertEqual(self.post("/api/join/cancel")[0], 409)  # creator / nothing pending
        g = self.dd.config()["genesis_hash"]
        self.dd.update_config(join_pending=g)
        self.assertEqual(self.get("/api/status")[1]["join_pending"], g)
        for path, body in (("/api/tx", {**PW, "text": "x"}), ("/api/notarize", {**PW, "sha256": SHA}),
                           ("/api/token/create", {**PW, "symbol": "AB", "name": "A", "supply": 1})):
            st, r = self.post(path, body)
            self.assertEqual((st, r["error"]), (409, "Erst den Genesis-Hash bestätigen."))
        self.dd.update_config(ext_key_sha256=key_hash("pck_k"))
        self.w._dev["wallet_password"] = PW["wallet_password"]
        self.assertEqual(ExtApi(self.w).handle("POST", "/ext/v1/notarize", "Bearer pck_k", {"sha256": SHA})[0], 409)
        self.assertEqual(self.post("/api/join/confirm")[0], 200)
        self.assertEqual(self.post("/api/tx", {**PW, "text": "x"})[0], 200)

    def test_join_uses_node_join(self):
        self.w.network = object()
        with mock.patch.object(node, "join", return_value={"genesis": "g", "words": "w", "sync": {}}) as j:
            st, r = self.post("/api/join", {"peer": "127.0.0.1:1", "wallet_password": "walletpass2"})
        self.assertEqual(st, 200, r)
        j.assert_called_once_with(self.dd, self.w.lock, self.w.network, "127.0.0.1:1", "walletpass2")

    def test_restore_confirmations_and_network_off(self):
        s = SQLiteStorage(self.dd.db)
        try:
            bk = node.backup(self.dd, self.home / "bk1", s)
        finally:
            s.close()
        self.post("/api/tx", {**PW, "text": "nach dem Backup"})
        self.assertEqual(self.post("/api/restore", {"path": "relativ"})[0], 400)
        self.assertEqual(self.post("/api/restore", {"path": str(self.dd.root), "confirm": True})[0], 400)
        st, r = self.post("/api/restore/check", {"path": str(bk)})
        self.assertTrue(r["ok"] and r["same_chain"], r)
        self.assertEqual(self.post("/api/restore", {"path": str(bk)})[0], 400)  # no confirmation
        net = mock.Mock()
        self.w.network = net
        self.dd.update_config(network_enabled=True)
        st, r = self.post("/api/restore", {"path": str(bk), "confirm": True})
        self.assertEqual(st, 200, r)
        net.stop.assert_called()
        self.assertTrue(r["kept_as"])
        self.assertFalse(self.dd.config().get("network_enabled"))
        self.assertTrue(all(Path(p).exists() for p in r["kept_as"]))  # renamed, never deleted
        # a backup of another chain needs a second confirmation (D6)
        other = node.DataDir(self.home / "other")
        node.initialize(other, "nodepass1", "walletpass1")
        s = SQLiteStorage(other.db)
        try:
            bk2 = node.backup(other, self.home / "bk2", s)
        finally:
            s.close()
        st, r = self.post("/api/restore", {"path": str(bk2), "confirm": True})
        self.assertEqual(st, 409)
        self.assertFalse(r["check"]["same_chain"])
        st, r = self.post("/api/restore", {"path": str(bk2), "confirm": True, "confirm_other_chain": True})
        self.assertEqual(st, 200, r)
        self.assertEqual(self.dd.config()["genesis_hash"], other.config()["genesis_hash"])

    def test_read_api_refuses_during_restore(self):
        self.w.restoring = True
        self.assertEqual(self.get("/api/status")[0], 409)


if __name__ == "__main__":
    unittest.main()
