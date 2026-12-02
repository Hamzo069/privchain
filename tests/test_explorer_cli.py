import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from privchain import cli, crypto
from privchain.explorer import make_server
from privchain.node import DataDir
from tests.helpers import FAST_KDF


class CliExplorerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dd = Path(cls._tmp.name) / "data"
        env = {cli.ENV_NODE_PW: "node-password", cli.ENV_WALLET_PW: "wallet-password"}
        cls._env = mock.patch.dict(os.environ, env)
        cls._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        cls._env.start()
        cls._kdf.start()

        def run(*args):
            return cli.main(["--data-dir", str(cls.dd), *args])
        cls.cli = staticmethod(run)
        assert run("init") == 0
        assert run("tx", "add", "--text", "hallo welt") == 0
        assert run("tx", "add", "--text", "<script>alert(1)</script>") == 0
        assert run("block", "create") == 0
        cls.srv = make_server(DataDir(cls.dd), port=0)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls._env.stop()
        cls._kdf.stop()
        cls._tmp.cleanup()

    def get(self, path, host=None, method="GET"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request(method, path, headers={"Host": host or f"127.0.0.1:{self.port}"})
        r = c.getresponse()
        body = r.read()
        c.close()
        return r, body

    def test_cli_validate_and_tamper_demo(self):
        self.assertEqual(self.cli("validate"), 0)
        self.assertEqual(self.cli("tamper-demo"), 0)
        self.assertEqual(self.cli("validate"), 0)  # demo touched a copy only

    def test_cli_notarize_verify(self):
        f = Path(self._tmp.name) / "doc.txt"
        f.write_text("wichtiges Dokument")
        self.assertEqual(self.cli("verify", str(f)), 3)        # not notarized
        self.assertEqual(self.cli("notarize", str(f)), 0)
        self.assertEqual(self.cli("notarize", str(f)), 1)      # duplicate refused
        self.assertEqual(self.cli("block", "create"), 0)
        self.assertEqual(self.cli("verify", str(f)), 0)
        f.write_text("wichtiges Dokument!")                     # changed file
        self.assertEqual(self.cli("verify", str(f)), 3)

    def test_cli_tokens(self):
        self.assertEqual(self.cli("token", "create", "CLI", "Kommandozeile", "42"), 0)
        self.assertEqual(self.cli("token", "create", "CLI", "nochmal", "1"), 1)   # duplicate symbol
        self.assertEqual(self.cli("block", "create"), 0)
        self.assertEqual(self.cli("token", "balance"), 0)
        self.assertEqual(self.cli("token", "receive"), 0)
        self.assertEqual(self.cli("validate"), 0)

    def test_cli_cert_verify(self):
        from privchain import certs
        from privchain.chain import Blockchain
        from privchain.storage import SQLiteStorage
        from privchain.wallet import Wallet
        dd = DataDir(self.dd)
        store = SQLiteStorage(dd.db)
        doc = certs.issue(Blockchain(store), Wallet.load(dd.user_wallet, "wallet-password"), dd.certs, "V", "Kurs", "Max")
        store.close()
        f = Path(self._tmp.name) / "cert.json"
        f.write_text(json.dumps(doc))
        self.assertEqual(self.cli("cert", "verify", str(f)), 3)   # not in a block yet
        self.assertEqual(self.cli("block", "create"), 0)
        self.assertEqual(self.cli("cert", "verify", str(f)), 0)
        f.write_text("{broken")
        self.assertEqual(self.cli("cert", "verify", str(f)), 1)

    def test_cli_rejects_reinit(self):
        self.assertEqual(self.cli("init"), 1)

    def test_each_tx_uses_fresh_address(self):
        r, body = self.get("/api/block/1")
        ids = [t["id"] for t in json.loads(body)["txs"]]
        senders = {json.loads(self.get(f"/api/tx/{i}")[1])["tx"]["sender"] for i in ids}
        self.assertEqual(len(senders), 2)

    def test_status_and_validate(self):
        r, body = self.get("/api/status")
        s = json.loads(body)
        self.assertEqual(r.status, 200)
        self.assertGreaterEqual(s["height"], 1)
        self.assertGreaterEqual(s["transactions"], 2)
        self.assertEqual(s["genesis_pinned"], s["genesis_hash"])
        self.assertTrue(json.loads(self.get("/api/validate")[1])["ok"])
        self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))

    def test_block_and_tx(self):
        b = json.loads(self.get("/api/block/1")[1])
        self.assertEqual(json.loads(self.get("/api/block/" + b["hash"])[1])["hash"], b["hash"])
        t = json.loads(self.get("/api/tx/" + b["txs"][0]["id"])[1])
        self.assertTrue(t["signature_valid"])
        self.assertEqual(t["status"], "confirmed")
        self.assertEqual(self.get("/api/block/999")[0].status, 404)
        self.assertEqual(self.get("/api/tx/" + "0" * 64)[0].status, 404)
        self.assertEqual(self.get("/api/block/../../etc")[0].status, 404)

    def test_blocks_list(self):
        blocks = json.loads(self.get("/api/blocks?limit=5")[1])["blocks"]
        self.assertEqual([b["height"] for b in blocks][-2:], [1, 0])
        self.assertEqual(json.loads(self.get("/api/blocks?before=1")[1])["blocks"][0]["height"], 0)

    def test_security(self):
        self.assertEqual(self.get("/api/status", host="evil.example")[0].status, 403)  # DNS rebinding
        self.assertEqual(self.get("/api/status", method="POST")[0].status, 405)
        self.assertEqual(self.get("/")[0].status, 200)
        with self.assertRaises(ValueError):
            make_server(DataDir(self.dd), host="0.0.0.0", port=0)


if __name__ == "__main__":
    unittest.main()
