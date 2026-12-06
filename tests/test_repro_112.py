"""1.12 audit items, reproduced through the public API that already existed in 1.11.0.

Every test here runs unchanged against 1.11.0 (commit 6553b15) and fails there by assertion on the bug itself,
not by a missing import or attribute; on 1.12 it passes. No network, no sleeps.
"""
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from privchain import anchor, certs, cli, crypto, node, p2p, tokens
from privchain import tx as txm
from privchain.chain import Blockchain, ValidationError
from privchain.storage import SQLiteStorage
from privchain.wallet import Wallet
from tests.helpers import FAST_KDF
from tests.test_anchor import fake_calendars

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "chain_1_11.json").read_text(encoding="utf-8"))


class _Node(unittest.TestCase):
    """An initialized node in a temp dir; its chain, authority key and user wallet."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)  # registered first = runs last, after servers and stores are closed (Windows)
        self.root = Path(self._tmp.name)
        kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        kdf.start()
        self.addCleanup(kdf.stop)
        self.dd = self.make_node("a")
        self.store = SQLiteStorage(self.dd.db)
        self.chain = Blockchain(self.store)
        self.authority = Wallet.load(self.dd.node_key, "nodepass1").first_key()
        self.wallet = Wallet.load(self.dd.user_wallet, "walletpass1")

    def tearDown(self):
        self.store.close()

    def make_node(self, name) -> node.DataDir:
        dd = node.DataDir(self.root / name)
        node.initialize(dd, "nodepass1", "walletpass1")
        return dd

    def serve(self, dd) -> p2p.Peer:
        srv = p2p.make_p2p_server(dd, threading.Lock())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return p2p.Peer(f"127.0.0.1:{srv.server_address[1]}")


class ReproTest(_Node):
    # (1) a tx made for chain A must not be accepted by chain B
    def test_1_replay_onto_foreign_chain(self):
        tokens.create_token(self.chain, self.wallet, "PUNKT", "Punkte", 10)
        t = self.store.mempool()[0]
        other = SQLiteStorage(self.root / "other.db")
        self.addCleanup(other.close)
        with self.assertRaises(ValidationError):  # 1.11: accepted, the signature covers no chain id
            Blockchain.initialize(other, crypto.SigningKey()).submit(t)

    # (2) someone copying the pending fingerprint under their own key must not take the certificate over
    def test_2_certificate_front_running(self):
        doc = certs.issue(self.chain, self.wallet, self.root / "certs", "Schule", "Kurs", "Max Muster")
        honest = self.store.mempool()[0]
        self.store.mempool_remove(honest["id"])
        try:
            self.chain.submit(txm.create(crypto.SigningKey(), "cert_issue", dict(honest["payload"])))
            self.chain.produce_block(self.authority)
        except ValidationError:
            pass  # refusing the copy outright is fine too
        try:
            self.chain.submit(honest)
            self.chain.produce_block(self.authority)
        except ValidationError:
            pass  # 1.11: the fingerprint is taken – the assertion below names the bug
        r = certs.verify(self.store, doc)
        self.assertEqual((r["status"], r.get("issuer")), ("valid", doc["issuer_address"]))

    # (3) a guessable public file must not be confirmable from chain data alone
    def test_3_notary_guess(self):
        f = self.root / "formular.txt"
        f.write_bytes(b"Antrag auf Elterngeld, Formular 2026")
        sha = cli.file_sha256(str(f))
        with mock.patch.dict(os.environ, {cli.ENV_WALLET_PW: "walletpass1"}), mock.patch("builtins.print"):
            cli.cmd_notarize(self.dd, SimpleNamespace(file=str(f), again=False))
        while cli._OPEN:  # cli.main() normally closes these; open handles lock the file on Windows
            cli._OPEN.pop().close()
        self.chain.produce_block(self.authority)
        raw = json.dumps([b for _, _, b in self.store.iter_blocks()])
        self.assertNotIn(sha, raw)
        self.assertEqual(self.store.find_digest(sha), [])

    # (4) + (11) sync must not push the whole mempool back to back, nor resend rejected txs on every sync
    def test_4_11_sync_does_not_bundle_or_resend_pending_txs(self):
        for i in range(3):
            self.chain.submit(txm.create(crypto.SigningKey(), "data", {"text": f"t{i}"}))
        info = {"genesis": self.dd.config()["genesis_hash"], "height": 0, "tip": self.chain.genesis["hash"],
                "protocol": 2, "version": "1.11.0"}
        peer = mock.Mock(info=mock.Mock(return_value=info), send_tx=mock.Mock(side_effect=p2p.PeerError("400")))
        for _ in range(2):
            p2p.sync(self.dd, threading.Lock(), peer)
        self.assertEqual(peer.send_tx.call_count, 0)  # 1.11: 3 per sync, rejected ones again every time

    # (5) a box asking for 1 GiB of Argon2id memory must be refused before the KDF runs
    def test_5_kdf_1gib_params(self):
        box = crypto.seal("pw", b"secret", b"aad", FAST_KDF)
        box["kdf"]["m"] = 1 << 20
        with mock.patch.object(crypto, "Argon2id") as argon:
            with self.assertRaises(crypto.CryptoError):
                crypto.open_sealed("pw", box, b"aad")
        argon.assert_not_called()

    # (6) the P2P answer must not reveal the app version or a server clock
    def test_6_p2p_fingerprint(self):
        import http.client
        port = int(self.serve(self.dd).addr.rsplit(":", 1)[1])
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        self.addCleanup(c.close)
        c.request("GET", "/p2p/info", headers={"Host": f"127.0.0.1:{port}"})
        r = c.getresponse()
        info = json.loads(r.read())
        self.assertIsNone(r.getheader("Date"))
        self.assertNotIn("version", info)

    # (7) same height, different tip: a fork must be reported, not "in sync"
    def test_7_tie_fork_detected(self):
        b = node.DataDir(self.root / "b")
        p2p.join(b, self.serve(self.dd))
        sb = SQLiteStorage(b.db)
        self.addCleanup(sb.close)
        for chain, text in ((self.chain, "A"), (Blockchain(sb), "B")):
            chain.submit(txm.create(crypto.SigningKey(), "data", {"text": text}))
            chain.produce_block(self.authority)
        with self.assertRaises(p2p.PeerError):  # 1.11: returns {"received": 0} as if both were equal
            p2p.sync(b, threading.Lock(), self.serve(self.dd))

    # (9) the issuer's local copy must not keep the holder's name
    def test_9_local_cert_copy_without_personal_data(self):
        store_dir = self.root / "certs"
        certs.issue(self.chain, self.wallet, store_dir, "Schule", "Kurs", "Erika Mustermann", "geb. 1.1.2000")
        for f in store_dir.iterdir():
            text = f.read_text(encoding="utf-8")
            self.assertNotIn("Erika Mustermann", text)
            self.assertNotIn("geb. 1.1.2000", text)

    # (10) one Tor circuit spamming /p2p/tx must not lock every other circuit out
    def test_10_per_circuit_spam_limit(self):
        import socket
        port = int(self.serve(self.dd).addr.rsplit(":", 1)[1])

        def submit(circuit, i):
            body = json.dumps(txm.create(crypto.SigningKey(), "data", {"text": f"{circuit}-{i}"})).encode()
            req = (f"PROXY TCP6 fc00:dead:beef:4dad::{circuit >> 16:x}:{circuit & 0xFFFF:x} ::1 65535 7777\r\n"
                   f"POST /p2p/tx HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n"
                   f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
            with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                s.sendall(req)
                resp = b""
                while chunk := s.recv(65536):
                    resp += chunk
            return int(resp.split()[1]) if resp else 0

        spam = [submit(0xA1B2C3D4, i) for i in range(p2p.TX_RATE)]  # TX_RATE: the 1.11 limit for all peers
        self.assertIn(429, spam)
        self.assertEqual(submit(7, 0), 200)  # 1.11: no circuit identity at all – the honest peer is starved too

    # (12) with the network on, OTS proofs must never be fetched over a direct connection
    def test_12_ots_not_direct_when_network_on(self):
        store = anchor.AnchorStore(self.dd.ots)
        with fake_calendars():
            for i in range(3):
                store.put(f"{i:064x}", anchor.stamp(f"{i:064x}")[0])
        self.dd.update_config(network_enabled=True)
        direct = mock.Mock(side_effect=OSError("direct connection"))
        with mock.patch.object(anchor, "_calendar", direct), mock.patch("builtins.print"):
            try:
                cli.cmd_anchor_update(self.dd, None)
            except (cli.CliError, anchor.AnchorError, OSError):
                pass  # 1.12 refuses (the CLI has no Tor); 1.11 hits the mocked direct connection
        self.assertEqual(direct.call_count, 0)  # 1.11: 3 proofs x calendars, straight from the user's IP


class V1CompatTest(unittest.TestCase):
    """(8) the fixture was written by real 1.11 code: it must validate and sync on 1.11 and 1.12 alike."""

    def test_8_v1_fixture_validates_and_syncs(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = node.DataDir(Path(tmp) / "a"), node.DataDir(Path(tmp) / "b")
            a.root.mkdir(parents=True)
            s = SQLiteStorage(a.db)
            try:
                chain = Blockchain.from_genesis(s, FIXTURE["blocks"][0])
                for blk in FIXTURE["blocks"][1:]:
                    chain.accept_block(blk)
                a.update_config(genesis_hash=FIXTURE["blocks"][0]["hash"])
                self.assertEqual(chain.validate_chain(FIXTURE["blocks"][0]["hash"])["errors"], [])
                self.assertEqual(certs.verify(s, FIXTURE["cert_doc"])["status"], "revoked")
            finally:
                s.close()
            srv = p2p.make_p2p_server(a, threading.Lock())
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                peer = p2p.Peer(f"127.0.0.1:{srv.server_address[1]}")
                p2p.join(b, peer)
                self.assertEqual(p2p.sync(b, threading.Lock(), peer)["received"], 3)
            finally:
                srv.shutdown()
                srv.server_close()
            s = SQLiteStorage(b.db)
            try:
                self.assertTrue(Blockchain(s).validate_chain(FIXTURE["blocks"][0]["hash"])["ok"])
            finally:
                s.close()


if __name__ == "__main__":
    unittest.main()
