"""1.8.1 fixes #4–#7: hostile peers, block size limit, Host header check, tx rate limit, mempool expiry."""
import http.client
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from privchain import block as blk
from privchain import crypto, network, node, p2p
from privchain import tx as txm
from privchain.chain import ValidationError, _seal, consensus_from_genesis, validate_block
from privchain.explorer import WriteApi
from privchain.network import Network
from privchain.serialize import canonical
from privchain.storage import SQLiteStorage
from tests.helpers import FAST_KDF, ChainFixture

MAX_BLOCK_BYTES = getattr(blk, "MAX_BLOCK_BYTES", 4 * 1024 * 1024)
DAY = 24 * 3600


def big_txs(n: int) -> list[dict]:
    """n distinct valid transactions of ~14.5 KB each (sealed payload; one box reused, nonces differ)."""
    box = crypto.seal("passphrase1", b"x" * 7000, txm.PAYLOAD_AAD, FAST_KDF)
    key = crypto.SigningKey()
    return [txm.create(key, "data", {"sealed": box}) for _ in range(n)]


def run_with_timeout(test, fn, timeout=15):
    """Runs fn in a thread; fails the test (instead of hanging) if it does not finish."""
    out = {}

    def target():
        try:
            out["result"] = fn()
        except BaseException as e:  # noqa: BLE001 – handed to the test
            out["exc"] = e

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        test.fail(f"did not finish within {timeout}s (endless loop?)")
    return out


class FakePeer:
    """A malicious peer: answers /p2p/info and /p2p/blocks with fixed raw bytes."""

    def __init__(self, info: dict, blocks_body: bytes):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = json.dumps(info).encode() if self.path.startswith("/p2p/info") else blocks_body
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                self.send_response(400)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.addr = f"127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class _Node(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.dd = node.DataDir(self.root / "a")
        node.initialize(self.dd, "nodepass1", "walletpass1")
        self.lock = threading.Lock()
        s = SQLiteStorage(self.dd.db)
        self.genesis = s.get_block(0)
        s.close()

    def tearDown(self):
        self._kdf.stop()
        self._tmp.cleanup()

    def fake(self, blocks_body: bytes, height: int = 1) -> FakePeer:
        f = FakePeer({"genesis": self.genesis["hash"], "height": height, "version": "x"}, blocks_body)
        self.addCleanup(f.close)
        return f

    def sync_from(self, f: FakePeer):
        out = run_with_timeout(self, lambda: p2p.sync(self.dd, self.lock, p2p.Peer(f.addr)))
        return out.get("exc")


class HostilePeerTest(_Node):
    def test_same_blocks_again_and_again_is_an_error_not_a_loop(self):
        f = self.fake(json.dumps({"blocks": [self.genesis] * p2p.MAX_BATCH}).encode(), height=10 ** 9)
        try:
            self.assertIsInstance(self.sync_from(f), p2p.PeerError)
        finally:
            f.close()  # also ends a still-looping sync thread on unfixed code

    def next_header(self, **extra) -> dict:
        g = self.genesis["header"]
        return {"version": blk.BLOCK_VERSION, "height": 1, "timestamp": g["timestamp"], "prev_hash": self.genesis["hash"],
                "merkle_root": blk.merkle_root([]), "tx_count": 0, "consensus": None, "extra": extra}

    def test_malformed_blocks_become_peer_errors(self):
        deep = b'{"blocks": ' + b"[" * 100_000 + b"]" * 100_000 + b"}"
        bodies = {
            "header is a list": json.dumps({"blocks": [{"header": [], "hash": "00" * 32, "txs": []}]}).encode(),
            "block is a string": json.dumps({"blocks": ["nonsense"]}).encode(),
            "float in header": json.dumps({"blocks": [{"header": self.next_header(f=1.5), "hash": "00" * 32,
                                                       "txs": []}]}).encode(),
            "float height": json.dumps({"blocks": [{"header": {**self.next_header(), "height": 1.0},
                                                    "hash": "00" * 32, "txs": []}]}).encode(),
            "deeply nested JSON": deep,
        }
        for name, body in bodies.items():
            with self.subTest(name):
                exc = self.sync_from(self.fake(body))
                self.assertIsInstance(exc, p2p.PeerError, repr(exc))
        s = SQLiteStorage(self.dd.db)
        self.assertEqual(s.height(), 0)
        s.close()

    def test_sync_all_records_error_and_keeps_running(self):
        f = self.fake(json.dumps({"blocks": [{"header": [], "hash": "x", "txs": []}]}).encode())
        self.dd.update_config(peers=[f.addr])
        net = Network(self.dd, self.lock, use_tor=False)
        status = run_with_timeout(self, net.sync_all)
        self.assertNotIn("exc", status, repr(status.get("exc")))
        self.assertFalse(net.peer_status[f.addr]["ok"])
        self.assertTrue(net.peer_status[f.addr]["error"])

    def test_background_loop_survives_unexpected_exceptions(self):
        self.dd.update_config(peers=["127.0.0.1:9"])
        calls = []

        def boom(*a, **k):
            calls.append(1)
            raise RuntimeError("unexpected")

        net = Network(self.dd, self.lock, use_tor=False)
        with mock.patch.object(network, "SYNC_INTERVAL", 0.05), mock.patch.object(p2p, "sync", boom):
            net.start()
            try:
                deadline = time.time() + 5
                while len(calls) < 3 and time.time() < deadline:
                    time.sleep(0.05)
            finally:
                net.stop()
        self.assertGreaterEqual(len(calls), 3, "sync loop died after the first exception")


class BlockSizeTest(ChainFixture, unittest.TestCase):
    def test_oversized_block_is_invalid(self):
        txs = big_txs(MAX_BLOCK_BYTES // 14_000 + 10)
        prev = self.chain.genesis
        consensus = consensus_from_genesis(prev, self.authority)
        header = {"version": blk.BLOCK_VERSION, "height": 1, "timestamp": prev["header"]["timestamp"],
                  "prev_hash": prev["hash"], "merkle_root": blk.merkle_root([t["id"] for t in txs]),
                  "tx_count": len(txs), "consensus": None, "extra": {}}
        b = _seal(header, txs, consensus)
        self.assertGreater(len(canonical(b)), MAX_BLOCK_BYTES)
        with self.assertRaises(ValidationError):
            validate_block(b, prev, consensus)

    def test_produce_block_stays_below_limit(self):
        txs = big_txs(MAX_BLOCK_BYTES // 14_000 + 10)
        for t in txs:
            self.store.mempool_add(t)  # bypass submit(): its per-tx ledger rebuild would make this slow
        b = self.chain.produce_block(self.authority)
        self.assertLessEqual(len(canonical(b)), MAX_BLOCK_BYTES)
        self.assertGreater(b["header"]["tx_count"], 0)
        self.assertEqual(self.store.mempool_count(), len(txs) - b["header"]["tx_count"])  # rest waits
        self.assertTrue(self.chain.validate_chain()["ok"])

    def test_old_mempool_tx_is_dropped(self):
        key = crypto.SigningKey()
        old = txm.create(key, "data", {"text": "alt"}, timestamp=int(time.time()) - DAY - 3600)
        new = txm.create(key, "data", {"text": "neu"})
        self.store.mempool_add(old)
        self.chain.submit(new)
        b = self.chain.produce_block(self.authority)
        self.assertEqual([t["id"] for t in b["txs"]], [new["id"]])
        self.assertFalse(self.store.has_tx(old["id"]))


class LoopbackServerTest(_Node):
    def setUp(self):
        super().setUp()
        self.wa = WriteApi(self.dd, self.root / "a-bk")
        self.net = Network(self.dd, self.wa.lock, use_tor=False)
        self.wa.network = self.net
        self.net.start()
        self.net.wait_ready(5)
        self.port = int(self.net.status()["local_address"].split(":")[1])

    def tearDown(self):
        self.net.stop()
        super().tearDown()

    def request(self, method, path, body=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Content-Type": "application/json"}
        c.putrequest(method, path, skip_host=True)
        c.putheader("Host", host or f"127.0.0.1:{self.port}")
        data = json.dumps(body).encode() if body is not None else b""
        for k, v in {**headers, "Content-Length": str(len(data))}.items():
            c.putheader(k, v)
        c.endheaders(data)
        r = c.getresponse()
        r.read()
        c.close()
        return r.status

    def test_host_header_checked(self):
        self.assertEqual(self.request("GET", "/p2p/info"), 200)
        for bad in ("evil.example", "localhost:%d" % self.port, "127.0.0.1:1", "a" * 56 + ".onion"):
            with self.subTest(bad):
                self.assertEqual(self.request("GET", "/p2p/info", host=bad), 403)

    def test_tx_rate_limit(self):
        key = crypto.SigningKey()
        statuses = [self.request("POST", "/p2p/tx", txm.create(key, "data", {"text": f"t{i}"})) for i in range(61)]
        self.assertEqual(statuses[0], 200)
        self.assertLessEqual(statuses.count(200), 60)
        self.assertEqual(statuses[-1], 429)

    def test_join_chain_with_large_blocks(self):
        s = SQLiteStorage(self.dd.db)
        from privchain.chain import Blockchain
        from privchain.wallet import Wallet
        chain, authority = Blockchain(s), Wallet.load(self.dd.node_key, "nodepass1").first_key()
        per_block = (3 * 1024 * 1024) // 14_700
        for _ in range(3):
            for t in big_txs(per_block):
                s.mempool_add(t)
            b = chain.produce_block(authority)
            self.assertEqual(b["header"]["tx_count"], per_block)
            self.assertGreater(len(canonical(b)), 2_900_000)
        s.close()
        b_dd = node.DataDir(self.root / "b")
        wb = WriteApi(b_dd, self.root / "b-bk")
        wb.network = Network(b_dd, wb.lock, use_tor=False)
        try:
            st, r = run_with_timeout(self, lambda: wb.handle("/api/join", {"peer": f"127.0.0.1:{self.port}",
                                                                           "wallet_password": "walletpass2"}),
                                     timeout=120)["result"]
        finally:
            wb.network.stop()
        self.assertEqual(st, 200, r)
        self.assertEqual(r["sync"].get("received"), 3, r["sync"])
        s = SQLiteStorage(b_dd.db)
        self.assertEqual(s.height(), 3)
        s.close()


if __name__ == "__main__":
    unittest.main()
