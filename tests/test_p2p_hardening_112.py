"""1.12 P2P hardening: no fingerprintable headers/version, protocol gate (426), tie fork, per-circuit spam limit,
SOCKS isolation, torrc with/without onion service."""
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from privchain import __version__, crypto, p2p, tor
from privchain import tx as txm
from privchain.chain import Blockchain
from privchain.storage import SQLiteStorage
from privchain.wallet import Wallet
from tests.test_fix181_p2p import FakePeer, _Node, run_with_timeout


def raw_request(port, method, path, body=None, proxy=None, headers=None) -> tuple[int, str, bytes]:
    """-> (status, raw header block, body). `proxy`: a PROXY line sent first, as Tor does."""
    data = json.dumps(body).encode() if body is not None else b""
    hdr = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json", "Content-Length": str(len(data)),
           **(headers or {})}
    req = (proxy or "") + f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdr.items())
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(req.encode() + b"Connection: close\r\n\r\n" + data)
        resp = b""
        while chunk := s.recv(65536):
            resp += chunk
    if not resp:
        return 0, "", b""
    head, _, rest = resp.partition(b"\r\n\r\n")
    return int(head.split()[1]), head.decode(), rest


def proxy_line(circuit: int) -> str:
    return f"PROXY TCP6 fc00:dead:beef:4dad::{circuit >> 16:x}:{circuit & 0xFFFF:x} ::1 65535 7777\r\n"


class _Server(_Node):
    def setUp(self):
        super().setUp()
        self.srv = p2p.make_p2p_server(self.dd, self.lock)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def produce(self, *txs) -> dict:
        s = SQLiteStorage(self.dd.db)
        try:
            for t in txs:
                s.mempool_add(t)
            return Blockchain(s).produce_block(Wallet.load(self.dd.node_key, "nodepass1").first_key())
        finally:
            s.close()


class FingerprintTest(_Server):
    def test_no_date_server_or_app_version(self):
        for path in ("/p2p/info", "/p2p/blocks?from=0", "/nope"):
            with self.subTest(path):
                status, head, body = raw_request(self.port, "GET", path)
                self.assertIn(status, (200, 404))
                self.assertNotIn("\r\ndate:", head.lower())
                self.assertNotIn("\r\nserver:", head.lower())
                self.assertNotIn(__version__.encode(), body)
        info = json.loads(raw_request(self.port, "GET", "/p2p/info")[2])
        self.assertEqual(set(info), {"genesis", "height", "tip", "protocol"})
        self.assertEqual((info["height"], info["tip"], info["protocol"]), (0, self.genesis["hash"], 2))

    def test_old_peer_info_normalized_to_protocol_1(self):
        f = FakePeer({"genesis": self.genesis["hash"], "height": 0, "version": "1.11.0"}, b"{}")
        self.addCleanup(f.close)
        self.assertEqual(p2p.Peer(f.addr).info()["protocol"], 1)


class ProtocolGateTest(_Server):
    def test_old_client_gets_426_only_for_v2_batch(self):
        self.produce(txm.create(crypto.SigningKey(), "data", {"text": "v1"}))
        self.assertEqual(raw_request(self.port, "GET", "/p2p/blocks?from=0")[0], 200)  # lenient: v1 only
        s = SQLiteStorage(self.dd.db)
        b = s.get_block(1)
        b["txs"][0]["version"] = 2  # stands in for a v2 transaction (format from the tx-v2 package)
        s.db.execute("UPDATE blocks SET raw=? WHERE height=1", (json.dumps(b),))
        s.db.commit()
        s.close()
        status, _, body = raw_request(self.port, "GET", "/p2p/blocks?from=0")
        self.assertEqual(status, 426)
        self.assertIn("Teilnehmer muss aktualisieren", json.loads(body)["error"])
        # a 1.12 client sends the protocol header and gets the batch
        self.assertEqual(len(p2p.Peer(f"127.0.0.1:{self.port}").blocks(0)), 2)


class TieForkTest(_Server):
    def test_same_height_different_tip(self):
        self.produce()
        f = FakePeer({"genesis": self.genesis["hash"], "height": 1, "tip": "ab" * 32, "protocol": 2}, b"{}")
        self.addCleanup(f.close)
        exc = run_with_timeout(self, lambda: p2p.sync(self.dd, self.lock, p2p.Peer(f.addr))).get("exc")
        self.assertIsInstance(exc, p2p.ForkConflict)
        self.assertIn("Höhe 1", str(exc))

    def test_same_height_same_tip_is_in_sync(self):
        own = self.produce()
        f = FakePeer({"genesis": self.genesis["hash"], "height": 1, "tip": own["hash"], "protocol": 2}, b"{}")
        self.addCleanup(f.close)
        out = run_with_timeout(self, lambda: p2p.sync(self.dd, self.lock, p2p.Peer(f.addr)))
        self.assertNotIn("exc", out)

    def test_longer_chain_built_on_other_block(self):
        own = self.produce()
        foreign = {"header": {**own["header"], "height": 2, "prev_hash": "cd" * 32}, "hash": "ef" * 32, "txs": []}
        f = FakePeer({"genesis": self.genesis["hash"], "height": 2, "protocol": 2},
                     json.dumps({"blocks": [foreign]}).encode())
        self.addCleanup(f.close)
        exc = run_with_timeout(self, lambda: p2p.sync(self.dd, self.lock, p2p.Peer(f.addr))).get("exc")
        self.assertIsInstance(exc, p2p.ForkConflict)


class CircuitLimitTest(_Server):
    def submit(self, key, i, circuit):
        return raw_request(self.port, "POST", "/p2p/tx", txm.create(key, "data", {"text": f"t{i}"}),
                           proxy=proxy_line(circuit))[0]

    def test_spamming_circuit_hits_own_limit_others_still_submit(self):
        spammer, honest = crypto.SigningKey(), crypto.SigningKey()
        statuses = [self.submit(spammer, i, circuit=0xA1B2C3D4) for i in range(p2p.TX_RATE_PER_CIRCUIT + 1)]
        self.assertEqual(statuses, [200] * p2p.TX_RATE_PER_CIRCUIT + [429])
        self.assertEqual(self.submit(honest, 0, circuit=7), 200)

    def test_global_ceiling_still_applies(self):
        key = crypto.SigningKey()
        with mock.patch.object(p2p, "TX_RATE", 3):
            self.assertEqual([self.submit(key, i, circuit=i) for i in range(4)], [200, 200, 200, 429])

    def test_circuit_id_is_last_32_bits(self):
        self.assertEqual(p2p._circuit_id(proxy_line(0xA1B2C3D4).encode()), 0xA1B2C3D4)

    def test_broken_proxy_line_drops_connection(self):
        self.assertEqual(raw_request(self.port, "GET", "/p2p/info", proxy="PROXY nonsense\r\n")[0], 0)


class SocksIsolationTest(unittest.TestCase):
    def test_user_pass_auth_bytes(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        seen = {}

        def fake_tor():
            c, _ = srv.accept()
            seen["greeting"] = c.recv(3)
            c.sendall(b"\x05\x02")
            seen["auth"] = c.recv(300)
            c.sendall(b"\x01\x00")
            seen["request"] = c.recv(300)
            c.sendall(b"\x05\x00\x00\x01" + bytes(6))
            c.close()

        threading.Thread(target=fake_tor, daemon=True).start()
        p2p.socks5_connect(srv.getsockname()[1], "b" * 56 + ".onion", 7777, timeout=5, isolation="abc123").close()
        srv.close()
        self.assertEqual(seen["greeting"], b"\x05\x01\x02")
        self.assertEqual(seen["auth"], b"\x01\x06abc123\x06abc123")
        self.assertTrue(seen["request"].startswith(b"\x05\x01\x00\x03"))


class TorrcTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def test_participant_has_no_onion_service(self):
        rc = tor.Tor(self.dir, 1234, publish=False).torrc(True)
        self.assertNotIn("HiddenService", rc)
        self.assertIn("SocksPort", rc)

    def test_published_onion_limits_and_exports_circuits(self):
        rc = tor.Tor(self.dir, 1234).torrc(True)
        for line in ("HiddenServiceExportCircuitID haproxy", "HiddenServiceMaxStreams 32",
                     "HiddenServiceMaxStreamsCloseCircuit 1", "HiddenServicePort 7777 127.0.0.1:1234"):
            self.assertIn(line + "\n", rc)

    def test_old_tor_gets_no_circuit_id_option(self):
        for out, expect in (("Tor version 0.4.0.5.\n", False), ("Tor version 0.4.8.13.\n", True), ("", False)):
            with self.subTest(out), mock.patch.object(tor, "tor_binary", return_value="tor"), \
                    mock.patch.object(tor.subprocess, "run", return_value=mock.Mock(stdout=out)), \
                    mock.patch.object(tor.subprocess, "Popen", side_effect=OSError("stop")):
                with self.assertRaises(OSError):
                    tor.Tor(self.dir, 1234).start()
                self.assertEqual("HiddenServiceExportCircuitID" in (self.dir / "torrc").read_text(), expect)


if __name__ == "__main__":
    unittest.main()
