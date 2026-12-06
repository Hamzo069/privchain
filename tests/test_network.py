import http.client
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from privchain import crypto, node, p2p, relay, tokens
from privchain import tx as txm
from privchain.chain import Blockchain
from privchain.explorer import WriteApi
from privchain.network import Network
from privchain.storage import SQLiteStorage
from privchain.wallet import Wallet
from tests.helpers import FAST_KDF


class ParsePeerTest(unittest.TestCase):
    def test_accepts_only_onion_and_loopback(self):
        onion = "a" * 56 + ".onion"
        self.assertEqual(p2p.parse_peer(" HTTP://" + onion.upper() + "/"), (onion, p2p.ONION_PORT, True))
        self.assertEqual(p2p.parse_peer("127.0.0.1:4567"), ("127.0.0.1", 4567, False))
        for bad in ("192.168.1.5:7777", "example.com", "a" * 16 + ".onion", "127.0.0.1:0", "127.0.0.1:99999", ""):
            with self.subTest(bad), self.assertRaises(p2p.PeerError):
                p2p.parse_peer(bad)


class Socks5Test(unittest.TestCase):
    def test_handshake_sends_hostname_to_tor(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        seen = {}

        def fake_tor():
            c, _ = srv.accept()
            seen["greeting"] = c.recv(3)
            c.sendall(b"\x05\x00")
            seen["request"] = c.recv(300)
            c.sendall(b"\x05\x00\x00\x01" + bytes(4) + b"\x00\x00")  # success, bound 0.0.0.0:0
            c.sendall(b"hello")
            c.close()

        threading.Thread(target=fake_tor, daemon=True).start()
        onion = "b" * 56 + ".onion"
        s = p2p.socks5_connect(srv.getsockname()[1], onion, 7777, timeout=5)
        self.assertEqual(s.recv(5), b"hello")
        s.close()
        srv.close()
        self.assertEqual(seen["greeting"], b"\x05\x01\x00")
        self.assertEqual(seen["request"], b"\x05\x01\x00\x03" + bytes([62]) + onion.encode() + (7777).to_bytes(2, "big"))

    def test_failure_reported(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)

        def refusing_tor():
            c, _ = srv.accept()
            c.recv(3)
            c.sendall(b"\x05\x00")
            c.recv(300)
            c.sendall(b"\x05\x04\x00\x01" + bytes(6))  # host unreachable
            c.close()

        threading.Thread(target=refusing_tor, daemon=True).start()
        with self.assertRaisesRegex(p2p.PeerError, "SOCKS-Fehler 4"):
            p2p.socks5_connect(srv.getsockname()[1], "c" * 56 + ".onion", 7777, timeout=5)
        srv.close()


class TorStartFailureTest(unittest.TestCase):
    def test_any_start_exception_ends_in_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            net = Network(node.DataDir(tmp), threading.Lock())
            with mock.patch("privchain.network.Tor.start", side_effect=PermissionError("denied")):
                net.start()
                with self.assertRaises(p2p.PeerError):
                    net.wait_ready(5)
            self.assertEqual((net.state, net.error), ("error", "denied"))
            net.stop()


class TwoNodesTest(unittest.TestCase):
    """Two complete nodes on loopback – exactly what a user can run on one PC."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.a = node.DataDir(root / "a")
        node.initialize(self.a, "nodepass1", "walletpass1")
        self.wa = WriteApi(self.a, root / "a-bk")
        self.na = Network(self.a, self.wa.lock, use_tor=False)
        self.wa.network = self.na
        self.na.start()
        self.na.wait_ready(5)
        self.addr_a = self.na.status()["local_address"]
        self.b = node.DataDir(root / "b")
        self.wb = WriteApi(self.b, root / "b-bk")
        self.nb = Network(self.b, self.wb.lock, use_tor=False)
        self.wb.network = self.nb

    def tearDown(self):
        self.na.stop()
        self.nb.stop()
        self._kdf.stop()
        self._tmp.cleanup()

    def call(self, api, path, body=None):
        return api.handle(path, body or {})

    def block_a(self):
        st, r = self.call(self.wa, "/api/block", {"node_password": "nodepass1"})
        self.assertEqual(st, 200, r)

    def test_join_sync_and_relay(self):
        self.call(self.wa, "/api/token/create", {"symbol": "PUNKT", "name": "P", "supply": 100, "wallet_password": "walletpass1"})
        self.block_a()
        st, r = self.call(self.wb, "/api/join", {"peer": self.addr_a, "wallet_password": "walletpass2"})
        self.assertEqual(st, 200, r)
        self.assertEqual(r["genesis"], self.a.config()["genesis_hash"])     # to compare out of band
        self.assertEqual(r["sync"]["received"], 1)                           # block 1 after genesis
        self.assertEqual(len(r["words"].split()), 24)
        self.assertEqual(self.call(self.wb, "/api/join/confirm")[0], 200)     # genesis compared: writes unlocked
        # B is a follower: it cannot produce blocks
        st, err = self.call(self.wb, "/api/block", {"node_password": "x"})
        self.assertEqual(st, 400)
        self.assertIn("Nur der Ersteller", err["error"])
        # A pays B; B learns about it after A produces a block
        to_b = self.call(self.wb, "/api/token/receive", {"wallet_password": "walletpass2"})[1]["address"]
        self.call(self.wa, "/api/token/send", {"symbol": "PUNKT", "to": to_b, "amount": 40, "wallet_password": "walletpass1"})
        self.block_a()
        self.call(self.wb, "/api/net/sync")
        bal = self.call(self.wb, "/api/token/balances", {"wallet_password": "walletpass2"})[1]["tokens"]
        self.assertEqual(bal[0]["confirmed"], 40)
        # B sends back; the transaction travels to A on the next sync and A includes it
        to_a = self.call(self.wa, "/api/token/receive", {"wallet_password": "walletpass1"})[1]["address"]
        self.call(self.wb, "/api/token/send", {"symbol": "PUNKT", "to": to_a, "amount": 15, "wallet_password": "walletpass2"})
        with mock.patch.object(relay, "RELAY_DELAY", (0, 0)):  # the background relay may run the round itself
            self.call(self.wb, "/api/net/sync")  # pulls only and wakes the relay
            self.nb.relay.relay_once(delay=0)
        self.assertEqual(self.nb.status()["peers"][0]["sent"], 1)
        self.block_a()
        self.call(self.wb, "/api/net/sync")
        bal = self.call(self.wb, "/api/token/balances", {"wallet_password": "walletpass2"})[1]["tokens"]
        self.assertEqual((bal[0]["confirmed"], bal[0]["pending"]), (25, 25))
        for dd in (self.a, self.b):
            s = SQLiteStorage(dd.db)
            self.assertTrue(Blockchain(s).validate_chain(dd.config()["genesis_hash"])["ok"])
            self.assertEqual(s.height(), 3)
            s.close()

    def test_rejects_other_chain_and_tampered_blocks(self):
        self.call(self.wb, "/api/join", {"peer": self.addr_a, "wallet_password": "walletpass2"})
        # a different chain under the same address
        other = node.DataDir(Path(self._tmp.name) / "c")
        node.initialize(other, "nodepass1", "walletpass1")
        srv = p2p.make_p2p_server(other, threading.Lock())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with self.assertRaisesRegex(p2p.PeerError, "andere Blockchain"):
            p2p.sync(self.b, self.wb.lock, p2p.Peer(f"127.0.0.1:{srv.server_address[1]}"))
        srv.shutdown()
        srv.server_close()
        # A's database is tampered: block 1 claims a transaction that was never signed that way
        self.call(self.wa, "/api/tx", {"text": "echt", "wallet_password": "walletpass1"})
        self.block_a()
        s = SQLiteStorage(self.a.db)
        b1 = s.get_block(1)
        b1["txs"][0]["payload"]["text"] = "gefälscht"
        from privchain.serialize import canonical
        s.db.execute("UPDATE blocks SET raw=? WHERE height=1", (canonical(b1).decode(),))
        s.db.commit()
        s.close()
        with self.assertRaisesRegex(p2p.PeerError, "ungültigen Block"):
            p2p.sync(self.b, self.wb.lock, p2p.Peer(self.addr_a))
        s = SQLiteStorage(self.b.db)
        self.assertEqual(s.height(), 0)                     # nothing was taken over
        s.close()

    def test_join_cancel_keeps_files(self):
        self.call(self.wb, "/api/join", {"peer": self.addr_a, "wallet_password": "walletpass2"})
        self.assertEqual(self.call(self.wa, "/api/join/cancel")[0], 409)          # the creator cannot cancel
        self.assertEqual(self.call(self.wb, "/api/join/cancel")[0], 200)
        self.assertFalse(self.b.initialized)
        self.assertEqual(len(list(self.b.root.glob("*.rejected-*"))), 3)          # set aside, not deleted
        st, r = self.call(self.wb, "/api/join", {"peer": self.addr_a, "wallet_password": "walletpass2"})
        self.assertEqual(st, 200, r)                                              # can join again

    def test_peer_management_and_server_limits(self):
        self.call(self.wb, "/api/join", {"peer": self.addr_a, "wallet_password": "walletpass2"})
        self.assertEqual(self.call(self.wa, "/api/net/peer", {"add": self.addr_a})[0], 400)          # own address
        self.assertEqual(self.call(self.wa, "/api/net/peer", {"add": "evil.example:80"})[0], 400)
        st = self.call(self.wa, "/api/net/peer", {"add": "d" * 56 + ".onion"})[1]
        self.assertEqual([p["address"] for p in st["peers"]], ["d" * 56 + ".onion"])
        st = self.call(self.wa, "/api/net/peer", {"remove": "d" * 56 + ".onion"})[1]
        self.assertEqual(st["peers"], [])
        host, port = "127.0.0.1", int(self.addr_a.split(":")[1])

        def post(body, ctype="application/json"):
            c = http.client.HTTPConnection(host, port, timeout=5)
            c.request("POST", "/p2p/tx", body=body, headers={"Content-Type": ctype})
            r = c.getresponse()
            r.read()
            c.close()
            return r.status

        self.assertEqual(post(b"{}", "text/plain"), 415)
        self.assertEqual(post(b"x" * (p2p.MAX_TX_BODY + 1)), 413)
        self.assertEqual(post(b'{"id": "nonsense"}'), 400)
        good = txm.create(crypto.SigningKey(), "data", {"text": "hallo"})
        self.assertEqual(post(json.dumps(good).encode()), 200)
        with mock.patch.object(p2p, "MAX_MEMPOOL", 0):
            self.assertEqual(post(json.dumps(txm.create(crypto.SigningKey(), "data", {"text": "x"})).encode()), 503)


@unittest.skipUnless(__import__("os").environ.get("PRIVCHAIN_TOR_TESTS"), "set PRIVCHAIN_TOR_TESTS=1 (CI does)")
class RealTorTest(unittest.TestCase):
    """Two nodes on one machine, connected through the real Tor network via onion services."""

    def test_join_over_tor(self):
        import time
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF):
            a, b = node.DataDir(Path(tmp) / "a"), node.DataDir(Path(tmp) / "b")
            node.initialize(a, "nodepass1", "walletpass1")
            wa, wb = WriteApi(a, Path(tmp) / "x"), WriteApi(b, Path(tmp) / "y")
            na, nb = Network(a, wa.lock), Network(b, wb.lock)
            wa.network, wb.network = na, nb
            try:
                na.start()
                nb.start()
                na.wait_ready(300)
                nb.wait_ready(300)
                self.assertTrue(na.onion.endswith(".onion"))
                deadline, last = time.time() + 300, None
                while time.time() < deadline:   # the onion descriptor needs a moment to be published
                    try:
                        nb.peer(na.onion).info()
                        break
                    except p2p.PeerError as e:
                        last = e
                        time.sleep(10)
                else:
                    self.fail(f"onion service never became reachable: {last}")
                st, r = wb.handle("/api/join", {"peer": na.onion, "wallet_password": "walletpass2"})
                self.assertEqual(st, 200, r)
                self.assertEqual(r["genesis"], a.config()["genesis_hash"])
            finally:
                na.stop()
                nb.stop()


if __name__ == "__main__":
    unittest.main()
