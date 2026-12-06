"""1.12 privacy network (A1-A5): relay one tx per circuit with delay, no endless resend, OTS one by one over Tor,
onion service only for the creator or on opt-in."""
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from privchain import anchor, cli, node, p2p, relay
from privchain.network import Network
from privchain.storage import SQLiteStorage
from privchain.tor import Tor
from tests.test_anchor import FakeCalendar, fake_calendars

ONION = "a" * 56 + ".onion"


class FakeStop:
    """Stands in for the stop event: records every wait instead of sleeping."""

    def __init__(self):
        self.waits = []

    def wait(self, seconds):
        self.waits.append(seconds)
        return False

    def is_set(self):
        return False


def fake_socks(answers, log):
    """socks5_connect replacement: records (host, port, isolation) and serves one canned HTTP answer each."""
    open_ends = []

    def connect(socks_port, host, port, timeout=None, isolation=None):
        log.append((host, port, isolation))
        a, b = socket.socketpair()
        status, body = answers.pop(0) if answers else (200, b'{"status": "accepted"}')
        b.sendall(b"HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n" % (status, len(body)) + body)
        open_ends.append(b)  # keep the server end open: the client still writes its request
        return a
    return mock.patch.object(p2p, "socks5_connect", connect)


class NodeFixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dd = node.DataDir(Path(self._tmp.name))
        self.dd.update_config(peers=[ONION])
        s = SQLiteStorage(self.dd.db)
        for i in range(3):
            s.mempool_add({"id": f"{i:064x}", "version": 1, "timestamp": int(time.time())})
        s.close()
        self.net = Network(self.dd, threading.Lock())
        self.net.socks_port = 9050

    def tearDown(self):
        self._tmp.cleanup()


class RelayTest(NodeFixture):
    def test_sync_no_longer_pushes_pending_txs(self):
        peer = mock.Mock(info=mock.Mock(return_value={"genesis": None, "height": -1, "tip": None, "protocol": 2}))
        self.assertEqual(p2p.sync(self.dd, threading.Lock(), peer)["sent"], 0)
        peer.send_tx.assert_not_called()  # 1.11 sent the whole mempool here, back to back on one circuit

    def test_each_tx_on_its_own_circuit_after_a_random_delay(self):
        log, stop = [], FakeStop()
        with fake_socks([], log):
            self.assertEqual(self.net.relay.relay_once(stop=stop), 3)
        self.assertEqual(len(log), 3)                               # one connection per tx
        self.assertEqual(len({iso for _, _, iso in log}), 3)        # distinct SOCKS credentials -> own circuit
        self.assertTrue(all(iso for _, _, iso in log))
        self.assertEqual(len(stop.waits), 3)                        # a pause before every single send
        self.assertTrue(all(relay.RELAY_DELAY[0] <= w <= relay.RELAY_DELAY[1] for w in stop.waits))
        with fake_socks([], log):
            self.assertEqual(self.net.relay.relay_once(stop=stop), 0)  # accepted -> not sent again
        self.assertEqual(len(log), 3)
        self.assertEqual(self.net.status()["peers"][0]["sent"], 3)

    def test_rejected_tx_is_not_resent_but_rate_limited_is(self):
        log = []
        final = "{\"error\": \"Ungültige Transaktion: kaputt\"}".encode()  # format error: final
        with fake_socks([(400, final), (200, b'{"status": "known"}'), (429, b'{"error": "x"}')], log):
            self.assertEqual(self.net.relay.relay_once(delay=0), 1)
        with fake_socks([], log):
            self.assertEqual(self.net.relay.relay_once(delay=0), 1)  # only the rate-limited tx again
        self.assertEqual(len(log), 4)
        with fake_socks([], log):
            self.assertEqual(self.net.relay.relay_once(delay=0), 0)
        self.assertEqual(len(log), 4)                               # the 4xx-rejected tx is never resent

    def test_v2_tx_not_sent_to_protocol_1_peer(self):
        s = SQLiteStorage(self.dd.db)
        for i in range(3):
            s.mempool_remove(f"{i:064x}")
        s.mempool_add({"id": "f" * 64, "version": 2, "timestamp": int(time.time())})
        s.close()
        log = []
        with fake_socks([(200, b'{"genesis": "g", "height": 0, "tip": "t"}')], log):  # 1.11: no "protocol"
            self.assertEqual(self.net.relay.relay_once(delay=0), 0)
        self.assertEqual(len(log), 1)                               # only the info request
        st = self.net.status()["peers"][0]
        self.assertTrue(st["outdated"])
        self.assertIn("aktualisieren", st["error"])


class OnionTest(NodeFixture):
    def run_network(self):
        made = []

        class FakeTor:
            def __init__(self, workdir, port, **kw):
                made.append(kw)

            def start(self):
                return None, 9050

            def stop(self):
                pass

        with mock.patch("privchain.network.Tor", FakeTor):
            self.net.server = mock.Mock(server_address=("127.0.0.1", 1))
            self.net._stop.set()  # leave right after Tor is up
            self.net._run()
        return made[0].get("publish", True), self.net.status().get("publish_onion")

    def test_participant_publishes_no_onion_unless_opted_in(self):
        self.assertEqual(self.run_network(), (False, False))
        self.assertNotIn("HiddenService", Tor(self.dd.root, 1, publish=False).torrc(True))
        self.dd.update_config(publish_onion=True)
        self.assertEqual(self.run_network(), (True, True))

    def test_creator_publishes(self):
        self.dd.node_key.write_text("{}")
        self.assertEqual(self.run_network(), (True, True))


class OtsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = anchor.AnchorStore(Path(self._tmp.name))
        with fake_calendars():
            for i in range(3):
                h = f"{i:064x}"
                self.store.put(h, anchor.stamp(h)[0])

    def tearDown(self):
        self._tmp.cleanup()

    def test_update_all_one_by_one_with_delay(self):
        calls, stop = [], FakeStop()

        class Recording(FakeCalendar):
            def get_timestamp(self, commitment, timeout=None):
                calls.append(len(stop.waits))
                return super().get_timestamp(commitment, timeout)

        with fake_calendars(), mock.patch.object(anchor, "_calendar", Recording):
            FakeCalendar.ready = True
            result = anchor.refresh_all(self.store, stop=stop)
        self.assertTrue(all(r["complete"] for r in result))
        self.assertEqual(len(stop.waits), 2)                         # a pause between proofs, none before the first
        self.assertTrue(all(anchor.OTS_DELAY[0] <= w <= anchor.OTS_DELAY[1] for w in stop.waits))
        self.assertEqual(calls, [0] * 3 + [1] * 3 + [2] * 3)          # proof n is asked only after pause n

    def test_update_all_goes_through_tor_on_own_circuits(self):
        log = []

        def socks(port, host, dport, timeout=None, isolation=None):
            log.append((port, host, dport, isolation))
            raise OSError("no tor in tests")

        direct = mock.Mock(side_effect=AssertionError("direct connection"))
        with mock.patch.object(p2p, "socks5_connect", socks), mock.patch.object(anchor, "_calendar", direct):
            anchor.refresh_all(self.store, socks_port=9050, delay=0)
        self.assertEqual(len(log), 9)                                # 3 proofs x 3 calendars, all via SOCKS
        self.assertEqual({(p, d) for p, _, d, _ in log}, {(9050, 443)})
        self.assertEqual(len({iso for *_, iso in log}), 9)           # each request on its own circuit

    def test_no_silent_direct_fallback_with_network_on(self):
        with tempfile.TemporaryDirectory() as d:
            dd = node.DataDir(Path(d))
            net = Network(dd, threading.Lock())
            self.assertIsNone(net.ots_socks_port())                  # network off: direct as before
            dd.update_config(network_enabled=True)
            with self.assertRaises(p2p.PeerError):
                net.ots_socks_port()                                 # on, but Tor not ready: refuse
            net.state, net.socks_port = "ready", 9050
            self.assertEqual(net.ots_socks_port(), 9050)
        with self.assertRaises(cli.CliError):
            cli.cmd_anchor_update(mock.Mock(ots=self.store.root, config=lambda: {"network_enabled": True}), None)


if __name__ == "__main__":
    unittest.main()
