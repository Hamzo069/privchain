"""1.13 P-NET: network lifecycle, node.json lock across processes, join confirmation state, onion keys in backups."""
import multiprocessing
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from privchain import crypto, filelock, network, node, p2p
from privchain.chain import ValidationError
from privchain.network import Network
from tests.helpers import FAST_KDF


def _hold_lock(path, held, release):
    with filelock.locked(Path(path)):
        held.set()
        release.wait(10)


def _write_keys(root, prefix, n):
    dd = node.DataDir(root)
    for i in range(n):
        dd.update_config(**{f"{prefix}{i}": i})


class LifecycleTest(unittest.TestCase):
    def test_fast_off_on_leaves_exactly_one_sync_loop(self):
        with tempfile.TemporaryDirectory() as tmp:
            dd = node.DataDir(tmp)
            dd.db.write_bytes(b"")  # "initialized": the loop calls sync_all
            loops = set()
            net = Network(dd, threading.Lock(), use_tor=False)

            def slow_sync(self):  # a sync round talking to a slow peer
                loops.add(threading.get_ident())
                time.sleep(0.8)  # longer than server.shutdown() inside stop()
            with mock.patch.object(network, "SYNC_INTERVAL", 0.01), mock.patch.object(Network, "sync_all", slow_sync):
                try:
                    for _ in range(2):
                        net.start()
                        time.sleep(0.03)  # loop is inside sync_all now
                        net.stop()
                        net.start()
                    net.stop()
                    go = threading.Barrier(6)  # several request threads switch the network on at once

                    def on():
                        go.wait()
                        net.start()
                    ts = [threading.Thread(target=on) for _ in range(6)]
                    for t in ts:
                        t.start()
                    for t in ts:
                        t.join()
                    time.sleep(0.2)
                    loops.clear()
                    time.sleep(1.0)  # > one sync round: every live loop shows up
                    self.assertEqual(len(loops), 1)
                finally:
                    net.stop()


class FileLockTest(unittest.TestCase):
    def test_lock_held_by_other_process_times_out(self):
        ctx = multiprocessing.get_context("spawn")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "node.json"
            held, release = ctx.Event(), ctx.Event()
            p = ctx.Process(target=_hold_lock, args=(str(path), held, release))
            p.start()
            try:
                self.assertTrue(held.wait(30))
                with self.assertRaisesRegex(OSError, "node.json ist gesperrt"):
                    with filelock.locked(path, timeout=0.3):
                        pass
            finally:
                release.set()
                p.join(10)
            with filelock.locked(path, timeout=1):  # free again
                pass

    def test_two_processes_lose_no_config_update(self):
        ctx = multiprocessing.get_context("spawn")
        with tempfile.TemporaryDirectory() as tmp:
            node.DataDir(tmp).update_config(start=True)
            ps = [ctx.Process(target=_write_keys, args=(tmp, p, 60)) for p in ("a", "b")]
            for p in ps:
                p.start()
            for p in ps:
                p.join(60)
            cfg = node.DataDir(tmp).config()
            self.assertEqual(sum(k[0] in "ab" for k in cfg), 120)

    def test_nested_config_calls_do_not_deadlock(self):
        with tempfile.TemporaryDirectory() as tmp:
            dd = node.DataDir(tmp)
            dd.update_config(a=1)
            with dd._config_locked():
                dd.update_config(b=2)
            self.assertEqual(dd.config(), {"a": 1, "b": 2})


class JoinTest(unittest.TestCase):
    GENESIS = "ab" * 32

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dd = node.DataDir(self._tmp.name)
        self.net = mock.Mock()
        self.lock = threading.Lock()
        kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        kdf.start()
        self.addCleanup(kdf.stop)

    def tearDown(self):
        self._tmp.cleanup()

    def fake_join(self, dd, peer):
        dd.db.write_bytes(b"")
        dd.update_config(genesis_hash=self.GENESIS, peers=[peer])
        return self.GENESIS

    def join(self):
        self.net.peer.side_effect = lambda a: a
        with mock.patch.object(p2p, "join", self.fake_join), mock.patch.object(p2p, "sync", return_value={}):
            return node.join(self.dd, self.lock, self.net, "127.0.0.1:1", "walletpass1")

    def test_failed_join_switches_network_off_again(self):
        self.net.wait_ready.side_effect = p2p.PeerError("network not ready: error")
        with self.assertRaises(p2p.PeerError):
            node.join(self.dd, self.lock, self.net, "127.0.0.1:1", "walletpass1")
        self.assertIs(self.dd.config()["network_enabled"], False)
        self.net.stop.assert_called_once()

    def test_failed_join_keeps_network_on_if_it_was_on(self):
        self.dd.update_config(network_enabled=True)
        self.net.wait_ready.side_effect = p2p.PeerError("x")
        with self.assertRaises(p2p.PeerError):
            node.join(self.dd, self.lock, self.net, "127.0.0.1:1", "walletpass1")
        self.assertIs(self.dd.config()["network_enabled"], True)
        self.net.stop.assert_not_called()

    def test_pending_survives_reload_until_confirmed(self):
        r = self.join()
        self.assertEqual(len(r["words"].split()), 24)
        self.assertEqual(node.DataDir(self.dd.root).join_pending, self.GENESIS)  # fresh instance = page reload
        node.join_confirm(node.DataDir(self.dd.root))
        self.assertIsNone(node.DataDir(self.dd.root).join_pending)
        with self.assertRaisesRegex(ValidationError, "Nichts abzubrechen"):
            node.join_cancel(self.dd, self.lock, self.net)
        with self.assertRaises(ValidationError):
            node.join_confirm(self.dd)
        self.assertTrue(self.dd.db.exists())

    def test_cancel_only_while_pending(self):
        with self.assertRaisesRegex(ValidationError, "Nichts abzubrechen"):
            node.join_cancel(self.dd, self.lock, self.net)
        self.join()
        node.join_cancel(node.DataDir(self.dd.root), self.lock, self.net)
        self.net.stop.assert_called()
        self.assertFalse(self.dd.db.exists())
        names = {p.name.split(".rejected-")[0] for p in self.dd.root.glob("*.rejected-*")}
        self.assertEqual(names, {node.DB_FILE, node.USER_WALLET_FILE, node.CONFIG_FILE})
        self.assertEqual(self.dd.config(), {"network_enabled": False})


class BackupOnionTest(unittest.TestCase):
    def test_backup_copies_onion_keys_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            dd = node.DataDir(Path(tmp) / "data")
            for rel in ("tor/hs/hs_ed25519_secret_key", "tor/hs/hostname", "tor/data/cached-certs", "tor/torrc"):
                (dd.root / rel).parent.mkdir(parents=True, exist_ok=True)
                (dd.root / rel).write_text(rel)
            store = mock.Mock(backup=lambda p: Path(p).write_bytes(b""))
            dest = node.backup(dd, Path(tmp) / "bk", store)
            self.assertEqual(sorted(p.name for p in (dest / "tor").rglob("*")),
                             ["hostname", "hs", "hs_ed25519_secret_key"])


if __name__ == "__main__":
    unittest.main()
