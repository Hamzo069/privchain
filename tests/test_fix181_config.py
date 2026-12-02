"""1.8.1 fix #3: node.json under concurrent writes, robust backups, Tor start failures."""
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from privchain import crypto, node
from privchain.network import Network
from privchain.storage import SQLiteStorage
from tests.helpers import FAST_KDF


class ConfigConcurrencyTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dd = node.DataDir(Path(self._tmp.name) / "data")
        self.dd.update_config(genesis_hash="g" * 64)

    def tearDown(self):
        self._tmp.cleanup()

    def test_parallel_updates_keep_every_key_and_valid_json(self):
        writers, rounds, errors, stop = 8, 40, [], threading.Event()

        def write(i):
            try:
                for r in range(rounds):
                    self.dd.update_config(**{f"k{i}": r})
            except Exception as e:  # noqa: BLE001 – collected and reported below
                errors.append(repr(e))

        def read():
            while not stop.is_set():
                try:
                    self.assertIsInstance(self.dd.config(), dict)
                except Exception as e:  # noqa: BLE001
                    errors.append(f"reader: {e!r}")

        readers = [threading.Thread(target=read) for _ in range(3)]
        ws = [threading.Thread(target=write, args=(i,)) for i in range(writers)]
        for t in readers + ws:
            t.start()
        for t in ws:
            t.join(30)
        stop.set()
        for t in readers:
            t.join(30)
        self.assertEqual(errors[:3], [])
        cfg = json.loads(self.dd.config_path.read_text(encoding="utf-8"))
        self.assertEqual({k: cfg.get(k) for k in [f"k{i}" for i in range(writers)]},
                         {f"k{i}": rounds - 1 for i in range(writers)})
        self.assertEqual(cfg["genesis_hash"], "g" * 64)

    def test_corrupt_config_does_not_crash(self):
        self.dd.config_path.write_text('{"genesis_hash": "abc", trunc', encoding="utf-8")
        self.assertEqual(self.dd.config(), {})
        self.assertTrue(list(self.dd.root.glob("node.json.corrupt-*")))


class BackupRobustnessTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.dd = node.DataDir(root / "data")
        node.initialize(self.dd, "nodepass1", "walletpass1")
        self.store = SQLiteStorage(self.dd.db)
        self.target = root / "usb"
        self.target.mkdir()
        self.dd.update_config(auto_backup_dir=str(self.target))

    def tearDown(self):
        self.store.close()
        self._kdf.stop()
        self._tmp.cleanup()

    def test_failed_sqlite_backup_is_recorded_and_leaves_nothing(self):
        with mock.patch.object(self.store, "backup", side_effect=sqlite3.OperationalError("disk I/O error")):
            self.assertIsNone(node.auto_backup(self.dd, self.store, force=True))
        self.assertIn("disk I/O error", self.dd.config().get("last_auto_backup_error") or "")
        self.assertEqual(list(self.target.iterdir()), [])                 # no half-written backup folder

    def test_two_backups_in_the_same_second(self):
        frozen = time.gmtime(1_800_000_000)
        real = time.strftime
        with mock.patch.object(node.time, "strftime", lambda fmt, t=None: real(fmt, frozen)):
            first = node.auto_backup(self.dd, self.store, force=True, now=1_800_000_000)
            second = node.auto_backup(self.dd, self.store, force=True, now=1_800_000_000)
        self.assertIsNotNone(first, self.dd.config().get("last_auto_backup_error"))
        self.assertIsNotNone(second, self.dd.config().get("last_auto_backup_error"))
        self.assertNotEqual(first, second)
        for p in (first, second):
            self.assertTrue((Path(p) / "chain.db").exists())
            self.assertRegex(Path(p).name, node.BACKUP_NAME)              # still covered by pruning


class TorStartFailureTest(unittest.TestCase):
    def test_unexecutable_tor_reports_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "tor"
            fake.write_text("not a program")
            os.chmod(fake, 0o600)
            dd = node.DataDir(Path(tmp) / "data")
            net = Network(dd, threading.Lock(), use_tor=True)
            with mock.patch.dict(os.environ, {"PRIVCHAIN_TOR": str(fake)}):
                net.start()
                try:
                    deadline = time.time() + 10
                    while net.state in ("off", "starting") and time.time() < deadline:
                        time.sleep(0.05)
                    self.assertEqual(net.state, "error")
                    self.assertTrue(net.error)
                finally:
                    net.stop()


if __name__ == "__main__":
    unittest.main()
