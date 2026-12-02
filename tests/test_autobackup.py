import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from privchain import crypto, node
from privchain.storage import SQLiteStorage
from tests.helpers import FAST_KDF


class AutoBackupTest(unittest.TestCase):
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

    def tearDown(self):
        self.store.close()
        self._kdf.stop()
        self._tmp.cleanup()

    def run_at(self, t, force=False):
        with mock.patch.object(node, "backup_name", return_value=f"privchain-backup-20270101-{t:06d}"):
            return node.auto_backup(self.dd, self.store, force=force, now=t)

    def test_off_by_default(self):
        self.assertIsNone(self.run_at(10 ** 6))
        self.assertEqual(list(self.target.iterdir()), [])

    def test_daily_schedule_and_pruning(self):
        self.dd.update_config(auto_backup_dir=str(self.target))
        (self.target / "Urlaubsfotos").mkdir()                     # foreign folder must survive
        (self.target / "privchain-backup-notes").mkdir()           # wrong pattern must survive
        first = self.run_at(100_000)
        self.assertTrue((Path(first) / "chain.db").exists() and (Path(first) / "user.wallet").exists())
        self.assertIsNone(self.run_at(100_000 + 3600))             # less than 24 h later: nothing
        self.assertIsNotNone(self.run_at(100_000 + 3600, force=True))
        for i in range(12):
            self.assertIsNotNone(self.run_at(200_000 + i * node.AUTO_BACKUP_INTERVAL))
        ours = [p for p in self.target.iterdir() if node.BACKUP_NAME.match(p.name)]
        self.assertEqual(len(ours), node.AUTO_BACKUP_KEEP)
        self.assertTrue((self.target / "Urlaubsfotos").exists() and (self.target / "privchain-backup-notes").exists())
        self.assertEqual(self.dd.config()["last_auto_backup"], 200_000 + 11 * node.AUTO_BACKUP_INTERVAL)

    def test_missing_target_is_recorded_and_retried(self):
        self.dd.update_config(auto_backup_dir=str(self.target / "stick-not-plugged-in"))
        self.assertIsNone(self.run_at(100_000))
        self.assertIn("nicht erreichbar", self.dd.config()["last_auto_backup_error"])
        self.assertNotIn("last_auto_backup", self.dd.config())     # will retry on the next hourly check
        (self.target / "stick-not-plugged-in").mkdir()
        self.assertIsNotNone(self.run_at(100_100))
        self.assertIsNone(self.dd.config()["last_auto_backup_error"])

    def test_same_second_unique_and_failure_leaves_no_folder(self):
        self.dd.update_config(auto_backup_dir=str(self.target))
        a, b = self.run_at(100_000, force=True), self.run_at(100_000, force=True)
        self.assertNotEqual(a, b)
        self.assertTrue(node.BACKUP_NAME.match(Path(b).name))
        with mock.patch.object(self.store, "backup", side_effect=sqlite3.OperationalError("disk I/O error")):
            self.assertIsNone(self.run_at(200_000, force=True))
        self.assertIn("disk I/O error", self.dd.config()["last_auto_backup_error"])
        self.assertEqual(sorted(p.name for p in self.target.iterdir()), sorted([Path(a).name, Path(b).name]))

    def test_corrupt_config_is_set_aside(self):
        self.dd.config_path.write_text('{"a": 1}}', encoding="utf-8")
        self.assertEqual(self.dd.config(), {})
        self.dd.update_config(a=2)
        self.assertEqual(self.dd.config(), {"a": 2})
        self.assertEqual(len(list(self.dd.root.glob("node.json.corrupt-*"))), 1)

    def test_concurrent_updates_keep_valid_json(self):
        before = self.dd.config()
        threads = [threading.Thread(target=lambda i=i: [self.dd.update_config(**{f"k{i}": j}) for j in range(50)])
                   for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(self.dd.config(), {**before, **{f"k{i}": 49 for i in range(4)}})


if __name__ == "__main__":
    unittest.main()
