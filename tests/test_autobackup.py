import tempfile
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


if __name__ == "__main__":
    unittest.main()
