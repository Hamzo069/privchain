import contextlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from privchain import backup, crypto, node
from privchain.storage import SQLiteStorage
from tests.helpers import FAST_KDF


def snapshot(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


class RestoreTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.dd = node.DataDir(self.tmp / "data")
        node.initialize(self.dd, "nodepass1", "walletpass1")
        for d, content in (("ots", "proof"), ("certs", "cert"), ("notary", "salt"), ("tor/hs", "onion-key")):
            (self.dd.root / d).mkdir(parents=True)
            (self.dd.root / d / "a").write_text(content)
        self.dd.update_config(network_enabled=True, peers=["x.onion"])
        self.src = self.make_backup(self.dd, "bak")

    def tearDown(self):
        self._kdf.stop()
        self._tmp.cleanup()

    def make_backup(self, dd, name):
        store = SQLiteStorage(dd.db)
        try:
            dest = node.backup(dd, self.tmp / name, store)
        finally:
            store.close()
        if not (dest / "tor/hs").exists() and (dd.root / "tor/hs").exists():  # I-B1 (P-NET) not merged yet
            import shutil
            shutil.copytree(dd.root / "tor/hs", dest / "tor/hs")
        return dest

    def change_current(self):
        for d in ("ots", "certs", "notary", "tor/hs"):
            (self.dd.root / d / "a").write_text("new")
            (self.dd.root / d / "b").write_text("only-now")

    def test_round_trip_and_repeated_restore(self):
        rep = backup.check(self.src, self.dd)
        self.assertTrue(rep["ok"], rep["errors"])
        self.assertTrue(rep["same_chain"] and rep["creator"] and rep["has_onion"])
        expected = snapshot(self.src)
        for i in range(2):  # twice within the same second: second set of old data gets a -2 suffix
            self.change_current()
            out = backup.restore(self.dd, self.src, restore_onion=True)
            self.assertTrue(out["onion_restored"])
            now = snapshot(self.dd.root)
            for d in ("ots", "certs", "notary", "tor/hs"):
                self.assertEqual(now[f"{d}/a"], expected[f"{d}/a"])
                self.assertNotIn(f"{d}/b", now)
            self.assertEqual(now["node.wallet"], expected["node.wallet"])
            cfg = self.dd.config()
            self.assertFalse(cfg["network_enabled"])
            self.assertEqual(cfg["peers"], ["x.onion"])
            self.assertEqual(out["blocks"], 1)
        kept = sorted(p.name for p in (self.dd.root / "ots").parent.iterdir() if ".before-restore-" in p.name)
        self.assertEqual(len([k for k in kept if k.startswith("ots.")]), 2)
        self.assertEqual(len([k for k in kept if k.startswith("chain.db.")]), 2)
        old = next(p for p in (self.dd.root / "tor").iterdir() if p.name.startswith("hs.before-restore-"))
        self.assertTrue((old / "b").exists())  # old onion identity kept, never deleted
        store = SQLiteStorage(self.dd.db, readonly=True)
        store.close()

    def test_failed_validation_leaves_data_untouched(self):
        cfg = json.loads((self.src / "node.json").read_text())
        (self.src / "node.json").write_text(json.dumps({**cfg, "genesis_hash": "00" * 32}))
        before = snapshot(self.dd.root)
        self.assertFalse(backup.check(self.src, self.dd)["ok"])
        with self.assertRaisesRegex(backup.RestoreError, "Backup ungültig"):
            backup.restore(self.dd, self.src, restore_onion=True)
        self.assertEqual(snapshot(self.dd.root), before)

    def test_error_midway_rolls_back(self):
        self.change_current()
        before = snapshot(self.dd.root)
        with mock.patch.object(backup.shutil, "copytree", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(backup.RestoreError, "unverändert"):
                backup.restore(self.dd, self.src, restore_onion=True)
        self.assertEqual(snapshot(self.dd.root), before)

    def test_locked_file_fails_cleanly(self):
        before, real = snapshot(self.dd.root), Path.rename

        def rename(p, t):
            if p.name == "user.wallet":
                raise PermissionError(32, "used by another process")
            return real(p, t)
        with mock.patch.object(Path, "rename", rename):
            with self.assertRaisesRegex(backup.RestoreError, "gesperrt"):
                backup.restore(self.dd, self.src, restore_onion=True)
        self.assertEqual(snapshot(self.dd.root), before)

    def test_participant_backup_does_not_restore_onion(self):
        (self.src / "node.wallet").unlink()
        self.change_current()
        rep = backup.check(self.src, self.dd)
        self.assertTrue(rep["ok"] and rep["has_onion"] and not rep["creator"])
        out = backup.restore(self.dd, self.src, restore_onion=True)
        self.assertFalse(out["onion_restored"])
        self.assertEqual((self.dd.root / "tor/hs/a").read_text(), "new")
        self.assertEqual((self.dd.root / "ots/a").read_text(), "proof")

    def test_creator_can_skip_onion(self):
        self.change_current()
        self.assertFalse(backup.restore(self.dd, self.src, restore_onion=False)["onion_restored"])
        self.assertEqual((self.dd.root / "tor/hs/a").read_text(), "new")

    def test_foreign_genesis_reported(self):
        other = node.DataDir(self.tmp / "other")
        node.initialize(other, "nodepass1", "walletpass1")
        rep = backup.check(self.make_backup(other, "otherbak"), self.dd)
        self.assertTrue(rep["ok"], rep["errors"])
        self.assertFalse(rep["same_chain"])
        self.assertEqual(rep["genesis"], other.config()["genesis_hash"])

    def test_node_json_locked_during_restore(self):
        calls = []

        @contextlib.contextmanager
        def locked(path, timeout=10):  # local stub of I-N1 (P-NET filelock), not merged yet
            calls.append((Path(path), timeout))
            yield
        with mock.patch.object(backup, "filelock", mock.Mock(locked=locked)):
            backup.restore(self.dd, self.src, restore_onion=False)
        self.assertEqual(calls, [(self.dd.config_path, 10)])

    def test_bare_db_still_accepted(self):
        rep = backup.check(self.src / "chain.db", self.dd)
        self.assertTrue(rep["ok"], rep["errors"])
        self.assertEqual(rep["contents"], ["chain.db"])


if __name__ == "__main__":
    unittest.main()
