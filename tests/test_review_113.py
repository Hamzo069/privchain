"""Fixes from the 1.13 final review (restore set, CLI restore/exit codes, sync guard, CLI join gate)."""
import contextlib
import io
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from privchain import backup, cli, crypto, node, p2p
from privchain.storage import SQLiteStorage
from tests.helpers import FAST_KDF


class ReviewFixes113(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        kdf.start()
        self.addCleanup(kdf.stop)
        self.dd = node.DataDir(self.tmp / "data")
        node.initialize(self.dd, "nodepass1", "walletpass1")
        (self.dd.root / "ots").mkdir()
        (self.dd.root / "ots" / "a").write_text("proof")
        store = SQLiteStorage(self.dd.db)
        try:
            self.src = node.backup(self.dd, self.tmp / "bak", store)
        finally:
            store.close()

    def cli(self, *args):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["--data-dir", str(self.dd.root), *args])
        return code, err.getvalue()

    def test_member_backup_sets_aside_old_node_key_and_folders(self):
        (self.src / node.NODE_KEY_FILE).unlink()      # a member backup: no node.wallet
        shutil.rmtree(self.src / "ots")
        backup.restore(self.dd, self.src, restore_onion=False)
        self.assertFalse(self.dd.node_key.exists())   # not a creator with a foreign signing key any more
        self.assertFalse((self.dd.root / "ots").exists())
        self.assertTrue(list(self.dd.root.glob(node.NODE_KEY_FILE + ".before-restore-*")))
        self.assertTrue(list(self.dd.root.glob("ots.before-restore-*")))

    def test_cli_restore_into_fresh_folder(self):
        self.dd = node.DataDir(self.tmp / "fresh")
        code, err = self.cli("restore", str(self.src), "--yes")
        self.assertEqual(code, 0, err)
        self.assertTrue(self.dd.db.exists())

    def test_cli_restore_error_is_exit_1(self):
        with mock.patch.object(backup, "restore", side_effect=backup.RestoreError("gesperrt")):
            code, err = self.cli("restore", str(self.src), "--yes")
        self.assertEqual(code, 1)
        self.assertIn("gesperrt", err)

    def test_sync_does_not_recreate_replaced_chain(self):
        g = self.dd.config()["genesis_hash"]
        self.dd.db.rename(self.dd.root / "gone.db")
        with self.assertRaises(p2p.PeerError):
            p2p._open_same(self.dd, g)
        self.assertFalse(self.dd.db.exists())
        (self.dd.root / "gone.db").rename(self.dd.db)
        with self.assertRaises(p2p.PeerError):
            p2p._open_same(self.dd, "00" * 32)
        p2p._open_same(self.dd, g).close()

    def test_cli_writes_refused_while_join_pending(self):
        self.dd.update_config(**{node.JOIN_PENDING: self.dd.config()["genesis_hash"]})
        code, err = self.cli("block", "create")
        self.assertEqual(code, 1)
        self.assertIn("Beitritt", err)
        self.assertEqual(self.cli("status")[0], 0)

    def test_cli_tx_add_rejects_whitespace(self):
        code, err = self.cli("tx", "add", "--text", "   ")
        self.assertEqual(code, 1)
        self.assertIn("Leerzeichen", err)


if __name__ == "__main__":
    unittest.main()
