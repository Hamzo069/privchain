"""1.13 P-CLI: clean errors with defined exit codes, cert issue/revoke, wallet words show, backup target, restore."""
import contextlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from privchain import certs, cli, crypto, notary
from tests.helpers import FAST_KDF

ENV = {cli.ENV_NODE_PW: "node-password", cli.ENV_WALLET_PW: "wallet-password"}


def _export_stub(doc, out_dir):  # I-I2 stand-in until P-INPUT is merged
    out_dir.mkdir(parents=True, exist_ok=True)
    p = out_dir / f"Zertifikat {doc['tx'][:8]}.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return [p]


class CliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.dd = self.root / "data"
        for p in (mock.patch.dict(os.environ, ENV), mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)):
            p.start()
            self.addCleanup(p.stop)
        if not hasattr(certs, "export_issued"):
            p = mock.patch.object(certs, "export_issued", _export_stub, create=True)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self._tmp.cleanup)
        out = self.ok("init")
        self.init_words = [line.split(". ", 1)[1] for line in out.splitlines() if line.strip()[:3].strip(" .").isdigit()]

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--data-dir", str(self.dd), *args])
        self.assertNotIn("Traceback", err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def ok(self, *args):
        code, out, err = self.run_cli(*args)
        self.assertEqual(code, 0, err)
        return out

    def fails(self, *args, code=1):
        c, out, err = self.run_cli(*args)
        self.assertEqual(c, code, out + err)
        self.assertTrue(err.startswith("Fehler: "), err)
        return err

    # -- errors -----------------------------------------------------------------
    def test_missing_files_exit_1_without_traceback(self):
        gone = str(self.root / "gibt-es-nicht.txt")
        for args in (("verify", gone), ("notarize", gone), ("cert", "verify", gone), ("tx", "add", "--file", gone)):
            with self.subTest(args=args):
                self.assertIn("nicht gefunden", self.fails(*args))
        with mock.patch.dict(sys.modules, {"privchain.backup": _fake_backup()}):
            self.assertIn("nicht gefunden", self.fails("restore", gone, "--yes"))

    def test_broken_database_and_bad_password_exit_1(self):
        with mock.patch.dict(os.environ, {cli.ENV_WALLET_PW: "falsch-falsch"}):
            self.fails("wallet", "list")
        (self.dd / "chain.db").write_bytes(b"kein sqlite" * 100)
        self.fails("status")

    def test_unexpected_error_exit_70_with_debug_hint(self):
        with mock.patch.object(cli, "cmd_status", side_effect=RuntimeError("kaputt")):
            c, _, err = self.run_cli("status")
            self.assertEqual(c, 70)
            self.assertIn("Interner Fehler (RuntimeError): kaputt", err)
            self.assertIn("PRIVCHAIN_DEBUG=1", err)
            with mock.patch.dict(os.environ, {"PRIVCHAIN_DEBUG": "1"}), self.assertRaises(RuntimeError):
                cli.main(["--data-dir", str(self.dd), "status"])

    def test_interrupt_130_and_usage_2(self):
        with mock.patch("getpass.getpass", side_effect=KeyboardInterrupt), mock.patch.dict(os.environ, {cli.ENV_WALLET_PW: ""}):
            self.assertEqual(self.run_cli("wallet", "list")[0], 130)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as e:
            cli.main(["gibt-es-nicht"])
        self.assertEqual(e.exception.code, 2)

    def test_exit_codes_in_help(self):
        help_text = cli.build_parser().format_help()
        for code in ("0 ", "1 ", "2 ", "3 ", "4 ", "70 ", "130 "):
            self.assertIn(f"\n  {code}", help_text)

    # -- notarize (I-I1) ----------------------------------------------------------
    def test_notarize_race_and_again(self):
        f = self.root / "doc.txt"
        f.write_text("x")
        exc = getattr(notary, "AlreadyNotarized", type("AlreadyNotarized", (Exception,), {}))
        calls = []

        def fake(chain, key, sha, salt_dir, again=False):
            calls.append(again)
            raise exc("bereits")
        with mock.patch.object(notary, "AlreadyNotarized", exc, create=True), mock.patch.object(notary, "notarize", fake):
            self.assertIn("bereits notarisiert", self.fails("notarize", str(f)))
            self.fails("notarize", str(f), "--again")
        self.assertEqual(calls, [False, True])

    # -- new commands -----------------------------------------------------------------
    def test_cert_issue_revoke_round_trip(self):
        out_dir = self.root / "out"
        out = self.ok("cert", "issue", "--issuer", "Verein", "--title", "Erste Hilfe", "--holder", "Max Muster",
                      "--out", str(out_dir))
        self.assertIn("block create", out)
        (doc_file,) = out_dir.glob("*.json")
        tx = json.loads(doc_file.read_text(encoding="utf-8"))["tx"]
        self.ok("block", "create")
        self.ok("cert", "verify", str(doc_file))
        self.ok("cert", "revoke", tx)
        self.ok("block", "create")
        self.assertEqual(self.run_cli("cert", "verify", str(doc_file))[0], 4)
        self.fails("cert", "issue", "--issuer", " ", "--title", "T", "--holder", "H", "--out", str(out_dir))

    def test_wallet_words_show_needs_both_passwords(self):
        out = self.ok("wallet", "words", "show")
        self.assertIn("niemandem", out)
        self.assertTrue(out.index("niemandem") < out.index(self.init_words[0]))
        self.assertEqual(out.split()[-1], self.init_words[-1])
        with mock.patch.dict(os.environ, {cli.ENV_NODE_PW: "falsch-falsch"}):
            c, out, _ = self.run_cli("wallet", "words", "show")
        self.assertEqual(c, 1)
        self.assertNotIn(self.init_words[-1], out)

    def test_backup_default_lands_in_data_dir(self):
        cwd = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, cwd)
        out = self.ok("backup")
        (b,) = (self.dd / "backups").iterdir()
        self.assertTrue((b / "chain.db").exists())
        self.assertIn("extern", out)
        self.assertFalse(list(self.root.glob("privchain-backup-*")))

    # -- restore (I-B2) -----------------------------------------------------------------
    def test_restore_prompts_and_flags(self):
        src = self.root / "bk"
        src.mkdir()
        fb = _fake_backup()
        import privchain
        with mock.patch.dict(sys.modules, {"privchain.backup": fb}), \
                mock.patch.object(privchain, "backup", fb, create=True):
            with mock.patch("builtins.input", return_value="n"):
                self.assertIn("Abgebrochen", self.fails("restore", str(src)))
            self.assertEqual(fb.calls, [])
            with mock.patch("builtins.input", return_value="j"):
                self.ok("restore", str(src))
            self.ok("restore", str(src), "--yes", "--no-onion")
            self.assertEqual(fb.calls, [True, False])            # creator backup: onion by default, opt-out works
            fb.info.update(contents=["chain.db", "user.wallet"])
            self.fails("restore", str(src), "--yes", "--onion")  # D2: onion only from a creator backup
            self.ok("restore", str(src), "--yes")
            fb.info.update(same_chain=False)                     # D6: second confirmation
            self.fails("restore", str(src), "--yes")
            with mock.patch("builtins.input", side_effect=["j", "n"]):
                self.fails("restore", str(src))
            with mock.patch("builtins.input", side_effect=["j", "j"]):
                self.ok("restore", str(src))
            self.ok("restore", str(src), "--yes", "--other-chain")
            self.assertEqual(fb.calls, [True, False, False, False, False])
            fb.info.update(ok=False, errors=["Block 3 kaputt"])
            self.assertIn("Block 3 kaputt", self.fails("restore", str(src), "--yes"))

    def test_restore_twice_real(self):
        self.ok("backup", str(self.root / "bk"))
        self.ok("restore", str(self.root / "bk"), "--yes")
        self.ok("restore", str(self.root / "bk"), "--yes")
        self.ok("validate")


def _fake_backup():
    m = types.ModuleType("privchain.backup")
    m.calls = []
    m.info = {"ok": True, "errors": [], "blocks": 2, "genesis": "ab" * 32, "same_chain": True,
              "contents": ["chain.db", "node.wallet", "user.wallet", "tor/hs"], "has_onion": True, "created": 0}

    def check(src, dd=None):
        if not Path(src).exists():
            raise FileNotFoundError(2, "No such file", str(src))
        return dict(m.info)

    def restore(dd, src, restore_onion):
        m.calls.append(restore_onion)
        return {"restored": ["chain.db"], "kept_as": ["chain.db.before-restore-x"], "blocks": 2}
    m.check, m.restore = check, restore
    return m


if __name__ == "__main__":
    unittest.main()
