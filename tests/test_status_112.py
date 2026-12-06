import contextlib
import io
import os
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

import privchain
from privchain import cli, crypto
from privchain.node import DataDir
from tests.helpers import FAST_KDF


class StatusTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dd = Path(tmp.name) / "data"
        env = mock.patch.dict(os.environ, {cli.ENV_NODE_PW: "node-password", cli.ENV_WALLET_PW: "wallet-password"})
        kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        for p in (env, kdf):
            p.start()
            self.addCleanup(p.stop)
        self.assertEqual(self.run_cli("init")[0], 0)

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["--data-dir", str(self.dd), *args])
        return rc, out.getvalue()

    def net_line(self):
        rc, out = self.run_cli("status")
        self.assertEqual(rc, 0)
        self.assertNotIn("nicht implementiert", out)
        return next(line for line in out.splitlines() if line.startswith("Netzwerk"))

    def test_network_off(self):
        self.assertIn("aus · Daten nur auf diesem PC", self.net_line())

    def test_network_on_shows_peers_and_onion(self):
        DataDir(self.dd).update_config(network_enabled=True, peers=["a" * 56 + ".onion", "b" * 56 + ".onion"])
        line = self.net_line()
        self.assertIn("an (Tor", line)
        self.assertIn("2 Peers", line)
        self.assertIn("Onion-Adresse veröffentlicht", line)  # init makes this node the creator

    def test_participant_without_opt_in(self):
        dd = DataDir(self.dd)
        dd.node_key.unlink()
        dd.update_config(network_enabled=True, peers=["a" * 56 + ".onion"])
        line = self.net_line()
        self.assertIn("1 Peer ", line)
        self.assertIn("nicht veröffentlicht", line)

    def test_version(self):
        self.assertEqual(privchain.__version__, "1.13.0")
        root = Path(__file__).resolve().parent.parent
        self.assertEqual(tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"], "1.13.0")


if __name__ == "__main__":
    unittest.main()
