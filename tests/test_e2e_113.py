"""1.13 browser E2E (tools/e2e/run.js): real flows in Chromium against the real app API.
Runs only with PRIVCHAIN_E2E=1 (needs node + playwright with Chromium); screenshots go to $PRIVCHAIN_E2E_OUT."""
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

RUN_JS = Path(__file__).resolve().parents[1] / "tools" / "e2e" / "run.js"


@unittest.skipUnless(os.environ.get("PRIVCHAIN_E2E") == "1", "Browser-E2E nur mit PRIVCHAIN_E2E=1")
class E2eTest(unittest.TestCase):
    def test_run_js(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "node nicht gefunden")
        r = subprocess.run([node, str(RUN_JS)], env={**os.environ, "PYTHON": sys.executable},
                           capture_output=True, text=True, encoding="utf-8", timeout=600)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("8 Schritte ok", r.stdout)


if __name__ == "__main__":
    unittest.main()
