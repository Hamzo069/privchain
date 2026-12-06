"""Static supply-chain checks on the workflows (1.12): pinned Tor and Inno Setup, hash-pinned CI deps."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASE = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
CI = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
PIN_NAMES = ("TOR_VERSION", "TOR_SHA256", "INNO_VERSION", "INNO_SHA256")


def pin(name):
    m = re.search(rf'^\s+{name}: "([^"]*)"$', RELEASE, re.M)
    return m and m[1]


class SupplyChainTest(unittest.TestCase):
    def test_no_latest_scraping(self):
        self.assertNotIn("sort -V", RELEASE)
        self.assertNotIn('curl -fsSL "$BASE/"', RELEASE)
        self.assertNotIn("choco install", RELEASE)

    def test_pins_declared_and_used(self):
        for name in PIN_NAMES:
            self.assertIsNotNone(pin(name), name)
        self.assertIn('echo "$TOR_SHA256  $F" | sha256sum -c -', RELEASE)
        self.assertIn("--verify", RELEASE)  # PGP check stays in addition to the hash
        self.assertIn("archive.torproject.org/tor-package-archive/torbrowser", RELEASE)
        self.assertIn("-ne $env:INNO_SHA256", RELEASE)
        self.assertIn("Compiler engine version: Inno Setup $([regex]::Escape($env:INNO_VERSION))", RELEASE)
        self.assertIn("[[ \"$H\" =~ ^[0-9a-f]{64}$ ]]", RELEASE)  # fail closed while unpinned

    @unittest.skipIf(pin("TOR_SHA256") == "UNPINNED", "Tor/Inno pins not set yet – see docs/SUPPLY_CHAIN.md")
    def test_pins_are_sha256(self):
        for name in ("TOR_SHA256", "INNO_SHA256"):
            self.assertRegex(pin(name), r"^[0-9a-f]{64}$", name)
        for name in ("TOR_VERSION", "INNO_VERSION"):
            self.assertRegex(pin(name), r"^\d+\.\d+(\.\d+)*$", name)

    def test_ci_installs_hash_pinned(self):
        self.assertIn("pip install --require-hashes --no-deps -r packaging/ci-requirements.txt", CI)
        self.assertIn("pip install --no-deps --no-build-isolation -e .", CI)
        self.assertNotIn("pip install -e .", CI)
        reqs = (ROOT / "packaging/ci-requirements.txt").read_text(encoding="utf-8")
        names = re.findall(r"^([a-z0-9-]+)==\S+", reqs, re.M)
        for dep in ("cryptography", "opentimestamps", "mnemonic", "setuptools", "cffi", "pycparser",
                    "pycryptodomex", "python-bitcoinlib"):
            self.assertIn(dep, names)
        for block in re.split(r"\n(?=[a-z])", reqs.split("\n", 5)[-1]):
            if "==" in block:
                self.assertIn("--hash=sha256:", block, block.split()[0])

    def test_actions_sha_pinned(self):
        for wf in (CI, RELEASE):
            for ref in re.findall(r"uses: \S+@(\S+)", wf):
                self.assertRegex(ref, r"^[0-9a-f]{40}$")


if __name__ == "__main__":
    unittest.main()
