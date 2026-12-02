"""1.8.1 fix #2: the update signing key only reaches one minimal job; actions pinned by commit SHA."""
import re
import unittest
from pathlib import Path

from privchain import updater

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
EXPECTED_PUBKEY = "1b586fa85490ff102a1707cb5ceeade5911746053d041c3f927e10fee0b36909"


def jobs(text: str) -> dict[str, str]:
    """Split a workflow into {job name: job text} without a YAML parser (top-level keys under `jobs:`)."""
    body = text.split("\njobs:", 1)[1]
    parts = re.split(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", body)
    return dict(zip(parts[1::2], parts[2::2]))


def logical_lines(text: str) -> list[str]:
    return re.sub(r"\\\n\s*", " ", text).splitlines()  # join shell line continuations


class ReleaseWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")

    def test_signing_key_only_in_one_minimal_job(self):
        with_key = {n: t for n, t in jobs(self.release).items() if "secrets.UPDATE_SIGNING_KEY" in t}
        self.assertEqual(len(with_key), 1, f"jobs referencing the key: {sorted(with_key)}")
        name, job = with_key.popitem()
        for line in logical_lines(job):
            if re.search(r"\bpip3?\s+install\b", line):
                self.assertIn("--require-hashes", line, f"job {name}: unpinned install: {line.strip()}")
        self.assertNotIn("choco", job)
        self.assertNotIn("pyinstaller", job.lower())
        self.assertNotIn("release_sign.py pin", self.release)

    def test_actions_pinned_by_commit_sha(self):
        for wf in ("release.yml", "ci.yml"):
            for ref in re.findall(r"(?m)^\s*-?\s*uses:\s*(\S+)", (WORKFLOWS / wf).read_text(encoding="utf-8")):
                with self.subTest(wf=wf, uses=ref):
                    self.assertRegex(ref, r"@[0-9a-f]{40}$")

    def test_public_key_committed(self):
        self.assertEqual(updater.UPDATE_PUBKEY, EXPECTED_PUBKEY)


if __name__ == "__main__":
    unittest.main()
