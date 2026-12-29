"""The command line: a source decision needs a person at a terminal."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LOOP = os.path.join(os.path.dirname(HERE), "loop.py")
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import sources  # noqa: E402


class CliTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="cli-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        sources.add_pending(self.root, [{"id": "wiki-en", "name": "W", "url": "u", "revision": "r",
                                         "license": "cc-by-sa-4.0", "license_evidence_url": "e", "size_bytes": 1,
                                         "origin": "starter", "provenance_note": ""}])

    def run_loop(self, *args):
        return subprocess.run([sys.executable, "-I", LOOP, *args], capture_output=True, stdin=subprocess.DEVNULL)

    def test_list_and_decide_without_a_terminal(self):
        listed = self.run_loop("sources", "list", "--contributor", self.root)
        self.assertEqual(listed.returncode, 0)
        self.assertIn(b"wiki-en", listed.stdout)
        refused = self.run_loop("sources", "decide", "--contributor", self.root, "wiki-en", "approved")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"person at a terminal", refused.stderr)
        with open(os.path.join(self.root, "sources.json")) as handle:
            self.assertEqual(json.load(handle)["sources"][0]["status"], "pending")


if __name__ == "__main__":
    unittest.main()
