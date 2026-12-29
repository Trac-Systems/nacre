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

    def teacher_config(self):
        state = os.path.join(self.root, "state")
        os.makedirs(state, mode=0o700)
        config = os.path.join(self.root, "steer.json")
        with open(config, "w") as handle:
            json.dump({"state": state, "contributor": self.root, "exchange": os.path.join(self.root, "exchange"),
                       "transport": {"local": os.path.join(self.root, "machine")}}, handle)
        prompts = os.path.join(self.root, "prompts.txt")
        with open(prompts, "w") as handle:
            handle.write("write a paragraph\n")
        return config, prompts, state

    def test_teacher_refuses_an_existing_source_id_before_any_request(self):
        config, prompts, _ = self.teacher_config()
        done = self.run_loop("teacher", "--config", config, "--prompts", prompts, "--source", "wiki-en",
                             "--out", os.path.join(self.root, "shards"))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(b"already exists", done.stderr)
        os.makedirs(os.path.join(self.root, "shards", "teacher-1"))
        done = self.run_loop("teacher", "--config", config, "--prompts", prompts, "--source", "teacher-1",
                             "--out", os.path.join(self.root, "shards"))
        self.assertIn(b"already exists", done.stderr)

    def test_teacher_sends_nothing_with_the_stop_file(self):
        config, prompts, state = self.teacher_config()
        open(os.path.join(state, "STOP"), "w").close()
        done = self.run_loop("teacher", "--config", config, "--prompts", prompts, "--source", "teacher-2",
                             "--out", os.path.join(self.root, "shards"))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(b"STOP", done.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.root, "shards", "teacher-2")))


if __name__ == "__main__":
    unittest.main()
