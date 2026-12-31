"""test_definition.py: the disposable test definition of the rehearsal.

Run with a Python that has blake3 (the rehearsal Python):
  python -I -m unittest discover -s tools/training-probe/tests
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.realpath(os.path.join(HERE, "..", "..", ".."))
TOOL = os.path.join(REPO, "tools", "training-probe", "test_definition.py")


def trace():
    with open(os.path.join(REPO, "spec", "traces", "00-genesis.json"), "rb") as handle:
        objects = json.load(handle)["objects"]
    return {o["type"]: o for o in objects if o["type"] in ("Genesis", "ParameterTable")}


class DefinitionTest(unittest.TestCase):
    def run_tool(self, *args):
        base = tempfile.mkdtemp(prefix="testdef-")
        self.addCleanup(shutil.rmtree, base, True)
        out = os.path.join(base, "d")
        done = subprocess.run([sys.executable, "-I", TOOL, "--repo", REPO, "--out", out, *args],
                              capture_output=True, text=True, cwd=tempfile.gettempdir())
        return done, out

    def read(self, out, name):
        with open(os.path.join(out, name), "rb") as handle:
            return handle.read()

    def test_unchanged_value_reproduces_the_trace(self):
        done, out = self.run_tool("7:Maturity=100")
        self.assertEqual(done.returncode, 0, done.stderr)
        pinned = trace()
        self.assertEqual(self.read(out, "genesis.nbe"), bytes.fromhex(pinned["Genesis"]["nbe"]))
        self.assertEqual(self.read(out, "parameters.nbe"), bytes.fromhex(pinned["ParameterTable"]["nbe"]))
        summary = json.loads(done.stdout)
        self.assertEqual(summary["genesis"], pinned["Genesis"]["id"])
        self.assertEqual(summary["parameters"], pinned["ParameterTable"]["id"])

    def test_rows_and_time_change_only_their_commitments(self):
        done, out = self.run_tool("--time-ms", "1790000000000", "7:Maturity=25", "6:WorkMin=512",
                                  "6:InitialWork=512")
        self.assertEqual(done.returncode, 0, done.stderr)
        pinned = trace()
        old, new = bytes.fromhex(pinned["Genesis"]["nbe"]), self.read(out, "genesis.nbe")
        self.assertEqual(len(new), len(old))
        self.assertEqual(int.from_bytes(new[10:18], "little"), 1790000000000)
        inputs = pinned["Genesis"]["inputs"]
        # Version and network, then the time, then the ten 32-byte commitments.
        self.assertEqual(new[:10], old[:10])
        fields = ["zero_model", "initial_state", "rules", "parameters", "reward_table", "pool", "guards",
                  "tokenizer"]
        at = 18
        for field in fields:
            changed = field in ("initial_state", "rules", "parameters")
            self.assertEqual(old[at:at + 32].hex(), inputs[field])
            self.assertEqual(new[at:at + 32] != old[at:at + 32], changed, field)
            at += 32
        self.assertEqual(at, len(old))
        summary = json.loads(done.stdout)
        self.assertEqual(new[18 + 3 * 32:18 + 4 * 32].hex(), summary["parameters"])
        table = self.read(out, "parameters.nbe")
        key = b"\x07\x08Maturity"
        start = table.index(key) + len(key)
        self.assertEqual(int.from_bytes(table[start:start + 16], "little"), 25)

    def test_refuses_values_outside_range_or_joint_constraints(self):
        done, out = self.run_tool("7:Maturity=5")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("outside 6..4096", done.stderr)
        self.assertFalse(os.path.lexists(out))
        done, out = self.run_tool("7:Maturity=24")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("joint parameter constraints", done.stderr)
        self.assertFalse(os.path.lexists(out))
        done, out = self.run_tool("7:NoSuchRow=1")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("no parameter 07:NoSuchRow", done.stderr)


if __name__ == "__main__":
    unittest.main()
