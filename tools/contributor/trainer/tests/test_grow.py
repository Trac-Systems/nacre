"""Grow coordinate maps against crates/nacre-model `Weights::grow`, and preservation.

Uses the position_losses example (see test_parity.py) on a production-shape random
model; writes about 2.5 GB per checkpoint and takes a few minutes, so it runs with
NACRE_TRAINER_PRODUCTION_PARITY=1.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import torch

from common import TRAINER  # noqa: F401
from test_parity import ORACLE, differences, oracle

import apply as applying
import layout

# (axis code, layer, size) in order; h needs H first.
STEPS = [(0, None, 768), (1, 0, 768), (1, 3, 768), (2, 1, 9), (3, 2, 128), (4, 3, 5), (5, 3, 192), (6, 3, 192),
         (7, 3, 320), (8, 3, 192), (9, 3, 5), (10, 3, 128), (1, "mtp", 768), (6, "mtp", 192)]


@unittest.skipUnless(os.path.exists(ORACLE) and os.environ.get("NACRE_TRAINER_PRODUCTION_PARITY") == "1",
                     "production-shape growth check")
class Grow(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="grow-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_maps_match_reference_and_preserve_losses(self):
        base_dir = os.path.join(self.dir, "base")
        grown_dir = os.path.join(self.dir, "grown")
        os.makedirs(base_dir)
        os.makedirs(grown_dir)
        oracle("nacre", base_dir, seed=21, tokens=2, sequences=1)  # random weights
        base_seqs = oracle("nacre", base_dir, os.path.join(base_dir, "model.safetensors"), seed=21, tokens=12,
                           sequences=1)
        flags = []
        for axis, layer, size in STEPS:
            flags += ["--grow", f"{axis}:{'-' if layer is None else layer}:{size}"]
        subprocess.run([ORACLE, "nacre", grown_dir, "--weights", os.path.join(base_dir, "model.safetensors"),
                        "--seed", "21", "--tokens", "12", "--sequences", "1"] + flags, check=True)
        with open(os.path.join(grown_dir, "losses.json")) as f:
            grown_seqs = json.load(f)["sequences"]
        # The reference growth leaves every integer loss unchanged.
        self.assertEqual(base_seqs[0]["ids"], grown_seqs[0]["ids"])
        self.assertEqual(base_seqs[0]["losses"], grown_seqs[0]["losses"])
        model = layout.Model.load_dir(base_dir, "nacre")
        os.remove(os.path.join(base_dir, "model.safetensors"))
        ops = [{"op": "grow", "axis": a, "layer": l, "to": n} for a, l, n in STEPS]
        child = applying.apply(model, ops)
        reference = layout.read_safetensors(layout.checkpoint_files(grown_dir))
        table = layout.tensor_table(child.config)
        self.assertEqual(len(table), len(reference))
        for name, shape in table:
            want = reference[layout.checkpoint_name(child.config, name)]
            self.assertEqual(list(want.shape), shape, name)
            self.assertTrue(torch.equal(child.tensors[name].view(torch.int32), want.view(torch.int32)), name)
        # The Python forward on the grown layout reproduces the reference losses as on the base layout.
        d = differences(child, grown_seqs)
        print(f"grown nacre: mean|d|={float(d.abs().mean()):.6f} max|d|={float(d.abs().max()):.6f}", flush=True)
        self.assertLessEqual(float(d.abs().mean()), 0.35)


if __name__ == "__main__":
    unittest.main()
