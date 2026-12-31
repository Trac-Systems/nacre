"""Per-position loss parity of the PyTorch forward against the integer CPU scorer.

The oracle is crates/nacre-scorer/examples/position_losses.rs:
  cargo build --release -p nacre-scorer --example position_losses
(or set NACRE_POSITION_LOSSES to the binary). The production-shape cases
write a 2.2 GB checkpoint and take about two minutes; they run with
NACRE_TRAINER_PRODUCTION_PARITY=1.

Tolerance. The scorer quantizes every projection input to int8 per group, so a
difference of one Q16.16 unit before a projection can flip a code and move a
logit by a step of group-max/127. The forward emulates the quantizer, the
Q16.16 activation grid and the integer RMS and unit divisors; what remains is
this code-flip noise (mixing coefficients are fp32, not Q2.30), amplified by
depth on unit-scale random weights. Asserted bounds (measured in parentheses):
  tiny, one module at a time:   mean |d| <= 0.002, max |d| <= 0.03 nats (4e-4, 0.016)
  tiny, whole random model:     mean |d| <= 0.03,  max |d| <= 0.2 nats  (0.009, 0.11)
  tiny, 0.3-scale random model: mean |d| <= 0.002, max |d| <= 0.01 nats (2e-4, 0.003)
  production, one module:       mean |d| <= 0.006, max |d| <= 0.03 nats (0.0036, 0.019)
  production, whole random:     mean |d| <= 0.35,  max |d| <= 1.2 nats  (0.20, 0.99; signed mean 0.03)
Without the int8 emulation the tiny whole-model error is 7x larger (0.069 mean).
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import torch

from common import TRAINER, random_tiny

import forward
import exact
import layout

REPO = os.path.realpath(os.path.join(TRAINER, "..", "..", ".."))
ORACLE = os.environ.get("NACRE_POSITION_LOSSES") or os.path.join(
    os.environ.get("CARGO_TARGET_DIR", os.path.join(REPO, "target")), "release", "examples", "position_losses")
MODULES = {
    "head": lambda n, l: False,
    "dense": lambda n, l: l == 0 and ("hc_" in n or ".mlp." in n or "layernorm" in n),
    "kda": lambda n, l: l == 0 and ("hc_" in n or "self_attn" in n or "layernorm" in n),
    "moe": lambda n, l: l == 1 and ("hc_" in n or ".mlp." in n or "layernorm" in n),
    "mla": lambda n, l: l == 3 and ("hc_" in n or "self_attn" in n or "layernorm" in n),
}


def oracle(profile, directory, weights=None, seed=7, tokens=20, sequences=2, hidden=False):
    args = [ORACLE, profile, directory, "--seed", str(seed), "--tokens", str(tokens), "--sequences", str(sequences)]
    if weights:
        args += ["--weights", weights]
    if hidden:
        args += ["--hidden", "1"]
    subprocess.run(args, check=True)
    with open(os.path.join(directory, "losses.json")) as f:
        return json.load(f)["sequences"]


def differences(model, sequences, quant=True):
    out = []
    for seq in sequences:
        ids = torch.tensor([seq["ids"]])
        with torch.no_grad():
            got = forward.token_losses(model.config, model.tensors, ids, quant)[0].double()
        out.append(got - torch.tensor(seq["losses"], dtype=torch.float64) / 2 ** 32)
    return torch.cat(out)


def only(model, keep):
    tensors = {}
    for name, t in model.tensors.items():
        live = not name.startswith("layers.") or keep(name, int(name.split(".")[1]))
        tensors[name] = t if live else torch.zeros_like(t)
    return layout.Model(model.config, tensors)


@unittest.skipUnless(os.path.exists(ORACLE), "build the position_losses example first")
class Parity(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="parity-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def report(self, label, d):
        print(f"{label}: n={d.numel()} mean|d|={float(d.abs().mean()):.6f} max|d|={float(d.abs().max()):.6f} "
              f"mean d={float(d.mean()):+.6f}", flush=True)

    def check_model(self, profile, model, label, mean, worst, seed=7, tokens=20):
        path = os.path.join(self.dir, f"{label}.safetensors")
        model.save(path)
        d = differences(model, oracle(profile, self.dir, path, seed=seed, tokens=tokens))
        self.report(f"{profile} {label}", d)
        self.assertLessEqual(float(d.abs().mean()), mean, label)
        self.assertLessEqual(float(d.abs().max()), worst, label)
        return d

    def test_tiny_modules(self):
        model = random_tiny(7)
        for label, keep in MODULES.items():
            self.check_model("tiny", only(model, keep), label, 0.002, 0.03)

    def test_tiny_random_model(self):
        model = random_tiny(7)
        d = self.check_model("tiny", model, "whole", 0.03, 0.2)
        plain = differences(model, oracle("tiny", self.dir, os.path.join(self.dir, "whole.safetensors")), False)
        self.report("tiny whole without int8 emulation", plain)
        self.assertLess(float(d.abs().mean()), float(plain.abs().mean()))

    def test_tiny_moderate_model(self):
        self.check_model("tiny", random_tiny(8, scale=0.3), "moderate", 0.002, 0.01)

    def test_exact_tiny_hidden_and_target_losses(self):
        sequences = oracle("tiny", self.dir, seed=8, tokens=12, hidden=True)
        model = layout.Model.load_dir(self.dir, "tiny")
        scorer = exact.Scorer(model, layout.tensor_state(model))
        for sequence in sequences:
            cache, hidden, losses = {}, [], []
            for x, y in zip(sequence["ids"][:-1], sequence["ids"][1:], strict=True):
                row = scorer.hidden(x, cache)
                hidden.append(row)
                losses.append(exact.Distribution(scorer.logits(row)).loss(y))
            self.assertEqual(hidden, sequence["hidden"])
            self.assertEqual(losses, sequence["losses"])

    @unittest.skipUnless(os.environ.get("NACRE_TRAINER_PRODUCTION_PARITY") == "1", "production-shape parity")
    def test_production_random(self):
        sequences = oracle("nacre", self.dir, seed=11, tokens=16)
        model = layout.Model.load_dir(self.dir, "nacre")
        d = differences(model, sequences)
        self.report("nacre whole", d)
        self.assertLessEqual(float(d.abs().mean()), 0.35)
        self.assertLessEqual(float(d.abs().max()), 1.2)
        self.assertLessEqual(abs(float(d.mean())), 0.1)
        os.remove(os.path.join(self.dir, "model.safetensors"))
        for label in ("head", "dense", "kda", "mla"):
            self.check_model("nacre", only(model, MODULES[label]), label, 0.006, 0.03, seed=7, tokens=16)
            os.remove(os.path.join(self.dir, f"{label}.safetensors"))


class BlockInput(unittest.TestCase):
    def test_a_narrow_block_normalizes_over_every_residual_channel(self):
        # Width grew from 512 to 768; this block still reads 512 channels.
        channels = [(0, 0, 0, 0)] * 768
        channels[0] = channels[512] = (131072, 0, 0, 0)
        pre = [exact.P, 0, 0, 0]
        gains = [65536] + [0] * 511
        normalized = exact.block_input(channels, pre, gains, 512)
        self.assertEqual(len(normalized), 512)
        self.assertEqual(normalized[0], 1048192)
        self.assertEqual(normalized[1:], [0] * 511)


if __name__ == "__main__":
    unittest.main()
