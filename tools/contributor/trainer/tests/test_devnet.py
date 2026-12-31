"""Export -> attempt -> exact local check on a private one-node tiny test network.

Starts a node and a loopback HyperDHT seed, so run it only inside the loopback sandbox:
  NACRE_BIN=.../target/debug/nacre NACRE_TEXT_TOKENIZER_DIR=... NACRE_TEST_SIDECAR_DEPS=... \\
  NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f .../macos-loopback-only.sb \\
  python -m unittest test_devnet
"""
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from common import run_trainer, write_data, write_plan

import devnet
import layout
from node import Node
from test_analytic import write_capacity

REQUIRED = ("NACRE_BIN", "NACRE_TEXT_TOKENIZER_DIR", "NACRE_TEST_SIDECAR_DEPS")


@unittest.skipUnless(all(os.environ.get(k) for k in REQUIRED) and os.environ.get("NACRE_TEST_OUTBOUND_SANDBOX") == "1",
                     "needs the nacre binary, tokenizer, sidecar deps and the loopback sandbox")
class Devnet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.net = devnet.Devnet()
        cls.ok = False
        cls.net.prepare()
        cls.net.seed()
        cls.net.start()
        cls.dir = tempfile.mkdtemp(prefix="trainer-devnet-")
        cls.sources, cls.heldout = write_data(cls.dir)
        client = Node(cls.net.data, nacre=cls.net.nacre, home=cls.net.home, export_root=cls.net.export)
        cls.export, status = client.export("test-parent")
        index, point = client.export_index(status)
        model, binding = layout.load_export(cls.export, index)
        if binding["point"] != point:
            raise ValueError("fixture export differs from its checked point")
        cls.limits = Path(cls.dir) / "limits.json"
        write_capacity(cls.export, cls.limits)
        cls.offline = Path(cls.dir) / "offline"
        cls.offline.mkdir(mode=0o700)
        model.save(cls.offline / "model.safetensors")

    @classmethod
    def tearDownClass(cls):
        cls.net.close(keep=os.environ.get("NACRE_TRAINER_KEEP") == "1")
        shutil.rmtree(cls.dir, ignore_errors=True)

    def plan(self, name, **fields):
        base = {"method": "gradient", "regions": ["embed_tokens.weight", "norm.weight", "lm_head.weight"],
                "data": [{"source": "markov", "weight": 1}], "budget": {"seconds": 120, "steps": 40, "memory_gb": 8},
                "hyper": {"lr": 0.01, "batch": 8, "seq_len": 64, "device": "cpu"}, "seed": 3,
                "rationale": "test"}
        base.update(fields)
        return write_plan(os.path.join(self.dir, name), **base)

    def round_trip(self, label, plan):
        out = os.path.join(self.dir, label)
        code, attempt, err, log = run_trainer("attempt", *self.net.trainer_args(), "--model-dir", str(self.offline),
                                             "--plan", plan, "--out", out, "--sources", self.sources)
        self.assertEqual(code, 0, f"{err} {log[-2000:]}")
        self.assertGreater(attempt["gain_per_token"], 0)
        code, result, err, log = run_trainer("evaluate", *self.net.trainer_args(), "--model-dir", str(self.offline),
                                             "--payload",
                                             os.path.join(out, "edit-payload.nbe"), "--heldout", self.heldout,
                                             "--seq-len", "64", "--windows", "8", "--device", "cpu",
                                             "--approve-build")
        self.assertEqual(code, 0, f"{err} {log[-2000:]}")
        verdict = result["check_local"]
        print(f"{label}: payload {attempt['bytes']} bytes, ops {attempt['ops']['counts']}, validation "
              f"{attempt['loss_before']:.4f} -> {attempt['loss_after']:.4f}, held-out "
              f"{result['heldout']['loss_before']:.4f} -> {result['heldout']['loss_after']:.4f}, "
              f"estimate D={result['gain']['estimated']} required={result['gain']['required']}, "
              f"check-local valid={verdict['valid']} in {result['exact']['seconds']:.1f}s", flush=True)
        self.assertTrue(verdict["valid"], verdict)
        self.assertEqual(result["payload"], attempt["payload"])
        self.assertGreater(result["heldout"]["gain_per_token"], 0)
        self.assertEqual(result["heldout"]["tokens"], 8 * 64)
        self.assertEqual(result["gain"]["floor"], 4295)
        return result

    def test_inspect_genesis(self):
        code, out, err, _ = run_trainer("inspect", *self.net.trainer_args(), "--model-dir", self.export,
                                       "--rules", "a" * 64, "--limits", str(self.limits))
        self.assertEqual(code, 0, err)
        self.assertEqual(out["profile"], "tiny")
        self.assertTrue(out["zero_model"])
        self.assertEqual(out["N"], 4)

    def test_gradient_replace(self):
        self.round_trip("gradient", self.plan("gradient.json"))

    def test_gradient_low_rank(self):
        hyper = {"lr": 0.01, "batch": 8, "seq_len": 64, "device": "cpu", "export": "low_rank", "rank": 4,
                 "vocab_rows": "all"}
        self.round_trip("low-rank", self.plan("low-rank.json", regions=["norm.weight", "lm_head.weight",
                                                                         "embed_tokens.weight"], hyper=hyper))

    def test_growth_from_zero(self):
        for label, structure in (
                ("widen", [{"op": "widen", "layer": 0, "to": 64}]),
                ("slot", [{"op": "allocate", "layer": 1, "slot": 12}, {"op": "enable", "layer": 1, "slot": 12}]),
                ("layer", [{"op": "add_layer"}, {"op": "clear_bypass", "index": 4}])):
            with self.subTest(label):
                hyper = {"lr": 0.01, "batch": 8, "seq_len": 64, "device": "cpu", "structure": structure}
                self.round_trip(label, self.plan(f"{label}.json", method="grow", hyper=hyper))


if __name__ == "__main__":
    unittest.main()
