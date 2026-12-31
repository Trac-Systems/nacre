"""Fast trainer tests without sockets: gradients, preservation, payloads, budgets.

Run: python -m unittest discover -s tools/contributor/trainer/tests -p 'test_trainer.py'
"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import numpy as np
import torch

from common import markov_tokens, random_tiny, run_trainer, write_data, write_plan

import apply as applying
import edit
import forward
import layout
import methods
from data import Mixture


class DefaultGradientPlan(unittest.TestCase):
    def test_inspection_rotates_active_decoder_blocks_after_startup(self):
        from common import TRAINER
        import trainer

        loop = os.path.join(os.path.dirname(TRAINER), "loop")
        sys.path.insert(0, loop)
        self.addCleanup(sys.path.remove, loop)
        from contributor_loop import plan

        model = layout.Model.zero(layout.Config("tiny"))
        model.config.layers[1].bypass = True
        sources = {"sample": {}}
        caps = {"seconds": 60, "steps": 1, "memory_gb": 8}

        def selection(info, cycle):
            p = plan.default_plan(cycle, [], sources, info, caps, methods=["gradient"])
            clean = plan.validate(p, sources=sources, caps=caps, regions=plan.region_names(info))
            return set(methods.select(model, clean["regions"]))

        bootstrap = set(plan.BOOTSTRAP_REGIONS)
        self.assertEqual(selection(trainer.describe(model), 1), bootstrap)
        for name in bootstrap:
            model.tensors[name].fill_(0.01)
        info = trainer.describe(model)
        for cycle, index in enumerate((0, 2, 3), 1):
            names = selection(info, cycle)
            prefix = f"layers.{index}."
            self.assertTrue(all(name.startswith(prefix) for name in names))
            self.assertIn(prefix + "input_layernorm.weight", names)
            self.assertIn(prefix + "self_attn.o_proj.weight", names)
            self.assertIn(prefix + "post_attention_layernorm.weight", names)
            self.assertTrue(any(name.endswith(".down_proj.weight") for name in names))
            self.assertFalse(any(".experts." in name or ".indexer." in name for name in names))
        self.assertEqual(selection(info, 4), bootstrap)
        self.assertEqual(selection(info, 5), selection(info, 1))


class GradientCheck(unittest.TestCase):
    def test_autograd_matches_central_differences(self):
        """Gradients of the mean loss w.r.t. one coordinate per module family, float64, no quantization."""
        model = random_tiny(5)
        params = {k: v.double() for k, v in model.tensors.items()}
        ids = torch.from_numpy(markov_tokens(12, seed=9).astype(np.int64))[None]
        names = ["embed_tokens.weight", "lm_head.weight", "norm.weight", "layers.0.hc_attn_fn",
                 "layers.0.self_attn.q_proj.weight", "layers.0.self_attn.f_b_proj.weight",
                 "layers.0.self_attn.v_conv1d.weight", "layers.0.mlp.down_proj.weight",
                 "layers.3.self_attn.kv_b_proj.weight", "layers.3.self_attn.q_a_layernorm.weight",
                 "layers.1.mlp.shared_experts.up_proj.weight", "layers.1.hc_ffn_base"]
        for name in names:
            params[name].requires_grad_(True)
        loss = forward.token_losses(model.config, params, ids).mean()
        loss.backward()
        g = torch.Generator().manual_seed(1)
        for name in names:
            t = params[name]
            if name == "embed_tokens.weight":
                index = (int(ids[0, 3]), 2)
            else:
                index = tuple(int(torch.randint(0, d, (1,), generator=g)) for d in t.shape)
            eps = 1e-6
            with torch.no_grad():
                old = float(t[index])
                t[index] = old + eps
                up = float(forward.token_losses(model.config, params, ids).mean())
                t[index] = old - eps
                down = float(forward.token_losses(model.config, params, ids).mean())
                t[index] = old
            numeric = (up - down) / (2 * eps)
            analytic = float(t.grad[index])
            self.assertAlmostEqual(analytic, numeric, delta=1e-6 + 1e-4 * abs(numeric), msg=name)


class RowSelection(unittest.TestCase):
    def test_conflicting_matches_are_refused_in_either_order(self):
        model = layout.Model.zero(layout.Config("tiny"))
        first = {"tensor": "lm_head.weight", "rows": [2, 5]}
        second = {"tensor": "lm_head.weight", "rows": [8, 11]}
        for regions in ([first, second], [second, first], [first, "lm_head.*"], ["lm_head.*", first]):
            with self.assertRaises(methods.Refused):
                methods.select(model, regions)
        selected = methods.select(model, [first])
        self.assertEqual(selected, {"lm_head.weight": (2, 5)})
        with self.assertRaisesRegex(methods.Refused, "new capacity"):
            methods.gradient_train(model, selected, None, {}, None, None, extra_trainable=["lm_head.weight"])

    def test_gradient_preserves_rows_through_initialization_decay_and_export(self):
        model = random_tiny(2)
        name = "lm_head.weight"
        selected = methods.select(model, [{"tensor": name, "rows": [2, 5]}])
        mixture = Mixture([np.arange(256) % 8], [1], length=4, seed=7)
        device = torch.device("cpu")
        hyper = {"batch": 1, "weight_decay": 0.1, "warmup": 1}
        for zero in (False, True):
            before = model.tensors[name]
            if zero:
                before.zero_()
            trained, _ = methods.gradient_train(model, selected, mixture, hyper,
                                                methods.Budget({"steps": 1}, device), device)
            self.assertTrue(torch.equal(before[:2], trained[name][:2]))
            self.assertTrue(torch.equal(before[5:], trained[name][5:]))
            ops = methods.export_ops(model.tensors, trained, model.config, "low_rank", selection=selected)
            self.assertEqual(len(ops), 1)
            self.assertEqual(ops[0]["region"].axes[0], (2, 5))

    def test_weight_space_fits_and_exports_only_the_selected_rows(self):
        model = random_tiny(2)
        name = "lm_head.weight"
        selected = methods.select(model, [{"tensor": name, "rows": [2, 5]}])
        mixture = Mixture([np.full(256, 3, dtype=np.int64)], [1], length=4, seed=7)
        device = torch.device("cpu")
        updates = methods.weight_space(model, selected, mixture, {"rank": 2, "windows": 2},
                                       methods.Budget({}, device), device)
        ops = methods.scaled_ops(model, updates, 1.0)
        self.assertEqual(len(ops), 1)
        self.assertEqual(ops[0]["region"].axes, [(2, 5), (0, model.config.H)])
        self.assertEqual(ops[0]["left"].shape, (3, 2))
        before = model.tensors[name]
        after = applying.apply(model, ops).tensors[name]
        self.assertTrue(torch.equal(before[:2], after[:2]))
        self.assertTrue(torch.equal(before[5:], after[5:]))
        self.assertFalse(torch.equal(before[2:5], after[2:5]))


class Preservation(unittest.TestCase):
    def losses(self, model):
        ids = torch.from_numpy(markov_tokens(16, seed=4).astype(np.int64))[None]
        with torch.no_grad():
            return forward.token_losses(model.config, model.tensors, ids, quant=True)

    def test_neutral_structure_keeps_every_loss(self):
        model = random_tiny(2)
        base = self.losses(model)
        steps = [{"op": "widen", "layer": 0, "to": 64}, {"op": "widen", "layer": 1, "to": 32},
                 {"op": "allocate", "layer": 1, "slot": 12}, {"op": "allocate", "layer": "mtp", "slot": 300},
                 {"op": "add_layer"}]
        neutral, grown, trainable = methods.grow(model, [dict(s) for s in steps], 0.02, 0)
        self.assertTrue(torch.equal(self.losses(neutral), base))
        # The initialized new capacity (random gate/up, zero down) is still neutral before training.
        self.assertTrue(torch.equal(self.losses(grown), base))
        self.assertIn("layers.0.mlp.down_proj.weight", trainable)
        self.assertEqual(grown.config.N, 5)
        self.assertTrue(grown.config.layers[4].bypass)

    def test_grow_axes_initialization_keeps_every_loss(self):
        """Production-shape Grow steps with initialized new capacity leave the function unchanged."""
        config = layout.Config("nacre")
        g = torch.Generator().manual_seed(4)
        table = layout.tensor_table(config)
        # A small random model in the production layout: only a few blocks carry weights.
        tensors = {}
        for name, shape in table:
            live = not name.startswith("layers.") or name.startswith(("layers.0.", "layers.1.", "layers.3."))
            if not live or name.startswith("mtp."):
                tensors[name] = torch.zeros(shape)
            elif name.endswith("norm.weight") or name.endswith("layernorm.weight"):
                tensors[name] = 1.0 + 0.1 * torch.randn(shape, generator=g)
            elif len(shape) >= 2:
                tensors[name] = torch.randn(shape, generator=g) / shape[-1] ** 0.5
            else:
                tensors[name] = 0.1 * torch.randn(shape, generator=g)
        model = layout.Model(config, tensors)
        ids = torch.from_numpy(markov_tokens(10, seed=6).astype(np.int64))[None]
        with torch.no_grad():
            base = forward.token_losses(config, model.tensors, ids)
        steps = [{"op": "grow", "axis": 0, "layer": None, "to": 768}, {"op": "grow", "axis": 1, "layer": 0, "to": 768},
                 {"op": "grow", "axis": 2, "layer": 1, "to": 9}, {"op": "grow", "axis": 3, "layer": 1, "to": 128},
                 {"op": "grow", "axis": 4, "layer": 3, "to": 5}, {"op": "grow", "axis": 5, "layer": 3, "to": 192},
                 {"op": "grow", "axis": 6, "layer": 3, "to": 192}, {"op": "grow", "axis": 7, "layer": 3, "to": 320},
                 {"op": "grow", "axis": 8, "layer": 3, "to": 192}]
        neutral, grown, trainable = methods.grow(model, [dict(s) for s in steps], 0.05, 0)
        with torch.no_grad():
            for label, m in (("neutral", neutral), ("initialized", grown)):
                got = forward.token_losses(m.config, m.tensors, ids)
                self.assertLess(float((got - base).abs().max()), 1e-4, label)
        self.assertIn("layers.0.mlp.down_proj.weight", trainable)
        self.assertIn("layers.3.self_attn.kv_b_proj.weight", trainable)
        changed = (grown.tensors["layers.3.self_attn.kv_b_proj.weight"]
                   != neutral.tensors["layers.3.self_attn.kv_b_proj.weight"]).any()
        self.assertTrue(bool(changed))

    def test_growth_from_zero_is_applicable(self):
        model = layout.Model.zero(layout.Config("tiny"))
        steps = [{"op": "widen", "layer": 0, "to": 64}]
        neutral, grown, _ = methods.grow(model, [dict(s) for s in steps], 0.02, 0)
        trained = {k: v.clone() for k, v in grown.tensors.items()}
        trained["lm_head.weight"][5, 0] = 0.5
        ops = steps + methods.export_ops(neutral.tensors, trained, grown.config)
        edit.check_operations("add", ops)
        child = applying.apply(model, ops)
        self.assertEqual(child.config.layers[0].ff["width"], 64)
        self.assertEqual(float(child.tensors["lm_head.weight"][5, 0]), 0.5)
        self.assertTrue(torch.equal(child.tensors["layers.0.mlp.gate_proj.weight"],
                                    trained["layers.0.mlp.gate_proj.weight"]))


class Payload(unittest.TestCase):
    def test_encode_decode_and_id(self):
        model = random_tiny(1)
        table = layout.tensor_table(model.config)
        ordinal = {n: i for i, (n, _) in enumerate(table)}
        left = np.arange(6, dtype=np.float32).reshape(3, 2) / 10
        right = np.ones((2, 16), dtype=np.float32)
        ops = [{"op": "widen", "layer": 0, "to": 64},
               {"op": "replace", "region": edit.Region(ordinal["norm.weight"], [(0, 4)]), "values": np.ones(4)},
               {"op": "low_rank_add", "region": edit.Region(ordinal["lm_head.weight"], [(10, 13), (0, 16)]),
                "rank": 2, "left": left, "right": right, "scale": 0.5}]
        recipe = {"method": "trainer/test", "optimizer": "none", "settings": b"{}", "seed": bytes(32),
                  "builder": "test"}
        raw = edit.encode_payload("add", ops, recipe)
        kind, rebase, decoded, tail = edit.decode_ops(raw)
        self.assertEqual((kind, rebase, len(decoded)), ("add", False, 3))
        self.assertEqual(decoded[0], {"op": "widen", "layer": 0, "to": 64})
        self.assertEqual(tail, edit.encode_recipe(recipe))
        self.assertEqual(edit.payload_id(raw), edit.payload_id(bytes(raw)))
        child = applying.apply(model, decoded)
        s = np.zeros((3, 16))
        for k in range(2):  # spec 04 order: binary64 products and sums in increasing k
            s = s + left[:, k:k + 1].astype(np.float64) * right[k:k + 1, :].astype(np.float64)
        expect = (model.tensors["lm_head.weight"][10:13].double().numpy() + 0.5 * s).astype(np.float32)
        self.assertTrue(np.array_equal(child.tensors["lm_head.weight"][10:13].numpy(), expect))

    def test_grammar_refusals(self):
        recipe = {"method": "m", "optimizer": "o", "seed": bytes(32), "builder": "b"}
        region = edit.Region(0, [(0, 1), (0, 16)])
        with self.assertRaises(ValueError):  # growth without an ordinary write
            edit.encode_payload("add", [{"op": "widen", "layer": 0, "to": 64}], recipe)
        with self.assertRaises(ValueError):  # weights above the scorer domain
            edit.encode_payload("refine", [{"op": "replace", "region": region, "values": np.full(16, 17.0)}],
                                recipe)
        with self.assertRaises(ValueError):  # structure after an ordinary write
            edit.encode_payload("add", [{"op": "replace", "region": region, "values": np.zeros(16)},
                                        {"op": "widen", "layer": 0, "to": 64}], recipe)


class WeightSpaceSampling(unittest.TestCase):
    def test_fit_samples_all_sources_by_weight_across_batches(self):
        streams = [np.full(1024, i, dtype=np.int64) for i in range(6)]
        model = layout.Model.zero(layout.Config("tiny"))
        device = torch.device("cpu")

        def fitted_sources(weights):
            mixture = Mixture(streams, weights, length=8, seed=7)
            budget = methods.Budget({}, device)
            # Inspect the batches without fitting a projection. No hooks run on a mocked forward pass.
            with mock.patch.object(forward, "token_losses") as losses, self.assertRaises(methods.NoGain):
                methods.weight_space(model, {"lm_head.weight": None}, mixture, {"windows": 66}, budget, device)
            return [int(row[0]) for call in losses.call_args_list for row in call.args[2]]

        equal = fitted_sources([1] * 6)
        self.assertEqual(len(equal), 66)
        self.assertEqual(set(equal), set(range(6)))
        self.assertEqual(equal, fitted_sources([1] * 6))
        self.assertGreater(fitted_sources([1, 1, 1, 1, 1, 1000]).count(5), 60)


class Cli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="trainer-test-")
        cls.sources, cls.heldout = write_data(cls.dir)
        layout.Model.zero(layout.Config("tiny")).save(os.path.join(cls.dir, "model.safetensors"))
        cls.common = ["--node", "/nonexistent", "--model-dir", cls.dir]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def plan(self, name, **fields):
        base = {"method": "gradient", "regions": ["embed_tokens.weight", "norm.weight", "lm_head.weight"],
                "data": [{"source": "markov", "weight": 1}], "budget": {"seconds": 60, "steps": 30, "memory_gb": 4},
                "hyper": {"lr": 0.01, "batch": 4, "seq_len": 32, "device": "cpu"}, "seed": 1}
        base.update(fields)
        return write_plan(os.path.join(self.dir, name), **base)

    def attempt(self, plan, out):
        return run_trainer("attempt", *self.common, "--plan", plan, "--out", os.path.join(self.dir, out),
                           "--sources", self.sources)

    def test_budget_refusal(self):
        code, _, err, _ = self.attempt(self.plan("small.json", budget={"memory_gb": 0.001}), "small")
        self.assertEqual(code, 3, err)
        self.assertIn("budget", err["error"])

    def test_plan_refusals(self):
        code, _, err, _ = self.attempt(self.plan("unknown.json", schedule="cosine"), "unknown")
        self.assertEqual(code, 2)
        self.assertIn("schedule", err["error"])
        code, _, err, _ = self.attempt(self.plan("method.json", method="distill"), "method")
        self.assertEqual(code, 2)
        code, _, err, _ = self.attempt(self.plan("hyper.json", hyper={"momentum": 0.9}), "hyper")
        self.assertEqual(code, 2)

    def test_attempt_is_reproducible_on_cpu(self):
        plan = self.plan("repeat.json", budget={"seconds": 60, "steps": 8, "memory_gb": 4})
        outputs = []
        for out in ("repeat-a", "repeat-b"):
            code, result, err, _ = self.attempt(plan, out)
            self.assertEqual(code, 0, err)
            with open(os.path.join(self.dir, out, "edit-payload.nbe"), "rb") as f:
                outputs.append((result["payload"], f.read()))
        self.assertEqual(outputs[0], outputs[1])

    def test_weight_space_at_zero_finds_no_gain(self):
        plan = self.plan("ws.json", method="weight-space", regions=["lm_head.weight"],
                         hyper={"rank": 4, "windows": 4, "seq_len": 32, "device": "cpu"})
        code, _, err, _ = self.attempt(plan, "ws")
        self.assertEqual(code, 4, err)

    def test_inspection_reports_the_weight_space_budget_estimate(self):
        code, inspection, err, _ = run_trainer("inspect", *self.common)
        self.assertEqual(code, 0, err)
        costs = inspection["weight_space_memory"]
        windows, length, rank = 16, 128, 8
        activation = costs["model_bytes"] + windows * length * (costs["token_bytes"] + length * costs["position_bytes"])
        self.assertEqual(activation, methods.memory_estimate(layout.Config("tiny"), 0, windows, length))
        estimate = activation + rank * costs["rank_bytes"]
        self.assertGreater(estimate, activation)
        plan = self.plan("ws-budget.json", method="weight-space", regions=["lm_head.weight"],
                         hyper={"rank": rank, "windows": windows, "seq_len": length, "device": "cpu"},
                         budget={"memory_gb": (estimate - 1) / 1e9})
        code, _, err, _ = self.attempt(plan, "ws-budget")
        self.assertEqual(code, 3, err)
        self.assertIn("activation capture", err["error"])

    def test_gradient_then_weight_space(self):
        code, out, err, _ = self.attempt(self.plan("g.json"), "g")
        self.assertEqual(code, 0, err)
        self.assertGreater(out["gain_per_token"], 0.5)
        # Apply the first edit, then fit a least-squares head update on the trained model.
        with open(os.path.join(self.dir, "g", "edit-payload.nbe"), "rb") as f:
            raw = f.read()
        _, _, ops, _ = edit.decode_ops(raw)
        child = applying.apply(layout.Model.load_dir(self.dir, "tiny"), ops)
        trained_dir = os.path.join(self.dir, "trained")
        os.makedirs(trained_dir, exist_ok=True)
        child.save(os.path.join(trained_dir, "model.safetensors"))
        plan = self.plan("ws2.json", method="weight-space", regions=["lm_head.weight"],
                         hyper={"rank": 8, "windows": 8, "seq_len": 32, "device": "cpu", "ridge": 0.01})
        code, out, err, _ = run_trainer("attempt", "--node", "/nonexistent", "--model-dir", trained_dir,
                                        "--plan", plan, "--out", os.path.join(self.dir, "ws2"),
                                        "--sources", self.sources)
        self.assertEqual(code, 0, err)
        self.assertGreater(out["gain_per_token"], 0)
        self.assertEqual(out["ops"]["counts"], {"low_rank_add": 1})
        code, out, err, _ = run_trainer("evaluate", "--node", "/nonexistent", "--model-dir", trained_dir,
                                        "--payload", os.path.join(self.dir, "ws2", "edit-payload.nbe"),
                                        "--heldout", self.heldout, "--seq-len", "32", "--windows", "8",
                                        "--device", "cpu", "--no-exact")
        self.assertEqual(code, 0, err)
        self.assertGreater(out["heldout"]["gain_per_token"], 0)


class ValidationSplit(unittest.TestCase):
    def test_short_sources_reserve_a_disjoint_validation_window(self):
        import data

        for size, cut in ((258, 129), (1024, 895), (2561, 2432), (4096, 3891)):
            with self.subTest(size=size):
                positions = np.arange(size)
                mix = data.Mixture([positions], [1], length=128, seed=7)
                np.testing.assert_array_equal(mix.train[0], positions[:cut])
                np.testing.assert_array_equal(mix.valid[0], positions[cut:])
                np.testing.assert_array_equal(mix.seen, positions[:cut])
                self.assertLess(int(mix.batch(8).max()), cut)
                self.assertGreaterEqual(int(mix.fixed(8).min()), cut)
        with self.assertRaises(data.Refused):
            data.Mixture([np.arange(257)], [1], length=128, seed=7)


if __name__ == "__main__":
    unittest.main()
