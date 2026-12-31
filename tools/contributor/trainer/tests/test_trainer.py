"""Fast trainer tests without sockets: gradients, preservation, payloads, budgets.

Run: python -m unittest discover -s tools/contributor/trainer/tests -p 'test_trainer.py'
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import numpy as np
import torch

from common import TRAINER, markov_tokens, random_tiny, run_trainer, write_data, write_plan

import apply as applying
import edit
import fitting
import forward
import trainer
import layout
import methods
from data import IndexedMixture


class DefaultGradientPlan(unittest.TestCase):
    def test_inspection_rotates_active_decoder_blocks_after_startup(self):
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

        history, gradient_turn = [], 0
        allowed = ["weight-space", "gradient"]
        for cycle in range(8):
            eligible = plan.round_methods(allowed, None)
            p = plan.default_plan(cycle, history, sources, info, caps, eligible, gradient_turn=gradient_turn)
            self.assertEqual(p["method"], allowed[cycle % 2])
            if p["method"] == "gradient":
                self.assertEqual(set(methods.select(model, p["regions"])), selection(info, gradient_turn))
                gradient_turn += 1
            history.append({"method": p["method"], "outcome": "no-gain"})
        self.assertEqual(gradient_turn, 4)

        for layer in model.config.layers:
            layer.bypass = True
        self.assertEqual(selection(trainer.describe(model), 1), bootstrap)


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


class WindowSums(unittest.TestCase):
    @unittest.skipUnless(torch.backends.mps.is_available(), "needs an MPS device")
    def test_per_window_loss_sums_run_on_mps_like_the_cpu(self):
        model = random_tiny(5)
        tokens = markov_tokens(40, seed=9).astype(np.int64)
        windows = [(tokens[:9],), (tokens[9:18], tokens[18:27])]
        cpu = methods.indexed_loss_sums(model.config, model.tensors, windows, "cpu", chunk=1)
        mps = methods.indexed_loss_sums(model.config, model.tensors, windows, "mps", chunk=1)
        self.assertEqual(len(mps), 2)
        for a, b in zip(cpu, mps):
            # The forward runs float64 on the CPU and float32 on MPS.
            self.assertAlmostEqual(a, b, delta=1e-2 * abs(a))


class RowSelection(unittest.TestCase):
    def test_conflicting_matches_are_refused_in_either_order(self):
        loop = os.path.join(os.path.dirname(TRAINER), "loop")
        sys.path.insert(0, loop)
        self.addCleanup(sys.path.remove, loop)
        from contributor_loop import plan, steer

        model = layout.Model.zero(layout.Config("tiny"))
        model.tensors["lm_head.weight"].fill_(0.01)
        inspection = trainer.describe(model)
        request = {"inspection": inspection, "regions": plan.region_names(inspection), "methods": ["gradient"],
                   "budget": {"caps": {"seconds": 60, "steps": 1, "memory_gb": 8}}, "sources": {"sample": {}}}
        first = {"tensor": "lm_head.weight", "rows": [2, 5]}
        second = {"tensor": "lm_head.weight", "rows": [8, 11]}
        for regions in ([first, second], [second, first], [first, "lm_head.*"], ["lm_head.*", first]):
            answer = {"plan": {"method": "gradient", "regions": regions, "data": [{"source": "sample", "weight": 1}]}}
            with self.assertRaisesRegex(plan.PlanError, "conflicting row selections"):
                steer.check_envelope(answer, request)
            with self.assertRaises(methods.Refused):
                methods.select(model, regions)
        selected = methods.select(model, [first])
        self.assertEqual(selected, {"lm_head.weight": (2, 5)})
        with self.assertRaisesRegex(methods.Refused, "new capacity"):
            methods.gradient_train(model, selected, None, {}, None, None, extra_trainable=["lm_head.weight"])

    def test_explicit_full_row_span_allows_training_new_columns(self):
        model = random_tiny(2)
        name = "layers.0.mlp.down_proj.weight"
        _, grown, new_capacity = methods.grow(model, [{"op": "widen", "layer": 0, "to": 64}])
        self.assertIn(name, new_capacity)
        rows, columns = model.tensors[name].shape
        self.assertEqual(grown.tensors[name].shape, (rows, columns + 16))
        full = {"tensor": name, "rows": [0, rows]}
        glob = "layers.0.mlp.down_proj.*"
        for regions in ([full], [full, glob], [glob, full]):
            self.assertEqual(methods.select(grown, regions), {name: (0, rows)})
        mixture = IndexedMixture([np.arange(256) % 8], [np.array([0, 256])], [1], length=4, seed=7)
        device = torch.device("cpu")
        trained, _ = methods.gradient_train(grown, methods.select(grown, [full]), mixture, {"batch": 1},
                                            methods.Budget({"steps": 1}, device), device, new_capacity)
        self.assertFalse(torch.equal(trained[name][:, columns:], grown.tensors[name][:, columns:]))

    def test_gradient_preserves_rows_through_initialization_decay_and_export(self):
        model = random_tiny(2)
        name = "lm_head.weight"
        selected = methods.select(model, [{"tensor": name, "rows": [2, 5]}])
        mixture = IndexedMixture([np.arange(256) % 8], [np.array([0, 256])], [1], length=4, seed=7)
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
            changes = fitting.changed_rows(model, trained, lambda: None)
            _, optional = fitting.priorities(model, trained, changes, np.zeros(model.config.V), False, lambda: None)
            (tensor, op), = fitting.selected_runs(model, trained, changes, {}, optional, len(optional))
            self.assertEqual(tensor, name)
            self.assertEqual(op["region"].axes[0], (2, 5))
            budget = methods.Budget({}, device)
            factors = fitting.shorter_factors(op, before[2:5].numpy(), [1], budget, 0)
            self.assertEqual(factors[1]["region"].axes[0], (2, 5))

    def test_seen_vocabulary_rows_intersect_the_requested_span(self):
        model = random_tiny(2)
        names = ("embed_tokens.weight", "lm_head.weight")
        regions = [{"tensor": name, "rows": [2, 6]} for name in names]
        selected = methods.select(model, regions)
        tokens = np.arange(200) % 4 + 1
        tokens[-10:] = 5  # Only the validation reserve contains token 5.
        device = torch.device("cpu")
        for mode, expected in (("seen", [2, 3, 4]), ("all", [2, 3, 4, 5])):
            with self.subTest(vocab_rows=mode):
                mixture = IndexedMixture([tokens], [np.array([0, len(tokens)])], [1], length=8, seed=7)
                hyper = {"batch": 1, "vocab_rows": mode, "weight_decay": 0.1, "warmup": 1}
                trained, _ = methods.gradient_train(model, selected, mixture, hyper,
                                                    methods.Budget({"steps": 1}, device), device)
                for name in names:
                    changed = trained[name].view(torch.int32) != model.tensors[name].view(torch.int32)
                    self.assertEqual(torch.nonzero(changed.any(dim=1)).flatten().tolist(), expected, name)

    def test_weight_space_fits_and_exports_only_the_selected_rows(self):
        model = random_tiny(2)
        name = "lm_head.weight"
        selected = methods.select(model, [{"tensor": name, "rows": [2, 5]}])
        mixture = IndexedMixture([np.full(256, 3)], [np.array([0, 256])], [1], length=4, seed=7)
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

    def test_verified_recipe_settings_omit_the_validation_schedule(self):
        # The node's checked gradient settings accept training hyperparameters only.
        accepted = {"seq_len", "validation_windows", "batch", "rank", "warmup", "lr", "clip", "weight_decay",
                    "init_std", "quant", "device", "export", "vocab_rows", "structure"}
        hyper = {"lr": 1e-3, "batch": 4, "seq_len": 16, "export": "replace", "device": "cpu",
                 "eval_every": 10, "patience": 2, "min_delta": 0.01}
        plan = {"method": "gradient", "hyper": hyper, "regions": ["lm_head.weight"], "budget": {"steps": 4},
                "assist": [{"model": "configured/service", "request_ids": ["one"]}]}
        refs = [{"source": "a", "content_hash": "21" * 32, "license": "CC0-1.0", "weight": 1.0}]
        for flag in ({"teacher": True}, {"fetched": True}):
            settings = json.loads(trainer.recipe_for(plan, refs, "adamw", **flag)["settings"])
            self.assertLessEqual(set(settings["hyper"]), accepted - {"device"})
            self.assertEqual(settings["hyper"], {"lr": 1e-3, "batch": 4, "seq_len": 16, "export": "replace"})
        self.assertEqual(plan["hyper"]["eval_every"], 10)

    def test_model_recipe_limits_and_legacy_script_bytes(self):
        plan = {"method": "gradient"}
        script = trainer.recipe_for(plan, [], "adamw", b"legacy")
        expected = (b"\x01\x00\x10trainer/gradient\x00\x00\x05adamw\x06legacy"
                    + edit.seed_hash(0) + b"\x00\x1bnacre-contributor-trainer/1")
        self.assertEqual(edit.encode_recipe(script), expected)
        plan["assist"] = [{"model": "configured/service", "request_ids": ["later", "earlier"]}]
        refs = [{"content_hash": "21" * 32, "license": "CC0-1.0", "locator": "https://example.invalid/path"},
                {"content_hash": "43" * 32, "license": "CC-BY-4.0"}]
        recipe = trainer.recipe_for(plan, refs, "adamw", b"settings", fetched=True)
        wire = edit.encode_recipe(recipe)
        self.assertNotIn(b"https://", wire)
        for key, bound in (("data", 1), ("requests", 1), ("settings_bytes", 7), ("recipe_bytes", len(wire) - 1)):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    edit.encode_recipe(recipe, edit.LIMITS | {key: bound})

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
            indices = [np.array([0, len(stream)]) for stream in streams]
            mixture = IndexedMixture(streams, indices, weights, length=8, seed=7)
            budget = methods.Budget({}, device)
            # Inspect the batches without fitting a projection. No hooks run on a mocked forward pass.
            with mock.patch.object(forward, "token_losses") as losses, self.assertRaises(methods.NoGain):
                methods.weight_space(model, {"lm_head.weight": None}, mixture, {"windows": 66}, budget, device)
            batches = [call.args[2] for call in losses.call_args_list]
            self.assertEqual([len(batch) for batch in batches], [4] * 16 + [2])
            return [int(row[0]) for batch in batches for row in batch]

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

    def test_a_batch_over_the_budget_is_halved_until_it_fits(self):
        config = layout.Config("tiny")
        cells = sum(t.numel() for n, t in layout.Model.zero(config).tensors.items()
                    if n in ("embed_tokens.weight", "norm.weight", "lm_head.weight"))
        fits = methods.memory_estimate(config, cells, 4, 32)
        self.assertGreater(methods.memory_estimate(config, cells, 64, 32), fits)
        plan = self.plan("halved.json", budget={"seconds": 60, "steps": 8, "memory_gb": fits / 1e9},
                         hyper={"lr": 0.01, "batch": 64, "seq_len": 32, "device": "cpu"})
        code, _, err, _ = self.attempt(plan, "halved")
        self.assertEqual(code, 0, err)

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

    def test_explicit_zero_initialization_is_refused(self):
        plan = self.plan("zero-std.json", hyper={"lr": 0.01, "batch": 4, "seq_len": 32, "device": "cpu",
                                                 "init_std": 0.0})
        code, _, err, _ = self.attempt(plan, "zero-std")
        self.assertEqual(code, 2, err)
        self.assertIn("init_std", err["error"])
        self.assertFalse(os.path.exists(os.path.join(self.dir, "zero-std", "edit-payload.nbe")))

    def test_initialization_boundaries(self):
        scale = methods.DEFAULT_INIT_STD
        self.assertEqual(methods.init_scale(), scale)
        for invalid in (None, True, 0, -0.0, -0.01, float("nan"), float("inf"), 1.01, "0.02"):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(methods.Refused, "init_std"):
                    methods.initialize_zero({}, [], invalid, None)
                with self.assertRaisesRegex(methods.Refused, "init_std"):
                    methods.grow(None, [], invalid, 0)
        self.assertEqual(methods.init_scale(1), 1.0)
        self.assertEqual(methods.init_scale(1e-12), 1e-12)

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
        pairs = out["heldout"]["loss_sums"]
        self.assertEqual(len(pairs), 8)
        self.assertTrue(all(type(n) is int and n > 0 for pair in pairs for n in pair))
        self.assertAlmostEqual(sum(pair[0] for pair in pairs) / (8 * 32 * 2**32), out["heldout"]["loss_before"],
                               places=6)
        self.assertEqual(trainer.ticks(0.5), 2**31)
        self.assertEqual(trainer.ticks(2.5 / 2**32), 2)


class ValidationSplit(unittest.TestCase):
    def test_short_sources_reserve_a_disjoint_validation_window(self):
        import data

        for size, cut in ((258, 245), (1024, 972), (2561, 2432), (4096, 3891)):
            with self.subTest(size=size):
                positions = np.arange(size)
                mix = IndexedMixture([positions], [np.array([0, size])], [1], length=128, seed=7)
                self.assertEqual(mix.train_end, [cut])
                train, valid = (pools[0] for pools in mix.pools)
                np.testing.assert_array_equal(train.window(0, train.count)[0], positions[:cut])
                np.testing.assert_array_equal(valid.window(0, valid.count)[0], positions[cut:])
                np.testing.assert_array_equal(mix.seen, positions[:cut])
                self.assertLess(max(int(window[0][-1]) for window in mix.batch(8)), cut)
                for (window,) in mix.fixed(8):
                    self.assertGreaterEqual(int(window[0]), cut)
                    self.assertEqual(len(window), min(129, size - cut))
        with self.assertRaisesRegex(data.Refused, "needs 128 and 1"):
            IndexedMixture([np.arange(135)], [np.array([0, 135])], [1], length=128, seed=7)


if __name__ == "__main__":
    unittest.main()
