"""Counted wire limits, validation fitting and checkpoint-only compact export."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import numpy as np
import torch

from common import write_plan
from test_analytic import sha, write_stream

import apply as applying
import checkpoint
import data
import edit
import fitting
import growth
import layout
import methods
import sizing
import trainer

RECIPE = {"method": "test", "optimizer": "none", "seed": bytes(32), "builder": "test"}


class Counting(unittest.TestCase):
    def test_wire_counts_include_counts_structure_slots_and_recipe(self):
        for count in (127, 128, 16383, 16384):
            with self.subTest(count=count):
                matrix = edit.Region(128, [(0, count)], 31)
                structure = [{"op": "allocate", "layer": 4, "slot": 31},
                             {"op": "enable", "layer": 4, "slot": 31}]
                replace = {"op": "replace", "region": matrix, "values": np.ones(count, dtype=np.float32)}
                recipe = RECIPE | {"settings": b"x" * count}
                wire = edit.encode_payload("add", structure + [replace], recipe)
                charges, tail = edit.measure_payload("add", structure + [replace], recipe)
                self.assertEqual(charges["payload_bytes"], len(wire))
                self.assertEqual(edit.decode_ops(wire)[-1], tail)
                self.assertEqual(edit.measure_op(replace), 1 + 22 + len(edit.varint(count)) + 4 * count)
                with self.assertRaises(edit.SizeLimit):
                    edit.measure_payload("add", structure + [replace], recipe,
                                         limits=edit.LIMITS | {"block_payload_bytes": len(wire) - 1})
        for count in (127, 128):
            ops = [{"op": "replace", "region": edit.Region(0, [(i, i + 1)]), "values": np.ones(1)}
                   for i in range(count)]
            self.assertEqual(len(edit.encode_payload("refine", ops, RECIPE)),
                             edit.measure_payload("refine", ops, RECIPE)[0]["payload_bytes"])

    def test_four_gibibytes_inclusive_with_count_only_factors(self):
        model = layout.Model(layout.Config("nacre"), {})
        ops = []
        for name in ("embed_tokens.weight", "lm_head.weight"):
            ordinal = model.ordinal(name)
            for column in range(433 + (name == "lm_head.weight")):
                rows = 89656 if column == 433 else 154880
                region = edit.Region(ordinal, [(0, rows), (column, column + 1)])
                ops.append({"op": "low_rank_add", "region": region, "rank": 8, "scale": 1.0,
                            "left": np.broadcast_to(np.float32(0), (rows, 8)),
                            "right": np.zeros((8, 1), dtype=np.float32)})
        ops.append({"op": "replace", "region": edit.Region(model.ordinal("norm.weight"), [(0, 512)]),
                    "values": np.zeros(512, dtype=np.float32)})
        settings = b"x" * (112 - len(edit.encode_recipe(RECIPE)))
        pricing = sizing.Pricing(model, model, [], edit.LIMITS, 0)
        charge, declaration, _ = pricing.measure("add", ops, RECIPE | {"settings": settings})
        self.assertEqual(charge["payload_bytes"], 4294967296)
        self.assertEqual((charge["cells"], charge["values"], charge["products"], charge["uses"],
                          charge["positions"], len(declaration)),
                         (134216248, 1073734203, 1073725888, 868, 2421, 30386))
        charge, _, _ = pricing.measure("add", ops, RECIPE | {"settings": settings[:-1]})
        self.assertEqual(charge["payload_bytes"], 4294967295)
        with self.assertRaisesRegex(edit.SizeLimit, "4294967297"):
            pricing.measure("add", ops, RECIPE | {"settings": settings + b"x"})
        panel = sizing.endpoint(model.config, 3)[0]
        self.assertEqual(2 * panel + 2421 * sizing.POSITION_WORK, 158172400838656)


    def test_field_size_counts_without_materializing_the_weights(self):
        model = layout.Model(layout.Config("nacre"), {})
        ops = []
        for name in ("embed_tokens.weight", "lm_head.weight"):
            start = 0
            ordinal = model.ordinal(name)
            for index in range(2992):
                count = 9 if index < 470 else 8
                ops.append({"op": "replace", "region": edit.Region(ordinal, [(start, start + count), (0, 512)]),
                            "values": np.broadcast_to(np.float32(0), (count, 512))})
                start += count + 1
        ops.append({"op": "replace", "region": edit.Region(model.ordinal("norm.weight"), [(0, 512)]),
                    "values": np.zeros(512, dtype=np.float32)})
        settings = b"x" * (3203 - len(edit.encode_recipe(RECIPE)))
        recipe = RECIPE | {"settings": settings}
        self.assertEqual(len(edit.encode_recipe(recipe)), 3204)  # Two-byte settings count.
        prices = dict.fromkeys(sizing.PRICE_FIELDS, 0)
        prices.update(policy=3, start=101, trial=0, slots=1, registration_slots=4, registration_bytes=16777216,
                      registration_overhead_bytes=131072, commit_bytes=9437184, commit_overhead_bytes=131072,
                      authority_bytes=131072, reveal_bytes=262144, signed_commit_bytes=131072, signed_reveal_bytes=3611,
                      header_bytes=65536, header_limit=65536, body_bytes=84672 + 283 + 3611 + 32772, body_limit=65 << 20,
                      block_limit=(65 << 20) + 65536 + (4 << 30), regular_work_remaining=720000000000000,
                      total_work_remaining=720000000000000, forward_limit=720000000000000, base_burn=1000,
                      use_burn=100, growth_burn=100000, pledge=4000000, fee_remaining=10000000,
                      spend_remaining=10000000, funds_available=10000000, free_start=100, free_trial=3,
                      producer_direct=True, pending_bytes=4194304, pending_commit_bytes=1048576,
                      growth_cells=549913472, growth_cells_per_tick=5124)
        capacity = {"prices": prices, "scales": {"score": {"coefficient": 720000000000000, "exponent": 0}}}
        pricing = sizing.Pricing(model, model, [], edit.LIMITS, 100, capacity)
        charge, _, _ = pricing.measure("add", ops, recipe)
        self.assertEqual((charge["payload_bytes"], charge["protected_bytes"], charge["values"], charge["uses"],
                          charge["burn"], charge["pledge"], charge["payload_parts"]),
                         (100145791, 100145831, 24992256, 5985, 599500, 4000000, 96))
        relay = capacity | {"prices": prices | {"producer_direct": False}}
        pricing = sizing.Pricing(model, model, [], edit.LIMITS, 100, relay)
        with self.assertRaisesRegex(edit.SizeLimit, "4157792"):
            pricing.measure("add", ops, recipe)


    def test_scaled_word_budget_is_divided_before_saturation(self):
        point = {"network": 1, "fork": 0, "block_id": "a" * 64, "height": "3"}
        binding = {"point": point, "release": "b" * 164}
        prices = dict.fromkeys(sizing.PRICE_FIELDS, 0)
        prices.update(policy=3, start=4, growth_cells=549913472, growth_cells_per_tick=5124,
                      forward_limit=720000000000000, producer_direct=True, zero_bond=True)
        for exponent in (0, 1, 100):
            maximum = (1 << 128) - 1
            ceiling, words = min(maximum, (4 << 30) << exponent), min(maximum, (1 << 30) << exponent)
            limits = edit.LIMITS | {"payload_bytes": ceiling, "block_payload_bytes": ceiling, "values": words}
            capacity = binding | {
                "version": 1, "phase": "next", "rules": "c" * 64, "limits": limits, "prices": prices,
                "one_unit_limits": edit.LIMITS,
                "scales": {"score": {"coefficient": 720000000000000, "exponent": 0},
                           "data": {"coefficient": 4 << 30, "exponent": exponent},
                           "positions": {"coefficient": 32768, "exponent": 0},
                           "registration": {"coefficient": 4, "exponent": 0}}}
            checked = sizing.checked_capacity(capacity, binding, capacity["rules"])
            self.assertEqual(sizing.effective_limits(checked["limits"], checked)["payload_bytes"], 4 << 30)
            stale = capacity | {"point": point | {"height": "4"}}
            with self.assertRaisesRegex(ValueError, "different point"):
                sizing.checked_capacity(stale, binding, capacity["rules"])
            with self.assertRaisesRegex(ValueError, "inconsistent next"):
                sizing.checked_capacity(capacity | {"limits": limits | {"values": words - 1}},
                                        binding, capacity["rules"])

    def test_pending_boundary_and_pinned_read_before_reservation(self):
        prices = {"producer_direct": False, "signed_reveal_bytes": 3611, "pending_bytes": 4194304,
                  "policy": 3, "body_bytes": 84672 + 283 + 3611 + 32772}
        cap = sizing.relay_payload_limit(prices)
        self.assertEqual(cap, 4157792)
        self.assertEqual(sizing.pending_overhead(prices) + len(edit.varint(cap)) + cap, 4194304)
        short = prices | {"body_bytes": 84672 + 283 + 3611 + 2 + 1 + 32 * 16}
        short_cap = sizing.relay_payload_limit(short)
        self.assertEqual(short_cap - cap, 32772 - (2 + 1 + 32 * 16))
        with self.assertRaisesRegex(ValueError, "DelayProof"):
            sizing.relay_payload_limit(short | {"body_bytes": short["body_bytes"] + 1})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload"
            path.write_bytes(b"xx")
            reserve = mock.Mock()
            with self.assertRaisesRegex(data.Refused, "byte limit"):
                data.read_file(path, 1, pinned=True, reserve=reserve)
            reserve.assert_not_called()
            self.assertEqual(data.read_file(path, 2, pinned=True, reserve=reserve), b"xx")
            reserve.assert_called_once_with(2)


class Fitting(unittest.TestCase):
    def small_model(self):
        config = layout.Config("tiny")
        config.V = 64
        return layout.Model.zero(config)

    def test_smaller_rank_variants_own_right_sized_factor_buffers(self):
        budget = methods.Budget({"memory_gb": 0.1}, torch.device("cpu"))
        rng = np.random.default_rng(5)
        old = np.zeros((8, 8), dtype=np.float32)
        new = rng.standard_normal((8, 8)).astype(np.float32)
        exact = {"op": "replace", "region": edit.Region(0, [(0, 8), (0, 8)]), "values": new}
        variants = fitting.shorter_factors(exact, old, [8, 4, 2, 1], budget, 0)
        self.assertEqual(max(variant["rank"] for variant in variants.values()), 2)
        for variant in variants.values():
            for side in ("left", "right"):
                array = variant[side]
                self.assertIsNone(array.base, side)
                self.assertEqual(array.nbytes, 4 * 8 * variant["rank"])

    def test_exact_delta_on_nonzero_base_and_canonical_equal_singular_values(self):
        budget = methods.Budget({"memory_gb": 0.1}, torch.device("cpu"))
        old = np.full((64, 64), 0.25, dtype=np.float32)
        new = old.copy()
        new[:32, :32] += 0.125
        new[32:, 32:] += 0.125
        region = edit.Region(0, [(0, 64), (0, 64)])
        exact = {"op": "replace", "region": region, "values": new}
        factors = fitting.shorter_factors(exact, old, [2, 1], budget, 0)
        self.assertEqual((edit.measure_op(exact), edit.measure_op(factors[2])), (16413, 1063))
        self.assertTrue(np.array_equal(applying.low_rank_result(old, factors[2]["left"], factors[2]["right"], 1), new))
        self.assertFalse(np.array_equal(applying.low_rank_result(old, factors[1]["left"], factors[1]["right"], 1), new))
        repeated = np.diag([3., 3., 1.])
        self.assertTrue(np.array_equal(fitting.thin_factors(repeated), np.eye(3)))
        second = fitting.shorter_factors(exact, old, [2, 1], budget, 0)
        self.assertEqual(edit.encode_op(second[2]), edit.encode_op(factors[2]))

    def test_fragmented_tied_rows_keep_order_and_zero_paths(self):
        parent = self.small_model()
        trained = dict(parent.tensors)
        names = layout.REGIONS
        for name in names:
            trained[name] = trained[name].clone()
        for name in sizing.VOCABULARY:
            trained[name][[1, 3, 4, 7], 0] = 1
        trained["norm.weight"].fill_(1)
        changes = fitting.changed_rows(parent, trained, lambda: None)
        frequency = np.zeros(parent.config.V, dtype=np.uint64)
        frequency[4] = 1
        mandatory, optional = fitting.priorities(parent, trained, changes, frequency, True, lambda: None)
        self.assertEqual(mandatory[names[0]].tolist(), [4])
        self.assertEqual([(n, i) for _, n, i in optional[:3]], [(names[0], row) for row in (1, 3, 7)])
        full = fitting.selected_runs(parent, trained, changes, mandatory, optional, len(optional))
        self.assertEqual([op["region"].axes[0] for name, op in full if name == names[0]],
                         [(1, 2), (3, 5), (7, 8)])
        zero = fitting.selected_runs(parent, trained, changes, mandatory, optional, 0)
        self.assertEqual({name for name, _ in zero}, set(layout.REGIONS))
        self.assertEqual(next(op["region"].axes[0] for name, op in zero if name == "norm.weight"), (0, 16))

    def test_growth_charge_and_complete_comparison(self):
        parent = self.small_model()
        parent.tensors["norm.weight"].fill_(1)
        structure = [{"op": "widen", "layer": 0, "to": 64}]
        post = applying.apply(parent, structure)
        name = "layers.0.mlp.down_proj.weight"
        trained = dict(post.tensors)
        trained[name] = torch.ones_like(trained[name])
        limits = edit.LIMITS | {"products": 0, "cells": 512}
        pricing = sizing.Pricing(parent, post, structure, limits, 0)
        budget = methods.Budget({"memory_gb": 1}, torch.device("cpu"))
        inputs = [(np.array([2, 3], dtype=np.uint32),)]
        plan = {"hyper": {"rank": 2}}
        frequency = np.zeros(parent.config.V)
        self.assertEqual(pricing.growth_charge, growth.growth_charge(growth.cells(parent), growth.cells(post)))
        self.assertEqual(pricing.footprint.structural_cells, 2208)
        with tempfile.TemporaryDirectory() as out:
            args = (parent, post, trained, structure, plan, inputs, frequency, pricing, budget,
                    torch.device("cpu"), lambda _: RECIPE)
            with mock.patch.object(fitting, "validation_total", side_effect=[2., 1.]):
                result = fitting.fit(*args, resident=0, output_dir=out)
            self.assertEqual(result.charges["growth_charge"], pricing.growth_charge)
            self.assertEqual(result.ops[0], structure[0])
            self.assertEqual(result.charges["products"], 0)
            self.assertEqual(result.retained, 8)
            self.assertEqual(result.charges["cells"], 512)
            gains = iter([1.0])
            def small_gain(*_):
                return next(gains, 1.0 - 0.25 / 2**32)

            with mock.patch.object(fitting, "validation_total", side_effect=small_gain), \
                    self.assertRaisesRegex(methods.NoGain, "no feasible encoding kept"):
                fitting.fit(*args, resident=0, output_dir=out)

            elapsed = False
            def interrupted(child, *_):
                nonlocal elapsed
                if child is parent:
                    return 2.
                elapsed = True
                return 1.

            with mock.patch.object(budget, "expired", side_effect=lambda: elapsed), \
                    mock.patch.object(fitting, "validation_total", side_effect=interrupted), \
                    self.assertRaises(methods.OutOfBudget):
                fitting.fit(*args, resident=0, output_dir=out)


class Compact(unittest.TestCase):
    def call(self, *args):
        stdout = io.StringIO()
        with mock.patch("sys.argv", ["trainer.py", *map(str, args)]), contextlib.redirect_stdout(stdout):
            trainer.main()
        return json.loads(stdout.getvalue())

    def test_moved_head_checks_old_and_proposed_accesses(self):
        config = layout.Config("tiny")
        model = layout.Model(config, {})
        origin = {"network": 1, "fork": 0, "block_id": "a" * 64, "height": "3"}
        head = origin | {"block_id": "b" * 64, "height": "4"}
        rules = "c" * 64
        before, after = {"point": origin, "rules": rules}, {"point": head, "rules": rules}
        name = "embed_tokens.weight"
        ordinal = model.ordinal(name)
        use = {"mode": "read", "tensor": name, "slot": None, "axes": [[4, 6], [0, 16]]}
        block = {"point": head, "parent": origin["block_id"], "structural": False, "uses": [use]}
        activity = {"origin": origin, "application": head, "rules": rules, "blocks": [block]}
        budget = methods.Budget({}, torch.device("cpu"))
        old = edit.Region(ordinal, [(1, 4), (0, 16)])
        proposed = edit.Region(ordinal, [(5, 6), (0, 16)])
        checked = trainer.check_activity(activity, before, after, config, model, [], [old], budget)
        with self.assertRaisesRegex(sizing.Capacity, "intersects"):
            checked([{"op": "replace", "region": proposed}])
        with self.assertRaisesRegex(sizing.Capacity, "intersects"):
            trainer.check_activity(activity, before, after, config, model, [], [proposed], budget)
        with self.assertRaisesRegex(ValueError, "unexpected region slot"):
            trainer.check_activity(activity | {"blocks": [block | {"uses": [use | {"slot": 1}]}]},
                                   before, after, config, model, [], [old], budget)


    def test_trained_three_tensor_zero_parent_reexports_with_gain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = layout.Config("tiny")
            config.V = 64
            model = layout.Model.zero(config)
            self.assertTrue(fitting.all_zero(model, lambda: None))
            main = [2, 3] * 200
            rare = [7, 11, 15, 19, 23, 27, 31, 35, 39, 43]
            tokens = (main + rare) * 10 + main
            training = write_stream(root / "train.bin", [tokens])
            held = write_stream(root / "heldout.bin", [[2, 3] * 5 + [7]] * 16)
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"heldout": {"tokens": 176, "documents": 16}}))
            held["manifest_sha256"] = sha(manifest)
            sources = root / "sources.json"
            sources.write_text(json.dumps({"version": 1, "sources": {"sample": training | {"license": "CC0-1.0"}},
                                           "heldout": held}))
            spending = {"seconds": 120, "steps": 16, "memory_gb": 1}
            plan = write_plan(root / "plan.json", method="gradient", regions=list(layout.REGIONS), data=["sample"],
                              hyper={"seq_len": 128, "batch": 1, "validation_windows": 2, "lr": 0.01,
                                     "eval_every": 4, "warmup": 0, "device": "cpu"}, budget=spending, seed=3)
            out = root / "attempt"
            with mock.patch.object(trainer, "load_model", return_value=(model, {"model_dir": "local"})), \
                    mock.patch.object(methods, "gradient_train", wraps=methods.gradient_train) as train:
                original = self.call("attempt", "--node", root, "--out", out, "--plan", plan, "--sources", sources)
                self.assertEqual(train.call_count, 1)
            raw = (out / "edit-payload.nbe").read_bytes()
            self.assertEqual(original["ops"]["counts"], {"replace": 23})
            self.assertGreater(original["gain_per_token"], 0)
            saved = original["checkpoint"]
            bfile = write_plan(root / "budget.json", **spending)
            args = ("reexport", "--node", root, "--checkpoint", saved["path"], "--checkpoint-sha256", saved["sha256"],
                    "--original-sha256", saved["original_sha256"], "--rejected-id", original["payload"],
                    "--rejected-bytes", original["bytes"], "--budget", bfile, "--seq-len", 128, "--windows", 1)
            with mock.patch.object(methods, "gradient_train", side_effect=AssertionError("trained again")):
                compact = self.call(*args, "--out", root / "compact")
                resumed = self.call(*args, "--out", root / "compact")
                self.assertEqual(resumed, compact)
                # Later activity: the saved success is not reported again, its bytes stay.
                later = write_plan(root / "activity.json", origin=None, application=None, rules=None, blocks=[])
                with self.assertRaises(SystemExit) as error, contextlib.redirect_stderr(io.StringIO()) as message:
                    self.call(*args, "--out", root / "compact", "--activity", later)
                self.assertEqual(error.exception.code, 2)
                self.assertIn("fresh applicability", message.getvalue())
                self.assertEqual(edit.payload_id((root / "compact" / "edit-payload.nbe").read_bytes()).hex(),
                                 compact["payload"])
                with self.assertRaises(SystemExit) as error, contextlib.redirect_stderr(io.StringIO()):
                    self.call(*args, "--out", root / "second")
                self.assertEqual(error.exception.code, 2)
            compact_raw = (root / "compact" / "edit-payload.nbe").read_bytes()
            self.assertEqual(compact["payload"], edit.payload_id(compact_raw).hex())
            self.assertNotEqual(compact["payload"], original["payload"])
            self.assertLess(len(compact_raw), len(raw))
            self.assertGreater(compact["gain_per_token"], 0)
            self.assertGreater(compact["heldout"]["gain_per_token"], 0)
            child = applying.apply(model, edit.decode_ops(compact_raw)[2])
            self.assertEqual(layout.tensor_state(child), set(layout.REGIONS))
            self.assertEqual((out / "edit-payload.nbe").read_bytes(), raw)
            metadata = checkpoint.descriptor(saved["path"], saved["sha256"])
            words = Path(saved["path"]) / "trained.f32"
            with words.open("r+b") as handle:
                value = handle.read(1)
                handle.seek(0)
                handle.write(bytes([value[0] ^ 1]))
            restore_budget = methods.Budget(spending, torch.device("cpu"))
            with self.assertRaisesRegex(data.Refused, "tensor digest"):
                checkpoint.restore(saved["path"], metadata, restore_budget)
