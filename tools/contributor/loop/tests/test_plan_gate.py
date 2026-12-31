"""Plan validation and the submission gate."""

import copy
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import gate, plan as plans  # noqa: E402

SOURCES = {"wiki-en": {}, "code-a": {"default_weight": 2}}
CAPS = {"seconds": 3600, "steps": 1000, "memory_gb": 30}
PLAN = {"method": "gradient", "regions": ["layers.0.mlp"], "data": [{"source": "wiki-en", "weight": 1}],
        "budget": {"seconds": 99999}, "hyper": {"lr": 1e-5}, "seed": 3, "rationale": "r", "assist": []}
EVALUATION = {"check_local": {"valid": True},
              "gain": {"estimated": 6000, "floor": 4295, "required": 4303, "se": 1, "passes": True},
              "heldout": {"loss_before": 3.0, "loss_after": 2.99, "tokens": 150000, "gain_per_token": 0.01}}


def check(plan, **kwargs):
    return plans.validate(plan, sources=SOURCES, caps=CAPS, regions=kwargs.pop("regions", ["layers.0.mlp", *plans.BOOTSTRAP_REGIONS]),
                          assist_models=kwargs.pop("assist_models", ("example-model-a",)), **kwargs)


class PlanTest(unittest.TestCase):
    def test_budget_is_lowered_to_the_caps(self):
        clean = check(PLAN)
        self.assertEqual(clean["budget"], {"seconds": 3600, "steps": 1000, "memory_gb": 30})

    def test_refusals(self):
        cases = [
            ("method", "rm"), ("regions", []), ("regions", ["layers.9"]), ("regions", ["a b"]),
            ("data", [{"source": "secret", "weight": 1}]), ("data", [{"source": "wiki-en", "weight": 0}]),
            ("data", [{"source": "wiki-en", "weight": 1, "path": "/etc"}]), ("hyper", {"lr": 1.0}),
            ("hyper", {"command": "x"}), ("hyper", {"lr": True}), ("seed", -1), ("seed", 2 ** 32),
            ("rationale", "x" * 5000), ("assist", [{"model": "example-model-b", "request_ids": ["a"]}]),
            ("assist", [{"model": "example-model-a", "request_ids": ["bad id!"]}]),
            ("assist", [{"model": "example-model-a", "request_ids": ["r-1\n"]}]),
        ]
        for field, value in cases:
            plan = copy.deepcopy(PLAN)
            plan[field] = value
            with self.assertRaises(plans.PlanError, msg="%s=%r" % (field, value)):
                check(plan)
        with self.assertRaises(plans.PlanError):
            check(dict(PLAN, script="import os"))

    def test_trainer_hyper_fields(self):
        gradient = {"lr": 1e-3, "batch": 8, "seq_len": 2048, "quant": True, "clip": 1.0,
                    "weight_decay": 0, "warmup": 20, "init_std": 0.02, "export": "low_rank",
                    "rank": 64, "device": "cpu", "validation_windows": 8, "vocab_rows": "seen"}
        self.assertEqual(check(dict(PLAN, hyper=gradient))["hyper"], gradient)
        weight_space = {"rank": 8, "ridge": 0.01, "windows": 16, "quant": True, "seq_len": 128,
                        "scales": [0.25, 1, 4], "device": "mps", "validation_windows": 8}
        self.assertEqual(check(dict(PLAN, method="weight-space", regions=["lm_head.weight"], hyper=weight_space))["hyper"], weight_space)
        for method, hyper in (
            ("gradient", {"seq_len": 2049}), ("gradient", {"rank": 65}), ("gradient", {"quant": 1}),
            ("gradient", {"batch_tokens": 64}), ("gradient", {"export": "low-rank-add"}),
            ("weight-space", {"lr": 1e-5}), ("weight-space", {"scales": []}),
            ("weight-space", {"scales": [True]}), ("weight-space", {"scales": [float("inf")]}),
        ):
            with self.subTest(method=method, hyper=hyper), self.assertRaises(plans.PlanError):
                check(dict(PLAN, method=method, regions=["lm_head.weight"], hyper=hyper))

    def test_early_stop_fields_are_optional_bounded_and_passed_through(self):
        for method, extra in (("gradient", {}), ("grow", {"structure": [{"op": "add_layer"}]})):
            plan = dict(PLAN, method=method, hyper=dict(extra, lr=1e-5))
            omitted = check(plan)["hyper"]
            self.assertFalse({"eval_every", "patience", "min_delta"} & set(omitted), method)
            chosen = {"eval_every": 50, "patience": 3, "min_delta": 0.001}
            self.assertEqual({key: check(dict(plan, hyper={**plan["hyper"], **chosen}))["hyper"][key]
                              for key in chosen}, chosen)
            for edge in ({"eval_every": 1}, {"eval_every": 100000}, {"patience": 1}, {"patience": 1000},
                         {"min_delta": 0}, {"min_delta": 1}, {"min_delta": 0.0}):
                self.assertEqual(check(dict(plan, hyper={**plan["hyper"], **edge}))["hyper"][next(iter(edge))],
                                 next(iter(edge.values())))
            for bad in ({"eval_every": 0}, {"eval_every": 100001}, {"eval_every": 2.0}, {"eval_every": True},
                        {"patience": 0}, {"patience": 1001}, {"patience": "3"}, {"min_delta": -0.1},
                        {"min_delta": 1.5}, {"min_delta": float("nan")}, {"min_delta": False}):
                with self.subTest(method=method, bad=bad), self.assertRaises(plans.PlanError):
                    check(dict(plan, hyper={**plan["hyper"], **bad}))
        with self.assertRaises(plans.PlanError):
            check(dict(PLAN, method="weight-space", regions=["lm_head.weight"], hyper={"patience": 3}))

    def test_omitted_early_stop_defaults_must_fit_the_deployment_bounds(self):
        grow = {"structure": [{"op": "add_layer"}]}
        for method, extra, name, rule, chosen in (("gradient", {}, "patience", ["int", 1, 2], 2),
                                                  ("grow", grow, "eval_every", ["int", 1, 10], 10),
                                                  ("grow", grow, "min_delta", ["float", 0.01, 0.5], 0.01)):
            narrow = {method: {**plans.HYPER_BOUNDS[method], name: rule}}
            plan = dict(PLAN, method=method, hyper=dict(extra, lr=1e-5))
            with self.subTest(method=method, name=name), self.assertRaisesRegex(plans.PlanError, name):
                check(copy.deepcopy(plan), bounds=narrow)
            generated = plans.bounded_default(copy.deepcopy(plan), plans.effective_bounds(narrow))
            self.assertEqual(generated["hyper"][name], chosen)
            self.assertEqual(check(generated, bounds=narrow)["hyper"][name], chosen)

    def test_initialization_and_exact_weight_space_bounds(self):
        self.assertEqual(check(PLAN)["hyper"]["init_std"], 0.02)
        for value in (None, False, 0, -0.5, 1.01, float("nan"), float("inf")):
            with self.subTest(value=value), self.assertRaises(plans.PlanError):
                check(dict(PLAN, hyper={"init_std": value}))
        for value in (1e-10, 1):
            self.assertEqual(check(dict(PLAN, hyper={"init_std": value}))["hyper"]["init_std"], value)
        analytic = dict(PLAN, method="weight-space", regions=list(plans.BOOTSTRAP_REGIONS))
        for hyper in ({"init_std": 0.02}, {"rank": 9}, {"quant": False}, {"quant": 1}, {"scales": [1, 1.0]}):
            with self.subTest(hyper=hyper), self.assertRaises(plans.PlanError):
                check(dict(analytic, hyper=hyper), zero_model=True)
        for regions in (["lm_head.weight"], [{"tensor": "lm_head.weight", "rows": [0, 1]}], ["*.weight"]):
            with self.subTest(regions=regions), self.assertRaises(plans.PlanError):
                check(dict(analytic, regions=regions), zero_model=True)
        with self.assertRaises(plans.PlanError):
            check(analytic, bounds={"weight-space": {"rank": ("int", 1, 9)}})
        with self.assertRaises(plans.PlanError):
            check(dict(PLAN, hyper={}), bounds={"gradient": {"init_std": ("float", 0.03, 1.0)}})

    def test_grow_requires_typed_structure(self):
        structure = [{"op": "widen", "layer": 0, "to": 64}, {"op": "allocate", "layer": 1, "slot": 12},
                     {"op": "enable", "layer": 1, "slot": 12}, {"op": "add_layer"},
                     {"op": "clear_bypass", "index": 4}, {"op": "grow", "axis": 0, "layer": None, "to": 8192},
                     {"op": "grow", "axis": 10, "layer": "mtp", "to": 128}]
        hyper = {"structure": structure, "quant": True, "vocab_rows": "all", "init_std": 0.02}
        self.assertEqual(check(dict(PLAN, method="grow", hyper=hyper))["hyper"], hyper)
        for value in (None, {}, [], [{"op": "add_layer"}] * (plans.MAX_STRUCTURE + 1), ["add_layer"],
                      [{"op": "add_layer", "index": 4}], [{"op": "widen", "layer": 0}],
                      [{"op": "widen", "layer": True, "to": 64}], [{"op": "clear_bypass", "index": -1}],
                      [{"op": "enable", "layer": 1, "slot": 2 ** 32}],
                      [{"op": "grow", "axis": 11, "layer": 1, "to": 64}],
                      [{"op": "grow", "axis": 0, "layer": 1, "to": 8192}],
                      [{"op": "grow", "axis": 1, "layer": None, "to": 8192}],
                      [{"op": "grow", "axis": 1, "layer": 1, "to": 257}]):
            with self.subTest(value=value), self.assertRaises(plans.PlanError):
                check(dict(PLAN, method="grow", hyper={"structure": value}))
        with self.assertRaises(plans.PlanError):
            check(dict(PLAN, method="grow", hyper={}))

    def test_region_patterns_and_row_spans(self):
        chosen = [{"tensor": "layers.*.mlp", "rows": [0, 3]}]
        self.assertEqual(check(dict(PLAN, regions=chosen))["regions"], chosen)
        with self.assertRaises(plans.PlanError):
            check(dict(PLAN, regions=[{"tensor": "layers.*.mlp", "rows": [1, 0]}]))
        with self.assertRaises(plans.PlanError):
            check(dict(PLAN, regions=["mtp.lm_head.weight"]), regions=None)

    def test_default_plan_is_valid_and_prefers_untried_methods(self):
        history = [{"method": "gradient", "outcome": "gate-failed"}] * 3
        plan = plans.default_plan(5, history, SOURCES, {"regions": [{"name": "layers.0.mlp"}]}, CAPS)
        self.assertNotEqual(plan["method"], "gradient")
        check(plan)
        landed = [{"method": "weight-space", "outcome": "landed"}] * 5 + [
            {"method": "gradient", "outcome": "gate-failed"}] * 5 + [{"method": "grow", "outcome": "no-gain"}] * 5
        self.assertEqual(plans.default_plan(1, landed, SOURCES, {}, CAPS)["method"], "weight-space")

    def test_default_gradient_rotation_requires_active_blocks_on_a_nonzero_model(self):
        def regions(info, method="gradient"):
            return plans.default_plan(1, [], SOURCES, info, CAPS, [method])["regions"]

        block = {"index": 0, "attention": "linear", "ff": "dense", "bypass": False}
        info = {"zero_model": False, "blocks": [block]}
        bootstrap = list(plans.BOOTSTRAP_REGIONS)
        self.assertNotEqual(set(regions(info)), set(bootstrap))
        self.assertEqual(regions(info, "weight-space"), bootstrap)
        self.assertEqual(regions(dict(info, regions=["norm.weight"])), ["norm.weight"])
        for other in (None, {}, {"blocks": [block]}, dict(info, zero_model=True),
                      dict(info, blocks=[dict(block, bypass=True)]), dict(info, blocks=[dict(block, index="mtp")])):
            with self.subTest(inspection=other):
                self.assertCountEqual(regions(other), bootstrap)

    def test_a_source_object_is_a_plan_error(self):
        plan = copy.deepcopy(PLAN)
        plan["data"] = [{"source": {"id": "wiki-en"}, "weight": 1}]
        with self.assertRaises(plans.PlanError):
            check(plan)

    def test_assist_keeps_every_request_id(self):
        plan = copy.deepcopy(PLAN)
        plan["assist"] = [{"model": "example-model-a",
                           "request_ids": ["r-%d" % i for i in range(70)]}]
        self.assertEqual(len(check(plan)["assist"][0]["request_ids"]), 70)

    def test_without_a_model_list_any_well_formed_model_id_is_recorded(self):
        plan = copy.deepcopy(PLAN)
        for model in ("example-model-b", "example-org/model.v2_b", "x" * 128):
            plan["assist"] = [{"model": model, "request_ids": ["r-1"]}]
            self.assertEqual(check(plan, assist_models=None)["assist"][0]["model"], model)
        # The node refuses these in models.json, so no assist can name them.
        for model in ("", "x" * 129, 7, None, "auto", "OFF", "a:tag", "a b", "model-\u00e9", "a\n"):
            plan["assist"] = [{"model": model, "request_ids": ["r-1"]}]
            with self.assertRaises(plans.PlanError, msg=repr(model)):
                check(plan, assist_models=None)

    def test_steering_choices(self):
        for value in ("auto", "off", "example-model-a", "x" * 128):
            self.assertTrue(plans.steering_choice_ok(value), value)
        for value in ("", "x" * 129, None, 7, ["auto"], "a:tag", "auto\n"):
            self.assertFalse(plans.steering_choice_ok(value), value)


class GateTest(unittest.TestCase):
    def test_pass(self):
        passed, reasons, figures = gate.decide(EVALUATION)
        self.assertTrue(passed, reasons)
        self.assertEqual(figures["target"], 5379)
        self.assertEqual(figures["se"], 1)
        self.assertEqual(figures["heldout_gain_per_token"], 0.01)

    def test_each_condition_fails_alone(self):
        cases = {
            "exact local check": ("check_local", {"valid": False, "detail": "unsupported op"}),
            "below": ("gain", {**EVALUATION["gain"], "estimated": 5000}),
            "held-out loss fell": ("heldout", {"loss_before": 3.0, "loss_after": 2.9999, "tokens": 150000}),
            "targets": ("heldout", {"loss_before": 3.0, "loss_after": 2.9, "tokens": 50}),
        }
        for text, (field, value) in cases.items():
            evaluation = copy.deepcopy(EVALUATION)
            evaluation[field] = value
            passed, reasons, _ = gate.decide(evaluation)
            self.assertFalse(passed, text)
            self.assertTrue(any(text in reason for reason in reasons), (text, reasons))

    def test_missing_fields_fail_closed(self):
        for field in ("check_local", "gain", "heldout"):
            evaluation = copy.deepcopy(EVALUATION)
            del evaluation[field]
            self.assertFalse(gate.decide(evaluation)[0], field)
        self.assertFalse(gate.decide({})[0])

    def test_required_raises_the_bar_and_local_demand_is_absent(self):
        evaluation = copy.deepcopy(EVALUATION)
        evaluation["gain"]["demand"] = "unavailable"
        self.assertTrue(gate.decide(evaluation)[0])
        evaluation["gain"]["required"] = 8590
        self.assertFalse(gate.decide(evaluation)[0])

    def test_skipped_exact_check_refuses_an_otherwise_passing_edit(self):
        for valid in (False, True):
            evaluation = dict(EVALUATION, check_local={"valid": valid, "skipped": True})
            self.assertEqual(gate.decide(evaluation)[:2], (False, ["exact local check was skipped"]))

    def test_field_paths_can_follow_the_trainer(self):
        evaluation = {"local": {"ok": True}, "exam": {"gain": 9000, "floor": 4295, "required": 4500},
                      "held_out": {"before": 3.0, "after": 2.9, "targets": 200000}}
        fields = {"valid": "local.ok", "gain": "exam.gain", "floor": "exam.floor", "heldout_before": "held_out.before",
                  "heldout_after": "held_out.after", "heldout_tokens": "held_out.targets", "required": "exam.required"}
        self.assertTrue(gate.decide(evaluation, fields=fields)[0])

    def test_verified_gate_recomputes_ticks_size_and_distinct_targets(self):
        validation = {"loss_before_ticks": "500", "loss_after_ticks": "400"}
        size = {"parent_cells": 10, "child_cells": 10, "credit": 0, "charge": 0, "floor": 4295, "z_score": 8}
        heldout = {"tokens": 8, "parent_window_ticks": [40000000000, 40000000000],
                   "child_window_ticks": [36000000000, 36000000000]}
        margin = {"heldout_min_tokens": 8}
        passed, reasons, figures = gate.verified({"heldout": heldout}, validation, size, 8, 4, margin)
        self.assertTrue(passed, reasons)
        self.assertEqual(figures["D"], 31250000)
        self.assertEqual(figures["target"], 5369)
        self.assertFalse(gate.verified({"heldout": heldout}, validation, size, 4, 4, margin)[0])
        self.assertFalse(gate.verified({"heldout": heldout}, dict(validation, loss_after_ticks="500"),
                                       size, 8, 4, margin)[0])
        self.assertFalse(gate.verified({"heldout": heldout}, validation,
                                       dict(size, child_cells=12, charge=31_249_999), 8, 4, margin)[0])

    def test_verified_gate_uses_the_checked_z_score(self):
        validation = {"loss_before_ticks": "500", "loss_after_ticks": "400"}
        heldout = {"tokens": 256, "parent_window_ticks": [10**12, 10**12],
                   "child_window_ticks": [10**12 - 1000 * 128, 10**12 - 19000 * 128]}
        margin = {"heldout_min_tokens": 1, "factor": 1, "ticks": 0, "heldout_nats": 0, "heldout_relative": 0}
        size = {"parent_cells": 10, "child_cells": 10, "credit": 0, "charge": 0, "floor": 4295, "z_score": 8}
        passed, reasons, figures = gate.verified({"heldout": heldout}, validation, size, 256, 128, margin)
        self.assertTrue(passed, reasons)
        self.assertEqual((figures["D"], figures["required"], figures["target"]), (10000, 7515, 7515))
        passed, reasons, figures = gate.verified({"heldout": heldout}, validation, dict(size, z_score=24),
                                                 256, 128, margin)
        self.assertFalse(passed)
        self.assertEqual((figures["required"], figures["target"]), (13955, 13955))
        for bad in (None, -1, "x", True):
            self.assertFalse(gate.verified({"heldout": heldout}, validation, dict(size, z_score=bad),
                                           256, 128, margin)[0])
        missing = dict(size)
        del missing["z_score"]
        self.assertFalse(gate.verified({"heldout": heldout}, validation, missing, 256, 128, margin)[0])

    def test_gate_margin_values_and_half_integer_rounding(self):
        from fractions import Fraction

        for margin in ({"factor": True}, {"factor": 0.99}, {"ticks": 0.5}, {"heldout_nats": float("inf")},
                       {"heldout_min_tokens": 0}):
            with self.assertRaises(ValueError):
                gate.margins(margin)
        self.assertEqual(gate.root_offset(Fraction(1, 4), 2), 2)
        self.assertEqual(gate.root_offset(Fraction(1, 4), 3), 4)
        self.assertEqual(gate.root_offset(Fraction(2), Fraction(2, 3), ceiling=True), 3)

    def test_held_out_count_is_required_and_the_loss_nonnegative(self):
        for heldout in ({"loss_before": 3.0, "loss_after": 2.99},
                        {"loss_before": 3.0, "loss_after": 2.99, "tokens": None},
                        {"loss_before": 3.0, "loss_after": 2.99, "tokens": 99999},
                        {"loss_before": 3.0, "loss_after": 2.99, "tokens": 1.5e6},
                        {"loss_before": 3.0, "loss_after": -0.5, "tokens": 150000}):
            evaluation = copy.deepcopy(EVALUATION)
            evaluation["heldout"] = heldout
            self.assertFalse(gate.decide(evaluation)[0], heldout)


class MethodsTest(unittest.TestCase):
    MIX = {"window": 4, "groups": [{"methods": ["weight-space"], "min_share": 0.5},
                                   {"methods": ["gradient", "grow"], "min_share": 0.25}]}

    def view(self, methods, allowed=plans.METHODS, mix=None):
        history = [{"method": m, "outcome": "gate-failed"} for m in methods]
        return plans.mix_view(history, list(allowed), plans.check_mix(mix or self.MIX, list(allowed)))

    def test_a_plan_with_a_method_outside_the_round_is_refused(self):
        with self.assertRaises(plans.PlanError) as caught:
            check(PLAN, methods=["weight-space"])
        self.assertIn("not allowed", str(caught.exception))
        self.assertEqual(check(PLAN, methods=["gradient", "grow"])["method"], "gradient")

    def test_the_group_furthest_below_its_share_is_due(self):
        self.assertIsNone(self.view([])["due"])
        self.assertEqual(self.view(["gradient"])["due"], ["weight-space"])
        self.assertEqual(self.view(["weight-space"])["due"], ["gradient", "grow"])
        self.assertIsNone(self.view(["weight-space", "grow"])["due"])
        # Only the last WINDOW attempts count, whatever their outcome.
        view = self.view(["weight-space"] * 5 + ["gradient"] * 3)
        self.assertEqual((view["attempts"], [g["used"] for g in view["groups"]]), (4, [1, 3]))
        self.assertEqual(view["due"], ["weight-space"])
        # Methods the machine does not allow, and entries without one, are not counted.
        history = [{"method": "grow"}, {"method": None}, {"why": "no source"}, {"method": "weight-space"}]
        view = plans.mix_view(history, ["weight-space"], plans.check_mix(
            {"window": 4, "groups": [{"methods": ["weight-space"], "min_share": 1}]}, ["weight-space"]))
        self.assertEqual((view["attempts"], view["due"]), (1, None))
        self.assertIsNone(plans.mix_view(history, list(plans.METHODS), None))

    def test_round_methods_follow_the_due_group(self):
        self.assertEqual(plans.round_methods(["gradient", "weight-space"], None), ["gradient", "weight-space"])
        self.assertEqual(plans.round_methods(list(plans.METHODS), self.view(["weight-space"])),
                         ["gradient", "grow"])

    def test_default_plans_use_only_the_allowed_methods(self):
        history = [{"method": "weight-space", "outcome": "landed"}] * 3
        for allowed in (["weight-space"], ["gradient"], ["grow", "weight-space"]):
            plan = plans.default_plan(1, history, SOURCES, {"regions": ["layers.0.mlp"]}, CAPS, allowed)
            self.assertIn(plan["method"], allowed)
            check(plan, methods=allowed)
        zero = {"zero_model": True, "regions": [*plans.BOOTSTRAP_REGIONS]}
        self.assertEqual(plans.default_plan(0, [], SOURCES, zero, CAPS)["method"], "weight-space")
        self.assertEqual(plans.default_plan(0, [], SOURCES, zero, CAPS, ["gradient"])["method"], "gradient")
        self.assertEqual(plans.default_plan(0, [{"method": "weight-space", "outcome": "no-gain"}],
                                            SOURCES, zero, CAPS)["method"], "gradient")
        self.assertEqual(plans.default_plan(0, [], SOURCES, zero, CAPS, ["weight-space"])["method"], "weight-space")

    def test_growth_requires_recent_finished_gradient_attempts_at_this_size(self):
        inspection = {"parameters": 100, "regions": ["layers.0.mlp"]}
        attempts = []

        def append(outcome, size=100, method="gradient", **fields):
            attempts.append({"cycle": len(attempts), "method": method, "model_size": size,
                             "outcome": outcome, **fields})

        def method():
            return plans.default_plan(0, attempts, SOURCES, inspection, CAPS, ["gradient", "grow"],
                                      grow_min_attempts=2)["method"]

        append("gate-failed", size=99)
        append("gate-failed", size=None)
        append("gate-failed", method="weight-space")
        append("out-of-budget")
        append("interrupted")
        append("refused")
        append("failed")
        append("no-gain")
        self.assertEqual(method(), "gradient")
        append("gate-failed")
        self.assertEqual(method(), "grow")
        append("stale-base", gate_passed=True)
        self.assertEqual(method(), "gradient")
        append("landed")
        append("gate-failed")
        self.assertEqual(method(), "gradient")
        append("no-gain")
        self.assertEqual(method(), "grow")
        self.assertIsNone(plans.grow_block_reason(list(reversed(attempts)), inspection, 2))
        self.assertIsNotNone(plans.grow_block_reason(attempts, {"parameters": 101}, 2))

    def test_substituted_growth_counts_toward_its_share_while_blocked(self):
        methods = ["gradient", "grow", "weight-space"]
        mix = plans.check_mix({"window": 5, "groups": [{"methods": ["grow"], "min_share": 0.5},
                                                      {"methods": ["gradient"], "min_share": 0.4}]}, methods)
        history = [{"method": "gradient"}, {"method": "gradient", "mix_method": "grow"}]
        self.assertIsNone(plans.mix_view(history, methods, mix, grow_blocked=True)["due"])
        self.assertEqual(plans.mix_view(history, methods, mix)["due"], ["grow"])

    def test_weight_space_shrinks_windows_then_length_then_rank_within_bounds(self):
        memory = {"model_bytes": 1_000_000_000, "token_bytes": 10_000_000, "position_bytes": 2_000_000,
                  "rank_bytes": 100_000_000}
        inspection = {"weight_space_memory": memory}
        bounds = {"weight-space": {"windows": ("int", 2, 4), "seq_len": ("int", 4, 8), "rank": ("int", 2, 8)}}
        original = {"method": "weight-space", "hyper": {"windows": 3, "seq_len": 8, "rank": 8},
                    "budget": {"memory_gb": 2}}
        fitted, changes = plans.fit_weight_space(original, inspection, bounds)
        self.assertEqual(fitted["hyper"], {"windows": 2, "seq_len": 4, "rank": 6})
        self.assertEqual(changes, {"windows": {"from": 3, "to": 2}, "seq_len": {"from": 8, "to": 4},
                                   "rank": {"from": 8, "to": 6}})
        self.assertEqual(original["hyper"], {"windows": 3, "seq_len": 8, "rank": 8})
        self.assertEqual(plans.fit_weight_space(fitted, inspection, bounds), (fitted, {}))
        with self.assertRaisesRegex(plans.WeightSpaceBudgetError, "smallest allowed weight-space plan"):
            plans.fit_weight_space({**original, "budget": {"memory_gb": 1.4}}, inspection, bounds)


if __name__ == "__main__":
    unittest.main()
