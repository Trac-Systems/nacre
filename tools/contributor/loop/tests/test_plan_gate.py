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
              "gain": {"estimated": 6000, "floor": 4295},
              "heldout": {"loss_before": 3.0, "loss_after": 2.99, "tokens": 150000}}


def check(plan, **kwargs):
    return plans.validate(plan, sources=SOURCES, caps=CAPS, regions=kwargs.pop("regions", ["layers.0.mlp"]),
                          assist_models=("deepseek-ai/deepseek-v4.1-flash-1214",), **kwargs)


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
            ("rationale", "x" * 5000), ("assist", [{"model": "openai/gpt-5", "request_ids": ["a"]}]),
            ("assist", [{"model": "deepseek-ai/deepseek-v4.1-flash-1214", "request_ids": ["bad id!"]}]),
        ]
        for field, value in cases:
            plan = copy.deepcopy(PLAN)
            plan[field] = value
            with self.assertRaises(plans.PlanError, msg="%s=%r" % (field, value)):
                check(plan)
        with self.assertRaises(plans.PlanError):
            check(dict(PLAN, script="import os"))

    def test_enum_hyper_and_method_bounds(self):
        plan = dict(PLAN, method="grow", hyper={"kind": "add-layer", "layers": 2})
        self.assertEqual(check(plan)["hyper"], {"kind": "add-layer", "layers": 2})
        with self.assertRaises(plans.PlanError):
            check(dict(PLAN, method="grow", hyper={"kind": "shrink"}))
        with self.assertRaises(plans.PlanError):
            check(dict(PLAN, method="weight-space", hyper={"lr": 1e-5}))

    def test_default_plan_is_valid_and_prefers_untried_methods(self):
        history = [{"method": "gradient", "outcome": "gate-failed"}] * 3
        plan = plans.default_plan(5, history, SOURCES, {"regions": [{"name": "layers.0.mlp"}]}, CAPS)
        self.assertNotEqual(plan["method"], "gradient")
        check(plan)
        landed = [{"method": "weight-space", "outcome": "landed"}] * 5 + [
            {"method": "gradient", "outcome": "gate-failed"}] * 5 + [{"method": "grow", "outcome": "no-gain"}] * 5
        self.assertEqual(plans.default_plan(1, landed, SOURCES, {}, CAPS)["method"], "weight-space")


class GateTest(unittest.TestCase):
    def test_pass(self):
        passed, reasons, figures = gate.decide(EVALUATION)
        self.assertTrue(passed, reasons)
        self.assertEqual(figures["target"], 5369)

    def test_each_condition_fails_alone(self):
        cases = {
            "exact local check": ("check_local", {"valid": False, "detail": "unsupported op"}),
            "below": ("gain", {"estimated": 5000, "floor": 4295}),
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

    def test_demand_and_required_raise_the_bar(self):
        evaluation = copy.deepcopy(EVALUATION)
        evaluation["gain"]["demand"] = 8590
        self.assertFalse(gate.decide(evaluation)[0])
        self.assertTrue(gate.decide(evaluation, margin={"factor": 0.5})[0])

    def test_field_paths_can_follow_the_trainer(self):
        evaluation = {"local": {"ok": True}, "exam": {"gain": 9000, "floor": 4295},
                      "held_out": {"before": 3.0, "after": 2.9, "targets": 200000}}
        fields = {"valid": "local.ok", "gain": "exam.gain", "floor": "exam.floor", "heldout_before": "held_out.before",
                  "heldout_after": "held_out.after", "heldout_tokens": "held_out.targets"}
        self.assertTrue(gate.decide(evaluation, fields=fields)[0])


if __name__ == "__main__":
    unittest.main()
