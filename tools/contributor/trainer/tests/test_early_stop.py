"""CPU regression tests for validation-based gradient and grow checkpoints."""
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

import apply as applying
import checkpoint
import data
import edit
import forward
import layout
import methods
import trainer


class EarlyStop(unittest.TestCase):
    def test_plateau_exports_best_checkpoint(self):
        for method in ("gradient", "grow"):
            with self.subTest(method=method), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                config = layout.Config("tiny")
                model = layout.Model.zero(config)
                model.tensors["norm.weight"].fill_(1)
                model.save(str(root / "model.safetensors"))
                tokens = np.array([3] * 95 + [7] * 5, dtype="<u4")
                tokens.tofile(root / "train.u32")
                sources = root / "sources.json"
                sources.write_text(json.dumps({"version": 1, "sources": {
                    "train": {"path": "train.u32", "license": "CC0-1.0"}}}))
                hyper = {"device": "cpu", "lr": 0.01, "warmup": 0, "batch": 1, "seq_len": 2,
                         "validation_windows": 1, "eval_every": 1, "patience": 2, "min_delta": 0.001}
                if method == "grow":
                    hyper["structure"] = [{"op": "widen", "layer": 0, "to": 64}]
                plan = write_plan(root / "plan.json", method=method, regions=["norm.weight"], hyper=hyper,
                                  data=[{"source": "train", "weight": 1}],
                                  budget={"seconds": 60, "steps": 8, "memory_gb": 1})
                out = root / "out"
                argv = ["trainer.py", "attempt", "--node", "/nonexistent", "--model-dir", str(root),
                        "--plan", str(plan), "--sources", str(sources), "--out", str(out)]
                checkpoints = []

                def losses(config, params, ids, quant):
                    gain = params["norm.weight"]
                    if torch.is_grad_enabled():
                        self.assertTrue(bool((ids == 3).all()))
                        loss = (2 - gain.mean()).square()
                        if method == "grow":
                            loss = loss + (1 - params["layers.0.mlp.down_proj.weight"].mean()).square()
                    else:
                        self.assertTrue(bool((ids == 7).all()))
                        if gain.requires_grad:
                            names = ["norm.weight"]
                            if method == "grow":
                                names.append("layers.0.mlp.down_proj.weight")
                            checkpoints.append({n: params[n].detach().clone() for n in names})
                        loss = (1.02 - gain.mean()).abs()
                    return loss.expand(ids.shape[0], ids.shape[1] - 1)

                stdout = io.StringIO()
                with (mock.patch("sys.argv", argv), mock.patch.object(forward, "token_losses", side_effect=losses),
                      contextlib.redirect_stdout(stdout)):
                    trainer.main()
                output = json.loads(stdout.getvalue())
                run = output["run"]
                self.assertEqual(run["steps"], 4)
                self.assertEqual((run["best_step"], run["stop_reason"]), (2, "plateau"))
                self.assertEqual(len(checkpoints), 4)
                self.assertLess(run["best_validation_loss"], run["last_validation_loss"])
                _, _, ops, _ = edit.decode_ops((out / "edit-payload.nbe").read_bytes())
                child = applying.apply(model, ops)
                reference = output["checkpoint"]
                saved = checkpoint.descriptor(reference["path"], reference["sha256"])
                budget = methods.Budget({"memory_gb": 1}, torch.device("cpu"))
                _, _, trained, _, _ = checkpoint.restore(reference["path"], saved, budget)
                for name, best in checkpoints[1].items():
                    self.assertTrue(torch.equal(trained[name], best), name)
                    self.assertFalse(torch.equal(trained[name], checkpoints[-1][name]), name)
                self.assertTrue(torch.equal(child.tensors["norm.weight"], checkpoints[1]["norm.weight"]))

    def test_a_deadline_after_a_completed_validation_keeps_the_best_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = layout.Config("tiny")
            model = layout.Model.zero(config)
            model.tensors["norm.weight"].fill_(1)
            model.save(str(root / "model.safetensors"))
            tokens = np.array([3] * 95 + [7] * 5, dtype="<u4")
            tokens.tofile(root / "train.u32")
            sources = root / "sources.json"
            sources.write_text(json.dumps({"version": 1, "sources": {
                "train": {"path": "train.u32", "license": "CC0-1.0"}}}))
            hyper = {"device": "cpu", "lr": 0.01, "warmup": 0, "batch": 1, "seq_len": 2,
                     "validation_windows": 1, "eval_every": 2, "patience": 5}
            plan = write_plan(root / "plan.json", method="gradient", regions=["norm.weight"], hyper=hyper,
                              data=[{"source": "train", "weight": 1}],
                              budget={"seconds": 60, "steps": 4, "memory_gb": 1})
            out = root / "out"
            argv = ["trainer.py", "attempt", "--node", "/nonexistent", "--model-dir", str(root),
                    "--plan", str(plan), "--sources", str(sources), "--out", str(out)]
            clock = {"elapsed": 0.0, "steps": 0}
            validated = []

            def losses(config, params, ids, quant):
                gain = params["norm.weight"]
                if torch.is_grad_enabled():
                    clock["steps"] += 1
                    if clock["steps"] == 4:
                        clock["elapsed"] = 1e9  # the deadline passes before the second validation
                    return (2 - gain.mean()).square().expand(ids.shape[0], ids.shape[1] - 1)
                validated.append(gain.detach().clone())
                return (1.02 - gain.mean()).abs().expand(ids.shape[0], ids.shape[1] - 1)

            stderr = io.StringIO()
            with (mock.patch("sys.argv", argv), mock.patch.object(forward, "token_losses", side_effect=losses),
                  mock.patch.object(methods.Budget, "elapsed", lambda self: clock["elapsed"]),
                  contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr),
                  self.assertRaises(SystemExit) as stopped):
                trainer.main()
            self.assertEqual(stopped.exception.code, 3, stderr.getvalue())
            self.assertEqual(len(validated), 1)
            saved = sorted(out.glob("checkpoint-*"))
            self.assertEqual(len(saved), 1, stderr.getvalue())
            digest = saved[0].name.split("-", 1)[1]
            budget = methods.Budget({"memory_gb": 1}, torch.device("cpu"))
            _, _, trained, _, _ = checkpoint.restore(saved[0], checkpoint.descriptor(saved[0], digest), budget)
            self.assertTrue(torch.equal(trained["norm.weight"], validated[0]))

    def train(self, steps, validation_losses, *, timeout_at=None, **hyper):
        config = layout.Config("tiny")
        model = layout.Model(config, {"norm.weight": torch.ones(config.H)})
        tokens = np.array([3] * 95 + [7] * 5, dtype="<u4")
        mixture = data.IndexedMixture([tokens], [np.array([0, len(tokens)], dtype=np.uint64)], [1], 2, 0)
        device = torch.device("cpu")
        budget = methods.Budget({"seconds": 60, "steps": steps, "memory_gb": 1}, device)
        scores = iter(validation_losses)
        checkpoints = []
        training_steps = 0
        seconds = 0

        def losses(config, params, ids, quant):
            nonlocal training_steps, seconds
            gain = params["norm.weight"]
            if torch.is_grad_enabled():
                training_steps += 1
                loss = (2 - gain.mean()).square()
            else:
                checkpoints.append((training_steps, gain.clone()))
                loss = gain.new_tensor(next(scores))
                if len(checkpoints) == timeout_at:
                    seconds = budget.seconds
            return loss.expand(ids.shape[0], ids.shape[1] - 1)

        hyper = {"batch": 1, "validation_windows": 1} | hyper
        with (mock.patch.object(forward, "token_losses", side_effect=losses),
              mock.patch.object(budget, "elapsed", side_effect=lambda: seconds)):
            trained, run = methods.gradient_train(model, {"norm.weight": None}, mixture, hyper, budget, device)
        return trained["norm.weight"], checkpoints, run

    def test_unselected_rows_keep_their_bits_under_weight_decay(self):
        config = layout.Config("tiny")
        tokens = np.array([3] * 95 + [7] * 5, dtype="<u4")
        device = torch.device("cpu")
        hyper = {"batch": 1, "validation_windows": 1, "lr": 0.01, "warmup": 0, "weight_decay": 0.1,
                 "eval_every": 1, "patience": 100}

        def losses(config, params, ids, quant):
            return (2 - params["norm.weight"][0]).square().expand(ids.shape[0], ids.shape[1] - 1)

        results = []
        for selection in ({"norm.weight": (0, 1)}, {"norm.weight": None}):
            start = torch.ones(config.H)
            start[5] = 20.0  # beyond the trainer's value clamp
            start[6] = -0.0
            model = layout.Model(config, {"norm.weight": start.clone()})
            mixture = data.IndexedMixture([tokens], [np.array([0, len(tokens)], dtype=np.uint64)], [1], 2, 0)
            budget = methods.Budget({"seconds": 60, "steps": 3, "memory_gb": 1}, device)
            with mock.patch.object(forward, "token_losses", side_effect=losses):
                trained, _ = methods.gradient_train(model, selection, mixture, hyper, budget, device)
            results.append(trained["norm.weight"])
        masked, full = results
        self.assertTrue(torch.equal(masked[1:].view(torch.int32), start[1:].view(torch.int32)))
        self.assertFalse(torch.equal(full[1:].view(torch.int32), start[1:].view(torch.int32)))
        # The selected row follows AdamW with its decoupled decay exactly.
        self.assertNotEqual(float(masked[0]), 1.0)
        self.assertTrue(torch.equal(masked[:1].view(torch.int32), full[:1].view(torch.int32)))

    def test_improving_run_checks_final_step_and_reaches_budget(self):
        trained, checkpoints, run = self.train(5, [2.0, 1.5, 1.0], eval_every=2, patience=1)
        self.assertEqual([step for step, _ in checkpoints], [2, 4, 5])
        self.assertEqual((run["steps"], run["best_step"], run["stop_reason"]), (5, 5, "budget"))
        self.assertEqual((run["best_validation_loss"], run["last_validation_loss"]), (1.0, 1.0))
        self.assertTrue(torch.equal(trained, checkpoints[-1][1]))

    def test_defaults_keep_small_improvements_without_resetting_patience(self):
        losses = [1.0, 0.9997, 0.9996, 0.9995, 0.9994, 0.9993, 0.9992]
        trained, checkpoints, run = self.train(400, losses)
        self.assertEqual([step for step, _ in checkpoints], [50, 100, 150, 200, 250, 300, 350])
        self.assertEqual((run["steps"], run["best_step"], run["stop_reason"]), (350, 350, "plateau"))
        self.assertAlmostEqual(run["best_validation_loss"], losses[-1])
        self.assertTrue(torch.equal(trained, checkpoints[-1][1]))

    def test_time_budget_discards_partial_validation(self):
        trained, checkpoints, run = self.train(6, [1.5, 2.5, 0.0], eval_every=2, validation_windows=2,
                                               timeout_at=3)
        self.assertEqual([step for step, _ in checkpoints], [2, 2, 4])
        self.assertEqual((run["steps"], run["best_step"], run["stop_reason"]), (4, 2, "budget"))
        self.assertEqual((run["best_validation_loss"], run["last_validation_loss"]), (2.0, 2.0))
        self.assertTrue(torch.equal(trained, checkpoints[0][1]))

    def test_time_budget_without_a_complete_checkpoint(self):
        with self.assertRaisesRegex(methods.OutOfBudget, "before a validation checkpoint completed"):
            self.train(6, [1.0], eval_every=2, timeout_at=1)

    def test_bounds_and_method_scope(self):
        invalid = {
            "eval_every": (0, 100001, 50.0, True),
            "patience": (0, 100001, 6.0, False),
            "min_delta": (-0.001, 1.001, True, float("nan"), float("inf")),
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            for method in ("gradient", "grow"):
                plan = {"method": method, "data": [{"source": "train", "weight": 1}]}
                for field, values in invalid.items():
                    for value in values:
                        with self.subTest(method=method, field=field, value=value):
                            write_plan(path, **plan, hyper={field: value})
                            with self.assertRaisesRegex(methods.Refused, field):
                                trainer.load_plan(path)
                for hyper in ({"eval_every": 1, "patience": 1, "min_delta": 0},
                              {"eval_every": 100000, "patience": 100000, "min_delta": 1}):
                    write_plan(path, **plan, hyper=hyper)
                    self.assertEqual(trainer.load_plan(path)["hyper"], hyper)
            for field in invalid:
                write_plan(path, **(plan | {"method": "weight-space"}), hyper={field: 1})
                with self.assertRaisesRegex(methods.Refused, field):
                    trainer.load_plan(path)
