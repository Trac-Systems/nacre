"""Offline vectors, input bindings and CLI checks for the integer program."""
import base64
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

import numpy as np
import torch

from common import run_trainer, write_plan

import analytic
import apply as applying
import data
import edit
import exact
import layout
import methods
import trainer
from nacre_ref.model import Model as Manifest, TINY

import fetch
import prepare


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_stream(path, records):
    tokens = np.concatenate([np.asarray(row, dtype="<u4") for row in records])
    offsets = np.concatenate(([0], np.cumsum([len(row) for row in records]))).astype("<u8")
    tokens.tofile(path)
    offsets.tofile(path.with_suffix(".idx"))
    return {"path": str(path), "sha256": sha(path), "index_sha256": sha(path.with_suffix(".idx"))}


def write_export(directory, model, height=3):
    """Build a disposable full tiny export with authentic wire geometry and file hashes."""
    directory.mkdir(exist_ok=True)
    fields = {}
    for ordinal, tensor in enumerate(TINY.layout):
        words = model.tensors[tensor.name].numpy().reshape(-1).astype("<f4", copy=False)
        for chunk in range(tensor.count):
            raw = words[chunk * 65536:(chunk + 1) * 65536].tobytes()
            if any(raw):
                fields[ordinal, chunk] = raw
    manifest = Manifest(TINY, fields)
    model.save(directory / "model.safetensors")
    (directory / "manifest.nbe").write_bytes(manifest.manifest)
    (directory / "config.json").write_text(json.dumps({"vocab_size": model.config.V, "hidden_size": model.config.H,
                                                      "num_hidden_layers": model.config.N}))
    release = struct.pack("<HII", 1, 2, 0) + bytes([height]) * 32 + struct.pack("<Q", height) + manifest.id
    body = b"\x01\x00" + release + b"\x00" + edit.text("1") + b"\x00\x00"
    body += edit.varint(len(TINY.configs))
    for j, layer in enumerate(TINY.configs):
        body += struct.pack("<IB", j, layer.bypass) + edit.varint(len(layer.slots))
        body += b"".join(struct.pack("<IB", *slot) for slot in layer.slots)
    names = ("config.json", "manifest.nbe", "model.safetensors")
    body += edit.varint(len(names))
    for name in names:
        raw = (directory / name).read_bytes()
        body += (edit.text(name) + struct.pack("<Q", len(raw))
                 + edit.blake3.blake3(raw, derive_key_context="nacre/v1/export-file").digest())
    (directory / "export-index.nbe").write_bytes(body)


def write_capacity(directory, path, **changes):
    import sizing

    binding, _ = layout.export_inventory(directory)
    prices = dict.fromkeys(sizing.PRICE_FIELDS, 0)
    prices.update(policy=3, start=int(binding["point"]["height"]) + 1, trial=0, slots=1, registration_slots=4,
                  registration_bytes=16777216, registration_overhead_bytes=131072,
                  commit_bytes=9437184, commit_overhead_bytes=131072, authority_bytes=32768, reveal_bytes=65536,
                  signed_commit_bytes=131072, signed_reveal_bytes=3611, header_bytes=65536, header_limit=65536,
                  body_bytes=84672 + 283 + 3611 + 32772, body_limit=65 << 20, block_limit=(65 << 20) + 65536 + (4 << 30),
                  regular_work_remaining=720000000000000, total_work_remaining=720000000000000,
                  forward_limit=720000000000000, device_millis_remaining=3600000, zero_bond=False, unbonded_work=300000000000000,
                  base_burn=1000, use_burn=100, growth_burn=100000, pledge=4000000,
                  fee_remaining=10000000, spend_remaining=10000000, funds_available=10000000,
                  free_start=100, free_trial=3, producer_direct=True, pending_bytes=4194304,
                  pending_commit_bytes=1048576, memory_remaining=36_000_000_000, storage_remaining=36_000_000_000,
                  growth_cells=549913472, growth_cells_per_tick=5124, gain_demand=17180,
                  author_award_if_sole_accepted=337577)
    value = {"version": 1, "phase": "next", "point": binding["point"], "release": binding["release"],
             "rules": "a" * 64, "limits": edit.LIMITS, "prices": prices, "one_unit_limits": None,
             "scales": {"score": {"coefficient": 720000000000000, "exponent": 0},
                        "data": {"coefficient": 4 << 30, "exponent": 0},
                        "positions": {"coefficient": 32768, "exponent": 0},
                        "registration": {"coefficient": 4, "exponent": 0}}} | changes
    path.write_text(json.dumps(value))
    return value


class IntegerVectors(unittest.TestCase):
    def test_published_first_program_vectors_and_charge(self):
        windows = [(np.array([2, 3, 2, 3, 2], dtype="<u4"),)]
        classes = analytic.input_classes(windows, 2)
        self.assertEqual(list(classes[[2, 3, 777]]), [1, 0, 0])
        counts = analytic.class_counts(windows, classes, 2)
        for profile, divisor, hidden, peak, seen, unseen in (
            ("nacre", 64, 1478983, 46218, 48297699914, 51326642762),
            ("tiny", 8, 262112, 65528, 47032225326, 51326668334),
        ):
            with self.subTest(profile=profile):
                cfg = layout.Config(profile)
                model = layout.Model(cfg, {})
                ops = analytic.first_ops(model, 0, 2, classes, counts, 1.0)
                head = ops[2]["values"]
                self.assertEqual(exact.rms2([exact.A], [exact.A], cfg.initial_h), [hidden])
                self.assertTrue(np.array_equal(divisor * head[[2, 3]], [[2, 1], [1, 2]]))
                self.assertEqual(np.count_nonzero(head), 4)
                _, codes = exact.pack(exact.raw_weights(head[[2, 3]]), 2)
                self.assertEqual(codes.reshape(2, 2).tolist(), [[127, 64], [64, 127]])
                c0, c1 = exact.zero_distributions(cfg, head, 0, 2)
                self.assertEqual((c1.logits[3], c0.logits[2]), (peak, peak))
                self.assertEqual((c1.loss(3), c0.loss(2), c1.loss(777), c0.loss(777)), (seen, seen, unseen, unseen))
                self.assertEqual(exact.UNIFORM_LOSS, 51326602525)
        model = layout.Model(layout.Config("nacre"), {})
        ops = [analytic.replace(model, n, (0, 8), None) for n in layout.REGIONS]
        charge, declaration = analytic.footprint(model, ops, 17, edit.LIMITS)
        self.assertEqual((charge["cells"], charge["values"] * 4, charge["uses"], charge["products"],
                          charge["structural_cells"], charge["positions"], charge["raw_bytes"]),
                         (2478088, 9912352, 3, 0, 0, 1211, 634392576))
        reader = edit.Reader(bytes.fromhex(declaration))
        self.assertEqual(reader.take(11), struct.pack("<HBQ", 2, 0, 17))
        self.assertEqual((reader.count(), reader.count()), (0, 3))
        for _ in range(3):
            self.assertEqual(reader.u8(), 1)
            self.assertIsNone(reader.region().slot)
            self.assertEqual(reader.take(8), struct.pack("<Q", 17))
        with self.assertRaisesRegex(ValueError, "active position"):
            analytic.footprint(model, ops, 17, edit.LIMITS | {"positions": 1210})

    def test_isolated_later_fit_and_binary32_ties(self):
        model = layout.Model.zero(layout.Config("tiny"))
        acc = np.zeros(model.config.V, dtype=np.int64)
        acc[7] = 45056 * exact.A
        result, = analytic.later_ops(model, [2], ([acc], [Fraction(2 * exact.A**2)]), 1.0, lambda: None)
        self.assertEqual(float(result["values"][7]), 11 / 32)
        self.assertEqual(result["region"].axes, [(0, model.config.V), (2, 3)])
        self.assertEqual(analytic.rn32((1 << 24) + 1, 1 << 24), 0x3f800000)
        self.assertEqual(analytic.rn32((1 << 24) + 3, 1 << 24), 0x3f800002)
        self.assertEqual(analytic.rn32(1, 1 << 150), 0)
        self.assertEqual(analytic.rn32(3, 1 << 150), 2)
        self.assertEqual(analytic.rn32(0, 1), 0)
        with self.assertRaisesRegex(exact.ScoreArithmetic, "overflow"):
            analytic.checked_i128(1 << 127)

    def test_exact_gain_rounding_and_unrounded_threshold(self):
        self.assertEqual(analytic.round_root_offset(Fraction(9, 4)), 2)
        self.assertEqual(analytic.round_root_offset(Fraction(25, 4)), 2)
        self.assertEqual(analytic.round_root_offset(Fraction(25, 4), 1), 4)
        tiny_gain = analytic.estimate_gain([4295 * 128 - 1], [0], 2)
        self.assertEqual(tiny_gain["estimated"], tiny_gain["required"])
        self.assertFalse(tiny_gain["passes"])

    def test_disabled_slots_draft_signed_zeros_and_safe_spans(self):
        cfg = layout.Config("tiny")
        cfg.layers[1].ff["slots"][0][1] = False
        model = layout.Model.zero(cfg)
        model.tensors["norm.weight"][0] = -0.0
        self.assertFalse(layout.tensor_state(model))
        for name in ("layers.1.mlp.experts.0.gate_proj.weight", "mtp.enorm.weight"):
            model.tensors[name].view(-1)[0] = 1.0
        active = layout.tensor_state(model)
        self.assertEqual(active, {"layers.1.mlp.experts.0.gate_proj.weight", "mtp.enorm.weight"})
        self.assertTrue(layout.near_zero(model))
        model.tensors["norm.weight"][:4] = 0.0001
        self.assertEqual(analytic.safe_span(model, 3), (4, 3))
        model.tensors["embed_tokens.weight"][0, :] = 0.0001
        self.assertEqual(analytic.safe_span(model, 3), (0, 3))
        model.tensors["lm_head.weight"][0, :] = 0.5
        self.assertIsNone(analytic.safe_span(model, 3))
        model.tensors["mtp.enorm.weight"][1] = float("nan")
        with self.assertRaisesRegex(ValueError, "out-of-domain"):
            layout.tensor_state(model)

    def test_hyperparameter_admission(self):
        for hyper in ({"init_std": 0.02}, {"rank": 9}, {"windows": True}, {"scales": [1, 1.0]},
                      {"quant": False}, {"ridge": float("inf")}, {"scales": [0.0]}, {"seq_len": 2.0}):
            with self.subTest(hyper=hyper), self.assertRaises(data.Refused):
                analytic.validate_hyper(hyper)

    def test_completed_comparison_never_uses_descent_and_keeps_scale_ties(self):
        model = layout.Model.zero(layout.Config("tiny"))
        tokens = np.array([2, 3] * 100, dtype="<u4")
        offsets = np.array([0, len(tokens)], dtype="<u8")
        refs = [{"source": "a", "weight": 1.0, "index_sha256": "1" * 64, "content_hash": "2" * 64}]
        hyper = analytic.validate_hyper({"rank": 2, "seq_len": 4, "windows": 2, "validation_windows": 1,
                                         "scales": [1, 1 + 2**-52]})
        plan = {"method": "weight-space", "hyper": hyper, "regions": list(layout.REGIONS)}
        parent = {"manifest": "a" * 64, "point": {"height": "3"}}
        budget = methods.Budget({"seconds": 30, "steps": 2, "memory_gb": 1}, torch.device("cpu"))
        with (mock.patch("torch.optim.AdamW", side_effect=AssertionError),
              mock.patch("torch.Tensor.backward", side_effect=AssertionError),
              mock.patch("torch.randn", side_effect=AssertionError)):
            result = analytic.train(model, set(), [tokens], [offsets], refs, plan, parent, edit.LIMITS,
                                    budget, trainer.recipe_for, None)
        self.assertEqual(result[4]["scale_index"], 0)
        self.assertEqual(result[4]["comparisons"][0]["loss_ticks"], result[4]["comparisons"][1]["loss_ticks"])
        expired = False

        def finish_first(_):
            nonlocal expired
            expired = True

        with mock.patch.object(budget, "expired", side_effect=lambda: expired), self.assertRaises(methods.OutOfBudget):
            analytic.train(model, set(), [tokens], [offsets], refs, plan, parent, edit.LIMITS,
                           budget, trainer.recipe_for, finish_first)

    def test_later_program_uses_actual_nonzero_features(self):
        model = layout.Model.zero(layout.Config("tiny"))
        tokens = np.array([2, 3] * 100, dtype="<u4")
        offsets = np.array([0, len(tokens)], dtype="<u8")
        windows = [(tokens,)]
        classes = analytic.input_classes(windows, 2)
        initial = analytic.first_ops(model, 0, 2, classes, analytic.class_counts(windows, classes, 2), 0.25)
        model = applying.apply(model, initial)
        model.tensors["mtp.enorm.weight"][4] = -1.0
        refs = [{"source": "a", "weight": 1.0, "index_sha256": "1" * 64, "content_hash": "2" * 64}]
        hyper = analytic.validate_hyper({"rank": 2, "seq_len": 4, "windows": 2, "validation_windows": 1,
                                         "scales": [0.125], "ridge": 0.0})
        plan = {"method": "weight-space", "hyper": hyper, "regions": [analytic.HEAD]}
        parent = {"manifest": "a" * 64, "point": {"height": "3"}}
        budget = methods.Budget({"seconds": 30, "steps": 1, "memory_gb": 1}, torch.device("cpu"))
        _, ops, _, _, result, _ = analytic.train(model, layout.tensor_state(model), [tokens], [offsets],
                                                    refs, plan, parent, edit.LIMITS, budget, trainer.recipe_for, None)
        self.assertEqual(result["branch"], analytic.LATER)
        self.assertLess(result["validation_after_ticks"], result["validation_before_ticks"])
        self.assertTrue(all(applying.resolve(model, op["region"]) == analytic.HEAD for op in ops))
        child = applying.apply(model, ops)
        self.assertTrue(torch.equal(child.tensors["mtp.enorm.weight"], model.tensors["mtp.enorm.weight"]))


class IndexedInputs(unittest.TestCase):
    def test_split_seeded_weights_and_record_boundaries(self):
        streams = [np.arange(100, dtype="<u4"), np.arange(100, 200, dtype="<u4")]
        offsets = [np.array([0, 3, 95, 98, 100], dtype="<u8"), np.array([0, 100], dtype="<u8")]
        mix = data.IndexedMixture(streams, offsets, [1, 2], 4, 19)
        valid = mix.fixed(5)
        self.assertEqual([int(window[0][0]) >= 100 for window in valid], [True, False, True, True, False])
        self.assertEqual([list(map(list, valid[j])) for j in (1, 4)], [[[95, 96, 97], [98, 99]]] * 2)
        self.assertEqual([int(w[0][0]) for w in mix.fixed(5, "train")], [188, 43, 174, 150, 39])
        self.assertTrue(all(not (x == 97 and y == 98) for x, y in exact.pairs(valid)))
        short = np.array([0, 95, 96, 97, 98, 99, 100], dtype="<u8")
        with self.assertRaisesRegex(data.Refused, "0 validation pairs"):
            data.IndexedMixture([streams[0]], [short], [1], 4, 19)

    def test_heldout_targets_are_distinct_and_frozen(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            path = directory / "heldout.bin"
            pins = write_stream(path, [[0, 1, 2], [3, 4, 5, 6], [7, 8]])
            manifest = directory / "manifest.json"
            manifest.write_text(json.dumps({"heldout": {"tokens": 9, "documents": 3}}))
            pins["manifest_sha256"] = sha(manifest)
            windows, info = data.heldout_windows(path, 3, 99, pins)
            self.assertEqual((len(windows), info["targets"]), (2, 6))
            self.assertEqual(list(exact.pairs(windows)), [(0, 1), (1, 2), (3, 4), (4, 5), (5, 6), (7, 8)])
            path.with_suffix(".idx").write_bytes(struct.pack("<4Q", 0, 4, 7, 9))
            with self.assertRaisesRegex(data.Refused, "frozen generation"):
                data.heldout_windows(path, 3, 99, pins)

    def test_exclusion_checks_exact_records_and_within_record_runs(self):
        held = np.arange(19, dtype="<u4")
        index = np.array([0, 3, 19], dtype="<u8")
        for record in (held[:3], held[4:17]):
            with self.assertRaisesRegex(data.Refused, "held-out"):
                data.check_exclusion(held, index, [record], [np.array([0, len(record)], dtype="<u8")])
        data.check_exclusion(held, index, [held[4:17]], [np.array([0, 8, 13], dtype="<u8")])

    def test_ordered_recipe_dependencies_and_collision(self):
        origin = {"model": "configured/model", "request_ids": ["common", "second"]}
        shard = {"teacher": [origin], "runs": [{"run": "run-a", "model": origin["model"],
                 "steps": [{"step": 0, "request_id": "common", "digest": "1" * 64},
                           {"step": 2, "request_id": "second", "digest": "2" * 64}]}]}
        another = {"teacher": [{"model": origin["model"], "request_ids": ["common", "first"]}],
                   "runs": [{"run": "run-a", "model": origin["model"],
                             "steps": [shard["runs"][0]["steps"][0],
                                       {"step": 1, "request_id": "first", "digest": "3" * 64}]}]}
        sources = mock.Mock(steering={"model": origin["model"], "request_ids": ["steer", "repair"]})
        assembled = trainer.teacher_origin(sources, [shard, another])
        self.assertEqual(assembled["request_ids"], ["common", "first", "second", "steer", "repair"])
        refs = [{"source": "a", "content_hash": "0b" * 32, "license": "teacher-output", "weight": 4.0},
                {"source": "b", "content_hash": "2e" * 32, "license": "teacher-output", "weight": 1.0}]
        recipe = trainer.recipe_for({"method": "gradient", "assist": [assembled]}, refs, "adamw", teacher=True)
        wire = edit.Reader(edit.encode_recipe(recipe))
        wire.take(2)
        self.assertEqual(wire.take(wire.count()), b"trainer/gradient")
        self.assertEqual((wire.count(), wire.count()), (0, 2))
        for ref in refs:
            self.assertEqual(wire.take(32), bytes.fromhex(ref["content_hash"]))
            self.assertEqual(wire.take(wire.count()), b"teacher-output")
            self.assertEqual(wire.u8(), 0)
        with self.assertRaisesRegex(ValueError, "request IDs"):
            edit.encode_recipe(recipe | {"requests": [str(i) for i in range(257)]})
        self.assertTrue(edit.encode_recipe(recipe | {"requests": [str(i) for i in range(256)]}))
        another["runs"][0]["steps"][0] = {"step": 0, "request_id": "common", "digest": "4" * 64}
        with self.assertRaisesRegex(data.Refused, "colliding"):
            trainer.teacher_origin(sources, [shard, another])

    def test_teacher_bytes_and_policy_are_rechecked(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            teacher_dir = path / "teacher"
            shard_dir = teacher_dir / "approved"
            shard_dir.mkdir(parents=True)
            text = shard_dir / "data.jsonl"
            text.write_bytes(b"{}\n")
            provenance = shard_dir / "provenance.json"
            provenance.write_bytes(b"{}\n")
            stream = path / "train.bin"
            prepared = write_stream(stream, [np.arange(100)])
            sidecar = stream.with_suffix(".json")
            sidecar.write_text(json.dumps({"kind": "teacher", "tokens": 100, "documents": 1,
                                          "license": "teacher-output", "revision": sha(text),
                                          "provenance_sha256": sha(provenance), "heldout_generation": "0" * 64,
                                          "sha256": prepared["sha256"], "index_sha256": prepared["index_sha256"]}))
            registry = path / "contributor"
            registry.mkdir()
            approval = {"id": "approved", "url": "local:approved", "origin": "teacher", "status": "approved",
                        "decided_by": "policy", "revision": sha(text), "provenance_sha256": sha(provenance),
                        "size_bytes": 3, "license": "teacher-output"}
            (registry / "sources.json").write_text(json.dumps({"version": 1, "sources": [approval]}))
            policy_path = registry / "source-policy.json"
            policy = {"version": 1, "licenses": ["Teacher-Output"], "origins": ["teacher"]}
            policy_path.write_text(json.dumps(policy))
            source_map = path / "sources.json"
            snapshot = {"version": 1, "mode": "teacher", "teacher_dir": str(teacher_dir),
                        "heldout": {"manifest_sha256": "0" * 64},
                        "sources": {"approved": prepared | {"kind": "teacher", "revision": sha(text),
                                    "license": "teacher-output", "sidecar_sha256": sha(sidecar)}}}
            source_map.write_text(json.dumps(snapshot))
            sources = data.Sources(source_map, root)
            _, _, ref = sources.load("approved", indexed=True)
            self.assertEqual(ref["approval"]["revision"], sha(text))
            text.write_bytes(b"[]\n")
            with self.assertRaisesRegex(data.Refused, "revision"):
                sources.load("approved", indexed=True)
            text.write_bytes(b"{}\n")
            policy_path.write_text(json.dumps(policy | {"origins": []}))
            with self.assertRaisesRegex(data.Refused, "standing source policy"):
                sources.load("approved", indexed=True)
            # The preparer's reader: a present max_bytes is a positive integer.
            for bad in ({"max_bytes": None}, {"max_bytes": 0}, {"max_bytes": 2}, {"max_bytes": True},
                        {"licenses": []}, {"licenses": [" "]}, {"origins": ["teacher", "added-by-human"]},
                        {"extra": 1}):
                policy_path.write_text(json.dumps(policy | bad))
                with self.subTest(policy=bad), self.assertRaisesRegex(data.Refused, "standing source policy"):
                    sources.load("approved", indexed=True)
            for good in ({"max_bytes": 3}, {}):
                policy_path.write_text(json.dumps(policy | good))
                self.assertEqual(sources.load("approved", indexed=True)[2]["approval"]["revision"], sha(text))
            source_map.write_text(json.dumps({"version": 1, "sources": {"approved": {"path": str(stream),
                                                                                    "license": "teacher-output"}}}))
            sidecar.unlink()
            with self.assertRaisesRegex(data.Refused, "registered teacher"):
                data.Sources(source_map, root)


class CheckedAnalytic(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.model = layout.Model.zero(layout.Config("tiny"))
        self.export = self.root / "export"
        write_export(self.export, self.model)
        self.inspection = self.root / "inspection.json"
        self.common = ["--node", "/nonexistent", "--model-dir", str(self.export)]
        limits = self.root / "limits.json"
        write_capacity(self.export, limits)
        code, result, _, stderr = run_trainer("inspect", *self.common, "--rules", "a" * 64, "--limits", str(limits))
        self.assertEqual(code, 0, stderr)
        self.inspection.write_text(json.dumps(result))
        self.assertEqual(result["all_zero_tensors"], len(self.model.tensors))
        self.assertTrue(result["zero_model"])
        self.source = self.root / "source.bin"
        self.heldout = self.root / "heldout.bin"
        prepared = write_stream(self.source, [[2, 3] * 200])
        frozen = write_stream(self.heldout, [[2, 3, 2, 3, 2]])
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps({"heldout": {"tokens": 5, "documents": 1}}))
        frozen["manifest_sha256"] = sha(manifest)
        self.sources = self.root / "sources.json"
        self.sources.write_text(json.dumps({"version": 1, "sources": {"sample": prepared | {"license": "CC0-1.0"}},
                                            "heldout": frozen}))
        self.plan = {"method": "weight-space", "regions": list(layout.REGIONS), "data": ["sample"],
                     "hyper": {"rank": 2, "scales": [1, 2], "seq_len": 4, "windows": 2, "validation_windows": 2},
                     "budget": {"seconds": 30, "steps": 2, "memory_gb": 1}, "seed": 3}

    def attempt(self, out, **changes):
        path = write_plan(self.root / "plan.json", **(self.plan | changes))
        return run_trainer("attempt", *self.common, "--analytic", "--inspection", str(self.inspection),
                           "--plan", str(path), "--sources", str(self.sources), "--out", str(self.root / out))

    def test_checked_cli_replay_evaluation_and_stale_payload(self):
        code, output, _, stderr = self.attempt("one")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(output["validation_targets"], 8)
        self.assertEqual(output["ops"]["counts"], {"replace": 3})
        self.assertGreater(output["gain_per_token"], 0)
        payload = self.root / "one" / "edit-payload.nbe"
        raw = payload.read_bytes()
        kind, rebase, ops, tail = edit.decode_ops(raw)
        self.assertEqual((kind, rebase), ("add", False))
        self.assertEqual([op["region"].axes[-1] for op in ops], [(0, 2)] * 3)
        self.assertIn(b"trainer/weight-space/v1", tail)
        child = applying.apply(self.model, ops)
        self.assertFalse(child.tensors["lm_head.weight"][:, 2:].numpy().any())
        self.assertFalse(child.tensors["mtp.enorm.weight"].numpy().any())
        code, _, _, stderr = self.attempt("two")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(raw, (self.root / "two" / "edit-payload.nbe").read_bytes())
        code, evaluated, _, stderr = run_trainer("evaluate", *self.common, "--payload", str(payload),
                                                 "--heldout", str(self.heldout), "--seq-len", "2",
                                                 "--windows", "20", "--no-exact")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(evaluated["heldout"]["tokens"], 4)
        self.assertEqual(evaluated["heldout"]["loss_before_ticks"], 4 * exact.UNIFORM_LOSS)
        pairs = evaluated["heldout"]["loss_sums"]
        self.assertEqual(len(pairs), 2)
        self.assertTrue(all(type(n) is int for pair in pairs for n in pair))
        self.assertEqual([sum(column) for column in zip(*pairs)],
                         [evaluated["heldout"]["loss_before_ticks"], evaluated["heldout"]["loss_after_ticks"]])
        config = json.loads(self.sources.read_text())
        config["heldout"].update(write_stream(self.heldout, [[4, 5, 6, 7, 8]]))
        self.sources.write_text(json.dumps(config))
        code, _, _, stderr = self.attempt("different-heldout")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(raw, (self.root / "different-heldout" / "edit-payload.nbe").read_bytes())
        code, _, error, _ = self.attempt("one", budget=self.plan["budget"] | {"steps": 1})
        self.assertEqual(code, 3, error)
        self.assertFalse(payload.exists())

    def verified_fetched(self):
        registry = self.root / "contributor"
        registry.mkdir()
        entries = []
        fetched = self.root / "fetched"
        catalog_file = self.root / "catalog.jsonl"
        catalog_file.write_text('{"tokens":[70001,70002]}\n')
        rows = (("source-a", "CC0-1.0", "0" * 64, [2, 3] * 200),
                ("source-b", "CC-BY-4.0", "1" * 64, [3, 2] * 200))

        def name(source, held):
            return next(f"record-{i}" for i in range(100)
                        if (prepare.split_value(source, f"record-{i}") < .1) == held)

        for ident, license_id, revision, tokens in rows:
            upstream = self.root / f"{ident}.jsonl"
            texts = [{"id": name(ident, False), "text": " ".join(map(str, tokens))}]
            if ident == "source-a":
                texts.insert(0, {"id": name(ident, True), "text": "2 3 2 3 2 7 8 9 10 11 12 13 14"})
            upstream.write_text("".join(json.dumps(line) + "\n" for line in texts))
            entry = {"id": ident, "url": upstream.as_uri(), "origin": "starter",
                     "revision": revision, "license": license_id, "license_evidence_url": upstream.as_uri(),
                     "status": "approved", "decided_by": "human", "decided_at": 1}
            entries.append(entry)
            (registry / "sources.json").write_text(json.dumps({"version": 1, "sources": entries}))
            pin = {key: entry[key] for key in ("id", "url", "revision", "license", "license_evidence_url")}
            pin.update(kind="file", format="dataset-files", hash={"sha256": sha(upstream)})
            fetch.fetch(entry, pin, fetched, 1 << 20, allow_local=True,
                        registry=fetch.Registry(registry / "sources.json"))

        def encode(text):
            return list(map(int, text.split()))

        catalog = prepare.Catalog([catalog_file], encode)
        catalog.identity = sha(catalog_file)
        prepared = self.root / "prepared"
        report = prepare.prepare(fetched, encode, catalog, prepared, fraction=".1",
                                 registry=registry / "sources.json", evaluate_seq_len=4, heldout_min_tokens=12)
        self.heldout = prepared / "heldout" / "heldout.bin"
        manifest = self.heldout.with_name("manifest.json")
        sources = {}
        for ident, license_id, revision, _ in rows:
            stream = prepared / "train" / (ident + ".bin")
            sources[ident] = {"kind": "fetched", "path": str(stream), "license": license_id, "revision": revision,
                              "sha256": sha(stream), "index_sha256": sha(stream.with_suffix(".idx")),
                              "sidecar_sha256": sha(stream.with_suffix(".json"))}
        origin = {"model": "configured/service", "request_ids": ["b-request", "a-repair"]}
        snapshot = {"version": 1, "mode": "fetched", "fetched_dir": str(fetched),
                    "steering": origin, "sources": sources,
                    "heldout": {"path": str(self.heldout), "generation": report["heldout_generation"],
                                "sha256": sha(self.heldout), "index_sha256": sha(self.heldout.with_suffix(".idx")),
                                "manifest_sha256": sha(manifest)}}
        self.sources.write_text(json.dumps(snapshot))
        self.plan.update(data=["source-b", "source-a"], assist=[origin])
        self.common[1] = str(self.root)
        return snapshot

    def checked_head(self):
        script = self.root / "local-cli"
        current = self.root / "current.json"
        script.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"file = Path({str(current)!r})\n"
            "state = json.loads(file.read_text())\n"
            "op = tuple(sys.argv[-2:])\n"
            "if op == ('chain', 'head'):\n"
            "    result = state['point']\n"
            "    if 'next' in state:\n"
            "        file.write_text(json.dumps(state['next']))\n"
            "elif sys.argv[-4:] == ['model', 'info', '--source', 'head']:\n"
            "    result = state['release']\n"
            "else:\n"
            "    sys.exit(1)\n"
            "print(json.dumps({'ok': True, 'data': result}))\n"
        )
        script.chmod(0o700)
        self.common.extend(["--nacre", str(script), "--export-root", str(self.root)])

        def inspect_export(path, inspection_path):
            limits = inspection_path.with_suffix(".limits.json")
            write_capacity(path, limits)
            code, result, _, stderr = run_trainer("inspect", "--node", str(self.root), "--model-dir",
                                                  str(path), "--rules", "a" * 64, "--limits", str(limits))
            self.assertEqual(code, 0, stderr)
            result["source"].update(export=str(path), job="export-job")
            inspection_path.write_text(json.dumps(result))
            binding = result["binding"]
            return {"point": binding["point"], "release": base64.urlsafe_b64encode(
                bytes.fromhex(binding["release"])).decode().rstrip("=")}

        return current, inspect_export

    def test_verified_fetched_recipe_replays_on_a_separately_checked_parent(self):
        snapshot = self.verified_fetched()
        current, inspect_export = self.checked_head()
        initial = inspect_export(self.export, self.inspection)
        advanced = self.root / "advanced.json"
        later_export = self.root / "advanced-export"
        disjoint = layout.Model.zero(layout.Config("tiny"))
        disjoint.tensors["mtp.enorm.weight"][0] = 1
        write_export(later_export, disjoint, height=4)
        later = inspect_export(later_export, advanced)
        current.write_text(json.dumps(initial | {"next": later}))
        code, result, _, err = self.attempt("verified")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(current.read_bytes()), later)
        payload = self.root / "verified" / "edit-payload.nbe"
        original = payload.read_bytes()
        _, _, ops, tail = edit.decode_ops(original)
        recipe = self.root / "verified" / "recipe.json"
        origin = json.loads(recipe.read_bytes())
        wire = edit.Reader(tail)
        self.assertEqual(wire.take(2), b"\x01\x00")
        self.assertEqual(wire.take(wire.count()), b"trainer/weight-space/v1")
        self.assertEqual((wire.count(), wire.count()), (0, 2))
        source_order = self.plan["data"]
        for source in source_order:
            stream = snapshot["sources"][source]
            self.assertEqual(wire.take(32), edit.recipe_input_hash(Path(stream["path"]).read_bytes()))
            self.assertEqual(wire.take(wire.count()), stream["license"].encode())
            self.assertEqual(wire.u8(), 0)
        self.assertEqual(wire.take(wire.count()), b"none")
        settings = wire.take(wire.count())
        self.assertEqual(settings[3:35].hex(), origin["source_model"]["binding"]["manifest"])
        self.assertEqual(wire.take(32), edit.seed_hash(self.plan["seed"]))
        self.assertEqual(wire.u8(), 1)
        self.assertEqual(wire.take(wire.count()), b"configured/service")
        self.assertEqual([wire.take(wire.count()).decode() for _ in range(wire.count())],
                         ["b-request", "a-repair"])
        self.assertEqual(wire.at, len(tail))

        def evaluate(at):
            args = ["--node", str(self.root), "--nacre", self.common[-3], "--export-root", str(self.root)]
            return run_trainer("evaluate", *args, "--application-inspection", str(at), "--payload", str(payload),
                               "--heldout", str(self.heldout), "--seq-len", "4", "--windows", "3", "--no-exact")

        code, evaluated, _, err = evaluate(advanced)
        self.assertEqual(code, 0, err)
        self.assertEqual(evaluated["payload"], result["payload"])
        self.assertEqual(payload.read_bytes(), original)
        self.assertEqual(evaluated["source_model"]["binding"]["point"], later["point"])
        self.assertEqual(evaluated["origin_model"]["binding"]["point"], initial["point"])
        self.assertEqual(evaluated["validation"]["targets"], result["validation_targets"])
        self.assertGreater(evaluated["validation"]["loss_before_ticks"], evaluated["validation"]["loss_after_ticks"])
        self.assertEqual(evaluated["gain"]["growth_charge"], 0)
        self.assertEqual(int.from_bytes(bytes.fromhex(evaluated["declaration"])[3:11], "little"), 4)

        recipe.write_text(json.dumps(origin | {"data": origin["data"][::-1]}))
        code, _, error, _ = evaluate(advanced)
        self.assertEqual(code, 2, error)
        self.assertIn("snapshot changed", error["error"])
        recipe.write_text(json.dumps(origin))
        changed = self.root / "trained-export"
        write_export(changed, applying.apply(disjoint, ops), height=5)
        lost = self.root / "lost.json"
        current.write_text(json.dumps(inspect_export(changed, lost)))
        code, _, error, _ = evaluate(lost)
        self.assertEqual(code, 4, error)
        self.assertIn("lost its strict validation improvement", error["error"])
        self.assertEqual(payload.read_bytes(), original)

    def test_verified_fetched_gradient_keeps_zero_parent_training(self):
        self.verified_fetched()
        hyper = {"seq_len": 4, "validation_windows": 2, "batch": 2,
                 "lr": .01, "warmup": 1, "device": "cpu"}
        plan = write_plan(self.root / "plan.json", **(self.plan | {"method": "gradient", "hyper": hyper,
                          "budget": {"seconds": 30, "steps": 8, "memory_gb": 1}}))
        out = self.root / "gradient"
        code, result, _, err = run_trainer("attempt", *self.common, "--inspection", str(self.inspection),
                                           "--plan", str(plan), "--sources", str(self.sources), "--out", str(out))
        self.assertEqual(code, 0, err)
        self.assertGreater(result["gain_per_token"], 0)
        _, _, _, tail = edit.decode_ops((out / "edit-payload.nbe").read_bytes())
        self.assertIn(b"trainer/gradient", tail)
        self.assertIn(b'"init_std":0.02', tail)
        self.assertNotIn(b'"device"', tail)

    def test_fetched_source_requires_prepared_digest_license_and_steering_order(self):
        snapshot = self.verified_fetched()
        swapped = dict(snapshot["steering"], request_ids=["a-repair", "b-request"])
        code, _, error, _ = self.attempt("bad-assist", assist=[swapped])
        self.assertEqual(code, 2, error)
        self.assertIn("checked contributor run", error["error"])
        entry = snapshot["sources"]["source-a"]
        license_id = entry["license"]
        entry["license"] = "other-license"
        self.sources.write_text(json.dumps(snapshot))
        code, _, error, _ = self.attempt("bad-license")
        self.assertEqual(code, 2, error)
        self.assertIn("license", error["error"])
        entry["license"] = license_id
        entry["sha256"] = entry["revision"]
        self.sources.write_text(json.dumps(snapshot))
        code, _, error, _ = self.attempt("bad-digest")
        self.assertEqual(code, 2, error)
        self.assertIn("prepared stream digest", error["error"])

    def test_parent_and_prepared_pins_are_checked_at_use(self):
        self.source.write_bytes(self.source.read_bytes()[:-4])
        code, _, error, _ = self.attempt("bad-data")
        self.assertEqual(code, 2, error)
        self.assertIn("digest", error["error"])
        write_stream(self.source, [[2, 3] * 200])
        write_export(self.export, self.model, height=4)
        code, _, error, _ = self.attempt("stale-parent")
        self.assertEqual(code, 2, error)
        self.assertIn("export index", error["error"])

    def test_overlapping_benchmark_is_refused_before_sampling(self):
        config = json.loads(self.sources.read_text())
        config["heldout"].update(write_stream(self.heldout, [[2, 3] * 7]))
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps({"heldout": {"tokens": 14, "documents": 1}}))
        config["heldout"]["manifest_sha256"] = sha(manifest)
        self.sources.write_text(json.dumps(config))
        code, _, error, _ = self.attempt("collision")
        self.assertEqual(code, 2, error)
        self.assertIn("shares held-out tokens", error["error"])


class MemoryFit(unittest.TestCase):
    def test_the_planned_counts_are_used_unchanged_or_refused(self):
        config = layout.Config("tiny")
        model = layout.Model.zero(config)
        hyper = {"windows": 2, "seq_len": 2, "rank": 8, "validation_windows": 1}
        two = analytic.memory_estimate(model, hyper, 0, True, True)
        one = analytic.memory_estimate(model, hyper | {"windows": 1}, 0, True, True)
        self.assertLess(one, two)
        roomy = methods.Budget({"memory_gb": 1}, torch.device("cpu"))
        with mock.patch.object(analytic, "peak_rss", return_value=0):
            self.assertEqual(analytic.fit_memory(model, hyper, 0, True, True, roomy), hyper)
        # Room for one window but not the planned two: refuse, never encode one.
        # (The process RSS check is not under test here.)
        tight = methods.Budget({"memory_gb": (one + two) / 2 / 0.9 / 1e9}, torch.device("cpu"))
        with mock.patch.object(analytic, "peak_rss", return_value=0), self.assertRaises(methods.OutOfBudget):
            analytic.fit_memory(model, hyper, 0, True, True, tight)


if __name__ == "__main__":
    unittest.main()
