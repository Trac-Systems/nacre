#!/usr/bin/env python3
"""Real-size trainer for contributors.

  trainer.py inspect  --node DATA
  trainer.py fit-growth --inspection FILE --scale FRACTION
  trainer.py attempt  --node DATA --plan PLAN.json --out DIR
  trainer.py evaluate --node DATA --payload DIR/edit-payload.nbe --heldout HELDOUT

Exit codes: 0 ok, 2 plan refused, 3 out of budget, 4 no gain found (JSON error on
stderr; 1 for any other failure). See README.md for plan fields and inputs.
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import apply as applying  # noqa: E402
import data as datasets  # noqa: E402
import edit  # noqa: E402
import growth  # noqa: E402
import layout  # noqa: E402
import methods  # noqa: E402
import node as nodes  # noqa: E402
from data import Refused  # noqa: E402

PLAN_FIELDS = {"method", "regions", "data", "budget", "hyper", "seed", "rationale", "assist", "growth"}
HYPER_FIELDS = {
    "gradient": {"lr", "batch", "seq_len", "quant", "clip", "weight_decay", "warmup", "init_std", "export", "rank",
                 "device", "validation_windows", "vocab_rows"},
    "grow": {"lr", "batch", "seq_len", "quant", "clip", "weight_decay", "warmup", "init_std", "export", "rank",
             "device", "structure", "validation_windows", "vocab_rows"},
    "weight-space": {"rank", "ridge", "windows", "quant", "seq_len", "scales", "device", "validation_windows"},
}
BUILDER = "nacre-contributor-trainer/1"
MAX_OPS = 65536


def fail(code, message, **extra):
    sys.stderr.write(json.dumps({"error": message, "code": code, **extra}) + "\n")
    sys.exit(code)


def log(message):
    sys.stderr.write(f"[trainer {time.strftime('%H:%M:%S')}] {message}\n")


def detect_profile(directory):
    path = os.path.join(directory, "config.json")
    if os.path.exists(path):
        config = json.load(open(path))
        if "nacre_adapter" in config:
            return "nacre"
        if config.get("hidden_size") == layout.PROFILES["tiny"][0]:
            return "tiny"
    disk = layout.read_safetensors(layout.checkpoint_files(directory)[:1])
    embed = disk.get("model.language_model.embed_tokens.weight")
    if embed is not None and embed.shape[1] == layout.PROFILES["tiny"][0]:
        return "tiny"
    return "nacre"


def load_model(args):
    """The current canonical model: a fresh CLI export, or --model-dir for a given export."""
    directory = args.model_dir
    source = {"model_dir": directory}
    if not directory:
        node = make_node(args)
        directory, status = node.export()
        source = {"export": directory, "job": status.get("job_id"), "head": node.head()}
    profile = args.profile or detect_profile(directory)
    model = layout.Model.load_dir(directory, profile)
    return model, source


def make_node(args):
    wrapper = json.loads(args.cli_wrapper) if args.cli_wrapper else None
    return nodes.Node(args.node, nacre=args.nacre, home=args.home, wrapper=wrapper, export_root=args.export_root)


def describe(model):
    config = model.config
    blocks = []
    for index, layer in enumerate(config.layers + [config.mtp]):
        ff = layer.ff
        entry = {"index": index if index < config.N else "mtp", "attention": layer.kind, "h": layer.h,
                 "shape": layer.shape, "ff": ff["type"], "width": ff["width"], "bypass": layer.bypass}
        if ff["type"] == "moe":
            entry["slots"] = len(ff["slots"])
            entry["enabled"] = sum(1 for _, en in ff["slots"] if en)
            entry["next_slot"] = max(s for s, _ in ff["slots"]) + 1
        blocks.append(entry)
    table = layout.tensor_table(config)
    cells = growth.cells(model)
    zero = sum(int((model.tensors[n] == 0).all()) for n, _ in table)
    return {
        "profile": config.profile, "H": config.H, "N": config.N, "V": config.V, "tensors": len(table),
        "parameters": cells, "all_zero_tensors": zero, "zero_model": zero == len(table), "blocks": blocks,
        "growth_layout": config.to_json(),
        "weight_space_memory": methods.weight_space_memory(config, table),
        "capacity": {
            "add_layer": {"next_index": config.N, "attention": "sparse" if config.N % 4 == 3 else "linear"},
            "widen_stride": 16,
            "grow_axes": None if config.tiny else ["H", "h", "B", "C", "A", "U", "W", "Q", "K", "J", "I"],
            "weight_domain": 16.0,
            "memory_gb_full_training": round(methods.memory_estimate(config, cells, 8, 128) / 1e9, 2),
        },
    }


def cmd_inspect(args):
    model, source = load_model(args)
    print(json.dumps({"ok": True, "source": source, **describe(model)}, indent=1))


def cmd_fit_growth(args):
    try:
        with open(args.inspection) as handle:
            inspection = json.load(handle)
        config = layout.Config.from_json(inspection["growth_layout"])
        config.V = inspection["V"]
        model = growth.shape_model(config)
        if growth.cells(model) != inspection["parameters"]:
            raise ValueError("the inspected layout and cell count differ")
        structure = None
        if args.structure is not None:
            structure = methods.plan_structure(model, json.loads(args.structure))
        result = growth.fit(model, structure, args.scale)
    except (OSError, ValueError, KeyError, IndexError, TypeError, RuntimeError) as error:
        result = {"reason": "the growth layout could not be sized: %s" % error}
    print(json.dumps(result))


def load_plan(path):
    plan = json.load(open(path))
    unknown = set(plan) - PLAN_FIELDS
    if unknown:
        raise Refused(f"unsupported plan fields {sorted(unknown)}")
    method = plan.get("method")
    if method not in HYPER_FIELDS:
        raise Refused(f"unsupported method {method}")
    hyper = plan.get("hyper", {}) or {}
    if set(hyper) - HYPER_FIELDS[method]:
        raise Refused(f"unsupported hyper fields for {method}: {sorted(set(hyper) - HYPER_FIELDS[method])}")
    if hyper.get("vocab_rows", "seen") not in ("seen", "all"):
        raise Refused("hyper.vocab_rows is seen or all")
    if hyper.get("export", "replace") not in ("replace", "low_rank"):
        raise Refused("hyper.export is replace or low_rank")
    if not isinstance(plan.get("data", []), list) or not plan.get("data"):
        raise Refused("data must be a nonempty list of sources")
    assist = plan.get("assist", []) or []
    if len(assist) > 1:
        raise Refused("one assisting model per edit (the recipe origin records one model)")
    for entry in assist:
        if set(entry) - {"model", "request_ids"} or not entry.get("model") or not entry.get("request_ids"):
            raise Refused("assist entries need model and request_ids")
    if not isinstance(plan.get("seed", 0), int):
        raise Refused("seed must be an integer")
    return plan


def data_entries(plan):
    out = []
    for entry in plan["data"]:
        if isinstance(entry, str):
            out.append((entry, 1.0))
        elif isinstance(entry, dict) and set(entry) <= {"source", "weight"} and "source" in entry:
            out.append((entry["source"], float(entry.get("weight", 1.0))))
        elif isinstance(entry, list) and len(entry) == 2:
            out.append((entry[0], float(entry[1])))
        else:
            raise Refused("data entries are a source ID, [ID, weight] or {source, weight}")
    return out


def recipe_for(plan, refs, optimizer):
    settings = json.dumps({"hyper": plan.get("hyper", {}), "regions": plan.get("regions", []),
                           "data": [[r["source"], r["content_hash"], r["weight"]] for r in refs],
                           "budget": plan.get("budget", {})}, sort_keys=True, separators=(",", ":")).encode()
    if len(settings) > 16384:
        settings = edit.blake3.blake3(settings).digest()
    recipe = {"method": f"trainer/{plan['method']}", "optimizer": optimizer, "settings": settings,
              "seed": edit.seed_hash(plan.get("seed", 0))}
    assist = plan.get("assist") or []
    if assist:
        recipe["model"] = assist[0]["model"]
        recipe["requests"] = list(assist[0]["request_ids"])
    else:
        recipe["builder"] = BUILDER
    return recipe


def ops_summary(ops):
    summary = {}
    for op in ops:
        summary[op["op"]] = summary.get(op["op"], 0) + 1
    cells = sum(op["region"].cells() for op in ops if "region" in op)
    return {"counts": summary, "cells": cells}


def cmd_attempt(args):
    plan = load_plan(args.plan)
    hyper = dict(plan.get("hyper", {}) or {})
    seed = int(plan.get("seed", 0))
    hyper["_seed"] = seed
    device = methods.device_for(hyper.get("device"))
    budget = methods.Budget(plan.get("budget"), device)
    model, source = load_model(args)
    sources = datasets.Sources(args.sources or os.environ.get("NACRE_TRAINER_SOURCES"))
    streams, refs = [], []
    for source_id, weight in data_entries(plan):
        tokens, ref = sources.load(source_id)
        ref["weight"] = weight
        streams.append(tokens)
        refs.append(ref)
    length = int(hyper.get("seq_len", 128))
    if not 2 <= length <= 2048:
        raise Refused("seq_len is 2..2048")
    mixture = datasets.Mixture(streams, [r["weight"] for r in refs], length, seed)
    validation = mixture.fixed(int(hyper.get("validation_windows", 8)), "valid")
    method = plan["method"]
    structure = []
    log(f"{method} on {model.config.profile} (N={model.config.N}, H={model.config.H}) device {device.type}")
    if method == "gradient":
        selection = methods.select(model, plan.get("regions", []))
        base_tensors, config = model.tensors, model.config
        trained, run = methods.gradient_train(model, selection, mixture, hyper, budget, device, log=log)
        ops = methods.export_ops(base_tensors, trained, config, hyper.get("export", "replace"),
                                 int(hyper.get("rank", 8)), selection=selection)
        optimizer = "adamw"
    elif method == "grow":
        structure = methods.plan_structure(model, hyper.get("structure"))
        if "growth" in plan:
            try:
                measured = growth.measure(growth.shape_model(model.config), structure)
            except (ValueError, KeyError, IndexError, RuntimeError):
                raise Refused("the current layout does not support the planned growth") from None
            if measured != plan["growth"]:
                raise Refused("the current layout changes the planned growth cell count or charge")
        neutral, grown, new_capacity = methods.grow(model, structure, float(hyper.get("init_std", 0.02)), seed)
        selection = methods.select(grown, plan.get("regions", [])) if plan.get("regions") else {}
        trained, run = methods.gradient_train(grown, selection, mixture, hyper, budget, device,
                                              extra_trainable=new_capacity, log=log)
        config = grown.config
        ops = structure + methods.export_ops(neutral.tensors, trained, config, hyper.get("export", "replace"),
                                             int(hyper.get("rank", 8)), selection=selection)
        optimizer = "adamw"
    else:
        selection = methods.select(model, plan.get("regions", []))
        updates = methods.weight_space(model, selection, mixture, hyper, budget, device, log=log)
        best = None
        for scale in hyper.get("scales", [0.25, 0.5, 1.0, 2.0, 4.0]):
            trial = methods.scaled_ops(model, updates, scale)
            child = applying.apply(model, trial)
            loss = methods.evaluate_windows(child.config, child.tensors, validation, device)
            log(f"scale {scale}: validation loss {loss:.5f}")
            if best is None or loss < best[0]:
                best = (loss, scale, trial)
        ops = best[2]
        run = {"scale": best[1], "seconds": budget.elapsed()}
        optimizer = "ridge-least-squares"
    if not [op for op in ops if op["op"] not in edit.STRUCTURAL]:
        raise methods.NoGain("training changed no stored value")
    if len(ops) > MAX_OPS:
        raise Refused(f"{len(ops)} operations exceed {MAX_OPS}")
    child = applying.apply(model, ops)
    before = methods.evaluate_windows(model.config, model.tensors, validation, device)
    after = methods.evaluate_windows(child.config, child.tensors, validation, device)
    kind = methods.payload_kind(structure, model.tensors, child.tensors)
    recipe = recipe_for(plan, refs, optimizer)
    raw = edit.encode_payload(kind, ops, recipe)
    pid = edit.payload_id(raw)
    os.makedirs(args.out, exist_ok=True)
    local = {"payload": pid.hex(), "bytes": len(raw), "kind": kind, "validation_windows": int(validation.shape[0]),
             "seq_len": length, "loss_before": before, "loss_after": after, "gain_per_token": before - after,
             "quant_emulation": True, "run": run, "ops": ops_summary(ops), "budget_seconds": budget.seconds,
             "elapsed": budget.elapsed(), "measured_memory_bytes": budget.measured()}
    full_recipe = {"payload": pid.hex(), "method": method, "kind": kind, "hyper": plan.get("hyper", {}),
                   "regions": plan.get("regions", []), "structure": structure, "seed": seed,
                   "data": refs, "assist": plan.get("assist", []), "rationale": plan.get("rationale", ""),
                   "embedded": {"method": recipe["method"], "optimizer": optimizer,
                                "origin": recipe.get("model") or recipe.get("builder")},
                   "source_model": source}
    json.dump(full_recipe, open(os.path.join(args.out, "recipe.json"), "w"), indent=1)
    json.dump(local, open(os.path.join(args.out, "local-eval.json"), "w"), indent=1)
    if after >= before:
        raise methods.NoGain(f"validation loss {before:.5f} -> {after:.5f}")
    with open(os.path.join(args.out, "edit-payload.nbe"), "wb") as f:
        f.write(raw)
    print(json.dumps({"ok": True, **local}))


def cmd_evaluate(args):
    raw = open(args.payload, "rb").read()
    pid = edit.payload_id(raw)
    kind, _, ops, _ = edit.decode_ops(raw)
    model, source = load_model(args)
    device = methods.device_for(args.device)
    child = applying.apply(model, ops)
    windows, heldout_hash = datasets.heldout_windows(args.heldout, args.seq_len, args.windows)
    before_rows = methods.window_losses(model.config, model.tensors, windows, device)
    after_rows = methods.window_losses(child.config, child.tensors, windows, device)
    before, after = float(before_rows.mean()), float(after_rows.mean())
    estimate = estimate_gain(before_rows, after_rows)
    result = {"ok": True, "payload": pid.hex(), "kind": kind,
              "heldout": {"content_hash": heldout_hash, "windows": int(windows.shape[0]),
                          "seq_len": int(windows.shape[1] - 1), "tokens": int(before_rows.numel()),
                          "loss_before": before, "loss_after": after, "gain_per_token": before - after},
              "gain": {"estimated": estimate["D"], "floor": FLOOR, "required": estimate["required"],
                       "se": estimate["se"], "family_targets": estimate["family_targets"],
                       "passes": estimate["passes"], "units": "2^-32 ticks"},
              "source_model": source}
    if args.no_exact:
        result["check_local"] = {"valid": False, "skipped": True}
    else:
        exact = make_node(args).build_and_check(raw, pid, approve=args.approve_build)
        verdict = exact.get("verdict") or {}
        result["check_local"] = {"valid": bool(verdict.get("valid", False)), "detail": verdict.get("detail"),
                                 "at": verdict.get("at"), "seconds": exact["seconds"], "state": exact["state"]}
        result["exact"] = exact
    print(json.dumps(result, indent=1, default=str))


FLOOR = 4295  # 06.Floor in raw 2^-32 ticks
ZSCORE = 8  # 06.ZScore
LOSS_FAMILIES = 1000


def estimate_gain(before, after):
    """Spec 05 acceptance estimated from held-out windows used as loss families.

    Per family d = (summed token loss gain) / 128 in 2^-32 ticks, D = mean d,
    se = s / sqrt(1000) for 1000 loss families, required = Floor + ZScore se.
    The exam's families, kinds and lengths differ, so this is an estimate.
    """
    tokens = before.shape[1]
    d = (before.double() - after.double()).sum(1) * 2.0 ** 32 / 128.0
    mean = float(d.mean())
    s = float(d.std()) if d.numel() > 1 else 0.0
    se = s / LOSS_FAMILIES ** 0.5
    required = FLOOR + ZSCORE * se
    return {"family_targets": int(tokens), "D": round(mean), "se": round(se), "required": round(required),
            "margin": round(mean - required), "passes": mean >= required, "units": "2^-32 ticks"}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    fit = sub.add_parser("fit-growth")
    fit.add_argument("--inspection", required=True)
    fit.add_argument("--scale", required=True, type=float)
    fit.add_argument("--structure")
    fit.add_argument("--nacre")
    for name in ("inspect", "attempt", "evaluate"):
        p = sub.add_parser(name)
        p.add_argument("--node", required=True, help="node data directory")
        p.add_argument("--nacre", help="nacre binary (default NACRE_BIN or nacre on PATH)")
        p.add_argument("--home", help="operator HOME for the CLI (default NACRE_HOME or HOME)")
        p.add_argument("--export-root", help="approved export root (default from approvals.json)")
        p.add_argument("--model-dir", help="use this exported model folder instead of exporting")
        p.add_argument("--profile", choices=["nacre", "tiny"])
        p.add_argument("--cli-wrapper", help="JSON list prefixed to every CLI call (tests: sandbox)")
        if name == "attempt":
            p.add_argument("--plan", required=True)
            p.add_argument("--out", required=True)
            p.add_argument("--sources", help="sources file (default NACRE_TRAINER_SOURCES)")
        if name == "evaluate":
            p.add_argument("--payload", required=True)
            p.add_argument("--heldout", required=True, help="held-out token file (u32 LE)")
            p.add_argument("--seq-len", type=int, default=256)
            p.add_argument("--windows", type=int, default=16)
            p.add_argument("--device")
            p.add_argument("--no-exact", action="store_true", help="skip the node's work check-local")
            p.add_argument("--approve-build", action="store_true",
                           help="set this payload as the principal's build_payload in training/policy.json")
    args = parser.parse_args()
    try:
        {"inspect": cmd_inspect, "fit-growth": cmd_fit_growth,
         "attempt": cmd_attempt, "evaluate": cmd_evaluate}[args.command](args)
    except Refused as error:
        fail(2, str(error))
    except methods.OutOfBudget as error:
        fail(3, str(error))
    except methods.NoGain as error:
        fail(4, str(error))
    except nodes.NodeError as error:
        fail(1, str(error))
    except __import__("torch").OutOfMemoryError as error:
        fail(3, f"device memory: {error}")


if __name__ == "__main__":
    main()
