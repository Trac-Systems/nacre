#!/usr/bin/env python3
"""Real-size trainer for contributors.

  trainer.py inspect  --node DATA
  trainer.py fit-growth --inspection FILE --scale FRACTION
  trainer.py attempt  --node DATA --plan PLAN.json --out DIR
  trainer.py evaluate --node DATA --payload DIR/edit-payload.nbe --heldout HELDOUT
  trainer.py reexport --node DATA --checkpoint DIR/checkpoint-ID --out COMPACT ...

Exit codes: 0 ok, 2 plan refused, 3 out of budget, 4 no gain found (JSON error on
stderr; 1 for any other failure). See README.md for plan fields and inputs.
"""
import argparse
import hashlib
import json
import math
import os
import re
import struct
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# Set the numerical backend's thread configuration before importing NumPy.
for variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS", "VECLIB_MAXIMUM_THREADS",
                 "BLIS_NUM_THREADS"):
    os.environ[variable] = "1"

import apply as applying  # noqa: E402
import analytic  # noqa: E402
import checkpoint  # noqa: E402
import data as datasets  # noqa: E402
import edit  # noqa: E402
import exact  # noqa: E402
import fitting  # noqa: E402
import growth  # noqa: E402
import layout  # noqa: E402
import methods  # noqa: E402
import node as nodes  # noqa: E402
import sizing  # noqa: E402
from data import Refused  # noqa: E402

PLAN_FIELDS = {"method", "regions", "data", "budget", "hyper", "seed", "rationale", "assist", "growth"}
HYPER_FIELDS = {
    "gradient": {"lr", "batch", "seq_len", "quant", "clip", "weight_decay", "warmup", "init_std", "export", "rank",
                 "device", "validation_windows", "vocab_rows", *methods.EARLY_STOP_DEFAULTS},
    "grow": {"lr", "batch", "seq_len", "quant", "clip", "weight_decay", "warmup", "init_std", "export", "rank",
             "device", "structure", "validation_windows", "vocab_rows", *methods.EARLY_STOP_DEFAULTS},
    "weight-space": {"rank", "ridge", "windows", "quant", "seq_len", "scales", "device", "validation_windows"},
}
BUILDER = "nacre-contributor-trainer/1"
MODEL_ID = re.compile(r"[A-Za-z0-9/_.-]{1,128}")
REQUEST_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


def fail(code, message, **extra):
    sys.stderr.write(json.dumps({"error": message, "code": code, **extra}) + "\n")
    sys.exit(code)


def log(message):
    sys.stderr.write(f"[trainer {time.strftime('%H:%M:%S')}] {message}\n")


def detect_profile(directory):
    path = os.path.join(directory, "config.json")
    if os.path.exists(path):
        config, _ = datasets.read_json(path)
        if "nacre_adapter" in config:
            return "nacre"
        if config.get("hidden_size") == layout.PROFILES["tiny"][0]:
            return "tiny"
    for path in layout.checkpoint_files(directory):
        with open(path, "rb") as handle:
            length = struct.unpack("<Q", handle.read(8))[0]
            if not 0 < length <= min(100_000_000, os.fstat(handle.fileno()).st_size - 8):
                raise Refused("invalid safetensors header length")
            embed = json.loads(handle.read(length)).get("model.language_model.embed_tokens.weight")
        if embed is not None:
            return "tiny" if embed["shape"][1] == layout.PROFILES["tiny"][0] else "nacre"
    return "nacre"


def load_model(args, inspection=None, check=lambda: None, reserve=None, *, historical=False):
    """The current canonical model: a fresh CLI export, or --model-dir for a given export."""
    expected = inspection.get("binding") if inspection else None
    if inspection is not None and (inspection.get("ok") is not True or not isinstance(expected, dict)):
        raise Refused("a successful checked export inspection is required")
    directory = args.model_dir
    source = {"model_dir": directory}
    if expected and not isinstance(inspection.get("source"), dict):
        raise Refused("inspection has no parent export")
    node = make_node(args) if expected and inspection["source"].get("export") and not historical else None
    if expected and not directory:
        directory = inspection["source"].get("export") or inspection["source"].get("model_dir")
        if not directory:
            raise Refused("inspection has no parent export")
        source = inspection["source"]
    if not directory:
        if args.command != "inspect":
            raise Refused("live training and evaluation require a checked inspection")
        if not args.rules or not args.limits:
            raise Refused("a live export needs pinned --rules and --limits")
        node = make_node(args)
        head = node.head()
        directory, status = node.export()
        index, point = node.export_index(status)
        if point != head:
            raise Refused("checked point changed during export")
        source = {"export": directory, "job": status.get("job_id"), "head": head}
    else:
        index = expected["index"] if expected else None
    if index or os.path.lexists(os.path.join(directory, "export-index.nbe")):
        if expected is None and args.command != "inspect":
            raise Refused("a checked export requires its saved inspection")
        inventory = layout.export_inventory(directory, index, reserve=reserve)[0]
        rules = expected.get("rules") if expected else args.rules
        if not isinstance(rules, str) or not datasets.DIGEST.fullmatch(rules):
            raise Refused("a checked export requires a rules digest")
        terms = expected.get("capacity") if expected else None
        if args.limits:
            supplied, _ = datasets.read_json(args.limits, pinned=True)
            supplied = sizing.checked_capacity(supplied, inventory, rules)
            if terms is not None and supplied != terms:
                raise Refused("active terms differ from the inspected terms")
            terms = supplied
        capacity = sizing.checked_capacity(terms, inventory, rules)
        if args.rules is not None and rules != args.rules:
            raise Refused("checked rules differ from the inspected rules")
        if node is not None:
            check_parent(node, inventory)

        def reserve_bound(size):
            if size > capacity["prices"]["memory_remaining"]:
                raise methods.OutOfBudget("parent export exceeds remaining local memory")
            if reserve is not None:
                reserve(size)

        model, binding = layout.load_export(directory, inventory["index"], check=check, reserve=reserve_bound)
        binding.update(rules=rules, limits=capacity["limits"], capacity=capacity)
        if expected and binding != expected:
            raise Refused("inspected parent binding no longer matches")
        source = source | {"binding": binding}
    else:
        if expected or args.rules or args.limits:
            raise Refused("parent export index is missing")
        profile = args.profile or detect_profile(directory)
        model = layout.Model.load_dir(directory, profile, check=check, reserve=reserve)
    if args.profile and model.config.profile != args.profile:
        raise Refused("parent profile differs from --profile")
    return model, source


def reusable_parent(origin, application):
    old, new = origin["point"], application["point"]
    if (origin["rules"] != application["rules"]
            or any(old[key] != new[key] for key in ("network", "fork"))
            or new != old and int(new["height"]) <= int(old["height"])):
        raise Refused("the application parent differs in domain, rules or branch position")


def check_parent(node, binding):
    if node.release() != binding["release"] or node.head() != binding["point"]:
        raise Refused("the inspected release is no longer the checked head")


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
    zero = len(table) - len(layout.tensor_state(model))
    near_zero = zero != len(table) and layout.near_zero(model)
    shapes = dict(table)
    return {
        "profile": config.profile, "H": config.H, "N": config.N, "V": config.V, "tensors": len(table),
        "parameters": cells, "all_zero_tensors": zero, "zero_model": zero == len(table), "blocks": blocks,
        "near_zero": near_zero,
        "regions": [{"name": name, "shape": shape, "ordinal": ordinal}
                    for ordinal, (name, shape) in enumerate(table)
                    if name in layout.REGIONS or (zero != len(table) and not name.startswith("mtp."))],
        "weight_space_regions": [{"name": name, "shape": shapes[name], "ordinal": model.ordinal(name)}
                                 for name in layout.REGIONS],
        "growth_layout": config.to_json(),
        "weight_space_memory": methods.weight_space_memory(config, table),
        "analytic_weight_space_memory": {"default_bytes": analytic.memory_estimate(
            model, analytic.DEFAULTS, 0, zero == len(table), True), "stored_bytes": cells * 4},
        "capacity": {
            "add_layer": {"next_index": config.N, "attention": "sparse" if config.N % 4 == 3 else "linear"},
            "widen_stride": 16,
            "grow_axes": None if config.tiny else ["H", "h", "B", "C", "A", "U", "W", "Q", "K", "J", "I"],
            "weight_domain": 16.0,
            "stored_bytes": cells * 4,
            "memory_gb_full_training": round(methods.memory_estimate(config, cells, 8, 128) / 1e9, 2),
        },
    }


def cmd_inspect(args):
    if args.rules is not None and not datasets.DIGEST.fullmatch(args.rules):
        raise Refused("rules must be a lowercase digest")
    started = time.monotonic()
    model, source = load_model(args)
    binding = source.get("binding")
    inspection = {"ok": True, "source": source, "binding": binding, **describe(model)}
    if args.sources:
        if not 2 <= args.seq_len <= 2048:
            raise Refused("seq_len must be in [2,2048]")
        limits = binding["limits"] if binding else edit.LIMITS
        sources = datasets.Sources(args.sources, args.node, limits=limits)
        inventory = []
        reserved = 0
        if binding:
            resident = growth.cells(model) * 4
            prices = binding["capacity"]["prices"]

            def check_inventory_time():
                if (time.monotonic() - started) * 1000 >= prices["device_millis_remaining"]:
                    raise methods.OutOfBudget("source inspection exceeded remaining device time")

            def reserve_inventory(size):
                nonlocal reserved
                reserved += size
                if resident + reserved * 10 > prices["memory_remaining"]:
                    raise methods.OutOfBudget("source inspection exceeded remaining memory")
                check_inventory_time()

            sources.reserve, sources.check = reserve_inventory, check_inventory_time
        for ident in sources.entries:
            reserved = 0
            try:
                tokens, offsets, ref = sources.load(ident, indexed=True)
                _, train, valid = datasets.source_pools(tokens, offsets)
                inventory.append({"source": ident, "tokens": ref["tokens"], "records": len(offsets) - 1,
                                  "training_pairs": train.count, "validation_pairs": valid.count,
                                  "ready": train.count >= args.seq_len and valid.count > 0})
                del tokens, offsets, train, valid
            except Refused as error:
                inventory.append({"source": ident, "ready": False, "reason": str(error)})
        reserved = 0
        inspection["data"] = inventory
        inspection["heldout"] = sources.verify_heldout()

    print(json.dumps(inspection, indent=1))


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
    plan, _ = datasets.read_json(path)
    unknown = set(plan) - PLAN_FIELDS
    if unknown:
        raise Refused(f"unsupported plan fields {sorted(unknown)}")
    method = plan.get("method")
    if not isinstance(method, str) or method not in HYPER_FIELDS:
        raise Refused("unsupported method")
    hyper = plan.get("hyper", {})
    if not isinstance(hyper, dict):
        raise Refused("hyper must be an object")
    if set(hyper) - HYPER_FIELDS[method]:
        raise Refused(f"unsupported hyper fields for {method}: {sorted(set(hyper) - HYPER_FIELDS[method])}")
    for key, lo, hi in (("seq_len", 2, 2048), ("validation_windows", 1, 128), ("rank", 1, 64),
                        ("batch", 1, 128), ("warmup", 0, 100000), ("windows", 1, 128),
                        ("eval_every", 1, 100000), ("patience", 1, 100000)):
        if key in hyper and (type(hyper[key]) is not int or not lo <= hyper[key] <= hi):
            raise Refused(f"{key} must be an integer in [{lo},{hi}]")
    for key, lo, hi in (("lr", 1e-7, 0.01), ("clip", 0.01, 100), ("weight_decay", 0, 0.1), ("ridge", 0, 1000),
                        ("min_delta", 0, 1)):
        if key in hyper:
            analytic.bounded_real(hyper[key], lo, hi, key)
    if "quant" in hyper and type(hyper["quant"]) is not bool:
        raise Refused("quant must be Boolean")
    if "device" in hyper and hyper["device"] not in ("cpu", "cuda", "mps"):
        raise Refused("device must be cpu, cuda or mps")
    if hyper.get("vocab_rows", "seen") not in ("seen", "all"):
        raise Refused("hyper.vocab_rows is seen or all")
    if hyper.get("export", "replace") not in ("replace", "low_rank"):
        raise Refused("hyper.export is replace or low_rank")
    if method in ("gradient", "grow"):
        methods.init_scale(hyper.get("init_std", methods.DEFAULT_INIT_STD))
    if method == "grow" and "structure" in hyper:
        if not isinstance(hyper["structure"], list) or not 1 <= len(hyper["structure"]) <= 32:
            raise Refused("structure requires 1..32 steps")
    if "scales" in hyper:
        scales = hyper["scales"]
        if not isinstance(scales, list) or not 1 <= len(scales) <= 32:
            raise Refused("scales must contain 1..32 values")
        for scale in scales:
            analytic.bounded_real(scale, 0.000001, 100, "scale")
    if not isinstance(plan.get("data"), list) or not 1 <= len(plan["data"]) <= 16:
        raise Refused("data must name 1..16 sources")
    assist = plan.get("assist", [])
    if not isinstance(assist, list) or len(assist) > 1:
        raise Refused("one assisting model per edit")
    for entry in assist:
        validate_origin(entry)
    seed = plan.get("seed", 0)
    if type(seed) is not int or not 0 <= seed < 1 << 32:
        raise Refused("seed must be a u32")
    return plan


def validate_origin(entry):
    if not isinstance(entry, dict) or set(entry) != {"model", "request_ids"}:
        raise Refused("assist entries need model and request_ids")
    model, ids = entry["model"], entry["request_ids"]
    if not isinstance(model, str) or not MODEL_ID.fullmatch(model) or model.lower() in ("off", "auto"):
        raise Refused("invalid assisting model ID")
    if (not isinstance(ids, list) or not 1 <= len(ids) <= 256
            or any(not isinstance(i, str) or not REQUEST_ID.fullmatch(i) for i in ids) or len(set(ids)) != len(ids)):
        raise Refused("assist requires 1..256 distinct provider request IDs")


def data_entries(plan):
    out = []
    for entry in plan["data"]:
        if isinstance(entry, str):
            source, weight = entry, 1
        elif isinstance(entry, dict) and set(entry) <= {"source", "weight"} and "source" in entry:
            source, weight = entry["source"], entry.get("weight", 1)
        elif isinstance(entry, list) and len(entry) == 2:
            source, weight = entry
        else:
            raise Refused("data entries are a source ID, [ID, weight] or {source, weight}")
        if not isinstance(source, str) or not datasets.SOURCE_ID.fullmatch(source):
            raise Refused("invalid source ID")
        if type(weight) not in (int, float) or not 0 < weight <= 1000:
            raise Refused("source weights must be finite and in (0,1000]")
        out.append((source, float(weight)))
    if len({s for s, _ in out}) != len(out):
        raise Refused("data sources must be distinct")
    return out


def teacher_origin(sources, refs):
    """Combine the retained dependencies, preserving first use of each run."""
    model = None
    runs, by_id = {}, {}
    for shard, ref in enumerate(refs):
        names = ref.get("teacher")
        if not isinstance(names, list) or len(names) != 1:
            raise Refused("teacher sidecar requires one origin")
        name = names[0]
        validate_origin(name)
        if model is not None and name["model"] != model:
            raise Refused("selected sources have different teacher IDs")
        model = name["model"]
        dependencies = ref.get("runs")
        if not isinstance(dependencies, list) or not dependencies:
            raise Refused("teacher sidecar lacks retained run dependencies")
        seen = set()
        for run in dependencies:
            if (not isinstance(run, dict) or not isinstance(run.get("run"), str) or not run["run"]
                    or run.get("model") != model or not isinstance(run.get("steps"), list) or not run["steps"]):
                raise Refused("invalid retained run")
            key = run["run"]
            steps = runs.setdefault(key, {})
            for step in run["steps"]:
                if not isinstance(step, dict):
                    raise Refused("invalid retained step")
                j, ident, digest = step.get("step"), step.get("request_id"), step.get("digest")
                if (type(j) is not int or j < 0 or not isinstance(ident, str) or not REQUEST_ID.fullmatch(ident)
                        or not isinstance(digest, str) or not datasets.DIGEST.fullmatch(digest)):
                    raise Refused("invalid retained request evidence")
                identity = (key, j, digest)
                if by_id.setdefault(ident, identity) != identity or steps.setdefault(j, ident) != ident:
                    raise Refused("colliding request evidence")
                seen.add(ident)
        if seen != set(name["request_ids"]):
            raise Refused(f"retained requests differ from prepared source {shard + 1}")
    ordered = [steps[j] for steps in runs.values() for j in sorted(steps)]
    steering = sources.steering
    if steering is not None:
        validate_origin(steering)
        if steering["model"] != model or any(i in by_id for i in steering["request_ids"]):
            raise Refused("steering conflicts with the selected teacher evidence")
        ordered.extend(steering["request_ids"])
    origin = {"model": model, "request_ids": ordered}
    validate_origin(origin)
    return origin


def check_origin(sources, refs, assist):
    if sources.teacher and assist != [teacher_origin(sources, refs)]:
        raise Refused("the plan origin differs from the selected teacher and steering evidence")
    if sources.fetched:
        validate_origin(sources.steering)
        if assist != [sources.steering]:
            raise Refused("the plan origin differs from the checked contributor run")


def recipe_for(plan, refs, optimizer, settings=None, *, teacher=False, fetched=False):
    verified = teacher or fetched
    if settings is None:
        hyper = plan.get("hyper", {})
        options = {"hyper": hyper, "regions": plan.get("regions", []),
                   "data": [[r["source"], r["content_hash"], r["weight"]] for r in refs],
                   "budget": plan.get("budget", {})}
        if "fit" in plan:
            options["fit"] = plan["fit"]
        if verified:
            # The checked recipe accepts training hyperparameters only; the
            # device and the validation schedule stay in the private record.
            private = {"device", *methods.EARLY_STOP_DEFAULTS}
            options["hyper"] = {key: value for key, value in hyper.items() if key not in private}
        settings = json.dumps(options, sort_keys=True, separators=(",", ":")).encode()
        # Preserve the legacy settings representation.
        if len(settings) > edit.LIMITS["settings_bytes"] and not verified and "fit" not in plan:
            settings = edit.blake3.blake3(settings).digest()
    method = analytic.METHOD if optimizer == "none" and plan["method"] == "weight-space" else f"trainer/{plan['method']}"
    recipe = {"method": method, "optimizer": optimizer, "settings": settings,
              "seed": edit.seed_hash(plan.get("seed", 0))}
    assist = plan.get("assist") or []
    if assist:
        if len(assist) != 1:
            raise Refused("one assisting model per edit")
        validate_origin(assist[0])
        recipe.update(model=assist[0]["model"], requests=list(assist[0]["request_ids"]),
                      data=[{"content_hash": bytes.fromhex(r["content_hash"]), "license": r["license"]} for r in refs])
    elif verified:
        raise Refused("verified training requires a model recipe")
    else:
        recipe["builder"] = BUILDER
    return recipe


def ops_summary(ops):
    summary = {}
    for op in ops:
        summary[op["op"]] = summary.get(op["op"], 0) + 1
    cells = sum(op["region"].cells() for op in ops if "region" in op)
    return {"counts": summary, "cells": cells}


def read_inspection(path, reserve=None):
    if path:
        inspection, _ = datasets.read_json(path, pinned=True, reserve=reserve)
        return inspection
    return None


def write_output(path, data, check=lambda: None):
    directory = os.path.dirname(path)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as handle:
            temp = handle.name
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        check()
        os.replace(temp, path)
        checkpoint.sync_directory(directory)
    finally:
        if temp is not None and os.path.exists(temp):
            os.unlink(temp)


def clear_payload(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def recheck_inputs(sources, refs, *, streams=None, indices=None):
    heldout = sources.verify_heldout()
    for ref in refs:
        tokens, offsets, current = sources.load(ref["source"], indexed=True)
        if current | {"weight": ref["weight"]} != ref:
            raise Refused("selected input or approval changed during the attempt")
        if streams is not None:
            streams.append(tokens)
            indices.append(offsets)
    return heldout


def validation_windows(plan, refs, streams, indices):
    hyper = plan.get("hyper", {})
    mixture = datasets.IndexedMixture(streams, indices, [ref["weight"] for ref in refs],
                                      hyper.get("seq_len", 128), plan.get("seed", 0))
    return mixture.fixed_validation(hyper.get("validation_windows", 8))


def validation_binding(windows, locations):
    digest = hashlib.sha256()
    digest.update(struct.pack("<I", len(windows)))
    targets = 0
    for window in windows:
        digest.update(struct.pack("<I", len(window)))
        for fragment in window:
            targets += len(fragment) - 1
            digest.update(struct.pack("<I", len(fragment)))
            digest.update(fragment.tobytes())
    return {"sha256": digest.hexdigest(), "targets": targets, "windows": locations}


def live_capacity(binding):
    return binding.get("capacity") if binding else None


def set_live_resources(budget, capacity):
    if capacity:
        terms = capacity["prices"]
        budget.limit_memory(terms["memory_remaining"])
        budget.seconds = min(budget.seconds, terms["device_millis_remaining"] / 1000)
        budget.check()


def resident_bytes(*tensor_groups):
    sizes = {}
    for tensors in tensor_groups:
        for tensor in tensors.values():
            storage = tensor.untyped_storage()
            sizes[storage.data_ptr()] = storage.nbytes()
    return sum(sizes.values())


def pending_storage(capacity, saved_bytes):
    if capacity is None:
        return None
    local = capacity["prices"]["storage_remaining"]
    return capacity | {"prices": capacity["prices"] | {"storage_remaining": max(0, local - saved_bytes)}}


def checkpoint_size(reference):
    return sum(entry.stat(follow_symlinks=False).st_size for entry in os.scandir(reference["path"])
               if entry.is_file(follow_symlinks=False))


def staged_payload(path, kind, ops, embedded, pricing, model, state, names, expected_layout,
                   budget, capacity, *, expected=None):
    """Write, recount, hash and replay through the pinned temporary descriptor."""
    charges, declaration, tail = pricing.measure(kind, ops, embedded)
    if expected is not None and (charges["payload_bytes"], declaration) != expected:
        raise Refused("selected edit measurement changed before publication")
    sizing.within(charges["payload_bytes"] + charges["protected_bytes"],
                  sizing.storage_available(os.path.dirname(path), capacity), "local edit storage")
    fd, temporary = tempfile.mkstemp(prefix=".edit-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w+b") as output:
            edit.write_payload(output, kind, ops, tail, check=budget.check)
            if output.tell() != charges["payload_bytes"]:
                raise Refused("encoded edit length differs from its count")
            output.flush()
            os.fsync(output.fileno())
            output.seek(0)
            raw = output.read(charges["payload_bytes"] + 1)
            pid = verify_emission(raw, kind, embedded, pricing, model, charges, declaration, state,
                                  names, expected_layout, budget)
        budget.check()
        return temporary, pid, charges, declaration
    except BaseException:
        os.unlink(temporary)
        raise


def verify_emission(raw, kind, embedded, pricing, model, charges, declaration, state, names, expected_layout, budget):
    decoded_kind, rebase, decoded, tail = edit.decode_ops(raw, pricing.live)
    try:
        measured, declared, encoded_recipe = pricing.measure(decoded_kind, decoded, embedded, rebase=rebase)
        if (rebase or decoded_kind != kind or tail != encoded_recipe or measured != charges
                or len(raw) != measured["payload_bytes"] or declared != declaration):
            raise Refused("decoded edit does not match the measured edit")
        child = applying.apply(model, decoded, check=budget.check)
        if child.config.to_json() != expected_layout or fitting.state_digest(child, names, budget.check) != state:
            raise Refused("decoded edit replay differs from the selected state")
        return edit.payload_id(raw).hex()
    finally:
        decoded.clear()


def finish_payload(path, staged, private_recipe, local, check):
    temporary = staged[0]
    directory = os.path.dirname(path)
    try:
        write_output(os.path.join(directory, "recipe.json"), checkpoint.canonical(private_recipe), check)
        write_output(os.path.join(directory, "local-eval.json"), checkpoint.canonical(local), check)
        check()
        os.replace(temporary, path)
        checkpoint.sync_directory(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def local_result(pid, kind, ops, plan, run, budget, targets, before, after, *, report=None, analytic_run=False):
    return {"ok": True, "payload": pid, "bytes": report["payload_bytes"], "kind": kind, "validation_windows":
            plan.get("hyper", {}).get("validation_windows", 8), "validation_targets": targets,
            "seq_len": plan.get("hyper", {}).get("seq_len", 128), "loss_before": before, "loss_after": after,
            "gain_per_token": before - after, "quant_emulation": True, "run": run, "ops": ops_summary(ops),
            "budget_seconds": budget.seconds, "elapsed": budget.elapsed(), "measured_memory_bytes":
            analytic.peak_rss() if analytic_run else budget.measured(), "charges": report}


def private_recipe(plan, refs, embedded, pid, kind, source, structure):
    return {"payload": pid, "method": plan["method"], "kind": kind, "hyper": plan.get("hyper", {}),
            "regions": plan.get("regions", []), "structure": structure, "seed": plan.get("seed", 0),
            "budget": plan.get("budget", {}), "data": refs, "assist": plan.get("assist", []),
            "rationale": plan.get("rationale", ""), "source_model": source,
            "embedded": {"method": embedded["method"], "optimizer": embedded["optimizer"],
                         "origin": embedded.get("model") or embedded.get("builder")}}


def add_fit_binding(private, fit, requested, reference, declaration):
    private.update(fit=fit.plan["fit"], retained_count=fit.retained, requested_plan=requested,
                   checkpoint=reference, declaration=declaration.hex())
    return private


def cmd_attempt(args):
    payload = os.path.join(args.out, "edit-payload.nbe")
    clear_payload(payload)
    requested = plan = load_plan(args.plan)
    method = plan["method"]
    entries = data_entries(plan)
    selected = [source for source, _ in entries]
    sources_path = args.sources or os.environ.get("NACRE_TRAINER_SOURCES")
    sources = datasets.Sources(sources_path, args.node, strict=bool(args.inspection or args.analytic),
                               selected=selected)
    bound = sources.strict
    verified = sources.teacher or sources.fetched
    analytic_run = method == "weight-space" and bound and (verified or args.analytic or sources.heldout is not None)
    if args.analytic and method != "weight-space":
        raise Refused("--analytic needs method weight-space")
    inspection = read_inspection(args.inspection)
    if bound and (inspection is None or not isinstance(inspection.get("binding"), dict)
                  or not isinstance(inspection["binding"].get("rules"), str)
                  or not datasets.DIGEST.fullmatch(inspection["binding"]["rules"])):
        raise Refused("a checked parent inspection with a rules binding is required")
    hyper = dict(plan.get("hyper", {}))
    if analytic_run:
        hyper = analytic.validate_hyper(hyper)
        plan = plan | {"hyper": hyper, "regions": plan.get("regions", list(layout.REGIONS))}
    elif method in ("gradient", "grow"):
        hyper.setdefault("init_std", methods.DEFAULT_INIT_STD)
        plan = plan | {"hyper": hyper}
    seed = plan.get("seed", 0)
    device = methods.device_for("cpu" if analytic_run else hyper.get("device"))
    budget = methods.Budget(plan.get("budget"), device)
    check = (lambda: analytic.checkpoint(budget)) if analytic_run else budget.check

    sources.check = check
    model, source = load_model(args, inspection, check,
                               lambda size: budget.require(size, "parent export"))
    parent = source.get("binding")
    capacity = live_capacity(parent)
    set_live_resources(budget, capacity)
    limits = parent["limits"] if parent else edit.LIMITS
    sources.limits = limits
    model_bytes = growth.cells(model) * 4
    loaded_bytes = 0

    def reserve(size):
        nonlocal loaded_bytes
        loaded_bytes += size
        budget.require(model_bytes + loaded_bytes * 10, "prepared input and index buffers")
        check()

    sources.reserve = reserve
    streams, indices, refs = [], [], []
    for source_id, weight in entries:
        tokens, offsets, ref = sources.load(source_id, indexed=True)
        ref["weight"] = weight
        streams.append(tokens)
        indices.append(offsets)
        refs.append(ref)
    heldout = None
    if sources.heldout:
        held_tokens, held_offsets, heldout = sources.open_heldout()
        budget.require(model_bytes + loaded_bytes * 10 + 64 * len(held_tokens), "held-out exclusion")
        datasets.check_exclusion(held_tokens, held_offsets, streams, indices, check)
        del held_tokens, held_offsets
    if analytic_run and heldout is None:
        raise Refused("analytic weight-space needs a frozen held-out binding")
    if heldout and any(ref["sha256"] == heldout["sha256"] for ref in refs):
        raise Refused("a selected training stream is the entire held-out stream")
    if len({r["sha256"] for r in refs}) != len(refs) and bound:
        raise Refused("selected prepared streams must be distinct")
    check_origin(sources, refs, plan.get("assist"))

    def recipe(p, inputs, optimizer, settings=None):
        return recipe_for(p, inputs, optimizer, settings, teacher=sources.teacher, fetched=sources.fetched)

    os.makedirs(args.out, mode=0o700, exist_ok=True)
    structure = []
    private = {}
    saved = fitted = None
    log(f"{method} on {model.config.profile} (N={model.config.N}, H={model.config.H}) device {device.type}")
    height = int(parent["point"]["height"]) if parent else 0
    validation = locations = None
    if analytic_run:
        active = layout.tensor_state(model, check)
        settings = analytic.settings(plan, parent["manifest"], analytic.FIRST, 0,
                                     range(plan["hyper"]["rank"]), refs)
        edit.encode_recipe(recipe(plan, refs, "none", settings), limits)
        kind, ops, embedded, plan, private, targets = analytic.train(
            model, active, streams, indices, refs, plan, parent, limits, budget, recipe, log,
            capacity=capacity, output_dir=args.out)
        before = private["validation_before_ticks"] / (targets * 2**32)
        after = private["validation_after_ticks"] / (targets * 2**32)
        run = {"scale": private["scale"], "seconds": budget.elapsed(), "branch": private["branch"],
               "scale_index": private["scale_index"], "columns": private["columns"]}
        pricing = sizing.Pricing(model, model, [], limits, height, capacity, check=check)
        validation, locations = validation_windows(plan, refs, streams, indices)
    else:
        length = hyper.get("seq_len", 128)
        mixture = datasets.IndexedMixture(streams, indices, [r["weight"] for r in refs], length, seed)
        validation, locations = mixture.fixed_validation(hyper.get("validation_windows", 8))
        optimizer = "ridge-least-squares" if method == "weight-space" else "adamw"
        embedded = recipe(plan, refs, optimizer)
        edit.encode_recipe(embedded, limits)
        if method == "weight-space":
            kind, ops, before, after, targets, run, pricing = legacy_weight_space(
                model, plan, mixture, validation, budget, device, embedded, limits, capacity, height)
        else:
            # Everything the checkpoint needs is measured before training, so a
            # completed validation checkpoint is never lost to a later deadline.
            frequency = mixture.frequencies(model.config.V, check)
            base, trained, structure, run = train_delta(
                method, model, plan, mixture, validation, budget, device, limits, capacity, height,
                input_bytes=sum(s.nbytes + 40 * len(i) for s, i in zip(streams, indices, strict=True)))
            plan = plan | {"hyper": hyper | {"batch": run["batch"]}}
            metadata = {"plan": plan, "requested_plan": requested, "structure": structure, "source_model": source,
                        "inspection": os.path.abspath(args.inspection) if bound else None,
                        "sources": os.path.abspath(sources_path), "sources_sha256": sources.binding_digest(selected),
                        "data": refs, "provision": "teacher" if sources.teacher else "fetched" if sources.fetched else None,
                        "heldout": heldout, "run": run, "device": str(device), "deadline": time.time() +
                        max(0, budget.seconds - budget.elapsed()), "memory_bytes": budget.memory,
                        "validation": validation_binding(validation, locations)}
            saved = checkpoint.save(args.out, model, base, trained, metadata, validation, locations, frequency,
                                    PublicationBudget(budget), capacity)
            capacity = pending_storage(capacity, checkpoint_size(saved))
            inputs = sum(s.nbytes + 40 * len(i) for s, i in zip(streams, indices, strict=True))
            resident = resident_bytes(model.tensors, base.tensors, trained) + inputs + frequency.nbytes
            pricing = sizing.Pricing(model, base, structure, limits, height, capacity, check=check)
            fitted = fitting.fit(model, base, trained, structure, plan, validation, frequency, pricing,
                                 budget, device, lambda p: recipe(p, refs, optimizer), resident=resident,
                                 output_dir=args.out, capacity=capacity)
            kind, ops, embedded, plan = fitted.kind, fitted.ops, fitted.recipe, fitted.plan
            before, after, targets = fitted.before, fitted.after, fitted.targets
            del trained, base
        del mixture

    validation_pin = validation_binding(validation, locations)
    del streams, indices
    loaded_bytes = 0
    if bound or heldout is not None:
        if recheck_inputs(sources, refs) != heldout:
            raise Refused("held-out generation changed during the attempt")
        snapshot = sources.binding_digest(selected)
        current = datasets.Sources(sources_path, args.node, strict=bound, selected=selected)
        if current.binding_digest(selected) != snapshot:
            raise Refused("selected source snapshot changed during the attempt")
    if bound:
        directory = source.get("export") or source.get("model_dir")
        if layout.export_inventory(directory, parent["index"])[0]["release"] != parent["release"]:
            raise Refused("parent export changed during the attempt")
        if inspection["source"].get("export") and not verified:
            check_parent(make_node(args), parent)

    if not math.isfinite(before) or not math.isfinite(after):
        raise Refused("training comparison is nonfinite")
    if not after < before:
        raise methods.NoGain(f"validation loss {before:.5f} -> {after:.5f}")
    if fitted:
        names, state = fitted.names, fitted.state
        expected_layout = pricing.footprint.post.config.to_json()
        expected = fitted.charges["payload_bytes"], fitted.declaration
    else:
        child = applying.apply(model, ops, check=check)
        names = {name for name, tensor in child.tensors.items() if tensor is not model.tensors.get(name)}
        state = fitting.state_digest(child, names, check)
        expected_layout, expected = child.config.to_json(), None
        del child
    staged = staged_payload(payload, kind, ops, embedded, pricing, model, state, names, expected_layout,
                            budget, capacity, expected=expected)
    temporary, pid, charges, declaration = staged
    try:
        full_recipe = private_recipe(plan, refs, embedded, pid, kind, source, structure)
        if bound:
            full_recipe.update(inspection=os.path.abspath(args.inspection), sources=os.path.abspath(sources_path),
                               teacher=sources.teacher, sources_sha256=snapshot, heldout=heldout,
                               analytic=private or None, validation=validation_pin)
            if verified:
                full_recipe["provision"] = "teacher" if sources.teacher else "fetched"
        if fitted:
            charges.update({key: fitted.charges[key] for key in ("memory_peak", "storage_peak")})
            charges["checkpoint_bytes"] = checkpoint_size(saved)
            charges["storage_peak"] += charges["checkpoint_bytes"]
            original = {"payload": pid, "bytes": charges["payload_bytes"], "checkpoint_sha256": saved["sha256"],
                        "declaration": declaration.hex(), "fit": fitted.plan["fit"]}
            raw = checkpoint.canonical(original)
            checkpoint.atomic(os.path.join(saved["path"], "original.json"), raw)
            saved["original_sha256"] = hashlib.sha256(raw).hexdigest()
            add_fit_binding(full_recipe, fitted, requested, saved, declaration)
        if analytic_run:
            charges.update({key: private["charges"][key] for key in ("memory_peak", "storage_peak")})
        local = local_result(pid, kind, ops, plan, run, budget, targets, before, after,
                             report=charges, analytic_run=analytic_run)
        if saved:
            local.update(checkpoint=saved, fit=plan["fit"], retained_count=fitted.retained)
        finish_payload(payload, staged, full_recipe, local, check)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    print(json.dumps(local))


class PublicationBudget:
    """The attempt's budget while it persists completed training.

    Memory and storage still bind; the deadline does not, because the best
    validated weights already exist and are kept for export recovery."""

    def __init__(self, budget):
        self.budget = budget

    def __getattr__(self, name):
        return getattr(self.budget, name)

    def expired(self):
        return False

    def check(self):
        self.budget.check_measured()


def train_delta(method, model, plan, mixture, validation, budget, device, limits, capacity, height, *, input_bytes):
    hyper = plan["hyper"]
    train_hyper = hyper | {"_seed": plan.get("seed", 0)}
    structure = []
    base = grown = model
    new_capacity = ()
    if method == "grow":
        if capacity and fitting.all_zero(model, budget.check):
            raise Refused("growth requires a nonzero checked parent")
        structure = methods.plan_structure(model, hyper.get("structure"))
        shape = growth.shape_model(model.config)
        with __import__("torch").device("meta"):
            post_shape = applying.apply(shape, structure)
        sizing.Pricing(shape, post_shape, structure, limits, height, capacity, check=budget.check)
        if "growth" in plan and growth.measure(shape, structure) != plan["growth"]:
            raise Refused("the current layout changes the planned growth cell count or charge")
        budget.require(input_bytes + growth.cells(model) * 4 + growth.cells(post_shape) * 8,
                       "growth initialization")
        base, grown, new_capacity = methods.grow(model, structure, hyper["init_std"], plan.get("seed", 0))
    chosen = methods.select(grown, plan.get("regions", []))
    if not chosen and not new_capacity:
        raise Refused("training needs at least one selected tensor")
    reserved = resident_bytes(model.tensors, base.tensors, grown.tensors) - growth.cells(grown) * 4 + input_bytes
    trained, run = methods.gradient_train(grown, chosen, mixture, train_hyper, budget, device,
                                          extra_trainable=new_capacity, log=log, validation=validation,
                                          reserved=reserved)
    return base, trained, structure, run


def legacy_weight_space(model, plan, mixture, validation, budget, device, embedded, limits, capacity, height):
    hyper = plan.get("hyper", {})
    updates = methods.weight_space(model, methods.select(model, plan.get("regions", [])), mixture, hyper,
                                   budget, device, log=log)
    pricing = sizing.Pricing(model, model, [], limits, height, capacity, check=budget.check)
    before = methods.evaluate_windows(model.config, model.tensors, validation, device, budget=budget)
    best = None
    last_limit = None
    for scale in hyper.get("scales", analytic.DEFAULTS["scales"]):
        budget.check()
        ops = methods.scaled_ops(model, updates, scale)
        try:
            pricing.measure("refine", ops, embedded)
        except (edit.SizeLimit, sizing.Capacity) as error:
            last_limit = error
            continue
        child = applying.apply(model, ops, check=budget.check)
        after = methods.evaluate_windows(child.config, child.tensors, validation, device, budget=budget)
        budget.check()
        log(f"scale {scale}: validation loss {after:.5f}")
        if best is None or after < best[0]:
            best = (after, scale, ops, methods.payload_kind([], model.tensors, child.tensors))
    if best is None:
        if last_limit:
            raise last_limit
        raise methods.NoGain("weight-space produced no feasible list")
    after, scale, ops, kind = best
    targets = sum(len(row) - 1 for window in validation for row in window)
    return kind, ops, before, after, targets, {"scale": scale, "seconds": budget.elapsed()}, pricing


def declared_regions(raw, structure, height):
    reader = edit.Reader(bytes.fromhex(raw))
    if reader.take(11) != struct.pack("<HBQ", edit.VERSION, False, height):
        raise Refused("saved declaration differs from the training origin")
    if reader.count() != len(structure):
        raise Refused("saved declaration changes the structure")
    for op in structure:
        encoded = bytes([edit.CHANGE_TAGS[op["op"]]]) + edit.structure_fields(op)
        if reader.take(len(encoded)) != encoded:
            raise Refused("saved declaration changes a structural step")
    regions = []
    for _ in range(reader.count()):
        if reader.u8() != 1:
            raise Refused("a fitted declaration must contain only writes")
        regions.append(reader.region())
        if reader.take(8) != struct.pack("<Q", height):
            raise Refused("saved declared Use differs from the training origin")
    if reader.at != len(reader.raw):
        raise Refused("saved declaration has trailing bytes")
    return regions


def check_activity(activity, origin, application, parent_config, post, structure, old_regions, budget):
    """The service authenticates completeness of this interval against the checked node."""
    if origin["point"] == application["point"]:
        if origin["release"] != application["release"]:
            raise Refused("the original point changed its release")
        return lambda ops: None
    if activity is None:
        raise Refused("a moved parent requires authenticated intervening activity")
    before, after = origin["point"], application["point"]
    if (activity.get("origin") != before or activity.get("application") != after
            or activity.get("rules") != origin["rules"] or not isinstance(activity.get("blocks"), list)):
        raise Refused("intervening activity differs from the checked points or rules")
    touched = {}
    parent = layout.Model(parent_config, {})
    parent_table, post_table = parent.table(), post.table()
    parent_names = {name: (i, shape) for i, (name, shape) in enumerate(parent_table)}
    affected = set()
    for op in structure:
        tag = op["op"]
        if tag in ("add_layer", "grow") and op.get("layer") is None:
            affected.add("")
        elif tag == "clear_bypass":
            affected.add(f"layers.{op['index']}.")
        else:
            layer = op["layer"]
            affected.add("mtp." if layer == "mtp" else f"layers.{layer}.")
    previous = before
    for block in activity["blocks"]:
        budget.check()
        point = block["point"]
        if (block["parent"] != previous["block_id"] or int(point["height"]) != int(previous["height"]) + 1
                or any(point[key] != before[key] for key in ("network", "fork"))
                or not datasets.DIGEST.fullmatch(point["block_id"]) or block.get("structural") is not False
                or not isinstance(block.get("uses"), list)):
            raise Refused("the checked interval has incomplete or structural activity")
        for use in block["uses"]:
            mode, name, axes, slot = use["mode"], use["tensor"], use["axes"], use["slot"]
            if mode not in ("read", "write") or name not in parent_names or any(name.startswith(p) for p in affected):
                raise Refused("intervening activity intersects the structure or has an invalid owner")
            ordinal, shape = parent_names[name]
            if (slot is not None and (type(slot) is not int or not 0 <= slot < 1 << 32)) or len(axes) != len(shape) or any(
                    type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= extent
                    for (lo, hi), extent in zip(axes, shape, strict=True)):
                raise Refused("invalid intervening activity coordinates")
            applying.resolve(parent, edit.Region(ordinal, axes, slot), table=parent_table)
            touched.setdefault((name, slot), []).append(axes)
        previous = point
    if previous != after:
        raise Refused("intervening activity is incomplete")

    def check_regions(regions):
        for region in regions:
            budget.check()
            name = applying.resolve(post, region, table=post_table)
            for axes in touched.get((name, region.slot), ()):
                if all(lo < b and a < hi for (lo, hi), (a, b) in zip(region.axes, axes, strict=True)):
                    raise sizing.Capacity("the edit intersects intervening activity")

    check_regions(old_regions)
    return lambda ops: check_regions(op["region"] for op in ops if op["op"] not in edit.STRUCTURAL)


def checked_compact_sources(args, meta, limits, budget, resident):
    refs = meta["data"]
    selected = [ref["source"] for ref in refs]
    loaded = 0

    def reserve(size):
        nonlocal loaded
        loaded += size
        budget.require(resident + loaded * 10, "compact input and held-out verification")
        budget.check()

    origin = meta["source_model"].get("binding")
    sources = datasets.Sources(meta["sources"], args.node, strict=origin is not None, limits=limits,
                               selected=selected, reserve=reserve)
    sources.check = budget.check
    if sources.binding_digest(selected) != meta["sources_sha256"]:
        raise Refused("selected source snapshot changed since training")
    if meta["heldout"] is None or recheck_inputs(sources, refs) != meta["heldout"]:
        raise Refused("compact export needs the unchanged frozen held-out generation")
    check_origin(sources, refs, meta["plan"].get("assist"))
    return sources


def paired_holdout(parent, child, path, length, count, device, budget, sources, expected, resident):
    loaded = 0

    def reserve(size):
        nonlocal loaded
        loaded += size
        budget.require(resident + loaded * 10, "held-out record buffers")
        budget.check()

    windows, binding = datasets.heldout_windows(path, length, count, sources.heldout, sources.teacher,
                                                 reserve=reserve, fetched=sources.fetched,
                                                 limit=sources.limits["ref_bytes"])
    if any(binding.get(key) != value for key, value in expected.items()):
        raise Refused("held-out generation changed before comparison")
    budget.require(resident + loaded * 10 + methods.validation_workspace(child.config, length + 1, device),
                   "compact held-out workspace")
    before = methods.indexed_loss_sums(parent.config, parent.tensors, windows, device, chunk=1, budget=budget)
    after = methods.indexed_loss_sums(child.config, child.tensors, windows, device, chunk=1, budget=budget)
    budget.check()
    targets = len(windows) * length
    a, b = sum(before) / targets, sum(after) / targets
    if not all(math.isfinite(value) for value in (a, b)):
        raise Refused("held-out comparison is nonfinite")
    heldout = binding | {"windows": len(windows), "seq_len": length, "tokens": targets,
                        "loss_before": a, "loss_after": b, "gain_per_token": a - b}
    return heldout, estimate_gain_sums(before, after, length)


def cmd_reexport(args):
    """Resume one confirmed unsigned size refusal using only saved training state."""
    if (not datasets.DIGEST.fullmatch(args.rejected_id) or args.rejected_bytes <= 1
            or args.max_bytes is not None and args.max_bytes <= 0):
        raise Refused("invalid rejected payload ID or byte bound")
    budget_value, _ = datasets.read_json(args.budget, pinned=True)
    metadata_budget = methods.Budget(budget_value, methods.device_for("cpu"))
    meta = checkpoint.descriptor(args.checkpoint, args.checkpoint_sha256,
                                 reserve=lambda size: metadata_budget.require(size * 10, "checkpoint metadata"))
    original_path = os.path.join(args.checkpoint, "original.json")
    original, raw = datasets.read_json(original_path, private=True, reserve=lambda size: metadata_budget.require(
        size * 4, "refused declaration"))
    datasets.check_digest(raw, args.original_sha256, "original edit binding")
    if (original["payload"] != args.rejected_id or original["bytes"] != args.rejected_bytes
            or original["checkpoint_sha256"] != args.checkpoint_sha256):
        raise Refused("the refusal does not bind the checkpoint's original payload and length")
    if os.path.realpath(args.out) == os.path.dirname(os.path.realpath(args.checkpoint)):
        raise Refused("compact output requires a separate directory")
    origin = meta["source_model"].get("binding")
    inspection = read_inspection(args.application_inspection or args.inspection, reserve=lambda size:
                                 metadata_budget.require(size * 5, "application inspection"))
    application = inspection.get("binding") if inspection else None
    if origin:
        if not inspection or inspection.get("ok") is not True or not isinstance(application, dict):
            raise Refused("a refreshed checked inspection is required for compact export")
        reusable_parent(origin, application)
        if meta["source_model"].get("export") and not inspection.get("source", {}).get("export"):
            raise Refused("the service requires an authenticated application export")
    elif inspection:
        raise Refused("an offline checkpoint cannot change to a checked origin")
    activity = activity_raw = None
    if args.activity:
        activity, activity_raw = datasets.read_json(args.activity, pinned=True, reserve=lambda size:
                                                    metadata_budget.require(size * 5, "intervening activity"))
    # A completed pass holds measurements for one application point and
    # activity interval only; elsewhere its bytes need fresh checks.
    measured_at = {"application": hashlib.sha256(checkpoint.canonical(application)).hexdigest()
                   if application else None,
                   "activity": hashlib.sha256(activity_raw).hexdigest() if activity_raw is not None else None}
    request = {"rejected_id": args.rejected_id, "rejected_bytes": args.rejected_bytes, "max_bytes": args.max_bytes,
               "windows": args.windows, "seq_len": args.seq_len, "output": os.path.realpath(args.out)}
    seconds = metadata_budget.seconds - metadata_budget.elapsed()
    if application:
        current = sizing.checked_capacity(application["capacity"], application, origin["rules"])
        seconds = min(seconds, current["prices"]["device_millis_remaining"] / 1000)
    deadline = min(meta["deadline"], time.time() + seconds)
    with checkpoint.compact_pass(args.checkpoint, request, deadline) as (journal, record):
        if "result" in journal:
            result = journal["result"]
            if "failure" in result:
                raise {"no-gain": methods.NoGain, "out-of-budget": methods.OutOfBudget,
                       "capacity": Refused}[result["failure"]](result["reason"])
            if result.get("measured_at") != measured_at:
                raise Refused("the compact result was measured at another application point or activity; "
                              "its retained bytes need fresh applicability and comparison checks")
            verify_compact_output(args, result, metadata_budget)
        else:
            try:
                result = compact_export(args, meta, original, inspection, budget_value, journal["deadline"], activity)
            except (methods.NoGain, methods.OutOfBudget, ValueError, Refused) as error:
                failure = ("no-gain" if isinstance(error, methods.NoGain) else "out-of-budget"
                           if isinstance(error, methods.OutOfBudget) else "capacity")
                record({"failure": failure, "reason": str(error)})
                raise
            result = result | {"measured_at": measured_at}
            record(result)
    print(json.dumps(result))


def verify_compact_output(args, result, budget):
    """A completed compact pass is idempotent and binds the exact published bytes."""
    path = os.path.join(args.out, "edit-payload.nbe")
    with datasets.open_input(path, result["bytes"], private=True) as (source, size):
        if size != result["bytes"]:
            raise Refused("completed compact payload length changed")
        digest = edit.blake3.blake3(derive_key_context="nacre/v1/edit-payload")
        while part := source.read(checkpoint.BLOCK_BYTES):
            budget.check()
            digest.update(part)
        if digest.hexdigest() != result["payload"]:
            raise Refused("completed compact payload ID changed")
    for name in ("recipe.json", "local-eval.json"):
        value, _ = datasets.read_json(os.path.join(args.out, name), private=True,
                                        reserve=lambda size: budget.require(size * 4, "compact output metadata"))
        if value.get("payload") != result["payload"]:
            raise Refused("completed compact output metadata changed")


def compact_export(args, meta, original, inspection, budget_value, deadline, activity):
    budget_value = dict(budget_value)
    seconds = min(budget_value.get("seconds", math.inf), deadline - time.time())
    if not math.isfinite(seconds) or seconds <= 0:
        raise methods.OutOfBudget("the original attempt deadline expired")
    budget_value["seconds"] = seconds
    budget_value["memory_gb"] = min(budget_value.get("memory_gb", math.inf), meta["memory_bytes"] / 1e9)
    device = methods.device_for(meta["device"])
    budget = methods.Budget(budget_value, device)
    origin = meta["source_model"].get("binding")
    application = inspection["binding"] if inspection else None
    capacity = None
    if application:
        capacity = sizing.checked_capacity(application["capacity"], application, origin["rules"])
        if application["limits"] != capacity["limits"]:
            raise Refused("application limits differ from their checked capacity")
        if inspection["source"].get("export"):
            check_parent(make_node(args), application)
    set_live_resources(budget, capacity)
    reference = {"path": os.path.realpath(args.checkpoint), "sha256": args.checkpoint_sha256,
                 "original_sha256": args.original_sha256}
    path = os.path.join(args.out, "edit-payload.nbe")
    if os.path.lexists(path):
        result, _ = datasets.read_json(os.path.join(args.out, "local-eval.json"), private=True,
                                       reserve=lambda size: budget.require(size * 4, "compact output metadata"))
        if (result.get("replaces") != args.rejected_id or result.get("checkpoint") != reference
                or result.get("bytes", args.rejected_bytes) >= args.rejected_bytes):
            raise Refused("compact output already belongs to a different edit")
        verify_compact_output(args, result, budget)
        return result
    capacity = pending_storage(capacity, checkpoint_size(reference))
    parent, post, trained, validation, frequency = checkpoint.restore(args.checkpoint, meta, budget)
    if validation_binding(validation, meta["locations"]) != meta["validation"]:
        raise Refused("checkpoint validation positions or values changed")
    score_parent, score_post = parent, post
    structure = meta["structure"]
    resident = resident_bytes(parent.tensors, post.tensors, trained)
    if application and application["point"] != origin["point"]:
        checked_args = argparse.Namespace(**vars(args))
        checked_args.model_dir = None
        score_parent, _ = load_model(checked_args, inspection, budget.check,
                                     lambda size: budget.require(resident + size, "application parent export"))
        if score_parent.config.to_json() != parent.config.to_json():
            raise Refused("compact application changes the training layout")
        budget.require(resident + 4 * (growth.cells(score_parent) + growth.cells(post)), "application structure")
        score_post = applying.apply(score_parent, structure, check=budget.check) if structure else score_parent
        resident = resident_bytes(parent.tensors, post.tensors, trained, score_parent.tensors, score_post.tensors)
    origin_height = int(origin["point"]["height"]) if origin else 0
    old_regions = declared_regions(original["declaration"], structure, origin_height)
    access = (check_activity(activity, origin, application, parent.config, post, structure, old_regions, budget)
              if application else (lambda ops: None))
    limits = application["limits"] if application else edit.LIMITS
    live_cap = edit.payload_cap(sizing.effective_limits(limits, capacity))
    if capacity:
        live_cap = min(live_cap, sizing.relay_payload_limit(capacity["prices"]))
    tight = args.max_bytes is not None or live_cap < args.rejected_bytes
    shorter = args.rejected_bytes - 1
    if args.max_bytes is not None:
        shorter = min(shorter, args.max_bytes)
    limits = limits | {"block_payload_bytes": min(limits["block_payload_bytes"], shorter)}
    sources = checked_compact_sources(args, meta, limits, budget, resident)
    heldout_path = sources.path(sources.heldout["path"])
    refs, plan = meta["data"], meta["plan"]

    def recipe(p):
        return recipe_for(p, refs, "adamw", teacher=sources.teacher, fetched=sources.fetched)

    height = int(application["point"]["height"]) if application else 0
    pricing = sizing.Pricing(score_parent, score_post, structure, limits, height, capacity, check=budget.check,
                             check_access=access)
    os.makedirs(args.out, mode=0o700, exist_ok=True)
    fitted = fitting.fit(parent, post, trained, structure, plan, validation, frequency, pricing,
                         budget, device, recipe, resident=resident + frequency.nbytes,
                         output_dir=args.out, capacity=capacity, shortest=not tight,
                         application=(score_parent, score_post))
    staged = staged_payload(path, fitted.kind, fitted.ops, fitted.recipe, pricing, score_parent, fitted.state,
                            fitted.names, score_post.config.to_json(), budget, capacity,
                            expected=(fitted.charges["payload_bytes"], fitted.declaration))
    temporary, pid, charges, declaration = staged
    try:
        if pid == args.rejected_id or charges["payload_bytes"] >= args.rejected_bytes:
            raise Refused("compact export did not create a shorter payload with a new ID")
        child = applying.apply(score_parent, fitted.ops, check=budget.check)
        heldout, gain = paired_holdout(score_parent, child, heldout_path, args.seq_len, args.windows,
                                      device, budget, sources, meta["heldout"], resident +
                                      sum(child.tensors[name].numel() * 4 for name in fitted.names))
        if not heldout["gain_per_token"] > 0:
            raise methods.NoGain("the compact encoding lost its held-out improvement")
        gain.update(size_credit=charges["size_credit"], growth_charge=charges["growth_charge"],
                    parent_cells=growth.cells(score_parent), child_cells=growth.cells(child))
        checked_compact_sources(args, meta, limits, budget, resident)
        if application and inspection["source"].get("export"):
            check_parent(make_node(args), application)
        charges.update({key: fitted.charges[key] for key in ("memory_peak", "storage_peak")})
        charges["checkpoint_bytes"] = checkpoint_size(reference)
        charges["storage_peak"] += charges["checkpoint_bytes"]
        local = local_result(pid, fitted.kind, fitted.ops, fitted.plan, meta["run"], budget,
                             fitted.targets, fitted.before, fitted.after, report=charges)
        local.update(replaces=args.rejected_id, checkpoint=reference, heldout=heldout, gain=gain,
                     fit=fitted.plan["fit"], retained_count=fitted.retained, application=application)
        private = private_recipe(fitted.plan, refs, fitted.recipe, pid, fitted.kind, meta["source_model"], structure)
        if origin:
            private.update(inspection=meta["inspection"], sources=meta["sources"], teacher=sources.teacher,
                           sources_sha256=meta["sources_sha256"], heldout=meta["heldout"],
                           validation=meta["validation"], application=application)
            if meta["provision"]:
                private["provision"] = meta["provision"]
        add_fit_binding(private, fitted, meta["requested_plan"], reference, declaration)
        finish_payload(path, staged, private, local, budget.check)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return local


def ticks(nats):
    """One loss sum in integer 2^-32 nat ticks, ties to even."""
    if not math.isfinite(nats):
        raise Refused("loss sum is nonfinite")
    return round(nats * 2**32)


def evaluated_validation(before, after, targets, *, exact_ticks=False):
    if not all(math.isfinite(value) for value in (before, after)):
        raise Refused("validation comparison is nonfinite")
    if after >= before:
        raise methods.NoGain("the edit lost its strict validation improvement on the application parent")
    scale = targets * (2**32 if exact_ticks else 1)
    result = {"targets": targets, "loss_before": before / scale, "loss_after": after / scale}
    if exact_ticks:
        result.update(loss_before_ticks=before, loss_after_ticks=after)
    return result


def float_validation(before_rows, after_rows, targets):
    """Validation from per-window float sums, with integer tick totals for the gate."""
    result = evaluated_validation(sum(before_rows), sum(after_rows), targets)
    before, after = sum(map(ticks, before_rows)), sum(map(ticks, after_rows))
    if after >= before:
        raise methods.NoGain("the edit lost its strict validation improvement in whole ticks")
    return result | {"loss_before_ticks": before, "loss_after_ticks": after}


def cmd_evaluate(args):
    recipe_path = os.path.join(os.path.dirname(args.payload), "recipe.json")
    recipe = datasets.read_json(recipe_path, pinned=True)[0] if os.path.lexists(recipe_path) else {}
    bound = "inspection" in recipe or args.inspection is not None
    inspection = read_inspection(args.inspection or recipe.get("inspection"))
    if bound and (not inspection or recipe.get("source_model", {}).get("binding") != inspection.get("binding")):
        raise Refused("payload evaluation requires its original checked inspection")
    teacher = bound and recipe.get("teacher") is True
    fetched = bound and recipe.get("provision") == "fetched"
    verified = teacher or fetched
    application_inspection = read_inspection(args.application_inspection)
    if application_inspection is not None:
        if not verified or not isinstance(recipe.get("validation"), dict):
            raise Refused("a separate application inspection requires a verified attempt with validation evidence")
        if inspection["source"].get("export") and not application_inspection.get("source", {}).get("export"):
            raise Refused("the service requires an authenticated application export")
    if verified and (args.approve_build or not args.no_exact):
        raise Refused("verified evaluation requires the service's checked build and check")
    analytic_run = recipe.get("embedded", {}).get("method") == analytic.METHOD
    device = methods.device_for("cpu" if analytic_run else args.device)
    budget_value = datasets.read_json(args.budget, pinned=True)[0] if args.budget else None
    budget = methods.Budget(budget_value, device)

    def check():
        if analytic_run:
            analytic.checkpoint(budget)
        else:
            budget.check()

    limits = edit.LIMITS
    if bound:
        binding = (application_inspection or inspection)["binding"]
        capacity = sizing.checked_capacity(binding.get("capacity"), binding, binding["rules"])
        if binding["limits"] != capacity["limits"]:
            raise Refused("evaluation limits differ from their checked capacity")
        limits = sizing.effective_limits(capacity["limits"], capacity)
        set_live_resources(budget, capacity)

    def reserve_payload(size):
        if size > edit.payload_cap(limits):
            raise edit.SizeLimit(size, edit.payload_cap(limits))
        budget.require(size * 2, "pinned payload read")
        check()

    raw = datasets.read_file(args.payload, pinned=True, reserve=reserve_payload)
    pid = edit.payload_id(raw)
    if recipe and recipe.get("payload") != pid.hex():
        raise Refused("payload differs from its private recipe")
    kind, rebase, ops, tail = edit.decode_ops(raw, limits)
    reader = edit.Reader(tail)
    if reader.take(2) != b"\x01\x00":
        raise Refused("recipe version")
    method = reader.take(reader.count()).decode("utf-8")
    if (method == analytic.METHOD) != analytic_run:
        raise Refused("analytic evaluation requires its private checked recipe")
    if verified and rebase:
        raise Refused("verified trainer payload requests rebase")
    reserve_export = lambda size: budget.require(len(raw) + size, "payload and parent export")
    origin_args = args
    if application_inspection is not None:
        origin_args = argparse.Namespace(**vars(args))
        origin_args.model_dir = None
    model, source = load_model(origin_args, inspection, check, reserve_export,
                               historical=application_inspection is not None)
    origin = source["binding"] if bound else None
    origin_source = source
    origin_active = layout.tensor_state(model, check) if analytic_run else None
    origin_config = model.config.to_json() if application_inspection is not None else None
    expected_heldout = None
    validation = None
    if bound:
        refs = recipe["data"]
        selected = [ref["source"] for ref in refs]
        if len(selected) != len(set(selected)) or not 1 <= len(selected) <= 16:
            raise Refused("payload has an invalid ordered source binding")
        inputs_size = 0

        def reserve_input(size):
            nonlocal inputs_size
            inputs_size += size
            budget.require(len(raw) + growth.cells(model) * 4 + inputs_size * 10,
                           "prepared input and index buffers")
            check()

        sources = datasets.Sources(args.sources or recipe.get("sources"), args.node, strict=True,
                                   limits=limits, selected=selected, reserve=reserve_input)
        sources.check = check
        if (sources.binding_digest(selected) != recipe.get("sources_sha256")
                or sources.teacher != teacher or sources.fetched != fetched):
            raise Refused("selected source snapshot changed before evaluation")
        streams, indices = [], []
        replay = "validation" in recipe
        if recheck_inputs(sources, refs, streams=streams if replay else None, indices=indices) != recipe.get("heldout"):
            raise Refused("held-out generation changed before evaluation")
        check_origin(sources, refs, recipe.get("assist"))
        if replay:
            validation, locations = validation_windows(recipe, refs, streams, indices)
            if validation_binding(validation, locations) != recipe["validation"]:
                raise Refused("validation positions differ from the original attempt")
            validation = [tuple(fragment.copy() for fragment in window) for window in validation]
            del streams, indices
        expected_heldout = sources.heldout
        if verified and os.path.abspath(args.heldout) != os.path.abspath(sources.path(expected_heldout["path"])):
            raise Refused("evaluation requires the original frozen held-out path")
        inputs_size = 0
    if analytic_run:
        if rebase or any(op["op"] != "replace" for op in ops):
            raise Refused("invalid analytic edit")
        private = recipe["analytic"]
        branch, columns, chosen = private["branch"], private["columns"], private["scale_index"]
        analytic.validate_ops(model, ops, branch, columns, not origin_active)
        if type(chosen) is not int or not 0 <= chosen < len(recipe["hyper"]["scales"]):
            raise Refused("invalid analytic scale index")
        settings = analytic.settings(recipe, origin["manifest"], branch, chosen, columns, refs)
        embedded = recipe_for(recipe, refs, "none", settings, teacher=teacher, fetched=fetched)
    elif bound:
        optimizer = "ridge-least-squares" if recipe["method"] == "weight-space" else "adamw"
        embedded = recipe_for(recipe, refs, optimizer, teacher=teacher, fetched=fetched)
        fit = recipe.get("fit")
        if fit is not None and (fit != {"version": fitting.VERSION, "selection": edit.selection_digest(ops)}
                                or recipe["hyper"].get("export") != (
                                    "low_rank" if any(op["op"] == "low_rank_add" for op in ops) else "replace")
                                or any(op.get("rank", 0) > recipe["hyper"].get("rank", 0) for op in ops)):
            raise Refused("decoded operations differ from the fitted selection")
    if bound and edit.encode_recipe(embedded, origin["limits"]) != tail:
        raise Refused("embedded recipe differs from its checked binding")
    if application_inspection is not None:
        del model
        model, source = load_model(args, application_inspection, check, reserve_export)
        reusable_parent(origin, source["binding"])
        if model.config.to_json() != origin_config:
            raise Refused("application parent changes the original layout")
    if bound:
        binding = source["binding"]
        structure = [op for op in ops if op["op"] in edit.STRUCTURAL]
        if structure != recipe.get("structure", []):
            raise Refused("decoded structure differs from its checked binding")
        shape = growth.shape_model(model.config)
        with __import__("torch").device("meta"):
            post_shape = applying.apply(shape, structure)
        pricing = sizing.Pricing(shape, post_shape, structure, binding["limits"], int(binding["point"]["height"]),
                                 binding["capacity"], check=check)
        charges, declared, _ = pricing.measure(kind, ops, embedded, rebase=rebase)
        declaration = declared.hex()
        if charges["payload_bytes"] != len(raw):
            raise Refused("payload byte count differs at the application parent")
        if application_inspection is None and recipe.get("declaration", declaration) != declaration:
            raise Refused("decoded declaration differs from the original fitted declaration")
        budget.require(len(raw) + 4 * (growth.cells(model) + growth.cells(post_shape)) + 32 * sizing.CHUNK,
                       "payload and evaluation scratch")
    heldout_bytes = 0

    def reserve_heldout(size):
        nonlocal heldout_bytes
        heldout_bytes += size
        budget.require(len(raw) + growth.cells(model) * 4 + 10 * heldout_bytes, "held-out record buffers")
        check()

    windows, heldout = datasets.heldout_windows(
        args.heldout, args.seq_len, args.windows, expected_heldout, teacher,
        reserve=reserve_heldout, fetched=fetched, limit=limits["ref_bytes"])
    count = len(windows) * args.seq_len
    validation_result = None
    if analytic_run:
        active = origin_active if application_inspection is None else layout.tensor_state(model, check)
        parent = source["binding"]
        fit_hyper = recipe["hyper"] | {"windows": 1, "validation_windows": 1,
                                       "seq_len": max(args.seq_len, recipe["hyper"]["seq_len"])}
        budget.require(analytic.memory_estimate(model, fit_hyper, 10 * heldout_bytes, not active,
                                                branch == analytic.FIRST), "analytic comparison")
        child = applying.apply(model, ops)
        parent_scorer = exact.Scorer(model, active, check) if active else None
        if not active and branch == analytic.FIRST:
            cold = analytic.cold_lookup(child, ops, check)
            child_scorer = None
        else:
            cold = None
            child_active = active | {applying.resolve(model, op["region"]) for op in ops}
            child_scorer = exact.Scorer(child, child_active, check, previous=parent_scorer)
        if validation is not None:
            valid_before = sum(exact.losses(validation, parent_scorer, check=check))
            valid_after = sum(exact.losses(validation, child_scorer, cold=cold, check=check))
            targets = recipe["validation"]["targets"]
            validation_result = evaluated_validation(valid_before, valid_after, targets, exact_ticks=True)
        before_rows = list(exact.losses(windows, parent_scorer, check=check))
        after_rows = list(exact.losses(windows, child_scorer, cold=cold, check=check))
        gain = analytic.estimate_gain(before_rows, after_rows, args.seq_len, FLOOR, ZSCORE)
        before, after = sum(before_rows) / (count * 2**32), sum(after_rows) / (count * 2**32)
        drop = (sum(before_rows) - sum(after_rows)) / (count * 2**32)
        heldout.update({"loss_before_ticks": sum(before_rows), "loss_after_ticks": sum(after_rows),
                        "loss_sums": [[int(b), int(a)] for b, a in zip(before_rows, after_rows, strict=True)]})
    else:
        child = applying.apply(model, ops, check=check)
        validation_length = max((len(fragment) for window in validation or [] for fragment in window), default=0)
        scratch = methods.validation_workspace(child.config, max(validation_length, args.seq_len + 1), device)
        budget.require(len(raw) + resident_bytes(model.tensors, child.tensors) + heldout_bytes * 10 + scratch,
                       "payload and quantized comparison")
        if validation is not None:
            valid_before = methods.indexed_loss_sums(model.config, model.tensors, validation, device, chunk=1, budget=budget)
            valid_after = methods.indexed_loss_sums(child.config, child.tensors, validation, device, chunk=1, budget=budget)
            check()
            validation_result = float_validation(valid_before, valid_after, recipe["validation"]["targets"])
            if ((validation_result["loss_before"] - validation_result["loss_after"]) * 2**32
                    + charges["size_credit"] <= charges["growth_charge"]):
                raise methods.NoGain("validation gain does not pay for the full growth charge")
        check()
        before_rows = methods.indexed_loss_sums(model.config, model.tensors, windows, device, chunk=1, budget=budget)
        check()
        after_rows = methods.indexed_loss_sums(child.config, child.tensors, windows, device, chunk=1, budget=budget)
        check()
        before, after = sum(before_rows) / count, sum(after_rows) / count
        drop = before - after
        gain = estimate_gain_sums(before_rows, after_rows, args.seq_len)
        heldout["loss_sums"] = [[ticks(b), ticks(a)] for b, a in zip(before_rows, after_rows, strict=True)]
    check()
    if verified:
        before_size, after_size = growth.cells(model), growth.cells(child)
        if after_size < before_size:
            raise Refused("verified trainer payload has an unsupported size reduction")
        gain.update(size_credit=charges["size_credit"], growth_charge=charges["growth_charge"],
                    parent_cells=before_size, child_cells=after_size)
    if not all(math.isfinite(x) for x in (before, after)):
        raise Refused("held-out comparison is nonfinite")
    if bound:
        inputs_size = 0
        if recheck_inputs(sources, recipe["data"]) != recipe.get("heldout"):
            raise Refused("held-out generation changed during evaluation")
        applied = application_inspection or inspection
        if applied["source"].get("export"):
            check_parent(make_node(args), source["binding"])
    result = {"ok": True, "payload": pid.hex(), "kind": kind,
              "heldout": {**heldout, "windows": len(windows), "seq_len": args.seq_len, "tokens": count,
                          "loss_before": before, "loss_after": after, "gain_per_token": drop},
              "gain": gain, "source_model": source}
    if bound:
        result.update(origin_model=origin_source, validation=validation_result, charges=charges, declaration=declaration)
    if args.no_exact:
        result["check_local"] = {"valid": False, "skipped": True}
    else:
        exact_check = make_node(args).build_and_check(raw, pid, approve=args.approve_build)
        verdict = exact_check.get("verdict") or {}
        result["check_local"] = {"valid": bool(verdict.get("valid", False)), "detail": verdict.get("detail"),
                                 "at": verdict.get("at"), "seconds": exact_check["seconds"],
                                 "state": exact_check["state"]}
        result["exact"] = exact_check
    check()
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
    return estimate_gain_sums(before.double().sum(1), after.double().sum(1), before.shape[1])


def estimate_gain_sums(before, after, targets):
    import torch

    d = (torch.as_tensor(before, dtype=torch.float64) - torch.as_tensor(after, dtype=torch.float64)) * 2.0**32 / 128
    mean = float(d.mean())
    s = float(d.std()) if d.numel() > 1 else 0.0
    se = s / LOSS_FAMILIES ** 0.5
    required = FLOOR + ZSCORE * se
    return {"family_targets": int(targets), "D": round(mean), "estimated": round(mean),
            "floor": FLOOR, "se": round(se), "required": round(required),
            "margin": round(mean - required), "passes": mean >= required, "units": "2^-32 ticks"}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    fit = sub.add_parser("fit-growth")
    fit.add_argument("--inspection", required=True)
    fit.add_argument("--scale", required=True, type=float)
    fit.add_argument("--structure")
    fit.add_argument("--nacre")
    for name in ("inspect", "attempt", "evaluate", "reexport"):
        p = sub.add_parser(name)
        p.add_argument("--node", required=True, help="node data directory")
        p.add_argument("--nacre", help="nacre binary (default NACRE_BIN or nacre on PATH)")
        p.add_argument("--home", help="operator HOME for the CLI (default NACRE_HOME or HOME)")
        p.add_argument("--export-root", help="approved export root (default from approvals.json)")
        p.add_argument("--model-dir", help="use this exported model folder instead of exporting")
        p.add_argument("--profile", choices=["nacre", "tiny"])
        p.add_argument("--cli-wrapper", help="JSON list prefixed to every CLI call (tests: sandbox)")
        p.add_argument("--rules", help="checked rules digest supplied by the local service")
        p.add_argument("--limits", help="active edit limits (inspect)")
        if name == "inspect":
            p.add_argument("--sources", help="sources file to inspect for usable record pairs")
            p.add_argument("--seq-len", type=int, default=128)
        else:
            p.add_argument("--inspection", help="checked parent inspection JSON")
            p.add_argument("--sources", help="sources file (default NACRE_TRAINER_SOURCES for attempts)")
        if name == "attempt":
            p.add_argument("--plan", required=True)
            p.add_argument("--out", required=True)
            p.add_argument("--analytic", action="store_true", help="require the bound analytic weight-space program")
        if name == "reexport":
            p.add_argument("--checkpoint", required=True, help="private checkpoint directory from attempt")
            p.add_argument("--checkpoint-sha256", required=True)
            p.add_argument("--original-sha256", required=True)
            p.add_argument("--rejected-id", required=True, help="confirmed unsigned payload refusal ID")
            p.add_argument("--rejected-bytes", type=int, required=True)
            p.add_argument("--max-bytes", type=int, help="confirmed tighter complete payload bound")
            p.add_argument("--application-inspection", help="refreshed checked inspection")
            p.add_argument("--activity", help="authenticated activity interval from the service when the head moves")
            p.add_argument("--budget", required=True, help="remaining budget JSON")
            p.add_argument("--out", required=True, help="separate compact output directory")
            p.add_argument("--seq-len", type=int, default=256)
            p.add_argument("--windows", type=int, default=16)
        if name == "evaluate":
            p.add_argument("--payload", required=True)
            p.add_argument("--application-inspection",
                           help="current checked export inspection after the service verifies disjoint ancestry")
            p.add_argument("--heldout", required=True, help="held-out token file (u32 LE)")
            p.add_argument("--seq-len", type=int, default=256)
            p.add_argument("--windows", type=int, default=16)
            p.add_argument("--device")
            p.add_argument("--budget", help="evaluation budget JSON")
            p.add_argument("--no-exact", action="store_true", help="skip the node's work check-local")
            p.add_argument("--approve-build", action="store_true",
                           help="set this payload as the principal's build_payload in training/policy.json")
    args = parser.parse_args()
    try:
        {"inspect": cmd_inspect, "fit-growth": cmd_fit_growth,
         "attempt": cmd_attempt, "evaluate": cmd_evaluate, "reexport": cmd_reexport}[args.command](args)
    except edit.SizeLimit as error:
        fail(2, str(error), refusal="too-large", input="EditPayload", bytes=error.length, limit=error.limit)
    except (Refused, ValueError, KeyError, TypeError, IndexError, OSError, struct.error, exact.ScoreArithmetic) as error:
        fail(2, str(error))
    except methods.OutOfBudget as error:
        fail(3, str(error))
    except methods.NoGain as error:
        fail(4, str(error))
    except nodes.NodeError as error:
        fail(1, str(error), **error.details())
    except __import__("torch").OutOfMemoryError as error:
        fail(3, f"device memory: {error}")


if __name__ == "__main__":
    main()
