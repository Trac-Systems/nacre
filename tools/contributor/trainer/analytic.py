"""Version 1 analytic weight-space program."""
from collections import Counter
from fractions import Fraction
from functools import partial
import math
import struct
import sys

import numpy as np

import apply as applying
import edit
import sizing
import exact
import layout
from data import IndexedMixture, Refused
from methods import NoGain, OutOfBudget

VERSION = 1
METHOD = "trainer/weight-space/v1"
FIRST, LATER = 0, 1
MAX_I128 = (1 << 127) - 1
MAX_I64 = (1 << 63) - 1
DEFAULTS = {"seq_len": 128, "windows": 16, "validation_windows": 8, "rank": 8, "ridge": 0.01,
            "scales": [0.25, 0.5, 1.0, 2.0, 4.0], "quant": True, "device": "cpu"}
COUNTS = {"seq_len": (2, 2048), "windows": (1, 128), "validation_windows": (1, 128), "rank": (1, 8)}
EMBED, NORM, HEAD = layout.REGIONS


def bounded_real(value, lo, hi, name):
    if type(value) not in (int, float) or not lo <= value <= hi:
        raise Refused(f"{name} must be finite and in [{lo},{hi}]")
    return float(value)


def validate_hyper(hyper):
    if not isinstance(hyper, dict) or set(hyper) - DEFAULTS.keys():
        raise Refused("unsupported analytic hyperparameters")
    result = DEFAULTS | hyper
    for name, (lo, hi) in COUNTS.items():
        value = result[name]
        if type(value) is not int or not lo <= value <= hi:
            raise Refused(f"{name} must be an integer in [{lo},{hi}]")
    if result["quant"] is not True or result["device"] not in ("cpu", "cuda", "mps"):
        raise Refused("analytic weight-space needs quant=true and device cpu, cuda or mps")
    result["ridge"] = bounded_real(result["ridge"], 0, 1000, "ridge")
    scales = result["scales"]
    if not isinstance(scales, list) or not 1 <= len(scales) <= 32:
        raise Refused("scales must contain 1..32 numbers")
    result["scales"] = [bounded_real(s, 0.000001, 100, "scale") for s in scales]
    if len(set(result["scales"])) != len(scales):
        raise Refused("scales must be distinct")
    return result


def selection(regions, zero):
    if not isinstance(regions, list) or any(type(n) is not str for n in regions):
        raise Refused("analytic regions must be complete tensor names")
    if len(regions) == 3 and set(regions) == set(layout.REGIONS):
        return True
    if not zero and regions == [HEAD]:
        return False
    raise Refused("the first weight-space write requires all three complete main-path names")


def checked_i128(value):
    if not -MAX_I128 - 1 <= value <= MAX_I128:
        raise exact.ScoreArithmetic("analytic i128 overflow")
    return value


def rn32(numerator, denominator):
    """Round an exact rational to the binary32 word once, nearest ties to even."""
    if numerator == 0:
        return 0
    if denominator <= 0:
        raise ValueError("binary32 rounding divisor")
    sign = 0x80000000 if numerator < 0 else 0
    n = abs(numerator)
    exponent = n.bit_length() - denominator.bit_length()
    if (n < denominator << exponent if exponent >= 0 else n << -exponent < denominator):
        exponent -= 1
    shift = 23 - max(exponent, -126)
    mantissa = exact.rn(n << shift, denominator) if shift >= 0 else exact.rn(n, denominator << -shift)
    if exponent < -126:
        return sign | mantissa
    if mantissa == 1 << 24:
        mantissa >>= 1
        exponent += 1
    if exponent > 127:
        return sign | 0x7f800000
    return sign | ((exponent + 127) << 23) | (mantissa - (1 << 23))


def logarithmic_count(count):
    return (count + 1).bit_length() - 1


def input_classes(windows, width):
    inputs = Counter(x for x, _ in exact.pairs(windows))
    ordered = sorted(inputs, key=lambda x: (-inputs[x], x))[:width - 1]
    result = np.zeros(layout.VOCABULARY, dtype=np.uint8)
    for j, x in enumerate(ordered, 1):
        result[x] = j
    return result


def class_counts(windows, classes, width):
    target = Counter()
    by_class = [Counter() for _ in range(width)]
    for x, y in exact.pairs(windows):
        target[y] += 1
        by_class[int(classes[x])][y] += 1
    return target, by_class


def safe_span(model, rank, check=lambda: None):
    group = exact.group_width(HEAD, model.config.H)
    for limit in (0, 2**-12):
        eligible = np.abs(model.tensors[NORM].numpy()) <= limit
        for name in (EMBED, HEAD):
            array = model.tensors[name].numpy()
            for at in range(0, len(array), exact.PACK_ROWS):
                check()
                eligible &= np.all(np.abs(array[at:at + exact.PACK_ROWS]) <= limit, axis=0)
        for width in range(min(rank, group), 0, -1):
            for start in range(len(eligible) - width + 1):
                if start // group == (start + width - 1) // group and eligible[start:start + width].all():
                    return start, width
    return None


def replace(model, name, columns, values):
    axes = [columns] if name == NORM else [(0, model.config.V), columns]
    return {"op": "replace", "region": edit.Region(model.ordinal(name), axes), "values": values}


def first_ops(model, start, width, classes, counts, scale):
    targets, by_class = counts
    s = Fraction(scale)
    denominator = s.denominator * (8 if model.config.tiny else 64)
    words = np.array([rn32(s.numerator * q, denominator) for q in range(23)], dtype=np.uint32)
    head = np.zeros((model.config.V, width), dtype=np.uint32)
    for y, count in targets.items():
        base = logarithmic_count(count)
        head[y, :] = [words[base + min(4, logarithmic_count(c[y]))] for c in by_class]
    embedding = (classes[:, None] == np.arange(width)).astype(np.float32)
    columns = (start, start + width)
    return [replace(model, EMBED, columns, embedding),
            replace(model, NORM, columns, np.ones(width, dtype=np.float32)),
            replace(model, HEAD, columns, head.view(np.float32))]


def cold_lookup(model, ops, check):
    """Use only the already-applied zero-start operation values."""
    e, _, w = ops
    start, stop = w["region"].axes[1]
    by_class = list(exact.zero_distributions(model.config, w["values"].reshape(model.config.V, -1),
                                             start, stop - start))
    check()
    classes = e["values"].reshape(model.config.V, -1).argmax(axis=1)
    return [by_class[j] for j in classes]


def validate_ops(model, ops, branch, columns, zero):
    if (not isinstance(columns, list) or not 1 <= len(columns) <= 8 or any(type(c) is not int for c in columns)
            or columns != sorted(set(columns))):
        raise Refused("invalid analytic recipe columns")
    if branch == LATER:
        if zero or len(ops) != len(columns):
            raise Refused("invalid later head fit")
        for op, j in zip(ops, columns, strict=True):
            if (applying.resolve(model, op["region"]) != HEAD
                    or op["region"].axes != [(0, model.config.V), (j, j + 1)]):
                raise Refused("invalid later head column")
        return
    if branch != FIRST:
        raise Refused("invalid analytic recipe branch")
    if len(ops) != 3 or [applying.resolve(model, op["region"]) for op in ops] != list(layout.REGIONS):
        raise Refused("first-program edit must replace the three main-path regions")
    embed, gain, head = ops
    span, = gain["region"].axes
    width = span[1] - span[0]
    group = exact.group_width(HEAD, model.config.H)
    if ((zero and span[0] != 0) or not 1 <= width <= 8 or list(range(*span)) != columns
            or span[0] // group != (span[1] - 1) // group
            or any(op["region"].axes != [(0, model.config.V), span] for op in (embed, head))):
        raise Refused("invalid first-program column span")
    e = embed["values"].reshape(model.config.V, width)
    if not np.all((e == 0) | (e == 1)) or not np.all(e.sum(axis=1) == 1) or not np.all(gain["values"] == 1):
        raise Refused("zero-start edit does not encode one-hot inputs and unit gains")
    words = head["values"].view(np.uint32) & 0x7fffffff
    if np.any(words > edit.WEIGHT_LIMIT_BITS):
        raise Refused("invalid zero-start weight")


def scan_training(scorer, windows, width):
    """Rank actual final hidden coordinates and measure flatness on the frozen parent."""
    energy = [0] * scorer.config.H
    flat, count = 0, 0
    for window in windows:
        for record in window:
            cache = {}
            for x in record[:-1]:
                h = scorer.hidden(int(x), cache)
                energy = [checked_i128(total + value * value) for total, value in zip(energy, h, strict=True)]
                logits = scorer.logits(h)
                flat += int(logits.max()) - int(logits.min()) <= 256
                count += 1
    columns = sorted(range(len(energy)), key=lambda j: (-energy[j], j))[:width]
    return sorted(j for j in columns if energy[j] > 0), energy, 4 * flat >= 3 * count


def later_fit(scorer, windows, classes, by_class, columns, energy, ridge):
    """Revisit actual prefixes and reduce the same original residual for every column."""
    v = scorer.config.V
    count = sum(sum(c.values()) for c in by_class)
    # With |h|,|z| <= 2^24, use i64 if the column's absolute
    # product sum cannot overflow. Otherwise widen before any product.
    bounds = [math.isqrt(count * energy[j]) * exact.ACTIVATION for j in columns]
    acc = [np.zeros(v, dtype=np.int64 if b <= MAX_I64 else object) for b in bounds]
    sums = [[0] * len(by_class) for _ in columns]
    for window in windows:
        for record in window:
            cache = {}
            for x in record[:-1]:
                h = scorer.hidden(int(x), cache)
                logits = scorer.logits(h)
                cls = int(classes[x])
                for i, j in enumerate(columns):
                    if h[j]:
                        sums[i][cls] += h[j]
                        acc[i] -= logits.astype(acc[i].dtype) * h[j]
    denominators = [Fraction(energy[j]) + Fraction(ridge) * count * exact.A**2 for j in columns]
    # The target contribution is sparse; reduce it in Python integers before
    # comparing it with the original residual accumulator.
    for i, row in enumerate(acc):
        target = Counter()
        for cls, counts in enumerate(by_class):
            m = sum(counts.values())
            for y, n in counts.items():
                target[y] += sums[i][cls] * 45056 * logarithmic_count(v * n // m)
        for y, delta in target.items():
            value = checked_i128(int(row[y]) + delta)
            if row.dtype != object and not -MAX_I64 <= value <= MAX_I64:
                row = row.astype(object)
                acc[i] = row
            row[y] = value
    return acc, denominators


def later_ops(model, columns, fit, scale, check):
    accumulators, denominators = fit
    old = model.tensors[HEAD].numpy()
    result = []
    for column, acc, denominator in zip(columns, accumulators, denominators, strict=True):
        ratio = Fraction(scale) / denominator
        n, d = ratio.numerator, ratio.denominator
        base = old[:, column]
        words = base.view(np.uint32).copy()
        words[words == 0x80000000] = 0
        changed = np.flatnonzero(acc != 0)
        for at in range(0, len(changed), 1024):
            check()
            for y in changed[at:at + 1024]:
                a, b = float(base[y]).as_integer_ratio()
                num, den = a * d + n * int(acc[y]) * b, d * b
                words[y] = rn32(num, den)
        if np.any(words != base.view(np.uint32)):
            result.append(replace(model, HEAD, (column, column + 1), words.view(np.float32)))
    return result


def settings(plan, manifest, branch, scale_index, columns, refs):
    h = plan["hyper"]
    out = struct.pack("<HB", VERSION, branch) + bytes.fromhex(manifest)
    out += struct.pack("<IIIId", h["seq_len"], h["windows"], h["validation_windows"], h["rank"], h["ridge"])
    out += edit.varint(len(h["scales"])) + b"".join(struct.pack("<d", s) for s in h["scales"])
    out += struct.pack("<I", scale_index) + edit.varint(len(columns))
    out += b"".join(struct.pack("<I", j) for j in columns)
    out += edit.varint(len(refs))
    out += b"".join(struct.pack("<d", ref["weight"]) + bytes.fromhex(ref["index_sha256"]) for ref in refs)
    return out


def footprint(model, operations, height, limits):
    """02 touched fields and the ordinary 04 write uses at the anchor."""
    declaration, uses = edit.declaration(operations, height)
    cells = sum(op["region"].cells() for op in operations)
    fields = sizing.Footprint(model, model, [], limits).ordinary(operations)
    summary = fields | {"operations": len(operations), "uses": uses, "cells": cells, "values": cells,
                        "products": 0, "declaration_bytes": len(declaration)}
    if any(v > limits[k] for k, v in summary.items() if k in limits) or uses > limits["declared_uses"]:
        raise ValueError("ordinary edit exceeds the active limits")
    return summary, declaration.hex()


def action(model, operations):
    """Inspect the exact replacements for bit changes and zero-to-nonzero writes."""
    adds = changes = False
    for op in operations:
        region = op["region"]
        old = model.tensors[applying.resolve(model, region)].numpy()[applying.region_slices(region)]
        new = np.asarray(op["values"], dtype=np.float32).reshape(old.shape)
        change = new.view(np.uint32) != old.view(np.uint32)
        changes |= bool(change.any())
        adds |= bool(((old == 0) & (new != 0)).any())
    return ("add" if adds else "refine") if changes else None


def peak_rss():
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
                (name, ctypes.c_size_t) for name in ("peak", "current", "peak_paged", "paged",
                  "peak_nonpaged", "nonpaged", "pagefile", "peak_pagefile")]

        counters = Counters()
        counters.size = ctypes.sizeof(counters)
        kernel = ctypes.WinDLL("kernel32")
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        info = ctypes.WinDLL("psapi").GetProcessMemoryInfo
        info.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        info.restype = wintypes.BOOL
        if not info(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.size):
            raise OutOfBudget("CPU memory measurement unavailable")
        return counters.peak
    import resource

    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return value if sys.platform == "darwin" else value * 1024


def checkpoint(budget):
    if budget.expired():
        raise OutOfBudget("analytic comparison could not finish within the time budget")
    if peak_rss() > budget.memory:
        raise OutOfBudget("analytic comparison exceeded the measured CPU memory budget")


def memory_estimate(model, hyper, input_bytes, zero, first):
    p = model.config
    base = 4 * sum(t.numel() for t in model.tensors.values())
    w, length, r = (hyper[k] for k in ("windows", "seq_len", "rank"))
    tables = p.V * p.H * 4 * (2 if first else 1)
    # Child copies, packing and scales (two heads during a later trial), exact
    # accumulators, encoded payload copies, logit vectors and bounded slabs.
    copies = tables + (0 if zero else (base + p.V * p.H) * 2)
    per_column = 0 if zero else 72  # worst-case Python integer, slot and promoted temporary
    candidates = p.V * r * (40 if first else 20) + p.V * r * per_column
    sampled = (w + hyper["validation_windows"]) * length * (256 + r * 2)
    cache = 0
    if not zero:
        for layer in p.layers:
            if layer.bypass:
                continue
            s = layer.shape
            cache += (48 * (s["b"] * s["c"] ** 2 + 9 * s["b"] * s["c"]) if layer.kind == "linear"
                      else 48 * length * (s["a"] * (s["u"] + s["w"]) + s["i"]))
    return base + copies + candidates + sampled + cache + input_bytes + 128 * p.V


def fit_memory(model, hyper, input_bytes, zero, first, budget):
    """The plan's effective settings, unchanged, if they fit; never a silent refit.

    The service reviews the planned windows, length and rank against the
    encoded recipe, so a smaller count chosen here would make the edit
    unreviewable. A plan over 90% of the memory budget is out of budget."""
    h = dict(hyper)
    checkpoint(budget)
    estimate = memory_estimate(model, h, input_bytes, zero, first)
    if estimate > budget.memory * 0.9:
        raise OutOfBudget("analytic plan needs about %d bytes, above 90%% of the CPU memory budget" % estimate)
    return h


def train(model, active, streams, indices, refs, plan, parent, limits, budget, recipe, log,
          *, capacity=None, output_dir=None):
    zero = not active
    first = selection(plan.get("regions", list(layout.REGIONS)), zero)
    check = lambda: checkpoint(budget)
    input_bytes = sum(s.nbytes + 40 * len(i) for s, i in zip(streams, indices, strict=True))
    h = fit_memory(model, plan["hyper"], input_bytes, zero, first, budget)
    plan = plan | {"hyper": h}
    length, rank = h["seq_len"], h["rank"]
    mixture = IndexedMixture(streams, indices, [r["weight"] for r in refs], length, plan.get("seed", 0))
    windows = mixture.fixed(h["windows"], "train")
    validation = mixture.fixed(h["validation_windows"])
    scorer = exact.Scorer(model, active, check) if not zero else None
    if budget.steps < len(h["scales"]):
        raise OutOfBudget("analytic scales exceed the complete-comparison step budget")
    if scorer:
        columns, energy, flat = scan_training(scorer, windows, rank)
        span = safe_span(model, rank, check) if first and (flat or layout.near_zero(model)) else None
    else:
        columns, flat, span = [], True, (0, rank)
    branch_count = int(span is not None) + bool(columns)
    if branch_count * len(h["scales"]) > budget.steps:
        raise OutOfBudget("analytic branches exceed the complete-comparison step budget")
    check()
    before = sum(exact.losses(validation, scorer, check=check))
    validation_targets = sum(len(row) - 1 for window in validation for row in window)
    best = None
    best_loss = before
    branches = []
    if span is not None:
        start, width = span
        classes = input_classes(windows, width)
        counts = class_counts(windows, classes, width)
        branches.append((FIRST, list(range(start, start + width)),
                         partial(first_ops, model, start, width, classes, counts)))
    if columns:
        classes = input_classes(windows, rank)
        _, by_class = class_counts(windows, classes, rank)
        fit = later_fit(scorer, windows, classes, by_class, columns, energy, h["ridge"])
        branches.append((LATER, columns, lambda scale: later_ops(model, columns, fit, scale, check)))

    comparison = []
    size_error = None
    pricing = sizing.Pricing(model, model, [], limits, int(parent["point"]["height"]), capacity, check=check)
    for branch, proposed, build in branches:
        for scale_index, scale in enumerate(h["scales"]):
            check()
            try:
                ops = build(scale)
                kind = action(model, ops)
                if kind is None:
                    comparison.append({"branch": branch, "scale_index": scale_index, "status": "unchanged"})
                    continue
                actual = proposed if branch == FIRST else [op["region"].axes[1][0] for op in ops]
                embedded = recipe(plan, refs, "none", settings(plan, parent["manifest"], branch,
                                                               scale_index, actual, refs))
                charges, declaration, _ = pricing.measure(kind, ops, embedded)
                peak = memory_estimate(model, h, input_bytes, zero, first) + 2 * charges["payload_bytes"]
                budget.require(peak, "analytic replay and publication")
                charges["memory_peak"] = peak
                charges["storage_peak"] = charges["payload_bytes"] + charges["protected_bytes"]
                if output_dir is not None:
                    sizing.within(charges["storage_peak"], sizing.storage_available(output_dir, capacity),
                                  "local edit storage")
                child = applying.apply(model, ops, check=check)
                if zero:
                    dist = cold_lookup(child, ops, check)
                    after = sum(exact.losses(validation, cold=dist, check=check))
                    del dist
                else:
                    child_active = active | {applying.resolve(model, op["region"]) for op in ops}
                    candidate = exact.Scorer(child, child_active, check, previous=scorer)
                    after = sum(exact.losses(validation, candidate, check=check))
                    del candidate
                del child
                check()
            except edit.SizeLimit as error:
                size_error = error
                comparison.append({"branch": branch, "scale_index": scale_index, "status": "too-large"})
                continue
            except (ValueError, exact.ScoreArithmetic):
                comparison.append({"branch": branch, "scale_index": scale_index, "status": "invalid"})
                continue
            comparison.append({"branch": branch, "scale_index": scale_index, "loss_ticks": after})
            if log:
                log(f"branch {branch}, scale {scale_index}, validation loss {after} ticks")
            if after < best_loss:
                best_loss = after
                best = (kind, ops, embedded, branch, actual, scale_index, scale, charges, declaration.hex())
    check()
    if best is None:
        if size_error is not None and all(row["status"] == "too-large" for row in comparison if "status" in row) and all(
                "loss_ticks" not in row for row in comparison):
            raise size_error
        raise NoGain("the analytic comparison found no strict validation improvement")
    kind, ops, embedded, branch, actual, scale_index, scale, charges, declaration = best
    private = {"version": VERSION, "branch": branch, "flat": flat, "columns": actual, "start": actual[0],
               "scale_index": scale_index, "scale": scale, "validation_before_ticks": before,
               "validation_after_ticks": best_loss, "comparisons": comparison,
               "charges": charges, "declaration": declaration, "effective_limits": limits,
               "size_credit": 0, "growth_charge": 0,
               "training_targets": sum(len(row) - 1 for window in windows for row in window),
               "eligible_pairs": [{"training": a.count, "validation": b.count}
                                  for a, b in zip(*mixture.pools, strict=True)],
               "execution_device": "cpu",
               "estimated_memory_bytes": memory_estimate(model, h, input_bytes, zero, first)}
    return kind, ops, embedded, plan, private, validation_targets


def round_root_offset(variance, offset=0, factor=1):
    """Round offset + factor*sqrt(variance), including exact half ties."""
    square = variance * factor**2
    floor = math.isqrt(square.numerator // square.denominator)
    threshold = Fraction(2 * floor + 1, 2)
    return offset + floor + (square > threshold**2 or (square == threshold**2 and (offset + floor) % 2))


def estimate_gain(before, after, targets_per_window, floor=4295, z=8):
    deltas = [Fraction(a - b, 128) for a, b in zip(before, after, strict=True)]
    count = len(deltas)
    mean = sum(deltas, Fraction()) / count
    variance = (sum((d - mean)**2 for d in deltas) / ((count - 1) * 1000) if count > 1 else Fraction())
    required_variance = variance * z**2
    return {"family_targets": targets_per_window, "estimated": round(mean), "floor": floor,
            "se": round_root_offset(variance), "required": round_root_offset(variance, floor, z),
            "passes": mean >= floor and (mean - floor)**2 >= required_variance, "units": "2^-32 ticks",
            "mean_ticks": [mean.numerator, mean.denominator],
            "se_squared_ticks": [variance.numerator, variance.denominator]}
