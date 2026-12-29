"""Training plans: the exact schema the daemon accepts and the default plan.

A plan only selects among the trainer's supported methods, the model's
regions, the manifest's data sources and bounded hyperparameters. It is
data, never code: unknown fields, unknown sources, unknown regions and
out-of-range values are refused, never guessed or clamped silently. The
budget is the one exception: the daemon owns it and lowers any requested
value to the time and resources it has.
"""

import math
import re
from fnmatch import fnmatchcase

METHODS = ("gradient", "grow", "weight-space")
PLAN_FIELDS = ("method", "regions", "data", "budget", "hyper", "seed", "rationale", "assist")
BUDGET_FIELDS = ("seconds", "steps", "memory_gb")
MAX_REGIONS = 64
MAX_SOURCES = 16
MAX_RATIONALE = 4000
MAX_ASSIST = 1
# Every provider request ID of an assist is kept, up to the payload recipe's
# limit of 256; a teacher shard records one per generated text.
MAX_REQUEST_IDS = 256
SEED_MAX = 4294967295
REGION = re.compile(r"^[A-Za-z0-9_.*?:/\[\]!-]{1,128}$")
REQUEST_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
# A model ID as the node accepts it in models.json: 1..128 ASCII letters,
# digits or / _ . -, and never a steering word in any letter case.
MODEL_ID_CHARS = 128
MODEL_ID = re.compile(r"[A-Za-z0-9/_.-]{1,%d}" % MODEL_ID_CHARS)
STEERING_WORDS = ("auto", "off")
BOOTSTRAP_REGIONS = ("embed_tokens.weight", "norm.weight", "lm_head.weight")

COMMON_BOUNDS = {
    "seq_len": ("int", 2, 2048),
    "quant": ("bool",),
    "rank": ("int", 1, 64),
    "device": ("enum", "cpu", "cuda", "mps"),
    "validation_windows": ("int", 1, 128),
}
GRADIENT_BOUNDS = {
    **COMMON_BOUNDS,
    "lr": ("float", 1e-7, 1e-2),
    "batch": ("int", 1, 128),
    "clip": ("float", 0.01, 100.0),
    "weight_decay": ("float", 0.0, 0.1),
    "warmup": ("int", 0, 100000),
    "init_std": ("float", 0.0, 1.0),
    "export": ("enum", "replace", "low_rank"),
    "vocab_rows": ("enum", "seen", "all"),
}
MAX_STRUCTURE = 32
STRUCTURE_FIELDS = {
    "widen": {"layer", "to"},
    "allocate": {"layer", "slot"},
    "enable": {"layer", "slot"},
    "add_layer": set(),
    "clear_bypass": {"index"},
    "grow": {"axis", "layer", "to"},
}
GROW_STRIDES = (256, 256, 1, 64, 1, 64, 64, 64, 64, 1, 64)
HYPER_BOUNDS = {
    "gradient": GRADIENT_BOUNDS,
    "grow": {**GRADIENT_BOUNDS, "structure": ("structure", MAX_STRUCTURE)},
    "weight-space": {
        **COMMON_BOUNDS,
        "ridge": ("float", 0.0, 1000.0),
        "windows": ("int", 1, 128),
        "scales": ("float-list", 1e-6, 100.0, 32),
    },
}

DEFAULT_HYPER = {
    "gradient": {"lr": 1e-3, "batch": 8, "seq_len": 128, "export": "replace"},
    "grow": {"lr": 1e-3, "batch": 8, "seq_len": 128, "structure": [{"op": "add_layer"}]},
    "weight-space": {"rank": 8, "ridge": 0.01, "windows": 16, "seq_len": 128},
}


class PlanError(ValueError):
    pass


def _number(value, kind):
    if isinstance(value, bool):
        raise PlanError("a boolean is not a number")
    if kind == "int":
        if not isinstance(value, int):
            raise PlanError("expected an integer")
        return value
    if isinstance(value, (int, float)):
        try:
            if math.isfinite(value):
                return float(value)
        except OverflowError:
            pass
    raise PlanError("expected a finite number")


def _bounded(value, kind, low, high):
    number = _number(value, kind)
    if not low <= number <= high:
        raise PlanError("value must be in %s..%s" % (low, high))
    return number


def _structure(value, limit):
    if not isinstance(value, list) or not 1 <= len(value) <= limit:
        raise PlanError("structure must list 1..%d steps" % limit)
    for step in value:
        op = step.get("op") if isinstance(step, dict) else None
        if not isinstance(op, str) or op not in STRUCTURE_FIELDS or set(step) != STRUCTURE_FIELDS[op] | {"op"}:
            raise PlanError("structural step has an unknown operation or incorrect fields")
        axis = _bounded(step["axis"], "int", 0, 10) if op == "grow" else None
        if "layer" in step:
            layer = step["layer"]
            if axis == 0:
                if layer is not None:
                    raise PlanError("axis 0 requires a null layer")
            elif layer != "mtp":
                _bounded(layer, "int", 0, SEED_MAX)
        for name in ("slot", "index"):
            if name in step:
                _bounded(step[name], "int", 0, SEED_MAX)
        if "to" in step:
            size = _bounded(step["to"], "int", 1, 1 << 16)
            if axis is not None and size % GROW_STRIDES[axis]:
                raise PlanError("grow size must be divisible by %d for axis %d" % (GROW_STRIDES[axis], axis))
    return [dict(step) for step in value]


def check_hyper(method, hyper, bounds):
    if not isinstance(hyper, dict):
        raise PlanError("hyper must be an object")
    if method == "grow" and "structure" not in hyper:
        raise PlanError("grow needs hyper.structure")
    allowed = bounds.get(method, {})
    clean = {}
    for name, value in hyper.items():
        if name not in allowed:
            raise PlanError("hyperparameter %r is not supported for %s" % (name, method))
        kind, *limits = allowed[name]
        try:
            if kind == "enum":
                if value not in limits:
                    raise PlanError("expected one of %s" % ", ".join(map(str, limits)))
            elif kind == "bool":
                if not isinstance(value, bool):
                    raise PlanError("expected a boolean")
            elif kind == "structure":
                value = _structure(value, *limits)
            elif kind == "float-list":
                low, high, limit = limits
                if not isinstance(value, list) or not 1 <= len(value) <= limit:
                    raise PlanError("expected a list of 1..%d numbers" % limit)
                value = [_bounded(item, "float", low, high) for item in value]
            else:
                value = _bounded(value, kind, *limits)
        except PlanError as error:
            raise PlanError("hyperparameter %r: %s" % (name, error)) from None
        clean[name] = value
    return clean


def region_names(inspection):
    """The region names an inspection lists, or None when it lists none."""
    regions = (inspection or {}).get("regions")
    if not isinstance(regions, list):
        return None
    names = []
    for region in regions:
        if isinstance(region, str):
            names.append(region)
        elif isinstance(region, dict) and isinstance(region.get("name"), str):
            names.append(region["name"])
    return names or None


def model_id_ok(value):
    """True for a model ID the node accepts."""
    return (isinstance(value, str) and MODEL_ID.fullmatch(value) is not None
            and value.lower() not in STEERING_WORDS)


def steering_choice_ok(value):
    """True for a steering choice: "auto", "off" or one model ID."""
    return value in STEERING_WORDS or model_id_ok(value)


def validate(plan, *, sources, caps, regions=None, bounds=None, assist_models=None):
    """Return the normalized plan or raise PlanError.

    sources: {id: manifest entry} usable for training.
    caps: {"seconds", "steps", "memory_gb"} the daemon grants this attempt.
    regions: the inspection's region names, or None to check names only.
    assist_models: model IDs a recorded assist may name, or None for any
    well-formed model ID.
    """
    bounds = bounds or HYPER_BOUNDS
    if not isinstance(plan, dict):
        raise PlanError("the plan must be a JSON object")
    unknown = sorted(set(plan) - set(PLAN_FIELDS))
    if unknown:
        raise PlanError("unsupported plan field(s): %s" % ", ".join(unknown))
    method = plan.get("method")
    if method not in METHODS:
        raise PlanError("method must be one of %s" % ", ".join(METHODS))

    chosen = plan.get("regions", [])
    if not isinstance(chosen, list) or not 1 <= len(chosen) <= MAX_REGIONS:
        raise PlanError("regions must list 1..%d region names" % MAX_REGIONS)
    clean_regions = []
    seen_regions = set()
    for entry in chosen:
        rows = None
        if isinstance(entry, dict):
            if set(entry) not in ({"tensor"}, {"tensor", "rows"}):
                raise PlanError("region objects take a tensor and optional rows")
            name = entry["tensor"]
            if "rows" in entry:
                rows = entry["rows"]
                if not isinstance(rows, list) or len(rows) != 2:
                    raise PlanError("region rows must be [first, end]")
                lo = _bounded(rows[0], "int", 0, SEED_MAX - 1)
                _bounded(rows[1], "int", lo + 1, SEED_MAX)
        else:
            name = entry
        if not isinstance(name, str) or not REGION.fullmatch(name) or name.startswith("mtp."):
            raise PlanError("bad region name %r" % (name,))
        if regions is not None and not any(fnmatchcase(region, name) for region in regions):
            raise PlanError("region %r is not in the model inspection" % name)
        key = (name, tuple(rows) if rows is not None else None)
        if key in seen_regions:
            raise PlanError("regions repeat")
        seen_regions.add(key)
        clean_regions.append(name if rows is None else {"tensor": name, "rows": list(rows)})

    data = plan.get("data")
    if not isinstance(data, list) or not 1 <= len(data) <= MAX_SOURCES:
        raise PlanError("data must list 1..%d sources" % MAX_SOURCES)
    seen = set()
    clean_data = []
    for item in data:
        if not isinstance(item, dict) or set(item) != {"source", "weight"}:
            raise PlanError('each data entry must be {"source": id, "weight": number}')
        source = item["source"]
        if not isinstance(source, str) or source not in sources:
            raise PlanError("data source %r is not in the training manifest" % (source,))
        if source in seen:
            raise PlanError("data source %r repeats" % source)
        seen.add(source)
        weight = _number(item["weight"], "float")
        if not 0 < weight <= 1000:
            raise PlanError("data weight for %r must be in (0, 1000]" % source)
        clean_data.append({"source": source, "weight": weight})

    budget = plan.get("budget", {})
    if not isinstance(budget, dict) or set(budget) - set(BUDGET_FIELDS):
        raise PlanError("budget may name only %s" % ", ".join(BUDGET_FIELDS))
    clean_budget = {}
    for name in BUDGET_FIELDS:
        cap = caps[name]
        value = budget.get(name, cap)
        value = _number(value, "int" if name != "memory_gb" else "float")
        if value <= 0:
            raise PlanError("budget %s must be positive" % name)
        clean_budget[name] = min(value, cap)
    clean_budget["seconds"] = int(clean_budget["seconds"])
    clean_budget["steps"] = int(clean_budget["steps"])

    hyper = check_hyper(method, plan.get("hyper", {}), bounds)

    seed = plan.get("seed", 0)
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= SEED_MAX:
        raise PlanError("seed must be an integer 0..%d" % SEED_MAX)

    rationale = plan.get("rationale", "")
    if not isinstance(rationale, str) or len(rationale) > MAX_RATIONALE:
        raise PlanError("rationale must be text of at most %d characters" % MAX_RATIONALE)

    assist = plan.get("assist", [])
    if not isinstance(assist, list) or len(assist) > MAX_ASSIST:
        raise PlanError("assist must list at most %d records" % MAX_ASSIST)
    clean_assist = []
    for record in assist:
        if not isinstance(record, dict) or set(record) != {"model", "request_ids"}:
            raise PlanError('each assist record must be {"model": id, "request_ids": [...]}')
        if not model_id_ok(record["model"]):
            raise PlanError("assist model must be a model ID of 1..%d characters" % MODEL_ID_CHARS)
        if assist_models is not None and record["model"] not in assist_models:
            raise PlanError("assist model %r is not the model that answered" % (record["model"],))
        ids = record["request_ids"]
        if (not isinstance(ids, list) or not 1 <= len(ids) <= MAX_REQUEST_IDS
                or not all(isinstance(i, str) and REQUEST_ID.fullmatch(i) for i in ids)):
            raise PlanError("assist request_ids must list 1..%d provider request IDs" % MAX_REQUEST_IDS)
        clean_assist.append({"model": record["model"], "request_ids": list(ids)})

    return {
        "method": method,
        "regions": clean_regions,
        "data": clean_data,
        "budget": clean_budget,
        "hyper": hyper,
        "seed": seed,
        "rationale": rationale,
        "assist": clean_assist,
    }


def method_scores(history):
    """Per-method upper-confidence scores from earlier attempts.

    A landed improvement counts 1, a submission that passed the local gate
    0.5, everything else 0. Untried methods score highest.
    """
    totals = {method: [0.0, 0] for method in METHODS}
    for entry in history:
        method = entry.get("method")
        if method not in totals:
            continue
        outcome = entry.get("outcome")
        value = 1.0 if outcome == "landed" else 0.5 if outcome in ("submitted", "missed") else 0.0
        totals[method][0] += value
        totals[method][1] += 1
    count = sum(n for _, n in totals.values()) + 1
    scores = {}
    for method, (value, n) in totals.items():
        scores[method] = (value + 1) / (n + 2) + math.sqrt(2 * math.log(count + 1) / (n + 1))
    return scores


def default_plan(cycle, history, sources, inspection, caps):
    """A plan built without a steering model, so the loop never stops.

    Picks the method with the best upper-confidence score (ties go in the
    METHODS order), all manifest sources at their default weights and a
    rotating window of the inspection's regions.
    """
    scores = method_scores(history)
    method = max(METHODS, key=lambda m: (scores[m], -METHODS.index(m)))
    if (inspection or {}).get("zero_model") and method == "weight-space":
        method = max(("gradient", "grow"), key=scores.get)
    names = region_names(inspection) or BOOTSTRAP_REGIONS
    width = min(4, len(names))
    first = (cycle * width) % len(names)
    regions = [names[(first + i) % len(names)] for i in range(width)]
    regions = list(dict.fromkeys(regions))
    data = [{"source": source, "weight": float(entry.get("default_weight", 1.0))}
            for source, entry in sorted(sources.items())][:MAX_SOURCES]
    return {
        "method": method,
        "regions": regions,
        "data": data,
        "budget": dict(caps),
        "hyper": dict(DEFAULT_HYPER[method]),
        "seed": (cycle * 2654435761) % (SEED_MAX + 1),
        "rationale": "Default plan: %s scores highest over %d earlier attempts; all manifest sources at "
                     "default weights." % (method, len(history)),
        "assist": [],
    }
