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

METHODS = ("gradient", "grow", "weight-space")
PLAN_FIELDS = ("method", "regions", "data", "budget", "hyper", "seed", "rationale", "assist")
BUDGET_FIELDS = ("seconds", "steps", "memory_gb")
MAX_REGIONS = 64
MAX_SOURCES = 16
MAX_RATIONALE = 4000
MAX_ASSIST = 8
MAX_REQUEST_IDS = 64
SEED_MAX = 4294967295
REGION = re.compile(r"^[A-Za-z0-9_.:/\[\]-]{1,128}$")
REQUEST_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

# Bounds per method: name -> ("int"|"float", low, high) or ("enum", values...).
# A deployment may replace them in the config ("hyper_bounds") to match the
# trainer it runs; the trainer still refuses whatever it does not support.
HYPER_BOUNDS = {
    "gradient": {
        "lr": ("float", 1e-7, 1e-2),
        "batch_tokens": ("int", 256, 1 << 20),
        "context": ("int", 64, 1 << 16),
        "export": ("enum", "replace", "low-rank-add"),
        "rank": ("int", 1, 512),
        "weight_decay": ("float", 0.0, 0.1),
        "warmup_steps": ("int", 0, 100000),
        "grad_clip": ("float", 0.01, 100.0),
    },
    "grow": {
        "kind": ("enum", "grow", "allocate", "add-layer"),
        "width": ("int", 1, 1 << 16),
        "layers": ("int", 1, 8),
        "lr": ("float", 1e-7, 1e-2),
        "batch_tokens": ("int", 256, 1 << 20),
        "context": ("int", 64, 1 << 16),
    },
    "weight-space": {
        "rank": ("int", 1, 512),
        "ridge": ("float", 0.0, 1000.0),
        "samples": ("int", 64, 1 << 22),
        "context": ("int", 64, 1 << 16),
    },
}

DEFAULT_HYPER = {
    "gradient": {"lr": 2e-5, "batch_tokens": 16384, "context": 512, "export": "low-rank-add", "rank": 16},
    "grow": {"kind": "grow", "width": 64, "lr": 1e-4, "batch_tokens": 16384, "context": 512},
    "weight-space": {"rank": 8, "ridge": 0.01, "samples": 65536, "context": 512},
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
    if not isinstance(value, (int, float)) or not math.isfinite(value):
        raise PlanError("expected a finite number")
    return float(value)


def check_hyper(method, hyper, bounds):
    if not isinstance(hyper, dict):
        raise PlanError("hyper must be an object")
    allowed = bounds.get(method)
    if allowed is None:
        raise PlanError("no hyperparameters are allowed for method %r" % method)
    clean = {}
    for name, value in hyper.items():
        if name not in allowed:
            raise PlanError("hyperparameter %r is not supported for %s" % (name, method))
        rule = allowed[name]
        if rule[0] == "enum":
            if value not in rule[1:]:
                raise PlanError("hyperparameter %r must be one of %s" % (name, ", ".join(map(str, rule[1:]))))
            clean[name] = value
            continue
        try:
            number = _number(value, rule[0])
        except PlanError as error:
            raise PlanError("hyperparameter %r: %s" % (name, error)) from None
        if not rule[1] <= number <= rule[2]:
            raise PlanError("hyperparameter %r=%s is outside %s..%s" % (name, value, rule[1], rule[2]))
        clean[name] = number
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


def validate(plan, *, sources, caps, regions=None, bounds=None, assist_models=()):
    """Return the normalized plan or raise PlanError.

    sources: {id: manifest entry} usable for training.
    caps: {"seconds", "steps", "memory_gb"} the daemon grants this attempt.
    regions: the inspection's region names, or None to check names only.
    assist_models: model IDs a recorded assist may name.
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
    known = set(regions) if regions is not None else None
    for name in chosen:
        if not isinstance(name, str) or not REGION.match(name):
            raise PlanError("bad region name %r" % (name,))
        if known is not None and name not in known:
            raise PlanError("region %r is not in the model inspection" % name)
    if len(set(chosen)) != len(chosen):
        raise PlanError("regions repeat")

    data = plan.get("data")
    if not isinstance(data, list) or not 1 <= len(data) <= MAX_SOURCES:
        raise PlanError("data must list 1..%d sources" % MAX_SOURCES)
    seen = set()
    clean_data = []
    for item in data:
        if not isinstance(item, dict) or set(item) != {"source", "weight"}:
            raise PlanError('each data entry must be {"source": id, "weight": number}')
        source = item["source"]
        if source not in sources:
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
        if record["model"] not in assist_models:
            raise PlanError("assist model %r is not approved" % (record["model"],))
        ids = record["request_ids"]
        if (not isinstance(ids, list) or not 1 <= len(ids) <= MAX_REQUEST_IDS
                or not all(isinstance(i, str) and REQUEST_ID.match(i) for i in ids)):
            raise PlanError("assist request_ids must list 1..%d provider request IDs" % MAX_REQUEST_IDS)
        clean_assist.append({"model": record["model"], "request_ids": list(ids)})

    return {
        "method": method,
        "regions": list(chosen),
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
    names = region_names(inspection) or ["all"]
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
