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


MIX_WINDOW_MAX = 1000
MIX_GROUPS_MAX = len(METHODS)
GROW_MIN_ATTEMPTS = 3
GROW_MIN_ATTEMPTS_MAX = 50
GROW_CHARGE_REFUSAL = "the gain does not pay for the added size"
METHOD_SCORE_WINDOW = 200
WEIGHT_SPACE_FIT_FIELDS = ("windows", "seq_len", "rank")
WEIGHT_SPACE_MEMORY_FIELDS = ("model_bytes", "token_bytes", "position_bytes", "rank_bytes")
WEIGHT_SPACE_MEMORY_FRACTION = 0.9


class PlanError(ValueError):
    pass


class WeightSpaceBudgetError(PlanError):
    pass


def check_methods(value, name="methods"):
    """A nonempty list of distinct supported methods, in METHODS order."""
    if (not isinstance(value, list) or not value or len(set(map(str, value))) != len(value)
            or not all(isinstance(m, str) and m in METHODS for m in value)):
        raise PlanError("%s lists one or more distinct methods of %s" % (name, ", ".join(METHODS)))
    return [m for m in METHODS if m in value]


def check_mix(mix, methods):
    """The method mix of a deployment, or None.

    {"window": N, "groups": [{"methods": [...], "min_share": x}, ...]}: over
    the last N attempts with an allowed method, each group of methods keeps
    at least its share. Groups are disjoint subsets of METHODS, and their
    shares add up to at most 1."""
    if mix is None:
        return None
    if not isinstance(mix, dict) or set(mix) != {"window", "groups"}:
        raise PlanError('method_mix is {"window": n, "groups": [{"methods": [...], "min_share": x}]}')
    window = mix["window"]
    if type(window) is not int or not 1 <= window <= MIX_WINDOW_MAX:
        raise PlanError("method_mix.window is an integer from 1 to %d" % MIX_WINDOW_MAX)
    groups = mix["groups"]
    if not isinstance(groups, list) or not 1 <= len(groups) <= MIX_GROUPS_MAX:
        raise PlanError("method_mix.groups lists 1 to %d groups" % MIX_GROUPS_MAX)
    seen, total, clean = set(), 0.0, []
    for group in groups:
        if not isinstance(group, dict) or set(group) != {"methods", "min_share"}:
            raise PlanError('each method_mix group is {"methods": [...], "min_share": x}')
        names = check_methods(group["methods"], "a method_mix group")
        if seen & set(names) or not set(names) <= set(methods):
            raise PlanError("method_mix groups are disjoint and use only the allowed methods")
        seen |= set(names)
        share = group["min_share"]
        if isinstance(share, bool) or not isinstance(share, (int, float)) or not 0 < share <= 1:
            raise PlanError("method_mix min_share is a number in (0, 1]")
        total += share
        clean.append({"methods": names, "min_share": float(share)})
    if total > 1 + 1e-9:
        raise PlanError("the method_mix shares add up to more than 1")
    return {"window": window, "groups": clean}


def mix_view(history, methods, mix, *, grow_blocked=False):
    """How the recent attempts used each group, and the group that is due.

    The last WINDOW history entries with an allowed method are counted,
    whatever their outcome. A group is due when its count is below its
    share of those entries; of several, the one furthest below its share
    (the first in the config on a tie). Returns None without a mix."""
    if mix is None:
        return None
    recent = [e.get("mix_method", e["method"]) if grow_blocked else e["method"]
              for e in history if isinstance(e, dict) and e.get("method") in methods]
    recent = recent[-mix["window"]:]
    groups, due, gap = [], None, 0.0
    for group in mix["groups"]:
        used = sum(1 for method in recent if method in group["methods"])
        groups.append({"methods": list(group["methods"]), "min_share": group["min_share"], "used": used})
        missing = group["min_share"] * len(recent) - used
        if missing > gap + 1e-9:
            due, gap = list(group["methods"]), missing
    return {"window": mix["window"], "attempts": len(recent), "groups": groups, "due": due}


def round_methods(methods, view, *, grow_blocked=False):
    """Use the due group, allocating an unavailable grow share to gradient."""
    due = view and view.get("due")
    if not grow_blocked:
        return list(due or methods)
    if due:
        chosen = [m for m in due if m != "grow"]
        if "grow" in due and "gradient" in methods and "gradient" not in chosen:
            chosen.insert(0, "gradient")
        if chosen:
            return chosen
    return [m for m in methods if m != "grow"]


def model_size(inspection):
    """The stored parameter count stays stable across weight-only edits."""
    size = (inspection or {}).get("parameters")
    return size if type(size) is int and size > 0 else None


def grow_block_reason(history, inspection, minimum):
    """Look for a plateau at this size, including growth refused for its charge."""
    size = model_size(inspection)
    if size is None:
        return "grow requires a known current model size"
    evidence = []
    for entry in history:
        if entry.get("model_size") != size:
            continue
        outcome = entry.get("outcome")
        if entry.get("method") == "grow" and outcome == "no-gain" and entry.get("why") == GROW_CHARGE_REFUSAL:
            evidence.append((entry.get("cycle") or 0, False))
        if entry.get("method") != "gradient":
            continue
        passed = entry.get("gate_passed") is True or outcome in ("landed", "submitted", "missed")
        if passed or outcome in ("no-gain", "gate-failed"):
            evidence.append((entry.get("cycle") or 0, passed))
    # A pending submission can settle after more recent attempts finish.
    recent = sorted(evidence, key=lambda item: item[0])[-minimum:]
    if len(recent) < minimum:
        return ("grow requires %d finished gradient attempts or growth charge refusals at the current model size "
                "(%d recorded)"
                % (minimum, len(recent)))
    if any(passed for _, passed in recent):
        return ("grow requires %d recent gradient attempts or growth charge refusals at the current model size "
                "without a local gate pass or landing"
                % minimum)
    return None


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


def validate(plan, *, sources, caps, regions=None, bounds=None, assist_models=None, methods=None, grow_blocked=None):
    """Return the normalized plan or raise PlanError.

    sources: {id: manifest entry} usable for training.
    caps: {"seconds", "steps", "memory_gb"} the daemon grants this attempt.
    regions: the inspection's region names, or None to check names only.
    assist_models: model IDs a recorded assist may name, or None for any
    well-formed model ID.
    methods: the methods this attempt may use, or None for every method.
    grow_blocked: the reason growth is unavailable, or None.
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
    if method == "grow" and grow_blocked:
        raise PlanError(grow_blocked)
    if methods is not None and method not in methods:
        raise PlanError("method %s is not allowed for this attempt; use %s" % (method, " or ".join(methods)))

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


def method_scores(history, methods=METHODS):
    """Per-method upper-confidence scores from earlier attempts.

    A landed improvement counts 1, a submission that passed the local gate
    0.5, everything else 0. Untried methods score highest.
    """
    totals = {method: [0.0, 0] for method in methods}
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


def fit_weight_space(plan, inspection, bounds=None):
    """Fit a validated plan against the trainer's reported memory coefficients."""
    costs = (inspection or {}).get("weight_space_memory")
    if plan["method"] != "weight-space" or not isinstance(costs, dict) or any(
            type(costs.get(name)) is not int or costs[name] < 0 for name in WEIGHT_SPACE_MEMORY_FIELDS):
        return plan, {}

    model, token, position, factor = (costs[name] for name in WEIGHT_SPACE_MEMORY_FIELDS)
    budget = plan["budget"]["memory_gb"] * 1e9
    limit = budget * WEIGHT_SPACE_MEMORY_FRACTION
    limits = (bounds or HYPER_BOUNDS).get("weight-space", {})
    hyper = plan["hyper"]
    original = {name: hyper.get(name, DEFAULT_HYPER["weight-space"][name]) for name in WEIGHT_SPACE_FIT_FIELDS}
    fit = dict(original)

    def estimate():
        length = fit["seq_len"]
        return model + fit["windows"] * length * (token + length * position) + fit["rank"] * factor

    for name in WEIGHT_SPACE_FIT_FIELDS:
        if estimate() <= limit:
            break
        if name in limits and fit[name] > limits[name][1]:
            _, low, high = limits[name]
            fit[name] = min(fit[name], high)
            while fit[name] > low and estimate() > limit:
                fit[name] -= 1
    if estimate() > limit:
        raise WeightSpaceBudgetError("smallest allowed weight-space plan needs about %.2f GB, "
                                     "budget %.2f GB with %.2f GB available after headroom"
                                     % (estimate() / 1e9, budget / 1e9, limit / 1e9))
    changes = {name: {"from": original[name], "to": fit[name]}
               for name in WEIGHT_SPACE_FIT_FIELDS if fit[name] != original[name]}
    if not changes:
        return plan, {}
    return {**plan, "hyper": {**hyper, **{name: fit[name] for name in changes}}}, changes


def _default_regions(cycle, method, inspection):
    names = region_names(inspection)
    if names:
        width = min(4, len(names))
        first = (cycle * width) % len(names)
        return list(dict.fromkeys(names[(first + i) % len(names)] for i in range(width)))

    # The bundled trainer describes blocks instead of listing individual tensors.
    # Rotate whole paths together so a zero decoder can start passing gradients.
    blocks = inspection.get("blocks")
    if method == "gradient" and inspection.get("zero_model") is False and isinstance(blocks, list):
        active = [b for i, b in enumerate(blocks) if isinstance(b, dict)
                  and type(b.get("index")) is int and b["index"] == i and b.get("bypass") is False
                  and b.get("attention") in ("linear", "sparse") and b.get("ff") in ("dense", "moe")]
        slot = cycle % (len(active) + 1)
        if slot:
            block = active[slot - 1]
            prefix = "layers.%d." % block["index"]
            # Short training windows skip the sparse indexer. Routed experts may be disabled.
            attention = "self_attn.*" if block["attention"] == "linear" else "self_attn.[qkvo]*"
            network = "mlp.*" if block["ff"] == "dense" else "mlp.shared_experts.*"
            return [prefix + "input_layernorm.weight", prefix + attention,
                    prefix + "post_attention_layernorm.weight", prefix + network]
    return list(BOOTSTRAP_REGIONS)


def default_plan(cycle, history, sources, inspection, caps, methods=METHODS, *,
                 grow_min_attempts=GROW_MIN_ATTEMPTS):
    """A plan built without a steering model, so the loop never stops.

    Picks the allowed method with the best upper-confidence score (ties go
    in the METHODS order), all manifest sources at their default weights
    and a rotating selection from the inspection's regions or decoder blocks.
    """
    methods = [m for m in METHODS if m in methods]
    if "grow" in methods and grow_block_reason(history, inspection, grow_min_attempts):
        methods.remove("grow")
    if not methods:
        raise PlanError("no eligible training method at the current model size")
    scored_history = history[-METHOD_SCORE_WINDOW:]
    scores = method_scores(scored_history, methods)
    method = max(methods, key=lambda m: (scores[m], -METHODS.index(m)))
    mechanical = [m for m in ("gradient", "grow") if m in methods]
    if (inspection or {}).get("zero_model") and method == "weight-space" and mechanical:
        method = max(mechanical, key=scores.get)
    regions = _default_regions(cycle, method, inspection or {})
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
                     "default weights." % (method, len(scored_history)),
        "assist": [],
    }
