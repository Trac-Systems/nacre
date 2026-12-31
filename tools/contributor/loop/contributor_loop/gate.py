"""The submission gate: submit only a verified, transferable gain.

`trainer.py evaluate` reports three things (see the trainer contract): the
exact local check (`nacre work check-local` on the node's head), the
held-out loss before and after the edit, and the estimated gain against the
network floor. The gate passes only if all of them hold:

1. the exact local check is valid;
2. the estimated exam gain, in 2^-32 ticks, reaches max(required, floor) times the
   margin factor plus the margin in ticks;
3. the held-out loss falls by at least the absolute and relative margins,
   so the gain also holds on broad text the exam never saw.

A missing or malformed required field fails the gate. FIELDS names where each value
sits in the evaluate reply; a deployment can override it (config
"evaluate_fields") to match the trainer it runs.
"""

import math
import re
from fractions import Fraction

FIELDS = {
    "valid": "check_local.valid",
    "detail": "check_local.detail",
    "skipped": "check_local.skipped",
    "gain": "gain.estimated",
    "floor": "gain.floor",
    "required": "gain.required",
    "se": "gain.se",
    "passes": "gain.passes",
    "heldout_before": "heldout.loss_before",
    "heldout_after": "heldout.loss_after",
    "heldout_tokens": "heldout.tokens",
    "heldout_gain_per_token": "heldout.gain_per_token",
}

DEFAULT_MARGIN = {
    # Exam gain must reach factor x max(required, floor) + ticks.
    "factor": 1.25,
    "ticks": 0,
    # Held-out loss (nats per target) must fall by both.
    "heldout_nats": 0.0005,
    "heldout_relative": 0.0002,
    # Fewer held-out targets than this cannot show a transferable gain.
    "heldout_min_tokens": 100000,
}


def pick(reply, path):
    value = reply
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def integer_value(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]+", value):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _float(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return float(value) if math.isfinite(value) else None
    except OverflowError:
        return None


def margins(overrides):
    if not isinstance(overrides, dict) or set(overrides) - set(DEFAULT_MARGIN):
        raise ValueError("invalid margin fields")
    margin = {**DEFAULT_MARGIN, **overrides}
    for key in ("factor", "heldout_nats", "heldout_relative"):
        value = _float(margin[key])
        if value is None or value < (1 if key == "factor" else 0):
            raise ValueError("invalid margin %s" % key)
    for key in ("ticks", "heldout_min_tokens"):
        if type(margin[key]) is not int or margin[key] < (1 if key == "heldout_min_tokens" else 0):
            raise ValueError("invalid margin %s" % key)
    return margin


def decide(reply, fields=None, margin=None):
    """Return (passed, reasons, figures). REASONS name every failed condition."""
    fields = {**FIELDS, **(fields or {})}
    margin = margins({} if margin is None else margin)
    got = {name: pick(reply, path) for name, path in fields.items()}
    reasons = []

    valid = got["valid"] is True and (got["skipped"] is None or got["skipped"] is False)
    if got["skipped"] is True:
        reasons.append("exact local check was skipped")
    elif not valid:
        reasons.append("exact local check is not valid" + (": %s" % got["detail"] if got["detail"] else ""))

    gain = integer_value(got["gain"])
    floor = integer_value(got["floor"])
    required = integer_value(got["required"])
    target = None
    if gain is None or floor is None:
        reasons.append("estimated gain or network floor missing")
    elif required is None or not 0 <= floor <= required:
        reasons.append("required gain is missing or malformed")
    else:
        bar = max(floor, required)
        target = math.ceil(bar * Fraction(margin["factor"])) + margin["ticks"]
        if gain < target:
            reasons.append("estimated gain %d is below %d (%.2f x %d + %d)" % (
                gain, target, margin["factor"], bar, margin["ticks"]))
    if got["passes"] is not None and got["passes"] is not True:
        reasons.append("trainer estimate did not pass the local gain threshold")

    before = _float(got["heldout_before"])
    after = _float(got["heldout_after"])
    tokens = integer_value(got["heldout_tokens"])
    drop = None
    if before is None or after is None or before <= 0 or after < 0:
        reasons.append("held-out loss before/after missing or negative")
    else:
        drop = before - after
        need = max(margin["heldout_nats"], margin["heldout_relative"] * before)
        if drop <= 0 or drop < need:
            reasons.append("held-out loss fell %.6f, needs %.6f" % (drop, need))
    # The target count is required: without it no minimum is shown.
    if tokens is None or tokens <= 0:
        reasons.append("held-out target count is missing or malformed")
    elif tokens < margin["heldout_min_tokens"]:
        reasons.append("held-out set has %d targets, needs %d" % (tokens, margin["heldout_min_tokens"]))

    figures = {"gain": gain, "floor": floor, "required": required, "target": target,
               "se": integer_value(got["se"]), "passes": got["passes"],
               "heldout_before": before, "heldout_after": after, "heldout_drop": drop,
               "heldout_tokens": tokens, "heldout_gain_per_token": _float(got["heldout_gain_per_token"]),
               "valid": valid}
    return not reasons, reasons, figures


def root_le(square, bound):
    return bound >= 0 and square <= bound * bound


def root_offset(square, offset, *, ceiling=False):
    """Round offset plus a nonnegative rational square root exactly."""
    lo = math.floor(offset) + math.isqrt(square.numerator // square.denominator)
    if not root_le(square, lo + 1 - offset) or square == (lo + 1 - offset) ** 2:
        lo += 1
    if ceiling:
        return lo if lo >= offset and square == (lo - offset) ** 2 else lo + 1
    diff = lo + Fraction(1, 2) - offset
    if not root_le(square, diff) or (square == diff * diff and lo % 2):
        return lo + 1
    return lo


def verified(reply, validation, size, targets, length, margin):
    """Recompute gate figures from disjoint per-window tick sums and checked size terms.

    The caller binds the evaluator to the same payload and frozen index and
    supplies the distinct target count and the node's verified size terms.
    """
    margin = margins(margin)
    try:
        before_val = integer_value(validation["loss_before_ticks"])
        after_val = integer_value(validation["loss_after_ticks"])
        if not (after_val is not None and before_val is not None and 0 <= after_val < before_val):
            return False, ["validation did not strictly improve"], {}
        before, after = reply["heldout"]["parent_window_ticks"], reply["heldout"]["child_window_ticks"]
        if (type(targets) is not int or targets <= 0 or targets % length
                or not isinstance(before, list) or not isinstance(after, list)
                or len(before) != len(after) or len(before) * length != targets
                or integer_value(reply["heldout"]["tokens"]) != targets):
            return False, ["held-out windows do not match the distinct target count"], {}
        before, after = list(map(integer_value, before)), list(map(integer_value, after))
        if any(value is None or value < 0 for value in (*before, *after)):
            return False, ["held-out tick sums are malformed"], {}
        change = [a - b for a, b in zip(before, after)]
        total, count = sum(change), len(change)
        mean = Fraction(total, 128 * count)
        square = Fraction(count * sum(value * value for value in change) - total * total,
                          1000 * count * (count - 1) * 128**2) if count > 1 else Fraction(0)
        floor = integer_value(size["floor"])
        credit, charge = integer_value(size["credit"]), integer_value(size["charge"])
        parent, child = integer_value(size["parent_cells"]), integer_value(size["child_cells"])
        z_score = integer_value(size["z_score"])
        if any(value is None or value < 0 for value in (floor, credit, charge, parent, child, z_score)):
            return False, ["checked size terms are malformed"], {}
        z_square = z_score * z_score
        if ((child >= parent and credit != 0) or (child <= parent and charge != 0) or floor <= 0):
            return False, ["checked size terms are inconsistent"], {}
        factor = Fraction(margin["factor"])
        target = root_offset(z_square * square * factor**2, floor * factor, ceiling=True) + margin["ticks"]
        net = mean + credit - charge
        before_mean = Fraction(sum(before), targets * 2**32)
        after_mean = Fraction(sum(after), targets * 2**32)
        drop = before_mean - after_mean
        reasons = []
        if not root_le(z_square * square, mean - floor):
            reasons.append("trainer estimate did not pass the local gain threshold")
        if mean < 0 or (mean == 0 and (child >= parent or credit <= 0)) or net <= 0 or net < target:
            reasons.append("estimated net gain is below the filing threshold")
        if targets < margin["heldout_min_tokens"]:
            reasons.append("held-out set has %d targets, needs %d" % (targets, margin["heldout_min_tokens"]))
        need = max(Fraction(margin["heldout_nats"]), Fraction(margin["heldout_relative"]) * before_mean)
        if before_mean <= 0 or drop <= 0 or drop < need:
            reasons.append("held-out loss fell %.6f, needs %.6f" % (drop, need))
        figures = {"valid": True, "gain": round(net), "D": round(mean), "credit": credit, "charge": charge,
                   "floor": floor, "z_score": z_score, "required": root_offset(z_square * square, floor),
                   "target": target,
                   "se": root_offset(square, 0), "heldout_before": float(before_mean),
                   "heldout_after": float(after_mean), "heldout_drop": float(drop), "heldout_tokens": targets}
        return not reasons, reasons, figures
    except (KeyError, TypeError, ValueError, OverflowError):
        return False, ["validation, score or checked size evidence is missing or malformed"], {}
