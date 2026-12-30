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
    if isinstance(value, str) and value.removeprefix("-").isdecimal():
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _float(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) else None


def decide(reply, fields=None, margin=None):
    """Return (passed, reasons, figures). REASONS name every failed condition."""
    fields = {**FIELDS, **(fields or {})}
    margin = {**DEFAULT_MARGIN, **(margin or {})}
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
    elif required is None:
        reasons.append("required gain is missing or malformed")
    else:
        bar = max(floor, required)
        target = math.ceil(bar * margin["factor"]) + int(margin["ticks"])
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
        if drop < need:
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
