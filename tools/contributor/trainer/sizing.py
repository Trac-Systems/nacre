"""Checked edit footprint, delivery work and local publication reservations."""

import itertools
import math
import os
import shutil

import apply as applying
import edit
import growth
import layout

CHUNK = 65536
POSITION_WORK = 1 << 30
U64_MAX = (1 << 64) - 1
VOCABULARY = {"embed_tokens.weight", "lm_head.weight"}
PRICE_FIELDS = {
    "policy", "start", "trial", "slots", "registration_slots",
    "registration_bytes", "registration_overhead_bytes", "commit_bytes", "commit_overhead_bytes",
    "authority_bytes", "reveal_bytes", "signed_commit_bytes", "signed_reveal_bytes",
    "header_bytes", "header_limit", "body_bytes", "body_limit", "block_limit",
    "package_overhead_bytes", "coverage_bytes", "coverage_limit",
    "regular_work_remaining", "total_work_remaining", "auxiliary_work", "uncovered_tests",
    "historical_service", "historical_job", "promised_work", "forward_limit",
    "zero_bond", "unbonded_work", "base_burn", "use_burn", "growth_burn", "pledge",
    "fee_remaining", "spend_remaining", "funds_available", "free_start", "free_trial", "producer_direct",
    "pending_bytes", "pending_commit_bytes", "memory_remaining", "storage_remaining", "device_millis_remaining",
    "growth_cells", "growth_cells_per_tick", "gain_demand", "author_award_if_sole_accepted",
}
BOOLEAN_FIELDS = {"zero_bond", "producer_direct"}


class Capacity(ValueError):
    """A candidate exceeds one active allowance."""


def checked_uint(value, limit=(1 << 128) - 1):
    if type(value) is str and value and len(value) <= 39 and value.isascii() and value.isdecimal():
        value = int(value)
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError("invalid active capacity number")
    return value


def checked_limits(values):
    if not isinstance(values, dict) or set(values) != set(edit.LIMITS):
        raise ValueError("incomplete active edit limits")
    return {key: checked_uint(value) for key, value in values.items()}


def checked_capacity(value, binding, rules):
    fields = {"version", "phase", "point", "rules", "release", "scales", "limits", "prices", "one_unit_limits"}
    if (not isinstance(value, dict) or set(value) != fields or type(value["version"]) is not int or value["version"] != 1
            or value["phase"] != "next" or value["point"] != binding["point"]
            or value["release"] != binding["release"] or value["rules"] != rules):
        raise ValueError("capacity is missing or belongs to a different point, rules or release")
    limits = checked_limits(value["limits"])
    prices = value["prices"]
    if not isinstance(prices, dict) or set(prices) != PRICE_FIELDS:
        raise ValueError("incomplete active pricing and resource terms")
    prices = {key: checked_uint(n) if key not in BOOLEAN_FIELDS else n for key, n in prices.items()}
    if any(type(prices[key]) is not bool for key in BOOLEAN_FIELDS):
        raise ValueError("invalid delivery or bond terms")
    if prices["policy"] not in (0, 2, 3) or prices["start"] != int(binding["point"]["height"]) + 1:
        raise ValueError("unsupported scoring policy or inconsistent prospective start")
    if not prices["growth_cells"] or not prices["growth_cells_per_tick"]:
        raise ValueError("missing active growth rate")
    axes = {"score", "data", "positions", "registration"}
    if not isinstance(value["scales"], dict) or set(value["scales"]) != axes:
        raise ValueError("incomplete next start multipliers")
    scales, scaled = {}, {}
    uint128 = (1 << 128) - 1
    for key, terms in value["scales"].items():
        if not isinstance(terms, dict) or set(terms) != {"coefficient", "exponent"}:
            raise ValueError("missing next start coefficient or exponent")
        coefficient = checked_uint(terms["coefficient"])
        exponent = checked_uint(terms["exponent"], U64_MAX)
        if not coefficient:
            raise ValueError("zero next start coefficient")
        scales[key] = {"coefficient": coefficient, "exponent": exponent}
        scaled[key] = min(uint128, coefficient << min(exponent, 128))
    data_unit = scales["data"]["coefficient"]
    data_exponent = scales["data"]["exponent"]
    value_limit = min(uint128, (data_unit // 4) << min(data_exponent, 128))
    if (data_unit % 4 or limits["payload_bytes"] != scaled["data"] or limits["block_payload_bytes"] > scaled["data"]
            or limits["positions"] > scaled["positions"] or prices["registration_slots"] > scaled["registration"]
            or limits["raw_bytes"] > min(uint128, scaled["positions"] * 8 * CHUNK)
            or limits["values"] != value_limit or prices["forward_limit"] < scaled["score"]
            or prices["regular_work_remaining"] > prices["forward_limit"]
            or prices["regular_work_remaining"] > prices["total_work_remaining"]):
        raise ValueError("inconsistent next start or remainder limits")
    one = value["one_unit_limits"]
    if prices["zero_bond"]:
        one = checked_limits(one)
        if (one["payload_bytes"] != scales["data"]["coefficient"]
                or one["values"] != data_unit // 4 or one["block_payload_bytes"] > one["payload_bytes"]
                or one["positions"] > scales["positions"]["coefficient"]):
            raise ValueError("inconsistent zero-bond one-unit limits")
    elif one is not None:
        raise ValueError("unexpected zero-bond limits")
    return value | {"limits": limits, "prices": prices, "scales": scales, "one_unit_limits": one}


def effective_limits(limits, capacity=None):
    if capacity and capacity["prices"]["zero_bond"]:
        return {key: min(n, capacity["one_unit_limits"][key]) for key, n in limits.items()}
    return limits


def packed_axis(config, name):
    if name == "mtp.eh_proj.weight":
        return 1, 2, config.mtp.h, 0
    prefix, _, suffix = name.partition(".self_attn.")
    if not suffix:
        owner, _, suffix = name.rpartition(".")
        if suffix in ("hc_attn_fn", "hc_ffn_fn") and owner.startswith("layers."):
            return 1, 4, config.layers[int(owner.split(".")[1])].h, 0
        return None
    block = config.mtp if prefix == "mtp" else config.layers[int(prefix.split(".")[1])]
    shape = block.shape
    if block.kind == "linear":
        if suffix in ("q_proj.weight", "k_proj.weight", "v_proj.weight", "f_b_proj.weight",
                      "g_b_proj.weight", "q_conv1d.weight", "k_conv1d.weight", "v_conv1d.weight", "dt_bias"):
            return 0, shape["b"], shape["c"], 0
        if suffix == "o_proj.weight":
            return 1, shape["b"], shape["c"], 0
    elif suffix == "q_b_proj.weight":
        return 0, shape["a"], shape["u"], 0
    elif suffix == "kv_b_proj.weight":
        return 0, shape["a"], shape["u"], shape["w"]
    elif suffix == "o_proj.weight":
        return 1, shape["a"], shape["w"], 0
    elif suffix == "indexer.wq_b.weight":
        return 0, shape["j"], shape["i"], 0
    return None


def router_slots(config, name):
    if name.endswith((".mlp.gate.weight", ".mlp.gate.e_score_correction_bias")):
        owner = name.split(".mlp.")[0]
        block = config.mtp if owner == "mtp" else config.layers[int(owner.split(".")[1])]
        return [slot for slot, _ in block.ff["slots"]]
    return None


def packed_shape(shape, packed):
    if packed is None:
        return shape
    axis, segments, first, second = packed
    if len(shape) == 3 and shape[1] == 1:
        shape = [shape[0], shape[2]]
    return [*shape[:axis], segments, first + second, *shape[axis + 1:]]


def structural_identity(old, new, old_shape, new_shape, old_packed, new_packed, *, tiled):
    if old_shape == new_shape:
        return math.prod(old_shape)
    if tiled:
        return math.prod(old_shape)
    if old is not None and len(old) != len(new):
        prefix = next((i for i, (a, b) in enumerate(zip(old, new)) if a != b), min(len(old), len(new)))
        width = math.prod(old_shape[1:])
        if old_shape[1:] != new_shape[1:]:
            prefix = min(prefix, 1)
        return prefix * width
    a, b = packed_shape(old_shape, old_packed), packed_shape(new_shape, new_packed)
    stride = 1
    for i, (x, y) in enumerate(zip(reversed(a), reversed(b), strict=True)):
        if i == 1 and old_packed and new_packed and old_packed[3] and old_packed[2] != new_packed[2]:
            return stride * old_packed[2]
        stride *= x
        if x != y:
            break
    return stride


def chunks(cells):
    return (cells + CHUNK - 1) // CHUNK


def region_chunks(name, shape, axes, tiled):
    if tiled and name in VOCABULARY:
        rows, cols = axes
        bands = shape[0] // 256
        for col in range(cols[0] // 256, (cols[1] - 1) // 256 + 1):
            for row in range(rows[0] // 256, (rows[1] - 1) // 256 + 1):
                yield col * bands + row
        return
    axis, stride = len(shape) - 1, 1
    while axis and axes[axis] == (0, shape[axis]):
        stride *= shape[axis]
        axis -= 1
    lo, hi = axes[axis]
    end = 0
    for prefix in itertools.product(*(range(a, b) for a, b in axes[:axis])):
        start = 0
        for position, width in zip(prefix, shape):
            start = start * width + position
        start = (start * shape[axis] + lo) * stride
        first = max(end, start // CHUNK)
        end = chunks(start + (hi - lo) * stride)
        yield from range(first, end)


def check_destinations(destinations, check):
    for regions in destinations.values():
        active = []
        for region in sorted(regions, key=lambda dst: dst.axes[0][0]):
            check()
            lo = region.axes[0][0]
            active = [other for other in active if other.axes[0][1] > lo]
            if any(all(a < d and c < b for (a, b), (c, d) in zip(region.axes, other.axes, strict=True))
                   for other in active):
                raise ValueError("intersecting edit destinations")
            active.append(region)


class Footprint:
    """02 configuration, implicit positions and explicit regions on the post-structure layout."""

    def __init__(self, parent, post, structure, limits, check=lambda: None):
        self.post = post
        self.limits = limits
        self.check = check
        before, after = dict(parent.table()), dict(post.table())
        a, b = parent.config, post.config
        self.before = {name: math.prod(shape) for name, shape in before.items()}
        self.after = {name: math.prod(shape) for name, shape in after.items()}
        self.tiled = not b.tiny
        self.implicit = {}
        self.structural_cells = 0
        self.config = int(a.H != b.H) + int(a.mtp.to_json() != b.mtp.to_json())
        self.config += sum(x != y for x, y in itertools.zip_longest(
            (layer.to_json() for layer in a.layers), (layer.to_json() for layer in b.layers)))
        self.implicit_raw = 0
        self.implicit_count = self.config
        if not structure:
            return
        identity = 0
        for name in sorted(before.keys() | after.keys()):
            check()
            old, new = before.get(name), after.get(name)
            old_slots, new_slots = router_slots(a, name) if old else None, router_slots(b, name) if new else None
            pa, pb = packed_axis(a, name) if old else None, packed_axis(b, name) if new else None
            tiled = self.tiled and name in VOCABULARY
            old_cells, new_cells = self.before.get(name, 0), self.after.get(name, 0)
            if old and new:
                identity += structural_identity(old_slots, new_slots, old, new, pa, pb, tiled=tiled)
            if old != new or pa != pb or old_slots != new_slots:
                start = chunks(old_cells) if tiled else 0
                end = chunks(max(old_cells, new_cells))
                self.implicit[name] = range(start, end)
                self.implicit_count += end - start
                self.implicit_raw += 4 * (max(0, old_cells - start * CHUNK) + max(0, new_cells - start * CHUNK))
        self.structural_cells = sum(self.before.values()) + sum(self.after.values()) - 2 * identity
        if (self.structural_cells > limits["structural_cells"] or self.implicit_count > limits["positions"]
                or self.implicit_raw > limits["raw_bytes"]):
            raise Capacity("the full structure exceeds its cell, position or raw byte allowance")

    def ordinary(self, operations):
        positions, raw = self.implicit_count, self.implicit_raw
        seen, destinations = set(), {}
        table = self.post.table()
        for op in operations:
            self.check()
            if op["op"] in edit.STRUCTURAL:
                continue
            regions = [(True, op["dst"]), (False, op["src"])] if op["op"] == "copy" else [(True, op["region"])]
            for write, region in regions:
                name = applying.resolve(self.post, region, table=table)
                shape = table[region.tensor_id][1]
                if write:
                    destinations.setdefault((name, region.slot), []).append(region)
                for index in region_chunks(name, shape, region.axes, self.tiled):
                    key = (write, name, index)
                    if key in seen or write and index in self.implicit.get(name, ()):
                        continue
                    seen.add(key)
                    positions += 1
                    end = self.after[name] - index * CHUNK
                    length = min(CHUNK, end)
                    if write:
                        length += max(0, min(CHUNK, self.before.get(name, 0) - index * CHUNK))
                    raw += 4 * length
                    if positions > self.limits["positions"] or raw > self.limits["raw_bytes"]:
                        raise Capacity("the edit exceeds the active position or raw byte allowance")
        check_destinations(destinations, self.check)
        return {"positions": positions, "raw_bytes": raw, "structural_cells": self.structural_cells}


def endpoint(config, policy):
    """03 endpoint prices for the legacy and policy 3 schedules."""
    table = layout.tensor_table(config)
    sizes = {name: math.prod(shape) for name, shape in table}
    manifest = (4 + len(edit.varint(config.N)) + len(edit.varint(len(table))) + (0 if config.tiny else 4))
    for block in [*config.layers, config.mtp]:
        slots = len(block.ff.get("slots", []))
        manifest += 5 + len(edit.varint(slots)) + 5 * slots
        if not config.tiny:
            manifest += 12 if block.kind == "linear" else 32
    for name, shape in table:
        n = chunks(sizes[name])
        manifest += len(edit.text(name)) + 1 + 4 * len(shape) + len(edit.varint(n)) + 32 * n
    active = config.V * config.H + 2 * config.H
    recurrent = padding = pool = attended = 0
    for i, layer in enumerate(config.layers):
        prefix = f"layers.{i}."
        active += sum(n for name, n in sizes.items() if name.startswith(prefix)
                      and ".mlp.experts." not in name)
        if layer.ff["type"] == "moe":
            active += 3 * layout.SELECTED * layer.h * layer.ff["width"]
        h = layer.shape
        padding += 194 * (config.H - layer.h)
        if layer.kind == "linear":
            recurrent += 4 * h["b"] * h["c"] ** 2
        else:
            pool += h["j"] * (h["i"] + 2) + 16
            attended += h["a"] * (h["u"] + h["w"] + 16)
    constant = active + 64 * config.V + 65536 * config.N + recurrent + padding
    load = sum(sizes.values()) * 16384 + manifest * 4096

    def pool_sum(n):
        q, r = divmod(n, 4)
        return 2 * q * (q - 1) + (r + 1) * q

    def prefix(n):
        q, r = divmod(n, 4)
        p = pool_sum(n)
        capped = pool_sum(min(n, 2048)) + 512 * max(0, n - 2048)
        return n * constant + pool * p + attended * (4 * capped + 6 * q + r * (r + 1) // 2)

    def generate(n):
        base = prefix(n)
        return base + 64 * (prefix(n + 64) - base)

    job = generate(256) + 2 * 134217728
    stored = load + 940 * prefix(160) + 60 * prefix(2048) + 512 * prefix(256)
    stored += 28 * generate(256) + 4 * generate(8192)
    if policy == 3:
        panel = load + 932 * prefix(160) + 68 * prefix(2048) + 8 * job
    else:
        panel = stored + (8 * job if policy == 2 else 0)
    return panel, stored + (8 * job if policy >= 2 else 0), job if policy >= 2 else 0, load, load + prefix(32767)


def within(value, limit, label):
    if value > limit:
        raise Capacity(f"{label} needs {value}, allowance {limit}")


def length_prefix(length):
    return len(edit.varint(length))


def content_length(counted):
    for width in range(1, 11):
        length = counted - width
        if length > 0 and length_prefix(length) == width:
            return length
    raise ValueError("invalid counted session authority")


def opening_proof_bytes(prices):
    # The v1 body bound contains one ordinary comparison, the bounded
    # Reveal, and exactly one DelayProof. The same proof is in Pending.
    policy = prices["policy"]
    if policy not in (0, 2, 3):
        raise ValueError("unsupported comparison body")
    rows = 70984 if policy == 0 else 84672
    options = 2 if policy == 0 else 4
    framing = 2 + 2 + options + (6 * 32 + 3 * 8 + 1) + (3 * 8 + 32) + 2
    delay = prices["body_bytes"] - framing - rows - prices["signed_reveal_bytes"]
    segments = (delay - 3) // 32
    if not 1 <= segments <= 1024 or delay != 2 + length_prefix(segments) + 32 * segments:
        raise ValueError("the checked body bound has no valid DelayProof length")
    return 3 * 32 + 3 * 8 + delay


def pending_overhead(prices):
    signed = prices["signed_reveal_bytes"]
    return 3 + length_prefix(signed) + signed + opening_proof_bytes(prices)


def relay_payload_limit(prices):
    if prices["producer_direct"]:
        return U64_MAX
    left = prices["pending_bytes"] - pending_overhead(prices)
    cap = min(U64_MAX, max(0, left - 1))
    while cap and cap + length_prefix(cap) > left:
        cap -= 1
    return cap


class Pricing:
    """Price a sole prospective edit with the checked remaining allowances."""

    def __init__(self, parent, post, structure, limits, height, capacity=None, *, check=lambda: None,
                 check_access=lambda ops: None):
        self.terms = capacity["prices"] if capacity else None
        self.live = effective_limits(limits, capacity)
        if self.terms:
            delivery = relay_payload_limit(self.terms)
            self.live = self.live | {"block_payload_bytes": min(self.live["block_payload_bytes"], delivery)}
        self.footprint = Footprint(parent, post, structure, self.live, check)
        self.height = height
        self.check = check
        self.check_access = check_access
        self.structure = structure
        old, new = sum(self.footprint.before.values()), sum(self.footprint.after.values())
        rate = self.terms or {"growth_cells": growth.GROWTH_CELLS, "growth_cells_per_tick": growth.GROWTH_CELLS_PER_TICK}
        self.growth_charge = growth.growth_charge(old, new, rate["growth_cells"], rate["growth_cells_per_tick"])
        self.endpoints = None
        self.forward = 0
        if self.terms:
            policy = self.terms["policy"]
            base = endpoint(parent.config, policy)
            child = endpoint(post.config, policy) if structure else base
            self.endpoints = base, child
            p = self.terms
            scale = capacity["scales"]["score"]
            score_term = min((1 << 128) - 1, scale["coefficient"] << min(scale["exponent"], 128))
            _, panel, job, _, _ = base
            keep = 2 * panel + 4 * job + POSITION_WORK + p["historical_service"]
            if p["forward_limit"] != max(score_term, keep, p["promised_work"], 3 * p["historical_job"]):
                raise ValueError("the active score envelope differs from the checked endpoint and reserves")
            if structure:
                limit = p["forward_limit"]
                if p["zero_bond"]:
                    limit = min(limit, max(scale["coefficient"], keep, p["promised_work"], 3 * p["historical_job"]))
                _, panel, job, load, service = child
                self.forward = max(2 * panel + 4 * job + POSITION_WORK + max(service, p["historical_service"]),
                                   3 * max(load + job, p["historical_job"]))
                within(self.forward, limit, "forward scoring work")

    def measure(self, kind, ops, recipe, *, rebase=False):
        self.check_access(ops)
        usage, tail = edit.measure_payload(kind, ops, recipe, rebase, self.live, check=self.check)
        declaration, uses = edit.declaration(ops, self.height, rebase)
        within(uses, min(self.live["uses"], self.live["declared_uses"]), "declared Uses")
        within(len(declaration), self.live["declaration_bytes"], "declaration bytes")
        footprint = self.footprint.ordinary(ops)
        length = usage["payload_bytes"]
        result = usage | footprint | {"uses": uses, "declaration_bytes": len(declaration),
                                     "growth_charge": self.growth_charge, "size_credit": 0,
                                     "protected_bytes": length + 40}
        if self.terms:
            result.update(self.admission(result))
        return result, declaration, tail

    def admission(self, result):
        p = self.terms
        length, declaration = result["payload_bytes"], result["declaration_bytes"]
        header, body = p["header_bytes"], p["body_bytes"]
        within(1, p["slots"], "landing slots")
        within(1, p["registration_slots"], "registration slots")
        registration = declaration + p["registration_overhead_bytes"]
        commit = declaration + p["commit_overhead_bytes"]
        within(registration, p["registration_bytes"], "registration bytes")
        within(commit, p["commit_bytes"], "signed record bytes")
        signed = p["signed_reveal_bytes"]
        within(content_length(signed - 230), p["authority_bytes"], "authority bytes")
        within(signed, p["reveal_bytes"], "reveal bytes")
        within(header, p["header_limit"], "header bytes")
        within(body, p["body_limit"], "body bytes")
        within(p["coverage_bytes"], p["coverage_limit"], "coverage bytes")
        within(header + body + length, p["block_limit"], "block bytes")
        package = body + p["package_overhead_bytes"] + length
        within(package, U64_MAX, "package bytes")
        within(result["protected_bytes"], U64_MAX, "protected payload bytes")
        pending = pending_overhead(p) + length_prefix(length) + length
        if not p["producer_direct"]:
            within(pending, p["pending_bytes"], "pending opening bytes")
            within(commit, p["pending_commit_bytes"], "pending commit bytes")
            within(3 + length_prefix(commit) + commit, p["pending_bytes"], "pending commit frame")
        base, child = self.endpoints
        regular = base[0] + child[0] + child[2] * p["uncovered_tests"] + POSITION_WORK * result["positions"]
        total = regular + p["auxiliary_work"]
        within(regular, p["regular_work_remaining"], "regular scoring work")
        within(total, p["total_work_remaining"], "total scoring work")
        if p["zero_bond"]:
            within(regular, p["unbonded_work"], "zero-bond comparison work")
        burn = 0
        if p["start"] > p["free_start"] and p["trial"] < p["free_trial"]:
            burn = p["base_burn"] + p["use_burn"] * result["uses"] + p["growth_burn"] * bool(self.structure)
        within(burn, p["fee_remaining"], "registration burn")
        within(burn + p["pledge"], min(p["spend_remaining"], p["funds_available"]), "burn and pledge")
        return {"regular_work": regular, "total_work": total, "forward_work": self.forward, "burn": burn,
                "pledge": p["pledge"], "package_bytes": package, "pending_bytes": pending,
                "registration_bytes": registration, "commit_bytes": commit,
                "direct_delivery": p["producer_direct"], "gain_demand": p["gain_demand"],
                "payload_parts": (length + (1 << 20) - 1) // (1 << 20),
                "author_award_if_sole_accepted": p["author_award_if_sole_accepted"]}


def storage_available(directory, capacity):
    available = shutil.disk_usage(os.path.realpath(directory)).free
    if capacity is not None:
        available = min(available, capacity["prices"]["storage_remaining"])
    return available
