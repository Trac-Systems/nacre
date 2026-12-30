"""04. Anchor-relative declarations, structural transforms and atomic fp32 edits."""
from dataclasses import dataclass, field, replace
from bisect import bisect_left
from collections.abc import Sequence
from contextlib import ExitStack
from math import prod
from struct import iter_unpack, unpack_from
from weakref import finalize
from blake3 import blake3

from .capacity import PanelPrice, keep
from .model import C, EMBED, HEAD, LEGACY_AXIS_MAX, MAX_U32, MAX_U64, MAX_U128, Model, Region, _PartsReader
from .nbe import H, Reader, V1, V2, Z, blob, option, require, seq, string, u8, u16, u32, u64, varint
from .scorer import Work, effective_changes, weight

RELEASE, ALLOCATE, WIDEN, ADD_LAYER, ENABLE, CLEAR, GROW = range(7)
CHANGE_OPS = (3, 4, 5, 6, 7, 8, 9)
PRESERVING = (ALLOCATE, WIDEN, ADD_LAYER, GROW)
CELLS, VALUES, PRODUCTS = 1 << 26, 1 << 24, 1 << 27
EDIT_SELECTOR = 7
PAYLOAD_UNIT, PRODUCT_UNIT, POSITION_UNIT, SCORE_UNIT = 1 << 32, 1 << 32, 32768, 720000000000000
FIELD_PAIR_BYTES = 2 * 4 * C
DATA_UNITS = dict(payload=PAYLOAD_UNIT, cells=1 << 30, rank=64, products=PRODUCT_UNIT, structural=1 << 31)
REGISTRATION_UNITS = dict(operations=65536, uses=131072, declaration=1 << 23)
LEGACY = dict(payload=1 << 26, operations=256, uses=512, declaration=131072,
              cells=CELLS, values=VALUES, rank=64, products=PRODUCTS,
              structural=1 << 29, positions=4096, raw=1 << 32, work=720000000000000)


@dataclass(frozen=True)
class Capacity:
    """Effective base-two exponents. At registration supply the frozen anchor exponents."""

    score: int = 0
    data: int = 0
    positions: int = 0
    registration: int = 0

    def __post_init__(self):
        require(all(isinstance(x, int) and 0 <= x <= MAX_U64 for x in
                    (self.score, self.data, self.positions, self.registration)), "capacity exponent")


def _scaled(unit, exponent):
    # Clamp only comparison limits and never shift by an exponent taken directly from history.
    return MAX_U128 if exponent >= (MAX_U128 // unit).bit_length() else unit << exponent


def _limits(version, exponent, capacity=None):
    require(capacity is None or exponent == 0, "ambiguous capacity")
    capacity = capacity if capacity is not None else Capacity(exponent, exponent, exponent, exponent)
    if version == V1:
        return LEGACY
    require(version == V2, "edit version")
    limits = {name: _scaled(unit, capacity.data) for name, unit in DATA_UNITS.items()}
    limits.update((name, _scaled(unit, capacity.registration)) for name, unit in REGISTRATION_UNITS.items())
    # Divide the mathematical payload limit before clamping to u128.
    limits.update(values=_scaled(PAYLOAD_UNIT // 4, capacity.data), positions=_scaled(POSITION_UNIT, capacity.positions),
                  raw=_scaled(FIELD_PAIR_BYTES * POSITION_UNIT, capacity.positions),
                  work=_scaled(SCORE_UNIT, capacity.score))
    return limits


def credit(minimum, size, cells_per_tick=1281):
    require(all(type(x) is int and 0 <= x <= MAX_U128 for x in (minimum, size)), "size range")
    require(type(cells_per_tick) is int and 1 <= cells_per_tick <= 2**32, "cells per tick")
    low = min(size, minimum)
    amount = (minimum - low) // cells_per_tick
    require(amount <= MAX_U64, "prune credit")
    return amount, low


GROWTH_CELLS = 549913472
GROWTH_CELLS_PER_TICK = 5124


def icbrt(value):
    """The floor of the cube root of a nonnegative integer."""
    require(type(value) is int and value >= 0, "cube root input")
    low, high = 0, 1
    while high ** 3 <= value:
        high *= 2
    while high - low > 1:
        mid = (low + high) // 2
        low, high = (mid, high) if mid ** 3 <= value else (low, mid)
    return low


def growth_charge(before, after, growth_cells=GROWTH_CELLS, growth_cells_per_tick=GROWTH_CELLS_PER_TICK):
    """04 growth charge K in gain ticks for added = S' - min(S, S') cells, with m = max(S, GrowthCells):

    A1 = ceil(added * GrowthCells / m), R = icbrt(floor(2^90 * GrowthCells / m)) and
    K = ceil(A1 * R / (2^30 * GrowthCellsPerTick)). At and below GrowthCells, R = 2^30."""
    require(all(type(x) is int and 0 <= x <= MAX_U128 for x in (before, after)), "size range")
    require(type(growth_cells) is int and 0 < growth_cells < 2**32, "growth cells")
    require(type(growth_cells_per_tick) is int and 0 < growth_cells_per_tick <= 2**32, "growth cells per tick")
    added = after - min(before, after)
    scale = max(before, growth_cells)
    relative = -(-(added * growth_cells) // scale)
    rate = icbrt((growth_cells << 90) // scale)
    require(added * growth_cells <= MAX_U128 and relative * rate <= MAX_U128, "growth charge")
    charge = -(-(relative * rate) // (growth_cells_per_tick << 30))
    require(charge <= MAX_U64, "growth charge")
    return charge


def prune_gain(before, after, minimum, quality, cells_per_tick=1281, growth=(GROWTH_CELLS, GROWTH_CELLS_PER_TICK)):
    """Return paid gain G = D + C - K, size credit and next minimum for a quality-eligible edit.

    growth is (GrowthCells, GrowthCellsPerTick), or None for rules without the
    two 04 growth rows (no charge). D + C must exceed K, compared before the
    subtraction."""
    amount, low = credit(minimum, after, cells_per_tick)
    require(type(before) is int and 0 <= before <= MAX_U128
            and type(quality) is int and 0 <= quality < 2**63
            and (quality > 0 or (after < before and amount > 0)), "quality gain")
    charge = 0 if growth is None else growth_charge(before, after, *growth)
    require(quality + amount > charge, "the gain does not pay for the added size")
    gain = quality + amount - charge
    require(gain <= MAX_U64, "gross gain")
    return gain, amount, low


def check_prediction(expected, position, parent):
    require(expected is None or (position == 0 and expected == parent), "stale predicted parent")


def repair_minimum(before, after, minimum, claim, stats, *, repair_only, predicted, bounty, signals, episode):
    """Apply the standalone acceptance predicates to a fully measured pair."""
    check_prediction(predicted, 0, before.id)
    require(repair_only and predicted is not None and bounty is None and signals == 0, "repair authorization")
    require(episode is not None and after.id != before.id, "repair baseline")
    require(after.size <= before.size, "a standalone repair may not grow the model")
    require(stats["guards_pass"] and stats["D"] >= 0, "repair quality")
    require((claim.quality, claim.credit, claim.gain, claim.after) == (stats["D"], 0, 0, after.id),
            "repair claims")
    return min(minimum, after.size)


@dataclass(frozen=True)
class Change:
    tag: int
    layer: int | None = None  # Grow uses None for no owner, -1 for MTP.
    value: int | None = None
    axis: int | None = None

    @classmethod
    def read(cls, r, tag):
        if tag == ADD_LAYER:
            return cls(tag)
        if tag == CLEAR:
            return cls(tag, r.uint(4))
        if tag == GROW:
            axis = r.uint(1)
            layer = r.option(lambda: -1 if r.boolean() else r.uint(4))
            return cls(tag, layer, r.uint(4), axis)
        layer = None if r.boolean() else r.uint(4)
        return cls(tag, layer, r.uint(4))

    def args(self):
        if self.tag == ADD_LAYER:
            return b""
        if self.tag == CLEAR:
            return u32(self.layer)
        if self.tag == GROW:
            ref = None if self.layer is None else u8(1) if self.layer == -1 else u8(0) + u32(self.layer)
            return u8(self.axis) + option(ref) + u32(self.value)
        ref = u8(1) if self.layer is None else u8(0)+u32(self.layer)
        return ref + u32(self.value)

    def structure(self, height):
        return u8(self.tag) + self.args() + u64(height)

    def operation(self):
        return u8(CHANGE_OPS[self.tag]) + (u8(1) if self.tag == RELEASE else b"") + self.args()

    @property
    def scope(self):
        if self.tag == ADD_LAYER or (self.tag == GROW and self.axis == 0):
            return ""
        return "mtp." if self.layer in (None, -1) else f"layers.{self.layer}."

    def transform(self, p, version=V2):
        require(self.tag in range(7), "change tag")
        wide = version == V2 and not p.legacy_manifest
        if self.tag == GROW:
            require(p.format == V2, "Grow requires format 2")
            if not wide:
                _legacy_growth(self, p)
            return p.grow(self.axis, self.layer, self.value)
        blocks = list(p.configs)
        if self.tag == ADD_LAYER:
            require(p.n < (MAX_U32 if wide else 4096), "layer count")
            cfg = p.initial_moe(p.n, appended=True) if p.format == V2 else p.initial_moe()
            blocks.insert(p.n, replace(cfg, bypass=True))
            result = p.reconfigure(blocks)
            if p.format == V2:
                result.validate_block(p.n, blocks[p.n])
            return result
        require(self.layer is None or 0 <= self.layer < p.n, "unknown layer")
        index = -1 if self.layer is None else self.layer
        cfg, v = blocks[index], self.value
        if self.tag == CLEAR:
            require(index >= 0 and cfg.bypass, "not bypassed")
            cfg = replace(cfg, bypass=False)
        elif self.tag == WIDEN:
            require(cfg.width < v <= (MAX_U32 if wide else 1048576) and (v-cfg.width) % 16 == 0, "width")
            cfg = replace(cfg, width=v)
        else:
            slots = dict(cfg.slots)
            require(slots, "dense layer")
            if self.tag == ALLOCATE:
                require(0 <= v <= MAX_U32 and v not in slots
                        and len(slots) < (MAX_U32 if wide else 65536), "allocation")
                slots[v] = False
            elif self.tag == RELEASE:
                require(v in slots, "unallocated")
                del slots[v]
                require(sum(slots.values()) >= 8, "enabled minimum")
            else:
                require(self.tag == ENABLE and v in slots and not slots[v], "enable")
                slots[v] = True
            cfg = replace(cfg, slots=tuple(sorted(slots.items())))
        blocks[index] = cfg
        return p.reconfigure(blocks)


def _legacy_growth(change, p):
    axis, layer = change.axis, change.layer
    require(axis in range(len(LEGACY_AXIS_MAX)) and change.value <= LEGACY_AXIS_MAX[axis], "legacy growth size")
    if axis == 0:
        require(change.value == p.h + 256, "global growth")
    if axis == 1:
        require(isinstance(layer, int) and -1 <= layer < p.n
                and change.value == p.configs[layer].h + 256, "local h growth")


def _check_sequence(changes, version):
    if not changes:
        return
    if version == V1:
        require(len(changes) == 1, "structure first")
    if changes[0].tag == RELEASE:
        require(all(c.tag == RELEASE for c in changes), "release sequence")
        return
    activation = False
    for change in changes:
        if change.tag in (ENABLE, CLEAR):
            activation = True
        else:
            require(change.tag in PRESERVING and not activation, "structural sequence")


def _check_rebase(rebase, version, changes, operations, selector):
    require(not rebase or (version == V2 and operations and all(op.tag in (0, 1) for op in operations)
                           and (not changes or (selector != 4 and all(c.tag in PRESERVING for c in changes)))),
            "rebase operation")


def _check_selector(version, selector):
    supported = (4, 5, EDIT_SELECTOR) if version == V2 else (1, 2, 3)
    require(selector is None or selector in supported, "edit selector")


@dataclass(frozen=True)
class Locks:
    profile: object
    changes: tuple
    uses: tuple  # mode, Region in the effective anchor layout
    rebase: bool = False
    version: bytes = V2

    @property
    def change(self):
        return self.changes[0] if self.changes else None

    def __len__(self):
        return len(self.uses)

    def __iter__(self):
        return (reg for _, reg in self.uses)

    def conflicts(self, other):
        def scopes(lock):
            if lock.version == V1:
                return {"" if c.tag in (WIDEN, ADD_LAYER, GROW) else c.scope for c in lock.changes}
            return {c.scope for c in lock.changes}

        a_scope, b_scope = scopes(self), scopes(other)
        if (V1 in (self.version, other.version) and a_scope and b_scope or "" in a_scope and b_scope
                or "" in b_scope and a_scope or a_scope & b_scope):
            return True
        for implicit, explicit in ((a_scope, other), (b_scope, self)):
            if implicit and any("" in implicit or _owner(explicit.profile.layout[r.tensor].name) in implicit
                                for r in explicit):
                return True
        by_name = {}
        for mode, reg in other.uses:
            name = other.profile.layout[reg.tensor].name
            by_name.setdefault(name, []).append((mode, reg))
        for write, reg in self.uses:
            name = self.profile.layout[reg.tensor].name
            for other_write, other_reg in by_name.get(name, ()):
                if (write or other_write) and reg.intersects(replace(other_reg, tensor=reg.tensor)):
                    return True
        return False

    def bind(self, reg, live):
        """Map by logical owner. A disjoint structural winner may have shifted ordinals."""
        tensor = reg.resolve(self.profile)
        require(tensor.name in live.ordinals, "stale owner")
        current = replace(reg, tensor=live.ordinals[tensor.name])
        require(current.resolve(live) == tensor, "stale dimensions")
        require(reg.slot_row(self.profile, tensor) == current.slot_row(live, tensor), "stale slot row")
        return current


def _owner(name):
    if name.startswith("mtp."):
        return "mtp."
    if name.startswith("layers."):
        return ".".join(name.split(".", 2)[:2]) + "."
    return ""


def _structure(r, version, limits):
    r.version(version)
    if version == V1:
        if not r.boolean():
            return False, None, ()
        change = Change.read(r, r.tag(range(7)))
        return False, r.uint(8), (change,)
    rebase, height = r.boolean(), r.uint(8)
    return rebase, height, tuple(Change.read(r, r.tag(range(7))) for _ in range(r.count(limits["operations"])))


def declaration_info(data, *, capacity_exponent=0, capacity=None):
    version = data[:2]
    limits = _limits(version, capacity_exponent, capacity)
    r = Reader(data, min(MAX_U64, limits["declaration"]))
    _, _, changes = _structure(r, version, limits)
    return r.count(limits["uses"], 27 if version == V2 else 23), bool(changes)


def read_declaration(r, *, capacity_exponent=0, capacity=None, expected_version=None):
    """Frame ineligible registrations without applying shape or dependency checks."""
    start = r.pos
    version = r.data[start:start+2]
    require(expected_version is None or version == expected_version, "declaration version")
    limits = _limits(version, capacity_exponent, capacity)
    _structure(r, version, limits)
    previous = None
    for _ in range(r.count(limits["uses"], 27 if version == V2 else 23)):
        offset = r.pos
        if version == V2:
            r.uint(1)
        else:
            r.tag((0, 1))
        Region.read(r, version)
        r.take(8)
        raw = r.data[offset:r.pos]
        require((previous is None or previous < raw) and r.pos - start <= limits["declaration"],
                "declaration size or order")
        previous = raw
    require(r.pos - start <= limits["declaration"])
    return r.data[start:r.pos]


@dataclass(frozen=True)
class _PackedAxis:
    """The old and new segment widths of one repeated head or stream."""

    before: tuple
    after: tuple
    heads: int

    def address(self, coord):
        head, offset = divmod(coord, sum(self.before))
        target = head * sum(self.after)
        for a, b in zip(self.before, self.after, strict=True):
            if offset < a:
                return target + offset
            offset -= a
            target += b
        raise ValueError("packed coordinate")

    def fixed(self):
        if self.before == self.after:
            return self.heads * sum(self.before)
        # A wider head shifts every subsequent head. Within the first one,
        # the first widened segment keeps its own old prefix in place.
        count = 0
        for a, b in zip(self.before, self.after, strict=True):
            count += a
            if a != b:
                break
        return count

    def spans(self, start, stop):
        if self.before == self.after:
            yield start, stop
            return
        width = sum(self.before)
        for head in range(start // width, (stop - 1) // width + 1):
            old, new = head * width, head * sum(self.after)
            for a, b in zip(self.before, self.after, strict=True):
                lo, hi = max(start, old), min(stop, old + a)
                if lo < hi:
                    yield new + lo - old, new + hi - old
                old += a
                new += b


@dataclass(frozen=True)
class _RouterAxis:
    before: tuple
    after: tuple

    def address(self, coord):
        slot = self.before[coord][0]
        row = bisect_left(self.after, (slot,))
        return row if row < len(self.after) and self.after[row][0] == slot else None

    def fixed(self):
        return sum(a[0] == b[0] for a, b in zip(self.before, self.after))

    def spans(self, start, stop):
        for row in range(start, stop):
            mapped = self.address(row)
            if mapped is not None:
                yield mapped, mapped + 1


def _coordinate_map(old, new, tensor):
    """Map old coordinates directly to the final packed extents."""
    axes = [None] * len(tensor.shape)
    name = tensor.name
    owner = _owner(name)
    if not owner:
        return axes
    layer = -1 if owner == "mtp." else int(owner.split(".")[1])
    before, after = old.configs[layer], new.configs[layer]
    if ".mlp.gate." in name and before.slots != after.slots:
        axes[0] = _RouterAxis(before.slots, after.slots)
    if old.format == V2 and (packed := old.packed_axis(name)):
        dimension, count, before = packed
        _, _, after = new.packed_axis(name)
        axes[dimension] = _PackedAxis(before, after, count)
    return axes


def _same_addresses(tensor, target, axes):
    fixed = [n if axis is None else axis.fixed() for n, axis in zip(tensor.shape, axes, strict=True)]
    if tensor.tiled or tensor.shape[1:] == target.shape[1:]:
        return prod(fixed)
    # Only rank-two linear tensors can gain a different row stride.
    # Growth never shifts a surviving coordinate left, so only row zero
    # can retain offsets. Releases compact router rows at the old width.
    return fixed[1] if axes[0] is None or axes[0].address(0) == 0 else 0


def _neutral_dependencies(anchor, locks, intervening):
    """Intersect explicit Uses with the coordinate image of authenticated cross-height writes."""
    by_name = {}
    for _, dst in locks.uses:
        by_name.setdefault(dst.resolve(locks.profile).name, []).append(dst.axes)
    for prior in intervening:
        p = prior.profile
        require((p.definition_key, p.format, p.tag, p.h, p.configs)
                == (anchor.definition_key, anchor.format, anchor.tag, anchor.h, anchor.configs), "stale layout")
        for mode, region in prior.uses:
            if not mode:
                continue
            tensor = region.resolve(p)
            targets = by_name.get(tensor.name, ())
            if not targets:
                continue
            axes = _coordinate_map(anchor, locks.profile, tensor)
            for target in targets:
                # The image is a Cartesian product of mapped spans, so test each axis independently.
                for (start, stop), (lo, hi), mapping in zip(region.axes, target, axes, strict=True):
                    spans = ((start, stop),) if mapping is None else mapping.spans(start, stop)
                    if not any(a < hi and lo < b for a, b in spans):
                        break
                else:
                    raise ValueError("stale dependency")


def _changed_tensors(old, new):
    for name in old.ordinals.keys() | new.ordinals.keys():
        a = old.layout[old.ordinals[name]] if name in old.ordinals else None
        b = new.layout[new.ordinals[name]] if name in new.ordinals else None
        if a != b:
            yield name, a, b


def _charges(old, locks, caps, limits):
    cap = _cap(caps, limits, "positions", locks.version)
    raw_cap = _cap(caps, limits, "raw", locks.version)
    new = locks.profile
    dest, reads = set(), set()
    cfg = int(bool(locks.changes))
    changed = ()
    cells = 0
    if cfg:
        changed = tuple(_changed_tensors(old, new))
        if locks.version == V2:
            cfg = ((old.h != new.h) + abs(old.n - new.n)
                   + sum(a != b for a, b in zip(old.configs[:-1], new.configs[:-1]))
                   + (old.configs[-1] != new.configs[-1]))
        require(abs(new.bounds[0] - old.bounds[0]) <= limits["structural"], "structural cells")

    positions = cfg
    raw = 0
    require(positions <= cap, "positions")
    for name, a, b in changed:
        stop = max(a.count if a else 0, b.count if b else 0)
        # In a global-width Grow the old tile's address, length and contents survive.
        keep = a.count if old.format == new.format == V2 and old.h != new.h and name in (HEAD, EMBED) else 0
        positions += stop - keep
        require(positions <= cap, "positions")
        raw += 4 * (sum(prod(t.shape) for t in (a, b) if t is not None) - 2*keep*C)
        require(raw <= raw_cap, "chunk bytes")
        if a is None:
            cells += prod(b.shape)
        elif b is None:
            cells += prod(a.shape)
        else:
            same = _same_addresses(a, b, _coordinate_map(old, new, a))
            cells += prod(a.shape) + prod(b.shape) - 2 * same
        require(cells <= limits["structural"], "structural cells")
        dest.update((name, j) for j in range(keep, stop))

    def length(p, name, j):
        if name not in p.ordinals:
            return 0
        tensor = p.layout[p.ordinals[name]]
        return 4*tensor.length(j) if j < tensor.count else 0

    for mode, reg in locks.uses:
        t = new.layout[reg.tensor]
        addresses = dest if mode else reads
        for j in reg.chunks(new):
            key = t.name, j
            if key in addresses:
                continue
            addresses.add(key)
            raw += 4*t.length(j) + (length(old, *key) if mode else 0)
            require(len(dest) + len(reads) + cfg <= cap, "positions")
            require(raw <= raw_cap, "chunk bytes")

    d = [dict(tensor=new.ordinals.get(name, old.ordinals.get(name)), name=name, chunk=j,
              old_bytes=length(old, name, j), new_bytes=length(new, name, j)) for name, j in dest]
    d.sort(key=lambda x: (x["tensor"], x["chunk"], x["name"]))
    sources = [dict(tensor=new.ordinals[name], name=name, chunk=j, raw_bytes=length(new, name, j))
               for name, j in sorted(reads)]
    require(raw <= min(MAX_U128, raw_cap), "chunk bytes")
    result = dict(cells=sum(r.cells() for m, r in locks.uses if m), positions=len(d)+len(reads)+cfg,
                  raw_bytes=raw, R=sources, Cfg=cfg, products=0, D=d)
    if cfg:
        result["structural_cells"] = cells
    return result


def _disjoint(destinations):
    by_tensor = {}
    for region in destinations:
        by_tensor.setdefault(region.tensor, []).append(region)
    for regions in by_tensor.values():
        active = []
        for region in sorted(regions, key=lambda r: r.axes[0]):
            active = [other for other in active if other.axes[0][1] > region.axes[0][0]]
            require(not any(region.intersects(other) for other in active), "overlap")
            active.append(region)


def _cap(caps, limits, name, version, attr=None):
    actual = getattr(caps, attr or name, limits[name])
    return min(actual, limits[name]) if version == V2 else actual


def _forward(old, new, caps, historical_jobs, limits, version, *, parent_work=None):
    work = Work(Model(new))
    price = PanelPrice.of(work)
    jobs = max(historical_jobs, default=0)
    if version == V2:
        parent_work = parent_work or Work(Model(old))
        jobs = max(jobs, work.service(32767), parent_work.service(32767))
    budget = getattr(caps, "work", limits["work"])
    if version == V2 and caps is None:
        service = max(parent_work.service(32767), max(historical_jobs, default=0))
        budget = max(budget, keep(PanelPrice.of(parent_work), service))
    shortest = min(t.length(t.count - 1) * 4 for t in new.tensors(routed=False)
                   if len(t.shape) == 1 and ".mlp.gate." not in t.name)
    needed = 76 if version == V2 else 71
    require(keep(price, jobs) <= min(budget, MAX_U128)
            and 2 * shortest <= _cap(caps, limits, "raw", version)
            and _cap(caps, limits, "positions", version) >= 1
            and _cap(caps, limits, "payload", version, "payload_bytes") >= needed
            and _cap(caps, limits, "payload", version, "payload_budget") >= needed
            and getattr(caps, "text_bytes", 4) >= 4
            and getattr(caps, "decay_positions", POSITION_UNIT) >= 1
            and getattr(caps, "decay_raw", FIELD_PAIR_BYTES * POSITION_UNIT) >= 2 * shortest
            and getattr(caps, "decay_payload_bytes", PAYLOAD_UNIT) >= needed, "forward")


def _preflight_transform(profile, changes, caps, historical_jobs, limits, version, *,
                         check_growth=True, forward=None):
    parent = profile
    parent_work = None
    for change in changes:
        profile = change.transform(profile, version)
        if profile.format == V2:
            profile.bounds
        if check_growth and version == V2 and change.tag in PRESERVING:
            if forward is None:
                parent_work = parent_work or Work(Model(parent))
                _forward(parent, profile, caps, historical_jobs, limits, version, parent_work=parent_work)
            else:
                forward(profile)
    return profile


def footprint(data, profile, anchor_height, *, historical_jobs=(), caps=None, edit_selector=None,
              capacity_exponent=0, capacity=None, expected_version=None, check_growth=True):
    """Preflight one declaration at its anchor, without locks or charges from other registrations."""
    version = data[:2]
    require(expected_version is None or version == expected_version, "declaration version")
    limits = _limits(version, capacity_exponent, capacity)
    r = Reader(data, min(MAX_U64, limits["declaration"]))
    rebase, height, changes = _structure(r, version, limits)
    require((version == V1 and not changes) or height == anchor_height, "stale layout")
    _check_selector(version, edit_selector)
    require(version == V2 or edit_selector in (None, 3) or not any(c.tag == GROW for c in changes),
            "Grow selector")
    require(not rebase or not changes or (edit_selector != 4 and all(c.tag in PRESERVING for c in changes)),
            "rebase structure")
    _check_sequence(changes, version)
    new = _preflight_transform(profile, changes, caps, historical_jobs, limits, version, check_growth=check_growth)

    def use():
        mode = r.tag((0, 1))
        require(not rebase or mode, "rebase source")
        reg = Region.read(r, version)
        require(r.uint(8) == anchor_height, "stale height")
        reg.resolve(new)
        require(reg.cells() <= limits["cells"], "cells")
        return mode, reg

    uses = tuple(r.items(use, limits["uses"], 27 if version == V2 else 23, True))
    r.finish()
    destinations = [reg for mode, reg in uses if mode]
    allow_empty = changes and all(c.tag in (RELEASE, ENABLE, CLEAR) for c in changes)
    require(destinations or (allow_empty and not uses), "missing destination")
    require(len(destinations) + len(changes) <= limits["operations"], "operation count")
    require(sum(d.cells() for d in destinations) <= min(MAX_U128, limits["cells"]), "destination cells")
    _disjoint(destinations)
    shapes = {d.lengths for d in destinations}
    require(all(mode or reg.lengths in shapes for mode, reg in uses), "source shape")
    locks = Locks(new, changes, uses, rebase, version)
    charge = _charges(profile, locks, caps, limits)
    if version == V2:
        charge.update(declaration_bytes=len(data), uses=len(uses), structural_cells=charge.get("structural_cells", 0))
    if version == V1 and any(c.tag in PRESERVING for c in changes):
        _forward(profile, new, caps, historical_jobs, limits, version)
    return locks, charge


def check_selected_openings(entries, *, capacity=None, capacity_exponent=0, caps=None):
    """Check selected (Locks, charge) pairs, using realized charges at the live prefix when available."""
    limits = _limits(V2, capacity_exponent, capacity)
    sums = dict(cells="cells", positions="positions", raw_bytes="raw", structural_cells="structural",
                uses="uses", declaration_bytes="declaration", operations="operations",
                products="products", values="values", payload_bytes="payload")
    totals = dict.fromkeys((*sums, "rank", "source_cells"), 0)
    prior = []
    for locks, charge in entries:
        require(locks.version == V2 and not any(locks.conflicts(other) for other in prior), "selected conflict")
        prior.append(locks)
        declared_ops = len(locks.changes) + sum(mode for mode, _ in locks.uses)
        for name, limit in sums.items():
            # A declaration has no factors or payload yet, but it does expose a minimum operation count.
            totals[name] += charge.get(name, declared_ops if name == "operations" else 0)
            cap = _cap(caps, limits, limit, V2, "payload_budget" if limit == "payload" else None)
            require(totals[name] <= cap, "selected " + name)
        source = max((r.cells() for m, r in locks.uses if not m), default=0)
        totals["source_cells"] = max(totals["source_cells"], charge.get("source_cells", source))
        totals["rank"] = max(totals["rank"], charge.get("rank", 0))
        require(totals["source_cells"] <= limits["cells"] and totals["rank"] <= limits["rank"],
                "selected source or rank")
    return totals


def _remap(old, new, change=None, *, preserve=False):
    """Preserve old logical cells and leave every newly allocated byte implicitly +0."""
    fields, maps = {}, {}
    p = old.profile
    for (i, j), data in old.fields.items():
        t = p.layout[i]
        if t.name not in new.ordinals:
            require(not preserve, "missing preserved tensor")
            continue
        index = new.ordinals[t.name]
        target = new.layout[index]
        if target == t or t.column_bands:
            fields[index, j] = data
            continue
        if index not in maps:
            maps[index] = _coordinate_map(p, new, t)
        mapping = maps[index]
        for offset, (word,) in enumerate(iter_unpack("<I", data)):
            if not word:
                continue
            coord = []
            for x, axis in zip(t.inverse(j, offset), mapping, strict=True):
                mapped = x if axis is None else axis.address(x)
                if mapped is None:
                    require(not preserve, "missing preserved coordinate")
                    break
                coord.append(mapped)
            else:
                chunk, pos = target.address(coord)
                key = index, chunk
                if key not in fields:
                    fields[key] = bytearray(4*target.length(chunk))
                fields[key][4*pos:4*pos+4] = u32(word)
    return {k: bytes(v) for k, v in fields.items()}


@dataclass(frozen=True)
class UsefulChanges:
    words: int
    addresses: frozenset
    registrations: int
    productive_destinations: int

    @property
    def data_bytes(self):
        """Gross productive word bytes for the historical fixture helper."""
        return 4 * self.words

    @property
    def positions(self):
        return len(self.addresses)


def useful_changes(parent, final, openings):
    """Count gross productive words for historical (quality, Edit, Locks) fixtures."""
    p = final.profile
    mapped = parent if parent.profile == p else Model(p, _remap(parent, p))
    words, registrations = 0, 0
    addresses, first_addresses = set(), set()
    for quality, edit, locks in openings:
        if quality <= 0:
            continue
        start = words
        for op in edit.operations:
            region = locks.bind(op.dst, p)
            name = p.layout[region.tensor].name
            chunks = effective_changes(mapped, final, region)
            first = next(chunks, None)
            if first is None:
                continue
            words += 1
            key = name, first
            addresses.add(key)
            first_addresses.add(key)
            for chunk in chunks:
                words += 1
                addresses.add((name, chunk))
        registrations += words != start
    return UsefulChanges(words, frozenset(addresses), registrations, len(first_addresses))


RECIPE_PARAMETERS = {
    "size": "RecipeBytes",
    "probes": "Probes",
    "data": "Data",
    "requests": "Requests",
    "text": "TextBytes",
    "locator": "LocatorBytes",
    "config": "ConfigBytes",
    "settings": "SettingsBytes",
}


@dataclass(frozen=True)
class RecipeLimits:
    size: int = 65536
    probes: int = 64
    data: int = 128
    requests: int = 256
    text: int = 256
    locator: int = 1024
    config: int = 4096
    settings: int = 16384

    @classmethod
    def from_rules(cls, parameter):
        return cls(**{attr: parameter(4, name) for attr, name in RECIPE_PARAMETERS.items()})


def _recipe(r, version, limits):
    start = r.pos
    r.version()

    def text(cap=limits.text):
        value = r.string(cap)
        require(value, "empty recipe string")
        return value

    method = text()
    indexed = version == V2 and method.startswith("log/")
    for _ in range(r.count(min(1, limits.probes) if indexed else limits.probes, 35)):
        text()
        r.blob(limits.config)
        r.take(32)
    for _ in range(r.count(min(1, limits.data) if indexed else limits.data, 35)):
        r.take(32)
        text()
        r.option(lambda: text(limits.locator))
    text()
    settings = r.blob(limits.settings)
    require(not indexed or (method != "log/" and len(settings) >= 32), "recipe log index")
    r.take(32)
    model = r.boolean()
    text()
    if model:
        require(r.items(text, min(1, limits.requests) if indexed else limits.requests, 2), "model requests")
    require(r.pos-start <= limits.size, "recipe bytes")


@dataclass(frozen=True, eq=False)
class _Words(Sequence):
    """An immutable decoded value array that keeps the original packed words."""

    parts: tuple

    def __len__(self):
        return ((len(self.parts) - 1)*len(self.parts[0]) + len(self.parts[-1])) // 4

    def __iter__(self):
        return (word for part in self.parts for word, in iter_unpack("<I", part))

    def __getitem__(self, i):
        if isinstance(i, slice):
            return tuple(self[j] for j in range(*i.indices(len(self))))
        if i < 0:
            i += len(self)
        if not 0 <= i < len(self):
            raise IndexError(i)
        part, offset = divmod(4*i, len(self.parts[0]))
        return unpack_from("<I", self.parts[part], offset)[0]

    def __eq__(self, other):
        if isinstance(other, _Words) and len(self.parts) == len(other.parts):
            return self.parts == other.parts
        if isinstance(other, Sequence):
            return len(self) == len(other) and all(a == b for a, b in zip(self, other))
        return NotImplemented


def _word_parts(values):
    yield varint(len(values))
    if isinstance(values, _Words):
        for part in values.parts:
            for offset in range(0, len(part), 65536):
                yield part[offset:offset+65536]
    else:
        batch = bytearray()
        for value in values:
            batch.extend(u32(value))
            if len(batch) == 65536:
                yield bytes(batch)
                batch.clear()
        if batch:
            yield bytes(batch)


@dataclass(frozen=True)
class Op:
    tag: int
    dst: Region
    values: Sequence[int] = ()
    src: Region | None = None
    rank: int = 0
    right: Sequence[int] = ()
    scale: int = 0

    def parts(self, version):
        if self.tag == 2:
            yield u8(2) + self.src.encode(version) + self.dst.encode(version)
        elif self.tag == 3:
            yield u8(3) + u8(0) + self.dst.encode(version)
        else:
            yield u8(self.tag) + self.dst.encode(version)
            if self.tag == 1:
                yield (u32 if version == V2 else u16)(self.rank)
            yield from _word_parts(self.values)
            if self.tag == 1:
                yield from _word_parts(self.right)
                yield u32(self.scale)

    def encode(self, version=V2):
        return b"".join(self.parts(version))

    @property
    def products(self):
        return self.rank*self.dst.cells()


def fixture(channel):
    """Test only. Write unit diagonal entries for one token and residual channel."""
    require(channel in (0, 1))
    axis = (channel, channel + 1)
    ops = tuple(Op(0, Region(i, (axis,)*rank), (0x3f800000,))
                for i, rank in ((0, 2), (218, 1), (219, 2)))
    recipe = (V1 + string("unit-diagonal") + seq([]) + seq([]) + string("none")
              + blob(u32(channel)) + Z + u8(0) + string("t1-test-only"))
    return Edit(2, ops, recipe, channel=channel, version=V1)


def _words(fields, profile, reg):
    for j, a, b in reg.runs(profile):
        raw = fields.get((reg.tensor, j))
        if raw is None:
            yield from (0 for _ in range(b-a))
        else:
            for word, in iter_unpack("<I", memoryview(raw)[4*a:4*b]):
                yield word


def _round_shift(value, shift):
    if shift <= 0:
        return value << -shift
    quotient, remainder = divmod(value, 1 << shift)
    halfway = 1 << (shift - 1)
    return quotient + (remainder > halfway or (remainder == halfway and quotient & 1))


@dataclass(frozen=True)
class _Wide:
    """Binary64 intermediate represented as a signed dyadic number."""

    negative: bool
    significand: int
    exponent: int = 0

    @classmethod
    def from_word(cls, word):
        biased = (word >> 23) & 255
        require(0 <= word <= MAX_U32 and biased != 255, "nonfinite factor")
        fraction = word & 0x7fffff
        return cls(bool(word >> 31), fraction | ((1 << 23) if biased else 0), max(biased, 1) - 150)

    @classmethod
    def rounded(cls, negative, significand, exponent):
        shift = max(0, significand.bit_length() - 53)
        return cls(negative, _round_shift(significand, shift), exponent + shift)

    def multiply(self, other):
        return self.rounded(self.negative != other.negative, self.significand * other.significand,
                            self.exponent + other.exponent)

    def add(self, other):
        exponent = min(self.exponent, other.exponent)
        left = self.significand << (self.exponent - exponent)
        right = other.significand << (other.exponent - exponent)
        total = (-left if self.negative else left) + (-right if other.negative else right)
        negative = total < 0 or (not total and not left and not right and self.negative and other.negative)
        return self.rounded(negative, abs(total), exponent)

    def word(self):
        sign = int(self.negative) << 31
        bits = self.significand.bit_length()
        exponent = self.exponent + bits - 1
        if not bits or exponent < -126:
            return sign | _round_shift(self.significand, -149 - self.exponent)
        significand = _round_shift(self.significand, bits - 24)
        if significand == 1 << 24:
            significand >>= 1
            exponent += 1
        require(exponent <= 127, "nonfinite result")
        return sign | ((exponent + 127) << 23) | (significand & 0x7fffff)


def _low_rank(op, base):
    left, right, scale = op.values, op.right, _Wide.from_word(op.scale)
    m, n = op.dst.lengths
    # Finite binary32 factors and a u32 rank bound products, sums and the
    # scaled result well below binary64 overflow.
    for i in range(m):
        for j in range(n):
            value = _Wide(False, 0)
            for k in range(op.rank):
                a = _Wide.from_word(left[i*op.rank+k])
                b = _Wide.from_word(right[k*n+j])
                value = value.add(a.multiply(b))
            yield _Wide.from_word(next(base)).add(scale.multiply(value)).word()


@dataclass(frozen=True)
class Edit:
    kind: int
    operations: tuple
    recipe: bytes
    change: Change | None = None
    channel: int | None = None
    changes: tuple = ()
    rebase: bool = False
    version: bytes = V2
    recipe_limits: RecipeLimits = field(default=RecipeLimits(), compare=False, repr=False)

    def __post_init__(self):
        if self.change is not None:
            require(not self.changes or self.changes == (self.change,), "duplicate change fields")
            object.__setattr__(self, "changes", (self.change,))
        elif len(self.changes) == 1:
            object.__setattr__(self, "change", self.changes[0])

    def payload_parts(self, *, capacity_exponent=0, capacity=None):
        limits = _limits(self.version, capacity_exponent, capacity)
        self._validate_operations(limits, None)
        header = self.version + u8(self.kind)
        if self.version == V2:
            header += u8(self.rebase)
        yield header + varint(len(self.changes) + len(self.operations))
        for change in self.changes:
            yield change.operation()
        for op in self.operations:
            yield from op.parts(self.version)
        yield self.recipe

    def payload(self, *, capacity_exponent=0, capacity=None):
        return b"".join(self.payload_parts(capacity_exponent=capacity_exponent, capacity=capacity))

    def payload_id(self, *, capacity_exponent=0, capacity=None):
        digest = blake3(derive_key_context="nacre/v1/edit-payload")
        for part in self.payload_parts(capacity_exponent=capacity_exponent, capacity=capacity):
            digest.update(part)
        return digest.digest()

    @classmethod
    def decode(cls, data, *, capacity_exponent=0, capacity=None, caps=None, expected_version=None,
               expected_payload_id=None, expected_length=None, edit_selector=None, recipe_limits=RecipeLimits(),
               text_bytes=None, remaining=None):
        """Parse payload bytes. Apply checks the state-dependent kind and result.

        Consensus callers pass V2 explicitly. The automatic version selection
        is available for historical fixture replay.
        """
        version = bytes(data[:2])
        limits = cls._read_limits(version, capacity_exponent, capacity, remaining)
        require(expected_version is None or version == expected_version, "payload version")
        _check_selector(version, edit_selector)
        require(expected_length is None or len(data) == expected_length, "payload length")
        require(len(data) <= cls._payload_cap(caps, limits, version), "payload bytes")
        data = bytes(data)
        require(expected_payload_id is None or H("edit-payload", data) == expected_payload_id, "payload ID")
        r = Reader(data, MAX_U64)
        r.version(version)
        if text_bytes is not None:
            recipe_limits = replace(recipe_limits, text=text_bytes)
        return cls._decode(r, len(data), version, limits, edit_selector, recipe_limits)

    @classmethod
    def decode_parts(cls, parts, length, *, capacity_exponent=0, capacity=None, caps=None, expected_version=None,
                     expected_payload_id=None, edit_selector=None, recipe_limits=RecipeLimits(), text_bytes=None,
                     remaining=None):
        r = _PartsReader(parts, length)
        if expected_payload_id is not None:
            r.digest = blake3(derive_key_context="nacre/v1/edit-payload")
        version = r.take(2)
        limits = cls._read_limits(version, capacity_exponent, capacity, remaining)
        require(expected_version is None or version == expected_version, "payload version")
        _check_selector(version, edit_selector)
        require(length <= cls._payload_cap(caps, limits, version), "payload bytes")
        if text_bytes is not None:
            recipe_limits = replace(recipe_limits, text=text_bytes)
        edit = cls._decode(r, length, version, limits, edit_selector, recipe_limits)
        require(r.digest is None or r.digest.digest() == expected_payload_id, "payload ID")
        return edit

    @staticmethod
    def _read_limits(version, capacity_exponent, capacity, remaining):
        limits = _limits(version, capacity_exponent, capacity)
        if remaining is not None:
            limits = limits.copy()
            for name in ("payload", "operations", "cells", "values", "products"):
                limits[name] = min(limits[name], getattr(remaining, name))
        return limits

    @staticmethod
    def _payload_cap(caps, limits, version):
        return min(MAX_U64, _cap(caps, limits, "payload", version, "payload_bytes"),
                   _cap(caps, limits, "payload", version, "payload_budget"))

    @classmethod
    def _decode(cls, r, length, version, limits, edit_selector, recipe_limits):
        kind = r.tag(range(5))
        rebase = r.boolean() if version == V2 else False
        changes, ops = [], []
        remaining, products, cells = limits["values"], 0, 0

        def values(count):
            nonlocal remaining
            require(0 < count <= remaining and r.count(remaining, 4) == count, "value count")
            remaining -= count
            size = 4*count
            if isinstance(r, _PartsReader):
                return _Words(tuple(memoryview(r.take(min(65536, size-offset))) for offset in range(0, size, 65536)))
            start = r.pos
            r.pos += size
            return _Words((memoryview(r.data)[start:r.pos],))

        for _ in range(r.count(limits["operations"])):
            tag = r.tag(range(10))
            if tag >= 4 or (tag == 3 and r.boolean()):
                require(not ops, "structure first")
                change = Change.read(r, CHANGE_OPS.index(tag))
                require(version == V2 or edit_selector in (None, 3) or change.tag != GROW, "Grow selector")
                require(not rebase or (edit_selector != 4 and change.tag in PRESERVING), "rebase structure")
                changes.append(change)
                continue
            require(not rebase or tag in (0, 1), "rebase operation")
            src = Region.read(r, version) if tag == 2 else None
            dst = Region.read(r, version)
            cells += dst.cells()
            require(min(dst.lengths) > 0 and cells <= limits["cells"], "cells")
            if tag == 0:
                op = Op(0, dst, values(dst.cells()))
            elif tag == 1:
                rank = r.uint(4 if version == V2 else 2)
                require(1 <= rank <= limits["rank"] and len(dst.axes) == 2, "rank")
                m, n = dst.lengths
                products += m*n*rank
                require(products <= limits["products"], "products")
                require((m + n) * rank + 1 <= remaining, "factor values")
                remaining -= 1
                op = Op(1, dst, values(m*rank), None, rank, values(n*rank), r.uint(4))
            else:
                require(not src or src.lengths == dst.lengths, "copy shape")
                op = Op(tag, dst, src=src)
            ops.append(op)
        _check_sequence(changes, version)
        _check_rebase(rebase, version, changes, ops, edit_selector)
        require(length - r.pos <= recipe_limits.size, "recipe bytes")
        recipe = r.take(length - r.pos)
        r.finish()
        reader = Reader(recipe, recipe_limits.size)
        _recipe(reader, version, recipe_limits)
        reader.finish()
        return cls(kind, tuple(ops), recipe, version=version, changes=tuple(changes), rebase=rebase,
                   recipe_limits=recipe_limits)

    def declaration(self, anchor_height, *, capacity_exponent=0, capacity=None):
        limits = _limits(self.version, capacity_exponent, capacity)
        uses = set()
        for op in self.operations:
            uses.add(u8(1)+op.dst.encode(self.version)+u64(anchor_height))
            if op.src:
                uses.add(u8(0)+op.src.encode(self.version)+u64(anchor_height))
        if self.version == V1:
            _check_sequence(self.changes, self.version)
            change = self.changes[0].structure(anchor_height) if self.changes else None
            return V1 + option(change) + seq(sorted(uses), limits["uses"])
        changes = seq((u8(c.tag) + c.args() for c in self.changes), limits["operations"])
        return V2 + u8(self.rebase) + u64(anchor_height) + changes + seq(sorted(uses), limits["uses"])

    def apply(self, old, anchor_height, declaration, *, anchor=None, prior=(), intervening=(),
              caps=None, historical_jobs=(), edit_selector=None, capacity_exponent=0, capacity=None,
              remaining=None, resources=None, model_storage=None, check_growing_prefix=None):
        """Apply to the live prefix. The caller supplies authenticated history and anchor.

        prior contains same-trial edits; intervening contains accepted edits
        across heights, including touches that were subsequently restored.
        A landing may supply the forward check for growth on the live prefix.
        A private caller can supply the lifetime of an unpublished child.
        """
        if anchor is not None:
            require((old.profile.format, old.profile.tag) == (anchor.format, anchor.tag), "stale profile")
            require(old.profile.definition_key == anchor.definition_key, "stale definition")
        require(declaration == self.declaration(anchor_height, capacity_exponent=capacity_exponent, capacity=capacity),
                "declaration mismatch")
        limits = _limits(self.version, capacity_exponent, capacity)
        usage = self._validate_operations(
            self._read_limits(self.version, capacity_exponent, capacity, remaining), caps)
        anchor_profile = anchor or old.profile
        locks, charge = footprint(declaration, anchor_profile, anchor_height, caps=caps,
                                  historical_jobs=historical_jobs, edit_selector=edit_selector,
                                  capacity_exponent=capacity_exponent, capacity=capacity, expected_version=self.version,
                                  check_growth=check_growing_prefix is None)
        intervening = tuple(intervening)
        prior = tuple(prior)
        require(not any(other.changes for other in intervening), "stale layout")
        if self.rebase and self.changes:
            _neutral_dependencies(anchor_profile, locks, intervening)
        require(self.rebase or not any(locks.conflicts(other) for other in intervening), "stale dependency")
        require(not any(locks.conflicts(other) for other in prior), "stale dependency")
        require(len(self.operations) == sum(m for m, _ in locks.uses), "repeated destination")
        profile = locks.profile
        if anchor is not None and self.version == V2:
            expected = anchor
            for other in prior:
                for change in other.changes:
                    expected = change.transform(expected, other.version)
            require((expected.h, expected.configs) == (old.profile.h, old.profile.configs), "stale layout")
        if (old.profile.h, old.profile.configs) != (anchor_profile.h, anchor_profile.configs):
            if self.version == V1 and self.changes:
                require(old.profile.config() == anchor.config(), "stale layout")
            profile = _preflight_transform(old.profile, self.changes, caps, historical_jobs, limits, self.version,
                                           forward=check_growing_prefix)
            live = replace(locks, profile=profile, uses=tuple((m, locks.bind(r, profile)) for m, r in locks.uses))
            charge.update(_charges(old.profile, live, caps, limits))
        elif check_growing_prefix is not None:
            _preflight_transform(old.profile, self.changes, caps, historical_jobs, limits, self.version,
                                 forward=check_growing_prefix)
        if remaining is not None:
            require(charge["positions"] <= remaining.positions and charge["raw_bytes"] <= remaining.raw
                    and charge.get("structural_cells", 0) <= remaining.structural, "remaining shape allowance")
        with ExitStack() as retained:
            if resources is not None:
                # The child owns its field index and the changed field bytes.
                positions = len(old.fields) + charge["positions"]
                retained.enter_context(resources.hold(memory=4096 + 192 * positions + charge["raw_bytes"]))
                with resources.hold(memory=4096 + 192 * positions + 2 * charge["raw_bytes"]):
                    child = self._apply_fields(old, profile, locks)
                release = retained.pop_all().close
                if model_storage is None:
                    finalize(child, release)
                else:
                    model_storage.callback(release)
            else:
                child = self._apply_fields(old, profile, locks)
        charge["products"] = usage["products"]
        if self.version == V2:
            charge.update(usage)
        return child, charge

    def _apply_fields(self, old, profile, locks):
        base = _remap(old, profile, preserve=self.changes[0].tag != RELEASE) if self.changes else old.fields
        fields = base.copy()
        changed = added = False
        for op in self.operations:
            dst = locks.bind(op.dst, profile)
            before = _words(base, profile, dst)
            if op.tag == 0:
                outputs = iter(op.values)
            elif op.tag == 1:
                outputs = _low_rank(op, _words(base, profile, dst))
            elif op.tag == 2:
                outputs = _words(base, profile, locks.bind(op.src, profile))
            else:
                outputs = (0 for _ in range(dst.cells()))
            t = profile.layout[dst.tensor]
            for j, a, b in dst.runs(profile):
                key = dst.tensor, j
                if not isinstance(fields.get(key), bytearray):
                    fields[key] = bytearray(fields[key]) if key in fields else bytearray(4*t.length(j))
                for pos in range(a, b):
                    word, prior_word = next(outputs), next(before)
                    weight(word)
                    changed |= word != prior_word
                    added |= not (prior_word & 0x7fffffff) and bool(word & 0x7fffffff)
                    fields[key][4*pos:4*pos+4] = u32(word)
        tags = {op.tag for op in self.operations}
        release = self.changes and self.changes[0].tag == RELEASE
        if self.changes:
            require(self.kind in ((3, 4) if release else (0, 3)), "structural kind")
            if any(c.tag in PRESERVING for c in self.changes):
                require(changed, "growth requires changed bits")
        require((self.kind == 0 and (self.changes or added)) or
                (self.kind == 1 and tags & {0, 1}) or (self.kind == 2 and tags & {0, 2, 3}) or
                (self.kind == 3 and len(self.operations) >= (1 if release else 2)) or
                (self.kind == 4 and release), "edit kind")
        child = Model(profile, {key: bytes(v) for key, v in fields.items() if any(v)})
        require(child.id != old.id, "unchanged model")
        return child

    def _validate_operations(self, limits, caps):
        _check_sequence(self.changes, self.version)
        require(self.kind in range(5) and self.rebase in (False, True), "edit header")
        require(len(self.changes) + len(self.operations) <= limits["operations"], "operation count")
        _check_rebase(self.rebase, self.version, self.changes, self.operations, EDIT_SELECTOR)
        values = products = cells = rank = source_cells = 0
        for op in self.operations:
            require(op.tag in range(4) and (op.src is not None) == (op.tag == 2), "operation")
            require(min(op.dst.lengths, default=0) > 0, "cells")
            cells += op.dst.cells()
            values += len(op.values) + len(op.right) + (op.tag == 1)
            products += op.products
            rank = max(rank, op.rank)
            if op.src is not None:
                source_cells = max(source_cells, op.src.cells())
            if op.tag == 1:
                require(1 <= op.rank <= min(MAX_U32, limits["rank"]) and len(op.dst.axes) == 2, "rank")
                m, n = op.dst.lengths
                require((len(op.values), len(op.right)) == (m*op.rank, n*op.rank), "factor sizes")
            else:
                require(not (op.rank or op.right or op.scale), "unused factors")
                require(len(op.values) == (op.dst.cells() if op.tag == 0 else 0), "value count")
                require(op.src is None or op.src.lengths == op.dst.lengths, "copy shape")
        require(values <= limits["values"] and products <= limits["products"] and cells <= limits["cells"],
                "edit resource limits")
        recipe = Reader(self.recipe, self.recipe_limits.size)
        _recipe(recipe, self.version, self.recipe_limits)
        recipe.finish()
        cap = self._payload_cap(caps, limits, self.version)
        size = 3 + (self.version == V2) + len(varint(len(self.changes) + len(self.operations))) + len(self.recipe)
        size += sum(len(c.operation()) for c in self.changes)
        for op in self.operations:
            size += 1 + len(op.dst.encode(self.version))
            if op.tag == 0:
                size += len(varint(len(op.values))) + 4*len(op.values)
            elif op.tag == 1:
                size += (8 if self.version == V2 else 6) + len(varint(len(op.values))) + len(varint(len(op.right)))
                size += 4*(len(op.values) + len(op.right))
            elif op.tag == 2:
                size += len(op.src.encode(self.version))
            else:
                size += 1
        require(size <= cap, "payload bytes")
        return dict(operations=len(self.changes) + len(self.operations), values=values, rank=rank,
                    source_cells=source_cells, products=products, payload_bytes=size)
