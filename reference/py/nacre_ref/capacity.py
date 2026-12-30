"""Delivery accounting and capacity limits on checked branch history (spec 06, Delivered capacity)."""
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass, replace
from functools import cache, lru_cache
from itertools import islice
from struct import unpack_from

from .consensus import Pending, SAFETY_PAIR_BYTES
from .exam import Policy1Draw, SAFETY_JOBS, grade
from .model import EMBED, HEAD, MAX_U64, MAX_U128, NORM, Model
from .nbe import require
from .scorer import ProductionWeights, Work, _checked_work, rn, sat, weight

POINT = 1 << 32
POSITION_WORK = 1 << 30
MANDATORY_LOSS_POSITIONS = 940 * 160 + 60 * 2048
TEST_RESERVE = 4


@dataclass(frozen=True)
class Capacity:
    score: int = 0
    data: int = 0
    positions: int = 0
    registrations: int = 0

    def __post_init__(self):
        require(all(type(n) is int and 0 <= n <= MAX_U64 for n in self), "capacity exponent")

    def __iter__(self):
        return iter((self.score, self.data, self.positions, self.registrations))

    def for_landing(self, anchor=None):
        return self if anchor is None else Capacity(*map(min, zip(self, anchor, strict=True)))


@dataclass(frozen=True)
class CapacityRules:
    window: int = 144
    up: int = 8
    down: int = 4
    finality: int = 24
    score_unit: int = 720000000000000
    payload_unit: int = 4294967296
    position_unit: int = 32768
    product_unit: int = 4294967296
    registrations: int = 4
    operations: int = 65536
    uses: int = 131072
    declaration_bytes: int = 8388608
    cells: int = 1073741824
    rank: int = 64
    structural_cells: int = 2147483648
    body_base: int = 33554432
    registration_bytes: int = 16777216
    header_bytes: int = 65536

    def __post_init__(self):
        require(0 < self.down < self.up <= self.window and self.finality >= 0, "delivery settings")

    def window_end(self, height, origin):
        end = height - self.finality
        if end > origin and (end - origin) % self.window == 0:
            return end

    def next_close(self, height, origin):
        elapsed = max(0, height - self.finality - origin)
        return origin + (elapsed // self.window + 1) * self.window + self.finality


def scaled(unit, exponent, ceiling=MAX_U128):
    """Return a limit clipped only to the caller's checked quantity domain."""
    require(unit >= 0 and 0 <= exponent <= MAX_U64 and ceiling >= 0, "scaled limit")
    if exponent >= ceiling.bit_length():
        return ceiling if unit else 0
    return min(ceiling, unit << exponent)


@dataclass(frozen=True)
class ParentDelivery:
    panel: int
    service: int
    coefficients: int
    test: int = 0

    def terms(self, live, rules):
        require(self.coefficients >= 0, "parent delivery")
        price = PanelPrice(self.panel, self.test)
        boundary = _checked_work(keep(price, self.service) + price.panel)
        recover = scaled(rules.score_unit, live.score, boundary) < boundary
        if recover:
            cap = 2 * rules.up * MANDATORY_LOSS_POSITIONS * max(1, self.coefficients)
            return True, (scaled(rules.score_unit, live.score, cap), 0)
        return False, (rules.score_unit, live.score)


@dataclass(frozen=True)
class Delivery:
    score: int = 0
    data: int = 0
    positions: int = 0
    registrations: int = 0
    destinations: int = 0
    productive_bytes: int = 0
    draw_positions: int = 0

    def points(self, parent, live, rules=CapacityRules()):
        def points(numerator, unit, exponent):
            require(numerator >= 0 and unit > 0, "delivery fraction")
            value = POINT * numerator // unit
            return 0 if exponent >= value.bit_length() else min(POINT, value >> exponent)

        _, denominator = parent.terms(live, rules)
        score_points = points(self.score, *denominator)
        return (
            score_points,
            points(self.data, rules.payload_unit, live.data),
            points(self.positions, rules.position_unit, live.positions),
            max(points(self.registrations, rules.registrations, live.registrations),
                points(self.destinations, rules.operations, live.registrations)),
        )


@dataclass(frozen=True)
class Observation:
    height: int
    points: tuple


@dataclass(frozen=True)
class Controller:
    """Immutable tip, retaining only observations needed for the next update.

    Pass the saved parent Controller after a rollback, or replay checked
    Delivery records from genesis. Advance after timely exclusions.
    """
    height: int = 0
    capacity: Capacity = Capacity()
    pending: tuple = ()
    origin: int = 0
    rules: CapacityRules = CapacityRules()

    def advance(self, parent, height, delivery=Delivery()):
        require(height == self.height + 1 <= MAX_U64, "capacity height")
        rules = self.rules
        pending = self.pending + (Observation(height, delivery.points(parent, self.capacity, rules)),)
        end = rules.window_end(height, self.origin)
        capacity = self.capacity
        if end is not None:
            due = tuple(o for o in pending if o.height <= end)
            if (len(due) != rules.window or any(o.height != end - rules.window + i
                                               for i, o in enumerate(due, 1))):
                raise Pending("missing checked delivery history")
            pending = tuple(o for o in pending if o.height > end)
            totals = tuple(map(sum, zip(*(o.points for o in due), strict=True)))

            def update(exponent, points):
                if points >= rules.up * POINT:
                    return exponent + 1
                if points < rules.down * POINT:
                    return max(0, exponent - 1)
                return exponent

            capacity = Capacity(*(update(exponent, points)
                                  for exponent, points in zip(capacity, totals, strict=True)))
        return Controller(height, capacity, pending, self.origin, rules)

    def with_rules(self, rules):
        return replace(self, rules=replace(rules, window=self.rules.window, finality=self.rules.finality,
                                          up=self.rules.up, down=self.rules.down))


@dataclass(frozen=True)
class ScoreLimits:
    slots: int
    regular: int
    block: int


def behavior_price(work):
    return work.safety()


@dataclass(frozen=True)
class PanelPrice:
    """Worst endpoint panel, permanent-test price and cold standalone job."""
    panel: int
    test: int = 0
    single: int = 0

    @classmethod
    def of(cls, work, *, founding=False):
        stored = sum(work.panel().values())
        if not founding:
            return cls(stored)
        test = behavior_price(work)
        return cls(_checked_work(stored + SAFETY_JOBS * test), test, _checked_work(work.cold + test))

    def tests(self, count):
        require(count >= 0, "permanent test count")
        return _checked_work(_checked_work(self.test) * count)

    def reserve(self):
        return _checked_work(_checked_work(self.panel) + self.tests(TEST_RESERVE))

    def forward_regular(self):
        return _checked_work(self.panel + self.reserve() + POSITION_WORK)

    def forward(self, historical_service, service):
        return _checked_work(self.forward_regular() + max(_checked_work(historical_service), _checked_work(service)))


@dataclass(frozen=True)
class Maxima:
    service: int
    job: int = 0

    def reached(self, price, service):
        return Maxima(max(self.service, service), max(self.job, price.single))


@dataclass(frozen=True)
class PriceSource:
    price: int
    height: int
    position: int
    model: bytes
    profile: object


@dataclass(frozen=True)
class HistoricalMaxima:
    service: PriceSource
    behavior: PriceSource

    @classmethod
    def genesis(cls, model):
        work = layout_work(model.profile)
        return cls(PriceSource(work.service(32767), 0, 0, model.id, model.profile),
                   PriceSource(work.safety_proof(), 0, 0, model.id, model.profile))

    def advance(self, height, endpoints, installed):
        service, behavior = self.service, self.behavior
        models = tuple(endpoints)
        for position, model in enumerate(models, 1):
            work = layout_work(model.profile)
            job = work.safety_proof()
            if job > behavior.price:
                behavior = PriceSource(job, height, position, model.id, model.profile)
        work = layout_work(installed.profile)
        job = work.service(32767)
        position = len(models)
        if job > service.price:
            service = PriceSource(job, height, position, installed.id, installed.profile)
        job = work.safety_proof()
        if job > behavior.price:
            behavior = PriceSource(job, height, position, installed.id, installed.profile)
        return HistoricalMaxima(service, behavior)


def coverage_limits(live, effective, panel, behavior, service, historical, promised, reveal_bytes,
                    rules=CapacityRules()):
    require(reveal_bytes >= 0, "reveal reserve")
    return priced_limits(live, effective, PanelPrice(panel, behavior), Maxima(service, historical),
                         promised, rules, comparison_bytes=SAFETY_PAIR_BYTES + reveal_bytes + 56)


def migration_coverage_budget(work, unbonded, positions, position_limit, raw, raw_limit, outcomes):
    require(0 <= work <= unbonded, "migration unbonded work")
    require(0 <= positions <= position_limit and 0 <= raw <= raw_limit, "migration replacement limits")
    for price, maxima, ceiling in outcomes:
        check_forward_price(price, maxima.service, maxima, ceiling, work=work)


def keep(panel, service):
    price = panel if isinstance(panel, PanelPrice) else PanelPrice(panel)
    return price.forward(service, 0)


def budget(unit, exponent, price, maxima, promised):
    return max(scaled(unit, exponent), keep(price, maxima.service),
               _checked_work(promised), _checked_work(3 * maxima.job))


def check_forward_price(price, service, maxima, ceiling, *, work=0):
    reached = maxima.reached(price, service)
    require(_checked_work(work + keep(price, reached.service)) <= ceiling
            and _checked_work(3 * reached.job) <= ceiling, "forward work")
    return reached


def score_limits(live, effective, panel, service, promised=0, rules=CapacityRules()):
    return priced_limits(live, effective, PanelPrice(panel), Maxima(service), promised, rules)


def slot_limit(unit, exponent, reserve, comparison_bytes=None):
    require(unit > 0 and reserve > 0, "slot reserve")
    # For slots, offsets of an unrepresentably large allowance still exceed
    # every representable list. A panel itself is a checked u128 price.
    slot_base = scaled(unit, exponent, (MAX_U64 + 1) * reserve)
    slots = min(scaled(1, exponent, MAX_U64), max(1, slot_base // reserve - 1))
    if comparison_bytes is not None:
        require(comparison_bytes > 0, "comparison bytes")
        size = scaled(1 << 20, exponent, MAX_U64 * comparison_bytes)
        slots = min(slots, size // comparison_bytes)
    return slots


def priced_limits(live, effective, price, maxima, promised, rules, *, comparison_bytes=None):
    require(price.panel > 0 and effective.score <= live.score, "score envelope")
    slots = slot_limit(rules.score_unit, effective.score, price.reserve(), comparison_bytes)
    return ScoreLimits(slots, budget(rules.score_unit, effective.score, price, maxima, promised),
                       budget(rules.score_unit, live.score, price, maxima, promised))


def historical_service(layout_work, parent_height):
    """Price newest-first layouts, with None marking an unavailable height."""
    require(0 <= parent_height <= MAX_U64, "service history height")
    count = min(parent_height + 1, 16)
    layouts = tuple(islice(layout_work, count))
    require(len(layouts) == count, "missing historical service")
    if any(work is None for work in layouts):
        raise Pending("missing historical service")
    return max(work.service(32767) for work in layouts)


@dataclass(frozen=True)
class EditLimits:
    payload: int
    operations: int
    uses: int
    declaration: int
    cells: int
    values: int
    rank: int
    products: int
    structural: int
    positions: int
    raw: int


def edit_limits(effective, rules=CapacityRules()):
    d, p, r = effective.data, effective.positions, effective.registrations
    return EditLimits(
        scaled(rules.payload_unit, d), scaled(rules.operations, r),
        scaled(rules.uses, r), scaled(rules.declaration_bytes, r),
        scaled(rules.cells, d), scaled(rules.payload_unit, d, 4 * MAX_U128) // 4,
        scaled(rules.rank, d, (1 << 32) - 1), scaled(rules.product_unit, d),
        scaled(rules.structural_cells, d), scaled(rules.position_unit, p),
        scaled(2 * 262144 * rules.position_unit, p),
    )


def byte_limits(effective, registration_exponents=(), rules=CapacityRules()):
    body = (rules.body_base + scaled(1048576, effective.score)
            + sum(scaled(rules.registration_bytes, e) for e in registration_exponents))
    return min(body, MAX_U128), min(rules.header_bytes + body + scaled(
        rules.payload_unit, effective.data), MAX_U128)


def work_charge(panels, positions, auxiliary=(), *, other_positions=0):
    """Include the baseline once when regular comparisons exist."""
    panels, auxiliary = tuple(panels), tuple(auxiliary)
    require((not panels or len(panels) >= 2) and (panels or positions == 0), "regular panels")
    require(positions >= 0 and other_positions >= 0 and all(n >= 0 for n in (*panels, *auxiliary)),
            "negative work charge")
    regular = sum(panels) + POSITION_WORK * positions
    total = regular + POSITION_WORK * other_positions + sum(auxiliary)
    require(0 <= regular <= total <= MAX_U128, "work overflow")
    return regular, total


def check_work_limits(limits, panels, positions, auxiliary=(), *, other_positions=0):
    regular, total = work_charge(panels, positions, auxiliary, other_positions=other_positions)
    require(regular <= limits.regular and total <= limits.block, "score budget")
    return regular, total


def forward_intake(limits, shortest_field, *, text_bytes=256):
    """Check room for a minimal one-cell Replace at one unit."""
    return (0 < shortest_field and 1 <= limits.positions and 2 * shortest_field <= limits.raw
            and 76 <= limits.payload and 1 <= limits.operations and 1 <= limits.uses
            and 40 <= limits.declaration and 1 <= limits.cells and 1 <= limits.values and 4 <= text_bytes)


def check_forward(child_panel, child_service, parent_service, budget, shortest_field,
                  *, text_bytes=256, envelope_fits=True, rules=CapacityRules()):
    """Check a growing prefix; envelope_fits covers catalog framing and proof headroom."""
    require(child_panel > 0 and min(child_service, parent_service) >= 0 and shortest_field > 0,
            "forward inputs")
    price = PanelPrice(child_panel)
    check_forward_price(price, child_service, Maxima(parent_service), budget)
    one = edit_limits(Capacity(), rules)
    require(forward_intake(one, shortest_field, text_bytes=text_bytes) and envelope_fits,
            "forward representation")
    return max(rules.score_unit, keep(price, child_service))


def _enabled_rows(profile, tensor_name):
    if tensor_name.startswith("mtp."):
        return False, None, None
    if not tensor_name.startswith("layers."):
        return True, None, None
    layer = int(tensor_name.split(".")[1])
    cfg = profile.configs[layer]
    if cfg.bypass:
        return False, None, None
    if ".mlp.experts." in tensor_name:
        slot = int(tensor_name.split(".mlp.experts.")[1].split(".")[0])
        i = bisect_left(cfg.slots, (slot,))
        return (i < len(cfg.slots) and cfg.slots[i] == (slot, True)), None, (layer, slot)
    if ".mlp.gate." in tensor_name:
        return True, {i for i, (_, enabled) in enumerate(cfg.slots) if enabled}, None
    return True, None, None


def _effective(scale, code, direct):
    coefficient = scale * code
    return sat(rn(coefficient, 127 * 256)) if direct else coefficient


def _mask(weights, profile):
    """Dependency masks from a single immutable quantized snapshot."""
    @cache
    def nonzero(name):
        direct = weights.tensors[name].direct_read
        return any(_effective(scale, code, direct)
                   for groups in weights.rows(name).values()
                   for _, scale, codes in groups for code in codes)

    if not all(nonzero(name) for name in (EMBED, NORM, HEAD)):
        return lambda _: (False, None, 0, None)

    inactive_networks = set()
    inactive_attention, inactive_ffn, inactive_router, fixed_router = set(), set(), set(), set()
    for layer, cfg in enumerate(profile.configs[:-1]):
        if cfg.bypass:
            continue
        base = f"layers.{layer}."
        if not nonzero(base + "input_layernorm.weight"):
            inactive_attention.add(layer)
        if not nonzero(base + "post_attention_layernorm.weight"):
            inactive_ffn.add(layer)
            continue
        shared = base + ("mlp." if layer < profile.z else "mlp.shared_experts.")
        routed = [base + f"mlp.experts.{slot}." for slot, enabled in cfg.slots if enabled]
        for prefix in (shared, *routed):
            if not all(nonzero(prefix + part + "_proj.weight") for part in ("gate", "up", "down")):
                inactive_networks.add(prefix)
        if all(prefix in inactive_networks for prefix in routed):
            inactive_router.add(layer)
        if len(routed) == 8:
            fixed_router.add(layer)

    @cache
    def tensor_mask(name):
        active, enabled, expert = _enabled_rows(profile, name)
        if not active or not name.startswith("layers."):
            return active, enabled, 0, expert
        _, layer, role = name.split(".", 2)
        layer = int(layer)
        if role.startswith("self_attn."):
            active = layer not in inactive_attention
        elif role.startswith(("hc_attn_", "hc_ffn_")):
            inactive = inactive_attention if role.startswith("hc_attn_") else inactive_ffn
            first = (2 if role.endswith("_scale") else 8) if layer in inactive else 0
            return True, None, first, expert
        elif role.startswith("mlp."):
            active = layer not in inactive_ffn and name.rsplit(".", 2)[0] + "." not in inactive_networks
            if role.startswith("mlp.gate."):
                active = active and layer not in inactive_router and (
                    layer not in fixed_router or role == "mlp.gate.weight")
        return active, enabled, 0, expert

    return tensor_mask


@lru_cache(maxsize=16)
def scoring_coefficients(model):
    """Count surviving coefficients including the eight smallest enabled experts."""
    weights = ProductionWeights(model, disposable=True)
    profile = model.profile
    masks = _mask(weights, profile)
    common = 0
    experts = defaultdict(int)
    for name in weights.fields:
        active, enabled_rows, first_row, expert = masks(name)
        if not active or name == EMBED:
            continue
        tensor = weights.tensors[name]
        count = 0
        for row, groups in weights.rows(name).items():
            for start, scale, codes in groups:
                logical_row = start if len(tensor.shape) == 1 else row
                if logical_row >= first_row and (enabled_rows is None or logical_row in enabled_rows):
                    count += sum(bool(_effective(scale, code, tensor.direct_read)) for code in codes)
        if expert is None:
            common += count
        else:
            experts[expert] += count
    for layer, cfg in enumerate(profile.configs[:-1]):
        if not cfg.bypass:
            common += sum(sorted(experts[layer, slot] for slot, enabled in cfg.slots if enabled)[:8])
    return common


@dataclass(frozen=True)
class ComparisonDelivery:
    quality: int
    commit: bytes
    operations: tuple  # Checked Op objects with destinations mapped to the final layout.


def delivery_positions(draw):
    """05 loss positions plus graded job lengths, with no generation reservation."""
    return sum(len(data) if kind < 7 else sum(grade(kind, data, None))
               for kind, _, data in draw.jobs if kind < 17)


def regular_delivery_positions(draw):
    """The actual stored jobs and the obligatory retrieval inputs per endpoint."""
    positions = delivery_positions(draw)
    if isinstance(draw, Policy1Draw):
        positions += draw.schedule.retrieval_positions()
    return positions


def useful_delivery(mapped_parent, endpoints, comparisons, positions, *, regular=True, timely=True,
                    cache_coefficients=True):
    """Observe checked regular edits, using a structurally mapped, unedited parent."""
    if not (regular and timely):
        return Delivery()
    require(len(endpoints) == len(comparisons) + 1 and positions >= 0, "delivery endpoints")
    final = endpoints[-1]
    require(mapped_parent.profile == final.profile, "delivery layout")
    positive = tuple(i for i, edit in enumerate(comparisons) if edit.quality > 0)
    if not positive:
        return Delivery()
    coefficients = scoring_coefficients if cache_coefficients else scoring_coefficients.__wrapped__
    score = positions * sum(coefficients(endpoints[j]) for j in {j for i in positive for j in (i, i + 1)})
    weights = ProductionWeights(mapped_parent, disposable=True), ProductionWeights(final, disposable=True)

    @cache
    def groups(name):
        return tuple({(row, start): (scale, codes) for row, groups in w.rows(name).items()
                      for start, scale, codes in groups} for w in weights)

    addresses, entries, destination_addresses = set(), set(), set()
    data, productive_bytes = 0, 0
    profile = final.profile
    masks = _mask(weights[1], profile)
    for i in positive:
        edit = comparisons[i]
        for op in edit.operations:
            region = op.dst
            tensor = region.resolve(profile)
            active, enabled_rows, first_row, _ = masks(tensor.name)
            if not active:
                continue
            first = None
            changed_words = 0
            before_groups, after_groups = groups(tensor.name)
            direct = tensor.direct_read
            for chunk, lo, hi in region.runs(profile):
                field = region.tensor, chunk
                old, new = mapped_parent.fields.get(field), final.fields.get(field)
                if old == new:
                    continue
                for offset in range(lo, hi):
                    x = weight(unpack_from("<I", old, 4 * offset)[0]) if old else 0
                    y = weight(unpack_from("<I", new, 4 * offset)[0]) if new else 0
                    if x == y:
                        continue
                    coord = tensor.inverse(chunk, offset)
                    row, col = (0, coord[0]) if len(coord) == 1 else (coord[0], coord[-1])
                    logical_row = col if len(coord) == 1 else row
                    if logical_row < first_row or (enabled_rows is not None and logical_row not in enabled_rows):
                        continue
                    start = col - col % tensor.group_width

                    def coefficient(groups):
                        group = groups.get((row, start))
                        return 0 if group is None else _effective(group[0], group[1][col - start], direct)

                    if coefficient(before_groups) != coefficient(after_groups):
                        changed_words += 1
                        address = tensor.name, chunk
                        addresses.add(address)
                        if first is None:
                            first = address
            if first is not None:
                entries.add(edit.commit)
                destination_addresses.add(first)
                value_words = len(op.values) if op.tag in (0, 1) else 0
                if op.tag == 1:
                    value_words += len(op.right) + 1
                productive_bytes += 4 * changed_words
                data += 4 * min(changed_words, value_words)
    return Delivery(score, data, len(addresses), len(entries), len(destination_addresses),
                    productive_bytes, positions)


@lru_cache(maxsize=32)
def layout_work(profile):
    return Work(Model(profile))


def layout_prices(profile):
    work = layout_work(profile)
    return PanelPrice.of(work).panel, work.service(32767)
