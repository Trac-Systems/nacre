"""Rule data and shadow scoring while the prepared ledger remains on policy 0."""
from dataclasses import dataclass, field, replace
from fractions import Fraction
from itertools import pairwise

from .catalog import QUOTAS
from .capacity import CapacityRules
from .consensus import Pending
from .exam import UTILITY_DIVISOR, _ceil_ratio, _i64, _signed_magnitude, _standard_error, _u128, pick
from .nbe import H, MAX_U64, Reader, V2, require, seq, u8, u16, u32, u64, varint
from .scorer import F, rn

FACTORS = (1, 2, 4, 8, 16, 32, 64, 126)
POOL_BYTES = 1048576
BASE_ROWS = sum(QUOTAS)
BASE_DRAW_BYTES = 112780
MAX_DOCUMENT_IDS = 2097152
LOSS_WINDOW_IDS = (160,) * 6 + (2048,)
# Header, seven one-shard buckets, and the Suites commitment.
MIN_POOL_PREFIX_BYTES = 5 + 1 + 7 * (1 + 4 + 1 + 32) + 32
MAX_FAMILIES = (POOL_BYTES - MIN_POOL_PREFIX_BYTES - 18 - 3) // 12
MAX_SCALE = 8192
DELIVERY_RULES = CapacityRules()
WINDOW = DELIVERY_RULES.window
FINALITY = DELIVERY_RULES.finality
OUTCOME_PROBES = 16
OUTCOME_PASS = 12
OUTCOME_HEIGHTS = 96


@dataclass(frozen=True)
class Family:
    id: int
    generator: int = 1
    class_: int = 0
    enabled: bool = False

    def encode(self):
        return u64(self.id) + u16(self.generator) + u8(self.class_) + u8(self.enabled)


@dataclass(frozen=True)
class Registry:
    families: tuple

    def __post_init__(self):
        require(len(self.families) <= MAX_FAMILIES, "outcome registry bytes")
        object.__setattr__(self, "families", tuple(self.families))
        ids = tuple(f.id for f in self.families)
        require(ids[:32] == tuple(range(32)) and all(a < b for a, b in pairwise(ids)), "outcome registry IDs")
        require(all(0 <= f.id < 2**64 and 0 < f.generator < 2**16 and f.class_ in (0, 1)
                    and type(f.enabled) is bool for f in self.families), "outcome registry family")

    def extension_bytes(self):
        count = len(self.families)
        return 18 + len(varint(count)) + 12 * count

    @classmethod
    def launch(cls):
        return cls(tuple(Family(i, class_=int(i == 3)) for i in range(32)))

    @property
    def enabled(self):
        return tuple(f for f in self.families if f.enabled)

    def weight(self, id_):
        for family in self.families:
            if family.id == id_:
                return Fraction(1, 16 * len(self.enabled)) if family.enabled else Fraction(0)
        raise ValueError("unknown outcome family ID")

    def extension(self):
        require(self.enabled, "empty active registry")
        return V2 + b"".join(map(u16, FACTORS)) + seq(f.encode() for f in self.families)

    def decode_extension(self, raw):
        require(len(raw) == self.extension_bytes() and any(f.enabled for f in self.families),
                "Pool extension length or empty registry")
        reader = Reader(raw, POOL_BYTES)
        profile = reader.take(18)
        require(profile == V2 + b"".join(map(u16, FACTORS)), "Pool extension profile")
        require(reader.varint() == len(self.families), "Pool extension count")
        for family in self.families:
            require(reader.take(12) == family.encode(), "Pool extension differs from rule roster")
        reader.finish()
        return self

    def check_successor(self, other, *, rules_upgrade):
        if not rules_upgrade:
            require(self == other, "RuleData changes the outcome registry")
            return
        require(other.enabled and len(other.families) >= len(self.families))
        if not self.enabled:
            initial = tuple(Family(f.id, f.generator, f.class_) for f in other.families)
            require(initial == self.launch().families, "first outcome registry")
        for old, new in zip(self.families, other.families):
            require(old.id == new.id and new.generator >= old.generator
                    and (old.class_ == new.class_ or new.generator > old.generator), "outcome registry continuity")


def policy1_pool(old_pool, registry):
    """Extend checked policy-0 catalog fields with the approved rule roster."""
    require(old_pool[:5] == b"\x02\x00\x00\x00\x00")
    require(len(old_pool) + registry.extension_bytes() <= POOL_BYTES, "Pool bytes")
    return b"\x03\x00\x00\x01\x00" + old_pool[5:] + registry.extension()


def decode_policy1_pool(raw, old_pool, registry):
    require(_policy0_pool_fields(raw, registry) == old_pool, "Pool 3 catalog")
    return registry


def _policy0_pool_fields(raw, registry):
    """Project the common catalog fields for the existing stored-object traversal."""
    require(len(raw) <= POOL_BYTES, "Pool bytes")
    require(raw[:5] == b"\x03\x00\x00\x01\x00", "Pool 3 selectors")
    end = len(raw) - registry.extension_bytes()
    require(end >= MIN_POOL_PREFIX_BYTES, "Pool 3 catalog length")
    registry.decode_extension(memoryview(raw)[end:])
    return b"\x02\x00\x00\x00\x00" + raw[5:end]


@dataclass(frozen=True)
class Plan:
    scale: int
    levels: tuple

    def __post_init__(self):
        object.__setattr__(self, "levels", tuple(self.levels))

    @classmethod
    def initial(cls, registry):
        return cls(0, (0,) * len(registry.families))

    def validate(self, registry):
        require(len(self.levels) == len(registry.families) and all(0 <= e < 8 for e in self.levels),
                "outcome plan levels")
        require(0 <= self.scale <= MAX_SCALE and not self.scale & (self.scale - 1), "outcome scale")
        require(self.scale == 0 or registry.enabled, "outcome scale without families")
        if self.scale == 1:
            require(not any(f.enabled and e for f, e in zip(registry.families, self.levels)), "outcome scale 1")

    @staticmethod
    def wire_bytes(registry):
        count = len(registry.families)
        return 6 + len(varint(count)) + count

    def encode(self, registry):
        self.validate(registry)
        return V2 + u32(self.scale) + seq(map(u8, self.levels))

    @classmethod
    def read(cls, r, registry):
        r.version(V2)
        scale = r.uint(4)
        n = len(registry.families)
        require(r.varint() == n, "outcome plan length")
        plan = cls(scale, tuple(r.take(n)))
        plan.validate(registry)
        return plan

    @classmethod
    def decode(cls, raw, registry):
        r = Reader(raw)
        plan = cls.read(r, registry)
        r.finish()
        return plan

    def successor(self, old, new, *, rules_upgrade):
        self.validate(old)
        old.check_successor(new, rules_upgrade=rules_upgrade)
        if old == new:
            return self
        if not old.enabled:
            return Plan.initial(new)
        return Plan(0, self.levels + (0,) * (len(new.families) - len(self.levels)))

    def schedule(self, registry):
        self.validate(registry)
        position = BASE_ROWS
        bands = []
        if self.scale:
            for family, e in zip(registry.families, self.levels):
                if family.enabled:
                    quota = (64 if family.class_ else 16) * self.scale
                    for level in ((0, e) if e else (0,)):
                        n = quota // (2 if e else 1)
                        bands.append(Band(family, level, n, position))
                        position += n
        return Schedule(tuple(bands), position)


@dataclass(frozen=True)
class Band:
    family: Family
    level: int
    quota: int
    first: int

    @property
    def factor(self):
        return FACTORS[self.level]

    @property
    def input_ids(self):
        return (8192 if self.family.class_ else 512) * self.factor

    @property
    def output_ids(self):
        return 128 * self.factor

    @property
    def decoded_bytes(self):
        return 8192 * self.factor


@dataclass(frozen=True)
class Schedule:
    bands: tuple
    rows: int

    def score_bytes(self):
        return 66 + len(varint(self.rows)) + 9 * self.rows + 1792

    def retrieval_positions(self):
        return sum(band.quota * band.input_ids for band in self.bands if band.family.class_ == 1)

    def job(self, seed, position):
        require(BASE_ROWS <= position < self.rows, "generated position")
        lo, hi = 0, len(self.bands)
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            if position < self.bands[mid].first:
                hi = mid
            else:
                lo = mid
        band = self.bands[lo]
        return GenerationKey(band.family.generator, seed, band.family.id, band.level, position - band.first)


@dataclass(frozen=True)
class FrozenPlan:
    registry: Registry
    plan: Plan
    schedule: Schedule = field(init=False)

    def __post_init__(self):
        require(self.registry.enabled, "empty active registry")
        object.__setattr__(self, "schedule", self.plan.schedule(self.registry))


def _check_base_rows(raw):
    r = Reader(raw)
    require(r.varint() == BASE_ROWS, "Draw row count")
    families, problems = set(), set()
    for kind, quota in enumerate(QUOTAS):
        max_start = MAX_DOCUMENT_IDS - LOSS_WINDOW_IDS[kind] if kind < len(LOSS_WINDOW_IDS) else 0
        for j in range(quota):
            require((r.uint(1), r.uint(4)) == (kind, j), "Draw row order")
            family, problem, start = r.take(32), r.take(32), r.uint(4)
            require(start <= max_start and family not in families and problem not in problems,
                    "Draw row shape")
            families.add(family)
            problems.add(problem)
    r.finish()


@dataclass(frozen=True)
class OutcomeDraw:
    base: bytes
    plan: Plan

    MAX_WIRE_BYTES = BASE_DRAW_BYTES + 6 + len(varint(MAX_FAMILIES)) + MAX_FAMILIES

    @staticmethod
    def possible_wire_length(length):
        for width in range(1, len(varint(MAX_FAMILIES)) + 1):
            count = length - BASE_DRAW_BYTES - 6 - width
            if 32 <= count <= MAX_FAMILIES and len(varint(count)) == width:
                return True
        return False

    def encode(self, registry):
        """Reuse the stored base recipe from the recomputed selections."""
        require(registry.enabled and len(self.base) == BASE_DRAW_BYTES and self.base[:2] == b"\x01\x00")
        return V2 + self.base[2:66] + self.plan.encode(registry) + self.base[66:]

    @classmethod
    def decode(cls, raw, registry):
        require(registry.enabled, "empty active registry")
        n = Plan.wire_bytes(registry)
        require(len(raw) == BASE_DRAW_BYTES + n, "Draw 2 length")
        r = Reader(raw)
        r.version(V2)
        binding = r.take(64)
        plan = Plan.read(r, registry)
        rows = r.take(BASE_DRAW_BYTES - 66)
        r.finish()
        _check_base_rows(rows)
        return cls(b"\x01\x00" + binding + rows, plan)

    def verify(self, base, frozen):
        require((self.base, self.plan) == (base, frozen), "outcome Draw binding")

    def id(self, registry):
        return H("exam-items", self.encode(registry))


@dataclass(frozen=True)
class GenerationKey:
    generator: int
    seed: bytes
    family: int
    level: int
    ordinal: int

    def word(self, stream, index):
        require(len(self.seed) == 32 and 0 <= self.level < len(FACTORS))
        return H("exam-generate", u16(self.generator) + self.seed + u64(self.family) + u8(self.level)
                 + u32(self.ordinal) + u8(stream) + u32(index))

    def pick(self, stream, index, n):
        return pick(self.word(stream, index), n)


class FamilyNotImplemented(NotImplementedError):
    def __init__(self, key):
        self.id, self.generator = key.family, key.generator
        super().__init__(f"outcome family {self.id} generator {self.generator} not implemented")


def generate(key):
    """Dispatch to the registered formal builders."""
    raise FamilyNotImplemented(key)


def check(key, history):
    """The checkers reconstruct the job and consume the full history."""
    raise FamilyNotImplemented(key)


def score_outcomes(schedule, base, old_variance, counts):
    """Return rounded endpoints, combined SE and the additional veto.

    Counts arrive in schedule order. A three-field count has implicit
    both-fail ties. A four-field count supplies all four tallies.
    """
    limit = (2048 * 525000 + 1000 * 512) * F
    require(len(base) == 2 and all(type(x) is int and -limit <= x <= limit for x in base), "stored numerator")
    variance = _u128(old_variance, "old variance")
    weighted_quota = 0
    previous = (-1, -1)
    position = BASE_ROWS
    for band in schedule.bands:
        family_class = band.family.class_
        require(family_class in (0, 1), "outcome band class")
        key = band.family.id, band.level
        require(previous < key and band.first == position, "outcome band order")
        require(type(band.quota) is int and 2 <= band.quota <= (64 if family_class else 16) * MAX_SCALE,
                "outcome band quota")
        weighted_quota = _u128(weighted_quota + band.quota * (1 if family_class else 4), "outcome quota sum")
        position += band.quota
        previous = key
    require(position == schedule.rows, "outcome row count")
    q = _u128(16 * weighted_quota, "outcome weight divisor")
    q_square = _u128(q * q, "outcome weight square")
    successes = [0, 0]
    veto = True
    counts = iter(counts)
    missing = object()
    for band in schedule.bands:
        p = 1 if band.family.class_ else 4
        n = band.quota
        count = next(counts, missing)
        require(count is not missing, "outcome band count")
        require(len(count) in (3, 4) and all(type(x) is int and 0 <= x <= n for x in count),
                "outcome verdict counts")
        wins, losses, both = count[:3]
        if len(count) == 4:
            require(sum(count) == n, "outcome verdict quota")
        else:
            require(wins + losses + both <= n, "outcome verdict counts")
        diff = wins - losses
        successes[0] = _u128(successes[0] + p * (losses + both), "outcome success sum")
        successes[1] = _u128(successes[1] + p * (wins + both), "outcome success sum")
        # With bounded band quotas the terms of this subtraction fit u128.
        spread = n * (wins + losses) - diff * diff
        numerator = (F * p)**2 * spread
        divisor = (n - 1) * q_square
        variance = _u128(variance + _ceil_ratio(numerator, divisor), "variance sum")
        veto &= 64 * diff >= -n
    require(next(counts, missing) is missing, "outcome band count")
    standard_error = _standard_error(variance)
    q = max(q, 1)
    divisor = _u128(UTILITY_DIVISOR * q, "endpoint divisor")
    endpoints = []
    for x, success in zip(base, successes):
        stored = _signed_magnitude(q * x, "stored endpoint product")
        generated = _u128(UTILITY_DIVISOR * F * success, "generated endpoint product")
        combined = _signed_magnitude(stored + generated, "endpoint numerator")
        endpoints.append(_i64(rn(combined, divisor), "endpoint width"))
    return tuple(endpoints), standard_error, veto


class Price:
    def __init__(self, work, base_panel, service, *, reveal_bytes=65536, score_unit=720000000000000, exponent=0):
        require(0 < score_unit < 2**128 and 0 <= exponent < 2**64, "outcome score budget")
        self.base_panel, self.service, self.unit, self.exp = base_panel, service, score_unit, exponent
        self.base_bytes = 80248 + reveal_bytes + 56
        self.jobs = []
        for width in (512, 8192):
            costs = []
            for factor in FACTORS:
                try:
                    n, g = width * factor, 128 * factor
                    costs.append(work.generation(n, g) + 268435456 * factor)
                except ValueError:
                    costs.append(None)
            self.jobs.append(tuple(costs))

    def panel(self, schedule):
        work, size = self.base_panel, self.base_bytes
        for band in schedule.bands:
            cost = self.jobs[band.family.class_][band.level]
            require(cost is not None, "outcome context")
            work += cost * band.quota
            size += (43 + 1024 * band.factor) * band.quota
        return work, size

    def slots(self, panel):
        work, size = panel
        require(0 < work < 2**128 and 0 < size < 2**128, "outcome comparison reserve")
        # A u128 divisor with a 192-bit exponent leaves at least u64::MAX slots.
        power = 1 << min(self.exp, 192)
        return min(power, max(1, self.unit * power // work - 1), 1048576 * power // size, 2**64 - 1)

    def scale(self, counts, previous):
        minimum = 2 if any(any(row[1:]) for row in counts) else 1
        limit = min(MAX_SCALE, max(2 * previous, minimum))
        # Charges have bounded widths. No big integer allocation for a large exponent.
        power = 1 << min(self.exp, 128)
        while limit >= minimum:
            work, size = self.base_panel, self.base_bytes
            rows = BASE_ROWS
            valid = True
            for class_, row in enumerate(counts):
                for level, count in enumerate(row):
                    cost = self.jobs[class_][level]
                    if not count:
                        continue
                    if cost is None:
                        valid = False
                        break
                    jobs = count * limit * (64 if class_ else 16) // 2
                    rows += jobs
                    work += jobs * cost
                    size += jobs * (43 + 1024 * FACTORS[level])
            reserved = (limit + 2) * work + 1073741824 + self.service
            envelope = (limit + 1) * size
            # The comparison stream has u64 counts and byte lengths.
            if (valid and (limit + 1) * rows <= MAX_U64
                    and envelope <= MAX_U64 and limit + 1 <= power and reserved < 2**128
                    and reserved <= self.unit * power and envelope <= 1048576 * power):
                return limit
            limit //= 2
        return 0


@dataclass(frozen=True)
class Observation:
    id: int
    level: int
    first_jobs: tuple

    def __post_init__(self):
        object.__setattr__(self, "first_jobs", tuple(self.first_jobs))


@dataclass(frozen=True)
class CheckedHeight:
    height: int
    regular_baseline: tuple = ()

    def __post_init__(self):
        object.__setattr__(self, "regular_baseline", tuple(self.regular_baseline))


@dataclass(frozen=True)
class Difficulty:
    plan: Plan
    comparable_since: int
    last_update: int | None = None
    plan_since: int | None = None

    def __post_init__(self):
        if self.plan_since is None:
            object.__setattr__(self, "plan_since", self.comparable_since)

    def _accounted_through(self):
        return max(self.plan_since, self.last_update or 0)

    def successor(self, old, new, *, rules_upgrade, height, clock=DELIVERY_RULES, origin=0):
        through = self._accounted_through()
        require(through <= height <= MAX_U64 and (not old.enabled or height <= clock.next_close(through, origin)),
                "outcome delivery window out of sequence")
        plan = self.plan.successor(old, new, rules_upgrade=rules_upgrade)
        return self if old == new else replace(self, plan=plan, comparable_since=height, plan_since=height)

    def evidence_start(self, end, clock, origin):
        first = end - 2 * clock.window + 1
        if first >= max(origin + 1, self.comparable_since):
            return first

    def update(self, registry, height, history, price, *, clock=DELIVERY_RULES, origin=0):
        self.plan.validate(registry)
        t = clock.window_end(height, origin)
        require(t is not None and height <= MAX_U64, "outcome delivery update height")
        require(height == clock.next_close(self._accounted_through(), origin), "outcome delivery window out of sequence")
        enabled = registry.enabled
        if not enabled:
            return replace(self, last_update=height)
        levels = dict((f.id, e) for f, e in zip(registry.families, self.plan.levels))
        qualified = {f.id: [0, 0] for f in enabled}
        first = self.evidence_start(t, clock, origin)
        if first is not None:
            if len(history) != 2 * clock.window:
                raise Pending("missing checked outcome history")
            for offset, row in enumerate(history):
                if row.height != first + offset:
                    raise Pending("missing checked outcome history")
                ids = tuple(record.id for record in row.regular_baseline)
                require(ids == tuple(sorted(set(ids))), "outcome observation order")
                for record in row.regular_baseline:
                    require(type(record.id) is int and record.id in levels and type(record.level) is int
                            and 0 <= record.level < len(FACTORS) and len(record.first_jobs) == OUTCOME_PROBES
                            and all(type(value) is bool for value in record.first_jobs), "outcome observation")
                    if (record.id in qualified and record.level == levels[record.id]
                            and sum(record.first_jobs) >= OUTCOME_PASS):
                        qualified[record.id][offset // clock.window] += 1
        counts = [[0] * len(FACTORS) for _ in range(2)]
        for family in enabled:
            counts[family.class_][0] += 1
            counts[family.class_][levels[family.id]] += 1
        start = ((t - origin) // clock.window) % len(enabled)
        for family in enabled[start:] + enabled[:start]:
            level = levels[family.id]
            if level == len(FACTORS) - 1 or min(qualified[family.id]) < OUTCOME_HEIGHTS:
                continue
            row = counts[family.class_]
            row[level] -= 1
            row[level + 1] += 1
            if price.scale(counts, self.plan.scale):
                levels[family.id] += 1
            else:
                row[level] += 1
                row[level + 1] -= 1
        scale = price.scale(counts, self.plan.scale)
        return replace(self, plan=Plan(scale, tuple(levels[f.id] for f in registry.families)), last_update=height)


@dataclass(frozen=True)
class ExamBridge:
    prior: bytes
    pool: bytes
    evidence: bytes

    def encode(self):
        require(all(len(value) == 32 for value in (self.prior, self.pool, self.evidence)))
        return b"\x01\x00" + self.prior + self.pool + self.evidence + b"\x01\x01"

    @classmethod
    def decode(cls, raw):
        r = Reader(raw, 100)
        r.version()
        bridge = cls(r.take(32), r.take(32), r.take(32))
        require(r.take(2) == b"\x01\x01", "outcome bridge conversion")
        r.finish()
        return bridge

    @property
    def id(self):
        return H("exam-bridge", self.encode())
