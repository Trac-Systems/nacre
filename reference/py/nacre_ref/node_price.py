"""Policy 1 prices on one layout and a frozen schedule (03:713–776), and the policy 2 safety jobs."""
from dataclasses import replace

from . import capacity
from .consensus import Pending
from .exam import SAFETY_JOBS, SAFETY_PAIR_BYTES
from .nbe import MAX_U64, require
from .node_stream import ACCEPTED_SUFFIX_BYTES, row_bounds
from .outcome import FACTORS, Price
from .scorer import _checked_work

OUTCOME_BUILD = 134217728
OUTCOME_CHECK = 134217728
SAFETY_BUILD = 134217728
SAFETY_CHECK = 134217728
SAFETY_PROMPT_IDS, SAFETY_OUTPUT_IDS = 256, 64


def safety_job(work):
    """A(X) = J(256) + 64 (J(320) - J(256)) + fixed construction and check allowances.

    One derived job on one endpoint, with no discount for stops, caches or failure.
    """
    return _checked_work(work.generation(SAFETY_PROMPT_IDS, SAFETY_OUTPUT_IDS) + SAFETY_BUILD + SAFETY_CHECK)


def safety_check(work):
    """C(X) = J(320) + 2 x 134217728: one checked safety row on one endpoint, sharing the packed load."""
    return _checked_work(work.prefix(SAFETY_PROMPT_IDS + SAFETY_OUTPUT_IDS) + SAFETY_BUILD + SAFETY_CHECK)


def mandatory_side(work, *, check_load=500):
    """K + 2 C(X): both bait rows on one endpoint of every backed pair, outside the private sample."""
    require(type(check_load) is int and 0 <= check_load, "check load")
    return _checked_work(check_load * work.packed_bytes + 2 * safety_check(work))


def sample_side(work, *, check_load=500):
    """K + 30 J(160) + 2 J(2048) + 16 J(256) + J(8256) + C(X): one sampled endpoint of a pair."""
    return _checked_work(work.check_endpoint((30, 2, 16, 1), check_load=check_load) + safety_check(work))


def safety_panel(work, graded_lengths=None):
    """The policy 0 panel plus 8A, at the maximum or with actual stored graded prefixes."""
    return _checked_work(sum(work.panel(graded_lengths).values()) + SAFETY_JOBS * safety_job(work))


def safety_layout_prices(profile):
    """capacity.layout_prices with 8A in the panel, for every 06 check that takes a layout's panel."""
    panel, service = capacity.layout_prices(profile)
    return _checked_work(panel + SAFETY_JOBS * safety_job(capacity.layout_work(profile))), service


class SafetyPrice:
    """Policy 2 reservations on one layout. Safety is mandatory, unpaid and priced even at zero scale."""

    def __init__(self, work, *, effective=capacity.Capacity(), reveal_bytes=65536, rules=capacity.CapacityRules()):
        require(type(reveal_bytes) is int and 0 <= reveal_bytes <= MAX_U64, "reveal reserve")
        self.work = work
        self.effective = effective
        self.rules = rules
        self.job = safety_job(work)
        self.small = safety_panel(work)
        self.bytes = SAFETY_PAIR_BYTES[1] + reveal_bytes + ACCEPTED_SUFFIX_BYTES

    def limits(self, live, historical_service, promised=0):
        """The policy 0 budgets with 8A in every panel, and comparison bytes in the slot bound."""
        base = capacity.score_limits(live, self.effective, self.small, historical_service, promised, self.rules)
        return replace(base, slots=self.slots())

    def slots(self):
        """The policy 1 slot rule on the panel with 8A and the policy 2 comparison bytes."""
        power = 1 << min(self.effective.score, 192)
        return min(power, max(1, self.rules.score_unit * power // self.small - 1),
                   1048576 * power // self.bytes, MAX_U64)

    def actual(self, graded_lengths):
        return safety_panel(self.work, graded_lengths)

    def sample(self, *, check_load=500):
        """One sampled endpoint: the four stored strata and one sampled safety row share one load."""
        return sample_side(self.work, check_load=check_load)

    def mandatory(self, *, check_load=500):
        """One endpoint's two bait rows, charged on every backed pair."""
        return mandatory_side(self.work, check_load=check_load)

    def dispute(self, *, check_load=500):
        """Production L + A and the local check of one safety job on one endpoint."""
        return (_checked_work(self.work.cold + self.job),
                _checked_work(self.work.check_auxiliary((), check_load=check_load) + safety_check(self.work)))


class ScheduledPrice:
    """Reserve work by band and multiplicity, with one load per endpoint."""

    def __init__(self, work, schedule, *, effective=capacity.Capacity(),
                 reveal_bytes=65536, rules=capacity.CapacityRules()):
        if schedule is None:
            raise Pending("missing policy 1 schedule")
        previous = (-1, -1)
        for band in schedule.bands:
            self._check_band(band)
            key = band.family.id, band.level
            require(previous < key, "outcome band order")
            previous = key
        _, maximum = row_bounds(schedule)
        require(type(reveal_bytes) is int and 0 <= reveal_bytes <= MAX_U64, "reveal reserve")
        require(maximum + reveal_bytes + ACCEPTED_SUFFIX_BYTES <= MAX_U64, "scheduled comparison bytes")
        self.work = work
        self.schedule = schedule
        self.effective = effective
        self.rules = rules
        self.small = sum(work.panel().values())
        self.price = Price(work, self.small, 0, reveal_bytes=reveal_bytes,
                           score_unit=rules.score_unit, exponent=effective.score)
        panel, size = self.price.panel(schedule)
        self.worst = _checked_work(panel), size

    def limits(self, live, historical_service, promised=0):
        """Only slots use the schedule. Keep the protected work floors at P₀."""
        base = capacity.score_limits(live, self.effective, self.small, historical_service, promised, self.rules)
        return replace(base, slots=self.slots())

    def slots(self):
        return self.price.slots(self.worst)

    def actual(self, graded_lengths):
        """Use actual stored graded prefixes with the full outcome reservation."""
        small = sum(self.work.panel(graded_lengths).values())
        return _checked_work(small + (self.worst[0] - self.small))

    def sample(self, quotas=(30, 2, 16, 1), *, check_load=500):
        """Use causal checks and share the packed load on this endpoint."""
        stored = self.work.check_endpoint(quotas, check_load=check_load)
        generated = sum((band.quota + 31) // 32 * self._causal(band) for band in self.schedule.bands)
        return _checked_work(stored + generated)

    def dispute(self, band, *, check_load=500):
        """Return the production and local check prices of one outcome endpoint."""
        self._check_band(band)
        work = self.price.jobs[band.family.class_][band.level]
        require(work is not None, "outcome context")
        return (_checked_work(self.work.cold + work),
                _checked_work(self.work.check_auxiliary((), check_load=check_load) + self._causal(band)))

    @staticmethod
    def _check_band(band):
        require(type(band.family.class_) is int and band.family.class_ in (0, 1)
                and type(band.level) is int and 0 <= band.level < len(FACTORS), "outcome band")

    def _causal(self, band):
        return self.work.prefix(band.input_ids + band.output_ids) + (OUTCOME_BUILD + OUTCOME_CHECK) * band.factor
