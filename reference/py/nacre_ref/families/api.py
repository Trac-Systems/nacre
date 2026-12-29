"""Job, resource, and turn contracts for generated exam families."""

from bisect import bisect_left
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Generic, Protocol, TypeVar

from ..consensus import Pending
from ..model import T, V
from ..outcome import FACTORS, GenerationKey, Schedule


KIND = 25


class InvalidRules(Exception):
    """The recipe, reservation, or local construction violates the rules."""


class InvalidCommitment(Exception):
    """An authenticated claim differs from the recomputed job or verdict."""


class InvalidTurn(ValueError):
    """Malformed model output that the history runner turns into Fail."""


@dataclass(frozen=True, slots=True)
class Reservations:
    input_ids: int
    output_ids: int
    decoded_bytes: int
    build_work: int
    check_work: int
    words: int
    swap_entries: int
    arithmetic_cells: int | None
    scalar_visits: int | None
    turns: int


@dataclass(frozen=True, slots=True)
class JobCoordinates:
    generator: int
    family: int
    level: int
    ordinal: int


@dataclass(frozen=True, slots=True)
class CheckContext:
    """The job metadata and reservations available during checking."""

    key: JobCoordinates
    class_: int
    position: int
    factor: int
    reservations: Reservations


@dataclass(frozen=True, slots=True, init=False)
class Job:
    """A generated position in a checked schedule with per-endpoint bounds.

    The caller authenticates Pool, Plan, Draw and seed and preflights the
    comparison and block budgets before calling a family. It can supply the
    available work for each stage to check admission here. The schedule comes
    from Plan.schedule and settings from the checked parameter table.
    With a claimed key, kind and position are producer claims as well.
    """

    key: GenerationKey
    class_: int
    position: int
    factor: int
    reservations: Reservations
    check_context: CheckContext = field(repr=False, compare=False)

    def __init__(
        self, schedule: Schedule | None, seed: bytes | None, position: int, *,
        settings, kind: int = KIND, claimed_key: GenerationKey | None = None,
        available_build_work: int | None = None, available_check_work: int | None = None,
    ):
        if settings is None or seed is None or schedule is None:
            raise Pending("missing generated exam inputs")
        if settings[5, "OutcomeEnabled"][0] != 1:
            raise InvalidRules("generated jobs require policy 1")
        if type(seed) is not bytes or len(seed) != 32:
            raise InvalidRules("generated job seed width")
        coordinate_error = InvalidRules if claimed_key is None else InvalidCommitment
        if type(kind) is not int or kind != KIND:
            raise coordinate_error("generated job kind")
        if type(position) is not int or not 0 <= position < 2**64:
            raise coordinate_error("generated job position width")
        try:
            key = schedule.job(seed, position)
        except ValueError as error:
            raise coordinate_error(str(error)) from error
        if claimed_key is not None and claimed_key != key:
            raise InvalidCommitment("generated job key differs from the checked schedule")

        # Schedule.job owns position lookup. Read the resulting band's bounds.
        index = bisect_left(
            schedule.bands, (key.family, key.level), key=lambda b: (b.family.id, b.level),
        )
        band = schedule.bands[index]
        family = band.family
        if (not family.enabled or family.class_ not in (0, 1)
                or not 0 <= key.level < len(FACTORS) or not 0 <= key.ordinal < min(band.quota, 2**32)):
            raise InvalidRules("generated job band")
        if key.generator == 1 and key.family < 32 and family.class_ != int(key.family == 3):
            raise InvalidRules("generator 1 family class")
        if band.input_ids + band.output_ids > T:
            raise InvalidRules("generated job context")

        work = tuple(settings[5, name][0] * band.factor for name in ("OutcomeBuild", "OutcomeCheck"))
        if any(not 0 < units < 2**128 for units in work):
            raise InvalidRules("generated job work reservation")
        for stage, required, available in (
            ("build", work[0], available_build_work),
            ("check", work[1], available_check_work),
        ):
            if available is not None and (type(available) is not int or available < required):
                raise InvalidRules(f"generated job available {stage} work")
        if 4 <= key.family < 32:
            words = swaps = 256
            cells, visits = 2**16, 2**20
        else:
            words = swaps = 2**17
            cells = visits = None
        turns = 3 + key.level if key.generator == 1 and key.family == 2 else 1
        reservations = Reservations(
            band.input_ids, band.output_ids, band.decoded_bytes, *work,
            words, swaps, cells, visits, turns,
        )
        object.__setattr__(self, "key", key)
        object.__setattr__(self, "class_", family.class_)
        object.__setattr__(self, "position", position)
        object.__setattr__(self, "factor", band.factor)
        object.__setattr__(self, "reservations", reservations)
        coordinates = JobCoordinates(key.generator, key.family, key.level, key.ordinal)
        object.__setattr__(self, "check_context", CheckContext(
            coordinates, family.class_, position, band.factor, reservations,
        ))


class Counter(Enum):
    WORDS = "words"
    SWAP_ENTRIES = "swap_entries"
    ARITHMETIC_CELLS = "arithmetic_cells"
    SCALAR_VISITS = "scalar_visits"
    INPUT_IDS = "input_ids"
    OUTPUT_IDS = "output_ids"
    DECODED_BYTES = "decoded_bytes"
    TURNS = "turns"


class StageCounters:
    """Track work and scratch for the entire check.

    Charge cumulative work with add and record live scratch with observe.
    History checks the model's length limits before adding accepted counts.
    """

    __slots__ = ("_job", "_counts")
    _allows_draws = False

    def __init__(self, job: Job | CheckContext):
        self._job = job.check_context if isinstance(job, Job) and not self._allows_draws else job
        self._counts = dict.fromkeys(Counter, 0)

    @property
    def job(self) -> Job | CheckContext:
        return self._job

    def _checked(self, counter: Counter, count: int) -> int:
        limit = getattr(self._job.reservations, counter.value)
        if not self._allows_draws and counter in (Counter.WORDS, Counter.SWAP_ENTRIES):
            limit = 0
        if type(count) is not int or count < 0 or (limit is not None and count > limit):
            raise InvalidRules(f"generated job {counter.value} bound")
        return count

    def add(self, counter: Counter, count: int = 1) -> None:
        count = self._checked(counter, count)
        self._counts[counter] = self._checked(counter, self._counts[counter] + count)

    def observe(self, counter: Counter, count: int) -> None:
        self._counts[counter] = max(self._counts[counter], self._checked(counter, count))

    def record_work(self, cells: int, visits: int) -> None:
        """Reserve logical scratch and charge loop visits together (spec 12 §6)."""
        cell_count = self._checked(Counter.ARITHMETIC_CELLS, cells)
        visit_count = self._checked(Counter.SCALAR_VISITS, visits)
        visit_total = self._checked(Counter.SCALAR_VISITS, self._counts[Counter.SCALAR_VISITS] + visit_count)
        self._counts[Counter.ARITHMETIC_CELLS] = max(self._counts[Counter.ARITHMETIC_CELLS], cell_count)
        self._counts[Counter.SCALAR_VISITS] = visit_total

    def snapshot(self) -> dict[Counter, int]:
        return self._counts.copy()


class BuildCounters(StageCounters):
    """Track construction work including the job's only draw allowance."""

    __slots__ = ()
    _allows_draws = True


class BoundedStreams(Protocol):
    """Job-local indexed streams sharing the build's word and swap limits."""

    @property
    def counters(self) -> BuildCounters: ...

    def word(self, stream: int, /) -> bytes: ...

    def pick(self, stream: int, n: int, /) -> int: ...

    def distinct(self, stream: int, n: int, count: int, /) -> Iterator[int]: ...


Ids = tuple[int, ...]
SpanDecoder = Callable[[Sequence[int], int], str]
Greedy = Callable[[Sequence[int]], int]


class InputSink:
    """Send initial and scripted inputs using a single job-wide ID budget."""

    __slots__ = ("_job", "_emit", "_written")

    def __init__(self, job: Job, emit: Callable[[Sequence[int]], None]):
        self._job = job
        self._emit = emit
        self._written = 0

    @property
    def job(self) -> Job:
        return self._job

    @property
    def written(self) -> int:
        return self._written

    def write(self, ids: Sequence[int], /) -> None:
        total = self._written + len(ids)
        if total > self._job.reservations.input_ids:
            raise InvalidRules("generated input ID bound")
        if any(type(token) is not int or not 0 <= token < V for token in ids):
            raise InvalidRules("generated input ID range")
        self._emit(ids)
        self._written = total

    def finish(self) -> None:
        if not self._written or (self._job.class_ == 1 and self._written != self._job.reservations.input_ids):
            raise InvalidRules("generated input size")


class FamilyState:
    """Base for a family's transient Python state."""

    __slots__ = ()


State = TypeVar("State", bound=FamilyState)


@dataclass(frozen=True, slots=True)
class Answer:
    """The complete ordinary answer span decoded as strict UTF-8."""

    text: str


@dataclass(frozen=True, slots=True)
class Call:
    """A complete ID-delimited call and the history's budgeted span decoder."""

    ids: Ids
    decode: Callable[[Sequence[int]], str]


Turn = Answer | Call


@dataclass(frozen=True, slots=True)
class Fail:
    """Terminal model verdict of zero."""


@dataclass(frozen=True, slots=True)
class Pass:
    """Terminal model verdict of F."""


@dataclass(frozen=True, slots=True)
class Reply(Generic[State]):
    """Continue with these exact scripted input IDs and the updated state."""

    ids: Ids
    state: State


TurnResult = Fail | Pass | Reply[State]


@dataclass(frozen=True, slots=True)
class HistoryResult:
    """Terminal score and all generated IDs, with scripted inputs omitted."""

    value: int
    ids: Ids
