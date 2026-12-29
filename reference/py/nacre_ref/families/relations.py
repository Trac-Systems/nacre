"""Unique constraints and relational queries for generator 1."""

from dataclasses import dataclass
from itertools import chain

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter,
                  Fail, FamilyState, InputSink, InvalidRules, InvalidTurn, Job,
                  Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer
from .notation import integer_list, write_prompt
from .stream import S, U


_MAX_P = 10
_SCALAR_CELLS = 16
_QUERY_CELLS = 8 * _MAX_P + 1


@dataclass(frozen=True, slots=True)
class _Constraints(FamilyState):
    context: CheckContext
    clues: tuple[tuple[int, int, int], ...]


@dataclass(frozen=True, slots=True)
class _Relations(FamilyState):
    context: CheckContext
    a: tuple[tuple[int, int, int], ...]
    b: tuple[tuple[int, int], ...]
    threshold: int


def _draw_clues(job: Job, streams: BoundedStreams, counters: BuildCounters, p: int) -> _Constraints:
    counters.record_work(6 * _MAX_P + _SCALAR_CELLS, 4 * p)
    digits = tuple(U(streams, 10) for _ in range(p))
    vertices = tuple(streams.distinct(0, p, p))
    first, second, third = vertices[:3]
    triangle = ((first, second), (second, third), (third, first))
    tail = ((vertices[j - 1], vertices[j]) for j in range(3, p))
    clues = []
    for left, right in chain(triangle, tail):
        if left > right:
            left, right = right, left
        clues.append((left, right, checked_integer(job, digits[left] + digits[right])))

    shuffled = tuple(clues[index] for index in streams.distinct(0, p, p))
    return _Constraints(job.check_context, shuffled)


def _draw_tables(job: Job, streams: BoundedStreams, counters: BuildCounters, p: int) -> _Relations:
    # Both tables, threshold and scalar locals.
    counters.record_work(_QUERY_CELLS + _SCALAR_CELLS, 8 * p + 1)
    a = tuple((U(streams, p), U(streams, p), S(streams, 99)) for _ in range(2 * p))
    b = tuple((U(streams, p), S(streams, 99)) for _ in range(p))
    return _Relations(job.check_context, a, b, S(streams, 50))


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (12, 13):
        raise FamilyNotImplemented(job.key)
    if counters is not streams.counters or counters.job is not job or sink.job is not job or sink.written:
        raise InvalidRules("generated relations build requires its own counters and an empty job sink")

    p = 3 + job.key.level
    words = 3 * p if family == 12 else 8 * p + 1
    if words > job.reservations.words - counters.snapshot()[Counter.WORDS]:
        raise InvalidRules("generated job words bound")
    if family == 12:
        state = _draw_clues(job, streams, counters, p)
        write_prompt(job, chain.from_iterable(state.clues), sink)
        return state
    tables = _draw_tables(job, streams, counters, p)
    write_prompt(job, chain(chain.from_iterable(chain(tables.a, tables.b)), (tables.threshold,)), sink)
    return tables


def _check_clues(state: _Constraints, submitted: tuple[int, ...]) -> bool:
    job = state.context
    valid = True
    for left, right, label in state.clues:
        if not 0 <= left < right < len(submitted):
            raise InvalidRules("generated clue index range")
        total = checked_integer(job, submitted[left] + submitted[right])
        valid &= total == label
    return valid


def _check_join(state: _Relations, submitted: tuple[int, ...], p: int) -> bool:
    job = state.context
    counts, sums = [0] * p, [0] * p
    for key, group, x in state.a:
        if not 0 <= group < p:
            raise InvalidRules("generated join group range")
        for other_key, y in state.b:
            if key == other_key and checked_integer(job, x + y) >= state.threshold:
                counts[group] = checked_integer(job, counts[group] + 1)
                product = checked_integer(job, x * y)
                sums[group] = checked_integer(job, sums[group] + product)

    valid = True
    for group, (count, total) in enumerate(zip(counts, sums)):
        offset = 2 * group
        count, total = checked_i64(count), checked_i64(total)
        valid &= (count, total) == (submitted[offset], submitted[offset + 1])
    return valid


def check(job: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    family = job.key.family
    if job.key.generator != 1 or family not in (12, 13):
        raise FamilyNotImplemented(job.key)
    expected_type = _Constraints if family == 12 else _Relations
    if not isinstance(state, expected_type) or state.context is not job or counters.job is not job:
        raise InvalidRules("generated relations check resources belong to a different job")
    if not isinstance(turn, Answer):
        return Fail()

    p = 3 + job.key.level
    # Reserve the retained input, the fixed-arity scan's list and tuple,
    # and scalar locals. The join reuses the list allowance for its two totals.
    clues = isinstance(state, _Constraints)
    cells = (0 if clues else _QUERY_CELLS) + 4 * _MAX_P + _SCALAR_CELLS
    counters.record_work(cells, 0)
    try:
        submitted = integer_list(job, turn.text, p if clues else 2 * p, I64_MIN, I64_MAX)
    except InvalidTurn:
        return Fail()
    if clues:
        counters.record_work(cells, p)
        if any(not 0 <= digit <= 9 for digit in submitted):
            return Fail()
        counters.record_work(cells, p)
        valid = _check_clues(state, submitted)
    else:
        counters.record_work(cells, 2 * p * p + 3 * p)
        valid = _check_join(state, submitted, p)
    return Pass() if valid else Fail()
