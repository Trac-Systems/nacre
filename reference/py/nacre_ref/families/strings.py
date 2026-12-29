"""Alignment, patterns, and encoding for generator 1."""

from dataclasses import dataclass
from itertools import chain

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter,
                  Fail, FamilyState, InputSink, InvalidRules, InvalidTurn, Job,
                  Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer
from .notation import integer_list, write_prompt
from .stream import U


_SCALAR_POPULATION = 0xD800
_WILDCARD = 4
_MAX_P = 10
_MAX_WORD = 4 * _MAX_P
_MAX_FIELDS = 2 + 6 * _MAX_P
_CHECK_SCRATCH = 16


@dataclass(frozen=True, slots=True)
class _Alignment(FamilyState):
    context: CheckContext
    left: tuple[int, ...]
    right: tuple[int, ...]
    pattern: tuple[int, int]


@dataclass(frozen=True, slots=True)
class _Encoding(FamilyState):
    context: CheckContext
    word: tuple[int, ...]
    pattern: tuple[int, ...]
    scalars: tuple[int, ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (18, 22):
        raise FamilyNotImplemented(job.key)

    p = 3 + job.key.level
    size = 8 * p + 2 if family == 18 else 6 * p
    if size > job.reservations.words - counters.snapshot()[Counter.WORDS]:
        raise InvalidRules("generated job words bound")
    counters.record_work(size + 2, size)
    word = tuple(U(streams, 4) for _ in range(4 * p))
    if family == 18:
        right = tuple(U(streams, 4) for _ in range(4 * p))
        pair = (U(streams, 4), U(streams, 4))
        write_prompt(job, chain(word, right, pair), sink)
        return _Alignment(job.check_context, word, right, pair)

    pattern = tuple(U(streams, 5) for _ in range(p))
    scalars = tuple(U(streams, _SCALAR_POPULATION) for _ in range(p))
    write_prompt(job, chain(word, pattern, scalars), sink)
    return _Encoding(job.check_context, word, pattern, scalars)


def _pair_count(context: CheckContext, word: tuple[int, ...], pattern: tuple[int, int]) -> int:
    first, second = pattern
    count = 0
    for start in range(len(word) - 1):
        matches = word[start] == first and word[start + 1] == second
        count = checked_integer(context, count + matches)
    return checked_i64(count)


def _alignment(state: _Alignment, live_cells: int, counters: StageCounters) -> tuple[int, ...]:
    context = state.context
    width = len(state.right) + 1
    height = len(state.left) + 1
    pairs = len(state.left) - 1 + len(state.right) - 1
    counters.record_work(live_cells + 2 * (_MAX_WORD + 1), width * height + pairs)

    previous = [checked_integer(context, -2 * column) for column in range(width)]
    for row, left in enumerate(state.left, 1):
        current = [checked_integer(context, -2 * row)]
        for column, right in enumerate(state.right, 1):
            diagonal = checked_integer(context, previous[column - 1] + (2 if left == right else -1))
            top = checked_integer(context, previous[column] - 2)
            across = checked_integer(context, current[column - 1] - 2)
            current.append(max(diagonal, top, across))
        previous = current

    return (checked_i64(previous[-1]), _pair_count(context, state.left, state.pattern),
            _pair_count(context, state.right, state.pattern))


def _utf8_octets(scalar: int) -> tuple[int, ...]:
    # The draw keeps the scalar below the surrogate range. The masks and shifts
    # keep every intermediate within 16 bits and each result within one byte.
    if scalar <= 0x7F:
        return (checked_i64(scalar),)
    low = 0x80 | (scalar & 0x3F)
    if scalar <= 0x7FF:
        return checked_i64(0xC0 | (scalar >> 6)), checked_i64(low)
    middle = 0x80 | ((scalar >> 6) & 0x3F)
    return checked_i64(0xE0 | (scalar >> 12)), checked_i64(middle), checked_i64(low)


def _encoding(state: _Encoding, counters: StageCounters) -> tuple[int, ...]:
    starts = len(state.word) - len(state.pattern) + 1
    counters.record_work(0, starts * (1 + len(state.pattern)) + len(state.scalars))

    fields = [0]
    for start in range(starts):
        matches = True
        for offset, symbol in enumerate(state.pattern):
            matches &= symbol == _WILDCARD or symbol == state.word[start + offset]
        if matches:
            fields.append(checked_i64(start))
    fields[0] = checked_i64(len(fields) - 1)
    for scalar in reversed(state.scalars):
        octets = _utf8_octets(scalar)
        counters.record_work(0, len(octets))
        fields.extend(octets)
    return tuple(fields)


def check(job: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    family = job.key.family
    if job.key.generator != 1 or family not in (18, 22):
        raise FamilyNotImplemented(job.key)
    state_type = _Alignment if family == 18 else _Encoding
    if (not isinstance(state, state_type) or state.context is not job or
            counters.job is not job or isinstance(counters, BuildCounters)):
        raise InvalidRules("generated string check resources belong to a different job")
    if not isinstance(turn, Answer):
        return Fail()

    p = 3 + job.key.level
    operands = 8 * p + 2 if family == 18 else 6 * p
    live_cells = operands + 2 * _MAX_FIELDS + _CHECK_SCRATCH
    counters.record_work(live_cells, 0)
    expected = (_alignment(state, live_cells, counters) if isinstance(state, _Alignment)
                else _encoding(state, counters))
    try:
        submitted = integer_list(job, turn.text, len(expected), I64_MIN, I64_MAX)
    except InvalidTurn:
        return Fail()
    counters.record_work(live_cells, len(expected))
    return Pass() if submitted == expected else Fail()
