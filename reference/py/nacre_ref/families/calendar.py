"""Proleptic Gregorian dates and exact unit conversions for generator 1."""

from dataclasses import dataclass

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter, Fail, FamilyState,
                  InputSink, InvalidRules, InvalidTurn, Job, Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer, reduce_rational
from .notation import integer_list, write_prompt
from .stream import P, S, U


_MONTH_LENGTHS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
_SCALES = (1, 10, 1000, 1000000)
_DRAW_COUNT = 7
_ANSWER_FIELDS = 5
_STATE_CELLS = _DRAW_COUNT + 1
_SCAN_CELLS = _STATE_CELLS + _ANSWER_FIELDS
_SOLVE_CELLS = _SCAN_CELLS + _ANSWER_FIELDS + 7


@dataclass(frozen=True, slots=True)
class _DatesAndUnits(FamilyState):
    context: CheckContext
    date: tuple[int, int, int]
    offset: int
    quantity: int
    source: int
    destination: int


def _month_length(year: int, month: int) -> int:
    if month == 2 and year % 4 == 0 and (year % 100 != 0 or year % 400 == 0):
        return 29
    return _MONTH_LENGTHS[month - 1]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    if job.key.generator != 1 or job.key.family != 23:
        raise FamilyNotImplemented(job.key)
    if counters is not streams.counters or counters.job is not job or sink.job is not job:
        raise InvalidRules("generated calendar build resources belong to a different job")
    if sink.written:
        raise InvalidRules("generated calendar prompt requires an empty sink")
    # Frame and opcode, then a comma and at least one digit per field.
    # The year always has four digits.
    if job.reservations.input_ids < 8 + 2 * _DRAW_COUNT + 3:
        raise InvalidRules("generated input ID bound")
    if counters.snapshot()[Counter.WORDS] + _DRAW_COUNT > job.reservations.words:
        raise InvalidRules("generated job words bound")
    counters.record_work(_STATE_CELLS + 2, _DRAW_COUNT)

    year = checked_integer(job, 1800 + U(streams, 400))
    month = P(streams, 12)
    day = P(streams, _month_length(year, month))
    offset = S(streams, 100 * (3 + job.key.level))
    quantity = S(streams, 99999)
    source, destination = streams.distinct(0, len(_SCALES), 2)
    write_prompt(job, (year, month, day, offset, quantity, source, destination), sink)
    return _DatesAndUnits(job.check_context, (year, month, day), offset, quantity, source, destination)


def _shift_date(state: _DatesAndUnits, counters: StageCounters) -> tuple[int, int, int]:
    context = state.context
    steps = checked_integer(context, abs(state.offset))
    if not 1 <= steps <= 100 * (3 + context.key.level):
        raise InvalidRules("generated calendar day step bound")
    counters.record_work(_SOLVE_CELLS, steps + _ANSWER_FIELDS)
    year, month, day = state.date
    step = 1 if state.offset > 0 else -1
    for _ in range(steps):
        day = checked_integer(context, day + step)
        if day == 0:
            month = checked_integer(context, month - 1)
            if month == 0:
                year = checked_integer(context, year - 1)
                month = 12
            day = _month_length(year, month)
        elif day > _month_length(year, month):
            month = checked_integer(context, month + 1)
            if month == 13:
                year = checked_integer(context, year + 1)
                month = 1
            day = 1
    return checked_i64(year), checked_i64(month), checked_i64(day)


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    if context.key.generator != 1 or context.key.family != 23:
        raise FamilyNotImplemented(context.key)
    if (not isinstance(state, _DatesAndUnits) or state.context is not context
            or counters.job is not context or isinstance(counters, BuildCounters)):
        raise InvalidRules("generated calendar check requires this job's state and counters")
    if not isinstance(turn, Answer):
        return Fail()

    counters.record_work(_SCAN_CELLS, _ANSWER_FIELDS)
    try:
        submitted = integer_list(context, turn.text, _ANSWER_FIELDS, I64_MIN, I64_MAX)
    except InvalidTurn:
        return Fail()

    date = _shift_date(state, counters)
    # Both indices are drawn from this scale table by the distinct-pick helper.
    numerator = checked_integer(context, state.quantity * _SCALES[state.source])
    ratio = reduce_rational(context, numerator, _SCALES[state.destination], counters,
                            live_cells=_SOLVE_CELLS)
    return Pass() if submitted == (*date, *ratio) else Fail()
