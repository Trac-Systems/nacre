"""Exact weighted moments and classification for generator 1."""

from dataclasses import dataclass
from itertools import chain

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext,
                  Fail, FamilyState, InputSink, InvalidRules, InvalidTurn, Job,
                  Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer, reduce_rational
from .notation import integer_list, write_prompt
from .stream import P, S, U


_MAX_ANSWER_FIELDS = 7
_CHECK_CELLS = 2 * _MAX_ANSWER_FIELDS + 5 + 5
_THRESHOLD_COUNT = 101


@dataclass(frozen=True, slots=True)
class _State(FamilyState):
    context: CheckContext
    rows: tuple[tuple[int, int], ...]
    parameter: int  # Selected row for family 6, supplied threshold for family 31.


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (6, 31):
        raise FamilyNotImplemented(job.key)

    row_count = 2 * (3 + job.key.level)
    counters.record_work(2 * row_count + 1, 2 * row_count)
    if family == 6:
        rows = tuple((S(streams, 99), P(streams, 9)) for _ in range(row_count))
        parameter = U(streams, row_count)
    else:
        rows = tuple((U(streams, 100), U(streams, 2)) for _ in range(row_count))
        parameter = U(streams, 100)
    write_prompt(job, chain(chain.from_iterable(rows), (parameter,)), sink)
    return _State(job.check_context, rows, parameter)


def _weighted_moments(state: _State, counters: StageCounters, live_cells: int) -> tuple[int, ...]:
    job = state.context
    counters.record_work(live_cells, len(state.rows))
    if not 0 <= state.parameter < len(state.rows):
        raise InvalidRules("generated selected row range")
    boundary = state.rows[state.parameter][0]
    equal = tail = weight_sum = first = second = 0
    for value, weight in state.rows:
        weight_sum = checked_integer(job, weight_sum + weight)
        weighted_value = checked_integer(job, weight * value)
        first = checked_integer(job, first + weighted_value)
        weighted_square = checked_integer(job, weighted_value * value)
        second = checked_integer(job, second + weighted_square)
        if value == boundary:
            equal = checked_integer(job, equal + weight)
        if value >= boundary:
            tail = checked_integer(job, tail + weight)

    scaled_second = checked_integer(job, weight_sum * second)
    first_squared = checked_integer(job, first * first)
    variance_numerator = checked_integer(job, scaled_second - first_squared)
    variance_denominator = checked_integer(job, weight_sum * weight_sum)

    probability = reduce_rational(job, equal, tail, counters, live_cells=live_cells)
    mean = reduce_rational(job, first, weight_sum, counters, live_cells=live_cells)
    variance = reduce_rational(job, variance_numerator, variance_denominator, counters, live_cells=live_cells)
    return (*probability, *mean, *variance)


def _classification(state: _State, counters: StageCounters, live_cells: int) -> tuple[int, ...]:
    job = state.context
    row_count = len(state.rows)
    counters.record_work(live_cells, row_count + _THRESHOLD_COUNT * (1 + row_count) + 4)
    counts = [0, 0, 0, 0]
    squared_errors = 0
    for score, label in state.rows:
        predicted = int(score >= state.parameter)
        actual_offset = checked_integer(job, 2 * label)
        index = checked_integer(job, actual_offset + predicted)
        counts[index] = checked_integer(job, counts[index] + 1)
        target = checked_integer(job, 100 * label)
        residual = checked_integer(job, score - target)
        squared_error = checked_integer(job, residual * residual)
        squared_errors = checked_integer(job, squared_errors + squared_error)

    best_threshold = 0
    best_errors = row_count
    for threshold in range(_THRESHOLD_COUNT):
        errors = 0
        for score, label in state.rows:
            errors = checked_integer(job, errors + ((score >= threshold) != label))
        if errors < best_errors:
            best_errors = errors
            best_threshold = threshold

    denominator = checked_integer(job, 10_000 * row_count)
    mse = reduce_rational(job, squared_errors, denominator, counters, live_cells=live_cells)
    return (*(checked_i64(count) for count in counts), *mse, checked_i64(best_threshold))


def _answer_fields(state: _State, counters: StageCounters) -> tuple[int, ...]:
    live_cells = 2 * len(state.rows) + 1 + _CHECK_CELLS
    if state.context.key.family == 6:
        return _weighted_moments(state, counters, live_cells)
    return _classification(state, counters, live_cells)


def check(job: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    if job.key.generator != 1 or job.key.family not in (6, 31):
        raise FamilyNotImplemented(job.key)
    if not isinstance(state, _State) or state.context is not job or counters.job is not job:
        raise InvalidRules("generated moments check resources belong to a different job")
    if not isinstance(turn, Answer):
        return Fail()

    arity = 6 if job.key.family == 6 else 7
    counters.record_work(2 * len(state.rows) + 1 + _CHECK_CELLS, 0)
    try:
        submitted = integer_list(job, turn.text, arity, I64_MIN, I64_MAX)
    except InvalidTurn:
        return Fail()
    expected = _answer_fields(state, counters)
    return Pass() if submitted == expected else Fail()
