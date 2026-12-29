"""Exact algebra and rational linear algebra for generated exam families 4 and 5."""

from collections.abc import Sequence
from dataclasses import dataclass
from itertools import chain

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, CheckContext, Fail, FamilyState, InputSink,
                  InvalidRules, Job, Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_integer, reduce_rational
from .notation import integer_list, write_prompt
from .stream import P, S, U


_MAX_P = 10
_MAX_COEFFICIENTS = 2 * _MAX_P + 1
_POLYNOMIAL_CELLS = 2 + 2 * (_MAX_P + 1) + _MAX_COEFFICIENTS
_ROW_CELLS = _MAX_P * (_MAX_P + 1)
_SCALAR_CELLS = 16


@dataclass(frozen=True, slots=True)
class _Polynomial(FamilyState):
    context: CheckContext
    operation: int
    shift: int
    a: tuple[int, ...]
    b: tuple[int, ...]
    points: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class _LinearSystem(FamilyState):
    context: CheckContext
    rows: tuple[tuple[int, ...], ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: StageCounters) -> FamilyState:
    p = 3 + job.key.level
    if job.key.generator == 1:
        if job.key.family == 4:
            return _generate_polynomial(job, p, streams, sink, counters)
        if job.key.family == 5:
            return _generate_linear(job, p, streams, sink, counters)
    raise FamilyNotImplemented(job.key)


def _generate_polynomial(
    job: Job, p: int, streams: BoundedStreams, sink: InputSink, counters: StageCounters,
) -> _Polynomial:
    # Two coefficient arrays, the points, operation and shift, and draw scratch.
    counters.record_work(_POLYNOMIAL_CELLS + _SCALAR_CELLS, 4 * p + 5)
    operation, shift = U(streams, 3), P(streams, 9)
    a = tuple(S(streams, 9) for _ in range(p + 1))
    b = tuple(S(streams, 9) for _ in range(p + 1))
    points = tuple(streams.distinct(1, 32, 2*p + 1))
    write_prompt(job, chain((operation, shift), a, b), sink)
    return _Polynomial(job.check_context, operation, shift, a, b, points)


def _generate_linear(
    job: Job, p: int, streams: BoundedStreams, sink: InputSink, counters: StageCounters,
) -> _LinearSystem:
    # Triangle draws, right sides, shuffle and augmented row copies.
    counters.record_work(2 * _ROW_CELLS + _MAX_P + _SCALAR_CELLS,
                         p * (p + 1) // 2 + 2 * p + p * (_MAX_P + 1))
    matrix = [[0] * p for _ in range(p)]
    for pivot, row in enumerate(matrix):
        for column in range(pivot):
            row[column] = S(streams, 3)
        row[pivot] = P(streams, 3)
    for row in matrix:
        row.append(S(streams, 9))
    rows = tuple(tuple(matrix[index]) for index in streams.distinct(0, p, p))
    write_prompt(job, chain.from_iterable(rows), sink)
    return _LinearSystem(job.check_context, rows)


def _horner(job: CheckContext, coefficients: Sequence[int], point: int) -> int:
    value = 0
    for coefficient in reversed(coefficients):
        product = checked_integer(job, value * point)
        value = checked_integer(job, product + coefficient)
    return value


def _check_polynomial(
    job: CheckContext, answer: str, state: _Polynomial, counters: StageCounters,
) -> TurnResult:
    p = 3 + job.key.level
    count = 2*p + 1
    cells = _POLYNOMIAL_CELLS + _MAX_COEFFICIENTS + _MAX_P + _SCALAR_CELLS
    counters.record_work(cells, 0)
    coefficients = integer_list(job, answer, count, I64_MIN, I64_MAX)
    counters.record_work(cells, count)
    if any(not -1024 <= coefficient <= 1024 for coefficient in coefficients):
        return Fail()

    derivative = ()
    if state.operation == 2:
        counters.record_work(cells, p)
        derivative = tuple(checked_integer(job, degree * state.a[degree])
                           for degree in range(1, p + 1))

    other_terms = p if state.operation == 2 else p + 1
    for point in state.points:
        counters.record_work(cells, 1 + count + (p + 1) + other_terms)
        a = _horner(job, state.a, point)
        if state.operation == 1:
            b = _horner(job, state.b, point)
            expected = checked_integer(job, a * b)
        else:
            denominator = checked_integer(job, point + state.shift)
            if state.operation == 0:
                b = _horner(job, state.b, point)
                total = checked_integer(job, a + b)
                expected = checked_integer(job, total * denominator)
            else:
                slope = _horner(job, derivative, point)
                product = checked_integer(job, slope * denominator)
                expected = checked_integer(job, product - a)
        if _horner(job, coefficients, point) != expected:
            return Fail()
    return Pass()


def _pivot_order(rows: tuple[tuple[int, ...], ...], p: int) -> list[tuple[int, ...]]:
    ordered: list[tuple[int, ...]] = [()] * p
    for row in rows:
        for pivot in range(p - 1, -1, -1):
            if row[pivot]:
                if ordered[pivot]:
                    raise InvalidRules("duplicate generated matrix pivot")
                ordered[pivot] = row
                break
        else:
            raise InvalidRules("missing generated matrix pivot")
    return ordered


def _check_linear(job: CheckContext, answer: str, state: _LinearSystem, counters: StageCounters) -> TurnResult:
    p = 3 + job.key.level
    scan_cells = _ROW_CELLS + 2 * _MAX_P
    counters.record_work(scan_cells, 0)
    submitted = integer_list(job, answer, 2*p, I64_MIN, I64_MAX)
    live_cells = _ROW_CELLS + 6 * _MAX_P + _SCALAR_CELLS
    counters.record_work(live_cells, p * p + p)
    rows = _pivot_order(state.rows, p)

    common = 1
    for pivot, row in enumerate(rows):
        common = checked_integer(job, common * row[pivot])

    # The reduced denominator at each step divides the prefix product of
    # diagonals. The full product therefore scales every coordinate to an integer.
    scaled: list[int] = []
    for pivot, row in enumerate(rows):
        counters.record_work(live_cells, 1 + pivot)
        numerator = checked_integer(job, common * row[p])
        for column in range(pivot):
            product = checked_integer(job, row[column] * scaled[column])
            numerator = checked_integer(job, numerator - product)
        value, remainder = divmod(numerator, row[pivot])
        value = checked_integer(job, value)
        if checked_integer(job, remainder):
            raise InvalidRules("generated coordinate scaling is inexact")
        scaled.append(value)
    counters.record_work(live_cells, p)
    expected = tuple(field for value in scaled
                     for field in reduce_rational(job, value, common, counters, live_cells=live_cells))
    counters.record_work(scan_cells, 2 * p)
    return Pass() if submitted == expected else Fail()


def check(job: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    if job.key.generator != 1 or job.key.family not in (4, 5):
        raise FamilyNotImplemented(job.key)
    if not isinstance(state, (_Polynomial, _LinearSystem)) or state.context is not job:
        raise InvalidRules("generated algebra state belongs to a different job")
    if not isinstance(turn, Answer):
        return Fail()
    if job.key.family == 4 and isinstance(state, _Polynomial):
        return _check_polynomial(job, turn.text, state, counters)
    if job.key.family == 5 and isinstance(state, _LinearSystem):
        return _check_linear(job, turn.text, state, counters)
    raise InvalidRules("generated algebra state does not match the family")
