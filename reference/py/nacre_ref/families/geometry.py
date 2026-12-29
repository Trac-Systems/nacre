"""Coordinate geometry and resource optimization for generator 1."""

from dataclasses import dataclass
from itertools import chain, combinations

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Fail, FamilyState,
                  InputSink, InvalidRules, Job, Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer, reduce_rational
from .notation import integer_list, write_prompt
from .stream import P, S


_MAX_ANSWER_FIELDS = 1 + 2 * 10


@dataclass(frozen=True, slots=True)
class _Geometry(FamilyState):
    context: CheckContext
    line: tuple[int, int, int]
    points: tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class _Optimization(FamilyState):
    context: CheckContext
    rows: tuple[tuple[int, int, int], ...]
    objective: tuple[int, int]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (7, 28):
        raise FamilyNotImplemented(job.key)
    p = 3 + job.key.level
    fields = 2 * p + 3 if family == 7 else 3 * p + 2
    counters.record_work(0, fields)

    if family == 7:
        line = S(streams, 99), S(streams, 99), S(streams, 99)
        points = tuple((S(streams, 99), S(streams, 99)) for _ in range(p))
        write_prompt(job, chain(line, chain.from_iterable(points)), sink)
        return _Geometry(job.check_context, line, points)

    rows = tuple((P(streams, 20), P(streams, 20), P(streams, 99)) for _ in range(p))
    objective = P(streams, 20), P(streams, 20)
    write_prompt(job, chain(chain.from_iterable(rows), objective), sink)
    return _Optimization(job.check_context, rows, objective)


def _determinant(context: CheckContext, a: int, b: int, c: int, d: int) -> int:
    left = checked_integer(context, a * d)
    right = checked_integer(context, b * c)
    return checked_integer(context, left - right)


def _geometry_fields(state: _Geometry, counters: StageCounters, live: int) -> tuple[int, ...]:
    context = state.context
    counters.record_work(live, len(state.points))
    a, b, c = state.line
    (x0, y0), (x1, y1), (x2, y2) = state.points[:3]
    dx1 = checked_integer(context, x1 - x0)
    dy1 = checked_integer(context, y1 - y0)
    dx2 = checked_integer(context, x2 - x0)
    dy2 = checked_integer(context, y2 - y0)
    area = _determinant(context, dx1, dy1, dx2, dy2)
    a_squared = checked_integer(context, a * a)
    b_squared = checked_integer(context, b * b)
    denominator = checked_integer(context, a_squared + b_squared)

    result = [checked_i64(area)]
    for x, y in state.points:
        ax = checked_integer(context, a * x)
        by = checked_integer(context, b * y)
        total = checked_integer(context, ax + by)
        residual = checked_integer(context, total + c)
        square = checked_integer(context, residual * residual)
        result.extend(reduce_rational(context, square, denominator, counters, live_cells=live))
    return tuple(result)


def _optimization_fields(state: _Optimization, counters: StageCounters, live: int) -> tuple[int, ...]:
    context = state.context
    s, t = state.objective
    boundaries = (*state.rows, (1, 0, 0), (0, 1, 0))
    n = len(boundaries)
    counters.record_work(live, n + n * (n - 1) // 2)

    # A vertex keeps a shared positive denominator for its coordinates and score.
    best_x, best_y, best_score, best_denominator = 0, 0, 0, 1
    for (a, b, c), (d, e, f) in combinations(boundaries, 2):
        denominator = _determinant(context, a, b, d, e)
        if denominator == 0:
            continue
        x = _determinant(context, c, b, f, e)
        y = _determinant(context, a, c, d, f)
        if denominator < 0:
            denominator = checked_integer(context, -denominator)
            x = checked_integer(context, -x)
            y = checked_integer(context, -y)
        if x < 0 or y < 0:
            continue

        counters.record_work(live, len(state.rows))
        feasible = True
        for row_a, row_b, row_c in state.rows:
            ax = checked_integer(context, row_a * x)
            by = checked_integer(context, row_b * y)
            total = checked_integer(context, ax + by)
            limit = checked_integer(context, row_c * denominator)
            if total > limit:
                feasible = False
        if not feasible:
            continue

        sx = checked_integer(context, s * x)
        ty = checked_integer(context, t * y)
        score = checked_integer(context, sx + ty)
        # Compare objective descending, then coordinates ascending.
        order = (
            _determinant(context, best_score, best_denominator, score, denominator),
            _determinant(context, x, denominator, best_x, best_denominator),
            _determinant(context, y, denominator, best_y, best_denominator),
        )
        if order < (0, 0, 0):
            best_x, best_y, best_score, best_denominator = x, y, score, denominator

    counters.record_work(live, 3)
    return (
        *reduce_rational(context, best_x, best_denominator, counters, live_cells=live),
        *reduce_rational(context, best_y, best_denominator, counters, live_cells=live),
        *reduce_rational(context, best_score, best_denominator, counters, live_cells=live),
    )


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    if context.key.generator != 1 or context.key.family not in (7, 28):
        raise FamilyNotImplemented(context.key)
    if not isinstance(state, (_Geometry, _Optimization)) or state.context is not context:
        raise InvalidRules("generated geometry state belongs to a different job")
    if not isinstance(turn, Answer):
        return Fail()

    geometry = isinstance(state, _Geometry)
    arity = 1 + 2 * len(state.points) if geometry else 6
    counters.record_work(_MAX_ANSWER_FIELDS, arity)
    submitted = integer_list(context, turn.text, arity, I64_MIN, I64_MAX)
    answer_cells = 2 * _MAX_ANSWER_FIELDS
    expected = (_geometry_fields(state, counters, answer_cells + 24) if geometry
                else _optimization_fields(state, counters, answer_cells + 40))
    return Pass() if submitted == expected else Fail()
