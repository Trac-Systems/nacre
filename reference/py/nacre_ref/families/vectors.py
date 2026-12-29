"""Integer dot products and discrete dynamics."""

from dataclasses import dataclass
from itertools import chain

from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter, Fail, FamilyState,
                  InputSink, InvalidRules, Job, Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer
from .notation import integer_list, write_prompt
from .stream import S


_DOT_MAGNITUDE = 99_999_999
_MAX_DOT_TERMS = 504
_MAX_UPDATES = 10


@dataclass(frozen=True, slots=True)
class _Operands(FamilyState):
    # The check context of the job that built these operands; it carries no draw key.
    job: CheckContext
    fields: tuple[int, ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    if job.key.family == 0:
        terms = 4 * job.factor
        if not 1 <= terms <= _MAX_DOT_TERMS:
            raise InvalidRules("generated dot product term bound")
        counters.record_work(2 * terms + 2, terms)
        fields = tuple(S(streams, _DOT_MAGNITUDE) for _ in range(2 * terms))
    else:
        updates = 3 + job.key.level
        if not 3 <= updates <= _MAX_UPDATES:
            raise InvalidRules("generated dynamics update bound")
        counters.record_work(2 * updates + 14, updates)
        fields = tuple(chain(
            (S(streams, 9) for _ in range(2)),
            (S(streams, 2) for _ in range(4)),
            (S(streams, 9) for _ in range(2 * updates)),
        ))
    write_prompt(job, fields, sink)
    return _Operands(job.check_context, fields)


def _dot(job: CheckContext, fields: tuple[int, ...], counters: StageCounters) -> tuple[int, ...]:
    counters.record_work(len(fields) + 5, len(fields) // 2)
    total = 0
    for index in range(0, len(fields), 2):
        # Every product and partial sum is below 504 * 10**16 in magnitude,
        # so the widened arithmetic is within signed i128 throughout.
        product = checked_integer(job, fields[index] * fields[index + 1])
        total = checked_integer(job, total + product)
    return (checked_i64(total),)


def _component(job: CheckContext, a: int, b: int, x: int, y: int, offset: int) -> int:
    left = checked_integer(job, a * x)
    right = checked_integer(job, b * y)
    linear = checked_integer(job, left + right)
    return checked_integer(job, linear + offset)


def _squared_distance(job: CheckContext, x: int, y: int) -> int:
    x_squared = checked_integer(job, x * x)
    y_squared = checked_integer(job, y * y)
    return checked_integer(job, x_squared + y_squared)


def _dynamics(job: CheckContext, fields: tuple[int, ...], counters: StageCounters) -> tuple[int, ...]:
    updates = (len(fields) - 6) // 2
    answer_capacity = 2 * _MAX_UPDATES + 1
    counters.record_work(2 * updates + 2 * answer_capacity + 32, updates)
    x, y, a, b, c, d = fields[:6]
    greatest = _squared_distance(job, x, y)
    result = []
    for index in range(6, len(fields), 2):
        x, y = (_component(job, a, b, x, y, fields[index]),
                _component(job, c, d, x, y, fields[index + 1]))
        result.extend((checked_i64(x), checked_i64(y)))
        greatest = max(greatest, _squared_distance(job, x, y))
    result.append(checked_i64(greatest))
    return tuple(result)


def _expected(job: CheckContext, state: _Operands, counters: StageCounters) -> tuple[int, ...]:
    evaluate = _dot if job.key.family == 0 else _dynamics
    return evaluate(job, state.fields, counters)


def check(job: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    if not isinstance(state, _Operands) or state.job is not job:
        raise InvalidRules("generated vector operands belong to a different job")
    if not isinstance(turn, Answer):
        return Fail()
    if job.key.family == 0:
        counters.record_work(1, 1)
        submitted = integer_list(job, turn.text, 1, I64_MIN, I64_MAX)
        return Pass() if submitted == _dot(job, state.fields, counters) else Fail()
    expected = _expected(job, state, counters)
    counters.add(Counter.SCALAR_VISITS, len(expected))
    submitted = integer_list(job, turn.text, len(expected), I64_MIN, I64_MAX)
    return Pass() if submitted == expected else Fail()
