"""Abstract inheritance counts and fixed symbol lookup for generator 1."""

from dataclasses import dataclass

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter, Fail, FamilyState,
                  InputSink, InvalidRules, Job, Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer, reduce_rational
from .notation import integer_list, write_prompt
from .stream import U


_TABLE = (
    "FFLLSSSSYY**CC*W"
    "LLLLPPPPHHQQRRRR"
    "IIIMTTTTNNKKSSRR"
    "VVVVAAAADDEEGGGG"
)
_MAX_INHERITANCE_FIELDS = 3 * 10 + 2


@dataclass(frozen=True, slots=True)
class _Symbols(FamilyState):
    context: CheckContext
    fields: tuple[int, ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (16, 17):
        raise FamilyNotImplemented(job.key)

    p = 3 + job.key.level
    field_count, population = (2 * p, 3) if family == 16 else (6 * p, 4)
    # Eight IDs for the frame and opcode, then a comma and one digit per field.
    if sink.written or 8 + 2 * field_count > job.reservations.input_ids:
        raise InvalidRules("generated symbols prompt requires an empty sink and enough input IDs")
    if counters.snapshot()[Counter.WORDS] + field_count > job.reservations.words:
        raise InvalidRules("generated job words bound")
    counters.record_work(0, field_count)

    fields = tuple(U(streams, population) for _ in range(field_count))
    write_prompt(job, fields, sink)
    return _Symbols(job.check_context, fields)


def _check_inheritance(context: CheckContext, text: str, fields: tuple[int, ...],
                       p: int, counters: StageCounters) -> bool:
    arity = 3 * p + 2
    counters.record_work(_MAX_INHERITANCE_FIELDS + 12, p)
    submitted = integer_list(context, text, arity, I64_MIN, I64_MAX)

    parents = iter(fields)
    numerator, denominator = 1, 1
    marginals_match = True
    for i in range(0, 3 * p, 3):
        a, b = next(parents), next(parents)
        unmarked_a = checked_integer(context, 2 - a)
        unmarked_b = checked_integer(context, 2 - b)
        zero = checked_integer(context, unmarked_a * unmarked_b)
        left = checked_integer(context, a * unmarked_b)
        right = checked_integer(context, unmarked_a * b)
        one = checked_integer(context, left + right)
        two = checked_integer(context, a * b)
        numerator = checked_integer(context, numerator * one)
        denominator = checked_integer(context, denominator * 4)
        counts = checked_i64(zero), checked_i64(one), checked_i64(two)
        marginals_match &= submitted[i:i + 3] == counts

    expected = reduce_rational(context, numerator, denominator, counters,
                               live_cells=_MAX_INHERITANCE_FIELDS)
    ratio_matches = submitted[-2:] == expected
    return marginals_match and ratio_matches


def _check_translation(context: CheckContext, text: str, fields: tuple[int, ...],
                       p: int, counters: StageCounters) -> bool:
    size = 2 * p
    if len(text.encode("utf-8")) != size:
        return False

    counters.record_work(4, size)
    triples = iter(fields)
    for symbol in text:
        a, b, c = next(triples), next(triples), next(triples)
        row = checked_integer(context, 16 * a)
        column = checked_integer(context, 4 * b)
        column = checked_integer(context, column + c)
        offset = checked_integer(context, row + column)
        if not 0 <= offset < len(_TABLE):
            raise InvalidRules("generated symbol table index")
        if symbol != _TABLE[offset]:
            return False
    return True


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    family = context.key.family
    if context.key.generator != 1 or family not in (16, 17):
        raise FamilyNotImplemented(context.key)
    if not isinstance(state, _Symbols) or state.context is not context:
        raise InvalidRules("generated symbols state belongs to a different job")
    if not isinstance(turn, Answer):
        return Fail()

    p = 3 + context.key.level
    if family == 16:
        matches = _check_inheritance(context, turn.text, state.fields, p, counters)
    else:
        matches = _check_translation(context, turn.text, state.fields, p, counters)
    return Pass() if matches else Fail()
