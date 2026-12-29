"""Generator 1's bounded, typed postfix program family."""

from dataclasses import dataclass
from itertools import chain
from operator import add, eq, lt, mul, sub

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter, Fail, FamilyState,
                  InputSink, InvalidRules, InvalidTurn, Job, Pass, StageCounters,
                  Turn, TurnResult)
from .math import checked_i64
from .notation import integer_list, write_prompt
from .stream import S


_I32_MIN, _I32_MAX = -(2**31), 2**31 - 1
_MAX_INSTRUCTIONS = 256
_MAX_DEPTH = 64
_MAX_EXECUTIONS = 7936
_HIDDEN_PAIRS = 6
_BINARY = {"+": add, "-": sub, "*": mul, "==": eq, "<": lt}


@dataclass(frozen=True, slots=True)
class _ProgramTests(FamilyState):
    context: CheckContext
    p: int
    rows: tuple[tuple[tuple[int, ...], int], ...]


def _reference(x: tuple[int, ...], intercept: int, linear: tuple[int, ...],
               adjacent: tuple[int, ...]) -> int:
    value = checked_i64(intercept)
    for coefficient, argument in zip(linear, x):
        value = checked_i64(value + checked_i64(coefficient * argument))
    for j, coefficient in enumerate(adjacent, start=1):
        product = checked_i64(coefficient * x[j])
        value = checked_i64(value + checked_i64(product * x[j + 1]))
    return value


def _arity(job: Job | CheckContext) -> int:
    if job.key.generator != 1 or job.key.family != 1:
        raise FamilyNotImplemented(job.key)
    if not 0 <= job.key.level <= 7:
        raise InvalidRules("program level range")
    return 3 + job.key.level


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    p = _arity(job)
    intercept = S(streams, 999999)
    linear = tuple(S(streams, 9999) for _ in range(p))
    adjacent = tuple(S(streams, 9999) for _ in range(p - 2))

    # The checked level fixes both the number and arity of all rows.
    shown_count = 2 * p - 1
    counters.add(Counter.SCALAR_VISITS, (shown_count + 2 * _HIDDEN_PAIRS) * shown_count)
    rows = []

    def append(x: tuple[int, ...]) -> None:
        rows.append((x, _reference(x, intercept, linear, adjacent)))

    append((0,) * p)
    for j in range(p):
        append((0,) * j + (1,) + (0,) * (p - j - 1))
    for j in range(1, p - 1):
        append((0,) * j + (1, 1) + (0,) * (p - j - 2))

    ordinals = tuple(streams.distinct(1, 32768, _HIDDEN_PAIRS))
    for ordinal in ordinals:
        first = ordinal + 2
        tail = tuple(S(streams, 32, 2) for _ in range(p - 1))
        append((first, *tail))
        append((first + 131072, *tail))

    fields = ((*x, y) for x, y in rows[:shown_count])
    write_prompt(job, chain((p,), chain.from_iterable(fields)), sink)
    return _ProgramTests(job.check_context, p, tuple(rows))


def _parse(job: CheckContext, text: str, p: int, counters: StageCounters) -> list[int | str]:
    if len(text.encode("utf-8")) > job.reservations.decoded_bytes:
        raise InvalidTurn("program text size or encoding")
    counters.record_work(_MAX_INSTRUCTIONS + 1, 0)
    tokens = text.split(" ", _MAX_INSTRUCTIONS)

    program = []
    for token in tokens[:_MAX_INSTRUCTIONS]:
        counters.add(Counter.SCALAR_VISITS)
        if token in _BINARY or token == "sel":
            program.append(token)
        elif token.startswith("$"):
            integer_list(job, token[1:], 1, 0, p - 1)
            program.append(token)
        else:
            (literal,) = integer_list(job, token, 1, _I32_MIN, _I32_MAX)
            program.append(literal)
    if len(tokens) > _MAX_INSTRUCTIONS:
        raise InvalidTurn("program instruction bound")
    return program


def _evaluate(program: list[int | str], x: tuple[int, ...], counters: StageCounters,
              visit_limit: int) -> int:
    stack: list[int | bool] = []
    for token in program:
        if counters.snapshot()[Counter.SCALAR_VISITS] >= visit_limit:
            raise InvalidRules("program execution bound")
        counters.add(Counter.SCALAR_VISITS)
        if type(token) is int or token.startswith("$"):
            if len(stack) == _MAX_DEPTH:
                raise InvalidTurn("program stack depth")
            counters.observe(Counter.ARITHMETIC_CELLS, _MAX_INSTRUCTIONS + len(stack) + 1)
            stack.append(token if type(token) is int else x[ord(token[1]) - ord("0")])
        elif token == "sel":
            if len(stack) < 3:
                raise InvalidTurn("program selection underflow")
            false_arm, true_arm, condition = stack.pop(), stack.pop(), stack.pop()
            if type(condition) is not bool or type(true_arm) is not type(false_arm):
                raise InvalidTurn("program selection types")
            stack.append(true_arm if condition else false_arm)
        else:
            if len(stack) < 2:
                raise InvalidTurn("program binary underflow")
            right, left = stack.pop(), stack.pop()
            if type(left) is not int or type(right) is not int:
                raise InvalidTurn("program binary types")
            result = _BINARY[token](left, right)
            # Python computes the result at full precision before the i32 check.
            if type(result) is int and not _I32_MIN <= result <= _I32_MAX:
                raise InvalidTurn("program arithmetic overflow")
            stack.append(result)
    if len(stack) != 1 or type(stack[0]) is not int:
        raise InvalidTurn("program final stack")
    return stack[0]


def check(job: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    p = _arity(job)
    if (not isinstance(state, _ProgramTests) or state.context is not job
            or state.p != p or len(state.rows) != 2 * p - 1 + 2 * _HIDDEN_PAIRS):
        raise InvalidRules("program test state")
    if not isinstance(turn, Answer):
        return Fail()

    program = _parse(job, turn.text, p, counters)
    for x, expected in state.rows:
        if _evaluate(program, x, counters, _MAX_EXECUTIONS + len(program)) != expected:
            return Fail()
    return Pass()
