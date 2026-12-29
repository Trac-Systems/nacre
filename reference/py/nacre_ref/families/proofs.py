"""Propositional proofs and word rewriting for generator 1."""

from dataclasses import dataclass

from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter, Fail,
                  FamilyState, InputSink, InvalidRules, InvalidTurn, Job, Pass,
                  StageCounters, Turn, TurnResult)
from .notation import integer_list, write_prompt
from .stream import U
from .math import I64_MAX, I64_MIN


_MAX_P = 10
_MAX_CLAUSES = 2 * _MAX_P + 1
_MAX_REWRITES = _MAX_P * (_MAX_P + 1) // 2


@dataclass(frozen=True, slots=True)
class _Resolution(FamilyState):
    context: CheckContext
    clauses: tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class _Rewriting(FamilyState):
    context: CheckContext
    translation: tuple[int, ...]
    source: tuple[int, ...]
    goal: tuple[int, ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    """Preflight the family bounds and render a single frame."""
    family, level = job.key.family, job.key.level
    if job.key.generator != 1 or family not in (8, 9) or not 0 <= level <= 7:
        raise InvalidRules("generated proof coordinates")
    if streams.counters is not counters or counters.job is not job or sink.job is not job:
        raise InvalidRules("generated proof build resources belong to a different job")
    if sink.written or any(counters.snapshot().values()):
        raise InvalidRules("generated proof requires fresh build resources")

    p = 3 + level
    limits = job.reservations
    if family == 8:
        words = 3 * p + 2
        # Each variable occurs twice. At most p+1 occurrences are negative.
        input_ids = 8 + 5 * (p + 1) + 2 * (p == 10)
        output_ids = 7 + 9 * p
        cells = 2 * _MAX_CLAUSES + 2 * _MAX_P + (_MAX_P + 1)
        visits = 4 * p + 2
    else:
        words = 3 * p
        input_ids = 8 + 6 * p + max(0, 2 * p - 10)
        output_ids = 5 + 7 * (p * (p + 1) // 2)
        cells = 3 * _MAX_P
        visits = 4 * p

    if words > limits.words:
        raise InvalidRules("generated job words bound")
    if input_ids > limits.input_ids:
        raise InvalidRules("generated input ID bound")
    if output_ids > limits.output_ids or output_ids - 2 > limits.decoded_bytes:
        raise InvalidRules("generated proof witness reservation")
    counters.record_work(cells, visits)

    if family == 8:
        variables = tuple(index + 1 for index in streams.distinct(0, p, p))
        literals = tuple(-variable if U(streams, 2) else variable for variable in variables)
        clauses = [(literals[0], 0)]
        clauses.extend((-literals[j], literals[j + 1]) for j in range(p - 1))
        clauses.append((-literals[-1] if U(streams, 2) else literals[-1], 0))
        ordered = tuple(clauses[index] for index in streams.distinct(0, p + 1, p + 1))
        write_prompt(job, (literal for clause in ordered for literal in clause), sink)
        return _Resolution(job.check_context, ordered)

    translation = tuple(streams.distinct(0, p, p))
    source = tuple(streams.distinct(0, p, p))
    goal = tuple(p + index for index in streams.distinct(0, p, p))
    write_prompt(job, (*translation, *source, *goal), sink)
    return _Rewriting(job.check_context, translation, source, goal)


def _steps(context: CheckContext, text: str, limit: int) -> tuple[int, ...]:
    """Scan all steps into a bounded buffer before checking their semantics."""
    header, separator, body = text.partition(",")
    if not separator:
        raise InvalidTurn("missing proof steps")
    count, = integer_list(context, header, 1, 1, limit)
    return integer_list(context, body, 3 * count, I64_MIN, I64_MAX)


def _check_resolution(context: CheckContext, text: str, state: _Resolution,
                      counters: StageCounters, p: int) -> bool:
    if text.startswith("1,"):
        counters.record_work(2 * _MAX_CLAUSES + _MAX_P, p + 3 * (p + 1))
        bits = integer_list(context, text[2:], p, 0, 1)
        return all(any(literal and bits[abs(literal) - 1] == (literal > 0) for literal in clause)
                   for clause in state.clauses)
    if not text.startswith("0,"):
        return False

    cells = 2 * _MAX_CLAUSES + 3 * _MAX_P
    counters.record_work(cells, 0)
    fields = _steps(context, text[2:], p)
    counters.record_work(cells, len(fields) // 3)
    # Reserve room for p derived clauses, independent of the submitted count.
    clauses = [frozenset(filter(None, clause)) for clause in state.clauses] + [frozenset()] * p
    next_clause = p + 1
    for i in range(0, len(fields), 3):
        a, b, pivot = fields[i:i + 3]
        if not (0 <= a < next_clause and 0 <= b < next_clause and 1 <= pivot <= p):
            return False
        left, right = clauses[a], clauses[b]
        if pivot not in left or -pivot not in right:
            return False
        resolvent = (left - {pivot}) | (right - {-pivot})
        if len(resolvent) > 2 or any(-literal in resolvent for literal in resolvent):
            return False
        if (i + 3 == len(fields)) != (len(resolvent) == 0):
            return False
        clauses[next_clause] = resolvent
        next_clause += 1
    return True


def _check_rewriting(context: CheckContext, text: str, state: _Rewriting,
                     counters: StageCounters, p: int, limit: int) -> bool:
    cells = 3 * _MAX_P + 3 * _MAX_REWRITES
    counters.record_work(cells, 0)
    fields = _steps(context, text, limit)
    counters.record_work(cells, len(fields) // 3 + p)
    word = list(state.source)
    for i in range(0, len(fields), 3):
        rule, offset, direction = fields[i:i + 3]
        if not (0 <= rule <= p and 0 <= offset < p and direction in (0, 1)):
            return False
        if rule == p:
            if offset + 1 >= p:
                return False
            # Either side binds two single symbols and exchanges them.
            word[offset], word[offset + 1] = word[offset + 1], word[offset]
        else:
            if direction != 0 or word[offset] != rule:
                return False
            word[offset] = p + state.translation[rule]
    return tuple(word) == state.goal


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    """Check a complete answer against the state from this job's build."""
    family = context.key.family
    if (context.key.generator != 1 or family not in (8, 9)
            or not isinstance(state, _Resolution if family == 8 else _Rewriting)
            or state.context is not context or counters.job is not context
            or isinstance(counters, BuildCounters)):
        raise InvalidRules("generated proof check resources belong to a different job")
    if not isinstance(turn, Answer):
        return Fail()

    p = 3 + context.key.level
    limit = p * (p + 1) // 2
    text = turn.text
    if len(text.encode("utf-8")) > context.reservations.decoded_bytes:
        return Fail()
    try:
        if isinstance(state, _Resolution):
            passed = _check_resolution(context, text, state, counters, p)
        else:
            passed = _check_rewriting(context, text, state, counters, p, limit)
    except InvalidTurn:
        return Fail()
    return Pass() if passed else Fail()
