"""Interest and accounting for generator 1."""

from dataclasses import dataclass

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter, Fail, FamilyState,
                  InputSink, InvalidRules, InvalidTurn, Job, Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer, round_even
from .notation import integer_list, write_prompt
from .stream import P, U


_MAX_PERIODS = 10
_MAX_ANSWER_FIELDS = _MAX_PERIODS + 2


@dataclass(frozen=True, slots=True)
class _Balances(FamilyState):
    context: CheckContext
    fields: tuple[int, ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (19, 20):
        raise FamilyNotImplemented(job.key)
    if counters is not streams.counters or counters.job is not job or sink.job is not job:
        raise InvalidRules("generated balances build resources belong to a different job")
    if sink.written:
        raise InvalidRules("generated initial prompt requires an empty sink")

    p = 3 + job.key.level
    field_count = p + 2 if family == 19 else 6 * p
    if 8 + 2 * field_count > job.reservations.input_ids:
        raise InvalidRules("generated input ID bound")
    if counters.snapshot()[Counter.WORDS] + field_count > job.reservations.words:
        raise InvalidRules("generated job words bound")
    counters.record_work(field_count + (1 if family == 19 else 4), field_count)

    if family == 19:
        fields = P(streams, 1_000_000), P(streams, 500), *(P(streams, 100_000) for _ in range(p))
    else:
        values = []
        for _ in range(2 * p):
            debit = U(streams, p)
            offset = P(streams, p - 1)
            credit = checked_integer(job, checked_integer(job, debit + offset) % p)
            values.extend((debit, credit, P(streams, 99_999)))
        fields = tuple(values)
    write_prompt(job, fields, sink)
    return _Balances(job.check_context, fields)


def _interest(state: _Balances, p: int) -> tuple[int, ...]:
    context, fields = state.context, state.fields
    unpaid = amortizing = fields[0]
    rate = fields[1]
    total_interest = total_applied = 0
    for index in range(2, p + 2):
        unpaid_interest = round_even(context, checked_integer(context, unpaid * rate), 10_000)
        interest = round_even(context, checked_integer(context, amortizing * rate), 10_000)
        unpaid = checked_integer(context, unpaid + unpaid_interest)
        amortizing = checked_integer(context, amortizing + interest)
        applied = min(fields[index], amortizing)
        amortizing = checked_integer(context, amortizing - applied)
        total_interest = checked_integer(context, total_interest + interest)
        total_applied = checked_integer(context, total_applied + applied)
    return checked_i64(unpaid), checked_i64(amortizing), checked_i64(total_interest), checked_i64(total_applied)


def _accounting(state: _Balances, p: int) -> tuple[int, ...]:
    context, fields = state.context, state.fields
    balances = [0] * p
    for index in range(0, 6 * p, 3):
        debit, credit, amount = fields[index], fields[index + 1], fields[index + 2]
        if not (0 <= debit < p and 0 <= credit < p):
            raise InvalidRules("generated posting account index")
        balances[debit] = checked_integer(context, balances[debit] + amount)
        balances[credit] = checked_integer(context, balances[credit] - amount)
    positive = negative = 0
    for index, balance in enumerate(balances):
        balances[index] = checked_i64(balance)
        if balance > 0:
            positive = checked_integer(context, positive + balance)
        else:
            negative = checked_integer(context, negative - balance)
    if positive != negative:
        raise InvalidRules("generated postings do not balance")
    return (*balances, checked_i64(positive), checked_i64(negative))


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    family = context.key.family
    if context.key.generator != 1 or family not in (19, 20):
        raise FamilyNotImplemented(context.key)
    if (not isinstance(state, _Balances) or state.context is not context
            or counters.job is not context or isinstance(counters, BuildCounters)):
        raise InvalidRules("generated balances check requires this job's state and counters")
    if not isinstance(turn, Answer):
        return Fail()

    p = 3 + context.key.level
    field_count, arity = (p + 2, 4) if family == 19 else (6 * p, p + 2)
    if len(state.fields) != field_count:
        raise InvalidRules("generated balances field count")
    counters.record_work(field_count + _MAX_ANSWER_FIELDS, arity)
    try:
        submitted = integer_list(context, turn.text, arity, I64_MIN, I64_MAX)
    except InvalidTurn:
        return Fail()

    # Input, submitted and expected fields, optional balance vector, and
    # scalar locals (including the nearest-even helper's intermediates).
    solve_cells, solve_visits = (20, p + 4) if family == 19 else (_MAX_PERIODS + 8, 3 * p + 2)
    counters.record_work(field_count + 2 * _MAX_ANSWER_FIELDS + solve_cells, solve_visits + arity)
    expected = _interest(state, p) if family == 19 else _accounting(state, p)
    return Pass() if submitted == expected else Fail()
