"""Subset counts, markets, and voting for generator 1."""

from dataclasses import dataclass
from itertools import chain

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter, Fail, FamilyState,
                  InputSink, InvalidRules, InvalidTurn, Job, Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer
from .notation import integer_list, write_prompt
from .stream import P


_MAX_FIELDS = 2 * 10 + 1


@dataclass(frozen=True, slots=True)
class _Subsets(FamilyState):
    context: CheckContext
    weights: tuple[int, ...]
    limit: int


@dataclass(frozen=True, slots=True)
class _Market(FamilyState):
    context: CheckContext
    bids: tuple[int, ...]
    asks: tuple[int, ...]
    ballots: tuple[tuple[int, ...], ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (25, 29):
        raise FamilyNotImplemented(job.key)
    if counters is not streams.counters or counters.job is not job or sink.job is not job:
        raise InvalidRules("generated discrete build resources belong to a different job")
    if sink.written:
        raise InvalidRules("generated initial prompt requires an empty sink")

    p = 3 + job.key.level
    fields = 2 * p + 1 if family == 25 else 2 * p + p * p
    if 8 + 2 * fields > job.reservations.input_ids:
        raise InvalidRules("generated input ID bound")
    if fields > job.reservations.words - counters.snapshot()[Counter.WORDS]:
        raise InvalidRules("generated job words bound")
    counters.record_work(fields, fields)

    if family == 25:
        weights = tuple(P(streams, 4 * p) for _ in range(2 * p))
        limit = P(streams, 4 * p * p)
        write_prompt(job, chain(weights, (limit,)), sink)
        return _Subsets(job.check_context, weights, limit)

    bids = tuple(P(streams, 99) for _ in range(p))
    asks = tuple(P(streams, 99) for _ in range(p))
    ballots = tuple(tuple(streams.distinct(0, p, p)) for _ in range(p))
    write_prompt(job, chain(bids, asks, chain.from_iterable(ballots)), sink)
    return _Market(job.check_context, bids, asks, ballots)


def _subset_fields(state: _Subsets, arity: int, live_cells: int, counters: StageCounters) -> tuple[int, ...]:
    context = state.context
    stride = state.limit + 1
    cells = arity * stride
    items = arity - 1
    # One visit per cell and item, plus one final cardinality scan.
    counters.record_work(live_cells + 2 * cells + 1, (items + 1) * cells)
    if any(not 1 <= weight <= 2 * items for weight in state.weights):
        raise InvalidRules("generated subset weight range")

    previous = [0] * cells
    current = [0] * cells
    previous[0] = 1
    for weight in state.weights:
        for size in range(arity):
            row = size * stride
            for total in range(stride):
                ways = previous[row + total]
                if size and total >= weight:
                    ways = checked_integer(context, ways + previous[row - stride + total - weight])
                current[row + total] = ways
        previous, current = current, previous

    counts = []
    for size in range(arity):
        count = 0
        row = size * stride
        for total in range(stride):
            count = checked_integer(context, count + previous[row + total])
        counts.append(count)
    return tuple(map(checked_i64, counts))


def _insertion_sort(values: list[int], *, descending: bool) -> None:
    for index in range(1, len(values)):
        value = values[index]
        slot = index
        while slot and (values[slot - 1] < value if descending else values[slot - 1] > value):
            values[slot] = values[slot - 1]
            slot -= 1
        values[slot] = value


def _market_fields(state: _Market, p: int, live_cells: int, counters: StageCounters) -> tuple[int, ...]:
    context = state.context
    counters.record_work(live_cells + 2, p * (p - 1) + p + 1 + p * p)
    if any(not 1 <= price <= 99 for price in chain(state.bids, state.asks)):
        raise InvalidRules("generated market price range")

    bids, asks = list(state.bids), list(state.asks)
    _insertion_sort(bids, descending=True)
    _insertion_sort(asks, descending=False)
    trades = best = surplus = 0
    for count, (bid, ask) in enumerate(zip(bids, asks, strict=True), 1):
        margin = checked_integer(context, bid - ask)
        surplus = checked_integer(context, surplus + margin)
        if surplus >= best:
            trades, best = count, surplus

    totals = [0] * p
    for ballot in state.ballots:
        if len(ballot) != p:
            raise InvalidRules("generated ballot size")
        seen = 0
        for rank, candidate in enumerate(ballot):
            if not 0 <= candidate < p or seen & (1 << candidate):
                raise InvalidRules("generated ballot candidate")
            seen |= 1 << candidate
            points = p - 1 - rank
            totals[candidate] = checked_integer(context, totals[candidate] + points)
    return tuple(map(checked_i64, chain((trades, best), totals)))


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    family = context.key.family
    if context.key.generator != 1 or family not in (25, 29):
        raise FamilyNotImplemented(context.key)
    if (not isinstance(state, _Subsets if family == 25 else _Market) or state.context is not context
            or counters.job is not context or isinstance(counters, BuildCounters)):
        raise InvalidRules("generated discrete check requires this job's state and counters")
    if not isinstance(turn, Answer):
        return Fail()

    p = 3 + context.key.level
    if isinstance(state, _Subsets):
        if len(state.weights) != 2 * p or not 1 <= state.limit <= 4 * p * p:
            raise InvalidRules("generated subset dimensions")
        fields = arity = 2 * p + 1
    else:
        if len(state.bids) != p or len(state.asks) != p or len(state.ballots) != p:
            raise InvalidRules("generated market dimensions")
        fields, arity = 2 * p + p * p, p + 2

    # Reserve fixed parser space and the per-field visits before scanning,
    # including malformed answers. The history runner charges decoded bytes.
    counters.record_work(fields + _MAX_FIELDS, arity)
    try:
        submitted = integer_list(context, turn.text, arity, I64_MIN, I64_MAX)
    except InvalidTurn:
        return Fail()

    live_cells = fields + 2 * _MAX_FIELDS
    counters.record_work(live_cells, arity)
    expected = (_subset_fields(state, arity, live_cells, counters) if isinstance(state, _Subsets)
                else _market_fields(state, p, live_cells, counters))
    matches = True
    for given, wanted in zip(submitted, expected, strict=True):
        matches &= given == wanted
    return Pass() if matches else Fail()
