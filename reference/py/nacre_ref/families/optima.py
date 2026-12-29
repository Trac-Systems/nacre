"""Paths, flows, matching, and scheduling."""

from dataclasses import dataclass
from itertools import chain

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter,
                  Fail, FamilyState, InputSink, InvalidRules, InvalidTurn, Job,
                  Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer
from .notation import integer_list, write_prompt
from .stream import P


@dataclass(frozen=True, slots=True)
class _Paths(FamilyState):
    context: CheckContext
    # Row i holds (length, capacity) for successive destinations i+1..p.
    edges: tuple[tuple[tuple[int, int], ...], ...]


@dataclass(frozen=True, slots=True)
class _Matching(FamilyState):
    context: CheckContext
    costs: tuple[tuple[int, ...], ...]
    times: tuple[int, ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (10, 11):
        raise FamilyNotImplemented(job.key)
    if counters is not streams.counters or counters.job is not job or sink.job is not job:
        raise InvalidRules("generated optimization build resources belong to a different job")
    if sink.written:
        raise InvalidRules("generated initial prompt requires an empty sink")

    p = 3 + job.key.level
    fields = p * (p + 1)
    # The frame and opcode take eight IDs. A comma and at least one
    # digit per field are required. The renderer checks the exact length.
    if 8 + 2 * fields > job.reservations.input_ids:
        raise InvalidRules("generated input ID bound")
    if counters.snapshot()[Counter.WORDS] + fields > job.reservations.words:
        raise InvalidRules("generated job words bound")
    counters.record_work(fields + 1, fields)

    if family == 10:
        edges = tuple(tuple((P(streams, 99), P(streams, 99)) for _ in range(i + 1, p + 1))
                      for i in range(p))
        write_prompt(job, chain.from_iterable(chain.from_iterable(edges)), sink)
        return _Paths(job.check_context, edges)

    costs = tuple(tuple(P(streams, 99) for _ in range(p)) for _ in range(p))
    times = tuple(P(streams, 99) for _ in range(p))
    write_prompt(job, chain(chain.from_iterable(costs), times), sink)
    return _Matching(job.check_context, costs, times)


def _paths_and_flows(state: _Paths) -> tuple[int, int]:
    context = state.context
    p = len(state.edges)
    cut_count = 1 << (p - 1)
    distances = [0]
    for target in range(1, p + 1):
        distances.append(min(
            checked_integer(context, distances[source] + state.edges[source][target - source - 1][0])
            for source in range(target)
        ))

    # The cut containing just 0 gives an upper bound of 99*p.
    flow = checked_integer(context, 99 * p)
    for subset in range(cut_count):
        source_side = (subset << 1) | 1
        capacity = 0
        for source, edges in enumerate(state.edges):
            for target, (_, edge_capacity) in enumerate(edges, source + 1):
                if (source_side & (1 << source)) and not (source_side & (1 << target)):
                    capacity = checked_integer(context, capacity + edge_capacity)
        flow = min(flow, capacity)
    return distances[p], flow


def _matching_and_scheduling(state: _Matching) -> tuple[int, int]:
    context = state.context
    p = len(state.times)
    subset_count = 1 << p
    matching = [0]
    matching_bound = checked_integer(context, 99 * p)
    for subset in range(1, subset_count):
        row = state.costs[subset.bit_count() - 1]
        cost = matching_bound
        columns = subset
        while columns:
            bit = columns & -columns
            column = bit.bit_length() - 1
            candidate = checked_integer(context, matching[subset ^ bit] + row[column])
            cost = min(cost, candidate)
            columns ^= bit
        matching.append(cost)

    matching_cost = matching[-1]
    total = 0
    for time in state.times:
        total = checked_integer(context, total + time)
    makespan = total
    for subset in range(1, subset_count):
        bit = subset & -subset
        index = bit.bit_length() - 1
        load = checked_integer(context, matching[subset ^ bit] + state.times[index])
        matching[subset] = load
        other_load = checked_integer(context, total - load)
        makespan = min(makespan, max(load, other_load))
    return matching_cost, makespan


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    if context.key.generator != 1 or context.key.family not in (10, 11):
        raise FamilyNotImplemented(context.key)
    paths = context.key.family == 10
    if (not isinstance(state, _Paths if paths else _Matching) or state.context is not context
            or counters.job is not context or isinstance(counters, BuildCounters)):
        raise InvalidRules("generated optimization check requires this job's state and counters")
    if not isinstance(turn, Answer):
        return Fail()
    p = 3 + context.key.level
    if paths:
        edges = p * (p + 1) // 2
        table_cells = p + 1
        visits = p + edges + (1 << (p - 1)) * (1 + p + edges)
    else:
        subsets = 1 << p
        table_cells = subsets
        visits = 2 * (subsets - 1) + p * (subsets // 2) + p
    counters.record_work(p * (p + 1) + table_cells + 12, visits + 2)
    try:
        submitted = integer_list(context, turn.text, 2, I64_MIN, I64_MAX)
    except InvalidTurn:
        return Fail()
    expected = _paths_and_flows(state) if paths else _matching_and_scheduling(state)
    return Pass() if submitted == tuple(map(checked_i64, expected)) else Fail()
