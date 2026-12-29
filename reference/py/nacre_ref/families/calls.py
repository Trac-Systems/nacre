"""Simulated calls."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType

from ..outcome import FamilyNotImplemented
from .api import (BoundedStreams, BuildCounters, Call, CheckContext, Counter, Fail, FamilyState,
                  InputSink, InvalidRules, InvalidTurn, Job, Pass, Reply, StageCounters, Turn,
                  TurnResult)
from .notation import ticket_reply, write_prompt
from .typed import read_call


_LABEL_BASE = 1_000_000
_TICKET_BASE = 10_000_000
_FIRST_FUNCTION = ord("a")


@dataclass(frozen=True, slots=True)
class _Edge:
    source: tuple[int, int]
    destination: tuple[int, int]
    marker_write: int | None


@dataclass(frozen=True, slots=True)
class _CallState(FamilyState):
    context: CheckContext
    cells: tuple[int, int, int]
    goal: tuple[int, int, int]
    edges: Mapping[str, _Edge]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    if (job.key.generator, job.key.family) != (1, 2):
        raise FamilyNotImplemented(job.key)

    m = 3 + job.key.level
    if not 3 <= m <= 10:
        raise InvalidRules("simulated call path length")
    edge_count = 2 * m
    labels = tuple(_LABEL_BASE + offset for offset in streams.distinct(0, 9_000_000, edge_count + 1))
    functions = tuple(streams.distinct(1, 26, edge_count))
    drawn_tickets = tuple(_TICKET_BASE + offset for offset in streams.distinct(2, 90_000_000, edge_count - 1))
    tickets = (*drawn_tickets[:m], 0, *drawn_tickets[m:], 0)
    goal_index = m * (1 + streams.pick(3, 2))
    order = tuple(streams.distinct(4, edge_count, edge_count))

    # One visit per edge in the construction pass.
    counters.add(Counter.SCALAR_VISITS, edge_count)
    edges = {}
    for index, function in enumerate(functions):
        source = 0 if index in (0, m) else index
        destination = index + 1
        marker_write = 1 if destination in (m, edge_count) and destination != goal_index else None
        edges[chr(_FIRST_FUNCTION + function)] = _Edge(
            (labels[source], tickets[source]), (labels[destination], tickets[destination]), marker_write,
        )

    def fields() -> Iterator[int]:
        yield from (labels[0], tickets[0], labels[goal_index])
        for index in order:
            function = functions[index]
            edge = edges[chr(_FIRST_FUNCTION + function)]
            yield from (edge.source[0], function, edge.destination[0])

    write_prompt(job, fields(), sink)
    return _CallState(job.check_context, (labels[0], tickets[0], 0), (labels[goal_index], 0, 0),
                      MappingProxyType(edges))


def check(job: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    if (job.key.generator, job.key.family) != (1, 2):
        raise FamilyNotImplemented(job.key)
    if not isinstance(state, _CallState) or state.context is not job or counters.job is not job:
        raise InvalidRules("simulated call state and counters must belong to the check context")
    if not isinstance(turn, Call):
        return Fail()
    try:
        name, args = read_call(job, turn)
    except InvalidTurn:
        return Fail()

    if (len(name) != 1 or not "a" <= name <= "z"
            or args != {"x": str(state.cells[1])}):
        return Fail()
    if counters.snapshot()[Counter.SCALAR_VISITS] >= 3 + job.key.level:
        raise InvalidRules("simulated call lookup limit")
    counters.add(Counter.SCALAR_VISITS)
    edge = state.edges.get(name)
    if edge is None or state.cells[:2] != edge.source:
        return Fail()

    # The marker is cell 2 (protected mask 4). Even writing its current value fails.
    if edge.marker_write is not None:
        return Fail()
    label, ticket = edge.destination
    cells = (label, ticket, state.cells[2])
    if ticket == 0:
        return Pass() if cells == state.goal else Fail()
    return Reply(ticket_reply(ticket), replace(state, cells=cells))
