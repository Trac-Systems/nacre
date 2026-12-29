"""Ordered parsing and solved games for generator 1."""

from dataclasses import dataclass
from itertools import chain, islice

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter, Fail, FamilyState,
                  InputSink, InvalidRules, InvalidTurn, Job, Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer
from .notation import integer_list, write_prompt
from .stream import P, S, U


@dataclass(frozen=True, slots=True)
class _Parsing(FamilyState):
    context: CheckContext
    parents: tuple[int, ...]
    terminals: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class _Games(FamilyState):
    context: CheckContext
    pile: int
    moves: tuple[int, ...]
    scores: tuple[int, ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (21, 24):
        raise FamilyNotImplemented(job.key)
    if counters is not streams.counters or counters.job is not job or sink.job is not job:
        raise InvalidRules("generated intervals build resources belong to a different job")
    if sink.written:
        raise InvalidRules("generated initial prompt requires an empty sink")

    p = 3 + job.key.level
    fields = p * p + p if family == 21 else 2 * p + 1
    # The frame and opcode take eight IDs, plus a comma and at least one
    # digit per field. The renderer checks the exact length.
    if 8 + 2 * fields > job.reservations.input_ids:
        raise InvalidRules("generated input ID bound")
    if fields > job.reservations.words - counters.snapshot()[Counter.WORDS]:
        raise InvalidRules("generated job words bound")
    counters.record_work(fields + 4, fields if family == 21 else 4 * p + 1)

    if family == 21:
        parents = tuple(U(streams, p) for _ in range(p * p))
        terminals = tuple(U(streams, p) for _ in range(p))
        write_prompt(job, chain(parents, terminals), sink)
        return _Parsing(job.check_context, parents, terminals)

    pile = P(streams, 10 * p)
    moves = tuple(move + 1 for move in streams.distinct(0, 2 * p, p))
    scores = tuple(S(streams, 99) for _ in range(p))
    write_prompt(job, chain((pile,), moves, scores), sink)
    return _Games(job.check_context, pile, moves, scores)


def _parse_counts(state: _Parsing, p: int, counters: StageCounters) -> tuple[int, ...]:
    context = state.context
    fields = p * p + p
    intervals = p * (p + 1) // 2
    splits = p * (p - 1) * (p + 1) // 6
    table_cells = p * intervals
    counters.record_work(fields + p + table_cells + 12,
                         table_cells + (p - 1) + intervals + splits * (1 + p + p * p) + p)
    if any(not 0 <= root < p for root in chain(state.parents, state.terminals)):
        raise InvalidRules("generated parse root index")

    # counts[length - 1][start][root] holds one contiguous interval.
    counts = [[[0] * p for _ in range(p - length + 1)] for length in range(1, p + 1)]
    for start, literal in enumerate(state.terminals):
        counts[0][start][literal] = 1

    for length in range(2, p + 1):
        for start, roots in enumerate(counts[length - 1]):
            for left_length in range(1, length):
                left = counts[left_length - 1][start]
                right = counts[length - left_length - 1][start + left_length]
                for i, left_count in enumerate(left):
                    for j, right_count in enumerate(right):
                        parent = state.parents[i * p + j]
                        ways = checked_integer(context, left_count * right_count)
                        roots[parent] = checked_integer(context, roots[parent] + ways)
    return tuple(map(checked_i64, counts[-1][0]))


def _pile_values(state: _Games, p: int) -> list[int]:
    pile = state.pile
    values = [0] * (pile + 1)
    # A stamp records which successor values are present for this pile.
    # The empty pile's value is zero and each pile has at most p successors.
    seen_at = [0] * (p + 1)
    for size in range(1, pile + 1):
        for move in state.moves:
            if move <= size:
                seen_at[values[size - move]] = size
        for value in range(p + 1):
            if seen_at[value] != size:
                values[size] = value
                break
    return values


def _board_value(state: _Games, p: int) -> tuple[int, int]:
    context, scores = state.context, state.scores
    # Single squares score their value. At each subsequent length, update
    # from left to right so successor[start] and successor[start+1] still
    # hold scores for the previous length.
    successor = list(scores)
    for length in range(2, p):
        for start in range(p - length + 1):
            end = start + length - 1
            take_left = checked_integer(context, scores[start] - successor[start + 1])
            take_right = checked_integer(context, scores[end] - successor[start])
            successor[start] = max(take_left, take_right)

    take_left = checked_integer(context, scores[0] - successor[1])
    take_right = checked_integer(context, scores[-1] - successor[0])
    return (take_left, 0) if take_left >= take_right else (take_right, p - 1)


def _game_fields(state: _Games, p: int, arity: int, counters: StageCounters) -> tuple[int, ...]:
    pile = state.pile
    fields = 2 * p + 1
    intervals = p * (p + 1) // 2
    counters.record_work(fields + arity + (pile + 1) + (p + 1) + 12,
                         (pile + 1) + (p + 1) + pile * (1 + p) + p + intervals + arity)
    if any(not 1 <= move <= 2 * p for move in state.moves):
        raise InvalidRules("generated game move range")
    if any(not -99 <= score <= 99 or score == 0 for score in state.scores):
        raise InvalidRules("generated game score range")

    values = _pile_values(state, p)
    difference, first = _board_value(state, p)
    return tuple(map(checked_i64, chain(islice(values, 1, None), (difference, first))))


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    family = context.key.family
    if context.key.generator != 1 or family not in (21, 24):
        raise FamilyNotImplemented(context.key)
    if (not isinstance(state, _Parsing if family == 21 else _Games) or state.context is not context
            or counters.job is not context or isinstance(counters, BuildCounters)):
        raise InvalidRules("generated intervals check requires this job's state and counters")
    if not isinstance(turn, Answer):
        return Fail()

    p = 3 + context.key.level
    if isinstance(state, _Parsing):
        if len(state.parents) != p * p or len(state.terminals) != p:
            raise InvalidRules("generated parse field count")
        fields, arity = p * p + p, p
    else:
        if not (1 <= state.pile <= 10 * p and len(state.moves) == len(state.scores) == p):
            raise InvalidRules("generated game field count")
        fields, arity = 2 * p + 1, state.pile + 2

    counters.record_work(fields + arity, arity)
    try:
        submitted = integer_list(context, turn.text, arity, I64_MIN, I64_MAX)
    except InvalidTurn:
        return Fail()

    expected = (_parse_counts(state, p, counters) if isinstance(state, _Parsing)
                else _game_fields(state, p, arity, counters))
    matches = True
    for given, wanted in zip(submitted, expected, strict=True):
        matches &= given == wanted
    return Pass() if matches else Fail()
