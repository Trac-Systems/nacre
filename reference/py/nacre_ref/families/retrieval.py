"""Generate long retrieval prompts and check exact typed answers."""

from dataclasses import dataclass
from itertools import chain

from .api import (
    Answer, BoundedStreams, BuildCounters, CheckContext, Fail, FamilyState,
    InputSink, InvalidRules, InvalidTurn, Job, Pass, StageCounters, Turn, TurnResult,
)
from .notation import write_prompt
from .stream import U
from .typed import read_object


_RECORD_LIMIT = 64_511
_MIN_FIELD = 1_000_000
_POPULATION = 9_000_000


@dataclass(frozen=True, slots=True)
class RetrievalState(FamilyState):
    context: CheckContext
    record_id: int
    value: int


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> RetrievalState:
    record_count = 512 * job.factor - 1
    target_count = 64 * job.factor
    if not 0 < target_count <= record_count <= _RECORD_LIMIT:
        raise InvalidRules("retrieval record bounds")
    if 16 + 16 * record_count != job.reservations.input_ids:
        raise InvalidRules("generated input size")
    if 2 * record_count + 1 > job.reservations.words:
        raise InvalidRules("generated job words bound")

    record_ids = tuple(_MIN_FIELD + offset for offset in streams.distinct(0, _POPULATION, record_count))
    values = tuple(_MIN_FIELD + U(streams, _POPULATION, 1) for _ in range(record_count))
    target = U(streams, target_count, 2)
    record_id = record_ids[target]

    pairs = zip(record_ids, values, strict=True)
    write_prompt(job, chain(chain.from_iterable(pairs), (record_id,)), sink)
    return RetrievalState(job.check_context, record_id, values[target])


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    if not isinstance(state, RetrievalState) or state.context is not context:
        raise InvalidRules("retrieval requires state from its own build")
    if not isinstance(turn, Answer):
        return Fail()
    try:
        fields = read_object(context, turn, {"id": int, "value": int})
    except InvalidTurn:
        return Fail()
    return Pass() if (fields["id"], fields["value"]) == (state.record_id, state.value) else Fail()
