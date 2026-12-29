"""Dispatch for the Python reference's generated exam families."""

from types import MappingProxyType, ModuleType

from ..outcome import FamilyNotImplemented
from . import (algebra, arrays, balances, calendar, calls, discrete, geometry,
               intervals, moments, optima, postfix, proofs, quantities,
               relations, retrieval, strings, symbols, vectors)
from .api import (BoundedStreams, BuildCounters, Counter, FamilyState, InputSink, InvalidRules, Job,
                  StageCounters, Turn, TurnResult)
from .stream import _IndexedStreams, supports_stream


GENERATOR_1 = MappingProxyType({
    0: vectors,
    1: postfix,
    2: calls,
    3: retrieval,
    4: algebra,
    5: algebra,
    6: moments,
    7: geometry,
    8: proofs,
    9: proofs,
    10: optima,
    11: optima,
    12: relations,
    13: relations,
    14: quantities,
    15: quantities,
    16: symbols,
    17: symbols,
    18: strings,
    19: balances,
    20: balances,
    21: intervals,
    22: strings,
    23: calendar,
    24: intervals,
    25: discrete,
    26: arrays,
    27: arrays,
    28: geometry,
    29: discrete,
    30: vectors,
    31: moments,
})


def supports_family(family: int, generator: int, class_: int) -> bool:
    return (supports_stream(family, generator) and GENERATOR_1.get(family) is not None
            and class_ == int(family == 3))


def _family(job: Job) -> ModuleType:
    if job.key.generator == 1:
        family = GENERATOR_1.get(job.key.family)
        if family is not None:
            return family
    raise FamilyNotImplemented(job.key)


def generate(job: Job, streams: BoundedStreams, sink: InputSink) -> FamilyState:
    """Send initial IDs to sink and return the freshly constructed family state."""
    family = _family(job)
    counters = streams.counters
    if counters.job is not job or sink.job is not job:
        raise InvalidRules("generated build resources belong to a different job")
    if isinstance(streams, _IndexedStreams):
        streams.claim_build()
    elif counters.snapshot()[Counter.WORDS]:
        raise InvalidRules("generated build requires a fresh draw source")
    return family.generate(job, streams, sink, counters)


def check(job: Job, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    """Check a complete turn against state from local construction or the last reply."""
    family = _family(job)
    context = job.check_context
    if counters.job is not context or isinstance(counters, BuildCounters):
        raise InvalidRules("generated check requires its own job counters")
    return family.check(context, turn, state, counters)
