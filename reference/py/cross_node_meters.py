"""Emit generated-job meters for the Rust parity test (spec 12 §6)."""

import sys
from dataclasses import replace

from nacre_ref.families import check, generate, history
from nacre_ref.families.api import Answer, Counter, InputSink, InvalidTurn, Job, StageCounters
from nacre_ref.families.stream import open_streams
from nacre_ref.families.test_api import settings
from nacre_ref.families.test_integration import _decoder, _witness
from nacre_ref.outcome import Plan, Registry
from nacre_ref.scorer import F


def scratch(counters):
    counts = counters.snapshot()
    return counts[Counter.ARITHMETIC_CELLS], counts[Counter.SCALAR_VISITS]


def sweep(seed):
    registry = Registry(tuple(replace(family, enabled=True) for family in Registry.launch().families))
    active = settings()
    decode = _decoder()
    for level in range(8):
        scale = 1 if level == 0 else 2
        schedule = Plan(scale, (level,) * 32).schedule(registry)
        for band in schedule.bands:
            for ordinal in range(band.quota):
                position = band.first + ordinal
                job = Job(schedule, seed, position, settings=active)
                streams = open_streams(job)
                sink = InputSink(job, lambda _: None)
                state = generate(job, streams, sink)
                sink.finish()
                draws = streams.counters.snapshot()
                counters = StageCounters(job)
                try:
                    check(job, Answer("0"), state, counters)
                except InvalidTurn:
                    pass
                print(position, draws[Counter.WORDS], draws[Counter.SWAP_ENTRIES],
                      *scratch(streams.counters), *scratch(counters))
                if ordinal == 0:
                    ids = _witness(job.key.family)(job, state)
                    counters = StageCounters(job)
                    outcome = history.replay(job, ids, check_counters=counters, decode=decode)
                    if outcome.value != F:
                        raise AssertionError(f"family {job.key.family} level {level} witness")
                    print(*scratch(counters), *ids)


if __name__ == "__main__":
    sweep(bytes.fromhex(sys.argv[1]))
