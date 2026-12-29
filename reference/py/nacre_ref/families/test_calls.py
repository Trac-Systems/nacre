"""Family 2 recipes, simulated histories, and resource boundaries."""

from copy import copy
from dataclasses import replace
from itertools import chain, repeat
from unittest import TestCase
from unittest.mock import patch

from ..outcome import FACTORS
from ..scorer import F
from . import check, generate, history
from .api import (Answer, Call, Counter, Fail, HistoryResult, Ids, InputSink, InvalidCommitment,
                  InvalidRules, Job, Pass, Reply, StageCounters)
from .stream import open_streams
from .test_api import make_job
from .test_history import ascii_decode, options, script
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


def _graphic(text):
    return witness_ids(text, ascii_decode)[1:-1]


def _argument(key, value):
    return (154847, *_graphic(key), 154848, 154849, *_graphic(str(value)), 154850)


def _call(name, ticket, *, key="x"):
    return (154842, 154843, *_graphic(name), *_argument(key, ticket), 154844, 154829)


def _reply(ticket):
    return (154845, *_graphic(str(ticket)), 154846, 154828, 154841)


def witness(job: Job, state) -> Ids:
    """Trace the unique route backward and use the ticket required at each source."""
    incoming = {edge.destination: (name, edge.source) for name, edge in state.edges.items()}
    location = state.goal[:2]
    frames = []
    for _ in range(job.reservations.turns):
        name, location = incoming[location]
        frames.append(_call(name, location[1]))
    if location != state.cells[:2]:
        raise AssertionError("witness did not reach the root")
    return tuple(chain.from_iterable(reversed(frames)))


def _offsets(values):
    """Invert the suffix swaps for the explicitly selected zero-based values."""
    slots, locations = {}, {}
    offsets = []
    for step, value in enumerate(values):
        slot = locations.get(value, value)
        offsets.append(slot - step)
        displaced = slots.get(step, step)
        slots[slot] = displaced
        locations[displaced] = slot
    return offsets


def _example_source(job, case):
    descending = case == "C"
    labels = range(8_999_999, 8_999_992, -1) if descending else range(7)
    functions = range(25, 19, -1) if descending else range(6)
    tickets = range(89_999_999, 89_999_994, -1) if descending else range(5)
    orders = {"A": range(6), "B": range(5, -1, -1), "C": (1, 4, 0, 3, 5, 2)}
    return PrescribedStreams(job, {
        0: _offsets(labels), 1: _offsets(functions), 2: _offsets(tickets),
        3: (int(case == "B"),), 4: _offsets(orders[case]),
    })


def _extreme_source(job):
    m = job.reservations.turns
    # Draw every large-population entry from a previously unvisited high slot.
    # Choose the second branch, with the largest labels, tickets, and function numbers.
    return PrescribedStreams(job, {
        0: repeat(9_000_000 - (2 * m + 1), 2 * m + 1),
        1: _offsets(range(25, 25 - 2 * m, -1)),
        2: repeat(90_000_000 - (2 * m - 1), 2 * m - 1),
        3: (1,),
        4: _offsets(reversed(range(2 * m))),
    })


def _build(job, streams):
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, streams, sink)
    sink.finish()
    return tuple(prompt), state


def _with_limits(job, **limits):
    result = copy(job)
    reservations = replace(job.reservations, **limits)
    object.__setattr__(result, "reservations", reservations)
    object.__setattr__(result, "check_context", replace(job.check_context, reservations=reservations))
    return result


_EXAMPLES = (
    (
        "A",
        "27,1000000,10000000,1000003,1000000,0,1000001,1000001,1,1000002,"
        "1000002,2,1000003,1000000,3,1000004,1000004,4,1000005,1000005,5,1000006",
        (("a", 10000000), ("b", 10000001), ("c", 10000002)),
        (("a", 10000000), ("b", 10000001), ("c", 10000001)),
    ),
    (
        "B",
        "27,1000000,10000000,1000006,1000005,5,1000006,1000004,4,1000005,"
        "1000000,3,1000004,1000002,2,1000003,1000001,1,1000002,1000000,0,1000001",
        (("d", 10000000), ("e", 10000003), ("f", 10000004)),
        (("a", 10000000), ("b", 10000001), ("c", 10000002)),
    ),
    (
        "C",
        "27,9999999,99999999,9999996,9999998,24,9999997,9999995,21,9999994,"
        "9999999,25,9999998,9999999,22,9999995,9999994,20,9999993,9999997,23,9999996",
        (("z", 99999999), ("y", 99999998), ("x", 99999997)),
        (("z", 99999999), ("y", 99999998), ("w", 99999997)),
    ),
)


class CallTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 2)

    def test_worked_examples_and_exact_prefixes(self):
        job = make_job(2)
        for case, text, good, bad in _EXAMPLES:
            with self.subTest(case=case):
                expected_prompt = (154822, 154824, 154827, *_graphic(text), 154828, 154841)
                prompt, state = _build(job, _example_source(job, case))
                self.assertEqual(prompt, expected_prompt)
                self.assertIs(state.context, job.check_context)
                self.assertFalse(hasattr(state.context.key, "seed"))
                for steps, value in ((good, F), (bad, 0)):
                    frames = tuple(_call(*step) for step in steps)
                    ids = tuple(chain.from_iterable(frames))
                    if value == F:
                        self.assertEqual(witness(job, state), ids)
                    greedy = script(ids)
                    opts = options(job)
                    with patch.object(history, "open_streams", side_effect=lambda job: _example_source(job, case)):
                        self.assertEqual(history.run(job, greedy=greedy, **opts), HistoryResult(value, ids))
                        self.assertEqual(history.replay(job, ids, claimed_value=value, **options(job)),
                                         HistoryResult(value, ids))
                    prefix = expected_prompt
                    expected = []
                    # A's stale final argument does not change the ticket returned by b.
                    reply_steps = good if case == "A" else steps
                    for index, frame in enumerate(frames):
                        expected.extend(prefix + frame[:i] for i in range(len(frame)))
                        if index < len(frames) - 1:
                            prefix += frame + _reply(reply_steps[index + 1][1])
                    self.assertEqual(greedy.call_count, len(expected))
                    for observed, exact in zip(greedy.call_args_list, expected):
                        self.assertEqual(tuple(observed.args[0]), exact)
                    self.assertEqual(opts["check_counters"].snapshot()[Counter.DECODED_BYTES], 30)

    def test_mutated_components_schema_and_framing(self):
        job = make_job(2)
        valid = _call("a", 10000000)
        cases = {
            "unknown name": _call("z", 10000000),
            "listed at another source": _call("b", 10000000),
            "wrong key": _call("a", 10000000, key="y"),
            "wrong ticket": _call("a", 10000001),
            "missing x": (154842, 154843, *_graphic("a"), 154844, 154829),
            "duplicate x": (*valid[:-2], *_argument("x", 10000000), *valid[-2:]),
            "extra key": (*valid[:-2], *_argument("y", 10000000), *valid[-2:]),
            "ordinary answer": witness_ids("10000000", ascii_decode),
            "first token stop": (154829,),
            "unused ID": (154842, 154879, *valid[2:]),
            "undecodable thinking": (127, *valid),
            "missing close": valid[1:],
            "repeated close": (154842, *valid),
            "call suffix": (*valid[:-1], *_graphic("q"), valid[-1]),
            "wrong stop": (*valid[:-1], 154820),
        }
        for spelling in ("010000000", "+10000000", "10000000 ", "true", "-0", "2147483648", "-2147483649"):
            cases[spelling] = _call("a", spelling)
        for index in (1, 3, 5, 6, 15, 16):
            cases[f"delimiter {index}"] = (*valid[:index], 0, *valid[index + 1:])

        with patch.object(history, "open_streams", side_effect=lambda job: _example_source(job, "A")):
            for name, ids in cases.items():
                with self.subTest(case=name):
                    opts = options(job)
                    self.assertEqual(history.replay(job, ids, **opts), HistoryResult(0, ids))
                    counts = opts["check_counters"].snapshot()
                    self.assertEqual((counts[Counter.TURNS], counts[Counter.INPUT_IDS]), (1, 140))

    def test_required_cells_protection_and_exact_terminal_goal(self):
        job = make_job(2)
        _, state = _build(job, _example_source(job, "A"))
        counters = StageCounters(job)

        def step(current, name, ticket):
            return check(job, Call(_call(name, ticket)[1:-1], lambda ids: ascii_decode(ids, 128)),
                         current, StageCounters(job))

        ticket = state.cells[1]
        self.assertEqual(check(job, Answer("a"), state, counters), Fail())
        self.assertEqual(step(replace(state, cells=(state.cells[0] + 1, ticket, 0)), "a", ticket), Fail())
        self.assertEqual(step(replace(state, cells=(state.cells[0], ticket + 1, 0)), "a", ticket + 1), Fail())
        # Inject a protected write of the existing value into an otherwise legal edge.
        edges = dict(state.edges)
        edges["a"] = replace(edges["a"], marker_write=0)
        self.assertEqual(step(replace(state, edges=edges), "a", ticket), Fail())
        reply = step(state, "a", ticket)
        self.assertIsInstance(reply, Reply)
        self.assertEqual(reply.state.cells, (1000001, 10000001, 0))
        self.assertEqual(state.cells, (1000000, 10000000, 0))
        last = step(reply.state, "b", 10000001).state
        self.assertEqual(step(last, "c", 10000002), Pass())
        self.assertEqual(step(replace(last, cells=(*last.cells[:2], 1)), "c", 10000002), Fail())

    def test_alternate_ordinary_spelling_and_history_claims(self):
        job = make_job(2)
        _, state = _build(job, open_streams(job))
        ids = witness(job, state)
        ticket = ascii_decode(ids[7:15], 8)

        def decode(span, budget):
            if tuple(span) == (128,) and budget >= len(ticket):
                return ticket
            return ascii_decode(span, budget)

        alternate = ids[:7] + (128,) + ids[15:]
        opts = options(job, decode=decode)
        self.assertEqual(history.replay(job, alternate, claimed_value=F, **opts), HistoryResult(F, alternate))
        self.assertEqual(opts["check_counters"].snapshot()[Counter.DECODED_BYTES], 30)
        for claim, value in ((ids[:-1], F), (ids + (154829,), F), (ids, 0)):
            with self.subTest(length=len(claim), value=value):
                with self.assertRaises(InvalidCommitment):
                    history.replay(job, claim, claimed_value=value, **options(job))

    def test_all_levels_and_extreme_shapes(self):
        for level, factor in enumerate(FACTORS):
            job = make_job(2, level=level)
            m = 3 + level
            limits = job.reservations
            self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes, limits.turns),
                             (512 * factor, 128 * factor, 8192 * factor, m))
            self.assertEqual((limits.build_work, limits.check_work), (134217728 * factor,) * 2)
            expected_draws = dict(enumerate((2 * m + 1, 2 * m, 2 * m - 1, 1, 2 * m)))
            for source_factory in (open_streams, _extreme_source):
                with self.subTest(level=level, source=source_factory.__name__):
                    streams = source_factory(job)
                    with record_picks() as picks:
                        prompt, state = _build(job, streams)
                    assert_pick_requests(
                        self, picks,
                        range(9_000_000, 9_000_000 - (2 * m + 1), -1),
                        range(26, 26 - 2 * m, -1),
                        range(90_000_000, 90_000_000 - (2 * m - 1), -1),
                        (2,), range(2 * m, 0, -1),
                    )
                    ids = witness(job, state)
                    opts = options(job)
                    with patch.object(history, "open_streams", side_effect=source_factory):
                        self.assertEqual(history.replay(job, ids, claimed_value=F, **opts), HistoryResult(F, ids))
                    build = opts["build_counters"].snapshot()
                    verified = opts["check_counters"].snapshot()
                    self.assertEqual(draw_counts(streams), expected_draws)
                    self.assertEqual(build[Counter.WORDS], sum(expected_draws.values()))
                    self.assertLessEqual(build[Counter.SWAP_ENTRIES], 2 * (2 * m + 1))
                    self.assertEqual(build[Counter.SCALAR_VISITS], 2 * m)
                    self.assertEqual(build[Counter.INPUT_IDS], len(prompt))
                    self.assertEqual(verified[Counter.INPUT_IDS], len(prompt) + 12 * (m - 1))
                    self.assertLessEqual(verified[Counter.INPUT_IDS], min(20 + 50 * m, limits.input_ids))
                    self.assertEqual(verified[Counter.OUTPUT_IDS], len(ids))
                    self.assertEqual(len(ids), 18 * m)
                    self.assertLessEqual(len(ids), limits.output_ids)
                    self.assertEqual(verified[Counter.DECODED_BYTES], 10 * m)
                    self.assertLessEqual(verified[Counter.DECODED_BYTES], limits.decoded_bytes)
                    self.assertEqual(verified[Counter.TURNS], m)
                    self.assertEqual(verified[Counter.SCALAR_VISITS], m)
                    self.assertEqual((verified[Counter.WORDS], verified[Counter.SWAP_ENTRIES]), (0, 0))
                    text = ascii_decode(prompt[3:-2], limits.input_ids)
                    self.assertEqual(int(text.split(",", 1)[0]), 27 + 4 * level)
                    if source_factory is _extreme_source:
                        self.assertEqual(build[Counter.SWAP_ENTRIES], 2 * (2 * m + 1))
                        self.assertEqual(state.cells[:2], (10_000_000 - (2 * m + 1), 100_000_000 - (2 * m - 1)))
                        self.assertEqual(state.goal, (9_999_999, 0, 0))

    def test_exact_output_limit_and_exhaustion_on_a_continuation(self):
        for level in range(len(FACTORS)):
            job = make_job(2, level=level)
            _, state = _build(job, open_streams(job))
            ids = witness(job, state)
            limit = job.reservations.output_ids
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    candidate = (0,) * (limit - len(ids) + delta) + ids
                    greedy = script(candidate)
                    expected = HistoryResult(F if delta <= 0 else 0, candidate[:limit])
                    self.assertEqual(history.run(job, greedy=greedy, **options(job)), expected)
                    self.assertEqual(greedy.call_count, len(expected.ids))
                    if delta <= 0:
                        self.assertEqual(history.replay(job, candidate, **options(job)), expected)
                    else:
                        with self.assertRaises(InvalidCommitment):
                            history.replay(job, candidate, **options(job))

            # A continuing call that uses the last available ID must still charge its reply.
            first = ids[:18]
            exhausted = (0,) * (limit - len(first)) + first
            opts = options(job)
            self.assertEqual(history.replay(job, exhausted, **opts), HistoryResult(0, exhausted))
            build, verified = (opts[name].snapshot() for name in ("build_counters", "check_counters"))
            self.assertEqual(verified[Counter.INPUT_IDS], build[Counter.INPUT_IDS] + 12)
            self.assertEqual(verified[Counter.TURNS], 1)

    def test_aggregate_decoded_byte_limit(self):
        for level in range(len(FACTORS)):
            job = make_job(2, level=level)
            _, state = _build(job, open_streams(job))
            ids = witness(job, state)
            limit = job.reservations.decoded_bytes
            calls_bytes = 10 * job.reservations.turns
            # The single test-only ordinary ID expands in the final thinking span.
            candidate = ids[:-18] + (128,) + ids[-18:]
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    def decode(span, budget):
                        if tuple(span) == (128,):
                            self.assertEqual(budget, limit - calls_bytes + 10)
                            return " " * (limit - calls_bytes + delta)
                        return ascii_decode(span, budget)

                    opts = options(job, decode=decode)
                    expected = F if delta <= 0 else 0
                    self.assertEqual(history.replay(job, candidate, **opts), HistoryResult(expected, candidate))
                    counts = opts["check_counters"].snapshot()
                    self.assertEqual(counts[Counter.TURNS], job.reservations.turns)
                    # On excess, the last eight-byte ticket is rejected with seven bytes remaining.
                    self.assertEqual(counts[Counter.DECODED_BYTES], limit + delta if delta <= 0 else limit - 7)

    def test_input_reservation_includes_every_reply(self):
        for level in range(len(FACTORS)):
            job = make_job(2, level=level)
            prompt, state = _build(job, open_streams(job))
            ids = witness(job, state)
            total = len(prompt) + 12 * (job.reservations.turns - 1)
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    bounded = _with_limits(job, input_ids=total - delta)
                    opts = options(bounded)
                    greedy = script(ids)
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidRules, "longest path exceeds input ID bound"):
                            history.run(bounded, greedy=greedy, **opts)
                        greedy.assert_not_called()
                    else:
                        self.assertEqual(history.run(bounded, greedy=greedy, **opts), HistoryResult(F, ids))
                        self.assertEqual(opts["check_counters"].snapshot()[Counter.INPUT_IDS], total)

    def test_maximum_path_length_and_one_over_turn_counter(self):
        for m in (9, 10, 11):
            with self.subTest(m=m):
                job = make_job(2, level=min(m - 3, 7))
                if m > 10:
                    object.__setattr__(job, "key", replace(job.key, level=m - 3))
                    streams = open_streams(job)
                    with self.assertRaisesRegex(InvalidRules, "path length"):
                        _build(job, streams)
                    self.assertEqual(draw_counts(streams), {})
                else:
                    _, state = _build(job, open_streams(job))
                    ids = witness(job, state)
                    opts = options(job)
                    self.assertEqual(history.replay(job, ids, **opts), HistoryResult(F, ids))
                    counts = opts["check_counters"]
                    self.assertEqual(counts.snapshot()[Counter.TURNS], m)
                    with self.assertRaisesRegex(InvalidRules, "turns bound"):
                        counts.add(Counter.TURNS)

    def test_word_and_swap_limit_edges_with_injected_counts(self):
        job = make_job(2, level=7)
        for counter, limit, required in ((Counter.WORDS, job.reservations.words, 81),
                                         (Counter.SWAP_ENTRIES, job.reservations.swap_entries, 42)):
            for delta in (-1, 0, 1):
                with self.subTest(counter=counter, delta=delta):
                    streams = _extreme_source(job)
                    injected = limit - required + delta
                    if counter == Counter.WORDS:
                        streams.counters.add(counter, injected)
                    else:
                        streams._live_swaps = injected
                    if delta > 0:
                        emit = []
                        with self.assertRaisesRegex(InvalidRules, f"{counter.value} bound"):
                            generate(job, streams, InputSink(job, emit.extend))
                        self.assertEqual(emit, [])
                    else:
                        _build(job, streams)
                        self.assertEqual(streams.counters.snapshot()[counter], limit + delta)

    def test_build_and_check_visit_edges(self):
        job = make_job(2, level=7)
        m = job.reservations.turns
        for delta in (-1, 0, 1):
            with self.subTest(phase="build", delta=delta):
                bounded = _with_limits(job, scalar_visits=2 * m - delta)
                if delta > 0:
                    with self.assertRaisesRegex(InvalidRules, "scalar_visits bound"):
                        _build(bounded, open_streams(bounded))
                else:
                    streams = open_streams(bounded)
                    _build(bounded, streams)
                    self.assertEqual(streams.counters.snapshot()[Counter.SCALAR_VISITS], 2 * m)
            with self.subTest(phase="check", delta=delta):
                bounded = _with_limits(job, scalar_visits=m)
                _, state = _build(job, open_streams(job))
                state = replace(state, context=bounded.check_context)
                counts = StageCounters(bounded)
                counts.add(Counter.SCALAR_VISITS, m - 1 + delta)
                ids = witness(bounded, state)[:18]
                turn = Call(ids[1:-1], lambda span: ascii_decode(span, 128))
                if delta > 0:
                    with self.assertRaisesRegex(InvalidRules, "lookup limit"):
                        check(bounded, turn, state, counts)
                else:
                    self.assertIsInstance(check(bounded, turn, state, counts), Reply)
                    self.assertEqual(counts.snapshot()[Counter.SCALAR_VISITS], m + delta)
