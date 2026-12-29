"""Independent witnesses and conformance tests for families 10 and 11."""

from collections import defaultdict, deque
from contextlib import nullcontext
from dataclasses import replace
from functools import cache
from itertools import combinations, compress, permutations, product
import os
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..model import V
from ..outcome import FACTORS, Family
from ..scorer import F
from . import check, generate, history, optima
from .api import (Answer, Counter, HistoryResult, InputSink, InvalidCommitment,
                  InvalidRules, Job, Pass, StageCounters)
from .stream import open_streams
from .test_api import SEED, make_job, schedule_for, settings
from .test_history import ascii_decode, graphic_ids
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


_EXAMPLES = {
    10: (
        ("148,1,1,1,1,1,1,1,1,1,1,1,1", "1,3", "1,2"),
        ("148,1,5,9,2,10,1,2,2,8,1,3,4", "6,6", "9,6"),
        ("148,5,2,2,7,9,3,1,5,1,9,4,1", "6,6", "6,12"),
    ),
    11: (
        ("156,1,9,9,9,1,9,9,9,1,2,3,5", "3,5", "3,6"),
        ("156,2,2,2,2,2,2,2,2,2,4,4,4", "6,8", "6,6"),
        ("156,1,2,9,1,9,9,9,1,2,8,1,2", "5,8", "4,8"),
    ),
}


@cache
def _decoder():
    path = os.environ.get("NACRE_TOKENIZER_JSON")
    return pinned_decoder(Path(path).read_bytes()) if path else ascii_decode


def _network_optima(state):
    p = state.context.key.level + 3
    lengths = {}
    residual = [[0] * (p + 1) for _ in range(p + 1)]
    for source, edges in enumerate(state.edges):
        for target, (length, capacity) in enumerate(edges, source + 1):
            lengths[source, target] = length
            residual[source][target] = capacity

    # Every path is determined by its strictly increasing interior vertices.
    distance = min(
        sum(lengths[a, b] for a, b in zip((0, *interior), (*interior, p)))
        for size in range(p)
        for interior in combinations(range(1, p), size)
    )

    # Augment shortest residual paths to exhaustion to compute integral flow.
    flow = 0
    while True:
        parent = {0: None}
        pending = deque([0])
        while pending and p not in parent:
            source = pending.popleft()
            for target, capacity in enumerate(residual[source]):
                if capacity and target not in parent:
                    parent[target] = source
                    pending.append(target)
        if p not in parent:
            return distance, flow
        path = []
        target = p
        while target != 0:
            source = parent[target]
            path.append((source, target))
            target = source
        amount = min(residual[a][b] for a, b in path)
        for a, b in path:
            residual[a][b] -= amount
            residual[b][a] += amount
        flow += amount


def _assignment_optima(state):
    # Enumerate assignments to each half of the rows, then join on
    # complementary column sets.
    p = len(state.times)
    columns = frozenset(range(p))
    split = p // 2

    def assignments(rows):
        best = defaultdict(lambda: 99 * p)
        for selected in permutations(columns, len(rows)):
            used = frozenset(selected)
            cost = sum(row[column] for row, column in zip(rows, selected))
            best[used] = min(best[used], cost)
        return best

    first = assignments(state.costs[:split])
    second = assignments(state.costs[split:])
    matching = min(cost + second[columns - used] for used, cost in first.items())

    makespan = min(
        max(sum(compress(state.times, selection)),
            sum(compress(state.times, (not chosen for chosen in selection))))
        for selection in product((False, True), repeat=p)
    )
    return matching, makespan


def _text(values):
    return ",".join(map(str, values))


def _answer_text(state):
    return _text(_network_optima(state) if state.context.key.family == 10 else _assignment_optima(state))


def witness(job, state):
    """Spell both optima as one empty-thinking ordinary answer."""
    if state.context is not job.check_context:
        raise InvalidRules("generated witness state belongs to a different job")
    return witness_ids(_answer_text(state), _decoder())


def _source(job, fields):
    if fields is None:
        return open_streams(job)
    return PrescribedStreams(job, {0: (value - 1 for value in fields)})


def _build(job, fields=None):
    source = _source(job, fields)
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return state, tuple(prompt), source


def _replay(job, ids, *, fields=None, decode=None, value=None, counters=None):
    source = (nullcontext() if fields is None else
              patch.object(history, "open_streams", side_effect=lambda current: _source(current, fields)))
    with source:
        return history.replay(job, ids, decode=_decoder() if decode is None else decode,
                              claimed_value=value, check_counters=StageCounters(job) if counters is None else counters)


def _with_limits(job, **limits):
    reservations = replace(job.reservations, **limits)
    object.__setattr__(job, "reservations", reservations)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=reservations))
    return job


class OptimaTests(TestCase):
    def test_worked_examples(self):
        for family, cases in _EXAMPLES.items():
            for case, (prompt, answer, near_miss) in enumerate(cases, 1):
                with self.subTest(family=family, case=case):
                    job = make_job(family)
                    fields = tuple(map(int, prompt.split(",")[1:]))
                    state, ids, source = _build(job, fields)
                    self.assertEqual(ids, (154822, 154824, 154827, *graphic_ids(prompt), 154828, 154841))
                    self.assertEqual(draw_counts(source), {0: 12})
                    self.assertEqual(_answer_text(state), answer)
                    for stop in (154820, 154827):
                        good = witness_ids(answer, _decoder(), stop=stop)
                        bad = witness_ids(near_miss, _decoder(), stop=stop)
                        self.assertEqual(_replay(job, good, fields=fields), HistoryResult(F, good))
                        self.assertEqual(_replay(job, bad, fields=fields), HistoryResult(0, bad))

    def test_extreme_inputs_and_last_field_rejection(self):
        for family, expected in ((10, (99, 990)), (11, (990, 495))):
            job = make_job(family, level=7)
            fields = (99,) * 110
            state, prompt, _ = _build(job, fields)
            answer = witness(job, state)
            self.assertEqual(len(prompt), 338)
            self.assertEqual(answer, witness_ids(_text(expected), _decoder()))
            accepted = StageCounters(job)
            self.assertEqual(_replay(job, answer, fields=fields, counters=accepted).value, F)
            for index in range(len(expected)):
                with self.subTest(family=family, index=index):
                    changed = list(expected)
                    # In family 10, 989 is still a feasible integral flow.
                    changed[index] -= 1
                    bad = witness_ids(_text(changed), _decoder())
                    rejected = StageCounters(job)
                    self.assertEqual(_replay(job, bad, fields=fields, counters=rejected).value, 0)
                    self.assertEqual(rejected.snapshot(), accepted.snapshot())
                    if index == 1:
                        padded = (0,) * (job.reservations.output_ids - len(bad)) + bad
                        late = StageCounters(job)
                        self.assertEqual(_replay(job, padded, fields=fields, counters=late).value, 0)
                        self.assertEqual(late.snapshot()[Counter.OUTPUT_IDS], job.reservations.output_ids)
                        self.assertEqual(late.snapshot()[Counter.SCALAR_VISITS],
                                         accepted.snapshot()[Counter.SCALAR_VISITS])

    def test_direct_and_indirect_shortest_paths_tie_and_all_cuts_are_checked(self):
        p = 10
        job = make_job(10, level=p - 3)
        lengths = {(0, 1): 49, (1, p): 50, (0, 2): 50, (2, p): 49}
        fields = tuple(value for edge in combinations(range(p + 1), 2)
                       for value in (lengths.get(edge, 99), 99))
        state, _, _ = _build(job, fields)
        self.assertEqual(_network_optima(state), (99, 990))
        with patch.object(optima, "min", wraps=min, create=True) as minimum:
            self.assertEqual(_replay(job, witness(job, state), fields=fields).value, F)
        cut_capacities = [call.args[1] for call in minimum.call_args_list if len(call.args) == 2]
        expected = []
        for choices in product((False, True), repeat=p - 1):
            source_side = (True, *reversed(choices), False)
            expected.append(99 * sum(a and not b for a, b in combinations(source_side, 2)))
        self.assertEqual(len(cut_capacities), 512)
        self.assertEqual(cut_capacities, expected)

    def test_every_schedule_includes_empty_full_and_dominant_job(self):
        p = 10
        job = make_job(11, level=p - 3)
        times = (99, *range(1, p))
        fields = (99,) * (p * p) + times
        state, _, _ = _build(job, fields)
        self.assertEqual(_assignment_optima(state), (990, 99))
        expected_loads = []
        for choices in product((False, True), repeat=p):
            left = sum(compress(times[::-1], choices))
            expected_loads.append((left, sum(times) - left))
        with patch.object(optima, "max", wraps=max, create=True) as scheduled:
            self.assertEqual(_replay(job, witness(job, state), fields=fields).value, F)
        self.assertEqual(len(scheduled.call_args_list), 1023)
        self.assertEqual([call.args for call in scheduled.call_args_list], expected_loads[1:])
        self.assertEqual((expected_loads[0], expected_loads[-1]), ((0, 144), (144, 0)))

    def test_every_level_and_draw_count(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    words = p * (p + 1) if family == 10 else p * p + p
                    with record_picks() as picks:
                        state, prompt, source = _build(job)
                    assert_pick_requests(self, picks, (99,) * words)
                    self.assertEqual(draw_counts(source), {0: words})
                    self.assertIs(state.context, job.check_context)
                    self.assertFalse(hasattr(state.context.key, "seed"))
                    self.assertEqual(_decoder()(prompt[3:6], 3), str(100 + 8 * (family - 4) + level))

                    limits = job.reservations
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes,
                                      limits.build_work, limits.check_work, limits.turns),
                                     (512 * factor, 128 * factor, 8192 * factor,
                                      134217728 * factor, 134217728 * factor, 1))
                    self.assertEqual((limits.words, limits.swap_entries,
                                      limits.arithmetic_cells, limits.scalar_visits),
                                     (256, 256, 2**16, 2**20))
                    self.assertLessEqual(len(prompt), min(limits.input_ids, 128 + 4 * p * p, 8 + 3 * words))
                    ids = witness(job, state)
                    common = max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5)
                    self.assertLessEqual(len(ids), min(limits.output_ids, max(12, 13 * p + 2), common))

                    counters = StageCounters(job)
                    self.assertEqual(_replay(job, ids, counters=counters, value=F), HistoryResult(F, ids))
                    build = source.counters.snapshot()
                    checked = counters.snapshot()
                    self.assertEqual(build[Counter.WORDS], words)
                    self.assertEqual(build[Counter.SWAP_ENTRIES], 0)
                    self.assertEqual(build[Counter.ARITHMETIC_CELLS], words + 1)
                    self.assertEqual(build[Counter.SCALAR_VISITS], words)
                    self.assertEqual(checked[Counter.WORDS], 0)
                    self.assertEqual(checked[Counter.SWAP_ENTRIES], 0)
                    self.assertEqual(checked[Counter.TURNS], 1)
                    self.assertEqual(checked[Counter.DECODED_BYTES], len(ids) - 2)
                    self.assertEqual(checked[Counter.INPUT_IDS], len(prompt))
                    self.assertEqual(checked[Counter.OUTPUT_IDS], len(ids))
                    if family == 10:
                        edges, cuts = words // 2, 2 ** (p - 1)
                        self.assertEqual(checked[Counter.SCALAR_VISITS], p + edges + cuts * (1 + p + edges) + 2)
                        self.assertEqual(checked[Counter.ARITHMETIC_CELLS], words + p + 1 + 12)
                    else:
                        subsets = 2 ** p
                        self.assertEqual(checked[Counter.SCALAR_VISITS], p + 2 * subsets + p * (subsets // 2))
                        self.assertEqual(checked[Counter.ARITHMETIC_CELLS], words + subsets + 12)

    def test_state_identity_and_fresh_draw_source(self):
        for family in _EXAMPLES:
            with self.subTest(family=family):
                job, other = make_job(family), make_job(family)
                self.assertEqual(job.check_context, other.check_context)
                state, _, source = _build(job)
                answer = Answer(_answer_text(state))
                self.assertIsInstance(check(job, answer, state, StageCounters(job)), Pass)
                with self.assertRaises(InvalidRules):
                    check(other, answer, state, StageCounters(other))
                for lost_source in (source, open_streams(job)):
                    if lost_source is not source:
                        lost_source.pick(255, 1)
                    counts = lost_source.counters.snapshot()
                    sink = InputSink(job, lambda ids: self.fail("unexpected prompt"))
                    with self.assertRaisesRegex(InvalidRules, "fresh draw source"):
                        generate(job, lost_source, sink)
                    self.assertEqual(lost_source.counters.snapshot(), counts)

    def test_malformed_answers_and_history_claims(self):
        for family, cases in _EXAMPLES.items():
            job = make_job(family)
            prompt, answer, _ = cases[0]
            fields = tuple(map(int, prompt.split(",")[1:]))
            good = witness_ids(answer, _decoder())
            first, second = answer.split(",")
            for malformed in (f"+{answer}", f"0{answer}", f"-0,{second}", f"{answer},",
                              f"{answer} ", first, f"{2**63},{second}", f"{first},{-2**63 - 1}",
                              f"{answer},0"):
                with self.subTest(family=family, answer=malformed):
                    ids = witness_ids(malformed, _decoder())
                    self.assertEqual(_replay(job, ids, fields=fields).value, 0)
            for bad in ((154820,), good[1:], (154842, *good), (*good[:-1], 154829),
                        (V - 1, *good), (127, *good), (*good[:-1], 154842, 154820)):
                with self.subTest(family=family, case="framing", ids=bad):
                    self.assertEqual(_replay(job, bad, fields=fields), HistoryResult(0, bad))
            for bad, value in ((good[:-1], None), ((*good, 0), None), (good, 0)):
                with self.subTest(family=family, case="claim", ids=bad, value=value):
                    with self.assertRaises(InvalidCommitment):
                        _replay(job, bad, fields=fields, value=value)

    def test_trailing_separator_reserves_scan_scratch(self):
        for family, cases in _EXAMPLES.items():
            with self.subTest(family=family):
                job = make_job(family)
                prompt, answer, _ = cases[0]
                fields = tuple(map(int, prompt.split(",")[1:]))
                ids = witness_ids(f"{answer},", _decoder())
                counters = StageCounters(job)
                self.assertEqual(_replay(job, ids, fields=fields, counters=counters), HistoryResult(0, ids))
                self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], 28 if family == 10 else 32)
                self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 51 if family == 10 else 31)


class BoundsTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 10, 11)

    def test_level_above_maximum_is_rejected(self):
        for family in _EXAMPLES:
            with self.subTest(family=family):
                with self.assertRaisesRegex(ValueError, "plan levels"):
                    schedule_for(Family(family, enabled=True), level=8, scale=2)

    def test_build_word_swap_and_visit_edges(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                _, _, source = _build(job)
                baseline = source.counters.snapshot()
                for counter in (Counter.WORDS, Counter.SWAP_ENTRIES, Counter.SCALAR_VISITS):
                    limit = getattr(job.reservations, counter.value)
                    size = baseline[counter]
                    for delta in (-1, 0, 1):
                        with self.subTest(family=family, level=level, counter=counter, delta=delta):
                            source = open_streams(job)
                            sink = InputSink(job, lambda ids: None)
                            preload = limit - size + delta
                            if preload > limit:
                                with self.assertRaisesRegex(InvalidRules, counter.value):
                                    source.counters.observe(counter, preload)
                                continue
                            source.counters.add(counter, preload)
                            if delta > 0:
                                with self.assertRaisesRegex(InvalidRules, counter.value):
                                    generate(job, source, sink)
                                self.assertEqual(sink.written, 0)
                                self.assertEqual(draw_counts(source), {})
                            else:
                                generate(job, source, sink)
                                self.assertEqual(source.counters.snapshot()[counter], limit + delta)

    def test_check_visit_edges(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                state, _, _ = _build(job)
                answer = Answer(_answer_text(state))
                baseline = StageCounters(job)
                self.assertIsInstance(check(job, answer, state, baseline), Pass)
                counter = Counter.SCALAR_VISITS
                limit = job.reservations.scalar_visits
                size = baseline.snapshot()[counter]
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        counters = StageCounters(job)
                        preload = limit - size + delta
                        counters.add(counter, preload)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, counter.value):
                                check(job, answer, state, counters)
                            self.assertEqual(counters.snapshot()[counter], preload)
                        else:
                            self.assertIsInstance(check(job, answer, state, counters), Pass)
                            self.assertEqual(counters.snapshot()[counter], limit + delta)

    def test_scratch_and_input_edges(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                p = 3 + level
                # One digit per field reaches the exact minimum prompt.
                fields = (1,) * (p * (p + 1))
                state, prompt, source = _build(job, fields)
                ids = witness(job, state)
                counters = StageCounters(job)
                self.assertEqual(_replay(job, ids, fields=fields, counters=counters).value, F)
                check_cells = counters.snapshot()[Counter.ARITHMETIC_CELLS]
                build_cells = source.counters.snapshot()[Counter.ARITHMETIC_CELLS]
                for delta in (-1, 0, 1):
                    for kind, needed, error in (("input_ids", len(prompt), "input ID"),
                                                 ("arithmetic_cells", build_cells, "arithmetic_cells")):
                        with self.subTest(family=family, level=level, build=kind, delta=delta):
                            resized = _with_limits(make_job(family, level=level), **{kind: needed - delta})
                            if delta > 0:
                                with record_picks() as picks:
                                    with self.assertRaisesRegex(InvalidRules, error):
                                        _build(resized, fields)
                                self.assertEqual(picks, [])
                            else:
                                self.assertEqual(_build(resized, fields)[1], prompt)
                    with self.subTest(family=family, level=level, check="arithmetic_cells", delta=delta):
                        resized = _with_limits(make_job(family, level=level), arithmetic_cells=check_cells - delta)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "arithmetic_cells"):
                                _replay(resized, ids, fields=fields)
                        else:
                            self.assertEqual(_replay(resized, ids, fields=fields).value, F)
                    with self.subTest(family=family, level=level, input_cap=job.reservations.input_ids,
                                      delta=delta):
                        # Legal family prompts are shorter than the band cap.
                        sink = InputSink(job, lambda tokens: None)
                        size = job.reservations.input_ids + delta
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID"):
                                sink.write((0,) * size)
                            self.assertEqual(sink.written, 0)
                        else:
                            sink.write((0,) * size)
                            sink.finish()
                            self.assertEqual(sink.written, size)

    def test_available_work_edges(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(FACTORS):
                schedule = schedule_for(Family(family, enabled=True), level=level, scale=2)
                required = 134217728 * factor
                for stage in ("build", "check"):
                    for delta in (-1, 0, 1):
                        with self.subTest(family=family, level=level, stage=stage, delta=delta):
                            available = {"available_build_work": required, "available_check_work": required}
                            available[f"available_{stage}_work"] += delta
                            if delta < 0:
                                with self.assertRaisesRegex(InvalidRules, f"available {stage} work"):
                                    Job(schedule, SEED, schedule.bands[-1].first, settings=settings(), **available)
                            else:
                                job = Job(schedule, SEED, schedule.bands[-1].first, settings=settings(), **available)
                                self.assertEqual((job.reservations.build_work, job.reservations.check_work),
                                                 (required, required))

    def test_reserved_scratch_edges(self):
        counter = Counter.ARITHMETIC_CELLS
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                state, _, _ = _build(job)
                answer = Answer(_answer_text(state))
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        source = open_streams(job)
                        checking = StageCounters(job)
                        size = job.reservations.arithmetic_cells + delta
                        for counters in (source.counters, checking):
                            if delta > 0:
                                with self.assertRaisesRegex(InvalidRules, counter.value):
                                    counters.observe(counter, size)
                                self.assertEqual(counters.snapshot()[counter], 0)
                            else:
                                counters.observe(counter, size)
                        if delta <= 0:
                            generate(job, source, InputSink(job, lambda ids: None))
                            self.assertIsInstance(check(job, answer, state, checking), Pass)
                            self.assertEqual(source.counters.snapshot()[counter], size)
                            self.assertEqual(checking.snapshot()[counter], size)

    def test_exact_input_width_edges_for_two_digit_fields(self):
        for family in _EXAMPLES:
            for level in range(8):
                p = 3 + level
                fields = (99,) * (p * (p + 1))
                size = 8 + 3 * len(fields)
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        job = _with_limits(make_job(family, level=level), input_ids=size - delta)
                        source = _source(job, fields)
                        sink = InputSink(job, lambda ids: None)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID"):
                                generate(job, source, sink)
                            self.assertEqual(sink.written, 0)
                        else:
                            generate(job, source, sink)
                            sink.finish()
                            self.assertEqual(sink.written, size)
                        self.assertEqual(draw_counts(source), {0: len(fields)})

    def test_output_id_edges_for_real_witnesses(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                state, prompt, _ = _build(job)
                answer = witness(job, state)
                limit = job.reservations.output_ids
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        ids = (0,) * (limit + delta - len(answer)) + answer
                        script = iter(ids)
                        calls = 0

                        def greedy(prefix):
                            nonlocal calls
                            self.assertEqual(len(prefix), len(prompt) + calls)
                            calls += 1
                            return next(script)

                        value = 0 if delta > 0 else F
                        actual = ids[:limit]
                        result = history.run(job, greedy=greedy, decode=_decoder(),
                                             check_counters=StageCounters(job))
                        self.assertEqual(result, HistoryResult(value, actual))
                        self.assertEqual(calls, len(actual))
                        self.assertEqual(_replay(job, actual, value=value), result)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidCommitment, "history length"):
                                _replay(job, ids)

    def test_decoded_byte_edges_include_thinking(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                state, _, _ = _build(job)
                answer = witness(job, state)
                limit = job.reservations.decoded_bytes
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        thinking = limit + delta - (len(answer) - 2)

                        def decode(tokens, budget):
                            if tuple(tokens) == (0,):
                                self.assertEqual(budget, limit)
                                return "é" * (thinking // 2) + " " * (thinking % 2)
                            self.assertEqual(budget, limit - thinking)
                            return _decoder()(tokens, budget)

                        counters = StageCounters(job)
                        self.assertEqual(_replay(job, (0, *answer), counters=counters, decode=decode).value,
                                         0 if delta > 0 else F)
                        self.assertEqual(counters.snapshot()[Counter.DECODED_BYTES],
                                         thinking if delta > 0 else limit + delta)
