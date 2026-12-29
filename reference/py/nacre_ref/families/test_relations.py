"""Worked cases, constructive witnesses and bounds for families 12 and 13."""

import os
from collections import defaultdict
from dataclasses import replace
from itertools import chain, combinations, repeat
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..model import V
from ..outcome import FACTORS, MAX_SCALE, Family, FamilyNotImplemented
from ..scorer import F, Distribution
from . import check, generate, history, notation, relations
from .api import (Answer, Counter, FamilyState, HistoryResult, Ids, InputSink,
                  InvalidCommitment, InvalidRules, Job, Pass, StageCounters)
from .stream import open_streams
from .test_api import SEED, make_job, schedule_for, settings
from .test_history import ascii_decode, graphic_ids, options, script
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


_WORKED = {
    12: (
        ("164,0,1,3,1,2,5,0,2,4", "1,2,3", "1,3,2"),
        ("164,0,2,18,0,1,9,1,2,9", "9,0,9", "9,1,9"),
        ("164,1,2,0,0,2,0,0,1,0", "0,0,0", "0,0,1"),
    ),
    13: (
        ("172,0,0,2,0,0,2,1,1,-1,1,2,5,2,1,-3,2,2,1,0,3,0,3,1,2,1",
         "4,24,1,-2,1,10", "1,6,1,-2,1,10"),
        ("172,1,0,2,1,1,3,1,2,4,1,0,5,1,1,6,1,2,7,2,1,2,2,2,3,1",
         "0,0,0,0,0,0", "0,0,1,0,0,0"),
        ("172,0,2,-2,1,1,3,2,0,-1,1,0,1,0,1,-4,2,2,-3,0,1,1,-2,2,-1,-2",
         "2,-1,1,-6,1,-2", "1,-2,1,-6,1,-2"),
    ),
}


def _permutation_offsets(order):
    suffix = list(range(len(order)))
    for index, value in enumerate(order):
        slot = suffix.index(value, index)
        yield slot - index
        suffix[index], suffix[slot] = suffix[slot], suffix[index]


def _clue_picks(digits, vertices, order):
    return {0: (*digits, *_permutation_offsets(vertices), *_permutation_offsets(order))}


def _signed_offset(value, bound):
    return value + bound - int(value > 0)


def _join_picks(a, b, threshold):
    a_fields = ((key, group, _signed_offset(x, 99)) for key, group, x in a)
    b_fields = ((key, _signed_offset(y, 99)) for key, y in b)
    return {0: (*chain.from_iterable(chain(a_fields, b_fields)), _signed_offset(threshold, 50))}


def _text(values):
    return ",".join(map(str, values))


def _clue_witness(clues):
    neighbors = [dict() for _ in clues]
    for left, right, label in clues:
        neighbors[left][right] = neighbors[right][left] = label
    first, second, third = next(
        (i, j, k) for i, j, k in combinations(range(len(clues)), 3)
        if j in neighbors[i] and k in neighbors[i] and k in neighbors[j]
    )
    left, right = neighbors[first][second], neighbors[first][third]
    first_digit, remainder = divmod(left + right - neighbors[second][third], 2)
    if remainder:
        raise AssertionError("triangle labels must give an integer digit")
    digits = {first: first_digit}
    pending = [first]
    while pending:
        vertex = pending.pop()
        for neighbor, label in neighbors[vertex].items():
            if neighbor not in digits:
                digits[neighbor] = label - digits[vertex]
                pending.append(neighbor)
    return tuple(digits[index] for index in range(len(clues)))


def _join_witness(state):
    by_key = defaultdict(list)
    by_group = defaultdict(list)
    for key, y in state.b:
        by_key[key].append(y)
    for key, group, x in state.a:
        by_group[group].extend(x * y for y in by_key[key] if y >= state.threshold - x)
    return tuple(value for group in range(len(state.b))
                 for value in (len(by_group[group]), sum(by_group[group])))


def witness(job: Job, state: FamilyState, *, decode=ascii_decode, stop=154820) -> Ids:
    """Construct an empty-thinking answer from only the supplied clues or tables."""
    family = job.key.family
    if job.key.generator != 1 or family not in (12, 13):
        raise FamilyNotImplemented(job.key)
    expected_type = relations._Constraints if family == 12 else relations._Relations
    if not isinstance(state, expected_type) or state.context is not job.check_context:
        raise InvalidRules("generated relations witness requires its own state")
    fields = _clue_witness(state.clues) if family == 12 else _join_witness(state)
    return witness_ids(_text(fields), decode, stop=stop)


def _build(job, source):
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return tuple(prompt), state


def _extreme_picks(family, p):
    if family == 12:
        # Keep the last path edge last while forcing a live sparse swap peak.
        half = p // 2
        vertices = (*range(half, p), *range(half))
        order = (*range(half - 1, p - 1), *range(half - 1), p - 1)
        digits = (0, 0, *(9 for _ in range(p - 2)))
        return _clue_picks(digits, vertices, order)
    return _join_picks(((p - 1, p - 1, 99),) * (2 * p), ((p - 1, 99),) * p, 50)


class RelationsTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 12, 13)

    def assert_replay(self, job, ids, value, *, picks=None, decode=ascii_decode):
        opts = options(job, decode=decode)
        if picks is None:
            result = history.replay(job, ids, claimed_value=value, **opts)
        else:
            with patch.object(history, "open_streams", return_value=PrescribedStreams(job, picks)):
                result = history.replay(job, ids, claimed_value=value, **opts)
        self.assertEqual(result, HistoryResult(value, ids))
        self.assertEqual(opts["check_counters"].snapshot()[Counter.WORDS], 0)
        return opts

    def test_worked_examples(self):
        for family, cases in _WORKED.items():
            for case, (prompt, good, bad) in enumerate(cases):
                with self.subTest(family=family, case=case):
                    if family == 12:
                        digits = tuple(map(int, good.split(",")))
                        orders = ((0, 1, 2), (2, 0, 1), (1, 2, 0))
                        picks = _clue_picks(digits, (0, 1, 2), orders[case])
                    else:
                        _, *fields = map(int, prompt.split(","))
                        a = (fields[i:i + 3] for i in range(0, 18, 3))
                        b = (fields[i:i + 2] for i in range(18, 24, 2))
                        picks = _join_picks(a, b, fields[-1])
                    job = make_job(family)
                    ids, state = _build(job, PrescribedStreams(job, picks))
                    self.assertEqual(ids, (154822, 154824, 154827, *graphic_ids(prompt), 154828, 154841))
                    for stop in (154820, 154827):
                        good_ids = witness_ids(good, ascii_decode, stop=stop)
                        self.assertEqual(witness(job, state, stop=stop), good_ids)
                        self.assert_replay(job, good_ids, F, picks=picks)
                        self.assert_replay(job, witness_ids(bad, ascii_decode, stop=stop), 0, picks=picks)

    def test_extreme_inputs_and_each_answer_component(self):
        p = 10
        for family in _WORKED:
            job = make_job(family, level=7)
            picks = _extreme_picks(family, p)
            _, state = _build(job, PrescribedStreams(job, picks))
            if family == 12:
                expected = (0, 0, *(9 for _ in range(p - 2)))
                self.assertEqual(state.clues, (
                    (8, 9, 18), (0, 9, 9), (0, 1, 0), (1, 2, 9), (2, 3, 18),
                    (5, 6, 18), (6, 7, 18), (5, 7, 18), (7, 8, 18), (3, 4, 18),
                ))
                # Vertex 4 occurs in only the final clue.
                self.assertEqual(sum(4 in clue[:2] for clue in state.clues), 1)
            else:
                expected = (*(0 for _ in range(2 * (p - 1))), 200, 1_960_200)
                self.assertEqual((len(state.a), len(state.b)), (20, 10))
                self.assertEqual((set(state.a), set(state.b)), ({(9, 9, 99)}, {(9, 99)}))
            good = witness_ids(_text(expected), ascii_decode)
            self.assertEqual(witness(job, state), good)
            passed = self.assert_replay(job, good, F, picks=picks)["check_counters"].snapshot()
            for index, value in enumerate(expected):
                with self.subTest(family=family, component=index):
                    mutated = list(expected)
                    mutated[index] = (value + 1) % 10 if family == 12 else value + 1
                    bad = witness_ids(_text(mutated), ascii_decode)
                    failed = self.assert_replay(job, bad, 0, picks=picks)["check_counters"].snapshot()
                    self.assertEqual(failed[Counter.SCALAR_VISITS], passed[Counter.SCALAR_VISITS])
            if family == 12:
                invalid = _text((*expected[:-1], 10))
                self.assert_replay(job, witness_ids(invalid, ascii_decode), 0, picks=picks)

    def test_negative_products_and_threshold_boundary(self):
        job = make_job(13, level=7)
        a, b = ((9, 9, 98),) * 20, ((9, -99),) * 10
        for threshold, count, total in ((-1, 200, -1_940_400), (1, 0, 0)):
            with self.subTest(threshold=threshold):
                picks = _join_picks(a, b, threshold)
                _, state = _build(job, PrescribedStreams(job, picks))
                good = witness_ids(_text((*repeat(0, 18), count, total)), ascii_decode)
                self.assertEqual(witness(job, state), good)
                self.assert_replay(job, good, F, picks=picks)

    def test_recipe_draws_and_witness_at_every_level(self):
        for family in _WORKED:
            for level, factor in enumerate(FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    suffix = tuple(range(p, 0, -1))
                    if family == 12:
                        populations = (10,) * p + suffix + suffix
                        words = 3 * p
                    else:
                        populations = (p, p, 198) * (2 * p) + (p, 198) * p + (100,)
                        words = 8 * p + 1
                    source = open_streams(job)
                    with record_picks() as requests:
                        prompt, state = _build(job, source)
                    assert_pick_requests(self, requests, populations)
                    self.assertEqual(draw_counts(source), {0: words})
                    self.assertEqual(source.counters.snapshot()[Counter.WORDS], words)
                    self.assertEqual(prompt[3:6], graphic_ids(str((164 if family == 12 else 172) + level)))
                    self.assertLessEqual(len(prompt), min(128 + 4 * p * p, 512 * factor))
                    if family == 12:
                        self.assertLessEqual(len(prompt), 8 + 7 * p)
                    else:
                        self.assertLessEqual(len(prompt), 12 + 22 * p)

                    good = witness(job, state)
                    self.assertLessEqual(len(good), min(max(12, 13 * p + 2), 128 * factor))
                    self.assertLessEqual(len(good), max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5))
                    self.assertLessEqual(len(good) - 2, 8192 * factor)
                    observations = self.assert_replay(job, good, F)
                    visits = (4 * p, 2 * p) if family == 12 else (8 * p + 1, 2 * p * p + 3 * p)
                    for stage, expected_visits in zip(("build_counters", "check_counters"), visits):
                        counts = observations[stage].snapshot()
                        self.assertLessEqual(counts[Counter.ARITHMETIC_CELLS], 2**16)
                        self.assertLessEqual(counts[Counter.SCALAR_VISITS], 2**20)
                        self.assertEqual(counts[Counter.SCALAR_VISITS], expected_visits)
                        self.assertLessEqual(counts[Counter.SWAP_ENTRIES], p if family == 12 else 0)
                        self.assertEqual(counts[Counter.INPUT_IDS], len(prompt))
                    self.assertEqual(observations["build_counters"].snapshot(), {
                        **source.counters.snapshot(), Counter.INPUT_IDS: len(prompt),
                    })

    def test_foreign_state_and_nonfresh_sources(self):
        for family in _WORKED:
            with self.subTest(family=family):
                job, other_job = make_job(family), make_job(family)
                source = open_streams(job)
                _, state = _build(job, source)
                foreign_counts = StageCounters(other_job)
                with self.assertRaisesRegex(InvalidRules, "different job"):
                    check(other_job, Answer(""), state, foreign_counts)
                self.assertEqual(foreign_counts.snapshot(), dict.fromkeys(Counter, 0))
                advanced = open_streams(job)
                advanced.pick(255, 1)
                for used in (source, advanced):
                    before = used.counters.snapshot()
                    prompt = []
                    with self.assertRaisesRegex(InvalidRules, "fresh draw"):
                        generate(job, used, InputSink(job, prompt.extend))
                    self.assertEqual(used.counters.snapshot(), before)
                    self.assertEqual(prompt, [])

    def test_wrong_notation_and_history_claims(self):
        for family in _WORKED:
            job = make_job(family)
            _, state = _build(job, open_streams(job))
            good = witness(job, state)
            answer = ascii_decode(good[1:-1], job.reservations.decoded_bytes)
            _, rest = answer.split(",", 1)
            for spelling in ("+1", "-0", "01", "０", " 1", "9223372036854775808", "-9223372036854775809"):
                with self.subTest(family=family, spelling=spelling):
                    self.assert_replay(job, (154842, 0, 154820), 0,
                                       decode=lambda ids, budget: spelling + "," + rest)
            for bad in (answer + ",", answer + " ", rest, answer + ",0"):
                self.assert_replay(job, witness_ids(bad, ascii_decode), 0)

            bad_frames = ((154820,), (154827,), (154829,), good[1:], (154842, *good),
                          (V - 1, *good), (*good[:-1], 154829), (96, *good))
            for ids in bad_frames:
                with self.subTest(family=family, frame=ids):
                    greedy = script((*ids, *good))
                    self.assertEqual(history.run(job, greedy=greedy, **options(job)), HistoryResult(0, ids))
                    self.assertEqual(greedy.call_count, len(ids))
                    self.assert_replay(job, ids, 0)

            def bad_utf8(ids, budget):
                return b"\xff".decode("utf-8")

            self.assert_replay(job, (94, *good), 0, decode=bad_utf8)
            for claimed, value in ((good[:-1], F), ((*good, 0), F), (good, 0)):
                with self.assertRaises(InvalidCommitment):
                    history.replay(job, claimed, claimed_value=value, **options(job))

    def test_greedy_ties_and_both_stops_with_pinned_decoder(self):
        tokenizer = os.environ.get("NACRE_TOKENIZER_JSON")
        if not tokenizer:
            self.skipTest("local pinned tokenizer is unavailable")
        decode = pinned_decoder(Path(tokenizer).read_bytes())
        for family in _WORKED:
            job = make_job(family)
            prompt, state = _build(job, open_streams(job))
            for stop in (154820, 154827):
                with self.subTest(family=family, stop=stop):
                    ids = witness(job, state, decode=decode, stop=stop)

                    def choose(prefix):
                        offset = len(prefix) - len(prompt)
                        self.assertEqual(tuple(prefix), prompt + ids[:offset])
                        return Distribution({V - 1: 1, ids[offset]: 1}).choose(None, 0)

                    result = history.run(job, greedy=choose, **options(job, decode=decode))
                    self.assertEqual(result, HistoryResult(F, ids))
                    self.assert_replay(job, ids, F, decode=decode)

    def test_output_id_edges_at_every_level(self):
        for family in _WORKED:
            for level, factor in enumerate(FACTORS):
                job = make_job(family, level=level)
                _, state = _build(job, open_streams(job))
                good = witness(job, state)
                limit = 128 * factor
                self.assertEqual(job.reservations.output_ids, limit)
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        ids = (*repeat(0, limit + delta - len(good)), *good)
                        stream = iter(ids)
                        opts = options(job)
                        value = 0 if delta > 0 else F
                        self.assertEqual(history.run(job, greedy=lambda _: next(stream), **opts),
                                         HistoryResult(value, ids[:limit]))
                        self.assertEqual(next(stream, None), good[-1] if delta > 0 else None)
                        counts = opts["check_counters"].snapshot()
                        self.assertEqual(counts[Counter.OUTPUT_IDS], min(limit, len(ids)))
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidCommitment, "history length"):
                                history.replay(job, ids, **options(job))
                        self.assert_replay(job, ids[:limit], value)

    def test_decoded_byte_edges_at_every_level(self):
        for family in _WORKED:
            for level, factor in enumerate(FACTORS):
                job = make_job(family, level=level)
                _, state = _build(job, open_streams(job))
                good = witness(job, state)
                answer_size = len(good) - 2
                limit = 8192 * factor
                self.assertEqual(job.reservations.decoded_bytes, limit)
                for delta in (-1, 0, 1):
                    for enforce_budget in (False, True):
                        with self.subTest(family=family, level=level, delta=delta, bounded=enforce_budget):
                            # Two UTF-8 bytes per accented character, with a final space if needed.
                            def decode(ids, budget):
                                if tuple(ids) == (94,):
                                    self.assertEqual(budget, limit)
                                    pairs, tail = divmod(limit + delta - answer_size, 2)
                                    return "é" * pairs + " " * tail
                                self.assertEqual(budget, answer_size - delta)
                                return ascii_decode(ids, budget if enforce_budget else len(ids))

                            opts = self.assert_replay(job, (94, *good), 0 if delta > 0 else F, decode=decode)
                            count = opts["check_counters"].snapshot()[Counter.DECODED_BYTES]
                            self.assertEqual(count, limit + delta - (answer_size if delta > 0 else 0))

    def test_input_id_edges_at_every_level(self):
        for family in _WORKED:
            for level, factor in enumerate(FACTORS):
                job = make_job(family, level=level)
                limit = 512 * factor
                self.assertEqual(job.reservations.input_ids, limit)
                picks = _extreme_picks(family, 3 + level)
                prompt, _ = _build(job, PrescribedStreams(job, picks))
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        # Exercise the actual band cap using a synthetic flat frame.
                        seen = []
                        sink = InputSink(job, seen.extend)
                        zeros, odd = divmod(limit + delta - 8, 2)
                        fields = chain(repeat(0, zeros - odd), repeat(10, odd))
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                notation.write_prompt(job, fields, sink)
                            self.assertEqual((sink.written, seen), (0, []))
                        else:
                            notation.write_prompt(job, fields, sink)
                            sink.finish()
                            self.assertEqual(len(seen), limit + delta)

                        # Exercise the family builder at the length of its real prompt.
                        edge_job = make_job(family, level=level)
                        object.__setattr__(edge_job, "reservations",
                                           replace(edge_job.reservations, input_ids=len(prompt) - delta))
                        source = PrescribedStreams(edge_job, picks)
                        if delta > 0:
                            seen = []
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                generate(edge_job, source, InputSink(edge_job, seen.extend))
                            self.assertEqual(seen, [])
                        else:
                            self.assertEqual(_build(edge_job, source)[0], prompt)

    def test_raw_work_preflight_at_every_level(self):
        for family in _WORKED:
            for level, factor in enumerate(FACTORS):
                schedule = schedule_for(Family(family, enabled=True), level=level, scale=MAX_SCALE)
                limit = 134_217_728 * factor
                for stage in ("build", "check"):
                    for delta in (-1, 0, 1):
                        with self.subTest(family=family, level=level, stage=stage, delta=delta):
                            def admit():
                                return Job(schedule, SEED, schedule.bands[-1].first, settings=settings(),
                                           **{f"available_{stage}_work": limit + delta})

                            if delta < 0:
                                with self.assertRaisesRegex(InvalidRules, f"available {stage} work"):
                                    admit()
                            else:
                                limits = admit().reservations
                                self.assertEqual((limits.build_work, limits.check_work), (limit, limit))

    def test_family_resource_counter_edges_at_every_level(self):
        peaks = (Counter.ARITHMETIC_CELLS, Counter.SWAP_ENTRIES)
        for family in _WORKED:
            for level in range(8):
                job = make_job(family, level=level)
                p = 3 + level
                picks = _extreme_picks(family, p)
                good = witness(job, _build(job, PrescribedStreams(job, picks))[1])
                observed = self.assert_replay(job, good, F, picks=picks)
                build_uses = (Counter.WORDS, Counter.SCALAR_VISITS, *peaks)
                check_uses = (Counter.SCALAR_VISITS, Counter.ARITHMETIC_CELLS)
                for stage, counters_used in (("build", build_uses), ("check", check_uses)):
                    counts = observed[f"{stage}_counters"].snapshot()
                    for counter in counters_used:
                        used = counts[counter]
                        if not used:
                            continue  # The join has no shuffle.
                        for delta in (-1, 0, 1):
                            with self.subTest(family=family, level=level, stage=stage,
                                              counter=counter, delta=delta):
                                edge_job = make_job(family, level=level)
                                owner = edge_job if stage == "build" else edge_job.check_context
                                edge = getattr(owner.reservations, counter.value)
                                if counter in peaks:
                                    edge = used - delta
                                    limits = replace(owner.reservations, **{counter.value: edge})
                                    object.__setattr__(owner, "reservations", limits)
                                source = PrescribedStreams(edge_job, picks)
                                counters = source.counters if stage == "build" else StageCounters(edge_job)
                                if counter not in peaks:
                                    counters.add(counter, edge - used + delta)
                                ids = []
                                sink = InputSink(edge_job, ids.extend)

                                def run():
                                    state = generate(edge_job, source, sink)
                                    if stage == "check":
                                        answer = Answer(ascii_decode(good[1:-1], edge_job.reservations.decoded_bytes))
                                        self.assertEqual(check(edge_job, answer, state, counters), Pass())

                                if delta > 0:
                                    with self.assertRaisesRegex(InvalidRules, f"{counter.value} bound"):
                                        run()
                                    if stage == "build":
                                        self.assertEqual(ids, [])
                                        if counter != Counter.SWAP_ENTRIES:
                                            self.assertEqual(draw_counts(source), {})
                                else:
                                    run()
                                    self.assertEqual(counters.snapshot()[counter],
                                                     used if counter in peaks else edge + delta)

                    # Scratch observations are high-water marks rather than cumulative charges.
                    for counter in peaks if stage == "build" else peaks[:1]:
                        limit = getattr(job.reservations, counter.value)
                        counters = open_streams(job).counters if stage == "build" else StageCounters(job)
                        for size in (limit - 1, limit):
                            counters.observe(counter, size)
                            self.assertEqual(counters.snapshot()[counter], size)
                        with self.assertRaisesRegex(InvalidRules, f"{counter.value} bound"):
                            counters.observe(counter, limit + 1)
                        self.assertEqual(counters.snapshot()[counter], limit)
