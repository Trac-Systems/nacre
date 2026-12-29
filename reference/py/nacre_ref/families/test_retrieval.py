"""Conformance, witnesses, and resource boundaries for long retrieval."""

from dataclasses import replace
from itertools import repeat
from unittest import TestCase
from unittest.mock import patch

from ..outcome import FACTORS
from ..scorer import F
from . import check, generate, history, retrieval
from .api import (
    Answer, Call, Counter, Fail, FamilyState, HistoryResult, Ids, InputSink, InvalidCommitment,
    InvalidRules, Job, Pass, StageCounters,
)
from .stream import open_streams
from .test_api import make_job
from .test_history import ascii_decode, graphic_ids, options
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


def witness(job: Job, state: FamilyState, *, decode=ascii_decode, stop=154820) -> Ids:
    """Spell the known record as a compact ordinary answer for tests."""
    if not isinstance(state, retrieval.RetrievalState) or state.context is not job.check_context:
        raise InvalidRules("retrieval witness requires state from its own build")
    return witness_ids(f'{{"id":{state.record_id},"value":{state.value}}}', decode, stop=stop)


def build(job, streams):
    frames = []
    sink = InputSink(job, frames.append)
    state = generate(job, streams, sink)
    sink.finish()
    prompt, = frames
    return state, prompt


def job_with_limits(**limits):
    job = make_job(3)
    reservations = replace(job.reservations, **limits)
    object.__setattr__(job, "reservations", reservations)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=reservations))
    return job


def fixed_streams(job, *, offset=0, target=0):
    return PrescribedStreams(job, {0: repeat(offset), 1: repeat(1_000_000), 2: (target,)})


class RetrievalTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 3)

    def setUp(self):
        self.job = make_job(3)

    def test_worked_examples(self):
        cases = (
            (1_000_000, 1, 2_000_000, 1, 0, '{"id":1000000,"value":2000000}',
             '{"id":1000000,"value":2000001}'),
            (9_999_999, -1, 1_000_000, 1, 63, '{"id":9999936,"value":1000063}',
             '{"id":9999937,"value":1000063}'),
            (3_000_000, 1, 7_777_777, 0, 17, '{"id":3000017,"value":7777777}',
             '{"id":3000017,"value":7777777,"id":3000017}'),
        )
        for first_id, id_step, first_value, value_step, target, correct, near_miss in cases:
            with self.subTest(target=target):
                def source(job):
                    # These offsets select either a fresh slot or the current slot.
                    offsets = (first_id - 1_000_000 + (id_step - 1) * j for j in range(511))
                    values = (first_value - 1_000_000 + value_step * j for j in range(511))
                    return PrescribedStreams(job, {0: offsets, 1: values, 2: (target,)})

                state, prompt = build(self.job, source(self.job))
                pairs = ",".join(
                    f"{first_id + id_step * j},{first_value + value_step * j}" for j in range(511)
                )
                text = f"28,{pairs},{first_id + id_step * target}?"
                self.assertEqual(len(text), 8187)
                self.assertEqual(prompt, (154822, 154824, 154827, *graphic_ids(text), 154828, 154841))
                for stop in (154820, 154827):
                    with self.subTest(stop=stop):
                        self.assertEqual(witness(self.job, state, stop=stop),
                                         witness_ids(correct, ascii_decode, stop=stop))
                        for answer, value in ((correct, F), (near_miss, 0)):
                            ids = witness_ids(answer, ascii_decode, stop=stop)
                            with patch.object(history, "open_streams", side_effect=source):
                                result = history.replay(self.job, ids, claimed_value=value, **options(self.job))
                            self.assertEqual(result, HistoryResult(value, ids))

    def test_exact_fields_and_typed_syntax(self):
        state, _ = build(self.job, fixed_streams(self.job))
        counters = StageCounters(self.job)
        correct = '{"id":1000000,"value":2000000}'
        reversed_keys = ' \r{\t"value"\n:\r2000000, "id": 1000000}\n'
        for text in (correct, reversed_keys):
            self.assertEqual(check(self.job, Answer(text), state, counters), Pass())

        for text in (
            '{"id":1000001,"value":2000000}', '{"id":1000000,"value":2000001}',  # One field at a time.
            '{"id":1000000}', '{"id":1000000,"value":2000000,"extra":0}',
            '{"id":1000000,"value":2000000,"value":2000000}',
            '{"id":1000000,"va\\u006cue":2000000}', '{"id":1000000,"value":2000000.0}',
            '{"id":1000000,"value":2e6}', '{"id":1000000,"value":"2000000"}',
            '{"id":1000000,"value":true}', '{"id":1000000,"value":2147483648}',
            '{"id":01000000,"value":2000000}', '{"id":+1000000,"value":2000000}',
            '{"id":-0,"value":2000000}', '\ufeff' + correct, '\v' + correct,
            correct + '{}',
        ):
            with self.subTest(text=text):
                self.assertEqual(check(self.job, Answer(text), state, counters), Fail())
        self.assertEqual(check(self.job, Call((), self.fail), state, counters), Fail())

    def test_seeded_levels_match_draw_and_size_tables(self):
        for level, factor in enumerate((1, 2, 4, 8, 16, 32, 64, 126)):
            with self.subTest(level=level):
                job = make_job(3, level=level)
                records = 512 * factor - 1
                source = open_streams(job)
                with record_picks() as picks:
                    state, prompt = build(job, source)
                assert_pick_requests(self, picks, range(9_000_000, 9_000_000 - records, -1),
                                     repeat(9_000_000, records), (64 * factor,))
                audit = source.counters.snapshot()
                self.assertEqual(draw_counts(source), {0: records, 1: records, 2: 1})
                self.assertEqual(audit[Counter.WORDS], 2 * records + 1)
                self.assertLessEqual(audit[Counter.SWAP_ENTRIES], 2 * records)
                self.assertEqual(audit[Counter.SCALAR_VISITS], 0)
                self.assertEqual(len(prompt), 16 + 16 * records)
                self.assertEqual(len(prompt), job.reservations.input_ids)
                self.assertEqual(job.reservations.decoded_bytes, 8192 * factor)
                self.assertEqual(job.reservations.output_ids, 128 * factor)
                self.assertEqual(job.reservations.build_work, 134_217_728 * factor)
                self.assertEqual(job.reservations.check_work, 134_217_728 * factor)
                self.assertEqual(prompt[3:5], graphic_ids(str(28 + 4 * level)))
                self.assertEqual(prompt[-11:], (*graphic_ids(f",{state.record_id}?"), 154828, 154841))

                ids = witness(job, state)
                self.assertLessEqual(len(ids), min(40, job.reservations.output_ids))
                opts = options(job)
                self.assertEqual(history.replay(job, ids, claimed_value=F, **opts), HistoryResult(F, ids))
                counts = opts["check_counters"].snapshot()
                self.assertEqual(counts[Counter.INPUT_IDS], len(prompt))
                self.assertEqual(counts[Counter.OUTPUT_IDS], len(ids))
                self.assertEqual(counts[Counter.DECODED_BYTES], len(ids) - 2)
                self.assertEqual(counts[Counter.TURNS], 1)
                for counter in (Counter.WORDS, Counter.SWAP_ENTRIES, Counter.SCALAR_VISITS):
                    self.assertEqual(counts[counter], 0)

    def test_maximum_records_and_early_target_endpoints(self):
        job = make_job(3, level=7)
        for target in (0, 8063):
            with self.subTest(target=target):
                # Every swap lands beyond the prefix and occupies a new sparse slot.
                source = PrescribedStreams(job, {
                    0: (8_999_999 - 2 * j for j in range(64_511)),
                    1: (0 if j % 2 == 0 else 8_999_999 for j in range(64_511)),
                    2: (target,),
                })
                state, prompt = build(job, source)
                expected_id = 9_999_999 - target
                expected_value = 1_000_000 if target == 0 else 9_999_999
                start = 6 + 16 * target
                self.assertEqual(prompt[start:start + 15], graphic_ids(f"{expected_id},{expected_value}"))
                self.assertEqual(prompt[-11:], (*graphic_ids(f",{expected_id}?"), 154828, 154841))
                self.assertEqual(len(prompt), 1_032_192)
                self.assertEqual(draw_counts(source), {0: 64_511, 1: 64_511, 2: 1})
                counts = source.counters.snapshot()
                self.assertEqual(counts[Counter.WORDS], 129_023)
                self.assertEqual(counts[Counter.SWAP_ENTRIES], 129_022)
                self.assertEqual(len(witness(job, state)), 32)
                answer = Answer(f'{{"id":{expected_id},"value":{expected_value}}}')
                self.assertEqual(check(job, answer, state, StageCounters(job)), Pass())

    def test_early_target_range_edges(self):
        for target in (62, 63, 64):
            with self.subTest(target=target):
                source = fixed_streams(self.job, target=target)
                if target < 64:
                    state, _ = build(self.job, source)
                    self.assertEqual(state.record_id, 1_000_000 + target)
                else:
                    frames = []
                    with self.assertRaisesRegex(InvalidRules, "outside population"):
                        generate(self.job, source, InputSink(self.job, frames.append))
                    self.assertEqual(frames, [])

    def test_build_bound_edges(self):
        records = 511
        cases = (
            ("input_ids", 8192, "input size"),
            ("words", 2 * records + 1, "words bound"),
            ("swap_entries", 2 * records, "swap_entries bound"),
        )
        for name, usage, error in cases:
            for delta in (-1, 0, 1):
                with self.subTest(counter=name, usage_minus_limit=delta):
                    job = job_with_limits(**{name: usage - delta})
                    source = fixed_streams(job, offset=1_000_000)
                    frames = []
                    sink = InputSink(job, frames.append)
                    if delta > 0 or (name == "input_ids" and delta < 0):
                        with self.assertRaisesRegex(InvalidRules, error):
                            generate(job, source, sink)
                        self.assertEqual(frames, [])
                        if name != "swap_entries":
                            self.assertEqual(draw_counts(source), {})
                    else:
                        generate(job, source, sink)
                        sink.finish()

        for delta in (-1, 0, 1):
            with self.subTest(records_minus_limit=delta):
                with patch.object(retrieval, "_RECORD_LIMIT", records - delta):
                    source = fixed_streams(self.job)
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidRules, "record bounds"):
                            build(self.job, source)
                        self.assertEqual(draw_counts(source), {})
                    else:
                        build(self.job, source)

    def test_output_id_limit_edges(self):
        for level in range(len(FACTORS)):
            job = make_job(3, level=level)
            state, _ = build(job, fixed_streams(job))
            answer = witness(job, state)
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    limit = job.reservations.output_ids
                    ids = (87,) * (limit + delta - len(answer)) + answer
                    with patch.object(history, "open_streams", side_effect=fixed_streams):
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidCommitment, "history length"):
                                history.replay(job, ids, **options(job))
                            pieces = iter(ids)
                            result = history.run(job, greedy=lambda _: next(pieces), **options(job))
                            self.assertEqual(result, HistoryResult(0, ids[:limit]))
                            self.assertEqual(next(pieces), 154820)
                        else:
                            result = history.replay(job, ids, **options(job))
                            self.assertEqual(result, HistoryResult(F, ids))

    def test_byte_edges_in_decoder_history_and_typed_reader(self):
        for level in range(len(FACTORS)):
            job = make_job(3, level=level)
            state, _ = build(job, fixed_streams(job))
            answer = witness(job, state)
            text = ascii_decode(answer[1:-1], len(answer) - 2)
            limit = job.reservations.decoded_bytes
            for delta in (-1, 0, 1):
                expected = 0 if delta > 0 else F
                size = limit - len(text) + delta
                with self.subTest(level=level, delta=delta, boundary="typed reader"):
                    result = check(job, Answer(text + " " * size), state, StageCounters(job))
                    self.assertEqual(result, Fail() if delta > 0 else Pass())

                for enforce_budget in (True, False):
                    with self.subTest(level=level, delta=delta, decoder_checks_budget=enforce_budget):
                        budgets = []

                        def decode(ids, budget):
                            budgets.append(budget)
                            if tuple(ids) == (87,):
                                if enforce_budget and size > budget:
                                    raise ValueError("thinking byte limit")
                                return "x" * size
                            return ascii_decode(ids, budget if enforce_budget else len(ids))

                        ids = (87, *answer)
                        opts = options(job, decode=decode)
                        with patch.object(history, "open_streams", side_effect=fixed_streams):
                            result = history.replay(job, ids, claimed_value=expected, **opts)
                        self.assertEqual(result, HistoryResult(expected, ids))
                        self.assertEqual(budgets, [limit, limit - size])
                        counts = opts["check_counters"].snapshot()
                        self.assertEqual(counts[Counter.DECODED_BYTES], size if delta > 0 else limit + delta)
