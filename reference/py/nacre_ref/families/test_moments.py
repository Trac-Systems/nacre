"""Worked examples, witnesses and bounds for probability and classification."""

import os
from dataclasses import replace
from itertools import chain
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..scorer import F
from . import check, generate, history, math, moments
from .api import (Answer, BuildCounters, Counter, FamilyState, Ids, InputSink,
                  InvalidCommitment, InvalidRules, Job, Pass, SpanDecoder, StageCounters)
from .stream import open_streams
from .test_api import make_job
from .test_history import ascii_decode, graphic_ids
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


_WORKED = {
    6: (
        ("116,-1,1,1,1,-1,1,1,1,-1,1,1,1,0", "1,2,0,1,1,1", "1,2,0,1,6,5"),
        ("116,1,1,1,2,2,1,2,2,3,1,3,2,3", "1,2,2,1,2,3", "1,3,2,1,2,3"),
        ("116,-2,2,1,1,-2,2,1,1,-2,2,1,1,5", "1,1,-1,1,2,1", "1,1,-1,1,3,1"),
    ),
    31: (
        ("316,0,0,20,0,40,0,60,1,80,1,99,1,60", "3,0,0,3,4001,60000,41", "3,0,0,3,4001,60000,60"),
        ("316,99,0,99,0,99,0,99,0,99,0,99,0,99", "0,6,0,0,9801,10000,100", "0,6,0,0,9801,10000,99"),
        ("316,50,0,50,1,50,0,50,1,50,0,50,1,51", "3,0,3,0,1,4,0", "3,0,3,0,1,4,51"),
    ),
}
_EXTREME = (
    (6, ((-99, 9), (99, 9)) * 10, 0, "1,2,0,1,9801,1"),
    (6, ((-99, 9), (99, 9)) * 10, 19, "1,1,0,1,9801,1"),
    (6, ((-99, 9),) * 20, 19, "1,1,-99,1,0,1"),
    (31, ((0, 1), (99, 0)) * 10, 99, "0,10,10,0,19801,20000,0"),
    (31, ((0, 1),) * 20, 0, "0,0,0,20,1,1,0"),
    (31, ((99, 0),) * 20, 99, "0,20,0,0,9801,10000,100"),
)
_FACTORS = (1, 2, 4, 8, 16, 32, 64, 126)
_SYNTHETIC_PIECE = 100


def _prescribed(job, rows, parameter):
    if job.key.family == 6:
        rows = ((x + 99 - int(x > 0), w - 1) for x, w in rows)
    return PrescribedStreams(job, {0: (*chain.from_iterable(rows), parameter)})


def _build(job, streams):
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, streams, sink)
    sink.finish()
    return state, tuple(prompt)


def witness(job: Job, state: FamilyState, *, decode: SpanDecoder = ascii_decode, stop: int = 154820) -> Ids:
    """Spell the exact answer from locally constructed, keyless state."""
    if not isinstance(state, moments._State) or state.context is not job.check_context:
        raise InvalidRules("generated moments witness requires state from this job")
    counters = StageCounters(job)
    fields = moments._answer_fields(state, counters)
    return witness_ids(",".join(map(str, fields)), decode, stop=stop)


def _replay(job, ids, *, decode=ascii_decode):
    counters = StageCounters(job)
    result = history.replay(job, ids, decode=decode, check_counters=counters)
    return result, counters.snapshot()


class MomentsTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 6, 31)

    def test_worked_examples(self):
        for family, cases in _WORKED.items():
            job = make_job(family)
            for prompt, answer, near_miss in cases:
                _, *fields, parameter = map(int, prompt.split(","))
                rows = tuple(zip(fields[::2], fields[1::2]))
                for stop in (154820, 154827):
                    with self.subTest(family=family, prompt=prompt, stop=stop):
                        ids = witness_ids(answer, ascii_decode, stop=stop)
                        expected_prompt = (154822, 154824, 154827, *graphic_ids(prompt), 154828, 154841)
                        streams = _prescribed(job, rows, parameter)
                        cursor = iter(enumerate(ids))

                        def greedy(prefix):
                            index, token = next(cursor)
                            if index == 0:
                                self.assertEqual(tuple(prefix), expected_prompt)
                            return token

                        with patch.object(history, "open_streams", return_value=streams):
                            result = history.run(job, greedy=greedy, decode=ascii_decode,
                                                 check_counters=StageCounters(job))
                        self.assertEqual((result.value, result.ids), (F, ids))
                        self.assertEqual(draw_counts(streams), {0: 13})

                        with patch.object(history, "open_streams", return_value=_prescribed(job, rows, parameter)):
                            fail_ids = witness_ids(near_miss, ascii_decode, stop=stop)
                            result, _ = _replay(job, fail_ids)
                        self.assertEqual((result.value, result.ids), (0, fail_ids))

    def test_each_answer_field_is_required(self):
        for family, cases in _WORKED.items():
            job = make_job(family)
            prompt, answer, _ = cases[0]
            _, *fields, parameter = map(int, prompt.split(","))
            rows = tuple(zip(fields[::2], fields[1::2]))
            correct = answer.split(",")
            for index in range(len(correct)):
                with self.subTest(family=family, field=index):
                    mutated = correct.copy()
                    mutated[index] = str(int(mutated[index]) + 1)
                    ids = witness_ids(",".join(mutated), ascii_decode)
                    with patch.object(history, "open_streams", return_value=_prescribed(job, rows, parameter)):
                        result, _ = _replay(job, ids)
                    self.assertEqual((result.value, result.ids), (0, ids))

    def test_only_canonical_reduced_complete_answers_pass(self):
        for family, cases in _WORKED.items():
            job = make_job(family)
            prompt, answer, _ = cases[0]
            _, *fields, parameter = map(int, prompt.split(","))
            rows = tuple(zip(fields[::2], fields[1::2]))
            answer_fields = answer.split(",")
            rational_index = 0 if family == 6 else 4
            numerator, denominator = map(int, answer_fields[rational_index:rational_index + 2])
            invalid = (["+" + answer_fields[0], *answer_fields[1:]],
                       ["0" + answer_fields[0], *answer_fields[1:]],
                       ["-0", *answer_fields[1:]],
                       ["9223372036854775808", *answer_fields[1:]],
                       answer_fields[:-1],
                       [*answer_fields, ""],
                       answer_fields[:rational_index] + [str(2 * numerator), str(2 * denominator)]
                       + answer_fields[rational_index + 2:],
                       answer_fields[:rational_index] + [str(-numerator), str(-denominator)]
                       + answer_fields[rational_index + 2:])
            for candidate in (*map(",".join, invalid), answer + " "):
                with self.subTest(family=family, answer=candidate):
                    ids = witness_ids(candidate, ascii_decode)
                    with patch.object(history, "open_streams", return_value=_prescribed(job, rows, parameter)):
                        result, _ = _replay(job, ids)
                    self.assertEqual(result.value, 0)

    def test_extreme_legal_inputs(self):
        for family, rows, parameter, answer in _EXTREME:
            with self.subTest(family=family, rows=rows[:2], parameter=parameter):
                job = make_job(family, level=7)
                streams = _prescribed(job, rows, parameter)
                state, prompt = _build(job, streams)
                opcode = 123 if family == 6 else 323
                text = ",".join(map(str, (opcode, *chain.from_iterable(rows), parameter)))
                self.assertEqual(prompt, (154822, 154824, 154827, *graphic_ids(text), 154828, 154841))
                self.assertEqual(draw_counts(streams), {0: 41})
                self.assertIs(state.context, job.check_context)
                ids = witness(job, state)
                self.assertEqual(ids, witness_ids(answer, ascii_decode))
                with patch.object(history, "open_streams", return_value=_prescribed(job, rows, parameter)):
                    result, _ = _replay(job, ids)
                self.assertEqual(result.value, F)

    def test_seeded_witness_and_bounds_in_each_band(self):
        for family in _WORKED:
            for level, factor in enumerate(_FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    limits = job.reservations
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes,
                                      limits.build_work, limits.check_work),
                                     (512 * factor, 128 * factor, 8192 * factor,
                                      134217728 * factor, 134217728 * factor))
                    self.assertEqual((limits.words, limits.swap_entries, limits.arithmetic_cells,
                                      limits.scalar_visits, limits.turns),
                                     (256, 256, 65536, 1048576, 1))
                    streams = open_streams(job)
                    with record_picks() as picks:
                        state, prompt = _build(job, streams)
                    populations = ((198, 9) * (2 * p) + (2 * p,) if family == 6 else
                                   (100, 2) * (2 * p) + (100,))
                    assert_pick_requests(self, picks, populations)
                    ids = witness(job, state)
                    build = streams.counters.snapshot()
                    common_output = max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5)
                    family_output = (max(6 * (2 * p + 1) + 2, 20 * p + 2, 48, 16 * p + 9)
                                     if family == 6 else max(44, 20 * p + 18))
                    self.assertEqual(draw_counts(streams), {0: 4 * p + 1})
                    self.assertEqual(build[Counter.WORDS], 4 * p + 1)
                    self.assertEqual(build[Counter.SWAP_ENTRIES], 0)
                    self.assertEqual(build[Counter.SCALAR_VISITS], 4 * p)
                    prompt_bound = 11 + (12 if family == 6 else 10) * p
                    witness_bound = 36 if family == 6 else 31
                    self.assertLessEqual(len(prompt), min(limits.input_ids, 128 + 4 * p * p, prompt_bound))
                    self.assertLessEqual(len(ids), min(limits.output_ids, common_output, family_output, witness_bound))

                    result, checked = _replay(job, ids)
                    self.assertEqual((result.value, result.ids), (F, ids))
                    self.assertEqual(checked[Counter.INPUT_IDS], len(prompt))
                    self.assertEqual(checked[Counter.OUTPUT_IDS], len(ids))
                    self.assertEqual(checked[Counter.DECODED_BYTES], len(ids) - 2)
                    self.assertEqual(checked[Counter.TURNS], 1)
                    self.assertEqual(checked[Counter.WORDS], 0)
                    self.assertEqual(checked[Counter.SWAP_ENTRIES], 0)
                    row_count = 2 * p
                    loop_visits = row_count if family == 6 else row_count + 101 * (1 + row_count) + 4
                    gcd_limit = 3 * 256 if family == 6 else 256
                    self.assertGreaterEqual(checked[Counter.SCALAR_VISITS], loop_visits)
                    self.assertLessEqual(checked[Counter.SCALAR_VISITS], loop_visits + gcd_limit)
                    for stage in (build, checked):
                        self.assertLessEqual(stage[Counter.ARITHMETIC_CELLS], limits.arithmetic_cells)
                        self.assertLessEqual(stage[Counter.SCALAR_VISITS], limits.scalar_visits)

    def test_resource_limits_and_one_over_counter_injection(self):
        for family in _WORKED:
            job = make_job(family, level=7)
            streams = open_streams(job)
            state, _ = _build(job, streams)
            answer = Answer(ascii_decode(witness(job, state)[1:-1], job.reservations.decoded_bytes))
            measured = StageCounters(job)
            self.assertIsInstance(check(job, answer, state, measured), Pass)
            build_cells = streams.counters.snapshot()[Counter.ARITHMETIC_CELLS]
            check_cells = measured.snapshot()[Counter.ARITHMETIC_CELLS]
            for delta in (-1, 0, 1):
                for counter, used in ((Counter.WORDS, 41), (Counter.SCALAR_VISITS, 40)):
                    with self.subTest(family=family, phase="build", counter=counter, delta=delta):
                        streams = open_streams(job)
                        limit = getattr(job.reservations, counter.value)
                        streams.counters.add(counter, limit - used + delta)
                        if delta == 1:
                            with self.assertRaisesRegex(InvalidRules, counter.value):
                                _build(job, streams)
                        else:
                            _build(job, streams)
                            self.assertEqual(streams.counters.snapshot()[counter], limit + delta)

                with self.subTest(family=family, phase="check", counter=Counter.SCALAR_VISITS, delta=delta):
                    visits = Counter.SCALAR_VISITS
                    limit = job.reservations.scalar_visits
                    counters = StageCounters(job)
                    counters.add(visits, limit - measured.snapshot()[visits] + delta)
                    if delta == 1:
                        with self.assertRaisesRegex(InvalidRules, visits.value):
                            check(job, answer, state, counters)
                    else:
                        self.assertIsInstance(check(job, answer, state, counters), Pass)
                        self.assertEqual(counters.snapshot()[visits], limit + delta)

                for phase, peak in (("build", build_cells), ("check", check_cells)):
                    with self.subTest(family=family, phase=phase, counter=Counter.ARITHMETIC_CELLS, delta=delta):
                        local = make_job(family, level=7)
                        limits = replace(local.reservations, arithmetic_cells=peak - delta)
                        if phase == "build":
                            object.__setattr__(local, "reservations", limits)
                        else:
                            object.__setattr__(local, "check_context", replace(local.check_context, reservations=limits))
                        streams = open_streams(local)
                        counters = streams.counters if phase == "build" else StageCounters(local)
                        if delta == 1:
                            with self.assertRaisesRegex(InvalidRules, "arithmetic_cells"):
                                local_state, _ = _build(local, streams)
                                if phase == "check":
                                    check(local, answer, local_state, counters)
                        else:
                            local_state, _ = _build(local, streams)
                            if phase == "check":
                                self.assertIsInstance(check(local, answer, local_state, counters), Pass)
                            self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], peak)

                # These recipes do not shuffle. Exercise the shared build
                # reservation directly and keep the observed recipe tally at zero.
                swaps = Counter.SWAP_ENTRIES
                limit = job.reservations.swap_entries
                counters = BuildCounters(job)
                with self.subTest(family=family, phase="build", counter=swaps, delta=delta):
                    if delta == 1:
                        with self.assertRaisesRegex(InvalidRules, swaps.value):
                            counters.observe(swaps, limit + delta)
                    else:
                        counters.observe(swaps, limit + delta)
                        self.assertEqual(counters.snapshot()[swaps], limit + delta)

    def test_gcd_remainder_bound(self):
        # Both published recipes can reduce (1, 2), which takes two visits.
        for family, rows, parameter, answer in (
            (6, ((-1, 1), (1, 1)) * 3, 0, "1,2,0,1,1,1"),
            (31, ((0, 0), (0, 1)) * 3, 0, "0,3,0,3,1,2,0"),
        ):
            job = make_job(family)
            for limit in (1, 2, 3):
                with (self.subTest(family=family, remainder_limit=limit),
                      patch.object(math, "_MAX_GCD_REMAINDERS", limit),
                      patch.object(history, "open_streams", return_value=_prescribed(job, rows, parameter))):
                    ids = witness_ids(answer, ascii_decode)
                    if limit == 1:
                        with self.assertRaisesRegex(InvalidRules, "gcd remainder"):
                            _replay(job, ids)
                    else:
                        result, _ = _replay(job, ids)
                        self.assertEqual(result.value, F)

    def test_input_id_reservation_neighbors(self):
        for family in _WORKED:
            for level in range(8):
                job = make_job(family, level=level)
                limit = job.reservations.input_ids
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        sink = InputSink(job, lambda ids: None)
                        ids = (0,) * (limit + delta)
                        if delta == 1:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                sink.write(ids)
                            self.assertEqual(sink.written, 0)
                        else:
                            sink.write(ids)
                            sink.finish()
                            self.assertEqual(sink.written, limit + delta)

    def test_output_id_reservation_neighbors_and_late_failure(self):
        for family in _WORKED:
            for level in range(8):
                job = make_job(family, level=level)
                state, _ = _build(job, open_streams(job))
                ids = witness(job, state)
                limit = job.reservations.output_ids
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        padded = (0,) * (limit + delta - len(ids)) + ids
                        if delta == 1:
                            with self.assertRaisesRegex(InvalidCommitment, "history length"):
                                _replay(job, padded)
                            result = history.run(job, greedy=lambda _, src=iter(padded): next(src),
                                                 decode=ascii_decode, check_counters=StageCounters(job))
                            self.assertEqual((result.value, result.ids), (0, padded[:limit]))
                        else:
                            result, checked = _replay(job, padded)
                            self.assertEqual((result.value, result.ids), (F, padded))
                            self.assertEqual(checked[Counter.OUTPUT_IDS], limit + delta)

                fields = ascii_decode(ids[1:-1], limit).split(",")
                fields[-1] = "-9223372036854775808"
                wrong = witness_ids(",".join(fields), ascii_decode)
                padded_wrong = (0,) * (limit - len(wrong)) + wrong
                result, checked = _replay(job, padded_wrong)
                self.assertEqual((result.value, result.ids), (0, padded_wrong))
                self.assertEqual(checked[Counter.OUTPUT_IDS], limit)
                self.assertGreater(checked[Counter.SCALAR_VISITS], 0)

    def test_decoded_byte_reservation_neighbors(self):
        for family in _WORKED:
            for level in range(8):
                job = make_job(family, level=level)
                state, _ = _build(job, open_streams(job))
                ids = witness(job, state)
                padded = (_SYNTHETIC_PIECE, *ids)
                limit = job.reservations.decoded_bytes
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        thinking_size = limit + delta - (len(ids) - 2)

                        def decode(tokens, budget):
                            if tuple(tokens) == (_SYNTHETIC_PIECE,):
                                self.assertEqual(budget, limit)
                                return "a" * thinking_size
                            self.assertEqual(budget, limit - thinking_size)
                            return ascii_decode(tokens, budget)

                        result, checked = _replay(job, padded, decode=decode)
                        expected = 0 if delta == 1 else F
                        self.assertEqual((result.value, result.ids), (expected, padded))
                        self.assertEqual(checked[Counter.DECODED_BYTES],
                                         thinking_size if delta == 1 else limit + delta)

    def test_pinned_tokenizer_witness_when_available(self):
        configured = os.environ.get("NACRE_TOKENIZER_JSON")
        path = (Path(configured) if configured else Path(__file__).resolve().parents[4]
                / ".local/inputs/tokenizer/tokenizer.json")
        if not configured and not path.is_file():
            self.skipTest("local pinned tokenizer is unavailable")
        decode = pinned_decoder(path.read_bytes())
        for family in _WORKED:
            with self.subTest(family=family):
                job = make_job(family)
                state, _ = _build(job, open_streams(job))
                result, _ = _replay(job, witness(job, state, decode=decode), decode=decode)
                self.assertEqual(result.value, F)
