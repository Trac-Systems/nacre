"""Worked examples and resource bounds for integer and dynamics vectors."""

import os
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..model import V
from ..scorer import F, Distribution
from . import check, generate, history, vectors
from .api import (Answer, Counter, FamilyState, Ids, InputSink, InvalidCommitment, InvalidRules,
                  Job, Pass, StageCounters)
from .test_api import assert_refusal, make_job
from .test_history import ascii_decode, graphic_ids, options
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, open_streams, record_picks)


_FACTORS = (1, 2, 4, 8, 16, 32, 64, 126)
_EXAMPLES = {
    0: (
        ("25,1,2,-3,4,5,-6,-7,-8", "16", "15"),
        ("25,99999999,99999999,-99999999,99999999,1,-1,1,1", "0", "-0"),
        ("25,-1,9,2,-5,-3,-4,4,-6", "-31", "31"),
    ),
    30: (
        ("308,1,2,1,1,1,-1,1,-1,-1,1,1,1", "4,-2,1,7,9,-5,106", "4,-2,1,7,9,-5,81"),
        ("308,3,-2,1,1,-1,-1,-1,1,1,-1,-1,1", "0,0,1,-1,-1,1,13", "0,0,1,-1,-1,1,2"),
        ("308,-1,-1,2,2,2,2,-1,-1,-1,-1,-1,-1", "-5,-5,-21,-21,-85,-85,14450",
         "-5,-5,-21,-21,-85,-85,7225"),
    ),
}


def witness(job: Job, state: FamilyState, *, decode=ascii_decode, stop=154820) -> Ids:
    fields = vectors._expected(job.check_context, state, StageCounters(job))
    return witness_ids(",".join(map(str, fields)), decode, stop=stop)


def _prescribed(job, fields):
    def offsets():
        for index, value in enumerate(fields):
            bound = 99_999_999 if job.key.family == 0 else (2 if 2 <= index < 6 else 9)
            yield value + bound - int(value > 0)

    return PrescribedStreams(job, {0: offsets()})


def _build(job, source):
    ids = []
    sink = InputSink(job, ids.extend)
    state = generate(job, source, sink)
    sink.finish()
    return tuple(ids), state


def _replay(job, answer, *, source=None, decode=ascii_decode, value=None):
    ids = witness_ids(answer, decode) if isinstance(answer, str) else answer
    opts = options(job, decode=decode)
    if source is None:
        result = history.replay(job, ids, claimed_value=value, **opts)
    else:
        with patch.object(history, "open_streams", return_value=source):
            result = history.replay(job, ids, claimed_value=value, **opts)
    return result, opts


def _extreme(job, sign=-1, *, matrix_sign=1):
    if job.key.family == 0:
        pairs = (-99_999_999, -sign * 99_999_999) * (4 * job.factor)
        return pairs, str(sign * (4 * job.factor) * 99_999_999**2)
    p = 3 + job.key.level
    # Equal coordinates make each step multiply by the matrix row sum.
    scale = 4 * matrix_sign
    coords = tuple(sign * 9 * (scale**(step + 1) - 1) // (scale - 1) for step in range(1, p + 1))
    fields = tuple(value for value in coords for _ in range(2)) + (2 * coords[-1]**2,)
    return (sign * 9,) * 2 + (2 * matrix_sign,) * 4 + (sign * 9,) * (2 * p), ",".join(map(str, fields))


class VectorTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 0, 30)

    def test_worked_examples_and_single_field_mutations(self):
        for family, examples in _EXAMPLES.items():
            job = make_job(family)
            for case, (prompt, good, near_miss) in enumerate(examples, 1):
                with self.subTest(family=family, case=case):
                    _, *fields = map(int, prompt.split(","))
                    ids, state = _build(job, _prescribed(job, fields))
                    self.assertEqual(ids, (154822, 154824, 154827, *graphic_ids(prompt), 154828, 154841))
                    self.assertEqual(witness(job, state), witness_ids(good, ascii_decode))
                    for answer, value in ((good, F), (near_miss, 0)):
                        result, _ = _replay(job, answer, source=_prescribed(job, fields))
                        self.assertEqual(result.value, value)
                    parts = good.split(",")
                    for index, part in enumerate(parts):
                        mutated = parts.copy()
                        mutated[index] = str(int(part) + 1)
                        result, _ = _replay(job, ",".join(mutated), source=_prescribed(job, fields))
                        self.assertEqual(result.value, 0, f"answer component {index}")

    def test_integer_spelling_range_and_arity(self):
        for family in _EXAMPLES:
            job = make_job(family)
            prompt, good, _ = _EXAMPLES[family][0]
            _, *fields = map(int, prompt.split(","))
            first, _, tail = good.partition(",")
            suffix = "," + tail if tail else ""
            alternatives = ("+" + first, "0" + first, "-0", "00", " " + first, first + " ",
                            str(-2**63 - 1), str(2**63), str(-2**63), str(2**63 - 1))
            for text in (*(part + suffix for part in alternatives), good + ",", good + ",1", good[:-1]):
                with self.subTest(family=family, text=text):
                    result, _ = _replay(job, text, source=_prescribed(job, fields))
                    self.assertEqual(result.value, 0)

    def test_each_level_draws_bounds_and_witness(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(_FACTORS):
                job = make_job(family, level=level)
                p = 3 + level
                words = 8 * factor if family == 0 else 2 * p + 6
                input_bound = 7 + 80 * factor if family == 0 else 128 + 4 * p * p
                enough = 22 if family == 0 else max(44, 20 * p + 18)
                common = max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5)
                limits = job.reservations
                with self.subTest(family=family, level=level):
                    self.assertEqual(job.factor, factor)
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes),
                                     (512 * factor, 128 * factor, 8192 * factor))
                    self.assertEqual((limits.build_work, limits.check_work), (134217728 * factor,) * 2)
                    resource_limits = (limits.words, limits.swap_entries, limits.arithmetic_cells,
                                       limits.scalar_visits)
                    self.assertEqual(resource_limits, (2**17, 2**17, None, None) if family == 0 else
                                     (256, 256, 2**16, 2**20))
                    self.assertLessEqual(input_bound, limits.input_ids)
                    self.assertLessEqual(enough, limits.output_ids)
                    cases = [(None, None), _extreme(job), _extreme(job, sign=1)]
                    if family == 30:
                        cases.append(_extreme(job, matrix_sign=-1))
                    populations = ((199_999_998,) * words if family == 0 else
                                   (18, 18, 4, 4, 4, 4) + (18, 18) * p)
                    for fields, expected in cases:
                        source = open_streams(job) if fields is None else _prescribed(job, fields)
                        with record_picks() as picks:
                            prompt, state = _build(job, source)
                        assert_pick_requests(self, picks, populations)
                        self.assertEqual(draw_counts(source), {0: words})
                        self.assertLessEqual(len(prompt), input_bound)
                        opcode = 25 + 4 * level if family == 0 else 308 + level
                        self.assertEqual(prompt[3:3 + len(str(opcode)) + 1], graphic_ids(f"{opcode},"))
                        ids = witness(job, state, stop=154820 if fields is None else 154827)
                        self.assertLessEqual(len(ids), enough)
                        if family == 30:
                            self.assertLessEqual(common, limits.output_ids)
                            self.assertLessEqual(len(ids), common)
                        if fields is not None:
                            self.assertEqual(ids, witness_ids(expected, ascii_decode, stop=154827))
                        replay_source = None if fields is None else _prescribed(job, fields)
                        result, opts = _replay(job, ids, source=replay_source)
                        self.assertEqual((result.value, result.ids), (F, ids))
                        build = opts["build_counters"].snapshot()
                        check = opts["check_counters"].snapshot()
                        self.assertEqual((build[Counter.WORDS], check[Counter.WORDS]), (words, 0))
                        self.assertEqual((build[Counter.SWAP_ENTRIES], check[Counter.SWAP_ENTRIES]), (0, 0))
                        self.assertEqual((build[Counter.INPUT_IDS], check[Counter.INPUT_IDS]), (len(prompt),) * 2)
                        self.assertEqual((check[Counter.OUTPUT_IDS], check[Counter.DECODED_BYTES],
                                          check[Counter.TURNS]), (len(ids), len(ids) - 2, 1))
                        if family == 0:
                            self.assertEqual(build[Counter.ARITHMETIC_CELLS], words + 2)
                            self.assertLessEqual(check[Counter.ARITHMETIC_CELLS], words + 5)
                            self.assertEqual((build[Counter.SCALAR_VISITS], check[Counter.SCALAR_VISITS]),
                                             (4 * factor, 4 * factor + 1))
                        else:
                            self.assertEqual(build[Counter.ARITHMETIC_CELLS], 2 * p + 14)
                            self.assertEqual(check[Counter.ARITHMETIC_CELLS], 2 * p + 74)
                            self.assertEqual((build[Counter.SCALAR_VISITS], check[Counter.SCALAR_VISITS]),
                                             (p, 3 * p + 1))

    def test_last_component_failure_at_maximum_level(self):
        for family in _EXAMPLES:
            job = make_job(family, level=7)
            fields, good = _extreme(job, sign=1)
            prefix, _, last = good.rpartition(",")
            bad = prefix + "," + str(int(last) - 1) if prefix else str(int(last) - 1)
            result, opts = _replay(job, bad, source=_prescribed(job, fields))
            self.assertEqual(result.value, 0)
            self.assertEqual(opts["check_counters"].snapshot()[Counter.SCALAR_VISITS],
                             505 if family == 0 else 31)

    def test_term_and_update_boundaries_before_drawing(self):
        for family, name, maximum in ((0, "_MAX_DOT_TERMS", 504), (30, "_MAX_UPDATES", 10)):
            job = make_job(family, level=7)
            for delta in (-1, 0, 1):
                with self.subTest(family=family, delta=delta), patch.object(vectors, name, maximum - delta):
                    source = open_streams(job)
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidRules, "term bound|update bound"):
                            _build(job, source)
                        self.assertEqual(draw_counts(source), {})
                    else:
                        _, state = _build(job, source)
                        result, _ = _replay(job, witness(job, state))
                        self.assertEqual(result.value, F)

    def test_draw_swap_cell_and_turn_counter_boundaries(self):
        for family in _EXAMPLES:
            job = make_job(family, level=7)
            count = 1008 if family == 0 else 26
            for delta in (-1, 0, 1):
                with self.subTest(family=family, delta=delta):
                    source = open_streams(job)
                    source.counters.add(Counter.WORDS, job.reservations.words - count + delta)
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidRules, "words bound"):
                            _build(job, source)
                        self.assertEqual(draw_counts(source), {0: count - 1})
                    else:
                        _build(job, source)
                        self.assertEqual(draw_counts(source), {0: count})
                    self.assertEqual(source.counters.snapshot()[Counter.WORDS],
                                     job.reservations.words + min(delta, 0))
                    peaks = [(source.counters, Counter.SWAP_ENTRIES)]
                    if family == 30:
                        peaks.extend((stage, Counter.ARITHMETIC_CELLS)
                                     for stage in (source.counters, StageCounters(job)))
                    for stage, counter in peaks:
                        limit = getattr(job.reservations, counter.value)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, counter.value + " bound"):
                                stage.observe(counter, limit + delta)
                        else:
                            stage.observe(counter, limit + delta)
                            self.assertEqual(stage.snapshot()[counter], limit + delta)
                    stage = StageCounters(job)
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidRules, "turns bound"):
                            stage.add(Counter.TURNS, job.reservations.turns + delta)
                    else:
                        stage.add(Counter.TURNS, job.reservations.turns + delta)
                        self.assertEqual(stage.snapshot()[Counter.TURNS], job.reservations.turns + delta)

    def test_visit_boundaries_in_both_stages(self):
        job = make_job(30, level=7)
        updates, answer_fields = 10, 21
        limits = job.reservations
        fields, good = _extreme(job)
        _, state = _build(job, _prescribed(job, fields))
        for delta in (-1, 0, 1):
            with self.subTest(stage="build", delta=delta):
                source = _prescribed(job, fields)
                source.counters.add(Counter.SCALAR_VISITS, limits.scalar_visits - updates + delta)
                if delta > 0:
                    with self.assertRaisesRegex(InvalidRules, "scalar_visits bound"):
                        _build(job, source)
                    self.assertEqual(draw_counts(source), {})
                else:
                    _build(job, source)
                    self.assertEqual(source.counters.snapshot()[Counter.SCALAR_VISITS],
                                     limits.scalar_visits + delta)
            with self.subTest(stage="check", delta=delta):
                counters = StageCounters(job)
                counters.add(Counter.SCALAR_VISITS, limits.scalar_visits - updates - answer_fields + delta)
                if delta > 0:
                    with self.assertRaisesRegex(InvalidRules, "scalar_visits bound"):
                        check(job, Answer(good), state, counters)
                    self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS],
                                     limits.scalar_visits - answer_fields + 1)
                else:
                    self.assertIsInstance(check(job, Answer(good), state, counters), Pass)
                    self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS],
                                     limits.scalar_visits + delta)

    def test_input_and_output_id_boundaries(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                _, state = _build(job, open_streams(job))
                answer = witness(job, state)
                limits = job.reservations
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        sink = InputSink(job, lambda ids: None)
                        size = limits.input_ids + delta
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                sink.write((0,) * size)
                            self.assertEqual(sink.written, 0)
                        else:
                            sink.write((0,) * size)
                            sink.finish()
                            self.assertEqual(sink.written, size)
                        padded = (220,) * (limits.output_ids + delta - len(answer)) + answer
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidCommitment, "history length"):
                                _replay(job, padded)
                            tokens = iter(padded)
                            result = history.run(job, greedy=lambda prefix: next(tokens), **options(job))
                            self.assertEqual(result.value, 0)
                            self.assertEqual(result.ids, padded[:-1])
                            self.assertEqual(next(tokens), padded[-1])
                        else:
                            result, _ = _replay(job, padded)
                            self.assertEqual((result.value, result.ids), (F, padded))

    def test_aggregate_decoded_byte_boundaries(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                _, state = _build(job, open_streams(job))
                answer = witness(job, state)
                limit = job.reservations.decoded_bytes
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        body_bytes = len(answer) - 2
                        thinking_bytes = limit + delta - body_bytes

                        def decode(ids, budget):
                            if tuple(ids) == (999,):
                                self.assertEqual(budget, limit)
                                return "é" * (thinking_bytes // 2) + " " * (thinking_bytes % 2)
                            return ascii_decode(ids, budget)

                        with patch.object(vectors, "check", wraps=vectors.check) as checker:
                            result, opts = _replay(job, (999, *answer), decode=decode)
                        self.assertEqual(result.value, F if delta <= 0 else 0)
                        self.assertEqual(checker.call_count, int(delta <= 0))
                        self.assertEqual(opts["check_counters"].snapshot()[Counter.DECODED_BYTES],
                                         limit + delta if delta <= 0 else thinking_bytes)

    def test_pinned_tokenizer_witness_when_available(self):
        configured = os.environ.get("NACRE_TOKENIZER_JSON")
        path = (Path(configured) if configured else Path(__file__).resolve().parents[4]
                / ".local/inputs/tokenizer/tokenizer.json")
        if not configured and not path.is_file():
            self.skipTest("local pinned tokenizer is unavailable")
        decode = pinned_decoder(path.read_bytes())
        for family in _EXAMPLES:
            job = make_job(family)
            _, state = _build(job, open_streams(job))
            ids = witness(job, state, decode=decode)
            for output, value in ((ids, F), ((127, 102, *ids), F), ((127, *ids), 0),
                                  ((*ids[:-1], 127, 102, ids[-1]), 0)):
                result, _ = _replay(job, output, decode=decode)
                self.assertEqual(result.value, value)

    def test_histories_consume_bad_turns_and_validate_claims(self):
        for family in _EXAMPLES:
            job = make_job(family)
            prompt, state = _build(job, open_streams(job))
            good = witness(job, state)
            tied = [Distribution({V - 1: 1, token: 1}) for token in good]

            def greedy(prefix):
                position = len(prefix) - len(prompt)
                self.assertEqual(tuple(prefix), prompt + good[:position])
                return tied[position].choose(None, 0)

            result = history.run(job, greedy=greedy, **options(job))
            self.assertEqual((result.value, result.ids), (F, good))
            bad_turns = ((154820,), (V - 1, *good), good[1:], (154842, *good),
                         (*good[:-1], 154829), (*good[:-1], 220, good[-1]))
            for ids in bad_turns:
                with self.subTest(family=family, ids=ids):
                    tokens = iter(ids + good)
                    result = history.run(job, greedy=lambda prefix: next(tokens), **options(job))
                    self.assertEqual((result.value, result.ids), (0, ids))
                    self.assertEqual(next(tokens), good[0])
            for ids, claim in ((good[:-1], 0), (good + (1,), F), (good, 0)):
                with self.subTest(family=family, ids=ids, claim=claim):
                    with self.assertRaises(InvalidCommitment):
                        _replay(job, ids, value=claim)

    def test_unsupported_version_retains_typed_refusal(self):
        for family in _EXAMPLES:
            job = make_job(family, generator=2)
            assert_refusal(self, job, history.replay, (154820,), **options(job))
