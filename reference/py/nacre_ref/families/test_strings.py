"""Worked examples and resource bounds for the generated string families."""

import os
from dataclasses import replace
from functools import cache
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from ..guards import pinned_decoder
from ..model import V
from ..outcome import Family, FamilyNotImplemented
from ..scorer import F, Distribution
from . import check, generate, history, strings
from .api import (Answer, Counter, FamilyState, Ids, InputSink, InvalidCommitment,
                  InvalidRules, Job, Pass, StageCounters)
from .test_api import SEED, assert_refusal, make_job, schedule_for, settings
from .test_history import ascii_decode, graphic_ids, options
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, open_streams, record_picks)


_FACTORS = (1, 2, 4, 8, 16, 32, 64, 126)
_EXAMPLES = {
    18: (
        ("212,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0", "24,11,11", "24,6,6"),
        ("212,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,2,2,2,2,2,2,2,2,2,1,2", "-12,0,0", "0,0,0"),
        ("212,0,1,0,1,0,1,0,1,0,1,0,1,1,0,1,0,1,0,1,0,1,0,1,0,0,1", "18,6,5", "20,6,5"),
    ),
    22: (
        ("244,0,0,0,0,0,0,0,0,0,0,0,0,4,4,4,65,127,128",
         "10,0,1,2,3,4,5,6,7,8,9,194,128,127,65", "10,0,1,2,3,4,5,6,7,8,9,128,194,127,65"),
        ("244,0,1,0,1,0,1,0,1,0,1,0,1,0,4,0,2047,2048,55295",
         "5,0,2,4,6,8,237,159,191,224,160,128,223,191", "5,0,2,4,6,8,237,159,191,224,160,128,223,190"),
        ("244,3,3,3,3,3,3,3,3,3,3,3,3,1,4,3,0,1,2", "0,2,1,0", "0,0,1,2"),
    ),
}


def _decimal(fields):
    return ",".join(map(str, fields))


def _witness_fields(state):
    if isinstance(state, strings._Alignment):
        left, right, pair = state.left, state.right, state.pattern

        @cache
        def edits(i, j):
            if i == len(left) or j == len(right):
                return (len(left) - i) + (len(right) - j)
            return min(1 + edits(i + 1, j), 1 + edits(i, j + 1),
                       (left[i] != right[j]) + edits(i + 1, j + 1))

        # Each consumed symbol is worth one point before charging three for
        # each insertion, deletion, or substitution in a minimum edit path.
        score = len(left) + len(right) - 3 * edits(0, 0)
        counts = [sum(word[start:start + 2] == pair for start in range(len(word) - 1))
                  for word in (left, right)]
        return score, *counts

    word, pattern = state.word, state.pattern
    starts = [index for index in range(len(word) - len(pattern) + 1)
              if all(want in (4, actual) for want, actual in zip(pattern, word[index:]))]
    octets = "".join(map(chr, state.scalars[::-1])).encode("utf-8")
    return len(starts), *starts, *octets


def witness(job: Job, state: FamilyState, *, decode=ascii_decode, stop=154820) -> Ids:
    if job.key.generator != 1 or job.key.family not in _EXAMPLES:
        raise FamilyNotImplemented(job.key)
    if not isinstance(state, (strings._Alignment, strings._Encoding)) or state.context is not job.check_context:
        raise InvalidRules("string witness requires state from its build")
    return witness_ids(_decimal(_witness_fields(state)), decode, stop=stop)


def _prescribed(job, fields):
    return PrescribedStreams(job, {0: fields})


def _build(job, source):
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return tuple(prompt), state


def _replay(job, answer, *, fields=None, decode=ascii_decode, claimed_value=None, counters=None):
    ids = witness_ids(answer, decode) if isinstance(answer, str) else answer
    opts = options(job, decode=decode)
    if counters is not None:
        opts["check_counters"] = counters
    if fields is None:
        result = history.replay(job, ids, claimed_value=claimed_value, **opts)
    else:
        with patch.object(history, "open_streams", return_value=_prescribed(job, fields)):
            result = history.replay(job, ids, claimed_value=claimed_value, **opts)
    return result, opts


def _extreme(job):
    p = 3 + job.key.level
    if job.key.family == 18:
        return (3,) * (8 * p + 2), (8 * p, 4 * p - 1, 4 * p - 1)
    starts = 3 * p + 1
    return (3,) * (4 * p) + (4,) * p + (55295,) * p, (starts, *range(starts), *((237, 159, 191) * p))


def _with_limits(job, **values):
    # Synthetic limits for adjacent cases unreachable at the real level caps.
    limits = replace(job.reservations, **values)
    object.__setattr__(job, "reservations", limits)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=limits))
    return job


class StringTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 18, 22)

    def assert_prompt(self, ids, text):
        self.assertEqual(ids, (154822, 154824, 154827, *graphic_ids(text), 154828, 154841))

    def test_examples_and_each_single_field_mutation(self):
        for family, examples in _EXAMPLES.items():
            job = make_job(family)
            for case, (prompt, good, near_miss) in enumerate(examples, 1):
                with self.subTest(family=family, case=case):
                    _, *fields = map(int, prompt.split(","))
                    ids, state = _build(job, _prescribed(job, fields))
                    self.assert_prompt(ids, prompt)
                    self.assertEqual(witness(job, state), witness_ids(good, ascii_decode))
                    for answer, value in ((good, F), (near_miss, 0)):
                        result, _ = _replay(job, answer, fields=fields, claimed_value=value)
                        self.assertEqual(result.value, value)
                    values = list(map(int, good.split(",")))
                    for index, value in enumerate(values):
                        with self.subTest(component=index):
                            mutated = values.copy()
                            mutated[index] = value + 1
                            result, _ = _replay(job, _decimal(mutated), fields=fields)
                            self.assertEqual(result.value, 0)

    def test_every_level_draws_bounds_and_witness(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(_FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    n = 4 * p
                    count = 8 * p + 2 if family == 18 else 6 * p
                    populations = ((4,) * count if family == 18 else
                                   (4,) * n + (5,) * p + (55296,) * p)
                    limits = job.reservations
                    self.assertEqual(job.factor, factor)
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes),
                                     (512 * factor, 128 * factor, 8192 * factor))
                    self.assertEqual((limits.build_work, limits.check_work), (134_217_728 * factor,) * 2)
                    self.assertEqual((limits.words, limits.swap_entries, limits.arithmetic_cells,
                                      limits.scalar_visits, limits.turns), (256, 256, 2**16, 2**20, 1))
                    input_bound = 128 + 4 * p**2
                    sufficient = max(96, 6 * p + 18) if family == 18 else max(36, 9 * (p + 2) + 2, 8 + 21 * p)
                    common = max(30 * p + 20, 5 * p**2 + 2, 7 * p * (p + 1) // 2 + 5)
                    self.assertLessEqual(input_bound, limits.input_ids)
                    self.assertLessEqual(max(sufficient, common), limits.output_ids)
                    expected_seeded_fields = tuple(job.key.pick(0, i, population)
                                                   for i, population in enumerate(populations))
                    for fields, expected in ((None, None), _extreme(job)):
                        source = open_streams(job) if fields is None else _prescribed(job, fields)
                        with record_picks() as picks:
                            prompt, state = _build(job, source)
                        assert_pick_requests(self, picks, populations)
                        self.assertEqual(draw_counts(source), {0: count})
                        opcode = (212 if family == 18 else 244) + level
                        self.assert_prompt(prompt, _decimal((opcode, *(fields or expected_seeded_fields))))
                        self.assertLessEqual(len(prompt), input_bound)
                        ids = witness(job, state, stop=154820 if fields is None else 154827)
                        self.assertLessEqual(len(ids), min(sufficient, common))
                        self.assertLessEqual(len(ids) - 2, limits.decoded_bytes)
                        if expected is not None:
                            self.assertEqual(ids, witness_ids(_decimal(expected), ascii_decode, stop=154827))
                        result, opts = _replay(job, ids, fields=fields, claimed_value=F)
                        self.assertEqual((result.value, result.ids), (F, ids))
                        build = opts["build_counters"].snapshot()
                        checked = opts["check_counters"].snapshot()
                        self.assertEqual((build[Counter.WORDS], checked[Counter.WORDS]), (count, 0))
                        self.assertEqual((build[Counter.SWAP_ENTRIES], checked[Counter.SWAP_ENTRIES]), (0, 0))
                        self.assertEqual((build[Counter.INPUT_IDS], checked[Counter.INPUT_IDS]), (len(prompt),) * 2)
                        self.assertEqual((checked[Counter.OUTPUT_IDS], checked[Counter.DECODED_BYTES],
                                          checked[Counter.TURNS]), (len(ids), len(ids) - 2, 1))
                        check_cells = count + 140 + (82 if family == 18 else 0)
                        if family == 18:
                            check_visits = (n + 1)**2 + 2 * (n - 1) + 3
                        else:
                            octets = len("".join(map(chr, state.scalars)).encode("utf-8"))
                            check_visits = (3 * p + 1) * (1 + p) + p + octets + len(_witness_fields(state))
                        self.assertEqual((build[Counter.SCALAR_VISITS], checked[Counter.SCALAR_VISITS]),
                                         (count, check_visits))
                        self.assertEqual((build[Counter.ARITHMETIC_CELLS], checked[Counter.ARITHMETIC_CELLS]),
                                         (count + 2, check_cells))

    def test_maximum_sizes_and_last_answer_component(self):
        for family in _EXAMPLES:
            job = make_job(family, level=7)
            fields, expected = _extreme(job)
            good, opts = _replay(job, _decimal(expected), fields=fields)
            self.assertEqual(good.value, F)
            bad, bad_opts = _replay(job, _decimal((*expected[:-1], expected[-1] - 1)), fields=fields)
            self.assertEqual(bad.value, 0)
            self.assertEqual(bad_opts["check_counters"].snapshot()[Counter.SCALAR_VISITS],
                             opts["check_counters"].snapshot()[Counter.SCALAR_VISITS])

        alignment = make_job(18, level=7)
        for fields, expected in (((0,) * 40 + (3,) * 40 + (0, 0), "-40,39,0"),
                                 ((0, 1) * 20 + (1, 0) * 20 + (0, 1), "74,20,19")):
            result, _ = _replay(alignment, expected, fields=fields)
            self.assertEqual(result.value, F)

        encoding = make_job(22, level=7)
        scalars = (0, 127, 128, 2047, 2048, 55295, 101, 769, 233, 255)
        octets = (195, 191, 195, 169, 204, 129, 101, 237, 159, 191, 224, 160, 128, 223, 191, 194, 128, 127, 0)
        pattern = (4,) * 9 + (3,)
        for last, prefix in ((0, (0,)), (3, (1, 30))):
            fields = (0,) * 39 + (last,) + pattern + scalars
            result, _ = _replay(encoding, _decimal((*prefix, *octets)), fields=fields)
            self.assertEqual(result.value, F)

    def test_freshness_and_context_identity(self):
        for family in _EXAMPLES:
            with self.subTest(family=family):
                job, other = make_job(family), make_job(family)
                self.assertEqual(job.check_context, other.check_context)
                source = open_streams(job)
                prompt, state = _build(job, source)
                self.assertIs(state.context, job.check_context)
                answer = Answer(_decimal(_witness_fields(state)))
                self.assertIsInstance(check(job, answer, state, StageCounters(job)), Pass)
                counts = StageCounters(other)
                with self.assertRaisesRegex(InvalidRules, "different job"):
                    check(other, answer, state, counts)
                self.assertFalse(any(counts.snapshot().values()))
                advanced = open_streams(job)
                advanced.pick(255, 1)
                for invalid in (source, advanced):
                    snapshot = invalid.counters.snapshot()
                    emit = Mock()
                    with self.assertRaisesRegex(InvalidRules, "fresh draw source"):
                        generate(job, invalid, InputSink(job, emit))
                    self.assertEqual(invalid.counters.snapshot(), snapshot)
                    emit.assert_not_called()
                self.assertEqual(_build(job, open_streams(job))[0], prompt)

    def test_unimplemented_dispatch_refusal(self):
        for family in _EXAMPLES:
            job = make_job(family, generator=2)
            emit = Mock()
            source = Mock()
            assert_refusal(self, job, generate, source, InputSink(job, emit))
            assert_refusal(self, job, check, Answer(""), FamilyState(), StageCounters(job))
            assert_refusal(self, job, witness, FamilyState())
            self.assertFalse(source.mock_calls)
            emit.assert_not_called()

    def test_available_work_preflights_both_phases_at_every_level(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(_FACTORS):
                schedule = schedule_for(Family(family, enabled=True), level=level, scale=2)
                required = 134_217_728 * factor
                for stage in ("build", "check"):
                    for delta in (-1, 0, 1):
                        with self.subTest(family=family, level=level, stage=stage, delta=delta), record_picks() as picks:
                            available = dict(available_build_work=required, available_check_work=required)
                            available[f"available_{stage}_work"] += delta
                            args = (schedule, SEED, schedule.bands[-1].first)
                            if delta < 0:
                                with self.assertRaisesRegex(InvalidRules, f"available {stage} work"):
                                    Job(*args, settings=settings(), **available)
                                self.assertEqual(picks, [])
                            else:
                                job = Job(*args, settings=settings(), **available)
                                self.assertEqual((job.reservations.build_work, job.reservations.check_work),
                                                 (required, required))
                                _build(job, open_streams(job))
                                p = 3 + level
                                self.assertEqual(len(picks), 8 * p + 2 if family == 18 else 6 * p)

    def test_input_and_output_id_neighbors_at_every_level(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                fields, expected = _extreme(job)
                prompt, state = _build(job, _prescribed(job, fields))
                answer = witness(job, state)
                limits = job.reservations
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        sink = InputSink(job, Mock())
                        size = limits.input_ids + delta
                        synthetic = _with_limits(make_job(family, level=level), input_ids=len(prompt) - delta)
                        emit = Mock()
                        real_sink = InputSink(synthetic, emit)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                sink.write((0,) * size)
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                generate(synthetic, _prescribed(synthetic, fields), real_sink)
                            self.assertEqual((sink.written, real_sink.written), (0, 0))
                            emit.assert_not_called()
                        else:
                            sink.write((0,) * size)
                            sink.finish()
                            self.assertEqual(sink.written, size)
                            generate(synthetic, _prescribed(synthetic, fields), real_sink)
                            real_sink.finish()
                            emit.assert_called_once_with(prompt)
                            result, _ = _replay(synthetic, _decimal(expected), fields=fields)
                            self.assertEqual(result.value, F)

                        padded = (220,) * (limits.output_ids + delta - len(answer)) + answer
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidCommitment, "history length"):
                                _replay(job, padded, fields=fields)
                        with patch.object(history, "open_streams", return_value=_prescribed(job, fields)):
                            tokens = iter(padded)
                            opts = options(job)
                            result = history.run(job, greedy=lambda prefix: next(tokens), **opts)
                        used = padded[:limits.output_ids]
                        value = 0 if delta > 0 else F
                        self.assertEqual((result.value, result.ids), (value, used))
                        self.assertEqual(opts["check_counters"].snapshot()[Counter.OUTPUT_IDS], len(used))
                        replayed, _ = _replay(job, used, fields=fields, claimed_value=value)
                        self.assertEqual(replayed, result)
                        if delta > 0:
                            self.assertEqual(next(tokens), answer[-1])

    def test_decoded_byte_neighbors_at_every_level(self):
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
                                if thinking_bytes > budget:
                                    raise ValueError("fixture thinking budget")
                                return "é" * (thinking_bytes // 2) + " " * (thinking_bytes % 2)
                            self.assertEqual(budget, body_bytes - delta)
                            return ascii_decode(ids, budget)

                        with patch.object(strings, "check", wraps=strings.check) as checker:
                            result, opts = _replay(job, (999, *answer), decode=decode)
                        self.assertEqual(result.value, 0 if delta > 0 else F)
                        self.assertEqual(checker.call_count, int(delta <= 0))
                        expected = thinking_bytes if delta > 0 else limit + delta
                        self.assertEqual(opts["check_counters"].snapshot()[Counter.DECODED_BYTES], expected)

    def test_word_and_visit_neighbors_at_every_level(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                fields, expected = _extreme(job)
                words = len(fields)
                p = 3 + level
                check_visits = ((4 * p + 1)**2 + 2 * (4 * p - 1) + 3 if family == 18 else
                                (3 * p + 1) * (1 + p) + 10 * p + 2)
                for delta in (-1, 0, 1):
                    for counter in (Counter.WORDS, Counter.SCALAR_VISITS):
                        with self.subTest(family=family, level=level, delta=delta, counter=counter):
                            limit = getattr(job.reservations, counter.value)
                            source = _prescribed(job, fields)
                            source.counters.add(counter, limit - words + delta)
                            emit = Mock()
                            sink = InputSink(job, emit)
                            if delta > 0:
                                with self.assertRaisesRegex(InvalidRules, counter.value + " bound"):
                                    generate(job, source, sink)
                                self.assertEqual(draw_counts(source), {})
                                emit.assert_not_called()
                            else:
                                generate(job, source, sink)
                                self.assertEqual(source.counters.snapshot()[counter], limit + delta)
                                self.assertEqual(draw_counts(source), {0: words})

                    with self.subTest(family=family, level=level, delta=delta, phase="check"):
                        limit = job.reservations.scalar_visits
                        _, state = _build(job, _prescribed(job, fields))
                        turn = Answer(_decimal(expected))
                        counters = StageCounters(job)
                        counters.add(Counter.SCALAR_VISITS, limit - check_visits + delta)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "scalar_visits bound"):
                                check(job, turn, state, counters)
                            self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], limit + 1 - len(expected))
                        else:
                            self.assertIsInstance(check(job, turn, state, counters), Pass)
                            self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], limit + delta)

    def test_live_scratch_neighbors_at_maximum_level(self):
        for family in _EXAMPLES:
            build_cells, check_cells = (84, 304) if family == 18 else (62, 200)
            for phase, cells in (("build", build_cells), ("check", check_cells)):
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, phase=phase, delta=delta):
                        job = _with_limits(make_job(family, level=7), arithmetic_cells=cells - delta)
                        fields, expected = _extreme(job)
                        source = _prescribed(job, fields)
                        if delta > 0 and phase == "build":
                            with self.assertRaisesRegex(InvalidRules, "arithmetic_cells bound"):
                                _build(job, source)
                            self.assertEqual(draw_counts(source), {})
                        elif phase == "build":
                            _build(job, source)
                            self.assertEqual(source.counters.snapshot()[Counter.ARITHMETIC_CELLS], cells)
                        elif delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "arithmetic_cells bound"):
                                _replay(job, _decimal(expected), fields=fields)
                        else:
                            result, opts = _replay(job, _decimal(expected), fields=fields)
                            self.assertEqual(result.value, F)
                            self.assertEqual(opts["check_counters"].snapshot()[Counter.ARITHMETIC_CELLS], cells)

    def test_canonical_answers_and_complete_histories(self):
        for family in _EXAMPLES:
            job = make_job(family)
            prompt, state = _build(job, open_streams(job))
            good = _decimal(_witness_fields(state))
            first, _, tail = good.partition(",")
            for bad_first in ("+1", "01", "-0", " 1", "1 ", str(-2**63 - 1), str(2**63)):
                result, _ = _replay(job, f"{bad_first},{tail}")
                self.assertEqual(result.value, 0)
            for bad in (good + ",", good + ",0", first, good.replace(",", ",,", 1)):
                result, _ = _replay(job, bad)
                self.assertEqual(result.value, 0)

            ids = witness_ids(good, ascii_decode)
            tied = [Distribution({V - 1: 1, token: 1}) for token in ids]

            def greedy(prefix):
                position = len(prefix) - len(prompt)
                self.assertEqual(tuple(prefix), prompt + ids[:position])
                return tied[position].choose(None, 0)

            self.assertEqual(history.run(job, greedy=greedy, **options(job)).value, F)
            for bad in ((154820,), (V - 1, *ids), ids[1:], (154842, *ids),
                        (*ids[:-1], 154829), (*ids[:-1], 220, ids[-1])):
                tokens = iter((*bad, *ids))
                result = history.run(job, greedy=lambda prefix: next(tokens), **options(job))
                self.assertEqual((result.value, result.ids), (0, bad))
                self.assertEqual(next(tokens), ids[0])
            for claim, value in ((ids[:-1], 0), ((*ids, 0), F), (ids, 0)):
                with self.assertRaises(InvalidCommitment):
                    _replay(job, claim, claimed_value=value)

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
            for output, value in ((ids, F), ((*ids[:-1], 154827), F), ((127, 102, *ids), F),
                                  ((127, *ids), 0), ((*ids[:-1], 127, 102, ids[-1]), 0)):
                result, _ = _replay(job, output, decode=decode)
                self.assertEqual(result.value, value)
