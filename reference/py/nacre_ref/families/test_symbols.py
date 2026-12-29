"""Worked examples, independent witnesses, and resource limits for 16 and 17."""

import os
from dataclasses import replace
from fractions import Fraction
from functools import cache
from itertools import product
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..outcome import FACTORS, MAX_SCALE, Family
from ..scorer import F
from . import check, generate, history
from .api import (Answer, Counter, HistoryResult, InputSink, InvalidCommitment,
                  InvalidRules, Job, Pass, StageCounters)
from .stream import open_streams
from .test_api import SEED, make_job, schedule_for, settings
from .test_history import ascii_decode, graphic_ids, options
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


_EXAMPLES = {
    16: (
        ("196,1,1,1,1,1,1", "1,2,1,1,2,1,1,2,1,1,8", "1,2,1,1,2,1,1,2,1,1,4"),
        ("196,0,2,2,0,1,2", "0,4,0,0,4,0,0,2,2,1,2", "0,4,0,0,4,0,2,2,0,1,2"),
        ("196,0,0,2,2,0,1", "4,0,0,0,0,4,2,2,0,0,1", "4,0,0,0,0,4,0,2,2,0,1"),
    ),
    17: (
        ("204,0,0,0,0,2,2,0,3,3,1,2,3,2,0,3,3,3,3", "F*WQMG", "F*"),
        ("204,0,1,0,1,0,1,2,1,1,3,0,0,2,2,2,0,3,2", "SLTVK*", "SLTVK"),
        ("204,0,2,3,0,2,2,0,3,2,1,2,0,2,3,1,3,2,2", "***HSE", "***HSQ"),
    ),
}

# The oracle indexes the three axes separately, independently of the flat offset.
_ROWS = (
    ("FFLL", "SSSS", "YY**", "CC*W"),
    ("LLLL", "PPPP", "HHQQ", "RRRR"),
    ("IIIM", "TTTT", "NNKK", "SSRR"),
    ("VVVV", "AAAA", "DDEE", "GGGG"),
)


@cache
def _decoder():
    path = os.environ.get("NACRE_TOKENIZER_JSON")
    return pinned_decoder(Path(path).read_bytes()) if path else ascii_decode


def _answer_text(family, fields):
    if family == 17:
        axes = fields[::3], fields[1::3], fields[2::3]
        return "".join(_ROWS[a][b][c] for a, b, c in zip(*axes, strict=True))
    counts = []
    probability = Fraction(1)
    for a, b in zip(fields[::2], fields[1::2], strict=True):
        crosses = tuple(x + y for x, y in product((0,) * (2 - a) + (1,) * a,
                                                   (0,) * (2 - b) + (1,) * b))
        counts.extend(crosses.count(k) for k in range(3))
        probability *= Fraction(crosses.count(1), len(crosses))
    return ",".join(map(str, (*counts, probability.numerator, probability.denominator)))


def witness(job, state):
    """Spell a successful answer by enumerating the four crosses or indexing each axis."""
    if state.context is not job.check_context:
        raise InvalidRules("generated witness state belongs to a different job")
    return witness_ids(_answer_text(job.key.family, state.fields), _decoder())


def _source(job, fields=None):
    return open_streams(job) if fields is None else PrescribedStreams(job, {0: fields})


def _build(job, fields=None):
    prompt = []
    source = _source(job, fields)
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return state, tuple(prompt), source


def _replay(job, ids, value, *, fields=None, decode=None):
    opts = options(job, decode=_decoder() if decode is None else decode)
    with patch.object(history, "open_streams", side_effect=lambda current: _source(current, fields)):
        result = history.replay(job, ids, claimed_value=value, **opts)
    return result, opts


def _prompt(text):
    return (154822, 154824, 154827, *graphic_ids(text), 154828, 154841)


def _with_limits(family, level, **limits):
    job = make_job(family, level=level)
    reservations = replace(job.reservations, **limits)
    object.__setattr__(job, "reservations", reservations)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=reservations))
    return job


def _max_width_fields(family, p):
    if family == 16:
        return (1, 1) * p  # Smallest positive joint probability, 1/2**p.
    return (3, 3, 3, 0, 2, 2) * p


class SymbolsTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 16, 17)

    def assert_answer(self, job, fields, text, value, *, stop=154820):
        ids = witness_ids(text, _decoder(), stop=stop)
        result, opts = _replay(job, ids, value, fields=fields)
        self.assertEqual(result, HistoryResult(value, ids))
        return opts["check_counters"].snapshot()

    def test_worked_examples(self):
        for family, examples in _EXAMPLES.items():
            for case, (prompt_text, good, bad) in enumerate(examples, 1):
                with self.subTest(family=family, case=case):
                    job = make_job(family)
                    fields = tuple(map(int, prompt_text.split(",")[1:]))
                    state, prompt, source = _build(job, fields)
                    self.assertEqual(prompt, _prompt(prompt_text))
                    self.assertEqual(draw_counts(source), {0: len(fields)})
                    self.assertEqual(witness(job, state), witness_ids(good, _decoder()))
                    for stop in (154820, 154827):
                        self.assert_answer(job, fields, good, F, stop=stop)
                        self.assert_answer(job, fields, bad, 0, stop=stop)

    def test_every_level_draws_rendering_witness_and_bounds(self):
        for family in (16, 17):
            for level, factor in enumerate(FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    population, count = (3, 2 * p) if family == 16 else (4, 6 * p)
                    with record_picks() as picks:
                        state, prompt, source = _build(job)
                    self.assertIs(state.context, job.check_context)
                    assert_pick_requests(self, picks, (population,) * count)
                    self.assertEqual(draw_counts(source), {0: count})
                    limits = job.reservations
                    self.assertEqual(job.factor, factor)
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes),
                                     (512 * factor, 128 * factor, 8192 * factor))
                    self.assertEqual((limits.build_work, limits.check_work), (134_217_728 * factor,) * 2)
                    self.assertEqual((limits.words, limits.swap_entries, limits.arithmetic_cells,
                                      limits.scalar_visits, limits.turns), (256, 256, 65536, 1048576, 1))
                    expected_prompt = ",".join(map(str, ((196 if family == 16 else 204) + level,
                                                         *state.fields)))
                    self.assertEqual(prompt, _prompt(expected_prompt))
                    self.assertEqual(len(prompt), 8 + 2 * count)
                    self.assertLessEqual(len(prompt), min(limits.input_ids, 128 + 4 * p * p))
                    for fields in (None, _max_width_fields(family, p)):
                        current = state if fields is None else _build(job, fields)[0]
                        ids = witness(job, current)
                        common = max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5)
                        self.assertLessEqual(len(ids), min(limits.output_ids, max(96, 6 * p + 18), common))
                        result, opts = _replay(job, ids, F, fields=fields)
                        self.assertEqual(result, HistoryResult(F, ids))
                        build = opts["build_counters"].snapshot()
                        checked = opts["check_counters"].snapshot()
                        self.assertEqual(build, {**source.counters.snapshot(), Counter.INPUT_IDS: len(prompt)})
                        self.assertEqual(build[Counter.SWAP_ENTRIES], 0)
                        self.assertEqual(build[Counter.ARITHMETIC_CELLS], 0)
                        self.assertEqual(build[Counter.SCALAR_VISITS], count)
                        self.assertEqual(checked[Counter.WORDS], 0)
                        self.assertEqual(checked[Counter.SWAP_ENTRIES], 0)
                        self.assertEqual(checked[Counter.INPUT_IDS], len(prompt))
                        self.assertEqual(checked[Counter.OUTPUT_IDS], len(ids))
                        self.assertEqual(checked[Counter.DECODED_BYTES], len(ids) - 2)
                        self.assertEqual(checked[Counter.TURNS], 1)
                        if family == 16:
                            self.assertEqual(checked[Counter.ARITHMETIC_CELLS], 44)
                            self.assertLessEqual(checked[Counter.SCALAR_VISITS], p + 2)
                        else:
                            self.assertEqual(checked[Counter.ARITHMETIC_CELLS], 4)
                            self.assertEqual(checked[Counter.SCALAR_VISITS], 2 * p)

    def test_all_nine_pairs_and_zero_product_with_wrong_last_marginal(self):
        job = make_job(16, level=7)
        fields = tuple(value for pair in product(range(3), repeat=2) for value in pair) + (1, 1)
        good = _answer_text(16, fields)
        parts = good.split(",")
        self.assertEqual(len(parts), 32)
        self.assertEqual([sum(map(int, parts[i:i + 3])) for i in range(0, 30, 3)], [4] * 10)
        self.assertEqual(parts[-2:], ["0", "1"])
        self.assert_answer(job, fields, good, F)
        parts[29] = "2"
        self.assert_answer(job, fields, ",".join(parts), 0)

        fields = (0, 2) * 10
        prefix = "0,4,0," * 10
        self.assert_answer(job, fields, prefix + "1,1", F)
        self.assert_answer(job, fields, prefix + "1048576,1048576", 0)

    def test_each_component_at_largest_size(self):
        job = make_job(16, level=7)
        fields = _max_width_fields(16, 10)
        good = ",".join(("1,2,1",) * 10 + ("1,1024",))
        self.assert_answer(job, fields, good, F)
        parts = good.split(",")
        for index, value in enumerate(parts):
            with self.subTest(family=16, index=index):
                bad = parts.copy()
                bad[index] = str(int(value) + 1)
                counts = self.assert_answer(job, fields, ",".join(bad), 0)
                self.assertEqual(counts[Counter.SCALAR_VISITS], 12)

        fields = (0, 2, 2, 0, 3, 2, 3, 3, 3, 0, 0, 0) * 5
        job = make_job(17, level=7)
        good = "**GF" * 5
        self.assert_answer(job, fields, good, F)
        for index in range(len(good)):
            with self.subTest(family=17, index=index):
                bad = good[:index] + "A" + good[index + 1:]
                counts = self.assert_answer(job, fields, bad, 0)
                self.assertEqual(counts[Counter.SCALAR_VISITS], 20)

    def test_full_translation_table_in_last_axis_fastest_order(self):
        job = make_job(17, level=5)  # 16 triples fits one row.
        for a, expected in enumerate(("FFLLSSSSYY**CC*W", "LLLLPPPPHHQQRRRR",
                                      "IIIMTTTTNNKKSSRR", "VVVVAAAADDEEGGGG")):
            with self.subTest(first_axis=a):
                fields = tuple(d for triple in product((a,), range(4), range(4)) for d in triple)
                state, prompt, _ = _build(job, fields)
                self.assertEqual(prompt, _prompt(",".join(map(str, (209, *fields)))))
                self.assertEqual(witness(job, state), witness_ids(expected, _decoder()))
                self.assert_answer(job, fields, expected, F)

    def test_answer_grammar_and_exact_span(self):
        inheritance = make_job(16)
        fields = (0, 2) * 3
        good = "0,4,0,0,4,0,0,4,0,1,1"
        self.assert_answer(inheritance, fields, good, F)
        for bad in (good.replace("0", "-0", 1), good.replace("4", "04", 1),
                    "+" + good, good + ",", good + " ", good[:-1],
                    good[:-3] + "64,64", "9223372036854775808" + good[1:]):
            with self.subTest(family=16, answer=bad):
                self.assert_answer(inheritance, fields, bad, 0)

        translation = make_job(17)
        fields = (0, 2, 2, 3, 3, 3) * 3
        good = "*G*G*G"
        self.assert_answer(translation, fields, good, F)
        for bad in (" " + good, good + " ", good[:1], good[:-1], good + "*",
                    good.lower(), good.replace("*", " "), '"' + good + '"', "*,G,*,G,*,G"):
            with self.subTest(family=17, answer=bad):
                self.assert_answer(translation, fields, bad, 0)

    def test_complete_decoded_span_and_history_claim(self):
        for family in (16, 17):
            job = make_job(family)
            fields = _max_width_fields(family, 3)
            answer = _answer_text(family, fields)
            # One ordinary ID may spell the whole answer. UTF-8 pieces are
            # joined before decode, including across ID boundaries.
            pieces = {94: answer.encode("ascii"), 95: b"\xc3", 96: b"\xa9"}

            def decode(ids, budget):
                raw = b"".join(pieces[token] for token in ids)
                if len(raw) > budget:
                    raise ValueError("span exceeds byte limit")
                return raw.decode("utf-8")

            ids = (154842, 94, 154820)
            for output, value in ((ids, F), ((95, 96, *ids), F), ((154820,), 0),
                                  ((154842, 95, 154820), 0), ((154842, 95, 96, 154820), 0),
                                  (ids[1:], 0), ((154842, *ids), 0), (ids[:-1] + (154829,), 0)):
                with self.subTest(family=family, ids=output):
                    result, _ = _replay(job, output, value, fields=fields, decode=decode)
                    self.assertEqual(result, HistoryResult(value, output))
            for output, value in ((ids, 0), (ids[:-1], F), (ids + (94,), F)):
                with self.subTest(family=family, ids=output, value=value):
                    with self.assertRaises(InvalidCommitment):
                        _replay(job, output, value, fields=fields, decode=decode)

    def test_fresh_builds_and_state_identity(self):
        for family in (16, 17):
            with self.subTest(family=family):
                job, other = make_job(family), make_job(family)
                state, first, source = _build(job)
                independent, second, _ = _build(job)
                self.assertEqual((state, first), (independent, second))
                self.assertIsNot(state, independent)
                self.assertEqual(job.check_context, other.check_context)
                before = source.counters.snapshot()
                sink = InputSink(job, self.fail)
                with self.assertRaisesRegex(InvalidRules, "fresh"):
                    generate(job, source, sink)
                self.assertEqual(source.counters.snapshot(), before)
                advanced = open_streams(job)
                advanced.pick(1, 1)
                with self.assertRaisesRegex(InvalidRules, "fresh"):
                    generate(job, advanced, sink)
                self.assertEqual(draw_counts(advanced), {1: 1})
                counters = StageCounters(other)
                with self.assertRaisesRegex(InvalidRules, "state belongs"):
                    check(other, Answer(_answer_text(family, state.fields)), state, counters)
                self.assertFalse(any(counters.snapshot().values()))

    def test_input_edges_and_preflight_in_each_band(self):
        for family in (16, 17):
            for level, factor in enumerate(FACTORS):
                limit = 512 * factor
                fields = _max_width_fields(family, 3 + level)
                size = 8 + 2 * len(fields)
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        job = make_job(family, level=level)
                        sink = InputSink(job, lambda ids: None)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                sink.write((0,) * (limit + delta))
                            self.assertEqual(sink.written, 0)
                        else:
                            sink.write((0,) * (limit + delta))
                            sink.finish()
                            self.assertEqual(sink.written, limit + delta)

                        # Vary the actual prompt size relative to the reservation.
                        narrowed = _with_limits(family, level, input_ids=size - delta)
                        with record_picks() as picks:
                            if delta > 0:
                                source = _source(narrowed, fields)
                                with self.assertRaisesRegex(InvalidRules, "enough input IDs"):
                                    generate(narrowed, source, InputSink(narrowed, self.fail))
                                self.assertFalse(any(source.counters.snapshot().values()))
                            else:
                                _, prompt, _ = _build(narrowed, fields)
                                self.assertEqual(len(prompt), size)
                        self.assertEqual(len(picks), len(fields) if delta <= 0 else 0)

    def test_output_id_edges_in_each_band(self):
        for family in (16, 17):
            for level in range(8):
                job = make_job(family, level=level)
                fields = _max_width_fields(family, 3 + level)
                ids = witness_ids(_answer_text(family, fields), _decoder())
                limit = job.reservations.output_ids
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        padded = (87,) * (limit + delta - len(ids)) + ids
                        value = 0 if delta > 0 else F
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidCommitment, "history length"):
                                _replay(job, padded, F, fields=fields)
                        else:
                            self.assertEqual(_replay(job, padded, F, fields=fields)[0],
                                             HistoryResult(F, padded))
                        pieces = iter(padded)
                        opts = options(job, decode=_decoder())
                        with patch.object(history, "open_streams",
                                          side_effect=lambda current: _source(current, fields)):
                            result = history.run(job, greedy=lambda _: next(pieces), **opts)
                        self.assertEqual(result, HistoryResult(value, padded[:limit]))
                        self.assertEqual(next(pieces, None), 154820 if delta > 0 else None)

    def test_aggregate_decoded_byte_edges_in_each_band(self):
        for family in (16, 17):
            for level in range(8):
                job = make_job(family, level=level)
                fields = _max_width_fields(family, 3 + level)
                answer = _answer_text(family, fields)
                ids = (87, *witness_ids(answer, _decoder()))
                limit = job.reservations.decoded_bytes
                for delta, enforce in product((-1, 0, 1), (False, True)):
                    with self.subTest(family=family, level=level, delta=delta, bounded=enforce):
                        thought_size = limit - len(answer) + delta
                        budgets = []

                        def decode(tokens, remaining):
                            budgets.append(remaining)
                            if tuple(tokens) == (87,):
                                if enforce and thought_size > remaining:
                                    raise ValueError("thinking byte limit")
                                return "x" * thought_size
                            return ascii_decode(tokens, remaining if enforce else len(answer))

                        value = 0 if delta > 0 else F
                        result, opts = _replay(job, ids, value, fields=fields, decode=decode)
                        self.assertEqual(result, HistoryResult(value, ids))
                        self.assertEqual(budgets, [limit, limit - thought_size])
                        used = opts["check_counters"].snapshot()[Counter.DECODED_BYTES]
                        self.assertEqual(used, thought_size if delta > 0 else limit + delta)

    def test_raw_work_reservation_neighbours_in_each_band(self):
        for family in (16, 17):
            for level, factor in enumerate(FACTORS):
                schedule = schedule_for(Family(family, enabled=True), level=level, scale=MAX_SCALE)
                work = 134_217_728 * factor
                for stage, delta in product(("build", "check"), (-1, 0, 1)):
                    with self.subTest(family=family, level=level, stage=stage, delta=delta):
                        available = dict(available_build_work=work, available_check_work=work)
                        available[f"available_{stage}_work"] += delta
                        params = (schedule, SEED, schedule.bands[-1].first)
                        if delta < 0:
                            with self.assertRaisesRegex(InvalidRules, f"available {stage} work"):
                                Job(*params, settings=settings(), **available)
                        else:
                            result = Job(*params, settings=settings(), **available)
                            self.assertEqual((result.reservations.build_work, result.reservations.check_work),
                                             (work, work))

    def test_loop_counter_neighbours_in_each_band(self):
        for family in (16, 17):
            for level in range(8):
                p = 3 + level
                job = make_job(family, level=level)
                fields = _max_width_fields(family, p)
                state, _, _ = _build(job, fields)
                turn = Answer(_answer_text(family, fields))
                check_visits = p + 2 if family == 16 else 2 * p
                for counter, needed in ((Counter.WORDS, len(fields)), (Counter.SCALAR_VISITS, len(fields))):
                    limit = getattr(job.reservations, counter.value)
                    for delta in (-1, 0, 1):
                        with self.subTest(family=family, level=level, stage="build",
                                          counter=counter, delta=delta):
                            source = _source(job, fields)
                            source.counters.add(counter, limit - needed + delta)
                            if delta > 0:
                                with self.assertRaisesRegex(InvalidRules, f"{counter.value} bound"):
                                    generate(job, source, InputSink(job, self.fail))
                                self.assertEqual(draw_counts(source), {})
                            else:
                                generate(job, source, InputSink(job, lambda ids: None))
                                self.assertEqual(source.counters.snapshot()[counter], limit + delta)

                limit = job.reservations.scalar_visits
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, stage="check", delta=delta):
                        counters = StageCounters(job)
                        counters.add(Counter.SCALAR_VISITS, limit - check_visits + delta)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "scalar_visits bound"):
                                check(job, turn, state, counters)
                        else:
                            self.assertEqual(check(job, turn, state, counters), Pass())
                            self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], limit + delta)

    def test_scratch_counter_neighbours(self):
        for family in (16, 17):
            for level in range(8):
                p = 3 + level
                fields = _max_width_fields(family, p)
                turn = Answer(_answer_text(family, fields))
                check_peak = 44 if family == 16 else 4
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        job = _with_limits(family, level, arithmetic_cells=check_peak - delta)
                        state, _, _ = _build(job, fields)
                        counters = StageCounters(job)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "arithmetic_cells bound"):
                                check(job, turn, state, counters)
                            self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 0)
                        else:
                            self.assertEqual(check(job, turn, state, counters), Pass())
                            self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], check_peak)
