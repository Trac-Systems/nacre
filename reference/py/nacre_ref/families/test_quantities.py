"""Worked examples, exact witnesses, and limits for quantities."""

import os
from contextlib import nullcontext
from dataclasses import replace
from fractions import Fraction
from functools import cache
from math import lcm
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..outcome import FACTORS, Family
from ..scorer import F
from . import check, generate, history, math
from .api import (Answer, BuildCounters, Counter, HistoryResult, InputSink, InvalidCommitment,
                  InvalidRules, Job, Pass, StageCounters)
from .notation import write_prompt
from .stream import open_streams
from .test_api import SEED, make_job, schedule_for, settings
from .test_history import ascii_decode, graphic_ids
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


_EXAMPLES = {
    14: (
        ("180,1,4,0,16", "1,2,1,2,44,1,-4,1", "2,4,2,4,44,1,-4,1"),
        ("180,2,6,0,15", "2,7,4,6,44,1,-3,1", "2,7,4,6,88,1,-3,1"),
        ("180,3,4,3,1", "2,5,6,4,3,2,2,3", "2,5,6,4,3,2,-2,3"),
    ),
    15: (
        ("188,1,2,3,12,1,2,3,1,1,-1,1,2,-1",
         "12,1,0,1,0,0,2,1,0,0,0,1,0,1,0,1,-1,0,1,0,0,0",
         "12,1,0,1,0,0,2,1,0,0,0,1,0,1,0,1,1,0,1,0,0,0"),
        ("188,-3,1,1,5,1,1,1,2,1,2,-2,1,3",
         "-5,2,0,1,0,0,5,3,0,0,0,1,-4,3,0,1,-1,0,-2,1,5,0",
         "-5,2,0,1,0,0,5,3,0,0,0,1,-4,3,0,1,-1,0,-2,1,-3,0"),
        ("188,4,-2,4,7,2,3,5,3,1,-4,3,-3,-2",
         "0,1,0,1,0,0,7,10,0,0,0,1,2,1,0,1,-1,0,3,1,-9,0",
         "0,1,0,1,0,0,7,10,0,0,0,1,0,1,0,1,-1,0,3,1,-9,0"),
    ),
}
_EXTREMES = {
    14: ((100, 202, 0, 1000), (100, 202, 100, 1000), (100, 200, 100, 1000)),
    15: (
        (-99, -99, 100, 99, *(99,) * 10, 99, 99, -99, -10, -10, -10),
        (-99, -99, 99, 99, *(99,) * 10, 99, 99, 99, 10, -10, 10),
    ),
}


@cache
def _decoder():
    path = os.environ.get("NACRE_TOKENIZER_JSON")
    return pinned_decoder(Path(path).read_bytes()) if path else ascii_decode


def _fields(prompt):
    return tuple(map(int, prompt.split(",")[1:]))


def _text(values):
    return ",".join(map(str, values))


def _signed_pick(value, bound):
    return value + bound - (value > 0)


def _source(job, fields):
    if job.key.family == 14:
        x, y, z, g = fields
        picks = x - 1, y // 2 - 1, z, g - 1
    else:
        p = 3 + job.key.level
        u, a, *positive, v, i, j, k = fields
        picks = (_signed_pick(u, 99), _signed_pick(a, 99), *(n - 1 for n in positive),
                 _signed_pick(v, 99), *(_signed_pick(exponent, p) for exponent in (i, j, k)))
    return PrescribedStreams(job, {0: picks})


def _build(job, source):
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return state, tuple(prompt)


def _pair(value):
    return value.numerator, value.denominator


def _answer_text(family, fields):
    if family == 14:
        x, y, z, g = fields
        # First balance carbon and hydrogen. Count the resulting product
        # oxygen, then subtract the fuel oxygen to find the required O2.
        products = (x, Fraction(y, 2))
        oxygen = (sum(count * atoms for count, atoms in zip(products, (2, 1))) - z) / 2
        balance = (1, oxygen, *products)
        scale = lcm(*(coefficient.denominator for coefficient in balance))
        mole_mass = sum(count * mass for count, mass in zip((x, y, z), (12, 1, 16)))
        moles = Fraction(g, mole_mass)
        carbon_state = -Fraction(y + z * -2, x)
        return _text((*(int(coefficient * scale) for coefficient in balance),
                      *_pair(moles * products[0] * (12 + 2 * 16)), *_pair(carbon_state)))

    u, a, t, voltage, *resistances, m, n, v, i, j, k = fields
    displacement = Fraction(u + (u + a * t), 2) * t
    current = Fraction(voltage, sum(resistances))
    velocity = Fraction(m, m + n) * u + Fraction(n, m + n) * v
    powers = tuple(sum(exponent * component for exponent, component in zip((i, j, k), column))
                   for column in zip((1, 1, -2, 0), (0, 0, 1, 0), (0, 1, 0, 0)))
    return _text((*_pair(displacement), 0, 1, 0, 0, *_pair(current), 0, 0, 0, 1,
                  *_pair(velocity), 0, 1, -1, 0, *powers))


def witness(job, state):
    """Spell a successful answer derived independently from the drawn fields."""
    if state.context is not job.check_context:
        raise InvalidRules("generated witness state belongs to a different job")
    return witness_ids(_answer_text(job.key.family, state.fields), _decoder())


def _with_limits(job, **changes):
    limits = replace(job.reservations, **changes)
    object.__setattr__(job, "reservations", limits)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=limits))
    return job


class QuantitiesTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 14, 15)

    def _replay(self, job, ids, value, *, fields=None, decode=None):
        counts = StageCounters(job)
        builds = BuildCounters(job)
        prescribed = (patch.object(history, "open_streams", side_effect=lambda local: _source(local, fields))
                      if fields is not None else nullcontext())
        with prescribed:
            result = history.replay(job, ids, decode=decode or _decoder(), build_counters=builds,
                                    check_counters=counts, claimed_value=value)
        self.assertEqual(result, HistoryResult(value, ids))
        return builds.snapshot(), counts.snapshot()

    def _check_sizes(self, job, build, checked):
        limits = job.reservations
        p = 3 + job.key.level
        self.assertLessEqual(build[Counter.INPUT_IDS], min(limits.input_ids, 128 + 4 * p ** 2))
        common_output = max(30 * p + 20, 5 * p ** 2 + 2, 7 * p * (p + 1) // 2 + 5)
        self.assertLessEqual(checked[Counter.OUTPUT_IDS],
                             min(limits.output_ids, max(96, 6 * p + 18), common_output))
        self.assertEqual(checked[Counter.DECODED_BYTES], checked[Counter.OUTPUT_IDS] - 2)
        self.assertEqual(checked[Counter.INPUT_IDS], build[Counter.INPUT_IDS])
        self.assertEqual(checked[Counter.TURNS], 1)
        self.assertLessEqual(checked[Counter.DECODED_BYTES], limits.decoded_bytes)
        for counts in (build, checked):
            self.assertEqual(counts[Counter.SWAP_ENTRIES], 0)
            self.assertLessEqual(counts[Counter.ARITHMETIC_CELLS], limits.arithmetic_cells)
            self.assertLessEqual(counts[Counter.SCALAR_VISITS], limits.scalar_visits)

    def test_worked_examples_with_both_answer_stops(self):
        for family, examples in _EXAMPLES.items():
            for prompt, answer, miss in examples:
                with self.subTest(family=family, example=prompt):
                    job = make_job(family)
                    fields = _fields(prompt)
                    state, ids = _build(job, _source(job, fields))
                    self.assertEqual(ids, (154822, 154824, 154827, *graphic_ids(prompt), 154828, 154841))
                    self.assertEqual(witness(job, state), witness_ids(answer, _decoder()))
                    for stop in (154820, 154827):
                        self._replay(job, witness_ids(answer, _decoder(), stop=stop), F, fields=fields)
                        self._replay(job, witness_ids(miss, _decoder(), stop=stop), 0, fields=fields)

    def test_extreme_inputs_and_every_single_field_mutation(self):
        for family, cases in _EXTREMES.items():
            for case, fields in enumerate(cases):
                with self.subTest(family=family, case=case):
                    job = make_job(family, level=7)
                    state, _ = _build(job, _source(job, fields))
                    answer = witness(job, state)
                    build, checked = self._replay(job, answer, F, fields=fields)
                    self._check_sizes(job, build, checked)
                    values = list(map(int, _answer_text(family, fields).split(",")))
                    for index, value in enumerate(values):
                        with self.subTest(index=index):
                            mutated = values.copy()
                            mutated[index] = value + 1
                            ids = witness_ids(_text(mutated), _decoder())
                            _, failed = self._replay(job, ids, 0, fields=fields)
                            self.assertEqual(failed[Counter.SCALAR_VISITS], checked[Counter.SCALAR_VISITS])

    def test_noncanonical_rationals_and_integer_syntax(self):
        for family, examples in _EXAMPLES.items():
            prompt, answer, _ = examples[0]
            job = make_job(family)
            values = list(map(int, answer.split(",")))
            rational_indexes = (4, 6) if family == 14 else (0, 6, 12)
            bad = ["+" + answer, "0" + answer, answer + ",", answer + " ",
                   answer.rsplit(",", 1)[0], "9223372036854775808," + answer.split(",", 1)[1]]
            for index in rational_indexes:
                for numerator, denominator in ((2 * values[index], 2 * values[index + 1]),
                                               (-values[index], -values[index + 1]), (values[index], 0)):
                    bad.append(_text((*values[:index], numerator, denominator, *values[index + 2:])))
            for text in bad:
                with self.subTest(family=family, text=text):
                    self._replay(job, witness_ids(text, _decoder()), 0, fields=_fields(prompt))

    def test_seeded_levels_match_draw_audit_and_size_tables(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    source = open_streams(job)
                    with record_picks() as picks:
                        state, prompt = _build(job, source)
                    self.assertEqual(prompt[:3], (154822, 154824, 154827))
                    self.assertEqual(prompt[-2:], (154828, 154841))
                    text = ascii_decode(prompt[3:-2], len(prompt) - 5)
                    opcode = 180 if family == 14 else 188
                    self.assertEqual(int(text.split(",")[0]), opcode + level)
                    x = _fields(text)[0]
                    populations = ((10 * p, x + 1, x + 1, 100 * p) if family == 14 else
                                   (198, 198, 10 * p, *(99,) * (p + 3), 198, *(2 * p,) * 3))
                    assert_pick_requests(self, picks, populations)
                    words = 4 if family == 14 else p + 10
                    self.assertEqual(draw_counts(source), {0: words})
                    self.assertEqual(state.fields, _fields(text))
                    limits = job.reservations
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes),
                                     (512 * factor, 128 * factor, 8192 * factor))
                    self.assertEqual(limits.build_work, 134_217_728 * factor)
                    self.assertEqual(limits.check_work, 134_217_728 * factor)
                    build, checked = self._replay(job, witness(job, state), F)
                    self.assertEqual(build[Counter.INPUT_IDS], len(prompt))
                    self.assertEqual(build[Counter.WORDS], words)
                    self.assertEqual(checked[Counter.WORDS], 0)
                    self._check_sizes(job, build, checked)

    def test_state_identity_and_fresh_builds(self):
        for family in _EXAMPLES:
            with self.subTest(family=family):
                job = make_job(family)
                other = make_job(family)
                self.assertEqual(job.check_context, other.check_context)
                source = open_streams(job)
                state, prompt = _build(job, source)
                answer = Answer(_answer_text(family, state.fields))
                counts = StageCounters(other)
                with self.assertRaisesRegex(InvalidRules, "state belongs to a different job"):
                    check(other, answer, state, counts)
                self.assertFalse(any(counts.snapshot().values()))
                before = source.counters.snapshot()
                with self.assertRaisesRegex(InvalidRules, "fresh draw source"):
                    _build(job, source)
                self.assertEqual(source.counters.snapshot(), before)
                advanced = open_streams(job)
                advanced.pick(1, 1)
                with self.assertRaisesRegex(InvalidRules, "fresh draw source"):
                    _build(job, advanced)
                self.assertEqual(_build(job, open_streams(job))[1], prompt)

    def test_output_id_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                state, _ = _build(job, open_streams(job))
                answer = witness(job, state)
                limit = job.reservations.output_ids
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        ids = (87,) * (limit + delta - len(answer)) + answer
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidCommitment, "history length"):
                                self._replay(job, ids, 0)
                        else:
                            self._replay(job, ids, F)
                        tokens = iter(ids)
                        result = history.run(job, greedy=lambda _: next(tokens), decode=_decoder(),
                                             check_counters=StageCounters(job))
                        self.assertEqual(result, HistoryResult(0 if delta > 0 else F, ids[:limit]))
                        self.assertEqual(next(tokens, None), 154820 if delta > 0 else None)

    def test_decoded_byte_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                state, _ = _build(job, open_streams(job))
                answer = witness(job, state)
                limit = job.reservations.decoded_bytes
                for delta in (-1, 0, 1):
                    size = limit + delta - (len(answer) - 2)
                    for enforce in (True, False):
                        with self.subTest(family=family, level=level, delta=delta, enforce=enforce):
                            budgets = []

                            def decode(ids, budget):
                                budgets.append(budget)
                                if tuple(ids) == (87,):
                                    return ascii_decode(ids, budget) * size
                                return ascii_decode(ids, budget if enforce else len(ids))

                            _, counts = self._replay(job, (87, *answer), 0 if delta > 0 else F, decode=decode)
                            self.assertEqual(budgets, [limit, limit - size])
                            self.assertEqual(counts[Counter.DECODED_BYTES], size if delta > 0 else limit + delta)

    def test_input_id_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                state, prompt = _build(job, open_streams(job))
                answer = witness(job, state)
                cap = job.reservations.input_ids
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        # Exercise the actual band cap using the shared writer.
                        target = cap + delta
                        zeros, extra = divmod(target - 8, 2)
                        emitted = []
                        sink = InputSink(job, emitted.extend)
                        fields = (0,) * (zeros - 1) + (10 if extra else 0,)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                write_prompt(job, fields, sink)
                            self.assertEqual(emitted, [])
                        else:
                            write_prompt(job, fields, sink)
                            sink.finish()
                            self.assertEqual(len(emitted), target)

                        # Exercise construction of the real prompt at a tight cap.
                        tight = _with_limits(make_job(family, level=level), input_ids=len(prompt) - delta)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                history.run(tight, greedy=lambda _: self.fail("Greedy called on excess input"),
                                            decode=_decoder(), check_counters=StageCounters(tight))
                        else:
                            counts, _ = self._replay(tight, answer, F)
                            self.assertEqual(counts[Counter.INPUT_IDS], len(prompt))

    def test_work_budget_preflight_in_every_band(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(FACTORS):
                schedule = schedule_for(Family(family, enabled=True), level=level, scale=2)
                needed = 134_217_728 * factor
                for stage in ("build", "check"):
                    for delta in (-1, 0, 1):
                        with self.subTest(family=family, level=level, stage=stage, delta=delta):
                            kwargs = dict(available_build_work=needed, available_check_work=needed)
                            kwargs[f"available_{stage}_work"] += delta
                            expected = (self.assertRaisesRegex(InvalidRules, f"available {stage} work")
                                        if delta < 0 else nullcontext())
                            with expected:
                                job = Job(schedule, SEED, schedule.bands[-1].first, settings=settings(), **kwargs)
                                self.assertEqual((job.reservations.build_work, job.reservations.check_work),
                                                 (needed, needed))

    def test_word_visit_and_cell_edges_in_both_phases(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                source = open_streams(job)
                state, _ = _build(job, source)
                build = source.counters.snapshot()
                answer = Answer(_answer_text(family, state.fields))
                counts = StageCounters(job)
                self.assertEqual(check(job, answer, state, counts), Pass())
                for phase, observed, counters in (("build", build, (Counter.WORDS,)),
                                                  ("check", counts.snapshot(), ())):
                    for counter in (*counters, Counter.SCALAR_VISITS, Counter.ARITHMETIC_CELLS):
                        for delta in (-1, 0, 1):
                            with self.subTest(family=family, level=level, phase=phase, counter=counter, delta=delta):
                                limit = getattr(job.reservations, counter.value)
                                used = observed[counter]
                                local = make_job(family, level=level)
                                if counter is Counter.ARITHMETIC_CELLS:
                                    local = _with_limits(local, arithmetic_cells=used - delta)
                                source = open_streams(local)
                                local_counts = source.counters if phase == "build" else StageCounters(local)
                                if counter is not Counter.ARITHMETIC_CELLS:
                                    local_counts.add(counter, limit - used + delta)
                                expected = (self.assertRaisesRegex(InvalidRules, f"{counter.value} bound")
                                            if delta > 0 else nullcontext())
                                with expected:
                                    local_state, _ = _build(local, source)
                                    if phase == "check":
                                        self.assertEqual(check(local, answer, local_state, local_counts), Pass())
                                    self.assertEqual(local_counts.snapshot()[counter],
                                                     used if counter is Counter.ARITHMETIC_CELLS else limit + delta)
                                if delta > 0 and phase == "build":
                                    self.assertEqual(draw_counts(source), {})

    def test_family_reductions_at_remainder_limit_edges(self):
        for family, examples in _EXAMPLES.items():
            prompt, answer, _ = examples[1 if family == 15 else 2]
            job = make_job(family)
            fields = _fields(prompt)
            ids = witness_ids(answer, _decoder())
            # Both cases have at least one gcd taking exactly three remainders.
            for delta in (-1, 0, 1):
                with self.subTest(family=family, delta=delta):
                    expected = (self.assertRaisesRegex(InvalidRules, "gcd remainder bound")
                                if delta > 0 else nullcontext())
                    with patch.object(math, "_MAX_GCD_REMAINDERS", 3 - delta), expected:
                        self._replay(job, ids, F, fields=fields)
