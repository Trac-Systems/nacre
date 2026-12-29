"""Worked examples, independent witnesses, and resource limits for balances."""

import os
from contextlib import nullcontext
from dataclasses import replace
from fractions import Fraction
from functools import cache
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..outcome import FACTORS, Family
from ..scorer import F
from . import check, generate, history
from .api import (Answer, BuildCounters, Counter, Fail, HistoryResult, InputSink, InvalidCommitment,
                  InvalidRules, Job, Pass, StageCounters)
from .stream import open_streams
from .test_api import SEED, make_job, schedule_for, settings
from .test_history import ascii_decode, graphic_ids
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


_EXAMPLES = {
    19: (
        ("220,100,500,40,40,40", "116,0,9,109", "116,0,9,120"),
        ("220,10,500,20,1,1", "10,0,0,10", "11,0,1,11"),
        ("220,30,500,1,1,1", "36,33,6,3", "35,32,5,3"),
    ),
    20: (
        ("228,0,1,10,1,2,3,2,0,4,0,2,5,1,0,2,2,1,1", "9,-6,-3,9,9", "9,-3,-6,9,9"),
        ("228,0,1,4,1,0,4,1,2,5,2,1,5,0,2,6,2,0,6", "0,0,0,0,0", "0,0,0,15,15"),
        ("228,2,0,99999,2,0,99999,2,0,99999,2,1,1,2,1,1,1,0,3",
         "-300000,1,299999,300000,300000", "-300000,1,299999,299999,299999"),
    ),
}
_EXTREMES = {
    19: (
        (1_000_000, 500, *(1,) * 10),
        (1_000_000, 500, *(100_000,) * 10),
        (40, 500, 42, *(100_000,) * 9),
    ),
    20: (
        (9, 0, 99_999) * 20,
        (9, 0, 99_999, 0, 9, 99_999) * 10,
    ),
}


@cache
def _decoder():
    path = os.environ.get("NACRE_TOKENIZER_JSON")
    return pinned_decoder(Path(path).read_bytes()) if path else ascii_decode


def _text(values):
    return ",".join(map(str, values))


def _postings(fields):
    return tuple(zip(fields[::3], fields[1::3], fields[2::3], strict=True))


def _source(job, fields):
    if job.key.family == 19:
        picks = tuple(value - 1 for value in fields)
    else:
        p = 3 + job.key.level
        picks = tuple(value for debit, credit, amount in _postings(fields)
                      for value in (debit, (credit - debit) % p - 1, amount - 1))
    return PrescribedStreams(job, {0: picks})


def _build(job, source):
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return state, tuple(prompt)


def _answer_fields(job, fields):
    if job.key.family == 19:
        principal, rate, *payments = fields
        ratio = Fraction(rate, 10_000)
        unpaid = principal
        balance = principal
        interest = []
        for payment in payments:
            unpaid = round(unpaid * ratio) + unpaid
            interest.append(round(balance * ratio))
            balance = max(0, balance + interest[-1] - payment)
        # Principal plus accrued interest is either paid or still owed.
        accrued = sum(interest)
        return unpaid, balance, accrued, principal + accrued - balance

    postings = _postings(fields)
    balances = tuple(sum(amount for debit, _, amount in postings if debit == account)
                     - sum(amount for _, credit, amount in postings if credit == account)
                     for account in range(3 + job.key.level))
    return (*balances, sum(max(0, balance) for balance in balances),
            sum(max(0, -balance) for balance in balances))


def witness(job, state):
    """Spell a successful answer computed independently from the drawn fields."""
    if state.context is not job.check_context:
        raise InvalidRules("generated witness state belongs to a different job")
    return witness_ids(_text(_answer_fields(job, state.fields)), _decoder())


def _with_limits(job, *, check_only=False, **changes):
    limits = replace(job.reservations, **changes)
    if not check_only:
        object.__setattr__(job, "reservations", limits)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=limits))
    return job


class BalancesTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 19, 20)

    def _replay(self, job, ids, value, *, fields=None, decode=None):
        builds, checks = BuildCounters(job), StageCounters(job)
        source = (patch.object(history, "open_streams", side_effect=lambda local: _source(local, fields))
                  if fields is not None else nullcontext())
        with source:
            result = history.replay(job, ids, decode=decode or _decoder(), build_counters=builds,
                                    check_counters=checks, claimed_value=value)
        self.assertEqual(result, HistoryResult(value, ids))
        return builds.snapshot(), checks.snapshot()

    def _assert_sizes(self, job, built, checked):
        limits = job.reservations
        p = 3 + job.key.level
        input_bound = 20 + 7 * p if job.key.family == 19 else 8 + 20 * p
        output_bound = 32 if job.key.family == 19 else 9 * p + 17
        self.assertLessEqual(built[Counter.INPUT_IDS], min(input_bound, 128 + 4 * p * p, limits.input_ids))
        common_output = max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5)
        family_output = max(36, 9 * (p + 2) + 2, 8 + 21 * p)
        self.assertLessEqual(checked[Counter.OUTPUT_IDS],
                             min(output_bound, common_output, family_output, limits.output_ids))
        self.assertEqual(checked[Counter.DECODED_BYTES], checked[Counter.OUTPUT_IDS] - 2)
        self.assertLessEqual(checked[Counter.DECODED_BYTES], limits.decoded_bytes)
        self.assertEqual(checked[Counter.INPUT_IDS], built[Counter.INPUT_IDS])
        self.assertEqual(checked[Counter.WORDS], 0)
        self.assertEqual(checked[Counter.TURNS], 1)
        for counts in (built, checked):
            self.assertEqual(counts[Counter.SWAP_ENTRIES], 0)
            self.assertLessEqual(counts[Counter.ARITHMETIC_CELLS], limits.arithmetic_cells)
            self.assertLessEqual(counts[Counter.SCALAR_VISITS], limits.scalar_visits)

    def test_worked_examples_with_both_answer_stops(self):
        for family, examples in _EXAMPLES.items():
            for example, (prompt, answer, miss) in enumerate(examples, 1):
                with self.subTest(family=family, example=example):
                    job = make_job(family)
                    fields = tuple(map(int, prompt.split(",")[1:]))
                    state, ids = _build(job, _source(job, fields))
                    self.assertEqual(ids, (154822, 154824, 154827, *graphic_ids(prompt), 154828, 154841))
                    self.assertEqual(witness(job, state), witness_ids(answer, _decoder()))
                    for stop in (154820, 154827):
                        self._replay(job, witness_ids(answer, _decoder(), stop=stop), F, fields=fields)
                        self._replay(job, witness_ids(miss, _decoder(), stop=stop), 0, fields=fields)

    def test_extreme_inputs_and_each_single_field_mutation(self):
        for family, cases in _EXTREMES.items():
            for case, fields in enumerate(cases):
                job = make_job(family, level=7)
                state, _ = _build(job, _source(job, fields))
                built, checked = self._replay(job, witness(job, state), F, fields=fields)
                self._assert_sizes(job, built, checked)
                values = _answer_fields(job, fields)
                for index, value in enumerate(values):
                    with self.subTest(family=family, case=case, index=index):
                        bad = (*values[:index], value + 1, *values[index + 1:])
                        ids = witness_ids(_text(bad), _decoder())
                        _, counts = self._replay(job, ids, 0, fields=fields)
                        self.assertEqual(counts[Counter.SCALAR_VISITS], checked[Counter.SCALAR_VISITS])
                        self.assertEqual(counts[Counter.ARITHMETIC_CELLS], checked[Counter.ARITHMETIC_CELLS])

    def test_last_component_failure_at_both_history_caps(self):
        for family, cases in _EXTREMES.items():
            job = make_job(family, level=7)
            fields = cases[0]
            values = _answer_fields(job, fields)
            limit = job.reservations
            for value, verdict in ((values[-1], F), (values[-1] + 1, 0)):
                with self.subTest(family=family, verdict=verdict):
                    answer = witness_ids(_text((*values[:-1], value)), _decoder())
                    thinking = (87,) * (limit.output_ids - len(answer))
                    thinking_bytes = limit.decoded_bytes - (len(answer) - 2)

                    def decode(ids, budget):
                        if ids[0] == 87:
                            self.assertEqual(len(ids), len(thinking))
                            self.assertLessEqual(thinking_bytes, budget)
                            return "x" * thinking_bytes
                        return ascii_decode(ids, budget)

                    _, counts = self._replay(job, (*thinking, *answer), verdict, fields=fields, decode=decode)
                    self.assertEqual(counts[Counter.OUTPUT_IDS], limit.output_ids)
                    self.assertEqual(counts[Counter.DECODED_BYTES], limit.decoded_bytes)
                    p = 3 + job.key.level
                    self.assertEqual(counts[Counter.SCALAR_VISITS], 2 * len(values) + (p + 4 if family == 19 else 3 * p + 2))

    def test_integer_syntax_and_trailing_separator_reservation(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                state, _ = _build(job, open_streams(job))
                values = _answer_fields(job, state.fields)
                answer = _text(values)
                rest = _text(values[1:])
                bad = (answer + ",", answer + " ", answer + ",0", answer.rsplit(",", 1)[0],
                       *(f"{prefix},{rest}" for prefix in
                         ("1,", "+1", "01", "-0", "9223372036854775808", "-9223372036854775809")))
                for case, text in enumerate(bad):
                    with self.subTest(family=family, level=level, case=case):
                        _, counts = self._replay(job, witness_ids(text, _decoder()), 0)
                        self.assertEqual(counts[Counter.ARITHMETIC_CELLS], len(state.fields) + 12)
                        self.assertEqual(counts[Counter.SCALAR_VISITS], len(values))
                        self.assertEqual(counts[Counter.DECODED_BYTES], len(text))

    def test_seeded_levels_match_draw_audit_and_size_tables(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(FACTORS):
                with self.subTest(family=family, level=level):
                    p = 3 + level
                    job = make_job(family, level=level)
                    source = open_streams(job)
                    with record_picks() as picks:
                        state, prompt = _build(job, source)
                    opcode = (220 if family == 19 else 228) + level
                    text = _text((opcode, *state.fields))
                    self.assertEqual(prompt, (154822, 154824, 154827, *graphic_ids(text), 154828, 154841))
                    if family == 19:
                        populations, words = (1_000_000, 500, *(100_000,) * p), p + 2
                    else:
                        populations, words = (p, p - 1, 99_999) * (2 * p), 6 * p
                        for debit, credit, amount in _postings(state.fields):
                            self.assertTrue(0 <= debit < p and 0 <= credit < p and debit != credit)
                            self.assertTrue(1 <= amount <= 99_999)
                    assert_pick_requests(self, picks, populations)
                    self.assertEqual(draw_counts(source), {0: words})
                    limits = job.reservations
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes),
                                     (512 * factor, 128 * factor, 8192 * factor))
                    self.assertEqual((limits.build_work, limits.check_work), (134_217_728 * factor,) * 2)
                    built, checked = self._replay(job, witness(job, state), F)
                    self.assertEqual(built[Counter.INPUT_IDS], len(prompt))
                    self.assertEqual(built[Counter.WORDS], words)
                    self._assert_sizes(job, built, checked)

    def test_state_identity_and_fresh_builds(self):
        for family in _EXAMPLES:
            with self.subTest(family=family):
                job, other = make_job(family), make_job(family)
                self.assertEqual(job.check_context, other.check_context)
                source = open_streams(job)
                state, prompt = _build(job, source)
                self.assertIs(state.context, job.check_context)
                counts = StageCounters(other)
                with self.assertRaisesRegex(InvalidRules, "state and counters"):
                    check(other, Answer(""), state, counts)
                self.assertFalse(any(counts.snapshot().values()))
                before = source.counters.snapshot()
                with self.assertRaisesRegex(InvalidRules, "fresh draw source"):
                    _build(job, source)
                self.assertEqual(source.counters.snapshot(), before)
                advanced = open_streams(job)
                advanced.pick(255, 1)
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
                        counts = StageCounters(job)
                        result = history.run(job, greedy=lambda _: next(tokens), decode=_decoder(),
                                             check_counters=counts)
                        self.assertEqual(result, HistoryResult(0 if delta > 0 else F, ids[:limit]))
                        self.assertEqual(counts.snapshot()[Counter.OUTPUT_IDS], min(limit, limit + delta))
                        self.assertEqual(next(tokens, None), 154820 if delta > 0 else None)

    def test_decoded_byte_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                state, _ = _build(job, open_streams(job))
                answer = witness(job, state)
                limit = job.reservations.decoded_bytes
                for delta in (-1, 0, 1):
                    thinking_size = limit + delta - (len(answer) - 2)
                    for enforce in (True, False):
                        with self.subTest(family=family, level=level, delta=delta, enforce=enforce):
                            budgets = []

                            def decode(ids, budget):
                                budgets.append(budget)
                                if tuple(ids) == (87,):
                                    if thinking_size > budget:
                                        raise ValueError("fixture thinking budget")
                                    return "x" * thinking_size
                                return ascii_decode(ids, budget if enforce else len(ids))

                            _, counts = self._replay(job, (87, *answer), 0 if delta > 0 else F, decode=decode)
                            self.assertEqual(budgets, [limit, limit - thinking_size])
                            self.assertEqual(counts[Counter.DECODED_BYTES],
                                             thinking_size if delta > 0 else limit + delta)

    def test_input_id_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                state, prompt = _build(job, open_streams(job))
                answer = witness(job, state)
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        target = job.reservations.input_ids + delta
                        emitted = []
                        sink = InputSink(job, emitted.extend)
                        expected = self.assertRaisesRegex(InvalidRules, "input ID bound") if delta > 0 else nullcontext()
                        with expected:
                            sink.write((0,) * target)
                            sink.finish()
                        self.assertEqual(len(emitted), 0 if delta > 0 else target)

                        tight = _with_limits(make_job(family, level=level), input_ids=len(prompt) + delta)
                        if delta < 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                history.run(tight, greedy=lambda _: self.fail("Greedy called on excess input"),
                                            decode=_decoder(), check_counters=StageCounters(tight))
                        else:
                            built, _ = self._replay(tight, answer, F)
                            self.assertEqual(built[Counter.INPUT_IDS], len(prompt))

                short = _with_limits(make_job(family, level=level), input_ids=7 + 2 * len(state.fields))
                source = open_streams(short)
                with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                    _build(short, source)
                self.assertEqual(draw_counts(source), {})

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
                p = 3 + level
                words, arity = (p + 2, 4) if family == 19 else (6 * p, p + 2)
                build_cells = words + (1 if family == 19 else 4)
                check_cells = words + 24 + (20 if family == 19 else 18)
                build_visits = words
                check_visits = 2 * arity + (p + 4 if family == 19 else 3 * p + 2)
                for phase, usage in (
                    ("build", {Counter.WORDS: words, Counter.ARITHMETIC_CELLS: build_cells,
                               Counter.SCALAR_VISITS: build_visits}),
                    ("check", {Counter.ARITHMETIC_CELLS: check_cells, Counter.SCALAR_VISITS: check_visits}),
                ):
                    for counter, used in usage.items():
                        for delta in (-1, 0, 1):
                            with self.subTest(family=family, level=level, phase=phase, counter=counter, delta=delta):
                                local = make_job(family, level=level)
                                limit = getattr(local.reservations, counter.value)
                                if counter is Counter.ARITHMETIC_CELLS:
                                    _with_limits(local, check_only=phase == "check", arithmetic_cells=used - delta)
                                source = open_streams(local)
                                counts = source.counters if phase == "build" else StageCounters(local)
                                if counter is not Counter.ARITHMETIC_CELLS:
                                    counts.add(counter, limit - used + delta)
                                expected = (self.assertRaisesRegex(InvalidRules, f"{counter.value} bound")
                                            if delta > 0 else nullcontext())
                                with expected:
                                    state, _ = _build(local, source)
                                    if phase == "check":
                                        answer = Answer(_text(_answer_fields(local, state.fields)))
                                        self.assertEqual(check(local, answer, state, counts), Pass())
                                    self.assertEqual(counts.snapshot()[counter],
                                                     used if counter is Counter.ARITHMETIC_CELLS else limit + delta)
                                if delta > 0 and phase == "build":
                                    self.assertEqual(draw_counts(source), {})

    def test_trailing_separator_cannot_bypass_parser_limits(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                state, _ = _build(job, open_streams(job))
                values = _answer_fields(job, state.fields)
                turn = Answer(_text(values) + ",")
                cells = len(state.fields) + 12
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        local = _with_limits(make_job(family, level=level), check_only=True,
                                             arithmetic_cells=cells + delta)
                        local_state, _ = _build(local, open_streams(local))
                        counts = StageCounters(local)
                        if delta < 0:
                            with self.assertRaisesRegex(InvalidRules, "arithmetic_cells bound"):
                                check(local, turn, local_state, counts)
                        else:
                            self.assertEqual(check(local, turn, local_state, counts), Fail())
                            self.assertEqual(counts.snapshot()[Counter.ARITHMETIC_CELLS], cells)
                            self.assertEqual(counts.snapshot()[Counter.SCALAR_VISITS], len(values))
