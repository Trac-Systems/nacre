"""Independent witnesses, worked examples and bounds for IDs 25 and 29."""

import os
from bisect import bisect_right
from contextlib import nullcontext
from dataclasses import replace
from functools import cache
from itertools import combinations
from math import comb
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
    25: (
        ("268,1,1,1,1,1,1,3", "1,6,15,20,0,0,0", "1,1,1,1,0,0,0"),
        ("268,1,2,3,4,5,6,5", "1,5,4,0,0,0,0", "1,5,3,0,0,0,0"),
        ("268,6,6,6,6,6,6,36", "1,6,15,20,15,6,1", "1,6,15,20,15,6,0"),
    ),
    29: (
        ("300,5,9,7,4,6,8,0,1,2,1,2,0,2,0,1", "2,6,3,3,3", "3,3,3,3,3"),
        ("300,5,5,5,5,5,5,0,1,2,0,1,2,0,1,2", "3,0,6,3,0", "0,0,6,3,0"),
        ("300,1,3,2,5,6,4,2,1,0,2,0,1,1,0,2", "0,0,2,3,4", "0,0,4,3,2"),
    ),
}


@cache
def _decoder():
    path = os.environ.get("NACRE_TOKENIZER_JSON")
    return pinned_decoder(Path(path).read_bytes()) if path else ascii_decode


def _text(values):
    return ",".join(map(str, values))


def _frame(payload):
    return (154822, 154824, 154827, *graphic_ids(payload), 154828, 154841)


def _source(job, fields):
    if job.key.family == 25:
        return PrescribedStreams(job, {0: (field - 1 for field in fields)})

    p = 3 + job.key.level
    picks = [price - 1 for price in fields[:2 * p]]
    for start in range(2 * p, len(fields), p):
        suffix = list(range(p))
        for candidate in fields[start:start + p]:
            slot = suffix.index(candidate)
            picks.append(slot)
            suffix[0], suffix[slot] = suffix[slot], suffix[0]
            del suffix[0]
    return PrescribedStreams(job, {0: picks})


def _build(job, source):
    output = []
    sink = InputSink(job, output.extend)
    state = generate(job, source, sink)
    sink.finish()
    return state, tuple(output)


def _fields(job, state):
    if job.key.family == 25:
        return (*state.weights, state.limit)
    return (*state.bids, *state.asks, *(candidate for ballot in state.ballots for candidate in ballot))


def _half_sums(weights):
    return [sorted(map(sum, combinations(weights, size))) for size in range(len(weights) + 1)]


def _answer_fields(job, state):
    p = 3 + job.key.level
    if job.key.family == 25:
        # Enumerate each half by position, then count compatible pairs by
        # binary search. This witness uses no weight-indexed DP.
        left = _half_sums(state.weights[:p])
        right = _half_sums(state.weights[p:])
        totals = [0] * (2 * p + 1)
        for i, left_sums in enumerate(left):
            for j, right_sums in enumerate(right):
                totals[i + j] += sum(bisect_right(right_sums, state.limit - weight) for weight in left_sums)
        return tuple(totals)

    bids, asks = sorted(state.bids, reverse=True), sorted(state.asks)
    surplus, trades = max((sum(bids[:length]) - sum(asks[:length]), length) for length in range(p + 1))
    totals = (sum(p - 1 - ballot.index(candidate) for ballot in state.ballots) for candidate in range(p))
    return (trades, surplus, *totals)


def witness(job, state):
    """Spell an answer computed independently from the generated fields."""
    if state.context is not job.check_context:
        raise InvalidRules("generated witness state belongs to a different job")
    return witness_ids(_text(_answer_fields(job, state)), _decoder())


def _extreme(family, p):
    if family == 25:
        return (*(2 * p,) * (2 * p), 4 * p * p)
    # Opposite halves swap in succession, filling the live suffix table.
    # Ascending bids and descending asks exercise the longest insertions.
    half = p // 2
    ballot = (*range(half, 2 * half), *range(half), *range(2 * half, p))
    return (*range(99 - p + 1, 100), *range(p, 0, -1), *ballot * p)


def _wide(family, p):
    if family == 25:
        return (*(4 * p,) * (2 * p), 4 * p * p)
    ballots = ((candidate + voter) % p for voter in range(p) for candidate in range(p))
    return (*(99,) * p, *(10,) * p, *ballots)


def _with_limits(job, *, check_only=False, **changes):
    reservations = replace(job.reservations, **changes)
    if not check_only:
        object.__setattr__(job, "reservations", reservations)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=reservations))
    return job


class DiscreteTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 25, 29)

    def _replay(self, job, ids, value, *, fields=None, decode=None):
        builds, checks = BuildCounters(job), StageCounters(job)
        prescribed = (patch.object(history, "open_streams", side_effect=lambda local: _source(local, fields))
                      if fields is not None else nullcontext())
        with prescribed:
            result = history.replay(job, ids, decode=decode or _decoder(),
                                    build_counters=builds, check_counters=checks, claimed_value=value)
        self.assertEqual(result, HistoryResult(value, ids))
        return builds.snapshot(), checks.snapshot()

    def test_worked_examples_with_both_answer_stops(self):
        for family, examples in _EXAMPLES.items():
            for case, (payload, answer, miss) in enumerate(examples, 1):
                with self.subTest(family=family, case=case):
                    job = make_job(family)
                    fields = tuple(map(int, payload.split(",")[1:]))
                    state, prompt = _build(job, _source(job, fields))
                    self.assertEqual(prompt, _frame(payload))
                    self.assertEqual(witness(job, state), witness_ids(answer, _decoder()))
                    for stop in (154820, 154827):
                        self._replay(job, witness_ids(answer, _decoder(), stop=stop), F, fields=fields)
                        self._replay(job, witness_ids(miss, _decoder(), stop=stop), 0, fields=fields)

    def test_extreme_inputs_and_each_single_field_mutation(self):
        for family in _EXAMPLES:
            job = make_job(family, level=7)
            fields = _extreme(family, 10)
            state, _ = _build(job, _source(job, fields))
            values = _answer_fields(job, state)
            if family == 25:
                self.assertEqual(values, tuple(comb(20, size) for size in range(21)))
                self.assertEqual(sum(values), 2**20)
            else:
                self.assertEqual(values, (10, 890, 40, 30, 20, 10, 0, 90, 80, 70, 60, 50))
            _, accepted = self._replay(job, witness(job, state), F, fields=fields)
            for index in range(len(values)):
                with self.subTest(family=family, index=index):
                    changed = (*values[:index], values[index] + 1, *values[index + 1:])
                    _, rejected = self._replay(job, witness_ids(_text(changed), _decoder()), 0, fields=fields)
                    for counter in (Counter.ARITHMETIC_CELLS, Counter.SCALAR_VISITS):
                        self.assertEqual(rejected[counter], accepted[counter])

    def test_smallest_limit_largest_weights_and_market_extremes(self):
        p = 10
        identity = tuple(range(p))
        cyclic = tuple((candidate + voter) % p for voter in range(p) for candidate in range(p))
        subset_counts = (1, 20, *(0,) * 19)
        fixtures = (
            (25, (*(1,) * 20, 1), subset_counts),
            (25, (*(40,) * 20, 1), (1, *(0,) * 20)),
            (25, (*(40,) * 20, 400), tuple(comb(20, k) if k <= 10 else 0 for k in range(21))),
            (29, (*(99,) * p, *(1,) * p, *cyclic), (10, 980, *(45,) * p)),
            (29, (*(1,) * p, *(99,) * p, *cyclic), (0, 0, *(45,) * p)),
            (29, (99, 50, *(1,) * 8, 1, 50, *(99,) * 8, *identity * p),
             (2, 98, *(p * rank for rank in reversed(range(p))))),
        )
        for case, (family, fields, values) in enumerate(fixtures):
            with self.subTest(family=family, case=case):
                job = make_job(family, level=7)
                state, prompt = _build(job, _source(job, fields))
                self.assertEqual(prompt, _frame(_text((275 if family == 25 else 307, *fields))))
                self.assertEqual(_answer_fields(job, state), values)
                self._replay(job, witness(job, state), F, fields=fields)

    def test_seeded_levels_match_draw_audit_and_size_tables(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    source = open_streams(job)
                    with record_picks() as requests:
                        state, prompt = _build(job, source)
                    fields = _fields(job, state)
                    if family == 25:
                        words = 2 * p + 1
                        populations = (*(4 * p,) * (2 * p), 4 * p * p)
                        opcode, input_bound = 268, 9 + 6 * p + len(str(4 * p * p))
                        output_bound = sum(len(str(comb(2 * p, k))) for k in range(words)) + words + 1
                        family_bound = max(30 * p + 12, 8 * (2 * p + 1) + 2, 5 * p * p + 2)
                        self.assertTrue(all(1 <= weight <= 4 * p for weight in fields[:-1]))
                        self.assertTrue(1 <= fields[-1] <= 4 * p * p)
                        swaps = 0
                        arity = words
                        stride = 4 * p * p + 1
                        cells = arity * stride
                        check_cells = words + 42 + 2 * cells + 1
                        check_visits = (2 * p + 1) * cells + 2 * arity
                    else:
                        words = 2 * p + p * p
                        populations = (99,) * (2 * p) + tuple(range(p, 0, -1)) * p
                        opcode, input_bound = 300, 8 + 6 * p + 2 * p * p
                        output_bound = len(str(p)) + len(str(98 * p)) + 2 * p + p + 3
                        family_bound = max(44, 20 * p + 18)
                        self.assertTrue(all(1 <= price <= 99 for price in fields[:2 * p]))
                        for ballot in state.ballots:
                            self.assertEqual(sorted(ballot), list(range(p)))
                        swaps = p
                        arity = p + 2
                        check_cells = words + 44
                        check_visits = 2 * arity + p * (p - 1) + p + 1 + p * p

                    assert_pick_requests(self, requests, populations)
                    self.assertEqual(draw_counts(source), {0: words})
                    self.assertEqual(prompt, _frame(_text((opcode + level, *fields))))
                    limits = job.reservations
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes),
                                     (512 * factor, 128 * factor, 8192 * factor))
                    self.assertEqual((limits.build_work, limits.check_work), (134_217_728 * factor,) * 2)
                    common_bound = max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5)
                    for source_fields in (None, _extreme(family, p), _wide(family, p)):
                        if source_fields is None:
                            local_state, frame = state, prompt
                        else:
                            prescribed = _source(job, source_fields)
                            with record_picks() as requests:
                                local_state, frame = _build(job, prescribed)
                            assert_pick_requests(self, requests, populations)
                            self.assertEqual(draw_counts(prescribed), {0: words})
                            self.assertEqual(frame, _frame(_text((opcode + level, *source_fields))))
                        answer = witness(job, local_state)
                        built, verified = self._replay(job, answer, F, fields=source_fields)
                        self.assertEqual(built[Counter.INPUT_IDS], len(frame))
                        self.assertEqual(verified[Counter.INPUT_IDS], len(frame))
                        self.assertLessEqual(len(frame), min(input_bound, 128 + 4 * p * p, limits.input_ids))
                        self.assertEqual(verified[Counter.OUTPUT_IDS], len(answer))
                        self.assertLessEqual(len(answer), min(output_bound, family_bound, common_bound,
                                                             limits.output_ids))
                        self.assertEqual(verified[Counter.DECODED_BYTES], len(answer) - 2)
                        self.assertLessEqual(len(answer) - 2, limits.decoded_bytes)
                        self.assertEqual(verified[Counter.TURNS], 1)
                        self.assertEqual(built[Counter.WORDS], words)
                        self.assertLessEqual(built[Counter.WORDS], limits.words)
                        self.assertLessEqual(built[Counter.SWAP_ENTRIES], min(swaps, limits.swap_entries))
                        self.assertEqual(verified[Counter.WORDS], 0)
                        self.assertEqual(verified[Counter.SWAP_ENTRIES], 0)
                        self.assertLessEqual(built[Counter.ARITHMETIC_CELLS],
                                             min(words, limits.arithmetic_cells))
                        self.assertLessEqual(built[Counter.SCALAR_VISITS], min(words, limits.scalar_visits))
                        self.assertLessEqual(verified[Counter.ARITHMETIC_CELLS],
                                             min(check_cells, limits.arithmetic_cells))
                        self.assertLessEqual(verified[Counter.SCALAR_VISITS],
                                             min(check_visits, limits.scalar_visits))

    def test_state_identity_and_fresh_builds(self):
        for family in _EXAMPLES:
            with self.subTest(family=family):
                job, other = make_job(family), make_job(family)
                source = open_streams(job)
                state, prompt = _build(job, source)
                self.assertIs(state.context, job.check_context)
                self.assertFalse(hasattr(state.context.key, "seed"))
                self.assertEqual(job.check_context, other.check_context)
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

    def test_invalid_syntax_and_scanner_reservation(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    state, _ = _build(job, open_streams(job))
                    values = _answer_fields(job, state)
                    text, rest = _text(values), _text(values[1:])
                    invalid = (text + ",", text + " ", text + ",0", text.rsplit(",", 1)[0],
                               *(f"{bad},{rest}" for bad in
                                 ("+1", "01", "-0", "9223372036854775808", "-9223372036854775809")))
                    cells = len(_fields(job, state)) + 21
                    for answer in invalid:
                        _, counts = self._replay(job, witness_ids(answer, _decoder()), 0)
                        self.assertEqual(counts[Counter.ARITHMETIC_CELLS], cells)
                        self.assertEqual(counts[Counter.SCALAR_VISITS], len(values))
                        self.assertEqual(counts[Counter.DECODED_BYTES], len(answer))

                    for counter, used in (("arithmetic_cells", cells), ("scalar_visits", len(values))):
                        for delta in (-1, 0, 1):
                            local = _with_limits(make_job(family, level=level), check_only=True,
                                                 **{counter: used + delta})
                            local_state, _ = _build(local, open_streams(local))
                            counts = StageCounters(local)
                            if delta == -1:
                                with self.assertRaisesRegex(InvalidRules, f"{counter} bound"):
                                    check(local, Answer(text + ","), local_state, counts)
                            else:
                                self.assertEqual(check(local, Answer(text + ","), local_state, counts), Fail())
                                self.assertEqual(counts.snapshot()[Counter.ARITHMETIC_CELLS], cells)
                                self.assertEqual(counts.snapshot()[Counter.SCALAR_VISITS], len(values))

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
                        tokens, counts = iter(ids), StageCounters(job)
                        value = 0 if delta > 0 else F
                        result = history.run(job, greedy=lambda _: next(tokens), decode=ascii_decode,
                                             check_counters=counts)
                        self.assertEqual(result, HistoryResult(value, ids[:limit]))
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
                    size = limit + delta - (len(answer) - 2)
                    for enforce in (True, False):
                        with self.subTest(family=family, level=level, delta=delta, enforce=enforce):
                            budgets = []

                            def decode(ids, budget):
                                budgets.append(budget)
                                if tuple(ids) == (87,):
                                    if size > budget:
                                        raise ValueError("fixture thinking budget")
                                    return "x" * size
                                return ascii_decode(ids, budget if enforce else len(ids))

                            _, counts = self._replay(job, (87, *answer), 0 if delta > 0 else F, decode=decode)
                            self.assertEqual(budgets, [limit, limit - size])
                            self.assertEqual(counts[Counter.DECODED_BYTES], size if delta > 0 else limit + delta)

    def test_last_component_at_both_history_caps(self):
        for family in _EXAMPLES:
            job = make_job(family, level=7)
            fields = _extreme(family, 10)
            state, _ = _build(job, _source(job, fields))
            values = _answer_fields(job, state)
            limits = job.reservations
            for delta in (0, 1):
                with self.subTest(family=family, delta=delta):
                    ids = witness_ids(_text((*values[:-1], values[-1] + delta)), _decoder())
                    thinking = (87,) * (limits.output_ids - len(ids))
                    size = limits.decoded_bytes - (len(ids) - 2)

                    def decode(span, budget):
                        if span[0] == 87:
                            self.assertEqual(tuple(span), thinking)
                            self.assertEqual(budget, limits.decoded_bytes)
                            return "x" * size
                        return ascii_decode(span, budget)

                    _, counts = self._replay(job, (*thinking, *ids), 0 if delta else F,
                                             fields=fields, decode=decode)
                    self.assertEqual(counts[Counter.OUTPUT_IDS], limits.output_ids)
                    self.assertEqual(counts[Counter.DECODED_BYTES], limits.decoded_bytes)

    def test_input_id_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(FACTORS):
                job = make_job(family, level=level)
                state, prompt = _build(job, open_streams(job))
                answer = witness(job, state)
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        target = 512 * factor + delta
                        emitted = []
                        sink = InputSink(job, emitted.extend)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                sink.write((0,) * target)
                            self.assertFalse(emitted)
                        else:
                            sink.write((0,) * target)
                            sink.finish()
                            self.assertEqual(len(emitted), target)

                        tight = _with_limits(make_job(family, level=level), input_ids=len(prompt) + delta)
                        if delta == -1:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                history.run(tight, greedy=lambda _: self.fail("Greedy called on excess input"),
                                            decode=_decoder(), check_counters=StageCounters(tight))
                        else:
                            built, _ = self._replay(tight, answer, F)
                            self.assertEqual(built[Counter.INPUT_IDS], len(prompt))

                short = _with_limits(make_job(family, level=level), input_ids=7 + 2 * len(_fields(job, state)))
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
                            available = dict(available_build_work=needed, available_check_work=needed)
                            available[f"available_{stage}_work"] += delta
                            expected = (self.assertRaisesRegex(InvalidRules, f"available {stage} work")
                                        if delta < 0 else nullcontext())
                            with expected:
                                job = Job(schedule, SEED, schedule.bands[-1].first, settings=settings(),
                                          **available)
                                self.assertEqual((job.reservations.build_work, job.reservations.check_work),
                                                 (needed, needed))

    def test_word_swap_cell_and_visit_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                fields = _extreme(family, 3 + level)
                state, _ = _build(job, _source(job, fields))
                turn = Answer(_text(_answer_fields(job, state)))
                built, verified = self._replay(job, witness(job, state), F, fields=fields)
                build_metrics = [Counter.WORDS, Counter.ARITHMETIC_CELLS, Counter.SCALAR_VISITS]
                if family == 29:
                    build_metrics.append(Counter.SWAP_ENTRIES)
                    self.assertEqual(built[Counter.SWAP_ENTRIES], 2 * ((3 + level) // 2))
                else:
                    self.assertEqual(built[Counter.SWAP_ENTRIES], 0)
                for building, observed, metrics in (
                    (True, built, build_metrics),
                    (False, verified, (Counter.ARITHMETIC_CELLS, Counter.SCALAR_VISITS)),
                ):
                    for metric in metrics:
                        for delta in (-1, 0, 1):
                            with self.subTest(family=family, level=level, build=building,
                                              metric=metric.value, delta=delta):
                                used = observed[metric]
                                cumulative = metric in (Counter.WORDS, Counter.SCALAR_VISITS)
                                local = make_job(family, level=level)
                                if not cumulative:
                                    local = _with_limits(local, check_only=not building,
                                                         **{metric.value: used - delta})
                                source = _source(local, fields)
                                counts = source.counters if building else StageCounters(local)
                                limit = getattr(counts.job.reservations, metric.value)
                                if cumulative:
                                    # Inject usage without advancing the draw source or running extra loops.
                                    counts.add(metric, limit - used + delta)
                                expected = (self.assertRaisesRegex(InvalidRules, f"{metric.value} bound")
                                            if delta > 0 else nullcontext())
                                with expected:
                                    local_state, _ = _build(local, source)
                                    if not building:
                                        self.assertEqual(check(local, turn, local_state, counts), Pass())
                                    self.assertEqual(counts.snapshot()[metric], limit + delta)
                                if building and delta > 0 and metric != Counter.SWAP_ENTRIES:
                                    self.assertEqual(draw_counts(source), {})

    def test_subset_dimension_and_weight_edges_in_every_band(self):
        for level in range(len(FACTORS)):
            job = make_job(25, level=level)
            p = 3 + level
            state, _ = _build(job, _source(job, _extreme(25, p)))
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    for changed in (replace(state, limit=4 * p * p + delta),
                                    replace(state, weights=(4 * p + delta,) * (2 * p))):
                        turn = Answer(_text(_answer_fields(job, changed)))
                        if delta > 0:
                            with self.assertRaises(InvalidRules):
                                check(job, turn, changed, StageCounters(job))
                        else:
                            self.assertEqual(check(job, turn, changed, StageCounters(job)), Pass())
            turn = Answer(_text(_answer_fields(job, state)))
            for changed in (replace(state, limit=0), replace(state, weights=(0, *state.weights[1:])),
                            replace(state, weights=state.weights[:-1]), replace(state, weights=(*state.weights, 1))):
                with self.assertRaises(InvalidRules):
                    check(job, turn, changed, StageCounters(job))

    def test_market_dimensions_and_candidate_indices_in_every_band(self):
        for level in range(len(FACTORS)):
            job = make_job(29, level=level)
            p = 3 + level
            state, _ = _build(job, _source(job, _extreme(29, p)))
            turn = Answer(_text(_answer_fields(job, state)))
            first, *rest = state.ballots
            invalid = (replace(state, bids=state.bids[:-1]), replace(state, asks=(*state.asks, 1)),
                       replace(state, bids=(100, *state.bids[1:])), replace(state, asks=(0, *state.asks[1:])),
                       replace(state, ballots=tuple(rest)), replace(state, ballots=(*state.ballots, first)))
            ballots = (first[:-1], (*first, 0), (*first[:-1], p), (*first[:-1], -1), (*first[:-1], first[0]))
            for changed in (*invalid, *(replace(state, ballots=(ballot, *rest)) for ballot in ballots)):
                with self.subTest(level=level):
                    with self.assertRaises(InvalidRules):
                        check(job, turn, changed, StageCounters(job))
