"""Worked examples, independent witnesses, and resource limits for intervals."""

import os
from contextlib import nullcontext
from dataclasses import replace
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
    21: (
        ("236,0,0,0,0,0,0,0,0,0,0,1,2", "2,0,0", "1,0,0"),
        ("236,0,2,1,1,0,2,2,1,0,0,1,1", "1,1,0", "0,2,0"),
        ("236,0,1,2,1,2,0,2,0,1,2,1,2", "0,0,2", "0,1,1"),
    ),
    24: (
        ("260,5,1,2,3,1,2,3", "1,2,3,0,1,2,2", "1,2,3,0,1,2,0"),
        ("260,6,2,4,6,-1,-5,-1", "0,1,1,2,2,3,-5,0", "0,1,1,2,2,3,-5,2"),
        ("260,7,1,3,4,5,-2,1", "1,0,1,2,3,2,0,2,0", "1,0,1,2,3,2,1,2,0"),
    ),
}


@cache
def _decoder():
    path = os.environ.get("NACRE_TOKENIZER_JSON")
    return pinned_decoder(Path(path).read_bytes()) if path else ascii_decode


def _text(values):
    return ",".join(map(str, values))


def _extreme(family, p):
    if family == 21:
        return (p - 1,) * (p * p + p)
    # All p moves occupy distinct swapped slots in the unpicked suffix.
    return (10 * p, *range(p + 1, 2 * p + 1), *(-99,) * p)


def _source(job, fields):
    if job.key.family == 21:
        return PrescribedStreams(job, {0: fields})

    p = 3 + job.key.level
    permutation = list(range(1, 2 * p + 1))
    picks = [fields[0] - 1]
    for index, move in enumerate(fields[1:p + 1]):
        slot = permutation.index(move, index)
        permutation[index], permutation[slot] = permutation[slot], permutation[index]
        picks.append(slot - index)
    picks.extend(score + 99 - int(score > 0) for score in fields[p + 1:])
    return PrescribedStreams(job, {0: picks})


def _build(job, source):
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return state, tuple(prompt)


def _fields(job, state):
    if job.key.family == 21:
        return (*state.parents, *state.terminals)
    return (state.pile, *state.moves, *state.scores)


def _answer_fields(job, state):
    p = 3 + job.key.level
    if job.key.family == 21:
        # Enumerate derivations as individual roots, retaining duplicates.
        @cache
        def bracketings(word):
            if len(word) == 1:
                return word
            return tuple(state.parents[left * p + right]
                         for split in range(1, len(word))
                         for left in bracketings(word[:split])
                         for right in bracketings(word[split:]))

        roots = bracketings(state.terminals)
        return tuple(roots.count(root) for root in range(p))

    @cache
    def nimber(size):
        successors = {nimber(size - move) for move in state.moves if size >= move}
        return min(set(range(p + 1)) - successors)

    def play(row, first_players_turn):
        if not row:
            return 0
        if first_players_turn:
            return max(row[0] + play(row[1:], False), row[-1] + play(row[:-1], False))
        return min(play(row[1:], True) - row[0], play(row[:-1], True) - row[-1])

    row = state.scores
    left = row[0] + play(row[1:], False)
    right = row[-1] + play(row[:-1], False)
    return (*(nimber(size) for size in range(1, state.pile + 1)),
            max(left, right), 0 if left >= right else p - 1)


def witness(job, state):
    """Spell an answer constructed independently of the checker."""
    if state.context is not job.check_context:
        raise InvalidRules("generated witness state belongs to a different job")
    return witness_ids(_text(_answer_fields(job, state)), _decoder())


def _with_limits(job, *, check_only=False, **changes):
    limits = replace(job.reservations, **changes)
    if not check_only:
        object.__setattr__(job, "reservations", limits)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=limits))
    return job


class IntervalsTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 21, 24)

    def _replay(self, job, ids, value, *, fields=None, decode=None):
        builds, checks = BuildCounters(job), StageCounters(job)
        source = (patch.object(history, "open_streams", side_effect=lambda local: _source(local, fields))
                  if fields is not None else nullcontext())
        with source:
            result = history.replay(job, ids, decode=decode or _decoder(), build_counters=builds,
                                    check_counters=checks, claimed_value=value)
        self.assertEqual(result, HistoryResult(value, ids))
        return builds.snapshot(), checks.snapshot()

    def test_worked_examples_with_both_answer_stops(self):
        for family, examples in _EXAMPLES.items():
            for case, (prompt, answer, miss) in enumerate(examples, 1):
                with self.subTest(family=family, case=case):
                    job = make_job(family)
                    fields = tuple(map(int, prompt.split(",")[1:]))
                    state, ids = _build(job, _source(job, fields))
                    self.assertEqual(ids, (154822, 154824, 154827, *graphic_ids(prompt), 154828, 154841))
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
            if family == 21:
                self.assertEqual(values, (0,) * 9 + (4862,))
            else:
                self.assertEqual(values[:10], (0,) * 10)
                self.assertEqual(values[-2:], (0, 0))

            _, passed = self._replay(job, witness(job, state), F, fields=fields)
            for index, value in enumerate(values):
                with self.subTest(family=family, index=index):
                    # On the game tie the other exposed square is a legal
                    # first index, but loses the required tie-break.
                    changed = 9 if family == 24 and index == len(values) - 1 else value + 1
                    mutated = (*values[:index], changed, *values[index + 1:])
                    _, failed = self._replay(job, witness_ids(_text(mutated), _decoder()), 0, fields=fields)
                    for counter in (Counter.ARITHMETIC_CELLS, Counter.SCALAR_VISITS):
                        self.assertEqual(failed[counter], passed[counter])

        job = make_job(24, level=7)
        fields = (100, *range(1, 11), *(99, -99) * 5)
        state, _ = _build(job, _source(job, fields))
        values = _answer_fields(job, state)
        self.assertEqual(values[:11], (*range(1, 11), 0))
        self.assertEqual(values[-2:], (990, 0))
        self._replay(job, witness(job, state), F, fields=fields)

    def test_move_order_and_reused_swap_slot(self):
        job = make_job(24)
        fields = (7, 3, 1, 6, 5, -2, 1)
        state, prompt = _build(job, _source(job, fields))
        self.assertEqual(prompt, (154822, 154824, 154827,
                                  *graphic_ids("260,7,3,1,6,5,-2,1"), 154828, 154841))
        self._replay(job, witness(job, state), F, fields=fields)

    def test_last_component_at_both_history_caps(self):
        for family in _EXAMPLES:
            job = make_job(family, level=7)
            fields = _extreme(family, 10)
            state, _ = _build(job, _source(job, fields))
            values = _answer_fields(job, state)
            limits = job.reservations
            for delta in (0, 1):
                with self.subTest(family=family, delta=delta):
                    answer = witness_ids(_text((*values[:-1], values[-1] + delta)), _decoder())
                    thinking = (87,) * (limits.output_ids - len(answer))
                    size = limits.decoded_bytes - (len(answer) - 2)

                    def decode(ids, budget):
                        if ids[0] == 87:
                            self.assertEqual(tuple(ids), thinking)
                            self.assertEqual(budget, limits.decoded_bytes)
                            return "x" * size
                        return ascii_decode(ids, budget)

                    _, counts = self._replay(job, (*thinking, *answer), 0 if delta else F,
                                             fields=fields, decode=decode)
                    self.assertEqual(counts[Counter.OUTPUT_IDS], limits.output_ids)
                    self.assertEqual(counts[Counter.DECODED_BYTES], limits.decoded_bytes)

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
                    intervals = p * (p + 1) // 2
                    if family == 21:
                        words = p * p + p
                        populations = (p,) * words
                        opcode, input_bound, output_bound = 236, 8 + 2 * words, 5 * p + 1
                        family_bound = max(36, 9 * (p + 2) + 2, 8 + 21 * p)
                        cells = words + 3 * p + intervals * (p + 1) + 20
                        splits = p * (p * p - 1) // 6
                        visits = words + intervals * (p + 2) + 5 * p - 1 + splits * (1 + p + p * p)
                        self.assertTrue(all(0 <= root < p for root in fields))
                    else:
                        words = 2 * p + 1
                        populations = (10 * p, *range(2 * p, p, -1), *(198,) * p)
                        opcode, input_bound, output_bound = 260, 12 + 7 * p, 3 * state.pile + 8
                        family_bound = max(30 * p + 12, 8 * (2 * p + 1) + 2, 5 * p * p + 2)
                        cells = 4 * p + 3 * state.pile + 27
                        visits = intervals + 4 * p + 6 + state.pile * (2 * p + 6)
                        self.assertEqual(len(set(state.moves)), p)
                        self.assertTrue(all(1 <= move <= 2 * p for move in state.moves))
                        self.assertTrue(all(1 <= abs(score) <= 99 for score in state.scores))
                        self.assertTrue(1 <= state.pile <= 10 * p)

                    assert_pick_requests(self, requests, populations)
                    self.assertEqual(draw_counts(source), {0: words})
                    text = _text((opcode + level, *fields))
                    self.assertEqual(prompt, (154822, 154824, 154827, *graphic_ids(text), 154828, 154841))
                    limits = job.reservations
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes),
                                     (512 * factor, 128 * factor, 8192 * factor))
                    self.assertEqual((limits.build_work, limits.check_work), (134_217_728 * factor,) * 2)
                    built, checked = self._replay(job, witness(job, state), F)
                    common_bound = max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5)
                    self.assertEqual(built[Counter.INPUT_IDS], len(prompt))
                    self.assertLessEqual(len(prompt), min(input_bound, 128 + 4 * p * p, limits.input_ids))
                    self.assertEqual(checked[Counter.INPUT_IDS], len(prompt))
                    self.assertLessEqual(checked[Counter.OUTPUT_IDS],
                                         min(output_bound, family_bound, common_bound, limits.output_ids))
                    self.assertEqual(checked[Counter.DECODED_BYTES], checked[Counter.OUTPUT_IDS] - 2)
                    self.assertLessEqual(checked[Counter.DECODED_BYTES], limits.decoded_bytes)
                    self.assertEqual(checked[Counter.TURNS], 1)
                    self.assertEqual(built[Counter.WORDS], words)
                    self.assertEqual(checked[Counter.WORDS], 0)
                    self.assertLessEqual(built[Counter.SWAP_ENTRIES], 0 if family == 21 else 2 * p)
                    self.assertEqual(checked[Counter.SWAP_ENTRIES], 0)
                    self.assertLessEqual(built[Counter.ARITHMETIC_CELLS], min(2 * words + 12, limits.arithmetic_cells))
                    self.assertLessEqual(built[Counter.SCALAR_VISITS], min(words if family == 21 else 4 * p + 1, limits.scalar_visits))
                    self.assertLessEqual(checked[Counter.ARITHMETIC_CELLS], min(cells, limits.arithmetic_cells))
                    self.assertLessEqual(checked[Counter.SCALAR_VISITS], min(visits, limits.scalar_visits))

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

    def test_invalid_integer_syntax_and_scanner_reservation(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                state, _ = _build(job, open_streams(job))
                values = _answer_fields(job, state)
                text, rest = _text(values), _text(values[1:])
                malformed = (text + ",", text + " ", text + ",0", text.rsplit(",", 1)[0],
                             *(f"{bad},{rest}" for bad in
                               ("+1", "01", "-0", "9223372036854775808", "-9223372036854775809")))
                cells = len(_fields(job, state)) + len(values)
                for answer in malformed:
                    _, counts = self._replay(job, witness_ids(answer, _decoder()), 0)
                    self.assertEqual(counts[Counter.ARITHMETIC_CELLS], cells)
                    self.assertEqual(counts[Counter.SCALAR_VISITS], len(values))
                    self.assertEqual(counts[Counter.DECODED_BYTES], len(answer))

                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        local = _with_limits(make_job(family, level=level), check_only=True,
                                             arithmetic_cells=cells + delta)
                        local_state, _ = _build(local, open_streams(local))
                        counts = StageCounters(local)
                        turn = Answer(text + ",")
                        if delta < 0:
                            with self.assertRaisesRegex(InvalidRules, "arithmetic_cells bound"):
                                check(local, turn, local_state, counts)
                        else:
                            self.assertEqual(check(local, turn, local_state, counts), Fail())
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
                        result = history.run(job, greedy=lambda _: next(tokens), decode=ascii_decode,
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
                        tight = _with_limits(make_job(family, level=level), input_ids=len(prompt) + delta)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                sink.write((0,) * target)
                            self.assertEqual(emitted, [])
                        else:
                            sink.write((0,) * target)
                            sink.finish()
                            self.assertEqual(len(emitted), target)
                        if delta < 0:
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
                            kwargs = dict(available_build_work=needed, available_check_work=needed)
                            kwargs[f"available_{stage}_work"] += delta
                            expected = (self.assertRaisesRegex(InvalidRules, f"available {stage} work")
                                        if delta < 0 else nullcontext())
                            with expected:
                                job = Job(schedule, SEED, schedule.bands[-1].first, settings=settings(), **kwargs)
                                self.assertEqual((job.reservations.build_work, job.reservations.check_work),
                                                 (needed, needed))

    def test_word_visit_cell_and_swap_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level in range(len(FACTORS)):
                job = make_job(family, level=level)
                fields = _extreme(family, 3 + level)
                state, _ = _build(job, _source(job, fields))
                ids = witness(job, state)
                turn = Answer(_text(_answer_fields(job, state)))
                build, verify = self._replay(job, ids, F, fields=fields)
                for phase, observed, counters in (
                    ("build", build, (Counter.WORDS, Counter.SCALAR_VISITS,
                                      Counter.ARITHMETIC_CELLS, Counter.SWAP_ENTRIES)),
                    ("check", verify, (Counter.SCALAR_VISITS, Counter.ARITHMETIC_CELLS)),
                ):
                    for counter in counters:
                        if counter is Counter.SWAP_ENTRIES and family == 21:
                            self.assertEqual(observed[counter], 0)
                            continue
                        for delta in (-1, 0, 1):
                            with self.subTest(family=family, level=level, phase=phase, counter=counter, delta=delta):
                                local = make_job(family, level=level)
                                used = observed[counter]
                                cumulative = counter in (Counter.WORDS, Counter.SCALAR_VISITS)
                                if not cumulative:
                                    _with_limits(local, check_only=phase == "check", **{counter.value: used - delta})
                                source = _source(local, fields)
                                counts = source.counters if phase == "build" else StageCounters(local)
                                limit = getattr(counts.job.reservations, counter.value)
                                if cumulative:
                                    counts.add(counter, limit - used + delta)
                                expected = (self.assertRaisesRegex(InvalidRules, f"{counter.value} bound")
                                            if delta > 0 else nullcontext())
                                with expected:
                                    local_state, _ = _build(local, source)
                                    if phase == "check":
                                        self.assertEqual(check(local, turn, local_state, counts), Pass())
                                    self.assertEqual(counts.snapshot()[counter], limit + delta)
                                if delta > 0 and phase == "build" and counter != Counter.SWAP_ENTRIES:
                                    self.assertEqual(draw_counts(source), {})

    def test_pile_and_interval_shape_edges(self):
        for level in range(len(FACTORS)):
            p = 3 + level
            for family in _EXAMPLES:
                job = make_job(family, level=level)
                state, _ = _build(job, _source(job, _extreme(family, p)))
                names = ("parents", "terminals") if family == 21 else ("moves", "scores")
                turn = Answer(_text(_answer_fields(job, state)))
                for name in names:
                    values = getattr(state, name)
                    for delta, changed in ((-1, values[:-1]), (0, values), (1, (*values, values[-1]))):
                        with self.subTest(family=family, level=level, name=name, delta=delta):
                            other = replace(state, **{name: changed})
                            if delta:
                                with self.assertRaisesRegex(InvalidRules, "field count"):
                                    check(job, turn, other, StageCounters(job))
                            else:
                                self.assertEqual(check(job, turn, other, StageCounters(job)), Pass())

            job = make_job(24, level=level)
            for delta in (-1, 0):
                fields = (10 * p + delta, *_extreme(24, p)[1:])
                state, _ = _build(job, _source(job, fields))
                self._replay(job, witness(job, state), F, fields=fields)
            with self.assertRaisesRegex(InvalidRules, "game field count"):
                check(job, Answer("0"), replace(state, pile=10 * p + 1), StageCounters(job))
