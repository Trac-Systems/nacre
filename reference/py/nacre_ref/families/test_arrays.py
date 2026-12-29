"""Independent witnesses, worked examples and resource bounds for IDs 26 and 27."""

import os
from contextlib import nullcontext
from dataclasses import replace
from functools import cache
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..outcome import Family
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


_FACTORS = (1, 2, 4, 8, 16, 32, 64, 126)
_EXAMPLES = {
    26: (
        ("276,1,0,1,0,2,1,1,3,4,4,5,6,6,2,7,8,0,9,5,10,10",
         "0,1,1,0,1,0,1,0,1", "0,1,0,0,1,0,1,0,1"),
        ("276,0,0,0,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10",
         "1,0,1,0,1,0,1,0,1", "1,0,1,0,1,0,1,0,0"),
        ("276,1,1,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1",
         "0,0,0,0,0,0,0,0,0", "1,0,0,0,0,0,0,0,0"),
    ),
    27: (
        ("284,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1",
         "4,6,4,6,9,6,4,6,4", "9,6,4,6,9,6,4,6,4"),
        ("284,1,2,3,4,5,6,7,8,9,2,1,1,1,1,1,1,1,1",
         "17,27,16,35,54,33,24,39,28", "12,27,16,35,54,33,24,39,28"),
        ("284,-9,-9,-9,-9,-9,-9,-9,-9,-9,3,3,3,3,3,3,3,3,3",
         "-108,-162,-108,-162,-243,-162,-108,-162,-108",
         "-108,-162,-108,-162,-242,-162,-108,-162,-108"),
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
    if fields is None:
        return open_streams(job)
    if job.key.family == 26:
        return PrescribedStreams(job, {0: fields})

    def signed_pick(value, bound):
        return value + bound - int(value > 0)

    size = (3 + job.key.level)**2
    picks = [signed_pick(value, 9) for value in fields[:size]]
    picks.extend(signed_pick(value, 3) for value in fields[size:])
    return PrescribedStreams(job, {0: picks})


def _build(job, source):
    output = []
    sink = InputSink(job, output.extend)
    state = generate(job, source, sink)
    sink.finish()
    return state, tuple(output)


def _answer_fields(job, state):
    p = 3 + job.key.level
    if job.key.family == 26:
        high_wires = {wire for wire, bit in enumerate(state.bits) if bit}
        for wire, pair in enumerate(state.gates, p):
            if not high_wires.issuperset(pair):
                high_wires.add(wire)
        return tuple(int(wire in high_wires) for wire in range(p, 4 * p))

    # Scatter each pixel's contributions into the output plane.
    totals = [0] * (p * p)
    for position, pixel in enumerate(state.image):
        y, x = divmod(position, p)
        for offset, tap in enumerate(state.kernel):
            dy, dx = divmod(offset, 3)
            out_y, out_x = y + dy - 1, x + dx - 1
            if 0 <= out_y < p and 0 <= out_x < p:
                totals[out_y * p + out_x] += pixel * tap
    return tuple(totals)


def witness(job, state):
    """Spell an answer computed independently from the generated fields."""
    if state.context is not job.check_context:
        raise InvalidRules("generated witness state belongs to a different job")
    return witness_ids(_text(_answer_fields(job, state)), _decoder())


def _extreme(family, p):
    if family == 26:
        return (*(0,) * p, *(j - 1 for j in range(p, 4 * p) for _ in range(2)))
    return (*(-9,) * (p * p), *(-3,) * 9)


def _with_limits(job, *, check_only=False, **changes):
    reservations = replace(job.reservations, **changes)
    if not check_only:
        object.__setattr__(job, "reservations", reservations)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=reservations))
    return job


class ArrayTests(TestCase):
    def _replay(self, job, ids, value, *, fields=None, decode=None):
        builds, checks = BuildCounters(job), StageCounters(job)
        with patch.object(history, "open_streams", side_effect=lambda local: _source(local, fields)):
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
            if family == 26:
                self.assertEqual(values, (1, 0) * 15)
            else:
                self.assertEqual((values[0], values[1], values[11], values[-1]), (108, 162, 243, 108))
                negative = (*(9,) * 100, *(-3,) * 9)
                self._replay(job, witness_ids(_text(-value for value in values), _decoder()), F, fields=negative)
            _, accepted = self._replay(job, witness(job, state), F, fields=fields)
            for index, value in enumerate(values):
                with self.subTest(family=family, index=index):
                    changed = value ^ 1 if family == 26 else value - 1
                    text = _text((*values[:index], changed, *values[index + 1:]))
                    _, rejected = self._replay(job, witness_ids(text, _decoder()), 0, fields=fields)
                    for counter in (Counter.ARITHMETIC_CELLS, Counter.SCALAR_VISITS):
                        self.assertEqual(rejected[counter], accepted[counter])

    def test_asymmetric_corner_and_edge_impulses(self):
        job = make_job(27)
        kernel = (-3, 1, 2, -2, 3, -1, 1, -3, 2)
        baseline = (*(1,) * 9, *kernel)
        state, _ = _build(job, _source(job, baseline))
        original = _answer_fields(job, state)
        self._replay(job, witness(job, state), F, fields=baseline)
        # A step from 1 to 2 is a unit impulse on a legal nonzero background.
        for index, delta in (
            (0, (3, -1, 0, -3, 2, 0, 0, 0, 0)),
            (1, (-2, 3, -1, 1, -3, 2, 0, 0, 0)),
            (3, (1, 2, 0, 3, -1, 0, -3, 2, 0)),
            (8, (0, 0, 0, 0, -3, 1, 0, -2, 3)),
        ):
            with self.subTest(position=index):
                fields = (*baseline[:index], 2, *baseline[index + 1:])
                expected = tuple(base + step for base, step in zip(original, delta, strict=True))
                self._replay(job, witness_ids(_text(expected), _decoder()), F, fields=fields)

    def test_all_bands_match_draw_audit_and_size_tables(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(_FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    if family == 26:
                        words, opcode, arity = 7 * p, 276, 3 * p
                        populations = (*(2,) * p, *(j for j in range(p, 4 * p) for _ in range(2)))
                        input_bound = 8 + 2 * p + sum(2 * (1 + len(str(j - 1))) for j in range(p, 4 * p))
                        output_bound = 6 * p + 1
                        build_cells, build_visits = words + 20, words
                        check_cells, check_visits = words + 256, 10 * p
                    else:
                        words, opcode, arity = p * p + 9, 284, p * p
                        populations = (*(18,) * arity, *(6,) * 9)
                        input_bound, output_bound = 8 + 3 * words, 5 * arity + 1
                        build_cells, build_visits = words + 20, words
                        check_cells, check_visits = words + 216, words + 12 * arity
                    limits = job.reservations
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes),
                                     (512 * factor, 128 * factor, 8192 * factor))
                    self.assertEqual((limits.build_work, limits.check_work), (134_217_728 * factor,) * 2)
                    b24 = max(30 * p + 12, 8 * (2 * p + 1) + 2, 5 * p * p + 2)
                    common = max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5)
                    fixtures = [None, _extreme(family, p)]
                    if family == 27:
                        fixtures.append((*(9,) * arity, *(-3,) * 9))

                    for fields in fixtures:
                        source = _source(job, fields)
                        with record_picks() as picks:
                            state, prompt = _build(job, source)
                        assert_pick_requests(self, picks, populations)
                        self.assertEqual(draw_counts(source), {0: words})
                        if family == 26:
                            rendered = (*state.bits, *(wire for pair in state.gates for wire in pair))
                        else:
                            rendered = (*state.image, *state.kernel)
                        self.assertEqual(prompt, _frame(_text((opcode + level, *rendered))))
                        if fields is not None:
                            self.assertEqual(rendered, fields)

                        answer = witness(job, state)
                        built, verified = self._replay(job, answer, F, fields=fields)
                        self.assertEqual(built[Counter.INPUT_IDS], len(prompt))
                        self.assertEqual(verified[Counter.INPUT_IDS], len(prompt))
                        self.assertLessEqual(len(prompt), min(input_bound, 128 + 4 * p * p, limits.input_ids))
                        self.assertEqual(verified[Counter.OUTPUT_IDS], len(answer))
                        self.assertLessEqual(len(answer), min(output_bound, b24, common, limits.output_ids))
                        self.assertEqual(verified[Counter.DECODED_BYTES], len(answer) - 2)
                        self.assertLessEqual(len(answer) - 2, limits.decoded_bytes)
                        self.assertEqual(verified[Counter.TURNS], 1)
                        self.assertEqual((built[Counter.WORDS], built[Counter.SWAP_ENTRIES]), (words, 0))
                        self.assertEqual((verified[Counter.WORDS], verified[Counter.SWAP_ENTRIES]), (0, 0))
                        self.assertEqual((built[Counter.ARITHMETIC_CELLS], built[Counter.SCALAR_VISITS]),
                                         (build_cells, build_visits))
                        self.assertEqual((verified[Counter.ARITHMETIC_CELLS], verified[Counter.SCALAR_VISITS]),
                                         (check_cells, check_visits))

    def test_foreign_state_and_reused_or_advanced_sources(self):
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

    def test_logic_checks_both_sources_against_current_gate(self):
        for level in range(8):
            job = make_job(26, level=level)
            p = 3 + level
            state, _ = _build(job, _source(job, _extreme(26, p)))
            for gate in (0, 3 * p - 1):
                j = p + gate
                for source in (0, 1):
                    for wire in (-1, 0, j - 1, j, j + 1):
                        with self.subTest(level=level, gate=j, source=source, wire=wire):
                            pair = list(state.gates[gate])
                            pair[source] = wire
                            changed = replace(state, gates=(*state.gates[:gate], tuple(pair),
                                                            *state.gates[gate + 1:]))
                            if 0 <= wire < j:
                                text = _text(_answer_fields(job, changed))
                                self.assertEqual(check(job, Answer(text), changed, StageCounters(job)), Pass())
                            else:
                                turn = Answer(_text(_answer_fields(job, state)))
                                with self.assertRaisesRegex(InvalidRules, "gate wire range"):
                                    check(job, turn, changed, StageCounters(job))

    def test_malformed_dimensions_and_coefficients(self):
        for level in range(8):
            for family in _EXAMPLES:
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    state, _ = _build(job, open_streams(job))
                    turn = Answer(_text(_answer_fields(job, state)))
                    if family == 26:
                        bad = (
                            replace(state, bits=state.bits[:-1]),
                            replace(state, bits=(*state.bits, 0)),
                            replace(state, gates=state.gates[:-1]),
                            replace(state, gates=(*state.gates, (0, 0))),
                            replace(state, bits=(2, *state.bits[1:])),
                            replace(state, gates=(state.gates[0][:1], *state.gates[1:])),
                            replace(state, gates=((*state.gates[0], 0), *state.gates[1:])),
                            replace(state, gates=(0, *state.gates[1:])),
                        )
                    else:
                        bad = (
                            replace(state, image=state.image[:-1]),
                            replace(state, image=(*state.image, 1)),
                            replace(state, kernel=state.kernel[:-1]),
                            replace(state, kernel=(*state.kernel, 1)),
                            *(replace(state, image=(*state.image[:-1], value)) for value in (-10, 0, 10)),
                            *(replace(state, kernel=(*state.kernel[:-1], value)) for value in (-4, 0, 4)),
                        )
                    for changed in bad:
                        with self.assertRaises(InvalidRules):
                            check(job, turn, changed, StageCounters(job))

    def test_invalid_syntax_reserves_parser_scratch_and_visits(self):
        for family in _EXAMPLES:
            for level in range(8):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    state, _ = _build(job, open_streams(job))
                    p = 3 + level
                    values = _answer_fields(job, state)
                    text, rest = _text(values), _text(values[1:])
                    malformed = (text + ",", text + " ", text + ",0", text.rsplit(",", 1)[0],
                                 *(f"{bad},{rest}" for bad in
                                   ("+1", "01", "-0", "9223372036854775808", "-9223372036854775809")))
                    cells = (7 * p if family == 26 else p * p + 9) + 108
                    for answer in malformed:
                        _, counts = self._replay(job, witness_ids(answer, _decoder()), 0)
                        self.assertEqual(counts[Counter.ARITHMETIC_CELLS], cells)
                        self.assertEqual(counts[Counter.SCALAR_VISITS], len(values))
                        self.assertEqual(counts[Counter.DECODED_BYTES], len(answer))

                    _, solved = self._replay(job, witness(job, state), F)
                    wrong_fields = (-1, 2) if family == 26 else (-244, 244)
                    for field in wrong_fields:
                        answer = witness_ids(f"{field},{rest}", _decoder())
                        _, counts = self._replay(job, answer, 0)
                        for counter in (Counter.ARITHMETIC_CELLS, Counter.SCALAR_VISITS):
                            self.assertEqual(counts[counter], solved[counter])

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

    def test_bad_turn_framing_and_inconsistent_claims(self):
        for family in _EXAMPLES:
            with self.subTest(family=family):
                job = make_job(family)
                state, _ = _build(job, open_streams(job))
                answer = witness(job, state)
                for bad in ((154820,), answer[1:], (154842, *answer), (*answer[:-1], 154829),
                            (154819, *answer), (*answer[:-1], 154819, 154820)):
                    self._replay(job, bad, 0, decode=ascii_decode)
                for ids, error in ((answer[:-1], "missing generated history ID"),
                                   ((*answer, 87), "extra generated history IDs"),
                                   (answer, "generated history verdict differs")):
                    with self.assertRaisesRegex(InvalidCommitment, error):
                        self._replay(job, ids, 0)

    def test_output_id_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(_FACTORS):
                job = make_job(family, level=level)
                state, _ = _build(job, open_streams(job))
                answer = witness(job, state)
                limit = 128 * factor
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        ids = (87,) * (limit + delta - len(answer)) + answer
                        value = 0 if delta > 0 else F
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidCommitment, "history length"):
                                self._replay(job, ids, 0)
                        else:
                            self._replay(job, ids, F)
                        tokens, counts = iter(ids), StageCounters(job)
                        result = history.run(job, greedy=lambda _: next(tokens), decode=ascii_decode,
                                             check_counters=counts)
                        self.assertEqual(result, HistoryResult(value, ids[:limit]))
                        self.assertEqual(counts.snapshot()[Counter.OUTPUT_IDS], min(limit, limit + delta))
                        self.assertEqual(next(tokens, None), 154820 if delta > 0 else None)

    def test_decoded_byte_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(_FACTORS):
                job = make_job(family, level=level)
                state, _ = _build(job, open_streams(job))
                answer = witness(job, state)
                limit = 8192 * factor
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
            for change in (False, True):
                with self.subTest(family=family, change=change):
                    tail = values[-1]
                    if change:
                        tail = tail ^ 1 if family == 26 else tail - 1
                    ids = witness_ids(_text((*values[:-1], tail)), _decoder())
                    thinking = (87,) * (16_128 - len(ids))
                    size = 1_032_192 - (len(ids) - 2)

                    def decode(span, budget):
                        if span[0] == 87:
                            self.assertEqual(tuple(span), thinking)
                            self.assertEqual(budget, 1_032_192)
                            return "x" * size
                        return ascii_decode(span, budget)

                    _, counts = self._replay(job, (*thinking, *ids), 0 if change else F,
                                             fields=fields, decode=decode)
                    self.assertEqual(counts[Counter.OUTPUT_IDS], 16_128)
                    self.assertEqual(counts[Counter.DECODED_BYTES], 1_032_192)

    def test_input_id_edges_in_every_band(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(_FACTORS):
                job = make_job(family, level=level)
                fields = _extreme(family, 3 + level)
                state, prompt = _build(job, _source(job, fields))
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
                            self.assertEqual(sink.written, target)

                        tight = _with_limits(make_job(family, level=level), input_ids=len(prompt) + delta)
                        if delta == -1:
                            with (patch.object(history, "open_streams", side_effect=lambda local: _source(local, fields)),
                                  self.assertRaisesRegex(InvalidRules, "input ID bound")):
                                history.run(tight, greedy=lambda _: self.fail("Greedy called on excess input"),
                                            decode=_decoder(), check_counters=StageCounters(tight))
                        else:
                            built, _ = self._replay(tight, answer, F, fields=fields)
                            self.assertEqual(built[Counter.INPUT_IDS], len(prompt))

                short = _with_limits(make_job(family, level=level), input_ids=7 + 2 * len(fields))
                source = _source(short, fields)
                with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                    _build(short, source)
                self.assertEqual(draw_counts(source), {})

    def test_work_budget_preflight_in_every_band(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(_FACTORS):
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

    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 26, 27)

    def test_family_work_usage_neighbours_in_every_band(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                fields = _extreme(family, 3 + level)
                state, _ = _build(job, _source(job, fields))
                turn = Answer(_text(_answer_fields(job, state)))
                built, verified = self._replay(job, witness(job, state), F, fields=fields)
                for building, observed, metrics in (
                    (True, built, (Counter.WORDS, Counter.ARITHMETIC_CELLS, Counter.SCALAR_VISITS)),
                    (False, verified, (Counter.ARITHMETIC_CELLS, Counter.SCALAR_VISITS)),
                ):
                    for metric in metrics:
                        for delta in (-1, 0, 1):
                            with self.subTest(family=family, level=level, build=building,
                                              metric=metric, delta=delta):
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
                                    counts.add(metric, limit - used + delta)
                                expected = (self.assertRaisesRegex(InvalidRules, f"{metric.value} bound")
                                            if delta > 0 else nullcontext())
                                with expected:
                                    local_state, _ = _build(local, source)
                                    if not building:
                                        self.assertEqual(check(local, turn, local_state, counts), Pass())
                                    self.assertEqual(counts.snapshot()[metric], limit + delta)
                                if building and delta > 0:
                                    self.assertEqual(draw_counts(source), {})
