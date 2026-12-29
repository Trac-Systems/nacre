"""Acceptance examples, constructive witnesses, and proof bounds."""

from dataclasses import replace
from functools import cache
from itertools import chain, repeat
import os
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..outcome import FACTORS, Family, Price
from ..scorer import F
from . import check, generate, history, notation, proofs
from .api import (Answer, BuildCounters, Call, Counter, FamilyState, Ids, InputSink,
                  InvalidCommitment, InvalidRules, Job, Pass, StageCounters)
from .stream import open_streams
from .test_api import make_job, schedule_for
from .test_notation import witness_ids
from .test_stream import PrescribedStreams, assert_protocol_work_limits, draw_counts


@cache
def _decoder():
    path = os.environ.get("NACRE_TOKENIZER_JSON")
    if path:
        return pinned_decoder(Path(path).read_bytes())

    def decode(ids, budget):
        if len(ids) > budget or any(not 0 <= token < 94 and token != 220 for token in ids):
            raise ValueError("fixture span")
        return "".join(" " if token == 220 else chr(token + 33) for token in ids)

    return decode


def _csv(fields):
    return ",".join(map(str, fields))


def _resolution_witness(clauses, p):
    def unit(literal):
        return clauses.index((literal, 0))

    # The second fields of the binary clauses identify all chain vertices
    # except the first. Follow the implications starting at its unit.
    implications = {-a: (index, b) for index, (a, b) in enumerate(clauses) if b}
    root, = implications.keys() - {b for _, b in implications.values()}
    values = [0] * p
    literal = root
    for _ in range(p):
        values[abs(literal) - 1] = int(literal > 0)
        if literal not in implications:
            break
        _, literal = implications[literal]
    if (literal, 0) in clauses:
        return _csv((1, *values))

    parent, literal = unit(root), root
    steps = []
    for _ in range(p - 1):
        clause, following = implications[literal]
        a, b = (parent, clause) if literal > 0 else (clause, parent)
        steps.extend((a, b, abs(literal)))
        parent, literal = len(clauses) + len(steps) // 3 - 1, following
    terminal = unit(-literal)
    a, b = (parent, terminal) if literal > 0 else (terminal, parent)
    return _csv((0, p, *steps, a, b, abs(literal)))


def _rewrite_witness(translation, source, goal):
    p = len(source)
    word = [p + translation[symbol] for symbol in source]
    steps = [value for offset, symbol in enumerate(source) for value in (symbol, offset, 0)]
    for target, symbol in enumerate(goal):
        position = word.index(symbol, target)
        while position > target:
            steps.extend((p, position - 1, 0))
            word[position - 1], word[position] = word[position], word[position - 1]
            position -= 1
    return _csv((len(steps) // 3, *steps))


def _witness_text(job, state):
    if job.key.family == 8:
        return _resolution_witness(state.clauses, 3 + job.key.level)
    return _rewrite_witness(state.translation, state.source, state.goal)


def witness(job: Job, state: FamilyState) -> Ids:
    """Spell a constructive witness using the same mapping as the history tests."""
    return witness_ids(_witness_text(job, state), _decoder())


def _moves(order):
    """Invert the dense suffix shuffle for a hand-selected permutation."""
    pool = list(range(len(order)))
    offsets = []
    for index, value in enumerate(order):
        other = pool.index(value, index)
        offsets.append(other - index)
        pool[index], pool[other] = pool[other], pool[index]
    return tuple(offsets)


def _logic_picks(literals, flip, clause_order):
    return (*_moves(tuple(abs(x) - 1 for x in literals)),
            *(int(x < 0) for x in literals), flip, *_moves(clause_order))


def _word_picks(translation, source, goal):
    return (*_moves(translation), *_moves(source), *_moves(tuple(x - len(source) for x in goal)))


def _extreme_picks(family, p):
    identity = tuple(range(p))
    if family == 8:
        literals = tuple(-x for x in range(1, p + 1))
        return _logic_picks(literals, 1, tuple(range(p, -1, -1)))
    return _word_picks(identity, identity, tuple(range(2 * p - 1, p - 1, -1)))


def _max_input_picks(family, p):
    if family == 8:
        return _logic_picks(tuple(-x for x in range(1, p + 1)), 0, tuple(range(p + 1)))
    return _extreme_picks(family, p)


def _prompt_ids(text):
    return (154822, 154824, 154827, *(ord(c) - 33 for c in text), 154828, 154841)


def _with_limits(job, *, check_only=False, **limits):
    """Narrow a reservation on a fresh synthetic test job before making resources."""
    reservations = replace(job.reservations, **limits)
    if not check_only:
        object.__setattr__(job, "reservations", reservations)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=reservations))
    return job


class _RecordingStreams(PrescribedStreams):
    def __init__(self, job, picks):
        super().__init__(job, {0: picks})
        self.calls = []

    def _pick(self, stream, index, n):
        self.calls.append((stream, index, n))
        return super()._pick(stream, index, n)


class ProofTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 8, 9)

    def _build(self, job, picks=None):
        source = open_streams(job) if picks is None else _RecordingStreams(job, picks)
        prompt = []
        sink = InputSink(job, prompt.extend)
        state = generate(job, source, sink)
        sink.finish()
        return tuple(prompt), state, source

    def _replay(self, job, ids, picks=None, *, decode=None, value=None, counters=None):
        if counters is None:
            counters = StageCounters(job)
        kwargs = dict(decode=_decoder() if decode is None else decode,
                      check_counters=counters, claimed_value=value)
        if picks is None:
            return history.replay(job, ids, **kwargs)
        with patch.object(history, "open_streams", side_effect=lambda j: _RecordingStreams(j, picks)):
            return history.replay(job, ids, **kwargs)

    def test_worked_examples(self):
        cases = (
            (8, _logic_picks((1, -2, 3), 0, (0, 1, 2, 3)),
             "132,1,0,-1,-2,2,3,3,0", "1,1,0,1", "1,1,1,1"),
            (8, _logic_picks((1, 2, 3), 1, (3, 1, 0, 2)),
             "132,-3,0,-1,2,1,0,-2,3", "0,3,2,1,1,4,3,2,5,0,3", "0,3,2,1,1,5,3,2,5,0,3"),
            (8, _logic_picks((-2, 3, -1), 1, (1, 3, 0, 2)),
             "132,2,3,1,0,-2,0,-3,-1", "0,3,0,2,2,4,3,3,1,5,1", "0,3,0,2,2,4,3,3,5,1,1"),
            (9, _word_picks((0, 1, 2), (0, 1, 2), (3, 4, 5)),
             "140,0,1,2,0,1,2,3,4,5", "3,0,0,0,1,1,0,2,2,0", "3,0,0,0,1,1,1,2,2,0"),
            (9, _word_picks((2, 0, 1), (2, 0, 1), (4, 3, 5)),
             "140,2,0,1,2,0,1,4,3,5", "4,2,0,0,0,1,0,1,2,0,3,1,1", "4,2,0,0,0,1,0,1,2,0,3,2,1"),
            (9, _word_picks((1, 2, 0), (2, 0, 1), (5, 4, 3)),
             "140,1,2,0,2,0,1,5,4,3", "6,2,0,0,0,1,0,1,2,0,3,0,0,3,1,0,3,0,0",
             "6,2,0,0,0,1,0,1,2,0,3,0,0,3,1,0,3,1,0"),
        )
        for family, picks, prompt, good, bad in cases:
            with self.subTest(prompt=prompt):
                job = make_job(family)
                ids, state, _ = self._build(job, picks)
                self.assertEqual(ids, _prompt_ids(prompt))
                for stop in (154820, 154827):
                    for text, value in ((good, F), (bad, 0)):
                        claim = witness_ids(text, _decoder(), stop=stop)
                        result = self._replay(job, claim, picks, value=value)
                        self.assertEqual((result.value, result.ids), (value, claim))
                self.assertEqual(self._replay(job, witness(job, state), picks).value, F)

    def test_seeded_histories_and_prescribed_draw_audit_in_each_band(self):
        for family in (8, 9):
            for level, factor in enumerate(FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    suffix = tuple(range(p, 0, -1))
                    if family == 8:
                        populations = (*suffix, *(2,) * (p + 1), p + 1, *suffix)
                    else:
                        populations = suffix * 3
                    words = 3 * p + (2 if family == 8 else 0)
                    self.assertEqual(len(populations), words)
                    limits = job.reservations
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes,
                                      limits.build_work, limits.check_work),
                                     (512 * factor, 128 * factor, 8192 * factor,
                                      134217728 * factor, 134217728 * factor))
                    for picks in (None, tuple(n - 1 for n in populations), _extreme_picks(family, p)):
                        prompt, state, source = self._build(job, picks)
                        self.assertEqual(draw_counts(source), {0: words})
                        self.assertEqual(source.counters.snapshot()[Counter.WORDS], words)
                        if picks is not None:
                            self.assertEqual(source.calls, [(0, i, n) for i, n in enumerate(populations)])
                        opcode_length = 3
                        expected_opcode = (132 if family == 8 else 140) + level
                        self.assertEqual(prompt[3:3 + opcode_length], _prompt_ids(str(expected_opcode))[3:-2])
                        self.assertLessEqual(len(prompt), min(limits.input_ids, 128 + 4 * p * p))
                        answer = witness(job, state)
                        b8 = max(7 + 9 * p, 5 + 7 * p * (p + 1) // 2)
                        common = max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5)
                        self.assertLessEqual(len(answer), min(limits.output_ids, b8, common))
                        self.assertLessEqual(len(answer) - 2, limits.decoded_bytes)
                        build_counts, check_counts = BuildCounters(job), StageCounters(job)
                        outputs = iter(answer)
                        kwargs = dict(greedy=lambda prefix: next(outputs), decode=_decoder(),
                                      build_counters=build_counts, check_counters=check_counts)
                        if picks is None:
                            result = history.run(job, **kwargs)
                        else:
                            with patch.object(history, "open_streams",
                                              side_effect=lambda j: _RecordingStreams(j, picks)):
                                result = history.run(job, **kwargs)
                        self.assertEqual((result.value, result.ids), (F, answer))
                        self.assertEqual(build_counts.snapshot()[Counter.WORDS], words)
                        self.assertEqual(build_counts.snapshot()[Counter.INPUT_IDS], len(prompt))
                        self.assertEqual(check_counts.snapshot()[Counter.WORDS], 0)
                        self.assertEqual(check_counts.snapshot()[Counter.SWAP_ENTRIES], 0)
                        self.assertEqual(self._replay(job, answer, picks).value, F)

    def test_all_answer_fields_and_late_failure_at_maximum_size(self):
        for family in (8, 9):
            job = make_job(family, level=7)
            p = 10
            paths = [_extreme_picks(family, p)]
            if family == 8:
                paths.append(_max_input_picks(family, p))
            for picks in paths:
                _, state, _ = self._build(job, picks)
                text = _witness_text(job, state)
                fields = text.split(",")
                with self.subTest(family=family, assignment=family == 8 and fields[0] == "1"):
                    self.assertEqual(self._replay(job, witness(job, state), picks).value, F)
                    for index in range(len(fields)):
                        mutated = fields.copy()
                        mutated[index] = "99"
                        claim = witness_ids(",".join(mutated), _decoder())
                        self.assertEqual(self._replay(job, claim, picks).value, 0, f"field {index}")
                    if family == 8 and fields[0] == "1":
                        fields[-1] = "1" if fields[-1] == "0" else "0"
                    elif family == 8:
                        self.assertEqual(int(fields[1]), p)
                        fields[-1] = str(int(fields[-1]) % p + 1)
                    else:
                        self.assertEqual(int(fields[0]), p * (p + 1) // 2)
                        fields[-2] = str((int(fields[-2]) + 1) % (p - 1))
                    good, bad = StageCounters(job), StageCounters(job)
                    self.assertEqual(self._replay(job, witness_ids(text, _decoder()), picks,
                                                  counters=good).value, F)
                    claim = witness_ids(",".join(fields), _decoder())
                    self.assertEqual(self._replay(job, claim, picks, counters=bad).value, 0)
                    self.assertEqual(good.snapshot()[Counter.SCALAR_VISITS],
                                     bad.snapshot()[Counter.SCALAR_VISITS])

    def test_other_valid_proof_orders_and_rewrite_bindings(self):
        job = make_job(8)
        picks = _logic_picks((1, 2, 3), 1, (0, 1, 2, 3))
        # Start from the last unit and derive -2 then -1.
        for text, score in (("0,3,2,3,3,1,4,2,0,5,1", F),
                            ("0,3,3,2,3,1,4,2,0,5,1", 0),
                            ("0,3,2,3,3,1,5,2,0,5,1", 0),
                            ("0,3,2,3,0,1,4,2,0,5,1", 0),
                            ("0,3,2,3,4,1,4,2,0,5,1", 0),
                            ("0", 0)):
            self.assertEqual(self._replay(job, witness_ids(text, _decoder()), picks).value, score)

        job = make_job(9)
        picks = _word_picks((0, 1, 2), (0, 1, 2), (4, 3, 5))
        # Swap first, then match the ground rules at the updated offsets.
        for text, score in (("4,3,0,1,1,0,0,0,1,0,2,2,0", F),
                            ("4,3,0,0,1,0,0,0,1,0,2,2,0", F),
                            ("4,3,0,1,0,0,0,1,1,0,2,2,0", 0),
                            ("4,3,2,1,1,0,0,0,1,0,2,2,0", 0),
                            ("4,3,0,2,1,0,0,0,1,0,2,2,0", 0)):
            self.assertEqual(self._replay(job, witness_ids(text, _decoder()), picks).value, score)

    def test_resolution_rejects_an_early_empty_clause_and_complementary_pair(self):
        job = make_job(8)
        _, state, _ = self._build(job)
        # Isolate semantic rules with two clause sets outside the generator's chain.
        for clauses, answer, visits in (
            (((1, 0), (-1, 0), (2, 0), (-2, 0)), "0,2,0,1,1,2,3,2", 2),
            (((1, 2), (-1, -2), (3, 0), (-3, 0)), "0,2,0,1,1,2,3,3", 2),
        ):
            counters = StageCounters(job)
            self.assertNotIsInstance(check(job, Answer(answer), replace(state, clauses=clauses),
                                           counters), Pass)
            self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], visits)
        # Duplicate survivors form one unit, which can resolve on the last step.
        state = replace(state, clauses=((1, 2), (-1, 2), (-2, 0), (3, 0)))
        self.assertIsInstance(check(job, Answer("0,2,0,1,1,4,2,2"), state, StageCounters(job)), Pass)

    def test_canonical_grammar_and_history_commitments(self):
        for family in (8, 9):
            job = make_job(family)
            _, state, _ = self._build(job)
            text = _witness_text(job, state)
            first, _, tail = text.partition(",")
            invalid = (text + ",", text + ",0", text + " ", text[:-1], " " + text,
                       "0" + text, "+" + text, "-0," + tail, "9" * 22 + "," + tail,
                       first + ",," + tail)
            for bad in invalid:
                with self.subTest(family=family, answer=bad):
                    self.assertEqual(self._replay(job, witness_ids(bad, _decoder())).value, 0)
            for bad in (text.replace(",", "，", 1), text + "\x00", "١," + tail):
                self.assertNotIsInstance(check(job, Answer(bad), state, StageCounters(job)), Pass)
            self.assertNotIsInstance(check(job, Call((), _decoder()), state, StageCounters(job)), Pass)

            ids = witness(job, state)
            self.assertEqual(self._replay(job, (*ids[:-1], 154829)).value, 0)
            for claim, value in ((ids[:-1], None), (ids + (1,), None), (ids, 0)):
                with self.assertRaises(InvalidCommitment):
                    self._replay(job, claim, value=value)

    def test_context_identity_and_fresh_resources(self):
        for family in (8, 9):
            job = make_job(family)
            other = make_job(family)
            self.assertEqual(job.check_context, other.check_context)
            _, state, source = self._build(job)
            self.assertIs(state.context, job.check_context)
            self.assertFalse(hasattr(state.context.key, "word"))
            answer = Answer(_witness_text(job, state))
            other_counts = StageCounters(other)
            with self.assertRaises(InvalidRules):
                check(other, answer, state, other_counts)
            with self.assertRaises(InvalidRules):
                proofs.check(job.check_context, answer, state, other_counts)
            self.assertFalse(any(other_counts.snapshot().values()))

            sink = InputSink(job, self.fail)
            before = draw_counts(source)
            with self.assertRaisesRegex(InvalidRules, "fresh (build|draw source)"):
                generate(job, source, sink)
            self.assertEqual(draw_counts(source), before)
            fresh = open_streams(job)
            nonempty = InputSink(job, lambda ids: None)
            nonempty.write((1,))
            with self.assertRaisesRegex(InvalidRules, "fresh (build|draw source)"):
                generate(job, fresh, nonempty)
            self.assertEqual(draw_counts(fresh), {})

    def test_step_count_neighbors_in_each_band(self):
        for level in range(8):
            p = 3 + level
            for family, limit in ((8, p), (9, p * (p + 1) // 2)):
                job = make_job(family, level=level)
                picks = _extreme_picks(family, p)
                _, state, _ = self._build(job, picks)
                fields = _witness_text(job, state).split(",")
                header = 1 if family == 8 else 0
                self.assertEqual(int(fields[header]), limit)
                for count in (0, limit - 1, limit, limit + 1):
                    with self.subTest(family=family, level=level, count=count):
                        edited = fields[:header] + [str(count)] + fields[header + 1:header + 1 + 3 * count]
                        if count > limit:
                            edited.extend(fields[-3:])
                        counters = StageCounters(job)
                        ids = witness_ids(",".join(edited), _decoder())
                        self.assertEqual(self._replay(job, ids, picks, counters=counters).value,
                                         F if count == limit else 0)
                        if count in (0, limit + 1):
                            self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 0)
                if family == 9:
                    goal = list(range(2 * p - 1, p - 1, -1))
                    goal[0], goal[1] = goal[1], goal[0]
                    picks = _word_picks(tuple(range(p)), tuple(range(p)), goal)
                    _, state, _ = self._build(job, picks)
                    text = _witness_text(job, state)
                    self.assertEqual(int(text.partition(",")[0]), limit - 1)
                    self.assertEqual(self._replay(job, witness_ids(text, _decoder()), picks).value, F)

    def test_input_neighbors_in_each_band(self):
        for family in (8, 9):
            for level, factor in enumerate(FACTORS):
                p = 3 + level
                job = make_job(family, level=level)
                picks = _max_input_picks(family, p)
                prompt, _, _ = self._build(job, picks)
                # The prescribed prompt reaches the family preflight ceiling.
                expected = (8 + 5 * (p + 1) + 2 * (p == 10) if family == 8
                            else 8 + 6 * p + max(0, 2 * p - 10))
                self.assertEqual(len(prompt), expected)
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        tight_job = _with_limits(make_job(family, level=level),
                                                 input_ids=expected + delta)
                        source = _RecordingStreams(tight_job, picks)
                        emitted = []
                        sink = InputSink(tight_job, emitted.extend)
                        if delta < 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                generate(tight_job, source, sink)
                            self.assertEqual(source.calls, [])
                            self.assertEqual(emitted, [])
                        else:
                            generate(tight_job, source, sink)
                            self.assertEqual(tuple(emitted), prompt)

                        # Exercise the actual band cap using the same prompt sink.
                        target = 512 * factor + delta
                        count, extra = divmod(target - 8, 2)
                        fields = chain(repeat(0, count - 1), (10 if extra else 0,))
                        sink = InputSink(job, lambda ids: None)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                notation.write_prompt(job, fields, sink)
                            self.assertEqual(sink.written, 0)
                        else:
                            notation.write_prompt(job, fields, sink)
                            self.assertEqual(sink.written, target)

    def test_output_id_and_decoded_byte_neighbors_in_each_band(self):
        for family in (8, 9):
            for level, factor in enumerate(FACTORS):
                job = make_job(family, level=level)
                _, state, _ = self._build(job)
                answer = witness(job, state)
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        cap = 128 * factor
                        claim = (ord("x") - 33,) * (cap + delta - len(answer)) + answer
                        counters = StageCounters(job)
                        output = iter(claim)
                        result = history.run(job, greedy=lambda prefix: next(output), decode=_decoder(),
                                             check_counters=counters)
                        emitted = claim[:cap]
                        self.assertEqual(result.ids, emitted)
                        self.assertEqual(counters.snapshot()[Counter.OUTPUT_IDS], len(emitted))
                        self.assertEqual(result.value, F if delta <= 0 else 0)
                        if delta > 0:
                            self.assertEqual(next(output), claim[-1])
                            with self.assertRaises(InvalidCommitment):
                                self._replay(job, claim)
                        else:
                            self.assertEqual(self._replay(job, claim).value, F)

                        byte_cap = 8192 * factor
                        body_bytes = len(answer) - 2
                        thinking_bytes = byte_cap + delta - body_bytes

                        def decode(ids, budget):
                            if tuple(ids) != (1000,):
                                return _decoder()(ids, budget)
                            if thinking_bytes > budget:
                                raise ValueError("thinking span exceeds its byte budget")
                            return " " * thinking_bytes

                        counters = StageCounters(job)
                        claim = (1000, *answer)
                        result = self._replay(job, claim, decode=decode, counters=counters)
                        self.assertEqual(result.ids, claim)
                        self.assertEqual(result.value, F if delta <= 0 else 0)
                        self.assertEqual(counters.snapshot()[Counter.DECODED_BYTES],
                                         byte_cap + delta if delta <= 0 else thinking_bytes)
                        self.assertLess(len(claim), cap)

    def test_work_budget_neighbors_in_each_band(self):
        work = SimpleNamespace(generation=lambda n, g: n + 64 * g)
        for family in (8, 9):
            for level, factor in enumerate(FACTORS):
                schedule = schedule_for(Family(family, 1, 0, enabled=True), level=level, scale=2)
                band_factors = (1, factor) if level else (1, 1)
                counts = [0] * 8
                for index in (0, level):
                    counts[index] += 1
                counts = (tuple(counts), (0,) * 8)
                panel = 1 + 16 * sum(f * (512 + 64 * 128 + 2 * 134217728)
                                     for f in band_factors)
                needed = 4 * panel + 1073741824
                # Adjust the service charge by one while the budget and required
                # build, check and generation prices stay fixed.
                budget = 2**43
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        price = Price(work, 1, budget - needed - delta, score_unit=budget // 16,
                                      exponent=4)
                        self.assertEqual(price.panel(schedule)[0], panel)
                        self.assertEqual(price.scale(counts, 1), 2 if delta >= 0 else int(level == 0))

    def test_build_loop_and_witness_preflight_neighbors(self):
        for family in (8, 9):
            for level in range(8):
                p = 3 + level
                # Visit and scratch charges cover the whole build, before any pick.
                words = 3 * p + (2 if family == 8 else 0)
                visits = 4 * p + (2 if family == 8 else 0)
                cells = 73 if family == 8 else 30
                output_ids = 7 + 9 * p if family == 8 else 5 + 7 * (p * (p + 1) // 2)
                limits = dict(words=words, scalar_visits=visits, arithmetic_cells=cells,
                              output_ids=output_ids, decoded_bytes=output_ids - 2)
                for name, needed in limits.items():
                    for delta in (-1, 0, 1):
                        with self.subTest(family=family, level=level, name=name, delta=delta):
                            job = _with_limits(make_job(family, level=level), **{name: needed + delta})
                            source = _RecordingStreams(job, _extreme_picks(family, p))
                            sink = InputSink(job, lambda ids: None)
                            if delta < 0:
                                with self.assertRaises(InvalidRules):
                                    generate(job, source, sink)
                                self.assertEqual(source.calls, [])
                                self.assertEqual(sink.written, 0)
                            else:
                                generate(job, source, sink)
                                observed = source.counters.snapshot()
                                self.assertEqual((observed[Counter.WORDS], observed[Counter.SCALAR_VISITS],
                                                  observed[Counter.ARITHMETIC_CELLS]), (words, visits, cells))

    def test_swap_scratch_and_check_visit_neighbors(self):
        def peak_order(n):
            midpoint = n - n // 2
            return (*range(midpoint, n), *range(midpoint))

        for family in (8, 9):
            for level in range(8):
                p = 3 + level
                if family == 8:
                    swap_picks = _logic_picks(tuple(range(1, p + 1)), 1, peak_order(p + 1))
                    peak = p + 1
                    visits = p
                else:
                    swap_picks = _word_picks(peak_order(p), tuple(range(p)), tuple(range(p, 2 * p)))
                    peak = p
                    visits = p * (p + 1) // 2 + p
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        job = _with_limits(make_job(family, level=level), swap_entries=peak + delta)
                        if delta < 0:
                            with self.assertRaisesRegex(InvalidRules, "swap_entries bound"):
                                self._build(job, swap_picks)
                        else:
                            _, _, source = self._build(job, swap_picks)
                            self.assertEqual(source.counters.snapshot()[Counter.SWAP_ENTRIES], peak)

                        job = make_job(family, level=level)
                        _, state, _ = self._build(job, _extreme_picks(family, p))
                        answer = Answer(_witness_text(job, state))
                        counters = StageCounters(job)
                        limit = job.reservations.scalar_visits
                        counters.add(Counter.SCALAR_VISITS, limit - visits + delta)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "scalar_visits bound"):
                                check(job, answer, state, counters)
                        else:
                            self.assertIsInstance(check(job, answer, state, counters), Pass)
                            self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], limit + delta)

                        cells = 72 if family == 8 else 195
                        job = _with_limits(make_job(family, level=level), check_only=True,
                                           arithmetic_cells=cells + delta)
                        _, state, _ = self._build(job, _extreme_picks(family, p))
                        counters = StageCounters(job)
                        if delta < 0:
                            with self.assertRaisesRegex(InvalidRules, "arithmetic_cells bound"):
                                check(job, answer, state, counters)
                        else:
                            self.assertIsInstance(check(job, answer, state, counters), Pass)
                            self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], cells)
