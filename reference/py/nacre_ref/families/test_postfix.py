"""Family 1 conformance tests and constructive postfix witness."""

from itertools import repeat
from unittest import TestCase
from unittest.mock import patch

from ..scorer import F
from . import check, generate, history, postfix
from .api import (Answer, BuildCounters, Counter, HistoryResult, InputSink, InvalidCommitment,
                  InvalidRules, InvalidTurn, Pass, StageCounters)
from .notation import write_prompt
from .stream import open_streams
from .test_api import assert_refusal, make_job
from .test_history import ascii_decode, graphic_ids
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


_CASES = (
    ((1, 1, 1, 1, 1),
     "26,3,0,0,0,1,1,0,0,2,0,1,0,2,0,0,1,2,0,1,1,4",
     "1 $0 + $1 + $2 + $1 $2 * +",
     "1 $0 + $1 + $2 + $1 $2 * + 1 $0 < 1 0 sel +"),
    ((-2, 3, -1, 2, -2),
     "26,3,0,0,0,-2,1,0,0,1,0,1,0,-3,0,0,1,0,0,1,1,-3",
     "-2 3 $0 * + $1 - 2 $2 * + 2 $1 * $2 * -",
     "1 1 == -2 3 $0 * + $1 - 2 $2 * + 2 $1 * $2 * - 2147483647 1 + sel"),
    ((5, -1, 2, -3, 4),
     "26,3,0,0,0,5,1,0,0,4,0,1,0,7,0,0,1,2,0,1,1,8",
     "5 $0 - 2 $1 * + 3 $2 * - 4 $1 * $2 * +",
     "5 $0 - 2 $1 * + 3 $2 * - 4 $1 * $2 * -"),
)
_FACTORS = (1, 2, 4, 8, 16, 32, 64, 126)


def _witness_text(job, state):
    p = 3 + job.key.level
    b = state.rows[0][1]
    linear = tuple(state.rows[j + 1][1] - b for j in range(p))
    terms = [str(b)]
    for j, c in enumerate(linear):
        terms.extend((str(c), f"${j}", "*", "+"))
    for j in range(1, p - 1):
        y = state.rows[p + j][1]
        a = y - b - linear[j] - linear[j + 1]
        terms.extend((str(a), f"${j}", "*", f"${j + 1}", "*", "+"))
    return " ".join(terms)


def witness(job, state):
    return witness_ids(_witness_text(job, state), ascii_decode)


def _signed_offset(value, bound):
    return value + bound - int(value > 0)


def _prescribe(job, coefficients, *, ordinals=(0,) * 6, tail=1):
    return PrescribedStreams(job, {
        0: (_signed_offset(value, 999999 if j == 0 else 9999)
            for j, value in enumerate(coefficients)),
        1: ordinals,
        2: repeat(_signed_offset(tail, 32), 6 * (2 + job.key.level)),
    })


def _build(job, streams, prompt=None):
    sink = InputSink(job, (prompt if prompt is not None else []).extend)
    state = generate(job, streams, sink)
    sink.finish()
    return state


def _pad_program(text, count):
    extra = count - len(text.split())
    if extra % 2:
        text += " 0 0 == 0 0 sel +"
        extra -= 7
    assert extra >= 0
    return text + " 0 +" * (extra // 2)


class ProgramTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 1)

    def _replay(self, job, text, value, *, coefficients=None, stop=154820):
        ids = witness_ids(text, ascii_decode, stop=stop)
        counters = StageCounters(job)
        if coefficients is None:
            result = history.replay(job, ids, decode=ascii_decode, check_counters=counters)
        else:
            with patch.object(history, "open_streams", return_value=_prescribe(job, coefficients)):
                result = history.replay(job, ids, decode=ascii_decode, check_counters=counters)
        self.assertEqual(result, HistoryResult(value, ids))
        return counters.snapshot()

    def test_worked_examples(self):
        job = make_job(1)
        hidden_targets = (lambda t: t + 4, lambda t: 3 * t - 3, lambda t: 8 - t)
        for (coefficients, text, good, bad), target in zip(_CASES, hidden_targets):
            with self.subTest(coefficients=coefficients):
                prompt = []
                streams = _prescribe(job, coefficients)
                state = _build(job, streams, prompt)
                self.assertEqual(tuple(prompt), (154822, 154824, 154827, *graphic_ids(text), 154828, 154841))
                self.assertEqual(draw_counts(streams), {0: 5, 1: 6, 2: 12})
                hidden = [((t, 1, 1), target(t))
                          for first in range(2, 8) for t in (first, first + 131072)]
                self.assertEqual(state.rows[5:], tuple(hidden))
                for stop in (154820, 154827):
                    self._replay(job, good, F, coefficients=coefficients, stop=stop)
                    self._replay(job, bad, 0, coefficients=coefficients, stop=stop)

    def test_mutate_each_answer_instruction(self):
        job = make_job(1)
        for coefficients, _, answer, _ in _CASES:
            tokens = answer.split()
            for j, token in enumerate(tokens):
                if token.startswith("$"):
                    changed = f"${(int(token[1:]) + 1) % 3}"
                elif token in ("+", "-", "*"):
                    changed = "-" if token == "+" else "+"
                else:
                    changed = str(int(token) + 1)
                with self.subTest(coefficients=coefficients, position=j):
                    mutation = " ".join([*tokens[:j], changed, *tokens[j + 1:]])
                    self._replay(job, mutation, 0, coefficients=coefficients)

    def test_generated_levels(self):
        for level, factor in enumerate(_FACTORS):
            with self.subTest(level=level):
                job = make_job(1, level=level)
                p = 3 + level
                limits = job.reservations
                self.assertEqual((limits.build_work, limits.check_work), (134_217_728 * factor,) * 2)
                streams = open_streams(job)
                prompt = []
                with record_picks() as picks:
                    state = _build(job, streams, prompt)
                assert_pick_requests(self, picks, (1_999_998,) + (19_998,) * (2 * p - 2),
                                     range(32_768, 32_762, -1), (64,) * (6 * (p - 1)))
                expected = {0: 2 * p - 1, 1: 6, 2: 6 * (p - 1)}
                self.assertEqual(draw_counts(streams), expected)
                self.assertEqual(streams.counters.snapshot()[Counter.WORDS], sum(expected.values()))
                self.assertLessEqual(streams.counters.snapshot()[Counter.SWAP_ENTRIES], 12)
                self.assertEqual(len(state.rows), 2 * p + 11)
                self.assertTrue(all(len(x) == p for x, _ in state.rows))
                self.assertEqual(tuple(prompt[3:5]), graphic_ids(str(26 + 4 * level)))
                self.assertLessEqual(len(prompt), min(512 * factor, 10 + (2 * p - 1) * (2 * p + 9)))
                ids = witness(job, state)
                self.assertLessEqual(len(ids), min(128 * factor, 7 + 13 * p + 18 * (p - 2) + 2))
                self.assertLessEqual(len(ids) - 2, 8192 * factor)
                build_counts, check_counts = BuildCounters(job), StageCounters(job)

                def greedy(prefix):
                    position = len(prefix) - len(prompt)
                    self.assertEqual(tuple(prefix), (*prompt, *ids[:position]))
                    return ids[position]

                result = history.run(job, greedy=greedy, decode=ascii_decode,
                                     build_counters=build_counts, check_counters=check_counts)
                self.assertEqual(result, HistoryResult(F, ids))
                self.assertEqual(build_counts.snapshot()[Counter.INPUT_IDS], len(prompt))
                counts = check_counts.snapshot()
                self.assertEqual(counts[Counter.WORDS], 0)
                self.assertEqual(counts[Counter.ARITHMETIC_CELLS], 259)
                self.assertEqual(counts[Counter.SCALAR_VISITS], (2 * p + 12) * (10 * p - 11))
                self.assertEqual(counts[Counter.DECODED_BYTES], len(ids) - 2)

    def test_extreme_coefficients_and_hidden_coordinates(self):
        for level in (0, 7):
            job = make_job(1, level=level)
            p = 3 + level
            for sign in (-1, 1):
                with self.subTest(level=level, sign=sign):
                    coefficients = (sign * 999999, *((sign * 9999,) * (2 * p - 2)))
                    def streams():
                        return _prescribe(job, coefficients, ordinals=(32767 - 2 * j for j in range(6)), tail=32)

                    source = streams()
                    state = _build(job, source)
                    x, expected = state.rows[2 * p]
                    self.assertEqual(x, (163841, *((32,) * (p - 1))))
                    self.assertEqual(expected, sign * (999999 + 9999 * (163841 + (p - 1) * 32 + (p - 2) * 32**2)))
                    self.assertEqual(source.counters.snapshot()[Counter.SWAP_ENTRIES], 12)
                    ids = witness(job, state)
                    self.assertEqual(len(ids), 7 + 13 * p + 18 * (p - 2) + 2 - int(sign > 0) * (2 * p - 1))
                    with patch.object(history, "open_streams", return_value=streams()):
                        result = history.replay(job, ids, decode=ascii_decode, check_counters=StageCounters(job))
                    self.assertEqual(result, HistoryResult(F, ids))

    def test_syntax_types_and_i32_arithmetic(self):
        job = make_job(1)
        coefficients, _, good, _ = _CASES[0]
        for bad in ("", " 1", "1 ", "1  $0 +", "$", "$$0", "$3", "$01", "$-0", "$+0",
                    "+1", "-0", "00", "1,2", "1/2", "1 dup", "2147483648", "-2147483649",
                    "+", "0 +", "0 1 sel", "1 1 ==", "0 0", "0 1 2 sel",
                    "0 0 == 0 0 == 1 sel", "0 0 == 1 +", "1 0 0 == ==", "0 0 == 1 <",
                    "2147483647 1 +", "-2147483648 1 -", "-2147483648 -1 *", "-2147483648 2 *"):
            with self.subTest(bad=bad):
                self._replay(job, bad, 0, coefficients=coefficients)
        for bad in ("1\t2 +", "1\n2 +", "1\u00a02 +", "−1", "$０", "١"):
            with self.subTest(bad=bad):
                ids = (154842, 0, 154820)
                def decode(_ids, budget):
                    self.assertLessEqual(len(bad.encode()), budget)
                    return bad

                result = history.replay(job, ids, decode=decode, check_counters=StageCounters(job))
                self.assertEqual(result, HistoryResult(0, ids))

        for suffix in (" -2147483648 2147483647 < 0 1 sel +",
                       " 1 0 < 1 0 sel +", " -2147483648 2147483647 + 1 + +",
                       " 0 0 == 1 1 == 2 3 < sel 0 1 sel +"):
            with self.subTest(suffix=suffix):
                self._replay(job, good + suffix, F, coefficients=coefficients)

    def test_instruction_and_visit_bounds(self):
        job = make_job(1, level=7)
        state = _build(job, open_streams(job))
        good = _witness_text(job, state)
        self.assertEqual(self._replay(job, "0", 0)[Counter.SCALAR_VISITS], 2)
        for count in (255, 256, 257):
            with self.subTest(count=count):
                text = _pad_program(good, count)
                counts = self._replay(job, text, F if count <= 256 else 0)
                self.assertEqual(counts[Counter.SCALAR_VISITS], 32 * count if count <= 256 else 256)

        text = _pad_program(good, 255)
        for delta in (-1, 0, 1):
            with self.subTest(delta=delta):
                counters = StageCounters(job)
                counters.add(Counter.SCALAR_VISITS, 7936 - 31 * 255 + delta)
                if delta > 0:
                    with self.assertRaisesRegex(InvalidRules, "execution bound"):
                        check(job, Answer(text), state, counters)
                    self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], 259)
                else:
                    self.assertEqual(check(job, Answer(text), state, counters), Pass())
                    self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 7936 + 255 + delta)

        # Change only the final hidden result and reach the last instruction.
        last_first = state.rows[-1][0][0]
        late_failure = _pad_program(good + f" $0 {last_first} == 1 0 sel +", 256)
        self.assertEqual(self._replay(job, late_failure, 0)[Counter.SCALAR_VISITS], 7936 + 256)

    def test_stack_depth_bound(self):
        job = make_job(1, level=7)
        good = _witness_text(job, _build(job, open_streams(job)))
        for depth in (63, 64, 65):
            with self.subTest(depth=depth):
                text = good + " 0" * (depth - 1) + " +" * (depth - 1)
                counts = self._replay(job, text, F if depth <= 64 else 0)
                self.assertEqual(counts[Counter.ARITHMETIC_CELLS], 256 + min(depth, 64))

    def test_program_byte_bound(self):
        job = make_job(1, level=7)
        prefix = "-2147483648 " * 255
        for size, literal in ((3070, "2147483647"), (3071, "-2147483648"), (3072, "-21474836480")):
            text = prefix + literal
            self.assertEqual(len(text), size)
            with self.subTest(size=size):
                if size > 3071:
                    with self.assertRaisesRegex(InvalidTurn, "integer field range"):
                        postfix._parse(job.check_context, text, 10, StageCounters(job))
                else:
                    self.assertEqual(len(postfix._parse(job.check_context, text, 10, StageCounters(job))), 256)

    def test_build_draw_and_swap_bounds(self):
        job = make_job(1, level=7)
        for counter, used in ((Counter.WORDS, 79), (Counter.SWAP_ENTRIES, 12)):
            limit = getattr(job.reservations, counter.value)
            for delta in (-1, 0, 1):
                with self.subTest(counter=counter, delta=delta):
                    streams = _prescribe(job, (1,) * 19, ordinals=(100,) * 6)
                    starting = limit - used + delta
                    if counter == Counter.WORDS:
                        streams.counters.add(counter, starting)
                    else:
                        streams._live_swaps = starting
                    prompt = []
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidRules, f"{counter.value} bound"):
                            _build(job, streams, prompt)
                        self.assertEqual(prompt, [])
                    else:
                        _build(job, streams, prompt)
                        self.assertEqual(streams.counters.snapshot()[counter], limit + delta)

    def test_input_output_and_decoded_boundaries(self):
        for level, factor in enumerate(_FACTORS):
            job = make_job(1, level=level)
            ids = witness(job, _build(job, open_streams(job)))
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    size = 512 * factor + delta
                    count, extra = divmod(size - 7, 2)  # Frame and opcode, then comma and digits.
                    fields = (*repeat(0, count - 1), 10 if extra else 0)
                    sink = InputSink(job, lambda _ids: None)
                    if delta > 0:
                        with self.assertRaises(InvalidRules):
                            write_prompt(job, fields, sink)
                        self.assertEqual(sink.written, 0)
                    else:
                        write_prompt(job, fields, sink)
                        sink.finish()
                        self.assertEqual(sink.written, size)

                    size = 128 * factor + delta
                    extended = (0,) * (size - len(ids)) + ids
                    if delta > 0:
                        with self.assertRaises(InvalidCommitment):
                            history.replay(job, extended, decode=ascii_decode, check_counters=StageCounters(job))
                        choices = iter(extended)
                        result = history.run(job, greedy=lambda _prefix: next(choices), decode=ascii_decode,
                                             check_counters=StageCounters(job))
                        self.assertEqual(result, HistoryResult(0, extended[:-1]))
                        self.assertEqual(next(choices), extended[-1])
                    else:
                        result = history.replay(job, extended, decode=ascii_decode, check_counters=StageCounters(job))
                        self.assertEqual(result, HistoryResult(F, extended))

                    size = 8192 * factor + delta
                    thinking_bytes = size - (len(ids) - 2)
                    def decode(span, budget):
                        if len(span) == 1 and span[0] == 221:
                            if thinking_bytes > budget:
                                raise ValueError("thinking byte bound")
                            return "a" * thinking_bytes
                        return ascii_decode(span, budget)

                    counters = StageCounters(job)
                    extended = (221, *ids)
                    result = history.replay(job, extended, decode=decode, check_counters=counters)
                    self.assertEqual(result, HistoryResult(0 if delta > 0 else F, extended))
                    charged = thinking_bytes if delta > 0 else size
                    self.assertEqual(counters.snapshot()[Counter.DECODED_BYTES], charged)

    def test_other_recipe_versions_refuse(self):
        job = make_job(1, generator=2)
        assert_refusal(self, job, postfix.generate, None, None, BuildCounters(job))
        assert_refusal(self, job, postfix.check, Answer("1"), None, StageCounters(job))
