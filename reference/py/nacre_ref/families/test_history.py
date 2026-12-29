"""Generated history tests with local, bounded model and family callbacks."""

from contextlib import contextmanager
from dataclasses import dataclass
from unittest import TestCase
from unittest.mock import Mock, patch

from ..consensus import Pending
from ..model import V
from ..outcome import FACTORS
from ..scorer import F, Distribution, ScoreArithmetic
from . import GENERATOR_1, history, notation
from .api import (Answer, BuildCounters, Call, Counter, Fail, FamilyState, HistoryResult,
                  InvalidCommitment, InvalidRules, Pass, Reply, StageCounters)
from .stream import open_streams
from .test_api import assert_refusal, make_job
from .test_notation import witness_ids
from .test_stream import draw_counts


PROMPT = (154822, 154824, 154827, 17, 18, 154828, 154841)


def graphic_ids(text):
    return tuple(ord(char) - 33 for char in text)


def ascii_decode(ids, budget):
    if len(ids) > budget or any(not 0 <= token <= 93 and token != 220 for token in ids):
        raise ValueError("fixture span")
    return "".join(" " if token == 220 else chr(token + 33) for token in ids)


def call_ids(name="a", ticket=10_000_000):
    return (154842, 154843, *graphic_ids(name), 154847, 87, 154848, 154849,
            *graphic_ids(str(ticket)), 154850, 154844, 154829)


@dataclass(frozen=True)
class Step(FamilyState):
    number: int = 0


@contextmanager
def family(job, checker, *, prompt=PROMPT):
    """Use the real dispatcher and source with a small stand-in for the recipe."""
    def build(current_job, streams, sink, counters):
        sink.write(prompt)
        return Step()

    module = GENERATOR_1[job.key.family]
    with (patch.object(module, "generate", side_effect=build) as generate,
          patch.object(module, "check", side_effect=checker) as check):
        yield generate, check


def options(job, *, decode=ascii_decode):
    return dict(decode=decode, build_counters=BuildCounters(job), check_counters=StageCounters(job))


def script(ids):
    stream = iter(ids)

    def greedy(prefix):
        return next(stream)

    return Mock(side_effect=greedy)


class HistoryTests(TestCase):
    def test_refusals(self):
        # Family 0 has its own implementation. Unsupported generators and unknown families are refused.
        for job in (make_job(generator=2), make_job(32)):
            with self.subTest(key=job.key.family, generator=job.key.generator):
                greedy, decode = Mock(), Mock()
                opts = options(job, decode=decode)
                assert_refusal(self, job, history.run, greedy=greedy, **opts)
                assert_refusal(self, job, history.replay, (154820,), **opts)
                greedy.assert_not_called()
                decode.assert_not_called()

    def test_ordinary_stops_and_full_vocabulary_greedy_ties(self):
        job = make_job()
        for stop in (154820, 154827):
            with self.subTest(stop=stop):
                ids = witness_ids("42", ascii_decode, stop=stop)
                distributions = [Distribution({V - 1: 1, token: 1}) for token in ids]
                def choose(prefix):
                    return distributions[len(prefix) - len(PROMPT)].choose(None, 0)

                greedy = Mock(side_effect=choose)
                opts = options(job)
                with family(job, lambda *args: Pass()) as (build, check):
                    result = history.run(job, greedy=greedy, **opts)
                    self.assertEqual(result, HistoryResult(F, ids))
                    build.assert_called_once()
                    check.assert_called_once_with(job.check_context, Answer("42"), Step(), opts["check_counters"])
                self.assertEqual([tuple(call.args[0]) for call in greedy.call_args_list],
                                 [PROMPT + ids[:i] for i in range(len(ids))])

    def test_replay_rejects_absent_history_before_build(self):
        job = make_job()
        greedy = script(witness_ids("42", ascii_decode))
        with family(job, lambda *args: Pass()) as (build, check):
            for callback in (greedy, None):
                with self.subTest(greedy=callback is not None):
                    with self.assertRaisesRegex(InvalidCommitment, "missing generated history"):
                        history.replay(job, None, greedy=callback, claimed_value=F, **options(job))
            build.assert_not_called()
            check.assert_not_called()
            greedy.assert_not_called()

    def test_build_draws_are_observed_once_per_endpoint(self):
        job = make_job(5)
        ids = witness_ids("0", ascii_decode)

        def build(current_job, streams, sink, counters):
            self.assertIs(current_job, job)
            self.assertIs(counters, streams.counters)
            self.assertEqual((streams.pick(0, 1), streams.pick(1, 1)), (0, 0))
            counters.observe(Counter.ARITHMETIC_CELLS, 5)
            sink.write(PROMPT)
            return state

        def check(current_job, turn, current_state, counters):
            self.assertIs(current_state, state)
            self.assertIs(counters, opts["check_counters"])
            counters.add(Counter.SCALAR_VISITS, 3)
            return Pass()

        state = Step()
        with family(job, check) as (generate, _):
            generate.side_effect = build
            for verify in (False, True):
                with self.subTest(replay=verify):
                    opts = options(job)
                    if verify:
                        self.assertEqual(history.replay(job, ids, **opts), HistoryResult(F, ids))
                    else:
                        self.assertEqual(history.run(job, greedy=script(ids), **opts), HistoryResult(F, ids))
                    streams = generate.call_args.args[1]
                    self.assertEqual(draw_counts(streams), {0: 1, 1: 1})
                    self.assertEqual(opts["build_counters"].snapshot(), streams.counters.snapshot())
                    counts = opts["check_counters"].snapshot()
                    self.assertEqual((counts[Counter.WORDS], counts[Counter.ARITHMETIC_CELLS],
                                      counts[Counter.SCALAR_VISITS]), (0, 0, 3))
            self.assertEqual(generate.call_count, 2)
            self.assertIsNot(generate.call_args_list[0].args[1], generate.call_args_list[1].args[1])

    def test_retrieval_checker_cannot_reopen_draws(self):
        job = make_job(3, level=7)
        ids = witness_ids("1", ascii_decode)
        records = 512 * job.factor - 1
        build_draws = []

        def draws(source):
            labels = sum(source.distinct(0, 9_000_000, records))
            for _ in range(records):
                source.pick(1, 9_000_000)
            return labels, source.pick(2, 64 * job.factor)

        def build(current_job, source, sink, counters):
            build_draws.append(draws(source))
            sink.write(bytes(current_job.reservations.input_ids))
            return Step()

        def checker(current_job, turn, state, counters):
            for context in (current_job, counters.job):
                with self.assertRaisesRegex(InvalidRules, "draw source"):
                    draws(open_streams(context))
                self.assertFalse(hasattr(context.key, "seed"))
            return Fail()

        with family(job, checker) as (generate, check):
            generate.side_effect = build
            for _ in range(2):
                opts = options(job)
                self.assertEqual(history.replay(job, ids, claimed_value=0, **opts), HistoryResult(0, ids))
                self.assertEqual(opts["build_counters"].snapshot()[Counter.WORDS], 129_023)
                self.assertEqual(opts["check_counters"].snapshot()[Counter.WORDS], 0)
            self.assertEqual(check.call_count, 2)
        self.assertEqual(build_draws[0], build_draws[1])

    def test_malformed_turns_consume_through_first_stop(self):
        job = make_job()
        good = witness_ids("42", ascii_decode)
        cases = ((154820,), (154827,), (154829,), good[:-1] + (154829,),
                 good[1:], (154842, 154820), (154842, *good),
                 (154841, *good), (V - 1, *good), (154842, V - 1, 154820),
                 (154842, 154843, 154844, 154820))
        for ids in cases:
            with self.subTest(ids=ids):
                greedy = script((*ids, *good))
                with family(job, lambda *args: Pass()) as (_, check):
                    self.assertEqual(history.run(job, greedy=greedy, **options(job)),
                                     HistoryResult(0, ids))
                    self.assertEqual(greedy.call_count, len(ids))
                    check.assert_not_called()
                    self.assertEqual(history.replay(job, ids, claimed_value=0, **options(job)),
                                     HistoryResult(0, ids))

    def test_full_span_utf8_and_invalid_sequences(self):
        job = make_job()
        pieces = {0: b"\xe2", 1: b"\x82\xac", 2: b"7", 3: b"\xff", 4: b"\xed\xa0\x80"}

        def decode(ids, budget):
            self.assertLessEqual(len(ids), 2)
            data = b"".join(pieces[token] for token in ids)
            self.assertLessEqual(len(data), budget)
            return data.decode()

        for ids, value in (((0, 1, 154842, 2, 154820), F),
                           ((154842, 0, 1, 154820), F),
                           ((0, 154842, 1, 154820), 0),
                           ((3, 154842, 2, 154820), 0),
                           ((154842, 4, 154820), 0)):
            with self.subTest(ids=ids):
                opts = options(job, decode=decode)
                with family(job, lambda *args: Pass()) as (_, check):
                    self.assertEqual(history.replay(job, ids, **opts), HistoryResult(value, ids))
                    self.assertEqual(check.call_count, int(value == F))
                    if value == F:
                        self.assertEqual(opts["check_counters"].snapshot()[Counter.DECODED_BYTES],
                                         4 if ids[0] == 0 else 3)

    def test_extra_answer_bytes_reach_family_without_cleanup(self):
        job = make_job()
        for text, value in (("4", F), ("4 ", 0), ("4x", 0), (" 4", 0)):
            with self.subTest(text=text):
                ids = witness_ids(text, ascii_decode)

                def checker(current_job, turn, state, counters):
                    return Pass() if notation.integer_list(current_job, turn.text, 1, -9, 9) == (4,) else Fail()

                with family(job, checker) as (_, check):
                    self.assertEqual(history.replay(job, ids, **options(job)), HistoryResult(value, ids))
                    self.assertEqual(check.call_args.args[1], Answer(text))

    def test_replay_requires_exact_terminal_history_and_verdict(self):
        job = make_job()
        ids = witness_ids("9", ascii_decode)
        cases = (((), 0), (ids[:-1], 0), (ids + (1,), F), (ids * 2, F), (ids, 0), (ids, True),
                 (ids, F + 1), ((V,), 0), ((-1,), 0), ((False,), 0))
        with family(job, lambda *args: Pass()):
            for claimed, value in cases:
                with self.subTest(claimed=claimed, value=value):
                    with self.assertRaises(InvalidCommitment):
                        history.replay(job, claimed, claimed_value=value, **options(job))
        with family(job, lambda *args: Fail()):
            self.assertEqual(history.replay(job, ids, claimed_value=0, **options(job)), HistoryResult(0, ids))
            with self.assertRaises(InvalidCommitment):
                history.replay(job, ids + (1,), claimed_value=0, **options(job))

    def test_causal_replay_rejects_same_verdict_substitutions(self):
        job = make_job()
        ids = witness_ids("9", ascii_decode)
        substituted = witness_ids("8", ascii_decode)
        with family(job, lambda *args: Pass()) as (_, check):
            self.assertEqual(history.replay(job, substituted, claimed_value=F, **options(job)).value, F)
            greedy = script(ids)
            with self.assertRaisesRegex(InvalidCommitment, "at ID 1"):
                history.replay(job, substituted, claimed_value=F, greedy=greedy, **options(job))
            self.assertEqual([tuple(call.args[0]) for call in greedy.call_args_list],
                             [PROMPT, PROMPT + ids[:1]])
            self.assertEqual(check.call_count, 1)

    def test_rule_pending_commitment_and_scorer_errors_propagate(self):
        job = make_job()
        ids = witness_ids("2", ascii_decode)
        for error_type in (InvalidRules, Pending, InvalidCommitment, ScoreArithmetic):
            for boundary in ("build", "check", "decode", "greedy"):
                with self.subTest(error=error_type, boundary=boundary):
                    error = error_type("dependency")
                    opts = options(job, decode=Mock(side_effect=error) if boundary == "decode" else ascii_decode)
                    greedy = Mock(side_effect=error) if boundary == "greedy" else script(ids)
                    with family(job, lambda *args: Pass()) as (build, check):
                        if boundary == "build":
                            build.side_effect = error
                        if boundary == "check":
                            check.side_effect = error
                        with self.assertRaises(error_type) as caught:
                            history.run(job, greedy=greedy, **opts)
                        self.assertIs(caught.exception, error)
        for bad_id in (-1, V, True, None):
            with self.subTest(bad_id=bad_id), family(job, lambda *args: Pass()):
                with self.assertRaises(InvalidRules):
                    history.run(job, greedy=Mock(return_value=bad_id), **options(job))

    def test_counters_must_belong_to_the_endpoint_and_stage(self):
        job, other = make_job(5), make_job(5)
        used = StageCounters(job)
        used.add(Counter.TURNS)
        cases = (dict(check_counters=StageCounters(other)), dict(check_counters=BuildCounters(job)),
                 dict(check_counters=used), dict(build_counters=BuildCounters(other)))
        with family(job, lambda *args: Pass()) as (build, _):
            for replacements in cases:
                with self.subTest(replacements=replacements):
                    opts = options(job) | replacements
                    with self.assertRaises(InvalidRules):
                        history.run(job, greedy=Mock(), **opts)
            build.assert_not_called()


class ContinuationTests(TestCase):
    def test_invalid_continuation_replies_stop_before_next_token(self):
        job = make_job(2)
        first = call_ids()
        reply = notation.ticket_reply(10_000_001)
        wrong_frames = {
            "empty": (),
            "leading zero": (reply[0], 15, *reply[2:]),
            "nondigit": (*reply[:3], 25, *reply[4:]),
            "closed thinking": (*reply[:-1], 154842),
            "embedded observation": (*reply[:3], 154829, *reply[4:]),
        }
        for label, frame in wrong_frames.items():
            with self.subTest(frame=label), family(job, None) as (_, check):
                check.side_effect = [Reply(frame, Step(1)), Pass()]
                greedy = script(first * 2)
                with self.assertRaisesRegex(InvalidRules, "reply frame"):
                    history.run(job, greedy=greedy, **options(job))
                self.assertEqual(greedy.call_count, len(first))

    def test_replies_state_and_stop_enter_the_prefix_once(self):
        job = make_job(2)
        turns = [call_ids(name, 10_000_000 + i) for i, name in enumerate("abc")]
        replies = [notation.ticket_reply(10_000_001 + i) for i in range(2)]
        ids = sum(turns, ())
        expected = []
        prefix = PROMPT
        for i, turn in enumerate(turns):
            expected.extend(prefix + turn[:j] for j in range(len(turn)))
            prefix += turn
            if i < len(replies):
                prefix += replies[i]

        def checker(current_job, turn, state, counters):
            i = state.number
            self.assertIsInstance(turn, Call)
            self.assertEqual(turn.ids, turns[i][1:-1])
            self.assertEqual(turn.decode(turn.ids[1:2]), "abc"[i])
            self.assertEqual(turn.decode(turn.ids[3:4]), "x")
            self.assertEqual(turn.decode(turn.ids[6:14]), str(10_000_000 + i))
            self.assertEqual(counters.snapshot()[Counter.DECODED_BYTES], 10 * (i + 1))
            return Reply(replies[i], Step(i + 1)) if i < len(replies) else Pass()

        for verify in (False, True):
            with self.subTest(replay=verify), family(job, checker) as (build, check):
                greedy = script(ids)
                opts = options(job)
                if verify:
                    result = history.replay(job, ids, greedy=greedy, claimed_value=F, **opts)
                else:
                    result = history.run(job, greedy=greedy, **opts)
                self.assertEqual(result, HistoryResult(F, ids))
                self.assertEqual([tuple(call.args[0]) for call in greedy.call_args_list], expected)
                build.assert_called_once()
                self.assertEqual(check.call_count, 3)
                counts = opts["check_counters"].snapshot()
                self.assertEqual((counts[Counter.TURNS], counts[Counter.INPUT_IDS], counts[Counter.OUTPUT_IDS]),
                                 (3, len(PROMPT) + 2 * 12, 3 * 18))

    def test_failure_after_continuation_and_missing_reply_turn(self):
        job = make_job(2)
        first = call_ids()
        bad = call_ids("b", 10_000_001)[:-1] + (154827,)
        reply = notation.ticket_reply(10_000_001)
        with family(job, lambda *args: Reply(reply, Step(1))) as (_, check):
            self.assertEqual(history.replay(job, first + bad, claimed_value=0, **options(job)),
                             HistoryResult(0, first + bad))
            check.assert_called_once()
            for ids in (first, first + bad[:-1], first + bad + first):
                with self.subTest(ids=ids), self.assertRaises(InvalidCommitment):
                    history.replay(job, ids, **options(job))

    def test_double_thinking_close_and_unused_id_in_call(self):
        job = make_job(2)
        for extra in (154842, 154841, V - 1):
            ids = call_ids()
            ids = ids[:3] + (extra,) + ids[3:]
            with self.subTest(token=extra), family(job, lambda *args: Pass()) as (_, check):
                self.assertEqual(history.replay(job, ids, **options(job)), HistoryResult(0, ids))
                check.assert_not_called()

    def test_call_budget_counts_every_span_before_family_check(self):
        job = make_job(2)
        limit = job.reservations.decoded_bytes
        turn = (4, 154842, 154843, 3, 154847, 3, 154848, 154849, 5, 154850, 154844, 154829)
        ids = turn * 2
        reply = notation.ticket_reply(10_000_001)
        for delta in (-1, 0, 1):
            with self.subTest(delta=delta):
                # The repeated name and key contribute two UTF-8 bytes each.
                # A space in the final value fills the last part of the budget.
                lengths = iter((1, 2, 2, 1, 1, 2, 2, limit - 11 + delta))
                def decode(span, budget):
                    size = next(lengths)
                    return "é" if span == (3,) else " " * size

                def checker(current_job, current_turn, state, counters):
                    expected = 6 if state.number == 0 else limit + delta
                    self.assertEqual(counters.snapshot()[Counter.DECODED_BYTES], expected)
                    self.assertEqual(current_turn.decode((3,)), "é")
                    return Reply(reply, Step(1)) if state.number == 0 else Pass()

                opts = options(job, decode=Mock(side_effect=decode))
                with family(job, checker) as (_, check):
                    self.assertEqual(history.replay(job, ids, **opts),
                                     HistoryResult(0 if delta > 0 else F, ids))
                    self.assertEqual(check.call_count, 1 if delta > 0 else 2)
                self.assertEqual(opts["decode"].call_args_list[-1].args, ((5,), limit - 11))
                self.assertEqual(opts["check_counters"].snapshot()[Counter.DECODED_BYTES],
                                 11 if delta > 0 else limit + delta)


class BoundaryTests(TestCase):
    def test_output_limits_and_stop_at_exact_cap_in_each_band(self):
        for level, factor in enumerate(FACTORS):
            job = make_job(level=level)
            limit = 128 * factor
            answer = witness_ids("7", ascii_decode)
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    ids = (0,) * (limit + delta - len(answer)) + answer
                    actual = ids[:limit]
                    value = 0 if delta > 0 else F
                    greedy = script(ids)
                    opts = options(job)
                    with family(job, lambda *args: Pass()) as (build, _):
                        self.assertEqual(history.run(job, greedy=greedy, **opts), HistoryResult(value, actual))
                        self.assertEqual(greedy.call_count, len(actual))
                        self.assertEqual(opts["check_counters"].snapshot()[Counter.OUTPUT_IDS], len(actual))
                        self.assertEqual(history.replay(job, actual, claimed_value=value, **options(job)),
                                         HistoryResult(value, actual))
                        if delta > 0:
                            with self.assertRaises(InvalidCommitment):
                                history.replay(job, ids, **options(job))
                            self.assertEqual(build.call_count, 2)

    def test_byte_limits_in_each_band(self):
        ids = (0, 154842, 1, 154820)
        for level, factor in enumerate(FACTORS):
            job = make_job(level=level)
            limit = 8192 * factor
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    # An ordinary surrogate-free non-ASCII span takes four bytes.
                    # The callback can return excess text to test the second check.
                    def decode(span, budget):
                        if tuple(span) == (0,):
                            self.assertEqual(budget, limit)
                            return "😀"
                        self.assertEqual((span, budget), ((1,), limit - 4))
                        return " " * (limit - 4 + delta)

                    opts = options(job, decode=decode)
                    value = 0 if delta > 0 else F
                    with family(job, lambda *args: Pass()) as (_, check):
                        self.assertEqual(history.replay(job, ids, **opts), HistoryResult(value, ids))
                        self.assertEqual(check.call_count, int(value == F))
                    self.assertEqual(opts["check_counters"].snapshot()[Counter.DECODED_BYTES],
                                     4 if delta > 0 else limit + delta)

    def test_aggregate_short_input_limits_in_each_band(self):
        turn = call_ids()
        reply = notation.ticket_reply(10_000_001)
        for level, factor in enumerate(FACTORS):
            job = make_job(2, level=level)
            limit = 512 * factor
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    transitions = job.reservations.turns - 1
                    initial_length = limit - len(reply) * transitions + delta
                    initial = PROMPT[:-2] + (0,) * (initial_length - len(PROMPT)) + PROMPT[-2:]

                    def checker(current_job, turn, state, counters):
                        if state.number == transitions:
                            return Pass()
                        return Reply(reply, Step(state.number + 1))

                    opts = options(job)
                    ids = turn * (transitions + 1)
                    greedy = script(ids)
                    with family(job, checker, prompt=initial):
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                history.run(job, greedy=greedy, **opts)
                            greedy.assert_not_called()
                        else:
                            self.assertEqual(history.run(job, greedy=greedy, **opts), HistoryResult(F, ids))
                            before_final = greedy.call_args_list[len(turn) * transitions].args[0]
                            self.assertEqual(tuple(before_final), initial + (turn + reply) * transitions)
                    self.assertEqual(opts["build_counters"].snapshot()[Counter.INPUT_IDS], initial_length)
                    self.assertEqual(opts["check_counters"].snapshot()[Counter.INPUT_IDS],
                                     initial_length if delta > 0 else limit + delta)

    def test_longest_path_bound_precedes_early_stop_and_claim_reads(self):
        job = make_job(2)

        class UnreadClaim(tuple):
            def __getitem__(self, index):
                raise AssertionError("claim read before input preflight")

        call = call_ids()
        exhausted = (0,) * (job.reservations.output_ids - len(call)) + call
        for size, ids in ((489, (154820,)), (501, exhausted)):
            with self.subTest(initial_length=size):
                prompt = PROMPT[:-2] + (0,) * (size - len(PROMPT)) + PROMPT[-2:]
                greedy = script(ids)
                reply = Reply(notation.ticket_reply(10_000_001), Step(1))
                with family(job, lambda *args: reply, prompt=prompt) as (_, check):
                    with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                        history.run(job, greedy=greedy, **options(job))
                    greedy.assert_not_called()
                    with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                        history.replay(job, UnreadClaim(ids), claimed_value=0, **options(job))
                    check.assert_not_called()

    def test_exact_retrieval_input_limits_in_each_band(self):
        answer = witness_ids("1", ascii_decode)
        for level, factor in enumerate(FACTORS):
            job = make_job(3, level=level)
            limit = 8192 * factor
            ids = (0,) * (128 * factor - len(answer)) + answer
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    prompt = PROMPT[:-2] + (0,) * (limit + delta - len(PROMPT)) + PROMPT[-2:]
                    opts = options(job)
                    greedy = script(ids)
                    with family(job, lambda *args: Pass(), prompt=prompt):
                        if delta:
                            with self.assertRaises(InvalidRules):
                                history.run(job, greedy=greedy, **opts)
                            greedy.assert_not_called()
                        else:
                            self.assertEqual(history.run(job, greedy=greedy, **opts), HistoryResult(F, ids))
                            self.assertEqual(len(greedy.call_args.args[0]) + 1, limit + len(ids))
                            self.assertEqual(opts["check_counters"].snapshot()[Counter.INPUT_IDS], limit)

    def test_turn_limits_in_each_call_band(self):
        turn = call_ids()
        reply = notation.ticket_reply(10_000_000)
        for level in range(len(FACTORS)):
            job = make_job(2, level=level)
            limit = 3 + level
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    target = limit + delta
                    ids = turn * target

                    def checker(current_job, current_turn, state, counters):
                        if state.number + 1 == target:
                            return Pass()
                        return Reply(reply, Step(state.number + 1))

                    greedy = script(ids)
                    opts = options(job)
                    with family(job, checker):
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "reply on final call"):
                                history.run(job, greedy=greedy, **opts)
                            with self.assertRaisesRegex(InvalidRules, "reply on final call"):
                                history.replay(job, turn * limit, **options(job))
                        else:
                            self.assertEqual(history.run(job, greedy=greedy, **opts), HistoryResult(F, ids))
                    self.assertEqual(greedy.call_count, len(turn) * min(target, limit))
                    counts = opts["check_counters"].snapshot()
                    turns = min(target, limit)
                    self.assertEqual(counts[Counter.TURNS], turns)
                    self.assertEqual(counts[Counter.INPUT_IDS], len(PROMPT) + 12 * (turns - 1))

    def test_extra_claimed_ids_after_terminal_call(self):
        job = make_job(2)
        turn = call_ids()
        reply = notation.ticket_reply(10_000_000)

        def checker(current_job, current_turn, state, counters):
            if state.number + 1 == job.reservations.turns:
                return Pass()
            return Reply(reply, Step(state.number + 1))

        with family(job, checker):
            terminal = turn * job.reservations.turns
            self.assertEqual(history.replay(job, terminal, **options(job)), HistoryResult(F, terminal))
            with self.assertRaisesRegex(InvalidCommitment, "extra generated history IDs"):
                history.replay(job, terminal + turn, **options(job))

    def test_output_exhaustion_after_call_charges_reply_without_continuing(self):
        job = make_job(2)
        call = call_ids()
        ids = (0,) * (job.reservations.output_ids - len(call)) + call
        with family(job, lambda *args: Reply(notation.ticket_reply(10_000_001), Step(1))):
            greedy = script(ids)
            opts = options(job)
            self.assertEqual(history.run(job, greedy=greedy, **opts), HistoryResult(0, ids))
            self.assertEqual(greedy.call_count, 128)
            self.assertEqual(opts["check_counters"].snapshot()[Counter.INPUT_IDS], len(PROMPT) + 12)
            self.assertEqual(opts["check_counters"].snapshot()[Counter.TURNS], 1)
            opts = options(job)
            self.assertEqual(history.replay(job, ids, claimed_value=0, **opts), HistoryResult(0, ids))
            self.assertEqual(opts["check_counters"].snapshot()[Counter.INPUT_IDS], len(PROMPT) + 12)
        with family(job, lambda *args: Pass()):
            self.assertEqual(history.replay(job, ids, claimed_value=F, **options(job)), HistoryResult(F, ids))

    def test_output_exhaustion_after_call_rejects_out_of_range_reply(self):
        job = make_job(2)
        call = call_ids()
        ids = (0,) * (job.reservations.output_ids - len(call)) + call
        reply = notation.ticket_reply(10_000_001)
        invalid = (*reply[:-1], V)
        with family(job, lambda *args: Reply(invalid, Step(1))):
            with self.assertRaises(InvalidRules):
                history.replay(job, ids, claimed_value=0, **options(job))

    def test_reply_lengths_and_markers_with_or_without_exhaustion(self):
        job = make_job(2)
        call = call_ids()
        reply = notation.ticket_reply(10_000_001)
        short = reply[:2] + reply[3:]
        long = reply[:2] + reply[1:]
        frames = {"11 IDs": short, "12 IDs": reply, "13 IDs": long}
        for marker in (0, 9, 10, 11):
            frames[f"bad marker at {marker}"] = (*reply[:marker], 154829, *reply[marker + 1:])

        for exhausted in (False, True):
            thinking = job.reservations.output_ids - len(call) if exhausted else 0
            first = (0,) * thinking + call
            ids = first if exhausted else first + call
            for label, frame in frames.items():
                with self.subTest(exhausted=exhausted, frame=label), family(job, None) as (_, checker):
                    checker.side_effect = [Reply(frame, Step(1)), Pass()]
                    opts = options(job)
                    greedy = script(ids)
                    if label == "12 IDs":
                        self.assertEqual(history.run(job, greedy=greedy, **opts),
                                         HistoryResult(0 if exhausted else F, ids))
                        self.assertEqual(opts["check_counters"].snapshot()[Counter.INPUT_IDS], len(PROMPT) + 12)
                        self.assertEqual(greedy.call_count, len(ids))
                    else:
                        with self.assertRaisesRegex(InvalidRules, "reply frame"):
                            history.run(job, greedy=greedy, **opts)
                        self.assertEqual(opts["check_counters"].snapshot()[Counter.INPUT_IDS], len(PROMPT))
                        self.assertEqual(greedy.call_count, len(first))

    def test_latest_failure_at_input_output_turn_and_byte_limits(self):
        job = make_job(2, level=7)
        limits = job.reservations
        call = call_ids()
        reply = notation.ticket_reply(10_000_000)
        input_size = limits.input_ids - (limits.turns - 1) * len(reply)
        initial = PROMPT[:-2] + (0,) * (input_size - len(PROMPT)) + PROMPT[-2:]
        ids = call * (limits.turns - 1) + (0,) * (limits.output_ids - limits.turns * len(call)) + call

        def decode(span, budget):
            if span[0] == 0:
                # Leave exactly enough room for the name, key and value.
                return " " * (budget - 10)
            return ascii_decode(span, budget)

        def checker(current_job, turn, state, counters):
            if state.number + 1 == limits.turns:
                return Fail()
            return Reply(reply, Step(state.number + 1))

        opts = options(job, decode=decode)
        with family(job, checker, prompt=initial) as (_, check):
            self.assertEqual(history.replay(job, ids, claimed_value=0, **opts), HistoryResult(0, ids))
            self.assertEqual(check.call_count, 10)
        counts = opts["check_counters"].snapshot()
        self.assertEqual((counts[Counter.INPUT_IDS], counts[Counter.OUTPUT_IDS],
                          counts[Counter.TURNS], counts[Counter.DECODED_BYTES]),
                         (64_512, 16_128, 10, 1_032_192))
