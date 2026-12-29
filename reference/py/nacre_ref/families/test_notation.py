"""Exact notation, ordinary decoding, and boundary tests for generator 1."""

import os
from itertools import chain, repeat
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock

from ..consensus import Pending
from ..guards import pinned_decoder
from ..outcome import FACTORS
from . import notation
from .api import Ids, InputSink, InvalidCommitment, InvalidRules, InvalidTurn, SpanDecoder
from .test_api import assert_refusal, make_job


def witness_ids(text: str, decode: SpanDecoder, *, stop: int = 154820) -> Ids:
    """Spell an ordinary answer, with an empty thinking span and an answer stop."""
    if type(stop) is not int or stop not in (154820, 154827):
        raise InvalidRules("generated witness answer stop")
    if type(text) is not str or any(not " " <= char <= "~" for char in text):
        raise InvalidRules("generated witness requires graphic ASCII or space")
    notation.check_tokenizer_mapping(decode)
    return (154842, *(notation.SPACE_ID if char == " " else ord(char) - notation._GRAPHIC_OFFSET
                      for char in text), stop)


class PromptTests(TestCase):
    def test_exact_framing_and_field_order(self):
        job = make_job()
        emit = Mock()
        sink = InputSink(job, emit)
        notation.write_prompt(job, iter((1, 0, -9, 12)), sink)
        sink.finish()
        emit.assert_called_once_with((
            154822, 154824, 154827, 17, 20, 11, 16, 11, 15, 11, 12, 24, 11, 16, 17,
            154828, 154841,
        ))

    def test_opcodes_in_each_band(self):
        base_opcodes = (25, 26, 27, 28, *range(100, 317, 8))
        for family, base in enumerate(base_opcodes):
            if family == 3:
                continue  # Covered with the exact-size input below.
            for level in range(8):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    emit = Mock()
                    notation.write_prompt(job, (), InputSink(job, emit))
                    ids = emit.call_args.args[0]
                    self.assertEqual(ids[:3], (154822, 154824, 154827))
                    self.assertEqual(ids[-2:], (154828, 154841))
                    expected = base + level * (4 if family < 4 else 1)
                    self.assertEqual("".join(chr(token + 33) for token in ids[3:-2]), str(expected))

    def test_class_zero_input_limits(self):
        for level, factor in enumerate(FACTORS):
            job = make_job(0, level=level)
            limit = 512 * factor
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    emit = Mock()
                    sink = InputSink(job, emit)
                    target = limit + delta
                    # Seven IDs of frame and opcode, then two IDs per zero.
                    count, extra = divmod(target - 7, 2)
                    fields = chain(repeat(0, count - 1), (10 if extra else 0,))
                    if delta > 0:
                        with self.assertRaises(InvalidRules):
                            notation.write_prompt(job, fields, sink)
                        self.assertEqual(sink.written, 0)
                        emit.assert_not_called()
                    else:
                        notation.write_prompt(job, fields, sink)
                        sink.finish()
                        self.assertEqual(sink.written, target)
                        self.assertEqual(len(emit.call_args.args[0]), target)

    def test_retrieval_exact_limits_and_question_mark(self):
        for level, factor in enumerate(FACTORS):
            job = make_job(3, level=level)
            records = 512 * factor - 1
            for query, delta in ((999_999, -1), (1_000_000, 0), (10_000_000, 1)):
                with self.subTest(level=level, delta=delta):
                    pairs = ((1_000_000 + j, 2_000_000 + j) for j in range(records))
                    fields = chain(chain.from_iterable(pairs), (query,))
                    emit = Mock()
                    sink = InputSink(job, emit)
                    if delta:
                        with self.assertRaises(InvalidRules):
                            notation.write_prompt(job, fields, sink)
                        self.assertEqual(sink.written, 0)
                        emit.assert_not_called()
                    else:
                        notation.write_prompt(job, fields, sink)
                        sink.finish()
                        ids = emit.call_args.args[0]
                        self.assertEqual(len(ids), 8192 * factor)
                        self.assertEqual(ids[:3], (154822, 154824, 154827))
                        self.assertEqual("".join(chr(token + 33) for token in ids[3:21]),
                                         f"{28 + 4 * level},1000000,2000000")
                        self.assertEqual(ids[-4:], (15, 30, 154828, 154841))

    def test_initial_prompt_rejects_nonempty_sink_before_reading_fields(self):
        job = make_job()
        emit = Mock()
        sink = InputSink(job, emit)
        notation.write_prompt(job, range(1, 9), sink)
        self.assertEqual(sink.written, 23)
        with self.assertRaises(InvalidRules):
            notation.write_prompt(job, range(1, 9), sink)

        def untouched():
            self.fail("consumed a field for a nonempty sink")
            yield 1

        with self.assertRaises(InvalidRules):
            notation.write_prompt(job, untouched(), sink)
        self.assertEqual(sink.written, 23)
        emit.assert_called_once()

    def test_call_reply_uses_remaining_input_budget(self):
        job = make_job(2)
        sink = InputSink(job, Mock())
        notation.write_prompt(job, (1,), sink)
        reply = notation.ticket_reply(10_000_000)
        sink.write(bytes(job.reservations.input_ids - sink.written - len(reply)))
        sink.write(reply)
        sink.finish()
        with self.assertRaises(InvalidRules):
            sink.write(reply)
        self.assertEqual(sink.written, job.reservations.input_ids)

    def test_prompt_rejects_another_jobs_sink_before_reading_fields(self):
        job = make_job(5)
        emit = Mock()
        sink = InputSink(make_job(0), emit)

        def untouched():
            self.fail("consumed a field for another job's sink")
            yield 1

        with self.assertRaises(InvalidRules):
            notation.write_prompt(job, untouched(), sink)
        emit.assert_not_called()

    def test_prompt_overrun_stops_iteration(self):
        job = make_job()

        def fields():
            yield from repeat(0, 253)  # 7 + 2*253 = 513.
            self.fail("consumed a field beyond the first oversized prefix")

        emit = Mock()
        with self.assertRaises(InvalidRules):
            notation.write_prompt(job, fields(), InputSink(job, emit))
        emit.assert_not_called()

    def test_decimal_signed_field_width_and_type(self):
        job = make_job(4)
        low, high = -(2**63), 2**63 - 1
        for value in (low - 1, low, low + 1, high - 1, high, high + 1):
            with self.subTest(value=value):
                emit = Mock()
                sink = InputSink(job, emit)
                if low <= value <= high:
                    notation.write_prompt(job, (value,), sink)
                    ids = emit.call_args.args[0]
                    self.assertEqual("".join(chr(token + 33) for token in ids[3:-2]), f"100,{value}")
                else:
                    with self.assertRaises(InvalidRules):
                        notation.write_prompt(job, (value,), sink)
                    self.assertEqual(sink.written, 0)
                    emit.assert_not_called()

        for value in (True, "1", 1.0, 10**5000):
            emit = Mock()
            with self.assertRaises(InvalidRules):
                notation.write_prompt(job, (1, value), InputSink(job, emit))
            emit.assert_not_called()

    def test_unsupported_recipe_refuses_before_emitting(self):
        for job in (make_job(3, generator=2), make_job(32)):
            emit = Mock()
            assert_refusal(self, job, notation.write_prompt, (), InputSink(job, emit))
            emit.assert_not_called()

    def test_ticket_reply_framing_and_range(self):
        for ticket in (9_999_999, 100_000_000, True, 10_000_000.0):
            with self.assertRaises(InvalidRules):
                notation.ticket_reply(ticket)
        for ticket in (10_000_000, 10_000_001, 99_999_998, 99_999_999):
            with self.subTest(ticket=ticket):
                ids = notation.ticket_reply(ticket)
                self.assertEqual(len(ids), 12)
                self.assertEqual(ids[:1], (154845,))
                self.assertEqual("".join(chr(token + 33) for token in ids[1:-3]), str(ticket))
                self.assertEqual(ids[-3:], (154846, 154828, 154841))


class IntegerListTests(TestCase):
    def test_full_signed_range_and_order(self):
        job = make_job()
        low, high = -(2**63), 2**63 - 1
        for value in (low - 1, low, low + 1, high - 1, high, high + 1):
            with self.subTest(value=value):
                text = f"1,{value},0"
                if low <= value <= high:
                    self.assertEqual(notation.integer_list(job, text, 3, low, high), (1, value, 0))
                else:
                    with self.assertRaises(InvalidTurn):
                        notation.integer_list(job, text, 3, low, high)

    def test_narrow_closed_ranges(self):
        job = make_job(5)
        for low, high in ((-27, 13), (12, 23), (-23, -12), (0, 0)):
            for value in {low - 1, low, low + 1, high - 1, high, high + 1}:
                with self.subTest(low=low, high=high, value=value):
                    if low <= value <= high:
                        self.assertEqual(notation.integer_list(job, str(value), 1, low, high), (value,))
                    else:
                        with self.assertRaises(InvalidTurn):
                            notation.integer_list(job, str(value), 1, low, high)

    def test_canonical_spelling_and_complete_consumption(self):
        job = make_job()
        for text in ("", "-", "+1", "-0", "00", "01", "-01", " 1", "1 ", "1\t", "1\n",
                     "−1", "١", "１", "1\x00", "1.0", "1_0", "1e0", "1，2", "1, 2",
                     ",1", "1,", "1,,2", "1,2,", "1,2,3", "1,-", "1\n,2", "1,2x", "1"):
            with self.subTest(text=text):
                arity = 2 if "," in text or text == "1" else 1
                with self.assertRaises(InvalidTurn):
                    notation.integer_list(job, text, arity, -99, 99)
        self.assertEqual(notation.integer_list(job, "1,-2", 2, -99, 99), (1, -2))

    def test_arity_and_invalid_local_limits(self):
        job = make_job(4)
        for size in (2, 3, 4):
            text = ",".join(repeat("1", size))
            if size == 3:
                self.assertEqual(notation.integer_list(job, text, 3, -9, 9), (1, 1, 1))
            else:
                with self.assertRaises(InvalidTurn):
                    notation.integer_list(job, text, 3, -9, 9)
        for limits in ((0, -1, 1), (True, -1, 1), (1, 1, 0),
                       (1, -(2**63) - 1, 1), (1, 0, 2**63)):
            with self.assertRaises(InvalidRules):
                notation.integer_list(job, "1", *limits)

    def test_digit_and_scan_lengths(self):
        job = make_job()
        low, high = -(2**63), 2**63 - 1
        for text in ("-123456789012345678", str(low)):
            self.assertEqual(notation.integer_list(job, text, 1, low, high), (int(text),))
        for text in ("-12345678901234567890", "9" * 5000):
            with self.assertRaises(InvalidTurn):
                notation.integer_list(job, text, 1, low, high)

        for level, factor in enumerate(FACTORS):
            job = make_job(0, level=level)
            limit = 8192 * factor
            arity = limit // 2
            for delta, first in ((-1, "0"), (0, "-1"), (1, "-10")):
                with self.subTest(level=level, delta=delta):
                    text = first + ",0" * (arity - 1)
                    self.assertEqual(len(text), limit + delta)
                    if delta > 0:
                        with self.assertRaises(InvalidTurn):
                            notation.integer_list(job, text, arity, -10, 10)
                    else:
                        values = notation.integer_list(job, text, arity, -10, 10)
                        self.assertEqual(len(values), arity)
                        self.assertEqual((values[0], values[-1]), (int(first), 0))


class SpanTests(TestCase):
    def test_decoder_preserves_typed_errors(self):
        job = make_job()
        for error_type in (InvalidRules, InvalidCommitment, Pending):
            for boundary in (lambda decode: notation.decode_span(job, (0,), decode, 1),
                             notation.check_tokenizer_mapping):
                with self.subTest(error=error_type, boundary=boundary):
                    error = error_type("decoder")
                    with self.assertRaises(error_type) as caught:
                        boundary(Mock(side_effect=error))
                    self.assertIs(caught.exception, error)

    def test_ordinary_id_endpoints_and_length(self):
        job = make_job()
        for token in (-1, 0, 1, 154818, 154819, 154820, 154827, 154842, 154856, True):
            with self.subTest(token=token):
                decode = Mock(return_value="x")
                ids = (token,)
                if type(token) is int and 0 <= token <= 154819:
                    self.assertEqual(notation.decode_span(job, ids, decode, 1), "x")
                    decode.assert_called_once_with(ids, 1)
                else:
                    with self.assertRaises(InvalidTurn):
                        notation.decode_span(job, ids, decode, 1)
                    decode.assert_not_called()

        for level, factor in enumerate(FACTORS):
            job = make_job(0, level=level)
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    ids = (0,) * (128 * factor + delta)
                    decode = Mock(return_value="!" * len(ids))
                    if delta > 0:
                        with self.assertRaises(InvalidTurn):
                            notation.decode_span(job, ids, decode, len(ids))
                        decode.assert_not_called()
                    else:
                        self.assertEqual(len(notation.decode_span(job, ids, decode, len(ids))), len(ids))
                        decode.assert_called_once_with(ids, len(ids))

    def test_decoded_and_remaining_byte_limits(self):
        def decode(ids, budget):
            # Two synthetic pieces can represent every length we need to test.
            size = 16 * ids[0] + ids[1]
            if size > budget:
                raise ValueError("decoded bytes")
            return "a" * size

        for level, factor in enumerate(FACTORS):
            job = make_job(0, level=level)
            limit = 8192 * factor
            for delta in (-1, 0, 1):
                size = limit + delta
                with self.subTest(level=level, delta=delta):
                    ids = divmod(size, 16)
                    if delta > 0:
                        with self.assertRaises(InvalidTurn):
                            notation.decode_span(job, ids, decode, limit)
                        with self.assertRaises(InvalidTurn):
                            notation.decode_span(job, ids, lambda *_: "a" * size, limit)
                        with self.assertRaises(InvalidRules):
                            notation.decode_span(job, (), decode, limit + 1)
                    else:
                        self.assertEqual(len(notation.decode_span(job, ids, decode, limit)), size)
                        self.assertEqual(len(notation.decode_span(job, ids, decode, size)), size)

        decode = Mock(return_value="")
        self.assertEqual(notation.decode_span(job, (), decode, 0), "")
        decode.assert_called_once_with((), 0)
        decode.reset_mock()
        with self.assertRaises(InvalidRules):
            notation.decode_span(job, (), decode, -1)
        decode.assert_not_called()

    def test_preserves_complete_text_and_counts_utf8_bytes(self):
        job = make_job()
        ids = (1, 2)
        text = " e\u0301漢🙂\r\n"
        size = len(text.encode("utf-8"))
        decode = Mock(return_value=text)
        with self.assertRaises(InvalidTurn):
            notation.decode_span(job, ids, decode, size - 1)
        for budget in (size, size + 1):
            decode.reset_mock()
            self.assertEqual(notation.decode_span(job, ids, decode, budget), text)
            decode.assert_called_once_with(ids, budget)

    def test_malformed_utf8_unused_piece_and_pending(self):
        job = make_job()
        for decode in (Mock(side_effect=ValueError("unused piece")),
                       lambda *_: b"\xff".decode("utf-8"),
                       lambda *_: "\ud800",
                       lambda *_: b"x"):
            with self.assertRaises(InvalidTurn):
                notation.decode_span(job, (0,), decode, 4)
        with self.assertRaises(Pending):
            notation.decode_span(job, (0,), Mock(side_effect=Pending("tokenizer")), 4)


class TokenizerMappingTests(TestCase):
    def test_witness_spells_graphic_text_and_verified_spaces_with_answer_stops(self):
        def decode(ids, budget):
            self.assertEqual(len(ids), budget)
            return "".join(" " if token == 220 else chr(token + 33) for token in ids)

        text = "$0 -3 * !~"
        for stop in (154820, 154827):
            with self.subTest(stop=stop):
                self.assertEqual(witness_ids(text, decode, stop=stop),
                                 (154842, 3, 15, 220, 12, 18, 220, 9, 220, 0, 93, stop))
        for text in ("\t", "é", "x\n", "\x7f"):
            with self.subTest(text=text), self.assertRaises(InvalidRules):
                witness_ids(text, decode)
        with self.assertRaises(InvalidRules):
            witness_ids("x", decode, stop=154829)
        with self.assertRaises(InvalidRules):
            witness_ids("$0 1 +", lambda ids, budget: "x" if ids == (220,) else decode(ids, budget))

    def test_checks_every_graphic_id_and_space_as_single_pieces(self):
        def decode(ids, budget):
            self.assertEqual(budget, 1)
            self.assertEqual(len(ids), 1)
            return " " if ids == (220,) else chr(ids[0] + 33)

        checked = Mock(side_effect=decode)
        notation.check_tokenizer_mapping(checked)
        self.assertCountEqual([c.args[0] for c in checked.call_args_list],
                              [(i,) for i in range(94)] + [(220,)])
        for bad in (0, 47, 93, 220):
            with self.subTest(bad=bad):
                def wrong(ids, budget):
                    return "?" if ids == (bad,) else decode(ids, budget)

                with self.assertRaises(InvalidRules):
                    notation.check_tokenizer_mapping(wrong)
        with self.assertRaises(InvalidRules):
            notation.check_tokenizer_mapping(Mock(side_effect=ValueError("missing piece")))

    def test_pinned_tokenizer_mapping_when_available(self):
        configured = os.environ.get("NACRE_TOKENIZER_JSON")
        path = (Path(configured) if configured else Path(__file__).resolve().parents[4]
                / ".local/inputs/tokenizer/tokenizer.json")
        if not configured and not path.is_file():
            self.skipTest("local pinned tokenizer is unavailable")
        decode = pinned_decoder(path.read_bytes())
        notation.check_tokenizer_mapping(decode)
        job = make_job()
        # The pinned pieces 127 and 102 contain the two bytes of U+00E9.
        self.assertEqual(notation.decode_span(job, (220, 127, 102), decode, 3), " é")
        with self.assertRaises(InvalidTurn):
            notation.decode_span(job, (127,), decode, 2)
