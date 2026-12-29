"""Typed generated objects and simulated calls."""

from unittest import TestCase
from unittest.mock import Mock

from ..consensus import Pending
from ..outcome import FACTORS
from ..scorer import F
from . import history, typed
from .api import (Answer, Call, Counter, Fail, HistoryResult, InvalidCommitment,
                  InvalidRules, InvalidTurn, Pass, Reply)
from .notation import ticket_reply
from .test_api import assert_refusal, make_job
from .test_history import Step, ascii_decode, call_ids, family, graphic_ids, options
from .test_notation import witness_ids


def call_body(name, *fields):
    def pieces(text):
        return tuple(220 if char == " " else ord(char) - 33 for char in text)

    ids = [154843, *pieces(name)]
    for key, value in fields:
        ids.extend((154847, *pieces(key), 154848, 154849, *pieces(value), 154850))
    return (*ids, 154844)


def decode_ascii(ids):
    return ascii_decode(ids, len(ids))


class ObjectTests(TestCase):
    def setUp(self):
        self.job = make_job(3)

    def read(self, text, fields):
        return typed.read_object(self.job, Answer(text), fields)

    def test_exact_types_and_whitespace(self):
        text = ' \r{\t"z_0": false, "n"\n:\t-21, "_x" : " {a}, b : true ", "yes":true}\r\n'
        result = self.read(text, {"z_0": bool, "n": int, "_x": str, "yes": bool})
        self.assertEqual(list(result), ["_x", "n", "yes", "z_0"])
        self.assertEqual(result, {"z_0": False, "n": -21, "_x": " {a}, b : true ", "yes": True})
        self.assertIs(type(result["z_0"]), bool)
        self.assertIs(type(result["n"]), int)
        self.assertEqual(self.read(" { } ", {}), {})

    def test_wrong_types_and_noncanonical_values(self):
        cases = {
            int: ('true', 'false', '"1"', 'null', '[]', '{}', '1.0', '1e0',
                  '+1', '-0', '00', '-01', '--1', '−1', '１２', '9' * 100),
            bool: ('0', '1', '"true"', 'True', 'FALSE', 'truefalse'),
            str: ('0', 'true', 'null', '[]', '{}', '"é"', '"<"', '">"',
                  '"a\\n"', '"\t"', '"a\\u0062"', '"a\\"b"'),
        }
        for kind, values in cases.items():
            for value in values:
                with self.subTest(kind=kind, value=value), self.assertRaises(InvalidTurn):
                    self.read('{"x":' + value + '}', {"x": kind})

    def test_signed_i32_limits(self):
        for value in (-2**31 - 1, -2**31, -2**31 + 1, 0, 2**31 - 2, 2**31 - 1, 2**31):
            with self.subTest(value=value):
                text = '{"x":' + str(value) + '}'
                if -2**31 <= value < 2**31:
                    self.assertEqual(self.read(text, {"x": int}), {"x": value})
                else:
                    with self.assertRaises(InvalidTurn):
                        self.read(text, {"x": int})

    def test_exact_schema_and_complete_consumption(self):
        fields = {"id": int, "value": int}
        text = '{"id":0,"value":1}'
        bad = ('', '{}', '{"id":0}', '{"id":0,"id":0}', '{"id":0,"value":1,"id":0}',
               '{"id":0,"value":1,"x":2}', '{"id":0,"value":1,}', '{"id":0 "value":1}',
               '{"id":0,"value" 1}', '{"id":0,value:1}', '{"id":0,"va\\u006cue":1}',
               '{"id":0,"value":1', '\ufeff' + text, '[' + text + ']',
               '\v' + text, text + '\f', text + ' x', text + '{}')
        for answer in bad:
            with self.subTest(answer=answer), self.assertRaises(InvalidTurn):
                self.read(answer, fields)
        self.assertEqual(self.read('{"value":1, "id":0}', fields), {"id": 0, "value": 1})
        for schema in ({"x": float}, {"x-y": int}, {10: int}):
            with self.subTest(schema=schema), self.assertRaises(InvalidRules):
                self.read(text, schema)

    def test_name_and_string_lengths(self):
        for length in (127, 128, 129):
            value = " " * length
            text = '{"x":"' + value + '"}'
            with self.subTest(length=length):
                if length <= 128:
                    self.assertEqual(self.read(text, {"x": str}), {"x": value})
                else:
                    with self.assertRaises(InvalidTurn):
                        self.read(text, {"x": str})
        self.assertEqual(self.read('{"x":""}', {"x": str}), {"x": ""})
        for length in (31, 32, 33):
            key = "a" * length
            text = '{"' + key + '":0}'
            with self.subTest(length=length):
                if length <= 32:
                    self.assertEqual(self.read(text, {key: int}), {key: 0})
                else:
                    with self.assertRaises(InvalidTurn):
                        self.read(text, {"a": int})

    def test_schema_field_count(self):
        for count in (15, 16, 17):
            expected = {f"x{i}": i for i in range(count)}
            text = "{" + ",".join(f'"{key}":{value}' for key, value in expected.items()) + "}"
            fields = dict.fromkeys(expected, int)
            with self.subTest(count=count):
                if count <= 16:
                    self.assertEqual(self.read(text, fields), expected)
                else:
                    with self.assertRaises(InvalidRules):
                        self.read(text, fields)

    def test_decoded_byte_cap_in_each_band(self):
        for level, factor in enumerate(FACTORS):
            job = make_job(3, level=level)
            fields = {"id": int, "value": int}
            text = '{"id":1000000,"value":2000000}'
            limit = 8192 * factor
            for delta in (-1, 0, 1):
                padded = Answer(text + " " * (limit + delta - len(text)))
                with self.subTest(level=level, delta=delta):
                    if delta <= 0:
                        self.assertEqual(typed.read_object(job, padded, fields),
                                         {"id": 1000000, "value": 2000000})
                    else:
                        with self.assertRaises(InvalidTurn):
                            typed.read_object(job, padded, fields)

    def test_retrieval_sheet_values_compare_exactly(self):
        fields = {"id": int, "value": int}
        # Derive the three queried records at indices 0, 63 and 17.
        records = ((1000000, 2000000),
                   (9999999 - 63, 1000000 + 63),
                   (3000000 + 17, 7777777))
        for (record_id, value), mutation in zip(records[:2], ("value", "id")):
            with self.subTest(record_id=record_id):
                expected = {"id": record_id, "value": value}
                text = f'{{"id":{record_id},"value":{value}}}'
                self.assertEqual(self.read(text, fields), expected)
                wrong = expected.copy()
                wrong[mutation] += 1
                self.assertNotEqual(self.read(f'{{"id":{wrong["id"]},"value":{wrong["value"]}}}', fields),
                                    expected)
        record_id, value = records[2]
        self.assertEqual(self.read(f'{{"id":{record_id},"value":{value}}}', fields),
                         {"id": record_id, "value": value})
        with self.assertRaises(InvalidTurn):
            self.read(f'{{"id":{record_id},"value":{value},"id":{record_id}}}', fields)

    def test_history_checks_full_object_for_both_answer_stops(self):
        fields = {"id": int, "value": int}
        expected = {"id": 1000000, "value": 2000000}

        def checker(job, answer, state, counters):
            return Pass() if typed.read_object(job, answer, fields) == expected else Fail()

        for stop in (154820, 154827):
            for suffix in (" ", ' {"id":1000000}'):
                text = '{"value":2000000,"id":1000000}' + suffix
                ids = witness_ids(text, ascii_decode, stop=stop)
                opts = options(self.job)
                with self.subTest(stop=stop, suffix=suffix), family(
                    self.job, checker, prompt=(0,) * self.job.reservations.input_ids,
                ):
                    result = history.replay(self.job, ids, **opts)
                    self.assertEqual(result, HistoryResult(F if suffix == " " else 0, ids))
                    self.assertEqual(opts["check_counters"].snapshot()[Counter.DECODED_BYTES], len(text))

    def test_worked_example_3c_rejects_equal_duplicate_in_history(self):
        fields = {"id": int, "value": int}
        expected = {"id": 3000017, "value": 7777777}

        def checker(job, answer, state, counters):
            return Pass() if typed.read_object(job, answer, fields) == expected else Fail()

        for stop in (154820, 154827):
            for suffix, value in (("", F), (',"id":3000017', 0)):
                text = '{"id":3000017,"value":7777777' + suffix + '}'
                ids = witness_ids(text, ascii_decode, stop=stop)
                with self.subTest(stop=stop, suffix=suffix), family(
                    self.job, checker, prompt=(0,) * self.job.reservations.input_ids,
                ):
                    self.assertEqual(history.replay(self.job, ids, claimed_value=value, **options(self.job)),
                                     HistoryResult(value, ids))


class CallTests(TestCase):
    def setUp(self):
        self.job = make_job(2)

    def read(self, ids, decode=decode_ascii):
        return typed.read_call(self.job, Call(ids, decode))

    def test_complete_spans_and_raw_values(self):
        decode = Mock(side_effect=decode_ascii)
        ids = call_body("_a9", ("z", "false"), ("x", "12"), ("s", " 154844 "), ("e", ""))
        name, args = self.read(ids, decode)
        self.assertEqual(name, "_a9")
        self.assertEqual(list(args), ["e", "s", "x", "z"])
        self.assertEqual(args, {"z": "false", "x": "12", "s": " 154844 ", "e": ""})
        spans = ("_a9", "z", "false", "x", "12", "s", " 154844 ", "e")
        self.assertEqual([decode_ascii(entry.args[0]) for entry in decode.call_args_list], list(spans))
        self.assertEqual(self.read(call_body("a")), ("a", {}))
        self.assertEqual(self.read(call_ids()[1:-1]), ("a", {"x": "10000000"}))

    def test_x_requires_canonical_i32(self):
        for value in ("", "true", "false", " 12", "12 ", "+1", "-0", "00", "-01",
                      "1.0", "1e0", "-2147483649", "2147483648"):
            with self.subTest(value=value), self.assertRaises(InvalidTurn):
                self.read(call_body("a", ("x", value)))
        for value in ("-2147483648", "-1", "0", "1", "2147483647"):
            with self.subTest(value=value):
                self.assertEqual(self.read(call_body("a", ("x", value))), ("a", {"x": value}))

    def test_delimiter_order_and_full_consumption(self):
        valid = call_ids()[1:-1]
        bad = [valid[:end] for end in range(len(valid))]
        bad.extend((valid + (0,), valid + valid, (154842, *valid), (*valid, 154829),
                    (*graphic_ids("154843"), *valid[1:]), (*valid[:-1], *graphic_ids("154844"))))
        for index, token in enumerate(valid):
            if token >= 154820:
                bad.extend(valid[:index] + (wrong,) + valid[index + 1:]
                           for wrong in (154820, 154841, 154842, 154855, 154879))
        for token in (-1, True, 1.0, 154820, 154829, 154842, 154847, 154880):
            bad.append((*valid[:7], token, *valid[7:]))
        for ids in bad:
            with self.subTest(ids=ids), self.assertRaises(InvalidTurn):
                self.read(ids)

    def test_bad_names_keys_and_duplicates(self):
        for name in ("", "9n", "-a", "a b", "a.b"):
            with self.subTest(name=name), self.assertRaises(InvalidTurn):
                self.read(call_body(name))
            with self.subTest(key=name), self.assertRaises(InvalidTurn):
                self.read(call_body("a", (name, "1")))
        for duplicate in ("1", "2"):
            with self.subTest(duplicate=duplicate), self.assertRaises(InvalidTurn):
                self.read(call_body("a", ("x", "1"), ("x", duplicate)))

    def test_worked_example_2a_rejects_equal_duplicate_before_continuing(self):
        body = call_body("a", ("x", "10000000"), ("x", "10000000"))
        ids = (154842, *body, 154829)

        def checker(job, turn, state, counters):
            typed.read_call(job, turn)
            return Reply(ticket_reply(10_000_001), Step(1))

        opts = options(self.job, decode=Mock(side_effect=ascii_decode))
        with family(self.job, checker):
            self.assertEqual(history.replay(self.job, ids, claimed_value=0, **opts), HistoryResult(0, ids))
        spans = [decode_ascii(entry.args[0]) for entry in opts["decode"].call_args_list]
        self.assertEqual(spans, ["a", "x", "10000000", "x", "10000000"])
        self.assertEqual(opts["check_counters"].snapshot()[Counter.DECODED_BYTES], 19)
        self.assertEqual(opts["check_counters"].snapshot()[Counter.TURNS], 1)

    def test_call_name_key_and_value_lengths(self):
        for length in (31, 32, 33):
            name = "_" + "a" * (length - 1)
            ids = call_body(name, (name, "0"))
            with self.subTest(length=length):
                if length <= 32:
                    self.assertEqual(self.read(ids), (name, {name: "0"}))
                else:
                    with self.assertRaises(InvalidTurn):
                        self.read(ids)
                    with self.assertRaises(InvalidTurn):
                        self.read(call_body("a", (name, "0")))
        job = make_job(2, level=1)
        for length in (127, 128, 129):
            value = " " * length
            call = Call(call_body("a", ("s", value)), decode_ascii)
            with self.subTest(length=length):
                if length <= 128:
                    self.assertEqual(typed.read_call(job, call), ("a", {"s": value}))
                else:
                    with self.assertRaises(InvalidTurn):
                        typed.read_call(job, call)

    def test_value_alphabet(self):
        ids = call_body("a", ("s", "v"))
        for value in ("é", "\ud800", "\x00", "\n", "<tag>", '"', "\\"):
            def decode(span):
                text = decode_ascii(span)
                return value if text == "v" else text

            with self.subTest(value=value), self.assertRaises(InvalidTurn):
                self.read(ids, decode)

    def test_call_field_count(self):
        job = make_job(2, level=7)
        name = "n" * 32
        for count in (15, 16, 17):
            expected = {f"x{i:031}": "a" * 128 for i in range(count)}
            ids = call_body(name, *expected.items())
            with self.subTest(count=count):
                if count <= 16:
                    self.assertEqual(typed.read_call(job, Call(ids, decode_ascii)), (name, expected))
                else:
                    with self.assertRaises(InvalidTurn):
                        typed.read_call(job, Call(ids, decode_ascii))

    def test_body_reserves_close_and_stop_in_each_band(self):
        for level, factor in enumerate(FACTORS):
            job = make_job(2, level=level)
            limit = 128 * factor
            for delta in (-1, 0, 1):
                # Spell the same name with a synthetic many-piece encoding.
                pieces = (0,) * (limit + delta - 4)
                ids = (154843, *pieces, 154844)
                decode = Mock(return_value="a")
                call = Call(ids, decode)
                with self.subTest(level=level, delta=delta):
                    if delta <= 0:
                        self.assertEqual(typed.read_call(job, call), ("a", {}))
                        decode.assert_called_once_with(pieces)
                    else:
                        with self.assertRaises(InvalidTurn):
                            typed.read_call(job, call)
                        decode.assert_not_called()

    def test_decoder_failures(self):
        ids = call_body("a")
        for failure, expected in ((UnicodeError, InvalidTurn), (Pending, Pending),
                                  (InvalidRules, InvalidRules), (InvalidCommitment, InvalidCommitment)):
            with self.subTest(failure=failure), self.assertRaises(expected):
                self.read(ids, Mock(side_effect=failure("decode")))
        with self.assertRaises(InvalidTurn):
            self.read(ids, Mock(return_value=b"a"))

    def test_history_charges_thinking_and_call_bytes_across_turns(self):
        for level, factor in enumerate(FACTORS):
            job = make_job(2, level=level)
            turns = 3 + level
            limit = 8192 * factor
            frame = call_ids()
            pad = (1000,)
            ids = frame * (turns - 1) + pad + frame
            for delta in (-1, 0, 1):
                with self.subTest(level=level, delta=delta):
                    def decode(span, budget):
                        if tuple(span) == pad:
                            size = limit + delta - 10 * turns
                            self.assertLessEqual(size, budget)
                            return " " * size
                        return ascii_decode(span, budget)

                    def checker(current_job, turn, state, counters):
                        self.assertEqual(typed.read_call(current_job, turn), ("a", {"x": "10000000"}))
                        if state.number == turns - 1:
                            self.assertEqual(counters.snapshot()[Counter.DECODED_BYTES], limit + delta)
                            return Pass()
                        return Reply(ticket_reply(10_000_000), Step(state.number + 1))

                    opts = options(job, decode=decode)
                    with family(job, checker) as (_, check):
                        result = history.replay(job, ids, **opts)
                        self.assertEqual(result, HistoryResult(0 if delta > 0 else F, ids))
                        self.assertEqual(check.call_count, turns - int(delta > 0))
                    counts = opts["check_counters"].snapshot()
                    self.assertEqual(counts[Counter.TURNS], turns)
                    self.assertEqual(counts[Counter.OUTPUT_IDS], 18 * turns + 1)
                    self.assertEqual(counts[Counter.DECODED_BYTES],
                                     limit - 7 if delta > 0 else limit + delta)


class RefusalTests(TestCase):
    def test_unsupported_jobs_refuse_before_parsing(self):
        for job in (make_job(2), make_job(3, generator=2), make_job(32)):
            with self.subTest(key=job.key):
                assert_refusal(self, job, typed.read_object, Answer(""), {"id": int})
        for job in (make_job(3), make_job(2, generator=2), make_job(32)):
            with self.subTest(key=job.key):
                decode = Mock()
                assert_refusal(self, job, typed.read_call, Call((), decode))
                decode.assert_not_called()
