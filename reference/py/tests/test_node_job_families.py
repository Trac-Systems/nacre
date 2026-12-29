"""The Python side of the generated-family to node cross-check.

The Rust differential test drives the Python runner over a pipe. These
tests check recorded draws, the expected verdict of each worked case on
P-I, the node row codec and the binary channel framing on the Python side.
"""
from dataclasses import replace
from functools import cache
from io import BytesIO
from os import environ
from pathlib import Path
import struct
from unittest import SkipTest, TestCase

from reference.py import cross_node_jobs as x1
from reference.py.nacre_ref.families import generate
from reference.py.nacre_ref.families.api import Counter, InputSink, InvalidCommitment, InvalidRules
from reference.py.nacre_ref.families.stream import open_streams
from reference.py.nacre_ref.guards import pinned_decoder
from reference.py.nacre_ref.nbe import H
from reference.py.nacre_ref.outcome import FamilyNotImplemented, GenerationKey, Registry

SEED = bytes(range(32))
MODELS = (b"\x21" * 32, b"\x22" * 32, b"\x23" * 32)

# The verdict or first rejecting layer each worked case must reach.
EXPECTED = {
    x1.POSITIVE: x1.PASS, x1.CLAIM_FLIP: x1.VERDICT, x1.THINKING: x1.PASS,
    x1.MULTIBYTE_THINKING: x1.PASS, x1.BROKEN_UTF8: x1.FAIL, x1.ALT_STOP_CASE: x1.PASS,
    x1.WRONG_STOP: x1.FAIL, x1.AT_ALLOWANCE: x1.PASS, x1.OVER_ALLOWANCE: x1.SHAPE,
    x1.EXHAUSTED: x1.FAIL, x1.REPEATED_CLOSE: x1.FAIL, x1.LAST_TURN_ERROR: x1.FAIL,
    x1.TRUNCATED_CASE: x1.TRUNCATED, x1.EXTENDED_CASE: x1.EXTENDED, x1.UNSHOWN: x1.FAIL,
    x1.INVALID_ACTION: x1.FAIL, x1.INVALID_ACTION_CONTINUED: x1.EXTENDED, x1.EMPTY_ANSWER: x1.FAIL,
    x1.NO_CLOSE: x1.FAIL, x1.EXHAUSTED_CONTINUATION: x1.FAIL, x1.DECODED_AT_LIMIT: x1.PASS,
    x1.DECODED_OVER: x1.FAIL, x1.BELOW_ALLOWANCE: x1.PASS, x1.DECODED_BELOW: x1.PASS,
}


@cache
def tokenizer():
    directory = Path(environ.get("NACRE_TEXT_TOKENIZER_DIR", ".local/inputs/tokenizer"))
    path = Path(environ.get("NACRE_TOKENIZER_JSON", directory / "tokenizer.json"))
    if not path.is_file():
        raise SkipTest("locally pinned tokenizer is unavailable")
    return path.read_bytes()


def synthetic_base(seed, pool=b"\x5a" * 32):
    """Build the same shape-valid Draw 1 receipt as the Rust test, with distinct rows."""
    rows = bytearray()
    index = 0
    for kind, quota in enumerate(x1.QUOTAS):
        for i in range(quota):
            family = struct.pack("<Q", index) + seed[:8] + bytes(16)
            problem = family[:31] + b"\x01"
            rows += struct.pack("<BI", kind, i) + family + problem + struct.pack("<I", 0)
            index += 1
    return struct.pack("<H", 1) + seed + pool + b"\x88\x0c" + bytes(rows)


def panel(levels, scale, enabled=0xFFFF_FFFF, seed=SEED):
    return x1.Panel(seed, scale, enabled, levels, synthetic_base(seed), MODELS)


def band(p, family, level):
    return next(b for b in p.schedule.bands if (b.family.id, b.level) == (family, level))


class RecordedDraws(TestCase):
    def test_tape_matches_plain_streams_and_the_indexed_words(self):
        p = panel((1,) * 32, 2)
        for family in (0, 1, 2, 3, 7, 19, 31):
            for level in (0, 1):
                with self.subTest(family=family, level=level):
                    job = p.job(band(p, family, level).first + 3)
                    prompt, _, streams = x1.build(job)
                    plain = []
                    sink = InputSink(job, plain.extend)
                    source = open_streams(job)
                    generate(job, source, sink)
                    self.assertEqual(prompt, plain)
                    words = streams.counters.snapshot()[Counter.WORDS]
                    self.assertEqual(words, source.counters.snapshot()[Counter.WORDS])
                    self.assertEqual(len(streams.tape), 17 * words)
                    following = {}
                    for stream, index, n, value in struct.iter_unpack("<BIQI", streams.tape):
                        self.assertEqual(index, following.get(stream, 0))
                        following[stream] = index + 1
                        if n:
                            self.assertEqual(value, job.key.pick(stream, index, n))
                        else:
                            self.assertEqual(value, 0)

    def test_substituted_key_is_rejected_before_any_draw(self):
        p = panel((1,) * 32, 2)
        position = band(p, 7, 1).first + 3
        key = p.job(position).key
        for other in (replace(key, ordinal=4), replace(key, level=0), replace(key, family=8),
                      replace(key, seed=bytes(32)), replace(key, generator=2)):
            with self.subTest(key=other), self.assertRaises(InvalidCommitment):
                x1.Job(p.schedule, SEED, position,
                       settings=x1.SETTINGS, claimed_key=other)
        self.assertEqual(x1.Job(p.schedule, SEED, position, settings=x1.SETTINGS, claimed_key=key).key, key)

    def test_classify_names_each_rejecting_layer(self):
        key = GenerationKey(1, SEED, 0, 0, 0)
        for error, expected in (
            (InvalidCommitment("generated history verdict differs"), x1.VERDICT),
            (InvalidCommitment("generated history length"), x1.SHAPE),
            (InvalidCommitment("generated history ID range"), x1.SHAPE),
            (InvalidCommitment("missing generated history ID"), x1.TRUNCATED),
            (InvalidCommitment("extra generated history IDs"), x1.EXTENDED),
            (InvalidCommitment("generated history verdict"), x1.OTHER),
            (InvalidRules("generated input size"), x1.RULES),
            (FamilyNotImplemented(key), x1.UNSUPPORTED),
            (x1.Pending("missing generated exam inputs"), x1.PENDING),
        ):
            with self.subTest(error=str(error)):
                self.assertEqual(x1.classify(error), expected)


class WorkedCases(TestCase):
    @classmethod
    def setUpClass(cls):
        raw = tokenizer()
        cls.decode = staticmethod(pinned_decoder(raw))
        cls.pieces = x1.byte_pieces(raw)

    def test_every_case_reaches_its_prescribed_verdict_on_p_i(self):
        seen = set()
        for family, level in ((0, 0), (1, 1), (2, 0), (3, 0), (10, 2), (17, 0), (28, 1)):
            p = panel((level,) * 32, 2 if level else 1)
            job = p.job(band(p, family, level).first)
            prompt, state, _ = x1.build(job)
            witness = x1._witness(family)(job, state)
            for code, claim, ids in x1.worked_cases(job, state, witness, self.pieces):
                with self.subTest(family=family, level=level, case=code):
                    outcome, counters, consumed = x1.check(job, ids, claim, self.decode)
                    self.assertEqual(outcome, EXPECTED[code])
                    if outcome == x1.SHAPE:
                        # Rejected before construction: nothing consumed or counted.
                        self.assertEqual((tuple(consumed), any(counters.snapshot().values())), ((), False))
                    else:
                        self.assertEqual(tuple(consumed[:len(prompt)]), tuple(prompt))
                    seen.add(code)
        self.assertEqual(seen, set(EXPECTED))

    def test_call_consumption_includes_every_scripted_reply(self):
        p = panel((0,) * 32, 1)
        job = p.job(band(p, 2, 0).first)
        prompt, state, _ = x1.build(job)
        witness = x1._witness(2)(job, state)
        outcome, _, consumed = x1.check(job, witness, x1.F, self.decode)
        self.assertEqual(outcome, x1.PASS)
        suffix = consumed[len(prompt):]
        frames = x1.frames(witness)
        replies = len(suffix) - len(witness)
        self.assertEqual(replies, 12 * (len(frames) - 1))
        self.assertEqual(sum(token == 154845 for token in suffix), len(frames) - 1)


class NodeRowsAndChannel(TestCase):
    def test_rows_reencode_and_reject_bad_ids_on_either_side(self):
        p = panel((0,) * 32, 1)
        position = band(p, 7, 0).first + 3
        row = p.row(1, position, 3, 0, 0, x1.SWEEP_A, x1.SWEEP_B)
        self.assertEqual(x1.read_row(p, 1, position, row), b"\0" + struct.pack("<I", len(row)) + row)
        first = 8 + 8 + 1 + 4 + 18 + 1
        second = first + 4 + 1 + 4
        for name, offset in (("first", first), ("second", second)):
            with self.subTest(side=name):
                bad = bytearray(row)
                bad[offset:offset + 4] = struct.pack("<I", 154880)
                self.assertEqual(x1.read_row(p, 1, position, bytes(bad))[0], 1)
        self.assertEqual(x1.read_row(p, 1, position + 1, row)[0], 1)

    def test_channel_round_trip_without_disk(self):
        raw = tokenizer()
        decode = pinned_decoder(raw)
        request = bytearray(b"P" + SEED + struct.pack("<II", 1, 1 << 7) + bytes(32))
        base = synthetic_base(SEED)
        request += struct.pack("<I", len(base)) + base + b"".join(MODELS)
        request += b"J" + struct.pack("<QB", 1544, 1)
        request += b"T" + struct.pack("<Q", 1544)
        request += b"Q"
        out = BytesIO()
        x1.serve(x1.Channel(BytesIO(bytes(request)), out), decode, x1.byte_pieces(raw), raw)
        replies = []
        reply = memoryview(out.getvalue())
        while reply:
            length, = struct.unpack_from("<I", reply)
            replies.append(bytes(reply[4:4 + length]))
            reply = reply[4 + length:]
        self.assertEqual(len(replies), 3)
        described = replies[0]
        rows, score_bytes, bands = struct.unpack_from("<QQI", described)
        self.assertEqual((rows, score_bytes, bands), (1560, 66 + 2 + 9 * 1560 + 1792, 1))
        expected = panel((0,) * 32, 1, enabled=1 << 7)
        self.assertEqual(described[-len(expected.draw.wire) - 4 - 32:-len(expected.draw.wire) - 4],
                         H("exam-items", expected.draw.wire))
        self.assertEqual(replies[1][0], 0)
        job = expected.job(1544)
        witness = x1._witness(7)(job, x1.build(job)[1])
        self.assertEqual(replies[2], struct.pack(f"<I{len(witness)}I", len(witness), *witness))

    def test_registry_mask_and_plan_bytes(self):
        p = panel(tuple(k % 8 for k in range(32)), 4)
        self.assertEqual(p.registry, Registry(tuple(replace(f, enabled=True) for f in Registry.launch().families)))
        self.assertEqual(p.plan.encode(p.registry), b"\x02\x00\x04\x00\x00\x00\x20" + bytes(k % 8 for k in range(32)))
        self.assertEqual(len(p.draw.wire), 112780 + 39)
