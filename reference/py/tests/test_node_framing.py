"""Python header, body and availability framing on isolated histories."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
from gc import collect
from io import BytesIO
import os
from tempfile import TemporaryDirectory, TemporaryFile
import tracemalloc
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from weakref import ref

from reference.py.nacre_ref.admission import AdmissionRules, read_authority
from reference.py.nacre_ref.capacity import Capacity, CapacityRules
from reference.py.nacre_ref.catalog import QUOTAS
from reference.py.nacre_ref.consensus import (PROFILE_TEST_NET, Body, Header, Pending, TestBlockPins, TestHeader, V6, V7,
                                              item_total, package_length, solves, work_key_height)
from reference.py.nacre_ref.crypto import TestKey, read_proof, read_rule, verify_digest
from reference.py.nacre_ref.edits import fixture
from reference.py.nacre_ref.grants import MiningProof
from reference.py.nacre_ref.nbe import (EMPTY, H, MAX_U64, MAX_U128, HashSink, Reader,
                                       SpanReader, V1, Z, blob, i64, option, root, seq,
                                       u8, u16, u32, u64, u128, varint)
from reference.py.nacre_ref.node_stream import (PACKAGE_MEMORY, PART_BYTES, PIN_MEMORY, STREAM_MEMORY,
    IntakeLimits, Reservations, Resources, Seekable, Span, open_package, package_root,
    part_count, probe_header, read_row_span, retain, row_bounds)
from reference.py.nacre_ref.outcome import Plan, Registry, Schedule

NET = PROFILE_TEST_NET
GENESIS, RULES, PARAMETERS, POOL, GUARDS, DRAW, TRANSITION, GRANT = (
    H(tag, b"P4 isolated framing fixture") for tag in
    ("genesis", "rules", "parameters", "exam-pool", "exam-suites", "exam-items", "transition", "account"))
PINS = TestBlockPins(NET, GENESIS, RULES, PARAMETERS, POOL, GUARDS, 65536, 8192)
SCHEDULE = Plan(1, (0,) * 32).schedule(Registry(tuple(replace(family, enabled=True)
                                             for family in Registry.launch().families)))
STORED = Schedule((), 1544)
LIMITS = IntakeLimits.from_capacity(Capacity(), CapacityRules(), (), admission=AdmissionRules(),
                                    slots=4, segments=4, transactions=8192)


class ShortInput(BytesIO):
    def __init__(self, data, quantum=7):
        super().__init__(data)
        self.quantum = quantum
        self.calls = 0

    def readinto(self, window):
        self.calls += 1
        return super().readinto(window[:self.quantum])


def part_oracle(wire):
    return root(wire[i:i + PART_BYTES] for i in range(0, len(wire), PART_BYTES))


def header(raw, *, item_count=0, payloads=(), item_root=None, version=V7, tx_count=0):
    full = raw + b"".join(payloads)
    header_type = TestHeader if version == V7 else Header
    return header_type(NET, GENESIS, 1, GENESIS, 600000, 8, Z, RULES, PARAMETERS, POOL, GUARDS,
                       Z, Z, tx_count, EMPTY, EMPTY, EMPTY, item_count,
                       EMPTY if item_root is None else item_root, 0, 17180, 0,
                       H("block-body", raw), 0, len(full), part_oracle(full))


def opening(key, payload, *, length=None, version=V7, quality=0, credit=0, gain=0):
    core = (version + NET + GENESIS + u64(1) + u64(0) + Z + key.account + DRAW + Z
            + H("edit-payload", payload) + u64(len(payload) if length is None else length) + u32(0))
    return core + key.authority(NET, "reveal-sign", core) + i64(quality) + u64(credit) + u64(gain) + Z


def improvement(edits):
    return GENESIS + u64(1)*3 + GENESIS + Z + Z + DRAW + V1 + seq((Z,)*4) + Z + seq(edits)


def rows(schedule, comparison, *, version=V7, full=False):
    pos = 0
    for kind, count in enumerate(QUOTAS):
        checks = 2 if kind == 16 else int(kind in (9, 15))
        for ordinal in range(count):
            yield row(comparison, pos, kind, ordinal, checks, 64 if full else 1, version)
            pos += 1
    for band in schedule.bands:
        for ordinal in range(band.quota):
            yield row(comparison, band.first + ordinal, 25, ordinal, 0,
                      band.output_ids if full else 1, version)


def row(comparison, pos, kind, ordinal, checks, history, version):
    position = u64(pos) if version == V7 else u16(pos)
    score = u64(0) + seq(u64(0) for _ in range(checks))
    tail = seq(u32(0) for _ in range(history)) * 2 if kind >= 17 else b""
    return u64(comparison) + position + u8(kind) + u32(ordinal) + score*2 + tail


def panel_root(groups):
    return root(H("exam-result", u16(3) + DRAW + Z + Z + raw) for group in groups for raw in group)


class FramingTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = TestKey(b"x" * 32, b"y" * 32)
        cls.payload = fixture(0).payload()
        cls.edit = opening(cls.key, cls.payload)
        cls.wide = tuple(rows(SCHEDULE, 1))
        cls.wide_max = tuple(rows(SCHEDULE, 1, full=True))

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.capacity = Resources(16 * 1024**2, 32 * 1024**2, 20)
        self.resources = Reservations(lambda: self.capacity, directory.name, chunk_bytes=4096)
        self.requests = []
        self.copies = {H("edit-payload", self.payload): self.payload}

    @contextmanager
    def lookup(self, owner):
        self.requests.append(owner)
        if owner not in self.copies:
            raise Pending("missing payload")
        raw = self.copies[owner]
        yield ShortInput(raw), len(raw)

    def package(self, raw, h, **kwargs):
        return open_package(ShortInput(raw, 113), len(raw), h, kwargs.pop("limits", LIMITS),
                            self.resources, pins=PINS if h._version == V7 else None,
                            payloads=self.lookup, **kwargs)

    def landing(self, *, edits=None, group=None, encoded_count=None, suffix=b"", item_count=None):
        group = self.wide if group is None else group
        edits = (self.edit,) if edits is None else edits
        encoded_count = varint(len(group)) if encoded_count is None else encoded_count
        raw = V7 + b"\x00\x00\x00\x01" + improvement(edits) + encoded_count + b"".join(group) + suffix
        h = header(raw, item_count=len(group) if item_count is None else item_count,
                   payloads=(self.payload,) * len(edits), item_root=panel_root((group,)))
        if len(edits) > 1:
            h = replace(h, bond=1)
            proof = MiningProof(GRANT, self.key.witness(NET, "score-attest", h.core + GRANT))
            h = replace(h, score_auth=proof)
        return raw, h

    def test_mixed_version_history_with_real_work_and_attestation(self):
        legacy = Body().encode()
        old = header(legacy, version=V6).mine(ids=(GENESIS,))
        old.check_work((GENESIS,), (0,), 8, NET)
        self.assertEqual(legacy, b"\x06" + bytes(6))
        self.assertEqual(Header.decode(old.encode()), old)
        self.assertEqual(Body.decode(legacy, header=old).encode(), legacy)
        with self.package(legacy, old) as package:
            self.assertEqual(b"".join(package.chunks()), legacy)

        raw, head = self.landing()
        active = replace(head, height=2, parent=old.id, time_ms=1200000, bond=1).mine(
            self.key, grant=GRANT, ids=(GENESIS, old.id))
        wire = active.encode()
        self.assertEqual((len(active.core), len(wire), active.item_count), (574, 3997, 2104))
        self.assertEqual(wire[:2], V7)
        self.assertEqual(active.id, H("block-header", wire))
        self.assertTrue(verify_digest(self.key.public, active.score_auth.signature, NET, "score-attest",
                                      H("score-core", wire[:574] + GRANT)))
        active.check_work((GENESIS, old.id), (0, 600000), 8, NET)
        self.assertEqual(probe_header(ShortInput(wire), len(wire), self.resources, pins=PINS), active)
        with self.assertRaisesRegex(ValueError, "version"):
            Header.decode(wire)
        with self.assertRaisesRegex(ValueError, "version"):
            PINS.decode_header(Reader(old.encode()))
        with self.package(raw, active, schedule=SCHEDULE) as package:
            self.assertEqual(package.ranges.rows.length, 91560)
            self.assertEqual([b"".join(span.chunks()) for span in package.rows()], list(self.wide))
        r = Reader(self.edit)
        core = r.take(230)
        auth = Reader(read_authority(r, AdmissionRules()))
        auth.version()
        self.assertEqual(auth.uint(1), 0)
        self.assertEqual(auth.option(lambda: read_rule(auth)), self.key.rule)
        sig, = read_proof(auth)
        self.assertTrue(verify_digest(self.key.public, sig, NET, "reveal-sign", H("reveal-core", core)))

    def test_header_width_tags_pins_and_counts(self):
        raw = V7 + bytes(5)
        self.assertEqual(raw, b"\x07" + bytes(6))
        h = header(raw)
        wire = h.encode()
        self.assertEqual(len(wire), 591)
        for cap in (590, 591, 592):
            source = ShortInput(wire)
            if cap < 591:
                with self.assertRaisesRegex(ValueError, "header length"):
                    probe_header(source, len(wire), self.resources, pins=replace(PINS, header_limit=cap))
                self.assertEqual(source.calls, 0)
            else:
                self.assertEqual(probe_header(source, len(wire), self.resources,
                                              pins=replace(PINS, header_limit=cap), expected_id=h.id), h)
        with self.assertRaisesRegex(Pending, "block-header copy"):
            probe_header(ShortInput(wire), len(wire), self.resources, pins=PINS, expected_id=Z)
        for network in (0, 1, 2, 3, 4, 5, 2**32-1):
            with self.subTest(network=network):
                if network < 4:
                    with self.assertRaises(ValueError):
                        replace(PINS, net=u32(network) + u32(0))
                else:
                    self.assertEqual(replace(PINS, net=u32(network) + u32(0)).net[:4], u32(network))
        with self.assertRaisesRegex(ValueError, "isolated"):
            from reference.py.nacre_ref.consensus import NET as FIXTURE_NET
            replace(PINS, net=FIXTURE_NET)
        for field in ("net", "genesis", "rules", "parameters", "pool", "guards"):
            wrong = u32(5) + u32(0) if field == "net" else b"\x01" * 32
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "test header pins"):
                PINS.decode_header(Reader(replace(h, **{field: wrong}).encode()))
        for version in (6, 7, 8):
            changed = u16(version) + wire[2:]
            if version == 7:
                self.assertEqual(PINS.decode_header(Reader(changed)), h)
            else:
                with self.assertRaisesRegex(ValueError, "version"):
                    PINS.decode_header(Reader(changed))
        proof = MiningProof(GRANT, b"\0" * 3374)
        bonded = replace(h, item_count=2104, bond=1, score_auth=proof).encode()
        for exact in (wire, bonded):
            for size, data in ((len(exact)-1, exact[:-1]), (len(exact), exact), (len(exact)+1, exact+b"\0")):
                src = ShortInput(data)
                if size == len(exact):
                    self.assertEqual(probe_header(src, size, self.resources, pins=PINS).encode(), exact)
                else:
                    with self.assertRaisesRegex(ValueError, "header length"):
                        probe_header(src, size, self.resources, pins=PINS)
                    self.assertEqual(src.calls, 0)
        for tag in (0, 1, 2):
            data = wire[:574] + u8(tag) + wire[575:]
            if tag == 0:
                self.assertEqual(PINS.decode_header(Reader(data)), h)
            else:
                with self.assertRaisesRegex(ValueError, "truncated|tag"):
                    PINS.decode_header(Reader(data))
        with self.assertRaisesRegex(ValueError, "mining proof"):
            PINS.decode_header(Reader(bonded[:607] + u8(1) + bonded[608:]))
        for limit in (8192, 65536):
            pins = replace(PINS, tx_limit=limit)
            for count in (limit-1, limit, limit+1):
                data = wire[:322] + u32(count) + wire[326:]
                if count <= limit:
                    self.assertEqual(pins.decode_header(Reader(data)).tx_count, count)
                else:
                    with self.assertRaises(ValueError):
                        pins.decode_header(Reader(data))
        for length in (6, 7, 8):
            data = replace(h, package_bytes=length).encode()
            if length < 7:
                with self.assertRaisesRegex(ValueError, "package length"):
                    PINS.decode_header(Reader(data))
            else:
                self.assertEqual(PINS.decode_header(Reader(data)).package_bytes, length)
        for offset in (326, 358, 390, 430):
            data = wire[:offset] + Z + wire[offset+32:]
            with self.assertRaisesRegex(ValueError, "empty .*root"):
                PINS.decode_header(Reader(data))
        bad_bond = wire[:558] + u128(1) + wire[574:]
        with self.assertRaisesRegex(ValueError, "attestation"):
            PINS.decode_header(Reader(bad_bond))

    def test_real_work_preconditions_and_threshold(self):
        h = header(V7 + bytes(5))
        threshold = (1 << 64) // h.work
        for y in (threshold-1, threshold, threshold+1):
            self.assertEqual(solves(u64(y) + Z[8:], h.work), y < threshold)
        for height, expect in ((2047, 0), (2048, 0), (2049, 1984)):
            self.assertEqual(work_key_height(height), expect)
        ids, times = (GENESIS,), (0,)
        with patch("reference.py.nacre_ref.consensus.work_hash") as kernel:
            for changed, expected in (
                (replace(h, parent=Z), "wrong-branch"), (replace(h, time_ms=0), "block time"),
                (replace(h, work=9), "block work"), (replace(h, height=2), ""),
            ):
                with self.assertRaisesRegex(ValueError, expected):
                    changed.check_work(ids, times, 8, NET)
            kernel.assert_not_called()

    def test_package_repetition_and_cross_join_part(self):
        edits = (self.edit, self.edit)
        group = [*self.wide, *rows(SCHEDULE, 2)]
        largest = (*self.wide_max, *rows(SCHEDULE, 2, full=True))
        prefix = 6 + len(improvement(edits)) + len(varint(len(group)))
        # Place the first part boundary inside the first genuine payload.
        budget = PART_BYTES - len(self.payload)//2 - prefix - sum(map(len, group))
        for i, (small, big) in enumerate(zip(group, largest, strict=True)):
            delta = len(big) - len(small)
            if delta <= budget:
                budget -= delta
                group[i] = big
            else:
                self.assertEqual(small[16], 25)
                tokens = min(budget//4, 252)
                before = min(tokens, 126)
                after = tokens - before
                group[i] = small[:39] + seq(u32(0) for _ in range(before+1)) + seq(
                    u32(0) for _ in range(after+1))
                break
        raw, h = self.landing(edits=edits, group=group)
        self.assertLess(len(raw), PART_BYTES)
        self.assertLess(PART_BYTES, len(raw) + len(self.payload))
        expected = raw + self.payload * 2
        with self.package(raw, h, schedule=SCHEDULE) as pkg:
            self.assertEqual(self.requests, [H("edit-payload", self.payload)])
            self.assertEqual(pkg.length, len(expected))
            for index in range(part_count(len(expected))):
                self.assertEqual(b"".join(pkg.part(index)), expected[index*PART_BYTES:(index+1)*PART_BYTES])
            self.assertEqual(b"".join(pkg.ranges.openings.chunks()), self.edit * 2)
            self.assertEqual(pkg.ranges.detached, 2 * len(self.payload))
            with self.assertRaisesRegex(ValueError, "part index"):
                b"".join(pkg.part(part_count(len(expected))))
        self.assertEqual(self.resources._used, [0, 0, 0])

    def test_copy_identity_signed_length_and_retry(self):
        raw, h = self.landing()
        owner = H("edit-payload", self.payload)
        self.copies[owner] = bytes([self.payload[0] ^ 1]) + self.payload[1:]
        with self.assertRaisesRegex(Pending, "edit-payload copy"):
            with self.package(raw, h, schedule=SCHEDULE):
                self.fail("wrong copy was exposed")
        self.assertEqual(self.resources._used, [0, 0, 0])
        self.copies[owner] = self.payload
        with self.package(raw, h, schedule=SCHEDULE) as pkg:
            self.assertEqual(b"".join(pkg.chunks()), raw + self.payload)
        after_retry = list(self.requests)
        with self.assertRaisesRegex(Pending, "block-body copy"):
            with self.package(raw[:-1] + bytes([raw[-1] ^ 1]), h, schedule=SCHEDULE):
                self.fail("wrong body copy was exposed")
        self.assertEqual(self.requests, after_retry)
        for delta in (-1, 0, 1):
            edit = opening(self.key, self.payload, length=len(self.payload) + delta)
            body, head = self.landing(edits=(edit,))
            head = replace(head, package_bytes=head.package_bytes + delta)
            if delta == 0:
                with self.package(body, head, schedule=SCHEDULE) as pkg:
                    self.assertEqual(pkg.length, len(body) + len(self.payload))
            else:
                with self.assertRaisesRegex(ValueError, "opening length"):
                    with self.package(body, head, schedule=SCHEDULE):
                        self.fail("signed length contradiction was exposed")
        self.assertEqual(self.resources._used, [0, 0, 0])

    def test_retained_copy_is_verified_before_framing(self):
        body = V7 + bytes(5)
        head = header(body)

        def faulty_write(file, data):
            file.write(bytes([data[0] ^ 1]) + data[1:])

        with patch("reference.py.nacre_ref.node_stream._write", side_effect=faulty_write):
            with self.assertRaisesRegex(Pending, "block-body copy"):
                with self.package(body, head):
                    self.fail("different retained bytes were exposed")
        self.assertEqual(self.resources._used, [0, 0, 0])
        self.assertEqual(self.requests, [])
        with self.package(body, head) as pkg:
            self.assertEqual(b"".join(pkg.chunks()), body)

    def test_impossible_count_and_outer_limits_before_row_scan_or_fetch(self):
        empty = V7 + bytes(4)
        bad_cases = [(empty + varint(MAX_U64), "item count"),
                     (empty + b"\x80\x00", "non-minimal varint"),
                     (empty + b"\x80"*9 + b"\x02", "varint overflow")]
        with patch("reference.py.nacre_ref.node_stream._read_row") as row_reader:
            for raw, stage in bad_cases:
                with self.subTest(stage=stage), self.assertRaisesRegex(ValueError, stage):
                    with self.package(raw, header(raw)):
                        self.fail("impossible body was exposed")
            good, h = self.landing()
            for count in (2103, 2104, 2105):
                if count != 2104:
                    with self.assertRaisesRegex(ValueError, "item count"):
                        with self.package(good, replace(h, item_count=count), schedule=SCHEDULE):
                            self.fail("mismatched item count")
            for delta in (-1, 0, 1):
                if delta:
                    with self.assertRaisesRegex(ValueError, "availability length"):
                        with self.package(good, replace(h, package_bytes=h.package_bytes+delta), schedule=SCHEDULE):
                            self.fail("wrong package length")
            with self.assertRaisesRegex(ValueError, "payload budget"):
                with self.package(good, h, schedule=SCHEDULE,
                                  limits=replace(LIMITS, payload_bytes=len(self.payload)-1)):
                    self.fail("payload over budget")
            with self.assertRaisesRegex(ValueError, "landing body length"):
                with self.package(good, h, schedule=SCHEDULE,
                                  landing_limits=replace(LIMITS, body_bytes=len(good)-1)):
                    self.fail("body over landing budget")
            # Rebind body ID and package root for one missing or surplus byte.
            small = self.landing(group=self.wide[:-1] + (self.wide[-1][:-1],))
            large = self.landing(group=self.wide_max, suffix=b"\0")
            for malformed in (small, large):
                with self.assertRaisesRegex(ValueError, "item span"):
                    with self.package(*malformed, schedule=SCHEDULE):
                        self.fail("impossible row byte span")
            row_reader.assert_not_called()
        self.assertEqual(self.requests, [])
        with self.package(good, h, schedule=SCHEDULE):
            pass
        self.assertEqual(self.requests, [H("edit-payload", self.payload)])

    def test_migration_shape_and_duplicate_row(self):
        correct = tuple(rows(STORED, 0))
        prefix = V7 + b"\x00\x00\x01" + TRANSITION + b"\x00" + varint(len(correct))
        duplicate = correct[:1] + correct[:1] + correct[2:]
        for group, stage in ((duplicate, "item order"), (correct, None)):
            raw = prefix + b"".join(group)
            h = header(raw, item_count=len(group), item_root=panel_root((group,)))
            if stage:
                with self.assertRaisesRegex(ValueError, stage):
                    with self.package(raw, h, transition=TRANSITION, migration=True):
                        self.fail("duplicate position")
            else:
                with self.package(raw, h, schedule=SCHEDULE, transition=TRANSITION, migration=True) as pkg:
                    self.assertEqual(pkg.ranges.schedule.rows, 1544)
                    self.assertEqual(pkg.ranges.rows.length, 64120)
        self.assertEqual(self.requests, [])

    def test_row_kinds_positions_and_each_history_bound(self):
        stored_end = 1543
        last_stored = self.wide[stored_end]
        first_generated = self.wide[1544]
        for index, template, kind in ((stored_end, last_stored, 24),
                                      (1544, first_generated, 25)):
            for delta in (-1, 0, 1):
                position = template[:8] + u64(index+delta) + template[16:]
                if delta:
                    group = self.wide[:index] + (position,) + self.wide[index+1:]
                    with self.assertRaisesRegex(ValueError, "item order"):
                        with self.package(*self.landing(group=group), schedule=SCHEDULE):
                            self.fail("unexpected item position")
            invalid_kind = template[:16] + u8(kind+1) + template[17:]
            group = self.wide[:index] + (invalid_kind,) + self.wide[index+1:]
            with self.assertRaisesRegex(ValueError, "tag"):
                with self.package(*self.landing(group=group), schedule=SCHEDULE):
                    self.fail("unknown item kind")
            end = 64 if kind == 24 else 128
            for side in (0, 1):
                for count in (0, 1, 2, end-1, end, end+1):
                    histories = [seq((u32(0),)), seq((u32(0),))]
                    histories[side] = seq(u32(0) for _ in range(count))
                    changed = template[:39] + b"".join(histories)
                    group = self.wide[:index] + (changed,) + self.wide[index+1:]
                    # Preserve the enclosing minimum when the selected history has no IDs.
                    if count == 0:
                        group = group[:-1] + (self.wide_max[-1],)
                    raw, head = self.landing(group=group)
                    if 0 < count <= end:
                        with self.package(raw, head, schedule=SCHEDULE):
                            pass
                    else:
                        with self.assertRaisesRegex(ValueError, "history count|length"):
                            with self.package(raw, head, schedule=SCHEDULE):
                                self.fail("invalid history count")
        # A conflicting ordinal is still well framed and has a fresh result ID.
        bad = first_generated[:17] + u32(1) + first_generated[21:]
        group = self.wide[:1544] + (bad,) + self.wide[1545:]
        with self.assertRaisesRegex(ValueError, "item ordinal"):
            with self.package(*self.landing(group=group), schedule=SCHEDULE):
                self.fail("unexpected generated ordinal")

    def test_tx_count_precedes_reader_and_body_tags(self):
        prefix = V7 + b"\x00"
        for count in (0, 1, 2):
            raw = prefix + varint(count) + b"\x00\x00\x00"
            reader = ShortInput(raw)
            h = header(raw, tx_count=1)
            callback = lambda _: self.fail("transaction reader ran before count check")
            expected = "transaction count" if count != 1 else "transaction reader"
            with self.assertRaisesRegex(ValueError if count != 1 else Pending, expected):
                with open_package(reader, len(raw), h, LIMITS, self.resources, pins=PINS,
                                  payloads=self.lookup, read_transaction=callback if count != 1 else None):
                    self.fail("incomplete transaction accepted")
        for index in (4, 5):
            good = bytearray(V7 + bytes(5))
            for tag in (0, 1, 2):
                good[index] = tag
                raw = bytes(good)
                if tag == 0:
                    with self.package(raw, header(raw)):
                        pass
                else:
                    with self.assertRaisesRegex(ValueError, "truncated|tag"):
                        with self.package(raw, header(raw)):
                            self.fail("impossible optional field")

    def test_registration_count_gate_and_transition_exclusion(self):
        for count in (0, 1, 2, MAX_U64-1, MAX_U64):
            wire = V7 + varint(count) + bytes(4)
            calls = []
            if count:
                with self.assertRaisesRegex(ValueError, "length"):
                    with self.package(wire, header(wire), limits=replace(LIMITS, registrations=MAX_U64),
                                      read_registrations=lambda r, n: calls.append(n)):
                        self.fail("impossible registration section")
            else:
                with self.package(wire, header(wire)):
                    pass
            self.assertEqual(calls, [])
        raw = V7 + b"\x01" + bytes(244) + b"\x00\x01" + TRANSITION + bytes(2)
        with self.assertRaisesRegex(ValueError, "transition registrations"):
            with self.package(raw, header(raw), transition=TRANSITION,
                              limits=replace(LIMITS, registrations=1)):
                self.fail("transition with registrations")
        raw = V7 + bytes(2) + b"\x01" + TRANSITION + b"\x01" + improvement((self.edit,)) + b"\x00"
        with self.assertRaisesRegex(ValueError, "transition improvement"):
            with self.package(raw, header(raw), transition=TRANSITION):
                self.fail("transition with an improvement")
        self.assertEqual(self.requests, [])

    def test_nonempty_signed_transaction_and_registration_callbacks(self):
        from reference.py.nacre_ref import admission, transactions
        from reference.py.tests.test_node_pool_draw import CatalogAndDraw
        from reference.py.tests.test_node_signing import HEIGHT, SigningHistory

        CatalogAndDraw.setUpClass()
        SigningHistory.setUpClass()
        signing = SigningHistory()
        post = CatalogAndDraw().post("x")
        tx = replace(signing.payment(1), sponsor=None, transfers=(transactions.ExamOpen(Z, Z, post),))
        signed = tx.signed(signing.actor)
        self.assertEqual(len(signed), 4586)
        expected = transactions.decode_signed(signed, transactions.ExamLimits(policy=1))
        txn = V7 + b"\x00\x01" + signed + bytes(3)
        h = replace(header(txn, tx_count=1), tx_root=root((tx.id,)),
                    witness_root=root((H("tx-witness", expected[3]),)))
        decoded = []

        def read_transaction(r):
            decoded.append(transactions.read_signed(r, transactions.ExamLimits(policy=1)))

        with self.package(txn, h, read_transaction=read_transaction):
            self.assertEqual(decoded, [expected])
        self.assertEqual(len(expected[3]) - len(V1), 3376)
        for page in (3375, 3376, 3377):
            resources = Reservations(self.resources.measure, self.resources.directory, chunk_bytes=page)
            decoded.clear()
            with open_package(BytesIO(txn), len(txn), h, LIMITS, resources, pins=PINS,
                              read_transaction=read_transaction):
                self.assertEqual(decoded, [expected])
            self.assertEqual(resources._used, [0, 0, 0])

        ctx = signing.start(1)
        commit = signing.commit(ctx)
        self.assertEqual(len(commit.encode()), 3674)
        record = V7 + seq((commit.encode(),)) + bytes(4)
        regs = []

        def read_registrations(r, count):
            self.assertEqual((r.pos, count), (3, 1))
            regs.extend(admission.read_registration_records(r, count, {HEIGHT: ctx}, HEIGHT,
                                                             rules=ctx.admission))

        with self.package(record, header(record), read_registrations=read_registrations,
                          limits=replace(LIMITS, registrations=4)) as package:
            self.assertEqual(regs, [commit])
            self.assertEqual(package.ranges.registrations.length, 3675)

    def test_registration_order_and_preimages_across_pages(self):
        from reference.py.nacre_ref import admission
        from reference.py.nacre_ref.capacity import edit_limits
        from reference.py.tests import test_node_signing as signing

        signing.SigningHistory.setUpClass()
        fixture = signing.SigningHistory()
        ctx = fixture.start(1)
        initial = fixture.commit(ctx)
        limits = replace(LIMITS, registrations=4)
        for uses, size in ((1800, 66640), (2000, 73640)):
            regions = tuple(signing.Region(signing.PRODUCTION.ordinals[signing.HEAD], ((i, i + 1), (0, 1)))
                            for i in range(uses))
            declared = signing.declaration(ctx.trial.anchor_height, regions)
            signing.preflight(declared, ctx)
            record = replace(signing.record(ctx, initial.author, initial.hidden, declared), policy=1)
            signed = tuple(fixture.sign_commit(replace(record, stamp=stamp)) for stamp in (0, 1))
            encoded = tuple(row.encode() for row in signed)
            self.assertEqual(tuple(map(len, encoded)), (size, size))
            self.assertLess(encoded[0], encoded[1])
            for page in (65536, 66639, 66640, 66641):
                resources = Reservations(self.resources.measure, self.resources.directory, chunk_bytes=page)
                for ordered, records in ((True, encoded), (False, encoded[::-1]), (False, encoded[:1] * 2)):
                    body = V7 + seq(records) + bytes(4)

                    def read(r, count):
                        self.assertEqual((r.pos, count), (3, 2))
                        rows = admission.read_registration_records(r, count, {signing.HEIGHT: ctx}, signing.HEIGHT)
                        self.assertEqual(rows, signed)
                        self.assertEqual(tuple(row.encode() for row in rows), encoded)

                    with self.subTest(uses=uses, page=page, ordered=ordered):
                        def package():
                            return open_package(BytesIO(body), len(body), header(body), limits, resources,
                                                pins=PINS, read_registrations=read)

                        if ordered:
                            with package() as opened:
                                self.assertEqual(opened.ranges.registrations.length, 1 + 2 * size)
                        else:
                            with self.assertRaisesRegex(ValueError, "registration order"):
                                with package():
                                    self.fail("opened a non-increasing registration list")
                        self.assertEqual(resources._used, [0, 0, 0])

            resources = Reservations(self.resources.measure, self.resources.directory, chunk_bytes=65536)
            body = V7 + seq(encoded) + bytes(4)
            for field, equality, error in (("commit_bytes", size, "commit bytes"),
                                           ("registration_bytes", 1 + 2 * size, "registration group limit"),
                                           ("registrations", 2, "length")):
                for cap in (equality - 1, equality, equality + 1):
                    rules = replace(ctx.admission, **{field: cap})

                    def read(r, count):
                        admission.read_registration_records(r, count, {signing.HEIGHT: replace(ctx, admission=rules)},
                                                            signing.HEIGHT, rules=rules)

                    def package():
                        return open_package(BytesIO(body), len(body), header(body), limits, resources,
                                            pins=PINS, read_registrations=read)

                    with self.subTest(field=field, cap=cap, uses=uses):
                        if cap < equality:
                            with self.assertRaisesRegex(ValueError, error):
                                with package():
                                    self.fail("opened a package above the registration limit")
                        else:
                            with package():
                                pass
                        self.assertEqual(resources._used, [0, 0, 0])

            wire = declared.raw
            span = Span(Seekable(BytesIO(wire)), 0, len(wire), 65536, resources)
            for field, equality, error in (("declaration", len(wire), "declaration bytes"),
                                           ("uses", uses, "length")):
                for cap in (equality - 1, equality, equality + 1):
                    reader = SpanReader(span, len(wire))
                    bounds = replace(edit_limits(ctx.capacity), **{field: cap})
                    if cap < equality:
                        with self.assertRaisesRegex(ValueError, error):
                            admission.Declaration.read(reader, bounds)
                    else:
                        self.assertEqual(admission.Declaration.read(reader, bounds), declared)
                        reader.finish()
                    self.assertEqual(resources._used, [0, 0, 0])

    def test_large_transaction_preimages_across_pages(self):
        from reference.py.nacre_ref import market, payments, transactions
        from reference.py.nacre_ref.model import Model, PRODUCTION
        from reference.py.tests.test_node_signing import SigningHistory

        SigningHistory.setUpClass()
        signing = SigningHistory()
        release_id, anchor, owner, tab, peer = (u8(i) * 32 for i in range(1, 6))
        release = Model(PRODUCTION).release(NET, release_id, 0)
        price = u128(1) * 2
        count = 16384
        quote = V1 + NET + owner + u64(0) + peer + seq((release,)) + price
        quote += u32(count + 1) + u32(1) + u32(0) + u64(1)
        request = (V1 + NET + tab + u64(1) + owner + u64(0) + anchor + release + H("provider-quote", quote)
                   + seq(u32(0) for _ in range(count)) + option(None) + u32(1) + price)
        output = seq((u32(0),)) + u8(1)
        receipt = (V1 + NET + owner + u64(0) + anchor + release + tab + u64(1) + H("infer-request", request)
                   + H("infer-output", output) + u32(count) + u32(1) + price + u128(1))
        proof = (receipt + blob(signing.delegate.witness(NET, "provider-response", receipt)) + request
                 + quote + blob(signing.delegate.witness(NET, "provider-announce", quote)) + output + u32(0))
        reader = Reader(proof)
        dispute = market.ProviderDispute.read(reader)
        reader.finish()
        payment = payments.Payment(1, Z + seq(u32(i) * 8 + u128(1) for i in range(1, 101)))
        self.assertEqual((len(request), len(proof), len(payment.fields)), (65812, 73115, 4833))
        for action, size, pages in (
                (dispute, 76599, (65536, 65811, 65812, 65813, 73114, 73115, 73116)),
                (payment, 8317, (4096, 4832, 4833, 4834, 65536))):
            for policy in (0, 1):
                tx = replace(signing.payment(policy), sponsor=None, transfers=(action,))
                signed = tx.signed(signing.actor)
                self.assertEqual(len(signed), size)
                grammar = transactions.ExamLimits(policy=policy)
                expected = transactions.decode_signed(signed, grammar)
                self.assertEqual(expected[0], tx)
                version = V7 if policy else V6
                body = version + b"\0\1" + signed + bytes(3)
                head = replace(header(body, version=version, tx_count=1), tx_root=root((tx.id,)),
                               witness_root=root((H("tx-witness", expected[3]),)))
                for page in pages:
                    with self.subTest(action=type(action).__name__, policy=policy, page=page):
                        resources = Reservations(self.resources.measure, self.resources.directory, chunk_bytes=page)

                        def read(r):
                            self.assertEqual(transactions.read_signed(r, grammar), expected)

                        with open_package(BytesIO(body), len(body), head, LIMITS, resources,
                                          pins=PINS if policy else None, read_transaction=read) as package:
                            self.assertEqual(b"".join(package.ranges.transactions.chunks()), seq((signed,)))
                        self.assertEqual(resources._used, [0, 0, 0])

    def test_registration_framing_memory_grant(self):
        from reference.py.nacre_ref import admission
        from reference.py.tests.test_node_signing import HEIGHT, SigningHistory

        SigningHistory.setUpClass()
        signing = SigningHistory()
        ctx = signing.start(1)
        ctx = replace(ctx, capacity=replace(ctx.capacity, registrations=8))
        initial = signing.commit(ctx)
        count = 1024
        records = sorted(signing.sign_commit(replace(initial, stamp=i)).encode() for i in range(count))
        body = V7 + seq(records) + bytes(4)
        head = header(body)
        source = BytesIO(b"prefix!" + body)
        source.seek(7)
        grant = 524288
        ceiling = grant
        minimum = 0
        reading = False
        resources = Reservations(lambda: replace(self.capacity, memory=ceiling), self.resources.directory,
                                 chunk_bytes=4096)
        acquire = resources._acquire

        def observe(amounts):
            nonlocal minimum
            if reading:
                minimum = max(minimum, resources._used[0] + amounts[0])
            acquire(amounts)

        def read(r, n):
            nonlocal ceiling, reading
            self.assertEqual(n, count)
            ceiling, reading = grant, True
            try:
                self.assertEqual(admission.read_registration_records(r, n, {HEIGHT: ctx}, HEIGHT, collect=False), ())
            finally:
                ceiling, reading = 524288, False

        def package():
            return open_package(source, len(body), head, replace(LIMITS, registrations=count), resources,
                                pins=PINS, read_registrations=read)

        collect()
        tracemalloc.start()
        try:
            with patch.object(resources, "_acquire", observe), package():
                pass
            self.assertLessEqual(tracemalloc.get_traced_memory()[1], ceiling)
        finally:
            tracemalloc.stop()
        frame = PACKAGE_MEMORY + PIN_MEMORY + STREAM_MEMORY + 4 * resources.chunk_bytes
        self.assertGreater(minimum, frame + len(initial.encode()))
        source.seek(7)
        for grant in (minimum - 1, minimum, minimum + 1):
            with self.subTest(grant=grant):
                if grant < minimum:
                    with self.assertRaisesRegex(Pending, "local memory capacity"), package():
                        self.fail("framed registrations with a short grant")
                    self.assertEqual(source.tell(), 7)
                else:
                    with package() as opened:
                        self.assertEqual(opened.ranges.registrations.length, len(body) - 6)
                    source.seek(7)
                self.assertEqual(resources._used, [0, 0, 0])

    def test_retry_reuses_transaction_grammar_and_payload_sources(self):
        from reference.py.nacre_ref import transactions
        from reference.py.tests.test_node_pool_draw import CatalogAndDraw
        from reference.py.tests.test_node_signing import SigningHistory

        SigningHistory.setUpClass()
        CatalogAndDraw.setUpClass()
        signing = SigningHistory()
        post = CatalogAndDraw().post("x")
        txs = tuple(replace(signing.payment(1, nonce=i), sponsor=None,
                            transfers=(transactions.ExamOpen(u8(i) * 32, Z, post),)) for i in range(4))
        signed = tuple(tx.signed(signing.actor) for tx in txs)
        landing, _ = self.landing()
        body = landing[:3] + seq(signed) + landing[4:]
        ids = tuple(tx.id for tx in txs)
        grammar = transactions.ExamLimits(policy=1)
        witnesses = tuple(H("tx-witness", transactions.witness_bundle(raw, grammar)) for raw in signed)
        grammar = transactions.ExamLimits(policy=1)
        h = replace(header(body, tx_count=4, item_count=2104, payloads=(self.payload,),
                           item_root=panel_root((self.wide,))),
                    tx_root=root(ids), witness_root=root(witnesses))
        source = BytesIO(body)

        def read(r):
            transactions.read_signed(r, grammar)

        def package(schedule):
            return open_package(source, len(body), h, LIMITS, self.resources, pins=PINS,
                                payloads=self.lookup, schedule=schedule, read_transaction=read)

        with self.assertRaisesRegex(Pending, "missing policy 1 schedule"), package(None):
            self.fail("opened a package without a schedule")
        self.assertEqual((source.tell(), grammar.attempts.opens, self.resources._used), (0, 0, [0, 0, 0]))
        with package(SCHEDULE) as opened:
            self.assertEqual(sum(1 for _ in opened.rows()), 2104)
        self.assertEqual(self.resources._used, [0, 0, 0])
        too_many = landing[:3] + seq((*signed, signed[0])) + landing[4:]
        h = replace(header(too_many, tx_count=5, item_count=2104, payloads=(self.payload,),
                           item_root=h.item_root), tx_root=root((*ids, ids[0])),
                    witness_root=root((*witnesses, witnesses[0])))
        body, source = too_many, BytesIO(too_many)
        with self.assertRaisesRegex(ValueError, "exam attempt limit"), package(SCHEDULE):
            self.fail("framed five exam opens")
        self.assertEqual((grammar.attempts.opens, self.resources._used), (0, [0, 0, 0]))

        other = self.payload + b"x"
        body, h = self.landing(edits=(self.edit, opening(self.key, other)), group=self.wide + tuple(rows(SCHEDULE, 2)))
        h = replace(h, package_bytes=len(body) + len(self.payload) + len(other),
                    part_root=part_oracle(body + self.payload + other))
        h = replace(h, score_auth=MiningProof(GRANT, self.key.witness(NET, "score-attest", h.core + GRANT)))
        source = BytesIO(body)
        payload = BytesIO(b"prefix!" + self.payload)
        payload.seek(7)
        ready = False

        @contextmanager
        def lookup(owner):
            if owner == H("edit-payload", self.payload):
                yield payload, len(self.payload)
            elif ready:
                yield BytesIO(other), len(other)
            else:
                raise Pending("second payload")

        def detached():
            return open_package(source, len(body), h, LIMITS, self.resources, pins=PINS,
                                payloads=lookup, schedule=SCHEDULE)

        with self.assertRaisesRegex(Pending, "second payload"), detached():
            self.fail("opened a package with a missing payload")
        self.assertEqual((source.tell(), payload.tell(), self.resources._used), (0, 7, [0, 0, 0]))
        ready = True
        with detached() as opened:
            self.assertEqual(sum(1 for _ in opened.rows()), 4208)
        self.assertEqual(self.resources._used, [0, 0, 0])

    def test_retained_body_releases_unused_input(self):
        class Pipe:
            def __init__(self, data):
                self.readinto = BytesIO(data).readinto

        body, h = self.landing(group=self.wide_max)
        for source_type in (Pipe, BytesIO):
            with self.subTest(source=source_type.__name__):
                source = source_type(bytearray(body))
                original = ref(source)
                package = open_package(source, len(body), h, LIMITS, self.resources, pins=PINS,
                                       payloads=self.lookup, schedule=SCHEDULE)
                del source
                with package as opened:
                    self.assertIsNone(original())
                    self.assertEqual(b"".join(opened.ranges.body.chunks()), body)
                    self.assertTrue(all(self.resources._used))
                self.assertEqual(self.resources._used, [0, 0, 0])

    def test_seekable_body_releases_both_wrapper_types_after_copy(self):
        released = []

        class Source:
            __slots__ = ("data",)

            def __init__(self, body):
                self.data = BytesIO(b"prefix!" + body)
                self.data.seek(7)

            def __getattr__(self, name):
                return getattr(self.data, name)

            def __del__(self):
                released.append(self.tell())

        class WeakSource(Source):
            __slots__ = ("__weakref__",)

        for group, length in ((self.wide, 97569), (self.wide_max, 683777)):
            body, h = self.landing(group=group)
            self.assertEqual(len(body), length)
            for source_type in (WeakSource, Source):
                with self.subTest(length=length, source=source_type.__name__):
                    with open_package(source_type(body), length, h, LIMITS, self.resources, pins=PINS,
                                      payloads=self.lookup, schedule=SCHEDULE) as opened:
                        self.assertEqual(released, [7 + length if source_type is WeakSource else 7])
                        self.assertEqual(b"".join(opened.ranges.body.chunks()), body)
                    released.clear()
                    self.assertEqual(self.resources._used, [0, 0, 0])

    def test_exam_open_action_cap_and_reader_end(self):
        from reference.py.nacre_ref.catalog import tokens
        from reference.py.nacre_ref.nbe import blob
        from reference.py.nacre_ref.transactions import ExamLimits, read_action
        from reference.py.tests.test_node_pool_draw import CatalogAndDraw

        CatalogAndDraw.setUpClass()
        post = CatalogAndDraw().post("x")
        # Build the +1 wire directly so the decoder gets to enforce its own limit.
        prefix = (u8(57) + Z + Z + post.base + u8(post.kind) + post.source.encode()
                  + V1 + blob(b"x" * 8192) + V1)
        suffix = V1 + blob(b"p" * 4096) + tokens((1,) * 4096) + u128(post.deposit)
        for size in (32767, 32768, 32769):
            wire = prefix + blob(b"n" * (size - len(prefix) - len(suffix) - 2)) + suffix
            self.assertEqual(len(wire), size)
            for cut in (-1, 0, 1):
                with self.subTest(action_bytes=size, reader_bytes=size + cut):
                    reader = Reader((wire + b"\x00")[:size + cut])
                    limits = ExamLimits(policy=1)
                    if cut < 0 or size > 32768:
                        with self.assertRaisesRegex(ValueError, "truncated"):
                            read_action(reader, limits)
                        self.assertEqual(limits.attempts.opens, 0)
                    else:
                        action = read_action(reader, limits)
                        self.assertEqual(action.encode(), wire)
                        self.assertEqual((reader.pos, limits.attempts.opening_bytes), (size, size))

    def test_local_waits_and_a_pinned_reader(self):
        raw = V7 + bytes(5)
        h = header(raw)
        initial = self.capacity
        for available, stage in ((None, "memory"), (replace(initial, memory=0), "memory"),
                                 (replace(initial, disk=None), "disk"), (replace(initial, files=0), "files")):
            self.capacity = available
            source = ShortInput(raw)
            with patch("reference.py.nacre_ref.node_stream.TemporaryFile") as kernel:
                with self.assertRaisesRegex(Pending, f"local {stage} capacity"):
                    with open_package(source, len(raw), h, LIMITS, self.resources,
                                      pins=PINS, payloads=self.lookup):
                        self.fail("admission wait exposed a package")
                kernel.assert_not_called()
            self.assertEqual(source.calls, 0)
            self.assertEqual(self.resources._used, [0, 0, 0])
        self.capacity = replace(initial, files=1)
        with self.package(raw, h) as pkg:
            reader = pkg.part(0)
            self.assertEqual(next(reader), raw)
            try:
                with self.assertRaisesRegex(Pending, "local files capacity"):
                    with self.package(raw, h):
                        self.fail("second file exceeded capacity")
            finally:
                reader.close()
            self.assertEqual(b"".join(pkg.part(0)), raw)
        with self.package(raw, h) as pkg:
            self.assertEqual(b"".join(pkg.part(0)), raw)
        self.assertEqual(self.resources._used, [0, 0, 0])

    def test_measured_memory_and_no_row_allocation_under_shortage(self):
        raw, h = self.landing()
        required = STREAM_MEMORY + 4 * self.resources.chunk_bytes + PACKAGE_MEMORY + PIN_MEMORY
        # First acquire the small copy, then refuse the simultaneous framing scratch.
        self.capacity = replace(self.capacity, memory=required - 1)
        # Allow the volume probe and copy, whose separate temporary peak is higher
        # with small pages, then shrink the measured total at the framing gate.
        capacities = iter((Resources(1024**2, 32*1024**2, 20),) * 5 + (self.capacity,))
        self.resources.measure = lambda: next(capacities, self.capacity)
        with patch("reference.py.nacre_ref.node_stream._read_row") as row_reader:
            with self.assertRaisesRegex(Pending, "local memory"):
                with self.package(raw, h, schedule=SCHEDULE):
                    self.fail("row scan started without memory")
            row_reader.assert_not_called()
        self.assertEqual(self.requests, [])
        self.assertEqual(self.resources._used, [0, 0, 0])
        self.capacity = Resources(16*1024**2, 32*1024**2, 20)
        peak_reserved = 0

        def measure():
            nonlocal peak_reserved
            peak_reserved = max(peak_reserved, self.resources._used[0])
            return self.capacity

        self.resources.measure = measure
        tracemalloc.start()
        try:
            with self.package(raw, h, schedule=SCHEDULE) as pkg:
                measure()
                self.assertEqual(pkg.ranges.rows.length, 91560)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLessEqual(peak, peak_reserved)

    def test_many_file_pins_cover_measured_heap(self):
        self.capacity = replace(self.capacity, files=128)
        with ExitStack() as pins:
            tracemalloc.start()
            try:
                for i in range(128):
                    raw = u64(i)
                    pins.enter_context(retain(ShortInput(raw), len(raw), "edit-payload",
                                              H("edit-payload", raw), self.resources))
                live, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            ram, _, files = self.resources._used
            self.assertEqual(files, 128)
            self.assertLessEqual(live, ram)
            self.assertLessEqual(peak, ram + STREAM_MEMORY)
        self.assertEqual(self.resources._used, [0, 0, 0])

    def test_fragment_proof_ranges_and_wrong_part_root(self):
        raw, h = self.landing()
        for digest in (Z, h.part_root):
            bound = replace(h, part_root=digest)
            if digest == Z:
                with self.assertRaisesRegex(ValueError, "part root"):
                    with self.package(raw, bound, schedule=SCHEDULE):
                        self.fail("wrong part root was exposed")
                self.assertEqual(self.resources._used, [0, 0, 0])
            else:
                with self.package(raw, bound, schedule=SCHEDULE) as package:
                    self.assertEqual(b"".join(package.part(0)), raw + self.payload)

    def test_legacy_rows_match_eager_decode(self):
        group = tuple(rows(STORED, 0, version=V6))
        raw = V6 + b"\x00\x00\x01" + TRANSITION + b"\x00" + seq(group)
        h = header(raw, version=V6, item_count=1544)
        eager = Body.decode(raw, header=h, migration=True)
        self.assertEqual(eager.encode(), raw)
        with self.package(raw, h, transition=TRANSITION, migration=True) as pkg:
            self.assertEqual(pkg.ranges.rows.length, 54856)
            for eager_row, streamed_row in zip(eager.items, pkg.rows(), strict=True):
                self.assertEqual(eager_row.encode(), b"".join(streamed_row.chunks()))

    def test_landing_caps_neighbors_with_signed_extremes(self):
        for quality in (-2**63, -2**63+1, 2**63-2, 2**63-1):
            self.assertEqual(int.from_bytes(i64(quality), "little", signed=True), quality)
        for value in (-2**63-1, 2**63):
            with self.assertRaisesRegex(ValueError, "integer range"):
                i64(value)
        edit = opening(self.key, self.payload, quality=-(1 << 63), credit=MAX_U64, gain=MAX_U64)
        raw, h = self.landing(edits=(edit,))
        reveal_bytes = len(edit) - 56
        authority = Reader(edit[230:]).blob(65536)
        overall = len(h.encode()) + h.package_bytes
        for field, equality, stage in (
            ("body_bytes", len(raw), "body length"),
            ("block_bytes", overall, "block envelope"),
            ("payload_bytes", len(self.payload), "payload budget"),
            ("reveal_bytes", reveal_bytes, "length|truncated"),
            ("authority_bytes", len(authority), "length"),
            ("slots", 1, "length"),
            ("segments", 4, "length|delay count"),
        ):
            for delta in (-1, 0, 1):
                with self.subTest(field=field, delta=delta):
                    limits = replace(LIMITS, **{field: equality + delta})
                    if delta < 0 or (field == "segments" and delta != 0):
                        with self.assertRaisesRegex(ValueError, stage):
                            with self.package(raw, h, schedule=SCHEDULE, limits=limits):
                                self.fail("wrong limit")
                    else:
                        with self.package(raw, h, schedule=SCHEDULE, limits=limits) as pkg:
                            self.assertEqual(b"".join(pkg.ranges.openings.chunks()), edit)

    def test_one_unit_slot_partitions_prefixes_and_delay(self):
        roster = Registry(tuple(replace(family, enabled=family.id < 22)
                                for family in Registry.launch().families))
        schedule = Plan(2, (0,) * 32).schedule(roster)
        group = tuple(rows(schedule, 1, full=True))
        _, maximum = row_bounds(schedule)
        self.assertEqual(sum(map(len, group)), maximum)
        raw, head = self.landing(group=group)
        equality = PART_BYTES - maximum - 56
        self.assertTrue(16384 < equality < 262144)
        for delta in (-1, 0, 1):
            limits = replace(LIMITS, reveal_bytes=equality + delta)
            if delta > 0:
                with self.assertRaisesRegex(ValueError, "one-unit slot bytes"):
                    with self.package(raw, head, schedule=schedule, limits=limits):
                        self.fail("reserved slot bytes exceeded")
            else:
                with self.package(raw, head, schedule=schedule, limits=limits) as pkg:
                    self.assertEqual(pkg.ranges.rows.length, maximum)
                    self.assertLess(pkg.ranges.openings.length + maximum, PART_BYTES)

    def test_rounded_disk_and_file_reservations_release(self):
        initial = self.capacity
        unit = os.statvfs(self.resources.directory).f_frsize
        actual_stat = os.fstat
        for size in (unit-1, unit, unit+1):
            raw = b"a" * size
            rounded = ((size + unit - 1) // unit) * unit
            for delta in (-1, 0, 1):
                source = ShortInput(raw)
                self.capacity = replace(initial, disk=rounded+delta, files=1)
                if delta < 0:
                    with self.assertRaisesRegex(Pending, "local disk capacity"):
                        with retain(source, size, "block-body", H("block-body", raw), self.resources):
                            self.fail("disk reservation exceeded")
                    self.assertEqual(source.calls, 0)
                else:
                    # Isolate volume-unit rounding from allocation overage.
                    with (patch.object(os, "fstat", return_value=SimpleNamespace(st_blocks=rounded // 512)),
                          retain(source, size, "block-body", H("block-body", raw), self.resources) as span):
                        self.assertEqual(actual_stat(span.source._file.fileno()).st_size, size)
                        self.assertEqual(self.resources._used[1:], [rounded, 1])
                    self.assertEqual(self.resources._used, [0, 0, 0])
        self.capacity = initial
        raw = b"some input"
        for delta in (-1, 0, 1):
            source = ShortInput(raw)
            if delta:
                with self.assertRaisesRegex(Pending, "short input copy|block-body copy"):
                    with retain(source, len(raw)+delta, "block-body", H("block-body", raw), self.resources):
                        self.fail("transport length contradiction")
            else:
                with retain(source, len(raw), "block-body", H("block-body", raw), self.resources) as span:
                    self.assertEqual(b"".join(span.chunks()), raw)
            self.assertEqual(self.resources._used, [0, 0, 0])


class StreamArithmeticTests(TestCase):
    def test_large_schedule_bounds_without_expanding_rows(self):
        launch = Registry(tuple(replace(family, enabled=True) for family in Registry.launch().families))
        for scale, level, rows_expected, sizes in (
            (0, 0, 1544, (64120, 80248)), (1, 0, 2104, (91560, 677768)),
            (2, 0, 2664, (119000, 1275288)),
            (8192, 7, 4589064, (224852600, 298496244088)),
        ):
            schedule = Plan(scale, (level,) * 32).schedule(launch)
            self.assertEqual(schedule.rows, rows_expected)
            self.assertEqual(row_bounds(schedule), sizes)
        synthetic = Registry(launch.families + tuple(replace(launch.families[0], id=i)
                                                    for i in range(32, 87354)))
        schedule = Plan(8192, (0,) * 87354).schedule(synthetic)
        self.assertEqual(schedule.rows, 11450058248)
        self.assertEqual(row_bounds(schedule), (64120 + 49*(schedule.rows-1544),
                                                80248 + 1067*(schedule.rows-1544)))

    def test_row_and_package_arithmetic_widths(self):
        for rows_per_pair in (1544, 2104, 2664, 4589064):
            limit = MAX_U64 // rows_per_pair
            for pairs in (limit-1, limit, limit+1):
                with self.subTest(rows=rows_per_pair, pairs=pairs):
                    if pairs <= limit:
                        self.assertEqual(item_total(rows_per_pair, pairs, 0), rows_per_pair*pairs)
                    else:
                        with self.assertRaisesRegex(ValueError, "item count overflow"):
                            item_total(rows_per_pair, pairs, 0)
        for maximum in (MAX_U64, MAX_U128):
            for value in (maximum-1, maximum, maximum+1):
                with self.subTest(maximum=maximum, value=value):
                    if value <= MAX_U64:
                        self.assertEqual(item_total(value, 1, 0), value)
                    else:
                        with self.assertRaisesRegex(ValueError, "item count overflow|comparison count"):
                            item_total(value, 1, 0)
        for error, args in (
            ("comparison count overflow", (1544, MAX_U128, 1)),
            ("item product overflow", (MAX_U128, 2, 0)),
            ("comparison count", (1544, 0, 2)),
        ):
            with self.assertRaisesRegex(ValueError, error):
                item_total(*args)
        self.assertEqual(item_total(1544, 0, 0), 0)
        self.assertEqual(item_total(1544, 0, 1), 1544)
        for value in (MAX_U64-1, MAX_U64, MAX_U64+1, MAX_U128-1, MAX_U128, MAX_U128+1):
            if value <= MAX_U64:
                self.assertEqual(package_length(7, value-7, MAX_U128, MAX_U128), value)
            else:
                with self.assertRaisesRegex(ValueError, "availability length|package sum overflow"):
                    package_length(7, value-7, MAX_U128, MAX_U128)
        with self.assertRaisesRegex(ValueError, "detached length overflow"):
            package_length(7, MAX_U128+1, MAX_U128, MAX_U128)
        for value in (0, 1, 2):
            if value:
                self.assertEqual(package_length(value, 0, MAX_U128, MAX_U128), value)
            else:
                with self.assertRaisesRegex(ValueError, "package sum overflow"):
                    package_length(value, 0, MAX_U128, MAX_U128)
        for exponent in (63, 64, 65, MAX_U64):
            limits = IntakeLimits.from_capacity(Capacity(score=exponent, data=exponent),
                CapacityRules(), (0, exponent), admission=AdmissionRules(), slots=1, segments=4, transactions=8192)
            self.assertEqual(package_length(7, 0, limits.payload_bytes, limits.block_bytes), 7)

    def test_sparse_spans_at_high_offsets_and_nearest_bounds(self):
        self.assertEqual(row_bounds(SCHEDULE), (91560, 677768))
        with TemporaryFile(buffering=0) as backing:
            source = Seekable(backing)
            for offset in (2**32-1, 2**32, 2**32+1, 2**33+1):
                count = varint(2104)
                backing.seek(offset)
                backing.write(count + b"data")
                lower, upper = row_bounds(SCHEDULE)
                for size in (lower-1, lower, lower+1, upper-1, upper, upper+1):
                    with self.subTest(offset=offset, size=size):
                        backing.truncate(offset + len(count) + size)
                        r = SpanReader(Span(source, offset, len(count) + size, 256), MAX_U64)
                        if lower <= size <= upper:
                            result = read_row_span(r, 2104, SCHEDULE, 1, 0)
                            self.assertEqual((result.start, result.length), (offset+len(count), size))
                            self.assertEqual(result[:4], b"data")
                            self.assertEqual(result[size-1:size], b"\0")
                        else:
                            with self.assertRaisesRegex(ValueError, "item span"):
                                read_row_span(r, 2104, SCHEDULE, 1, 0)
            for size in (MAX_U64-1, MAX_U64, MAX_U64+1):
                if size <= MAX_U64:
                    with self.assertRaisesRegex(Pending, "local file offset"):
                        Span(source, 0, size, 256)[size-1:size]
                else:
                    with self.assertRaisesRegex(ValueError, "stream range"):
                        Span(source, 0, size, 256)
            # A bounded cursor keeps offsets even when the file stops returning data.
            backing.seek(0)
            backing.write(b"abcdefgh")
            backing.truncate(8)
            r = SpanReader(Span(Seekable(ShortInput(b"abcdefgh", 1)), 0, 8, 8), 8)
            r.skip(2)
            window = r.bounded(3)
            self.assertEqual(window.take(3), b"cde")
            self.assertEqual(window.view(2).start, 2)
            self.assertEqual(r.pos, 2)
            with self.assertRaisesRegex(ValueError, "reader range"):
                window.view(1)
            with self.assertRaisesRegex(ValueError, "truncated"):
                window.take(1)
            r = SpanReader(Span(source, 0, 9, 9), 9)
            with self.assertRaisesRegex(Pending, "short retained input"):
                r.take(9)
            self.assertEqual(r.pos, 0)

    def test_varint_width_changes_and_hash_sink_counts(self):
        for value in (0, 1, 2, 126, 127, 128, 129, 16382, 16383, 16384, 16385,
                      2**63-1, 2**63, 2**63+1, MAX_U64-1, MAX_U64):
            with self.subTest(value=value):
                expected = varint(value)
                r = SpanReader(Span(Seekable(ShortInput(expected, 1)), 0, len(expected), 32), MAX_U64)
                self.assertEqual(r.varint(), value)
                self.assertEqual(r.view(0)[:], expected)
                r.finish()
        for data, error in ((b"\x80", "truncated"), (b"\x81\0", "non-minimal varint"),
                            (b"\xff"*9+b"\0", "varint overflow"),
                            (b"\xff"*9+b"\x02", "varint overflow"), (b"\xff"*10, "varint overflow")):
            with self.assertRaisesRegex(ValueError, error):
                Reader(data).varint()
        with self.assertRaises(ValueError):
            varint(MAX_U64+1)
        for actual in (2, 3, 4):
            sink = HashSink("block-body", 3)
            contents = b"abcd"[:actual]
            if actual > 3:
                with self.assertRaisesRegex(ValueError, "hash length"):
                    sink.write(contents)
                self.assertEqual(sink.count, 0)
            else:
                for byte in contents:
                    sink.write(u8(byte))
                if actual < 3:
                    with self.assertRaisesRegex(ValueError, "hash length"):
                        sink.digest()
                else:
                    self.assertEqual(sink.digest(), H("block-body", contents))
        self.assertEqual(HashSink("block-body", 0).digest(), H("block-body", b""))
        with self.assertRaisesRegex(ValueError, "hash length"):
            HashSink("block-body", MAX_U64+1)

    def test_part_widths_and_odd_promotion_against_direct_encoding(self):
        for size in (0, 1, 2, PART_BYTES-1, PART_BYTES, PART_BYTES+1,
                     2*PART_BYTES-1, 2*PART_BYTES, 2*PART_BYTES+1, MAX_U64-1, MAX_U64, MAX_U64+1):
            if 0 < size <= MAX_U64:
                self.assertEqual(part_count(size), (size+PART_BYTES-1)//PART_BYTES)
            else:
                with self.assertRaisesRegex(ValueError, "package length"):
                    part_count(size)
        wire = (bytes(range(256)) * (2*PART_BYTES//256)) + b"a"
        leaves = [H("merkle-leaf", part) for part in (wire[:PART_BYTES], wire[PART_BYTES:-1], wire[-1:])]
        expected = H("merkle-node", H("merkle-node", leaves[0]+leaves[1])+leaves[2])
        for join in (PART_BYTES-1, PART_BYTES, PART_BYTES+1):
            self.assertEqual(package_root((wire[:join], wire[join:]), len(wire)), (3, expected))
        for size in (len(wire)-1, len(wire), len(wire)+1):
            if size == len(wire):
                self.assertEqual(package_root((wire,), size), (3, expected))
            else:
                with self.assertRaisesRegex(ValueError, "extra package bytes|short package bytes"):
                    package_root((wire,), size)
