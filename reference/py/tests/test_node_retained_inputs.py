"""Joined Python framing and retained-reader regressions."""

from dataclasses import dataclass, replace
from gc import collect
from io import BytesIO
from tempfile import TemporaryDirectory
import tracemalloc
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import admission, consensus, network, node_rows, node_stream, replay, transactions
from reference.py.nacre_ref.exam import ScoreProjection
from reference.py.nacre_ref.nbe import H, SpanReader, seq, u16
from reference.py.tests import test_node_framing as framing
from reference.py.tests import test_node_selection as selection
from reference.py.tests import test_node_row_wire as rows
from reference.py.tests import test_node_job_execution as execution


class RetainedInputs(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.available = node_stream.Resources(16 << 20, 32 << 20, 8)
        self.resources = node_stream.Reservations(lambda: self.available, directory.name, chunk_bytes=4096)

    def test_requested_header_copy_and_signed_length(self):
        header = framing.header(consensus.V7 + bytes(5))
        raw = header.encode()
        for copy in (raw[:-1], raw, raw + b'x', raw + bytes(8192)):
            with self.subTest(length=len(copy)):
                source = framing.ShortInput(copy, quantum=193)
                if copy == raw:
                    self.assertEqual(node_stream.probe_header(source, len(copy), self.resources,
                                     pins=framing.PINS, expected_id=header.id, signed_length=len(raw)), header)
                else:
                    with self.assertRaisesRegex(consensus.Pending, 'block-header copy'):
                        node_stream.probe_header(source, len(copy), self.resources, pins=framing.PINS,
                                                 expected_id=header.id, signed_length=len(raw))
                    with self.assertRaisesRegex(ValueError, 'header length'):
                        node_stream.probe_header(BytesIO(copy), len(copy), self.resources, pins=framing.PINS,
                                                 expected_id=H('block-header', copy))
                self.assertEqual(self.resources._used, [0, 0, 0])
        for claim in (len(raw) - 1, len(raw), len(raw) + 1):
            args = BytesIO(raw), len(raw), self.resources
            if claim == len(raw):
                self.assertEqual(node_stream.probe_header(*args, pins=framing.PINS, expected_id=header.id,
                                                          signed_length=claim), header)
            else:
                with self.assertRaisesRegex(ValueError, 'header length'):
                    node_stream.probe_header(*args, pins=framing.PINS, expected_id=header.id, signed_length=claim)

    def test_authenticate_body_before_rejecting_package_length(self):
        net = network.Network()
        p = net.parent
        producer = type('Fixture', (), {'producer': net.keys['producer'].account})()
        body = consensus.Body().encode()
        for data in (body[:-1], body, body + b'x'):
            if data == body:
                header = replay.replay(net, p, data, producer=producer.producer).child.header
            else:
                header = replace(selection.CheckedSelection.header(producer, p, p.column, data),
                                 package_bytes=len(body)).mine(ids=p.ids)
            for copy in (data[:-1] + b'y', data):
                def stream():
                    with node_stream.open_package(BytesIO(copy), len(copy), header, framing.LIMITS,
                                                  self.resources, payloads=None):
                        pass

                for read in (stream, lambda: replay.replay(net, p, copy, header=header.encode())):
                    if copy != data:
                        with self.assertRaises(consensus.Pending):
                            read()
                    elif data == body:
                        read()
                    else:
                        with self.assertRaises(ValueError) as invalid:
                            read()
                        if len(data) > header.package_bytes:
                            self.assertEqual(str(invalid.exception), 'availability length')
                self.assertEqual(self.resources._used, [0, 0, 0])

    def test_missing_schedule_releases_resources_and_retries(self):
        framing.FramingTests.setUpClass()
        fixture = framing.FramingTests()
        fixture.resources = self.resources
        fixture.requests = []
        fixture.copies = {H('edit-payload', fixture.payload): fixture.payload}
        raw, head = fixture.landing()
        contradicted = replace(head, package_bytes=head.package_bytes - 1)
        with self.assertRaisesRegex(ValueError, 'availability length'):
            with fixture.package(raw, contradicted):
                self.fail('package opened with a contradictory length')
        source = BytesIO(b"prefix!" + raw)
        source.seek(7)

        def package_from_source(schedule=None, payloads=None):
            return node_stream.open_package(source, len(raw), head, framing.LIMITS, self.resources,
                                            pins=framing.PINS, schedule=schedule, payloads=payloads)

        for schedule, callback, reason in ((None, fixture.lookup, "missing policy 1 schedule"),
                                           (framing.SCHEDULE, None, "payload reader"),
                                           (framing.SCHEDULE, fixture.lookup, "missing payload")):
            fixture.copies.clear()
            with self.assertRaisesRegex(consensus.Pending, reason):
                with package_from_source(schedule, callback):
                    self.fail("opened a package without its local context")
            self.assertEqual((source.tell(), self.resources._used), (7, [0, 0, 0]))
        self.assertEqual(len(fixture.requests), 1)
        fixture.requests.clear()
        fixture.copies[H('edit-payload', fixture.payload)] = fixture.payload
        with package_from_source(framing.SCHEDULE, fixture.lookup) as package:
            spans = package.ranges
            self.assertIs(spans.counted_rows.source, spans.rows.source)
            self.assertIs(spans.rows.source, spans.body.source)
            self.assertEqual(spans.rows.start - spans.counted_rows.start, 2)
            self.assertEqual(sum(1 for _ in package.rows()), 2104)
        self.assertEqual((len(fixture.requests), self.resources._used), (1, [0, 0, 0]))

        class NonSeekable:
            def __init__(self):
                self.readinto = BytesIO(raw).readinto

        with self.assertRaisesRegex(consensus.Pending, "missing policy 1 schedule"):
            with node_stream.open_package(NonSeekable(), len(raw), head, framing.LIMITS, self.resources,
                                          pins=framing.PINS, payloads=fixture.lookup):
                self.fail("opened a package without its schedule")
        with node_stream.open_package(NonSeekable(), len(raw), head, framing.LIMITS, self.resources,
                                      pins=framing.PINS, schedule=framing.SCHEDULE, payloads=fixture.lookup) as package:
            self.assertEqual(sum(1 for _ in package.rows()), 2104)
        self.assertEqual(self.resources._used, [0, 0, 0])

    def test_authenticated_body_bytes_ceiling(self):
        net = network.Network()
        p = net.parent
        producer = type("Fixture", (), {"producer": net.keys["producer"].account})()
        _, _, _, contexts = replay.start_block(p, None)
        groups = tuple(terms.capacity.registrations for terms in contexts.values())
        limits = node_stream.IntakeLimits.from_capacity(p.controller.capacity, p.controller.rules, groups,
                    admission=replay.admission_rules(p.book), slots=0, segments=4, transactions=8192)
        self.assertEqual(limits.body_bytes, 51380224)
        self.available = node_stream.Resources(16 << 20, 128 << 20, 8)
        for length in (limits.body_bytes - 1, limits.body_bytes, limits.body_bytes + 1):
            data = consensus.Body().encode().ljust(length, b"\0")
            header = selection.CheckedSelection.header(producer, p, p.column, data)
            header = replace(header, part_root=node_stream.package_root((data,), length)[1]).mine(ids=p.ids)
            if length <= limits.body_bytes:
                replay.check_wire_envelope(header, p, data, None)
            else:
                with self.assertRaisesRegex(ValueError, "body length"):
                    replay.replay(net, p, data, header=header.encode())
                with self.assertRaisesRegex(consensus.Pending, "missing-data"):
                    replay.replay(net, p, b"x" + data[1:], header=header.encode())
            expected = "body length" if length > limits.body_bytes else "item span"
            with self.assertRaisesRegex(ValueError, expected):
                with node_stream.open_package(BytesIO(data), length, header, limits, self.resources):
                    self.fail("opened a padded body")
            self.assertEqual(self.resources._used, [0, 0, 0])

    def test_maximum_history_scan_and_reader_reservation(self):
        execution.JobExecutionTests.setUpClass()
        fixture = execution.JobExecutionTests()
        draw = fixture.draw((10,), scale=2, level=7)
        pair = execution.Comparison(1, draw, fixture.before, fixture.before, execution.SCORER)
        wire = rows.wire_for([pair], maximum=True)
        self.assertEqual((wire.count, len(wire.raw)), (1576, 2162394))
        for page in (4096, 65536, 129066, 129067, 129068):
            with self.subTest(page=page):
                resources = node_stream.Reservations(lambda: self.available, self.resources.directory,
                                                     chunk_bytes=page)
                with node_stream.retain(BytesIO(wire.raw), len(wire.raw), 'block-body',
                                        H('block-body', wire.raw), resources) as span:
                    available = self.available
                    pin_memory = resources._used[0]
                    needed = pin_memory + node_stream.STREAM_MEMORY + 4 * page
                    try:
                        for memory in (needed - 1, needed, needed + 1):
                            self.available = replace(available, memory=memory)
                            r = SpanReader(span, span.length)
                            if memory < needed:
                                with self.assertRaisesRegex(consensus.Pending, 'local memory capacity'):
                                    node_rows.scan_items(r, wire.pairs, wire.count, wire.root)
                                self.assertEqual(r.pos, 0)
                            else:
                                self.assertEqual(node_rows.scan_items(r, wire.pairs, wire.count, wire.root),
                                                 tuple(wire.commitments))
                                r.finish()
                            self.assertEqual(resources._used[0], pin_memory)
                    finally:
                        self.available = available
                self.assertEqual(resources._used, [0, 0, 0])

    def test_receipt_verification_on_retained_span(self):
        rows.RowCodec.setUpClass()
        fixture = rows.RowCodec()
        draw = fixture.active
        wire = rows.wire_for(fixture.pairs(draw))
        expected = fixture.read(wire)[0].before_scores
        projection = ScoreProjection(draw, fixture.before.id)
        receipt = b''.join(projection.encode(rows.endpoint(k, 0) for k, _, _ in rows.recipes(draw)))
        self.assertEqual(len(receipt), 20796)
        projection.verify(receipt, expected)
        with node_stream.retain(BytesIO(receipt), len(receipt), 'exam-scores', expected, self.resources) as span:
            for size in (span.length - 1, span.length, span.length + 1):
                if size > span.length:
                    with self.assertRaisesRegex(ValueError, 'score receipt length'):
                        projection.verify(receipt + b'x', expected)
                else:
                    r = SpanReader(span.subspan(0, size), size)
                    if size < span.length:
                        with self.assertRaisesRegex(ValueError, 'score receipt length'):
                            projection.verify_reader(r, expected)
                        self.assertEqual(r.pos, 0)
                    else:
                        with self.assertRaisesRegex(ValueError, 'score projection'):
                            projection.verify_reader(r, bytes(32))
                        self.assertEqual(r.pos, 0)
                        projection.verify_reader(r, expected)
                        r.finish()
                        projection.verify(span, expected)
        self.assertEqual(self.resources._used, [0, 0, 0])


class DecoderHandoff(TestCase):
    def test_isolated_replay_registration_uses_checked_cursor(self):
        from reference.py.nacre_ref.model import HEAD, Region
        from reference.py.nacre_ref.nbe import Reader, Z
        from reference.py.tests.test_admission import declaration, record

        selection.CheckedSelection.setUpClass()
        fixture = selection.CheckedSelection()
        p = fixture.stage_height(fixture.boundary, replay.checked_activation(fixture.net, fixture.boundary, {}))
        book, trial, _, contexts = replay.start_block(p, None)
        ctx = contexts[trial.a]
        where = Region(p.model.profile.ordinals[HEAD], ((0, 1), (0, 1)))
        reg = replace(record(ctx, fixture.author.account, Z, declaration(p.height, (where,))), policy=1)
        for stamp in range(1 << 16):
            reg = replace(reg, stamp=stamp)
            if int.from_bytes(H("commit-stamp", reg.core), "big") >> (256 - ctx.admission.stamp_bits) == 0:
                break
        else:
            self.fail("fixture stamp not found")
        sig = Reader(fixture.author.authority(p.net, "commit-sign", reg.core, initial=False)).blob(32768)
        reg = replace(reg, auth=sig)
        enrollment = replay.enroll_registrations(
            p, book, consensus.Body((reg.encode(),), parsed_registrations=(reg,)), contexts)
        self.assertEqual(tuple(entry.commit.id for entry in enrollment.registered), (reg.id,), enrollment.skipped)
        data = consensus.V7 + seq((reg.encode(),)) + bytes(4)
        header = consensus.TestHeader(**vars(fixture.header(p, p.column, data))).mine(ids=p.ids)
        read = admission.read_registration_records
        read_commitment = admission.Commitment.read

        def verify_record(*args, **kwargs):
            record = read_commitment(*args, **kwargs)
            self.assertEqual(record, reg)
            return record

        def verify_cursor(r, count, *args, **kwargs):
            if not isinstance(r, SpanReader):
                return read(r, count, *args, **kwargs)
            self.assertIsInstance(r, SpanReader)
            self.assertEqual((r.pos, count), (3, 1))
            self.assertFalse(kwargs["collect"])
            with patch.object(admission.Commitment, "read", side_effect=verify_record) as commitment:
                parsed = read(r, count, *args, **kwargs)
                commitment.assert_called_once()
            self.assertEqual(parsed, ())
            self.assertEqual(r.pos, 3 + len(reg.encode()))
            return parsed

        with patch.object(admission, "read_registration_records", side_effect=verify_cursor) as records:
            with self.assertRaisesRegex(ValueError, "header commitments"):
                replay.replay(fixture.net, p, data, header=header.encode())
            self.assertEqual(records.call_count, 2)

        class MeteredPool(node_stream.Reservations):
            peak = 0

            def _acquire(self, amounts):
                super()._acquire(amounts)
                self.peak = max(self.peak, self._used[0])

        with TemporaryDirectory() as directory:
            grant = 8 << 20
            pool = MeteredPool(lambda: node_stream.Resources(memory=grant), directory, chunk_bytes=4096)
            replay._decode_isolated_body(p, data, header, None, pool)
            exact = pool.peak
            peaks = []
            for history in (0, 1024, 4096, 8192):
                book = p.book.copy()
                book.seen.update(i.to_bytes(32, "little") for i in range(history))
                parent = replace(p, book=book)
                for delta in (-1, 0, 1):
                    with self.subTest(history=history, grant=exact + delta):
                        grant = exact + delta
                        pool.peak = 0
                        collect()
                        tracemalloc.start()
                        try:
                            if delta < 0:
                                with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
                                    replay._decode_isolated_body(parent, data, header, None, pool)
                            else:
                                replay._decode_isolated_body(parent, data, header, None, pool)
                            if delta == 0:
                                peaks.append(tracemalloc.get_traced_memory()[1])
                        finally:
                            tracemalloc.stop()
                        if delta >= 0:
                            self.assertEqual(pool.peak, exact)
                        self.assertEqual(pool._used, [0, 0, 0])
            self.assertLess(max(peaks) - min(peaks), 8192, peaks)

    def test_checked_isolated_successor_decodes_before_settlement(self):
        class Fixture(selection.CheckedSelection):
            pass

        if hasattr(network, 'PROFILE_TEST_NET'):
            Fixture.setUpClass()
        else:
            @dataclass(frozen=True)
            class IsolatedParent(network.Parent):
                net: bytes = framing.NET

                def __post_init__(self):
                    if self.net != framing.NET or self.splits:
                        raise ValueError('isolated fixture ancestry')
                    with patch.object(network, 'check_splits',
                                      side_effect=lambda splits, ids, net: consensus.check_splits(
                                          splits, ids, consensus.NET)):
                        super().__post_init__()

                def net_at(self, height):
                    return self.net

            # The current checkout gives profile tests the ordinary tiny Net.
            # Build the same test genesis and checkpoints with the fixture network ID.
            with patch.object(network, 'NET', framing.NET), patch.object(network, 'Parent', IsolatedParent):
                Fixture.setUpClass()

        fixture = Fixture()
        net, p, row = fixture.net, fixture.boundary, fixture.row
        with patch.object(replay, 'preflight_activation', wraps=replay.preflight_activation) as preflight:
            selected = replay.checked_activation(net, p, {})
            preflight.assert_called_once()
        self.assertEqual((p.column.version, selected.column(p).version, selected.transition.outcome), (6, 7, 0))
        key = fixture.author
        nonce = p.book.accounts[key.account].lanes[0]
        tx = transactions.Tx(p.net, transactions.Participant(key.account, nonce=nonce), ((fixture.producer, 7),),
                             500000, 0, p.height + 1, policy=1).signed(key)
        transition = H('transition', selected.transition.encode())
        data = consensus.V7 + b'\x00' + seq((tx,)) + b'\x01' + transition + b'\x00\x00'

        def header(raw, tx_count):
            legacy = fixture.header(p, selected.column(p), raw)
            values = vars(legacy) | {'tx_count': tx_count}
            return consensus.TestHeader(**values).mine(ids=p.ids).encode()

        before = p.book.committed_root()
        legacy = u16(1) + tx[2:]
        wrong_tx = consensus.V7 + b'\x00' + seq((legacy,)) + b'\x01' + transition + b'\x00\x00'
        with self.assertRaisesRegex(ValueError, 'version'):
            replay.replay(net, p, wrong_tx, header=header(wrong_tx, 1))
        with (patch.object(replay, 'frame_body', wraps=replay.frame_body) as frame,
              patch.object(transactions, 'settle', wraps=transactions.settle) as settle):
            with self.assertRaisesRegex(ValueError, 'transaction roots'):
                replay.replay(net, p, data, header=header(data, 1))
            frame.assert_called_once()
            settle.assert_called_once()
        self.assertEqual(p.book.committed_root(), before)

        checked = p.book.staged[row.id]
        book = p.book.copy()
        unsupported = (8, 'TxUnits')
        book.staged[row.id] = replace(checked, unsupported=(unsupported,))
        with (patch.object(replay, 'preflight_activation', side_effect=AssertionError('preflight reached')),
              self.assertRaises(replay.UnsupportedSuccessor) as blocked):
            replay.checked_activation(net, replace(p, book=book), {})
        self.assertIn(unsupported, blocked.exception.parameters)
        public = type('Public', (), {'id': net.id, 'parent': net.parent, '_test_profile': None})()
        with self.assertRaises(replay.UnsupportedSuccessor):
            replay.checked_activation(public, p, {})
