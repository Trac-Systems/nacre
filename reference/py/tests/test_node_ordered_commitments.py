"""Ordered commitments and paths on isolated Python histories."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
from io import BytesIO
import os
from tempfile import TemporaryDirectory
import tracemalloc
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import node_stream, replay, verification
from reference.py.nacre_ref.consensus import Body, Pending, V6, V7
from reference.py.nacre_ref.exam import Policy1Draw
from reference.py.nacre_ref.nbe import H, MAX_U64, V1, Z, list_branch, root, u8, u16, u64, varint, verify_list
from reference.py.nacre_ref.node_jobs import JobExecution, JobReservation, job_memory
from reference.py.nacre_ref.scorer import F
from reference.py.tests import test_node_framing as framing
from reference.py.tests import test_node_row_wire as rows
from reference.py.tests import test_node_job_execution as execution


def direct_branch(items, index):
    level = [H("merkle-leaf", item) for item in items]
    siblings = []
    cursor = index
    while len(level) > 1:
        if cursor ^ 1 < len(level):
            siblings.append(level[cursor ^ 1])
        level = [H("merkle-node", a + b) for a, b in zip(level[::2], level[1::2])] + (
            level[-1:] if len(level) % 2 else [])
        cursor //= 2
    return V1 + u64(index) + u64(len(items)) + u8(len(siblings)) + b"".join(siblings)


class OrderedPaths(TestCase):
    def test_direct_encodings_and_promotion(self):
        leaves = [u64(i) for i in range(257)]
        for count in (0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 127, 128, 129, 255, 256, 257):
            items = leaves[:count]
            expected = rows.direct_root(items)
            self.assertEqual(root(iter(items)), expected)
            indices = range(count) if count <= 17 else (0, 1, count // 2, count - 2, count - 1)
            for index in indices:
                with self.subTest(count=count, index=index):
                    digest, path = list_branch(iter(items), index, count)
                    self.assertEqual((digest, path), (expected, direct_branch(items, index)))
                    self.assertTrue(verify_list(path, items[index], expected, index, count, count))

    def test_location_stream_count_and_depth_bounds(self):
        items = [b"a", b"b", b"c"]
        for count in (-1, 0, MAX_U64 + 1):
            with self.assertRaisesRegex(ValueError, "list proof location"):
                list_branch(iter(items), 0, count)
        for index in (-1, 3, 4):
            with self.assertRaisesRegex(ValueError, "list proof location"):
                list_branch(iter(items), index, 3)
        for actual in (items[:-1], items, [*items, b"d"]):
            if actual == items:
                self.assertEqual(list_branch(iter(actual), 0, 3)[0], rows.direct_root(items))
            else:
                with self.assertRaisesRegex(ValueError, "merkle count"):
                    list_branch(iter(actual), 0, 3)
        item = b"first"
        for count in (MAX_U64 - 1, MAX_U64):
            for depth in (63, 64, 65):
                path = V1 + u64(0) + u64(count) + varint(depth) + Z * depth
                digest = H("merkle-leaf", item)
                for _ in range(64):
                    digest = H("merkle-node", digest + Z)
                if depth == 64:
                    self.assertTrue(verify_list(path, item, digest, 0, count, MAX_U64))
                else:
                    with self.assertRaises(ValueError):
                        verify_list(path, item, digest, 0, count, MAX_U64)

    def test_large_last_leaf_uses_bounded_scratch(self):
        count = (1 << 15) + 1
        leaf = H("merkle-leaf", b"a")
        left = leaf
        for _ in range(15):
            left = H("merkle-node", left + left)
        expected = H("merkle-node", left + leaf)
        tracemalloc.start()
        try:
            digest, proof = list_branch((b"a" for _ in range(count)), count - 1, count)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual((digest, proof), (expected, V1 + u64(count - 1) + u64(count) + b"\x01" + left))
        self.assertLess(peak, 64 << 10)


class PackageCommitments(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = execution.JobExecutionTests()
        cls.fixture.setUpClass()
        cls.draw = cls.fixture.draw((10,))
        cls.key = framing.TestKey(b"x" * 32, b"y" * 32)
        cls.payload = framing.fixture(0).payload()
        with JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(),
                                   reserve=execution.admitted) as jobs:
            job = jobs.generated_job(cls.draw, rows.BASE)
            cls.after = execution.transitions((0, *execution._answer(job)), tied=1)
            cls.before = cls.fixture.before
            cls.pairs = (verification.Comparison(1, cls.draw, cls.before, cls.after, execution.SCORER),
                         verification.Comparison(2, cls.draw, cls.after, cls.before, execution.SCORER))
            first, second = cls.pairs
            left = tuple(first.produce(jobs))
            right = tuple(second.produce(jobs, previous=(first, left)))
            cls.columns = left, right
        cls.old_raw = Body().encode()
        cls.old = framing.header(cls.old_raw, version=V6).mine(ids=(framing.GENESIS,))

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.capacity = node_stream.Resources(1 << 30, 32 << 20, 20)
        self.resources = node_stream.Reservations(lambda: self.capacity, directory.name, chunk_bytes=4096)
        self.lookups = []
        self.copies = {H("edit-payload", self.payload): self.payload}

    @contextmanager
    def lookup(self, owner):
        self.lookups.append(owner)
        raw = self.copies.get(owner)
        if raw is None:
            raise Pending("missing payload")
        yield framing.ShortInput(raw, 73), len(raw)

    def package(self, raw, header, schedule, **form):
        pins = framing.PINS if header._version == V7 else None
        return node_stream.open_package(framing.ShortInput(raw, 113), len(raw), header, framing.LIMITS,
                                        self.resources, pins=pins, payloads=self.lookup, schedule=schedule, **form)

    def opening(self, draw, model, *, signed_length=None, version=V7):
        core = (version + framing.NET + framing.GENESIS + u64(1) + u64(0) + Z + self.key.account + draw + Z
                + H("edit-payload", self.payload) + u64(len(self.payload) if signed_length is None else signed_length)
                + bytes(4))
        return core + self.key.authority(framing.NET, "reveal-sign", core) + bytes(24) + model

    def landing(self, *, pairs=None, columns=None, endpoints=None, draw=None, signed_length=None):
        pairs = self.pairs if pairs is None else pairs
        columns = self.columns if columns is None else columns
        endpoints = self.endpoints if endpoints is None else endpoints
        draw = self.draw.id if draw is None else draw
        encoded = [row for column in columns for row in column]
        items = [rows.item_bytes(item, wide=True) for item in encoded]
        ids = [H("exam-result", u16(3) + draw + endpoints[item.comparison - 1] + endpoints[item.comparison] + raw)
               for item, raw in zip(encoded, items, strict=True)]
        openings = tuple(self.opening(draw, endpoint, signed_length=signed_length if i == 1 else None)
                         for i, endpoint in enumerate(endpoints[1:]))
        improvement = framing.improvement(openings).replace(framing.DRAW, draw, 1)
        raw = V7 + b"\x00\x00\x00\x01" + improvement + varint(len(items)) + b"".join(items)
        h = framing.header(raw, item_count=len(items), payloads=(self.payload,) * len(pairs),
                           item_root=rows.direct_root(ids))
        if signed_length is not None:
            h = replace(h, package_bytes=len(raw) + len(self.payload) + signed_length)
        h = replace(h, height=2, parent=self.old.id, time_ms=1200000, bond=1).mine(
            self.key, grant=framing.GRANT, ids=(framing.GENESIS, self.old.id))
        h.check_work((framing.GENESIS, self.old.id), (0, 600000), 8, framing.NET)
        return raw, h, encoded, ids

    @property
    def endpoints(self):
        return self.before.id, self.after.id, self.before.id

    def test_mixed_history_streamed_scores_and_bound_branches(self):
        self.old.check_work((framing.GENESIS,), (0,), 8, framing.NET)
        self.assertEqual(Body.decode(self.old_raw, header=self.old).encode(), self.old_raw)
        with self.package(self.old_raw, self.old, None) as old:
            self.assertEqual(replay.claimed_item_root((self.before.id,), Z, old), self.old.item_root)
        raw, head, items, ids = self.landing()
        with (self.package(raw, head, self.draw.schedule) as package,
              JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.resources) as jobs):
            self.assertEqual(self.lookups, [H("edit-payload", self.payload)])
            self.assertEqual(b"".join(package.chunks()), raw + self.payload * 2)
            self.assertEqual(replay.claimed_item_root(self.endpoints, self.draw.id, package), head.item_root)
            table = verification.Policy1ItemTable.read_package(package, head, self.pairs, jobs=jobs)
            self.assertEqual(table.root, head.item_root)
            self.assertIs(table.source.data, package.ranges.counted_rows)
            self.assertIs(table.source.data.source, package.ranges.body.source)
            for j, pair in enumerate(self.pairs):
                commitment = table.commitments[j]
                for model, side, expected in ((pair.before, "baseline", commitment.before_scores),
                                              (pair.after, "child", commitment.after_scores)):
                    scores = b"".join(rows.score_bytes(getattr(item, side)) for item in self.columns[j])
                    self.assertEqual(expected, H("exam-scores", u16(2) + pair.draw.id + model.id
                                                 + varint(self.draw.schedule.rows) + scores))
            self.assertEqual(table.commitments[0].after_scores, table.commitments[1].before_scores)
            for index in (0, 1, rows.BASE - 1, rows.BASE, self.draw.schedule.rows - 1,
                          self.draw.schedule.rows, head.item_count - 2, head.item_count - 1):
                path = direct_branch(ids, index)
                with patch.object(jobs, "scorer", wraps=jobs.scorer) as score:
                    proof = table.dispute(head.id, index, jobs=jobs)
                    expected = u16(3) + head.id + rows.item_bytes(items[index], wide=True) + path
                    self.assertEqual(proof, expected)
                    j = index // self.draw.schedule.rows
                    self.assertEqual(verification.bind_policy1_dispute(
                        proof, head.id, self.pairs, head.item_count, table.root, jobs=jobs),
                        (index, self.pairs[j], items[index]))
                    score.assert_not_called()
            self.assertEqual(table.check_selected(0, (rows.BASE,), jobs=jobs), None)

    def test_bound_proof_rejects_location_path_and_context_changes(self):
        raw, head, items, _ = self.landing()
        index = head.item_count - 1
        item = items[index]
        with (self.package(raw, head, self.draw.schedule) as package,
              JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.resources) as jobs):
            table = verification.Policy1ItemTable.read_package(package, head, self.pairs, jobs=jobs)
            proof = table.dispute(head.id, index, jobs=jobs)
            path_start = 34 + len(rows.item_bytes(item, wide=True))
            path_count = path_start + 18
            shifted = proof[:path_start + 2] + u64(index - 1) + proof[path_start + 10:]
            altered = replace(item, after_ids=(1, *item.after_ids[1:]))
            wrong_history = proof[:34] + rows.item_bytes(altered, wide=True) + proof[path_start:]
            for bad, reason in (
                (u16(2) + proof[2:], "version"), (u16(4) + proof[2:], "version"),
                (proof[:path_start] + u16(0) + proof[path_start + 2:], "version"),
                (proof[:path_start] + u16(2) + proof[path_start + 2:], "version"),
                (proof[:path_count] + u8(proof[path_count] - 1) + proof[path_count+1:-32], "invalid encoding"),
                (proof[:path_count] + u8(proof[path_count] + 1) + proof[path_count+1:] + Z, "list proof"),
                (shifted, "invalid encoding"), (wrong_history, "list proof"),
                (proof + b"\0", "trailing bytes"), (proof[:-1], "length"),
            ):
                with patch.object(jobs, "scorer", wraps=jobs.scorer) as score:
                    with self.assertRaisesRegex(ValueError, reason):
                        verification.bind_policy1_dispute(bad, head.id, self.pairs, head.item_count,
                                                          table.root, jobs=jobs)
                    score.assert_not_called()
                self.assertEqual(table.dispute(head.id, index, jobs=jobs), proof)
            for count in (head.item_count - 1, head.item_count, head.item_count + 1):
                if count == head.item_count:
                    verification.bind_policy1_dispute(proof, head.id, self.pairs, count, table.root, jobs=jobs)
                else:
                    with self.assertRaisesRegex(ValueError, "item count"):
                        verification.bind_policy1_dispute(proof, head.id, self.pairs, count, table.root, jobs=jobs)
            for changed in (tuple(replace(pair, draw=replace(self.draw, id=Z)) for pair in self.pairs),
                            (replace(self.pairs[0], after=self.before), replace(self.pairs[1], before=self.before))):
                with self.assertRaisesRegex(ValueError, "list proof"):
                    verification.bind_policy1_dispute(proof, head.id, changed, head.item_count,
                                                      table.root, jobs=jobs)
            for bad in (-1, head.item_count, head.item_count + 1):
                with self.assertRaisesRegex(ValueError, "list proof location"):
                    table.dispute(head.id, bad, jobs=jobs)

    def test_sibling_suffix_is_committed_before_semantic_replay(self):
        clean, head, _, _ = self.landing()
        left, right = self.columns
        suffix = right[-1]
        changed_columns = list(right)
        changed_columns[-1] = replace(suffix, baseline=(F - suffix.baseline[0], []))
        raw, changed, _, _ = self.landing(columns=(left, changed_columns))
        with (self.package(raw, changed, self.draw.schedule) as package,
              JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.resources) as jobs):
            self.assertNotEqual(changed.item_root, head.item_root)
            self.assertEqual(replay.claimed_item_root(self.endpoints, self.draw.id, package), changed.item_root)
            self.assertNotEqual(replay.claimed_item_root((self.before.id, Z, self.before.id),
                                                         self.draw.id, package), changed.item_root)
            with patch.object(jobs, "check_endpoint", wraps=jobs.check_endpoint) as check:
                with self.assertRaisesRegex(ValueError, "prefix result"):
                    verification.Policy1ItemTable.read_package(package, changed, self.pairs, jobs=jobs)
                check.assert_not_called()
            with self.assertRaisesRegex(ValueError, "filing comparison count"):
                replay.claimed_item_root(self.endpoints[:-1], self.draw.id, package)
            with self.package(clean, head, self.draw.schedule) as retry:
                table = verification.Policy1ItemTable.read_package(retry, head, self.pairs, jobs=jobs)
                self.assertEqual(table.root, head.item_root)

    def test_repeated_payload_length_and_missing_retained_range(self):
        clean, head, _, _ = self.landing()
        owner = H("edit-payload", self.payload)
        for length in (len(self.payload) - 1, len(self.payload), len(self.payload) + 1):
            raw, candidate, _, _ = self.landing(signed_length=length)
            self.lookups.clear()
            if length == len(self.payload):
                with self.package(raw, candidate, self.draw.schedule) as package:
                    self.assertEqual(package.length, len(raw) + 2 * length)
            else:
                with self.assertRaisesRegex(ValueError, "opening length"):
                    with self.package(raw, candidate, self.draw.schedule):
                        self.fail("admitted a conflicting signed length")
            self.assertEqual(self.lookups, [owner])
            self.assertEqual(self.resources._used, [0, 0, 0])
        self.copies.clear()
        with self.assertRaisesRegex(Pending, "missing payload"):
            with self.package(clean, head, self.draw.schedule):
                self.fail("admitted a missing payload")
        self.assertEqual(self.resources._used, [0, 0, 0])
        self.copies[owner] = self.payload
        with (self.package(clean, head, self.draw.schedule) as package,
              JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.resources) as jobs):
            table = verification.Policy1ItemTable.read_package(package, head, self.pairs, jobs=jobs)
            seekable = package.ranges.rows.source
            with patch.object(seekable, "read_at", return_value=b""):
                with self.assertRaisesRegex(Pending, "short retained input"):
                    table.dispute(head.id, 0, jobs=jobs)
                with self.assertRaisesRegex(Pending, "short retained input"):
                    replay.claimed_item_root(self.endpoints, self.draw.id, package)
            self.assertEqual(replay.claimed_item_root(self.endpoints, self.draw.id, package), head.item_root)
            self.assertEqual(verification.bind_policy1_dispute(table.dispute(head.id, 0, jobs=jobs), head.id,
                             self.pairs, head.item_count, head.item_root, jobs=jobs)[0], 0)

    def test_unknown_capacity_and_overlapping_pinned_reader(self):
        raw, head, _, _ = self.landing()
        with (self.package(raw, head, self.draw.schedule) as package,
              JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.resources) as jobs):
            table = verification.Policy1ItemTable.read_package(package, head, self.pairs, jobs=jobs)
            clean = table.dispute(head.id, 0, jobs=jobs)
            capacity = self.capacity
            self.capacity = None
            seekable = package.ranges.rows.source
            with patch.object(seekable, "read_at", wraps=seekable.read_at) as read:
                with self.assertRaisesRegex(Pending, "local memory capacity"):
                    table.dispute(head.id, 0, jobs=jobs)
                read.assert_not_called()
            self.capacity = capacity
            proof_memory = job_memory(JobReservation("item path", raw_bytes=table.source.end - table.source.pos))
            with self.resources.hold(memory=capacity.memory - self.resources._used[0] - proof_memory + 1):
                with self.assertRaisesRegex(Pending, "local memory capacity"):
                    table.dispute(head.id, 0, jobs=jobs)
            reader = package.chunks()
            try:
                first_chunk = next(reader)
                self.assertEqual(first_chunk, raw[:len(first_chunk)])
                required = self.resources._used[0] + proof_memory
                for available in (required - 1, required, required + 1):
                    self.capacity = replace(capacity, memory=available)
                    if available < required:
                        with self.assertRaisesRegex(Pending, "local memory capacity"):
                            table.dispute(head.id, 0, jobs=jobs)
                    else:
                        self.assertEqual(table.dispute(head.id, 0, jobs=jobs), clean)
            finally:
                reader.close()
                self.capacity = capacity
            self.assertEqual(table.dispute(head.id, 0, jobs=jobs), clean)
        del table
        self.assertEqual(self.resources._used, [0, 0, 0])

    def test_measured_staging_panel_and_both_scorers_share_the_live_pins(self):
        raw, head, _, _ = self.landing()
        spec = b"staged proposal specification"
        key = 43, H("upgrade-spec", spec)
        planner = self.resources
        limits = self.capacity
        peak = [0, 0, 0]
        causal_peaks = []
        hold = planner.hold
        unit = os.statvfs(planner.directory).f_frsize

        def fixed_allocation(fd):
            # Keep the exact disk neighbors independent of allocator variation
            # across separate copies, while still charging one extra unit.
            length = os.fstat(fd).st_size
            blocks = (length + unit - 1) // unit + bool(length)
            return SimpleNamespace(st_blocks=blocks * unit // 512)

        volume = SimpleNamespace(statvfs=os.statvfs, fstat=fixed_allocation)

        @contextmanager
        def watch(**request):
            with hold(**request):
                peak[:] = map(max, peak, planner._used)
                yield

        def check(*, memory_neighbor=None, fixed_disk=False):
            staged = replay._StagedInputs({key: spec}, resources=planner)
            self.assertEqual(staged.read_authenticated(key), spec)
            with (patch.object(node_stream, "os", volume) if fixed_disk else nullcontext(),
                  node_stream.retain(BytesIO(raw), len(raw), "block-body", head.body_id, planner) as reader,
                  reader.reserve_reader(),
                  self.package(raw, head, self.draw.schedule) as package,
                  JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(),
                                        resources=planner) as jobs):
                self.assertEqual(reader[:2], V7)
                table = verification.Policy1ItemTable.read_package(package, head, self.pairs, jobs=jobs)
                reserve = jobs.reservation
                live = []

                @contextmanager
                def observe(operation, **request):
                    capacity = self.capacity
                    if operation == "causal" and memory_neighbor is not None:
                        # The retained metadata size can vary between otherwise identical runs.
                        required = planner._used[0] + job_memory(JobReservation(operation, **request))
                        self.capacity = replace(capacity, memory=required + memory_neighbor)
                    try:
                        with reserve(operation, **request):
                            live.append(operation)
                            try:
                                if operation == "causal":
                                    self.assertEqual(live.count("scorer"), 2)
                                    self.assertGreaterEqual(planner._used[2], 4)
                                    causal_peaks.append(planner._used[0])
                                yield
                            finally:
                                live.pop()
                    finally:
                        self.capacity = capacity

                with patch.object(jobs, "reservation", observe):
                    self.assertIsNone(table.check_selected(0, (rows.BASE,), jobs=jobs))
            return table

        with patch.object(planner, "hold", watch):
            table = check(fixed_disk=True)
        self.assertIn(peak[0], causal_peaks)
        self.assertEqual(planner._used[2], 1)
        self.assertEqual(next(table.iter_pair(0)).position, 0)
        retained, offsets = planner._used[:], table.commitments
        del table
        self.assertEqual(planner._used, retained)
        del offsets
        self.assertEqual(planner._used, [0, 0, 0])

        for field, measured in zip(("memory", "disk", "files"), peak, strict=True):
            for delta in (-1, 0, 1):
                with self.subTest(field=field, offset=delta):
                    neighbor = delta if field == "memory" else None
                    self.capacity = limits if neighbor is not None else replace(limits, **{field: measured + delta})
                    if delta < 0:
                        with self.assertRaisesRegex(Pending, f"local {field} capacity"):
                            check(memory_neighbor=neighbor, fixed_disk=field == "disk")
                    else:
                        table = check(memory_neighbor=neighbor, fixed_disk=field == "disk")
                        self.assertEqual(table.root, head.item_root)
                        del table
                    self.assertEqual(planner._used, [0, 0, 0])
        self.capacity = None
        with self.assertRaisesRegex(Pending, "local memory capacity"):
            check()
        self.assertEqual(planner._used, [0, 0, 0])
        self.capacity = limits
        self.assertEqual(check().root, head.item_root)
        self.assertEqual(planner._used, [0, 0, 0])

    def test_comparison_zero_and_empty_panel(self):
        source = execution.draw_vectors.CatalogAndDraw
        draw = Policy1Draw.for_migration(framing.NET, framing.TRANSITION, self.old.id, source.base)
        pair = verification.Comparison(0, draw, self.before, self.after, execution.SCORER)
        marker = V7 + b"\x00\x00\x01" + framing.TRANSITION + b"\x00"
        with JobExecution.for_test(execution.SETTINGS, resources=self.resources) as jobs:
            empty = marker + b"\0"
            h = framing.header(empty)
            with self.package(empty, h, None, transition=framing.TRANSITION) as package:
                self.assertEqual(replay.claimed_item_root((self.before.id,), Z, package), h.item_root)
                self.assertEqual(verification.Policy1ItemTable.read_package(package, h, (), jobs=jobs).commitments, ())
            items = tuple(pair.produce(jobs))
            panel, count, digest = execution.encode_panel((pair,), (items,))
            raw = marker + panel
            head = framing.header(raw, item_count=count, item_root=digest)
            with self.package(raw, head, None, transition=framing.TRANSITION, migration=True) as package:
                self.assertEqual(replay.claimed_item_root((self.before.id, self.after.id), draw.id,
                                                         package, start=0), digest)
                table = verification.Policy1ItemTable.read_package(package, head, (pair,), jobs=jobs)
                for index in (0, count - 2, count - 1):
                    proof = table.dispute(head.id, index, jobs=jobs)
                    self.assertEqual(verification.bind_policy1_dispute(
                        proof, head.id, (pair,), count, digest, jobs=jobs), (index, pair, items[index]))
                proof = table.dispute(head.id, 0, jobs=jobs)
                shifted = proof[:34] + u64(1) + proof[42:]
                with self.assertRaisesRegex(ValueError, "item index"):
                    verification.bind_policy1_dispute(shifted, head.id, (pair,), count, digest, jobs=jobs)

    def test_maximum_encoded_row_across_retained_pages(self):
        draw = self.fixture.draw((10,), scale=2, level=7)
        pair = replace(self.pairs[0], draw=draw)
        column = list(self.columns[0][:rows.BASE])
        target = draw.schedule.rows - 1
        for position, (kind, ordinal, cap) in enumerate(rows.recipes(draw)):
            if position >= rows.BASE:
                history = (0,) * (cap if position == target else 1)
                column.append(verification.ItemResult(1, position, kind, ordinal, (0, []), (0, []),
                                                       history, history))
        endpoints = self.before.id, self.after.id
        raw, head, items, ids = self.landing(pairs=(pair,), columns=(column,), endpoints=endpoints, draw=draw.id)
        row = rows.item_bytes(items[target], wide=True)
        self.assertEqual(len(row), 129067)
        proof = u16(3) + head.id + row + direct_branch(ids, target)
        with (self.package(raw, head, draw.schedule) as package,
              JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.resources) as jobs):
            self.assertEqual(replay.claimed_item_root(endpoints, draw.id, package), head.item_root)
            self.assertEqual(verification.bind_policy1_dispute(
                proof, head.id, (pair,), head.item_count, head.item_root, jobs=jobs), (target, pair, items[target]))
            cap = verification.WIDE_DISPUTE_BYTES
            for size in (cap - 1, cap, cap + 1):
                padded = proof + bytes(size - len(proof))
                reason = "trailing bytes" if size <= cap else "item dispute size"
                with self.assertRaisesRegex(ValueError, reason):
                    verification.bind_policy1_dispute(padded, head.id, (pair,), head.item_count,
                                                      head.item_root, jobs=jobs)
            wrong = replace(head, item_root=Z, score_auth=None).mine(
                self.key, grant=framing.GRANT, ids=(framing.GENESIS, self.old.id))
            with (self.package(raw, wrong, draw.schedule) as changed,
                  patch.object(jobs, "check_endpoint", wraps=jobs.check_endpoint) as check):
                with self.assertRaisesRegex(ValueError, "item root"):
                    verification.Policy1ItemTable.read_package(changed, wrong, (pair,), jobs=jobs)
                check.assert_not_called()
            with self.assertRaisesRegex(execution.InvalidCommitment, "history"):
                verification.Policy1ItemTable.read_package(package, head, (pair,), jobs=jobs)
