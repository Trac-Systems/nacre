"""Row wire vectors on isolated Draw 1 and Draw 2 histories."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from mmap import ACCESS_READ, mmap
from struct import pack
from tempfile import TemporaryFile
from threading import Event
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import node_rows
from reference.py.nacre_ref.catalog import QUOTAS, View
from reference.py.nacre_ref.consensus import Pending
from reference.py.nacre_ref.edits import fixture
from reference.py.nacre_ref.exam import Draw, Policy1Draw, ScoreProjection, Scores
from reference.py.nacre_ref.model import Model, V
from reference.py.nacre_ref.nbe import H, Reader, root
from reference.py.nacre_ref.outcome import FrozenPlan, Plan
from reference.py.nacre_ref.scorer import F
from reference.py.nacre_ref.verification import Comparison, ItemResult, ItemTable
from reference.py.tests import test_node_pool_draw as draw_vectors

BASE = 1544
MAX64 = (1 << 64) - 1
LOSS = 128 * 525 * F
SEED = bytes(range(32))


def count_bytes(value):
    encoded = bytearray()
    while value > 127:
        encoded.append(value % 128 + 128)
        value //= 128
    encoded.append(value)
    return bytes(encoded)


def score_bytes(row):
    value, checks = row
    return pack("<Q", value) + count_bytes(len(checks)) + b"".join(pack("<Q", c) for c in checks)


def item_bytes(item, wide):
    header = pack("<QQBI" if wide else "<QHBI",
                  item.comparison, item.position, item.kind, item.ordinal)
    histories = b"".join(count_bytes(len(ids)) + pack(f"<{len(ids)}I", *ids)
                         for ids in (item.before_ids, item.after_ids)) if item.kind >= 17 else b""
    return header + score_bytes(item.baseline) + score_bytes(item.child) + histories


def item_id(pair, raw, wide):
    header = pack("<H", 3 if wide else 2) + pair.draw.id + pair.before.id + pair.after.id
    return H("exam-result", header + raw)


def direct_root(items):
    layer = [H("merkle-leaf", item) for item in items]
    while len(layer) > 1:
        layer = [H("merkle-node", a + b) for a, b in zip(layer[::2], layer[1::2])] + (
            layer[-1:] if len(layer) % 2 else [])
    return layer[0] if layer else H("merkle-empty", b"")


def endpoint(kind, column):
    if kind == 9:
        return F - column, [F - column]
    if kind == 15:
        return column, [F if column % 2 else 0]
    if kind == 16:
        return F, [F, F if column % 2 else 0]
    if kind >= 17:
        return (F if column % 2 else 0), []
    return column, []


def recipes(draw):
    for (kind, _, _), ordinal in zip(draw.jobs, draw.ordinals, strict=True):
        yield kind, ordinal, 64 if kind >= 17 else 0
    if isinstance(draw, Policy1Draw):
        for band in draw.schedule.bands:
            for ordinal in range(band.quota):
                yield 25, ordinal, 128 * (1, 2, 4, 8, 16, 32, 64, 126)[band.level]


@dataclass(frozen=True)
class Wire:
    raw: bytes
    count: int
    root: bytes
    pairs: tuple
    commitments: tuple


def wire_for(pairs, *, maximum=False, alter=None):
    wide = bool(pairs) and isinstance(pairs[0].draw, Policy1Draw)
    rows = sum(pair.draw.schedule.rows if wide else BASE for pair in pairs)
    wire = bytearray(count_bytes(rows))
    ids, commitments = [], []
    for column, pair in enumerate(pairs):
        left, right = [], []
        start = len(wire)
        for position, (kind, ordinal, cap) in enumerate(recipes(pair.draw)):
            history = (V - 1 if maximum else V - 2,) * (cap if maximum else bool(cap))
            item = ItemResult(pair.number, position, kind, ordinal, endpoint(kind, column),
                              endpoint(kind, column + 1), history, history)
            raw = item_bytes(item, wide)
            if alter is not None:
                raw = alter(item, raw)
            wire.extend(raw)
            ids.append(item_id(pair, raw, wide))
            left.append(score_bytes(item.baseline))
            right.append(score_bytes(item.child))

        def score_id(model, scores):
            prefix = pack("<H", 2 if wide else 1) + pair.draw.id + model.id
            return H("exam-scores", prefix + count_bytes(len(scores)) + b"".join(scores))

        commitments.append(node_rows.PairCommitment(start, len(wire), score_id(pair.before, left),
                                                     score_id(pair.after, right)))
    return Wire(bytes(wire), rows, direct_root(ids), pairs, tuple(commitments))


class RowCodec(TestCase):
    @classmethod
    def setUpClass(cls):
        source = draw_vectors.CatalogAndDraw
        source.setUpClass()
        cls.base = source.base
        cls.legacy = Draw(SEED, source.fixture)
        cls.active = cls.draw(1)
        cls.migration = Policy1Draw.for_migration(draw_vectors.NET, bytes(32), SEED, cls.base)
        cls.before = Model()
        edit = fixture(0)
        cls.after, _ = edit.apply(cls.before, 0, edit.declaration(0))

    @classmethod
    def draw(cls, scale, levels=(0,) * 32):
        plan = FrozenPlan(cls.base.registry, Plan(scale, levels))
        return Policy1Draw.from_view(SEED, View(cls.base), plan)

    def pairs(self, draw, count=1, start=1):
        models = self.before, self.after
        return tuple(Comparison(j + start, draw, models[j % 2], models[(j + 1) % 2]) for j in range(count))

    def read(self, wire, *, raw=None, count=None, pairs=None, expected=None):
        reader = Reader(wire.raw if raw is None else raw)
        out = node_rows.scan_items(reader, wire.pairs if pairs is None else pairs,
                                   wire.count if count is None else count,
                                   wire.root if expected is None else expected)
        reader.finish()
        return out

    def reject_then_retry(self, wire, raw, reason, *, expected=None):
        reader = Reader(raw)
        with self.assertRaisesRegex(ValueError, reason):
            node_rows.scan_items(reader, wire.pairs, wire.count, wire.root if expected is None else expected)
        self.assertEqual(reader.pos, 0)
        self.assertEqual(self.read(wire), wire.commitments)

    def test_all_kinds_widths_and_direct_preimages(self):
        for draw in (self.legacy, self.active):
            pair, = self.pairs(draw)
            wide = draw is self.active
            seen = set()
            ids = []
            for position, (kind, ordinal, cap) in enumerate(recipes(draw)):
                if kind in seen:
                    continue
                seen.add(kind)
                history = (0, V - 1) if cap else ()
                item = ItemResult(1, position, kind, ordinal, endpoint(kind, 1),
                                  endpoint(kind, 2), history, history)
                expected = item_bytes(item, wide)
                self.assertEqual(item.encode(draw=draw), expected)
                if not wide:
                    self.assertEqual(item.encode(), expected)
                r = Reader(expected)
                self.assertEqual(ItemResult.read_bound(r, pair, position), item)
                r.finish()
                ids.append(item_id(pair, expected, wide))
                self.assertEqual(pair.digest(item), ids[-1])
            self.assertEqual(seen, set(range(26 if wide else 25)))
            for size in (0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 25, 26):
                raw_ids = ids[:size]
                self.assertEqual(root(iter(raw_ids)), direct_root(raw_ids))
                if raw_ids:
                    self.assertNotEqual(root(H("merkle-leaf", x) for x in raw_ids), direct_root(raw_ids))
        empty = wire_for(())
        self.assertEqual(self.read(empty), ())
        self.reject_then_retry(empty, b"\x00\x00", "item length")

    def test_scores_lengths_and_projection(self):
        for draw, rows, size in ((self.legacy, 1544, 15756), (self.migration, 1544, 15756),
                                 (self.active, 2104, 20796), (self.draw(2), 2664, 25836),
                                 (self.draw(8192, (7,) * 32), 4589064, 41303438)):
            projection = ScoreProjection(draw, self.before.id)
            self.assertEqual((projection.rows, projection.wire_bytes), (rows, size))
            if draw is self.legacy:
                endpoint_rows = [endpoint(k, 0) for k, quota in enumerate(QUOTAS) for _ in range(quota)]
                self.assertEqual(b"".join(projection.encode(endpoint_rows)),
                                 Scores(draw.id, self.before.id, endpoint_rows).encode())
            if rows > 2664:
                continue
            wide = isinstance(draw, Policy1Draw)
            scores = [endpoint(k, 0) for k, _, _ in recipes(draw)]
            expected = (pack("<H", 2 if wide else 1) + draw.id + self.before.id + count_bytes(rows)
                        + b"".join(map(score_bytes, scores)))
            self.assertEqual(b"".join(projection.encode(iter(scores))), expected)
            pair, = self.pairs(draw, start=0 if draw is self.migration else 1)
            wire = wire_for((pair,))
            projected_id = self.read(wire)[0].before_scores
            projection.verify(expected, projected_id)
            for malformed in (scores[:-1], scores + [scores[-1]]):
                with self.assertRaisesRegex(ValueError, "score row count"):
                    b"".join(projection.encode(malformed))
            for raw in (expected[:-1], expected + b"\0"):
                with self.assertRaisesRegex(ValueError, "score receipt length"):
                    projection.verify(raw, H("exam-scores", raw))
            for offset, width, values, failure in (
                    (0, 2, (1, 2, 3) if wide else (0, 1, 2), "version"),
                    (66, 2, (rows - 1, rows, rows + 1), "score row count")):
                for j, value in enumerate(values):
                    field = count_bytes(value) if offset else pack("<H", value)
                    raw = expected[:offset] + field + expected[offset + width:]
                    if j == 1:
                        projection.verify(raw, projected_id)
                    else:
                        with self.assertRaisesRegex(ValueError, failure):
                            projection.verify(raw, H("exam-scores", raw))
            changes = ((2, "score draw"), (34, "score model"), (68, "score projection"))
            for offset, failure in changes:
                raw = expected[:offset] + bytes([expected[offset] ^ 1]) + expected[offset + 1:]
                with self.assertRaisesRegex(ValueError, failure):
                    projection.verify(raw, projected_id)

    def test_pair_bounds_and_counts_before_row_reads(self):
        for draw, first, low, high in ((self.legacy, 1, 54856, 70984), (self.migration, 0, 64120, 80248),
                                       (self.active, 1, 91560, 677768)):
            with self.subTest(rows=low):
                pairs = self.pairs(draw, start=first)
                minimum, maximum = wire_for(pairs), wire_for(pairs, maximum=True)
                self.assertEqual(len(minimum.raw), 2 + low)
                self.assertEqual(len(maximum.raw), 2 + high)
                self.assertEqual(self.read(minimum), minimum.commitments)
                self.assertEqual(self.read(maximum), maximum.commitments)
                self.reject_then_retry(minimum, minimum.raw + b"\0", "trailing bytes")
                self.reject_then_retry(maximum, maximum.raw[:-1], "length")
                with patch.object(node_rows, "_endpoints", side_effect=AssertionError("read before preflight")):
                    for raw in (minimum.raw[:-1], maximum.raw + b"\0"):
                        with self.assertRaisesRegex(ValueError, "item length"):
                            self.read(minimum, raw=raw)
                    for delta in (-1, 1):
                        with self.assertRaisesRegex(ValueError, "item count"):
                            self.read(minimum, count=minimum.count + delta)
                        with self.assertRaisesRegex(ValueError, "item count"):
                            self.read(minimum, raw=count_bytes(minimum.count + delta) + minimum.raw[2:])
                    for raw, message in ((b"\x80\x00", "non-minimal varint"),
                                         (b"\xff" * 10, "varint overflow"),
                                         (count_bytes(MAX64), "item count")):
                        with self.assertRaisesRegex(ValueError, message):
                            self.read(minimum, raw=raw)

        for rows in (0, 1, BASE - 1, BASE, BASE + 1, 2104, 4589064, 11450058248, MAX64):
            limit = MAX64 // rows if rows else MAX64
            for pairs in (limit - 1, limit, limit + 1):
                if pairs > MAX64 or rows * pairs > MAX64:
                    with self.assertRaisesRegex(ValueError, "item count"):
                        node_rows.checked_item_count(rows, pairs)
                else:
                    self.assertEqual(node_rows.checked_item_count(rows, pairs), rows * pairs)
        for rows, pairs in ((-1, 1), (MAX64 + 1, 1), (BASE, -1), (BASE, MAX64 + 1)):
            with self.assertRaisesRegex(ValueError, "item count inputs"):
                node_rows.checked_item_count(rows, pairs)

        for length, error in ((MAX64 - 1, "item length"), (MAX64, "item length"),
                              (MAX64 + 1, "item range length")):
            r = Reader(b"\x00")
            r.end = length
            with self.assertRaisesRegex(ValueError, error):
                node_rows.scan_items(r, (), 0, direct_root(()))
            self.assertEqual(r.pos, 0)
        max128 = (1 << 128) - 1
        for offset, error in ((max128 - 1, "truncated"), (max128, "truncated"),
                              (max128 + 1, "item range offsets")):
            with self.subTest(offset=offset):
                r = Reader(b"")
                r.pos = r.end = offset
                with self.assertRaisesRegex(ValueError, error):
                    node_rows.scan_items(r, (), 0, direct_root(()))
                self.assertEqual(r.pos, offset)

    def test_order_and_both_shared_boundaries(self):
        for draw in (self.legacy, self.active):
            pairs = self.pairs(draw, count=3)
            wire = wire_for(pairs)
            with patch.object(node_rows, "ScoreProjection", wraps=ScoreProjection) as projections:
                self.assertEqual(self.read(wire), wire.commitments)
            self.assertEqual(projections.call_count, 4)
            self.assertEqual(tuple(a.after_scores for a in wire.commitments[:-1]),
                             tuple(b.before_scores for b in wire.commitments[1:]))
            before, second, third = pairs
            for contexts, failure in (
                    ((before, replace(second, draw=self.migration), third), "changed-draw"),
                    ((before, replace(second, before=self.before), third), "prefix model"),
                    ((before, replace(second, number=1), third), "comparison order"),
                    ((before, replace(second, number=3), third), "comparison order"),
                    ((replace(before, number=0), second, third), "migration comparison")):
                with self.assertRaisesRegex(ValueError, failure):
                    self.read(wire, pairs=contexts)
            for comparison, position, change in (
                    (2, 0, dict(baseline=(0, []))),
                    (2, 0, dict(baseline=(2, []))),
                    (2, sum(QUOTAS[:9]), dict(child=(F - 2, [F - 3]))),
                    (3, sum(QUOTAS[:9]), dict(baseline=(F - 2, [F - 1]))),
                    (2, BASE - 1, dict(after_ids=(V - 3,))),
                    (2, BASE - 1, dict(after_ids=(V - 1,))),
                    (3, BASE - 1, dict(before_ids=(V - 3,))),
                    (3, BASE - 1, dict(before_ids=(V - 1,)))):
                def alter(item, raw):
                    if (item.comparison, item.position) == (comparison, position):
                        return item_bytes(replace(item, **change), isinstance(draw, Policy1Draw))
                    return raw

                changed = wire_for(pairs, alter=alter)
                self.assertNotEqual(changed.root, wire.root)
                self.reject_then_retry(wire, changed.raw, "prefix result", expected=changed.root)

        legacy = wire_for(self.pairs(self.legacy))
        migration = wire_for(self.pairs(self.migration, start=0))
        regular = wire_for(self.pairs(self.active))
        for record in (legacy, migration, regular, legacy):
            self.assertEqual(self.read(record), record.commitments)
        with self.assertRaisesRegex(ValueError, "migration comparison"):
            self.read(regular, pairs=self.pairs(self.active, start=0))
        with self.assertRaisesRegex(ValueError, "historical item table"):
            ItemTable(self.pairs(self.migration, start=0), ())

    def test_rebound_bad_rows_and_root(self):
        pairs = self.pairs(self.active)
        good = wire_for(pairs)
        ordinal = self.active.ordinals[1]
        for pos, fields, failure in (
                (1, dict(comparison=0), "item comparison"),
                (1, dict(comparison=2), "item comparison"),
                (1, dict(position=0), "item position"),
                (1, dict(position=2), "item position"),
                (1, dict(ordinal=ordinal - 1), "draw row"),
                (1, dict(ordinal=ordinal + 1), "draw row"),
                (BASE, dict(kind=24), "draw row"),
                (BASE, dict(kind=26), "draw row"),
                (BASE, dict(ordinal=1), "draw row"),
                (BASE + 1, dict(ordinal=0), "draw row"),
                (BASE + 1, dict(ordinal=2), "draw row"),
                (BASE, dict(after_ids=(0,) * 129), "length"),
                (BASE, dict(before_ids=(V,)), "history ID"),
                (sum(QUOTAS[:9]), dict(child=(F, [])), "check count")):
            def alter(item, raw):
                if item.position == pos:
                    return item_bytes(replace(item, **fields), True)
                if "child" in fields and item.position == BASE + 1:
                    # Preserve the enclosing minimum after removing an eight-byte check.
                    return item_bytes(replace(item, after_ids=(0, 0, 0)), True)
                return raw

            malformed = wire_for(pairs, alter=alter)
            self.reject_then_retry(good, malformed.raw, failure, expected=malformed.root)
        for transform in (lambda raw: raw[:-1], lambda raw: raw + b"\0"):
            self.reject_then_retry(good, transform(good.raw), "item length|trailing bytes")
        for index in (0, 31):
            wrong = bytes(x ^ (i == index) for i, x in enumerate(good.root))
            self.reject_then_retry(good, good.raw, "item root", expected=wrong)
        for pair in (replace(pairs[0], before=self.after), replace(pairs[0], after=self.before)):
            with self.assertRaisesRegex(ValueError, "item root"):
                self.read(good, pairs=(pair,))

        first = good.raw[2:41]

        def duplicate(item, raw):
            return first if item.position == 1 else raw

        malformed = wire_for(pairs, alter=duplicate)
        self.assertEqual((len(malformed.raw), malformed.count), (len(good.raw), good.count))
        self.reject_then_retry(good, malformed.raw, "item position", expected=malformed.root)

        draw = self.active
        position = next(i for i, ordinal in enumerate(draw.ordinals) if ordinal != draw.jobs[i][1])

        def substitute_draw_index(item, raw):
            if item.position == position:
                return item_bytes(replace(item, ordinal=draw.jobs[position][1]), True)
            return raw

        malformed = wire_for(pairs, alter=substitute_draw_index)
        self.reject_then_retry(good, malformed.raw, "draw row", expected=malformed.root)

    def test_high_positions_and_ordinals(self):
        draw = self.draw(8192, (7,) * 32)
        pair, = self.pairs(draw)
        for position in (BASE - 1, BASE, BASE + 1, 65534, 65535, 65536,
                         draw.schedule.rows - 2, draw.schedule.rows - 1):
            if position < BASE:
                kind, ordinal = draw.jobs[position][0], draw.ordinals[position]
            else:
                kind, ordinal = 25, draw.generated_job(position).ordinal
            item = ItemResult(1, position, kind, ordinal, (F, []), (0, []), (0,), (V - 1,))
            raw = item.encode(draw=draw)
            self.assertEqual(raw, item_bytes(item, True))
            self.assertEqual(pair.digest(item), item_id(pair, raw, True))
            self.assertEqual(ItemResult.read_bound(Reader(raw), pair, position), item)
            for incorrect in (position - 1, position + 1):
                wrong = raw[:8] + pack("<Q", incorrect) + raw[16:]
                with self.assertRaisesRegex(ValueError, "item position"):
                    ItemResult.read_bound(Reader(wrong), pair, position)
        for position in (-1, draw.schedule.rows, draw.schedule.rows + 1, MAX64, MAX64 + 1):
            with self.assertRaisesRegex(ValueError, "item index"):
                node_rows.RowLayout(draw).recipe(position)
        j = next(i for i, x in enumerate(draw.ordinals) if x != draw.jobs[i][1])
        item = ItemResult(1, j, draw.jobs[j][0], draw.ordinals[j], (0, []), (0, []))
        for ordinal in (item.ordinal - 1, item.ordinal + 1, draw.jobs[j][1]):
            with self.assertRaisesRegex(ValueError, "draw row"):
                replace(item, ordinal=ordinal).encode(draw=draw)

    def test_score_domains_and_diagnostics_on_each_side(self):
        pair, = self.pairs(self.active)
        starts = [sum(QUOTAS[:kind]) for kind in range(26)]
        for kind, values, good in ((0, (-1, 0, 1, LOSS - 1, LOSS, LOSS + 1), (0, LOSS)),
                                   (7, (-1, 0, 1, F - 1, F, F + 1), (0, F)),
                                   (17, (-1, 0, 1, F - 1, F, F + 1), (0, 0)),
                                   (25, (-1, 0, 1, F - 1, F, F + 1), (0, 0))):
            pos = starts[kind]
            ordinal = self.active.ordinals[pos] if kind < 25 else 0
            history = (1,) if kind >= 17 else ()
            item = ItemResult(1, pos, kind, ordinal, (0, []), (0, []), history, history)
            for side in ("baseline", "child"):
                for value in values:
                    candidate = replace(item, **{side: (value, [])})
                    valid = good[0] <= value <= good[1] or (kind >= 17 and value == F)
                    self.check_item(candidate, pair, valid, "invalid encoding")
        for kind in (7, 9, 15, 16):
            pos = starts[kind]
            item = ItemResult(1, pos, kind, self.active.ordinals[pos], endpoint(kind, 0), endpoint(kind, 0))
            for side in ("baseline", "child"):
                _, checks = endpoint(kind, 0)
                n = len(checks)
                for length in (max(0, n - 1), n, n + 1, 4, 5):
                    candidate = replace(item, **{side: (F, [F] * length)})
                    error = "check count" if length <= 4 else "check count|length"
                    self.check_item(candidate, pair, length == n, error)
                for j in range(n):
                    for value in (-1, 0, 1, F - 1, F, F + 1, MAX64):
                        changed = [*checks[:j], value, *checks[j + 1:]]
                        candidate = replace(item, **{side: (F, changed)})
                        valid = 0 <= value <= F if kind == 9 else value in (0, F)
                        self.check_item(candidate, pair, valid, "invalid encoding")

    def check_item(self, item, pair, valid, failure):
        if valid:
            raw = item.encode(draw=pair.draw)
            self.assertEqual(raw, item_bytes(item, True))
            self.assertEqual(ItemResult.read_bound(Reader(raw), pair, item.position), item)
            return
        with self.assertRaisesRegex(ValueError, failure):
            item.encode(draw=pair.draw)
        # Negative neighbors of zero are tested at the encoder.
        if any(x < 0 for value, checks in (item.baseline, item.child) for x in (value, *checks)):
            return
        raw = item_bytes(item, True)
        reader = Reader(raw)
        with self.assertRaisesRegex(ValueError, failure):
            ItemResult.read_bound(reader, pair, item.position)
        self.assertEqual(reader.pos, 0)

    def test_history_boundaries_and_varint_widths_on_each_side(self):
        draw = self.draw(2, tuple(i % 8 for i in range(32)))
        pair, = self.pairs(draw)
        by_factor = {band.factor: band for band in draw.schedule.bands}
        guard = next(i for i, job in enumerate(draw.jobs) if job[0] == 17)
        limits = [(guard, 17, draw.ordinals[guard], 64)]
        limits += [(b.first, 25, 0, 128 * f) for f, b in sorted(by_factor.items())]
        self.assertEqual([x[-1] for x in limits], [64, 128, 256, 512, 1024, 2048, 4096, 8192, 16128])
        for pos, kind, ordinal, cap in limits:
            item = ItemResult(1, pos, kind, ordinal, (F, []), (0, []), (0,), (V - 1,))
            for side in ("before_ids", "after_ids"):
                for n in sorted({0, 1, 2, 63, 64, 65, 127, 128, 129, cap - 1, cap, cap + 1}):
                    trial = replace(item, **{side: (0,) * n})
                    self.check_item(trial, pair, 1 <= n <= cap, "history count|length")
                for token in (-1, 0, 1, V - 2, V - 1, V, (1 << 32) - 1):
                    trial = replace(item, **{side: (token,)})
                    if token < 0:
                        with self.assertRaisesRegex(ValueError, "history ID"):
                            trial.encode(draw=draw)
                    else:
                        self.check_item(trial, pair, token < V, "history ID")
            longest = replace(item, before_ids=(0,) * cap, after_ids=(V - 1,) * cap)
            self.assertEqual(len(item.encode(draw=draw)), 49)
            self.assertEqual(len(longest.encode(draw=draw)), 39 + 2 * len(count_bytes(cap)) + 8 * cap)
            raw = item.encode(draw=draw)
            for index in (39, 44):
                overlong = raw[:index] + b"\x81\x00" + raw[index + 1:]
                with self.assertRaisesRegex(ValueError, "non-minimal varint"):
                    ItemResult.read_bound(Reader(overlong), pair, pos)
            r = Reader(raw[:-1])
            with self.assertRaisesRegex(ValueError, "length"):
                ItemResult.read_bound(r, pair, pos)
            self.assertEqual(r.pos, 0)
            r = Reader(raw + b"\0")
            self.assertEqual(ItemResult.read_bound(r, pair, pos), item)
            with self.assertRaisesRegex(ValueError, "trailing bytes"):
                r.finish()
        pos = by_factor[126].first
        item = ItemResult(1, pos, 25, 0, (0, []), (F, []), (0,) * 8191, (0,))
        for n, length in ((8181, 65531), (8182, 65535), (8183, 65539)):
            trial = replace(item, after_ids=(0,) * n)
            raw = trial.encode(draw=draw)
            self.assertEqual(len(raw), length)
            self.assertEqual(ItemResult.read_bound(Reader(raw), pair, pos), trial)

    def test_pinned_input_and_independent_retry(self):
        wire = wire_for(self.pairs(self.active, count=2))
        acquired, release = Event(), Event()
        with TemporaryFile() as backing:
            backing.write(b"body" + wire.raw)
            backing.flush()
            with mmap(backing.fileno(), 0, access=ACCESS_READ) as mapped, ThreadPoolExecutor(1) as pool:
                def hold_reader():
                    r = Reader(mapped, len(mapped))
                    self.assertEqual(r.take(4), b"body")
                    acquired.set()
                    if not release.wait(10):
                        raise AssertionError("concurrent scan timed out")
                    return node_rows.scan_items(r, wire.pairs, wire.count, wire.root)

                pinned = pool.submit(hold_reader)
                try:
                    self.assertTrue(acquired.wait(10))
                    r = Reader(mapped, len(mapped))
                    self.assertEqual(r.take(4), b"body")
                    with patch.object(node_rows, "_endpoints", side_effect=Pending("unavailable row reader")):
                        with self.assertRaisesRegex(Pending, "unavailable row reader"):
                            node_rows.scan_items(r, wire.pairs, wire.count, wire.root)
                    self.assertEqual(r.pos, 4)
                    with self.assertRaisesRegex(ValueError, "item root"):
                        node_rows.scan_items(r, wire.pairs, wire.count, bytes(32))
                    self.assertEqual(r.pos, 4)
                    expected = tuple(replace(p, start=p.start + 4, end=p.end + 4) for p in wire.commitments)
                    self.assertEqual(node_rows.scan_items(r, wire.pairs, wire.count, wire.root), expected)
                finally:
                    release.set()
                self.assertEqual(pinned.result(), expected)
