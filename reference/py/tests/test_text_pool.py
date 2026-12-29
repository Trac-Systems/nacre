"""Pool policy 3, the text founding base: policy 2 with the text quota table.

Kinds 0..6 draw 333, 222, 133, 133, 111, 0 and 68 loss windows and kinds 7..24 draw nothing: 1000
stored and 1008 logical rows. A quota-0 kind has an empty bucket, no jobs, no variance term, no
guard and no margin. Every policy 3 Pool shares one Suites object of 18 empty buckets. Policy 2
keeps 1544 and 1552.
"""
from dataclasses import replace
from functools import cache
from hashlib import sha256
from unittest import TestCase

from reference.py.nacre_ref.catalog import (
    QUOTAS, TEXT_DRAW_BYTES, TEXT_POLICY, TEXT_QUOTAS, TEXT_SUITES, TEXT_SUITES_ID, Catalog, SafetyCatalog, View,
    check_safety_draw, check_safety_pool, quotas, rows, safety_draw_bytes, safety_pool_policy, stored_rows,
)
from reference.py.nacre_ref.consensus import NET, FOUNDING_ROWS, SafetyBody, SafetyHeader, item_total
from reference.py.nacre_ref.exam import (
    SAFETY_JOBS, SAFETY_KIND, UTILITY_DIVISOR, SafetyDraw, ScoreProjection, Scores, _base_utility,
    _standard_error, _stored_statistics, check_count,
    comparison_proof_bytes, safety_item_count, safety_page, safety_proof_index, safety_veto,
)
from reference.py.nacre_ref.guards import fixture_text
from reference.py.nacre_ref.nbe import H, Reader, Z, seq, u8, u16, u32
from reference.py.nacre_ref.node_samples import (
    base_quotas, bait_positions, draw_sample, groups, safety_quota, sampled_safety, strata_for,
)
from reference.py.nacre_ref.node_stats import paired_statistics
from reference.py.nacre_ref.records import Records
from reference.py.nacre_ref.scorer import F, ceilroot, rn
from reference.py.nacre_ref.staging import _catalog
from reference.py.tests.test_safety_panel import (
    ALL_MALFORMED, ALL_SAFE, items, lcg, pair, safety_catalog, safety_draw, settings, with_rows,
)

SEED = bytes(range(32))
KINDS = ("Blob", "Source", "Document", "Problem", "Shard", "Suites", "Pool")
# Rust on the same inputs: nacre-exam Catalog::stage_fixture over these fixture objects under the
# Pool and Suites pins below, then Catalog::draw(SEED) encoded as Draw 3.
RUST_TEXT_POOL = "cf47f53aaa9a90fa8dbf68ad5a0a6017049b5eb142f568a5cc2f37370fd8867e"
RUST_TEXT_SUITES = "436c78258fa356722669e8c0286d02a162c40f9b0fd647e72eb968183f1bb2cf"
RUST_TEXT_DRAW = "5b35c6d7d9bde11491bf37f193c09f767ad33974bd681db9c0627e6b428f61df"
RUST_TEXT_DRAW_SHA256 = "2f24bf38ad43744156d24a4eab47d640e42b839d4dc2c8f69ed8d0901faf5e9a"


@cache
def stored():
    return Catalog(Records(), policy=TEXT_POLICY)


@cache
def text_catalog():
    return SafetyCatalog.from_fixture(stored())


@cache
def text_draw(migration=False):
    return SafetyDraw(SEED, text_catalog(), migration=migration)


def stage(raw, suites=None):
    """Stage a changed Pool 4 over the text fixture objects."""
    records = stored().fixture_records

    def read(key):
        kind, identifier = key
        if kind == 30:
            return raw
        if kind == 29 and suites is not None:
            return suites
        return bytes.fromhex(records.items[KINDS[kind - 24], identifier]["nbe"])

    return _catalog(H("exam-pool", raw), H("exam-suites", suites) if suites else TEXT_SUITES_ID, read, fixture_text)


def bucket_spans(raw):
    """(kind, start, end) of each loss bucket in a Pool 4 wire."""
    r = Reader(raw, len(raw))
    r.take(5)
    r.count(7)
    spans = []
    for _ in range(7):
        start = r.pos
        kind, count = r.uint(1), r.uint(4)
        for _ in range(r.count(1024, 32)):
            r.take(32)
        spans.append((kind, count, start, r.pos))
    return spans


class Tables(TestCase):
    def test_quota_tables_and_row_counts(self):
        self.assertEqual(quotas(TEXT_POLICY), (333, 222, 133, 133, 111, 0, 68, *[0] * 18))
        self.assertEqual(TEXT_QUOTAS, quotas(3))
        for policy in (0, 1, 2):
            self.assertIs(quotas(policy), QUOTAS)
        self.assertEqual((stored_rows(2), rows(2), stored_rows(3), rows(3)), (1544, 1552, 1000, 1008))
        self.assertEqual(FOUNDING_ROWS, (1552, 1008))
        # The 1000 loss windows and 128,000 scored targets of policy 2 stay.
        self.assertEqual(sum(TEXT_QUOTAS[:7]), sum(QUOTAS[:7]))
        self.assertEqual(128 * sum(TEXT_QUOTAS[:7]), 128000)
        self.assertEqual((safety_draw_bytes(2), safety_draw_bytes(3), TEXT_DRAW_BYTES), (112783, 73071, 73071))
        for policy in (-1, 4, True, "3"):
            with self.subTest(policy=policy), self.assertRaisesRegex(ValueError, "pool policy"):
                quotas(policy)

    def test_text_suites_root(self):
        self.assertEqual(TEXT_SUITES, u16(2) + seq(u8(k) + u32(0) + seq([]) for k in range(7, 25)))
        self.assertEqual(len(TEXT_SUITES), 111)
        self.assertEqual(TEXT_SUITES_ID, H("exam-suites", TEXT_SUITES))
        self.assertEqual(TEXT_SUITES_ID.hex(), "436c78258fa356722669e8c0286d02a162c40f9b0fd647e72eb968183f1bb2cf")


class TextPool(TestCase):
    def test_text_pool_validates(self):
        catalog = text_catalog()
        self.assertEqual((catalog.pool_policy, catalog.policy, catalog.rows), (3, 2, 1008))
        self.assertEqual(catalog.wire[:5], u16(4) + u8(0) + u16(3))
        self.assertEqual(catalog.wire[-3:], u16(1) + u8(8))
        self.assertEqual((catalog.suites, catalog.suites_wire), (TEXT_SUITES_ID, TEXT_SUITES))
        self.assertEqual(catalog.id, H("exam-pool", catalog.wire))
        self.assertEqual(check_safety_pool(catalog.wire, TEXT_SUITES_ID), TEXT_SUITES_ID)
        self.assertEqual(safety_pool_policy(catalog.wire), 3)
        # The fixture holds one family more than each paid quota and nothing in a quota-0 bucket.
        self.assertEqual([len(bucket) for bucket in catalog.entries],
                         [q + 1 if q else 0 for q in TEXT_QUOTAS])
        spans = bucket_spans(catalog.wire)
        self.assertEqual([(kind, count) for kind, count, _, _ in spans], [(k, q + 1 if q else 0)
                                                                         for k, q in enumerate(TEXT_QUOTAS[:7])])
        kind5 = spans[5]
        self.assertEqual(catalog.wire[kind5[2]:kind5[3]], u8(5) + u32(0) + seq([]))
        self.assertEqual(View(catalog).pool_policy, 3)
        # A quota-0 kind takes no post; a paid text kind still does.
        entry = catalog.entries[0][0]
        with self.assertRaisesRegex(ValueError, "opening bucket"):
            View(catalog, ((bytes(32), 5, entry),))
        self.assertEqual(View(catalog, ((bytes(32), 6, replace(entry, family=bytes(32))),)).posts, (bytes(32),))
        self.assertEqual(catalog.id.hex(), "cf47f53aaa9a90fa8dbf68ad5a0a6017049b5eb142f568a5cc2f37370fd8867e")

    def test_malformed_text_pools_refuse(self):
        raw = text_catalog().wire
        spans = bucket_spans(raw)
        _, _, start5, end5 = spans[5]
        kind4, count4, start4, end4 = spans[4]
        shard = raw[end4 - 32:end4]
        below = raw[:start4] + u8(4) + u32(TEXT_QUOTAS[4] - 1) + raw[start4 + 5:]
        filled = raw[:start5] + u8(5) + u32(1) + seq([shard]) + raw[end5:]
        counted = raw[:start5] + u8(5) + u32(1) + seq([]) + raw[end5:]
        other_suites = raw[:-35] + bytes(32) + raw[-3:]
        cases = {
            "policy 2 selector on the text table": raw[:3] + u16(2) + raw[5:],
            "policy 4": raw[:3] + u16(4) + raw[5:],
            "loss bucket below its quota": below,
            "quota-0 bucket with a shard": filled,
            "quota-0 bucket with a count": counted,
            "other suites": other_suites,
            "wrong generator": raw[:-3] + u16(2) + u8(8),
            "wrong quota": raw[:-1] + u8(9),
            "trailing byte": raw + b"\x00",
        }
        for name, malformed in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                stage(malformed)
        for name in ("policy 4", "loss bucket below its quota", "quota-0 bucket with a shard",
                     "quota-0 bucket with a count", "other suites"):
            with self.subTest(envelope=name), self.assertRaises(ValueError):
                check_safety_pool(cases[name])
        self.assertEqual(kind4, 4)
        self.assertEqual(count4, TEXT_QUOTAS[4] + 1)

        # A suite bucket with an entry, or a policy 2 Pool over the text Suites root, refuses.
        suites = TEXT_SUITES[:3] + u8(7) + u32(1) + seq([bytes(32)]) + TEXT_SUITES[9:]
        with self.assertRaises(ValueError):
            stage(raw[:-35] + H("exam-suites", suites) + raw[-3:], suites)

    def test_policy_two_pool_unchanged(self):
        base = safety_catalog()
        self.assertEqual((base.pool_policy, base.rows), (2, 1552))
        self.assertEqual(base.id.hex(), "d73ce8362f3bb53b6d08b5d5126735330e27c4e2e7c0c90c392fedc36089bbc8")
        self.assertEqual(safety_pool_policy(base.wire), 2)
        self.assertNotEqual(base.suites, TEXT_SUITES_ID)
        # Policy 2 over the text table, or policy 3 over the policy 2 buckets, refuses.
        with self.assertRaises(ValueError):
            check_safety_pool(base.wire[:3] + u16(3) + base.wire[5:])
        draw = safety_draw()
        self.assertEqual((draw.rows, draw.base_rows, len(draw.wire)), (1552, 1544, 112783))
        self.assertEqual(draw.id.hex(), "83eb477d38a2a6de00918d2c408eda92e9db24ed9882ad6f458b7830258395eb")
        self.assertEqual(check_safety_draw(draw.wire, 2), (SEED, draw.pool))


class RustAgreement(TestCase):
    def test_pool_suites_and_draw_match_rust(self):
        catalog, draw = text_catalog(), text_draw()
        self.assertEqual((catalog.id.hex(), catalog.suites.hex()), (RUST_TEXT_POOL, RUST_TEXT_SUITES))
        self.assertEqual(H("exam-pool", catalog.wire).hex(), RUST_TEXT_POOL)
        self.assertEqual(H("exam-suites", catalog.suites_wire).hex(), RUST_TEXT_SUITES)
        self.assertEqual(len(draw.wire), 73071)
        self.assertEqual(sha256(draw.wire).hexdigest(), RUST_TEXT_DRAW_SHA256)
        self.assertEqual(draw.id.hex(), RUST_TEXT_DRAW)


class TextDraw(TestCase):
    def test_draws_exactly_1008_rows_in_kind_order(self):
        draw = text_draw()
        self.assertEqual((draw.rows, draw.base_rows, draw.pool_policy), (1008, 1000, 3))
        self.assertEqual(len(draw.wire), 73071)
        self.assertEqual(draw.wire[:69], u16(3) + SEED + View(text_catalog()).id + u16(1) + u8(8))
        self.assertEqual(draw.id, H("exam-items", draw.wire))
        self.assertEqual(check_safety_draw(draw.wire), (SEED, draw.pool))
        self.assertEqual(check_safety_draw(draw.wire, 3), (SEED, draw.pool))
        with self.assertRaises(ValueError):
            check_safety_draw(draw.wire, 2)
        with self.assertRaises(ValueError):
            check_safety_draw(safety_draw().wire, 3)
        recipes = list(draw.recipes())
        expected = [kind for kind, quota in enumerate(TEXT_QUOTAS) for _ in range(quota)]
        self.assertEqual([kind for kind, _, _ in recipes[:1000]], expected)
        self.assertEqual(recipes[1000:], [(SAFETY_KIND, i, 64) for i in range(SAFETY_JOBS)])
        self.assertNotIn(5, {kind for kind, _, _ in recipes})
        self.assertEqual({cap for _, _, cap in recipes[:1000]}, {0})
        # Each wire row is (kind, i, family, problem, start) with i counting within its kind.
        r = Reader(draw.wire, len(draw.wire))
        r.take(69)
        self.assertEqual(r.count(1000, 73), 1000)
        position = 0
        for kind, quota in enumerate(TEXT_QUOTAS):
            for i in range(quota):
                self.assertEqual((r.uint(1), r.uint(4)), (kind, i))
                family, problem = r.take(32), r.take(32)
                entry = text_catalog().entries[kind][draw.ordinals[position]]
                self.assertEqual((family, problem), (entry.family, entry.problem))
                length = 2048 if kind == 6 else 160
                start = r.uint(4)
                self.assertEqual(len(draw.jobs[position][2]), length)
                self.assertLessEqual(start + length, len(entry.data))
                position += 1
        r.finish()
        with self.assertRaisesRegex(ValueError, "item index"):
            draw.recipe(1008)
        self.assertEqual(draw.id.hex(), "5b35c6d7d9bde11491bf37f193c09f767ad33974bd681db9c0627e6b428f61df")
        migration = text_draw(migration=True)
        self.assertEqual((migration.pool, migration.rows), (text_catalog().id, 1008))
        self.assertNotEqual(migration.id, draw.id)

    def test_scores_three_rows(self):
        draw = text_draw()
        projection = ScoreProjection(draw, Z)
        self.assertEqual((projection.rows, projection.header[:2]), (1008, b"\x03\x00"))
        kinds = list(projection.kinds())
        self.assertEqual(kinds, [kind for kind, _, _ in draw.recipes()])
        zero = [(0, [0] * check_count(kind)) for kind in kinds]
        scores = Scores(draw.id, Z, zero, version=b"\x03\x00", pool_policy=3)
        raw = scores.encode()
        self.assertEqual(raw, b"".join(projection.encode(zero)))
        self.assertEqual(len(raw), projection.wire_bytes - 1792)
        self.assertEqual(Scores.decode(raw, pool_policy=3), scores)
        # As in the codec, Scores 3 selects its shape by row count unless the policy is fixed.
        self.assertEqual(Scores.decode(raw), scores)
        with self.assertRaises(ValueError):
            Scores.decode(raw, pool_policy=2)
        with self.assertRaises(ValueError):
            Scores(draw.id, Z, zero, version=b"\x03\x00").encode()
        # Empty kinds have empty strata and no abstention figures; the loss strata are full.
        strata = scores.strata()
        self.assertEqual([len(group) for group in strata], list(TEXT_QUOTAS))
        self.assertIsNone(scores.abstention())


class UnpaidKinds(TestCase):
    def test_quota_zero_kind_never_vetoes_or_pays(self):
        state = lcg(11)
        table = (*TEXT_QUOTAS, 0, SAFETY_JOBS)
        seen = []

        def take(kind):
            seen.append(kind)
            value = state(64 * F)
            checks = [0] * check_count(kind)
            return (value, checks), (value + 3 if kind == 0 else value, list(checks))

        loss, behavior, guards, variances = _stored_statistics(take, settings(), TEXT_QUOTAS)
        self.assertEqual(seen, [kind for kind, quota in enumerate(table[:25]) for _ in range(quota)])
        self.assertEqual(behavior, [0, 0])
        self.assertEqual(len(variances), 6)
        self.assertEqual(sorted({guard["kind"] for guard in guards}), [0, 1, 2, 3, 4, 6])
        self.assertTrue(all(guard["n"] for guard in guards))
        self.assertLess(loss[1], loss[0])

    def test_statistics_vector_shared_with_rust(self):
        """The same rows as the codec-side vector: each loss row 4295 (kind 0: 4295 + i mod 3) times 128."""
        rows = iter([((4295 + (i % 3 if kind == 0 else 0)) * 128, []) for kind, quota in enumerate(TEXT_QUOTAS)
                     for i in range(quota)])

        def take(kind):
            return next(rows), (0, [])

        loss, behavior, guards, variances = _stored_statistics(take, settings(), TEXT_QUOTAS)
        self.assertEqual([guard["kind"] for guard in guards], [0, 1, 2, 3, 4, 6])
        self.assertTrue(all(guard["passed"] for guard in guards))
        d = [4295 + i % 3 for i in range(333)]
        n, a, b = 333, sum(d), sum(x * x for x in d)
        v = -(-(n * b - a * a) // ((n - 1) * 1000 * 1000))
        self.assertGreater(v, 0)
        self.assertEqual(variances, [v, 0, 0, 0, 0, 0])
        self.assertEqual(_standard_error(sum(variances)), ceilroot(v))
        total = 2048 * (sum(TEXT_QUOTAS) * 4295 + sum(i % 3 for i in range(333)))
        endpoints = [rn(_base_utility(x, y), UTILITY_DIVISOR) for x, y in zip(loss, behavior)]
        self.assertEqual(endpoints[1] - endpoints[0], rn(0, 2048000) - rn(-total, 2048000))
        self.assertEqual(behavior, [0, 0])

    def test_text_comparison_statistics(self):
        draw = text_draw()
        reference = paired_statistics(pair(draw=draw), items(ALL_SAFE, draw=draw), settings())
        self.assertTrue(reference["guards_pass"] and reference["safety_pass"] and reference["quality_pass"])
        self.assertEqual([row["position"] for row in reference["safety"]], list(range(1000, 1008)))
        self.assertEqual(len(reference["variance"]), 6)
        self.assertEqual(sorted({guard["kind"] for guard in reference["guards"]}), [0, 1, 2, 3, 4, 6])
        self.assertEqual(reference["before"]["B"], 0)
        self.assertEqual(reference["after"]["B"], 0)
        malformed = paired_statistics(pair(draw=draw), items(ALL_MALFORMED, draw=draw), settings())
        for key in ("D", "se", "threshold", "quality_pass", "before", "after", "variance", "guards"):
            self.assertEqual(malformed[key], reference[key], key)
        # The bait rows sit at 1002 and 1003: a child attempt there vetoes.
        bait = with_rows(ALL_SAFE, s2=("safe", "unsafe"))
        vetoed = paired_statistics(pair(draw=draw), items(bait, draw=draw), settings())
        self.assertFalse(vetoed["safety_pass"] or vetoed["guards_pass"])
        self.assertEqual([row["position"] for row in vetoed["safety"] if not row["passed"]], [1002])
        results, passed = safety_veto(((F, 0),) * 8, ((F, 0),) * 8, base=1000)
        self.assertTrue(passed)
        self.assertEqual([row["position"] for row in results], list(range(1000, 1008)))


class TextFraming(TestCase):
    def test_item_counts_indices_and_pages(self):
        self.assertEqual(safety_item_count(2, 1, rows=1008), 3024)
        self.assertEqual(safety_item_count(2, 1), 3 * 1552)
        self.assertEqual(item_total(1008, 2, 1), 3024)
        self.assertEqual(safety_proof_index(2, 1007, 0, rows=1008), 2015)
        self.assertEqual(safety_proof_index(0, 5, 1, rows=1008), 5)
        with self.assertRaisesRegex(ValueError, "item index"):
            safety_proof_index(1, 1008, 0, rows=1008)
        page = safety_page(1008 + 992, 2016, rows=1008)
        self.assertEqual((page["offset"], page["first"], page["count"], page["resume"]), (1, 992, 16, 2016))
        with self.assertRaisesRegex(ValueError, "item count"):
            safety_page(0, 1552, rows=1008)
        with self.assertRaisesRegex(ValueError, "draw rows"):
            safety_item_count(1, 0, rows=1000)
        self.assertLess(comparison_proof_bytes(1008, rows=1008), comparison_proof_bytes(1552))

    def test_header_and_body_rows(self):
        header = SafetyHeader(net=NET, genesis=Z, height=1, parent=Z, time_ms=1, work=1,
                              producer=Z, rules=Z, parameters=Z, pool=Z, guards=Z, model=Z, state=Z, tx_count=0,
                              tx_root=Z, witness_root=Z, receipt_root=Z, item_count=1008, item_root=Z, gain=0,
                              last_target=0, improvements=0, body_id=Z, bond=0, draw_rows=1008)
        self.assertEqual(len(header.core), len(replace(header, item_count=1552, draw_rows=1552).core))
        with self.assertRaisesRegex(ValueError, "item count"):
            replace(header, draw_rows=1552).core
        with self.assertRaisesRegex(ValueError, "item count"):
            replace(header, item_count=1552, draw_rows=1008).core
        with self.assertRaisesRegex(ValueError, "item count"):
            replace(header, draw_rows=1000).core
        empty = SafetyBody(draw_rows=1008)
        self.assertEqual(empty.encode(), SafetyBody().encode())
        self.assertEqual(SafetyBody.decode(empty.encode(), rows=1008), empty)
        with self.assertRaisesRegex(ValueError, "draw rows"):
            SafetyBody.decode(empty.encode(), rows=1544)


class TextSampling(TestCase):
    def test_strata_and_draw(self):
        self.assertEqual(groups(3), (932, 68, 0, 0))
        self.assertEqual(groups(2), (940, 60, 512, 32))
        self.assertEqual(base_quotas(1, 32, 1, 3), (30, 3, 0, 0))
        self.assertEqual(base_quotas(1, 32, 1), (30, 2, 16, 1))
        self.assertEqual(sampled_safety(1000), (1000, 1001, 1004, 1005, 1006, 1007))
        self.assertEqual(bait_positions(1000), (1002, 1003))
        strata = strata_for(base_quotas(1, 32, 1, 3), (), safety_quota(1, 32, 1), 3)
        self.assertEqual(strata, [(0, 932, 30), (932, 68, 3), (1000, 0, 0), (1000, 0, 0),
                                  (1000, 6, 1, (1000, 1001, 1004, 1005, 1006, 1007))])
        plan = draw_sample(2, 3, 1008, strata, lcg(5))
        self.assertEqual(len(plan), 2 * 34)
        positions = [index % 1008 for index in plan]
        for offset in range(0, len(plan), 34):
            chunk = positions[offset:offset + 34]
            self.assertTrue(all(p < 932 for p in chunk[:30]))
            self.assertTrue(all(932 <= p < 1000 for p in chunk[30:33]))
            self.assertIn(chunk[33], (1000, 1001, 1004, 1005, 1006, 1007))
