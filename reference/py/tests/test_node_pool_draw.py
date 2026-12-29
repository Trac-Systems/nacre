import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref.admission import Reveal, TrialContext
from reference.py.nacre_ref.capacity import Capacity
from reference.py.nacre_ref.catalog import (
    Catalog, Entry, ExamPost, Exams, Novelty, Policy1Catalog, QUOTAS, Source, View, blob_id, synthetic_tokens,
)
from reference.py.nacre_ref.consensus import PROFILE_TEST_NET, Pending
from reference.py.nacre_ref.exam import Draw, Policy1Draw, pick
from reference.py.nacre_ref.guards import fixture_text
from reference.py.nacre_ref.ledger import Ledger
from reference.py.nacre_ref.nbe import H, root, string
from reference.py.nacre_ref.outcome import (
    Family, FrozenPlan, OutcomeDraw, Plan, Registry, decode_policy1_pool, policy1_pool,
)
from reference.py.nacre_ref.records import Records
from reference.py.nacre_ref.staging import TAGS, _catalog
from reference.py.nacre_ref.transactions import ExamOpen, ExamSeal
from reference.py.nacre_ref.trials import DrawTerms, FrozenOutcomeTrial, MissingTrialData, open_trial


NET = PROFILE_TEST_NET
ONE = b"\x01\x00"


def digest(n):
    return n.to_bytes(32, "little")


def count(n):
    result = []
    while n > 127:
        result.append((n % 128) + 128)
        n //= 128
    return bytes(result + [n])


def roster(enabled=range(32), size=32):
    return Registry(tuple(Family(i, 1, int(i == 3), i in enabled) for i in range(size)))


def pool3(pool, registry):
    ext = struct.pack("<9H", 2, 1, 2, 4, 8, 16, 32, 64, 126)
    return (b"\x03\x00\x00\x01\x00" + pool[5:] + ext + count(len(registry.families))
            + b"".join(struct.pack("<QHBB", f.id, f.generator, f.class_, f.enabled) for f in registry.families))


def draw_bytes(seed, pool, buckets, plan=None):
    # A full permutation and direct integer framing independently check the sparse selector.
    rows, ordinals = [], []
    for kind, (bucket, quota) in enumerate(zip(buckets, QUOTAS, strict=True)):
        ordering = list(range(len(bucket)))
        for i in range(quota):
            def sample(purpose, span):
                key = ONE + seed + pool + struct.pack("<BBI", purpose, kind, i)
                word = struct.unpack_from("<Q", H("exam-draw", key))[0]
                return (span * word) // (1 << 64)

            other = i + sample(0, len(bucket) - i)
            ordering[i], ordering[other] = ordering[other], ordering[i]
            ordinal = ordering[i]
            item = bucket[ordinal]
            start = sample(1, len(item.data) - (2048 if kind == 6 else 160) + 1) if kind < 7 else 0
            ordinals.append(ordinal)
            rows.append(struct.pack("<BI", kind, i) + item.family + item.problem + struct.pack("<I", start))
    prefix = ONE if plan is None else b"\x02\x00"
    plan_bytes = b"" if plan is None else struct.pack("<HI", 2, plan.scale) + count(len(plan.levels)) + bytes(plan.levels)
    return prefix + seed + pool + plan_bytes + count(len(rows)) + b"".join(rows), tuple(ordinals)


def delay(net, height, block):
    domain = ONE + net + struct.pack("<Q", height)
    end = H("draw-input", domain + block)
    chain = []
    for _ in range(6):
        end = H("draw-step", ONE + end)
        chain.append(end)
    return (chain[2], chain[5]), H("seed", domain + end)


class CatalogAndDraw(TestCase):
    @classmethod
    def setUpClass(cls):
        records = Records()
        cls.fixture = Catalog(records)
        tags = {tag: kind for kind, tag in TAGS.items()}
        cls.objects = {(tags[rec["tag"]], digest): bytes.fromhex(rec["nbe"])
                       for (_, digest), rec in records.items.items() if rec["tag"] in tags}
        cls.old_raw = cls.objects[30, cls.fixture.id]
        cls.registry = roster()
        cls.guard = cls.fixture.entries[24][0].family
        cls.raw = pool3(cls.old_raw, cls.registry)
        cls.pool = H("exam-pool", cls.raw)
        cls.objects[30, cls.pool] = cls.raw
        cls.base = cls.load(cls.pool, cls.objects)

    @classmethod
    def load(cls, pool, objects, *, registry=None, counterparts=None):
        return Policy1Catalog.load_for_test(
            pool, cls.fixture.suites, objects.get, fixture_text,
            registry=cls.registry if registry is None else registry,
            counterparts=(cls.guard,) if counterparts is None else counterparts,
        )

    def from_raw(self, raw, *, objects=None, **terms):
        objects = self.objects.copy() if objects is None else objects.copy()
        pool = H("exam-pool", raw)
        objects[30, pool] = raw
        return self.load(pool, objects, **terms)

    def test_catalog_load_reopen_policy_zero_and_migration_bytes(self):
        old = _catalog(self.fixture.id, self.fixture.suites, self.objects, fixture_text)
        reopened = self.load(self.pool, self.objects)
        self.assertEqual((self.base.id, reopened.id, reopened.wire), (self.pool, self.pool, self.raw))
        self.assertNotEqual(self.base.id, old.id)
        self.assertEqual(decode_policy1_pool(self.raw, self.old_raw, self.registry), self.registry)
        self.assertIn(self.guard, [entry.family for entry in reopened.entries[24]])
        net, proposal, parent = NET, digest(20), digest(21)
        seed = H("migration-draw", ONE + net + proposal + parent)
        active = Policy1Draw.for_migration(net, proposal, parent, reopened)
        initial = Plan.initial(self.registry)
        expected, ordinals = draw_bytes(seed, self.pool, old.entries, initial)
        self.assertEqual((active.seed, active.pool, active.wire, active.id, active.ordinals, active.schedule.rows),
                         (seed, self.pool, expected, H("exam-items", expected), ordinals, 1544))
        old_draw = Draw(seed, old, migration=True)
        self.assertEqual((old_draw.wire, tuple(old_draw.ordinals)), draw_bytes(seed, old.id, old.entries))
        recipe = OutcomeDraw.decode(active.wire, self.registry)
        self.assertEqual(recipe.base, draw_bytes(seed, self.pool, old.entries)[0])
        self.assertEqual(len(active.jobs), 1544)
        for position in (1543, 1544, 1545):
            with self.assertRaisesRegex(ValueError, "generated position"):
                active.generated_job(position)
        for invalid in (View(reopened), old):
            with self.assertRaisesRegex(ValueError, "predecessor base"):
                Policy1Draw.for_migration(net, proposal, parent, invalid)
        with self.assertRaisesRegex(ValueError, "requires Draw 2"):
            Draw(seed, reopened)
        with self.assertRaisesRegex(ValueError, "requires a Pool 3 base"):
            View(View(reopened))
        with self.assertRaisesRegex(ValueError, "version"):
            _catalog(self.pool, self.fixture.suites, self.objects, fixture_text)

    def test_pool_roster_equality_and_authenticated_stored_kind(self):
        end = len(self.old_raw)
        cases = [
            (self.raw[:end] + self.raw[end:end + 18] + b"\x1f" + self.raw[end + 19:-12], "catalog length"),
            (self.raw[:end + 18] + b"\x21" + self.raw[end + 19:], "extension count"),
            (self.raw[:end + 31] + self.raw[end + 19:end + 31] + self.raw[end + 43:], "rule roster"),
            (self.raw[:end + 30] + b"\x00" + self.raw[end + 31:], "rule roster"),
            (self.raw[:end + 30] + b"\x02" + self.raw[end + 31:], "rule roster"),
            (self.raw[:-1], "catalog length"),
            (self.raw + b"\0", "extension profile"),
        ]
        for raw, error in cases:
            reads = []
            pool = H("exam-pool", raw)
            def read(key):
                reads.append(key)
                return raw if key == (30, pool) else self.objects.get(key)
            with self.subTest(error=error, length=len(raw)), self.assertRaisesRegex(ValueError, error):
                Policy1Catalog.load_for_test(pool, self.fixture.suites, read, fixture_text,
                                            registry=self.registry, counterparts=(self.guard,))
            self.assertEqual(reads, [(30, pool)])
        disabled = roster([3])
        loaded = self.from_raw(pool3(self.old_raw, disabled), registry=disabled)
        self.assertEqual(loaded.registry.weight(3), 1 / 16)
        self.assertEqual(loaded.registry.weight(0), 0)
        with self.assertRaisesRegex(ValueError, "extension length"):
            self.load(self.pool, self.objects, registry=Registry.launch())

        # Rebind the Problem through its actual Shard and Pool IDs.
        original_shard = self.old_raw[12:44]
        shard = self.objects[28, original_shard]
        first = self.fixture.entries[0][0]
        problem = self.objects[27, first.problem]
        offset = 2 + 32 + 1 + 32
        for kind in (23, 24, 25):
            altered = problem[:offset] + bytes([kind]) + problem[offset + 1:]
            pid = H("exam-problem", altered)
            changed_shard = shard.replace(first.problem, pid, 1)
            sid = H("exam-shard", changed_shard)
            changed_pool = self.raw[:12] + sid + self.raw[44:]
            actual = self.objects | {(27, pid): altered, (28, sid): changed_shard}
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "problem kind/sources"):
                self.from_raw(changed_pool, objects=actual)
        retried = self.load(self.pool, self.objects)
        self.assertEqual((retried.wire, retried.entries), (self.base.wire, self.base.entries))

    def test_counterpart_exclusion_and_membership_successor_with_pinned_reader(self):
        for bucket in (0, 7, 16):
            paid = self.fixture.entries[bucket][0].family
            with self.subTest(bucket=bucket), self.assertRaisesRegex(ValueError, "stored outcome counterpart"):
                self.load(self.pool, self.objects, counterparts=[paid])
        shard = self.old_raw[12:44]
        old_shard = self.objects[28, shard]
        for size in (299, 300, 301):
            candidate_shard = old_shard[:3] + count(size) + old_shard[5:5 + 64 * size]
            candidate_id = H("exam-shard", candidate_shard)
            raw = self.raw[:7] + struct.pack("<I", size) + self.raw[11:12] + candidate_id + self.raw[44:]
            objects = self.objects | {(28, candidate_id): candidate_shard}
            if size < 300:
                with self.assertRaisesRegex(ValueError, "bucket size"):
                    self.from_raw(raw, objects=objects)
            else:
                self.assertEqual(len(self.from_raw(raw, objects=objects).entries[0]), size)
        successor_shard = old_shard[:3] + count(300) + old_shard[5:-64]
        sid = H("exam-shard", successor_shard)
        raw = self.raw[:7] + struct.pack("<I", 300) + self.raw[11:12] + sid + self.raw[44:]
        successor_id = H("exam-pool", raw)
        successor_objects = self.objects | {(28, sid): successor_shard, (30, successor_id): raw}

        pinned = Exams(self.base)
        t1 = open_trial(1, 0)
        pinned.begin(1, t1)
        old_view = pinned.view(t1)
        held, finished = Event(), Event()

        def pinned_reader():
            view = pinned.view(t1)
            held.set()
            finished.wait(10)
            return view.wire

        with ThreadPoolExecutor(max_workers=1) as reader:
            # Unknown or unavailable capacity can defer a catalog read without altering old pins.
            def unavailable(key):
                if key == (28, sid):
                    raise Pending("unknown catalog capacity")
                return successor_objects.get(key)
            check = reader.submit(pinned_reader)
            try:
                self.assertTrue(held.wait(10))
                with self.assertRaisesRegex(Pending, "unknown catalog capacity"):
                    Policy1Catalog.load_for_test(successor_id, self.fixture.suites, unavailable,
                                                fixture_text, registry=self.registry, counterparts=(self.guard,))
                missing = successor_objects.copy()
                del missing[28, sid]
                with self.assertRaisesRegex(Pending, "catalog copy"):
                    self.load(successor_id, missing)
                successor = self.load(successor_id, successor_objects)
                self.base.check_membership_successor(successor)
                branch = pinned.copy()
                t2 = open_trial(2, 0)
                branch.begin(2, t2, successor)
            finally:
                finished.set()
            self.assertEqual(check.result(), old_view.wire)
        self.assertEqual(len(successor.entries[0]), 300)
        self.assertEqual(branch.view(t1).base, self.pool)
        self.assertEqual(branch.view(t2).base, successor_id)
        self.assertEqual(self.load(successor_id, successor_objects).wire, raw)
        with self.assertRaisesRegex(ValueError, "RuleData changes the outcome registry"):
            self.base.check_membership_successor(self.from_raw(pool3(self.old_raw, roster([3])), registry=roster([3])))
        # Keep the declared quota while substituting a duplicate for a member.
        first, second = old_shard[5:69], old_shard[69:133]
        self.assertNotEqual(first, second)
        duplicate = old_shard[:69] + first + old_shard[133:]
        dup_id = H("exam-shard", duplicate)
        with self.assertRaisesRegex(ValueError, "family order"):
            self.from_raw(self.raw[:12] + dup_id + self.raw[44:], objects=self.objects | {(28, dup_id): duplicate})

    def post(self, letter):
        text = letter * 160
        report, notice = ONE + b"\x00" + string("independent test source"), b"CC0-1.0"
        source = Source("test", "urn:test", "1", "CC0-1.0", "urn:license", blob_id(notice),
                        blob_id(report), blob_id(text.encode()), "verbatim")
        return ExamPost(self.pool, 0, source, text.encode(), notice, report, synthetic_tokens(text), 0).priced()

    def test_retired_openings_and_novelty_survive_branch_deltas(self):
        book = Ledger(exams=Exams(self.base, synthetic_tokens))
        post, second = self.post("x"), self.post("y")
        sender, salt = digest(90), digest(91)
        trials = (open_trial(2, 0), open_trial(100, 0))
        branches = [book]
        for trial, item in zip(trials, (post, second), strict=True):
            parent = branches[-1]
            started = parent.copy()
            key = digest(trial.a)
            sealed = ExamSeal(item.base, item.kind, item.digest(salt), item.deposit)
            exams = started.exams
            exams.seal(key, exams.reserve(key, sender, trial.a - 1, sealed))
            exams.begin(trial.a, trial)
            child, other = started.copy(), started.copy()
            opening = ExamOpen(key, salt, item)
            child.exams.preflight(opening, sender, trial.c + 1, trial)
            child.exams.complete(key, opening, True)
            other.exams.complete(key, opening, False)
            self.assertEqual(exams.view(trial).posts, ())
            self.assertEqual(other.exams.view(trial).posts, ())
            self.assertEqual(child.exams.view(trial).posts, (key,))
            self.assertTrue(exams.novelty.novel(item))
            self.assertTrue(other.exams.novelty.novel(item))
            self.assertFalse(child.exams.novelty.novel(item))
            self.assertIn(key, exams.pending)
            self.assertNotIn(key, other.exams.pending)
            branches.append(child)

        tip = branches[-1].exams
        self.assertEqual(tip.view(trials[0]).posts, (digest(trials[0].a),))
        self.assertFalse(tip.novelty.novel(post))
        entry = post.derive()
        entries = (tuple(sorted((*self.base.entries[0], entry), key=lambda e: e.family)), *self.base.entries[1:])
        retired = Novelty()
        retired.add(post.family, post.original, post.original, post.ids)
        replacement = replace(self.base, id=digest(300), entries=entries, novelty=retired.freeze())
        with self.assertRaisesRegex(ValueError, "retired post"):
            tip.check_base(replacement)
        book.exams.check_base(replacement)
        self.assertTrue(book.exams.novelty.novel(second))
        following = open_trial(200, 0)
        successor = replace(self.base, id=digest(301))
        switched = branches[-1].copy().exams
        switched.begin(following.a, following, successor)
        self.assertEqual(switched.view(following).base, successor.id)
        self.assertEqual(switched.view(trials[0]).base, self.base.id)
        self.assertEqual(switched.view(trials[1]).posts, (digest(trials[1].a),))
        self.assertFalse(switched.novelty.novel(post))
        self.assertFalse(switched.novelty.novel(second))

    def test_regular_draw_from_openings_and_adjacent_frozen_starts(self):
        posts = tuple(self.post(letter) for letter in "abcz")
        excluded = self.post("d")
        base = self.load(self.pool, self.objects, counterparts=(self.guard, excluded.family))
        exams = Exams(base, synthetic_tokens)
        start, following = open_trial(2, 0), open_trial(3, 0)
        early = Plan(0, (7,) * 32)
        later = Plan(2, (1,) * 32)

        def freeze(trial, plan, n, net=NET):
            context = TrialContext(trial, net, digest(trial.anchor_height), digest(70), base.id,
                                   Capacity(n, n, n, n), None, policy=1)
            return FrozenOutcomeTrial(context, base, FrozenPlan(base.registry, plan), segments=2, steps=3)

        sender, salt = digest(90), digest(91)
        for i, post in enumerate(posts):
            action = ExamSeal(post.base, post.kind, post.digest(salt), post.deposit)
            tid = digest(200 + i)
            exams.seal(tid, exams.reserve(tid, sender, 1, action))
        exams.begin(2, start)
        first = freeze(start, early, 1)
        pinned = exams.copy()
        exams.begin(3, following)
        second = freeze(following, later, 2)
        order = (1, 0, 3, 2)
        for index, slot in enumerate(order):
            opening = ExamOpen(digest(200 + slot), salt, posts[slot])
            height = start.c + 1 + index // 2
            seal = exams.preflight(opening, sender, height, start)
            self.assertEqual(seal.trial, start)
            self.assertTrue(opening.post.agrees(salt, seal.digest, synthetic_tokens))
            exams.complete(digest(300 + slot), opening, True)
        reject_branch = Exams(base, synthetic_tokens)
        opening = ExamOpen(digest(204), salt, excluded)
        seal_action = ExamSeal(excluded.base, excluded.kind, excluded.digest(salt), excluded.deposit)
        reject_branch.seal(opening.seal, reject_branch.reserve(opening.seal, sender, 1, seal_action))
        reject_branch.begin(2, start)
        with self.assertRaisesRegex(ValueError, "stored outcome counterpart"):
            reject_branch.preflight(opening, sender, start.c + 1, start)
        self.assertIn(opening.seal, reject_branch.pending)
        self.assertEqual(reject_branch.view(start).posts, ())
        first_view, second_view = exams.view(start), exams.view(following)
        expected_view = ONE + self.pool + b"\x04" + b"".join(digest(300 + i) for i in order)
        merged = sorted((*base.entries[0], *(post.derive() for post in posts)), key=lambda entry: entry.family)
        self.assertEqual(tuple(first_view.entries[0]), tuple(merged))
        self.assertEqual(first_view.wire, expected_view)
        self.assertEqual(second_view.wire, ONE + self.pool + b"\0")
        self.assertEqual(pinned.view(start).posts, ())

        for frozen, view, expected_rows, buckets in (
                (first, first_view, 1544, (merged,) + base.entries[1:]),
                (second, second_view, 2664, base.entries)):
            terms = frozen.context
            t = terms.trial
            block = digest(500 + t.s)
            ends, seed = delay(NET, t.s, block)
            plan = frozen.frozen.plan
            wire, ordinals = draw_bytes(seed, H("exam-view", view.wire), buckets, plan)
            claim = DrawTerms(terms.anchor, t.a, t.j, t.s, block, seed, view.id, H("exam-items", wire))
            reveal = Reveal(NET, terms.anchor, t.a, t.j, digest(900), sender, claim.draw, salt,
                            digest(92), 76, 0, b"", policy=1)
            reg = root([reveal.commit])
            snapshot = exams.copy()
            for h in (t.f - 2, t.f - 1, t.f):
                if h < t.f - 1:
                    with patch("reference.py.nacre_ref.trials.check_delay") as run_delay:
                        with self.assertRaisesRegex(ValueError, "draw burial"):
                            frozen.release(h, block, snapshot, ends, claim)
                        run_delay.assert_not_called()
                else:
                    got = frozen.release(h, block, snapshot, ends, claim)
                    self.assertEqual((got.wire, got.ordinals, got.schedule.rows), (wire, ordinals, expected_rows))
                    self.assertIs(got.schedule, frozen.frozen.schedule)
            with self.assertRaises(MissingTrialData):
                frozen.release(t.f - 1, None, snapshot, ends, claim)
            for bad_ends, error in ((ends[:1], "delay proof"), (ends + ends[:1], "delay proof"),
                                    ((ends[0], ends[1][:-1]), "delay end"),
                                    ((ends[0], ends[1] + b"\0"), "delay end")):
                with patch("reference.py.nacre_ref.trials.check_delay") as run_delay:
                    with self.assertRaisesRegex(ValueError, error):
                        frozen.release(t.f - 1, block, snapshot, bad_ends, claim)
                    run_delay.assert_not_called()
            with patch.object(Exams, "view") as build_view:
                with self.assertRaisesRegex(ValueError, "trial draw ancestry"):
                    frozen.release(t.f - 1, digest(999), snapshot, ends, claim)
                build_view.assert_not_called()
            with self.assertRaisesRegex(ValueError, "delay end"):
                freeze(t, plan, 2, net=struct.pack("<II", 37, 6)).release(t.f - 1, block, snapshot, ends, claim)
            with self.assertRaisesRegex(ValueError, "changed draw"):
                frozen.landing(t.b, block, snapshot, ends, claim,
                               (replace(reveal, draw=digest(1000)),), reg, slots=1)
            with self.assertRaisesRegex(ValueError, "registration root"):
                frozen.landing(t.b, block, snapshot, ends, claim, (reveal, reveal),
                               root([reveal.commit] * 2), slots=2)
            for wrong_height in (t.b - 1, t.b + 1):
                with self.assertRaisesRegex(ValueError, "improvement height"):
                    frozen.landing(wrong_height, block, snapshot, ends, claim, (reveal,), reg, slots=1)
            with self.assertRaisesRegex(ValueError, "slot count"):
                frozen.landing(t.b, block, snapshot, ends, claim, (reveal,), reg, slots=0)
            with patch.object(Policy1Draw, "from_view", wraps=Policy1Draw.from_view) as build:
                self.assertIsNone(frozen.landing(t.b, None, None, (), None, (), None, slots=0))
                build.assert_not_called()
            got = frozen.landing(t.b, block, snapshot, ends, claim, (reveal,), reg, slots=1)
            self.assertEqual(got.wire, wire)

        seed = digest(1024)
        a = Policy1Draw.from_view(seed, first_view, second.frozen)
        b = Policy1Draw.from_view(seed, View(base), second.frozen)
        self.assertNotEqual(a.id, b.id)
        self.assertEqual(a.generated_job(1544), b.generated_job(1544))
        self.assertNotEqual(Draw(seed, self.fixture).id, a.id)

    def test_view_insertion_edges_and_counts(self):
        source = self.base.entries[0][0]
        low = Entry(bytes(32), digest(100), source.data)
        high = Entry(b"\xff" * 32, digest(101), source.data)
        near_low, near_high = replace(low, family=digest(1)), replace(high, family=b"\xff" * 31 + b"\xfe")
        openings = tuple((digest(110 + i), 0, entry) for i, entry in enumerate((high, low, near_high, near_low)))
        for size in (0, 1, 3, 4):
            view = View(self.base, openings[:size])
            expected = sorted((*self.base.entries[0], *(entry for _, _, entry in openings[:size])),
                              key=lambda entry: entry.family)
            self.assertEqual(list(view.entries[0]), expected)
            self.assertEqual(view.entries[0][-1], expected[-1])
        with self.assertRaisesRegex(ValueError, "trial opening count"):
            View(self.base, openings + ((digest(114), 0, source),))
        with self.assertRaisesRegex(ValueError, "duplicate opening family"):
            View(self.base, (openings[0], (digest(120), 0, high)))
        with self.assertRaises(ValueError):
            View(self.base, (openings[0], (openings[0][0], 0, low)))

    def test_draw_framing_edges_with_rebound_ids(self):
        draw = Policy1Draw.for_migration(NET, digest(20), digest(21), self.base)
        wire = draw.wire
        self.assertEqual(len(wire), 112819)
        for offset, width, values, error in (
                (0, 2, (1, 2, 3), "version"),
                (66, 2, (1, 2, 3), "version"),
                (72, 1, (31, 32, 33), "outcome plan length"),
                (105, 2, (1543, 1544, 1545), "Draw row count")):
            for position, value in enumerate(values):
                encoded = value.to_bytes(width, "little") if offset != 105 else count(value)
                raw = wire[:offset] + encoded + wire[offset + width:]
                if position == 1:
                    self.assertEqual(H("exam-items", raw), draw.id)
                    self.assertEqual(OutcomeDraw.decode(raw, self.registry).id(self.registry), draw.id)
                else:
                    self.assertNotEqual(H("exam-items", raw), draw.id)
                    with self.assertRaisesRegex(ValueError, error):
                        OutcomeDraw.decode(raw, self.registry)
        for raw in (wire[:-1], wire + b"\0"):
            with self.assertRaisesRegex(ValueError, "Draw 2 length"):
                OutcomeDraw.decode(raw, self.registry)
        self.assertEqual(OutcomeDraw.decode(wire, self.registry).encode(self.registry), wire)

    def test_trial_deadline_and_delay_setting_edges(self):
        max_height = (1 << 64) - 1
        last_start = max_height - 117
        for start in (last_start - 1, last_start, last_start + 1):
            if start <= last_start:
                self.assertEqual(open_trial(start, 0).b + 100, start + 117)
            else:
                with self.assertRaisesRegex(ValueError, "trial deadline"):
                    open_trial(start, 0)
        trial = open_trial(1, 0)
        terms = TrialContext(trial, NET, digest(0), digest(70), self.pool, Capacity(), None)
        frozen = FrozenPlan(self.registry, Plan.initial(self.registry))
        for segments in (0, 1, 2, 1023, 1024, 1025):
            for steps in (0, 1, 2, 16777215, 16777216, 16777217):
                if 1 <= segments <= 1024 and 1 <= steps <= 16777216:
                    result = FrozenOutcomeTrial(terms, self.base, frozen, segments, steps)
                    self.assertEqual((result.segments, result.steps), (segments, steps))
                else:
                    with self.assertRaisesRegex(ValueError, "delay proof"):
                        FrozenOutcomeTrial(terms, self.base, frozen, segments, steps)


class PlanBounds(TestCase):
    def test_scale_level_bands_and_local_ordinals(self):
        registry = roster()
        for power in (0,) + tuple(1 << bit for bit in range(14)):
            for scale in set((power - 1, power, power + 1)):
                for level in (-1, 0, 1, 6, 7, 8):
                    plan = Plan(scale, (level,) * 32)
                    valid = (scale == 0 or 0 < scale <= 8192 and scale.bit_count() == 1) and 0 <= level <= 7
                    valid = valid and (scale != 1 or level == 0)
                    with self.subTest(scale=scale, level=level):
                        if not valid:
                            with self.assertRaises(ValueError):
                                FrozenPlan(registry, plan)
                            continue
                        schedule = FrozenPlan(registry, plan).schedule
                        self.assertEqual(schedule.rows, 1544 + 560 * scale)
                        first = 1544
                        for k in range(32) if scale else ():
                            for e in (0, level) if level else (0,):
                                quota = (64 if k == 3 else 16) * scale // (2 if level else 1)
                                for i in (0, 1, quota - 2, quota - 1):
                                    key = schedule.job(digest(7), first + i)
                                    self.assertEqual((key.family, key.level, key.ordinal), (k, e, i))
                                    preimage = struct.pack("<H", 1) + digest(7) + struct.pack("<QBIBI", k, e, i, 255, 0xffffffff)
                                    self.assertEqual(key.word(255, 0xffffffff), H("exam-generate", preimage))
                                first += quota
                        for invalid in (1543, schedule.rows, schedule.rows + 1):
                            with self.assertRaisesRegex(ValueError, "generated position"):
                                schedule.job(digest(7), invalid)
        plan = Plan(1, (0, 7, 0, 7) + (0,) * 28)
        self.assertEqual(plan.schedule(roster([0])).rows, 1560)
        self.assertEqual(Plan(1, (0,) * 32).schedule(roster(set(range(32)) - {3})).rows, 2040)
        for scale, level, rows, size in ((0, 7, 1544, 15756), (1, 0, 2104, 20796),
                                         (2, 1, 2664, 25836), (8192, 7, 4589064, 41303438)):
            schedule = Plan(scale, (level,) * 32).schedule(registry)
            self.assertEqual((schedule.rows, schedule.score_bytes()), (rows, size))

    def test_registry_counts_widths_and_maximum_pool(self):
        legacy = b"\x02\x00\x00\x00\x00" + b"\0" * 299
        for size in (32, 33, 126, 127, 128, 129, 16382, 16383, 16384, 16385, 87353, 87354):
            registry = roster(range(size), size)
            raw = pool3(legacy, registry)
            self.assertEqual(policy1_pool(legacy, registry), raw)
            self.assertEqual(decode_policy1_pool(raw, legacy, registry), registry)
            plan = Plan(8192, (0,) * size)
            self.assertEqual(Plan.decode(plan.encode(registry), registry), plan)
            self.assertEqual(Plan.wire_bytes(registry), 6 + len(count(size)) + size)
            bound = 112780 + Plan.wire_bytes(registry)
            self.assertTrue(OutcomeDraw.possible_wire_length(bound))
            schedule = plan.schedule(registry)
            self.assertEqual(schedule.rows, 1544 + (16 * size + 48) * 8192)
            self.assertEqual(schedule.job(digest(3), schedule.rows - 1).ordinal, 131071)
        self.assertEqual((bound, schedule.rows), (200143, 11450058248))
        self.assertFalse(OutcomeDraw.possible_wire_length(bound + 1))
        self.assertFalse(OutcomeDraw.possible_wire_length(bound + 2))
        self.assertTrue(OutcomeDraw.possible_wire_length(bound - 1))
        for width_change in (127, 16383):
            before = 112780 + 6 + len(count(width_change)) + width_change
            self.assertTrue(OutcomeDraw.possible_wire_length(before))
            self.assertFalse(OutcomeDraw.possible_wire_length(before + 1))
            self.assertTrue(OutcomeDraw.possible_wire_length(before + 2))
        with self.assertRaisesRegex(ValueError, "registry bytes"):
            roster(range(87355), 87355)
        for bytes_, valid in ((1048575, True), (1048576, True), (1048577, False)):
            prefix = legacy + b"\0" * (bytes_ - len(raw))
            if valid:
                self.assertEqual(len(policy1_pool(prefix, registry)), bytes_)
            else:
                with self.assertRaisesRegex(ValueError, "Pool bytes"):
                    policy1_pool(prefix, registry)

    def test_pick_multiply_and_generation_widths(self):
        word = b"\xff" * 32
        for n in (1, 2, 0xffffffff, 0x100000000):
            self.assertEqual(pick(word, n), n - 1)
            self.assertEqual(pick(bytes(32), n), 0)
        for n in (-1, 0, 0x100000001):
            with self.assertRaises(ValueError):
                pick(word, n)
        key = Plan(1, (0,) * 32).schedule(roster()).job(digest(8), 1544)
        for stream in (-1, 0, 1, 254, 255, 256):
            for index in (-1, 0, 1, 0xfffffffe, 0xffffffff, 0x100000000):
                if 0 <= stream <= 255 and 0 <= index <= 0xffffffff:
                    key.word(stream, index)
                else:
                    with self.assertRaisesRegex(ValueError, "integer range"):
                        key.word(stream, index)
