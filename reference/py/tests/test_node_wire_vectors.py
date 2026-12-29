"""Byte-for-byte checks against independently framed policy 0 and 1 wires."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from fractions import Fraction
from hashlib import sha256
from io import BytesIO
from json import loads
from os import environ
from pathlib import Path
from runpy import run_path
from struct import pack
from tempfile import gettempdir
from threading import Event
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import (
    consensus, network, node_rows, node_stream, parameters, proofs, rewards, scorer, service, staging,
)
from reference.py.nacre_ref.admission import Commitment, Reveal, select
from reference.py.nacre_ref.capacity import Capacity, edit_limits
from reference.py.nacre_ref.catalog import Catalog, Policy1Catalog, View
from reference.py.nacre_ref.crypto import TestKey, signing_input, verify_digest
from reference.py.nacre_ref.exam import Draw, Policy1Draw, ScoreProjection
from reference.py.nacre_ref.families import Job, history
from reference.py.nacre_ref.families.test_integration import _answer, replay_job
from reference.py.nacre_ref.guards import fixture_text, pinned_decoder
from reference.py.nacre_ref.nbe import H, Reader, SpanReader, list_branch, root, verify_list
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.outcome import (
    Family, FrozenPlan, OutcomeDraw, Plan, Registry, Schedule, decode_policy1_pool, policy1_pool,
)
from reference.py.nacre_ref.records import Records
from reference.py.nacre_ref.transactions import CompactFiling, ExamLimits, Tx, decode_signed
from reference.py.nacre_ref.verification import Comparison, ItemResult, bind_policy1_dispute

REPO = Path(__file__).resolve().parents[3]
WIRE = REPO / "reference" / "traces-node" / "wire"
ref = SimpleNamespace(**run_path(str(WIRE / "recipe.py")))
PINS = loads((WIRE / "pins.json").read_text())
U64 = 2**64 - 1
U128 = 2**128 - 1
LEVELS = (0,) * 32
V6, V7 = b"\x06\x00", b"\x07\x00"


def digest(tag, raw):
    return H(tag, raw)


def make_registry(entries):
    return Registry(tuple(Family(i, generator, class_, bool(share)) for i, generator, class_, share in entries))


def rewrite(raw, offset, change):
    return raw[:offset] + change + raw[offset + len(change):]


class WireCase(TestCase):
    def assertWire(self, actual, expected):
        if actual != expected:
            for i, (a, e) in enumerate(zip(actual, expected)):
                if a != e:
                    self.fail(f"first differing byte {i}: expected {e:02x}, got {a:02x}")
            self.fail(f"first differing byte {min(len(actual), len(expected))}: "
                      f"expected {len(expected)} bytes, got {len(actual)} bytes")

    def assertPinnedWire(self, key, actual, expected):
        self.assertWire(actual, expected)
        self.assertEqual(sha256(expected).hexdigest(), PINS["sha256"][key])


class Selectors(WireCase):
    def test_four_parameter_tables_and_profile_matrix(self):
        docs = {i: next((REPO / "spec").glob(f"{i:02}-*.md")).read_text()
                for i in (4, 6, 7, 8, 9, 10, 14)}
        tables = {}
        for active in (False, True):
            for tiny in (False, True):
                name = ("active" if active else "prepared") + ("_tiny" if tiny else "_default")
                fields = ref.parameter_fields(docs, active=active, tiny=tiny)
                rows = ref.parameter_rows(fields)
                raw = b"\x01\x00\xae\x01" + b"".join(rows)
                self.assertEqual((len(raw), len(set(rows))), (11911, 174))
                self.assertWire(parameters.table(active=active, puzzle=ref.TINY if tiny else None), raw)
                self.assertEqual(digest("parameters", raw).hex(), PINS["parameters"][name])
                self.assertEqual(parameters.decode(raw), fields)
                tables[active, tiny] = fields
        for tiny in (False, True):
            before, after = tables[False, tiny], tables[True, tiny]
            self.assertEqual({key for key in before if before[key] != after[key]},
                             {(5, "OutcomeEnabled"), (6, "Version")})
        prepared = tables[False, False]
        keys = (parameters.BLOCK_VERSION, parameters.OUTCOME_FLAG)
        for version in (5, 6, 7, 8):
            for flag in (0, 1, 2):
                for pool in (0, 1):
                    valid = (version, flag, pool) in ((6, 0, 0), (7, 1, 1))
                    with self.subTest(version=version, flag=flag, pool=pool):
                        settings = dict(prepared)
                        for key, value in zip(keys, (version, flag), strict=True):
                            _, low, high, unit = settings[key]
                            settings[key] = (value, low, high, unit)
                        catalog = (SimpleNamespace(id=ref.pin(5), suites=ref.pin(6)) if not pool
                                   else SimpleNamespace(id=ref.pin(5), suites=ref.pin(6),
                                                        registry=make_registry(ref.roster(32, {0}))))
                        if valid:
                            selected = network.BlockColumn.from_rules(settings, ref.pin(3), ref.pin(4), catalog)
                            self.assertEqual((selected.version, selected.policy), (version, flag))
                            self.assertEqual(selected.commitments, tuple(map(ref.pin, (3, 4, 5, 6))))
                        else:
                            with self.assertRaisesRegex(ValueError, "block column"):
                                network.BlockColumn.from_rules(settings, ref.pin(3), ref.pin(4), catalog)

        active = tables[True, False]
        for name, target in (("SampleNumerator", 1), ("SampleDenominator", 32), ("SampleMin", 1)):
            for value in (target - 1, target, target + 1):
                changed = dict(active)
                key = 6, name
                changed[key] = (value, *changed[key][1:])
                raw = b"\x01\x00\xae\x01" + b"".join(ref.parameter_rows(changed))
                if value == target:
                    self.assertEqual(parameters.decode(raw), active)
                else:
                    with self.assertRaisesRegex(ValueError, "parameter range|outcome sample settings"):
                        parameters.decode(raw)

        valid = b"\x01\x00\xae\x01" + b"".join(ref.parameter_rows(prepared))
        for count in (173, 174, 175):
            raw = rewrite(valid, 2, ref.leb(count))
            if count == 174:
                self.assertEqual(parameters.decode(raw), prepared)
            else:
                with self.assertRaisesRegex(ValueError, "parameter row count|length"):
                    parameters.decode(raw)
        rows = ref.parameter_rows(prepared)
        equal_count_duplicate = valid[:4] + rows[0] + rows[0] + b"".join(rows[2:])
        with self.assertRaisesRegex(ValueError, "parameter row order"):
            parameters.decode(equal_count_duplicate)
        for short_or_long in (valid[:-1], valid + b"\0"):
            with self.assertRaisesRegex(ValueError, "parameter table shape"):
                parameters.decode(short_or_long)
        with self.assertRaisesRegex(ValueError, "parameter table shape"):
            parameters.decode(valid, legacy=True)

    def test_each_authenticated_format_selector(self):
        for origin, pin_id in (("prepared", network.PREPARED_FORMATS), ("legacy", network.LEGACY_FORMATS)):
            selectors = tuple(PINS[f"formats_{origin}"])
            selected = network.format_versions(pin_id, None)
            self.assertEqual(selected, selectors)
            rows = b"".join(pack("<BH", file, v) + ref.pin(0x20 + file) for file, v in enumerate(selectors))
            raw = b"\x01\x00\x10" + rows + b"\0\0"
            expected = [(44, ref.pin(0x20 + file)) for file in range(16)]
            self.assertEqual(list(staging._edges(42, raw, versions=selected)), expected)
            for file, version in enumerate(selectors):
                for offset, width, target in ((3 + 35 * file, 1, file), (4 + 35 * file, 2, version)):
                    for value in (target - 1, target + 1):
                        altered = rewrite(raw, offset, (value % (1 << (8 * width))).to_bytes(width, "little"))
                        with self.subTest(origin=origin, file=file, offset=offset, value=value):
                            with self.assertRaisesRegex(ValueError, "predecessor file selector"):
                                list(staging._edges(42, altered, versions=selected))
            for version in (0, 2):
                with self.assertRaisesRegex(ValueError, "^version$"):
                    list(staging._edges(42, rewrite(raw, 0, pack("<H", version)), versions=selected))
            with self.assertRaisesRegex(consensus.Pending, "unsupported predecessor"):
                network.format_versions(digest("formats", raw), None)

    def test_known_rule_selectors_and_transition(self):
        # 10 RuleSet successor roles in wire order.
        roles = (43, 42, 32, 34, 36, 30, 29, 33)
        old_fields = dict(zip(roles, map(ref.pin, range(16, 24)), strict=True))
        old_fields[42] = network.PREPARED_FORMATS
        previous = b"\x01\x00" + bytes(32) + b"".join(old_fields.values()) + b"\0"
        prior = digest("rules", previous)
        fields = dict(old_fields)
        fields[43] = ref.pin(24)

        def roots(raw, direct):
            successor = digest("rules", raw)
            ids = sorted({successor, *direct.values()})
            proposal = b"\x01\x00\x00\x01R" + fields[43] + prior + successor + b"\0"
            proposal += ref.leb(len(ids)) + b"".join(ids)
            return staging._roots(proposal, prior, previous, {(41, successor): raw}.__getitem__, None, None)

        rule = b"\x01\x00" + prior + b"".join(fields.values()) + b"\0"
        self.assertEqual(roots(rule, fields).direct, fields)
        for role in (43, 42, 34, 36, 33):
            changed = dict(fields)
            changed[role] = ref.pin(25)
            raw = rewrite(rule, 34 + 32 * roles.index(role), changed[role])
            with self.subTest(role=role):
                with self.assertRaisesRegex(ValueError, "successor role binding"):
                    roots(raw, changed)
        for role in (32, 30, 29):
            changed = dict(fields)
            changed[role] = ref.pin(25)
            raw = rewrite(rule, 34 + 32 * roles.index(role), changed[role])
            with self.subTest(role=role):
                if role == 29:
                    with self.assertRaisesRegex(ValueError, "pool suites"):
                        roots(raw, changed)
                else:
                    self.assertEqual(roots(raw, changed).direct, changed)
        for version in (0, 2):
            with self.assertRaisesRegex(ValueError, "^version$"):
                roots(rewrite(rule, 0, pack("<H", version)), fields)

        for version, inverse in ((1, scorer.INVERSE), (2, scorer.INVERSE2)):
            expected = [(37, digest("coefficients", scorer.COEFFICIENTS)), (38, digest("inverse-root", inverse))]
            raw = b"\x01\x00" + b"".join(ident for _, ident in expected) + pack("<2H", version, version)
            self.assertEqual(list(staging._edges(36, raw, manifest_version=pack("<H", version))), expected)
            for offset, target in ((0, 1), (66, version), (68, version)):
                for altered in (target - 1, target + 1):
                    with self.subTest(profile=version, offset=offset, value=altered):
                        with self.assertRaisesRegex(ValueError, "predecessor scorer table"):
                            list(staging._edges(36, rewrite(raw, offset, pack("<H", altered)),
                                                manifest_version=pack("<H", version)))
        reward = rewards.table()
        self.assertEqual(list(staging._edges(33, reward)), [])
        for version in (1, 3):
            with self.assertRaisesRegex(ValueError, "predecessor RewardTable 2"):
                list(staging._edges(33, rewrite(reward, 0, pack("<H", version))))

        transition = b"\x02\x00" + ref.pin(1) + b"\0\0" + ref.pin(2) + ref.pin(3) + bytes(16)
        self.assertWire(consensus.Transition.decode(transition).encode(), transition)
        for version in (1, 3):
            with self.assertRaisesRegex(ValueError, "transition version"):
                consensus.Transition.decode(rewrite(transition, 0, pack("<H", version)))
        for outcome in (0, 1, 2, 3, 4):
            raw = rewrite(transition, 35, bytes([outcome]))
            if outcome in (0, 1, 3):
                self.assertEqual(consensus.Transition.decode(raw).outcome, outcome)
            else:
                with self.assertRaisesRegex(ValueError, "activation outcome"):
                    consensus.Transition.decode(raw)

    def test_training_and_hello_version_selectors(self):
        key = TestKey(ref.pin(0xA1), ref.pin(0xA2))
        declaration = b"\x02\x00\0" + pack("<Q", 10) + b"\0\0"
        limits = edit_limits(Capacity())
        for policy, version in ((0, 6), (1, 7)):
            domain = pack("<H", version) + ref.NET + ref.pin(1) + pack("<QQ", 11, 0)
            core = (domain + ref.pin(2) + ref.pin(3) + key.account * 2 + ref.pin(4)
                    + b"\0\0" + declaration + bytes(24))
            commit = core + key.authority(ref.NET, "commit-sign", core, initial=False) + b"\0"
            opening = domain + digest("commit", commit) + key.account + ref.pin(5) + ref.pin(6) + ref.pin(7)
            opening += pack("<QI", 12, 0)
            reveal = opening + key.authority(ref.NET, "reveal-sign", opening, initial=False)

            def read_commitment(reader):
                return Commitment.read(reader, lambda _: (limits, 0), policy=policy)

            def read_reveal(reader):
                return Reveal.read(reader, policy=policy)

            for kind, raw, read in (("commitment", commit, read_commitment), ("reveal", reveal, read_reveal)):
                for selected in (version - 1, version, version + 1):
                    with self.subTest(kind=kind, policy=policy, version=selected):
                        reader = Reader(rewrite(raw, 0, pack("<H", selected)))
                        if selected == version:
                            self.assertWire(read(reader).encode(), raw)
                            reader.finish()
                        else:
                            with self.assertRaisesRegex(ValueError, "^version$"):
                                read(reader)
        for version in (6, 7, 8):
            wire = pack("<H", version) + ref.NET + ref.pin(1) + bytes((0, 2, 5, 6))
            if version == 7:
                self.assertEqual(service.hello(wire, ref.NET, ref.pin(1)), [5, 6])
            else:
                with self.assertRaisesRegex(ValueError, "^version$"):
                    service.hello(wire, ref.NET, ref.pin(1))


class PoolAndDraw(WireCase):
    @classmethod
    def setUpClass(cls):
        records = Records()
        cls.legacy_base = Catalog(records)
        cls.entries = ref.roster(32, range(32))
        cls.registry = make_registry(cls.entries)
        tags = {tag: kind for kind, tag in staging.TAGS.items()}
        objects = {(tags[rec["tag"]], ident): bytes.fromhex(rec["nbe"])
                   for (_, ident), rec in records.items.items() if rec["tag"] in tags}
        cls.old_pool = objects[30, cls.legacy_base.id]
        cls.active_pool = ref.pool(cls.old_pool, cls.entries)
        active_id = digest("exam-pool", cls.active_pool)
        objects[30, active_id] = cls.active_pool
        cls.active_base = Policy1Catalog.load_for_test(active_id, cls.legacy_base.suites, objects.__getitem__,
                                                      fixture_text, registry=cls.registry, counterparts=())

    def expected_draw(self, base, plan_bytes=None):
        buckets = [[(e.family, e.problem, len(e.data)) for e in bucket] for bucket in base.entries]
        return ref.draw(digest, ref.SEED, ref.view(digest, base.id), buckets, plan_bytes)

    def test_each_roster_member_weight_and_level(self):
        prefix = ref.pool0()
        for slot in range(32):
            entries = ref.roster(32, set(range(32)) - {slot})
            reduced = make_registry(entries)
            wire = ref.pool(prefix, entries)
            with self.subTest(slot=slot):
                self.assertEqual(decode_policy1_pool(wire, prefix, reduced), reduced)
                with self.assertRaisesRegex(ValueError, "roster"):
                    decode_policy1_pool(wire, prefix, self.registry)
                for member in range(32):
                    self.assertEqual(reduced.weight(member), 0 if member == slot else Fraction(1, 496))
                for field, targets in ((0, (max(0, slot - 1), slot + 1)), (1, (0, 2)),
                                       (2, (1 - (slot == 3), 2)), (3, (2,))):
                    for target in targets:
                        if target == entries[slot][field]:
                            continue
                        changed = entries.copy()
                        entry = list(entries[slot])
                        entry[field] = target
                        changed[slot] = entry
                        with self.assertRaisesRegex(ValueError, "Pool "):
                            decode_policy1_pool(ref.pool(prefix, changed), prefix, reduced)
            for level in range(9):
                levels = LEVELS[:slot] + (level,) + LEVELS[slot + 1:]
                for registry, scale, disabled in ((reduced, 1, True), (self.registry, 1, False),
                                                  (self.registry, 2, False)):
                    with self.subTest(slot=slot, level=level, scale=scale, disabled=disabled):
                        raw = ref.plan(scale, levels)
                        if level == 8 or (level and not disabled and scale == 1):
                            with self.assertRaisesRegex(ValueError, "plan levels|outcome scale 1"):
                                Plan.decode(raw, registry).schedule(registry)
                            continue
                        plan = Plan.decode(raw, registry)
                        self.assertWire(plan.encode(registry), raw)
                        schedule = plan.schedule(registry)
                        omitted = (64 if slot == 3 else 16) if disabled else 0
                        self.assertEqual(schedule.rows, 1544 + scale * (560 - omitted))
                        self.assertEqual([band.level for band in schedule.bands if band.family.id == slot],
                                         [] if disabled else [0, level] if level else [0])

    def test_stored_object_versions_for_both_pool_formats(self):
        source, family, problem, document = map(ref.pin, (48, 49, 50, 51))
        shard, suites = ref.pin(52), ref.pin(53)
        problem_raw = b"\x02\x00" + family + b"\x01" + source + b"\0" + document
        shard_raw = b"\x02\x00\x00\x01" + family + problem
        suite_rows = [(kind, ref.pin(kind + 64)) for kind in range(7, 25)]
        suites_raw = b"\x02\x00\x12" + b"".join(
            pack("<BI", kind, ref.QUOTAS[kind]) + b"\x01" + ident for kind, ident in suite_rows)
        for registry in (None, self.registry):
            for kind, ident, raw, edges in (
                    (27, problem, problem_raw, [(25, source), (26, document)]),
                    (28, shard, shard_raw, [(27, problem)]),
                    (29, suites, suites_raw, [(28, ident) for _, ident in suite_rows])):
                for version in (1, 2, 3):
                    with self.subTest(active=registry is not None, kind=kind, version=version):
                        catalog = staging.CatalogTraversal(ref.pin(54), suites, fixture_text, registry=registry)
                        # The Pool or parent object has already bound these edges.
                        if kind == 28:
                            catalog.shards[shard] = (0, 0, 1)
                        elif kind == 27:
                            catalog.problems[problem] = (0, family)
                        changed = rewrite(raw, 0, pack("<H", version))
                        if version == 2:
                            self.assertEqual(catalog.visit((kind, ident), changed), edges)
                        else:
                            with self.assertRaisesRegex(ValueError, "^version$"):
                                catalog.visit((kind, ident), changed)

    def test_draw_bytes_binding_and_frozen_schedule(self):
        old = Draw(ref.SEED, self.legacy_base)
        wire, ordinals = self.expected_draw(self.legacy_base)
        self.assertPinnedWire("draw1", old.wire, wire)
        self.assertEqual(old.ordinals, [ordinal for _, ordinal in ordinals])
        self.assertPinnedWire("pool3", policy1_pool(self.old_pool, self.registry), self.active_pool)
        self.assertEqual(decode_policy1_pool(self.active_pool, self.old_pool, self.registry), self.registry)
        view = View(self.active_base)
        for scale, rows, score_len in ((0, 1544, 15756), (1, 2104, 20796), (2, 2664, 25836),
                                       (8192, 4589064, 41303438)):
            plan_bytes = ref.plan(scale, LEVELS)
            self.assertEqual(len(plan_bytes), 39)
            frozen = FrozenPlan(self.registry, Plan(scale, LEVELS))
            wire, ordinals = self.expected_draw(self.active_base, plan_bytes)
            rebuilt = Policy1Draw.from_view(ref.SEED, view, frozen)
            self.assertWire(rebuilt.wire, wire)
            if scale == 1:
                self.assertPinnedWire("draw2", rebuilt.wire, wire)
            self.assertEqual((len(wire), rebuilt.id, rebuilt.schedule.rows),
                             (112819, digest("exam-items", wire), rows))
            self.assertEqual(rebuilt.ordinals, tuple(ordinal for _, ordinal in ordinals))
            self.assertEqual(ScoreProjection(rebuilt, ref.pin(9)).wire_bytes, score_len)
            codec = OutcomeDraw.decode(wire, self.registry)
            codec.verify(b"\x01\x00" + wire[2:66] + wire[105:], frozen.plan)
            self.assertWire(codec.encode(self.registry), wire)
        wire, _ = self.expected_draw(self.active_base, ref.plan(1, LEVELS))
        for offset in (2, 34, 68):  # Seed, View, valid scale at the same width.
            change = b"\x02" if offset == 68 else bytes([wire[offset] ^ 1])
            rebound = rewrite(wire, offset, change)
            self.assertNotEqual(digest("exam-items", rebound), digest("exam-items", wire))
            changed = OutcomeDraw.decode(rebound, self.registry)
            original = OutcomeDraw.decode(wire, self.registry)
            with self.assertRaisesRegex(ValueError, "outcome Draw binding"):
                changed.verify(original.base, original.plan)
        for offset, changes, error in (
                (0, (1, 3), "version"), (66, (1, 3), "version"),
                (105, (0x87, 0x89), "Draw row count"), (107, (1, 25), "Draw row order"),
                (108, (1,), "Draw row order")):
            for value in changes:
                with self.subTest(offset=offset, value=value):
                    with self.assertRaisesRegex(ValueError, error):
                        OutcomeDraw.decode(rewrite(wire, offset, bytes([value])), self.registry)
        last = 107 + 73 * (ref.BASE - 1)
        previous = last - 73
        duplicate = rewrite(wire, last + 5, wire[previous + 5:previous + 69])
        with self.assertRaisesRegex(ValueError, "Draw row shape"):
            OutcomeDraw.decode(duplicate, self.registry)
        for raw in (wire[:-1], wire + b"\0"):
            with self.assertRaisesRegex(ValueError, "Draw 2 length"):
                OutcomeDraw.decode(raw, self.registry)
        with self.assertRaisesRegex(ValueError, "Pool 3 requires Draw 2"):
            Draw(ref.SEED, view)

    def test_exact_roster_bytes_and_remaining_pool_space(self):
        old = ref.pool0()
        self.assertEqual(len(old), 304)
        for count in (31, 32, 33, 126, 127, 128, 129, 16382, 16383, 16384, 16385, 87353, 87354, 87355):
            with self.subTest(count=count):
                entries = ref.roster(count, range(count))
                if count in (31, 87355):
                    with self.assertRaisesRegex(ValueError, "registry IDs|registry bytes"):
                        make_registry(entries)
                    if count == 87355:
                        self.assertGreater(len(ref.pool(old, entries)), 1048576)
                    continue
                registry = make_registry(entries)
                expected = ref.pool(old, entries)
                self.assertWire(policy1_pool(old, registry), expected)
                self.assertEqual(decode_policy1_pool(expected, old, registry), registry)
                self.assertEqual(registry.extension_bytes(), len(ref.extension(entries)))
                p = Plan(8192, (0,) * count)
                self.assertWire(p.encode(registry), ref.plan(8192, p.levels))
                if str(count) in PINS["counts"]:
                    self.assertWire(expected[322:322 + len(ref.leb(count))], bytes.fromhex(PINS["counts"][str(count)]))
                if count == 87354:
                    wire, _ = self.expected_draw(self.active_base)
                    large = OutcomeDraw(wire, p)
                    expected_draw = b"\x02\x00" + wire[2:66] + ref.plan(8192, p.levels) + wire[66:]
                    self.assertEqual(len(expected_draw), 200143)
                    self.assertTrue(OutcomeDraw.possible_wire_length(len(expected_draw)))
                    self.assertWire(large.encode(registry), expected_draw)
                    self.assertEqual(OutcomeDraw.decode(expected_draw, registry), large)
                    self.assertEqual(p.schedule(registry).rows, 11450058248)
                    with self.assertRaisesRegex(ValueError, "first outcome registry"):
                        Registry.launch().check_successor(registry, rules_upgrade=True)
        for spare in (0, 1, 2):
            # For 32 entries the prefix can use exactly this many bytes.
            prefix = old + bytes(1048576 - 403 - len(old) + spare - 1)
            if spare <= 1:
                raw = ref.pool(prefix, self.entries)
                self.assertWire(policy1_pool(prefix, self.registry), raw)
                self.assertEqual(decode_policy1_pool(raw, prefix, self.registry), self.registry)
            else:
                with self.assertRaisesRegex(ValueError, "Pool bytes"):
                    decode_policy1_pool(ref.pool(prefix, self.entries), prefix, self.registry)

    def test_registry_member_and_plan_neighbors(self):
        raw = ref.pool(ref.pool0(), self.entries)
        record_start = 304 + 19
        for offset, canonical, changes in (
                (0, 3, (2, 4)), (2, 0, (1,)), (3, 1, (0, 2)), (304, 2, (1, 3)),
                (322, 32, (31, 33)), (record_start + 8, 1, (0, 2)),
                (record_start + 10, 0, (1, 2)), (record_start + 11, 1, (0, 2)),
                (record_start + 12, 1, (0, 2))):
            self.assertEqual(raw[offset], canonical)
            for value in changes:
                bad = rewrite(raw, offset, bytes([value]))
                self.assertNotEqual(digest("exam-pool", bad), digest("exam-pool", raw))
                with self.subTest(offset=offset, value=value):
                    with self.assertRaisesRegex(ValueError, "Pool "):
                        decode_policy1_pool(bad, ref.pool0(), self.registry)
        for i in range(8):
            offset = 306 + 2 * i
            for value in (ref.FACTORS[i] - 1, ref.FACTORS[i] + 1):
                with self.assertRaisesRegex(ValueError, "Pool extension profile"):
                    decode_policy1_pool(rewrite(raw, offset, pack("<H", value)), ref.pool0(), self.registry)
        self.assertEqual(self.registry.weight(0), Fraction(1, 512))
        one = make_registry(ref.roster(32, {0}))
        self.assertEqual((one.weight(0), one.weight(3)), (Fraction(1, 16), 0))
        single = Plan(1, (0, 0, 0, 7) + (0,) * 28)
        self.assertEqual(single.schedule(one).rows, 1560)
        with self.assertRaisesRegex(ValueError, "outcome scale 1"):
            single.schedule(self.registry)
        with self.assertRaisesRegex(ValueError, "scale without families"):
            single.schedule(Registry.launch())
        with self.assertRaisesRegex(ValueError, "empty active registry"):
            FrozenPlan(Registry.launch(), Plan(0, LEVELS))
        for scale in sorted({s for p in (0, *(2**i for i in range(14))) for s in (p - 1, p, p + 1) if s >= 0}):
            with self.subTest(scale=scale):
                wire = ref.plan(scale, LEVELS)
                if scale in (0, *(2**i for i in range(14))):
                    self.assertEqual(Plan.decode(wire, self.registry).scale, scale)
                else:
                    with self.assertRaisesRegex(ValueError, "outcome scale"):
                        Plan.decode(wire, self.registry)
        for level in (0, 1, 6, 7, 8, 255):
            wire = ref.plan(2, (level,) + LEVELS[1:])
            if level < 8:
                self.assertEqual(Plan.decode(wire, self.registry).levels[0], level)
            else:
                with self.assertRaisesRegex(ValueError, "plan levels"):
                    Plan.decode(wire, self.registry)
        levels = (7, 0, 0, 2) + (0,) * 28
        entries = ref.roster(32, {0, 3, 31})
        schedule = Plan(2, levels).schedule(make_registry(entries))
        self.assertEqual(schedule.rows, 1736)
        for actual, expected in zip(schedule.bands, ref.bands(entries, 2, levels), strict=True):
            family, generator, class_, level, start, quota = expected
            self.assertEqual((actual.family.id, actual.family.generator, actual.family.class_,
                              actual.level, actual.first, actual.quota), expected)
            for offset in (0, quota - 1):
                job = schedule.job(ref.SEED, start + offset)
                self.assertEqual((job.family, job.generator, job.level, job.ordinal),
                                 (family, generator, level, offset))
        for pos in (1543, schedule.rows, schedule.rows + 1):
            with self.assertRaisesRegex(ValueError, "generated position"):
                schedule.job(ref.SEED, pos)


class ItemWire(WireCase):
    @classmethod
    def setUpClass(cls):
        source = PoolAndDraw
        source.setUpClass()
        view = View(source.active_base)
        cls.active = Policy1Draw.from_view(ref.SEED, view, FrozenPlan(source.registry, Plan(1, LEVELS)))
        cls.legacy = Draw(ref.SEED, source.legacy_base)
        cls.models = tuple(SimpleNamespace(id=ref.pin(i)) for i in range(0x80, 0x84))
        cls.stored = {}
        for draw, base in ((cls.active, source.active_base), (cls.legacy, source.legacy_base)):
            plan_bytes = ref.plan(1, LEVELS) if draw is cls.active else None
            _, cls.stored[draw.id] = source().expected_draw(base, plan_bytes)

    def layout(self, draw):
        stored = self.stored[draw.id]
        if draw is self.legacy:
            return stored
        return stored + [(25, ordinal) for *_, quota in ref.bands(ref.roster(32, range(32)), 1, LEVELS)
                         for ordinal in range(quota)]

    def panel(self, draw, comparisons, edit=None):
        wide = draw is self.active
        recipes = self.layout(draw)
        for j in range(comparisons):
            pair = Comparison(j + 1, draw, self.models[j], self.models[j + 1])
            rows, values = [], ([], [])
            for position, (kind, ordinal) in enumerate(recipes):
                left, right = (ref.score_values(kind, endpoint) for endpoint in (j, j + 1))
                histories = ((ref.V - j - 1,), (ref.V - j - 2,)) if kind >= 17 else ()
                fields = (pair.number, position, kind, ordinal, left, right, histories)
                row = ref.item(*fields, wide=wide)
                rows.append(row if edit is None else edit(fields, row))
                values[0].append(left)
                values[1].append(right)
            yield pair, rows, values

    def scan(self, groups):
        draw = groups[0][0].draw
        wide = draw is self.active
        count = sum(len(rows) for _, rows, _ in groups)
        offset = len(ref.leb(count))
        commitments, result_ids = [], []
        for pair, rows, values in groups:
            prefix = ref.result_prefix(draw.id, pair.before.id, pair.after.id, wide)
            result_ids.extend(digest("exam-result", prefix + row) for row in rows)
            end = offset + sum(map(len, rows))
            column_ids = [digest("exam-scores", ref.scores(draw.id, model.id, column, wide))
                          for model, column in zip((pair.before, pair.after), values, strict=True)]
            commitments.append(node_rows.PairCommitment(offset, end, *column_ids))
            offset = end
        raw = ref.leb(count) + b"".join(row for _, rows, _ in groups for row in rows)
        return raw, count, ref.ordered_root(digest, result_ids), tuple(commitments), result_ids

    def test_exact_rows_scores_results_and_flat_proof_order(self):
        for draw, wide in ((self.active, True), (self.legacy, False)):
            groups = list(self.panel(draw, 3))
            pairs = [pair for pair, _, _ in groups]
            raw, count, item_root, expected, ids = self.scan(groups)
            self.assertPinnedWire("wide-items" if wide else "legacy-items", raw, raw)
            reader = Reader(raw)
            self.assertEqual(node_rows.scan_items(reader, pairs, count, item_root), expected)
            reader.finish()
            layers = list(ref.ordered_layers(digest, ids))
            rows_per_pair = len(groups[0][1])
            for pair, rows, values in groups:
                layout = node_rows.RowLayout(draw)
                prefix = ref.result_prefix(draw.id, pair.before.id, pair.after.id, wide)
                self.assertEqual(len(prefix), 98)
                self.assertWire(node_rows.result_prefix(layout, pair.before.id, pair.after.id), prefix)
                for pos, raw_row in enumerate(rows):
                    r = Reader(raw_row)
                    parsed = ItemResult.read_bound(r, pair, pos)
                    r.finish()
                    self.assertWire(parsed.encode(draw=draw) if wide else parsed.encode(), raw_row)
                    self.assertEqual(pair.digest(parsed), ids[(pair.number - 1) * rows_per_pair + pos])
                for endpoint, (model, column) in enumerate(zip((pair.before, pair.after), values, strict=True)):
                    raw_scores = ref.scores(draw.id, model.id, column, wide)
                    projection = ScoreProjection(draw, model.id)
                    self.assertWire(b"".join(projection.encode(column)), raw_scores)
                    expected_id = digest("exam-scores", raw_scores)
                    projection.verify(raw_scores, expected_id)
                    if pair.number == 1 and endpoint == 0:
                        self.assertPinnedWire("scores2" if wide else "scores1", raw_scores, raw_scores)
                        for offset, new_value, reason in ((0, 1 if wide else 2, "version"),
                                                          (2, raw_scores[2] ^ 1, "score draw"),
                                                          (34, raw_scores[34] ^ 1, "score model")):
                            altered = rewrite(raw_scores, offset, bytes([new_value]))
                            with self.assertRaisesRegex(ValueError, reason):
                                projection.verify(altered, digest("exam-scores", altered))
                first = (pair.number - 1) * rows_per_pair
                for index in (first, first + rows_per_pair - 1):
                    branch = ref.path(layers, index)
                    self.assertEqual(list_branch(iter(ids), index, count), (item_root, branch))
                    self.assertTrue(verify_list(branch, ids[index], item_root, index, count, U64))
            if wide:
                for pos in (1543, 1544, 1545):
                    row = groups[0][1][pos]
                    self.assertEqual(row[16], 24 if pos == 1543 else 25)
                    self.assertEqual(int.from_bytes(row[17:21], "little"), self.layout(draw)[pos][1])
            else:
                pair, rows, values = groups[0]
                first = rows[0]
                wide_row = first[:10] + bytes(6) + first[10:]
                legacy_prefix = ref.result_prefix(draw.id, pair.before.id, pair.after.id, False)
                modified = [(pair, [wide_row, *rows[1:]], values)]
                bad_raw, bad_count, bad_root, *_ = self.scan(modified)
                self.assertEqual(digest("exam-result", legacy_prefix + wide_row),
                                 self.scan(modified)[-1][0])
                for rejected, stage in ((bad_raw, "draw row"),):
                    r = Reader(rejected)
                    with self.assertRaisesRegex(ValueError, stage):
                        node_rows.scan_items(r, [pair], bad_count, bad_root)
                    self.assertEqual(r.pos, 0)

    def test_rebound_order_quota_and_shared_endpoints(self):
        for draw in (self.active, self.legacy):
            wide = draw is self.active
            at = 1544 if wide else 1543
            groups = list(self.panel(draw, 2))
            raw, count, item_root, expected, _ = self.scan(groups)
            pairs = [pair for pair, _, _ in groups]
            for name in ("comparison", "position", "kind", "bucket ordinal", "duplicate",
                         "baseline score", "baseline history", "tail"):
                def change(fields, row):
                    j, position, kind, ordinal, left, right, histories = fields
                    if j != 2 or position != at:
                        return row
                    header = 21 if wide else 15
                    if name == "comparison":
                        return rewrite(row, 0, pack("<Q", j + 1))
                    if name == "position":
                        return rewrite(row, 8, pack("<Q" if wide else "<H", position - 1))
                    if name == "kind":
                        return rewrite(row, header - 5, bytes([26 if wide else 25]))
                    if name == "bucket ordinal":
                        return rewrite(row, header - 4, pack("<I", ordinal + 1))
                    if name == "duplicate":
                        return groups[1][1][position - 1]
                    if name == "baseline score":
                        return ref.item(j, position, kind, ordinal, (0, ()), right, histories, wide=wide)
                    if name == "baseline history":
                        return ref.item(j, position, kind, ordinal, left, right, ((0,), histories[1]), wide=wide)
                    return row + b"\0"

                altered = list(self.panel(draw, 2, change))
                bad_raw, _, bad_root, *_ = self.scan(altered)
                error = {"comparison": "item comparison", "position": "item position",
                         "kind": "draw row", "bucket ordinal": "draw row", "duplicate": "item position",
                         "baseline score": "prefix result", "baseline history": "prefix result",
                         "tail": "item comparison|trailing bytes"}[name]
                with self.subTest(wide=wide, case=name):
                    reader = Reader(bad_raw)
                    with self.assertRaisesRegex(ValueError, error):
                        node_rows.scan_items(reader, pairs, count, bad_root)
                    self.assertEqual(reader.pos, 0)
                    self.assertEqual(node_rows.scan_items(Reader(raw), pairs, count, item_root), expected)

    def test_each_endpoint_value_check_and_history_bound(self):
        pair = Comparison(1, self.active, self.models[0], self.models[1])
        recipes = self.layout(self.active)
        targets = {kind: next(pos for pos, (k, _) in enumerate(recipes) if k == kind)
                   for kind in (0, 7, 9, 15, 16, 17, 25)}

        def attempt(kind, scores, histories, good, stage="invalid encoding"):
            pos = targets[kind]
            _, ordinal = recipes[pos]
            raw = ref.item(1, pos, kind, ordinal, *scores, histories)
            reader = Reader(raw)
            if good:
                decoded = ItemResult.read_bound(reader, pair, pos)
                reader.finish()
                self.assertWire(decoded.encode(draw=self.active), raw)
            else:
                with self.assertRaisesRegex(ValueError, stage):
                    ItemResult.read_bound(reader, pair, pos)
                self.assertEqual(reader.pos, 0)

        for side in (0, 1):
            for kind, upper in ((0, 128 * 525 * ref.F), (7, ref.F), (17, ref.F), (25, ref.F)):
                for value in (0, 1, upper - 1, upper, upper + 1, U64):
                    scores = [(0, ()), (0, ())]
                    scores[side] = value, ()
                    histories = ((0,), (0,)) if kind >= 17 else ()
                    good = value <= upper if kind < 17 else value in (0, ref.F)
                    with self.subTest(side=side, kind=kind, value=value):
                        attempt(kind, scores, histories, good)
            for kind, checks in ((7, 0), (9, 1), (15, 1), (16, 2)):
                for n in range(max(0, checks - 1), checks + 2):
                    scores = [(0, (0,) * checks)] * 2
                    scores[side] = 0, (0,) * n
                    attempt(kind, scores, (), n == checks, "check count")
                for check in range(checks):
                    for value in (0, 1, ref.F - 1, ref.F, ref.F + 1, U64):
                        values = [0] * checks
                        values[check] = value
                        scores = [(0, (0,) * checks)] * 2
                        scores[side] = 0, tuple(values)
                        attempt(kind, scores, (), value <= ref.F if kind == 9 else value in (0, ref.F))
            for kind, cap in ((17, 64), (25, 128)):
                for n in sorted({0, 1, 2, cap - 1, cap, cap + 1}):
                    histories = [(0,), (0,)]
                    histories[side] = (ref.V - 1,) * n
                    attempt(kind, [(0, ())] * 2, histories, 1 <= n <= cap, "history count|length")
                for token in (0, 1, ref.V - 2, ref.V - 1, ref.V, ref.V + 1, 2**32 - 1):
                    histories = [(0,), (0,)]
                    histories[side] = (token,)
                    attempt(kind, [(0, ())] * 2, histories, token < ref.V, "history ID")

    def test_maximum_generated_row_by_band_and_shortest_active_proof(self):
        source = PoolAndDraw()
        entries = ref.roster(32, range(29))  # 28 short families and one retrieval family.
        registry = make_registry(entries)
        pool = ref.pool(source.old_pool, entries)
        base = replace(source.active_base, id=digest("exam-pool", pool), wire=pool, registry=registry)
        view = View(base)
        draw = Policy1Draw.from_view(ref.SEED, view, FrozenPlan(registry, Plan(1, LEVELS)))
        raw_draw, recipes = source.expected_draw(base, ref.plan(1, LEVELS))
        self.assertWire(draw.wire, raw_draw)
        recipes += [(25, i) for *_, quota in ref.bands(entries, 1, LEVELS) for i in range(quota)]
        pair = Comparison(1, draw, *self.models[:2])
        block = ref.pin(0x66)
        prefix = ref.result_prefix(draw.id, pair.before.id, pair.after.id, True)
        rows = [ref.item(1, i, kind, ordinal, ref.score_values(kind, 0), ref.score_values(kind, 1),
                         ((0,), (0,)) if kind >= 17 else ())
                for i, (kind, ordinal) in enumerate(recipes)]
        ids = [digest("exam-result", prefix + row) for row in rows]
        layers = list(ref.ordered_layers(digest, ids))
        self.assertEqual(len(ids), 2056)
        position = len(ids) - 1
        path = ref.path(layers, position)
        self.assertEqual(len(path), 19 + 4 * 32)
        row_proof = b"\x03\x00" + block + rows[-1] + path
        page = (b"\x02\x00" + block + draw.id + pair.before.id + pair.after.id
                + pack("<QQB", 0, position, 1) + row_proof)
        self.assertEqual((len(row_proof), len(page)), (230, 377))
        capacity = node_stream.Resources(4 * ref.PART_BYTES)
        resources = node_stream.Reservations(lambda: capacity, gettempdir())
        with JobExecution.for_test(parameters.inventory(active=True), resources=resources) as jobs:
            index, bound, decoded = bind_policy1_dispute(row_proof, block, [pair], len(ids), layers[-1][0], jobs=jobs)
            self.assertEqual((index, bound, decoded.position), (2055, pair, 2055))
            self.assertWire(decoded.encode(draw=draw), rows[-1])

        for level, factor in enumerate(ref.FACTORS):
            levels = (level,) + LEVELS[1:]
            frozen = FrozenPlan(registry, Plan(2, levels))
            draw = Policy1Draw.from_view(ref.SEED, view, frozen)
            pair = Comparison(1, draw, *self.models[:2])
            _, _, _, _, position, _ = next(b for b in ref.bands(entries, 2, levels) if b[3] == level)
            cap = 128 * factor
            sides = (0, ()), (ref.F, ())
            for side in (0, 1):
                for size in (cap - 1, cap, cap + 1):
                    histories = [(1,) * cap] * 2
                    histories[side] = (1,) * size
                    raw = ref.item(1, position, 25, 0, *sides, histories)
                    reader = Reader(raw)
                    with self.subTest(level=level, side=side, count=size):
                        if size > cap:
                            with self.assertRaisesRegex(ValueError, "length"):
                                ItemResult.read_bound(reader, pair, position)
                            self.assertEqual(reader.pos, 0)
                        else:
                            item = ItemResult.read_bound(reader, pair, position)
                            reader.finish()
                            self.assertWire(item.encode(draw=draw), raw)
                            if size == cap:
                                self.assertEqual(len(raw), 43 + 1024 * factor)

    def test_count_failures_precede_row_work_and_preserve_retry(self):
        groups = list(self.panel(self.active, 1))
        pair = groups[0][0]
        raw, total, expected_root, expected, _ = self.scan(groups)
        prefix_size = len(ref.leb(total))
        for claimed in (total - 1, total, total + 1):
            for declared in (total - 1, total, total + 1):
                reader = Reader(ref.leb(declared) + raw[prefix_size:])
                if claimed == declared == total:
                    self.assertEqual(node_rows.scan_items(reader, [pair], claimed, expected_root), expected)
                else:
                    with patch.object(node_rows, "_read_header", side_effect=AssertionError("row decode")):
                        with self.assertRaisesRegex(ValueError, "item count"):
                            node_rows.scan_items(reader, [pair], claimed, expected_root)
                    self.assertEqual(reader.pos, 0)
        self.assertEqual(node_rows.scan_items(Reader(raw), [pair], total, expected_root), expected)
        self.assertEqual(node_rows.scan_items(Reader(b"\0"), (), 0, digest("merkle-empty", b"")), ())


class BlockWire(WireCase):
    def setUp(self):
        self.pins = consensus.TestBlockPins(ref.NET, *(ref.pin(i) for i in (1, 3, 4, 5, 6)),
                                           header_limit=3997, tx_limit=8)
        self.capacity = node_stream.Resources(4 * ref.PART_BYTES, 4 * ref.PART_BYTES, 16)
        self.resources = node_stream.Reservations(lambda: self.capacity, gettempdir(), chunk_bytes=1024)
        self.limits = node_stream.IntakeLimits(2 * ref.PART_BYTES, 4 * ref.PART_BYTES, ref.PART_BYTES,
                                              8, 8, 1, 4, 65536, 32768)

    def decode_head(self, raw, active):
        return (self.pins.decode_header(Reader(raw)) if active else consensus.Header.decode(raw))

    def test_raw_block_prefix_and_mixed_work_history(self):
        prior = ref.pin(1)
        ids = (prior,)
        times = (0,)
        for height, version in enumerate((6, 7, 7), 1):
            active = version == 7
            body = bytes.fromhex(PINS["empty_body"]["active" if active else "legacy"])
            raw = ref.header(digest, version, body, height=height, parent=prior)
            candidate = self.decode_head(raw, active)
            self.assertEqual(len(raw), 591)
            self.assertWire(candidate.core, raw[:574])
            self.assertWire(candidate.encode(), raw)
            self.assertEqual(candidate.id, digest("block-header", raw))
            if active:
                with self.assertRaisesRegex(ValueError, "version"):
                    consensus.Header.decode(raw)
            else:
                self.assertWire(consensus.Body.decode(body, header=candidate).encode(), body)
                with self.assertRaisesRegex(ValueError, "version"):
                    self.pins.decode_header(Reader(raw))

            mined = candidate.mine(ids=ids)
            expected = ref.header(digest, version, body, height=height, parent=prior, nonce=mined.nonce)
            self.assertWire(mined.encode(), expected)
            checked = node_stream.probe_header(BytesIO(expected), len(expected), self.resources,
                                               pins=self.pins if active else None,
                                               expected_id=digest("block-header", expected))
            checked.check_work(ids, times, 8, ref.NET)
            with node_stream.open_package(BytesIO(body), len(body), checked, self.limits, self.resources,
                                          pins=self.pins if active else None) as package:
                self.assertWire(b"".join(package.chunks()), body)
                self.assertEqual(package.ranges.counted_rows.length, 1)
            prior = checked.id
            ids += (prior,)
            times += (checked.time_ms,)

        body = bytes.fromhex(PINS["empty_body"]["active"])
        clean = ref.header(digest, 7, body)
        for offset in (0, 2, 10, 130, 162, 194, 226):
            for value in (clean[offset] - 1, clean[offset] + 1):
                changed = rewrite(clean, offset, bytes([value]))
                with self.subTest(offset=offset, value=value):
                    with self.assertRaisesRegex(ValueError, "version|test header pins|isolated test network"):
                        node_stream.probe_header(BytesIO(changed), len(changed), self.resources, pins=self.pins,
                                                 expected_id=digest("block-header", changed))
        for changed in (clean[:-1], clean + b"\0"):
            with self.assertRaisesRegex(ValueError, "header length"):
                node_stream.probe_header(BytesIO(changed), len(changed), self.resources, pins=self.pins,
                                         expected_id=digest("block-header", changed))
        for offset in (326, 358, 390, 430):
            changed = rewrite(clean, offset, bytes([clean[offset] ^ 1]))
            with self.assertRaisesRegex(ValueError, "empty transaction roots|empty item root"):
                node_stream.probe_header(BytesIO(changed), len(changed), self.resources, pins=self.pins,
                                         expected_id=digest("block-header", changed))
        old = bytes.fromhex(PINS["empty_body"]["legacy"])
        wrong_body = ref.header(digest, 7, old)
        header = self.decode_head(wrong_body, True)
        with self.assertRaisesRegex(ValueError, "version"):
            with node_stream.open_package(BytesIO(old), len(old), header, self.limits, self.resources,
                                          pins=self.pins):
                self.fail("published mixed body")
        self.assertEqual(self.decode_head(clean, True).body_id, digest("block-body", body))

    def test_bonded_raw_prefix_and_real_signature(self):
        key = TestKey(ref.pin(0x71), ref.pin(0x72))
        body = bytes.fromhex(PINS["empty_body"]["active"])
        item_root = ref.ordered_root(digest, [ref.pin(0x71)])
        signed_fields = dict(item_count=1, item_root=item_root, bond=1)
        core = ref.header(digest, 7, body, **signed_fields)[:574]
        grant = ref.pin(0x70)
        signed = digest("score-core", core + grant)
        witness = key.sign_digest(ref.NET, "score-attest", signed)
        raw = ref.header(digest, 7, body, attestation=grant + witness, **signed_fields)
        header = self.decode_head(raw, True)
        self.assertEqual(len(raw), 3997)
        self.assertWire(header.core, core)
        self.assertWire(header.encode(), raw)
        self.assertTrue(verify_digest(key.public, header.score_auth.signature, ref.NET, "score-attest", signed))
        for width in (3996, 3997, 3998):
            pins = replace(self.pins, header_limit=width)
            if width < 3997:
                with self.assertRaisesRegex(ValueError, "header length"):
                    pins.decode_header(Reader(raw))
            else:
                self.assertEqual(pins.decode_header(Reader(raw)), header)

    def test_part_root_counts_order_and_genuine_short_tail(self):
        body = bytes.fromhex(PINS["empty_body"]["active"])
        payload = b"\xa5" * (ref.PART_BYTES - 3)
        source = body + payload + payload
        for size in (1, 2, ref.PART_BYTES - 1, ref.PART_BYTES, ref.PART_BYTES + 1,
                     2 * ref.PART_BYTES - 1, 2 * ref.PART_BYTES, 2 * ref.PART_BYTES + 1):
            with self.subTest(size=size):
                exact = source[:size]
                self.assertEqual(len(exact), size)
                split = [exact[i:i + ref.PART_BYTES] for i in range(0, size, ref.PART_BYTES)]
                wanted = len(split), ref.ordered_root(digest, split)
                self.assertEqual(node_stream.package_root((exact[:7], exact[7:259], exact[259:]), size), wanted)
                for altered, stage in ((exact[:-1], "short package bytes"), (exact + b"\0", "extra package bytes")):
                    with self.assertRaisesRegex(ValueError, stage):
                        node_stream.package_root((altered,), size)
        split = [source[i:i + ref.PART_BYTES] for i in range(0, len(source), ref.PART_BYTES)]
        self.assertEqual([len(p) for p in split], [ref.PART_BYTES, ref.PART_BYTES, 1])
        self.assertEqual(node_stream.package_root((body, payload, payload), len(source)),
                         (3, ref.ordered_root(digest, split)))
        self.assertNotEqual(ref.ordered_root(digest, split), ref.ordered_root(digest, list(reversed(split))))
        block = ref.pin(0x66)
        for parts, index, proof_bytes in (([body], 0, 61), (split, 2, 87)):
            content = parts[index]
            layers = list(ref.ordered_layers(digest, parts))
            path = ref.path(layers, index)
            proof = b"\x01\x00" + block + ref.leb(len(content)) + content + path
            self.assertEqual(len(proof), proof_bytes)
            self.assertTrue(verify_list(path, content, layers[-1][0], index, len(parts), U64))


    def test_unknown_capacity_and_reader_pin_then_same_bytes_retry(self):
        body = bytes.fromhex(PINS["empty_body"]["active"])
        raw = ref.header(digest, 7, body)
        header = self.decode_head(raw, True)
        source = BytesIO(body)

        def open_body(source):
            return node_stream.open_package(source, len(body), header, self.limits, self.resources, pins=self.pins)

        with open_body(BytesIO(body)) as package, ThreadPoolExecutor(max_workers=1) as pool:
            pinned, release = Event(), Event()

            def read_pinned():
                span = package.ranges.body
                with span.retain_pin(), span.reserve_reader():
                    pinned.set()
                    if not release.wait(5):
                        raise AssertionError("reader release not signaled")
                    return b"".join(span.chunks())

            future = pool.submit(read_pinned)
            try:
                self.assertTrue(pinned.wait(5))
                for capacity, error in ((None, "local memory capacity"),
                                        (replace(self.capacity, files=1), "local files capacity")):
                    self.capacity = capacity
                    with self.assertRaisesRegex(consensus.Pending, error):
                        with open_body(source):
                            self.fail("published unadmitted copy")
                    self.assertEqual(source.tell(), 0)
                    self.capacity = node_stream.Resources(4 * ref.PART_BYTES, 4 * ref.PART_BYTES, 16)
            finally:
                release.set()
            self.assertWire(future.result(timeout=5), body)
        with open_body(source) as package:
            self.assertWire(b"".join(package.chunks()), body)


class CountsAndRoots(WireCase):
    def test_literal_leb_transitions_and_impossible_counts(self):
        def check(raw, value, error):
            span = node_stream.Span(node_stream.Seekable(BytesIO(raw)), 0, len(raw), 32)
            for reader in (Reader(raw), SpanReader(span, len(raw))):
                with self.subTest(reader=type(reader).__name__, encoded=raw.hex(), error=error):
                    if error:
                        with self.assertRaisesRegex(ValueError, f"^{error}$"):
                            reader.varint()
                    else:
                        self.assertEqual(reader.varint(), value)
                        reader.finish()

        counts = {0, 1, 2, U64 - 1, U64}
        for shift in range(7, 64, 7):
            edge = 1 << shift
            counts.update(range(edge - 2, edge + 2))
        for value, expected in PINS["counts"].items():
            counts.add(int(value))
            self.assertWire(ref.leb(int(value)), bytes.fromhex(expected))
        for value in sorted(counts):
            encoded = ref.leb(value)
            check(encoded, value, None)
            check(encoded[:-1], None, "truncated")
            padded = encoded[:-1] + bytes([encoded[-1] | 128, 0])
            check(padded, None, "varint overflow" if len(encoded) >= 9 else "non-minimal varint")
        for bad in (ref.leb(2**64), b"\xff" * 10, b"\x80" * 9 + b"\0"):
            check(bad, None, "varint overflow")
        for rows in (1544, 2104, 2664, 4589064, 11450058248):
            limit = U64 // rows
            for pairs in (limit - 1, limit, limit + 1):
                if pairs <= limit:
                    self.assertEqual(node_rows.checked_item_count(rows, pairs), rows * pairs)
                    self.assertEqual(consensus.item_total(rows, pairs, 0), rows * pairs)
                else:
                    for call in (lambda: node_rows.checked_item_count(rows, pairs),
                                 lambda: consensus.item_total(rows, pairs, 0)):
                        with self.assertRaisesRegex(ValueError, "item count overflow"):
                            call()
        for regular in (U128 - 2, U128 - 1, U128):
            if regular < U128:
                self.assertEqual(consensus.item_total(0, regular, 1), 0)
            else:
                with self.assertRaisesRegex(ValueError, "comparison count overflow"):
                    consensus.item_total(0, regular, 1)
        for rows in (U128 - 1, U128, U128 + 1):
            with self.assertRaisesRegex(ValueError, "item product overflow" if rows <= U128 else "comparison count"):
                consensus.item_total(rows, 2, 0)
        for size in (U64 - 1, U64, U64 + 1):
            if size <= U64:
                self.assertEqual(node_stream.part_count(size), 2**44)
            else:
                with self.assertRaisesRegex(ValueError, "package length"):
                    node_stream.part_count(size)

    def test_logical_row_range_above_signed_host_offset(self):
        reads = []

        class LogicalSource:
            def read_at(self, offset, length):
                reads.append((offset, length))
                if offset < start or offset + length > start + len(counted):
                    raise AssertionError("row data read before enclosing lengths")
                return counted[offset - start:offset - start + length]

        start = 2**63 + 1
        schedule = Schedule((), ref.BASE)
        for claimed in (1543, 1544, 1545):
            for span_len in (64119, 64120, 64121, 80247, 80248, 80249):
                counted = bytes.fromhex(PINS["counts"]["1544"])
                span = node_stream.Span(LogicalSource(), start, len(counted) + span_len, 32)
                reader = SpanReader(span, span.length)
                reads.clear()
                if claimed == 1544 and 64120 <= span_len <= 80248:
                    result = node_stream.read_row_span(reader, claimed, schedule, 1, 0)
                    self.assertEqual((result.start, result.length), (start + 2, span_len))
                else:
                    reason = "item span" if claimed == 1544 else "item count"
                    with self.assertRaisesRegex(ValueError, reason):
                        node_stream.read_row_span(reader, claimed, schedule, 1, 0)
                self.assertEqual(reads, [(start, 1), (start + 1, 1)])
        for address in (U64 - 1, U64, U64 + 1):
            if address <= U64:
                self.assertEqual(node_stream.Span(LogicalSource(), address, 0, 32).length, 0)
            else:
                with self.assertRaisesRegex(ValueError, "stream range"):
                    node_stream.Span(LogicalSource(), address, 0, 32)

    def test_raw_registration_and_transaction_paths(self):
        size_cases = sorted({0, 1, 2, 3, *(n for p in (4, 8, 16, 32, 64, 128, 256)
                                           for n in (p - 1, p, p + 1))})
        for size in size_cases:
            registration_ids = [digest("commit", b"\x07\x00" + ref.pin(i)) for i in range(size)]
            tx_ids = [digest("tx", b"\x02\x00" + ref.pin(i)) for i in range(size)]
            witness_ids = [digest("tx-witness", b"\x01\x00" + ref.pin(i + 1)) for i in range(size)]
            receipts = [b"\x01\x00" + tid + bytes(43) for tid in tx_ids]
            for items in (registration_ids, tx_ids, witness_ids, receipts):
                with self.subTest(size=size, item_size=len(items[0]) if items else 0):
                    expected = ref.ordered_root(digest, items)
                    self.assertEqual(root(iter(items)), expected)
                    if not size:
                        with self.assertRaisesRegex(ValueError, "list proof location"):
                            list_branch(iter(items), 0, size)
                        continue
                    layers = list(ref.ordered_layers(digest, items))
                    for index in {0, size // 2, size - 1}:
                        witness = ref.path(layers, index)
                        self.assertEqual(list_branch(iter(items), index, size), (expected, witness))
                        self.assertTrue(verify_list(witness, items[index], expected, index, size, size))
                        with self.assertRaises(ValueError):
                            verify_list(witness, items[index], expected, index, size, size - 1)
                    if size > 1:
                        swapped = [items[1], items[0], *items[2:]]
                        self.assertNotEqual(ref.ordered_root(digest, swapped), expected)

        ids = [ref.pin(0x31), ref.pin(0x32), ref.pin(0x33)]
        correct = ref.ordered_root(digest, ids)
        with self.assertRaisesRegex(ValueError, "registration root"):
            select((), tuple(reversed(ids)), ref.SEED, correct, None, 3, None, live=None, last_structure=0)
        with self.assertRaisesRegex(ValueError, "slot count"):
            select((), ids, ref.SEED, correct, None, 2, None, live=None, last_structure=0)


class Transactions(WireCase):
    def make_transaction(self, version, action, *, sponsor=True):
        sender = TestKey(ref.pin(0xA1), ref.pin(0xA2))
        payer = TestKey(ref.pin(0xA3), ref.pin(0xA4)) if sponsor else None
        raw = ref.tx(version, sender.account, payer.account if payer else None, action)
        tx_id = digest("tx", raw)
        witness = sender.sign_digest(ref.NET, "tx", tx_id)
        sponsor_raw = b"\0" if payer is None else b"\x01\x01" + payer.sign_digest(ref.NET, "tx-sponsor", tx_id)
        tail = b"\x01" + witness + sponsor_raw
        signed = pack("<H", version) + raw + tail
        bundle = b"\x01\x00" + tail
        return sender, payer, raw, signed, bundle

    def test_signed_versions_action_and_witness_preimages(self):
        pay = b"\x00" + ref.pin(0xC0) + bytes(32) + (1).to_bytes(16, "little")
        compact = b"\x37\x01\x00" + ref.pin(0xC1) + ref.pin(0xC2) + ref.path([[ref.pin(0xC3)]], 0)
        for version, action in ((1, pay), (2, pay), (2, compact)):
            for sponsor in (False, True):
                with self.subTest(version=version, compact=action == compact, sponsor=sponsor):
                    sender, payer, raw, signed, bundle = self.make_transaction(version, action, sponsor=sponsor)
                    policy = version - 1
                    decoded, witnesses, sponsor_witness, actual_bundle = decode_signed(signed, ExamLimits(policy=policy))
                    self.assertWire(decoded.encode(), raw)
                    self.assertEqual(decoded.id, digest("tx", raw))
                    self.assertWire(decoded.signed(sender, payer), signed)
                    self.assertWire(actual_bundle, bundle)
                    self.assertEqual(isinstance(decoded.actions[0], CompactFiling), action == compact)
                    if action == compact:
                        self.assertWire(decoded.actions[0].encode(), action)
                    for key, purpose, proofs_for_key in ((sender, "tx", witnesses),
                                                         (payer, "tx-sponsor", sponsor_witness)):
                        if key is not None:
                            message = b"NACRE\x01" + ref.NET + bytes([len(purpose)]) + purpose.encode() + decoded.id
                            self.assertEqual(signing_input(ref.NET, purpose, raw, policy=policy),
                                             (message, b"nacre/v1/" + purpose.encode()))
                            self.assertTrue(verify_digest(key.public, proofs_for_key[0], ref.NET, purpose, decoded.id))
                    with self.assertRaisesRegex(ValueError, "version"):
                        decode_signed(signed, ExamLimits(policy=1 - policy))

                    for neighbor in (version - 1, version + 1):
                        altered = rewrite(raw, 0, pack("<H", neighbor))
                        tid = digest("tx", altered)
                        tail = b"\x01" + sender.sign_digest(ref.NET, "tx", tid)
                        tail += b"\0" if payer is None else b"\x01\x01" + payer.sign_digest(ref.NET, "tx-sponsor", tid)
                        with self.assertRaisesRegex(ValueError, "version"):
                            decode_signed(pack("<H", version) + altered + tail, ExamLimits(policy=policy))

        _, _, _, signed, _ = self.make_transaction(1, compact)
        with self.assertRaisesRegex(ValueError, "version"):
            decode_signed(signed)
        for filing_version in (0, 1, 2):
            action55 = rewrite(compact, 1, pack("<H", filing_version))
            _, _, _, signed, _ = self.make_transaction(2, action55)
            if filing_version == 1:
                self.assertIsInstance(decode_signed(signed, ExamLimits(policy=1))[0].actions[0], CompactFiling)
            else:
                with self.assertRaisesRegex(ValueError, "version"):
                    decode_signed(signed, ExamLimits(policy=1))

    def test_legacy_proofs_bind_raw_signed_tx_witness_and_receipt(self):
        action = b"\x00" + ref.pin(0xC0) + bytes(32) + (1).to_bytes(16, "little")
        _, _, raw, signed, bundle = self.make_transaction(1, action)
        tx_id = digest("tx", raw)
        receipt = ref.receipt(tx_id)
        roots = tuple(ref.ordered_root(digest, (item,)) for item in (tx_id, digest("tx-witness", bundle), receipt))
        body = b"\x06\x00\x00\x01" + signed + b"\0\0\0"
        header_bytes = ref.header(digest, 6, body, tx_count=1, tx_roots=roots)
        header = consensus.Header.decode(header_bytes)
        tx_proof, receipt_proof, _ = ref.singleton_proofs(digest, 2, header_bytes, signed, tx_id, bundle, receipt)
        settlement = proofs.Settlement(header)
        summary = {"ids": [tx_id], "witnesses": [digest("tx-witness", bundle)], "receipts": [receipt]}
        for actual, expected in zip(settlement.build(signed, summary, 0), (tx_proof, receipt_proof), strict=True):
            self.assertWire(actual, expected)
        self.assertEqual(settlement.verify_tx(tx_proof, tx_id, 0).id, tx_id)
        self.assertWire(settlement.verify_receipt(receipt_proof, tx_id, 0), receipt)
        for version in (1, 3):
            with self.assertRaisesRegex(ValueError, "version"):
                settlement.verify_receipt(rewrite(receipt_proof, 0, pack("<H", version)), tx_id, 0)
            with self.assertRaisesRegex(ValueError, "version"):
                settlement.verify_receipt(rewrite(receipt_proof, 2, pack("<H", version)), tx_id, 0)

    def test_active_proof_recipes(self):
        case = loads((WIRE / "active-proof-inputs.json").read_text())
        raw, signed, receipt, tx_id, block_id, ancestor = (
            bytes.fromhex(case[key]) for key in ("header", "signed_tx", "receipt", "tx_id", "block_id", "ancestor"))
        block = BlockWire()
        block.setUp()
        self.addCleanup(block.doCleanups)
        header = block.decode_head(raw, True)
        self.assertEqual(header.id, block_id)
        self.assertEqual(header.parent, ancestor)
        header.check_work((ancestor,), (0,), 8, ref.NET)
        tx, _, _, bundle = decode_signed(signed, ExamLimits(policy=1))
        self.assertEqual(tx.id, tx_id)
        self.assertWire(bundle, b"\x01\x00" + signed[2 + case["tx_bytes"]:])
        self.assertEqual((case["tx_proof_version"], case["receipt_proof_version"], case["ancestry_version"]),
                         (3, 3, 7))
        tx_proof, receipt_proof, roots = ref.singleton_proofs(
            digest, case["tx_proof_version"], raw, signed, tx_id, bundle, receipt)
        receipt_proof = pack("<H", case["receipt_proof_version"]) + receipt_proof[2:]
        self.assertEqual(roots, (header.tx_root, header.witness_root, header.receipt_root))
        page = pack("<H", case["ancestry_version"]) + ancestor + b"\x01" + raw
        settlement = proofs.Settlement(header)
        summary = {"ids": [tx_id], "witnesses": [digest("tx-witness", bundle)], "receipts": [receipt]}
        self.assertEqual(settlement.build(signed, summary, 0), (tx_proof, receipt_proof))
        self.assertEqual(settlement.verify_tx(tx_proof, tx_id, 0), tx)
        self.assertWire(settlement.verify_receipt(receipt_proof, tx_id, 0), receipt)
        for name, wire in (("TxProof", tx_proof), ("ReceiptProof", receipt_proof), ("Ancestry", page)):
            with self.subTest(proof=name):
                self.assertEqual(sha256(wire).hexdigest(), case["sha256"][name])


class GeneratedHistory(WireCase):
    def test_seed_matrix_and_independent_band_ordinals(self):
        entries = ref.roster(32, range(32))
        registry = make_registry(entries)
        checked, observed = 0, set()
        for seed in (bytes(32), b"\xff" * 32, ref.SEED):
            for level in range(8):
                scale = 2 if level else 1
                levels = (level,) * 32
                schedule = Plan(scale, levels).schedule(registry)
                expected_bands = list(ref.bands(entries, scale, levels))
                self.assertEqual(schedule.rows - ref.BASE, 1120 if level else 560)
                for family, generator, _, band_level, start, quota in reversed(expected_bands):
                    last = schedule.job(seed, start + quota - 1)
                    self.assertEqual((last.family, last.level, last.ordinal), (family, band_level, quota - 1))
                    for ordinal in range(quota):
                        key = schedule.job(seed, start + ordinal)
                        self.assertEqual((key.generator, key.seed, key.family, key.level, key.ordinal),
                                         (generator, seed, family, band_level, ordinal))
                        stream = ordinal % 5
                        expected = ref.generated_word(digest, seed, generator, family, band_level, ordinal, stream, 0)
                        self.assertEqual(key.word(stream, 0), expected)
                        word = int.from_bytes(expected[:8], "little")
                        self.assertEqual(key.pick(stream, 0, 2**32), word >> 32)
                        observed.add((family, band_level))
                        checked += 1
        self.assertEqual(checked, 25200)
        self.assertEqual(observed, {(i, e) for i in range(32) for e in range(8)})
        levels = (2, 0, 7, 0) + (0,) * 28
        for scale in (2, 4):
            mixed = Plan(scale, levels).schedule(registry)
            for family, generator, _, level, start, quota in ref.bands(entries, scale, levels):
                key = mixed.job(ref.SEED, start)
                self.assertEqual(key.word(0, 0), ref.generated_word(digest, ref.SEED, generator, family, level, 0, 0, 0))
                self.assertEqual(mixed.job(ref.SEED, start + quota - 1).ordinal, quota - 1)

    def test_real_history_replay_under_each_seed_and_refusals(self):
        decoder = pinned_decoder(Path(environ["NACRE_TOKENIZER_JSON"]).read_bytes())
        entries = ref.roster(32, range(32))
        schedule = Plan(1, LEVELS).schedule(make_registry(entries))
        settings = parameters.inventory(active=True)
        for seed in (bytes(32), b"\xff" * 32, ref.SEED):
            for family, generator, _, level, start, quota in reversed(list(ref.bands(entries, 1, LEVELS))):
                with self.subTest(seed=seed.hex()[:8], family=family):
                    ordinal = quota - 1
                    job = Job(schedule, seed, start + ordinal, settings=settings)
                    ids = tuple(_answer(job))
                    coords = (generator, seed, family, level, ordinal)
                    # Verify both endpoints, then alter only the second endpoint.
                    good = replay_job(schedule, coords, [(ref.F, ids, None)] * 2, decode=decoder)
                    self.assertEqual(good["discrepancies"], [])
                    for bad in (ids[:-1], (*ids, ids[-1]), (*ids[:-1], ref.V)):
                        rejected = replay_job(schedule, coords, [(ref.F, ids, None), (ref.F, bad, None)], decode=decoder)
                        self.assertEqual(rejected["discrepancies"],
                                         [{"endpoint": 1, "stage": "history", "error": "InvalidCommitment"}])
                    self.assertEqual(replay_job(schedule, coords, [(ref.F, ids, None)] * 2, decode=decoder), good)
                    with self.assertRaisesRegex(history.InvalidCommitment, "key differs"):
                        Job(schedule, seed, start + ordinal, settings=settings, claimed_key=replace(job.key, generator=2))


class SharedReaderVectors(WireCase):
    def test_literal_reader_vectors(self):
        actual = dict(line.split() for line in (WIRE / "reader-vectors.txt").read_text().splitlines())
        expected = {key: value.hex() for key, value in ref.reader_vectors(digest).items()}
        self.assertEqual(actual, expected | PINS["parameters"])

        raw = bytes.fromhex(actual["header6"])
        self.assertWire(consensus.Header.decode(raw).encode(), raw)
        raw = bytes.fromhex(actual["header7"])
        block = BlockWire()
        block.setUp()
        self.addCleanup(block.doCleanups)
        self.assertWire(block.decode_head(raw, True).encode(), raw)

        narrow = bytes.fromhex(actual["narrow"])
        r = Reader(narrow)
        self.assertWire(ItemResult.read(r, check_shape=True).encode(), narrow)
        r.finish()

        PoolAndDraw.setUpClass()
        view = View(PoolAndDraw.active_base)
        roster = PoolAndDraw.registry
        for key, scale, position in (("wide", 1, 1543), ("high", 8192, 65536)):
            plan = FrozenPlan(roster, Plan(scale, LEVELS))
            draw = Policy1Draw.from_view(ref.SEED, view, plan)
            pair = Comparison(1, draw, SimpleNamespace(id=ref.pin(0x80)), SimpleNamespace(id=ref.pin(0x81)))
            wire = bytes.fromhex(actual[key])
            r = Reader(wire)
            row = ItemResult.read_bound(r, pair, position)
            r.finish()
            self.assertWire(row.encode(draw=draw), wire)
            preimage = ref.result_prefix(draw.id, pair.before.id, pair.after.id, True) + wire
            self.assertEqual(pair.digest(row), digest("exam-result", preimage))

        for key in ("wide", "high"):
            r = Reader(bytes.fromhex(actual[key]))
            with self.assertRaises(ValueError):
                ItemResult.read(r, check_shape=True)
                r.finish()
