import unittest
from dataclasses import replace
from types import SimpleNamespace

from reference.py.nacre_ref.admission import (
    AdmissionRules, Commitment, Declaration, PayloadIdentity, RegistrationState, Reveal, TrialContext, Usage,
    check_intervening, check_opening, enroll, finish_registrations, preflight_declaration,
    priority, read_registration_list, registration_fee, select,
)
from reference.py.nacre_ref.capacity import Capacity, edit_limits
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.edits import ADD_LAYER, GROW, Change
from reference.py.nacre_ref.ledger import Account
from reference.py.nacre_ref.model import HEAD, PRODUCTION, Region
from reference.py.nacre_ref.nbe import H, Reader, V1, V2, root, seq, u8, u64, varint
from reference.py.nacre_ref.admission import hide_payload
from reference.py.nacre_ref.trials import open_trial
from reference.py.tests.test_capacity import layouts

NET = b"\x01" + bytes(7)
TERMS = AdmissionRules(stamp_bits=0, structure_bits=0, free_bits=0)
FRAMED_AUTHORITY = V1 + b"\0\0\0"


def digest(n):
    return n.to_bytes(32, "little")


def declaration(height, regions=(), changes=(), rebase=False, capacity=Capacity()):
    raw = (V2 + u8(rebase) + u64(height) + seq(change.structure(height)[:-8] for change in changes)
           + seq(sorted(b"\1" + region.encode() + u64(height) for region in regions)))
    reader = Reader(raw)
    result = Declaration.read(reader, edit_limits(capacity))
    reader.finish()
    return result


def context(start, accounts=(), reset=None, capacity=Capacity(), terms=TERMS):
    snapshot = RegistrationState(dict(accounts), {})
    trial = open_trial(start, start - 1 if reset is None else reset)
    return TrialContext(trial, NET, digest(start - 1), digest(999), digest(998), capacity, snapshot, terms)


def record(ctx, author, payload, declared=None, *, payer=None, expected=None, stamp=0):
    if declared is None:
        declared = declaration(ctx.trial.anchor_height, (Region(PRODUCTION.ordinals[HEAD], ((0, 1), (0, 1))),))
    fee = registration_fee(ctx.trial, len(declared.uses), bool(declared.changes), ctx.admission)
    return Commitment(ctx.net, ctx.anchor, ctx.trial.a, ctx.trial.j, ctx.rules, ctx.pool,
                      author, author if payer is None else payer, payload, None, expected,
                      declared, fee, stamp, FRAMED_AUTHORITY, None if payer is None else FRAMED_AUTHORITY)


def frame(height, records, contexts, rules=TERMS):
    reader = Reader(seq(sorted(row.encode() for row in records), cap=MAX_COUNT))
    rows = read_registration_list(reader, contexts, height, rules=rules)
    reader.finish()
    return rows


MAX_COUNT = 1 << 20


def enroll_at(height, records, contexts, state, *, profile=PRODUCTION, authorize=None, frame_rows=frame):
    def authorize_fixture(row, snapshot, at):
        return snapshot.accounts.get(row.payer, Account(0)), None

    def preflight(declared, ctx):
        return preflight_declaration(declared, profile, ctx.trial.anchor_height,
                                     edit_limits(ctx.capacity), lambda child: None)[0]

    rows = frame_rows(height, records, contexts)
    return enroll(height, rows, contexts, state, preflight=preflight, authorize=authorize or authorize_fixture)


class AdmissionTests(unittest.TestCase):
    def test_group_bounds_and_subset_roots(self):
        accounts = {digest(i): Account(1100) for i in range(1, 10)}
        start = 101
        ctx = context(start, accounts.items())
        contexts = {start: ctx}
        rows = [record(ctx, digest(i), digest(i + 100), declaration(start - 1, (
            Region(PRODUCTION.ordinals[HEAD], ((0, 1), (i, i + 1))),))) for i in range(1, 10)]
        before = ctx.snapshot
        first = enroll_at(start, rows[:4], contexts, before)
        second = enroll_at(start + 1, rows[4:8], contexts, first.state)
        self.assertEqual((first.burned, second.burned, len(second.state.live)), (4400, 4400, 8))
        for height, group in ((start, rows[:4]), (start + 1, rows[4:8])):
            other = start - 1 if height == start else height
            with self.assertRaisesRegex(ValueError, "registration group limit"):
                frame(height, group + [rows[-1]], {**contexts, other: context(other)})
        seed = digest(101)
        in_order = sorted(second.state.live, key=lambda entry: priority(entry, seed))
        two = (in_order[1].commit.id, in_order[4].commit.id)
        self.assertEqual(tuple(row.commit.id for row in select(in_order, two, seed, root(two), ctx, 2, None, live=ctx.capacity, last_structure=0)), two)
        one = two[1:]
        self.assertEqual(len(select(in_order, one, seed, root(one), ctx, 1, None, live=ctx.capacity, last_structure=0)), 1)
        with self.assertRaisesRegex(ValueError, "registration root"):
            select(in_order, two, seed, root(row.commit.id for row in in_order), ctx, 2, None, live=ctx.capacity, last_structure=0)
        with self.assertRaisesRegex(ValueError, "subsequence"):
            select(in_order, two[::-1], seed, root(two[::-1]), ctx, 2, None, live=ctx.capacity, last_structure=0)
        sibling = (two[0], digest(666))
        self.assertEqual(len(select(in_order, sibling, seed, root(sibling), ctx, 2, None, live=ctx.capacity, last_structure=0, through=1)), 1)
        with self.assertRaisesRegex(ValueError, "subsequence"):
            select(in_order, sibling, seed, root(sibling), ctx, 2, None, live=ctx.capacity, last_structure=0)
        self.assertEqual(select(in_order, None, seed, None, ctx, 1, None, live=ctx.capacity, last_structure=0), ())
        larger = replace(ctx, capacity=Capacity(registrations=1))
        for count in (262144, 262145):
            entry = in_order[0]
            fake = SimpleNamespace(uses=range(count), raw=entry.commit.declared.raw)
            entry = replace(entry, commit=replace(entry.commit, declared=fake))
            ids = (entry.commit.id,)
            if count == 262144:
                self.assertEqual(select((entry,), ids, seed, root(ids), larger, 1, None, live=larger.capacity, last_structure=0), (entry,))
            else:
                with self.assertRaisesRegex(ValueError, "accepted uses"):
                    select((entry,), ids, seed, root(ids), larger, 1, None, live=larger.capacity, last_structure=0)

    def test_registration_encoded_limits_and_frozen_registration_unit(self):
        ctx = context(101)
        row = record(ctx, digest(1), digest(2))
        length = len(row.encode())
        exact = replace(TERMS, registration_bytes=length+1, commit_bytes=length)
        self.assertEqual(frame(101, (row,), {101: replace(ctx, admission=exact)}, rules=exact), (row,))
        for field in ("commit_bytes", "registration_bytes"):
            too_small = replace(exact, **{field: getattr(exact, field) - 1})
            with self.assertRaises(ValueError):
                frame(101, (row,), {101: replace(ctx, admission=too_small)}, rules=too_small)
        frozen = replace(ctx, capacity=Capacity(registrations=1))
        rows = [replace(row, author=digest(i), payer=digest(i), hidden=digest(i+100)) for i in range(1, 9)]
        self.assertEqual(len(frame(101, rows, {101: frozen})), 8)
        with self.assertRaises(ValueError):
            frame(101, rows, {101: ctx})
        landing = Capacity().for_landing(frozen.capacity)
        self.assertEqual(edit_limits(landing).uses, 131072)
        self.assertEqual(edit_limits(frozen.capacity).uses, 262144)

    def test_320b_independent_preflight_and_accepted_aggregate(self):
        profile = layouts()[2]
        regions = [Region(i, ((0, 4096), (0, 2048)), int(t.name.split(".")[4]))
                   for i, t in enumerate(profile.layout)
                   if t.name.startswith("layers.") and ".mlp.experts." in t.name and t.shape == (4096, 2048)][:144]
        a, b = digest(1), digest(2)
        ctx = context(101, ((a, Account(8200)), (b, Account(8200))))
        records = tuple(record(ctx, author, digest(i + 500), declaration(100, regions[i*72:(i+1)*72]))
                        for i, author in enumerate((a, b)))
        result = enroll_at(101, records, {101: ctx}, ctx.snapshot, profile=profile)
        self.assertEqual(result.burned, 16400)
        usages = []
        for record_ in records:
            _, charge = preflight_declaration(record_.declared, profile, 100, edit_limits(Capacity()), lambda child: None)
            self.assertEqual((charge["cells"], charge["positions"], len(record_.declared.uses), record_.fee),
                             (603979776, 9216, 72, 8200))
            usages.append(Usage(cells=charge["cells"], positions=charge["positions"]))
        limits = edit_limits(Capacity())
        with self.assertRaisesRegex(ValueError, "accepted cells"):
            usages[0].add(usages[1], limits)
        for subset in (None, (records[1].id,)):
            chosen = select(result.state.live, subset, digest(808), root(subset) if subset else None, ctx, 1, None, live=ctx.capacity, last_structure=0)
            ready, forfeits = finish_registrations(result.state, 118, (row.commit.id for row in chosen))
            self.assertEqual((len(ready.live), len(forfeits), sum(row.balance for row in ready.accounts.values())),
                             (0, 2 - len(chosen), 0))

    def test_structural_omission_rebase_and_vocabulary_charges(self):
        first, second = digest(1), digest(2)
        ctx = context(101, ((first, Account(101100)), (second, Account(1100))))
        region = Region(PRODUCTION.ordinals[HEAD], ((0, 1), (0, 1)))
        disjoint = replace(region, axes=((0, 1), (1, 2)))
        grown_profile = Change(ADD_LAYER).transform(PRODUCTION)
        grown_region = replace(region, tensor=grown_profile.ordinals[HEAD])
        structure = declaration(100, (grown_region,), (Change(ADD_LAYER),))
        rows = (record(ctx, first, digest(9), structure), record(ctx, second, digest(8)))
        contexts = {101: ctx}
        opened = enroll_at(101, rows[:1], contexts, ctx.snapshot)
        result = enroll_at(102, rows[1:], contexts, opened.state)
        self.assertEqual((opened.burned, result.burned), (101100, 1100))
        for row in rows:
            self.assertEqual(len(select(result.state.live, (row.id,), digest(4), root([row.id]), ctx, 1, None, live=ctx.capacity, last_structure=0)), 1)
        with self.assertRaisesRegex(ValueError, "accepted conflict"):
            select(result.state.live, tuple(row.id for row in rows), digest(4),
                   root(row.id for row in rows), ctx, 2, None, live=ctx.capacity, last_structure=0)
        same = enroll_at(101, rows, contexts, ctx.snapshot)
        seen = set()
        for seed in map(digest, range(16)):
            reverse = tuple(e.commit.id for e in sorted(same.state.live, key=lambda entry: priority(entry, seed)))
            seen.add(reverse)
            with self.assertRaisesRegex(ValueError, "conflict"):
                select(same.state.live, reverse, seed, root(reverse), ctx, 2, None, live=ctx.capacity, last_structure=0)
        self.assertEqual(len(seen), 2)
        limits = edit_limits(Capacity())

        def locks(declared):
            return preflight_declaration(declared, PRODUCTION, 100, limits, lambda child: None)[0]

        history = (locks(declaration(100, (disjoint,))),)
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            check_intervening(locks(structure), history)
        neutral = locks(declaration(100, (grown_region,), (Change(ADD_LAYER),), True))
        check_intervening(neutral, history)
        with self.assertRaisesRegex(ValueError, "neutral rebase overlap"):
            check_intervening(neutral, (locks(declaration(100, (region,))),))
        with self.assertRaisesRegex(ValueError, "stale structural"):
            check_intervening(history[0], (neutral,))
        grow = Change(GROW, None, 768, 0), Change(GROW, 0, 768, 1)
        wide = grow[1].transform(grow[0].transform(PRODUCTION))
        name = "layers.0.hc_attn_fn"
        old = Region(PRODUCTION.ordinals[name], ((0, 1), (512, 513)))
        past = (locks(declaration(100, (old,))),)
        # A previously written coordinate in the second packed stream moves
        # from 512 to 768. The newly inserted coordinate 512 remains free.
        new = replace(old, tensor=wide.ordinals[name])
        check_intervening(locks(declaration(100, (new,), grow, True)), past)
        moved = replace(new, axes=((0, 1), (768, 769)))
        with self.assertRaisesRegex(ValueError, "neutral rebase overlap"):
            check_intervening(locks(declaration(100, (moved,), grow, True)), past)
        blank = declaration(100, (replace(region, axes=((0, 98304), (0, 512))),))
        _, charge = preflight_declaration(blank, PRODUCTION, 100, limits, lambda child: None)
        self.assertEqual((charge["cells"], charge["positions"]), (50331648, 768))
        self.assertEqual(registration_fee(ctx.trial, 2) - registration_fee(ctx.trial, 1), 100)

    def test_live_turns_funding_sessions_and_rollback(self):
        a, b, sponsor = digest(1), digest(2), digest(3)
        early = context(1)
        first = record(early, a, digest(100))
        result = enroll_at(1, (first,), {1: early}, early.snapshot)
        self.assertEqual(result.burned, 0)
        for height in (2, 18):
            later = context(height)
            records = (record(later, a, digest(101)), record(later, b, first.hidden))
            skip = enroll_at(height, records, {height: later}, result.state)
            self.assertEqual((len(skip.skipped), skip.burned), (1, 0))
        expired, forfeits = finish_registrations(result.state, 18)
        self.assertEqual(tuple(row.commit.id for row in forfeits), (first.id,))
        cancelled, _ = finish_registrations(result.state, 10, transition=True)
        for height, state in ((19, expired), (11, cancelled), (2, early.snapshot)):
            later = context(height)
            self.assertEqual(len(enroll_at(height, (record(later, a, digest(101)),), {height: later}, state).registered), 1)
        duplicate = replace(first, auth=V1 + b"\0\0\1\3")
        accepted = enroll_at(1, (first, duplicate), {1: early}, early.snapshot)
        self.assertEqual(len(accepted.registered), 1)
        same_core = replace(accepted.registered[0], commit=duplicate)
        self.assertEqual(priority(accepted.registered[0], digest(99)), priority(same_core, digest(99)))
        with self.assertRaisesRegex(ValueError, "registration order"):
            frame(1, (first, first), {1: early})

        paid = context(101, ((sponsor, Account(1100)),))
        records = (record(paid, a, digest(300), payer=sponsor), record(paid, b, digest(301), payer=sponsor))
        funded = enroll_at(101, records, {101: paid}, paid.snapshot)
        self.assertEqual((funded.burned, len(funded.skipped), funded.state.accounts[sponsor].balance), (1100, 1, 0))
        self.assertEqual(paid.snapshot.accounts[sponsor].balance, 1100)

        class Ring:
            def __init__(self, total=0):
                self.total = total

            def debit(self, height, fee):
                if self.total + fee > 1100:
                    raise ValueError("ring allowance")
                return Ring(self.total + fee)

        ring_key = a, 0
        snapshot = RegistrationState({a: Account(2200)}, {ring_key: Ring()})
        paid = replace(paid, snapshot=snapshot)
        payment = record(paid, a, digest(50))

        def authorize(row, state, height):
            return state.accounts[row.author], ring_key

        charged = enroll_at(101, (payment,), {101: paid}, snapshot, authorize=authorize)
        self.assertEqual(charged.state.sessions[ring_key].total, 1100)
        self.assertEqual(snapshot.sessions[ring_key].total, 0)
        depleted = replace(snapshot, sessions={ring_key: Ring(1100)})
        skipped = enroll_at(101, (payment,), {101: paid}, depleted, authorize=authorize)
        self.assertEqual((skipped.burned, skipped.state.accounts[a].balance), (0, 2200))

    def test_v6_wire_sizes_and_authenticated_opening(self):
        key = TestKey(digest(44), digest(45))
        ctx = context(1)
        payload, original_draw = b"edit fixture", digest(201)
        salt, payload_id = digest(301), H("edit-payload", payload)
        commit = record(ctx, key.account, hide_payload(NET, ctx.anchor, 1, ctx.trial.j,
                                                       key.account, salt, payload_id))
        self.assertEqual(len(commit.core) - len(commit.declared.raw), 244)
        expected = b"\x22" * 32
        linked = replace(commit, expected=expected)
        self.assertEqual(len(linked.core) - len(linked.declared.raw), 276)
        self.assertEqual(linked.core[219:252], b"\x01" + expected)
        self.assertNotEqual(linked.id, replace(linked, expected=digest(11)).id)
        for row, additional in ((linked, 0), (replace(linked, bounty=digest(42)), 32),
                                (commit, -32), (replace(commit, bounty=digest(42)), 0)):
            self.assertEqual(len(row.core), 276 + len(row.declared.raw) + additional)
            auth = Reader(key.authority(NET, "commit-sign", row.core, initial=False)).blob(32768)
            self.assertEqual(len(auth), 3379)
            self.assertEqual(len(replace(row, auth=auth).encode()), len(row.core) + 3382)
        commit = replace(commit, auth=Reader(key.authority(NET, "commit-sign", commit.core, initial=False)).blob(32768))
        live = RegistrationState({key.account: Account(0, key.rule)}, {})
        enrolled = enroll(1, frame(1, (commit,), {1: ctx}), {1: replace(ctx, snapshot=live)}, live,
                          preflight=lambda d, c: preflight_declaration(d, PRODUCTION, 0, edit_limits(Capacity()),
                                                                        lambda child: None)[0])
        entry, = enrolled.registered
        reveal = Reveal(NET, ctx.anchor, 1, ctx.trial.j, commit.id, key.account,
                        original_draw, salt, payload_id, len(payload), 0, b"")
        self.assertEqual(len(reveal.core), 230)
        self.assertEqual(reveal.core[122:154], original_draw)
        for initial, size in ((False, 3611), (True, 5597)):
            auth = Reader(key.authority(NET, "reveal-sign", reveal.core, initial=initial)).blob(32768)
            wire = replace(reveal, auth=auth).encode()
            self.assertEqual(len(wire), size)
            if not initial:
                decoded = Reveal.decode(wire)
                check_opening(decoded, entry, original_draw, original_draw, payload, commit.declared.raw, live, 18)
                with self.assertRaisesRegex(ValueError, "opening payload"):
                    check_opening(replace(decoded, salt=digest(302)), entry, original_draw, original_draw,
                                  payload, commit.declared.raw, live, 18)
                identity = PayloadIdentity.from_parts((payload[:3], memoryview(payload)[3:]))
                self.assertEqual((identity.digest, identity.length), (payload_id, len(payload)))
                check_opening(decoded, entry, original_draw, original_draw, identity, commit.declared.raw, live, 18)
                with self.assertRaisesRegex(ValueError, "opening length|opening payload"):
                    check_opening(decoded, entry, original_draw, original_draw, replace(identity, length=1),
                                  commit.declared.raw, live, 18)
                with self.assertRaisesRegex(ValueError, "changed draw"):
                    check_opening(decoded, entry, digest(202), digest(202), payload, commit.declared.raw, live, 18)
            for broken in (wire[:-1], b"\x05\x00" + wire[2:], b"\x03\x00" + wire[2:]):
                with self.assertRaises(ValueError):
                    Reveal.decode(broken)
        for bad in (linked.encode()[:-1], b"\x04\x00" + linked.encode()[2:],
                    linked.encode()[:219] + b"\2" + linked.encode()[220:]):
            with self.assertRaises(ValueError):
                Commitment.read(Reader(bad), lambda start: (edit_limits(Capacity()), 0))
        max_declared, max_authority = 8388608, 32768
        self.assertEqual(308 + max_declared + 2 * (len(varint(max_authority)) + max_authority) + 1, 8454459)

    def test_work_only_and_failure_cost_vectors(self):
        self.assertEqual(registration_fee(open_trial(100, 99), 1), 0)
        self.assertEqual([registration_fee(open_trial(101 + 18*j, 100), 1) for j in range(4)],
                         [1100, 1100, 1100, 0])
        each = registration_fee(open_trial(101, 100), 1)
        self.assertEqual((17 * each, 18 * each, 18 * registration_fee(open_trial(101, 100), 2678)),
                         (18700, 19800, 4838400))
        for k, count, burns in ((1, 133, 146300), (64, 8449, 9293900), (4096, 540673, 594740300)):
            self.assertEqual((1 + 16 * 8 * k + 4 * k, count * each), (count, burns))

    def test_realizable_full_copy_declaration(self):
        names = [name for name, ordinal in PRODUCTION.ordinals.items()
                 if name.startswith("layers.") and name.endswith("_conv1d.weight")
                 and PRODUCTION.layout[ordinal].shape == (512, 1, 4)]
        self.assertEqual(len(names), 36)
        uses = []
        for name in names[:32]:
            ordinal = PRODUCTION.ordinals[name]
            for row in range(512):
                for col in range(4):
                    region = Region(ordinal, ((row, row + 1), (0, 1), (col, col + 1)))
                    encoded = region.encode() + u64(100)
                    uses.extend((b"\0" + encoded, b"\1" + encoded))
        limits = edit_limits(Capacity())
        raw = V2 + b"\0" + u64(100) + b"\0" + seq(sorted(uses))
        reader = Reader(raw)
        declared = Declaration.read(reader, limits)
        reader.finish()
        _, charges = preflight_declaration(declared, PRODUCTION, 100, limits, lambda _: None)
        self.assertEqual((len(uses), len(raw), charges["positions"]), (131072, 5636111, 64))
        with self.assertRaisesRegex(ValueError, "declaration bytes"):
            Declaration.read(Reader(raw), replace(limits, declaration=len(raw) - 1))
