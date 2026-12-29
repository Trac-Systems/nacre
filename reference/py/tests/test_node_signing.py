"""Signed training and transaction records under explicitly selected history."""
import unittest
from dataclasses import replace

from reference.py.nacre_ref.admission import (
    Commitment, Reveal, check_opening, enroll, hide_payload, preflight_declaration,
    priority, read_registration_list, select,
)
from reference.py.nacre_ref.capacity import edit_limits
from reference.py.nacre_ref.consensus import PROFILE_TEST_NET, Pending, Session
from reference.py.nacre_ref.crypto import TestKey, core_digest, signing_input, verify
from reference.py.nacre_ref.ledger import Account, Ledger
from reference.py.nacre_ref.model import HEAD, PRODUCTION, Region
from reference.py.nacre_ref.nbe import (
    H, Reader, V1, V2, Z, blob, list_proof, root, seq, u16, u32, u64, u128, verify_list,
)
from reference.py.nacre_ref.parameters import inventory
from reference.py.nacre_ref.transactions import (
    CompactFiling, ExamLimits, Participant, ScoreDispute, Tx, decode_signed, settle, sibling_transactions,
    witness_bundle,
)
from reference.py.tests.test_admission import TERMS, context, declaration, digest, record

NET = PROFILE_TEST_NET
HEIGHT = 101
PAYLOAD = b"isolated training payload"
PAYLOAD_ID = H("edit-payload", PAYLOAD)
SALT, DRAW = digest(81), digest(82)


def frame(records, contexts, height, rules=TERMS):
    reader = Reader(seq(records))
    result = read_registration_list(reader, contexts, height, rules=rules)
    reader.finish()
    return result


def preflight(declared, ctx):
    return preflight_declaration(declared, PRODUCTION, ctx.trial.anchor_height,
                                 edit_limits(ctx.capacity), lambda child: None)[0]


def authority(key, purpose, core):
    return Reader(key.authority(NET, purpose, core, initial=False)).blob(32768)


def sign_raw(tx, raw, actor, sponsor=None):
    """Sign supplied bytes so malformed nesting reaches the framing check."""
    return (u16(tx.policy + 1) + raw + seq([actor.witness(NET, "tx", raw)])
            + (b"\x01" + seq([sponsor.witness(NET, "tx-sponsor", raw)]) if sponsor else b"\0"))


class SigningHistory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.actor, cls.payer, cls.delegate = [TestKey(digest(i), digest(i + 100)) for i in range(1, 4)]
        cls.recipient = digest(11)

    def start(self, policy, height=HEIGHT, *, terms=TERMS):
        accounts = ((self.actor.account, Account(5000000, self.actor.rule)),
                    (self.payer.account, Account(5000000, self.payer.rule)))
        return replace(context(height, accounts, terms=terms), net=NET, policy=policy)

    def commit(self, ctx, *, author=None, payer=None, hidden=None):
        author = author or self.actor
        trial = ctx.trial
        if hidden is None:
            hidden = hide_payload(NET, ctx.anchor, trial.a, trial.j, author.account, SALT, PAYLOAD_ID,
                                  policy=ctx.policy)
        column = int(author is self.payer)
        target = Region(PRODUCTION.ordinals[HEAD], ((0, 1), (column, column + 1)))
        declared = declaration(trial.anchor_height, (target,))
        row = replace(record(ctx, author.account, hidden, declared, payer=payer.account if payer else None,
                             expected=None), policy=ctx.policy)
        return self.sign_commit(row, author, payer)

    def sign_commit(self, row, author=None, payer=None):
        return replace(row, auth=authority(author or self.actor, "commit-sign", row.core),
                       sponsor=authority(payer, "commit-pay", row.core) if payer else None)

    def reveal(self, row, **changes):
        reveal = Reveal(NET, row.anchor, row.start, row.trial, row.id, row.author,
                        DRAW, SALT, PAYLOAD_ID, len(PAYLOAD), 0, b"", row.policy)
        reveal = replace(reveal, **changes)
        return replace(reveal, auth=authority(self.actor, "reveal-sign", reveal.core))

    def enroll(self, ctx, rows, current=None, *, height=None):
        height = ctx.trial.a if height is None else height
        contexts = {ctx.trial.a: ctx}
        parsed = frame(sorted(row.encode() for row in rows), contexts, height, ctx.admission)
        self.assertEqual(len(parsed), len(rows))
        return enroll(height, parsed, contexts, current or ctx.snapshot, preflight=preflight)

    def open(self, reveal, entry, state, *, height=None):
        check_opening(reveal, entry, DRAW, DRAW, PAYLOAD, entry.commit.declared.raw, state,
                      entry.deadline if height is None else height)

    def test_master_records_and_independent_preimages(self):
        for policy in (0, 1):
            with self.subTest(policy=policy):
                ctx = self.start(policy)
                row = self.commit(ctx, payer=self.payer)
                row = self.sign_commit(replace(row, expected=digest(15), bounty=digest(16), stamp=128),
                                       payer=self.payer)
                domain = u16(6 + policy) + NET + ctx.anchor + u64(HEIGHT) + u64(0)
                hiding = domain + self.actor.account + SALT + PAYLOAD_ID
                expected = (domain + ctx.rules + ctx.pool + self.actor.account + self.payer.account
                            + H("commit-hide", hiding) + b"\x01" + digest(16) + b"\x01" + digest(15)
                            + row.declared.raw + u128(1100) + u64(128))
                self.assertEqual(expected, row.core)
                self.assertEqual(row.core_id, H("commit-core", expected))
                for signer, proof, purpose in ((self.actor, row.auth, "commit-sign"),
                                                (self.payer, row.sponsor, "commit-pay")):
                    reader = Reader(proof)
                    self.assertEqual(reader.take(5), V1 + b"\0\0\x01")
                    witness = reader.take(3374)
                    reader.finish()
                    self.assertTrue(verify(signer.public, witness, NET, purpose, expected, policy=policy))
                    self.assertEqual(core_digest(NET, purpose, expected, policy=policy), H("commit-core", expected))
                raw = expected + blob(row.auth) + b"\x01" + blob(row.sponsor)
                self.assertEqual(row.encode(), raw)
                self.assertEqual(row.id, H("commit", raw))
                self.assertEqual(frame((raw,), {HEIGHT: ctx}, HEIGHT), (row,))

                row = self.sign_commit(replace(row, bounty=None), payer=self.payer)
                result = self.enroll(ctx, (row,))
                entry, = result.registered
                self.assertEqual(result.burned, 1100)
                self.assertEqual(result.state.accounts[self.payer.account].balance, 4998900)
                self.assertEqual(result.state.accounts[self.actor.account], ctx.snapshot.accounts[self.actor.account])
                seed = digest(14)
                ordering = u16(6 + policy) + NET + ctx.anchor + u64(0) + seed + row.core_id
                self.assertEqual(priority(entry, seed), (HEIGHT, H("registration-order", ordering), row.core_id))
                reveal = self.reveal(row)
                opening = (domain + row.id + self.actor.account + DRAW + SALT + PAYLOAD_ID
                           + u64(len(PAYLOAD)) + u32(0))
                self.assertEqual(reveal.core, opening)
                self.assertEqual(len(opening), 230)
                self.assertEqual(opening[122:154], DRAW)
                self.assertEqual(reveal.id, H("reveal", opening + blob(reveal.auth)))
                self.assertEqual(core_digest(NET, "reveal-sign", opening, policy=policy), H("reveal-core", opening))
                self.assertEqual(Reveal.decode(reveal.encode(), policy=policy), reveal)
                for delta in (-1, 0, 1):
                    signed = self.reveal(row, length=len(PAYLOAD) + delta)
                    if delta:
                        with self.assertRaisesRegex(ValueError, "opening payload"):
                            self.open(signed, entry, result.state)
                        with self.assertRaisesRegex(ValueError, "opening height"):
                            self.open(reveal, entry, result.state, height=entry.deadline + delta)
                    else:
                        self.open(signed, entry, result.state, height=entry.deadline)
                self.assertEqual(result.state.accounts[self.payer.account].balance, 4998900)

    def test_stale_sponsor_and_bad_hide(self):
        ctx = self.start(1)
        row = self.commit(ctx, payer=self.payer)
        expected = self.enroll(ctx, (row,))
        entry, = expected.registered
        stale = dict(ctx.snapshot.accounts)
        stale[self.payer.account] = replace(stale[self.payer.account], auth=self.delegate.rule)
        current = replace(ctx.snapshot, accounts=stale)
        rejected = self.enroll(ctx, (row,), current, height=HEIGHT + 1)
        self.assertEqual(rejected.skipped, ((row.id, "Ed25519 signature"),))
        self.assertEqual((rejected.registered, rejected.burned, rejected.state), ((), 0, current))
        reveal = self.reveal(row)
        with self.assertRaisesRegex(ValueError, "Ed25519 signature"):
            self.open(reveal, entry, current)
        wrong = self.commit(ctx, hidden=hide_payload(NET, ctx.anchor, HEIGHT, 0,
                                                     self.actor.account, SALT, PAYLOAD_ID))
        wrong_result = self.enroll(ctx, (wrong,))
        wrong_entry, = wrong_result.registered
        with self.assertRaisesRegex(ValueError, "opening payload"):
            self.open(self.reveal(wrong), wrong_entry, wrong_result.state)
        for changes, stage in ((dict(draw=digest(81)), "changed draw"),
                               (dict(commit=wrong.id), "opening commitment"), (dict(policy=0), "opening policy"),
                               (dict(salt=digest(80)), "opening payload"), (dict(salt=digest(82)), "opening payload")):
            with self.assertRaisesRegex(ValueError, stage):
                self.open(self.reveal(row, **changes), entry, expected.state)
        self.assertEqual(self.enroll(ctx, (row,)), expected)
        self.open(reveal, entry, expected.state)

    def test_signed_landing_binds_the_frozen_draw(self):
        from reference.py.nacre_ref.catalog import Exams, synthetic_tokens
        from reference.py.nacre_ref.outcome import FrozenPlan, Plan
        from reference.py.nacre_ref.trials import DrawTerms, FrozenOutcomeTrial
        from reference.py.tests.test_node_pool_draw import CatalogAndDraw, delay, draw_bytes

        CatalogAndDraw.setUpClass()
        catalog = CatalogAndDraw.base
        ctx = replace(self.start(1), pool=catalog.id)
        row = self.commit(ctx)
        result = self.enroll(ctx, (row,))
        entry, = result.registered
        trial = ctx.trial
        plan = Plan(1, (0,) * len(catalog.registry.families))
        frozen = FrozenOutcomeTrial(ctx, catalog, FrozenPlan(catalog.registry, plan), segments=2, steps=3)
        exams = Exams(catalog, synthetic_tokens)
        exams.begin(trial.a, trial)
        view = exams.view(trial)
        block = digest(601)
        ends, seed = delay(NET, trial.s, block)
        wire, _ = draw_bytes(seed, view.id, view.entries, plan)
        claim = DrawTerms(ctx.anchor, trial.a, trial.j, trial.s, block, seed, view.id, H("exam-items", wire))
        registration_root = root([row.id])
        reveal = self.reveal(row, draw=claim.draw)
        parsed = Reveal.decode(reveal.encode(), policy=ctx.policy)
        actual = frozen.landing(trial.b, block, exams, ends, claim, (parsed,), registration_root, slots=1)
        self.assertEqual(actual.wire, wire)
        check_opening(parsed, entry, claim.draw, actual.id, PAYLOAD, row.declared.raw, result.state, trial.b)
        old = self.reveal(row, draw=claim.draw, policy=0)
        with self.assertRaisesRegex(ValueError, "opening policy"):
            frozen.landing(trial.b, block, exams, ends, claim, (old,), registration_root, slots=1)
        with self.assertRaisesRegex(ValueError, "opening policy"):
            replace(frozen, context=replace(ctx, policy=0)).landing(
                trial.b, block, exams, ends, claim, (old,), registration_root, slots=1)
        with self.assertRaisesRegex(Pending, "missing draw history"):
            frozen.landing(trial.b, None, exams, ends, claim, (parsed,), registration_root, slots=1)

    def test_historical_versions_and_lexicographic_order(self):
        old, active = self.start(0), self.start(1, HEIGHT + 1)
        a = self.commit(old)
        b = self.commit(active, author=self.payer)
        starts = {old.trial.a: old, active.trial.a: active}
        at = HEIGHT + 1
        self.assertEqual(frame((a.encode(), b.encode()), starts, at), (a, b))
        result = enroll(at, (a, b), starts, active.snapshot, preflight=preflight)
        self.assertEqual((tuple(e.commit for e in result.registered), result.burned), ((a, b), 2200))
        for malformed in ((b.encode(), a.encode()), (a.encode(), a.encode())):
            with self.assertRaisesRegex(ValueError, "registration order"):
                frame(malformed, starts, at)
        for ctx, row, signer in ((old, a, self.actor), (active, b, self.payer)):
            policy = ctx.policy
            reveal = self.reveal(row)
            for version in (5 + policy, 6 + policy, 7 + policy):
                raw = u16(version) + row.core[2:]
                wire = raw + blob(authority(signer, "commit-sign", raw)) + b"\0"
                raw_reveal = u16(version) + reveal.core[2:]
                wire_reveal = raw_reveal + blob(authority(signer, "reveal-sign", raw_reveal))
                if version == 6 + policy:
                    self.assertEqual(frame((wire,), starts, at), (row,))
                    self.assertEqual(Reveal.decode(wire_reveal, policy=policy).core, reveal.core)
                else:
                    with self.assertRaisesRegex(ValueError, "version"):
                        frame((wire,), starts, at)
                    with self.assertRaisesRegex(ValueError, "version"):
                        Reveal.decode(wire_reveal, policy=policy)
        active = self.start(1)
        rows = (self.commit(active), self.commit(active, author=self.payer))
        entries = self.enroll(active, rows).registered
        seed = digest(82)
        ranked = sorted(entries, key=lambda e: priority(e, seed))
        ids = tuple(e.commit.id for e in ranked)
        self.assertEqual(select(entries, ids, seed, root(ids), active, 2, Z,
                                live=active.capacity, last_structure=0), tuple(ranked))
        reversed_ids = ids[::-1]
        with self.assertRaisesRegex(ValueError, "registration subsequence"):
            select(entries, reversed_ids, seed, root(reversed_ids), active, 2, Z,
                   live=active.capacity, last_structure=0)

        row = rows[0]
        low, high = (self.sign_commit(replace(row, stamp=stamp)) for stamp in (255, 256))
        with self.assertRaisesRegex(ValueError, "registration order"):
            frame((low.encode(), high.encode()), {HEIGHT: active}, HEIGHT)
        accepted = self.enroll(active, (low, high))
        self.assertEqual(tuple(entry.commit for entry in accepted.registered), (high,))
        self.assertEqual((accepted.skipped, accepted.burned), (((low.id, "live turn"),), 1100))

    def test_stamp_high_bits(self):
        ctx = self.start(1, terms=replace(TERMS, stamp_bits=8))
        template = self.commit(ctx)
        outcomes = {}
        for stamp in range(4096):
            row = replace(template, stamp=stamp)
            hashed = H("commit-stamp", row.core)
            leading = 256 - int.from_bytes(hashed, "big").bit_length()
            if leading in (7, 8, 9):
                outcomes.setdefault(leading, row)
            if hashed[-1] == 0 and hashed[0] != 0:
                outcomes.setdefault("low-byte-only", row)
            if len(outcomes) == 4:
                break
        self.assertEqual(set(outcomes), {7, 8, 9, "low-byte-only"})
        for bits, row in outcomes.items():
            signed = self.sign_commit(row)
            result = self.enroll(ctx, (signed,))
            if bits in (8, 9):
                self.assertEqual((len(result.registered), result.burned), (1, 1100))
            else:
                self.assertEqual(result.skipped, ((signed.id, "registration stamp"),))
                self.assertEqual(result.state, ctx.snapshot)

    def test_session_and_delegation(self):
        def session_authority(purpose, core):
            return V1 + b"\x01" + u32(7) + b"\0" + seq([self.delegate.witness(NET, purpose, core)])

        ctx = self.start(1)
        scope = Session(self.delegate.public, 0, 119, (1 << 48) | (1 << 49), 1100)
        session_id = (self.actor.account, 7)
        accounts = dict(ctx.snapshot.accounts)
        accounts[self.actor.account] = replace(accounts[self.actor.account], next_session=8, session_count=1)
        state = replace(ctx.snapshot, accounts=accounts, sessions={session_id: scope})
        ctx = replace(ctx, snapshot=state)
        row = self.commit(ctx)
        row = replace(row, auth=session_authority("commit-sign", row.core))
        result = self.enroll(ctx, (row,))
        entry, = result.registered
        self.assertEqual(result.state.sessions[session_id].ring[HEIGHT % 144], (HEIGHT, 1100))
        reveal = self.reveal(row)
        reveal = replace(reveal, auth=session_authority("reveal-sign", reveal.core))
        for expiry in range(entry.deadline - 1, entry.deadline + 2):
            sessions = {session_id: replace(result.state.sessions[session_id], expiry=expiry)}
            current = replace(result.state, sessions=sessions)
            if expiry > entry.deadline:
                self.open(reveal, entry, current)
            else:
                with self.assertRaisesRegex(ValueError, "session scope"):
                    self.open(reveal, entry, current)
        self.open(Reveal.decode(reveal.encode(), policy=1), entry, result.state)

        ctx = self.start(1, 1)
        ctx = replace(ctx, snapshot=replace(ctx.snapshot, accounts={}))
        row = self.commit(ctx)
        key = blob(self.delegate.public)
        grant_core = u16(7) + NET + ctx.anchor + u64(1) + u64(0) + self.actor.account + key
        purpose = "training-delegate"
        signature = self.actor.witness(NET, purpose, grant_core)
        self.assertEqual(core_digest(NET, purpose, grant_core, policy=1), H("training-delegation", grant_core))
        prefix = V1 + b"\x03" + key + blob(signature) + b"\x01" + self.actor.rule
        signed = replace(row, auth=prefix + seq([self.delegate.witness(NET, "commit-sign", row.core)]))
        result = self.enroll(ctx, (signed,))
        entry, = result.registered
        self.assertEqual((entry.commit, result.burned), (signed, 0))
        reveal = self.reveal(signed)
        proof = seq([self.delegate.witness(NET, "reveal-sign", reveal.core)])
        opened = replace(reveal, auth=prefix + proof)
        self.open(Reveal.decode(opened.encode(), policy=1), entry, result.state)
        stale = self.actor.witness(NET, purpose, u16(6) + grant_core[2:])
        bad = replace(opened, auth=V1 + b"\x03" + key + blob(stale) + b"\x01" + self.actor.rule + proof)
        with self.assertRaisesRegex(ValueError, "Ed25519 signature"):
            self.open(bad, entry, result.state)
        self.open(opened, entry, result.state)

    def test_training_byte_limits_and_unsigned_widths(self):
        ctx = self.start(1)
        row = self.commit(ctx)
        reveal = self.reveal(row)
        for field, measured in (("commit_bytes", len(row.encode())),
                                ("registration_bytes", len(row.encode()) + 1),
                                ("authority_bytes", len(row.auth))):
            for cap in range(measured - 1, measured + 2):
                terms = replace(TERMS, **{field: cap})
                start = replace(ctx, admission=terms)
                with self.subTest(field=field, cap=cap):
                    if cap < measured:
                        with self.assertRaises(ValueError):
                            frame((row.encode(),), {HEIGHT: start}, HEIGHT, terms)
                    else:
                        self.assertEqual(frame((row.encode(),), {HEIGHT: start}, HEIGHT, terms), (row,))
        measured = len(reveal.encode())
        for cap in range(measured - 1, measured + 2):
            if cap < measured:
                with self.assertRaises(ValueError):
                    Reveal.decode(reveal.encode(), replace(TERMS, reveal_bytes=cap), policy=1)
            else:
                self.assertEqual(Reveal.decode(reveal.encode(), replace(TERMS, reveal_bytes=cap), policy=1), reveal)
        for field, width, sample in (("stamp", 64, row), ("fee", 128, row), ("start", 64, row),
                                     ("trial", 64, reveal), ("length", 64, reveal), ("signals", 32, reveal)):
            max_value = (1 << width) - 1
            for value in (-1, 0, 1, max_value-1, max_value, max_value+1):
                altered = replace(sample, **{field: value})
                if not 0 <= value <= max_value:
                    with self.assertRaisesRegex(ValueError, "integer range"):
                        altered.encode()
                elif isinstance(sample, Commitment):
                    reader = Reader(altered.encode())
                    self.assertEqual(Commitment.read(reader, lambda _: (edit_limits(ctx.capacity), 0), policy=1), altered)
                    reader.finish()
                else:
                    self.assertEqual(Reveal.decode(altered.encode(), policy=1), altered)
        for raw in (reveal.encode()[:-1], reveal.encode() + b"\0"):
            with self.assertRaises(ValueError):
                Reveal.decode(raw, policy=1)
        for invalid in (-1, 2):
            with self.assertRaisesRegex(ValueError, "signing policy"):
                self.start(invalid)

    def test_registration_count_window_and_fee_boundaries(self):
        ctx = self.start(1)
        row = self.commit(ctx)
        rows = [self.sign_commit(replace(row, stamp=stamp)) for stamp in range(5)]
        for count in (0, 1, 3, 4, 5):
            wire = tuple(item.encode() for item in rows[:count])
            if count > 4:
                with self.assertRaisesRegex(ValueError, "length"):
                    frame(wire, {HEIGHT: ctx}, HEIGHT)
            else:
                self.assertEqual(frame(wire, {HEIGHT: ctx}, HEIGHT), tuple(rows[:count]))
        for height in (HEIGHT - 1, HEIGHT, HEIGHT + 1, HEIGHT + 2):
            if HEIGHT <= height <= HEIGHT + 1:
                self.assertEqual(frame((row.encode(),), {HEIGHT: ctx}, height), (row,))
            else:
                with self.assertRaisesRegex(ValueError, "length"):
                    frame((row.encode(),), {HEIGHT: ctx}, height)
        for fee in (1099, 1100, 1101):
            signed = self.sign_commit(replace(row, fee=fee))
            result = self.enroll(ctx, (signed,))
            if fee == 1100:
                self.assertEqual((len(result.registered), result.burned), (1, fee))
            else:
                self.assertEqual(result.skipped, ((signed.id, "registration fee"),))
                self.assertEqual(result.state, ctx.snapshot)

    def ledger(self, policy=1):
        book = Ledger({self.actor.account: Account(5000000, self.actor.rule),
                       self.payer.account: Account(5000000, self.payer.rule),
                       self.recipient: Account(0)})
        book.settings = inventory(active=bool(policy))
        return book

    def payment(self, policy, nonce=0):
        return Tx(NET, Participant(self.actor.account, nonce=nonce), ((self.recipient, 7),),
                  500000, 3, HEIGHT + 20, sponsor=Participant(self.payer.account, nonce=nonce), policy=policy)

    def test_settlement_uses_installed_policy(self):
        tx = self.payment(1)
        signed = tx.signed(self.actor, self.payer)
        book = self.ledger()
        self.assertEqual(settle(book, [signed], NET, HEIGHT)[1],
                         settle(book, [signed], NET, HEIGHT, policy=1)[1])
        prepared = self.ledger(0)
        with self.assertRaisesRegex(ValueError, "version"):
            settle(prepared, [signed], NET, HEIGHT)
        with self.assertRaisesRegex(ValueError, "installed settings"):
            settle(prepared, [signed], NET, HEIGHT, policy=1)
        for net_id in (1, 2, 3):
            net = u32(net_id) + u32(0)
            wire = replace(tx, net=net).signed(self.actor, self.payer)
            for policy in (None, 0, 1):
                with self.subTest(net_id=net_id, policy=policy):
                    with self.assertRaisesRegex(ValueError, "isolated test network"):
                        settle(book, [wire], net, HEIGHT, policy=policy)
                    if policy is not None:
                        with self.assertRaisesRegex(ValueError, "isolated test network"):
                            settle(prepared, [wire], net, HEIGHT, policy=policy)

    def test_transactions_and_receipts_on_mixed_history(self):
        parent = self.ledger()
        for nonce, policy in enumerate((0, 1, 1)):
            parent.settings = inventory(active=bool(policy))
            version = u16(policy + 1)
            tx = self.payment(policy, nonce)
            expected = (version + NET + self.actor.account + u16(0) + u64(nonce) + b"\0\0"
                        + u128(1) + u128(3) + u64(500000) + u64(HEIGHT + 20)
                        + b"\x01" + self.payer.account + u16(0) + u64(nonce) + b"\0"
                        + b"\x01\0" + self.recipient + Z + u128(7) + b"\0")
            signed = tx.signed(self.actor, self.payer)
            self.assertEqual(tx.encode(), expected)
            self.assertTrue(signed.startswith(version + expected))
            decoded, actor, payer, bundle = decode_signed(signed, ExamLimits(policy=policy))
            self.assertEqual((decoded, bundle), (tx, witness_bundle(signed, ExamLimits(policy=policy))))
            self.assertEqual(bundle, V1 + seq(actor) + b"\x01" + seq(payer))
            txid = H("tx", expected)
            witness_id = H("tx-witness", bundle)
            for signer, proof, purpose in ((self.actor, actor, "tx"), (self.payer, payer, "tx-sponsor")):
                self.assertTrue(verify(signer.public, proof[0], NET, purpose, expected, policy=policy))
                preimage, domain = signing_input(NET, purpose, expected, policy=policy)
                self.assertEqual(preimage, b"NACRE\x01" + NET + blob(purpose.encode()) + txid)
                self.assertEqual(domain, b"nacre/v1/" + purpose.encode())
            height = HEIGHT + nonce
            after, summary = settle(parent, [signed], NET, height, policy=policy)
            billed = 2000 + 16 * len(signed) + sum(64 * (32 + len(after.accounts[k].encode()))
                                                 for k in (self.actor.account, self.recipient))
            receipt = V1 + txid + b"\0\0" + u64(billed) + u128(billed) + u128(3) + b"\0"
            self.assertEqual(summary["receipts"], [receipt])
            roots = root([txid]), root([witness_id]), root([receipt])
            self.assertEqual(summary["roots"], roots)
            self.assertEqual(sibling_transactions([signed], NET, height, policy=policy), (*roots[:2], 3))
            self.assertEqual(after.accounts[self.recipient].balance, 7 * (nonce + 1))
            self.assertEqual(parent.accounts[self.recipient].balance, 7 * nonce)
            self.assertEqual(after.accounts[self.payer.account].balance,
                             parent.accounts[self.payer.account].balance - billed - 3)
            for offset in (0, 2):
                for wire_version in (policy, policy + 1, policy + 2):
                    if offset == 2:
                        bad = sign_raw(tx, u16(wire_version) + expected[2:], self.actor, self.payer)
                    else:
                        bad = u16(wire_version) + signed[2:]
                    if wire_version == policy + 1:
                        self.assertEqual(bad, signed)
                    else:
                        with self.assertRaisesRegex(ValueError, "version"):
                            settle(parent, [bad], NET, height, policy=policy)
            self.assertEqual(settle(parent, [signed], NET, height, policy=policy)[1], summary)
            parent = after

    def test_transaction_sponsor_wrong_purpose_and_stale_rule(self):
        tx = self.payment(1)
        signed = tx.signed(self.actor, self.payer)
        book = self.ledger()
        expected = settle(book, [signed], NET, HEIGHT, policy=1)[1]
        raw = tx.encode()
        actor = seq([self.actor.witness(NET, "tx", raw)])
        payer = seq([self.payer.witness(NET, "tx", raw)])
        role_mismatch = V2 + raw + actor + b"\x01" + payer
        for rejected in (role_mismatch, tx.signed(self.actor, self.delegate)):
            leaves = book.leaves
            with self.assertRaisesRegex(ValueError, "Ed25519 signature"):
                settle(book, [rejected], NET, HEIGHT, policy=1)
            self.assertEqual(book.leaves, leaves)
        stale = book.copy()
        stale.accounts[self.payer.account] = replace(stale.accounts[self.payer.account], auth=self.delegate.rule)
        leaves = stale.leaves
        with self.assertRaisesRegex(ValueError, "Ed25519 signature"):
            settle(stale, [signed], NET, HEIGHT, policy=1)
        self.assertEqual(stale.leaves, leaves)
        self.assertEqual(settle(book, [signed], NET, HEIGHT, policy=1)[1], expected)

    def test_initial_master_and_session_transaction(self):
        tx = self.payment(1)
        sender = replace(tx.sender, initial=self.actor.rule)
        sponsor = replace(tx.sponsor, initial=self.payer.rule)
        initial = replace(tx, sender=sender, sponsor=sponsor)
        wire = initial.signed(self.actor, self.payer)
        book = self.ledger()
        for owner in (sender, sponsor):
            book.accounts[owner.account] = replace(book.accounts[owner.account], auth=None, balance=10000000)
        decoded = decode_signed(wire, ExamLimits(policy=1))[0]
        self.assertEqual(decoded, initial)
        after, summary = settle(book, [wire], NET, HEIGHT, policy=1)
        self.assertEqual(summary["bills"][0]["status"], 0)
        for owner in (sender, sponsor):
            self.assertEqual(after.accounts[owner.account].auth, owner.initial)
            self.assertIsNone(book.accounts[owner.account].auth)

        actor = self.actor.account
        _, key_id = after.install_session(actor, Session(self.delegate.public, 0, HEIGHT + 3, 1, 100), HEIGHT)
        follow = self.payment(1, nonce=1)
        follow = replace(follow, sender=replace(follow.sender, session=key_id))
        signed = follow.signed(self.delegate, self.payer)
        latest, receipt = settle(after, [signed], NET, HEIGHT + 1, policy=1)
        self.assertEqual(receipt["bills"][0]["status"], 0)
        self.assertEqual(latest.accounts[actor].lanes[0], 2)
        with self.assertRaisesRegex(ValueError, "Ed25519 signature"):
            settle(after, [follow.signed(self.actor, self.payer)], NET, HEIGHT + 1, policy=1)

    def test_transaction_count_size_and_inclusion_boundaries(self):
        tx = replace(self.payment(1), sponsor=None, tip=0)
        raw = tx.encode()
        action, prefix = raw[-82:-1], raw[:-83]
        self.assertEqual(raw, prefix + b"\x01" + action + b"\0")
        for count in (0, 1, 2, 63, 64, 65):
            wire = sign_raw(tx, prefix + seq([action] * count) + b"\0", self.actor)
            if 1 <= count <= 64:
                self.assertEqual(len(decode_signed(wire, ExamLimits(policy=1))[0].actions), count)
            else:
                with self.assertRaisesRegex(ValueError, "sole action|length"):
                    decode_signed(wire, ExamLimits(policy=1))
        for length in (0, 1, 127, 128, 129, 255, 256, 257):
            memo = b"x" * length
            wire = sign_raw(tx, raw[:-1] + blob(memo), self.actor)
            if length <= 256:
                self.assertEqual(decode_signed(wire, ExamLimits(policy=1))[0].memo, memo)
            else:
                with self.assertRaisesRegex(ValueError, "length"):
                    decode_signed(wire, ExamLimits(policy=1))
        settings = inventory(active=True)
        signed = tx.signed(self.actor)
        for cap in range(len(signed)-1, len(signed)+2):
            row = (cap, cap, cap, "bytes")
            limits = ExamLimits(settings=settings | {(8, "SignedTxBytes"): row}, policy=1)
            if cap < len(signed):
                with self.assertRaises(ValueError):
                    decode_signed(signed, limits)
            else:
                self.assertEqual(decode_signed(signed, limits)[0], tx)
        book = self.ledger()
        book.accounts[self.actor.account] = replace(book.accounts[self.actor.account], balance=10000000)
        leaves = book.leaves
        for bad_policy in (-1, 2):
            with self.assertRaisesRegex(ValueError, "signing policy"):
                settle(book, [], NET, HEIGHT, policy=bad_policy)
        intrinsic = 1000 + 16 * len(signed)
        for units in (intrinsic-1, intrinsic, intrinsic+1, 7999999, 8000000, 8000001):
            wire = replace(tx, limit=units).signed(self.actor)
            if intrinsic <= units <= 8000000:
                _, result = settle(book, [wire], NET, HEIGHT, policy=1)
                self.assertEqual(result["bills"][0]["intrinsic"], intrinsic)
            else:
                with self.assertRaises(ValueError):
                    settle(book, [wire], NET, HEIGHT, policy=1)
        for lane in (14, 15, 16):
            wire = replace(tx, sender=replace(tx.sender, lane=lane)).signed(self.actor)
            if lane < 16:
                after, _ = settle(book, [wire], NET, HEIGHT, policy=1)
                self.assertEqual(after.accounts[self.actor.account].lanes[lane], 1)
            else:
                with self.assertRaises(ValueError):
                    settle(book, [wire], NET, HEIGHT, policy=1)
        for nonce in (0, 1, 2, (1 << 64)-2, (1 << 64)-1):
            same_state = book.copy()
            next_nonce = (1 << 64)-2 if nonce >= (1 << 64)-2 else 1
            same_state.accounts[self.actor.account] = replace(
                same_state.accounts[self.actor.account], lanes=(next_nonce,) + (0,) * 15)
            wire = replace(tx, sender=replace(tx.sender, nonce=nonce)).signed(self.actor)
            if nonce == next_nonce:
                after, _ = settle(same_state, [wire], NET, HEIGHT, policy=1)
                self.assertEqual(after.accounts[self.actor.account].lanes[0], nonce + 1)
            else:
                with self.assertRaisesRegex(ValueError, "nonce"):
                    settle(same_state, [wire], NET, HEIGHT, policy=1)
        self.assertEqual(book.leaves, leaves)

    def test_score_attestation_signing_domain(self):
        for policy in (0, 1):
            core = u16(6 + policy) + NET + bytes(564) + digest(99)
            self.assertEqual(len(core), 606)
            witness = self.delegate.witness(NET, "score-attest", core)
            self.assertEqual(core_digest(NET, "score-attest", core, policy=policy), H("score-core", core))
            self.assertTrue(verify(self.delegate.public, witness, NET, "score-attest", core, policy=policy))
            with self.assertRaisesRegex(ValueError, "version"):
                verify(self.delegate.public, witness, NET, "score-attest", core, policy=1-policy)
            with self.assertRaisesRegex(ValueError, "domain"):
                verify(self.delegate.public, witness, NET[:4] + u32(16), "score-attest", core, policy=policy)
            rebound = u16(7-policy) + core[2:]
            with self.assertRaisesRegex(ValueError, "Ed25519 signature"):
                verify(self.delegate.public, witness, NET, "score-attest", rebound, policy=1-policy)

    def test_compact_filing_versions_routes_and_path_bounds(self):
        items = (digest(23), digest(24), digest(25))
        path = list_proof(items, 1)
        filing = CompactFiling(digest(22), items[1], path)
        tx = replace(self.payment(1), transfers=(filing,), sponsor=None, tip=0, until=HEIGHT)
        valid = tx.signed(self.actor)
        book = self.ledger()
        parsed, = decode_signed(valid, ExamLimits(policy=1))[0].actions
        self.assertEqual(parsed, filing)
        self.assertEqual(filing.encode(), b"\x37" + V1 + digest(22) + items[1] + path)
        self.assertTrue(verify_list(parsed.path, parsed.result, root(items), 1, 3, 3))
        with self.assertRaisesRegex(ValueError, "version"):
            decode_signed(valid)
        leaves = book.leaves
        with self.assertRaisesRegex(Pending, "missing-data"):
            settle(book, [valid], NET, HEIGHT, policy=1)
        sponsored = replace(tx, sponsor=self.payment(1).sponsor)
        looked_up = []

        def lookup(proof):
            looked_up.append(proof)
            raise Pending("missing-data")

        with self.assertRaisesRegex(Pending, "missing-data"):
            settle(book, [sponsored.signed(self.actor, self.payer)], NET, HEIGHT, lookup=lookup)
        self.assertEqual(looked_up, [filing.encode()[1:]])
        with self.assertRaisesRegex(ValueError, "Ed25519 signature"):
            settle(book, [sponsored.signed(self.actor, self.delegate)], NET, HEIGHT, lookup=lookup)
        self.assertEqual(looked_up, [filing.encode()[1:]])
        self.assertEqual(book.leaves, leaves)
        for height in range(HEIGHT-1, HEIGHT+2):
            if height == HEIGHT:
                self.assertEqual(sibling_transactions([valid], NET, height, policy=1)[0], root([tx.id]))
            else:
                with self.assertRaisesRegex(ValueError, "filing route|transaction domain or height"):
                    sibling_transactions([valid], NET, height, policy=1)
        for bad, stage in ((replace(tx, tip=1), "filing route"),
                           (replace(tx, sender=replace(tx.sender, session=7)), "native action requires Master"),
                           (replace(tx, sender=replace(tx.sender, recovery=True)), "recovery role")):
            with self.assertRaisesRegex(ValueError, stage):
                settle(book, [bad.signed(self.actor)], NET, HEIGHT, policy=1)
        first = replace(self.payment(1), sponsor=None).signed(self.actor)
        with self.assertRaisesRegex(ValueError, "filing route"):
            settle(book, [first, valid], NET, HEIGHT, policy=1)

        raw, compact = tx.encode(), filing.encode()
        offset = len(raw) - len(compact) - 1
        prefix, suffix = raw[:offset], raw[offset + len(compact):]
        with self.assertRaisesRegex(ValueError, "sole action"):
            actions = b"\x02" + compact + b"\0" + self.recipient + Z + u128(1)
            decode_signed(sign_raw(tx, prefix[:-1] + actions + suffix, self.actor), ExamLimits(policy=1))
        legacy = b"\x37" + V2 + digest(22) + bytes(33) + path
        old = replace(tx, policy=0, transfers=(ScoreDispute(legacy[1:]),))
        self.assertEqual(decode_signed(old.signed(self.actor))[0], old)
        with self.assertRaisesRegex(ValueError, "version"):
            decode_signed(sign_raw(tx, prefix + legacy + suffix, self.actor), ExamLimits(policy=1))
        with self.assertRaisesRegex(ValueError, "version"):
            decode_signed(sign_raw(old, V1 + prefix[2:] + compact + suffix, self.actor))
        for nested_offset in (1, 67):
            for version in (0, 1, 2):
                action = compact[:nested_offset] + u16(version) + compact[nested_offset + 2:]
                wire = sign_raw(tx, prefix + action + suffix, self.actor)
                if version == 1:
                    self.assertEqual(wire, valid)
                else:
                    with self.assertRaisesRegex(ValueError, "version"):
                        decode_signed(wire, ExamLimits(policy=1))
        for count in (0, 1, 63, 64, 65):
            # Target-dependent depth is evaluated at dispatch, where R is available.
            raw_path = V1 + u64(0) + u64(1 << 63) + seq([digest(26)] * count)
            action = compact[:67] + raw_path
            wire = sign_raw(tx, prefix + action + suffix, self.actor)
            if count <= 64:
                self.assertEqual(len(action) - 1, 85 + 32 * count)
                self.assertEqual(decode_signed(wire, ExamLimits(policy=1))[0].actions[0].path, raw_path)
            else:
                with self.assertRaisesRegex(ValueError, "length"):
                    decode_signed(wire, ExamLimits(policy=1))
        for action in (compact[:85] + b"\x82\x00" + compact[86:], compact[:-1]):
            with self.assertRaises(ValueError):
                decode_signed(sign_raw(tx, prefix + action + suffix, self.actor), ExamLimits(policy=1))
        max_path = V1 + u64(0) + u64((1 << 64)-1) + seq([digest(26)] * 64)
        largest = replace(filing, path=max_path).encode()[1:]
        for size in (2132, 2133, 2134):
            framed = Reader((largest + b"\0")[:size])
            if size == 2133:
                self.assertEqual(CompactFiling.read(framed).path, max_path)
                framed.finish()
            else:
                with self.assertRaises(ValueError):
                    CompactFiling.read(framed)
                    framed.finish()
        self.assertEqual(book.leaves, leaves)
        self.assertEqual(decode_signed(valid, ExamLimits(policy=1))[0], tx)
