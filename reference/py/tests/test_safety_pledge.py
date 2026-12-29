from dataclasses import replace
from unittest import TestCase

from reference.py.nacre_ref import admission, ledger, rewards, trials
from reference.py.nacre_ref.authority import ChangeAuthority
from reference.py.nacre_ref.capacity import Capacity, edit_limits
from reference.py.nacre_ref.crypto import SAFETY_POLICY, TestKey
from reference.py.nacre_ref.ledger_leaf import TRAINING_PLEDGE, check_leaf
from reference.py.nacre_ref.nbe import Reader, V1, V2, Z, blob, option, seq, u8, u16, u32, u64, u128
from reference.py.nacre_ref.parameters import FOUNDING_MONEY, defaults


NET = u32(3) + u32(0)
BLOCK, RULES, DRAW, SALT = (bytes([i]) * 32 for i in range(1, 5))
START = 183
PLEDGE = FOUNDING_MONEY["AuthorPledge"]
FEE = 1100
TRAINING = (1 << 48) | (1 << 49)
PERMISSIONS = TRAINING_PLEDGE | TRAINING
TERMS = rewards.Terms(*FOUNDING_MONEY.values(), finality=24)
ADMISSION = admission.AdmissionRules(stamp_bits=0, free_bits=0, author_pledge=PLEDGE, commit_base=FEE)
TRIAL = trials.open_trial(START, START - 1, safety=True)
PAYLOAD = b"training edit"
IDENTITY = admission.PayloadIdentity.from_parts((PAYLOAD,))


def grant(key, permissions=PERMISSIONS, limit=3 * PLEDGE, expiry=TRIAL.b + 1):
    limits = [Z + u128(limit)] if limit else []
    return ChangeAuthority(3, key.public + option(None) + u64(expiry) + seq(limits)
                           + option(None) + u64(permissions) + u16(1) + seq([]))


def sign(key, purpose, record, session=None, *, selector=0, initial=None):
    signer = u8(selector) if session is None else u8(1) + u32(session)
    witness = key.witness(NET, purpose, record.core, policy=SAFETY_POLICY)
    return V1 + signer + option(initial) + seq([witness])


class SessionPledge(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.main, cls.session, cls.other = (TestKey(bytes([i]) * 32, bytes([i + 1]) * 32) for i in (1, 21, 41))
        cls.author = cls.main.account
        hidden = admission.hide_payload(NET, BLOCK, START, TRIAL.j, cls.author, SALT, IDENTITY.digest,
                                        policy=SAFETY_POLICY)
        declared = admission.Declaration.read(Reader(V2 + u8(0) + u64(START - 1) + b"\0\0"),
                                              edit_limits(Capacity()))
        cls.record = admission.Commitment(NET, BLOCK, START, TRIAL.j, RULES, Z, cls.author, cls.author,
                                         hidden, None, None, declared, FEE, 0, b"", policy=SAFETY_POLICY,
                                         deposit=PLEDGE)
        cls.master_auth = sign(cls.main, "commit-sign", cls.record)
        cls.master_risk = sign(cls.main, "safety-pledge", cls.record)
        cls.session_auth = sign(cls.session, "commit-sign", cls.record, 0)
        cls.session_risk = sign(cls.session, "safety-pledge", cls.record, 0)
        cls.signed = replace(cls.record, auth=cls.session_auth, risk_auth=cls.session_risk)

    def book(self, permissions=PERMISSIONS, limit=3 * PLEDGE, expiry=TRIAL.b + 1, *, second=False):
        book = ledger.Ledger({self.author: ledger.Account(50_000_000, self.main.rule)}, safety_terms=TERMS)
        grant(self.session, permissions, limit, expiry).apply(book, self.author, START - 2)
        if second:
            grant(self.other, TRAINING).apply(book, self.author, START - 2)
        account = book.accounts[self.author]
        book.accounts[self.author] = replace(account, balance=PLEDGE + FEE)
        return book

    def enroll(self, book, signed, *, start_book=None, height=START):
        snapshot = admission.RegistrationState.from_ledger((start_book or book).copy())
        context = admission.TrialContext(TRIAL, NET, BLOCK, RULES, Z, Capacity(), snapshot, ADMISSION, SAFETY_POLICY)
        return ledger.enroll(book, context, height, TRIAL.b, signed, preflight=lambda *_: None)

    def opening(self, entry):
        return admission.Reveal(NET, BLOCK, START, TRIAL.j, entry.commit.id, self.author, DRAW, SALT,
                                IDENTITY.digest, IDENTITY.length, 0, b"", SAFETY_POLICY)

    def open(self, book, entry, reveal):
        return admission.check_opening(reveal, entry, DRAW, DRAW, PAYLOAD, entry.commit.declared.raw,
                                       admission.RegistrationState.from_ledger(book), TRIAL.b, rules=ADMISSION)

    def test_ring_debits_and_opening(self):
        other_auth = sign(self.other, "commit-sign", self.record, 1)
        for author_auth, risk, debits in (
            (self.session_auth, self.session_risk, (PLEDGE + FEE, 0)),
            (other_auth, self.session_risk, (PLEDGE, FEE)),
            (self.session_auth, self.master_risk, (FEE, 0)),
            (self.master_auth, self.session_risk, (PLEDGE, 0)),
            (self.master_auth, self.master_risk, (0, 0)),
        ):
            with self.subTest(debits=debits):
                book = self.book(second=True)
                signed = replace(self.signed, auth=author_auth, risk_auth=risk)
                entry = self.enroll(book, signed)
                self.assertIsNotNone(entry)
                self.assertEqual(book.spendable(self.author), 0)
                self.assertEqual(book.check_pledge(signed.id, self.author, TRIAL.b, PLEDGE).principal, PLEDGE)
                for key_id, amount in enumerate(debits):
                    ring = book.sessions[self.author, key_id].ring
                    self.assertEqual(ring[START % 144], (START, amount) if amount else (0, 0))
                    self.assertEqual(sum(n for _, n in ring), amount)
                before = book.committed_root()
                reveal = self.opening(entry)
                auth = sign(self.session, "reveal-sign", reveal, 0)
                self.open(book, entry, replace(reveal, auth=auth))
                self.assertEqual(book.committed_root(), before)
                with self.assertRaises(ValueError):
                    wrong = sign(self.session, "safety-pledge", reveal, 0)
                    self.open(book, entry, replace(reveal, auth=wrong))

    def test_eligibility_at_start_registration_and_landing(self):
        signed = replace(self.signed, auth=self.master_auth)
        key = self.author, 0
        live = self.book()
        revoked = live.copy()
        ChangeAuthority(4, self.author + u32(0)).apply(revoked, self.author, START)
        stale = live.copy()
        ChangeAuthority(2, self.other.rule).apply(stale, self.author, START)
        changed_key = live.copy()
        changed_key.sessions[key] = replace(changed_key.sessions[key], public=self.other.public)
        for ended in (revoked, stale, changed_key, self.book(expiry=START)):
            self.assertIsNone(self.enroll(ended.copy(), signed, start_book=live))
            self.assertIsNone(self.enroll(live.copy(), signed, start_book=ended))
        expired_at_visit = self.book(expiry=START + 1)
        self.assertIsNone(self.enroll(expired_at_visit, signed, height=START + 1))

        book = self.book(expiry=TRIAL.b + 1)
        entry = self.enroll(book, signed)
        self.assertIsNotNone(entry)
        reveal = self.opening(entry)
        reveal = replace(reveal, auth=sign(self.main, "reveal-sign", reveal))
        self.open(book, entry, reveal)
        for end in (None, replace(book.sessions[key], epoch=1), replace(book.sessions[key], expiry=TRIAL.b),
                    replace(book.sessions[key], public=self.other.public)):
            branch = book.copy()
            if end is None:
                del branch.sessions[key]
            else:
                branch.sessions[key] = end
            with self.assertRaises(ValueError):
                self.open(branch, entry, reveal)

    def test_pledge_permission_allowance_and_signature(self):
        pledge_only = replace(self.signed, auth=self.master_auth)
        for permissions, limit, signed, accepted in (
            (TRAINING, 3 * PLEDGE, self.signed, False),
            (TRAINING, FEE, replace(self.signed, risk_auth=self.master_risk), True),
            (TRAINING_PLEDGE, PLEDGE, pledge_only, True),
            (TRAINING_PLEDGE, PLEDGE - 1, pledge_only, False),
            (TRAINING_PLEDGE, 0, pledge_only, False),
            (TRAINING_PLEDGE, PLEDGE + FEE, self.signed, False),
            (PERMISSIONS, PLEDGE + FEE, self.signed, True),
            (PERMISSIONS, PLEDGE + FEE - 1, self.signed, False),
        ):
            with self.subTest(permissions=permissions, limit=limit, accepted=accepted):
                book = self.book(permissions, limit)
                before = book.committed_root()
                entry = self.enroll(book, signed)
                self.assertEqual(entry is not None, accepted)
                if accepted:
                    reveal = self.opening(entry)
                    self.open(book, entry, replace(reveal, auth=sign(self.main, "reveal-sign", reveal)))
                else:
                    self.assertEqual(book.committed_root(), before)

        live = self.book(limit=PLEDGE + FEE)
        spent = live.copy()
        key = self.author, 0
        spent.sessions[key] = spent.sessions[key].debit(START, 1)
        self.assertIsNone(self.enroll(spent.copy(), self.signed, start_book=live, height=START + 1))
        self.assertIsNone(self.enroll(live.copy(), self.signed, start_book=spent, height=START + 1))
        delegate = blob(self.other.public)
        delegation = self.main.witness(NET, "training-delegate", self.record.domain + self.author + delegate,
                                       policy=SAFETY_POLICY)
        delegated = (V1 + u8(3) + delegate + blob(delegation) + option(self.main.rule)
                     + seq([self.other.witness(NET, "safety-pledge", self.record.core, policy=SAFETY_POLICY)]))
        for wrong in (
            self.session_auth,
            delegated,
            sign(self.session, "safety-pledge", self.record),
            sign(self.main, "safety-pledge", self.record, 0),
            sign(self.session, "safety-pledge", self.record, 1),
            sign(self.session, "safety-pledge", self.record, 0, initial=self.main.rule),
            sign(self.main, "safety-pledge", self.record, selector=2),
        ):
            self.assertIsNone(self.enroll(live.copy(), replace(pledge_only, risk_auth=wrong)))

    def test_sponsor_pays_only_the_fee_and_cannot_pledge(self):
        book = self.book(limit=PLEDGE)
        record = replace(self.record, payer=self.other.account)
        signed = replace(record, auth=sign(self.session, "commit-sign", record, 0),
                         risk_auth=sign(self.session, "safety-pledge", record, 0),
                         sponsor=sign(self.other, "commit-pay", record))
        book.accounts[self.other.account] = ledger.Account(FEE, self.other.rule)
        book.accounts[self.author] = replace(book.accounts[self.author], balance=PLEDGE)
        wrong = replace(signed, risk_auth=sign(self.other, "safety-pledge", record))
        self.assertIsNone(self.enroll(book.copy(), wrong))
        wrong = replace(signed, sponsor=sign(self.other, "commit-pay", record, 0))
        self.assertIsNone(self.enroll(book.copy(), wrong))
        short = book.copy()
        short.debit(self.author, 1)
        short.credit(self.other.account, PLEDGE)
        self.assertIsNone(self.enroll(short, signed))
        self.assertIsNotNone(self.enroll(book, signed))
        self.assertEqual(book.spendable(self.other.account), 0)
        self.assertEqual(book.sessions[self.author, 0].ring[START % 144], (START, PLEDGE))

    def test_grant_scope_commitment_capacity_and_leaf(self):
        accounts = {self.author: ledger.Account(50_000_000, self.main.rule)}
        legacy = ledger.Ledger(accounts)
        with self.assertRaisesRegex(ValueError, "session grant constraints"):
            grant(self.session, TRAINING_PLEDGE).apply(legacy, self.author, 1)
        grant(self.session, TRAINING).apply(legacy, self.author, 1)

        founding = ledger.Ledger(accounts, safety_terms=TERMS)
        founding.settings = dict(defaults())
        cap = (6, "CommitBytes")
        original = founding.settings[cap]
        founding.settings[cap] = (3600, *original[1:])
        with self.assertRaisesRegex(ValueError, "session commitment capacity"):
            grant(self.session, TRAINING_PLEDGE).apply(founding, self.author, 1)
        founding.settings[cap] = original
        with self.assertRaisesRegex(ValueError, "session scope"):
            grant(self.session, TRAINING_PLEDGE | (1 << 46)).apply(founding, self.author, 1)
        grant(self.session, TRAINING_PLEDGE).apply(founding, self.author, 1)
        [(subject, value)] = [(subject, value) for _, (space, subject), value in founding.indexed() if space == 3]
        check_leaf(3, subject, value, safety=True)
