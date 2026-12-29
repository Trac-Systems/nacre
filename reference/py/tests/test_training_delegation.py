"""Work-only training delegation under the record version of its trial.

09 `training-delegate` binds (v, Net, anchor, start, trial, author, delegate:Key).
Policy 0 and 1 trials use the training version 6 or 7, and 16 Blocks and
signatures substitutes 8:u16 on a founding network. The checked rules select
the version, so a grant over any other version's tuple never verifies.
"""
from dataclasses import replace
from pathlib import Path
from unittest import TestCase

from reference.py.nacre_ref import admission, ledger, rewards, trials
from reference.py.nacre_ref.capacity import Capacity, edit_limits
from reference.py.nacre_ref.crypto import SAFETY_POLICY, TestKey, core_digest, signing_input, verify
from reference.py.nacre_ref.nbe import H, MAX_U64, NONE, Reader, V1, V2, Z, blob, option, seq, u8, u16, u32, u64

ROOT = Path(__file__).resolve().parents[3]
CRYPTO = ROOT / "crates" / "nacre-crypto" / "tests" / "fixtures"
AUTHORITY = ROOT / "crates" / "nacre-ledger" / "tests" / "fixtures" / "authority"
DOMAIN = u32(1) + u32(0)
NET = u32(3) + u32(0)
BLOCK, RULES, DRAW = (bytes([x]) * 32 for x in (2, 4, 5))
SALT = bytes(range(128, 160))
PLEDGE = 4000000
TERMS = rewards.Terms(100, 2500, 1000000, 2000000, PLEDGE, 1000000, finality=24)
OTHER = {1: SAFETY_POLICY, SAFETY_POLICY: 1}


def fixture(directory, name):
    return (directory / (name + ".bin")).read_bytes()


def grant_core(net, anchor, start, trial, author, delegate, policy):
    # The policy's record version leads exactly the version 6 field order.
    return admission._domain(net, anchor, start, trial, policy) + author + blob(delegate)


class SharedVectors(TestCase):
    """The bytes the Rust crypto and ledger tests read back."""

    def test_founding_tuple_and_signing_message(self):
        earlier = fixture(CRYPTO, "training-delegation-core")
        core = fixture(CRYPTO, "training-delegation-core-8")
        self.assertEqual((core[:2], core[2:]), (u16(8), earlier[2:]))
        anchor, start, trial = core[10:42], int.from_bytes(core[42:50], "little"), int.from_bytes(core[50:58], "little")
        delegate = Reader(core[90:]).blob(MAX_U64)
        self.assertEqual(grant_core(DOMAIN, anchor, start, trial, core[58:90], delegate, SAFETY_POLICY), core)
        self.assertEqual(signing_input(DOMAIN, "training-delegate", core, policy=SAFETY_POLICY)[0],
                         fixture(CRYPTO, "training-delegation-message-8"))
        self.assertEqual(core_digest(DOMAIN, "training-delegate", core, policy=SAFETY_POLICY),
                         H("training-delegation", core))
        for policy in (0, 1):
            with self.assertRaises(ValueError):
                signing_input(DOMAIN, "training-delegate", core, policy=policy)
        self.assertNotEqual(signing_input(DOMAIN, "training-delegate", earlier)[0],
                            fixture(CRYPTO, "training-delegation-message-8"))

    def test_python_signed_delegations_of_each_later_version(self):
        primary, author = fixture(AUTHORITY, "a-key"), fixture(AUTHORITY, "a-account")
        delegate = fixture(AUTHORITY, "slh-key")
        for version, policy in ((7, 1), (8, SAFETY_POLICY)):
            name = "delegate-%d-" % version
            core = fixture(AUTHORITY, name + "grant-core")
            self.assertEqual(core, grant_core(DOMAIN, bytes([31]) * 32, 7, 3, author, delegate, policy))
            self.assertEqual(core[2:], fixture(AUTHORITY, "grant-core")[2:])
            grant = Reader(fixture(AUTHORITY, name + "grant-sig")).blob(MAX_U64)
            other = Reader(fixture(AUTHORITY, name + "other-grant-sig")).blob(MAX_U64)
            self.assertTrue(verify(primary, grant, DOMAIN, "training-delegate", core, policy=policy))
            with self.assertRaises(ValueError):
                verify(primary, other, DOMAIN, "training-delegate", core, policy=policy)
            other_core = u16(15 - version) + core[2:]
            self.assertTrue(verify(primary, other, DOMAIN, "training-delegate", other_core, policy=OTHER[policy]))
            authority = fixture(AUTHORITY, name + "commit-authority")
            self.assertIn(blob(grant), authority)
            signed = fixture(AUTHORITY, name + "commit-core") + authority + NONE
            if policy == SAFETY_POLICY:
                signed += fixture(AUTHORITY, name + "commit-risk")
            self.assertEqual(H("commit", signed), fixture(AUTHORITY, name + "commit-id"))
            reveal = fixture(AUTHORITY, name + "reveal-core")
            self.assertEqual(reveal[:2], u16(version))
            self.assertEqual(reveal[58:90], fixture(AUTHORITY, name + "commit-id"))


class DelegatedWorkOnly(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.author, cls.delegate = (TestKey(bytes([i]) * 32, bytes([i + 1]) * 32) for i in (41, 43))

    def attempt(self, policy):
        safety = policy == SAFETY_POLICY
        book = ledger.Ledger({self.author.account: ledger.Account(PLEDGE)}, safety_terms=TERMS if safety else None)
        rules = admission.AdmissionRules(stamp_bits=0, free_bits=0, author_pledge=PLEDGE if safety else 0)
        trial = trials.open_trial(19, 0, safety=safety)
        context = admission.TrialContext(trial, NET, BLOCK, RULES, Z, Capacity(),
                                         admission.RegistrationState.from_ledger(book.copy()), rules, policy)
        payload = b"work-only input"
        identity = admission.PayloadIdentity.from_parts((payload,))
        declared = admission.Declaration.read(Reader(V2 + u8(0) + u64(18) + b"\0\0"), edit_limits(Capacity()))
        hidden = admission.hide_payload(NET, BLOCK, 19, trial.j, self.author.account, SALT, identity.digest,
                                        policy=policy)
        record = admission.Commitment(NET, BLOCK, 19, trial.j, RULES, Z, self.author.account, self.author.account,
                                      hidden, None, None, declared, 0, 0, b"", policy=policy,
                                      deposit=PLEDGE if safety else 0)
        return book, rules, trial, context, payload, identity, declared, record

    def prefix(self, record, grant_policy):
        counted = blob(self.delegate.public)
        core = grant_core(NET, record.anchor, record.start, record.trial, record.author, self.delegate.public,
                          grant_policy)
        grant = self.author.witness(NET, "training-delegate", core, policy=grant_policy)
        return V1 + u8(3) + counted + blob(grant) + option(self.author.rule)

    def signed(self, record, grant_policy):
        signed = replace(record, auth=self.prefix(record, grant_policy) + seq(
            [self.delegate.witness(NET, "commit-sign", record.core, policy=record.policy)]))
        if record.policy == SAFETY_POLICY:
            pledge = self.author.authority(NET, "safety-pledge", record.core)
            signed = replace(signed, risk_auth=Reader(pledge).blob(32768))
        return signed

    def test_each_network_enrolls_and_opens_only_its_own_version(self):
        for policy in (1, SAFETY_POLICY):
            with self.subTest(policy=policy):
                book, rules, trial, context, payload, identity, declared, record = self.attempt(policy)
                self.assertEqual(record.domain[:2], u16(7 if policy == 1 else 8))
                flags = dict(preflight=lambda *_: None)
                refused = book.copy()
                self.assertIsNone(ledger.enroll(refused, context, 19, trial.b, self.signed(record, OTHER[policy]),
                                                **flags))
                self.assertEqual(refused.spendable(self.author.account), PLEDGE)

                signed = self.signed(record, policy)
                entry = ledger.enroll(book, context, 19, trial.b, signed, **flags)
                self.assertIsNotNone(entry)
                self.assertEqual(entry.commit.id, signed.id)
                self.assertIsNone(book.accounts[self.author.account].auth)
                self.assertEqual(book.spendable(self.author.account), 0 if policy == SAFETY_POLICY else PLEDGE)

                # The same record decodes and enrolls identically from its bytes.
                again = self.attempt(policy)[0]
                decoded = admission.Commitment.read(Reader(signed.encode(MAX_U64)), lambda _: (declared_limits(), 0),
                                                    policy=policy)
                self.assertEqual(decoded, signed)
                self.assertEqual(ledger.enroll(again, context, 19, trial.b, decoded, **flags), entry)
                self.assertEqual(again.values, book.values)

                reveal = admission.Reveal(NET, BLOCK, 19, trial.j, signed.id, self.author.account, DRAW, SALT,
                                          identity.digest, identity.length, 0, b"", policy)
                state = admission.RegistrationState.from_ledger(book)
                for grant_policy in (OTHER[policy], policy):
                    opening = replace(reveal, auth=self.prefix(record, grant_policy) + seq(
                        [self.delegate.witness(NET, "reveal-sign", reveal.core, policy=policy)]))
                    check = lambda: admission.check_opening(opening, entry, DRAW, DRAW, payload, declared.raw,
                                                            state, trial.b, rules=rules)
                    if grant_policy == policy:
                        check()
                    else:
                        with self.assertRaises(ValueError):
                            check()


def declared_limits():
    return edit_limits(Capacity())
