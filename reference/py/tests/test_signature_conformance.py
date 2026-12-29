from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric import ec

from reference.py.nacre_ref import admission, market, transactions
from reference.py.nacre_ref.authority import ChangeAuthority
from reference.py.nacre_ref.capacity import Capacity, edit_limits
from reference.py.nacre_ref.consensus import NET as DISCOVERY_NET, Session
from reference.py.nacre_ref.crypto import TestKey, signing_input, verify_rule
from reference.py.nacre_ref.ledger import Account, Ledger
from reference.py.nacre_ref.nbe import Reader, V1, Z, blob, option, seq, u16, u32, u64
from reference.py.nacre_ref.parameters import defaults
from reference.py.nacre_ref.replay import BranchIndex
from reference.py.tests.test_admission import NET, context, record


def fixture(name):
    root = Path(__file__).resolve().parents[3]
    return (root / "crates/nacre-ledger/tests/fixtures/authority" / (name + ".bin")).read_bytes()


class AuthorityConformance(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.primary = TestKey(b"\1" * 32, b"\2" * 32)
        cls.delegate = TestKey(b"\3" * 48, b"\4" * 32)
        cls.commit = replace(record(context(19), cls.primary.account, Z), fee=0)

    def test_slh_delegate_continuity(self):
        rules = admission.AdmissionRules()
        reader = Reader(fixture("delegate-commit-core") + fixture("delegate-commit-authority") + option(None))
        commit = admission.Commitment.read(reader, lambda _: (edit_limits(Capacity()), 0), rules)
        reader.finish()
        reveal = admission.Reveal.decode(fixture("bound-delegate-reveal-core") +
                                         fixture("bound-delegate-reveal-authority"), rules)
        state = admission.RegistrationState({}, {})
        self.assertEqual(len(commit.auth), 13354)
        self.assertEqual(commit.id, fixture("delegate-commit-id"))
        entry = admission.Registered(commit, 8, 24, None)
        payload = admission.PayloadIdentity(reveal.payload, reveal.length)
        def verify(opening):
            return admission.check_opening(opening, entry, reveal.draw, reveal.draw, payload,
                                           commit.declared.raw, state, 24, rules=rules)

        verify(reveal)
        old_opening = admission.Reveal.decode(fixture("delegate-reveal-core") + fixture("delegate-reveal-authority"))
        with self.assertRaisesRegex(ValueError, "opening commitment"):
            verify(old_opening)
        alternative = blob(self.primary.public)
        assignment = self.primary.witness(NET, "training-delegate", commit.domain + commit.author + alternative)
        author_proof = self.primary.witness(NET, "reveal-sign", reveal.core)
        changed = V1 + b"\3" + alternative + blob(assignment) + option(self.primary.rule) + seq([author_proof])
        with self.assertRaisesRegex(ValueError, "changed delegation"):
            verify(replace(reveal, auth=changed))

    def test_training_session_use_checks_snapshot(self):
        commit = self.commit
        proof = self.primary.witness(NET, "commit-sign", commit.core)
        auth = V1 + b"\1" + u32(0) + option(None) + seq([proof])
        good = Session(self.primary.public, 0, 50, 1 << 48, 0)
        owner = Account(0, self.primary.rule, next_session=1)
        for session, account in ((good, owner), (replace(good, lane=16), owner),
                                 (replace(good, permissions=(1 << 48) | (1 << 41)), owner),
                                 (good, replace(owner, next_session=0))):
            state = admission.RegistrationState({commit.author: account}, {(commit.author, 0): session})
            args = auth, commit, state, 20, admission.AdmissionRules()
            if session == good and account == owner:
                self.assertEqual(admission._authorize(*args)[0], (commit.author, 0))
            else:
                with self.subTest(session=session.lane, permissions=session.permissions, account=account.next_session):
                    with self.assertRaises(ValueError):
                        admission._authorize(*args)

    def test_session_training_capacity_boundary(self):
        p256 = b"\2" + ec.derive_private_key(7, ec.SECP256R1()).public_key().public_bytes(
            Encoding.X962,
            PublicFormat.CompressedPoint)
        action = ChangeAuthority(3, p256 + option(self.delegate.public) + u64(100) +
                                 seq([]) + option(None) + u64(1 << 48) + u16(0) + seq([]))
        for cap in (9534, 9535):
            settings = dict(defaults())
            settings[6, "AuthorityBytes"] = (cap, *settings[6, "AuthorityBytes"][1:])
            book = Ledger({self.primary.account: Account(10_000_000, self.primary.rule)})
            book.settings = settings
            if cap == 9534:
                with self.assertRaises(ValueError):
                    action.apply(book, self.primary.account, 20)
                self.assertEqual(len(book.sessions), 0)
            else:
                action.apply(book, self.primary.account, 20)
                self.assertEqual(len(book.sessions), 1)

    def test_rule_validates_absent_and_unselected_keys(self):
        key = self.primary
        bad_key = b"\2" + bytes(33)
        bad_child = b"\1" + u16(2) + seq([key.public + u16(2), bad_key + u16(1)])
        core = self.commit.core
        proof = key.witness(NET, "commit-sign", core)
        for rule, slots in ((bad_child, (proof, b"\3")),
                            (b"\2" + key.rule + bad_child + u32(1), (proof,))):
            with self.assertRaises(ValueError):
                verify_rule(rule, slots, NET, "commit-sign", core)

    def test_training_forbidden_framing(self):
        grant = blob(bytes(3374))
        for content in (V1 + b"\0\1\3" + Z + seq([]),
                        V1 + b"\3" + blob(b"\2" + bytes(33)) + grant + option(None) + seq([])):
            with self.assertRaises(ValueError):
                admission.read_authority(Reader(blob(content)), admission.AdmissionRules())

    def test_checked_signing_core(self):
        core = V1 + NET + Z
        self.assertTrue(signing_input(NET, "tx", core))
        with self.assertRaises(ValueError):
            signing_input(u32(1) + u32(1), "tx", core)


class TransactionConformance(TestCase):
    def test_tab_signature_uses_active_cap(self):
        wire = fixture("sibling-tab-slh")
        for cap in (7920, 7921):
            settings = dict(defaults())
            settings[6, "SigBytes"] = (cap, *settings[6, "SigBytes"][1:])
            if cap == 7920:
                with self.assertRaises(ValueError):
                    transactions.sibling_transactions([wire], NET, 5, settings)
            else:
                self.assertEqual(transactions.sibling_transactions([wire], NET, 5, settings)[2], 0)

    def test_score_dispute_has_large_framing_cap(self):
        wire = fixture("sibling-score-dispute")
        self.assertGreater(len(wire), 65536)
        self.assertEqual(transactions.sibling_transactions([wire], NET, 5)[2], 0)
        ordinary, _, _, _ = transactions.decode_signed(fixture("sibling-low-unit"))
        wire = V1 + ordinary.encode() + seq([b"\1" + bytes(7920)] * 9) + option(None)
        with self.assertRaises(ValueError):
            transactions.sibling_transactions([wire], NET, 5)

    def test_market_nested_networks(self):
        release = V1 + NET + bytes(72)
        receipt = V1 + NET + bytes(72) + release + bytes(160)
        request = V1 + NET + bytes(112) + release + Z + seq([]) + option(None) + bytes(36)
        quote = V1 + NET + bytes(72) + seq([release]) + bytes(52)
        sig = blob(bytes(3374))
        evidence = receipt + sig + request + quote + sig + seq([]) + b"\0" + u32(0)
        market.ProviderDispute.read(Reader(evidence))
        offsets = (2, 84, len(receipt + sig) + 2, len(receipt + sig) + 124,
                   len(receipt + sig + request) + 2, len(receipt + sig + request) + 85)
        for offset in offsets:
            with self.subTest(offset=offset):
                self.assertEqual(evidence[offset:offset+8], NET)
                with self.assertRaises(ValueError):
                    market.ProviderDispute.read(Reader(evidence[:offset] + bytes(8) + evidence[offset+8:]))

    def test_sibling_enabled_routes(self):
        for case in ("sibling-recovery-transfer", "sibling-same-sponsor", "sibling-seal-session"):
            with self.assertRaises(ValueError):
                transactions.sibling_transactions([fixture(case)], NET, 5)
        wire = fixture("sibling-low-unit")
        self.assertEqual(transactions.sibling_transactions([wire], NET, 5)[2], 0)
        with self.assertRaises(ValueError):
            transactions.inclusion(Ledger(), len(wire), transactions.decode_signed(wire), NET, 5, 1)


class KemAnnouncementConformance(TestCase):
    def test_selected_tip_epoch_and_conflicts(self):
        author = fixture("a-account")
        primary = b"\0" + fixture("a-key")
        rotated = b"\0" + fixture("b-key")
        def tip(height, rule, epoch):
            book = Ledger({author: Account(1, rule, epoch=epoch)})
            return SimpleNamespace(height=height, net=DISCOVERY_NET, id=bytes([height % 256]) * 32,
                                   chainwork=1, book=book)

        index = BranchIndex(tip(504, None, 7))
        def accept(name):
            index.accept_kem_announcement(fixture("kem-" + name))

        with self.assertRaises(ValueError):
            accept("first-use")
        index.tip = tip(504, primary, 7)
        for invalid in ("first-use", "expired"):
            with self.assertRaises(ValueError):
                accept(invalid)
        accept("primary")
        accept("primary")
        self.assertEqual(index.discovered_kem_key(author), fixture("kem-primary")[50:1266])
        accept("conflict")
        self.assertIsNone(index.discovered_kem_key(author))
        index.tip = tip(505, primary, 7)
        self.assertIsNone(index.discovered_kem_key(author))
        index.tip = tip(504, rotated, 7)
        accept("new-rule")
        self.assertEqual(index.discovered_kem_key(author), fixture("kem-new-rule")[50:1266])
        index.tip = tip(504, primary, 7)
        self.assertIsNone(index.discovered_kem_key(author))
        index.tip = tip(505, rotated, 8)
        accept("new-epoch")
        self.assertEqual(index.discovered_kem_key(author), fixture("kem-new-epoch")[50:1266])
        index.stopped = True
        self.assertIsNone(index.discovered_kem_key(author))
