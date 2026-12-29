import os
import re
from dataclasses import replace
from unittest import TestCase

from reference.py.nacre_ref.fees import base_fee
from reference.py.nacre_ref.crypto import (
    TestKey, fixture_signing_input, message, verify_digest, verify_authority, PURPOSES, SAFETY_PURPOSES,
)
from reference.py.nacre_ref.nbe import H, SOME, V1, Z, blob, seq, u8, u16, u32
from reference.py.nacre_ref.parameters import document
from reference.py.nacre_ref.records import fixture_hash
from reference.py.nacre_ref.transactions import Account, Participant, Tx, execute, witness_bundle

DOMAIN = u32(1) + u32(0)
DIGEST = bytes([0xa5]) * 32


def flip(raw, i):
    data = bytearray(raw)
    data[i] ^= 1
    return bytes(data)


class SignatureVectors(TestCase):
    def test_domain(self):
        m, ctx = message(u32(0x04030201) + u32(0x08070605), "tx", DIGEST)
        assert m == bytes.fromhex("4e41435245010102030405060708027478") + DIGEST
        assert ctx.hex() == "6e616372652f76312f7478"
        registry = re.findall(r'^\| `([a-z-]+)` \| `H\("([a-z-]+)",', document(9).decode(), re.M)
        # 09 §2 lists the safety profile registry: the eleven core purposes plus the pledge.
        assert len(registry) == len(PURPOSES) + len(SAFETY_PURPOSES) == 12
        assert dict(registry) == PURPOSES | SAFETY_PURPOSES
        for purpose, tag in registry:
            if purpose in SAFETY_PURPOSES:
                continue
            m, ctx = fixture_signing_input(DOMAIN, purpose, V1 + DIGEST)
            assert ctx == b"nacre/v1/" + purpose.encode()
            assert m == b"NACRE\1" + DOMAIN + blob(purpose.encode()) + H(tag, V1 + DIGEST)
        for retired in ("TX", "block-sign", "assemble", "micro-sign"):
            with self.assertRaises(ValueError):
                message(DOMAIN, retired, DIGEST)

    def test_test_only_seeds(self):
        for tag, n, account, pin in [
            (0, 32, "3f1211f14ae55827275e74760aedd2cfaa0b517876fe63b162d6b8d9df774095",
             "8ef55bdc93052a0d655ad7db9a2a7d4a8b6c129380a39bfc9b35f96878fa4460"),
            (1, 48, "ebfb2501c6dd42132e8c002291b6cae7acb4c778f3adb91604a669c169bbe7dc",
             "033a3d0da3972b5973e69f15adbd2180294191f0397ef289167f8842df057e7a")]:
            key = TestKey(bytes([1 + 2 * tag]) * n, bytes([2 + 2 * tag]) * 32)
            w = key.sign_digest(DOMAIN, "tx", DIGEST)
            assert key.account.hex() == account and fixture_hash("Witness", w).hex() == pin
            assert verify_digest(key.public, w, DOMAIN, "tx", DIGEST)
            if os.environ.get("NACRE_ALL_SIGNATURE_BYTES") == "1":
                for i in range(1, len(w)):
                    with self.assertRaises(ValueError):
                        verify_digest(key.public, flip(w, i), DOMAIN, "tx", DIGEST)
            for net, purpose, digest in [(flip(DOMAIN, 0), "tx", DIGEST), (flip(DOMAIN, 4), "tx", DIGEST),
                                       (DOMAIN, "tx-sponsor", DIGEST), (DOMAIN, "tx", Z)]:
                with self.assertRaises(ValueError):
                    verify_digest(key.public, w, net, purpose, digest)
            for bad in (flip(w, 0), flip(w, 1), flip(w, -65), flip(w, -64), flip(w, -1), w[:-64],
                        w[:1] + w[-64:], w[:-32] + bytes([255]) * 32, w[:-64] + Z + w[-32:]):
                with self.assertRaises(ValueError):
                    verify_digest(key.public, bad, DOMAIN, "tx", DIGEST)
            for point in (Z, b"\x01" + bytes(31), bytes([255]) * 32):
                with self.assertRaises(ValueError):
                    verify_digest(key.public[:-32] + point, w, DOMAIN, "tx", DIGEST)
        core = u16(6) + DOMAIN + bytes(596)
        grant = key.authority(DOMAIN, "score-attest", core)
        with self.assertRaisesRegex(ValueError, "Master authority role"):
            verify_authority(grant, key.account, DOMAIN, "score-attest", core)

    def test_recovery_sizes(self):
        def threshold(tag, width):
            return u8(1) + u16(3) + seq(u8(tag) + bytes([i]) * width + u16(1) for i in range(3))
        slh = threshold(1, 64)
        default = threshold(0, 1984)
        rule = u8(2) + slh + default + u32(1)
        witness = u8(1) + bytes(7856 + 64)
        assert 3 * len(witness) == 23763
        content = V1 + u8(0) + SOME + rule + seq([witness] * 3)
        assert tuple(map(len, (slh, default, rule, content))) == (205, 5965, 6175, 29943)
        assert 547 + len(blob(content)) == 30493 <= 65536
        assert (len(rule) - 1986) * 1000 == 4189000
        assert len(V1 + u32(262144) + u32(3) + u32(1) + bytes(16) + bytes(24)) == 54


class TransactionVectors(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b, cls.c = [TestKey(bytes([i]) * 32, bytes([i + 1]) * 32) for i in (1, 3, 5)]
        cls.tx = Tx(DOMAIN, Participant(cls.a.account), ((cls.b.account, 100),), 400000, 11, 101)

    def setUp(self):
        self.accounts = {k.account: Account(600000, k.rule) for k in (self.a, self.b, self.c)}

    def test_installed_master(self):
        core = u16(6) + DOMAIN + DIGEST
        auth = self.b.authority(DOMAIN, "commit-sign", core, initial=False)
        args = (self.a.account, DOMAIN, "commit-sign", core)
        assert verify_authority(auth, *args, installed=self.b.rule)
        with self.assertRaises(ValueError):
            verify_authority(auth, *args)
        with self.assertRaises(ValueError):
            verify_authority(self.a.authority(DOMAIN, "commit-sign", core), *args, installed=self.b.rule)

    def test_zero_network(self):
        net = u32(0) + u32(1)
        with self.assertRaises(ValueError):
            message(net, "tx", DIGEST)
        with self.assertRaises(ValueError):
            replace(self.tx, net=net).encode()
        signed = self.tx.signed(self.a)
        with self.assertRaises(ValueError):
            witness_bundle(V1 + V1 + net + signed[12:])

    def test_witness_bundle(self):
        for payer in (None, self.c):
            tx = replace(self.tx, sponsor=Participant(payer.account) if payer else None)
            data = tx.signed(self.a, payer)
            expected = V1 + seq([self.a.witness(DOMAIN, "tx", tx.encode())])
            expected += SOME + seq([payer.witness(DOMAIN, "tx-sponsor", tx.encode())]) if payer else u8(0)
            assert witness_bundle(data) == expected
            assert H("tx-witness", expected) != H("tx-witness", data)
            for bad in (data[2:], data[:-1], data + u8(0)):
                with self.assertRaises(ValueError):
                    witness_bundle(bad)

    def test_transfer(self):
        data = self.tx.signed(self.a)
        assert len(self.accounts[self.a.account].encode()) == 2211
        assert len(self.tx.encode()) == 186 and len(data) == 3564
        changed, receipt, bill = execute(self.accounts, data, DOMAIN, 101)
        assert receipt[:35] == V1 + H("tx", self.tx.encode()) + u8(0)
        # One ceiling per bill at B = 1: reserve 12, charge 12, return 0.
        assert bill == dict(intrinsic=58024, units=346128, reserve=12, returned=0,
                            burn=1, tip=11, status=0)
        assert bill["units"] - bill["intrinsic"] - 1000 == 287104
        assert changed[self.b.account].balance == 600100
        assert changed[self.a.account].balance == 600000 - 100 - 12
        for invalid in (data[:-1], data + b"x", flip(data, -10)):
            with self.assertRaises(ValueError):
                execute(self.accounts, invalid, DOMAIN, 101)
        with self.assertRaises(ValueError):
            execute(changed, data, DOMAIN, 101)
        with self.assertRaises(ValueError):
            execute(self.accounts, data, DOMAIN, 102)

    def test_dispatch_and_write_limits(self):
        for limit, amount, status in [(59023, 800000, 2), (59024, 800000, 1),
                                      (346127, 100, 2), (346128, 100, 0)]:
            with self.subTest(limit=limit):
                tx = replace(self.tx, limit=limit, transfers=((self.b.account, amount),))
                changed, receipt, bill = execute(self.accounts, tx.signed(self.a), DOMAIN, 101)
                assert receipt[34] == bill["status"] == status
                assert bill["units"] == limit and bill["returned"] == 0
                paid = 0 if status else amount
                assert changed[self.a.account].balance == 600000 - base_fee(1, limit) - tx.tip - paid
                assert changed[self.b.account].balance == 600000 + paid

    def test_sponsor(self):
        tx = replace(self.tx, sponsor=Participant(self.c.account))
        assert len(tx.encode()) == 186 + 43
        for balance, limit, status, units in [(0, 400000, 1, 113712), (600000, 200000, 2, 200000)]:
            self.accounts[self.a.account] = Account(balance, self.a.rule)
            data = replace(tx, limit=limit).signed(self.a, self.c)
            assert len(data) == 6982
            changed, receipt, bill = execute(self.accounts, data, DOMAIN, 101)
            assert bill["intrinsic"] == 112712 and bill["units"] == units and bill["status"] == status
            assert receipt[34:38] == u8(status) + SOME + u16(0)
            assert changed[self.a.account].lanes[0] == changed[self.c.account].lanes[0] == 1
            assert changed[self.c.account].balance == 600000 - base_fee(1, units) - 11
            assert changed[self.a.account].balance == balance
            assert changed[self.b.account] == self.accounts[self.b.account]

    def test_first_use_survives_revert(self):
        self.accounts[self.a.account] = Account(600000)
        tx = replace(self.tx, sender=Participant(self.a.account, initial=self.a.rule),
                     transfers=((self.b.account, 800000),))
        changed, _, bill = execute(self.accounts, tx.signed(self.a), DOMAIN, 101)
        assert bill["status"] == 1 and changed[self.a.account].auth == self.a.rule
        assert changed[self.a.account].lanes[0] == 1
        assert self.accounts[self.a.account].auth is None

    def test_close(self):
        sender, recipient = self.a.account, self.b.account
        for sponsor, size, bill in [(None, 3516, 345360), (self.c, 6934, 400048)]:
            for extra in (0, 7):
                for limit in (bill - 1, bill, 450000 if sponsor else 400000):
                    reserve = base_fee(1, limit) + 11
                    opening = extra if sponsor else reserve + extra
                    self.accounts[sender] = Account(opening, self.a.rule)
                    tx = replace(self.tx, limit=limit, transfers=((recipient, None),),
                                 sponsor=Participant(sponsor.account) if sponsor else None)
                    data = tx.signed(self.a, sponsor)
                    assert len(data) == size
                    after, receipt, charges = execute(self.accounts, data, DOMAIN, 101)
                    assert charges["units"] == min(bill, limit)
                    assert receipt[34] == (2 if limit < bill else 0)
                    assert after[sender].lanes[0] == 1 and after[sender].auth == self.a.rule
                    assert after[sender].balance == (extra if limit < bill else 0)
                    swept = 0 if limit < bill else extra + (
                        0 if sponsor else base_fee(1, limit) - base_fee(1, bill))
                    assert after[recipient].balance == 600000 + swept
                    if sponsor:
                        assert after[sponsor.account].balance == 600000 - base_fee(1, min(limit, bill)) - tx.tip
                    _, receipt, _ = execute(self.accounts, data, DOMAIN, 101, close_blockers={sender})
                    assert receipt[34] == 1
        with self.assertRaises(ValueError):
            replace(tx, transfers=((recipient, None), (recipient, 0))).encode()

    def test_dispatch_and_funding(self):
        from reference.py.nacre_ref.transactions import debit_slot, deposit_step
        for limit, status in ((59023, 2), (59024, 1)):
            data = replace(self.tx, limit=limit, transfers=((self.b.account, 0),)).signed(self.a)
            assert execute(self.accounts, data, DOMAIN, 101)[1][34] == status
            with self.assertRaises(ValueError):
                execute(self.accounts, data[:-1], DOMAIN, 101)
        with self.assertRaisesRegex(ValueError, "prefunding"):
            deposit_step(113999, [114000], [114000])
        assert deposit_step(114000, [114000], [114000]) == (114000, 114000)
        ring = debit_slot(((0, 0),) * 144, 144, 7, 9)
        ring = debit_slot(ring, 144, 2, 9)
        assert ring[0] == (144, 9)
        with self.assertRaisesRegex(ValueError, "allowance"):
            debit_slot(ring, 287, 1, 9)
        assert debit_slot(ring, 288, 0, 9) == ring
        assert debit_slot(ring, 288, 1, 9)[0] == (288, 1)


class TrainingVectors(TestCase):
    @classmethod
    def setUpClass(cls):
        from reference.py.tests.checkpoints import network
        cls.a, cls.b, cls.c = network().keys.values()

    def test_paid_sponsor_revalidation(self):
        from reference.py.tests.training_vectors import Attempt
        from reference.py.nacre_ref.edits import fixture
        from reference.py.nacre_ref.model import TINY
        trial = Attempt(Z, 101, 0, Z, Z)
        sponsor = {self.c.account: Account(2600, self.c.rule)}
        regs = [trial.sign_commit(k, Z, fixture(i).declaration(100), payer=self.c, payer_initial=False)[2]
                for i, k in enumerate((self.a, self.b))]
        winners, _, _ = trial.admit([[regs[0]], [regs[1]]], Z, TINY, accounts=sponsor)
        assert [row["fee"] for row in winners] == [1300, 1300]
        assert sponsor[self.c.account].balance == 2600
        # Both signed. One can now be funded. No backfill on a lost authority.
        now = {self.c.account: Account(1300, self.c.rule), self.a.account: Account(0, self.a.rule)}
        positions, closing, _, burn = trial.revalidate(winners, 108, now)
        assert positions == {winners[1]["id"]: 1} and closing[self.c.account].balance == 0 and burn == 1300
        assert trial.revalidate(winners, 108, sponsor)[3] == 2600
        remaining = {self.c.account: Account(1300, self.c.rule)}
        winners, ordered, _ = trial.admit([[regs[0]], [regs[1]]], Z, TINY, accounts=remaining)
        assert len(winners) == 1 and ordered[1]["decision"] == "capacity"
        assert not trial.revalidate(winners, 108, {})[0]
        with self.assertRaises(ValueError):
            trial.revalidate(winners, 119, sponsor)

    def test_training_session(self):
        from reference.py.nacre_ref.consensus import Session
        from reference.py.tests.training_vectors import Attempt, legacy_hide
        from reference.py.nacre_ref.edits import fixture
        from reference.py.nacre_ref.model import TINY
        trial = Attempt(Z, 145, 0, Z, Z)
        edit = fixture(0)
        payload = edit.payload()
        key = self.a.account, 7
        hidden = legacy_hide(trial.opening(key[0], Z, H("edit-payload", payload)))
        wire = trial.sign_commit(self.a, hidden, edit.declaration(144), session=(7, self.b))[2]
        accounts = {self.a.account: Account(1500, self.a.rule, epoch=9)}
        scope = Session(self.b.public, 9, 154, 3 << 48, 1300)
        winners = trial.admit([[wire], []], Z, TINY, accounts=accounts, sessions={key: scope})[0]
        assert len(winners) == 1
        positions, charged, grants, burn = trial.revalidate(winners, 152, accounts, {key: scope})
        assert burn == 1300 and charged[key[0]].balance == 200 and positions == {winners[0]["id"]: 0}
        assert grants[key].ring[8] == (152, 1300) and grants[key].ring[1] == (0, 0)
        reveal = trial.sign_reveal(self.a, winners[0]["id"], Z, payload, session=(7, self.b))[2]
        trial.check_reveal(reveal, winners[0], payload, accounts=charged, sessions=grants, height=152)
        for bad in (replace(scope, epoch=8), replace(scope, expiry=152), replace(scope, limit=1299),
                    replace(scope, permissions=1 << 49), scope.debit(150, 1)):
            assert trial.revalidate(winners, 152, accounts, {key: bad})[3] == 0
        with self.assertRaises(ValueError):
            trial.check_reveal(reveal, winners[0], payload, accounts=charged, sessions=grants, height=154)

    def test_work_only_delegation(self):
        from reference.py.tests.training_vectors import Attempt, legacy_hide
        from reference.py.nacre_ref.edits import fixture
        from reference.py.nacre_ref.model import TINY
        x = Attempt(DIGEST, 19, 1, Z, Z)
        edit = fixture(0)
        payload = edit.payload()
        hidden = legacy_hide(x.opening(self.a.account, Z, H("edit-payload", payload)))
        raw = x.sign_commit(self.a, hidden, edit.declaration(18), delegate=self.b)[2]
        row = x.check_commit(raw, TINY)
        for signer in (self.b, self.c, None):
            data = x.sign_reveal(self.a, row["id"], Z, payload, delegate=signer)[2]
            if signer == self.b:
                x.check_reveal(data, row, payload, height=26)
            else:
                with self.assertRaisesRegex(ValueError, "delegation"):
                    x.check_reveal(data, row, payload, height=26)
        for stale in (replace(x, anchor=Z), replace(x, trial=0), replace(x, start=20)):
            with self.assertRaises(ValueError):
                stale.check_commit(raw, TINY)
        with self.assertRaisesRegex(ValueError, "stale height"):
            x.check_commit(x.sign_commit(self.a, hidden, edit.declaration(25))[2], TINY)
        with self.assertRaisesRegex(ValueError, "delegate"):
            x.check_commit(raw, TINY, accounts={self.a.account: Account(0, self.a.rule)})

    def test_committed_training_allowance(self):
        from reference.py.nacre_ref.consensus import Session
        from reference.py.nacre_ref.ledger import Ledger, state_key
        from reference.py.nacre_ref.nbe import u64, u128
        author = self.a.account
        book = Ledger({author: Account(10000000, self.a.rule)})
        grant = Session(self.b.public, 0, 500, 3 << 48, 2600)
        key = book.install_session(author, grant, 2)
        assert book.total == 10000000 and author in book.blockers()
        assert key == (author, 0) and book.accounts[author].session_count == 1
        branch = book.copy()
        branch.sessions[key] = grant.debit(152, 1300)
        subject = state_key(3, author + u32(0))
        encoded = branch.leaves[subject]
        assert encoded[2:34] == author and encoded[34:50] == u128(1000)
        assert encoded[50:66] == u128(1000*(32+len(encoded)))
        assert encoded[-3456+8*24:-3456+9*24] == u64(152)+u128(1300)
        assert book.leaves[subject] != encoded
        assert branch.accounts == book.accounts
        for bad in (replace(grant, lane=16), replace(grant, epoch=1), replace(grant, permissions=1 << 55)):
            with self.assertRaises(ValueError):
                book.install_session(author, bad, 3)
