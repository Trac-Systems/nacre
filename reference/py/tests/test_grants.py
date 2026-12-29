import unittest
from dataclasses import replace
from fractions import Fraction

from reference.py.nacre_ref import rewards, transactions as tx
from reference.py.nacre_ref.consensus import SafetyHeader
from reference.py.nacre_ref.admission import MigrationCharge, Usage
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.grants import (
    Backing, Grant, LiabilityRules, MiningProof, Return, ScoreHeader, check_backing,
    check_mode, close_grant, grant_setup_quote, lock, mature_return, maturity_height, open_grant,
    payments_needed, required_bond, reserve_lock, settle_filing, split_forfeiture,
)
from reference.py.nacre_ref.ledger import Account, Ledger, mature, schedule_credit, state_key
from reference.py.nacre_ref.nbe import H, Reader, list_branch, option, read_list_proof, u8, u32, u64, u128
from reference.py.nacre_ref.rewards import apportion, block_awards
from reference.py.nacre_ref.trials import V6
from reference.py.tests.test_admission import NET, digest


def score_header(height, producer, *, rows=1544, bond=0, net=NET, parent=None):
    raw = (V6 + net + digest(0) + u64(height) + (parent or digest(height - 1))
           + u64(600000 * height) + u64(6000000) + producer
           + b"".join(digest(i) for i in range(6))
           + u32(0) + b"".join(digest(i) for i in range(6, 9))
           + u64(rows) + digest(9) + u64(18000) + u64(17180) + u64(2)
           + digest(10) + u64(7) + digest(11) + u128(bond))
    return ScoreHeader.decode(raw)


class GrantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.master = TestKey(digest(40), digest(41))
        cls.miner = TestKey(digest(42), digest(43))
        cls.peak = 5000000000
        cls.peak_bond = required_bond(cls.peak, 0)
        cls.owner = cls.master.account

    def grant(self, amount, *, epoch=0):
        return Grant(self.owner, digest(10), epoch, self.miner.public, amount, amount)

    def proof(self, header, grant):
        signature = self.miner.witness(header.net, "score-attest", header.prefix + grant.id)
        return MiningProof(grant.id, signature)

    def award_header(self, height, grant, *, tips=0, reward=None):
        reward = self.peak if reward is None else reward
        header = score_header(height, grant.owner, bond=required_bond(reward, tips))
        return header, self.proof(header, grant)

    def founding_score(self, item_root=digest(9), reward=385802):
        bond = required_bond(reward, 0)
        header = SafetyHeader(NET, digest(0), 200, digest(199), 120000000, 6000000, self.owner,
                              *(digest(i) for i in range(6)), 0, *(digest(i) for i in range(6, 9)),
                              1552, item_root, 9600, 17180, 1, digest(10), bond)
        grant = self.grant(bond)
        proof = MiningProof(grant.id, self.miner.witness(NET, 'score-attest', header.core + grant.id, policy=2))
        return replace(header, score_auth=proof), grant

    def test_founding_score_modes(self):
        header, grant = self.founding_score()
        score = ScoreHeader.decode(header.core, policy=2)
        self.assertEqual((len(score.prefix), score.rows, score.bond, score.policy), (574, 1552, 50771604, 2))
        self.assertEqual(score.signed_core(header.score_auth), header.core + grant.id)
        migration = MigrationCharge(10, ())
        # A migration has R=0, so its exact bond is twice BlockPay alone.
        unrewarded, _ = self.founding_score(reward=0)
        self.assertEqual(check_mode(ScoreHeader.decode(unrewarded.core, policy=2), unrewarded.score_auth, 0, 0,
                                    migration.work, migration=migration), 'backed')
        self.assertEqual(check_mode(score, header.score_auth, 385802, 0, 10, comparisons=1,
                                    rows_per_comparison=1552), 'backed')
        with self.assertRaisesRegex(ValueError, 'score row count'):
            check_mode(score, header.score_auth, 0, 0, 10, comparisons=1, rows_per_comparison=1544)

    def test_founding_score_filing_reaches_verification(self):
        leaf = digest(60)
        root, path = list_branch([leaf] * 1552, 1546, 1552)
        header, grant = self.founding_score(root)
        reporter = self.miner
        book = Ledger({self.owner: Account(0), reporter.account: Account(10000000, reporter.rule)},
                      safety_terms=rewards.Terms(100, 2500, 1000000, 2000000, 4000000, 1000000))
        book.save_mining_grant(self.owner, grant)
        action = tx.CompactFiling(header.id, leaf, path)
        record = tx.Tx(NET, tx.Participant(reporter.account), (action,), 8000000, 0, 200, policy=2)

        def lookup(raw):
            reader = Reader(raw)
            claim = tx.CompactFiling.read(reader)
            reader.finish()
            self.assertEqual(claim.block, header.id)
            index, count = claim.location(1552, 1)
            self.assertEqual((index, count), (1546, 1552))
            branch = Reader(claim.path)
            read_list_proof(branch, claim.result, header.item_root, index, count, count)
            branch.finish()
            return tx.Filing(header, raw, 10, lambda: {'upheld': False}, book.mining_backing(self.owner), policy=2)

        _, summary = tx.settle(book, [record.signed(reporter)], NET, 200, policy=2, lookup=lookup, available_work=10)
        self.assertEqual((summary['bills'][0]['status'], summary['work']), (0, 10))
        self.assertIsInstance(summary['filing'], tx.FilingVerdict)

    def test_keyless_modes_exact_bond_and_sizes(self):
        ordinary = score_header(18, self.owner, rows=0)
        self.assertEqual(check_mode(ordinary, None, 0, 0, 0), "rowless")
        self.assertEqual(len(ordinary.prefix + option(None) + u128(0)), 591)
        self.assertEqual(591 + len(V6 + bytes(5)), 598)
        with self.assertRaisesRegex(ValueError, "rowless"):
            check_mode(score_header(18, self.owner, rows=0, bond=1), None, 0, 0, 0)
        launch = score_header(18, self.owner)
        self.assertEqual(check_mode(launch, None, 385802, 0, 272179412334592,
                                    Usage(positions=8666), one_unit_framing=True), "full")
        self.assertEqual(check_mode(launch, None, 385802, 0, 300000000000000,
                                    Usage(payload=1 << 32, positions=32768), one_unit_framing=True), "full")
        for cost, usage, rows in ((300000000000001, Usage(), 1544), (328472471240704, Usage(), 1544),
                                  (272179412334592, Usage(positions=32769), 1544),
                                  (272179412334592, Usage(), 3088)):
            with self.assertRaises(ValueError):
                check_mode(score_header(18, self.owner, rows=rows), None, 0, 0, cost, usage, one_unit_framing=True)
        self.assertEqual((2 * (25000000 + 385802), required_bond(385802, 0)), (50771604, 50771604))
        self.assertEqual((25000000 + 385802 // 8, 25000000 + 385802), (25048225, 25385802))
        self.assertEqual((25000000 + self.peak // 8, self.peak - self.peak // 8, 25000000 + self.peak),
                         (650000000, 4375000000, 5025000000))
        self.assertEqual(self.peak_bond, 10050000000)
        self.assertEqual(required_bond(self.peak, 11), 10050000022)
        grant = self.grant(self.peak_bond)
        header, proof = self.award_header(200, grant)
        self.assertEqual((len(header.signed_core(proof)), len(header.prefix + option(proof.encode()) + u128(0))),
                         (606, 3997))
        self.assertEqual(MiningProof.read(Reader(proof.encode())), proof)
        self.assertEqual(check_mode(header, proof, self.peak, 0, 600000000000000), "backed")
        with self.assertRaisesRegex(ValueError, "score bond"):
            check_mode(header, proof, self.peak, 1, 600000000000000)
        with self.assertRaisesRegex(ValueError, "mining proof"):
            MiningProof(proof.grant, b"\x01" + proof.signature[1:]).encode()

    def test_snapshots_and_unattended_signature_binding(self):
        amount = self.peak_bond
        grant = self.grant(amount)
        header, proof = self.award_header(200, grant)
        ok = Backing(grant, 0)
        short = Backing(self.grant(amount - 1), 0)
        for parent, current in ((Backing(None, 0), ok), (ok, Backing(None, 0)), (short, ok), (ok, short),
                                (ok, Backing(replace(grant, revoked=True), 0)), (ok, Backing(grant, 1))):
            with self.assertRaisesRegex(ValueError, "mining grant backing"):
                lock(header, proof, self.peak, 0, parent, current, ())
        with self.assertRaisesRegex(ValueError, "mining grant backing"):
            check_backing(header, replace(proof, grant=digest(11)), amount, ok)
        wrong_owner = score_header(200, digest(44), bond=amount)
        with self.assertRaisesRegex(ValueError, "mining grant backing"):
            check_backing(wrong_owner, proof, amount, ok)
        changed_parent = score_header(200, self.owner, bond=amount, parent=digest(888))
        with self.assertRaises(ValueError):
            check_backing(changed_parent, proof, amount, ok)
        wallet = replace(proof, signature=self.master.witness(NET, "score-attest", header.prefix + grant.id))
        with self.assertRaises(ValueError):
            check_backing(header, wallet, amount, ok)
        locked, events = lock(header, proof, self.peak, 0, ok, ok, ())
        self.assertEqual((locked.free, locked.locked, events), (0, amount, (Return(225, self.owner, amount),)))
        self.assertEqual(events[0].subject_key, H("state-key", b"\x1a" + self.owner))
        self.assertEqual(len(events[0].encode()), 51)
        self.assertEqual((grant.free, grant.locked), (amount, 0))
        with self.assertRaisesRegex(ValueError, "due mining return"):
            mature_return(locked, events, events[0], 224)
        revived, remaining = mature_return(locked, events, events[0], 225)
        self.assertEqual((revived, remaining), (grant, ()))
        with self.assertRaisesRegex(ValueError, "due mining return"):
            mature_return(revived, remaining, events[0], 225)

    def test_keyless_liability_checks_the_u128_boundary(self):
        header = score_header(302400001, self.owner)
        rowless = score_header(header.height, self.owner, rows=0)
        migration = MigrationCharge(1, ())
        last_tip = (2**128 - 1) // 2 - 25000000
        self.assertEqual(check_mode(header, None, 0, last_tip, 1, migration=migration), "full")
        for tip in (last_tip + 1, 2**127):
            with self.subTest(tip=tip):
                with self.assertRaisesRegex(ValueError, "score bond overflow"):
                    check_mode(header, None, 0, tip, 1, migration=migration)
                self.assertEqual(check_mode(rowless, None, 0, tip, 0), "rowless")

    def test_conservation_checks_deposits_and_mining_due_leaves(self):
        book = Ledger({self.owner: Account(15000000, self.master.rule)})
        account, grant = open_grant(self.owner, digest(88), book.accounts[self.owner],
                                    self.miner.public, 10000000, 1000)
        book.accounts[self.owner] = account
        book.save_mining_grant(self.owner, grant)
        self.assertEqual(book.total, 15000000)
        drift = book.copy()
        drift.accounts[self.owner] = replace(account, balance=account.balance + 1, locked=account.locked - 1)
        with self.assertRaisesRegex(ValueError, "locked deposit reconciliation"):
            _ = drift.total

        locked, (event,) = reserve_lock(grant, 1000000, 509, ())
        book.reserve_mining_bond(locked, event)
        self.assertEqual(book.total, 15000000)
        due = (21, u64(event.due) + u8(26) + event.subject_key)
        for remove in (lambda copy: copy.values.pop(due),
                       lambda copy: copy.mining_due.pop((event.due, event.owner))):
            copy = book.copy()
            remove(copy)
            with self.assertRaisesRegex(ValueError, "mining return index"):
                _ = copy.total
        copy = book.copy()
        copy.values.pop(due)
        copy.mining_due.clear()
        with self.assertRaisesRegex(ValueError, "mining return reconciliation"):
            _ = copy.total

    def test_founding_last_return_closes_a_revoked_grant(self):
        terms = rewards.Terms(100, 2500, 1000000, 2000000, 4000000, 1000000)
        other = digest(77)
        for safety in (terms, None):
            book = Ledger({self.owner: Account(15000000, self.master.rule), other: Account(5)},
                          safety_terms=safety)
            account, grant = open_grant(self.owner, digest(88), book.accounts[self.owner],
                                        self.miner.public, 10000000, 1000)
            book.accounts[self.owner] = account
            book.save_mining_grant(self.owner, grant)
            events = ()
            for bond, height in ((1000000, 509), (2000000, 511)):
                grant, events = reserve_lock(grant, bond, height, events)
                book.reserve_mining_bond(grant, events[-1])
            _, grant = close_grant(grant, grant.id, account, events)
            book.save_mining_grant(self.owner, grant)
            total = book.total
            first, last = (event.due for event in events)
            book.process_due(first)
            self.assertEqual((book.mining_grant(self.owner).revoked,
                              book.mining_grant(self.owner).locked), (True, 2000000))
            book.process_due(last)
            self.assertEqual(book.total, total)
            self.assertEqual(book.accounts[other], Account(5))
            owner = book.accounts[self.owner]
            if safety is None:
                self.assertEqual(book.mining_grant(self.owner).locked, 0)
                self.assertEqual(owner, account)
                continue
            self.assertIsNone(book.mining_grant(self.owner))
            self.assertEqual((owner.balance, owner.locked),
                             (account.balance + 10000000 + grant.deposit, account.locked - grant.deposit))

    def test_twenty_five_locks_parent_check_and_recovery(self):
        amount = self.peak_bond
        for limit in (25 * amount, 26 * amount - 1, 26 * amount):
            grant = self.grant(limit)
            events = ()
            for height in range(200, 225):
                header, proof = self.award_header(height, grant)
                current = Backing(grant, 0)
                grant, events = lock(header, proof, self.peak, 0, current, current, events)
            self.assertEqual((len(events), grant.locked), (25, 251250000000))
            next_header, proof = self.award_header(225, grant)
            post, after = mature_return(grant, events, events[0], 225)
            self.assertGreaterEqual(post.free, amount)
            if limit < 26 * amount:
                with self.assertRaisesRegex(ValueError, "mining grant backing"):
                    lock(next_header, proof, self.peak, 0, Backing(grant, 0), Backing(post, 0), after)
                later, proof = self.award_header(226, post)
                post2, after2 = mature_return(post, after, after[0], 226)
                self.assertEqual(len(lock(later, proof, self.peak, 0, Backing(post, 0),
                                          Backing(post2, 0), after2)[1]), 24)
            else:
                locked, next_events = lock(next_header, proof, self.peak, 0,
                                           Backing(grant, 0), Backing(post, 0), after)
                self.assertEqual((len(next_events), locked.free), (25, amount))
        self.assertEqual((Fraction(amount, 100000000), Fraction(25 * amount, 100000000),
                          Fraction(26 * amount, 100000000)),
                         (Fraction("100.5"), Fraction("2512.5"), Fraction("2613")))

    def test_filing_collection_equality_undo_and_theft_bound(self):
        amount = self.peak_bond
        grant = self.grant(2 * amount)
        target, proof = self.award_header(200, grant)
        alternate = score_header(200, self.owner, rows=0)
        origin = Backing(grant, 0)
        target_id, alternate_id = digest(90), digest(91)
        args = (target, target_id, proof, self.peak, 0, alternate, alternate_id, self.owner)
        orphan, events = lock(target, proof, self.peak, 0, origin, origin, ())
        with self.assertRaisesRegex(ValueError, "orphan score lock"):
            settle_filing(*args, True, origin, Backing(orphan, 0), events)
        equality = settle_filing(*args, False, origin, origin, ())
        self.assertEqual((equality.grant, equality.reporter_credit, equality.deposit_return, equality.burned),
                         (grant, None, 0, 100000))
        loss = settle_filing(*args, True, origin, origin, ())
        self.assertEqual((loss.grant.free, loss.reporter_credit, loss.deposit_return, loss.burned),
                         (amount, (300, self.owner, 2512500000), 100000, 7537500000))
        tipped, tipped_proof = self.award_header(201, self.grant(2 * amount), tips=11)
        tipped_alt = score_header(201, self.owner, rows=0)
        tipped_result = settle_filing(tipped, digest(92), tipped_proof, self.peak, 11, tipped_alt, digest(93),
                                      digest(94), True, origin, origin, ())
        self.assertEqual((tipped.bond, tipped_result.reporter_credit[-1], tipped_result.burned),
                         (10050000022, 2512500005, 7537500017))
        self.assertEqual(split_forfeiture(tipped.bond), (2512500005, 7537500017))
        short = Backing(self.grant(amount - 1), 0)
        with self.assertRaisesRegex(ValueError, "mining grant backing"):
            settle_filing(*args, True, origin, short, ())
        for changed in (score_header(201, self.owner), score_header(200, self.owner, parent=digest(123)),
                        score_header(200, self.owner, net=b"\x02" + bytes(7))):
            with self.assertRaisesRegex(ValueError, "filing sibling"):
                settle_filing(target, target_id, proof, self.peak, 0, changed, alternate_id, self.owner,
                              True, origin, origin, ())
        honest, honest_proof = self.award_header(202, loss.grant)
        backed = Backing(loss.grant, 0)
        locked, events = lock(honest, honest_proof, self.peak, 0, backed, backed, ())
        self.assertEqual(locked.free, 0)
        returned, none = mature_return(locked, events, events[0], 227)
        self.assertEqual((returned.free, returned.remaining, none), (amount, amount, ()))
        next_target, second_proof = self.award_header(228, returned)
        snapshot = Backing(returned, 0)
        second = settle_filing(next_target, digest(110), second_proof, self.peak, 0,
                               score_header(228, self.owner, rows=0), digest(111), self.owner,
                               True, snapshot, snapshot, ())
        self.assertEqual((second.grant.free, second.grant.remaining), (0, 0))
        self.assertEqual(loss.burned + loss.reporter_credit[-1] + second.burned + second.reporter_credit[-1],
                         grant.limit)
        with self.assertRaisesRegex(ValueError, "mining grant backing"):
            check_backing(next_target, second_proof, amount, Backing(second.grant, 0))

    def test_v6_migration_filing_credits_under_replacement_terms(self):
        height = 10081
        grant = self.grant(60000000)
        backing = Backing(grant, 0)
        target, proof = self.award_header(height, grant, reward=0)
        replacement = score_header(height, self.owner)
        result = settle_filing(target, digest(90), proof, 0, 0, replacement, digest(91),
                               self.owner, True, backing, backing, (),
                               origin=LiabilityRules(maturity=99),
                               current=LiabilityRules(reporter_denominator=5, filing_deposit=100001))
        self.assertEqual((target.bond, result.reporter_credit, result.deposit_return, result.burned),
                         (50000000, (10181, self.owner, 12500000), 100001, 37500000))

    def test_setup_funding_revoke_return_close_and_maturity(self):
        amount = self.peak_bond
        first_use = grant_setup_quote(False)
        installed = grant_setup_quote(True)
        self.assertEqual((first_use.signed_bytes, first_use.units, first_use.deposit), (7471, 404096, 2172000))
        self.assertEqual((installed.signed_bytes, installed.units), (5485, 372320))
        self.assertTrue(installed.units <= 400000 < first_use.units)
        deposit, fees = first_use.deposit, first_use.units
        target = amount + deposit + fees
        self.assertEqual((payments_needed(amount), payments_needed(target)), (402, 403))
        for matured in (402, 403):
            self.assertEqual(matured * 25000000 >= target, matured == 403)
        pay_at = 403
        self.assertEqual((maturity_height(1), maturity_height(18), maturity_height(19), maturity_height(pay_at)),
                         (101, 118, 119, 503))
        prior = Account(balance=402 * 25000000, auth=self.master.rule, epoch=3, locked=5100)
        unlock = maturity_height(pay_at)
        entries = {state_key(1, self.owner): prior.encode()}
        for space, key, value in schedule_credit(entries, unlock, self.owner, 25000000):
            entries[state_key(space, key)] = value
        with self.assertRaisesRegex(ValueError, "credit not due"):
            mature(entries, unlock - 1, self.owner, prior)
        with self.assertRaisesRegex(ValueError, "grant setup funds"):
            open_grant(self.owner, digest(88), replace(prior, balance=prior.balance-fees),
                       self.miner.public, amount, 1000)
        ledger, account = mature(entries, unlock, self.owner, prior)
        self.assertEqual((len(ledger), account.balance), (1, 403 * 25000000))
        after_fees = replace(account, balance=account.balance - fees)
        funded, grant = open_grant(self.owner, digest(88), after_fees, self.miner.public, amount, 1000)
        self.assertEqual((grant.deposit, len(grant.encode()), funded.balance, funded.locked, grant.free),
                         (deposit, 2140, 22423904, 2177100, amount))
        self.assertEqual(Grant.decode(self.owner, grant.encode()), grant)
        with self.assertRaisesRegex(ValueError, "grant depositor"):
            Grant.decode(digest(0), grant.encode())
        with self.assertRaisesRegex(ValueError, "grant setup funds"):
            open_grant(self.owner, grant.id, replace(after_fees, balance=amount+deposit-1),
                       self.miner.public, amount, 1000)
        with self.assertRaisesRegex(ValueError, "key reused"):
            open_grant(self.owner, grant.id, after_fees, self.master.public, amount, 1000)
        with self.assertRaisesRegex(ValueError, "grant setup"):
            open_grant(self.owner, grant.id, after_fees, self.miner.public, amount, 1000, grant)
        header, proof = self.award_header(503, grant)
        ok = Backing(grant, 3)
        with self.assertRaisesRegex(ValueError, "mining grant backing"):
            lock(header, proof, self.peak, 0, Backing(None, 3), ok, ())
        next_header, next_proof = self.award_header(504, grant)
        locked, events = lock(next_header, next_proof, self.peak, 0, ok, ok, ())
        updated, revoked = close_grant(locked, grant.id, funded, events)
        self.assertEqual((updated, revoked.revoked), (funded, True))
        with self.assertRaisesRegex(ValueError, "already revoked"):
            close_grant(revoked, grant.id, updated, events)
        returned, remaining = mature_return(revoked, events, events[0], 529)
        recovered, deleted = close_grant(returned, grant.id, replace(updated, epoch=4), remaining)
        self.assertEqual((recovered.balance, recovered.locked, recovered.epoch, deleted),
                         (amount + deposit + 22423904, 5100, 4, None))
        self.assertEqual(2000 + 16 * 5485 + 64 * (32 + 2211) + 64 * (32 + 2140), 372320)
        self.assertEqual(2000 + 16 * 3516 + 64 * (32 + 2211) + 64 * (32 + 2140), 340816)
        self.assertEqual(2000 + 16 * 3516 + 64 * (32 + 2140), 197264)
        self.assertEqual((64752 + 64*2172 + 8512, 64752 + 64*2243), (212272, 208304))

    def test_migration_lock_and_settlement_arithmetic(self):
        grant = self.grant(50000000)
        header, proof = self.award_header(10081, grant, reward=0)
        balance = Backing(grant, 0)
        locked, events = lock(header, proof, 0, 0, balance, balance, ())
        self.assertEqual((header.bond, header.height + LiabilityRules().finality, events[0].due),
                         (50000000, 10105, 10106))
        self.assertEqual(mature_return(locked, events, events[0], 10106), (grant, ()))
        self.assertEqual((17 * 25000000 + 25385802, 17 * 25000000 + 25385802 + 25771604, 19 * 25000000),
                         (450385802, 476157406, 475000000))
        self.assertEqual((8192 + 1100, 25000000 + self.peak // 8 + 11, 25000000 + 11),
                         (9292, 650000011, 25000011))
        self.assertEqual(block_awards(385802, 0), (25048225, 337577, 25385802))
        self.assertEqual(apportion(337577, (6, 5))["pay"], [184133, 153444])
        self.assertEqual(apportion(5, (1, 1, 2))["pay"], [1, 1, 3])
        self.assertEqual(apportion(5, (1, 1, 1, 1))["pay"], [2, 1, 1, 1])
        self.assertEqual((Fraction(120 * 100000, 10**8), Fraction(52560 * 100000, 10**8)),
                         (Fraction("0.12"), Fraction("52.56")))
