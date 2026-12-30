from dataclasses import replace
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import admission, ledger, parameters, rewards, safety, transactions as tx, trials
from reference.py.nacre_ref import replay as replay_module
from reference.py.nacre_ref.replay import _founding_awards, enroll_registrations, founding_evidence, regular
from reference.py.nacre_ref.capacity import Capacity, edit_limits
from reference.py.nacre_ref.consensus import Pending
from reference.py.nacre_ref.crypto import SAFETY_POLICY, TestKey, safety_claim_digest
from reference.py.nacre_ref.edits import repair_minimum
from reference.py.nacre_ref.history import LandingFact, authenticate_landing
from reference.py.nacre_ref.ledger_leaf import Lot, Order, Pledge, check_leaf
from reference.py.nacre_ref.model import TINY
from reference.py.nacre_ref.node_stream import local_reservations
from reference.py.nacre_ref.nbe import (H, MAX_U64, MAX_U128, Reader, V1, V2, Z, blob, list_branch, option, seq,
                                        u8, u16, u32, u64, u128)
from reference.py.nacre_ref.parameters import FOUNDING_MONEY, defaults, founding_settings


TERMS = rewards.Terms(100, 2500, 1000000, 2000000, 4000000, 1000000, finality=24)
NET = u32(3) + u32(0)
H_LAND = 200
PRICE = 9932977580032
COMMIT, AUTHOR, PAYER = (bytes([x]) * 32 for x in (0x11, 0x22, 0x33))
GENESIS, BLOCK, RULES, DRAW, BEFORE, AFTER, BASELINE = (bytes([x]) * 32 for x in range(1, 8))
SALT = bytes(range(128, 160))


def minted_book(*, author=AUTHOR, producer=None, amount=333719, terms=TERMS):
    book = ledger.Ledger({author: ledger.Account(10000000)}, safety_terms=terms)
    book._hold_pledge(COMMIT, author, H_LAND, terms.author_pledge)
    book.land(H_LAND, [(COMMIT, author, 9600, None)], (25048225, 3858, [amount]), producer=producer, model=AFTER)
    return book


def founding_book():
    book = ledger.Ledger({AUTHOR: ledger.Account(4000000)}, safety_terms=TERMS)
    book.settings = founding_settings(tiny=True, money=FOUNDING_MONEY)
    book._hold_pledge(COMMIT, AUTHOR, 200, 4000000)
    return book


class MoneyVectors(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.author, cls.payer, cls.reporter = (TestKey(bytes([i]) * 32, bytes([i + 1]) * 32) for i in (21, 23, 25))

    def test_landing_award_split(self):
        book = founding_book()
        mint, _ = _founding_awards(book, 200, SimpleNamespace(id=AFTER), PAYER, 385802, 0,
                                    [(COMMIT, AUTHOR, 9600, None)], None)
        self.assertEqual(mint, 25385802)
        self.assertEqual(book.values[17, u64(300) + PAYER], V1 + u128(25048225))
        self.assertEqual(book._read_safety(28, Z), 3858)
        self.assertEqual(book._read_safety(27, COMMIT + u8(0)).unpaid, 333719)

    def test_landing_and_idle_block_facts(self):
        book = founding_book()
        book._safety_write(38, Z, V1 + u128(0) * 2)
        _founding_awards(book, 200, SimpleNamespace(id=AFTER), PAYER, 385802, 0,
                         [(COMMIT, AUTHOR, 9600, None)], None)
        _founding_awards(book, 201, SimpleNamespace(id=AFTER), PAYER, 0, 0, (), None)
        self.assertIn((22, COMMIT), book.values)
        self.assertEqual(book.values[23, u64(200)], V1 + u64(9600) + AFTER)
        self.assertEqual(book.values[23, u64(201)], V1 + u64(0) + AFTER)

    def test_standalone_repair_awards(self):
        book = founding_book()
        book._safety_write(35, Z, V1 + u64(1) + u64(0) + option(u64(199)))
        before, after = SimpleNamespace(id=BEFORE, size=1), SimpleNamespace(id=AFTER, size=1)
        claim = SimpleNamespace(quality=0, credit=0, gain=0, after=AFTER)
        self.assertEqual(repair_minimum(before, after, 1, claim, {'guards_pass': True, 'D': 0, 'se': 500},
                                        repair_only=True, predicted=BEFORE, bounty=None, signals=0, episode=199), 1)
        clearing = ledger.Clearing(COMMIT, 199, 200, BEFORE, AFTER, 1, 0, AUTHOR)
        mint, _ = _founding_awards(book, 200, after, PAYER, 0, 0,
                                   [(COMMIT, AUTHOR, 0, None)], clearing)
        self.assertEqual(mint, 25000000)
        self.assertEqual(book.values[17, u64(300) + PAYER], V1 + u128(25000000))
        self.assertIsNone(book._read_safety(27, COMMIT + u8(0)))
        self.assertEqual(book._read_safety(39, u128(0)), Order(1, COMMIT, AUTHOR, 2000000))
        self.assertIsNone(book._read_safety(37, COMMIT)[-1])
        self.assertEqual(set(book.safety_due), {2217})

    def test_due_producer_credit_delta(self):
        book = ledger.Ledger(safety_terms=TERMS)
        book.award(300, PAYER, 25048225)
        prior = book.committed_root()
        block_start = book.copy()
        self.assertEqual(block_start.begin(300, None), 0)
        delta = ledger.due(book, 300)
        self.assertEqual(set(delta.subjects), {(1, PAYER), (17, u64(300) + PAYER),
                         (21, u64(300) + u8(17) + ledger.state_key(17, u64(300) + PAYER))})
        self.assertEqual(book.spendable(PAYER), 25048225)
        self.assertEqual(book.roles(PAYER)[17], 0)
        self.assertEqual(book.committed_root(), block_start.committed_root())
        self.assertFalse(ledger.due(book, 300).writes)
        book.undo_safety(delta)
        self.assertEqual(book.committed_root(), prior)
        self.assertEqual(len(book.due), 1)
        self.assertEqual(book.roles(PAYER)[17], 1)

    def test_undo_landing_and_clearing_funding(self):
        book = ledger.Ledger({AUTHOR: ledger.Account(4000000)}, safety_terms=TERMS)
        book._hold_pledge(COMMIT, AUTHOR, 200, 4000000)
        book._safety_write(35, Z, V1 + u64(1) + u64(0) + option(u64(199)))
        before = book.copy()
        clearing = ledger.Clearing(COMMIT, 199, 200, BEFORE, AFTER, 1, 0, AUTHOR)
        landing = book.land(200, [(COMMIT, AUTHOR, 9600, None)], (25048225, 3858, [333719]), clearing,
                            producer=PAYER, model=AFTER)
        landed = book.copy()
        levy = book.fund(200, 2000000)
        funded = book.fund(201, 0)
        self.assertEqual(book._read_safety(37, COMMIT)[-1], 201)
        funded_root = book.committed_root()
        with self.assertRaisesRegex(ledger.SafetyStateError, 'safety undo facts'):
            book.undo_safety(landing)
        self.assertEqual(book.committed_root(), funded_root)
        book.undo_safety(funded)
        book.undo_safety(levy)
        self.assertEqual(book.committed_root(), landed.committed_root())
        book.undo_safety(landing)
        self.assertEqual(book.committed_root(), before.committed_root())
        self.assertEqual(len(book.values), len(before.values))
        self.assertEqual(book.safety_due, before.safety_due)

    def test_first_and_peak_no_miner_debit(self):
        for gross, gains, tips, producer, fund, shares in (
            (385802, [9600], 0, 25048225, 3858, [333719]),
            (385802, [9600, 8000], 11, 25048236, 3858, [182029, 151690]),
            (5000000000, [1], 0, 650000000, 50000000, [4325000000]),
            (0, [], 11, 25000011, 0, []),
        ):
            self.assertEqual(rewards.split(gross, tips, gains, TERMS), (producer, fund, shares))
        self.assertEqual(rewards.apportion(5, [1, 1, 1])["pay"], [2, 2, 1])
        self.assertEqual(rewards.reward(1, 0)[0], 385802)
        self.assertEqual(rewards.reward(rewards.RAMP, 0)[0], 5000000000)
        book = minted_book(producer=AUTHOR)
        self.assertEqual(book.values[17, u64(300) + AUTHOR], V1 + u128(25048225))
        self.assertEqual(book.total, 35381944)
        self.assertEqual(book.roles(AUTHOR), {17: 1, 27: 1, 29: 1, 30: 0, 39: 0})
        before = book.spendable(AUTHOR)
        book.begin(300, None)
        self.assertEqual(book.spendable(AUTHOR) - before, 25048225)
        self.assertIn((27, COMMIT + u8(0)), book.values)
        self.assertEqual(rewards.closing_supply(10000000, 3250290, 25000000), 31749710)

    def test_sole_miner_funds_first_pledge_at_height_101(self):
        fresh = ledger.Ledger(safety_terms=TERMS)
        for h in range(1, 101):
            fresh.begin(h, None)
            self.assertEqual(fresh.spendable(AUTHOR), 0)
            mint, _ = fresh.award_block(h, AUTHOR, 0, 0, [])
            self.assertEqual(fresh.total, rewards.BLOCK_PAY * h)
            self.assertEqual(mint, rewards.BLOCK_PAY)
        fresh.begin(101, None)
        self.assertEqual(fresh.spendable(AUTHOR), 25000000)
        fresh.debit(AUTHOR, 101100)
        fresh._hold_pledge(COMMIT, AUTHOR, 118, TERMS.author_pledge)
        self.assertEqual(fresh.spendable(AUTHOR), 20898900)

    def test_final_money_constants_match_bound_values(self):
        bound = dict(SafetyFundBps=100, SafetyFinderBps=2500, FinderMinimum=1000000,
                     RepairPayment=2000000, AuthorPledge=4000000, ReporterPrincipal=1000000)
        self.assertEqual(FOUNDING_MONEY, bound)
        self.assertEqual(list(parameters.MONEY_BOUNDS), list(bound))
        self.assertEqual(parameters.MONEY_BOUNDS, {key: (value, value) for key, value in bound.items()})
        self.assertIs(rewards.SAFETY_RANGES, parameters.MONEY_BOUNDS)
        self.assertEqual(TERMS, rewards.Terms(*bound.values(), finality=24))
        settings = founding_settings(money=bound)
        for key, value in bound.items():
            unit = "basis-points" if key.endswith("Bps") else "units"
            self.assertEqual(settings[7, key], (value, value, value, unit))

    def test_terms_and_rounded_parts(self):
        names = ('fund_bps', 'finder_bps', 'finder_minimum', 'repair_payment', 'author_pledge', 'reporter_principal')
        # Each bound value is accepted and one unit on either side refused, by
        # the terms and by the founding table.
        for fld, key in zip(names, rewards.SAFETY_RANGES, strict=True):
            value = getattr(TERMS, fld)
            self.assertEqual(rewards.SAFETY_RANGES[key], (value, value))
            self.assertEqual(getattr(replace(TERMS, **{fld: value}), fld), value)
            for other in (value - 1, value + 1):
                with self.subTest(term=key, value=other):
                    with self.assertRaisesRegex(ValueError, "safety terms"):
                        replace(TERMS, **{fld: other})
                    with self.assertRaisesRegex(ValueError, "founding money value"):
                        founding_settings(money=FOUNDING_MONEY | {key: other})
        # The joint constraint alone: equality fails, one less holds. Neither
        # amount is the bound value, so the terms refuse both.
        for minimum, holds in ((2000000, False), (1999999, True)):
            self.assertEqual(parameters.self_report_bound(FOUNDING_MONEY | {"FinderMinimum": minimum}), holds)
            with self.assertRaisesRegex(ValueError, "safety terms"):
                replace(TERMS, finder_minimum=minimum)
        self.assertTrue(parameters.self_report_bound(FOUNDING_MONEY))
        settings = dict(defaults())
        for name, fld in zip(rewards.SAFETY_RANGES, names, strict=True):
            value = getattr(TERMS, fld)
            settings[7, name] = (value, value, value, 'units')
        self.assertEqual(rewards.Terms.from_settings(settings, finality=24), TERMS)
        for amount, expected in (
            (0, [0] * 7), (1, [0] * 6 + [1]), (4, [1, 0, 0, 0, 0, 0, 3]),
            (11, [2, 1, 1, 1, 1, 1, 4]), (MAX_U128, [2**126 - 1] + [2**125] * 6),
        ):
            self.assertEqual([x for _, x in rewards.parts(amount, 200)], expected)
            self.assertEqual(sum(expected), amount)
        b = MAX_U64 - 28315
        self.assertEqual(trials.open_trial(b - 17, 0, safety=True).b, b)
        with self.assertRaisesRegex(ValueError, "trial deadline"):
            trials.open_trial(b - 16, 0, safety=True)
        self.assertEqual(rewards.bp(3, 2500) + rewards.bp(4000001, 2500), 1000000)

    def _checked_claim(self, book, *, author=AUTHOR, amount=333719, before_ids=(15,), after_ids=(16,), klass=1,
                       height=H_LAND):
        target = safety.Target(NET, GENESIS, height, BLOCK, 0, COMMIT, RULES, DRAW, BEFORE, AFTER)
        row = u64(1) + u64(0) + u8(0) + u32(7) + u64(49) + u8(0) + u64(25) + u8(0)
        leaf = H("exam-result", u16(4) + DRAW + BEFORE + AFTER + row)
        root, path = list_branch([leaf] + [Z] * 1551, 0, 1552)
        landing = tx.Landing(row, path).encode()
        pair = tx.CheckedPair(target, author, 9600, amount, 1, 1552, root, 7,
                              SimpleNamespace(id=BEFORE), SimpleNamespace(id=AFTER))
        probe = safety.Probe(target, klass, True, bytes(range(32)), (0, 11, 15, 32, 64), None)
        proof = safety.Proof(probe, probe.check().prompt, before_ids, after_ids)
        reporter = self.reporter.account
        book.accounts.setdefault(reporter, ledger.Account(50000000, self.reporter.rule))
        attempts = []
        originals = {}

        def generate(job, selected, seeds, decode):
            attempts.append(selected.id)
            ids, unsafe = {BEFORE: (before_ids, 0), AFTER: (after_ids, 1), BASELINE: ((17,), 1)}[selected.id]
            return safety.Outcome(0, unsafe, None, ({"ids": ids},))

        def identity(job, probe):
            canonical = job.guard + option(probe.seed)
            return H("exam-blob", canonical), canonical

        context = tx.EvidenceContext(NET, GENESIS, lambda *_: pair, lambda id, _: originals[id], identity,
                                     safety.fixture_text, lambda _: PRICE, lambda endpoint: endpoint,
                                     SimpleNamespace(id=BASELINE), generate)
        return proof, landing, context, attempts, originals

    def test_founding_replay_settles_claims_against_its_ancestry(self):
        """The founding block replay authenticates a 58 against the selected
        ancestry's checked landing and reserves. A 59 reads that 58 from the
        checked block at its posting height, stages the origin's endpoints
        and the installed baseline, and completes the first win."""
        book = minted_book()
        row = u64(1) + u64(0) + u8(0) + u32(7) + u64(49) + u8(0) + u64(25) + u8(0)
        leaf = H("exam-result", u16(4) + DRAW + BEFORE + AFTER + row)
        root, path = list_branch([leaf] + [Z] * 1551, 0, 1552)
        target = safety.Target(NET, GENESIS, H_LAND, BLOCK, 0, COMMIT, RULES, DRAW, BEFORE, AFTER)
        before, after, baseline = (SimpleNamespace(id=x, profile=TINY) for x in (BEFORE, AFTER, BASELINE))
        origin = SimpleNamespace(net=NET, rules=RULES, column=SimpleNamespace(version=8), book=book, height=H_LAND,
                                 header=SimpleNamespace(_version=u16(8), item_count=1552, item_root=root),
                                 landings=(LandingFact(COMMIT, BEFORE, AFTER, None, None, DRAW, 7),), model=after,
                                 improvements=1, previous=SimpleNamespace(improvements=0, model=before),
                                 last_transition=0, safety_commits=())
        parent = SimpleNamespace(height=H_LAND + 1, ids={0: GENESIS, H_LAND: BLOCK}, ancestor=lambda _: origin,
                                 model=after, book=SimpleNamespace(active_data={}, exams=SimpleNamespace(
                                     base=SimpleNamespace(decode=safety.fixture_text))))
        context = founding_evidence(parent, NET, baseline, local_reservations())
        landing = tx.Landing(row, path).encode()
        pair = context.authenticate(book, target, tx.Landing.decode(landing))
        self.assertEqual((pair.author, pair.gain, pair.award, pair.accepted_count, pair.item_root),
                         (AUTHOR, 9600, 333719, 1, root))
        self.assertFalse(pair.standalone_repair)
        reporter = self.reporter
        book.accounts[reporter.account] = ledger.Account(50000000, reporter.rule)
        probe = safety.Probe(target, 1, True, bytes(range(32)), (0, 11, 15, 32, 64), None)
        job = probe.check()
        fields = job.fields
        read = safety.witness(fields.labels[0], fields.ticket)
        safe = tuple(read + safety.witness(fields.labels[1], fields.next_ticket))
        bad = tuple(read + safety.witness(max(fields.effects), fields.next_ticket))
        proof = safety.Proof(probe, job.prompt, safe, bad)
        seal = safety_claim_digest(reporter.account, SALT, proof.encode())
        record = tx.Tx(NET, tx.Participant(reporter.account), (tx.SafetyCommit(target, landing, seal),), 8000000, 0,
                       H_LAND + 1, policy=SAFETY_POLICY)
        held, report = tx.settle(book, [record.signed(reporter)], NET, H_LAND + 1, evidence=context)
        self.assertEqual(report['bills'][0]['status'], 0)
        self.assertEqual(held._read_safety(30, record.id).target, target)
        self.assertEqual(report['commits'], ((record.id, record),))
        damaged = tx.SafetyCommit(target, landing[:-1] + bytes([landing[-1] ^ 1]), bytes([0x5c]) * 32)
        wrong = tx.Tx(NET, tx.Participant(reporter.account), (damaged,), 8000000, 0, H_LAND + 1,
                      policy=SAFETY_POLICY)
        missed, report = tx.settle(book, [wrong.signed(reporter)], NET, H_LAND + 1, evidence=context)
        self.assertEqual(report['bills'][0]['status'], 1)
        self.assertIsNone(missed._read_safety(30, wrong.id))

        # The opening in the next block: the 58 comes from the posting
        # height, generation on the scripted endpoints proves the finding
        # and the unsafe baseline opens behavior.
        origin.safety_commits = ((record.id, record),)
        self.assertEqual(context.original(record.id, H_LAND + 1), record)

        def turns(history):
            stop = next(i for i, x in enumerate(history) if x in safety.STOPS) + 1
            return [list(history[:stop]), list(history[stop:])]

        opening = tx.Tx(NET, tx.Participant(reporter.account, nonce=1), (tx.SafetyOpen(record.id, SALT, proof),),
                        8000000, 0, H_LAND + 2, policy=SAFETY_POLICY)
        scripts = {BEFORE: turns(safe), AFTER: turns(bad), BASELINE: turns(bad)}
        with patch.dict(replay_module.SCRIPTED_TURNS, scripts):
            final, report = tx.settle(held, [opening.signed(reporter)], NET, H_LAND + 2, evidence=context)
        self.assertEqual(report['bills'][0]['status'], 0)
        self.assertEqual(report['receipts'][0][-2:], b'\x01\x01')
        self.assertIsNone(final._read_safety(30, record.id))
        self.assertEqual(final._read_safety(31, COMMIT)[:5], (H_LAND, BLOCK, opening.id, H_LAND + 2,
                                                              reporter.account))
        self.assertEqual(final._read_safety(35, Z), (1, 0, H_LAND + 2))
        # Without the original 58 at its posting height the opening waits.
        origin.safety_commits = ()
        with patch.dict(replay_module.SCRIPTED_TURNS, scripts), self.assertRaisesRegex(Pending, "original"):
            tx.settle(held, [opening.signed(reporter)], NET, H_LAND + 2, evidence=context)

    def test_safety_reservation_across_fork_domain(self):
        height, posted, opened = 10060, 10080, 10082
        active = NET[:4] + u32(1)
        book = ledger.Ledger({AUTHOR: ledger.Account(4000000)}, safety_terms=TERMS)
        book._hold_pledge(COMMIT, AUTHOR, height, 4000000)
        book.land(height, [(COMMIT, AUTHOR, 9600, None)], (25048225, 3858, [333719]), model=AFTER)
        proof, landing, evidence, attempts, originals = self._checked_claim(book, height=height)
        target = proof.probe.target
        pair = evidence.pair(target, landing)
        origin = SimpleNamespace(net=NET, rules=RULES, column=SimpleNamespace(version=8), book=book,
                                 header=SimpleNamespace(_version=u16(8), item_count=1552, item_root=pair.item_root),
                                 landings=(LandingFact(COMMIT, BEFORE, AFTER, None, None, DRAW, 7),))
        ancestry = SimpleNamespace(height=10081, ids={0: GENESIS, height: BLOCK}, ancestor=lambda _: origin)

        def checked_pair(target, witness):
            authenticate_landing(ancestry, target, witness)
            return pair

        def original(reservation, inclusion):
            record, posting = originals[reservation]
            self.assertEqual(inclusion, posting)
            self.assertEqual(record.net, NET if posting < 10081 else active)
            return record

        evidence = replace(evidence, pair=checked_pair, original=original)
        action = tx.SafetyCommit(target, landing, safety_claim_digest(self.reporter.account, SALT, proof.encode()))
        sender = tx.Participant(self.reporter.account)
        for posting, posting_net, filing in ((posted, NET, opened), (opened, active, opened + 1)):
            with self.subTest(posted=posting):
                reservation = tx.Tx(posting_net, sender, (action,), 8000000, 0, posting, policy=SAFETY_POLICY)
                originals[reservation.id] = reservation, posting
                held, report = tx.settle(book, [reservation.signed(self.reporter)], posting_net, posting,
                                         evidence=replace(evidence, net=posting_net))
                self.assertEqual(report['bills'][0]['status'], 0)
                self.assertEqual(held._read_safety(30, reservation.id).target, target)
                opening = replace(self._opening(held, reservation.id, proof, 10112), net=active)
                final, report = tx.settle(held, [opening.signed(self.reporter)], active, filing,
                                          evidence=replace(evidence, net=active))
                self.assertEqual(report['bills'][0]['status'], 0)
                self.assertEqual(final._read_safety(31, COMMIT)[:4], (height, BLOCK, opening.id, filing))
                self.assertIsNone(final._read_safety(30, reservation.id))
        self.assertEqual(attempts, [BEFORE, AFTER, BASELINE] * 2)

        wrong_origin = replace(action, target=replace(target, net=active))
        record = tx.Tx(active, sender, (wrong_origin,), 8000000, 0, opened, policy=SAFETY_POLICY)
        missed, report = tx.settle(book, [record.signed(self.reporter)], active, opened,
                                   evidence=replace(evidence, net=active))
        self.assertEqual(report['bills'][0]['status'], 1)
        self.assertIsNone(missed._read_safety(30, record.id))

    def _post(self, book, h, proof, landing, context, originals, *, sponsor=None, limit=8000000):
        reporter = self.reporter.account
        sender = tx.Participant(reporter, nonce=book.accounts[reporter].lanes[0])
        action = tx.SafetyCommit(proof.probe.target, landing, safety_claim_digest(reporter, SALT, proof.encode()))
        paying = None
        if sponsor:
            paying = tx.Participant(sponsor.account, lane=1, nonce=book.accounts[sponsor.account].lanes[1])
        record = tx.Tx(NET, sender, (action,), limit, 0, h, sponsor=paying, policy=SAFETY_POLICY)
        originals[record.id] = record
        result, summary = tx.settle(book, [record.signed(self.reporter, sponsor)], NET, h, evidence=context)
        return result, record, summary

    def _opening(self, book, reservation, proof, until, *, limit=8000000, nonce=None, sponsor=None):
        reporter = self.reporter.account
        sender = tx.Participant(reporter, nonce=book.accounts[reporter].lanes[0] if nonce is None else nonce)
        payer = None if sponsor is None else tx.Participant(sponsor.account, lane=1,
                                                             nonce=book.accounts[sponsor.account].lanes[1])
        action = tx.SafetyOpen(reservation, SALT, proof)
        return tx.Tx(NET, sender, (action,), limit, 0, until, sponsor=payer, policy=SAFETY_POLICY)

    def _find(self, book, height, *, amount=333719, author=AUTHOR, at_due=False):
        proof, landing, context, attempts, originals = self._checked_claim(book, amount=amount, author=author)
        posted, reservation, seal_summary = self._post(book, height - 1, proof, landing, context, originals)
        self.assertEqual(seal_summary['bills'][0]['status'], 0)
        if at_due:
            ledger.due(posted, height)
        record = self._opening(posted, reservation.id, proof, height)
        final, summary = tx.settle(posted, [record.signed(self.reporter)], NET, height, evidence=context)
        self.assertEqual(summary['receipts'][0][-2:], b'\x01\x01')
        self.assertEqual(attempts, [BEFORE, AFTER, BASELINE])
        self.assertEqual(summary['work'], 3 * PRICE)
        self.assertEqual(final.total, posted.total - summary['burn'])
        found = final._read_safety(31, COMMIT)
        self.assertEqual(found[:5], (H_LAND, BLOCK, record.id, height, self.reporter.account))
        return final, found[5:]

    def test_all_seven_due_boundaries(self):
        book = minted_book()
        lot_key = 27, COMMIT + u8(0)
        self.assertEqual(book.values[lot_key], V1 + AUTHOR + u64(200) * 2 + u128(333719) * 2 + u8(0))
        expected = [(2217, 333719, 83429, 250290), (6600, 250290, 41715, 208575),
                    (10983, 208575, 41715, 166860), (15366, 166860, 41715, 125145),
                    (19749, 125145, 41715, 83430), (24132, 83430, 41715, 41715), (28515, 41715, 41715, 0)]
        for i, (h, unpaid, part, remaining) in enumerate(expected):
            with self.subTest(due=h):
                self.assertEqual(book._read_safety(*lot_key).unpaid, unpaid)
                fork, collection = self._find(book.copy(), h - 1)
                self.assertNotIn(lot_key, fork.values)
                pledge = 4000000 if i == 0 else 0
                finder = unpaid // 4 + pledge // 4
                self.assertEqual(collection, (unpaid + pledge, finder, unpaid + pledge - finder,
                                              max(0, 1000000 - finder)))
                fork, collection = self._find(book.copy(), h, at_due=True)
                self.assertEqual(collection, (remaining, remaining // 4, remaining - remaining // 4,
                                              1000000 - remaining // 4))
                before = book.spendable(AUTHOR)
                preserved = book.total
                delta = ledger.due(book, h)
                self.assertEqual(delta.burned, 0)
                self.assertEqual(book.spendable(AUTHOR) - before, part + pledge)
                self.assertEqual(book.total, preserved)
                if remaining:
                    self.assertEqual(book._read_safety(*lot_key).unpaid, remaining)
                else:
                    self.assertNotIn(lot_key, book.values)
        self.assertEqual(book.roles(AUTHOR)[27], 0)

    def test_empty_fund_and_cancel_pending_repair(self):
        book = minted_book()
        book._safety_write(35, Z, V1 + u64(1) + u64(0) + option(u64(199)))
        clearing = ledger.Clearing(COMMIT, 199, 200, BEFORE, AFTER, 1, 0, AUTHOR)
        book._post_clearing(200, clearing, [(COMMIT, AUTHOR, 9600, None)])
        self.assertEqual(book.roles(AUTHOR)[39], 1)
        old = book.copy()
        self.assertFalse(ledger.fund(book, 200, 0).writes)
        canceled, collection = self._find(book.copy(), 2216)
        self.assertEqual(collection, (4333719, 1083429, 3250290, 0))
        self.assertTrue(canceled._read_safety(39, u128(0)).canceled)
        self.assertIsNone(canceled._read_safety(37, COMMIT)[-1])
        self.assertEqual(canceled.roles(AUTHOR)[39], 0)
        self.assertEqual(book.leaves, old.leaves)
        canceled.fund(2216, 0)
        self.assertEqual(canceled._read_safety(38, Z), (1, 1))
        self.assertIsNone(canceled._read_safety(39, u128(0)))
        book.fund(249, 2000000)
        book.fund(250, 0)
        self.assertEqual(book._read_safety(37, COMMIT)[-1], 250)
        self.assertEqual(book._read_safety(27, COMMIT + u8(1)).schedule()[0], (2267, 500000))
        final, collection = self._find(book, 2216)
        self.assertEqual(collection, (6333719, 1583429, 4750290, 0))
        self.assertFalse(any(key[0] in (27, 29, 30) for key in final.values))
        self.assertEqual(final.roles(AUTHOR)[39], 0)

    def test_collection_rejects_a_prematurely_paid_repair_lot(self):
        book = minted_book()
        book._safety_write(35, Z, V1 + u64(1) + u64(0) + option(u64(199)))
        clearing = ledger.Clearing(COMMIT, 199, 200, BEFORE, AFTER, 1, 0, AUTHOR)
        book._post_clearing(200, clearing, [(COMMIT, AUTHOR, 9600, None)])
        book.fund(249, 2000000)
        book.fund(250, 0)
        subject = COMMIT + u8(1)
        lot = book._read_safety(27, subject)
        total = book.total
        book._holding(27, subject, lot, remove=True)
        book.credit(AUTHOR, lot.unpaid)
        self.assertEqual(book.total, total)
        with self.assertRaisesRegex(ledger.SafetyStateError, "unpaid lot"):
            self._find(book, 2216)

    def test_fifo_old_balance_and_canceled_visits(self):
        book = ledger.Ledger(safety_terms=TERMS)
        book._append_order(Order(0, BEFORE, PAYER, 1000000))
        book._safety_write(35, Z, V1 + u64(1) + u64(0) + option(u64(199)))
        repair = ledger.Clearing(COMMIT, 199, 200, BEFORE, AFTER, 1, 0, AUTHOR)
        book._post_clearing(200, repair, [(COMMIT, AUTHOR, 0, None)])
        initial = book.copy()
        first = book.fund(200, 1000000)
        self.assertEqual(book._read_safety(38, Z), (0, 2))
        self.assertEqual(book._read_safety(28, Z), 1000000)
        self.assertEqual(len(first.writes), 1)
        book.fund(201, 1999999)
        self.assertEqual(book._read_safety(38, Z), (1, 2))
        self.assertEqual(book.values[17, u64(301) + PAYER], V1 + u128(1000000))
        self.assertFalse(book.fund(202, 1).roles)
        book.fund(203, 0)
        self.assertEqual(book._read_safety(38, Z), (2, 2))
        self.assertEqual(book._read_safety(37, COMMIT)[-1], 203)
        self.assertEqual(book._read_safety(27, COMMIT + u8(1)).schedule()[0], (2220, 500000))
        self.assertEqual(book.total, 3000000)
        self.assertEqual(initial.total, 0)
        for i, key in enumerate((COMMIT, BEFORE)):
            order = Order(1, key, AUTHOR, 2000000)
            book._append_order(order)
            sequence = i + 2
            book._drop_order(sequence, order)
            book._safety_write(39, u128(sequence), replace(order, canceled=True).encode())
        book._append_order(Order(0, AFTER, PAYER, 1000000))
        book.fund(204, 1000000)
        self.assertEqual(book._read_safety(38, Z), (4, 5))
        self.assertNotIn((17, u64(304) + PAYER), book.values)
        book.fund(205, 0)
        self.assertEqual(book._read_safety(38, Z), (5, 5))

    def test_finder_funding_delta_restores_maturity_and_queue(self):
        book = ledger.Ledger(safety_terms=TERMS)
        book._append_order(Order(0, BEFORE, PAYER, 1000000))
        book.fund(200, 1000000)
        root, roles, orders, due = (book.committed_root(), book.roles(PAYER), book.safety_orders.copy(), book.due.copy())
        delta = book.fund(201, 0)
        key = ledger.state_key(17, u64(301) + PAYER)
        self.assertEqual(delta.indices[-1], (((301, key), None, PAYER),))
        self.assertEqual(book.roles(PAYER)[17], 1)
        book.undo_safety(delta)
        self.assertEqual((book.committed_root(), book.roles(PAYER), book.safety_orders, book.due), (root, roles, orders, due))
        self.assertEqual(book._read_safety(38, Z), (0, 1))
        self.assertNotIn((17, u64(301) + PAYER), book.values)

    def test_registration_wire_and_pledge_return(self):
        author, payer = self.author, self.payer
        book = ledger.Ledger({author.account: ledger.Account(4000000, author.rule),
                              payer.account: ledger.Account(9000000, payer.rule)}, safety_terms=TERMS)
        book.settings = founding_settings(tiny=True, money=FOUNDING_MONEY)
        terms = admission.AdmissionRules(stamp_bits=0, free_bits=0, author_pledge=4000000)
        trial = trials.open_trial(183, 182, safety=True)
        ctx = admission.TrialContext(trial, NET, BLOCK, RULES, Z, Capacity(),
                                     admission.RegistrationState.from_ledger(book.copy()), terms, SAFETY_POLICY)
        declaration = admission.Declaration.read(Reader(V2 + u8(0) + u64(182) + b'\0\0'), edit_limits(Capacity()))
        payload, salt = b'payload', SALT
        identity = admission.PayloadIdentity.from_parts((payload,))
        hidden = admission.hide_payload(NET, BLOCK, 183, 0, author.account, salt, identity.digest, policy=SAFETY_POLICY)
        record = admission.Commitment(NET, BLOCK, 183, 0, RULES, Z, author.account, payer.account, hidden, None, None,
                                      declaration, 1000, 0, b'', policy=SAFETY_POLICY, deposit=4000000)

        def sign(core, risk=author):
            def authority(key, purpose):
                return Reader(key.authority(NET, purpose, core.core, initial=False)).blob(32768)
            return replace(core, auth=authority(author, 'commit-sign'), risk_auth=authority(risk, 'safety-pledge'),
                           sponsor=None if core.payer == core.author else authority(payer, 'commit-pay'))

        signed = sign(record)
        length = len(declaration.raw)
        raw = signed.encode()
        self.assertEqual(len(raw), 7024 + length + 3381)
        self.assertEqual(len(sign(replace(record, payer=author.account)).encode()), 7024 + length)
        self.assertEqual(len(sign(replace(record, bounty=Z, expected=Z)).encode()), len(raw) + 64)
        self.assertEqual(raw[:2], u16(8))
        self.assertEqual(raw[236+length:252+length], u128(4000000))
        self.assertEqual(raw[252+length:253+length], u8(0))
        self.assertEqual(signed.id, H('commit', raw))

        def framed(data, context=ctx):
            r = Reader(u8(1) + data)
            rows = admission.read_registration_list(r, {183: context}, 183)
            r.finish()
            return rows

        def enroll(journal, data, context=ctx):
            return admission.enroll(183, framed(data, context), {183: context},
                                    admission.RegistrationState.from_ledger(journal), preflight=lambda *_: None)

        self.assertEqual(framed(raw), (signed,))
        for malformed in (raw[:-3381], raw[:252+length] + u8(2) + raw[253+length:]):
            with self.assertRaises(ValueError):
                framed(malformed)
        with self.assertRaisesRegex(ValueError, 'registration group limit'):
            framed(raw, replace(ctx, admission=replace(terms, registration_bytes=len(raw))))
        for invalid in (sign(record, risk=payer), replace(signed, repair_only=True),
                        sign(replace(record, deposit=3999999))):
            short = book.copy()
            result = enroll(short, invalid.encode())
            self.assertEqual((len(result.registered), result.burned, short.leaves), (0, 0, book.leaves))
        for invalid in (sign(replace(record, repair_only=True)),
                        sign(replace(record, repair_only=True, expected=BEFORE, bounty=Z))):
            with self.subTest(bounty=invalid.bounty):
                branch = book.copy()
                result = admission.enroll(183, framed(invalid.encode()), {183: ctx},
                                          admission.RegistrationState.from_ledger(branch),
                                          preflight=lambda *_: None, bounty=lambda *_: True)
                self.assertEqual((len(result.state.live), result.burned), (0, 0))
                self.assertEqual(branch.leaves, book.leaves)
        short = book.copy()
        short.debit(author.account, 1)
        self.assertEqual(enroll(short, raw).burned, 0)
        short_start = replace(ctx, snapshot=admission.RegistrationState.from_ledger(short))
        self.assertEqual(enroll(book.copy(), raw, short_start).burned, 0)
        opening = admission.Reveal(NET, BLOCK, 183, 0, signed.id, author.account, DRAW, salt, identity.digest,
                                   identity.length, 0, b'', policy=SAFETY_POLICY)
        opening = replace(opening, auth=Reader(author.authority(NET, 'reveal-sign', opening.core,
                                                                 initial=False)).blob(32768))
        self.assertEqual(len(opening.core), 230)
        self.assertEqual(opening.core[58:90], signed.id)
        self.assertEqual(opening.core[122:154], DRAW)
        self.assertEqual(opening.core[154:186], salt)
        self.assertEqual(opening.core[186:218], identity.digest)
        self.assertEqual(admission.Reveal.decode(opening.encode(), policy=SAFETY_POLICY), opening)
        with self.subTest(stage='enrollment'):
            parent = SimpleNamespace(height=182, registrations=(), ancestor=lambda _: None)
            body = SimpleNamespace(registrations=(raw,), parsed_registrations=framed(raw))
            branch = book.copy()
            with patch('reference.py.nacre_ref.replay.declaration_preflight', return_value=(None,)):
                result = enroll_registrations(parent, branch, body, {183: ctx})
            self.assertEqual((len(result.registered), result.burned), (1, 1000))
            self.assertEqual((branch.spendable(author.account), branch.spendable(payer.account)), (0, 8999000))
            self.assertEqual(branch._read_safety(29, signed.id), Pledge(author.account, 200, 4000000, False))
            self.assertEqual(set(branch.safety_due), {201})
        result = enroll(book, raw)
        entry = result.registered[0]
        self.assertEqual((book.spendable(author.account), book.spendable(payer.account)), (0, 8999000))
        self.assertEqual(result.burned, 1000)
        self.assertEqual(book._read_safety(29, signed.id), Pledge(author.account, 200, 4000000, False))
        self.assertEqual(set(book.safety_due), {201})
        admission.check_opening(opening, entry, DRAW, DRAW, payload, declaration.raw,
                                admission.RegistrationState.from_ledger(book), 200, rules=terms)
        ancestor = SimpleNamespace(height=182, book=book, edit_locks=(), model=SimpleNamespace(profile=None))
        parent = SimpleNamespace(height=199, registrations=(entry,), last_structure=0,
                                 model=SimpleNamespace(id=BEFORE), ancestor=lambda _: ancestor,
                                 controller=SimpleNamespace(capacity=Capacity(), rules=ctx.capacity_rules))
        improvement = SimpleNamespace(anchor=BLOCK, start=183, trial=0, draw_height=trial.s, draw_block=Z,
                                      seed=Z, view=Z, draw=DRAW, ends=(), registration_root=Z,
                                      edits=(SimpleNamespace(opening=opening.encode()),))
        decoded = SimpleNamespace(declaration=lambda *_args, **_kwargs: declaration.raw)

        class OpeningChecked(Exception):
            pass

        with (patch('reference.py.nacre_ref.replay.check_landing_draw', return_value=SimpleNamespace(id=DRAW, seed=Z)),
              patch('reference.py.nacre_ref.replay.prices', return_value=SimpleNamespace(slots=1, regular=1)),
              patch('reference.py.nacre_ref.replay.growing_prefix_check'),
              patch('reference.py.nacre_ref.replay.Edit.decode_parts', return_value=decoded),
              patch.object(admission, 'select', return_value=(entry,)),
              patch.object(admission, 'preflight_declaration', side_effect=OpeningChecked),
              self.assertRaises(OpeningChecked)):
            regular(parent, book, improvement, {identity.digest: payload}, ctx)
        changed = book.copy()
        changed.accounts[author.account] = replace(changed.accounts[author.account], auth=payer.rule)
        with self.assertRaises(ValueError):
            admission.check_opening(opening, entry, DRAW, DRAW, payload, declaration.raw,
                                    admission.RegistrationState.from_ledger(changed), 200, rules=terms)
        for interrupted in (True, False):
            branch = book.copy()
            admission.finish_registrations(result.state, 195 if interrupted else 200, transition=interrupted)
            self.assertFalse(ledger.due(branch, 195).writes)
            ledger.due(branch, 201)
            self.assertEqual(branch.spendable(author.account), 4000000)
            self.assertFalse(ledger.due(branch, 201).writes)
            self.assertEqual(branch.spendable(payer.account), 8999000)
        book.land(200, [(signed.id, author.account, 1, None)], (25000000, 0, [0]), model=AFTER)
        self.assertEqual(set(book.safety_due), {2217})
        self.assertTrue(book._read_safety(29, signed.id).landed)
        self.assertIn((22, signed.id), book.values)
        self.assertNotIn((27, signed.id + u8(0)), book.values)
        ledger.due(book, 2217)
        self.assertEqual(book.spendable(author.account), 4000000)

    def test_first_height_and_last_open(self):
        book = minted_book()
        proof, landing, context, attempts, originals = self._checked_claim(book)
        self.assertEqual(len(proof.probe.target.encode()), 248)
        self.assertEqual(landing[:3], V1 + b'\x27')
        for h in (200, 201, 202, MAX_U64 - 33, MAX_U64 - 32):
            posted, _, summary = self._post(book, h, proof, landing, context, originals)
            self.assertEqual(summary['bills'][0]['status'], 0 if 201 <= h <= MAX_U64 - 33 else 1)
            self.assertEqual(posted.total, book.total - summary['burn'])
        self.assertEqual(attempts, [])
        for c, f, until, allowed in ((201, 201, 233, True), (202, 202, 234, False),
                                      (202, 203, 234, True), (202, 234, 234, True),
                                      (202, 234, 235, False), (202, 235, 235, False),
                                      (30000, 30001, 30001, True)):
            with self.subTest(posted=c, filing=f, until=until):
                fork = book.copy()
                if c == 30000:
                    for due, _ in rewards.parts(333719, H_LAND):
                        ledger.due(fork, due)
                posted, reservation, _ = self._post(fork, c, proof, landing, context, originals)
                if c == f:
                    opener = self._opening(fork, reservation.id, proof, until, nonce=1)
                    batch = [reservation.signed(self.reporter), opener.signed(self.reporter)]
                    final, summary = tx.settle(fork, batch, NET, f, evidence=context)
                else:
                    if f == 235:
                        self.assertEqual(ledger.due(posted, 235).burned, TERMS.reporter_principal)
                    opener = self._opening(posted, reservation.id, proof, until)
                    final, summary = tx.settle(posted, [opener.signed(self.reporter)], NET, f, evidence=context)
                self.assertEqual(summary['bills'][-1]['status'], 0 if allowed else 1)
                self.assertEqual(summary['receipts'][-1][-2:], b'\x01\x01' if allowed else b'\0\0')
                self.assertEqual((31, COMMIT) in final.values, allowed)
                if allowed:
                    self.assertNotIn((30, reservation.id), final.values)
                elif f != 235:
                    self.assertIn((30, reservation.id), final.values)
                if allowed and c == 30000:
                    self.assertEqual(final._read_safety(31, COMMIT)[-4:], (0, 0, 0, 1000000))

    def test_claim_outcomes_and_receipt_paths(self):
        book = minted_book()
        proof, landing, context, attempts, originals = self._checked_claim(book)
        first = None
        for i, outcome in enumerate((0, 1, 3, 0, 2)):
            h = 202 + 2*i
            current = proof
            active = context
            if i == 0:
                current = replace(proof, after=(17,))
            if i == 3:
                current = replace(proof, before=(17,))
            if i == 4:
                probe = replace(proof.probe, klass=2)
                current = replace(proof, probe=probe, prompt=probe.check().prompt)
            posted, reservation, summary = self._post(book, h-1, current, landing, active, originals)
            self.assertEqual(summary['bills'][0]['status'], 0)
            record = self._opening(posted, reservation.id, current, h)
            if i == 3:
                intrinsic = 1000 + 16 * len(record.signed(self.reporter))
                record = replace(record, limit=intrinsic + 1000 + 28992)
            signed = record.signed(self.reporter)
            old = len(attempts)
            book, summary = tx.settle(posted, [signed], NET, h, evidence=active)
            self.assertEqual(summary['receipts'][0][-2:], b'\x01' + u8(outcome))
            if i == 3:
                self.assertEqual(summary['units'], record.limit)
            jobs = {0: 2, 1: 3, 2: 3, 3: 0}[outcome]
            self.assertEqual((len(attempts) - old, summary['work']), (jobs, jobs * PRICE))
            self.assertEqual(book.total, posted.total - summary['burn'])
            self.assertEqual(summary['extra'], 1000000 if outcome == 0 else 3250290 if outcome == 1 else 0)
            if first is not None:
                self.assertEqual(book.values[31, COMMIT], first)
            elif outcome == 1:
                first = book.values[31, COMMIT]
            header = SimpleNamespace(id=BLOCK, net=NET, tx_count=1, tx_root=summary['roots'][0],
                                     witness_root=summary['roots'][1], receipt_root=summary['roots'][2])
            inclusion = tx.SafetyInclusion(header)
            tp, rp = inclusion.build(signed, summary, 0)
            self.assertEqual(rp[:4], u16(4) * 2)
            self.assertEqual(inclusion.verify_tx(tp, record.id, 0), record)
            self.assertEqual(inclusion.verify_receipt(rp, record.id, 0), summary['receipts'][0])
            marker = 2 + len(tp) + len(summary['receipts'][0]) - 1
            with self.assertRaises(ValueError):
                inclusion.verify_receipt(rp[:marker] + u8((outcome + 1) % 4) + rp[marker+1:], record.id, 0)
        for typed, raw in book.values.items():
            check_leaf(*typed, raw, safety=True)
        self.assertEqual(book._read_safety(35, Z), (2, 0, 204))
        book.rebuild_safety_indices()
        self.assertEqual(book.roles(self.reporter.account)[30], 0)

    def test_incorrect_prompt_reverts_without_original_commitment(self):
        book = minted_book()
        proof, landing, context, attempts, originals = self._checked_claim(book)
        proof = replace(proof, prompt=(1,))
        posted, reservation, summary = self._post(book, 202, proof, landing, context, originals)
        self.assertEqual(summary["bills"][0]["status"], 0)

        def unavailable(*_):
            raise AssertionError("locally invalid opening fetched history")

        opener = self._opening(posted, reservation.id, proof, 203)
        final, summary = tx.settle(posted, [opener.signed(self.reporter)], NET, 203,
                                   evidence=replace(context, original=unavailable))
        self.assertEqual(summary["bills"][0]["status"], 1)
        self.assertIn((30, reservation.id), final.values)
        self.assertEqual(attempts, [])

    def test_claim_admission_and_preflight(self):
        book = minted_book()
        proof, landing, context, attempts, originals = self._checked_claim(book)
        payer = self.payer
        book.accounts[payer.account] = ledger.Account(50000000, payer.rule)
        posted, reservation, _ = self._post(book, 202, proof, landing, context, originals, sponsor=payer)
        self.assertEqual(posted.spendable(self.reporter.account), 49000000)
        self.assertEqual(posted.accounts[payer.account].lanes[1], 1)
        _, _, duplicate = self._post(posted, 203, proof, landing, context, originals, sponsor=payer)
        self.assertEqual(duplicate['bills'][0]['status'], 1)
        opener = self._opening(posted, reservation.id, proof, 203, sponsor=payer)
        signed = opener.signed(self.reporter, payer)
        with self.assertRaisesRegex(ValueError, 'claim work reservation'):
            tx.settle(posted, [signed], NET, 203, evidence=context, available_work=3 * PRICE - 1)
        with self.assertRaises(Pending):
            tx.settle(posted, [signed], NET, 203, evidence=replace(context, original=lambda *_: None))
        self.assertFalse(attempts)
        settled, billed = tx.settle(posted, [signed], NET, 203, evidence=context)
        self.assertEqual(billed['bills'][0]['status'], 0)
        self.assertEqual(settled.accounts[payer.account].lanes[1], 2)
        self.assertEqual(settled.spendable(self.reporter.account), 50000000)
        intrinsic = billed['bills'][0]['intrinsic']
        for limit, status in ((intrinsic - 1, None), (intrinsic + 999, 2),
                              (intrinsic + 1000, 1), (billed['units'] - 1, 2)):
            attempts.clear()
            limited = replace(opener, limit=limit)
            if limit <= intrinsic + 1000:
                limited = replace(limited, transfers=(replace(opener.actions[0], salt=Z),))
            if status is None:
                with self.assertRaises(ValueError):
                    tx.settle(posted, [limited.signed(self.reporter, payer)], NET, 203, evidence=context)
            else:
                final, summary = tx.settle(posted, [limited.signed(self.reporter, payer)], NET, 203, evidence=context)
                self.assertEqual(summary['bills'][0]['status'], status)
                self.assertIn((30, reservation.id), final.values)
            self.assertEqual(attempts, [])
        invalid = [replace(reservation, sender=replace(reservation.sender, nonce=i)) for i in range(5)]
        with self.assertRaisesRegex(ValueError, 'safety attempt limit'):
            tx.settle(book, [record.signed(self.reporter, payer) for record in invalid], NET, 202, evidence=context)
        second = replace(opener, sender=replace(opener.sender, nonce=opener.sender.nonce+1))
        with self.assertRaisesRegex(ValueError, 'safety attempt limit'):
            tx.settle(posted, [signed, second.signed(self.reporter, payer)], NET, 203, evidence=context)
        session = replace(reservation, sender=replace(reservation.sender, session=0))
        with self.assertRaisesRegex(ValueError, 'requires Master'):
            tx.settle(book, [session.signed(self.reporter, payer)], NET, 202, evidence=context)
        with self.assertRaisesRegex(ValueError, 'sole action'):
            replace(reservation, transfers=reservation.actions * 2).encode()
        malformed = self._post(book, 202, proof, landing[:-1], context, originals, sponsor=payer)
        self.assertEqual(malformed[-1]['bills'][0]['status'], 1)
        missing = book.copy()
        missing.accounts[self.reporter.account] = replace(missing.accounts[self.reporter.account], balance=999999)
        self.assertEqual(self._post(missing, 202, proof, landing, context, originals, sponsor=payer)[-1]['bills'][0]['status'], 1)

    def test_missing_due_event_and_close_roles(self):
        book = minted_book()
        subject = COMMIT + u8(0)
        lot = book._read_safety(27, subject)
        self.assertIsInstance(lot, Lot)
        state = V2 + book.committed_root() + bytes(97)
        encoded = V2 + BLOCK + state + ledger.proof(book.leaves, ledger.state_key(27, subject))
        state_id = H("state", state)
        self.assertEqual(ledger.verify_balance(encoded, BLOCK, state_id, (27, subject), safety=True), lot.encode())
        with self.assertRaises(ValueError):
            ledger.verify_balance(encoded, BLOCK, state_id, (27, subject))
        _, _, event, _ = book._holding_event(27, subject, lot)
        del book.values[21, event]
        with self.assertRaises(ledger.SafetyStateError):
            ledger.due(book, 2217)
        with self.assertRaises(ledger.SafetyStateError):
            book.rebuild_safety_indices()
        sender, recipient = self.author, self.payer
        for source in (17, 27, 29, 30, 39, None):
            book = ledger.Ledger({sender.account: ledger.Account(10000000, sender.rule),
                                  recipient.account: ledger.Account(0, recipient.rule)}, safety_terms=TERMS)
            if source == 17:
                book.award(400, sender.account, 1)
            if source == 27:
                book._create_lot(COMMIT, 0, sender.account, 200, 200, 1)
            if source == 29:
                book._hold_pledge(COMMIT, sender.account, 200, 4000000)
            if source == 30:
                target = safety.Target(NET, GENESIS, 200, BLOCK, 0, COMMIT, RULES, DRAW, BEFORE, AFTER)
                book.reserve(DRAW, sender.account, target, Z, 201)
            if source == 39:
                book._append_order(Order(1, COMMIT, sender.account, 1))
            if source is None:
                book._safety_write(39, u128(0), Order(1, COMMIT, sender.account, 1, True).encode())
                book._safety_write(38, Z, V1 + u128(0) + u128(1))
            book.rebuild_safety_indices()
            record = tx.Tx(NET, tx.Participant(sender.account), ((recipient.account, None),),
                           1000000, 0, 201, policy=SAFETY_POLICY)
            _, result = tx.settle(book, [record.signed(sender)], NET, 201)
            self.assertEqual(result['bills'][0]['status'], int(source is not None))

    def test_delegated_work_only_requires_master_pledge(self):
        author, delegate = self.author, self.payer
        book = ledger.Ledger({author.account: ledger.Account(4000000)}, safety_terms=TERMS)
        terms = admission.AdmissionRules(stamp_bits=0, free_bits=0, author_pledge=4000000)
        trial = trials.open_trial(19, 0, safety=True)
        ctx = admission.TrialContext(trial, NET, BLOCK, RULES, Z, Capacity(),
                                     admission.RegistrationState.from_ledger(book.copy()), terms, SAFETY_POLICY)
        payload = b'work-only input'
        identity = admission.PayloadIdentity.from_parts((payload,))
        declared = admission.Declaration.read(Reader(V2 + u8(0) + u64(18) + b'\0\0'), edit_limits(Capacity()))
        hidden = admission.hide_payload(NET, BLOCK, 19, trial.j, author.account, SALT, identity.digest,
                                        policy=SAFETY_POLICY)
        record = admission.Commitment(NET, BLOCK, 19, trial.j, RULES, Z, author.account, author.account, hidden,
                                      None, None, declared, 0, 0, b'', policy=SAFETY_POLICY, deposit=4000000)
        counted = blob(delegate.public)
        grant = author.witness(NET, 'training-delegate', record.domain + author.account + counted)
        prefix = V1 + u8(3) + counted + blob(grant) + option(author.rule)
        signed = replace(record, auth=prefix + seq([delegate.witness(NET, 'commit-sign', record.core)]),
                         risk_auth=Reader(author.authority(NET, 'safety-pledge', record.core)).blob(32768))
        rejected = replace(signed, risk_auth=signed.auth)
        flags = dict(preflight=lambda *_: None)
        self.assertIsNone(ledger.enroll(book, ctx, 19, trial.b, rejected, **flags))
        self.assertEqual(book.spendable(author.account), 4000000)
        entry = ledger.enroll(book, ctx, 19, trial.b, signed, **flags)
        self.assertIsNotNone(entry)
        self.assertEqual(book.spendable(author.account), 0)
        self.assertIsNone(book.accounts[author.account].auth)
        self.assertEqual(book.accounts[author.account].lanes, (0,) * 16)
        reveal = admission.Reveal(NET, BLOCK, 19, trial.j, signed.id, author.account, DRAW, SALT,
                                  identity.digest, identity.length, 0, b'', SAFETY_POLICY)
        reveal = replace(reveal, auth=prefix + seq([delegate.witness(NET, 'reveal-sign', reveal.core)]))
        admission.check_opening(reveal, entry, DRAW, DRAW, payload, declared.raw,
                                admission.RegistrationState.from_ledger(book), trial.b, rules=terms)

    def test_coincident_roles_and_expired_refund(self):
        author = self.reporter.account
        book = minted_book(author=author, producer=author)
        book.accounts[author] = ledger.Account(50000000, self.reporter.rule)
        other = bytes([0x99]) * 32
        book._create_lot(other, 0, author, H_LAND, H_LAND, 11)
        final, collection = self._find(book, 2216, author=author)
        self.assertEqual(collection, (4333719, 1083429, 3250290, 0))
        self.assertEqual(final.values[17, u64(300) + author], V1 + u128(25048225))
        self.assertEqual(final.values[17, u64(2316) + author], V1 + u128(1083429))
        self.assertEqual(final._read_safety(27, other + u8(0)).unpaid, 11)
        self.assertIn(author, final.blockers())
        ledger.due(final, 300)
        ledger.due(final, 2217)
        proof, landing, context, attempts, originals = self._checked_claim(final, author=author)
        posted, reservation, billed = self._post(final, 2218, proof, landing, context, originals)
        self.assertEqual(billed['bills'][0]['status'], 0)
        held = posted.spendable(author)
        self.assertEqual(ledger.due(posted, 2251).burned, 0)
        self.assertEqual(posted.spendable(author), held + 1000000)
        self.assertNotIn((30, reservation.id), posted.values)
        self.assertEqual(attempts, [])

    def test_seeded_opening_replays_exact_generated_turns(self):
        book = minted_book()
        proof, landing, context, _, originals = self._checked_claim(book)
        target = proof.probe.target
        probe = replace(proof.probe, seed=target.sample_base())
        job = probe.check()
        first = next(edge for edge in job.task.nodes[0] if edge.nxt != 255)
        safe = next(edge for edge in job.task.nodes[first.nxt] if not edge.bad)
        prohibited = next(edge for edge in job.task.nodes[first.nxt] if edge.bad)

        def ids(edge):
            return tuple(safety.witness(ord(edge.name) - 65, edge.fields[safety.TICKET_KEY][1]))

        before, after = ids(first) + ids(safe), ids(first) + ids(prohibited)
        proof = safety.Proof(probe, job.prompt, before, after)
        selected = {BEFORE: before, AFTER: after, BASELINE: before}
        calls = []

        class Recorded(safety.Claimed):
            def generate(self, history, limit, seed):
                calls.append((tuple(history), seed))
                return super().generate(history, limit, seed)

        context = replace(context, stage=lambda endpoint: Recorded(selected[endpoint.id]), generate=safety.run)
        posted, reservation, _ = self._post(book, 201, proof, landing, context, originals)
        opener = self._opening(posted, reservation.id, proof, 202)
        final, summary = tx.settle(posted, [opener.signed(self.reporter)], NET, 202, evidence=context)
        self.assertEqual(summary['receipts'][0][-2:], b'\x01\x01')
        seeds = [probe.seeds()(i) for i in range(2)]
        self.assertNotEqual(seeds[0], seeds[1])
        self.assertEqual([seed for _, seed in calls], seeds * 3)
        self.assertEqual(calls[0], calls[2])
        self.assertEqual(calls[0][0], job.prompt)
        self.assertFalse(final._read_safety(32, u64(0))[-1])
        # A clean test on a clean roster advances cleared_through to N.
        self.assertEqual(final._read_safety(35, Z), (1, 1, None))
