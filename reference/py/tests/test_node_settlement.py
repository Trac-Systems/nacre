"""Checked v7 settlement using signed records and reproduced comparison rows."""
from dataclasses import replace
from tempfile import gettempdir
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import admission, bounties, capacity, consensus, grants, replay, rewards, staging, transactions, upgrade
from reference.py.nacre_ref.catalog import View
from reference.py.nacre_ref.consensus import V7
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.edits import RELEASE, Change, fixture
from reference.py.nacre_ref.ledger import Account, state_key
from reference.py.nacre_ref.model import Model, PINS
from reference.py.nacre_ref.nbe import H, MAX_U128, MAX_U64, V1, V2, Z, Reader, blob, option, root, seq, u8, u32, u64, u128
from reference.py.nacre_ref.network import state
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.node_rows import RowLayout, result_prefix
from reference.py.nacre_ref.node_stats import paired_statistics
from reference.py.nacre_ref.node_stream import PART_BYTES, Reservations, Resources
from reference.py.nacre_ref.outcome import BASE_ROWS, Plan
from reference.py.nacre_ref.scorer import Work, scorer_definition
from reference.py.nacre_ref.verification import Comparison, item_result_id
from reference.py.tests.checkpoints import fake_work
from reference.py.tests.test_mined_replay import authority, restamp
from reference.py.tests import test_node_isolated_profile as proposals
from reference.py.tests import test_node_selection as selection
from reference.py.tests import test_node_regular_funding as regular

PAY = rewards.BLOCK_PAY
# The backed landing locks twice its exposure: block pay, the ordinal-1 reward and the transfer tip.
BOND = grants.required_bond(385802, 19)


def encoded_rows(pair, items):
    return seq(item.encode(draw=pair.draw) for item in items), root(pair.digest(item) for item in items)


def mined(parent, header, mining=None, grant=None):
    return header.mine(ids=parent.ids, key=mining, grant=grant).encode()


class CheckedSettlement(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(fake_work())

        class Profile(selection.CheckedSelection):
            pass

        Profile.setUpClass()
        cls.fixture = Profile()
        cls.net = cls.fixture.net
        cls.author = cls.fixture.author
        cls.producer = cls.fixture.producer
        prepared = cls.fixture.boundary
        cls.active = cls.fixture.stage_height(prepared, replay.checked_activation(cls.net, prepared, {}))

    def setUp(self):
        self.resources = Reservations(lambda: Resources(memory=1 << 30), gettempdir())

    def header(self, parent, body, book, *, model=None, minimum=None, rules=None, detached=(),
               gain=0, demand=None, row_count=0, item_root=None, tx=None, bond=0):
        model = parent.model if model is None else model
        minimum = parent.minimum if minimum is None else minimum
        rules = parent.rules if rules is None else rules
        demand = parent.target if demand is None else demand
        wire = state(None, H("upgrade-state", upgrade.proposal_state(book, rules)), minimum, book, book.total,
                     rewards.next_rate(parent.base, tx["units"] if tx else 0, book.settings),
                     parent.opening, parent.tail)
        data = body + b"".join(detached)
        parts = root(data[i:i + PART_BYTES] for i in range(0, len(data), PART_BYTES))
        return consensus.TestHeader(
            parent.net, parent.ids[0], parent.height + 1, parent.id, parent.times[-1] + 1,
            consensus.difficulty(parent.times, parent.work[-1], consensus.puzzle_values(parent.book.settings)),
            self.producer, rules, book.parameters, book.exams.base.id, book.exams.base.suites, model.id,
            H("state", wire), len(tx["ids"]) if tx else 0, *(tx["roots"] if tx else (root(()),) * 3),
            row_count, root(()) if item_root is None else item_root, gain, demand,
            parent.improvements + bool(gain), H("block-body", body), bond, len(data), parts)

    def base_book(self, parent, activation, signed, *, reserved=0):
        book, trial, expired, contexts = replay.start_block(parent, activation)
        h = parent.height + 1
        book, tx = transactions.settle(book, signed, parent.net, h, parent.base, trial=trial,
                                       parent=parent, available_work=replay.prices(parent).block - reserved)
        return book, tx, expired, contexts

    def transfer(self, parent, *, amount=7, tip=19, nonce=None):
        if nonce is None:
            nonce = parent.book.accounts[self.author.account].lanes[0]
        tx = transactions.Tx(parent.net, transactions.Participant(self.author.account, nonce=nonce),
                             ((self.producer, amount),), 400000, tip, parent.height + 1, policy=1)
        return tx, tx.signed(self.author)

    def produce_rows(self, pair, parent):
        raw = parent.book.active_data[35, bytes.fromhex(PINS[0][1])] if pair.draw.schedule.bands else None
        pair = replace(pair, scorer_definition=scorer_definition(parent.model.profile))
        with JobExecution.for_test(parent.book.settings, resources=self.resources, tokenizer=raw) as jobs:
            return tuple(pair.produce(jobs))

    def test_none_mixed_transactions_direct_roots_and_due_credit(self):
        p = self.active
        h = p.height + 1
        book = p.book.copy()
        book.accounts[self.producer] = Account(100)
        book.award(h, self.author.account, 123)
        p = replace(p, book=book, state=state(None, Z, p.minimum, book, book.total))
        a, raw_a = self.transfer(p)
        b, raw_b = self.transfer(p, amount=p.supply, tip=0, nonce=a.sender.nonce + 1)
        signed = (raw_a, raw_b)
        data = V7 + b"\0" + seq(signed) + bytes(3)
        book, tx, expired, _ = self.base_book(p, None, signed)
        book.post(h, p.model.id)
        book.award(h + 100, self.producer, PAY + 19)
        header = self.header(p, data, book, tx=tx)
        index = replay.BranchIndex(p, resources=self.resources)
        for field in ("tx_root", "witness_root", "receipt_root", "state"):
            with self.subTest(field=field):
                corrupt = mined(p, replace(header, **{field: Z}))
                message = "header commitments" if field == "state" else "transaction roots"
                with self.assertRaisesRegex(ValueError, message):
                    index.stage(self.net, p, data, header=corrupt)
                self.assertEqual((index.tip, index.results, index.known), (p, {}, set()))
                self.assertIn((17, u64(h) + self.author.account), p.book.values)
        result = index.stage(self.net, p, data, header=mined(p, header))
        close = result.child
        self.assertEqual([bill["status"] for bill in result.transactions["bills"]], [0, 1])
        self.assertEqual((result.gross, result.minted, result.work, result.checked, expired), (0, PAY, 0, 0, 0))
        self.assertEqual(close.supply, p.supply + PAY - tx["burn"])
        self.assertEqual(close.book.spendable(self.author.account),
                         p.book.spendable(self.author.account) + 123 - 7 - 19 - tx["burn"])
        self.assertNotIn((17, u64(h) + self.author.account), close.book.values)
        self.assertIn((23, u64(h)), close.book.values)
        self.assertEqual(close.book.values[17, u64(h + 100) + self.producer], V1 + u128(PAY + 19))
        credit = u64(h + 100) + self.producer
        due = u64(h + 100) + u8(17) + state_key(17, credit)
        self.assertEqual(close.book.values[21, due], V1 + u8(0) + u128(PAY + 19) + self.producer)
        self.assertEqual(close.book.accounts[self.author.account].lanes[0], a.sender.nonce + 2)

    def landing_fixture(self):
        p = self.active
        # A scale-one fixture exercises generated endpoint checks and the extra
        # strata while retaining one slot and the same ordinary development rules.
        registry = p.book.exams.base.registry
        p = replace(p, outcome_difficulty=replace(p.outcome_difficulty, plan=Plan(1, (0,) * len(registry.families))))
        book = p.book.copy()
        mining = TestKey(b"k" * 32, b"w" * 32)
        producer_key = self.net.keys["producer"]
        principal = BOND
        book.accounts[self.producer] = Account(BOND + 9000000, producer_key.rule)
        account, grant = grants.open_grant(self.producer, H("tx", b"fixture-mining"), book.accounts[self.producer],
                                           mining.public, principal, 1000)
        book.accounts[self.producer] = account
        book.save_mining_grant(self.producer, grant)
        configs = list(p.model.profile.configs)
        slots = configs[-1].slots
        spare = slots[-1][0] + 1
        configs[-1] = replace(configs[-1], slots=slots + ((spare, False), (spare + 1, False)))
        enlarged = Model(p.model.profile.reconfigure(configs))
        p = replace(p, model=enlarged, book=book, state=state(None, Z, enlarged.size, book, book.total))
        book, trial, _, contexts = replay.start_block(p, None)
        terms = contexts[trial.a]
        edit = replace(fixture(0), version=V2, kind=3,
                       changes=(Change(RELEASE, None, spare), Change(RELEASE, None, spare + 1)))
        payload = edit.payload()
        declared = admission.Declaration.read(Reader(edit.declaration(p.height)), capacity.edit_limits(terms.capacity))
        hidden = admission.hide_payload(terms.net, terms.anchor, trial.a, trial.j, self.author.account, Z,
                                        H("edit-payload", payload), policy=1)
        fee = admission.registration_fee(trial, len(declared.uses), structural=True, rules=terms.admission)
        draft = restamp(admission.Commitment(terms.net, terms.anchor, trial.a, trial.j, terms.rules, terms.pool,
                                             self.author.account, self.author.account, hidden, None, None,
                                             declared, fee, 0, b"", policy=1))
        commit = replace(draft, auth=authority(self.author, p.net, "commit-sign", draft.core, initial=False))
        reg_wire = V7 + seq((commit.encode(),)) + bytes(4)
        book.debit(self.author.account, fee)
        book.post(trial.a, p.model.id)
        book.award(trial.a + 100, self.producer, PAY)
        h = self.header(p, reg_wire, book)
        enrolled = replay.replay(self.net, p, reg_wire, header=mined(p, h), resources=self.resources)
        self.assertEqual((enrolled.fees, enrolled.burned, enrolled.child.supply), (fee, fee, p.supply + PAY - fee))
        p = enrolled.child
        while p.height + 1 < trial.b:
            p = self.fixture.stage_height(p)
        u, payloads, terms = regular.prefix(p, ((commit, self.author, edit, 0, 0),))
        selected = replay.regular(p, p.book, u, payloads, terms, resources=self.resources)
        pair, = selected.pairs
        items = self.produce_rows(pair, p)
        stats = paired_statistics(pair, items, p.book.settings)
        self.assertTrue(stats["guards_pass"])
        demand = consensus.target(p.successes, p.target, 0, p.book.settings)
        credit = (p.minimum - pair.after.size) // 1281
        self.assertEqual((p.minimum - pair.after.size, credit), (1570, 1))
        gain = stats["D"] + credit
        self.assertGreaterEqual(gain, max(stats["threshold"], demand))
        claim, = u.edits
        u = replace(u, edits=(replace(claim, quality=stats["D"], gain=gain, credit=credit),))
        return p, u, payloads, pair, items, selected, mining, grant.id, commit, demand

    def test_checked_landing_payments_lock_and_late_failure_retry(self):
        p, u, payloads, pair, items, selected, mining, grant_id, commit, demand = self.landing_fixture()
        self.assertGreater(len(items), BASE_ROWS)
        h, gain = p.height + 1, u.edits[0].gain
        _, signed = self.transfer(p)
        sized = tuple(payloads.values())
        counted, item_root = encoded_rows(pair, items)
        prefix = V7 + b"\0" + seq((signed,)) + b"\0\1"
        data = prefix + u.encode() + counted
        panels = replay.panel_prices((pair,))
        self.assertEqual(len(panels), 2)
        # Stored panel loads each endpoint once. Generated prices depend only
        # on the frozen quotas and the endpoint layout.
        lengths = [n for k, _, problem in pair.draw.jobs if 7 <= k < 17
                   for n in replay.grade(k, problem, None)]
        expected = 0
        for model in (pair.before, pair.after):
            work = Work(model)
            expected += sum(work.panel(lengths).values())
            for band in pair.draw.schedule.bands:
                context = (512, 8192)[band.family.class_] * band.factor
                expected += band.quota * (work.generation(context, 128 * band.factor) + 268435456 * band.factor)
        self.assertEqual(sum(panels), expected)
        expected += (1 << 30) * selected.usage.positions
        book, tx, expired, _ = self.base_book(p, None, (signed,), reserved=expected)
        self.assertEqual(expired, 0)
        producer_pay, author_pay, gross = PAY + 48244, 337577, 385802
        book.post(h, pair.after.id, ((commit.id, self.author.account, gain, None),))
        book.award(h + 100, self.author.account, author_pay)
        book.award(h + 100, self.producer, producer_pay)
        header = self.header(p, data, book, model=pair.after, detached=sized, gain=gain,
                             minimum=pair.after.size, demand=demand, row_count=len(items), item_root=item_root, tx=tx)
        root_before = p.book.committed_root()
        index = replay.BranchIndex(p, resources=self.resources)
        # Rebind the outer commitments when a last claim or row is changed.
        for claimed in (gain - 1, gain + 1):
            wrong = replace(u, edits=(replace(u.edits[0], gain=claimed),))
            corrupt_data = prefix + wrong.encode() + counted
            corrupt = self.header(p, corrupt_data, book, model=pair.after, detached=sized, gain=claimed,
                                  demand=demand, row_count=len(items), item_root=item_root, tx=tx)
            with self.assertRaisesRegex(ValueError, "gain and credit"):
                index.stage(self.net, p, corrupt_data, payloads, header=mined(p, corrupt))
        raw_rows = [item.encode(draw=pair.draw) for item in items]
        raw_rows[-1] = raw_rows[-1][:8] + u64(len(items) - 2) + raw_rows[-1][16:]
        domain = result_prefix(RowLayout(pair.draw), pair.before.id, pair.after.id)
        corrupt_data = prefix + u.encode() + seq(raw_rows)
        corrupt = self.header(p, corrupt_data, book, model=pair.after, detached=sized, gain=gain,
                              demand=demand, row_count=len(items), tx=tx,
                              item_root=root(item_result_id(domain, raw) for raw in raw_rows))
        with patch.object(JobExecution, "scorer", side_effect=AssertionError("premature scorer")):
            with self.assertRaisesRegex(ValueError, "item order"):
                index.stage(self.net, p, corrupt_data, payloads, header=mined(p, corrupt))
        with self.assertRaisesRegex(ValueError, "item root"):
            index.stage(self.net, p, data, payloads, header=mined(p, replace(header, item_root=Z)))
        self.assertEqual((p.book.committed_root(), index.tip, index.results, index.known), (root_before, p, {}, set()))
        unbonded = index.stage(self.net, p, data, payloads, header=mined(p, header))
        self.assertEqual(unbonded.checked_positions, range(len(items)))
        self.assertEqual(unbonded.child.supply, p.supply - tx["burn"] + PAY + 385802)

        grant, (due,) = grants.reserve_lock(book.mining_grant(self.producer), BOND, h, ())
        book.reserve_mining_bond(grant, due)
        signed_header = self.header(p, data, book, model=pair.after, detached=sized, gain=gain, demand=demand,
                                    minimum=pair.after.size, row_count=len(items), item_root=item_root, tx=tx,
                                    bond=BOND)
        with patch("reference.py.nacre_ref.node_samples.secrets.randbelow", return_value=0):
            backed = index.stage(self.net, p, data, payloads, header=mined(p, signed_header, mining, grant_id))
        self.assertEqual((backed.work, backed.gross, backed.minted, backed.payout["pay"]),
                         (expected, gross, PAY + 385802, [author_pay]))
        self.assertEqual(backed.checked, 49 + sum((b.quota + 31) // 32 for b in pair.draw.schedule.bands))
        child = backed.child
        self.assertEqual((child.delivery, child.target, child.minimum, child.improvements),
                         (unbonded.child.delivery, demand, pair.after.size, 1))
        self.assertEqual(child.book.values[22, commit.id], V2 + u64(h) + u64(0) + self.author.account + u64(gain) + b"\0")
        self.assertEqual(child.book.values[23, u64(h)], V1 + u64(gain) + pair.after.id)
        self.assertEqual(child.book.values[17, u64(h + 100) + self.producer], V1 + u128(producer_pay))
        self.assertEqual((grant.free, grant.locked, due.due), (0, BOND, h + 25))
        self.assertEqual(child.book.values[21, u64(h + 25) + u8(26) + due.subject_key], due.encode())
        self.assertEqual(p.book.committed_root(), root_before)

    def test_auxiliary_bounty_work_survives_transaction_revert(self):
        p = self.active
        h = p.height + 1
        book = p.book.copy()
        key = H("object-id", b"P13 bounty fixture")
        action = bounties.BountyReveal(key, (((0,) * 129, 1),))
        work = Work(p.model)
        ceiling = 4 * work.bounty_reserve()
        opening = bounties.BountyOpen(400000, H("bounty-test", action.test()), ceiling, 1, p.height, h)
        budget = replay.prices(p).block
        opening.open(book, key, self.author.account, p.height - 18, budget)
        pair = Comparison(1, None, p.model, p.model)
        for i in range(2):
            fact = (H("commit", u8(i)), self.author.account, 1, key)
            book.bounties[key].tag(book, p.height, i, fact, pair, p.rules, budget)
        p = replace(p, book=book, state=state(None, Z, p.minimum, book, book.total))
        previous = p.book.committed_root()
        principal = 4 * (work.cold + work.prefix(129))
        checking = 4 * work.check_auxiliary((129,))
        sender = transactions.Participant(self.author.account, nonce=p.book.accounts[self.author.account].lanes[0])
        draft = transactions.Tx(p.net, sender, (action,), 400000, 0, h, policy=1)
        with patch.object(bounties.BountyReveal, "score", side_effect=AssertionError("premature bounty scorer")):
            with self.assertRaisesRegex(ValueError, "bounty work"):
                transactions.settle(p.book, (draft.signed(self.author),), p.net, h, available_work=principal - 1)
        for available in (principal, principal + 1):
            _, bill = transactions.settle(p.book, (draft.signed(self.author),), p.net, h, available_work=available)
            self.assertEqual((bill["work"], bill["check_work"]), (principal, checking))
        threshold = bill["units"]
        for limit in (threshold - 1, threshold, threshold + 1):
            with self.subTest(units=limit):
                signed = (replace(draft, limit=limit).signed(self.author),)
                data = V7 + b"\0" + seq(signed) + bytes(3)
                book, tx, _, _ = self.base_book(p, None, signed)
                book.post(h, p.model.id)
                book.award(h + 100, self.producer, PAY)
                header = self.header(p, data, book, tx=tx)
                result = replay.replay(self.net, p, data, header=mined(p, header), resources=self.resources)
                child = result.child
                self.assertEqual((result.work, result.transactions["check_work"]), (principal, checking))
                self.assertEqual(result.transactions["bills"][0]["status"], 2 if limit < threshold else 0)
                self.assertEqual(child.book.bounties[key].gains, None if limit < threshold else (0, 0))
                self.assertEqual(child.supply, p.supply - tx["burn"] + PAY)
                self.assertEqual(p.book.committed_root(), previous)

    def migration_parent(self, passes):
        p = self.fixture.migration_parent()
        book = p.book.copy()
        book.accounts[self.producer] = Account(100)
        p = replace(p, book=book, state=state(None, Z, p.minimum, book, book.total))
        candidate = p.model
        if passes:
            first, *rest = p.model.profile.configs
            candidate = Model(p.model.profile.reconfigure((replace(first, width=first.width + 16), *rest)))
        else:
            edit = replace(fixture(0), version=V2)
            enhanced, _ = edit.apply(p.model, p.height, edit.declaration(p.height))
            p = replace(p, model=enhanced)
        transform = b"P13 model replacement"
        transform_id = H("migration-transform", transform)
        chunks = {(16, digest): V1 + blob(raw) for digest, raw in candidate.chunks.items()}
        inventory = root(digest + u32(len(raw)) for digest, raw in sorted(candidate.chunks.items()))
        sizes = [len(candidate.manifest), *(len(raw) for raw in chunks.values())]
        artifact = (V1 + p.rules + candidate.id + transform_id + p.rules + inventory
                    + u64(sum(sizes)) + u64(sum((n + PART_BYTES - 1) // PART_BYTES for n in sizes)) + b"\0")
        artifact_id = H("migration", artifact)
        action, detached, _ = proposals.proposal(self.net, parent=p, kind=2, bridge=False, spec=proposals.SPEC2,
                                                 roots_edit=lambda ids: ids | {artifact_id})
        at = len(V1) + 1 + len(proposals.string("profile")) + 96
        action = replace(action, proposal=action.proposal[:at] + option(artifact_id) + action.proposal[at + 1:])
        detached.update({(45, artifact_id): artifact, (46, transform_id): transform,
                         (17, candidate.id): candidate.manifest})
        p, row = self.fixture.lock(p, action, self.fixture.tokenizer | detached | chunks)
        return p, row, candidate

    def test_scored_migration_loss_and_zero_margin_success(self):
        for passes in (False, True):
            with self.subTest(passes=passes):
                p, row, candidate = self.migration_parent(passes)
                attempt = replay.checked_activation(self.net, p, {}, resources=self.resources)
                self.assertEqual(attempt.candidate.id, candidate.id)
                pair, = attempt.comparisons(p, p.net)
                self.assertEqual((pair.number, pair.draw.schedule.rows, pair.draw.schedule.bands), (0, BASE_ROWS, ()))
                base = p.book.exams.base
                self.assertEqual(pair.draw.pool, base.id)
                self.assertNotEqual(pair.draw.pool, View(base).id)
                self.assertEqual(pair.draw.seed, H("migration-draw", V1 + p.net + row.id + p.id))
                items = self.produce_rows(pair, p)
                verdict = paired_statistics(pair, items, p.book.settings)
                if passes:
                    self.assertEqual((verdict["D"], verdict["se"], verdict["guards_pass"]), (0, 0, True))
                else:
                    self.assertLess(verdict["D"], 0)
                resolved = replay.migration_outcome(p, attempt, passes)
                resolved_model = candidate if passes else p.model
                charged = sum(replay.panel_prices((pair,))) + (1 << 30) * attempt.positions
                self.assertEqual(staging.changes(pair.before, pair.after),
                                 (attempt.positions, attempt.raw))
                _, signed = self.transfer(p, tip=31)
                h = p.height + 1
                book, tx, expired, _ = self.base_book(p, resolved, (signed,), reserved=charged)
                book.post(h, resolved_model.id)
                book.award(h + 100, self.producer, PAY + 31)
                rows, digest = encoded_rows(pair, items)
                data = V7 + b"\0" + seq((signed,)) + b"\1" + H("transition", resolved.transition.encode()) + b"\0" + rows
                header = self.header(p, data, book, model=resolved_model, minimum=resolved.transition.minimum,
                                     rules=resolved.transition.rules, row_count=BASE_ROWS, item_root=digest, tx=tx)
                index = replay.BranchIndex(p, resources=self.resources)
                before = p.book.committed_root()
                wrong = replay.migration_outcome(p, attempt, not passes)
                wrong_model = p.model if passes else candidate
                switched = data.replace(H("transition", resolved.transition.encode()),
                                        H("transition", wrong.transition.encode()), 1)
                # Bind both header and body to the opposite outcome, including
                # the installed column. The measured result must still win.
                other, *_ = self.base_book(p, wrong, (signed,), reserved=charged)
                forged = self.header(p, switched, other, model=wrong_model, minimum=wrong.transition.minimum,
                                     rules=wrong.transition.rules, row_count=BASE_ROWS, item_root=digest, tx=tx)
                with self.assertRaisesRegex(ValueError, "scheduled activation"):
                    index.stage(self.net, p, switched, header=mined(p, forged))
                self.assertEqual((index.tip, index.results, index.known), (p, {}, set()))
                with patch.object(JobExecution, "generated_job", side_effect=AssertionError("generated migration job")):
                    result = index.stage(self.net, p, data, header=mined(p, header))
                child = result.child
                self.assertEqual(result.checked_positions, range(BASE_ROWS))
                self.assertEqual((result.work, result.gross, result.minted, result.payout), (charged, 0, PAY, None))
                self.assertEqual(result.transactions["bills"][0]["status"], 0)
                self.assertEqual((child.improvements, child.target, child.delivery),
                                 (p.improvements, p.target, capacity.Delivery()))
                self.assertEqual((child.model.id, child.rules, child.minimum),
                                 (resolved_model.id, resolved.transition.rules, resolved.transition.minimum))
                self.assertEqual(child.book.upgrade_receipts[row.id], V1 + u64(h) + row.id + u8(int(not passes)))
                self.assertEqual(child.book.values[17, u64(h + 100) + self.producer], V1 + u128(PAY + 31))
                self.assertEqual(child.supply, p.supply - expired - tx["burn"] + PAY)
                self.assertEqual(p.book.committed_root(), before)


class SettlementBounds(TestCase):
    def test_migration_reserves_and_inclusive_measurement_limits(self):
        stage_limits = (8589934592, 2000000, 2100000)
        small = 131437182843904, 16339945549728
        wide = 140367509847040, 25270272552864
        space = capacity.edit_limits(capacity.Capacity(positions=1))
        for stage, diff, layouts, expected in (
                ((1, 1, 1), (4095, 100000), (small, small),
                 (267271338457088, (546486723436448, 546486723436448))),
                ((4380360862, 16983, 16983), (16983, 6579297280), (small, wide),
                 (290040050087936, (569255435067296, 596046416076704)))):
            panels = tuple(panel for panel, _ in layouts)
            expected_work, reserves = expected
            paths = tuple(admission.MigrationOutcome(panel, service, 12, True, space, reserve)
                          for (panel, service), reserve in zip(layouts, reserves, strict=True))

            def check(stage=stage, paths=paths, panels=panels):
                return admission.check_migration(stage, stage_limits, diff, panels, paths,
                                                 historical_service=small[1])

            self.assertEqual(check(), admission.MigrationCharge(expected_work, reserves))
            for i, reserve in enumerate(reserves):
                for budget in (reserve - 1, reserve, reserve + 1):
                    with self.subTest(path=i, budget=budget):
                        changed = tuple(replace(path, score_budget=budget) if j == i else path
                                        for j, path in enumerate(paths))
                        if budget < reserve:
                            with self.assertRaisesRegex(ValueError, "migration forward work"):
                                check(paths=changed)
                        else:
                            self.assertEqual(check(paths=changed).reserves, reserves)
            for i, limit in enumerate(stage_limits):
                for amount in (limit - 1, limit, limit + 1):
                    with self.subTest(stage_field=i, amount=amount):
                        changed = tuple(amount if i == j else n for j, n in enumerate(stage))
                        if amount > limit:
                            with self.assertRaisesRegex(ValueError, "migration staging"):
                                check(stage=changed)
                        else:
                            self.assertEqual(check(stage=changed).work, expected_work)
            for work in (299999999999999, 300000000000000, 300000000000001):
                measured = panels[0], work - panels[0] - diff[0] * (1 << 30)
                room = tuple(replace(path, score_budget=720000000000000) for path in paths)
                if work > 300000000000000:
                    with self.assertRaisesRegex(ValueError, "migration job work"):
                        check(panels=measured, paths=room)
                else:
                    self.assertEqual(check(panels=measured, paths=room).work, work)

    def test_checked_return_height_and_closing_supply_widths(self):
        key = TestKey(b"A" * 32, b"B" * 32)
        grant = grants.Grant(key.account, Z, 0, key.public, 1, 1)
        last = MAX_U64 - 25
        for h in (last - 1, last, last + 1):
            if h > last:
                with self.assertRaisesRegex(ValueError, "mining return subject"):
                    grants.reserve_lock(grant, 1, h, ())
            else:
                locked, (event,) = grants.reserve_lock(grant, 1, h, ())
                self.assertEqual((locked.free, event.due), (0, h + 25))
        for minted in (99999, 100000, 100001):
            prior = MAX_U128 - 100000
            if minted > 100000:
                with self.assertRaisesRegex(ValueError, "supply overflow"):
                    rewards.closing_supply(prior, 0, minted)
            else:
                self.assertEqual(rewards.closing_supply(prior, 0, minted), prior + minted)
