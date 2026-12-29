"""Compact sibling authentication and collection through checked replay."""

from contextlib import contextmanager
from dataclasses import replace
from io import BytesIO
from tempfile import gettempdir
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import (admission, bounties, capacity, consensus, grants, node_sibling, replay, rewards,
                                    transactions, upgrade)
from reference.py.nacre_ref.authority import ChangeAuthority
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.edits import Edit, Op, fixture
from reference.py.nacre_ref.ledger import Account, state_key
from reference.py.nacre_ref.model import HEAD, PINS, Region
from reference.py.nacre_ref.nbe import H, MAX_U128, Reader, V1, V2, Z, list_branch, root, seq, u64, u128, varint
from reference.py.nacre_ref.network import Network, state
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.node_rows import RowLayout
from reference.py.nacre_ref.node_stream import PART_BYTES, Reservations, Resources, Seekable, Span
from reference.py.nacre_ref.outcome import Plan
from reference.py.nacre_ref.scorer import Work
from reference.py.nacre_ref.verification import ItemResult, Policy1ItemTable
from reference.py.tests import test_node_settlement as p13


NATIVE_WORK = consensus.work_hash


class Source(dict):
    def __init__(self, objects=()):
        super().__init__(objects)
        self.lookups = []

    def get(self, key):
        self.lookups.append(key)
        return super().get(key)


class CompactCollection(TestCase):
    @classmethod
    def setUpClass(cls):
        class Fixture(p13.CheckedSettlement):
            pass

        Fixture.setUpClass()
        cls.addClassCleanup(Fixture.doClassCleanups)
        cls.helper = Fixture()
        cls.capacity = Resources(memory=2 << 30)
        cls.resources = Reservations(lambda: cls.capacity, gettempdir())
        cls.helper.resources = cls.resources
        # Stage a real isolated activation with all 32 launch families enabled.
        profile = cls.helper.fixture
        registry = p13.proposals.registry(*range(32))
        net = Network._for_profile_tests(((registry, p13.proposals.REPORT, p13.proposals.SPEC),))
        p = net.parent
        book = p.book.copy()
        author = net.keys["author-a"]
        book.accounts[author.account] = Account(50_000_000_000, author.rule)
        funded = replace(p, book=book, state=state(None, net.upgrade, p.minimum, book, book.total))
        action, detached, _ = p13.proposals.proposal(net, parent=funded, roster=registry)
        profile.boundary, profile.row = profile.lock(funded, action, profile.tokenizer | detached, network=net)
        type(profile).net = net
        cls.helper.net = net
        cls.helper.active = profile.stage_height(profile.boundary, replay.checked_activation(net, profile.boundary, {}))
        cls.net, cls.author, cls.producer = cls.helper.net, cls.helper.author, cls.helper.producer
        (cls.parent, cls.improvement, cls.payloads, cls.pair, cls.items, cls.regular, cls.mining,
         cls.grant, cls.commit, cls.demand) = cls.helper.landing_fixture()
        cls.wires = tuple(item.encode(draw=cls.pair.draw) for item in cls.items)
        item = cls.items[0]
        cls.bad_first = replace(item, child=(item.child[0] + 1, [])).encode(draw=cls.pair.draw)

    def frozen(self, *, plan=None):
        """Use a larger frozen landing envelope in this history fixture."""
        original = self.parent
        terms = replay.landing(original)
        caps = capacity.Capacity(score=7, registrations=3)
        p = original.ancestor(terms.trial.a - 1)
        for height in range(terms.trial.a, original.height + 1):
            old = original.ancestor(height)
            opened = old.opened_trial
            if height == terms.trial.a:
                opened = replace(opened, capacity=caps, plan=plan or opened.plan)
            p = replace(old, previous=p, opened_trial=opened, controller=replace(old.controller, capacity=caps))
        return p

    def candidate(self, *, p=None, improvement=None, payloads=None, row_faults=None, signed=(),
                  target=0, mismatch=False, header_changes=None, pair=None, wires=None, activation=None,
                  mining=None, grant=None):
        p = self.parent if p is None else p
        pair = self.pair if pair is None else pair
        wires = self.wires if wires is None else wires
        row_faults = {} if row_faults is None else row_faults
        if activation is None:
            improvement = self.improvement if improvement is None else improvement
            payloads = self.payloads if payloads is None else payloads
            claimed = (p.model.id, *(edit.after for edit in improvement.edits))
            detached = tuple(payloads[admission.Reveal.decode(edit.opening, policy=1).payload]
                             for edit in improvement.edits)
            form = b"\0\1" + improvement.encode()
            rules, model = None, pair.after
        else:
            claimed = pair.before.id, pair.after.id
            detached, payloads = (), {}
            form = consensus.transition_field(activation.transition) + b"\0"
            rules = activation.transition.rules
            model = pair.after if activation.transition.outcome == 0 else pair.before
        total = (len(claimed) - 1) * len(wires)
        ids = []
        body = bytearray(consensus.V7 + b"\0" + seq(signed) + form + varint(total))
        for offset in range(total):
            i, position = divmod(offset, len(wires))
            wire = self.bad_first if mismatch and offset == 0 else wires[position]
            if not activation and i:
                wire = u64(i + 1) + wire[8:]
            wire = row_faults.get(offset, wire)
            body.extend(wire)
            ids.append(H("exam-result", b"\3\0" + pair.draw.id + claimed[i] + claimed[i + 1] + wire))
        item_root, path = list_branch(iter(ids), target, total)
        book, _, _, _ = replay.start_block(p, activation)
        decoded = tuple(transactions.decode_signed(raw, transactions.ExamLimits(policy=1)) for raw in signed)
        tips = sum(tx.tip for tx, *_ in decoded)
        tx_roots = (root(tx.id for tx, *_ in decoded), root(H("tx-witness", d[3]) for d in decoded), Z)
        gross = rewards.issuance(p.improvements, activation is None, p.supply, p.opening, p.tail)[0]
        changes = header_changes or {}
        bond = changes["bond"] if "bond" in changes else grants.required_bond(gross, tips, replay.liability_rules(book))
        head = self.helper.header(p, bytes(body), book, detached=detached, model=model, rules=rules,
                                  tx=dict(ids=decoded, roots=tx_roots, units=0), row_count=total,
                                  item_root=item_root, bond=bond)
        head = replace(head, **changes).mine(key=mining or self.mining, grant=grant or self.grant, ids=p.ids)
        action = transactions.CompactFiling(head.id, ids[target], path)
        return action, (head.encode(), bytes(body), Source(payloads)), head

    def resolve(self, action, candidate, *, p=None, activation=None, replacement=Z):
        p = self.parent if p is None else p
        return replay.compact_filing(self.net, p, action.encode()[1:], Source({action.block: candidate}), replacement,
                                     activation, resources=self.resources)

    def filing_tx(self, action, *, p=None, limit=400000):
        p = self.parent if p is None else p
        nonce = p.book.accounts[self.author.account].lanes[0]
        tx = transactions.Tx(p.net, transactions.Participant(self.author.account, nonce=nonce), (action,),
                             limit, 0, p.height + 1, policy=1)
        return tx.signed(self.author)

    def test_collection_for_real_2104_row_sibling_and_exact_billing(self):
        p = self.parent
        self.assertEqual(len(self.items), 2104)
        for mismatch, bill in ((False, 208800), (True, 212768)):
            action, candidate, header = self.candidate(mismatch=mismatch)
            signed = self.filing_tx(action)
            self.assertEqual((action.path[18], len(action.encode()) - 1, len(signed)), (12, 469, 3953))
            before, _, _, _ = replay.start_block(p, None)
            with (patch.object(Policy1ItemTable, "read", side_effect=AssertionError("sibling table")),
                  patch.object(JobExecution, "matches_endpoint", autospec=True,
                               side_effect=JobExecution.matches_endpoint) as score,
                  patch.object(node_sibling, "package_root", wraps=node_sibling.package_root) as passes):
                after, tx = transactions.settle(before, (signed,), p.net, p.height + 1,
                                                lookup=lambda _: self.resolve(action, candidate))
            self.assertEqual((score.call_count, passes.call_count, candidate[2].lookups), (2, 1, list(self.payloads)))
            self.assertEqual(tx["bills"][0]["intrinsic"] + 1000, 65248)
            self.assertEqual((tx["bills"][0]["status"], tx["bills"][0]["units"]), (0, bill))
            filed = tx["filing"]
            self.assertEqual(filed.proof, b"\3\0" + header.id +
                             (self.bad_first if mismatch else self.wires[0]) + action.path)
            self.assertEqual(filed.verdict["upheld"], mismatch)
            self.assertEqual(tx["work"], self.pair.dispute_work(0, p.book.settings))
            self.assertEqual((after.mining_grant(self.producer).free, tx["extra"]),
                             (0, 750000) if mismatch else (1000000, 100000))

            data = consensus.V7 + b"\0" + seq((signed,)) + bytes(3)
            h = p.height + 1
            after.post(h, p.model.id)
            after.award_block(h, self.producer, 0, 0, ())
            replacement = self.helper.header(p, data, after, tx=tx)
            branch = replay.BranchIndex(p, resources=self.resources)
            checked = branch.stage(self.net, p, data, header=p13.mined(p, replacement),
                                   siblings={header.id: candidate})
            self.assertEqual(checked.transactions, tx)
            self.assertEqual(branch.excluded, {header.id} if mismatch else set())

    def test_both_bills_and_both_credit_leaves_are_preflighted(self):
        p, sender = self.parent, self.author.account
        h = p.height + 1
        before, _, _, _ = replay.start_block(p, None)
        credit = u64(h + 100) + sender
        due = u64(h + 100) + b"\x11" + state_key(17, credit)
        before.award(h + 100, sender, 9)
        original = before.committed_root()
        for mismatch in (False, True):
            action, candidate, _ = self.candidate(mismatch=mismatch)
            filing = self.resolve(action, candidate)

            def settle(book, limit):
                return transactions.settle(book, (self.filing_tx(action, limit=limit),), p.net, h,
                                           lookup=lambda _: filing)

            with patch.object(JobExecution, "scorer", side_effect=AssertionError("failed preflight scored")):
                for limit in (208799, 208800, 208801, 212767):
                    with self.subTest(mismatch=mismatch, limit=limit):
                        after, tx = settle(before, limit)
                        self.assertEqual((tx["bills"][0]["status"], tx["bills"][0]["units"], tx["work"], tx["extra"]),
                                         (2, limit, 0, 0))
                        self.assertEqual(after.mining_grant(self.producer), before.mining_grant(self.producer))
                for field in ((17, credit), (21, due)):
                    incomplete = before.copy()
                    del incomplete.values[field]
                    after, tx = settle(incomplete, 400000)
                    self.assertEqual((tx["bills"][0]["status"], tx["bills"][0]["units"], tx["work"], tx["extra"]),
                                     (1, 65248, 0, 0))
                    self.assertEqual(after.values, incomplete.values)
                empty_grant = before.copy()
                empty_grant.save_mining_grant(self.producer, None)
                _, tx = settle(empty_grant, 400000)
                self.assertEqual((tx["bills"][0]["status"], tx["work"], tx["extra"]), (1, 0, 0))

            for balance in (499999, 500000, 500001):
                funds = before.copy()
                funds.accounts[sender] = replace(funds.accounts[sender], balance=balance)
                after, tx = settle(funds, 400000)
                self.assertEqual(tx["bills"][0]["status"], int(balance == 499999))
                if balance == 499999:
                    self.assertEqual((tx["work"], tx["extra"], after.spendable(sender)), (0, 0, balance - 65248))

            for limit in (212768, 212769):
                after, tx = settle(before, limit)
                billed = 212768 if mismatch else 208800
                burned = 750000 if mismatch else 100000
                bill, = tx["bills"]
                self.assertEqual((bill["status"], bill["units"], bill["returned"], tx["extra"]),
                                 (0, billed, limit - billed, burned))
                self.assertEqual(after.spendable(sender), before.spendable(sender) - billed - (0 if mismatch else burned))
                self.assertEqual(after.values[17, credit], V1 + u128(9 + 250000 * mismatch))
                self.assertEqual(after.values[21, due], V1 + b"\0" + u128(9 + 250000 * mismatch) + sender)

            pending = before.copy()
            pending.accounts[sender] = replace(pending.accounts[sender], pending=(self.author.rule, h + 1))
            expensive_equality = 208800 + 64 * (len(self.author.rule) + 8)
            with patch.object(JobExecution, "scorer", side_effect=AssertionError("equality preflight scored")):
                _, tx = settle(pending, expensive_equality - 1)
            self.assertEqual((tx["bills"][0]["status"], tx["work"], tx["extra"]), (2, 0, 0))
            for limit in (expensive_equality, expensive_equality + 1):
                _, tx = settle(pending, limit)
                bill, = tx["bills"]
                self.assertEqual((bill["status"], bill["units"]), (0, 212768 if mismatch else expensive_equality))
            self.assertEqual(before.committed_root(), original)

    def test_generated_collection_waits_on_missing_input_and_nested_capacity(self):
        parent = self.parent
        h = parent.height + 1
        token_key = 35, bytes.fromhex(PINS[0][1])
        book = parent.book.copy()
        book.active_data = book.active_data.copy()
        tokenizer = book.active_data.pop(token_key)
        missing = replace(parent, book=book)
        position = len(self.items) - 1
        row = self.items[position]
        self.assertEqual(row.kind, 25)
        wrong = replace(row, before_ids=(int(row.before_ids[0] == 0), *row.before_ids[1:]))
        with JobExecution.for_test(book.settings, resources=self.resources, tokenizer=tokenizer) as jobs:
            jobs.check_endpoint(self.pair.draw, position, wrong.baseline, wrong.before_ids)

        band = next(band for band in self.pair.draw.schedule.bands if band.first <= position < band.first + band.quota)
        build_check = band.factor * 268435456
        cost = sum(Work(model).cold + Work(model).generation(band.input_ids, band.output_ids) + build_check
                   for model in (self.pair.before, self.pair.after))
        before, _, _, _ = replay.start_block(missing, None)
        initial = before.committed_root()
        reservation = JobExecution.reservation
        for mismatch, item in ((False, row), (True, wrong)):
            action, candidate, header = self.candidate(target=position,
                                                       row_faults={position: item.encode(draw=self.pair.draw)})
            signed = self.filing_tx(action)
            self.assertEqual((action.path[18], len(signed)), (6, 3761))
            observed = []

            def settle(source):
                return transactions.settle(before, (signed,), parent.net, h, available_work=cost,
                                           lookup=lambda _: self.resolve(action, source, p=missing),
                                           observe_filing=observed.append)

            with self.assertRaisesRegex(consensus.Pending, "missing pinned generated tokenizer"):
                settle(candidate)
            self.assertEqual(observed, [])
            resident = self.resources._used[:]
            endpoints = []

            @contextmanager
            def wait_on_second(jobs, operation, **inputs):
                if operation == "causal":
                    endpoints.append(inputs["model"].id)
                    if len(endpoints) == 2:
                        raise consensus.Pending("nested causal capacity")
                with reservation(jobs, operation, **inputs):
                    yield

            restored = (*candidate, {token_key: tokenizer})
            with patch.object(JobExecution, "reservation", wait_on_second):
                with self.assertRaisesRegex(consensus.Pending, "nested causal capacity"):
                    settle(restored)
            self.assertEqual(endpoints, [self.pair.before.id, self.pair.after.id])
            self.assertEqual((observed, before.committed_root(), self.resources._used), ([], initial, resident))
            after, tx = settle(restored)
            filed, = observed
            self.assertEqual((filed.target.id, filed.verdict["upheld"], tx["work"]), (header.id, mismatch, cost))
            self.assertEqual(tx["bills"][0]["units"], 209696 if mismatch else 205728)
            self.assertEqual(after.mining_grant(self.producer).free, 1000000 * (not mismatch))

    def test_collection_spends_full_debit_before_new_lock_and_survives_reorg(self):
        initial = self.parent
        h, bond = initial.height + 1, 1000000

        def funded(free):
            book = initial.book.copy()
            grant = book.mining_grant(self.producer)
            # Keep a return from an earlier height in the same grant.
            book.debit(self.producer, free)
            holding = replace(grant, free=bond + free, limit=bond + free)
            holding, (earlier,) = grants.reserve_lock(holding, bond, h - 1, ())
            book.reserve_mining_bond(holding, earlier)
            return replace(initial, book=book, state=state(None, Z, initial.minimum, book, book.total))

        p = funded(2 * bond)
        action, candidate, target = self.candidate(p=p, mismatch=True)
        siblings = {target.id: candidate}
        signed = self.filing_tx(action, p=p)
        u, pair = self.improvement, self.pair
        counted, item_root = p13.encoded_rows(pair, self.items)
        data = consensus.V7 + b"\0" + seq((signed,)) + b"\0\1" + u.encode() + counted
        before, _, _, _ = replay.start_block(p, None)
        book, tx = transactions.settle(before, (signed,), p.net, h, lookup=lambda _: self.resolve(action, candidate, p=p))
        grant = book.mining_grant(self.producer)
        self.assertEqual((grant.free, grant.locked, grant.remaining), (bond, bond, 2 * bond))
        earlier, = book.mining_events(self.producer)
        grant, (_, new) = grants.reserve_lock(grant, bond, h, (earlier,))
        book.reserve_mining_bond(grant, new)
        gain = u.edits[0].gain
        facts = ((self.commit.id, self.author.account, gain, None),)
        gross = rewards.issuance(p.improvements, True, p.supply, p.opening, p.tail)[0]
        book.post(h, pair.after.id, facts)
        book.award_block(h, self.producer, gross, 0, facts)
        upgrade.finish(book, h, ((self.regular.signals[0], gain),), self.regular.mask)
        header = self.helper.header(p, data, book, model=pair.after, minimum=pair.after.size, gain=gain,
                                    demand=self.demand, detached=tuple(self.payloads.values()), tx=tx, bond=bond,
                                    row_count=len(self.items), item_root=item_root)
        raw = p13.mined(p, header, self.mining, self.grant)

        short = funded(2 * bond - 1)
        short_root = short.book.committed_root()
        with self.assertRaisesRegex(ValueError, "mining grant backing"):
            replay.replay(self.net, short, data, self.payloads, header=raw, siblings=siblings, resources=self.resources)
        self.assertEqual(short.book.committed_root(), short_root)
        extra = funded(2 * bond + 1)
        extra_book = book.copy()
        extra_book.debit(self.producer, 1)
        extra_book.save_mining_grant(self.producer, replace(grant, free=1, limit=grant.limit + 1))
        rebound = self.helper.header(extra, data, extra_book, model=pair.after, minimum=pair.after.size, gain=gain,
                                     demand=self.demand, detached=tuple(self.payloads.values()), tx=tx, bond=bond,
                                     row_count=len(self.items), item_root=item_root)
        accepted = replay.replay(self.net, extra, data, self.payloads,
                                 header=p13.mined(extra, rebound, self.mining, self.grant), siblings=siblings,
                                 resources=self.resources)
        self.assertEqual(accepted.child.book.mining_grant(self.producer).free, 1)

        branch = replay.BranchIndex(p, resources=self.resources)
        broken = p13.mined(p, replace(header, receipt_root=Z), self.mining, self.grant)
        with self.assertRaisesRegex(ValueError, "transaction roots"):
            branch.stage(self.net, p, data, self.payloads, header=broken, siblings=siblings)
        key = target.id, 0
        proof = branch.evidence[key]
        self.assertEqual(proof, b"\3\0" + target.id + self.bad_first + action.path)
        self.assertEqual((branch.results, branch.tip, branch.excluded), ({}, p, {target.id}))

        paid = branch.stage(self.net, p, data, self.payloads, header=raw, siblings=siblings).child
        self.assertIs(branch.select(), paid)
        self.assertEqual(paid.book.mining_grant(self.producer), grant)
        self.assertEqual(paid.book.mining_events(self.producer), (earlier, new))
        credit = u64(h + 100) + self.author.account
        self.assertEqual(paid.book.values[17, credit], V1 + u128(250000 + rewards.block_awards(gross, 0)[1]))

        source = Source(siblings)
        candidate[2].lookups.clear()
        _, later = transactions.settle(paid.book, (self.filing_tx(action, p=paid),), p.net, h + 1,
                                       lookup=lambda wire: replay.compact_filing(self.net, paid, wire, source, Z,
                                                                                 resources=self.resources))
        self.assertEqual((later["bills"][0]["status"], later["work"], later["extra"]), (1, 0, 0))
        self.assertEqual((source.lookups, candidate[2].lookups), ([target.id], []))

        other = p
        for _ in range(2):
            empty = consensus.V7 + bytes(5)
            other_book, _, _, _ = replay.start_block(other, None)
            height = other.height + 1
            other_book.post(height, other.model.id)
            other_book.award_block(height, self.producer, 0, 0, ())
            upgrade.finish(other_book, height, (), 0)
            other_header = self.helper.header(other, empty, other_book)
            other = branch.stage(self.net, other, empty, header=p13.mined(other, other_header)).child
        self.assertIs(branch.select(), other)
        self.assertNotIn((17, credit), other.book.values)
        self.assertEqual(other.book.mining_grant(self.producer), p.book.mining_grant(self.producer))
        self.assertEqual(other.book.mining_events(self.producer), (earlier,))
        self.assertEqual(other.book.accounts[self.author.account], p.book.accounts[self.author.account])
        restarted = replay.BranchIndex.resume(p, branch.private_state(), resources=self.resources)
        self.assertEqual((restarted.evidence[key], restarted.excluded), (proof, {target.id}))

    def test_prefix_authority_and_bindings_precede_either_score(self):
        p = self.parent
        tx, _ = self.helper.transfer(p, tip=0)
        changed_rule = self.net.keys["author-b"].rule
        signed = replace(tx, transfers=(ChangeAuthority(2, changed_rule),)).signed(self.author)
        common, _, _, _ = replay.start_block(p, None)
        rotated, receipt = transactions.settle(common, (signed,), p.net, p.height + 1)
        self.assertEqual(receipt["bills"][0]["status"], 0)
        self.assertEqual(rotated.accounts[self.author.account].auth, changed_rule)
        moved = p.book.copy()
        moved.accounts[self.author.account] = rotated.accounts[self.author.account]
        wrong_parent = replace(p, book=moved)
        row = self.items[0]
        for side in ("baseline", "child"):
            wrong = replace(row, **{side: (getattr(row, side)[0] + 1, [])})
            action, candidate, _ = self.candidate(signed=(signed,), row_faults={0: wrong.encode(draw=self.pair.draw)})
            with patch.object(JobExecution, "matches_endpoint", autospec=True,
                              side_effect=JobExecution.matches_endpoint) as run:
                self.assertTrue(self.resolve(action, candidate).verify()["upheld"])
                self.assertEqual([call.args[3].model.id for call in run.call_args_list],
                                 [self.pair.before.id, self.pair.after.id])
            with patch.object(JobExecution, "scorer", side_effect=AssertionError("unbound prefix scored")):
                with self.assertRaisesRegex(ValueError, "Ed25519 signature"):
                    self.resolve(action, candidate, p=wrong_parent)
        first, = self.improvement.edits
        for changed, error in ((replace(self.improvement, view=Z), "seed or view"),
                               (replace(self.improvement, edits=(replace(first, after=Z),)), "prefix model")):
            action, candidate, _ = self.candidate(improvement=changed, mismatch=True)
            with (patch.object(JobExecution, "scorer", side_effect=AssertionError("unbound prefix scored")),
                  self.assertRaisesRegex(ValueError, error)):
                self.resolve(action, candidate)

    def test_dispatch_geometry_bond_and_work_before_detached_lookups(self):
        action, candidate, header = self.candidate()
        p = self.parent
        store = Source({action.block: candidate})
        invalid = [replace(action, path=action.path[:10] + u64(count) + action.path[18:])
                   for count in (0, 1544, 2103, 2105, 4208)]
        invalid.extend((replace(action, path=action.path[:2] + u64(2104) + action.path[10:]),
                        replace(action, path=action.path[:18] + b"\x0b" + action.path[19:-32]),
                        replace(action, path=action.path[:18] + b"\x0d" + action.path[19:] + Z)))
        for bad in invalid:
            with self.subTest(path=bad.path[:19]), self.assertRaises(ValueError):
                replay.compact_filing(self.net, p, bad.encode()[1:], store, Z, resources=self.resources)
        with self.assertRaisesRegex(ValueError, "self filing"):
            replay.compact_filing(self.net, p, action.encode()[1:], store, action.block, resources=self.resources)
        self.assertEqual(store.lookups, [])
        for changes, error in ((dict(bond=header.bond - 1), "positive backing"),
                               (dict(bond=header.bond + 1), "mining grant backing"),
                               (dict(tx_root=Z), "empty transaction roots"),
                               (dict(work=header.work + 1), "block work"),
                               (dict(height=header.height + 1), "wrong-branch")):
            with self.subTest(changes=changes):
                bad, invalid_candidate, _ = self.candidate(header_changes=changes)
                with self.assertRaisesRegex(ValueError, error):
                    self.resolve(bad, invalid_candidate)
                self.assertEqual(invalid_candidate[2].lookups, [])
        self.resolve(action, candidate)
        self.assertEqual(candidate[2].lookups, list(self.payloads))

    def test_native_work_checks_the_complete_v7_sibling(self):
        with patch.object(consensus, "work_hash", NATIVE_WORK):
            action, candidate, header = self.candidate(mismatch=True)
            filing = self.resolve(action, candidate)
        self.assertEqual((header.encode()[:2], len(header.encode())), (consensus.V7, 3997))
        self.assertTrue(filing.verify()["upheld"])

    def test_exact_package_length_and_proof_hash_before_payload_lookup(self):
        action, candidate, header = self.candidate()
        for declared in (header.package_bytes - 1, header.package_bytes, header.package_bytes + 1):
            changed, source, _ = self.candidate(header_changes={"package_bytes": declared})
            if declared != header.package_bytes:
                with self.assertRaisesRegex(ValueError, "availability length"):
                    self.resolve(changed, source)
                self.assertEqual(source[2].lookups, [])
            else:
                self.resolve(changed, source)
                self.assertEqual(source[2].lookups, list(self.payloads))
        wrong = replace(action, path=action.path[:-1] + bytes((action.path[-1] ^ 1,)))
        with self.assertRaisesRegex(ValueError, "filing list proof"):
            self.resolve(wrong, candidate)
        self.assertEqual(candidate[2].lookups, [])

    def test_suffix_transport_fault_requires_a_commitment(self):
        action, candidate, header = self.candidate()
        raw, data, _ = candidate
        owner, payload = next(iter(self.payloads.items()))
        changed = payload[:-1] + bytes((payload[-1] ^ 1,))
        body_copy = data[:-1] + bytes((data[-1] ^ 1,))
        for copy in ((raw, data, {owner: changed}), (raw, body_copy, self.payloads), (raw, data, {}),
                     (raw, data + payload, {})):
            with self.assertRaisesRegex(consensus.Pending, "missing-data"):
                self.resolve(action, copy)

        def rebind(full):
            parts = root(full[i:i + PART_BYTES] for i in range(0, len(full), PART_BYTES))
            rebound = replace(header, part_root=parts).mine(key=self.mining, grant=self.grant, ids=self.parent.ids)
            return replace(action, block=rebound.id), rebound.encode()

        for body, edit, reason in ((body_copy, payload, "body ID"), (data, changed, "payload ID")):
            filing, auth = rebind(body + edit)
            with self.assertRaisesRegex(ValueError, reason):
                self.resolve(filing, (auth, body, {owner: edit}))
        # An incorrect row count is a body byte under part_root like any
        # other. The prefix and openings fix the split, so Rust's
        # Framed::read and this reader both report the stale body ID.
        count = varint(header.item_count)
        at = data.index(count + u64(1) + u64(0))
        recount = data[:at] + varint(header.item_count - 1) + data[at + len(count):]
        self.assertEqual(len(recount), len(data))
        filing, auth = rebind(recount + payload)
        with self.assertRaisesRegex(consensus.Pending, "missing-data"):
            self.resolve(action, (raw, recount, self.payloads))
        with self.assertRaisesRegex(ValueError, "body ID"):
            self.resolve(filing, (auth, recount, self.payloads))
        broken, invalid, _ = self.candidate(header_changes={"part_root": Z})
        with self.assertRaisesRegex(ValueError, "part root"):
            self.resolve(broken, invalid)
        self.assertEqual(self.resolve(action, candidate).verify()["reason"], "item-correct")

    def test_nested_target_is_never_loaded_and_order_and_tips_are_bound(self):
        p = self.parent
        nested = transactions.CompactFiling(H("block-header", b"unavailable"), Z, V1 + u64(0) + u64(1) + b"\0")
        signed = self.filing_tx(nested)
        _, bad_nonce = self.helper.transfer(p, nonce=400, tip=17)
        action, candidate, header = self.candidate(signed=(signed, bad_nonce), mismatch=True)
        store = Source({header.id: candidate})
        with patch.object(transactions, "settle", side_effect=AssertionError("sibling execution")):
            accepted = replay.compact_filing(self.net, p, action.encode()[1:], store, Z, resources=self.resources)
            verdict = accepted.verify()
            self.assertTrue(verdict["upheld"])
        self.assertEqual(store.lookups, [header.id])
        self.assertEqual(candidate[2].lookups, list(self.payloads))
        tx, _ = self.helper.transfer(p, nonce=None, tip=17)
        bounty = replace(tx, transfers=(bounties.BountySettle(Z),)).signed(self.author)
        before, _, _, _ = replay.start_block(p, None)
        _, reverted = transactions.settle(before, (bounty,), p.net, p.height + 1)
        self.assertEqual((reverted["bills"][0]["status"], reverted["tips"]), (1, 17))
        rebounded, with_revert, _ = self.candidate(signed=(signed, bounty), mismatch=True)
        self.assertEqual(self.resolve(rebounded, with_revert).verify(), verdict)
        for txs, changes, reason in (((bad_nonce, signed), {}, "filing route"),
                                     ((signed, signed), {}, "duplicate transaction"),
                                     ((bad_nonce, bad_nonce), {}, "duplicate transaction"),
                                     ((signed, bad_nonce), {"witness_root": Z}, "transaction roots")):
            bad, invalid, _ = self.candidate(signed=txs, header_changes=changes)
            with self.assertRaisesRegex(ValueError, reason):
                self.resolve(bad, invalid)
            self.assertEqual(invalid[2].lookups, [])
        # Sum tips from the wire even though the nonce would fail inclusion.
        _, large_tip = self.helper.transfer(p, nonce=401, tip=500000)
        bad, invalid, _ = self.candidate(signed=(large_tip,), header_changes={"bond": 1000000})
        with self.assertRaisesRegex(ValueError, "positive backing"):
            self.resolve(bad, invalid)
        self.assertEqual(invalid[2].lookups, [])

    def test_first_of_23_checks_the_suffix_framing_without_applying_it(self):
        p = self.frozen()
        first, = self.improvement.edits
        opening = admission.Reveal.decode(first.opening, policy=1)
        count = len(self.wires)
        detached = b"ineligible suffix payload"
        owner = H("edit-payload", detached)
        # Same commitment and authority, wrong payload opening, repeated 22 times.
        # These are typed suffix bytes with valid object IDs and lengths.
        second = replace(opening, payload=owner, length=len(detached))
        suffix = replace(first, opening=second.encode(), after=H("manifest", b"claimed suffix"))
        u = replace(self.improvement, edits=(first,) + (suffix,) * 22, registration_root=root((opening.commit,) * 23))
        payloads = {**self.payloads, owner: detached}
        last = 22 * count
        raw = u64(23) + self.wires[0][8:]
        # A value outside 05's score bounds is an unrelated verdict fault.
        score_fault = raw[:21] + b"\xff" * 8 + raw[29:]
        action, candidate, header = self.candidate(p=p, improvement=u, payloads=payloads, mismatch=True,
                                                   row_faults={last: score_fault})
        self.assertEqual((header.item_count, action.path[18]), (48392, 16))
        self.assertGreater(header.package_bytes, PART_BYTES)
        with (patch.object(Policy1ItemTable, "read", side_effect=AssertionError("sibling table")),
              patch.object(node_sibling, "package_root", wraps=node_sibling.package_root) as passes):
            self.assertTrue(self.resolve(action, candidate, p=p).verify()["upheld"])
            self.assertEqual(passes.call_count, 1)
        self.assertEqual(candidate[2].lookups, [opening.payload] + [owner] * 22)
        # Leave aggregate byte headroom to exercise the per-row rejection.
        spare = max(range(1544, count), key=lambda position: len(self.wires[position]))
        short = replace(self.items[spare], comparison=23, before_ids=(0,), after_ids=(0,)).encode(draw=self.pair.draw)
        self.assertGreaterEqual(len(self.wires[spare]) - len(short), 8)
        for bad_wire, reason in ((raw[:29] + b"\1" + u64(0) + raw[30:], "check count"),
                                 (u64(22) + raw[8:], "item order"),
                                 (raw[:16] + b"\1" + raw[17:], "item kind")):
            malformed, other, _ = self.candidate(p=p, improvement=u, payloads=payloads,
                                                  row_faults={last: bad_wire, last + spare: short})
            with self.assertRaisesRegex(ValueError, reason):
                self.resolve(malformed, other, p=p)
            self.assertEqual(other[2].lookups, [])
        suffix_filing, other, _ = self.candidate(p=p, improvement=u, payloads=payloads, target=last)
        with self.assertRaisesRegex(ValueError, "registration subsequence"):
            self.resolve(suffix_filing, other, p=p)
        with self.assertRaisesRegex(consensus.Pending, "missing-data"):
            self.resolve(action, (*candidate[:2], self.payloads), p=p)
        with self.assertRaisesRegex(consensus.Pending, "missing-data"):
            self.resolve(action, (candidate[0], candidate[1][:-1], payloads), p=p)

    def test_sibling_tx_limits_are_framing_checks(self):
        p = self.parent
        tx, _ = self.helper.transfer(p, nonce=123)
        seal = transactions.ExamSeal(Z, 0, Z, 0)
        for count in (3, 4, 5):
            signed = tuple(replace(tx, sender=replace(tx.sender, nonce=tx.sender.nonce + i),
                                   transfers=(seal,)).signed(self.author) for i in range(count))
            action, candidate, _ = self.candidate(signed=signed)
            if count == 5:
                with self.assertRaisesRegex(ValueError, "exam attempt limit"):
                    self.resolve(action, candidate)
                self.assertEqual(candidate[2].lookups, [])
            else:
                self.resolve(action, candidate)
        for limit in (7999999, 8000000, 8000001):
            action, candidate, _ = self.candidate(signed=(replace(tx, limit=limit).signed(self.author),))
            self.resolve(action, candidate)
        for tips in (MAX_U128 - 1, MAX_U128, MAX_U128 + 1):
            total = tips - 10
            signed = (replace(tx, tip=10).signed(self.author),
                      replace(tx, sender=replace(tx.sender, nonce=124), tip=total).signed(self.author))
            action, candidate, _ = self.candidate(signed=signed, header_changes={"bond": 1000000})
            stage = "sibling tips" if tips > MAX_U128 else "score bond overflow"
            with self.assertRaisesRegex(ValueError, stage):
                self.resolve(action, candidate)
            self.assertEqual(candidate[2].lookups, [])

    def test_only_the_named_prefix_consumes_the_position_budget(self):
        p = self.frozen()
        terms = replay.landing(p)
        anchor = p.ancestor(terms.trial.anchor_height)
        profile = anchor.model.profile
        ordinal = profile.ordinals[HEAD]
        tensor = profile.layout[ordinal]
        self.assertGreaterEqual(tensor.count, 23)
        first, = self.improvement.edits
        opening = admission.Reveal.decode(first.opening, policy=1)
        entry, = p.registrations
        book = p.book.copy()
        records, payloads = [], {}
        limits = capacity.edit_limits(terms.capacity)
        for i in range(23):
            key = TestKey(bytes((80 + i,)) * 32, bytes((120 + i,)) * 32)
            book.accounts[key.account] = Account(0, key.rule)
            region = Region(ordinal, tuple((cell, cell + 1) for cell in tensor.inverse(i, 0)))
            edit = Edit(2, (Op(0, region, (0x40000000,)),), fixture(0).recipe, version=V2)
            payload = edit.payload()
            owner = H("edit-payload", payload)
            payloads[owner] = payload
            declared = admission.Declaration.read(Reader(edit.declaration(anchor.height)), limits)
            locks, footprint = admission.preflight_declaration(declared, profile, anchor.height, limits, lambda _: None)
            self.assertEqual(footprint["positions"], 1)
            hidden = admission.hide_payload(p.net, opening.anchor, opening.start, opening.trial,
                                            key.account, opening.salt, owner, policy=1)
            fee = admission.registration_fee(terms.trial, 1, rules=terms.admission)
            commit = replace(entry.commit, author=key.account, payer=key.account, hidden=hidden,
                             declared=declared, fee=fee)
            commit = p13.restamp(commit)
            commit = replace(commit, auth=p13.authority(key, p.net, "commit-sign", commit.core, initial=False))
            reveal = replace(opening, author=key.account, commit=commit.id, payload=owner, length=len(payload))
            reveal = replace(reveal, auth=p13.authority(key, p.net, "reveal-sign", reveal.core, initial=False))
            records.append((replace(entry, commit=commit, locks=locks), reveal, edit))
        records.sort(key=lambda record: admission.priority(record[0], self.pair.draw.seed))
        p = replace(p, book=book, registrations=tuple(record[0] for record in records))
        accepted, prior, model = [], [], p.model
        for registered, reveal, edit in records:
            model, charge = edit.apply(model, anchor.height, registered.commit.declared.raw,
                                       anchor=profile, prior=prior)
            self.assertEqual(charge["positions"], 1)
            accepted.append(replace(first, opening=reveal.encode(), after=model.id))
            prior.append(registered.locks)
        u = replace(self.improvement, edits=tuple(accepted),
                    registration_root=root(record[0].commit.id for record in records))
        pair = replace(self.pair, after=model)
        last = 22 * len(self.wires)
        with patch.object(JobExecution, "scorer", side_effect=AssertionError("position preflight scored")):
            for target, cap in ((0, 1), (last, 23)):
                action, candidate, _ = self.candidate(p=p, improvement=u, payloads=payloads, pair=pair, target=target)
                position_limits = (0, 1, 2, 22) if target == 0 else (22, 23, 24)
                for limit in position_limits:
                    rules = replace(p.controller.rules, position_unit=limit)
                    bounded = replace(p, controller=replace(p.controller, rules=rules))
                    with self.subTest(target=target, limit=limit):
                        if limit < cap:
                            with self.assertRaisesRegex(ValueError, "positions|remaining shape allowance"):
                                self.resolve(action, candidate, p=bounded)
                        else:
                            filing = self.resolve(action, candidate, p=bounded)
                            self.assertEqual(filing.proof[-len(action.path):], action.path)

    def test_payload_budget_and_concurrent_read_admission(self):
        p = self.frozen()
        first, = self.improvement.edits
        opening = admission.Reveal.decode(first.opening, policy=1)
        payload = b"typed suffix bytes" * 16
        owner = H("edit-payload", payload)
        suffix = replace(first, opening=replace(opening, payload=owner, length=len(payload)).encode())
        u = replace(self.improvement, edits=(first, suffix), registration_root=root((opening.commit,) * 2))
        action, candidate, _ = self.candidate(p=p, improvement=u, payloads={**self.payloads, owner: payload})
        length = opening.length + len(payload)
        for limit in (length - 1, length, length + 1):
            rules = replace(p.controller.rules, payload_unit=limit)
            bounded = replace(p, controller=replace(p.controller, rules=rules))
            candidate[2].lookups.clear()
            if limit < length:
                with self.assertRaisesRegex(ValueError, "payload budget"):
                    self.resolve(action, candidate, p=bounded)
                self.assertEqual(candidate[2].lookups, [])
            else:
                self.resolve(action, candidate, p=bounded)
                self.assertEqual(candidate[2].lookups, [opening.payload, owner])

        class Meter(Reservations):
            peak = 0

            def _acquire(self, amounts):
                super()._acquire(amounts)
                self.peak = max(self.peak, self._used[0])

        measured = Resources(memory=2 << 30)
        pool = Meter(lambda: measured, gettempdir())

        def acquire():
            return replay.compact_filing(self.net, p, action.encode()[1:], {action.block: candidate}, Z, resources=pool)

        reader = Span(Seekable(BytesIO(bytes(65536))), 0, 65536, 65536, pool)
        with reader.reserve_reader():
            pinned = pool._used[:]
            proof = acquire().proof
            peak = pool.peak
            for limit in (None, peak - 1, peak, peak + 1):
                measured = None if limit is None else Resources(memory=limit)
                if limit is None or limit < peak:
                    with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
                        acquire()
                else:
                    self.assertEqual(acquire().proof, proof)
                self.assertEqual(pool._used, pinned)
        self.assertEqual(pool._used, [0, 0, 0])

    def test_wide_named_row_over_65536_is_read_in_bounded_chunks(self):
        p = self.frozen(plan=Plan(2, (0, 0, 0, 7) + (0,) * 28))
        terms = replay.landing(p)
        view, draw, _ = replay.context(p, terms.trial)
        pair = replace(self.pair, draw=draw)
        claim, = self.improvement.edits
        opening = replace(admission.Reveal.decode(claim.opening, policy=1), draw=draw.id)
        signed = p13.authority(self.author, p.net, "reveal-sign", opening.core, initial=False)
        claim = replace(claim, opening=replace(opening, auth=signed).encode())
        u = replace(self.improvement, draw=draw.id, view=view.id, edits=(claim,))
        band, = (band for band in draw.schedule.bands if band.level == 7)
        target = band.first
        layout = RowLayout(draw)
        wires = list(self.wires[:1544])
        for position in range(1544, layout.rows):
            _, ordinal, cap = layout.recipe(position)
            history = (0,) * (cap if position == target else 1)
            item = ItemResult(1, position, 25, ordinal, (0, []), (0, []), history, history)
            wires.append(item.encode(draw=draw))
        self.assertEqual(len(wires[target]), 129067)
        action, candidate, header = self.candidate(p=p, improvement=u, pair=pair, wires=wires, target=target)
        reads = []
        read_at = Seekable.read_at

        def watch(source, offset, length):
            reads.append(length)
            return read_at(source, offset, length)

        with (patch.object(JobExecution, "scorer", side_effect=AssertionError("score before dispatch preflight")),
              patch.object(Seekable, "read_at", watch)):
            filing = self.resolve(action, candidate, p=p)
        self.assertEqual(filing.proof, b"\3\0" + header.id + wires[target] + action.path)
        self.assertEqual(filing.work, pair.dispute_work(target, p.book.settings))
        self.assertEqual(filing.check_work, sum(Work(model).check_auxiliary((8320 * 126,)) + 268435456 * 126
                                                for model in (pair.before, pair.after)))
        self.assertEqual(max(reads), 65536)
        before, _, _, _ = replay.start_block(p, None)
        with patch.object(JobExecution, "matches_endpoint", autospec=True,
                          side_effect=JobExecution.matches_endpoint) as run:
            _, tx = transactions.settle(before, (self.filing_tx(action, p=p),), p.net, p.height + 1,
                                        lookup=lambda _: filing, available_work=filing.work)
        self.assertEqual([call.args[2] for call in run.call_args_list], [target, target])
        self.assertEqual((tx["bills"][0]["units"], tx["work"], tx["filing"].verdict["upheld"]),
                         (208800, 82113319493632, False))

    def test_scheduled_migration_counts_one_small_pair_and_uses_zero_reward(self):
        p, _, _ = self.helper.migration_parent(True)
        book = p.book.copy()
        mining = TestKey(b"x" * 32, b"y" * 32)
        book.accounts[self.producer] = Account(10000000, self.net.keys["producer"].rule)
        amount = 1000001
        account, grant = grants.open_grant(self.producer, Z, book.accounts[self.producer], mining.public,
                                           amount, 1000)
        book.accounts[self.producer] = account
        book.save_mining_grant(self.producer, grant)
        p = replace(p, book=book, state=state(None, Z, p.minimum, book, book.total))
        attempt = replay.checked_activation(self.net, p, {}, resources=self.resources)
        pair, = attempt.comparisons(p, p.net)
        # Only the named row needs real scores. Other rows are framed claims.
        layout = RowLayout(pair.draw)
        minimal = []
        for position, (kind, ordinal, cap) in enumerate(layout.recipes()):
            checks = [0] * (2 if kind == 16 else int(kind in (9, 15)))
            history = (0,) if cap else ()
            row = ItemResult(0, position, kind, ordinal, (0, checks), (0, checks), history, history)
            minimal.append(row.encode(draw=pair.draw))
        _, signed = self.helper.transfer(p, tip=400000)
        for passed in (False, True):
            activation = replay.migration_outcome(p, attempt, passed)
            action, candidate, header = self.candidate(p=p, pair=pair, wires=minimal, activation=activation,
                                                       mining=mining, grant=grant.id, signed=(signed,))
            self.assertEqual((header.item_count, header.bond, action.path[18]), (1544, 1000000, 11))
            with patch.object(JobExecution, "generated_job", side_effect=AssertionError("migration generated a job")):
                filing = self.resolve(action, candidate, p=p, activation=activation)
                self.assertEqual(filing.proof, b"\3\0" + header.id + minimal[0] + action.path)
                self.assertEqual(filing.verify()["index"], 0)
            self.assertEqual(candidate[2].lookups, [])
        for count in (1543, 1545, 3088):
            bad = replace(action, path=action.path[:10] + u64(count) + action.path[18:])
            with self.assertRaisesRegex(ValueError, "filing item count"):
                self.resolve(bad, candidate, p=p, activation=activation)

        # An incorrect copy frames the transition's shape and
        # place. Its value is a body byte under part_root, so a changed hash
        # bound by the signed package proves the stale body ID (status 1).
        raw, data, source = candidate
        field = consensus.transition_field(activation.transition)
        at = data.index(field) + 1
        changed = data[:at] + bytes((data[at] ^ 1,)) + data[at + 1:]
        with self.assertRaisesRegex(consensus.Pending, "missing-data"):
            self.resolve(action, (raw, changed, source), p=p, activation=activation)
        # An absent transition of the same body length frames too, as in
        # Rust's BodyPrefix::read.
        absent = data[:at - 1] + b"\0" + data[at + 32:] + bytes(32)
        for copy in (changed, absent):
            rebound = replace(header, part_root=root(copy[i:i + PART_BYTES] for i in range(0, len(copy), PART_BYTES)))
            rebound = rebound.mine(key=mining, grant=grant.id, ids=p.ids)
            self.assertEqual((rebound.body_id, len(copy)), (header.body_id, len(data)))
            filing = replace(action, block=rebound.id)
            with self.assertRaisesRegex(ValueError, "filing body ID"):
                self.resolve(filing, (rebound.encode(), copy, Source()), p=p, activation=activation)
        # The shape is still framed: a transition with an improvement, an
        # option tag of 2 or a short hash is a bad transport copy.
        for broken in (changed[:at + 32] + b"\1" + changed[at + 33:], changed[:at - 1] + b"\2" + changed[at:],
                       changed[:at + 31] + changed[at + 32:]):
            parts = root(broken[i:i + PART_BYTES] for i in range(0, len(broken), PART_BYTES))
            bad = replace(header, part_root=parts).mine(key=mining, grant=grant.id, ids=p.ids)
            with self.assertRaisesRegex(consensus.Pending, "missing-data"):
                self.resolve(replace(action, block=bad.id), (bad.encode(), broken, Source()), p=p,
                             activation=activation)

    def test_dispatch_stages_retry_cleanly_after_missing_and_invalid_input(self):
        action, candidate, _ = self.candidate(mismatch=True)
        p = self.parent
        book, _, _, _ = replay.start_block(p, None)
        initial = book.committed_root()
        calls = []

        def settle(limit, actual=action, source=candidate, work=replay.prices(self.parent).block):
            signed = self.filing_tx(actual, limit=limit)

            def lookup(proof):
                calls.append(proof)
                return self.resolve(actual, source)

            return transactions.settle(book, (signed,), p.net, p.height + 1, lookup=lookup, available_work=work)[1]

        with patch.object(JobExecution, "scorer", side_effect=AssertionError("invalid or exhausted filing scored")):
            for limit in (65247, 65248, 65249, 212767):
                calls.clear()
                result = settle(limit)
                self.assertEqual((result["bills"][0]["status"], result["work"], result["extra"], result["filing"]),
                                 (2, 0, 0, None))
                self.assertEqual(len(calls), int(limit >= 65248))
            result = settle(400000, replace(action, result=Z))
            self.assertEqual((result["bills"][0]["status"], result["bills"][0]["units"], result["extra"]),
                             (1, 65248, 0))
            with self.assertRaises(consensus.Pending):
                settle(400000, source=(*candidate[:2], {}))
            with self.assertRaisesRegex(ValueError, "dispute work"):
                settle(400000, work=self.pair.dispute_work(0, p.book.settings) - 1)

            signed = self.filing_tx(action)
            with self.assertRaisesRegex(ValueError, "duplicate transaction"):
                transactions.settle(book, (signed, signed), p.net, p.height + 1,
                                    lookup=lambda _: self.fail("lookup before duplicate check"))
        cost = self.pair.dispute_work(0, p.book.settings)
        exact = settle(212768, work=cost)
        self.assertEqual(settle(212768, work=cost), exact)
        for result in (exact, settle(212769, work=cost + 1)):
            bill, = result["bills"]
            self.assertEqual((bill["status"], bill["units"], result["work"], result["extra"]),
                             (0, 212768, cost, 750000))
        self.assertEqual(book.committed_root(), initial)

    def test_conditional_opening_uses_common_parent_and_only_the_named_prefix(self):
        p = self.frozen()
        first, = self.improvement.edits
        entry, = p.registrations
        opening = admission.Reveal.decode(first.opening, policy=1)

        def rebind(author, original, expected):
            commit = replace(original, expected=expected)
            commit = p13.restamp(commit)
            commit = replace(commit, auth=p13.authority(author, p.net, "commit-sign", commit.core, initial=False))
            reveal = replace(opening, author=commit.author, commit=commit.id)
            reveal = replace(reveal, auth=p13.authority(author, p.net, "reveal-sign", reveal.core, initial=False))
            return replace(entry, commit=commit), replace(first, opening=reveal.encode())

        for expected in (p.model.id, self.pair.after.id):
            changed, claim = rebind(self.author, entry.commit, expected)
            parent = replace(p, registrations=(changed,))
            u = replace(self.improvement, edits=(claim,), registration_root=root((changed.commit.id,)))
            action, candidate, _ = self.candidate(p=parent, improvement=u, mismatch=True)
            if expected == p.model.id:
                self.assertTrue(self.resolve(action, candidate, p=parent).verify()["upheld"])
            else:
                with self.assertRaisesRegex(ValueError, "parent-result"):
                    self.resolve(action, candidate, p=parent)

        author = self.net.keys["author-b"]
        hidden = admission.hide_payload(p.net, opening.anchor, opening.start, opening.trial,
                                        author.account, opening.salt, opening.payload, policy=1)
        implied = replace(entry.commit, author=author.account, payer=author.account, hidden=hidden)
        second, claim = rebind(author, implied, p.model.id)
        second = replace(second, height=entry.height + 1)
        parent = replace(p, registrations=(entry, second))
        u = replace(self.improvement, edits=(first, claim), registration_root=root((entry.commit.id, second.commit.id)))
        action, candidate, _ = self.candidate(p=parent, improvement=u, mismatch=True)
        self.assertTrue(self.resolve(action, candidate, p=parent).verify()["upheld"])
        later, candidate, _ = self.candidate(p=parent, improvement=u, target=len(self.wires))
        with self.assertRaisesRegex(ValueError, "parent position"):
            self.resolve(later, candidate, p=parent)
