"""Proofs against checked v6/v7 history and replayed endpoint jobs."""
from dataclasses import replace
from tempfile import gettempdir
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import consensus, ledger, proofs, replay, transactions, upgrade, verification
from reference.py.nacre_ref.nbe import H, MAX_U64, V1, V2, Z, list_proof, root, seq, u8, u16, u32, u64, u128, verify_list
from reference.py.nacre_ref.node_jobs import JobExecution, JobReservation, job_memory
from reference.py.nacre_ref.node_samples import secrets
from reference.py.nacre_ref.node_stream import Reservations, Resources
from reference.py.nacre_ref.scorer import F, ScoreArithmetic, Work
from reference.py.tests import test_node_settlement as p13
from reference.py.tests.test_upgrades import checkpoint_at


V3 = u16(3)
V6, V7 = consensus.V6, consensus.V7


def overwrite(raw, offset, part):
    return raw[:offset] + part + raw[offset + len(part):]


def stop_before_scoring(*args, **kwargs):
    raise AssertionError("invalid or duplicate evidence reached a model")


def active_rowless(helper, parent, signed=(), *, activation=None, skew=0):
    transition = consensus.transition_field(activation.transition if activation else None)
    data = V7 + b"\0" + seq(signed) + transition + bytes(2)
    book, tx, _, _ = helper.base_book(parent, activation, signed)
    height = parent.height + 1
    book.post(height, parent.model.id)
    book.award_block(height, helper.producer, 0, tx["tips"], ())
    upgrade.finish(book, height, (), 0)
    h = helper.header(parent, data, book, tx=tx, rules=activation.transition.rules if activation else None)
    h = replace(h, time_ms=h.time_ms + skew)
    return replay.replay(helper.net, parent, data, header=p13.mined(parent, h), resources=helper.resources)


class CheckedHistory(TestCase):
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
        cls.net = cls.helper.net
        cls.author = cls.helper.author
        cls.producer = cls.helper.producer
        fixture = cls.helper.fixture
        boundary = fixture.boundary
        first = boundary.height - 15
        cls.prior = checkpoint_at(fixture.funded, first - 1, boundary.book)
        for height in range(first, boundary.height):
            cls.prior = replace(boundary.ancestor(height), previous=cls.prior)
        cls.prior = replace(cls.prior, state=boundary.state)
        tx, raw = cls.transfer(cls.prior)
        cls.legacy = replay.replay(cls.net, cls.prior, consensus.Body(transactions=(raw,)).encode(),
                                   producer=cls.producer, resources=cls.resources)
        cls.legacy_tx = tx, raw
        parent = cls.legacy.child
        activation = replay.checked_activation(cls.net, parent, {})
        txs = tuple(cls.transfer(parent, shift=i, policy=1) for i in range(3))
        cls.active = active_rowless(cls.helper, parent, tuple(raw for _, raw in txs), activation=activation)
        cls.active_txs = txs

    @classmethod
    def transfer(cls, parent, *, shift=0, policy=None):
        nonce = parent.book.accounts[cls.author.account].lanes[0]
        tx = transactions.Tx(parent.net, transactions.Participant(cls.author.account, nonce=nonce + shift),
                             ((cls.author.account, 1 + shift),), 400000, 11, parent.height + 1,
                             policy=parent.column.policy if policy is None else policy)
        return tx, tx.signed(cls.author)

    def test_settlement_at_both_sides_of_activation(self):
        for result, txs, version in ((self.legacy, (self.legacy_tx,), V2), (self.active, self.active_txs, V3)):
            selected = result.child
            paths, summary = proofs.Settlement.at(selected), result.transactions
            for index, (tx, raw) in enumerate(txs):
                with self.subTest(version=version, index=index):
                    tx_proof, full = paths.build(raw, summary, index)
                    self.assertEqual(tx_proof, version + selected.id + raw + list_proof(summary["ids"], index)
                                     + list_proof(summary["witnesses"], index))
                    self.assertEqual(full, version + tx_proof + summary["receipts"][index]
                                     + list_proof(summary["receipts"], index))
                    self.assertEqual(paths.verify_tx(tx_proof, tx.id, index), tx)
                    self.assertEqual(paths.verify_receipt(full, tx.id, index), summary["receipts"][index])
            requested = 1, self.author.account
            key = ledger.state_key(*requested)
            raw = V2 + selected.id + selected.state + ledger.proof(selected.leaves, key)
            self.assertEqual(ledger.verify_balance(raw, selected.id, selected.header.state, requested),
                             selected.leaves[key])
            with self.assertRaisesRegex(ValueError, "wrong-branch"):
                ledger.verify_balance(raw, selected.previous.id, selected.header.state, requested)

    def test_active_paths_reject_each_independent_mutation(self):
        result = self.active
        paths = proofs.Settlement.at(result.child)
        index = 1
        tx, raw = self.active_txs[index]
        tx_proof, receipt_proof = paths.build(raw, result.transactions, index)
        for offset, expected in ((0, 3), (2, 3), (36, 2), (38, 2)):
            for delta in (-1, 0, 1):
                with self.subTest(offset=offset, delta=delta):
                    data = overwrite(receipt_proof, offset, u16(expected + delta))
                    if delta:
                        with self.assertRaisesRegex(ValueError, "version"):
                            paths.verify_receipt(data, tx.id, index)
                    else:
                        self.assertEqual(paths.verify_receipt(data, tx.id, index), result.transactions["receipts"][index])
        for start in (36 + len(raw), 36 + len(raw) + len(list_proof(result.transactions["ids"], index)),
                      2 + len(tx_proof) + len(result.transactions["receipts"][index])):
            for offset, expected, size in ((start, 1, 2), (start + 2, index, 8), (start + 10, 3, 8),
                                           (start + 18, 2, 1)):
                for delta in (-1, 0, 1):
                    data = overwrite(receipt_proof, offset, (expected + delta).to_bytes(size, "little"))
                    with self.subTest(start=start, offset=offset - start, delta=delta):
                        if delta:
                            with self.assertRaises(ValueError):
                                paths.verify_receipt(data, tx.id, index)
                        else:
                            self.assertEqual(paths.verify_receipt(data, tx.id, index), result.transactions["receipts"][index])
        witness = 34 + len(raw) - 2
        with self.assertRaisesRegex(ValueError, "list proof"):
            paths.verify_tx(overwrite(tx_proof, witness, bytes((tx_proof[witness] ^ 1,))), tx.id, index)
        receipt_start = 2 + len(tx_proof)
        with self.assertRaisesRegex(ValueError, "list proof"):
            receipt = result.transactions["receipts"][index]
            units = int.from_bytes(receipt[36:44], "little") + 1
            changed = overwrite(overwrite(receipt, 36, u64(units)), 44, units.to_bytes(16, "little"))
            paths.verify_receipt(overwrite(receipt_proof, receipt_start, changed), tx.id, index)
        with self.assertRaisesRegex(ValueError, "wrong-branch"):
            paths.verify_tx(overwrite(tx_proof, 2, self.legacy.child.id), tx.id, index)
        for data in (tx_proof[:-1], tx_proof + b"\0"):
            with self.assertRaises(ValueError):
                paths.verify_tx(data, tx.id, index)
        for limit in (2, 3, 4):
            settings = dict(paths.settings)
            key = 6, "BlockTx"
            settings[key] = (limit, *settings[key][1:])
            selected = replace(paths, settings=settings)
            if limit < 3:
                with patch.object(proofs, "read_signed", side_effect=AssertionError("decoded above the Tx cap")):
                    with self.assertRaisesRegex(ValueError, "transaction location"):
                        selected.verify_tx(tx_proof, tx.id, index)
            else:
                self.assertEqual(selected.verify_tx(tx_proof, tx.id, index), tx)

        other = replace(tx, net=bytes((4, 0, 0, 0, 1, 0, 0, 0)))
        wire = other.signed(self.author)
        ids = (other.id,)
        witnesses = (H("tx-witness", transactions.witness_bundle(wire, transactions.ExamLimits(policy=1))),)
        header = replace(paths.header, tx_count=1, tx_root=root(ids), witness_root=root(witnesses))
        rebound = V3 + header.id + wire + list_proof(ids, 0) + list_proof(witnesses, 0)
        with self.assertRaisesRegex(ValueError, "transaction"):
            proofs.Settlement(header).verify_tx(rebound, other.id, 0)

    def test_compact_filing_inclusion_has_only_settlement_meaning(self):
        # Check the committed wire vector here. Settlement tests execute compact filings.
        parent = self.active.child
        action = transactions.CompactFiling(self.legacy.child.id, Z, V1 + u64(0) + u64(1) + b"\0")
        tx, _ = self.transfer(parent)
        tx = replace(tx, transfers=(action,), tip=0)
        raw = tx.signed(self.author)
        receipt = V1 + tx.id + bytes(2) + u64(208800) + u128(208800) + u128(0) + b"\0"
        values = {"ids": (tx.id,), "witnesses": (H("tx-witness", transactions.witness_bundle(
            raw, transactions.ExamLimits(policy=1))),), "receipts": (receipt,)}
        header = replace(parent.header, tx_count=1, **{name: root(values[column]) for name, column in (
            ("tx_root", "ids"), ("witness_root", "witnesses"), ("receipt_root", "receipts"))})
        paths = proofs.Settlement(header)
        with patch.object(verification.Comparison, "matches_committed", side_effect=stop_before_scoring):
            included, settled = paths.build(raw, values, 0)
            self.assertEqual(paths.verify_tx(included, tx.id, 0).actions, (action,))
            self.assertEqual(paths.verify_receipt(settled, tx.id, 0), receipt)
        for size in (len(raw) - 1, len(raw), len(raw) + 1):
            settings = dict(parent.book.settings)
            key = 8, "LargeTxBytes"
            settings[key] = (size, *settings[key][1:])
            selected = replace(paths, settings=settings)
            if size < len(raw):
                with self.assertRaisesRegex(ValueError, "signed transaction size"):
                    selected.build(raw, values, 0)
                with self.assertRaises(ValueError):
                    selected.verify_tx(included, tx.id, 0)
            else:
                self.assertEqual(selected.build(raw, values, 0), (included, settled))
                self.assertEqual(selected.verify_tx(included, tx.id, 0), tx)

    def test_ancestry_page_ending_at_activation_and_checked_suffix(self):
        legacy, active = self.legacy.child, self.active.child
        page = proofs.build_ancestry(self.prior, active)
        self.assertEqual(page, V7 + self.prior.id + seq((legacy.header.encode(), active.header.encode())))
        self.assertEqual(proofs.ancestry(page, self.prior, active.id, checked=active), [legacy.id, active.id])
        with self.assertRaisesRegex(consensus.Pending, "missing ancestry rules"):
            proofs.ancestry(page, self.prior, active.id, checked=legacy)
        previous = proofs.build_ancestry(self.prior, legacy)
        self.assertEqual(previous[:2], V6)
        self.assertEqual(proofs.ancestry(previous, self.prior, legacy.id), [legacy.id])
        descendant = active_rowless(self.helper, active).child
        suffix = proofs.build_ancestry(legacy, descendant)
        self.assertEqual(proofs.ancestry(suffix, legacy, descendant.id, checked=active), [active.id, descendant.id])
        sibling = active_rowless(self.helper, active, skew=1).child
        with self.assertRaisesRegex(ValueError, "wrong-branch"):
            proofs.ancestry(suffix, legacy, descendant.id, checked=sibling)
        for start, expected in ((0, 7), (35, 6), (35 + len(legacy.header.encode()), 7)):
            for delta in (-1, 0, 1):
                wire = overwrite(page, start, u16(expected + delta))
                if delta:
                    with (patch.object(consensus, "work_hash", side_effect=AssertionError("work before page binding")),
                          self.assertRaisesRegex(ValueError, "version")):
                        proofs.ancestry(wire, self.prior, active.id, checked=active)
                else:
                    self.assertEqual(proofs.ancestry(wire, self.prior, active.id, checked=active), [legacy.id, active.id])
        with patch.object(consensus, "work_hash", side_effect=AssertionError("work before page binding")):
            for wire, target in ((page[:-1], active.id), (page + b"\0", active.id), (page, Z)):
                with self.assertRaises(ValueError):
                    proofs.ancestry(wire, self.prior, target, checked=active)
        h = replace(descendant.header, work=descendant.header.work + 1).mine(ids=active.ids)
        with self.assertRaisesRegex(ValueError, "block work"):
            proofs.ancestry(V7 + active.id + seq((h.encode(),)), active, h.id)

    def test_ancestry_page_count_object_cap_and_clean_retry(self):
        prior = child = self.active.child
        for count in range(1, 130):
            child = active_rowless(self.helper, child).child
            if count in (1, 2, 127, 128):
                page = proofs.build_ancestry(prior, child)
                self.assertEqual(proofs.ancestry(page, prior, child.id), list(child.ids)[-count:])
        with self.assertRaisesRegex(ValueError, "ancestry count"):
            proofs.build_ancestry(prior, prior)
        with self.assertRaisesRegex(ValueError, "ancestry count"):
            proofs.build_ancestry(prior, child)
        with self.assertRaisesRegex(ValueError, "length"):
            proofs.ancestry(page[:34] + b"\x81\x01" + page[36:] + child.header.encode(), prior, child.id)
        with self.assertRaisesRegex(ValueError, "ancestry count"):
            proofs.ancestry(V7 + prior.id + b"\0", prior, child.id)
        end = child.previous
        for delta in (-1, 0, 1):
            book = prior.book.copy()
            book.settings = dict(book.settings)
            key = 6, "ObjectLimit"
            book.settings[key] = (len(page) + delta, *book.settings[key][1:])
            origin = replace(prior, book=book)
            if delta < 0:
                with self.assertRaises(ValueError):
                    proofs.ancestry(page, origin, end.id)
                with self.assertRaisesRegex(ValueError, "ancestry size"):
                    proofs.build_ancestry(origin, end)
            else:
                self.assertEqual(proofs.build_ancestry(origin, end), page)
                self.assertEqual(proofs.ancestry(page, origin, end.id)[-1], end.id)


class DisputeHistory(TestCase):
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
        cls.net, cls.producer = cls.helper.net, cls.helper.producer
        (cls.prior, cls.improvement, cls.payloads, cls.pair, cls.items, cls.selected, cls.mining,
         cls.grant, cls.commit, cls.demand) = cls.helper.landing_fixture()
        cls.position = len(cls.items) - 1
        item = cls.items[cls.position]
        cls.altered = replace(item, after_ids=(int(item.after_ids[0] == 0), *item.after_ids[1:]))
        cls.good = cls.candidate(cls.items)
        cls.bad = cls.candidate((*cls.items[:cls.position], cls.altered))

    @classmethod
    def candidate(cls, items):
        p = cls.prior
        h, gain = p.height + 1, cls.improvement.edits[0].gain
        data, item_root = p13.encoded_rows(cls.pair, items)
        body = V7 + b"\0\0\0\1" + cls.improvement.encode() + data
        book, tx, _, _ = cls.helper.base_book(p, None, ())
        book.post(h, cls.pair.after.id, ((cls.commit.id, cls.helper.author.account, gain, None),))
        gross, _, _ = p13.rewards.issuance(p.improvements, True, p.supply, p.opening, p.tail)
        book.award_block(h, cls.producer, gross, 0, ((cls.commit.id, cls.helper.author.account, gain, None),))
        grant, (due,) = p13.grants.reserve_lock(book.mining_grant(cls.producer), 1000000, h, ())
        book.reserve_mining_bond(grant, due)
        head = cls.helper.header(p, body, book, model=cls.pair.after, detached=tuple(cls.payloads.values()), gain=gain,
                                 minimum=cls.pair.after.size, demand=cls.demand, row_count=len(items),
                                 item_root=item_root, tx=tx, bond=1000000)
        return body, p13.mined(p, head, cls.mining, cls.grant)

    def stage(self, index, candidate, *, last=False):
        body, header = candidate
        with patch.object(secrets, "randbelow", side_effect=(lambda n: n - 1) if last else (lambda _: 0)):
            return index.stage(self.net, self.prior, body, self.payloads, header=header)

    def test_exact_row_path_version_and_bad_copy_before_good(self):
        index = replay.BranchIndex(self.prior, resources=self.resources)
        result = self.stage(index, self.good)
        target = result.child.id
        proof = index.item_proof(target, 1, self.position)
        item = self.items[self.position]
        row = item.encode(draw=self.pair.draw)
        ids = [self.pair.digest(item) for item in self.items]
        self.assertEqual(proof, V3 + target + row + list_proof(ids, self.position))
        path_at = 34 + len(row)
        n = proof[path_at + 18]
        path = proof[path_at:]
        wrong_position = overwrite(row, 8, u64(self.position - 1))
        alternate = self.altered.encode(draw=self.pair.draw)
        altered_ids = (*ids[:-1], self.pair.digest(self.altered))
        altered_root = root(altered_ids)
        other = replace(result.child.header, item_root=altered_root).mine(
            key=self.mining, grant=self.grant, ids=self.prior.ids)
        rebound = V3 + other.id + alternate + list_proof(altered_ids, self.position)
        with patch.object(JobExecution, "scorer", side_effect=stop_before_scoring):
            for data in (V2 + proof[2:], u16(4) + proof[2:], proof[:-1], proof + b"\0",
                         V3 + target + wrong_position + path, V3 + target + alternate + path,
                         overwrite(proof, path_at + 2, u64(self.position - 1)),
                         overwrite(proof, path_at + 10, u64(len(ids) + 1)),
                         proof[:path_at + 18] + bytes((n - 1,)) + path[19:-32],
                         proof[:path_at + 18] + bytes((n + 1,)) + path[19:] + Z):
                with self.subTest(length=len(data), tail=data[-4:]), self.assertRaises(ValueError):
                    index.dispute(data, peer="peer")
            with self.assertRaisesRegex(consensus.Pending, "missing-data"):
                index.dispute(overwrite(proof, 2, Z), peer="peer")
            table = result.table
            pair, = table.pairs
            with JobExecution.for_test(self.prior.book.settings, resources=self.resources) as jobs:
                with self.assertRaisesRegex(ValueError, "disputed item"):
                    verification.bind_policy1_dispute(rebound, other.id, (pair,), len(ids), altered_root,
                                                       table=table, jobs=jobs)
                wrong = (replace(pair, after=pair.before), replace(pair, draw=replace(pair.draw, id=Z)))
                for context in wrong:
                    with self.assertRaisesRegex(ValueError, "list proof"):
                        verification.bind_policy1_dispute(proof, target, (context,), len(ids), table.root, jobs=jobs)
                for size in (3167, 3168, 3169):
                    with self.assertRaisesRegex(ValueError, "item dispute size" if size > 3168 else "trailing bytes"):
                        verification.bind_policy1_dispute(proof.ljust(size, b"\0"), target, (pair,), len(ids),
                                                           table.root, jobs=jobs)
            self.assertEqual((index.verdicts, index.evidence, index.costs), ({}, {}, {}))
        band = self.pair.draw.schedule.bands[-1]
        cost = sum(Work(model).cold + Work(model).generation(band.input_ids, band.output_ids) +
                   (1 << 28) * band.factor for model in (self.pair.before, self.pair.after))
        with patch.object(JobExecution, "matches_endpoint", autospec=True, side_effect=JobExecution.matches_endpoint) as run:
            self.assertEqual(index.dispute(proof, peer="peer"), dict(index=self.position, work=cost, upheld=False,
                                                                    reason="item-correct"))
            self.assertEqual([call.args[3].model.id for call in run.call_args_list], [self.pair.before.id, self.pair.after.id])
        resumed = replay.BranchIndex.resume(self.prior, index.private_state(), resources=self.resources)
        with patch.object(JobExecution, "scorer", side_effect=stop_before_scoring):
            self.assertEqual(resumed.dispute(proof), index.dispute(proof))
            with self.assertRaisesRegex(ValueError, "list proof"):
                resumed.dispute(proof[:-1] + bytes((proof[-1] ^ 1,)))
        self.assertEqual(index.select().id, target)

    def test_private_and_public_same_verdict_for_wrong_thinking(self):
        private = replay.BranchIndex(self.prior, resources=self.resources)
        with self.assertRaises(replay.Mismatch) as failed:
            self.stage(private, self.bad, last=True)
        evidence = failed.exception.evidence
        target = failed.exception.header.id
        self.assertNotIn(target, private.nodes)
        self.assertIn(target, private.excluded)
        self.assertEqual(private.evidence[target, self.position], evidence)
        published = replay.BranchIndex(self.prior, resources=self.resources)
        late = self.stage(published, self.bad)
        self.assertNotIn(self.position, late.checked_positions)
        self.assertEqual(published.item_proof(target, 1, self.position), evidence)
        descendant = active_rowless(self.helper, late.child)
        published.add(descendant)
        self.assertEqual(published.select().id, descendant.child.id)
        with patch.object(JobExecution, "matches_endpoint", autospec=True, side_effect=JobExecution.matches_endpoint) as run:
            verdict = published.dispute(evidence)
            self.assertEqual(run.call_count, 2)
        self.assertEqual(verdict, private.verdicts[target, self.position])
        self.assertEqual(verdict["reason"], "item-mismatch")
        self.assertEqual(published.tip.id, self.prior.id)
        self.assertEqual(published.excluded, {target, descendant.child.id})
        self.assertEqual(self.altered.child, self.items[self.position].child)
        self.assertNotEqual(self.altered.after_ids, self.items[self.position].after_ids)

    def test_one_wrong_stored_check_is_a_mismatch(self):
        index = replay.BranchIndex(self.prior, resources=self.resources)
        original = next(row for row in self.items if row.kind == 9)
        value, (check,) = original.child
        changed = replace(original, child=(value, [check + (1 if check < F else -1)]))
        items = (*self.items[:original.position], changed, *self.items[original.position + 1:])
        candidate = self.candidate(items)
        with patch.object(secrets, "randbelow", side_effect=lambda n: n - 1):
            body, header = candidate
            result = index.stage(self.net, self.prior, body, self.payloads, header=header)
        self.assertNotIn(original.position, result.checked_positions)
        proof = index.item_proof(result.child.id, 1, original.position)
        with patch.object(JobExecution, "matches_endpoint", autospec=True, side_effect=JobExecution.matches_endpoint) as run:
            verdict = index.dispute(proof)
            self.assertEqual(run.call_count, 2)
        self.assertEqual((verdict["reason"], verdict["work"]), ("item-mismatch", self.pair.work(original.position)))

    def test_finality_boundary_and_retained_fault_after_restart(self):
        base = replay.BranchIndex(self.prior, resources=self.resources)
        result = self.stage(base, self.bad)
        target = result.child.id
        proof = base.item_proof(target, 1, self.position)
        descendants = [result]
        for _ in range(25):
            descendants.append(active_rowless(self.helper, descendants[-1].child))
        for depth, select_first in ((23, True), (24, False), (24, True), (25, True)):
            with self.subTest(depth=depth, select_first=select_first):
                index = replay.BranchIndex(self.prior, resources=self.resources)
                for candidate in descendants[:depth + 1]:
                    index.add(candidate)
                if select_first:
                    self.assertEqual(index.select().id, descendants[depth].child.id)
                if select_first and depth >= 24:
                    pin = index.nodes[index.pin[1]]
                    restarted = replay.BranchIndex.resume(pin, index.private_state(), resources=self.resources)
                    with self.assertRaisesRegex(ValueError, "finality-conflict"):
                        restarted.dispute(proof)
                    self.assertTrue(restarted.stopped)
                    self.assertEqual(restarted.evidence[target, self.position], proof)
                    with self.assertRaisesRegex(ValueError, "finality-conflict"):
                        restarted.select()
                else:
                    self.assertTrue(index.dispute(proof)["upheld"])
                    self.assertEqual(index.select().id, self.prior.id)
                    self.assertEqual(index.excluded, {entry.child.id for entry in descendants[:depth + 1]})

    def test_migration_comparison_zero_uses_its_original_draw(self):
        p, row, candidate = self.helper.migration_parent(True)
        attempt = replay.checked_activation(self.net, p, {}, resources=self.resources)
        pair, = attempt.comparisons(p, p.net)
        self.assertEqual(pair.draw.seed, H("migration-draw", V1 + p.net + row.id + p.id))
        items = self.helper.produce_rows(pair, p)
        resolved = replay.migration_outcome(p, attempt, True)
        h = p.height + 1
        book, tx, _, _ = self.helper.base_book(p, resolved, ())
        book.post(h, candidate.id)
        book.award_block(h, self.producer, 0, 0, ())
        rows, digest = p13.encoded_rows(pair, items)
        data = V7 + b"\0\0" + consensus.transition_field(resolved.transition) + b"\0" + rows
        head = self.helper.header(p, data, book, model=candidate, minimum=resolved.transition.minimum,
                                  rules=resolved.transition.rules, row_count=len(items), item_root=digest, tx=tx)
        index = replay.BranchIndex(p, resources=self.resources)
        with patch.object(JobExecution, "generated_job", side_effect=stop_before_scoring):
            child = index.stage(self.net, p, data, header=p13.mined(p, head)).child
            for position in (0, 1, len(items) - 2, len(items) - 1):
                evidence = index.item_proof(child.id, 0, position)
                self.assertEqual(evidence[34:50], u64(0) + u64(position))
                self.assertEqual(index.dispute(evidence),
                                 dict(index=position, work=pair.work(position), reason="item-correct", upheld=False))
            for position in (-1, len(items)):
                with self.assertRaisesRegex(ValueError, "item position"):
                    index.item_proof(child.id, 0, position)
            for comparison in (-1, 1):
                with self.assertRaisesRegex(ValueError, "comparison index"):
                    index.item_proof(child.id, comparison, 0)

    def test_dispute_budget_capacity_and_objective_failure(self):
        index = replay.BranchIndex(self.prior, resources=self.resources)
        result = self.stage(index, self.good)
        target = result.child.id
        proof = index.item_proof(target, 1, 0)
        table = result.table
        budget = table.dispute_budget
        cost = self.pair.work(0)
        resident = self.resources._used[:]
        self.addCleanup(setattr, type(self), "capacity", self.capacity)
        with patch.object(JobExecution, "scorer", side_effect=stop_before_scoring):
            type(self).capacity = None
            with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
                index.dispute(proof)
            type(self).capacity = Resources(memory=2 << 30)
            with table.source.data.reserve_reader():
                pinned = self.resources._used[:]
                path_memory = job_memory(JobReservation("item path", rows=1, raw_bytes=len(proof)))
                row_memory = job_memory(JobReservation("row", rows=0))
                required = pinned[0] + path_memory + row_memory + pinned[0] - resident[0]
                table.dispute_budget = cost - 1
                for delta in (-1, 0, 1):
                    type(self).capacity = Resources(memory=required + delta)
                    if delta < 0:
                        with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
                            index.dispute(proof)
                    else:
                        with self.assertRaisesRegex(ValueError, "dispute work"):
                            index.dispute(proof)
                    self.assertEqual(self.resources._used, pinned)
            type(self).capacity = Resources(memory=2 << 30)
            table.dispute_budget = cost - 1
            with self.assertRaisesRegex(ValueError, "dispute work"):
                index.dispute(proof)
        self.assertEqual((index.evidence, index.verdicts, self.resources._used), ({}, {}, resident))
        table.dispute_budget = cost
        with patch.object(JobExecution, "matches_endpoint", side_effect=[ScoreArithmetic(), OSError("backend")]) as run:
            with self.assertRaisesRegex(consensus.Pending, "local scorer unavailable"):
                index.dispute(proof, peer="unavailable")
            self.assertEqual(run.call_count, 2)
        self.assertEqual((index.verdicts, index.evidence, index.costs), ({}, {}, {}))
        retry = replay.BranchIndex(self.prior, resources=self.resources)
        retry.add(result)
        self.assertEqual(retry.dispute(proof), dict(index=0, work=cost, reason="item-correct", upheld=False))
        table.dispute_budget = cost + 1
        with patch.object(JobExecution, "matches_endpoint", side_effect=ScoreArithmetic()) as run:
            self.assertEqual(index.dispute(proof), dict(index=0, work=cost, reason="item-mismatch", upheld=True))
            self.assertEqual(run.call_count, 2)
        table.dispute_budget = budget


class LogicalPaths(TestCase):
    def test_wide_proof_envelope_and_history_boundaries(self):
        coordinates = u64(1) + u64(1544)
        path = V1 + u64(0) + u64(MAX_U64) + b"\x40" + Z * 64

        def proof(kind, left, right):
            scores = (u64(0) + b"\0") * 2
            histories = seq(u32(0) for _ in range(left)) + seq(u32(0) for _ in range(right))
            return (V3 + Z + coordinates + u8(kind) + u32(0) + scores
                    + histories + path)

        for kind, cap in ((17, 64), (25, 128 * 126)):
            for side in (0, 1):
                for n in (0, 1, 2, cap - 1, cap, cap + 1):
                    sizes = [1, 1]
                    sizes[side] = n
                    data = proof(kind, *sizes)
                    if n == 0 or n > cap:
                        with self.assertRaisesRegex(ValueError, "history count|length"):
                            verification.policy1_dispute_target(data)
                    else:
                        self.assertEqual(verification.policy1_dispute_target(data), Z)
            data = proof(kind, cap, cap)
            limit = 2654 if kind == 17 else 131168
            self.assertEqual(len(data), limit)
            self.assertEqual(verification.policy1_dispute_target(data), Z)
            with self.assertRaisesRegex(ValueError, "length"):
                verification.policy1_dispute_target(data[:-1])
            with self.assertRaisesRegex(ValueError, "item dispute size"):
                verification.policy1_dispute_target(data + b"\0")
        factor_one = proof(25, 128, 128)
        self.assertEqual(len(factor_one), 3168)
        self.assertEqual(verification.policy1_dispute_target(factor_one), Z)

    def test_list_depths_promoted_tail_and_maximum_width(self):
        def direct(index, count):
            cursor, nodes = index, count
            digest = H("merkle-leaf", Z)
            siblings = []
            while nodes > 1:
                if cursor % 2 or cursor + 1 < nodes:
                    sibling = bytes((len(siblings) + 1,)) * 32
                    siblings.append(sibling)
                    digest = H("merkle-node", sibling + digest if cursor % 2 else digest + sibling)
                cursor, nodes = cursor // 2, (nodes + 1) // 2
            return V1 + u64(index) + u64(count) + seq(siblings), digest, len(siblings)

        for count in (1, 2, 3, 127, 128, 129, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, MAX_U64 - 1, MAX_U64):
            for i in {0, count - 1}:
                path, digest, depth = direct(i, count)
                with self.subTest(count=count, index=i, depth=depth):
                    self.assertTrue(verify_list(path, Z, digest, i, count, MAX_U64))
                    for supplied in (i - 1, i + 1):
                        if supplied >= 0:
                            with self.assertRaises(ValueError):
                                verify_list(path, Z, digest, supplied, count, MAX_U64)
                    for supplied in (count - 1, count + 1):
                        with self.assertRaises(ValueError):
                            verify_list(path, Z, digest, i, supplied, MAX_U64)
        path, digest, depth = direct(0, MAX_U64)
        self.assertEqual(depth, 64)
        for size in (63, 64, 65):
            data = path[:18] + bytes((size,)) + (path[19:] + Z)[:32 * size]
            if size == 64:
                self.assertTrue(verify_list(data, Z, digest, 0, MAX_U64, MAX_U64))
            else:
                with self.assertRaises(ValueError):
                    verify_list(data, Z, digest, 0, MAX_U64, MAX_U64)
