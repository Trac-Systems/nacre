"""Verification vectors for the fixture scorer, including single-defect proofs."""
from dataclasses import replace
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import grants, ledger, rewards, verification as v
from reference.py.nacre_ref.catalog import Catalog
from reference.py.nacre_ref.consensus import BUDGET, NET, Body, Header
from reference.py.nacre_ref.crypto import TestKey, verify
from reference.py.nacre_ref.edits import fixture
from reference.py.nacre_ref.exam import Draw, evaluate, paired_test, pick, random_word, score_item
from reference.py.nacre_ref.model import Model, NACRE
from reference.py.nacre_ref.nbe import H, NONE, Reader, V1, V2, Z, blob, root, seq, u8, u16, u32, u64, u128, varint
from reference.py.nacre_ref.parameters import inventory
from reference.py.nacre_ref.records import Records
from reference.py.nacre_ref.scorer import F, Work, ScoreArithmetic, log
from reference.py.nacre_ref.transactions import Filing, Participant, settle


class SplitVerification(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.block = bytes(range(32))
        cls.draw = Draw(Z, Catalog(Records()))
        before = Model()
        edit = fixture(0)
        after, _ = edit.apply(before, 0, edit.declaration(0))
        cls.pair = v.Comparison(1, cls.draw, before, after)
        cls.columns = tuple(evaluate(cls.draw, m)[0] for m in (before, after))
        cls.table = v.ItemTable.build([cls.pair], [cls.columns])

    def altered(self, pos, **fields):
        items = self.table.items.copy()
        items[pos] = replace(items[pos], **fields)
        return v.ItemTable([self.pair], items)

    def test_comparison_exact_maximum_framing(self):
        history = (4,) * 63 + (154820,)
        rows = tuple(replace(item, comparison=0, before_ids=history, after_ids=history)
                     if item.kind >= 17 else replace(item, comparison=0)
                     for item in self.table.items)
        self.assertEqual(sum(len(item.encode()) for item in rows), v.PAIR_BYTES)
        body = Body(transition=bytes([1]) * 32, items=rows)
        raw = body.encode()
        self.assertEqual(Body.decode(raw, migration=True).items, rows)
        with self.assertRaisesRegex(ValueError, "item length"):
            Body.decode(raw + b"\0", migration=True)

    def test_wire_and_cheap_statistics(self):
        table = self.table
        wire = table.encode()
        assert 54858 <= len(wire) <= 70986 and wire[:2] == varint(1544)
        assert len(table.items[1512].encode()) >= 43
        left, right = self.columns
        context = V2 + self.draw.id + left.model + right.model
        ordinal = pick(random_word(Z, self.draw.pool, 0, 0, 0), 301)
        first = (u64(1) + bytes(3) + u32(ordinal) + u64(left.rows[0][0]) + NONE
                 + u64(right.rows[0][0]) + NONE)
        assert wire[2:35] == first
        assert table.ids[0] == H("exam-result", context + first)
        assert root(table.ids) == table.root
        with patch.object(v, "exam_scorer", side_effect=AssertionError("unexpected scoring")):
            r = Reader(wire)
            decoded = v.ItemTable.read(r, [self.pair], 1544, table.root)
            r.finish()
            assert decoded.columns(0) == self.columns
            assert decoded.statistics() == [paired_test(left, right)]
            with self.assertRaisesRegex(ValueError, "generation verdict"):
                self.altered(1543, baseline=(F, []))
            row = table.items[1512]
            assert row.kind == 17 and row.baseline[0] == row.child[0] == 0
            for history in ((), (154820, 0), (0,) * 63, (200000,)):
                with self.assertRaises(ValueError):
                    self.altered(1512, after_ids=history)
        for raw, n, digest in [(wire, 1543, table.root), (wire, 1544, Z),
                               (wire[:-1], 1544, table.root), (wire[2:], 1544, table.root),
                               (b"\xff"*10, 1544, table.root)]:
            with self.assertRaises(ValueError):
                v.ItemTable.read(Reader(raw), [self.pair], n, digest)
        for pos, defect in [(0, dict(comparison=0)), (0, dict(position=1)), (0, dict(ordinal=ordinal ^ 1)),
                            (0, dict(kind=1)), (0, dict(child=(128 * 525 * F + 1, []))),
                            (1000, dict(baseline=(F + 1, []))), (1000, dict(child=(F, [F]))),
                            (1511, dict(child=(F, [1, F]))), (1512, dict(child=(1, [])))]:
            with self.assertRaises(ValueError):
                self.altered(pos, **defect)

    def test_migration_and_prefix(self):
        old, new = self.columns
        back = replace(self.pair, number=2, before=self.pair.after, after=self.pair.before)
        migration = replace(back, number=0)
        assert v.ItemTable([], []).root == root([])
        assert v.ItemTable([], []).check(self.block, bond=0) == ([], None)
        for pairs, columns in (([migration], [(new, old)]), ([self.pair, back], [(old, new), (new, old)])):
            table = v.ItemTable.build(pairs, columns)
            assert table.statistics() == [paired_test(*c) for c in columns]
            for index in (0, 1543, len(table.items)-1):
                evidence = table.dispute(self.block, index)
                verdict = v.verify_dispute(evidence, self.block, pairs, len(table.items), table.root, BUDGET)
                assert verdict["index"] == index and not verdict["upheld"]
            indices, proof = table.check(self.block, bond=1000000, randbelow=lambda n: 0)
            assert len(indices) == len(pairs) * 49 and proof is None
            with patch.object(v, "sample_positions", side_effect=AssertionError("unbonded sampling")):
                assert table.check(self.block, bond=0) == (list(range(len(table.items))), None)
        items = table.items.copy()
        items[1544] = replace(items[1544], baseline=(0, []))
        with self.assertRaisesRegex(ValueError, "prefix result"):
            v.ItemTable(pairs, items)
        items = table.items.copy()
        shared = items[1544 + 1512]
        alternate = (int(shared.before_ids[0] == 0), *shared.before_ids[1:])
        items[1544 + 1512] = replace(shared, before_ids=alternate)
        with self.assertRaisesRegex(ValueError, "prefix result"):
            v.ItemTable(pairs, items)
        for bad in ([migration, self.pair], [back, self.pair], [self.pair, replace(back, before=self.pair.before)]):
            with self.assertRaises(ValueError):
                v.ItemTable(bad, table.items)

    def test_sampling_and_all(self):
        with patch.object(v.secrets, "randbelow", side_effect=lambda n: n - 1) as rand:
            indices, proof = self.table.check(self.block, bond=1000000)
            assert rand.call_count == 49 and proof is None
            assert indices == sorted(set(indices)) and len(indices) == 49
            assert sum(i < 940 for i in indices) == 30
            assert sum(940 <= i < 1000 for i in indices) == 2
            assert sum(1000 <= i < 1512 for i in indices) == 16 and indices[-1] == 1543
        assert len(v.sample_positions(numerator=1, denominator=1024, minimum=2)) == 8
        with patch.object(v.secrets, "randbelow", side_effect=OSError):
            assert v.sample_positions(numerator=1, denominator=32, minimum=1) == list(range(1544))
        assert v.sample_positions(numerator=1, denominator=1, minimum=1) == list(range(1544))
        for a, b, m in [(0, 32, 1), (2, 1, 1), (1, 0, 1), (1, 32, 0), (1, 32, 33)]:
            with self.assertRaises(ValueError):
                v.sample_positions(numerator=a, denominator=b, minimum=m)
        # A changed generated ID preserves the verdict but fails reproduction.
        original = self.table.items[1543].after_ids
        bad = self.altered(1543, after_ids=(int(original[0] == 0), *original[1:]))
        assert bad.statistics() == self.table.statistics()
        with patch.object(v, "score_item", wraps=score_item) as calls:
            sampled, proof = bad.check(self.block, bond=1000000, randbelow=lambda n: 0)
            assert proof is None and 1543 not in sampled and calls.call_count == 2 * 49
        hit, evidence = bad.check(self.block, bond=1000000, randbelow=lambda n: n - 1)
        assert hit[-1] == 1543 and evidence == bad.dispute(self.block, 1543)
        audited, proof = bad.check(self.block, bond=1000000, all_items=True)
        assert audited == list(range(1544)) and proof == evidence
        assert bad.check(self.block, bond=0, randbelow=lambda n: 0) == (audited, proof)
        # The public check compares the committed generated IDs as well.
        verdict = v.verify_dispute(evidence, self.block, [self.pair], len(bad.items), bad.root, BUDGET)
        assert verdict["upheld"] and verdict["reason"] == "item-mismatch"
        assert self.table.check(self.block, bond=1000000, all_items=True) == (audited, None)

    def test_one_family_both_sides(self):
        for kind in (0, 6, 7, 9, 15, 16, 17, 20, 24):
            pos = next(i for i, job in enumerate(self.draw.jobs) if job[:2] == (kind, 1))
            value, checks = self.table.items[pos].baseline
            if checks:
                changed = (value, [F - checks[0] if checks[0] in (0, F) else 0, *checks[1:]])
            else:
                changed = (F if kind >= 17 else value - 1 if value else 1, [])
            # Committed guard verdicts are enforced before the one-item job.
            variants = [(self.table, False)]
            if kind < 17:
                variants.append((self.altered(pos, baseline=changed), True))
            cost = self.pair.work(pos)
            for table, upheld in variants:
                proof = table.dispute(self.block, pos)
                with patch.object(v, "score_item", wraps=score_item) as calls:
                    result = v.verify_dispute(proof, self.block, [self.pair], 1544, table.root, cost)
                    assert result["upheld"] == upheld and result["work"] == cost
                    assert [c.args[1] for c in calls.call_args_list] == [pos, pos]
                    assert [c.args[2].model.id for c in calls.call_args_list] == [s.model for s in self.columns]

    def test_reject_before_scoring(self):
        proof = self.table.dispute(self.block, 0)
        path = 34 + 33
        assert len(proof) == path + 19 + 11 * 32
        bad_inputs = [proof[:-1], proof + NONE, proof[:2] + Z + proof[34:],
                      proof[:path + 2] + u64(1) + proof[path + 10:],
                      proof[:path + 10] + u64(1543) + proof[path + 18:],
                      proof[:path + 18] + u8(12) + proof[path + 19:] + Z]
        for offset in (0, 34, 36, 42, 44, 45, 49, path, -1):
            corrupt = bytearray(proof)
            corrupt[offset] ^= 1
            bad_inputs.append(bytes(corrupt))
        with patch.object(v, "exam_scorer", side_effect=AssertionError("late rejection")):
            for bad in bad_inputs:
                with self.assertRaises(ValueError):
                    v.verify_dispute(bad, self.block, [self.pair], 1544, self.table.root, BUDGET)
            wrong_draw = Draw(self.block, Catalog(Records()))
            for pair in (replace(self.pair, draw=wrong_draw), replace(self.pair, after=self.pair.before)):
                with self.assertRaises(ValueError):
                    v.verify_dispute(proof, self.block, [pair], 1544, self.table.root, BUDGET)
            with self.assertRaisesRegex(ValueError, "dispute work"):
                v.verify_dispute(proof, self.block, [self.pair], 1544, self.table.root, self.pair.work(0) - 1)

    def test_filing_billing_vector(self):
        # 08 §6.5 arithmetic after the caller has checked the common parent and authority.
        key = TestKey(u8(1) * 32, u8(2) * 32)
        sender = Participant(key.account)
        h = 12960
        producer = TestKey(u8(3) * 32, u8(4) * 32)
        mining = TestKey(b"v"*32, b"w"*32)
        amount = grants.required_bond(rewards.PEAK, 0)
        storage = grants.grant_setup_quote(True).deposit
        prior = ledger.Account(amount+storage, producer.rule)
        deposit = inventory()[8, "ScoreDeposit"][0]
        common = ledger.Ledger({sender.account: ledger.Account(400000 + deposit, key.rule),
                                producer.account: prior})
        account, grant = grants.open_grant(producer.account, Z, prior, mining.public, amount, 1000)
        common.accounts[producer.account] = account
        common.save_mining_grant(producer.account, grant)
        empty = root(())
        header = Header(NET, Z, h, Z, 0, 8, producer.account, Z, Z, Z, Z, Z, Z, 0, empty, empty,
                        empty, 1544, self.table.root, 0, 17180, 0, Z, amount)
        mining_proof = grants.MiningProof(grant.id, mining.witness(NET, "score-attest", header.core+grant.id))
        target = replace(header, score_auth=mining_proof)
        backing = common.mining_backing(producer.account)
        bad = self.altered(0, child=(0, []))
        for table, upheld in ((self.table, False), (bad, True)):
            proof = table.dispute(self.block, 0)
            tx = (V1 + NET + sender.encode(True) + u128(1) + u128(0) + u64(400000) + u64(h)
                  + NONE + seq([u8(55) + proof]) + blob(b""))
            sig = key.witness(NET, "tx", tx)
            assert verify(key.public, sig, NET, "tx", tx)
            signed = V1 + tx + seq([sig]) + NONE
            assert len(proof) == 438 and len(signed) == 3922
            dispatch = 2000 + 16 * len(signed)
            assert dispatch == 64752
            share, burned = grants.split_forfeiture(amount)
            credit = ledger.schedule_credit({}, h + 100, sender.account, share)
            assert [len(x[2]) for x in credit] == [18, 51]
            cost = dispatch + 64 * (32 + len(prior.encode()))
            win_cost = dispatch + 64 * (32 + len(grant.encode())) + sum(64 * (32 + len(raw)) for _, _, raw in credit)
            assert (cost, win_cost) == (208304, 212272)
            verdict = v.verify_dispute(proof, self.block, [self.pair], v.ROWS, table.root, BUDGET)
            assert verdict["upheld"] == upheld
            filing = Filing(target, proof, verdict["work"], lambda: verdict, backing)
            after, summary = settle(common, [signed], NET, h, lookup=lambda _: filing)
            assert summary["bills"][0]["status"] == 0
            completed = summary["filing"]
            assert (completed.target, completed.proof, completed.verdict) == (target, proof, verdict)
            assert summary["burn"] == (win_cost + burned if upheld else cost + deposit)
            assert after.total == common.total - summary["burn"]
            assert after.mining_grant(producer.account).free == (0 if upheld else amount)
            assert after.spendable(producer.account) == 0
            short = common.copy()
            short.save_mining_grant(producer.account, replace(grant, free=amount-1))
            uncallable = replace(filing, verify=lambda: self.fail("scored a filing against unfunded collateral"))
            failed, summary = settle(short, [signed], NET, h, lookup=lambda _: uncallable)
            assert summary["bills"][0]["status"] == 1 and summary["burn"] == dispatch
            assert summary["filing"] is None
            assert not failed.due and failed.mining_grant(producer.account).free == amount - 1
            if upheld:
                assert after.values[17, u64(h + 100)+sender.account] == V1 + u128(share)
            else:
                assert not after.due

    def test_initial_work_and_escape_bounds(self):
        w = Work(Model(NACRE))
        assert [w.item(0), w.item(6), w.item(7, [256]), w.item(17), w.item(24)] == [
            164882423941056, 172692757753856, 165271316473344, 181895466747392, 216109481009152]
        assert w.item(9, [5, 6]) == w.cold + w.prefix(5) + w.prefix(6)
        assert 2 * w.item(24) == 432218962018304
        assert [(n + 31) // 32 for n in v.GROUPS] == [30, 2, 16, 1]
        for positions, k in [(1, 436), (1544, 667)]:
            assert positions * 10**6 * 31**k <= 32**k
            assert positions * 10**6 * 31**(k - 1) > 32**(k - 1)


class PaidScoreHistory(TestCase):
    """A funded post-activation branch with a selected and a silent author."""
    @classmethod
    def setUpClass(cls):
        from reference.py.nacre_ref.consensus import Transition
        from reference.py.nacre_ref.replay import Activation, replay, _replay as fixture_replay
        from reference.py.nacre_ref.transactions import MiningGrantAction, Tx
        from reference.py.tests.checkpoints import advance, fake_work, funded, network
        from reference.py.tests.test_mined_replay import commitment, opening

        cls.enterClassContext(fake_work())
        net = cls.net = network()
        cls.producer = net.keys["producer"]
        first, second = net.keys["author-a"], net.keys["author-b"]
        cls.sender = second
        cls.mining = TestKey(b"a"*32, b"m"*32)
        p = funded(height=108)
        change = Transition(Z, None, 1, p.rules, p.model.id, p.minimum)
        setup = Tx(NET, Participant(cls.producer.account), (MiningGrantAction(cls.mining.public, 10_000_000),),
                   400000, 0, 109)
        cls.grant = setup.id
        data = Body(transition=H("transition", change.encode()), transactions=(setup.signed(cls.producer),)).encode()
        anchor = cls.anchor = fixture_replay(net, p, data, producer=cls.producer,
                                             fixture_activation=Activation(change)).child
        edits = tuple(replace(fixture(i), version=V2) for i in range(2))
        records = [commitment(anchor, key, edit, initial=False) for key, edit in zip((first, second), edits, strict=True)]
        cls.first, cls.edits, cls.records = first, edits, records
        child = replay(net, anchor, Body(tuple(sorted(c.encode() for c in records))).encode(), producer=cls.producer)
        assert child.fees == 2600
        p = cls.p = advance(child.child, 126)
        assert len(p.registrations) == 2 and p.supply == anchor.supply + 1700000 - 2600
        cls.body, cls.payloads = opening(p, records[0], first, edits[0], initial=False)
        cls.good = replay(net, p, cls.body.encode(), cls.payloads, producer=cls.producer,
                          mining_key=cls.mining, grant_id=cls.grant)
        table = cls.good.table
        items = list(table.items)
        value, checks = items[0].child
        items[0] = replace(items[0], child=(value+1, checks))
        cls.bad_table = v.ItemTable(table.pairs, items)
        cls.bad_body = replace(cls.body, items=tuple(items))
        cls.bad = cls.sibling(cls.good.child.header, cls.bad_body.encode(), cls.bad_table.root)

    @classmethod
    def sibling(cls, header, data, row_root, bond=None):
        from reference.py.nacre_ref.replay import availability

        size, parts = availability(data, cls.body.improvement, cls.payloads, 1 << 32)
        return replace(header, item_root=row_root, body_id=H("block-body", data),
                       package_bytes=size, part_root=parts, bond=header.bond if bond is None else bond).mine(
                           cls.mining, grant=cls.grant, ids=cls.p.ids)

    def test_paid_lock_and_dispute(self):
        from reference.py.nacre_ref.replay import Mismatch, replay
        from reference.py.tests.checkpoints import advance
        result, producer = self.good, self.producer.account
        child = result.child
        assert result.checked == 49 and result.fees == result.burned == 0
        assert child.header.bond == 1000000 and child.supply == self.p.supply+485802
        assert (result.minted, result.gross, result.block_pay, result.payout["pay"]) == (485802, 385802, 100000, [337577])
        assert child.book.values[17, u64(227)+producer] == V1+u128(148225)
        assert child.book.spendable(producer) == self.p.book.spendable(producer)+100000
        assert child.book.mining_grant(producer).locked == 1000000
        assert advance(child, 151).book.mining_grant(producer).locked == 1000000
        returned = advance(child, 152).book.mining_grant(producer)
        assert (returned.free, returned.locked) == (10_000_000, 0)
        assert advance(self.p, 137).supply == self.p.supply+1100000
        with self.assertRaises(Mismatch) as failed:
            replay(self.net, self.p, self.bad_body.encode(), self.payloads, header=self.bad.encode(), all_items=True)
        assert failed.exception.evidence == self.bad_table.dispute(self.bad.id, 0)
        with self.assertRaisesRegex(ValueError, "no due trial"):
            replay(self.net, self.p.previous, self.body.encode(), self.payloads, producer=self.producer)

    def test_duplicate_candidate_reuses_private_sample(self):
        from reference.py.nacre_ref.consensus import Pending
        from reference.py.nacre_ref.replay import BranchIndex

        index = BranchIndex(self.p)
        wire, header = self.body.encode(), self.good.child.header.encode()
        with patch.object(v, "score_item", side_effect=RuntimeError("local backend")), \
                patch.object(v.secrets, "randbelow", return_value=1) as interrupted_draws:
            with self.assertRaisesRegex(RuntimeError, "local backend"):
                index.stage(self.net, self.p, wire, self.payloads, header=header)
        assert interrupted_draws.call_count == 49
        with patch.object(v.secrets, "randbelow", return_value=1) as draws:
            first = index.stage(self.net, self.p, wire, self.payloads, header=header)
            duplicate = index.stage(self.net, self.p, wire, self.payloads, header=header)
        assert draws.call_count == 0
        assert first is duplicate and first.checked == 49
        with self.assertRaises(Pending):
            index.stage(self.net, self.p, wire[:-1], self.payloads, header=header)

        proof = first.table.dispute(first.child.id, 0)
        verdict = index.dispute(proof)
        saved = index.private_state()
        resumed = BranchIndex.resume(self.p, saved)
        with patch.object(v.secrets, "randbelow", side_effect=AssertionError("resampled")):
            installed = resumed.stage(self.net, self.p, wire, self.payloads, header=header)
            assert installed.checked_positions == first.checked_positions
            assert resumed.proof_inputs[first.child.id, 0] == proof
            assert resumed.dispute(proof) == verdict
            audit = resumed.stage(self.net, self.p, wire, self.payloads, header=header, all_items=True)
            assert audit.child is installed.child and audit.checked == 1544
            assert resumed.samples == saved["samples"]
            missing = BranchIndex.resume(self.p).stage(self.net, self.p, wire, self.payloads, header=header)
            assert missing.checked == 1544

    def test_incomplete_saved_plan_is_replaced_by_full_check(self):
        from reference.py.nacre_ref.replay import BranchIndex

        args = (self.net, self.p, self.body.encode(), self.payloads)
        header = self.good.child.header
        index = BranchIndex(self.p)
        index.add(self.good)
        for saved_plan in ((self.good.checked_positions[0],), ("unreadable",), None):
            with self.subTest(saved_plan=saved_plan):
                saved = index.private_state()
                if saved_plan is None:
                    del saved["samples"][header.id]
                else:
                    saved["samples"][header.id] = saved_plan
                resumed = BranchIndex.resume(self.p, saved)
                with patch.object(v.secrets, "randbelow", side_effect=AssertionError("resampled")):
                    assert resumed.stage(*args, header=header.encode()).checked == header.item_count
                    assert resumed.samples[header.id] == v.FULL_CHECK
                    recovered = BranchIndex.resume(self.p, resumed.private_state())
                    assert recovered.stage(*args, header=header.encode()).checked == header.item_count

    def test_payload_copy_is_bounded_before_hashing(self):
        from types import SimpleNamespace
        from reference.py.nacre_ref import admission
        from reference.py.nacre_ref.consensus import Pending
        from reference.py.nacre_ref.replay import payload_parts

        opening = SimpleNamespace(payload=Z, length=4)
        with patch.object(admission.PayloadIdentity, "from_parts", side_effect=AssertionError("hashed")):
            for value in (b"abcde", (b"abc", b"de")):
                with self.subTest(value=value), self.assertRaises(Pending):
                    payload_parts({Z: value}, opening, 4)

    def replacement(self, *, mismatch=True, limit=400000, index=0, tip=0, expiry=127, mutate=False,
                    missing=False, target=None, target_data=None, late=False):
        from reference.py.nacre_ref.consensus import Body
        from reference.py.nacre_ref.replay import replay
        from reference.py.nacre_ref.transactions import ScoreDispute, Tx
        if mismatch:
            header, data, table = self.bad, self.bad_body.encode(), self.bad_table
        else:
            header, data, table = self.good.child.header, self.body.encode(), self.good.table
        if target is not None:
            header = target
        if target_data is not None:
            data = target_data
        evidence = table.dispute(header.id, index)
        if mutate:
            evidence = evidence[:-1] + bytes([evidence[-1] ^ 1])
        tx = Tx(NET, Participant(self.sender.account), (ScoreDispute(evidence),), limit, tip, expiry)
        transactions = (tx.signed(self.sender),)
        if late:
            nonce = self.p.book.accounts[self.producer.account].lanes[0]
            first = Tx(NET, Participant(self.producer.account, nonce=nonce), ((self.sender.account, 1),), 400000, 0, 127)
            transactions = (first.signed(self.producer),) + transactions
        siblings = {} if missing else {header.id: (header.encode(), data, self.payloads)}
        body = Body(transactions=transactions)
        return replay(self.net, self.p, body.encode(), producer=self.producer, siblings=siblings), transactions[-1]

    def test_same_parent_filing(self):
        from reference.py.nacre_ref.proofs import Settlement
        from reference.py.tests.checkpoints import advance
        for mismatch, bill, loss in ((True, 212272, 750000), (False, 208304, 100000)):
            r, signed = self.replacement(mismatch=mismatch)
            summary, p = r.transactions, r.child
            assert summary["bills"][0]["units"] == bill and summary["bills"][0]["status"] == 0
            assert summary["work"] == r.work == self.good.table.pairs[0].work(0)
            assert p.supply == self.p.supply-bill-loss+100000 and not p.header.bond
            assert (r.minted, r.gross, r.block_pay) == (100000, 0, 100000)
            assert p.model.id == self.p.model.id and p.improvements == 0
            assert p.book.spendable(self.producer.account) == (
                self.p.book.spendable(self.producer.account)+100000)
            assert p.book.mining_grant(self.producer.account).free == 10_000_000-1000000*mismatch
            assert advance(p, 227).book.spendable(self.sender.account) == (
                self.p.book.spendable(self.sender.account)-bill+(250000 if mismatch else -100000))
            proof = Settlement(p.header)
            path, receipt = proof.build(signed, summary, 0)
            assert proof.verify_tx(path, summary["ids"][0], 0).id == summary["ids"][0]
            assert proof.verify_receipt(receipt, summary["ids"][0], 0) == summary["receipts"][0]
            assert self.p.book.accounts[self.sender.account].lanes[0] == 0
            assert p.book.accounts[self.sender.account].lanes[0] == 1

    def test_paid_filing_excludes_contested_suffix(self):
        from reference.py.nacre_ref.consensus import Body
        from reference.py.nacre_ref.replay import BranchIndex, replay

        history = BranchIndex(self.p)
        common_balance = self.p.book.spendable(self.producer.account)
        with patch.object(v.secrets, "randbelow", return_value=1):
            target = history.stage(self.net, self.p, self.bad_body.encode(), self.payloads,
                                   header=self.bad.encode())
        descendant = replay(self.net, target.child, Body().encode(), producer=self.producer)
        history.add(descendant)
        assert history.select() is descendant.child
        replacement, signed = self.replacement()
        history.stage(self.net, self.p, Body(transactions=(signed,)).encode(),
                      header=replacement.child.header.encode(),
                      siblings={self.bad.id: (self.bad.encode(), self.bad_body.encode(), self.payloads)})

        assert history.verdicts[self.bad.id, 0]["upheld"]
        assert history.evidence[self.bad.id, 0] == self.bad_table.dispute(self.bad.id, 0)
        assert history.excluded == {self.bad.id, descendant.child.id}
        assert history.select().id == replacement.child.id
        assert replacement.transactions["bills"][0]["units"] == 212272
        assert replacement.transactions["extra"] == 750000
        assert self.p.book.spendable(self.producer.account) == common_balance
        alternative = replay(self.net, self.p, Body().encode(), producer=self.producer)
        next_block = replay(self.net, alternative.child, Body().encode(), producer=self.producer)
        history.add(alternative)
        history.add(next_block)
        assert history.select() is next_block.child
        reward = 17, u64(227) + self.sender.account
        assert reward in replacement.child.book.values and reward not in history.tip.book.values
        assert history.verdicts[self.bad.id, 0]["upheld"]

    def test_filing_retries_wrong_copies_in_any_order(self):
        from reference.py.nacre_ref.consensus import Body, Pending
        from reference.py.nacre_ref.replay import BranchIndex

        replacement, signed = self.replacement()
        wire = Body(transactions=(signed,)).encode()
        raw, data = self.bad.encode(), self.bad_body.encode()
        good = {self.bad.id: (raw, data, self.payloads)}
        wrong_payloads = {digest: payload + b"!" for digest, payload in self.payloads.items()}
        bad_copies = (
            {},
            {self.bad.id: (self.good.child.header.encode(), data, self.payloads)},
            {self.bad.id: (raw + b"!", data, self.payloads)},
            {self.bad.id: (raw, data + b"!", self.payloads)},
            {self.bad.id: (raw, data[:-1] + bytes([data[-1] ^ 1]), self.payloads)},
            {self.bad.id: (raw, data, wrong_payloads)},
            {self.bad.id: (raw, data, {})},
        )
        for copies in (bad_copies, bad_copies[::-1], ()):
            history = BranchIndex(self.p)
            for siblings in copies:
                with self.subTest(siblings=bad_copies.index(siblings)), self.assertRaises(Pending):
                    history.stage(self.net, self.p, wire, header=replacement.child.header.encode(),
                                  siblings=siblings)
                assert history.select() is self.p
                assert not history.verdicts and not history.evidence
            checked = history.stage(self.net, self.p, wire, header=replacement.child.header.encode(), siblings=good)
            assert checked.transactions["receipts"] == replacement.transactions["receipts"]
            assert checked.child.state == replacement.child.state
            assert history.select().id == replacement.child.id

    def test_filing_authenticates_wrong_individual_copies_by_the_signed_package(self):
        from reference.py.nacre_ref.consensus import Pending
        from reference.py.nacre_ref.nbe import list_branch
        from reference.py.nacre_ref.node_stream import PART_BYTES
        from reference.py.nacre_ref.replay import claimed_item_id

        data = self.bad_body.encode()
        (owner, payload), = self.payloads.items()
        with self.assertRaises(Pending):
            self.replacement(target_data=data + payload)

        items = self.bad_table.items.copy()
        items[-1] = replace(items[-1], position=items[-1].position - 1)
        body_copy = replace(self.bad_body, items=tuple(items)).encode()
        pair, = self.bad_table.pairs
        endpoints = (pair.before.id, pair.after.id)
        changed = (claimed_item_id(endpoints, pair.draw.id, item, 0) for item in items)
        row_root, path = list_branch(changed, 0, len(items))
        _, original_path = list_branch(iter(self.bad_table.ids), 0, len(items))

        for body, edit, rows, proof in (
            (body_copy, payload, row_root, path),
            (data, payload[:-1] + bytes([payload[-1] ^ 1]), self.bad_table.root, original_path),
        ):
            full = body + edit
            parts = root(full[i:i + PART_BYTES] for i in range(0, len(full), PART_BYTES))
            header = replace(self.bad, item_root=rows, part_root=parts).mine(
                self.mining, grant=self.grant, ids=self.p.ids)
            evidence = V2 + header.id + items[0].encode() + proof
            with patch.object(v.Comparison, "matches", side_effect=AssertionError("premature scorer")):
                with self.assertRaises(Pending):
                    self.file(evidence, {header.id: (header.encode(), body, {})})
                result = self.file(evidence, {header.id: (header.encode(), body, {owner: edit})})
            assert result.transactions["bills"][0]["status"] == 1
            assert result.work == 0

    def test_filing_proof_limits_precede_target_lookup(self):
        from reference.py.nacre_ref.consensus import Body
        from reference.py.nacre_ref.replay import BranchIndex
        from reference.py.nacre_ref.transactions import ScoreDispute, Tx, decode_signed

        def proof(item, siblings):
            return V2 + self.bad.id + item + V1 + u64(0) + u64(1544) + seq([Z] * siblings)

        def signed(action):
            return Tx(NET, Participant(self.sender.account), (action,), 400000, 0, 127).signed(self.sender)

        short_item = self.bad_table.items[0].encode()
        control = proof(short_item, v.DISPUTE_SIBLINGS)
        excess = proof(short_item, v.DISPUTE_SIBLINGS + 1)
        assert decode_signed(signed(ScoreDispute(control)))[0].actions[0].proof == control
        with patch.object(ScoreDispute, "encode", return_value=u8(55) + excess):
            oversized_signed = signed(ScoreDispute(excess))
        with self.assertRaises(ValueError):
            decode_signed(oversized_signed)
        with self.assertRaises(ValueError):
            Body.decode(Body(transactions=(oversized_signed,)).encode())
        with self.assertRaises(ValueError):
            BranchIndex(self.p).dispute(excess)

    def test_filing_rejects_authenticated_pair_of_wrong_length(self):
        from reference.py.nacre_ref.consensus import Body

        items = list(self.bad_body.items)
        value, checks = items[1].child
        items[1] = replace(items[1], child=(value, [*checks, 0]))
        data = replace(self.bad_body, items=tuple(items)).encode()
        control = self.bad_body.encode()
        assert len(data) == len(control) + 8
        target = self.sibling(self.bad, data, self.bad_table.root)

        assert Body.decode(control) == self.bad_body
        with patch.object(v.Comparison, "matches", side_effect=AssertionError("premature scorer")):
            result, _ = self.replacement(target=target, target_data=data)
        assert result.transactions["bills"][0]["status"] == 1
        assert result.burned == 64752 and result.work == 0

    def test_filing_authenticated_item_mismatch_needs_no_payload(self):
        from reference.py.nacre_ref.consensus import Body
        from reference.py.nacre_ref.replay import replay
        from reference.py.nacre_ref.transactions import ScoreDispute, Tx

        item = self.bad_table.items[0]
        proof = self.bad_table.dispute(self.bad.id, 0)
        wrong = replace(item, ordinal=item.ordinal + 1)
        proof = proof[:34] + wrong.encode() + proof[34 + len(item.encode()):]
        tx = Tx(NET, Participant(self.sender.account), (ScoreDispute(proof),), 400000, 0, 127)
        wire = Body(transactions=(tx.signed(self.sender),)).encode()
        with patch.object(v.Comparison, "matches", side_effect=AssertionError("premature scorer")):
            results = [replay(self.net, self.p, wire, producer=self.producer,
                              siblings={self.bad.id: (self.bad.encode(), self.bad_body.encode(), payloads)})
                       for payloads in ({}, self.payloads)]
        for result in results:
            assert result.transactions["bills"][0]["status"] == 1
            assert result.work == 0
        assert results[0].transactions["receipts"] == results[1].transactions["receipts"]

    def test_tipped_sibling_exposure(self):
        from reference.py.nacre_ref.replay import replay
        from reference.py.nacre_ref.transactions import Tx

        producer = self.producer.account
        tx = Tx(NET, Participant(self.sender.account), ((producer, 1),), 400000, 50000, 127)
        signed = tx.signed(self.sender)
        data = replace(self.body, transactions=(signed,)).encode()
        good = replay(self.net, self.p, data, self.payloads, producer=self.producer,
                      mining_key=self.mining, grant_id=self.grant)
        assert good.child.header.bond == 1071604
        assert good.child.book.values[17, u64(227)+producer] == V1+u128(198225)
        data = replace(self.bad_body, transactions=(signed,)).encode()
        for bond, status in ((1071604, 0), (1000000, 1)):
            target = self.sibling(good.child.header, data, self.bad_table.root, bond)
            result, _ = self.replacement(target=target, target_data=data)
            assert result.transactions["bills"][0]["status"] == status
            assert result.child.book.spendable(producer) == self.p.book.spendable(producer)+100000
            assert result.child.book.mining_grant(producer).free == 10_000_000-bond*(status == 0)
            if status == 0:
                assert result.child.book.values[17, u64(227)+self.sender.account] == V1+u128(267901)
                assert result.burned == 212272+803703

    def test_preflight_route_and_work(self):
        from reference.py.nacre_ref.consensus import Pending, solves, work_hash, work_key
        with self.assertRaises(Pending):
            self.replacement(missing=True)
        for kwargs in (dict(tip=1), dict(expiry=128), dict(late=True)):
            with self.assertRaisesRegex(ValueError, "filing route"):
                self.replacement(**kwargs)
        wrong = self.sibling(self.bad, self.bad_body.encode(), self.bad_table.root, 1)
        unsolved = replace(self.bad, nonce=0)
        key = work_key(self.p.ids, unsolved.height)
        while solves(work_hash(key, unsolved.encode()), unsolved.work):
            unsolved = replace(unsolved, nonce=unsolved.nonce+1)
        with patch.object(v.Comparison, "matches", side_effect=AssertionError("premature scorer")):
            for kwargs, status in ((dict(mutate=True), 1), (dict(target=wrong), 1), (dict(target=unsolved), 1),
                                   (dict(mismatch=False, limit=212271), 2), (dict(limit=212271), 2)):
                r, _ = self.replacement(**kwargs)
                bill = r.transactions["bills"][0]
                assert bill["status"] == status and r.work == r.transactions["extra"] == 0
                assert r.burned == (212271 if status == 2 else 64752)

    def test_sample_escape_and_invalidation(self):
        from reference.py.nacre_ref.consensus import Body
        from reference.py.nacre_ref.replay import BranchIndex, replay
        # The private sample deliberately misses position zero in this vector.
        with patch.object(v.secrets, "randbelow", return_value=1):
            missed = replay(self.net, self.p, self.bad_body.encode(), self.payloads, header=self.bad.encode())
        assert missed.checked == 49
        evidence = missed.table.dispute(self.bad.id, 0)
        history, pinned = BranchIndex(self.p), BranchIndex(self.p)
        suffix = [missed]
        for _ in range(24):
            suffix.append(replay(self.net, suffix[-1].child, Body().encode(), producer=self.producer))
        for result in suffix[:-1]:
            history.add(result)
            pinned.add(result)
        assert history.select() is suffix[23].child and history.pin[0] == 126
        # Evidence admitted with descendant 24 wins over pin advancement.
        history.add(suffix[24])
        assert history.dispute(evidence)["upheld"]
        assert history.select() is self.p
        assert history.tip.book.due == self.p.book.due and history.tip.model.id == self.anchor.model.id
        assert (history.tip.supply, history.tip.opening, history.tip.tail, history.tip.base) == (
            self.p.supply, self.p.opening, self.p.tail, self.p.base)
        assert history.tip.book.values[17, u64(152)+self.producer.account] == V1+u128(100000)
        assert (17, u64(227)+self.producer.account) not in history.tip.book.values
        replacement, _ = self.replacement()
        history.add(replacement)
        assert history.select() is replacement.child
        assert history.evidence[self.bad.id, 0] == evidence
        pinned.add(suffix[24])
        assert pinned.select() is suffix[24].child and pinned.pin == (127, self.bad.id)
        with self.assertRaisesRegex(ValueError, "finality-conflict"):
            pinned.dispute(evidence)
        with self.assertRaisesRegex(ValueError, "finality-conflict"):
            pinned.select()
        assert pinned.tip is suffix[24].child and pinned.evidence[self.bad.id, 0] == evidence

    def test_restart_keeps_scored_history_below_the_pin(self):
        from reference.py.nacre_ref.consensus import Body
        from reference.py.nacre_ref.replay import BranchIndex, replay
        with patch.object(v.secrets, "randbelow", return_value=1):
            missed = replay(self.net, self.p, self.bad_body.encode(), self.payloads, header=self.bad.encode())
        evidence = missed.table.dispute(self.bad.id, 0)
        pinned = BranchIndex(self.p)
        suffix = [missed]
        for _ in range(24):
            suffix.append(replay(self.net, suffix[-1].child, Body().encode(), producer=self.producer))
        for result in suffix[:-1]:
            pinned.add(result)
        pinned.select()
        pinned.add(suffix[24])
        assert pinned.select() is suffix[24].child and pinned.pin == (127, self.bad.id)
        saved = pinned.private_state()
        # The restart keeps the scored target and its parent, so the first valid evidence is decided.
        resumed = BranchIndex.resume(missed.child, saved)
        assert resumed.tables[self.bad.id] is pinned.tables[self.bad.id] and resumed.nodes[self.p.id] is self.p
        with self.assertRaisesRegex(ValueError, "finality-conflict"):
            resumed.dispute(evidence)
        assert resumed.stopped and resumed.evidence[self.bad.id, 0] == evidence
        # A competing child of the pin's parent is staged against the restored parent.
        competing = BranchIndex.resume(missed.child, saved)
        competing.add(self.good)
        assert self.good.child.id in competing.nodes and competing.children[self.p.id] == [self.bad.id, self.good.child.id]

    def test_detected_before_install_and_cached_negative(self):
        from reference.py.nacre_ref.replay import BranchIndex, Mismatch
        index = BranchIndex(self.p)
        wire = self.bad_body.encode()
        with patch.object(v.secrets, "randbelow", return_value=0), self.assertRaises(Mismatch) as failed:
            index.stage(self.net, self.p, wire, self.payloads, header=self.bad.encode())
        proof = failed.exception.evidence
        assert index.dispute(proof)["upheld"] and self.bad.id not in index.nodes
        resumed = BranchIndex.resume(self.p, index.private_state())
        assert resumed.pin == index.pin and resumed.evidence == index.evidence
        assert resumed.verdicts == index.verdicts and resumed.excluded == index.excluded
        assert resumed.proof_headers[self.bad.id] == self.bad.encode()
        with patch.object(v.secrets, "randbelow", side_effect=AssertionError("resampled")):
            with self.assertRaisesRegex(ValueError, "excluded"):
                index.stage(self.net, self.p, wire, self.payloads, header=self.bad.encode())
        assert index.select() is self.p
        index.add(self.good)
        correct = self.good.table.dispute(self.good.child.id, 0)
        assert not index.dispute(correct)["upheld"]
        with patch.object(v.Comparison, "matches", side_effect=AssertionError("rescored")):
            assert not index.dispute(correct)["upheld"]
            with self.assertRaises(ValueError):
                index.dispute(correct[:-1]+bytes([correct[-1]^1]))

    def test_objective_error_only(self):
        from reference.py.nacre_ref.replay import BranchIndex
        index = BranchIndex(self.p)
        index.add(self.good)
        proof = self.good.table.dispute(self.good.child.id, 0)
        with self.assertRaises(ScoreArithmetic):
            log(0)
        with patch.object(v, "score_item", side_effect=OverflowError("backend")):
            with self.assertRaises(OverflowError):
                index.dispute(proof)
            assert not index.verdicts and not index.evidence
        with patch.object(v, "score_item", side_effect=[ScoreArithmetic(), OSError("backend")]) as run:
            with self.assertRaises(OSError):
                index.dispute(proof)
            assert run.call_count == 2 and not index.verdicts and not index.evidence
        with patch.object(v, "score_item", side_effect=ScoreArithmetic()) as run:
            assert index.dispute(proof)["upheld"] and run.call_count == 2

    def file(self, evidence, siblings):
        from reference.py.nacre_ref.consensus import Body
        from reference.py.nacre_ref.replay import replay
        from reference.py.nacre_ref.transactions import ScoreDispute, Tx

        tx = Tx(NET, Participant(self.sender.account), (ScoreDispute(evidence),), 400000, 0, 127)
        wire = Body(transactions=(tx.signed(self.sender),)).encode()
        return replay(self.net, self.p, wire, producer=self.producer, siblings=siblings)

    def test_filing_impossible_position_fails_before_target_lookup(self):
        from reference.py.nacre_ref.replay import BranchIndex

        evidence = self.bad_table.dispute(self.bad.id, 0)
        bid, item, path = v.decode_dispute(evidence)
        moved = V2 + bid + replace(item, position=v.ROWS).encode() + path
        assert v.decode_dispute(moved)[1].position == v.ROWS
        present = {self.bad.id: (self.bad.encode(), self.bad_body.encode(), self.payloads)}
        with patch.object(v.Comparison, "matches", side_effect=AssertionError("premature scorer")):
            results = [self.file(moved, siblings) for siblings in ({}, present)]
        for result in results:
            assert result.transactions["bills"][0]["status"] == 1 and result.work == 0
        assert results[0].transactions["receipts"] == results[1].transactions["receipts"]
        with self.assertRaises(ValueError):
            BranchIndex(self.p).dispute(moved)
        wrong_index = V2 + bid + item.encode() + path[:2] + u64(1) + path[10:]
        assert self.file(wrong_index, {}).transactions["bills"][0]["status"] == 1

    def test_filing_unequal_signed_bond_needs_no_payload(self):
        target = self.sibling(self.bad, self.bad_body.encode(), self.bad_table.root, bond=1)
        evidence = self.bad_table.dispute(target.id, 0)
        with patch.object(v.Comparison, "matches", side_effect=AssertionError("premature scorer")):
            result = self.file(evidence, {target.id: (target.encode(), self.bad_body.encode(), {})})
        assert result.transactions["bills"][0]["status"] == 1 and result.work == 0

    def test_filing_ignores_receipt_root_and_vote_eligibility(self):
        from reference.py.nacre_ref.replay import replay
        from reference.py.tests.test_mined_replay import opening

        empty_receipts = replace(self.bad, receipt_root=bytes(32)).mine(self.mining, grant=self.grant, ids=self.p.ids)
        assert self.bad.tx_count == 0
        with self.assertRaises(ValueError):
            Header.decode(empty_receipts.encode())
        body, payloads = opening(self.p, self.records[0], self.first, self.edits[0], initial=False, signals=1)
        assert payloads == self.payloads
        with self.assertRaises(ValueError):
            replay(self.net, self.p, body.encode(), payloads, producer=self.producer,
                   mining_key=self.mining, grant_id=self.grant)
        voting = replace(body, items=self.bad_body.items)
        signalled = self.sibling(self.good.child.header, voting.encode(), self.bad_table.root)
        zero_gain = replace(self.bad, gain=0).mine(self.mining, grant=self.grant, ids=self.p.ids)
        for target, data in ((empty_receipts, self.bad_body.encode()), (signalled, voting.encode()),
                             (zero_gain, self.bad_body.encode())):
            with self.subTest(target=target.id.hex()[:8]):
                result, _ = self.replacement(target=target, target_data=data)
                assert result.transactions["bills"][0] == dict(result.transactions["bills"][0], status=0, units=212272)
                assert result.child.book.mining_grant(self.producer.account).free == 9_000_000

    def test_public_check_serves_one_large_in_budget_proof(self):
        from reference.py.nacre_ref import replay as r

        history = r.BranchIndex(self.p)
        with patch.object(v.secrets, "randbelow", return_value=1):
            history.stage(self.net, self.p, self.bad_body.encode(), self.payloads, header=self.bad.encode())
        proof = self.bad_table.dispute(self.bad.id, 0)
        cost = self.bad_table.pairs[0].work(0)
        assert cost <= r.prices(self.p).block
        with patch.object(r, "BUDGET", cost - 1):
            assert history.dispute(proof, peer=b"p" * 32)["upheld"]
            local = r.BranchIndex(self.p)
            with patch.object(v.secrets, "randbelow", return_value=1):
                local.stage(self.net, self.p, self.bad_body.encode(), self.payloads, header=self.bad.encode())
            local.costs[1, self.bad.id] = r.prices(self.p).block
            assert local.dispute(proof)["upheld"]

    def test_filing_reads_score_deposit_from_active_table(self):
        from reference.py.nacre_ref import ledger as ledger_module

        original = ledger_module.Ledger.parameter

        def table(deposit):
            def parameter(book, owner, name):
                return deposit if (owner, name) == (8, "ScoreDeposit") else original(book, owner, name)
            return patch.object(ledger_module.Ledger, "parameter", parameter)

        spendable = self.p.book.spendable(self.sender.account)
        with table(250000):
            result, _ = self.replacement(mismatch=False)
        bill = result.transactions["bills"][0]
        assert bill["status"] == 0 and result.transactions["extra"] == 250000
        with table(spendable + 1), patch.object(v.Comparison, "matches", side_effect=AssertionError("premature scorer")):
            short, _ = self.replacement(mismatch=False)
        assert short.transactions["bills"][0]["status"] == 1 and short.work == 0
