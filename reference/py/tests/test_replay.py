"""Replay trace records through the wire entry point."""
import json
from dataclasses import asdict
from hashlib import sha256
from types import SimpleNamespace
from unittest import TestCase

from reference.py.nacre_ref import admission, ledger, rewards
from reference.py.nacre_ref.catalog import Entry, Exams, Novelty, QUOTAS, SEED, synthetic_tokens
from reference.py.nacre_ref.consensus import (
    Body, Header, NET, TIME, Pending, checkpoint, checkpoint_action, choose, stamped, window,
)
from reference.py.nacre_ref.crypto import TestKey, parse_address
from reference.py.nacre_ref.exam import stage_fixture
from reference.py.nacre_ref.fees import NEW_ACCOUNT_WORK, base_fee
from reference.py.nacre_ref.model import Model, TINY, TOKENIZER
from reference.py.nacre_ref.nbe import EMPTY, H, NONE, Reader, V1, V2, Z, root, seq, u8, u32, u64, u128, verify_list
from reference.py.nacre_ref.network import Parent
from reference.py.nacre_ref.parameters import PUZZLE, SPEC, document, table
from reference.py.nacre_ref.proofs import Settlement, ancestry
from reference.py.nacre_ref.records import Records, check_generation, fixture_hash
from reference.py.nacre_ref.replay import Mismatch, replay
from reference.py.nacre_ref.scorer import SCORER, Tiny
from reference.py.nacre_ref.staging import settings
from reference.py.nacre_ref.transactions import Participant, Tx, witness_bundle
from reference.py.nacre_ref.verification import verify_dispute
from reference.py.tests.checkpoints import fake_work
from reference.py.nacre_ref.trace import render, traces
from reference.py.nacre_ref.trials import open_trial

hexbytes = bytes.fromhex
TRANSPORT = {"SignedTx": 13, "Receipt": 57, "DelayProof": 7, "LedgerProof": 53, "BalanceProof": 54, "Ancestry": 56, "ItemDispute": 70}


class Store:
    def __init__(self, raw):
        self.data = json.loads(raw)
        self.tip = hexbytes(self.data["block"])
        self.index = {}
        for record in self.data["objects"]:
            typ, tag = record["type"], record["tag"]
            wire = hexbytes(record["nbe"])
            digest = hexbytes(record["id"])
            prefix = hexbytes(record.get("prefix", ""))
            start = record.get("skip", 0)
            assert bool(prefix) == (tag == "transport-object") == (typ in TRANSPORT)
            if prefix:
                assert prefix == V1 + u8(TRANSPORT[typ])
            assert bool(start) == (typ == "Chunk")
            if tag == "t1/" + typ:
                assert fixture_hash(typ, wire) == digest
            else:
                assert H(tag, prefix + wire[start:]) == digest
            if typ == "Generation":
                check_generation(wire)
            assert (typ, digest) not in self.index and "inputs" in record
            self.index[typ, digest] = wire

    def get(self, typ, digest):
        if (typ, digest) not in self.index:
            raise Pending("missing-data")
        return self.index[typ, digest]


def check_balances(store, proofs, state_id, leaves, absent):
    keys = sorted(leaves, key=lambda requested: ledger.state_key(*requested)) + [absent]
    assert absent not in leaves
    for digest, key in zip(proofs, keys, strict=True):
        path = store.get("BalanceProof", hexbytes(digest))
        assert ledger.verify_balance(path, store.tip, state_id, key) == leaves.get(key)
        leaf = path[2 + 32 + 131:]
        assert store.get("LedgerProof", H("transport-object", V1 + u8(53) + leaf)) == leaf


def parse_catalog(objects, pool, guards):
    """Traverse the actual graph, retaining the exact committed data for every job."""
    p = Reader(objects.get("Pool", pool))
    s = Reader(objects.get("Suites", guards))
    assert p.uint(2) == s.uint(2) == 2
    assert p.take(3) == bytes(3) and p.varint() == 7 and s.varint() == 18
    seen, entries, novelty = set(), [], Novelty()
    for k, n in enumerate(QUOTAS):
        bucket = p if k < 7 else s
        assert bucket.uint(1) == k and bucket.uint(4) == n + 1 and bucket.varint() == 1
        shard = Reader(objects.get("Shard", bucket.take(32)))
        assert shard.uint(2) == 2
        assert shard.uint(1) == k and shard.varint() == n + 1
        group, indices = [], set()
        for _ in range(n + 1):
            family, problem = shard.take(32), shard.take(32)
            assert family not in seen and (not group or group[-1].family < family)
            seen.add(family)
            q = Reader(objects.get("Problem", problem))
            assert q.uint(2) == 2
            assert q.take(32) == family and q.varint() == 1
            source = q.take(32)
            assert q.uint(1) == k
            source_record = Reader(objects.get("Source", source))
            source_record.version()
            assert source_record.string(128) == "T1"
            assert source_record.string(2048) == "urn:t1:" + family.hex()
            for limit in (256, 64, 2048):
                assert source_record.string(limit)
            notice, provenance, original = (source_record.take(32) for _ in range(3))
            assert original == family and source_record.string(4096) == "t1-symbols-v1"
            source_record.finish()
            for digest in (notice, provenance, original):
                b = Reader(objects.get("Blob", digest))
                b.version()
                raw = b.blob(2**24)
                b.finish()
                if digest == notice:
                    assert raw == b"Apache-2.0/T1/TEST-ONLY"
                if digest == provenance:
                    assert raw[:33] == SEED + u8(k) and len(raw) == 37
                    indices.add(int.from_bytes(raw[33:], "little"))
            if k < 7:
                d = Reader(objects.get("Document", q.take(32)))
                d.version()
                assert d.varint() == 1 and d.take(32) == source and d.take(32) == original
                data = d.items(lambda: d.uint(4), 2**21, 4)
                d.finish()
                assert raw == bytes(33 + x for x in data)
            else:
                data = q.take(len(q.data) - q.pos)
                assert raw == u8(k) + data
            novelty.add(family, raw, raw, data if k < 7 else None)
            q.finish()
            group.append(Entry(family, problem, data))
        shard.finish()
        assert indices == set(range(n + 1))
        entries.append(group)
    assert p.take(32) == guards and len(seen) == 1569
    p.finish()
    s.finish()
    catalog = SimpleNamespace(id=pool, entries=entries, novelty=novelty, suites=guards)
    stage_fixture(catalog, objects.get)
    return catalog


def genesis(store):
    wire = store.get("Genesis", store.tip)
    r = Reader(wire)
    assert H("genesis", wire) == store.tip and len(wire) == 274
    r.version()
    assert r.take(8) == NET and r.uint(8) == TIME
    model, sid, rules, params, reward, pool, guards, tokenizer = (r.take(32) for _ in range(8))
    r.finish()
    assert store.get("Tokenizer", tokenizer) == TOKENIZER
    parameter_bytes = store.get("ParameterTable", params)
    assert parameter_bytes == table(puzzle=PUZZLE)
    assert store.get("RewardTable", reward) == rewards.table()
    rule = Reader(store.get("RuleSet", rules))
    rule.version()
    assert rule.take(32) == Z
    spec = store.get("UpgradeSpec", rule.take(32))
    assert spec == (SPEC / "README.md").read_bytes()
    documents = [spec]
    formats = Reader(store.get("Formats", rule.take(32)))
    formats.version()
    assert formats.varint() == 16
    for i in range(16):
        assert formats.uint(1) == i and formats.uint(2) == (9 if i == 10 else {1: 3, 2: 5, 3: 6, 4: 7, 14: 5}.get(i, 8))
        raw = store.get("FormatDefinition", formats.take(32))
        assert raw == document(i)
        documents.append(raw)
    pin = sha256(b"".join(u64(len(raw)) + raw for raw in documents)).hexdigest()
    assert store.data["source_revision"] == pin
    assert formats.take(2) == NONE * 2
    formats.finish()
    assert rule.take(64) == params + tokenizer
    assert store.get("Scorer", rule.take(32)) == SCORER
    assert rule.take(97) == pool + guards + reward + NONE
    rule.finish()
    zero = Model.restore(TINY, store.get("Manifest", model), {})
    upgrade = H("upgrade-state", V1 + rules + seq([]))
    assert store.get("UpgradeState", upgrade) == V1 + rules + seq([])
    state = V2 + Z + u128(zero.size) + u128(0) * 2 + NONE + u128(1) + upgrade
    assert store.get("State", sid) == state and len(state) == 131
    assert H("state", state) == sid
    accounts = {}
    for row in store.data["test_only_keys"]:
        account = parse_address(row["address"], "pnacre")
        assert account == hexbytes(row["account"])
        key = TestKey(hexbytes(row["ml"]), hexbytes(row["ed"]))
        assert key.account == account
        accounts[row["role"]] = key
    check_balances(store, store.data["balance_proofs"], sid, {}, (1, accounts["author-a"].account))
    catalog = parse_catalog(store, pool, guards)
    book = ledger.Ledger(exams=Exams(catalog, synthetic_tokens))
    book.parameters = params
    book.settings = settings(parameter_bytes)
    parent = Parent((store.tip,), (TIME,), (0,), zero, state, book, rules)
    return SimpleNamespace(parent=parent, keys=accounts, params=params, id=store.tip, upgrade=upgrade)


def block_data(store, bid):
    header = store.get("BlockHeader", bid)
    data = store.get("BlockBody", Header.decode(header).body_id)
    return header, data


class FixtureStoreTests(TestCase):
    def test_fixture_rejects_rehashed_invalid_generation(self):
        valid = seq([u32(0)] * 64) + u8(1)
        records = Records()
        digest = records.embedded("Generation", valid)
        fixture = records.export(block=Z)
        assert Store(json.dumps(fixture)).get("Generation", digest) == valid

        invalid = valid[:1] + u32(154880) + valid[5:]
        fixture["objects"][0].update(nbe=invalid.hex(), id=fixture_hash("Generation", invalid).hex())
        with self.assertRaisesRegex(ValueError, "Generation shape"):
            Store(json.dumps(fixture))


class TraceReplay(TestCase):
    def test_generation_record_vocabulary_and_first_stop(self):
        records = Records()

        def record(ids, reason):
            return records.embedded("Generation", seq(map(u32, ids)) + u8(reason))

        record([154879] * 64, 1)
        record([0, 154827], 0)
        for ids, reason in (([0], 0), ([154880], 1), ([154820, 154827], 0), ([154829], 1), ([0] * 65, 1)):
            with self.subTest(ids=ids, reason=reason), self.assertRaises(ValueError):
                record(ids, reason)

    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(fake_work())
        cls.stores = {name: Store(render(history)) for name, history in traces().items()}
        cls.net = genesis(cls.stores["00-genesis.json"])

    def test_wrong_copy_of_height_one_body_is_pending(self):
        stage = self.stores["01.json"]
        bid = hexbytes(stage.data["blocks"][0]["block"])
        header, data = block_data(stage, bid)
        with self.assertRaises(Pending):
            replay(self.net, self.net.parent, data + b"!", header=header)
        assert replay(self.net, self.net.parent, data, header=header).child.id == bid

    def test_registration_without_destination_is_skipped(self):
        from dataclasses import replace
        from itertools import count
        from reference.py.nacre_ref.capacity import Capacity, edit_limits
        from reference.py.tests.test_mined_replay import authority

        p = self.net.parent
        author = self.net.keys["author-a"]
        declaration = admission.Declaration.read(Reader(V2 + NONE + u64(0) + seq([]) * 2),
                                                 edit_limits(Capacity()))
        commit = admission.Commitment(p.net, p.id, 1, 0, p.rules, p.book.exams.base.id, author.account,
                                      author.account, Z, None, None, declaration, 0, 0, b"")
        for nonce in count():
            commit = replace(commit, stamp=nonce)
            if stamped(commit.core, free=True):
                break
        commit = replace(commit, auth=authority(author, p.net, "commit-sign", commit.core, initial=True))
        data = Body(registrations=(commit.encode(),)).encode()
        checked = replay(self.net, p, data, producer=self.net.keys["producer"])
        wire = replay(self.net, p, data, header=checked.child.header.encode())
        assert wire.child.registrations == () and wire.fees == 0

    def read_stage(self, store, p):
        for row in store.data["blocks"]:
            bid = hexbytes(row["block"])
            header, data = block_data(store, bid)
            payloads = {hexbytes(k): store.get("EditPayload", hexbytes(k)) for k in row["inputs"]["payloads"]}
            result = replay(self.net, p, data, payloads, header=header)
            child = result.child
            h = child.height
            assert h == row["height"] and child.id == bid and row["parent"] == p.id.hex()
            assert vars(open_trial(h, p.reset)) == row["trial"] and row["chainwork"] == child.chainwork == h*8
            assert store.get("State", child.header.state) == child.state
            assert child.header.tx_root == child.header.witness_root == child.header.receipt_root == EMPTY
            assert row["verification"]["checked"] == result.checked
            assert row["verification"]["bytes"] == len(header)+len(data)+sum(map(len, payloads.values()))
            assert row["verification"]["work"] == result.work
            assert row["undo"] == dict(parent_state=H("state", p.state).hex(), model=p.model.id.hex(),
                                       reset=p.reset, improvements=p.improvements, last_target=p.target,
                                       chainwork=p.chainwork, supply=p.supply, epoch_supply=p.opening,
                                       tail=int(p.tail), base_rate=p.base)
            assert child.previous is p
            summary = row["settlement"]
            assert summary["closing_supply"] == child.supply == child.book.total
            assert summary["mint"] == result.minted and result.burned == child.header.bond == 0
            assert summary["gross"] == result.gross and summary["block_pay"] == result.block_pay == rewards.BLOCK_PAY
            assert summary["producer_pay"] == rewards.BLOCK_PAY+result.gross//8
            assert summary["payout"] == result.payout
            assert child.leaves[ledger.state_key(23, u64(h))] == V1 + u64(child.header.gain) + child.model.id
            paths = row["proofs"]
            assert ancestry(store.get("Ancestry", hexbytes(paths["ancestry"])), p, bid) == [bid]
            keys = [hexbytes(obj["key"]) for obj in summary["changes"]]
            assert set(keys) == child.leaves.keys()-p.leaves.keys()
            typed = {key: requested for key, requested, _ in child.book.indexed()}
            requested_keys = [typed[key] for key in keys] + [(1, child.header.producer)]
            for ref, requested in zip(paths["balances"], requested_keys, strict=True):
                proof = store.get("BalanceProof", hexbytes(ref))
                key = ledger.state_key(*requested)
                assert ledger.verify_balance(proof, bid, child.header.state, requested) == child.leaves.get(key)
            if row["improvement"]:
                self.check_success(store, row, result, header, data, payloads)
            else:
                assert child.model.id == p.model.id and child.minimum == p.minimum
                assert len(header) == 591 and not result.checked and result.minted == rewards.BLOCK_PAY
                assert (row["status"] == "expired-unopened") == (h >= 18)
            p = child
        assert p.id == store.tip
        return p

    def check_success(self, store, row, result, header, data, payloads):
        child, table = result.child, result.table
        p = child.previous
        body = Body.decode(data)
        imp = body.improvement
        assert imp.anchor == p.ids[imp.start-1] and imp.draw_block == p.ids[imp.draw_height]
        assert child.header.gain >= child.target and result.checked == 1544
        assert table.statistics() == [row["scoring"]["comparison"]]
        for ref, column in zip(row["scoring"]["receipts"], table.columns(0), strict=True):
            assert store.get("Scores", hexbytes(ref)) == column.encode()
        assert store.get("Vector", hexbytes(row["vector"])) == Tiny(child.model).vector([0, 0], 1)
        assert store.get("View", imp.view) == V1 + child.header.pool + NONE
        assert store.get("Draw", imp.draw) == table.pairs[0].draw.wire
        info = row["improvement"]
        assert store.get("DelayProof", hexbytes(info["delay"])) == V1+seq(imp.ends)
        assert [x["decision"] for x in info["ordered"]] == ["selected", "omitted"]
        assert info["ignored"][0]["reason"] == "live turn"
        path = store.get("ListProof", hexbytes(row["proofs"]["registration"]))
        commit = hexbytes(info["admitted"][0])
        assert verify_list(path, commit, imp.registration_root, 0, 1, 32)
        assert child.header.score_auth is None and len(header) == 591
        assert child.header.part_root == root((data + next(iter(payloads.values())),))
        assert asdict(child.delivery) == row["delivery"]
        change = row["model_change"]
        patch = store.get("Patch", hexbytes(change["patch"]))
        transfers = {hexbytes(ref): store.get("Chunk", hexbytes(ref)) for ref in change["missing"]}
        source, dest = (q.model.release(NET, q.id, q.height) for q in (p, child))
        installed = p.model.install(patch, source, dest, transfers)
        assert installed.id == child.model.id and installed.fields == child.model.fields
        malformed = {k: hexbytes(v) for k, v in row["malformed"].items()}
        for action, args in (
                (Body.decode, (malformed["body"],)),
                (verify_list, (malformed["list_proof"], commit, imp.registration_root, 0, 1, 32)),
                (ledger.verify, (malformed["ledger_proof"], ledger.state_key(1, child.header.producer),
                                 child.state[2:34])),
                (verify_dispute, (malformed["dispute"], child.id, table.pairs, 1544, table.root, result.work))):
            with self.assertRaises(ValueError):
                action(*args)
        for case in row["negative"]:
            reason = case["reason"]
            if reason == "missing-data":
                with self.assertRaises(Pending):
                    replay(self.net, p, data, {}, header=header)
            elif reason == "payload hash":
                with self.assertRaises(Pending):
                    replay(self.net, p, data, {k: v+b"!" for k, v in payloads.items()}, header=header)
            else:
                target = hexbytes(case["block"])
                raw, sibling = block_data(store, target)
                if reason in ("seed or view", "delay end", "block time"):
                    with self.assertRaisesRegex(ValueError, reason):
                        replay(self.net, p, sibling, payloads, header=raw)
                    continue
                evidence = store.get("ItemDispute", hexbytes(case["proof"]))
                if case["upheld"]:
                    with self.assertRaises(Mismatch) as failed:
                        replay(self.net, p, sibling, payloads, header=raw)
                    assert failed.exception.evidence == evidence
                verdict = verify_dispute(evidence, target, table.pairs, 1544, Header.decode(raw).item_root, case["work"])
                assert verdict["upheld"] == case["upheld"] and verdict["reason"] == reason
                assert verdict["work"] == case["work"] == 168777127232

    def test_from_wire(self):
        zero = self.net.parent
        stage = self.stores["01.json"]
        key = ("BlockHeader", stage.tip)
        signed = stage.index.pop(key)
        try:
            with self.assertRaises(Pending):
                block_data(stage, stage.tip)
        finally:
            stage.index[key] = signed
        one = self.read_stage(stage, zero)
        two = self.read_stage(self.stores["02.json"], one)
        retry = self.read_stage(self.stores["01-retry.json"], zero)
        assert (one.supply, two.supply, retry.supply) == (450385802, 901157406, 900385802)
        assert two.improvements == 2 and retry.improvements == 1
        assert one.model.id == retry.model.id and one.id != retry.id
        assert two.ids[:18] == retry.ids[:18] and two.ids[18] != retry.ids[18]
        assert two.target == 17180 and retry.target == 8590 and two.chainwork == retry.chainwork == 288
        assert two.ancestor(17).state == retry.ancestor(17).state
        assert two.ancestor(17).leaves == retry.ancestor(17).leaves
        best, other = sorted([two, retry], key=lambda q: q.id)
        assert choose([other, best], (0, zero.id)) is best
        with self.assertRaisesRegex(ValueError, "finality-conflict"):
            choose([best, other], (18, other.ids[18]))
        assert checkpoint(two, 18) == V2+NET+zero.id+u64(18)+one.id+u128(144)+u64(0)+root(
            u64(i)+bid for i, bid in enumerate(one.ids))
        assert checkpoint_action(18, 41, 17) == "open"
        assert checkpoint_action(18, 41, 17, proved_error=True) == "rollback"
        assert checkpoint_action(18, 42, 17, proved_error=True) == "rollback"
        assert checkpoint_action(18, 42, 17) == "finalize"
        assert checkpoint_action(19, 43, 17) == "open"
        assert checkpoint_action(18, 42, 18, proved_error=True) == "finality-conflict"
        self.extend(two)

    @fake_work()
    def extend(self, p):
        producer = self.net.keys["producer"]
        authors = [key for key in self.net.keys.values() if key != producer]
        first, second = (next(k for k in authors if ledger.state_key(17, u64(unlock)+k.account) in p.leaves)
                         for unlock in (118, 136))
        recipient = TestKey(u8(9)*32, u8(10)*32)
        amount = 200_000
        payment = Tx(NET, Participant(second.account, initial=second.rule), ((recipient.account, amount),),
                     2_400_000, 11, 136)
        signed = payment.signed(second)
        units = NEW_ACCOUNT_WORK + 2_000 + len(signed)*16 + 64*(64+len(ledger.Account(0, second.rule).encode())
                                                               +len(ledger.Account(0).encode()))
        fee = base_fee(1, units)
        for h in range(37, 237):
            body = Body(transactions=(signed,) if h == 136 else ()).encode()
            assembled = replay(self.net, p, body, producer=producer)
            checked = replay(self.net, p, body, header=assembled.child.header.encode())
            p = checked.child
            assert p.supply == h*rewards.BLOCK_PAY + 1157406 - fee*(h >= 136)
            assert p.improvements == 2 and p.target == 17180 and checked.minted == rewards.BLOCK_PAY
            assert p.book.spendable(producer.account) == (
                max(0, h-100)*rewards.BLOCK_PAY + 48225*(h >= 118) + 96450*(h >= 136) + payment.tip*(h == 236))
            if h == 117:
                assert set(p.book.accounts) == {producer.account}
            if h == 118:
                assert p.book.accounts[first.account] == ledger.Account(337577)
            if h == 136:
                assert len(signed) == 5_550 and units == 1_250_800
                bill, = checked.transactions["bills"]
                assert bill["status"] == 0 and bill["units"] == units and bill["burn"] == fee
                assert bill["returned"] == base_fee(1, payment.limit) - fee and bill["tip"] == payment.tip
                assert p.book.spendable(second.account) == 675154 + 337577*(first == second) - amount - payment.tip - fee
                assert p.book.spendable(recipient.account) == amount
                assert p.header.witness_root == root([H("tx-witness", witness_bundle(signed))])
                settlement = Settlement(p.header)
                path, receipt = settlement.build(signed, checked.transactions, 0)
                assert settlement.verify_tx(path, payment.id, 0) == payment
                assert settlement.verify_receipt(receipt, payment.id, 0) == checked.transactions["receipts"][0]
                for requested in ((1, recipient.account), (17, u64(236)+producer.account)):
                    key = ledger.state_key(*requested)
                    proof = V2+p.id+p.state+ledger.proof(p.leaves, key)
                    assert ledger.verify_balance(proof, p.id, p.header.state, requested) == p.leaves[key]
                assert p.leaves[ledger.state_key(17, u64(236)+producer.account)] == V1+u128(rewards.BLOCK_PAY+payment.tip)
        assert p.chainwork == 1888 and len(p.book.due) == 100

    def test_separate_exam_wire(self):
        from reference.py.nacre_ref.exam import Draw
        from reference.py.nacre_ref.transactions import decode_signed, settle
        store = self.stores["02.json"]
        vector = store.data["funded_exam"]
        key = self.net.keys["producer"]
        trial = window(500, 501)
        assert vars(trial) == vector["trial"]
        before = ledger.Ledger({key.account: ledger.Account(vector["starting_balance"], key.rule)},
                               self.net.parent.book.exams.copy())

        def apply(p, name):
            row = vector[name]
            signed = store.get("SignedTx", hexbytes(row["signed"]))
            tx, _, _, bundle = decode_signed(signed)
            assert store.get("Tx", hexbytes(row["tx"])) == tx.encode()
            assert store.get("WitnessBundle", hexbytes(row["witness"])) == bundle
            book, summary = settle(p, [signed], NET, row["height"], trial=trial)
            assert [x.hex() for x in summary["roots"]] == row["roots"]
            assert store.get("Receipt", hexbytes(row["receipt"])) == summary["receipts"][0]
            assert summary["burn"] == row["burned"] and summary["units"] == row["units"]
            assert book.exams.escrow == row["escrow"] and book.spendable(key.account) == row["balance"]
            return book

        sealed = apply(before, "seal")
        sealed.begin(trial.a, trial)
        opened = apply(sealed, "agreement")
        failed = apply(sealed, "alternative_mismatch")
        assert not failed.exams.view(trial).posts
        view = opened.exams.view(trial)
        assert store.get("View", hexbytes(vector["view"])) == view.wire
        assert store.get("Draw", hexbytes(vector["zero_seed_draw"])) == Draw(Z, view).wire
        assert any(e.problem.hex() == vector["problem"] and e.family.hex() == vector["family"]
                   for e in view.entries[0])
        assert sealed.exams.escrow == vector["deposit"] and not sealed.exams.view(trial).posts
        assert not self.net.parent.book.accounts and self.net.parent.book.total == 0
