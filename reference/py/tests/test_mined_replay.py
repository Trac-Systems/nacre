"""Short block histories mined with the deterministic fixture work engine."""
from dataclasses import replace
from itertools import count
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import admission, grants, market, trials
from reference.py.nacre_ref.consensus import Accepted, Body, Improvement, Pending, Transition, stamped
from reference.py.nacre_ref.edits import Change, Op, fixture, prune_gain
from reference.py.nacre_ref.exam import evaluate, score_item
from reference.py.nacre_ref.model import Region
from reference.py.nacre_ref.ledger import Account
from reference.py.nacre_ref.nbe import H, Reader, V1, V2, Z, root, seq, u8, u16, u64, u128
from reference.py.nacre_ref.network import state
from reference.py.nacre_ref.replay import (
    Activation, BranchIndex, _replay, admission_rules, context, landing, payload_parts, prices, replay,
)
from reference.py.nacre_ref.transactions import MiningClose, MiningGrantAction, Participant, Tx
from reference.py.nacre_ref.capacity import Capacity, CapacityRules, Controller, POINT, edit_limits
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.verification import Comparison, ItemTable
from reference.py.tests.checkpoints import advance, fake_work, funded, network


def authority(key, net, purpose, core, *, initial):
    return Reader(key.authority(net, purpose, core, initial=initial)).blob(32768)


def commitment(anchor, key, edit, *, expected=None, initial=True, salt=bytes(32), bounty=None):
    trial = trials.open_trial(anchor.height + 1, anchor.reset)
    payload = edit.payload()
    declaration = admission.Declaration.read(Reader(edit.declaration(anchor.height)), edit_limits(Capacity()))
    hidden = admission.hide_payload(anchor.net, anchor.id, trial.a, trial.j, key.account, salt,
                                    H("edit-payload", payload))
    fee = admission.registration_fee(trial, len(declaration.uses), bool(declaration.changes))
    draft = admission.Commitment(anchor.net, anchor.id, trial.a, trial.j, anchor.rules, anchor.book.exams.base.id,
                                 key.account, key.account, hidden, bounty, expected, declaration, fee, 0, b"")
    draft = restamp(draft)
    return replace(draft, auth=authority(key, anchor.net, "commit-sign", draft.core, initial=initial))


def restamp(draft):
    for nonce in count():
        candidate = replace(draft, stamp=nonce)
        if stamped(candidate.core, free=draft.fee == 0, structural=bool(draft.declared.changes)):
            return candidate


def threshold_commit(row, keys, threshold, *, sponsored_author=None):
    signers = sorted(keys, key=lambda key: key.public)
    rule = u8(1) + u16(threshold) + seq(key.public + u16(1) for key in signers)
    account = H("account", rule)
    author = account if sponsored_author is None else sponsored_author.account
    row = restamp(replace(row, author=author, payer=account))
    purpose = "commit-sign" if sponsored_author is None else "commit-pay"
    proof = [signers[0].witness(row.net, purpose, row.core)] + [u8(3)] * (len(keys) - 1)
    threshold_auth = V1 + bytes((0, 1)) + rule + seq(proof)
    if sponsored_author is None:
        return replace(row, auth=threshold_auth)
    auth = authority(sponsored_author, row.net, "commit-sign", row.core, initial=True)
    return replace(row, auth=auth, sponsor=threshold_auth)


def opening(parent, commit, key, edit, *, salt=bytes(32), initial=True, columns=None, signals=0):
    terms = landing(parent)
    t = terms.trial
    view, draw, (_, ends, _) = context(parent, t)
    payload = edit.payload()
    pid = H("edit-payload", payload)
    draft = admission.Reveal(commit.net, commit.anchor, commit.start, commit.trial, commit.id,
                             commit.author, draw.id, salt, pid, len(payload), signals, b"")
    reveal = replace(draft, auth=authority(key, commit.net, "reveal-sign", draft.core, initial=initial))
    anchor = parent.ancestor(t.anchor_height)
    model, _ = edit.apply(parent.model, anchor.height, commit.declared.raw, anchor=anchor.model.profile)
    pair = Comparison(1, draw, parent.model, model)
    if columns is None:
        columns = tuple(evaluate(draw, endpoint)[0] for endpoint in (pair.before, pair.after))
    table = ItemTable.build((pair,), (columns,))
    quality = table.statistics()[0]["D"]
    gain, credit, _ = prune_gain(parent.model.size, model.size, parent.minimum, quality)
    accepted = Accepted(reveal.encode(), quality, credit, gain, model.id)
    improvement = Improvement(terms.anchor, t.a, t.j, t.s, parent.ids[t.s], draw.seed, view.id, draw.id,
                              ends, root((commit.id,)), (accepted,))
    return Body(improvement=improvement, items=tuple(table.items)), {pid: payload}


class MinedReplay(TestCase):
    @fake_work()
    def test_five_authors_settle_in_admitted_order_and_respect_slots(self):
        net, anchor = network(), funded(amount=50000000)
        producer = net.keys["producer"]
        keys = [producer] + [TestKey(bytes([i]) * 32, bytes([i + 1]) * 32) for i in range(71, 79, 2)]
        anchor = replace(anchor, controller=replace(anchor.controller, capacity=Capacity(6, 0, 0, 1)))
        miner = TestKey(b"m"*32, b"k"*32)
        setup = Tx(anchor.net, Participant(producer.account), (MiningGrantAction(miner.public, 10000000),),
                   400000, 0, 2)
        edits, commits = {}, []
        base = fixture(0)
        for i, key in enumerate(keys):
            axis = (i, i + 1)
            edit = replace(base, version=V2, operations=tuple(
                replace(op, dst=replace(op.dst, axes=(axis,) * len(op.dst.axes)))
                for op in base.operations))
            commit = commitment(anchor, key, edit, initial=i != 0)
            if i == len(keys) - 1:
                commit = restamp(replace(commit, payer=producer.account))
                commit = replace(commit, auth=authority(key, commit.net, "commit-sign", commit.core, initial=True),
                                 sponsor=authority(producer, commit.net, "commit-pay", commit.core, initial=False))
            edits[commit.id] = (key, edit)
            commits.append(commit.encode())
        p = replay(net, anchor, Body(tuple(sorted(commits)), (setup.signed(producer),)).encode(),
                   producer=producer).child
        p = advance(p, 18)
        terms = landing(p)
        view, draw, (_, ends, _) = context(p, terms.trial)
        ordered = sorted(p.registrations, key=lambda entry: admission.priority(entry, draw.seed))
        self.assertEqual(len(ordered), 5)
        model, pairs, accepted, payloads = p.model, [], [], {}
        for index, entry in enumerate(ordered, 1):
            commit = entry.commit
            key, edit = edits[commit.id]
            payload = edit.payload()
            pid = H("edit-payload", payload)
            draft = admission.Reveal(commit.net, commit.anchor, commit.start, commit.trial, commit.id,
                                     commit.author, draw.id, bytes(32), pid, len(payload), 0, b"")
            auth = authority(key, commit.net, "reveal-sign", draft.core, initial=key != producer)
            after, _ = edit.apply(model, anchor.height, commit.declared.raw, anchor=anchor.model.profile)
            accepted.append(Accepted(replace(draft, auth=auth).encode(), 6000, 0, 6000, after.id))
            pairs.append(Comparison(index, draw, model, after))
            payloads[pid] = payload
            model = after
        # Use real row framing and prefixes, and inject the measured statistics
        # so this fixture isolates admission and the monetary rule.
        columns = [evaluate(draw, pair.before)[0] for pair in pairs] + [evaluate(draw, model)[0]]
        table = ItemTable.build(pairs, zip(columns, columns[1:]))
        t = terms.trial
        improvement = Improvement(terms.anchor, t.a, t.j, t.s, p.ids[t.s], draw.seed, view.id, draw.id,
                                  ends, root(entry.commit.id for entry in ordered), tuple(accepted))
        wire = Body(improvement=improvement, items=tuple(table.items)).encode()
        four_slots = replace(p, controller=replace(p.controller, capacity=Capacity(2, 0, 0, 1)))
        self.assertEqual(prices(four_slots).slots, 4)
        with self.assertRaisesRegex(ValueError, "length"):
            replay(net, four_slots, wire, payloads, producer=producer, mining_key=miner, grant_id=setup.id)
        with patch.object(ItemTable, "statistics", return_value=[
                {"guards_pass": True, "D": 6000, "threshold": 4295}] * 5):
            result = replay(net, p, wire, payloads, producer=producer, mining_key=miner, grant_id=setup.id)
            child = result.child
            checked = replay(net, p, wire, payloads, header=child.header.encode(), all_items=True).child
        self.assertEqual(checked.state, child.state)
        self.assertEqual(result.payout["pay"], [67516, 67516, 67515, 67515, 67515])
        for entry, pay in zip(ordered, result.payout["pay"], strict=True):
            owner = entry.commit.author
            self.assertEqual(child.book.values[17, u64(119) + owner],
                             V1 + u128(pay + (148225 if owner == producer.account else 0)))
        self.assertEqual(child.supply, p.supply + 485802)

    @fake_work()
    def test_scored_keyless_replay_checks_liability_after_final_tips(self):
        net, parent = network(), advance(network().parent, 1)
        sender = TestKey(b"\x01" * 32, b"\x02" * 32)
        recipient = TestKey(b"\x05" * 32, b"\x06" * 32)
        producer = net.keys["producer"].account
        book = net.parent.book.copy()
        supply = 3 << 126
        book.accounts = {sender.account: Account(supply, sender.rule),
                         recipient.account: Account(0, recipient.rule)}
        wire = state(None, net.upgrade, parent.minimum, book, supply, tail=True)
        parent = replace(parent, book=book, state=wire)
        transition = Transition(Z, Z, 0, parent.rules, parent.model.id, parent.minimum)
        activation = Activation(transition, parent.model, stage=(1, 1, 1))
        pair, = activation.comparisons(parent, parent.net)
        column = evaluate(pair.draw, parent.model)[0]
        table = ItemTable.build((pair,), ((column, column),))
        migration = Body(transition=H("transition", transition.encode()), items=tuple(table.items))
        last_tip = (2**128 - 1) // 2 - 100000
        for tip in (last_tip, last_tip + 1, 2**127):
            with self.subTest(tip=tip):
                tx = Tx(parent.net, Participant(sender.account), ((recipient.account, 100),), 400000, tip, 2)
                txs = (tx.signed(sender),)
                if tip == last_tip:
                    result = _replay(net, parent, replace(migration, transactions=txs).encode(),
                                     producer=producer, fixture_activation=activation)
                    self.assertEqual(result.child.delivery_mode, "full")
                else:
                    with self.assertRaisesRegex(ValueError, "score bond overflow"):
                        _replay(net, parent, replace(migration, transactions=txs).encode(),
                                producer=producer, fixture_activation=activation)
                    result = replay(net, parent, Body(transactions=txs).encode(), producer=producer)
                    self.assertEqual(result.child.delivery_mode, "rowless")
                self.assertEqual(result.burned, 346128)
                self.assertEqual(result.child.header.bond, 0)
                self.assertEqual(result.child.supply, supply - 246128)
                self.assertEqual(result.child.book.values[17, u64(102) + producer], V1 + u128(100000 + tip))
        self.assertEqual(parent.book.total, supply)

    @fake_work()
    def test_initial_training_rule_must_fit_filled_witnesses(self):
        net = network()
        p = net.parent
        a, b, producer = (net.keys[name] for name in ("author-a", "author-b", "producer"))
        row = commitment(p, a, replace(fixture(0), version=V2))
        caps = replace(admission_rules(p.book), authority_bytes=8192)
        for sponsor in (None, producer):
            with self.subTest(sponsored=sponsor is not None):
                candidate = threshold_commit(row, [a, b], 1, sponsored_author=sponsor)
                self.assertEqual(len(candidate.sponsor or candidate.auth), 7358)
                wire = Body((candidate.encode(),)).encode()
                self.assertEqual(len(replay(net, p, wire, producer=producer).child.registrations), 1)
                with patch("reference.py.nacre_ref.replay.admission_rules", return_value=caps):
                    child = replay(net, p, wire, producer=producer).child
                self.assertEqual(len(child.registrations), 0)

    def test_oversized_unrelated_payload_copy_is_pending(self):
        raw = b"payload"
        opening = SimpleNamespace(payload=H("edit-payload", raw), length=len(raw))
        copies = (b"unrelated" * 2, (b"unrelated", b"copy"), (bytes((1 << 20) + 1),))
        for i, copy in enumerate(copies):
            with self.subTest(copy=i), self.assertRaises(Pending):
                payload_parts({opening.payload: copy}, opening, len(raw))
        self.assertEqual(payload_parts({opening.payload: raw}, opening, len(raw))[1].length, len(raw))
        opening.length -= 1
        with self.assertRaisesRegex(ValueError, "opening length"):
            payload_parts({opening.payload: raw}, opening, len(raw))

    @fake_work()
    def test_registration_authority_framing(self):
        net = network()
        p = net.parent
        a, producer = net.keys["author-a"], net.keys["producer"]
        row = commitment(p, a, replace(fixture(0), version=V2))
        good = replay(net, p, Body((row.encode(),)).encode(), producer=producer)
        self.assertEqual(len(good.child.registrations), 1)
        for bad in (replace(row, auth=b""), replace(row, auth=row.auth + b"\0"),
                    replace(row, sponsor=b"")):
            with self.subTest(author_bytes=len(bad.auth), sponsor=bad.sponsor), self.assertRaises(ValueError):
                replay(net, p, Body((bad.encode(),)).encode(), producer=producer)
        invalid_proof = replace(row, auth=row.auth[:-1] + bytes([row.auth[-1] ^ 1]))
        skipped = replay(net, p, Body((invalid_proof.encode(),)).encode(), producer=producer)
        self.assertEqual(skipped.child.registrations, ())

    @fake_work()
    def test_header_item_count_precedes_row_decoding(self):
        net = network()
        p = net.parent
        a, producer = net.keys["author-a"], net.keys["producer"]
        edit = replace(fixture(0), version=V2)
        row = commitment(p, a, edit)
        p = replay(net, p, Body((row.encode(),)).encode(), producer=producer).child
        p = advance(p, 17)
        body, payloads = opening(p, row, a, edit)
        wire = body.encode()
        child = replay(net, p, wire, payloads, producer=producer).child
        header = replace(child.header, item_count=3088).mine(ids=p.ids)
        with patch("reference.py.nacre_ref.verification.ItemResult.read",
                   side_effect=AssertionError("decoded a row")), self.assertRaisesRegex(ValueError, "item count"):
            replay(net, p, wire, payloads, header=header.encode())
        short = replace(child.header, package_bytes=child.header.package_bytes - 1).mine(ids=p.ids)
        with patch("reference.py.nacre_ref.verification.ItemResult.read",
                   side_effect=AssertionError("decoded a row")), self.assertRaisesRegex(ValueError, "availability length"):
            replay(net, p, wire, payloads, header=short.encode())

        (pid, raw), = payloads.items()
        parts = (raw[:1], raw[1:102], raw[102:])
        if not parts[-1]:
            parts = parts[:-1]
        checked = replay(net, p, wire, {pid: parts}, header=child.header.encode())
        self.assertEqual(checked.child.id, child.id)
        with self.assertRaisesRegex(Pending, "payload hash"):
            replay(net, p, wire, {pid: parts[::-1]}, header=child.header.encode())
        rows = body.items
        swapped = replace(body, items=(rows[1], rows[0], *rows[2:])).encode()
        with self.assertRaisesRegex(ValueError, "item order"):
            replay(net, p, swapped, {}, producer=producer)

    def test_landing_body_bound_applies_at_improvement_tag(self):
        from reference.py.nacre_ref.capacity import byte_limits

        one = Capacity()
        live, _ = byte_limits(Capacity(score=1), (0, 0))
        landing, _ = byte_limits(one, (0, 0))
        self.assertEqual((landing, live), (65 << 20, 66 << 20))
        prefix = Body().encode()[:5] + b"\1"
        wire = prefix + bytes(landing + 1 - len(prefix))
        with patch.object(Improvement, "read", side_effect=AssertionError("decoded improvement")):
            with self.assertRaisesRegex(ValueError, "body bytes"):
                Body.decode(wire, body_limit=live, landing_limit=landing)
        self.assertIsNone(Body.decode(Body().encode(), body_limit=live, landing_limit=0).improvement)

    @fake_work()
    def test_growth_landing_preflights_settled_transactions(self):
        net, p = network(), funded()
        a, b, producer = (net.keys[name] for name in ("author-a", "author-b", "producer"))
        edit = replace(fixture(0), version=V2, kind=0, change=Change(2, 0, 64))
        row = commitment(p, a, edit, initial=False)
        p = replay(net, p, Body((row.encode(),)).encode(), producer=producer).child
        p = advance(p, 18)
        body, payloads = opening(p, row, a, edit, initial=False)
        signed = Tx(p.net, Participant(b.account), ((a.account, 1),), 400000, 0, 19).signed(b)
        body = replace(body, transactions=(signed,))
        snapshots = []
        preflight = market.check_historical_service

        def observe(parent, snapshot, height, service, **options):
            snapshots.append((height, snapshot.accounts[b.account].lanes[0]))
            return preflight(parent, snapshot, height, service, **options)

        with patch.object(market, "check_historical_service", side_effect=observe):
            result = replay(net, p, body.encode(), payloads, producer=producer)
        self.assertEqual(snapshots, [(19, 1)])
        self.assertEqual(result.transactions["bills"][0]["status"], 0)

    @fake_work()
    def test_overlapping_registration_groups_and_live_turns(self):
        net = network()
        a, b, producer = (net.keys[name] for name in ("author-a", "author-b", "producer"))
        edit = replace(fixture(0), version=V2)
        p = advance(net.parent, 1)
        c1, competing = commitment(net.parent, a, edit), commitment(p, a, edit)
        c2 = commitment(p, b, edit)
        records = tuple(sorted(c.encode() for c in (c1, competing, c2)))
        child = replay(net, p, Body(records).encode(), producer=producer.account).child
        enrolled = {row.commit.id: row for row in child.registrations}
        accepted = min((c1, competing), key=lambda c: c.encode())
        self.assertEqual(set(enrolled), {accepted.id, c2.id})
        self.assertEqual(enrolled[c2.id].height, 2)
        self.assertEqual(p.registrations, ())

    @fake_work()
    def test_expected_parent_lands_and_fails_after_omission(self):
        net = network()
        zero = net.parent
        a, b, producer = (net.keys[name] for name in ("author-a", "author-b", "producer"))
        first, second = (replace(fixture(i), version=V2) for i in range(2))
        predicted = first.apply(zero.model, 0, first.declaration(0))[0].id
        c1 = commitment(zero, a, first)
        p = replay(net, zero, Body((c1.encode(),)).encode(), producer=producer.account).child
        c2 = commitment(p, b, second, expected=predicted)
        p = replay(net, p, Body((c2.encode(),)).encode(), producer=producer.account).child
        p = advance(p, 17)
        body, payloads = opening(p, c1, a, first)
        one = replay(net, p, body.encode(), payloads, producer=producer.account)
        self.assertEqual((one.child.model.id, one.child.delivery_mode, one.checked), (predicted, "full", 1544))
        self.assertIsNone(one.child.header.score_auth)
        self.assertEqual(replay(net, p, body.encode(), payloads, header=one.child.header.encode()).child.id, one.child.id)
        body, payloads = opening(one.child, c2, b, second)
        two = replay(net, one.child, body.encode(), payloads, producer=producer.account).child
        self.assertEqual(two.improvements, 2)
        omitted = advance(p, 18)
        with self.assertRaisesRegex(ValueError, "parent-result"):
            replay(net, omitted, body.encode(), payloads, producer=producer.account)
        self.assertEqual(advance(omitted, 19).registrations, ())

    @fake_work()
    def test_first_use_grant_and_backed_block_return(self):
        net = network()
        p = funded(amount=50_000_000, initial=True)
        a, producer = net.keys["author-a"], net.keys["producer"]
        signer = TestKey(b"m"*32, b"k"*32)
        action = MiningGrantAction(signer.public, 10_000_000)
        t = Tx(p.net, Participant(producer.account, initial=producer.rule), (action,), 400000, 0, 2)
        first = replay(net, p, Body(transactions=(t.signed(producer),)).encode(), producer=producer.account)
        self.assertEqual(first.transactions["bills"][0]["status"], 2)
        self.assertIsNone(first.child.book.mining_grant(producer.account))
        self.assertEqual(first.child.book.accounts[producer.account].auth, producer.rule)
        self.assertEqual(first.child.book.accounts[producer.account].lanes[0], 1)
        p = first.child
        t = Tx(p.net, Participant(producer.account, nonce=1), (action,), 372320, 0, 3)
        p = replay(net, p, Body(transactions=(t.signed(producer),)).encode(), producer=producer.account).child
        self.assertEqual(p.book.mining_grant(producer.account).id, t.id)
        edit = replace(fixture(0), version=V2)
        c = commitment(p, a, edit)
        p = replay(net, p, Body((c.encode(),)).encode(), producer=producer.account).child
        p = advance(p, 20)
        body, payloads = opening(p, c, a, edit)
        result = replay(net, p, body.encode(), payloads, producer=producer.account,
                        mining_key=signer, grant_id=t.id)
        child = result.child
        self.assertEqual(child.delivery_mode, "backed")
        self.assertEqual(len(child.header.encode()), 3997)
        bond = grants.required_bond(result.gross, 0)
        self.assertEqual(child.book.mining_grant(producer.account).locked, bond)
        self.assertEqual(child.book.mining_events(producer.account)[0].due, child.height+25)
        self.assertEqual(p.book.mining_grant(producer.account).locked, 0)
        checked = replay(net, p, body.encode(), payloads, header=child.header.encode(), all_items=True).child
        self.assertEqual(checked.id, child.id)
        keyless = replay(net, p, body.encode(), payloads, producer=producer.account).child
        self.assertEqual((keyless.delivery_mode, keyless.delivery), ("full", child.delivery))
        self.assertEqual(keyless.book.mining_grant(producer.account).locked, 0)
        returned = advance(child, child.height+25)
        self.assertEqual(returned.book.mining_grant(producer.account).free, 10_000_000)
        self.assertEqual(returned.book.mining_events(producer.account), ())
        close = Tx(returned.net, Participant(producer.account, nonce=2), (MiningClose(t.id),),
                   340816, 0, returned.height+1)
        closed = replay(net, returned, Body(transactions=(close.signed(producer),)).encode(),
                        producer=producer.account)
        self.assertEqual(closed.transactions["bills"][0]["units"], 340816)
        self.assertIsNone(closed.child.book.mining_grant(producer.account))
        self.assertEqual(returned.book.mining_grant(producer.account).free, 10_000_000)

    @fake_work()
    def test_padding_uses_resources_without_earning_delivery(self):
        net = network()
        a = net.keys["author-a"]
        producer = net.keys["producer"].account
        base = replace(fixture(0), version=V2)
        tensor = net.parent.model.profile.ordinals["mtp.enorm.weight"]
        padding = Op(0, Region(tensor, ((0, 4),)), (0x3f800000, 0, 0, 0))
        observations = []
        for edit in (base, replace(base, operations=base.operations + (padding,))):
            c = commitment(net.parent, a, edit)
            p = replay(net, net.parent, Body((c.encode(),)).encode(), producer=producer).child
            p = advance(p, 17)
            body, payloads = opening(p, c, a, edit)
            observations.append(replay(net, p, body.encode(), payloads, producer=producer))
        plain, padded = observations
        self.assertGreater(padded.work, plain.work)
        self.assertGreater(padded.charged, plain.charged)
        self.assertNotEqual(padded.child.model.id, plain.child.model.id)
        self.assertEqual(padded.child.delivery, plain.child.delivery)
        self.assertEqual((plain.child.delivery.data, plain.child.delivery.positions), (12, 3))

    @fake_work()
    def test_delivery_window_double_hold_decay_and_rollback(self):
        net = network()
        # Short windows and one registration point per productive author make the
        # three transitions observable under tiny-network edit sizes.
        rules = CapacityRules(window=24, up=2, down=1, registrations=1)
        zero = replace(net.parent, controller=Controller(rules=rules))
        producer = net.keys["producer"].account
        a, b = net.keys["author-a"], net.keys["author-b"]
        edits = tuple(replace(fixture(i), version=V2) for i in range(2))
        third = replace(edits[0], operations=tuple(
            replace(op, dst=replace(op.dst, axes=((2, 3),)*len(op.dst.axes))) for op in edits[0].operations))

        def deterministic_item(draw, pos, scorer):
            if draw.jobs[pos][0] < 7:
                # All loss strata improve by a fixed positive amount per filled
                # head coefficient. Keep guard jobs on the ordinary tiny scorer.
                value = (10**10 - (1 << 24) * sum(word != 0 for row in scorer.head.values()
                                                    for word in row), [])
                return value, [], None
            return score_item(draw, pos, scorer)

        def land(p, c, key, edit):
            _, draw, _ = context(p, landing(p).trial)
            anchor = p.ancestor(c.start - 1)
            child, _ = edit.apply(p.model, anchor.height, c.declared.raw, anchor=anchor.model.profile)
            rows = []
            for model in (p.model, child):
                with patch("reference.py.nacre_ref.exam.score_item", side_effect=deterministic_item):
                    rows.append(evaluate(draw, model)[0])
            body, payloads = opening(p, c, key, edit, columns=rows)
            return replay(net, p, body.encode(), payloads, producer=producer)

        with patch("reference.py.nacre_ref.verification.score_item", side_effect=deterministic_item):
            c1 = commitment(zero, a, edits[0])
            p = replay(net, zero, Body((c1.encode(),)).encode(), producer=producer).child
            c2 = commitment(p, b, edits[1])
            p = replay(net, p, Body((c2.encode(),)).encode(), producer=producer).child
            p17 = advance(p, 17)
            one = land(p17, c1, a, edits[0]).child
            two = land(one, c2, b, edits[1]).child
            self.assertEqual(two.controller.pending[-1].points[-1], POINT)
            self.assertEqual(advance(one, 48).controller.capacity.registrations, 0)
            p30 = advance(two, 30)
            c3 = commitment(p30, a, third)
            p31 = replay(net, p30, Body((c3.encode(),)).encode(), producer=producer).child
            p47 = advance(p31, 47)
            accepted = land(p47, c3, a, third)
            p48 = accepted.child
            self.assertEqual(p48.controller.capacity.registrations, 1)
            self.assertEqual(p47.controller.capacity.registrations, 0)
            self.assertEqual(advance(p48, 72).controller.capacity.registrations, 1)
            self.assertEqual(advance(p48, 96).controller.capacity.registrations, 0)
            omitted = replay(net, p47, Body().encode(), producer=producer)
            self.assertEqual(advance(omitted.child, 72).controller.capacity.registrations, 0)
            index = BranchIndex(p47)
            index.add(accepted)
            self.assertIs(index.select(), p48)
            index.add(omitted)
            longer = replay(net, omitted.child, Body().encode(), producer=producer)
            index.add(longer)
            self.assertIs(index.select(), longer.child)
            self.assertEqual(index.tip.controller.pending[-2].points[-1], 0)
