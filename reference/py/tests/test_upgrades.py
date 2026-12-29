"""Upgrade regressions through the checked block path."""
from dataclasses import replace
from unittest import TestCase

from reference.py.nacre_ref import parameters, upgrade
from reference.py.nacre_ref.consensus import Body, Transition
from reference.py.nacre_ref.fees import base_fee
from reference.py.nacre_ref.nbe import H, Z
from reference.py.nacre_ref.replay import Activation, BranchIndex, replay
from reference.py.tests.checkpoints import advance, fake_work, network


def checkpoint_at(p, height, book):
    """Skip idle history before the real vote and reorganisation suffixes."""
    gap = height - p.height
    controller = replace(p.controller, height=height, origin=height, pending=())
    return replace(p, book=book, ids=p.ids+(p.id,)*gap, times=p.times+(p.times[-1],)*gap,
                   work=p.work+(8,)*gap, reset=height, last_transition=height, controller=controller)


def proposal_closing_vector(winning):
    from reference.py.nacre_ref.ledger import Account, Ledger
    from reference.py.nacre_ref.nbe import V1, option, seq, string, u8, u32, u64

    owner = bytes([3]) * 32
    spec, base, successor = (bytes([i]) * 32 for i in (1, 2, 3))
    book = Ledger({owner: Account(50_000_000_000)})
    rows = {}
    for bit, (title, timeout) in enumerate((
        ("paid timeout", 10081), ("winner", 12097), ("paid loser", 12097), ("unpaid loser", 12097)
    )):
        proposal = (V1 + u8(0) + string(title) + spec + base + successor + option(None)
                    + seq((spec, successor)) + u8(bit) + u64(8065) + u64(timeout) + u32(1))
        upgrade.install(book, owner, 3000, base, proposal)
        rows[bit] = book.proposals[bit].id
    for bit in (0, 2):
        pid = rows[bit]
        book.proposals[bit] = replace(book.proposals[bit], refunded=True)
        book.values[15, pid] = book.values[15, pid][:-16] + bytes(16)
        book.credit(owner, upgrade.PRINCIPAL)
    upgrade.start(book, 8065)

    def state():
        account = book.accounts[owner]
        return book.committed_root().hex(), account.balance, account.locked

    before = state()
    book.post(10080, Z)
    book.award_block(10080, owner, 0, 0, ())
    upgrade.finish(book, 10080, [(2, 1)] if winning else [], 2)
    closed = state()
    upgrade.due(book, 10081)
    return before, closed, state()


class UpgradeReplay(TestCase):
    def test_proposal_closing_reference_roots(self):
        from pathlib import Path

        vector = Path(__file__).with_name("fixtures") / "upgrade-closing.txt"
        expected = [(digest, int(balance), int(locked))
                    for digest, balance, locked in (line.split() for line in vector.read_text().splitlines())]
        self.assertEqual(list(proposal_closing_vector(False)), expected[:3])
        self.assertEqual(list(proposal_closing_vector(True)), [expected[0], *expected[3:]])

    @fake_work()
    def test_unscheduled_transition_cannot_cancel_registration(self):
        from reference.py.nacre_ref.edits import fixture
        from reference.py.nacre_ref.nbe import V2
        from reference.py.tests.test_mined_replay import commitment

        net = network()
        p = net.parent
        producer = net.keys["producer"]
        row = commitment(p, net.keys["author-a"], replace(fixture(0), version=V2))
        p = replay(net, p, Body((row.encode(),)).encode(), producer=producer).child
        self.assertEqual(len(p.registrations), 1)
        transition = Transition(Z, None, 1, p.rules, p.model.id, p.minimum)
        body = Body(transition=H("transition", transition.encode())).encode()
        with self.assertRaisesRegex(TypeError, "activation"):
            replay(net, p, body, producer=producer, activation=Activation(transition))
        with self.assertRaisesRegex(ValueError, "scheduled activation"):
            replay(net, p, body, producer=producer)
        from reference.py.nacre_ref.replay import _replay as fixture_replay

        fabricated = fixture_replay(net, p, body, producer=producer, fixture_activation=Activation(transition))
        index = BranchIndex(p)
        with self.assertRaisesRegex(TypeError, "activation"):
            index.stage(net, p, body, header=fabricated.child.header.encode(), activation=Activation(transition))
        with self.assertRaisesRegex(ValueError, "scheduled activation"):
            index.stage(net, p, body, header=fabricated.child.header.encode())
        self.assertEqual(len(p.registrations), 1)

    @fake_work()
    def test_unscheduled_activation_is_rejected(self):
        net = network()
        p = net.parent
        transition = Transition(Z, Z, 0, b"X"*32, p.model.id, p.minimum)
        body = Body(transition=H("transition", transition.encode()))
        with self.assertRaises((ValueError, TypeError)):
            replay(net, p, body.encode(), producer=net.keys["producer"], activation=Activation(transition))
        with self.assertRaises(ValueError):
            replay(net, p, body.encode(), producer=net.keys["producer"])

    @fake_work()
    def test_pin_advances_in_order_using_the_finality_setting(self):
        net = network()
        first = advance(net.parent, 1)
        settings = dict(first.book.settings)
        value, lo, hi, unit = settings[6, "Finality"]
        self.assertEqual((value, lo, hi), (24, 24, 24))
        settings[6, "Finality"] = (8, lo, hi, unit)
        with self.assertRaises(ValueError):
            parameters.validate(settings)
        index = BranchIndex(first)
        p = first
        for height in range(2, 28):
            result = replay(net, p, Body().encode(), producer=net.keys["producer"])
            index.add(result)
            p = index.select()
            self.assertEqual(index.pin[0], max(1, height - 24))

    def test_conflicting_length_on_active_cache_hit(self):
        # Even a new traversal must check the length of an active dependency.
        with self.assertRaisesRegex(ValueError, "ambiguous length"):
            upgrade.Stage().visit([(16, Z, 5, 1)], {}, {(16, Z): 4})

    def test_production_manifest_uses_predecessor_grammar(self):
        from reference.py.nacre_ref.consensus import Pending
        from reference.py.nacre_ref.model import Model, PRODUCTION, TINY
        from reference.py.nacre_ref.nbe import V1, root, u64
        from reference.py.nacre_ref.staging import _candidate, _candidate_inventory, _edges

        raw = Model(PRODUCTION).manifest
        profile, lengths = Model.inventory(raw)
        self.assertEqual((raw[:2], profile.tag), (b"\x02\0", 0))
        self.assertEqual(list(_edges(17, raw)), [(16, digest) for digest in lengths])
        manifest = H("manifest", raw)
        upgrade.Stage().visit([(17, manifest, len(raw), 2)], {})
        with self.assertRaisesRegex(ValueError, "version"):
            list(_edges(17, b"\3\0" + raw[2:]))

        artifact = V1 + Z + manifest + Z + Z + root(()) + u64(len(raw)) + u64(1) + b"\0"
        objects = {(45, Z): artifact, (17, manifest): raw}
        with self.assertRaisesRegex(ValueError, "comparison profile"):
            _candidate_inventory(objects, Z, Z, manifest, TINY)
        inventory = _candidate_inventory(objects, Z, Z, manifest, PRODUCTION)
        with self.assertRaisesRegex(Pending, "unsupported|supported comparison scorer"):
            _candidate(objects, inventory)
        objects[45, Z] = artifact[:-1] + b"\1"
        with self.assertRaises(ValueError):
            _candidate_inventory(objects, Z, Z, manifest, PRODUCTION)

    def test_packed_migration_footprint_matches_rust(self):
        from reference.py.nacre_ref.model import Model, PRODUCTION
        from reference.py.nacre_ref.staging import changes

        before = Model(PRODUCTION.grow(5, 3, 192))
        after = Model(PRODUCTION.grow(6, 3, 192))
        owner = "layers.3.self_attn.kv_b_proj.weight"
        self.assertEqual(before.profile.layout[before.profile.ordinals[owner]],
                         after.profile.layout[after.profile.ordinals[owner]])
        self.assertNotEqual(before.profile.packed_axis(owner), after.profile.packed_axis(owner))
        self.assertEqual(changes(before, after), (13, 5_242_880))

    @fake_work()
    def test_signed_proposal_at_3000_and_checked_activation_at_10081(self):
        from pathlib import Path
        import sys
        from unittest.mock import patch
        from reference.py.nacre_ref.consensus import Pending
        from reference.py.nacre_ref.crypto import TestKey
        from reference.py.nacre_ref.exam import evaluate
        from reference.py.nacre_ref.ledger import state_key
        from reference.py.nacre_ref.model import Model, PINS
        from reference.py.nacre_ref.nbe import V1, option, root, seq, string, u8, u32, u64
        from reference.py.nacre_ref.proofs import ancestry
        from reference.py.nacre_ref.replay import checked_activation
        from reference.py.nacre_ref.transactions import MiningGrantAction, Participant, Tx
        from reference.py.nacre_ref.trials import V6
        from reference.py.nacre_ref.verification import ItemTable
        from reference.py.nacre_ref.staging import changes
        from reference.py.tests.checkpoints import funded

        net = network()
        author = net.keys["author-a"]
        producer = net.keys["producer"]
        directory = Path(sys.prefix).parent / ".local" / "inputs" / "tokenizer"
        if not directory.is_dir():
            self.skipTest("local pinned tokenizer absent")

        p = funded(amount=50_000_000_000)
        mining = TestKey(b"A" * 32, b"M" * 32)
        setup = Tx(p.net, Participant(producer.account), (MiningGrantAction(mining.public, 100_000_000),),
                   400000, 0, p.height + 1)
        p = replay(net, p, Body(transactions=(setup.signed(producer),)).encode(), producer=producer).child
        book = p.book.copy()
        for due_height in sorted({h for h, _ in book.due}):
            book.begin(due_height, None)
        p = checkpoint_at(p, 2999, book)
        settings = dict(book.settings)
        settings[6, "Retain"] = (120, *settings[6, "Retain"][1:])
        settings[7, "Maturity"] = (110, *settings[7, "Maturity"][1:])
        table = V1 + seq(parameters.encoded_rows(settings))
        table_id = H("parameters", table)
        definition = next(bytes.fromhex(r["nbe"]) for r in net.trace["objects"] if r["type"] == "RuleSet")
        spec = H("upgrade-spec", b"migration review")
        definition = V1+p.rules+spec+definition[66:98]+table_id+definition[130:]
        successor = H("rules", definition)
        roots = {successor, *(definition[i:i+32] for i in range(34, 290, 32))}
        transform = H("migration-transform", b"mapping zero")
        def expanded(first):
            profile = p.model.profile
            mtp = profile.configs[-1]
            config = replace(mtp, slots=mtp.slots+tuple((i, False) for i in range(first, first+6000)))
            return Model(replace(profile, blocks=(*profile.configs[:-1], config)))

        model = expanded(100)
        manifest = model.manifest
        parts = (len(manifest)+1048575)//1048576
        artifact = V1+p.rules+model.id+transform+p.rules+root([])+u64(len(manifest))+u64(parts)+u8(0)
        artifact_id = H("migration", artifact)
        staged = {(32, table_id): table, (41, successor): definition, (43, spec): b"migration review",
                  (45, artifact_id): artifact, (46, transform): b"mapping zero", (17, model.id): manifest}
        for (_, digest), name in zip(PINS, ("tokenizer.json", "tokenizer_config.json", "chat_template.jinja"), strict=True):
            staged[35, bytes.fromhex(digest)] = (directory/name).read_bytes()

        def action(mid, extra=()):
            return upgrade.Propose(V1+u8(2)+string("migration")+spec+p.rules+successor+option(mid)
                                   +seq(sorted(roots | {mid, *extra}))+u8(0)+u64(6049)+u64(8065)+u32(1))

        def post(parent, proposal, objects):
            tx = Tx(parent.net, Participant(author.account, nonce=parent.book.accounts[author.account].lanes[0]),
                    (proposal,), 8_000_000, 0, parent.height+1)
            return replay(net, parent, Body(transactions=(tx.signed(author),)).encode(),
                          producer=producer, staged=objects)

        with self.assertRaises(Pending):
            post(p, action(artifact_id), {key: raw for key, raw in staged.items() if key != (46, transform)})
        bad_length = artifact[:-17]+u64(len(manifest)+1)+u64(1)+u8(0)
        bad_id = H("migration", bad_length)
        self.assertEqual(post(p, action(bad_id), staged | {(45, bad_id): bad_length})
                         .transactions["bills"][0]["status"], 1)
        self.assertEqual(post(p, action(artifact_id, (Z,)), staged).transactions["bills"][0]["status"], 1)
        posted = post(p, action(artifact_id), staged)
        self.assertEqual(posted.transactions["bills"][0]["status"], 0)
        posted = posted.child
        row = posted.book.proposals[0]
        self.assertIn((15, row.id), posted.book.values)
        self.assertEqual(post(posted, action(artifact_id), staged).transactions["bills"][0]["status"], 1)
        self.assertEqual(int.from_bytes(posted.book.values[15, row.id][-16:], "little"), upgrade.PRINCIPAL)
        def locked_parent(posted):
            book = posted.book.copy()
            for due_height in sorted({h for h, _ in book.due}):
                book.begin(due_height, None)
            upgrade.start(book, 6049)
            upgrade.finish(book, 8064, [(1, 90000), (0, 10000)], 1)
            self.assertEqual(book.proposals[0].lock, 8065)
            self.assertEqual(book.proposals[0].activation, 10081)
            self.assertEqual(upgrade.due(book, 8065), 0)
            return checkpoint_at(posted, 10080, book)

        unsupported = dict(settings)
        key = 8, "ScoreDeposit"
        unsupported[key] = (unsupported[key][0]+1, *unsupported[key][1:])
        wire = V1+seq(parameters.encoded_rows(unsupported))
        uid = H("parameters", wire)
        unsupported_rules = definition[:98]+uid+definition[130:]
        unsupported_id = H("rules", unsupported_rules)
        unsupported_roots = {unsupported_id, *(unsupported_rules[i:i+32] for i in range(34, 290, 32))}
        other = upgrade.Propose(V1+u8(0)+string("unsupported")+spec+p.rules+unsupported_id+option(None)
                                 +seq(sorted(unsupported_roots))+u8(0)+u64(6049)+u64(8065)+u32(1))
        unsupported_post = post(p, other, staged | {(32, uid): wire, (41, unsupported_id): unsupported_rules})
        self.assertEqual(unsupported_post.transactions["bills"][0]["status"], 0)
        unsupported_parent = locked_parent(unsupported_post.child)
        warning = BranchIndex(unsupported_parent).upgrade_status()
        self.assertEqual(warning["unsupported_parameters"], (key,))
        self.assertEqual(warning["activation"], 10081)
        self.assertTrue(warning["missing_rules"])
        with self.assertRaisesRegex(Pending, "unsupported successor"):
            replay(net, unsupported_parent, Body().encode(), producer=producer)

        p = locked_parent(posted)

        failure = Transition(row.id, artifact_id, 1, p.rules, p.model.id, p.minimum)
        failed_body = Body(transition=H("transition", failure.encode())).encode()
        missing = p.book.copy()
        verified = missing.staged[row.id]
        missing.staged[row.id] = replace(verified, data={k: v for k, v in verified.data.items()
                                                         if k != (46, transform)})
        with self.assertRaises(Pending):
            replay(net, replace(p, book=missing), failed_body, producer=producer)
        corrupt = p.book.copy()
        corrupt.staged[row.id] = replace(verified, data=dict(verified.data) | {(46, transform): b"!" * 12})
        with self.assertRaises(Pending):
            checked_activation(net, replace(p, book=corrupt), None)
        recovered = checked_activation(net, replace(p, book=corrupt), staged)
        self.assertEqual(recovered.checked.data[46, transform], b"mapping zero")
        self.assertEqual(corrupt.staged[row.id].data[46, transform], b"!" * 12)
        no_cache = p.book.copy()
        no_cache.staged.clear()
        self.assertEqual(checked_activation(net, replace(p, book=no_cache), staged).checked.candidate.id, model.id)
        with patch("reference.py.nacre_ref.staging.changes", return_value=(32768, 0)):
            failed = replay(net, p, failed_body, producer=producer)
            self.assertEqual(failed.work, 0)
            self.assertEqual(failed.child.rules, p.rules)
            self.assertEqual(failed.child.book.upgrade_receipts[row.id][-1], 1)
        with self.assertRaises(ValueError):
            replay(net, p, failed_body, producer=producer)

        prepared = checked_activation(net, p, None)
        pair, = prepared.comparisons(p, p.net)
        columns = tuple(evaluate(pair.draw, endpoint)[0] for endpoint in (p.model, model))
        items = ItemTable.build([pair], [columns]).items
        success = Transition(row.id, artifact_id, 0, successor, model.id, p.minimum)
        candidate = expanded(6100)
        self.assertLess(changes(p.model, candidate)[0], 32768)
        self.assertGreater(changes(model, candidate)[0], 32768)
        next_spec = b"reuse the bit during installation"
        next_spec_id = H("upgrade-spec", next_spec)
        next_rules = V1+successor+next_spec_id+definition[66:]
        next_rules_id = H("rules", next_rules)
        candidate_manifest = candidate.manifest
        next_parts = (len(candidate_manifest)+1048575)//1048576
        next_artifact = (V1+successor+candidate.id+transform+successor+root(())
                         +u64(len(candidate_manifest))+u64(next_parts)+u8(0))
        next_artifact_id = H("migration", next_artifact)
        next_roots = {next_rules_id, next_artifact_id, *(next_rules[i:i+32] for i in range(34, 290, 32))}
        reuse_now = upgrade.Propose(V1+u8(2)+string("")+next_spec_id+successor+next_rules_id+option(next_artifact_id)
                                    +seq(sorted(next_roots))+u8(0)+u64(12097)+u64(14113)+u32(1))
        nonce = p.book.accounts[author.account].lanes[0]
        tx = Tx(p.net, Participant(author.account, nonce=nonce), (reuse_now,), 8_000_000, 0, 10081)
        more_objects = {(41, next_rules_id): next_rules, (43, next_spec_id): next_spec,
                        (45, next_artifact_id): next_artifact, (17, candidate.id): candidate_manifest}
        body = Body(transactions=(tx.signed(author),), transition=H("transition", success.encode()),
                    items=tuple(items)).encode()
        result = replay(net, p, body, producer=producer, mining_key=mining, grant_id=setup.id, staged=staged | more_objects)
        self.assertEqual(result.transactions["bills"][0]["status"], 1)
        active = result.child
        self.assertEqual(active.header.parameters, table_id)
        self.assertEqual(active.retain, 120)
        self.assertEqual(active.book.parameter(7, "Maturity"), 110)
        self.assertGreater(active.header.bond, 0)
        self.assertEqual(active.reset, active.height)
        self.assertFalse(active.book.proposals)
        descendant = replay(net, active, Body().encode(), producer=producer).child
        page = V6 + p.id + seq([active.header.encode(), descendant.header.encode()])
        with self.assertRaisesRegex(Pending, "ancestry rules"):
            ancestry(page, p, descendant.id)
        self.assertEqual(ancestry(page, p, descendant.id, checked=active), [active.id, descendant.id])
        self.assertEqual(replay(net, p, body, header=active.header.encode(), staged=staged | more_objects).child.id,
                         active.id)
        unlock = active.height + 25
        self.assertIn((unlock, producer.account), active.book.mining_due)
        award = active.height + 110
        self.assertIn((award, state_key(17, u64(award)+producer.account)), active.book.due)
        index = BranchIndex(p)
        index.add(result)
        tip = index.select()
        for h in range(active.height+1, unlock+1):
            result = replay(net, tip, Body().encode(), producer=producer)
            index.add(result)
            tip = index.select()
            self.assertEqual(index.pin[0], max(p.height, h-24))
        self.assertNotIn((unlock, producer.account), tip.book.mining_due)

        # Consuming the old row frees its voting bit for a new proposal.
        reuse_spec = H("upgrade-spec", b"second proposal")
        reuse_rules = V1+tip.rules+reuse_spec+definition[66:]
        reuse_id = H("rules", reuse_rules)
        reuse_roots = {reuse_id, *(reuse_rules[i:i+32] for i in range(34, 290, 32))}
        reuse = upgrade.Propose(V1+u8(0)+string("reuse bit")+reuse_spec+tip.rules+reuse_id+option(None)
                                +seq(sorted(reuse_roots))+u8(0)+u64(14113)+u64(16129)+u32(1))
        reused = post(tip, reuse, {(43, reuse_spec): b"second proposal", (41, reuse_id): reuse_rules})
        self.assertEqual(reused.transactions["bills"][0]["status"], 0)
        self.assertNotEqual(reused.child.book.proposals[0].id, row.id)
        self.assertEqual(reused.child.book.upgrade_receipts[row.id][-1], 0)

    @fake_work()
    def test_signed_windows_paid_timeout_and_supersession(self):
        from reference.py.nacre_ref.edits import Change, fixture
        from reference.py.nacre_ref.exam import evaluate
        from reference.py.nacre_ref.nbe import V1, V2, root, u8, u64
        from reference.py.nacre_ref.replay import checked_activation
        from reference.py.nacre_ref.transactions import Participant, Tx
        from reference.py.nacre_ref.verification import ItemTable
        from reference.py.tests.checkpoints import funded
        from reference.py.tests.test_mined_replay import commitment, opening
        from reference.py.tests.test_transaction_conformance import proposal, tokenizer_objects

        net = network()
        owner = net.keys["author-a"]
        p = funded(amount=100_000_000_000)
        zero = p.model
        staged = dict(tokenizer_objects())

        def jump(parent, height):
            book = parent.book.copy()
            for at in sorted({h for h, _ in book.due} | {h for h, _ in book.proposal_due}):
                if at <= height:
                    self.assertEqual(book.begin(at, None), 0)
            return checkpoint_at(parent, height, book)

        def posting(parent, bit, title, start, timeout, artifact=None):
            action, objects = proposal(parent, title=title, document=title.encode(), start=start,
                                       timeout=timeout, artifact=artifact)
            staged.update(objects)
            return replace(action, proposal=action.proposal[:-21] + u8(bit) + action.proposal[-20:])

        def tx(parent, actions, offset=0):
            nonce = parent.book.accounts[owner.account].lanes[0] + offset
            return Tx(parent.net, Participant(owner.account, nonce=nonce),
                      tuple(actions), 8_000_000, 0, parent.height + 1).signed(owner)

        transform = b"restore zero model"
        tid = H("migration-transform", transform)
        manifest = zero.manifest
        artifact = V1 + p.rules + zero.id + tid + p.rules + root(()) + u64(len(manifest)) + u64(1) + u8(0)
        mid = H("migration", artifact)
        staged.update({(45, mid): artifact, (46, tid): transform, (17, zero.id): manifest})
        p = jump(p, 1999)
        actions = [
            posting(p, 0, "paid timeout", 4033, 8065),
            posting(p, 1, "winner", 6049, 10081, mid),
            posting(p, 2, "paid supersession", 4033, 14113),
            posting(p, 3, "unpaid supersession", 6049, 14113),
        ]
        posted = replay(net, p, Body(transactions=(tx(p, actions),)).encode(), producer=owner, staged=staged)
        self.assertEqual(posted.transactions["bills"][0]["status"], 0)
        rows = posted.child.book.proposals.copy()
        deposits = {row.id: int.from_bytes(posted.child.book.values[15, row.id][50:66], "little")
                    for row in rows.values()}

        def reveal(parent, height, column, signals, extra=None, rejected_mask=None):
            anchor = jump(parent, height - 18)
            axis = (column, column + 1)
            base = fixture(0)
            changes = (Change(0, 1, 10), Change(0, 1, 11)) if extra else ()
            layout = anchor.model.profile
            for change in changes:
                layout = change.transform(layout)
            edit = replace(base, version=V2, operations=tuple(
                replace(op, dst=replace(op.dst, axes=(axis,) * len(op.dst.axes),
                                        tensor=layout.ordinals[anchor.model.profile.layout[op.dst.tensor].name]))
                for op in base.operations), changes=changes, kind=4 if changes else base.kind)
            commit = commitment(anchor, owner, edit, initial=False)
            registered = replay(net, anchor, Body((commit.encode(),)).encode(), producer=owner).child
            before = advance(registered, height - 1)
            if rejected_mask is not None:
                body, payload = opening(before, commit, owner, edit, initial=False, signals=rejected_mask)
                with self.assertRaisesRegex(ValueError, "signals"):
                    replay(net, before, body.encode(), payload, producer=owner)
            body, payload = opening(before, commit, owner, edit, initial=False, signals=signals)
            if extra is not None:
                self.assertGreater(body.improvement.edits[0].credit, 0)
                body = replace(body, transactions=(tx(before, (extra,)),))
            result = replay(net, before, body.encode(), payload, producer=owner, staged=staged)
            self.assertGreater(result.child.header.gain, 0)
            self.assertEqual(replay(net, before, body.encode(), payload, header=result.child.header.encode(),
                                    staged=staged).child.state, result.child.state)
            return before, result

        _, abstained = reveal(posted.child, 4033, 0, 0, rejected_mask=1)
        self.assertEqual((abstained.child.book.proposals[0].yes, abstained.child.book.proposals[0].total),
                         (0, abstained.child.header.gain))
        _, early = reveal(abstained.child, 6048, 1, 0b0101)
        self.assertEqual({bit for bit, row in early.child.book.proposals.items() if row.refunded}, {0, 2})
        paid = replay(net, early.child, Body().encode(), producer=owner).child
        self.assertEqual(paid.book.spendable(owner.account) - early.child.book.spendable(owner.account),
                         2 * upgrade.PRINCIPAL)
        p = jump(paid, 8063)
        timed = replay(net, p, Body().encode(), producer=owner).child
        timeout = rows[0].id
        self.assertEqual(timed.book.upgrade_receipts[timeout][-1], 1)
        self.assertNotIn((15, timeout), timed.book.values)
        self.assertEqual(timed.book.spendable(owner.account) - p.book.spendable(owner.account), deposits[timeout])

        later = posting(timed, 4, "defined in deciding block", 16129, 18145)
        later_id = H("proposal", later.proposal)
        before, decided = reveal(timed, 10080, 2, 0b0010, extra=later)
        self.assertEqual(decided.transactions["bills"][0]["status"], 0)
        p = decided.child
        winner = rows[1].id
        self.assertEqual(set(p.book.proposals), {1})
        self.assertEqual((p.book.proposals[1].lock, p.book.proposals[1].activation), (10081, 12097))
        for pid in (rows[2].id, rows[3].id, later_id):
            self.assertEqual(p.book.upgrade_receipts[pid][-1], 2)
        self.assertNotIn((15, rows[2].id), p.book.values)
        self.assertEqual(p.book.spendable(owner.account) - before.book.spendable(owner.account),
                         deposits[rows[2].id] - upgrade.PRINCIPAL
                         - int.from_bytes(p.book.values[15, later_id][50:66], "little")
                         - base_fee(before.base, decided.transactions["bills"][0]["units"]))
        paid = replay(net, p, Body().encode(), producer=owner).child
        self.assertEqual(paid.book.spendable(owner.account) - p.book.spendable(owner.account),
                         3 * upgrade.PRINCIPAL + deposits[rows[3].id]
                         + int.from_bytes(p.book.values[15, later_id][50:66], "little"))
        self.assertIn((15, winner), paid.book.values)
        self.assertNotIn((15, later_id), paid.book.values)

        p = jump(paid, 12096)
        prepared = checked_activation(net, p, staged)
        pair, = prepared.comparisons(p, p.net)
        table = ItemTable.build((pair,), (tuple(evaluate(pair.draw, model)[0] for model in (p.model, zero)),))
        self.assertLess(table.statistics()[0]["D"], 0)
        failed = Transition(winner, mid, 1, p.rules, p.model.id, p.minimum)
        reuse = posting(p, 4, "fresh ID on freed bit", 16129, 18145)
        body = Body(transactions=(tx(p, (later,)), tx(p, (reuse,), 1)),
                    transition=H("transition", failed.encode()), items=tuple(table.items))
        result = replay(net, p, body.encode(), producer=owner, staged=staged)
        self.assertEqual([bill["status"] for bill in result.transactions["bills"]], [1, 0])
        self.assertEqual(result.child.book.upgrade_receipts[winner][-1], 1)
        self.assertEqual(result.child.book.proposals[4].id, H("proposal", reuse.proposal))
        self.assertIn(later_id, result.child.book.seen)

    @fake_work()
    def test_locked_scored_migration_loss(self):
        self.locked_migration()

    @fake_work()
    def test_activation_reorganisation(self):
        self.locked_migration(reorganise=True)

    def locked_migration(self, *, reorganise=False):
        from reference.py.nacre_ref import rewards
        from reference.py.nacre_ref.capacity import Delivery
        from reference.py.nacre_ref.crypto import TestKey
        from reference.py.nacre_ref.edits import fixture
        from reference.py.nacre_ref.exam import evaluate
        from reference.py.nacre_ref.nbe import V1, V2, root, seq, u8, u64
        from reference.py.nacre_ref.replay import checked_activation, panel_cost
        from reference.py.nacre_ref.transactions import MiningGrantAction, Participant, Tx
        from reference.py.nacre_ref.verification import ItemTable
        from reference.py.tests.checkpoints import funded
        from reference.py.tests.test_mined_replay import commitment, opening
        from reference.py.tests.test_transaction_conformance import proposal, tokenizer_objects

        net = network()
        producer, author, other = (net.keys[name] for name in ("producer", "author-a", "author-b"))
        start = funded(amount=60_000_000_000)
        candidate = start.model
        miner = TestKey(b"A" * 32, b"M" * 32)
        setup = Tx(start.net, Participant(producer.account), (MiningGrantAction(miner.public, 100_000_000),),
                   400_000, 0, start.height+1)
        start = replay(net, start, Body(transactions=(setup.signed(producer),)).encode(), producer=producer).child

        def jump(p, height):
            book = p.book.copy()
            for due in sorted({h for h, _ in book.due}):
                book.begin(due, None)
            return checkpoint_at(p, height, book)

        p = jump(start, 2999)
        successor = dict(p.book.settings)
        key = 7, "BaseMax"
        successor[key] = (1, *successor[key][1:])
        table = V1 + seq(parameters.encoded_rows(successor))
        transform = b"restore the original tiny baseline"
        tid = H("migration-transform", transform)
        manifest = candidate.manifest
        artifact = V1 + p.rules + candidate.id + tid + p.rules + root(()) + u64(len(manifest)) + u64(1) + u8(0)
        mid = H("migration", artifact)
        action, objects = proposal(p, table=table, artifact=mid)
        objects.update(tokenizer_objects())
        objects.update({(45, mid): artifact, (46, tid): transform, (17, candidate.id): manifest})
        tx = Tx(p.net, Participant(author.account), (action,), 8_000_000, 0, 3000)
        posted = replay(net, p, Body(transactions=(tx.signed(author),)).encode(), producer=producer, staged=objects)
        self.assertEqual(posted.transactions["bills"][0]["status"], 0)
        voting = jump(posted.child, 8046)
        upgrade.start(voting.book, 6049)
        row = voting.book.proposals[1]
        deposit = int.from_bytes(voting.book.values[15, row.id][50:66], "little")
        edit = replace(fixture(0), version=V2)
        commit = commitment(voting, author, edit, initial=False)
        registered = replay(net, voting, Body((commit.encode(),)).encode(), producer=producer).child
        before_close = advance(registered, 8063)
        body, payloads = opening(before_close, commit, author, edit, initial=False, signals=2)
        voted = replay(net, before_close, body.encode(), payloads, producer=producer)
        self.assertGreater(voted.child.header.gain, 0)
        self.assertNotEqual(voted.child.model.id, candidate.id)
        self.assertEqual(voted.child.book.proposals[1].activation, 10081)
        paid = replay(net, voted.child, Body().encode(), producer=producer).child
        self.assertEqual(paid.book.values[15, row.id][-16:], bytes(16))
        self.assertEqual(paid.book.spendable(author.account) - voted.child.book.spendable(author.account),
                         upgrade.PRINCIPAL)
        if reorganise:
            index = BranchIndex(before_close)
            index.add(voted)
            payment = replay(net, voted.child, Body().encode(), producer=producer)
            index.add(payment)
            self.assertEqual(index.select().id, paid.id)
            omitted = replay(net, before_close, Body().encode(), producer=other)
            index.add(omitted)
            burned = replay(net, omitted.child, Body().encode(), producer=other)
            index.add(burned)
            longer = replay(net, burned.child, Body().encode(), producer=other)
            index.add(longer)
            selected = index.select()
            self.assertEqual(selected.id, longer.child.id)
            self.assertFalse(selected.book.proposals)
            self.assertEqual(selected.book.upgrade_receipts[row.id][-1], 1)
            self.assertEqual(burned.burned, upgrade.PRINCIPAL)
            self.assertEqual(selected.model.id, candidate.id)

        common = advance(jump(paid, 10062), 10079)
        ordinary = Body().encode()
        left = replay(net, common, ordinary, producer=producer).child
        prepared = checked_activation(net, left, None)
        pair, = prepared.comparisons(left, left.net)
        columns = [evaluate(pair.draw, model)[0] for model in (left.model, candidate)]
        rows = ItemTable.build((pair,), (columns,))
        self.assertLess(rows.statistics()[0]["D"], 0)
        failure = Transition(row.id, mid, 1, left.rules, left.model.id, left.minimum)

        reuse, reuse_objects = proposal(left, document=b"reuse after scored loss", start=12097, timeout=14113)
        reuse_objects.update(tokenizer_objects())
        nonce = left.book.accounts[author.account].lanes[0]
        reuse_tx = Tx(left.net, Participant(author.account, nonce=nonce), (reuse,), 8_000_000, 7, 10081)
        loss_body = Body(transactions=(reuse_tx.signed(author),), transition=H("transition", failure.encode()),
                         items=tuple(rows.items)).encode()
        full = replay(net, left, loss_body, producer=producer, staged=reuse_objects)
        bonded = replay(net, left, loss_body, producer=producer, mining_key=miner, grant_id=setup.id, staged=reuse_objects)
        self.assertEqual((full.child.header.bond, full.checked), (0, 1544))
        self.assertGreater(bonded.child.header.bond, 0)
        self.assertEqual(bonded.work, full.work)
        self.assertGreater(prepared.positions, 0)
        self.assertGreater(prepared.raw, 0)
        self.assertEqual(bonded.work, panel_cost((pair,)) + upgrade.POSITION * prepared.positions)
        lost = bonded.child
        self.assertEqual((lost.model.id, lost.rules, lost.minimum, lost.target, lost.successes),
                         (left.model.id, left.rules, left.minimum, left.target, left.successes))
        self.assertEqual((lost.reset, lost.delivery, lost.registrations), (10081, Delivery(), ()))
        self.assertEqual(bonded.minted, rewards.BLOCK_PAY)
        self.assertEqual((bonded.transactions["bills"][0]["status"], bonded.transactions["tips"]), (0, 7))
        self.assertEqual(lost.book.upgrade_receipts[row.id][-1], 1)
        self.assertEqual(lost.book.values.get((15, row.id)), None)
        self.assertEqual(lost.book.accounts[author.account].locked,
                         left.book.accounts[author.account].locked - deposit
                         + int.from_bytes(lost.book.values[15, lost.book.proposals[1].id][50:66], "little"))
        self.assertIn((10106, producer.account), lost.book.mining_due)
        maturity = advance(lost, 10106)
        self.assertNotIn((10106, producer.account), maturity.book.mining_due)
        if not reorganise:
            return

        # A checked sibling raises the base rate with real billed transactions.
        calls = tuple(Tx(common.net, Participant(author.account, nonce=nonce+i), ((other.account, 1),),
                         400_000, 0, 10080).signed(author) for i in range(25))
        right_body = Body(transactions=calls).encode()
        right = replay(net, common, right_body, producer=other).child
        self.assertEqual((left.base, right.base), (1, 2))
        self.assertNotEqual(prepared.comparisons(right, right.net)[0].draw.id, pair.draw.id)
        drift = checked_activation(net, right, None)
        self.assertIsNone(drift.candidate)
        drift_body = Body(transition=H("transition", drift.transition.encode())).encode()
        failed = replay(net, right, drift_body, producer=other)
        self.assertEqual((failed.work, failed.child.header.item_count), (0, 0))
        end = replay(net, failed.child, ordinary, producer=other).child

        def stage(index, parent, body, child, staged=None):
            index.stage(net, parent, body, header=child.header.encode(), staged=staged)
            return index.nodes[child.id]

        index = BranchIndex(common)
        lp = stage(index, common, ordinary, left)
        stage(index, lp, loss_body, lost, reuse_objects)
        self.assertEqual(index.select().id, lost.id)
        rp = stage(index, common, right_body, right)
        fp = stage(index, rp, drift_body, failed.child)
        stage(index, fp, ordinary, end)
        selected = index.select()
        self.assertEqual(selected.id, end.id)
        self.assertNotIn((10106, producer.account), selected.book.mining_due)
        self.assertFalse(selected.book.proposals)
        self.assertEqual(selected.book.upgrade_receipts[row.id][-1], 1)
        clean = BranchIndex.resume(common, index.private_state())
        rp = stage(clean, common, right_body, right)
        fp = stage(clean, rp, drift_body, failed.child)
        stage(clean, fp, ordinary, end)
        rebuilt = clean.select()
        self.assertEqual((rebuilt.header, rebuilt.state, rebuilt.book.exams.families, rebuilt.delivery),
                         (selected.header, selected.state, selected.book.exams.families, selected.delivery))


class SustainedSupport(TestCase):
    """10 §3 bootstrap period and sustained support on a table with small
    nonzero rows: bootstrap one window, streak two or three windows."""

    W = upgrade.WINDOW

    def book(self, bootstrap, streak):
        from reference.py.nacre_ref.ledger import Account, Ledger

        self.owner = bytes([3]) * 32
        self.base = bytes([2]) * 32
        book = Ledger({self.owner: Account(50_000_000_000)})
        book.settings = dict(parameters.defaults())
        book.settings[10, "UpgradeBootstrap"] = (bootstrap, bootstrap, bootstrap, "blocks")
        book.settings[10, "UpgradeStreak"] = (streak, streak, streak, "windows")
        return book

    def proposal(self, start, timeout, bit=0):
        from reference.py.nacre_ref.nbe import V1, option, seq, string, u8, u32, u64

        spec, successor = bytes([1]) * 32, bytes([3]) * 32
        return (V1 + u8(0) + string("sustained") + spec + self.base + successor + option(None)
                + seq((spec, successor)) + u8(bit) + u64(start) + u64(timeout) + u32(1))

    def post(self, book, h, start, timeout):
        upgrade.install(book, self.owner, h, self.base, self.proposal(start, timeout))
        return book.proposals[0]

    def close(self, book, end, yes, total=100000):
        """Close the complete window ending at `end` with yes of total gain."""
        upgrade.finish(book, end - 1, [(1, yes), (0, total - yes)], 1)
        return book.proposals[0]

    def refused(self, book, h, start, timeout):
        before = book.accounts[self.owner]
        with self.assertRaises(ValueError):
            upgrade.install(book, self.owner, h, self.base, self.proposal(start, timeout))
        # Refused through the posting predicate: no proposal, bit, deposit or principal.
        self.assertEqual((book.proposals, book.accounts[self.owner]), ({}, before))

    def test_posting_is_refused_during_the_bootstrap_period(self):
        W = self.W
        book = self.book(W, 2)
        for h in (1, W - 1, W):
            self.refused(book, h, 2*W + 1, 4*W + 1)
        self.assertEqual(self.post(book, W + 1, 2*W + 1, 4*W + 1).status, 0)
        # The same posting at height 1 is accepted without the two rows.
        plain = self.book(0, 1)
        del plain.settings[10, "UpgradeBootstrap"], plain.settings[10, "UpgradeStreak"]
        self.assertEqual(upgrade.terms(plain), (0, 1))
        self.assertEqual(self.post(plain, 1, 2*W + 1, 4*W + 1).status, 0)

    def test_a_missed_window_resets_sustained_support(self):
        W = self.W
        book = self.book(W, 3)
        start = 2*W + 1
        self.post(book, W + 1, start, start + 8*W)
        upgrade.start(book, start)
        self.assertEqual(self.close(book, start + W, 90000).streak, 1)
        self.assertEqual(self.close(book, start + 2*W, 90000).streak, 2)
        row = self.close(book, start + 3*W, 89999)
        self.assertEqual((row.streak, row.status, row.lock), (0, 1, None))
        for k in (4, 5):
            row = self.close(book, start + k*W, 90000)
            self.assertEqual((row.streak, row.status), (k - 3, 1))
        row = self.close(book, start + 6*W, 90000)
        self.assertEqual((row.streak, row.status, row.lock), (3, 2, start + 6*W))

    def test_three_consecutive_windows_lock(self):
        W = self.W
        book = self.book(W, 3)
        start = 2*W + 1
        self.post(book, W + 1, start, start + 3*W)
        upgrade.start(book, start)
        for k in (1, 2):
            row = self.close(book, start + k*W, 90000)
            self.assertEqual((row.streak, row.status, row.lock), (k, 1, None))
        # The third window closes at the timeout and is evaluated before it.
        row = self.close(book, start + 3*W, 90000)
        self.assertEqual((row.streak, row.status, row.lock, row.activation),
                         (3, 2, start + 3*W, start + 4*W))
        # The streak is part of the committed proposal state.
        self.assertEqual(upgrade.proposal_state(book, self.base)[-20:-19], bytes([3]))

    def test_timeout_too_short_for_the_streak_is_refused(self):
        W = self.W
        book = self.book(W, 3)
        start = 2*W + 1
        self.refused(book, W + 1, start, start + 2*W)
        self.assertEqual(self.post(book, W + 1, start, start + 3*W).timeout, start + 3*W)

    def test_founding_tables_bind_the_production_and_tiny_rows(self):
        money = dict(parameters.FOUNDING_MONEY)
        production = parameters.founding_settings(money=money)
        tiny = parameters.founding_settings(tiny=True, money=money)
        self.assertEqual((production[10, "UpgradeBootstrap"], production[10, "UpgradeStreak"]),
                         ((52560, 52560, 52560, "blocks"), (3, 3, 3, "windows")))
        self.assertEqual((tiny[10, "UpgradeBootstrap"], tiny[10, "UpgradeStreak"]),
                         ((0, 0, 0, "blocks"), (1, 1, 1, "windows")))
        for flag, settings in ((False, production), (True, tiny)):
            raw = parameters.founding_table(tiny=flag, money=money)
            self.assertEqual(parameters.decode(raw, founding=True), settings)
