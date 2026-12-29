"""Exercise the wire path and the private state of the tiny test network."""
from dataclasses import replace
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import admission, bounties, capacity, market, upgrade
from reference.py.nacre_ref.consensus import Accepted, Body, Improvement, Transition
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.edits import Change, Edit, Op, fixture, footprint
from reference.py.nacre_ref.exam import evaluate
from reference.py.nacre_ref.model import Model, Region, TINY, NACRE
from reference.py.nacre_ref.nbe import H, NONE, V1, V2, Z, blob, option, root, seq, string, u8, u16, u32, u64, u128
from reference.py.nacre_ref.replay import Activation, context, landing, replay, _replay as fixture_replay
from reference.py.nacre_ref.scorer import Work
from reference.py.nacre_ref.transactions import MiningGrantAction, Participant, Tx
from reference.py.nacre_ref.verification import Comparison, ItemTable
from reference.py.tests.checkpoints import advance, fake_work, funded, network
from reference.py.tests.test_mined_replay import authority, commitment

ONE = 0x3f800000
RECIPE = (V1+string("different")+seq([string("probe")+blob(b"details")+Z])
          +seq([Z+string("CC0")+option(string("urn:local"))])+string("none")+blob(b"")+Z
          +u8(1)+string("test model")+seq([string("test request")]))


def cell(p, name, *coords, slot=None):
    return Region(p.ordinals[name], tuple((i, i+1) for i in coords), slot)


def apply(old, edit):
    decoded = Edit.decode(edit.payload())
    assert decoded.payload() == edit.payload()
    return decoded.apply(old, 42, edit.declaration(42))


class Declarations(TestCase):
    def test_reads_and_binding(self):
        a, b, c = [Region(0, ((0, 1), (j, j+1))) for j in range(3)]
        old, _ = apply(Model(), Edit(2, (Op(0, a, (ONE,)),), RECIPE))
        left = Edit(2, (Op(2, b, src=a),), RECIPE)
        right = Edit(2, (Op(2, c, src=a),), RECIPE)
        write = Edit(2, (Op(3, a),), RECIPE)
        def locks(edit):
            return footprint(edit.declaration(42), TINY, 42)[0]
        assert not locks(left).conflicts(locks(right))
        assert locks(left).conflicts(locks(write))
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            left.apply(old, 42, left.declaration(42), prior=[locks(write)])
        with self.assertRaisesRegex(ValueError, "stale (height|layout)"):
            footprint(left.declaration(41), TINY, 42)
        edit = Edit(3, (Op(3, a), Op(2, b, src=a), Op(2, c, src=a)), RECIPE)
        result, costs = apply(old, edit)
        assert result.fields[0, 0][:12] == u32(0)+u32(ONE)*2
        assert costs["positions"] == 2 and costs["raw_bytes"] == 3*4*65536
        assert len(locks(edit)) == 4
        low = Edit(1, (Op(1, b, (ONE,), rank=1, right=(ONE,), scale=ONE),), RECIPE)
        result, costs = apply(result, low)
        assert result.fields[0, 0][4:8] == u32(0x40000000) and costs["products"] == 1
        with self.assertRaises(ValueError):
            apply(old, replace(low, operations=(replace(low.operations[0], scale=0x7f800000),)))
        with self.assertRaises(ValueError):
            apply(old, replace(edit, recipe=RECIPE[:-1]))
        with self.assertRaises(ValueError):
            apply(old, replace(edit, operations=(Op(3, a), Op(3, a))))

    def test_structure(self):
        gate, down = "layers.1.mlp.gate.weight", "layers.1.mlp.shared_experts.down_proj.weight"
        head = "lm_head.weight"
        ops = [Op(0, cell(TINY, gate, 5, 0, slot=5), (ONE,)), Op(0, cell(TINY, down, 2, 1), (ONE,)),
               Op(0, cell(TINY, head, 0, 0), (ONE,))]
        old, _ = apply(Model(), Edit(2, tuple(ops), RECIPE))
        prune = Edit(4, (), RECIPE, Change(0, 1, 3))
        new, cost = apply(old, prune)
        assert old.size-new.size == 785 and cost["positions"] == 6 and cost["structural_cells"] == 785+2*8*17
        assert new.fields[new.profile.ordinals[gate], 0][4*64:4*65] == u32(ONE)
        cell(new.profile, gate, 4, 0, slot=5).resolve(new.profile)
        with self.assertRaises(ValueError):
            cell(new.profile, gate, 4, 0, slot=4).resolve(new.profile)
        locks = footprint(prune.declaration(42), TINY, 42)[0]
        assert locks.conflicts(footprint(Edit(2, (ops[1],), RECIPE).declaration(42), TINY, 42)[0])
        later = Edit(2, (Op(3, ops[2].dst),), RECIPE)
        rebound, _ = later.apply(new, 42, later.declaration(42), anchor=TINY, prior=[locks])
        assert (new.profile.ordinals[head], 0) not in rebound.fields
        for change in (Change(1, 1, 3), Change(1, None, 2**32-1), Change(2, 1, 32),
                       Change(2, 0, 64), Change(3)):
            cfg = change.transform(new.profile)
            dst = cell(cfg, "embed_tokens.weight", 0, 0)
            with self.assertRaisesRegex(ValueError, "changed bits"):
                apply(new, Edit(0, (Op(3, dst),), RECIPE, change))
            grown, cost = apply(new, Edit(0, (Op(0, dst, (ONE,)),), RECIPE, change))
            assert cost["Cfg"] == 1 and grown.size > new.size
            if change.tag == 1:
                assert (change.value, False) in cfg.configs[change.layer or -1].slots
                enabled, cost = apply(grown, Edit(0, (), RECIPE, replace(change, tag=4)))
                assert cost["positions"] == 1 and cost["structural_cells"] == 0
                assert (change.value, True) in enabled.profile.configs[change.layer or -1].slots
            elif change.tag == 2 and change.layer == 1:
                assert grown.fields[cfg.ordinals[down], 0][4*65:4*66] == u32(ONE)
            elif change.tag == 3:
                assert cfg.configs[-2].bypass
                active, _ = apply(grown, Edit(0, (), RECIPE, Change(5, cfg.n-1)))
                assert not active.profile.configs[-2].bypass
        large = Edit(4, (), RECIPE, Change(0, 3, 31))
        assert footprint(large.declaration(0), NACRE, 0)[1]["positions"] == 87


class Wire(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(fake_work())
        cls.net = network()
        cls.a, cls.b, cls.producer = cls.net.keys.values()

    def tx(self, p, sender, *actions, limit=8000000):
        nonce = p.book.accounts[sender.account].lanes[0]
        return Tx(p.net, Participant(sender.account, nonce=nonce), tuple(actions), limit, 0, p.height+1)

    def send(self, p, sender, *actions, limit=8000000, status=0, **kwargs):
        tx = self.tx(p, sender, *actions, limit=limit)
        data = Body(transactions=(tx.signed(sender),)).encode()
        result = replay(self.net, p, data, producer=self.producer, **kwargs)
        assert result.transactions["bills"][0]["status"] == status, result.transactions["bills"]
        assert result.child.book.total == result.child.supply
        return result

    def test_bounty_opening_uses_active_trial_length(self):
        from reference.py.nacre_ref.parameters import validate
        from reference.py.nacre_ref.transactions import settle

        parent = funded(height=499).book
        trial = 6, "TrialBlocks"
        parent.settings = {**parent.settings, trial: (20, *parent.settings[trial][1:])}
        validate(parent.settings)
        terms = bounties.BountyOpen(400_000, Z, 72_000_000_000_000, 1, 518, 534)
        for action, expected in ((terms, 1), (replace(terms, until=520, reveal_by=536), 0)):
            tx = Tx(self.net.parent.net, Participant(self.a.account), (action,), 800_000, 0, 500)
            opened, result = settle(parent, [tx.signed(self.a)], self.net.parent.net, 500,
                                    budget=720_000_000_000_000)
            self.assertEqual(result["bills"][0]["status"], expected)
            self.assertEqual(len(opened.bounties), expected == 0)

    def test_bounty_tag_keeps_signed_ceiling_with_maturity_transition(self):
        from reference.py.nacre_ref.ledger import Account, Ledger
        from reference.py.nacre_ref.transactions import settle

        book = Ledger({self.a.account: Account(20_000_000, auth=self.a.rule)})
        book.settings = self.net.parent.book.settings
        unit = book.parameter(6, "ScoreUnit")
        terms = bounties.BountyOpen(400_000, Z, 100_000_000_000_000, 1, 10078, 10082)
        self.assertLess(unit // 10, terms.ceiling)
        tx = Tx(self.net.parent.net, Participant(self.a.account), (terms,), 800_000, 0, 10060)
        opened, result = settle(book, [tx.signed(self.a)], self.net.parent.net, 10060, budget=2 * unit)
        self.assertEqual(result["bills"][0]["status"], 0)

        proposal = upgrade.ProposalState(bytes([15]) * 32, 0, 6049, 8065, bytes([6]) * 32,
                                         None, status=2, lock=8065, refunded=True)
        self.assertEqual(proposal.activation, 10081)
        maturity = 7, "Maturity"
        successor = {**opened.settings, maturity: (50, *opened.settings[maturity][1:])}
        opened.proposals[proposal.bit] = proposal
        opened.staged[proposal.id] = SimpleNamespace(unsupported=(), settings=successor)
        bid, = opened.bounties
        contract = opened.bounties[bid]
        bounties.check_schedule(opened, contract.terms)
        model = self.net.parent.model
        pair = SimpleNamespace(before=model, after=model)
        contract.tag(opened, 10078, 0, (Z, self.a.account, 1, bid), pair, self.net.rules, 2 * unit)
        self.assertEqual(opened.bounties[bid].terms.ceiling, terms.ceiling)
        self.assertEqual(len(opened.bounties[bid].reservation.tags), 1)
        unsupported = 8, "ScoreDeposit"
        changed = {**successor, unsupported: (100001, *successor[unsupported][1:])}
        opened.staged[proposal.id] = SimpleNamespace(unsupported=(unsupported,), settings=changed)
        bounties.check_schedule(opened, contract.terms)
        for key, value in [((7, "FeeTarget"), 1024), ((7, "FeeLimit"), 2048)]:
            changed[key] = (value, *changed[key][1:])
        with self.assertRaisesRegex(ValueError, "incompatible scheduled bounty"):
            bounties.check_schedule(opened, contract.terms)
        bounties.check_schedule(opened, replace(contract.terms, until=10078, reveal_by=10080))

    def test_prefix_and_bounty(self):
        before = funded(height=107)
        signer = TestKey(b"f"*32, b"g"*32)
        grant = self.tx(before, self.producer, MiningGrantAction(signer.public, 10_000_000))
        before = replay(self.net, before, Body(transactions=(grant.signed(self.producer),)).encode(),
                        producer=self.producer).child
        jobs = (((0,)*129, 1),)
        digest = H("bounty-test", bounties.BountyReveal(Z, jobs).test())
        terms = bounties.BountyOpen(9000000, digest, 4*Work(before.model).bounty_reserve(), 1, 127, 132)
        # A failed switch cancels older trials. The private checkpoint has two score slots.
        transition = Transition(Z, None, 1, before.rules, before.model.id, before.minimum)
        body = Body(transactions=(self.tx(before, self.a, terms).signed(self.a),),
                    transition=H("transition", transition.encode()))
        anchor = fixture_replay(self.net, before, body.encode(), producer=self.producer,
                                fixture_activation=Activation(transition)).child
        anchor = replace(anchor, controller=replace(anchor.controller, capacity=capacity.Capacity(score=1)))
        bid, = anchor.book.bounties
        registrations, edits = [], {}
        for i, key in enumerate((self.a, self.b, self.producer)):
            if i == 0:
                edit = replace(fixture(i), recipe=RECIPE, version=V2)
            elif i == 1:
                copy = Op(2, cell(TINY, "norm.weight", 4), src=cell(TINY, "norm.weight", 5))
                edit = replace(fixture(i), operations=fixture(i).operations+(copy,), recipe=RECIPE, version=V2)
            else:
                edit = Edit(2, (Op(3, cell(TINY, "norm.weight", 3)),), RECIPE, version=V2)
            record = commitment(anchor, key, edit, initial=False, bounty=bid if i < 2 else None)
            registrations.append(record.encode())
            edits[key.account] = key, edit
        data = Body(tuple(sorted(registrations))).encode()
        enrollment = replay(self.net, anchor, data, producer=self.producer)
        assert enrollment.fees == 3900 and len(enrollment.child.registrations) == 3
        p = advance(enrollment.child, 126)
        t = landing(p).trial
        view, draw, (_, ends, _) = context(p, t)
        ordered = sorted(p.registrations, key=lambda row: admission.priority(row, draw.seed))
        pairs, cols, reveals, payloads, selected = [], [], [], {}, []
        model = p.model
        scores = evaluate(draw, model)[0]
        for row in ordered:
            c = row.commit
            key, edit = edits[c.author]
            if key is self.producer:
                continue
            payload = edit.payload()
            pid = H("edit-payload", payload)
            payloads[pid] = payload
            draft = admission.Reveal(c.net, c.anchor, c.start, c.trial, c.id, c.author,
                                     draw.id, Z, pid, len(payload), 0, b"")
            reveals.append(replace(draft, auth=authority(key, p.net, "reveal-sign", draft.core,
                                                        initial=False)).encode())
            selected.append(c.id)
            after, _ = edit.apply(model, anchor.height, c.declared.raw)
            pairs.append(Comparison(len(pairs)+1, draw, model, after))
            new_scores = evaluate(draw, after)[0]
            cols.append([scores, new_scores])
            model, scores = after, new_scores
        table = ItemTable.build(pairs, cols)
        edits = tuple(Accepted(reveal, stats["D"], 0, stats["D"], pair.after.id)
                      for reveal, pair, stats in zip(reveals, pairs, table.statistics()))
        imp = Improvement(anchor.id, t.a, t.j, t.s, p.ids[t.s], draw.seed, view.id, draw.id, ends,
                          root(selected), edits)
        wire = Body(improvement=imp, items=tuple(table.items)).encode()
        result = replay(self.net, p, wire, payloads, producer=self.producer,
                        mining_key=signer, grant_id=grant.id)
        accepted = result.child
        assert result.fees == 0 and accepted.model.id == model.id
        assert len(accepted.book.bounties[bid].models) == 2 and not p.book.bounties[bid].models
        assert accepted.book.spendable(self.producer.account) == p.book.spendable(self.producer.account)+100000
        reveal = bounties.BountyReveal(bid, jobs)
        failed = self.send(accepted, self.b, reveal, (self.b.account, 0), status=1)
        assert failed.work > 0 and failed.child.book.bounties[bid].gains is None
        published = self.send(accepted, self.b, reveal)
        assert published.work == failed.work == sum(Work(m).cold+Work(m).prefix(129)
                                                     for pair in pairs for m in (pair.before, pair.after))
        settled = self.send(published.child, self.b, bounties.BountySettle(bid)).child
        assert bid not in settled.book.bounties and (24, bid) in settled.book.values
        assert settled.book.values[24, bid][12:44] == self.a.account

    def test_protected_filing(self):
        p = funded(amount=400000000000)
        stake = market.MarketAction(25, u8(1)+u128(market.BOND)+u64(20))
        p = self.send(p, self.a, stake, stake).child
        old, new = p.book.stakes
        signing = TestKey(bytes([9])*32, bytes([10])*32)
        peer = self.b.public[-32:]
        keys = peer+u8(9)+bytes(31+1152)+bytes([17])*32+blob(signing.public)
        with self.assertRaisesRegex(ValueError, "nested hybrid"):
            self.send(p, self.a, market.MarketAction(51, keys[:1248]+blob(b"")+old))
        p = self.send(p, self.a, market.MarketAction(51, keys+old)).child
        released = p
        tab = market.MarketAction(36, self.a.account+u128(5000000)+u64(40)+blob(self.b.public))
        anchor = self.send(p, self.b, tab).child
        tid, = anchor.book.tabs
        p = self.send(anchor, self.a, market.MarketAction(52, keys+new)).child
        total = V1+p.net+tid+u64(1)+u128(5)
        redeem = market.MarketAction(38, total+blob(self.b.witness(p.net, "tab-total", total)))
        p = self.send(p, self.a, redeem).child
        assert not p.book.tabs and p.book.stakes[old].release == 25
        reserve = market.historical_jobs(p, p.book, 7)
        assert max(reserve) == Work(p.model).cold+Work(p.model).prefix(32767)
        edit = replace(fixture(0), version=V2, kind=0, change=Change(2, 0, 64))
        registration = commitment(p, self.b, edit, initial=False)
        wire = Body((registration.encode(),)).encode()
        def without_stakes(*keys):
            book = p.book.copy()
            for key in keys:
                retired = book.stakes.pop(key)
                book.remove(8, key)
                book.credit(retired.owner, retired.amount)
            return book

        old_only = without_stakes(new)
        slashed = without_stakes(new, old)
        from reference.py.nacre_ref.replay import parent_service

        assert parent_service(p) == parent_service(replace(p, book=slashed))
        old_jobs = market.historical_jobs(p, old_only, 7)
        assert old_jobs
        observed = []
        historical_jobs = market.historical_jobs

        def capture(parent, snapshot, height):
            jobs = historical_jobs(parent, snapshot, height)
            observed.append(jobs)
            return jobs

        with patch.object(market, "historical_jobs", side_effect=capture):
            for book in (old_only, slashed):
                result = replay(self.net, replace(p, book=book), wire, producer=self.producer)
                assert len(result.child.registrations) == 1
        self.assertEqual(observed, [old_jobs, ()])
        with self.assertRaisesRegex(ValueError, "forward"):
            upgrade.forward(p.model, upgrade.Caps(work=market.service_reserve(p.model)), reserve)
        # A checked migration changes the next prediction on the disputed prefix.
        # The signed request selects R=3, the tab and provider select S=4.
        candidate, cost = apply(p.model, fixture(1))
        tx = Transition(Z, Z, 0, bytes([7])*32, candidate.id, p.minimum)
        switch = Activation(tx, candidate, cost["positions"], cost["raw_bytes"], stage=(1, 1, 1))
        pair, = switch.comparisons(p, p.net)
        columns = [evaluate(pair.draw, m)[0] for m in (p.model, candidate)]
        table = ItemTable.build([pair], [columns])
        body = Body(transition=H("transition", tx.encode()), items=tuple(table.items))
        p = fixture_replay(self.net, p, body.encode(), producer=self.producer, fixture_activation=switch).child
        from reference.py.nacre_ref.scorer import Tiny
        assert Tiny(p.model).predict([42, 1]).choose(None, 1) == 1
        release = released.model.release(released.net, released.id, released.height)
        prices = u128(1)*2
        identity = V1+p.net+self.a.account+u64(0)
        quote = identity+peer+seq([release])+prices+u32(64)+u32(3)+u32(1)+u64(4)
        signed_quote = quote+blob(signing.witness(p.net, "provider-announce", quote))
        request = (V1+p.net+tid+u64(1)+self.a.account+u64(0)+anchor.id+release+H("provider-quote", quote)
                   + seq([u32(42)])+NONE+u32(2)+prices)
        def dispute(last):
            output = seq([u32(1), u32(last)])+u8(1)
            receipt = (identity+anchor.id+release+tid+u64(1)+H("infer-request", request)
                       + H("infer-output", output)+u32(1)+u32(2)+prices+u128(1))
            proof = receipt+blob(signing.witness(p.net, "provider-response", receipt))+request+signed_quote+output+u32(1)
            return market.MarketAction(53, proof)
        bad = dispute(1)
        invalid = replace(bad, fields=bad.fields[:-4]+u32(2))
        assert self.send(p, self.b, invalid, status=1).work == 0
        assert self.send(p, self.b, bad, limit=300000, status=2).work == 0
        honest = self.send(p, self.b, dispute(0))
        assert honest.child.book.spendable(self.a.account) == p.book.spendable(self.a.account)+market.ESCROW
        result = self.send(p, self.b, bad)
        assert result.work == honest.work == Work(p.model).cold+Work(p.model).prefix(2)
        assert result.transactions["extra"] == market.BOND//2
        book = result.child.book
        assert old not in book.stakes and book.stakes[new].release == 28
        assert book.providers[self.a.account].frozen == 4040
        # S=5 still had the open tab under the replacement stake before redemption.
        assert market.historical_jobs(result.child, book, 9)
        assert not self.send(result.child, self.b, bad, status=1).work
        assert not advance(result.child, 25).book.dispute_due

    def test_active_parameters_are_rejected_at_staging(self):
        from reference.py.nacre_ref.parameters import PUZZLE, table
        from reference.py.nacre_ref.staging import DIRECT, validate

        parent = funded()
        prior = next(bytes.fromhex(r["nbe"]) for r in self.net.trace["objects"]
                     if r["type"] == "RuleSet")
        spec = b"active parameter staging"
        spec_id = H("upgrade-spec", spec)
        params = table(puzzle=PUZZLE, active=True)
        params_id = H("parameters", params)
        roots = {kind: prior[34 + i * 32:66 + i * 32] for i, kind in enumerate(DIRECT)}
        roots.update({32: params_id, 43: spec_id})
        rules = V1 + parent.rules + b"".join(roots[kind] for kind in DIRECT) + NONE
        rules_id = H("rules", rules)
        proposal = (V1 + u8(0) + string("test") + spec_id + parent.rules + rules_id + NONE
                    + seq(sorted({rules_id, *roots.values()})) + u8(1) + u64(4033) + u64(6049) + u32(1))
        postings = upgrade.Postings(self.net, {(41, rules_id): rules, (43, spec_id): spec,
                                               (32, params_id): params}, parent.rules, parent.book)
        postings.prepare(parent.book, proposal, parent.rules)
        with self.assertRaisesRegex(ValueError, "no approved answer credit activation"):
            validate(postings, parent.book, parent, proposal, parent.rules)

    def test_proposal_closure(self):
        from pathlib import Path
        import sys
        from reference.py.nacre_ref import rewards
        from reference.py.nacre_ref.consensus import Pending
        from reference.py.nacre_ref.model import PINS
        from reference.py.nacre_ref import transactions
        from reference.py.nacre_ref.staging import CatalogTraversal, _active, _edges, validate
        p = funded(amount=50000000000)
        raw = next(bytes.fromhex(r["nbe"]) for r in self.net.trace["objects"] if r["type"] == "RuleSet")
        spec = H("upgrade-spec", b"test")
        successor = V1+p.rules+spec+raw[66:]
        rid = H("rules", successor)
        roots = {rid, *(successor[i:i+32] for i in range(34, 290, 32))}
        def proposal(roots, kind=0, artifact=None):
            return upgrade.Propose(V1+u8(kind)+string("test")+spec+p.rules+rid+option(artifact)
                                   +seq(sorted(roots))+u8(1)+u64(4033)+u64(6049)+u32(1))
        objects = {(41, rid): successor, (43, spec): b"test"}
        with self.assertRaises(Pending):
            self.send(p, self.a, proposal(roots), staged=objects)
        failed = self.send(p, self.a, proposal(roots | {Z}), status=1, staged=objects)
        assert not failed.child.book.proposals and not p.book.proposals
        from reference.py.nacre_ref.parameters import SPEC
        directory = SPEC.parent/".local"/"inputs"/"tokenizer"
        if not directory.is_dir():
            directory = Path(sys.prefix).parent/".local"/"inputs"/"tokenizer"
        if not directory.is_dir():
            self.skipTest("local pinned tokenizer absent")
        for (_, digest), name in zip(PINS, ("tokenizer.json", "tokenizer_config.json", "chat_template.jinja")):
            objects[35, bytes.fromhex(digest)] = (directory/name).read_bytes()
        reward = rewards.table()
        reward_id = H("reward-table", reward)
        corrupt = dict(objects)
        # A corrupt staged copy gives no verdict. In production the closure
        # normally reuses the already checked active table.
        book = p.book.copy()
        book.active_data = _active(self.net, book)
        del book.active_data[33, reward_id]
        corrupt[33, reward_id] = reward[:-1] + bytes([reward[-1] ^ 1])
        with self.assertRaises(Pending):
            self.send(replace(p, book=book), self.a, proposal(roots), staged=corrupt)
        for invalid in (V1 + reward[2:], reward[:2] + u8(1) + reward[3:], corrupt[33, reward_id]):
            with self.assertRaisesRegex(ValueError, "RewardTable 2"):
                list(_edges(33, invalid))
        posted = self.send(p, self.a, proposal(roots), staged=objects).child
        pid = posted.book.proposals[1].id
        assert posted.book.staged[pid].successor == rid and (15, pid) in posted.book.values
        assert posted.book.staged[pid].data[33, reward_id] == reward
        assert posted.book.total == posted.supply and posted.book.accounts[self.a.account].locked > 0
        reverted = self.send(p, self.a, proposal(roots, 1), (self.a.account, 0), status=1, staged=objects)
        assert not reverted.child.book.staged and not reverted.child.book.proposals
        with self.assertRaisesRegex(upgrade.StageOverflow, "block cap"):
            stage = upgrade.Stage((2, 1, 1))
            stage.visit([(43, Z, 2, None)], {})
            stage.visit([(43, spec, 1, None)], {})
        transform = H("migration-transform", b"test")
        candidate = p.model
        artifact = (V1+p.rules+candidate.id+transform+p.rules+root([])+u64(len(candidate.manifest))+u64(1)+u8(0))
        mid = H("migration", artifact)
        objects.update({(45, mid): artifact, (46, transform): b"test", (17, candidate.id): candidate.manifest})
        migration = self.send(p, self.a, proposal(roots | {mid}, 2, mid), staged=objects).child
        assert migration.book.staged[migration.book.proposals[1].id].candidate.id == candidate.id

        # Membership change. Drop the spare entry from the first bucket and
        # recompute its path. Every other dependency remains an active pin.
        def raw_object(name):
            return bytes.fromhex(next(x["nbe"] for x in self.net.trace["objects"] if x["type"] == name))
        pool, shard = raw_object("Pool"), raw_object("Shard")
        smaller = shard[:3]+seq(e.family+e.problem for e in p.book.exams.base.entries[0][:-1])
        sid = H("exam-shard", smaller)
        changed = pool[:7]+u32(300)+seq([sid])+pool[44:]
        base = H("exam-pool", changed)
        successor = successor.replace(self.net.pool, base)
        rid = H("rules", successor)
        roots = {rid, *(successor[i:i+32] for i in range(34, 290, 32))}
        objects.update({(41, rid): successor, (30, base): changed, (28, sid): smaller})
        dispatch = transactions.dispatch
        def guarded_dispatch(*args, **kwargs):
            with patch.object(CatalogTraversal, "visit", side_effect=AssertionError("catalog check in dispatch")):
                return dispatch(*args, **kwargs)
        with patch.object(transactions, "dispatch", guarded_dispatch):
            posted = self.send(p, self.a, proposal(roots, 1), staged=objects).child
        # Count each authenticated detached copy once across catalog
        # preparation and action consumption. The reduced allowance can
        # hold the closure only if the action reuses the authenticated bytes.
        from contextlib import contextmanager
        from tempfile import gettempdir
        from reference.py.nacre_ref.node_stream import Reservations, Resources

        available = Resources(memory=1 << 32)
        planner = Reservations(lambda: available, gettempdir())
        hold = planner.hold
        peak = 0

        @contextmanager
        def watch(**request):
            nonlocal peak
            with hold(**request):
                peak = max(peak, planner._used[0])
                yield

        with patch.object(planner, "hold", watch):
            measured = self.send(p, self.a, proposal(roots, 1), staged=objects, resources=planner).child
        self.assertEqual(measured.id, posted.id)
        del measured
        self.assertEqual(planner._used, [0, 0, 0])
        for allowed in (peak - 1, peak, peak + 1):
            with self.subTest(local_memory=allowed):
                available = Resources(memory=allowed)
                if allowed < peak:
                    with self.assertRaises(Pending):
                        self.send(p, self.a, proposal(roots, 1), staged=objects, resources=planner)
                else:
                    recovered = self.send(p, self.a, proposal(roots, 1), staged=objects, resources=planner).child
                    self.assertEqual(recovered.id, posted.id)
                    del recovered
                self.assertEqual(planner._used, [0, 0, 0])

        book = posted.book.copy()
        pid = book.proposals[1].id
        completion = book.staged[pid]
        assert len(completion.visits) == 7334
        visits = b"".join(u8(kind) + digest + u64(length) for (kind, digest), length in completion.visits)
        assert H("upgrade-spec", visits).hex() == "134fc9db1f191e699c9eeab4b4dde834b2f6aedda25cc610247b935f5d40e9b8"
        assert len(completion.catalog.entries[0]) == 300
        removed = p.book.exams.base.entries[0][-1]
        assert list(completion.difference()) == [(removed.family, (0, removed.problem), None)]
        action = proposal(roots, 1)
        first = self.tx(p, self.a, action, (self.a.account, 0))
        second = replace(self.tx(p, self.a, action), sender=replace(first.sender, nonce=first.sender.nonce + 1))
        postings = upgrade.Postings(self.net, objects, p.rules, p.book)
        prefetched = []
        visit = CatalogTraversal.visit
        def record(traversal, key, raw):
            prefetched.append(key)
            return visit(traversal, key, raw)
        with patch.object(CatalogTraversal, "visit", record), patch.object(transactions, "dispatch", guarded_dispatch):
            rolled, results = transactions.settle(
                p.book, (first.signed(self.a), second.signed(self.a)), p.net, p.height + 1,
                parent=p, postings=postings)
        assert [bill["status"] for bill in results["bills"]] == [1, 0]
        assert rolled.proposals[1].id == pid
        assert prefetched == [key for key, _ in completion.visits if 24 <= key[0] <= 30]
        assert tuple(postings.stage.attempted.items()) == completion.visits
        repeat = upgrade.Postings(self.net, objects, p.rules, book)
        repeat.prepare(book, proposal(roots, 1).proposal, p.rules)
        with patch("reference.py.nacre_ref.staging.CatalogTraversal.visit",
                   side_effect=AssertionError("repeated catalog structure check")):
            checked = validate(repeat, book, p, proposal(roots, 1).proposal, p.rules)
            assert tuple(repeat.stage.attempted.items()) == checked.visits == completion.visits
            repeat.stage = upgrade.Stage(completion.stage_usage)
            repeat.stage.charge((43, Z), 1)
            with self.assertRaisesRegex(upgrade.StageOverflow, "block cap"):
                validate(repeat, book, p, proposal(roots, 1).proposal, p.rules)
        # Advance the voting/repayment events at a private checkpoint, keeping
        # activation itself on the wire and deriving its inputs from the posting.
        for height in sorted({h for h, _ in book.due}):
            assert book.begin(height, None) == 0
        upgrade.start(book, 4033)
        upgrade.finish(book, 6048, [(2, 100)], 2)
        assert upgrade.due(book, 6049) == 0 and book.proposals[1].activation == 8065
        boundary = posted
        for height in range(8049, 8065):
            n = height - posted.height
            boundary = replace(posted, book=book, ids=posted.ids+(posted.id,)*n,
                               times=posted.times+(posted.times[-1],)*n, work=posted.work+(8,)*n, previous=boundary)
        observations = tuple(capacity.Observation(h, (0, 0, 0, 0)) for h in range(7921, 8065))
        boundary = replace(boundary, controller=capacity.Controller(8064, pending=observations))
        def activate(parent, outcome, staged=None):
            tx = Transition(pid, None, outcome, parent.rules if outcome else rid, parent.model.id, parent.minimum)
            body = Body(transition=H("transition", tx.encode()))
            return replay(self.net, parent, body.encode(), producer=self.producer, staged=staged).child
        with patch("reference.py.nacre_ref.staging.CatalogTraversal.visit",
                   side_effect=AssertionError("repeated catalog structure check")):
            active = activate(boundary, 0)
        assert active.header.pool == base and active.rules == rid and not active.book.staged
        assert active.book.active_data[33, reward_id] == reward
        assert active.supply == boundary.supply + rewards.BLOCK_PAY
        assert active.book.total == active.supply and active.book.accounts[self.a.account].locked == 0
        recovered = book.copy()
        del recovered.staged[pid]
        rebuilt = activate(replace(boundary, book=recovered), 0, objects)
        assert rebuilt.id == active.id and rebuilt.book.active_data == active.book.active_data
        drift = book.copy()
        drift.exams.posts = drift.exams.posts.copy()
        drift.exams.posts.arrays.add(tuple(book.staged[pid].catalog.entries[0][0].data))
        failed = activate(replace(boundary, book=drift), 1)
        assert failed.header.pool == self.net.pool and failed.rules == p.rules
        assert not failed.header.item_count and pid in failed.book.upgrade_receipts

        # A committed unknown Problem is decisive before its absent Source
        # and before any Source, Document or Blob on the next frontiers.
        original = p.book.exams.base.entries[0][0]
        malformed = V2 + original.family + seq([Z]) + u8(25)
        bad_problem = H("exam-problem", malformed)
        shard = V2 + u8(0) + seq([original.family + bad_problem] +
                                 [entry.family + entry.problem for entry in p.book.exams.base.entries[0][1:-1]])
        bad_shard = H("exam-shard", shard)
        changed_rule = successor
        bad_pool_raw = changed.replace(sid, bad_shard)
        bad_pool = H("exam-pool", bad_pool_raw)
        successor = changed_rule.replace(base, bad_pool)
        rid = H("rules", successor)
        roots = {rid, *(successor[i:i+32] for i in range(34, 290, 32))}
        objects.update({(41, rid): successor, (30, bad_pool): bad_pool_raw,
                        (28, bad_shard): shard, (27, bad_problem): malformed})
        bad_action = proposal(roots, 1)
        first_pin, missing, _ = sorted(key for key in objects if key[0] == 35)
        absent = {key: raw for key, raw in objects.items() if key != missing}
        earlier = upgrade.Postings(self.net, absent, p.rules, p.book)
        earlier.prepare(p.book, bad_action.proposal, p.rules)
        with self.assertRaises(Pending):
            validate(earlier, p.book, p, bad_action.proposal, p.rules)
        assert next(reversed(earlier.stage.attempted)) == first_pin
        assert earlier.stage.attempted[first_pin] == len(objects[first_pin])
        assert not any(key[0] == 27 for key in earlier.stage.attempted)

        # A failed earlier action leaves the proposal entirely unattempted.
        skipped = self.tx(p, self.a, (self.a.account, 0), bad_action)
        postings = upgrade.Postings(self.net, absent, p.rules, p.book)
        unchanged, results = transactions.settle(p.book, (skipped.signed(self.a),), p.net, p.height + 1,
                                                  parent=p, postings=postings)
        assert results["bills"][0]["status"] == 1
        assert not postings.stage.attempted and not unchanged.proposals

        postings = upgrade.Postings(self.net, objects, p.rules, p.book)
        postings.prepare(p.book, bad_action.proposal, p.rules)
        with self.assertRaisesRegex(ValueError, "problem kind"):
            validate(postings, p.book, p, bad_action.proposal, p.rules)
        attempted = list(postings.stage.attempted)
        assert attempted[-1] == (27, bad_problem) and not any(24 <= k <= 26 for k, _ in attempted)
        assert [key for key in attempted if key[0] == 27] == sorted(
            (27, digest) for (kind, digest) in (_active(self.net, p.book) | objects)
            if kind == 27 and digest <= bad_problem and digest not in (original.problem, removed.problem))
        self.send(p, self.a, bad_action, status=1, staged=objects)

    def test_auth_changes_and_session(self):
        from reference.py.nacre_ref.authority import ChangeAuthority
        p = funded(amount=1000000000)
        scope = (self.b.public+NONE+u64(40)+seq([Z+u128(10000000)])+option(seq([self.producer.account]))
                 +u64((1 << 48)+1)+u16(0)+seq([]))
        p = self.send(p, self.a, ChangeAuthority(3, scope)).child
        address = self.a.account
        assert p.book.sessions[address, 0].public == self.b.public
        def use(p, action):
            tx = self.tx(p, self.a, action)
            tx = replace(tx, sender=replace(tx.sender, session=0))
            return replay(self.net, p, Body(transactions=(tx.signed(self.b),)).encode(), producer=self.producer)
        failed = use(p, (self.b.account, 1))
        assert failed.transactions["bills"][0]["status"] == 1
        ok = use(p, (self.producer.account, 100000))
        assert ok.transactions["bills"][0]["status"] == 0
        assert ok.child.book.sessions[address, 0].ring[3] == (3, ok.burned+100000)
        with self.assertRaisesRegex(ValueError, "session action"):
            use(p, market.MarketAction(25, u8(1)+u128(1)+u64(20)))
        recovery = u8(2)+self.a.rule+self.b.rule+u32(1)
        p = self.send(p, self.a, ChangeAuthority(2, recovery)).child
        with self.assertRaisesRegex(ValueError, "session scope"):
            use(p, (self.producer.account, 1))
        p = self.send(p, self.producer, ChangeAuthority(4, address+u32(0))).child
        assert not p.book.sessions
        tx = self.tx(p, self.a, ChangeAuthority(5, self.producer.rule))
        with self.assertRaisesRegex(ValueError, "recovery role"):
            self.send(p, self.a, tx.actions[0])
        signed = replace(tx, sender=replace(tx.sender, recovery=True)).signed(self.b)
        pending = replay(self.net, p, Body(transactions=(signed,)).encode(), producer=self.producer).child
        assert pending.book.accounts[address].pending_deposit
        cancelled = self.send(pending, self.a, ChangeAuthority(6, b"")).child
        assert cancelled.book.accounts[address].auth == recovery
        final = self.send(pending, self.b, ChangeAuthority(7, address)).child.book.accounts[address]
        assert final.auth == self.producer.rule and final.locked == 0 and final.epoch == 2

    def test_deferred_and_batch(self):
        from reference.py.nacre_ref.payments import Payment
        from hashlib import sha256
        p = funded()
        b = self.b.account
        money = Z+u128(1000)+b
        batch = Payment(1, Z+seq([b+u128(3), b+u128(0)]))
        failed = self.send(p, self.a, batch, status=1)
        assert failed.child.book.spendable(b) == p.book.spendable(b)
        bill, = failed.transactions["bills"]
        assert bill["units"] == bill["intrinsic"]+3000+2*64*(32+2211)
        for tag, fields, claim, payload in (
            (9, money+u64(3), 11, NONE),
            (10, money+u8(0)+sha256(b"Q").digest()+u64(4), 11, option(blob(b"Q"))),
            (13, money+self.producer.account+u64(4), 14, b""),
            (16, money+u64(1)+u64(3)+u64(2), 17, b""),
            (19, money+u64(2)+u64(1)+u64(2), 20, b""),
        ):
            q = self.send(p, self.a, Payment(tag, fields)).child
            key, = q.book.holdings
            assert key in q.book.holdings and b in q.book.blockers(q.height)
            who = self.a if claim == 14 else self.b
            result = self.send(q, who, Payment(claim, key+payload))
            assert not result.child.book.holdings and not result.child.book.accounts[self.a.account].locked
            credit = result.child.book.spendable(b)-p.book.spendable(b)+(result.burned if who is self.b else 0)
            assert credit == (2000 if tag == 19 else 1000)
        stream = self.send(p, self.a, Payment(16, money+u64(2)+u64(6)+u64(2))).child
        key, = stream.book.holdings
        partial = self.send(stream, self.b, Payment(17, key)).child
        assert partial.book.holdings[key].paid == 250
        assert not self.send(partial, self.a, Payment(18, key)).child.book.holdings

    def test_assets_and_names(self):
        from reference.py.nacre_ref.payments import Payment
        p = funded(amount=3000000000)
        register = Payment(28, string("abc")+u8(1))
        reverted = self.send(p, self.a, register, register, status=1)
        assert not reverted.transactions["extra"] and not reverted.child.book.accounts[self.a.account].locked
        named = self.send(p, self.a, register)
        assert named.transactions["extra"] == 1000000000
        q = self.send(named.child, self.a, Payment(30, string("abc")+self.b.account)).child
        assert {self.a.account, self.b.account} <= q.book.blockers(q.height)
        for unique in (False, True):
            kind = u8(1)+option(u64(1)) if unique else u8(0)+u8(6)+option(u128(1))
            created = self.send(p, self.a, Payment(32, kind+option(self.a.account)+Z)).child
            asset, = created.book.assets
            mint = Payment(33, asset+self.a.account+u128(1)+option(Z if unique else None))
            minted = self.send(created, self.a, mint).child
            self.send(minted, self.a, mint, status=1)
            tx = Payment(0, self.b.account+asset+u128(1))
            moved = self.send(minted, self.a, tx).child
            burned = self.send(moved, self.b, Payment(34, asset+u128(1))).child
            assert burned.book.assets[asset].outstanding == 0
            assert burned.book.assets[asset].issued == int(unique)
            ended = self.send(burned, self.a, Payment(35, asset+NONE)).child
            assert ended.book.assets[asset].authority is None
            self.send(ended, self.a, mint, status=1)


class InternalScoring(TestCase):
    def test_integer_main_layers(self):
        from reference.py.nacre_ref.scorer import Tiny
        from reference.py.nacre_ref.forward import mix
        pre, post, cols = mix([0]*24)
        assert pre == [536871986]*4 and post == [1 << 30]*4 and cols == [[268435188]*4]*4
        old, _ = apply(Model(), fixture(0))
        def op(name, *coords):
            return Op(0, cell(TINY, name, *coords), (ONE,))
        extra = (op("norm.weight", 1), op("lm_head.weight", 1, 1))
        for layer in (0, 3):
            prefix = f"layers.{layer}."
            attn = prefix+"self_attn."
            ops = [*extra, op(prefix+"input_layernorm.weight", 0), op(attn+"o_proj.weight", 1, 0)]
            if layer == 0:
                for key in "qkv":
                    ops.extend([op(attn+key+"_proj.weight", 0, 0), op(attn+key+"_conv1d.weight", 0, 0, 3)])
                ops.append(op(attn+"o_norm.weight", 0))
            else:
                ops.extend([op(attn+"kv_a_proj_with_mqa.weight", 0, 0), op(attn+"kv_a_layernorm.weight", 0),
                            op(attn+"kv_b_proj.weight", TINY.u, 0)])
            model, _ = apply(old, Edit(2, tuple(ops), RECIPE))
            scorer = Tiny(model)
            assert scorer.causal and scorer.predict([0]).logits[1] > 0
            ids = [0, 0, 1, 2, 0, 0, 1, 1]
            assert scorer.score(ids, 2) == sum(scorer.predict(ids[:i]).loss(ids[i]) for i in range(2, len(ids)))
            result, _ = scorer.generate(ids, 4, Z)
            for i, token in enumerate(result):
                assert token == scorer.predict(ids+result[:i]).choose(Z, i)
        for layer, ff in ((0, "mlp."), (1, "mlp.shared_experts.")):
            prefix = f"layers.{layer}."
            base = prefix+ff
            ops = (*extra, op(prefix+"post_attention_layernorm.weight", 0),
                   op(base+"gate_proj.weight", 0, 0), op(base+"up_proj.weight", 0, 0),
                   op(base+"down_proj.weight", 1, 0))
            model, _ = apply(old, Edit(2, ops, RECIPE))
            scorer = Tiny(model)
            assert not scorer.causal and scorer.predict([0]).logits[1] > 0
            assert not scorer.predict([1]).logits
