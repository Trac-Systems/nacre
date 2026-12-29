"""Registered prefixes and score backing through the Python admission paths."""
from dataclasses import replace
from functools import cache
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import admission, capacity, grants, replay
from reference.py.nacre_ref.authority import ChangeAuthority
from reference.py.nacre_ref.consensus import Accepted, Body, Improvement, PROFILE_TEST_NET, Session, TestHeader, V7
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.edits import ALLOCATE, RELEASE, WIDEN, Change, Edit, Op, fixture
from reference.py.nacre_ref.ledger import Account
from reference.py.nacre_ref.model import HEAD, Model, Region
from reference.py.nacre_ref.nbe import H, MAX_U128, Reader, V1, V2, root, seq, u32
from reference.py.nacre_ref.network import state
from reference.py.nacre_ref.outcome import BASE_ROWS, Plan
from reference.py.nacre_ref.scorer import Work
from reference.py.nacre_ref.transactions import MiningClose, MiningGrantAction, Participant, Tx
from reference.py.tests.checkpoints import advance, fake_work, funded, network
from reference.py.tests import test_node_framing as framing, test_node_selection as activation_fixture
from reference.py.tests.test_mined_replay import authority, commitment, opening, restamp
from reference.py.tests.test_node_arithmetic import verdict_rows
from reference.py.tests.test_edits import RECIPE
from reference.py.tests.test_grants import score_header


@cache
def paid_checkpoint():
    parent = funded(height=100)
    return replace(parent, reset=parent.height, last_transition=parent.height)


def checked_state(parent, book, *, model=None, minimum=None):
    child = parent if model is None else replace(parent, model=model)
    raw = state(None, network().upgrade, child.minimum if minimum is None else minimum, book, book.total)
    return replace(child, book=book, state=raw)


def submit(parent, *records, txs=(), **signer):
    net = network()
    wire = Body(tuple(sorted(commit.encode() for commit in records)), txs).encode()
    return replay.replay(net, parent, wire, producer=net.keys["producer"], **signer)


def signed_commit(anchor, key, edit, *, sponsor=None, **changes):
    draft = commitment(anchor, key, edit, initial=False)
    if sponsor is not None:
        changes["payer"] = sponsor.account
    draft = restamp(replace(draft, **changes))
    return replace(draft, auth=authority(key, anchor.net, "commit-sign", draft.core, initial=False),
                   sponsor=authority(sponsor, anchor.net, "commit-pay", draft.core, initial=False) if sponsor else None)


def single_replace(profile, column=0):
    region = Region(profile.ordinals[HEAD], ((0, 1), (column, column + 1)))
    return Edit(2, (Op(0, region, (0x3f800000,)),), RECIPE, version=V2)


def prefix(parent, candidates):
    """Build signed openings on consecutive model states without claiming measured scores."""
    terms = replay.landing(parent)
    view, draw, (_, ends, _) = replay.context(parent, terms.trial)
    priority = {entry.commit.id: admission.priority(entry, draw.seed) for entry in parent.registrations}
    candidates = sorted(candidates, key=lambda row: priority[row[0].id])
    anchor = parent.ancestor(terms.trial.anchor_height)
    model, locks, claims, payloads = parent.model, [], [], {}
    for commit, author, edit, quality, credit in candidates:
        payload = edit.payload(capacity_exponent=1)
        pid = H("edit-payload", payload)
        draft = admission.Reveal(parent.net, terms.anchor, terms.trial.a, terms.trial.j, commit.id,
                                 commit.author, draw.id, bytes(32), pid, len(payload), 0, b"", terms.policy)
        auth = authority(author, parent.net, "reveal-sign", draft.core, initial=False)
        model, _ = edit.apply(model, anchor.height, commit.declared.raw, anchor=anchor.model.profile,
                              prior=locks, capacity_exponent=1)
        lock, _ = admission.preflight_declaration(commit.declared, anchor.model.profile, anchor.height,
                                                  capacity.edit_limits(terms.capacity), lambda _: None)
        locks.append(lock)
        claims.append(Accepted(replace(draft, auth=auth).encode(), quality, credit, quality + credit, model.id))
        payloads[pid] = payload
    improvement = Improvement(terms.anchor, terms.trial.a, terms.trial.j, terms.trial.s,
                              parent.ids[terms.trial.s], draw.seed, view.id, draw.id, ends,
                              root(commit.id for commit, *_ in candidates), tuple(claims))
    return improvement, payloads, terms


class AdmissionAndRegular(TestCase):
    @fake_work()
    def test_paid_registration_group_keeps_old_units_through_cut_and_skips_empty(self):
        anchor = paid_checkpoint()
        anchor = replace(anchor, controller=replace(anchor.controller, capacity=capacity.Capacity(registrations=1)))
        producer = network().keys["producer"]
        keys = [TestKey(bytes([i]) * 32, bytes([i + 1]) * 32) for i in range(10, 28, 2)]
        book = anchor.book.copy()
        book.accounts.update((key.account, Account(0, key.rule)) for key in keys)
        anchor = checked_state(anchor, book)
        edit = single_replace(anchor.model.profile)
        empty = admission.Declaration.read(Reader(V2 + bytes(1) + anchor.height.to_bytes(8, "little") + bytes(2)),
                                           capacity.edit_limits(capacity.Capacity()))
        commits = [signed_commit(anchor, key, edit, sponsor=producer, **({"declared": empty, "fee": 1000}
                                 if i == 0 else {})) for i, key in enumerate(keys)]
        first = submit(anchor).child
        live = replace(first, controller=replace(first.controller, capacity=capacity.Capacity()))
        for n in (7, 8, 9):
            with self.subTest(count=n):
                if n == 9:
                    with self.assertRaisesRegex(ValueError, "registration group limit"):
                        submit(live, *commits[:n])
                    continue
                result = submit(live, *commits[:n])
                self.assertEqual(result.fees, (n - 1) * 1100)
                self.assertEqual({row.commit.id for row in result.child.registrations},
                                 {commit.id for commit in commits[1:n]})
        paid = result.child
        expired = advance(paid, anchor.height + 18)
        control = advance(first, anchor.height + 18)
        self.assertEqual(expired.registrations, ())
        self.assertEqual(expired.book.spendable(producer.account), control.book.spendable(producer.account) - 7700)

    @fake_work()
    def test_rank_65_uses_live_data_units_and_fails_keyless(self):
        anchor = paid_checkpoint()
        author = network().keys["author-a"]
        anchor = replace(anchor, controller=replace(anchor.controller, capacity=capacity.Capacity(data=1)))
        region = Region(anchor.model.profile.ordinals[HEAD], ((0, 1), (0, 1)))
        for rank in (63, 64, 65):
            with self.subTest(rank=rank):
                factors = (0x3f800000,) + (0,) * (rank - 1)
                edit = Edit(1, (Op(1, region, factors, rank=rank, right=factors, scale=0x3f800000),),
                            RECIPE, version=V2)
                # The declaration does not carry rank. Bind the real wider payload in the signed record.
                payload = edit.payload(capacity_exponent=1)
                frame = single_replace(anchor.model.profile)
                terms = replay.trial_context(anchor, anchor.height + 1, anchor.book)
                hidden = admission.hide_payload(anchor.net, anchor.id, terms.trial.a, terms.trial.j,
                                                author.account, bytes(32), H("edit-payload", payload))
                commit = signed_commit(anchor, author, frame, hidden=hidden)
                admitted = submit(anchor, commit)
                self.assertEqual(admitted.fees, 1100)
                parent = advance(admitted.child, anchor.height + 17)
                u, payloads, terms = prefix(parent, ((commit, author, edit, 5000, 0),))
                reduced = replace(parent, controller=replace(parent.controller, capacity=capacity.Capacity()))
                for candidate, keyless in ((reduced, False), (parent, True), (parent, False)):
                    if rank == 65 and (candidate is reduced or keyless):
                        with self.assertRaisesRegex(ValueError, "rank"):
                            replay.regular(candidate, candidate.book, u, payloads, terms, full=keyless, row_bytes=54856)
                    else:
                        selected = replay.regular(candidate, candidate.book, u, payloads, terms,
                                                  full=keyless, row_bytes=54856)
                        self.assertEqual(selected.usage.rank, rank)
                        self.assertEqual(selected.one_unit, keyless)
                self.assertEqual(parent.book.spendable(author.account), anchor.book.spendable(author.account) - 1100)
                self.assertEqual(parent.model.id, anchor.model.id)

    @fake_work()
    def test_session_fee_is_burned_once_and_revocation_in_landing_tx_is_later(self):
        anchor = paid_checkpoint()
        author, producer = (network().keys[name] for name in ("author-a", "producer"))
        session_key = TestKey(b"s" * 32, b"t" * 32)
        book = anchor.book.copy()
        edit = replace(fixture(0), version=V2)
        unsigned = commitment(anchor, author, edit, initial=False)
        fee = unsigned.fee
        slot = book.install_session(author.account, Session(session_key.public, 0, anchor.height + 32,
                                    (1 << 48) | (1 << 49), fee), anchor.height)
        anchor = checked_state(anchor, book)

        def session_auth(purpose, core):
            return V1 + b"\1" + u32(slot[1]) + b"\0" + seq([session_key.witness(anchor.net, purpose, core)])

        commit = replace(unsigned, auth=session_auth("commit-sign", unsigned.core))
        registered = submit(anchor, commit)
        self.assertEqual(registered.fees, fee)
        self.assertEqual(sum(amount for _, amount in registered.child.book.sessions[slot].ring), fee)
        parent = advance(registered.child, anchor.height + 17)
        body, payloads = opening(parent, commit, author, edit, initial=False)
        improvement = body.improvement
        accepted, = improvement.edits
        terms = replay.landing(parent)
        reveal = admission.Reveal.decode(accepted.opening, terms.admission)
        reveal = replace(reveal, auth=session_auth("reveal-sign", reveal.core))
        body = replace(body, improvement=replace(improvement, edits=(replace(accepted, opening=reveal.encode()),)))
        revoke = ChangeAuthority(4, author.account + u32(slot[1]))
        def tx(at):
            return Tx(parent.net, Participant(author.account), (revoke,), 1000000, 0, at).signed(author)

        landed = replay.replay(network(), parent, replace(body, transactions=(tx(parent.height + 1),)).encode(),
                               payloads, producer=producer)
        self.assertEqual(landed.transactions["bills"][0]["status"], 0)
        self.assertFalse(slot in landed.child.book.sessions)
        self.assertEqual(landed.fees, 0)
        self.assertEqual(sum(amount for _, amount in parent.book.sessions[slot].ring), fee)

        early_parent = parent.previous
        early = submit(early_parent, txs=(tx(parent.height),)).child
        self.assertFalse(slot in early.book.sessions)
        # The draw block and branch-bound delay precede this early revocation.
        self.assertEqual(early.ids[terms.trial.s], parent.ids[terms.trial.s])
        with self.assertRaisesRegex(ValueError, "session scope"):
            replay.replay(network(), early, body.encode(), payloads, producer=producer)

    @fake_work()
    def test_sponsor_must_authorize_at_start_and_at_actual_enrollment(self):
        anchor = paid_checkpoint()
        author, sponsor = (network().keys[name] for name in ("author-a", "producer"))
        rotated = TestKey(b"x" * 32, b"y" * 32)
        edit = replace(fixture(0), version=V2)
        old = signed_commit(anchor, author, edit, sponsor=sponsor)
        new = replace(old, sponsor=authority(rotated, anchor.net, "commit-pay", old.core, initial=False))
        rotation = Tx(anchor.net, Participant(sponsor.account), (ChangeAuthority(2, rotated.rule),),
                      1000000, 0, anchor.height + 1).signed(sponsor)
        after = submit(anchor, txs=(rotation,))
        self.assertEqual(after.transactions["bills"][0]["status"], 0)
        self.assertEqual(after.child.book.accounts[sponsor.account].auth, rotated.rule)
        for commit in (old, new):
            rejected = submit(after.child, commit)
            self.assertEqual((rejected.fees, rejected.child.registrations), (0, ()))
        control = submit(submit(anchor).child, old)
        self.assertEqual((control.fees, control.child.registrations[0].commit), (old.fee, old))

        # A sponsor rotation in the enrollment block comes after the fee.
        enrolled = submit(anchor, old, txs=(rotation,))
        self.assertEqual((enrolled.fees, enrolled.child.registrations[0].commit), (old.fee, old))
        parent = advance(enrolled.child, anchor.height + 17)
        body, payloads = opening(parent, old, author, edit, initial=False)
        with self.assertRaises(ValueError):
            replay.regular(parent, parent.book, body.improvement, payloads, replay.landing(parent))

    @fake_work()
    def test_growing_prefix_forward_exact_and_shortest_field_recovery(self):
        anchor = paid_checkpoint()
        author = network().keys["author-a"]
        edit = replace(fixture(0), version=V2, kind=0, changes=(
            Change(WIDEN, 0, 64), Change(WIDEN, 0, 80)))
        commit = signed_commit(anchor, author, edit)
        profile = anchor.model.profile
        for change in edit.changes:
            profile = change.transform(profile)
        child_work = Work(Model(profile))
        panel = sum(child_work.panel().values())
        service = max(replay.parent_service(anchor), child_work.service(32767))
        threshold = 2 * panel + (1 << 30) + service
        self.assertLess(capacity.keep(*capacity.layout_prices(anchor.model.profile)), threshold)
        for budget in (threshold - 1, threshold, threshold + 1):
            with self.subTest(budget=budget):
                rules = replace(anchor.controller.rules, score_unit=budget)
                p = replace(anchor, controller=replace(anchor.controller, rules=rules))
                result = submit(p, commit)
                self.assertEqual(len(result.child.registrations), int(budget >= threshold))
                self.assertEqual(result.fees, commit.fee if budget >= threshold else 0)

        rules = replace(anchor.controller.rules, score_unit=threshold - 1)
        p = replace(anchor, controller=replace(anchor.controller, rules=rules, capacity=capacity.Capacity(score=1)))
        admitted = submit(p, commit)
        self.assertEqual(admitted.fees, commit.fee)
        parent = advance(admitted.child, anchor.height + 17)
        u, payloads, terms = prefix(parent, ((commit, author, edit, 5000, 0),))
        cut = replace(parent, controller=replace(parent.controller, capacity=capacity.Capacity()))
        with self.assertRaisesRegex(ValueError, "forward work"):
            replay.regular(cut, cut.book, u, payloads, terms)
        self.assertEqual(replay.regular(parent, parent.book, u, payloads, terms).model.profile, profile)

        for length in (262143, 262144, 262145):
            with self.subTest(shortest=length):
                rules = replace(anchor.controller.rules, position_unit=1)
                p = replace(anchor, controller=replace(anchor.controller, rules=rules,
                                                       capacity=capacity.Capacity(positions=6)))
                # Isolate one-unit raw-byte room without allocating a long field in the tiny model.
                with patch.object(replay, "shortest_field", return_value=length):
                    result = submit(p, commit)
                self.assertEqual(len(result.child.registrations), int(length <= 262144))

    @fake_work()
    def test_stale_write_fails_after_an_earlier_registered_edit_lands(self):
        anchor = network().parent
        a, b = (network().keys[name] for name in ("author-a", "author-b"))
        producer = network().keys["producer"]
        edit = replace(fixture(0), version=V2)
        c1 = commitment(anchor, a, edit)
        first = submit(anchor, c1).child
        c2 = commitment(first, b, edit)
        both = submit(first, c2).child
        p = advance(both, 17)
        body, payloads = opening(p, c1, a, edit)
        success = replay.replay(network(), p, body.encode(), payloads, producer=producer).child
        omitted = submit(p).child
        next_body, payloads = opening(omitted, c2, b, edit)
        terms = replay.landing(omitted)
        selected = replay.regular(omitted, omitted.book, next_body.improvement, payloads, terms)
        self.assertEqual(selected.entries[0].commit.id, c2.id)
        self.assertEqual(selected.pairs[0].before.id, omitted.model.id)
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            replay.regular(success, success.book, next_body.improvement, payloads, replay.landing(success))
        self.assertEqual(success.model.id, selected.model.id)
        self.assertEqual(omitted.model.id, anchor.model.id)

    @fake_work()
    def test_credit_and_demand_follow_the_actual_prefix_and_omissions(self):
        anchor = paid_checkpoint()
        a, b = (network().keys[name] for name in ("author-a", "author-b"))
        profile = anchor.model.profile
        blocks = list(profile.configs)
        slots = blocks[-1].slots
        slot = slots[-1][0] + 1
        blocks[-1] = replace(blocks[-1], slots=slots + ((slot, False), (slot + 1, False)))
        model = Model(profile.reconfigure(blocks))
        book = anchor.book.copy()
        book.settings = {**book.settings, (4, "CellsPerTick"): (1, *book.settings[4, "CellsPerTick"][1:])}
        anchor = replace(anchor, controller=replace(anchor.controller, capacity=capacity.Capacity(score=1)))
        anchor = checked_state(anchor, book, model=model, minimum=model.size)

        allocate = Change(ALLOCATE, profile.z, profile.configs[profile.z].slots[-1][0] + 1)
        grow = replace(single_replace(allocate.transform(model.profile)), kind=0, changes=(allocate,))
        shrink = Edit(4, (), RECIPE, changes=(Change(RELEASE, None, slot), Change(RELEASE, None, slot + 1)))
        c1, c2 = signed_commit(anchor, a, grow), signed_commit(anchor, b, shrink)
        enrolled = submit(anchor, c1).child
        parent = advance(submit(enrolled, c2).child, anchor.height + 17)
        u, payloads, terms = prefix(parent, ((c1, a, grow, 8000, 0), (c2, b, shrink, 4000, 785)))
        selected = replay.regular(parent, parent.book, u, payloads, terms)
        before, after = selected.pairs
        self.assertEqual((before.before.size, before.after.size, after.before.size, after.after.size),
                         (model.size, model.size + 785, model.size + 785, model.size - 785))
        stats = [{"guards_pass": True, "D": 8000, "threshold": 4295},
                 {"guards_pass": True, "D": 4000, "threshold": 4785, "quality_pass": False}]
        table = SimpleNamespace(statistics=lambda _: stats)
        for demand in (12784, 12785, 12786):
            with self.subTest(demand=demand):
                def judge(claims=u, low=parent.minimum):
                    return replay.regular_decision(selected, claims, table, parent.book, low, demand)

                if demand == 12786:
                    with self.assertRaisesRegex(ValueError, "demand"):
                        judge()
                    continue
                facts, total, low = judge()
                self.assertEqual(([fact[2] for fact in facts], total, low), ([8000, 4785], 12785, model.size - 785))
                for field in ("quality", "credit", "gain"):
                    bad = replace(u.edits[1], **{field: getattr(u.edits[1], field) + 1})
                    with self.assertRaisesRegex(ValueError, "quality|gain and credit"):
                        judge(replace(u, edits=(u.edits[0], bad)))

        for ticks in (784, 785, 786):
            stats[1]["threshold"] = 4000 + ticks
            if ticks > 785:
                with self.assertRaisesRegex(ValueError, "quality"):
                    replay.regular_decision(selected, u, table, parent.book, parent.minimum, 1)
            else:
                self.assertEqual(replay.regular_decision(selected, u, table, parent.book, parent.minimum, 1)[1], 12785)

        # Omitting growth gives the release a different pre-state, endpoint and credit.
        u2, payloads, terms = prefix(parent, ((c2, b, shrink, 0, 1570),))
        omitted = replay.regular(parent, parent.book, u2, payloads, terms)
        self.assertEqual((len(omitted.pairs), omitted.pairs[0].number, omitted.pairs[0].before.id), (1, 1, model.id))
        self.assertEqual(omitted.model.size, model.size - 1570)
        claim, = u2.edits
        for quality in (-1, 0, 1):
            table = SimpleNamespace(statistics=lambda _: [
                {"guards_pass": True, "D": quality, "threshold": 1, "quality_pass": quality == 1}])
            changed = replace(u2, edits=(replace(claim, quality=quality, gain=1570 + quality),))
            if quality < 0:
                with self.assertRaisesRegex(ValueError, "quality gain"):
                    replay.regular_decision(omitted, changed, table, parent.book, parent.minimum, 1)
            else:
                self.assertEqual(replay.regular_decision(omitted, changed, table, parent.book, parent.minimum, 1)[1],
                                 1570 + quality)
        zero = SimpleNamespace(statistics=lambda _: [{"guards_pass": True, "D": 0, "threshold": 1}])
        for low in (omitted.model.size - 1, omitted.model.size, omitted.model.size + 1):
            with self.subTest(low=low):
                if low <= omitted.model.size:
                    with self.assertRaisesRegex(ValueError, "quality gain"):
                        replay.regular_decision(omitted, u2, zero, parent.book, low, 1)
                else:
                    exact = replace(u2, edits=(replace(claim, credit=1, gain=1),))
                    self.assertEqual(replay.regular_decision(omitted, exact, zero, parent.book, low, 1)[1:],
                                     (1, omitted.model.size))
        self.assertEqual(parent.model.id, model.id)

        # Even with an admissible release's rows, reversing the signed list breaks priority.
        wrong = replace(u, edits=tuple(reversed(u.edits)), registration_root=root((c2.id, c1.id)))
        both_payloads = {H("edit-payload", edit.payload()): edit.payload() for edit in (grow, shrink)}
        with self.assertRaisesRegex(ValueError, "subsequence"):
            replay.regular(parent, parent.book, wrong, both_payloads, terms)
        with self.assertRaisesRegex(ValueError, "keyless comparison"):
            replay.regular(parent, parent.book, u, both_payloads, terms, full=True, row_bytes=2 * 54856)


class ScoreBacking(TestCase):
    def test_wide_header_requires_context_and_binds_the_full_signed_prefix(self):
        owner = b"p" * 32
        miner = TestKey(b"m" * 32, b"n" * 32)
        grant_id = b"g" * 32
        principal = 1000000
        grant = grants.Grant(owner, grant_id, 3, miner.public, principal + 1, principal)
        parent = grants.Backing(grant, 3)
        rows_per_pair = BASE_ROWS + 560

        def scored(rows, bond):
            old = score_header(10, owner, rows=rows, bond=bond, net=PROFILE_TEST_NET)
            return grants.ScoreHeader.decode(V7 + old.prefix[2:], policy=1)

        def proof_for(header):
            return grants.MiningProof(grant_id, miner.witness(header.net, "score-attest", header.prefix + grant_id))

        for rows in (rows_per_pair - 1, rows_per_pair, rows_per_pair + 1):
            header = scored(rows, principal)
            with self.subTest(rows=rows):
                check = lambda: grants.check_mode(header, proof_for(header), 385802, 0, 1,
                                                 comparisons=1, rows_per_comparison=rows_per_pair)
                if rows == rows_per_pair:
                    self.assertEqual(check(), "backed")
                else:
                    with self.assertRaisesRegex(ValueError, "row count"):
                        check()
        wide = scored(rows_per_pair, 0)
        with self.assertRaisesRegex(ValueError, "row count"):
            grants.check_mode(wide, None, 385802, 0, 1, admission.Usage(), one_unit_framing=True)
        self.assertEqual(grants.check_mode(wide, None, 385802, 0, 1, admission.Usage(), comparisons=1,
                                           rows_per_comparison=rows_per_pair, one_unit_framing=True), "full")
        with self.assertRaisesRegex(ValueError, "keyless comparison"):
            grants.check_mode(scored(rows_per_pair * 2, 0), None, 385802, 0, 1, admission.Usage(),
                              comparisons=2, rows_per_comparison=rows_per_pair, one_unit_framing=True)

        header = scored(rows_per_pair, principal)
        template = network().parent
        # The nonce comes after the signed prefix and proof in the actual 3997-byte header.
        base = TestHeader(PROFILE_TEST_NET, template.id, 10, template.id, 1, 1, owner, *(b"r" * 32,) * 6,
                          0, root(()), root(()), root(()), rows_per_pair, b"q" * 32,
                          17180, 17180, 1, b"b" * 32, principal)
        signed = replace(base, score_auth=proof_for(grants.ScoreHeader.decode(base.core, policy=1)))
        for nonce in (0, 1):
            wire = replace(signed, nonce=nonce).encode()
            self.assertEqual(len(wire), 3997)
            score = grants.ScoreHeader.decode(wire[:574], policy=1)
            self.assertEqual(grants.check_backing(score, signed.score_auth, principal, parent, parent), grant)
        self.assertNotEqual(signed.id, replace(signed, nonce=1).id)
        for changed in (replace(base, gain=base.gain + 1), replace(base, part_root=b"x" * 32)):
            with self.assertRaises(ValueError):
                grants.check_backing(grants.ScoreHeader.decode(changed.core, policy=1), signed.score_auth, principal, parent, parent)
        for side in ("parent", "post-Tx"):
            for free in (principal - 1, principal, principal + 1):
                variant = grants.Backing(replace(grant, free=free), 3)
                parents = (variant, parent) if side == "parent" else (parent, variant)
                with self.subTest(free=free, side=side):
                    if free < principal:
                        with self.assertRaisesRegex(ValueError, "mining grant backing"):
                            grants.check_backing(header, proof_for(header), principal, *parents)
                    else:
                        self.assertEqual(grants.check_backing(header, proof_for(header), principal, *parents), parents[1].grant)
        for wrong in (grants.Backing(replace(grant, owner=b"z" * 32), 3), grants.Backing(grant, 4),
                      grants.Backing(replace(grant, revoked=True), 3)):
            for pair in ((wrong, parent), (parent, wrong)):
                with self.assertRaisesRegex(ValueError, "mining grant backing"):
                    grants.check_backing(header, proof_for(header), principal, *pair)

        last_tip = MAX_U128 // 2 - 100000 - 385802
        for tip in (last_tip - 1, last_tip, last_tip + 1):
            flat = scored(0, 0)
            self.assertEqual(grants.check_mode(flat, None, 0, tip, 0), "rowless")
            if tip > last_tip:
                with self.assertRaisesRegex(ValueError, "score bond overflow"):
                    grants.check_mode(wide, None, 385802, tip, 1, admission.Usage(), comparisons=1,
                                      rows_per_comparison=rows_per_pair, one_unit_framing=True)
            else:
                self.assertEqual(grants.required_bond(385802, tip), 2 * (tip + 100000 + 385802))

    @fake_work()
    def test_backing_uses_real_tips_post_transaction_grant_and_restored_principal(self):
        net = network()
        parent = paid_checkpoint()
        author, producer = (net.keys[name] for name in ("author-a", "producer"))
        key = TestKey(b"b" * 32, b"c" * 32)
        setup = Tx(parent.net, Participant(producer.account), (MiningGrantAction(key.public, 1000000),),
                   400000, 0, parent.height + 1)
        anchor = submit(parent, txs=(setup.signed(producer),)).child
        edit = replace(fixture(0), version=V2)
        commit = commitment(anchor, author, edit, initial=False)
        parent = advance(submit(anchor, commit).child, anchor.height + 17)
        body, payloads = opening(parent, commit, author, edit, initial=False)
        funding = {"mining_key": key, "grant_id": setup.id}
        h = parent.height + 1
        checkpoint = parent.book.committed_root()
        for tip in (14197, 14198, 14199):
            tip_tx = Tx(parent.net, Participant(author.account), ((producer.account, 1),), 400000, tip, h)
            data = replace(body, transactions=(tip_tx.signed(author),)).encode()
            with self.subTest(tip=tip):
                if tip == 14199:
                    with self.assertRaisesRegex(ValueError, "mining grant backing"):
                        replay.replay(net, parent, data, payloads, producer=producer, **funding)
                    continue
                result = replay.replay(net, parent, data, payloads, producer=producer, **funding)
                grant = result.child.book.mining_grant(producer.account)
                self.assertEqual((result.gross, result.child.header.bond, grant.free, grant.locked),
                                 (385802, 1000000, 0, 1000000))
        header = result.child.header
        current = parent.book.mining_backing(producer.account)
        replacement = replay.replay(net, parent, body.encode(), payloads, producer=producer)
        self.assertEqual(replacement.child.delivery, result.child.delivery)
        score = grants.ScoreHeader.decode(header.core)
        loss = grants.settle_filing(score, header.id, header.score_auth, result.gross, 14198,
                                    grants.ScoreHeader.decode(replacement.child.header.core), replacement.child.id,
                                    author.account, True, current, current, ())
        self.assertEqual((loss.grant.free, loss.reporter_credit, loss.burned),
                         (0, (h + 100, author.account, 250000), 750000))

        close = Tx(parent.net, Participant(producer.account, nonce=1), (MiningClose(setup.id),), 400000, 0, h)
        close_body = replace(body, transactions=(close.signed(producer),)).encode()
        keyless = replay.replay(net, parent, close_body, payloads, producer=producer)
        self.assertEqual(keyless.transactions["bills"][0]["status"], 0)
        self.assertIsNone(keyless.child.book.mining_grant(producer.account))
        with self.assertRaisesRegex(ValueError, "mining grant backing"):
            replay.replay(net, parent, close_body, payloads, producer=producer, **funding)

        book = parent.book.copy()
        grant, events = grants.reserve_lock(current.grant, 1, h - 25, ())
        book.reserve_mining_bond(grant, events[0])
        due_return = checked_state(parent, book)
        self.assertEqual(due_return.book.mining_grant(producer.account).free, 999999)
        preview = replay.replay(net, due_return, body.encode(), payloads, producer=producer)
        self.assertEqual(preview.child.book.mining_grant(producer.account).free, 1000000)
        with self.assertRaisesRegex(ValueError, "mining grant backing"):
            replay.replay(net, due_return, body.encode(), payloads, producer=producer, **funding)
        self.assertEqual(parent.book.committed_root(), checkpoint)


class FrozenSchedule(TestCase):
    @fake_work()
    def test_isolated_wide_registration_cut_restore_and_actual_prefix(self):
        activation_fixture.CheckedSelection.setUpClass()
        history = activation_fixture.CheckedSelection()
        anchor = history.stage_height(history.boundary, history.activation(history.boundary, history.row))
        plan = Plan(16, (0,) * len(history.roster.families))
        anchor = replace(anchor, outcome_difficulty=replace(anchor.outcome_difficulty, plan=plan),
                         controller=replace(anchor.controller, capacity=capacity.Capacity(score=1)))
        book, trial, _, contexts = replay.start_block(anchor, None)
        terms = contexts[trial.a]
        edit = single_replace(anchor.model.profile)
        payload = edit.payload()
        payload_id = H("edit-payload", payload)
        declared = admission.Declaration.read(Reader(edit.declaration(anchor.height)),
                                              capacity.edit_limits(terms.capacity))
        hidden = admission.hide_payload(terms.net, terms.anchor, trial.a, trial.j, history.author.account, bytes(32),
                                        payload_id, policy=1)
        fee = admission.registration_fee(trial, len(declared.uses), rules=terms.admission)
        unsigned = restamp(admission.Commitment(terms.net, terms.anchor, trial.a, trial.j, terms.rules, terms.pool,
                           history.author.account, history.author.account, hidden, None, None, declared, fee, 0,
                           b"", policy=1))
        commit = replace(unsigned, auth=authority(history.author, terms.net, "commit-sign", unsigned.core,
                                                  initial=False))
        parsed = admission.read_registration_list(Reader(seq((commit.encode(),))), contexts, trial.a)
        body = Body((commit.encode(),), parsed_registrations=parsed)
        cut = replace(anchor, controller=replace(anchor.controller, capacity=capacity.Capacity()))
        cut_terms = replace(terms, capacity=cut.controller.capacity)
        cut_book = book.copy()
        skipped = replay.enroll_registrations(cut, cut_book, body, {trial.a: cut_terms})
        self.assertEqual((skipped.burned, skipped.skipped), (0, ((commit.id, "slot count"),)))

        admitted = replay.enroll_registrations(anchor, book, body, contexts)
        self.assertEqual((admitted.burned, admitted.skipped), (fee, ()))
        parent = checked_state(replace(history.stage_height(anchor), opened_trial=terms,
                                       registrations=admitted.state.live), book)
        while parent.height + 1 < trial.b:
            parent = history.stage_height(parent)
        u, payloads, terms = prefix(parent, ((commit, history.author, edit, 1 << 28, 0),))
        schedule = terms.schedule()
        rows = b"".join(framing.rows(schedule, 1))
        self.assertEqual(schedule.rows, 2824)
        wire = V7 + b"\0\0\0\1" + u.encode() + seq(framing.rows(schedule, 1))
        staged_header = framing.header(wire, item_count=schedule.rows, payloads=(payload,))
        staged_header = replace(staged_header, net=parent.net, genesis=parent.ids[0], parent=parent.id,
                                height=trial.b, bond=1000000)
        signer = TestKey(b"k" * 32, b"w" * 32)
        grant_id = b"g" * 32
        proof = grants.MiningProof(grant_id, signer.witness(parent.net, "score-attest", staged_header.core + grant_id))
        header = replace(staged_header, score_auth=proof)
        resources = replay.local_reservations()
        replay._decode_isolated_body(parent, wire, header, None, resources)
        for count in (2823, 2824, 2825):
            if count != schedule.rows:
                with self.assertRaisesRegex(ValueError, "item count"):
                    replay._decode_isolated_body(parent, wire, replace(header, item_count=count), None, resources)
            else:
                replay._decode_isolated_body(parent, wire, header, None, resources)
        cut = replace(parent, controller=replace(parent.controller, capacity=capacity.Capacity()))
        self.assertEqual((replay.prices(cut, terms=terms).slots, replay.prices(parent, terms=terms).slots), (0, 1))
        with self.assertRaisesRegex(ValueError, "length"):
            replay._decode_isolated_body(cut, wire, header, None, resources)
        with self.assertRaisesRegex(ValueError, "slot count"):
            replay.regular(cut, cut.book, u, payloads, terms)
        with self.assertRaisesRegex(ValueError, "keyless comparison framing"):
            replay.regular(parent, parent.book, u, payloads, terms, full=True, row_bytes=len(rows))
        selected = replay.regular(parent, parent.book, u, payloads, terms)
        pair, = selected.pairs
        self.assertEqual(pair.draw.schedule, schedule)
        bands = {(band.family.id, band.level): (band.quota, 0, 0) for band in schedule.bands}
        table = SimpleNamespace(iter_pair=lambda _: verdict_rows(pair, bands=bands))
        facts, gain, low = replay.regular_decision(selected, u, table, parent.book, parent.minimum, 17180)
        self.assertEqual((facts[0][0], gain, low), (commit.id, 1 << 28, parent.minimum))

        # Independent factor-1 work arithmetic on the two actual prefix layouts.
        base_draw = replace(pair.draw, schedule=Plan(0, plan.levels).schedule(history.roster))
        base_prices = replay.panel_prices((replace(pair, draw=base_draw),))
        scheduled_prices = replay.panel_prices((pair,))
        for model, small, scheduled in zip((pair.before, pair.after), base_prices, scheduled_prices, strict=True):
            work = Work(model)
            extra = sum(band.quota * (work.prefix(band.input_ids)
                        + 64 * (work.prefix(band.input_ids + 128) - work.prefix(band.input_ids)) + (1 << 28))
                        for band in schedule.bands)
            self.assertEqual(scheduled, small + extra)

        levels = (1, *plan.levels[1:])
        smaller = replace(terms, plan=Plan(8, levels))
        shape = smaller.schedule()
        maximum = sum(map(len, framing.rows(shape, 1, full=True)))
        self.assertEqual(maximum, 828664)
        allowance = 1048576 - maximum - 56
        for reveal_bytes in (allowance - 1, allowance, allowance + 1):
            candidates = replace(smaller, admission=replace(smaller.admission, reveal_bytes=reveal_bytes))
            self.assertEqual(replay.one_unit_framing(u, candidates, selected.entries[0],
                                                     maximum, parent.controller.rules), reveal_bytes <= allowance)
