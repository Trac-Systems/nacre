"""Controlled alternatives and faults on an isolated policy-1 test history.

The recipe re-signs and re-mines sibling landings on one checked parent, then
records only public inputs and the reference decisions for them:

* a valid landing with 2104 rows (all 32 launch families at scale 1),
* the same landing with one invented, parsable thinking ID in the child
  history of the last generated row, outside a controlled private sample,
* the same landing with a wrong first loss value,
* compact filings and the replacement blocks that carry them,
* ItemDispute 3 evidence and ComparisonProof 2 page and single-row replies,
* fork scenes for the finality pin, a losing filing, a level raise with a
  capacity cut, and a rollback across the v6 to v7 switch.

Spec: 06 §§Score disputes, Policy 1 replay, samples and disputes; 08 §6.5 and
Policy 1 compact filing; 11 §6.2; 12 §Policy 1 history for sync and rollback.

The history comes from the checked settlement fixtures. Their work is
the fixture SHA-256 work function, not RandomX, and the cut/raise scene injects
checked observations and controller state on the parent (a simulated clock).
Neither the blocks nor these pins are valid on a published network.

Run from ``reference/py`` with ``PYTHONPATH=../..``:
``python -B node_forks.py --write`` regenerates the vectors and
``python -B node_forks.py`` checks them.
"""

import argparse
import json
import sys
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from reference.py.nacre_ref import capacity, consensus, grants, outcome, proofs, replay, rewards, transactions
from reference.py.nacre_ref.consensus import V7
from reference.py.nacre_ref.nbe import H, list_branch, seq, u32, varint
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.node_stream import Resources
from reference.py.nacre_ref.records import transport_id
from reference.py.nacre_ref.node_samples import secrets
from reference.py.nacre_ref.scorer import F
from reference.py.nacre_ref.verification import comparison_membership

FORKS = Path(__file__).resolve().parents[1] / "traces-node" / "forks"
MANIFEST = "forks.json"
HONEST_BODY = "honest-body.zre"
PAGE_ROWS = 31
THINK_CLOSE = 154842
ORDINARY = 154820
PIN_DEPTHS = (23, 24, 25)
NEAR_END = 2073


def hexed(raw):
    return bytes(raw).hex()


def digest(raw):
    return sha256(bytes(raw)).hexdigest()


def zero_runs(data, minimum=8):
    """Encode as repeated (varint literal, literal, varint zeros) records.

    Both readers expand the recipe and authenticate the result against the
    signed body ID, so the encoding carries no trust of its own.
    """
    out, i, n = bytearray(), 0, len(data)
    while i < n:
        start = i
        while i < n:
            if data[i] == 0:
                j = i
                while j < n and data[j] == 0:
                    j += 1
                if j - i >= minimum or j == n:
                    break
                i = j
            else:
                i += 1
        literal_end = i
        while i < n and data[i] == 0:
            i += 1
        out += varint(literal_end - start) + data[start:literal_end] + varint(i - literal_end)
    return bytes(out)


def expand_zero_runs(encoded):
    out, at = bytearray(), 0

    def number():
        nonlocal at
        shift = value = 0
        while True:
            byte = encoded[at]
            at += 1
            value |= (byte & 0x7f) << shift
            if byte < 0x80:
                return value
            shift += 7

    while at < len(encoded):
        literal = number()
        out += encoded[at:at + literal]
        at += literal
        out += bytes(number())
    return bytes(out)


@dataclass(frozen=True)
class Landing:
    """One re-signed, re-mined sibling at the common parent."""
    name: str
    header: object
    raw: bytes
    body: bytes
    wires: tuple
    ids: tuple
    faults: tuple
    target: int
    action: object

    @property
    def id(self):
        return self.header.id

    def sibling(self, payloads):
        from reference.py.tests.test_node_collection_input import Source

        return self.raw, self.body, Source(payloads)


def _history():
    from reference.py.tests import test_node_collection_input as p15

    class History(p15.CompactCollection):
        pass

    History.setUpClass()
    return History, History()


def _switch_history():
    from reference.py.tests import test_node_proof as p14

    class Switch(p14.CheckedHistory):
        pass

    Switch.setUpClass()
    return Switch, Switch()


class ForkSet:
    """Build every scene once. Each scene returns its public record."""

    def __init__(self, history):
        from reference.py.tests import test_node_settlement as p13, test_node_proof as p14

        self.p13, self.p14 = p13, p14
        self.f = history
        self.p = history.parent
        self.h = self.p.height + 1
        self.pair = history.pair
        self.resources = history.resources
        self.payloads = history.payloads
        self.generated_last = len(history.items) - 1
        self.honest = self.landing("honest")
        self.thinking_row, self.thinking_offset = self.invent_thinking_id(self.generated_last)
        self.thinking = self.landing("thinking", ((self.generated_last, self.thinking_row),),
                                     target=self.generated_last)
        self.first_value = self.landing("first-value", ((0, history.bad_first),))

    # Alternatives -----------------------------------------------------------

    def invent_thinking_id(self, position):
        """Change one child thinking ID that the model never chose.

        The history stays inside the open thinking span, below the ordinary
        ID range and within the output allowance, so it parses to the same
        verdict. Only a causal replay of the named job can expose it.
        """
        row = self.f.items[position]
        ids = list(row.after_ids)
        offset = next(i for i, token in enumerate(ids) if token < ORDINARY)
        if THINK_CLOSE in ids:
            assert offset < ids.index(THINK_CLOSE), "thinking span"
        ids[offset] = 1 if ids[offset] == 0 else 0
        altered = replace(row, after_ids=tuple(ids))
        assert altered.child == row.child and altered.before_ids == row.before_ids
        tokenizer = self.p.book.active_data[35, bytes.fromhex(replay.PINS[0][1])]
        with JobExecution.for_test(self.p.book.settings, resources=self.resources, tokenizer=tokenizer) as jobs:
            # The history checker accepts both histories with the same verdict.
            jobs.check_endpoint(self.pair.draw, position, row.child, row.after_ids)
            jobs.check_endpoint(self.pair.draw, position, altered.child, altered.after_ids)
        return altered.encode(draw=self.pair.draw), offset

    def landing(self, name, faults=(), *, target=0, parent=None, wires=None):
        """A stageable regular landing with checked state, bond and grant proof."""
        f, pair = self.f, self.pair
        p = self.p if parent is None else parent
        h, gain = p.height + 1, f.improvement.edits[0].gain
        rows = list(f.wires if wires is None else wires)
        for index, wire in faults:
            rows[index] = wire
        ids = tuple(H("exam-result", b"\3\0" + pair.draw.id + pair.before.id + pair.after.id + wire) for wire in rows)
        item_root, path = list_branch(iter(ids), target, len(ids))
        body = V7 + b"\0\0\0\1" + f.improvement.encode() + seq(rows)
        book, tx, _, _ = f.helper.base_book(p, None, ())
        claim = ((f.commit.id, f.author.account, gain, None),)
        gross, _, _ = rewards.issuance(p.improvements, True, p.supply, p.opening, p.tail)
        bond = grants.required_bond(gross, 0, replay.liability_rules(book))
        book.post(h, pair.after.id, claim)
        book.award_block(h, f.producer, gross, 0, claim)
        grant, (due,) = grants.reserve_lock(book.mining_grant(f.producer), bond, h, ())
        book.reserve_mining_bond(grant, due)
        head = f.helper.header(p, body, book, model=pair.after, detached=tuple(self.payloads.values()), gain=gain,
                               minimum=pair.after.size, demand=f.demand, row_count=len(rows),
                               item_root=item_root, tx=tx, bond=bond)
        mined = head.mine(ids=p.ids, key=f.mining, grant=f.grant)
        action = transactions.CompactFiling(mined.id, ids[target], path)
        return Landing(name, mined, mined.encode(), body, tuple(rows), ids, tuple(faults), target, action)

    def stage(self, index, landing, *, sample_last, parent=None, payloads=None):
        """Controlled private entropy: first or last member of every population."""
        p = self.p if parent is None else parent
        choice = (lambda n: n - 1) if sample_last else (lambda _: 0)
        with patch.object(secrets, "randbelow", side_effect=choice):
            return index.stage(self.f.net, p, landing.body, self.payloads if payloads is None else payloads,
                               header=landing.raw)

    def index(self, parent=None):
        return replay.BranchIndex(self.p if parent is None else parent, resources=self.resources)

    def rowless(self, parent, skew=0):
        return self.p14.active_rowless(self.f.helper, parent, skew=skew)

    # Scenes -----------------------------------------------------------------

    def sampled_detection(self):
        index = self.index()
        position, target = self.generated_last, self.thinking.id
        try:
            self.stage(index, self.thinking, sample_last=True)
        except replay.Mismatch as failure:
            evidence = failure.evidence
        else:
            raise AssertionError("a sampled invented thinking ID was accepted")
        assert target in index.excluded and target not in index.nodes
        verdict = index.verdicts[target, position]
        return dict(block="thinking", sample="last", position=position, detected=True,
                    evidence=hexed(evidence), verdict=verdict, excluded=sorted(hexed(e) for e in index.excluded),
                    tip=hexed(index.tip.id))

    def later_public_proof(self):
        position = self.generated_last
        index = self.index()
        late = self.stage(index, self.thinking, sample_last=False)
        assert position not in late.checked_positions
        proof = index.item_proof(self.thinking.id, 1, position)
        descendant = self.rowless(late.child)
        index.add(descendant)
        selected = index.select().id
        with patch.object(JobExecution, "matches_endpoint", autospec=True,
                          side_effect=JobExecution.matches_endpoint) as run:
            verdict = index.dispute(proof)
            calls = run.call_count
        honest = self.index()
        accepted = self.stage(honest, self.honest, sample_last=False)
        assert honest.select() is accepted.child
        honest_proof = honest.item_proof(self.honest.id, 1, position)
        correct = honest.dispute(honest_proof)
        return dict(
            block="thinking", sample="first", position=position, checked=len(late.checked_positions),
            sampled=position in late.checked_positions, proof=hexed(proof), selected_before=hexed(selected),
            descendant=hexed(descendant.child.id), verdict=verdict, endpoint_jobs=calls,
            tip_after=hexed(index.tip.id), excluded=sorted(hexed(e) for e in index.excluded),
            honest=dict(proof=hexed(honest_proof), verdict=correct, tip=hexed(honest.tip.id),
                        checked=len(accepted.checked_positions)),
        ), late

    def exchanges(self, late, honest_late):
        """Serve pages and single rows from the retained checked tables.

        Serving spools list paths to a measured temporary file, so this scene
        grants the shared pool local disk and descriptors.
        """
        history = type(self.f)
        staged = history.capacity
        history.capacity = Resources(staged.memory, 64 << 20, 16)
        try:
            return self._exchanges(late, honest_late)
        finally:
            history.capacity = staged

    def _exchanges(self, late, honest_late):
        header = late.child.header
        with proofs.ComparisonProofs.open(header, late.table, self.resources) as archive:
            pages, assembled = [], []
            for first in range(0, header.item_count, PAGE_ROWS):
                wire = archive.get(first)
                rows = comparison_membership(wire, header, first, context=archive.context)
                assembled.extend(rows)
                pages.append(dict(index=first, rows=len(rows), length=len(wire), inv=hexed(transport_id(72, wire))))
            assert tuple(row.encode(draw=self.pair.draw) for row in assembled) == self.thinking.wires
            singles = []
            for i in (0, self.generated_last):
                wire = archive.get(i, single=True)
                row, = comparison_membership(wire, header, i, single=True)
                assert row.encode(draw=self.pair.draw) == self.thinking.wires[i]
                singles.append(dict(block="thinking", index=i, wire=hexed(wire)))
            item = archive.item(self.generated_last)
            near_end = dict(thinking=self._page(archive, header, NEAR_END))
        honest = honest_late.child.header
        with proofs.ComparisonProofs.open(honest, honest_late.table, self.resources) as archive:
            wire = archive.get(self.generated_last, single=True)
            singles.append(dict(block="honest", index=self.generated_last, wire=hexed(wire)))
            near_end["honest"] = self._page(archive, honest, NEAR_END)
        return dict(block="thinking", pages=pages, singles=singles, item=hexed(item), near_end=near_end)

    @staticmethod
    def _page(archive, header, first):
        """An unaligned request that ends exactly at the comparison boundary."""
        wire = archive.get(first)
        rows = comparison_membership(wire, header, first, context=archive.context)
        return dict(index=first, rows=len(rows), length=len(wire), inv=hexed(transport_id(72, wire)))

    def collection(self, landing):
        """File action 55 against the landing's target row in a replacement at h."""
        f, p, h = self.f, self.p, self.h
        action = landing.action
        signed = f.filing_tx(action)
        before, _, _, _ = replay.start_block(p, None)
        sibling = landing.sibling(self.payloads)
        with patch.object(JobExecution, "matches_endpoint", autospec=True,
                          side_effect=JobExecution.matches_endpoint) as run:
            after, tx = transactions.settle(before, (signed,), p.net, h,
                                            lookup=lambda _: f.resolve(action, sibling))
            calls = run.call_count
        bill, = tx["bills"]
        filed = tx["filing"]
        data = V7 + b"\0" + seq((signed,)) + bytes(3)
        after.post(h, p.model.id)
        after.award_block(h, f.producer, 0, 0, ())
        replacement = self.p13.mined(p, f.helper.header(p, data, after, tx=tx))
        branch = self.index()
        checked = branch.stage(f.net, p, data, header=replacement, siblings={landing.id: sibling})
        grant = checked.child.book.mining_grant(f.producer)
        record = dict(
            target=landing.name, index=landing.target, filing=hexed(action.encode()[1:]), signed=hexed(signed),
            siblings=action.path[18], status=bill["status"], units=bill["units"], intrinsic=bill["intrinsic"],
            extra=tx["extra"], work=tx["work"], endpoint_jobs=calls, upheld=filed.verdict["upheld"],
            reason=filed.verdict["reason"], proof=hexed(filed.proof), replacement=hexed(checked.child.id),
            excluded=sorted(hexed(e) for e in branch.excluded), grant_free=grant.free,
        )
        return record, (signed, data, replacement, checked, branch)

    def missing_suffix(self):
        """A missing required suffix stays pending, and the full copy then collects."""
        f, landing = self.f, self.first_value
        action = landing.action
        raw, body, source = landing.sibling(self.payloads)
        outcomes = {}
        for name, copy in (("detached-payload", (raw, body, type(source)())),
                           ("body-last-byte", (raw, body[:-1], source)),
                           ("body-suffix-rows", (raw, body[:len(body) - len(landing.wires[-1])], source))):
            try:
                f.resolve(action, copy)
            except consensus.Pending as pending:
                outcomes[name] = "pending:" + str(pending)
            else:
                raise AssertionError(f"{name} copy authenticated")
        complete = f.resolve(action, (raw, body, source)).verify()
        return dict(target=landing.name, index=landing.target, outcomes=outcomes, complete=complete["reason"])

    def pin(self):
        """Timely evidence through descendant 24 versus evidence after pinning."""
        base = self.index()
        result = self.stage(base, self.thinking, sample_last=False)
        target, position = self.thinking.id, self.generated_last
        proof = base.item_proof(target, 1, position)
        suffix = [result]
        for _ in range(max(PIN_DEPTHS)):
            suffix.append(self.rowless(suffix[-1].child))
        cases = []
        for depth in PIN_DEPTHS:
            timely, delayed = self.index(), self.index()
            for step in suffix[:depth + 1]:
                timely.add(step)
                delayed.add(step)
            timely_tip = timely.select(proofs=(proof,)).id
            delayed.select()
            try:
                late_tip, late = delayed.select(proofs=(proof,)).id, "removed"
            except ValueError as error:
                late_tip, late = delayed.tip.id, str(error)
            cases.append(dict(descendants=depth, tip=hexed(suffix[depth].child.id), timely=hexed(timely_tip),
                              timely_excluded=len(timely.excluded), pin=delayed.pin[0], late=late,
                              late_tip=hexed(late_tip), stopped=delayed.stopped,
                              evidence_kept=delayed.evidence.get((target, position)) == proof))
        return dict(block="thinking", position=position, proof=hexed(proof), parent_height=self.p.height,
                    cases=cases)

    def losing_filing(self, paid):
        """The paid replacement loses to a heavier rowless sibling branch."""
        from reference.py.tests.test_node_rollback import archive, consensus_view, rowless_wire

        f, p = self.f, self.p
        record, (signed, data, header, checked, _) = paid
        target = self.thinking.id
        index = self.index()
        sibling = self.thinking.sibling(self.payloads)
        staged = index.stage(f.net, p, data, header=header, siblings={target: sibling})
        assert index.select() is staged.child
        credit = (17, (p.height + 101).to_bytes(8, "little") + f.author.account)
        paid_grant = staged.child.book.mining_grant(f.producer).free
        records = {staged.child.id: replay.ArchivedBlock(staged.child.header.encode(), data,
                                                         siblings={target: sibling})}
        tip, steps = p, []
        for _ in range(2):
            step = self.rowless(tip, skew=1)
            index.add(step)
            tip = step.child
            steps.append(tip.id)
            records[tip.id] = archive(step, rowless_wire())
        assert index.select() is tip
        filing = checked.transactions["filing"]
        clean = replay.BranchIndex.recover(f.net, p, records, records.get, resources=self.resources,
                                           proofs=((filing.proof, filing.verdict),))
        return dict(
            target="thinking", replacement=hexed(staged.child.id), paid_credit=credit in staged.child.book.values,
            paid_grant_free=paid_grant, winner=[hexed(i) for i in steps], tip=hexed(index.tip.id),
            credit_after=credit in index.tip.book.values,
            grant_restored=index.tip.book.mining_grant(f.producer) == p.book.mining_grant(f.producer),
            excluded=sorted(hexed(e) for e in index.excluded),
            evidence_kept=index.evidence.get((target, self.generated_last)) == filing.proof,
            recovered_tip=hexed(clean.tip.id), recovered_view=consensus_view(clean.tip) == consensus_view(tip),
            recovered_excluded=sorted(hexed(e) for e in clean.excluded),
        )

    def cut_raise(self):
        """Invented passing histories supply a decisive observation for a raise.

        The parent's two delivery windows and capacity controller are injected
        (simulated clock). The faulty landing passes its private sample. A
        later proof removes it, which undoes the raise but not the capacity
        cut that both branches reach at the same window close.
        """
        from reference.py.nacre_ref.families.test_integration import _answer

        f, p = self.f, self.p
        origin = p.height + 1
        first = origin - 287
        original = {q.height: q for q in (p.ancestor(h) for h in range(f.helper.active.height, p.height + 1))}
        probe = outcome.Observation(0, 0, (True,) * 12 + (False,) * 4)
        prior = None
        for h in range(first, origin):
            ancestor = original.get(h)
            if ancestor is None:
                ancestor = replace(p, ids=p.ids.prefix(h), work=p.work.prefix(h), times=p.times.prefix(h),
                                   header=None, opened_trial=None)
            positive = first <= h < first + 96 or origin - 95 <= h < origin
            prior = replace(ancestor, previous=prior, outcome_baseline=(probe,) if positive else ())
        pending = tuple(capacity.Observation(h, (0, (1 << 32) if h < origin - 135 else 0, 0, 0))
                        for h in range(origin - 143, origin))
        clock = capacity.Controller(prior.height, capacity.Capacity(10, 0, 2, 2), pending, first - 1)
        prior = replace(prior, controller=clock,
                        outcome_difficulty=outcome.Difficulty(prior.outcome_plan(), first, origin - 120))
        band = self.pair.draw.schedule.bands[0]
        assert (band.family.id, band.quota, band.first) == (0, 16, 1544)
        wires = list(f.wires)
        tokenizer = p.book.active_data[35, bytes.fromhex(replay.PINS[0][1])]
        with JobExecution.for_test(prior.book.settings, resources=self.resources, tokenizer=tokenizer) as jobs:
            for i in range(band.first, band.first + 12):
                trace = _answer(jobs.generated_job(self.pair.draw, i))
                jobs.check_endpoint(self.pair.draw, i, (F, []), trace)
                wires[i] = replace(f.items[i], baseline=(F, []), child=(F, []), before_ids=trace,
                                   after_ids=trace).encode(draw=self.pair.draw)
        decisive = self.landing("decisive", parent=prior, wires=wires, target=band.first)
        index = self.index(prior)
        losing = self.stage(index, decisive, sample_last=True, parent=prior)
        assert all(i not in losing.checked_positions for i in range(band.first, band.first + 12))
        evidence = index.item_proof(decisive.id, 1, band.first)
        losing_tip, winning_tip, published = losing.child, prior, None
        for i in range(25):
            if i < 24:
                step = self.rowless(losing_tip)
                index.add(step)
                losing_tip = step.child
            if i == 22:
                # The longer faulty branch is published before the evidence.
                published = index.select()
                assert published is losing_tip and index.pin == (prior.height, prior.id)
            step = self.rowless(winning_tip, skew=1)
            index.add(step)
            winning_tip = step.child
        raised = self.rowless(losing_tip).child
        kept = self.rowless(winning_tip).child
        old, new = kept.opened_trial.schedule(), raised.opened_trial.schedule()
        selected = index.select(proofs=(evidence,))
        return dict(
            simulated_clock=True, landing=hexed(decisive.id), header=hexed(decisive.raw), position=band.first,
            invented=list(range(band.first, band.first + 12)), proof=hexed(evidence), origin=origin,
            close=losing_tip.height,
            losing=dict(capacity=list(losing_tip.controller.capacity), scale=losing_tip.outcome_plan().scale,
                        level=losing_tip.outcome_plan().levels[0], next_level=raised.opened_trial.plan.levels[0],
                        rows=new.rows, positions=sum(b.quota * b.input_ids for b in new.bands),
                        bands=[[b.family.id, b.level, b.quota, b.first] for b in new.bands[:3]]),
            winning=dict(capacity=list(winning_tip.controller.capacity), scale=winning_tip.outcome_plan().scale,
                         level=winning_tip.outcome_plan().levels[0], next_level=kept.opened_trial.plan.levels[0],
                         rows=old.rows, positions=sum(b.quota * b.input_ids for b in old.bands),
                         bands=[[b.family.id, b.level, b.quota, b.first] for b in old.bands[:3]]),
            published=hexed(published.id), published_height=published.height,
            selected=hexed(selected.id), winning_tip=hexed(winning_tip.id),
            removed=all(losing_tip.ids[h] in index.excluded for h in range(origin, losing_tip.height + 1)),
            grant_restored=index.tip.book.mining_grant(f.producer) == prior.book.mining_grant(f.producer),
        )


def switch_rollback(history):
    """A selected fork that spans the v6 to v7 activation (checked proof history)."""
    from reference.py.tests import test_node_proof as p14
    from reference.py.tests.test_node_rollback import archive, consensus_view, rowless_wire

    f = history
    p = f.prior
    old_wire = consensus.Body(transactions=(f.legacy_tx[1],)).encode()
    txs = tuple(raw for _, raw in f.active_txs)
    prepared = replay.checked_activation(f.net, f.legacy.child, {})
    records = {f.legacy.child.id: archive(f.legacy, old_wire),
               f.active.child.id: archive(f.active, rowless_wire(prepared, txs))}
    index = replay.BranchIndex(p, resources=f.resources)
    index.add(f.legacy)
    index.add(f.active)
    first = index.select()
    pin, _ = index.selected()
    other_legacy = replay.replay(f.net, p, old_wire, producer=f.producer,
                                 time_ms=f.legacy.child.header.time_ms + 1, resources=f.resources)
    alternate = replay.checked_activation(f.net, other_legacy.child, {})
    other_active = p14.active_rowless(f.helper, other_legacy.child, txs, activation=alternate)
    following = p14.active_rowless(f.helper, other_active.child)
    for stage, wire in ((other_legacy, old_wire), (other_active, rowless_wire(alternate, txs)),
                        (following, rowless_wire())):
        records[stage.child.id] = archive(stage, wire)
        index.add(stage)
    second = index.select()
    clean = replay.BranchIndex.recover(f.net, p, records, records.get, resources=f.resources)
    return dict(
        parent_height=p.height, legacy=hexed(f.legacy.child.id), active=hexed(f.active.child.id),
        active_version=f.active.child.header._version.hex(), first=hexed(first.id),
        other_legacy=hexed(other_legacy.child.id), other_active=hexed(other_active.child.id),
        following=hexed(following.child.id), second=hexed(second.id), pin=[pin[0], hexed(pin[1])],
        pin_kept=index.pin == pin, recovered=consensus_view(clean.tip) == consensus_view(index.tip),
        replayed_active=consensus_view(clean.nodes[other_active.child.id]) == consensus_view(other_active.child),
        replayed_old=consensus_view(clean.nodes[f.active.child.id]) == consensus_view(f.active.child),
    )


def block_record(landing, items_offset):
    h = landing.header
    return dict(
        id=hexed(h.id), header=hexed(landing.raw), body_id=hexed(h.body_id), body_bytes=len(landing.body),
        body_sha256=digest(landing.body), item_count=h.item_count, item_root=hexed(h.item_root),
        part_root=hexed(h.part_root), package_bytes=h.package_bytes, bond=h.bond, items_offset=items_offset,
        faults=[dict(index=i, row=hexed(w)) for i, w in landing.faults],
        results={str(i): hexed(landing.ids[i]) for i in sorted({0, 1543, 1544, landing.target, len(landing.ids) - 1})},
    )


@dataclass
class Generated:
    vectors: dict
    body: bytes
    forks: ForkSet
    switch: object


@contextmanager
def generate():
    """Build every scene and keep both fixture histories open until exit."""
    with ExitStack() as stack:
        history_class, history = _history()
        stack.callback(history_class.doClassCleanups)
        forks = ForkSet(history)
        pair, p = forks.pair, forks.p
        honest = forks.honest
        items_offset = len(honest.body) - sum(map(len, honest.wires)) - len(varint(len(honest.wires)))
        sampled = forks.sampled_detection()
        later, late = forks.later_public_proof()
        honest_late = forks.stage(forks.index(), honest, sample_last=False)
        exchanges = forks.exchanges(late, honest_late)
        equal, _ = forks.collection(honest)
        unequal, _ = forks.collection(forks.first_value)
        thinking, paid = forks.collection(forks.thinking)
        suffix = forks.missing_suffix()
        pin = forks.pin()
        losing = forks.losing_filing((thinking, paid))
        raised = forks.cut_raise()
        schedule = pair.draw.schedule
        honest_ids = forks.f.items[-1].after_ids
        context = dict(
            net=hexed(p.net), parent=hexed(p.id), height=forks.h, draw=hexed(pair.draw.id),
            seed=hexed(pair.draw.seed), before=hexed(pair.before.id), after=hexed(pair.after.id),
            rows=schedule.rows, comparisons=1, m=0, payload=hexed(next(iter(forks.payloads.values()))),
            payload_id=hexed(next(iter(forks.payloads))),
            ordinals=hexed(b"".join(u32(i) for i in pair.draw.ordinals)),
            bands=[[b.family.id, b.level, b.quota, b.first, b.input_ids, b.output_ids, b.factor]
                   for b in schedule.bands],
            thinking=dict(position=forks.generated_last, side="after", offset=forks.thinking_offset,
                          honest=honest_ids[forks.thinking_offset],
                          invented=1 if honest_ids[forks.thinking_offset] == 0 else 0),
        )
        vectors = dict(
            group="faults", recipe="reference/py/node_forks.py", base="e5eaad86",
            work="fixture SHA-256 work (tests/checkpoints.py fake_work), not RandomX",
            entropy="randbelow patched to the first (0) or last (n-1) member of each sample population",
            context=context,
            blocks={b.name: block_record(b, items_offset) for b in (honest, forks.thinking, forks.first_value)},
            sampled_detection=sampled, later_public_proof=later, exchanges=exchanges,
            collection=dict(equal=equal, unequal=unequal, thinking=thinking),
            missing_suffix=suffix, pin=pin, losing_filing=losing, cut_raise=raised,
        )
        switch_class, switch = _switch_history()
        stack.callback(switch_class.doClassCleanups)
        vectors["switch_rollback"] = switch_rollback(switch)
        yield Generated(vectors, zero_runs(honest.body), forks, switch)


def _normalize(value):
    if isinstance(value, dict):
        return {str(k): _normalize(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize(v) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    return value


def encoded(vectors):
    return json.dumps(_normalize(vectors), indent=1, sort_keys=True) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate the saved vectors")
    args = parser.parse_args(argv)
    with generate() as generated:
        vectors, body = generated.vectors, generated.body
    text = encoded(vectors)
    if args.write:
        FORKS.mkdir(parents=True, exist_ok=True)
        (FORKS / MANIFEST).write_text(text)
        (FORKS / HONEST_BODY).write_bytes(body)
        print(f"wrote {MANIFEST} sha256={digest(text.encode())} {HONEST_BODY} sha256={digest(body)}")
        return 0
    same = (FORKS / MANIFEST).read_text() == text and (FORKS / HONEST_BODY).read_bytes() == body
    print("forks vectors match" if same else "forks vectors differ")
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
