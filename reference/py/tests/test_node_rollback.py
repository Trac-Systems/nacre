"""Rollback, checked recovery and reader pins (06 §Finality, 12 §§2–4)."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from io import BytesIO
from tempfile import TemporaryFile, gettempdir
from threading import Event
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import capacity, consensus, outcome, proofs, replay, transactions, upgrade
from reference.py.nacre_ref.consensus import V7
from reference.py.nacre_ref.nbe import H, V2, root, seq, u64, u128
from reference.py.nacre_ref.node_jobs import JobExecution, scorer_memory
from reference.py.nacre_ref.node_stream import (PART_BYTES, PIN_MEMORY, STREAM_MEMORY, Reservations, Resources,
                                                Seekable, Span, retain)
from reference.py.nacre_ref.scorer import F
from reference.py.tests import test_node_settlement as p13, test_node_proof as p14
from reference.py.tests import test_node_collection_input as p15


def rowless_wire(activation=None, signed=()):
    return V7 + b"\0" + seq(signed) + consensus.transition_field(activation.transition if activation else None) + bytes(2)


def archive(result, body, **inputs):
    return replay.ArchivedBlock(result.child.header.encode(), body, **inputs)


def consensus_view(tip):
    """Derived state omitted from State is as important as the committed root."""
    return (tip.id, tip.state, tip.model.manifest, tip.model.fields, tip.book.indexed(), tip.book.total,
            tip.net, tip.rules, tip.column, tip.chainwork, tip.target, tip.successes, tip.controller,
            tip.outcome_difficulty, tip.outcome_baseline, tip.registrations, tip.edit_locks,
            tip.delivery, tip.delivery_mode, tip.score_denominator, tip.recovering, tip.last_transition,
            tip.last_structure, tip.service_score_budget)


class BranchRecovery(TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = type("Fixture", (p14.DisputeHistory,), {})
        fixture.setUpClass()
        cls.addClassCleanup(fixture.doClassCleanups)
        cls.fixture = fixture()

    def setUp(self):
        self.f = self.fixture
        self.f.__class__.capacity = Resources(memory=2 << 30)

    def funded_fork(self):
        fixture = self.f
        origin = fixture.prior.height + 1
        first = origin - 287
        original = {p.height: p for p in (fixture.prior.ancestor(h) for h in
                    range(fixture.helper.active.height, fixture.prior.height + 1))}
        passes = (True,) * 12 + (False,) * 4
        probe = outcome.Observation(0, 0, passes)
        prior = None
        # Import two windows up to the signed landing. The last height must
        # supply the 96th qualifying observation in its own window.
        for h in range(first, origin):
            ancestor = original.get(h)
            if ancestor is None:
                p = fixture.prior
                ancestor = replace(p, ids=p.ids.prefix(h), work=p.work.prefix(h), times=p.times.prefix(h),
                                   header=None, opened_trial=None)
            positive = first <= h < first + 96 or origin - 95 <= h < origin
            prior = replace(ancestor, previous=prior, outcome_baseline=(probe,) if positive else ())
        pending = tuple(capacity.Observation(h, (0, (1 << 32) if h < origin - 135 else 0, 0, 0))
                        for h in range(origin - 143, origin))
        clock = capacity.Controller(prior.height, capacity.Capacity(10, 0, 2, 2), pending, first - 1)
        prior = replace(prior, controller=clock,
                        outcome_difficulty=outcome.Difficulty(prior.outcome_plan(), first, origin - 120))
        builder = type("DecisiveLanding", (type(fixture),), {"prior": prior})
        items = list(fixture.items)
        band = fixture.pair.draw.schedule.bands[0]
        self.assertEqual((band.family.id, band.quota, band.first), (0, 16, 1544))
        from reference.py.nacre_ref.families.test_integration import _answer
        tokenizer = fixture.prior.book.active_data[35, bytes.fromhex(replay.PINS[0][1])]
        with JobExecution.for_test(prior.book.settings, resources=fixture.resources, tokenizer=tokenizer) as jobs:
            for i in range(band.first, band.first + 12):
                trace = _answer(jobs.generated_job(fixture.pair.draw, i))
                jobs.check_endpoint(fixture.pair.draw, i, (F, []), trace)
                items[i] = replace(items[i], baseline=(F, []), child=(F, []), before_ids=trace, after_ids=trace)
        branch = replay.BranchIndex(prior, resources=fixture.resources)
        result = builder().stage(branch, builder.candidate(items), last=True)
        self.assertTrue(all(i not in result.checked_positions for i in range(band.first, band.first + 12)))
        return prior, branch, result, band.first

    def test_decisive_observation_reverses_windows_and_real_grant(self):
        p, index, losing, position = self.funded_fork()
        fixture = self.f
        origin = losing.child.height
        evidence = index.item_proof(losing.child.id, 1, position)
        original_grant = p.book.mining_grant(fixture.producer)
        self.assertEqual((original_grant.free, original_grant.locked), (1000000, 0))
        self.assertEqual((losing.child.book.mining_grant(fixture.producer).free,
                          losing.child.book.mining_grant(fixture.producer).locked), (0, 1000000))
        self.assertEqual(losing.child.outcome_baseline[0].first_jobs, (True,) * 12 + (False,) * 4)
        losing_tip, winning_tip = losing.child, p
        winning = {}
        for i in range(25):
            if i < 24:
                step = p14.active_rowless(fixture.helper, losing_tip)
                index.add(step)
                losing_tip = step.child
            if i == 22:
                self.assertIs(index.select(), losing_tip)
                self.assertEqual(index.pin, (p.height, p.id))
                old = losing_tip
            step = p14.active_rowless(fixture.helper, winning_tip, skew=1)
            index.add(step)
            winning_tip = step.child
            winning[winning_tip.id] = archive(step, rowless_wire())
        self.assertEqual(losing_tip.height, origin + 24)
        self.assertEqual(losing_tip.controller.capacity, capacity.Capacity(9, 1, 1, 1))
        self.assertEqual(winning_tip.controller.capacity, losing_tip.controller.capacity)
        self.assertEqual((losing_tip.outcome_plan().scale, losing_tip.outcome_plan().levels[0]), (2, 1))
        self.assertEqual((winning_tip.outcome_plan().scale, winning_tip.outcome_plan().levels[0]), (2, 0))
        self.assertEqual(losing_tip.opened_trial.plan.levels[0], 0)
        next_losing = p14.active_rowless(fixture.helper, losing_tip).child
        self.assertEqual(next_losing.opened_trial.plan.levels[0], 1)
        next_winning = p14.active_rowless(fixture.helper, winning_tip).child
        old_schedule, new_schedule = next_winning.opened_trial.schedule(), next_losing.opened_trial.schedule()
        self.assertEqual((old_schedule.rows, new_schedule.rows), (1704, 1704))
        positions = [sum(b.quota * b.input_ids for b in s.bands) for s in (old_schedule, new_schedule)]
        self.assertEqual(positions, [32 * 512 + 128 * 8192, 48 * 512 + 128 * 8192])

        # A concurrent reader keeps its historical view and the backing used
        # to export the proof while a queued fault replaces the selected chain.
        entered, release = Event(), Event()
        span = losing.table.source.data

        def reader():
            with span.reserve_reader():
                capture = index.selected()
                first = span[:32]
                entered.set()
                self.assertTrue(release.wait(10))
                return capture, first, span[:32]

        with ThreadPoolExecutor(max_workers=1) as readers:
            reading = readers.submit(reader)
            try:
                self.assertTrue(entered.wait(10))
                resident = fixture.resources._used[:]
                for available in (None, Resources(memory=0)):
                    type(fixture).capacity = available
                    with patch.object(JobExecution, "scorer", side_effect=p14.stop_before_scoring):
                        with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
                            index.select(proofs=(evidence,))
                    self.assertEqual(index.selected(), ((p.height, p.id), old))
                    self.assertEqual((index.verdicts, index.evidence, fixture.resources._used), ({}, {}, resident))
                type(fixture).capacity = Resources(memory=2 << 30)
                self.assertIs(index.select(proofs=(evidence,)), winning_tip)
            finally:
                type(fixture).capacity = Resources(memory=2 << 30)
                release.set()
            capture, first, after = reading.result(timeout=10)
        self.assertIs(capture[1], old)
        self.assertEqual(first, after)
        self.assertEqual(index.tip.book.mining_grant(fixture.producer), original_grant)
        self.assertEqual(index.evidence[losing.child.id, position], evidence)
        self.assertTrue(all(losing_tip.ids[h] in index.excluded for h in range(origin, losing_tip.height + 1)))
        self.assertEqual(tuple(o.height for o in index.tip.controller.pending), tuple(range(origin + 1, origin + 25)))

        gap = replace(p, outcome_baseline=None)
        with patch.object(replay.BranchIndex, "select", side_effect=AssertionError("published past a baseline hole")):
            with self.assertRaisesRegex(consensus.Pending, "missing checked outcome history"):
                replay.BranchIndex.recover(fixture.net, gap, winning, winning.get, resources=fixture.resources)
        clean = replay.BranchIndex.recover(fixture.net, p, winning, winning.get, resources=fixture.resources)
        self.assertEqual(clean.pin, index.pin)
        for h in range(origin, winning_tip.height + 1):
            replayed, installed = clean.tip.ancestor(h), index.tip.ancestor(h)
            self.assertEqual(consensus_view(replayed), consensus_view(installed))
            a, b = replayed.opened_trial, installed.opened_trial
            self.assertEqual((a.trial, a.plan, a.capacity, a.schedule()), (b.trial, b.plan, b.capacity, b.schedule()))
        h, bid = index.pin
        expected = (V2 + winning_tip.net + winning_tip.ids[0] + u64(h) + bid + u128(sum(winning_tip.work[:h+1]))
                    + u64(0) + root(u64(i) + block for i, block in enumerate(winning_tip.ids[:h+1])))
        self.assertEqual(consensus.checkpoint(winning_tip, h), expected)

    def test_finality_neighbors_and_superior_ineligible_history(self):
        fixture = self.f
        p = fixture.prior
        original = replay.BranchIndex(p, resources=fixture.resources)
        target = fixture.stage(original, fixture.bad)
        proof = original.item_proof(target.child.id, 1, fixture.position)
        suffix = [target]
        for _ in range(25):
            suffix.append(p14.active_rowless(fixture.helper, suffix[-1].child))
        for depth in (23, 24, 25):
            with self.subTest(descendants=depth):
                timely = replay.BranchIndex(p, resources=fixture.resources)
                delayed = replay.BranchIndex(p, resources=fixture.resources)
                for step in suffix[:depth + 1]:
                    timely.add(step)
                    delayed.add(step)
                self.assertIs(timely.select(proofs=(proof,)), p)
                self.assertEqual(timely.pin, (p.height, p.id))
                self.assertEqual(timely.excluded, {step.child.id for step in suffix[:depth + 1]})
                delayed.select()
                if depth == 23:
                    self.assertIs(delayed.select(proofs=(proof,)), p)
                else:
                    with self.assertRaisesRegex(ValueError, "finality-conflict"):
                        delayed.select(proofs=(proof,))
                    self.assertIs(delayed.tip, suffix[depth].child)
                    pin = delayed.nodes[delayed.pin[1]]
                    restored = replay.BranchIndex.resume(pin, delayed.private_state(), resources=fixture.resources)
                    self.assertTrue(restored.stopped)
                    self.assertEqual(restored.item_proof(target.child.id, 1, fixture.position), proof)
                    self.assertEqual(restored.evidence, delayed.evidence)

        pinned = replay.BranchIndex(p, resources=fixture.resources)
        for step in suffix[:25]:
            pinned.add(step)
        pinned.select()
        competing = fixture.stage(pinned, fixture.good).child
        for _ in range(25):
            other = p14.active_rowless(fixture.helper, competing, skew=1)
            pinned.add(other)
            competing = other.child
        self.assertGreater(competing.chainwork, pinned.tip.chainwork)
        before = pinned.selected()
        with self.assertRaisesRegex(ValueError, "finality-conflict"):
            pinned.select()
        self.assertEqual(pinned.selected(), before)

    def test_archive_rechecks_proof_and_requires_known_side_input(self):
        fixture = self.f
        p = fixture.prior
        live = replay.BranchIndex(p, resources=fixture.resources)
        scored = fixture.stage(live, fixture.bad)
        proof = live.item_proof(scored.child.id, 1, fixture.position)
        verdict = live.dispute(proof)
        winner = p14.active_rowless(fixture.helper, p, skew=1)
        side = p14.active_rowless(fixture.helper, p, skew=2)
        records = {winner.child.id: archive(winner, rowless_wire()),
                   side.child.id: archive(side, rowless_wire()),
                   scored.child.id: archive(scored, fixture.bad[0], payloads=fixture.payloads)}
        announced = list(records)
        recover = replay.BranchIndex.recover
        for broken, reason in ((None, "missing archive header"),
                               (records[winner.child.id], "missing archive header"),
                               (replace(records[side.child.id], body=None), "missing-data")):
            with self.subTest(reason=reason):
                inputs = records | {side.child.id: broken}
                with patch.object(replay.BranchIndex, "select", side_effect=AssertionError("published past a hole")):
                    with self.assertRaisesRegex(consensus.Pending, reason):
                        recover(fixture.net, p, announced, inputs.get, resources=fixture.resources)
        with patch.object(replay.BranchIndex, "select", side_effect=AssertionError("accepted duplicate coverage")):
            with self.assertRaisesRegex(ValueError, "duplicate archive block"):
                recover(fixture.net, p, (winner.child.id, winner.child.id, scored.child.id), records.get,
                        resources=fixture.resources)
        for height in (p.height, p.height + 1, p.height + 2):
            header = replace(side.child.header, height=height)
            entry = replace(records[side.child.id], header=header.encode())
            if height == p.height + 1:
                self.assertEqual(recover(fixture.net, p, (header.id,), {header.id: entry}.get,
                                         resources=fixture.resources).tip.id, header.id)
            else:
                with self.assertRaisesRegex(ValueError, "wrong-branch"):
                    recover(fixture.net, p, (header.id,), {header.id: entry}.get, resources=fixture.resources)
        # A detached output is a separate dependency from the signed body.
        inputs = records | {scored.child.id: replace(records[scored.child.id], payloads={})}
        with patch.object(JobExecution, "scorer", side_effect=p14.stop_before_scoring):
            with self.assertRaisesRegex(consensus.Pending, "missing-data"):
                recover(fixture.net, p, announced, inputs.get, resources=fixture.resources)
        with patch.object(replay.BranchIndex, "select", side_effect=AssertionError("trusted a prior verdict")):
            with self.assertRaisesRegex(ValueError, "archive dispute verdict"):
                recover(fixture.net, p, announced, records.get, resources=fixture.resources,
                        proofs=((proof, dict(verdict, upheld=False, reason="item-correct")),))
        result = recover(fixture.net, p, announced, records.get, resources=fixture.resources, proofs=((proof, verdict),))
        self.assertEqual(result.verdicts[scored.child.id, fixture.position], verdict)
        self.assertEqual(result.evidence[scored.child.id, fixture.position], proof)
        self.assertEqual(result.tip.id, min(side.child.id, winner.child.id))
        self.assertEqual(result.pin, (p.height, p.id))

    def test_scorer_admission_uses_live_stage_and_keeps_retry_choice(self):
        fixture = self.f
        p = fixture.prior
        implementation = JobExecution.scorer
        endpoints = [fixture.pair.before.id, fixture.pair.after.id]
        for endpoint, delta in ((0, -1), (1, -1), (None, 0), (None, 1)):
            with self.subTest(endpoint=endpoint, free_bytes_delta=delta):
                index = replay.BranchIndex(p, resources=fixture.resources)
                entered = []

                @contextmanager
                def scorer(jobs, model, definition):
                    requested = scorer_memory(model)
                    resident, _, _ = fixture.resources._used
                    self.assertGreater(resident, 0)
                    if endpoint is None or len(entered) == endpoint:
                        type(fixture).capacity = Resources(memory=resident + requested + delta)
                    try:
                        with implementation(jobs, model, definition) as model_scorer:
                            entered.append(model.id)
                            type(fixture).capacity = Resources(memory=2 << 30)
                            yield model_scorer
                    finally:
                        type(fixture).capacity = Resources(memory=2 << 30)

                with patch.object(JobExecution, "scorer", scorer):
                    if delta < 0:
                        with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
                            fixture.stage(index, fixture.good)
                        self.assertEqual((entered, index.results, index.evidence, index.tip),
                                         (endpoints[:endpoint], {}, {}, p))
                    else:
                        result = fixture.stage(index, fixture.good)
                        self.assertEqual(entered, endpoints)
                if delta < 0:
                    saved_plan, = index.samples.values()
                    with patch.object(p14.secrets, "randbelow", side_effect=AssertionError("retry rerolled the sample")):
                        result = index.stage(fixture.net, p, fixture.good[0], fixture.payloads, header=fixture.good[1])
                    self.assertEqual(result.checked_positions, saved_plan)
                self.assertIs(index.select(), result.child)


class RetainedRecovery(TestCase):
    def test_256_kib_field_restore_during_a_pinned_read(self):
        size = 262144
        original = (bytes(range(256)) * 1024)
        first = Reservations(lambda: Resources(memory=8 << 20, disk=8 << 20, files=2), gettempdir(),
                             chunk_bytes=size)
        resident = 8192
        available = None
        second = Reservations(lambda: available, gettempdir(), chunk_bytes=size)
        # Span.restore reserves the reader window before probing destination
        # storage. The volume probe overlaps that window and drops before copy.
        overhead = resident + 2 * STREAM_MEMORY + 3 * size
        with retain(BytesIO(original), size, "chunk", H("chunk", original), first) as saved:
            with saved.reserve_reader():
                source_debits = first._used[:]
                available = Resources(memory=overhead + size, disk=8 << 20, files=2)
                with second.hold(memory=resident):
                    for field in (size - 1, size, size + 1):
                        available = Resources(memory=overhead + field, disk=8 << 20, files=2)
                        with ExitStack() as storage:
                            if field < size:
                                with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
                                    saved.restore(second, storage)
                                self.assertEqual(second._used, [resident, 0, 0])
                            else:
                                restored = saved.restore(second, storage)
                                self.assertEqual(b"".join(restored.chunks()), original)
                                self.assertEqual(second._used[0], resident + PIN_MEMORY)
                            self.assertEqual(first._used, source_debits)
                self.assertEqual(saved[:size], original)
        self.assertEqual((first._used, second._used), ([0, 0, 0], [0, 0, 0]))

    def test_retained_reader_crosses_8_gib_with_bounded_reads(self):
        boundary = 8 << 30
        sample = b"abcdefghijklmnop"
        pool = Reservations(lambda: Resources(memory=STREAM_MEMORY + 4 * len(sample)), gettempdir(),
                            chunk_bytes=32)
        with TemporaryFile(dir=gettempdir(), buffering=0) as backing:
            backing.seek(boundary - 8)
            backing.write(sample)
            source = Seekable(backing)
            for offset in (boundary - 1, boundary, boundary + 1):
                span = Span(source, offset - 8, len(sample), pool.chunk_bytes, pool)
                delta = offset - boundary
                expected = (b"\0" + sample + b"\0")[1 + delta:1 + delta + len(sample)]
                # The last read needs the enclosing byte beyond the written range.
                backing.truncate(boundary + 9)
                with span.reserve_reader():
                    self.assertEqual(b"".join(span.chunks()), expected)
                self.assertEqual(pool._used, [0, 0, 0])


class FilingRecovery(TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = type("Fixture", (p15.CompactCollection,), {})
        fixture.setUpClass()
        cls.addClassCleanup(fixture.doClassCleanups)
        cls.fixture = fixture()

    def test_restored_sibling_loses_payment_and_keeps_proof(self):
        f = self.fixture
        parent = f.parent
        position = len(f.items) - 1
        row = f.items[position]
        altered = replace(row, before_ids=(int(row.before_ids[0] == 0), *row.before_ids[1:]))
        action, sibling, target = f.candidate(target=position, row_faults={position: altered.encode(draw=f.pair.draw)})
        data_key = 35, bytes.fromhex(replay.PINS[0][1])
        book = parent.book.copy()
        book.active_data = book.active_data.copy()
        tokenizer = book.active_data.pop(data_key)
        p = replace(parent, book=book)
        backed = (*sibling, {data_key: tokenizer})
        signed = f.filing_tx(action, p=p)
        wire = rowless_wire(signed=(signed,))
        before, _, _, _ = replay.start_block(p, None)
        after, tx = transactions.settle(before, (signed,), p.net, p.height + 1,
                                        lookup=lambda _: f.resolve(action, backed, p=p))
        filing = tx["filing"]
        self.assertEqual((filing.verdict["upheld"], tx["bills"][0]["units"], tx["extra"]), (True, 209696, 750000))
        after.post(p.height + 1, p.model.id)
        after.award_block(p.height + 1, f.producer, 0, 0, ())
        head = p13.mined(p, f.helper.header(p, wire, after, tx=tx))
        index = replay.BranchIndex(p, resources=f.resources)
        plan = index.private_state()
        with self.assertRaisesRegex(consensus.Pending, "missing pinned generated tokenizer"):
            index.stage(f.net, p, wire, header=head, siblings={target.id: sibling})
        self.assertEqual(index.private_state(), plan)
        paid = index.stage(f.net, p, wire, header=head, siblings={target.id: backed})
        self.assertIs(index.select(), paid.child)
        self.assertEqual(paid.child.book.mining_grant(f.producer).free, 0)
        credit = (17, u64(p.height + 101) + f.author.account)
        self.assertIn(credit, paid.child.book.values)
        records = {paid.child.id: archive(paid, wire, siblings={target.id: backed})}
        tip = p
        for _ in range(2):
            sibling_step = p14.active_rowless(f.helper, tip, skew=1)
            index.add(sibling_step)
            tip = sibling_step.child
            records[tip.id] = archive(sibling_step, rowless_wire())
        self.assertIs(index.select(), tip)
        self.assertNotIn(credit, tip.book.values)
        self.assertEqual(tip.book.mining_grant(f.producer), p.book.mining_grant(f.producer))
        clean = replay.BranchIndex.recover(f.net, p, records, records.get, resources=f.resources,
                                          proofs=((filing.proof, filing.verdict),))
        self.assertEqual(consensus_view(clean.tip), consensus_view(tip))
        self.assertEqual((clean.excluded, clean.evidence), ({target.id}, {(target.id, position): filing.proof}))
        self.assertEqual(clean.results[paid.child.id].transactions["receipts"], paid.transactions["receipts"])


class SwitchRecovery(TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = type("Fixture", (p14.CheckedHistory,), {})
        fixture.setUpClass()
        cls.addClassCleanup(fixture.doClassCleanups)
        cls.fixture = fixture()

    def test_selected_fork_spans_the_v6_to_v7_switch(self):
        f = self.fixture
        p = f.prior
        old_wire = consensus.Body(transactions=(f.legacy_tx[1],)).encode()
        txs = tuple(raw for _, raw in f.active_txs)
        prepared = replay.checked_activation(f.net, f.legacy.child, {})
        records = {f.legacy.child.id: archive(f.legacy, old_wire),
                   f.active.child.id: archive(f.active, rowless_wire(prepared, txs))}
        index = replay.BranchIndex(p, resources=f.resources)
        index.add(f.legacy)
        index.add(f.active)
        self.assertIs(index.select(), f.active.child)
        old_selection = index.selected()

        other_legacy = replay.replay(f.net, p, old_wire, producer=f.producer,
                                     time_ms=f.legacy.child.header.time_ms + 1, resources=f.resources)
        alternate = replay.checked_activation(f.net, other_legacy.child, {})
        other_active = p14.active_rowless(f.helper, other_legacy.child, txs, activation=alternate)
        following = p14.active_rowless(f.helper, other_active.child)
        for stage, wire in ((other_legacy, old_wire), (other_active, rowless_wire(alternate, txs)),
                            (following, rowless_wire())):
            records[stage.child.id] = archive(stage, wire)
            index.add(stage)
        self.assertIs(index.select(), following.child)
        self.assertEqual(index.pin, old_selection[0])
        self.assertNotEqual(index.tip.ancestor(f.legacy.child.height).id, old_selection[1].previous.id)
        self.assertEqual(old_selection[1].outcome_plan(), outcome.Plan.initial(f.active.child.book.exams.base.registry))
        clean = replay.BranchIndex.recover(f.net, p, records, records.get, resources=f.resources)
        self.assertEqual(consensus_view(clean.tip), consensus_view(index.tip))
        self.assertEqual(consensus_view(clean.nodes[other_active.child.id]), consensus_view(other_active.child))
        self.assertEqual(consensus_view(clean.nodes[f.active.child.id]), consensus_view(f.active.child))

    def test_missing_old_rules_and_snapshot_boundaries(self):
        f = self.fixture
        legacy, active = f.legacy.child, f.active.child
        selected = replay.checked_activation(f.net, legacy, {})
        available = selected.checked.data
        catalog_key = next(key for key in available if key[0] == 30 and key[1] == selected.catalog.id)
        prior_book = f.prior.book.copy()
        prior_book.staged.clear()
        start = replace(f.prior, book=prior_book)
        old_archive = archive(f.legacy, consensus.Body(transactions=(f.legacy_tx[1],)).encode())
        wire = rowless_wire(selected, tuple(raw for _, raw in f.active_txs))
        current = archive(f.active, wire, staged=available)
        records = {legacy.id: old_archive, active.id: current}
        recover = replay.BranchIndex.recover
        broken = {key: value for key, value in available.items() if key != catalog_key}
        with patch.object(replay.BranchIndex, "select", side_effect=AssertionError("published past an older rule hole")):
            with self.assertRaisesRegex(consensus.Pending, "unavailable kind 30"):
                recover(f.net, start, records, (records | {active.id: replace(current, staged=broken)}).get,
                        resources=f.resources)
        clean = recover(f.net, start, records, records.get, resources=f.resources)
        self.assertEqual(consensus_view(clean.tip), consensus_view(active))
        self.assertEqual((clean.tip.previous.column.policy, clean.tip.column.policy), (0, 1))
        for boundary, candidates in ((legacy, (active.id,)), (active, ())):
            with self.subTest(boundary=boundary.height):
                upgrade_state = upgrade.proposal_state(boundary.book, boundary.rules)
                index, refs, parts = proofs.snapshot(boundary, upgrade_state)
                self.assertEqual(root(refs), index[-40:-8])
                self.assertEqual(proofs.verify_snapshot(index, iter(parts), boundary, upgrade_state),
                                 H("snapshot-index", index))
                restored = recover(f.net, boundary, candidates, records.get, resources=f.resources)
                self.assertEqual(consensus_view(restored.tip), consensus_view(clean.tip))
                for count in (len(parts) - 1, len(parts), len(parts) + 1):
                    changed = index[:-8] + u64(count)
                    if count == len(parts):
                        self.assertEqual(proofs.verify_snapshot(changed, iter(parts), boundary, upgrade_state),
                                         H("snapshot-index", index))
                    else:
                        with self.assertRaisesRegex(ValueError, "snapshot part count"):
                            proofs.verify_snapshot(changed, iter(parts), boundary, upgrade_state)
                poisoned = parts.copy()
                poisoned[-1] = poisoned[-1][:-1] + bytes((poisoned[-1][-1] ^ 1,))
                rebound = refs[:-1] + [refs[-1][:-32] + H("snapshot-part", poisoned[-1])]
                damaged = index[:-40] + root(rebound) + index[-8:]
                with self.assertRaisesRegex(ValueError, "snapshot part digest"):
                    proofs.verify_snapshot(damaged, iter(poisoned), boundary, upgrade_state)
                for part in (parts[-1][:-1], parts[-1] + b"\0"):
                    with self.assertRaisesRegex(ValueError, "snapshot part length"):
                        proofs.verify_snapshot(index, iter((*parts[:-1], part)), boundary, upgrade_state)

    def test_archive_covers_63_64_65_objects_and_retries_after_a_gap(self):
        f = self.fixture
        boundary = tip = f.active.child
        records = {}
        for _ in range(65):
            checked = p14.active_rowless(f.helper, tip)
            tip = checked.child
            records[tip.id] = archive(checked, rowless_wire())
        ids = tuple(records)
        hole = ids[63]
        loaded = []

        def read(bid):
            loaded.append(bid)
            return None if bid == hole else records.get(bid)

        with patch.object(replay.BranchIndex, "select", side_effect=AssertionError("published past archive hole")):
            with self.assertRaisesRegex(consensus.Pending, "missing archive header"):
                replay.BranchIndex.recover(f.net, boundary, iter(ids), read, resources=f.resources)
        self.assertEqual(loaded, list(ids[:64]))
        hole = None
        for count in (63, 64, 65):
            with self.subTest(objects=count):
                loaded.clear()
                restored = replay.BranchIndex.recover(f.net, boundary, iter(ids[:count]), read, resources=f.resources)
                self.assertEqual(loaded, list(ids[:count]))
                expected = tip.ancestor(boundary.height + count)
                self.assertEqual(consensus_view(restored.tip), consensus_view(expected))
                pinned = expected.ancestor(expected.height - 24)
                self.assertEqual(restored.pin, (pinned.height, pinned.id))

    def test_snapshot_capacity_and_single_pass_reader(self):
        tip = self.fixture.active.child
        upgrade_state = upgrade.proposal_state(tip.book, tip.rules)
        index, _, parts = proofs.snapshot(tip, upgrade_state)
        available = None
        pool = Reservations(lambda: available, gettempdir())
        reader = 4096
        requested = STREAM_MEMORY + 4 * PART_BYTES
        scanned = []

        def supplied():
            for i, part in enumerate(parts):
                scanned.append(i)
                yield part

        with pool.hold(memory=0):
            with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
                proofs.verify_snapshot(index, supplied(), tip, upgrade_state, resources=pool)
        self.assertEqual(scanned, [])
        available = Resources(memory=reader + requested)
        with pool.hold(memory=reader):
            for limit in (requested - 1, requested, requested + 1):
                available = Resources(memory=reader + limit)
                scanned.clear()
                if limit < requested:
                    with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
                        proofs.verify_snapshot(index, supplied(), tip, upgrade_state, resources=pool)
                    self.assertEqual(scanned, [])
                else:
                    self.assertEqual(proofs.verify_snapshot(index, supplied(), tip, upgrade_state, resources=pool),
                                     H("snapshot-index", index))
                    self.assertEqual(scanned, list(range(len(parts))))
                self.assertEqual(pool._used, [reader, 0, 0])
        self.assertEqual(pool._used, [0, 0, 0])
