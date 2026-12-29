"""Regression tests for policy 1 framing and validation."""

from dataclasses import replace
from io import BytesIO
from tempfile import gettempdir
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import capacity, consensus, node_sibling, replay, transactions
from reference.py.nacre_ref.nbe import H, Z
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.node_stream import PART_BYTES, Reservations, Resources, Seekable, Span, package_root
from reference.py.tests import test_node_settlement as p13, test_node_proof as p14, test_node_collection_input as p15


class ReplayRegressions(TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = type("Fixture", (p14.DisputeHistory,), {})
        fixture.setUpClass()
        cls.addClassCleanup(fixture.doClassCleanups)
        cls.fixture = fixture()

    def test_baseline_difficulty(self):
        helper = self.fixture.helper
        child = helper.active
        self.assertEqual((child.height, child.outcome_plan().scale), (8065, 0))
        while child.height < 8087:
            child = p14.active_rowless(helper, child).child
        pending = tuple(capacity.Observation(h, (0, 0, 0, 0)) for h in range(7921, 8088))
        controller = replace(child.controller, capacity=capacity.Capacity(score=4), origin=7920, pending=pending)
        child = p14.active_rowless(helper, replace(child, controller=controller)).child
        self.assertEqual((child.height, child.controller.capacity.score), (8088, 3))
        self.assertEqual((child.outcome_plan().scale, child.outcome_difficulty.last_update), (1, 8088))
        opened = p14.active_rowless(helper, child).child.opened_trial
        self.assertEqual((opened.trial.a, opened.schedule().rows), (8089, 1624))

    def test_retrieval_delivery(self):
        fixture = self.fixture
        index = replay.BranchIndex(fixture.prior, resources=fixture.resources)
        regular = replay.regular

        def positive_delivery(*args, **kwargs):
            selected = regular(*args, **kwargs)
            selected.deliveries[0] = replace(selected.deliveries[0], quality=1)
            return selected

        # Reuse the checked landing and give its delivery record positive quality.
        with patch.object(replay, "regular", side_effect=positive_delivery):
            child = fixture.stage(index, fixture.good).child
        draw = fixture.pair.draw
        total = capacity.delivery_positions(draw) + 64 * 8192
        coefficients = sum(capacity.scoring_coefficients(model) for model in (fixture.pair.before, fixture.pair.after))
        self.assertEqual((child.delivery.draw_positions, child.delivery.score), (total, total * coefficients))
        self.assertEqual([(obs.id, obs.level, obs.first_jobs) for obs in child.outcome_baseline],
                         [(0, 0, (False,) * 16), (3, 0, (False,) * 16)])

    def test_timely_sibling_disputes(self):
        fixture = self.fixture
        index = replay.BranchIndex(fixture.prior, resources=fixture.resources)
        first = fixture.stage(index, fixture.bad)
        sibling = replace(first.child.header, time_ms=first.child.header.time_ms + 1)
        other = fixture.stage(index, (fixture.bad[0], p13.mined(fixture.prior, sibling, fixture.mining, fixture.grant)))
        proofs = {entry.child.id: index.item_proof(entry.child.id, 1, fixture.position) for entry in (first, other)}
        tips = [first.child, other.child]
        for _ in range(23):
            descendants = [p14.active_rowless(fixture.helper, tip) for tip in tips]
            for entry in descendants:
                index.add(entry)
            tips = [entry.child for entry in descendants]
        selected = index.select()
        pin = index.pin
        leader = selected.ids[first.child.height]
        runner_up, = proofs.keys() - {leader}
        for tip in tips:
            index.add(p14.active_rowless(fixture.helper, tip))
        self.assertTrue(index.dispute(proofs[leader])["upheld"])
        self.assertEqual(index.tip.ids[first.child.height], runner_up)
        self.assertEqual(index.pin, pin)
        self.assertTrue(index.dispute(proofs[runner_up])["upheld"])
        self.assertEqual(index.select().id, fixture.prior.id)
        self.assertFalse(index.stopped)

    def test_restore_proofs_in_new_pool(self):
        fixture = self.fixture
        index = replay.BranchIndex(fixture.prior, resources=fixture.resources)
        target = fixture.stage(index, fixture.good).child.id
        self.assertEqual(fixture.position, 1623)
        proof = index.item_proof(target, 1, fixture.position)
        verdict = index.dispute(proof)
        saved = index.private_state()
        small = Reservations(lambda: Resources(memory=1), gettempdir())
        with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
            replay.BranchIndex.resume(fixture.prior, saved, resources=small)
        self.assertEqual(small._used, [0, 0, 0])
        fresh = Reservations(fixture.resources.measure, gettempdir())
        restored = replay.BranchIndex.resume(fixture.prior, saved, resources=fresh)
        self.assertEqual(restored.item_proof(target, 1, fixture.position), proof)
        self.assertGreater(fresh._used[0], len(fixture.bad[0]) // 2)
        with patch.object(JobExecution, "scorer", side_effect=AssertionError("saved verdict was rescored")):
            self.assertEqual(restored.dispute(proof), verdict)
        restored.verdicts.clear()
        self.assertEqual(restored.dispute(proof), verdict)


class FilingRegressions(TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = type("Fixture", (p15.CompactCollection,), {})
        fixture.setUpClass()
        cls.addClassCleanup(fixture.doClassCleanups)
        cls.fixture = fixture()

    def settle(self, action, candidate):
        fixture = self.fixture
        parent = fixture.parent
        before, _, _, _ = replay.start_block(parent, None)
        return transactions.settle(before, (fixture.filing_tx(action),), parent.net, parent.height + 1,
                                   lookup=lambda _: fixture.resolve(action, candidate))

    def test_inconsistent_endpoint_history(self):
        fixture = self.fixture
        position = 1544
        item = fixture.items[position]
        self.assertEqual(item.child, (0, []))
        invalid = replace(item, child=(1 << 32, []))
        action, candidate, _ = fixture.candidate(target=position,
                                                 row_faults={position: invalid.encode(draw=fixture.pair.draw)})
        after, tx = self.settle(action, candidate)
        self.assertEqual((tx["bills"][0]["status"], tx["work"], tx["filing"]), (1, 0, None))
        self.assertEqual(after.mining_grant(fixture.producer).free, 1000000)

    def test_authenticated_body_id_disagreement(self):
        fixture = self.fixture
        _, _, original = fixture.candidate()
        registration = fixture.improvement.registration_root
        changed = bytes((registration[0] ^ 1,)) + registration[1:]
        improvement = replace(fixture.improvement, registration_root=changed)
        action, candidate, _ = fixture.candidate(improvement=improvement,
                                                 header_changes={"body_id": original.body_id})
        alternate = bytes((registration[0] ^ 2,)) + registration[1:]
        unauthenticated = candidate[1].replace(changed, alternate, 1)
        with self.assertRaisesRegex(consensus.Pending, "missing-data"):
            self.settle(action, (candidate[0], unauthenticated, candidate[2]))
        with self.assertRaisesRegex(consensus.Pending, "missing-data"):
            self.settle(action, (*candidate[:2], {}))
        after, tx = self.settle(action, candidate)
        self.assertEqual((tx["bills"][0]["status"], tx["work"], tx["filing"]), (1, 0, None))
        self.assertEqual(after.mining_grant(fixture.producer).free, 1000000)


class PayloadRegression(TestCase):
    def test_unsplit_detached_payload(self):
        payload = b"x" * (PART_BYTES + 1)
        parts = (payload[:PART_BYTES], payload[PART_BYTES:])
        opening = SimpleNamespace(payload=H("edit-payload", payload), length=len(payload))
        resources = Reservations(lambda: Resources(memory=16 << 20), gettempdir())
        body = b"\x07\0"
        span = Span(Seekable(BytesIO(body)), 0, len(body), resources.chunk_bytes, resources)
        total = len(body) + len(payload)
        header = SimpleNamespace(package_bytes=total, part_root=package_root((body, payload), total)[1])
        ranges = SimpleNamespace(body=span, occurrences=lambda: ((opening.payload, opening.length),),
                                 limits=SimpleNamespace(payload_bytes=len(payload)))
        for supplied in (parts, payload):
            with self.subTest(unsplit=isinstance(supplied, bytes)):
                with node_sibling.authenticate_package(ranges, header, {opening.payload: supplied}, 1,
                                                       resources, body_matches=True) as prefix:
                    chunks, identity = replay.payload_parts(prefix, opening, len(payload), resources=resources)
                    self.assertEqual((identity.digest, tuple(chunks)), (opening.payload, parts))
