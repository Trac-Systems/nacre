"""Full replay and first-difference tests for the independent node trace reader."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from unittest import TestCase

from reference.py import check_node_trace
from reference.py.nacre_ref import proofs, replay, upgrade
from reference.py.nacre_ref.consensus import Header, Pending
from reference.py.nacre_ref.exam import ScoreProjection, encode_row
from reference.py.nacre_ref.nbe import H
from reference.py.nacre_ref.network import Network, state
from reference.py.nacre_ref.trace_paths import trace_dir
from reference.py.tests.checkpoints import fake_work
from reference.py.tests import test_node_production as production


def container(parent, *records):
    origin = dict(version=1, genesis=parent.ids[0].hex(), start=parent.id.hex())
    return b"".join(json.dumps(record).encode() + b"\n" for record in (origin, *records))


def block_record(result, body, payloads=None):
    child = result.child
    table = result.table
    comparisons = []
    for index, pair in enumerate(table.pairs):
        before = ScoreProjection(pair.draw, pair.before.id).hasher()
        after = ScoreProjection(pair.draw, pair.after.id).hasher()
        for item in table.iter_pair(index):
            before.update(encode_row(item.baseline))
            after.update(encode_row(item.child))
        comparisons.append(dict(draw=pair.draw.id.hex(), before_scores=before.hexdigest(),
                                after_scores=after.hexdigest()))
    return dict(header=child.header.encode().hex(), body=body.hex(), id=child.id.hex(), state=child.state.hex(),
                comparisons=comparisons, payloads=[[key.hex(), raw.hex()] for key, raw in (payloads or {}).items()])


class IndependentTrace(TestCase):
    @classmethod
    def setUpClass(cls):
        production.ActiveProduction.setUpClass()

    def setUp(self):
        self.fixture = production.ActiveProduction()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.network = self.fixture.net

    def audit(self, parent, *records):
        raw = container(parent, *records)
        return check_node_trace.check_trace(BytesIO(raw), network=self.network, checkpoint=parent,
                                         sha256=sha256(raw).hexdigest(), resources=self.fixture.resources)

    def test_prepared_to_active_replay_with_mixed_ancestry_and_settlement(self):
        # Trust the locked fixture's checked prefix, then replay each raw wire
        # from the prior prepared height across the retained Rules activation.
        earliest = self.fixture.boundary.previous
        suffix = []
        while earliest.previous is not None:
            suffix.append(earliest)
            earliest = earliest.previous
        # Starting one block before the fixture boundary needs one more layout
        # in the service lookback. The imported checkpoint owns that history.
        earlier = replace(earliest, ids=earliest.ids[:-1], times=earliest.times[:-1], work=earliest.work[:-1])
        start = replace(earliest, previous=earlier)
        for parent in reversed(suffix):
            start = replace(parent, previous=start)
        upgrades = H("upgrade-state", upgrade.proposal_state(start.book, start.rules))
        start = replace(start, state=state(None, upgrades, start.minimum, start.book, start.book.total,
                                           start.base, start.opening, start.tail))
        first = replay.replay(self.network, start, b"\x06" + bytes(6), producer=self.fixture.producer,
                              resources=self.fixture.resources)
        stage = production.settlement.CheckedSettlement()
        stage.author, stage.producer = self.fixture.author, self.fixture.producer
        _, signed = stage.transfer(first.child)
        template = self.fixture.prepare(first.child, transactions=(signed,))
        result = self.fixture.follow(first.child, template, audit=True)
        self.assertEqual((start.column.version, first.child.column.version, result.child.column.version), (6, 6, 7))
        prepared = block_record(first, b"\x06" + bytes(6))
        active = block_record(result, template.body)
        active["ancestry"] = [start.height, proofs.build_ancestry(start, result.child).hex()]
        tx, receipt = proofs.Settlement.at(result.child).build(signed, result.transactions, 0)
        active["settlement"] = [[0, tx.hex(), receipt.hex()]]
        tip = self.audit(start, prepared, active)
        self.assertEqual((tip.id, tip.state), (result.child.id, result.child.state))

        for field in ("ancestry", "settlement"):
            with self.subTest(field=field):
                corrupt = deepcopy(active)
                field_index = 1 if field == "ancestry" else 2
                entry = corrupt[field] if field == "ancestry" else corrupt[field][0]
                wire = bytes.fromhex(entry[field_index])
                entry[field_index] = (b"\x06" + wire[1:]).hex()
                with self.assertRaises(check_node_trace.FirstDifference) as error:
                    self.audit(start, prepared, corrupt)
                self.assertEqual((error.exception.height, error.exception.field), (tip.height, field))

        altered = deepcopy(prepared)
        wire = bytes.fromhex(altered["state"])
        altered["state"] = (wire[:34] + bytes([wire[34] ^ 1]) + wire[35:]).hex()
        with self.assertRaises(check_node_trace.FirstDifference) as error:
            self.audit(start, altered, active)
        self.assertEqual((error.exception.height, error.exception.field, error.exception.offset),
                         (first.child.height, "state", 34))
        with self.assertRaisesRegex(Pending, "replay: missing-data"):
            self.audit(start, {**prepared, "body": "06000000000001"}, active)

    def test_positive_scale_preserves_scores_and_credited_gain(self):
        with fake_work():
            _, (parent, claim, payloads, pair, expected, _, _, _, _, _) = self.fixture.positive_landing()
        template = self.fixture.prepare(parent, openings=self.fixture.openings(claim), payloads=payloads)
        result = self.fixture.follow(parent, template, audit=True)
        record = block_record(result, template.body, payloads)
        self.assertEqual((result.checked, pair.draw.schedule.rows), (len(expected), 1624))
        self.assertEqual(claim.edits[0].credit, 1)
        self.assertEqual(result.child.header.gain, claim.edits[0].quality + 1)
        tip = self.audit(parent, record)
        self.assertEqual((tip.id, tip.minimum, tip.model.id),
                         (result.child.id, result.child.minimum, pair.after.id))

    def test_scored_migration_replays_comparison_zero_on_both_outcomes(self):
        case = production.settlement.CheckedSettlement()
        case.fixture, case.net = self.fixture.fixture, self.network
        case.author, case.producer = self.fixture.author, self.fixture.producer
        for passes in (False, True):
            with self.subTest(passes=passes):
                parent, _, candidate = case.migration_parent(passes)
                template = self.fixture.prepare(parent)
                result = self.fixture.follow(parent, template, audit=True)
                pair, = result.table.pairs
                self.assertEqual((pair.number, result.checked, result.child.header.gain), (0, 1544, 0))
                record = block_record(result, template.body)
                tip = self.audit(parent, record)
                self.assertEqual(tip.model.id, candidate.id if passes else parent.model.id)

    def test_mutated_intermediate_score_with_valid_checksum(self):
        with fake_work():
            parent, candidates, key, grant = self.fixture.pair_landing()
        claim, payloads, _ = production.regular.prefix(parent, candidates[:2])
        template = self.fixture.prepare(parent, openings=self.fixture.openings(claim),
                                        payloads=payloads, mining_key=key, grant_id=grant)
        result = self.fixture.follow(parent, template, audit=True)
        record = block_record(result, template.body, payloads)
        first, second = record["comparisons"]
        self.assertEqual(first["after_scores"], second["before_scores"])
        target = self.audit(parent, record)
        self.assertEqual(target.id, result.child.id)

        altered = deepcopy(record)
        intermediate = altered["comparisons"][0]
        wire = bytes.fromhex(intermediate["after_scores"])
        intermediate["after_scores"] = (wire[:7] + bytes([wire[7] ^ 1]) + wire[8:]).hex()
        # A later discrepancy must not mask the earliest changed record.
        altered["comparisons"][1]["before_scores"] = bytes(32).hex()
        with self.assertRaises(check_node_trace.FirstDifference) as error:
            self.audit(parent, altered)
        difference = error.exception
        self.assertEqual((difference.height, difference.field, difference.comparison, difference.offset),
                         (target.height, "after_scores", 1, 7))
        self.assertEqual(self.audit(parent, record).id, target.id)

    def test_checksum_origin_and_duplicate_fields(self):
        parent = self.network.parent
        raw = container(parent)
        with self.assertRaisesRegex(check_node_trace.FirstDifference, "^sha256"):
            check_node_trace.check_trace(BytesIO(raw), network=self.network, sha256="0" * 64)
        with self.assertRaisesRegex(check_node_trace.FirstDifference, "^origin: genesis pin"):
            check_node_trace.check_trace(BytesIO(raw), network=Network())
        malformed = raw.replace(b'"version": 1', b'"version": 1, "version": 1')
        with self.assertRaisesRegex(check_node_trace.FirstDifference, "^origin: duplicate JSON field"):
            check_node_trace.check_trace(BytesIO(malformed), network=self.network)


class PreparedTrace(TestCase):
    def test_pinned_prepared_scored_history_from_genesis(self):
        baseline = json.loads((trace_dir() / "01.json").read_bytes())
        network = Network()
        objects = {(row["type"], row["id"]): row["nbe"] for row in baseline["objects"]}
        scores = {wire[34:66]: (H("exam-items", bytes.fromhex(objects["Draw", wire[2:34].hex()])),
                                H("exam-scores", wire))
                  for (kind, _), nbe in objects.items() if kind == "Scores"
                  for wire in (bytes.fromhex(nbe),)}
        records = []
        prior = network.parent.model.id
        for locators in baseline["blocks"]:
            bid = locators["block"]
            raw = objects["BlockHeader", bid]
            header = Header.decode(bytes.fromhex(raw))
            record = dict(id=bid, header=raw, body=objects["BlockBody", header.body_id.hex()],
                          state=objects["State", header.state.hex()], comparisons=[])
            if header.item_count:
                draw, before = scores[prior]
                after_draw, after = scores[header.model]
                self.assertEqual(draw, after_draw)
                record["comparisons"] = [dict(draw=draw.hex(), before_scores=before.hex(), after_scores=after.hex())]
                record["payloads"] = [[digest, wire] for (kind, digest), wire in objects.items()
                                      if kind == "EditPayload"]
            records.append(record)
            prior = header.model
        self.assertEqual((len(records), len(records[-1]["comparisons"])), (18, 1))
        raw = container(network.parent, *records)
        tip = check_node_trace.check_trace(BytesIO(raw), network=network, sha256=sha256(raw).hexdigest())
        self.assertEqual((tip.height, tip.id.hex(), tip.improvements), (18, records[-1]["id"], 1))
