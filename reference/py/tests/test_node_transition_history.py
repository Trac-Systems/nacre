"""Cross-check the archived branch inputs and historical proof selectors."""
from dataclasses import replace
from gzip import open as gzip_open
from json import loads
from unittest import TestCase

from reference.py.nacre_ref import outcome, parameters, upgrade
from reference.py.nacre_ref.consensus import Header, TestHeader, Transition, V7, difficulty, work_key_height
from reference.py.nacre_ref.nbe import H, Reader, V1, root, u16
from reference.py.nacre_ref.network import Network
from reference.py.nacre_ref.proofs import Settlement
from reference.py.nacre_ref.replay import replay
from reference.py.nacre_ref.trace_paths import NODE_TRANSITIONS


def unhex(row, field):
    return bytes.fromhex(row[field])


def header(row):
    raw = unhex(row, "header")
    if raw[:2] != V7:
        return Header.decode(raw)
    reader = Reader(raw, 3997)
    active = TestHeader._read(reader)
    reader.finish()
    return active


class TransitionHistory(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = loads((NODE_TRANSITIONS / "history.json").read_bytes())

    def test_archive_links_work_keys_and_preserves_every_mined_package(self):
        fixture = self.fixture
        genesis = unhex(fixture, "genesis")
        first = header(fixture["first"])
        origin = first.time_ms - fixture["time_step"]
        settings = parameters.decode(parameters.table(puzzle=parameters.PUZZLE))
        puzzle = {name: settings[6, name][0] for name in parameters.WORK_FIELDS}
        forks = {"common": (0, [])}
        count = {}
        last = {}
        anchors = {"prepared": "common", "drift": "common", "active": "prepared",
                   "failed": "drift", "rejected": "prepared"}
        with gzip_open(NODE_TRANSITIONS / "history.jsonl.gz", "rt", encoding="ascii") as archive:
            for line in archive:
                row = loads(line)
                tag = row["branch"]
                if tag not in forks:
                    chainwork, prior = forks[anchors[tag]]
                    forks[tag] = chainwork, prior.copy()
                chainwork, prior = forks[tag]
                block = header(row)
                body = unhex(row, "body")
                parts = bytearray(body)
                for payload in row["payloads"]:
                    raw = unhex(payload, "nbe")
                    self.assertEqual(H("edit-payload", raw), unhex(payload, "id"))
                    parts.extend(raw)
                self.assertEqual(block.parent, prior[-1].id if prior else genesis, (tag, block.height))
                self.assertEqual(block.height, len(prior) + 1)
                self.assertEqual(block.id, unhex(row, "block"))
                self.assertEqual(block.genesis, genesis)
                self.assertEqual(block._version, body[:2])
                self.assertEqual(block.body_id, H("block-body", body))
                self.assertEqual(block.state, H("state", unhex(row, "state")))
                self.assertEqual((len(parts), root((parts,))), (block.package_bytes, block.part_root))
                key_height = work_key_height(block.height)
                key = prior[key_height - 1].id if key_height else genesis
                self.assertEqual((key_height, key), (row["work_key_height"], unhex(row, "work_key")))
                # Fixed interval means the clock vector needs no per-block copy.
                times = range(origin, block.time_ms, fixture["time_step"])
                self.assertEqual(len(times), block.height)
                self.assertEqual(difficulty(times, prior[-1].work if prior else 0, puzzle), block.work)
                chainwork += block.work
                self.assertEqual(chainwork, row["work"])
                prior.append(block)
                forks[tag] = chainwork, prior
                count[tag] = count.get(tag, 0) + 1
                last[tag] = block
        cases = fixture["cases"]
        post = cases["prepared"]["post"]["height"]
        activation = cases["prepared"]["lock"]["activation"]
        self.assertEqual(count, dict(common=post-1, prepared=activation-post, drift=activation-post,
                                     active=2, failed=1, rejected=1))
        for tag, row in (("prepared", cases["prepared"]["parent"]), ("drift", cases["drift"]["parent"]),
                         ("active", cases["prepared"]["zero_scale"]), ("failed", cases["drift"]["failed"]),
                         ("rejected", cases["prepared"]["rejected"])):
            self.assertEqual(last[tag].id, unhex(row, "block"))

    def test_proof_versions_match_the_scheduled_outcomes(self):
        fixture = self.fixture
        prepared, drift = (fixture["cases"][name] for name in ("prepared", "drift"))
        for branch in (prepared, drift):
            vote, lock, refund = (branch[name] for name in ("signal", "lock", "refund"))
            self.assertGreater(vote["total"], 0)
            self.assertEqual(vote["yes"], vote["total"])
            self.assertEqual(lock["height"] + 1, refund["height"])
            self.assertEqual(lock["activation"] - refund["height"], upgrade.WINDOW)

        for row, version in ((prepared["post"], 2), (prepared["active"], 3),
                             (prepared["rejected"], 2), (drift["failed"], 2)):
            with self.subTest(height=row["height"], version=version):
                hdr = header(row)
                settlement = Settlement(hdr)
                tx, receipt = unhex(row, "tx"), unhex(row, "receipt")
                self.assertEqual(tx[:2], u16(version))
                self.assertEqual(receipt[:2], u16(version))
                self.assertEqual(receipt[2:2+len(tx)], tx)
                tx_id = unhex(row, "id")
                self.assertEqual(settlement.verify_tx(tx, tx_id, 0).id, tx_id)
                self.assertEqual(settlement.verify_receipt(receipt, tx_id, 0)[:35], V1 + tx_id + b"\0")
                with self.assertRaisesRegex(ValueError, "version"):
                    settlement.verify_receipt(receipt[:2] + u16(5-version) + receipt[4:], tx_id, 0)
                if "transition" in row:
                    wire = unhex(row, "transition")
                    transition = Transition.decode(wire)
                    self.assertEqual(transition.rules, hdr.rules)
                    self.assertEqual(transition.model, hdr.model)
                    self.assertEqual(unhex(row, "body")[-35:], b"\1" + H("transition", wire) + b"\0\0")

        active = prepared["active"]
        self.assertEqual(Transition.decode(unhex(active, "transition")).outcome, 0)
        self.assertEqual(Transition.decode(unhex(drift["failed"], "transition")).outcome, 1)
        self.assertEqual(Transition.decode(unhex(prepared["rejected"], "transition")).outcome, 3)
        self.assertEqual(drift["parent"]["base_rate"], 2)
        self.assertNotEqual(header(active).net, header(prepared["rejected"]).net)
        self.assertEqual(unhex(prepared["zero_scale"], "body"), V7 + bytes(5))
        registry = outcome.Registry(tuple(replace(family, enabled=True) for family in outcome.Registry.launch().families))
        self.assertEqual(unhex(prepared["zero_scale"], "plan"), outcome.Plan.initial(registry).encode(registry))

    def test_default_history_rejects_isolated_origin_before_work(self):
        default = Network()
        first = self.fixture["first"]
        self.assertEqual(default.id, unhex(self.fixture, "default_genesis"))
        with self.assertRaisesRegex(ValueError, "wrong-branch"):
            replay(default, default.parent, unhex(first, "body"), header=unhex(first, "header"))
