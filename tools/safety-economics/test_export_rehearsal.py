"""Small public trace controls for the rehearsal export."""

from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from export_rehearsal import Rehearsal, base_fee, body_operations, fee_work, main_history
from reference.py.nacre_ref import fees, rewards, safety_economics


def write_rows(path, name, rows):
    (path / f"{name}.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )


class ExportRehearsalTest(unittest.TestCase):
    def test_selected_history_and_accounting(self):
        with TemporaryDirectory() as work:
            traces = Path(work) / "network"
            traces.mkdir()
            prefix = [
                dict(branch="main", height=1, id="first", parent="genesis"),
                dict(branch="main", height=2, id="displaced", parent="first"),
                dict(branch="winner", height=2, id="selected", parent="first"),
                dict(branch="main", height=3, id="tip", parent="selected"),
                dict(branch="orphan", height=4, id="side-tip", parent="tip"),
                dict(branch="control", height=4, id="side-tip", parent="tip"),
            ]
            write_rows(traces, "prefix", prefix)
            write_rows(traces, "blocks", [
                dict(row, payout="producer", supply=supply, fund=fund, txs=txs,
                     body_bytes=9, package_bytes=9, mine_ms=20, stage_ms=2)
                for row, supply, fund, txs in zip(
                    prefix, (25_000_000, 49_999_999, 50_385_802, 75_385_801, 100_385_801, 100_385_801),
                    (0, 0, 3_858, 3_858, 3_858, 3_858), (0, 1, 0, 1, 0, 0), strict=True
                )
            ])
            write_rows(traces, "inclusion", [
                dict(branch="main", height=1, action="registration", role="author", commit="edit",
                     start=1, b=2, fee="0", pledge="4000000"),
                dict(branch="main", height=2, index=0, tx="displaced-transfer", outcome="Success",
                     role="producer", unit_limit=10, tip="0", fee_burned="1", units=3),
                dict(branch="winner", height=2, omitted=0, reason="reserve unavailable"),
                dict(branch="winner", height=2, action="landing", role="author", commit="edit",
                     reward="385802", fund="3858", gain=500),
                dict(branch="main", height=3, index=0, tx="reverted-transfer", outcome="Reverted(0)",
                     role="producer", unit_limit=2, tip="0", fee_burned="1", units=2),
            ])
            write_rows(traces, "wallet", [
                dict(branch="main", height=1, spendable={"author": "0", "producer": "10"}),
            ])
            write_rows(traces, "resources", [
                dict(branch="winner", height=2, event="landing comparison", seconds=2.75, joules=17),
            ])

            out = traces.parent / "export"
            Rehearsal(traces).export(out)
            scenario, (run,) = safety_economics.load(out)
            self.assertEqual(scenario["provenance"], "network")
            self.assertEqual(scenario["source"]["folder"], "network")
            self.assertEqual(len(scenario["source"]["sha256"]), 64)
            self.assertIsNone(scenario["cost_rates"])
            self.assertEqual([row["block"] for row in run.heights], ["first", "selected", "tip"])
            self.assertEqual(sum(row["contribution"] for row in run.heights), 3_858)
            self.assertEqual((run.heights[-1]["supply"], run.heights[-1]["fund"]), (75_385_801, 3_858))
            self.assertEqual(run.heights[-1]["old_fund"], 3_858)
            self.assertEqual(run.heights[-1]["billed_units"], 2)

            at_two = run.attempts[2]
            self.assertEqual(Counter(row["status"] for row in at_two), {"orphaned": 2, "omitted": 1, "included": 1})
            losing_tx = next(row for row in at_two if row.get("tx_id") == "displaced-transfer")
            self.assertEqual(losing_tx["status"], "orphaned")
            self.assertEqual(safety_economics.fee(losing_tx), 0)
            omitted = next(row for row in at_two if row["status"] == "omitted")
            self.assertEqual(omitted["reason"], "reserve unavailable")
            landing, = run.settlements[2]
            self.assertEqual(landing["costs"], {"joules": 17})
            self.assertEqual(landing["comparisons"][0]["seconds"], 2.75)
            reverted, = run.settlements[3]
            self.assertEqual((reverted["status"], safety_economics.fee(reverted)), ("reverted", 1))
            outside = [row for row in run.attempts[3] if row["source_block"] == "side-tip"]
            self.assertEqual({row["source_branch"] for row in outside}, {"orphan", "control"})
            for row in outside:
                self.assertEqual((row["height"], row["source_height"]), (3, 4))
                self.assertEqual(row["costs"], {"bytes": 9})
                self.assertEqual((row["mine_ms"], row["stage_ms"]), (20, 2))

            # Supply and funding also reconcile with the measurement when given
            # the balances needed by this compact, pre-funded test history.
            run.meta["initial_balances"] = {"author": 4_000_000, "producer": 10}
            replay = safety_economics.Projection(run).run_replay(rewards.Terms(*safety_economics.DEFAULT))
            self.assertEqual(replay.replay_differences, {})
            self.assertEqual((replay.levy, replay.fund), (3_858, 3_858))

    def test_receipt_work_follows_the_per_million_fee(self):
        for base, work in ((1, 0), (1, 1), (1, 2_000_000), (15_625, 64), (999_999, 7), (10**12, 16_777_216)):
            self.assertEqual(base_fee(base, work), fees.base_fee(base, work))
        # A fee names its billed work only when exactly one work count rounds up to it.
        self.assertEqual([fee_work(fee, 1_000_000) for fee in (0, 1, 3)], [0, 1, 3])
        self.assertEqual(fee_work(16, 15_625_000), 1)
        self.assertEqual(fee_work(fees.base_fee(10**12, 16_777_216), 10**12), 16_777_216)
        self.assertIsNone(fee_work(1, 1))
        self.assertIsNone(fee_work(1, 500_000))

    def test_missing_selected_parent_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "missing or invalid parent"):
            main_history([dict(branch="main", height=2, id="tip", parent="missing")])

    def test_wire_transfer_framing_keeps_each_fee_limit(self):
        sender, recipient = bytes([1]) * 32, bytes([2]) * 32

        def signed_transfer(limit, amount):
            envelope = b"\x03\x00\x03\x00" + bytes(8)
            participant = sender + bytes(2 + 8 + 1 + 1)
            fees = bytes(16) + (2).to_bytes(16, "little") + limit.to_bytes(8, "little") + bytes(8)
            action = b"\x00\x01\x00" + recipient + bytes(32) + amount.to_bytes(16, "little")
            return envelope + participant + fees + action + bytes(3)

        first, second = signed_transfer(500, 60), signed_transfer(600, 70)
        body = b"\x08\x00\x00\x02" + first + second
        _, txs = body_operations(dict(branch="main", height=1, body=body.hex()))
        self.assertEqual([(tx.limit, tx.tip, tx.size) for tx in txs],
                         [(500, 2, len(first)), (600, 2, len(second))])
        self.assertEqual([tx.transfers for tx in txs], [[(recipient.hex(), 60)], [(recipient.hex(), 70)]])


if __name__ == "__main__":
    unittest.main()
