"""Python and Rust produce and replay identical founding histories.

The Rust test ``founding_exchange`` in crates/nacre-order writes the Python
and Rust productions of the scripted founding history to
``$CHECK_DIR/cross/{python,rust}``: each directory holds the ordered signed
stream (``blocks.jsonl``), the producer's own rows (``heights.jsonl``) and
the other implementation's rows from replaying that stream. These tests read
those outputs without invoking Cargo: they replay the Rust stream here again,
compare every row, and check the founding origin, its selectors and malformed
boundaries, and that the earlier fixtures keep their bytes.

The Rust test ``founding_exchange::proposals`` writes the separate proposal
exchange to ``$CHECK_DIR/cross/proposals/{python,rust}`` in the same layout
(``reference.py.cross_founding_proposals``); ``ProposalExchange`` replays the
Rust stream again and checks the posting, its refusals, the window, lock-in,
the scheduled migration and the successor block against 10 and 16 directly.
"""
import hashlib
import os
from dataclasses import replace
from pathlib import Path
from unittest import TestCase, skipUnless

from reference.py import cross_founding_blocks as cross
from reference.py import cross_founding_proposals as proposals
from reference.py.nacre_ref import parameters, service
from reference.py.nacre_ref.consensus import NET, V7, V8, Header, SafetyBody, SafetyHeader
from reference.py.nacre_ref.fees import base_fee, deposit_rate
from reference.py.nacre_ref.model import TINY
from reference.py.nacre_ref.nbe import H, NONE, Reader, V1, Z, root, seq, u16
from reference.py.nacre_ref.network import Network
from reference.py.nacre_ref.proofs import Settlement
from reference.py.nacre_ref.trace_paths import ROOT, definition_document

CHECK_DIR = os.environ.get("CHECK_DIR")
FIXTURES = Path(__file__).with_name("fixtures")
# SHA-256 digests of the earlier fixtures and the complete historical trace
# directory. The fixtures are read under their respective selectors.
LEGACY = {
    "reference/py/tests/fixtures/edit-registration.nbe":
        "7462ebfe10f884f8db8d61b5da21403648755a1892f2d84c33ea4559d68b49b4",
    "reference/py/tests/fixtures/node-settlement-proofs.nbe":
        "9e37e3c361b14c06bfeeac7fd05bc36258f1a7471218887ec84c0714c708c8c5",
    "reference/py/tests/fixtures/upgrade-closing.txt":
        "1dd6f01cbdb524f2336568004eb25215f696cab6b96447dd5d666ac545d02ab4",
    "reference/py/tests/fixtures/safety/generator.json":
        "b9c312d2b68c16a7336e0cfd070292c1ffdd00657f00d25d306e9147a24bd4ef",
    "reference/py/tests/fixtures/safety/proof.json":
        "fc753b7dfbb20c7af6680876157ebb89faa246ede4feaf8c019ea70e7759860d",
    "crates/nacre-ledger/tests/fixtures/author-vesting.json":
        "489fcf9e3bef0f211488c9723c7c1d19956c7158d221e3d6df8c84a9ea99654b",
}
TRACE_TREE = ("reference/traces-node", "378ea51ab3b25b735ed724ac16879ea424314d4cfd49b7093db5eb3a6fa36e8f")


def tree_digest(directory):
    """SHA-256 over the sorted relative paths and SHA-256 of every file."""
    lines = sorted(f"{path.relative_to(directory).as_posix()} {hashlib.sha256(path.read_bytes()).hexdigest()}\n"
                   for path in directory.rglob("*") if path.is_file())
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def outputs():
    """The exchange directories, or None when no Rust run named a CHECK_DIR."""
    if CHECK_DIR is None:
        return None
    cross_dir = Path(CHECK_DIR) / "cross"
    for side in ("python", "rust"):
        for name in ("blocks.jsonl", "heights.jsonl", "replay-rust.jsonl" if side == "python" else
                     "replay-python.jsonl"):
            if not (cross_dir / side / name).is_file():
                raise AssertionError(f"blocked: {cross_dir / side / name} is missing; run founding_exchange first")
    return cross_dir


def founding_body(registrations=(), transactions=()):
    """A BlockBody 8 framing around raw records, without the encoder's checks."""
    return (V8 + seq(registrations, 1 << 64) + seq(transactions, 65536) + NONE + NONE + NONE
            + seq((), 1 << 64) + NONE)


@skipUnless(CHECK_DIR, "set CHECK_DIR to the directory the Rust founding_exchange test wrote")
class TwoImplementations(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cross = outputs()
        cls.python = cross.read_jsonl(cls.cross / "python" / "heights.jsonl")
        cls.rust = cross.read_jsonl(cls.cross / "rust" / "heights.jsonl")

    def assertSameRows(self, expected, actual, direction, *, replay=True):
        compare = cross.replay_difference if replay else cross.first_difference
        difference = compare(expected, actual)
        self.assertIsNone(difference, f"{direction}: first difference (row, height, group, field) {difference}")

    def test_two_implementations_identical_roots(self):
        # Each reader on the other's signed stream: the Rust rows of the Python
        # stream as written, the Python rows of the Rust stream recomputed here.
        # Each replay ends with its store's restart row.
        self.assertSameRows(self.python, cross.read_jsonl(self.cross / "python" / "replay-rust.jsonl"),
                            "Rust replay of the Python stream")
        replayed = cross.replay_stream(self.cross / "rust")
        self.assertSameRows(self.rust, replayed, "Python replay of the Rust stream")
        self.assertSameRows(replayed, cross.read_jsonl(self.cross / "rust" / "replay-python.jsonl"),
                            "Python replay written by the Rust run", replay=False)

        # The two independent productions list the same records with the same
        # outcomes and first failing stages, including genesis, the bad copy,
        # both invalid headers, the retries and the reversal. Where the
        # selected branch changes depends on each stream's tie at equal work.
        def shape(row):
            errors = row["errors"] or {}
            return (row["branch"], row["height"], row["attempt"], row["case"], row["outcome"], row["stage"],
                    errors.get("class"))

        def records(rows):
            return [shape(row) for row in rows if row["case"] != "selected"]

        self.assertEqual(records(self.python), records(self.rust))
        for rows in (self.python, self.rust):
            check_fork_choice(self, rows)
        # Before the first signed record the productions are byte-identical:
        # the same producer, times and work search give the same blocks.
        first = next(i for i, row in enumerate(self.python) if row["case"] == "transfer")
        self.assertGreater(first, cross.FUNDED)
        for i in range(first):
            self.assertEqual(cross.comparable(self.python[i]), cross.comparable(self.rust[i]), i)
        # Signatures differ afterwards, and with them every later ID and the
        # landing's Draw. Amounts, burns, supply and counts do not.
        def settled(rows):
            return [row for row in rows[first:] if row["case"] != "selected"]

        for python, rust in zip(settled(self.python), settled(self.rust), strict=True):
            if not all("supply" in (row.get("ledger") or {}) for row in (python, rust)):
                continue
            self.assertEqual(python["ledger"]["supply"], rust["ledger"]["supply"], python["height"])
            self.assertEqual(balances(python), balances(rust), python["height"])
            for field in ("demand", "improvements"):
                self.assertEqual(python["landing"][field], rust["landing"][field], python["height"])

    def test_claims_repair_and_page(self):
        """Independent expectations on both productions' rows for the
        openings, the opaque reservation's expiry, the standalone repair and
        the coverage page."""
        principal = cross.parameters.FOUNDING_MONEY["ReporterPrincipal"]
        for side, rows in (("python", self.python), ("rust", self.rust)):
            # A block that loses an equal-work tie when staged has a reduced
            # row; its full row follows as "selected" once its branch leads.
            # The block IDs decide the tie, so either side may take that path.
            full = {row["origin"]["id"]: row for row in rows
                    if row["outcome"] == "accepted" and "transactions" in row}
            main = {row["case"] + ("" if row["attempt"] == 0 else f"/{row['attempt']}"):
                    full.get((row.get("origin") or {}).get("id"), row) for row in rows
                    if row["branch"] == "main" and row["case"] != "selected"}
            with self.subTest(side):
                self.assertEqual(outcomes(main["wrong-opening"]), [(1, None)])
                self.assertEqual(outcomes(main["finding-1"]), [(0, 1), (0, None)])
                for i in range(2, cross.FINDINGS + 2):
                    self.assertEqual(outcomes(main[f"finding-{i}"])[0], (0, 2), i)
                # Event 7 at c+33 burns the opaque principal: no collection
                # for its target exists yet. The idle blocks around it
                # issue the same BlockPay and burn nothing else.
                by_height = {row["height"]: row for row in rows if row["branch"] == "main"
                             and row["outcome"] == "accepted" and row["case"] != "selected"}
                supply = [int(by_height[cross.EXPIRY + i]["ledger"]["supply"]) for i in (-2, -1, 0)]
                self.assertEqual((supply[1] - supply[2]) + (supply[1] - supply[0]), principal)
                self.assertEqual(spaces(by_height[cross.EXPIRY - 1])[30] - spaces(by_height[cross.EXPIRY])[30], 1)
                # The repair lists zero gain, keeps the improvement count,
                # writes one clearing fact and one pending repair order.
                repair = main["repair/1"]
                self.assertEqual((main["repair-gain"]["outcome"], main["repair-gain"]["stage"]),
                                 ("invalid", "commitments"))
                self.assertEqual(repair["landing"]["gain"], "0")
                self.assertEqual(repair["landing"]["improvements"], main["landing/1"]["landing"]["improvements"])
                self.assertEqual(repair["origin"]["item_count"], cross.SAFETY_ROWS)
                self.assertEqual(spaces(repair)[37], 1)
                self.assertEqual(spaces(repair)[39], spaces(main["finding-4"]).get(39, 0) + 1)
                # The page waits without its supplement, then checks four
                # tests: a new checked prefix of four.
                self.assertEqual((main["missing-supplement"]["outcome"], main["missing-supplement"]["stage"]),
                                 ("pending", "transport"))
                page = main["page/1"]
                before = {key: value for space, key, value in main["finding-5"]["ledger"]["leaves"] if space == 34}
                after = {key: value for space, key, value in page["ledger"]["leaves"] if space == 34}
                added = {key: value for key, value in after.items() if key not in before}
                self.assertEqual(list(added.values()), ["0100" + "04" + "00" * 7])
                self.assertEqual(page["origin"]["item_count"], 0)

    def test_origin_selectors_and_malformed_boundaries(self):
        network = cross.network()
        genesis = self.python[0]
        self.assertEqual(genesis, self.rust[0])
        self.assertEqual(genesis["origin"]["id"], network.id.hex())
        objects = {row["type"]: bytes.fromhex(row["nbe"]) for row in network.trace["objects"]
                   if row["type"] != "FormatDefinition"}
        self.assertEqual((len(objects["Genesis"]), len(objects["State"])), (274, 131))
        self.assertEqual(objects["State"].hex(), genesis["ledger"]["state"])
        self.assertEqual((genesis["ledger"]["ledger_root"], genesis["ledger"]["supply"]), (Z.hex(), "0"))
        self.assertEqual(objects["Formats"][2], 16)
        self.assertTrue(all(objects["Formats"][4+i*35:6+i*35] == b"\x0a\x00" for i in range(16)))
        table = parameters.founding_table(tiny=True, money=dict(parameters.FOUNDING_MONEY))
        self.assertEqual(table[:4], bytes.fromhex("0100c101"))
        settings = parameters.decode(table, founding=True)
        self.assertEqual(len(settings), 193)
        self.assertEqual(settings[parameters.OUTCOME_FLAG][0], 0)
        self.assertEqual(settings[parameters.BLOCK_VERSION][:3], (8, 8, 8))
        self.assertEqual(tuple(settings[6, key][0] for key in ("SampleNumerator", "SampleDenominator", "SampleMin")),
                         (1, 32, 1))
        self.assertEqual(network.parent.column.policy, 2)
        first = next(row for row in self.python if row["height"] == 1 and row["outcome"] == "accepted")
        self.assertEqual(len(bytes.fromhex(first["origin"]["header"])), 591)
        self.assertEqual(first["origin"]["package_bytes"], "9")
        stream = cross.read_jsonl(self.cross / "rust" / "blocks.jsonl")
        record = stream[0]
        self.assertEqual(record["body"], "080000000000000000")

        # Changed source inputs give a different genesis, and against the
        # agreed pins they are refused.
        document = (ROOT / "spec" / "16-safety.md").read_bytes()
        definitions = [definition_document(i) for i in range(16)]
        changed = Network.founding(document.rstrip(b"\n"), definitions, table, TINY, catalog=network.catalog,
                                   net=network.parent.net, time_ms=cross.TIME_MS)
        self.assertNotEqual(changed.id, network.id)
        with self.assertRaisesRegex(ValueError, "source revision"):
            Network.founding(document + b"\n", definitions, table, TINY, catalog=network.catalog,
                             net=network.parent.net, time_ms=cross.TIME_MS, source_revision=network.source_revision)
        with self.assertRaisesRegex(ValueError, "format count"):
            Network.founding(document, definitions + [definitions[0]], table, TINY, catalog=network.catalog,
                             net=network.parent.net, time_ms=cross.TIME_MS)
        rows = parameters.encoded_rows(settings)
        for name, mutated in (("removed row", rows[1:]), ("repeated row", sorted(rows + rows[:1]))):
            with self.subTest(name), self.assertRaises(ValueError):
                parameters.decode(b"\x01\x00" + seq(mutated), founding=True)
        for key, value in (((7, "AuthorPledge"), (4000000, 3999999, 4000000, "units")),
                           (parameters.OUTCOME_FLAG, (1, 0, 1, "flag")),
                           ((6, "SampleDenominator"), (31, 32, 32, "units"))):
            mutated = settings.copy()
            mutated[key] = value
            with self.subTest(key), self.assertRaises(ValueError):
                parameters.decode(b"\x01\x00" + seq(parameters.encoded_rows(mutated)), founding=True)

        # Malformed boundaries on the exchanged height-one block: each change
        # rebuilds the body commitment, package fields and work.
        chain = cross.Chain(network)
        parent = network.parent
        header = SafetyHeader.decode(bytes.fromhex(record["header"]))

        def staged(body, **changes):
            changed = replace(header, body_id=H("block-body", body), package_bytes=len(body),
                              part_root=part_root(body), nonce=0, **changes)
            mined = changed.mine(ids=parent.ids, proof=None)
            row, _ = chain.stage(record | dict(header=mined.encode().hex(), body=body.hex(), case="boundary"))
            return row[-1]

        cases = {
            "trailing body byte": (bytes.fromhex(record["body"]) + b"\0", "trailing bytes"),
            "body version 7": (V7 + bytes.fromhex(record["body"])[2:], "version"),
            "listed SignedTx 2": (founding_body(transactions=(u16(2) * 2 + bytes(40),)), "transaction version"),
        }
        for name, (body, predicate) in cases.items():
            with self.subTest(name):
                row = staged(body, tx_count=1 if "SignedTx" in name else 0)
                self.assertEqual((row["outcome"], row["errors"]["native"]), ("invalid", predicate))
                self.assertEqual(row["origin"]["tip"], network.id.hex())
        # The same height-one block, exactly, is accepted afterwards.
        row, _ = chain.stage(record)
        self.assertEqual(row[-1]["outcome"], "accepted")

        # Each exchanged ReceiptProof 4 verifies here against its header;
        # one changed receipt byte fails.
        for row in self.rust:
            if row["outcome"] != "accepted" or "proofs" not in (row.get("transactions") or {}):
                continue
            settlement = Settlement(SafetyHeader.decode(bytes.fromhex(row["origin"]["header"])), settings)
            for (index, tx_proof, receipt_proof), tx_id in zip(row["transactions"]["proofs"], row["transactions"]["ids"]):
                tx_id, receipt_proof = bytes.fromhex(tx_id), bytes.fromhex(receipt_proof)
                receipt = settlement.verify_receipt(receipt_proof, tx_id, index)
                self.assertEqual(receipt.hex(), row["transactions"]["receipts"][index])
                status = 2 + len(tx_proof) // 2 + 2 + 32
                changed = receipt_proof[:status] + bytes([receipt_proof[status] ^ 1]) + receipt_proof[status + 1:]
                with self.subTest(height=row["height"], index=index), self.assertRaises(ValueError):
                    settlement.verify_receipt(changed, tx_id, index)



def proposal_outputs():
    """The proposal exchange directories, or None without a CHECK_DIR."""
    if CHECK_DIR is None:
        return None
    directory = Path(CHECK_DIR) / "cross" / "proposals"
    for side, replayed in (("python", "replay-rust.jsonl"), ("rust", "replay-python.jsonl")):
        for name in ("blocks.jsonl", "heights.jsonl", replayed):
            if not (directory / side / name).is_file():
                raise AssertionError(f"blocked: {directory / side / name} is missing; run founding_exchange first")
    return directory


@skipUnless(CHECK_DIR, "set CHECK_DIR to the directory the Rust founding_exchange test wrote")
class ProposalExchange(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cross = proposal_outputs()
        cls.python = cross.read_jsonl(cls.cross / "python" / "heights.jsonl")
        cls.rust = cross.read_jsonl(cls.cross / "rust" / "heights.jsonl")

    def assertSameRows(self, expected, actual, direction, *, replay=True):
        compare = cross.replay_difference if replay else cross.first_difference
        difference = compare(expected, actual)
        self.assertIsNone(difference, f"{direction}: first difference (row, height, group, field) {difference}")

    def test_both_replays_identical(self):
        self.assertSameRows(self.python, cross.read_jsonl(self.cross / "python" / "replay-rust.jsonl"),
                            "Rust replay of the Python stream")
        with proposals.test_work():
            replayed = proposals.replay_stream(self.cross / "rust")
        self.assertSameRows(self.rust, replayed, "Python replay of the Rust stream")
        self.assertSameRows(replayed, cross.read_jsonl(self.cross / "rust" / "replay-python.jsonl"),
                            "Python replay written by the Rust run", replay=False)

    def test_posting_window_lock_and_migration(self):
        """Independent expectations from 10 §§2.2-4 and 6 on both
        productions' rows, and the same records, outcomes, supplies and
        balances in both productions. The productions sign differently, so
        the vote's Draw and gain differ: its award splits between author and
        producer differently once it matures, with the same total."""
        def shape(row):
            errors = row["errors"] or {}
            return (row["height"], row["attempt"], row["case"], row["outcome"], row["stage"], errors.get("class"))

        self.assertEqual([shape(row) for row in self.python], [shape(row) for row in self.rust])
        settled = {}
        for side, rows in (("python", self.python), ("rust", self.rust)):
            stream = cross.read_jsonl(self.cross / side / "blocks.jsonl")
            with self.subTest(side):
                settled[side] = self.check_history(rows, stream)
        self.assertEqual(settled["python"], settled["rust"])

    def check_history(self, rows, stream):
        principal = proposals.upgrade.PRINCIPAL
        case = {row["case"]: row for row in rows if row["case"] not in ("idle", "selected")}
        accepted = {row["height"]: row for row in rows if row["outcome"] == "accepted" and row["case"] != "restart"}
        self.assertEqual(sorted(accepted), list(range(proposals.ACTIVATION + 2)))
        ledgers = full_ledgers(rows)
        objects = {(kind, digest): bytes.fromhex(raw) for record in stream
                   for kind, digest, raw in record.get("objects") or ()}
        first = next(r for r in stream if r["case"] == "posting")
        successor = next(H("rules", bytes.fromhex(raw)) for kind, _, raw in first["objects"] if kind == 41)
        table = next(H("parameters", bytes.fromhex(raw)) for kind, _, raw in first["objects"] if kind == 32)
        candidate = next(H("manifest", bytes.fromhex(raw)) for kind, _, raw in first["objects"] if kind == 17)
        for (kind, digest), raw in objects.items():
            if kind == 16:
                r = Reader(raw)
                r.version()
                raw = r.blob(1 << 18)
                r.finish()
            self.assertEqual(H(TAGS.get(kind, "chunk"), raw).hex(), digest)
        funder, short = proposals.FUNDER, proposals.SHORT

        # The genesis holds only the test allocation.
        self.assertEqual(rows[0]["ledger"]["supply"], str(proposals.ALLOCATION))
        self.assertEqual([leaf[0] for leaf in rows[0]["ledger"]["leaves"]], [1])
        # One posting at 1; the repeated proposal and the posting one unit
        # short revert at their action with the fee kept; the exact amount
        # posts the later proposal.
        self.assertEqual(statuses(case["posting"]), [(0, None)])
        self.assertEqual(statuses(case["second-posting"]), [(1, 0)])
        self.assertEqual(statuses(case["short-posting"]), [(1, 0)])
        self.assertEqual(statuses(case["exact-posting"]), [(0, None)])
        for name in ("second-posting", "short-posting"):
            self.assertEqual(count(ledgers[case[name]["height"]], 15), count(ledgers[case[name]["height"] - 1], 15))
        self.assertEqual(count(ledgers[1], 15), 1)
        self.assertEqual(count(ledgers[case["exact-posting"]["height"]], 15), 2)
        # The later posting needs its fee reservation, storage deposit and
        # principal at dispatch: one unit less reverts with the fee kept;
        # the exact amount posts and leaves no spendable unit beyond the fee.
        later_tx = bytes.fromhex(next(r for r in stream if r["case"] == "exact-posting")["transactions"][0])
        exact = ledgers[case["exact-posting"]["height"]]
        posted = [bytes.fromhex(v)[98:-16] for (space, _), v in exact.items() if space == 15]
        later_raw, = [raw for raw in posted if raw in later_tx]
        rate, reserve, remaining, bound = proposal_leaf(exact, later_raw)
        settings = parameters.founding_settings(tiny=True, money=dict(parameters.FOUNDING_MONEY))
        self.assertTrue(bound)
        # The deposit follows the parent rate (08 §2.2) and the fee reservation
        # is base(LIMIT), one ceiling per bill (07 Fees).
        base = int.from_bytes(bytes.fromhex(accepted[2]["ledger"]["state"])[83:99], "little")
        self.assertEqual((rate, reserve, remaining),
                         (deposit_rate(base), deposit_rate(base) * (146 + len(later_raw)), principal))
        needed = base_fee(base, proposals.LIMIT) + reserve + principal
        short_funds = balance(ledgers[case["fund-short"]["height"]], short)
        self.assertEqual(short_funds, needed - 1)
        self.assertEqual(balance(ledgers[case["short-posting"]["height"]], short),
                         short_funds - fee(case["short-posting"]))
        self.assertEqual(balance(ledgers[case["top-up"]["height"]], short), needed)
        states = {height: upgrade_state(row) for height, row in accepted.items()}
        self.assertEqual([(p["bit"], p["status"], p["start"]) for p in states[6]], [(0, 0, 2017), (1, 0, 4033)])
        # Started at 2017; the landing's signal adds its gain to yes and total.
        self.assertEqual(states[2016][0]["status"], 0)
        self.assertEqual(states[2017][0]["status"], 1)
        landing = case["landing"]
        before, after = states[landing["height"] - 1][0], states[landing["height"]][0]
        gain = int(landing["landing"]["gain"])
        self.assertGreater(gain, 0)
        self.assertEqual((after["yes"] - before["yes"], after["total"] - before["total"]), (gain, gain))
        # The window closes at the end of 4032 with 100 yes >= 90 total: lock
        # 4033, activation 6049, the later proposal superseded and both
        # principals refunded at 4033, the superseded leaf deleted.
        locked = states[proposals.LOCK - 1]
        self.assertEqual([(p["bit"], p["status"], p["lock"], p["activation"], p["refunded"]) for p in locked],
                         [(0, 2, proposals.LOCK, proposals.ACTIVATION, True)])
        # The winner keeps its deciding window start; its counters clear.
        self.assertEqual((locked[0]["start"], locked[0]["yes"], locked[0]["total"]), (proposals.START, 0, 0))
        refunds = ledgers[proposals.LOCK]
        self.assertEqual(balance(refunds, funder) - balance(ledgers[proposals.LOCK - 1], funder), principal)
        self.assertEqual(balance(refunds, short) - balance(ledgers[proposals.LOCK - 1], short), principal + reserve)
        self.assertEqual(count(refunds, 15), 1)
        self.assertEqual(states[proposals.LOCK], locked)
        # The scheduled height refuses an ordinary body; the measured
        # migration installs the candidate and the successor rules, frees
        # the bit and deletes the terminal leaf; its body ends with the
        # absent coverage option; one height later the same body is refused.
        migration = accepted[proposals.ACTIVATION]
        self.assertEqual((case["unmigrated"]["outcome"], case["late-migration"]["outcome"]), ("invalid", "invalid"))
        self.assertEqual(migration["case"], "migration")
        self.assertEqual((migration["origin"]["rules"], migration["origin"]["model"]), (successor.hex(), candidate.hex()))
        self.assertEqual(migration["origin"]["item_count"], cross.SAFETY_ROWS)
        self.assertEqual(states[proposals.ACTIVATION], [])
        self.assertEqual(count(ledgers[proposals.ACTIVATION], 15), 0)
        first_raw = next(bytes.fromhex(v)[98:-16] for (space, _), v in ledgers[proposals.ACTIVATION - 1].items()
                         if space == 15)
        first_rate, first_reserve, first_remaining, _ = proposal_leaf(ledgers[proposals.ACTIVATION - 1], first_raw)
        self.assertEqual(first_remaining, 0)
        self.assertEqual(balance(ledgers[proposals.ACTIVATION], funder)
                         - balance(ledgers[proposals.ACTIVATION - 1], funder), first_reserve)
        # BlockBody 8 with no registrations or transactions, then the
        # Transition 2 of the successful measured migration: proposal, its
        # artifact, outcome 0, successor rules, candidate and the lesser
        # minimum (10 §4); no improvement, no repair, comparison 0's rows and
        # the absent coverage option.
        body = bytes.fromhex(next(r for r in stream if r["case"] == "migration")["body"])
        artifact = first_raw[first_raw.index(successor) + 33:first_raw.index(successor) + 65]
        model = proposals.candidate()[0]
        old_minimum = int.from_bytes(bytes.fromhex(accepted[proposals.ACTIVATION - 1]["ledger"]["state"])[34:50],
                                     "little")
        minimum = min(old_minimum, model.size)
        transition = (u16(2) + H("proposal", first_raw) + b"\x01" + artifact + b"\x00" + successor + candidate
                      + minimum.to_bytes(16, "little"))
        self.assertEqual(body[:5], V8 + b"\x00\x00\x01")
        self.assertEqual(body[5:37], H("transition", transition))
        self.assertEqual(body[37:39], b"\x00\x00")
        self.assertEqual(body[-1], 0)
        self.assertEqual(int.from_bytes(bytes.fromhex(migration["ledger"]["state"])[34:50], "little"), minimum)
        successor_row = accepted[proposals.ACTIVATION + 1]
        self.assertEqual(successor_row["case"], "successor")
        self.assertEqual((successor_row["origin"]["rules"], successor_row["origin"]["parameters"]),
                         (successor.hex(), table.hex()))
        self.assertEqual(statuses(successor_row), [(0, None)])
        maturity = settings[7, "Maturity"][0]
        holders = [key for key in (cross.MINER, funder, short)]

        def held(height):
            amounts = [balance(ledgers[height], key) for key in holders if (1, key.account.hex()) in ledgers[height]]
            return amounts if height < landing["height"] + maturity else sum(amounts)

        return [(height, row["ledger"]["supply"], held(height), row["landing"]["improvements"] if "landing" in row else None)
                for height, row in sorted(accepted.items())]


class LegacyFixtures(TestCase):
    def test_legacy_fixtures_unchanged(self):
        for name, digest in LEGACY.items():
            with self.subTest(name):
                self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(tree_digest(ROOT / TRACE_TREE[0]), TRACE_TREE[1])
        # Earlier wire versions keep their own readers and are refused on the
        # founding wire: a Commitment 6 and a SignedTx 1 inside BlockBody 8,
        # a Hello 7 on nacre-data/8 and a version 6 header on a founding parent.
        raw = (FIXTURES / "edit-registration.nbe").read_bytes()
        r = Reader(raw)
        old_header, old_body = r.blob(65536), r.blob(1 << 20)
        r.finish()
        self.assertEqual(Header.decode(old_header).encode(), old_header)
        r = Reader(old_body)
        r.version(u16(6))
        commitment_start = r.pos + 1
        network = cross.network()
        parent = network.parent
        with self.assertRaisesRegex(ValueError, "commitment version"):
            SafetyBody.decode(founding_body(registrations=(old_body[commitment_start:commitment_start + 64],)),
                              settings=parent.book.settings)
        proofs = (FIXTURES / "node-settlement-proofs.nbe").read_bytes()
        r = Reader(proofs, 1 << 20)
        r.version()
        r.count(3)
        r.uint(8)
        Header.decode(r.blob(65536))
        signed = r.blob(196608)
        self.assertEqual(signed[:2], u16(1))
        with self.assertRaisesRegex(ValueError, "transaction version"):
            SafetyBody.decode(founding_body(transactions=(signed,)), settings=parent.book.settings)
        hello = NET + Z + NONE + seq((b"\x1e",))
        with self.assertRaises(ValueError):
            service.data_hello("nacre-data/8", V7 + hello, NET, Z, policy=2)
        with self.assertRaises(ValueError):
            SafetyHeader.decode(old_header)



def check_fork_choice(case, rows):
    """06: among checked tips choose greatest chainwork, then least raw tip ID.

    Recompute the selected tip after every record from the reported IDs and
    chainwork alone and require the row's tip to match.
    """
    genesis = rows[0]["origin"]
    tip = (int(genesis["chainwork"]), bytes.fromhex(genesis["id"]))
    for row in rows[1:]:
        if row["case"] == "selected":
            continue
        if row["outcome"] == "accepted":
            candidate = (int(row["origin"]["chainwork"]), bytes.fromhex(row["origin"]["id"]))
            if candidate[0] > tip[0] or (candidate[0] == tip[0] and candidate[1] < tip[1]):
                tip = candidate
        case.assertEqual(row["origin"]["tip"], tip[1].hex(), (row["branch"], row["height"], row["case"]))


def outcomes(row):
    """Each Receipt 2's status and the safety outcome that closes it."""
    receipts = (bytes.fromhex(raw) for raw in row["transactions"]["receipts"])
    return [(r[34], r[-1] if r[-2:-1] == b"\x01" else None) for r in receipts]


def spaces(row):
    """The number of ledger leaves per space."""
    counts = {}
    for space, _, _ in row["ledger"]["leaves"]:
        counts[space] = counts.get(space, 0) + 1
    return {space: counts.get(space, 0) for space in range(64)}


TAGS = {17: "manifest", 32: "parameters", 41: "rules", 43: "upgrade-spec", 45: "migration",
        46: "migration-transform"}


def statuses(row):
    """Each Receipt 2's status and failed action."""
    receipts = (bytes.fromhex(raw) for raw in row["transactions"].get("receipts", ()))
    return [(r[34], int.from_bytes(r[36:38], "little") if r[35] == 1 else None) for r in receipts]


def fee(row):
    """The fee burned by the sole transaction of `row`."""
    receipt = bytes.fromhex(row["transactions"]["receipts"][0])
    return int.from_bytes(receipt[46:62], "little") if receipt[35] == 1 else int.from_bytes(receipt[44:60], "little")


def full_ledgers(rows):
    """The ledger stream at every accepted main height, rebuilt from the
    genesis leaves and each full row's changes."""
    ledgers, current = {}, None
    for row in rows:
        ledger = row.get("ledger") or {}
        if row["case"] == "genesis":
            current = {(space, key): value for space, key, value in ledger["leaves"]}
        elif "changes" in ledger and row["case"] != "restart":
            current = dict(current)
            for space, key, value in ledger["changes"]:
                if value is None:
                    current.pop((space, key))
                else:
                    current[space, key] = value
        else:
            continue
        ledgers[row["height"]] = current
    return ledgers


def count(ledger, space):
    return sum(1 for leaf_space, _ in ledger if leaf_space == space)


def balance(ledger, key):
    """The balance of `key`'s Account 1 leaf: version, its rule once
    revealed, then the balance."""
    value = bytes.fromhex(ledger[1, key.account.hex()])
    for prefix in (V1 + NONE, V1 + b"\x01" + key.rule):
        if value.startswith(prefix):
            return int.from_bytes(value[len(prefix):len(prefix) + 16], "little")
    raise AssertionError("account leaf")


def proposal_leaf(ledger, raw):
    """Space 15 of a posted proposal: author, rate, reserve, proposer,
    Proposal and remaining principal."""
    value = bytes.fromhex(ledger[15, H("proposal", raw).hex()])
    rate, reserve = (int.from_bytes(value[i:i + 16], "little") for i in (34, 50))
    require_equal = value[98:-16] == raw
    return rate, reserve, int.from_bytes(value[-16:], "little"), require_equal


def upgrade_state(row):
    """The live ProposalState rows of a row's UpgradeState 1."""
    r = Reader(bytes.fromhex(row["ledger"]["upgrade"]))
    r.version()
    r.take(32)
    states = []
    for _ in range(r.count(32)):
        states.append(dict(id=r.take(32), bit=r.uint(1), status=r.uint(1), start=r.uint(8), yes=r.uint(16),
                           total=r.uint(16), lock=r.option(lambda: r.uint(8)), activation=r.option(lambda: r.uint(8)),
                           refunded=bool(r.uint(1))))
    r.finish()
    return states


def balances(row):
    """Account balances from the ledger leaves: space 1 values carry them."""
    return sorted(value for space, _, value in row["ledger"]["leaves"] if space == 1)


def part_root(body):
    return root(body[i:i + (1 << 20)] for i in range(0, len(body), 1 << 20))
