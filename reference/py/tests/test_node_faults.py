"""Controlled alternatives, faults and forks (06 §§Score disputes and Policy 1
disputes, 08 §6.5 compact filing, 11 §6.2, 12 §Policy 1 history).

The module builds the fork set once with ``node_forks.generate`` and keeps
both fixture histories open. The saved vectors in
``reference/traces-node/forks`` must be reproduced byte for byte.
"""

from contextlib import ExitStack
from dataclasses import replace
from json import loads
from unittest import TestCase
from unittest.mock import patch

from reference.py import node_forks as forks
from reference.py.nacre_ref import consensus, replay, transactions, verification
from reference.py.nacre_ref.nbe import H, Reader, Z, root, u16, u64
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.node_stream import PART_BYTES
from reference.py.nacre_ref.records import transport_id
from reference.py.nacre_ref.verification import ItemResult

GENERATED = None
_STACK = ExitStack()


def setUpModule():
    global GENERATED
    GENERATED = _STACK.enter_context(forks.generate())


def tearDownModule():
    _STACK.close()


def stop_before_scoring(*args, **kwargs):
    raise AssertionError("invalid evidence reached a model")


def overwrite(raw, offset, part):
    return raw[:offset] + part + raw[offset + len(part):]


def raw(value):
    return bytes.fromhex(value)


def decode_header(wire):
    """Read a version-7 test header without its network pins."""
    r = Reader(wire, len(wire))
    header = consensus.TestHeader._read(r)
    r.finish()
    return header


class Fixture(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.g = GENERATED
        cls.v = loads(forks.encoded(cls.g.vectors))
        cls.forks = cls.g.forks
        cls.f = cls.forks.f
        cls.context = cls.v["context"]

    def landing(self, name):
        return {"honest": self.forks.honest, "thinking": self.forks.thinking,
                "first-value": self.forks.first_value}[name]


class SavedVectors(Fixture):
    def test_manifest_and_body_recipe_are_reproduced(self):
        self.assertEqual((forks.FORKS / forks.MANIFEST).read_text(), forks.encoded(self.g.vectors))
        saved = (forks.FORKS / forks.HONEST_BODY).read_bytes()
        self.assertEqual(saved, self.g.body)
        body = forks.expand_zero_runs(saved)
        self.assertEqual(body, self.forks.honest.body)
        self.assertEqual(H("block-body", body), self.forks.honest.header.body_id)
        self.assertLess(len(saved), len(body) // 7)

    def test_alternatives_are_resigned_and_remined_on_one_parent(self):
        payload = raw(self.context["payload"])
        honest = forks.expand_zero_runs(self.g.body)
        auths = set()
        for name, record in self.v["blocks"].items():
            with self.subTest(block=name):
                header = decode_header(raw(record["header"]))
                self.assertEqual(header.id.hex(), record["id"])
                self.assertEqual((header.parent.hex(), header.height), (self.context["parent"], self.context["height"]))
                self.assertEqual((header.item_count, header.bond), (2104, 1000000))
                rows, offset = list(self.f.wires), record["items_offset"]
                for fault in record["faults"]:
                    rows[fault["index"]] = raw(fault["row"])
                body = honest[:offset] + forks.seq(rows)
                self.assertEqual(body, self.landing(name).body)
                self.assertEqual(H("block-body", body), header.body_id)
                package = body + payload
                self.assertEqual(len(package), header.package_bytes)
                self.assertEqual(root(package[i:i + PART_BYTES] for i in range(0, len(package), PART_BYTES)),
                                 header.part_root)
                prefix = b"\3\0" + raw(self.context["draw"]) + raw(self.context["before"]) + raw(self.context["after"])
                ids = [H("exam-result", prefix + row) for row in rows]
                self.assertEqual(root(ids), header.item_root)
                for index, result in record["results"].items():
                    self.assertEqual(ids[int(index)].hex(), result)
                auths.add(header.score_auth.encode() if hasattr(header.score_auth, "encode") else header.score_auth)
        self.assertEqual(len(auths), 3)
        self.assertEqual(len({record["item_root"] for record in self.v["blocks"].values()}), 3)


class Faults(Fixture):
    def test_invented_thinking_id_is_parsable_and_outside_the_first_sample(self):
        thinking = self.context["thinking"]
        position, offset = thinking["position"], thinking["offset"]
        honest = self.f.items[position]
        fault, = self.v["blocks"]["thinking"]["faults"]
        self.assertEqual(fault["index"], position)
        row_bytes = raw(fault["row"])
        reader = Reader(row_bytes, len(row_bytes))
        altered = ItemResult.read_bound(reader, self.forks.pair, position)
        reader.finish()
        self.assertEqual((altered.kind, altered.ordinal, altered.baseline, altered.child, altered.before_ids),
                         (25, honest.ordinal, honest.baseline, honest.child, honest.before_ids))
        changed = [i for i, (a, b) in enumerate(zip(altered.after_ids, honest.after_ids)) if a != b]
        self.assertEqual((changed, len(altered.after_ids)), ([offset], len(honest.after_ids)))
        self.assertEqual((honest.after_ids[offset], altered.after_ids[offset]),
                         (thinking["honest"], thinking["invented"]))
        self.assertLess(max(altered.after_ids), forks.ORDINARY)
        self.assertNotIn(forks.THINK_CLOSE, altered.after_ids)
        tokenizer = self.forks.p.book.active_data[35, bytes.fromhex(replay.PINS[0][1])]
        with JobExecution.for_test(self.forks.p.book.settings, resources=self.forks.resources,
                                   tokenizer=tokenizer) as jobs:
            for ids in (honest.after_ids, altered.after_ids):
                jobs.check_endpoint(self.forks.pair.draw, position, altered.child, ids)
        later = self.v["later_public_proof"]
        self.assertEqual((later["sample"], later["checked"], later["sampled"]), ("first", 82, False))

    def test_sampled_detection_and_later_public_proof(self):
        sampled, later = self.v["sampled_detection"], self.v["later_public_proof"]
        thinking, parent = self.v["blocks"]["thinking"]["id"], self.context["parent"]
        self.assertEqual(sampled["evidence"], later["proof"])
        self.assertEqual(sampled["verdict"], later["verdict"])
        self.assertEqual(sampled["verdict"], dict(index=2103, reason="item-mismatch", upheld=True,
                                                  work=sampled["verdict"]["work"]))
        self.assertEqual((sampled["excluded"], sampled["tip"]), ([thinking], parent))
        self.assertEqual(later["selected_before"], later["descendant"])
        self.assertEqual((later["endpoint_jobs"], later["tip_after"]), (2, parent))
        self.assertEqual(later["excluded"], sorted((thinking, later["descendant"])))
        honest = later["honest"]
        self.assertEqual((honest["verdict"]["reason"], honest["verdict"]["upheld"], honest["tip"]),
                         ("item-correct", False, self.v["blocks"]["honest"]["id"]))
        self.assertEqual(honest["verdict"]["work"], later["verdict"]["work"])
        proof, row = raw(later["proof"]), raw(self.v["blocks"]["thinking"]["faults"][0]["row"])
        self.assertEqual(proof[:34 + len(row)], u16(3) + raw(thinking) + row)
        self.assertEqual(len(proof), 34 + len(row) + 19 + 32 * proof[34 + len(row) + 18])

    def test_public_proof_binding_failures_are_rejected_before_scoring(self):
        index = self.forks.index()
        accepted = self.forks.stage(index, self.forks.thinking, sample_last=False)
        self.forks.stage(index, self.forks.honest, sample_last=False)
        target = accepted.child.id
        proof = raw(self.v["later_public_proof"]["proof"])
        self.assertEqual(index.item_proof(target, 1, 2103), proof)
        row = raw(self.v["blocks"]["thinking"]["faults"][0]["row"])
        path_at = 34 + len(row)
        path = proof[path_at:]
        n = path[18]
        honest_row = self.f.wires[2103]
        with patch.object(JobExecution, "scorer", side_effect=stop_before_scoring):
            for name, data in (("version", u16(2) + proof[2:]), ("truncated", proof[:-1]), ("extra", proof + b"\0"),
                               ("honest row", proof[:34] + honest_row + path),
                               ("index", overwrite(proof, path_at + 2, u64(2102))),
                               ("count", overwrite(proof, path_at + 10, u64(2105))),
                               ("missing sibling", proof[:path_at + 18] + bytes((n - 1,)) + path[19:-32]),
                               ("surplus sibling", proof[:path_at + 18] + bytes((n + 1,)) + path[19:] + Z),
                               ("other block", overwrite(proof, 2, raw(self.v["blocks"]["honest"]["id"])))):
                with self.subTest(mutation=name), self.assertRaises(ValueError):
                    index.dispute(data, peer="peer")
            # An unknown target is missing data, not a disproof.
            with self.assertRaisesRegex(consensus.Pending, "missing-data"):
                index.dispute(overwrite(proof, 2, Z), peer="peer")
            self.assertEqual((index.verdicts, index.evidence), ({}, {}))
        verdict = index.dispute(proof, peer="peer")
        self.assertEqual(verdict, self.v["later_public_proof"]["verdict"])
        self.assertEqual(index.tip.id, self.forks.p.id)


class Collection(Fixture):
    def test_equal_and_unequal_collection_with_exact_billing(self):
        c = self.v["collection"]
        blocks = self.v["blocks"]
        for name, status, units, extra, upheld, grant in (("equal", 0, 208800, 100000, False, 1000000),
                                                          ("unequal", 0, 212768, 750000, True, 0),
                                                          ("thinking", 0, 209696, 750000, True, 0)):
            record = c[name]
            with self.subTest(case=name):
                self.assertEqual((record["status"], record["units"], record["extra"], record["upheld"],
                                  record["grant_free"], record["endpoint_jobs"]),
                                 (status, units, extra, upheld, grant, 2))
                filing, signed = raw(record["filing"]), raw(record["signed"])
                self.assertEqual(len(filing), 85 + 32 * record["siblings"])
                self.assertIn(b"\x37" + filing, signed)
                target = blocks[record["target"]]
                self.assertEqual(filing[2:34].hex(), target["id"])
                self.assertEqual(filing[34:66].hex(), target["results"][str(record["index"])])
                self.assertEqual(record["excluded"], [target["id"]] if upheld else [])
                proof = raw(record["proof"])
                self.assertEqual(proof[:34], u16(3) + raw(target["id"]))
                self.assertTrue(proof.endswith(filing[66:]))
        equal = c["equal"]
        self.assertEqual((len(raw(equal["filing"])), len(raw(equal["signed"])), equal["siblings"],
                          equal["intrinsic"] + 1000), (469, 3953, 12, 65248))
        self.assertEqual(c["unequal"]["work"], equal["work"])
        self.assertEqual(c["thinking"]["proof"], self.v["later_public_proof"]["proof"])

    def test_wrong_binding_fails_at_dispatch_and_missing_suffix_waits(self):
        p, f = self.forks.p, self.f
        landing = self.forks.first_value
        before, _, _, _ = replay.start_block(p, None)
        initial = before.committed_root()
        sibling = landing.sibling(self.forks.payloads)

        def settle(action, source=sibling):
            return transactions.settle(before, (f.filing_tx(action),), p.net, p.height + 1,
                                       lookup=lambda _: f.resolve(action, source))[1]

        with patch.object(JobExecution, "scorer", side_effect=stop_before_scoring):
            for name, action in (("result", replace(landing.action, result=Z)),
                                 ("result of another row", replace(landing.action, result=landing.ids[1]))):
                with self.subTest(binding=name):
                    tx = settle(action)
                    self.assertEqual((tx["bills"][0]["status"], tx["bills"][0]["units"], tx["extra"]), (1, 65248, 0))
            raw_header, body, source = sibling
            for copy in ((raw_header, body, type(source)()), (raw_header, body[:-1], source)):
                with self.assertRaisesRegex(consensus.Pending, "missing-data"):
                    settle(landing.action, copy)
        self.assertEqual(before.committed_root(), initial)
        suffix = self.v["missing_suffix"]
        self.assertEqual(suffix["outcomes"], {name: "pending:missing-data" for name in
                                              ("body-last-byte", "body-suffix-rows", "detached-payload")})
        self.assertEqual(suffix["complete"], "item-mismatch")


class Forks(Fixture):
    def test_pin_boundary_for_23_24_and_25_descendants(self):
        pin = self.v["pin"]
        self.assertEqual(pin["proof"], self.v["later_public_proof"]["proof"])
        parent = self.context["parent"]
        for case in pin["cases"]:
            depth = case["descendants"]
            with self.subTest(descendants=depth):
                self.assertEqual((case["timely"], case["timely_excluded"], case["evidence_kept"]),
                                 (parent, depth + 1, True))
                if depth == 23:
                    self.assertEqual((case["late"], case["late_tip"], case["stopped"], case["pin"]),
                                     ("removed", parent, False, pin["parent_height"]))
                else:
                    self.assertEqual((case["late"], case["late_tip"], case["stopped"], case["pin"]),
                                     ("finality-conflict", case["tip"], True, pin["parent_height"] + depth - 23))

    def test_losing_filing_keeps_proof_and_undoes_payment(self):
        losing = self.v["losing_filing"]
        self.assertEqual(losing["replacement"], self.v["collection"]["thinking"]["replacement"])
        self.assertEqual((losing["paid_credit"], losing["paid_grant_free"]), (True, 0))
        self.assertEqual((losing["tip"], losing["recovered_tip"]), (losing["winner"][-1], losing["winner"][-1]))
        self.assertEqual((losing["credit_after"], losing["grant_restored"], losing["evidence_kept"],
                          losing["recovered_view"]), (False, True, True, True))
        thinking = self.v["blocks"]["thinking"]["id"]
        self.assertEqual((losing["excluded"], losing["recovered_excluded"]), ([thinking], [thinking]))

    def test_cut_and_raise_are_undone_with_the_decisive_landing(self):
        cut = self.v["cut_raise"]
        self.assertTrue(cut["simulated_clock"])
        self.assertEqual((cut["position"], cut["invented"][0], len(cut["invented"])), (1544, 1544, 12))
        self.assertEqual((cut["close"], cut["published_height"]), (cut["origin"] + 24, cut["origin"] + 23))
        losing, winning = cut["losing"], cut["winning"]
        self.assertEqual((losing["capacity"], winning["capacity"]), ([9, 1, 1, 1], [9, 1, 1, 1]))
        self.assertEqual((losing["level"], losing["next_level"], winning["level"], winning["next_level"]),
                         (1, 1, 0, 0))
        self.assertEqual((losing["scale"], winning["scale"], losing["rows"]), (2, 2, winning["rows"]))
        self.assertNotEqual(losing["bands"], winning["bands"])
        self.assertGreater(losing["positions"], winning["positions"])
        self.assertEqual((cut["selected"], cut["removed"], cut["grant_restored"]), (cut["winning_tip"], True, True))
        header = decode_header(raw(cut["header"]))
        self.assertEqual(header.id.hex(), cut["landing"])
        self.assertEqual(raw(cut["proof"])[:34], u16(3) + header.id)

    def test_switch_rollback_spans_the_activation(self):
        s = self.v["switch_rollback"]
        self.assertEqual((s["first"], s["second"], s["active_version"]), (s["active"], s["following"], "0700"))
        self.assertEqual(s["pin"][0], s["parent_height"])
        self.assertTrue(all(s[k] for k in ("pin_kept", "recovered", "replayed_active", "replayed_old")))
        self.assertEqual(len({s[k] for k in ("legacy", "active", "other_legacy", "other_active", "following")}), 5)


class Exchanges(Fixture):
    def test_pages_and_single_rows_from_retained_tables(self):
        e = self.v["exchanges"]
        pages = e["pages"]
        self.assertEqual(([p["index"] for p in pages], pages[-1]["rows"]), (list(range(0, 2104, 31)), 27))
        self.assertTrue(all(p["rows"] == 31 for p in pages[:-1]))
        header = decode_header(raw(self.v["blocks"]["thinking"]["header"]))
        honest_header = decode_header(raw(self.v["blocks"]["honest"]["header"]))
        offset = self.context["thinking"]["offset"]
        rows = {}
        for single in e["singles"]:
            wire = raw(single["wire"])
            head = header if single["block"] == "thinking" else honest_header
            with self.subTest(block=single["block"], index=single["index"]):
                row, = verification.comparison_membership(wire, head, single["index"], single=True)
                rows[single["block"], single["index"]] = row
                self.assertEqual(wire[:34], u16(2) + head.id)
                with self.assertRaises(ValueError):
                    verification.comparison_membership(wire, head, single["index"] - 1, single=True)
                other = honest_header if head is header else header
                with self.assertRaises(ValueError):
                    verification.comparison_membership(wire, other, single["index"], single=True)
        invented, honest = rows["thinking", 2103], rows["honest", 2103]
        self.assertEqual((invented.child, invented.after_ids[offset], honest.after_ids[offset]),
                         (honest.child, self.context["thinking"]["invented"], self.context["thinking"]["honest"]))
        self.assertEqual(rows["thinking", 0].encode(draw=self.forks.pair.draw), self.f.wires[0])
        self.assertEqual(raw(e["item"]), raw(self.v["later_public_proof"]["proof"]))
        self.assertNotEqual(e["near_end"]["thinking"]["inv"], e["near_end"]["honest"]["inv"])
        self.assertEqual(e["near_end"]["thinking"]["rows"], 31)
        for single in e["singles"]:
            self.assertEqual(len(transport_id(72, raw(single["wire"]))), 32)
