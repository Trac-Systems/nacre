"""Integration tests for the shared vector manifest, coverage and activation refusal.

The strict comparison of the committed files with a fresh generation is
``python -B check_node_suite.py``. These tests check the properties that
must hold even when the discovered tests have changed since regeneration.
"""
import json
from pathlib import Path
from unittest import TestCase

from reference.py import check_node_suite as suite

ROOT = Path(__file__).resolve().parents[3]


class IntegrationGate(TestCase):
    def setUp(self):
        self.manifest = json.loads(suite.MANIFEST.read_text())
        self.coverage = json.loads(suite.COVERAGE.read_text())

    def test_manifest_matches_the_vectors_exactly(self):
        fresh = suite.manifest()
        self.assertEqual(self.manifest, fresh)
        self.assertEqual([row["path"] for row in fresh["inputs"]],
                         sorted((row["path"] for row in fresh["inputs"]), key=str.encode))
        self.assertTrue(fresh["selectors"]["test_only"])
        self.assertFalse(fresh["selectors"]["approved"])
        suite.check_secrets()

    def test_every_listed_test_still_exists_and_group_files_compile(self):
        fresh = suite.coverage(suite.manifest())
        current = {(group["group"], row["path"]): set(row["tests"])
                   for group in fresh["groups"] for row in group["files"]}
        for group in self.coverage["groups"]:
            for row in group["files"]:
                with self.subTest(group=group["group"], path=row["path"]):
                    self.assertLessEqual(set(row["tests"]), current[group["group"], row["path"]])
        self.assertEqual(fresh["ignored"], self.coverage["ignored"])
        self.assertEqual([g["group"] for g in fresh["groups"]], [g for g, _ in suite.GROUPS])
        self.assertEqual(len(suite.GROUPS), 80)
        gate = next(g for g in fresh["groups"] if g["group"] == "integration_gate")
        self.assertEqual(gate["status"], "tests present")

    def test_benchmark_inputs_reproduce_the_spec_literals(self):
        values = suite.benchmarks()
        self.assertEqual(values, self.coverage["benchmarks"])
        launch, wider = values["launch"], values["wider_residual"]
        self.assertEqual((launch["position_1"], launch["load_and_manifest"], launch["worst_panel"]),
                         (210436448, 9011284500480, 131437182843904))
        self.assertEqual((launch["five_panels_4096_positions"], launch["five_pass_headroom"]),
                         (661583960730624, 58416039269376))
        self.assertEqual((wider["worst_panel"], wider["forward_reserve"]), (156006672432128, 330978996733344))
        boundary = values["migration_boundary"]
        self.assertEqual((boundary["attempt"], boundary["loss_forward"], boundary["success_forward"]),
                         (290040050087936, 569255435067296, 596046416076704))
        for timing in values["timing"].values():
            self.assertIsNone(timing["measured"])

    def test_default_network_refuses_unapproved_activation(self):
        refusal = suite.check_refusal()
        self.assertEqual(refusal["bridge"], "no approved answer credit activation")
        self.assertIn("unsupported predecessor definitions", refusal["isolated_definition"])
        self.assertEqual(refusal["default_genesis"], self.manifest["selectors"]["default_genesis"])
        self.assertNotEqual(refusal["default_genesis"], self.manifest["selectors"]["test_genesis"])

    def test_gates_stay_open_and_discrepancies_are_accounted(self):
        suite.check_discrepancies()
        self.assertEqual([d["id"] for d in self.coverage["discrepancies"]],
                         [d["id"] for d in suite.DISCREPANCIES])
        for row in self.coverage["qualification"]:
            self.assertEqual((row["status"], row["evidence"]), ("open", None))
        gates = {row["gate"]: row["status"] for row in self.coverage["gates"]}
        self.assertEqual((gates["measurement"], gates["qualification"]), ("open", "open"))
        self.assertEqual(gates["activation"], "closed by rule")
