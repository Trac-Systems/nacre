"""Catalog exports preserve the token IDs used for held-out filtering."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

DATA = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DATA))

import export_catalog
import prepare
from nacre_ref.nbe import H, V1, seq, u32


class ExportCatalogTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.objects = self.root / "objects"
        self.objects.mkdir()
        self.out = self.root / "catalog.jsonl"

    def run_export(self):
        return subprocess.run([sys.executable, "-I", str(DATA / "export_catalog.py"), str(self.root),
                               "--out", str(self.out)], capture_output=True, text=True)

    def test_bundle_and_node_document_names_produce_catalog_rows(self):
        expected = {}
        for prefix, start in (("", 10), ("26-", 200)):
            tokens = list(range(start, start + 160))
            wire = V1 + seq([b"s" * 32]) + b"b" * 32 + seq(map(u32, tokens))
            ident = H("exam-document", wire).hex()
            (self.objects / (prefix + ident)).write_bytes(wire)
            (self.objects / H("exam-blob", wire).hex()).write_bytes(wire)
            expected[ident] = tokens
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [json.loads(line) for line in self.out.read_text().splitlines()]
        self.assertEqual(len(rows), len(expected))
        self.assertEqual({row["id"]: row["tokens"] for row in rows}, expected)
        catalog = prepare.Catalog([self.out], lambda text: [])
        self.assertEqual(catalog.collides("other", "other", expected[rows[0]["id"]][:13]), "13-token shingle")

    def test_bad_typed_document_preserves_an_existing_export(self):
        (self.objects / ("26-" + "0" * 64)).write_bytes(b"bad")
        self.out.write_text("existing\n")
        result = self.run_export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid Document object", result.stderr)
        self.assertEqual(self.out.read_text(), "existing\n")
