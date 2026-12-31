"""Checked exports derive a complete set of Document IDs from the Pool."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

DATA = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DATA))

import export_catalog
import prepare
from nacre_ref.nbe import H, V1, V2, blob, seq, string, u8, u16, u32, u64


def put(objects, kind, wire, typed=False):
    ident = H(export_catalog.TAGS[kind], wire)
    name = f"{kind}-{ident.hex()}" if typed else ident.hex()
    (objects / name).write_bytes(wire)
    return ident


def document(objects, tokens, typed=False, source=b"s" * 32, rendered=b"b" * 32):
    wire = V1 + seq([source]) + rendered + seq(map(u32, tokens))
    return put(objects, 26, wire, typed)


def checked_root(root, records, *, network=8, fork=2, additions=(), installed=False, pool_format=4):
    """Minimal loss inventory with real wire encodings and hash references."""
    inputs = root / "initial-inputs" if installed else root
    objects = inputs / "objects"
    objects.mkdir(parents=True, exist_ok=True)
    suites = b"u" * 32
    entries = []
    ids = []
    for index, tokens in enumerate(records):
        ident = document(objects, tokens, typed=bool(index % 2))
        family = index.to_bytes(32, "big")
        problem = V2 + family + seq([b"s" * 32]) + u8(0) + ident
        entries.append(family + put(objects, 27, problem))
        ids.append(ident)
    shards = [put(objects, 28, V2 + u8(0) + seq(entries))] if entries else []
    buckets = [u8(0) + u32(len(ids)) + seq(shards)]
    buckets.extend(u8(kind) + u32(0) + seq([]) for kind in range(1, 7))
    if pool_format == 4:
        pool = u16(4) + u8(0) + u16(2) + seq(buckets) + suites + u16(1) + u8(8)
    else:
        # A policy 0 Pool, as in the pinned test genesis: no safety generator.
        pool = u16(2) + u8(0) + u16(0) + seq(buckets) + suites
    pool_id = put(objects, 30, pool)
    genesis = V1 + u32(network) + u32(0) + u64(1) + bytes(160) + pool_id + suites + bytes(32)
    (inputs / "genesis.nbe").write_bytes(genesis)

    active_root = root / "objects"
    active_root.mkdir(exist_ok=True)
    extra = [document(active_root, tokens) for tokens in additions]
    contributor = root / "contributor"
    contributor.mkdir(exist_ok=True)
    binding = contributor / "exam-catalog.json"
    binding.write_text(json.dumps({
        "version": 1, "network": network, "fork": fork, "pool": pool_id.hex(),
        "tokenizer": export_catalog.TOKENIZER_ID, "additional_documents": [item.hex() for item in extra],
    }))
    binding.chmod(0o600)
    return ids, extra


class ExportCatalogTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.out = self.root / "catalog.jsonl"

    def run_export(self):
        return subprocess.run([sys.executable, "-I", "-B", str(DATA / "export_catalog.py"), str(self.root),
                               "--out", str(self.out)], capture_output=True, text=True)

    def test_bundle_and_node_document_names_produce_catalog_rows(self):
        records = [list(range(10, 170)), list(range(200, 360))]
        ids, _ = checked_root(self.root, records)
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        inventory = export_catalog.Inventory(self.root)
        rows = list(inventory.checked_rows(self.out))
        self.assertEqual({row["id"]: row["tokens"] for row in rows},
                         {ident.hex(): tokens for ident, tokens in zip(ids, records)})
        records_file = self.root / "records.jsonl"
        records_file.write_bytes(b"".join(export_catalog.json_line(row) for row in rows))
        catalog = prepare.Catalog([records_file], lambda text: [])
        self.assertEqual(catalog.collides("other", "other", records[0][:13]), "13-token shingle")
        self.assertEqual(self.out.stat().st_mode & 0o077, 0)

    def test_a_policy_0_pool_of_a_test_network_exports_its_documents(self):
        records = [list(range(10, 40)), list(range(50, 80))]
        ids, _ = checked_root(self.root, records, pool_format=2)
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = list(export_catalog.Inventory(self.root).checked_rows(self.out))
        self.assertEqual({row["id"] for row in rows}, {ident.hex() for ident in ids})
        suites = b"u" * 32
        policy_2 = u16(2) + u8(0) + u16(2) + seq([u8(kind) + u32(0) + seq([]) for kind in range(7)]) + suites
        with self.assertRaisesRegex(ValueError, "selectors"):
            list(export_catalog.pool_shards(policy_2, suites))
        with self.assertRaisesRegex(ValueError, "trailing|length|finish"):
            list(export_catalog.pool_shards(policy_2[:3] + u16(0) + policy_2[5:] + u16(1) + u8(8), suites))
        founding = u16(4) + u8(0) + u16(0) + policy_2[5:] + u16(1) + u8(8)
        with self.assertRaisesRegex(ValueError, "selectors"):
            list(export_catalog.pool_shards(founding, suites))

    def test_installed_inputs_and_active_additions_both_contribute(self):
        base, active = checked_root(self.root, [[30, 31]], additions=[[39, 40]], installed=True)
        other = self.root / "local-objects"
        other.mkdir()
        document(other, [80, 81])
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        found = list(export_catalog.Inventory(self.root).checked_rows(self.out))
        self.assertEqual({row["id"] for row in found}, {item.hex() for item in base + active})

    def test_available_rendered_text_and_source_identity_are_excluded(self):
        checked_root(self.root, [[30, 31]])
        objects = self.root / "objects"
        rendered = put(objects, 24, V1 + blob(b"Text to exclude"))
        source = put(objects, 25, V1 + b"".join(map(string, ["corpus", "urn:fixture:document", "rev", "license", "uri"]))
                     + rendered * 3 + string("verbatim"))
        ident = document(objects, [40, 41], source=source, rendered=rendered)
        binding_file = self.root / "contributor" / "exam-catalog.json"
        binding = json.loads(binding_file.read_bytes())
        binding["additional_documents"] = [ident.hex()]
        binding_file.write_text(json.dumps(binding))
        export_catalog.export_checked(self.root, self.out)
        inventory = export_catalog.Inventory(self.root)
        catalog = prepare.Catalog([self.out], lambda text: [], inventory)
        self.assertEqual(catalog.collides("other", "  TEXT  to EXCLUDE", [99]), "identity: same text")
        self.assertEqual(catalog.collides("urn:fixture:document", "different", [99]), "identity: same document")
        self.assertEqual(catalog.identity, hashlib.sha256(self.out.read_bytes()).hexdigest())
        self.assertNotIn(b"Text to exclude", self.out.read_bytes())

    def test_no_output_from_a_writer_cannot_reuse_an_old_export(self):
        checked_root(self.root, [[30]])
        export_catalog.export_checked(self.root, self.out)
        before = self.out.read_bytes()
        with patch.object(export_catalog, "write_export", return_value=0):
            with self.assertRaises(FileNotFoundError):
                export_catalog.export_checked(self.root, self.out)
        self.assertEqual(self.out.read_bytes(), before)
        self.assertFalse(list(self.root.glob(".exam-*")))

    def test_empty_or_missing_inventory_refuses(self):
        checked_root(self.root, [])
        self.out.write_bytes(b"old")
        result = self.run_export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("no exam Documents", result.stderr)
        self.assertEqual(self.out.read_bytes(), b"old")
        (self.root / "contributor" / "exam-catalog.json").unlink()
        self.assertEqual(self.run_export().returncode, 1)

    def test_partial_nonempty_export_and_missing_object_refuse(self):
        ids, _ = checked_root(self.root, [[3, 5], [8, 10]])
        export_catalog.export_checked(self.root, self.out)
        lines = self.out.read_bytes().splitlines(keepends=True)
        self.out.write_bytes(b"".join(lines[:2]))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            list(export_catalog.Inventory(self.root).checked_rows(self.out))
        (self.root / "objects" / ids[0].hex()).unlink()
        result = self.run_export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing exam-document", result.stderr)
        self.assertEqual(self.out.read_bytes(), b"".join(lines[:2]))

    def test_changed_pool_and_wrong_tokenizer_invalidate_an_export(self):
        checked_root(self.root, [[30, 31]])
        genesis_path = self.root / "genesis.nbe"
        genesis = genesis_path.read_bytes()
        export_catalog.export_checked(self.root, self.out)
        checked_root(self.root, [[30, 31], [32, 33]], fork=3)
        genesis_path.write_bytes(genesis)
        with self.assertRaisesRegex(ValueError, "stale"):
            list(export_catalog.Inventory(self.root).checked_rows(self.out))
        export_catalog.export_checked(self.root, self.out)
        self.assertEqual(len(list(export_catalog.Inventory(self.root).checked_rows(self.out))), 2)
        binding = self.root / "contributor" / "exam-catalog.json"
        value = json.loads(binding.read_bytes())
        value["tokenizer"] = "0" * 64
        binding.write_text(json.dumps(value))
        result = self.run_export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid checked catalog binding", result.stderr)

    def test_changed_fork_and_modified_wires_are_refused(self):
        ids, _ = checked_root(self.root, [[30, 31]], fork=2)
        export_catalog.export_checked(self.root, self.out)
        checked_root(self.root, [[30, 31]], fork=3)
        with self.assertRaisesRegex(ValueError, "stale"):
            list(export_catalog.Inventory(self.root).checked_rows(self.out))
        (self.root / "objects" / ids[0].hex()).write_bytes(b"bad")
        result = self.run_export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid exam-document object ID", result.stderr)
