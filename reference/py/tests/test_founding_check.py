"""The independent founding bundle verifier.

A bundle written here from the reference founding assembly (``Network.founding``
on the disposable tiny inputs: repository definitions, the fixture catalog under
its Pool 4 root and the bound money values) verifies, derives the same G as
the Rust generator for those inputs, and refuses each changed input. The
standard-library BLAKE3 fallback matches the package.
"""
import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from unittest import TestCase, skipUnless

from reference.py.nacre_ref import founding_check, parameters, rewards, scorer
from reference.py.nacre_ref.blake3_fallback import blake3 as fallback
from reference.py.nacre_ref.catalog import Catalog, SafetyCatalog
from reference.py.nacre_ref.model import PRODUCTION, TINY, TOKENIZER, Model
from reference.py.nacre_ref.nbe import H, u32, u64
from reference.py.nacre_ref.network import Network
from reference.py.nacre_ref.records import Records
from reference.py.nacre_ref.trace_paths import ROOT, definition_document

TOKENIZER_DIR = os.environ.get("NACRE_TEXT_TOKENIZER_DIR")
NETWORK = int.from_bytes(b"NT1\0", "little")
TIME_MS = 1800000000000
# G of `nacre-founding generate` on the same inputs (crates/nacre-founding/tests).
RUST_GENESIS = "82aba95df2518583cf2124bb2416709db0fb0754ccc59b7e32c4e58980c36d97"
CATALOG = ("Blob", "Source", "Document", "Problem", "Shard", "Suites", "Pool")


class Blake3Fallback(TestCase):
    def test_vectors_and_package(self):
        self.assertEqual(fallback(b"").hexdigest(), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        self.assertEqual(fallback(b"abc").hexdigest(), "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
        try:
            from blake3 import blake3 as package
        except ImportError:
            return
        data = bytes(i % 251 for i in range(9 * 1024 + 7))
        key = bytes(range(32))
        for n in (0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 2049, 4097, 8193, len(data)):
            self.assertEqual(fallback(data[:n]).digest(), package(data[:n]).digest(), n)
            self.assertEqual(fallback(data[:n], key=key).digest(70), package(data[:n], key=key).digest(70), n)
            context = "nacre/v1/exam-blob"
            self.assertEqual(fallback(data[:n], derive_key_context=context).digest(),
                             package(data[:n], derive_key_context=context).digest(), n)
            split = fallback()
            split.update(data[:n // 3])
            split.update(data[n // 3:n])
            self.assertEqual(split.digest(), package(data[:n]).digest(), n)


def write_bundle(root):
    """Write a bundle and its inventory from the reference founding assembly."""
    records = Records()
    stored = Catalog(records)

    def raw(kind, digest):
        return bytes.fromhex(records.items[kind, digest]["nbe"])

    catalog = SafetyCatalog.from_checked(stored, raw("Pool", stored.id), raw("Suites", stored.suites))
    report = json.dumps(dict(version=1, pool=catalog.id.hex(), suites=catalog.suites.hex(), draw_rows=1552),
                        separators=(",", ":"))
    document = (ROOT / "spec" / "16-safety.md").read_bytes() + (
        "\n\n## Exam catalog report\n\n```json\n" + report + "\n```\n").encode()
    definitions = [definition_document(i) for i in range(16)]
    table = parameters.founding_table(tiny=True, money=dict(parameters.FOUNDING_MONEY))
    revision = hashlib.sha256(b"".join(u64(len(x)) + x for x in (document, *definitions))).digest()
    network = Network.founding(document, definitions, table, TINY, catalog=catalog,
                               net=u32(NETWORK) + u32(0), time_ms=TIME_MS, source_revision=revision)
    genesis = next(bytes.fromhex(o["nbe"]) for o in network.trace["objects"] if o["type"] == "Genesis")

    members = {"genesis.nbe": ("Genesis", genesis), "parameters.nbe": ("ParameterTable", table),
               "definition/founding.nbe": ("UpgradeSpec", document)}
    for name, data in zip(founding_check.DEFINITION_FILES, definitions):
        members[f"definition/{name}"] = "FormatDefinition", data
    for name, data in (("reward-table.nbe", rewards.table()), ("tokenizer.nbe", TOKENIZER),
                       ("scorer.nbe", scorer.SCORER), ("coefficients.nbe", scorer.COEFFICIENTS),
                       ("inverse-root.nbe", scorer.INVERSE)):
        members[f"definition/{name}"] = founding_check.TYPED[name], data
    for (kind, digest), item in records.items.items():
        if kind in CATALOG and digest != stored.id:
            members[f"objects/{digest.hex()}"] = kind, bytes.fromhex(item["nbe"])
    members[f"objects/{catalog.id.hex()}"] = "Pool", catalog.wire
    for name, _ in founding_check.ARTIFACTS:
        members[f"tokenizer/{name}"] = "TokenizerArtifact", (Path(TOKENIZER_DIR) / name).read_bytes()
    members["tokenizer/TOKENIZER-LICENSE"] = "License", founding_check.LICENSE_SOURCE.read_bytes()

    bundle = root / "founding"
    files = []
    for name in sorted(members, key=str.encode):
        kind, data = members[name]
        path = bundle.joinpath(*name.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        files.append(dict(name=name, kind=kind, length=len(data), sha256=hashlib.sha256(data).hexdigest()))
    inventory = dict(version=1, genesis=network.id.hex(), source_revision=revision.hex(), files=files)
    return bundle, inventory, network.id, revision


@skipUnless(TOKENIZER_DIR, "set NACRE_TEXT_TOKENIZER_DIR to the tokenizer artifact directory")
class FoundingBundle(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="founding-check-"))
        cls.bundle, cls.inventory, cls.genesis, cls.revision = write_bundle(cls.dir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def case(self, change):
        """Verify the bundle with one change applied, then undo the change."""
        changes = Changes(self.bundle, json.loads(json.dumps(self.inventory)))
        try:
            expect = change(changes) or {}
            path = self.dir / "inventory.json"
            path.write_text(json.dumps(changes.inventory))
            return founding_check.verify(self.bundle, path, **expect)
        finally:
            changes.restore()

    def test_reference_bundle_verifies_with_the_rust_genesis(self):
        report = self.case(lambda changes: dict(genesis=self.genesis, revision=self.revision))
        lines = dict(line.split(" ", 1) for line in report.splitlines() if line.startswith(("G ", "profile ", "cat")))
        self.assertEqual(self.genesis.hex(), RUST_GENESIS)
        self.assertEqual(lines["G"], RUST_GENESIS)
        self.assertEqual(lines["profile"], "nacre-tiny")
        self.assertEqual(lines["catalog-objects"], "7311")
        self.assertIn("state ledger " + "00" * 32 + "\nstate balances 0\n", report)
        self.assertIn("state supply 0\nstate epoch-supply 0\nstate tail 0\n", report)
        self.assertIn("upgrade proposals 0\n", report)
        self.assertIn(f"preimage Manifest {Model(TINY).manifest.hex()}\n", report)

    def test_each_changed_input_refuses(self):
        def flip(at):
            def change(data):
                data[at] ^= 1
                return bytes(data)
            return change

        other_model = Model(PRODUCTION).id
        blob = b"\x01\x00\x05extra"

        def time_with_inventory_g(c):
            c.rewrite("genesis.nbe", flip(10))
            c.inventory["genesis"] = H("genesis", c.path("genesis.nbe").read_bytes()).hex()
            return dict(genesis=self.genesis)

        cases = {
            "source revision": lambda c: c.rewrite("definition/00-conventions.md", lambda d: bytes(d) + b"\n"),
            "expected revision": lambda c: dict(revision=bytes(32)),
            "founding document": lambda c: c.rewrite("definition/founding.nbe", lambda d: b" " + bytes(d)),
            "table byte": lambda c: c.rewrite("parameters.nbe", flip(-1)),
            "time": lambda c: c.rewrite("genesis.nbe", flip(10)),
            "time with inventory G": time_with_inventory_g,
            "profile": lambda c: c.rewrite("genesis.nbe", lambda d: bytes(d[:18]) + other_model + bytes(d[50:])),
            "state root": lambda c: c.rewrite("genesis.nbe", flip(50)),
            "rules root": lambda c: c.rewrite("genesis.nbe", flip(82)),
            "catalog object": lambda c: c.rewrite(c.first("Problem"), flip(-1)),
            "tokenizer file": lambda c: c.rewrite("tokenizer/chat_template.jinja", flip(0)),
            "tokenizer file length": lambda c: c.rewrite("tokenizer/chat_template.jinja", lambda d: bytes(d) + b" "),
            "tokenizer license": lambda c: c.rewrite("tokenizer/TOKENIZER-LICENSE", flip(0)),
            "typed input": lambda c: c.rewrite("definition/coefficients.nbe", flip(3)),
            "unlisted extra member": lambda c: c.add("objects/" + "ab" * 32, "Blob", b"x", listed=False),
            "listed extra member": lambda c: c.add("stage.json", "Stage", b"{}"),
            "unreached object": lambda c: c.add(f"objects/{H('exam-blob', blob).hex()}", "Blob", blob),
            "missing listed member": lambda c: c.remove("definition/07-rewards.md", unlist=False),
            "missing unlisted object": lambda c: c.remove(c.first("Shard"), unlist=True),
            "missing unlisted definition": lambda c: c.remove("definition/03-scorer.md", unlist=True),
            "missing unlisted artifact": lambda c: c.remove("tokenizer/tokenizer_config.json", unlist=True),
            "inventory digest": lambda c: c.entry("genesis.nbe").update(sha256="0" * 64),
            "inventory length": lambda c: c.entry("parameters.nbe").update(length=12971),
            "oversized member": lambda c: c.rewrite("genesis.nbe", lambda d: bytes(d) + b"\0"),
            "inventory object kind": lambda c: c.entry(c.first("Blob")).update(kind="Source"),
            "inventory member kind": lambda c: c.entry("genesis.nbe").update(kind="State"),
            "inventory genesis": lambda c: c.inventory.update(genesis="1" * 64),
            "inventory field": lambda c: c.inventory.update(extra=1),
            "expected genesis": lambda c: dict(genesis=bytes([0x22]) * 32),
        }
        for name, change in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                self.case(change)
        # Every change was undone: the bundle verifies again.
        self.assertTrue(self.case(lambda changes: None).endswith(f"G {RUST_GENESIS}\n"))


class Changes:
    """Changes to a bundle and its inventory with an undo log."""

    def __init__(self, bundle, inventory):
        self.bundle, self.inventory, self.undo = bundle, inventory, []

    def path(self, name):
        return self.bundle.joinpath(*name.split("/"))

    def entry(self, name):
        return next(e for e in self.inventory["files"] if e["name"] == name)

    def first(self, kind):
        return next(e["name"] for e in self.inventory["files"] if e["kind"] == kind)

    def rewrite(self, name, change):
        path = self.path(name)
        old = path.read_bytes()
        self.undo.append((path, old))
        data = change(bytearray(old))
        path.write_bytes(data)
        self.entry(name).update(length=len(data), sha256=hashlib.sha256(data).hexdigest())

    def add(self, name, kind, data, *, listed=True):
        path = self.path(name)
        self.undo.append((path, None))
        path.write_bytes(data)
        if listed:
            self.inventory["files"].append(dict(name=name, kind=kind, length=len(data),
                                                sha256=hashlib.sha256(data).hexdigest()))
            self.inventory["files"].sort(key=lambda e: e["name"].encode())

    def remove(self, name, *, unlist):
        path = self.path(name)
        self.undo.append((path, path.read_bytes()))
        path.unlink()
        if unlist:
            self.inventory["files"] = [e for e in self.inventory["files"] if e["name"] != name]

    def restore(self):
        for path, old in reversed(self.undo):
            if old is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(old)
