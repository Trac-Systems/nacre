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
from reference.py.nacre_ref.nbe import H, V1, seq, u32, u64
from reference.py.nacre_ref.network import Network
from reference.py.nacre_ref.records import Records
from reference.py.nacre_ref.trace_paths import ROOT, definition_document

TOKENIZER_DIR = os.environ.get("NACRE_TEXT_TOKENIZER_DIR")
NETWORK = int.from_bytes(b"NT1\0", "little")
TIME_MS = 1800000000000
# G of `nacre-founding generate` on the same inputs (crates/nacre-founding/tests).
RUST_GENESIS = "48597a813f1744caa01ac497c6e06f508b4f251f534fc72093afac62bdc02ae8"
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


class InstallerBound(TestCase):
    """The installer catalog bound at its edges: 262144 objects and 1 GiB."""

    def test_bound_values(self):
        self.assertEqual((founding_check.MAX_CATALOG_OBJECTS, founding_check.MAX_CATALOG_BYTES), (262144, 1 << 30))
        self.assertEqual(founding_check.MAX_INVENTORY, 64 << 20)

    def test_inventory_size_edge(self):
        """An inventory listing the full object bound fits; one byte over the 64 MiB cap refuses."""
        entries = [dict(name=f"objects/{i:064x}", kind="Problem", length=1048576, sha256="f" * 64)
                   for i in range(founding_check.MAX_CATALOG_OBJECTS)]
        document = dict(version=1, genesis="0" * 64, source_revision="0" * 64, files=entries)
        # Two-space indentation, as the founding export writes it: about 232 bytes per entry.
        raw = json.dumps(document, indent=2).encode()
        self.assertGreater(len(raw), 16 << 20)
        self.assertLessEqual(len(raw), founding_check.MAX_INVENTORY)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventory.json"
            path.write_bytes(raw + b" " * (founding_check.MAX_INVENTORY - len(raw)))
            self.assertEqual(len(founding_check.read_inventory(path)["files"]), 262144)
            path.write_bytes(raw + b" " * (founding_check.MAX_INVENTORY + 1 - len(raw)))
            with self.assertRaisesRegex(ValueError, "more than"):
                founding_check.read_inventory(path)

    def test_object_count_edge(self):
        catalog = founding_check.Catalog({}, bytes(32), bytes(32), 3)
        for i in range(founding_check.MAX_CATALOG_OBJECTS):
            catalog.admit((24, i.to_bytes(32, "little")), 1)
        self.assertEqual((len(catalog.reached), catalog.reached_bytes), (262144, 262144))
        with self.assertRaisesRegex(ValueError, "installer catalog bounds"):
            catalog.admit((24, (1 << 255).to_bytes(32, "little")), 1)

    def test_byte_edge(self):
        size = founding_check.CATALOG_BYTES[24]
        whole, rest = divmod(founding_check.MAX_CATALOG_BYTES, size)
        for limit, refused in ((0, False), (1, True)):
            catalog = founding_check.Catalog({}, bytes(32), bytes(32), 3)
            for i in range(whole):
                catalog.admit((24, i.to_bytes(32, "little")), size)
            last = (24, whole.to_bytes(32, "little"))
            if refused:
                with self.assertRaisesRegex(ValueError, "installer catalog bounds"):
                    catalog.admit(last, rest + limit)
            else:
                catalog.admit(last, rest)
                self.assertEqual(catalog.reached_bytes, 1 << 30)

    def test_listed_object_is_checked_again_when_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "object"
            path.write_bytes(b"abc")
            listed = founding_check.Listed(path, "objects/x", 3, hashlib.sha256(b"abc").hexdigest())
            self.assertEqual(listed.read(), b"abc")
            path.write_bytes(b"abd")
            with self.assertRaisesRegex(ValueError, "differs from its inventory length or SHA-256"):
                listed.read()
            path.write_bytes(b"abcd")
            with self.assertRaises(ValueError):
                listed.read()


def write_bundle(root, profile=TINY, draw_rows=None, initial_work=None):
    """Write a bundle and its inventory from the reference founding assembly.

    The tiny profile takes the Pool 4 policy 2 fixture catalog, the production profile the text
    founding Pool 4 policy 3 fixture catalog. initial_work: a production InitialWork measured at
    founding, None for the reference value.
    """
    records = Records()
    if profile is TINY:
        stored = Catalog(records)

        def raw(kind, digest):
            return bytes.fromhex(records.items[kind, digest]["nbe"])

        catalog = SafetyCatalog.from_checked(stored, raw("Pool", stored.id), raw("Suites", stored.suites))
    else:
        stored = Catalog(records, policy=3)
        catalog = SafetyCatalog.from_fixture(stored)
    rows = catalog.rows if draw_rows is None else draw_rows
    report = json.dumps(dict(version=1, pool=catalog.id.hex(), suites=catalog.suites.hex(), draw_rows=rows),
                        separators=(",", ":"))
    document = (ROOT / "spec" / "16-safety.md").read_bytes() + (
        "\n\n## Exam catalog report\n\n```json\n" + report + "\n```\n").encode()
    definitions = [definition_document(i) for i in range(16)]
    table = parameters.founding_table(tiny=profile is TINY, money=dict(parameters.FOUNDING_MONEY),
                                      initial_work=initial_work)
    revision = hashlib.sha256(b"".join(u64(len(x)) + x for x in (document, *definitions))).digest()
    network = Network.founding(document, definitions, table, profile, catalog=catalog,
                               net=u32(NETWORK) + u32(0), time_ms=TIME_MS, source_revision=revision)
    genesis = next(bytes.fromhex(o["nbe"]) for o in network.trace["objects"] if o["type"] == "Genesis")

    members = {"genesis.nbe": ("Genesis", genesis), "parameters.nbe": ("ParameterTable", table),
               "definition/founding.nbe": ("UpgradeSpec", document)}
    for name, data in zip(founding_check.DEFINITION_FILES, definitions):
        members[f"definition/{name}"] = "FormatDefinition", data
    inverse = scorer.INVERSE if profile is TINY else scorer.INVERSE2
    for name, data in (("reward-table.nbe", rewards.table()), ("tokenizer.nbe", TOKENIZER),
                       ("scorer.nbe", scorer.scorer_definition(profile)), ("coefficients.nbe", scorer.COEFFICIENTS),
                       ("inverse-root.nbe", inverse)):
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


@skipUnless(TOKENIZER_DIR, "set NACRE_TEXT_TOKENIZER_DIR to the tokenizer artifact directory")
class TextFoundingBundle(TestCase):
    """The production founding on the text Pool 4 policy 3: 1008 report rows, never 1552."""

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="founding-text-"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def bundle(self, name, **options):
        root = self.dir / name
        root.mkdir()
        bundle, inventory, genesis, revision = write_bundle(root, PRODUCTION, **options)
        path = root / "inventory.json"
        path.write_text(json.dumps(inventory))
        return bundle, path, genesis, revision

    def test_policy_three_with_1008_rows_verifies(self):
        bundle, path, genesis, revision = self.bundle("text")
        report = founding_check.verify(bundle, path, genesis=genesis, revision=revision)
        lines = dict(line.split(" ", 1) for line in report.splitlines() if line.startswith(("G ", "profile ")))
        self.assertEqual(lines["profile"], "nacre")
        self.assertEqual(lines["G"], genesis.hex())
        pool = next(e for e in json.loads(path.read_text())["files"] if e["kind"] == "Pool")
        raw = bundle.joinpath(*pool["name"].split("/")).read_bytes()
        self.assertEqual(raw[:5], bytes.fromhex("0400000300"))

    def test_measured_initial_work_verifies(self):
        """The production table with the InitialWork measured at founding (960000 at 1600/s) verifies
        with every other row the reference; the genesis commits that table, so a substituted InitialWork
        or another changed row refuses."""
        bundle, path, genesis, revision = self.bundle("measured", initial_work=960000)
        report = founding_check.verify(bundle, path, genesis=genesis, revision=revision)
        lines = dict(line.split(" ", 1) for line in report.splitlines() if line.startswith(("G ", "profile ")))
        self.assertEqual((lines["profile"], lines["G"]), ("nacre", genesis.hex()))
        table = bundle.joinpath("parameters.nbe").read_bytes()
        self.assertIn(f"id ParameterTable {H('parameters', table).hex()}\n", report)
        settings = parameters.decode(table, founding=True)
        self.assertEqual(settings[6, "InitialWork"][0], 960000)
        money = dict(parameters.FOUNDING_MONEY)
        reference = parameters.founding_settings(money=money)
        self.assertEqual({key for key in settings if settings[key] != reference[key]}, {(6, "InitialWork")})
        self.assertEqual(settings[6, "InitialWork"][1:], reference[6, "InitialWork"][1:])
        self.assertTrue(parameters.is_founding_profile(settings, tiny=False, money=money))
        self.assertFalse(parameters.is_founding_profile(settings, tiny=True, money=money))
        self.assertEqual(founding_check.check_table(table, PRODUCTION), settings)
        with self.assertRaisesRegex(ValueError, "differs from the founding table"):
            founding_check.check_table(table, TINY)
        _, _, uncalibrated, _ = write_bundle(self.dir / "reference", PRODUCTION)
        self.assertNotEqual(genesis, uncalibrated)

        inventory = json.loads(path.read_text())
        substitutes = {
            "reference work": parameters.founding_table(money=money),
            "other work": parameters.founding_table(money=money, initial_work=960001),
            "tiny table": parameters.founding_table(tiny=True, money=money),
            "work and another row": V1 + seq(parameters.encoded_rows(
                settings | {(6, "WorkMin"): (1025,) + settings[6, "WorkMin"][1:]}), 8192),
        }
        for name, raw in substitutes.items():
            changes = Changes(bundle, json.loads(json.dumps(inventory)))
            try:
                changes.rewrite("parameters.nbe", lambda _: raw)
                changed = self.dir / "measured" / "changed-inventory.json"
                changed.write_text(json.dumps(changes.inventory))
                for expect in ({}, dict(genesis=genesis)):
                    with self.subTest(name, **{k: v.hex() for k, v in expect.items()}), self.assertRaises(ValueError):
                        founding_check.verify(bundle, changed, **expect)
            finally:
                changes.restore()
        self.assertEqual(founding_check.verify(bundle, path, genesis=genesis), report)

    def test_measured_initial_work_bounds(self):
        money = dict(parameters.FOUNDING_MONEY)
        for work, valid in ((1023, False), (1024, True), (2**48, True), (2**48 + 1, False)):
            with self.subTest(work=work):
                if valid:
                    table = parameters.founding_table(money=money, initial_work=work)
                    self.assertEqual(founding_check.check_table(table, PRODUCTION)[6, "InitialWork"][0], work)
                else:
                    with self.assertRaises(ValueError):
                        parameters.founding_table(money=money, initial_work=work)
        # Tiny settings stay separate: the tiny profile takes no measured value.
        with self.assertRaisesRegex(ValueError, "founding initial work"):
            parameters.founding_table(tiny=True, money=money, initial_work=8)

    def test_policy_three_with_1552_rows_refuses(self):
        with self.assertRaisesRegex(ValueError, "founding catalog report"):
            bundle, path, genesis, revision = self.bundle("text-1552", draw_rows=1552)
            founding_check.verify(bundle, path, genesis=genesis, revision=revision)

    def test_profile_binds_the_pool_policy(self):
        # The production profile on the policy 2 catalog, or the tiny profile on policy 3, is no founding.
        records = Records()
        stored = Catalog(records)
        legacy = SafetyCatalog.from_checked(stored, bytes.fromhex(records.items["Pool", stored.id]["nbe"]),
                                            bytes.fromhex(records.items["Suites", stored.suites]["nbe"]))
        text = SafetyCatalog.from_fixture(Catalog(Records(), policy=3))
        definitions = [b"# Definition\n"] * 16
        for profile, catalog in ((PRODUCTION, legacy), (TINY, text)):
            table = parameters.founding_table(tiny=profile is TINY, money=dict(parameters.FOUNDING_MONEY))
            with self.subTest(profile=profile.tag), self.assertRaisesRegex(ValueError, "founding pool policy"):
                Network.founding(b"# Founding\n", definitions, table, profile, catalog=catalog,
                                 net=u32(NETWORK) + u32(0), time_ms=TIME_MS)
        self.assertEqual((founding_check.founding_policy(PRODUCTION), founding_check.founding_policy(TINY)), (3, 2))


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
