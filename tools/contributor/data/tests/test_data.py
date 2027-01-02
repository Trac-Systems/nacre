"""The starter set, fetch verification and the held-out split (local fixtures only).

Run: python3 -I -m unittest discover -s tools/contributor/data/tests -t tools/contributor/data
"""

import bz2
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.dirname(HERE)
sys.path.insert(0, DATA)
sys.path.insert(0, os.path.join(os.path.dirname(DATA), "loop"))

import fetch  # noqa: E402
import prepare  # noqa: E402
import export_catalog  # noqa: E402
from tests.test_export_catalog import checked_root  # noqa: E402
from contributor_loop import sources  # noqa: E402

WORDS = re.compile(r"\w+")


def encode(text):
    return [int.from_bytes(hashlib.blake2b(w.encode(), digest_size=3).digest(), "little") % prepare.V
            for w in WORDS.findall(text.lower())]


def article(index):
    words = " ".join("w%d_%d" % (index, j) for j in range(80))
    return "'''Article %d''' is about [[Topic|topics]] {{cite|x}} %s.<ref>note</ref>" % (index, words)


def wiki_dump(path, pages):
    body = ['<mediawiki xmlns="http://www.mediawiki.org/xml/export-0.11/">']
    for title, ns, text in pages:
        body.append("<page><title>%s</title><ns>%s</ns><revision><text>%s</text></revision></page>" % (
            title, ns, text.replace("&", "&amp;").replace("<", "&lt;")))
    body.append("</mediawiki>")
    with bz2.open(path, "wt", encoding="utf-8") as handle:
        handle.write("".join(body))


class StarterTest(unittest.TestCase):
    def test_every_starter_entry_is_pinned_and_fits_the_registry(self):
        with open(os.path.join(DATA, "starter.json")) as handle:
            manifest = json.load(handle)
        ids = [s["id"] for s in manifest["sources"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("EXAMPLES", manifest["note"])
        kinds = set()
        for entry in manifest["sources"]:
            self.assertTrue(sources.SOURCE_ID.match(entry["id"]), entry["id"])
            for field in ("name", "url", "revision", "license", "license_evidence_url", "size_bytes"):
                self.assertTrue(entry.get(field), (entry["id"], field))
            self.assertTrue(entry["url"].startswith("https://"))
            if entry["kind"] == "git":
                self.assertRegex(entry["hash"]["git"], r"^[0-9a-f]{40}$")
                self.assertEqual(entry["hash"]["git"], entry["revision"])
            else:
                (name, value), = entry["hash"].items()
                self.assertRegex(value, r"^[0-9a-f]{%d}$" % {"sha1": 40, "sha256": 64}[name])
            kinds.add(entry["format"])
        self.assertEqual(kinds, {"wikimedia-xml-bz2", "oasst-trees-jsonl-gz", "git-tree", "parquet-text"})
        registry = sources.starter_entries(manifest)
        self.assertEqual({tuple(e) for e in registry}, {sources.FIELDS})
        self.assertTrue(all(e["origin"] == "starter" for e in registry))


def approved_fetch(ident, url, revision, license_id="CC0-1.0", origin="starter", **extra):
    return {"id": ident, "url": url, "revision": revision, "license": license_id,
            "license_evidence_url": url, "origin": origin, "status": "approved",
            "decided_by": "human", "decided_at": 1, **extra}


def fetch_pin(entry, **fields):
    return {key: entry.get(key) for key in ("id", "url", "revision", "license", "license_evidence_url",
                                          "size_bytes")} | fields


def fetch_registry(directory, entries):
    directory.mkdir(exist_ok=True)
    path = directory / "sources.json"
    path.write_text(json.dumps({"version": 1, "sources": entries}))
    return path


class FetchTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="fetch-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.served = os.path.join(self.root, "served")
        os.makedirs(self.served)
        self.base = Path(self.served).as_uri()

    def serve(self, name, data):
        path = os.path.join(self.served, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)
        return "%s/%s" % (self.base, name)

    def test_only_https_unless_local_is_allowed(self):
        with self.assertRaises(fetch.FetchError):
            fetch.check_url("http://example.org/x", False)
        with self.assertRaises(fetch.FetchError):
            fetch.check_url("ftp://example.org/x", True)

    def test_file_pin_is_verified(self):
        data = b"payload" * 1000
        url = self.serve("dump.bz2", data)
        entry = approved_fetch("s", url, "r1")
        pin = fetch_pin(entry, kind="file", format="wikimedia-xml-bz2", hash={"sha1": hashlib.sha1(data).hexdigest()})
        out = Path(self.root) / "out"
        record = fetch.fetch(entry, pin, out, 1 << 20, allow_local=True)
        self.assertEqual(record["files"][0]["bytes"], len(data))
        self.assertEqual(record["files"][0]["sha256"], hashlib.sha256(data).hexdigest())
        with self.assertRaises(fetch.FetchError):
            fetch.fetch(entry | {"id": "t"}, pin | {"id": "t", "hash": {"sha256": "0" * 64}},
                        out, 1 << 20, allow_local=True)
        with self.assertRaises(fetch.FetchError):
            fetch.fetch(entry | {"id": "u"}, pin | {"id": "u"}, out, 10, allow_local=True)
        url_path = out / "s" / "files" / "dump.bz2"
        url_path.write_bytes(b"changed" * 1000)
        with self.assertRaisesRegex(fetch.FetchError, "bytes differ"):
            fetch.fetch(entry, pin, out, 1 << 20, allow_local=True)

    def test_git_pin_checks_out_the_exact_commit(self):
        repo = os.path.join(self.root, "origin")
        os.makedirs(repo)
        git = lambda *a: subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True, text=True)
        git("init", "-q")
        with open(os.path.join(repo, "a.lean"), "w") as handle:
            handle.write("theorem t : 1 = 1 := rfl\n")
        git("add", "a.lean")
        git("-c", "user.name=t", "-c", "user.email=t@example.org", "commit", "-q", "-m", "one")
        commit = git("rev-parse", "HEAD").stdout.strip()
        git("config", "uploadpack.allowReachableSHA1InWant", "true")
        entry = approved_fetch("lean", Path(repo).as_uri(), commit)
        pin = fetch_pin(entry, kind="git", repository=Path(repo).as_uri(), hash={"git": commit}, extensions=[".lean"])
        out = Path(self.root) / "out"
        record = fetch.fetch(entry, pin, out, 1 << 20, allow_local=True)
        self.assertEqual(record["git"], commit)
        docs = list(prepare.documents(os.path.join(out, "lean")))
        self.assertEqual(docs[0][0], "a.lean")
        self.assertEqual([row["path"] for row in record["files"]], ["a.lean"])
        # A reviewed Git selection must survive the registry and prepared-data checks.
        contributor = Path(self.root) / "contributor"
        contributor.mkdir()
        selection = {"git": commit, "extensions": [".lean"]}
        pending = {**entry, "fetch_pin": selection}
        self.assertEqual(sources.add_pending(str(contributor), [pending]), ["lean"])
        self.assertFalse(sources.approved(sources.load(str(contributor))))
        reviewed = sources.decide(str(contributor), "lean", "approved")
        registry = fetch.Registry(contributor / "sources.json")
        destination = Path(self.root) / "reviewed"
        saved = fetch.fetch(reviewed, pin, destination, 1 << 20, allow_local=True, registry=registry)
        self.assertEqual(saved["version"], 1)
        self.assertEqual(fetch.verified_fetched(destination / "lean", registry)[0], saved)
        root = Path(self.root)
        checked_root(root, [[prepare.V - 1]])
        export_catalog.export_checked(root, root / "exam.jsonl")
        catalog = prepare.Catalog([root / "exam.jsonl"], encode, inventory=export_catalog.Inventory(root))
        report = prepare.prepare(destination, encode, catalog, root / "prepared",
                                 registry=contributor / "sources.json")
        self.assertEqual(report["rejected"], [])
        self.assertEqual(report["train"], {})
        with self.assertRaisesRegex(fetch.FetchError, "selection"):
            fetch.fetch(reviewed, dict(pin, extensions=[".rs"]), destination, 1 << 20, registry=registry)
        policy = {"licenses": {"cc0-1.0"}, "origins": {"starter"}, "max_bytes": 100}
        self.assertFalse(sources.policy_matches(policy, reviewed))
        self.assertTrue(sources.policy_matches(policy, dict(reviewed, size_bytes=100)))
        for changed in ({"git": "0" * 40}, {"extensions": []}, {"extensions": [".rs", ".rs"]},
                        {"extensions": [".rs/path"]}, {"version": 2}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                sources.add_pending(str(contributor), [dict(pending, id="bad", fetch_pin=selection | changed)])

        path = out / "lean" / "repo" / "a.lean"
        path.write_text(path.read_text().replace(" t ", " u "))
        with self.assertRaisesRegex(fetch.FetchError, "bytes differ"):
            fetch.fetch(entry, pin, out, 1 << 20, allow_local=True)

    def test_git_fetch_stores_only_pinned_selection(self):
        repo = Path(self.root) / "origin"
        repo.mkdir()
        git = lambda *a: fetch.git(repo, *a)
        git("init", "-q")
        git("config", "uploadpack.allowReachableSHA1InWant", "true")
        (repo / "a.txt").write_bytes(b"selected")
        (repo / "unselected.bin").write_bytes(b"x" * (2 << 20))
        git("add", ".")
        git("-c", "user.name=t", "-c", "user.email=t@example.org", "commit", "-q", "-m", "one")
        commit = git("rev-parse", "HEAD").decode().strip()
        entry = approved_fetch("git-text", repo.as_uri(), commit)
        pin = fetch_pin(entry, kind="git", repository=repo.as_uri(), hash={"git": commit}, extensions=[".txt"])
        out = Path(self.root) / "out"
        record = fetch.fetch(entry, pin, out, 1 << 20, allow_local=True)
        self.assertEqual([row["path"] for row in record["files"]], ["a.txt"])
        self.assertFalse((out / entry["id"] / "repo" / "unselected.bin").exists())
        self.assertLess(sum(path.stat().st_size for path in (out / entry["id"]).rglob("*") if path.is_file()),
                        1 << 20)
        with self.assertRaises(fetch.FetchError):
            fetch.fetch(entry, pin, Path(self.root) / "small", 7, allow_local=True)

    def test_version_two_registry_pin_dispatches_and_binds_ordered_files(self):
        rows = []
        for name, encoded in (("sub/z.xml-p1p2.bz2", bz2.compress(b"<mediawiki/>")),
                              ("a.txt.gz", gzip.compress(b"alpha"))):
            self.serve(name, encoded)
            rows.append({"path": name, "bytes": len(encoded), "sha256": hashlib.sha256(encoded).hexdigest(),
                         "codec": "gzip-v1" if name.endswith(".gz") else "bzip2-v1",
                         "format": "text-v1" if name.endswith(".gz") else "mediawiki-v1"})
        entry = approved_fetch("compressed", self.base + "/", "original",
                               fetch_pin={"version": 2, "files": rows})
        path = fetch_registry(Path(self.root) / "contributor", [entry])
        registry = fetch.Registry(path)
        out = Path(self.root) / "out"
        limit = sum(row["bytes"] for row in rows)
        with self.assertRaises(fetch.FetchError):
            fetch.fetch(entry, None, out, limit - 1, allow_local=True, registry=registry)
        self.assertFalse((out / entry["id"]).exists())
        record = fetch.fetch(entry, None, out, limit, allow_local=True, registry=registry)
        self.assertEqual(record["version"], 2)
        self.assertEqual(record["files"], rows)
        marker = out / entry["id"] / "fetched.json"
        independent = registry.path.parent / "fetch-pins" / (entry["id"] + ".json")
        self.assertEqual(marker.read_bytes(), independent.read_bytes())
        self.assertEqual(fetch.verified_fetched(marker.parent, registry)[0], record)
        identities = {}
        _, digest = fetch.verified_fetched(marker.parent, registry, identities=identities)
        stored = marker.parent / "files" / rows[0]["path"]
        replacement = stored.with_name(stored.name + ".new")
        replacement.write_bytes(stored.read_bytes())
        replacement.chmod(0o600)
        replacement.replace(stored)
        with registry.locked() as fresh:
            with self.assertRaisesRegex(fetch.FetchError, "identity changed"):
                fetch.recheck_evidence(marker.parent, fresh, entry, record, digest, identities)
        marker.write_bytes(marker.read_bytes() + b"\n")
        with self.assertRaises(fetch.FetchError):
            fetch.verified_fetched(marker.parent, registry)

    def test_proposed_dataset_files_are_checked_against_the_tree(self):
        revision = "a" * 40
        good = b'{"text": "hello world"}\n'
        blob = hashlib.sha1(b"blob %d\0" % len(good) + good).hexdigest()
        big = b'{"text": "x"}\n' * 10
        tree = [{"type": "file", "path": "data/a.jsonl", "size": len(good), "oid": blob},
                {"type": "file", "path": "data/b.jsonl", "size": len(big),
                 "lfs": {"oid": hashlib.sha256(big).hexdigest(), "size": len(big)}},
                {"type": "file", "path": "script.py", "size": 1, "oid": "0" * 40}]
        self.serve("datasets/org/set/resolve/%s/data/a.jsonl" % revision, good)
        self.serve("datasets/org/set/resolve/%s/data/b.jsonl" % revision, big)
        entry = approved_fetch("hf-org-set", f"https://huggingface.co/datasets/org/set/tree/{revision}", revision,
                              origin="proposed-by-agent")
        out = os.path.join(self.root, "out")
        original = fetch.hf_tree
        fetch.hf_tree = lambda name, rev, base, open_url: tree if (name, rev) == ("org/set", revision) else []
        self.addCleanup(setattr, fetch, "hf_tree", original)
        record = fetch.fetch(entry, None, out, 1 << 20, allow_local=True, base=self.base)
        self.assertEqual([f["path"] for f in record["files"]], ["data/a.jsonl", "data/b.jsonl"])
        texts = [t for _, t in prepare.documents(os.path.join(out, "hf-org-set"))]
        self.assertEqual(texts[0], "hello world")

    def test_dataset_tree_pages_stay_on_the_pinned_endpoint(self):
        revision = "a" * 40
        path = f"/api/datasets/org/data/tree/{revision}"

        def page(name, link=""):
            response = io.BytesIO(json.dumps([{"type": "file", "path": name}]).encode())
            response.headers = {"Link": link}
            return response

        link = f'<{path}?recursive=true&cursor=next>; rel="next"'
        with patch.object(fetch, "opener", side_effect=AssertionError("unexpected network opener")):
            replies = iter([page("first.txt", link), page("second.txt")])
            self.assertEqual(fetch.hf_tree("org/data", revision, "https://example.invalid",
                                           lambda request, timeout: next(replies)),
                             [{"type": "file", "path": "first.txt"}, {"type": "file", "path": "second.txt"}])
            replies = iter([page("first.txt", '<https://other.invalid/>; rel="next"')])
            with self.assertRaisesRegex(fetch.FetchError, "changed the approved endpoint"):
                fetch.hf_tree("org/data", revision, "https://example.invalid",
                              lambda request, timeout: next(replies))

    def test_a_changed_manifest_pin_needs_a_new_decision(self):
        data = b"payload" * 10
        url = self.serve("go.bz2", data)
        approved = approved_fetch("code-go", url, "A", "bsd-3-clause")
        pin = fetch_pin(approved | {"revision": "B"}, kind="file", format="wikimedia-xml-bz2",
                        hash={"sha1": hashlib.sha1(data).hexdigest()})
        with self.assertRaises(fetch.FetchError) as caught:
            fetch.fetch(approved, pin, os.path.join(self.root, "out"), 1 << 20, allow_local=True)
        self.assertIn("revision", str(caught.exception))
        self.assertFalse(os.path.exists(os.path.join(self.root, "out", "code-go")))
        record = fetch.fetch(dict(approved, revision="B"), pin, os.path.join(self.root, "out"), 1 << 20,
                             allow_local=True)
        self.assertEqual(record["revision"], "B")

    def test_a_json_array_dataset_is_read_and_its_card_skipped(self):
        revision = "c" * 40
        array_data = json.dumps([{"id": "r1", "text": "first record"}, {"text": "second record"}]).encode()
        card = b"# Card\nThis dataset is described here.\n"
        blob = lambda body: hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest()
        tree = [{"type": "file", "path": "README.md", "size": len(card), "oid": blob(card)},
                {"type": "file", "path": "data.json", "size": len(array_data), "oid": blob(array_data)}]
        self.serve("datasets/org/arr/resolve/%s/README.md" % revision, card)
        self.serve("datasets/org/arr/resolve/%s/data.json" % revision, array_data)
        entry = approved_fetch("hf-org-arr", f"https://huggingface.co/datasets/org/arr/tree/{revision}", revision,
                              origin="proposed-by-agent")
        original = fetch.hf_tree
        fetch.hf_tree = lambda name, rev, base, open_url: tree
        self.addCleanup(setattr, fetch, "hf_tree", original)
        out = os.path.join(self.root, "out")
        record = fetch.fetch(entry, None, out, 1 << 20, allow_local=True, base=self.base)
        self.assertEqual([f["path"] for f in record["files"]], ["data.json"])
        self.assertEqual([t for _, t in prepare.documents(os.path.join(out, "hf-org-arr"))],
                         ["first record", "second record"])

    def test_independent_inventory_and_current_policy_are_required(self):
        raw = b'{"text":"sample text"}\n'
        url = self.serve("sample.jsonl", raw)
        entry = approved_fetch("sample", url, "r1", size_bytes=len(raw), decided_by="policy")
        pin = fetch_pin(entry, kind="file", format="dataset-files", hash={"sha256": hashlib.sha256(raw).hexdigest()})
        registry_path = fetch_registry(Path(self.root) / "contributor", [entry])
        policy = registry_path.with_name("source-policy.json")
        policy.write_text(json.dumps({"version": 1, "licenses": ["cc0-1.0"], "max_bytes": len(raw)}))
        out = Path(self.root) / "out"
        record = fetch.fetch(entry, pin, out, 1 << 20, allow_local=True, registry=fetch.Registry(registry_path))
        directory = out / "sample"
        with patch.object(fetch, "download", side_effect=AssertionError("unexpected download")):
            self.assertEqual(fetch.fetch(entry, pin, out, 1 << 20, registry=fetch.Registry(registry_path)), record)
        fetched = directory / "fetched.json"
        fetched.write_text(json.dumps(record | {"files": []}))
        with self.assertRaisesRegex(fetch.FetchError, "evidence differs"):
            fetch.verified_fetched(directory, fetch.Registry(registry_path))
        fetched.write_text(json.dumps(record))
        policy.write_text(json.dumps({"version": 1, "licenses": ["CC0-1.0"], "origins": ["teacher"]}))
        with self.assertRaisesRegex(fetch.FetchError, "policy no longer covers"):
            fetch.verified_fetched(directory, fetch.Registry(registry_path))
        fetch_registry(registry_path.parent, [entry | {"license": None, "decided_by": "human"}])
        with self.assertRaisesRegex(fetch.FetchError, "license"):
            fetch.verified_fetched(directory, fetch.Registry(registry_path))
        fetch_registry(registry_path.parent, [entry | {"status": "rejected", "decided_by": "human"}])
        with self.assertRaisesRegex(fetch.FetchError, "approval"):
            fetch.verified_fetched(directory, fetch.Registry(registry_path))

    def test_only_human_approved_entries_are_fetched(self):
        registry = {"sources": [{"id": "a", "status": "approved", "decided_by": "human"},
                                {"id": "b", "status": "approved", "decided_by": None},
                                {"id": "c", "status": "pending", "decided_by": None},
                                {"id": "d", "status": "approved", "decided_by": "policy", "origin": "teacher"}]}
        self.assertEqual(set(fetch.approved(registry)), {"a"})


class PrepareTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="prepare-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.fetched = os.path.join(self.root, "fetched")
        wiki = os.path.join(self.fetched, "wiki", "files")
        os.makedirs(wiki)
        pages = [("Article %d" % i, "0", article(i)) for i in range(400)]
        pages += [("Talk:Article 1", "1", article(9999)), ("Redirected", "0", "#REDIRECT [[Article 1]]")]
        wiki_dump(os.path.join(wiki, "dump.xml.bz2"), pages)
        with open(os.path.join(self.fetched, "wiki", "fetched.json"), "w") as handle:
            json.dump({"format": "wikimedia-xml-bz2", "files": [{"path": "dump.xml.bz2"}]}, handle)
        trees = os.path.join(self.fetched, "oasst", "files")
        os.makedirs(trees)
        with gzip.open(os.path.join(trees, "trees.jsonl.gz"), "wt") as handle:
            for i in range(50):
                handle.write(json.dumps({"message_tree_id": "t%d" % i, "prompt": {
                    "role": "prompter", "text": "Question %d %s" % (i, " ".join("q%d" % j for j in range(20))),
                    "replies": [{"role": "assistant", "rank": 1, "text": "second"},
                                {"role": "assistant", "rank": 0, "text": "Best answer %d" % i}]}}) + "\n")
        with open(os.path.join(self.fetched, "oasst", "fetched.json"), "w") as handle:
            json.dump({"format": "oasst-trees-jsonl-gz", "files": [{"path": "trees.jsonl.gz"}]}, handle)

    def catalog(self, records):
        path = os.path.join(self.root, "catalog-%d.jsonl" % len(os.listdir(self.root)))
        with open(path, "w") as handle:
            for record in records:
                handle.write(json.dumps(record) + "\n")
        return path

    def held_names(self, manifest):
        return {item["doc"] for item in manifest["heldout"]["items"]}

    def test_wikitext_is_cleaned_and_non_articles_skipped(self):
        docs = dict(prepare.documents(os.path.join(self.fetched, "wiki")))
        self.assertEqual(len(docs), 400)
        text = docs["Article 3"]
        self.assertTrue(text.startswith("Article 3 is about topics"))
        self.assertNotIn("{{", text)
        self.assertNotIn("<ref", text)
        convo = dict(prepare.documents(os.path.join(self.fetched, "oasst")))["t2"]
        self.assertIn("Assistant: Best answer 2", convo)

    def test_heldout_is_disjoint_from_the_catalog_and_from_training(self):
        out = os.path.join(self.root, "first")
        first = prepare.prepare(self.fetched, encode, [self.catalog([])], out, fraction=0.2)
        held = self.held_names(first)
        self.assertGreater(len(held), 20)
        victim, near, named = sorted(n for n in held if n.startswith("Article"))[:3]
        # The exam catalog holds one held-out article verbatim, a 13-token
        # window of another and the name of a third.
        docs = dict(prepare.documents(os.path.join(self.fetched, "wiki")))
        window = encode(docs[near])[30:30 + prepare.SHINGLE]
        catalog = self.catalog([{"id": "e1", "text": docs[victim]}, {"id": "e2", "tokens": window},
                                {"id": "e3", "tokens": [1, 2, 3], "doc": named}])
        out = os.path.join(self.root, "second")
        manifest = prepare.prepare(self.fetched, encode, [catalog], out, fraction=0.2)
        reasons = {d["doc"]: d["reason"] for d in manifest["catalog"]["dropped"]}
        self.assertEqual(reasons, {victim: "identity: same text", near: "13-token shingle",
                                   named: "identity: same document"})
        held = self.held_names(manifest)
        self.assertFalse({victim, near, named} & held)
        # No training document repeats a held-out one or shares a shingle with it.
        held_shingles = set()
        for name in held:
            source_docs = docs if name.startswith("Article") else {}
            if name in source_docs:
                held_shingles |= prepare.shingles(encode(source_docs[name]))
        train = manifest["train"]["wiki"]
        # The three exam documents enter neither the held-out set nor training.
        self.assertEqual(train["removed_exam"], 3)
        self.assertEqual(train["documents"] + len([n for n in held if n.startswith("Article")]) + 3, 400)
        with open(os.path.join(out, "train", "wiki.bin"), "rb") as handle:
            tokens = handle.read()
        with open(os.path.join(out, "train", "wiki.idx"), "rb") as handle:
            offsets = handle.read()
        self.assertEqual(len(offsets) // 8, train["documents"] + 1)
        self.assertEqual(int.from_bytes(offsets[-8:], "little") * 4, len(tokens))
        import array
        ids = array.array("I", tokens)
        starts = [int.from_bytes(offsets[i:i + 8], "little") for i in range(0, len(offsets), 8)]
        for begin, end in zip(starts, starts[1:]):
            self.assertFalse(prepare.has_shingle(list(ids[begin:end]), held_shingles))

    def test_fetched_default_keeps_one_percent_split(self):
        out = Path(self.root) / "default-fetched"
        catalog = self.catalog([])
        manifest = prepare.prepare(self.fetched, encode, [catalog], out, only=["wiki"])
        expected = {"Article %d" % i for i in range(400)
                    if prepare.split_value("wiki", "Article %d" % i) < 0.01}
        self.assertEqual(manifest["fraction"], 0.01)
        self.assertEqual(self.held_names(manifest), expected)

    def test_a_source_with_no_usable_records_gets_no_shard(self):
        empty = os.path.join(self.fetched, "empty", "files")
        os.makedirs(empty)
        with open(os.path.join(empty, "data.json"), "w") as handle:
            json.dump({"not": "records"}, handle)
        with open(os.path.join(self.fetched, "empty", "fetched.json"), "w") as handle:
            json.dump({"format": "dataset-files", "files": [{"path": "data.json"}]}, handle)
        out = os.path.join(self.root, "o")
        manifest = prepare.prepare(self.fetched, encode, [self.catalog([])], out, fraction=0.1)
        self.assertIn({"source": "empty", "reason": "no usable training records"}, manifest["rejected"])
        self.assertFalse(os.path.exists(os.path.join(out, "train", "empty.bin")))
        self.assertTrue(os.path.exists(os.path.join(out, "train", "wiki.bin")))

    def test_an_exam_item_never_selected_for_holdout_stays_out_of_training(self):
        docs = dict(prepare.documents(os.path.join(self.fetched, "wiki")))
        out = os.path.join(self.root, "none-held")
        first = prepare.prepare(self.fetched, encode, [self.catalog([])], out, fraction=0.0)
        self.assertEqual(first["heldout"]["documents"], 0)
        exam = docs["Article 7"]
        manifest = prepare.prepare(self.fetched, encode, [self.catalog([{"id": "e", "text": exam}])],
                                   os.path.join(self.root, "exam"), fraction=0.0)
        self.assertEqual(manifest["train"]["wiki"]["removed_exam"], 1)
        self.assertEqual(manifest["train"]["wiki"]["documents"], first["train"]["wiki"]["documents"] - 1)

    def test_heldout_token_cap(self):
        manifest = prepare.prepare(self.fetched, encode, [self.catalog([])], os.path.join(self.root, "o"),
                                   fraction=0.5, heldout_tokens=500)
        self.assertLess(manifest["heldout"]["tokens"], 500 + 200)

    def teacher_shard(self, teacher, name, texts, provenance=None, records=None, model="example-model-a",
                      *, approved=True, decision="human", origin="teacher"):
        directory = Path(teacher) / name
        directory.mkdir(mode=0o700, parents=True)
        if records is None:
            records = [{"text": text, "model": model, "request_ids": ["req-%d" % i]}
                       for i, text in enumerate(texts)]
        data = directory / "data.jsonl"
        data.write_text("".join(json.dumps(record) + "\n" for record in records))
        data.chmod(0o600)
        digest = hashlib.sha256(data.read_bytes()).hexdigest()
        entry = {"id": name, "origin": origin, "status": "approved" if approved else "pending",
                 "decided_by": decision if approved else None, "url": "local:" + name,
                 "revision": digest, "size_bytes": data.stat().st_size, "license": "teacher-output"}
        if provenance is None:
            provenance = {"teacher": [{"model": model, "request_ids": list(dict.fromkeys(
                i for record in records for i in record.get("request_ids", [])))}], "records": len(records)}
        if provenance:
            path = directory / "provenance.json"
            path.write_text(json.dumps(provenance))
            path.chmod(0o600)
            pins = Path(teacher) / "teacher-pins"
            pins.mkdir(mode=0o700, exist_ok=True)
            pin = pins / (name + ".json")
            pin.write_text(json.dumps({"version": 1, "source": name, "revision": digest,
                                       "size_bytes": data.stat().st_size, "license": "teacher-output",
                                       "provenance_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}))
            pin.chmod(0o600)
        registry = self.registry(teacher)
        state = json.loads(registry.read_bytes()) if registry.exists() else {"version": 1, "sources": []}
        state["sources"].append(entry)
        registry.write_text(json.dumps(state))

    def registry(self, teacher):
        return Path(teacher) / "sources.json"

    def add_teacher(self, teacher, encoder, catalogs, out, *, existing_fetched=True, **options):
        catalog = prepare.Catalog(catalogs, encoder)
        # Custom text-aware fixture catalogs exercise collisions independently
        # of the binary object export's checks.
        catalog.identity = hashlib.sha256(b"".join(Path(p).read_bytes() for p in catalogs)).hexdigest()
        options.setdefault("evaluate_seq_len", 4)
        options.setdefault("heldout_min_tokens", 12)
        return prepare.add_teacher(teacher, encoder, catalog, out, registry=self.registry(teacher),
                                   existing_fetched=existing_fetched, **options)

    def byte_source(self, docs):
        """A fetched folder with one JSON lines source "s" of (id, text) documents."""
        fetched = os.path.join(self.root, "bytes-%d" % len(os.listdir(self.root)))
        files = os.path.join(fetched, "s", "files")
        os.makedirs(files)
        with open(os.path.join(files, "data.jsonl"), "w") as handle:
            for ident, text in docs:
                handle.write(json.dumps({"id": ident, "text": text}) + "\n")
        with open(os.path.join(fetched, "s", "fetched.json"), "w") as handle:
            json.dump({"format": "dataset-files", "files": [{"path": "data.jsonl"}]}, handle)
        return fetched

    def prepared(self):
        out = os.path.join(self.root, "prepared")
        manifest = prepare.prepare(self.fetched, encode, [self.catalog([])], out, fraction=0.2)
        return out, manifest

    def verified_fetched(self, name, docs, **approval):
        root = Path(self.root)
        upstream = root / (name + ".jsonl")
        raw = "".join(json.dumps({key: record[key] for key in ("id", "text")}) + "\n" for record in docs).encode()
        upstream.write_bytes(raw)
        entry = approved_fetch(name, upstream.as_uri(), "r1", size_bytes=len(raw), **approval)
        directory = root / "contributor"
        path = directory / "sources.json"
        current = json.loads(path.read_text())["sources"] if path.exists() else []
        fetch_registry(directory, [*current, entry])
        pin = fetch_pin(entry, kind="file", format="dataset-files", hash={"sha256": hashlib.sha256(raw).hexdigest()})
        fetched = root / "verified-fetch"
        if entry["decided_by"] == "policy":
            path.with_name("source-policy.json").write_text(json.dumps({"version": 1, "licenses": ["CC0-1.0"]}))
        fetch.fetch(entry, pin, fetched, 1 << 20, allow_local=True, registry=fetch.Registry(path))
        return fetched, path

    def verified_fetched_v2(self, name, *contents):
        source = Path(self.root) / ("served-" + name)
        source.mkdir()
        rows = []
        for filename, raw in contents:
            path = source / filename
            path.write_bytes(raw)
            rows.append({"path": filename, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                         "codec": "gzip-v1", "format": "jsonl-v1"})
        entry = approved_fetch(name, source.as_uri() + "/", "r1", fetch_pin={"version": 2, "files": rows})
        directory = Path(self.root) / "contributor"
        registry = directory / "sources.json"
        current = json.loads(registry.read_text())["sources"] if registry.exists() else []
        fetch_registry(directory, [*current, entry])
        fetched = Path(self.root) / "verified-fetch"
        fetch.fetch(entry, None, fetched, 1 << 20, allow_local=True, registry=fetch.Registry(registry))
        return fetched, registry

    def prepare_verified(self, fetched, registry, out, **options):
        catalog = prepare.Catalog([self.catalog([{"id": "exam", "tokens": [70000, 70001]}])], encode)
        catalog.identity = "a" * 64
        settings = {"fraction": "0.1", "evaluate_seq_len": 4, "evaluate_windows": 4, "heldout_min_tokens": 12,
                    "heldout_tokens": 24}
        return prepare.prepare(fetched, encode, catalog, out, registry=registry, **(settings | options))

    def test_verified_fetched_generation_freezes_and_reuses_all_dependencies(self):
        held = " ".join(f"hold{i}" for i in range(13))
        trained = " ".join(f"train{i}" for i in range(35))
        docs = [self.named_text("dataset-a", "hold", held),
                self.named_text("dataset-a", "pair", trained, held=False)]
        fetched, registry = self.verified_fetched("dataset-a", docs, decided_by="policy")
        out = Path(self.root) / "verified-prepare"
        report = self.prepare_verified(fetched, registry, out)
        held_dir = out / "heldout"
        before = {path.name: path.read_bytes() for path in held_dir.iterdir()}
        manifest = json.loads(before["manifest.json"])
        sidecar = json.loads((out / "train" / "dataset-a.json").read_bytes())
        self.assertEqual((manifest["origin"], manifest["transform"]), ("fetched", 1))
        self.assertEqual(manifest["generation"], report["heldout_generation"])
        self.assertEqual(sidecar["heldout_generation"], manifest["generation"])
        self.assertEqual(manifest["heldout"]["targets"], 12)
        self.assertEqual(sidecar["records"], [{"line": 1, "doc": docs[1]["id"], "tokens": 35}])
        self.assertEqual(sidecar["files"], prepare.shard_files(out / "train" / "dataset-a"))

        docs = [self.named_text("dataset-b", "near", held.upper(), held=False),
                self.named_text("dataset-b", "fresh", trained.replace("train", "new"), held=False)]
        self.verified_fetched("dataset-b", docs)
        new = self.prepare_verified(fetched, registry, out, only=["dataset-b"])
        self.assertEqual(new["train"]["dataset-b"]["removed_near_heldout"], 1)
        self.assertEqual(list(prepare.read_shard(out / "train" / "dataset-b")), [encode(docs[1]["text"])])
        self.assertEqual(before, {path.name: path.read_bytes() for path in held_dir.iterdir()})
        with self.assertRaisesRegex(ValueError, "matching settings"):
            self.prepare_verified(fetched, registry, out, fraction="0.2")
        stream = out / "train" / "dataset-b.bin"
        saved = stream.read_bytes()
        stream.write_bytes(saved[:-4])
        with self.assertRaisesRegex(ValueError, "verified records"):
            self.prepare_verified(fetched, registry, out)
        stream.write_bytes(saved)
        index = held_dir / "heldout.idx"
        saved_index = index.read_bytes()
        index.write_bytes(saved_index[:-1] + b"\x01")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.prepare_verified(fetched, registry, out)
        index.write_bytes(saved_index)
        registry.with_name("source-policy.json").unlink()
        with self.assertRaisesRegex(ValueError, "source policy"):
            self.prepare_verified(fetched, registry, out, only=["dataset-b"])
        self.assertEqual(before, {path.name: path.read_bytes() for path in held_dir.iterdir()})

    def test_version_two_replays_frozen_empty_sources_and_exact_file_positions(self):
        held = self.named_text("dataset-a", "hold", " ".join(f"hold{i}" for i in range(13)))
        train = self.named_text("dataset-a", "train", " ".join(f"train{i}" for i in range(30)), held=False)
        empty_held = self.named_text("dataset-b", "fit", " ".join(f"b{i}" for i in range(30)), held=False)

        def line(row):
            return json.dumps({key: row[key] for key in ("id", "text")}).encode() + b"\n"

        docs = [b"\n" + line(held), b'{"text":null}\n' + line(train), line(empty_held)]
        fetched, registry = self.verified_fetched_v2("dataset-a", ("q.jsonl.gz", gzip.compress(docs[0])),
                                                    ("r.jsonl.gz", gzip.compress(docs[1])))
        self.verified_fetched_v2("dataset-b", ("other.jsonl.gz", gzip.compress(docs[2])))
        out = Path(self.root) / "verified-v2"
        limits = {"output_bytes": 2 * sum(map(len, docs)), "ratio": 10, "record_bytes": 1024, "depth": 6}
        with self.assertRaisesRegex(ValueError, "requires reviewed fetch limits"):
            self.prepare_verified(fetched, registry, out)
        with self.assertRaisesRegex(ValueError, "too-large"):
            self.prepare_verified(fetched, registry, out, fetch_limits=dict(limits, output_bytes=limits["output_bytes"] - 1))
        self.assertFalse((out / "heldout").exists())
        self.assertEqual(list((out / "train").iterdir()), [])
        report = self.prepare_verified(fetched, registry, out, fetch_limits=limits)
        frozen = {path.name: path.read_bytes() for path in (out / "heldout").iterdir()}
        manifest = json.loads(frozen["manifest.json"])
        self.assertEqual((manifest["transform"], tuple(manifest["sources"])), (2, ("dataset-a", "dataset-b")))
        retained = manifest["heldout"]["items"]
        self.assertEqual([(item["source"], item["line"], item["file"], item["position"]) for item in retained],
                         [("dataset-a", 0, 0, 1)])
        sidecar = json.loads((out / "train" / "dataset-a.json").read_bytes())
        self.assertEqual(sidecar["input_files"], manifest["sources"]["dataset-a"]["input_files"])
        self.assertEqual(sidecar["records"], [{"line": 1, "doc": train["id"], "tokens": 30, "file": 1, "position": 1}])
        self.assertEqual(self.prepare_verified(fetched, registry, out, fetch_limits=limits), report)
        self.assertEqual(frozen, {path.name: path.read_bytes() for path in (out / "heldout").iterdir()})
        marker = fetched / "dataset-b" / "fetched.json"
        marker.rename(marker.with_suffix(".missing"))
        with self.assertRaises(FileNotFoundError):
            self.prepare_verified(fetched, registry, out, only=["dataset-a"], fetch_limits=limits)

    def test_version_two_validates_bytes_and_names_beyond_the_selection_cap(self):
        head = b'{"id":"same","text":"alpha beta"}\n'
        endings = [("duplicate", gzip.compress(head), "duplicate"),
                   ("truncated", gzip.compress(b'{"text":"beta"}\n')[:-1], "malformed")]
        for name, ending, reason in endings:
            fetched, registry = self.verified_fetched_v2(name, ("q.jsonl.gz", gzip.compress(head)),
                                                        ("later.jsonl.gz", ending))
            out = Path(self.root) / ("prepared-" + name)
            limits = {"output_bytes": 1 << 16, "ratio": 20, "record_bytes": 1024, "depth": 6}
            with self.assertRaisesRegex(ValueError, reason):
                self.prepare_verified(fetched, registry, out, only=[name], max_docs=1, fetch_limits=limits)
            self.assertFalse((out / "heldout").exists())
            self.assertEqual(list((out / "train").iterdir()), [])

    def test_verified_fetched_publication_recovers_before_concurrent_reuse(self):
        docs = [self.named_text("dataset", "hold", " ".join(f"hold{i}" for i in range(13))),
                self.named_text("dataset", "train", " ".join(f"train{i}" for i in range(20)), held=False)]
        fetched, registry = self.verified_fetched("dataset", docs)
        out = Path(self.root) / "verified-recovery"
        real_replace = Path.replace

        def interrupted(path, target):
            if target == out / "train" / "dataset.bin":
                raise OSError("interrupted training publication")
            return real_replace(path, target)

        with patch.object(Path, "replace", interrupted):
            with self.assertRaisesRegex(OSError, "interrupted training publication"):
                self.prepare_verified(fetched, registry, out)
        self.assertFalse((out / "train" / "dataset.bin").exists())
        held = (out / "heldout" / "manifest.json").read_bytes()
        generations, failures = [], []

        def run():
            try:
                generations.append(self.prepare_verified(fetched, registry, out)["heldout_generation"])
            except (OSError, ValueError) as error:
                failures.append(error)

        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(failures, [])
        self.assertEqual(generations, [json.loads(held)["generation"]] * 2)
        self.assertEqual((out / "heldout" / "manifest.json").read_bytes(), held)
        self.assertFalse((out / ".train.stage").exists())
        (out / "train" / "bare.bin").write_bytes(b"\0" * 4)
        with self.assertRaisesRegex(ValueError, "incomplete prepared training shard"):
            self.prepare_verified(fetched, registry, out)

    def test_rebuild_refuses_to_leave_an_unchecked_training_shard(self):
        # Document a goes to training in s but to held-out in t.
        shared = "a document shared between the two sources"
        fetched = self.byte_source([("a", shared), ("b", "first held-out document"), ("e", "keep training s")])
        other = self.byte_source([("a", shared), ("b", "keep training t")])
        os.rename(os.path.join(other, "s"), os.path.join(fetched, "t"))
        out = os.path.join(self.root, "prepared")
        catalog = self.catalog([])

        def build(only=None):
            return prepare.prepare(fetched, lambda text: list(text.encode()), [catalog], out, fraction=0.5, only=only)

        def snapshot():
            result = {}
            for directory in ("train", "heldout"):
                for name in os.listdir(os.path.join(out, directory)):
                    if name.endswith((".bin", ".idx", ".json")):
                        with open(os.path.join(out, directory, name), "rb") as handle:
                            result[directory, name] = handle.read()
            return result

        build(["s"])
        before = snapshot()
        tokens = list(shared.encode())
        self.assertIn(tokens, prepare.read_shard(os.path.join(out, "train", "s")))
        with self.assertRaisesRegex(ValueError, "fresh"):
            build(["t"])
        self.assertEqual(snapshot(), before)
        # Rebuilding every source filters the copy and keeps both training shards.
        manifest = build()
        self.assertEqual(set(manifest["train"]), {"s", "t"})
        self.assertEqual(manifest["train"]["s"]["removed_near_heldout"], 1)
        self.assertIn(tokens, prepare.read_shard(os.path.join(out, "heldout", "heldout")))
        self.assertNotIn(tokens, prepare.read_shard(os.path.join(out, "train", "s")))

    def test_rebuild_refuses_to_leave_a_teacher_shard(self):
        out, _ = self.prepared()
        teacher = os.path.join(self.root, "teacher")
        self.teacher_shard(teacher, "teacher-extra", ["A completely separate answer"])
        result = self.add_teacher(teacher, encode, [self.catalog([])], out)
        self.assertIn("teacher-extra", result["added"])
        with self.assertRaisesRegex(ValueError, "benchmark used by existing teacher shards"):
            prepare.prepare(self.fetched, encode, [self.catalog([])], out)

    def test_a_normalized_copy_of_a_heldout_document_stays_out_of_training(self):
        fetched = self.byte_source([("a", "abcdefghijklm"), ("b", "ABCDEFGHIJKLM")])
        self.assertTrue(prepare.split_value("s", "b") < 0.5 <= prepare.split_value("s", "a"))
        out = os.path.join(self.root, "bytes-out")
        manifest = prepare.prepare(fetched, lambda text: list(text.encode()), [self.catalog([])], out, fraction=0.5)
        self.assertEqual(self.held_names(manifest), {"b"})
        # "a" has the held-out document's normalized text: no training shard remains.
        self.assertNotIn("s", manifest["train"])
        self.assertIn({"source": "s", "reason": "no usable training records"}, manifest["rejected"])
        self.assertFalse(os.path.exists(os.path.join(out, "train", "s.bin")))
        # A teacher record with that text is dropped as well.
        teacher = os.path.join(self.root, "teacher")
        self.teacher_shard(teacher, "teacher-copy", ["AbcdefghijklM"])
        report = self.add_teacher(teacher, lambda text: list(text.encode()), [self.catalog([])], out)
        self.assertEqual(report["rejected"], [{"source": "teacher-copy", "reason": "no usable training records"}])

    def test_a_short_token_only_exam_item_stays_out_of_training(self):
        byte = lambda text: list(text.encode())  # noqa: E731
        fetched = self.byte_source([("a", "abcdefghijklm"), ("b", "ABC")])
        catalog = self.catalog([{"id": "exam", "tokens": [65, 66, 67]}])
        out = os.path.join(self.root, "short-out")
        manifest = prepare.prepare(fetched, byte, [catalog], out, fraction=0.0)
        self.assertEqual(manifest["train"]["s"]["removed_exam"], 1)
        teacher = os.path.join(self.root, "teacher")
        self.teacher_shard(teacher, "teacher-short", ["ABC", "a fresh teacher answer"])
        report = self.add_teacher(teacher, byte, [catalog], out)
        self.assertEqual(report["added"]["teacher-short"]["removed_exam"], 1)
        self.assertEqual(report["added"]["teacher-short"]["documents"], 1)

    def test_teacher_records_must_match_their_provenance(self):
        out, _ = self.prepared()
        teacher = os.path.join(self.root, "teacher")
        text = "A teacher answer about " + " ".join("m%d" % j for j in range(30))
        self.teacher_shard(teacher, "teacher-other-ids", [], provenance={
            "teacher": [{"model": "m", "request_ids": ["r1"]}], "records": 1},
            records=[{"text": text, "model": "m", "request_ids": ["r2"]}])
        self.teacher_shard(teacher, "teacher-other-model", [], provenance={
            "teacher": [{"model": "m", "request_ids": ["r1"]}], "records": 1},
            records=[{"text": text, "model": "n", "request_ids": ["r1"]}])
        self.teacher_shard(teacher, "teacher-unattributed", [], provenance={
            "teacher": [{"model": "m", "request_ids": ["r1"]}], "records": 1}, records=[{"text": text}])
        self.teacher_shard(teacher, "teacher-count", [], provenance={
            "teacher": [{"model": "m", "request_ids": ["r1"]}], "records": 2},
            records=[{"text": text, "model": "m", "request_ids": ["r1"]}])
        report = self.add_teacher(teacher, encode, [self.catalog([])], out)
        self.assertEqual(report["added"], {})
        self.assertEqual({r["source"] for r in report["rejected"]},
                         {"teacher-other-ids", "teacher-other-model", "teacher-unattributed", "teacher-count"})
        self.assertTrue(all("record" in r["reason"] for r in report["rejected"]), report)
        self.assertEqual([n for n in os.listdir(os.path.join(out, "train")) if n.startswith("teacher-")], [])

    def test_a_teacher_model_the_daemon_refuses_is_refused_here(self):
        out, _ = self.prepared()
        teacher = os.path.join(self.root, "teacher")
        text = "A teacher answer about " + " ".join("n%d" % j for j in range(30))
        for name, model in (("teacher-auto", "auto"), ("teacher-off", "OFF"), ("teacher-space", "a model"),
                            ("teacher-long", "m" * 129)):
            self.teacher_shard(teacher, name, [text], model=model)
        report = self.add_teacher(teacher, encode, [self.catalog([])], out)
        self.assertEqual(report["added"], {})
        self.assertEqual(len(report["rejected"]), 4)
        self.assertTrue(all("names no single teacher model" in r["reason"] for r in report["rejected"]), report)

    def test_concurrent_preparations_publish_one_consistent_shard(self):
        out, _ = self.prepared()
        teacher = os.path.join(self.root, "teacher")
        self.teacher_shard(teacher, "teacher-race", self.teacher_texts("race", 2))
        real_replace = Path.replace
        catalog = [self.catalog([])]
        other = {}
        running = threading.Event()

        def run():
            running.set()
            other["report"] = self.add_teacher(teacher, encode, catalog, out)

        def replace(path, target):
            if target.name == "teacher-race.idx" and "thread" not in other:
                other["thread"] = threading.Thread(target=run)
                other["thread"].start()
                self.assertTrue(running.wait(1))
                self.assertNotIn("report", other)
            return real_replace(path, target)

        with patch.object(Path, "replace", replace):
            report = self.add_teacher(teacher, encode, catalog, out)
            other["thread"].join(5)
            self.assertFalse(other["thread"].is_alive())
        shard = os.path.join(out, "train", "teacher-race")
        documents = list(prepare.read_shard(shard))
        counts = json.loads(Path(shard + ".json").read_bytes())
        self.assertEqual(counts["tokens"], sum(len(d) for d in documents))
        self.assertEqual(counts["documents"], len(documents))
        self.assertEqual(report["added"].keys(), {"teacher-race"})
        self.assertEqual(other["report"]["kept"], ["teacher-race"])

    def test_teacher_shards_join_an_existing_heldout_set_without_rebuilding_it(self):
        out = os.path.join(self.root, "prepared")
        manifest = prepare.prepare(self.fetched, encode, [self.catalog([])], out, fraction=0.2)
        heldout = os.path.join(out, "heldout", "heldout.bin")
        with open(heldout, "rb") as handle:
            before = handle.read()
        docs = dict(prepare.documents(os.path.join(self.fetched, "wiki")))
        held = sorted(n for n in self.held_names(manifest) if n.startswith("Article"))
        exam = "An exam question about " + " ".join("e%d" % j for j in range(30))
        fresh = ["Teacher answer %d: %s" % (i, " ".join("t%d_%d" % (i, j) for j in range(40))) for i in range(3)]
        teacher = os.path.join(self.root, "teacher")
        # Fresh texts, one held-out article verbatim and one exam document.
        self.teacher_shard(teacher, "teacher-notes-1", fresh + [docs[held[0]], exam])
        self.teacher_shard(teacher, "teacher-copied", [docs[held[1]]])
        self.teacher_shard(teacher, "teacher-unsigned", fresh, provenance=False)
        report = self.add_teacher(teacher, encode, [self.catalog([{"id": "x", "text": exam}])], out)
        self.assertEqual(report["added"], {"teacher-notes-1": {"documents": 3, "tokens": sum(
            len(encode(t)) for t in fresh), "removed_near_heldout": 1, "removed_exam": 1}})
        # The teacher model and the request IDs of the kept records stay beside the tokens.
        kept = json.loads((Path(out) / "train" / "teacher-notes-1.json").read_bytes())
        self.assertEqual((kept["kind"], kept["teacher"]),
                         ("teacher", [{"model": "example-model-a", "request_ids": ["req-0", "req-1", "req-2"]}]))
        rejected = {r["source"]: r["reason"] for r in report["rejected"]}
        self.assertEqual(rejected["teacher-copied"], "no usable training records")
        self.assertIn("provenance.json", rejected["teacher-unsigned"])
        with open(heldout, "rb") as handle:
            self.assertEqual(handle.read(), before)
        shard = os.path.join(out, "train", "teacher-notes-1")
        self.assertEqual([d for d in prepare.read_shard(shard)], [encode(t) for t in fresh])
        self.assertFalse(os.path.exists(os.path.join(out, "train", "teacher-copied.bin")))
        self.assertEqual([n for n in os.listdir(os.path.join(out, "train")) if "partial" in n], [])
        # A second run keeps the shard it made and adds nothing else.
        again = self.add_teacher(teacher, encode, [self.catalog([])], out, only=["teacher-notes-1"])
        self.assertEqual((again["added"], again["kept"]), ({}, ["teacher-notes-1"]))
        # The teacher minimum is independent of the legacy fraction.
        empty = os.path.join(self.root, "empty")
        report = self.add_teacher(teacher, encode, [self.catalog([])], empty, fraction=1e-12,
                                  existing_fetched=False)
        self.assertGreaterEqual(report["heldout"]["targets"], 12)
        self.assertIn("teacher-notes-1", report["added"])

    def teacher_texts(self, tag, count):
        return ["Teacher answer %s%d: %s" % (tag, i, " ".join("%s%d_%d" % (tag, i, j) for j in range(20)))
                for i in range(count)]

    def test_teacher_text_alone_builds_the_heldout_set_once(self):
        teacher = os.path.join(self.root, "teacher")
        out = Path(self.root) / "self-taught"
        exam = "An exam question about " + " ".join("e%d" % j for j in range(30))
        texts_a = self.teacher_texts("a", 40)
        texts_a[2] = exam
        texts_b = self.teacher_texts("b", 20)
        texts_b[3] = texts_a[0].upper()
        self.teacher_shard(teacher, "teacher-a", texts_a)
        self.teacher_shard(teacher, "teacher-b", texts_b)
        catalog = [self.catalog([{"id": "x", "text": exam}])]
        report = self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        held = [0]
        self.assertEqual(report["rejected"], [])
        self.assertEqual(report["heldout"]["documents"], 1)
        self.assertEqual(report["heldout"]["targets"], 22)
        self.assertEqual(report["added"], {
            "teacher-a": {"documents": 38, "tokens": 38 * 23, "removed_near_heldout": 1, "removed_exam": 1},
            "teacher-b": {"documents": 19, "tokens": 19 * 23, "removed_near_heldout": 1, "removed_exam": 0}})
        manifest = json.loads((out / "heldout" / "manifest.json").read_bytes())
        self.assertEqual(manifest["origin"], "teacher")
        self.assertEqual(manifest["heldout"]["keys"], sorted(prepare.text_key(texts_a[i]) for i in held))
        self.assertEqual(manifest["exclusions"], [{"source": "teacher-a", "line": 2, "reason": "identity: same text"}])
        self.assertEqual(list(prepare.read_shard(out / "heldout" / "heldout")), [encode(texts_a[i]) for i in held])
        self.assertEqual(list(prepare.read_shard(out / "train" / "teacher-a")),
                         [encode(t) for i, t in enumerate(texts_a) if i not in (0, 2)])
        self.assertEqual(list(prepare.read_shard(out / "train" / "teacher-b")),
                         [encode(t) for i, t in enumerate(texts_b) if i != 3])

        benchmark = {path.name: path.read_bytes() for path in (out / "heldout").iterdir()}
        texts_c = self.teacher_texts("c", 10)
        texts_c[0] = texts_a[0]
        self.teacher_shard(teacher, "teacher-c", texts_c)
        with self.assertRaisesRegex(ValueError, "split settings differ"):
            self.add_teacher(teacher, encode, catalog, out, fraction=0.5, existing_fetched=False)
        again = self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        self.assertNotIn("heldout", again)
        self.assertEqual(again["kept"], ["teacher-a", "teacher-b"])
        self.assertEqual(again["added"]["teacher-c"]["removed_near_heldout"], 1)
        self.assertEqual(again["added"]["teacher-c"]["documents"], 9)
        self.assertEqual({path.name: path.read_bytes() for path in (out / "heldout").iterdir()}, benchmark)

    def test_an_empty_heldout_folder_is_not_a_frozen_set(self):
        teacher = os.path.join(self.root, "teacher")
        out = Path(self.root) / "self-taught"
        self.teacher_shard(teacher, "teacher-a", self.teacher_texts("a", 40))
        self.teacher_shard(teacher, "teacher-b", self.teacher_texts("b", 20))
        (out / "heldout").mkdir(mode=0o700, parents=True)
        report = self.add_teacher(teacher, encode, [self.catalog([])], out, existing_fetched=False)
        self.assertEqual(report["rejected"], [])
        self.assertEqual(sorted(report["added"]), ["teacher-a", "teacher-b"])
        self.assertTrue((out / "heldout" / "manifest.json").is_file())

    def test_the_bootstrap_heldout_cap_counts_after_the_catalog_check(self):
        teacher = os.path.join(self.root, "teacher")
        out = Path(self.root) / "capped"
        exam = "An exam question about " + " ".join("e%d" % j for j in range(30))
        texts = self.teacher_texts("a", 40)
        texts[0] = exam
        self.teacher_shard(teacher, "teacher-a", texts)
        report = self.add_teacher(teacher, encode, [self.catalog([{"id": "x", "text": exam}])], out,
                                  heldout_tokens=23, existing_fetched=False)
        self.assertEqual(report["heldout"]["documents"], 1)
        self.assertEqual(list(prepare.read_shard(out / "heldout" / "heldout")), [encode(texts[1])])
        self.assertEqual(report["added"]["teacher-a"]["documents"], 38)
        self.assertEqual(report["added"]["teacher-a"]["removed_exam"], 1)

    def named_text(self, source, tag, text, held=True, request="r0"):
        number = 0
        while (prepare.split_value(source, "%s%d" % (tag, number)) < 0.1) != held:
            number += 1
        return {"id": "%s%d" % (tag, number), "text": text, "model": "example-model-a", "request_ids": [request]}

    def rewrite_registry(self, teacher, change):
        path = self.registry(teacher)
        state = json.loads(path.read_bytes())
        change(state["sources"])
        path.write_text(json.dumps(state))

    def test_exact_split_vectors_and_decimal_boundary(self):
        values = [prepare.split_hash("shard-1", "data.jsonl:%d" % i) for i in (0, 5)]
        self.assertEqual(values, [6708135091526104420, 1384530995093047895])
        first, second = [prepare.Record(i, "data.jsonl:%d" % i, False, "", [], []) for i in (0, 5)]
        self.assertFalse(prepare.selected("shard-1", first, prepare.split_fraction("0.1")))
        self.assertTrue(prepare.selected("shard-1", second, prepare.split_fraction("0.1")))
        exact = values[1] * 5 ** 64
        self.assertFalse(prepare.selected("shard-1", second, prepare.split_fraction(f"0.{exact:064d}")))
        self.assertTrue(prepare.selected("shard-1", second, prepare.split_fraction(f"0.{exact + 1:064d}")))

    def test_fraction_selected_generation_is_reused_and_later_text_is_training(self):
        teacher, out = Path(self.root) / "teacher", Path(self.root) / "prepared"
        catalog = [self.catalog([])]
        self.teacher_shard(teacher, "shard", [], records=[
            self.named_text("shard", "held", " ".join(f"h{i}" for i in range(13))),
            self.named_text("shard", "train", "separate eligible words for training data", held=False, request="r1"),
        ])
        freeze = prepare.freeze

        def legacy_freeze(*args, **kwargs):
            kwargs.pop("extra")
            return freeze(*args, **kwargs)

        with patch.object(prepare, "freeze", legacy_freeze):
            self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        frozen = {p.name: p.read_bytes() for p in (out / "heldout").iterdir()}
        self.teacher_shard(teacher, "later", [], records=[
            self.named_text("later", "would-have-been-held", " ".join(f"t{i}" for i in range(24))),
        ])
        report = self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        self.assertEqual(report["kept"], ["shard"])
        self.assertEqual(report["added"]["later"]["documents"], 1)
        self.assertEqual(frozen, {p.name: p.read_bytes() for p in (out / "heldout").iterdir()})

    def test_two_provisional_batches_and_exact_default_freeze(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "accumulated"
        catalog = [self.catalog([{"id": "exam", "tokens": [154877]}])]

        def encoder(text):
            start, size = map(int, text.split(":"))
            return list(range(start, start + size))

        for i, size in enumerate((30001, 30001, 40097)):
            source = "shard-%d" % i
            records = [self.named_text(source, "held", f"{i * 40000}:{size}", held=False),
                       self.named_text(source, "train", f"{130000 + i * 10}:10", held=False, request="r1")]
            self.teacher_shard(teacher, source, [], records=records)
            report = self.add_teacher(teacher, encoder, catalog, out, existing_fetched=False,
                                      evaluate_seq_len=256, heldout_min_tokens=100000)
            if i < 2:
                self.assertEqual(report["provisional"]["targets"], 30000 * (i + 1))
                self.assertFalse((out / "heldout").exists())
                self.assertEqual(list((out / "train").iterdir()), [])
        self.assertEqual(report["heldout"]["targets"], 100096)
        self.assertEqual(report["heldout"]["tokens"], 100099)
        self.assertEqual(set(report["added"]), {"shard-0", "shard-1", "shard-2"})
        self.assertNotIn("provisional", report)

    def test_default_gate_refuses_100095_actual_targets(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "boundary"

        def encoder(text):
            if text == "benchmark":
                return list(range(100096))
            return list(range(120000, 120010))

        self.teacher_shard(teacher, "shard", [], records=[
            self.named_text("shard", "held", "benchmark"),
            self.named_text("shard", "train", "training", held=False, request="r1"),
        ])
        report = self.add_teacher(teacher, encoder, [self.catalog([])], out, existing_fetched=False,
                                  evaluate_seq_len=256, heldout_min_tokens=100000)
        provisional = report["provisional"]
        self.assertEqual((provisional["targets"], provisional["evaluated"], provisional["required"]),
                         (100095, 99840, 100096))
        self.assertFalse((out / "heldout").exists())

    def test_record_boundaries_and_impossible_caps(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "boundaries"
        records = [self.named_text("shard", f"held{i}-", " ".join(f"h{i}-{j}" for j in range(13)), request=f"r{i}")
                   for i in range(2)]
        # Keep each held record at 13 tokens while preserving distinct text.
        def encoder(text):
            return encode(text.replace("-", "_"))
        records.append(self.named_text("shard", "train", "a training record with enough separate target pairs",
                                       held=False, request="r2"))
        self.teacher_shard(teacher, "shard", [], records=records)
        catalog = [self.catalog([])]
        for settings, reason in (({"heldout_tokens": 26}, "at least 29"),
                                 ({"evaluate_windows": 4}, "room for 16")):
            with self.assertRaisesRegex(ValueError, reason):
                self.add_teacher(teacher, encoder, catalog, out, existing_fetched=False, heldout_min_tokens=25,
                                 **settings)
        report = self.add_teacher(teacher, encoder, catalog, out, existing_fetched=False, heldout_min_tokens=25,
                                  heldout_tokens=29)
        self.assertEqual((report["provisional"]["tokens"], report["provisional"]["targets"]), (26, 24))
        self.assertEqual(report["provisional"]["cap_target_limit"], 24)
        self.assertFalse((out / "heldout").exists())

    def test_enough_heldout_targets_still_need_train_and_validation_pairs(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "usable"

        def encoder(text):
            start, count = map(int, text.split(":"))
            return list(range(start, start + count))

        self.teacher_shard(teacher, "first", [], records=[
            self.named_text("first", "held", "200:13"),
            self.named_text("first", "train-a", "10:3", held=False, request="r1"),
            self.named_text("first", "train-b", "50:1", held=False, request="r2"),
            self.named_text("first", "train-c", "70:1", held=False, request="r3"),
        ])
        catalog = [self.catalog([])]
        report = self.add_teacher(teacher, encoder, catalog, out, existing_fetched=False)
        self.assertEqual(report["provisional"]["evaluated"], 12)
        self.assertTrue(any("no usable training records" in r["reason"] for r in report["rejected"]))
        self.assertFalse((out / "heldout").exists())
        self.teacher_shard(teacher, "second", [], records=[self.named_text("second", "train", "100:7", held=False)])
        report = self.add_teacher(teacher, encoder, catalog, out, existing_fetched=False)
        self.assertEqual(report["heldout"]["targets"], 12)
        self.assertEqual(set(report["added"]), {"second"})

    def test_two_passes_remove_normalized_and_shingle_collisions_in_both_orders(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "both-orders"
        held_text = " ".join(f"h{i}" for i in range(25))
        normalized_copy = "  " + held_text.upper().replace(" ", "   ") + "  "
        shingle_copy = " ".join(["before", *held_text.split()[3:16], "after"])
        token_copy = "token alias"
        fresh = " ".join(f"training{i}" for i in range(12))
        for source in ("a-earlier", "z-later"):
            records = [self.named_text(source, f"train{i}-", text, held=False, request=f"r{i}")
                       for i, text in enumerate((normalized_copy, shingle_copy, token_copy, fresh))]
            self.teacher_shard(teacher, source, [], records=records)
        self.teacher_shard(teacher, "m-middle", [], records=[self.named_text("m-middle", "holdout", held_text)])

        def encoder(text):
            return encode(text if text != token_copy else held_text)

        # Freeze first, then add a source earlier in the sort order.
        report = self.add_teacher(teacher, encoder, [self.catalog([])], out, existing_fetched=False,
                                  only=["m-middle", "z-later"])
        earlier = self.add_teacher(teacher, encoder, [self.catalog([])], out, existing_fetched=False,
                                   only=["a-earlier"])
        for source, report in (("z-later", report), ("a-earlier", earlier)):
            self.assertEqual(report["added"][source]["removed_near_heldout"], 3)
            self.assertEqual(list(prepare.read_shard(out / "train" / source)), [encode(fresh)])

    def test_registry_only_narrows_and_policy_withdrawal_stops_frozen_use(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "policy"
        records = [self.named_text("shard", "held", " ".join(f"kept{i}" for i in range(13))),
                   self.named_text("shard", "train", "independent training data with enough target pairs",
                                   held=False, request="r1")]
        self.teacher_shard(teacher, "shard", [], records=records, decision="policy")
        self.teacher_shard(teacher, "pending", self.teacher_texts("pending", 40), approved=False)
        self.teacher_shard(teacher, "unregistered", self.teacher_texts("ignored", 40))
        self.rewrite_registry(teacher, lambda rows: rows.pop())
        policy = teacher / "source-policy.json"
        policy.write_text(json.dumps({"version": 1, "licenses": ["teacher-output"]}))
        catalog = [self.catalog([])]
        denied = self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        self.assertEqual([r["source"] for r in denied["rejected"]], ["shard"])
        self.assertIn("policy", denied["rejected"][0]["reason"])
        policy.write_text(json.dumps({"version": 1, "licenses": ["TEACHER-OUTPUT"], "origins": ["teacher"]}))
        narrowed = self.add_teacher(teacher, encode, catalog, out, existing_fetched=False, only=["pending", "unregistered"])
        self.assertEqual(narrowed["provisional"]["targets"], 0)
        accepted = self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        self.assertEqual(set(accepted["added"]), {"shard"})
        policy.unlink()
        with self.assertRaisesRegex(ValueError, "policy"):
            self.add_teacher(teacher, encode, catalog, out, existing_fetched=False, only=["pending"])

    def test_withdrawn_training_only_approval_does_not_block_an_addition(self):
        teacher, out = Path(self.root) / "teacher", Path(self.root) / "prepared"
        catalog = [self.catalog([])]
        for name in ("frozen", "withdrawn", "next"):
            held = " ".join(f"{name}{i}" for i in range(13))
            self.teacher_shard(teacher, name, [], records=[
                self.named_text(name, "held", held),
                self.named_text(name, "train", f"{name} independent eligible words for training",
                                held=False, request="r1"),
            ])
        for name in ("frozen", "withdrawn"):
            report = self.add_teacher(teacher, encode, catalog, out, existing_fetched=False, only=[name])
            self.assertEqual(set(report["added"]), {name})
        self.rewrite_registry(teacher, lambda rows: next(
            row for row in rows if row["id"] == "withdrawn").update(status="rejected"))
        report = self.add_teacher(teacher, encode, catalog, out, existing_fetched=False, only=["next"])
        self.assertEqual(set(report["added"]), {"next"})
        self.assertFalse((out / "train" / "withdrawn.bin").exists())
        quarantined = list((out / "quarantine").iterdir())
        self.assertEqual(len(quarantined), 1)
        self.assertEqual({path.suffix for path in quarantined[0].iterdir()}, {".json", ".idx", ".bin"})

    def test_new_exam_shingle_quarantines_existing_training_and_keeps_frozen_set(self):
        teacher, out = Path(self.root) / "teacher", Path(self.root) / "prepared"
        held = " ".join(f"hold{i}" for i in range(13))
        excluded = " ".join(f"exclude{i}" for i in range(20))
        self.teacher_shard(teacher, "first", [], records=[
            self.named_text("first", "holdout", held),
            self.named_text("first", "training", excluded, held=False, request="r1"),
        ])
        self.teacher_shard(teacher, "next", [], records=[
            self.named_text("next", "training", " ".join(f"fresh{i}" for i in range(20)), held=False),
        ])
        first = self.add_teacher(teacher, encode, [self.catalog([])], out, existing_fetched=False, only=["first"])
        original = (out / "heldout" / "manifest.json").read_bytes()
        catalog = self.catalog([{"id": "exam", "tokens": encode(excluded)[:13]}])
        report = self.add_teacher(teacher, encode, [catalog], out, existing_fetched=False, only=["next"])
        self.assertEqual(report["heldout_generation"], first["heldout_generation"])
        self.assertEqual((out / "heldout" / "manifest.json").read_bytes(), original)
        self.assertEqual(set(report["added"]), {"next"})
        self.assertEqual([row["source"] for row in report["rejected"]], ["first"])
        self.assertFalse((out / "train" / "first.bin").exists())

    def test_unpinned_provenance_modified_data_and_linked_shards_are_refused(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "pins"
        for name in ("unpinned", "changed", "linked"):
            self.teacher_shard(teacher, name, self.teacher_texts(name, 5))
        (teacher / "teacher-pins" / "unpinned.json").unlink()
        data = teacher / "changed" / "data.jsonl"
        data.write_bytes(data.read_bytes().replace(b"Teacher", b"Altered", 1))
        (teacher / "linked").rename(teacher / "other")
        (teacher / "linked").symlink_to(teacher / "other", target_is_directory=True)
        report = self.add_teacher(teacher, encode, [self.catalog([])], out, existing_fetched=False)
        reasons = {r["source"]: r["reason"] for r in report["rejected"]}
        self.assertIn("verified registration pin", reasons["unpinned"])
        self.assertIn("approved revision", reasons["changed"])
        self.assertIn("without links", reasons["linked"])
        self.assertFalse((out / "heldout").exists())

    def test_duplicate_names_and_nuls_refuse_a_shard(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "names"
        for source, names in (("duplicates", ("shared", "shared")), ("nul", ("valid", "embedded\0nul"))):
            records = [{"id": name, "text": name, "model": "example-model-a", "request_ids": [f"r{i}"]}
                       for i, name in enumerate(names)]
            self.teacher_shard(teacher, source, [], records=records)
        report = self.add_teacher(teacher, encode, [self.catalog([])], out, existing_fetched=False)
        self.assertEqual({r["source"] for r in report["rejected"]}, {"duplicates", "nul"})

    def test_heldout_and_training_publications_recover_after_interruption(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "recovery"
        self.teacher_shard(teacher, "shard", [], records=[
            self.named_text("shard", "held", " ".join(f"held{i}" for i in range(13))),
            self.named_text("shard", "train", "new independent training data enough for both splits",
                            held=False, request="r1"),
        ])
        catalog = [self.catalog([])]
        real_replace = Path.replace

        def fail_held(path, target):
            if target == out / "heldout":
                self.assertFalse(target.exists())
                raise OSError("interrupted benchmark")
            return real_replace(path, target)

        with patch.object(Path, "replace", fail_held):
            with self.assertRaisesRegex(OSError, "interrupted benchmark"):
                self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        self.assertFalse((out / "heldout").exists())

        def fail_train(path, target):
            if target == out / "train" / "shard.bin":
                self.assertTrue((out / "heldout" / "manifest.json").is_file())
                raise OSError("interrupted training shard")
            return real_replace(path, target)

        with patch.object(Path, "replace", fail_train):
            with self.assertRaisesRegex(OSError, "interrupted training shard"):
                self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        benchmark = {path.name: path.read_bytes() for path in (out / "heldout").iterdir()}
        self.assertEqual(sorted(p.name for p in (out / "train").iterdir()), ["shard.idx", "shard.json"])
        report = self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        self.assertEqual(set(report["added"]), {"shard"})
        self.assertFalse((out / ".train.stage").exists())
        self.assertEqual(benchmark, {p.name: p.read_bytes() for p in (out / "heldout").iterdir()})

    def test_contaminated_catalog_and_tampered_frozen_files_are_refused(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "tamper"
        held = " ".join(f"held{i}" for i in range(13))
        train = "training text with unique words and enough pairs"
        self.teacher_shard(teacher, "shard", [], records=[
            self.named_text("shard", "held", held),
            self.named_text("shard", "train", train, held=False, request="r1"),
        ])
        catalog = [self.catalog([])]
        self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        with self.assertRaisesRegex(ValueError, "frozen held-out generation conflicts"):
            self.add_teacher(teacher, encode, [self.catalog([{"id": "new", "text": held}])], out,
                             existing_fetched=False)
        index = out / "heldout" / "heldout.idx"
        before = index.read_bytes()
        index.unlink()
        with self.assertRaises(FileNotFoundError):
            self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        index.write_bytes(before)
        index.chmod(0o600)
        binary = out / "train" / "shard.bin"
        original_training = binary.read_bytes()
        binary.write_bytes(b"\0" * binary.stat().st_size)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        binary.write_bytes(original_training)
        report = self.add_teacher(teacher, encode, [self.catalog([{"id": "new", "text": train}])], out,
                                  existing_fetched=False, only=[])
        self.assertIn("conflict", report["rejected"][0]["reason"])
        self.assertFalse(binary.exists())

    def test_legacy_fetched_benchmark_and_teacher_shard_are_reused(self):
        out_name, _ = self.prepared()
        out = Path(out_name)
        teacher = Path(self.root) / "teacher"
        self.teacher_shard(teacher, "legacy", self.teacher_texts("legacy", 3))
        catalog = [self.catalog([])]
        self.add_teacher(teacher, encode, catalog, out)
        legacy = out / "train" / "legacy.json"
        sidecar = json.loads(legacy.read_bytes())
        prior_fields = ("version", "kind", "teacher", "documents", "tokens", "removed_near_heldout", "removed_exam")
        legacy.write_text(json.dumps({key: sidecar[key] for key in prior_fields}))
        (teacher / "teacher-pins" / "legacy.json").unlink()
        before = {p: p.read_bytes() for folder in ("heldout", "train") for p in (out / folder).iterdir()}
        report = self.add_teacher(teacher, encode, catalog, out)
        self.assertEqual(report["kept"], ["legacy"])
        self.assertEqual({path: path.read_bytes() for path in before}, before)
        with self.assertRaisesRegex(ValueError, "lacks an intact teacher generation"):
            self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        (out / "heldout" / "heldout.idx").unlink()
        with self.assertRaises(FileNotFoundError):
            self.add_teacher(teacher, encode, catalog, out)

    def test_cli_uses_registry_checked_catalog_and_daemon_gate_settings(self):
        teacher = Path(self.root) / "teacher"
        node = Path(self.root) / "node"
        checked_root(node, [[prepare.V - 1]])
        registry = node / "contributor" / "sources.json"
        self.teacher_shard(teacher, "shard", [], records=[
            self.named_text("shard", "held", " ".join(f"held{i}" for i in range(13))),
            self.named_text("shard", "train", "more eligible training data here", held=False, request="r1"),
        ])
        self.registry(teacher).replace(registry)
        (teacher / "teacher-pins").replace(registry.parent / "teacher-pins")
        catalog = node / "catalog.jsonl"
        export_catalog.export_checked(node, catalog)
        out = Path(self.root) / "cli"
        command = ["--add-teacher", str(teacher), "--registry", str(registry), "--catalog", str(catalog),
                   "--tokenizer", "fixture", "--out", str(out), "--heldout-fraction", "0.10",
                   "--heldout-tokens", "13", "--evaluate-seq-len", "4", "--evaluate-windows", "3",
                   "--heldout-min-tokens", "12"]
        with patch.object(prepare, "load_tokenizer", return_value=encode) as loader:
            with patch("builtins.print"):
                self.assertEqual(prepare.main(command), 0)
            loader.assert_called_once_with("fixture", verify_all=True)
        self.assertTrue((out / "train" / "shard.bin").exists())

    def test_prepare_cli_runs_in_isolated_mode(self):
        result = subprocess.run([sys.executable, "-I", str(Path(DATA) / "prepare.py"), "--help"],
                                check=True, capture_output=True)
        self.assertIn(b"--registry", result.stdout)

    def test_explicit_heldout_document_identity_excludes_a_different_text(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "identity"
        source_a, source_b = "held-source", "train-source"
        number = 0
        while not (prepare.split_value(source_a, f"doc-{number}") < 0.1
                   <= prepare.split_value(source_b, f"doc-{number}")):
            number += 1
        identity = f"doc-{number}"
        self.teacher_shard(teacher, source_a, [], records=[
            {"id": identity, "text": " ".join(f"held{i}" for i in range(13)), "model": "example-model-a",
             "request_ids": ["r0"]},
        ])
        self.teacher_shard(teacher, source_b, [], records=[
            {"id": identity, "text": "independent wording in an approved subsequent record",
             "model": "example-model-a", "request_ids": ["r0"]},
            self.named_text(source_b, "train", "other usable training records can enter the new shard",
                            held=False, request="r1"),
        ])
        report = self.add_teacher(teacher, encode, [self.catalog([])], out, existing_fetched=False)
        self.assertEqual(report["added"][source_b]["removed_near_heldout"], 1)
        self.assertEqual(report["added"][source_b]["documents"], 1)

    def test_publication_rechecks_policy_before_the_training_binary(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "withdraw"
        self.teacher_shard(teacher, "shard", [], decision="policy", records=[
            self.named_text("shard", "held", " ".join(f"held{i}" for i in range(13))),
            self.named_text("shard", "train", "some useful training data from the new approved shard",
                            held=False, request="r1"),
        ])
        policy = teacher / "source-policy.json"
        standing = json.dumps({"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]})
        policy.write_text(standing)
        catalog = [self.catalog([])]
        real_replace = Path.replace

        def withdraw(path, target):
            result = real_replace(path, target)
            if target == out / "train" / "shard.idx":
                policy.unlink()
            return result

        with patch.object(Path, "replace", withdraw):
            with self.assertRaisesRegex(ValueError, "policy"):
                self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        self.assertFalse((out / "train" / "shard.bin").exists())
        policy.write_text(standing)
        report = self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        self.assertEqual(set(report["added"]), {"shard"})

    def test_frozen_generation_reuse_requires_the_current_gate_to_fit(self):
        teacher = Path(self.root) / "teacher"
        out = Path(self.root) / "changed-gate"
        self.teacher_shard(teacher, "shard", [], records=[
            self.named_text("shard", "held", " ".join(f"held{i}" for i in range(13))),
            self.named_text("shard", "train", "independent training data with enough target pairs",
                            held=False, request="r1"),
        ])
        catalog = [self.catalog([])]
        self.add_teacher(teacher, encode, catalog, out, existing_fetched=False)
        before = (out / "heldout" / "manifest.json").read_bytes()
        with self.assertRaisesRegex(ValueError, "does not support this evaluation gate"):
            self.add_teacher(teacher, encode, catalog, out, existing_fetched=False, heldout_min_tokens=13)
        self.assertEqual((out / "heldout" / "manifest.json").read_bytes(), before)

    def test_real_tokenizer_backend_checks_all_artifact_pins(self):
        try:
            from tokenizers import Tokenizer, models, pre_tokenizers
        except ImportError:
            self.skipTest("tokenizers package is unavailable")
        backend = Tokenizer(models.WordLevel({"[UNK]": 0, "test": 1, "fixture": 2}, unk_token="[UNK]"))
        backend.pre_tokenizer = pre_tokenizers.Whitespace()
        directory = Path(self.root) / "tokenizer"
        directory.mkdir()
        artifacts = [("tokenizer.json", backend.to_str().encode()), ("tokenizer_config.json", b"{}"),
                     ("chat_template.jinja", b"{{ text }}")]
        pins = []
        for name, raw in artifacts:
            (directory / name).write_bytes(raw)
            pins.append((name, len(raw), hashlib.sha256(raw).hexdigest()))
        with patch("tokens.ARTIFACTS", pins):
            encode_backend = prepare.load_tokenizer(directory, verify_all=True)
            self.assertEqual(encode_backend("test fixture unknown"), [1, 2, 0])
            (directory / "chat_template.jinja").write_bytes(b"{{ altered }}")
            with self.assertRaisesRegex(ValueError, "chat_template.jinja"):
                prepare.load_tokenizer(directory, verify_all=True)

    @unittest.skipUnless(os.environ.get("NACRE_TEXT_TOKENIZER_DIR"), "needs NACRE_TEXT_TOKENIZER_DIR")
    def test_real_tokenizer(self):
        encode_real = prepare.tokenizer(os.environ["NACRE_TEXT_TOKENIZER_DIR"])
        manifest = prepare.prepare(self.fetched, encode_real, [self.catalog([{"id": "x", "text": "hello"}])],
                                   os.path.join(self.root, "real"), fraction=0.1, max_docs=60)
        self.assertGreater(manifest["heldout"]["tokens"], 0)


if __name__ == "__main__":
    unittest.main()
