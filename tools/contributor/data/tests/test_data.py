"""The starter set, fetch verification and the held-out split (local fixtures only).

Run: python3 -I -m unittest discover -s tools/contributor/data/tests -t tools/contributor/data
"""

import bz2
import functools
import gzip
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.dirname(HERE)
sys.path.insert(0, DATA)
sys.path.insert(0, os.path.join(os.path.dirname(DATA), "loop"))

import fetch  # noqa: E402
import prepare  # noqa: E402
from contributor_loop import sources  # noqa: E402

WORDS = re.compile(r"\w+")


def encode(text):
    return [int.from_bytes(hashlib.blake2b(w.encode(), digest_size=3).digest(), "little")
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


class Files(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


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


class FetchTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="fetch-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.served = os.path.join(self.root, "served")
        os.makedirs(self.served)
        handler = functools.partial(Files, directory=self.served)
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.base = "http://127.0.0.1:%d" % self.httpd.server_address[1]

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
        pin = {"id": "s", "kind": "file", "url": url, "format": "wikimedia-xml-bz2",
               "hash": {"sha1": hashlib.sha1(data).hexdigest()}}
        record = fetch.fetch({"id": "s", "url": url}, pin, os.path.join(self.root, "out"), 1 << 20,
                             allow_local=True)
        self.assertEqual(record["files"][0]["bytes"], len(data))
        bad = dict(pin, hash={"sha256": "0" * 64}, id="t")
        with self.assertRaises(fetch.FetchError):
            fetch.fetch({"id": "t", "url": url}, bad, os.path.join(self.root, "out"), 1 << 20, allow_local=True)
        self.assertEqual(os.listdir(os.path.join(self.root, "out", "t", "files")), [])
        with self.assertRaises(fetch.FetchError):
            fetch.fetch({"id": "u", "url": url}, dict(pin, id="u"), os.path.join(self.root, "out"), 10,
                        allow_local=True)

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
        pin = {"kind": "git", "repository": "file://" + repo, "hash": {"git": commit}, "extensions": [".lean"]}
        out = os.path.join(self.root, "out")
        record = fetch.fetch({"id": "lean"}, pin, out, 1 << 20, allow_local=True)
        self.assertEqual(record["git"], commit)
        docs = list(prepare.documents(os.path.join(out, "lean")))
        self.assertEqual(docs[0][0], "a.lean")

    def test_proposed_dataset_files_are_checked_against_the_tree(self):
        revision = "a" * 40
        good = b'{"text": "hello world"}\n'
        blob = hashlib.sha1(b"blob %d\0" % len(good) + good).hexdigest()
        big = b'{"text": "x"}\n' * 10
        tree = [{"type": "file", "path": "data/a.jsonl", "size": len(good), "oid": blob},
                {"type": "file", "path": "data/b.jsonl", "size": len(big),
                 "lfs": {"oid": hashlib.sha256(big).hexdigest(), "size": len(big)}},
                {"type": "file", "path": "../escape.jsonl", "size": 1, "oid": "0" * 40},
                {"type": "file", "path": "script.py", "size": 1, "oid": "0" * 40}]
        self.serve("datasets/org/set/resolve/%s/data/a.jsonl" % revision, good)
        self.serve("datasets/org/set/resolve/%s/data/b.jsonl" % revision, big)
        entry = {"id": "hf-org-set", "origin": "proposed-by-agent", "revision": revision,
                 "url": "https://huggingface.co/datasets/org/set/tree/%s" % revision}
        out = os.path.join(self.root, "out")
        original = fetch.hf_tree
        fetch.hf_tree = lambda name, rev, base, open_url: tree if (name, rev) == ("org/set", revision) else []
        self.addCleanup(setattr, fetch, "hf_tree", original)
        record = fetch.fetch(entry, None, out, 1 << 20, allow_local=True, base=self.base)
        self.assertEqual([f["path"] for f in record["files"]], ["data/a.jsonl", "data/b.jsonl"])
        texts = [t for _, t in prepare.documents(os.path.join(out, "hf-org-set"))]
        self.assertEqual(texts[0], "hello world")

    def test_a_changed_manifest_pin_needs_a_new_decision(self):
        data = b"payload" * 10
        url = self.serve("go.bz2", data)
        pin = {"id": "code-go", "kind": "file", "url": url, "revision": "B", "license": "bsd-3-clause",
               "format": "wikimedia-xml-bz2", "hash": {"sha1": hashlib.sha1(data).hexdigest()}}
        approved = {"id": "code-go", "url": url, "revision": "A", "license": "bsd-3-clause"}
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
        entry = {"id": "hf-org-arr", "origin": "proposed-by-agent", "revision": revision,
                 "url": "https://huggingface.co/datasets/org/arr/tree/%s" % revision}
        original = fetch.hf_tree
        fetch.hf_tree = lambda name, rev, base, open_url: tree
        self.addCleanup(setattr, fetch, "hf_tree", original)
        out = os.path.join(self.root, "out")
        record = fetch.fetch(entry, None, out, 1 << 20, allow_local=True, base=self.base)
        self.assertEqual([f["path"] for f in record["files"]], ["data.json"])
        self.assertEqual([t for _, t in prepare.documents(os.path.join(out, "hf-org-arr"))],
                         ["first record", "second record"])

    def test_only_human_approved_entries_are_fetched(self):
        registry = {"sources": [{"id": "a", "status": "approved", "decided_by": "human"},
                                {"id": "b", "status": "approved", "decided_by": None},
                                {"id": "c", "status": "pending", "decided_by": None}]}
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

    def teacher_shard(self, teacher, name, texts, provenance=True, model="example-model-a", records=None):
        directory = os.path.join(teacher, name)
        os.makedirs(directory)
        records = records if records is not None else [
            {"text": text, "model": model, "request_ids": ["req-%d" % number]} for number, text in enumerate(texts)]
        with open(os.path.join(directory, "data.jsonl"), "w") as handle:
            for record in records:
                handle.write(json.dumps(record) + "\n")
        if provenance is True:
            provenance = {"teacher": [{"model": model, "request_ids": [
                i for record in records for i in record.get("request_ids", [])]}], "records": len(records)}
        if provenance:
            with open(os.path.join(directory, "provenance.json"), "w") as handle:
                json.dump(provenance, handle)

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
        with self.assertRaisesRegex(SystemExit, "fresh"):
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
        result = prepare.add_teacher(teacher, encode, [self.catalog([])], out)
        self.assertIn("teacher-extra", result["added"])
        with self.assertRaisesRegex(SystemExit, "fresh"):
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
        report = prepare.add_teacher(teacher, lambda text: list(text.encode()), [self.catalog([])], out)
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
        report = prepare.add_teacher(teacher, byte, [catalog], out)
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
        report = prepare.add_teacher(teacher, encode, [self.catalog([])], out)
        self.assertEqual(report["added"], {})
        self.assertEqual({r["source"] for r in report["rejected"]},
                         {"teacher-other-ids", "teacher-other-model", "teacher-unattributed", "teacher-count"})
        self.assertTrue(all("records" in r["reason"] for r in report["rejected"]), report)
        self.assertEqual([n for n in os.listdir(os.path.join(out, "train")) if n.startswith("teacher-")], [])

    def test_a_teacher_model_the_daemon_refuses_is_refused_here(self):
        out, _ = self.prepared()
        teacher = os.path.join(self.root, "teacher")
        text = "A teacher answer about " + " ".join("n%d" % j for j in range(30))
        for name, model in (("teacher-auto", "auto"), ("teacher-off", "OFF"), ("teacher-space", "a model"),
                            ("teacher-long", "m" * 129)):
            self.teacher_shard(teacher, name, [text], model=model)
        report = prepare.add_teacher(teacher, encode, [self.catalog([])], out)
        self.assertEqual(report["added"], {})
        self.assertEqual(len(report["rejected"]), 4)
        self.assertTrue(all("names no single teacher model" in r["reason"] for r in report["rejected"]), report)

    def test_concurrent_preparations_publish_one_consistent_shard(self):
        out, _ = self.prepared()
        teacher = os.path.join(self.root, "teacher")
        first = "One teacher answer " + " ".join("x%d" % j for j in range(17))
        second = "Another teacher answer " + " ".join("y%d" % j for j in range(17))
        self.assertEqual((len(encode(first)), len(encode(second))), (20, 20))
        self.teacher_shard(teacher, "teacher-race", [first, second])
        narrow = self.catalog([{"id": "exam", "text": second}])
        real_replace = os.replace
        other = {}

        def replace(source, target):
            # The first publication's index lands; the second preparation runs before its binary does.
            if target.endswith("teacher-race.idx") and "thread" not in other:
                other["thread"] = threading.Thread(target=lambda: other.update(
                    report=prepare.add_teacher(teacher, encode, [narrow], out)))
                other["thread"].start()
                other["thread"].join(1.0)
            real_replace(source, target)
        prepare.os.replace = replace
        try:
            report = prepare.add_teacher(teacher, encode, [self.catalog([])], out)
        finally:
            prepare.os.replace = real_replace
        other["thread"].join()
        shard = os.path.join(out, "train", "teacher-race")
        documents = list(prepare.read_shard(shard))
        with open(shard + ".json") as handle:
            counts = json.load(handle)
        self.assertEqual(counts["tokens"], sum(len(d) for d in documents))
        self.assertEqual(counts["documents"], len(documents))
        self.assertEqual((report["added"].keys() | other["report"]["added"].keys()), {"teacher-race"})
        self.assertEqual(len(report["kept"] + other["report"]["kept"]), 1)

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
        report = prepare.add_teacher(teacher, encode, [self.catalog([{"id": "x", "text": exam}])], out)
        self.assertEqual(report["added"], {"teacher-notes-1": {"documents": 3, "tokens": sum(
            len(encode(t)) for t in fresh), "removed_near_heldout": 1, "removed_exam": 1}})
        # The teacher model and the request IDs of the kept records stay beside the tokens.
        with open(os.path.join(out, "train", "teacher-notes-1.json")) as handle:
            kept = json.load(handle)
        self.assertEqual((kept["kind"], kept["teacher"]),
                         ("teacher", [{"model": "example-model-a", "request_ids": ["req-0", "req-1", "req-2"]}]))
        self.assertEqual({r["source"]: r["reason"] for r in report["rejected"]},
                         {"teacher-copied": "no usable training records",
                          "teacher-unsigned": "provenance.json names no single teacher model with request IDs"})
        with open(heldout, "rb") as handle:
            self.assertEqual(handle.read(), before)
        shard = os.path.join(out, "train", "teacher-notes-1")
        self.assertEqual([d for d in prepare.read_shard(shard)], [encode(t) for t in fresh])
        self.assertFalse(os.path.exists(os.path.join(out, "train", "teacher-copied.bin")))
        self.assertEqual([n for n in os.listdir(os.path.join(out, "train")) if "partial" in n], [])
        # A second run keeps the shard it made and adds nothing else.
        again = prepare.add_teacher(teacher, encode, [self.catalog([])], out, only=["teacher-notes-1"])
        self.assertEqual((again["added"], again["kept"]), ({}, ["teacher-notes-1"]))
        with self.assertRaises(SystemExit):
            prepare.add_teacher(teacher, encode, [self.catalog([])], os.path.join(self.root, "empty"))

    @unittest.skipUnless(os.environ.get("NACRE_TEXT_TOKENIZER_DIR"), "needs NACRE_TEXT_TOKENIZER_DIR")
    def test_real_tokenizer(self):
        encode_real = prepare.tokenizer(os.environ["NACRE_TEXT_TOKENIZER_DIR"])
        manifest = prepare.prepare(self.fetched, encode_real, [self.catalog([{"id": "x", "text": "hello"}])],
                                   os.path.join(self.root, "real"), fraction=0.1, max_docs=60)
        self.assertGreater(manifest["heldout"]["tokens"], 0)


if __name__ == "__main__":
    unittest.main()
