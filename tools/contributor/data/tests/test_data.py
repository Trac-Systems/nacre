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
        record = fetch.fetch({"id": "s"}, pin, os.path.join(self.root, "out"), 1 << 20, allow_local=True)
        self.assertEqual(record["files"][0]["bytes"], len(data))
        bad = dict(pin, hash={"sha256": "0" * 64}, id="t")
        with self.assertRaises(fetch.FetchError):
            fetch.fetch({"id": "t"}, bad, os.path.join(self.root, "out"), 1 << 20, allow_local=True)
        self.assertEqual(os.listdir(os.path.join(self.root, "out", "t", "files")), [])
        with self.assertRaises(fetch.FetchError):
            fetch.fetch({"id": "u"}, dict(pin, id="u"), os.path.join(self.root, "out"), 10, allow_local=True)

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
        self.assertEqual(train["documents"] + len([n for n in held if n.startswith("Article")]), 400)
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

    def test_heldout_token_cap(self):
        manifest = prepare.prepare(self.fetched, encode, [self.catalog([])], os.path.join(self.root, "o"),
                                   fraction=0.5, heldout_tokens=500)
        self.assertLess(manifest["heldout"]["tokens"], 500 + 200)

    @unittest.skipUnless(os.environ.get("NACRE_TEXT_TOKENIZER_DIR"), "needs NACRE_TEXT_TOKENIZER_DIR")
    def test_real_tokenizer(self):
        encode_real = prepare.tokenizer(os.environ["NACRE_TEXT_TOKENIZER_DIR"])
        manifest = prepare.prepare(self.fetched, encode_real, [self.catalog([{"id": "x", "text": "hello"}])],
                                   os.path.join(self.root, "real"), fraction=0.1, max_docs=60)
        self.assertGreater(manifest["heldout"]["tokens"], 0)


if __name__ == "__main__":
    unittest.main()
