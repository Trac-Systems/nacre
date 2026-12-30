#!/usr/bin/env python3
"""Turn fetched sources into token shards and a held-out set disjoint from the exam.

  prepare.py --fetched DIR --tokenizer TOKENIZER_DIR --catalog CATALOG.jsonl [--catalog ...] --out OUT
             [--heldout-fraction 0.01] [--heldout-tokens 1000000] [--max-docs N] [--only ID ...]
  prepare.py --add-teacher TEACHER_DIR --tokenizer TOKENIZER_DIR --catalog CATALOG.jsonl [--catalog ...]
             --out OUT [--only ID ...]

Documents come from each fetched source by its format: Wikimedia XML dumps
(wikitext cleaned to plain text), OASST conversation trees, git trees (files
with the pinned extensions), JSON lines and plain text files, and parquet
(only where pyarrow is installed).

Each document goes to the held-out set when BLAKE2b(source, document) falls
below the fraction, until the held-out token cap is reached. A held-out
document is dropped when it matches the exam catalog by identity (the same
normalized text, the same token sequence, or the same document name or URL)
or shares any 13-token shingle with a catalog document. A training document
is dropped when it has the same normalized text as a held-out document or
shares a 13-token shingle with one, so the held-out set measures transfer,
not recall.

A fetched preparation rebuilds the held-out set, even with --only. Include
every training source already in OUT or use a fresh output directory.

The catalog files are JSON lines {"id", "tokens": [ids]} or {"id", "text"},
optionally with "doc" (a name or URL); text is tokenized here.

Output (token IDs as little-endian uint32; .idx holds each document's start
offset and the total as little-endian uint64):
  OUT/train/<source>.bin, .idx      per source
  OUT/heldout/heldout.bin, .idx     the held-out set
  OUT/heldout/manifest.json         documents, counts and the catalog check

--add-teacher adds teacher shards (<TEACHER_DIR>/<source>/data.jsonl with
its provenance.json, as `loop.py teacher` and `loop.py distill` write them)
next to an existing held-out set, which is read and never rebuilt: a record
that matches the exam catalog, has the normalized text of a held-out
document or shares a 13-token shingle with one is dropped. provenance.json
names one teacher model, as models.json accepts it, and its request IDs;
every record carries that model and request IDs among them, and the count
matches, or the shard is refused. A source that already has its training
shard keeps it, since a teacher source ID is never reused.
OUT/train/<source>.json records the counts and the teacher model with the
request IDs of the records kept, which the loop puts into the recipe.
Preparations that run at once publish each shard under one lock, so a
shard's index, binary and counts always come from the same run.
"""

import argparse
import array
import bz2
import gzip
import hashlib
import json
import os
import re
import sys
import unicodedata
import xml.etree.ElementTree as ElementTree

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt

SHINGLE = 13
MAX_FILE = 1 << 20
SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,95}$")
REQUEST_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
# A model ID as models.json accepts it (the loop's plan.MODEL_ID): 1..128
# ASCII letters, digits or / _ . -, never a steering word in any letter case.
MODEL_ID = re.compile(r"[A-Za-z0-9/_.-]{1,128}")
STEERING_WORDS = ("auto", "off")


# ---- documents ---------------------------------------------------------

def clean_wikitext(text):
    """A plain-text approximation of wikitext: templates, tables, references,
    files and markup removed, link labels kept."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"<ref[^>/]*/>", "", text)
    text = re.sub(r"<ref[^>]*>.*?</ref>", "", text, flags=re.S)
    for _ in range(8):
        text, count = re.subn(r"\{\{[^{}]*\}\}", "", text)
        if not count:
            break
    text = re.sub(r"\{\|.*?\|\}", "", text, flags=re.S)
    text = re.sub(r"\[\[(?:File|Image|Datei|Fichier|Category|Kategorie|Catégorie):[^\]]*\]\]", "", text, flags=re.I)
    text = re.sub(r"\[\[([^|\]]*\|)?([^\]]*)\]\]", r"\2", text)
    text = re.sub(r"\[https?://\S+ ([^\]]*)\]", r"\1", text)
    text = re.sub(r"\[https?://\S+\]", "", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"'{2,}", "", text)
    text = re.sub(r"^=+\s*(.*?)\s*=+\s*$", r"\1", text, flags=re.M)
    text = re.sub(r"^[*#:;]+\s*", "", text, flags=re.M)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def wikimedia(path):
    with bz2.open(path, "rb") as handle:
        title, namespace, redirect = None, None, False
        for event, element in ElementTree.iterparse(handle, events=("end",)):
            tag = element.tag.rsplit("}", 1)[-1]
            if tag == "title":
                title = element.text
            elif tag == "ns":
                namespace = element.text
            elif tag == "redirect":
                redirect = True
            elif tag == "text":
                body = element.text or ""
                if namespace == "0" and not redirect and title:
                    text = clean_wikitext(body)
                    if len(text) > 200:
                        yield title, text
            elif tag == "page":
                title, namespace, redirect = None, None, False
                element.clear()


def oasst_trees(path):
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            tree = json.loads(line)
            root = tree.get("prompt") or {}
            # The first-ranked path through the tree, as one conversation.
            turns, node = [], root
            while node:
                role = "User" if node.get("role") == "prompter" else "Assistant"
                turns.append("%s: %s" % (role, node.get("text", "")))
                replies = node.get("replies") or []
                replies = sorted(replies, key=lambda r: (r.get("rank") is None, r.get("rank") or 0))
                node = replies[0] if replies else None
            if len(turns) >= 2:
                yield tree.get("message_tree_id") or root.get("message_id"), "\n\n".join(turns)


def git_tree(directory, extensions):
    repo = os.path.join(directory, "repo")
    for folder, dirs, names in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(names):
            if not name.endswith(tuple(extensions)):
                continue
            path = os.path.join(folder, name)
            if os.path.islink(path) or os.path.getsize(path) > MAX_FILE:
                continue
            try:
                with open(path, encoding="utf-8") as handle:
                    text = handle.read()
            except (UnicodeDecodeError, OSError):
                continue
            relative = os.path.relpath(path, repo)
            yield relative, "// %s\n%s" % (relative, text)


def json_lines(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as handle:
        for number, line in enumerate(handle):
            try:
                record = json.loads(line)
            except ValueError:
                continue
            text = record.get("text") if isinstance(record, dict) else None
            if isinstance(text, str) and text.strip():
                yield str(record.get("id", "%s:%d" % (os.path.basename(path), number))), text


def json_records(path):
    """A .json file: an array of records, or an object whose "data" is one."""
    with open(path, encoding="utf-8") as handle:
        try:
            value = json.load(handle)
        except ValueError:
            return
    if isinstance(value, dict):
        value = value.get("data")
    if not isinstance(value, list):
        return
    for number, record in enumerate(value):
        text = record.get("text") if isinstance(record, dict) else None
        if isinstance(text, str) and text.strip():
            yield str(record.get("id", "%s:%d" % (os.path.basename(path), number))), text


def plain_text(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        yield os.path.basename(path), handle.read()


def parquet(path):
    try:
        import pyarrow.parquet as pq
    except ImportError:
        raise SystemExit("%s is parquet: reading it needs pyarrow" % path)
    table = pq.ParquetFile(path)
    for batch in table.iter_batches(columns=None, batch_size=256):
        rows = batch.to_pylist()
        for number, row in enumerate(rows):
            text = row.get("text")
            if isinstance(text, str) and text.strip():
                yield str(row.get("id", number)), text


def documents(directory):
    with open(os.path.join(directory, "fetched.json")) as handle:
        record = json.load(handle)
    form = record["format"]
    if form == "git-tree":
        yield from git_tree(directory, record.get("extensions") or [".txt"])
        return
    for item in record.get("files", []):
        path = os.path.join(directory, "files", item["path"])
        if form == "wikimedia-xml-bz2":
            yield from wikimedia(path)
        elif form == "oasst-trees-jsonl-gz":
            yield from oasst_trees(path)
        elif form == "parquet-text" or path.endswith(".parquet"):
            yield from parquet(path)
        elif path.endswith((".jsonl", ".jsonl.gz")):
            yield from json_lines(path)
        elif path.endswith(".json"):
            yield from json_records(path)
        elif path.endswith((".txt", ".txt.gz", ".md")):
            yield from plain_text(path)


# ---- identity and shingles ---------------------------------------------

def normalized(text):
    text = unicodedata.normalize("NFKC", text).casefold()
    return re.sub(r"\s+", " ", text).strip()


def text_key(text):
    return hashlib.blake2b(normalized(text).encode(), digest_size=16).hexdigest()


def token_key(tokens):
    return hashlib.blake2b(array.array("I", tokens).tobytes(), digest_size=16).hexdigest()


def shingles(tokens):
    out = set()
    for start in range(0, max(0, len(tokens) - SHINGLE + 1)):
        window = array.array("I", tokens[start:start + SHINGLE]).tobytes()
        out.add(int.from_bytes(hashlib.blake2b(window, digest_size=8).digest(), "little"))
    return out


def has_shingle(tokens, table):
    for start in range(0, max(0, len(tokens) - SHINGLE + 1)):
        window = array.array("I", tokens[start:start + SHINGLE]).tobytes()
        if int.from_bytes(hashlib.blake2b(window, digest_size=8).digest(), "little") in table:
            return True
    return False


def split_value(source, doc):
    digest = hashlib.blake2b(("%s\0%s" % (source, doc)).encode(), digest_size=8).digest()
    return int.from_bytes(digest, "little") / 2 ** 64


class Catalog:
    def __init__(self, paths, encode):
        self.texts, self.names, self.shingles, self.documents = set(), set(), set(), 0
        # The exact token sequence of every entry: an entry shorter than a
        # shingle, such as a token-only one, still matches its copy.
        self.sequences = set()
        for path in paths:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    record = json.loads(line)
                    tokens = record.get("tokens")
                    if tokens is None and isinstance(record.get("text"), str):
                        tokens = encode(record["text"])
                        self.texts.add(text_key(record["text"]))
                    if isinstance(record.get("doc"), str):
                        self.names.add(normalized(record["doc"]))
                    tokens = list(tokens or [])
                    if tokens:
                        self.sequences.add(token_key(tokens))
                    self.shingles |= shingles(tokens)
                    self.documents += 1

    def collides(self, name, text, tokens):
        if text_key(text) in self.texts:
            return "identity: same text"
        if tokens and token_key(tokens) in self.sequences:
            return "identity: same tokens"
        if normalized(str(name)) in self.names:
            return "identity: same document"
        if has_shingle(tokens, self.shingles):
            return "13-token shingle"
        return None


# ---- output ------------------------------------------------------------

class Shard:
    def __init__(self, path):
        self.bin = open(path + ".bin", "wb")
        self.idx = open(path + ".idx", "wb")
        self.offset = 0
        self.docs = 0

    def add(self, tokens):
        self.idx.write(self.offset.to_bytes(8, "little"))
        self.bin.write(array.array("I", tokens).tobytes() if sys.byteorder == "little"
                       else _swap(array.array("I", tokens)).tobytes())
        self.offset += len(tokens)
        self.docs += 1

    def close(self):
        self.idx.write(self.offset.to_bytes(8, "little"))
        self.bin.close()
        self.idx.close()


def _swap(values):
    values.byteswap()
    return values


def tokenizer(directory):
    from tokenizers import Tokenizer
    model = Tokenizer.from_file(os.path.join(directory, "tokenizer.json"))
    return lambda text: model.encode(text, add_special_tokens=False).ids


def prepare(fetched, encode, catalogs, out, fraction=0.01, heldout_tokens=1_000_000, max_docs=None, only=None):
    sources = sorted(name for name in os.listdir(fetched)
                     if os.path.exists(os.path.join(fetched, name, "fetched.json")) and (not only or name in only))
    train = os.path.join(out, "train")
    os.makedirs(train, exist_ok=True)
    with PublishLock(train):
        # The daemon can use any approved .bin, even one absent from the new manifest.
        rebuilding = {source + ".bin" for source in sources}
        for name in sorted(os.listdir(train)):
            if name.endswith(".bin") and name not in rebuilding:
                raise SystemExit("rebuilding the held-out set would leave %s unchecked; "
                                 "include all training sources or use a fresh --out directory" % name)
        return _prepare(fetched, sources, encode, catalogs, out, fraction, heldout_tokens, max_docs)


def _prepare(fetched, sources, encode, catalogs, out, fraction, heldout_tokens, max_docs):
    catalog = Catalog(catalogs, encode)
    os.makedirs(os.path.join(out, "heldout"), exist_ok=True)
    held = Shard(os.path.join(out, "heldout", "heldout"))
    held_keys, held_shingles, held_docs, dropped = set(), set(), [], []
    held_count = 0
    # Pass 1: the held-out set.
    for source in sources:
        for number, (name, text) in enumerate(documents(os.path.join(fetched, source))):
            if max_docs is not None and number >= max_docs:
                break
            if held_count >= heldout_tokens or split_value(source, name) >= fraction:
                continue
            tokens = encode(text)
            if len(tokens) < SHINGLE:
                continue
            reason = catalog.collides(name, text, tokens)
            if reason:
                dropped.append({"source": source, "doc": str(name)[:200], "reason": reason})
                continue
            held.add(tokens)
            held_count += len(tokens)
            held_keys.add(text_key(text))
            held_shingles |= shingles(tokens)
            held_docs.append({"source": source, "doc": str(name)[:200], "tokens": len(tokens)})
    held.close()
    # Pass 2: training shards without the held-out documents or their near copies.
    counts, rejected = {}, []
    for source in sources:
        shard = Shard(os.path.join(out, "train", source))
        removed = exam = 0
        held_names = {d["doc"] for d in held_docs if d["source"] == source}
        for number, (name, text) in enumerate(documents(os.path.join(fetched, source))):
            if max_docs is not None and number >= max_docs:
                break
            if str(name)[:200] in held_names:
                continue
            tokens = encode(text)
            if text_key(text) in held_keys or has_shingle(tokens, held_shingles):
                removed += 1
                continue
            # Exam items stay out of training too, held out or not.
            if catalog.collides(name, text, tokens):
                exam += 1
                continue
            shard.add(tokens)
        shard.close()
        if not shard.docs:
            # No usable record: no shard, so the source cannot be trained on.
            for suffix in (".bin", ".idx"):
                os.remove(os.path.join(out, "train", source + suffix))
            rejected.append({"source": source, "reason": "no usable training records"})
            continue
        counts[source] = {"documents": shard.docs, "tokens": shard.offset, "removed_near_heldout": removed,
                          "removed_exam": exam}
    manifest = {
        "version": 1, "shingle": SHINGLE, "fraction": fraction,
        "heldout": {"documents": len(held_docs), "tokens": held_count, "items": held_docs,
                    # Normalized-text keys, so later teacher records are checked by identity too.
                    "keys": sorted(held_keys)},
        "catalog": {"files": [os.path.basename(p) for p in catalogs], "documents": catalog.documents,
                    "dropped": dropped},
        "train": counts,
        "rejected": rejected,
    }
    with open(os.path.join(out, "heldout", "manifest.json"), "w") as handle:
        json.dump(manifest, handle, indent=1, sort_keys=True)
    return manifest


# ---- teacher shards next to an existing held-out set ------------------

def read_shard(prefix):
    """The documents of a token shard written by Shard, as token lists."""
    with open(prefix + ".idx", "rb") as handle:
        offsets = array.array("Q")
        offsets.frombytes(handle.read())
    with open(prefix + ".bin", "rb") as handle:
        tokens = array.array("I")
        tokens.frombytes(handle.read())
    if sys.byteorder != "little":
        offsets.byteswap()
        tokens.byteswap()
    if not offsets or offsets[-1] != len(tokens) or any(a > b for a, b in zip(offsets, offsets[1:])):
        raise SystemExit("%s.idx does not describe %s.bin" % (prefix, prefix))
    for begin, end in zip(offsets, offsets[1:]):
        yield tokens[begin:end].tolist()


def model_ok(value):
    return isinstance(value, str) and MODEL_ID.fullmatch(value) is not None and value.lower() not in STEERING_WORDS


def teacher_provenance(directory):
    """The shard's manifest when it names exactly one teacher model, as
    models.json accepts it, and its request IDs: (model, request IDs,
    records or None). None otherwise."""
    try:
        with open(os.path.join(directory, "provenance.json")) as handle:
            value = json.load(handle)
    except (OSError, ValueError):
        return None
    records = value.get("teacher") if isinstance(value, dict) else None
    if not isinstance(records, list) or len(records) != 1 or not isinstance(records[0], dict):
        return None
    ids = records[0].get("request_ids")
    if (not model_ok(records[0].get("model")) or not isinstance(ids, list) or not ids
            or not all(isinstance(i, str) and REQUEST_ID.fullmatch(i) for i in ids)):
        return None
    count = value.get("records")
    return records[0]["model"], ids, count if type(count) is int else None


def teacher_records(path, model, ids, count):
    """The (name, text, request IDs) of a teacher shard's records, or None
    when a record lacks the manifest's model or request IDs, or the count differs."""
    allowed, out = set(ids), []
    try:
        with open(path, encoding="utf-8") as handle:
            for number, line in enumerate(handle):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    return None
                if not isinstance(record, dict):
                    return None
                text, request_ids = record.get("text"), record.get("request_ids")
                if (not isinstance(text, str) or not text.strip() or record.get("model") != model
                        or not isinstance(request_ids, list) or not request_ids
                        or not all(isinstance(i, str) and i in allowed for i in request_ids)):
                    return None
                out.append((str(record.get("id", "%s:%d" % (os.path.basename(path), number))), text, request_ids))
    except (OSError, UnicodeDecodeError):
        return None
    if count is not None and count != len(out):
        return None
    return out


class PublishLock:
    """Keep the held-out set fixed while checking and publishing training shards."""

    def __init__(self, directory):
        self.path = os.path.join(directory, ".add-teacher.lock")

    def __enter__(self):
        self.handle = open(self.path, "a+b")
        if fcntl is not None:
            fcntl.flock(self.handle, fcntl.LOCK_EX)
        else:
            while True:
                self.handle.seek(0)
                try:
                    msvcrt.locking(self.handle.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    continue
        return self

    def __exit__(self, *exc):
        try:
            if fcntl is not None:
                fcntl.flock(self.handle, fcntl.LOCK_UN)
            else:
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
        finally:
            self.handle.close()
        return False


def heldout_keys(out):
    """The normalized-text keys of the held-out documents, from its manifest."""
    try:
        with open(os.path.join(out, "heldout", "manifest.json")) as handle:
            keys = json.load(handle).get("heldout", {}).get("keys")
    except (OSError, ValueError, AttributeError):
        return set()
    return {k for k in keys if isinstance(k, str)} if isinstance(keys, list) else set()


def add_teacher(teacher, encode, catalogs, out, only=None):
    train = os.path.join(out, "train")
    os.makedirs(train, exist_ok=True)
    with PublishLock(train):
        return _add_teacher(teacher, encode, catalogs, out, only)


def _add_teacher(teacher, encode, catalogs, out, only):
    prefix = os.path.join(out, "heldout", "heldout")
    if not (os.path.isfile(prefix + ".bin") and os.path.isfile(prefix + ".idx")):
        raise SystemExit("%s has no held-out set: prepare the fetched sources first" % out)
    catalog = Catalog(catalogs, encode)
    held_shingles = set()
    for tokens in read_shard(prefix):
        held_shingles |= shingles(tokens)
    held_keys = heldout_keys(out)
    report = {"added": {}, "kept": [], "rejected": []}
    for name in sorted(os.listdir(teacher)):
        directory = os.path.join(teacher, name)
        if (only and name not in only) or not os.path.isfile(os.path.join(directory, "data.jsonl")):
            continue
        if not SOURCE_ID.fullmatch(name):
            report["rejected"].append({"source": name, "reason": "not a source ID"})
            continue
        provenance = teacher_provenance(directory)
        if provenance is None:
            report["rejected"].append({"source": name, "reason": "provenance.json names no single teacher model "
                                                                 "with request IDs"})
            continue
        model, ids, count = provenance
        records = teacher_records(os.path.join(directory, "data.jsonl"), model, ids, count)
        if records is None:
            report["rejected"].append({"source": name, "reason": "the records do not match provenance.json: each "
                                                                 "needs its model and request IDs, and the count "
                                                                 "must agree"})
            continue
        target = os.path.join(out, "train", name)
        if os.path.exists(target + ".bin"):
            report["kept"].append(name)
            continue
        partial = target + ".partial-%d-%s" % (os.getpid(), os.urandom(4).hex())
        shard = Shard(partial)
        removed = exam = 0
        kept_ids = []
        for doc, text, request_ids in records:
            tokens = encode(text)
            if text_key(text) in held_keys or has_shingle(tokens, held_shingles):
                removed += 1
                continue
            if catalog.collides(doc, text, tokens):
                exam += 1
                continue
            shard.add(tokens)
            kept_ids.extend(request_ids)
        shard.close()
        if not shard.docs:
            for suffix in (".bin", ".idx"):
                os.remove(partial + suffix)
            report["rejected"].append({"source": name, "reason": "no usable training records"})
            continue
        counts = {"documents": shard.docs, "tokens": shard.offset, "removed_near_heldout": removed,
                  "removed_exam": exam}
        with open(partial + ".json", "w") as handle:
            json.dump(dict(counts, version=1, kind="teacher",
                           teacher=[{"model": model, "request_ids": list(dict.fromkeys(kept_ids))}]),
                      handle, indent=1, sort_keys=True)
        # The counts and the index first: a training shard is used once its .bin exists.
        os.replace(partial + ".json", target + ".json")
        os.replace(partial + ".idx", target + ".idx")
        os.replace(partial + ".bin", target + ".bin")
        report["added"][name] = counts
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fetched")
    parser.add_argument("--add-teacher", metavar="TEACHER_DIR")
    parser.add_argument("--tokenizer", required=True)
    parser.add_argument("--catalog", action="append", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--heldout-fraction", type=float, default=0.01)
    parser.add_argument("--heldout-tokens", type=int, default=1_000_000)
    parser.add_argument("--max-docs", type=int)
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args(argv)
    if (args.fetched is None) == (args.add_teacher is None):
        parser.error("give --fetched or --add-teacher")
    if args.add_teacher is not None:
        report = add_teacher(args.add_teacher, tokenizer(args.tokenizer), args.catalog, args.out, args.only)
        print(json.dumps(report, sort_keys=True))
        return 1 if report["rejected"] else 0
    manifest = prepare(args.fetched, tokenizer(args.tokenizer), args.catalog, args.out, args.heldout_fraction,
                       args.heldout_tokens, args.max_docs, args.only)
    print(json.dumps({"heldout": {k: v for k, v in manifest["heldout"].items() if k not in ("items", "keys")},
                      "dropped": len(manifest["catalog"]["dropped"]), "train": manifest["train"],
                      "rejected": manifest["rejected"]}))
    return 1 if manifest["rejected"] else 0


if __name__ == "__main__":
    sys.exit(main())
