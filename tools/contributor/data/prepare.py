#!/usr/bin/env python3
"""Prepare fetched or approved teacher records as little-endian token shards.

  prepare.py --fetched DIR --registry FILE --tokenizer DIR --catalog FILE --out DIR
  prepare.py --add-teacher DIR --registry FILE --tokenizer DIR --catalog FILE --out DIR

Filenames are train/<source>.{bin,idx} and heldout/heldout.{bin,idx}.
The index stores u64 token offsets from zero through the terminal count.
Teacher-only preparation accumulates approved inputs until a full gate
and a usable training source are available. It then freezes the benchmark.
Use --existing-fetched to add approved teacher shards to a fetched benchmark.
"""

from __future__ import annotations

import argparse
import array
import bz2
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import uuid
import xml.etree.ElementTree as ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parent))

from export_catalog import (
    Inventory, TOKENIZER_ID, V, checked_directory, is_hash, json_line, normalized, open_regular,
    read_regular, sync_directory, text_key,
)
from teacher_sources import Registry, SOURCE_ID, parse_json, read_source
from fetch import check_actual_policy, recheck_evidence, verified_fetched
from fetch_pins import positive
from fetched_v2 import Budget, FetchedError, file_documents

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "trainer"))
from tokens import load_tokenizer

SHINGLE = 13
MAX_FILE = 1 << 20
FRACTION = 0.01
FETCHED_TRANSFORM = 1
BOOTSTRAP_FRACTION = "0.1"
HEX_KEY = re.compile(r"[0-9a-f]{32}")
HELDOUT_STAGE_FILES = {"heldout.bin", "heldout.idx", "manifest.json"}
TRAIN_STAGE_FILES = {"shard.bin", "shard.idx", "shard.json", "publish.next", "publish.json"}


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
    start = 0
    for batch in table.iter_batches(columns=None, batch_size=256):
        rows = batch.to_pylist()
        for number, row in enumerate(rows):
            text = row.get("text")
            if isinstance(text, str) and text.strip():
                yield str(row.get("id", f"{os.path.basename(path)}:{start + number}")), text
        start += len(rows)


def documents(directory, record=None):
    if record is None:
        with open(os.path.join(directory, "fetched.json")) as handle:
            record = json.load(handle)
    form = record["format"]
    if form == "git-tree":
        if record.get("version") == 1:
            for item in record["files"]:
                if item["bytes"] > MAX_FILE:
                    continue
                path = item["path"]
                try:
                    with open_regular(Path(directory) / "repo" / path) as handle:
                        text = handle.read().decode("utf-8")
                except UnicodeDecodeError:
                    continue
                yield path, "// %s\n%s" % (path, text)
        else:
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

def shingle_bytes(tokens):
    wire = token_bytes(tokens)
    width = SHINGLE * 4
    for start in range(0, len(wire) - width + 1, 4):
        yield wire[start:start + width]


def shingles(tokens):
    return set(shingle_bytes(tokens))


def has_shingle(tokens, table):
    return any(window in table for window in shingle_bytes(tokens))


def split_hash(source, doc):
    digest = hashlib.blake2b(("%s\0%s" % (source, doc)).encode(), digest_size=8).digest()
    return int.from_bytes(digest, "little")


def split_value(source, doc):
    return split_hash(source, doc) / 2 ** 64


class Catalog:
    def __init__(self, paths, encode, inventory=None, require_data=False):
        self.texts, self.names, self.shingles, self.documents = set(), set(), set(), 0
        self.sequences = set()
        self.inventory = inventory
        digest = hashlib.sha256() if inventory is not None else None
        self.paths = tuple(paths)
        for path in self.paths:
            path = Path(path)
            before = self.documents
            if inventory is not None:
                for record in inventory.checked_rows(path, digest):
                    self.add(record, encode, path)
            else:
                with path.open(encoding="utf-8") as handle:
                    for line in handle:
                        self.add(json.loads(line), encode, path)
            if require_data and before == self.documents:
                raise ValueError(f"{path.name} has no catalog records")
        if require_data and not self.documents:
            raise ValueError("the catalog is empty")
        self.identity = digest.hexdigest() if self.documents and digest is not None else None

    def add(self, record, encode, path):
        if not isinstance(record, dict) or "catalog" in record:
            raise ValueError(f"{path.name} requires verification against the checked catalog binding")
        tokens = record.get("tokens")
        if isinstance(record.get("text"), str):
            self.texts.add(text_key(record["text"]))
            if tokens is None:
                tokens = encode(record["text"])
        if not isinstance(tokens, list) or not tokens or any(type(t) is not int or not 0 <= t < V for t in tokens):
            raise ValueError(f"{path.name} has an invalid catalog token sequence")
        for field in ("id", "doc"):
            if isinstance(record.get(field), str):
                self.names.add(text_key(record[field]))
        if self.inventory is not None:
            if "text_key" in record:
                self.texts.add(record["text_key"])
            self.names.update(record.get("name_keys", []))
        self.sequences.add(token_bytes(tokens))
        self.shingles.update(shingles(tokens))
        self.documents += 1

    def collides_key(self, name, key, tokens):
        if key in self.texts:
            return "identity: same text"
        if token_bytes(tokens) in self.sequences:
            return "identity: same tokens"
        if name is not None and text_key(name) in self.names:
            return "identity: same document"
        if has_shingle(tokens, self.shingles):
            return "13-token shingle"
        return None

    def collides(self, name, text, tokens):
        return self.collides_key(str(name), text_key(text), tokens)


# ---- output ------------------------------------------------------------

class Shard:
    def __init__(self, path, private=False):
        if private:
            self.bin = private_output(Path(path + ".bin"))
            self.idx = private_output(Path(path + ".idx"))
        else:
            self.bin = open(path + ".bin", "wb")
            self.idx = open(path + ".idx", "wb")
        self.offset = 0
        self.docs = 0

    def add(self, tokens):
        self.idx.write(self.offset.to_bytes(8, "little"))
        self.bin.write(token_bytes(tokens))
        self.offset += len(tokens)
        self.docs += 1

    def close(self, durable=False):
        self.idx.write(self.offset.to_bytes(8, "little"))
        for file in (self.bin, self.idx):
            if durable:
                file.flush()
                os.fsync(file.fileno())
            file.close()


def token_bytes(tokens):
    values = array.array("I", tokens)
    if sys.byteorder != "little":
        values.byteswap()
    return values.tobytes()


def tokenizer(directory):
    return load_tokenizer(directory)


def prepare(fetched, encode, catalogs, out, fraction=FRACTION, heldout_tokens=1_000_000, max_docs=None, only=None,
            *, registry=None, evaluate_seq_len=256, evaluate_windows=512, heldout_min_tokens=100_000,
            fetch_limits=None):
    catalog = catalogs if isinstance(catalogs, Catalog) else Catalog(catalogs, encode)
    root = Path(out)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with PublishLock(checked_directory(root)):
        if registry is not None:
            return prepare_verified_fetched(
                checked_directory(Path(fetched)), encode, catalog, root, registry,
                fraction, heldout_tokens, max_docs, only, evaluate_seq_len, evaluate_windows, heldout_min_tokens,
                fetch_limits)
        if fetch_limits is not None:
            raise ValueError("fetch limits require an approved registry")
        manifest = root / "heldout" / "manifest.json"
        if exists(manifest):
            previous = read_json(manifest)
            if not isinstance(previous, dict) or (previous.get("origin", previous.get("built_from", "fetched")) == "teacher"
                                                    or "generation" in previous):
                raise ValueError("legacy preparation cannot replace a verified benchmark")
        for path in (root / "train").glob("*.json"):
            sidecar = read_json(path)
            if not isinstance(sidecar, dict) or sidecar.get("kind") == "teacher":
                raise ValueError("fetched preparation cannot replace a benchmark used by existing teacher shards")
        if catalog.inventory is not None:
            catalog.inventory.check_current()
        return prepare_fetched(fetched, encode, catalog, root, fraction, heldout_tokens, max_docs, only)


def prepare_fetched(fetched, encode, catalog, out, fraction, heldout_tokens, max_docs, only):
    sources = sorted(name for name in os.listdir(fetched)
                     if os.path.exists(os.path.join(fetched, name, "fetched.json")) and (not only or name in only))
    rebuilding = {source + ".bin" for source in sources}
    for path in sorted((Path(out) / "train").glob("*.bin")):
        if path.name not in rebuilding:
            raise ValueError(f"rebuilding the held-out set would leave {path.name} unchecked. "
                             "Include all training sources or use a fresh --out directory")
    os.makedirs(os.path.join(out, "heldout"), exist_ok=True)
    os.makedirs(os.path.join(out, "train"), exist_ok=True)
    held = Shard(os.path.join(out, "heldout", "heldout"))
    held_keys, held_sequences, held_shingles, held_docs, dropped = set(), set(), set(), [], []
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
            held_sequences.add(token_bytes(tokens))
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
            if text_key(text) in held_keys or token_bytes(tokens) in held_sequences or has_shingle(tokens, held_shingles):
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
        "catalog": {"files": [os.path.basename(p) for p in catalog.paths], "documents": catalog.documents,
                    "dropped": dropped},
        "train": counts,
        "rejected": rejected,
    }
    with open(os.path.join(out, "heldout", "manifest.json"), "w") as handle:
        json.dump(manifest, handle, indent=1, sort_keys=True)
    return manifest


# ---- teacher preparation ------------------------------------------------

def exists(path):
    return os.path.lexists(path)


def drop_empty_heldout(held_dir):
    """An empty held-out folder holds no frozen generation; a setup step may have made it."""
    if exists(held_dir) and not any(checked_directory(held_dir).iterdir()):
        held_dir.rmdir()


class PublishLock:
    """One writer for benchmark selection, verification and shard publication."""

    def __init__(self, directory):
        self.path = directory / ".add-teacher.lock"

    def __enter__(self):
        if exists(self.path) and not stat.S_ISREG(self.path.lstat().st_mode):
            raise ValueError("the preparation lock must be a regular file")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        self.handle = os.fdopen(os.open(self.path, flags, 0o600), "r+b")
        try:
            info = os.fstat(self.handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("the preparation lock must be an unshared regular file")
            if fcntl is not None:
                fcntl.flock(self.handle, fcntl.LOCK_EX)
            else:
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_LOCK, 1)
        except BaseException:
            self.handle.close()
            raise
        return self

    def __exit__(self, *exc):
        self.handle.close()


def file_digest(path, private=False):
    digest = hashlib.sha256()
    info = path.lstat()
    with open_regular(path) as handle:
        before = os.fstat(handle.fileno())
        if not os.path.samestat(info, before):
            raise ValueError(f"{path.name} changed while opening")
        if private and (before.st_nlink != 1 or (os.name == "posix" and
                        (before.st_uid != os.geteuid() or before.st_mode & 0o077))):
            raise ValueError(f"{path.name} has unsafe ownership or permissions")
        size = 0
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            size += len(chunk)
            digest.update(chunk)
        after = os.fstat(handle.fileno())
        if size != before.st_size or (before.st_mtime_ns, before.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError(f"{path.name} changed while reading")
    return {"bytes": size, "sha256": digest.hexdigest()}


def load_indexed(prefix, checked, expected=None):
    """Read the exact bytes that are checked, then validate every boundary."""
    arrays = []
    for suffix, code in ((".bin", "I"), (".idx", "Q")):
        path = Path(str(prefix) + suffix)
        info = path.lstat()
        wanted = expected.get(suffix[1:]) if isinstance(expected, dict) else None
        if expected is not None and (not isinstance(wanted, dict) or type(wanted.get("bytes")) is not int
                                     or wanted["bytes"] != info.st_size or not is_hash(wanted.get("sha256"))):
            raise ValueError(f"{path.name} has an invalid length or digest binding")
        raw = read_regular(path, info.st_size, private=checked)
        if wanted is not None and hashlib.sha256(raw).hexdigest() != wanted["sha256"]:
            raise ValueError(f"{path.name} digest mismatch")
        values = array.array(code)
        values.frombytes(raw)
        if sys.byteorder != "little":
            values.byteswap()
        arrays.append(values)
    tokens, offsets = arrays
    if (not offsets or offsets[0] != 0 or offsets[-1] != len(tokens)
            or any(a >= b for a, b in zip(offsets, offsets[1:]))):
        raise ValueError(f"{prefix.name}.idx does not describe {prefix.name}.bin")
    if any(token >= V for token in tokens):
        raise ValueError(f"{prefix.name}.bin has out-of-range tokens")
    return [tokens[a:b].tolist() for a, b in zip(offsets, offsets[1:])]


def read_shard(prefix):
    yield from load_indexed(Path(prefix), checked=False)


def read_json(path, private=False):
    return parse_json(read_regular(path, path.lstat().st_size, private=private))


def private_output(path):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "wb")


def write_json(path, value):
    with private_output(path) as handle:
        handle.write(json_line(value))
        handle.flush()
        os.fsync(handle.fileno())


def shard_files(prefix, *, private=False):
    return {suffix: file_digest(Path(str(prefix) + "." + suffix), private=private) for suffix in ("bin", "idx")}


def write_shard(prefix, records):
    shard = Shard(str(prefix), private=True)
    try:
        for record in records:
            shard.add(record)
        shard.close(durable=True)
    finally:
        shard.bin.close()
        shard.idx.close()
    return shard_files(prefix)


@dataclass
class Record:
    line: int
    name: str
    named: bool
    key: str
    tokens: list
    requests: list
    file: int | None = None
    position: int | None = None

    def item(self):
        item = {"line": self.line, "doc": self.name, "tokens": len(self.tokens)}
        if self.file is not None:
            item.update(file=self.file, position=self.position)
        return item


def source_records(source, encode):
    for line, name, named, text, requests in source.records:
        tokens = encode(text) if text.strip() else []
        if any(type(token) is not int or not 0 <= token < V for token in tokens):
            raise ValueError("teacher record encoder returned an invalid token")
        yield Record(line, name, named, text_key(text), tokens, requests)


class Heldout:
    def __init__(self):
        self.items, self.records = [], []
        self.names, self.identities, self.keys, self.sequences, self.shingles = set(), set(), set(), set(), set()
        self.tokens = self.targets = 0

    def add(self, item, tokens):
        self.items.append(item)
        self.records.append(tokens)
        identity = normalized(item["doc"])
        self.names.add((item["source"], identity))
        if item.get("named", True):
            self.identities.add(identity)
        self.keys.add(item["key"])
        self.sequences.add(token_bytes(tokens))
        self.shingles.update(shingles(tokens))
        self.tokens += len(tokens)
        self.targets += len(tokens) - 1

    def collides(self, source, record):
        identity = normalized(record.name)
        return ((source, identity) in self.names or (record.named and identity in self.identities)
                or record.key in self.keys or token_bytes(record.tokens) in self.sequences
                or has_shingle(record.tokens, self.shingles))


def split_fraction(value):
    try:
        if isinstance(value, bool):
            raise ValueError
        number = Decimal(str(value))
        if not number.is_finite() or not 0 < number < 1:
            raise ValueError
        _, digits, exponent = number.as_tuple()
        end = len(digits)
        while digits[end - 1] == 0:
            end -= 1
        return Decimal((0, digits[:end], exponent + len(digits) - end))
    except (InvalidOperation, ValueError):
        raise ValueError("--heldout-fraction must be a decimal strictly between 0 and 1") from None


def gate_requirements(length, windows, minimum, cap):
    if (type(length) is not int or not 2 <= length <= 2048
            or type(windows) is not int or not 1 <= windows <= 100000
            or type(minimum) is not int or minimum <= 0):
        raise ValueError("invalid evaluation length, windows or held-out target minimum")
    required = (minimum + length - 1) // length * length
    if windows * length < required:
        raise ValueError(f"evaluation has room for {windows * length} targets; requires {required}")
    if cap < required + 1:
        raise ValueError(f"--heldout-tokens is {cap}; at least {required + 1} tokens are required")
    return required


def selected(name, record, fraction):
    # u / 2**64 has an exact terminating decimal representation.
    scaled = split_hash(name, record.name) * 5 ** 64
    return Decimal(f"{scaled}e-64") < fraction


def trainable(records):
    """At least two train pairs and one validation pair in the allowed split."""
    lengths = [len(record.tokens) for record in records]
    return usable_split(lengths, sum(lengths))


def build_heldout(sources, encode, catalog, fraction, limit, read_records=source_records, *,
                  freeze_all=False, catalog_exclusions=None, minimum=None):
    held = Heldout()
    pins, dropped = {}, []
    for source in sources:
        for record in read_records(source, encode):
            if not record.tokens:
                continue
            reason = (catalog.collides_key(record.name if record.named else None, record.key, record.tokens)
                      if catalog_exclusions is None else catalog_exclusions.get((source.name, record.line)))
            if reason:
                dropped.append({"source": source.name, "line": record.line, "reason": reason})
                continue
            if minimum is not None and held.targets >= minimum:
                continue
            if minimum is None and not selected(source.name, record, fraction):
                continue
            if len(record.tokens) < SHINGLE:
                reason = "selected record has fewer than 13 tokens"
            elif held.tokens + len(record.tokens) > limit:
                reason = "selected record exceeds the remaining token cap"
            elif record.key in held.keys or token_bytes(record.tokens) in held.sequences:
                reason = "selected record duplicates a held-out record"
            if reason:
                dropped.append({"source": source.name, "line": record.line, "reason": reason})
                continue
            if record.file is not None:
                source.budget.reserve((held.tokens + len(record.tokens)) * 128 + (len(held.items) + 1) * 384)
            held.add(dict(record.item(), source=source.name, named=record.named, key=record.key), record.tokens)
            pins[source.name] = source.pin
        if freeze_all:
            pins[source.name] = source.pin
    return held, pins, dropped


def eligible_training(source, encode, catalog, held, fraction, counts, read_records):
    for record in read_records(source, encode):
        if not record.tokens:
            continue
        if catalog is not None and catalog.collides_key(record.name if record.named else None, record.key, record.tokens):
            counts["removed_exam"] += 1
        elif fraction is not None and selected(source.name, record, fraction):
            continue
        elif held.collides(source.name, record):
            counts["removed_near_heldout"] += 1
        else:
            counts["documents"] += 1
            counts["tokens"] += len(record.tokens)
            yield record


def training_counts():
    return {"documents": 0, "tokens": 0, "removed_near_heldout": 0, "removed_exam": 0}


def train_records(source, encode, catalog, held, fraction):
    counts = training_counts()
    return list(eligible_training(source, encode, catalog, held, fraction, counts, source_records)), counts


def generation_id(manifest):
    return hashlib.sha256(json_line({k: v for k, v in manifest.items() if k != "generation"})).hexdigest()


def clear_stage(stage, allowed):
    files = list(checked_directory(stage).iterdir())
    if any(path.name not in allowed or not stat.S_ISREG(path.lstat().st_mode) for path in files):
        raise ValueError(f"{stage.name} contains unexpected publication files")
    for path in files:
        path.unlink()
    stage.rmdir()
    sync_directory(stage.parent)


@contextmanager
def staged_fetched_streams(out):
    root = out / ".fetched.stage"

    def clear():
        if exists(root):
            for directory in checked_directory(root).iterdir():
                if not SOURCE_ID.fullmatch(directory.name):
                    raise ValueError("unexpected fetched publication entry")
                clear_stage(directory, {"shard.bin", "shard.idx"})
            root.rmdir()
            sync_directory(out)

    clear()
    root.mkdir(mode=0o700)
    try:
        yield root
    finally:
        clear()


def recover_training(out, train):
    stage = out / ".train.stage"
    if not exists(stage):
        return
    checked_directory(stage)
    journal = stage / "publish.json"
    if exists(journal):
        saved = read_json(journal, private=True)
        name = saved.get("source") if isinstance(saved, dict) else None
        files = saved.get("files") if isinstance(saved, dict) else None
        if not isinstance(name, str) or not SOURCE_ID.fullmatch(name) or not isinstance(files, dict):
            raise ValueError("invalid training publication journal")
        if not exists(train / (name + ".bin")):
            for suffix in ("json", "idx"):
                path = train / (name + "." + suffix)
                if exists(path):
                    if file_digest(path) != files.get(suffix):
                        raise ValueError(f"interrupted publication has mismatched {path.name}")
                    path.unlink()
            sync_directory(train)
    clear_stage(stage, TRAIN_STAGE_FILES)


def write_training(out, train, source, records, counts, generation, catalog, recheck, held_pins):
    teacher = retained_teacher(source, [record.requests for record in records])
    sidecar = dict(counts, version=1, kind="teacher", source=source.name, **source.pin,
                   heldout_generation=generation, tokenizer=TOKENIZER_ID, catalog=catalog.identity,
                   teacher=teacher,
                   records=[{"line": r.line, "doc": r.name, "request_ids": r.requests} for r in records])
    publish_training(out, train, source.name, records, sidecar,
                     lambda: recheck({**held_pins, source.name: source.pin}, verify_files=(source.name,)))


def publish_training(out, train, name, records, sidecar, recheck, expected_files=None, prepared=None,
                     guard=nullcontext):
    stage = out / ".train.stage"
    stage.mkdir(mode=0o700)
    if prepared is None:
        files = write_shard(stage / "shard", (record.tokens for record in records))
    else:
        for suffix in ("bin", "idx"):
            (prepared / ("shard." + suffix)).rename(stage / ("shard." + suffix))
        files = shard_files(stage / "shard", private=True)
    if expected_files is not None and files != expected_files:
        raise ValueError(f"{name}: prepared stream changed while it was written")
    write_json(stage / "shard.json", dict(sidecar, files=files))
    journal = dict(files, json=file_digest(stage / "shard.json"))
    write_json(stage / "publish.next", {"source": name, "files": journal})
    (stage / "publish.next").rename(stage / "publish.json")
    sync_directory(stage)
    sync_directory(out)
    for suffix in ("json", "idx"):
        recheck()
        with guard():
            (stage / ("shard." + suffix)).replace(train / (name + "." + suffix))
        sync_directory(train)
    recheck()
    with guard():
        (stage / "shard.bin").replace(train / (name + ".bin"))
    sync_directory(train)
    clear_stage(stage, TRAIN_STAGE_FILES)


def freeze(out, held, pins, dropped, catalog, split, recheck, *, origin="teacher", extra=None, guard=nullcontext):
    stage = out / ".heldout.stage"
    stage.mkdir(mode=0o700)
    manifest = {
        "version": 1, "origin": origin, "shingle": SHINGLE, "split": split, "sources": pins,
        "heldout": {"items": held.items, "keys": sorted(held.keys), "documents": len(held.items),
                    "tokens": held.tokens, "targets": held.targets},
        "catalog": catalog.identity, "tokenizer": TOKENIZER_ID, "exclusions": dropped,
        "files": write_shard(stage / "heldout", held.records),
    }
    if extra:
        manifest.update(extra)
    manifest["generation"] = generation_id(manifest)
    write_json(stage / "manifest.json", manifest)
    sync_directory(stage)
    recheck(pins, verify_files=pins)
    with guard():
        stage.replace(out / "heldout")
    sync_directory(out)
    return manifest


def load_heldout(directory, encode, catalog, load_source, split, length, windows, required):
    strict = split is not None
    path = directory / "manifest.json"
    manifest = read_json(path)
    if (not isinstance(manifest, dict) or type(manifest.get("version")) is not int
            or manifest["version"] != 1 or manifest.get("shingle") != SHINGLE):
        raise ValueError("invalid frozen held-out manifest")
    if strict:
        if manifest.get("origin") != "teacher" or manifest.get("generation") != generation_id(manifest):
            raise ValueError("the held-out set lacks an intact teacher generation")
        if read_json(path, private=True) != manifest:
            raise ValueError("the held-out manifest changed while it was checked")
        if manifest.get("selection", "fraction") not in ("minimum-first", "fraction"):
            raise ValueError("unknown teacher held-out selection")
        if manifest.get("split") != split:
            raise ValueError("held-out split settings differ from the frozen generation")
        if manifest.get("tokenizer") != TOKENIZER_ID or not is_hash(manifest.get("catalog")):
            raise ValueError("the frozen teacher tokenizer or catalog binding is invalid")
        if not isinstance(manifest.get("files"), dict) or not isinstance(manifest.get("sources"), dict):
            raise ValueError("the frozen teacher generation is missing file or source pins")
    elif manifest.get("origin", manifest.get("built_from", "fetched")) != "fetched":
        raise ValueError("the existing set is not a fetched benchmark")
    metadata = manifest.get("heldout")
    keys = metadata.get("keys") if isinstance(metadata, dict) else None
    items = metadata.get("items") if isinstance(metadata, dict) else None
    if (not isinstance(keys, list) or not all(isinstance(k, str) and HEX_KEY.fullmatch(k) for k in keys)
            or len(keys) != len(set(keys)) or not isinstance(items, list)):
        raise ValueError("missing or invalid held-out record keys and items")
    prefix = directory / "heldout"
    records = load_indexed(prefix, checked=strict, expected=manifest.get("files"))
    if (len(items) != len(records) or type(metadata.get("documents")) is not int
            or metadata["documents"] != len(records) or type(metadata.get("tokens")) is not int
            or metadata["tokens"] != sum(map(len, records)) or len(keys) > len(items)
            or (items and not keys)):
        raise ValueError("held-out counts do not match the binary and index")

    held = Heldout()
    fraction = Decimal(split["fraction"]) if strict and manifest.get("selection") != "minimum-first" else None
    last_name, source_records_by_line = None, {}
    seen = set()
    seen_sources = set()
    for item, tokens in zip(items, records):
        if (not isinstance(item, dict) or not isinstance(item.get("doc"), str)
                or type(item.get("tokens")) is not int or item["tokens"] != len(tokens)):
            raise ValueError("held-out record does not match its index")
        name, key = item.get("source"), item.get("key")
        if not isinstance(name, str) or not SOURCE_ID.fullmatch(name):
            raise ValueError("invalid held-out source ID")
        if strict:
            line = item.get("line")
            if type(line) is not int or line < 0 or (name, line) in seen or len(tokens) < SHINGLE:
                raise ValueError("invalid frozen teacher record")
            if name != last_name:
                source = load_source(name)
                if source.pin != manifest["sources"].get(name):
                    raise ValueError(f"frozen held-out source {name} has a different pin")
                source_records_by_line = {r.line: r for r in source_records(source, encode)}
                last_name = name
                seen_sources.add(name)
            match = source_records_by_line.get(line)
            if (match is None or (match.name, match.key, match.tokens) != (item["doc"], key, tokens)
                    or item.get("named") is not match.named
                    or (fraction is not None and not selected(name, match, fraction))):
                raise ValueError(f"frozen held-out source {name} does not match its approved record")
            seen.add((name, line))
            if key in held.keys or token_bytes(tokens) in held.sequences:
                raise ValueError("duplicate frozen teacher record")
        if catalog.collides_key(item["doc"] if item.get("named", True) else None, key, tokens):
            raise ValueError("the frozen held-out generation conflicts with the current catalog")
        held.add(dict(item, key=key), tokens)
    if strict:
        if (held.targets != metadata.get("targets") or set(keys) != held.keys
                or sorted(seen) != [(i["source"], i["line"]) for i in items]
                or seen_sources != set(manifest["sources"])
                or held.tokens > split["tokens"] or min(windows, held.targets // length) * length < required):
            raise ValueError("the frozen teacher generation does not support this evaluation gate")
        return held, manifest["generation"], manifest["sources"]

    if "generation" in manifest and (manifest["generation"] != generation_id(manifest)
                                     or manifest.get("files") != shard_files(prefix)):
        raise ValueError("the existing fetched benchmark differs from its frozen files")
    if set(keys) & catalog.texts:
        raise ValueError("the existing fetched benchmark conflicts with the current catalog")
    held.keys = set(keys)
    return held, manifest.get("generation") or generation_id({"manifest": manifest, "files": shard_files(prefix)}), {}


def retained_teacher(source, dependencies):
    ids = {item for requests in dependencies for item in requests}
    return [{"model": source.model, "request_ids": [item for item in source.ids if item in ids]}]


class CatalogConflict(ValueError):
    """A previously prepared training record now intersects the active exam."""


def verify_training(prefix, source, encode, catalog, held, generation, strict):
    path = Path(str(prefix) + ".json")
    sidecar = read_json(path, private=strict)
    if (not isinstance(sidecar, dict) or sidecar.get("kind") != "teacher"
            or type(sidecar.get("version")) is not int or sidecar["version"] != 1):
        raise ValueError(f"invalid prepared teacher sidecar for {source.name}")
    pinned = "files" in sidecar
    if pinned:
        if (not source.attested or not isinstance(sidecar.get("files"), dict)
                or any(sidecar.get(k) != v for k, v in source.pin.items())
                or sidecar.get("source") != source.name or sidecar.get("heldout_generation") != generation
                or sidecar.get("tokenizer") != TOKENIZER_ID or not is_hash(sidecar.get("catalog"))):
            raise ValueError(f"prepared teacher shard {source.name} has a different binding")
    elif strict:
        raise ValueError(f"prepared teacher shard {source.name} has no verified file pins")

    docs = load_indexed(prefix, checked=pinned, expected=sidecar.get("files"))
    if not docs or sidecar.get("documents") != len(docs) or sidecar.get("tokens") != sum(map(len, docs)):
        raise ValueError(f"prepared teacher shard {source.name} has inconsistent counts")
    kept = eligible_training(source, encode, None, held, None, training_counts(), source_records)
    dependencies = []
    conflict = False
    if pinned:
        items = sidecar.get("records")
        if not isinstance(items, list) or len(docs) != len(items):
            raise ValueError(f"prepared teacher shard {source.name} has an invalid record index")
    else:
        items = [None] * len(docs)
    for doc, item in zip(docs, items):
        for record in kept:
            if record.tokens == doc and (not pinned or item == {
                    "line": record.line, "doc": record.name, "request_ids": record.requests}):
                dependencies.append(record.requests)
                conflict |= bool(catalog.collides_key(record.name if record.named else None, record.key, record.tokens))
                break
        else:
            raise ValueError(f"prepared teacher shard {source.name} has unmatched or excluded records")
    teacher = retained_teacher(source, dependencies) if pinned else [
        {"model": source.model, "request_ids": list(dict.fromkeys(i for ids in dependencies for i in ids))}
    ]
    if sidecar.get("teacher") != teacher:
        raise ValueError(f"prepared teacher shard {source.name} has invalid retained provenance")
    if conflict:
        raise CatalogConflict("prepared teacher records conflict with the current catalog")


def training_inventory(train, existing_fetched):
    """The binary is the publication marker. Recoverable gaps have been cleared."""
    items = {}
    for path in train.iterdir():
        if path.suffix not in (".json", ".idx", ".bin") or not SOURCE_ID.fullmatch(path.stem):
            raise ValueError(f"unexpected prepared training file {path.name}")
        items.setdefault(path.stem, set()).add(path.suffix)
    for name in sorted(items):
        group = items[name]
        if group == {".json", ".idx", ".bin"}:
            yield name
        elif not (existing_fetched and group == {".idx", ".bin"}):
            raise ValueError(f"incomplete prepared training shard {name}")


def quarantine_training(out, train, name=None):
    root = out / "quarantine"
    if name is not None:
        root.mkdir(mode=0o700, exist_ok=True)
    if not exists(root):
        return
    checked_directory(root)
    if name is not None:
        (root / (".stage-" + name)).mkdir(mode=0o700, exist_ok=True)
        sync_directory(root)
    for stage in sorted(root.glob(".stage-*")):
        ident = stage.name.removeprefix(".stage-")
        if not SOURCE_ID.fullmatch(ident):
            raise ValueError("invalid training quarantine journal")
        checked_directory(stage)
        # Withdraw the publication marker first. A restart finishes these
        # moves before looking for published training streams.
        for suffix in (".bin", ".idx", ".json"):
            path = train / (ident + suffix)
            if exists(path):
                path.replace(stage / path.name)
        sync_directory(train)
        sync_directory(stage)
        stage.rename(root / (ident + "-" + uuid.uuid4().hex))
        sync_directory(root)


def add_teacher(teacher, encode, catalog, out, *, registry, only=None, fraction=BOOTSTRAP_FRACTION,
                heldout_tokens=1_000_000, evaluate_seq_len=256, evaluate_windows=512,
                heldout_min_tokens=100_000, existing_fetched=False):
    fraction = split_fraction(fraction)
    if type(heldout_tokens) is not int or heldout_tokens <= 0:
        raise ValueError("--heldout-tokens must be a positive integer")
    required = None
    split = None
    if not existing_fetched:
        required = gate_requirements(evaluate_seq_len, evaluate_windows, heldout_min_tokens, heldout_tokens)
        split = {"fraction": str(fraction), "tokens": heldout_tokens}
    teacher = checked_directory(Path(teacher))
    out = Path(out)
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    checked_directory(out)
    sync_directory(out.parent)
    with PublishLock(out):
        return prepare_teacher(teacher, encode, catalog, out, registry, only, split, fraction,
                               evaluate_seq_len, evaluate_windows, required)


def prepare_teacher(teacher, encode, catalog, out, registry, only, split, fraction, length, windows, required):
    current = Registry(registry)
    strict = split is not None
    if not is_hash(catalog.identity):
        raise ValueError("teacher preparation requires a checked catalog")
    report = {"added": {}, "kept": [], "rejected": [], "catalog": catalog.identity}
    accepted = {}

    def load_source(name, require_attestation=True):
        try:
            source = read_source(teacher, name, current, require_attestation=require_attestation)
            prior = accepted.setdefault(name, source.pin)
            if prior != source.pin:
                raise ValueError("approved files changed during preparation")
            return source
        except (OSError, ValueError) as error:
            raise ValueError(f"{name}: {error}") from None

    def recheck(pins, verify_files=()):
        fresh = Registry(registry)
        for name, pin in pins.items():
            entry = fresh.approval(name)
            if any(entry.get(k) != pin[k] for k in ("revision", "size_bytes", "license")):
                raise ValueError(f"{name}: the binding changed during preparation")
            if name in verify_files:
                if read_source(teacher, name, fresh).pin != pin:
                    raise ValueError(f"{name}: the source files changed during preparation")
            else:
                fresh.attests(name, pin)
        if catalog.inventory is not None:
            catalog.inventory.check_current()

    train = out / "train"
    train.mkdir(mode=0o700, exist_ok=True)
    checked_directory(train)
    recover_training(out, train)
    quarantine_training(out, train)
    held_dir = out / "heldout"
    held_stage = out / ".heldout.stage"
    if exists(held_stage):
        clear_stage(held_stage, HELDOUT_STAGE_FILES)
    drop_empty_heldout(held_dir)
    frozen = exists(held_dir)
    if frozen:
        held, generation, pins = load_heldout(
            checked_directory(held_dir), encode, catalog, load_source, split, length, windows, required)
        report["heldout_generation"] = generation
    elif not strict:
        raise ValueError("--existing-fetched requires an intact fetched benchmark")
    existing = set(training_inventory(train, not strict))
    if existing and not frozen:
        raise ValueError("prepared training shards exist without their frozen held-out generation")
    for name in sorted(existing):
        if not strict and read_json(train / (name + ".json")).get("kind") == "fetched":
            continue
        try:
            current.approval(name)
        except ValueError as error:
            if name in pins:
                raise
            quarantine_training(out, train, name)
            report["rejected"].append({"source": name, "reason": str(error)})
            continue
        try:
            verify_training(train / name, load_source(name, require_attestation=strict), encode, catalog, held,
                            generation, strict)
        except CatalogConflict as error:
            quarantine_training(out, train, name)
            report["rejected"].append({"source": name, "reason": str(error)})
            continue
        report["kept"].append(name)

    names = [name for name, entry in sorted(current.entries.items())
             if name not in existing and (only is None or name in only)
             and entry.get("origin") == "teacher" and entry.get("status") == "approved"]
    if not frozen:
        def eligible():
            for name in names:
                try:
                    yield load_source(name)
                except ValueError as error:
                    report["rejected"].append({"source": name, "reason": str(error)})

        held, pins, dropped = build_heldout(eligible(), encode, catalog, fraction, split["tokens"], minimum=required)
        evaluated = min(windows, held.targets // length) * length
        report["provisional"] = {"tokens": held.tokens, "targets": held.targets, "evaluated": evaluated,
                                 "required": required, "token_cap": split["tokens"]}
        if evaluated < required:
            remaining = split["tokens"] - held.tokens
            best = held.targets + (remaining - 1 if remaining >= SHINGLE else 0)
            if best < required:
                report["provisional"]["cap_target_limit"] = best
            return report
        names = [name for name in names if name in accepted]

    for name in names:
        try:
            source = load_source(name)
        except ValueError as error:
            report["rejected"].append({"source": name, "reason": str(error)})
            continue
        records, counts = train_records(source, encode, catalog, held, None)
        if not records or (strict and not trainable(records)):
            report["rejected"].append({"source": name, "reason": "no usable training records"})
            continue
        if not frozen:
            recheck({name: source.pin}, verify_files=(name,))
            generation = freeze(out, held, pins, dropped, catalog, split, recheck,
                                extra={"selection": "minimum-first"})["generation"]
            frozen = True
            del report["provisional"]
            report["heldout_generation"] = generation
            report["heldout"] = {"origin": "teacher", "generation": generation, "documents": len(held.items),
                                 "tokens": held.tokens, "targets": held.targets}
        write_training(out, train, source, records, counts, generation, catalog, recheck, pins)
        report["added"][name] = counts
    recheck(pins)
    return report


@dataclass
class FetchedSource:
    name: str
    directory: Path
    record: dict
    pin: dict
    max_docs: int | None
    entry: dict
    budget: Budget | None
    identities: dict

    @property
    def transform(self):
        return self.record["version"]


def versioned_documents(source):
    results = []
    for file, row in enumerate(source.record["files"]):
        result = {}
        for position, name, text in file_documents(source.directory / "files", row, source.budget, result):
            yield file, position, name, text
        results.append(result)
    if source.pin.setdefault("input_files", results) != results:
        raise ValueError("the fetched transform changed between passes")


def fetched_records(source, encode):
    names = set()
    rows = (versioned_documents(source) if source.transform == 2 else
            ((None, None, name, text) for name, text in documents(source.directory, source.record)))
    name_bytes = 0
    for line, (file, position, name, text) in enumerate(rows):
        if not isinstance(name, str) or not name or "\0" in name or name in names:
            raise ValueError(f"{source.name} has an invalid or duplicate fetched record name")
        if source.transform == 2:
            name_bytes += len(name.encode("utf-8")) + 224
            source.budget.reserve(name_bytes)
        names.add(name)
        if source.max_docs is not None and line >= source.max_docs:
            continue
        if source.transform == 2:
            source.budget.reserve(len(text.encode("utf-8")) * 48)
        tokens = encode(text) if source.transform == 2 or text.strip() else []
        if any(type(token) is not int or not 0 <= token < V for token in tokens):
            raise ValueError("fetched record encoder returned an invalid token")
        yield Record(line, name, True, text_key(text), tokens, [], file, position)


def load_fetched_heldout(directory, catalog, load_source, encode, split, length, windows, required):
    manifest = read_json(directory / "manifest.json", private=True)
    if manifest.get("transform") == 2:
        split = dict(split, fraction=format(Decimal(split["fraction"]), "f"))
    if (type(manifest.get("version")) is not int or manifest["version"] != 1
            or manifest.get("origin") != "fetched" or type(manifest.get("transform")) is not int
            or manifest["transform"] not in (1, 2) or manifest.get("shingle") != SHINGLE
            or manifest.get("generation") != generation_id(manifest)
            or manifest.get("split") != split or manifest.get("tokenizer") != TOKENIZER_ID
            or not is_hash(manifest.get("catalog"))
            or not isinstance(manifest.get("sources"), dict) or not isinstance(manifest.get("files"), dict)):
        raise ValueError("the fetched benchmark lacks an intact generation or matching settings")
    metadata, pins = manifest["heldout"], manifest["sources"]
    sources = [load_source(name) for name in sorted(pins)]
    if not sources or max(source.transform for source in sources) != manifest["transform"]:
        raise ValueError("the frozen fetched source versions differ from their generation")
    prior = manifest["catalog"] != catalog.identity
    excluded = None
    if prior:
        # Keep the original selection, including its original exclusions.
        # Independently check every retained record against the live catalog.
        excluded = {(item["source"], item["line"]): item["reason"] for item in manifest["exclusions"]
                    if item["reason"].startswith("identity:") or item["reason"] == "13-token shingle"}
    held, actual_pins, dropped = build_heldout(
        sources, encode, catalog, Decimal(split["fraction"]), split["tokens"], read_records=fetched_records,
        freeze_all=manifest["transform"] == 2, catalog_exclusions=excluded)
    if any(catalog.collides_key(item["doc"], item["key"], tokens)
           for item, tokens in zip(held.items, held.records)):
        raise ValueError("the frozen fetched generation conflicts with the current catalog")
    expected = {"items": held.items, "keys": sorted(held.keys), "documents": len(held.items),
                "tokens": held.tokens, "targets": held.targets}
    if (json_line(pins) != json_line(actual_pins)
            or manifest["transform"] == 2 and json_line(dropped) != json_line(manifest["exclusions"])
            or json_line(metadata) != json_line(expected)
            or min(windows, held.targets // length) * length < required):
        raise ValueError("the frozen fetched generation differs from its approved records or gate")
    verify_fetched_stream(directory / "heldout", held.records, manifest["files"])
    return held, manifest


def verify_fetched_stream(prefix, records, files):
    hashes = {"bin": hashlib.sha256(), "idx": hashlib.sha256()}
    actual = {}
    with open_regular(Path(str(prefix) + ".bin")) as binary, open_regular(Path(str(prefix) + ".idx")) as index:
        checks = [(handle, os.fstat(handle.fileno())) for handle in (binary, index)]
        for _, info in checks:
            if info.st_nlink != 1 or (os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077)):
                raise ValueError("prepared fetched streams must be private")
        offset = 0

        def match(handle, suffix, expected):
            raw = handle.read(len(expected))
            if raw != expected:
                raise ValueError(f"{suffix} digest mismatch in prepared fetched verified records")
            hashes[suffix].update(raw)

        for record in records:
            match(index, "idx", offset.to_bytes(8, "little"))
            match(binary, "bin", token_bytes(record))
            offset += len(record)
        match(index, "idx", offset.to_bytes(8, "little"))
        for suffix, (handle, before) in zip(("bin", "idx"), checks):
            end = handle.tell()
            after = os.fstat(handle.fileno())
            if (handle.read(1) or end != before.st_size
                    or (before.st_mtime_ns, before.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns)
                    or not os.path.samestat(after, Path(str(prefix) + "." + suffix).lstat())):
                raise ValueError("prepared fetched stream differs from its verified records")
            actual[suffix] = {"bytes": end, "sha256": hashes[suffix].hexdigest()}
    if json_line(actual) != json_line(files):
        raise ValueError("prepared fetched streams have a digest mismatch")


def fetched_sidecar(source, items, counts, manifest, catalog):
    return dict(counts, version=1, kind="fetched", source=source.name,
                **{**source.pin, "transform": source.transform},
                heldout_generation=manifest["generation"], split=manifest["split"],
                tokenizer=TOKENIZER_ID, catalog=catalog.identity, records=items)


def fetched_training_records(source, encode, catalog, held, fraction, counts, items):
    for record in eligible_training(source, encode, catalog, held, fraction, counts, fetched_records):
        if source.transform == 2:
            source.budget.reserve((len(items) + 1) * 384)
        items.append(record.item())
        yield record.tokens


def usable_split(lengths, total):
    cut = total - max(2, (total + 19) // 20)
    start = train_pairs = valid_pairs = 0
    for length in lengths:
        end = start + length
        train_pairs += max(0, min(cut, end) - start - 1)
        valid_pairs += max(0, end - max(cut, start) - 1)
        start = end
    return train_pairs >= 2 and valid_pairs >= 1


def prepare_verified_fetched(fetched, encode, catalog, out, registry_path, fraction, cap, max_docs, only,
                             length, windows, minimum, fetch_limits):
    fraction = split_fraction(fraction)
    if not positive(cap) or max_docs is not None and not positive(max_docs):
        raise ValueError("fetched preparation limits must be positive integers")
    if not is_hash(catalog.identity):
        raise ValueError("verified fetched preparation requires a checked catalog")
    required = gate_requirements(length, windows, minimum, cap)
    split = {"fraction": str(fraction), "tokens": cap, "max_docs": max_docs}
    registry = Registry(registry_path)
    registry_path = registry.path
    train, held_dir = out / "train", out / "heldout"
    train.mkdir(mode=0o700, exist_ok=True)
    checked_directory(train)
    recover_training(out, train)
    held_stage = out / ".heldout.stage"
    if exists(held_stage):
        clear_stage(held_stage, HELDOUT_STAGE_FILES)
    existing = set(training_inventory(train, existing_fetched=False))
    loaded = {}

    def live():
        if exists(out / "STOP") or exists(registry_path.parent / "STOP"):
            raise FetchedError("limit-exceeded")
        if not shutil.disk_usage(out).free:
            raise FetchedError("limit-exceeded")

    budget = Budget(fetch_limits, check=live) if fetch_limits is not None else None

    def load_source(name):
        if name not in loaded:
            entry = registry.entries.get(name, {})
            if "fetch_pin" in entry and budget is None:
                raise ValueError("version 2 preparation requires reviewed fetch limits")
            identities = {}
            record, digest = verified_fetched(fetched / name, registry, identities=identities)
            approval = record["approval"]
            pin = {"revision": approval["revision"], "license": approval["license"], "fetched_sha256": digest}
            if record["version"] == 2:
                pin["transform"] = 2
            loaded[name] = FetchedSource(name, fetched / name, record, pin, max_docs, entry, budget, identities)
        return loaded[name]

    def recheck(pins, verify_files=()):
        fresh = Registry(registry_path)
        for name, pin in pins.items():
            previous = load_source(name)
            if previous.pin != pin or fresh.entries.get(name) != previous.entry:
                raise ValueError(f"{name}: fetched binding changed during preparation")
            check_actual_policy(previous.entry, fresh.policy, previous.record)
            if (name in verify_files
                    and verified_fetched(fetched / name, fresh, identities=previous.identities)[1] != pin["fetched_sha256"]):
                raise ValueError(f"{name}: fetched evidence changed during preparation")
        if catalog.inventory is not None:
            catalog.inventory.check_current()

    @contextmanager
    def publish_guard(pins):
        with registry.locked() as fresh:
            for name, pin in pins.items():
                source = load_source(name)
                recheck_evidence(source.directory, fresh, source.entry, source.record, pin["fetched_sha256"],
                                 source.identities)
            if catalog.inventory is not None:
                catalog.inventory.check_current()
            yield

    if catalog.inventory is not None:
        catalog.inventory.check_current()
    rejected = []
    chosen = []
    for name, entry in sorted(registry.entries.items()):
        if (entry.get("status") != "approved" or entry.get("origin") == "teacher"
                or only is not None and name not in only):
            continue
        if not exists(fetched / name / "fetched.json"):
            # Approvals can precede downloads. A published generation checks
            # all of its pins independently, including missing downloads.
            continue
        try:
            chosen.append(load_source(name))
        except (OSError, ValueError, KeyError, TypeError) as error:
            if "fetch_pin" in entry:
                raise
            rejected.append({"source": name, "reason": str(error)})

    manifest = None
    drop_empty_heldout(held_dir)
    if exists(held_dir):
        held, manifest = load_fetched_heldout(checked_directory(held_dir), catalog, load_source, encode,
                                            split, length, windows, required)
        pins = manifest["sources"]
    else:
        if existing:
            raise ValueError("prepared streams exist without a frozen fetched generation")
        transform = max((source.transform for source in chosen), default=FETCHED_TRANSFORM)
        if transform == 2:
            split = dict(split, fraction=format(fraction, "f"))
        held, pins, dropped = build_heldout(chosen, encode, catalog, fraction, cap, read_records=fetched_records,
                                          freeze_all=transform == 2)
        evaluated = min(windows, held.targets // length) * length
        provisional = {"tokens": held.tokens, "targets": held.targets, "evaluated": evaluated,
                       "required": required, "token_cap": cap}
        if evaluated < required:
            return {"heldout": provisional, "catalog": {"dropped": dropped}, "train": {}, "rejected": rejected}

    counts_by_source, ready = {}, {}
    names = sorted(existing | {source.name for source in chosen})
    with staged_fetched_streams(out) as staged:
        for name in names:
            source = load_source(name)
            counts, items = training_counts(), []
            tokens = fetched_training_records(source, encode, catalog, held, fraction, counts, items)
            prefix = train / name
            if name in existing:
                saved = read_json(train / (name + ".json"), private=True)
                files = saved.get("files")
                verify_fetched_stream(prefix, tokens, files)
                sidecar = fetched_sidecar(source, items, counts, manifest, catalog)
                expected = dict(sidecar, catalog=saved.get("catalog"), files=files)
                if not is_hash(saved.get("catalog")) or json_line(saved) != json_line(expected):
                    raise ValueError(f"prepared fetched stream {name} differs from its verified records")
            else:
                staging = staged / name
                staging.mkdir(mode=0o700)

                def staged_records():
                    for record in tokens:
                        if source.transform == 2 and shutil.disk_usage(out).free < len(record) * 4 + 16:
                            raise FetchedError("limit-exceeded")
                        yield record

                files = write_shard(staging / "shard", staged_records())
            if not usable_split((item["tokens"] for item in items), counts["tokens"]):
                if name in existing:
                    raise ValueError(f"frozen fetched stream {name} has no usable records under the current exclusions")
                rejected.append({"source": name, "reason": "no usable training records"})
                continue
            if name not in existing:
                ready[name] = (staging, files, items, counts)
            counts_by_source[name] = counts
        all_pins = {**pins, **{name: loaded[name].pin for name in counts_by_source}}
        recheck(all_pins, verify_files=all_pins)
        if manifest is None and ready:
            manifest = freeze(out, held, pins, dropped, catalog, split, recheck, origin="fetched",
                              extra={"transform": transform}, guard=lambda: publish_guard(all_pins))
        for name, (staging, files, items, counts) in ready.items():
            sidecar = fetched_sidecar(loaded[name], items, counts, manifest, catalog)
            publish_training(out, train, name, None, sidecar,
                             live, expected_files=files, prepared=staging, guard=lambda: publish_guard(all_pins))
    if manifest is None:
        return {"heldout": provisional, "catalog": {"dropped": dropped}, "train": {}, "rejected": rejected}
    return {"heldout": manifest["heldout"], "heldout_generation": manifest["generation"],
            "catalog": {"dropped": manifest["exclusions"]}, "train": counts_by_source, "rejected": rejected}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--fetched")
    modes.add_argument("--add-teacher", metavar="TEACHER_DIR")
    parser.add_argument("--existing-fetched", action="store_true", help="add teachers to a fetched benchmark")
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--tokenizer", required=True)
    parser.add_argument("--catalog", action="append", required=True, type=Path)
    parser.add_argument("--out", required=True)
    parser.add_argument("--heldout-fraction")
    parser.add_argument("--heldout-tokens", type=int, default=1_000_000)
    parser.add_argument("--evaluate-seq-len", type=int, default=256)
    parser.add_argument("--evaluate-windows", type=int, default=512)
    parser.add_argument("--heldout-min-tokens", type=int, default=100_000)
    parser.add_argument("--max-docs", type=int)
    parser.add_argument("--fetch-limits", type=Path, help="private reviewed fetch limits")
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args(argv)
    if args.fetched and args.existing_fetched:
        parser.error("--existing-fetched applies to --add-teacher")
    if args.add_teacher and (args.max_docs is not None or args.fetch_limits is not None):
        parser.error("--max-docs and --fetch-limits apply to --fetched")
    try:
        encode = load_tokenizer(args.tokenizer, verify_all=True)
        inventory = Inventory(args.registry.parent.parent)
        catalog = Catalog(args.catalog, encode, inventory=inventory, require_data=True)
        if args.add_teacher:
            fraction = BOOTSTRAP_FRACTION if args.heldout_fraction is None else args.heldout_fraction
            report = add_teacher(
                args.add_teacher, encode, catalog, args.out, registry=args.registry, only=args.only,
                fraction=fraction, heldout_tokens=args.heldout_tokens, evaluate_seq_len=args.evaluate_seq_len,
                evaluate_windows=args.evaluate_windows, heldout_min_tokens=args.heldout_min_tokens,
                existing_fetched=args.existing_fetched,
            )
            print(json.dumps(report, sort_keys=True))
            return 0
        fraction = FRACTION if args.heldout_fraction is None else args.heldout_fraction
        manifest = prepare(args.fetched, encode, catalog, args.out, fraction,
                           args.heldout_tokens, args.max_docs, args.only, registry=args.registry,
                           evaluate_seq_len=args.evaluate_seq_len, evaluate_windows=args.evaluate_windows,
                           heldout_min_tokens=args.heldout_min_tokens,
                           fetch_limits=parse_json(read_regular(args.fetch_limits, 4096, private=True))
                           if args.fetch_limits is not None else None)
    except (OSError, ValueError, ImportError, KeyError, TypeError) as error:
        parser.exit(1, f"prepare: {error}\n")
    print(json.dumps({"heldout_generation": manifest.get("heldout_generation"), "catalog": catalog.identity,
                      "heldout": {k: v for k, v in manifest["heldout"].items() if k not in ("items", "keys")},
                      "dropped": len(manifest["catalog"]["dropped"]), "train": manifest["train"],
                      "rejected": manifest["rejected"]}))
    return 1 if manifest["rejected"] else 0


if __name__ == "__main__":
    sys.exit(main())
