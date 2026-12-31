#!/usr/bin/env python3
"""Export a checked exam catalog to a fresh exclusion file.

DIR is an approved node data root. The checked service supplies the current
network, fork, base Pool, tokenizer and active Document IDs in
DIR/contributor/exam-catalog.json. The private JSON object has version 1,
numeric network and fork, lowercase pool and tokenizer IDs, and a complete
additional_documents list. A live inventory also binds the full checked
`point` (network, fork, height and block_id) and its verified metadata in
DIR/contributor/exam-inventory.jsonl. The service can stage active Document
objects under DIR/contributor/exam-objects. Each JSONL row is checked against
the referenced Document object. The first line binds the file to the checked
catalog state. Keep the export private.
"""

import argparse
import hashlib
import json
import os
import re
from shutil import copyfileobj
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unicodedata

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "reference" / "py"))

try:
    import blake3
except ImportError:
    from nacre_ref import blake3_fallback
    sys.modules["blake3"] = blake3_fallback

from nacre_ref.nbe import H, Reader, V2

V = 154880
GENESIS_BYTES = 274
BLOB, SOURCE, DOCUMENT, PROBLEM, SHARD, POOL = 24, 25, 26, 27, 28, 30
TAGS = {BLOB: "exam-blob", SOURCE: "exam-source", DOCUMENT: "exam-document",
        PROBLEM: "exam-problem", SHARD: "exam-shard", POOL: "exam-pool"}
CATALOG_BYTES = {BLOB: 16777222, SOURCE: 16384, DOCUMENT: 16777216, PROBLEM: 1048576, SHARD: 65541, POOL: 1048576}
TOKENIZER_ID = "f3f6ed0c91b5c129ec31d3541d758f19cd694a0e473a8eeff9c3ec1aed82c1dd"


def is_hash(value):
    return isinstance(value, str) and len(value) == 64 and set(value) <= set("0123456789abcdef")


def normalized(text):
    text = unicodedata.normalize("NFKC", text).casefold()
    return re.sub(r"\s+", " ", text).strip()


def text_key(text):
    return hashlib.blake2b(normalized(text).encode(), digest_size=16).hexdigest()


def checked_directory(path):
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError(f"{path.name} must be a directory without links")
    return path


def open_regular(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError(f"{path.name} must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    handle = os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb")
    if not os.path.samestat(before, os.fstat(handle.fileno())):
        handle.close()
        raise ValueError(f"{path.name} changed while opening")
    return handle


def file_stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_nlink,
            info.st_mtime_ns, info.st_ctime_ns)


def read_regular(path, limit, private=False, owned=False):
    """Read one bounded snapshot. Private files must be owned and unshared."""
    with open_regular(path) as handle:
        info = os.fstat(handle.fileno())
        if private or owned:
            forbidden = 0o077 if private else 0o022
            if (info.st_nlink != 1 or (os.name == "posix" and
                    (info.st_uid != os.geteuid() or info.st_mode & forbidden))):
                raise ValueError(f"{path.name} has unsafe ownership or permissions")
        if info.st_size > limit:
            raise ValueError(f"{path.name} exceeds {limit} bytes")
        data = handle.read(limit + 1)
        if len(data) != info.st_size or os.fstat(handle.fileno()).st_mtime_ns != info.st_mtime_ns:
            raise ValueError(f"{path.name} changed while reading")
    return data


def sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def json_line(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"


def unique_fields(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate JSON field")
        result[name] = value
    return result


def read_object(folders, kind, ident):
    digest = ident.hex()
    for folder in folders:
        for name in (f"{kind}-{digest}", digest):
            try:
                raw = read_regular(folder / name, CATALOG_BYTES[kind])
            except FileNotFoundError:
                continue
            if H(TAGS[kind], raw) != ident:
                raise ValueError(f"invalid {TAGS[kind]} object ID {digest}")
            return raw
    raise FileNotFoundError(f"missing {TAGS[kind]} object {digest}")


def read_sources(reader):
    sources = []
    for _ in range(reader.count(4096, 32)):
        source = reader.take(32)
        if sources and source <= sources[-1]:
            raise ValueError("invalid exam source order")
        sources.append(source)
    return sources


def rendered_key(folders, ident):
    try:
        reader = Reader(read_object(folders, BLOB, ident), CATALOG_BYTES[BLOB])
    except FileNotFoundError:
        return None
    reader.version()
    raw = reader.blob(1 << 24)
    reader.finish()
    try:
        return text_key(raw.decode("utf-8"))
    except UnicodeDecodeError:
        return None


def source_uri_key(folders, ident):
    try:
        reader = Reader(read_object(folders, SOURCE, ident), CATALOG_BYTES[SOURCE])
    except FileNotFoundError:
        return None
    reader.version()
    reader.string(128)
    uri = reader.string(2048)
    for limit in (256, 64, 2048):
        reader.string(limit)
    reader.take(3 * 32)
    reader.string(4096)
    reader.finish()
    return text_key(uri) if uri else None


def pool_shards(raw, suites):
    """Loss shards of a policy 0 Pool (format 2) or a founding Pool (format 4)."""
    founding = raw[:2] == b"\x04\x00"
    reader = Reader(raw, CATALOG_BYTES[POOL])
    reader.version(b"\x04\x00" if founding else V2)
    policies = (2, 3) if founding else (0,)
    if reader.uint(1) != 0 or reader.uint(2) not in policies or reader.count(7) != 7:
        raise ValueError("invalid checked Pool selectors or buckets")
    seen = set()
    for kind in range(7):
        if reader.uint(1) != kind:
            raise ValueError("invalid checked Pool bucket order")
        size = reader.uint(4)
        if size > 1 << 20 or reader.count(1024, 32) != (size + 1023) // 1024:
            raise ValueError("invalid checked Pool shard count")
        for start in range(0, size, 1024):
            digest = reader.take(32)
            if digest in seen:
                raise ValueError("repeated checked Pool shard")
            seen.add(digest)
            yield kind, digest, min(size - start, 1024)
    actual_suites = reader.take(32)
    if (suites is not None and actual_suites != suites) or (founding and (reader.uint(2) != 1 or reader.uint(1) != 8)):
        raise ValueError("invalid checked Pool Suites or safety generator")
    reader.finish()


def pool_documents(folders, pool, suites):
    problems = set()
    for kind, shard_id, count in pool_shards(pool, suites):
        shard = Reader(read_object(folders, SHARD, shard_id))
        shard.version(V2)
        if shard.uint(1) != kind or shard.count(1024, 64) != count:
            raise ValueError("invalid loss shard in the checked Pool")
        previous = None
        for _ in range(count):
            family, problem_id = shard.take(32), shard.take(32)
            if (previous is not None and family <= previous) or problem_id in problems:
                raise ValueError("invalid loss shard entries in the checked Pool")
            previous = family
            problems.add(problem_id)
            problem = Reader(read_object(folders, PROBLEM, problem_id))
            problem.version(V2)
            if problem.take(32) != family or not read_sources(problem) or problem.uint(1) != kind:
                raise ValueError("invalid loss Problem in the checked Pool")
            yield problem.take(32)
            problem.finish()
        shard.finish()


def object_folders(root, contributor):
    installed = root / "initial-inputs"
    inputs = checked_directory(installed) if os.path.lexists(installed) else root
    return tuple(checked_directory(path) for path in (inputs / "objects", root / "objects",
                 contributor / "exam-objects") if os.path.lexists(path))


def document_row(raw, ident, folders):
    reader = Reader(raw, CATALOG_BYTES[DOCUMENT])
    reader.version()
    sources = read_sources(reader)
    rendered = reader.take(32)
    tokens = reader.items(lambda: reader.uint(4), 1 << 21, 4)
    reader.finish()
    if not sources or not tokens or any(token >= V for token in tokens):
        raise ValueError("invalid exam Document contents")
    row = {"id": ident.hex(), "sha256": hashlib.sha256(raw).hexdigest(), "tokens": tokens}
    key = rendered_key(folders, rendered)
    if key is not None:
        row["text_key"] = key
    names = {source_uri_key(folders, source) for source in sources} - {None}
    if names:
        row["name_keys"] = sorted(names)
    return row


def verify_document(raw, row):
    ref = row["document"]
    ident = bytes.fromhex(ref["id"])
    if (len(raw) != int(ref["bytes"]) or hashlib.sha256(raw).hexdigest() != row["sha256"]
            or H(TAGS[DOCUMENT], raw) != ident):
        raise ValueError("exam Document differs from the checked reference")
    reader = Reader(raw, CATALOG_BYTES[DOCUMENT])
    reader.version()
    sources = read_sources(reader)
    reader.take(32)
    count = reader.count(1 << 21, 4)
    tokens = reader.take(count * 4)
    reader.finish()
    if not sources or not count or count != row["token_count"] or any(t >= V for (t,) in struct.iter_unpack("<I", tokens)):
        raise ValueError("exam Document differs from the committed token count or vocabulary")
    return ident


def publish_inventory(root, rows, check_binding, check_head, fetch):
    """Verify one streamed node read, then publish its private export inputs."""
    root = checked_directory(Path(root))
    contributor = checked_directory(root / "contributor")
    objects = contributor / "exam-objects"
    objects.mkdir(mode=0o700, exist_ok=True)
    checked_directory(objects)
    if os.name == "posix" and (objects.stat().st_uid != os.geteuid() or objects.stat().st_mode & 0o077):
        raise ValueError("the exam object staging directory must be private")
    folders = object_folders(root, contributor)
    binding = None
    bytes_total = 0
    with tempfile.TemporaryDirectory(prefix=".exam-inventory-", dir=contributor) as stage:
        stage = Path(stage)
        with private_output(stage / "index") as index, \
                private_output(stage / "additional") as additional:
            first = True
            for row in rows:
                if binding is None:
                    binding = row["binding"]
                    check_binding(binding)
                    index.write(json_line(binding))
                ref = row["document"]
                ident = bytes.fromhex(ref["id"])
                try:
                    raw = read_object(folders, DOCUMENT, ident)
                except FileNotFoundError:
                    raw = fetch(ref)
                    verify_document(raw, row)
                    with private_output(stage / "document") as file:
                        file.write(raw)
                        file.flush()
                        os.fsync(file.fileno())
                    (stage / "document").replace(objects / ref["id"])
                else:
                    verify_document(raw, row)
                index.write(json_line(row))
                bytes_total += len(raw)
                if not row["base"]:
                    additional.write((b"" if first else b",") + json_line(ref["id"]).rstrip(b"\n"))
                    first = False
            if binding is None:
                raise ValueError("the checked exam inventory is empty")
            index.flush()
            os.fsync(index.fileno())
        point = dict(binding["at"], height=int(binding["at"]["height"]))
        private = {"version": 1, "network": point["network"], "fork": point["fork"],
                   "pool": binding["pool"], "tokenizer": binding["tokenizer"], "point": point}
        with private_output(stage / "binding") as handle, (stage / "additional").open("rb") as additional:
            handle.write(json_line(private).rstrip(b"}\n") + b',"additional_documents":[')
            copyfileobj(additional, handle)
            handle.write(b"]}\n")
            handle.flush()
            os.fsync(handle.fileno())
        sync_directory(objects)
        check_head()
        publish_if_changed(stage / "index", contributor / "exam-inventory.jsonl")
        publish_if_changed(stage / "binding", contributor / "exam-catalog.json")
        sync_directory(contributor)
    return binding, bytes_total


def publish_if_changed(staged, target):
    try:
        with open_regular(target) as old, open_regular(staged) as new:
            if handle_stamp(old, private=True)[2] == handle_stamp(new, private=True)[2]:
                for chunk in iter(lambda: new.read(65536), b""):
                    if old.read(len(chunk)) != chunk:
                        break
                else:
                    return
    except FileNotFoundError:
        pass
    staged.replace(target)


def private_output(path):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "wb")


def inventory_digest(binding):
    digest = hashlib.sha256(struct.pack("<H", 1))
    for key in ("rules", "pool", "tokenizer"):
        digest.update(bytes.fromhex(binding[key]))
    digest.update(struct.pack("<Q", int(binding["total"])))
    return digest


def digest_item(digest, row):
    ref = row["document"]
    digest.update(bytes.fromhex(ref["id"]))
    digest.update(struct.pack("<QB", int(ref["bytes"]), row["kind"]))
    digest.update(bytes.fromhex(row["sha256"]))
    kinds = row["loss_kinds"]
    digest.update(struct.pack("<IB", row["token_count"], len(kinds)))
    digest.update(bytes(kinds) + bytes([row["base"]]))


def handle_stamp(handle, private=False):
    info = os.fstat(handle.fileno())
    if private and (info.st_nlink != 1 or (os.name == "posix"
            and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
        raise ValueError("the checked catalog files must be private")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def check_live_head(root, point):
    """Recheck the node inside the preparer's publication lock when supervised."""
    binary = os.environ.get("NACRE_EXAM_INVENTORY_NODE")
    if not binary:
        return
    try:
        reply = subprocess.run([binary, "--json", "--data", str(root), "chain", "head"],
                               capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        envelope = json.loads(reply.stdout.splitlines()[-1])
        at = envelope["data"]
        if envelope["ok"] is True and dict(at, height=int(at["height"])) == point:
            return
    except (ValueError, KeyError, TypeError, IndexError, subprocess.TimeoutExpired):
        pass
    raise ValueError("the checked point changed during exam catalog preparation")


class Inventory:
    """Derive Document IDs from the authenticated Pool, then add active IDs."""

    def __init__(self, root):
        self.root = checked_directory(Path(root))
        contributor = checked_directory(self.root / "contributor")
        self.binding_path = contributor / "exam-catalog.json"
        with open_regular(self.binding_path) as handle:
            self.binding_stamp = handle_stamp(handle, private=True)
            if self.binding_stamp[2] > 2 << 20 and not (contributor / "exam-inventory.jsonl").is_file():
                raise ValueError("the catalog binding exceeds the legacy limit")
            binding = json.load(handle, object_pairs_hook=unique_fields)
            if handle_stamp(handle, private=True) != self.binding_stamp:
                raise ValueError("the checked catalog binding changed while opening")
        fields = {"version", "network", "fork", "pool", "tokenizer", "additional_documents"}
        self.point = binding.get("point") if isinstance(binding, dict) else None
        if self.point is not None:
            fields.add("point")
        if (not isinstance(binding, dict) or set(binding) != fields
                or type(binding["version"]) is not int or binding["version"] != 1
                or type(binding["network"]) is not int or not 1 <= binding["network"] < 2 ** 32
                or type(binding["fork"]) is not int or not 0 <= binding["fork"] < 2 ** 32
                or not is_hash(binding["pool"]) or binding["tokenizer"] != TOKENIZER_ID):
            raise ValueError("invalid checked catalog binding")
        additional = binding["additional_documents"]
        if (not isinstance(additional, list) or not all(is_hash(item) for item in additional)
                or len(set(additional)) != len(additional)):
            raise ValueError("invalid active exam Document inventory")
        if self.point is not None:
            if (not isinstance(self.point, dict) or set(self.point) != {"network", "fork", "height", "block_id"}
                    or any(type(self.point[key]) is not int or self.point[key] != binding[key]
                           for key in ("network", "fork"))
                    or type(self.point["height"]) is not int or not 0 <= self.point["height"] < 2 ** 64
                    or not is_hash(self.point["block_id"]) or additional != sorted(additional)):
                raise ValueError("invalid checked catalog point")
            self.index_path = contributor / "exam-inventory.jsonl"
            with open_regular(self.index_path) as handle:
                self.index_stamp = handle_stamp(handle, private=True)
                self.index_header = self.read_index_header(handle)
            binding.pop("point")
            for key in ("pool", "tokenizer"):
                if binding[key] != self.index_header[key]:
                    raise ValueError("the exam inventory names another catalog")
            self.active_folders = object_folders(self.root, contributor)
            self.header = {"catalog": binding, "documents": int(self.index_header["total"])}
            return

        installed = self.root / "initial-inputs"
        inputs = checked_directory(installed) if os.path.lexists(installed) else self.root
        self.genesis_path = inputs / "genesis.nbe"
        self.genesis_bytes = read_regular(self.genesis_path, GENESIS_BYTES)
        genesis = Reader(self.genesis_bytes, GENESIS_BYTES)
        genesis.version()
        network, genesis_fork, time = genesis.uint(4), genesis.uint(4), genesis.uint(8)
        genesis.take(5 * 32)
        genesis_pool, genesis_suites = genesis.take(32), genesis.take(32)
        genesis.take(32)
        genesis.finish()
        if network != binding["network"] or genesis_fork != 0 or time == 0:
            raise ValueError("checked catalog network differs from the installed genesis")

        objects = checked_directory(inputs / "objects")
        self.base_folders = (objects,)
        # Active exam copies can live in the node's object store as well.
        node_objects = self.root / "objects"
        self.active_folders = self.base_folders
        if node_objects != objects and os.path.lexists(node_objects):
            self.active_folders += (checked_directory(node_objects),)
        active = contributor / "exam-objects"
        if os.path.lexists(active):
            self.active_folders += (checked_directory(active),)
        pool_id = bytes.fromhex(binding["pool"])
        if pool_id != genesis_pool:
            self.base_folders = self.active_folders
        pool = read_object(self.base_folders, POOL, pool_id)
        suites = genesis_suites if pool_id == genesis_pool else None
        self.base = set(pool_documents(self.base_folders, pool, suites))
        self.ids = sorted(self.base | {bytes.fromhex(ident) for ident in additional})
        if not self.ids:
            raise ValueError("checked catalog contains no exam Documents")
        binding["additional_documents"] = sorted(additional)
        self.header = {"catalog": binding, "documents": len(self.ids)}

    def read_index_header(self, handle):
        binding = json.loads(handle.readline(4096), object_pairs_hook=unique_fields)
        point = binding["at"]
        if dict(point, height=int(point["height"])) != self.point or int(binding["total"]) <= 0:
            raise ValueError("the checked inventory belongs to another point")
        return binding

    def check_current(self):
        with open_regular(self.binding_path) as handle:
            if handle_stamp(handle, private=True) != self.binding_stamp:
                raise ValueError("the checked catalog binding changed during preparation")
        if self.point is None:
            if read_regular(self.genesis_path, GENESIS_BYTES) != self.genesis_bytes:
                raise ValueError("the checked catalog binding changed during preparation")
            return
        with open_regular(self.index_path) as handle:
            if handle_stamp(handle, private=True) != self.index_stamp:
                raise ValueError("the checked exam inventory changed during preparation")
        check_live_head(self.root, self.point)

    def indexed_rows(self):
        with open_regular(self.index_path) as handle:
            if handle_stamp(handle, private=True) != self.index_stamp or self.read_index_header(handle) != self.index_header:
                raise ValueError("the checked exam inventory changed during export")
            digest = inventory_digest(self.index_header)
            extra = iter(self.header["catalog"]["additional_documents"])
            last = ""
            for number in range(self.header["documents"]):
                row = json.loads(handle.readline(4096), object_pairs_hook=unique_fields)
                ident = row["document"]["id"]
                if (row["binding"] != self.index_header or int(row["index"]) != number
                        or not is_hash(ident) or ident <= last
                        or (not row["base"] and ident != next(extra, None))):
                    raise ValueError("the checked exam inventory is out of order or incomplete")
                last = ident
                digest_item(digest, row)
                raw = read_object(self.active_folders, DOCUMENT, bytes.fromhex(ident))
                yield document_row(raw, verify_document(raw, row), self.active_folders)
            if (next(extra, None) is not None or handle.read(1) or handle_stamp(handle, private=True) != self.index_stamp
                    or digest.hexdigest() != self.index_header["digest"]):
                raise ValueError("the checked exam inventory has unexpected data")

    def rows(self):
        if self.point is not None:
            yield from self.indexed_rows()
            return
        for ident in self.ids:
            folders = self.base_folders if ident in self.base else self.active_folders
            raw = read_object(folders, DOCUMENT, ident)
            yield document_row(raw, ident, folders)

    def checked_rows(self, path, digest=None):
        with open_regular(Path(path)) as handle:
            header = json_line(self.header)
            if handle.readline(len(header) + 1) != header:
                raise ValueError("missing or stale checked catalog export")
            if digest is not None:
                digest.update(header)
            for row in self.rows():
                expected = json_line(row)
                if handle.readline(len(expected) + 1) != expected:
                    raise ValueError(f"incomplete or changed catalog export at Document {row['id']}")
                if digest is not None:
                    digest.update(expected)
                yield row
            if handle.read(1):
                raise ValueError("catalog export includes unexpected data")


def write_export(path, inventory):
    with private_output(path) as handle:
        handle.write(json_line(inventory.header))
        for row in inventory.rows():
            handle.write(json_line(row))
        handle.flush()
        os.fsync(handle.fileno())


def export_checked(root, out):
    """Verify fresh output and the live binding before replacing the export."""
    root, out = Path(root), Path(out)
    with tempfile.TemporaryDirectory(prefix=".exam-", dir=out.parent) as stage:
        fresh = Path(stage) / "catalog.jsonl"
        write_export(fresh, Inventory(root))
        verified = Inventory(root)
        for _ in verified.checked_rows(fresh):
            pass
        verified.check_current()
        fresh.replace(out)
        sync_directory(out.parent)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="approved node data root")
    parser.add_argument("--out", type=Path, required=True, help="output JSON lines file")
    args = parser.parse_args(argv)
    try:
        export_checked(args.directory, args.out)
    except (OSError, ValueError) as error:
        parser.exit(1, f"export_catalog: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
