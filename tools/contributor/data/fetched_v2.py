"""Bounded replay of the exact codecs and document formats in a version 2 pin."""

import bz2
import ctypes
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
import xml.parsers.expat as expat
import zlib

from export_catalog import checked_directory, file_stamp, open_regular
from fetch_pins import positive
from blake3 import blake3


CHUNK = 65536
LIMIT_FIELDS = {"output_bytes", "ratio", "record_bytes", "depth"}
JSON_WHITESPACE = b" \t\r\n"
WHITE_SPACE = "\u0009\u000a\u000b\u000c\u000d\u0020\u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
SIGNED = re.compile(r"(?:0|-?[1-9][0-9]*)\Z")
DIGITS = re.compile(r"[0-9]+\Z")


class FetchedError(ValueError):
    """Fixed local classification without input text, paths or diagnostics."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def malformed(*_):
    raise FetchedError("malformed")


def check_size(size, limit):
    if size > limit or size > sys.maxsize:
        raise FetchedError("too-large")


def available_memory():
    if sys.platform == "darwin":
        mach = ctypes.CDLL(None)
        storage = (ctypes.c_uint64 * 32)()
        statistics = ctypes.cast(storage, ctypes.POINTER(ctypes.c_uint32))
        count = ctypes.c_uint32(ctypes.sizeof(storage) // ctypes.sizeof(ctypes.c_uint32))
        task = ctypes.c_uint.in_dll(mach, "mach_task_self_")
        host = mach.mach_host_self()
        try:
            result = mach.host_statistics64(host, 4, statistics, ctypes.byref(count))
        finally:
            mach.mach_port_deallocate(task, host)
        if not result and count.value >= 3:
            return (statistics[0] + statistics[2]) * os.sysconf("SC_PAGE_SIZE")
    elif sys.platform == "linux":
        with open("/proc/meminfo", encoding="ascii") as handle:
            for line in handle:
                key, _, value = line.partition(":")
                if key == "MemAvailable":
                    return int(value.split()[0]) * 1024
    elif sys.platform == "win32":
        # MEMORYSTATUSEX starts with two DWORDs followed by seven DWORDLONGs.
        stats = (ctypes.c_uint64 * 8)()
        stats[0] = ctypes.sizeof(stats)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stats)):
            return stats[2]
    raise FetchedError("unavailable")


class Budget:
    def __init__(self, limits, check=lambda: None, memory=available_memory):
        if (not isinstance(limits, dict) or set(limits) != LIMIT_FIELDS
                or not all(positive(value) for value in limits.values())):
            raise ValueError("invalid fetch limits")
        self.remaining = limits["output_bytes"]
        self.ratio = limits["ratio"]
        self.record_bytes = limits["record_bytes"]
        self.depth = limits["depth"]
        self.check = check
        self.memory = memory
        self.measured_at = float("-inf")
        self.available = 0

    def reserve(self, size):
        check_size(size, sys.maxsize)
        now = time.monotonic()
        if now - self.measured_at >= 0.05 or size > self.available:
            try:
                self.available = self.memory()
            except (OSError, ValueError, AttributeError) as error:
                if isinstance(error, FetchedError):
                    raise
                raise FetchedError("unavailable") from None
            if type(self.available) is not int or self.available < 0:
                raise FetchedError("unavailable")
            self.measured_at = now
        if size > self.available:
            raise FetchedError("limit-exceeded")

    def file(self, stored):
        return FileBudget(self, stored)


class FileBudget:
    def __init__(self, shared, stored):
        self.shared = shared
        self.remaining = shared.ratio * stored

    def check(self):
        self.shared.check()

    def reserve(self, size):
        self.shared.reserve(size)

    def charge(self, size):
        check_size(size, min(self.remaining, self.shared.remaining))
        self.remaining -= size
        self.shared.remaining -= size

    def output_chunk(self, chunk):
        self.check()
        length = min(chunk, self.remaining + 1, self.shared.remaining + 1)
        self.reserve(2 * length)
        return length


def blank(value):
    return not value or not value.strip(WHITE_SPACE)


def normalize_lines(value):
    return value.replace("\r\n", "\n").replace("\r", "\n")


def frame_string(value):
    raw = value.encode("utf-8")
    return len(raw).to_bytes(8, "little") + raw


class StoredFile:
    def __init__(self, root, row, handle, meter):
        self.root, self.row, self.handle, self.meter = root, row, handle, meter
        info = os.fstat(handle.fileno())
        self.signature = file_stamp(info)
        if (info.st_size != row["bytes"] or info.st_nlink != 1
                or os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077)):
            malformed()
        self.sha256 = hashlib.sha256()
        self.blake3 = blake3()
        self.count = 0

    def read(self, size):
        self.meter.check()
        data = self.handle.read(min(size, self.row["bytes"] - self.count + 1))
        self.count += len(data)
        if self.count > self.row["bytes"]:
            malformed()
        self.sha256.update(data)
        self.blake3.update(data)
        return data

    def checked(self):
        if (self.count != self.row["bytes"] or self.sha256.hexdigest() != self.row["sha256"]
                or self.signature != file_stamp(os.fstat(self.handle.fileno()))
                or self.signature != file_stamp(self.root.lstat())):
            malformed()
        return self.blake3.hexdigest()


class Decoded:
    def __init__(self, stored, codec, meter, chunk):
        self.stored, self.codec, self.meter, self.chunk = stored, codec, meter, chunk
        self.hash = hashlib.sha256()
        self.size = self.members = 0

    def emit(self, data):
        self.meter.charge(len(data))
        self.size += len(data)
        self.hash.update(data)
        return data

    def __iter__(self):
        if self.codec == "none-v1":
            while data := self.stored.read(self.meter.output_chunk(self.chunk)):
                yield self.emit(data)
            return
        gzip = self.codec == "gzip-v1"
        pending = self.stored.read(self.chunk)
        if not pending:
            malformed()
        while pending:
            member_start = self.stored.count - len(pending)
            member_output = 0
            drain = False
            decoder = zlib.decompressobj(31) if gzip else bz2.BZ2Decompressor()
            while not decoder.eof:
                if not pending and (gzip and not drain or not gzip and decoder.needs_input):
                    pending = self.stored.read(self.chunk)
                    if not pending:
                        malformed()
                length = self.meter.output_chunk(self.chunk)
                try:
                    output = decoder.decompress(pending, length)
                except (zlib.error, OSError, EOFError):
                    malformed()
                drain = len(output) == length
                if decoder.eof:
                    pending = decoder.unused_data
                else:
                    pending = decoder.unconsumed_tail if gzip else b""
                if output:
                    member_output += len(output)
                    yield self.emit(output)
            member_length = self.stored.count - len(pending) - member_start
            check_size(member_output, self.meter.shared.ratio * member_length)
            self.members += 1
            if not pending:
                pending = self.stored.read(self.chunk)


@dataclass(frozen=True)
class Number:
    lexeme: str


def unique_object(fields):
    result = {}
    for key, value in fields:
        if key in result:
            malformed()
        result[key] = value
    return result


def strict_json(data, max_depth):
    text = data.decode("utf-8", errors="strict")
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            check_size(depth, max_depth)
        elif char in "]}":
            depth -= 1
    value = json.loads(text, object_pairs_hook=unique_object, parse_int=Number,
                       parse_float=Number, parse_constant=malformed)
    values = [value]
    while values:
        item = values.pop()
        if isinstance(item, str):
            item.encode("utf-8")
        elif isinstance(item, dict):
            values.extend(item)
            values.extend(item.values())
        elif isinstance(item, list):
            values.extend(item)
    return value


def line_rows(chunks, limits):
    line = bytearray()
    position = 0
    for chunk in chunks:
        start = 0
        while start < len(chunk):
            end = chunk.find(b"\n", start)
            if end < 0:
                check_size(len(line) + len(chunk) - start, limits.record_bytes)
                limits.reserve(8 * (len(line) + len(chunk) - start))
                line.extend(chunk[start:])
                break
            check_size(len(line) + end - start, limits.record_bytes)
            limits.reserve(8 * (len(line) + end - start))
            line.extend(chunk[start:end])
            if line.strip(JSON_WHITESPACE):
                yield position, strict_json(line.removesuffix(b"\r"), limits.depth)
            line.clear()
            position += 1
            start = end + 1
    if line.strip(JSON_WHITESPACE):
        yield position, strict_json(line, limits.depth)


class JSONInput:
    """Read one JSON array item at a time, including in an object wrapper."""

    def __init__(self, chunks, limits):
        self.chunks, self.limits = iter(chunks), limits
        self.chunk = b""
        self.offset = self.position = 0
        self.item_start = None

    def peek(self):
        if self.offset == len(self.chunk):
            self.chunk = next(self.chunks, b"")
            self.offset = 0
        return self.chunk[self.offset:self.offset + 1]

    def take(self):
        value = self.peek()
        if not value:
            malformed()
        self.position += 1
        self.offset += 1
        if self.item_start is not None:
            check_size(self.position - self.item_start, self.limits.record_bytes)
        return value

    def space(self):
        while (value := self.peek()) and value in JSON_WHITESPACE:
            self.take()
        return value

    def expect(self, value):
        self.space()
        if self.take() != value:
            malformed()

    def scalar(self):
        raw = bytearray(self.take())
        if raw == b'"':
            escaped = False
            while True:
                char = self.take()
                raw.extend(char)
                if len(raw) % CHUNK == 0:
                    self.limits.reserve(8 * (len(raw) + CHUNK))
                if escaped:
                    escaped = False
                elif char == b"\\":
                    escaped = True
                elif char == b'"':
                    break
        else:
            while (char := self.peek()) and char not in b" \t\r\n,]}":
                raw.extend(self.take())
                if len(raw) % CHUNK == 0:
                    self.limits.reserve(8 * (len(raw) + CHUNK))
        return strict_json(raw, 0)

    def fields(self):
        keys = set()
        self.expect(b"{")
        if self.space() != b"}":
            while True:
                if self.space() != b'"':
                    malformed()
                key = self.scalar()
                if key in keys:
                    malformed()
                keys.add(key)
                self.expect(b":")
                yield key
                if self.space() != b",":
                    break
                self.take()
        self.expect(b"}")

    def elements(self):
        self.expect(b"[")
        if self.space() != b"]":
            while True:
                yield
                if self.space() != b",":
                    break
                self.take()
        self.expect(b"]")

    def value(self, depth, keep):
        char = self.space()
        if char in (b"{", b"["):
            check_size(depth + 1, self.limits.depth)
            if char == b"{":
                fields = ((key, self.value(depth + 1, keep)) for key in self.fields())
                if keep:
                    return dict(fields)
                for _ in fields:
                    pass
            else:
                fields = (self.value(depth + 1, keep) for _ in self.elements())
                if keep:
                    return list(fields)
                for _ in fields:
                    pass
            return None
        return self.scalar()

    def rows(self, depth):
        check_size(depth + 1, self.limits.depth)
        for position, _ in enumerate(self.elements()):
            self.space()
            self.item_start = self.position
            row = self.value(depth + 1, True)
            self.item_start = None
            yield position, row

    def __iter__(self):
        if self.space() == b"{":
            check_size(1, self.limits.depth)
            found = False
            for key in self.fields():
                if key == "data":
                    yield from self.rows(1)
                    found = True
                else:
                    self.value(1, False)
            if not found:
                malformed()
        else:
            yield from self.rows(0)
        if self.space():
            malformed()


def flat(row, fallback):
    text = row.get("text")
    if text is None:
        return None
    if not isinstance(text, str):
        malformed()
    if blank(text):
        return None
    ident = row.get("id", fallback)
    if isinstance(ident, Number) and SIGNED.fullmatch(ident.lexeme):
        ident = ident.lexeme
    if not isinstance(ident, str):
        malformed()
    return ident, text


def tree(row):
    prompt = row.get("prompt")
    pending, chosen = [prompt], {}
    roles = {"prompter": "User", "assistant": "Assistant"}

    def rank(child):
        value = child.get("rank")
        if value is None:
            return (True, 0, "")
        if not isinstance(value, Number) or not DIGITS.fullmatch(value.lexeme):
            malformed()
        return (False, len(value.lexeme), value.lexeme)

    while pending:
        node = pending.pop()
        if (not isinstance(node, dict) or not isinstance(node.get("text"), str)
                or not isinstance(node.get("role"), str) or node["role"] not in roles):
            malformed()
        rank(node)
        children = node.get("replies")
        if children is None:
            continue
        if not isinstance(children, list) or not all(isinstance(child, dict) for child in children):
            malformed()
        if children:
            chosen[id(node)] = min(children, key=rank)
            pending.extend(children)
    turns = []
    node = prompt
    while node is not None:
        turns.append(roles[node["role"]] + ": " + node["text"])
        node = chosen.get(id(node))
    if len(turns) < 2:
        return None
    ident = row.get("message_tree_id")
    if ident in (None, ""):
        ident = prompt.get("message_id")
    if not isinstance(ident, str) or not ident:
        malformed()
    return ident, "\n\n".join(turns)


def json_documents(rows, base, trees=False):
    for position, row in rows:
        if not isinstance(row, dict):
            malformed()
        document = tree(row) if trees else flat(row, f"{base}:{position}")
        if document is not None:
            yield position, *document


class MediaWiki:
    ROOTS = {"mediawiki", "http://www.mediawiki.org/xml/export-0.10/\x1fmediawiki",
             "http://www.mediawiki.org/xml/export-0.11/\x1fmediawiki"}
    SCALARS = {("page", "title"), ("page", "ns"), ("page", "revision", "text")}
    FIELDS = SCALARS | {("page", "redirect"), ("page", "revision")}

    def __init__(self, limits):
        self.limits = limits
        self.parser = expat.ParserCreate("UTF-8", namespace_separator="\x1f")
        self.parser.StartElementHandler = self.start
        self.parser.EndElementHandler = self.end
        self.parser.CharacterDataHandler = self.characters
        self.parser.XmlDeclHandler = self.declaration
        self.parser.StartDoctypeDeclHandler = malformed
        self.parser.EntityDeclHandler = malformed
        self.parser.ExternalEntityRefHandler = malformed
        self.path, self.records = [], []
        self.position = 0
        self.page_start = self.scalar = None
        self.prefix = ""

    def declaration(self, version, encoding, _):
        if version != "1.0" or encoding is not None and encoding.lower() != "utf-8":
            malformed()

    def start(self, name, attributes):
        check_size(len(self.path) + 1, self.limits.depth)
        if self.scalar is not None:
            malformed()
        if not self.path:
            if name not in self.ROOTS:
                malformed()
            self.prefix = name.removesuffix("mediawiki")
        self.path.append(name[len(self.prefix):] if name.startswith(self.prefix) else None)
        path = tuple(self.path[1:])
        if path == ("page",):
            self.page_start = self.parser.CurrentByteIndex
            self.fields = {}
            self.deleted = False
        if self.page_start is not None and path in self.FIELDS:
            if path in self.fields:
                malformed()
            self.fields[path] = None
            if path in self.SCALARS:
                self.scalar = []
            if path[-1] in ("text", "revision") and "deleted" in attributes:
                self.deleted = True

    def characters(self, text):
        if self.scalar is not None:
            self.scalar.append(text)

    def end(self, _):
        path = tuple(self.path[1:])
        if self.scalar is not None:
            self.fields[path] = normalize_lines("".join(self.scalar))
            self.scalar = None
        if path == ("page",):
            end = self.parser.CurrentByteIndex
            context = self.parser.GetInputContext() or b""
            if context.startswith(b"</"):
                end += context.index(b">") + 1
            check_size(end - self.page_start, self.limits.record_bytes)
            title, ns = self.fields.get(("page", "title")), self.fields.get(("page", "ns"))
            if title is None or blank(title) or ns is None or not SIGNED.fullmatch(ns):
                malformed()
            text = self.fields.get(("page", "revision", "text"))
            if ns == "0" and ("page", "redirect") not in self.fields and not self.deleted and text is not None and not blank(text):
                self.records.append((self.position, title, text))
            self.position += 1
            self.page_start = None
        self.path.pop()

    def documents(self, chunks):
        delivered = 0
        for chunk in chunks:
            self.limits.reserve(8 * (len(chunk) + (delivered - self.page_start
                                                    if self.page_start is not None else 0)))
            self.parser.Parse(chunk, False)
            delivered += len(chunk)
            if self.page_start is not None:
                check_size(delivered - self.page_start, self.limits.record_bytes)
            yield from self.records
            self.records.clear()
        self.parser.Parse(b"", True)
        yield from self.records


def documents(decoded, form, base, limits):
    if form == "text-v1":
        raw = bytearray()
        for chunk in decoded:
            check_size(len(raw) + len(chunk), limits.record_bytes)
            limits.reserve(8 * (len(raw) + len(chunk)))
            raw.extend(chunk)
        text = normalize_lines(raw.decode("utf-8"))
        if not blank(text):
            yield 0, base, text
    elif form == "mediawiki-v1":
        yield from MediaWiki(limits).documents(decoded)
    elif form == "json-v1":
        yield from json_documents(JSONInput(decoded, limits), base)
    else:
        yield from json_documents(line_rows(decoded, limits), base, form == "trees-v1")


def file_documents(root, row, budget, result, *, chunk_size=CHUNK, batch_size=128):
    if type(chunk_size) is not int or chunk_size <= 0:
        raise ValueError("the fetched read chunk must be positive")
    meter = budget.file(row["bytes"])
    meter.reserve((900_000 * 4 if row["codec"] == "bzip2-v1" else 65536) + 2 * chunk_size)
    records = hashlib.sha256()
    count = 0
    try:
        path = checked_directory(Path(root))
        for part in row["path"].split("/")[:-1]:
            path = checked_directory(path / part)
        path /= row["path"].rsplit("/", 1)[-1]
        form = row["format"]
        with open_regular(path) as handle:
            stored = StoredFile(path, row, handle, meter)
            decoded = Decoded(stored, row["codec"], meter, chunk_size)
            extra = {}
            if form == "parquet-v1":
                from fetched_parquet import parquet_documents

                rows = parquet_documents(stored, row["column"], meter, path.name, batch_size, extra)
            else:
                rows = documents(decoded, form, path.name, budget)
            for position, name, text in rows:
                check_size(position, (1 << 64) - 1)
                if not name or "\0" in name:
                    malformed()
                name_bytes, text_bytes = frame_string(name), frame_string(text)
                check_size(len(name_bytes) + len(text_bytes) - 16, budget.record_bytes)
                records.update(position.to_bytes(8, "little"))
                records.update(name_bytes)
                records.update(text_bytes)
                count += 1
                yield position, name, text
            digest = stored.checked()
    except FetchedError:
        raise
    except RecursionError:
        raise FetchedError("limit-exceeded") from None
    except (UnicodeError, ValueError, expat.ExpatError):
        malformed()
    except OSError:
        raise FetchedError("unavailable") from None
    result.update(row, digest=digest, result={"members": decoded.members, "decoded_bytes": decoded.size,
                  "decoded_sha256": decoded.hash.hexdigest(), "records": count,
                  "records_sha256": records.hexdigest(), **extra})
