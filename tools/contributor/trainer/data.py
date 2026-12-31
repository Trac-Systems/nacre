"""Checked token streams and record-aware windows for the local trainer."""
from bisect import bisect_right
from contextlib import contextmanager
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys

import numpy as np

import edit

sys.path.append(str(Path(__file__).resolve().parents[1] / "data"))
from export_catalog import TOKENIZER_ID, json_line
from fetch import verified_fetched
from teacher_sources import Registry, parse_json

VOCABULARY = 154880
SOURCE_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}")
DIGEST = re.compile(r"[0-9a-f]{64}")


class Refused(Exception):
    """A plan or input the trainer will not guess about (exit code 2)."""


@contextmanager
def open_input(path, limit=None, pinned=False, *, reserve=None, private=False):
    """Pin one descriptor, check its byte limit before allocation and verify after use."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        original = None
        if pinned or private:
            original = os.lstat(path)
            if not stat.S_ISREG(original.st_mode):
                raise Refused("input is not a regular, single-link file")
            flags |= getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode) or (original is not None and
                    (before.st_nlink != 1 or not os.path.samestat(original, before))):
                raise Refused("input is not a regular, single-link file")
            if private and (before.st_uid != os.getuid() or before.st_mode & 0o077):
                raise Refused("checkpoint file is not private")
            if limit is not None and before.st_size > limit:
                raise Refused("input exceeds its byte limit")
            if reserve is not None:
                reserve(before.st_size)
            yield handle, before.st_size
            after = os.fstat(handle.fileno())
            if ((before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                    (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                raise Refused("input changed while it was read")
    except OSError as error:
        raise Refused(f"input file unavailable ({error.strerror})") from None


def read_file(path, limit=None, pinned=False, *, reserve=None, private=False):
    with open_input(path, limit, pinned, reserve=reserve, private=private) as (handle, size):
        raw = handle.read(size + 1)
        if len(raw) != size:
            raise Refused("input changed while it was read")
        return raw


def read_json(path, limit=None, pinned=False, *, reserve=None, private=False):
    raw = read_file(path, limit, pinned, reserve=reserve, private=private)

    def object_pairs(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("duplicate key")
        return value

    try:
        value = json.loads(raw, object_pairs_hook=object_pairs)
    except (ValueError, UnicodeError):
        raise Refused("malformed input metadata") from None
    if not isinstance(value, dict):
        raise Refused("input metadata must be an object")
    return value, raw


def check_digest(raw, expected, what):
    value = hashlib.sha256(raw).hexdigest()
    if not isinstance(expected, str) or expected != value:
        raise Refused(f"{what} digest differs from its pin")
    return value


def read_tokens(path, limit=None, pinned=False, *, reserve=None):
    raw = read_file(path, limit, pinned, reserve=reserve)
    if len(raw) % 4:
        raise Refused("token file length is not a multiple of 4")
    tokens = np.frombuffer(raw, dtype="<u4")
    if tokens.size and int(tokens.max()) >= VOCABULARY:
        raise Refused("token ID outside the vocabulary")
    return tokens, raw


def index_path(path):
    return os.path.splitext(path)[0] + ".idx"


def read_index(path, count, required=False, pinned=False, *, reserve=None, limit=None):
    if not required and not os.path.lexists(path):
        offsets = np.array([0, count], dtype="<u8")
        return offsets, None
    cap = 8 * (count + 1)
    raw = read_file(path, min(cap, limit) if limit is not None else cap, pinned, reserve=reserve)
    if len(raw) < 16 or len(raw) % 8:
        raise Refused("record index is incomplete")
    offsets = np.frombuffer(raw, dtype="<u8")
    if offsets[0] != 0 or offsets[-1] != count or np.any(offsets[1:] <= offsets[:-1]):
        raise Refused("record index must increase strictly from zero to the token count")
    return offsets, raw


def source_registry(directory):
    registry, _ = read_json(os.path.join(directory, "sources.json"), 2 << 20, pinned=True)
    records = registry.get("sources")
    if type(registry.get("version")) is not int or registry["version"] != 1 or not isinstance(records, list):
        raise Refused("invalid source registry")
    return records


POLICY_ORIGINS = ("teacher", "starter", "proposed-by-agent")


def read_policy(directory):
    """The standing source policy as preparation reads it, or None if malformed.

    Returns (casefolded licenses, origins, max_bytes or None). An absent
    max_bytes means no size cap; a present one must be a positive integer."""
    try:
        value, _ = read_json(os.path.join(directory, "source-policy.json"), 2 << 20, pinned=True)
    except (Refused, OSError, ValueError):
        return None
    if type(value.get("version")) is not int or value["version"] != 1 or set(value) - {
            "version", "licenses", "origins", "max_bytes"}:
        return None
    licenses = value.get("licenses")
    origins = value.get("origins", ["starter", "proposed-by-agent"])
    size = value.get("max_bytes")
    if (not isinstance(licenses, list) or not licenses
            or not all(isinstance(item, str) and item.strip() and len(item) <= 64 for item in licenses)
            or not isinstance(origins, list) or not all(item in POLICY_ORIGINS for item in origins)
            or ("max_bytes" in value and (type(size) is not int or size < 1))):
        return None
    return {item.casefold() for item in licenses}, set(origins), size


def verify_approval(directory, source, entry, records=None):
    if records is None:
        records = source_registry(directory)
    matches = [r for r in records if isinstance(r, dict) and r.get("id") == source]
    if len(matches) != 1:
        raise Refused("source approval is absent or ambiguous")
    record = matches[0]
    if (record.get("status") != "approved" or record.get("origin") != "teacher"
            or record.get("url") != "local:" + source or record.get("revision") != entry["revision"]
            or not isinstance(record.get("license"), str) or not record["license"]
            or record.get("license") != entry["license"]
            or type(record.get("size_bytes")) is not int or record["size_bytes"] <= 0):
        raise Refused("teacher approval changed")
    decision = record.get("decided_by")
    if decision == "policy":
        policy = read_policy(directory)
        if policy is None:
            raise Refused("standing source policy no longer covers the teacher source")
        licenses, origins, cap = policy
        if ("teacher" not in origins or entry["license"].casefold() not in licenses
                or cap is not None and cap < record["size_bytes"]):
            raise Refused("standing source policy no longer covers the teacher source")
    elif decision != "human":
        raise Refused("teacher source has no recorded approval")
    return {k: record.get(k) for k in ("revision", "license", "size_bytes", "decided_by", "decided_at",
                                      "provenance_sha256")}


class Sources:
    def __init__(self, path, node=None, strict=False, limits=None, reserve=None, selected=None):
        if not path:
            raise Refused("no sources file (--sources or NACRE_TRAINER_SOURCES)")
        value, self.raw = read_json(path, 2 << 20)
        if type(value.get("version")) is not int or value["version"] != 1 or not isinstance(value.get("sources"), dict):
            raise Refused("sources file version or shape")
        if value.get("mode") not in (None, "teacher", "fetched"):
            raise Refused("unknown source mode")
        self.base = os.path.dirname(os.path.abspath(path))
        self.entries = value["sources"]
        selected = self.entries if selected is None else selected
        self.teacher = value.get("mode") == "teacher" or any(
            isinstance(self.entries.get(s), dict) and self.entries[s].get("kind") == "teacher" for s in selected)
        self.fetched = value.get("mode") == "fetched"
        if self.fetched and (self.teacher or value.get("teacher_dir") is not None
                             or not isinstance(value.get("heldout"), dict)):
            raise Refused("fetched snapshot requires only fetched sources and a frozen benchmark")
        self.strict = strict or self.teacher or self.fetched
        if self.strict and read_file(path, 2 << 20, pinned=True) != self.raw:
            raise Refused("selected source snapshot changed while it was read")
        self.heldout = value.get("heldout")
        self.steering = value.get("steering")
        self.registry = os.path.join(node, "contributor") if node else None
        self.teacher_dir = self.path(value.get("teacher_dir")) if self.teacher else None
        self.fetched_dir = self.path(value.get("fetched_dir")) if self.fetched else None
        if self.fetched and not self.registry:
            raise Refused("fetched snapshot requires the approved source registry")
        self.limits = limits or {}
        self.reserve = reserve
        self.check = lambda: None
        if self.registry and os.path.lexists(os.path.join(self.registry, "sources.json")):
            registered = source_registry(self.registry)
            if not self.teacher and any(isinstance(r, dict) and r.get("origin") == "teacher"
                                        and r.get("id") in selected for r in registered):
                raise Refused("registered teacher sources require a bound teacher snapshot")

    def binding_digest(self, selected):
        snapshot = {"version": 1, "teacher": self.teacher, "teacher_dir": self.teacher_dir,
                    "heldout": self.heldout, "steering": self.steering,
                    "sources": [(source, self.entries.get(source)) for source in selected]}
        if self.fetched:
            snapshot.update(mode="fetched", fetched_dir=self.fetched_dir)
        return hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def path(self, path):
        if not isinstance(path, str) or not path:
            raise Refused("source path is missing")
        return os.path.join(self.base, path)

    def verify_teacher_files(self, source, approval, provenance, *, attested=False):
        if not isinstance(source, str) or not SOURCE_ID.fullmatch(source):
            raise Refused("invalid teacher source ID")
        directory = os.path.join(self.teacher_dir, source)
        if os.path.islink(self.teacher_dir) or os.path.islink(directory):
            raise Refused("teacher input root or shard is a link")
        size = approval["size_bytes"]
        with open_input(os.path.join(directory, "data.jsonl"), size, pinned=True) as (source_file, length):
            if length != size:
                raise Refused("teacher source bytes differ from the approved length")
            digest = hashlib.sha256()
            read = 0
            if self.reserve:
                self.reserve(min(length, 1 << 20))
            while chunk := source_file.read(1 << 20):
                self.check()
                read += len(chunk)
                digest.update(chunk)
            if read != size or digest.hexdigest() != approval["revision"]:
                raise Refused("teacher revision digest differs from its pin")
        if approval.get("provenance_sha256") is not None and provenance != approval["provenance_sha256"]:
            raise Refused("teacher provenance differs from the registry pin")
        provenance_raw = read_file(os.path.join(directory, "provenance.json"),
                                   self.limits.get("ref_bytes", edit.LIMITS["ref_bytes"]), pinned=True,
                                   reserve=self.reserve)
        check_digest(provenance_raw, provenance, "teacher provenance")
        if attested:
            pin = {key: approval[key] for key in ("revision", "license", "size_bytes")}
            try:
                registry = Registry(os.path.join(self.registry, "sources.json"))
                current = registry.approval(source)
                if any(current.get(key) != value for key, value in pin.items()):
                    raise ValueError("teacher approval changed during provenance verification")
                registry.attests(source, pin | {"provenance_sha256": provenance})
            except (OSError, ValueError) as error:
                raise Refused("teacher provenance lacks its verified registration binding") from error
        return provenance_raw

    def retained_teacher_runs(self, provenance_raw, names):
        model, = names
        ident = model["model"]
        provenance = parse_json(provenance_raw)
        if provenance["teacher"][0]["model"] != ident:
            raise Refused("retained teacher model differs from its pinned provenance")
        journal = Path(self.registry) / ".teacher-requests"
        if not journal.is_dir() or journal.is_symlink():
            raise Refused("retained teacher request evidence is unavailable")
        runs = {}
        requests = provenance.get("requests", provenance.get("attempts"))
        for request_id in model["request_ids"]:
            if not isinstance(requests, dict) or request_id not in requests:
                raise Refused("retained teacher request evidence is missing")
            job_pin, reply_pin = requests[request_id]
            if any(not isinstance(pin, str) or not DIGEST.fullmatch(pin) for pin in (job_pin, reply_pin)):
                raise Refused("teacher request evidence lacks its pinned digest")
            job, job_raw = read_json(journal / (job_pin + ".job"), self.limits.get("ref_bytes", edit.LIMITS["ref_bytes"]),
                                     pinned=True, reserve=self.reserve)
            reply, reply_raw = read_json(journal / (reply_pin + ".reply"), self.limits.get("ref_bytes", edit.LIMITS["ref_bytes"]),
                                     pinned=True, reserve=self.reserve)
            check_digest(job_raw, job_pin, "teacher request")
            check_digest(reply_raw, reply_pin, "teacher reply")
            request = job["job"]
            if (job["role"] != "teacher" or request["mode"] != "batch" or request["public_provenance"] is not True
                    or request["chat"]["model"] != ident or reply["model"] != ident or reply["request_id"] != request_id):
                raise Refused("retained request differs from the verified teacher provenance")
            runs.setdefault(request["run"], []).append(
                {"step": request["step"], "request_id": request_id, "digest": reply_pin})
        return [{"run": run, "model": ident, "steps": steps} for run, steps in runs.items()]

    def verify_fetched_source(self, source, pin):
        if not isinstance(source, str) or not SOURCE_ID.fullmatch(source):
            raise Refused("invalid fetched source ID")
        try:
            registry = Registry(os.path.join(self.registry, "sources.json"))
            record, digest = verified_fetched(Path(self.fetched_dir) / source, registry, check=self.check)
        except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
            raise Refused(f"fetched source {source} has invalid approval or pin evidence") from error
        if (pin.get("fetched_sha256") != digest or pin.get("revision") != record["revision"]
                or pin.get("license") != record["license"]):
            raise Refused("fetched source revision, license or evidence changed")
        return record["approval"]

    def fetched_ready(self, path, source):
        heldout = Path(self.path(self.heldout.get("path")))
        train = Path(path)
        if (heldout.name != "heldout.bin" or heldout.parent.name != "heldout"
                or train.name != f"{source}.bin" or train.parent.name != "train"
                or train.parent.parent != heldout.parent.parent
                or any(directory.is_symlink() for directory in (train.parent, heldout.parent, train.parent.parent))):
            raise Refused("prepared stream and frozen benchmark must share their prepared root")

    def load(self, source, *, indexed=False):
        entry = self.entries.get(source)
        if not isinstance(entry, dict):
            raise Refused(f"unknown data source {source}")
        if set(entry) - {"path", "license", "locator", "note", "kind", "revision",
                         "sha256", "index_sha256", "sidecar_sha256", "recipe_input"}:
            raise Refused("unsupported source field")
        if not isinstance(entry.get("license"), str) or not entry["license"]:
            raise Refused("source license is missing")
        path = self.path(entry.get("path"))
        sidecar_path = os.path.splitext(path)[0] + ".json"
        has_sidecar = os.path.lexists(sidecar_path)
        sidecar = {}
        if has_sidecar or self.teacher or self.fetched:
            sidecar, sidecar_raw = read_json(sidecar_path, self.limits.get("ref_bytes", edit.LIMITS["ref_bytes"]),
                                             pinned=self.strict, reserve=self.reserve)
        teacher = self.teacher or entry.get("kind") == "teacher" or sidecar.get("kind") == "teacher"
        if teacher and (not self.teacher or entry.get("kind") != "teacher" or sidecar.get("kind") != "teacher"):
            raise Refused("teacher source requires a bound teacher snapshot")
        if ((entry.get("kind") == "fetched") != self.fetched
                or self.fetched and sidecar.get("kind") != "fetched"):
            raise Refused("fetched source requires a bound fetched snapshot")
        approval = None
        if self.fetched:
            if (self.heldout.get("generation") != sidecar.get("heldout_generation")
                    or not isinstance(sidecar.get("heldout_generation"), str)
                    or not DIGEST.fullmatch(sidecar["heldout_generation"])
                    or entry.get("revision") != sidecar.get("revision") or entry["license"] != sidecar.get("license")
                    or sidecar.get("source") != source or sidecar.get("version") != 1
                    or sidecar.get("transform") != 1 or sidecar.get("tokenizer") != TOKENIZER_ID
                    or not isinstance(sidecar.get("catalog"), str) or not DIGEST.fullmatch(sidecar["catalog"])):
                raise Refused("prepared fetched sidecar has a stale generation, license or input binding")
            check_digest(sidecar_raw, entry.get("sidecar_sha256"), "source sidecar")
            self.fetched_ready(path, source)
            approval = self.verify_fetched_source(source, sidecar)
        if teacher:
            revision = entry.get("revision")
            if (not self.registry or not isinstance(revision, str) or not DIGEST.fullmatch(revision)
                    or sidecar.get("revision") != revision or sidecar.get("license") != entry["license"]):
                raise Refused("teacher source lacks its approved revision and license")
            check_digest(sidecar_raw, entry.get("sidecar_sha256"), "source sidecar")
            approval = verify_approval(self.registry, source, entry)
            provenance_raw = self.verify_teacher_files(
                source, approval, sidecar.get("provenance_sha256"), attested="files" in sidecar)
        # Only a staged review references the stream as an object. Local
        # training inputs still reserve the actual buffers against the budget.
        limit = self.limits.get("ref_bytes", edit.LIMITS["ref_bytes"]) if teacher or self.fetched else None
        tokens, raw = read_tokens(path, limit, pinned=self.strict, reserve=self.reserve)
        sha = hashlib.sha256(raw).hexdigest()
        if self.strict and sha != entry.get("sha256"):
            raise Refused("prepared stream digest differs from its pin")
        ref = {"source": source, "content_hash": edit.recipe_input_hash(raw).hex(), "sha256": sha,
               "license": entry["license"], "tokens": int(tokens.size), "bytes": len(raw)}
        if "recipe_input" in entry and entry["recipe_input"] != ref["content_hash"]:
            raise Refused("recipe input digest differs from the prepared stream bytes")
        if entry.get("locator") and not (teacher or self.fetched):
            ref["locator"] = entry["locator"]
        if not indexed and not self.fetched:
            return tokens, ref
        idx = index_path(path)
        required = self.strict and (teacher or self.fetched or "index_sha256" in entry)
        offsets, raw_idx = read_index(idx, len(tokens), required=required, pinned=self.strict,
                                      reserve=self.reserve, limit=limit)
        if raw_idx is not None:
            ref["index_sha256"] = hashlib.sha256(raw_idx).hexdigest()
        if self.strict and ref.get("index_sha256") != entry.get("index_sha256"):
            raise Refused("record index digest differs from its pin")
        if self.fetched:
            file_bindings = {"bin": {"bytes": len(raw), "sha256": sha},
                             "idx": {"bytes": len(raw_idx), "sha256": ref["index_sha256"]}}
            records = sidecar.get("records")
            if (sidecar.get("files") != file_bindings or sidecar.get("tokens") != len(tokens)
                    or sidecar.get("documents") != len(offsets) - 1
                    or not isinstance(records, list) or len(records) != len(offsets) - 1
                    or not matches_records(records, offsets)):
                raise Refused("fetched stream or index differs from its retained record binding")
            ref.update(approval=approval, sidecar_sha256=entry["sidecar_sha256"],
                       fetched_sha256=sidecar["fetched_sha256"])
        if teacher:
            files = sidecar.get("files") or {"bin": {"sha256": sidecar.get("sha256")},
                                             "idx": {"sha256": sidecar.get("index_sha256")}}
            if (sidecar.get("tokens") != len(tokens) or sidecar.get("documents") != len(offsets) - 1
                    or files["bin"].get("sha256") != sha or files["idx"].get("sha256") != ref["index_sha256"]
                    or not isinstance(self.heldout, dict)
                    or sidecar.get("heldout_generation") != (self.heldout.get("generation")
                                                           or self.heldout.get("manifest_sha256"))):
                raise Refused("teacher sidecar differs from the prepared streams or held-out generation")
            names = sidecar.get("teacher")
            runs = sidecar.get("runs")
            if "files" in sidecar:
                runs = self.retained_teacher_runs(provenance_raw, names)
            ref.update({"approval": approval, "sidecar_sha256": entry["sidecar_sha256"],
                        "teacher": names, "runs": runs})
        return (tokens, offsets, ref) if indexed else (tokens, ref)

    def open_heldout(self):
        if self.teacher and not isinstance(self.heldout, dict):
            raise Refused("teacher sources require a frozen held-out binding")
        if self.heldout is not None:
            if not isinstance(self.heldout, dict):
                raise Refused("invalid held-out binding")
            path = self.path(self.heldout.get("path"))
            tokens, offsets, binding = read_heldout(path, self.heldout, self.teacher, reserve=self.reserve,
                                                   fetched=self.fetched, limit=self.limits.get("ref_bytes"))
            if self.fetched:
                for source, pin in binding["source_pins"].items():
                    self.verify_fetched_source(source, pin)
            if self.teacher:
                revisions = binding["source_revisions"]
                records = source_registry(self.registry)
                for source, revision in revisions.items():
                    record = next((r for r in records if isinstance(r, dict) and r.get("id") == source), {})
                    approval = verify_approval(self.registry, source, {"revision": revision,
                                                                       "license": record.get("license")}, records)
                    pin = binding.get("source_pins", {}).get(source, {})
                    if pin and (pin.get("license") != approval["license"]
                                or pin.get("size_bytes") != approval["size_bytes"]):
                        raise Refused("frozen teacher approval differs from its source pin")
                    self.verify_teacher_files(source, approval, pin.get("provenance_sha256")
                                              or approval.get("provenance_sha256"), attested=bool(pin))
            return tokens, offsets, binding
        return None, None, None

    def verify_heldout(self):
        return self.open_heldout()[2]


class PairPool:
    """An indexed range of pairs, without copying tokens or crossing records."""

    def __init__(self, tokens, offsets, lo, hi):
        self.tokens = tokens
        left = np.maximum(offsets[:-1], lo)
        right = np.minimum(offsets[1:], hi)
        keep = right > left + 1
        self.starts = left[keep]
        self.ends = np.cumsum(right[keep] - self.starts - 1, dtype=np.uint64)
        self.count = int(self.ends[-1]) if len(self.ends) else 0

    def window(self, at, size):
        if not 0 <= at < self.count or not 1 <= size <= self.count - at:
            raise ValueError("pair window out of range")
        result = []
        record = bisect_right(self.ends, at)
        while size:
            offset = at - (int(self.ends[record - 1]) if record else 0)
            start = int(self.starts[record]) + offset
            take = min(size, int(self.ends[record]) - at)
            result.append(self.tokens[start:start + take + 1])
            size -= take
            at += take
            record += 1
        return tuple(result)


def source_pools(tokens, offsets):
    cut = max(0, len(tokens) - max(2, (len(tokens) + 19) // 20))
    return cut, PairPool(tokens, offsets, 0, cut), PairPool(tokens, offsets, cut, len(tokens))


class IndexedMixture:
    """Seeded weighted sampling on record-preserving pair windows."""

    def __init__(self, streams, indices, weights, length, seed):
        self.length = length
        self.seed = seed
        self.weights = [Fraction(w) for w in weights]
        self.pools = [[], []]
        self.train_end = []
        self.assigned = [0] * len(streams)
        self.position = 0
        self.streams = streams
        for tokens, offsets in zip(streams, indices, strict=True):
            cut, train, valid = source_pools(tokens, offsets)
            if train.count < length or not valid.count:
                raise Refused(f"source has {train.count} training and {valid.count} validation pairs; "
                              f"needs {length} and 1")
            self.train_end.append(cut)
            self.pools[0].append(train)
            self.pools[1].append(valid)

    @property
    def seen(self):
        return np.unique(np.concatenate([s[:cut] for s, cut in zip(self.streams, self.train_end, strict=True)]))

    def frequencies(self, vocabulary, check=lambda: None):
        counts = np.zeros(vocabulary, dtype=np.int64)
        for pool in self.pools[0]:
            previous = 0
            for start, end in zip(pool.starts, pool.ends, strict=True):
                count = int(end) - previous + 1
                previous = int(end)
                start = int(start)
                for pos in range(start, start + count, 65536):
                    check()
                    block = pool.tokens[pos:min(pos + 65536, start + count)]
                    if int(block.max()) >= vocabulary:
                        raise Refused("training token outside the parent vocabulary")
                    counts += np.bincount(block, minlength=vocabulary)
        return counts

    def _location(self, split, at, assigned):
        source = min(range(len(assigned)), key=lambda j: (1 + assigned[j]) / self.weights[j])
        payload = struct.pack("<IBII", self.seed, split, at, source)
        sample = int.from_bytes(hashlib.sha256(payload).digest()[:8], "little")
        assigned[source] += 1
        pool = self.pools[split][source]
        size = min(self.length, pool.count)
        return source, sample % (pool.count - size + 1), size

    def _sample(self, split, at, assigned):
        source, start, size = self._location(split, at, assigned)
        return self.pools[split][source].window(start, size)

    def fixed(self, count, split="valid"):
        assigned = [0] * len(self.weights)
        return [self._sample(int(split == "valid"), i, assigned) for i in range(count)]

    def fixed_validation(self, count):
        assigned = [0] * len(self.weights)
        locations = [list(self._location(1, i, assigned)) for i in range(count)]
        windows = [self.pools[1][source].window(start, size) for source, start, size in locations]
        return windows, locations

    def batch(self, count):
        rows = [self._sample(0, self.position + i, self.assigned) for i in range(count)]
        self.position += count
        return rows


def matches_records(records, offsets):
    previous = -1
    for at, record in enumerate(records):
        if (not isinstance(record, dict) or type(record.get("line")) is not int or record["line"] <= previous
                or not isinstance(record.get("doc"), str) or not record["doc"] or "\0" in record["doc"]
                or type(record.get("tokens")) is not int or record["tokens"] != offsets[at + 1] - offsets[at]):
            return False
        previous = record["line"]
    return True


def read_heldout(path, expected=None, teacher=False, reserve=None, *, fetched=False, limit=None):
    tokens, raw = read_tokens(path, limit, pinned=bool(expected), reserve=reserve)
    offsets, idx = read_index(index_path(path), len(tokens), required=bool(expected), pinned=bool(expected),
                              reserve=reserve, limit=limit)
    binding = {"content_hash": edit.recipe_input_hash(raw).hex(), "sha256": hashlib.sha256(raw).hexdigest(),
               "tokens": len(tokens)}
    if idx is not None:
        binding["index_sha256"] = hashlib.sha256(idx).hexdigest()
    manifest_path = os.path.join(os.path.dirname(path), "manifest.json")
    if expected or os.path.lexists(manifest_path):
        manifest, metadata = read_json(manifest_path, limit, pinned=bool(expected), reserve=reserve)
        teacher_manifest = manifest.get("origin") == "teacher" or manifest.get("built_from") == "teacher"
        if teacher_manifest and not (expected and teacher and manifest.get("origin") == "teacher"):
            raise Refused("teacher held-out set requires a frozen teacher binding")
        if teacher and not teacher_manifest:
            raise Refused("teacher mode requires a teacher held-out set")
        binding["manifest_sha256"] = hashlib.sha256(metadata).hexdigest()
        counts = manifest.get("heldout")
        if expected and (not isinstance(counts, dict) or counts.get("tokens") != len(tokens)
                         or counts.get("documents") != len(offsets) - 1):
            raise Refused("held-out manifest counts differ from the frozen files")
        if fetched or teacher and "sources" in manifest:
            pins = manifest.get("sources")
            generation = manifest.get("generation")
            files = {"bin": {"bytes": len(raw), "sha256": binding["sha256"]},
                     "idx": {"bytes": len(idx), "sha256": binding["index_sha256"]}}
            if (manifest.get("version") != 1 or manifest.get("origin") != ("fetched" if fetched else "teacher")
                    or manifest.get("tokenizer") != TOKENIZER_ID or not isinstance(manifest.get("catalog"), str)
                    or not DIGEST.fullmatch(manifest["catalog"])
                    or generation != hashlib.sha256(json_line({k: v for k, v in manifest.items()
                                                               if k != "generation"})).hexdigest()
                    or expected.get("generation") != generation or manifest.get("files") != files
                    or not isinstance(pins, dict) or not pins or any(
                        not SOURCE_ID.fullmatch(source) or not isinstance(pin, dict) for source, pin in pins.items())):
                raise Refused("held-out generation lacks verified file and source pins")
            if fetched and manifest.get("transform") != 1:
                raise Refused("unsupported fetched held-out transform")
            items, keys = counts.get("items"), counts.get("keys")
            if (not isinstance(items, list) or len(items) != len(offsets) - 1
                    or not isinstance(keys, list) or not all(isinstance(key, str) for key in keys)
                    or counts.get("targets") != len(tokens) - (len(offsets) - 1)):
                raise Refused("invalid frozen held-out record inventory")
            key_set = set(keys)
            seen_sources = set()
            previous = ("", -1)
            for i, item in enumerate(items):
                if (not isinstance(item, dict) or not isinstance(item.get("source"), str)
                        or item["source"] not in pins or type(item.get("line")) is not int):
                    raise Refused("invalid frozen held-out record")
                source, line = item["source"], item["line"]
                if (source, line) <= previous:
                    raise Refused("invalid frozen held-out record order")
                seen_sources.add(source)
                if (not matches_records([item], offsets[i:i + 2]) or not isinstance(item.get("key"), str)
                        or item["key"] not in key_set or item["tokens"] < 13):
                    raise Refused("frozen held-out records differ from the index")
                previous = (source, line)
            if seen_sources != set(pins) or keys != sorted({item["key"] for item in items}) or len(keys) != len(items):
                raise Refused("frozen held-out keys or sources differ from the inventory")
            binding.update(generation=generation, source_pins=pins)
        if teacher:
            revisions = ({source: pin.get("revision") for source, pin in binding["source_pins"].items()}
                         if "source_pins" in binding else manifest.get("source_revisions"))
            if not isinstance(revisions, dict) or not revisions or any(
                    not SOURCE_ID.fullmatch(source) or not isinstance(revision, str) or not DIGEST.fullmatch(revision)
                    for source, revision in revisions.items()):
                raise Refused("teacher held-out set lacks source revision pins")
            binding["source_revisions"] = revisions
    if expected and any(not expected.get(key) or binding.get(key) != expected[key]
                        for key in ("sha256", "index_sha256", "manifest_sha256")):
        raise Refused("held-out files differ from their frozen generation")
    binding["targets"] = len(tokens) - (len(offsets) - 1)
    return tokens, offsets, binding


class HeldoutWindows:
    def __init__(self, pool, count, length):
        self.pool, self.count, self.length = pool, count, length

    def __len__(self):
        return self.count

    def __iter__(self):
        for i in range(self.count):
            yield self.pool.window(i * self.length, self.length)


def heldout_windows(path, length, count, expected=None, teacher=False, reserve=None, *, fetched=False, limit=None):
    """Take distinct targets once in file order, resetting at every record and window."""
    if not 2 <= length <= 2048 or not 1 <= count <= 100000:
        raise Refused("held-out length must be 2..2048 and window count 1..100000")
    tokens, offsets, binding = read_heldout(path, expected, teacher, reserve, fetched=fetched, limit=limit)
    pool = PairPool(tokens, offsets, 0, len(tokens))
    windows = min(count, pool.count // length)
    if not windows:
        raise Refused(f"held-out set has {pool.count} targets, fewer than one {length}-target window")
    return HeldoutWindows(pool, windows, length), binding


SHINGLE = 13
EXCLUSION_ROWS = 65536


def shingles(tokens, offsets, check):
    """Hash complete within-record runs, for a prefilter followed by exact comparison."""
    for lo, hi in zip(offsets[:-1], offsets[1:], strict=True):
        for start in range(int(lo), int(hi) - SHINGLE + 1, EXCLUSION_ROWS):
            check()
            n = min(EXCLUSION_ROWS, int(hi) - SHINGLE + 1 - start)
            keys = np.zeros(n, dtype=np.uint64)
            for i in range(SHINGLE):
                keys *= 154881
                keys += tokens[start + i:start + i + n] + 1
            yield start, keys


def check_exclusion(held_tokens, held_offsets, streams, indices, check=lambda: None):
    """Guard against accidental reuse of any frozen record or token run."""
    short = {held_tokens[int(lo):int(hi)].tobytes() for lo, hi in zip(
        held_offsets[:-1], held_offsets[1:], strict=True) if hi - lo < SHINGLE}
    count = int(np.maximum(held_offsets[1:] - held_offsets[:-1], SHINGLE - 1).sum()) - (
        (len(held_offsets) - 1) * (SHINGLE - 1))
    runs = np.empty(count, dtype=[("key", "<u8"), ("at", "<u8")])
    cursor = 0
    for start, keys in shingles(held_tokens, held_offsets, check):
        runs["key"][cursor:cursor + len(keys)] = keys
        runs["at"][cursor:cursor + len(keys)] = np.arange(start, start + len(keys), dtype=np.uint64)
        cursor += len(keys)
    runs.sort(order="key")
    keys = np.ascontiguousarray(runs["key"])
    for tokens, offsets in zip(streams, indices, strict=True):
        for lo, hi in zip(offsets[:-1], offsets[1:], strict=True):
            if hi - lo < SHINGLE and tokens[int(lo):int(hi)].tobytes() in short:
                raise Refused("a selected training record occurs in the frozen held-out set")
        for start, hashed in shingles(tokens, offsets, check):
            left = keys.searchsorted(hashed)
            right = keys.searchsorted(hashed, side="right")
            for j in np.flatnonzero(left != right):
                source_start = start + int(j)
                for pos in runs["at"][left[j]:right[j]]:
                    target_start = int(pos)
                    if np.array_equal(tokens[source_start:source_start + SHINGLE],
                                      held_tokens[target_start:target_start + SHINGLE]):
                        raise Refused("a selected training record shares held-out tokens")
