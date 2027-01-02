"""Bindings for verified data in a prepared generation and a training attempt."""

import hashlib
import json
import os
import re
import stat
import struct
import unicodedata
from decimal import Decimal, InvalidOperation
from pathlib import Path

from . import distill, evidence, plan, sources, store

HASH = re.compile(r"[0-9a-f]{64}")
REF_BYTES = 1 << 30  # 04 RefBytes at the initial settings.
TEXT_BYTES = 256
RECIPE_BYTES = 65536
MAX_INDEX_BYTES = REF_BYTES  # 04 RefBytes applies to reviewed objects.


def hash_ok(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def varint(number):
    data = bytearray()
    while number >= 128:
        data.append((number & 127) | 128)
        number >>= 7
    data.append(number)
    return bytes(data)


def recipe_input_hash(path, expected=None):
    """04 recipe-input over NBE(version, exact prepared bytes)."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077 or not 0 < info.st_size <= REF_BYTES):
            raise ValueError("the recipe input is not a private prepared stream")
        checksum = hashlib.sha256()

        def pieces():
            yield b"\x01\x00" + varint(info.st_size)
            remaining = info.st_size
            while remaining:
                chunk = handle.read(min(remaining, 1 << 20))
                if not chunk:
                    raise ValueError("the recipe input changed during reading")
                remaining -= len(chunk)
                checksum.update(chunk)
                yield chunk
            latest = os.fstat(handle.fileno())
            if handle.read(1) or latest.st_ctime_ns != info.st_ctime_ns or latest.st_mtime_ns != info.st_mtime_ns:
                raise ValueError("the recipe input changed during reading")

        context = "nacre/v1/recipe-input"
        if evidence.blake3 is None:
            result = evidence.blake3_py.derive_key_stream_hex(context, pieces())
        else:
            digest = evidence.blake3.blake3(derive_key_context=context)
            for piece in pieces():
                digest.update(piece)
            result = digest.hexdigest()
        if expected is not None and checksum.hexdigest() != expected:
            raise ValueError("the prepared stream differs from the recipe input pin")
        return result


def checked_file(path, limit=None, *, keep=False, private=True):
    """Stream a single-link artifact. Only bounded reads may keep the bytes."""
    if keep and limit is None:
        raise ValueError("buffered reads require a limit")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    digest = hashlib.sha256()
    data = bytearray() if keep else None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size <= 0
                or (limit is not None and info.st_size > limit)
                or private and (info.st_uid != os.geteuid() or info.st_mode & 0o077)):
            raise ValueError("unsafe or empty prepared artifact")
        remaining = info.st_size
        while remaining:
            chunk = handle.read(min(remaining, 1 << 20))
            if not chunk:
                raise ValueError("truncated prepared artifact")
            remaining -= len(chunk)
            digest.update(chunk)
            if keep:
                data.extend(chunk)
        after = os.fstat(handle.fileno())
        if handle.read(1) or after.st_mtime_ns != info.st_mtime_ns or after.st_ctime_ns != info.st_ctime_ns:
            raise ValueError("prepared artifact changed during read")
    return {"sha256": digest.hexdigest(), "bytes": info.st_size}, data


def export_stamp(directory):
    """Check the trainer's export index and pin the files it names."""
    if not isinstance(directory, str) or not os.path.isabs(directory) or not distill.valid_root(directory):
        raise ValueError("the model export directory is not private")
    index = os.path.join(directory, "model.safetensors.index.json")
    checksum = None
    if os.path.lexists(index):
        info, raw = checked_file(index, REF_BYTES, keep=True)
        checksum = info["sha256"]
        names = sorted(set(store.decode_json(raw)["weight_map"].values()))
    else:
        names = sorted(name for name in os.listdir(directory) if name.endswith(".safetensors"))
    if not names:
        raise ValueError("the model export contains no tensors")
    files = {}
    for name in names:
        if not isinstance(name, str) or os.path.basename(name) != name or not name.endswith(".safetensors"):
            raise ValueError("the model export index escaped its directory")
        info = os.lstat(os.path.join(directory, name))
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size <= 0):
            raise ValueError("unsafe model export file")
        files[name] = [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    return {"path": directory, "index_sha256": checksum, "files": files}


def index_offsets(raw, tokens):
    offsets = []
    for (offset,) in struct.iter_unpack("<Q", raw):
        if (not offsets and offset != 0) or (offsets and offset <= offsets[-1]) or offset > tokens:
            raise ValueError("invalid prepared record boundary")
        offsets.append(offset)
    if len(offsets) < 2 or offsets[-1] != tokens:
        raise ValueError("the index does not bind the token stream")
    return offsets


def teacher_approvals(contributor, root, journal, *, only=None, log=None):
    approved = sources.approved(sources.load(contributor))
    policy = sources.load_policy(contributor)
    result = {}
    for ident, entry in approved.items():
        if entry.get("origin") != "teacher" or (only is not None and ident not in only):
            continue
        if entry["decided_by"] == "policy" and not sources.policy_matches(policy, entry):
            continue
        checked = distill.verified_shard(root, ident, journal)
        if not checked and log:
            log(distill.skip_reason(root, ident))
        if checked and sources.teacher_match(entry, checked["entry"]):
            note = entry.get("provenance_note")
            pinned = isinstance(note, str) and note.startswith("Teacher provenance SHA-256: ")
            if (pinned or entry["decided_by"] == "policy") and note != checked["entry"]["provenance_note"]:
                continue
            try:
                distill.write_pin(contributor, ident, checked)
            except (OSError, ValueError):
                continue
            result[ident] = (entry, checked)
    return result


def fetched_approvals(config, contributor, only=None):
    """Match the two private copies of the download record against the current decision.

    Preparation, the trainer and review staging also recheck the original bytes.
    """
    from fetch import Registry, check_actual_policy, checked_directory, paired_evidence, parse_json

    try:
        registry = Registry(Path(sources.path(contributor)))
        root = checked_directory(Path(config["fetched"]["directory"]))
    except (OSError, ValueError):
        return {}
    result = {}
    for ident, entry in registry.entries.items():
        if (not sources.SOURCE_ID.fullmatch(ident) or (only is not None and ident not in only)
                or entry.get("origin") == "teacher" or entry.get("status") != "approved"):
            continue
        try:
            raw = paired_evidence(checked_directory(root / ident), registry, exact=True)
            record = parse_json(raw)
            if (not isinstance(record, dict) or record.get("version") != 1
                    or record.get("approval") != entry or record.get("id") != ident):
                continue
            check_actual_policy(entry, registry.policy, record)
            result[ident] = (entry, evidence.sha(raw))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return result


def file_pins(manifest, record):
    """The binary and index digests of a prepared publication.

    The preparer lists them under `files` ({"bin", "idx"} with bytes and
    sha256); earlier generations named them `sha256` and `index_sha256`."""
    files = manifest.get("files")
    if isinstance(files, dict):
        return {"bin": files["bin"]["sha256"], "idx": files["idx"]["sha256"],
                "bin_bytes": files["bin"]["bytes"], "idx_bytes": files["idx"]["bytes"]}
    return {"bin": record["sha256"], "idx": record["index_sha256"]}


def frozen(config, approvals):
    path = config["heldout"]
    prefix = os.path.splitext(path)[0]
    directory = os.path.dirname(path)
    if not distill.valid_root(directory):
        raise ValueError("the held-out directory is not private")
    index, offsets = checked_file(prefix + ".idx", MAX_INDEX_BYTES, keep=True)
    data, _ = checked_file(path, REF_BYTES)
    manifest_stamp, raw = checked_file(os.path.join(directory, "manifest.json"), REF_BYTES, keep=True)
    manifest = json.loads(raw, parse_float=str)
    heldout = manifest["heldout"]
    pins = file_pins(manifest, heldout)
    fetched = config.get("provision") == "fetched"
    if (manifest["origin"] != ("fetched" if fetched else "teacher") or data["bytes"] % 4
            or heldout["tokens"] != data["bytes"] // 4
            or pins["bin"] != data["sha256"] or pins["idx"] != index["sha256"]
            or pins.get("bin_bytes", data["bytes"]) != data["bytes"]
            or pins.get("idx_bytes", index["bytes"]) != index["bytes"]):
        raise ValueError("the frozen set has changed")
    if fetched:
        if manifest["version"] != 1 or manifest["transform"] != 1 or not isinstance(manifest["sources"], dict):
            raise ValueError("unsupported fetched generation")
        for ident, pin in manifest["sources"].items():
            if ident not in approvals or approvals[ident][1] != pin["fetched_sha256"]:
                raise ValueError("the frozen download approval changed")
    split = config["self_teach"]
    fraction, cap = ((manifest["split"]["fraction"], manifest["split"]["tokens"]) if "split" in manifest
                     else (manifest["heldout_fraction"], manifest["heldout_tokens"]))
    try:
        fraction = Decimal(str(fraction))
    except InvalidOperation:
        raise ValueError("the frozen set has an invalid split fraction") from None
    if (not fraction.is_finite() or not 0 < fraction < 1
            or type(cap) is not int or not 1 <= cap <= (1 << 64) - 1 or heldout["tokens"] > cap
            or (not fetched and (fraction != Decimal(split["heldout_fraction"]) or cap != split["heldout_tokens"]))):
        raise ValueError("the frozen set uses a different split")
    revisions = (manifest["source_revisions"] if "source_revisions" in manifest
                 else {ident: pin["revision"] for ident, pin in manifest["sources"].items()})
    if not isinstance(revisions, dict) or not revisions or any(
            ident not in approvals or approvals[ident][0]["revision"] != revision
            for ident, revision in revisions.items()):
        raise ValueError("the frozen set needs all of its current source approvals")
    boundaries = index_offsets(offsets, heldout["tokens"])
    targets = boundaries[-1] - (len(boundaries) - 1)
    if (heldout["targets"] != targets or not isinstance(heldout["keys"], list) or not heldout["keys"]
            or not isinstance(heldout["items"], list) or len(heldout["items"]) != len(boundaries) - 1):
        raise ValueError("the frozen set lacks verified record boundaries")
    length = config["evaluate_seq_len"]
    distinct = min(config["evaluate_windows"], targets // length) * length
    if distinct < config["margin"]["heldout_min_tokens"]:
        raise ValueError("the frozen set has %d targets for this gate" % distinct)
    generation = manifest.get("generation", manifest_stamp["sha256"])
    if not hash_ok(generation) or not hash_ok(manifest["tokenizer"]) or not hash_ok(manifest["catalog"]):
        raise ValueError("the frozen set has no tokenizer or catalog binding")
    settings = {"fraction": format(fraction, "f"), "tokens": cap}
    if fetched and manifest["split"].get("max_docs") is not None:
        count = manifest["split"]["max_docs"]
        if type(count) is not int or not 1 <= count <= (1 << 64) - 1:
            raise ValueError("invalid fetched document limit")
        settings["max_records"] = count
    return {"generation": generation, "manifest_sha256": manifest_stamp["sha256"], "binary": data, "index": index,
            "tokenizer": manifest["tokenizer"], "catalog": manifest["catalog"], "targets": distinct,
            "split": settings}


def prepared(config, ident, approval, benchmark, *, analytic=False):
    entry, verified = approval
    root = config["train"]
    if not distill.valid_root(root):
        raise ValueError("the prepared training directory is not private")
    prefix = os.path.join(root, ident)
    sidecar, raw = checked_file(prefix + ".json", REF_BYTES, keep=True)
    metadata = json.loads(raw)
    data, _ = checked_file(prefix + ".bin", REF_BYTES)
    index, offsets = checked_file(prefix + ".idx", MAX_INDEX_BYTES, keep=True)
    pins = file_pins(metadata, metadata)
    fetched = config.get("provision") == "fetched"
    if (metadata["kind"] != ("fetched" if fetched else "teacher") or metadata["revision"] != entry["revision"]
            or metadata["heldout_generation"] != benchmark["generation"]
            or pins["bin"] != data["sha256"] or pins["idx"] != index["sha256"]
            or pins.get("bin_bytes", data["bytes"]) != data["bytes"]
            or pins.get("idx_bytes", index["bytes"]) != index["bytes"]
            or data["bytes"] % 4 or data["bytes"] // 4 != metadata["tokens"]
            or ("license" in metadata and metadata["license"] != entry["license"])):
        raise ValueError("the prepared stream is stale or unpinned")
    boundaries = index_offsets(offsets, metadata["tokens"])
    if len(boundaries) - 1 != metadata["documents"]:
        raise ValueError("the prepared stream record count is inconsistent")
    total = boundaries[-1]
    split = total - max(2, (total + 19) // 20)
    train_pairs = sum(max(0, min(split, end) - first - 1) for first, end in zip(boundaries, boundaries[1:]))
    validation_pairs = sum(max(0, end - max(first, split) - 1) for first, end in zip(boundaries, boundaries[1:]))
    if analytic and (train_pairs < 2 or validation_pairs < 1):
        raise ValueError("the prepared stream cannot supply separate weight-space windows")
    stream = {"path": prefix + ".bin", "index": prefix + ".idx", "license": entry["license"],
              "revision": entry["revision"], "sha256": data["sha256"], "index_sha256": index["sha256"],
              "bytes": data["bytes"], "index_bytes": index["bytes"], "sidecar_sha256": sidecar["sha256"],
              "heldout_generation": benchmark["generation"], "train_pairs": train_pairs,
              "validation_pairs": validation_pairs}
    if fetched:
        if (metadata["version"] != 1 or metadata["transform"] != 1 or metadata["source"] != ident
                or metadata["tokenizer"] != benchmark["tokenizer"] or metadata["license"] != entry["license"]
                or metadata["fetched_sha256"] != verified or not hash_ok(metadata["catalog"])):
            raise ValueError("the prepared stream no longer matches the download")
        stream["fetched_sha256"] = verified
        return stream
    teacher, = metadata["teacher"]
    retained = teacher["request_ids"]
    if (teacher["model"] != verified["model"] or not isinstance(retained, list) or not retained
            or len(set(retained)) != len(retained) or not set(retained) <= set(verified["request_ids"])):
        raise ValueError("the prepared teacher stream has altered provenance")
    if len(boundaries) - 1 >= 1:
        possible = {tuple(record["request_ids"]) for record in verified["records"]}
        retained_set = set(retained)
        covered = set()
        for dependencies in possible:
            if set(dependencies) <= retained_set:
                covered.update(dependencies)
        if covered != retained_set:
            raise ValueError("the prepared stream has incomplete record dependencies")
    stream["teacher"] = {
        "model": verified["model"], "request_ids": [rid for rid in verified["request_ids"] if rid in retained],
        "positions": {rid: list(verified["positions"][rid]) for rid in retained},
        "requests": {rid: verified["requests"][rid] for rid in retained},
    }
    return stream


def recipe_bound(assist, data, *, settings_bytes=None, limits=None):
    limits = limits or {}
    text_limit = limits.get("text_bytes", TEXT_BYTES)

    def string(value):
        if not isinstance(value, str) or not value or unicodedata.normalize("NFC", value) != value:
            raise plan.PlanError("a recipe string is empty or noncanonical")
        length = len(value.encode())
        if length > text_limit:
            raise plan.PlanError("a recipe string exceeds its byte limit")
        return len(varint(length)) + length

    settings = limits.get("settings_bytes", 16384) if settings_bytes is None else settings_bytes
    if settings > limits.get("settings_bytes", 16384):
        raise plan.PlanError("recipe settings exceed their byte limit")
    if len(data) > min(plan.MAX_SOURCES, limits.get("data", plan.MAX_SOURCES)):
        raise plan.PlanError("too many recipe inputs")
    size = 2 + string("trainer/weight-space/v1") + 1 + len(varint(len(data)))
    size += sum(33 + string(item["license"]) for item in data)
    size += string("AdamW") + len(varint(settings)) + settings + 32 + 1
    if assist:
        model, = assist
        ids = model["request_ids"]
        if not 1 <= len(ids) <= min(plan.MAX_REQUEST_IDS, limits.get("requests", plan.MAX_REQUEST_IDS)):
            raise plan.PlanError("the recipe has too many request IDs")
        size += string(model["model"]) + len(varint(len(ids))) + sum(string(rid) for rid in ids)
    if size > limits.get("recipe_bytes", RECIPE_BYTES):
        raise plan.PlanError("the complete inline recipe exceeds its byte limit")
    return size
