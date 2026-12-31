"""Private, content-pinned checkpoint storage for export and its one compact pass."""

from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import stat
import tempfile

import numpy as np
import torch

import apply as applying
import data
import fitting
import layout
import methods
import sizing

VERSION = 1
BLOCK_BYTES = 1 << 20


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def atomic(path, raw):
    fd, temporary = tempfile.mkstemp(dir=Path(path).parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
        sync_directory(Path(path).parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def private_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise data.Refused("the checkpoint directory must be private")


def _raw(tensor):
    array = tensor.detach().numpy()
    if array.dtype != np.dtype("<f4") or not array.flags.c_contiguous:
        raise data.Refused("checkpoint tensors must have contiguous CPU binary32 storage")
    return memoryview(array).cast("B")


def inventory(tensors, check, *, omit_zero=False):
    selected = []
    for name, tensor in tensors.items():
        check()
        if omit_zero:
            # Positive zero alone is reconstructible without saving words.
            bits = fitting.bit_chunks(tensor)
            if not bits.any():
                continue
        selected.append(name)
    return selected


def write_words(path, tensors, names, budget):
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        for name in names:
            raw = _raw(tensors[name])
            for i in range(0, len(raw), BLOCK_BYTES):
                budget.check()
                part = raw[i:i + BLOCK_BYTES]
                out.write(part)
                digest.update(part)
            size += len(raw)
        out.flush()
        os.fsync(out.fileno())
    return {"names": names, "bytes": size, "sha256": digest.hexdigest()}


def validation_record(windows):
    return [[fragment.tolist() for fragment in window] for window in windows]


def unpack_validation(record, vocabulary):
    if not 1 <= len(record) <= 128:
        raise data.Refused("invalid checkpoint validation windows")
    windows = []
    for window in record:
        if not window or sum(len(fragment) - 1 for fragment in window) > 2048:
            raise data.Refused("invalid checkpoint validation targets")
        fragments = []
        for fragment in window:
            if len(fragment) < 2 or any(type(token) is not int or not 0 <= token < vocabulary for token in fragment):
                raise data.Refused("invalid checkpoint validation tokens")
            fragments.append(np.array(fragment, dtype="<u4"))
        windows.append(tuple(fragments))
    return windows


def save(directory, parent, post, trained, meta, windows, locations, frequency, budget, capacity):
    names = inventory(parent.tensors, budget.check, omit_zero=True)
    updated = {name: tensor for name, tensor in trained.items() if tensor is not post.tensors[name]}
    changed = inventory(updated, budget.check)
    storage = sum(parent.tensors[name].numel() * 4 for name in names)
    storage += sum(trained[name].numel() * 4 for name in changed) + frequency.nbytes
    metadata = meta | {
        "version": VERSION, "layout": parent.config.to_json(), "post_layout": post.config.to_json(),
        "vocabulary": parent.config.V, "validation_tokens": validation_record(windows), "locations": locations,
        "decomposition": fitting.decomposition_pin(), "torch": str(torch.__version__),
    }
    # Account for the exact variable fields and a digest/length for each of the three inventories.
    inventory_metadata = {"names": names + changed, "bytes": storage, "sha256": "0" * 64}
    allowance = storage + len(canonical(metadata | {"parent": inventory_metadata, "trained": inventory_metadata,
                                                    "frequency": inventory_metadata}))
    if allowance > sizing.storage_available(directory, capacity):
        raise methods.OutOfBudget("insufficient private storage for the training checkpoint")
    directory = Path(directory)
    with tempfile.TemporaryDirectory(prefix=".checkpoint-", dir=directory) as tmp:
        staged = Path(tmp) / "checkpoint"
        staged.mkdir(mode=0o700)
        metadata["parent"] = write_words(staged / "parent.f32", parent.tensors, names, budget)
        metadata["trained"] = write_words(staged / "trained.f32", trained, changed, budget)
        counts = frequency.astype("<u8", copy=False).tobytes()
        atomic(staged / "frequency.u64", counts)
        metadata["frequency"] = {"bytes": len(counts), "sha256": hashlib.sha256(counts).hexdigest()}
        raw = canonical(metadata)
        digest = hashlib.sha256(raw).hexdigest()
        atomic(staged / "checkpoint.json", raw)
        budget.check()
        destination = directory / f"checkpoint-{digest}"
        os.rename(staged, destination)
        sync_directory(directory)
    return {"path": str(destination.resolve()), "sha256": digest}


def descriptor(path, expected, reserve=None):
    path = Path(path)
    private_directory(path)
    value, raw = data.read_json(path / "checkpoint.json", private=True, reserve=reserve)
    data.check_digest(raw, expected, "training checkpoint")
    if (value.get("version") != VERSION or value.get("decomposition") != fitting.decomposition_pin()
            or value.get("torch") != str(torch.__version__) or value.get("plan", {}).get("method") not in
            {"gradient", "grow"}):
        raise data.Refused("checkpoint fitting implementation or version differs")
    return value


def read_words(path, pin, table, check, existing=None):
    names = pin["names"]
    if len(set(names)) != len(names) or not set(names) <= table.keys():
        raise data.Refused("checkpoint tensor inventory differs from its layout")
    expected = sum(math.prod(table[name]) * 4 for name in names)
    if expected != pin["bytes"]:
        raise data.Refused("checkpoint tensor lengths differ from their layout")
    digest = hashlib.sha256()
    result = {} if existing is None else dict(existing)
    with data.open_input(path, expected, private=True) as (source, size):
        if size != expected:
            raise data.Refused("checkpoint tensor file length differs from its pin")
        for name in names:
            value = torch.empty(table[name], dtype=torch.float32)
            raw = _raw(value)
            for i in range(0, len(raw), BLOCK_BYTES):
                check()
                part = raw[i:i + BLOCK_BYTES]
                if source.readinto(part) != len(part):
                    raise data.Refused("checkpoint tensor file ended early")
                digest.update(part)
            result[name] = value
        if source.read(1):
            raise data.Refused("checkpoint tensor file has trailing bytes")
    if digest.hexdigest() != pin["sha256"]:
        raise data.Refused("checkpoint tensor digest differs from its pin")
    if existing is None:
        for name, shape in table.items():
            if name not in result:
                check()
                result[name] = torch.zeros(shape, dtype=torch.float32)
    return result


def restore(path, meta, budget):
    path = Path(path)
    config = layout.Config.from_json(meta["layout"])
    config.V = meta["vocabulary"]
    table = dict(layout.tensor_table(config))
    child_config = layout.Config.from_json(meta["post_layout"])
    child_config.V = config.V
    parent_bytes, post_bytes = (sum(math.prod(shape) * 4 for _, shape in layout.tensor_table(c))
                                for c in (config, child_config))
    budget.require(parent_bytes + post_bytes + meta["trained"]["bytes"] + BLOCK_BYTES, "checkpoint restoration")
    parent = layout.Model(config, read_words(path / "parent.f32", meta["parent"], table, budget.check))
    post = applying.apply(parent, meta["structure"], check=budget.check) if meta["structure"] else parent
    if post.config.to_json() != meta["post_layout"]:
        raise data.Refused("checkpoint structure does not reproduce its layout")
    trained = read_words(path / "trained.f32", meta["trained"], dict(post.table()), budget.check, post.tensors)
    raw = data.read_file(path / "frequency.u64", 8 * config.V, private=True)
    data.check_digest(raw, meta["frequency"]["sha256"], "training token counts")
    frequency = np.frombuffer(raw, dtype="<u8")
    if len(frequency) != config.V or len(raw) != meta["frequency"]["bytes"]:
        raise data.Refused("invalid training token counts")
    return parent, post, trained, unpack_validation(meta["validation_tokens"], config.V), frequency


@contextmanager
def compact_pass(directory, request, deadline):
    """Serialize a single durable request. After interruption only that request may resume."""
    import fcntl

    directory = Path(directory)
    private_directory(directory)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
    with os.fdopen(os.open(directory / "compact.lock", flags, 0o600), "r+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise data.Refused("the compact pass is already running") from None
        journal = directory / "compact.json"
        if os.path.lexists(journal):
            saved, _ = data.read_json(journal, private=True)
            if saved["request"] != request:
                raise data.Refused("this checkpoint already has a different compact pass")
        else:
            saved = {"request": request, "deadline": deadline}
            atomic(journal, canonical(saved))
        yield saved, lambda result: atomic(journal, canonical(saved | {"result": result}))
