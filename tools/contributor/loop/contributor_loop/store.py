"""Durable local files: atomic replacement, owner-only writes, a
restart-safe journal and size-bounded logs.

Every write that the loop relies on after a restart is published with one
rename after an fsync, so an interrupted write leaves the previous file or
the new one, never a mix.
"""

import datetime
import fcntl
import json
import os
import stat
import tempfile
import time
from contextlib import contextmanager

PRIVATE = 0o600


def utc_now(clock=time.time):
    return datetime.datetime.fromtimestamp(clock(), datetime.timezone.utc)


def iso(seconds):
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def write_atomic(path, data, mode=PRIVATE):
    """Replace PATH with DATA (bytes or str) in one rename."""
    if isinstance(data, str):
        data = data.encode()
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".write-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        _fsync_dir(directory)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def write_json(path, value, mode=PRIVATE):
    write_atomic(path, json.dumps(value, indent=1, sort_keys=True) + "\n", mode)


def decode_json(data):
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("JSON object repeats a field")
            result[key] = value
        return result

    return json.loads(data, object_pairs_hook=unique)


def read_json(path, default=None):
    try:
        with open(path, "rb") as handle:
            return decode_json(handle.read())
    except (FileNotFoundError, NotADirectoryError):
        return default


@contextmanager
def private_file(root, parts, limit):
    """Open an owner-only file beneath a private root, without following links."""
    directories = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(root, directories)
    try:
        for part in (*parts[:-1], None):
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise PermissionError("private directory required")
            if part is not None:
                child = os.open(part, directories, dir_fd=directory)
                os.close(directory)
                directory = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > limit):
                raise PermissionError("private regular file required")
            yield handle, info.st_size
    finally:
        os.close(directory)


def private_read(root, parts, limit):
    with private_file(root, parts, limit) as (handle, size):
        data = handle.read(limit + 1)
        if len(data) != size:
            raise ValueError("private file changed during read")
        return data


@contextmanager
def service_lock(path):
    """Keep the lock inode across restarts. The kernel releases a dead owner's lock."""
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise PermissionError("unsafe service lock")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield True


class BoundedLog:
    """A line log that rotates at MAX_BYTES and keeps FILES old copies."""

    def __init__(self, path, max_bytes=4 << 20, files=3, clock=time.time):
        self.path = path
        self.max_bytes = max_bytes
        self.files = files
        self.clock = clock
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)

    def _rotate(self):
        for index in range(self.files - 1, 0, -1):
            older = "%s.%d" % (self.path, index)
            newer = "%s.%d" % (self.path, index - 1) if index > 1 else self.path
            if os.path.exists(newer):
                os.replace(newer, older)
        if self.files <= 1 and os.path.exists(self.path):
            os.remove(self.path)

    def write(self, event, **fields):
        line = json.dumps({"time": iso(self.clock()), "event": event, **fields}, sort_keys=True)
        try:
            if os.path.getsize(self.path) + len(line) + 1 > self.max_bytes:
                self._rotate()
        except FileNotFoundError:
            pass
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, PRIVATE)
        try:
            os.write(fd, (line + "\n").encode())
        finally:
            os.close(fd)
        return line


class Journal:
    """Append-only event records with fsync, bounded to MAX_LINES lines.

    Trimming keeps the newest lines and is itself one atomic replacement.
    """

    def __init__(self, path, max_lines=2000, clock=time.time):
        self.path = path
        self.max_lines = max_lines
        self.clock = clock
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)

    def append(self, record):
        record = {"time": iso(self.clock()), **record}
        line = (json.dumps(record, sort_keys=True) + "\n").encode()
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, PRIVATE)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        self._trim()
        return record

    def _trim(self):
        try:
            if os.path.getsize(self.path) < self.max_lines * 64:
                return
        except FileNotFoundError:
            return
        lines = self.lines()
        if len(lines) > self.max_lines:
            keep = lines[-self.max_lines:]
            write_atomic(self.path, "".join(json.dumps(r, sort_keys=True) + "\n" for r in keep))

    def lines(self):
        records = []
        try:
            with open(self.path, "rb") as handle:
                for raw in handle:
                    try:
                        records.append(json.loads(raw))
                    except ValueError:
                        # A torn last line after a crash is skipped.
                        continue
        except FileNotFoundError:
            pass
        return records


def keep_tail(path, max_bytes):
    """Cut a captured output file down to its last MAX_BYTES bytes."""
    try:
        size = os.path.getsize(path)
    except FileNotFoundError:
        return
    if size <= max_bytes:
        return
    with open(path, "rb") as handle:
        handle.seek(size - max_bytes)
        tail = handle.read()
    write_atomic(path, b"[earlier output cut]\n" + tail)
