"""Durable local files: atomic replacement, owner-only writes, a
restart-safe journal and size-bounded logs.

Every write that the loop relies on after a restart is published with one
rename after an fsync, so an interrupted write leaves the previous file or
the new one, never a mix.
"""

import datetime
import json
import os
import time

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
    tmp = "%s.tmp-%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    _fsync_dir(directory)


def write_json(path, value, mode=PRIVATE):
    write_atomic(path, json.dumps(value, indent=1, sort_keys=True) + "\n", mode)


def read_json(path, default=None):
    try:
        with open(path, "rb") as handle:
            return json.loads(handle.read())
    except (FileNotFoundError, NotADirectoryError):
        return default


def owner_only(path):
    """True if PATH is a regular file that only its owner can read or write."""
    info = os.stat(path)
    return (info.st_mode & 0o077) == 0 and os.path.isfile(path)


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
