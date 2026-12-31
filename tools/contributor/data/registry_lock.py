"""The shared contributor source registry lock."""

from contextlib import contextmanager
import json
import os
import stat
import time


class SourceError(ValueError):
    pass


class LockBusy(SourceError):
    """Another writer held sources.json.lock too long: skip and retry next poll."""


LOCK_RETRY_SECONDS = 0.05
LOCK_WAIT_SECONDS = 5.0
LOCK_STALE_SECONDS = 30.0


def _read_lock(lock):
    """The lock's bytes and modification time, or None if it is gone.
    A lock not owned by this account, or writable by others, is refused."""
    try:
        fd = os.open(lock, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if ((os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o022))
                or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_size > 4096):
            raise SourceError("sources.json.lock has another owner or is writable by others; refused")
        data = b""
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            data += chunk
        return data, info.st_mtime
    finally:
        os.close(fd)


def _remove_lock(lock, expected):
    """Remove LOCK only if its bytes are still EXPECTED."""
    seen = _read_lock(lock)
    if seen is not None and seen[0] == expected:
        try:
            os.remove(lock)
        except FileNotFoundError:
            pass


def _take_lock(lock, by, clock, sleep, wait):
    """Create sources.json.lock exclusively; returns (path, bytes written)."""
    end = clock() + LOCK_WAIT_SECONDS
    removed_stale = False
    while True:
        content = json.dumps({"pid": os.getpid(), "at": int(clock() * 1000), "by": by}).encode()
        try:
            fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            seen = _read_lock(lock)
            if seen is None:
                continue
            # Staleness comes from the file's modification time.
            if not removed_stale and clock() - seen[1] > LOCK_STALE_SECONDS:
                removed_stale = True
                _remove_lock(lock, seen[0])
                continue
            if not wait or clock() >= end:
                raise LockBusy("sources.json is locked by another writer")
            sleep(LOCK_RETRY_SECONDS)
            continue
        try:
            os.write(fd, content)
        finally:
            os.close(fd)
        return lock, content


@contextmanager
def registry_lock(path, by, *, clock=time.time, sleep=time.sleep, wait=True):
    lock, content = _take_lock(path, by, clock, sleep, wait)
    try:
        yield
    finally:
        _remove_lock(lock, content)
