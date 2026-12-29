"""Bounded acquisition and framing of exact block and availability bytes."""

from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
from functools import lru_cache
from io import BytesIO
import os
import re
import shutil
from subprocess import check_output, SubprocessError
import sys
from tempfile import gettempdir, TemporaryFile
from threading import Lock
from time import monotonic
from weakref import finalize, ref

from .consensus import (BONDED_HEADER_BYTES, HEADER_BYTES, Header, MIN_BODY_BYTES,
                        Pending, V6, V7, item_total, package_length, rule_values)
from .nbe import HashSink, MAX_U64, MAX_U128, SpanReader, require, root_leaves, u64
from .outcome import BASE_ROWS, Schedule

PART_BYTES = 1 << 20
READ_CHUNK_BYTES = 65536
OCCURRENCE_BYTES = 8 + 32
ACCEPTED_SUFFIX_BYTES = 56
# Frame, cursor, hasher and Merkle frontier overhead, exclusive of byte buffers.
STREAM_MEMORY = 32 * 1024
PIN_MEMORY = 8 * 1024
PACKAGE_MEMORY = 4 * 1024
PAYLOAD_ENTRY_MEMORY = 2048


@dataclass(frozen=True)
class Resources:
    memory: int = 0
    disk: int = 0
    files: int = 0


class Reservations:
    """Share measured totals across readers, writers and retained input pins.

    ``measure`` returns total usable capacity for this pool, including resources
    already debited here. The node supplies its local measurements and volume
    accounting. None indicates unavailable measurements.
    """

    def __init__(self, measure, directory, *, chunk_bytes=READ_CHUNK_BYTES):
        require(32 <= chunk_bytes <= sys.maxsize, "read chunk bytes")
        self.measure, self.directory, self.chunk_bytes = measure, directory, chunk_bytes
        self._lock = Lock()
        self._used = [0, 0, 0]

    def _acquire(self, amounts):
        with self._lock:
            self._check(amounts)
            for i, amount in enumerate(amounts):
                self._used[i] += amount

    def _check(self, amounts):
        try:
            limit = self.measure()
        except (MemoryError, OSError) as error:
            raise Pending("local capacity measurement") from error
        for i, (name, amount) in enumerate(zip(("memory", "disk", "files"), amounts)):
            available = None if limit is None else getattr(limit, name)
            if amount and (available is None or self._used[i] + amount > available):
                raise Pending(f"local {name} capacity")

    def _release(self, amounts):
        with self._lock:
            for i, amount in enumerate(amounts):
                self._used[i] -= amount

    @contextmanager
    def hold(self, memory=0, disk=0, files=0):
        amounts = (memory, disk, files)
        require(all(amount >= 0 for amount in amounts), "reservation size")
        self._acquire(amounts)
        try:
            yield
        except MemoryError as error:
            raise Pending("local memory capacity") from error
        finally:
            self._release(amounts)

    @contextmanager
    def memory_buffer(self, size=0):
        """Adjust one live memory debit without releasing and reacquiring it."""
        buffer = _MemoryBuffer(self)
        buffer.resize(size)
        try:
            yield buffer
        except MemoryError as error:
            raise Pending("local memory capacity") from error
        finally:
            self._release((buffer.size, 0, 0))

    @contextmanager
    def temporary(self, length):
        # Admit the scratch for probing the volume before making the probe.
        if length > sys.maxsize:
            raise Pending("local file offset")
        with self.hold(memory=STREAM_MEMORY):
            try:
                unit, available = _volume(self.directory)
            except OSError as error:
                raise Pending("local disk capacity") from error
            if unit <= 0 or available < 0:
                raise Pending("local disk capacity")
            blocks = (length + unit - 1) // unit
            if blocks > available:
                raise Pending("local disk capacity")
        with self.hold(memory=PIN_MEMORY, disk=blocks * unit, files=1):
            try:
                file = TemporaryFile(mode="w+b", buffering=0, dir=self.directory)
            except OSError as error:
                raise Pending("local temporary storage") from error
            allocation = None
            try:
                with file:
                    allocation = _TemporaryAllocation(file, self, blocks * unit)
                    yield allocation
            finally:
                if allocation is not None:
                    self._release((0, allocation.extra, 0))


class _TemporaryAllocation:
    """Reconcile the file's live allocation before the next pool admission."""

    def __init__(self, file, resources, rounded):
        self._file = file
        self._resources = resources
        self._rounded = rounded
        self.extra = 0

    def fileno(self):
        return self._file.fileno()

    def seek(self, offset):
        return self._file.seek(offset)

    def readinto(self, data):
        return self._file.readinto(data)

    def write(self, data):
        resources = self._resources
        with resources._lock:
            try:
                return self._file.write(data)
            finally:
                measured = _allocated(os.fstat(self.fileno()))
                extra = max(0, measured - self._rounded)
                delta = extra - self.extra
                try:
                    if delta > 0:
                        resources._check((0, delta, 0))
                finally:
                    # Bytes written before a wait still occupy the volume.
                    resources._used[1] += delta
                    self.extra = extra


class _MemoryBuffer:
    def __init__(self, resources):
        self.resources = resources
        self.size = 0

    def resize(self, size):
        require(size >= 0, "reservation size")
        delta = size - self.size
        if delta:
            self.resources._acquire((delta, 0, 0))
        self.size = size

    def add(self, size):
        self.resize(self.size + size)


@lru_cache(maxsize=1)
def _host_capacity(directory, _sample):
    """Conservative host headroom for the reference node's default pool."""
    memory = disk = files = None
    try:
        if sys.platform == "darwin":
            stats = check_output(("/usr/bin/vm_stat",), text=True, timeout=1)
            page = re.search(r"page size of (\d+) bytes", stats)
            free = re.search(r"Pages free:\s+(\d+)", stats)
            if page and free:
                memory = int(page[1]) * int(free[1])
        elif sys.platform == "linux":
            with open("/proc/meminfo") as info:
                for line in info:
                    if line.startswith("MemAvailable:"):
                        memory = int(line.split()[1]) * 1024
                        break
        elif sys.platform == "win32":
            memory = _windows_available_memory()
        unit, available = _volume(directory)
        if unit > 0 and available >= 0:
            disk = unit * available
        if sys.platform == "win32":
            # Windows has no NOFILE soft limit. The C runtime's descriptor
            # table, which os.open and open() use, holds 8192 descriptors.
            files = WINDOWS_FILES
        else:
            import resource
            soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
            if soft != resource.RLIM_INFINITY:
                files = max(0, soft - len(os.listdir("/dev/fd")))
    except (OSError, SubprocessError):
        pass
    return Resources(memory, disk, files)


WINDOWS_FILES = 8192


def _volume(directory):
    """The allocation unit and the units this process may still use on a volume.

    Windows has no statvfs. Its free bytes, from the same call shutil uses,
    count in one-byte units.
    """
    if sys.platform == "win32":
        return 1, shutil.disk_usage(directory).free
    volume = os.statvfs(directory)
    return volume.f_frsize, volume.f_bavail


def _allocated(status):
    """The bytes a file occupies on its volume.

    Windows reports no allocated blocks. Its disk is admitted in one-byte
    units (_volume), so a file's length is compared with its admission.
    """
    if sys.platform == "win32":
        return status.st_size
    return status.st_blocks * 512


def _windows_available_memory():
    """Available physical memory from GlobalMemoryStatusEx."""
    import ctypes

    class MemoryStatus(ctypes.Structure):
        _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32)] + [
            (name, ctypes.c_uint64) for name in (
                "total_physical", "available_physical", "total_page_file", "available_page_file",
                "total_virtual", "available_virtual", "available_extended_virtual")]

    status = MemoryStatus()
    status.length = ctypes.sizeof(MemoryStatus)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        raise ctypes.WinError()
    return status.available_physical


@lru_cache(maxsize=1)
def local_reservations():
    directory = gettempdir()
    return Reservations(lambda: _host_capacity(directory, int(monotonic())), directory)


class RetainedReservation:
    """Share the lifetime of an entered reservation stack among retained outputs."""

    __slots__ = ("__weakref__",)

    def __init__(self, stack):
        finalize(self, stack.close)


class _FilePin:
    """Close the file and release its debit when the last borrower leaves."""

    def __init__(self, storage):
        self.storage = storage
        self.lock = Lock()
        self.users = 0

    @contextmanager
    def hold(self):
        with self.lock:
            if self.storage is None:
                raise Pending("released retained input")
            self.users += 1
        try:
            yield
        finally:
            with self.lock:
                self.users -= 1
                if self.users == 0:
                    self.storage.close()
                    self.storage = None


@dataclass(frozen=True)
class Span:
    """Raw half-open range over a bounded read-at source, with u64 offsets."""

    source: object
    start: int
    length: int
    read_limit: int
    resources: Reservations | None = None
    pin: _FilePin | None = None

    def __post_init__(self):
        require(0 <= self.start <= MAX_U64 and 0 <= self.length <= MAX_U64 - self.start,
                "stream range")
        require(self.read_limit > 0, "read chunk bytes")

    def subspan(self, start, length):
        require(0 <= start <= self.length and 0 <= length <= self.length - start, "stream range")
        return Span(self.source, self.start + start, length, self.read_limit, self.resources, self.pin)

    def retain_pin(self):
        return self.pin.hold() if self.pin is not None else nullcontext()

    def reserve_reader(self):
        if self.resources is None:
            return nullcontext()
        return self.resources.hold(memory=STREAM_MEMORY + 4 * min(self.read_limit, self.length))

    def restore(self, resources, storage):
        """Copy a saved range into backing admitted by the new pool."""
        limit = min(self.read_limit, resources.chunk_bytes)
        saved = Span(self.source, self.start, self.length, limit, resources, self.pin)
        pin = None
        with saved.retain_pin(), saved.reserve_reader():
            if self.pin is None:
                # BytesIO can temporarily grow beyond its eventual allocation.
                memory = storage.enter_context(resources.memory_buffer(PIN_MEMORY + 2 * self.length))
                file = BytesIO()
            else:
                pin = _FilePin(ExitStack())
                storage.enter_context(pin.hold())
                file = pin.storage.enter_context(resources.temporary(self.length))
            for chunk in saved.chunks():
                _write(file, chunk)
            if self.pin is None:
                memory.resize(PIN_MEMORY + sys.getsizeof(file))
        return Span(Seekable(file), 0, self.length, limit, resources, pin)

    def __getitem__(self, index):
        # Existing NBE record readers use explicit slices for exact preimages.
        if not isinstance(index, slice) or index.step is not None:
            raise TypeError("stream access requires a contiguous slice")
        start = 0 if index.start is None else index.start
        end = self.length if index.stop is None else index.stop
        view = self.subspan(start, end - start)
        if view.length == 0:
            return b""
        if view.length > view.read_limit:
            raise Pending("local read buffer")
        raw = view.source.read_at(view.start, view.length)
        if len(raw) != view.length:
            raise Pending("short retained input")
        return raw

    def chunks(self, unit=1):
        if not self.length:
            return
        size = self.read_limit // unit * unit
        if not size:
            raise Pending("local read buffer")
        for start in range(0, self.length, size):
            yield self[start:start + min(size, self.length - start)]


class Seekable:
    """Serialize complete positional reads, including reads that arrive short."""

    def __init__(self, file):
        self._file = file
        self._lock = Lock()

    def read_at(self, offset, length):
        require(0 <= offset <= MAX_U64 and 0 <= length <= MAX_U64 - offset, "stream range")
        if length == 0:
            return b""
        if offset + length > sys.maxsize:
            raise Pending("local file offset")
        with self._lock:
            try:
                self._file.seek(offset)
                buffer = bytearray(length)
                view = memoryview(buffer)
                done = 0
                while done < length:
                    read = _readinto(self._file, view[done:])
                    if not read:
                        raise Pending("short retained input")
                    done += read
                return bytes(buffer)
            except (OSError, OverflowError) as error:
                raise Pending("local seekable input") from error


class _Paged:
    """One read page shared by short sequential reads of a retained file."""

    def __init__(self, span):
        self._span = span
        self._start = 0
        self._page = b""

    def read_at(self, offset, length):
        if offset < self._start or offset + length > self._start + len(self._page):
            self._start = offset
            end = min(offset + self._span.read_limit, self._span.length)
            self._page = self._span[offset:end]
        start = offset - self._start
        return self._page[start:start + length]


def _write(file, data):
    try:
        while data:
            done = file.write(data)
            if not done:
                raise Pending("short temporary write")
            data = data[done:]
    except (OSError, OverflowError) as error:
        raise Pending("local temporary write") from error


def _readinto(source, window):
    count = source.readinto(window)
    if not isinstance(count, int) or not 0 <= count <= len(window):
        raise Pending("local input read")
    return count


def _verified_copy(source, file, length, size, tag, digest):
    view = memoryview(bytearray(size))
    remaining = length
    try:
        while remaining:
            read = _readinto(source, view[:min(remaining, size)])
            if not read:
                raise Pending("short input copy")
            _write(file, view[:read])
            remaining -= read
        if _readinto(source, view[:1]):
            raise Pending(f"{tag} copy")
    except OSError as error:
        raise Pending("local input read") from error
    # Verify the retained bytes that the parser will use.
    sink = HashSink(tag, length)
    remaining = length
    try:
        file.seek(0)
        while remaining:
            read = _readinto(file, view[:min(remaining, size)])
            if not read:
                raise Pending("short retained input")
            sink.write(view[:read])
            remaining -= read
        if _readinto(file, view[:1]) or sink.digest() != digest:
            raise Pending(f"{tag} copy")
    except OSError as error:
        raise Pending("local retained input") from error


@contextmanager
def retain(source, length, tag, digest, resources, *, retries=None):
    """Retain one complete, verified copy. Length here comes from the source."""
    require(0 <= length <= MAX_U64, "source length")
    size = min(max(length, 1), resources.chunk_bytes)
    pin = _FilePin(ExitStack())
    with pin.hold():
        with resources.hold(memory=STREAM_MEMORY + size):
            file = pin.storage.enter_context(resources.temporary(length))
            with _retry_source(source, retries) if retries is not None else nullcontext():
                _verified_copy(source, file, length, size, tag, digest)
        del source
        yield Span(Seekable(file), 0, length, resources.chunk_bytes, resources, pin)


def probe_header(source, length, resources, *, pins=None, settings=None, expected_id=None,
                 signed_length=None):
    """Probe one copy of the observed length, with an optional signed assertion."""
    from .nbe import Reader

    require(0 <= length <= MAX_U64, "source length")
    cap = pins.header_limit if pins else rule_values(settings, 6, "HeaderBytes")[0]
    decodable = length in (HEADER_BYTES, BONDED_HEADER_BYTES) and length <= cap
    if expected_id is None:
        require(decodable, "header length")
    chunk = min(resources.chunk_bytes, BONDED_HEADER_BYTES)
    size = length if decodable else min(chunk, max(length, 1))
    with resources.hold(memory=STREAM_MEMORY + 2 * size):
        data = bytearray(size)
        sink = HashSink("block-header", length) if expected_id is not None else None
        position = 0
        view = memoryview(data)
        try:
            while position < length:
                window = view[position:position + chunk] if decodable else view[:min(size, length - position)]
                count = _readinto(source, window)
                if not count:
                    raise Pending("short header copy")
                if sink is not None:
                    sink.write(window[:count])
                position += count
            if _readinto(source, bytearray(1)):
                raise Pending("extra header bytes")
        except OSError as error:
            raise Pending("local header read") from error
        if sink is not None and sink.digest() != expected_id:
            raise Pending("block-header copy")
        require(decodable and (signed_length is None or length == signed_length), "header length")
        raw = bytes(data)
        return pins.decode_header(Reader(raw, cap)) if pins else Header.decode(raw, settings)


@dataclass(frozen=True)
class IntakeLimits:
    """Effective parent and landing limits, resolved before body framing."""

    body_bytes: int
    block_bytes: int
    payload_bytes: int
    registrations: int
    transactions: int
    slots: int
    segments: int
    reveal_bytes: int
    authority_bytes: int

    @classmethod
    def from_capacity(cls, effective, rules, registration_exponents, *, admission,
                      slots, segments, transactions):
        from .capacity import byte_limits, scaled

        exponents = tuple(registration_exponents)
        body, block = byte_limits(effective, exponents, rules)
        regs = sum(scaled(admission.registrations, exponent, MAX_U64) for exponent in exponents)
        return cls(body, block, scaled(rules.payload_unit, effective.data), regs, transactions,
                   slots, segments, admission.reveal_bytes, admission.authority_bytes)

    def check_header(self, header):
        require(header.tx_count <= self.transactions, "transaction count")
        require(len(header.encode()) + header.package_bytes <= self.block_bytes, "block envelope")
        require(header.package_bytes <= self.body_bytes + self.payload_bytes, "package envelope")


def row_bounds(schedule, version=V7):
    if schedule is None:
        raise Pending("missing policy 1 schedule")
    require(isinstance(schedule, Schedule) and BASE_ROWS <= schedule.rows <= MAX_U64,
            "comparison shape")
    position, maximum = BASE_ROWS, 80248
    for band in schedule.bands:
        require(band.first == position and band.quota > 0, "comparison bands")
        position += band.quota
        maximum += band.quota * (43 + 1024 * band.factor)
    require(position == schedule.rows, "comparison shape")
    if version == V6:
        require(position == BASE_ROWS, "legacy comparison shape")
        return 54856, 70984
    return 64120 + 49 * (schedule.rows - BASE_ROWS), maximum


def read_row_span(r, header_count, schedule, regular, migration, version=V7):
    """Check every enclosing row count and byte bound before scanning rows."""
    minimum, maximum = row_bounds(schedule, version)
    pairs = regular + migration
    total = item_total(schedule.rows, regular, migration)
    require(r.varint() == header_count == total, "item count")
    lower, upper = pairs * minimum, pairs * maximum
    require(upper <= MAX_U128, "item span overflow")
    require(lower <= r.end - r.pos <= upper, "item span")
    return r.view(r.pos, r.end)


def _read_opening(r, limits, version):
    from .nbe import checked_net

    start = r.pos
    opening = r.bounded(limits.reveal_bytes)
    opening.version(version)
    checked_net(opening.take(8))
    opening.skip(48 + 4 * 32)  # anchor, start, trial, commit, author, draw, salt
    owner, length = opening.take(32), opening.uint(8)
    opening.skip(4)  # signals
    opening.skip(opening.count(limits.authority_bytes))
    r.skip(opening.pos - start + ACCEPTED_SUFFIX_BYTES)  # quality, credit, gain, after
    return owner, length


def _read_row(r, comparison, position, band, position_bytes, stored_kind=None):
    require((r.uint(8), r.uint(position_bytes)) == (comparison, position), "item order")
    kind = r.tag((25,) if band else range(25))
    require(stored_kind is None or kind == stored_kind, "item kind")
    ordinal = r.uint(4)
    if band:
        require(ordinal == position - band.first, "item ordinal")
    checks = 2 if kind == 16 else int(kind in (9, 15))
    for _ in range(2):
        r.skip(8)
        require(r.varint() == checks, "check count")
        r.skip(checks * 8)
    if kind >= 17:
        history_limit = band.output_ids if band else 64
        for _ in range(2):
            count = r.count(history_limit, 4)
            require(count > 0, "history count")
            r.skip(count * 4)


@dataclass(frozen=True)
class BodyRanges:
    body: Span
    registrations: Span
    transactions: Span
    improvement: Span | None
    openings: Span
    counted_rows: Span
    rows: Span
    transition: bytes | None
    edits: int
    migration: bool
    schedule: Schedule
    detached: int
    version: bytes
    limits: IntakeLimits

    def occurrences(self):
        r = SpanReader(self.openings, self.openings.length)
        for _ in range(self.edits):
            yield _read_opening(r, self.limits, self.version)
        r.finish()

    def row_views(self, *, stored_kinds=None):
        """Scan exact row boundaries. Draw binding and verdicts belong to replay."""
        paged = Span(_Paged(self.rows), 0, self.rows.length, self.rows.read_limit)
        r = SpanReader(paged, paged.length)
        minimum, maximum = row_bounds(self.schedule, self.version)
        position_bytes = 8 if self.version == V7 else 2
        comparisons = range(1) if self.migration else range(1, self.edits + 1)
        for comparison in comparisons:
            start = r.pos
            for position in range(BASE_ROWS):
                offset = r.pos
                kind = None if stored_kinds is None else stored_kinds[position]
                _read_row(r, comparison, position, None, position_bytes, kind)
                yield self.rows.subspan(offset, r.pos - offset)
            for band in self.schedule.bands:
                for position in range(band.first, band.first + band.quota):
                    offset = r.pos
                    _read_row(r, comparison, position, band, position_bytes)
                    yield self.rows.subspan(offset, r.pos - offset)
            require(minimum <= r.pos - start <= maximum, "comparison span")
        r.finish()


def frame_body(body, header, limits, *, schedule, transition, migration, landing_limits=None,
               read_registrations=None, read_transaction=None, rows=True):
    """Frame an authenticated body under its already selected trial context.

    The registration and transaction readers consume canonical v7 training and
    v2 SignedTx grammar respectively, using the history and its local admission.
    The settlement reader supplies the executed transition and frozen schedule. The row verifier
    accepts a returned range by reference. Without rows, only
    the fields that fix the package split are framed (08 §6.5 wrong copy).
    """
    version = header._version
    require(body.length <= header.package_bytes, "availability length")
    require(MIN_BODY_BYTES <= body.length <= limits.body_bytes, "body length")
    r = SpanReader(body, limits.body_bytes)
    r.version(version)
    start = r.pos
    registrations = r.count(limits.registrations, 244)
    require(not transition or not registrations, "transition registrations")
    if registrations:
        if read_registrations is None:
            raise Pending("registration reader")
        with r.record_buffers():
            read_registrations(r, registrations)
    registration_range = r.view(start)

    start = r.pos
    transactions = r.count(limits.transactions)
    require(transactions == header.tx_count, "transaction count")
    if transactions and read_transaction is None:
        raise Pending("transaction reader")
    r.frame_state = {}
    for _ in range(transactions):
        with r.record_buffers():
            read_transaction(r)
    tx_range = r.view(start)
    copied = r.option(lambda: r.take(32))
    # An incorrect copy establishes only the transition's shape and location (spec 08 §6.5).
    # Its value is a body byte under part_root, checked on the matching body.
    require(not rows or copied == transition, "scheduled transition")
    start = r.pos
    improving = r.boolean()
    require(not improving or copied is None, "transition improvement")
    require(not rows or not migration or copied is not None, "migration transition")
    detached, edits = 0, 0
    if improving:
        limits = landing_limits or limits
        require(body.length <= limits.body_bytes, "landing body length")
        r.skip(184)  # anchor, start, trial, draw height and four hashes
        r.version()
        require(r.count(limits.segments, 32) == limits.segments, "delay count")
        r.skip(32 * limits.segments + 32)  # ends and registration root
        edits = r.count(limits.slots, 287)
        require(edits > 0, "empty improvement")
    openings_start = r.pos
    for _ in range(edits):
        _, length = _read_opening(r, limits, version)
        detached += length
        require(detached <= MAX_U128, "detached length overflow")
    openings = r.view(openings_start)
    improvement_range = r.view(start) if improving else None
    require(package_length(body.length, detached, limits.payload_bytes,
                           limits.block_bytes - len(header.encode())) == header.package_bytes,
            "availability length")
    shape = Schedule((), BASE_ROWS)
    if improving and version == V7:
        shape = schedule() if callable(schedule) else schedule
    row_start = r.pos
    if not rows:
        return BodyRanges(body, registration_range, tx_range, improvement_range, openings,
                          r.view(row_start, r.end), None, copied, edits, migration, shape,
                          detached, version, limits)
    rows = read_row_span(r, header.item_count, shape, edits, int(migration), version)
    if improving and version == V7 and not header.bond:
        # BodyBase covers the Improvement prefix, delay and list counts.
        _, maximum = row_bounds(shape)
        require(edits == 1 and maximum + limits.reveal_bytes + ACCEPTED_SUFFIX_BYTES <= PART_BYTES
                and openings.length + rows.length <= PART_BYTES, "one-unit slot bytes")
    return BodyRanges(body, registration_range, tx_range, improvement_range, openings,
                      r.view(row_start, r.end), rows, transition, edits, migration, shape,
                      detached, version, limits)


def part_count(length):
    require(0 < length <= MAX_U64, "package length")
    return 1 + (length - 1) // PART_BYTES


def package_root(chunks, length):
    """Hash raw parts at logical offsets, regardless of source boundaries."""
    count = part_count(length)

    def leaves():
        remaining = length
        size = min(PART_BYTES, remaining)
        sink = HashSink("merkle-leaf", size)
        for chunk in chunks:
            data = memoryview(chunk)
            while data:
                require(remaining > 0, "extra package bytes")
                take = min(len(data), size - sink.count)
                sink.write(data[:take])
                data = data[take:]
                remaining -= take
                if size == sink.count:
                    yield sink.digest()
                    if remaining:
                        size = min(PART_BYTES, remaining)
                        sink = HashSink("merkle-leaf", size)
        require(remaining == 0, "short package bytes")

    digest = root_leaves(leaves())
    return count, digest


@dataclass(frozen=True)
class Package:
    ranges: BodyRanges
    length: int
    _index: Seekable | None
    _payloads: dict
    _resources: Reservations

    def _occurrence(self, index):
        raw = self._index.read_at(index * OCCURRENCE_BYTES, OCCURRENCE_BYTES)
        return int.from_bytes(raw[:8], "little"), raw[8:]

    def chunks(self):
        with self._resources.hold(memory=self._reader_memory):
            yield from self._chunks()

    @property
    def _reader_memory(self):
        return STREAM_MEMORY + 4 * min(self._resources.chunk_bytes, self.length)

    def _chunks(self):
        yield from self.ranges.body.chunks()
        for index in range(self.ranges.edits):
            _, owner = self._occurrence(index)
            yield from self._payloads[owner].chunks()

    def part(self, index):
        with self._resources.hold(memory=self._reader_memory):
            yield from self._part(index)

    def rows(self):
        with self._resources.hold(memory=self._reader_memory):
            yield from self.ranges.row_views()

    def _part(self, index):
        require(0 <= index < part_count(self.length), "part index")
        position = index * PART_BYTES
        end = min(position + PART_BYTES, self.length)
        body = self.ranges.body
        if position < body.length:
            stop = min(end, body.length)
            yield from body.subspan(position, stop - position).chunks()
            position = stop
        if position == end:
            return
        lo, hi = 0, self.ranges.edits
        while lo < hi:
            mid = (lo + hi) // 2
            stop, _ = self._occurrence(mid)
            if stop <= position:
                lo = mid + 1
            else:
                hi = mid
        for i in range(lo, self.ranges.edits):
            stop, owner = self._occurrence(i)
            payload = self._payloads[owner]
            take = min(stop, end) - position
            yield from payload.subspan(position - (stop - payload.length), take).chunks()
            position += take
            if position == end:
                return
        require(position == end, "part span")


@contextmanager
def _restore_on_wait(source_ref, offset):
    try:
        yield
    except Pending:
        source = source_ref()
        if source is not None:
            try:
                source.seek(offset)
            except (OSError, ValueError):
                pass
        raise


@contextmanager
def _retry_source(source, retries):
    """Arrange retry of a seekable input without retaining its copied body."""
    try:
        offset = (source.tell() if hasattr(source, "seek")
                  and (not hasattr(source, "seekable") or source.seekable()) else None)
    except (AttributeError, OSError, ValueError):
        offset = None
    if offset is None:
        yield
        return
    try:
        source_ref = ref(source)
    except TypeError:
        source_ref = None
    if source_ref is None:
        try:
            yield
        finally:
            try:
                source.seek(offset)
            except (OSError, ValueError) as error:
                raise Pending("local input cursor") from error
    else:
        retries.enter_context(_restore_on_wait(source_ref, offset))
        yield


@contextmanager
def open_package(source, length, header, limits, resources, *, pins=None, payloads=None,
                 schedule=None, transition=None, migration=False, landing_limits=None,
                 read_registrations=None, read_transaction=None):
    """Acquire, frame, and index exact body and detached occurrences atomically.

    ``payloads`` returns a context manager yielding (binary source, length) for
    an owner ID or raises Pending. It is called only after the enclosing body
    and all its rows have passed framing. Ranges stay pinned inside this context.
    A wait restores the starting offsets of weak-referenceable seekable inputs.
    Other seekable inputs are restored when the copy attempt ends, including on
    success. Non-seekable inputs are consumed.
    Transaction attempt counters used by read_signed are local to this frame.
    Callbacks must make any other caller-owned state safe to reuse on a wait.
    """
    with resources.hold(memory=STREAM_MEMORY):
        if pins is None:
            require(header._version == V6, "header version")
            header.check_empty_roots()
        else:
            pins.check_header(header)
        limits.check_header(header)
    with ExitStack() as retries, ExitStack() as stack:
        stack.enter_context(resources.hold(memory=PACKAGE_MEMORY))
        body = stack.enter_context(retain(source, length, "block-body", header.body_id, resources, retries=retries))
        del source
        # A conflicting body length can be diagnosed only after authenticating
        # the supplied copy. Allow just one actual I/O page for small packages.
        with resources.hold(memory=STREAM_MEMORY + 4 * min(resources.chunk_bytes, header.package_bytes)):
            ranges = frame_body(body, header, limits, schedule=schedule, transition=transition,
                                migration=migration, landing_limits=landing_limits,
                                read_registrations=read_registrations, read_transaction=read_transaction)
            for _ in ranges.row_views():
                pass
            package = _index_package(stack, retries, ranges, header, resources, payloads)
        yield package


def _index_package(stack, retries, ranges, header, resources, payloads):
    copies = {}
    position = ranges.body.length
    index = None
    if ranges.edits:
        if payloads is None:
            raise Pending("payload reader")
        index_length = ranges.edits * OCCURRENCE_BYTES
        require(index_length <= MAX_U64, "occurrence index length")
        file = stack.enter_context(resources.temporary(index_length))
        index = Seekable(file)
        for owner, signed_length in ranges.occurrences():
            if owner not in copies:
                # Cover the map entry and context bookkeeping for a live pin.
                stack.enter_context(resources.hold(memory=PAYLOAD_ENTRY_MEMORY))
                with payloads(owner) as (payload, supplied_length):
                    copies[owner] = stack.enter_context(
                        retain(payload, supplied_length, "edit-payload", owner, resources, retries=retries))
                del payload
            require(copies[owner].length == signed_length, "opening length")
            position += signed_length
            _write(file, memoryview(u64(position) + owner))
    require(position == header.package_bytes, "availability length")
    package = Package(ranges, position, index, copies, resources)
    _, digest = package_root(package._chunks(), position)
    require(digest == header.part_root, "part root")
    return package
