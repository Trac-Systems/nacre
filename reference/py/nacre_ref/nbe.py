"""00. Bounded canonical NBE primitives and ordered roots."""
from contextlib import contextmanager, nullcontext
from functools import partial
from sys import getsizeof
import unicodedata as ud
from blake3 import blake3

Z = bytes(32)
V1 = b'\x01\x00'
V2 = b'\x02\x00'
NONE = b'\0'
SOME = b'\1'
MAX_U64 = (1 << 64) - 1
MAX_U128 = (1 << 128) - 1


def require(ok, reason="invalid encoding"):
    if not ok:
        raise ValueError(reason)


def checked_net(raw):
    """00 Net contains a nonzero LE network ID and a possibly zero fork ID."""
    require(len(raw) == 8 and any(raw[:4]), "network ID")
    return raw


def integer(x, width, signed=False):
    require(isinstance(x, int))
    try:
        return x.to_bytes(width, "little", signed=signed)
    except OverflowError as e:
        raise ValueError("integer range") from e


u8, u16, u32, u64, u128 = (partial(integer, width=w) for w in (1, 2, 4, 8, 16))
i32, i64 = (partial(integer, width=w, signed=True) for w in (4, 8))


def varint(n):
    require(0 <= n < 1 << 64)
    out = bytearray()
    while n >= 128:
        out.append(128 | (n & 127))
        n >>= 7
    return bytes(out) + u8(n)


def blob(data, cap=1 << 28):
    require(len(data) <= cap)
    return varint(len(data)) + data


def seq(items, cap=1 << 24):
    out = bytearray()
    n = 0
    for item in items:
        n += 1
        require(n <= cap)
        out.extend(item)
    return varint(n) + out


def option(encoded):
    return NONE if encoded is None else SOME + encoded


# CPython 3.13 embeds UCD 15.1. Canonical delta to UCD 16.0, obtained by
# comparing stdlib unicodedata.combining and decomposition across versions.
_CCC = {**dict.fromkeys([0x897, *range(0x10d69, 0x10d6e), 0x1e5ee], 230),
        **dict.fromkeys([0x113ce, 0x113cf, 0x113d0, 0x1612f], 9), 0x1e5ef: 220}
_PAIRS = {chr(i): chr(a) + chr(b) for i, a, b in [
    (0x105c9, 0x105d2, 0x307), (0x105e4, 0x105da, 0x307),
    (0x11383, 0x11382, 0x113c9), (0x11385, 0x11384, 0x113bb),
    (0x1138e, 0x1138b, 0x113c2), (0x11391, 0x11390, 0x113c9),
    (0x113c5, 0x113c2, 0x113c2), (0x113c7, 0x113c2, 0x113b8),
    (0x113c8, 0x113c2, 0x113c9), (0x16121, 0x1611e, 0x1611e),
    (0x16122, 0x1611e, 0x16129), (0x16123, 0x1611e, 0x1611f),
    (0x16124, 0x16129, 0x1611f), (0x16125, 0x1611e, 0x16120),
    (0x16126, 0x16121, 0x1611f), (0x16127, 0x16122, 0x1611f),
    (0x16128, 0x16121, 0x16120), (0x16d68, 0x16d67, 0x16d67),
    (0x16d69, 0x16d63, 0x16d67), (0x16d6a, 0x16d69, 0x16d67)]}
_COMPOSE = {v: k for k, v in _PAIRS.items()}


def nfc(s):
    if s.isascii() or ud.unidata_version == "16.0.0":
        return ud.is_normalized("NFC", s)
    require(ud.unidata_version == "15.1.0", "unsupported Unicode database")

    def ccc(c):
        return _CCC.get(ord(c), ud.combining(c))

    def decompose(c):
        if c in _PAIRS:
            return ''.join(map(decompose, _PAIRS[c]))
        return ud.normalize("NFD", c)

    ordered, marks = [], []
    for c in ''.join(map(decompose, s)):
        if ccc(c):
            marks.append(c)
        else:
            ordered.extend(sorted(marks, key=ccc))
            marks.clear()
            ordered.append(c)
    ordered.extend(sorted(marks, key=ccc))
    out, start, last = [], None, 0
    for c in ordered:
        rank = ccc(c)
        if start is not None and (not last or last < rank):
            pair = out[start] + c
            merged = _COMPOSE.get(pair) or ud.normalize("NFC", pair)
            if len(merged) == 1:
                out[start] = merged
                continue
        if not rank:
            start = len(out)
        out.append(c)
        last = rank
    return ''.join(out) == s


def string(s, cap=1 << 24):
    require(nfc(s), "non-NFC")
    return blob(s.encode(), cap)


class Reader:
    def __init__(self, data, cap=1 << 28):
        require(len(data) <= cap)
        self.data, self.pos, self.end = data, 0, len(data)

    def bounded(self, cap):
        """Read a prefix of the remaining bytes without making a copy."""
        require(cap >= 0, "negative reader bound")
        window = type(self).__new__(type(self))
        window.data, window.pos = self.data, self.pos
        window.start = self.pos
        window.end = min(self.end, self.pos + cap)
        return window

    def take(self, n):
        i = self.pos
        require(0 <= n <= self.end - i, "truncated")
        raw = self.data[i:i + n]
        self.pos += n
        return raw

    def range_bytes(self, start, end, *, retain=True):
        require(0 <= start <= end <= self.end, "reader range")
        return self.data[start:end]

    def range_less(self, first, second):
        """Compare two wire ranges in byte order using equal-sized chunks."""
        left, left_end = first
        right, right_end = second
        common = min(left_end - left, right_end - right)
        for a, b in zip(self.chunks(left, left + common), self.chunks(right, right + common), strict=True):
            if a != b:
                return bytes(a) < bytes(b)
        return left_end - left < right_end - right

    def skip(self, n):
        require(0 <= n <= self.end - self.pos, "truncated")
        self.pos += n

    def chunks(self, start, end, *, unit=1):
        require(0 <= start <= end <= self.end, "reader range")
        yield memoryview(self.data)[start:end]

    def uint(self, width):
        return int.from_bytes(self.take(width), "little")

    def version(self, expected=V1):
        require(self.take(2) == expected, "version")

    def tag(self, allowed):
        t = self.uint(1)
        require(t in allowed, "tag")
        return t

    def boolean(self):
        return bool(self.tag((0, 1)))

    def option(self, read):
        return read() if self.boolean() else None

    def varint(self):
        n = 0
        for i in range(10):
            b = self.uint(1)
            require(i < 9 or b == 1, "varint overflow")
            n |= (b & 127) << (7 * i)
            if b < 128:
                require(i == 0 or b != 0, "non-minimal varint")
                return n
        raise ValueError("varint overflow")

    def count(self, cap, minimum_bytes=1):
        n = self.varint()
        require(n <= cap and n * minimum_bytes <= self.end - self.pos, "length")
        return n

    def blob(self, cap):
        return self.take(self.count(cap))

    def string(self, cap):
        s = self.blob(cap).decode()
        require(nfc(s), "non-NFC")
        return s

    def items(self, read, cap, minimum_bytes=1, ordered_set=False):
        result = []
        previous = None
        for _ in range(self.count(cap, minimum_bytes)):
            i = self.pos
            item = read()
            if ordered_set:
                current = (i, self.pos)
                require(previous is None or self.range_less(previous, current), "set order")
                previous = current
            result.append(item)
        return result

    def finish(self):
        require(self.pos == self.end, "trailing bytes")

    def reserve_record_memory(self, size):
        """A byte reader's caller admits the decoded record."""

    def record_buffers(self):
        return nullcontext()


class SpanReader(Reader):
    """Canonical NBE cursor over an exact, random-access byte range."""

    def __init__(self, span, cap):
        require(span.length <= cap, "reader length")
        self.data, self.pos, self.end = span, 0, span.length
        self.start = 0
        self.buffers = None
        self.frame_state = None

    @contextmanager
    def record_buffers(self):
        """Keep materialized record bytes admitted through the framing callback."""
        previous = self.buffers
        resources = self.data.resources
        with (resources.memory_buffer() if resources is not None else nullcontext()) as buffers:
            self.buffers = buffers
            try:
                yield
            finally:
                self.buffers = previous

    def reserve_record_memory(self, size):
        if self.buffers is not None:
            self.buffers.add(size)

    def bounded(self, cap):
        window = super().bounded(cap)
        window.buffers = self.buffers
        window.frame_state = self.frame_state
        return window

    def take(self, n):
        if n <= self.data.read_limit:
            return super().take(n)
        require(n <= self.end - self.pos, "truncated")
        raw = self.range_bytes(self.pos, self.pos + n)
        self.pos += n
        return raw

    def range_bytes(self, start, end, *, retain=True):
        view = self.view(start, end)
        resources = view.resources
        memory = getsizeof(b"") + view.length
        if resources is None:
            return b"".join(view.chunks())
        kept = retain and self.buffers is not None
        if kept:
            self.reserve_record_memory(memory)
        if view.length <= view.read_limit:
            with (nullcontext() if kept else resources.hold(memory=memory)):
                return view[:]
        scratch = getsizeof(bytearray()) + view.length + 1
        with resources.hold(memory=scratch + (0 if kept else memory)):
            result = bytearray(view.length)
            offset = 0
            for chunk in view.chunks():
                result[offset:offset + len(chunk)] = chunk
                offset += len(chunk)
            return bytes(result)

    def view(self, start, end=None):
        """Return the original bytes as a range, without reading them."""
        end = self.pos if end is None else end
        require(self.start <= start <= end <= self.end, "reader range")
        return self.data.subspan(start, end - start)

    def chunks(self, start, end, *, unit=1):
        yield from self.view(start, end).chunks(unit)


# 00 includes reserved contexts. Knowing a hash tag confers no authority.
H_CONTEXTS = frozenset("""
merkle-leaf merkle-node merkle-empty tokenizer chunk manifest release patch coefficients
inverse-root scorer sample score-vector edit-declaration edit-payload recipe-input probe-result
exam-blob exam-source exam-document exam-problem exam-shard exam-suites exam-pool exam-seal exam-view exam-draw
exam-items exam-generate exam-bridge guard-sample exam-scores exam-result genesis draw-input draw-step seed
commit-hide commit-stamp commit-core registration-order training-delegation commit reveal-core
reveal score-core block-header block-body state
parameters reward-table account state-key state-value state-leaf state-node
object-id name htlc bounty-test tx tx-witness contract-code contract-account storage-key
webauthn-challenge hybrid-kem rules formats proposal upgrade-state upgrade-spec
format-definition retirement transition fork-id migration migration-transform migration-draw
swarm-topic kem-announce transport-object snapshot-index snapshot-part export-index
export-file api-object provider-quote provider-response tab-total infer-request infer-output
dispute-id
""".split())


def _hasher(tag):
    require(tag in H_CONTEXTS, "unknown H context")
    return blake3(derive_key_context="nacre/v1/" + tag)


def H(tag, data):
    require(tag in H_CONTEXTS, "unknown H context")
    return blake3(data, derive_key_context="nacre/v1/" + tag).digest()


class HashSink:
    """Incrementally hash a u64 byte stream, optionally with an exact length."""

    def __init__(self, tag, length=None):
        require(length is None or 0 <= length <= MAX_U64, "hash length")
        self._state = _hasher(tag)
        self.length = length
        self.count = 0

    def write(self, data):
        count = self.count + len(data)
        limit = MAX_U64 if self.length is None else self.length
        require(count <= limit, "hash length")
        self._state.update(data)
        self.count = count

    def digest(self):
        require(self.length is None or self.count == self.length, "hash length")
        return self._state.digest()


def hash_parts(tag, parts, length=None):
    sink = HashSink(tag, length)
    for part in parts:
        sink.write(part)
    return sink.digest()


EMPTY = H("merkle-empty", b"")


def _frontier(leaves, index=None, count=None):
    """Fold a leaf stream, recording only the merges on the target path."""
    peaks = []
    siblings = []
    seen = 0

    def merge(left, right):
        left_hash, left_target = left
        right_hash, right_target = right
        if left_target or right_target:
            siblings.append(right_hash if left_target else left_hash)
        return H("merkle-node", left_hash + right_hash), left_target or right_target

    limit = MAX_U64 if count is None else count
    for leaf in leaves:
        require(seen < limit, "merkle count")
        carry = leaf, seen == index
        seen += 1
        level = 0
        while level < len(peaks) and peaks[level] is not None:
            carry = merge(peaks[level], carry)
            peaks[level] = None
            level += 1
        if level == len(peaks):
            peaks.append(carry)
        else:
            peaks[level] = carry
    require(count is None or seen == count, "merkle count")
    tail = None
    for peak in peaks:
        if peak is not None:
            tail = merge(peak, tail) if tail is not None else peak
    return tail[0] if tail is not None else EMPTY, siblings


def root_leaves(leaves):
    """Combine already domain-separated leaf hashes using odd promotion."""
    digest, _ = _frontier(leaves)
    return digest


def root(items):
    return root_leaves(H("merkle-leaf", item) for item in items)


def list_branch(items, index, count):
    """Consume exactly count raw items once and return the root and encoded path."""
    require(0 <= index < count <= MAX_U64, "list proof location")
    digest, siblings = _frontier((H("merkle-leaf", item) for item in items), index, count)
    return digest, V1 + u64(index) + u64(count) + seq(siblings, 64)


def list_proof(items, index):
    return list_branch(items, index, len(items))[1]


def read_list_proof(r, item, expected, index, count, cap):
    """Consume one complete 00 ListProof, including v even when embedded by 12."""
    r.version()
    require((r.uint(8), r.uint(8)) == (index, count) and 0 <= index < count <= cap)
    n = r.count(64, 32)
    node = H("merkle-leaf", item)
    while count > 1:
        if index ^ 1 < count:
            require(n > 0)
            s = r.take(32)
            node = H("merkle-node", s + node if index & 1 else node + s)
            n -= 1
        index, count = index // 2, (count + 1) // 2
    require(n == 0 and node == expected, "list proof")


def verify_list(proof, item, expected, index, count, cap):
    r = Reader(proof)
    read_list_proof(r, item, expected, index, count, cap)
    r.finish()
    return True
