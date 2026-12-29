"""Standard-library BLAKE3 for hosts without the ``blake3`` package.

The interface is the subset the reference uses: ``blake3(data, key=...,
derive_key_context=...)``, ``update``, ``copy``, ``digest(length)`` and
``hexdigest(length)``. It follows the BLAKE3 specification's reference
structure with an unrolled compression function. It is slow but exact; the
founding verifier installs it only when the package is absent.
"""
from struct import pack, unpack_from

__all__ = ["blake3"]

_MASK = 0xFFFFFFFF
_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START, _CHUNK_END, _PARENT, _ROOT = 1, 2, 4, 8
_KEYED_HASH, _DERIVE_KEY_CONTEXT, _DERIVE_KEY_MATERIAL = 16, 32, 64
_BLOCK_LEN, _CHUNK_LEN = 64, 1024


def _schedule():
    order, rounds = list(range(16)), []
    for _ in range(7):
        rounds.append(tuple(order))
        order = [order[i] for i in _PERMUTATION]
    return tuple(rounds)


_SCHEDULE = _schedule()


def _compress(cv, m, counter, block_len, flags):
    """The 16-word compression output for one block of 16 message words."""
    s0, s1, s2, s3, s4, s5, s6, s7 = cv
    s8, s9, s10, s11 = _IV[0], _IV[1], _IV[2], _IV[3]
    s12, s13, s14, s15 = counter & _MASK, (counter >> 32) & _MASK, block_len, flags
    M = _MASK
    for r in _SCHEDULE:
        # Columns.
        s0 = (s0 + s4 + m[r[0]]) & M; s12 ^= s0; s12 = (s12 >> 16) | ((s12 << 16) & M)
        s8 = (s8 + s12) & M; s4 ^= s8; s4 = (s4 >> 12) | ((s4 << 20) & M)
        s0 = (s0 + s4 + m[r[1]]) & M; s12 ^= s0; s12 = (s12 >> 8) | ((s12 << 24) & M)
        s8 = (s8 + s12) & M; s4 ^= s8; s4 = (s4 >> 7) | ((s4 << 25) & M)
        s1 = (s1 + s5 + m[r[2]]) & M; s13 ^= s1; s13 = (s13 >> 16) | ((s13 << 16) & M)
        s9 = (s9 + s13) & M; s5 ^= s9; s5 = (s5 >> 12) | ((s5 << 20) & M)
        s1 = (s1 + s5 + m[r[3]]) & M; s13 ^= s1; s13 = (s13 >> 8) | ((s13 << 24) & M)
        s9 = (s9 + s13) & M; s5 ^= s9; s5 = (s5 >> 7) | ((s5 << 25) & M)
        s2 = (s2 + s6 + m[r[4]]) & M; s14 ^= s2; s14 = (s14 >> 16) | ((s14 << 16) & M)
        s10 = (s10 + s14) & M; s6 ^= s10; s6 = (s6 >> 12) | ((s6 << 20) & M)
        s2 = (s2 + s6 + m[r[5]]) & M; s14 ^= s2; s14 = (s14 >> 8) | ((s14 << 24) & M)
        s10 = (s10 + s14) & M; s6 ^= s10; s6 = (s6 >> 7) | ((s6 << 25) & M)
        s3 = (s3 + s7 + m[r[6]]) & M; s15 ^= s3; s15 = (s15 >> 16) | ((s15 << 16) & M)
        s11 = (s11 + s15) & M; s7 ^= s11; s7 = (s7 >> 12) | ((s7 << 20) & M)
        s3 = (s3 + s7 + m[r[7]]) & M; s15 ^= s3; s15 = (s15 >> 8) | ((s15 << 24) & M)
        s11 = (s11 + s15) & M; s7 ^= s11; s7 = (s7 >> 7) | ((s7 << 25) & M)
        # Diagonals.
        s0 = (s0 + s5 + m[r[8]]) & M; s15 ^= s0; s15 = (s15 >> 16) | ((s15 << 16) & M)
        s10 = (s10 + s15) & M; s5 ^= s10; s5 = (s5 >> 12) | ((s5 << 20) & M)
        s0 = (s0 + s5 + m[r[9]]) & M; s15 ^= s0; s15 = (s15 >> 8) | ((s15 << 24) & M)
        s10 = (s10 + s15) & M; s5 ^= s10; s5 = (s5 >> 7) | ((s5 << 25) & M)
        s1 = (s1 + s6 + m[r[10]]) & M; s12 ^= s1; s12 = (s12 >> 16) | ((s12 << 16) & M)
        s11 = (s11 + s12) & M; s6 ^= s11; s6 = (s6 >> 12) | ((s6 << 20) & M)
        s1 = (s1 + s6 + m[r[11]]) & M; s12 ^= s1; s12 = (s12 >> 8) | ((s12 << 24) & M)
        s11 = (s11 + s12) & M; s6 ^= s11; s6 = (s6 >> 7) | ((s6 << 25) & M)
        s2 = (s2 + s7 + m[r[12]]) & M; s13 ^= s2; s13 = (s13 >> 16) | ((s13 << 16) & M)
        s8 = (s8 + s13) & M; s7 ^= s8; s7 = (s7 >> 12) | ((s7 << 20) & M)
        s2 = (s2 + s7 + m[r[13]]) & M; s13 ^= s2; s13 = (s13 >> 8) | ((s13 << 24) & M)
        s8 = (s8 + s13) & M; s7 ^= s8; s7 = (s7 >> 7) | ((s7 << 25) & M)
        s3 = (s3 + s4 + m[r[14]]) & M; s14 ^= s3; s14 = (s14 >> 16) | ((s14 << 16) & M)
        s9 = (s9 + s14) & M; s4 ^= s9; s4 = (s4 >> 12) | ((s4 << 20) & M)
        s3 = (s3 + s4 + m[r[15]]) & M; s14 ^= s3; s14 = (s14 >> 8) | ((s14 << 24) & M)
        s9 = (s9 + s14) & M; s4 ^= s9; s4 = (s4 >> 7) | ((s4 << 25) & M)
    return (s0 ^ s8, s1 ^ s9, s2 ^ s10, s3 ^ s11, s4 ^ s12, s5 ^ s13, s6 ^ s14, s7 ^ s15,
            s8 ^ cv[0], s9 ^ cv[1], s10 ^ cv[2], s11 ^ cv[3], s12 ^ cv[4], s13 ^ cv[5], s14 ^ cv[6], s15 ^ cv[7])


def _words(block):
    """Sixteen little-endian words of one zero-padded block."""
    if len(block) < _BLOCK_LEN:
        block = bytes(block) + bytes(_BLOCK_LEN - len(block))
    return unpack_from("<16I", block)


class _Output:
    __slots__ = ("cv", "block", "counter", "block_len", "flags")

    def __init__(self, cv, block, counter, block_len, flags):
        self.cv, self.block, self.counter, self.block_len, self.flags = cv, block, counter, block_len, flags

    def chaining_value(self):
        return _compress(self.cv, self.block, self.counter, self.block_len, self.flags)[:8]

    def root_bytes(self, length, seek=0):
        out = bytearray()
        counter, skip = divmod(seek, 2 * 32)
        while len(out) < length + skip:
            words = _compress(self.cv, self.block, counter, self.block_len, self.flags | _ROOT)
            out += pack("<16I", *words)
            counter += 1
        return bytes(out[skip:skip + length])


class _Chunk:
    __slots__ = ("cv", "counter", "flags", "buffer", "blocks")

    def __init__(self, key, counter, flags):
        self.cv, self.counter, self.flags = key, counter, flags
        self.buffer, self.blocks = b"", 0

    def length(self):
        return _BLOCK_LEN * self.blocks + len(self.buffer)

    def _start(self):
        return _CHUNK_START if self.blocks == 0 else 0

    def update(self, data, start, end):
        """Absorb data[start:end]; the caller keeps the chunk within 1024 bytes."""
        buffer = self.buffer
        if buffer:
            take = min(_BLOCK_LEN - len(buffer), end - start)
            buffer += bytes(data[start:start + take])
            start += take
            if len(buffer) == _BLOCK_LEN and start < end:
                self.cv = _compress(self.cv, _words(buffer), self.counter, _BLOCK_LEN,
                                    self.flags | self._start())[:8]
                self.blocks += 1
                buffer = b""
        # Keep the final block buffered: it may be the chunk's last.
        while end - start > _BLOCK_LEN:
            self.cv = _compress(self.cv, unpack_from("<16I", data, start), self.counter, _BLOCK_LEN,
                                self.flags | self._start())[:8]
            self.blocks += 1
            start += _BLOCK_LEN
        if start < end:
            buffer += bytes(data[start:end])
        self.buffer = buffer

    def output(self):
        return _Output(self.cv, _words(self.buffer), self.counter, len(self.buffer),
                       self.flags | self._start() | _CHUNK_END)


class blake3:
    """A BLAKE3 hasher with the reference's subset of the package interface."""

    name = "blake3"
    digest_size = 32
    block_size = 64
    key_size = 32

    def __init__(self, data=b"", /, *, key=None, derive_key_context=None, max_threads=1, usedforsecurity=True):
        if key is not None and derive_key_context is not None:
            raise ValueError("key and derive_key_context are exclusive")
        if key is not None:
            key = bytes(key)
            if len(key) != 32:
                raise ValueError("BLAKE3 keys are 32 bytes")
            self._key, self._flags = unpack_from("<8I", key), _KEYED_HASH
        elif derive_key_context is not None:
            context = derive_key_context.encode() if isinstance(derive_key_context, str) else bytes(derive_key_context)
            material = blake3._raw(_IV, _DERIVE_KEY_CONTEXT, context).digest(32)
            self._key, self._flags = unpack_from("<8I", material), _DERIVE_KEY_MATERIAL
        else:
            self._key, self._flags = _IV, 0
        self._stack = []
        self._chunk = _Chunk(self._key, 0, self._flags)
        if data:
            self.update(data)

    @classmethod
    def _raw(cls, key, flags, data):
        hasher = cls.__new__(cls)
        hasher._key, hasher._flags, hasher._stack = key, flags, []
        hasher._chunk = _Chunk(key, 0, flags)
        hasher.update(data)
        return hasher

    def _push(self, cv, total):
        while total & 1 == 0:
            cv = _Output(self._key, self._stack.pop() + cv, 0, _BLOCK_LEN, _PARENT | self._flags).chaining_value()
            total >>= 1
        self._stack.append(cv)

    def update(self, data, /):
        data = memoryview(data).cast("B") if not isinstance(data, (bytes, bytearray)) else data
        start, end = 0, len(data)
        while start < end:
            chunk = self._chunk
            if chunk.length() == _CHUNK_LEN:
                total = chunk.counter + 1
                self._push(chunk.output().chaining_value(), total)
                chunk = self._chunk = _Chunk(self._key, total, self._flags)
            take = min(_CHUNK_LEN - chunk.length(), end - start)
            chunk.update(data, start, start + take)
            start += take
        return self

    def copy(self):
        other = blake3.__new__(blake3)
        other._key, other._flags, other._stack = self._key, self._flags, list(self._stack)
        chunk = _Chunk(self._chunk.cv, self._chunk.counter, self._chunk.flags)
        chunk.buffer, chunk.blocks = self._chunk.buffer, self._chunk.blocks
        other._chunk = chunk
        return other

    def _output(self):
        output = self._chunk.output()
        for cv in reversed(self._stack):
            output = _Output(self._key, cv + output.chaining_value(), 0, _BLOCK_LEN, _PARENT | self._flags)
        return output

    def digest(self, length=32, *, seek=0):
        if length < 0 or seek < 0:
            raise ValueError("negative output length or seek")
        return self._output().root_bytes(length, seek)

    def hexdigest(self, length=32, *, seek=0):
        return self.digest(length, seek=seek).hex()
