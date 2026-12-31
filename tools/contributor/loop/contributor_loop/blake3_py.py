"""BLAKE3 in pure Python, for machines without the blake3 module.

Only what the loop needs: the 32-byte output of the hash, keyed and
derive-key modes. About 1 MB per second; a payload of a few MiB takes
seconds.
"""

import struct

IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
KEYED_HASH, DERIVE_KEY_CONTEXT, DERIVE_KEY_MATERIAL = 16, 32, 64
CHUNK = 1024
BLOCK = 64
MASK = 0xFFFFFFFF


def _compress(cv, words, counter, length, flags):
    s = list(cv) + list(IV[:4]) + [counter & MASK, (counter >> 32) & MASK, length, flags]
    m = list(words)
    for round_index in range(7):
        for a, b, c, d, x, y in ((0, 4, 8, 12, 0, 1), (1, 5, 9, 13, 2, 3), (2, 6, 10, 14, 4, 5),
                                 (3, 7, 11, 15, 6, 7), (0, 5, 10, 15, 8, 9), (1, 6, 11, 12, 10, 11),
                                 (2, 7, 8, 13, 12, 13), (3, 4, 9, 14, 14, 15)):
            sa = (s[a] + s[b] + m[x]) & MASK
            sd = s[d] ^ sa
            sd = ((sd >> 16) | (sd << 16)) & MASK
            sc = (s[c] + sd) & MASK
            sb = s[b] ^ sc
            sb = ((sb >> 12) | (sb << 20)) & MASK
            sa = (sa + sb + m[y]) & MASK
            sd ^= sa
            sd = ((sd >> 8) | (sd << 24)) & MASK
            sc = (sc + sd) & MASK
            sb ^= sc
            sb = ((sb >> 7) | (sb << 25)) & MASK
            s[a], s[b], s[c], s[d] = sa, sb, sc, sd
        if round_index < 6:
            m = [m[i] for i in PERMUTATION]
    return [s[i] ^ s[i + 8] for i in range(8)]


def _words(block):
    return struct.unpack("<16I", block.ljust(BLOCK, b"\0"))


def _chunk_node(data, index, key, flags):
    """The last block of chunk INDEX as (cv, words, counter, length, flags)."""
    cv = key
    blocks = [data[i:i + BLOCK] for i in range(0, len(data), BLOCK)] or [b""]
    for number, block in enumerate(blocks[:-1]):
        cv = _compress(cv, _words(block), index, BLOCK, flags | (CHUNK_START if number == 0 else 0))
    last = blocks[-1]
    start = CHUNK_START if len(blocks) == 1 else 0
    return cv, _words(last), index, len(last), flags | start | CHUNK_END


def _node(data, first_chunk, key, flags):
    count = max(1, -(-len(data) // CHUNK))
    if count == 1:
        return _chunk_node(data, first_chunk, key, flags)
    left = 1 << ((count - 1).bit_length() - 1)
    left_cv = _cv(_node(data[:left * CHUNK], first_chunk, key, flags))
    right_cv = _cv(_node(data[left * CHUNK:], first_chunk + left, key, flags))
    return key, tuple(left_cv + right_cv), 0, BLOCK, flags | PARENT


def _cv(node):
    return _compress(*node)


def _root(node):
    cv, words, counter, length, flags = node
    return struct.pack("<8I", *_compress(cv, words, counter, length, flags | ROOT))


def _hash(data, key, flags):
    return _root(_node(bytes(data), 0, key, flags))


def blake3_hex(data, key=None):
    if key is None:
        return _hash(data, IV, 0).hex()
    return _hash(data, struct.unpack("<8I", key), KEYED_HASH).hex()


def derive_key_hex(context, material):
    context_key = _hash(context.encode(), IV, DERIVE_KEY_CONTEXT)
    return _hash(material, struct.unpack("<8I", context_key), DERIVE_KEY_MATERIAL).hex()


def derive_key_stream_hex(context, pieces):
    """Derive a key over an input stream, retaining only the pending chunk and subtree hashes."""
    key = struct.unpack("<8I", _hash(context.encode(), IV, DERIVE_KEY_CONTEXT))
    flags = DERIVE_KEY_MATERIAL
    pending, index, left = b"", 0, []

    def parent(first, second):
        return key, tuple(first + second), 0, BLOCK, flags | PARENT

    for piece in pieces:
        data = pending + piece
        offset = 0
        while len(data) - offset > CHUNK:
            node = _chunk_node(data[offset:offset + CHUNK], index, key, flags)
            offset += CHUNK
            index += 1
            width = index
            while width % 2 == 0:
                node = parent(left.pop(), _cv(node))
                width //= 2
            left.append(_cv(node))
        pending = data[offset:]
    node = _chunk_node(pending, index, key, flags)
    while left:
        node = parent(left.pop(), _cv(node))
    return _root(node).hex()
