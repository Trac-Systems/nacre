"""FIPS 205 SLH-DSA-SHAKE-128s for the optional 09 test vector only.

Scalar reference with fixed test coins, no side-channel protections. Addresses
and base-2^b digits inside the primitive use big endian, independently of NBE.
"""
from hashlib import shake_256
from .nbe import require

N, HEIGHT, LAYERS, A, K = 16, 9, 7, 12, 14
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


def shake(data):
    return shake_256(data).digest(N)


def be(i):
    return i.to_bytes(4, "big")


def digits(data, width, count):
    x = int.from_bytes(data, "big")
    return [(x >> (len(data) * 8 - width * (i + 1))) & ((1 << width) - 1) for i in range(count)]


def wots_digits(message):
    values = digits(message, 4, 32)
    checksum = sum(15 - x for x in values)
    return values + [checksum >> 8, (checksum >> 4) & 15, checksum & 15]


def domain(pub_seed, layer, tree, role, keypair=0):
    return pub_seed + be(layer) + tree.to_bytes(12, "big") + be(role) + be(keypair)


def chain(prefix, x, start, end):
    for i in range(start, end):
        x = shake(prefix + be(i) + x)
    return x


def wots(seed, pub_seed, layer, tree, index, message=None, signature=None):
    """Emit the leaf and optionally sign, or finish the chains from a signature."""
    prf = domain(pub_seed, layer, tree, WOTS_PRF, index)
    hashing = domain(pub_seed, layer, tree, WOTS_HASH, index)
    pk = domain(pub_seed, layer, tree, WOTS_PK, index) + bytes(8)
    steps = wots_digits(message) if message is not None else [0] * 35
    ends, sig = [], []
    for i, stop in enumerate(steps):
        prefix = hashing + be(i)
        if signature is None:
            secret = shake(prf + be(i) + bytes(4) + seed)
            part = chain(prefix, secret, 0, stop)
        else:
            part = signature[N * i:N * (i + 1)]
        sig.append(part)
        ends.append(chain(prefix, part, stop, 15))
    return shake(pk + b"".join(ends)), b"".join(sig)


def reduce_tree(leaves, prefix, offset, target):
    """Authentication path of one leaf, with absolute tree indices for FORS."""
    auth = []
    level = 0
    while len(leaves) > 1:
        auth.append(leaves[target ^ 1])
        target >>= 1
        offset >>= 1
        level += 1
        header = prefix + be(level)
        leaves = [shake(header + be(offset + i // 2) + leaves[i] + leaves[i + 1])
                  for i in range(0, len(leaves), 2)]
    return leaves[0], b"".join(auth)


def ascend(leaf, prefix, index, path):
    for i in range(0, len(path), N):
        other = path[i:i + N]
        pair = other + leaf if index & 1 else leaf + other
        index >>= 1
        leaf = shake(prefix + be(i // N + 1) + be(index) + pair)
    return leaf


def xmss(seed, pub_seed, layer, tree, index, message=None):
    leaves = []
    for i in range(1 << HEIGHT):
        leaf, part = wots(seed, pub_seed, layer, tree, i, message if i == index else None)
        leaves.append(leaf)
        if i == index:
            signature = part
    root, auth = reduce_tree(leaves, domain(pub_seed, layer, tree, TREE), 0, index)
    return root, signature + auth


def fors(seed, pub_seed, tree, leaf, message, signature=None):
    prf = domain(pub_seed, 0, tree, FORS_PRF, leaf) + bytes(4)
    prefix = domain(pub_seed, 0, tree, FORS_TREE, leaf)
    pk = domain(pub_seed, 0, tree, FORS_ROOTS, leaf) + bytes(8)
    roots, parts = [], []
    for i, index in enumerate(digits(message, A, K)):
        offset = i << A
        addr = prefix + bytes(4)
        if signature is None:
            secrets = [shake(prf + be(j) + seed) for j in range(offset, offset + (1 << A))]
            leaves = [shake(addr + be(offset + j) + value) for j, value in enumerate(secrets)]
            top, path = reduce_tree(leaves, prefix, offset, index)
            parts.append(secrets[index] + path)
        else:
            start = i * (A + 1) * N
            part = signature[start:start + (A + 1) * N]
            node = shake(addr + be(offset + index) + part[:N])
            top = ascend(node, prefix, offset + index, part[N:])
        roots.append(top)
    return shake(pk + b"".join(roots)), b"".join(parts)


def parse_digest(randomizer, public, message):
    h = shake_256(randomizer + public + message).digest(30)
    tree = int.from_bytes(h[21:28], "big") & ((1 << 54) - 1)
    leaf = int.from_bytes(h[28:], "big") & 511
    return h[:21], tree, leaf


def public_key(seeds):
    require(len(seeds) == 3 * N)
    pub = seeds[2 * N:]
    root, _ = xmss(seeds[:N], pub, LAYERS - 1, 0, 0)
    return pub + root


def sign(seeds, public, message, ctx):
    framed = bytes([0, len(ctx)]) + ctx + message
    randomizer = shake(seeds[N:2 * N] + bytes(N) + framed)
    md, tree, leaf = parse_digest(randomizer, public, framed)
    pub = public[:N]
    node, proof = fors(seeds[:N], pub, tree, leaf, md)
    out = [randomizer, proof]
    for layer in range(LAYERS):
        node, proof = xmss(seeds[:N], pub, layer, tree, leaf, node)
        out.append(proof)
        leaf, tree = tree & 511, tree >> HEIGHT
    require(node == public[N:])
    return b"".join(out)


def verify(public, signature, message, ctx):
    require(len(public) == 32 and len(signature) == 7856)
    framed = bytes([0, len(ctx)]) + ctx + message
    md, tree, leaf = parse_digest(signature[:N], public, framed)
    pub = public[:N]
    end = N + K * (A + 1) * N
    node, _ = fors(None, pub, tree, leaf, md, signature[N:end])
    for layer in range(LAYERS):
        start, end = end, end + (35 + HEIGHT) * N
        node, _ = wots(None, pub, layer, tree, leaf, node, signature[start:start + 35 * N])
        node = ascend(node, domain(pub, layer, tree, TREE), leaf, signature[start + 35 * N:end])
        leaf, tree = tree & 511, tree >> HEIGHT
    return node == public[N:]
