"""R13 column recipe shared by the Rust and Python suites (standard library only)."""
from struct import pack

QUOTAS = (300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48,
          64, 4, 4, 4, 4, 4, 4, 4, 4)
F = 1 << 32
LOSS_MAX = 128 * 525 * F
V = 154880
MASK = 2**64 - 1
SEED = bytes(range(32))

# name, wide, scale, levels, enabled IDs, first comparison, comparisons, draw pin, first model pin.
# A wide case without a scale is the executed migration on R = 1544.
CASES = (
    ("legacy", False, None, None, None, 1, 2, 0x51, 0x80),
    ("migration", True, None, None, None, 0, 1, 0x52, 0x90),
    ("launch", True, 1, (0,) * 32, tuple(range(32)), 1, 3, 0x53, 0xA0),
    ("raised", True, 2, (7, 0, 0, 2) + (0,) * 28, (0, 3, 31), 1, 2, 0x54, 0xB0),
)


def leb(value):
    out = bytearray()
    while value >= 128:
        value, digit = divmod(value, 128)
        out.append(128 + digit)
    out.append(value)
    return bytes(out)


def pin(n):
    return n.to_bytes(32, "little")


def mix(e, p):
    return (e * 0x9E3779B97F4A7C15 + p * 0xBF58476D1CE4E5B9 + 1) & MASK


def endpoint(kind, e, p, cap):
    """Endpoint e at position p; a shared endpoint is the same function of (e, p)."""
    m = mix(e, p)
    if kind <= 6:
        value = m % (LOSS_MAX + 1)
    elif kind <= 16:
        value = m % (F + 1)
    else:
        value = F * ((e + p) % 2)
    checks = {9: ((m >> 7) % (F + 1),), 15: (F * ((e + p) % 2),),
              16: (F * (e % 2), F * ((e + p + 1) % 2))}.get(kind, ())
    history = (tuple(V - 1 - (((m >> 16) + t * 977) % 8192) for t in range(1 + m % min(cap, 5)))
               if cap else ())
    return value, checks, history


def stored():
    """Synthetic (kind, ordinal) selections in kind order whose ordinals differ from i."""
    return [(kind, (7 * i + 3 * kind + 1) % (quota + 5))
            for kind, quota in enumerate(QUOTAS) for i in range(quota)]


def score(value, checks):
    return pack("<Q", value) + leb(len(checks)) + b"".join(pack("<Q", c) for c in checks)


def history(ids):
    return leb(len(ids)) + b"".join(pack("<I", i) for i in ids)


def row(wide, comparison, position, kind, ordinal, left, right, cap):
    out = pack("<QQBI" if wide else "<QHBI", comparison, position, kind, ordinal)
    out += score(*left[:2]) + score(*right[:2])
    if cap:
        out += history(left[2]) + history(right[2])
    return out


def panel(wide, recipes, first, comparisons):
    """Rows per comparison for recipes [(kind, ordinal, history cap)]."""
    return [[row(wide, first + j, p, kind, ordinal,
                 endpoint(kind, j, p, cap), endpoint(kind, j + 1, p, cap), cap)
             for p, (kind, ordinal, cap) in enumerate(recipes)]
            for j in range(comparisons)]
