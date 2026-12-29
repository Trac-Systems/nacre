"""Hand-framed V1 fixtures. The recipe receives a domain hash function."""
from struct import pack, unpack_from

BASE = 1544
QUOTAS = (300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48,
          64, 4, 4, 4, 4, 4, 4, 4, 4)
FACTORS = (1, 2, 4, 8, 16, 32, 64, 126)
PART_BYTES = 1_048_576
F = 1 << 32
V = 154880
NET = bytes.fromhex("0400000000000000")
SEED = bytes(range(32))
TINY = {"InitialWork": 8, "WorkMin": 1, "Segments": 4, "Steps": 32, "StampBits": 8, "FreeBits": 1}


def leb(value):
    out = bytearray()
    while value >= 128:
        value, digit = divmod(value, 128)
        out.append(128 + digit)
    out.append(value)
    return bytes(out)


def pin(n):
    return n.to_bytes(32, "little")


def ordered_layers(digest, items):
    layer = [digest("merkle-leaf", item) for item in items]
    yield layer
    while len(layer) > 1:
        layer = [digest("merkle-node", layer[i] + layer[i + 1])
                 for i in range(0, len(layer) - 1, 2)] + (layer[-1:] if len(layer) % 2 else [])
        yield layer


def ordered_root(digest, items):
    last = []
    for last in ordered_layers(digest, items):
        pass
    return last[0] if last else digest("merkle-empty", b"")


def path(layers, index):
    count = len(layers[0])
    siblings = []
    cursor = index
    for layer in layers[:-1]:
        sibling = cursor ^ 1
        if sibling < len(layer):
            siblings.append(layer[sibling])
        cursor //= 2
    return pack("<HQQ", 1, index, count) + leb(len(siblings)) + b"".join(siblings)


def roster(count, enabled):
    return [(i, 1, int(i == 3), int(i in enabled)) for i in range(count)]


def extension(entries):
    return pack("<9H", 2, *FACTORS) + leb(len(entries)) + b"".join(pack("<QHBB", *entry) for entry in entries)


def pool0():
    return (bytes.fromhex("020000000007")
            + b"".join(pack("<BI", kind, quota) + b"\x01" + pin(0x10 + kind)
                       for kind, quota in enumerate(QUOTAS[:7])) + pin(0x77))


def pool(old, entries):
    return bytes.fromhex("0300000100") + old[5:] + extension(entries)


def plan(scale, levels):
    return pack("<HI", 2, scale) + leb(len(levels)) + bytes(levels)


def view(digest, pool_id, posts=()):
    return digest("exam-view", b"\x01\x00" + pool_id + leb(len(posts)) + b"".join(posts))


def draw(digest, seed, view_id, buckets, plan_bytes=None):
    rows, selected = [], []
    for kind, quota in enumerate(QUOTAS):
        bucket = buckets[kind]
        order = list(range(len(bucket)))
        for position in range(quota):
            def pick(purpose, choices):
                key = b"\x01\x00" + seed + view_id + pack("<BBI", purpose, kind, position)
                word, = unpack_from("<Q", digest("exam-draw", key))
                return word * choices // 2**64

            swap = position + pick(0, len(bucket) - position)
            order[position], order[swap] = order[swap], order[position]
            ordinal = order[position]
            family, problem, length = bucket[ordinal]
            start = pick(1, length - (2048 if kind == 6 else 160) + 1) if kind < 7 else 0
            rows.append(pack("<BI", kind, position) + family + problem + pack("<I", start))
            selected.append((kind, ordinal))
    prefix = b"\x01\x00" if plan_bytes is None else b"\x02\x00"
    return prefix + seed + view_id + (plan_bytes or b"") + b"\x88\x0c" + b"".join(rows), selected


def bands(entries, scale, levels):
    start = BASE
    for (family, generator, class_, share), level in zip(entries, levels, strict=True):
        if not (scale and share):
            continue
        quota = (64 if class_ else 16) * scale
        for band in (0, level) if level else (0,):
            size = quota // (2 if level else 1)
            yield family, generator, class_, band, start, size
            start += size


def score(value, checks=()):
    return pack("<Q", value) + leb(len(checks)) + b"".join(pack("<Q", c) for c in checks)


def score_values(kind, endpoint):
    if kind == 9:
        return endpoint, (F - endpoint,)
    if kind == 15:
        return F - endpoint, (F * (endpoint % 2),)
    if kind == 16:
        return endpoint, (F, F * (endpoint % 2))
    if kind >= 17:
        return F * (endpoint % 2), ()
    return endpoint, ()


def scores(draw_id, model, column, wide):
    prefix = b"\x02\x00" if wide else b"\x01\x00"
    return prefix + draw_id + model + leb(len(column)) + b"".join(score(*row) for row in column)


def history(ids):
    return leb(len(ids)) + b"".join(pack("<I", i) for i in ids)


def item(comparison, position, kind, ordinal, left, right, histories=(), *, wide=True):
    prefix = pack("<QQBI" if wide else "<QHBI", comparison, position, kind, ordinal)
    return prefix + score(*left) + score(*right) + b"".join(history(ids) for ids in histories)


def result_prefix(draw_id, before, after, wide):
    return (b"\x03\x00" if wide else b"\x02\x00") + draw_id + before + after


def header(digest, version, body, *, height=1, parent=pin(1), item_count=0, item_root=None,
           tx_count=0, tx_roots=None, availability=None, bond=0, attestation=None, nonce=0):
    empty = digest("merkle-empty", b"")
    if tx_roots is None:
        tx_roots = (empty, empty, empty)
    if availability is None:
        availability = body
    parts = [availability[i:i + PART_BYTES] for i in range(0, len(availability), PART_BYTES)]
    # Genesis, producer, Rules, parameters, Pool, Suites, model and State are distinct.
    core = (pack("<H", version) + NET + pin(1) + pack("<Q", height) + parent
            + pack("<QQ", height * 600000, 8) + b"".join(pin(n) for n in range(2, 9))
            + pack("<I", tx_count) + b"".join(tx_roots)
            + pack("<Q", item_count) + (empty if item_root is None else item_root)
            + pack("<QQQ", 0, 0, 0) + digest("block-body", body) + pack("<Q", len(availability))
            + ordered_root(digest, parts) + bond.to_bytes(16, "little"))
    return core + (b"\0" if attestation is None else b"\x01" + attestation) + nonce.to_bytes(16, "little")


def markdown_rows(text, first):
    lines = iter(text.splitlines())
    next(line for line in lines if line.startswith("| " + first + " |"))
    next(lines)
    for line in lines:
        if not line.startswith("|"):
            break
        yield [cell.strip() for cell in line.strip("|").split("|")]


def parameter_fields(documents, *, active=False, tiny=False):
    """Read the printed values, bounds and units, with the two profile substitutions."""
    owner = documents[6].split("### Shared parameter table", 1)[1]
    result = {}
    for text in (owner, owner.split("### Policy 1 registry delta", 1)[1]):
        for file, key, value, low, high, unit, *_ in markdown_rows(text, "File | Name"):
            value = int(active) if key == "OutcomeEnabled" else int(value)
            result[int(file), key] = (value, int(low), int(high), unit)
    units = {}
    for file in (4, 7):
        section = owner.split(f"### {file:02} index", 1)[1]
        for unit, names in markdown_rows(section, "Unit"):
            for name in names.split(", "):
                key, value = name.split()
                units[file, key] = unit, int(value)
    for file in (4, 6, 7, 8, 9, 10, 14):
        section = owner.split("### 06 parameters", 1)[1] if file == 6 else documents[file].rsplit("Parameters", 1)[1]
        for key, value, bounds, unit, *_ in markdown_rows(section, "Name"):
            value = int(value)
            low, high = map(int, bounds.split("–")) if "–" in bounds else (value, value)
            if (file, key) in units:
                unit, published = units[file, key]
                assert value == published
            if (file, key) == (6, "Version") and active:
                value = low = high = 7
            if file == 6 and tiny and key in TINY:
                value = TINY[key]
            result[file, key] = value, low, high, unit
    return result


def parameter_rows(fields):
    def text(value):
        raw = value.encode("ascii")
        return leb(len(raw)) + raw

    return [bytes([file]) + text(name) + b"".join(n.to_bytes(16, "little") for n in (value, low, high))
            + text(unit) for (file, name), (value, low, high, unit) in
            sorted(fields.items(), key=lambda row: (row[0][0], text(row[0][1])))]


def tx(version, sender, sponsor, action):
    payer = b"\0" if sponsor is None else b"\x01" + sponsor + pack("<HQB", 2, 3, 0)
    return (pack("<H", version) + NET + sender + pack("<HQBB", 1, 2, 0, 0)
            + (2).to_bytes(16, "little") + (7).to_bytes(16, "little")
            + pack("<QQ", 50000, 50) + payer + b"\x01" + action + b"\x00")


def receipt(tx_id):
    return (b"\x01\x00" + tx_id + b"\0\0" + pack("<Q", 100)
            + (200).to_bytes(16, "little") + (7).to_bytes(16, "little") + b"\0")


def singleton_proofs(digest, version, header, signed, tx_id, bundle, receipt_bytes):
    size_one_path = bytes.fromhex("01000000000000000000010000000000000000")
    block_id = digest("block-header", header)
    tx_path = pack("<H", version) + block_id + signed + size_one_path * 2
    roots = tuple(ordered_root(digest, (item,)) for item in (tx_id, digest("tx-witness", bundle), receipt_bytes))
    return tx_path, pack("<H", version) + tx_path + receipt_bytes + size_one_path, roots


def generated_word(digest, seed, generator, family, level, ordinal, stream, index):
    return digest("exam-generate", pack("<H", generator) + seed + pack("<QBIBI", family, level, ordinal, stream, index))


def reader_vectors(digest):
    """Small shared records and commitments consumed by both reader suites."""
    empty6 = bytes.fromhex("06000000000000")
    empty7 = bytes.fromhex("07000000000000")
    draw_id, before, after = map(pin, (0x50, 0x80, 0x81))
    guard = (1, 1543, 24, 4, (0, ()), (F, ()), ((V - 1,), (0, V - 2)))
    generated = (1, 65536, 25, 63992, (F, ()), (0, ()), ((0,), (V - 1,)))
    narrow = item(*guard, wide=False)
    wide = item(*guard)
    high = item(*generated)
    result2 = digest("exam-result", result_prefix(draw_id, before, after, False) + narrow)
    result3 = digest("exam-result", result_prefix(draw_id, before, after, True) + wide)
    result_high = digest("exam-result", result_prefix(draw_id, before, after, True) + high)
    tx_ids = [digest("tx", b"\x01\x00" + pin(i)) for i in range(3)]
    witnesses = [digest("tx-witness", b"\x01\x00" + pin(i + 1)) for i in range(3)]
    registrations = [digest("commit", b"\x06\x00" + pin(i + 2)) for i in range(3)]
    return dict(
        empty6=empty6, empty7=empty7,
        header6=header(digest, 6, empty6), header7=header(digest, 7, empty7),
        narrow=narrow, wide=wide, high=high,
        result2=result2, result3=result3, result_high=result_high,
        item_root=ordered_root(digest, (result2, result3, result_high)),
        tx_root=ordered_root(digest, tx_ids),
        witness_root=ordered_root(digest, witnesses),
        registration_root=ordered_root(digest, registrations),
        receipt_root=ordered_root(digest, map(receipt, tx_ids)),
        part_root=ordered_root(digest, (empty6 + b"a" * (PART_BYTES - len(empty6)), b"aaab")),
        empty_root=ordered_root(digest, ()),
    )
