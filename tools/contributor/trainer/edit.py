"""EditPayload wire encoding (crates/nacre-edit: operation.rs, recipe.rs, wire.rs;
crates/nacre-store region.rs) and the payload ID.

Little-endian integers, LEB128 counts (VarU64), F values as raw binary32
words. A Region names a tensor by its ordinal in the canonical table after the
payload's structural steps; routed expert owners and router rows carry the
stable slot ID (router rows also span exactly that slot's row).
"""
import hashlib
import io
import math
import struct
import unicodedata

import blake3

VERSION = 2
RECIPE_VERSION = 1
LIMITS = {"payload_bytes": 4_294_967_296, "block_payload_bytes": 4_294_967_296,
          "operations": 65_536, "uses": 131_072, "declared_uses": 262_144, "declaration_bytes": 8_388_608,
          "cells": 1_073_741_824, "values": 1_073_741_824, "positions": 32_768,
          "rank": 64, "products": 4_294_967_296, "block_products": 4_294_967_296,
          "structural_cells": 2_147_483_648,
          "raw_bytes": 17_179_869_184, "recipe_bytes": 65_536, "data": 128, "requests": 256,
          "text_bytes": 256, "locator_bytes": 1024, "settings_bytes": 16_384, "ref_bytes": 1_073_741_824}
KINDS = {"add": 0, "refine": 1, "replace": 2, "merge": 3, "prune": 4}
WEIGHT_LIMIT_BITS = 0x41800000  # |x| <= 16, the scorer's weight domain


def varint(n):
    if not 0 <= n < 1 << 64:
        raise ValueError("count outside u64")
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def text(value):
    raw = value.encode()
    if not raw:
        raise ValueError("empty string")
    return varint(len(raw)) + raw


def blob(raw):
    return varint(len(raw)) + raw


class SizeLimit(ValueError):
    """The complete encoded payload exceeds its byte allowance."""

    def __init__(self, length, limit):
        super().__init__(f"encoded payload needs {length} bytes, limit {limit}")
        self.length = length
        self.limit = limit


class Counter:
    def __init__(self):
        self.length = 0

    def write(self, raw):
        self.length += len(raw)

    def words(self, count):
        self.length += 4 * count


def write_words(sink, values, count, check_weight):
    """Count words from their shape, or validate and emit bounded chunks."""
    import numpy as np

    arr = np.asarray(values)
    if arr.size != count:
        raise ValueError("binary32 word count")
    sink.write(varint(count))
    if isinstance(sink, Counter):
        sink.words(count)
        return
    for part in np.nditer(arr, flags=["external_loop", "buffered", "zerosize_ok"],
                          op_flags=["readonly"], op_dtypes=["<f4"], casting="same_kind",
                          buffersize=65536, order="C"):
        bits = part.view("<u4") & 0x7FFFFFFF
        if (bits >= 0x7F800000).any():
            raise ValueError("nonfinite binary32")
        if check_weight and (bits > WEIGHT_LIMIT_BITS).any():
            raise ValueError("weight outside scorer domain (|x| > 16)")
        sink.write(part.tobytes())


class Region:
    def __init__(self, tensor_id, axes, slot=None):
        self.tensor_id = tensor_id
        self.axes = [tuple(a) for a in axes]  # [(lo, hi)], 1..3 axes
        self.slot = slot
        if not 1 <= len(self.axes) <= 3 or any(lo >= hi for lo, hi in self.axes):
            raise ValueError("region axes")

    def cells(self):
        n = 1
        for lo, hi in self.axes:
            n *= hi - lo
        return n

    def encode(self):
        out = struct.pack("<Q", self.tensor_id)
        out += b"\x00" if self.slot is None else b"\x01" + struct.pack("<I", self.slot)
        out += varint(len(self.axes))
        for lo, hi in self.axes:
            out += struct.pack("<II", lo, hi)
        return out


def layer_ref(layer):
    return b"\x01" if layer == "mtp" else b"\x00" + struct.pack("<I", layer)


def _grow_scope_ok(axis, layer):
    if axis == 0:
        return layer is None
    if axis == 1:
        return layer is not None
    if axis in (2, 3):
        return layer not in (None, "mtp") and layer % 4 != 3
    return layer == "mtp" or (layer is not None and layer % 4 == 3)


# Ordinary and structural operations as plain dicts:
#   {"op": "replace", "region": Region, "values": array}
#   {"op": "low_rank_add", "region": Region, "rank": r, "left": [rows*r], "right": [r*cols], "scale": float}
#   {"op": "copy", "src": Region, "dst": Region}, {"op": "zero", "region": Region}
#   {"op": "allocate"|"enable", "layer": l|"mtp", "slot": id}, {"op": "widen", "layer": l, "to": width}
#   {"op": "add_layer"}, {"op": "clear_bypass", "index": l}, {"op": "grow", "axis": code, "layer": l|None, "to": n}
STRUCTURAL = {"allocate", "widen", "add_layer", "enable", "clear_bypass", "grow", "release"}


CHANGE_TAGS = {"release": 0, "allocate": 1, "widen": 2, "add_layer": 3,
               "enable": 4, "clear_bypass": 5, "grow": 6}
STRUCTURE_TAGS = {"release": b"\x03\x01", "allocate": b"\x04", "widen": b"\x05",
                  "add_layer": b"\x06", "enable": b"\x07", "clear_bypass": b"\x08", "grow": b"\x09"}


def structure_fields(op):
    tag = op["op"]
    if tag == "add_layer":
        return b""
    if tag == "clear_bypass":
        return struct.pack("<I", op["index"])
    if tag == "grow":
        axis, layer = op["axis"], op.get("layer")
        if not _grow_scope_ok(axis, layer):
            raise ValueError("Grow axis and layer scope")
        return (bytes([axis]) + (b"\x00" if layer is None else b"\x01" + layer_ref(layer))
                + struct.pack("<I", op["to"]))
    return layer_ref(op["layer"]) + struct.pack("<I", op["to"] if tag == "widen" else op["slot"])


def write_op(sink, op):
    tag = op["op"]
    if tag in STRUCTURAL:
        sink.write(STRUCTURE_TAGS[tag] + structure_fields(op))
    elif tag == "copy":
        sink.write(b"\x02" + op["src"].encode() + op["dst"].encode())
    elif tag == "zero":
        sink.write(b"\x03\x00" + op["region"].encode())
    elif tag == "replace":
        region = op["region"]
        sink.write(b"\x00" + region.encode())
        write_words(sink, op["values"], region.cells(), True)
    elif tag == "low_rank_add":
        region, rank = op["region"], op["rank"]
        rows, cols = (hi - lo for lo, hi in region.axes)
        scale = struct.pack("<f", op.get("scale", 1.0))
        if not math.isfinite(struct.unpack("<f", scale)[0]):
            raise ValueError("nonfinite LowRankAdd scale")
        sink.write(b"\x01" + region.encode() + struct.pack("<I", rank))
        write_words(sink, op["left"], rows * rank, False)
        write_words(sink, op["right"], rank * cols, False)
        sink.write(scale)
    else:
        raise ValueError(f"unknown op {tag}")


def encode_op(op):
    with io.BytesIO() as sink:
        write_op(sink, op)
        return sink.getvalue()


def measure_op(op):
    sink = Counter()
    write_op(sink, op)
    return sink.length


def selection_digest(ops):
    ordinary = [op for op in ops if op["op"] not in STRUCTURAL]
    digest = hashlib.sha256(varint(len(ordinary)))
    for op in ordinary:
        tag = {"replace": 0, "low_rank_add": 1}[op["op"]]
        digest.update(bytes([tag]) + op["region"].encode() + struct.pack("<I", op.get("rank", 0)))
    return digest.hexdigest()


def declaration(ops, height, rebase=False):
    uses = set()
    changes = []
    at = struct.pack("<Q", height)
    for op in ops:
        tag = op["op"]
        if tag in STRUCTURAL:
            changes.append(bytes([CHANGE_TAGS[tag]]) + structure_fields(op))
            continue
        if tag == "copy":
            uses.add(b"\x00" + op["src"].encode() + at)
        dst = op["dst"] if tag == "copy" else op["region"]
        write = b"\x01" + dst.encode() + at
        if write in uses:
            raise ValueError("repeated destination")
        uses.add(write)
    return (struct.pack("<HB", VERSION, rebase) + at + varint(len(changes)) + b"".join(changes)
            + varint(len(uses)) + b"".join(sorted(uses))), len(uses)


def encode_recipe(recipe, limits=None):
    """recipe: {method, optimizer, settings: bytes, seed: 32 bytes, builder | (model, requests), data: [...]}"""
    limits = LIMITS if limits is None else limits

    def bounded_text(value, key="text_bytes"):
        if (not isinstance(value, str) or unicodedata.normalize("NFC", value) != value
                or not 1 <= len(value.encode()) <= limits[key]):
            raise ValueError(f"recipe {key} limit")
        return text(value)

    out = struct.pack("<H", RECIPE_VERSION) + bounded_text(recipe["method"])
    out += varint(0)  # probes: none (work build refuses probe results)
    data = recipe.get("data", [])
    if len(data) > limits["data"]:
        raise ValueError("recipe DataRef count")
    out += varint(len(data))
    for ref in data:
        digest = bytes(ref["content_hash"])
        if len(digest) != 32:
            raise ValueError("recipe input digest must be 32 bytes")
        out += digest + bounded_text(ref["license"])
        out += b"\x00" if not ref.get("locator") else b"\x01" + bounded_text(ref["locator"], "locator_bytes")
    settings = recipe.get("settings", b"")
    if len(settings) > limits["settings_bytes"]:
        raise ValueError("recipe settings limit")
    out += bounded_text(recipe["optimizer"]) + blob(settings)
    seed = bytes(recipe["seed"])
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    out += seed
    if recipe.get("model"):
        requests = recipe.get("requests") or []
        if not 1 <= len(requests) <= limits["requests"] or len(set(requests)) != len(requests):
            raise ValueError("model origin requires distinct request IDs within the active limit")
        out += (b"\x01" + bounded_text(recipe["model"]) + varint(len(requests))
                + b"".join(bounded_text(r) for r in requests))
    else:
        out += b"\x00" + bounded_text(recipe["builder"])
    if len(out) > limits["recipe_bytes"]:
        raise ValueError("encoded recipe byte limit")
    return out


def check_operations(kind, ops):
    if not ops:
        raise ValueError("empty operations")
    count = 0
    while count < len(ops) and ops[count]["op"] in STRUCTURAL:
        count += 1
    if any(op["op"] in STRUCTURAL for op in ops[count:]):
        raise ValueError("structural operation after ordinary operation")
    first = ops[0]["op"] if count else None
    ordinary = len(ops) - count
    growth = first in {"allocate", "widen", "add_layer", "grow"}
    if growth and ordinary == 0:
        raise ValueError("growth requires an ordinary write")
    activating = False
    for op in ops[:count]:
        if activating and op["op"] in {"allocate", "widen", "add_layer", "grow"}:
            raise ValueError("structural operation order")
        activating |= op["op"] in {"enable", "clear_bypass"}
    allowed = {
        "add": first != "release",
        "refine": first is None and any(o["op"] in ("low_rank_add", "replace") for o in ops),
        "replace": first is None and any(o["op"] in ("replace", "copy", "zero") for o in ops),
        "merge": ordinary >= 2 or (ordinary >= 1 and first == "release"),
        "prune": first == "release",
    }[kind]
    if not allowed:
        raise ValueError("kind predicate")


def usage(kind, ops, limits):
    check_operations(kind, ops)
    if len(ops) > limits["operations"]:
        raise ValueError("operation count limit")
    cells = values = products = 0
    for op in ops:
        tag = op["op"]
        if tag in STRUCTURAL:
            continue
        region = op["dst"] if tag == "copy" else op["region"]
        size = region.cells()
        cells += size
        if tag == "replace":
            values += size
        elif tag == "low_rank_add":
            rank = op["rank"]
            if not 1 <= rank <= limits["rank"] or len(region.axes) != 2:
                raise ValueError("LowRankAdd rank or axes")
            values += rank * sum(hi - lo for lo, hi in region.axes) + 1
            products += size * rank
        elif tag == "copy" and [hi - lo for lo, hi in op["src"].axes] != [hi - lo for lo, hi in region.axes]:
            raise ValueError("Copy shape")
    if (cells > limits["cells"] or values > limits["values"]
            or products > min(limits["products"], limits["block_products"])):
        raise ValueError("ordinary edit exceeds the active value, cell or product limit")
    return {"operations": len(ops), "cells": cells, "values": values, "products": products}


def payload_cap(limits):
    return min(limits["payload_bytes"], limits["block_payload_bytes"], (1 << 64) - 1)


def write_payload(sink, kind, ops, encoded_recipe, rebase=False, check=lambda: None):
    sink.write(struct.pack("<H", VERSION) + bytes([KINDS[kind], int(rebase)]) + varint(len(ops)))
    for op in ops:
        check()
        write_op(sink, op)
    sink.write(encoded_recipe)


def measure_payload(kind, ops, recipe, rebase=False, limits=None, *, check=lambda: None):
    limits = LIMITS if limits is None else limits
    footprint = usage(kind, ops, limits)
    encoded_recipe = encode_recipe(recipe, limits)
    sink = Counter()
    write_payload(sink, kind, ops, encoded_recipe, rebase, check)
    cap = payload_cap(limits)
    if sink.length > cap:
        raise SizeLimit(sink.length, cap)
    return footprint | {"payload_bytes": sink.length}, encoded_recipe


def encode_payload(kind, ops, recipe, rebase=False, limits=None):
    _, encoded_recipe = measure_payload(kind, ops, recipe, rebase, limits)
    with io.BytesIO() as sink:
        write_payload(sink, kind, ops, encoded_recipe, rebase)
        return sink.getvalue()


def payload_id(raw):
    return blake3.blake3(raw, derive_key_context="nacre/v1/edit-payload").digest()


def recipe_input_hash(raw):
    """H(RecipeInput, u16 version || VarU64 length || raw): a recipe data reference."""
    digest = blake3.blake3(struct.pack("<H", RECIPE_VERSION) + varint(len(raw)),
                          derive_key_context="nacre/v1/recipe-input")
    digest.update(raw)
    return digest.digest()


def seed_hash(seed):
    """The recipe's 32-byte seed field for an integer plan seed."""
    return blake3.blake3(b"nacre-contributor-trainer-seed" + struct.pack("<Q", seed)).digest()


# Decoder for tests and inspection (structure only, values as raw bytes).
class Reader:
    def __init__(self, raw):
        self.raw, self.at = raw, 0

    def take(self, n):
        out = self.raw[self.at:self.at + n]
        if len(out) != n:
            raise ValueError("truncated")
        self.at += n
        return out

    def u8(self):
        return self.take(1)[0]

    def flag(self):
        value = self.u8()
        if value > 1:
            raise ValueError("noncanonical option or Boolean")
        return bool(value)

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def count(self):
        n, shift = 0, 0
        for i in range(10):
            b = self.u8()
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                if (i and b == 0) or n >= 1 << 64:
                    raise ValueError("noncanonical count")
                return n
        raise ValueError("count outside u64")

    def region(self):
        tensor_id = struct.unpack("<Q", self.take(8))[0]
        slot = self.u32() if self.flag() else None
        n = self.count()
        if not 1 <= n <= 3:
            raise ValueError("region axes")
        axes = [struct.unpack("<II", self.take(8)) for _ in range(n)]
        return Region(tensor_id, axes, slot)

    def layer(self):
        return "mtp" if self.flag() else self.u32()

    def values(self, expected, available):
        import numpy as np

        n = self.count()
        if n != expected or n > available:
            raise ValueError("binary32 word count exceeds its region or allowance")
        end = self.at + 4 * n
        if end > len(self.raw):
            raise ValueError("truncated binary32 words")
        out = np.frombuffer(self.raw, dtype="<f4", count=n, offset=self.at)
        self.at = end
        return out


def decode_ops(raw, limits=None):
    limits = LIMITS if limits is None else limits
    cap = payload_cap(limits)
    if len(raw) > cap:
        raise SizeLimit(len(raw), cap)
    r = Reader(raw)
    if struct.unpack("<H", r.take(2))[0] != VERSION:
        raise ValueError("payload version")
    kind = {v: k for k, v in KINDS.items()}[r.u8()]
    rebase = r.flag()
    n = r.count()
    if not 1 <= n <= limits["operations"] or n > len(raw) - r.at:
        raise ValueError("operation count limit")
    ops = []
    available = min(limits["values"], len(raw) // 4)
    for _ in range(n):
        tag = r.u8()
        if tag == 0:
            region = r.region()
            count = region.cells()
            ops.append({"op": "replace", "region": region, "values": r.values(count, available)})
            available -= count
        elif tag == 1:
            region = r.region()
            rank = r.u32()
            if len(region.axes) != 2 or not 1 <= rank <= limits["rank"]:
                raise ValueError("LowRankAdd rank or axes")
            m, n = (rank * (hi - lo) for lo, hi in region.axes)
            available -= 1
            left, right = r.values(m, available), r.values(n, available - m)
            available -= m + n
            ops.append({"op": "low_rank_add", "region": region, "rank": rank, "left": left, "right": right,
                        "scale": struct.unpack("<f", r.take(4))[0]})
        elif tag == 2:
            ops.append({"op": "copy", "src": r.region(), "dst": r.region()})
        elif tag == 3:
            if not r.flag():
                ops.append({"op": "zero", "region": r.region()})
            else:
                ops.append({"op": "release", "layer": r.layer(), "slot": r.u32()})
        elif tag in (4, 5, 7):
            name = {4: "allocate", 5: "widen", 7: "enable"}[tag]
            layer = r.layer()
            ops.append({"op": name, "layer": layer, ("to" if tag == 5 else "slot"): r.u32()})
        elif tag == 6:
            ops.append({"op": "add_layer"})
        elif tag == 8:
            ops.append({"op": "clear_bypass", "index": r.u32()})
        elif tag == 9:
            axis = r.u8()
            layer = r.layer() if r.flag() else None
            ops.append({"op": "grow", "axis": axis, "layer": layer, "to": r.u32()})
        else:
            raise ValueError(f"op tag {tag}")
    return kind, rebase, ops, raw[r.at:]
