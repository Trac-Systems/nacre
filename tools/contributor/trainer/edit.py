"""EditPayload wire encoding (crates/nacre-edit: operation.rs, recipe.rs, wire.rs;
crates/nacre-store region.rs) and the payload ID.

Little-endian integers, LEB128 counts (VarU64), F values as raw binary32
words. A Region names a tensor by its ordinal in the canonical table after the
payload's structural steps; routed expert owners and router rows carry the
stable slot ID (router rows also span exactly that slot's row).
"""
import struct

import blake3

VERSION = 2
RECIPE_VERSION = 1
KINDS = {"add": 0, "refine": 1, "replace": 2, "merge": 3, "prune": 4}
WEIGHT_LIMIT_BITS = 0x41800000  # |x| <= 16, the scorer's weight domain


def varint(n):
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


def words(values, check_weight):
    """values: float32 array-like (numpy or torch) -> count + LE binary32 words."""
    import numpy as np

    arr = np.ascontiguousarray(np.asarray(values, dtype=np.float32).reshape(-1))
    bits = arr.view(np.uint32) & 0x7FFFFFFF
    if (bits >= 0x7F800000).any():
        raise ValueError("nonfinite binary32")
    if check_weight and (bits > WEIGHT_LIMIT_BITS).any():
        raise ValueError("weight outside scorer domain (|x| > 16)")
    return varint(arr.size) + arr.astype("<f4").tobytes()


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


def encode_op(op):
    kind = op["op"]
    if kind == "replace":
        r = op["region"]
        payload = b"\x00" + r.encode() + words(op["values"], True)
        if len(_flat(op["values"])) != r.cells():
            raise ValueError("Replace value count")
        return payload
    if kind == "low_rank_add":
        r = op["region"]
        if len(r.axes) != 2:
            raise ValueError("LowRankAdd destination rank")
        rank = op["rank"]
        rows, cols = (hi - lo for lo, hi in r.axes)
        if len(_flat(op["left"])) != rows * rank or len(_flat(op["right"])) != rank * cols:
            raise ValueError("LowRankAdd factor sizes")
        scale = struct.pack("<f", op.get("scale", 1.0))
        return (b"\x01" + r.encode() + struct.pack("<I", rank) + words(op["left"], False)
                + words(op["right"], False) + scale)
    if kind == "copy":
        return b"\x02" + op["src"].encode() + op["dst"].encode()
    if kind == "zero":
        return b"\x03\x00" + op["region"].encode()
    if kind == "release":
        return b"\x03\x01" + layer_ref(op["layer"]) + struct.pack("<I", op["slot"])
    if kind == "allocate":
        return b"\x04" + layer_ref(op["layer"]) + struct.pack("<I", op["slot"])
    if kind == "widen":
        return b"\x05" + layer_ref(op["layer"]) + struct.pack("<I", op["to"])
    if kind == "add_layer":
        return b"\x06"
    if kind == "enable":
        return b"\x07" + layer_ref(op["layer"]) + struct.pack("<I", op["slot"])
    if kind == "clear_bypass":
        return b"\x08" + struct.pack("<I", op["index"])
    if kind == "grow":
        axis, layer = op["axis"], op.get("layer")
        if not _grow_scope_ok(axis, layer):
            raise ValueError("Grow axis and layer scope")
        out = b"\x09" + bytes([axis]) + (b"\x00" if layer is None else b"\x01" + layer_ref(layer))
        return out + struct.pack("<I", op["to"])
    raise ValueError(f"unknown op {kind}")


def _flat(values):
    import numpy as np

    return np.asarray(values, dtype=np.float32).reshape(-1)


def encode_recipe(recipe):
    """recipe: {method, optimizer, settings: bytes, seed: 32 bytes, builder | (model, requests), data: [...]}"""
    out = struct.pack("<H", RECIPE_VERSION) + text(recipe["method"])
    out += varint(0)  # probes: none (work build refuses probe results)
    data = recipe.get("data", [])
    out += varint(len(data))
    for ref in data:
        out += bytes(ref["content_hash"]) + text(ref["license"])
        out += b"\x00" if not ref.get("locator") else b"\x01" + text(ref["locator"])
    out += text(recipe["optimizer"]) + blob(recipe.get("settings", b""))
    seed = bytes(recipe["seed"])
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    out += seed
    if recipe.get("model"):
        requests = recipe.get("requests") or []
        if not requests:
            raise ValueError("model origin needs request IDs")
        out += b"\x01" + text(recipe["model"]) + varint(len(requests)) + b"".join(text(r) for r in requests)
    else:
        out += b"\x00" + text(recipe["builder"])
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


def encode_payload(kind, ops, recipe, rebase=False):
    check_operations(kind, ops)
    out = struct.pack("<H", VERSION) + bytes([KINDS[kind], int(rebase)]) + varint(len(ops))
    out += b"".join(encode_op(op) for op in ops)
    return out + encode_recipe(recipe)


def payload_id(raw):
    return blake3.blake3(raw, derive_key_context="nacre/v1/edit-payload").digest()


def recipe_input_hash(raw):
    """H(RecipeInput, u16 version || VarU64 length || raw): a recipe data reference."""
    return blake3.blake3(struct.pack("<H", RECIPE_VERSION) + varint(len(raw)) + raw,
                         derive_key_context="nacre/v1/recipe-input").digest()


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

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def count(self):
        n, shift = 0, 0
        while True:
            b = self.u8()
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return n

    def region(self):
        tensor_id = struct.unpack("<Q", self.take(8))[0]
        slot = self.u32() if self.u8() else None
        axes = [struct.unpack("<II", self.take(8)) for _ in range(self.count())]
        return Region(tensor_id, axes, slot)

    def layer(self):
        return "mtp" if self.u8() == 1 else self.u32()

    def values(self):
        import numpy as np

        n = self.count()
        return np.frombuffer(self.take(4 * n), dtype="<f4")


def decode_ops(raw):
    r = Reader(raw)
    if struct.unpack("<H", r.take(2))[0] != VERSION:
        raise ValueError("payload version")
    kind = {v: k for k, v in KINDS.items()}[r.u8()]
    rebase = bool(r.u8())
    ops = []
    for _ in range(r.count()):
        tag = r.u8()
        if tag == 0:
            ops.append({"op": "replace", "region": r.region(), "values": r.values()})
        elif tag == 1:
            region = r.region()
            rank = r.u32()
            ops.append({"op": "low_rank_add", "region": region, "rank": rank, "left": r.values(),
                        "right": r.values(), "scale": struct.unpack("<f", r.take(4))[0]})
        elif tag == 2:
            ops.append({"op": "copy", "src": r.region(), "dst": r.region()})
        elif tag == 3:
            if r.u8() == 0:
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
            layer = r.layer() if r.u8() else None
            ops.append({"op": "grow", "axis": axis, "layer": layer, "to": r.u32()})
        else:
            raise ValueError(f"op tag {tag}")
    return kind, rebase, ops, raw[r.at:]
