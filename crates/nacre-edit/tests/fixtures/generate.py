"""Regenerate edit fixtures with nacre_ref and an independent exact-rational oracle.

Run from the checkout root:
  python crates/nacre-edit/tests/fixtures/generate.py
Set PYTHONPATH to reference/py in the Python reference environment.
The numbers and trace writes here are for tests only.
"""
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
import json
from random import Random
import struct

from nacre_ref.edits import Edit, Op, fixture
from nacre_ref.model import Model, Region
from nacre_ref.nbe import H, NONE, V1, blob, option, seq, string, u8, u16, u32, u64
from copy_isolation import START, apply, manifest_v2, model_id

HERE = Path(__file__).parent


def production_witness():
    parent = Model(START)
    axis = (0, 1)
    regions = tuple(Region(i, (axis,) * rank) for i, rank in ((0, 2), (1687, 1), (1688, 2)))
    operations = tuple(Op(0, dst, (0x3f800000,)) for dst in regions)
    def region_wire(region):
        old = region.encode()
        return old[:4] + bytes(4) + old[4:]

    payload = u16(2) + u8(2) + NONE + seq(
        u8(0) + region_wire(op.dst) + seq([u32(0x3f800000)]) for op in operations
    ) + fixture(0).recipe
    declaration = u16(2) + NONE + u64(0) + seq([]) + seq(sorted(
        u8(1) + region_wire(region) + u64(0) for region in regions
    ))
    target, _ = apply(parent, [(r, (0x3f800000,)) for r in regions], 0)
    assert model_id(target).hex() == "60b8000e51fcc6dfbbca50640eb838e757f2e0d8e31d1bc6d8c497fdd5f0c092"
    fields = sorted(target.chunks.keys() - parent.chunks.keys())
    assert sum(len(target.chunks[digest]) for digest in fields) == 264192
    vectors = {
        "payload": payload,
        "declaration": declaration,
        "manifest": manifest_v2(target),
        "ids": H("edit-payload", payload) + H("edit-declaration", declaration) + model_id(target),
        "fields": b"".join(digest + u32(len(target.chunks[digest])) for digest in fields),
    }
    for name, value in vectors.items():
        (HERE / f"production_witness_{name}.bin").write_bytes(value)


def trace_records():
    """Extract anchor records from the traces without modifying the archived tiny controls."""
    source = Path(".local/traces-draft")
    expected = {name: digest for digest, name in (
        line.split() for line in (source / "SHA256SUMS").read_text(encoding="utf-8").splitlines())}

    def read(name):
        raw = (source / name).read_bytes()
        assert sha256(raw).hexdigest() == expected[name]
        return json.loads(raw)

    genesis = read("00-genesis.json")
    history = {}
    for suffix, name, channel in [("0", "01.json", 0), ("1", "02.json", 1), ("retry", "01-retry.json", 0)]:
        trace = read(name)
        objects = trace["objects"]
        history.update((r["id"], r["inputs"]) for r in objects if r["type"] == "BlockHeader")
        patch = next(r for r in objects if r["type"] == "Patch")
        patch_bytes = bytes.fromhex(patch["nbe"])
        assert H("patch", patch_bytes).hex() == patch["id"]
        header = next(r for r in objects if r["type"] == "BlockHeader" and r["id"] == trace["block"])
        opened = max((r["inputs"] for r in objects if r["type"] == "EditOpening"),
                     key=lambda r: r["start"])
        height = opened["start"] - 1
        anchor_id = opened["anchor"]
        if height == 0:
            assert anchor_id == genesis["block"]
            anchor_model = genesis["zero_model"]
        else:
            anchor = history[anchor_id]
            assert anchor["height"] == height
            anchor_model = anchor["model"]
        source_release, target_release = patch_bytes[2:84], patch_bytes[84:166]
        assert source_release[50:].hex() == anchor_model
        anchor_release = V1 + source_release[2:10] + bytes.fromhex(anchor_id) + u64(height) + bytes.fromhex(anchor_model)
        records = {r["type"]: r for r in objects if r["type"] in ("EditPayload", "Manifest")}
        declared = next(r for r in objects if r["type"] == "Declaration" and r["inputs"]["expected"] == height)
        payload = bytes.fromhex(records["EditPayload"]["nbe"])
        declaration = bytes.fromhex(declared["nbe"])
        manifest = bytes.fromhex(records["Manifest"]["nbe"])
        assert payload == (HERE / f"trace_{channel}_payload.bin").read_bytes()
        assert manifest == (HERE / f"trace_{channel}_manifest.bin").read_bytes()
        assert patch_bytes[166:166+len(manifest)] == manifest
        assert declaration == fixture(channel).declaration(height)
        ids = H("edit-payload", payload) + H("edit-declaration", declaration) + H("manifest", manifest)
        assert ids[32:64].hex() == declared["id"]
        context = (anchor_release + source_release + target_release + bytes.fromhex(header["inputs"]["rules"])
                   + u64(opened["start"]) + u64(opened["trial"]) + bytes.fromhex(patch["id"]))
        for stem, data in [("context", context), ("declaration", declaration), ("ids", ids)]:
            (HERE / f"trace_anchor_{suffix}_{stem}.bin").write_bytes(data)


def ordinary_wire_vectors():
    probe = H("probe-result", V1 + blob(b"abc"))
    data = H("recipe-input", V1 + blob(b"abc"))
    recipe = (V1 + string("Méthode") + seq([string("probe") + blob(b"\x00\xff") + probe])
              + seq([data + string("CC0") + option(string("https://example.invalid/input")),
                     bytes([9]) * 32 + string("MIT") + NONE])
              + string("none") + blob(b"\x00\x80") + bytes([7])*32 + u8(1)
              + string("test-model") + seq(map(string, ["req-z", "req-a", "req-z"])))
    a, b = Region(218, ((0, 2),)), Region(0, ((0, 2), (0, 2)))
    c, d = Region(218, ((2, 4),)), Region(218, ((4, 5),))
    def region_wire(region):
        old = region.encode()
        return old[:4] + bytes(4) + old[4:]

    operations = [u8(0) + region_wire(a) + seq(map(u32, [0x80000000, 1])),
                  u8(1) + region_wire(b) + u32(2) + seq(map(u32, [0x3f800000, 0, 0, 0x3f800000]))
                  + seq(map(u32, [0x3f800000, 0x80000001, 0, 0x3f800000])) + u32(0x3f000000),
                  u8(2) + region_wire(a) + region_wire(c), u8(3) + u8(0) + region_wire(d)]
    payload = u16(2) + u8(3) + u8(0) + seq(operations) + recipe
    height = u64(0x1020304050607080)
    declaration = u16(2) + NONE + height + seq([]) + seq(sorted([u8(0) + region_wire(a) + height]
                                        + [u8(1) + region_wire(r) + height for r in [a, b, c, d]]))
    for name, value in [("recipe", recipe), ("ordinary_payload", payload), ("ordinary_declaration", declaration),
                        ("ordinary_ids", H("edit-payload", payload) + H("edit-declaration", declaration))]:
        (HERE / f"{name}.bin").write_bytes(value)


def power(exp):
    return Fraction(2) ** exp


@dataclass(frozen=True)
class FP:
    value: Fraction
    negative: bool = False  # Retain sign when the exact value is zero.

    @classmethod
    def f32(cls, word):
        sign = bool(word >> 31)
        exp = (word >> 23) & 255
        fraction = word & 0x7FFFFF
        assert exp != 255
        value = (fraction * power(-149) if exp == 0
                 else ((1 << 23) + fraction) * power(exp - 150))
        return cls(-value if sign else value, sign)

    def exact_add(self, other):
        value = self.value + other.value
        return FP(value, value < 0 or (value == 0 and self.negative and other.negative))

    def exact_mul(self, other):
        return FP(self.value * other.value, self.negative != other.negative)

    def rounded(self, precision, min_exp, max_exp):
        if not self.value:
            return self
        absolute = abs(self.value)
        exp = absolute.numerator.bit_length() - absolute.denominator.bit_length()
        if absolute < power(exp):
            exp -= 1
        spacing = power(max(exp, min_exp) - precision + 1)
        # Fraction division gives an exact quotient even across extreme exponents.
        quotient = absolute / spacing
        lower, remainder = divmod(quotient.numerator, quotient.denominator)
        twice_remainder = 2 * remainder
        if twice_remainder > quotient.denominator or (
            twice_remainder == quotient.denominator and lower % 2
        ):
            lower += 1
        magnitude = lower * spacing
        if magnitude >= power(max_exp + 1):
            return None
        return FP(-magnitude if self.negative else magnitude, self.negative)

    def rn64(self):
        rounded = self.rounded(53, -1022, 1023)
        assert rounded is not None
        return rounded

    def rn32_word(self):
        rounded = self.rounded(24, -126, 127)
        if rounded is None or abs(rounded.value) > 16:
            return None
        # All values have already been rounded to exactly representable f32.
        # Conversion to binary64 and then packing simply encodes that value.
        if not rounded.value:
            return int(rounded.negative) << 31
        return struct.unpack("<I", struct.pack("<f", float(rounded.value)))[0]


def result(base, scale, left, right):
    s = FP(Fraction(0))
    for a, b in zip(left, right, strict=True):
        p = FP.f32(a).exact_mul(FP.f32(b)).rn64()
        s = s.exact_add(p).rn64()
    base, scale = FP.f32(base), FP.f32(scale)
    d = scale.exact_mul(s)
    separate = base.exact_add(d.rn64()).rn64().rn32_word()
    fused = base.exact_add(d).rn64().rn32_word()
    return separate, fused


def word(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def oracle_vectors():
    one = word(1)
    cases = [
        # RN64(scale*s) loses a tiny residual; FMA would retain it.
        (word(-1), 0x3F800001, [one, word(-2**-23), word(2**-46)], [one]*3),
        (word(-1), 0x3F7FFFFF, [one, word(2**-24), word(2**-48)], [one]*3),
        # Order, ties and cancellation near both sides of binade boundaries.
        (0, one, [word(2**100), one, word(-2**100)], [one]*3),
        (word(-1), one, [one, word(2**-53)], [one]*2),
        (word(-1), one, [one, word(-2**-54)], [one]*2),
        (word(-1), one, [one, word(-3*2**-55)], [one]*2),
        # RN64(base+d) can land exactly on an RN32 midpoint.
        (one, one, [word(2**-24), word(2**-54)], [one]*2),
        (word(-1), one, [word(-2**-24), word(-2**-54)], [one]*2),
        # Signed zeros, minimum and maximum subnormals, tie to even.
        (0x80000000, 0x80000000, [one], [one]),
        (0x80000000, 0, [one], [one]),
        (0, one, [1], [one]),
        (0, one, [0x80000001], [one]),
        (0, word(-0.5), [1], [one]),
        (1, word(0.5), [1], [one]),
        (0x007FFFFF, word(0.5), [1], [one]),
        (0x00800000, word(-0.5), [1], [one]),
        (0x80000000, 0x80000001, [1], [1]),
        (word(16), one, [word(2**-19)], [one]),
        # Wide intermediate very large, but cancellation keeps stored weight legal.
        (one, 0x7F7FFFFF, [0x7F7FFFFF, 0xFF7FFFFF], [0x7F7FFFFF]*2),
        (0, 0x7F7FFFFF, [0x7F7FFFFF], [0x7F7FFFFF]),
        # Largest allowed rank, including exact cancellation at huge magnitude.
        (one, 0x7F7FFFFF, [0x7F7FFFFF, 0xFF7FFFFF]*512, [0x7F7FFFFF]*1024),
        (0, 0x7F7FFFFF, [0x7F7FFFFF]*1024, [0x7F7FFFFF]*1024),
    ]
    rng = Random(0xE01)

    def factor():
        if rng.randrange(3) == 0:
            return rng.choice([0, 0x80000000, 1, 0x80000001, 0x007FFFFF, 0x00800000,
                               0x7F7FFFFF, 0xFF7FFFFF])
        return (rng.randrange(2) << 31) | (rng.randrange(255) << 23) | rng.randrange(1 << 23)

    for _ in range(256):
        rank = rng.randint(1, 16)
        base = rng.choice([0, 1, 0x80000000, word(rng.uniform(-8, 8))])
        left = [factor() for _ in range(rank)]
        right = [factor() for _ in range(rank)]
        cases.append((base, factor(), left, right))
        # A second distribution focuses on normal finite output and rounding.
        left = [word(rng.uniform(-1, 1)) for _ in range(rank)]
        right = [word(rng.uniform(-1, 1)) for _ in range(rank)]
        cases.append((base, word(rng.uniform(-1, 1)), left, right))

    def optional(value):
        return b"\x00" if value is None else b"\x01" + struct.pack("<I", value)

    encoded = bytearray(struct.pack("<H", len(cases)))
    for index, (base, scale, left, right) in enumerate(cases):
        separate, fused = result(base, scale, left, right)
        if index < 2:
            assert separate == 0 and fused == word([2**-69, -2**-72][index])
        encoded.extend(struct.pack("<IIH", base, scale, len(left)))
        encoded.extend(struct.pack(f"<{len(left)*2}I", *left, *right))
        encoded.extend(optional(separate))
        encoded.extend(optional(fused))
    (HERE / "low_rank.bin").write_bytes(encoded)
    print(f"generated {len(cases)} independent LowRankAdd cases")


if __name__ == "__main__":
    production_witness()
    trace_records()
    ordinary_wire_vectors()
    oracle_vectors()
