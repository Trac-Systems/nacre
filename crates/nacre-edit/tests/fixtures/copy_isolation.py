"""Generate copy-isolation receipts with independent logical cell writes.

Run from the checkout root with PYTHONPATH=reference/py and the designated
Python reference environment. The reference Edit supports only Replace,
so expand Copy into exact Replace words read from the immutable old Model.
Also compare its outputs with a per-coordinate CPU writer and check its D
set against independently enumerated addresses. Compute R from Copy sources.
"""

from functools import cached_property
from itertools import product
from pathlib import Path
from struct import pack_into, unpack_from

from nacre_ref.edits import Edit, Op, fixture
from nacre_ref.model import EMBED, HEAD, Model, Profile, Region, Tensor
from nacre_ref.nbe import H, V2, seq, u8, u32

HERE = Path(__file__).parent
ONE, TWO, NEG_ZERO = 0x3F800000, 0x40000000, 0x80000000


class StartTile(Tensor):
    def address(self, coord):
        row, col = coord
        return 605 * (col // 256) + row // 256, 256 * (row % 256) + col % 256


class StartProfile(Profile):
    @cached_property
    def layout(self):
        return tuple(StartTile(name, shape, True) if name in (HEAD, EMBED)
                     else Tensor(name, shape) for name, shape in self.names())

    def config(self):
        def block(layer, cfg):
            dims = (4, 128, 128, 256, 128, 4, 64) if layer == self.n or layer % 4 == 3 else (8, 64)
            return cfg.encode() + u32(self.h) + b"".join(map(u32, dims))

        return (u8(self.tag) + u8(0) + u32(self.h)
                + seq(block(i, cfg) for i, cfg in enumerate(self.configs[:-1]))
                + block(self.n, self.configs[-1]))


START = StartProfile(0, 512, 16, 3, 1536, 512, 32, 8, 64, 4, 128, 128, 256, 128, 4, 64)


def manifest_v2(model):
    assert model.profile is START
    return V2 + model.manifest[2:]


def model_id(model):
    return H("manifest", manifest_v2(model)) if model.profile is START else model.id


def norm(lo, hi):
    return Region(218, ((lo, hi),))


def rect(rows, cols):
    return Region(0, (rows, cols))


def addresses(model, region):
    tensor = region.resolve(model.profile)
    for coord in product(*(range(lo, hi) for lo, hi in region.axes)):
        chunk, offset = tensor.address(coord)
        yield (region.tensor, chunk), offset, tensor.length(chunk) * 4


def read(model, region):
    return tuple(unpack_from("<I", model.fields[key], offset * 4)[0]
                 if key in model.fields else 0
                 for key, offset, _ in addresses(model, region))


def apply(old, operations, height):
    # Each operation is (destination, literal words or Copy source Region).
    # All source words are gathered before any writes to the child.
    replacements = tuple((dst, read(old, value) if isinstance(value, Region) else value)
                         for dst, value in operations)
    fields = old.fields.copy()
    changed = {}
    dest, source = {}, {}
    for dst, values in replacements:
        for (key, offset, length), word in zip(addresses(old, dst), values, strict=True):
            if key not in changed:
                changed[key] = bytearray(fields.get(key, bytes(length)))
            pack_into("<I", changed[key], offset * 4, word)
            dest[key] = length
    for _, value in operations:
        if isinstance(value, Region):
            for key, _, length in addresses(old, value):
                source[key] = length
    fields.update((key, bytes(value)) for key, value in changed.items())
    cpu = Model(old.profile, {key: value for key, value in fields.items() if any(value)})

    edit = Edit(2, tuple(Op(0, dst, values) for dst, values in replacements), fixture(0).recipe)
    reference, charge = edit.apply(old, height, edit.declaration(height))
    assert cpu.manifest == reference.manifest and cpu.fields == reference.fields
    assert {(d["tensor"], d["chunk"]): (d["old_bytes"], d["new_bytes"])
            for d in charge["D"]} == {key: (length, length) for key, length in dest.items()}
    assert charge["positions"] == len(dest)
    assert charge["raw_bytes"] == 2 * sum(dest.values())

    def entries(footprint, old_side):
        rows = sorted((old.profile.layout[i].name, j, length)
                      for (i, j), length in footprint.items())
        return [f"{name}/{j}/{length}" + (f"/{length}" if old_side else "")
                for name, j, length in rows]

    raw_bytes = charge["raw_bytes"] + sum(source.values())
    return cpu, [" ".join(["D", *entries(dest, True)]),
                 " ".join(["R", *entries(source, False)]),
                 f"charge {len(dest)} {len(source)} 0 {raw_bytes}"]


def record(receipt, label, old, operations, height):
    child, charge = apply(old, operations, height)
    receipt.extend([f"{label} {model_id(child).hex()}", *charge])
    return child


def prefixes():
    right = rect((4095, 4097), (14, 16))
    left = rect((4095, 4097), (12, 14))
    tail_right = rect((154878, 154880), (14, 16))
    tail_left = rect((154878, 154880), (12, 14))
    parent, _ = apply(Model(), [
        (right, (ONE, NEG_ZERO, 1, 0x807FFFFF)),
        (left, (0x40C00000, 0x40E00000, 0x41000000, 0x41100000)),
        (norm(0, 3), (NEG_ZERO, 1, 0x807FFFFF)),
        (norm(10, 11), (NEG_ZERO,)),
        (rect((154879, 154880), (11, 12)), (ONE,)),
    ], 6)
    receipt = [f"parent {model_id(parent).hex()}"]
    first = record(receipt, "first", parent, [
        (right, (TWO, 0x40400000, 0x40800000, 0x40A00000)),
        (tail_right, right),
        (norm(4, 6), norm(0, 2)),
        (norm(6, 7), (0,)),
    ], 7)
    record(receipt, "second", first, [
        (tail_left, left),
        (left, (0x41200000, 0x41300000, 0x41400000, 0x41500000)),
        (norm(8, 10), norm(1, 3)),
        (norm(10, 11), (0,)),
    ], 7)
    (HERE / "copy_prefixes.txt").write_text("\n".join(receipt) + "\n", encoding="utf-8", newline="\n")


def undo():
    a = rect((0, 1), (0, 1))
    b = rect((4096, 4097), (0, 1))
    parent, _ = apply(Model(), [(a, (ONE,)), (b, (TWO,))], 6)
    receipt = [f"parent {model_id(parent).hex()}"]
    first = record(receipt, "first", parent, [(a, (TWO,))], 7)
    swapped = record(receipt, "second", first, [(b, (ONE,))], 7)
    assert parent.id != swapped.id and parent.chunks == swapped.chunks
    restored = record(receipt, "undo", swapped, [(b, a), (a, b)], 8)
    assert restored.manifest == parent.manifest and restored.fields == parent.fields
    (HERE / "copy_undo.txt").write_text("\n".join(receipt) + "\n", encoding="utf-8", newline="\n")


def tiled():
    assert model_id(Model(START)).hex() == "046941bc39e76d61c1ea2879d6c0afa04a71a82d04b19db05e50c30b384aede0"
    src = rect((255, 257), (255, 257))
    extra = rect((254, 256), (253, 255))
    head = next(i for i, t in enumerate(START.layout) if t.name == "lm_head.weight")
    dst = Region(head, src.axes)
    parent, _ = apply(Model(START), [(src, (NEG_ZERO, 1, 0x807FFFFF, ONE)),
                                     (extra, (TWO, 0, 0, 0x40400000))], 6)
    receipt = [f"parent {model_id(parent).hex()}"]
    record(receipt, "copy", parent, [(dst, src), (Region(head, extra.axes), extra)], 7)
    (HERE / "copy_tiled.txt").write_text("\n".join(receipt) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    prefixes()
    undo()
    tiled()
