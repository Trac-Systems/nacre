"""01–02. Profile layouts, virtual zero fields and logical region writes."""
from dataclasses import dataclass, replace
from bisect import bisect_left
from functools import cached_property, lru_cache
from itertools import chain, product
from math import prod
import re
from struct import iter_unpack
from types import MappingProxyType
from blake3 import blake3
from .nbe import H, Reader, V1, V2, checked_net, option, require, seq, string, u8, u32, u64, varint

V, T, C = 154880, 1048576, 65536
MAX_U32, MAX_U64, MAX_U128 = (1 << 32) - 1, (1 << 64) - 1, (1 << 128) - 1
INDEX_PART_BYTES = 1 << 20
MANIFEST_SELECTOR = 5
SHAPE_SELECTORS = {1: 1, 2: 1, 3: 2, 4: 3, 5: 3}
LEGACY_AXIS_MAX = (8192, 8192, 256, 1024, 256, 1024, 1024, 8192, 8192, 256, 1024)
EMBED, NORM, HEAD = "embed_tokens.weight", "norm.weight", "lm_head.weight"
PINS = (
    (20217442, "19e773648cb4e65de8660ea6365e10acca112d42a854923df93db4a6f333a82d"),
    (761, "98b1271574f41abf89427ae2dda030d94dc9478f0edc5a8bd240db213c6fd5fc"),
    (10950, "0c4099f3382d6c92700dfb99725025360966fd73032f0ecf32377c0d9e6309c5"))
TOKENIZER = V1 + u8(0) + b"".join(u64(n) + bytes.fromhex(h) for n, h in PINS)


@dataclass(frozen=True)
class Block:
    width: int
    slots: tuple = ()
    bypass: bool = False

    def encode(self):
        return b"".join(self.parts())

    def parts(self):
        require(len(self.slots) <= MAX_U32, "slot count")
        yield u8(self.bypass) + u32(self.width) + varint(len(self.slots))
        for slot, enabled in self.slots:
            yield u32(slot) + u8(enabled)


@dataclass(frozen=True)
class Profile:
    tag: int
    h: int
    n: int
    z: int
    d: int
    f: int
    e: int
    b: int
    c: int
    a: int
    u: int
    w: int
    q: int
    k: int
    j: int
    i: int
    blocks: tuple = ()  # Main in numeric order, then the stable MTP owner.
    legacy_manifest: bool = False  # Selected by the owning rules, never encoded.
    manifest_selector: int = MANIFEST_SELECTOR
    format = V1

    @property
    def definition_key(self):
        return SHAPE_SELECTORS[self.manifest_selector], self.manifest_selector

    @cached_property
    def configs(self):
        if self.blocks:
            return self.blocks
        dense = Block(self.d)
        moe = self.initial_moe()
        return (dense,)*self.z + (moe,)*(self.n-self.z+1)

    def initial_moe(self):
        return Block(self.f, tuple((i, True) for i in range(self.e)))

    @cached_property
    def ordinals(self):
        return {t.name: i for i, t in enumerate(self.layout)}

    @cached_property
    def active(self):
        main = sum(prod(t.shape) for t in self.tensors() if not t.name.startswith("mtp."))
        inactive = sum((len(cfg.slots)-8)*3*self.h*cfg.width for cfg in self.configs[self.z:-1])
        return main - (V - 1) * self.h - inactive

    @cached_property
    def layout(self):
        return tuple(self.tensors())

    def tensors(self, *, routed=True):
        for name, shape in self.names(routed=routed):
            yield Tensor(name, shape, self.tag == 0 and name in (HEAD, EMBED),
                         self.format == V2 and name in (HEAD, EMBED))

    def local(self, layer):
        return self

    def packed_axis(self, name):
        """Return the packed dimension, segment count and widths."""
        if name == "mtp.eh_proj.weight":
            return 1, 2, (self.local(-1).h,)
        owner, marker, suffix = name.partition(".self_attn.")
        if not marker:
            owner, _, suffix = name.rpartition(".")
            if not owner.startswith("layers.") or suffix not in ("hc_attn_fn", "hc_ffn_fn"):
                return None
            return 1, 4, (self.local(int(owner.split(".")[1])).h,)
        layer = -1 if owner == "mtp" else int(owner.split(".")[1])
        a = self.local(layer)
        if layer == -1 or layer % 4 == 3:
            if suffix == "q_b_proj.weight":
                return 0, a.a, (a.u,)
            if suffix == "kv_b_proj.weight":
                return 0, a.a, (a.u, a.w)
            if suffix == "o_proj.weight":
                return 1, a.a, (a.w,)
            if suffix == "indexer.wq_b.weight":
                return 0, a.j, (a.i,)
        elif suffix in ("q_proj.weight", "k_proj.weight", "v_proj.weight", "q_conv1d.weight",
                        "k_conv1d.weight", "v_conv1d.weight", "f_b_proj.weight",
                        "g_b_proj.weight", "dt_bias", "o_proj.weight"):
            return int(suffix == "o_proj.weight"), a.b, (a.c,)
        return None

    def names(self, *, routed=True):
        yield EMBED, (V, self.h)
        for layer in range(self.n + 1):
            local = self.local(layer)
            h = local.h
            mtp = layer == self.n
            if mtp:
                yield NORM, (self.h,)
                yield HEAD, (V, self.h)
                yield "mtp.enorm.weight", (h,)
                yield "mtp.hnorm.weight", (h,)
                yield "mtp.eh_proj.weight", (h, 2 * h)
            base = "mtp." if mtp else f"layers.{layer}."
            yield base + "input_layernorm.weight", (h,)
            yield base + "post_attention_layernorm.weight", (h,)
            if not mtp:
                for part in ("hc_attn", "hc_ffn"):
                    yield base + part + "_fn", (24, 4 * h)
                    yield base + part + "_base", (24,)
                    yield base + part + "_scale", (3,)
            p = base + "self_attn."
            if layer % 4 == 3 or mtp:
                a, u, w, q, k, j, i = local.a, local.u, local.w, local.q, local.k, local.j, local.i
                attention = [
                    ("q_a_proj.weight", (q, h)), ("q_a_layernorm.weight", (q,)),
                    ("q_b_proj.weight", (a * u, q)), ("kv_a_proj_with_mqa.weight", (k, h)),
                    ("kv_a_layernorm.weight", (k,)), ("kv_b_proj.weight", (a * (u + w), k)),
                    ("o_proj.weight", (h, a * w)), ("indexer.wq_b.weight", (j * i, q)),
                    ("indexer.wk.weight", (i, h)), ("indexer.k_norm.weight", (i,)),
                    ("indexer.k_norm.bias", (i,)), ("indexer.weights_proj.weight", (j, h)),
                    ("indexer.index_kpool_compress_ape", (4, i)),
                    ("indexer.index_kpool_compress_gate", (i, h))]
            else:
                b, c = local.b, local.c
                r = b * c
                for letter in "qkv":
                    yield p + letter + "_proj.weight", (r, h)
                for letter in "qkv":
                    yield p + letter + "_conv1d.weight", (r, 1, 4)
                attention = [
                    ("f_a_proj.weight", (c, h)), ("f_b_proj.weight", (r, c)),
                    ("dt_bias", (r,)), ("A_log", (b,)), ("b_proj.weight", (b, h)),
                    ("g_a_proj.weight", (c, h)), ("g_b_proj.weight", (r, c)),
                    ("o_norm.weight", (c,)), ("o_proj.weight", (h, r))]
            for suffix, shape in attention:
                yield p + suffix, shape
            mlp = base + "mlp."
            cfg = self.configs[layer]
            width = cfg.width
            if layer < self.z:
                prefixes = [mlp]
            else:
                yield mlp + "gate.weight", (len(cfg.slots), h)
                yield mlp + "gate.e_score_correction_bias", (len(cfg.slots),)
                prefixes = chain((mlp + "shared_experts.",),
                                 (mlp + f"experts.{s}." for s, _ in cfg.slots) if routed else ())
            for p in prefixes:
                yield p + "gate_proj.weight", (width, h)
                yield p + "up_proj.weight", (width, h)
                yield p + "down_proj.weight", (h, width)
        yield "mtp.shared_head.norm.weight", (self.local(self.n).h,)

    def config(self):
        return b"".join(self.config_parts())

    def config_parts(self):
        yield u8(self.tag) + u8(0) + varint(self.n)
        for cfg in self.configs:
            yield from cfg.parts()

    def reconfigure(self, blocks):
        blocks = tuple(blocks)
        return replace(self, n=len(blocks)-1, blocks=blocks)

    def validate_tiny(self):
        require(replace(self, n=TINY.n, blocks=(), legacy_manifest=False,
                        manifest_selector=TINY.manifest_selector) == TINY,
                "fixed tiny profile")
        layer_max = 4096 if self.legacy_manifest else MAX_U32
        width_max = 1048576 if self.legacy_manifest else MAX_U32
        slot_max = 65536 if self.legacy_manifest else MAX_U32
        require(TINY.n <= self.n <= layer_max and len(self.configs) == self.n + 1, "layer count")
        for layer, cfg in enumerate(self.configs):
            require(type(cfg) is Block, "tiny block type")
            dense = layer < TINY.z
            require(cfg.bypass in (0, 1) and (not cfg.bypass or TINY.n <= layer < self.n), "bypass")
            minimum = TINY.d if dense else TINY.f
            require(minimum <= cfg.width <= width_max and (cfg.width - minimum) % 16 == 0,
                    "intermediate width")
            if dense:
                require(not cfg.slots, "dense slots")
            else:
                require(8 <= len(cfg.slots) <= slot_max, "slot count")
                require(all(0 <= slot <= MAX_U32 and enabled in (0, 1) for slot, enabled in cfg.slots), "slot")
                require(all(x[0] < y[0] for x, y in zip(cfg.slots, cfg.slots[1:])), "slot order")
                require(sum(enabled for _, enabled in cfg.slots) >= 8, "enabled minimum")

    @cached_property
    def bounds(self):
        return _manifest_bounds(self)


NACRE = Profile(0, 2048, 45, 3, 6144, 896, 32, 32, 128, 16, 256, 256, 768, 512, 8, 128,
                legacy_manifest=True, manifest_selector=1)
TINY = Profile(1, 16, 4, 1, 48, 16, 12, 2, 8, 2, 8, 8, 8, 8, 2, 8)

# Axis order is the Grow wire order. The bounds also apply to decoded layouts.
AXES = (
    ("h", 512, 256), ("h", 512, 256),
    ("b", 8, 1), ("c", 64, 64),
    ("a", 4, 1), ("u", 128, 64), ("w", 128, 64),
    ("q", 256, 64), ("k", 128, 64),
    ("j", 4, 1), ("i", 64, 64),
)
LINEAR_AXES = (2, 3)
SPARSE_AXES = tuple(range(4, 11))


@dataclass(frozen=True)
class BlockCfg(Block):
    h: int = 512
    attention: tuple = (8, 64)

    @property
    def axes(self):
        return LINEAR_AXES if len(self.attention) == 2 else SPARSE_AXES

    def __getattr__(self, name):
        for axis, value in zip(self.axes, self.attention):
            if AXES[axis][0] == name:
                return value
        raise AttributeError(name)

    def parts(self):
        yield from super().parts()
        yield u32(self.h) + b"".join(map(u32, self.attention))


@dataclass(frozen=True)
class Config(Profile):
    """Manifest 2 profile 0. Uppercase H is stored as profile.h."""
    tag: int = 0
    h: int = 512
    n: int = 16
    z: int = 3
    d: int = 1536
    f: int = 512
    e: int = 32
    b: int = 8
    c: int = 64
    a: int = 4
    u: int = 128
    w: int = 128
    q: int = 256
    k: int = 128
    j: int = 4
    i: int = 64
    format = V2

    @staticmethod
    def is_sparse(layer, n):
        return layer == n or layer % 4 == 3

    @staticmethod
    def initial_attention(sparse):
        return tuple(AXES[i][1] for i in (SPARSE_AXES if sparse else LINEAR_AXES))

    def initial_moe(self, layer=None, *, appended=False):
        sparse = layer is None or layer % 4 == 3
        width, slots = (512, 32) if appended else (self.f, self.e)
        return BlockCfg(width, tuple((i, True) for i in range(slots)), h=self.h,
                        attention=self.initial_attention(sparse))

    @cached_property
    def configs(self):
        if self.blocks:
            return self.blocks
        dense = BlockCfg(self.d, h=self.h)
        return (dense,) * self.z + tuple(self.initial_moe(l) for l in range(self.z, self.n)) + (self.initial_moe(),)

    def local(self, layer):
        return self.configs[layer]

    @cached_property
    def scale_count(self):
        return sum(t.groups for t in self.tensors())

    @cached_property
    def active(self):
        main = sum(prod(t.shape) for t in self.tensors(routed=False) if not t.name.startswith("mtp."))
        active_experts = sum(8 * 3 * cfg.h * cfg.width for cfg in self.configs[self.z:-1])
        return main - (V - 1) * self.h + active_experts

    def validate(self):
        n_max = 4096 if self.legacy_manifest else MAX_U32
        h_max = LEGACY_AXIS_MAX[0] if self.legacy_manifest else MAX_U32
        require(self.tag == 0 and self.z == 3 and 16 <= self.n <= n_max, "production profile")
        require(512 <= self.h <= h_max and self.h % 256 == 0, "H")
        require(len(self.configs) == self.n + 1, "block count")
        for layer, cfg in enumerate(self.configs):
            self.validate_block(layer, cfg)

    def validate_block(self, layer, cfg):
        require(isinstance(cfg, BlockCfg), "block type")
        require(cfg.bypass in (0, 1) and (not cfg.bypass or 16 <= layer < self.n), "bypass")
        packed_width = 2 if layer == self.n else 4
        require(512 <= cfg.h <= min(self.h, MAX_U32 // packed_width) and cfg.h % 256 == 0, "local h")
        dense = layer < self.z
        width_max = 1048576 if self.legacy_manifest else MAX_U32
        require((1536 if dense else 512) <= cfg.width <= width_max and cfg.width % 16 == 0, "intermediate")
        axes = SPARSE_AXES if self.is_sparse(layer, self.n) else LINEAR_AXES
        require(len(cfg.attention) == len(axes), "attention kind")
        for axis, value in zip(axes, cfg.attention):
            _, first, stride = AXES[axis]
            maximum = LEGACY_AXIS_MAX[axis] if self.legacy_manifest else MAX_U32
            require(first <= value <= maximum and (value - first) % stride == 0, "attention size")
        packed = max(cfg.a * (cfg.u + cfg.w), cfg.j * cfg.i) if axes == SPARSE_AXES else cfg.b * cfg.c
        require(packed <= MAX_U32, "packed extent")
        slots = cfg.slots
        if dense:
            require(not slots, "dense slots")
        else:
            require(8 <= len(slots) <= (65536 if self.legacy_manifest else MAX_U32), "slot count")
            require(all(0 <= slot <= MAX_U32 and enabled in (0, 1) for slot, enabled in slots), "slot")
            require(all(a[0] < b[0] for a, b in zip(slots, slots[1:])), "slot order")
            require(sum(enabled for _, enabled in slots) >= 8, "enabled minimum")

    def config(self):
        self.validate()
        return b"".join(self.config_parts())

    def config_parts(self):
        yield u8(self.tag) + u8(0) + u32(self.h) + varint(self.n)
        for cfg in self.configs:
            yield from cfg.parts()

    @cached_property
    def bounds(self):
        self.validate()
        return _manifest_bounds(self)

    def grow(self, axis, layer, to):
        """Here None is no owner and -1 is the stable MTP owner."""
        require(isinstance(axis, int) and 0 <= axis < len(AXES) and isinstance(to, int), "grow axis or size")
        name, _, stride = AXES[axis]
        if axis == 0:
            require(layer is None and self.h < to <= MAX_U32 and (to - self.h) % stride == 0, "global growth")
            return replace(self, h=to, blocks=self.configs)
        require(isinstance(layer, int) and -1 <= layer < self.n, "grow owner")
        cfg = self.configs[layer]
        if axis == 1:
            require(cfg.h < to <= self.h and (to - cfg.h) % stride == 0, "local h growth")
            cfg = replace(cfg, h=to)
        else:
            require(axis in cfg.axes, "grow attention kind")
            prev = getattr(cfg, name)
            require(prev < to <= MAX_U32 and (to - prev) % stride == 0, "grow attention size")
            cfg = replace(cfg, attention=tuple(to if a == axis else v for a, v in zip(cfg.axes, cfg.attention)))
        blocks = list(self.configs)
        blocks[layer] = cfg
        result = self.reconfigure(blocks)
        result.validate_block(result.n if layer == -1 else layer, cfg)
        return result


PRODUCTION = Config()


@dataclass(frozen=True)
class Tensor:
    name: str
    shape: tuple
    tiled: bool = False
    column_bands: bool = False

    @property
    def count(self):
        return (prod(self.shape) + C - 1) // C

    @property
    def group_width(self):
        if len(self.shape) == 1 or self.name.endswith(".index_kpool_compress_ape"):
            return 1
        if self.name.endswith(".down_proj.weight"):
            return 16
        return min(64, self.shape[-1])

    @property
    def direct_read(self):
        return len(self.shape) == 1 or self.name == EMBED or self.name.endswith(".index_kpool_compress_ape")

    @property
    def groups(self):
        cols = self.shape[-1]
        return prod(self.shape[:-1]) * ((cols + self.group_width - 1) // self.group_width)

    def length(self, j):
        require(0 <= j < self.count)
        return min(C, prod(self.shape) - j * C)

    def prefix(self):
        return string(self.name, 128) + seq(map(u32, self.shape), 3) + varint(self.count)

    def address(self, coord):
        require(len(coord) == len(self.shape) and all(0 <= x < d for x, d in zip(coord, self.shape)))
        if self.tiled:
            row, col = coord
            j = 605 * (col // 256) + row // 256 if self.column_bands else 8 * (row // 256) + col // 256
            return j, 256 * (row % 256) + col % 256
        index = 0
        for d, x in zip(self.shape, coord):
            index = index * d + x
        return divmod(index, C)

    def inverse(self, j, offset):
        require(0 <= offset < self.length(j))
        if self.tiled:
            col, row = divmod(j, 605) if self.column_bands else (j % 8, j // 8)
            return 256 * row + offset // 256, 256 * col + offset % 256
        x, rev = j * C + offset, []
        for d in reversed(self.shape):
            x, r = divmod(x, d)
            rev.append(r)
        return tuple(reversed(rev))


@dataclass(frozen=True)
class Region:
    tensor: int
    axes: tuple
    slot: int | None = None

    def encode(self, version=V2):
        require(version in (V1, V2), "region version")
        require(1 <= len(self.axes) <= 3, "region rank")
        return ((u64 if version == V2 else u32)(self.tensor) + option(None if self.slot is None else u32(self.slot))
                + seq((u32(lo) + u32(hi) for lo, hi in self.axes), 3))

    @classmethod
    def read(cls, r, version=V2):
        require(version in (V1, V2), "region version")
        t = r.uint(8 if version == V2 else 4)
        slot = r.option(lambda: r.uint(4))
        axes = tuple(r.items(lambda: (r.uint(4), r.uint(4)), 3, 8))
        require(axes, "region rank")
        return cls(t, axes, slot)

    def resolve(self, profile):
        require(0 <= self.tensor < len(profile.layout))
        t = profile.layout[self.tensor]
        require(len(self.axes) == len(t.shape))
        require(all(0 <= lo < hi <= d for (lo, hi), d in zip(self.axes, t.shape)))
        expert = re.search(r"\.mlp\.experts\.(\d+)\.", t.name)
        if ".mlp.gate." in t.name:
            lo, hi = self.axes[0]
            layer = -1 if t.name.startswith("mtp.") else int(t.name.split(".")[1])
            require(hi == lo + 1 and self.slot == profile.configs[layer].slots[lo][0], "router row")
        else:
            require(self.slot == (int(expert[1]) if expert else None))
        return t

    def slot_row(self, profile, tensor):
        if self.slot is None:
            return None
        layer = -1 if tensor.name.startswith("mtp.") else int(tensor.name.split(".")[1])
        return bisect_left(profile.configs[layer].slots, (self.slot,))

    def intersects(self, other):
        return self.tensor == other.tensor and all(max(a, c) < min(b, d)
            for (a, b), (c, d) in zip(self.axes, other.axes, strict=True))

    def cells(self):
        return prod(hi - lo for lo, hi in self.axes)

    @property
    def lengths(self):
        return tuple(hi-lo for lo, hi in self.axes)

    def runs(self, profile):
        """Yield chunk, start, end in logical replacement order."""
        t = self.resolve(profile)
        pending = None
        for prefix in product(*(range(*a) for a in self.axes[:-1])):
            x, end = self.axes[-1]
            while x < end:
                j, off = t.address((*prefix, x))
                n = min(end - x, 256 - off % 256 if t.tiled else C - off)
                if pending and pending[0] == j and pending[2] == off:
                    pending = j, pending[1], off + n
                else:
                    if pending:
                        yield pending
                    pending = j, off, off + n
                x += n
        if pending:
            yield pending

    def ranges(self, profile):
        """Coalesce adjacent physical reads even when logical order crosses tiles."""
        addresses = {}
        for j, start, end in self.runs(profile):
            spans = addresses.setdefault(j, [])
            if spans and start <= spans[-1][1]:
                spans[-1] = spans[-1][0], max(end, spans[-1][1])
            else:
                spans.append((start, end))
        return addresses

    def chunks(self, profile):
        """Yield charged field indices. Tiled regions need one visit per tile."""
        t = self.resolve(profile)
        if t.tiled:
            (first_row, end_row), (first_col, end_col) = self.axes
            for col in range(first_col // 256, (end_col - 1) // 256 + 1):
                for row in range(first_row // 256, (end_row - 1) // 256 + 1):
                    yield 605 * col + row if t.column_bands else 8 * row + col
        else:
            # Linear tensors are vectors, matrices, or four-tap convolutions
            # with a singleton middle axis. Skip rows inside an emitted field.
            if len(self.axes) == 1:
                lo, hi = self.axes[0]
                yield from range(lo // C, (hi - 1) // C + 1)
                return
            row, end_row = self.axes[0]
            lo, hi = self.axes[-1]
            width = t.shape[-1]
            previous = -1
            while row < end_row:
                first = (row * width + lo) // C
                last = (row * width + hi - 1) // C
                yield from range(max(first, previous + 1), last + 1)
                previous = last
                row = max(row + 1, ((last + 1) * C - hi + width) // width)


@lru_cache(maxsize=128)
def zero(n):
    require(1 <= n <= C)
    return H("chunk", bytes(4 * n))


def dimensions(profile):
    if profile.format == V2:
        cfg_size = 6 + len(varint(profile.n))
        for cfg in profile.configs:
            slots = len(cfg.slots)
            cfg_size += 9 + len(varint(slots)) + 5 * slots + 4 * len(cfg.attention)
    else:
        cfg_size = 2 + len(varint(profile.n))
        for cfg in profile.configs:
            slots = len(cfg.slots)
            cfg_size += 5 + len(varint(slots)) + 5*slots
    cells = refs = size = tensors = 0
    for t in profile.tensors(routed=False):
        tensors += 1
        cells += prod(t.shape)
        refs += t.count
        size += len(t.prefix()) + 32 * t.count
    # All routed matrices in an owner have the same size, with name bytes
    # differing only at the decimal slot ID. Count them without an ordinal index.
    for layer, cfg in enumerate(profile.configs):
        if layer < profile.z or not cfg.slots:
            continue
        h, width = profile.local(layer).h, cfg.width
        cells += 3 * len(cfg.slots) * h * width
        tensors += 3 * len(cfg.slots)
        chunks = (h * width + C - 1) // C
        refs += 3 * len(cfg.slots) * chunks
        owner = "mtp." if layer == profile.n else f"layers.{layer}."
        first = 0
        for digits in range(1, len(str(cfg.slots[-1][0])) + 1):
            stop = bisect_left(cfg.slots, (10**digits,), lo=first)
            name_size = len(owner) + len("mlp.experts.") + digits
            for suffix in (".gate_proj.weight", ".up_proj.weight", ".down_proj.weight"):
                name = name_size + len(suffix)
                shape_bytes = 1 + 2 * 4
                size += (stop - first) * (len(varint(name)) + name + shape_bytes + len(varint(chunks)) + 32 * chunks)
            first = stop
    require(tensors <= MAX_U64 and refs <= MAX_U64 and cells <= MAX_U128, "02 manifest bounds")
    encoded = 2 + cfg_size + len(varint(tensors)) + size
    require(encoded <= MAX_U64, "02 manifest bounds")
    return cells, tensors, refs, encoded


def _manifest_bounds(profile):
    sizes = dimensions(profile)
    if profile.legacy_manifest:
        require(sizes[1] <= 2**22 and sizes[2] <= 2**26 and sizes[3] <= 2**32, "02 manifest bounds")
    return sizes


class _PartsReader(Reader):
    """NBE reader for an exact-length object carried in bounded pieces."""

    def __init__(self, parts, length):
        require(0 <= length <= MAX_U64, "object length")
        self.parts = iter(parts)
        self.length = length
        self.pos = 0
        self.part = memoryview(b"")
        self.offset = 0
        self.digest = None

    def take(self, n):
        require(0 <= n <= self.length - self.pos, "truncated object")
        stop = self.offset + n
        if stop <= len(self.part):
            raw = bytes(self.part[self.offset:stop])
            self.offset = stop
            self.pos += n
            if self.digest is not None:
                self.digest.update(raw)
            return raw
        out = bytearray()
        while len(out) < n:
            if self.offset == len(self.part):
                part = next(self.parts, None)
                require(part is not None and 0 < len(part) <= INDEX_PART_BYTES, "object part")
                require(len(part) <= self.length - self.pos - len(out), "object overrun")
                self.part = memoryview(part)
                self.offset = 0
            stop = min(len(self.part), self.offset + n - len(out))
            out.extend(self.part[self.offset:stop])
            self.offset = stop
        self.pos += n
        if self.digest is not None:
            self.digest.update(out)
        return bytes(out)

    def count(self, cap, minimum_bytes=1):
        n = self.varint()
        require(n <= cap and n * minimum_bytes <= self.length - self.pos, "length")
        return n

    def finish(self):
        end = object()
        require(self.pos == self.length and next(self.parts, end) is end, "trailing object bytes")


def _index_parts(data):
    view = memoryview(data)
    for offset in range(0, len(view), INDEX_PART_BYTES):
        yield view[offset:offset+INDEX_PART_BYTES]


def _references(r, profile):
    count = profile.bounds[1]
    require(r.count(count, 35) == count, "tensor count")
    for i, tensor in enumerate(profile.tensors()):
        prefix = tensor.prefix()
        require(r.take(len(prefix)) == prefix, "tensor layout")
        for j in range(tensor.count):
            yield (i, j), r.take(32), tensor.length(j)


def _inventory(r, profile, positions=None):
    lengths = {}
    virtual = set()
    for key, digest, n in _references(r, profile):
        if digest == zero(n):
            virtual.add(digest)
        else:
            require(lengths.setdefault(digest, 4*n) == 4*n, "chunk length collision")
            if positions is not None:
                positions[key] = digest
    require(lengths.keys().isdisjoint(virtual), "chunk length collision")
    return lengths


class Model:
    """Immutable version. Only nonzero fields need physical storage."""
    def __init__(self, profile=TINY, fields=None):
        if profile.format == V2:
            profile.bounds
        elif profile.tag == TINY.tag:
            profile.validate_tiny()
        self.profile = profile
        fields = {key: bytes(raw) for key, raw in (fields or {}).items()}
        for (i, j), data in fields.items():
            require(0 <= i < len(profile.layout) and len(data) == 4 * profile.layout[i].length(j))
            require(any(data), "explicit zero chunk")
            require(all(word & 0x7fffffff <= 0x41800000 for word, in iter_unpack("<I", data)),
                    "invalid model weight")
        self.fields = MappingProxyType(fields)

    @cached_property
    def size(self):
        return self.profile.bounds[0]

    @property
    def genesis_minimum(self):
        """Initial layout size. The owning RuleSet supplies the network genesis ID."""
        baseline = PRODUCTION if self.profile.format == V2 else TINY if self.profile.tag == 1 else NACRE
        return baseline.bounds[0]

    @cached_property
    def chunks(self):
        chunks = {}
        for data in self.fields.values():
            require(chunks.setdefault(H("chunk", data), data) == data, "chunk collision")
        return MappingProxyType(chunks)

    def manifest_parts(self):
        """Yield canonical bytes in order without building the index or a tensor's hash list."""
        p = self.profile
        yield p.format
        yield from p.config_parts()
        yield varint(p.bounds[1])
        for i, tensor in enumerate(p.tensors()):
            yield tensor.prefix()
            for j in range(tensor.count):
                raw = self.fields.get((i, j))
                yield zero(tensor.length(j)) if raw is None else H("chunk", raw)

    def tensor_parts(self, name):
        """Yield canonical fp32 in logical row order for the 02 full export."""
        i = self.profile.ordinals[name]
        tensor = self.profile.layout[i]
        if not tensor.tiled:
            for j in range(tensor.count):
                raw = self.fields.get((i, j))
                yield bytes(4*tensor.length(j)) if raw is None else raw
            return
        rows, cols = tensor.shape
        zero_row = bytes(4*256)
        for row in range(rows):
            for col in range(0, cols, 256):
                j, pos = tensor.address((row, col))
                raw = self.fields.get((i, j))
                yield zero_row if raw is None else memoryview(raw)[4*pos:4*(pos+256)]

    def export_tensors(self):
        """Yield 02 disk keys paired with their canonical tensors and logical shapes."""
        p = self.profile
        for tensor in p.tensors():
            name = tensor.name
            if name == HEAD:
                yield name, tensor
                continue
            if ".mlp.experts." in name:
                left, right = name.split(".mlp.experts.", 1)
                slot, suffix = right.split(".", 1)
                layer = p.n if left == "mtp" else int(left.split(".")[1])
                row = bisect_left(p.configs[layer].slots, (int(slot),))
                name = f"{left}.mlp.experts.{row}.{suffix}"
            if name.startswith("mtp."):
                name = f"layers.{p.n}.{name[4:]}"
            yield "model.language_model." + name, tensor

    def layer_map_parts(self):
        """Yield the 12 Full slice mapping, including the final stable MTP owner."""
        yield varint(self.profile.n + 1)
        for layer, cfg in enumerate(self.profile.configs):
            yield u32(layer) + u8(cfg.bypass) + varint(len(cfg.slots))
            for slot, enabled in cfg.slots:
                yield u32(slot) + u8(enabled)

    @cached_property
    def manifest(self):
        # A byte-returning convenience API for callers with a materialized object.
        out = bytearray()
        for part in self.manifest_parts():
            out.extend(part)
        return bytes(out)

    @cached_property
    def id(self):
        if "manifest" in self.__dict__:
            return H("manifest", self.manifest)
        digest = blake3(derive_key_context="nacre/v1/manifest")
        for part in self.manifest_parts():
            digest.update(part)
        return digest.digest()

    @staticmethod
    def read_profile(r, expected_format=None, expected_profile=None, *, manifest_selector=MANIFEST_SELECTOR):
        start = r.pos
        fmt = r.take(2)
        require(fmt in (V1, V2) and (expected_format is None or fmt == expected_format), "version")
        p = PRODUCTION if fmt == V2 else (NACRE, TINY)[r.tag((0, 1))]
        require(manifest_selector in SHAPE_SELECTORS, "manifest selector")
        require(fmt != V2 or manifest_selector >= 3, "manifest selector")
        require(manifest_selector != MANIFEST_SELECTOR or fmt == V2 or p.tag == TINY.tag,
                "historical manifest profile")
        p = replace(p, legacy_manifest=p.legacy_manifest or manifest_selector < 4,
                    manifest_selector=manifest_selector)
        legacy = p.legacy_manifest
        require(expected_profile is None or p.tag == expected_profile, "profile")
        if fmt == V2:
            r.tag((0,))
        r.tag((0,))
        if fmt == V2:
            h = r.uint(4)
            require(512 <= h <= (LEGACY_AXIS_MAX[0] if legacy else MAX_U32) and h % 256 == 0, "H")
            p = replace(p, h=h)
        n = r.count(4096 if legacy else MAX_U32)
        require(n >= p.n, "layer count")
        blocks = n + 1
        routed = blocks - p.z
        block_bytes = 18 * blocks + 20 * (n // 4 + 1) if fmt == V2 else 6 * blocks
        # A tensor entry needs at least a name, one dimension, one count and one digest.
        index_bytes = 1 + 40 * (3 + blocks + 24 * routed)
        end = r.length if isinstance(r, _PartsReader) else len(r.data)
        require(block_bytes + 40 * routed + index_bytes <= end - r.pos, "manifest minimum length")
        configs = []
        count = 0
        for layer in range(n+1):
            bypass, width = r.boolean(), r.uint(4)
            require(not bypass or p.n <= layer < n, "bypass")
            minimum = p.d if layer < p.z else p.f
            require(minimum <= width <= (1048576 if legacy else MAX_U32) and width % 16 == 0)
            slot_count = r.count(65536 if legacy else MAX_U32, 5)
            require(slot_count == 0 if layer < p.z else slot_count >= 8, "layer slot count")
            slots = []
            for _ in range(slot_count):
                slot = r.uint(4)
                require(not slots or slots[-1][0] < slot, "slot order")
                slots.append((slot, r.boolean()))
            require(layer < p.z or sum(on for _, on in slots) >= 8, "enabled minimum")
            if fmt == V2:
                axes = SPARSE_AXES if p.is_sparse(layer, n) else LINEAR_AXES
                cfg = BlockCfg(width, tuple(slots), bypass, r.uint(4), tuple(r.uint(4) for _ in axes))
            else:
                cfg = Block(width, tuple(slots), bypass)
            configs.append(cfg)
            count += 3*len(slots)
            require(not legacy or count <= 2**22)
        p = p.reconfigure(configs)
        require(p.bounds[3] <= end - start, "manifest length")
        return p

    @staticmethod
    def inventory(data, expected_format=None, expected_profile=None, *, manifest_selector=MANIFEST_SELECTOR):
        return Model.inventory_parts(_index_parts(data), len(data), expected_format, expected_profile,
                                     manifest_selector=manifest_selector)

    @staticmethod
    def inventory_parts(parts, length, expected_format=None, expected_profile=None, *, manifest_selector=MANIFEST_SELECTOR):
        r = _PartsReader(parts, length)
        p = Model.read_profile(r, expected_format, expected_profile, manifest_selector=manifest_selector)
        require(length == p.bounds[3], "manifest length")
        lengths = _inventory(r, p)
        r.finish()
        return p, lengths

    @classmethod
    def restore(cls, profile, manifest, chunks):
        r = Reader(manifest, 2**32 if profile.legacy_manifest else MAX_U64)
        if profile.tag == TINY.tag:
            checked = cls.read_profile(r, profile.format, profile.tag, manifest_selector=profile.manifest_selector)
            require(replace(profile, blocks=profile.configs) == checked, "supplied manifest profile")
            profile = checked
        else:
            r.version(profile.format)
            if profile.format == V2:
                profile.bounds
            for part in profile.config_parts():
                require(r.take(len(part)) == part)
        fields = {}
        for key, digest, n in _references(r, profile):
            if profile.format == V2 and digest in chunks:
                require(len(chunks[digest]) == 4*n, "chunk length")
            if digest != zero(n):
                data = chunks.get(digest)
                require(data is not None, "missing chunk")
                require(len(data) == 4*n and H("chunk", data) == digest, "chunk content")
                fields[key] = data
        r.finish()
        return cls(profile, fields)

    def release(self, net, block, height):
        require(len(block) == 32)
        return V1 + checked_net(net) + block + u64(height) + self.id

    def patch_parts(self, old, source, target):
        """Return the index parts and the sorted nonzero digest difference."""
        require(len(source) == len(target) == 82 and source[-32:] == old.id and target[-32:] == self.id)
        require(source[:2] == target[:2] == V1)
        require(checked_net(source[2:10])[:4] == checked_net(target[2:10])[:4], "patch network")
        if self.profile.format == V2 or old.profile.format == V2:
            require(all(self.chunks[d] == old.chunks[d] for d in self.chunks.keys() & old.chunks.keys()),
                    "chunk collision")
        missing = sorted(self.chunks.keys() - old.chunks.keys())
        legacy = self.profile.legacy_manifest
        cap = 2**26 if legacy else MAX_U64
        size = 166 + self.profile.bounds[3] + len(varint(len(missing))) + 32 * len(missing)
        raw_size = sum(len(self.chunks[d]) for d in missing)
        require(size <= (2**33 if legacy else MAX_U64) and raw_size <= (2**44 if legacy else MAX_U128), "patch bounds")
        require(len(missing) <= cap, "patch count")
        return chain((self.profile.format, source, target), self.manifest_parts(),
                     (varint(len(missing)),), missing), missing

    def patch(self, old, source, target):
        parts, missing = self.patch_parts(old, source, target)
        return b"".join(parts), missing

    def install(self, patch, source, target, transfers, *, expected_format=None, expected_profile=None,
                manifest_selector=MANIFEST_SELECTOR):
        return self.install_parts(_index_parts(patch), len(patch), source, target, transfers,
                                  expected_format=expected_format, expected_profile=expected_profile,
                                  manifest_selector=manifest_selector)

    def install_parts(self, parts, length, source, target, transfers, *,
                      expected_format=None, expected_profile=None, manifest_selector=MANIFEST_SELECTOR):
        r = _PartsReader(parts, length)
        fmt = r.take(2)
        require(fmt in (V1, V2))
        require(len(source) == len(target) == 82 and source[-32:] == self.id)
        require(r.take(82) == source and r.take(82) == target, "patch endpoints")
        require(source[:2] == target[:2] == V1)
        require(checked_net(source[2:10])[:4] == checked_net(target[2:10])[:4], "patch network")
        r.digest = blake3(derive_key_context="nacre/v1/manifest")
        profile = self.read_profile(r, expected_format or fmt, expected_profile, manifest_selector=manifest_selector)
        require(profile.format == fmt, "patch target format")
        positions = {}
        lengths = _inventory(r, profile, positions)
        require(r.digest.digest() == target[-32:], "target manifest")
        r.digest = None
        chunks = self.chunks
        missing = sorted(lengths.keys() - chunks.keys())
        legacy = profile.legacy_manifest
        require(not legacy or length <= 2**33, "patch length")
        cap = min(profile.bounds[2], 2**26) if legacy else profile.bounds[2]
        require(r.count(cap, 32) == len(missing), "patch difference")
        require(all(r.take(32) == digest for digest in missing), "patch difference")
        r.finish()
        require(sum(lengths[d] for d in missing) <= (2**44 if legacy else MAX_U128), "patch data bytes")
        verified = {}
        for digest, expected_length in lengths.items():
            if digest in chunks:
                raw = chunks[digest]
            else:
                require(digest in transfers, "missing transfer")
                transfer = Reader(transfers[digest], 262149)
                transfer.version()
                raw = transfer.blob(4 * C)
                transfer.finish()
            require(len(raw) == expected_length and any(raw) and H("chunk", raw) == digest, "chunk content")
            verified[digest] = raw
        result = Model(profile, {key: verified[digest] for key, digest in positions.items()})
        require(result.id == target[-32:], "target model")
        return result

    @classmethod
    def three_unit(cls, profile=PRODUCTION):
        """The isolated 01 witness as canonical sparse fields."""
        fields = {}
        for name in (EMBED, NORM, HEAD):
            i = profile.ordinals[name]
            fields[i, 0] = u32(0x3f800000) + bytes(4 * (profile.layout[i].length(0) - 1))
        return cls(profile, fields)
