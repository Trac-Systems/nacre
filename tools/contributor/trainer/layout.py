"""Model configuration, the spec 01 tensor table and checkpoint I/O.

The table order, logical names and checkpoint names follow
crates/nacre-model (tensor.rs): Region ordinals in an EditPayload index this
table after the payload's structural steps. A node's `model export` writes
the same checkpoint names with block-local shapes (spec 02 Manifest 2).
"""
import copy
import json
import os
import struct

STREAMS = 4
MIX_ROWS = 24
CONV_KERNEL = 4
POOL_SIZE = 4
SELECTED = 8
EXPERT_PAGE = 288

# (H, N, Z, D, F, E, B, C, A, U, W, Q, K, J, I)
PROFILES = {
    "nacre": (512, 16, 3, 1536, 512, 32, 8, 64, 4, 128, 128, 256, 128, 4, 64),
    "tiny": (16, 4, 1, 48, 16, 12, 2, 8, 2, 8, 8, 8, 8, 2, 8),
}
VOCABULARY = 154880
CONTEXT = 1048576


class Layer:
    """One main or MTP block: attention kind and stored local sizes."""

    def __init__(self, kind, h, shape, ff, bypass=False):
        self.kind = kind  # "linear" | "sparse"
        self.h = h
        self.shape = dict(shape)  # linear: b, c; sparse: a, u, w, q, k, j, i
        self.ff = ff  # {"type": "dense", "width": D} | {"type": "moe", "width": F, "slots": [[id, enabled]]}
        self.bypass = bypass

    def to_json(self):
        return {"kind": self.kind, "h": self.h, "shape": self.shape, "ff": self.ff, "bypass": self.bypass}

    @classmethod
    def from_json(cls, value):
        return cls(value["kind"], value["h"], value["shape"], value["ff"], value.get("bypass", False))


class Config:
    def __init__(self, profile):
        if profile not in PROFILES:
            raise ValueError(f"unknown profile {profile}")
        self.profile = profile
        (self.H, n, self.Z, self.D, self.F, self.E, self.B, self.C, self.A, self.U, self.W, self.Q,
         self.K, self.J, self.I) = PROFILES[profile]
        self.V = VOCABULARY
        self.initial_h = self.H
        self.initial_n = n
        self.layers = [self.initial_layer(l) for l in range(n)]
        self.mtp = Layer("sparse", self.H, self.sparse_shape(), self.moe())

    # Initial shapes.
    def linear_shape(self):
        return {"b": self.B, "c": self.C}

    def sparse_shape(self):
        return {"a": self.A, "u": self.U, "w": self.W, "q": self.Q, "k": self.K, "j": self.J, "i": self.I}

    def moe(self):
        return {"type": "moe", "width": self.F, "slots": [[e, True] for e in range(self.E)]}

    def initial_layer(self, l):
        sparse = l % 4 == 3
        ff = {"type": "dense", "width": self.D} if l < self.Z else self.moe()
        return Layer("sparse" if sparse else "linear", self.H, self.sparse_shape() if sparse else self.linear_shape(), ff)

    @property
    def N(self):
        return len(self.layers)

    @property
    def tiny(self):
        return self.profile == "tiny"

    def clone(self):
        return copy.deepcopy(self)

    def to_json(self):
        return {"profile": self.profile, "H": self.H, "layers": [l.to_json() for l in self.layers],
                "mtp": self.mtp.to_json()}

    @classmethod
    def from_json(cls, value):
        config = cls(value["profile"])
        config.H = value["H"]
        config.layers = [Layer.from_json(l) for l in value["layers"]]
        config.mtp = Layer.from_json(value["mtp"])
        return config

    # Fixed divisors and scale indices (spec 01 table, spec 03 integer forward).
    def divisors(self):
        """RMS divisors d and inverse-root indices. Tiny uses actual lengths (None)."""
        if self.tiny:
            return None
        return {"residual": self.initial_h, "mhc": 4 * self.initial_h, "kda": self.C, "query_rank": self.Q,
                "kv_rank": self.K}

    def scale_indices(self):
        return {"kda_query": self.C, "mla_dot": self.U, "index_dot": self.I, "index_weight": self.J}

    def block(self, ref):
        return self.mtp if ref == "mtp" else self.layers[ref]


def _network(prefix, h, width):
    return [(f"{prefix}.gate_proj.weight", [width, h]), (f"{prefix}.up_proj.weight", [width, h]),
            (f"{prefix}.down_proj.weight", [h, width])]


def _common(prefix, h, with_hc):
    rows = [(f"{prefix}.input_layernorm.weight", [h]), (f"{prefix}.post_attention_layernorm.weight", [h])]
    if with_hc:
        for site in ("attn", "ffn"):
            rows += [(f"{prefix}.hc_{site}_fn", [MIX_ROWS, STREAMS * h]), (f"{prefix}.hc_{site}_base", [MIX_ROWS]),
                     (f"{prefix}.hc_{site}_scale", [3])]
    return rows


def _attention(prefix, layer):
    h, s, p = layer.h, layer.shape, f"{prefix}.self_attn"
    if layer.kind == "linear":
        b, c = s["b"], s["c"]
        r = b * c
        rows = [(f"{p}.{n}_proj.weight", [r, h]) for n in "qkv"]
        rows += [(f"{p}.{n}_conv1d.weight", [r, 1, CONV_KERNEL]) for n in "qkv"]
        rows += [(f"{p}.f_a_proj.weight", [c, h]), (f"{p}.f_b_proj.weight", [r, c]), (f"{p}.dt_bias", [r]),
                 (f"{p}.A_log", [b]), (f"{p}.b_proj.weight", [b, h]), (f"{p}.g_a_proj.weight", [c, h]),
                 (f"{p}.g_b_proj.weight", [r, c]), (f"{p}.o_norm.weight", [c]), (f"{p}.o_proj.weight", [h, r])]
        return rows
    a, u, w, q, k, j, i = (s[x] for x in "auwqkji")
    return [(f"{p}.q_a_proj.weight", [q, h]), (f"{p}.q_a_layernorm.weight", [q]),
            (f"{p}.q_b_proj.weight", [a * u, q]), (f"{p}.kv_a_proj_with_mqa.weight", [k, h]),
            (f"{p}.kv_a_layernorm.weight", [k]), (f"{p}.kv_b_proj.weight", [a * (u + w), k]),
            (f"{p}.o_proj.weight", [h, a * w]), (f"{p}.indexer.wq_b.weight", [j * i, q]),
            (f"{p}.indexer.wk.weight", [i, h]), (f"{p}.indexer.k_norm.weight", [i]),
            (f"{p}.indexer.k_norm.bias", [i]), (f"{p}.indexer.weights_proj.weight", [j, h]),
            (f"{p}.indexer.index_kpool_compress_ape", [POOL_SIZE, i]),
            (f"{p}.indexer.index_kpool_compress_gate", [i, h])]


def _feed_forward(prefix, layer):
    ff, h, p = layer.ff, layer.h, f"{prefix}.mlp"
    if ff["type"] == "dense":
        return _network(p, h, ff["width"])
    slots = ff["slots"]
    rows = [(f"{p}.gate.weight", [len(slots), h]), (f"{p}.gate.e_score_correction_bias", [len(slots)])]
    rows += _network(f"{p}.shared_experts", h, ff["width"])
    for slot, _ in slots:
        rows += _network(f"{p}.experts.{slot}", h, ff["width"])
    return rows


def tensor_table(config):
    """[(logical name, shape)] in canonical 01 order; the index is the Region ordinal."""
    rows = [("embed_tokens.weight", [config.V, config.H])]
    for l, layer in enumerate(config.layers):
        prefix = f"layers.{l}"
        rows += _common(prefix, layer.h, True) + _attention(prefix, layer) + _feed_forward(prefix, layer)
    rows += [("norm.weight", [config.H]), ("lm_head.weight", [config.V, config.H])]
    m = config.mtp
    rows += [("mtp.enorm.weight", [m.h]), ("mtp.hnorm.weight", [m.h]), ("mtp.eh_proj.weight", [m.h, 2 * m.h])]
    rows += _common("mtp", m.h, False) + _attention("mtp", m) + _feed_forward("mtp", m)
    rows += [("mtp.shared_head.norm.weight", [m.h])]
    return rows


def checkpoint_name(config, logical):
    """The Flash disk name: routed experts by allocated row, MTP at layer N."""
    if ".mlp.experts." in logical:
        prefix, rest = logical.split(".mlp.experts.", 1)
        slot, suffix = rest.split(".", 1)
        layer = config.mtp if prefix == "mtp" else config.layers[int(prefix.split(".")[1])]
        row = [s for s, _ in layer.ff["slots"]].index(int(slot))
        logical = f"{prefix}.mlp.experts.{row}.{suffix}"
    if logical == "lm_head.weight":
        return logical
    if logical.startswith("mtp."):
        return f"model.language_model.layers.{config.N}.{logical[4:]}"
    return f"model.language_model.{logical}"


# Safetensors I/O without extra dependencies beyond torch.
def read_safetensors(paths):
    """{name: float32 tensor} from one or more files (F32 only)."""
    import torch

    out = {}
    for path in paths:
        with open(path, "rb") as f:
            (header_len,) = struct.unpack("<Q", f.read(8))
            header = json.loads(f.read(header_len))
            base = 8 + header_len
            raw = f.read()
        for name, info in header.items():
            if name == "__metadata__":
                continue
            if info["dtype"] != "F32":
                raise ValueError(f"{name}: dtype {info['dtype']}")
            lo, hi = info["data_offsets"]
            t = torch.frombuffer(bytearray(raw[lo:hi]), dtype=torch.float32) if hi > lo else torch.zeros(0)
            out[name] = t.reshape(info["shape"]).clone()
    return out


def write_safetensors(path, tensors):
    """Write {name: tensor} as F32 safetensors with names in sorted order."""
    import torch

    names = sorted(tensors)
    header, offset, blobs = {}, 0, []
    for name in names:
        t = tensors[name].detach().to("cpu", torch.float32).contiguous()
        raw = t.numpy().tobytes()
        header[name] = {"dtype": "F32", "shape": list(t.shape), "data_offsets": [offset, offset + len(raw)]}
        offset += len(raw)
        blobs.append(raw)
    text = json.dumps(header, separators=(",", ":")).encode()
    text += b" " * (-len(text) % 8)
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(text)))
        f.write(text)
        for raw in blobs:
            f.write(raw)


def checkpoint_files(directory):
    index = os.path.join(directory, "model.safetensors.index.json")
    if os.path.exists(index):
        files = sorted(set(json.load(open(index))["weight_map"].values()))
        return [os.path.join(directory, f) for f in files]
    files = sorted(f for f in os.listdir(directory) if f.endswith(".safetensors"))
    return [os.path.join(directory, f) for f in files]


def infer_config(tensors, profile, layer_maps=None):
    """Rebuild the block-local Config from checkpoint shapes.

    Shapes give every width and size. Bypass flags and slot IDs and enabled
    masks are not in tensor shapes: they come from `layer_maps` (the export
    index), otherwise all allocated rows are slots 0..E-1, enabled, not bypassed.
    """
    config = Config(profile)
    H = tensors["model.language_model.embed_tokens.weight"].shape[1]
    config.H = H
    n = 0
    while f"model.language_model.layers.{n}.input_layernorm.weight" in tensors:
        n += 1
    n -= 1  # the last numbered block is MTP
    if n < config.initial_n:
        raise ValueError("checkpoint has fewer main layers than the profile")

    def block(number, mtp):
        p = f"model.language_model.layers.{number}"
        h = tensors[f"{p}.input_layernorm.weight"].shape[0]
        if f"{p}.self_attn.q_proj.weight" in tensors:
            kind = "linear"
            c = tensors[f"{p}.self_attn.o_norm.weight"].shape[0]
            b = tensors[f"{p}.self_attn.A_log"].shape[0]
            shape = {"b": b, "c": c}
        else:
            kind = "sparse"
            q = tensors[f"{p}.self_attn.q_a_layernorm.weight"].shape[0]
            k = tensors[f"{p}.self_attn.kv_a_layernorm.weight"].shape[0]
            i = tensors[f"{p}.self_attn.indexer.k_norm.weight"].shape[0]
            j = tensors[f"{p}.self_attn.indexer.weights_proj.weight"].shape[0]
            ow = tensors[f"{p}.self_attn.o_proj.weight"].shape[1]
            qb = tensors[f"{p}.self_attn.q_b_proj.weight"].shape[0]
            kvb = tensors[f"{p}.self_attn.kv_b_proj.weight"].shape[0]
            # a*u = qb, a*w = ow and a*(u+w) = kvb. Shapes alone cannot separate
            # heads from channels after both grew (a=8,u=128 vs a=4,u=256): take
            # the fewest heads at or above the profile's that give legal sizes.
            a = None
            if kvb == qb + ow:
                for cand in range(config.A, qb + 1):
                    if qb % cand or ow % cand:
                        continue
                    u, w = qb // cand, ow // cand
                    if (u, w) == (config.U, config.W) or (
                            not config.tiny and u >= config.U and w >= config.W and u % 64 == 0 and w % 64 == 0):
                        a = cand
                        break
            if a is None:
                raise ValueError(f"cannot infer MLA heads in block {number}")
            shape = {"a": a, "u": qb // a, "w": ow // a, "q": q, "k": k, "j": j, "i": i}
        if f"{p}.mlp.gate.weight" in tensors:
            rows = tensors[f"{p}.mlp.gate.weight"].shape[0]
            width = tensors[f"{p}.mlp.shared_experts.gate_proj.weight"].shape[0]
            ff = {"type": "moe", "width": width, "slots": [[e, True] for e in range(rows)]}
        else:
            ff = {"type": "dense", "width": tensors[f"{p}.mlp.gate_proj.weight"].shape[0]}
        return Layer(kind, h, shape, ff)

    config.layers = [block(l, False) for l in range(n)]
    config.mtp = block(n, True)
    if layer_maps:
        for number, entry in enumerate(layer_maps):
            layer = config.mtp if number == n else config.layers[number]
            layer.bypass = bool(entry.get("bypass", False))
            if layer.ff["type"] == "moe" and entry.get("rows") is not None:
                layer.ff["slots"] = [[r["slot"], bool(r["enabled"])] for r in entry["rows"]]
    return config


RELEASE_BYTES = 82


def read_layer_maps(directory):
    """Bypass flags and allocated slot IDs with enabled masks from export-index.nbe.

    ExportIndex = format:u16, release (82 bytes), codec:u8, codec_version:string,
    settings:bytes, slice, mapping:list<LayerMap{layer:u32, bypass:bool,
    rows:list<Row{slot:u32, enabled:bool}>}>, files (crates/nacre-export index.rs).
    """
    path = os.path.join(directory, "export-index.nbe")
    if not os.path.exists(path):
        return None
    raw = open(path, "rb").read()
    at = 2 + RELEASE_BYTES + 1

    def count():
        nonlocal at
        n, shift = 0, 0
        while True:
            b = raw[at]
            at += 1
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return n

    skip = count()
    at += skip  # codec_version
    skip = count()
    at += skip  # settings
    tag = raw[at]
    at += 1
    if tag == 1:
        at += 8
    elif tag == 2:
        at += 4
    elif tag == 3:
        skip = count()
        at += skip
    elif tag != 0:
        raise ValueError("export slice tag")
    maps = []
    for _ in range(count()):
        layer, bypass = struct.unpack_from("<IB", raw, at)
        at += 5
        rows = []
        for _ in range(count()):
            slot, enabled = struct.unpack_from("<IB", raw, at)
            at += 5
            rows.append({"slot": slot, "enabled": bool(enabled)})
        maps.append({"layer": layer, "bypass": bool(bypass), "rows": rows or None})
    return maps


class Model:
    """Logical tensors (by 01 logical name) and the config."""

    def __init__(self, config, tensors):
        self.config = config
        self.tensors = tensors  # logical name -> float32 tensor

    @classmethod
    def zero(cls, config):
        import torch

        return cls(config, {name: torch.zeros(shape) for name, shape in tensor_table(config)})

    @classmethod
    def from_checkpoint(cls, config, disk):
        tensors = {}
        for name, shape in tensor_table(config):
            t = disk[checkpoint_name(config, name)]
            if list(t.shape) != list(shape):
                raise ValueError(f"{name}: shape {list(t.shape)} != {shape}")
            tensors[name] = t
        return cls(config, tensors)

    @classmethod
    def load_dir(cls, directory, profile, layer_maps=None):
        if layer_maps is None:
            layer_maps = read_layer_maps(directory)
        disk = read_safetensors(checkpoint_files(directory))
        config = infer_config(disk, profile, layer_maps)
        return cls.from_checkpoint(config, disk)

    def save(self, path):
        write_safetensors(path, {checkpoint_name(self.config, n): t for n, t in self.tensors.items()})

    def table(self):
        return tensor_table(self.config)

    def ordinal(self, name):
        for index, (n, _) in enumerate(self.table()):
            if n == name:
                return index
        raise KeyError(name)
