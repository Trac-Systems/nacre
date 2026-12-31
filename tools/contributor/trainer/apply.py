"""Apply an EditPayload's operations to an in-memory model (spec 01 growth maps,
spec 04 ordinary results). Used to predict the child model locally; the node's
`work check-local` remains the exact check.

Supported structure: Allocate, Widen, AddLayer, Enable, ClearBypass, Release and
Grow on all eleven axes (spec 01 Grow coordinate map; checked against
crates/nacre-model `Weights::grow` in tests/test_grow.py).
"""
import numpy as np
import torch

import layout


def _zeros_like_shape(shape):
    return torch.zeros(shape, dtype=torch.float32)


def widen(model, layer, to):
    block = model.config.block(layer)
    ff = block.ff
    old = ff["width"]
    if to <= old or (to - old) % 16:
        raise ValueError("Widen needs a larger width in steps of 16")
    prefix = "mtp" if layer == "mtp" else f"layers.{layer}"
    if ff["type"] == "dense":
        nets = [f"{prefix}.mlp"]
    else:
        nets = [f"{prefix}.mlp.shared_experts"] + [f"{prefix}.mlp.experts.{s}" for s, _ in ff["slots"]]
    for net in nets:
        for name in ("gate_proj.weight", "up_proj.weight"):
            t = model.tensors[f"{net}.{name}"]
            model.tensors[f"{net}.{name}"] = torch.cat([t, t.new_zeros(to - old, t.shape[1])], 0)
        t = model.tensors[f"{net}.down_proj.weight"]
        model.tensors[f"{net}.down_proj.weight"] = torch.cat([t, t.new_zeros(t.shape[0], to - old)], 1)
    ff["width"] = to


def allocate(model, layer, slot):
    block = model.config.block(layer)
    ff = block.ff
    if ff["type"] != "moe":
        raise ValueError("Allocate needs an MoE block")
    ids = [s for s, _ in ff["slots"]]
    if slot in ids:
        raise ValueError("slot already allocated")
    row = int(np.searchsorted(ids, slot))
    prefix = "mtp" if layer == "mtp" else f"layers.{layer}"
    gate = model.tensors[f"{prefix}.mlp.gate.weight"]
    model.tensors[f"{prefix}.mlp.gate.weight"] = torch.cat([gate[:row], gate.new_zeros(1, gate.shape[1]), gate[row:]])
    bias = model.tensors[f"{prefix}.mlp.gate.e_score_correction_bias"]
    model.tensors[f"{prefix}.mlp.gate.e_score_correction_bias"] = torch.cat([bias[:row], bias.new_zeros(1), bias[row:]])
    h, width = block.h, ff["width"]
    for name, shape in (("gate_proj", [width, h]), ("up_proj", [width, h]), ("down_proj", [h, width])):
        model.tensors[f"{prefix}.mlp.experts.{slot}.{name}.weight"] = _zeros_like_shape(shape)
    ff["slots"].insert(row, [slot, False])


def release(model, layer, slot):
    block = model.config.block(layer)
    ids = [s for s, _ in block.ff["slots"]]
    row = ids.index(slot)
    prefix = "mtp" if layer == "mtp" else f"layers.{layer}"
    for name in ("gate.weight", "gate.e_score_correction_bias"):
        t = model.tensors[f"{prefix}.mlp.{name}"]
        model.tensors[f"{prefix}.mlp.{name}"] = torch.cat([t[:row], t[row + 1:]])
    for name in ("gate_proj", "up_proj", "down_proj"):
        del model.tensors[f"{prefix}.mlp.experts.{slot}.{name}.weight"]
    del block.ff["slots"][row]


def enable(model, layer, slot):
    for entry in model.config.block(layer).ff["slots"]:
        if entry[0] == slot:
            if entry[1]:
                raise ValueError("slot already enabled")
            entry[1] = True
            return
    raise ValueError("unallocated slot")


def add_layer(model):
    config = model.config
    n = config.N
    layer = config.initial_layer(n)
    layer.h = config.H
    layer.bypass = True
    config.layers.append(layer)
    for name, shape in layout.tensor_table(config):
        if name.startswith(f"layers.{n}."):
            model.tensors[name] = _zeros_like_shape(shape)


def clear_bypass(model, index):
    layer = model.config.layers[index]
    if not layer.bypass:
        raise ValueError("layer is not bypassed")
    layer.bypass = False


AXES = {0: "H", 1: "h", 2: "b", 3: "c", 4: "a", 5: "u", 6: "w", 7: "q", 8: "k", 9: "j", 10: "i"}
STRIDES = {0: 256, 1: 256, 2: 1, 3: 64, 4: 1, 5: 64, 6: 64, 7: 64, 8: 64, 9: 1, 10: 64}


def pad_segments(t, axis, segments, old, new):
    """Grow axis `axis` viewed as [segments, old] to [segments, new], appending zeros in each segment."""
    shape = list(t.shape)
    if shape[axis] != segments * old:
        raise ValueError("packed axis extent")
    view = t.reshape(shape[:axis] + [segments, old] + shape[axis + 1:])
    zeros = t.new_zeros(shape[:axis] + [segments, new - old] + shape[axis + 1:])
    return torch.cat([view, zeros], axis + 1).reshape(shape[:axis] + [segments * new] + shape[axis + 1:])


def pad_kv(t, a, u, w, u2, w2):
    """kv_b rows by head, then key or value, then channel: grow U and/or W inside every head."""
    k = t.shape[1]
    view = t.reshape(a, u + w, k)
    key, value = view[:, :u], view[:, u:]
    key = torch.cat([key, t.new_zeros(a, u2 - u, k)], 1)
    value = torch.cat([value, t.new_zeros(a, w2 - w, k)], 1)
    return torch.cat([key, value], 1).reshape(a * (u2 + w2), k)


def grow_rules(prefix, layer, axis, old, new, mtp=False):
    """[(tensor suffix, tensor axis, segments)] for one block-local axis growth."""
    s = layer.shape
    att = "self_attn."
    if axis == 1:  # h: local norms, mHC fn as [24,4,h], H-facing inputs and outputs
        rules = [("input_layernorm.weight", 0, 1), ("post_attention_layernorm.weight", 0, 1)]
        if mtp:
            rules += [("enorm.weight", 0, 1), ("hnorm.weight", 0, 1), ("eh_proj.weight", 0, 1),
                      ("eh_proj.weight", 1, 2), ("shared_head.norm.weight", 0, 1)]
        else:
            rules += [("hc_attn_fn", 1, 4), ("hc_ffn_fn", 1, 4)]
        if layer.kind == "linear":
            rules += [(att + n, 1, 1) for n in ("q_proj.weight", "k_proj.weight", "v_proj.weight", "f_a_proj.weight",
                                                "b_proj.weight", "g_a_proj.weight")]
            rules += [(att + "o_proj.weight", 0, 1)]
        else:
            rules += [(att + n, 1, 1) for n in ("q_a_proj.weight", "kv_a_proj_with_mqa.weight", "indexer.wk.weight",
                                                "indexer.weights_proj.weight", "indexer.index_kpool_compress_gate")]
            rules += [(att + "o_proj.weight", 0, 1)]
        ff = layer.ff
        nets = ["mlp"] if ff["type"] == "dense" else (
            ["mlp.shared_experts"] + [f"mlp.experts.{slot}" for slot, _ in ff["slots"]])
        if ff["type"] == "moe":
            rules += [("mlp.gate.weight", 1, 1)]
        for net in nets:
            rules += [(f"{net}.gate_proj.weight", 1, 1), (f"{net}.up_proj.weight", 1, 1), (f"{net}.down_proj.weight", 0, 1)]
        return rules
    if axis == 2:  # B: heads are the major index of every R
        rules = [(att + f"{n}_proj.weight", 0, 1) for n in "qkv"] + [(att + f"{n}_conv1d.weight", 0, 1) for n in "qkv"]
        return rules + [(att + "dt_bias", 0, 1), (att + "f_b_proj.weight", 0, 1), (att + "g_b_proj.weight", 0, 1),
                        (att + "o_proj.weight", 1, 1), (att + "A_log", 0, 1), (att + "b_proj.weight", 0, 1)]
    if axis == 3:  # C: every R as [B,C], both f/g ranks and the shared o_norm gain
        b = s["b"]
        rules = [(att + f"{n}_proj.weight", 0, b) for n in "qkv"] + [(att + f"{n}_conv1d.weight", 0, b) for n in "qkv"]
        return rules + [(att + "dt_bias", 0, b), (att + "f_b_proj.weight", 0, b), (att + "f_b_proj.weight", 1, 1),
                        (att + "g_b_proj.weight", 0, b), (att + "g_b_proj.weight", 1, 1), (att + "o_proj.weight", 1, b),
                        (att + "f_a_proj.weight", 0, 1), (att + "g_a_proj.weight", 0, 1), (att + "o_norm.weight", 0, 1)]
    if axis == 4:  # A: whole heads appended
        return [(att + "q_b_proj.weight", 0, 1), ("kv_b", None, None), (att + "o_proj.weight", 1, 1)]
    if axis == 5:
        return [(att + "q_b_proj.weight", 0, s["a"]), ("kv_b", None, None)]
    if axis == 6:
        return [("kv_b", None, None), (att + "o_proj.weight", 1, s["a"])]
    if axis == 7:
        return [(att + "q_a_proj.weight", 0, 1), (att + "q_a_layernorm.weight", 0, 1), (att + "q_b_proj.weight", 1, 1),
                (att + "indexer.wq_b.weight", 1, 1)]
    if axis == 8:
        return [(att + "kv_a_proj_with_mqa.weight", 0, 1), (att + "kv_a_layernorm.weight", 0, 1),
                (att + "kv_b_proj.weight", 1, 1)]
    if axis == 9:
        return [(att + "indexer.wq_b.weight", 0, 1), (att + "indexer.weights_proj.weight", 0, 1)]
    if axis == 10:
        return [(att + "indexer.wq_b.weight", 0, s["j"]), (att + "indexer.wk.weight", 0, 1),
                (att + "indexer.k_norm.weight", 0, 1), (att + "indexer.k_norm.bias", 0, 1),
                (att + "indexer.index_kpool_compress_ape", 1, 1), (att + "indexer.index_kpool_compress_gate", 0, 1)]
    raise ValueError(f"growth axis {axis}")


def grow(model, axis, layer, to):
    """Grow one spec 01 axis to an absolute size, copying old words to their mapped coordinates."""
    config = model.config
    if axis not in AXES:
        raise ValueError("growth axis code")
    if config.tiny:
        raise ValueError("the tiny profile has fixed widths")
    if axis == 0:
        if layer is not None or to <= config.H or to % STRIDES[0]:
            raise ValueError("Grow H needs a larger multiple of 256 and no layer")
        for name in ("embed_tokens.weight", "lm_head.weight"):
            model.tensors[name] = pad_segments(model.tensors[name], 1, 1, config.H, to)
        model.tensors["norm.weight"] = pad_segments(model.tensors["norm.weight"], 0, 1, config.H, to)
        config.H = to
        return
    if layer is None:
        raise ValueError("block-local growth needs a layer")
    block = config.block(layer)
    prefix = "mtp" if layer == "mtp" else f"layers.{layer}"
    key = AXES[axis]
    if axis in (2, 3) and block.kind != "linear" or axis >= 4 and block.kind != "sparse":
        raise ValueError("growth axis does not apply to this block")
    old = block.h if axis == 1 else block.shape[key]
    if to <= old or to % STRIDES[axis] or (axis == 1 and to > config.H):
        raise ValueError(f"Grow {key} to {to}: stride {STRIDES[axis]}, above {old}"
                         + (f", at most H={config.H}" if axis == 1 else ""))
    for suffix, dim, segments in grow_rules(prefix, block, axis, old, to, mtp=layer == "mtp"):
        if suffix == "kv_b":
            s = block.shape
            name = f"{prefix}.self_attn.kv_b_proj.weight"
            t = model.tensors[name]
            if axis == 4:
                model.tensors[name] = pad_segments(t, 0, 1, s["a"] * (s["u"] + s["w"]), to * (s["u"] + s["w"]))
            elif axis == 5:
                model.tensors[name] = pad_kv(t, s["a"], s["u"], s["w"], to, s["w"])
            else:
                model.tensors[name] = pad_kv(t, s["a"], s["u"], s["w"], s["u"], to)
            continue
        name = f"{prefix}.{suffix}"
        t = model.tensors[name]
        if axis in (2, 4, 9):  # whole heads: the axis is head-major with an inner width
            inner = t.shape[dim] // old
            model.tensors[name] = pad_segments(t, dim, 1, old * inner, to * inner)
        else:  # every segment of this axis has the old extent
            model.tensors[name] = pad_segments(t, dim, segments, old, to)
    if axis == 1:
        block.h = to
    else:
        block.shape[key] = to


def region_slices(region):
    return tuple(slice(lo, hi) for lo, hi in region.axes)


def resolve(model, region, *, table=None):
    """Logical tensor name for a Region in the current layout, checking slot and rank."""
    if table is None:
        table = layout.tensor_table(model.config)
    name, shape = table[region.tensor_id]
    if len(region.axes) != len(shape) or any(hi > d for (_, hi), d in zip(region.axes, shape)):
        raise ValueError(f"region shape for {name}")
    if ".mlp.experts." in name:
        if region.slot != int(name.split(".mlp.experts.")[1].split(".")[0]):
            raise ValueError("expert slot")
    elif name.endswith(".mlp.gate.weight") or name.endswith(".mlp.gate.e_score_correction_bias"):
        prefix = name.split(".mlp.")[0]
        block = model.config.mtp if prefix == "mtp" else model.config.layers[int(prefix.split(".")[1])]
        row = [s for s, _ in block.ff["slots"]].index(region.slot)
        if region.axes[0] != (row, row + 1):
            raise ValueError("router row")
    elif region.slot is not None:
        raise ValueError("unexpected region slot")
    return name


REPLAY_CELLS = 65536


def apply_low_rank(base, left, right, scale, check):
    """Spec 04 binary64 products and sums in increasing k, then one RN32."""
    rows, cols = base.shape
    rank = left.size // rows
    left = np.asarray(left, dtype=np.float32).reshape(rows, rank)
    right = np.asarray(right, dtype=np.float32).reshape(rank, cols)
    step = max(1, REPLAY_CELLS // cols)
    scale = np.float64(np.float32(scale))
    for i in range(0, rows, step):
        for j in range(0, cols, REPLAY_CELLS):
            check()
            view = base[i:i + step, j:j + REPLAY_CELLS]
            a = left[i:i + step].astype(np.float64)
            b = right[:, j:j + REPLAY_CELLS].astype(np.float64)
            total = np.zeros(view.shape, dtype=np.float64)
            for k in range(rank):
                total += a[:, k:k + 1] * b[k:k + 1, :]
            view[:] = view.astype(np.float64) + scale * total


def low_rank_result(base, left, right, scale):
    result = base.copy()
    apply_low_rank(result, left, right, scale, lambda: None)
    return result


STRUCTURE = {
    "widen": lambda m, op: widen(m, op["layer"], op["to"]),
    "allocate": lambda m, op: allocate(m, op["layer"], op["slot"]),
    "release": lambda m, op: release(m, op["layer"], op["slot"]),
    "enable": lambda m, op: enable(m, op["layer"], op["slot"]),
    "add_layer": lambda m, op: add_layer(m),
    "clear_bypass": lambda m, op: clear_bypass(m, op["index"]),
}


def apply(model, ops, *, check=lambda: None):
    """Apply operations in order; returns the child. Tensors are copied only when written."""
    child = layout.Model(model.config.clone(), dict(model.tensors))
    written = set()
    table = None

    def writable(name):
        if name not in written and child.tensors[name] is model.tensors.get(name):
            child.tensors[name] = child.tensors[name].clone()
        written.add(name)
        return name

    for op in ops:
        check()
        kind = op["op"]
        if kind in STRUCTURE:
            STRUCTURE[kind](child, op)
            table = None
            continue
        if kind == "grow":
            grow(child, op["axis"], op.get("layer"), op["to"])
            table = None
            continue
        if table is None:
            table = child.table()
        if kind == "copy":
            src = child.tensors[resolve(child, op["src"], table=table)][region_slices(op["src"])].clone()
            dst = writable(resolve(child, op["dst"], table=table))
            child.tensors[dst][region_slices(op["dst"])] = src
            continue
        name = writable(resolve(child, op["region"], table=table))
        view = child.tensors[name][region_slices(op["region"])]
        if kind == "replace":
            values = np.asarray(op["values"], dtype=np.float32).reshape(view.shape)
            np.copyto(view.numpy(), values)
        elif kind == "zero":
            child.tensors[name][region_slices(op["region"])] = 0.0
        elif kind == "low_rank_add":
            apply_low_rank(view.numpy(), np.asarray(op["left"]), np.asarray(op["right"]), op["scale"], check)
        else:
            raise ValueError(f"unknown op {kind}")
    return child
