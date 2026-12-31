"""Bounded CPU adapter for the spec 03 integer forward and target losses."""
from functools import lru_cache
from pathlib import Path
import sys

import numpy as np

# Reuse the repository's integer kernels, including the fixed Exp/Log tables.
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "reference" / "py"))
from nacre_ref.forward import gate, heads, masses, mix as coefficients, silu
from nacre_ref.scorer import (A, M, P, INV2, ScoreArithmetic, ceilroot, exp,
                             kda_step, log, pool_selection, project, rms2, rn, route,
                             sat, scaled_dot, sigmoid, swiglu, zero_mix)

from layout import VOCABULARY

ACTIVATION = 256 * A
DOT_DIVISOR = 127**2 * M
PACK_ROWS = 256


def rounded(numerator, divisor):
    """Vector int64 nearest/even. Callers keep products and remainders in range."""
    magnitude = np.abs(numerator)
    q, r = np.divmod(magnitude, divisor)
    # Compare against d-r to avoid doubling a large remainder.
    q += (r > divisor - r) | ((r == divisor - r) & ((q & 1) != 0))
    return np.where(numerator < 0, -q, q)


def raw_weights(array):
    """F32 to signed Q24, following weights.rs including subnormals."""
    bits = np.asarray(array, dtype=np.float32).view(np.uint32)
    exponent = ((bits >> 23) & 255).astype(np.int64)
    mantissa = ((bits & 0x7fffff) + np.where(exponent != 0, 1 << 23, 0)).astype(np.int64)
    divisor = np.left_shift(1, np.clip(126 - exponent, 0, 25))
    result = np.left_shift(rounded(mantissa, divisor), np.maximum(exponent - 126, 0))
    return np.where(bits >> 31, -result, result)


def pack(rows, group):
    blocks = rows.reshape(len(rows), -1, group)
    scales = np.abs(blocks).max(axis=2)
    codes = rounded(127 * blocks, np.maximum(scales, 1)[..., None])
    return scales.astype(np.int32), codes.astype(np.int8)


def group_width(name, columns):
    return min(columns, 16 if name.endswith("down_proj.weight") else 64)


def dot_rows(matrix, act_scales, act_codes):
    scales, codes = matrix
    # Group dots fit i32. Use i64 for the combined numerator only when the
    # magnitude bound fits. Wider sums use the reference's Python integers.
    dots = np.einsum("rgc,gc->rg", codes, act_codes, dtype=np.int32, optimize=False)
    bound = sum(int(a) * int(w) * int(d) for a, w, d in zip(
        act_scales, scales.max(axis=0), np.abs(dots).max(axis=0), strict=True))
    if bound > (1 << 63) - 1:
        a = act_scales.tolist()
        return np.fromiter((project(zip(d, a, w, strict=True))
                            for d, w in zip(dots.tolist(), scales.tolist(), strict=True)),
                           dtype=np.int32, count=len(dots))
    summed = (dots.astype(np.int64) * act_scales * scales).sum(axis=1)
    return rounded(summed, DOT_DIVISOR).clip(-ACTIVATION, ACTIVATION).astype(np.int32)


@lru_cache(maxsize=8192)
def shifted_mass(diff):
    return exp(16384 * diff)


class Distribution:
    """Full-vocabulary reduction, including all inactive rows."""
    def __init__(self, logits):
        if logits.shape != (VOCABULARY,):
            raise ScoreArithmetic("vocabulary logits")
        values, counts = np.unique(logits, return_counts=True)
        self.maximum = int(values[-1])
        self.spread = self.maximum - int(values[0])
        if int(values[0]) < -ACTIVATION or self.maximum > ACTIVATION:
            raise ScoreArithmetic("activation domain")
        total = sum(int(n) * shifted_mass(int(value) - self.maximum)
                    for value, n in zip(values, counts, strict=True))
        self.offset = rn(log(total), 256)
        self.logits = logits

    def loss(self, target):
        return 65536 * (self.maximum - int(self.logits[target])) + self.offset


UNIFORM_LOSS = rn(log(VOCABULARY * P), 256)


class Weights:
    """Lazily pack reachable matrices. Share packed tensors across trials by identity."""

    def __init__(self, model, active, check, previous=None):
        self.model = model
        self.active = active
        self.check = check
        self.packed = {}
        self.direct_values = {}
        if previous is not None:
            for current, older in ((self.packed, previous.packed), (self.direct_values, previous.direct_values)):
                current.update((n, value) for n, value in older.items()
                               if model.tensors[n] is previous.model.tensors[n])

    def matrix(self, name):
        if name not in self.packed:
            array = self.model.tensors[name].numpy()
            rows = array.reshape(array.shape[0], -1)
            width = group_width(name, rows.shape[1])
            shape = (len(rows), rows.shape[1] // width)
            scales = np.empty(shape, dtype=np.int32)
            codes = np.empty((*shape, width), dtype=np.int8)
            for start in range(0, len(rows), PACK_ROWS):
                self.check()
                slab = slice(start, start + PACK_ROWS)
                scales[slab], codes[slab] = pack(raw_weights(rows[slab]), width)
            nonzero = np.flatnonzero(np.any(scales != 0, axis=1))
            self.packed[name] = (scales, codes, nonzero)
        return self.packed[name]

    def direct(self, name, row=None):
        array = self.model.tensors[name].numpy()
        if row is not None and name == "embed_tokens.weight":
            if name not in self.active:
                return [0] * array.shape[1]
            # Read a single row; no vocabulary-sized embedding cache.
            weights = raw_weights(array[row:row + 1])
            scales, codes = pack(weights, group_width(name, weights.shape[1]))
            return rounded(codes.astype(np.int64) * scales[..., None], 127 * 256).ravel().tolist()
        if name not in self.direct_values:
            self.direct_values[name] = rounded(raw_weights(array), 256).astype(np.int32) if name in self.active else (
                np.zeros(array.shape, dtype=np.int32))
        values = self.direct_values[name]
        return (values if row is None else values[row]).tolist()

    def projection(self, name, xs):
        rows = self.model.tensors[name].shape[0]
        result = np.zeros(rows, dtype=np.int32)
        if name not in self.active or not any(xs):
            return result
        scales, codes, nonzero = self.matrix(name)
        act_scales, act_codes = pack(np.asarray([xs], dtype=np.int64), codes.shape[-1])
        for start in range(0, len(nonzero), PACK_ROWS):
            self.check()
            idx = nonzero[start:start + PACK_ROWS]
            result[idx] = dot_rows((scales[idx], codes[idx]), act_scales[0], act_codes[0])
        return result

    def project(self, name, xs):
        return self.projection(name, xs).tolist()

    def convolution(self, name, history):
        rows = len(history[0])
        if name not in self.active:
            return [0] * rows
        scales, codes, _ = self.matrix(name)
        act_scales, act_codes = pack(np.asarray(history, dtype=np.int64).T, 4)
        # One four-cell group per row. Widen explicitly if the numerator can
        # exceed i64 (the maximum legal activation/weight can do so).
        dots = (codes.astype(np.int32) * act_codes).sum(axis=2).ravel().tolist()
        return [silu(project([(d, a, w)])) for d, a, w in
                zip(dots, act_scales.ravel().tolist(), scales.ravel().tolist(), strict=True)]


def block_input(channels, pre, gains, width):
    """Mix every residual channel and normalize over all of them.

    The block's gain vector selects the output width; channels past it
    still count in the RMS divisor (spec 03 rms with zero gains)."""
    mixed = [sat(rn(sum(a * b for a, b in zip(pre, row, strict=True)), P)) for row in channels]
    return rms2(mixed, gains, width)


class Scorer:
    """One immutable endpoint; callers reset caches at record and window boundaries."""

    def __init__(self, model, active, check=lambda: None, previous=None):
        self.config = model.config
        self.check = check
        self.weights = Weights(model, active, check, previous.weights if previous else None)
        self.last_hidden = self.last_logits = None

    def hidden(self, token, caches):
        self.check()
        p, w = self.config, self.weights
        streams = [w.direct("embed_tokens.weight", token)] * 4
        for layer, block in enumerate(p.layers):
            if block.bypass:
                continue
            prefix = f"layers.{layer}."
            for site, norm in (("attn", "input"), ("ffn", "post_attention")):
                hc = prefix + "hc_" + site + "_"
                if hc + "base" in w.active or {hc + "fn", hc + "scale"} <= w.active:
                    normalized = rms2(sum(streams, []), [A] * (4 * p.H), 4 * p.initial_h)
                    local = [x for i in range(4) for x in normalized[i * p.H:i * p.H + block.h]]
                    projected = w.project(hc + "fn", local)
                    scale, base = w.direct(hc + "scale"), w.direct(hc + "base")
                    pre, post, cols = coefficients([sat(rn(v * scale[min(i // 4, 2)], A) + base[i])
                                                    for i, v in enumerate(projected)])
                else:
                    a, b, c = zero_mix()
                    pre, post, cols = [a] * 4, [b] * 4, [[c] * 4] * 4
                channels = list(zip(*streams, strict=True))
                x = block_input(channels, pre, w.direct(prefix + norm + "_layernorm.weight"), p.initial_h)
                if site == "ffn":
                    y = self.mlp(prefix + "mlp.", x, block)
                else:
                    y = self.attention(prefix + "self_attn.", x, block, caches.setdefault(layer, {}))
                y += [0] * (p.H - block.h)
                streams = [[sat(rn(b * value + sum(c * v for c, v in zip(col, row, strict=True)), P))
                            for value, row in zip(y, channels, strict=True)] for b, col in zip(post, cols, strict=True)]
        return rms2([rn(sum(col), 4) for col in zip(*streams, strict=True)], w.direct("norm.weight"), p.initial_h)

    def logits(self, hidden):
        if hidden != self.last_hidden:
            self.last_hidden = hidden
            self.last_logits = self.weights.projection("lm_head.weight", hidden)
        return self.last_logits

    def network(self, name, x):
        w = self.weights
        g, u, d = (name + field + "_proj.weight" for field in ("gate", "up", "down"))
        if not {g, u, d} <= w.active or not any(x):
            return [0] * len(x)
        return w.project(d, swiglu(w.project(g, x), w.project(u, x)))

    def mlp(self, name, x, block):
        w = self.weights
        if block.ff["type"] == "dense":
            return self.network(name, x)
        shared = self.network(name + "shared_experts.", x)
        logits = w.project(name + "gate.weight", x)
        corrections = w.direct(name + "gate.e_score_correction_bias")
        slots = block.ff["slots"]
        scores = {slot: sigmoid(16384 * v) for (slot, on), v in zip(slots, logits, strict=True) if on}
        biases = {slot: b for (slot, on), b in zip(slots, corrections, strict=True) if on}
        acc = [0] * block.h
        for slot, coeff in sorted(route(scores, biases)):
            y = self.network(f"{name}experts.{slot}.", x)
            acc = [a + coeff * b for a, b in zip(acc, y, strict=True)]
        return [sat(rn(a, P) + b) for a, b in zip(acc, shared, strict=True)]

    def attention(self, name, x, block, cache):
        w = self.weights
        if block.kind == "sparse":
            required = ("kv_a_proj_with_mqa.weight", "kv_a_layernorm.weight", "kv_b_proj.weight")
            run = self.sparse
        else:
            required = ("q_proj.weight", "q_conv1d.weight", "k_proj.weight", "k_conv1d.weight",
                        "v_proj.weight", "v_conv1d.weight", "o_norm.weight")
            run = self.linear
        if name + "o_proj.weight" not in w.active or any(name + n not in w.active for n in required):
            return [0] * block.h
        return run(name, x, block.shape, cache)

    def linear(self, name, x, shape, cache):
        p, w = self.config, self.weights
        b, c = shape["b"], shape["c"]

        def proj(key, row=x):
            return w.project(name + key + "_proj.weight", row)

        def convolve(key):
            history = cache.setdefault(key, [[0] * (b * c)] * 3)
            history.append(proj(key))
            out = heads(w.convolution(name + key + "_conv1d.weight", history), c)
            history.pop(0)
            return out

        q, k, v = map(convolve, "qkv")
        rates, bias = w.direct(name + "A_log"), w.direct(name + "dt_bias")
        f, gates, betas = proj("f_b", proj("f_a")), proj("g_b", proj("g_a")), proj("b")
        norm = w.direct(name + "o_norm.weight")
        out = []
        for i in range(b):
            start = i * c
            rate = exp(16384 * rates[i])
            decay = [-5 * sigmoid(rn(rate * sat(f[j] + bias[j]), A)) for j in range(start, start + c)]
            state = cache.get(i)
            if state is None and (not any(k[i]) or not any(v[i])):
                out.extend([0] * c)
                continue
            if state is None:
                state = [[0] * c] * c
            _, _, cache[i], y = kda_step(state, k[i], q[i], v[i], decay,
                                         sigmoid(16384 * betas[i]), scale_index=p.C)
            out.extend(gate(value, sigmoid(16384 * gates[start + j]))
                       for j, value in enumerate(rms2(y, norm, p.C)))
        return proj("o", out)

    def sparse(self, name, x, shape, cache):
        p, w = self.config, self.weights
        u, value_width, index = shape["u"], shape["w"], shape["i"]
        a = rms2(w.project(name + "q_a_proj.weight", x), w.direct(name + "q_a_layernorm.weight"), p.Q)
        z = rms2(w.project(name + "kv_a_proj_with_mqa.weight", x), w.direct(name + "kv_a_layernorm.weight"), p.K)
        ix = name + "indexer."
        kv = cache.setdefault("kv", [])
        kv.append(heads(w.project(name + "kv_b_proj.weight", z), u + value_width))
        gains, biases = w.direct(ix + "k_norm.weight"), w.direct(ix + "k_norm.bias")
        key = []
        for start, row in enumerate(heads(w.project(ix + "wk.weight", x), p.I)):
            mean = rn(sum(row), p.I)
            centered = [v - mean for v in row]
            divisor = ceilroot(rn(sum(v * v for v in centered), p.I) + 4295)
            key.extend(sat(rn(v * gains[start * p.I + j], divisor) + biases[start * p.I + j])
                       for j, v in enumerate(centered))
        tail, pools = cache.setdefault("tail", []), cache.setdefault("pools", [])
        tail.append((key, w.project(ix + "index_kpool_compress_gate", x)))
        if len(tail) == 4:
            offsets = w.direct(ix + "index_kpool_compress_ape")
            pool = []
            for j in range(index):
                e, s = masses([sat(logits[j] + offsets[i][j]) for i, (_, logits) in enumerate(tail)])
                pool.append(sat(rn(sum(m * k[j] for m, (k, _) in zip(e, tail, strict=True)), s)))
            pools.append(pool)
            tail.clear()
        scores = [0] * len(pools)
        if len(pools) > 512:
            iq = heads(w.project(ix + "wq_b.weight", a), index)
            iw = [gate(v, INV2[p.J]) for v in w.project(ix + "weights_proj.weight", x)]
            scores = [sat(rn(sum(c * max(0, scaled_dot(q, k, p.I)) for c, q in zip(iw, iq, strict=True)), A))
                      for k in pools]
        _, positions = pool_selection(scores, len(tail))
        out = []
        for i, q in enumerate(heads(w.project(name + "q_b_proj.weight", a), u)):
            pairs = [kv[pos][i] for pos in positions]
            e, s = masses([scaled_dot(q, pair[:u], p.U) for pair in pairs])
            out.extend(sat(rn(sum(m * pair[j] for m, pair in zip(e, pairs, strict=True)), s))
                       for j in range(u, u + value_width))
        return w.project(name + "o_proj.weight", out)


def pairs(windows):
    for window in windows:
        for record in window:
            yield from ((int(x), int(y)) for x, y in zip(record[:-1], record[1:], strict=True))


def zero_distributions(config, head, start, width):
    """Quantize all full groups relevant to the zero-parent one-hot write."""
    # The unmodified layers have zero outputs and the equal streams preserve
    # the unit exactly. Every other coefficient in the group is stored +0/-0.
    h = rms2([A], [A], config.initial_h)[0]
    group = group_width("lm_head.weight", config.H)
    if start // group != (start + width - 1) // group:
        raise ScoreArithmetic("zero-start span crosses a vocabulary group")
    scales, codes = pack(raw_weights(head), width)
    weight_scale = scales[:, 0].astype(np.int64)
    for j in range(width):
        numerator = codes[:, 0, j].astype(np.int64) * 127 * h * weight_scale
        yield Distribution(rounded(numerator, DOT_DIVISOR).clip(-ACTIVATION, ACTIVATION).astype(np.int32))


def losses(windows, scorer=None, cold=None, check=lambda: None):
    """Yield one integer sum per window, including every record fragment."""
    last_logits = distribution = None
    for window in windows:
        check()
        if scorer is None and cold is None:
            yield UNIFORM_LOSS * sum(len(record) - 1 for record in window)
            continue
        total = 0
        for record in window:
            cache = {}
            for x, y in zip(record[:-1], record[1:], strict=True):
                if cold is not None:
                    distribution = cold[int(x)]
                else:
                    logits = scorer.logits(scorer.hidden(int(x), cache))
                    if logits is not last_logits:
                        distribution = Distribution(logits)
                        last_logits = logits
                total += distribution.loss(y)
        yield total
