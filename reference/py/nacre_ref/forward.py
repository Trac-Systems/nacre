"""03 main-path integer kernels for edited tiny layers. Each job owns its caches."""
from math import prod
from struct import iter_unpack

from .model import C
from .scorer import (A, INV, P, ceilroot, dot_terms, exp, kda_step, project, rms, rn,
                     route, sat, sigmoid, weight, zero_mix, _full_diagnostics, _saturation_module)


def gate(x, w):
    return sat(rn(x*w, P))


def silu(x):
    return gate(x, sigmoid(16384*x))


def dot(x, y):
    return sat(rn(sum(a*b for a, b in zip(x, y, strict=True))*INV[len(x)], A*P))


def masses(xs):
    peak = max(xs)
    values = [exp(16384*(x-peak)) for x in xs]
    return values, sum(values)


def heads(x, n):
    return [x[i:i+n] for i in range(0, len(x), n)]


def mix(logits):
    eps = 1074
    pre = [sigmoid(16384*x)+eps for x in logits[:4]]
    post = [2*sigmoid(16384*x) for x in logits[4:8]]
    rows = []
    for row in heads(logits[8:], 4):
        e, s = masses(row)
        rows.append([rn(P*x, s)+eps for x in e])

    def normalize(row):
        scale = sum(row)+eps
        return [rn(x*P, scale) for x in row]
    for step in range(20):
        if step:
            rows = [normalize(row) for row in rows]
        cols = [normalize(col) for col in zip(*rows)]
        rows = list(zip(*cols))
    return pre, post, cols


class Decoder:
    def __init__(self, model):
        self.p = model.profile
        self.tensors = {t.name: t for t in self.p.layout}
        self.data = {}
        for (i, j), raw in model.fields.items():
            t = self.p.layout[i]
            if not t.name.startswith("layers."):
                continue
            values = self.data.setdefault(t.name, [0]*prod(t.shape))
            values[C*j:C*(j+1)] = [weight(x) for x, in iter_unpack("<I", raw)]
        self.layers = []
        self.causal = False
        for i, cfg in enumerate(self.p.configs[:-1]):
            if cfg.bypass:
                continue
            name = f"layers.{i}."
            attn = name+"self_attn."
            sparse = i % 4 == 3
            # Without a value path a layer has no state-dependent output.
            required = (["kv_a_proj_with_mqa.weight", "kv_a_layernorm.weight", "kv_b_proj.weight"]
                        if sparse else ["v_proj.weight", "v_conv1d.weight", "o_norm.weight",
                                        "q_proj.weight", "q_conv1d.weight", "k_proj.weight", "k_conv1d.weight"])
            causal = name+"input_layernorm.weight" in self.data and all(
                attn+k in self.data for k in ["o_proj.weight", *required])
            self.layers.append((name, cfg, sparse, causal))
            self.causal |= causal

    def scalars(self, name):
        values = self.data.get(name)
        if values is None:
            return [0]*prod(self.tensors[name].shape)
        return [rn(x, 256) for x in values]

    def project(self, name, x):
        rows = self.tensors[name].shape[0]
        if name not in self.data or not any(x):
            return [0]*rows
        length = len(x)
        mat = self.data[name]
        group = 16 if name.endswith(".down_proj.weight") else 64
        return [project(dot_terms(x, mat[i:i+length], group)) for i in range(0, len(mat), length)]

    def ff(self, name, x):
        if (not _full_diagnostics()
                and not all(name+suffix+"_proj.weight" in self.data for suffix in ("gate", "up", "down"))):
            return [0]*self.p.h
        a, b = (self.project(name+k+"_proj.weight", x) for k in ("gate", "up"))
        z = [sat(rn(silu(min(g, 10*A))*max(-10*A, min(y, 10*A)), A)) for g, y in zip(a, b)]
        return self.project(name+"down_proj.weight", z)

    def mlp(self, name, x, cfg):
        if not cfg.slots:
            return self.ff(name, x)
        shared = self.ff(name+"shared_experts.", x)
        logits = self.project(name+"gate.weight", x)
        corrections = self.scalars(name+"gate.e_score_correction_bias")
        scores, biases = {}, {}
        for (slot, enabled), logit, correction in zip(cfg.slots, logits, corrections, strict=True):
            if enabled:
                scores[slot] = sigmoid(16384*logit)
                biases[slot] = correction
        acc = [0]*self.p.h
        for slot, w in route(scores, biases):
            out = self.ff(f"{name}experts.{slot}.", x)
            acc = [s+w*y for s, y in zip(acc, out)]
        return [sat(rn(x, P)+y) for x, y in zip(acc, shared)]

    def kda(self, name, x, cache):
        c, b = self.p.c, self.p.b
        def project_x(key):
            return self.project(name+key+"_proj.weight", x)

        def convolve(key):
            history = cache.setdefault(key, [[0]*(b*c)]*3)
            history.append(project_x(key))
            weights = self.data.get(name+key+"_conv1d.weight")
            result = ([0]*(b*c) if weights is None else
                      [silu(project(dot_terms(row, weights[4*i:4*i+4]))) for i, row in enumerate(zip(*history))])
            history.pop(0)
            return heads(result, c)

        q, k, v = map(convolve, "qkv")
        rates = self.scalars(name+"A_log")
        bias = self.scalars(name+"dt_bias")
        f = self.project(name+"f_b_proj.weight", project_x("f_a"))
        gates = self.project(name+"g_b_proj.weight", project_x("g_a"))
        beta = project_x("b")
        norm = self.scalars(name+"o_norm.weight")
        outputs = []
        for i in range(b):
            start = i*c
            rate = exp(16384*rates[i])
            g = [-5*sigmoid(rn(rate*sat(f[j]+bias[j]), A)) for j in range(start, start+c)]
            state = cache.get(i, [[0]*c]*c)
            _, _, cache[i], out = kda_step(state, k[i], q[i], v[i], g, sigmoid(16384*beta[i]))
            y = rms(out, norm)[1]
            outputs.extend(gate(value, sigmoid(16384*gates[start+j])) for j, value in enumerate(y))
        return self.project(name+"o_proj.weight", outputs)

    def mla(self, name, x, cache):
        p = self.p
        def latent(key, mat):
            return rms(self.project(name+mat+".weight", x), self.scalars(name+key+"_layernorm.weight"))[1]

        a = latent("q_a", "q_a_proj")
        z = latent("kv_a", "kv_a_proj_with_mqa")
        queries = heads(self.project(name+"q_b_proj.weight", a), p.u)
        kv = cache.setdefault("kv", [])
        kv.append(heads(self.project(name+"kv_b_proj.weight", z), p.u+p.w))
        ix = name+"indexer."
        raw = self.project(ix+"wk.weight", x)
        centered = [v-rn(sum(raw), p.i) for v in raw]
        d = ceilroot(rn(sum(v*v for v in centered), p.i)+4295)
        key = [sat(rn(v*w, d)+bias) for v, w, bias in zip(
            centered, self.scalars(ix+"k_norm.weight"), self.scalars(ix+"k_norm.bias"))]
        tail = cache.setdefault("tail", [])
        tail.append((key, self.project(ix+"index_kpool_compress_gate", x)))
        pools = cache.setdefault("pools", [])
        if len(tail) == 4:
            offsets = self.scalars(ix+"index_kpool_compress_ape")
            pooled = []
            for j in range(p.i):
                e, s = masses([sat(logits[j]+offsets[i*p.i+j]) for i, (_, logits) in enumerate(tail)])
                pooled.append(sat(rn(sum(m*v[j] for m, (v, _) in zip(e, tail)), s)))
            pools.append(pooled)
            tail.clear()
        selected = range(len(pools))
        if len(pools) > 512 or _full_diagnostics():
            iq = heads(self.project(ix+"wq_b.weight", a), p.i)
            w = [gate(v, INV[p.j]) for v in self.project(ix+"weights_proj.weight", x)]
            def rank(i):
                score = sum(t*max(0, dot(q, pools[i])) for t, q in zip(w, iq))
                return -sat(rn(score, A)), i
            selected = sorted(sorted(selected, key=rank)[:512])
        positions = [4*i+j for i in selected for j in range(4)]+list(range(4*len(pools), len(kv)))
        out = []
        for i, q in enumerate(queries):
            pairs = [kv[t][i] for t in positions]
            e, s = masses([dot(q, pair[:p.u]) for pair in pairs])
            out.extend(sat(rn(sum(m*pair[j] for m, pair in zip(e, pairs)), s))
                       for j in range(p.u, p.u+p.w))
        return self.project(name+"o_proj.weight", out)

    def step(self, embedding, cache):
        streams = [embedding]*4
        for name, cfg, sparse, causal in self.layers:
            for attn in (True, False):
                hc = name+("hc_attn_" if attn else "hc_ffn_")
                norm = name+("input_layernorm.weight" if attn else "post_attention_layernorm.weight")
                _saturation_module(hc+"mix")
                if (_full_diagnostics() or hc+"base" in self.data
                        or (hc+"fn" in self.data and hc+"scale" in self.data)):
                    flat = sum(streams, [])
                    normalized = rms(flat, [A]*len(flat))[1]
                    logits = self.project(hc+"fn", normalized)
                    scale = self.scalars(hc+"scale")
                    base = self.scalars(hc+"base")
                    pre, post, cols = mix([sat(rn(v*scale[min(2, j//4)], A)+base[j])
                                           for j, v in enumerate(logits)])
                else:
                    a, b, c = zero_mix()
                    pre, post, cols = [a]*4, [b]*4, [[c]*4]*4
                channels = list(zip(*streams))
                if _full_diagnostics() or (norm in self.data and (not attn or causal)):
                    x = [sat(rn(sum(a*b for a, b in zip(pre, row)), P)) for row in channels]
                    x = rms(x, self.scalars(norm))[1]
                    if attn:
                        kernel = self.mla if sparse else self.kda
                        _saturation_module(name+"self_attn."+("mla" if sparse else "kda"))
                        y = kernel(name+"self_attn.", x, cache.setdefault(name, {}))
                    else:
                        _saturation_module(name+"mlp.feed_forward")
                        y = self.mlp(name+"mlp.", x, cfg)
                else:
                    y = [0]*self.p.h
                _saturation_module(hc+"mix")
                streams = [[sat(rn(b*v+sum(c*w for c, w in zip(col, row)), P))
                            for v, row in zip(y, channels)] for b, col in zip(post, cols)]
        return [rn(sum(row), 4) for row in zip(*streams)]
