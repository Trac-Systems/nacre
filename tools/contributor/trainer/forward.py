"""PyTorch forward pass with the integer scorer's semantics (spec 01, spec 03).

Real-valued equivalent of the consensus scorer for one unpadded sequence per
batch row (state never crosses rows):

* fixed production divisors and inverse-root indices (tiny uses actual
  lengths and its own C, U, I, J);
* mHC with 20 Sinkhorn steps and its epsilons, recurrent KDA, MLA with
  full causal selection, sigmoid top-8 routing with lower slot first;
* `quant=True` emulates the scorer's only lossy steps: int8 weights per
  row group (64 columns, 16 for down_proj, one group per 4-tap convolution
  channel, scalar groups for vectors) and int8 activations per group at every
  learned projection, plus saturation at +-256. Gradients pass straight through.

Up to 2051 positions the indexer admits every position (min(512, floor((t+1)/4))
complete pools plus the tail), so sparse layers attend causally to all of them
and the indexer weights do not affect the result; longer sequences are refused.
MTP contributes no paid loss and is not evaluated.
"""
import math

import torch
import torch.nn.functional as F

SAT = 256.0
MAX_FULL_SELECTION = 2051


def _ste(x, q):
    return x + (q - x).detach()


def _wide(x):
    """float64 where the device has it (not MPS)."""
    return x.float() if x.device.type == "mps" else x.double()


def _ceilroot(n):
    """Least integer whose square is at least n (float64, exact below 2^52)."""
    r = torch.floor(torch.sqrt(n))
    r = torch.where(r * r < n, r + 1, r)
    return torch.where((r - 1) * (r - 1) >= n, r - 1, r)


def quant_weight(w, group):
    """int8 codes per consecutive group of `group` columns in each row."""
    rows = w.shape[0]
    wr = w.reshape(rows, -1, group)
    s = wr.abs().amax(-1, keepdim=True)
    q = torch.where(s > 0, torch.round(127.0 * wr / torch.where(s > 0, s, 1.0)).clamp(-127, 127), 0.0)
    return _ste(w, (q * s / 127.0).reshape(w.shape))


def quant_act(x, group):
    shape = x.shape
    xr = x.reshape(*shape[:-1], -1, group)
    m = xr.abs().amax(-1, keepdim=True)
    a = torch.where(m > 0, torch.round(127.0 * xr / torch.where(m > 0, m, 1.0)), 0.0)
    return _ste(x, (a * m / 127.0).reshape(shape))


class Forward:
    def __init__(self, config, params, quant=False):
        """params: {logical name: tensor} on one device (trainable or not)."""
        self.c = config
        self.p = params
        self.quant = quant
        self.div = config.divisors()
        idx = config.scale_indices()
        self.inv_kda = 1.0 / math.sqrt(idx["kda_query"])
        self.inv_mla = 1.0 / math.sqrt(idx["mla_dot"])
        self._qcache = {}

    # Primitive operations.
    def sat(self, x):
        """Saturate and round to the Q16.16 activation grid (quant mode only)."""
        if not self.quant:
            return x
        return _ste(x, torch.round(x.clamp(-SAT, SAT) * 65536.0) / 65536.0)

    def weight(self, name, group):
        w = self.p[name]
        if not self.quant:
            return w
        group = min(group, w.shape[-1])
        key = (name, group)
        if key not in self._qcache:
            self._qcache[key] = quant_weight(w, group)
        return self._qcache[key]

    def linear(self, x, name, group=64):
        w = self.p[name]
        g = min(group, w.shape[1])
        if self.quant:
            x = quant_act(x, g)
        return self.sat(x @ self.weight(name, g).t())

    def rms(self, x, d, gain=None, eps=1e-5):
        """x rsqrt(sum(x^2)/d + eps), times gain; d=None uses the length.

        In quant mode the value is the scorer's: D = ceilroot(rn(sum x^2, d) + 42950)
        in raw Q16.16 units and rn(x w, D) per channel (gradient of the real formula).
        """
        n = x.shape[-1] if d is None else d
        y = x * torch.rsqrt(x.pow(2).sum(-1, keepdim=True) / n + eps)
        y = y if gain is None else y * gain
        if not self.quant:
            return y
        with torch.no_grad():
            xr = torch.round(_wide(x) * 65536.0)
            total = torch.round((xr * xr).sum(-1, keepdim=True) / n) + 42950.0
            D = _ceilroot(total)
            w = 65536.0 if gain is None else torch.round(_wide(gain) * 65536.0)
            exact = (torch.round(xr * w / D) / 65536.0).to(x.dtype)
        return _ste(y, exact)

    def unit(self, x):
        """x / sqrt(sum(x^2) + 1e-6); quant mode: tz(x P, ceilroot(sum x^2 + 4295)) in P units."""
        y = x * torch.rsqrt(x.pow(2).sum(-1, keepdim=True) + 1e-6)
        if not self.quant:
            return y
        with torch.no_grad():
            xr = torch.round(_wide(x) * 65536.0)
            D = _ceilroot((xr * xr).sum(-1, keepdim=True) + 4295.0)
            exact = (torch.trunc(xr * 2.0 ** 30 / D) / 2.0 ** 30).to(x.dtype)
        return _ste(y, exact)

    # Model.
    def embed(self, ids):
        w = self.p["embed_tokens.weight"]
        if self.quant:
            w = self.weight("embed_tokens.weight", 64)
        return w[ids]

    def logits(self, ids):
        """ids [B,T] -> main logits [B,T,V] (predicting ids[t+1] at t)."""
        return self.linear(self.hidden(ids), "lm_head.weight")

    def hidden(self, ids):
        """ids [B,T] -> the normalized main hidden state h[t], [B,T,H]."""
        if ids.shape[1] > MAX_FULL_SELECTION:
            raise ValueError("sequences beyond 2051 positions need the indexer selection")
        c = self.c
        x = self.embed(ids)  # [B,T,H]
        X = x.unsqueeze(2).expand(-1, -1, 4, -1).contiguous()  # [B,T,4,H]
        for l, layer in enumerate(c.layers):
            if layer.bypass:
                continue
            p = f"layers.{l}"
            X = self.mix(X, p, "attn", "input_layernorm", layer, lambda v, p=p, layer=layer: self.attention(v, p, layer))
            X = self.mix(X, p, "ffn", "post_attention_layernorm", layer,
                         lambda v, p=p, layer=layer: self.feed_forward(v, p, layer))
        mean = X.sum(2) / 4.0
        d = None if self.div is None else self.div["residual"]
        return self.sat(self.rms(mean, d, self.p["norm.weight"]))

    def mix(self, X, prefix, site, norm, layer, module):
        c, h = self.c, layer.h
        B, T, S, H = X.shape
        flat = X.reshape(B, T, S * H)
        n = self.sat(self.rms(flat, None if self.div is None else self.div["mhc"]))
        gathered = n.reshape(B, T, S, H)[..., :h].reshape(B, T, S * h)
        proj = self.linear(gathered, f"{prefix}.hc_{site}_fn")
        scale, base = self.p[f"{prefix}.hc_{site}_scale"], self.p[f"{prefix}.hc_{site}_base"]
        pq = self.sat(proj[..., 0:4] * scale[0] + base[0:4])
        qq = self.sat(proj[..., 4:8] * scale[1] + base[4:8])
        M = self.sat(proj[..., 8:24] * scale[2] + base[8:24]).reshape(B, T, 4, 4)
        e = 1e-6
        pre = torch.sigmoid(pq) + e
        post = 2.0 * torch.sigmoid(qq)
        C = torch.softmax(M, dim=-1) + e
        C = C / (C.sum(-2, keepdim=True) + e)
        for _ in range(19):
            C = C / (C.sum(-1, keepdim=True) + e)
            C = C / (C.sum(-2, keepdim=True) + e)
        mixed = self.sat((pre.unsqueeze(-1) * X).sum(2))  # [B,T,H]
        gain = self.p[f"{prefix}.{norm}.weight"]
        if h < H:
            gain = F.pad(gain, (0, H - h))
        inp = self.sat(self.rms(mixed, None if self.div is None else self.div["residual"], gain))
        y = module(inp[..., :h])
        if h < H:
            y = F.pad(y, (0, H - h))
        # X'[j] = post[j] y + sum_i C[i,j] X[i]
        out = post.unsqueeze(-1) * y.unsqueeze(2) + torch.einsum("btij,btih->btjh", C, X)
        return self.sat(out)

    def conv(self, z, name):
        """Causal four-tap depthwise convolution then SiLU. z [B,T,R]."""
        w = self.p[name].reshape(z.shape[-1], 4)
        if self.quant:
            w = quant_weight(w, 4)
        windows = F.pad(z, (0, 0, 3, 0)).unfold(1, 4, 1)  # [B,T,R,4], taps t-3..t
        if self.quant:
            windows = quant_act(windows, 4)
        y = self.sat((windows * w).sum(-1))
        return self.sat(F.silu(y))

    def attention(self, x, prefix, layer):
        if layer.kind == "linear":
            return self.kda(x, f"{prefix}.self_attn", layer)
        return self.mla(x, f"{prefix}.self_attn", layer)

    def kda(self, x, p, layer):
        b, ch = layer.shape["b"], layer.shape["c"]
        B, T, _ = x.shape
        q = self.conv(self.linear(x, f"{p}.q_proj.weight"), f"{p}.q_conv1d.weight").reshape(B, T, b, ch)
        k = self.conv(self.linear(x, f"{p}.k_proj.weight"), f"{p}.k_conv1d.weight").reshape(B, T, b, ch)
        v = self.conv(self.linear(x, f"{p}.v_proj.weight"), f"{p}.v_conv1d.weight").reshape(B, T, b, ch)
        inv = self.inv_kda if not self.c.tiny else 1.0 / math.sqrt(self.c.C)
        q = self.unit(q) * inv
        if self.quant:
            q = _ste(q, torch.round(_wide(q) * 2.0 ** 30).to(q.dtype) / 2.0 ** 30)
        k = self.unit(k)
        f = self.sat(self.linear(self.linear(x, f"{p}.f_a_proj.weight"), f"{p}.f_b_proj.weight")
                     + self.p[f"{p}.dt_bias"]).reshape(B, T, b, ch)
        rate = torch.exp(self.p[f"{p}.A_log"]).reshape(1, 1, b, 1)
        g = -5.0 * torch.sigmoid(rate * f)
        decay = torch.exp(g)
        beta = torch.sigmoid(self.linear(x, f"{p}.b_proj.weight"))  # [B,T,b]
        gate = self.linear(self.linear(x, f"{p}.g_a_proj.weight"), f"{p}.g_b_proj.weight").reshape(B, T, b, ch)
        S = x.new_zeros(B, b, ch, ch)
        outs = []
        for t in range(T):
            D0 = decay[:, t].unsqueeze(-1) * S
            m = torch.einsum("bhi,bhij->bhj", k[:, t], D0)
            delta = (v[:, t] - m) * beta[:, t].unsqueeze(-1)
            S = D0 + k[:, t].unsqueeze(-1) * delta.unsqueeze(-2)
            outs.append(torch.einsum("bhi,bhij->bhj", q[:, t], S))
        o = self.sat(torch.stack(outs, 1))  # [B,T,b,c]
        d = None if self.div is None else self.div["kda"]
        o = self.sat(self.rms(o, d, self.p[f"{p}.o_norm.weight"])) * torch.sigmoid(gate)
        return self.linear(o.reshape(B, T, b * ch), f"{p}.o_proj.weight")

    def mla(self, x, p, layer):
        s = layer.shape
        a, u, w = s["a"], s["u"], s["w"]
        B, T, _ = x.shape
        dq = None if self.div is None else self.div["query_rank"]
        dk = None if self.div is None else self.div["kv_rank"]
        lat = self.sat(self.rms(self.linear(x, f"{p}.q_a_proj.weight"), dq, self.p[f"{p}.q_a_layernorm.weight"]))
        z = self.sat(self.rms(self.linear(x, f"{p}.kv_a_proj_with_mqa.weight"), dk,
                              self.p[f"{p}.kv_a_layernorm.weight"]))
        query = self.linear(lat, f"{p}.q_b_proj.weight").reshape(B, T, a, u)
        kv = self.linear(z, f"{p}.kv_b_proj.weight").reshape(B, T, a, u + w)
        key, value = kv[..., :u], kv[..., u:]
        inv = self.inv_mla if not self.c.tiny else 1.0 / math.sqrt(self.c.U)
        scores = self.sat(torch.einsum("bthu,bshu->bhts", query, key) * inv)
        mask = torch.ones(T, T, dtype=torch.bool, device=x.device).tril()
        scores = scores.masked_fill(~mask, float("-inf"))
        attn = torch.softmax(scores, dim=-1)
        out = self.sat(torch.einsum("bhts,bshw->bthw", attn, value))
        return self.linear(out.reshape(B, T, a * w), f"{p}.o_proj.weight")

    def network(self, x, p):
        gate = self.linear(x, f"{p}.gate_proj.weight").clamp(max=10.0)
        up = self.linear(x, f"{p}.up_proj.weight").clamp(-10.0, 10.0)
        act = self.sat(self.sat(F.silu(gate)) * up)
        return self.linear(act, f"{p}.down_proj.weight", group=16)

    def feed_forward(self, x, prefix, layer):
        p = f"{prefix}.mlp"
        ff = layer.ff
        if ff["type"] == "dense":
            return self.network(x, p)
        shape = x.shape
        flat = x.reshape(-1, shape[-1])
        score = torch.sigmoid(self.linear(flat, f"{p}.gate.weight"))  # [N,E]
        enabled = torch.tensor([en for _, en in ff["slots"]], device=x.device)
        choice = (score + self.p[f"{p}.gate.e_score_correction_bias"]).detach()
        choice = choice.masked_fill(~enabled, float("-inf"))
        order = torch.sort(choice, dim=-1, descending=True, stable=True).indices[:, :8]  # lower slot on ties
        picked = score.gather(1, order)
        weights = picked / (picked.sum(-1, keepdim=True) + 1e-20) * 2.5
        out = self.network(flat, f"{p}.shared_experts")
        routed = torch.zeros_like(flat)
        for row, (slot, en) in enumerate(ff["slots"]):
            if not en:
                continue
            hit = order == row
            tokens = hit.any(-1).nonzero(as_tuple=True)[0]
            if tokens.numel() == 0:
                continue
            wt = (weights * hit).sum(-1)[tokens].unsqueeze(-1)
            routed = routed.index_add(0, tokens, wt * self.network(flat[tokens], f"{p}.experts.{slot}"))
        return self.sat(routed + out).reshape(shape)


def token_losses(config, params, ids, quant=False):
    """Per-position next-token losses in nats, [B, T-1]."""
    logits = Forward(config, params, quant).logits(ids[:, :-1])
    if logits.dtype != torch.float64:
        logits = logits.float()
    return F.cross_entropy(logits.reshape(-1, logits.shape[-1]), ids[:, 1:].reshape(-1),
                           reduction="none").reshape(ids.shape[0], -1)
