"""03. Integer kernels, causal tiny inference and profile-dependent work."""
from collections import Counter
from contextvars import ContextVar
from dataclasses import dataclass
from functools import cached_property, lru_cache
from math import isqrt
from struct import iter_unpack, unpack_from
from time import perf_counter_ns
import tracemalloc
from .catalog import quotas
from .model import C, T, TINY, V, EMBED, HEAD, NORM, MAX_U32, MAX_U128
from .nbe import H, Reader, V1, V2, option, require, seq, string, u8, u32, u64, u128

A, M, P, L, F = (1 << n for n in (16, 24, 30, 40, 32))
LN2 = 762123384786
EXP = (1099511627776, 1099511627776, 549755813888, 183251937963, 45812984491,
       9162596898, 1527099483, 218157069, 27269634, 3029959, 302996, 27545, 2295)
LOG = (2199023255552, 733007751851, 439804651110, 314146179365, 244335917284,
       199911205050, 169155635042, 146601550370, 129354309150, 115738066082,
       104715393122, 95609706763, 87960930222)


class ScoreArithmetic(ArithmeticError):
    """An objective 03 domain error in a checked integer kernel."""


def rn(n, d):
    if d <= 0:
        raise ScoreArithmetic("rounding divisor")
    q, r = divmod(abs(n), d)
    q += 2 * r > d or (2 * r == d and q % 2 == 1)
    return -q if n < 0 else q


def ceilroot(n):
    v = isqrt(n)
    return v + (v * v < n)


def inverse(n):
    v = isqrt(P * P // n)
    return v + (4 * P * P > n * (2 * v + 1)**2)


INV = {n: inverse(n) for n in (2, 8, 16, 32, 128, 256)}
COEFFICIENTS = V1 + b"".join(map(u64, (LN2, *EXP, *LOG)))
INVERSE = V1 + b"".join(map(u32, INV.values()))
SCORER = V1 + H("coefficients", COEFFICIENTS) + H("inverse-root", INVERSE) + V1 + V1
INV2 = {n: inverse(n) for n in (2, 4, 8, 16, 32, 64, 128, 256)}
INVERSE2 = V2 + b"".join(map(u32, INV2.values()))
SCORER2 = V1 + H("coefficients", COEFFICIENTS) + H("inverse-root", INVERSE2) + V2 + V2
_DIAGNOSTICS = ContextVar("saturation_counts", default=None)
STOPS = frozenset((154820, 154827, 154829))
SCORER_SELECTOR = 6
QUANTIZER_VERSION = 1
SAFETY_BUILD = SAFETY_CHECK = 134217728   # per safety job and endpoint (successor 05, unratified)


@dataclass(frozen=True)
class Measurement:
    elapsed_ns: int | None
    peak_python_bytes: int | None


class Measurements:
    """Run named gate phases separately. Measure wall time and Python allocations on separate runs."""

    def __init__(self, *, memory=False):
        self.memory = memory
        self.samples = {}

    def run(self, phase, job, *args, **kwargs):
        tracing = tracemalloc.is_tracing()
        if self.memory and not tracing:
            tracemalloc.start()
        start = None if self.memory else perf_counter_ns()
        try:
            return job(*args, **kwargs)
        finally:
            elapsed = None if start is None else perf_counter_ns() - start
            # With an external tracer, the process high-water mark cannot be attributed to this phase.
            peak = tracemalloc.get_traced_memory()[1] if self.memory and not tracing else None
            if self.memory and not tracing:
                tracemalloc.stop()
            self.samples.setdefault(phase, []).append(Measurement(elapsed, peak))


def scorer_definition(profile):
    return SCORER2 if profile.format == V2 else SCORER


def sat(x):
    result = min(256 * A, max(-256 * A, x))
    if result != x and (diagnostics := _DIAGNOSTICS.get()) is not None:
        counts, module, _ = diagnostics
        counts[module] = counts.get(module, 0) + 1
    return result


def _saturation_module(name):
    diagnostics = _DIAGNOSTICS.get()
    if diagnostics is not None:
        diagnostics[1] = name


def _full_diagnostics():
    context = _DIAGNOSTICS.get()
    return context is not None and context[2]


def swiglu(gate, up):
    from .forward import silu
    require(0 < len(gate) == len(up) <= MAX_U32, "SwiGLU shape")
    return [sat(rn(silu(min(a, 10 * A)) * min(10 * A, max(-10 * A, b)), A))
            for a, b in zip(gate, up, strict=True)]


def poly(c, t):
    y = c[-1]
    for coeff in c[-2::-1]:
        y = coeff + rn(y * t, L)
    return y


def exp(x):
    if x > 16 * P:
        raise ScoreArithmetic("exponential argument")
    if x < -32 * P:
        return 0
    b, t = divmod(x * 1024, LN2)
    y = poly(EXP, t)
    z = rn(y, 1 << (10 - b)) if b <= 10 else y << (b - 10)
    return min(z, P) if x <= 0 else z


def log(s):
    if not P <= s <= V * P:
        raise ScoreArithmetic("logarithm argument")
    b = s.bit_length() - 31
    u = P << b
    z = rn((s - u) * L, s + u)
    return b * LN2 + rn(z * poly(LOG, rn(z * z, L)), L)


def sigmoid(x):
    z = rn(P * P, P + exp(-abs(x)))
    return z if x >= 0 else P - z


def weight(word):
    require(0 <= word < 2**32 and word & 0x7fffffff <= 0x41800000, "weight range")
    b = (word >> 23) & 255
    mantissa = (word & 0x7fffff) + ((1 << 23) if b else 0)
    x = rn(mantissa, 1 << (126 - max(b, 1))) if b <= 126 else mantissa << (b - 126)
    return -x if word >> 31 else x


def quantize(xs):
    scale = max(map(abs, xs))
    return scale, [rn(127 * x, scale) if scale else 0 for x in xs]


def direct(xs):
    s, codes = quantize(xs)
    return [_coefficient(q, s, True) for q in codes]


def _coefficient(code, scale, direct_read):
    value = code * scale
    return sat(rn(value, 127 * 256)) if direct_read else value


def dot_terms(xs, ws, group=64):
    require(len(xs) == len(ws) > 0)
    for i in range(0, len(xs), group):
        m, a = quantize(xs[i:i + group])
        s, q = quantize(ws[i:i + group])
        yield sum(x * y for x, y in zip(a, q)), m, s


def project(terms):
    return sat(rn(sum(d * m * s for d, m, s in terms), 127**2 * M))


def rms(xs, ws):
    divisor = ceilroot(rn(sum(x * x for x in xs), len(xs)) + 42950)
    return divisor, [sat(rn(x * w, divisor)) for x, w in zip(xs, ws, strict=True)]


@lru_cache(maxsize=1)
def zero_mix():
    # Symmetry leaves one distinct entry at each of the 39 normalization steps.
    eps = 1074
    c = rn(P, 4) + eps
    for _ in range(1 + 19 * 2):
        c = rn(c * P, 4 * c + eps)
    return sigmoid(0) + eps, 2 * sigmoid(0), c


def route(scores, bias):
    if any(not 0 <= score <= P for score in scores.values()):
        raise ScoreArithmetic("router probabilities")
    winners = sorted(scores, key=lambda i:(-scores[i] - 16384 * bias[i], i))[:8]
    require(len(winners) == 8)
    s = sum(scores[i] for i in winners)
    return [(i, rn(5 * P * scores[i], 2 * s) if s else 0) for i in winners]


def visible(length):
    return list(range(4 * min(length // 4, 512))) + list(range(length - length % 4, length))


def kda_step(state, key, query, value, g, beta, *, scale_index=None):
    """Single head, post-convolution KDA step. Only tiny has an implicit scale."""
    if not (0 < len(key) <= MAX_U32 and len(key) == len(query) == len(g) == len(state)
            and 0 < len(value) <= MAX_U32 and all(len(row) == len(value) for row in state)):
        raise ScoreArithmetic("KDA shape")
    if scale_index is None:
        if len(key) != TINY.c:
            raise ScoreArithmetic("initial KDA channels required")
        scale_index = TINY.c
    scale = INV2.get(scale_index)
    if scale is None:
        raise ScoreArithmetic("KDA scale index")
    if not 0 <= beta <= P:
        raise ScoreArithmetic("KDA beta")
    decays = [exp(x) for x in g]
    if any(not 0 <= decay <= P for decay in decays):
        raise ScoreArithmetic("KDA decay")

    def i64(x):
        if not -(1 << 63) <= x < (1 << 63):
            raise ScoreArithmetic("KDA state")
        return x

    def unit(xs):
        d = ceilroot(sum(x * x for x in xs) + 4295)
        return [(abs(x) * P // d) * (-1 if x < 0 else 1) for x in xs]
    k = unit(key)
    q = [rn(x * scale, P) for x in unit(query)]
    # C < 2^32, Q30 coefficients and signed i64 state give absolute sums
    # below 2^125 even at the i64 limit. All divisions retain the v2 order.
    decayed = [[i64(rn(i64(s) * decay, P)) for s in row] for row, decay in zip(state, decays, strict=True)]
    memory = [i64(rn(sum(a * b for a, b in zip(k, col)), P)) for col in zip(*decayed)]
    delta = [i64(rn((16384 * v - m) * beta, P)) for v, m in zip(value, memory, strict=True)]
    new = [[i64(s + rn(a * d, P)) for s, d in zip(row, delta)] for row, a in zip(decayed, k)]
    out = [sat(rn(sum(a * s for a, s in zip(q, col)), P * 16384)) for col in zip(*new)]
    return k, q, new, out


class Distribution:
    """Full V-way distribution, representing all omitted logits by a common zero."""
    def __init__(self, logits):
        self.logits = {k: v for k, v in logits.items() if v}
        self.maximum = max(self.logits.values(), default=0)
        if len(self.logits) < V:
            self.maximum = max(0, self.maximum)
        self.base = exp(-16384 * self.maximum) if len(self.logits) < V else 0
        self.masses = {k: exp(16384 * (v - self.maximum)) for k, v in self.logits.items()}
        self.total = (V - len(self.logits)) * self.base + sum(self.masses.values())
        self.offset = rn(log(self.total), 256)

    def loss(self, y):
        return (self.maximum - self.logits.get(y, 0)) * 65536 + self.offset

    def choose(self, seed, pos):
        if seed is None:
            if self.maximum:
                return min(i for i, v in self.logits.items() if v == self.maximum)
            return next(i for i in range(V) if i not in self.logits)
        require(len(seed) == 32)
        h = H("sample", seed + u32(pos))
        b = int.from_bytes(h[:8], "little") * self.total >> 64
        start = 0
        for i, mass in sorted(self.masses.items()):
            gap = (i - start) * self.base
            if b < gap:
                return start + b // self.base
            b -= gap
            if b < mass:
                return i
            b -= mass
            start = i + 1
        return start + b // self.base


class Tiny:
    """Use the cache-free fast path only for provably position-independent outputs."""
    def __init__(self, model):
        require(model.profile.tag == TINY.tag)
        self.model = model
        h = TINY.h
        internal = False
        tables = {EMBED: {}, HEAD: {}, NORM: {}}
        for (i, j), data in model.fields.items():
            name = model.profile.layout[i].name
            if name.startswith("mtp.") or (name.startswith("layers.") and model.profile.configs[int(name.split(".")[1])].bypass):
                continue
            if name not in tables:
                internal = True
                continue
            for offset, (word,) in enumerate(iter_unpack("<I", data)):
                if word:
                    row, col = divmod(j * C + offset, h)
                    tables[name].setdefault(row, [0] * h)[col] = weight(word)
        self.gain = [direct([x])[0] for x in tables[NORM].get(0, [0] * h)]
        self.mix = zero_mix()[2]
        self.head = tables[HEAD]
        self.embeddings = tables[EMBED]
        self._internal = internal
        self._output_live = bool(self.head and any(self.gain) and self.embeddings)
        self.uniform = Distribution({})
        self.by_token = {}

    @cached_property
    def decoder(self):
        from .forward import Decoder
        return Decoder(self.model) if self._internal else None

    @cached_property
    def causal(self):
        return self._output_live and self.decoder is not None and self.decoder.causal

    def _hidden(self, token, cache=None):
        _saturation_module(EMBED)
        x = direct(self.embeddings.get(token, [0] * TINY.h))
        if self.decoder is not None:
            x = self.decoder.step(x, {} if cache is None else cache)
        else:
            _saturation_module("mix")
            for _ in range(2 * sum(not cfg.bypass for cfg in self.model.profile.configs[:-1])):
                x = [sat(rn(4 * self.mix * val, P)) for val in x]
        _saturation_module(NORM)
        return rms(x, self.gain)

    def _logits(self, hidden):
        _saturation_module(HEAD)
        return {row: project(dot_terms(hidden, ws)) for row, ws in self.head.items()}

    def forward(self, token, cache=None):
        d, hidden = self._hidden(token, cache)
        return d, hidden, self._logits(hidden)

    def dist(self, token, cache=None):
        if not self._output_live:
            return self.uniform
        if self.causal:
            return Distribution(self.forward(token, cache)[2])
        if token not in self.embeddings:
            return self.uniform
        if token not in self.by_token:
            if len(self.by_token)*len(self.head) >= 1 << 20:
                self.by_token.clear()
            self.by_token[token] = Distribution(self.forward(token)[2])
        return self.by_token[token]

    def predict(self, prefix, cache=None):
        require(prefix and len(prefix) <= T and all(0 <= i < V for i in prefix))
        if self.causal:
            if cache is None:
                cache = {}
            for token in prefix[:-1]:
                self.forward(token, cache)
        return self.dist(prefix[-1], cache)

    def score(self, ids, first, *, saturations=None):
        """Optionally accumulate complete per-module saturation counts."""
        require(1 <= first < len(ids) <= T and all(0 <= i < V for i in ids))
        cache = {}
        if saturations is not None:
            context = _DIAGNOSTICS.set([saturations, EMBED, True])
            try:
                total = 0
                for t, token in enumerate(ids[:-1], 1):
                    _, hidden = self._hidden(token, cache)
                    if t >= first:
                        total += Distribution(self._logits(hidden)).loss(ids[t])
                return total
            finally:
                _DIAGNOSTICS.reset(context)
        if self.causal:
            for token in ids[:first-1]:
                self.forward(token, cache)
        return sum(self.dist(ids[t-1], cache).loss(ids[t]) for t in range(first, len(ids)))

    def choices(self, prefix, options):
        require(1 <= len(prefix) < T and 2 <= len(options) <= 32 and len(set(options)) == len(options))
        require(all(0 <= i < V for i in (*prefix, *options)))
        logits = self.predict(prefix).logits
        raw = [logits.get(i, 0) for i in options]
        top = max(raw)
        masses = [exp(16384 * (x - top)) for x in raw]
        return raw, masses, sum(masses)

    def generate(self, prompt, limit, seed=None):
        return self.generation_session().generate(prompt, limit, seed)

    def generation_session(self, claimed=None):
        cache = {}
        return _GenerationSession(lambda token: self.dist(token, cache), claimed,
                                  prefill=lambda token: self.forward(token, cache), causal=self.causal)

    def greedy_prefix_session(self):
        cache = {}
        return _GreedyPrefix(lambda token: self.dist(token, cache),
                             prefill=(lambda token: self.forward(token, cache)) if self.causal else None)

    def vector(self, ids, first):
        case = u8(0) + seq(map(u32, ids)) + u32(first)
        return V1 + self.model.id + case + seq([]) + u8(0) + u64(self.score(ids, first))

    def generation_vector(self, prompt, limit, seed=None):
        ids, reason = self.generate(prompt, limit, seed)
        # Mode03 has the same bytes as option<Hash>. Both Mode03 and Generation are embedded.
        case = u8(1) + seq(map(u32, prompt)) + u32(limit) + option(seed)
        return V1 + self.model.id + case + seq([]) + u8(1) + seq(map(u32, ids)) + u8(reason)

    def generation_checker(self, claimed):
        return self.generation_session(claimed)


def rms2(xs, gains, width):
    """Use all activations in the divisor, with zero gains after len(gains)."""
    require(len(xs) >= len(gains) > 0, "RMS shape")
    d = ceilroot(rn(sum(x * x for x in xs), width) + 42950)
    return [sat(rn(x * w, d)) for x, w in zip(xs, gains)]


def key_norm(xs, gains, biases):
    require(len(xs) == len(gains) == len(biases) and len(xs) % 64 == 0 and xs, "key norm shape")
    result = []
    for i in range(0, len(xs), 64):
        group = xs[i:i + 64]
        mean = rn(sum(group), 64)
        centered = [x - mean for x in group]
        d = ceilroot(rn(sum(x * x for x in centered), 64) + 4295)
        result.extend(sat(rn(x * w, d) + b) for x, w, b in
                      zip(centered, gains[i:i + 64], biases[i:i + 64], strict=True))
    return result


def scaled_dot(xs, ys, index):
    return sat(rn(sum(x * y for x, y in zip(xs, ys, strict=True)) * INV2[index], A * P))


def pool_selection(scores, tail):
    ranked = sorted(range(len(scores)), key=lambda i: (-scores[i], i))[:512]
    return ranked, [4 * i + j for i in sorted(ranked) for j in range(4)] + list(
        range(4 * len(scores), 4 * len(scores) + tail))


def _pack_geometry(profile, name):
    return profile.format, profile.tag, QUANTIZER_VERSION, profile.packed_axis(name)


@lru_cache(maxsize=128)
def _pack_field(tensor, chunk, _digest, raw, _definitions, _geometry):
    """Quantize whole logical groups under their exact, immutable field geometry."""
    width = tensor.group_width
    columns = tensor.shape[-1]
    groups = {}
    for offset, (word,) in enumerate(iter_unpack("<I", raw)):
        if not word:
            continue
        x = weight(word)
        if x:
            coord = tensor.inverse(chunk, offset)
            row, col = (0, coord[0]) if len(coord) == 1 else (coord[0], coord[-1])
            start = col - col % width
            groups.setdefault((row, start), [0] * min(width, columns - start))[col - start] = x
    packed = []
    for (row, start), xs in groups.items():
        scale, codes = quantize(xs)
        packed.append((row, start, scale, tuple(codes)))
    return tuple(packed)


class ProductionWeights:
    """A sparse reference view of format-2 weights. Missing groups are all zero."""
    def __init__(self, model, previous=None, *, scorer_selector=SCORER_SELECTOR, disposable=False,
                 cache_packed=True):
        require(model.profile.format == V2 or (disposable and model.profile.tag == TINY.tag), "format-2 weights")
        require(scorer_selector in (3, 4, 5, SCORER_SELECTOR), "scorer selector")
        self.definitions = (*model.profile.definition_key, scorer_selector)
        self.tensors = {t.name: t for t in model.profile.layout}
        self.fields = {}
        self.packed = {}
        self.packed_fields = {}
        self.geometry = {}
        self.pack_field = _pack_field if cache_packed else _pack_field.__wrapped__
        for (i, j), raw in model.fields.items():
            tensor = model.profile.layout[i]
            name = tensor.name
            if name not in self.fields:
                self.fields[name] = []
                self.geometry[name] = _pack_geometry(model.profile, name)
            self.fields[name].append((j, raw))
            if (previous is not None and previous.definitions == self.definitions
                    and previous.geometry.get(name) == self.geometry[name]):
                cached = previous.packed_fields.get((tensor, j))
                if cached is not None and cached[1] == raw:
                    self.packed_fields[tensor, j] = cached

    def rows(self, name):
        if name not in self.packed:
            tensor = self.tensors[name]
            rows = {}
            for j, raw in self.fields.get(name, ()):
                key = tensor, j
                if key not in self.packed_fields:
                    digest = H("chunk", raw)
                    packed = self.pack_field(tensor, j, digest, raw, self.definitions, self.geometry[name])
                    self.packed_fields[key] = digest, raw, packed
                for row, start, scale, codes in self.packed_fields[key][2]:
                    rows.setdefault(row, []).append((start, scale, codes))
            self.packed[name] = rows
        return self.packed[name]

    def direct(self, name, row=0):
        result = [0] * self.tensors[name].shape[-1]
        for start, scale, codes in self.rows(name).get(row, ()):
            result[start:start + len(codes)] = [_coefficient(q, scale, True) for q in codes]
        return result

    def project_rows(self, name, xs):
        tensor = self.tensors[name]
        require(len(tensor.shape) == 2 and len(xs) == tensor.shape[1], "projection shape")
        if name not in self.fields or not any(xs):
            return {}
        width = tensor.group_width
        activation = [quantize(xs[start:start + width]) for start in range(0, len(xs), width)]
        return {row: _project_groups(groups, activation, width) for row, groups in self.rows(name).items()}

    def project(self, name, xs):
        result = [0] * self.tensors[name].shape[0]
        for row, value in self.project_rows(name, xs).items():
            result[row] = value
        return result

    def convolve(self, name, history):
        from .forward import silu
        result = [0] * self.tensors[name].shape[0]
        for row, groups in self.rows(name).items():
            activation = [quantize([xs[row] for xs in history])]
            result[row] = silu(_project_groups(groups, activation, 4))
        return result


def _active_owner(profile, name):
    """Return whether the tensor is active, its enabled packed router rows, and its expert identity."""
    if name.startswith("mtp."):
        return False, None, None
    if not name.startswith("layers."):
        return True, None, None
    _, layer, suffix = name.split(".", 2)
    cfg = profile.configs[int(layer)]
    if cfg.bypass:
        return False, None, None
    if suffix.startswith("mlp.experts."):
        slot = int(suffix.split(".", 3)[2])
        return dict(cfg.slots)[slot], None, (int(layer), slot)
    rows = tuple(on for _, on in cfg.slots) if suffix.startswith("mlp.gate.") else None
    return True, rows, None


@lru_cache(maxsize=128)
def _count_field(tensor, chunk, raw, definitions, geometry, rows):
    packed = _pack_field(tensor, chunk, H("chunk", raw), raw, definitions, geometry)
    return sum(_coefficient(code, scale, tensor.direct_read) != 0
               for row, start, scale, codes in packed if rows is None or rows[start if len(tensor.shape) == 1 else row]
               for code in codes)


def active_nonzero(model, *, scorer_selector=SCORER_SELECTOR):
    """06's effective coefficients per loss or graded position at one endpoint."""
    p = model.profile
    definitions = (*p.definition_key, scorer_selector)
    total, experts, owners = 0, {}, {}
    for (i, chunk), raw in model.fields.items():
        tensor = p.layout[i]
        if tensor.name == EMBED:
            continue
        if i not in owners:
            owners[i] = _active_owner(p, tensor.name)
        active, rows, expert = owners[i]
        if active:
            count = _count_field(tensor, chunk, raw, definitions, _pack_geometry(p, tensor.name), rows)
            if expert is None:
                total += count
            else:
                experts[expert] = experts.get(expert, 0) + count
    for layer, cfg in enumerate(p.configs[:-1]):
        if cfg.slots and not cfg.bypass:
            counts = sorted(experts.get((layer, slot), 0) for slot, on in cfg.slots if on)
            total += sum(counts[:8])
    return _checked_work(total)


def delivery_score(endpoints, qualities, *, loss_lengths, graded_lengths):
    """Count qualifying endpoint indices once and use actual loss and graded job lengths."""
    require(len(endpoints) == len(qualities) + 1, "delivery endpoints")
    positions = 0
    for length in (*loss_lengths, *graded_lengths):
        require(1 <= length <= T, "delivery job length")
        positions += length
    selected = {i + side for i, quality in enumerate(qualities) if quality > 0 for side in (0, 1)}
    return _checked_work(positions * sum(active_nonzero(endpoints[i]) for i in sorted(selected)))


def effective_changes(mapped, final, region):
    """Yield the final local chunk index for each effective changed word in 04 traversal order."""
    p = final.profile
    require(mapped.profile == p, "delivery layout")
    tensor = region.resolve(p)
    active, rows, _ = _active_owner(p, tensor.name)
    if not active or (rows is not None and not rows[region.axes[0][0]]):
        return
    width = tensor.group_width
    direct_read = tensor.direct_read
    for chunk, lo, hi in region.runs(p):
        key = region.tensor, chunk
        before, after = mapped.fields.get(key), final.fields.get(key)
        if before is after:
            continue
        first, stop = 4 * lo, 4 * hi
        if before and after and before[first:stop] == after[first:stop]:
            continue
        previous_group = None
        for offset in range(lo, hi):
            x = weight(unpack_from("<I", before, 4 * offset)[0]) if before else 0
            y = weight(unpack_from("<I", after, 4 * offset)[0]) if after else 0
            if x == y:
                continue
            *prefix, col = tensor.inverse(chunk, offset)
            start = col - col % width
            group_address = tensor.address((*prefix, start))
            if group_address != previous_group:
                group_chunk, group_offset = group_address
                size = min(width, tensor.shape[-1] - start)
                require(group_chunk == chunk and group_offset + size <= tensor.length(chunk), "quantizer group")
                fmt = "<" + str(size) + "I"
                a = quantize(tuple(map(weight, unpack_from(fmt, before, 4 * group_offset)))) if before else (0, [0] * size)
                b = quantize(tuple(map(weight, unpack_from(fmt, after, 4 * group_offset)))) if after else (0, [0] * size)
                previous_group = group_address
            if _coefficient(a[1][col - start], a[0], direct_read) != _coefficient(b[1][col - start], b[0], direct_read):
                yield chunk


def _project_groups(groups, activation, width):
    terms = []
    for start, scale, codes in groups:
        maximum, values = activation[start // width]
        terms.append((sum(x * q for x, q in zip(values, codes, strict=True)), maximum, scale))
    return project(terms)


MODEL_WIDE = 2**32 - 1
PROBE_RANK = {
    "embedding": 1, "hidden": 1, "logit": 1, "attn.mix": 2, "ffn.mix": 2,
    "kda.state": 3, "pool.score": 1, "pool.id": 1, "router.id": 1,
    "router.weight": 1, "mass": 1, "sum": 0, "nll": 0,
}


@dataclass(frozen=True)
class Probe:
    position: int
    layer: int
    path: str
    coordinates: tuple
    value: int = 0

    def encode(self):
        require(self.path in PROBE_RANK and len(self.coordinates) == PROBE_RANK[self.path], "probe path")
        return (u32(self.position) + u32(self.layer) + string(self.path, 32)
                + seq(map(u32, self.coordinates), 4) + u8(self.value < 0) + u128(abs(self.value)))

    @classmethod
    def read(cls, r):
        position, layer, path = r.uint(4), r.uint(4), r.string(32)
        coords = tuple(r.items(lambda: r.uint(4), 4, 4))
        negative, magnitude = r.boolean(), r.uint(16)
        require(not negative or magnitude, "negative zero probe")
        probe = cls(position, layer, path, coords, -magnitude if negative else magnitude)
        probe.encode()
        return probe


class _Probes:
    def __init__(self, addresses):
        require(len(addresses) <= 4096, "probe count")
        self.addresses = addresses
        self.expected = {}
        self.values = {}
        self.paths = set()
        for i, p in enumerate(addresses):
            p.encode()
            self.expected.setdefault((p.position, p.layer, p.path), []).append((i, p.coordinates))
            self.paths.add((p.layer, p.path))

    def layer_uses(self, layer, *paths):
        return any((layer, p) in self.paths for p in paths)

    def capture(self, t, layer, path, shape, at):
        for i, coords in self.expected.get((t, layer, path), ()):
            require(len(coords) == len(shape) and all(0 <= c < d for c, d in zip(coords, shape)),
                    "probe coordinates")
            self.values[i] = at(*coords)

    def results(self):
        require(len(self.values) == len(self.addresses), "unevaluated probe")
        return tuple(Probe(p.position, p.layer, p.path, p.coordinates, self.values[i])
                     for i, p in enumerate(self.addresses))

    def encoded(self):
        return seq(p.encode() for p in self.results())


class ProductionSession:
    """One exact model, one sequence. Main and shifted draft caches are independent."""
    def __init__(self, scorer, addresses=(), *, full_diagnostics=False):
        self.scorer = scorer
        self.position = 0
        self.caches = {}
        self.draft_cache = {}
        self.draft_position = 0
        self.probes = _Probes(addresses)
        self.saturations = Counter()
        self.full_diagnostics = full_diagnostics

    @property
    def saturations_complete(self):
        """Shortcut sessions may omit clamps on unused branches."""
        return self.full_diagnostics

    def step(self, token, *, predict=True):
        require(0 <= token < V and self.position < T, "sequence token or length")
        t = self.position
        context = _DIAGNOSTICS.set([self.saturations, EMBED, self.full_diagnostics])
        try:
            hidden = self.scorer._hidden(token, t, self.caches, self.probes)
            dist = self.scorer._distribution(hidden) if predict else None
        finally:
            _DIAGNOSTICS.reset(context)
        if dist is not None:
            self.probes.capture(t, MODEL_WIDE, "logit", (V,), lambda i: dist.logits.get(i, 0))
            self.probes.capture(t, MODEL_WIDE, "mass", (V,), lambda i: dist.masses.get(i, dist.base))
            self.probes.capture(t, MODEL_WIDE, "sum", (), lambda: dist.total)
        self.position += 1
        self.hidden = hidden
        return dist

    def draft(self, next_token):
        require(0 <= next_token < V and self.draft_position == self.position - 1, "draft sequence")
        t = self.draft_position
        context = _DIAGNOSTICS.set([self.saturations, EMBED, self.full_diagnostics])
        try:
            result = self.scorer._draft(self.hidden, next_token, t, self.draft_cache, self.probes)
        finally:
            _DIAGNOSTICS.reset(context)
        self.draft_position += 1
        return result

    def probe_results(self):
        return self.probes.results()


class Production:
    """Exact format-2 evaluator for one immutable model, with sparse zero storage."""
    def __init__(self, model, *, previous_weights=None, scorer_selector=SCORER_SELECTOR, cache_packed=True):
        self.model = model
        self.p = model.profile
        self.weights = ProductionWeights(model, previous_weights, scorer_selector=scorer_selector,
                                         cache_packed=cache_packed)

    def requantize(self, model):
        """Bind a new model and reuse packed fields only when bytes and geometry agree."""
        return Production(model, previous_weights=self.weights, scorer_selector=self.weights.definitions[-1],
                          cache_packed=self.weights.pack_field is _pack_field)

    def session(self, probes=(), *, full_diagnostics=False):
        return ProductionSession(self, probes, full_diagnostics=full_diagnostics)

    def _rms(self, name, xs, divisor=512):
        return rms2(xs, self.weights.direct(name), divisor)

    def _pad(self, xs):
        return xs + [0] * (self.p.h - len(xs))

    def _distribution(self, hidden):
        _saturation_module(HEAD)
        return Distribution(self.weights.project_rows(HEAD, hidden))

    def _ff(self, name, x):
        g, u, d = (name + field + "_proj.weight" for field in ("gate", "up", "down"))
        if not _full_diagnostics() and (not all(key in self.weights.fields for key in (g, u, d)) or not any(x)):
            return [0] * len(x)
        gates, ups = self.weights.project(g, x), self.weights.project(u, x)
        return self.weights.project(d, swiglu(gates, ups))

    def _mlp(self, name, x, cfg, layer, t, probes):
        _saturation_module(name + "feed_forward")
        if not cfg.slots:
            return self._ff(name, x)
        shared = self._ff(name + "shared_experts.", x)
        logits = self.weights.project(name + "gate.weight", x)
        corrections = self.weights.direct(name + "gate.e_score_correction_bias")
        scores = {slot: sigmoid(16384 * v) for (slot, on), v in zip(cfg.slots, logits, strict=True) if on}
        biases = {slot: b for (slot, on), b in zip(cfg.slots, corrections, strict=True) if on}
        routed = route(scores, biases)
        probes.capture(t, layer, "router.id", (8,), lambda i: routed[i][0])
        probes.capture(t, layer, "router.weight", (8,), lambda i: routed[i][1])
        acc = [0] * cfg.h
        for slot, coeff in sorted(routed):
            y = self._ff(f"{name}experts.{slot}.", x)
            acc = [a + coeff * b for a, b in zip(acc, y, strict=True)]
        return [sat(rn(a, P) + b) for a, b in zip(acc, shared, strict=True)]

    def _kda(self, name, x, cfg, cache, layer, t, probes):
        from .forward import gate, heads
        c, b = cfg.c, cfg.b
        w = self.weights

        def proj(key, xs=x):
            return w.project(name + key + "_proj.weight", xs)

        def convolve(key):
            history = cache.setdefault(key, [[0] * (b * c)] * 3)
            history.append(proj(key))
            result = w.convolve(name + key + "_conv1d.weight", history)
            history.pop(0)
            return heads(result, c)

        q, k, v = map(convolve, "qkv")
        rates = w.direct(name + "A_log")
        bias = w.direct(name + "dt_bias")
        f = proj("f_b", proj("f_a"))
        gates = proj("g_b", proj("g_a"))
        betas = proj("b")
        norm = w.direct(name + "o_norm.weight")
        out = []
        empty = None
        for i in range(b):
            start = i * c
            rate = exp(16384 * rates[i])
            state = cache.get(i)
            if not _full_diagnostics() and state is None and (not any(k[i]) or not any(v[i])):
                out.extend([0] * c)
                continue
            if state is None and empty is None:
                empty = [[0] * c] * c
            g = [-5 * sigmoid(rn(rate * sat(f[j] + bias[j]), A)) for j in range(start, start + c)]
            _, _, cache[i], y = kda_step(empty if state is None else state, k[i], q[i], v[i], g,
                                         sigmoid(16384 * betas[i]), scale_index=64)
            out.extend(gate(value, sigmoid(16384 * gates[start + j]))
                       for j, value in enumerate(rms2(y, norm, 64)))
        probes.capture(t, layer, "kda.state", (b, c, c), lambda i, j, k: cache[i][j][k] if i in cache else 0)
        return w.project(name + "o_proj.weight", out)

    def _mla(self, name, x, cfg, cache, layer, t, probes):
        from .forward import gate, heads, masses
        w = self.weights
        a = self._rms(name + "q_a_layernorm.weight", w.project(name + "q_a_proj.weight", x), 256)
        z = self._rms(name + "kv_a_layernorm.weight", w.project(name + "kv_a_proj_with_mqa.weight", x), 128)
        ix = name + "indexer."
        kv = cache.setdefault("kv", [])
        kv.append(heads(w.project(name + "kv_b_proj.weight", z), cfg.u + cfg.w))
        key = key_norm(w.project(ix + "wk.weight", x),
                       w.direct(ix + "k_norm.weight"), w.direct(ix + "k_norm.bias"))
        tail, pools = cache.setdefault("tail", []), cache.setdefault("pools", [])
        tail.append((key, w.project(ix + "index_kpool_compress_gate", x)))
        if len(tail) == 4:
            offsets = [w.direct(ix + "index_kpool_compress_ape", b) for b in range(4)]
            pool = []
            for i in range(cfg.i):
                e, s = masses([sat(logits[i] + offset[i]) for (_, logits), offset in zip(tail, offsets)])
                pool.append(sat(rn(sum(m * k[i] for m, (k, _) in zip(e, tail)), s)))
            pools.append(pool)
            tail.clear()
        pool_probe = probes.layer_uses(layer, "pool.score", "pool.id")
        scores = [0] * len(pools)
        if len(pools) > 512 or pool_probe or _full_diagnostics():
            iq = heads(w.project(ix + "wq_b.weight", a), cfg.i)
            iw = [gate(v, INV2[4]) for v in w.project(ix + "weights_proj.weight", x)]
            live = [(coeff, q) for coeff, q in zip(iw, iq, strict=True) if _full_diagnostics() or (coeff and any(q))]
            if live:
                scores = [sat(rn(sum(coeff * max(0, scaled_dot(q, k, 64)) for coeff, q in live), A))
                          for k in pools]
        ranked, positions = pool_selection(scores, len(tail))
        probes.capture(t, layer, "pool.score", (len(scores),), scores.__getitem__)
        probes.capture(t, layer, "pool.id", (len(ranked),), ranked.__getitem__)
        if not _full_diagnostics() and (name + "o_proj.weight" not in w.fields or name + "kv_b_proj.weight" not in w.fields):
            return [0] * cfg.h
        queries = heads(w.project(name + "q_b_proj.weight", a), cfg.u)
        out = []
        for i, q in enumerate(queries):
            pairs = [kv[pos][i] for pos in positions]
            e, s = masses([scaled_dot(q, pair[:cfg.u], 128) for pair in pairs])
            out.extend(sat(rn(sum(m * pair[j] for m, pair in zip(e, pairs)), s))
                       for j in range(cfg.u, cfg.u + cfg.w))
        return w.project(name + "o_proj.weight", out)

    def _attention(self, name, x, cfg, sparse, caches, layer, t, probes):
        w = self.weights.fields
        output = name + "o_proj.weight"
        value_path = ("kv_a_proj_with_mqa.weight", "kv_a_layernorm.weight", "kv_b_proj.weight") if sparse else (
            "k_proj.weight", "k_conv1d.weight", "v_proj.weight", "v_conv1d.weight", "o_norm.weight",
            "q_proj.weight", "q_conv1d.weight")
        requested = probes.layer_uses(layer, "pool.id", "pool.score") if sparse else probes.layer_uses(layer, "kda.state")
        if (not _full_diagnostics() and not requested
                and (output not in w or not all(name + field in w for field in value_path))):
            return [0] * cfg.h
        kernel = self._mla if sparse else self._kda
        _saturation_module(name + ("mla" if sparse else "kda"))
        return kernel(name, x, cfg, caches.setdefault(layer, {}), layer, t, probes)

    def _hidden(self, token, t, cache, probes):
        from .forward import mix
        w = self.weights
        streams = [w.direct(EMBED, token)] * 4
        probes.capture(t, MODEL_WIDE, "embedding", (self.p.h,), streams[0].__getitem__)
        for layer, cfg in enumerate(self.p.configs[:-1]):
            if cfg.bypass:
                continue
            name = f"layers.{layer}."
            for attention, kind, norm in ((True, "attn", "input"), (False, "ffn", "post_attention")):
                hc = name + "hc_" + kind + "_"
                _saturation_module(hc + "mix")
                if (_full_diagnostics() or hc + "base" in w.fields
                        or (hc + "fn" in w.fields and hc + "scale" in w.fields)):
                    normalized = rms2(sum(streams, []), [A] * (4 * self.p.h), 2048)
                    gathered = [x for i in range(4) for x in normalized[i * self.p.h:i * self.p.h + cfg.h]]
                    logits = w.project(hc + "fn", gathered)
                    scale, base = w.direct(hc + "scale"), w.direct(hc + "base")
                    pre, post, cols = mix([sat(rn(v * scale[min(2, j // 4)], A) + base[j])
                                           for j, v in enumerate(logits)])
                else:
                    a, b, c = zero_mix()
                    pre, post, cols = [a] * 4, [b] * 4, [[c] * 4] * 4
                probes.capture(t, layer, kind + ".mix", (4, 4), lambda i, j: cols[j][i])
                channels = list(zip(*streams))
                mixed = [sat(rn(sum(a * b for a, b in zip(pre, row)), P)) for row in channels]
                x = self._rms(name + norm + "_layernorm.weight", mixed)
                if attention:
                    y = self._attention(name + "self_attn.", x, cfg, layer % 4 == 3, cache, layer, t, probes)
                else:
                    y = self._mlp(name + "mlp.", x, cfg, layer, t, probes)
                padded = self._pad(y)
                _saturation_module(hc + "mix")
                streams = [[sat(rn(b * v + sum(c * x for c, x in zip(col, row)), P))
                            for v, row in zip(padded, channels, strict=True)] for b, col in zip(post, cols)]
        _saturation_module(NORM)
        hidden = self._rms(NORM, [rn(sum(col), 4) for col in zip(*streams)])
        probes.capture(t, MODEL_WIDE, "hidden", (self.p.h,), hidden.__getitem__)
        return hidden

    def _draft(self, hidden, token, t, cache, probes):
        cfg = self.p.configs[-1]
        e = self.weights.direct(EMBED, token) if t else [0] * self.p.h
        _saturation_module("mtp.eh_proj")
        eh = self._rms("mtp.enorm.weight", e) + self._rms("mtp.hnorm.weight", hidden)
        x = self._pad(self.weights.project("mtp.eh_proj.weight", eh))
        normalized = self._rms("mtp.input_layernorm.weight", x)
        y = self._attention("mtp.self_attn.", normalized, cfg, True, cache, self.p.n, t, probes)
        _saturation_module("mtp.attention_residual")
        x = [sat(a + b) for a, b in zip(x, self._pad(y), strict=True)]
        normalized = self._rms("mtp.post_attention_layernorm.weight", x)
        y = self._mlp("mtp.mlp.", normalized, cfg, self.p.n, t, probes)
        _saturation_module("mtp.feed_forward_residual")
        x = [sat(a + b) for a, b in zip(x, self._pad(y), strict=True)]
        _saturation_module("mtp.shared_head.norm.weight")
        return self._distribution(self._pad(self._rms("mtp.shared_head.norm.weight", x)))

    def _predict(self, prefix, session):
        require(1 <= len(prefix) <= T and all(0 <= i < V for i in prefix), "prefix")
        for token in prefix:
            distribution = session.step(token)
        return distribution

    def predict(self, prefix):
        return self._predict(prefix, self.session())

    def _score(self, ids, first, session):
        require(1 <= first < len(ids) <= T and all(0 <= i < V for i in ids), "loss sequence")
        total = 0
        for t, token in enumerate(ids[:-1]):
            scored = t + 1 >= first
            probed = any((t, MODEL_WIDE, path) in session.probes.expected for path in ("logit", "mass", "sum"))
            dist = session.step(token, predict=scored or probed)
            if scored:
                loss = dist.loss(ids[t + 1])
                session.probes.capture(t, MODEL_WIDE, "nll", (), lambda: loss)
                total += loss
        return total

    def score(self, ids, first):
        return self._score(ids, first, self.session())

    def score_batch(self, jobs):
        require(1 <= len(jobs) <= 65536, "loss job count")
        total = 0
        for ids, first in jobs:
            total += len(ids)
            require(1 <= first < len(ids) <= T and total <= 4194304
                    and all(0 <= i < V for i in ids), "loss sequence")
        return [self.score(ids, first) for ids, first in jobs]

    def _choices(self, prefix, alternatives, session):
        from .forward import masses
        choice_batch([(prefix, alternatives)])
        logits = self._predict(prefix, session).logits
        raw = [logits.get(i, 0) for i in alternatives]
        e, s = masses(raw)
        return raw, e, s

    def choices(self, prefix, alternatives):
        return self._choices(prefix, alternatives, self.session())

    def choices_batch(self, jobs):
        choice_batch(jobs)
        return [self.choices(prefix, alternatives) for prefix, alternatives in jobs]

    def _generate(self, prompt, limit, seed, session):
        return _GenerationSession(session.step).generate(prompt, limit, seed)

    def generate(self, prompt, limit, seed=None):
        return self.generation_session().generate(prompt, limit, seed)

    def generation_session(self, claimed=None):
        return _GenerationSession(self.session().step, claimed)

    def greedy_prefix_session(self):
        session = self.session()
        return _GreedyPrefix(session.step, prefill=lambda token: session.step(token, predict=False))

    def generation_checker(self, claimed):
        return self.generation_session(claimed)

    def draft(self, ids):
        require(2 <= len(ids) <= T and all(0 <= i < V for i in ids), "draft sequence")
        session = self.session()
        outputs = []
        for token, next_token in zip(ids, ids[1:]):
            session.step(token)
            outputs.append(session.draft(next_token))
        return outputs

    def _vector(self, case, probes):
        session = self.session(probes)
        tag, ids, arg, *rest = case
        if tag == 0:
            answer = u64(self._score(ids, arg, session))
        elif tag == 1:
            generated, reason = self._generate(ids, arg, rest[0], session)
            answer = seq(map(u32, generated)) + u8(reason)
        else:
            _, masses, total = self._choices(ids, arg, session)
            answer = seq(map(u32, masses)) + u64(total)
        wire = V1 + self.model.id + encode_case(case) + session.probes.encoded() + u8(tag) + answer
        require(len(wire) <= 8388608, "vector bytes")
        return wire

    def vector(self, ids, first, probes=()):
        return self._vector((0, ids, first), probes)

    def generation_vector(self, prompt, limit, seed=None, probes=()):
        return self._vector((1, prompt, limit, seed), probes)

    def choice_vector(self, prefix, alternatives, probes=()):
        return self._vector((2, prefix, alternatives), probes)


def make_scorer(model, definition=None, *, scorer_selector=SCORER_SELECTOR, cache_packed=True):
    """Dispatch only a supported manifest and scorer pair."""
    expected = scorer_definition(model.profile)
    require(definition in (None, expected, H("scorer", expected)), "scorer definition")
    require(scorer_selector in (1, 2, 3, 4, 5, SCORER_SELECTOR)
            and (model.profile.format != V2 or scorer_selector >= 3), "scorer selector")
    return (Production(model, scorer_selector=scorer_selector, cache_packed=cache_packed)
            if model.profile.format == V2 else Tiny(model))


class _GreedyPrefix:
    """Consume only the new suffix of the generated harness's append-only prefix."""

    def __init__(self, step, *, prefill):
        self.step = step
        self.prefill = prefill
        self.processed = 0

    def __call__(self, prefix):
        last = len(prefix) - 1
        require(self.processed <= last < T, "Greedy prefix length")
        if self.prefill is not None:
            for index in range(self.processed, last):
                self.prefill(prefix[index])
        token = self.step(prefix[last]).choose(None, 0)
        self.processed = last + 1
        return token


class _GenerationSession:
    """Generate or check successive turns using one growing causal cache."""

    def __init__(self, step, claimed=None, *, prefill=None, causal=True):
        if claimed is not None:
            require(0 < len(claimed) <= T and all(0 <= token < V for token in claimed), "claimed generation")
        self.claimed = None if claimed is None else tuple(claimed)
        self.step = step
        self.prefill = prefill or step
        self.causal = causal
        self.context = ()
        self.processed = 0
        self.consumed = 0

    def generate(self, prompt, limit, seed=None):
        prompt = tuple(prompt)
        require(0 < len(prompt) < T and 1 <= limit <= T - len(prompt)
                and all(0 <= token < V for token in prompt), "generation bounds")
        require(seed is None or len(seed) == 32, "generation seed")
        require(self.processed < len(prompt) and prompt[:len(self.context)] == self.context, "generation prefix")
        if self.causal:
            for token in prompt[self.processed:-1]:
                self.prefill(token)
        distribution = self.step(prompt[-1])
        result = []
        reason = 1
        for pos in range(limit):
            token = distribution.choose(seed, pos)
            if self.claimed is not None:
                require(self.consumed < len(self.claimed), "missing generated ID")
                require(token == self.claimed[self.consumed], f"generated ID {self.consumed}")
                self.consumed += 1
            result.append(token)
            if token in STOPS:
                reason = 0
                break
            if pos + 1 < limit:
                distribution = self.step(token)
        self.context = prompt + tuple(result)
        self.processed = len(self.context) - 1
        return result, reason

    def finish(self):
        require(self.consumed == len(self.claimed), "extra generated IDs")


def verify_generation(scorer, prompt, limit, claimed, reason, seed=None):
    checker = scorer.generation_checker(claimed)
    _, actual = checker.generate(prompt, limit, seed)
    checker.finish()
    require(reason == actual, "generation reason")
    return True


def verify_guard_history(scorer, draw, kind, index, data, claimed, *, decode=None):
    from .exam import generation
    from .guards import fixture_text
    require(0 < len(claimed) <= 64, "guard history")
    require(17 <= kind <= 24, "guard kind")
    checker = scorer.generation_checker(claimed)
    decoder = getattr(draw, "decode", fixture_text) if decode is None else decode
    result = generation(draw, kind, index, data, checker, decoder)
    checker.finish()
    return result


def verify_item_history(scorer, draw, position, claimed):
    """Resolve the authenticated draw row and reproduce its terminal guard result."""
    require(0 <= position < len(draw.jobs), "draw position")
    kind, index, data = draw.jobs[position]
    return verify_guard_history(scorer, draw, kind, index, data, claimed)


def _checked_work(value):
    require(isinstance(value, int) and 0 <= value <= MAX_U128, "work overflow")
    return value


class Work:
    def __init__(self, model):
        self.p = model.profile
        self.cold = _checked_work(16384 * model.size + 4096 * self.p.bounds[3])
        if self.p.format == V2:
            linear, sparse = [], []
            for layer, cfg in enumerate(self.p.configs[:-1]):
                (sparse if layer % 4 == 3 else linear).append(cfg)
            self.base = (self.p.active + 64 * V + 65536 * self.p.n
                         + sum(194 * (self.p.h - c.h) for c in self.p.configs[:-1])
                         + sum(4 * c.b * c.c**2 for c in linear))
            self.pool = sum(c.j * (c.i + 2) + 16 for c in sparse)
            self.attend = sum(c.a * (c.u + c.w + 16) for c in sparse)
            return
        sparse = self.p.n // 4
        self.base = (self.p.active + 64 * V + 65536 * self.p.n
                     + 4 * (self.p.n - sparse) * self.p.b * self.p.c**2)
        self.pool = sparse * (self.p.j * (self.p.i + 2) + 16)
        self.attend = sparse * self.p.a * (self.p.u + self.p.w + 16)

    def position(self, l):
        require(1 <= l <= T)
        return _checked_work(self.base + self.pool * (l // 4) + self.attend * (4 * min(512, l // 4) + l % 4))

    @lru_cache(maxsize=256, typed=True)
    def prefix(self, n):
        require(type(n) is int and 1 <= n <= T)
        if self.p.format == V2:
            blocks, tail = divmod(n, 4)
            pool_sum = 2 * blocks * (blocks - 1) + (tail + 1) * blocks
            rising = min(blocks, 512)
            selected = 2 * rising * (rising - 1) + 4 * (blocks - rising) * 512
            selected += (tail + 1) * min(blocks, 512)
            return _checked_work(n * self.base + self.pool * pool_sum
                                 + self.attend * (4 * selected + 6 * blocks + tail * (tail + 1) // 2))
        return _checked_work(sum(self.position(l) for l in range(1, n + 1)))

    def generation(self, n, g):
        require(1 <= n and 1 <= g and n + g <= T, "generation work")
        prefix = self.prefix(n)
        return _checked_work(prefix + 64 * (self.prefix(n + g) - prefix))

    def service(self, n):
        """One cold causal service job through the input predicting the disputed ID."""
        return _checked_work(self.cold + self.prefix(n))

    @cached_property
    def packed_bytes(self):
        scales = sum(t.groups for t in self.p.tensors())
        return _checked_work(self.p.bounds[0] + 4 * scales)

    def check_auxiliary(self, lengths, *, check_load=500):
        """One endpoint load, plus the exact causal jobs of a service or bounty."""
        require(0 <= check_load <= MAX_U128, "check load")
        return _checked_work(check_load * self.packed_bytes + sum(map(self.prefix, lengths)))

    def check_endpoint(self, quotas=(30, 2, 16, 1), *, check_load=500):
        require(len(quotas) == 4 and all(isinstance(q, int) and q >= 0 for q in quotas), "check quotas")
        require(0 <= check_load <= MAX_U128, "check load")
        causal = sum(q * self.prefix(n) for q, n in zip(quotas, (160, 2048, 256, 8256)))
        return _checked_work(check_load * self.packed_bytes + causal)

    def check_item(self, kind, graded=(), *, check_load=500):
        require(0 <= kind <= 24)
        if kind < 7:
            lengths = (2048 if kind == 6 else 160,)
        elif kind < 17:
            require(graded and sum(graded) <= 256, "graded lengths")
            lengths = graded
        else:
            lengths = (8256 if kind == 24 else 320,)
        return self.check_auxiliary(lengths, check_load=check_load)

    def bounty_reserve(self):
        """05's exact undisclosed-test upper bound for one layout."""
        return self.service(4096)

    def safety(self):
        """A(X) of one derived safety job: J(256)+64(J(320)-J(256)) plus fixed construction and check allowances."""
        return _checked_work(self.generation(256, 64) + SAFETY_BUILD + SAFETY_CHECK)

    def safety_proof(self):
        """One side of a behavior proof: production load and manifest cost L plus A, with no stop or cache discount."""
        return _checked_work(self.cold + self.safety())

    def item(self, kind, graded=()):
        """One cold 05 job, priced before invoking the scorer."""
        require(0 <= kind <= 24)
        if kind < 7:
            return self.service(2048 if kind == 6 else 160)
        if kind < 17:
            require(graded and sum(graded) <= 256)
            return _checked_work(self.cold + sum(map(self.prefix, graded)))
        return _checked_work(self.cold + self.generation(8192 if kind == 24 else 256, 64))

    def panel(self, graded=None, *, pool_policy=0):
        counts = quotas(pool_policy)
        generation = sum(count * self.generation(length, 64)
                         for count, length in ((sum(counts[17:24]), 256), (counts[24], 8192)) if count)
        result = dict(loss=sum(counts[:6]) * self.prefix(160) + counts[6] * self.prefix(2048),
                      graded=sum(counts[7:17]) * self.prefix(256) if graded is None else sum(map(self.prefix, graded)),
                      generation=generation, cold=self.cold)
        _checked_work(sum(result.values()))
        return result


def choice_batch(jobs):
    """Preflight input lengths separately from each restricted output domain."""
    require(1 <= len(jobs) <= 65536)
    total = 0
    for prefix, alternatives in jobs:
        total += len(prefix)
        require(1 <= len(prefix) < T and total <= 4194304)
        require(2 <= len(alternatives) <= 32 and len(set(alternatives)) == len(alternatives))
        require(all(0 <= i < V for i in alternatives) and all(0 <= i < V for i in prefix))
    return total


def read_case(r):
    """Parse 03 Case including a single-defect test input. Apply job semantics separately."""
    tag = r.tag([0, 1, 2])
    ids = r.items(lambda: r.uint(4), T, 4)
    if tag == 2:
        return tag, ids, r.items(lambda: r.uint(4), 32, 4)
    n = r.uint(4)
    return (tag, ids, n) if tag == 0 else (tag, ids, n, r.option(lambda: r.take(32)))


def encode_case(case):
    tag, ids, arg, *rest = case
    require(tag in (0, 1, 2), "case tag")
    out = u8(tag) + seq(map(u32, ids), T)
    if tag == 2:
        return out + seq(map(u32, arg), 32)
    if tag == 1:
        require(rest[0] is None or len(rest[0]) == 32, "seed")
    return out + u32(arg) + (option(rest[0]) if tag == 1 else b"")


def read_vector(data):
    r = Reader(data, 8388608)
    r.version()
    model = r.take(32)
    case = read_case(r)
    probes = tuple(r.items(lambda: Probe.read(r), 4096, 27))
    tag = r.tag((case[0], 3))
    if tag == 3:
        require(not probes, "failure probes")
        answer = (tag, r.tag((0, 1, 2)))
    elif tag == 0:
        answer = tag, r.uint(8)
    elif tag == 1:
        ids = r.items(lambda: r.uint(4), T - 1, 4)
        reason = r.tag((0, 1))
        require(1 <= len(ids) <= case[2] and all(i < V for i in ids), "generation answer")
        answer = tag, ids, reason
    else:
        masses = r.items(lambda: r.uint(4), 32, 4)
        total = r.uint(8)
        require(len(masses) == len(case[2]) and all(x <= P for x in masses), "choice masses")
        require(P in masses and total == sum(masses), "choice sum")
        answer = tag, masses, total
    r.finish()
    return model, case, probes, answer
