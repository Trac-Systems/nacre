//! The nacre-tiny forward pass from spec 01 in f64, with the
//! float workbench's operations (`crates/nacre-model/src/forward`), restricted
//! to the trained parameter set, and exact analytic gradients.
//!
//! Untrained tensors keep their genesis value, zero:
//! - every mHC tensor (`hc_*`). With zero mixing logits each site collapses
//!   four equal streams with weight sigmoid(0)+1e-6 each and expands with
//!   post 1 and the uniform Sinkhorn matrix 0.24999976, so the four streams
//!   stay equal and each site is `x <- MIX x + f(rms(PRE x))`;
//! - the MoE routers and routed experts of layers 1..3. With a zero router
//!   the first eight experts are chosen with coefficient 0.3125 each, and a
//!   zero expert outputs zero, so the MoE output is the shared expert's;
//! - the MLA indexer. Sequences here have at most 2048 positions, so at
//!   most 512 complete pools exist and every position is attended;
//! - the MTP block, which does not enter the main logits.
//!
//! Trained: token embedding rows of the training inputs; per layer the
//! attention-site and FFN-site RMS gains; layers 0..2 KDA attention, layer
//! 3 MLA attention (without indexer); layer 0 dense SwiGLU, layers 1..3
//! shared-expert SwiGLU; the final RMS gain; the whole head, stored as one
//! row per training target plus one shared row for every other token (they
//! start equal at zero and receive identical per-row gradients, so they
//! stay equal under Adam).
#![allow(clippy::needless_range_loop, clippy::too_many_arguments, dead_code)]

pub const H: usize = 16;
pub const V: usize = 154_880;
pub const LAYERS: usize = 4;
const RMS_EPS: f64 = 1e-5;
const SMALL_EPS: f64 = 1e-6;
const KDA_HEADS: usize = 2;
const KDA_C: usize = 8;
const R: usize = KDA_HEADS * KDA_C;
const CONV: usize = 4;
const MLA_HEADS: usize = 2;
const MLA_U: usize = 8;
const MLA_W: usize = 8;
const MLA_Q: usize = 8;
const MLA_K: usize = 8;
const DENSE_WIDTH: usize = 48;
const EXPERT_WIDTH: usize = 16;
/// Longest sequence for which every MLA position is attended.
pub const MAX_DENSE: usize = 2048;

/// Collapse weight of four equal streams: 4 (sigmoid(0) + 1e-6) in binary32.
pub fn pre() -> f64 {
    4.0 * f64::from(0.5f32 + 1e-6f32)
}

/// Residual weight of the uniform Sinkhorn expansion: 4 x 0.24999976.
pub fn mix() -> f64 {
    4.0 * f64::from(0.249_999_76f32)
}

#[derive(Clone, Debug)]
pub struct Spec {
    pub name: String,
    pub shape: Vec<usize>,
    pub offset: usize,
    pub len: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Kda {
    q: usize,
    k: usize,
    v: usize,
    qc: usize,
    kc: usize,
    vc: usize,
    fa: usize,
    fb: usize,
    dtb: usize,
    alog: usize,
    bp: usize,
    ga: usize,
    gb: usize,
    onorm: usize,
    o: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Mla {
    qa: usize,
    qan: usize,
    qb: usize,
    kva: usize,
    kvan: usize,
    kvb: usize,
    o: usize,
}

#[derive(Clone, Copy, Debug)]
pub enum Attn {
    Kda(Kda),
    Mla(Mla),
}

#[derive(Clone, Copy, Debug)]
pub struct Mlp {
    gate: usize,
    up: usize,
    down: usize,
    width: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Layer {
    inorm: usize,
    pnorm: usize,
    attn: Attn,
    mlp: Mlp,
}

/// Token embedding rows and head rows are compact; see the module comment.
#[derive(Clone)]
pub struct Model {
    pub inputs: Vec<u32>,
    pub targets: Vec<u32>,
    pub specs: Vec<Spec>,
    pub data: Vec<f64>,
    row_in: Vec<u32>,
    row_out: Vec<u32>,
    embed: usize,
    head: usize,
    norm: usize,
    layers: Vec<Layer>,
}

/// Init kind per tensor: genesis zero, one, or N(0, var).
#[derive(Clone, Copy, Debug)]
pub enum Init {
    Zero,
    One,
    Normal(f64),
}

/// splitmix64 and Box-Muller: a seeded standard normal stream.
pub struct Normal(pub u64);

impl Normal {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn uniform(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64 + 1.0) / (1u64 << 53) as f64
    }

    pub fn sample(&mut self) -> f64 {
        let (u, v) = (self.uniform(), self.uniform());
        (-2.0 * u.ln()).sqrt() * (std::f64::consts::TAU * v).cos()
    }
}

/// Residual output projections get the usual 1/(2 n_layers) variance factor.
const RESIDUAL: f64 = 1.0 / (2.0 * LAYERS as f64);

impl Model {
    /// The trained tensors in a fixed order with their initializations.
    pub fn layout(inputs: usize, targets: usize) -> Vec<(String, Vec<usize>, Init)> {
        use Init::*;
        let mut t = vec![
            (
                "embed_tokens.weight".to_string(),
                vec![inputs, H],
                Normal(1.0),
            ),
            ("lm_head.weight".to_string(), vec![targets + 1, H], Zero),
            ("norm.weight".to_string(), vec![H], One),
        ];
        let fan = |n: usize| 1.0 / n as f64;
        for l in 0..LAYERS {
            let p = format!("layers.{l}");
            t.push((format!("{p}.input_layernorm.weight"), vec![H], One));
            t.push((format!("{p}.post_attention_layernorm.weight"), vec![H], One));
            let a = format!("{p}.self_attn");
            if l % 4 == 3 {
                t.extend([
                    (
                        format!("{a}.q_a_proj.weight"),
                        vec![MLA_Q, H],
                        Normal(fan(H)),
                    ),
                    (format!("{a}.q_a_layernorm.weight"), vec![MLA_Q], One),
                    (
                        format!("{a}.q_b_proj.weight"),
                        vec![MLA_HEADS * MLA_U, MLA_Q],
                        Normal(fan(MLA_Q)),
                    ),
                    (
                        format!("{a}.kv_a_proj_with_mqa.weight"),
                        vec![MLA_K, H],
                        Normal(fan(H)),
                    ),
                    (format!("{a}.kv_a_layernorm.weight"), vec![MLA_K], One),
                    (
                        format!("{a}.kv_b_proj.weight"),
                        vec![MLA_HEADS * (MLA_U + MLA_W), MLA_K],
                        Normal(fan(MLA_K)),
                    ),
                    (
                        format!("{a}.o_proj.weight"),
                        vec![H, MLA_HEADS * MLA_W],
                        Normal(fan(MLA_HEADS * MLA_W) * RESIDUAL),
                    ),
                ]);
            } else {
                t.extend([
                    (format!("{a}.q_proj.weight"), vec![R, H], Normal(fan(H))),
                    (format!("{a}.k_proj.weight"), vec![R, H], Normal(fan(H))),
                    (format!("{a}.v_proj.weight"), vec![R, H], Normal(fan(H))),
                    (
                        format!("{a}.q_conv1d.weight"),
                        vec![R, 1, CONV],
                        Normal(fan(CONV)),
                    ),
                    (
                        format!("{a}.k_conv1d.weight"),
                        vec![R, 1, CONV],
                        Normal(fan(CONV)),
                    ),
                    (
                        format!("{a}.v_conv1d.weight"),
                        vec![R, 1, CONV],
                        Normal(fan(CONV)),
                    ),
                    (
                        format!("{a}.f_a_proj.weight"),
                        vec![KDA_C, H],
                        Normal(fan(H)),
                    ),
                    (
                        format!("{a}.f_b_proj.weight"),
                        vec![R, KDA_C],
                        Normal(fan(KDA_C)),
                    ),
                    (format!("{a}.dt_bias"), vec![R], Zero),
                    (format!("{a}.A_log"), vec![KDA_HEADS], Zero),
                    (
                        format!("{a}.b_proj.weight"),
                        vec![KDA_HEADS, H],
                        Normal(fan(H)),
                    ),
                    (
                        format!("{a}.g_a_proj.weight"),
                        vec![KDA_C, H],
                        Normal(fan(H)),
                    ),
                    (
                        format!("{a}.g_b_proj.weight"),
                        vec![R, KDA_C],
                        Normal(fan(KDA_C)),
                    ),
                    (format!("{a}.o_norm.weight"), vec![KDA_C], One),
                    (
                        format!("{a}.o_proj.weight"),
                        vec![H, R],
                        Normal(fan(R) * RESIDUAL),
                    ),
                ]);
            }
            let (m, width) = if l < 1 {
                (format!("{p}.mlp"), DENSE_WIDTH)
            } else {
                (format!("{p}.mlp.shared_experts"), EXPERT_WIDTH)
            };
            t.extend([
                (
                    format!("{m}.gate_proj.weight"),
                    vec![width, H],
                    Normal(fan(H)),
                ),
                (
                    format!("{m}.up_proj.weight"),
                    vec![width, H],
                    Normal(fan(H)),
                ),
                (
                    format!("{m}.down_proj.weight"),
                    vec![H, width],
                    Normal(fan(width) * RESIDUAL),
                ),
            ]);
        }
        t
    }

    /// Seeded initialization. `inputs` and `targets` must be sorted and unique.
    pub fn init(inputs: Vec<u32>, targets: Vec<u32>, seed: u64) -> Self {
        let mut normal = Normal(seed);
        let layout = Self::layout(inputs.len(), targets.len());
        let mut data = Vec::new();
        let mut specs = Vec::new();
        for (name, shape, init) in layout {
            let len = shape.iter().product();
            let offset = data.len();
            for _ in 0..len {
                data.push(match init {
                    Init::Zero => 0.0,
                    Init::One => 1.0,
                    Init::Normal(var) => var.sqrt() * normal.sample(),
                });
            }
            specs.push(Spec {
                name,
                shape,
                offset,
                len,
            });
        }
        Self::from_parts(inputs, targets, specs, data)
    }

    pub fn from_parts(
        inputs: Vec<u32>,
        targets: Vec<u32>,
        specs: Vec<Spec>,
        data: Vec<f64>,
    ) -> Self {
        let at = |name: &str| {
            specs
                .iter()
                .find(|s| s.name == name)
                .unwrap_or_else(|| panic!("missing {name}"))
                .offset
        };
        let mut row_in = vec![u32::MAX; V];
        for (i, &x) in inputs.iter().enumerate() {
            row_in[x as usize] = i as u32;
        }
        let mut row_out = vec![targets.len() as u32; V];
        for (i, &y) in targets.iter().enumerate() {
            row_out[y as usize] = i as u32;
        }
        let layers = (0..LAYERS)
            .map(|l| {
                let p = format!("layers.{l}");
                let a = |s: &str| at(&format!("{p}.self_attn.{s}"));
                let attn = if l % 4 == 3 {
                    Attn::Mla(Mla {
                        qa: a("q_a_proj.weight"),
                        qan: a("q_a_layernorm.weight"),
                        qb: a("q_b_proj.weight"),
                        kva: a("kv_a_proj_with_mqa.weight"),
                        kvan: a("kv_a_layernorm.weight"),
                        kvb: a("kv_b_proj.weight"),
                        o: a("o_proj.weight"),
                    })
                } else {
                    Attn::Kda(Kda {
                        q: a("q_proj.weight"),
                        k: a("k_proj.weight"),
                        v: a("v_proj.weight"),
                        qc: a("q_conv1d.weight"),
                        kc: a("k_conv1d.weight"),
                        vc: a("v_conv1d.weight"),
                        fa: a("f_a_proj.weight"),
                        fb: a("f_b_proj.weight"),
                        dtb: a("dt_bias"),
                        alog: a("A_log"),
                        bp: a("b_proj.weight"),
                        ga: a("g_a_proj.weight"),
                        gb: a("g_b_proj.weight"),
                        onorm: a("o_norm.weight"),
                        o: a("o_proj.weight"),
                    })
                };
                let (m, width) = if l < 1 {
                    (format!("{p}.mlp"), DENSE_WIDTH)
                } else {
                    (format!("{p}.mlp.shared_experts"), EXPERT_WIDTH)
                };
                Layer {
                    inorm: at(&format!("{p}.input_layernorm.weight")),
                    pnorm: at(&format!("{p}.post_attention_layernorm.weight")),
                    attn,
                    mlp: Mlp {
                        gate: at(&format!("{m}.gate_proj.weight")),
                        up: at(&format!("{m}.up_proj.weight")),
                        down: at(&format!("{m}.down_proj.weight")),
                        width,
                    },
                }
            })
            .collect();
        Self {
            embed: at("embed_tokens.weight"),
            head: at("lm_head.weight"),
            norm: at("norm.weight"),
            inputs,
            targets,
            specs,
            data,
            row_in,
            row_out,
            layers,
        }
    }

    pub fn spec(&self, name: &str) -> &Spec {
        self.specs.iter().find(|s| s.name == name).unwrap()
    }

    pub fn tensor(&self, name: &str) -> &[f64] {
        let s = self.spec(name);
        &self.data[s.offset..s.offset + s.len]
    }

    /// Head row of a token in the full V-row head.
    pub fn head_row(&self, token: u32) -> &[f64] {
        let r = self.row_out[token as usize] as usize;
        &self.data[self.head + r * H..self.head + (r + 1) * H]
    }

    pub fn shared_rows(&self) -> f64 {
        (V - self.targets.len()) as f64
    }

    /// The same values after binary32 storage.
    pub fn stored(&self) -> Self {
        let mut copy = self.clone();
        for x in &mut copy.data {
            *x = f64::from(*x as f32);
        }
        copy
    }
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

fn silu(x: f64) -> f64 {
    x * sigmoid(x)
}

fn silu_grad(x: f64) -> f64 {
    let s = sigmoid(x);
    s * (1.0 + x * (1.0 - s))
}

fn dot(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn lin(w: &[f64], x: &[f64], out: &mut [f64]) {
    let n = x.len();
    for (o, row) in out.iter_mut().zip(w.chunks_exact(n)) {
        *o = dot(row, x);
    }
}

fn lin_back(w: &[f64], x: &[f64], dy: &[f64], dw: &mut [f64], dx: &mut [f64]) {
    let n = x.len();
    for (r, &d) in dy.iter().enumerate() {
        if d == 0.0 {
            continue;
        }
        let row = &w[r * n..(r + 1) * n];
        let drow = &mut dw[r * n..(r + 1) * n];
        for j in 0..n {
            drow[j] += d * x[j];
            dx[j] += d * row[j];
        }
    }
}

/// y = g * x / sqrt(mean_div(x^2) + eps); returns the scale.
fn rms(x: &[f64], g: &[f64], div: f64, y: &mut [f64]) -> f64 {
    let s = 1.0 / (dot(x, x) / div + RMS_EPS).sqrt();
    for i in 0..x.len() {
        y[i] = g[i] * x[i] * s;
    }
    s
}

fn rms_back(x: &[f64], s: f64, g: &[f64], div: f64, dy: &[f64], dg: &mut [f64], dx: &mut [f64]) {
    let mut acc = 0.0;
    for i in 0..x.len() {
        dg[i] += dy[i] * x[i] * s;
        acc += dy[i] * g[i] * x[i];
    }
    let c = s * s * s * acc / div;
    for i in 0..x.len() {
        dx[i] += s * dy[i] * g[i] - c * x[i];
    }
}

fn unit(x: &[f64], y: &mut [f64]) -> f64 {
    let s = 1.0 / (dot(x, x) + SMALL_EPS).sqrt();
    for i in 0..x.len() {
        y[i] = x[i] * s;
    }
    s
}

fn unit_back(x: &[f64], s: f64, dy: &[f64], dx: &mut [f64]) {
    let c = s * s * s * dot(dy, x);
    for i in 0..x.len() {
        dx[i] += s * dy[i] - c * x[i];
    }
}

/// Per-sequence activations of one KDA block.
struct KdaCache {
    proj: [Vec<[f64; R]>; 3],
    pre: [Vec<[f64; R]>; 3],
    fa: Vec<[f64; KDA_C]>,
    f: Vec<[f64; R]>,
    bz: Vec<[f64; KDA_HEADS]>,
    ga: Vec<[f64; KDA_C]>,
    gz: Vec<[f64; R]>,
    /// Per t and head: state before decay.
    prev: Vec<[[f64; KDA_C * KDA_C]; KDA_HEADS]>,
    sq: Vec<[f64; KDA_HEADS]>,
    sk: Vec<[f64; KDA_HEADS]>,
    sr: Vec<[f64; KDA_HEADS]>,
    read: Vec<[f64; R]>,
    heads: Vec<[f64; R]>,
}

fn kda_forward(m: &Model, a: &Kda, inputs: &[[f64; H]], out: &mut [[f64; H]]) -> KdaCache {
    let p = &m.data;
    let t_len = inputs.len();
    let w = |o: usize, n: usize| &p[o..o + n];
    let mut proj = [
        vec![[0.0; R]; t_len],
        vec![[0.0; R]; t_len],
        vec![[0.0; R]; t_len],
    ];
    let mut pre = proj.clone();
    let mut post = proj.clone();
    for (c, (o, k)) in [(a.q, a.qc), (a.k, a.kc), (a.v, a.vc)]
        .into_iter()
        .enumerate()
    {
        for t in 0..t_len {
            lin(w(o, R * H), &inputs[t], &mut proj[c][t]);
        }
        let kernel = w(k, R * CONV);
        for t in 0..t_len {
            for i in 0..R {
                let mut z = 0.0;
                for s in 0..CONV {
                    if let Some(pos) = (t + s).checked_sub(CONV - 1) {
                        z += kernel[i * CONV + s] * proj[c][pos][i];
                    }
                }
                pre[c][t][i] = z;
                post[c][t][i] = silu(z);
            }
        }
    }
    let rate: Vec<f64> = w(a.alog, KDA_HEADS).iter().map(|x| x.exp()).collect();
    let bias = w(a.dtb, R);
    let gain = w(a.onorm, KDA_C);
    let q_scale = 1.0 / (KDA_C as f64).sqrt();
    let mut cache = KdaCache {
        proj,
        pre,
        fa: vec![[0.0; KDA_C]; t_len],
        f: vec![[0.0; R]; t_len],
        bz: vec![[0.0; KDA_HEADS]; t_len],
        ga: vec![[0.0; KDA_C]; t_len],
        gz: vec![[0.0; R]; t_len],
        prev: vec![[[0.0; KDA_C * KDA_C]; KDA_HEADS]; t_len],
        sq: vec![[0.0; KDA_HEADS]; t_len],
        sk: vec![[0.0; KDA_HEADS]; t_len],
        sr: vec![[0.0; KDA_HEADS]; t_len],
        read: vec![[0.0; R]; t_len],
        heads: vec![[0.0; R]; t_len],
    };
    let mut state = [[0.0; KDA_C * KDA_C]; KDA_HEADS];
    for t in 0..t_len {
        let x = &inputs[t];
        lin(w(a.fa, KDA_C * H), x, &mut cache.fa[t]);
        lin(w(a.fb, R * KDA_C), &cache.fa[t].clone(), &mut cache.f[t]);
        lin(w(a.bp, KDA_HEADS * H), x, &mut cache.bz[t]);
        lin(w(a.ga, KDA_C * H), x, &mut cache.ga[t]);
        lin(w(a.gb, R * KDA_C), &cache.ga[t].clone(), &mut cache.gz[t]);
        cache.prev[t] = state;
        for b in 0..KDA_HEADS {
            let range = b * KDA_C..(b + 1) * KDA_C;
            let mut q = [0.0; KDA_C];
            let mut k = [0.0; KDA_C];
            cache.sq[t][b] = unit(&post[0][t][range.clone()], &mut q);
            for v in &mut q {
                *v *= q_scale;
            }
            cache.sk[t][b] = unit(&post[1][t][range.clone()], &mut k);
            let v = &post[2][t][range.clone()];
            let beta = sigmoid(cache.bz[t][b]);
            let s = &mut state[b];
            for i in 0..KDA_C {
                let u = rate[b] * (cache.f[t][b * KDA_C + i] + bias[b * KDA_C + i]);
                let decay = (-5.0 * sigmoid(u)).exp();
                for j in 0..KDA_C {
                    s[i * KDA_C + j] *= decay;
                }
            }
            let mut delta = [0.0; KDA_C];
            for j in 0..KDA_C {
                let mut mem = 0.0;
                for i in 0..KDA_C {
                    mem += k[i] * s[i * KDA_C + j];
                }
                delta[j] = (v[j] - mem) * beta;
            }
            for i in 0..KDA_C {
                for j in 0..KDA_C {
                    s[i * KDA_C + j] += k[i] * delta[j];
                }
            }
            let mut read = [0.0; KDA_C];
            for j in 0..KDA_C {
                let mut r = 0.0;
                for i in 0..KDA_C {
                    r += q[i] * s[i * KDA_C + j];
                }
                read[j] = r;
            }
            cache.read[t][range.clone()].copy_from_slice(&read);
            let mut normalized = [0.0; KDA_C];
            cache.sr[t][b] = rms(&read, gain, KDA_C as f64, &mut normalized);
            for j in 0..KDA_C {
                cache.heads[t][b * KDA_C + j] = normalized[j] * sigmoid(cache.gz[t][b * KDA_C + j]);
            }
        }
        lin(w(a.o, H * R), &cache.heads[t], &mut out[t]);
    }
    cache
}

fn kda_backward(
    m: &Model,
    a: &Kda,
    inputs: &[[f64; H]],
    c: &KdaCache,
    dy: &[[f64; H]],
    g: &mut [f64],
    din: &mut [[f64; H]],
) {
    let p = &m.data;
    let t_len = inputs.len();
    let rate: Vec<f64> = p[a.alog..a.alog + KDA_HEADS]
        .iter()
        .map(|x| x.exp())
        .collect();
    let bias = &p[a.dtb..a.dtb + R];
    let gain = &p[a.onorm..a.onorm + KDA_C];
    let q_scale = 1.0 / (KDA_C as f64).sqrt();
    let post = |ch: usize, t: usize, i: usize| silu(c.pre[ch][t][i]);
    let mut dpost = [
        vec![[0.0; R]; t_len],
        vec![[0.0; R]; t_len],
        vec![[0.0; R]; t_len],
    ];
    let mut df = vec![[0.0; R]; t_len];
    let mut dbz = vec![[0.0; KDA_HEADS]; t_len];
    let mut dgz = vec![[0.0; R]; t_len];
    let mut drate = [0.0; KDA_HEADS];
    let mut dheads = vec![[0.0; R]; t_len];
    {
        let (wo, _) = (&p[a.o..a.o + H * R], ());
        let mut dwo = vec![0.0; H * R];
        for t in 0..t_len {
            lin_back(wo, &c.heads[t], &dy[t], &mut dwo, &mut dheads[t]);
        }
        for (x, d) in g[a.o..a.o + H * R].iter_mut().zip(dwo) {
            *x += d;
        }
    }
    let mut dgain = [0.0; KDA_C];
    for b in 0..KDA_HEADS {
        let mut ds = [0.0; KDA_C * KDA_C];
        for t in (0..t_len).rev() {
            let range = b * KDA_C..(b + 1) * KDA_C;
            // Recompute this step's head quantities.
            let mut qn = [0.0; KDA_C];
            let mut k = [0.0; KDA_C];
            let qraw: Vec<f64> = range.clone().map(|i| post(0, t, i)).collect();
            let kraw: Vec<f64> = range.clone().map(|i| post(1, t, i)).collect();
            let v: Vec<f64> = range.clone().map(|i| post(2, t, i)).collect();
            unit(&qraw, &mut qn);
            unit(&kraw, &mut k);
            let q: Vec<f64> = qn.iter().map(|x| x * q_scale).collect();
            let beta = sigmoid(c.bz[t][b]);
            let prev = &c.prev[t][b];
            let mut decay = [0.0; KDA_C];
            let mut u = [0.0; KDA_C];
            for i in 0..KDA_C {
                u[i] = rate[b] * (c.f[t][b * KDA_C + i] + bias[b * KDA_C + i]);
                decay[i] = (-5.0 * sigmoid(u[i])).exp();
            }
            let mut sd = [0.0; KDA_C * KDA_C];
            for i in 0..KDA_C {
                for j in 0..KDA_C {
                    sd[i * KDA_C + j] = decay[i] * prev[i * KDA_C + j];
                }
            }
            let mut mem = [0.0; KDA_C];
            let mut delta = [0.0; KDA_C];
            for j in 0..KDA_C {
                for i in 0..KDA_C {
                    mem[j] += k[i] * sd[i * KDA_C + j];
                }
                delta[j] = (v[j] - mem[j]) * beta;
            }
            let mut s = sd;
            for i in 0..KDA_C {
                for j in 0..KDA_C {
                    s[i * KDA_C + j] += k[i] * delta[j];
                }
            }
            let read = &c.read[t][range.clone()];
            let mut normalized = [0.0; KDA_C];
            rms(read, gain, KDA_C as f64, &mut normalized);
            // heads = normalized * sigmoid(gz)
            let mut dnorm = [0.0; KDA_C];
            for j in 0..KDA_C {
                let og = sigmoid(c.gz[t][b * KDA_C + j]);
                let dout = dheads[t][b * KDA_C + j];
                dnorm[j] = dout * og;
                dgz[t][b * KDA_C + j] = dout * normalized[j] * og * (1.0 - og);
            }
            let mut dread = [0.0; KDA_C];
            rms_back(
                read,
                c.sr[t][b],
                gain,
                KDA_C as f64,
                &dnorm,
                &mut dgain,
                &mut dread,
            );
            // read_j = sum_i q_i S_ij
            let mut dq = [0.0; KDA_C];
            for i in 0..KDA_C {
                for j in 0..KDA_C {
                    ds[i * KDA_C + j] += q[i] * dread[j];
                    dq[i] += dread[j] * s[i * KDA_C + j];
                }
            }
            // S = Sd + k delta^T
            let mut dk = [0.0; KDA_C];
            let mut ddelta = [0.0; KDA_C];
            for i in 0..KDA_C {
                for j in 0..KDA_C {
                    dk[i] += ds[i * KDA_C + j] * delta[j];
                    ddelta[j] += ds[i * KDA_C + j] * k[i];
                }
            }
            let mut dsd = ds;
            // delta = (v - mem) beta
            let mut dv = [0.0; KDA_C];
            let mut dbeta = 0.0;
            let mut dmem = [0.0; KDA_C];
            for j in 0..KDA_C {
                dv[j] = ddelta[j] * beta;
                dmem[j] = -ddelta[j] * beta;
                dbeta += ddelta[j] * (v[j] - mem[j]);
            }
            // mem_j = sum_i k_i Sd_ij
            for i in 0..KDA_C {
                for j in 0..KDA_C {
                    dk[i] += dmem[j] * sd[i * KDA_C + j];
                    dsd[i * KDA_C + j] += k[i] * dmem[j];
                }
            }
            // Sd = decay (rows) * prev
            let mut next = [0.0; KDA_C * KDA_C];
            for i in 0..KDA_C {
                let mut ddecay = 0.0;
                for j in 0..KDA_C {
                    ddecay += dsd[i * KDA_C + j] * prev[i * KDA_C + j];
                    next[i * KDA_C + j] = decay[i] * dsd[i * KDA_C + j];
                }
                let dg = ddecay * decay[i];
                let su = sigmoid(u[i]);
                let du = dg * -5.0 * su * (1.0 - su);
                df[t][b * KDA_C + i] += du * rate[b];
                g[a.dtb + b * KDA_C + i] += du * rate[b];
                drate[b] += du * (c.f[t][b * KDA_C + i] + bias[b * KDA_C + i]);
            }
            ds = next;
            dbz[t][b] = dbeta * beta * (1.0 - beta);
            // q = unit(qraw) * scale, k = unit(kraw), v = vraw
            let dqn: Vec<f64> = dq.iter().map(|x| x * q_scale).collect();
            let mut dqraw = [0.0; KDA_C];
            let sq = c.sq[t][b];
            unit_back(&qraw, sq, &dqn, &mut dqraw);
            let mut dkraw = [0.0; KDA_C];
            unit_back(&kraw, c.sk[t][b], &dk, &mut dkraw);
            for i in 0..KDA_C {
                dpost[0][t][b * KDA_C + i] += dqraw[i];
                dpost[1][t][b * KDA_C + i] += dkraw[i];
                dpost[2][t][b * KDA_C + i] += dv[i];
            }
        }
    }
    for i in 0..KDA_C {
        g[a.onorm + i] += dgain[i];
    }
    for b in 0..KDA_HEADS {
        g[a.alog + b] += drate[b] * rate[b];
    }
    // Gate, forget and beta projections.
    let mut tmp = vec![0.0; R * KDA_C];
    let mut tmp2 = vec![0.0; KDA_C * H];
    let mut tmp3 = vec![0.0; KDA_HEADS * H];
    let mut tmp4 = vec![0.0; R * KDA_C];
    let mut tmp5 = vec![0.0; KDA_C * H];
    for t in 0..t_len {
        let mut dga = [0.0; KDA_C];
        lin_back(
            &p[a.gb..a.gb + R * KDA_C],
            &c.ga[t],
            &dgz[t],
            &mut tmp,
            &mut dga,
        );
        lin_back(
            &p[a.ga..a.ga + KDA_C * H],
            &inputs[t],
            &dga,
            &mut tmp2,
            &mut din[t],
        );
        let mut dfa = [0.0; KDA_C];
        lin_back(
            &p[a.fb..a.fb + R * KDA_C],
            &c.fa[t],
            &df[t],
            &mut tmp4,
            &mut dfa,
        );
        lin_back(
            &p[a.fa..a.fa + KDA_C * H],
            &inputs[t],
            &dfa,
            &mut tmp5,
            &mut din[t],
        );
        lin_back(
            &p[a.bp..a.bp + KDA_HEADS * H],
            &inputs[t],
            &dbz[t],
            &mut tmp3,
            &mut din[t],
        );
    }
    for (o, d) in [
        (a.gb, &tmp),
        (a.ga, &tmp2),
        (a.bp, &tmp3),
        (a.fb, &tmp4),
        (a.fa, &tmp5),
    ] {
        for (x, v) in g[o..o + d.len()].iter_mut().zip(d.iter()) {
            *x += v;
        }
    }
    // Convolutions and q, k, v projections.
    for (ch, (o, k)) in [(a.q, a.qc), (a.k, a.kc), (a.v, a.vc)]
        .into_iter()
        .enumerate()
    {
        let kernel = &p[k..k + R * CONV];
        let mut dkernel = vec![0.0; R * CONV];
        let mut dproj = vec![[0.0; R]; t_len];
        for t in 0..t_len {
            for i in 0..R {
                let dz = dpost[ch][t][i] * silu_grad(c.pre[ch][t][i]);
                if dz == 0.0 {
                    continue;
                }
                for s in 0..CONV {
                    if let Some(pos) = (t + s).checked_sub(CONV - 1) {
                        dkernel[i * CONV + s] += dz * c.proj[ch][pos][i];
                        dproj[pos][i] += dz * kernel[i * CONV + s];
                    }
                }
            }
        }
        let mut dw = vec![0.0; R * H];
        for t in 0..t_len {
            lin_back(
                &p[o..o + R * H],
                &inputs[t],
                &dproj[t],
                &mut dw,
                &mut din[t],
            );
        }
        for (x, v) in g[k..k + R * CONV].iter_mut().zip(dkernel) {
            *x += v;
        }
        for (x, v) in g[o..o + R * H].iter_mut().zip(dw) {
            *x += v;
        }
    }
}

struct MlaCache {
    qa: Vec<[f64; MLA_Q]>,
    sa: Vec<f64>,
    a: Vec<[f64; MLA_Q]>,
    za: Vec<[f64; MLA_K]>,
    sz: Vec<f64>,
    z: Vec<[f64; MLA_K]>,
    q: Vec<[f64; MLA_HEADS * MLA_U]>,
    kv: Vec<[f64; MLA_HEADS * (MLA_U + MLA_W)]>,
    /// Attention probabilities per t and head over positions 0..=t.
    alpha: Vec<[Vec<f64>; MLA_HEADS]>,
    heads: Vec<[f64; MLA_HEADS * MLA_W]>,
}

const STRIDE: usize = MLA_U + MLA_W;

fn mla_forward(m: &Model, a: &Mla, inputs: &[[f64; H]], out: &mut [[f64; H]]) -> MlaCache {
    let p = &m.data;
    let t_len = inputs.len();
    assert!(
        t_len <= MAX_DENSE,
        "sequence longer than the dense MLA range"
    );
    let mut c = MlaCache {
        qa: vec![[0.0; MLA_Q]; t_len],
        sa: vec![0.0; t_len],
        a: vec![[0.0; MLA_Q]; t_len],
        za: vec![[0.0; MLA_K]; t_len],
        sz: vec![0.0; t_len],
        z: vec![[0.0; MLA_K]; t_len],
        q: vec![[0.0; MLA_HEADS * MLA_U]; t_len],
        kv: vec![[0.0; MLA_HEADS * STRIDE]; t_len],
        alpha: Vec::with_capacity(t_len),
        heads: vec![[0.0; MLA_HEADS * MLA_W]; t_len],
    };
    let scale = 1.0 / (MLA_U as f64).sqrt();
    for t in 0..t_len {
        let x = &inputs[t];
        lin(&p[a.qa..a.qa + MLA_Q * H], x, &mut c.qa[t]);
        let qa = c.qa[t];
        c.sa[t] = rms(&qa, &p[a.qan..a.qan + MLA_Q], MLA_Q as f64, &mut c.a[t]);
        lin(&p[a.kva..a.kva + MLA_K * H], x, &mut c.za[t]);
        let za = c.za[t];
        c.sz[t] = rms(&za, &p[a.kvan..a.kvan + MLA_K], MLA_K as f64, &mut c.z[t]);
        let av = c.a[t];
        lin(&p[a.qb..a.qb + MLA_HEADS * MLA_U * MLA_Q], &av, &mut c.q[t]);
        let zv = c.z[t];
        lin(
            &p[a.kvb..a.kvb + MLA_HEADS * STRIDE * MLA_K],
            &zv,
            &mut c.kv[t],
        );
        let mut alphas: [Vec<f64>; MLA_HEADS] = Default::default();
        for h in 0..MLA_HEADS {
            let query = &c.q[t][h * MLA_U..(h + 1) * MLA_U];
            let off = h * STRIDE;
            let mut scores: Vec<f64> = (0..=t)
                .map(|s| dot(query, &c.kv[s][off..off + MLA_U]) * scale)
                .collect();
            let max = scores.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let mut sum = 0.0;
            for v in &mut scores {
                *v = (*v - max).exp();
                sum += *v;
            }
            for v in &mut scores {
                *v /= sum;
            }
            for j in 0..MLA_W {
                c.heads[t][h * MLA_W + j] =
                    (0..=t).map(|s| scores[s] * c.kv[s][off + MLA_U + j]).sum();
            }
            alphas[h] = scores;
        }
        c.alpha.push(alphas);
        lin(
            &p[a.o..a.o + H * MLA_HEADS * MLA_W],
            &c.heads[t],
            &mut out[t],
        );
    }
    c
}

fn mla_backward(
    m: &Model,
    a: &Mla,
    inputs: &[[f64; H]],
    c: &MlaCache,
    dy: &[[f64; H]],
    g: &mut [f64],
    din: &mut [[f64; H]],
) {
    let p = &m.data;
    let t_len = inputs.len();
    let scale = 1.0 / (MLA_U as f64).sqrt();
    let mut dheads = vec![[0.0; MLA_HEADS * MLA_W]; t_len];
    let mut dwo = vec![0.0; H * MLA_HEADS * MLA_W];
    for t in 0..t_len {
        lin_back(
            &p[a.o..a.o + dwo.len()],
            &c.heads[t],
            &dy[t],
            &mut dwo,
            &mut dheads[t],
        );
    }
    let mut dq = vec![[0.0; MLA_HEADS * MLA_U]; t_len];
    let mut dkv = vec![[0.0; MLA_HEADS * STRIDE]; t_len];
    for t in 0..t_len {
        for h in 0..MLA_HEADS {
            let off = h * STRIDE;
            let dh = &dheads[t][h * MLA_W..(h + 1) * MLA_W];
            let alpha = &c.alpha[t][h];
            let mut dalpha = vec![0.0; t + 1];
            let mut weighted = 0.0;
            for s in 0..=t {
                let val = &c.kv[s][off + MLA_U..off + STRIDE];
                dalpha[s] = dot(dh, val);
                weighted += alpha[s] * dalpha[s];
                for j in 0..MLA_W {
                    dkv[s][off + MLA_U + j] += alpha[s] * dh[j];
                }
            }
            let query = c.q[t][h * MLA_U..(h + 1) * MLA_U].to_vec();
            for s in 0..=t {
                let dscore = alpha[s] * (dalpha[s] - weighted) * scale;
                if dscore == 0.0 {
                    continue;
                }
                for i in 0..MLA_U {
                    dq[t][h * MLA_U + i] += dscore * c.kv[s][off + i];
                    dkv[s][off + i] += dscore * query[i];
                }
            }
        }
    }
    let mut dwqb = vec![0.0; MLA_HEADS * MLA_U * MLA_Q];
    let mut dwkvb = vec![0.0; MLA_HEADS * STRIDE * MLA_K];
    let mut dwqa = vec![0.0; MLA_Q * H];
    let mut dwkva = vec![0.0; MLA_K * H];
    let mut dqan = vec![0.0; MLA_Q];
    let mut dkvan = vec![0.0; MLA_K];
    for t in 0..t_len {
        let mut da = [0.0; MLA_Q];
        lin_back(
            &p[a.qb..a.qb + dwqb.len()],
            &c.a[t],
            &dq[t],
            &mut dwqb,
            &mut da,
        );
        let mut dqa = [0.0; MLA_Q];
        rms_back(
            &c.qa[t],
            c.sa[t],
            &p[a.qan..a.qan + MLA_Q],
            MLA_Q as f64,
            &da,
            &mut dqan,
            &mut dqa,
        );
        lin_back(
            &p[a.qa..a.qa + MLA_Q * H],
            &inputs[t],
            &dqa,
            &mut dwqa,
            &mut din[t],
        );
        let mut dz = [0.0; MLA_K];
        lin_back(
            &p[a.kvb..a.kvb + dwkvb.len()],
            &c.z[t],
            &dkv[t],
            &mut dwkvb,
            &mut dz,
        );
        let mut dza = [0.0; MLA_K];
        rms_back(
            &c.za[t],
            c.sz[t],
            &p[a.kvan..a.kvan + MLA_K],
            MLA_K as f64,
            &dz,
            &mut dkvan,
            &mut dza,
        );
        lin_back(
            &p[a.kva..a.kva + MLA_K * H],
            &inputs[t],
            &dza,
            &mut dwkva,
            &mut din[t],
        );
    }
    for (o, d) in [
        (a.o, dwo),
        (a.qb, dwqb),
        (a.kvb, dwkvb),
        (a.qa, dwqa),
        (a.kva, dwkva),
        (a.qan, dqan),
        (a.kvan, dkvan),
    ] {
        for (x, v) in g[o..o + d.len()].iter_mut().zip(d) {
            *x += v;
        }
    }
}

struct MlpCache {
    gate: Vec<Vec<f64>>,
    up: Vec<Vec<f64>>,
    act: Vec<Vec<f64>>,
}

fn mlp_forward(m: &Model, f: &Mlp, inputs: &[[f64; H]], out: &mut [[f64; H]]) -> MlpCache {
    let p = &m.data;
    let w = f.width;
    let mut c = MlpCache {
        gate: vec![vec![0.0; w]; inputs.len()],
        up: vec![vec![0.0; w]; inputs.len()],
        act: vec![vec![0.0; w]; inputs.len()],
    };
    for (t, x) in inputs.iter().enumerate() {
        lin(&p[f.gate..f.gate + w * H], x, &mut c.gate[t]);
        lin(&p[f.up..f.up + w * H], x, &mut c.up[t]);
        for i in 0..w {
            c.act[t][i] = silu(c.gate[t][i].min(10.0)) * c.up[t][i].clamp(-10.0, 10.0);
        }
        lin(&p[f.down..f.down + H * w], &c.act[t], &mut out[t]);
    }
    c
}

fn mlp_backward(
    m: &Model,
    f: &Mlp,
    inputs: &[[f64; H]],
    c: &MlpCache,
    dy: &[[f64; H]],
    g: &mut [f64],
    din: &mut [[f64; H]],
) {
    let p = &m.data;
    let w = f.width;
    let mut dwd = vec![0.0; H * w];
    let mut dwg = vec![0.0; w * H];
    let mut dwu = vec![0.0; w * H];
    for t in 0..inputs.len() {
        let mut dact = vec![0.0; w];
        lin_back(
            &p[f.down..f.down + H * w],
            &c.act[t],
            &dy[t],
            &mut dwd,
            &mut dact,
        );
        let mut dgate = vec![0.0; w];
        let mut dup = vec![0.0; w];
        for i in 0..w {
            let (gv, uv) = (c.gate[t][i], c.up[t][i]);
            if gv < 10.0 {
                dgate[i] = dact[i] * uv.clamp(-10.0, 10.0) * silu_grad(gv);
            }
            if uv > -10.0 && uv < 10.0 {
                dup[i] = dact[i] * silu(gv.min(10.0));
            }
        }
        lin_back(
            &p[f.gate..f.gate + w * H],
            &inputs[t],
            &dgate,
            &mut dwg,
            &mut din[t],
        );
        lin_back(
            &p[f.up..f.up + w * H],
            &inputs[t],
            &dup,
            &mut dwu,
            &mut din[t],
        );
    }
    for (o, d) in [(f.down, dwd), (f.gate, dwg), (f.up, dwu)] {
        for (x, v) in g[o..o + d.len()].iter_mut().zip(d) {
            *x += v;
        }
    }
}

enum AttnCache {
    Kda(KdaCache),
    Mla(MlaCache),
}

struct Site {
    x: Vec<[f64; H]>,
    s: Vec<f64>,
    input: Vec<[f64; H]>,
}

fn site(xs: &[[f64; H]], gain: &[f64]) -> Site {
    let pre = pre();
    let mut s = Vec::with_capacity(xs.len());
    let mut input = vec![[0.0; H]; xs.len()];
    for (t, x) in xs.iter().enumerate() {
        let collapsed: Vec<f64> = x.iter().map(|v| v * pre).collect();
        s.push(rms(&collapsed, gain, H as f64, &mut input[t]));
    }
    Site {
        x: xs.to_vec(),
        s,
        input,
    }
}

fn site_back(
    st: &Site,
    gain_at: usize,
    p: &[f64],
    dinput: &[[f64; H]],
    g: &mut [f64],
    dx: &mut [[f64; H]],
) {
    let pre = pre();
    let gain = &p[gain_at..gain_at + H];
    let mut dgain = [0.0; H];
    for t in 0..st.x.len() {
        let collapsed: Vec<f64> = st.x[t].iter().map(|v| v * pre).collect();
        let mut dc = [0.0; H];
        rms_back(
            &collapsed, st.s[t], gain, H as f64, &dinput[t], &mut dgain, &mut dc,
        );
        for i in 0..H {
            dx[t][i] += pre * dc[i];
        }
    }
    for i in 0..H {
        g[gain_at + i] += dgain[i];
    }
}

pub struct Outcome {
    /// Sum of target losses in nats and the number of targets.
    pub loss: f64,
    pub targets: usize,
    /// Per target: loss in nats.
    pub per_target: Vec<f64>,
}

impl Model {
    /// Final normalized hidden states for every position.
    pub fn hidden(&self, tokens: &[u32]) -> Vec<[f64; H]> {
        self.run(tokens, None, None).1
    }

    /// Loss over all targets of one sequence; with `grad`, add `weight` times
    /// its gradient (for the head's shared row: the per-row gradient).
    pub fn sequence(&self, tokens: &[u32], grad: Option<(&mut [f64], f64)>) -> Outcome {
        self.run(tokens, grad, Some(())).0.unwrap()
    }

    fn run(
        &self,
        tokens: &[u32],
        grad: Option<(&mut [f64], f64)>,
        loss: Option<()>,
    ) -> (Option<Outcome>, Vec<[f64; H]>) {
        let p = &self.data;
        let t_len = tokens.len();
        let mix = mix();
        let mut x = vec![[0.0; H]; t_len];
        for (t, &token) in tokens.iter().enumerate() {
            let r = self.row_in[token as usize];
            if r != u32::MAX {
                let o = self.embed + r as usize * H;
                x[t].copy_from_slice(&p[o..o + H]);
            }
        }
        let mut sites = Vec::new();
        let mut caches = Vec::new();
        for layer in &self.layers {
            let st = site(&x, &p[layer.inorm..layer.inorm + H]);
            let mut y = vec![[0.0; H]; t_len];
            let cache = match &layer.attn {
                Attn::Kda(a) => AttnCache::Kda(kda_forward(self, a, &st.input, &mut y)),
                Attn::Mla(a) => AttnCache::Mla(mla_forward(self, a, &st.input, &mut y)),
            };
            for t in 0..t_len {
                for i in 0..H {
                    x[t][i] = mix * x[t][i] + y[t][i];
                }
            }
            let st2 = site(&x, &p[layer.pnorm..layer.pnorm + H]);
            let mut y2 = vec![[0.0; H]; t_len];
            let mc = mlp_forward(self, &layer.mlp, &st2.input, &mut y2);
            for t in 0..t_len {
                for i in 0..H {
                    x[t][i] = mix * x[t][i] + y2[t][i];
                }
            }
            sites.push((st, st2));
            caches.push((cache, mc));
        }
        let gain = &p[self.norm..self.norm + H];
        let mut hidden = vec![[0.0; H]; t_len];
        let mut scales = vec![0.0; t_len];
        for t in 0..t_len {
            scales[t] = rms(&x[t], gain, H as f64, &mut hidden[t]);
        }
        if loss.is_none() {
            return (None, hidden);
        }
        // Head and cross-entropy over the V rows (shared row counted V-K times).
        let k = self.targets.len();
        let shared = self.shared_rows();
        let head = &p[self.head..self.head + (k + 1) * H];
        let mut out = Outcome {
            loss: 0.0,
            targets: 0,
            per_target: Vec::with_capacity(t_len.saturating_sub(1)),
        };
        let mut grad = grad;
        let mut dhidden = vec![[0.0; H]; t_len];
        let mut z = vec![0.0; k + 1];
        for t in 0..t_len.saturating_sub(1) {
            lin(head, &hidden[t], &mut z);
            let max = z.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let mut sum = 0.0;
            for &v in &z[..k] {
                sum += (v - max).exp();
            }
            sum += shared * (z[k] - max).exp();
            let lse = max + sum.ln();
            let y = self.row_out[tokens[t + 1] as usize] as usize;
            let l = lse - z[y];
            out.loss += l;
            out.targets += 1;
            out.per_target.push(l);
            if let Some((g, weight)) = grad.as_mut() {
                assert!(y < k, "training targets must have their own head rows");
                let gh = &mut g[self.head..self.head + (k + 1) * H];
                let mut dz = vec![0.0; k + 1];
                for r in 0..=k {
                    dz[r] = (z[r] - lse).exp() * *weight;
                }
                dz[y] -= *weight;
                for r in 0..=k {
                    let row = &head[r * H..(r + 1) * H];
                    let mult = if r == k { shared } else { 1.0 };
                    for j in 0..H {
                        gh[r * H + j] += dz[r] * hidden[t][j];
                        dhidden[t][j] += mult * dz[r] * row[j];
                    }
                }
            }
        }
        let Some((g, _)) = grad else {
            return (Some(out), hidden);
        };
        // Back through the final norm.
        let mut dx = vec![[0.0; H]; t_len];
        let mut dgain = [0.0; H];
        for t in 0..t_len {
            rms_back(
                &x[t],
                scales[t],
                gain,
                H as f64,
                &dhidden[t],
                &mut dgain,
                &mut dx[t],
            );
        }
        for i in 0..H {
            g[self.norm + i] += dgain[i];
        }
        for (l, layer) in self.layers.iter().enumerate().rev() {
            let (st, st2) = &sites[l];
            let (cache, mc) = &caches[l];
            // x_out = mix x_mid + mlp(site2(x_mid))
            let mut dinput2 = vec![[0.0; H]; t_len];
            mlp_backward(self, &layer.mlp, &st2.input, mc, &dx, g, &mut dinput2);
            let mut dmid = vec![[0.0; H]; t_len];
            for t in 0..t_len {
                for i in 0..H {
                    dmid[t][i] = mix * dx[t][i];
                }
            }
            site_back(st2, layer.pnorm, p, &dinput2, g, &mut dmid);
            // x_mid = mix x_in + attn(site(x_in))
            let mut dinput = vec![[0.0; H]; t_len];
            match (&layer.attn, cache) {
                (Attn::Kda(a), AttnCache::Kda(c)) => {
                    kda_backward(self, a, &st.input, c, &dmid, g, &mut dinput)
                }
                (Attn::Mla(a), AttnCache::Mla(c)) => {
                    mla_backward(self, a, &st.input, c, &dmid, g, &mut dinput)
                }
                _ => unreachable!(),
            }
            let mut din = vec![[0.0; H]; t_len];
            for t in 0..t_len {
                for i in 0..H {
                    din[t][i] = mix * dmid[t][i];
                }
            }
            site_back(st, layer.inorm, p, &dinput, g, &mut din);
            dx = din;
        }
        for (t, &token) in tokens.iter().enumerate() {
            let r = self.row_in[token as usize];
            if r != u32::MAX {
                let o = self.embed + r as usize * H;
                for i in 0..H {
                    g[o + i] += dx[t][i];
                }
            }
        }
        (Some(out), hidden)
    }
}

/// Adam with bias correction and global-norm clipping. The head's shared
/// row stands for `shared` identical rows in the norm.
pub struct Adam {
    pub step: i32,
    m: Vec<f64>,
    v: Vec<f64>,
}

impl Adam {
    pub fn new(n: usize) -> Self {
        Self {
            step: 0,
            m: vec![0.0; n],
            v: vec![0.0; n],
        }
    }

    /// Returns the gradient norm before clipping.
    pub fn update(
        &mut self,
        model: &mut Model,
        grad: &[f64],
        lr: f64,
        betas: (f64, f64),
        eps: f64,
        clip: f64,
    ) -> f64 {
        let k = model.targets.len();
        let shared = (model.head + k * H)..(model.head + (k + 1) * H);
        let mut norm2 = 0.0;
        for (i, g) in grad.iter().enumerate() {
            let w = if shared.contains(&i) {
                model.shared_rows()
            } else {
                1.0
            };
            norm2 += w * g * g;
        }
        let norm = norm2.sqrt();
        let factor = if norm > clip { clip / norm } else { 1.0 };
        self.step += 1;
        let (b1, b2) = betas;
        let c1 = 1.0 - b1.powi(self.step);
        let c2 = 1.0 - b2.powi(self.step);
        for i in 0..grad.len() {
            let g = grad[i] * factor;
            self.m[i] = b1 * self.m[i] + (1.0 - b1) * g;
            self.v[i] = b2 * self.v[i] + (1.0 - b2) * g * g;
            model.data[i] -= lr * (self.m[i] / c1) / ((self.v[i] / c2).sqrt() + eps);
        }
        norm
    }
}
