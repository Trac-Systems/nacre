//! Approximate, readable scalar CPU workbench for spec 01. Sequence and cache positions
//! are local to each call. No fused kernels are used.

mod feed_forward;
mod hooks;
mod kda;
mod math;
mod rounding;
mod sparse;

use std::cell::RefCell;

use hooks::Observer;
pub use hooks::{Activation, ActivationValues};

use crate::config::{SINKHORN_STEPS, STREAMS, allocation_bytes, shape_count};
use crate::{AttentionKind, Config, Error, LayerConfig, Result, Weights};
use math::{SMALL_EPS, checked, linear, rms, rms_unweighted, sigmoid, softmax, sum};

/// Approximate fp32 workbench output. The normalized final hidden state for every input token and, when requested,
/// the normalized MTP draft state for each real adjacent token pair.
#[derive(Debug)]
pub struct HiddenStates {
    pub main: Vec<Vec<f32>>,
    pub draft: Vec<Vec<f32>>,
}

/// Approximate fp32 workbench per-position vocab logits. `logits[t]` predicts token t+1;
/// `draft_logits[t]` predicts token t+2 using the real input token at t+1.
#[derive(Debug)]
pub struct ForwardOutput {
    pub hidden: HiddenStates,
    pub logits: Vec<Vec<f32>>,
    pub draft_logits: Vec<Vec<f32>>,
}

struct Scope<'a> {
    weights: &'a Weights,
    prefix: String,
    observer: Option<&'a Observer<'a>>,
}

impl<'a> Scope<'a> {
    fn new(weights: &'a Weights, prefix: String) -> Self {
        Self {
            weights,
            prefix,
            observer: None,
        }
    }

    fn sub(&self, suffix: &str) -> Self {
        Self {
            weights: self.weights,
            prefix: format!("{}.{suffix}", self.prefix),
            observer: self.observer,
        }
    }

    fn get(&self, suffix: &str) -> &'a [f32] {
        self.weights
            .tensor(&format!("{}.{suffix}", self.prefix))
            .expect("tensor in validated layout")
    }

    fn with_observer(mut self, observer: Option<&'a Observer<'a>>) -> Self {
        self.observer = observer;
        self
    }

    fn emit(
        &self,
        position: usize,
        name: &str,
        head: Option<usize>,
        values: ActivationValues<'_>,
    ) -> Result<()> {
        if let Some(observer) = self.observer {
            observer(Activation {
                scope: &self.prefix,
                name,
                position,
                head,
                values,
            })?;
        }
        Ok(())
    }

    fn floats(&self, position: usize, name: &str, values: &[f32]) -> Result<()> {
        self.emit(position, name, None, ActivationValues::Floats(values))
    }

    fn head(&self, position: usize, head: usize, name: &str, values: &[f32]) -> Result<()> {
        self.emit(position, name, Some(head), ActivationValues::Floats(values))
    }

    fn indices(&self, position: usize, name: &str, values: &[usize]) -> Result<()> {
        self.emit(position, name, None, ActivationValues::Indices(values))
    }

    fn linear(&self, position: usize, suffix: &str, x: &[f32]) -> Result<Vec<f32>> {
        let output = linear(self.get(suffix), x)?;
        self.floats(position, suffix, &output)?;
        Ok(output)
    }
}

struct Mix {
    post: [f32; STREAMS],
    matrix: [f32; STREAMS * STREAMS],
}

fn divide_columns(matrix: &mut [f32; STREAMS * STREAMS]) -> Result<()> {
    for j in 0..STREAMS {
        let denominator = checked(
            sum((0..STREAMS).map(|i| matrix[i * STREAMS + j])) + SMALL_EPS,
            "Sinkhorn column sum",
        )?;
        for i in 0..STREAMS {
            let value = &mut matrix[i * STREAMS + j];
            *value = checked(*value / denominator, "Sinkhorn column division")?;
        }
    }
    Ok(())
}

fn sinkhorn(matrix: &mut [f32; STREAMS * STREAMS]) -> Result<()> {
    for row in matrix.as_chunks_mut::<STREAMS>().0 {
        softmax(row)?;
        for value in row {
            *value = checked(*value + SMALL_EPS, "Sinkhorn epsilon")?;
        }
    }
    divide_columns(matrix)?;
    for _ in 1..SINKHORN_STEPS {
        for row in matrix.as_chunks_mut::<STREAMS>().0 {
            let denominator = checked(sum(row.iter().copied()) + SMALL_EPS, "Sinkhorn row sum")?;
            for value in row {
                *value = checked(*value / denominator, "Sinkhorn row division")?;
            }
        }
        divide_columns(matrix)?;
    }
    Ok(())
}

fn collapse(
    weights: &Scope<'_>,
    position: usize,
    site: &str,
    site_scope: &Scope<'_>,
    norm: &str,
    streams: &[f32],
    layer: &LayerConfig,
) -> Result<(Vec<f32>, Mix)> {
    let config = weights.weights.config();
    let h = config.h;
    site_scope.floats(position, "streams_in", streams)?;
    let normalized = rms_unweighted(streams, STREAMS * config.initial_h())?;
    site_scope.floats(position, "normalized_streams", &normalized)?;
    let local: Vec<_> = normalized
        .chunks_exact(h)
        .flat_map(|row| row[..layer.h].iter().copied())
        .collect();
    let mut logits = weights.linear(position, &format!("hc_{site}_fn"), &local)?;
    let base = weights.get(&format!("hc_{site}_base"));
    let scale = weights.get(&format!("hc_{site}_scale"));
    for (i, value) in logits.iter_mut().enumerate() {
        let part = (i / STREAMS).min(2);
        *value = checked(*value * scale[part] + base[i], "mHC projection")?;
    }
    site_scope.floats(position, "mix_logits", &logits)?;
    let mut pre = [0.0; STREAMS];
    let mut post = [0.0; STREAMS];
    for i in 0..STREAMS {
        pre[i] = checked(sigmoid(logits[i])? + SMALL_EPS, "mHC pre")?;
        post[i] = checked(2.0 * sigmoid(logits[STREAMS + i])?, "mHC post")?;
    }
    let mut matrix = logits[2 * STREAMS..].try_into().expect("mHC matrix shape");
    sinkhorn(&mut matrix)?;
    site_scope.floats(position, "pre", &pre)?;
    site_scope.floats(position, "post", &post)?;
    site_scope.floats(position, "mix_matrix", &matrix)?;
    let collapsed = (0..h)
        .map(|j| {
            checked(
                sum((0..STREAMS).map(|i| pre[i] * streams[i * h + j])),
                "mHC collapse",
            )
        })
        .collect::<Result<Vec<_>>>()?;
    site_scope.floats(position, "collapsed", &collapsed)?;
    let input = rms(&collapsed, weights.get(norm), config.initial_h())?;
    site_scope.floats(position, "input", &input)?;
    Ok((input, Mix { post, matrix }))
}

fn expand(old: &[f32], y: &[f32], mix: &Mix) -> Result<Vec<f32>> {
    let h = old.len() / STREAMS;
    let mut next = Vec::with_capacity(STREAMS * h);
    for j in 0..STREAMS {
        for k in 0..h {
            let value = y.get(k).copied().unwrap_or(0.0);
            let residual = sum((0..STREAMS).map(|i| mix.matrix[i * STREAMS + j] * old[i * h + k]));
            next.push(checked(mix.post[j] * value + residual, "mHC expansion")?);
        }
    }
    Ok(next)
}

fn main_layer(
    config: &Config,
    layer: &LayerConfig,
    weights: &Scope<'_>,
    streams: &mut [Vec<f32>],
) -> Result<()> {
    if layer.bypass {
        for (t, row) in streams.iter().enumerate() {
            weights.floats(t, "bypassed_streams", row)?;
        }
        return Ok(());
    }
    let attention_site = weights.sub("attn");
    let feed_forward_site = weights.sub("ffn");
    let mut inputs = Vec::with_capacity(streams.len());
    let mut mixes = Vec::with_capacity(streams.len());
    for (t, row) in streams.iter().enumerate() {
        let (input, mix) = collapse(
            weights,
            t,
            "attn",
            &attention_site,
            "input_layernorm.weight",
            row,
            layer,
        )?;
        inputs.push(input);
        mixes.push(mix);
    }
    let attn = weights.sub("self_attn");
    let attention = match layer.attention {
        AttentionKind::Linear => kda::attention(config, layer, &attn, &inputs)?,
        AttentionKind::Sparse => sparse::attention(config, layer, &attn, &inputs)?,
    };
    for (t, ((row, mix), y)) in streams.iter_mut().zip(mixes).zip(attention).enumerate() {
        weights.floats(t, "attention_output", &y)?;
        *row = expand(row, &y, &mix)?;
        weights.floats(t, "post_attention_streams", row)?;
        let (x, mix) = collapse(
            weights,
            t,
            "ffn",
            &feed_forward_site,
            "post_attention_layernorm.weight",
            row,
            layer,
        )?;
        let y = feed_forward::feed_forward(weights, t, &layer.feed_forward, &x)?;
        weights.floats(t, "feed_forward_output", &y)?;
        *row = expand(row, &y, &mix)?;
        weights.floats(t, "output_streams", row)?;
    }
    Ok(())
}

fn add_residual(residual: &mut [f32], y: &[f32]) -> Result<()> {
    for (acc, &value) in residual.iter_mut().zip(y) {
        *acc = checked(*acc + value, "MTP residual")?;
    }
    Ok(())
}

fn mtp(
    weights: &Weights,
    main: &[Vec<f32>],
    tokens: &[u32],
    observer: Option<&Observer<'_>>,
) -> Result<Vec<Vec<f32>>> {
    let config = weights.config();
    let scope = Scope::new(weights, "mtp".into()).with_observer(observer);
    let embedding = weights.tensor("embed_tokens.weight").expect("embedding");
    let enorm = scope.get("enorm.weight");
    let hnorm = scope.get("hnorm.weight");
    let input_norm = scope.get("input_layernorm.weight");
    let post_norm = scope.get("post_attention_layernorm.weight");
    let shared_norm = scope.get("shared_head.norm.weight");
    let mut residuals = Vec::with_capacity(tokens.len().saturating_sub(1));
    let mut inputs = Vec::with_capacity(residuals.capacity());
    // Pair h[t] with token t+1, substituting only the first embedding.
    // The first pair retains h[0] and occupies cache position zero.
    let zero = vec![0.0; config.h];
    for (t, (h, &token)) in main.iter().zip(tokens.iter().skip(1)).enumerate() {
        let token = token as usize;
        let e = if t == 0 {
            &zero[..]
        } else {
            &embedding[token * config.h..(token + 1) * config.h]
        };
        scope.floats(t, "embedding", e)?;
        scope.floats(t, "main_hidden", h)?;
        let mut joined = rms(e, enorm, config.initial_h())?;
        joined.extend(rms(h, hnorm, config.initial_h())?);
        scope.floats(t, "fusion_input", &joined)?;
        let mut x = scope.linear(t, "eh_proj.weight", &joined)?;
        x.resize(config.h, 0.0);
        let input = rms(&x, input_norm, config.initial_h())?;
        scope.floats(t, "attention_input", &input)?;
        inputs.push(input);
        residuals.push(x);
    }
    let attention = sparse::attention(config, &config.mtp, &scope.sub("self_attn"), &inputs)?;
    for (t, (x, y)) in residuals.iter_mut().zip(attention).enumerate() {
        scope.floats(t, "attention_output", &y)?;
        add_residual(x, &y)?;
        scope.floats(t, "post_attention_residual", x)?;
        let normalized = rms(x, post_norm, config.initial_h())?;
        scope.floats(t, "feed_forward_input", &normalized)?;
        let y = feed_forward::feed_forward(&scope, t, &config.mtp.feed_forward, &normalized)?;
        scope.floats(t, "feed_forward_output", &y)?;
        add_residual(x, &y)?;
        scope.floats(t, "output_residual", x)?;
        *x = rms(x, shared_norm, config.initial_h())?;
        x.resize(config.h, 0.0);
        scope.floats(t, "hidden", x)?;
    }
    Ok(residuals)
}

impl Weights {
    /// Compute approximate hidden states without materializing the potentially enormous
    /// sequence-by-vocabulary logit matrix. Use `logits_for` row by row to
    /// obtain the same head output as `forward`. If `draft` is false the
    /// MTP computation and its output rows are omitted entirely.
    pub fn forward_hidden(&self, tokens: &[u32], draft: bool) -> Result<HiddenStates> {
        self.forward_hidden_impl(tokens, draft, None)
    }

    /// Run the approximate scalar forward with streaming, read-only hooks.
    /// A callback error aborts evaluation. Hooks may already have observed a
    /// prefix of a failed evaluation; consumers must discard failed probes.
    pub fn forward_hidden_with_hook(
        &self,
        tokens: &[u32],
        draft: bool,
        hook: impl FnMut(Activation<'_>) -> Result<()>,
    ) -> Result<HiddenStates> {
        let hook = RefCell::new(hook);
        self.forward_hidden_impl(tokens, draft, Some(&|event| (hook.borrow_mut())(event)))
    }

    fn forward_hidden_impl(
        &self,
        tokens: &[u32],
        draft: bool,
        observer: Option<&Observer<'_>>,
    ) -> Result<HiddenStates> {
        let config = self.config();
        if tokens.len() > config.t || tokens.iter().any(|&token| token as usize >= config.v) {
            return Err(Error::InvalidInput("sequence length or token ID".into()));
        }
        self.check_finite()?;
        allocation_bytes(shape_count(&[tokens.len(), STREAMS, config.h])?)?;
        let embedding = self.tensor("embed_tokens.weight").expect("embedding");
        let mut streams = tokens
            .iter()
            .map(|&id| {
                let id = id as usize;
                embedding[id * config.h..(id + 1) * config.h].repeat(STREAMS)
            })
            .collect::<Vec<_>>();
        let root = Scope::new(self, "main".into()).with_observer(observer);
        if observer.is_some() {
            for (t, row) in streams.iter().enumerate() {
                root.floats(t, "embedding", &row[..config.h])?;
                root.floats(t, "initial_streams", row)?;
            }
        }
        if !tokens.is_empty() {
            for (index, layer) in config.layers.iter().enumerate() {
                let weights = Scope::new(self, format!("layers.{index}")).with_observer(observer);
                main_layer(config, layer, &weights, &mut streams)?;
            }
        }
        let gain = self.tensor("norm.weight").expect("final norm");
        let main = streams
            .iter()
            .enumerate()
            .map(|(t, row)| {
                let mean = (0..config.h)
                    .map(|j| {
                        Ok(checked(
                            sum((0..STREAMS).map(|i| row[i * config.h + j])),
                            "stream mean",
                        )? / STREAMS as f32)
                    })
                    .collect::<Result<Vec<_>>>()?;
                root.floats(t, "stream_mean", &mean)?;
                let hidden = rms(&mean, gain, config.initial_h())?;
                root.floats(t, "hidden", &hidden)?;
                Ok(hidden)
            })
            .collect::<Result<Vec<_>>>()?;
        let draft = if draft && tokens.len() >= 2 {
            mtp(self, &main, tokens, observer)?
        } else {
            Vec::new()
        };
        Ok(HiddenStates { main, draft })
    }

    /// Project one approximate main or draft normalized hidden state through the shared
    /// untied vocabulary head using index-order dot products.
    pub fn logits_for(&self, hidden: &[f32]) -> Result<Vec<f32>> {
        if hidden.len() != self.config().h {
            return Err(Error::InvalidInput("logit input width".into()));
        }
        linear(
            self.tensor("lm_head.weight").expect("vocabulary head"),
            hidden,
        )
    }

    /// Project an approximate logit row with a borrowed output event at its
    /// main or MTP position. This lets probes stream one vocabulary row at a time.
    pub fn logits_for_with_hook(
        &self,
        hidden: &[f32],
        position: usize,
        draft: bool,
        mut hook: impl FnMut(Activation<'_>) -> Result<()>,
    ) -> Result<Vec<f32>> {
        let logits = self.logits_for(hidden)?;
        hook(Activation {
            scope: if draft { "mtp" } else { "main" },
            name: "logits",
            position,
            head: None,
            values: ActivationValues::Floats(&logits),
        })?;
        Ok(logits)
    }

    /// Run one complete approximate unpadded sequence, including all real teacher-forced
    /// MTP pairs. All state is fresh for each call.
    pub fn forward(&self, tokens: &[u32]) -> Result<ForwardOutput> {
        self.forward_impl(tokens, None)
    }

    /// Run the complete approximate forward, including main and draft logit
    /// events. Use `forward_hidden_with_hook` for bounded logit memory.
    pub fn forward_with_hook(
        &self,
        tokens: &[u32],
        hook: impl FnMut(Activation<'_>) -> Result<()>,
    ) -> Result<ForwardOutput> {
        let hook = RefCell::new(hook);
        self.forward_impl(tokens, Some(&|event| (hook.borrow_mut())(event)))
    }

    fn forward_impl(
        &self,
        tokens: &[u32],
        observer: Option<&Observer<'_>>,
    ) -> Result<ForwardOutput> {
        let positions = tokens
            .len()
            .checked_add(tokens.len().saturating_sub(1))
            .ok_or(Error::Capacity("output positions"))?;
        allocation_bytes(shape_count(&[positions, self.config().v])?)?;
        let hidden = self.forward_hidden_impl(tokens, true, observer)?;
        let project = |scope: &str, rows: &[Vec<f32>]| {
            let scope = Scope::new(self, scope.into()).with_observer(observer);
            rows.iter()
                .enumerate()
                .map(|(t, h)| {
                    let logits = self.logits_for(h)?;
                    scope.floats(t, "logits", &logits)?;
                    Ok(logits)
                })
                .collect::<Result<Vec<_>>>()
        };
        let logits = project("main", &hidden.main)?;
        let draft_logits = project("mtp", &hidden.draft)?;
        Ok(ForwardOutput {
            hidden,
            logits,
            draft_logits,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_mhc_matches_twenty_step_trace() {
        let mut matrix = [0.0; STREAMS * STREAMS];
        sinkhorn(&mut matrix).unwrap();
        assert_eq!(matrix, [0.249_999_76; STREAMS * STREAMS]);
        assert_eq!(sigmoid(0.0).unwrap() + SMALL_EPS, 0.500_001);
    }

    #[test]
    fn genesis_and_first_legal_write() {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        assert!(
            weights
                .tensors()
                .iter()
                .flatten()
                .all(|value| value.to_bits() == 0)
        );
        let output = weights.forward(&[42, 154879, 0, 1000]).unwrap();
        assert_eq!(output.logits.len(), 4);
        assert_eq!(output.draft_logits.len(), 3);
        assert!(
            output
                .logits
                .iter()
                .chain(&output.draft_logits)
                .flatten()
                .all(|&value| value == 0.0)
        );
        let loss = (weights.config().v as f64).ln();
        assert!((loss - 11.95040590251).abs() < 1e-11);
        let channel = 7;
        let h = weights.config().h;
        weights.tensor_mut("embed_tokens.weight").unwrap()[42 * h + channel] = 1.0;
        weights.tensor_mut("norm.weight").unwrap()[channel] = 1.0;
        weights.tensor_mut("lm_head.weight").unwrap()[channel] = 1.0;
        let output = weights.forward(&[0, 42, 154879]).unwrap();
        // The specified binary32 mixing coefficient applied eight times, with
        // each four-term reduction starting at +0, then the stream mean.
        let mut a = 1.0f32;
        for _ in 0..8 {
            let term = a * 0.249_999_76;
            a = ((0.0 + term) + term) + term + term;
        }
        a = (((0.0 + a) + a) + a + a) / 4.0;
        let expected = a * (1.0 / f64::from(a * a / 16.0 + 1e-5).sqrt()) as f32;
        assert_eq!(output.logits[1][0].to_bits(), expected.to_bits());
        assert!(output.logits[1][0] > 0.0);
        assert_eq!(
            output
                .logits
                .iter()
                .flatten()
                .filter(|&&value| value != 0.0)
                .count(),
            1
        );
        assert!(
            output
                .draft_logits
                .iter()
                .flatten()
                .all(|&value| value == 0.0)
        );
        println!(
            "genesis loss {loss:.14}; first write a={a:.9}, logit={expected:.9}, bits=0x{:08x}",
            expected.to_bits()
        );
    }

    #[test]
    fn mtp_first_pair_uses_zero_embedding_and_keeps_hidden() {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        let h = weights.config().h;
        // Both actual next-token embeddings are nonzero. The two fusion
        // outputs isolate e[0] and h[0], respectively, from the same pair.
        for token in [1, 2] {
            weights.tensor_mut("embed_tokens.weight").unwrap()[token * h] = 1.0;
        }
        for name in [
            "mtp.enorm.weight",
            "mtp.hnorm.weight",
            "mtp.shared_head.norm.weight",
        ] {
            weights.tensor_mut(name).unwrap().fill(1.0);
        }
        let fusion = weights.tensor_mut("mtp.eh_proj.weight").unwrap();
        fusion[0] = 1.0;
        fusion[2 * h + h] = 1.0;
        let mut main = vec![vec![0.0; h]; 3];
        main[0][0] = 1.0;
        let draft = mtp(&weights, &main, &[0, 1, 2], None).unwrap();
        assert_eq!(draft.len(), 2);
        assert_eq!(draft[0][0], 0.0);
        assert!(draft[0][1] > 0.0);
        assert!(draft[1][0] > 0.0);
        assert_eq!(draft[1][1], 0.0);
    }

    #[test]
    fn bypass_preserves_unequal_streams_bit_for_bit() {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        weights.append_bypassed_layers(1).unwrap();
        let config = weights.config();
        let mut streams = vec![
            (0..STREAMS * config.h)
                .map(|i| i as f32 - 24.0)
                .collect::<Vec<_>>(),
        ];
        streams[0][0] = -0.0;
        let old = streams.clone();
        main_layer(
            config,
            &config.layers[4],
            &Scope::new(&weights, "layers.4".into()),
            &mut streams,
        )
        .unwrap();
        assert!(
            streams[0]
                .iter()
                .zip(&old[0])
                .all(|(&x, &y)| x.to_bits() == y.to_bits())
        );
    }
}
