//! Per-position integer losses of the CPU reference scorer, for parity
//! checks of external fp32 workbenches (tools/contributor/trainer).
//!
//!   position_losses PROFILE OUT [--seed N] [--weights FILE] [--tokens N] [--sequences N]
//!                   [--widen LAYER:WIDTH]... [--grow AXIS:LAYER:SIZE]... [--hidden 1]
//!
//! PROFILE is `tiny` or `nacre` (the initial layout of that profile). Without
//! `--weights` the example writes seeded random weights to OUT/model.safetensors
//! (checkpoint names, the layout a node export uses). `--widen` grows the
//! intermediate width of one main layer and `--grow` one spec 01 axis (code 0..10;
//! LAYER is `-` for none, `mtp` or a main index), both function preserving,
//! before scoring; the grown checkpoint replaces OUT/model.safetensors.
//! It writes OUT/losses.json: the token IDs of each sequence and, for every
//! position t, the integer loss of target ids[t+1] in units of 2^-32 nats
//! (with `--hidden 1` also the normalized hidden state h[t] in Q16.16).
//! Build with `--release`; the vocabulary head is slow without optimization.
use std::{env, fmt::Write as _, fs, path::PathBuf};

use nacre_model::{Block, Config, GrowthAxis, Weights};
use nacre_scorer::{Scorer, jobs::token_loss};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Random(u64);

impl Random {
    fn next_u64(&mut self) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn uniform(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }

    /// Standard normal by Box-Muller.
    fn normal(&mut self) -> f64 {
        let (a, b) = (self.uniform(), self.uniform());
        (-2.0 * a.ln()).sqrt() * (std::f64::consts::TAU * b).cos()
    }
}

/// Weight distribution by tensor role: unit-scale activations, gains near
/// one and all magnitudes far below the quantizer's limit of 16.
fn sample(name: &str, shape: &[usize], rng: &mut Random) -> f32 {
    let suffix = name.rsplit('.').next().unwrap_or(name);
    let gain = name.ends_with("norm.weight") || name.ends_with("layernorm.weight");
    let value = if gain {
        1.0 + 0.2 * rng.normal()
    } else if name.ends_with("k_norm.bias") || name.ends_with("e_score_correction_bias") {
        0.05 * rng.normal()
    } else if name.starts_with("embed_tokens") {
        rng.normal()
    } else if matches!(suffix, "hc_attn_base" | "hc_ffn_base" | "A_log" | "dt_bias") {
        0.5 * rng.normal()
    } else if matches!(suffix, "hc_attn_scale" | "hc_ffn_scale") {
        0.5 + 0.2 * rng.normal()
    } else if name.ends_with("conv1d.weight") || name.ends_with("compress_ape") {
        0.5 * rng.normal()
    } else {
        let inputs = *shape.last().unwrap_or(&1) as f64;
        rng.normal() / inputs.sqrt()
    };
    value.clamp(-8.0, 8.0) as f32
}

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let profile = args.next().ok_or("profile")?;
    let out = PathBuf::from(args.next().ok_or("output directory")?);
    let mut seed = 1u64;
    let mut weights_path = None;
    let mut tokens = 24usize;
    let mut sequences = 2usize;
    let mut widen = Vec::new();
    let mut grow = Vec::new();
    let mut dump_hidden = false;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("flag value")?;
        match flag.as_str() {
            "--seed" => seed = value.parse()?,
            "--weights" => weights_path = Some(PathBuf::from(value)),
            "--tokens" => tokens = value.parse()?,
            "--sequences" => sequences = value.parse()?,
            "--hidden" => dump_hidden = value == "1",
            "--grow" => {
                let mut parts = value.split(':');
                let (Some(axis), Some(layer), Some(size), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return Err("--grow AXIS:LAYER:SIZE".into());
                };
                let axis = GrowthAxis::from_code(axis.parse()?).ok_or("growth axis code")?;
                let block = match layer {
                    "-" => None,
                    "mtp" => Some(Block::Mtp),
                    index => Some(Block::Main(index.parse()?)),
                };
                grow.push((block, axis, size.parse::<usize>()?));
            }
            "--widen" => {
                let (layer, width) = value.split_once(':').ok_or("--widen LAYER:WIDTH")?;
                widen.push((layer.parse::<usize>()?, width.parse::<usize>()?));
            }
            _ => return Err(format!("unknown flag {flag}").into()),
        }
    }
    let config = match profile.as_str() {
        "tiny" => Config::nacre_tiny(),
        "nacre" => Config::nacre(),
        _ => return Err("profile is tiny or nacre".into()),
    };
    fs::create_dir_all(&out)?;
    let mut rng = Random(seed);
    let mut weights = match &weights_path {
        Some(path) => Weights::load_safetensors(config, path)?,
        None => {
            let table = config.tensor_table()?;
            let tensors = table
                .iter()
                .map(|spec| {
                    (0..spec.count)
                        .map(|_| sample(&spec.name, &spec.shape, &mut rng))
                        .collect()
                })
                .collect();
            Weights::from_tensors(config, tensors)?
        }
    };
    for &(layer, width) in &widen {
        weights.grow_intermediate(Block::Main(layer), width)?;
    }
    for &(block, axis, size) in &grow {
        weights.grow(block, axis, size)?;
    }
    if weights_path.is_none() || !widen.is_empty() || !grow.is_empty() {
        weights.save_safetensors(out.join("model.safetensors"))?;
    }
    let scorer = Scorer::from_weights(&weights)?;
    let vocabulary = weights.config().v as u64;
    let mut json = String::from("{\"sequences\":[");
    for index in 0..sequences {
        let ids: Vec<u32> = (0..tokens)
            .map(|_| (rng.next_u64() % vocabulary) as u32)
            .collect();
        let mut session = scorer.session()?;
        let mut losses = Vec::new();
        let mut hidden = Vec::new();
        for (t, &id) in ids.iter().enumerate().take(ids.len() - 1) {
            let state = session.push_hidden(id)?;
            let logits = session.logits_for(&state)?;
            losses.push(token_loss(&logits, ids[t + 1])?);
            if dump_hidden {
                hidden.push(state);
            }
        }
        if index > 0 {
            json.push(',');
        }
        let list = |values: &mut dyn Iterator<Item = String>| values.collect::<Vec<_>>().join(",");
        write!(
            json,
            "{{\"ids\":[{}],\"losses\":[{}],\"hidden\":[{}]}}",
            list(&mut ids.iter().map(u32::to_string)),
            list(&mut losses.iter().map(u64::to_string)),
            list(
                &mut hidden
                    .iter()
                    .map(|row| format!("[{}]", list(&mut row.iter().map(i32::to_string))))
            ),
        )?;
    }
    json.push_str("]}");
    fs::write(out.join("losses.json"), json)?;
    Ok(())
}
