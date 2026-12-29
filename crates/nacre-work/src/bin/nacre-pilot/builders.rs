//! Closed-form and bounded, deterministic writes on the disposable fixture.
use nacre_edit::{
    DataRef, EditPayload, Kind, Limits, Op, Origin, Probe, Recipe, Region, Span, probe_result_hash,
    recipe_input_hash,
};
use nacre_model::Config;
use nacre_store::{Manifest, PinnedVersion};
use nacre_work::{APPROXIMATE_OPTIMIZER, ApproximateRegion, ReplayMetadata};

use super::Result;
use super::fixture::{KEYS, MEMBERS, TOKENS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builder {
    Unigram,
    Bigram,
    Optimizer,
}

impl Builder {
    pub fn name(self) -> &'static str {
        match self {
            Self::Unigram => "unigram",
            Self::Bigram => "bigram",
            Self::Optimizer => "optimizer",
        }
    }
}

fn region(parent: &Manifest, name: &str, dims: &[usize]) -> Result<Region> {
    let ordinal = parent
        .tensors()
        .iter()
        .position(|t| t.name() == name)
        .ok_or("missing tensor")?;
    let dst = Region {
        tensor_id: ordinal.try_into()?,
        slot: None,
        axes: dims
            .iter()
            .map(|&n| Span {
                lo: 0,
                hi: n as u32,
            })
            .collect(),
    };
    dst.resolve(parent)?;
    Ok(dst)
}

fn replace(dst: Region, values: impl IntoIterator<Item = f32>) -> Op {
    Op::Replace {
        dst,
        values: values.into_iter().map(f32::to_bits).collect(),
    }
}

pub struct Build {
    input: DataRef,
    // Add one on the support. No fitted cells outside [0, TOKENS).
    unigram: [f64; TOKENS],
    by_key: [[f64; TOKENS]; KEYS],
    representatives: [Option<u32>; KEYS],
}

impl Build {
    pub fn new(ids: &[u32]) -> Result<Self> {
        let bytes: Vec<_> = ids.iter().flat_map(|x| x.to_le_bytes()).collect();
        let mut build = Self {
            input: DataRef {
                content_hash: recipe_input_hash(&bytes, &Limits::default())?,
                license: "synthetic-fixture-only".into(),
                locator: None,
            },
            unigram: [1.0; TOKENS],
            by_key: [[1.0; TOKENS]; KEYS],
            representatives: [None; KEYS],
        };
        for pair in ids.windows(2) {
            let k = pair[0] as usize / MEMBERS;
            let y = pair[1] as usize;
            build.unigram[y] += 1.0;
            build.by_key[k][y] += 1.0;
            build.representatives[k].get_or_insert(pair[0]);
        }
        Ok(build)
    }

    // Treat every untouched vocabulary row (logit zero) as 1/1024 of a
    // count. Use the same offset for all three fits, so the complete head,
    // including the 154816 untouched logits, participates in the softmax.
    fn unigram_logit(&self, y: usize) -> f64 {
        (1024.0 * self.unigram[y]).ln()
    }

    fn key_logit(&self, k: usize, y: usize) -> f64 {
        let row = &self.by_key[k];
        let count = self.unigram.iter().sum::<f64>() * row[y] / row.iter().sum::<f64>();
        (1024.0 * count).ln()
    }

    // Add log p(group | key) - log p(group) to the existing unigram
    // logits, retaining the parent's within-group member frequencies.
    fn correction(&self, group: usize, key: usize) -> f64 {
        let probability = |row: &[f64]| {
            let start = group * MEMBERS;
            row[start..start + MEMBERS].iter().sum::<f64>() / row.iter().sum::<f64>()
        };
        (probability(&self.by_key[key]) / probability(&self.unigram)).ln()
    }

    /// RMS logit error of the pooled fit vs the unpooled smoothed key
    /// table, before fp32 storage, normalization and scorer quantization.
    pub fn bigram_rmse(&self) -> f64 {
        let mut error = 0.0;
        for k in 0..KEYS {
            for y in 0..TOKENS {
                let pooled = self.unigram_logit(y) + self.correction(y / MEMBERS, k);
                error += (pooled - self.key_logit(k, y)).powi(2);
            }
        }
        (error / (KEYS * TOKENS) as f64).sqrt()
    }

    pub fn edit(&self, builder: Builder, parent: &PinnedVersion) -> Result<EditPayload> {
        let manifest = parent.manifest();
        if manifest.config() != &Config::nacre_tiny() {
            return Err("only disposable nacre-tiny is supported".into());
        }
        let method = format!("tiny-{}-v1", builder.name());
        let mut recipe = Recipe {
            contributor: Origin::Script {
                builder_id: method.clone(),
            },
            method,
            data: vec![self.input.clone()],
            probes: vec![],
            optimizer: "none".into(),
            settings: manifest.model_hash().to_vec(),
            seed: [0; 32],
        };
        let head = region(manifest, "lm_head.weight", &[TOKENS, KEYS])?;
        // A one-hot embedding with unit gain gives a hidden coordinate
        // approximately sqrt(H). Inactive channels stay at genesis.
        let scale = (manifest.config().h as f64).sqrt().recip();
        let one_hot =
            (0..TOKENS).flat_map(|id| (0..KEYS).map(move |k| f32::from(id / MEMBERS == k)));
        let operations = match builder {
            Builder::Unigram => {
                let values =
                    (0..TOKENS).flat_map(|y| [(self.unigram_logit(y) * scale) as f32; KEYS]);
                vec![
                    replace(
                        region(manifest, "embed_tokens.weight", &[TOKENS, KEYS])?,
                        one_hot,
                    ),
                    replace(region(manifest, "norm.weight", &[KEYS])?, [1.0; KEYS]),
                    replace(head, values),
                ]
            }
            Builder::Bigram => {
                // Factor the 64 x 8 residual by output group, with no
                // truncation of the pooled fit. Leave embedding and gain intact.
                let right = (0..KEYS)
                    .flat_map(|g| (0..KEYS).map(move |k| (self.correction(g, k) as f32).to_bits()));
                vec![Op::LowRankAdd {
                    dst: head,
                    rank: KEYS as u32,
                    left: one_hot.map(f32::to_bits).collect(),
                    right: right.collect(),
                    scale: (scale as f32).to_bits(),
                }]
            }
            Builder::Optimizer => vec![self.optimize(parent, head, &mut recipe)?],
        };
        Ok(EditPayload {
            rebase: false,
            kind: Kind::Refine,
            operations,
            recipe,
        })
    }

    fn optimize(&self, parent: &PinnedVersion, head: Region, recipe: &mut Recipe) -> Result<Op> {
        let weights = parent.store().materialize(parent.manifest())?;
        // The zero attention and FFN tensors keep the streams independent
        // of history. Capture one observed representative per nonempty key.
        let ids: Vec<_> = self.representatives.iter().flatten().copied().collect();
        let hidden = weights.forward_hidden(&ids, false)?;
        let x: Vec<_> = hidden
            .main
            .iter()
            .flat_map(|row| row[..KEYS].iter().copied())
            .collect();
        let target: Vec<_> = ids
            .iter()
            .flat_map(|&id| {
                (0..TOKENS).map(move |y| self.key_logit(id as usize / MEMBERS, y) as f32)
            })
            .collect();

        let metadata = ReplayMetadata {
            region: head.clone(),
            seed: recipe.seed,
            steps: 1,
            // Sum of squared logit errors. With orthogonal keys of norm
            // about 4, lr=1/64 removes about half the residual each step.
            learning_rate: 1.0 / 64.0,
            limits: nacre_work::Limits {
                region_cells: (TOKENS * KEYS) as u64,
                graph_nodes: 16,
                graph_elements: 4096,
            },
            objective_settings: parent.manifest().model_hash().to_vec(),
        };
        recipe.optimizer = APPROXIMATE_OPTIMIZER.into();
        recipe.settings = metadata.encode_settings()?;
        recipe.probes.push(Probe {
            name: "main.hidden.first-key-prefix-v1".into(),
            config: parent.manifest().model_hash().to_vec(),
            result_hash: probe_result_hash(
                &x.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>(),
                &Limits::default(),
            )?,
        });
        let region = ApproximateRegion::open(&weights, metadata)?;
        let replacement = region.optimize(|w, ctx| {
            let x = ctx.constant(&x, &[ids.len(), KEYS])?;
            let target = ctx.constant(&target, &[ids.len(), TOKENS])?;
            Ok(x.matmul(&w.t()?)?.sub(&target)?.sqr()?.sum_all()?)
        })?;
        Ok(replace(head, replacement.values().iter().copied()))
    }
}
