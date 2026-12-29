//! Local training tests, ignored by default. A contributor
//! fits two nacre-tiny models from catalog text, a lightly trained base and a
//! better trained copy, then builds edits and checks them locally.
//!
//! Run: NACRE_LOCAL_TRAINING_OUT=<output-directory> cargo test -p nacre --test local_training -- --ignored --nocapture
//!
//! The contributor signing tests reuse the edits
//! (`contributor::sign_commitment`, `contributor::sign_opening`),
//! driven by `tools/training-probe/probe.sh` and `tools/training-probe/reveal.sh`.
//!
//! A gradient-trained edit exercises the same local gate
//! (`gradient_trained_edit`, see `mod gradient`):
//! NACRE_GRADIENT_OUT=<output-directory> cargo test -p nacre --test local_training
//!   gradient_trained_edit -- --ignored --nocapture
//!
//! The local gate mirrors `crates/nacre-work/src/bin/nacre-pilot/gate.rs`:
//! decode, declaration check against the parent, admission, application,
//! patch verification, requantization and the exact integer scorer. It
//! scores held-out catalog loss documents, not the trial's drawn exam.
#![cfg(unix)]

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt::Write as _,
    fs,
    path::Path,
};

use nacre_codec::{Decode, Hash, HashContext, h};
use nacre_edit::{
    AdmissionLocks, EditPayload, Kind, Limits, Op, Origin, Prefix, Recipe, Region, Span,
    TrialContext, recipe_input_hash,
};
use nacre_model::{Config, Profile};
use nacre_rules::ParameterTable;
use nacre_scorer::{Scorer, ceilroot, rn, token_loss};
use nacre_store::{Manifest, Patch, PinnedVersion, Point, Release, Store};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Only the unigram owners change, so every hidden state depends on the
/// current token alone. The local loss cache relies on this allowlist.
const OWNERS: [&str; 3] = ["embed_tokens.weight", "norm.weight", "lm_head.weight"];

fn hex(hash: Hash) -> String {
    let mut text = String::with_capacity(64);
    for byte in hash {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

/// Loss documents of the pinned test network genesis catalog, by document ID.
fn loss_documents(repo: &Path) -> Result<Vec<(Hash, Vec<u32>)>> {
    let objects = nacre_replay::fixture_genesis_objects(repo)?;
    let mut documents = BTreeMap::new();
    for record in objects
        .records()
        .filter(|record| record.kind() == "Problem")
    {
        let problem = nacre_exam::Problem::decode_exact(record.wire())?;
        if let nacre_exam::Body::Loss(id) = problem.body {
            let raw = objects
                .get("Document", &id)
                .ok_or("missing loss document")?
                .wire();
            let document = nacre_exam::Document::decode_exact(raw)?;
            documents.insert(id, document.tokens.as_slice().to_vec());
        }
    }
    Ok(documents.into_iter().collect())
}

/// A closed-form unigram fit: add-one counts over the training targets.
/// Untouched vocabulary rows keep logit 0, i.e. 1/1024 of a count.
struct Unigram {
    logits: BTreeMap<u32, f64>,
    targets: usize,
}

impl Unigram {
    fn fit<'a>(documents: impl IntoIterator<Item = &'a [u32]>) -> Self {
        let mut counts = BTreeMap::<u32, f64>::new();
        let mut targets = 0;
        for tokens in documents {
            for &target in tokens.iter().skip(1) {
                *counts.entry(target).or_insert(1.0) += 1.0;
                targets += 1;
            }
        }
        let logits = counts
            .into_iter()
            .map(|(token, count)| (token, (1024.0 * count).ln()))
            .collect();
        Self { logits, targets }
    }

    fn head_value(&self, token: u32, scale: f64) -> f32 {
        self.logits
            .get(&token)
            .map_or(0.0, |logit| (logit * scale) as f32)
    }
}

fn region(parent: &Manifest, name: &str, dims: &[(u32, u32)]) -> Result<Region> {
    let ordinal = parent
        .tensors()
        .iter()
        .position(|tensor| tensor.name() == name)
        .ok_or("missing tensor")?;
    let region = Region {
        tensor_id: ordinal.try_into()?,
        slot: None,
        axes: dims.iter().map(|&(lo, hi)| Span { lo, hi }).collect(),
    };
    region.resolve(parent)?;
    Ok(region)
}

fn replace(dst: Region, values: impl IntoIterator<Item = f32>) -> Op {
    Op::Replace {
        dst,
        values: values.into_iter().map(f32::to_bits).collect(),
    }
}

fn payload(method: &str, data: &[u8], parent: &Manifest, operations: Vec<Op>) -> Result<Vec<u8>> {
    let limits = Limits::default();
    let recipe = Recipe {
        contributor: Origin::Script {
            builder_id: method.into(),
        },
        method: method.into(),
        // The node's `inert` build profile and `work/check-local`
        // refuse recipes that name external data, so the fitted
        // documents are bound through the settings bytes instead.
        data: vec![],
        probes: vec![],
        optimizer: "none".into(),
        settings: [
            parent.model_hash().as_slice(),
            recipe_input_hash(data, &limits)?.as_slice(),
        ]
        .concat(),
        seed: [0; 32],
    };
    Ok(EditPayload {
        rebase: false,
        kind: Kind::Refine,
        operations,
        recipe,
    }
    .encode(&limits)?)
}

/// Install the lightly trained base: one shared embedding channel, unit
/// norm gain and the fitted head column. Mirrors nacre-pilot's unigram builder.
fn install(parent: &Manifest, base: &Unigram, data: &[u8]) -> Result<Vec<u8>> {
    let config = parent.config();
    if config != &Config::nacre_tiny() {
        return Err("expected the nacre-tiny genesis layout".into());
    }
    let vocabulary = u32::try_from(config.v)?;
    let scale = (config.h as f64).sqrt().recip();
    payload(
        "train0-tiny-unigram-install-v1",
        data,
        parent,
        vec![
            replace(
                region(parent, "embed_tokens.weight", &[(0, vocabulary), (0, 1)])?,
                std::iter::repeat_n(1.0, config.v),
            ),
            replace(region(parent, "norm.weight", &[(0, 1)])?, [1.0]),
            replace(
                region(parent, "lm_head.weight", &[(0, vocabulary), (0, 1)])?,
                (0..vocabulary).map(|token| base.head_value(token, scale)),
            ),
        ],
    )
}

/// Transplant every head row where the better trained copy differs.
fn transplant(
    parent: &Manifest,
    base: &Unigram,
    better: &Unigram,
    data: &[u8],
) -> Result<(Vec<u8>, usize)> {
    let scale = (parent.config().h as f64).sqrt().recip();
    let mut operations = Vec::new();
    for &token in better.logits.keys().chain(base.logits.keys()) {
        let value = better.head_value(token, scale);
        if value.to_bits() != base.head_value(token, scale).to_bits()
            && !operations
                .iter()
                .any(|op| matches!(op, Op::Replace { dst, .. } if dst.axes[0].lo == token))
        {
            operations.push(replace(
                region(parent, "lm_head.weight", &[(token, token + 1), (0, 1)])?,
                [value],
            ));
        }
    }
    let rows = operations.len();
    Ok((
        payload("train0-tiny-row-transplant-v1", data, parent, operations)?,
        rows,
    ))
}

/// Useless edits on the model whose head holds `current`. `nudge` 0
/// rewrites the rarest fitted head row with the value it already holds.
/// `nudge` 1 moves that row by one float ulp, which changes the model
/// without a measurable gain.
fn useless(parent: &Manifest, current: &Unigram, data: &[u8], nudge: u32) -> Result<Vec<u8>> {
    let scale = (parent.config().h as f64).sqrt().recip();
    let (&token, _) = current
        .logits
        .iter()
        .min_by(|a, b| a.1.total_cmp(b.1))
        .ok_or("empty base")?;
    let value = f32::from_bits(current.head_value(token, scale).to_bits() + nudge);
    payload(
        if nudge == 0 {
            "train0-tiny-noop-v1"
        } else {
            "train0-tiny-ulp-v1"
        },
        data,
        parent,
        vec![replace(
            region(parent, "lm_head.weight", &[(token, token + 1), (0, 1)])?,
            [value],
        )],
    )
}

struct Scores {
    sum: u64,
    targets: u64,
    means: Vec<i64>,
    endpoint: i64,
}

impl Scores {
    /// Exact scorer losses per held-out document, one family each. The
    /// owner allowlist makes each hidden state depend only on its token.
    fn measure(scorer: &Scorer, documents: &[&[u32]]) -> Result<Self> {
        let mut hidden = BTreeMap::<u32, Vec<i32>>::new();
        // Per hidden state: logits and the exact loss of target 0. 03's only
        // target-dependent term is -x[y] * A, as in nacre-pilot's score.rs.
        let mut rows = BTreeMap::<Vec<i32>, (Vec<i32>, i64)>::new();
        let (mut sum, mut targets, mut means) = (0u64, 0u64, Vec::new());
        for tokens in documents {
            let mut loss = 0u64;
            for pair in tokens.windows(2) {
                let state = match hidden.entry(pair[0]) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        let state = scorer.session()?.push_hidden(pair[0])?;
                        if let Entry::Vacant(row) = rows.entry(state.clone()) {
                            let logits = scorer.session()?.logits_for(&state)?;
                            let base = i64::try_from(token_loss(&logits, 0)?)?;
                            row.insert((logits, base));
                        }
                        entry.insert(state)
                    }
                };
                let (logits, base) = &rows[state];
                let target = usize::try_from(pair[1])?;
                let delta = i64::from(logits[0])
                    - i64::from(*logits.get(target).ok_or("token outside vocabulary")?);
                loss += u64::try_from(base + delta * i64::from(nacre_scorer::A))?;
            }
            let count = tokens.len() as u64 - 1;
            sum += loss;
            targets += count;
            means.push(i64::try_from(rn(loss.into(), count.into())?)?);
        }
        let endpoint = rn(
            means.iter().copied().map(i128::from).sum(),
            means.len() as u128,
        )?;
        Ok(Self {
            sum,
            targets,
            means,
            endpoint: endpoint.try_into()?,
        })
    }

    /// The same check against one live session per document, for a sample.
    fn spot_check(scorer: &Scorer, tokens: &[u32]) -> Result<u64> {
        let mut session = scorer.session()?;
        let mut loss = 0;
        for pair in tokens.windows(2) {
            let state = session.push_hidden(pair[0])?;
            loss += token_loss(&scorer.session()?.logits_for(&state)?, pair[1])?;
        }
        Ok(loss)
    }

    /// Paired endpoint gain and its standard error, as in nacre-pilot's score.rs.
    fn paired(&self, child: &Self) -> Result<(i64, u64)> {
        let n = self.means.len() as u128;
        let (mut a, mut b) = (0i128, 0u128);
        for (&before, &after) in self.means.iter().zip(&child.means) {
            let d = i128::from(before - after);
            a += d;
            b += d.unsigned_abs().pow(2);
        }
        let variance = (n * b - a.unsigned_abs().pow(2)).div_ceil((n - 1) * n * n);
        Ok((
            self.endpoint - child.endpoint,
            ceilroot(variance).try_into()?,
        ))
    }
}

struct Gate {
    parent: PinnedVersion,
    scorer: Scorer,
    scores: Scores,
    floor: i128,
    zscore: i128,
}

impl Gate {
    fn consider(
        &mut self,
        name: &str,
        bytes: &[u8],
        documents: &[&[u32]],
        keep: bool,
    ) -> Result<serde_json::Value> {
        let limits = Limits::default();
        let payload = EditPayload::decode(bytes, &limits)?;
        let anchor = *self.parent.release();
        let start = anchor.point.height + 1;
        let context = TrialContext {
            anchor,
            rules: [0; 32],
            start,
            trial: 0,
            first_inclusion: start + 1,
            last_inclusion: start + 1,
        };
        let declaration = payload.declaration(anchor.point.height, &limits)?;
        if !declaration.changes.is_empty() {
            return Err("unexpected structural change".into());
        }
        let checked = declaration.check(&self.parent, context, &limits)?;
        if checked
            .accesses()
            .iter()
            .any(|access| !OWNERS.contains(&access.binding.name.as_str()))
        {
            return Err("write outside the unigram owners".into());
        }
        let admitted = AdmissionLocks::new(context, limits)?
            .admit(checked)?
            .ok_or("admission refused")?;
        let mut prefix = Prefix::new(
            &self.parent,
            context,
            context.first_inclusion,
            limits,
            self.parent.manifest().stats().parameters,
        )?;
        let candidate = prefix.apply(&admitted, &payload)?;
        let store = self.parent.store();
        for field in candidate.fields().values() {
            store.put_field(field)?;
        }
        let model = candidate.manifest().model_hash();
        let source = *self.parent.release();
        let target = Release {
            point: Point {
                height: prefix.inclusion_height(),
                model,
            },
            block_id: model,
            ..source
        };
        let patch = Patch::build(
            source,
            target,
            self.parent.manifest(),
            candidate.manifest().clone(),
        )?;
        let verified = patch.verify(self.parent.manifest(), |_, _| Ok(()))?;
        let (weights, _) = self
            .scorer
            .quantized_weights()
            .requantize_measured(store, &verified)?;
        let scorer = Scorer::from_quantized(weights);
        let scores = Scores::measure(&scorer, documents)?;
        let spot = Scores::spot_check(&scorer, documents[0])?;
        let (gain, se) = self.scores.paired(&scores)?;
        let accepted = i128::from(gain) >= self.floor + self.zscore * i128::from(se);
        let report = serde_json::json!({
            "edit": name,
            "edit_id": hex(h(HashContext::EditPayload, bytes)),
            "edit_bytes": bytes.len(),
            "operations": payload.operations.len(),
            "parent_model": hex(self.parent.manifest().model_hash()),
            "candidate_model": hex(model),
            "parent_loss_nats_per_target": self.scores.sum as f64 / (self.scores.targets as f64 * nacre_scorer::F as f64),
            "candidate_loss_nats_per_target": scores.sum as f64 / (scores.targets as f64 * nacre_scorer::F as f64),
            "gain_ticks": gain,
            "se_ticks": se,
            "required_ticks": (self.floor + self.zscore * i128::from(se)).to_string(),
            "accepted": accepted,
            "spot_check_matches": spot == Scores::measure(&scorer, &documents[..1])?.sum,
        });
        if accepted && keep {
            prefix.accept(candidate, gain)?;
            store.put_manifest(prefix.manifest())?;
            self.parent = store.pin(&target, |_| Ok(()))?;
            self.scorer = scorer;
            self.scores = scores;
        }
        Ok(report)
    }
}

#[test]
#[ignore = "Writes test artifacts to NACRE_LOCAL_TRAINING_OUT"]
fn contributor_builds_and_checks_locally() -> Result<()> {
    let out = std::env::var_os("NACRE_LOCAL_TRAINING_OUT").ok_or("set NACRE_LOCAL_TRAINING_OUT")?;
    let out = Path::new(&out);
    fs::create_dir_all(out)?;
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let documents = loss_documents(&repo)?;
    // Odd positions are held out for the local check. The lightly trained
    // base sees every twentieth document, the better copy all even ones.
    let held_out: Vec<&[u32]> = documents
        .iter()
        .skip(1)
        .step_by(2)
        .map(|d| d.1.as_slice())
        .collect();
    let small = Unigram::fit(documents.iter().step_by(20).map(|d| d.1.as_slice()));
    let large = Unigram::fit(documents.iter().step_by(2).map(|d| d.1.as_slice()));
    let data = |step: usize| -> Vec<u8> {
        documents
            .iter()
            .step_by(step)
            .flat_map(|(id, _)| id.iter().copied())
            .collect()
    };

    let store = Store::open(out.join("store"))?;
    let zero = Manifest::genesis(Profile::NacreTiny)?;
    let model = store.put_manifest(&zero)?;
    let release = Release::new(3_232_846, 0, model, Point { height: 0, model })?;
    let parent = store.pin(&release, |_| Ok(()))?;
    let scorer = Scorer::from_pinned(&parent)?;
    let scores = Scores::measure(&scorer, &held_out)?;
    let table = ParameterTable::private_tiny();
    let mut gate = Gate {
        parent,
        scorer,
        scores,
        floor: table.value(6, "Floor").ok_or("Floor")?.try_into()?,
        zscore: table.value(6, "ZScore").ok_or("ZScore")?.try_into()?,
    };

    let install = install(&zero, &small, &data(20))?;
    fs::write(out.join("edit-install.nbe"), &install)?;
    let first = gate.consider("install-lightly-trained-base", &install, &held_out, true)?;
    println!("{first}");

    let base = gate.parent.manifest().clone();
    let (transplant, rows) = transplant(&base, &small, &large, &data(2))?;
    fs::write(out.join("edit-transplant.nbe"), &transplant)?;
    let mut second = gate.consider("transplant-better-rows", &transplant, &held_out, true)?;
    second["transplanted_rows"] = rows.into();
    println!("{second}");
    // The signing test lands the transplant before the no-op edit, so that edit
    // nudges the transplanted model.
    let transplanted = gate.parent.manifest().clone();

    // A refused edit is a rejection, as in nacre-pilot's gate.
    let mut refused = |name: &str, bytes: &[u8]| -> Result<serde_json::Value> {
        Ok(gate
            .consider(name, bytes, &held_out, false)
            .unwrap_or_else(|error| {
                serde_json::json!({
                    "edit": name,
                    "edit_id": hex(h(HashContext::EditPayload, bytes)),
                    "edit_bytes": bytes.len(),
                    "accepted": false,
                    "refused": format!("{error:?}"),
                })
            }))
    };
    let noop = useless(&transplanted, &large, &data(2), 0)?;
    fs::write(out.join("edit-useless-same.nbe"), &noop)?;
    let third = refused("useless-same-value", &noop)?;
    println!("{third}");
    let ulp = useless(&transplanted, &large, &data(2), 1)?;
    fs::write(out.join("edit-useless-ulp.nbe"), &ulp)?;
    let fourth = refused("useless-one-ulp", &ulp)?;
    println!("{fourth}");

    let summary = serde_json::json!({
        "documents": documents.len(),
        "held_out": held_out.len(),
        "base_training_targets": small.targets,
        "better_training_targets": large.targets,
        "base_support": small.logits.len(),
        "better_support": large.logits.len(),
        "zero_model": hex(zero.model_hash()),
        "results": [first, second, third, fourth],
    });
    fs::write(out.join("step2.json"), serde_json::to_vec_pretty(&summary)?)?;
    Ok(())
}

/// A gradient-trained edit. Full-batch Adam on the model's own token
/// embedding, final norm gain and output head, on the even catalog loss
/// documents. The odd-numbered documents are held out.
///
/// The recipe was fixed before any exam result and is not tuned to it:
/// Adam (learning rate 0.01, betas 0.9 and 0.999, epsilon 1e-8, no weight
/// decay), 100 full-batch steps of the mean next-token cross-entropy over
/// every training target, in f64 with exact analytic gradients (checked
/// against central differences below).
///
/// Every gradient of the all-zero genesis model is exactly zero, so the
/// initialization only breaks that saddle: the final RMS gain starts at one
/// (the usual norm initialization), the embedding rows of the tokens that
/// occur as inputs in the training text start at seeded N(0, 1) (the usual
/// embedding initialization), and the head starts at its parent value,
/// zero. Rows of tokens that never occur as inputs get no gradient and keep
/// their parent value. The transformer blocks stay at genesis: there every
/// block gradient is a product of two zero factors, so gradient descent
/// leaves them unchanged, and at zero they pass the residual stream through.
mod gradient {
    use std::collections::BTreeMap;

    pub const STEPS: usize = 100;
    pub const LEARNING_RATE: f64 = 0.01;
    pub const BETAS: (f64, f64) = (0.9, 0.999);
    pub const EPSILON: f64 = 1e-8;
    /// The float workbench's RMS epsilon (`forward/math.rs`).
    const RMS_EPS: f64 = 1e-5;

    /// splitmix64 and Box-Muller: a seeded standard normal stream.
    pub struct Normal(pub u64);

    impl Normal {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        /// Uniform on (0, 1].
        fn uniform(&mut self) -> f64 {
            ((self.next_u64() >> 11) as f64 + 1.0) / (1u64 << 53) as f64
        }

        pub fn sample(&mut self) -> f64 {
            let (u, v) = (self.uniform(), self.uniform());
            (-2.0 * u.ln()).sqrt() * (std::f64::consts::TAU * v).cos()
        }
    }

    /// Bigram counts of a text: per input token, its targets and total.
    pub struct Counts {
        pub rows: BTreeMap<u32, (Vec<(usize, f64)>, f64)>,
        pub targets: f64,
    }

    impl Counts {
        pub fn new<'a>(documents: impl IntoIterator<Item = &'a [u32]>) -> Self {
            let mut table = BTreeMap::<u32, BTreeMap<u32, f64>>::new();
            let mut targets = 0.0;
            for tokens in documents {
                for pair in tokens.windows(2) {
                    *table
                        .entry(pair[0])
                        .or_default()
                        .entry(pair[1])
                        .or_insert(0.0) += 1.0;
                    targets += 1.0;
                }
            }
            let rows = table
                .into_iter()
                .map(|(x, row)| {
                    let total = row.values().sum();
                    let row = row.into_iter().map(|(y, c)| (y as usize, c)).collect();
                    (x, (row, total))
                })
                .collect();
            Self { rows, targets }
        }
    }

    /// The trainable parameters. With the blocks at genesis the final hidden
    /// state is `gain * x / rms(x)` for the input token's embedding row `x`.
    #[derive(Clone)]
    pub struct Params {
        pub h: usize,
        pub v: usize,
        /// Embedding rows by token; every other row is zero.
        pub embed: BTreeMap<u32, Vec<f64>>,
        pub gain: Vec<f64>,
        /// The complete head, `v` rows of `h`.
        pub head: Vec<f64>,
    }

    pub struct Gradient {
        pub embed: BTreeMap<u32, Vec<f64>>,
        pub gain: Vec<f64>,
        pub head: Vec<f64>,
    }

    impl Params {
        pub fn init(h: usize, v: usize, inputs: impl IntoIterator<Item = u32>, seed: u64) -> Self {
            let mut normal = Normal(seed);
            let embed = inputs
                .into_iter()
                .map(|x| (x, (0..h).map(|_| normal.sample()).collect()))
                .collect();
            Self {
                h,
                v,
                embed,
                gain: vec![1.0; h],
                head: vec![0.0; v * h],
            }
        }

        /// The same values after fp32 storage.
        pub fn stored(&self) -> Self {
            let round = |values: &[f64]| -> Vec<f64> {
                values.iter().map(|&x| f64::from(x as f32)).collect()
            };
            Self {
                h: self.h,
                v: self.v,
                embed: self.embed.iter().map(|(&x, row)| (x, round(row))).collect(),
                gain: round(&self.gain),
                head: round(&self.head),
            }
        }

        /// Normalized input and hidden state for one embedding row.
        fn hidden(&self, x: &[f64]) -> (f64, Vec<f64>, Vec<f64>) {
            let squares: f64 = x.iter().map(|value| value * value).sum();
            let r = (squares / self.h as f64 + RMS_EPS).sqrt();
            let n: Vec<f64> = x.iter().map(|value| value / r).collect();
            let hidden = n.iter().zip(&self.gain).map(|(a, g)| a * g).collect();
            (r, n, hidden)
        }

        fn logits(&self, hidden: &[f64], out: &mut [f64]) {
            for (b, z) in out.iter_mut().enumerate() {
                let row = &self.head[b * self.h..(b + 1) * self.h];
                let mut sum = 0.0;
                for j in 0..self.h {
                    sum += row[j] * hidden[j];
                }
                *z = sum;
            }
        }

        /// Mean next-token cross-entropy in nats, and optionally its gradient.
        pub fn loss(&self, counts: &Counts, gradient: bool) -> (f64, Option<Gradient>) {
            let (h, v) = (self.h, self.v);
            let mut total = 0.0;
            let mut grad = gradient.then(|| Gradient {
                embed: BTreeMap::new(),
                gain: vec![0.0; h],
                head: vec![0.0; v * h],
            });
            let zero = vec![0.0; h];
            let mut z = vec![0.0; v];
            for (input, (row, count)) in &counts.rows {
                let x = self.embed.get(input).unwrap_or(&zero);
                let (r, n, hidden) = self.hidden(x);
                self.logits(&hidden, &mut z);
                let max = z.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                let sum: f64 = z.iter().map(|value| (value - max).exp()).sum();
                let lse = max + sum.ln();
                total += count * lse - row.iter().map(|&(y, c)| c * z[y]).sum::<f64>();
                let Some(grad) = grad.as_mut() else { continue };
                // dL/dz = (count * softmax - targets) / N.
                for value in z.iter_mut() {
                    *value = count * (*value - lse).exp() / counts.targets;
                }
                for &(y, c) in row {
                    z[y] -= c / counts.targets;
                }
                let mut d_hidden = vec![0.0; h];
                for (b, &dz) in z.iter().enumerate() {
                    let row = &self.head[b * h..(b + 1) * h];
                    let g = &mut grad.head[b * h..(b + 1) * h];
                    for j in 0..h {
                        g[j] += dz * hidden[j];
                        d_hidden[j] += dz * row[j];
                    }
                }
                let mut d_n = vec![0.0; h];
                for j in 0..h {
                    grad.gain[j] += d_hidden[j] * n[j];
                    d_n[j] = d_hidden[j] * self.gain[j];
                }
                if self.embed.contains_key(input) {
                    let dot: f64 = d_n.iter().zip(&n).map(|(a, b)| a * b).sum();
                    let d_x = (0..h)
                        .map(|j| (d_n[j] - n[j] * dot / h as f64) / r)
                        .collect();
                    grad.embed.insert(*input, d_x);
                }
            }
            (total / counts.targets, grad)
        }
    }

    /// Adam with bias correction, one moment pair per parameter.
    pub struct Adam {
        step: i32,
        moments: Vec<(Vec<f64>, Vec<f64>)>,
    }

    impl Adam {
        pub fn new() -> Self {
            Self {
                step: 0,
                moments: Vec::new(),
            }
        }

        pub fn update(&mut self, params: &mut Params, gradient: &Gradient) {
            self.step += 1;
            let mut slots: Vec<(&mut Vec<f64>, &Vec<f64>)> = params
                .embed
                .iter_mut()
                .map(|(x, row)| (row, &gradient.embed[x]))
                .collect();
            slots.push((&mut params.gain, &gradient.gain));
            slots.push((&mut params.head, &gradient.head));
            if self.moments.is_empty() {
                self.moments = slots
                    .iter()
                    .map(|(p, _)| (vec![0.0; p.len()], vec![0.0; p.len()]))
                    .collect();
            }
            let (b1, b2) = BETAS;
            let c1 = 1.0 - b1.powi(self.step);
            let c2 = 1.0 - b2.powi(self.step);
            for ((param, grad), (m, s)) in slots.into_iter().zip(&mut self.moments) {
                for i in 0..param.len() {
                    m[i] = b1 * m[i] + (1.0 - b1) * grad[i];
                    s[i] = b2 * s[i] + (1.0 - b2) * grad[i] * grad[i];
                    param[i] -= LEARNING_RATE * (m[i] / c1) / ((s[i] / c2).sqrt() + EPSILON);
                }
            }
        }
    }

    /// Central differences against the analytic gradient on a few cells.
    pub fn check_gradient(
        params: &Params,
        counts: &Counts,
        cells: &[(&str, usize)],
    ) -> Vec<(String, f64, f64)> {
        let (_, gradient) = params.loss(counts, true);
        let gradient = gradient.unwrap();
        let first = *params.embed.keys().next().unwrap();
        let delta = 1e-5;
        cells
            .iter()
            .map(|&(name, index)| {
                let probe = |sign: f64| {
                    let mut moved = params.clone();
                    match name {
                        "embed" => moved.embed.get_mut(&first).unwrap()[index] += sign * delta,
                        "gain" => moved.gain[index] += sign * delta,
                        _ => moved.head[index] += sign * delta,
                    }
                    moved.loss(counts, false).0
                };
                let numeric = (probe(1.0) - probe(-1.0)) / (2.0 * delta);
                let analytic = match name {
                    "embed" => gradient.embed[&first][index],
                    "gain" => gradient.gain[index],
                    _ => gradient.head[index],
                };
                (format!("{name}[{index}]"), analytic, numeric)
            })
            .collect()
    }
}

fn trained_payload(
    parent: &Manifest,
    params: &gradient::Params,
    data: &[u8],
    seed: u64,
) -> Result<Vec<u8>> {
    let limits = Limits::default();
    let (dim, vocab) = (u32::try_from(params.h)?, u32::try_from(params.v)?);
    let f32s = |values: &[f64]| values.iter().map(|&x| x as f32).collect::<Vec<_>>();
    let mut operations = Vec::new();
    for (&token, row) in &params.embed {
        operations.push(replace(
            region(
                parent,
                "embed_tokens.weight",
                &[(token, token + 1), (0, dim)],
            )?,
            f32s(row),
        ));
    }
    operations.push(replace(
        region(parent, "norm.weight", &[(0, dim)])?,
        f32s(&params.gain),
    ));
    operations.push(replace(
        region(parent, "lm_head.weight", &[(0, vocab), (0, dim)])?,
        f32s(&params.head),
    ));
    let hyper = format!(
        "adam lr={} b1={} b2={} eps={} steps={} full-batch mean-ce init-seed={seed}",
        gradient::LEARNING_RATE,
        gradient::BETAS.0,
        gradient::BETAS.1,
        gradient::EPSILON,
        gradient::STEPS,
    );
    let recipe = Recipe {
        contributor: Origin::Script {
            builder_id: "train2-tiny-adam-v1".into(),
        },
        method: "train2-tiny-adam-v1".into(),
        // The inert build and check-local refuse recipes that
        // name external data, so the training documents bind via settings.
        data: vec![],
        probes: vec![],
        optimizer: "adam".into(),
        settings: [
            parent.model_hash().as_slice(),
            recipe_input_hash(data, &limits)?.as_slice(),
            hyper.as_bytes(),
        ]
        .concat(),
        seed: blake3::hash(&seed.to_le_bytes()).into(),
    };
    Ok(EditPayload {
        rebase: false,
        kind: Kind::Refine,
        operations,
        recipe,
    }
    .encode(&limits)?)
}

/// A no-op edit on the trained model: one head cell rewritten with its
/// own value (`nudge` 0) or moved by one float ulp (`nudge` 1).
fn trained_useless(
    parent: &Manifest,
    params: &gradient::Params,
    token: u32,
    data: &[u8],
    nudge: u32,
) -> Result<Vec<u8>> {
    let value = params.head[token as usize * params.h] as f32;
    payload(
        if nudge == 0 {
            "train2-tiny-noop-v1"
        } else {
            "train2-tiny-ulp-v1"
        },
        data,
        parent,
        vec![replace(
            region(parent, "lm_head.weight", &[(token, token + 1), (0, 1)])?,
            [f32::from_bits(value.to_bits() + nudge)],
        )],
    )
}

#[test]
#[ignore = "Writes training test artifacts to NACRE_GRADIENT_OUT"]
fn gradient_trained_edit() -> Result<()> {
    let out = std::env::var_os("NACRE_GRADIENT_OUT").ok_or("set NACRE_GRADIENT_OUT")?;
    let out = Path::new(&out);
    fs::create_dir_all(out)?;
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let documents = loss_documents(&repo)?;
    let training: Vec<&[u32]> = documents
        .iter()
        .step_by(2)
        .map(|d| d.1.as_slice())
        .collect();
    let held_out: Vec<&[u32]> = documents
        .iter()
        .skip(1)
        .step_by(2)
        .map(|d| d.1.as_slice())
        .collect();
    let data: Vec<u8> = documents
        .iter()
        .step_by(2)
        .flat_map(|(id, _)| id.iter().copied())
        .collect();
    let train_counts = gradient::Counts::new(training.iter().copied());
    let held_counts = gradient::Counts::new(held_out.iter().copied());
    let config = Config::nacre_tiny();
    let (dim, vocab) = (config.h, config.v);
    let seed = 0x7472_6169_6e32; // "train2"
    let started = std::time::Instant::now();

    let zero_params = gradient::Params {
        embed: BTreeMap::new(),
        gain: vec![0.0; dim],
        head: vec![0.0; vocab * dim],
        h: dim,
        v: vocab,
    };
    let before = (
        zero_params.loss(&train_counts, false).0,
        zero_params.loss(&held_counts, false).0,
    );
    let mut params = gradient::Params::init(dim, vocab, train_counts.rows.keys().copied(), seed);
    let init = (
        params.loss(&train_counts, false).0,
        params.loss(&held_counts, false).0,
    );
    let mut adam = gradient::Adam::new();
    let mut curve = Vec::new();
    let mut gradient_check = Vec::new();
    for step in 0..gradient::STEPS {
        if step == 3 {
            let target = train_counts.rows.values().next().unwrap().0[0].0;
            let cells = [
                ("embed", 0),
                ("embed", 7),
                ("gain", 3),
                ("head", target * dim + 2),
                ("head", 100_000 * dim + 5),
            ];
            for (cell, analytic, numeric) in
                gradient::check_gradient(&params, &train_counts, &cells)
            {
                let error = (analytic - numeric).abs();
                assert!(
                    error <= 1e-7 + 1e-4 * analytic.abs(),
                    "gradient check {cell}: analytic {analytic} numeric {numeric}"
                );
                gradient_check.push(serde_json::json!({
                    "cell": cell, "analytic": analytic, "numeric": numeric,
                }));
            }
        }
        let (loss, gradient) = params.loss(&train_counts, true);
        if step % 10 == 0 {
            let held = params.loss(&held_counts, false).0;
            println!("Training step {step} train {loss:.6} held-out {held:.6}");
            curve.push(serde_json::json!({"step": step, "train": loss, "held_out": held}));
        }
        adam.update(&mut params, &gradient.unwrap());
    }
    let stored = params.stored();
    let after = (
        stored.loss(&train_counts, false).0,
        stored.loss(&held_counts, false).0,
    );
    curve.push(serde_json::json!({"step": gradient::STEPS, "train": after.0, "held_out": after.1}));
    let train_seconds = started.elapsed().as_secs_f64();
    println!("Training completed in {train_seconds:.1} s: train {after:?}");

    let store = Store::open(out.join("store"))?;
    let zero = Manifest::genesis(Profile::NacreTiny)?;
    let model = store.put_manifest(&zero)?;
    let release = Release::new(3_232_846, 0, model, Point { height: 0, model })?;
    let parent = store.pin(&release, |_| Ok(()))?;
    let parent_scorer = Scorer::from_pinned(&parent)?;
    let gate_scorer = Scorer::from_pinned(&parent)?;
    let exact_before = (
        Scores::measure(&parent_scorer, &training)?,
        Scores::measure(&parent_scorer, &held_out)?,
    );
    let table = ParameterTable::private_tiny();
    let mut gate = Gate {
        parent,
        scorer: gate_scorer,
        scores: Scores::measure(&parent_scorer, &held_out)?,
        floor: table.value(6, "Floor").ok_or("Floor")?.try_into()?,
        zscore: table.value(6, "ZScore").ok_or("ZScore")?.try_into()?,
    };
    let trained = trained_payload(&zero, &stored, &data, seed)?;
    fs::write(out.join("edit-trained.nbe"), &trained)?;
    let report = gate.consider("gradient-trained", &trained, &held_out, true)?;
    println!("{report}");
    if report["accepted"] != true {
        return Err("the local gate refused the trained edit".into());
    }
    let exact_after = (
        Scores::measure(&gate.scorer, &training)?,
        Scores::measure(&gate.scorer, &held_out)?,
    );
    let nats =
        |scores: &Scores| scores.sum as f64 / (scores.targets as f64 * nacre_scorer::F as f64);

    let trained_model = gate.parent.manifest().clone();
    let token = train_counts.rows.values().next().unwrap().0[0].0 as u32;
    let mut refused = |name: &str, bytes: &[u8]| -> Result<serde_json::Value> {
        Ok(gate
            .consider(name, bytes, &held_out, false)
            .unwrap_or_else(|error| {
                serde_json::json!({
                    "edit": name,
                    "edit_id": hex(h(HashContext::EditPayload, bytes)),
                    "edit_bytes": bytes.len(),
                    "accepted": false,
                    "refused": format!("{error:?}"),
                })
            }))
    };
    let noop = trained_useless(&trained_model, &stored, token, &data, 0)?;
    fs::write(out.join("edit-useless-same.nbe"), &noop)?;
    let same = refused("useless-same-value", &noop)?;
    println!("{same}");
    let ulp = trained_useless(&trained_model, &stored, token, &data, 1)?;
    fs::write(out.join("edit-useless-ulp.nbe"), &ulp)?;
    let nudge = refused("useless-one-ulp", &ulp)?;
    println!("{nudge}");

    let changed_head_rows = (0..vocab)
        .filter(|&b| {
            stored.head[b * dim..(b + 1) * dim]
                .iter()
                .any(|&x| x != 0.0)
        })
        .count();
    let distinct_head_rows = {
        let mut rows: Vec<Vec<u64>> = (0..vocab)
            .map(|b| {
                stored.head[b * dim..(b + 1) * dim]
                    .iter()
                    .map(|x| x.to_bits())
                    .collect()
            })
            .collect();
        rows.sort();
        rows.dedup();
        rows.len()
    };
    let summary = serde_json::json!({
        "recipe": {
            "optimizer": "adam", "learning_rate": gradient::LEARNING_RATE,
            "betas": [gradient::BETAS.0, gradient::BETAS.1], "epsilon": gradient::EPSILON,
            "steps": gradient::STEPS, "batch": "full", "objective": "mean next-token cross-entropy",
            "init": "gain 1, input-token embedding rows N(0,1) seeded, head 0 (parent)",
            "seed": seed, "trained": ["embed_tokens.weight (input-token rows)", "norm.weight", "lm_head.weight"],
        },
        "documents": documents.len(),
        "training_documents": training.len(),
        "held_out_documents": held_out.len(),
        "training_targets": train_counts.targets,
        "held_out_targets": held_counts.targets,
        "input_tokens": train_counts.rows.keys().collect::<Vec<_>>(),
        "changed_head_rows": changed_head_rows,
        "distinct_head_rows": distinct_head_rows,
        "train_seconds": train_seconds,
        "float_loss_nats": {
            "training": {"parent": before.0, "init": init.0, "trained": after.0},
            "held_out": {"parent": before.1, "init": init.1, "trained": after.1},
        },
        "exact_scorer_loss_nats_per_target": {
            "training": {"parent": nats(&exact_before.0), "trained": nats(&exact_after.0)},
            "held_out": {"parent": nats(&exact_before.1), "trained": nats(&exact_after.1)},
        },
        "curve": curve,
        "gradient_check": gradient_check,
        "zero_model": hex(zero.model_hash()),
        "results": [report, same, nudge],
    });
    fs::write(
        out.join("train2.json"),
        serde_json::to_vec_pretty(&summary)?,
    )?;
    Ok(())
}

/// The contributor's signer. The node's training host takes
/// only exact signed filings that a trusted local owner provisions under
/// `training/`. No shipping command signs them, so this glue signs with the
/// genesis test-only `author-a` key, as the pilot harnesses do. Each phase
/// reads a stopped node's archive copy and writes the training files.
///
/// Run (commitment): NACRE_CONTRIBUTOR_ARCHIVE=<copied data root>
///   NACRE_CONTRIBUTOR_EDIT=<edit .nbe> NACRE_CONTRIBUTOR_TRAINING=<node training dir>
///   NACRE_CONTRIBUTOR_STATE=<private state .json> cargo test -p nacre --test local_training
///   sign_commitment -- --ignored --nocapture
/// Run (opening): the same with an archive past the draw, then
///   sign_opening.
mod contributor {
    use std::{
        fs,
        io::Write as _,
        os::unix::fs::OpenOptionsExt,
        path::{Path, PathBuf},
        sync::Arc,
    };

    use nacre_codec::{Decode, Encode, Hash, HashContext, h};
    use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose};
    use nacre_edit::EditPayload;
    use nacre_exam::{CatalogSource, ObjectKey};
    use nacre_ledger::{
        AuthRule, AuthorityContent, AuthorityPolicy, Proof, Signer, SigningContext,
    };
    use nacre_model::Profile;
    use nacre_order::{
        DelayProof, DrawInput, OrderParameters,
        node::{Check, Coordinator, Select},
    };
    use nacre_replay::{fixture_genesis_objects, live_documents};
    use nacre_rules::{
        Genesis, GenesisBundle, ParameterTable, PoolCommitments,
        admission::{CommitmentCore, RegistrationParameters, stamp_passes},
        trials::{RevealCore, TrainingContext, hiding_preimage},
    };
    use serde_json::{Value, json};

    use super::{Result, hex};

    /// The training policy principal, the same label the CLI selects.
    const PRINCIPAL: &str = "train1-operator";
    /// Distinct work and filing grant IDs for that principal.
    const WORK: Hash = [0x81; 32];
    const FILING: Hash = [0x82; 32];
    /// Budget and grant expiry height: past every trial this probe runs.
    const EXPIRY: u64 = 1000;

    fn env(name: &str) -> Result<PathBuf> {
        Ok(std::env::var_os(name)
            .ok_or_else(|| format!("set {name}"))?
            .into())
    }

    fn repository() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// The genesis test-only `author-a` key (seeds 01.. and 02..).
    fn author() -> Result<(HybridSecretKey, AuthRule, Hash)> {
        let key = HybridSecretKey::from_seeds(&[1; 32], &[2; 32])?;
        let rule = AuthRule::Single(Box::new(key.public_key()?));
        let account = h(HashContext::Account, &rule.encode_to_vec());
        Ok((key, rule, account))
    }

    struct Directory(PathBuf);

    impl CatalogSource for Directory {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            match fs::read(self.0.join(hex(key.id))) {
                Ok(bytes) if bytes.len() <= max => Ok(Some(bytes)),
                Ok(_) => panic!("catalog object over its bound"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => panic!("catalog object: {error}"),
            }
        }
    }

    /// Open a stopped node's archive copy the way the node does.
    fn open(data: &Path) -> Result<Coordinator<Directory>> {
        let genesis = Genesis::decode_exact(&fs::read(data.join("genesis.nbe"))?)?;
        let table = ParameterTable::private_tiny();
        if genesis.parameters != table.hash() {
            return Err("not the NT1 tiny parameter table".into());
        }
        let objects = fixture_genesis_objects(repository())?;
        let object = |kind, id| objects.get(kind, &id).map(|record| record.wire());
        let pool = PoolCommitments::from_raw(
            object("Pool", genesis.pool).ok_or("pool")?,
            object("Suites", genesis.guards).ok_or("suites")?,
        )?;
        let bundle = GenesisBundle::build(
            genesis.network,
            genesis.time_ms,
            Profile::NacreTiny,
            &live_documents(&repository())?,
            &table,
            pool,
        )?;
        if bundle.genesis != genesis {
            return Err("genesis bundle mismatch".into());
        }
        let tokenizer = nacre_text::Tokenizer::load(env("NACRE_TEXT_TOKENIZER_DIR")?)?;
        Ok(Coordinator::open(
            data,
            &bundle,
            &table,
            Arc::new(tokenizer),
            Directory(data.join("objects")),
            vec![],
            Check::All,
        )?)
    }

    fn private(path: &Path, bytes: &[u8]) -> Result<()> {
        let _ = fs::remove_file(path);
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?
            .write_all(bytes)?;
        Ok(())
    }

    fn name(prefix: &str, id: Hash, extension: &str) -> String {
        format!("{prefix}-{}.{extension}", hex(id))
    }

    fn reference(kind: &str, id: Hash, bytes: usize) -> Value {
        json!({"type": kind, "id": hex(id), "bytes": bytes.to_string()})
    }

    fn budget(account: Hash) -> Value {
        json!({"account": hex(account), "key_id": 0, "requests": 20,
               "expiry": EXPIRY.to_string(), "fee_cap": "0", "spend_cap": "0"})
    }

    fn sign(
        key: &HybridSecretKey,
        net: Net,
        purpose: SigningPurpose,
        wire: &[u8],
        initial: Option<AuthRule>,
    ) -> Result<AuthorityContent> {
        sign_as(key, Signer::Master, net, purpose, wire, initial)
    }

    /// Sign under `signer`. A version 8 core of the founding profile signs
    /// under its own record version.
    fn sign_as(
        key: &HybridSecretKey,
        signer: Signer,
        net: Net,
        purpose: SigningPurpose,
        wire: &[u8],
        initial: Option<AuthRule>,
    ) -> Result<AuthorityContent> {
        let message = if wire.starts_with(&nacre_rules::PLEDGED_VERSION.to_le_bytes()) {
            SigningMessage::from_core_version(net, purpose, nacre_rules::PLEDGED_VERSION, wire)?
        } else {
            SigningContext::from_core(net, purpose, purpose.signer_role(), wire)?
                .message()
                .clone()
        };
        Ok(AuthorityContent {
            signer,
            initial,
            proof: Proof::new(vec![key.sign(&message)?])?,
        })
    }

    /// The automation session key when `NACRE_CONTRIBUTOR_SESSION` names
    /// `<key_id>:<seed file>`: the 32-byte ML-DSA-65 seed followed by the
    /// 32-byte Ed25519 seed, as in the node's `sessions/` files. The person
    /// granted it once with the main key, with session permissions 47
    /// (pledge), 48 (commitment) and 49 (opening).
    fn automation() -> Result<Option<(Signer, HybridSecretKey)>> {
        let Some(named) = std::env::var_os("NACRE_CONTRIBUTOR_SESSION") else {
            return Ok(None);
        };
        let named = named
            .into_string()
            .map_err(|_| "NACRE_CONTRIBUTOR_SESSION")?;
        let (key_id, path) = named
            .split_once(':')
            .ok_or("NACRE_CONTRIBUTOR_SESSION is <key_id>:<seed file>")?;
        let seed = fs::read(path)?;
        let [ml_dsa, ed25519] = [&seed.get(..32), &seed.get(32..)]
            .map(|part| part.and_then(|part| <&[u8; 32]>::try_from(part).ok()));
        let (Some(ml_dsa), Some(ed25519)) = (ml_dsa, ed25519) else {
            return Err("the session seed file holds 64 bytes".into());
        };
        Ok(Some((
            Signer::Session {
                key_id: key_id.parse()?,
            },
            HybridSecretKey::from_seeds(ml_dsa, ed25519)?,
        )))
    }

    fn salt(payload: Hash) -> Hash {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mut seed = payload.to_vec();
        seed.extend(nanos.to_le_bytes());
        seed.extend(std::process::id().to_le_bytes());
        blake3::derive_key("train1 contributor salt", &seed)
    }

    /// Sign a commitment for the next start on the archive head and
    /// provision it with the policy and the approved build output.
    #[test]
    #[ignore = "Requires fixture inputs via NACRE_CONTRIBUTOR_* paths"]
    fn sign_commitment() -> Result<()> {
        let node = open(&env("NACRE_CONTRIBUTOR_ARCHIVE")?)?;
        let edit = fs::read(env("NACRE_CONTRIBUTOR_EDIT")?)?;
        let training = env("NACRE_CONTRIBUTOR_TRAINING")?;
        let state = env("NACRE_CONTRIBUTOR_STATE")?;
        let (key, rule, account) = author()?;
        let pin = node.read(Select::Head)?;
        let head = pin.at();
        let start = head.height + 1;
        let wire = pin.training_wire(start)?;
        let attempt = wire.attempt;
        let net = attempt.net;
        let context = TrainingContext {
            net: (net.network_id(), net.fork_id()),
            anchor: attempt.anchor,
            start,
            trial: attempt.trial,
        };
        let payload = EditPayload::decode(&edit, &wire.edit)?;
        let declared = payload.declaration(start - 1, &wire.edit)?;
        let declaration = declared.encode(&wire.edit)?;
        let payload_id = h(HashContext::EditPayload, &edit);
        let table = pin.parameters();
        let value = |file, name| table.value(file, name).ok_or(name);
        let terms = RegistrationParameters {
            maturity: value(7, "Maturity")?.try_into()?,
            free_trial: value(7, "FreeTrial")?.try_into()?,
            stamp_bits: value(6, "StampBits")?.try_into()?,
            free_bits: value(6, "FreeBits")?.try_into()?,
            ..RegistrationParameters::default()
        };
        let (fee, bits) = terms
            .terms(
                context,
                declared.uses.len() as u128,
                !declared.changes.is_empty(),
            )
            .map_err(|error| format!("registration terms: {error:?}"))?;
        let salt = salt(payload_id);
        let genesis = pin.genesis();
        let mut core = CommitmentCore {
            context,
            rules: genesis.rules,
            pool: genesis.pool,
            author: account,
            payer: account,
            hidden: h(
                HashContext::CommitHide,
                &hiding_preimage(context, account, salt, payload_id),
            ),
            bounty: None,
            expected: None,
            declaration: &declaration,
            fee,
            stamp: 0,
        };
        let mut signed = loop {
            let bytes = core.wire();
            if stamp_passes(&bytes, bits) {
                break bytes;
            }
            core.stamp = core.stamp.checked_add(1).ok_or("stamp space")?;
        };
        let initial = pin
            .ledger()
            .ledger()
            .account(account)?
            .and_then(|row| row.auth)
            .is_none();
        let authority = sign(
            &key,
            net,
            SigningPurpose::CommitSign,
            &signed,
            initial.then(|| rule.clone()),
        )?;
        signed.extend(authority.to_nbe(wire.authority.caps)?);
        false.encode(&mut signed); // No sponsor.
        let commit = h(HashContext::Commit, &signed);

        let policy = json!({
            "version": 1,
            "payout": super::producer_payout(),
            "grants": [{
                "principal": PRINCIPAL, "network": net.network_id(), "fork": net.fork_id(),
                "account": account, "work": WORK, "filing": FILING, "requests": 200,
                "expiry": EXPIRY, "fees": 0, "device_millis": 600_000,
                "opening_millis": 60_000, "build_payload": payload_id,
            }],
        });
        private(&training.join("policy.json"), policy.to_string().as_bytes())?;
        private(&training.join(name("build", payload_id, "nbe")), &edit)?;
        private(&training.join(name("signed", commit, "nbe")), &signed)?;
        let protected = [salt.as_slice(), &(edit.len() as u64).to_le_bytes(), &edit].concat();
        private(&training.join(name("protected", commit, "nbe")), &protected)?;
        let review = json!({
            "principal": PRINCIPAL, "grant": FILING, "start": start, "fee": fee,
            "payload": payload_id, "payload_bytes": edit.len(), "opening_millis": 60_000,
        });
        private(
            &training.join(name("commit", commit, "json")),
            review.to_string().as_bytes(),
        )?;
        let work_account = blake3::derive_key("nacre/local/job-principal/v1", PRINCIPAL.as_bytes());
        // Private contributor state: the salt stays here and in the
        // node's protected handoff only.
        let saved = json!({
            "commit": hex(commit), "start": start, "salt": hex(salt), "account": hex(account),
            "initial": initial, "payload": hex(payload_id), "length": edit.len(),
            "rebase": payload.rebase,
            "anchor": hex(attempt.anchor), "trial": attempt.trial,
        });
        private(&state, saved.to_string().as_bytes())?;
        let calls = json!({
            "head": {"height": head.height, "block_id": hex(head.block_id)},
            "commit": hex(commit), "start": start, "trial": attempt.trial,
            "registration_window": [start, start + value(6, "RegisterBlocks")? as u64 - 1],
            "fee": fee.to_string(), "stamp_bits": bits, "stamp": core.stamp,
            "initial_authority": initial, "signed_bytes": signed.len(),
            "author": hex(account),
            "agent": {"source": {"head": true}, "profile": "inert",
                      "budget": budget(work_account), "signals": 0},
            "payload": reference("EditPayload", payload_id, edit.len()),
            "commit_ref": reference("Commitment", commit, signed.len()),
            "budget": budget(account),
        });
        println!("CALLS {calls}");
        Ok(())
    }

    /// Sign the core a running node prepared with
    /// `nacre --json work commit-prepare --payload REF`, without any archive
    /// copy. Prints the `work commit` arguments and saves the contributor
    /// state for `sign_opening`. The salt stays in the node.
    ///
    /// Run: NACRE_CONTRIBUTOR_PREPARED=<commit-prepare JSON reply>
    ///   NACRE_CONTRIBUTOR_STATE=<private state .json> cargo test -p nacre --test local_training
    ///   sign_prepared -- --ignored --nocapture
    #[test]
    #[ignore = "Requires fixture inputs via NACRE_CONTRIBUTOR_* paths"]
    fn sign_prepared() -> Result<()> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        let reply: Value = serde_json::from_slice(&fs::read(env("NACRE_CONTRIBUTOR_PREPARED")?)?)?;
        let state = env("NACRE_CONTRIBUTOR_STATE")?;
        let prepared = &reply["data"];
        let text = |field: &str| prepared[field].as_str().ok_or(field.to_owned());
        let (key, rule, account) = author()?;
        if text("author")? != hex(account) {
            return Err("the prepared commitment names another author".into());
        }
        let core = URL_SAFE_NO_PAD.decode(text("core")?)?;
        let at = &prepared["at"];
        let net = Net::new(
            at["network"].as_u64().ok_or("network")?.try_into()?,
            at["fork"].as_u64().ok_or("fork")?.try_into()?,
        )?;
        let initial = prepared["initial"].as_bool().ok_or("initial")?;
        // A version 8 core also needs the author pledge over the same core.
        let pledged = core.starts_with(&nacre_rules::PLEDGED_VERSION.to_le_bytes());
        let automation = automation()?;
        if automation.is_some() && initial {
            return Err("a session needs the account's installed rule".into());
        }
        let author_sign = |purpose| match &automation {
            Some((signer, session)) => sign_as(session, signer.clone(), net, purpose, &core, None),
            None => sign(&key, net, purpose, &core, initial.then(|| rule.clone())),
        };
        let caps = AuthorityPolicy::default().caps;
        let mut tail = author_sign(SigningPurpose::CommitSign)?.to_nbe(caps)?;
        false.encode(&mut tail); // No sponsor.
        if pledged {
            tail.extend(author_sign(SigningPurpose::SafetyPledge)?.to_nbe(caps)?);
        }
        let signed = [core.as_slice(), &tail].concat();
        let commit = h(HashContext::Commit, &signed);
        let deadline = &prepared["deadline"];
        let number =
            |value: &Value| -> Result<u64> { Ok(value.as_str().ok_or("number")?.parse()?) };
        let saved = json!({
            "commit": hex(commit), "start": number(&deadline["start"])?,
            "account": hex(account), "initial": initial, "payload": text("payload")?,
            "length": number(&prepared["payload_bytes"])?,
            "rebase": prepared["rebase"].as_bool().ok_or("rebase")?,
            "anchor": deadline["anchor"], "trial": number(&deadline["trial"])?,
            "pledged": pledged,
        });
        private(&state, saved.to_string().as_bytes())?;
        let calls = json!({
            "head": at, "commit": hex(commit), "register_by": prepared["register_by"],
            "commit_ref": reference("Commitment", commit, signed.len()),
            "prepared": prepared["prepared"], "authority": URL_SAFE_NO_PAD.encode(&tail),
            "budget": budget(account),
        });
        println!("CALLS {calls}");
        Ok(())
    }

    /// After the draw: generate the delay proof, derive the draw from the
    /// checked exam view, sign the opening and provision its review.
    #[test]
    #[ignore = "Requires fixture inputs via NACRE_CONTRIBUTOR_* paths"]
    fn sign_opening() -> Result<()> {
        let node = open(&env("NACRE_CONTRIBUTOR_ARCHIVE")?)?;
        let training = env("NACRE_CONTRIBUTOR_TRAINING")?;
        let state: Value = serde_json::from_slice(&fs::read(env("NACRE_CONTRIBUTOR_STATE")?)?)?;
        let hash = |field: &str| -> Result<Hash> {
            Ok(*blake3::Hash::from_hex(state[field].as_str().ok_or(field.to_owned())?)?.as_bytes())
        };
        let number = |field: &str| state[field].as_u64().ok_or(field.to_owned());
        let (key, rule, account) = author()?;
        if hash("account")? != account {
            return Err("state names another author".into());
        }
        let start = number("start")?;
        let pin = node.read(Select::Head)?;
        let trial = pin.trial(start)?;
        if pin.at().height < trial.heights.s {
            return Err(format!(
                "head {} is before the draw {}",
                pin.at().height,
                trial.heights.s
            )
            .into());
        }
        let draw_at = pin.ancestor(trial.heights.s)?;
        let (delay, seed) = DelayProof::generate(
            &DrawInput {
                network: draw_at.network,
                fork: draw_at.fork,
                s: draw_at.height,
                block_id: draw_at.block_id,
            },
            &OrderParameters::from_table(pin.parameters())?,
        )?;
        let seed = seed.hash();
        let view = pin.training_view(trial)?;
        let view_hash = view.view().hash();
        let draw = view.draw(seed)?.hash();
        let wire = pin.training_wire(start)?;
        let net = wire.attempt.net;
        let context = TrainingContext {
            net: (net.network_id(), net.fork_id()),
            anchor: trial.anchor,
            start,
            trial: trial.heights.j,
        };
        if (hex(context.anchor), context.trial)
            != (
                state["anchor"].as_str().unwrap_or_default().to_owned(),
                number("trial")?,
            )
        {
            return Err("the trial context changed since the commitment".into());
        }
        let commit = hash("commit")?;
        let payload = hash("payload")?;
        let length = number("length")?;
        let opening = RevealCore {
            context,
            commit,
            author: account,
            draw,
            salt: match state["salt"].as_str() {
                Some(_) => hash("salt")?,
                // A node-prepared commitment keeps its salt in the
                // node's protected handoff, which this trusted local owner
                // reads directly. It never travels over the local API.
                None => fs::read(training.join(name("protected", commit, "nbe")))?
                    .get(..32)
                    .ok_or("short protected handoff")?
                    .try_into()?,
            },
            payload,
            length,
            signals: 0,
        };
        // A pledged commitment opens as Reveal 8.
        let mut signed = if state["pledged"].as_bool().unwrap_or_default() {
            nacre_rules::pledged_reveal_wire(opening)
        } else {
            opening.wire()
        };
        let initial = state["initial"].as_bool().ok_or("initial")?;
        let authority = match automation()? {
            Some((signer, session)) => sign_as(
                &session,
                signer,
                net,
                SigningPurpose::RevealSign,
                &signed,
                None,
            )?,
            None => sign(
                &key,
                net,
                SigningPurpose::RevealSign,
                &signed,
                initial.then(|| rule.clone()),
            )?,
        };
        signed.extend(authority.to_nbe(wire.authority.caps)?);
        let opening_id = h(HashContext::Reveal, &signed);

        let mut proof = Vec::new();
        trial.anchor.encode(&mut proof);
        start.encode(&mut proof);
        trial.heights.j.encode(&mut proof);
        draw_at.height.encode(&mut proof);
        draw_at.block_id.encode(&mut proof);
        seed.encode(&mut proof);
        delay.encode(&mut proof);
        private(&training.join(name("opening", opening_id, "nbe")), &signed)?;
        private(&training.join(name("proof", opening_id, "nbe")), &proof)?;
        let review = json!({
            "commit": commit, "opening": opening_id, "author": account, "seed": seed,
            "view": view_hash, "draw": draw, "input": draw_at.block_id, "payload": payload,
            "length": length, "signed_length": signed.len(), "signals": 0,
            "landing": trial.heights.b, "expected": null,
            "rebase": state["rebase"].as_bool().ok_or("rebase")?,
        });
        let approval = json!({
            "principal": PRINCIPAL, "grant": FILING, "work": 2_000_000_000u64,
            "scratch": 400_000_000u64, "device_millis": 60_000, "review": review,
        });
        private(
            &training.join(name("reveal", opening_id, "json")),
            approval.to_string().as_bytes(),
        )?;
        let calls = json!({
            "head": {"height": pin.at().height, "block_id": hex(pin.at().block_id)},
            "trial": {"a": trial.heights.a, "c": trial.heights.c, "s": trial.heights.s,
                      "f": trial.heights.f, "b": trial.heights.b, "j": trial.heights.j},
            "draw_block": hex(draw_at.block_id), "seed": hex(seed), "view": hex(view_hash),
            "draw": hex(draw), "opening": hex(opening_id), "signed_bytes": signed.len(),
            "opening_ref": reference("Reveal", opening_id, signed.len()),
            "payload": reference("EditPayload", payload, length as usize),
            "budget": budget(account),
        });
        println!("CALLS {calls}");
        Ok(())
    }
}

/// The genesis test-only `producer` account, the host-configured payout.
fn producer_payout() -> Hash {
    let key = nacre_crypto::HybridSecretKey::from_seeds(&[5; 32], &[6; 32]).unwrap();
    let rule = nacre_ledger::AuthRule::Single(Box::new(key.public_key().unwrap()));
    h(
        HashContext::Account,
        &nacre_codec::Encode::encode_to_vec(&rule),
    )
}

#[test]
#[ignore = "Prints the genesis test-only accounts"]
fn accounts() {
    let author = nacre_crypto::HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let rule = nacre_ledger::AuthRule::Single(Box::new(author.public_key().unwrap()));
    let account = h(
        HashContext::Account,
        &nacre_codec::Encode::encode_to_vec(&rule),
    );
    println!(
        "Fixture account {}",
        serde_json::json!({"author": hex(account), "producer": hex(producer_payout())})
    );
}
