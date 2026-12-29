//! Full gradient training of nacre-tiny blocks on the
//! rendered generator corpus. Standalone (std only), built with
//! `rustc -O --edition 2024 tools/trainer/main.rs -o trainer`.
//!
//!   trainer check  CORPUS            gradient check against central differences
//!   trainer train  TRAIN HELD OUT    train with the fixed recipe below
//!   trainer train-from PARAMS TRAIN HELD OUT
//!                                    the same recipe, started from the trained
//!                                    values in PARAMS (an earlier OUT/params.bin)
//!                                    instead of the seeded initialization
//!
//! Corpus files come from `training_corpus` in crates/nacre/tests/block_training.rs:
//! b"T3S1", u32 n, then per sequence u8 kind, u32 len, len x u32 tokens,
//! u32 answers, per answer u32 target index, u8 options, options x u32.
//!
//! Output: OUT/params.bin (b"T3P1", inputs, targets, then per tensor its
//! name, shape and binary32 values) and OUT/train3-log.json.
//!
//! The recipe was fixed before any exam result:
//! - Adam, betas 0.9 and 0.999, epsilon 1e-8, no weight decay;
//! - learning rate 3e-3, linear warmup over the first 100 steps, cosine
//!   decay to 3e-4 at the last step; global gradient-norm clip 1.0;
//! - batches of 64 sequences, mean next-token cross-entropy over every
//!   target in the batch; 4 epochs, sequence order reshuffled per epoch;
//! - initialization seed "train3" (see `Model::layout`).
mod model;

use model::{Adam, H, Model, Normal, V};
use std::fmt::Write as _;
use std::io::Write as _;
use std::time::Instant;

const SEED: u64 = 0x7472_6169_6e33; // "train3"
const LR: f64 = 3e-3;
const LR_END: f64 = 3e-4;
const WARMUP: usize = 100;
const BETAS: (f64, f64) = (0.9, 0.999);
const EPS: f64 = 1e-8;
const CLIP: f64 = 1.0;
const BATCH: usize = 64;
const EPOCHS: usize = 4;
const EVAL_EVERY: usize = 100;

struct Answer {
    target: usize,
    options: Vec<u32>,
}

struct Sequence {
    kind: u8,
    tokens: Vec<u32>,
    answers: Vec<Answer>,
}

fn read_corpus(path: &str) -> Vec<Sequence> {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(&bytes[..4], b"T3S1", "corpus magic");
    let mut at = 4;
    let u32_at = |at: &mut usize| {
        let v = u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap());
        *at += 4;
        v
    };
    let n = u32_at(&mut at);
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let kind = bytes[at];
        at += 1;
        let len = u32_at(&mut at) as usize;
        let tokens = (0..len).map(|_| u32_at(&mut at)).collect();
        let answers = (0..u32_at(&mut at))
            .map(|_| {
                let target = u32_at(&mut at) as usize;
                let count = bytes[at];
                at += 1;
                let options = (0..count).map(|_| u32_at(&mut at)).collect();
                Answer { target, options }
            })
            .collect();
        out.push(Sequence {
            kind,
            tokens,
            answers,
        });
    }
    assert_eq!(at, bytes.len(), "corpus trailing bytes");
    out
}

fn vocab(train: &[Sequence]) -> (Vec<u32>, Vec<u32>) {
    let mut inputs = std::collections::BTreeSet::new();
    let mut targets = std::collections::BTreeSet::new();
    for s in train {
        inputs.extend(s.tokens[..s.tokens.len() - 1].iter().copied());
        targets.extend(s.tokens[1..].iter().copied());
    }
    (inputs.into_iter().collect(), targets.into_iter().collect())
}

/// Parts reported separately: loss documents (kinds 0..6), graded
/// prompts and answers (7..16), guard prompts and answers (17..23).
fn part(kind: u8) -> usize {
    match kind {
        0..=6 => 0,
        7..=16 => 1,
        _ => 2,
    }
}
const PARTS: [&str; 3] = [
    "loss documents (kinds 0-6)",
    "graded (kinds 7-16)",
    "guard (kinds 17-23)",
];

/// The closed-form unigram baseline uses add-one counts over the training
/// targets. Unseen tokens weigh 1/1024 of a count.
struct Baselines {
    uni: Vec<f64>,
    uni_norm: f64,
    bigram: std::collections::HashMap<(u32, u32), f64>,
    bigram_rows: std::collections::HashMap<u32, f64>,
}

impl Baselines {
    fn fit(train: &[Sequence]) -> Self {
        let mut uni = vec![1.0 / 1024.0; V];
        let mut seen = vec![false; V];
        let mut bigram = std::collections::HashMap::new();
        let mut bigram_rows = std::collections::HashMap::new();
        for s in train {
            for w in s.tokens.windows(2) {
                let y = w[1] as usize;
                if !seen[y] {
                    seen[y] = true;
                    uni[y] = 1.0;
                }
                uni[y] += 1.0;
                *bigram.entry((w[0], w[1])).or_insert(0.0) += 1.0;
                *bigram_rows.entry(w[0]).or_insert(0.0) += 1.0;
            }
        }
        let uni_norm = uni.iter().sum();
        Self {
            uni,
            uni_norm,
            bigram,
            bigram_rows,
        }
    }

    fn unigram(&self, y: u32) -> f64 {
        self.uni[y as usize] / self.uni_norm
    }

    /// Previous-token model with a Dirichlet(1 x unigram) prior.
    fn bigram(&self, x: u32, y: u32) -> f64 {
        let c = self.bigram.get(&(x, y)).copied().unwrap_or(0.0);
        let n = self.bigram_rows.get(&x).copied().unwrap_or(0.0);
        (c + self.unigram(y)) / (n + 1.0)
    }
}

#[derive(Default, Clone)]
struct Tally {
    loss: [f64; 3],
    count: [f64; 3],
    answer_loss: f64,
    answer_mass: f64,
    answer_top: f64,
    answers: f64,
}

impl Tally {
    fn add(&mut self, other: &Tally) {
        for p in 0..3 {
            self.loss[p] += other.loss[p];
            self.count[p] += other.count[p];
        }
        self.answer_loss += other.answer_loss;
        self.answer_mass += other.answer_mass;
        self.answer_top += other.answer_top;
        self.answers += other.answers;
    }

    fn json(&self) -> String {
        // A part without targets has no mean: JSON null rather than NaN.
        let mean = |sum: f64, count: f64| {
            if count == 0.0 {
                "null".to_string()
            } else {
                format!("{:.6}", sum / count)
            }
        };
        let total = mean(self.loss.iter().sum(), self.count.iter().sum());
        let mut s = format!("{{\"all\": {total}");
        for (p, name) in PARTS.iter().enumerate() {
            let _ = write!(s, ", \"{name}\": {}", mean(self.loss[p], self.count[p]));
        }
        let _ = write!(
            s,
            ", \"graded answer tokens\": {}, \"graded answer success mass\": {}, \"graded answer top choice\": {}, \"targets\": {}}}",
            mean(self.answer_loss, self.answers),
            mean(self.answer_mass, self.answers),
            mean(self.answer_top, self.answers),
            self.count.iter().sum::<f64>()
        );
        s
    }
}

/// Restricted choice over the options from per-token log-probabilities.
fn choice(logp: impl Fn(u32) -> f64, answer: u32, options: &[u32]) -> (f64, bool) {
    let max = options
        .iter()
        .map(|&o| logp(o))
        .fold(f64::NEG_INFINITY, f64::max);
    let sum: f64 = options.iter().map(|&o| (logp(o) - max).exp()).sum();
    let mass = (logp(answer) - max).exp() / sum;
    // Highest raw score, ties by lower token ID (the exam's forced choice).
    let best = options
        .iter()
        .copied()
        .max_by(|&a, &b| logp(a).total_cmp(&logp(b)).then(b.cmp(&a)))
        .unwrap();
    (mass, best == answer)
}

fn baseline_tally(b: &Baselines, seqs: &[Sequence], bigram: bool) -> Tally {
    let mut t = Tally::default();
    for s in seqs {
        let p = part(s.kind);
        let prob = |i: usize, y: u32| {
            if bigram {
                b.bigram(s.tokens[i], y)
            } else {
                b.unigram(y)
            }
        };
        for i in 0..s.tokens.len() - 1 {
            t.loss[p] -= prob(i, s.tokens[i + 1]).ln();
            t.count[p] += 1.0;
        }
        for a in &s.answers {
            let y = s.tokens[a.target + 1];
            t.answer_loss -= prob(a.target, y).ln();
            let (mass, top) = choice(|o| prob(a.target, o).ln(), y, &a.options);
            t.answer_mass += mass;
            t.answer_top += f64::from(u8::from(top));
            t.answers += 1.0;
        }
    }
    t
}

fn model_tally(model: &Model, seqs: &[&Sequence], threads: usize) -> Tally {
    let chunks: Vec<Vec<&Sequence>> = (0..threads)
        .map(|i| seqs.iter().skip(i).step_by(threads).copied().collect())
        .collect();
    std::thread::scope(|scope| {
        let handles: Vec<_> = chunks
            .iter()
            .map(|chunk| {
                scope.spawn(move || {
                    let mut t = Tally::default();
                    for s in chunk {
                        let p = part(s.kind);
                        let out = model.sequence(&s.tokens, None);
                        t.loss[p] += out.loss;
                        t.count[p] += out.targets as f64;
                        if s.answers.is_empty() {
                            continue;
                        }
                        let hidden = model.hidden(&s.tokens);
                        for a in &s.answers {
                            let y = s.tokens[a.target + 1];
                            t.answer_loss += out.per_target[a.target];
                            let h = &hidden[a.target];
                            let logit = |o: u32| -> f64 {
                                model.head_row(o).iter().zip(h).map(|(w, x)| w * x).sum()
                            };
                            let (mass, top) = choice(logit, y, &a.options);
                            t.answer_mass += mass;
                            t.answer_top += f64::from(u8::from(top));
                            t.answers += 1.0;
                        }
                    }
                    t
                })
            })
            .collect();
        let mut total = Tally::default();
        for h in handles {
            total.add(&h.join().unwrap());
        }
        total
    })
}

fn batch_gradient(model: &Model, batch: &[&Sequence], threads: usize) -> (Vec<f64>, f64, usize) {
    let targets: usize = batch.iter().map(|s| s.tokens.len() - 1).sum();
    let weight = 1.0 / targets as f64;
    let chunks: Vec<Vec<&Sequence>> = (0..threads)
        .map(|i| batch.iter().skip(i).step_by(threads).copied().collect())
        .collect();
    std::thread::scope(|scope| {
        let handles: Vec<_> = chunks
            .iter()
            .map(|chunk| {
                scope.spawn(move || {
                    let mut g = vec![0.0; model.data.len()];
                    let mut loss = 0.0;
                    for s in chunk {
                        loss += model.sequence(&s.tokens, Some((&mut g, weight))).loss;
                    }
                    (g, loss)
                })
            })
            .collect();
        let mut grad = vec![0.0; model.data.len()];
        let mut loss = 0.0;
        for h in handles {
            let (g, l) = h.join().unwrap();
            for (a, b) in grad.iter_mut().zip(g) {
                *a += b;
            }
            loss += l;
        }
        (grad, loss / targets as f64, targets)
    })
}

fn shuffle<T>(items: &mut [T], rng: &mut Normal) {
    for i in (1..items.len()).rev() {
        let j = ((rng.next_u64() as u128 * (i as u128 + 1)) >> 64) as usize;
        items.swap(i, j);
    }
}

fn write_params(model: &Model, path: &std::path::Path) {
    let stored = model.stored();
    let mut out = Vec::new();
    out.extend_from_slice(b"T3P1");
    for list in [&stored.inputs, &stored.targets] {
        out.extend_from_slice(&(list.len() as u32).to_le_bytes());
        for x in list.iter() {
            out.extend_from_slice(&x.to_le_bytes());
        }
    }
    out.extend_from_slice(&(stored.specs.len() as u32).to_le_bytes());
    for s in &stored.specs {
        out.extend_from_slice(&(s.name.len() as u32).to_le_bytes());
        out.extend_from_slice(s.name.as_bytes());
        out.extend_from_slice(&(s.shape.len() as u32).to_le_bytes());
        for &d in &s.shape {
            out.extend_from_slice(&(d as u32).to_le_bytes());
        }
        for &x in &stored.data[s.offset..s.offset + s.len] {
            out.extend_from_slice(&(x as f32).to_bits().to_le_bytes());
        }
    }
    std::fs::write(path, out).unwrap();
}

fn check(corpus: &str) {
    let seqs = read_corpus(corpus);
    // A few short sequences of each part plus one long document.
    let mut picked: Vec<&Sequence> = Vec::new();
    for p in 0..3 {
        picked.extend(
            seqs.iter()
                .filter(|s| part(s.kind) == p && s.tokens.len() < 200)
                .take(2),
        );
    }
    let owned: Vec<Sequence> = picked
        .iter()
        .map(|s| Sequence {
            kind: s.kind,
            tokens: s.tokens.clone(),
            answers: vec![],
        })
        .collect();
    let (inputs, targets) = vocab(&owned);
    let mut model = Model::init(inputs, targets, SEED);
    // Move the head and the genesis-valued tensors off zero so that every
    // gradient path is exercised.
    let mut rng = Normal(7);
    for s in model.specs.clone() {
        if s.name == "lm_head.weight" || s.name.ends_with("dt_bias") || s.name.ends_with("A_log") {
            for x in &mut model.data[s.offset..s.offset + s.len] {
                *x = 0.3 * rng.sample();
            }
        }
    }
    let loss = |m: &Model| -> f64 {
        owned
            .iter()
            .map(|s| m.sequence(&s.tokens, None).loss)
            .sum::<f64>()
    };
    let mut grad = vec![0.0; model.data.len()];
    for s in &owned {
        model.sequence(&s.tokens, Some((&mut grad, 1.0)));
    }
    let mut worst: f64 = 0.0;
    for s in model.specs.clone() {
        let mut errors = Vec::new();
        for probe in 0..3usize {
            let i = s.offset + (probe * 7919 + 3) % s.len;
            let delta = 1e-5;
            let mut plus = model.clone();
            plus.data[i] += delta;
            let mut minus = model.clone();
            minus.data[i] -= delta;
            let numeric = (loss(&plus) - loss(&minus)) / (2.0 * delta);
            let analytic = grad[i];
            let error = (analytic - numeric).abs() / (1e-6 + analytic.abs().max(numeric.abs()));
            worst = worst.max(if analytic.abs().max(numeric.abs()) < 1e-7 {
                0.0
            } else {
                error
            });
            errors.push(format!("{analytic:.6e}/{numeric:.6e}"));
        }
        println!("{:<55} {}", s.name, errors.join("  "));
    }
    println!("worst relative error {worst:.3e}");
    assert!(worst < 1e-4, "gradient check failed");
}

/// Trained tensors of an earlier run: inputs, targets, then name, shape
/// and binary32 values of each tensor, as `write_params` stores them.
type Stored = (Vec<u32>, Vec<u32>, Vec<(String, Vec<usize>, Vec<f64>)>);

fn read_params(path: &str) -> Stored {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(&bytes[..4], b"T3P1", "params magic");
    let mut at = 4;
    let u32_at = |at: &mut usize| {
        let v = u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap());
        *at += 4;
        v
    };
    let list = |at: &mut usize| (0..u32_at(at)).map(|_| u32_at(at)).collect::<Vec<u32>>();
    let inputs = list(&mut at);
    let targets = list(&mut at);
    let mut tensors = Vec::new();
    for _ in 0..u32_at(&mut at) {
        let len = u32_at(&mut at) as usize;
        let name = String::from_utf8(bytes[at..at + len].to_vec()).unwrap();
        at += len;
        let shape: Vec<usize> = (0..u32_at(&mut at))
            .map(|_| u32_at(&mut at) as usize)
            .collect();
        let values = (0..shape.iter().product::<usize>())
            .map(|_| f64::from(f32::from_bits(u32_at(&mut at))))
            .collect();
        tensors.push((name, shape, values));
    }
    assert_eq!(at, bytes.len(), "params trailing bytes");
    (inputs, targets, tensors)
}

/// Start from the trained values of an earlier run, extended to the union
/// of its vocabulary and the new corpus's. A new input row keeps the
/// genesis value zero that the starting checkpoint holds for it. A new
/// target row takes the starting checkpoint's shared head row, which every
/// token outside its trained targets already uses. Every other tensor is
/// copied whole.
fn warm(path: &str, inputs: Vec<u32>, targets: Vec<u32>) -> Model {
    let (old_inputs, old_targets, tensors) = read_params(path);
    let union = |a: Vec<u32>, b: &[u32]| {
        let mut set: std::collections::BTreeSet<u32> = a.into_iter().collect();
        set.extend(b.iter().copied());
        set.into_iter().collect::<Vec<u32>>()
    };
    let inputs = union(inputs, &old_inputs);
    let targets = union(targets, &old_targets);
    let mut model = Model::init(inputs.clone(), targets.clone(), SEED);
    for spec in model.specs.clone() {
        let (_, shape, values) = tensors
            .iter()
            .find(|(name, _, _)| *name == spec.name)
            .unwrap_or_else(|| panic!("{path}: missing {}", spec.name));
        let data = &mut model.data[spec.offset..spec.offset + spec.len];
        let rows = |tokens: &[u32], old: &[u32], data: &mut [f64], fallback: Option<usize>| {
            for (i, token) in tokens.iter().enumerate() {
                let row = old.binary_search(token).ok().or(fallback);
                let dst = &mut data[i * H..(i + 1) * H];
                match row {
                    Some(j) => dst.copy_from_slice(&values[j * H..(j + 1) * H]),
                    None => dst.fill(0.0),
                }
            }
        };
        match spec.name.as_str() {
            "embed_tokens.weight" => rows(&inputs, &old_inputs, data, None),
            "lm_head.weight" => {
                let shared = old_targets.len();
                rows(&targets, &old_targets, data, Some(shared));
                let last = targets.len() * H;
                data[last..].copy_from_slice(&values[shared * H..(shared + 1) * H]);
            }
            _ => {
                assert_eq!(shape, &spec.shape, "{path}: shape of {}", spec.name);
                data.copy_from_slice(values);
            }
        }
    }
    model
}
fn train(train_path: &str, held_path: &str, out: &str, threads: usize, init: Option<&str>) {
    let started = Instant::now();
    let out = std::path::Path::new(out);
    std::fs::create_dir_all(out).unwrap();
    let train = read_corpus(train_path);
    let held = read_corpus(held_path);
    for s in train.iter().chain(&held) {
        assert!(s.tokens.len() >= 2 && s.tokens.len() <= model::MAX_DENSE);
    }
    let (inputs, targets) = vocab(&train);
    let mut model = match init {
        Some(path) => warm(path, inputs, targets),
        None => Model::init(inputs, targets, SEED),
    };
    let (inputs, targets) = (model.inputs.clone(), model.targets.clone());
    let parameters: usize = model.specs.iter().map(|s| s.len).sum();
    let base = Baselines::fit(&train);
    let held_refs: Vec<&Sequence> = held.iter().collect();
    let train_refs: Vec<&Sequence> = train.iter().collect();
    // A fixed held-out sample for the curve: every fourth sequence.
    let sample: Vec<&Sequence> = held.iter().step_by(4).collect();
    let steps_per_epoch = train.len().div_ceil(BATCH);
    let total_steps = steps_per_epoch * EPOCHS;
    let mut log = String::new();
    let _ = write!(
        log,
        "{{\n\"recipe\": {{\"optimizer\": \"adam\", \"lr\": {LR}, \"lr_end\": {LR_END}, \"warmup\": {WARMUP}, \"schedule\": \"linear warmup then cosine\", \"betas\": [{}, {}], \"eps\": {EPS}, \"weight_decay\": 0, \"clip\": {CLIP}, \"batch_sequences\": {BATCH}, \"epochs\": {EPOCHS}, \"steps\": {total_steps}, \"seed\": {SEED}, \"init\": \"{}\"}},\n",
        BETAS.0,
        BETAS.1,
        if init.is_some() { "params" } else { "seed" }
    );
    let _ = writeln!(
        log,
        "\"corpus\": {{\"train_sequences\": {}, \"held_out_sequences\": {}, \"input_tokens\": {}, \"target_tokens\": {}, \"trained_parameters\": {parameters}, \"distinct_trained_tensors\": {}}},",
        train.len(),
        held.len(),
        inputs.len(),
        targets.len(),
        model.specs.len()
    );
    let uni_train = baseline_tally(&base, &train, false);
    let uni_held = baseline_tally(&base, &held, false);
    let bi_train = baseline_tally(&base, &train, true);
    let bi_held = baseline_tally(&base, &held, true);
    println!(
        "unigram train {}\nunigram held-out {}",
        uni_train.json(),
        uni_held.json()
    );
    println!(
        "bigram train {}\nbigram held-out {}",
        bi_train.json(),
        bi_held.json()
    );
    let _ = write!(
        log,
        "\"unigram\": {{\"train\": {}, \"held_out\": {}}},\n\"bigram\": {{\"train\": {}, \"held_out\": {}}},\n",
        uni_train.json(),
        uni_held.json(),
        bi_train.json(),
        bi_held.json()
    );
    let init_held = model_tally(&model, &held_refs, threads);
    let _ = write!(
        log,
        "\"init_held_out\": {},\n\"curve\": [\n",
        init_held.json()
    );
    println!("init held-out {}", init_held.json());
    let mut adam = Adam::new(model.data.len());
    let mut order: Vec<usize> = (0..train.len()).collect();
    let mut rng = Normal(SEED ^ 0x5eed);
    let mut step = 0;
    let mut window = (0.0, 0usize);
    let mut logged = false;
    for epoch in 0..EPOCHS {
        shuffle(&mut order, &mut rng);
        for chunk in order.chunks(BATCH) {
            let lr = if step < WARMUP {
                LR * (step + 1) as f64 / WARMUP as f64
            } else {
                let progress = (step - WARMUP) as f64 / (total_steps - WARMUP).max(1) as f64;
                LR_END + 0.5 * (LR - LR_END) * (1.0 + (std::f64::consts::PI * progress).cos())
            };
            let batch: Vec<&Sequence> = chunk.iter().map(|&i| &train[i]).collect();
            let (grad, loss, targets) = batch_gradient(&model, &batch, threads);
            let norm = adam.update(&mut model, &grad, lr, BETAS, EPS, CLIP);
            assert!(
                loss.is_finite() && norm.is_finite(),
                "non-finite loss or gradient"
            );
            window.0 += loss * targets as f64;
            window.1 += targets;
            step += 1;
            if step % EVAL_EVERY == 0 || step == total_steps {
                let held_sample = model_tally(&model, &sample, threads);
                let line = format!(
                    "{{\"step\": {step}, \"epoch\": {epoch}, \"lr\": {lr:.6e}, \"grad_norm\": {norm:.4}, \"train_window\": {:.6}, \"held_out_sample\": {}, \"seconds\": {:.1}}}",
                    window.0 / window.1 as f64,
                    held_sample.json(),
                    started.elapsed().as_secs_f64()
                );
                println!("{line}");
                // The first entry has no separator, also in runs shorter than EVAL_EVERY.
                let _ = write!(log, "{}{line}", if logged { ",\n" } else { "" });
                logged = true;
                std::io::stdout().flush().unwrap();
                window = (0.0, 0);
            }
        }
    }
    let stored = model.stored();
    let final_train = model_tally(&stored, &train_refs, threads);
    let final_held = model_tally(&stored, &held_refs, threads);
    println!(
        "trained (binary32) train {}\ntrained (binary32) held-out {}",
        final_train.json(),
        final_held.json()
    );
    let _ = write!(
        log,
        "\n],\n\"trained\": {{\"train\": {}, \"held_out\": {}}},\n\"train_seconds\": {:.1},\n\"threads\": {threads}\n}}\n",
        final_train.json(),
        final_held.json(),
        started.elapsed().as_secs_f64()
    );
    write_params(&model, &out.join("params.bin"));
    std::fs::write(out.join("train3-log.json"), log).unwrap();
    // Spot values for the cross-check in the integration test.
    let probe = &held[0].tokens;
    let hidden = stored.hidden(probe);
    let mut spot = String::new();
    for t in [0, probe.len() / 2, probe.len() - 1] {
        let _ = writeln!(spot, "{t} {:?}", &hidden[t][..4.min(H)]);
    }
    std::fs::write(out.join("spot.txt"), spot).unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let threads = std::env::var("TRAINER_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    match args.get(1).map(String::as_str) {
        Some("check") => check(&args[2]),
        Some("train") => train(&args[2], &args[3], &args[4], threads, None),
        Some("train-from") => train(&args[3], &args[4], &args[5], threads, Some(&args[2])),
        _ => {
            eprintln!(
                "usage: trainer check CORPUS | train TRAIN HELD OUT | train-from PARAMS TRAIN HELD OUT"
            );
            std::process::exit(2);
        }
    }
}
