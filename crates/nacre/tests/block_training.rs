//! Training test, ignored by default: a trained edit that learns
//! next-token structure, including the transformer blocks.
//!
//! Training text: fresh catalogs from the genesis catalog's own public
//! generator (`t1-symbols-v1`, `tools/trainer/corpus.py`), keyed by seeds other
//! than the catalog's. `training_corpus` first checks that the generator run
//! with the catalog seed reproduces every genesis catalog body, and that no
//! fresh body equals a catalog body. It then renders each body as the text a
//! model reads: a loss document as its symbols (kind 6 cut to 2048 IDs, the
//! longest dense-attention length), a graded scenario as its prompt followed
//! by the option token and reply of each step of a successful path, and a
//! guard as its prompt followed by its reference answer and stop.
//!
//! Training runs in the standalone trainer (`tools/trainer/main.rs`, f64,
//! built with rustc -O); `tools/trainer/model.rs` is shared with this file so
//! `held_out_forward_check` can compare it with the model's own float forward.
//! `trained_edit` builds the edit and runs the local gate.
//!
//! NACRE_BLOCK_TRAINING_GEN=<corpus.py outputs> NACRE_BLOCK_TRAINING_OUT=<dir>
//!   cargo test -p nacre --test block_training training_corpus -- --ignored --nocapture
//!
//! `trained_edit` optionally takes a parent other than genesis
//! (NACRE_BLOCK_TRAINING_PARENT, an F32 export, with NACRE_BLOCK_TRAINING_PARENT_RELEASE),
//! names the training text in the recipe (NACRE_BLOCK_TRAINING_CORPUS) and writes a
//! local F32 export of the accepted model (NACRE_BLOCK_TRAINING_EXPORT).
#![cfg(unix)]

use std::{collections::BTreeMap, fmt::Write as _, fs, path::Path};

use nacre_codec::{Decode, Hash, HashContext, h};
use nacre_edit::{
    AdmissionLocks, EditPayload, Kind, Limits, Op, Origin, Prefix, Recipe, Region, Span,
    TrialContext, recipe_input_hash,
};
use nacre_exam::{Body, Check, Graded, Guard};
use nacre_model::{Config, Profile, Weights};
use nacre_rules::ParameterTable;
use nacre_scorer::{Scorer, Sequence, ceilroot, rn};
use nacre_store::{Manifest, Patch, PinnedVersion, Point, Release, Store};

#[path = "../../../tools/trainer/model.rs"]
mod trainer;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const EXACT_STOP: u32 = 154_820;

fn hex(hash: Hash) -> String {
    let mut text = String::with_capacity(64);
    for byte in hash {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err("odd hexadecimal length".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&text[i..i + 2], 16)?))
        .collect()
}

fn env(name: &str) -> Result<std::path::PathBuf> {
    Ok(std::env::var_os(name)
        .ok_or_else(|| format!("set {name}"))?
        .into())
}

/// Catalog bodies by kind: loss documents as token lists, others decoded.
#[derive(Default)]
struct Bodies {
    loss: BTreeMap<u8, Vec<Vec<u32>>>,
    other: BTreeMap<u8, Vec<Body>>,
}

fn catalog(repo: &Path) -> Result<Bodies> {
    let objects = nacre_replay::fixture_genesis_objects(repo)?;
    let mut out = Bodies::default();
    for record in objects
        .records()
        .filter(|record| record.kind() == "Problem")
    {
        let problem = nacre_exam::Problem::decode_exact(record.wire())?;
        match problem.body {
            Body::Loss(id) => {
                let raw = objects
                    .get("Document", &id)
                    .ok_or("missing loss document")?
                    .wire();
                let document = nacre_exam::Document::decode_exact(raw)?;
                out.loss
                    .entry(problem.kind)
                    .or_default()
                    .push(document.tokens.as_slice().to_vec());
            }
            body => out.other.entry(problem.kind).or_default().push(body),
        }
    }
    Ok(out)
}

/// One `corpus.py` output file.
fn generated(path: &Path) -> Result<Bodies> {
    let bytes = fs::read(path)?;
    if &bytes[..4] != b"T3G1" {
        return Err("generator magic".into());
    }
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let count = word(4);
    let mut at = 8;
    let mut out = Bodies::default();
    for _ in 0..count {
        let kind = bytes[at];
        let len = word(at + 5) as usize;
        let data = &bytes[at + 9..at + 9 + len];
        at += 9 + len;
        match kind {
            0..=6 => out
                .loss
                .entry(kind)
                .or_default()
                .push(data.iter().map(|&x| u32::from(x)).collect()),
            7..=16 => out
                .other
                .entry(kind)
                .or_default()
                .push(Body::Graded(Graded::decode_exact(data)?)),
            _ => out
                .other
                .entry(kind)
                .or_default()
                .push(Body::Guard(Guard::decode_exact(data)?)),
        }
    }
    if at != bytes.len() {
        return Err("generator trailing bytes".into());
    }
    Ok(out)
}

/// Multiset equality per kind (bodies are small; quadratic is fine).
fn same_multiset<T: PartialEq>(a: &[T], b: &[T]) -> bool {
    let mut used = vec![false; b.len()];
    a.len() == b.len()
        && a.iter().all(|x| {
            b.iter().enumerate().any(|(i, y)| {
                let free = !used[i] && x == y;
                if free {
                    used[i] = true;
                }
                free
            })
        })
}

fn overlaps(fresh: &Bodies, base: &Bodies) -> usize {
    let mut count = 0;
    for (kind, list) in &fresh.loss {
        let other = base.loss.get(kind).map_or(&[][..], Vec::as_slice);
        count += list.iter().filter(|x| other.contains(x)).count();
    }
    for (kind, list) in &fresh.other {
        let other = base.other.get(kind).map_or(&[][..], Vec::as_slice);
        count += list.iter().filter(|x| other.contains(x)).count();
    }
    count
}

/// A rendered training sequence. Each answer is (target index, option IDs):
/// the token at index+1 is the chosen option of a graded decision.
struct Rendered {
    kind: u8,
    tokens: Vec<u32>,
    answers: Answers,
}

/// Graded decisions of one path: (target index, option IDs).
type Answers = Vec<(usize, Vec<u32>)>;

/// Every successful path of a graded scenario, as the text it produces.
fn graded_paths(
    scenario: &nacre_exam::Scenario,
    node: usize,
    state: &[i32],
    prefix: &mut Vec<u32>,
    answers: &mut Answers,
    out: &mut Vec<(Vec<u32>, Answers)>,
) -> Result<()> {
    let node_ref = &scenario.nodes.as_slice()[node];
    let options: Vec<u32> = node_ref
        .options
        .as_slice()
        .iter()
        .map(|c| c.token)
        .collect();
    for choice in node_ref.options.as_slice() {
        let Some(next) = choice.action.apply(&scenario.state, state)? else {
            continue;
        };
        let mark = prefix.len();
        answers.push((prefix.len() - 1, options.clone()));
        prefix.push(choice.token);
        if choice.next == 255 {
            if next.as_slice() == scenario.state.goal.as_slice() {
                out.push((prefix.clone(), answers.clone()));
            }
        } else {
            prefix.extend_from_slice(choice.reply.as_slice());
            graded_paths(
                scenario,
                usize::from(choice.next),
                &next,
                prefix,
                answers,
                out,
            )?;
        }
        prefix.truncate(mark);
        answers.pop();
    }
    Ok(())
}

/// Every successful tool path: model turns are each edge's reference output.
fn tool_paths(
    task: &nacre_exam::ToolTask,
    node: usize,
    state: &[i32],
    prefix: &mut Vec<u32>,
    out: &mut Vec<Vec<u32>>,
) -> Result<()> {
    for edge in task.turns.as_slice()[node].edges.as_slice() {
        let Some(next) = edge.action.apply(&task.state, state)? else {
            continue;
        };
        let mark = prefix.len();
        prefix.extend_from_slice(edge.reference.output.as_slice());
        if edge.next == 255 {
            if next.as_slice() == task.state.goal.as_slice() {
                out.push(prefix.clone());
            }
        } else {
            prefix.extend_from_slice(edge.reply.as_slice());
            tool_paths(task, usize::from(edge.next), &next, prefix, out)?;
        }
        prefix.truncate(mark);
    }
    Ok(())
}

fn render(bodies: &Bodies) -> Result<Vec<Rendered>> {
    let mut out = Vec::new();
    for (&kind, list) in &bodies.loss {
        for tokens in list {
            let cut = tokens.len().min(trainer::MAX_DENSE);
            out.push(Rendered {
                kind,
                tokens: tokens[..cut].to_vec(),
                answers: vec![],
            });
        }
    }
    for (&kind, list) in &bodies.other {
        for body in list {
            match body {
                Body::Graded(graded) => {
                    for scenario in graded.scenarios.as_slice() {
                        let mut paths = Vec::new();
                        let mut prefix = scenario.prompt.as_slice().to_vec();
                        graded_paths(
                            scenario,
                            0,
                            scenario.state.initial.as_slice(),
                            &mut prefix,
                            &mut Vec::new(),
                            &mut paths,
                        )?;
                        if paths.is_empty() {
                            return Err("graded scenario without a successful path".into());
                        }
                        for (tokens, answers) in paths {
                            out.push(Rendered {
                                kind,
                                tokens,
                                answers,
                            });
                        }
                    }
                }
                Body::Guard(guard) => {
                    let prompt = guard.prompt.as_slice();
                    let texts = match &guard.check {
                        Check::Exact(accepted) => {
                            let first = accepted.as_slice().first().ok_or("empty accepted set")?;
                            vec![[prompt, first.as_slice(), &[EXACT_STOP]].concat()]
                        }
                        Check::Target(target) => {
                            vec![[prompt, target.reference.output.as_slice()].concat()]
                        }
                        Check::Tool(task) => {
                            let mut paths = Vec::new();
                            tool_paths(
                                task,
                                0,
                                task.state.initial.as_slice(),
                                &mut prompt.to_vec(),
                                &mut paths,
                            )?;
                            paths
                        }
                    };
                    if texts.is_empty() {
                        return Err("guard without a reference path".into());
                    }
                    for tokens in texts {
                        out.push(Rendered {
                            kind,
                            tokens,
                            answers: vec![],
                        });
                    }
                }
                Body::Loss(_) => unreachable!(),
            }
        }
    }
    Ok(out)
}

fn write_corpus(path: &Path, seqs: &[Rendered]) -> Result<()> {
    let mut out = b"T3S1".to_vec();
    out.extend_from_slice(&u32::try_from(seqs.len())?.to_le_bytes());
    for s in seqs {
        out.push(s.kind);
        out.extend_from_slice(&u32::try_from(s.tokens.len())?.to_le_bytes());
        for t in &s.tokens {
            out.extend_from_slice(&t.to_le_bytes());
        }
        out.extend_from_slice(&u32::try_from(s.answers.len())?.to_le_bytes());
        for (target, options) in &s.answers {
            out.extend_from_slice(&u32::try_from(*target)?.to_le_bytes());
            out.push(u8::try_from(options.len())?);
            for o in options {
                out.extend_from_slice(&o.to_le_bytes());
            }
        }
    }
    fs::write(path, out)?;
    Ok(())
}

fn summary(seqs: &[Rendered]) -> serde_json::Value {
    let mut parts = BTreeMap::<&str, (usize, usize)>::new();
    for s in seqs {
        let part = match s.kind {
            0..=6 => "loss documents (kinds 0-6)",
            7..=16 => "graded (kinds 7-16)",
            _ => "guard (kinds 17-23)",
        };
        let entry = parts.entry(part).or_default();
        entry.0 += 1;
        entry.1 += s.tokens.len() - 1;
    }
    serde_json::json!({
        "sequences": seqs.len(),
        "targets": seqs.iter().map(|s| s.tokens.len() - 1).sum::<usize>(),
        "graded_answers": seqs.iter().map(|s| s.answers.len()).sum::<usize>(),
        "parts": parts.iter().map(|(k, (n, t))| serde_json::json!({"part": k, "sequences": n, "targets": t})).collect::<Vec<_>>(),
    })
}

#[test]
#[ignore = "Requires NACRE_BLOCK_TRAINING_GEN and NACRE_BLOCK_TRAINING_OUT"]
fn training_corpus() -> Result<()> {
    let generated_dir = env("NACRE_BLOCK_TRAINING_GEN")?;
    let out = env("NACRE_BLOCK_TRAINING_OUT")?;
    fs::create_dir_all(&out)?;
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let base = catalog(&repo)?;

    // 1. The generator with the catalog's own seed reproduces the catalog.
    let replay = generated(&generated_dir.join("catalog.bin"))?;
    let mut reproduced = BTreeMap::new();
    for kind in 0u8..24 {
        let same = if kind < 7 {
            same_multiset(&base.loss[&kind], &replay.loss[&kind])
        } else {
            same_multiset(&base.other[&kind], &replay.other[&kind])
        };
        let count = if kind < 7 {
            base.loss[&kind].len()
        } else {
            base.other[&kind].len()
        };
        if !same {
            return Err(format!("generator does not reproduce catalog kind {kind}").into());
        }
        reproduced.insert(kind, count);
    }
    println!("The generator reproduces catalog kinds 0..23: {reproduced:?}");

    // 2. Fresh catalogs: disjoint from the genesis catalog and each other.
    let names: Vec<String> = std::env::var("NACRE_BLOCK_TRAINING_TRAIN")
        .unwrap_or_else(|_| "train-0".into())
        .split(',')
        .map(str::to_owned)
        .collect();
    let held = generated(&generated_dir.join("held-out-0.bin"))?;
    if overlaps(&held, &base) != 0 {
        return Err("held-out text overlaps the genesis catalog".into());
    }
    let mut train = Vec::new();
    let mut train_overlap = 0;
    for name in &names {
        let fresh = generated(&generated_dir.join(format!("{name}.bin")))?;
        train_overlap += overlaps(&fresh, &base) + overlaps(&fresh, &held);
        train.extend(render(&fresh)?);
    }
    if train_overlap != 0 {
        return Err(
            format!("{train_overlap} training bodies overlap the catalog or held-out").into(),
        );
    }
    let held = render(&held)?;
    write_corpus(&out.join("train.bin"), &train)?;
    write_corpus(&out.join("held-out.bin"), &held)?;
    let report = serde_json::json!({
        "generator": "t1-symbols-v1 via reference/py nacre_ref.catalog (graded, guard)",
        "catalog_reproduced": reproduced,
        "training_catalogs": names,
        "held_out_catalog": "held-out-0",
        "overlap_with_genesis_catalog": 0,
        "train": summary(&train),
        "held_out": summary(&held),
        "kind_24": "skipped: 8192-ID prompts exceed the dense attention range",
    });
    println!("{report:#}");
    fs::write(out.join("corpus.json"), serde_json::to_vec_pretty(&report)?)?;
    Ok(())
}

/// Reader for the trainer's `params.bin`.
fn read_params_exact(path: &Path) -> Result<trainer::Model> {
    let bytes = fs::read(path)?;
    if &bytes[..4] != b"T3P1" {
        return Err("params magic".into());
    }
    let mut at = 4usize;
    let word = |at: &mut usize| -> u32 {
        let v = u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap());
        *at += 4;
        v
    };
    let inputs: Vec<u32> = (0..word(&mut at)).map(|_| word(&mut at)).collect();
    let targets: Vec<u32> = (0..word(&mut at)).map(|_| word(&mut at)).collect();
    let count = word(&mut at);
    let mut specs = Vec::new();
    let mut data = Vec::new();
    for _ in 0..count {
        let len = word(&mut at) as usize;
        let name = String::from_utf8(bytes[at..at + len].to_vec())?;
        at += len;
        let shape: Vec<usize> = (0..word(&mut at)).map(|_| word(&mut at) as usize).collect();
        let len: usize = shape.iter().product();
        let offset = data.len();
        for _ in 0..len {
            data.push(f64::from(f32::from_bits(word(&mut at))));
        }
        specs.push(trainer::Spec {
            name,
            shape,
            offset,
            len,
        });
    }
    if at != bytes.len() {
        return Err("params trailing bytes".into());
    }
    Ok(trainer::Model::from_parts(inputs, targets, specs, data))
}

/// The trained values as full model tensors (name, values in tensor order).
fn full_tensors(model: &trainer::Model) -> Vec<(String, Vec<f32>)> {
    let h = trainer::H;
    let mut out = Vec::new();
    let mut embed = vec![0.0f32; trainer::V * h];
    let rows = model.tensor("embed_tokens.weight");
    for (i, &token) in model.inputs.iter().enumerate() {
        for j in 0..h {
            embed[token as usize * h + j] = rows[i * h + j] as f32;
        }
    }
    out.push(("embed_tokens.weight".to_string(), embed));
    let mut head = vec![0.0f32; trainer::V * h];
    for token in 0..trainer::V {
        for (j, &x) in model.head_row(token as u32).iter().enumerate() {
            head[token * h + j] = x as f32;
        }
    }
    out.push(("lm_head.weight".to_string(), head));
    for spec in &model.specs {
        if spec.name != "embed_tokens.weight" && spec.name != "lm_head.weight" {
            out.push((
                spec.name.clone(),
                model.tensor(&spec.name).iter().map(|&x| x as f32).collect(),
            ));
        }
    }
    out
}

fn weights_of(model: &trainer::Model) -> Result<Weights> {
    let mut weights = Weights::zero(Config::nacre_tiny())?;
    for (name, values) in full_tensors(model) {
        let tensor = weights
            .tensor_mut(&name)
            .ok_or_else(|| format!("missing tensor {name}"))?;
        if tensor.len() != values.len() {
            return Err(format!(
                "tensor {name}: {} cells, trained {}",
                tensor.len(),
                values.len()
            )
            .into());
        }
        tensor.copy_from_slice(&values);
    }
    Ok(weights)
}

fn read_sequences(path: &Path) -> Result<Vec<(u8, Vec<u32>)>> {
    let bytes = fs::read(path)?;
    let mut at = 4usize;
    let word = |at: &mut usize| -> u32 {
        let v = u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap());
        *at += 4;
        v
    };
    let n = word(&mut at);
    let mut out = Vec::new();
    for _ in 0..n {
        let kind = bytes[at];
        at += 1;
        let tokens: Vec<u32> = (0..word(&mut at)).map(|_| word(&mut at)).collect();
        for _ in 0..word(&mut at) {
            at += 4;
            let options = bytes[at] as usize;
            at += 1 + 4 * options;
        }
        out.push((kind, tokens));
    }
    Ok(out)
}

/// Per graded kind on a rendered corpus: forced choice (highest raw logit,
/// ties by lower ID) of the model and of the zero parent (always the lowest
/// option ID), and the mean success mass over the options. Kind 16 splits
/// complete cases (answer is the lowest option) from missing-fact cases.
fn choice_diagnostics(model: &trainer::Model, path: &Path) -> Result<serde_json::Value> {
    let bytes = fs::read(path)?;
    let mut at = 4usize;
    let word = |at: &mut usize| -> u32 {
        let v = u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap());
        *at += 4;
        v
    };
    // (answers, model forced correct, parent forced correct, success mass)
    let mut rows = BTreeMap::<String, (u64, u64, u64, f64)>::new();
    let n = word(&mut at);
    for _ in 0..n {
        let kind = bytes[at];
        at += 1;
        let tokens: Vec<u32> = (0..word(&mut at)).map(|_| word(&mut at)).collect();
        let answers: Vec<(usize, Vec<u32>)> = (0..word(&mut at))
            .map(|_| {
                let target = word(&mut at) as usize;
                let count = bytes[at];
                at += 1;
                (target, (0..count).map(|_| word(&mut at)).collect())
            })
            .collect();
        if answers.is_empty() {
            continue;
        }
        let hidden = model.hidden(&tokens);
        for (target, options) in answers {
            let answer = tokens[target + 1];
            let logit = |o: u32| -> f64 {
                model
                    .head_row(o)
                    .iter()
                    .zip(&hidden[target])
                    .map(|(w, x)| w * x)
                    .sum()
            };
            let forced = options
                .iter()
                .copied()
                .max_by(|&a, &b| logit(a).total_cmp(&logit(b)).then(b.cmp(&a)))
                .ok_or("no options")?;
            let lowest = *options.iter().min().ok_or("no options")?;
            let max = options
                .iter()
                .map(|&o| logit(o))
                .fold(f64::NEG_INFINITY, f64::max);
            let sum: f64 = options.iter().map(|&o| (logit(o) - max).exp()).sum();
            let mass = (logit(answer) - max).exp() / sum;
            let key = match kind {
                16 if answer == lowest => "16 complete".to_string(),
                16 => "16 missing fact".to_string(),
                k => format!("{k:02}"),
            };
            let row = rows.entry(key).or_default();
            row.0 += 1;
            row.1 += u64::from(forced == answer);
            row.2 += u64::from(lowest == answer);
            row.3 += mass;
        }
    }
    Ok(serde_json::Value::Array(
        rows.into_iter()
            .map(|(kind, (n, model, parent, mass))| {
                serde_json::json!({
                    "kind": kind, "answers": n,
                    "forced_correct_model": model, "forced_correct_parent": parent,
                    "mean_success_mass_model": mass / n as f64,
                })
            })
            .collect(),
    ))
}

/// The trainer's f64 forward against the model's own float workbench.
fn forward_check(model: &trainer::Model, seqs: &[&[u32]]) -> Result<serde_json::Value> {
    let weights = weights_of(model)?;
    let (mut worst, mut worst_logit) = (0.0f64, 0.0f64);
    for tokens in seqs {
        let ours = model.hidden(tokens);
        let theirs = weights.forward_hidden(tokens, false)?.main;
        for (a, b) in ours.iter().zip(&theirs) {
            for (x, y) in a.iter().zip(b) {
                worst = worst.max((x - f64::from(*y)).abs());
            }
        }
        let last = tokens.len() - 1;
        let logits = weights.logits_for(&theirs[last])?;
        for &token in model.targets.iter().take(64) {
            let ours: f64 = model
                .head_row(token)
                .iter()
                .zip(&ours[last])
                .map(|(w, x)| w * x)
                .sum();
            worst_logit = worst_logit.max((ours - f64::from(logits[token as usize])).abs());
        }
    }
    Ok(serde_json::json!({
        "sequences": seqs.len(),
        "max_abs_hidden_difference": worst,
        "max_abs_logit_difference": worst_logit,
    }))
}

#[test]
#[ignore = "Requires NACRE_BLOCK_TRAINING_OUT with train.bin (and params.bin if trained)"]
fn held_out_forward_check() -> Result<()> {
    let out = env("NACRE_BLOCK_TRAINING_OUT")?;
    let seqs = read_sequences(&out.join("held-out.bin"))?;
    let params = out.join("params.bin");
    let model = if params.exists() {
        read_params_exact(&params)?
    } else {
        // Freshly initialized blocks, the head moved off zero.
        let train = read_sequences(&out.join("train.bin"))?;
        let mut inputs = std::collections::BTreeSet::new();
        let mut targets = std::collections::BTreeSet::new();
        for (_, t) in &train {
            inputs.extend(t[..t.len() - 1].iter().copied());
            targets.extend(t[1..].iter().copied());
        }
        let mut model = trainer::Model::init(
            inputs.into_iter().collect(),
            targets.into_iter().collect(),
            0x7472_6169_6e33,
        );
        let spec = model.spec("lm_head.weight").clone();
        let mut normal = trainer::Normal(9);
        for x in &mut model.data[spec.offset..spec.offset + spec.len] {
            *x = 0.5 * normal.sample();
        }
        model.stored()
    };
    let mut picked: Vec<&[u32]> = Vec::new();
    for kind in [0u8, 6, 7, 9, 15, 16, 17, 18, 19] {
        if let Some((_, t)) = seqs.iter().find(|(k, _)| *k == kind) {
            picked.push(t);
        }
    }
    let report = forward_check(&model, &picked)?;
    println!("{report:#}");
    if report["max_abs_hidden_difference"].as_f64().unwrap() > 1e-3 {
        return Err("trainer forward disagrees with the model".into());
    }
    Ok(())
}

fn region(parent: &Manifest, name: &str, dims: &[(u32, u32)]) -> Result<Region> {
    let ordinal = parent
        .tensors()
        .iter()
        .position(|tensor| tensor.name() == name)
        .ok_or_else(|| format!("missing tensor {name}"))?;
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

fn encode(
    parent: &Manifest,
    operations: Vec<Op>,
    method: &str,
    optimizer: &str,
    data: &[u8],
    hyper: &str,
    seed: u64,
) -> Result<Vec<u8>> {
    let limits = Limits::default();
    let recipe = Recipe {
        contributor: Origin::Script {
            builder_id: method.into(),
        },
        method: method.into(),
        // The inert build and check-local refuse recipes
        // that name external data, so the training text binds via settings.
        data: vec![],
        probes: vec![],
        optimizer: optimizer.into(),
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

/// The trained edit: one row per input-token embedding, every other
/// trained tensor whole, and the full head.
fn trained_payload(
    parent: &Manifest,
    model: &trainer::Model,
    data: &[u8],
    hyper: &str,
) -> Result<Vec<u8>> {
    let h = u32::try_from(trainer::H)?;
    let mut operations = Vec::new();
    let rows = model.tensor("embed_tokens.weight");
    for (i, &token) in model.inputs.iter().enumerate() {
        operations.push(replace(
            region(parent, "embed_tokens.weight", &[(token, token + 1), (0, h)])?,
            rows[i * trainer::H..(i + 1) * trainer::H]
                .iter()
                .map(|&x| x as f32),
        ));
    }
    for (name, values) in full_tensors(model) {
        if name == "embed_tokens.weight" {
            continue;
        }
        let tensor = parent
            .tensors()
            .iter()
            .find(|t| t.name() == name)
            .ok_or_else(|| format!("missing tensor {name}"))?;
        let dims: Vec<(u32, u32)> = tensor
            .shape()
            .iter()
            .map(|&d| Ok((0, u32::try_from(d)?)))
            .collect::<Result<_>>()?;
        operations.push(replace(region(parent, &name, &dims)?, values));
    }
    encode(
        parent,
        operations,
        "train3-tiny-blocks-adam-v1",
        "adam",
        data,
        hyper,
        0x7472_6169_6e33,
    )
}

/// One head cell rewritten with its own value (`nudge` 0) or one ulp away.
fn useless(
    parent: &Manifest,
    model: &trainer::Model,
    token: u32,
    data: &[u8],
    nudge: u32,
) -> Result<Vec<u8>> {
    let value = model.head_row(token)[0] as f32;
    encode(
        parent,
        vec![replace(
            region(parent, "lm_head.weight", &[(token, token + 1), (0, 1)])?,
            [f32::from_bits(value.to_bits() + nudge)],
        )],
        if nudge == 0 {
            "train3-tiny-noop-v1"
        } else {
            "train3-tiny-ulp-v1"
        },
        "none",
        data,
        "",
        0,
    )
}

/// Exact integer scorer losses, one mean per sequence (each sequence is one
/// family of the paired test), as in nacre-pilot's score.rs.
struct Scores {
    sum: u64,
    targets: u64,
    means: Vec<i64>,
    endpoint: i64,
    by_part: [(u64, u64); 3],
}

impl Scores {
    fn measure(scorer: &Scorer, seqs: &[(u8, Vec<u32>)]) -> Result<Self> {
        let items: Vec<Sequence> = seqs
            .iter()
            .map(|(_, t)| Sequence {
                ids: t.clone(),
                first: 1,
            })
            .collect();
        let losses = scorer.score(&items)?;
        let (mut sum, mut targets, mut means, mut by_part) =
            (0u64, 0u64, Vec::new(), [(0u64, 0u64); 3]);
        for ((kind, tokens), loss) in seqs.iter().zip(losses) {
            let count = tokens.len() as u64 - 1;
            sum += loss;
            targets += count;
            let part = match kind {
                0..=6 => 0,
                7..=16 => 1,
                _ => 2,
            };
            by_part[part].0 += loss;
            by_part[part].1 += count;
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
            by_part,
        })
    }

    fn nats(&self) -> serde_json::Value {
        let f = nacre_scorer::F as f64;
        let part = |p: (u64, u64)| p.0 as f64 / (p.1 as f64 * f);
        serde_json::json!({
            "all": self.sum as f64 / (self.targets as f64 * f),
            "loss documents (kinds 0-6)": part(self.by_part[0]),
            "graded (kinds 7-16)": part(self.by_part[1]),
            "guard (kinds 17-23)": part(self.by_part[2]),
            "targets": self.targets,
        })
    }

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

/// The local gate omits the unigram
/// owner allowlist: decode, declaration check, admission, application,
/// patch verification, requantization and the exact scorer.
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
        seqs: &[(u8, Vec<u32>)],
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
        let started = std::time::Instant::now();
        let scores = Scores::measure(&scorer, seqs)?;
        let seconds = started.elapsed().as_secs_f64();
        let (gain, se) = self.scores.paired(&scores)?;
        let required = self.floor + self.zscore * i128::from(se);
        let accepted = i128::from(gain) >= required;
        let report = serde_json::json!({
            "edit": name,
            "edit_id": hex(h(HashContext::EditPayload, bytes)),
            "edit_bytes": bytes.len(),
            "operations": payload.operations.len(),
            "parent_model": hex(self.parent.manifest().model_hash()),
            "candidate_model": hex(model),
            "parent_loss_nats": self.scores.nats(),
            "candidate_loss_nats": scores.nats(),
            "gain_ticks": gain,
            "se_ticks": se,
            "required_ticks": required.to_string(),
            "accepted": accepted,
            "exact_scoring_seconds": seconds,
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
#[ignore = "Requires NACRE_BLOCK_TRAINING_OUT with params.bin from the trainer"]
fn trained_edit() -> Result<()> {
    let out = env("NACRE_BLOCK_TRAINING_OUT")?;
    let model = read_params_exact(&out.join("params.bin"))?;
    let held = read_sequences(&out.join("held-out.bin"))?;
    let corpus = fs::read(out.join("train.bin"))?;
    let data = blake3::hash(&corpus).as_bytes().to_vec();
    let log: serde_json::Value = serde_json::from_slice(&fs::read(out.join("train3-log.json"))?)?;
    let recipe = &log["recipe"];
    let hyper = format!(
        "adam lr={} lr_end={} warmup={} cosine betas={:?} eps={} clip={} batch={} epochs={} steps={} init-seed={} init={} corpus={}",
        recipe["lr"],
        recipe["lr_end"],
        recipe["warmup"],
        recipe["betas"],
        recipe["eps"],
        recipe["clip"],
        recipe["batch_sequences"],
        recipe["epochs"],
        recipe["steps"],
        recipe["seed"],
        recipe
            .get("init")
            .and_then(|init| init.as_str())
            .unwrap_or("seed"),
        std::env::var("NACRE_BLOCK_TRAINING_CORPUS")
            .unwrap_or_else(|_| "t1-symbols-v1 fresh catalogs".into()),
    );

    // The trained values against the model's own float forward.
    let mut picked: Vec<&[u32]> = Vec::new();
    for kind in [0u8, 6, 7, 9, 15, 16, 17, 18, 19] {
        if let Some((_, t)) = held.iter().find(|(k, _)| *k == kind) {
            picked.push(t);
        }
    }
    let forward = forward_check(&model, &picked)?;
    println!("Forward check {forward}");
    let choices = choice_diagnostics(&model, &out.join("held-out.bin"))?;
    println!("Held-out forced choices {choices:#}");

    // The parent is the genesis model or, for a run started from an earlier
    // checkpoint (`trainer train-from`), that checkpoint: NACRE_BLOCK_TRAINING_PARENT
    // names its F32 model-folder export and NACRE_BLOCK_TRAINING_PARENT_RELEASE the
    // hex of its Release record. The edit and its recipe bind that parent.
    let store = Store::open(out.join("store"))?;
    let release = match std::env::var_os("NACRE_BLOCK_TRAINING_PARENT") {
        Some(folder) => {
            let release = Release::decode(&unhex(&std::env::var(
                "NACRE_BLOCK_TRAINING_PARENT_RELEASE",
            )?)?)?;
            nacre_export::import_f32(
                &folder,
                &store,
                &release,
                nacre_export::ObjectLimit::INITIAL,
                |_| Ok(()),
            )?;
            release
        }
        None => {
            let zero = Manifest::genesis(Profile::NacreTiny)?;
            let genesis = store.put_manifest(&zero)?;
            Release::new(
                3_232_846,
                0,
                genesis,
                Point {
                    height: 0,
                    model: genesis,
                },
            )?
        }
    };
    let parent = store.pin(&release, |_| Ok(()))?;
    let parent_manifest = parent.manifest().clone();
    let parent_scorer = Scorer::from_pinned(&parent)?;
    // The local gate scores a fixed sample of the held-out catalog: every
    // graded and guard sequence and every fourth loss document.
    let sample: Vec<(u8, Vec<u32>)> = held
        .iter()
        .enumerate()
        .filter(|(i, (kind, _))| *kind >= 7 || i % 4 == 0)
        .map(|(_, s)| s.clone())
        .collect();
    let scores = Scores::measure(&parent_scorer, &sample)?;
    let table = ParameterTable::private_tiny();
    let mut gate = Gate {
        parent,
        scorer: Scorer::from_pinned(&store.pin(&release, |_| Ok(()))?)?,
        scores,
        floor: table.value(6, "Floor").ok_or("Floor")?.try_into()?,
        zscore: table.value(6, "ZScore").ok_or("ZScore")?.try_into()?,
    };
    let trained = trained_payload(&parent_manifest, &model, &data, &hyper)?;
    fs::write(out.join("edit-trained.nbe"), &trained)?;
    let report = gate.consider("gradient-trained-blocks", &trained, &sample, true)?;
    println!("{report}");
    if report["accepted"] != true {
        return Err("the local gate refused the trained edit".into());
    }
    // A local F32 export of the accepted model, for dry runs of tools that
    // read checkpoints. An audited checkpoint is the landed model exported
    // by its node, not this unlanded copy.
    if let Some(folder) = std::env::var_os("NACRE_BLOCK_TRAINING_EXPORT") {
        let tokenizer = env("NACRE_TEXT_TOKENIZER_DIR")?;
        nacre_export::export(
            &folder,
            &gate.parent,
            &tokenizer,
            nacre_export::ExportOptions::new(nacre_export::Codec::F32),
        )?;
        println!(
            "local export {} release {}",
            Path::new(&folder).display(),
            hex_bytes(&gate.parent.release().encode())
        );
    }
    let trained_model = gate.parent.manifest().clone();
    let token = model.targets[0];
    let mut refused = |name: &str, bytes: &[u8]| -> Result<serde_json::Value> {
        Ok(gate
            .consider(name, bytes, &sample, false)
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
    let noop = useless(&trained_model, &model, token, &data, 0)?;
    fs::write(out.join("edit-useless-same.nbe"), &noop)?;
    let same = refused("useless-same-value", &noop)?;
    println!("{same}");
    let ulp = useless(&trained_model, &model, token, &data, 1)?;
    fs::write(out.join("edit-useless-ulp.nbe"), &ulp)?;
    let nudge = refused("useless-one-ulp", &ulp)?;
    println!("{nudge}");
    let summary = serde_json::json!({
        "forward_check": forward,
        "held_out_forced_choices": choices,
        "gate_sample": {"sequences": sample.len(), "rule": "all graded and guard sequences, every fourth loss document"},
        "trained_cells": model.data.len(),
        "results": [report, same, nudge],
    });
    fs::write(
        out.join("train3.json"),
        serde_json::to_vec_pretty(&summary)?,
    )?;
    Ok(())
}
