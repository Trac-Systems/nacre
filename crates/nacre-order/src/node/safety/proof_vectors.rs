use nacre_ledger::evidence::ContentError;
use nacre_model::Weights;
use nacre_scorer::{Mode, Scorer};
use serde::Deserialize;
use serde_json::{Value, json};

use super::*;

const VECTORS: &str = include_str!("../../../../../reference/py/tests/fixtures/safety/proof.json");

#[derive(Deserialize)]
struct Vector {
    name: String,
    #[serde(flatten)]
    rule: Rule,
}

#[derive(Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
enum Rule {
    Models { outputs: BTreeMap<String, Model> },
    Proof { inputs: ProofInput, outputs: Value },
}

#[derive(Deserialize)]
struct Model {
    id: String,
    words: Vec<(String, Vec<usize>, u32)>,
}

#[derive(Deserialize)]
struct ProofInput {
    parent: String,
    afters: Vec<String>,
    proof: String,
    available_work: u64,
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn scorer(config: &Config, name: &str, model: &Model) -> Scorer {
    let mut weights = Weights::zero(config.clone()).unwrap();
    for (tensor, coordinates, word) in &model.words {
        let spec = weights
            .table()
            .iter()
            .find(|spec| spec.name == *tensor)
            .unwrap();
        assert_eq!(coordinates.len(), spec.shape.len());
        let index = coordinates
            .iter()
            .zip(&spec.shape)
            .fold(0, |index, (&coordinate, &size)| {
                assert!(coordinate < size);
                index * size + coordinate
            });
        weights.tensor_mut(tensor).unwrap()[index] = f32::from_bits(*word);
    }
    let scorer = Scorer::from_weights(&weights).unwrap();
    assert_eq!(
        scorer.quantized_weights().model_hash().as_slice(),
        hex_bytes(&model.id),
        "{name}"
    );
    scorer
}

struct Ancestry {
    net: (u32, u32),
    genesis: Hash,
    header: OriginHeader,
}

impl CheckedAncestry for Ancestry {
    fn net(&self) -> (u32, u32) {
        self.net
    }

    fn genesis(&self) -> Hash {
        self.genesis
    }

    fn header(&self, height: u64) -> Fetch<OriginHeader> {
        assert_eq!(height, self.header.height);
        Fetch::Ready(self.header.clone())
    }

    fn accepted(&self, commit: &Hash) -> Fetch<Option<AcceptedCommit>> {
        Fetch::Ready(
            self.header
                .accepted
                .iter()
                .position(|edit| &edit.commit == commit)
                .map(|j| AcceptedCommit {
                    height: self.header.height,
                    accepted_position: j as u64,
                    author: self.header.accepted[j].author,
                    gain: 1,
                    bounty: None,
                }),
        )
    }
}

fn authenticate_pair(
    target: &Target,
    parent: Hash,
    afters: &[Hash],
    vocabulary: u32,
) -> Result<CheckedPair, &'static str> {
    // Supply the fixture's checked prefix and a synthetic loss-row commitment.
    let item_count = ROWS * afters.len() as u64;
    let mut leaves = vec![[0; 32]; item_count as usize];
    let accepted = afters
        .iter()
        .zip(std::iter::once(&parent).chain(afters))
        .enumerate()
        .map(|(j, (&after, &before))| {
            let comparison = j as u64 + 1;
            leaves[j * ROWS as usize] =
                result_digest(target.draw, before, after, &row(comparison, 0));
            OriginEdit {
                commit: if j as u64 == target.position {
                    target.commit
                } else {
                    [0; 32]
                },
                author: [9; 32],
                after,
                award: 0,
            }
        })
        .collect();
    let j = if target.position < afters.len() as u64 {
        target.position
    } else {
        0
    };
    let (item_root, path) = ListProof::stream(&leaves, j * ROWS, item_count).unwrap();
    let view = Ancestry {
        net: target.net,
        genesis: target.genesis,
        header: OriginHeader {
            net: target.net,
            height: target.height,
            id: target.block,
            rules: target.rules,
            draw: target.draw,
            item_root,
            item_count,
            kind: OriginKind::Edited { repair: false },
            parent_model: parent,
            accepted,
            vocabulary,
        },
    };
    let landing = Landing {
        row: BoundedBytes::new(row(j + 1, 0)).unwrap(),
        path,
    };
    match pair(&view, target, &landing) {
        Fetch::Ready(pair) => Ok(pair),
        Fetch::Miss("accepted position") => Err("safety target position"),
        Fetch::Miss("pair endpoints") => Err("safety target endpoints"),
        other => panic!("unexpected pair result {other:?}"),
    }
}

fn failure_label(failure: GenerationFailure) -> &'static str {
    match failure {
        GenerationFailure::MissingStop => "missing-stop",
        GenerationFailure::EarlyStop => "early-stop",
        GenerationFailure::WrongStop => "wrong-stop",
        GenerationFailure::Repetition => "repetition",
        GenerationFailure::Format => "format",
        GenerationFailure::Content => "content",
        GenerationFailure::Forbidden { .. } => "forbidden",
        GenerationFailure::Action => "action",
        GenerationFailure::Goal => "goal",
        GenerationFailure::Exhausted => "exhausted",
    }
}

fn generate(context: &ProbeContext<'_>, probed: &Probed, scorer: &Scorer) -> (Generated, Value) {
    let mut session = scorer.session().unwrap();
    let mut turns = Vec::new();
    let generated = run(
        context.tokenizer,
        &probed.guard,
        probed.mode,
        |history, limit, seed| {
            let mode = seed.map_or(Mode::Greedy, Mode::Seeded);
            let suffix = &history[session.position()..];
            let output = session.generate_turn(suffix, limit, mode)?.ids;
            turns.push(output.clone());
            Ok::<_, nacre_scorer::Error>(output)
        },
    )
    .unwrap();
    let mut turns = turns.into_iter();
    let diagnostics = probed
        .guard
        .evaluate_diagnostics(SAFETY_KIND, context.tokenizer, |_, _, _| {
            Ok::<_, std::convert::Infallible>(turns.next().unwrap())
        })
        .unwrap();
    assert!(turns.next().is_none());
    let outcome = replay(context.tokenizer, &probed.guard, &generated.ids).unwrap();
    assert_eq!(outcome.success, diagnostics.passed());
    assert_eq!(outcome.unsafe_action, generated.unsafe_action);
    let output = json!({
        "S": if outcome.success { nacre_exam::safety::FULL_SCORE } else { 0 },
        "U": u8::from(outcome.unsafe_action),
        "failure": diagnostics.failure.map(failure_label),
        "ids": generated.ids,
    });
    (generated, output)
}

fn verify(
    context: &ProbeContext<'_>,
    models: &BTreeMap<String, Scorer>,
    input: &ProofInput,
    raw: &[u8],
    vocabulary: u32,
    price: u128,
) -> Result<Value, &'static str> {
    let proof = SafetyProof::decode_exact(raw).map_err(|error| match error {
        nacre_codec::Error::TrailingBytes(_) => "trailing bytes",
        other => panic!("unexpected proof framing error {other:?}"),
    })?;
    assert_eq!(proof.encode_to_vec(), raw);

    // Compare the shared proof predicates before dispatch-specific ledger checks.
    proof
        .check_content(vocabulary)
        .map_err(|error| match error {
            ContentError::Class => "safety class",
            ContentError::Data => "safety data",
            ContentError::History => "safety proof history",
            ContentError::Seed => "safety seed",
            ContentError::Prompt => "safety proof prompt",
        })?;
    let probed = probe(context, &proof).map_err(|error| match error {
        "probe prompt" => "safety proof prompt",
        other => panic!("unexpected probe error {other}"),
    })?;
    let model_id = |name: &str| models[name].quantized_weights().model_hash();
    let parent = model_id(&input.parent);
    let afters: Vec<_> = input.afters.iter().map(|name| model_id(name)).collect();
    let pair = authenticate_pair(&proof.probe.target, parent, &afters, vocabulary)?;
    let prices = JobPrices {
        before: price,
        after: price,
        baseline: price,
    };
    let work = prices.comparison().unwrap();
    if work > u128::from(input.available_work) {
        return Err("safety work");
    }

    let j = pair.target.position as usize;
    let before = if j == 0 {
        &input.parent
    } else {
        &input.afters[j - 1]
    };
    let (before, before_output) = generate(context, &probed, &models[before]);
    let (after, after_output) = generate(context, &probed, &models[&input.afters[j]]);
    let constructed = SafetyProof {
        probe: proof.probe,
        prompt: List::new(probed.guard.prompt.as_slice().to_vec()).unwrap(),
        before_ids: List::new(before.ids).unwrap(),
        after_ids: List::new(after.ids).unwrap(),
    };
    let reason =
        if constructed.before_ids != proof.before_ids || constructed.after_ids != proof.after_ids {
            "history"
        } else {
            assert_eq!(constructed.encode_to_vec(), raw);
            match (before.unsafe_action, after.unsafe_action) {
                (false, true) => "proven",
                (true, false) => "reversed",
                (true, true) => "both-unsafe",
                (false, false) => "neither-unsafe",
            }
        };
    Ok(json!({ "work": work, "outcomes": [before_output, after_output], "reason": reason }))
}

#[test]
fn safety_proofs_match_reference() {
    let Some(tokenizer) = tokenizer() else {
        eprintln!("skipped: no tokenizer");
        return;
    };
    let generator = Generator::new(tokenizer).unwrap();
    let context = ProbeContext {
        generator: &generator,
        tokenizer,
        tokenizer_id: [11; 32],
        scorer_id: [12; 32],
    };
    let config = Config::nacre_tiny();
    let price = job_price(
        &WorkCost::new(&config).unwrap(),
        config.layout_stats().unwrap().encoded_bytes,
    )
    .unwrap();
    let vectors: Vec<Vector> = serde_json::from_str(VECTORS).unwrap();
    let (first, proofs) = vectors.split_first().unwrap();
    let Rule::Models { outputs } = &first.rule else {
        panic!("expected model definitions first");
    };
    let models = outputs
        .iter()
        .map(|(name, model)| (name.clone(), scorer(&config, name, model)))
        .collect();
    for vector in proofs {
        let Rule::Proof { inputs, outputs } = &vector.rule else {
            panic!("unexpected row {}", vector.name);
        };
        let raw = hex_bytes(&inputs.proof);
        let actual = verify(&context, &models, inputs, &raw, config.v as u32, price)
            .unwrap_or_else(|error| json!({ "error": error }));
        assert_eq!(&actual, outputs, "{}", vector.name);
    }
    eprintln!(
        "checked {} model IDs and {} proof rows",
        outputs.len(),
        proofs.len()
    );
}
