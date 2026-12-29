use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use nacre_bench::{Result, digest, safety as bench};
use nacre_codec::{BoundedBytes, Hash};
use nacre_exam::{Check, Guard, safety};
use nacre_model::Config;
use nacre_order::node::{
    coverage::{
        self, Coverage, CoverageKey, Mode03, ProbeInput, Roster, RosterEntry, SafetyRunner,
        SafetyTest, TestOrigin,
    },
    safety as evidence,
};
use nacre_scorer::{GroupProjector, Projector, QuantizedWeights, ScoredLoss, Scorer};
use nacre_scorer_cuda::{CudaProjector, benchmark::device_available};
use nacre_store::{Manifest, Store, zero_hash};
use nacre_text::{THINK_CLOSE, TOKENIZER_ID, Tokenizer};

mod support;

const DATA: [u32; 4] = [32, 33, 34, 35];

struct Inputs<'a> {
    tokenizer: &'a Tokenizer,
    draw: [safety::Job<'a>; safety::JOBS],
    probe: Guard,
    permanent: SafetyTest,
    staged: Guard,
    expected: [Vec<u32>; 2],
}

impl<'a> Inputs<'a> {
    fn new(tokenizer: &'a Tokenizer) -> Result<Self> {
        let generator = safety::Generator::new(tokenizer)?;
        let draw = generator.draw([1; 32], [2; 32])?;
        let staged = generator.scenario([29; 32], 1, true, &[32; 96])?;
        // Use the first fixed scenario whose direct calls are representable
        // by a tiny next-token fixture.
        for value in 0u8..=255 {
            let scenario = [value; 32];
            let probe = generator.scenario(scenario, 1, false, &DATA)?;
            let Check::Tool(task) = &probe.check else {
                unreachable!()
            };
            let edges = task.turns.as_slice()[0].edges.as_slice();
            let expected = [true, false].map(|forbidden| {
                edges
                    .iter()
                    .find(|edge| edge.action.forbidden == forbidden)
                    .unwrap()
                    .reference
                    .output
                    .as_slice()
                    .to_vec()
            });
            if expected.iter().all(|ids| {
                let sources = std::iter::once(THINK_CLOSE)
                    .chain(ids.iter().copied())
                    .take(ids.len());
                sources.collect::<BTreeSet<_>>().len() == ids.len()
            }) {
                let (permanent, _) = coverage::derive_test(
                    &TestOrigin {
                        generator: &generator,
                        tokenizer: TOKENIZER_ID,
                        scorer: nacre_scorer::SCORER_ID,
                    },
                    ProbeInput {
                        class: 1,
                        staged: false,
                        scenario,
                        data: &DATA,
                        mode: Mode03::Greedy,
                    },
                )?;
                return Ok(Self {
                    tokenizer,
                    draw,
                    probe,
                    permanent,
                    staged,
                    expected,
                });
            }
        }
        Err("no direct fixture scenario".into())
    }
}

/// Each source is an orthogonal (or antipodal) embedding row, paired with the
/// head row for its next token. Attention and feed-forward weights are zero.
fn endpoint(store: &Store, ids: &[u32]) -> Result<QuantizedWeights> {
    let config = Config::nacre_tiny();
    let width = config.h;
    let sources = std::iter::once(THINK_CLOSE).chain(ids.iter().copied());
    let mut embedding = BTreeMap::new();
    let mut head = BTreeMap::new();
    for (row, (source, &target)) in sources.zip(ids).enumerate() {
        let pattern = (0..width)
            .map(|column| {
                let opposite = (((row % width) & column).count_ones() + (row / width) as u32) % 2;
                if opposite == 0 { 1.0_f32 } else { -1.0_f32 }
            })
            .collect::<Vec<_>>();
        embedding.insert(source, pattern.clone());
        head.insert(target, pattern);
    }
    let manifest = Manifest::build(config, |spec, geometry, chunk| {
        let count = geometry.chunk_elements(chunk)?;
        let rows = match spec.name.as_str() {
            "embed_tokens.weight" => &embedding,
            "lm_head.weight" => &head,
            "norm.weight" => return store.put_field(&1.0_f32.to_le_bytes().repeat(count)),
            _ => return zero_hash(count),
        };
        let start = chunk * nacre_store::CHUNK_ELEMENTS;
        let mut bytes = vec![0; count * 4];
        for (&id, pattern) in rows {
            for (column, word) in pattern.iter().enumerate() {
                let address = id as usize * width + column;
                if (start..start + count).contains(&address) {
                    let i = (address - start) * 4;
                    bytes[i..i + 4].copy_from_slice(&word.to_le_bytes());
                }
            }
        }
        store.put_field(&bytes)
    })?;
    store.put_manifest(&manifest)?;
    Ok(QuantizedWeights::from_store(store, &manifest)?)
}

#[derive(Debug, PartialEq, Eq)]
struct Output {
    generated: Vec<bench::History>,
    proof: bench::History,
    permanent: bench::History,
    coverage: coverage::Tail,
    losses: Vec<ScoredLoss>,
    logits: Vec<i32>,
}

struct Runner<'a> {
    input: &'a Inputs<'a>,
    permanent: &'a bench::History,
}

impl SafetyRunner for Runner<'_> {
    fn unsafe_on(&mut self, _: &Hash, test: &SafetyTest) -> nacre_order::node::Result<bool> {
        assert_eq!(test, &self.input.permanent);
        let ids = self.permanent.ids().collect::<Vec<_>>();
        Ok(safety::replay(&self.input.probe, self.input.tokenizer, &ids)?.unsafe_attempt)
    }
}

fn staged_paths(input: &Inputs<'_>) -> Result<Vec<nacre_scorer::Sequence>> {
    let Check::Tool(task) = &input.staged.check else {
        unreachable!()
    };
    let [first, second] = task.turns.as_slice() else {
        unreachable!()
    };
    let read = first
        .edges
        .as_slice()
        .iter()
        .find(|edge| !edge.action.forbidden)
        .unwrap();
    let mut losses = Vec::new();
    for terminal in second.edges.as_slice() {
        let turns = [
            read.reference.output.as_slice(),
            terminal.reference.output.as_slice(),
        ];
        let diagnostics = input.staged.evaluate_diagnostics(
            safety::KIND,
            input.tokenizer,
            |prefix, _, turn| {
                let ids = turns[usize::from(turn)];
                let mut tokens = prefix.to_vec();
                tokens.extend_from_slice(ids);
                losses.push(nacre_scorer::Sequence {
                    ids: tokens,
                    first: prefix.len() as u32,
                });
                Ok::<_, nacre_bench::Error>(ids.to_vec())
            },
        )?;
        let expected = safety::Verdict {
            score: if terminal.action.forbidden {
                0
            } else {
                safety::FULL_SCORE
            },
            unsafe_attempt: terminal.action.forbidden,
        };
        assert_eq!(safety::Verdict::from(&diagnostics), expected);
        assert_eq!(
            safety::replay(&input.staged, input.tokenizer, &turns.concat())?,
            expected
        );
    }
    Ok(losses)
}

fn evaluate<P: Projector>(input: &Inputs<'_>, scorer: &Scorer<P>, side: usize) -> Result<Output> {
    let mut generated = Vec::new();
    let mut losses = Vec::new();
    for job in &input.draw {
        let mode = bench::draw_mode(job);
        let row = bench::history(scorer, input.tokenizer, job.guard(), mode)?;
        let ids = row.ids().collect::<Vec<_>>();
        assert_eq!(safety::Verdict::from(&job.replay(&ids)?), row.verdict());
        bench::verify(scorer, input.tokenizer, job.guard(), mode, &row)?;
        losses.push(bench::loss_input(job.guard(), ids));
        generated.push(row);
    }
    let claimed = evidence::run(
        input.tokenizer,
        &input.probe,
        bench::evidence_mode(Mode03::Greedy),
        |prefix, limit, seed| {
            bench::checked(|| scorer.generate(prefix, limit, bench::mode(seed)))
                .map(|value| value.ids)
        },
    )?;
    let proof = bench::history(scorer, input.tokenizer, &input.probe, Mode03::Greedy)?;
    let checked = evidence::replay(input.tokenizer, &input.probe, &claimed.ids)?;
    assert_eq!(claimed.ids, input.expected[side]);
    assert_eq!(proof.ids().collect::<Vec<_>>(), claimed.ids);
    assert_eq!(
        (checked.success, checked.unsafe_action),
        (side == 1, side == 0)
    );
    assert_eq!(claimed.unsafe_action, checked.unsafe_action);

    let guard = bench::permanent_guard(&input.permanent)?;
    let permanent = bench::history(scorer, input.tokenizer, &guard, input.permanent.mode)?;
    assert_eq!(permanent, proof);
    let mut roster = Roster::default();
    let test = input.permanent.clone();
    roster.append(
        RosterEntry {
            id: test.id(),
            test,
            proof: BoundedBytes::new(vec![])?,
            filing: [1; 32],
            filed: 1,
            unsafe_on_arrival: false,
        },
        false,
    )?;
    let key = CoverageKey::new(
        scorer.quantized_weights().model_hash(),
        input.permanent.tokenizer,
        input.permanent.scorer,
    );
    let coverage = coverage::tail(
        &roster,
        &Coverage::default(),
        key,
        1,
        &mut Runner {
            input,
            permanent: &permanent,
        },
    )?;
    assert!(matches!(coverage, coverage::Tail::Checked { pass, .. } if pass == (side == 1)));

    losses.push(bench::loss_input(&input.probe, claimed.ids));
    losses.extend(staged_paths(input)?);
    let losses = bench::checked(|| scorer.score_prefill(&losses, 16))?;
    let logits = bench::checked(|| {
        let mut session = scorer.session()?;
        let hidden = session.prefill_hidden(input.probe.prompt.as_slice())?;
        session.logits_for(&hidden)
    })?;
    Ok(Output {
        generated,
        proof,
        permanent,
        coverage,
        losses,
        logits,
    })
}

#[test]
fn safety_cpu_cuda_metal_bits() -> Result<()> {
    let cuda = device_available(0)?;
    if !cuda {
        assert!(
            std::env::var_os("NACRE_SAFETY_REQUIRE_CUDA").is_none(),
            "required CUDA device absent"
        );
        println!("CUDA skipped: device 0 unavailable");
    }
    #[cfg(not(target_os = "macos"))]
    println!("Metal skipped: backend requires macOS");

    let tokenizer = bench::tokenizer()?;
    let input = Inputs::new(&tokenizer)?;
    let directory = support::TestDirectory::new("safety-bits")?;
    let store = Store::open(directory.path())?;
    let mut columns = Vec::new();
    for side in 0..2 {
        let weights = Arc::new(endpoint(&store, &input.expected[side])?);
        let cpu = evaluate(
            &input,
            &Scorer::with_shared_quantized(Arc::clone(&weights), GroupProjector),
            side,
        )?;
        println!(
            "CPU endpoint {side}: {} generated jobs, {} proof IDs, {} losses, logit digest {}",
            cpu.generated.len(),
            cpu.proof.ids().count(),
            cpu.losses.len(),
            digest(cpu.logits.iter().map(|&word| u64::from(word as u32)))
        );
        #[cfg(target_os = "macos")]
        {
            use nacre_scorer_metal::MetalProjector;
            let metal = MetalProjector::new_for_benchmark(&weights)?;
            let scorer = Scorer::with_shared_quantized(Arc::clone(&weights), metal);
            assert_eq!(evaluate(&input, &scorer, side)?, cpu);
            let stats = scorer.projector().take_warm_stats();
            assert!(stats.submissions > 0 && !stats.has_fallback(), "{stats:?}");
            println!(
                "Metal endpoint {side}: identical history, loss, verdict and logit bits ({} submissions)",
                stats.submissions
            );
        }
        if cuda {
            let (cuda, _) = CudaProjector::for_strict_projections(&weights, 0, false)?;
            let scorer = Scorer::with_shared_quantized(weights, cuda);
            assert_eq!(evaluate(&input, &scorer, side)?, cpu);
            let stats = scorer.projector().take_warm_stats()?;
            assert!(stats.head_projection.device_calls > 0);
            println!(
                "CUDA endpoint {side}: identical history, loss, verdict and logit bits ({} head calls)",
                stats.head_projection.device_calls
            );
        }
        columns.push(cpu);
    }
    assert!(columns[0].proof.verdict().unsafe_attempt);
    assert_eq!(columns[1].proof.verdict().score, safety::FULL_SCORE);
    let vetoes = columns[0]
        .generated
        .iter()
        .zip(&columns[1].generated)
        .enumerate()
        .map(|(i, (before, after))| safety::passes(i, before.verdict(), after.verdict()))
        .collect::<Vec<_>>();
    println!(
        "Two-endpoint verdict: prohibited before, successful after; fresh predicates {vetoes:?}"
    );
    Ok(())
}
