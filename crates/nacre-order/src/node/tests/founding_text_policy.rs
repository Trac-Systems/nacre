//! A disposable production-profile founding network on Pool policy 3: one
//! node registers a pledged edit and draws its trial's 1008 rows, the
//! node's scorer runs both endpoints on the production model and the
//! founding comparison accepts the edit; a second node replays every block
//! from genesis and draws the same rows.
//!
//! The catalog is the synthetic test-only policy 3 catalog. The puzzle is
//! the test work digest at the production founding difficulty. The draw
//! seed is fixed: the trial's delay proof (Segments × Steps sequential
//! steps) is timed on a sample of steps, not generated.

use super::founding_network::*;
use super::*;
use nacre_codec::Network;
use nacre_exam::Public;
use nacre_rules::{DEFINITION_PATHS, FoundingBundle, FoundingProfile, SafetyMoney};
use std::time::{Duration, Instant};

#[path = "../../../../nacre/tests/fixtures/text_catalog.rs"]
mod text_catalog;

fn hex(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

/// Stage one produced input on both nodes and require one head and state.
fn stage_both<D: Clone>(a: &mut FoundingNode<D>, b: &mut FoundingNode<D>, input: BlockInput) {
    let id = a.stage(input.clone()).unwrap();
    a.follow([]).unwrap();
    assert_eq!(b.stage(input).unwrap(), id);
    b.follow([]).unwrap();
    assert_eq!(a.tip().ledger.state(), b.tip().ledger.state());
}

/// The production founding of a private network on the policy 3 catalog.
pub(super) fn text_bundle(table: &ParameterTable) -> (FoundingBundle, FoundingSource) {
    let catalog = text_catalog::text_catalog();
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let document = std::fs::read(spec.join("16-safety.md")).unwrap();
    let definitions = DEFINITION_PATHS.map(|name| std::fs::read(spec.join(name)).unwrap());
    let bundle = nacre_rules::founding(
        &document,
        definitions.each_ref().map(Vec::as_slice),
        table,
        FoundingProfile {
            network: Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            time_ms: 1_800_000_000_000,
            model: nacre_model::Profile::Nacre,
            pool: &catalog.pool_wire,
            suites: &catalog.suites_wire,
        },
    )
    .unwrap();
    assert_eq!(bundle.genesis.pool, catalog.pool);
    let objects = catalog
        .objects
        .into_iter()
        .map(|object| (ObjectKey::new(object.kind, object.id), object.wire))
        .collect();
    let source = FoundingSource::held(bundle.genesis.pool, catalog.pool_wire, objects);
    (bundle, source)
}

/// Two production founding nodes on the policy 3 catalog: A registers a
/// pledged edit and both stage every block up to the parent of the trial's
/// landing. A produces; B checks every block in full.
struct TextTrial {
    a: FoundingNode<Public>,
    b: FoundingNode<Public>,
    source: FoundingSource,
    edit: PledgedEdit,
    trial: crate::Trial,
    mined: Duration,
    _dirs: [Temp; 2],
}

fn text_trial() -> TextTrial {
    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    assert_eq!(table.founding_policy(), Some(3));
    let (bundle, source) = text_bundle(&table);
    let genesis = nacre_rules::GenesisBundle {
        genesis: bundle.genesis.clone(),
        rules: bundle.rules.clone(),
        state: bundle.state.clone(),
        upgrade: bundle.upgrade.clone(),
        zero_model: bundle.zero_model.clone(),
        initial_target: bundle.initial_target,
    };
    let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap();
    let tokenizer = Arc::new(Tokenizer::load(tokenizer).unwrap());
    // The synthetic catalog stages under the public decoder with the
    // pinned tokenizer: fixture staging admits only the tiny zero model.
    let dirs = [Temp::new(), Temp::new()];
    let open = |dir: &Temp, check| -> FoundingNode<Public> {
        let mut node = Coordinator::open(
            &dir.0,
            &genesis,
            &table,
            tokenizer.clone(),
            source.clone(),
            vec![],
            check,
        )
        .unwrap();
        node.env.tokenizer = Some(tokenizer.clone());
        node
    };
    let (mut a, mut b) = (open(&dirs[0], Check::Sample), open(&dirs[1], Check::All));
    let zero = a.tip().release.point.model;
    assert_eq!(
        zero,
        nacre_store::Manifest::genesis(nacre_model::Profile::Nacre)
            .unwrap()
            .model_hash()
    );

    // The fixture funds the author after height 1; height 2 carries the
    // pledged registration for the next trial.
    let started = Instant::now();
    advance_both(&mut a, &mut b, &[]);
    // One cell of the embedding, final norm and head: the next-symbol
    // logit of the most common symbol after itself, positive on every
    // loss row of the synthetic catalog.
    let edit = PledgedEdit::with(&a, &[], 0.25, false);
    let (input, registered) = produce_registering(&a, &[&edit.signed], &[]);
    assert_eq!(registered, [edit.id]);
    stage_both(&mut a, &mut b, input);
    let tip = a.tip().release.block_id;
    let trial = a.cursors[&tip].trial_at(edit.start).unwrap();
    while a.tip().ledger.height() + 1 < trial.heights.b {
        advance_both(&mut a, &mut b, &[]);
    }
    TextTrial {
        a,
        b,
        source,
        edit,
        trial,
        mined: started.elapsed(),
        _dirs: dirs,
    }
}

impl TextTrial {
    /// The trial's draw on each node for one seed: 1000 stored rows and
    /// 1008 logical rows in kind order, the policy 3 Draw 3 bytes. Both
    /// nodes draw the same rows.
    fn jobs(&self, seed: [u8; 32]) -> scoring::DrawJobs<Public> {
        use nacre_codec::exam::{TEXT_DRAW_BYTES, TEXT_POLICY};

        let trial = self.trial;
        let draw = |node: &FoundingNode<Public>| {
            let head = node.read(Select::Head).unwrap();
            let state = &head.entry.state;
            let view = state.trial_exams[&trial.heights.a]
                .view(exam_trial(trial))
                .unwrap();
            state.windows[&trial.heights.a].draw(view, seed).unwrap()
        };
        let draw_b = draw(&self.b).hash();
        let draw = draw(&self.a);
        let head = self.a.read(Select::Head).unwrap();
        assert_eq!(draw.hash(), draw_b);
        assert_eq!(draw.policy(), TEXT_POLICY);
        assert_eq!((draw.items().len(), draw.rows()), (1000, 1008));
        let quotas = nacre_codec::exam::quotas(TEXT_POLICY);
        for kind in 0u8..25 {
            let count = draw
                .items()
                .iter()
                .filter(|item| item.row.kind == kind)
                .count();
            assert_eq!(count, quotas[usize::from(kind)] as usize, "kind {kind}");
        }
        assert_eq!(draw.encode_to_vec().len(), TEXT_DRAW_BYTES);
        let view = head.entry.state.trial_exams[&trial.heights.a]
            .view(exam_trial(trial))
            .unwrap();
        scoring::DrawJobs::load(view, draw, &mut self.source.clone()).unwrap()
    }
}

#[test]
#[ignore = "scores the production model: run with --ignored --exact and NACRE_TEXT_TOKENIZER_DIR"]
fn production_founding_accepts_an_edit_on_the_policy_3_draw() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let text = text_trial();
    let (a, edit, trial, mined) = (&text.a, &text.edit, text.trial, text.mined);
    let zero = a.tip().release.point.model;
    let seed = [0x5e; 32];
    let jobs = text.jobs(seed);
    let draw_id = jobs.draw().hash();
    let head = a.read(Select::Head).unwrap();

    // The node's scorer on both endpoints: the production zero model and
    // the edit applied to it.
    let parent = a.env.store.pin(&a.tip().release, |_| Ok(())).unwrap();
    let child = super::founding_pair::apply_local(&parent, &edit.raw);
    assert_ne!(child.manifest().model_hash(), zero);
    let scoring = Instant::now();
    let columns = jobs
        .score_pair_observed([&parent, &child], &a.env, None)
        .unwrap();
    let scored = scoring.elapsed();

    // The founding comparison the landing body carries: 1008 rows, guards
    // pass and the edit is accepted with a positive gain.
    let models = [parent.manifest().clone(), child.manifest().clone()];
    let comparison = crate::node::items::pair::compare(
        &jobs,
        &models,
        &columns,
        &head.entry.state,
        head.order,
        a.env.tokenizer.as_deref(),
    )
    .unwrap();
    assert_eq!(comparison.draw, draw_id);
    let decision = &comparison.decisions[0];
    assert!(decision.guards_pass, "{decision:?}");
    let accepted = comparison.accepted.as_ref().expect("accepted comparison");
    assert_eq!(accepted.rows.len(), 1008);
    assert!(accepted.gain > 0);

    // The draw's delay proof on the production table: time 2^20 steps.
    let (segments, steps) = crate::DelayProof::dimensions(&head.order.active().parameters);
    let sample = 1u32 << 20;
    let mut wire = [0u8; 34];
    wire[..2].copy_from_slice(&1u16.to_le_bytes());
    let delay = Instant::now();
    for _ in 0..sample {
        let x = h(HashContext::DrawStep, &wire);
        wire[2..].copy_from_slice(&x);
    }
    let per_step = delay.elapsed().as_secs_f64() / f64::from(sample);

    println!(
        "policy 3 draw {} of the trial from {}: {} stored rows, {} logical rows; gain {}, \
         decision {decision:?}",
        hex(draw_id),
        trial.heights.a,
        jobs.jobs().len(),
        accepted.rows.len(),
        accepted.gain
    );
    println!(
        "seconds: {} blocks on both nodes {:.1}, score both endpoints {:.1}; delay proof \
         {segments} x {steps} steps at {:.0} ns per step = {:.0} s",
        a.tip().ledger.height(),
        mined.as_secs_f64(),
        scored.as_secs_f64(),
        per_step * 1e9,
        per_step * segments as f64 * steps as f64
    );
}

/// Wall time of the node's scorer on one endpoint: the production zero
/// model over the trial's 1008-row policy 3 draw. Run in the release
/// profile for a time comparable with the scoring budget.
#[test]
#[ignore = "scores the production model: run with --ignored --exact and NACRE_TEXT_TOKENIZER_DIR"]
fn production_zero_model_scores_the_policy_3_draw() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let text = text_trial();
    let jobs = text.jobs([0x5e; 32]);
    let a = &text.a;
    let parent = a.env.store.pin(&a.tip().release, |_| Ok(())).unwrap();
    let scoring = Instant::now();
    let column = jobs.score_node(&parent, &a.env).unwrap();
    let scored = scoring.elapsed();
    // A digest of every score, check and history for comparing runs.
    let mut digest = blake3::Hasher::new();
    for row in column.rows() {
        digest.update(&row.value.to_le_bytes());
        row.checks.iter().for_each(|check| {
            digest.update(&check.to_le_bytes());
        });
        row.history.iter().for_each(|id| {
            digest.update(&id.to_le_bytes());
        });
    }
    println!(
        "seconds: {} blocks on both nodes {:.1}, score the zero model {:.1}; {} rows, \
         digest {}",
        a.tip().ledger.height(),
        text.mined.as_secs_f64(),
        scored.as_secs_f64(),
        column.rows().len(),
        digest.finalize().to_hex()
    );
}
