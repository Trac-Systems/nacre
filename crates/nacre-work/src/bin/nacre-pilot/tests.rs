use super::*;
use nacre_edit::{Op, Origin};
use nacre_scorer::Scorer;
use nacre_work::ReplayMetadata;

const TARGETS: usize = 16_384;

fn tiny() -> Result<(Build, Gate)> {
    let (ids, panel) = fixture::generate(7, 262_144, TARGETS)?;
    Ok((Build::new(&ids)?, Gate::new(panel)?.0))
}

fn stack() -> Result<Vec<Round>> {
    let (build, mut gate) = tiny()?;
    let (unigram, rate) = fixture::entropies();
    assert_eq!(gate.sum(), 51_326_602_525 * TARGETS as u64);
    assert!((nats(gate.sum(), TARGETS) - (nacre_scorer::V as f64).ln()).abs() < 1e-10);
    let mut rounds = Vec::new();
    let mut expected = gate.parent().manifest().model_hash();
    for builder in [
        Builder::Unigram,
        Builder::Bigram,
        Builder::Optimizer,
        Builder::Optimizer,
        Builder::Optimizer,
    ] {
        let (round, _) = Round::run(&build, &mut gate, builder)?;
        let result = round.comparison.as_ref().unwrap();
        assert_eq!(round.parent, expected);
        assert!(result.accepted);
        assert!(result.paired.gain as i128 >= 4295 + 8 * result.paired.se as i128);
        assert_eq!(round.model, result.candidate);
        assert_ne!(round.model, round.parent);
        assert_eq!(round.sum, result.candidate_sum);
        assert!(round.sum < round.parent_sum);
        let loss = nats(round.sum, TARGETS);
        assert!((loss - rate).abs() < (nats(round.parent_sum, TARGETS) - rate).abs());
        match builder {
            Builder::Unigram => assert!((loss - unigram).abs() < 0.02),
            Builder::Bigram => assert!(loss < unigram - 0.4),
            Builder::Optimizer => assert!(loss < rate + 0.08),
        }
        expected = result.candidate;
        rounds.push(round);
    }
    assert!((nats(gate.sum(), TARGETS) - rate).abs() < 0.02);
    Ok(rounds)
}

#[test]
fn from_zero_edits_stack_and_replay_bit_for_bit() -> Result<()> {
    // Includes payload IDs (operations + recipe), manifest IDs, raw
    // endpoints, gain, SE, edit sizes and decisions. No clock readings.
    assert_eq!(stack()?, stack()?);
    Ok(())
}

#[test]
fn invalid_and_harmful_edits_leave_the_last_accepted_parent_intact() -> Result<()> {
    let (build, mut gate) = tiny()?;
    let (first, _) = Round::run(&build, &mut gate, Builder::Unigram)?;
    let (second, _) = Round::run(&build, &mut gate, Builder::Bigram)?;
    let before = *gate.parent().release();
    let limits = Limits::default();
    let mut invalid = build.edit(Builder::Unigram, gate.parent())?;
    let Op::Replace { dst, .. } = &mut invalid.operations[0] else {
        panic!("expected embedding")
    };
    dst.tensor_id = u64::MAX;
    let bytes = invalid.encode(&limits)?;
    assert!(gate.consider(&bytes)?.0.is_none());
    assert!(gate.consider(&bytes[..bytes.len() - 1])?.0.is_none());
    assert_eq!(*gate.parent().release(), before);
    assert_eq!(gate.sum(), second.sum);

    // Replacing a learned conditional model by its old unigram estimate
    // is a valid correction, harmful on this panel even though it beats zero.
    let (harmful, _) = Round::run(&build, &mut gate, Builder::Unigram)?;
    let rejected = harmful.comparison.unwrap();
    assert_eq!(rejected.candidate, first.model);
    assert_eq!(rejected.candidate_sum, first.sum);
    assert!(!rejected.accepted && rejected.paired.gain < 0);
    assert_eq!(harmful.model, second.model);
    assert_eq!(harmful.sum, second.sum);
    assert_eq!(*gate.parent().release(), before);

    let step = build.edit(Builder::Optimizer, gate.parent())?;
    let recipe = &step.recipe;
    assert!(matches!(recipe.contributor, Origin::Script { .. }));
    assert_eq!(recipe.data.len(), 1);
    assert_eq!(recipe.probes.len(), 1);
    assert_eq!(recipe.optimizer, nacre_work::APPROXIMATE_OPTIMIZER);
    let replay = ReplayMetadata::decode_settings(&recipe.settings)?;
    assert_eq!(replay.seed, recipe.seed);
    assert_eq!(replay.objective_settings, second.model);
    assert_eq!(replay.steps, 1);
    assert_eq!(replay.region.cells()?, 512);
    assert_eq!(step.operations.len(), 1);
    assert_eq!(step.operations[0].destination(), Some(&replay.region));
    assert!(gate.consider(&step.encode(&limits)?)?.0.unwrap().accepted);
    assert!(gate.sum() < second.sum);

    // Fresh quantization and ordinary autoregressive sequence scoring.
    // In debug, limit the number of expensive full vocabulary projections
    // while still traversing all 128 context positions.
    let (_, mut panel) = fixture::generate(7, 1, TARGETS)?;
    let item = &mut panel[..1];
    if cfg!(debug_assertions) {
        item[0].first = 121;
    }
    let fresh = Scorer::from_pinned(gate.parent())?;
    assert_eq!(
        score::Scores::sequence_losses(&fresh, item)?,
        fresh.score(item)?
    );
    Ok(())
}

#[test]
fn only_disposable_profile_and_positive_rounds() {
    for pair in [
        ["--profile", "unknown"],
        ["--rounds", "0"],
        ["--data", "file"],
    ] {
        assert!(Options::parse(pair.into_iter().map(String::from)).is_err());
    }
}
