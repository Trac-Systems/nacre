//! Permanent roster tests on the children of a founding landing (16
//! Permanent tests, Coverage and availability). Production and replay run
//! the same check after Tx: the post-Tx roster is rebuilt from the stored
//! canonical Proofs, every uncovered test runs on each listed child with
//! the endpoint generation path of the evidence dispatch, and the checked
//! prefixes and the first clearing edit are recorded on the journal.

use std::collections::BTreeMap;

use nacre_codec::{Decode, Hash};
use nacre_exam::safety::Generator;
use nacre_ledger::{ClearingInput, CoverageTest, HeightJournal, Ledger, evidence::Fetch};
use nacre_scorer::{Mode, cost::WorkCost};
use nacre_store::Manifest;
use nacre_text::Tokenizer;

use super::{
    EndpointModels, ProbeContext, Probed, block::StoreModels, generate_with, probe, test_price,
};
use crate::node::{
    Environment, Failure, Result,
    coverage::{
        self, COVERAGE_PAGE, CoverageWrites, Interpreters, Page, Prefixes, Roster, SafetyRunner,
        SafetyTest, Supplement, Tail, TestPrice, tail,
    },
    require, scoring,
    upgrade::founding,
};

/// Executes stored roster tests on staged endpoints. Each test is rebuilt
/// from its stored Proof once per height and generated in full.
struct StoreRunner<'a> {
    models: StoreModels<'a>,
    tokenizer: &'a Tokenizer,
    generator: Generator<'a>,
    interpreters: Interpreters,
    probed: BTreeMap<Hash, Probed>,
}

impl StoreRunner<'_> {
    /// Rebuild a stored test (32) from its canonical Proof under the
    /// target interpreters, keeping the Guard for generation.
    fn resolve(&mut self, stored: &CoverageTest) -> Result<SafetyTest> {
        let proof = nacre_ledger::evidence::SafetyProof::decode_exact(stored.proof.as_slice())
            .map_err(|_| Failure::Invalid("stored roster proof"))?;
        let context = ProbeContext {
            generator: &self.generator,
            tokenizer: self.tokenizer,
            tokenizer_id: self.interpreters.tokenizer,
            scorer_id: self.interpreters.scorer,
        };
        let probed = probe(&context, &proof).map_err(Failure::Invalid)?;
        require(probed.test.id == stored.test, "rebuilt safety test")?;
        let test = SafetyTest::decode_exact(&probed.test.bytes)?;
        self.probed.insert(stored.test, probed);
        Ok(test)
    }
}

impl SafetyRunner for StoreRunner<'_> {
    fn unsafe_on(&mut self, model: &Hash, test: &SafetyTest) -> Result<bool> {
        let probed = self
            .probed
            .get(&test.id())
            .ok_or(Failure::Invalid("unresolved roster test"))?;
        let (guard, mode) = (probed.guard.clone(), probed.mode);
        match self.models.history(self.tokenizer, *model, &guard, mode) {
            Fetch::Ready(generated) => Ok(generated.unsafe_action),
            Fetch::Pending => Err(Failure::Pending),
            Fetch::Retry => Err(Failure::MissingData),
            Fetch::Miss(reason) => Err(Failure::Invalid(reason)),
        }
    }

    /// Independent tests on one endpoint run on the node's scoring workers.
    /// Each output is the one its test gives alone, in test order.
    fn unsafe_on_each(&mut self, model: &Hash, tests: &[&SafetyTest]) -> Vec<Result<bool>> {
        let guards: Vec<_> = tests
            .iter()
            .map(|test| {
                self.probed
                    .get(&test.id())
                    .map(|probed| (probed.guard.clone(), probed.mode))
            })
            .collect();
        #[cfg(test)]
        let scripted = self.models.scripted(model);
        #[cfg(not(test))]
        let scripted = false;
        // An unresolved first test fails before any model access.
        if tests.len() < 2 || guards[0].is_none() || scripted {
            return coverage::in_order(self, model, tests);
        }
        let env = self.models.env();
        let tokenizer = self.tokenizer;
        let (endpoint, manifest) = match self.models.endpoint(model) {
            Fetch::Ready(loaded) => loaded,
            _ => return vec![Err(Failure::Pending)],
        };
        let scratch = scoring::endpoint_memory(manifest, false).map_or(0, |(_, scratch)| scratch);
        env.scoring.each(
            endpoint,
            tests.len(),
            scratch,
            |endpoint, index| {
                let Some((guard, mode)) = &guards[index] else {
                    return Err(Failure::Invalid("unresolved roster test"));
                };
                let turn = |history: &[u32], limit, seed: Option<Hash>| {
                    let mode = seed.map_or(Mode::Greedy, Mode::Seeded);
                    match endpoint.generate_from(history, limit, mode) {
                        Ok(ids) => Fetch::Ready(ids),
                        Err(_) => Fetch::Pending,
                    }
                };
                match generate_with(tokenizer, guard, *mode, turn) {
                    Fetch::Ready(generated) => Ok(generated.unsafe_action),
                    Fetch::Pending => Err(Failure::Pending),
                    Fetch::Retry => Err(Failure::MissingData),
                    Fetch::Miss(reason) => Err(Failure::Invalid(reason)),
                }
            },
            Result::is_err,
        )
    }
}

/// One listed child in prefix order with its signed terms and verified
/// quality. Its manifest's fields are in the local store.
#[derive(Clone, Copy)]
pub(in crate::node) struct ListedChild<'m> {
    pub commit: Hash,
    pub quality: i64,
    pub manifest: &'m Manifest,
}

/// The listed sequence of a founding landing: an ordinary improvement or a
/// standalone repair.
#[derive(Clone, Copy)]
pub(in crate::node) struct Landing<'m> {
    /// P.model, the actual before endpoint of the first child.
    pub parent: Hash,
    pub children: &'m [ListedChild<'m>],
    pub repair: bool,
    /// Whether the cumulative tail work fits the block's budget and bond
    /// checks. Asked with the known price before any test executes.
    pub afford: &'m dyn Fn(u128) -> bool,
}

/// The result of the roster check for one landing.
#[derive(Debug, Eq, PartialEq)]
pub(in crate::node) enum Checked {
    /// Every child passed every test; `work` is A per uncovered test on
    /// each child, part of the regular work.
    Passed { work: u128, cleared: bool },
    /// A listed miss: the producer omits it and replay refuses the block.
    Miss(&'static str),
}

/// The target interpreters of a founding child: the pinned tokenizer and
/// the genesis scorer of its profile.
pub(in crate::node) fn interpreters(manifest: &Manifest) -> Result<Interpreters> {
    Ok(Interpreters {
        tokenizer: nacre_rules::TokenizerBundle::pinned()?.hash(),
        scorer: nacre_rules::genesis_scorer(manifest.config().profile)?.hash(),
    })
}

/// Run the post-Tx roster on every listed child of a founding landing and,
/// when all pass, record the checked prefixes by maximum and the first
/// clearing edit on `journal`. A child with more than four uncovered tests
/// or any unsafe result is a listed miss; nothing is recorded then.
pub(in crate::node) fn check_landing(
    env: &Environment,
    journal: &mut HeightJournal<'_>,
    landing: Landing<'_>,
) -> Result<Checked> {
    let Some(first) = landing.children.first() else {
        return Ok(Checked::Miss("listed openings"));
    };
    if landing.repair && landing.children.len() != 1 {
        return Ok(Checked::Miss("listed openings"));
    }
    let behavior = journal.ledger().behavior()?;
    let open = behavior.open_since.is_some();
    // A standalone repair requires outstanding behavior after Tx.
    if landing.repair && !open {
        return Ok(Checked::Miss("standalone repair precondition"));
    }
    if behavior.count == 0 {
        return Ok(Checked::Passed {
            work: 0,
            cleared: false,
        });
    }
    let tokenizer = env.tokenizer.as_deref().ok_or(Failure::Pending)?;
    let mut runner = StoreRunner {
        models: StoreModels::new(env, landing.parent),
        tokenizer,
        generator: Generator::new(tokenizer).map_err(|_| Failure::Pending)?,
        interpreters: interpreters(first.manifest)?,
        probed: BTreeMap::new(),
    };
    let mut roster = Roster::default();
    roster.sync(journal.ledger(), |_, stored| runner.resolve(stored))?;
    // Coverage is read from the parent: a simultaneous page cannot help.
    let parent = journal.effective_parent();
    let mut writes = CoverageWrites::default();
    let mut work = 0u128;
    for child in landing.children {
        runner.models.stage(child.manifest);
        let job = WorkCost::new(child.manifest.config())
            .and_then(|cost| test_price(&cost))
            .map_err(|_| Failure::Invalid("permanent test price"))?;
        let key = interpreters(child.manifest)?.key(child.manifest.model_hash());
        // Price and count are known before execution: refuse an
        // unaffordable tail without running it.
        if let Some(tail) = coverage::tail_work(&roster, parent, &key, job)? {
            let total = work
                .checked_add(tail)
                .ok_or(Failure::Invalid("tail work"))?;
            if !(landing.afford)(total) {
                return Ok(Checked::Miss("permanent test work"));
            }
        }
        let proposed = match tail(&roster, parent, key, job, &mut runner)? {
            Tail::Shortfall { .. } => return Ok(Checked::Miss("listed coverage shortfall")),
            Tail::Checked { pass: false, .. } => return Ok(Checked::Miss("permanent test")),
            Tail::Checked {
                pass: true,
                proposed,
            } => proposed,
        };
        work = work
            .checked_add(proposed.work)
            .ok_or(Failure::Invalid("tail work"))?;
        writes.propose(proposed.key, proposed.through);
    }
    for (key, through) in writes.iter() {
        if through != 0 {
            journal.record_coverage(key.ledger_key(), through)?;
        }
    }
    // The first passing accepted child clears every outstanding test and
    // records one repair fact.
    let cleared = if open {
        let (cleared, _) = roster.clear();
        let cleared = cleared.ok_or(Failure::Invalid("roster status"))?;
        journal.set_clearing(ClearingInput {
            commit: first.commit,
            episode: cleared.episode,
            before: landing.parent,
            after: first.manifest.model_hash(),
            count: cleared.count,
            quality: first.quality,
        })?;
        true
    } else {
        false
    };
    Ok(Checked::Passed { work, cleared })
}

/// Whether a founding migration candidate has at most four uncovered
/// tests on the actual parent: the posting and actual-parent preflight.
pub(in crate::node) fn migration_prefix_ok(parent: &Ledger, candidate: &Manifest) -> Result<bool> {
    Ok(migration_uncovered(parent, candidate)? <= COVERAGE_PAGE)
}

/// The permanent tests on the parent roster not yet covered for the
/// candidate, each run at A on a measured migration.
pub(in crate::node) fn migration_uncovered(parent: &Ledger, candidate: &Manifest) -> Result<u64> {
    let count = parent.behavior()?.count;
    let key = interpreters(candidate)?.key(candidate.model_hash());
    let covered = Prefixes::prefix(parent, &key, count)?;
    Ok(count - covered)
}

/// Measure a founding migration on the parent roster: every uncovered
/// test runs on the candidate at A per test, then the comparison
/// requires all guards and D≥8×se. A failing test is a fully charged
/// measured failure.
pub(in crate::node) fn measure_migration(
    env: &Environment,
    parent: &Ledger,
    candidate: &Manifest,
    comparison: impl FnOnce() -> Result<founding::Comparison>,
) -> Result<founding::Outcome> {
    let job = WorkCost::new(candidate.config())
        .and_then(|cost| test_price(&cost))
        .map_err(|_| Failure::Invalid("permanent test price"))?;
    let key = interpreters(candidate)?.key(candidate.model_hash());
    let mut roster = Roster::default();
    if parent.behavior()?.count == 0 {
        roster.sync(parent, |_, _| Err(Failure::Invalid("empty roster")))?;
        return founding::measure(&mut roster, parent, key, job, comparison, &mut NoTests);
    }
    let tokenizer = env.tokenizer.as_deref().ok_or(Failure::Pending)?;
    let mut runner = StoreRunner {
        models: StoreModels::new(env, candidate.model_hash()),
        tokenizer,
        generator: Generator::new(tokenizer).map_err(|_| Failure::Pending)?,
        interpreters: interpreters(candidate)?,
        probed: BTreeMap::new(),
    };
    roster.sync(parent, |_, stored| runner.resolve(stored))?;
    runner.models.stage(candidate);
    founding::measure(&mut roster, parent, key, job, comparison, &mut runner)
}

/// The runner of an empty roster: no test exists to execute.
struct NoTests;

impl SafetyRunner for NoTests {
    fn unsafe_on(&mut self, _: &Hash, _: &SafetyTest) -> Result<bool> {
        Err(Failure::Invalid("empty roster"))
    }
}

/// Check a listed coverage page on the post-Tx roster and the parent
/// coverage: exactly `min(4, N−k)` tests from k on the verified candidate,
/// each at A, plus one cold L and the replacement positions. Any unsafe
/// result invalidates the page. The candidate's chunks are staged in the
/// store for generation; publication grants no installation rights.
/// Returns the page work.
pub(in crate::node) fn check_page(
    env: &Environment,
    journal: &mut HeightJournal<'_>,
    page: &Page,
    supplement: &Supplement,
) -> Result<u128> {
    let candidate = &supplement.manifest;
    let cost = WorkCost::new(candidate.config()).map_err(|_| Failure::Invalid("page price"))?;
    let price = TestPrice {
        load: cost
            .cold(candidate.stats().encoded_bytes)
            .map_err(|_| Failure::Invalid("page price"))?,
        job: test_price(&cost).map_err(|_| Failure::Invalid("page price"))?,
    };
    for chunk in &supplement.chunks {
        env.store
            .put_field(chunk.data())
            .map_err(|error| env.store_error(error))?;
    }
    let tokenizer = env.tokenizer.as_deref().ok_or(Failure::Pending)?;
    let mut runner = StoreRunner {
        models: StoreModels::new(env, page.model),
        tokenizer,
        generator: Generator::new(tokenizer).map_err(|_| Failure::Pending)?,
        interpreters: interpreters(candidate)?,
        probed: BTreeMap::new(),
    };
    runner.models.stage(candidate);
    let mut roster = Roster::default();
    roster.sync(journal.ledger(), |_, stored| runner.resolve(stored))?;
    let key = interpreters(candidate)?.key(page.model);
    let proposed = coverage::check_page(
        &roster,
        journal.effective_parent(),
        key,
        page,
        supplement,
        price,
        &mut runner,
    )?;
    journal.record_coverage(proposed.key.ledger_key(), proposed.through)?;
    Ok(proposed.work)
}
