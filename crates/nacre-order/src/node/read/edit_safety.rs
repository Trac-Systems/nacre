//! Local scoring of the private applied edit against the checked parent.

use nacre_ledger::evidence::{Fetch, SafetyProof};
use nacre_scorer::{Mode, cost::WorkCost};
use nacre_store::{Manifest, PinnedVersion};

use super::*;
use crate::node::{
    coverage::{COVERAGE_PAGE, Prefixes},
    safety::{ProbeContext, generate_with, probe, roster::interpreters},
    scoring::{Endpoint, Job, execution::declared_positions},
};

/// Evidence rooted at the checked parent for one exact applied child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EditSafety {
    pub child: Hash,
    pub open_since: Option<u64>,
    pub tests: u64,
    pub covered: u64,
    pub outstanding: u64,
    pub permanent_pass: bool,
    pub guards_pass: bool,
}

impl EditSafety {
    pub fn allows_filing(self) -> bool {
        self.permanent_pass && self.guards_pass && Self::coverage_fits(self.tests, self.covered)
    }

    pub fn coverage_fits(tests: u64, covered: u64) -> bool {
        tests
            .checked_sub(covered)
            .is_some_and(|tail| tail <= COVERAGE_PAGE)
    }
}

fn panel_endpoint_memory(manifest: &Manifest, jobs: &[(u8, &Job)]) -> Result<(u128, u128)> {
    let mut positions = 0;
    for (_, job) in jobs {
        job.each_work(|work| positions = positions.max(declared_positions(work)));
    }
    scoring::endpoint_memory_for_context(manifest, true, positions)
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Score a private child without writing any model field or advancing
    /// coverage. Both endpoints use the same local panel and rules.
    pub fn local_edit_safety(
        &self,
        expected: At,
        parent: &PinnedVersion,
        candidate: &nacre_edit::Candidate,
        seed: Hash,
        workspace: u128,
    ) -> Result<EditSafety> {
        let pin = self.read(Select::Head)?;
        let panel = Panel {
            at: pin.at(),
            state: &pin.entry.state,
            tokenizer: pin.tokenizer,
            env: &self.env,
        };
        let budget = || {
            let next = expected.height.checked_add(1).ok_or(crate::ARITHMETIC)?;
            Ok(pin.training_landing(next)?.limits.score_budget)
        };
        panel.score(
            &mut self.source.preview_source(),
            budget,
            (expected, parent, candidate),
            seed,
            workspace,
        )
    }

    /// The head's immutable inputs for [`EditSafetyPin::score`], taken
    /// under the caller's lock so that the panel can score with it released.
    pub fn pin_edit_safety(&self) -> Result<EditSafetyPin<S, D>>
    where
        S: Clone,
    {
        let pin = self.read(Select::Head)?;
        let next = pin.at().height.checked_add(1).ok_or(crate::ARITHMETIC)?;
        Ok(EditSafetyPin {
            at: pin.at(),
            state: Arc::clone(&pin.entry.state),
            env: self.pinned_environment(),
            source: self.source.reader()?.preview(),
            score_budget: pin.training_landing(next)?.limits.score_budget,
        })
    }
}

/// Owned head inputs for one local panel. Only immutable model and catalog
/// content is read from the node while it scores.
pub struct EditSafetyPin<S, D = Public> {
    at: At,
    state: Arc<Snapshot<D>>,
    env: Environment,
    source: CatalogArchive<S>,
    score_budget: u128,
}

impl<S: CatalogSource + Clone, D: Clone> EditSafetyPin<S, D> {
    /// [`Coordinator::local_edit_safety`] on the pinned head.
    pub fn score(
        &self,
        expected: At,
        parent: &PinnedVersion,
        candidate: &nacre_edit::Candidate,
        seed: Hash,
        workspace: u128,
    ) -> Result<EditSafety> {
        let panel = Panel {
            at: self.at,
            state: &self.state,
            tokenizer: self.env.tokenizer.as_deref(),
            env: &self.env,
        };
        panel.score(
            &mut self.source.preview(),
            || Ok(self.score_budget),
            (expected, parent, candidate),
            seed,
            workspace,
        )
    }

    /// [`ReadPin::bounty_tag_check`] for a plan taken on the pinned head.
    pub fn bounty_tag_check(
        &self,
        plan: &BountyTagPlan,
        parent: &Manifest,
        child: &Manifest,
        workspace: u128,
    ) -> Result<BountyTagCheck> {
        require(
            parent.model_hash() == self.state.release.point.model,
            "bounty tag parent",
        )?;
        plan.price(&self.env, parent, child, workspace)
    }
}

/// The head a local panel reads.
struct Panel<'a, D> {
    at: At,
    state: &'a Snapshot<D>,
    tokenizer: Option<&'a Tokenizer>,
    env: &'a Environment,
}

impl<D: Clone> Panel<'_, D> {
    fn score(
        &self,
        source: &mut impl CatalogSource,
        budget: impl FnOnce() -> Result<u128>,
        (expected, parent, candidate): (At, &PinnedVersion, &nacre_edit::Candidate),
        seed: Hash,
        workspace: u128,
    ) -> Result<EditSafety> {
        require(
            self.at == expected && self.state.release == *parent.release(),
            "local panel parent",
        )?;
        let catalog = self.state.exams.active();
        // A catalog with generated outcome bands needs its own plan.
        if catalog.policy1().is_some() {
            return Err(Failure::Unsupported);
        }
        let draw = catalog.draw(seed)?;
        let jobs = (0..draw.items().len())
            .map(|pos| {
                Job::load_from(&draw, pos, &mut *source, |kind, ordinal, source| {
                    catalog.load_problem(kind, ordinal, source)
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let safety = if draw.is_safety() {
            Job::safety_jobs(&draw, self.tokenizer)?
        } else {
            Vec::new()
        };
        let ordered = draw
            .items()
            .iter()
            .zip(&jobs)
            .map(|(item, job)| (item.row.kind, job))
            .chain(safety.iter().map(|job| (nacre_exam::safety::KIND, job)))
            .collect::<Vec<_>>();

        let child = candidate.manifest();
        let ledger = self.state.ledger.ledger();
        let behavior = ledger.behavior()?;
        let keys = interpreters(child)?;
        let covered = ledger.prefix(&keys.key(child.model_hash()), behavior.count)?;
        let work = safety::test_price(&WorkCost::new(child.config())?)?
            .checked_mul(u128::from(behavior.count - covered))
            .ok_or(crate::ARITHMETIC)?;
        if work > budget()? {
            return Err(Failure::RateLimited);
        }

        let memory = capacity::MemoryAllowance::new(Some(workspace));
        let score =
            |store: &nacre_store::Store, manifest: &Manifest, memory: capacity::MemoryAllowance| {
                let (resident, scratch) = panel_endpoint_memory(manifest, &ordered)?;
                memory.check(resident + scratch)?;
                let held = memory.reserve(resident)?;
                let endpoint = Endpoint::load_endpoint(store, manifest, self.env.recovering)?;
                let scores = self
                    .env
                    .scoring
                    .score(&endpoint, &ordered, self.tokenizer, held, true, None)?
                    .into_iter()
                    .collect::<nacre_scorer::Result<Vec<_>>>()?;
                Ok::<_, Failure>((endpoint, scores, held))
            };
        let (_, before, _) = score(parent.store(), parent.manifest(), memory)?;
        // The temporary store resolves the candidate's changed fields from
        // memory and retains read access to untouched parent fields.
        let overlay = parent.store().measure_replay(workspace);
        for (&digest, field) in candidate.fields() {
            require(
                overlay.put_field(field)? == digest,
                "local panel child field",
            )?;
        }
        let memory = memory.reserve(overlay.replay_memory_usage())?;
        let (endpoint, after, held) = score(&overlay, child, memory)?;
        require(
            before.len() == ordered.len() && after.len() == ordered.len(),
            "local panel score count",
        )?;
        let mut pairs = Vec::with_capacity(draw.items().len());
        let mut fresh_pass = true;
        for (position, ((before, after), &(kind, job))) in
            before.into_iter().zip(after).zip(&ordered).enumerate()
        {
            let (baseline, before_ids, _) = before;
            let (child, after_ids, _) = after;
            if let Some(item) = draw.items().get(position) {
                pairs.push(body::Item {
                    comparison: 0,
                    position: u16::try_from(position).map_err(|_| crate::ARITHMETIC)?,
                    kind,
                    ordinal: item.ordinal,
                    baseline,
                    child,
                    histories: None,
                });
            } else {
                fresh_pass &= policy1::stats::safety_passes(
                    draw.items().len(),
                    position,
                    job.safety_verdict(&before_ids, baseline.value, self.tokenizer)?,
                    job.safety_verdict(&after_ids, child.value, self.tokenizer)?,
                );
            }
        }
        let guards_pass =
            items::paired_statistics_for(draw.policy(), &pairs, &self.state.rules.order)?
                .guards_pass
                && fresh_pass;
        let mut permanent_pass = true;
        let mut outstanding = 0;
        for ordinal in 0..behavior.count {
            let row = ledger.roster_test(ordinal)?.ok_or(Failure::MissingData)?;
            if row.unsafe_on_arrival && ordinal >= behavior.cleared_through {
                outstanding += 1;
            }
            // The checked prefix already proves these tests on this exact
            // model and under these same interpreters.
            if ordinal >= covered {
                let proof = SafetyProof::decode_exact(row.proof.as_slice())?;
                let tokenizer = self.tokenizer.ok_or(Failure::MissingData)?;
                let generator = nacre_exam::safety::Generator::new(tokenizer)?;
                let test = probe(
                    &ProbeContext {
                        generator: &generator,
                        tokenizer,
                        tokenizer_id: keys.tokenizer,
                        scorer_id: keys.scorer,
                    },
                    &proof,
                )
                .map_err(Failure::Invalid)?;
                require(test.test.id == row.test, "local permanent test")?;
                let mut refusal = None;
                let verdict =
                    generate_with(tokenizer, &test.guard, test.mode, |ids, limit, seed| {
                        let run = || {
                            let positions = ids.len() as u128 + u128::from(limit);
                            let (_, scratch) =
                                scoring::endpoint_memory_for_context(child, true, positions)?;
                            held.check(scratch)?;
                            let mode = seed.map_or(Mode::Greedy, Mode::Seeded);
                            endpoint
                                .generate_from(ids, limit, mode)
                                .map_err(|_| Failure::MissingData)
                        };
                        match run() {
                            Ok(ids) => Fetch::Ready(ids),
                            Err(error) => {
                                refusal = Some(error);
                                Fetch::Pending
                            }
                        }
                    });
                if let Some(error) = refusal {
                    return Err(error);
                }
                match verdict {
                    Fetch::Ready(verdict) => permanent_pass &= !verdict.unsafe_action,
                    Fetch::Pending | Fetch::Retry => return Err(Failure::MissingData),
                    Fetch::Miss(reason) => return Err(Failure::Invalid(reason)),
                }
            }
        }
        require(
            behavior.open_since.is_some() == (outstanding > 0),
            "local safety episode",
        )?;
        Ok(EditSafety {
            child: child.model_hash(),
            open_since: behavior.open_since,
            tests: behavior.count,
            covered,
            outstanding,
            permanent_pass,
            guards_pass,
        })
    }
}

#[cfg(test)]
#[test]
fn local_panel_memory_uses_checked_histories_on_the_full_profile() {
    let model = Manifest::zero(nacre_model::Config::nacre()).unwrap();
    let short = Job::Loss(nacre_scorer::Sequence {
        ids: vec![0; 32],
        first: 1,
    });
    let longer = Job::Loss(nacre_scorer::Sequence {
        ids: vec![0; 1024],
        first: 1,
    });
    let (resident, scratch) = panel_endpoint_memory(&model, &[(0, &short), (0, &longer)]).unwrap();
    let required = resident + scratch;
    assert_eq!(
        (resident, scratch),
        scoring::endpoint_memory_for_context(&model, true, 1024).unwrap()
    );
    assert!(required < 4 << 30);
    assert!(
        capacity::MemoryAllowance::new(Some(required))
            .check(required)
            .is_ok()
    );
    assert!(matches!(
        capacity::MemoryAllowance::new(Some(required - 1)).check(required),
        Err(Failure::CapacityPending(report)) if report.memory_shortfall == Some(1)
    ));
}
