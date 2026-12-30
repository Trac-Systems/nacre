//! Build one untagged, keyless comparison from a checked parent.

use super::super::policy1::{produce, templates::produce_active};
use super::*;
use crate::work::{
    BackedCommitments, BackedExport, BackedScoredTemplate, BackedWork, BackedWorkTemplate,
    CheckedWorkTemplate, Scored, WorkDatasetKey,
};
use crate::{BlockVersion, TrialProof};
use decision::LandingDecision;
use items::pair;
use nacre_codec::VarU64;
use nacre_ledger::{AcceptedAward, AuthorityContent};
use nacre_rules::{
    admission::registration_root,
    capacity::ScoreEnvelope,
    grants::ScoreRows,
    trials::{RevealCore, registration_order_for},
};
use nacre_scorer::{
    Projector,
    allowance::{Phase, Placement},
};
use nacre_store::PinnedVersion;
use scoring::{DrawJobs, RowProgress, ScoredColumn, execution::check_pins};
use std::{io, path::PathBuf, time::Instant};
use transactions::{Room, TransactionBudget, TransactionOutcome, TransactionQueue};

type Template = (BlockInput, BranchSnapshot, Hash);
/// The template, its transactions, the backed export, and whether the
/// landing is a founding standalone repair.
type Prepared = (Template, TransactionOutcome, Option<BackedExport>, bool);
type ReleasedOpeningInputs<'a> = (&'a TrialProof, &'a [&'a [u8]], &'a BTreeMap<Hash, Vec<u8>>);
/// Trial proof, signed reveals, detached payloads and signed transactions.
type ScoredInputs<'a> = (
    &'a TrialProof,
    &'a [&'a [u8]],
    &'a BTreeMap<Hash, Vec<u8>>,
    &'a [&'a [u8]],
);

#[cfg(test)]
thread_local! {
    /// Narrow the landing score budget this builder applies, for boundary
    /// tests. The template replay still derives the consensus envelope from
    /// the parent.
    pub(in crate::node) static TEST_LANDING_SCORE: std::cell::Cell<Option<u128>> =
        const { std::cell::Cell::new(None) };
}

/// One keyless single-improvement child carrying supplied signed
/// transactions after its landing. The header has a zero nonce.
pub struct ScoredTransactionTemplate {
    pub input: BlockInput,
    pub parent: BranchSnapshot,
    pub work_key: Hash,
    pub transactions: TransactionOutcome,
    /// The landing is a founding standalone repair with zero gain, not an
    /// improvement (16 Edit and repair acceptance).
    pub repair: bool,
}

/// A local dry run of one signed opening against its trial's draw (13 §2).
#[derive(Clone, Debug)]
pub struct TrialCheck {
    pub decision: LandingDecision,
    /// The trial's landing height.
    pub landing: u64,
    /// The checked head the check was pinned on.
    pub parent: BranchSnapshot,
    /// The check ran on the landing parent through the producer's own
    /// preview. An earlier check predicts that decision for the case that
    /// no other edit lands first.
    pub exact: bool,
}

impl TrialCheck {
    /// The check as reported on the node's current head: it stays exact
    /// only while the parent it was pinned on is still that head.
    pub fn against(mut self, head: BranchSnapshot) -> Self {
        self.exact &= self.parent == head;
        self
    }
}

/// Owned branch and catalog inputs for a keyless landing preview without
/// carried transactions. Only immutable model content is read from the node.
pub struct LandingPin<S, D = Public> {
    binding: (BranchSnapshot, WorkDatasetKey),
    order: BlockHistory,
    parent: Arc<Snapshot<D>>,
    env: Environment,
    source: CatalogArchive<S>,
    /// A check named a device backend for this pin (13 §2).
    device_named: bool,
}

impl<S: CatalogSource, D: Clone> LandingPin<S, D> {
    /// Score and replay a released opening on the pinned parent.
    pub fn prepare(
        &mut self,
        producer: Hash,
        time_ms: u64,
        trial: &TrialProof,
        signed: &[&[u8]],
        payloads: &BTreeMap<Hash, Vec<u8>>,
    ) -> Result<Option<CheckedWorkTemplate>> {
        self.prepare_explained(producer, time_ms, trial, signed, payloads, &mut |_| {})
    }

    /// [`Self::prepare`], handing each candidate's landing decision to
    /// `decided` as soon as its comparison is decided, whether or not it
    /// lands.
    pub fn prepare_explained(
        &mut self,
        producer: Hash,
        time_ms: u64,
        trial: &TrialProof,
        signed: &[&[u8]],
        payloads: &BTreeMap<Hash, Vec<u8>>,
        decided: &mut dyn FnMut(LandingDecision),
    ) -> Result<Option<CheckedWorkTemplate>> {
        self.prepare_pinned(producer, time_ms, (trial, signed, payloads), None, decided)
            .and_then(|template| {
                template
                    .map(|((input, parent, key), outcome, _, repair)| {
                        CheckedWorkTemplate::from_preview(
                            self.binding,
                            producer,
                            time_ms,
                            (input, parent, key, outcome),
                            Scored::from_repair(repair),
                            |scored, tips| {
                                let subsidy = self.parent.ledger.next_improvement_subsidy()?;
                                self.parent
                                    .rules
                                    .terms
                                    .mining
                                    .required(scored.reward(subsidy), tips)
                                    .map_err(|_| Failure::Invalid("score mode or liability"))
                            },
                        )
                    })
                    .transpose()
            })
    }

    /// Replay one scored candidate off the host lock and export its backed
    /// variant for the explicitly configured grant.
    pub fn prepare_backed_explained(
        &mut self,
        producer: Hash,
        time_ms: u64,
        grant: Hash,
        inputs: ReleasedOpeningInputs<'_>,
        decided: &mut dyn FnMut(LandingDecision),
    ) -> Result<Option<BackedWork>> {
        let Some(((input, parent, work_key), transactions, backed, repair)) =
            self.prepare_pinned(producer, time_ms, inputs, Some(grant), decided)?
        else {
            return Ok(None);
        };
        BackedWorkTemplate::from_export(
            self.binding,
            producer,
            time_ms,
            BackedScoredTemplate {
                keyless: ScoredTransactionTemplate {
                    input,
                    parent,
                    work_key,
                    transactions,
                    repair,
                },
                backed: backed.ok_or(Failure::Invalid("missing backed export"))?,
            },
            self.parent.rules.terms.mining,
            self.parent.ledger.next_improvement_subsidy()?,
        )
        .map(Some)
    }

    /// The pinned parent.
    pub fn parent(&self) -> BranchSnapshot {
        self.binding.0
    }

    /// [`Self::prepare_explained`] for a host that stages the keyless
    /// template itself, the training host's foreground producer (12 §2). It
    /// returns what [`Coordinator::prepare_scored_block_explained`] returns
    /// for the same parent: the block input with a zero nonce, the parent and
    /// the work key.
    pub fn prepare_block_explained(
        &mut self,
        producer: Hash,
        time_ms: u64,
        trial: &TrialProof,
        signed: &[&[u8]],
        payloads: &BTreeMap<Hash, Vec<u8>>,
        decided: &mut dyn FnMut(LandingDecision),
    ) -> Result<Option<Template>> {
        self.prepare_pinned(producer, time_ms, (trial, signed, payloads), None, decided)
            .map(|template| template.map(|(template, ..)| template))
    }

    fn prepare_pinned(
        &mut self,
        producer: Hash,
        time_ms: u64,
        (trial, signed, payloads): ReleasedOpeningInputs<'_>,
        backing: Option<Hash>,
        decided: &mut dyn FnMut(LandingDecision),
    ) -> Result<Option<Prepared>> {
        let head = self.binding.0.head;
        // A landing without transactions never resolves service evidence or
        // filings, so replay only needs the order history and parent state.
        let history = ServiceBranch {
            order: &self.order,
            nodes: &BTreeMap::new(),
            lookback: None,
            provisional: None,
        };
        let mut source = |key, max_bytes| self.source.fetch(key, max_bytes);
        ScoredParent {
            history,
            parent: &self.parent,
            env: &self.env,
            active: ActiveCheck::default(),
        }
        .prepare(
            &mut source,
            ScoredRequest {
                parent: self.binding.0,
                producer,
                time_ms,
                trial,
                signed,
                payloads,
                transactions: &[],
            },
            None,
            None,
            backing,
            |comparison| decided(comparison.decision(head)),
            node_columns,
            || Ok(()),
            None,
            false,
        )
    }

    /// `work/check-trial` (13 §2): the producer's paired test with guards for
    /// one signed opening of a live registration on the pinned parent, with
    /// no block built and nothing published. Only the pin is read, so the
    /// node is free while it scores. On the landing parent this is the
    /// producer's own preview, stopped once its comparison is decided. From
    /// the trial's draw block on, before the landing parent, the edit is
    /// applied as a disposable prefix at the next height of the pinned
    /// parent and the same comparison runs on the same draw, against the
    /// demand of the landing parent.
    pub fn check_trial(
        &mut self,
        trial: &TrialProof,
        signed: &[u8],
        payloads: &BTreeMap<Hash, Vec<u8>>,
    ) -> Result<TrialCheck> {
        self.check_trial_observed(trial, signed, payloads, None)
    }

    /// Score this pin's checks on the named backend (`auto`, `cpu`, `metal`
    /// or `cuda`) instead of the node's, with the node's worker limit and
    /// process budget (13 §2). Every backend returns the CPU
    /// reference, so only the time changes.
    pub fn use_scoring_backend(&mut self, backend: &str) {
        self.env.scoring = Arc::new(self.env.scoring.with_backend(backend));
        self.device_named = self.env.scoring.requests_device();
    }

    /// [`Self::check_trial`], counting the comparison's rows in `progress`
    /// as they complete (13 §2).
    pub fn check_trial_observed(
        &mut self,
        trial: &TrialProof,
        signed: &[u8],
        payloads: &BTreeMap<Hash, Vec<u8>>,
        progress: Option<&RowProgress>,
    ) -> Result<TrialCheck> {
        let mut columns =
            |jobs: &DrawJobs<D>, pins: [&PinnedVersion; 2], env: &Environment, _: Hash| {
                jobs.score_pair_observed(pins, env, progress)
            };
        let parent = self.binding.0;
        let landing = self.order.trial_at(trial.start)?.heights.b;
        let request = ScoredRequest {
            parent,
            producer: [0; 32],
            time_ms: 0,
            trial,
            signed: &[signed],
            payloads,
            transactions: &[],
        };
        let on_landing_parent = self
            .order
            .landing()?
            .is_some_and(|(due, _)| due.heights.a == trial.start);
        // The dry run stops at the comparison, before any replay, so it
        // never reads service evidence or filings.
        let history = ServiceBranch {
            order: &self.order,
            nodes: &BTreeMap::new(),
            lookback: None,
            provisional: None,
        };
        let mut source = |key, max_bytes| self.source.fetch(key, max_bytes);
        let scored = ScoredParent {
            history,
            parent: &self.parent,
            env: &self.env,
            active: ActiveCheck {
                progress,
                device_named: self.device_named,
            },
        };
        if !on_landing_parent {
            let decision = scored.check_ahead(&mut source, &request, landing, &mut columns)?;
            return Ok(TrialCheck {
                decision,
                landing,
                parent,
                exact: false,
            });
        }
        let mut decision = None;
        scored.prepare(
            &mut source,
            request,
            None,
            None,
            None,
            |comparison| decision = Some(comparison.decision(parent.head)),
            columns,
            || Ok(()),
            None,
            true,
        )?;
        let decision = decision.ok_or(Failure::Invalid("no compared opening"))?;
        Ok(TrialCheck {
            decision,
            landing,
            parent,
            exact: true,
        })
    }
}

fn scored_template(
    ((input, parent, work_key), transactions, _, repair): Prepared,
) -> ScoredTransactionTemplate {
    ScoredTransactionTemplate {
        input,
        parent,
        work_key,
        transactions,
        repair,
    }
}

/// The five local scored preview limits.
#[derive(Clone, Copy, Debug)]
pub struct ScoredBudget {
    pub entries: usize,
    pub signed_bytes: usize,
    pub detached_bytes: u128,
    pub attempts: usize,
    pub scratch_bytes: u128,
}

impl ScoredBudget {
    pub(in crate::node) fn measured() -> Result<Self> {
        let available = queue::measure_memory()?;
        let (entries, signed_bytes) = queue::limits_for_memory(available);
        Ok(Self {
            entries,
            signed_bytes,
            detached_bytes: u128::from(available),
            attempts: entries,
            scratch_bytes: u128::from(available),
        })
    }
}

pub(in crate::node) struct ScoredRequest<'a> {
    pub parent: BranchSnapshot,
    pub producer: Hash,
    pub time_ms: u64,
    pub trial: &'a TrialProof,
    pub signed: &'a [&'a [u8]],
    pub payloads: &'a BTreeMap<Hash, Vec<u8>>,
    pub transactions: &'a [&'a [u8]],
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Capture the published parent's immutable inputs for off-lock scoring.
    pub fn pin_landing(&self, expected: BranchSnapshot) -> Result<LandingPin<S, D>>
    where
        S: Clone,
    {
        let pin = self.read(Select::Head)?;
        if pin.snapshot() != expected {
            return Err(Failure::WrongBranch);
        }
        Ok(LandingPin {
            binding: (expected, WorkDatasetKey::for_parent(&pin)?),
            order: preview_order(&pin)?.into_owned(),
            parent: Arc::clone(&pin.entry.state),
            env: self.pinned_environment(),
            source: self.source.reader()?.preview(),
            device_named: false,
        })
    }

    /// The node's scoring environment for work that runs with the caller's
    /// lock released: the same scorer, store, tokenizer and rules.
    pub(in crate::node) fn pinned_environment(&self) -> Environment {
        let env = &self.env;
        Environment {
            scoring: Arc::clone(&env.scoring),
            capacity_source: Arc::clone(&env.capacity_source),
            store: env.store.clone(),
            tokenizer: env.tokenizer.clone(),
            rules: Arc::clone(&env.rules),
            upgrade_objects: upgrade::Objects::inspect(&self.root),
            recovering: env.recovering,
            #[cfg(any(test, feature = "fixture-replay"))]
            network: env.network,
            #[cfg(any(test, feature = "fixture-replay"))]
            zero_model: env.zero_model,
        }
    }

    #[cfg(test)]
    pub(in crate::node) fn fixture_landing_pin(
        &self,
        order: &BlockHistory,
        parent: &Snapshot<D>,
    ) -> Result<LandingPin<S, D>>
    where
        S: Clone,
    {
        let mut pin = self.pin_landing(self.read(Select::Head)?.snapshot())?;
        pin.binding.0.head = parent.release.into();
        pin.binding.1 =
            WorkDatasetKey::for_child(order.active().rules, order.height() + 1, |height| {
                order.id_at(height)
            })?;
        pin.order = order.clone();
        pin.parent = Arc::new(parent.clone());
        Ok(pin)
    }

    /// Preview a single untagged improvement without transactions or new
    /// registrations. Each input record is a RevealCore followed by its
    /// counted training authority. Candidates are tried in registration rank
    /// order, each against the same published parent. `None` means no score
    /// met the landing requirements. The template has a zero nonce.
    pub fn prepare_scored_block(
        &self,
        parent: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        trial: &TrialProof,
        signed: &[&[u8]],
        payloads: &BTreeMap<Hash, Vec<u8>>,
    ) -> Result<Option<Template>> {
        self.prepare_scored_block_explained(
            parent,
            producer,
            time_ms,
            trial,
            signed,
            payloads,
            &mut |_| {},
        )
    }

    /// [`Self::prepare_scored_block`], handing each candidate's landing
    /// decision to `decided` as soon as its comparison is decided, whether
    /// or not it lands.
    #[allow(clippy::too_many_arguments, reason = "explicit producer inputs")]
    pub fn prepare_scored_block_explained(
        &self,
        parent: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        trial: &TrialProof,
        signed: &[&[u8]],
        payloads: &BTreeMap<Hash, Vec<u8>>,
        decided: &mut dyn FnMut(LandingDecision),
    ) -> Result<Option<Template>> {
        self.prepare_scored_inner(
            ScoredRequest {
                parent,
                producer,
                time_ms,
                trial,
                signed,
                payloads,
                transactions: &[],
            },
            None,
            None,
            None,
            |comparison| decided(comparison.decision(parent.head)),
            node_columns,
            || Ok(()),
            None,
        )
        .map(|template| template.map(|(template, ..)| template))
    }

    /// Preview a single untagged improvement followed by supplied signed
    /// transactions, with the five local scored limits and local transaction
    /// intake limits. Transactions run after the landing in consensus order
    /// through the production inclusion and execution owners, and the
    /// template is replayed from the exact published parent.
    #[allow(clippy::too_many_arguments, reason = "explicit local preview limits")]
    pub fn prepare_scored_transaction_block(
        &self,
        parent: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        trial: &TrialProof,
        signed: &[&[u8]],
        payloads: &BTreeMap<Hash, Vec<u8>>,
        transactions: &[&[u8]],
        budget: Option<(ScoredBudget, TransactionBudget)>,
    ) -> Result<Option<ScoredTransactionTemplate>> {
        self.prepare_scored_transaction_block_explained(
            parent,
            producer,
            time_ms,
            (trial, signed, payloads, transactions),
            budget,
            &mut |_| {},
        )
    }

    /// [`Self::prepare_scored_transaction_block`], handing each candidate's
    /// landing decision to `decided` as soon as its comparison is decided,
    /// whether or not it lands.
    pub fn prepare_scored_transaction_block_explained(
        &self,
        parent: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        (trial, signed, payloads, transactions): ScoredInputs<'_>,
        budget: Option<(ScoredBudget, TransactionBudget)>,
        decided: &mut dyn FnMut(LandingDecision),
    ) -> Result<Option<ScoredTransactionTemplate>> {
        let (scored, carried) = budget.unzip();
        self.prepare_scored_inner(
            ScoredRequest {
                parent,
                producer,
                time_ms,
                trial,
                signed,
                payloads,
                transactions,
            },
            scored,
            carried,
            None,
            |comparison| decided(comparison.decision(parent.head)),
            node_columns,
            || Ok(()),
            None,
        )
        .map(|template| template.map(scored_template))
    }

    /// Preview the same checked comparison for a payout that configured one
    /// grant. The keyless template is replayed from the exact published
    /// parent as in [`Self::prepare_scored_transaction_block`], with the
    /// transaction room of a backed header so either may be mined. The
    /// backed variant differs only in its bond and its State commitment,
    /// which locks the bond in the grant. Its commitments come from the same
    /// height journal: the common parent ledger, the ledger after
    /// transactions and before the score lock, the actual gross reward and
    /// tips, and the active authority policy.
    pub(crate) fn prepare_backed_scored_transaction_block(
        &self,
        parent: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        grant: Hash,
        (trial, signed, payloads, transactions): ScoredInputs<'_>,
        budget: Option<(ScoredBudget, TransactionBudget)>,
    ) -> Result<Option<BackedScoredTemplate>> {
        let (scored, carried) = budget.unzip();
        let Some(((input, parent, work_key), transactions, backed, repair)) = self
            .prepare_scored_inner(
                ScoredRequest {
                    parent,
                    producer,
                    time_ms,
                    trial,
                    signed,
                    payloads,
                    transactions,
                },
                scored,
                carried,
                Some(grant),
                |_| {},
                node_columns,
                || Ok(()),
                None,
            )?
        else {
            return Ok(None);
        };
        Ok(Some(BackedScoredTemplate {
            keyless: ScoredTransactionTemplate {
                input,
                parent,
                work_key,
                transactions,
                repair,
            },
            backed: backed.ok_or(Failure::Invalid("missing backed export"))?,
        }))
    }

    /// Preview with local limits on raw record count and signed bytes (including
    /// duplicates), detached entry count and bytes, distinct candidates tried,
    /// and peak logical bytes reserved in the private model store. `max_entries`
    /// applies independently to the raw record and detached entry counts.
    #[allow(clippy::too_many_arguments, reason = "explicit local preview limits")]
    pub fn prepare_scored_block_with_budget(
        &self,
        parent: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        trial: &TrialProof,
        signed: &[&[u8]],
        payloads: &BTreeMap<Hash, Vec<u8>>,
        max_entries: usize,
        max_signed_bytes: usize,
        max_detached_bytes: u128,
        max_attempts: usize,
        max_scratch_bytes: u128,
    ) -> Result<Option<Template>> {
        self.prepare_scored_with(
            ScoredRequest {
                parent,
                producer,
                time_ms,
                trial,
                signed,
                payloads,
                transactions: &[],
            },
            ScoredBudget {
                entries: max_entries,
                signed_bytes: max_signed_bytes,
                detached_bytes: max_detached_bytes,
                attempts: max_attempts,
                scratch_bytes: max_scratch_bytes,
            },
            |_, _, _| {},
        )
    }

    /// Execute the same checked producer comparison with a caller-owned
    /// scoring allowance and a projector factory.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit checked producer inputs"
    )]
    pub fn prepare_scored_block_with_factory<P: Projector>(
        &self,
        parent: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        trial: &TrialProof,
        signed: &[&[u8]],
        payloads: &BTreeMap<Hash, Vec<u8>>,
        rules: CheckedScoreRules,
        options: ScoreExecution,
        allowance: &ScoreAllowance,
        factory: impl Fn(ProjectorInput<'_>) -> nacre_scorer::Result<PreparedProjector<P>> + Sync,
    ) -> ScoreRun<Option<ScoredPreview>> {
        let run = self.prepare_scored_transaction_block_with_factory(
            parent,
            producer,
            time_ms,
            trial,
            signed,
            payloads,
            &[],
            None,
            rules,
            options,
            allowance,
            factory,
        );
        ScoreRun {
            result: run.result.map(|preview| preview.map(|(scored, _)| scored)),
            usage: run.usage,
            report: run.report,
        }
    }

    /// Prepare a checked scored child using the selected backend, with
    /// transaction intake and optional local preparation limits.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit checked producer inputs"
    )]
    pub fn prepare_scored_transaction_block_with_factory<P: Projector>(
        &self,
        parent: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        trial: &TrialProof,
        signed: &[&[u8]],
        payloads: &BTreeMap<Hash, Vec<u8>>,
        transactions: &[&[u8]],
        budget: Option<(ScoredBudget, TransactionBudget)>,
        rules: CheckedScoreRules,
        options: ScoreExecution,
        allowance: &ScoreAllowance,
        factory: impl Fn(ProjectorInput<'_>) -> nacre_scorer::Result<PreparedProjector<P>> + Sync,
    ) -> ScoreRun<Option<(ScoredPreview, TransactionOutcome)>> {
        let (scored_budget, transaction_budget) = budget.unzip();
        let mut report = ScoreReport::default();
        let mut replay = None;
        let mut last_candidate = None;
        let mut receipt = None;
        let mut draw = None;
        let result = self
            .prepare_scored_inner(
                ScoredRequest {
                    parent,
                    producer,
                    time_ms,
                    trial,
                    signed,
                    payloads,
                    transactions,
                },
                scored_budget,
                transaction_budget,
                None,
                |comparison| {
                    let Compared::Prepared(commitment, models, comparison) = comparison else {
                        return;
                    };
                    let decision = &comparison.decisions[0];
                    last_candidate = Some(ProducerCandidateReport {
                        commitment,
                        quality_pass: decision.quality_pass,
                        guards_pass: decision.guards_pass,
                        accepted: comparison.accepted.is_some(),
                    });
                    receipt = comparison
                        .accepted
                        .as_ref()
                        .map(|pair| (models, pair.ids.clone(), pair.root));
                },
                |jobs, pins, env, active_rules| {
                    let tokenizer = env.tokenizer.as_deref();
                    require(rules.id() == active_rules, "producer score rules binding")?;
                    check_pins(pins, rules)?;
                    draw = Some(jobs.draw().hash());
                    let mut score = |side: ScoreSide| {
                        let mut run = jobs.score_with_factory(
                            pins,
                            jobs.endpoint_binding(pins, rules, side),
                            tokenizer,
                            (options, allowance),
                            &factory,
                        );
                        report.attempts.append(&mut run.report.attempts);
                        report.replays.append(&mut run.report.replays);
                        report.quantization.append(&mut run.report.quantization);
                        report.calibrations.append(&mut run.report.calibrations);
                        report.failure = run.report.failure;
                        run.result
                    };
                    Ok([score(ScoreSide::Baseline)?, score(ScoreSide::Child)?])
                },
                || {
                    allowance
                        .meter()
                        .cancellation()
                        .check(Phase::Replay, Placement::Cpu)
                        .map_err(Failure::Score)
                },
                Some(&mut |observation| replay = Some(observation)),
            )
            .and_then(|template| {
                template
                    .map(|((input, parent, work_key), transactions, ..)| {
                        let (models, pair_ids, pair_root) =
                            receipt.ok_or(Failure::Invalid("producer score receipt"))?;
                        let draw = draw.ok_or(Failure::Invalid("producer draw receipt"))?;
                        let preview = ScoredPreview {
                            input,
                            parent,
                            work_key,
                            draw,
                            models,
                            pair_ids,
                            pair_root,
                        };
                        Ok((preview, transactions))
                    })
                    .transpose()
            });
        report.producer_replay = replay;
        report.last_producer_candidate = last_candidate;
        ScoreRun {
            result,
            usage: allowance.usage(),
            report,
        }
    }

    /// Run the producer's paired test with guards for one signed opening of
    /// a live registration on this node's head, without building or
    /// publishing a block ([`LandingPin::check_trial`]). This holds the node
    /// for the whole scoring. A served node pins the head instead and scores
    /// with the node released.
    pub fn check_trial(
        &self,
        parent: BranchSnapshot,
        trial: &TrialProof,
        signed: &[u8],
        payloads: &BTreeMap<Hash, Vec<u8>>,
    ) -> Result<TrialCheck>
    where
        S: Clone,
    {
        self.pin_landing(parent)?
            .check_trial(trial, signed, payloads)
    }

    pub(in crate::node) fn prepare_scored_with(
        &self,
        request: ScoredRequest<'_>,
        budget: ScoredBudget,
        mut compared: impl FnMut(Hash, [Hash; 2], &pair::Comparison),
    ) -> Result<Option<Template>> {
        self.prepare_scored_inner(
            request,
            Some(budget),
            None,
            None,
            |comparison| {
                if let Compared::Prepared(commit, models, comparison) = comparison {
                    compared(commit, models, comparison);
                }
            },
            node_columns,
            || Ok(()),
            None,
        )
        .map(|template| template.map(|(template, ..)| template))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit budgets, scoring and replay observers"
    )]
    fn prepare_scored_inner(
        &self,
        request: ScoredRequest<'_>,
        budget: Option<ScoredBudget>,
        transaction_budget: Option<TransactionBudget>,
        backing: Option<Hash>,
        compared: impl FnMut(Compared<'_>),
        score: impl FnMut(
            &DrawJobs<D>,
            [&PinnedVersion; 2],
            &Environment,
            Hash,
        ) -> Result<[ScoredColumn; 2]>,
        checkpoint: impl Fn() -> Result<()>,
        replayed: Option<&mut dyn FnMut(ProducerReplayReport)>,
    ) -> Result<Option<Prepared>> {
        checkpoint()?;
        let pin = self.read(Select::Head)?;
        if pin.snapshot() != request.parent {
            return Err(Failure::WrongBranch);
        }
        let order = preview_order(&pin)?;
        ScoredParent {
            history: self.service_branch(&order),
            parent: &pin.entry.state,
            env: &self.env,
            active: ActiveCheck::default(),
        }
        .prepare(
            &mut self.source.preview_source(),
            request,
            budget,
            transaction_budget,
            backing,
            compared,
            score,
            checkpoint,
            replayed,
            false,
        )
    }
}

enum Compared<'a> {
    Prepared(Hash, [Hash; 2], &'a pair::Comparison),
    Active(Box<LandingDecision>),
}

impl Compared<'_> {
    fn decision(self, parent: At) -> LandingDecision {
        match self {
            Self::Prepared(commit, models, comparison) => {
                LandingDecision::new(commit, parent, models, comparison)
            }
            Self::Active(decision) => *decision,
        }
    }
}

struct ScoredParent<'a, D> {
    history: ServiceBranch<'a, D>,
    parent: &'a Snapshot<D>,
    env: &'a Environment,
    active: ActiveCheck<'a>,
}

/// What a `work/check-trial` job asks of an active trial's comparison
/// (13 §2, 03 Backends and node scoring). Active (policy 1) columns score
/// row by row on the CPU endpoints of the private prefix, so they count
/// their rows in `progress` and refuse a named device backend instead of
/// ignoring it.
#[derive(Clone, Copy, Default)]
struct ActiveCheck<'a> {
    progress: Option<&'a RowProgress>,
    device_named: bool,
}

impl ActiveCheck<'_> {
    /// Active columns have no device path: a named device is refused
    /// explicitly before they score.
    fn check_backend(self) -> Result<()> {
        if self.device_named {
            Err(Failure::Unsupported)
        } else {
            Ok(())
        }
    }
}

impl<D: Clone> ScoredParent<'_, D> {
    fn landing_score(
        &self,
        window: &Window,
        effective: Exponents,
        height: u64,
    ) -> Result<ScoreEnvelope> {
        let parent = self.parent;
        let promised = parent.ledger.ledger().promised_bounty_work(height)?;
        let legacy = parent.parent_delivery.envelope(
            parent.rules.order.capacity().score_unit,
            parent.capacity.exponents(),
            effective,
            parent.parent_delivery.service,
            promised,
        )?;
        let envelope = if window.outcome().is_some() {
            let manifest = self
                .env
                .store
                .read_manifest(parent.release.point.model)
                .map_err(|error| self.env.store_error(error))?;
            window
                .landing_limits(parent, &manifest, promised, legacy)?
                .1
        } else {
            legacy
        };
        #[cfg(test)]
        let envelope = ScoreEnvelope {
            landing: TEST_LANDING_SCORE
                .get()
                .map_or(envelope.landing, |limit| envelope.landing.min(limit)),
            ..envelope
        };
        Ok(envelope)
    }

    /// The local dry run from the trial's draw block until its landing
    /// parent: the edit is applied as a disposable prefix at the next height
    /// of this parent and the same comparison runs on the same draw, against
    /// the demand the landing parent will have.
    fn check_ahead(
        &self,
        source: &mut impl CatalogSource,
        request: &ScoredRequest<'_>,
        landing: u64,
        score: &mut impl FnMut(
            &DrawJobs<D>,
            [&PinnedVersion; 2],
            &Environment,
            Hash,
        ) -> Result<[ScoredColumn; 2]>,
    ) -> Result<LandingDecision> {
        let order = self.history.order;
        let parent = self.parent;
        let (_, rejection) = self.env.domain(order, parent)?;
        let height = parent
            .ledger
            .height()
            .checked_add(1)
            .ok_or(Failure::Invalid("height"))?;
        require(
            rejection.is_none() && parent.upgrades.due(height).is_none(),
            "scheduled transition",
        )?;
        let (trial, terms) = order.start_trial_at(request.trial.start, order.height())?;
        let seed = order.verify_trial_at(request.trial)?.hash();
        let window = parent
            .windows
            .get(&trial.heights.a)
            .ok_or(Failure::Pending)?;
        let view = parent
            .trial_exams
            .get(&trial.heights.a)
            .and_then(|history| history.view(exam_trial(trial)))
            .ok_or(Failure::Pending)?;
        let rules = &parent.rules;
        let live = parent.capacity.exponents();
        require(live == order.live_capacity(), "branch capacity")?;
        let effective = live.landing(terms.frozen);
        let capacity = rules.order.capacity();
        let frozen: Vec<_> = order
            .registrations()?
            .iter()
            .map(|(_, start)| start.frozen.registration)
            .collect();
        let wire = capacity.wire_limits(effective, frozen.iter().copied());
        let drawn = window
            .draw(view, seed)
            .map_err(|error| self.env.input_error(error))?;
        let draw = drawn.hash();
        let candidates = ranked_reveals(
            request,
            &parent.live_registrations,
            terms.context,
            draw,
            rules,
            wire.payload,
            frozen_version(window),
        )?;
        let [(edit, _)] = candidates.as_slice() else {
            return Err(Failure::Invalid("one signed opening"));
        };
        let envelope = self.landing_score(window, effective, height)?;
        let jobs =
            DrawJobs::load(view, drawn, source).map_err(|error| self.env.input_error(error))?;
        let commit = edit.opening.commit;
        let raw = &request.payloads[&edit.opening.payload];
        let scratch = Scratch::new(
            self.env,
            window.anchor(),
            parent.release,
            ScoredBudget::measured()?.scratch_bytes,
            &std::env::temp_dir(),
            |manifest| output_reservation(manifest, raw, rules.scaled_limits(effective)),
        )?;
        let (models, positions) =
            window.preview(&scratch.env, parent, commit, raw, (effective, envelope))?;
        let demand = order.demand_at(landing - 1)?;
        if window.outcome().is_some() {
            self.active.check_backend()?;
            let mut decision = None;
            produce_active(
                (&scratch.env, &scratch.spool_root()),
                parent,
                &jobs,
                (commit, &models),
                (effective, envelope),
                (positions, demand, self.active.progress),
                |compared| decision = Some(compared),
            )?;
            return decision.ok_or(Failure::Invalid("active comparison exceeds landing limits"));
        }
        let (hashes, comparison) = compare_models(
            &jobs,
            &models,
            (parent, order),
            &scratch.env,
            score,
            Some(demand),
            false,
        )?;
        Ok(LandingDecision::new(
            commit,
            request.parent.head,
            hashes,
            &comparison,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit pinned inputs, budgets and scoring observers"
    )]
    fn prepare(
        &self,
        source: &mut impl CatalogSource,
        request: ScoredRequest<'_>,
        budget: Option<ScoredBudget>,
        transaction_budget: Option<TransactionBudget>,
        backing: Option<Hash>,
        mut compared: impl FnMut(Compared<'_>),
        mut score: impl FnMut(
            &DrawJobs<D>,
            [&PinnedVersion; 2],
            &Environment,
            Hash,
        ) -> Result<[ScoredColumn; 2]>,
        checkpoint: impl Fn() -> Result<()>,
        mut replayed: Option<&mut dyn FnMut(ProducerReplayReport)>,
        stop_after_compare: bool,
    ) -> Result<Option<Prepared>> {
        if request.signed.is_empty() && request.payloads.is_empty() {
            return Ok(None);
        }
        let budget = match budget {
            Some(budget) => budget,
            None => ScoredBudget::measured()?,
        };
        budget.check_intake(&request)?;
        let transaction_queue = if request.transactions.is_empty() {
            TransactionQueue::empty()
        } else {
            let limits = match transaction_budget {
                Some(limits) => limits,
                None => TransactionBudget::measured()?,
            };
            TransactionQueue::from_attempts(request.transactions.iter().copied(), limits)?
        };
        if request.signed.is_empty() {
            return Ok(None);
        }
        let order = self.history.order;
        let parent = self.parent;
        let (net, rejection) = self.env.domain(order, parent)?;
        let height = parent
            .ledger
            .height()
            .checked_add(1)
            .ok_or(Failure::Invalid("height"))?;
        require(
            rejection.is_none() && parent.upgrades.due(height).is_none(),
            "scheduled transition",
        )?;
        let founding = parent.rules.terms.safety().is_some();
        let (trial, terms) = order.landing()?.ok_or(Failure::Invalid("no landing"))?;
        let seed = order.verify_trial(request.trial)?.hash();
        let window = parent
            .windows
            .get(&trial.heights.a)
            .ok_or(Failure::Pending)?;
        let view = parent
            .trial_exams
            .get(&trial.heights.a)
            .and_then(|history| history.view(exam_trial(trial)))
            .ok_or(Failure::Pending)?;
        let rules = &parent.rules;
        let live = parent.capacity.exponents();
        require(live == order.live_capacity(), "branch capacity")?;
        let effective = live.landing(terms.frozen);
        let capacity = rules.order.capacity();
        let frozen: Vec<_> = order
            .registrations()?
            .iter()
            .map(|(_, start)| start.frozen.registration)
            .collect();
        let wire = capacity.wire_limits(effective, frozen.iter().copied());
        let live_wire = capacity.wire_limits(live, frozen.iter().copied());
        let drawn = window
            .draw(view, seed)
            .map_err(|error| self.env.input_error(error))?;
        let draw = drawn.hash();
        let candidates = ranked_reveals(
            &request,
            &parent.live_registrations,
            terms.context,
            draw,
            rules,
            wire.payload,
            frozen_version(window),
        )?;
        if budget.attempts == 0 {
            return Err(Failure::StagingCapacity("scoring attempts"));
        }
        let envelope = self.landing_score(window, effective, height)?;
        let jobs =
            DrawJobs::load(view, drawn, source).map_err(|error| self.env.input_error(error))?;
        let landing = LandingInputs {
            order,
            parent,
            window,
            jobs: &jobs,
            envelope,
            effective,
        };
        let opening = attempt(net, order.opening()?.0);
        let version = BlockVersion::for_parameters(&rules.order);
        let rows_per_comparison = jobs.draw().rows() as u64;
        // A backed header carries its proof inside the block byte limit. The
        // keyless twin uses the same room, so either remains valid.
        let header_bytes = if backing.is_some() {
            BlockHeader::MAX_ENCODED_LEN
        } else {
            BlockHeader::MIN_ENCODED_LEN
        };
        for (index, (edit, signed)) in candidates.into_iter().enumerate() {
            checkpoint()?;
            if index == budget.attempts {
                return Err(Failure::StagingCapacity("scoring attempts"));
            }
            let raw = &request.payloads[&edit.opening.payload];
            let scratch = Scratch::new(
                self.env,
                window.anchor(),
                parent.release,
                budget.scratch_bytes,
                &std::env::temp_dir(),
                |manifest| output_reservation(manifest, raw, rules.scaled_limits(effective)),
            )?;
            let env = &scratch.env;
            // A repair-only registration lands only as a standalone repair.
            let repair = founding && window.repair_only(&edit.opening.commit);
            let (attempt, start_root) = (window.attempt, window.snapshot.root());
            let kind = if repair {
                BlockKind::StandaloneRepair {
                    attempt,
                    start_root,
                }
            } else {
                BlockKind::Improvement {
                    attempt,
                    start_root,
                }
            };
            let mut journal = parent.ledger.begin_staggered_height_with_upgrades(
                &rules.terms,
                BlockContext {
                    net,
                    genesis: order.genesis_id(),
                    parent: order.tip_id(),
                    pool: order.active().pool,
                    kind,
                },
                Some(opening),
                None,
                parent.upgrades.retiring(),
            )?;
            let mut upgrades = parent.upgrades.clone();
            upgrades.starts(height);
            let commit = edit.opening.commit;
            let root = registration_root(&[commit]).expect("one edit");
            let mut improvement = body::Improvement {
                trial: request.trial.clone(),
                view: view.view().hash(),
                draw,
                root,
                edits: vec![edit],
                wire_len: 0,
                repair,
            };
            let payload = improvement.edits[0].opening.payload;
            let mut input = BlockInput {
                payloads: BTreeMap::from([(payload, request.payloads[&payload].clone())]),
                header: Vec::new(),
                body: Vec::new(),
            };
            let applied = landing.speculate(env, &improvement, &input, &mut journal, &upgrades)?;
            let (claim, minimum, item_count, item_root, rows) = if version == BlockVersion::Active {
                require(!repair, "active standalone repair")?;
                self.active.check_backend()?;
                let produced = produce_active(
                    (env, &scratch.spool_root()),
                    parent,
                    &jobs,
                    (commit, &applied.models),
                    (effective, envelope),
                    (
                        applied.charge.positions,
                        order.demand()?,
                        self.active.progress,
                    ),
                    |decision| compared(Compared::Active(Box::new(decision))),
                )?;
                if stop_after_compare {
                    return Ok(None);
                }
                checkpoint()?;
                let Some(produced) = produced else { continue };
                require(
                    produced.work == applied.charge.work,
                    "producer regular work",
                )?;
                (
                    produced.claims[0],
                    produced.minimum,
                    produced.item_count,
                    produced.root,
                    TemplateRows::Active(produced),
                )
            } else {
                let (models, comparison) = compare_models(
                    &jobs,
                    &applied.models,
                    (parent, order),
                    env,
                    &mut score,
                    None,
                    repair,
                )?;
                compared(Compared::Prepared(commit, models, &comparison));
                if stop_after_compare {
                    return Ok(None);
                }
                checkpoint()?;
                let Some(accepted) = comparison.accepted else {
                    continue;
                };
                let decision = &comparison.decisions[0];
                (
                    crate::outcome_settlement::Claim {
                        quality: decision.quality,
                        credit: decision.credit,
                        gain: accepted.gain,
                        after: models[1],
                    },
                    accepted.minimum,
                    accepted.ids.len() as u64,
                    accepted.root,
                    TemplateRows::Prepared {
                        rows: accepted.rows,
                        safety: jobs.draw().is_safety(),
                    },
                )
            };
            let edit = &mut improvement.edits[0];
            edit.quality = claim.quality;
            edit.credit = claim.credit;
            edit.gain = claim.gain;
            edit.after = claim.after;
            let award = AcceptedAward {
                commit,
                author: edit.opening.author,
                gain: claim.gain,
                bounty: None,
            };
            // Compute transaction room from the exact selected reveal and
            // counted row field, without materializing either twice.
            let prefix = frame_improvement(&improvement, signed);
            // BlockBody 8 adds the absent coverage option and, after an
            // improvement, the absent repair option.
            let founding_tags = match (version == BlockVersion::Founding, repair) {
                (false, _) => 0,
                (true, true) => 1,
                (true, false) => 2,
            };
            let fixed = 3 + prefix.len() + rows.len()? + founding_tags;
            let carried = if transaction_queue.is_empty() {
                transactions::Carried::empty()
            } else {
                let room = Room::with_header(
                    parent,
                    &journal,
                    fixed,
                    raw.len() as u128,
                    &[live_wire, wire],
                    header_bytes,
                )?;
                let mut proposals = transactions::ProposalSelection::new(
                    replay::ProposalContext {
                        env,
                        order,
                        parent,
                        rules,
                        active_rules: order.active().rules,
                        exams: &parent.exams,
                        windows: &parent.windows,
                        openings: &parent.openings,
                        model: parent.release.point.model,
                    },
                    &mut upgrades,
                    envelope.live,
                    envelope.live.saturating_sub(applied.charge.work),
                );
                let mut execute_proposals =
                    |journal: &mut HeightJournal<'_>,
                     work,
                     fee_room,
                     openings: &BTreeMap<Hash, Opened>| {
                        proposals.execute(journal, source, work, fee_room, openings)
                    };
                transaction_queue.execute(
                    &mut journal,
                    net,
                    parent.ledger.state().base_rate,
                    rules.policy_at(parent.ledger.state().base_rate)?,
                    room,
                    None,
                    Some(&mut execute_proposals),
                )?
            };
            // Every founding child must pass each post-Tx permanent test,
            // as replay checks it; a failing or uncovered child is omitted.
            if founding {
                let child = crate::node::safety::roster::ListedChild {
                    commit,
                    quality: claim.quality,
                    manifest: applied
                        .models
                        .get(1)
                        .ok_or(Failure::Invalid("landing endpoints"))?,
                };
                let landing = crate::node::safety::roster::Landing {
                    parent: parent.release.point.model,
                    children: &[child],
                    repair,
                    // The block budget is checked again by replay.
                    afford: &|_| true,
                };
                if let crate::node::safety::roster::Checked::Miss(_) =
                    crate::node::safety::roster::check_landing(env, &mut journal, landing)?
                {
                    continue;
                }
            }
            let limits = super::super::policy1::transition::intersect_wire(wire, live_wire);
            let max_body = limits.body.min(
                limits
                    .block
                    .saturating_sub(header_bytes as u128 + raw.len() as u128),
            );
            input.body = frame(version, &prefix, repair, rows, &carried.raw, env, max_body)?;
            let edit = &improvement.edits[0];
            let summary = body::PackageStream::new(
                &input.body,
                improvement.edits.iter().map(|edit| &edit.opening),
                |id| input.payloads.get(id).map(Vec::as_slice),
                wire,
                header_bytes,
                None,
            )?
            .write_to(&mut io::sink(), None)?;
            // Exam delay can close a later start while this one lands.
            if let Some(start) = replay::exam_closing_start(height, rules)
                && let Some(closing) = parent.windows.get(&start)
            {
                replay::close_exam_view(
                    closing,
                    &mut parent.exams.clone(),
                    &mut parent.openings.clone(),
                    &mut journal,
                )?;
            }
            // Signals apply only from qualifying ordinary gains.
            let signals = (!repair).then_some((edit.opening.signals, edit.gain));
            let closing = upgrades.finish(height, signals, journal.ledger())?;
            journal.defer_proposal_closing(closing);
            let awards = [award];
            let close = HeightClose {
                accepted: &awards,
                gain: edit.gain,
                model: edit.after,
                minimum,
                upgrade: upgrades.commitment(order.active().rules)?,
                producer: request.producer,
            };
            let fields = |body, bond, grant| replay::TemplateFields {
                active: order.active(),
                time_ms: request.time_ms,
                parameters: rules.terms.hash(),
                items: Some((item_count, item_root)),
                improving: !repair,
                parent_improvements: parent.ledger.improvements(),
                body,
                package_bytes: summary.bytes,
                part_root: summary.root,
                bond,
                grant,
            };
            let core =
                replay::preview_template(order, &journal, close, fields(&input.body, 0, None))?;
            input.header = core.encode_to_vec();
            false.encode(&mut input.header);
            0u128.encode(&mut input.header);
            checkpoint()?;
            if let Some(replayed) = replayed.as_deref_mut() {
                let started = Instant::now();
                let mut observation = ProducerReplayReport::default();
                let checked = env.check_scored_template_with_progress(
                    &self.history,
                    parent,
                    &input,
                    source,
                    &mut |complete| {
                        if complete {
                            observation.completed_rows += 1;
                        } else {
                            checkpoint()?;
                            observation.attempted_rows += 1;
                        }
                        Ok(())
                    },
                );
                observation.elapsed = started.elapsed();
                replayed(observation);
                checked?;
            } else {
                env.check_scored_template(&self.history, parent, &input, source)?;
            }
            // The keyless twin passed full template replay. The backed
            // variant shares every byte but its bond and State commitment.
            let backed = backing
                .map(|grant| -> Result<BackedExport> {
                    let bond = journal.score_bond(request.producer)?;
                    let post_tx_free = journal
                        .ledger()
                        .mining_grant(request.producer)?
                        .filter(|entry| entry.id == grant)
                        .map(|entry| entry.free);
                    if let Err(refusal) = BackedCommitments::check_grant(
                        parent.ledger.ledger(),
                        journal.ledger(),
                        request.producer,
                        grant,
                        bond,
                    ) {
                        return Ok(BackedExport {
                            candidate: Err(refusal),
                            post_tx_free,
                        });
                    }
                    let template = replay::preview_template(
                        order,
                        &journal,
                        close,
                        fields(&input.body, bond, Some(grant)),
                    )?;
                    let mut header = template.encode_to_vec();
                    false.encode(&mut header);
                    0u128.encode(&mut header);
                    let candidate = Ok((
                        header,
                        BackedCommitments {
                            template,
                            parent: parent.ledger.ledger().clone(),
                            post_tx: journal.ledger().clone(),
                            terms: rules.terms.mining,
                            exposure: journal.score_exposure(),
                            policy: rules.policy_at(parent.ledger.state().base_rate)?,
                            grant,
                            rows: ScoreRows::regular(rows_per_comparison, 1),
                        },
                    ));
                    Ok(BackedExport {
                        candidate,
                        post_tx_free,
                    })
                })
                .transpose()?;
            return Ok(Some((
                (input, request.parent, order.next_work_key()?),
                carried.outcome,
                backed,
                repair,
            )));
        }
        Ok(None)
    }
}

impl ScoredBudget {
    fn check_intake(self, request: &ScoredRequest<'_>) -> Result<()> {
        if request.signed.len() > self.entries {
            return Err(Failure::StagingCapacity("signed reveal intake"));
        }
        check_bytes(
            request.signed.iter().map(|raw| raw.len() as u128),
            self.signed_bytes as u128,
            "signed reveal intake",
        )?;
        if request.payloads.len() > self.entries {
            return Err(Failure::StagingCapacity("detached reveal entries"));
        }
        check_bytes(
            request.payloads.values().map(|raw| raw.len() as u128),
            self.detached_bytes,
            "detached reveal bytes",
        )
    }
}

fn check_bytes(
    bytes: impl IntoIterator<Item = u128>,
    mut remaining: u128,
    resource: &'static str,
) -> Result<()> {
    for size in bytes {
        remaining = remaining
            .checked_sub(size)
            .ok_or(Failure::StagingCapacity(resource))?;
    }
    Ok(())
}

/// The training version frozen with the trial's terms on A (06 Policy 1
/// blocks and proofs), as `Window::apply_prefix` selects it for the landing.
/// Policy-1 terms exist exactly for a v7 trial.
fn frozen_version(window: &Window) -> nacre_rules::trials::TrainingVersion {
    use nacre_rules::trials::TrainingVersion;

    if window.outcome().is_some() {
        TrainingVersion::Active
    } else {
        TrainingVersion::Prepared
    }
}

/// Each signed opening decodes under the trial's frozen `version`: its
/// leading u16 must be that version, whatever the live terms of the parent.
fn ranked_reveals<'a>(
    request: &ScoredRequest<'a>,
    live: &LiveRegistrations,
    context: nacre_rules::trials::TrainingContext,
    draw: Hash,
    rules: &Rules,
    payload_limit: u128,
    version: nacre_rules::trials::TrainingVersion,
) -> Result<Vec<(body::Accepted<'a>, &'a [u8])>> {
    let mut ranked = BTreeMap::new();
    let mut checked_payloads = BTreeSet::new();
    for &signed in request.signed {
        require(
            signed.len() as u64 <= rules.order.get("RevealBytes"),
            "reveal size",
        )?;
        let mut reader = Reader::new(signed);
        let pledged = rules.terms.authority_policy().safety;
        let opening = if pledged {
            RevealCore::decode_pledged(&mut reader)?
        } else {
            RevealCore::decode_for(&mut reader, version)?
        };
        let core = &signed[..signed.len() - reader.remaining()];
        require(
            opening.context == context && opening.draw == draw,
            "reveal draw",
        )?;
        let entry = live
            .get(&opening.commit)
            .filter(|entry| entry.start == context.start)
            .ok_or(Failure::Invalid("registration or admission"))?;
        let length = VarU64::decode(&mut reader)?.0;
        require(
            length <= rules.order.get("AuthorityBytes"),
            "reveal authority size",
        )?;
        let authority = reader.take(length as usize)?;
        require(reader.remaining() == 0, "reveal trailing bytes")?;
        AuthorityContent::check_training_framing(authority, rules.terms.authority_policy().caps)?;
        let raw = request
            .payloads
            .get(&opening.payload)
            .ok_or(Failure::Pending)?;
        if checked_payloads.insert(opening.payload)
            && (raw.len() as u128 > payload_limit
                || h(HashContext::EditPayload, raw) != opening.payload)
        {
            return Err(Failure::Pending);
        }
        require(raw.len() as u64 == opening.length, "signed payload length")?;
        let order = if pledged {
            nacre_rules::trials::pledged_registration_order(
                context,
                request.trial.seed,
                entry.core_id,
            )
        } else {
            registration_order_for(context, request.trial.seed, entry.core_id, version)
        };
        let rank = (entry.height, order, entry.core_id);
        let edit = body::Accepted {
            core,
            opening,
            authority,
            quality: 0,
            credit: 0,
            gain: 0,
            after: [0; 32],
        };
        if let Some((_, previous)) = ranked.insert(rank, (edit, signed)) {
            require(previous == signed, "duplicate signed reveal")?;
        }
    }
    Ok(ranked.into_values().collect())
}

struct LandingInputs<'a, D> {
    order: &'a BlockHistory,
    parent: &'a Snapshot<D>,
    window: &'a Window,
    jobs: &'a DrawJobs<D>,
    effective: Exponents,
    envelope: ScoreEnvelope,
}

impl<D> LandingInputs<'_, D> {
    fn speculate(
        &self,
        env: &Environment,
        improvement: &body::Improvement<'_>,
        input: &BlockInput,
        journal: &mut HeightJournal<'_>,
        upgrades: &upgrade::Book,
    ) -> Result<regular::Applied> {
        let draw = self.window.check_draw(
            self.order,
            improvement,
            improvement.view,
            self.jobs.draw().hash(),
        )?;
        self.window.speculate(
            regular::Landing {
                env,
                parent: self.parent,
                live: &self.parent.live_registrations,
                input,
                improvement,
                effective: self.effective,
                envelope: self.envelope,
                draw,
                through: None,
                signal_mask: upgrade::signal_mask(
                    &self.window.started,
                    &upgrades.started_at(journal.height()),
                ),
            },
            journal,
            |manifest| items::panel_cost(manifest, self.jobs.jobs(), self.jobs.draw().is_safety()),
        )
    }
}

/// Score the parent and child on the drawn jobs and decide the pair: the
/// producer's one comparison, shared by the landing and the local dry run.
fn compare_models<D>(
    jobs: &DrawJobs<D>,
    models: &[Manifest],
    (parent, order): (&Snapshot<D>, &BlockHistory),
    env: &Environment,
    score: &mut impl FnMut(
        &DrawJobs<D>,
        [&PinnedVersion; 2],
        &Environment,
        Hash,
    ) -> Result<[ScoredColumn; 2]>,
    demand: Option<u64>,
    repair: bool,
) -> Result<([Hash; 2], pair::Comparison)> {
    let [before, after] = models else {
        return Err(Failure::Invalid("comparison model count"));
    };
    let hashes = [before.model_hash(), after.model_hash()];
    let pins = hashes.map(|model| {
        let mut release = parent.release;
        release.point.model = model;
        env.store
            .pin(&release, |_| Ok(()))
            .map_err(|error| env.store_error(error))
    });
    let [left, right] = pins;
    let (left, right) = (left?, right?);
    let columns = score(jobs, [&left, &right], env, order.active().rules)?;
    let comparison = if repair {
        pair::compare_repair(
            jobs,
            models,
            &columns,
            parent,
            order,
            env.tokenizer.as_deref(),
        )?
    } else {
        pair::compare_with_demand(
            jobs,
            models,
            &columns,
            parent,
            order,
            env.tokenizer.as_deref(),
            demand,
        )?
    };
    Ok((hashes, comparison))
}

fn node_columns<D>(
    jobs: &DrawJobs<D>,
    pins: [&PinnedVersion; 2],
    env: &Environment,
    _: Hash,
) -> Result<[ScoredColumn; 2]> {
    Ok([
        jobs.score_node(pins[0], env)?,
        jobs.score_node(pins[1], env)?,
    ])
}

/// The absent transition and the landing option: `improvement`, or for a
/// standalone repair an absent improvement and the BlockBody 8 `repair`.
fn frame_improvement(improvement: &body::Improvement<'_>, signed: &[u8]) -> Vec<u8> {
    let mut wire = if improvement.repair {
        vec![0, 0, 1]
    } else {
        vec![0, 1]
    };
    let trial = &improvement.trial;
    trial.anchor.encode(&mut wire);
    trial.start.encode(&mut wire);
    trial.trial.encode(&mut wire);
    trial.draw_height.encode(&mut wire);
    trial.draw_block.encode(&mut wire);
    trial.seed.encode(&mut wire);
    improvement.view.encode(&mut wire);
    improvement.draw.encode(&mut wire);
    trial.delay.encode(&mut wire);
    improvement.root.encode(&mut wire);
    VarU64(1).encode(&mut wire);
    wire.extend_from_slice(signed);
    let edit = &improvement.edits[0];
    edit.quality.encode(&mut wire);
    edit.credit.encode(&mut wire);
    edit.gain.encode(&mut wire);
    edit.after.encode(&mut wire);
    wire
}

#[cfg_attr(
    windows,
    allow(
        clippy::large_enum_variant,
        reason = "Keep the active spool's bounded Windows handle state inline."
    )
)]
enum TemplateRows {
    Prepared { rows: Vec<body::Item>, safety: bool },
    Active(produce::Produced),
}

impl TemplateRows {
    fn len(&self) -> Result<usize> {
        match self {
            Self::Active(rows) => usize::try_from(rows.len())
                .map_err(|_| Failure::StagingCapacity("template body bytes")),
            Self::Prepared { rows, safety } => {
                let mut count = VarU64(rows.len() as u64).encode_to_vec().len();
                let mut encoded = Vec::new();
                for row in rows {
                    encoded.clear();
                    encode_prepared_item(row, *safety, &mut encoded);
                    count = count.checked_add(encoded.len()).ok_or(crate::ARITHMETIC)?;
                }
                Ok(count)
            }
        }
    }
}

fn encode_prepared_item(row: &body::Item, safety: bool, out: &mut Vec<u8>) {
    if safety {
        row.safety_record().encode(out);
    } else {
        row.encode(out);
    }
}

#[allow(clippy::too_many_arguments, reason = "explicit body parts and limits")]
fn frame(
    version: BlockVersion,
    improvement: &[u8],
    repair: bool,
    rows: TemplateRows,
    transactions: &[&[u8]],
    env: &Environment,
    max_body: u128,
) -> Result<Vec<u8>> {
    let count = VarU64(transactions.len() as u64).encode_to_vec();
    let founding = version == BlockVersion::Founding;
    // BlockBody 8 ends the prefix with the repair option after an
    // improvement and closes with the coverage option.
    let founding_tags = match (founding, repair) {
        (false, _) => 0,
        (true, true) => 1,
        (true, false) => 2,
    };
    let fixed = 3usize
        .checked_add(improvement.len())
        .and_then(|n| n.checked_add(founding_tags))
        .ok_or(crate::ARITHMETIC)?;
    let rows_len = rows.len()?;
    let start = fixed
        .checked_add(count.len())
        .and_then(|n| n.checked_add(rows_len))
        .ok_or(crate::ARITHMETIC)?;
    let len = transactions.iter().try_fold(start, |n, raw| {
        n.checked_add(raw.len()).ok_or(crate::ARITHMETIC)
    })?;
    if version == BlockVersion::Active {
        require(len as u128 <= max_body, "template body bytes")?;
        capacity::MemoryAllowance::sample(env.capacity_source.as_ref())?.check(len as u128)?;
    }
    let mut wire = Vec::new();
    wire.try_reserve_exact(len)
        .map_err(|_| Failure::StagingCapacity("template body bytes"))?;
    (version as u16).encode(&mut wire);
    wire.push(0);
    wire.extend(count);
    for raw in transactions {
        wire.extend_from_slice(raw);
    }
    wire.extend_from_slice(improvement);
    if founding && !repair {
        // No standalone repair.
        wire.push(0);
    }
    match rows {
        TemplateRows::Prepared { rows, safety } => {
            VarU64(rows.len() as u64).encode(&mut wire);
            for row in rows {
                encode_prepared_item(&row, safety, &mut wire);
            }
        }
        TemplateRows::Active(mut rows) => rows.copy_items(&mut wire)?,
    }
    if founding {
        // No coverage page.
        wire.push(0);
    }
    require(wire.len() == len, "template body length")?;
    Ok(wire)
}

fn output_reservation(manifest: &Manifest, raw: &[u8], limits: nacre_edit::Limits) -> Result<u128> {
    let payload = nacre_edit::EditPayload::decode(raw, &limits)?;
    let changes = payload
        .operations
        .iter()
        .filter_map(nacre_edit::Op::change)
        .map(nacre_edit::Change::store_change)
        .collect::<nacre_edit::Result<Vec<_>>>()?;
    let target = if changes.is_empty() {
        manifest.stats()
    } else {
        let config = nacre_store::transition_batch(manifest.config(), &changes)?;
        Manifest::layout_stats(&config)?
    };
    // Reserve enough for every field in the output layout before applying the
    // edit. The private store may need less when fields stay zero or are reused.
    Ok(target.parameters * 4 + target.encoded_bytes)
}

/// The proof preview may materialize models, but the live store and its
/// journal must stay usable after an omitted or rejected attempt.
struct Scratch {
    // Fields drop in declaration order. The environment owns the store pins.
    env: Environment,
    _directory: ScratchDirectory,
    /// Windows creates the producer's unnamed spool files only in a private
    /// directory, so each attempt has its own private child of the scratch
    /// root beside the model directory (12 §6). Unix spools in TEMP itself.
    #[cfg(windows)]
    spool: ScratchDirectory,
}

struct ScratchDirectory {
    path: PathBuf,
    #[cfg(test)]
    before_remove: Option<Box<dyn FnOnce()>>,
}

impl ScratchDirectory {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            #[cfg(test)]
            before_remove: None,
        }
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        #[cfg(test)]
        if let Some(before_remove) = self.before_remove.take() {
            before_remove();
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

impl Scratch {
    fn new(
        env: &Environment,
        anchor: Release,
        parent: Release,
        max_bytes: u128,
        scratch_root: &std::path::Path,
        reserve_output: impl FnOnce(&Manifest) -> Result<u128>,
    ) -> Result<Self> {
        let mut manifests = BTreeMap::new();
        let mut fields = BTreeMap::new();
        for model in BTreeSet::from([anchor.point.model, parent.point.model]) {
            let manifest = env
                .store
                .read_manifest(model)
                .map_err(|error| env.store_error(error))?;
            for (&digest, &size) in manifest.fields() {
                if digest != nacre_store::zero_hash(size)? {
                    fields.insert(digest, size);
                }
            }
            manifests.insert(model, manifest);
        }
        let inputs = manifests
            .values()
            .map(|manifest| manifest.stats().encoded_bytes)
            .chain(fields.values().map(|&size| size as u128 * 4));
        let output = reserve_output(&manifests[&parent.point.model])?;
        check_bytes(inputs.chain([output]), max_bytes, "scored model scratch")?;
        let origin = env.store.manifest_path(anchor.point.model);
        let directory = ScratchDirectory::new(archive::inspection_model_dir(
            origin.parent().expect("model directory"),
            scratch_root,
        )?);
        let store = Store::open(&directory.path)?;
        let scratch = Self {
            env: Environment {
                scoring: env.scoring.clone(),
                capacity_source: env.capacity_source.clone(),
                store,
                tokenizer: env.tokenizer.clone(),
                rules: env.rules.clone(),
                upgrade_objects: upgrade::Objects::inspect(&directory.path),
                recovering: false,
                #[cfg(any(test, feature = "fixture-replay"))]
                network: env.network,
                #[cfg(any(test, feature = "fixture-replay"))]
                zero_model: env.zero_model,
            },
            _directory: directory,
            #[cfg(windows)]
            spool: ScratchDirectory::new(archive::windows::private_spool_dir(scratch_root)?),
        };
        for (digest, size) in fields {
            let bytes = env
                .store
                .read_field(digest, size)
                .map_err(|error| env.store_error(error))?;
            require(
                scratch
                    .env
                    .store
                    .put_field(&bytes)
                    .map_err(|error| scratch.env.store_error(error))?
                    == digest,
                "model field",
            )?;
        }
        for manifest in manifests.values() {
            scratch
                .env
                .store
                .put_manifest(manifest)
                .map_err(|error| scratch.env.store_error(error))?;
        }
        Ok(scratch)
    }

    /// The existing directory for the producer's unnamed spool files.
    fn spool_root(&self) -> PathBuf {
        #[cfg(windows)]
        return self.spool.path.clone();
        #[cfg(not(windows))]
        std::env::temp_dir()
    }
}

#[cfg(all(test, any(windows, unix)))]
#[test]
fn scored_scratch_releases_store_before_removing_directory() {
    use std::fs;

    // The source must be private. The checkout may let other accounts write.
    let temporary = std::env::temp_dir();
    let source = ScratchDirectory::new(temporary.join(format!(
        "nacre-scored-source-{}-{}",
        std::process::id(),
        nacre_crypto::private_sample_word().unwrap()
    )));
    let store = Store::open(&source.path).unwrap();
    let root =
        ScratchDirectory::new(archive::inspection_model_dir(&source.path, &temporary).unwrap());
    let scratch_root = root.path.join("scratch");
    let mut weights = nacre_model::Weights::zero(nacre_model::Config::nacre_tiny()).unwrap();
    weights.tensor_mut("norm.weight").unwrap()[0] = 1.0;
    let manifest = store.ingest(&weights).unwrap();
    let release = Release {
        network: nacre_codec::Network::Devnet,
        fork: 0,
        block_id: [0; 32],
        point: nacre_store::Point {
            height: 0,
            model: manifest.model_hash(),
        },
    };
    let env = Environment {
        scoring: Arc::new(scoring::backend::NodeScoring::new()),
        capacity_source: Arc::new(capacity::Host),
        store,
        tokenizer: None,
        rules: Arc::new(Rules::new(&nacre_rules::ParameterTable::private_tiny()).unwrap()),
        upgrade_objects: upgrade::Objects::inspect(&root.path),
        recovering: false,
        network: release.network,
        zero_model: release.point.model,
    };
    let open = || Scratch::new(&env, release, release, u128::MAX, &scratch_root, |_| Ok(0));
    let mut scratch = open().unwrap();
    let path = scratch._directory.path.clone();
    assert!(path.is_dir());
    // Windows spools in a private sibling of the model directory.
    let spool = scratch.spool_root();
    #[cfg(windows)]
    assert!(spool.is_dir() && spool != path && spool.parent() == path.parent());
    #[cfg(not(windows))]
    assert_eq!(spool, std::env::temp_dir());
    assert_eq!(
        scratch
            .env
            .store
            .read_manifest(manifest.model_hash())
            .unwrap(),
        manifest
    );
    // The scratch environment owns an extra Rules reference alongside the
    // store. Observe its release even on Unix, where an open file can be unlinked.
    let rules = Arc::downgrade(&env.rules);
    assert_eq!(rules.strong_count(), 2);
    scratch._directory.before_remove = Some(Box::new(move || assert_eq!(rules.strong_count(), 1)));
    drop(scratch);
    assert!(!path.try_exists().unwrap());
    #[cfg(windows)]
    assert!(!spool.try_exists().unwrap());

    // Make copying fail after the destination store has been opened.
    let (&digest, &size) = manifest
        .fields()
        .iter()
        .find(|&(&digest, &size)| digest != nacre_store::zero_hash(size).unwrap())
        .unwrap();
    fs::write(env.store.chunk_path(digest), vec![0; size * 4]).unwrap();
    assert!(matches!(open(), Err(Failure::Pending)));
    assert_eq!(fs::read_dir(&scratch_root).unwrap().count(), 0);
}

#[test]
fn catalog_sync_can_complete_during_scored_preview_replay() {
    use super::super::publication_tests::{FixturePath, Training, mine, stage_empty};
    use std::{env, sync::mpsc, thread};

    let _work = crate::work::test_work();
    let path = FixturePath::new();
    let mut node = path.open();
    let tokenizer = env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer")
        });
    node.env.tokenizer = Some(Arc::new(Tokenizer::load(&tokenizer).unwrap()));
    let training = Training::new(&node);
    let producer = [0x73; 32];
    let input = training.enrollment(&node, producer);
    let mut tip = node.stage(input).unwrap();
    let trial = node.cursors[&tip].trial_at(1).unwrap();
    for _ in 2..trial.heights.b {
        tip = stage_empty(&mut node, tip, producer);
    }
    node.follow([]).unwrap();
    let parent = node.read(Select::Head).unwrap();
    assert_eq!(parent.at().block_id, tip);
    let draw_input = parent.order.draw_input().unwrap();
    let (delay, seed) =
        crate::DelayProof::generate(&draw_input, &parent.entry.state.rules.order).unwrap();
    let seed = seed.hash();
    let view = parent.entry.state.trial_exams[&trial.heights.a]
        .view(exam_trial(trial))
        .unwrap();
    let proof = TrialProof {
        anchor: trial.anchor,
        start: trial.heights.a,
        trial: trial.heights.j,
        draw_height: trial.heights.s,
        draw_block: draw_input.block_id,
        seed,
        delay,
    };
    let (reveal, payloads) = training.reveal(view.draw(seed).unwrap().hash());
    let time = parent.order.median_at(0).unwrap() + 600_000 * trial.heights.b;
    let snapshot = parent.snapshot();
    let (preview, completed) = thread::scope(|scope| {
        struct ClearHook;
        impl Drop for ClearHook {
            fn drop(&mut self) {
                replay::TEMPLATE_JOBS_LOADED.with_borrow_mut(|hook| {
                    hook.take();
                });
            }
        }

        let (jobs_loaded, wait_for_jobs) = mpsc::channel();
        let (synced, wait_for_sync) = mpsc::channel();
        let catalog = &node.source;
        let writer = scope.spawn(move || {
            if wait_for_jobs.recv().is_err() {
                return false;
            }
            if let Ok(mut archive) = catalog.0.try_lock() {
                archive.sync().unwrap();
                synced.send(true).unwrap();
                true
            } else {
                synced.send(false).unwrap();
                catalog.reader().unwrap().sync().unwrap();
                false
            }
        });
        replay::TEMPLATE_JOBS_LOADED.with_borrow_mut(|hook| {
            *hook = Some(Box::new(move || {
                jobs_loaded.send(()).unwrap();
                // Pause replay until the writer has tried to sync the catalog.
                wait_for_sync.recv().unwrap();
            }));
        });
        let clear_hook = ClearHook;
        let preview =
            node.prepare_scored_block(snapshot, producer, time, &proof, &[&reveal], &payloads);
        drop(clear_hook);
        (preview, writer.join().unwrap())
    });
    let (input, bound, key) = preview.unwrap().expect("accepted scored preview");
    assert_eq!(bound, snapshot);
    let input = mine(input, key);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    assert_eq!(node.stage(input).unwrap(), header.id());
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, header.id());
    println!(
        "catalog sync completed during scored replay: {completed}; replay accepted the preview"
    );
    assert!(
        completed,
        "the scored replay held the catalog lock after loading its jobs"
    );
}

#[cfg(test)]
mod why1 {
    //! The producer's landing decision is visible, and the local dry
    //! run reaches the same decision on the same draw.
    use super::super::super::publication_tests::{
        FixturePath, Publisher, Training, mine, replace_cell, stage_empty,
    };
    use super::*;
    use crate::Trial;
    use nacre_exam::Fixture;

    pub(super) const PRODUCER: Hash = [0x73; 32];

    /// A fixture node with one registered fixture edit, advanced to
    /// `head`, and the signed opening on the trial's draw.
    pub(super) struct Registered {
        pub _path: FixturePath,
        pub node: Coordinator<Publisher, Fixture>,
        pub tip: Hash,
        pub trial: Trial,
        pub proof: TrialProof,
        pub reveal: Vec<u8>,
        pub payloads: BTreeMap<Hash, Vec<u8>>,
    }

    fn open(path: &FixturePath) -> Coordinator<Publisher, Fixture> {
        let mut node = path.open();
        let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer")
            });
        node.env.tokenizer = Some(Arc::new(Tokenizer::load(&tokenizer).unwrap()));
        node
    }

    pub(super) fn registered(
        operations: impl FnOnce(&nacre_store::Manifest) -> Vec<nacre_edit::Op>,
        head: impl FnOnce(&Trial) -> u64,
    ) -> Registered {
        let path = FixturePath::new();
        let mut node = open(&path);
        let training = Training::with_operations(&node, operations);
        let input = training.enrollment(&node, PRODUCER);
        let mut tip = node.stage(input).unwrap();
        let trial = node.cursors[&tip].trial_at(1).unwrap();
        let head = head(&trial);
        assert!((trial.heights.s..trial.heights.b).contains(&head));
        for _ in 2..=head {
            tip = stage_empty(&mut node, tip, PRODUCER);
        }
        node.follow([]).unwrap();
        let parent = node.read(Select::Head).unwrap();
        assert_eq!(parent.at().block_id, tip);
        let draw_input = parent.order.draw_input_at(trial.heights.a).unwrap();
        let (delay, seed) =
            crate::DelayProof::generate(&draw_input, &parent.entry.state.rules.order).unwrap();
        let seed = seed.hash();
        let view = parent.entry.state.trial_exams[&trial.heights.a]
            .view(exam_trial(trial))
            .unwrap();
        let proof = TrialProof {
            anchor: trial.anchor,
            start: trial.heights.a,
            trial: trial.heights.j,
            draw_height: trial.heights.s,
            draw_block: draw_input.block_id,
            seed,
            delay,
        };
        let (reveal, payloads) = training.reveal(view.draw(seed).unwrap().hash());
        Registered {
            _path: path,
            node,
            tip,
            trial,
            proof,
            reveal,
            payloads,
        }
    }

    impl Registered {
        pub(super) fn snapshot(&self) -> BranchSnapshot {
            self.node.read(Select::Head).unwrap().snapshot()
        }

        pub(super) fn check(&self) -> TrialCheck {
            self.node
                .check_trial(self.snapshot(), &self.proof, &self.reveal, &self.payloads)
                .unwrap()
        }

        /// Stage empty blocks through the landing parent.
        pub(super) fn advance_to_landing_parent(&mut self) {
            let head = self.node.read(Select::Head).unwrap().at().height;
            for _ in head + 1..self.trial.heights.b {
                self.tip = stage_empty(&mut self.node, self.tip, PRODUCER);
            }
            self.node.follow([]).unwrap();
            let parent = self.node.read(Select::Head).unwrap().at();
            assert_eq!(
                (parent.height + 1, parent.block_id),
                (self.trial.heights.b, self.tip)
            );
        }

        /// The producer's own preview on the landing parent, with every
        /// decision it reports.
        pub(super) fn produce(&self) -> (Option<Template>, Vec<LandingDecision>) {
            let parent = self.node.read(Select::Head).unwrap();
            let time = parent.order.median_at(0).unwrap() + 600_000 * self.trial.heights.b;
            let mut decisions = Vec::new();
            let template = self
                .node
                .prepare_scored_block_explained(
                    parent.snapshot(),
                    PRODUCER,
                    time,
                    &self.proof,
                    &[&self.reveal],
                    &self.payloads,
                    &mut |decision| decisions.push(decision),
                )
                .unwrap();
            (template, decisions)
        }
    }

    /// The landing fixture edit: after token 0 it predicts token 0, and
    /// greedy ID 0 stays the choice on every prefix.
    pub(super) fn landing_edit(m: &nacre_store::Manifest) -> Vec<nacre_edit::Op> {
        vec![
            replace_cell(m, "embed_tokens.weight", &[], 1.0),
            replace_cell(m, "norm.weight", &[], 1.0),
            replace_cell(m, "lm_head.weight", &[], 1.0),
        ]
    }

    /// The landing edit plus, after token 17 only, a small logit for token
    /// 55 through hidden dimension 1. On the fixture draw (token 17, option
    /// 55) is a choice only in one kind 15 row, where 55 is a wrong option
    /// that ties with the correct one on the zero model. The tie now breaks
    /// to 55, so exactly the calibration-correctness guard of kind 15 fails
    /// (margin 0), while the graded kind 15 score itself improves and token
    /// 17 is no loss input.
    pub(super) fn one_guard_edit(m: &nacre_store::Manifest) -> Vec<nacre_edit::Op> {
        vec![
            replace_cell(m, "embed_tokens.weight", &[], 1.0),
            replace_cell(m, "embed_tokens.weight", &[17, 1], 1.0),
            replace_cell(m, "norm.weight", &[], 1.0),
            replace_cell(m, "norm.weight", &[1], 1.0),
            replace_cell(m, "lm_head.weight", &[], 1.0),
            replace_cell(m, "lm_head.weight", &[55, 1], 0.01),
        ]
    }

    /// Run the dry run at the draw block and on the landing parent, then the
    /// producer's own preview. All three must decide the same.
    fn decide(
        operations: fn(&nacre_store::Manifest) -> Vec<nacre_edit::Op>,
    ) -> (Registered, Option<Template>, LandingDecision) {
        let mut run = registered(operations, |trial| trial.heights.s);
        let early = run.check();
        assert!(!early.exact);
        assert_eq!(early.landing, run.trial.heights.b);
        assert_eq!(early.decision.parent.height, run.trial.heights.s);
        run.advance_to_landing_parent();
        let exact = run.check();
        assert!(exact.exact);
        let (template, decisions) = run.produce();
        let [produced] = decisions.as_slice() else {
            panic!("one compared opening: {decisions:?}");
        };
        assert_eq!(produced.parent, run.node.read(Select::Head).unwrap().at());
        assert_eq!(produced.parent.height + 1, run.trial.heights.b);
        assert_eq!(
            &exact.decision, produced,
            "check-trial on the landing parent"
        );
        let early = LandingDecision {
            parent: produced.parent,
            ..early.decision
        };
        assert_eq!(&early, produced, "check-trial at the draw block");
        assert_eq!(template.is_some(), produced.accepted());
        let produced = produced.clone();
        (run, template, produced)
    }

    #[test]
    fn a_landing_edit_shows_every_passed_condition() {
        let _work = crate::work::test_work();
        let (run, template, decision) = decide(landing_edit);
        let (input, _, key) = template.expect("the landing edit lands");
        let header = BlockHeader::decode_exact(&input.header).unwrap();
        assert_eq!(decision.refusal(), None);
        assert_eq!(decision.accepted_gain, Some(header.gain));
        assert!(decision.guards_pass && decision.gain_pass);
        assert_eq!(decision.guards.len(), 29);
        assert!(decision.guards.iter().all(|guard| guard.pass));
        assert_eq!(decision.failed_guards().count(), 0);
        assert!(decision.gain > 0);
        assert_eq!(
            decision.required_gain,
            decision.floor + decision.z_score * u128::from(decision.standard_error)
        );
        assert_eq!((decision.floor, decision.z_score), (4295, 8));
        assert!(u128::from(decision.credited_gain.unwrap()) >= decision.required_gain);
        assert!(decision.accepted_gain.unwrap() >= decision.demand);
        let header_model = header.model;
        assert_eq!(decision.models[1], header_model);
        let rows = decision.tally.wins + decision.tally.losses + decision.tally.ties;
        assert_eq!(rows, nacre_exam::DRAW_ROWS as u64);

        // A follower that rechecks the mined landing accepts it with the
        // same gain: its replay runs the same statistics and guards.
        let path = FixturePath::new();
        let mut follower = open(&path);
        for height in 1..=decision.parent.height {
            let input = run
                .node
                .read(Select::Height(height))
                .unwrap()
                .inputs()
                .unwrap();
            follower.stage(input).unwrap();
        }
        let input = mine(input, key);
        let landed = BlockHeader::decode_exact(&input.header).unwrap().id();
        assert_eq!(follower.stage(input).unwrap(), landed);
        follower.follow([]).unwrap();
        let pin = follower.read(Select::Head).unwrap();
        assert_eq!(pin.at().block_id, landed);
        assert_eq!(pin.header().unwrap().gain, decision.accepted_gain.unwrap());
        assert_eq!(pin.release().point.model, decision.models[1]);
    }

    /// The dry run reads only its pin of the head, so the node goes
    /// on while it scores (here the producer lands the same edit first). The
    /// finished check stays exact only while its parent is still the head.
    #[test]
    fn a_pinned_check_scores_without_the_node_and_reports_against_the_head() {
        let _work = crate::work::test_work();
        let mut run = registered(landing_edit, |trial| trial.heights.s);
        run.advance_to_landing_parent();
        let parent = run.snapshot();
        let mut pin = run.node.pin_landing(parent).unwrap();
        assert_eq!(pin.parent(), parent);
        let (template, decisions) = run.produce();
        let (input, _, key) = template.expect("the landing edit lands");
        let landed = run.node.stage(mine(input, key)).unwrap();
        run.node.follow([]).unwrap();
        let head = run.snapshot();
        assert_eq!(head.head.block_id, landed);
        assert!(matches!(
            run.node
                .check_trial(parent, &run.proof, &run.reveal, &run.payloads),
            Err(Failure::WrongBranch)
        ));

        let checked = pin
            .check_trial(&run.proof, &run.reveal, &run.payloads)
            .unwrap();
        assert_eq!((checked.parent, checked.exact), (parent, true));
        assert_eq!(checked.landing, run.trial.heights.b);
        assert_eq!(
            decisions.as_slice(),
            std::slice::from_ref(&checked.decision)
        );
        assert!(checked.clone().against(parent).exact);
        let reported = checked.against(head);
        assert!(!reported.exact);
        assert_eq!(reported.decision, decisions[0]);
    }

    #[test]
    fn an_edit_that_breaks_one_guard_names_exactly_that_guard() {
        let _work = crate::work::test_work();
        let (_, template, decision) = decide(one_guard_edit);
        assert!(template.is_none());
        assert_eq!(decision.refusal(), Some(LandingRefusal::Guard));
        assert!(!decision.guards_pass);
        let failed: Vec<_> = decision.failed_guards().collect();
        let [guard] = failed.as_slice() else {
            panic!("exactly one failed guard: {failed:?}");
        };
        assert_eq!(
            (guard.guard(), guard.kind, guard.column, guard.margin_name()),
            ("calibration-correctness", 15, 1, "StrictMargin")
        );
        assert_eq!((guard.change(), guard.allowance), (-(1 << 32), 0));
        // Everything else would have let it land.
        assert!(decision.gain_pass && decision.gain > 0);
        assert_eq!(
            decision.guards.iter().filter(|guard| guard.pass).count(),
            28
        );
        assert_eq!(decision.credited_gain, None);
        assert_eq!(decision.accepted_gain, None);
    }
}
