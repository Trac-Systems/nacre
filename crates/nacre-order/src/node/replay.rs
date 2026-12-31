use super::{
    archive::{InputLocation, InspectionReads},
    coordinator::ServiceBranch,
    policy1::{
        bill::{self, Auxiliary, BlockBill, Evaluation, PanelWork},
        landing as active_landing, migration,
        panel_memory::{PanelMemory, ScoreReservation},
        transition::{DecodePath, DecodedBody, intersect_wire},
    },
    retained::RetainedInputs,
    *,
};
use crate::{BlockVersion, CheckedBlock, HeaderEnvelope, log::CheckedBody};
use nacre_codec::Error;
use nacre_ledger::{
    BlockContext, BlockKind, DisputeChecks, ExamChecks, HeightClose, HeightJournal, MinedSibling,
    Outcome, PostVerdict, ScoreTemplate, evidence::Dispatched, verify_mining_score_rows,
};
use nacre_rules::{
    Transition, TransitionOutcome,
    admission::RegistrationStart,
    capacity::{ScoreEnvelope, WireLimits},
};
use std::cell::RefCell;

/// Authenticate the failed-transition commitment against the checked
/// predecessor before using its scheduled candidate for sizing.
pub(super) fn cold_migration_candidate<D>(
    order: &BlockHistory,
    parent: &Snapshot<D>,
    input: &BlockInput,
) -> Result<Hash> {
    let framed = HeaderEnvelope::decode_bounded(&input.header, &parent.rules.order)?;
    let header = framed.fields();
    let active = order.active();
    require(
        header.parent == parent.release.block_id
            && header.parent == order.tip_id()
            && parent.ledger.height().checked_add(1) == Some(header.height)
            && header.network == order.network()
            && header.genesis == order.genesis_id()
            && header.fork == order.fork_at(header.height)
            && header.rules == active.rules
            && header.parameters == active.parameters.hash()
            && header.pool == active.pool
            && header.guards == active.guards
            && header.model == parent.release.point.model
            && header.item_count != 0
            && order.rejection_at(header.height).is_none(),
        "legacy migration predecessor",
    )?;
    BlockVersion::for_parameters(&active.parameters).check(framed.version())?;
    let live = parent.upgrades.due(header.height).ok_or(Failure::Pending)?;
    let entry = parent
        .ledger
        .ledger()
        .proposal(live.row.id)?
        .ok_or(Failure::Pending)?;
    require(
        live.row.status == nacre_rules::ProposalStatus::LockedIn
            && entry.principal == 0
            && entry.proposal.hash() == live.row.id
            && entry.proposal.base == active.rules,
        "locked proposal state",
    )?;
    let transition = Transition {
        proposal: live.row.id,
        artifact: entry.proposal.artifact,
        outcome: TransitionOutcome::Failed,
        rules: active.rules,
        model: parent.release.point.model,
        minimum: parent.ledger.state().minimum,
    };
    let bounds = ReplayBounds::new(order, parent, true)?.body(true);
    Body::check_copy(&input.body, header, bounds.live, framed.version())?;
    let (prefix, _, _) = body::BodyPrefix::read(
        &input.body,
        header,
        &parent.rules,
        &BTreeMap::new(),
        &bounds,
        framed.version(),
    )?;
    require(
        prefix.transition == Some(transition.hash()),
        "activation schedule",
    )?;
    live.capacity_candidate()
        .map(Manifest::model_hash)
        .ok_or(Failure::Pending)
}

struct Posts<'a, D, S> {
    history: &'a ExamHistory<D>,
    source: RefCell<&'a mut S>,
    local_failure: RefCell<Option<Failure>>,
    env: &'a Environment,
}

impl<D, S: CatalogSource> ExamChecks for Posts<'_, D, S> {
    fn duplicate(
        &self,
        original: Hash,
        normalized: Hash,
        tokens: &[u32],
    ) -> std::result::Result<bool, nacre_codec::Error> {
        self.history
            .duplicate(original, normalized, tokens, *self.source.borrow_mut())
            .map_err(|error| {
                let error = self.env.input_error(error.into());
                if error.is_callback_cause() {
                    self.local_failure.borrow_mut().get_or_insert(error);
                }
                nacre_codec::Error::InvalidValue("missing-data")
            })
    }
    fn tokenize(&self, text: &str) -> std::result::Result<Vec<u32>, nacre_codec::Error> {
        self.env
            .tokenizer
            .as_deref()
            .and_then(|t| t.encode(text).ok())
            .ok_or(nacre_codec::Error::InvalidValue("missing-data"))
    }
}

// Settlement calls resolve only after the deposit and work-limit checks.
// Materialize that one target for the existing filing verifier at that point.
pub(super) struct ArchivedFiling<'a, 'budget, D, S> {
    pub archived: &'a RetainedInputs,
    pub lookback: Option<&'a BTreeMap<Hash, &'a BlockInput>>,
    pub reads: &'a mut Vec<InputLocation>,
    /// Journal inspection meters every retained record it opens.
    pub inspection_reads: Option<&'a InspectionReads<'budget>>,
    pub capacity_wait: &'a mut Option<Failure>,
    pub filing: filing::Filing<'a, D, S>,
}

impl<D: Clone, S: CatalogSource> ArchivedFiling<'_, '_, D, S> {
    pub fn execute(
        &mut self,
        journal: &mut HeightJournal<'_>,
        terms: &SettlementParameters,
    ) -> Result<()> {
        let executed = journal.execute_filing(self, terms);
        if let Some(error) = self
            .filing
            .local_failure
            .take()
            .or_else(|| self.capacity_wait.take())
        {
            return Err(error);
        }
        Ok(executed?)
    }
}

impl<D: Clone, S: CatalogSource> DisputeChecks for ArchivedFiling<'_, '_, D, S> {
    fn resolve_compact(
        &mut self,
        compact: nacre_ledger::CompactFiling<'_>,
        path: &nacre_codec::ListProof,
    ) -> std::result::Result<Option<MinedSibling>, nacre_ledger::SettlementError> {
        self.filing.claim = None;
        let result = (|| {
            let filing = &mut self.filing;
            let target = filing::compact_target(
                filing.env,
                filing.order,
                filing.parent,
                filing.replacement,
                compact,
            )?;
            let id = target.block();
            let mut memory = filing.scoring_memory;
            let loaded;
            let input = if let Some(input) = self.lookback.and_then(|batch| batch.get(&id)) {
                *input
            } else {
                memory = memory.reserve(self.archived.load_bytes(&id)?)?;
                loaded = self.archived.load_with_reads(&id, self.inspection_reads)?;
                self.reads.extend(self.archived.locations(&id)?);
                &loaded
            };
            let (claim, sibling) = filing::Claim::read_compact(
                filing.env,
                filing.order,
                filing.parent,
                input,
                target,
                path,
                filing.source,
                memory,
            )?;
            filing.claim = Some(claim);
            Ok(sibling)
        })()
        .map_err(|error| self.filing.env.input_error(error));
        match result {
            Ok(sibling) => Ok(Some(sibling)),
            Err(Failure::MissingData) => Err(Error::InvalidValue("missing-data").into()),
            Err(error) if error.is_pending() || error.is_callback_cause() => {
                self.filing.local_failure = Some(error);
                Err(Error::InvalidValue("missing-data").into())
            }
            Err(Failure::Unsupported) => {
                Err(nacre_ledger::SettlementError::UnsupportedValidSemantics { tag: 55 })
            }
            Err(_) => Ok(None),
        }
    }

    fn resolve(&mut self, proof: &[u8]) -> std::result::Result<Option<MinedSibling>, Error> {
        self.filing.claim = None;
        let Ok((id, item, path)) = filing::read_proof(proof) else {
            return Ok(None);
        };
        if Some(id) == self.filing.replacement || !filing::evidence_bounds(&item, &path) {
            return Ok(None);
        }
        let mut memory = self.filing.scoring_memory;
        let loaded;
        let input = if let Some(input) = self.lookback.and_then(|batch| batch.get(&id)) {
            *input
        } else {
            memory = match self
                .archived
                .load_bytes(&id)
                .and_then(|bytes| memory.reserve(bytes))
            {
                Ok(memory) => memory,
                Err(error) => {
                    *self.capacity_wait = Some(error);
                    return Err(Error::InvalidValue("missing-data"));
                }
            };
            // A local read failure stops the filing instead of judging it.
            let local = |filing: &mut filing::Filing<'_, D, S>, error: Failure| {
                let error = filing.env.input_error(error);
                if error.is_callback_cause() {
                    filing.local_failure = Some(error);
                }
                Error::InvalidValue("missing-data")
            };
            // The in-memory lookback batch above needs no journal charge.
            loaded = match self.archived.load_with_reads(&id, self.inspection_reads) {
                Ok(input) => input,
                Err(error) => return Err(local(&mut self.filing, error)),
            };
            match self.archived.locations(&id) {
                Ok(locations) => self.reads.extend(locations),
                Err(error) => return Err(local(&mut self.filing, error)),
            }
            &loaded
        };
        match filing::Claim::read_with_memory(
            self.filing.env,
            self.filing.order,
            self.filing.parent,
            input,
            proof,
            self.filing.source,
            true,
            memory,
        )
        .map_err(|error| self.filing.env.input_error(error))
        {
            Ok((claim, Some(target))) => {
                self.filing.claim = Some(claim);
                Ok(Some(target))
            }
            Err(error @ Failure::CapacityPending(_)) => {
                *self.capacity_wait = Some(error);
                Err(Error::InvalidValue("missing-data"))
            }
            Err(error) if error.is_callback_cause() => {
                self.filing.local_failure = Some(error);
                Err(Error::InvalidValue("missing-data"))
            }
            Err(Failure::Pending) => Err(Error::InvalidValue("missing-data")),
            Err(Failure::Unsupported) => Err(Error::InvalidValue("unsupported rules")),
            Ok((_, None)) | Err(_) => Ok(None),
        }
    }

    fn target_terms(&self) -> Option<SettlementParameters> {
        self.filing.target_terms()
    }

    fn mismatch(
        &mut self,
        target: &MinedSibling,
        proof: &[u8],
    ) -> std::result::Result<bool, Error> {
        self.filing.mismatch(target, proof, self.capacity_wait)
    }
}

pub(super) struct Candidate<D> {
    pub block: CheckedBlock,
    pub state: Snapshot<D>,
    pub panel: Option<Panel>,
    pub verdict: Option<(Hash, usize, Verdict)>,
    pub filing_inputs: Vec<InputLocation>,
    pub proposal_count: u64,
    pub auxiliary_check_work: u128,
    pub detached: upgrade::DetachedInputs,
}

pub(super) struct TemplateFields<'a> {
    pub active: &'a crate::ActiveRules,
    pub time_ms: u64,
    pub parameters: Hash,
    pub items: Option<(u64, Hash)>,
    pub improving: bool,
    pub parent_improvements: u64,
    pub body: &'a [u8],
    pub package_bytes: u64,
    pub part_root: Hash,
    pub bond: u128,
    pub grant: Option<Hash>,
}

pub(super) fn preview_template(
    order: &BlockHistory,
    journal: &HeightJournal<'_>,
    close: HeightClose<'_>,
    fields: TemplateFields<'_>,
) -> Result<ScoreTemplate> {
    let active = fields.active;
    let roots = journal.transaction_roots();
    Ok(ScoreTemplate {
        version: BlockVersion::for_parameters(&active.parameters) as u16,
        network: order.network(),
        fork: active.fork,
        genesis: order.genesis_id(),
        height: journal.height(),
        parent: order.tip_id(),
        time_ms: fields.time_ms,
        work: order.next_work()?,
        producer: close.producer,
        rules: active.rules,
        parameters: fields.parameters,
        pool: active.pool,
        guards: active.guards,
        model: close.model,
        state: journal
            .preview_state_with_mining(close, fields.grant)?
            .hash(),
        tx_count: roots.count,
        tx_root: roots.transactions,
        witness_root: roots.witnesses,
        receipt_root: roots.receipts,
        item_count: fields.items.map_or(0, |(count, _)| count),
        item_root: fields
            .items
            .map_or_else(|| h(HashContext::MerkleEmpty, &[]), |(_, root)| root),
        gain: close.gain,
        last_target: if fields.improving {
            order.demand()?
        } else {
            order.last_target()
        },
        improvements: fields
            .parent_improvements
            .checked_add(u64::from(fields.improving))
            .ok_or(Failure::Invalid("improvement count overflow"))?,
        body_id: h(HashContext::BlockBody, fields.body),
        package_bytes: fields.package_bytes,
        part_root: fields.part_root,
        bond: fields.bond,
    })
}

pub(super) fn exam_closing_start(height: u64, rules: &Rules) -> Option<u64> {
    height.checked_sub(rules.order.get("RegisterBlocks") + rules.order.exam_delay())
}

pub(super) fn close_exam_view<D: Clone>(
    window: &Window,
    exams: &mut ExamHistory<D>,
    openings: &mut BTreeMap<Hash, Opened>,
    journal: &mut HeightJournal<'_>,
) -> Result<Arc<ExamHistory<D>>> {
    let start = window.attempt.start;
    let agreed = journal.exam_openings_at(start);
    if let Some(frozen) = window.outcome() {
        frozen.rebuild_view(exams, agreed, |id| Ok(lookup(openings, id)))?;
    } else {
        exams.record_view(window.exam_trial(), agreed, |id| Ok(lookup(openings, id)))?;
    }
    let view = Arc::new(exams.clone());
    for id in agreed {
        openings.remove(id);
    }
    journal.discard_exam_view(start);
    exams.archive_views();
    Ok(view)
}

#[cfg(test)]
thread_local! {
    pub(super) static TEMPLATE_JOBS_LOADED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    /// Some(_) asks replay to record the header core it derives for a test
    /// body and stop as Pending, before comparing the header commitments.
    pub(super) static DERIVED_HEADER: std::cell::RefCell<Option<Vec<u8>>> =
        const { std::cell::RefCell::new(None) };
}

/// What a replay checks. Templates stop before the nonce-dependent checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TemplateCheck {
    Block,
    Ordinary,
    Scored,
    Activation,
}

pub(super) struct ReplayBounds {
    pub starts: BTreeMap<u64, RegistrationStart>,
    landing: Option<(Trial, RegistrationStart)>,
    live_capacity: Exponents,
    landing_capacity: Option<Exponents>,
    promised_bounty: u128,
    pub live_limits: WireLimits,
    landing_limits: Option<WireLimits>,
    landing_score: ScoreEnvelope,
}

impl ReplayBounds {
    pub(super) fn new<D>(
        order: &BlockHistory,
        parent: &Snapshot<D>,
        transitioning: bool,
    ) -> Result<Self> {
        let landing = if transitioning {
            None
        } else {
            order.landing()?
        };
        let starts: BTreeMap<_, _> = if transitioning {
            BTreeMap::new()
        } else {
            order
                .registrations()?
                .into_iter()
                .map(|(trial, terms)| (trial.heights.a, terms))
                .collect()
        };
        let live_capacity = parent.capacity.exponents();
        require(live_capacity == order.live_capacity(), "branch capacity")?;
        let landing_capacity = landing.map(|(_, start)| live_capacity.landing(start.frozen));
        let height = order
            .height()
            .checked_add(1)
            .ok_or(Failure::Invalid("height"))?;
        let promised_bounty = parent.ledger.ledger().promised_bounty_work(height)?;
        let landing_score = score_envelope(
            parent,
            live_capacity,
            landing_capacity.unwrap_or(live_capacity),
            promised_bounty,
        )?;
        let capacity_rules = parent.rules.order.capacity();
        let wire_limits = |effective| {
            capacity_rules.wire_limits(
                effective,
                starts.values().map(|start| start.frozen.registration),
            )
        };
        let live_limits = wire_limits(live_capacity);
        let landing_limits = landing_capacity.map(wire_limits);
        Ok(Self {
            starts,
            landing,
            live_capacity,
            landing_capacity,
            promised_bounty,
            live_limits,
            landing_limits,
            landing_score,
        })
    }

    pub(super) fn body(&self, migration: bool) -> body::BodyBounds {
        body::BodyBounds {
            live: self.live_limits,
            landing: self.landing_limits,
            max_edits: self.landing_score.slots.max(1),
            migration,
        }
    }
}

pub(super) fn score_envelope<D>(
    parent: &Snapshot<D>,
    live: Exponents,
    effective: Exponents,
    promised_bounty: u128,
) -> Result<ScoreEnvelope> {
    Ok(parent.parent_delivery.envelope(
        parent.rules.order.capacity().score_unit,
        live,
        effective,
        parent.service_price(&parent.rules)?,
        promised_bounty,
    )?)
}

impl Environment {
    pub(super) fn verify_exam_candidate<D, S: CatalogSource>(
        &self,
        exams: &ExamHistory<D>,
        source: &mut S,
        ledger: &Ledger,
        candidate: &nacre_ledger::ExamOpen,
    ) -> Result<bool> {
        let posts = Posts {
            history: exams,
            source: RefCell::new(source),
            local_failure: RefCell::new(None),
            env: self,
        };
        let result = candidate.verify(ledger, &posts);
        if let Some(error) = posts.local_failure.into_inner() {
            return Err(error);
        }
        result.map_err(Failure::from)
    }

    pub(super) fn execute_open<D, S: CatalogSource>(
        &self,
        journal: &mut HeightJournal<'_>,
        exams: &ExamHistory<D>,
        source: &mut S,
    ) -> Result<()> {
        let posts = Posts {
            history: exams,
            source: RefCell::new(source),
            local_failure: RefCell::new(None),
            env: self,
        };
        let result = journal.execute_open(&posts);
        if let Some(error) = posts.local_failure.into_inner() {
            return Err(error);
        }
        result.map_err(Failure::from)
    }

    /// Resolve the configured rejection from this precise predecessor,
    /// before parsing any authority. No unsigned activation overrides.
    pub fn domain<D>(
        &self,
        order: &BlockHistory,
        parent: &Snapshot<D>,
    ) -> Result<(Net, Option<Hash>)> {
        let height = order
            .height()
            .checked_add(1)
            .ok_or(Failure::Invalid("height"))?;
        let net = Net::new(order.network(), order.fork_at(height))
            .map_err(|_| Failure::Invalid("domain"))?;
        let transition = order.rejection_at(height).map(|split| {
            Transition {
                proposal: split.proposal,
                artifact: split.artifact,
                outcome: TransitionOutcome::Rejected,
                rules: order.active().rules,
                model: parent.release.point.model,
                minimum: parent.ledger.state().minimum,
            }
            .hash()
        });
        Ok((net, transition))
    }

    /// Build a private candidate. No entry or work sum is installed here.
    /// The caller must complete the local check before promoting this exact ID.
    #[allow(clippy::too_many_arguments)]
    pub fn replay<D: Clone, S: CatalogSource>(
        &self,
        history: &ServiceBranch<'_, D>,
        parent: &Snapshot<D>,
        input: &BlockInput,
        source: &mut S,
        inputs: &RetainedInputs,
        reads: Option<&InspectionReads<'_>>,
        scoring_memory: capacity::MemoryAllowance,
    ) -> Result<Candidate<D>> {
        self.replay_inner(
            history,
            parent,
            input,
            source,
            inputs,
            TemplateCheck::Block,
            reads,
            scoring_memory,
            None,
        )?
        .ok_or(Failure::Invalid("missing checked block"))
    }

    pub(super) fn check_scored_template<D: Clone, S: CatalogSource>(
        &self,
        history: &ServiceBranch<'_, D>,
        parent: &Snapshot<D>,
        input: &BlockInput,
        source: &mut S,
    ) -> Result<()> {
        self.replay_inner(
            history,
            parent,
            input,
            source,
            &RetainedInputs::default(),
            TemplateCheck::Scored,
            None,
            capacity::MemoryAllowance::sample(self.capacity_source.as_ref())?,
            None,
        )?;
        Ok(())
    }

    /// Check the exact proposed keyless bytes up to the nonce-dependent order checks.
    /// The caller supplies a private model store, so replay can be discarded.
    pub(super) fn check_scored_template_with_progress<D: Clone, S: CatalogSource>(
        &self,
        history: &ServiceBranch<'_, D>,
        parent: &Snapshot<D>,
        input: &BlockInput,
        source: &mut S,
        progress: &mut dyn FnMut(bool) -> Result<()>,
    ) -> Result<()> {
        self.replay_inner(
            history,
            parent,
            input,
            source,
            &RetainedInputs::default(),
            TemplateCheck::Scored,
            None,
            capacity::MemoryAllowance::sample(self.capacity_source.as_ref())?,
            Some(progress),
        )?;
        Ok(())
    }

    /// Check exact keyless ordinary bytes, including every registration and
    /// transaction effect, up to the nonce-dependent order checks.
    pub(super) fn check_ordinary_template<D: Clone, S: CatalogSource>(
        &self,
        history: &ServiceBranch<'_, D>,
        parent: &Snapshot<D>,
        input: &BlockInput,
        source: &mut S,
        inputs: &RetainedInputs,
    ) -> Result<()> {
        self.replay_inner(
            history,
            parent,
            input,
            source,
            inputs,
            TemplateCheck::Ordinary,
            None,
            capacity::MemoryAllowance::sample(self.capacity_source.as_ref())?,
            None,
        )?;
        Ok(())
    }

    pub(super) fn check_activation_template<D: Clone, S: CatalogSource>(
        &self,
        history: &ServiceBranch<'_, D>,
        parent: &Snapshot<D>,
        input: &BlockInput,
        source: &mut S,
        inputs: &RetainedInputs,
    ) -> Result<()> {
        self.replay_inner(
            history,
            parent,
            input,
            source,
            inputs,
            TemplateCheck::Activation,
            None,
            capacity::MemoryAllowance::sample(self.capacity_source.as_ref())?,
            None,
        )?;
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit replay inputs and template observations"
    )]
    fn replay_inner<D: Clone, S: CatalogSource>(
        &self,
        history: &ServiceBranch<'_, D>,
        parent: &Snapshot<D>,
        input: &BlockInput,
        source: &mut S,
        inputs: &RetainedInputs,
        template: TemplateCheck,
        reads: Option<&InspectionReads<'_>>,
        scoring_memory: capacity::MemoryAllowance,
        mut progress: Option<&mut dyn FnMut(bool) -> Result<()>>,
    ) -> Result<Option<Candidate<D>>> {
        let order = history.order;
        let old = &parent.rules;
        let (net, _) = self.domain(order, parent)?;
        let framed = HeaderEnvelope::decode_bounded(&input.header, &old.order)?;
        let header = framed.fields();
        require(
            header.parent == parent.release.block_id
                && parent.ledger.height().checked_add(1) == Some(header.height)
                && parent.release.block_id == order.tip_id()
                && header.network == net.network_id()
                && header.genesis == order.genesis_id()
                && header.fork == net.fork_id(),
            "wrong-branch",
        )?;
        let height = header.height;
        let activating = parent.upgrades.due(height);
        let transitioning = activating.is_some() || order.rejection_at(height).is_some();
        // A founding standalone repair lands with zero gain and one
        // comparison; its header shape is checked with the body.
        let landing_header = header.gain > 0
            || (!transitioning && old.terms.safety().is_some() && header.item_count != 0);
        match template {
            TemplateCheck::Block => {}
            TemplateCheck::Activation => {
                require(
                    transitioning
                        && header.gain == 0
                        && header.bond == 0
                        && header.score_auth.is_none()
                        && header.nonce == 0,
                    "activation template shape",
                )?;
            }
            TemplateCheck::Ordinary => {
                require(
                    !transitioning
                        && header.gain == 0
                        && header.bond == 0
                        && header.score_auth.is_none()
                        && header.nonce == 0
                        && header.item_count == 0,
                    "ordinary template shape",
                )?;
                order.check_ordinary_template(header, framed.version(), None)?;
            }
            // A scored template checks its work key after the body, in the
            // same order as the mined replay.
            TemplateCheck::Scored => {
                require(
                    !transitioning
                        && landing_header
                        && header.bond == 0
                        && header.score_auth.is_none()
                        && header.nonce == 0
                        && if framed.version() == BlockVersion::Prepared {
                            header.item_count
                                == old
                                    .terms
                                    .founding_rows()
                                    .unwrap_or(crate::wire::ROWS_PER_COMPARISON)
                        } else {
                            header.item_count > 0
                        },
                    "scored template shape",
                )?;
            }
        }
        let mut bounds = ReplayBounds::new(order, parent, transitioning)?;
        let live_capacity = bounds.live_capacity;
        let promised_bounty = bounds.promised_bounty;
        let landing = bounds.landing;
        let live_limits = bounds.live_limits;
        let supplied_limits = if landing_header {
            bounds.landing_limits.unwrap_or(live_limits)
        } else {
            live_limits
        };
        let (decoded, mut activation, path, effective, mut envelope, checked_package_parts, staged) =
            input.check_supplied_with(header, live_limits, supplied_limits, || {
                Body::check_copy(&input.body, header, live_limits, framed.version())?;
                let checked_work = if template == TemplateCheck::Block
                    && transitioning
                    && framed.version() == BlockVersion::Prepared
                {
                    Some(order.check_work_before_activation(header)?)
                } else {
                    None
                };
                let prepared = if transitioning {
                    self.prepare_activation(order, parent, net, source)?
                } else {
                    None
                };
                let path = DecodePath::select(
                    &framed,
                    order.active(),
                    old,
                    prepared.as_ref(),
                    net.fork_id(),
                )?;
                if template == TemplateCheck::Activation {
                    order.check_transition_template(header, framed.version(), &path.active)?;
                }
                // Bind active work and row framing to the start's frozen
                // schedule. Idle and transition blocks have no regular Draw.
                let schedule = if framed.version() == BlockVersion::Active
                    && header.gain != 0
                    && !transitioning
                {
                    let (trial, _) = landing.ok_or(Failure::Invalid("no landing"))?;
                    let window = parent
                        .windows
                        .get(&trial.heights.a)
                        .ok_or(Failure::Pending)?;
                    let frozen = window
                        .outcome()
                        .ok_or(Failure::Invalid("active landing schedule"))?;
                    let manifest = self
                        .store
                        .read_manifest(parent.release.point.model)
                        .map_err(|error| self.store_error(error))?;
                    (_, bounds.landing_score) = window.landing_limits(
                        parent,
                        &manifest,
                        promised_bounty,
                        bounds.landing_score,
                    )?;
                    Some(frozen.schedule())
                } else {
                    None
                };
                let active_stage = if framed.version() == BlockVersion::Active
                    && template == TemplateCheck::Block
                {
                    Some(order.stage_envelope(
                        framed.clone(),
                        transitioning.then(|| path.active.clone()),
                        schedule,
                    )?)
                } else {
                    None
                };
                let mut body_bounds = bounds.body(path.migration);
                let live = path.rules.order.capacity().wire_limits(
                    live_capacity,
                    bounds
                        .starts
                        .values()
                        .map(|start| start.frozen.registration),
                );
                let live = intersect_wire(live_limits, live);
                body_bounds.live = live;
                path.check_body_bounds(&input.body, &framed, live)?;
                let safety_migration = prepared
                    .as_ref()
                    .and_then(|activation| activation.comparison.as_ref())
                    .is_some_and(|comparison| comparison.draw.is_safety());
                let decoded = if safety_migration {
                    DecodedBody::Contextual(policy1::row::ContextualBody::read(
                        &input.body,
                        &framed,
                        &path.rules,
                        &bounds.starts,
                        body_bounds,
                    )?)
                } else {
                    path.decode_body(&input.body, &framed, &bounds.starts, body_bounds)?
                };
                let (mut decoded, wide_migration, active_rows) = match decoded {
                    DecodedBody::Framed(body) => (body, None, None),
                    DecodedBody::Contextual(body) if path.migration => {
                        let (body, rows) = migration::split_body(body);
                        (body, Some(rows), None)
                    }
                    DecodedBody::Contextual(body) => {
                        active_landing::check_span(&body, schedule)?;
                        let (body, rows) = migration::split_body(body);
                        (body, None, Some(rows))
                    }
                };
                let (effective, envelope, limits) = if decoded.improvement.is_some() {
                    (
                        bounds.landing_capacity.expect("checked landing"),
                        bounds.landing_score,
                        bounds.landing_limits.expect("checked landing"),
                    )
                } else {
                    (
                        live_capacity,
                        score_envelope(parent, live_capacity, live_capacity, promised_bounty)?,
                        live,
                    )
                };
                // A listed page keeps one live PayloadBudget beside the
                // landing minimum of the edits.
                let parts =
                    decoded.check_package(input, header, body::PackageLimits::new(limits, live))?;
                let activation = prepared
                    .map(|p| {
                        let rows = match wide_migration {
                            Some(raw) => migration::Rows::Wide(raw, &framed),
                            None => migration::Rows::Prepared(&mut decoded.items),
                        };
                        self.complete_activation(parent, header, rows, p)
                    })
                    .transpose()?;
                path.confirm(
                    activation.as_ref().map(|a| &a.transition),
                    decoded.transition,
                )?;
                require(
                    activation.is_none() || decoded.items.is_empty(),
                    "unexpected migration items",
                )?;
                let staged = if template == TemplateCheck::Ordinary {
                    require(
                        decoded.improvement.is_none(),
                        "ordinary template improvement",
                    )?;
                    None
                } else if template == TemplateCheck::Scored {
                    let shape =
                        order.check_ordinary_template(header, framed.version(), schedule)?;
                    require(decoded.registrations.is_empty(), "template registrations")?;
                    let improvement = decoded
                        .improvement
                        .as_ref()
                        .ok_or(Failure::Invalid("no landing"))?;
                    if improvement.repair {
                        require(
                            header.gain == 0 && shape.comparisons() == 1,
                            "standalone repair shape",
                        )?;
                        order.verify_trial(&improvement.trial)?;
                    } else {
                        let gains: Vec<_> =
                            improvement.edits.iter().map(|edit| edit.gain).collect();
                        order.check_improvement_shape(header, &improvement.trial, &gains, shape)?;
                    }
                    None
                } else if template == TemplateCheck::Activation {
                    None
                } else if let Some(work) = checked_work {
                    Some(work.stage(activation.as_ref().map(|_| path.active.clone()))?)
                } else if active_stage.is_some() {
                    active_stage
                } else {
                    // A founding scheduled height stages under its
                    // transition's rules.
                    Some(order.stage_envelope(
                        framed.clone(),
                        transitioning.then(|| path.active.clone()),
                        None,
                    )?)
                };
                Ok((
                    (decoded, active_rows),
                    activation,
                    path,
                    effective,
                    envelope,
                    parts,
                    staged,
                ))
            })?;
        let (decoded, active_rows) = decoded;

        let Body {
            registrations,
            txs,
            transition: _,
            improvement,
            items,
            item_wire_len,
            coverage,
        } = decoded;
        let selected = activation.as_mut().and_then(|a| a.selected.take());
        let DecodePath { active, rules, .. } = path;
        if selected.is_some() {
            let successor = parent.parent_delivery.envelope(
                rules.order.capacity().score_unit,
                live_capacity,
                effective,
                parent.service_price(&rules)?,
                promised_bounty,
            )?;
            envelope.live = envelope.live.min(successor.live);
        }
        let id = staged
            .as_ref()
            .map_or_else(|| framed.id(), |block| block.id());
        // A coverage page's supplement is carried under its target model.
        let requested: BTreeSet<_> = improvement
            .iter()
            .flat_map(|u| u.edits.iter().map(|edit| edit.opening.payload))
            .chain(coverage.as_ref().map(|page| page.model))
            .collect();
        require(
            input.payloads.keys().all(|id| requested.contains(id)),
            "unreferenced payload",
        )?;

        let mut windows = parent.windows.clone();
        let mut trial_exams = parent.trial_exams.clone();
        let mut exams = parent.exams.clone();
        let mut openings = parent.openings.clone();
        let opening = if activation.is_none() {
            Some(order.opening()?)
        } else {
            None
        };
        let kind = if activation.is_some() {
            retire_openings(
                &parent.windows,
                parent.ledger.ledger(),
                &parent.openings,
                &mut exams,
                height,
            )?;
            windows.clear();
            trial_exams.clear();
            exams.archive_views();
            openings.clear();
            if let Some(selected) = selected {
                exams
                    .activate(height, selected.catalog, source)
                    .map_err(|error| self.input_error(error.into()))?;
            }
            BlockKind::Activation {
                migration: activation.as_ref().is_some_and(|a| a.panel.is_some()),
            }
        } else if let Some(u) = &improvement {
            let (trial, _) = landing.ok_or(Failure::Invalid("no landing"))?;
            let start = windows.get(&trial.heights.a).ok_or(Failure::Pending)?;
            let (attempt, start_root) = (attempt(net, trial), start.snapshot.root());
            if u.repair {
                BlockKind::StandaloneRepair {
                    attempt,
                    start_root,
                }
            } else {
                BlockKind::Improvement {
                    attempt,
                    start_root,
                }
            }
        } else {
            BlockKind::Ordinary(attempt(net, opening.expect("ordinary opening").0))
        };

        // This block remains private until its rows, monetary effects, and
        // all detached bytes have passed verification.
        let has_transition = activation.is_some();
        let checked_body = || {
            if let Some(u) = improvement.as_ref().filter(|u| u.repair) {
                CheckedBody::Repair {
                    trial: u.trial.clone(),
                }
            } else if let Some(u) = &improvement {
                CheckedBody::Improvement {
                    trial: u.trial.clone(),
                    gains: u.edits.iter().map(|e| e.gain).collect(),
                }
            } else if has_transition {
                CheckedBody::Transition
            } else {
                CheckedBody::Ordinary
            }
        };
        let block = if framed.version() == BlockVersion::Active {
            if let Some(improvement) = &improvement {
                order.verify_trial(&improvement.trial)?;
            }
            None
        } else if let Some(staged) = &staged {
            Some(order.check_body(staged, checked_body())?)
        } else {
            // Templates checked their header and body shape without staging work.
            None
        };
        let mut journal = parent.ledger.begin_staggered_height_with_upgrades(
            &rules.terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent: order.tip_id(),
                pool: active.pool,
                kind,
            },
            opening.map(|(trial, _)| attempt(net, trial)),
            activating.map(|live| live.row.id),
            parent.upgrades.retiring(),
        )?;
        let mut upgrades = parent.upgrades.clone();
        upgrades.starts(height);
        if let Some(activation) = &activation {
            activation.apply(&mut journal, &mut upgrades, activating, &rules)?;
        }
        if let Some((trial, terms)) = opening {
            let window =
                Window::open(order, parent, net, trial, terms, journal.effective_parent())?;
            windows.insert(height, Arc::new(window));
        }
        let (mut live_registrations, registered) = if registrations.is_empty() {
            (parent.live_registrations.clone(), Vec::new())
        } else {
            Window::enroll(
                self,
                &rules,
                header,
                &mut windows,
                nacre_rules::admission::EnrollmentContext {
                    height,
                    last_transition: order.last_transition(),
                    starts: &bounds.starts,
                },
                &registrations,
                &parent.live_registrations,
                &mut journal,
            )?
        };

        let mut minimum = parent.ledger.state().minimum;
        let mut model = parent.release.point.model;
        let mut applied = None;
        let mut panel = None;
        let mut landing_draw = None;
        if let Some(a) = &mut activation {
            model = a.transition.model;
            minimum = a.transition.minimum;
            panel = a.panel.take();
        }
        // The installed baseline before edits: P.model, or the resolved
        // model after a scheduled outcome.
        let baseline = model;
        // Every founding child must pass each post-Tx permanent test; that
        // check runs after the transactions below.
        let founding = rules.terms.safety().is_some();
        if let Some(u) = &improvement {
            let (trial, _) = landing.ok_or(Failure::Invalid("no landing"))?;
            let view = trial_exams
                .get(&trial.heights.a)
                .and_then(|history| history.view(exam_trial(trial)))
                .ok_or(Failure::Pending)?;
            let window = windows.get(&trial.heights.a).ok_or(Failure::Pending)?;
            if template == TemplateCheck::Scored
                && let (Some(raw), Some(outcome)) = (active_rows, window.outcome())
            {
                let panel = PanelMemory::new(
                    raw.len() as u128,
                    header.item_count,
                    Some(outcome.schedule()),
                );
                scoring_memory
                    .reserve_scoring(ScoreReservation::TemplateRows, panel.retained)?
                    .reserve_scoring(ScoreReservation::TemplateScan, panel.scan)?;
            }
            let draw = window.draw(view, u.trial.seed)?;
            let checked_draw = window.check_draw(order, u, view.view().hash(), draw.hash())?;
            let jobs =
                items::load_jobs(&draw, view, source).map_err(|error| self.input_error(error))?;
            #[cfg(test)]
            if template != TemplateCheck::Block
                && let Some(loaded) = TEMPLATE_JOBS_LOADED.with_borrow_mut(Option::take)
            {
                loaded();
            }
            let result = window.apply(
                regular::Landing {
                    env: self,
                    parent,
                    live: &live_registrations,
                    input,
                    improvement: u,
                    effective,
                    envelope,
                    draw: checked_draw,
                    through: None,
                    signal_mask: upgrade::signal_mask(
                        &window.started,
                        &upgrades.started_at(height),
                    ),
                },
                &mut journal,
                |manifest| items::panel_cost(manifest, &jobs, draw.is_safety()),
            )?;
            let rows = if let Some(raw) = active_rows {
                let schedule = draw
                    .schedule()
                    .ok_or(Failure::Invalid("active Draw schedule"))?;
                let endpoint_work = result
                    .models
                    .iter()
                    .map(|manifest| {
                        active_landing::endpoint_work(manifest, &jobs, &rules, schedule, effective)
                    })
                    .collect::<Result<Vec<_>>>()?;
                envelope.check_work(result.charge.work, 0)?;
                let checked = active_landing::ActiveRows::check(
                    &draw,
                    &jobs,
                    &result,
                    &u.edits,
                    raw,
                    &framed,
                    self,
                    &rules.order,
                    parent.ledger.state().minimum,
                    order.demand()?,
                    scoring_memory,
                )?;
                require(!u.repair, "active standalone repair")?;
                Panel::active_regular(checked, jobs, &result, &u.edits, endpoint_work)?
            } else {
                // A start frozen under policy 1 lands only with its row range.
                require(window.outcome().is_none(), "landing block version")?;
                let mut rows = Panel::build(
                    &draw,
                    jobs,
                    result.models.clone(),
                    items,
                    header,
                    self.tokenizer.as_deref(),
                )?;
                rows.check(&u.edits, result.charge.positions, &rules.order, u.repair)?;
                require(rows.work == result.charge.work, "regular work")?;
                rows
            };
            model = result.prefix.manifest().model_hash();
            minimum = result.prefix.minimum();
            landing_draw = Some(draw.hash());
            panel = Some(rows);
            applied = Some(result);
        }

        let charge = applied.as_ref().map_or(Default::default(), |a| a.charge);
        let migration_charge = activation.as_ref().map_or(Default::default(), |a| a.charge);
        let mut regular = PanelWork::default();
        let mut migration = PanelWork::default();
        if let Some(rows) = &panel {
            let work = if applied.is_some() {
                regular = rows.production_bill(charge.positions)?;
                regular
            } else {
                migration = rows.production_bill(migration_charge.positions()?)?;
                migration
            };
            require(work.total() == rows.work, "panel work accounting")?;
        }
        let mut bill = BlockBill::new(envelope, regular, migration)?;
        if let Some(outcome) = activation.as_ref().and_then(|a| a.founding.as_ref()) {
            let work = match outcome {
                upgrade::founding::Outcome::Failed => 0,
                upgrade::founding::Outcome::MeasuredFailure { work }
                | upgrade::founding::Outcome::Installed { work, .. } => *work,
            };
            // Every validator executes the measured tests itself.
            bill.charge(Auxiliary::MigrationTests, Evaluation { work, check: work })?;
        }
        let mut verdict = None;
        let mut filing_inputs = Vec::new();
        let mut attempted = upgrade::Attempted::with_reads(&rules.order, reads.cloned());
        let mut catalogs =
            upgrade::Catalogs::with_reads(&rules.order, reads.cloned()).with_memory(scoring_memory);
        for (i, tx) in txs.iter().enumerate() {
            let request = tx.request(net, parent.ledger.state().base_rate);
            let included = journal.include_transaction(&request)?;
            match included.action_tags() {
                [42 | 43] => journal.execute_mining_grant()?,
                [55] => {
                    let mut capacity_wait = None;
                    let mut filing = ArchivedFiling {
                        archived: inputs,
                        lookback: history.lookback,
                        reads: &mut filing_inputs,
                        inspection_reads: reads,
                        capacity_wait: &mut capacity_wait,
                        filing: filing::Filing {
                            scoring_memory,
                            env: self,
                            order,
                            parent,
                            source,
                            replacement: Some(id),
                            work: 0,
                            budget: bill.remaining(),
                            check_work: 0,
                            claim: None,
                            verdict: None,
                            local_failure: None,
                        },
                    };
                    filing.execute(&mut journal, &old.terms)?;
                    bill.charge(
                        Auxiliary::ScoreDispute,
                        Evaluation {
                            work: filing.filing.work,
                            check: filing.filing.check_work,
                        },
                    )?;
                    verdict = filing.filing.verdict;
                }
                [53] => {
                    let available = bill.remaining();
                    let mut capacity_wait = None;
                    let execute = |store: &Store| {
                        journal.execute_provider_dispute_with_check(
                            history,
                            store,
                            available,
                            |manifest| {
                                capacity::provider_scoring_memory(manifest)
                                    .and_then(|bytes| scoring_memory.check(bytes))
                                    .map_err(|error| {
                                        capacity_wait = Some(error);
                                        Error::InvalidValue("missing-data")
                                    })
                            },
                        )
                    };
                    let result = replay_descriptors!(
                        "provider model read",
                        self.store.with_preserved_read_io(execute)
                    )
                    .map_err(|error| self.input_error(error.into()))?;
                    if let Some(error) = capacity_wait {
                        return Err(error);
                    }
                    let (work, checks) = result?;
                    bill.charge(
                        Auxiliary::ProviderDispute,
                        Evaluation {
                            work,
                            check: checks,
                        },
                    )?;
                }
                [56] => journal.execute_seal()?,
                [58 | 59] => {
                    let filings = safety::block::BlockFilings {
                        env: self,
                        branch: history,
                        inputs,
                        parent,
                        baseline,
                        net: (net.network_id(), net.fork_id()),
                    };
                    let earlier: Vec<&[u8]> = txs[..i].iter().map(|tx| tx.wire).collect();
                    let filed = filings.dispatch(
                        &mut journal,
                        tx,
                        &earlier,
                        rules.policy_at(parent.ledger.state().base_rate)?,
                        bill.remaining(),
                    )?;
                    match filed.dispatched {
                        // The performed 59 jobs are mandatory local checks.
                        Dispatched::Done(_) => bill.charge(
                            Auxiliary::Safety,
                            Evaluation {
                                work: filed.work,
                                check: filed.work,
                            },
                        )?,
                        Dispatched::Pending => return Err(Failure::Pending),
                        Dispatched::Retry => return Err(Failure::MissingData),
                        // A listed excess over the block limits is invalid.
                        Dispatched::Unselectable => {
                            return Err(Failure::Invalid("safety job capacity"));
                        }
                    }
                }
                [57] => {
                    self.execute_open(&mut journal, &exams, source)?;
                    if journal.receipts()[i].outcome == Outcome::Opened(PostVerdict::Agreement) {
                        openings.insert(
                            included.id(),
                            Opened {
                                height,
                                index: i as u32,
                                tx: tx.core.to_vec(),
                                tx_version: included.policy().transaction_version(),
                            },
                        );
                    }
                }
                _ => {
                    let mut checks = bounty::Checks {
                        env: self,
                        order,
                        budget: 0,
                        work: 0,
                        local: 0,
                        local_failure: None,
                    };
                    let result = ProposalContext {
                        env: self,
                        order,
                        parent,
                        rules: &rules,
                        active_rules: active.rules,
                        exams: &exams,
                        windows: &windows,
                        openings: &openings,
                        model: baseline,
                    }
                    .execute(
                        &mut journal,
                        &mut upgrades,
                        source,
                        &mut attempted,
                        &mut catalogs,
                        &BTreeMap::new(),
                        |contract, test| {
                            checks.evaluate_in_block(contract, test, &mut bill, scoring_memory)
                        },
                        envelope.live,
                    );
                    if let Some(error) = checks.local_failure {
                        return Err(error);
                    }
                    result?;
                }
            }
        }
        self.upgrade_objects.measure_attempts(&attempted);
        // The optional coverage page is checked before the edit sequence,
        // on the post-Tx roster and the parent coverage.
        if let Some(page) = &coverage {
            require(founding && activation.is_none(), "coverage page height")?;
            let raw = input.payloads.get(&page.model).ok_or(Failure::Pending)?;
            let parent_model = self
                .store
                .read_manifest(parent.release.point.model)
                .map_err(|error| self.store_error(error))?;
            let chunks = rules.order.capacity().chunk_limits(live_capacity);
            let landing = applied.as_ref().map(|result| result.charge);
            let room = coverage::SupplementRoom {
                payload: live_limits.payload,
                positions: chunks
                    .positions
                    .saturating_sub(landing.map_or(0, |charge| charge.positions)),
                bytes: chunks
                    .bytes
                    .saturating_sub(landing.map_or(0, |charge| charge.chunk_bytes)),
            };
            let supplement = coverage::read_supplement(&parent_model, page, raw, room)?;
            let work = safety::roster::check_page(self, &mut journal, page, &supplement)?;
            // A listed page is a mandatory local check.
            bill.charge(Auxiliary::CoveragePage, Evaluation { work, check: work })?;
        }
        if founding && let (Some(result), Some(u)) = (&applied, &improvement) {
            let children: Vec<_> = u
                .edits
                .iter()
                .zip(result.models.iter().skip(1))
                .map(|(edit, manifest)| safety::roster::ListedChild {
                    commit: edit.opening.commit,
                    quality: edit.quality,
                    manifest,
                })
                .collect();
            let before = result
                .models
                .first()
                .ok_or(Failure::Invalid("landing endpoints"))?;
            // The regular and total budgets and, without backing, the
            // zero-bond comparison work, checked before any test runs. A
            // rowless block has no zero-bond comparison to bound.
            let panel_work = panel.as_ref().map_or(0, |p| p.work);
            let compared = panel.as_ref().is_some_and(|p| p.comparisons() > 0);
            let unbonded = (compared && header.bond == 0 && header.score_auth.is_none())
                .then_some(rules.terms.mining.unbonded_budget);
            let afford = |work: u128| bill.affords_tests(work, panel_work, unbonded);
            let landing = safety::roster::Landing {
                parent: before.model_hash(),
                children: &children,
                repair: u.repair,
                afford: &afford,
            };
            match safety::roster::check_landing(self, &mut journal, landing)? {
                safety::roster::Checked::Passed { work, .. } => bill.charge_tests(work)?,
                safety::roster::Checked::Miss(reason) => return Err(Failure::Invalid(reason)),
            }
        }
        require(
            u128::from(journal.receipts().iter().map(|r| r.units).sum::<u64>())
                <= old.order.value(7, "FeeLimit"),
            "predecessor fee limit",
        )?;
        if applied.as_ref().is_some_and(|result| result.preserving) {
            service::check(
                &parent.service_history,
                journal.ledger(),
                parent.service_price(old)?,
                effective,
                old,
            )?;
        }
        if activation.is_none()
            && let Some(start) = exam_closing_start(height, &rules)
            && let Some(window) = windows.get(&start)
        {
            let view = close_exam_view(window, &mut exams, &mut openings, &mut journal)?;
            trial_exams.insert(start, view);
        }
        // A standalone repair posts no ordinary bounty tag.
        let repair = improvement.as_ref().is_some_and(|u| u.repair);
        if let Some(result) = applied.as_ref().filter(|_| !repair) {
            bounty::post_tags(
                self,
                order,
                &upgrades,
                &result.awards,
                &result.models,
                &mut journal,
            )?;
        }
        // Signals apply only from qualifying ordinary gains.
        let proposal_closing = upgrades.finish(
            height,
            improvement
                .iter()
                .filter(|u| !u.repair)
                .flat_map(|u| u.edits.iter())
                .map(|edit| (edit.opening.signals, edit.gain)),
            journal.ledger(),
        )?;
        journal.defer_proposal_closing(proposal_closing);
        #[cfg(test)]
        journal.defer_proposal_closing(coordinator::tests::read::cold_migration_fixture_lock(
            height,
            &mut upgrades,
        ));
        let (reward, tips) = journal.score_exposure();
        let comparisons = panel.as_ref().map_or(0, Panel::comparisons);
        let within_one_unit = if header.bond == 0 {
            match &applied {
                Some(result) => regular::within_one_unit(
                    parent,
                    result,
                    improvement.as_ref().expect("regular improvement").wire_len + item_wire_len,
                    promised_bounty,
                )?,
                None => activation.is_some() && panel.is_some(),
            }
        } else {
            false
        };
        // The keyless mode waives grant funding. It still checks the
        // liability arithmetic whenever score rows are present.
        if comparisons > 0 && header.bond == 0 {
            journal
                .score_bond(header.producer)
                .map_err(|_| Failure::Invalid("score mode or liability"))?;
        }
        let delivery_mode = nacre_rules::grants::score_mode(
            rules.terms.mining,
            nacre_rules::grants::ScoreShape {
                comparisons,
                within_one_unit,
                // The zero-bond comparison includes its uncovered tests.
                full_check_work: bill.comparison_work(panel.as_ref().map_or(0, |p| p.work))?,
            },
            header.bond,
            header.score_auth.is_some(),
            reward,
            tips,
        )
        .map_err(|_| Failure::Invalid("score mode or liability"))?;
        let bill::Statement {
            regular_work,
            auxiliary_work,
            auxiliary_check_work,
            positions,
            position_work,
            total: score_work,
        } = bill.statement();
        let awards = applied.as_ref().map_or(&[][..], |result| &result.awards);
        if template == TemplateCheck::Scored {
            require(
                awards.iter().all(|award| award.bounty.is_none()),
                "tagged edit",
            )?;
        }
        let accepted: BTreeSet<_> = awards.iter().map(|award| award.commit).collect();
        let gain = awards
            .iter()
            .try_fold(0u64, |sum, a| sum.checked_add(a.gain))
            .ok_or(Failure::Invalid("gain overflow"))?;
        let close = HeightClose {
            accepted: awards,
            gain,
            model,
            minimum,
            upgrade: upgrades.commitment(active.rules)?,
            producer: header.producer,
        };
        let grant = header
            .score_auth
            .as_ref()
            .map(|proof| Hash::decode_exact(&proof.as_slice()[..32]))
            .transpose()?;
        let core = preview_template(
            order,
            &journal,
            close,
            TemplateFields {
                active: &active,
                time_ms: header.time_ms,
                parameters: rules.terms.hash(),
                items: panel.as_ref().map(|p| (p.item_count(), p.root())),
                improving: improvement.is_some() && !repair,
                parent_improvements: parent.ledger.improvements(),
                body: &input.body,
                package_bytes: header.package_bytes,
                part_root: header.part_root,
                bond: header.bond,
                grant,
            },
        )?;
        let wire = core.encode_to_vec();
        #[cfg(test)]
        if DERIVED_HEADER
            .with_borrow_mut(|slot| slot.as_mut().map(|out| out.clone_from(&wire)))
            .is_some()
        {
            return Err(Failure::Pending);
        }
        require(
            input.header.get(..crate::HEADER_PREFIX_BYTES) == Some(&wire),
            "header commitments",
        )?;
        let rows_per_comparison = panel
            .as_ref()
            .map_or(crate::shape::STORED_ROWS, Panel::rows_per_comparison);
        let score_rows = journal.score_rows(rows_per_comparison)?;
        let score = if let Some(raw) = &header.score_auth {
            let signed = verify_mining_score_rows(
                parent.ledger.ledger(),
                journal.ledger(),
                net,
                &wire,
                raw.as_slice(),
                rules.policy_at(parent.ledger.state().base_rate)?,
                score_rows,
            )?;
            require(signed.block_id(header.nonce) == id, "attested block ID")?;
            Some(signed)
        } else {
            None
        };
        let mut closed = journal.close_with_rows(
            close,
            &core,
            score.as_ref(),
            header.nonce,
            rows_per_comparison,
        )?;
        // A scored template must reproduce every active row. A block keeps
        // its panel: as under policy 0, the caller's private check returns
        // the proof of a fault, and staging confirms it through the public
        // verifier before recording, excluding and relaying it.
        if template == TemplateCheck::Scored
            && let Some(panel) = &panel
            && let Some(rows) = &panel.active
        {
            let proof = rows.private_check(
                panel,
                &items::CheckPlan::All,
                self,
                scoring_memory,
                progress.take().unwrap_or(&mut |_| Ok(())),
            )?;
            require(proof.is_none(), "active landing score replay")?;
            return Ok(None);
        }
        // Under the safety profile retain the origin facts for later pair
        // authentication: accepted order, exact endpoints and each author's
        // checked share.
        let landed = match (&applied, &improvement, landing_draw) {
            (Some(result), Some(u), Some(draw)) if founding => {
                let before = result
                    .models
                    .first()
                    .ok_or(Failure::Invalid("landing endpoints"))?;
                require(closed.payouts.len() == u.edits.len(), "landing payouts")?;
                Some(safety::block::landed(
                    draw,
                    u.repair,
                    u.edits
                        .iter()
                        .zip(&closed.payouts)
                        .map(|(edit, &award)| safety::OriginEdit {
                            commit: edit.opening.commit,
                            author: edit.opening.author,
                            after: edit.after,
                            award,
                        }),
                    before,
                ))
            }
            _ => None,
        };
        live_registrations.finish_height(height, activation.is_some(), &accepted);
        if let Some((trial, _)) = landing {
            windows.remove(&trial.heights.a);
            trial_exams.remove(&trial.heights.a);
        }
        let release = Release::new(order.network(), net.fork_id(), id, Point { height, model })?;

        let mut capacity = parent.capacity.clone();
        let installed_model = if activation.is_some() && model != parent.release.point.model {
            Some(
                self.store
                    .read_manifest(model)
                    .map_err(|error| self.store_error(error))?,
            )
        } else {
            None
        };
        let (delivery, coefficients, operation_delivery) =
            if let Some(result) = applied.as_ref().filter(|_| repair) {
                // A standalone repair earns no useful delivery points.
                let installed = result.prefix.manifest();
                let weights = scoring::load_weights(&self.store, installed, self.recovering)?;
                (
                    Delivery::default(),
                    super::delivery::coefficient_count(installed, &weights)?,
                    Vec::new(),
                )
            } else if let (Some(result), Some(rows)) = (&applied, &panel) {
                super::delivery::observe(
                    self,
                    result,
                    rows.qualities(),
                    rows.draw_positions(),
                    rows.active.as_ref().map(|active| active.schedule()),
                    parent.parent_delivery.coefficients,
                )?
            } else if let Some(installed) = &installed_model {
                let weights = scoring::load_weights(&self.store, installed, self.recovering)?;
                (
                    Delivery::default(),
                    super::delivery::coefficient_count(installed, &weights)?,
                    Vec::new(),
                )
            } else {
                (
                    Delivery::default(),
                    parent.parent_delivery.coefficients,
                    Vec::new(),
                )
            };
        #[cfg(test)]
        let delivery = super::delivery::test_observation(height, delivery);
        let capacity_rules = rules.order.capacity();
        let points = capacity_rules.points(parent.parent_delivery, delivery, live_capacity)?;
        let _undo = capacity.check_height(parent.parent_delivery, height, delivery)?;
        let config = applied
            .as_ref()
            .map(|result| result.prefix.manifest().config())
            .or_else(|| installed_model.as_ref().map(Manifest::config));
        let child_job = config
            .map(|cfg| cfg.service_work())
            .transpose()
            .map_err(nacre_store::Error::from)?
            .unwrap_or(parent.services[0]);
        let founding_prices = rules.terms.safety().is_some();
        let child_price = config
            .map(|cfg| items::panel_price(cfg, founding_prices))
            .transpose()?;
        let child_panel = child_price.map_or(parent.parent_delivery.panel, |price| price.panel);
        let child_test = child_price.map_or(parent.parent_delivery.test, |price| price.test);
        // B over installed and accepted intermediate endpoints, with the
        // endpoint that reached it.
        let job_source = if founding_prices {
            standalone_source(
                parent.job_source,
                height,
                applied
                    .iter()
                    .flat_map(|result| result.models.iter().skip(1))
                    .chain(installed_model.iter()),
            )?
        } else {
            parent.job_source
        };
        let standalone = parent.parent_delivery.job.max(job_source.value);
        let services = service::append(child_job, &parent.services);
        let service_point = Arc::new(
            service::Point::new(
                config.map_or(parent.service_history[0].profile, |cfg| cfg.profile),
                super::capacity::maxima::Source {
                    height,
                    model,
                    value: child_job,
                },
                child_price.unwrap_or(parent.parent_delivery.price()),
                envelope.live,
                &rules,
                &closed.settled,
            )?
            .on_branch(
                parent.service_history.first().map(|point| &**point),
                stable::protects_stable(&rules),
            ),
        );
        let service =
            service_point.budget_price(height, &services, stable::protects_stable(&rules))?;
        // After the four ordinary updates: one checked record for this
        // height, then a due Plan update priced on X's installed layout,
        // rules, service history and updated score exponent.
        let observations = panel
            .as_ref()
            .and_then(|panel| panel.active.as_ref())
            .map_or_else(Vec::new, |rows| rows.observations.clone());
        upgrades.check_outcome_height(height, Some(observations), || {
            let layout = match config {
                Some(config) => config.clone(),
                None => self
                    .store
                    .read_manifest(parent.release.point.model)
                    .map_err(|error| self.store_error(error))?
                    .config()
                    .clone(),
            };
            let reveal_bytes = rules
                .table
                .value(6, "RevealBytes")
                .ok_or(Failure::Invalid("RevealBytes"))?;
            Ok(nacre_rules::outcome::Price::new(
                &layout,
                service,
                reveal_bytes,
                capacity_rules.score_unit,
                capacity.exponents().score,
            )?)
        })?;
        let service_history = std::iter::once(service_point)
            .chain(parent.service_history.iter().cloned())
            .take(16)
            .collect();
        let last_structure =
            if activation.is_some() || applied.as_ref().is_some_and(|a| a.structural) {
                height
            } else {
                parent.last_structure
            };
        let mut writes = parent.writes.clone();
        let earliest = windows.keys().next().copied().unwrap_or(height);
        writes.retain(|(h, _)| *h >= earliest && *h > last_structure);
        let mut reads = parent.reads.clone();
        reads.retain(|(h, _)| *h >= earliest && *h > last_structure);
        if let Some(result) = applied.as_ref().filter(|a| !a.structural) {
            writes.push((height, Arc::from(result.prefix.accepted_writes())));
            reads.push((height, Arc::from(result.prefix.accepted_reads())));
        }
        grant_history::reconcile(
            parent.ledger.ledger(),
            closed.settled.ledger(),
            &closed.mining_effects,
            grant.map(|_| header.producer),
        )?;
        let denominator =
            capacity_rules.score_delivery_terms(live_capacity, parent.parent_delivery)?;
        let block = if framed.version() == BlockVersion::Active && template == TemplateCheck::Block
        {
            let staged = staged
                .as_ref()
                .ok_or(Failure::Invalid("missing active header"))?;
            Some(order.check_body(staged, checked_body())?)
        } else {
            block
        };
        let Some(mut block) = block else {
            if template == TemplateCheck::Ordinary
                || (template == TemplateCheck::Activation && panel.is_none())
            {
                return Ok(None);
            }
            let rows = panel
                .as_ref()
                .ok_or(Failure::Invalid("missing template panel"))?;
            let plan = &items::CheckPlan::All;
            let proof = if let Some(progress) = progress {
                rows.private_check_with_progress(
                    header,
                    self,
                    &rules.order,
                    plan,
                    0,
                    scoring_memory,
                    progress,
                )?
            } else {
                rows.private_check(header, self, &rules.order, plan, 0, scoring_memory)?
            };
            require(proof.is_none(), "scored template reproduction")?;
            return Ok(None);
        };
        block.next_capacity = capacity.exponents();
        let history_transactions = chain_history::transactions(
            &input.body,
            &txs,
            &closed.receipts,
            std::mem::take(&mut closed.receipt_bytes),
        )?;
        let (cut, status) =
            stable::settled_findings(&header.parent, &closed.settled, &closed.receipts);
        let eligibility = parent.eligibility.advance(height, cut, status)?;
        let state = Snapshot {
            release,
            ledger: closed.settled,
            receipts: closed.receipts,
            history_transactions,
            wallet_events: Arc::from(closed.wallet_events),
            exams,
            chainwork: block.chainwork(),
            score_work,
            rules,
            upgrades,
            catalog_stage: parent.catalog_stage,
            windows,
            trial_exams,
            live_registrations,
            registered,
            mining_effects: closed.mining_effects,
            openings,
            capacity,
            delivery,
            delivery_mode,
            parent_delivery: ParentDelivery {
                panel: child_panel,
                service,
                coefficients,
                test: child_test,
                job: standalone,
            },
            job_source,
            services,
            service_history,
            eligibility,
            last_structure,
            writes,
            reads,
            budget: BudgetStatus {
                live: live_capacity,
                frozen: landing
                    .filter(|_| improvement.is_some())
                    .map(|(_, start)| start.frozen),
                effective,
                regular_work,
                auxiliary_work,
                position_work,
                positions,
                raw_bytes: bill::add(charge.chunk_bytes, migration_charge.bytes)?,
                live_budget: envelope.live,
                landing_budget: envelope.landing,
                slots: envelope.slots,
                package_bytes: header.package_bytes,
                checked_package_parts,
                denominator: Some(denominator),
                points,
                auxiliary_check_work,
                promised_bounty,
            },
            operation_delivery: operation_delivery.into(),
            landing: landed,
        };
        Ok(Some(Candidate {
            block,
            state,
            panel,
            verdict,
            filing_inputs,
            proposal_count: txs
                .iter()
                .flat_map(|tx| tx.tags())
                .filter(|&&tag| tag == 50)
                .count() as u64,
            auxiliary_check_work,
            detached: attempted.detached,
        }))
    }
}
/// Branch state used to admit proposals on the action ledger. The model
/// is the installed baseline before any regular edits at this height.
pub(super) struct ProposalContext<'a, D> {
    pub env: &'a Environment,
    pub order: &'a BlockHistory,
    pub parent: &'a Snapshot<D>,
    pub rules: &'a Arc<Rules>,
    pub active_rules: Hash,
    pub exams: &'a ExamHistory<D>,
    pub windows: &'a BTreeMap<u64, Arc<Window>>,
    pub openings: &'a BTreeMap<Hash, Opened>,
    pub model: Hash,
}

impl<D: Clone> ProposalContext<'_, D> {
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit ledger and staging inputs"
    )]
    pub fn execute(
        &self,
        journal: &mut HeightJournal<'_>,
        upgrades: &mut upgrade::Book,
        source: &mut impl CatalogSource,
        attempted: &mut upgrade::Attempted<'_>,
        catalogs: &mut upgrade::Catalogs<'_>,
        new_openings: &BTreeMap<Hash, Opened>,
        mut evaluate: impl FnMut(
            &nacre_ledger::BountyRecord,
            &nacre_ledger::BountyTest,
        ) -> std::result::Result<Option<Vec<i64>>, Error>,
        score_budget: u128,
    ) -> Result<()> {
        let height = journal.height();
        for proposal in journal.included_proposals() {
            if upgrades.can_post(proposal, self.active_rules, height) {
                self.env.prepare_catalog(
                    proposal,
                    source,
                    catalogs,
                    upgrades,
                    self.exams.active(),
                    self.parent.catalog_stage,
                );
            }
        }
        let mut book = upgrades.clone();
        let mut proposal_failure = None;
        loop {
            let result = journal.resume_actions_with_context(
                |proposal, action_ledger| {
                    if !book.can_post(proposal, self.active_rules, height) {
                        return Ok(Some(false));
                    }
                    if let Some(error) = catalogs.take_definition_io(proposal) {
                        return posting_result(self.env, Err(error.into()), &mut proposal_failure)
                            .map(Some);
                    }
                    if catalogs.needs_preparation(proposal) {
                        return Ok(None);
                    }
                    let attempt = (|| {
                        let mut baseline = self.parent.clone();
                        baseline.rules = self.rules.clone();
                        baseline.exams = self.exams.clone();
                        baseline.upgrades = book.clone();
                        baseline.release.point.model = self.model;
                        retire_openings_with(
                            self.windows,
                            action_ledger,
                            |id| lookup(new_openings, id).or_else(|| lookup(self.openings, id)),
                            &mut baseline.exams,
                            height.saturating_add(1),
                        )?;
                        self.env.stage_and_post(
                            self.order,
                            &baseline,
                            action_ledger,
                            proposal,
                            source,
                            attempted,
                            catalogs,
                            &mut book,
                        )
                    })();
                    posting_result(self.env, attempt, &mut proposal_failure).map(Some)
                },
                &mut evaluate,
                score_budget,
            );
            if let Some(error) = proposal_failure.take() {
                return Err(error);
            }
            let Some(proposal) = result? else { break };
            self.env.complete_catalog(
                &proposal,
                source,
                catalogs,
                &book,
                self.exams.active(),
                self.parent.catalog_stage,
            )?;
            catalogs.check_capacity()?;
        }
        if journal
            .receipts()
            .last()
            .is_some_and(|receipt| receipt.outcome == Outcome::Success)
        {
            *upgrades = book;
        }
        Ok(())
    }
}

/// B after the accepted endpoints of one height in order, with the endpoint
/// that reached it: height, model and value. A tie keeps the earlier source.
pub(super) fn standalone_source<'a>(
    mut source: super::capacity::maxima::Source,
    height: u64,
    endpoints: impl IntoIterator<Item = &'a Manifest>,
) -> Result<super::capacity::maxima::Source> {
    for endpoint in endpoints {
        let single = items::panel_price(endpoint.config(), true)?.single;
        if single > source.value {
            source = super::capacity::maxima::Source {
                height,
                model: endpoint.model_hash(),
                value: single,
            };
        }
    }
    Ok(source)
}

pub(super) fn posting_result(
    env: &Environment,
    result: Result<()>,
    local_failure: &mut Option<Failure>,
) -> std::result::Result<bool, nacre_codec::Error> {
    match result.map_err(|error| env.input_error(error)) {
        Ok(()) => Ok(true),
        Err(error) if error.is_callback_cause() => {
            *local_failure = Some(error);
            Err(nacre_codec::Error::InvalidValue("missing-data"))
        }
        Err(error) => upgrade::classify_posting(error),
    }
}

pub(super) fn lookup(
    openings: &BTreeMap<Hash, Opened>,
    id: Hash,
) -> Option<nacre_exam::Opening<'_>> {
    openings.get(&id).map(|v| nacre_exam::Opening {
        height: v.height,
        index: v.index,
        tx: &v.tx,
        tx_version: v.tx_version,
    })
}

pub(super) fn retire_openings<D>(
    windows: &BTreeMap<u64, Arc<Window>>,
    ledger: &Ledger,
    openings: &BTreeMap<Hash, Opened>,
    exams: &mut ExamHistory<D>,
    cutoff: u64,
) -> Result<()> {
    retire_openings_with(windows, ledger, |id| lookup(openings, id), exams, cutoff)
}

fn retire_openings_with<'a, D>(
    windows: &BTreeMap<u64, Arc<Window>>,
    ledger: &Ledger,
    opening: impl Fn(Hash) -> Option<nacre_exam::Opening<'a>>,
    exams: &mut ExamHistory<D>,
    cutoff: u64,
) -> Result<()> {
    for window in windows.values() {
        let trial = window.exam_trial();
        let agreed = ledger.exam_openings_at(trial.start);
        let before = cutoff.min(trial.draw_height);
        if trial.start < before && !agreed.is_empty() {
            exams.retire_interrupted(trial, before, agreed, |id| Ok(opening(id)))?;
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod callback_tests {
    use super::*;
    use std::{cell::Cell, io, path::Path};

    #[derive(Clone, Copy, Debug)]
    pub(crate) enum ReadFailure {
        Native(i32),
        Shortage,
        Unmeasured,
        Missing,
    }

    pub(crate) const READ_FAILURES: [ReadFailure; 8] = [
        ReadFailure::Native(5),
        ReadFailure::Native(13),
        ReadFailure::Native(23),
        ReadFailure::Native(24),
        ReadFailure::Native(28),
        ReadFailure::Shortage,
        ReadFailure::Unmeasured,
        ReadFailure::Missing,
    ];

    thread_local! {
        static READ: Cell<Option<(&'static str, ReadFailure)>> = const { Cell::new(None) };
    }

    pub(crate) fn at_read(stage: &str) -> Result<()> {
        let Some((target, failure)) = READ.get() else {
            return Ok(());
        };
        if target != stage {
            return Ok(());
        }
        READ.set(None);
        Err(match failure {
            ReadFailure::Native(errno) => io::Error::from_raw_os_error(errno).into(),
            ReadFailure::Shortage => Failure::DiskShortage {
                required: 2,
                available: 1,
            },
            ReadFailure::Unmeasured => capacity::unmeasured_disk(Path::new("store"), 2),
            ReadFailure::Missing => io::Error::from(io::ErrorKind::NotFound).into(),
        })
    }

    impl ReadFailure {
        pub(crate) fn check_not_reached(self, stage: &'static str, run: impl FnOnce()) {
            assert!(READ.replace(Some((stage, self))).is_none());
            run();
            assert!(READ.take().is_some(), "{stage} was reached");
        }

        pub(crate) fn check<T>(self, stage: &'static str, run: impl FnOnce() -> Result<T>) {
            assert!(READ.replace(Some((stage, self))).is_none());
            let result = run();
            assert!(READ.take().is_none(), "{stage} was not reached");
            println!("{stage} {self:?}: {:?}", result.as_ref().err());
            match self {
                Self::Native(errno) => assert!(matches!(
                    result,
                    Err(Failure::Io(error)) if error.raw_os_error() == Some(errno)
                )),
                Self::Shortage => assert!(matches!(
                    result,
                    Err(Failure::DiskShortage {
                        required: 2,
                        available: 1
                    })
                )),
                Self::Unmeasured => assert!(matches!(result, Err(Failure::CapacityPending(_)))),
                Self::Missing => assert!(matches!(result, Err(Failure::Pending))),
            }
        }
    }
}
