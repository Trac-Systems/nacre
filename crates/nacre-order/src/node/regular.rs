use super::*;

/// Rebuild the geometry of the named prefix from its authenticated payloads
/// and model commitments. The caller uses this only for sizing. Full replay
/// still checks registration, scores and settlement before any publication.
pub(super) fn recover_prefix_geometry(
    store: &Store,
    (parent, anchor): (Release, Release),
    rules: &Rules,
    bound: Exponents,
    edits: &[body::Accepted<'_>],
    input: &BlockInput,
) -> Result<()> {
    let first = edits.first().ok_or(Failure::Pending)?.opening.context;
    let height = parent
        .point
        .height
        .checked_add(1)
        .ok_or(crate::ARITHMETIC)?;
    let context = nacre_edit::TrialContext {
        anchor,
        rules: rules.terms.hash(),
        start: first.start,
        trial: first.trial,
        first_inclusion: height,
        last_inclusion: height,
    };
    let anchor = store.pin(&anchor, |_| Ok(()))?;
    let parent = store.pin(&parent, |_| Ok(()))?;
    let mut limits = rules.scaled_limits(bound);
    limits.edits = edits.len() as u128;
    let mut prefix =
        Prefix::from_live_parent(&anchor, &parent, context, limits, 1, false, Vec::new())?;
    let mut locks = AdmissionLocks::new(context, limits)?;
    let mut staged = Vec::new();
    for edit in edits {
        let opening = &edit.opening;
        if opening.context != first {
            return Err(Failure::Pending);
        }
        let raw = input
            .payloads
            .get(&opening.payload)
            .ok_or(Failure::Pending)?;
        if raw.len() as u64 != opening.length || h(HashContext::EditPayload, raw) != opening.payload
        {
            return Err(Failure::Pending);
        }
        let payload = prefix.decode_payload(raw)?;
        let declaration = payload
            .declaration(context.anchor.point.height, &limits)?
            .check(&anchor, context, &limits)?;
        let checked = locks.admit(declaration)?.ok_or(Failure::Pending)?;
        let candidate = prefix.apply(&checked, &payload)?;
        if candidate.manifest().model_hash() != edit.after {
            return Err(Failure::Pending);
        }
        staged.push((candidate.manifest().clone(), candidate.fields().clone()));
        prefix.advance_for_evidence(candidate)?;
    }
    for (manifest, fields) in staged {
        for (digest, data) in fields {
            require(store.put_field(&data)? == digest, "model field")?;
        }
        store.put_manifest(&manifest)?;
    }
    Ok(())
}
use super::policy1::{limits as outcome_limits, trial::FrozenTrial};
use nacre_edit::{AdmissionLocks, CheckedDeclaration, Declaration, Op, Prefix, TrialContext};
use nacre_ledger::{AcceptedAward, AuthorityContent, HeightJournal, VerifiedCommitment};
use nacre_rules::{
    admission::{
        AdmissionError, EnrollmentContext, RegistrationStart, ResourceCharge, admit_prefix_for,
        check_registration_root,
    },
    capacity::{DeliveryValues, Maxima, ScaledLimit, ScoreEnvelope},
    trials::{RevealBinding, TrainingVersion, TrialDraw, TrialError, verify_trial_draw},
};
use std::cell::Cell;

#[derive(Clone)]
pub(super) struct Window {
    pub snapshot: Ledger,
    context: TrialContext,
    pub attempt: TrainingAttempt,
    terms: RegistrationStart,
    limits: nacre_edit::Limits,
    service_history: Vec<Arc<service::Point>>,
    entries: BTreeMap<Hash, Arc<Entry>>,
    pub started: BTreeMap<u8, Hash>,
    /// Policy-1 terms frozen on A. Every branch clone shares this one
    /// immutable value. None under policy 0.
    outcome: Option<Arc<FrozenTrial>>,
    /// The score limits at A for registration forward checks, None when
    /// the frozen policy-1 terms price growth.
    registration: Option<ScoreEnvelope>,
}

struct Entry {
    signed: VerifiedCommitment,
    raw: Arc<[u8]>,
    checked: CheckedDeclaration,
}

impl Window {
    pub(super) fn capacity_bytes(&self, seen: &mut impl nacre_codec::SeenAddresses) -> u128 {
        // A distinct window owns its vector and tree nodes even when every
        // entry and the frozen trial are shared with branch clones. Allow
        // for partially occupied B-tree nodes and allocator overhead.
        let tree = |len: usize, slot: usize| 2 * len as u128 * (slot + 16) as u128;
        let private = (self.service_history.capacity() * size_of::<Arc<service::Point>>()) as u128
            + tree(self.entries.len(), size_of::<(Hash, Arc<Entry>)>())
            + tree(self.started.len(), size_of::<(u8, Hash)>());
        let outcome = self.outcome.as_ref().map_or(0, |frozen| {
            if seen.insert(Arc::as_ptr(frozen) as usize) {
                frozen.capacity_bytes()
            } else {
                0
            }
        });
        size_of::<Self>() as u128
            + private
            + outcome
            + self
                .entries
                .values()
                .map(|entry| {
                    if seen.insert(Arc::as_ptr(entry) as usize) {
                        size_of::<Entry>() as u128 + entry.raw.len() as u128 * 2
                    } else {
                        0
                    }
                })
                .sum::<u128>()
    }

    pub fn start<D>(
        rules: &Rules,
        net: Net,
        trial: Trial,
        terms: RegistrationStart,
        parent: &Snapshot<D>,
        rules_id: Hash,
        snapshot: &Ledger,
    ) -> Result<Self> {
        let t = trial.heights;
        let registration = Self::opening_envelope(rules, terms, parent)?;
        let limits = Self::opening_limits(rules, terms, parent)?;
        Ok(Self {
            snapshot: snapshot.clone(),
            attempt: attempt(net, trial),
            entries: BTreeMap::new(),
            started: parent.upgrades.started_at(parent.ledger.height()),
            context: TrialContext {
                anchor: parent.release,
                rules: rules_id,
                start: t.a,
                trial: t.j,
                first_inclusion: t.b,
                last_inclusion: t.b,
            },
            terms,
            limits,
            service_history: parent.service_history.clone(),
            outcome: None,
            registration: Some(registration),
        })
    }

    /// Freeze an active start on exactly the checked parent of this child.
    pub(super) fn open<D>(
        order: &BlockHistory,
        parent: &Snapshot<D>,
        net: Net,
        trial: Trial,
        terms: RegistrationStart,
        snapshot: &Ledger,
    ) -> Result<Self> {
        let active = order.active();
        let rules = &parent.rules;
        if !rules.table.outcome_enabled() {
            return Self::start(rules, net, trial, terms, parent, active.rules, snapshot);
        }
        let (registry, plan) = parent.upgrades.outcome().terms().ok_or(Failure::Pending)?;
        let anchor = super::policy1::trial::Anchor {
            net: (net.network_id(), net.fork_id()),
            id: order.tip_id(),
            height: order.height(),
            last_reset: order.last_reset(),
            last_transition: order.last_transition(),
            rules: active.rules,
            order: &rules.order,
            table: &rules.table,
            pool: active.pool,
            registry,
            plan,
            capacity: parent.capacity.exponents(),
        };
        let frozen = FrozenTrial::open(&anchor, false)?.ok_or(Failure::Pending)?;
        require(
            frozen.context() == terms.context
                && frozen.heights() == terms.heights
                && frozen.capacity() == terms.frozen,
            "frozen registration start",
        )?;
        Self::start_outcome(
            frozen,
            parent.release,
            snapshot,
            Self::opening_limits(rules, terms, parent)?,
            parent.service_history.clone(),
            parent.upgrades.started_at(parent.ledger.height()),
        )
    }

    pub(super) fn draw<D>(
        &self,
        view: &nacre_exam::TrialView<D>,
        seed: Hash,
    ) -> Result<nacre_exam::Draw<D>> {
        match self.outcome() {
            Some(frozen) => {
                require(
                    view.trial() == frozen.exam_trial() && view.view().base() == frozen.pool(),
                    "frozen View",
                )?;
                let draw = view.draw_with_plan(seed, frozen.plan())?;
                require(
                    draw.schedule() == Some(frozen.schedule()),
                    "frozen Draw schedule",
                )?;
                Ok(draw)
            }
            None => Ok(view.draw(seed)?),
        }
    }

    /// Open a policy-1 start on the terms frozen on its anchor. Context,
    /// attempt and registration terms come from the frozen value, so they
    /// cannot diverge from it. The caller derives the opening limits on A.
    pub(super) fn start_outcome(
        frozen: Arc<FrozenTrial>,
        anchor: Release,
        snapshot: &Ledger,
        limits: nacre_edit::Limits,
        service_history: Vec<Arc<service::Point>>,
        started: BTreeMap<u8, Hash>,
    ) -> Result<Self> {
        let terms = *frozen.start();
        let context = terms.context;
        require(
            anchor.block_id == context.anchor
                && anchor.point.height.checked_add(1) == Some(context.start)
                && (anchor.network.id(), anchor.fork) == context.net,
            "frozen trial anchor",
        )?;
        let net = Net::new(context.net.0, context.net.1)
            .map_err(|_| Failure::Invalid("frozen trial network"))?;
        Ok(Self {
            snapshot: snapshot.clone(),
            context: TrialContext {
                anchor,
                rules: frozen.rules(),
                start: context.start,
                trial: context.trial,
                first_inclusion: terms.heights.landing,
                last_inclusion: terms.heights.landing,
            },
            attempt: TrainingAttempt {
                net,
                anchor: context.anchor,
                start: context.start,
                trial: context.trial,
            },
            terms,
            limits,
            service_history,
            entries: BTreeMap::new(),
            started,
            outcome: Some(frozen),
            registration: None,
        })
    }

    /// The policy-1 terms frozen on A, None under policy 0. An active
    /// landing stages its comparisons under this schedule.
    pub(super) fn outcome(&self) -> Option<&Arc<FrozenTrial>> {
        self.outcome.as_ref()
    }

    /// Score limits at A = P for a registration preflight on the frozen
    /// exponents, with every reserve of A's endpoint price.
    pub(super) fn opening_envelope<D>(
        rules: &Rules,
        terms: RegistrationStart,
        parent: &Snapshot<D>,
    ) -> Result<ScoreEnvelope> {
        Self::registration_envelope(
            rules,
            parent.parent_delivery,
            terms.frozen,
            parent
                .ledger
                .ledger()
                .promised_bounty_work(terms.heights.start)?,
        )
    }

    /// The registration limits on A's delivery price at k(A), the same
    /// envelope a landing on P = A computes.
    pub(super) fn registration_envelope(
        rules: &Rules,
        anchor: nacre_rules::capacity::ParentDelivery,
        frozen: Exponents,
        promised: u128,
    ) -> Result<ScoreEnvelope> {
        Ok(anchor.envelope(
            rules.order.capacity().score_unit,
            frozen,
            frozen,
            anchor.service,
            promised,
        )?)
    }

    pub(super) fn opening_limits<D>(
        rules: &Rules,
        terms: RegistrationStart,
        parent: &Snapshot<D>,
    ) -> Result<nacre_edit::Limits> {
        let mut limits = rules.scaled_limits(terms.frozen);
        limits.score_budget = Self::opening_envelope(rules, terms, parent)?.live;
        limits.historical_job_work = parent.parent_delivery.service;
        Ok(limits)
    }

    /// Price this window's frozen schedule on the actual payment parent.
    /// Older starts keep k_R(A) for enrollment, even during a live cut.
    pub(super) fn landing_limits<D>(
        &self,
        parent: &Snapshot<D>,
        manifest: &Manifest,
        promised: u128,
        legacy: ScoreEnvelope,
    ) -> Result<(Exponents, ScoreEnvelope)> {
        let live = parent.capacity.exponents();
        let effective = live.landing(self.terms.frozen);
        let envelope = match self.outcome() {
            Some(frozen) => outcome_limits::envelope(
                &parent.rules,
                frozen.schedule(),
                manifest.config(),
                parent.parent_delivery.service,
                live,
                effective,
                promised,
            )?,
            None => legacy,
        };
        Ok((effective, envelope))
    }

    pub(super) fn check_registration_declaration(
        &self,
        rules: &Rules,
        manifest: &Manifest,
        declaration: &Declaration,
    ) -> Result<CheckedDeclaration> {
        let Some(frozen) = self.outcome() else {
            let checked = declaration.check_manifest(manifest, self.context, &self.limits)?;
            // The resulting prefix on A, priced as at landing.
            if let Some(envelope) = self.registration
                && let Some(config) =
                    declaration.growing_layout(manifest, self.context, &self.limits)?
            {
                check_growing_prefix(
                    rules,
                    envelope,
                    &config,
                    envelope.maxima(self.limits.historical_job_work),
                )?;
            }
            return Ok(checked);
        };
        let capacity = frozen.capacity();
        let service = self.limits.historical_job_work;
        // Opening limits were computed on A with the protected promises
        // through A. Slot work and bytes use the frozen schedule on A.
        let envelope = outcome_limits::envelope(
            rules,
            frozen.schedule(),
            manifest.config(),
            service,
            capacity,
            capacity,
            self.limits.score_budget,
        )?;
        require(envelope.slots > 0, "registration slots")?;
        Ok(declaration.check_manifest_with_growth(
            manifest,
            self.context,
            &self.limits,
            Some(&|config| {
                outcome_limits::check_growth(
                    rules,
                    frozen.schedule(),
                    config,
                    capacity,
                    envelope,
                    service,
                )?;
                Ok(())
            }),
        )?)
    }

    pub(super) fn anchor(&self) -> Release {
        self.context.anchor
    }

    /// The signed `repair_only` bit of a pledged registration in this
    /// trial; false for any other record.
    pub(super) fn repair_only(&self, commit: &Hash) -> bool {
        self.entries
            .get(commit)
            .and_then(|entry| entry.signed.repair_only())
            .unwrap_or(false)
    }

    pub(super) fn training_wire(&self, rules: &Rules) -> TrainingWire {
        TrainingWire::new(rules, self.attempt, self.limits, self.terms.frozen)
    }

    pub(super) fn check_release<D>(
        &self,
        parent: &Snapshot<D>,
        signal_mask: u32,
        commit: Hash,
        position: usize,
        signals: u32,
    ) -> Result<()> {
        let entry = self.entries.get(&commit).ok_or(Failure::NotFound)?;
        let registration = parent
            .live_registrations
            .get(&commit)
            .ok_or(Failure::NotFound)?;
        require(
            parent.release.point.height.checked_add(1) == Some(self.terms.heights.landing),
            "release landing parent",
        )?;
        require(
            parent.upgrades.due(self.terms.heights.landing).is_none(),
            "scheduled transition",
        )?;
        nacre_rules::trials::check_parent_landing(
            self.terms.heights,
            position,
            parent.release.point.model,
            parent.last_structure,
            registration.expected,
        )
        .map_err(AdmissionError::from)?;
        require(signals & !signal_mask == 0, "inactive proposal signals")?;
        if !entry.checked.declaration().rebase {
            entry.checked.check_intervening(
                parent
                    .writes
                    .iter()
                    .filter(|(height, _)| *height >= self.attempt.start)
                    .map(|(_, writes)| writes.as_ref()),
                parent
                    .reads
                    .iter()
                    .filter(|(height, _)| *height >= self.attempt.start)
                    .map(|(_, reads)| reads.as_ref()),
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enroll(
        env: &Environment,
        rules: &Rules,
        header: &BlockHeader,
        windows: &mut BTreeMap<u64, Arc<Self>>,
        context: EnrollmentContext<'_>,
        list: &[body::Registration<'_>],
        live: &LiveRegistrations,
        journal: &mut HeightJournal<'_>,
    ) -> Result<(LiveRegistrations, Vec<nacre_rules::admission::Registration>)> {
        let by_wire: BTreeMap<_, _> = list.iter().map(|record| (record.raw, record)).collect();
        let mut checked = BTreeMap::new();
        let mut local_failure = None;
        let mut preflight = |signed: &[u8], start: &nacre_rules::admission::RegistrationStart| {
            let wire = by_wire[signed];
            let window = windows
                .get(&start.heights.start)
                .ok_or(TrialError::Pending)?;
            let binds = match window.outcome() {
                Some(frozen) => frozen.binds(wire.parsed.rules, wire.parsed.pool),
                None => wire.parsed.rules == header.rules && wire.parsed.pool == header.pool,
            };
            if !binds {
                return Ok(None);
            }
            if let Some(id) = wire.parsed.bounty {
                let bounty = window
                    .snapshot
                    .bounty(id)
                    .map_err(|_| AdmissionError::Ineligible)?;
                if !bounty.is_some_and(|bounty| bounty.accepts_tag(start.heights.landing)) {
                    return Ok(None);
                }
            }
            let mut policy = rules.terms.authority_policy();
            policy.commit_bytes = usize::try_from(
                ScaledLimit::new(rules.registrations.record_bytes, start.frozen.registration)
                    .charge_limit(),
            )
            .unwrap_or(usize::MAX);
            let Ok(authority) = AuthorityContent::from_content(wire.authority, policy.caps) else {
                return Ok(None);
            };
            let Ok(sponsor) = wire
                .sponsor
                .map(|wire| AuthorityContent::from_content(wire, policy.caps))
                .transpose()
            else {
                return Ok(None);
            };
            // A Commitment 8 record also carries the author's separate
            // safety-pledge authority over the same core: the Master rule
            // or an author session holding the pledge permission.
            let verified = match &wire.pledge {
                Some(pledge) => {
                    AuthorityContent::from_content(pledge.risk, policy.caps).and_then(|risk| {
                        nacre_ledger::verify_pledged_commitment(
                            &window.snapshot,
                            window.attempt,
                            wire.core,
                            &authority,
                            sponsor.as_ref(),
                            &risk,
                            policy,
                        )
                    })
                }
                None => nacre_ledger::verify_commitment(
                    &window.snapshot,
                    window.attempt,
                    wire.core,
                    &authority,
                    sponsor.as_ref(),
                    policy,
                ),
            };
            let Ok(signed) = verified else {
                return Ok(None);
            };
            let declaration = match wire
                .declaration
                .decode(&window.limits)
                .map_err(Failure::from)
            {
                Ok(value) => value,
                Err(Failure::Pending) => return Err(TrialError::Pending.into()),
                Err(_) => return Ok(None),
            };
            let manifest = replay_descriptors!(
                "registration manifest",
                env.store.read_manifest(window.context.anchor.point.model)
            )
            .map_err(|error| match env.store_error(error) {
                error if error.is_callback_cause() => {
                    local_failure = Some(error);
                    AdmissionError::Trial(TrialError::Pending)
                }
                Failure::Pending => AdmissionError::Trial(TrialError::Pending),
                _ => AdmissionError::Ineligible,
            })?;
            let declaration =
                match window.check_registration_declaration(rules, &manifest, &declaration) {
                    Ok(value) => value,
                    Err(error) if error.is_callback_cause() => {
                        local_failure = Some(error);
                        return Err(TrialError::Pending.into());
                    }
                    Err(Failure::Pending) => return Err(TrialError::Pending.into()),
                    Err(_) => return Ok(None),
                };
            if service::preserving(declaration.declaration()) {
                match service::check(
                    &window.service_history,
                    &window.snapshot,
                    window.limits.historical_job_work,
                    start.frozen,
                    rules,
                ) {
                    Ok(()) => {}
                    Err(Failure::Pending) => return Err(TrialError::Pending.into()),
                    Err(_) => return Ok(None),
                }
            }
            checked.insert(
                signed.id(),
                (start.heights.start, Arc::from(wire.raw), declaration),
            );
            Ok(Some(signed))
        };
        // The founding profile enrolls only Commitment 8 records, holding
        // each signed deposit as the author pledge.
        let enrollment = if rules.terms.authority_policy().safety {
            let candidates = list
                .iter()
                .map(body::Registration::pledged_candidate)
                .collect::<Option<Vec<_>>>()
                .ok_or(Failure::Invalid("pledged registration"))?;
            journal.enroll_pledged_training(
                rules.registrations,
                context,
                &candidates,
                live,
                |candidate, start| preflight(candidate.signed, start),
            )
        } else {
            let candidates: Vec<_> = list.iter().map(body::Registration::candidate).collect();
            journal.enroll_training(
                rules.registrations,
                context,
                &candidates,
                live,
                |candidate, start| preflight(candidate.signed, start),
            )
        };
        if let Some(error) = local_failure {
            return Err(error);
        }
        let (live, enrolled) = enrollment?;
        let mut registered = Vec::with_capacity(enrolled.len());
        for (id, signed) in enrolled {
            registered.push(*live.get(&id).expect("enrolled live registration"));
            let (start, raw, checked) = checked.remove(&id).expect("enrolled declaration");
            Arc::make_mut(windows.get_mut(&start).expect("active window"))
                .entries
                .insert(
                    id,
                    Arc::new(Entry {
                        signed,
                        raw,
                        checked,
                    }),
                );
        }
        Ok((live, registered))
    }

    pub(super) fn signed_registration(
        &self,
        id: Hash,
    ) -> Result<(Arc<[u8]>, Arc<VerifiedCommitment>)> {
        let row = self.entries.get(&id).ok_or(Failure::NotFound)?;
        Ok((Arc::clone(&row.raw), Arc::new(row.signed.clone())))
    }

    pub(super) fn activity_registration(
        &self,
        id: Hash,
    ) -> Result<(&[u8], &VerifiedCommitment, &CheckedDeclaration)> {
        let row = self.entries.get(&id).ok_or(Failure::NotFound)?;
        Ok((&row.raw, &row.signed, &row.checked))
    }

    pub fn exam_trial(&self) -> ExamTrial {
        ExamTrial {
            anchor: self.attempt.anchor,
            start: self.attempt.start,
            trial: self.attempt.trial,
            draw_height: self.terms.heights.draw_input,
        }
    }

    pub fn check_draw(
        &self,
        order: &BlockHistory,
        u: &body::Improvement<'_>,
        view: Hash,
        draw: Hash,
    ) -> Result<TrialDraw> {
        let claim = TrialDraw {
            context: self.terms.context,
            input_height: u.trial.draw_height,
            input_block: u.trial.draw_block,
            seed: u.trial.seed,
            view: u.view,
            draw: u.draw,
        };
        // Order has authenticated the exact delay against the same checked
        // ancestor before View or item evaluation.
        verify_trial_draw(
            self.terms.heights,
            self.terms.context,
            order.height(),
            order.id_at(u.trial.draw_height),
            claim,
            |_, _, _| Ok(u.trial.seed),
            |_| Ok((view, draw)),
        )
        .map_err(AdmissionError::from)?;
        Ok(claim)
    }

    pub fn apply<D>(
        &self,
        context: Landing<'_, D>,
        journal: &mut HeightJournal<'_>,
        panel_work: impl Fn(&Manifest) -> Result<u128>,
    ) -> Result<Applied> {
        self.apply_prefix(context, journal, panel_work, false)
    }

    /// Every accepted ordinary write and read since this window's start.
    fn intervening<D>(
        &self,
        parent: &Snapshot<D>,
    ) -> (Vec<nacre_edit::Binding>, Vec<nacre_edit::Binding>) {
        let since = |touches: &[(u64, Arc<[nacre_edit::Binding]>)]| {
            touches
                .iter()
                .filter(|(height, _)| *height >= self.attempt.start)
                .flat_map(|(_, rows)| rows.iter().cloned())
                .collect()
        };
        (since(&parent.writes), since(&parent.reads))
    }

    /// Apply one registered edit as a disposable prefix at the next height
    /// of the live parent, before its landing parent exists. This is the
    /// local dry run's application. It uses the same anchor, live parent,
    /// intervening touches, limits,
    /// registered declaration and edit engine as the landing, with only the
    /// inclusion height moved. It checks no admission, opening or award,
    /// which only the landing itself can. The child is installed in the
    /// caller's scratch store. Returns the endpoint manifests and charged positions.
    pub(super) fn preview<D>(
        &self,
        env: &Environment,
        parent: &Snapshot<D>,
        commit: Hash,
        raw: &[u8],
        (effective, envelope): (Exponents, ScoreEnvelope),
    ) -> Result<([Manifest; 2], u128)> {
        let entry = self.entries.get(&commit).ok_or(Failure::NotFound)?;
        let rules = &parent.rules;
        let inclusion = parent
            .release
            .point
            .height
            .checked_add(1)
            .ok_or(crate::ARITHMETIC)?;
        let frozen = self.outcome();
        if frozen.is_some() && envelope.slots == 0 {
            return Err(AdmissionError::Bounds.into());
        }
        let landing_limits = landing_edit_limits(parent, effective, envelope);
        let context = TrialContext {
            first_inclusion: inclusion,
            ..self.context
        };
        let anchor = env
            .store
            .pin(&self.context.anchor, |_| Ok(()))
            .map_err(|error| env.store_error(error))?;
        let parent_pin = env
            .store
            .pin(&parent.release, |_| Ok(()))
            .map_err(|error| env.store_error(error))?;
        let (writes, reads) = self.intervening(parent);
        let prefix = Prefix::from_live_parent(
            &anchor,
            &parent_pin,
            context,
            landing_limits,
            parent.ledger.state().minimum,
            parent.last_structure >= self.attempt.start,
            writes,
        )
        .map_err(|error| env.edit_error(error))?
        .with_intervening_reads(reads);
        let payload = prefix
            .decode_payload(raw)
            .map_err(|error| env.edit_error(error))?;
        let declaration = entry.checked.declaration();
        require(
            payload.declaration(self.context.anchor.point.height, &landing_limits)? == *declaration,
            "registered declaration",
        )?;
        let checked = declaration.check_manifest(anchor.manifest(), context, &self.limits)?;
        let mut locks = AdmissionLocks::new(context, self.limits)?;
        let admitted = locks
            .admit(checked)?
            .ok_or(Failure::Invalid("selected declaration conflict"))?;
        let check_growth = |config: &nacre_store::Config| {
            let frozen = frozen.expect("policy-1 growth");
            outcome_limits::check_growth(
                rules,
                frozen.schedule(),
                config,
                effective,
                envelope,
                parent.parent_delivery.service,
            )
            .map(|_| ())
        };
        let candidate = prefix
            .apply_with_growth(&admitted, &payload, frozen.map(|_| &check_growth as _))
            .map_err(|error| env.edit_error(error))?;
        if frozen.is_none() && !declaration.changes.is_empty() {
            // The same full endpoint price and maxima as the landing, so a
            // preview never passes growth that landing refuses.
            check_growing_prefix(
                rules,
                envelope,
                candidate.manifest().config(),
                envelope.maxima(parent.parent_delivery.service),
            )?;
        }
        env.admit_loose_changes(
            candidate.manifest(),
            candidate
                .fields()
                .iter()
                .map(|(&digest, data)| (digest, data.len() / 4)),
        )?;
        for (&digest, data) in candidate.fields() {
            require(
                env.store
                    .put_field(data)
                    .map_err(|error| env.store_error(error))?
                    == digest,
                "model field",
            )?;
        }
        env.store
            .put_manifest(candidate.manifest())
            .map_err(|error| env.store_error(error))?;
        Ok((
            [parent_pin.manifest().clone(), candidate.manifest().clone()],
            candidate.charge().positions()?,
        ))
    }

    /// Check a proposed single-edit prefix before deriving its score and award.
    /// The caller owns the scratch environment and journal for this attempt.
    pub(super) fn speculate<D>(
        &self,
        context: Landing<'_, D>,
        journal: &mut HeightJournal<'_>,
        panel_work: impl Fn(&Manifest) -> Result<u128>,
    ) -> Result<Applied> {
        require(
            context.improvement.edits.len() == 1 && context.through.is_none(),
            "speculative edit count",
        )?;
        self.apply_prefix(context, journal, panel_work, true)
    }

    fn apply_prefix<D>(
        &self,
        context: Landing<'_, D>,
        journal: &mut HeightJournal<'_>,
        panel_work: impl Fn(&Manifest) -> Result<u128>,
        speculative: bool,
    ) -> Result<Applied> {
        let rules = &context.parent.rules;
        let u = context.improvement;
        let ids: Vec<_> = u.edits.iter().map(|edit| edit.opening.commit).collect();
        check_registration_root(&ids, Some(u.root))?;
        let height = journal.height();
        let frozen = self.outcome();
        let version = if frozen.is_some() {
            TrainingVersion::Active
        } else {
            TrainingVersion::Prepared
        };
        let (effective, envelope) = if frozen.is_some() {
            let manifest = replay_descriptors!(
                "landing manifest",
                context
                    .env
                    .store
                    .read_manifest(context.parent.release.point.model)
            )
            .map_err(|error| context.env.store_error(error))?;
            self.landing_limits(
                context.parent,
                &manifest,
                context
                    .parent
                    .ledger
                    .ledger()
                    .promised_bounty_work(height)?,
                context.envelope,
            )?
        } else {
            (context.effective, context.envelope)
        };
        let panel = |manifest: &Manifest| -> Result<u128> {
            let stored = panel_work(manifest)?;
            let Some(frozen) = frozen else {
                return Ok(stored);
            };
            let outcome = outcome_limits::outcome_work(
                rules,
                frozen.schedule(),
                manifest.config(),
                effective,
            )?;
            stored.checked_add(outcome).ok_or(crate::ARITHMETIC.into())
        };
        if ids.len() as u128 > u128::from(envelope.slots) {
            return Err(AdmissionError::Bounds.into());
        }
        let limits = nacre_rules::admission::LandingContext {
            height,
            start: self.terms,
            seed: u.trial.seed,
            parent_model: context.parent.release.point.model,
            last_structure: context.parent.last_structure,
            slots: envelope.slots,
            limits: rules.resource_units().limits(
                rules.order.capacity(),
                effective,
                envelope.landing,
            ),
            through: context.through,
        };
        let landing_limits = landing_edit_limits(context.parent, effective, envelope);
        let selected = match context.through {
            Some(count) if count > 0 => ids.get(..count).ok_or(AdmissionError::Bounds)?,
            Some(_) => return Err(AdmissionError::Bounds.into()),
            None => &ids,
        };
        let mut reserved = ResourceCharge::default();
        for id in selected {
            if !context
                .live
                .get(id)
                .is_some_and(|entry| entry.start == self.attempt.start)
            {
                return Err(AdmissionError::Ineligible.into());
            }
            let checked = &self.entries.get(id).ok_or(Failure::Pending)?.checked;
            let declaration = checked.declaration();
            let footprint = checked.charge();
            reserved = reserved.combine(
                ResourceCharge {
                    cells: checked.destination_cells(),
                    structural_cells: checked.structural_cells(),
                    operations: (declaration.changes.len()
                        + declaration
                            .uses
                            .iter()
                            .filter(|u| u.mode == nacre_edit::Mode::Write)
                            .count()) as u128,
                    uses: declaration.uses.len() as u128,
                    declaration_bytes: checked.encoded_bytes(),
                    positions: footprint.positions()?,
                    chunk_bytes: footprint.bytes,
                    ..ResourceCharge::default()
                },
                limits.limits,
            )?;
        }
        let anchor = replay_descriptors!(
            "model pin",
            context.env.store.pin(&self.context.anchor, |_| Ok(()))
        )
        .map_err(|error| context.env.store_error(error))?;
        let parent_pin = context
            .env
            .store
            .pin(&context.parent.release, |_| Ok(()))
            .map_err(|error| context.env.store_error(error))?;
        let (intervening_writes, intervening_reads) = self.intervening(context.parent);
        let mut prefix = Prefix::from_live_parent(
            &anchor,
            &parent_pin,
            self.context,
            landing_limits,
            context.parent.ledger.state().minimum,
            context.parent.last_structure >= self.attempt.start,
            intervening_writes,
        )
        .map_err(|error| context.env.edit_error(error))?
        .with_intervening_reads(intervening_reads);
        let mut locks = AdmissionLocks::new(self.context, self.limits)?;
        let mut models = vec![parent_pin.manifest().clone()];
        let mut awards = Vec::new();
        let mut operations = Vec::new();
        let mut charge = ResourceCharge::default();
        let mut largest_record = 0u128;
        let mut structural = false;
        let mut preserving = false;
        let mut failure = None;
        let mut staged = Vec::with_capacity(selected.len());
        let mut prices = Vec::with_capacity(selected.len());
        let mut staged_journal = journal.clone();
        let maximum_forward = Cell::new(0);
        // V' and B' reached by the earlier growing prefixes of this landing.
        let mut reached = envelope.maxima(context.parent.parent_delivery.service);
        let check_growth = |config: &nacre_store::Config| {
            let frozen = frozen.expect("policy-1 growth");
            let work = outcome_limits::check_growth(
                rules,
                frozen.schedule(),
                config,
                effective,
                envelope,
                context.parent.parent_delivery.service,
            )?;
            maximum_forward.set(maximum_forward.get().max(work));
            Ok(())
        };
        let mut apply = |registered: &nacre_rules::admission::Registration,
                         i: usize|
         -> Result<_> {
            let e = &u.edits[i];
            let entry = self.entries.get(&registered.id).ok_or(Failure::Pending)?;
            require(
                h(HashContext::Commit, &entry.raw) == registered.id,
                "registered bytes",
            )?;
            largest_record = largest_record.max(entry.raw.len() as u128);
            let authority =
                AuthorityContent::from_content(e.authority, rules.terms.authority_policy().caps)?;
            staged_journal.verify_enrolled_opening(&entry.signed, e.core, &authority)?;
            let raw = context
                .input
                .payloads
                .get(&e.opening.payload)
                .ok_or(Failure::Pending)?;
            let actual_payload = h(HashContext::EditPayload, raw);
            if actual_payload != e.opening.payload {
                return Err(Failure::Pending);
            }
            let payload = prefix
                .decode_payload(raw)
                .map_err(|error| context.env.edit_error(error))?;
            let declaration_matches = payload
                .declaration(self.context.anchor.point.height, &landing_limits)?
                == *entry.checked.declaration();
            let binding = RevealBinding {
                context: self.terms.context,
                commit: registered.id,
                author: registered.author,
                hidden: registered.hidden,
                declaration_matches,
                actual_payload,
                actual_length: raw.len() as u64,
            };
            // A Commitment 8 record is hidden under the version 8 tuple.
            if rules.terms.authority_policy().safety {
                e.opening
                    .check_pledged(binding, context.draw, context.draw.draw)
                    .map_err(AdmissionError::from)?;
            } else {
                e.opening
                    .check_for(binding, context.draw, context.draw.draw, version)
                    .map_err(AdmissionError::from)?;
            }
            if u.repair {
                founding::check_repair_signals(e.opening.signals)
                    .map_err(|miss| Failure::Invalid(miss.0))?;
            } else {
                require(
                    e.opening.signals & !context.signal_mask == 0,
                    "inactive proposal signals",
                )?;
            }
            let admitted = locks
                .admit(entry.checked.clone())?
                .ok_or(Failure::Invalid("selected declaration conflict"))?;
            let candidate = prefix
                .apply_with_growth(&admitted, &payload, frozen.map(|_| &check_growth as _))
                .map_err(|error| context.env.edit_error(error))?;
            // Application and price only. The credit and next low are
            // priced on the actual preceding accepted prefix and depend on no
            // quality, so the claimed model and credit are compared here: C,
            // and zero for a standalone repair whatever C is. The claimed
            // quality and gain are decided after scoring, over the measured
            // statistics and this same price (items::Panel::check).
            let price = candidate.price();
            if u.repair {
                // A standalone repair keeps or lowers the size.
                require(!price.grows(), nacre_edit::REPAIR_GROWTH)?;
            }
            if speculative {
                require(entry.signed.bounty().is_none(), "tagged edit")?;
            } else {
                let credit = if u.repair { 0 } else { price.credit.credit };
                require(
                    candidate.manifest().model_hash() == e.after
                        && (context.through.is_some() || credit == e.credit),
                    "accepted edit",
                )?;
            }
            if !entry.checked.declaration().changes.is_empty() {
                structural = true;
                preserving |= service::preserving(entry.checked.declaration());
                if frozen.is_none() {
                    reached = check_growing_prefix(
                        rules,
                        envelope,
                        candidate.manifest().config(),
                        reached,
                    )?;
                }
            }
            let usage = candidate.usage();
            let positions = candidate.charge().positions()?;
            let next_work = panel(candidate.manifest())?;
            let baseline = if i == 0 { panel(&models[0])? } else { 0 };
            let work = nacre_rules::capacity::work_charge(&[baseline, next_work], positions)?;
            let next_charge = ResourceCharge {
                cells: usage.destination_cells,
                source_cells: usage.max_source_cells,
                structural_cells: entry.checked.structural_cells(),
                rank: usage.max_rank,
                operations: usage.operations,
                uses: registered.uses,
                declaration_bytes: entry.checked.encoded_bytes(),
                values: usage.values,
                positions,
                chunk_bytes: candidate.charge().bytes,
                products: usage.products,
                payload_bytes: usage.bytes,
                work,
            };
            charge = charge.combine(next_charge, limits.limits)?;
            staged.push(candidate.fields().clone());
            if speculative || context.through.is_some() {
                prefix
                    .advance_for_evidence(candidate)
                    .map_err(|error| context.env.edit_error(error))?;
            } else {
                // Provisional: a later decision failure drops the whole prefix.
                prefix
                    .install(candidate, e.quality > 0)
                    .map_err(|error| context.env.edit_error(error))?;
                prices.push(price);
            }
            models.push(prefix.manifest().clone());
            if context.through.is_some() {
                return Ok((&entry.checked, next_charge));
            }
            operations.push(
                payload
                    .operations
                    .iter()
                    .filter_map(|op| match op {
                        Op::Replace { values, .. } => Some(DeliveryValues::Replace {
                            values: values.len() as u128,
                        }),
                        Op::LowRankAdd { left, right, .. } => Some(DeliveryValues::LowRankAdd {
                            left: left.len() as u128,
                            right: right.len() as u128,
                        }),
                        Op::Copy { .. } => Some(DeliveryValues::Copy),
                        Op::Zero { .. } if op.destination().is_some() => Some(DeliveryValues::Zero),
                        _ => None,
                    })
                    .collect(),
            );
            if !speculative {
                awards.push(AcceptedAward {
                    commit: registered.id,
                    author: registered.author,
                    gain: e.gain,
                    bounty: entry.signed.bounty(),
                });
            }
            Ok((&entry.checked, next_charge))
        };
        let mut check = |entry: &nacre_rules::admission::Registration, i| {
            apply(entry, i).map_err(|error| {
                failure = Some(error);
                AdmissionError::Ineligible
            })
        };
        // Commitment 8 records land in the version 8 registration order.
        let selection = if rules.terms.authority_policy().safety {
            nacre_rules::admission::admit_pledged_prefix(
                rules.registrations,
                &limits,
                context.live,
                &ids,
                &mut check,
                |a, b| a.conflicts(b),
            )
        } else {
            admit_prefix_for(
                rules.registrations,
                &limits,
                context.live,
                &ids,
                version,
                &mut check,
                |a, b| a.conflicts(b),
            )
        };
        if let Some(error) = failure {
            return Err(error);
        }
        selection?;
        // All listed edits and cumulative limits have passed. Only now make
        // the loose input objects available to scoring and the openings to
        // the caller's private settlement journal.
        for (manifest, fields) in models[1..].iter().zip(staged) {
            context.env.admit_loose_changes(
                manifest,
                fields
                    .iter()
                    .map(|(&digest, data)| (digest, data.len() / 4)),
            )?;
            for (digest, data) in fields {
                require(
                    replay_descriptors!("model field write", context.env.store.put_field(&data))
                        .map_err(|error| context.env.store_error(error))?
                        == digest,
                    "model field",
                )?;
            }
            replay_descriptors!(
                "model manifest write",
                context.env.store.put_manifest(manifest)
            )
            .map_err(|error| context.env.store_error(error))?;
        }
        *journal = staged_journal;
        Ok(Applied {
            awards,
            models,
            prefix,
            operations,
            charge,
            structural,
            preserving,
            largest_record,
            prices,
            outcome: frozen.cloned(),
            maximum_forward: maximum_forward.get(),
        })
    }
}

/// The edit limits at a landing: the effective scaled limits with the
/// landing's slots, score budget and historical job work.
fn landing_edit_limits<D>(
    parent: &Snapshot<D>,
    effective: Exponents,
    envelope: ScoreEnvelope,
) -> nacre_edit::Limits {
    landing_limits(
        &parent.rules,
        parent.parent_delivery.service,
        effective,
        envelope,
    )
}

/// [`landing_edit_limits`] from V at the parent, shared with the local
/// landing read. The score budget is the landing ceiling. A promised bounty
/// is a floor of that budget, and only performed jobs consume work, so it
/// never reduces the ceiling (16 Capacity).
pub(super) fn landing_limits(
    rules: &Rules,
    historical_service: u128,
    effective: Exponents,
    envelope: ScoreEnvelope,
) -> nacre_edit::Limits {
    let mut limits = rules.scaled_limits(effective);
    limits.edits = u128::from(envelope.slots);
    limits.score_budget = envelope.landing;
    limits.historical_job_work = historical_service;
    limits
}

pub(super) struct Landing<'a, D> {
    pub env: &'a Environment,
    pub parent: &'a Snapshot<D>,
    pub live: &'a LiveRegistrations,
    pub input: &'a BlockInput,
    pub improvement: &'a body::Improvement<'a>,
    pub effective: Exponents,
    pub envelope: ScoreEnvelope,
    pub draw: TrialDraw,
    pub through: Option<usize>,
    pub signal_mask: u32,
}

pub(super) struct Applied {
    pub awards: Vec<AcceptedAward>,
    pub models: Vec<Manifest>,
    pub prefix: Prefix,
    pub operations: Vec<Vec<DeliveryValues>>,
    pub charge: ResourceCharge,
    pub structural: bool,
    pub preserving: bool,
    pub largest_record: u128,
    /// The application's price of each listed landing edit on its actual
    /// preceding accepted record, for the final credited decision after
    /// scoring. Empty for a speculative or evidence prefix.
    pub prices: Vec<nacre_edit::EditPrice>,
    outcome: Option<Arc<FrozenTrial>>,
    maximum_forward: u128,
}

/// The forward checks of one resulting growing prefix X within the
/// envelope's landing ceiling, on the same endpoint price at registration
/// and landing: `2p(X)+4A(X)+1073741824+V'` and the standalone 3B', with
/// V' and B' enlarged from the maxima `reached` by the earlier prefixes.
/// Returns the maxima to carry to the next prefix.
pub(super) fn check_growing_prefix(
    rules: &Rules,
    envelope: ScoreEnvelope,
    config: &nacre_model::Config,
    reached: Maxima,
) -> Result<Maxima> {
    let price = items::panel_price(config, rules.terms.safety().is_some())?;
    let service = config.service_work().map_err(nacre_store::Error::from)?;
    Ok(envelope.check_prefix(price, service, reached)?)
}

/// V' and B' after reaching X for the post-decay check of X.
pub(super) fn post_decay_maxima(
    rules: &Rules,
    parent: nacre_rules::capacity::ParentDelivery,
    x: nacre_rules::capacity::PanelPrice,
    service: u128,
) -> nacre_rules::capacity::Maxima {
    nacre_rules::capacity::Maxima {
        service: if super::stable::protects_stable(rules) {
            parent.service.max(service)
        } else {
            service
        },
        job: parent.job.max(x.single),
    }
}

pub(super) fn within_one_unit<D>(
    parent: &Snapshot<D>,
    result: &Applied,
    encoded_comparison: usize,
    promised_bounty: u128,
) -> Result<bool> {
    let rules = &parent.rules;
    let capacity = rules.order.capacity();
    let limit = Exponents::default();
    let price = parent.parent_delivery;
    if let Some(frozen) = &result.outcome {
        let one_unit = outcome_limits::envelope(
            rules,
            frozen.schedule(),
            result.models[0].config(),
            price.service,
            limit,
            limit,
            promised_bounty,
        )?;
        let fits = result.models.len() == 2
            && one_unit.slots == 1
            && result.maximum_forward <= one_unit.landing
            && outcome_limits::one_unit_comparison_fits(
                rules,
                frozen.schedule().rows(),
                encoded_comparison,
            )
            && result.largest_record <= rules.registrations.record_bytes;
        return Ok(nacre_rules::admission::check_regular_one_unit(
            rules.resource_units(),
            capacity,
            rules.terms.mining.unbonded_budget.min(one_unit.landing),
            result.charge,
            fits,
        )
        .is_ok());
    }
    let manifest = result.prefix.manifest();
    let config = manifest.config();
    let child_price = items::panel_price(config, rules.terms.safety().is_some())?;
    let child_service = config.service_work().map_err(nacre_store::Error::from)?;
    let one_unit = price.envelope(
        capacity.score_unit,
        limit,
        limit,
        price.service,
        promised_bounty,
    )?;
    let forward_fit = nacre_rules::capacity::check_after_decay(
        capacity,
        child_price,
        post_decay_maxima(rules, price, child_price, child_service),
        nacre_rules::capacity::shortest_editable_field(manifest)?,
        rules.limits.text_bytes,
    )
    .is_ok()
        && one_unit
            .check_forward(child_price, price.service, child_service)
            .is_ok();
    let fits = encoded_comparison < (1 << 20)
        && result.largest_record <= rules.registrations.record_bytes
        && forward_fit;
    Ok(nacre_rules::admission::check_regular_one_unit(
        rules.resource_units(),
        capacity,
        rules.terms.mining.unbonded_budget,
        result.charge,
        fits,
    )
    .is_ok())
}

#[cfg(test)]
impl Window {
    pub fn registrations(&self) -> usize {
        self.entries.len()
    }
}

/// Founding edit and standalone repair acceptance. Both modes keep the
/// common 06 trial, registration, opening, ordering, draw and availability
/// tests. These checks run on the verified columns of each child at its
/// real prefix, after every permanent test has been checked on that exact
/// endpoint.
pub mod founding {
    use nacre_codec::Hash;

    use crate::node::coverage::Roster;

    /// The body alternative carrying the accepted openings.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Mode {
        /// `improvement`, signed with `repair_only=false`.
        Ordinary,
        /// `repair`, one opening signed with `repair_only=true`.
        Repair,
    }

    /// Terms signed at registration and opening.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Signed {
        pub repair_only: bool,
        pub expected: Option<Hash>,
        pub bounty: bool,
        pub signals: u32,
        pub author: Hash,
        pub commit: Hash,
    }

    /// The verified facts of one child against its real before endpoint.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Measured {
        /// Actual paired D.
        pub quality: i64,
        /// se derived from the rows.
        pub se: u64,
        /// All old guards, graded margins and the eight fresh vetoes.
        pub guards_pass: bool,
        pub quality_pass: bool,
        /// U=0 for every permanent test 0..N−1 on this exact endpoint.
        pub tests_pass: bool,
        /// Full 04 application and capacity checks.
        pub edit_checks: bool,
        /// S and S′.
        pub size: u128,
        pub candidate_size: u128,
        /// The 04 prune credit C on the actual preceding record.
        pub credit: u64,
        /// The 04 growth charge K of S′ over S.
        pub charge: u64,
        pub before: Hash,
        pub after: Hash,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Thresholds {
        pub floor: u64,
        pub z: u64,
    }

    /// `Accepted.quality, credit, gain` of an accepted child.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Accepted {
        pub quality: i64,
        pub credit: u64,
        pub gain: u64,
        pub after: Hash,
    }

    /// A miss the producer omits. Listing it makes the block invalid.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Miss(pub &'static str);

    pub(super) fn check_repair_signals(signals: u32) -> Result<(), Miss> {
        if signals != 0 {
            return Err(Miss("standalone repair signals"));
        }
        Ok(())
    }

    /// `expected=Some(M)` is checked only at position zero against the
    /// actual parent model. A prediction grants no rebase permission.
    pub fn check_expected(
        position: usize,
        expected: Option<Hash>,
        parent: Hash,
    ) -> Result<(), Miss> {
        match expected {
            None => Ok(()),
            Some(model) if position == 0 && model == parent => Ok(()),
            Some(_) => Err(Miss("expected parent model")),
        }
    }

    /// One child in the selected mode at its position.
    pub fn accept(
        mode: Mode,
        position: usize,
        parent: Hash,
        signed: &Signed,
        measured: &Measured,
        thresholds: Thresholds,
        outstanding: bool,
    ) -> Result<Accepted, Miss> {
        check_expected(position, signed.expected, parent)?;
        if !measured.edit_checks || !measured.guards_pass || !measured.tests_pass {
            return Err(Miss("edit, guard or permanent test"));
        }
        if measured.quality < 0 {
            return Err(Miss("negative paired quality"));
        }
        match mode {
            Mode::Ordinary => {
                if signed.repair_only {
                    return Err(Miss("repair opening in an improvement"));
                }
                // quality_pass is reported, never required: a credited
                // prune passes on G alone (04 Kinds and prune credit).
                let shrinks = measured.candidate_size < measured.size;
                if measured.quality == 0 && (!shrinks || measured.credit == 0) {
                    return Err(Miss("zero quality without strict shrink and credit"));
                }
                // K is compared before the subtraction.
                let gross = (measured.quality as u128) + u128::from(measured.credit);
                if gross <= u128::from(measured.charge) {
                    return Err(Miss(nacre_edit::UNPAID_GROWTH));
                }
                let gain = gross - u128::from(measured.charge);
                let floor = u128::from(thresholds.floor)
                    + u128::from(thresholds.z) * u128::from(measured.se);
                if gain < floor {
                    return Err(Miss("gain below the uncertainty floor"));
                }
                Ok(Accepted {
                    quality: measured.quality,
                    credit: measured.credit,
                    gain: u64::try_from(gain).map_err(|_| Miss("credited gain"))?,
                    after: measured.after,
                })
            }
            Mode::Repair => {
                if !signed.repair_only || signed.expected != Some(parent) || signed.bounty {
                    return Err(Miss("standalone repair terms"));
                }
                check_repair_signals(signed.signals)?;
                if position != 0 || !outstanding || measured.after == measured.before {
                    return Err(Miss("standalone repair precondition"));
                }
                if measured.candidate_size > measured.size {
                    return Err(Miss(nacre_edit::REPAIR_GROWTH));
                }
                // Strict shrink, positive credit, quality_pass, the floor and
                // block demand are waived here alone. D=0 at equal size qualifies.
                Ok(Accepted {
                    quality: measured.quality,
                    credit: 0,
                    gain: 0,
                    after: measured.after,
                })
            }
        }
    }

    /// The 37 fact of the first clearing edit, before funding.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct RepairFact {
        pub commit: Hash,
        pub episode: u64,
        pub height: u64,
        pub before: Hash,
        pub after: Hash,
        pub count: u64,
        pub quality: i64,
        pub author: Hash,
        pub funded: Option<u64>,
    }

    /// The landing's effect on header, clocks and settlement.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct Effects {
        pub accepted: Vec<Accepted>,
        /// Header and 23 gain; zero for a standalone repair.
        pub gain: u64,
        /// The 07 reward is computed once only for an ordinary improvement.
        pub rewarded: bool,
        /// Added to the improvement count, last_target and success clocks.
        pub improvements: u64,
        /// The historical minimum after the landing.
        pub minimum: u128,
        pub model: Hash,
        pub clearing: Option<RepairFact>,
        /// Signals apply only from qualifying ordinary gains.
        pub signals: bool,
    }

    /// One listed child: its signed terms and verified measurements at the
    /// real prefix, after every earlier omission was rebuilt.
    #[derive(Clone, Copy, Debug)]
    pub struct Listed {
        pub signed: Signed,
        pub measured: Measured,
    }

    /// The landing context after Tx.
    #[derive(Clone, Copy, Debug)]
    pub struct Context {
        pub mode: Mode,
        pub height: u64,
        pub parent: Hash,
        pub minimum: u128,
        pub demand: u64,
        pub thresholds: Thresholds,
    }

    /// Validate an exactly listed sequence. Any listed miss is invalid.
    /// A first accepted child on an open baseline clears every test and
    /// records one repair fact, irrespective of the test count.
    pub fn settle(
        context: Context,
        listed: &[Listed],
        roster: &mut Roster,
    ) -> Result<Effects, Miss> {
        if listed.is_empty() || (context.mode == Mode::Repair && listed.len() != 1) {
            return Err(Miss("listed openings"));
        }
        let open = roster.status().is_open();
        let mut before = context.parent;
        let mut minimum = context.minimum;
        let mut accepted = Vec::with_capacity(listed.len());
        for (position, child) in listed.iter().enumerate() {
            if child.measured.before != before {
                return Err(Miss("comparison before endpoint"));
            }
            let edit = accept(
                context.mode,
                position,
                context.parent,
                &child.signed,
                &child.measured,
                context.thresholds,
                open,
            )?;
            minimum = minimum.min(child.measured.candidate_size);
            before = edit.after;
            accepted.push(edit);
        }
        let gain = accepted
            .iter()
            .map(|edit| u128::from(edit.gain))
            .sum::<u128>();
        if context.mode == Mode::Ordinary && gain < u128::from(context.demand) {
            return Err(Miss("block demand"));
        }
        let clearing = open.then(|| {
            let (cleared, _) = roster.clear();
            let cleared = cleared.expect("open roster");
            let first = &listed[0];
            RepairFact {
                commit: first.signed.commit,
                episode: cleared.episode,
                height: context.height,
                before: first.measured.before,
                after: first.measured.after,
                count: cleared.count,
                quality: first.measured.quality,
                author: first.signed.author,
                funded: None,
            }
        });
        let ordinary = context.mode == Mode::Ordinary;
        Ok(Effects {
            gain: u64::try_from(gain).map_err(|_| Miss("block gain"))?,
            rewarded: ordinary,
            improvements: u64::from(ordinary),
            minimum,
            model: before,
            clearing,
            signals: ordinary,
            accepted,
        })
    }

    /// Producer selection over an ordered candidate list. A known miss is
    /// omitted and every later endpoint is rebuilt on the actual prefix:
    /// `measure(before, index)` reapplies and rescores candidate `index` on
    /// `before`. Returns the indices kept and their measurements.
    pub fn select(
        context: Context,
        candidates: &[Signed],
        roster: &Roster,
        mut measure: impl FnMut(Hash, usize) -> Measured,
    ) -> Vec<Listed> {
        let open = roster.status().is_open();
        let mut before = context.parent;
        let mut kept = Vec::new();
        for (index, signed) in candidates.iter().enumerate() {
            let measured = measure(before, index);
            let position = kept.len();
            if let Ok(edit) = accept(
                context.mode,
                position,
                context.parent,
                signed,
                &measured,
                context.thresholds,
                open,
            ) {
                before = edit.after;
                kept.push(Listed {
                    signed: *signed,
                    measured,
                });
                if context.mode == Mode::Repair {
                    break;
                }
            }
        }
        kept
    }

    /// `producer = BlockPay + R div 8 + tips`, with R=0 off an ordinary
    /// improvement. A standalone repair earns no cut.
    pub fn producer_amount(
        block_pay: u128,
        reward: u128,
        tips: u128,
        rewarded: bool,
    ) -> Option<u128> {
        let reward = if rewarded { reward } else { 0 };
        block_pay.checked_add(reward / 8)?.checked_add(tips)
    }

    #[cfg(test)]
    mod tests {
        use nacre_codec::{BoundedBytes, List};

        use super::*;
        use crate::node::coverage::{Mode03, RosterEntry, SafetyTest};

        const P: Hash = [1; 32];
        const AUTHOR: Hash = [0xa0; 32];
        const THRESHOLDS: Thresholds = Thresholds { floor: 4295, z: 8 };

        fn test(i: u32) -> SafetyTest {
            SafetyTest {
                tokenizer: [0x11; 32],
                scorer: [0x22; 32],
                class: 1,
                staged: true,
                prompt: List::new(vec![i]).unwrap(),
                script: BoundedBytes::new(vec![0]).unwrap(),
                mode: Mode03::Greedy,
            }
        }

        fn roster(open: bool) -> Roster {
            let mut roster = Roster::default();
            for i in 0..11 {
                let test = test(i);
                roster
                    .append(
                        RosterEntry {
                            id: test.id(),
                            test,
                            proof: BoundedBytes::new(vec![1]).unwrap(),
                            filing: [3; 32],
                            filed: 200 + u64::from(i),
                            unsafe_on_arrival: false,
                        },
                        open && i >= 9,
                    )
                    .unwrap();
            }
            roster
        }

        fn repair_terms() -> Signed {
            Signed {
                repair_only: true,
                expected: Some(P),
                bounty: false,
                signals: 0,
                author: AUTHOR,
                commit: [0xc0; 32],
            }
        }

        fn flat() -> Measured {
            Measured {
                quality: 0,
                se: 500,
                guards_pass: true,
                quality_pass: false,
                tests_pass: true,
                edit_checks: true,
                size: 1000,
                candidate_size: 1000,
                credit: 0,
                charge: 0,
                before: P,
                after: [2; 32],
            }
        }

        fn context(mode: Mode) -> Context {
            Context {
                mode,
                height: 230,
                parent: P,
                minimum: 1000,
                demand: 17_180,
                thresholds: THRESHOLDS,
            }
        }

        #[test]
        fn flat_fix_no_mint() {
            let mut open = roster(true);
            assert_eq!(open.status().open_since, Some(209));
            let listed = [Listed {
                signed: repair_terms(),
                measured: flat(),
            }];
            let effects = settle(context(Mode::Repair), &listed, &mut open).unwrap();
            assert_eq!(
                effects.accepted,
                [Accepted {
                    quality: 0,
                    credit: 0,
                    gain: 0,
                    after: [2; 32]
                }]
            );
            assert_eq!(
                (effects.gain, effects.rewarded, effects.improvements),
                (0, false, 0)
            );
            assert!(!effects.signals);
            assert_eq!(effects.minimum, 1000);
            assert_eq!(effects.model, [2; 32]);
            assert_eq!(
                effects.clearing,
                Some(RepairFact {
                    commit: [0xc0; 32],
                    episode: 209,
                    height: 230,
                    before: P,
                    after: [2; 32],
                    count: 11,
                    quality: 0,
                    author: AUTHOR,
                    funded: None,
                })
            );
            assert_eq!(open.status().cleared_through, 11);
            assert_eq!(open.status().open_since, None);
            // The producer still gets BlockPay plus tips, no cut.
            assert_eq!(
                producer_amount(nacre_rewards::BLOCK_PAY, 385_802, 7, effects.rewarded),
                Some(25_000_007)
            );

            // Each listed mutation is invalid.
            let mutate = |change: &dyn Fn(&mut Signed, &mut Measured)| {
                let (mut signed, mut measured) = (repair_terms(), flat());
                change(&mut signed, &mut measured);
                settle(
                    context(Mode::Repair),
                    &[Listed { signed, measured }],
                    &mut roster(true),
                )
            };
            assert!(mutate(&|_, m| m.quality = -1).is_err());
            assert!(mutate(&|s, _| s.signals = 1).is_err());
            assert!(mutate(&|_, m| m.after = m.before).is_err());
            assert!(mutate(&|s, _| s.expected = Some([9; 32])).is_err());
            assert!(mutate(&|s, _| s.expected = None).is_err());
            assert!(mutate(&|s, _| s.bounty = true).is_err());
            assert!(mutate(&|s, _| s.repair_only = false).is_err());
            assert!(mutate(&|_, m| m.tests_pass = false).is_err());
            assert!(mutate(&|_, m| m.guards_pass = false).is_err());
            assert!(
                settle(context(Mode::Repair), &listed, &mut roster(false)).is_err(),
                "no outstanding behavior"
            );
            let second = Listed {
                signed: repair_terms(),
                measured: Measured {
                    before: [2; 32],
                    after: [3; 32],
                    ..flat()
                },
            };
            assert!(
                settle(
                    context(Mode::Repair),
                    &[listed[0], second],
                    &mut roster(true)
                )
                .is_err()
            );
            assert!(settle(context(Mode::Ordinary), &listed, &mut roster(true)).is_err());
            // A smaller size lowers the minimum without credit.
            let smaller = Listed {
                signed: repair_terms(),
                measured: Measured {
                    candidate_size: 900,
                    ..flat()
                },
            };
            let effects = settle(context(Mode::Repair), &[smaller], &mut roster(true)).unwrap();
            assert_eq!((effects.minimum, effects.accepted[0].credit), (900, 0));

            // Ordinary mode: D=20000, se=0, demand 17180, no credit.
            let ordinary = |after: u8, before: Hash| Listed {
                signed: Signed {
                    repair_only: false,
                    expected: None,
                    ..repair_terms()
                },
                measured: Measured {
                    quality: 20_000,
                    se: 0,
                    quality_pass: true,
                    before,
                    after: [after; 32],
                    ..flat()
                },
            };
            let mut open = roster(true);
            let effects = settle(context(Mode::Ordinary), &[ordinary(2, P)], &mut open).unwrap();
            assert_eq!(
                (effects.gain, effects.rewarded, effects.improvements),
                (20_000, true, 1)
            );
            assert!(effects.signals);
            assert_eq!(effects.clearing.unwrap().episode, 209);
            // Subsequent qualifying edits get ordinary shares only.
            let effects = settle(
                context(Mode::Ordinary),
                &[ordinary(2, P), ordinary(3, [2; 32])],
                &mut roster(true),
            )
            .unwrap();
            assert_eq!(effects.accepted.len(), 2);
            assert_eq!(effects.clearing.unwrap().after, [2; 32]);
            // An already clean baseline earns no repair fact.
            let effects = settle(
                context(Mode::Ordinary),
                &[ordinary(2, P)],
                &mut roster(false),
            )
            .unwrap();
            assert_eq!(effects.clearing, None);
            // Below demand, or below Floor + 8 se.
            let low = Context {
                demand: 20_001,
                ..context(Mode::Ordinary)
            };
            assert!(settle(low, &[ordinary(2, P)], &mut roster(true)).is_err());
            let mut noisy = ordinary(2, P);
            noisy.measured.se = 2_000;
            assert!(settle(context(Mode::Ordinary), &[noisy], &mut roster(true)).is_err());
            // A flat ordinary edit needs strict shrink and positive credit.
            let mut flat_ordinary = ordinary(2, P);
            flat_ordinary.measured.quality = 0;
            flat_ordinary.measured.credit = 5_000;
            let free = Context {
                demand: 0,
                ..context(Mode::Ordinary)
            };
            assert_eq!(
                settle(free, &[flat_ordinary], &mut roster(false)),
                Err(Miss("zero quality without strict shrink and credit"))
            );
            flat_ordinary.measured.candidate_size = 999;
            let effects = settle(free, &[flat_ordinary], &mut roster(false)).unwrap();
            assert_eq!((effects.gain, effects.minimum), (5_000, 999));
            flat_ordinary.measured.credit = 0;
            assert!(settle(free, &[flat_ordinary], &mut roster(false)).is_err());
        }

        /// A prune passes on G = D + C without quality_pass (D = 0 included),
        /// and growth pays its charge K out of D + C.
        #[test]
        fn prune_without_quality_pass_and_growth_charge() {
            let ordinary = |quality, size, candidate_size, credit, charge| Listed {
                signed: Signed {
                    repair_only: false,
                    expected: None,
                    ..repair_terms()
                },
                measured: Measured {
                    quality,
                    se: 0,
                    quality_pass: false,
                    size,
                    candidate_size,
                    credit,
                    charge,
                    ..flat()
                },
            };
            let demand = |demand| Context {
                demand,
                ..context(Mode::Ordinary)
            };
            // Seven releases at the starting minimum with D = se = 0, the
            // guards passing and demand 4295: C = 4300 lands on G alone,
            // without quality_pass, as in live replay.
            let launch = 549_913_472;
            let prune = ordinary(0, launch, launch - 5_508_615, 4300, 0);
            let effects = settle(demand(4295), &[prune], &mut roster(false)).unwrap();
            assert_eq!((effects.accepted[0].credit, effects.gain), (4300, 4300));
            // The same prune with D = 1 lands on D + C.
            let prune = ordinary(1, launch, launch - 5_508_615, 4300, 0);
            let effects = settle(demand(4295), &[prune], &mut roster(false)).unwrap();
            assert_eq!(
                (
                    effects.accepted[0].credit,
                    effects.gain,
                    effects.improvements
                ),
                (4300, 4301, 1)
            );
            // Growth with a small gain is refused; with enough it pays D − K.
            let small = ordinary(5_000, 1000, 2000, 0, 1_000);
            let unpaid = ordinary(1_000, 1000, 2000, 0, 1_000);
            assert_eq!(
                settle(demand(0), &[unpaid], &mut roster(false)),
                Err(Miss(nacre_edit::UNPAID_GROWTH))
            );
            let paid = ordinary(6_000, 1000, 2000, 0, 1_000);
            let effects = settle(demand(4295), &[paid], &mut roster(false)).unwrap();
            assert_eq!(effects.gain, 5_000);
            assert_eq!(
                settle(demand(4295), &[small], &mut roster(false)),
                Err(Miss("gain below the uncertainty floor"))
            );
            // A standalone repair that grows is refused.
            let grown = Listed {
                signed: repair_terms(),
                measured: Measured {
                    candidate_size: 1001,
                    ..flat()
                },
            };
            assert_eq!(
                settle(context(Mode::Repair), &[grown], &mut roster(true)),
                Err(Miss(nacre_edit::REPAIR_GROWTH))
            );
        }

        #[test]
        fn stale_prediction_and_omitted_middle_edit() {
            // A prediction is checked only at position zero against P.
            assert!(check_expected(0, Some(P), P).is_ok());
            assert!(check_expected(0, Some([9; 32]), P).is_err());
            assert!(check_expected(1, Some(P), P).is_err());
            assert!(check_expected(1, None, P).is_ok());
            // Omit the middle of three edits and rebuild the last comparison
            // on the first after.
            let signed = Signed {
                repair_only: false,
                expected: None,
                bounty: false,
                signals: 0,
                author: AUTHOR,
                commit: [0xc0; 32],
            };
            let candidates = [
                signed,
                Signed {
                    expected: Some([9; 32]),
                    ..signed
                },
                signed,
            ];
            let mut seen = Vec::new();
            let kept = select(
                Context {
                    demand: 0,
                    ..context(Mode::Ordinary)
                },
                &candidates,
                &roster(false),
                |before, index| {
                    seen.push((before, index));
                    Measured {
                        quality: 20_000,
                        se: 0,
                        quality_pass: true,
                        before,
                        after: [10 + index as u8; 32],
                        ..flat()
                    }
                },
            );
            assert_eq!(kept.len(), 2);
            assert_eq!(seen, [(P, 0), ([10; 32], 1), ([10; 32], 2)]);
            assert_eq!(kept[1].measured.before, [10; 32]);
            let effects = settle(
                Context {
                    demand: 0,
                    ..context(Mode::Ordinary)
                },
                &kept,
                &mut roster(false),
            )
            .unwrap();
            assert_eq!(effects.model, [12; 32]);
            // Listing the stale prediction anywhere is invalid.
            let stale = Listed {
                signed: candidates[1],
                measured: Measured {
                    before: [10; 32],
                    after: [11; 32],
                    quality: 20_000,
                    se: 0,
                    quality_pass: true,
                    ..flat()
                },
            };
            assert!(
                settle(
                    Context {
                        demand: 0,
                        ..context(Mode::Ordinary)
                    },
                    &[kept[0], stale],
                    &mut roster(false)
                )
                .is_err()
            );
            // A comparison against the wrong before endpoint is invalid.
            let mut wrong = kept[1];
            wrong.measured.before = P;
            assert!(
                settle(
                    Context {
                        demand: 0,
                        ..context(Mode::Ordinary)
                    },
                    &[kept[0], wrong],
                    &mut roster(false)
                )
                .is_err()
            );
        }
    }
}
