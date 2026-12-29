use super::*;
use crate::HeaderEnvelope;
use crate::node::capacity::{
    Category, MemoryAllowance, Plan, ReplayDemand, Report, manifest_memory,
};
use crate::node::policy1::{journal, usage};
use nacre_codec::SeenAddresses;

pub(super) fn plan_catalog_write(
    plan: &mut Plan,
    root: &Path,
    category: Category,
    bytes: u128,
) -> Result<()> {
    if bytes != 0 {
        let exam = root.join("exam");
        plan.append(&exam, category, bytes - 8)?;
        plan.writes(&exam, category, 8)?;
    }
    Ok(())
}

// Keep the planner's shared-allocation index within sampled headroom.
// B-tree node overhead is bounded conservatively per stored address.
struct PlanningAddresses {
    addresses: BTreeSet<usize>,
    allowance: MemoryAllowance,
    refused: u128,
}

impl PlanningAddresses {
    const ENTRY_BYTES: u128 = (2 * size_of::<usize>() + 64) as u128;
}

impl nacre_codec::SeenAddresses for PlanningAddresses {
    fn insert(&mut self, address: usize) -> bool {
        if self.refused != 0 || self.addresses.contains(&address) {
            return false;
        }
        let next = (self.addresses.len() as u128 + 1) * Self::ENTRY_BYTES;
        if !self
            .allowance
            .remaining()
            .is_some_and(|bytes| bytes >= next)
        {
            self.refused = next;
            return false;
        }
        self.addresses.insert(address)
    }
}

#[derive(Clone, Copy)]
enum InputWrite {
    No,
    Next,
    // The slot this input takes in a batch commit (12 §6).
    Batch(u64),
}

pub(super) struct SnapshotAdmission<D> {
    pub report: Report,
    pub store: Store,
    pub target: Option<SnapshotTarget<D>>,
}

pub(super) struct SnapshotTarget<D> {
    pub state: Arc<Snapshot<D>>,
    pub rules: Option<Hash>,
}

pub(super) struct SnapshotLookback<'a, D> {
    env: &'a Environment,
    inputs: &'a BTreeMap<Hash, &'a BlockInput>,
    states: &'a BTreeMap<Hash, Arc<Snapshot<D>>>,
}

impl<D> Snapshot<D> {
    fn replay_index_bytes(&self) -> u128 {
        let map_entries = (self.windows.len() + self.trial_exams.len()) as u128 * 64;
        let edits = (self.writes.len() + self.reads.len()) as u128
            * size_of::<(u64, Arc<[nacre_edit::Binding]>)>() as u128;
        let openings = self
            .openings
            .values()
            .map(|opening| (2 * size_of::<(Hash, Opened)>() + 64 + opening.tx.len()) as u128)
            .sum::<u128>();
        map_entries
            + edits
            + openings
            + self.exams.clone_index_bytes()
            + self.upgrades.clone_index_bytes()
            + self.live_registrations.capacity_bytes()
            + self.capacity.capacity_bytes()
            + (self.services.len() * size_of::<u128>()
                + self.service_history.len() * size_of::<Arc<service::Point>>())
                as u128
    }
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    fn capacity_plan(&self, manifest: &Manifest, allowance: MemoryAllowance) -> Result<Plan> {
        let mut plan = Plan::default();
        plan.bound_inventory(allowance);
        allowance.check(capacity::report_workspace())?;
        plan.inventory(&self.root, capacity::node_file)?;
        let model = self.env.store.root();
        if !model.starts_with(&self.root) {
            plan.inventory(model, capacity::model_file)?;
        }
        plan.model(manifest);
        plan.category(Category::CacheAndScales).logical =
            nacre_scorer::cost::packed_bytes(manifest.config())?;
        plan.category(Category::CanonicalModel).retained_memory = manifest_memory(manifest)
            + self
                .model_pins
                .values()
                .map(|pin| pin.availability.retained_memory())
                .sum::<u128>();
        let (staged, historical) = self
            .source
            .reader()?
            .capacity_catalog_bytes(&self.published.tip.upgrades);
        plan.reclassify(Category::LivePools, Category::StagedPools, staged);
        plan.reclassify(Category::LivePools, Category::HistoricalViews, historical);
        let (catalog_index, max_job) = self.source.reader()?.capacity_index();
        plan.category(Category::LivePools).retained_memory = catalog_index;
        let inventory = plan.inventory_memory() + capacity::report_workspace();
        let mut seen = PlanningAddresses {
            addresses: BTreeSet::new(),
            allowance: allowance.reserve(inventory)?,
            refused: 0,
        };
        for entry in self.nodes.values() {
            let state = &entry.state;
            plan.category(Category::WorkHistory).retained_memory += state.capacity.capacity_bytes();
            let [ledger, facts, seals, novelty] = state.ledger.ledger().capacity_bytes(&mut seen);
            plan.category(Category::Ledger).retained_memory += ledger;
            plan.category(Category::PermanentFacts).retained_memory += facts;
            plan.category(Category::Seals).retained_memory += seals;
            plan.category(Category::Novelty).retained_memory += novelty;
            let [pools, novelty, views] = state.exams.capacity_bytes(&mut seen);
            plan.category(Category::LivePools).retained_memory += pools;
            plan.category(Category::Novelty).retained_memory += novelty;
            let (staged, migration) = state.upgrades.capacity_bytes(&mut seen);
            plan.category(Category::StagedPools).retained_memory += staged;
            plan.category(Category::Migration).retained_memory += migration;
            plan.category(Category::HistoricalViews).retained_memory +=
                views + size_of::<Snapshot<D>>() as u128;
            let receipts = state.receipts.capacity() * size_of::<Receipt>();
            plan.category(Category::Ledger).retained_memory += receipts as u128;
            let trial_records =
                state.registered.capacity() * size_of::<nacre_rules::admission::Registration>();
            plan.category(Category::HistoricalViews).retained_memory +=
                state.live_registrations.capacity_bytes() + trial_records as u128;
            for window in state.windows.values() {
                if seen.insert(Arc::as_ptr(window) as usize) {
                    plan.category(Category::HistoricalViews).retained_memory +=
                        window.capacity_bytes(&mut seen);
                    let [ledger, facts, seals, novelty] = window.snapshot.capacity_bytes(&mut seen);
                    plan.category(Category::Ledger).retained_memory += ledger;
                    plan.category(Category::PermanentFacts).retained_memory += facts;
                    plan.category(Category::Seals).retained_memory += seals;
                    plan.category(Category::Novelty).retained_memory += novelty;
                }
            }
            for history in state.trial_exams.values() {
                if seen.insert(Arc::as_ptr(history) as usize) {
                    let [pool, novelty, views] = history.capacity_bytes(&mut seen);
                    plan.category(Category::LivePools).retained_memory += pool;
                    plan.category(Category::Novelty).retained_memory += novelty;
                    plan.category(Category::HistoricalViews).retained_memory += views;
                }
            }
            for point in &state.service_history {
                if seen.insert(Arc::as_ptr(point) as usize) {
                    plan.category(Category::HistoricalViews).retained_memory +=
                        point.capacity_bytes();
                }
            }
            plan.category(Category::HistoricalViews).retained_memory +=
                state.services.capacity() as u128 * 16;
            plan.category(Category::DisputeInputs).retained_memory += state
                .openings
                .values()
                .map(|opening| (size_of::<Opened>() + 56 + opening.tx.capacity()) as u128)
                .sum::<u128>();
            if let Some(panel) = &entry.panel {
                plan.category(Category::ItemChecks).retained_memory +=
                    panel.capacity_bytes(max_job);
            }
            plan.category(Category::Lookback).retained_memory +=
                (size_of::<Entry<D>>() + entry.children.capacity() * size_of::<Hash>()) as u128;
            seen.allowance.check(seen.refused)?;
        }
        plan.category(Category::WorkHistory).retained_memory += self
            .cursors
            .values()
            .map(|cursor| cursor.capacity_bytes(&mut seen))
            .sum::<u128>();
        plan.category(Category::DisputeInputs).retained_memory += self.inputs.memory_bytes()
            + self
                .verdicts
                .values()
                .map(|entry| (entry.verdict.proof.capacity() + 80) as u128)
                .sum::<u128>();
        seen.allowance.check(seen.refused)?;
        plan.note_planning_peak(
            seen.allowance.reserved_bytes()
                + seen.addresses.len() as u128 * PlanningAddresses::ENTRY_BYTES,
        );
        Ok(plan)
    }

    /// Inventory the checked node and its next scheduled activation, if any.
    pub fn preflight(&self) -> Result<Report> {
        let parent = &self.published.tip;
        let available = self.env.capacity_source.try_memory()?;
        let allowance = MemoryAllowance::new(available);
        let manifest_read = self.manifest_workspace(parent.release.point.model)?;
        allowance.check(manifest_read)?;
        let manifest = self.env.store.read_manifest(parent.release.point.model)?;
        let mut plan =
            self.capacity_plan(&manifest, allowance.reserve(manifest_memory(&manifest))?)?;
        plan.note_planning_peak(manifest_read);
        let order = self.selected_order()?;
        if let Some(height) = parent.release.point.height.checked_add(1)
            && let Some(live) = parent.upgrades.due(height)
            && order.rejection_at(height).is_none()
        {
            self.plan_activation(&mut plan, live, &manifest, true, allowance)?;
        }
        plan.report_with_memory(self.env.capacity_source.as_ref(), available)
    }

    /// Report the exact export writer plan together with the live node state.
    pub fn preflight_export(
        &self,
        manifest: &Manifest,
        destination: &Path,
        previous: Option<&Path>,
        demand: capacity::ExportDemand,
    ) -> Result<Report> {
        let available = self.env.capacity_source.try_memory()?;
        let mut plan = self.capacity_plan(manifest, MemoryAllowance::new(available))?;
        let probe = capacity::BootstrapProbe::new(self.env.capacity_source.as_ref());
        capacity::export_plan(&mut plan, destination, previous, demand, &probe)?;
        plan.report_with_memory(&probe, available)
    }

    pub(super) fn plan_activation(
        &self,
        plan: &mut Plan,
        live: &upgrade::Live,
        manifest: &Manifest,
        writes: bool,
        allowance: MemoryAllowance,
    ) -> Result<()> {
        if writes {
            let catalog = self
                .source
                .reader()?
                .catalog_writes(live.catalog_inventory());
            plan_catalog_write(plan, &self.root, Category::StagedPools, catalog)?;
        }
        // A replayed migration reinstalls missing loose files from its
        // checked staging inputs, using the same reuse checks as landing.
        if let Some(candidate) = live.capacity_candidate() {
            allowance.check(
                candidate.fields().len() as u128 * 64 + nacre_store::CHUNK_BYTES as u128 * 2,
            )?;
            plan.category(Category::Migration).logical = candidate.stats().encoded_bytes
                + live
                    .migration_fields()
                    .map(|(_, elements)| elements as u128 * 4)
                    .sum::<u128>();
            if writes {
                self.env.plan_loose_changes(
                    plan,
                    Category::Migration,
                    candidate,
                    live.migration_fields(),
                )?;
            }
            let memory = manifest_memory(candidate)
                + manifest_memory(manifest)
                + capacity::model_pin_memory(candidate, self.env.store.root());
            plan.category(Category::Migration).additional_memory += memory;
            let (current, current_scratch) = scoring::endpoint_memory(manifest, true)?;
            let (next, next_scratch) = scoring::endpoint_memory(candidate, true)?;
            let cache = plan.category(Category::CacheAndScales);
            cache.additional_memory = cache
                .additional_memory
                .max(current + next + current_scratch.max(next_scratch));
            let (_, largest_object) = self.source.reader()?.capacity_index();
            plan.category(Category::Migration).additional_memory +=
                capacity::draw_jobs_memory(largest_object);
        }
        let inventory = live
            .catalog_inventory()
            .map(|(_, len)| u128::from(len))
            .max()
            .unwrap_or(0);
        plan.category(Category::Staging).additional_memory += inventory.saturating_mul(2);
        Ok(())
    }

    pub(super) fn plan_stage_capacity(
        &self,
        parent: &Snapshot<D>,
        order: &BlockHistory,
        header: &BlockHeader,
        input: &BlockInput,
        write: bool,
        allowance: capacity::MemoryAllowance,
    ) -> Result<(Plan, bool)> {
        let mode = if write {
            InputWrite::Next
        } else {
            InputWrite::No
        };
        let held = self.usage.reserved();
        let (mut plan, proposals) = self.plan_candidate(
            &self.env.store,
            (parent, order),
            (input, header),
            mode,
            allowance.reserve(held)?,
        )?;
        self.plan_pin_refresh(&mut plan)?;
        plan.category(Category::Serving).additional_memory += held;
        Ok((plan, proposals))
    }

    fn plan_candidate(
        &self,
        store: &Store,
        (parent, order): (&Snapshot<D>, &BlockHistory),
        (input, header): (&BlockInput, &BlockHeader),
        mode: InputWrite,
        allowance: MemoryAllowance,
    ) -> Result<(Plan, bool)> {
        let live = parent.upgrades.due(header.height);
        let rejected = order.rejection_at(header.height).is_some();
        let mut plan = Plan::default();
        let mut demand = ReplayDemand::default();
        let safety = parent.rules.terms.safety().is_some() && header.item_count != 0;
        let safety_rows = safety.then(|| parent.rules.order.safety_rows());
        self.plan_input(&mut plan, &mut demand, input, header, mode, safety_rows)?;
        let version = HeaderEnvelope::decode_framed(&input.header)?.version();
        if version == crate::BlockVersion::Active && header.item_count != 0 {
            let schedule = if live.is_some() || rejected {
                None
            } else {
                order
                    .landing()?
                    .and_then(|(trial, _)| parent.windows.get(&trial.heights.a))
                    .and_then(|window| window.outcome())
                    .map(|frozen| frozen.schedule())
            };
            demand.active_panel(input.body.len() as u128, header.item_count, schedule);
        }
        let mut measure_proposals = false;
        let mut provider = false;
        let mut actions = 0;
        let mut filing_peak = 0;
        if header.tx_count != 0 {
            allowance.check(
                (input.body.len() as u128) * 3
                    + u128::from(header.tx_count) * size_of::<nacre_ledger::SignedTx<'_>>() as u128,
            )?;
            let starts = if live.is_some() || rejected {
                BTreeMap::new()
            } else {
                order
                    .registrations()?
                    .into_iter()
                    .map(|(trial, terms)| (trial.heights.a, terms))
                    .collect()
            };
            let rules = live
                .filter(|live| {
                    !rejected
                        && live.capacity_rules().terms.is_active()
                            == (version == crate::BlockVersion::Active)
                })
                .map_or(parent.rules.as_ref(), upgrade::Live::capacity_rules);
            let mut proposals = 0;
            let mut measure_tx = |tx: &nacre_ledger::SignedTx<'_>| {
                actions += tx.tags().len() as u128;
                proposals += tx.tags().iter().filter(|&&tag| tag == 50).count() as u64;
                provider |= tx.tags() == [53];
                // Policy 1 and the founding profile take only compact Filing 1.
                let target = tx.dispute_proof().and_then(|raw| match version {
                    crate::BlockVersion::Prepared => {
                        archive::capacity_proof_target(raw).map(|(id, _)| id)
                    }
                    crate::BlockVersion::Active | crate::BlockVersion::Founding => {
                        nacre_ledger::CompactFiling::decode_exact(raw)
                            .ok()
                            .map(|filing| filing.block)
                    }
                });
                if let Some(id) = target
                    && let Ok(bytes) = self.inputs.load_bytes(&id)
                {
                    let decoded = self.inputs.record(&id).map_or(0, |record| {
                        capacity::sibling_record_memory(record) - record.load_bytes()
                    });
                    filing_peak = filing_peak.max(bytes + decoded);
                }
            };
            let measured = match version {
                crate::BlockVersion::Prepared | crate::BlockVersion::Founding => {
                    body::capacity_actions(&input.body, header, rules, &starts, measure_tx)
                        .is_some()
                }
                crate::BlockVersion::Active => {
                    // This pass only identifies nested workspaces. Replay
                    // applies the selected historical limits and verifies IDs.
                    let limits = nacre_rules::capacity::WireLimits {
                        body: input.body.len() as u128,
                        payload: u128::from(header.package_bytes),
                        block: u128::from(header.package_bytes) + header.encoded_len() as u128,
                    };
                    let bounds = body::BodyBounds {
                        live: limits,
                        landing: Some(limits),
                        max_edits: header.item_count / crate::shape::STORED_ROWS,
                        migration: false,
                    };
                    body::BodyPrefix::read(&input.body, header, rules, &starts, &bounds, version)
                        .is_ok_and(|(prefix, _, _)| {
                            prefix.txs.iter().for_each(&mut measure_tx);
                            true
                        })
                }
            };
            if !measured {
                proposals = u64::from(header.tx_count);
            }
            measure_proposals = proposals != 0 && !self.archive.read_only();
            if proposals != 0 && !measure_proposals {
                plan.category(Category::StagedPools).additional_memory +=
                    rules.order.value(10, "StageObjects") * 384;
            }
        }
        demand.actions = demand.actions.max(actions);
        let full_replay =
            header.item_count > 0 || live.is_some() || rejected || provider || filing_peak != 0;
        if full_replay {
            let bytes = store.manifest_read_memory(parent.release.point.model)?;
            allowance.check(bytes)?;
            plan.note_planning_peak(allowance.reserved_bytes() + bytes);
            let manifest = store.read_manifest(parent.release.point.model)?;
            plan.category(Category::CanonicalModel).additional_memory +=
                2 * manifest_memory(&manifest) + store.segment_refresh_memory()?;
            let outputs = safety_rows.map_or(
                header.item_count / crate::wire::ROWS_PER_COMPARISON,
                |rows| header.item_count / rows,
            );
            if outputs > 0 {
                plan.category(Category::CanonicalModel).additional_memory +=
                    u128::from(outputs) * capacity::model_pin_memory(&manifest, store.root());
            }
            let (_, max_job) = self.source.reader()?.capacity_index();
            demand.dispute_scoring |= filing_peak != 0;
            demand.prepare(
                &mut plan,
                &manifest,
                &parent.rules.order,
                !matches!(mode, InputWrite::No),
                max_job,
            )?;
            if provider {
                let allowance = allowance.reserve(manifest_memory(&manifest))?;
                self.plan_provider_scoring(
                    &mut plan,
                    store,
                    order,
                    header.height,
                    &manifest,
                    allowance,
                )?;
            }
            if filing_peak != 0 {
                plan.category(Category::ItemChecks).additional_memory +=
                    capacity::draw_jobs_memory(max_job);
                // The filing reserves its own temporary copy and checked claim
                // from the replay allowance. Leave that space available to it.
                let cache = plan.category(Category::CacheAndScales);
                cache.additional_memory = filing_peak.max(
                    cache.additional_memory
                        + filing::stored_claim_job_memory()
                        + 2 * manifest_memory(&manifest),
                );
            }
            if let Some(live) = live.filter(|_| !rejected) {
                self.plan_activation(
                    &mut plan,
                    live,
                    &manifest,
                    !store.measuring_replay(),
                    allowance,
                )?;
            }
        } else {
            plan.category(Category::Staging).additional_memory += 2
                * super::super::archive::RECORD_BUFFER_BYTES as u128
                + input.body.len() as u128 * 3;
            plan.category(Category::Ledger).additional_memory +=
                nacre_ledger::Ledger::replay_capacity_bytes(
                    1,
                    demand.actions,
                    parent.rules.order.value(7, "Maturity"),
                    1,
                );
        }
        let history = plan.category(Category::WorkHistory);
        history.additional_memory += order.append_capacity_bytes(header.gain != 0)
            + size_of::<BlockHeader>() as u128
            + header
                .score_auth
                .as_ref()
                .map_or(0, |proof| proof.as_slice().len() as u128);
        if !full_replay {
            history.additional_memory += capacity::light_work_memory();
        }
        let snapshot = parent.replay_index_bytes() + capacity::snapshot_entry_memory();
        plan.category(Category::HistoricalViews).additional_memory += if live.is_some() {
            2 * snapshot
        } else {
            snapshot
        };
        plan.category(Category::Lookback).additional_memory +=
            RetainedInputs::INDEX_BYTES + capacity::report_workspace();
        let ledgers = if provider {
            6
        } else if header.tx_count != 0 {
            4
        } else {
            3
        };
        plan.category(Category::Ledger).additional_memory +=
            ledgers * parent.ledger.ledger().clone_index_bytes();
        Ok((plan, measure_proposals))
    }

    fn plan_provider_scoring(
        &self,
        plan: &mut Plan,
        store: &Store,
        order: &BlockHistory,
        height: u64,
        current: &Manifest,
        allowance: capacity::MemoryAllowance,
    ) -> Result<()> {
        let mut peak = capacity::provider_scoring_memory(current)?;
        let mut prior = current.model_hash();
        for at in (height.saturating_sub(nacre_ledger::DISPUTE_WINDOW)..height).rev() {
            let model = order.block(at).map_or_else(
                || self.nodes[&order.genesis_id()].state.release.point.model,
                |block| block.header().model,
            );
            if model == prior {
                continue;
            }
            allowance.check(store.manifest_read_memory(model)?)?;
            let manifest = store.read_manifest(model)?;
            peak = peak.max(capacity::provider_scoring_memory(&manifest)?);
            prior = model;
        }
        let cache = plan.category(Category::CacheAndScales);
        cache.additional_memory = cache.additional_memory.max(peak);
        Ok(())
    }

    pub(super) fn plan_pin_refresh(&self, plan: &mut Plan) -> Result<()> {
        plan.category(Category::CanonicalModel).additional_memory += self.pin_refresh_memory()?;
        Ok(())
    }

    /// Workspace to refresh the largest pin while the old one is live. Unix
    /// needs it only for a changed backing file; Windows re-verifies every
    /// pinned model on each refresh.
    pub(super) fn pin_refresh_memory(&self) -> Result<u128> {
        let mut largest = 0;
        for pin in self.model_pins.values() {
            largest = largest.max(pin.availability.refresh_memory()?);
        }
        #[cfg(any(not(windows), test))]
        {
            largest = largest.max(self.detached.refresh_memory(&self.env.upgrade_objects)?);
        }
        Ok(largest)
    }

    pub(super) fn check_local_write(
        &self,
        category: Category,
        subdir: &str,
        bytes: u128,
    ) -> Result<()> {
        let mut plan = Plan::default();
        plan.category(Category::Staging).additional_memory = capacity::report_workspace();
        plan.writes(&self.root.join(subdir), category, bytes)?;
        plan.report(self.env.capacity_source.as_ref())?.admit()
    }

    /// Hold the manifest read, then the workspace in which the claim reads
    /// the retained sibling, beside its input and history clone. Returns
    /// the allowance for the claim.
    pub(super) fn check_sibling_dispute_capacity(
        &self,
        id: Hash,
        parent: &Snapshot<D>,
        header: &BlockHeader,
        input: &BlockInput,
        version: crate::BlockVersion,
        select: &mut SelectPhase,
    ) -> Result<MemoryAllowance> {
        let mut plan = Plan::default();
        let model = parent.release.point.model;
        self.hold_select(select, id, 0, self.manifest_workspace(model)?)?;
        let manifest = self.env.store.read_manifest(model)?;
        let mut demand = ReplayDemand::default();
        self.plan_input(&mut plan, &mut demand, input, header, InputWrite::No, None)?;
        let (_, max_job) = self.source.reader()?.capacity_index();
        demand.prepare(&mut plan, &manifest, &parent.rules.order, false, max_job)?;
        if let Some(live) = parent.upgrades.due(header.height) {
            self.plan_activation(&mut plan, live, &manifest, true, select.planning()?)?;
        }
        let decode = capacity::sibling_decode_memory(input, header, version);
        self.hold_select(select, id, 0, plan.additional_memory().max(decode))
    }

    /// Hold `bytes` more of an unstaged target's select phase, live until
    /// its claim is read, and `work` for this step beside them. Returns the
    /// allowance left for the step.
    pub(super) fn hold_select(
        &self,
        select: &mut SelectPhase,
        id: Hash,
        bytes: u128,
        work: u128,
    ) -> Result<MemoryAllowance> {
        select.held = select.held.saturating_add(bytes);
        select.work = select.work.max(work);
        if !select.shared {
            let allowance = select.planning()?;
            allowance.check(work)?;
            return Ok(allowance);
        }
        let request = self.dispute_request(id, select.proof, Some(select.bytes()), 0)?;
        let source = self.env.capacity_source.as_ref();
        let reservation = match &mut select.reservation {
            Some(reservation) => {
                reservation.try_grow(request, source, select.memory)?;
                reservation
            }
            None => {
                let reservation = self.reserve(request, select.memory)?;
                reservation.enter(DISPUTE_SELECT)?;
                select.reservation.insert(reservation)
            }
        };
        reservation
            .allowance()?
            .reserve(dispute_proof_memory(select.proof).saturating_add(select.held))
    }

    fn plan_input(
        &self,
        plan: &mut Plan,
        demand: &mut ReplayDemand,
        input: &BlockInput,
        header: &BlockHeader,
        write: InputWrite,
        // The founding comparison width of a founding block with rows.
        safety: Option<u64>,
    ) -> Result<()> {
        let envelope = HeaderEnvelope::decode_framed(&input.header)?;
        demand.add(
            0,
            input.body.len() as u128,
            Some((header, envelope.version())),
        );
        if !matches!(write, InputWrite::No) {
            let proof = if header.item_count == 0 {
                0
            } else {
                super::super::archive::proof_limit(envelope.version())
            };
            let models = if header.item_count == 0 {
                0
            } else {
                1 + safety.map_or_else(
                    || crate::shape::max_comparisons(envelope.version(), header.item_count),
                    |rows| header.item_count / rows,
                )
            };
            // Blocks carry the checked registration summary (tag 6).
            let record = Archive::input_record_bytes(input, proof, models, true)?;
            let chain = self.root.join("chain");
            if let InputWrite::Batch(slot) = write {
                Archive::plan_commit(plan, &chain, Category::Lookback, slot, u128::from(record))?;
            } else {
                self.archive
                    .plan_next(plan, Category::Lookback, u128::from(record))?;
            }
            if let Some(rows) = safety {
                let comparisons = header.item_count / rows;
                let shape = crate::ComparisonShape::safety_rows(rows, false, comparisons)?;
                shape.check_counts(header.item_count, header.item_count)?;
                let q = comparisons.min(policy1::sample::MAX_SAMPLE_PAIRS);
                let bytes = journal::SampleShape::safety(shape, q)?.sample_bytes()?;
                self.archive
                    .plan_private_write(plan, envelope.id(), bytes)?;
            } else if header.item_count > 0
                && envelope.version() == crate::BlockVersion::Active
                && header.gain > 0
            {
                self.archive
                    .plan_private_write(plan, envelope.id(), journal::ALL_BYTES)?;
            } else {
                self.archive.plan_sample_write(plan, header, self.mode)?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn snapshot_capacity(
        &mut self,
        parts: u128,
        lookback: &[BlockInput],
    ) -> Result<Report> {
        Ok(self
            .plan_snapshot_capacity(parts, parts.saturating_mul(8), lookback, None)?
            .report)
    }

    #[cfg(test)]
    pub(super) fn plan_snapshot_capacity(
        &mut self,
        parts: u128,
        verification: u128,
        lookback: &[BlockInput],
        target: Option<(Hash, u64)>,
    ) -> Result<SnapshotAdmission<D>> {
        self.plan_snapshot_capacity_using(
            parts,
            (0, verification),
            lookback,
            target,
            self.env.capacity_source.memory(),
        )
    }

    pub(super) fn plan_snapshot_capacity_using(
        &mut self,
        parts: u128,
        (decoded, verification): (u128, u128),
        lookback: &[BlockInput],
        target: Option<(Hash, u64)>,
        available: Option<u128>,
    ) -> Result<SnapshotAdmission<D>> {
        let allowance = MemoryAllowance::new(available).reserve(decoded)?;
        let model = self.published.tip.release.point.model;
        let manifest_read = self.manifest_workspace(model)?;
        allowance.check(manifest_read)?;
        let manifest = self.env.store.read_manifest(model)?;
        let allowance = allowance.reserve(manifest_memory(&manifest))?;
        let mut plan = self.capacity_plan(&manifest, allowance)?;
        plan.note_planning_peak(manifest_read);
        self.plan_pin_refresh(&mut plan)?;
        allowance.check(plan.inventory_memory() + plan.replay_memory())?;
        self.refresh_inputs(self.published.tip.release.block_id, None)?;
        self.source.reader()?.check_commit()?;
        let owned_inputs = lookback
            .iter()
            .map(|input| {
                (size_of::<BlockInput>() + input.header.capacity() + input.body.capacity()) as u128
                    + input
                        .payloads
                        .values()
                        .map(|raw| (raw.capacity() + 80) as u128)
                        .sum::<u128>()
            })
            .sum::<u128>();
        plan.category(Category::Staging).retained_memory += parts + owned_inputs;
        let preview = allowance.reserve(plan.inventory_memory() + capacity::report_workspace())?;
        let env = self.env.measure_replay(preview)?;
        let writable = self.source.writer().begin_measurement();
        let checked = self.measure_snapshot_replay(&env, lookback, target, &mut plan, preview);
        let catalog = self.source.writer().end_measurement(writable);
        let target = checked?;
        env.plan_measured_writes(&mut plan)?;
        plan_catalog_write(&mut plan, &self.root, Category::StagedPools, catalog)?;
        plan.category(Category::Staging).additional_memory += decoded + verification;
        Ok(SnapshotAdmission {
            report: plan.report_with_memory(self.env.capacity_source.as_ref(), available)?,
            store: env.store,
            target,
        })
    }

    fn measure_snapshot_replay<'a>(
        &mut self,
        env: &Environment,
        lookback: &'a [BlockInput],
        target: Option<(Hash, u64)>,
        plan: &mut Plan,
        allowance: MemoryAllowance,
    ) -> Result<Option<SnapshotTarget<D>>> {
        // These maps hold references and branch metadata. Body and payload
        // buffers in the input slice remain owned by the caller.
        let indexes = self.ranked.len() as u128 * 128 + lookback.len() as u128 * 640;
        let allowance = allowance.reserve(indexes)?;
        plan.note_planning_peak(allowance.reserved_bytes());
        let mut ranked = self.ranked.clone();
        let mut excluded = BTreeSet::new();
        let mut orders = BTreeMap::<Hash, BlockHistory>::new();
        let mut states = BTreeMap::<Hash, Arc<Snapshot<D>>>::new();
        let mut originals = BTreeMap::<Hash, &'a BlockInput>::new();
        let mut new_inputs = BTreeMap::<Hash, &'a BlockInput>::new();
        let mut repair_slots = BTreeSet::new();
        let (_, max_job) = self.source.reader()?.capacity_index();
        let mut resident = 0u128;
        let mut halted = false;
        for input in lookback {
            input.checked_staging_bytes()?;
            let envelope = HeaderEnvelope::decode_framed(&input.header)?;
            let header = envelope.fields();
            header
                .verify_body_id(&input.body)
                .map_err(|_| Failure::Pending)?;
            for (&id, bytes) in &input.payloads {
                if h(HashContext::EditPayload, bytes) != id {
                    return Err(Failure::Pending);
                }
            }
            let id = envelope.id();
            if let Some(first) = originals.get(&id) {
                if first.header != input.header
                    || first.body != input.body
                    || first.payloads != input.payloads
                {
                    return Err(Failure::Pending);
                }
                continue;
            }
            originals.insert(id, input);
            if self.excluded.contains(&id) || excluded.contains(&id) {
                return Err(Failure::Mismatch(id));
            }
            let mut phase = Plan::default();
            phase.category(Category::Staging).additional_memory =
                2 * super::super::archive::RECORD_BUFFER_BYTES as u128;
            for repair in self.inputs.repairs(&id) {
                match self.inputs.verify_location(repair.location) {
                    Ok(()) => continue,
                    Err(Failure::Pending) => (),
                    Err(error) => return Err(error),
                }
                self.archive.check_repair_copy(input, repair)?;
                plan.writes(
                    &self.root.join("chain"),
                    Category::Lookback,
                    u128::from(repair.location.bytes),
                )?;
                repair_slots.insert(repair.location);
            }
            if self.nodes.contains_key(&id) {
                allowance.check(resident + phase.replay_memory())?;
                plan.add_phase(phase);
                continue;
            }
            let parent = self
                .nodes
                .get(&header.parent)
                .map(|entry| &entry.state)
                .or_else(|| states.get(&header.parent))
                .ok_or(Failure::Pending)?;
            let previous_height = parent.release.point.height;
            if self.excluded.contains(&header.parent) || excluded.contains(&header.parent) {
                return Err(Failure::Mismatch(header.parent));
            }
            if previous_height != 0 && !states.contains_key(&header.parent) {
                for location in self
                    .inputs
                    .locations(&header.parent)?
                    .chain(self.nodes[&header.parent].filing_inputs.iter().copied())
                {
                    if !repair_slots.contains(&location) {
                        self.inputs.verify_location(location)?;
                    }
                }
            }
            let mut cursor = if let Some(cursor) = orders.remove(&header.parent) {
                cursor
            } else {
                let order = orders
                    .values()
                    .find(|order| order.id_at(previous_height) == Some(header.parent))
                    .map_or_else(
                        || self.history_containing(header.parent, previous_height),
                        Ok,
                    )?;
                allowance.check(
                    resident
                        + order.clone_capacity_bytes()
                        + u128::from(order.height() - previous_height) * size_of::<Hash>() as u128,
                )?;
                let mut cursor = order.clone();
                cursor.truncate(previous_height)?;
                resident += cursor.buffers_capacity_bytes();
                cursor
            };
            let phase_memory = allowance.reserve(resident)?;
            let stored = env.store.replay_memory_usage();
            let phase_memory = phase_memory.reserve(stored)?;
            let (mut phase, _) = self.plan_candidate(
                &env.store,
                (parent, &cursor),
                (input, header),
                // The import stages its new inputs in order (`import_snapshot`).
                InputWrite::Batch(
                    self.archive
                        .next_slot()
                        .saturating_add(new_inputs.len() as u64),
                ),
                phase_memory,
            )?;
            // Preview pins this model before it releases the candidate.
            phase.category(Category::CanonicalModel).additional_memory +=
                env.store.manifest_read_memory(parent.release.point.model)?
                    + env.store.segment_refresh_memory()?
                    + 2 * nacre_store::CHUNK_BYTES as u128;
            let reserved = phase_memory.reserve(phase.replay_memory())?;
            env.store
                .limit_replay_memory(stored + reserved.remaining().ok_or(Failure::Pending)?)?;
            let scoring_memory = phase.scoring_allowance(phase_memory)?;
            let history = ServiceBranch {
                order: &cursor,
                nodes: &self.nodes,
                lookback: Some(&originals),
                provisional: Some(&states),
            };
            let candidate = env.replay(
                &history,
                parent,
                input,
                self.source.writer(),
                &self.inputs,
                None,
                scoring_memory,
            )?;
            #[cfg(any(test, feature = "fixture-replay"))]
            let candidate = {
                let mut candidate = candidate;
                super::fixture_funds::apply(&mut candidate.state.ledger)?;
                candidate
            };
            if let Some(panel) = &candidate.panel {
                for pair in panel.models.windows(2) {
                    items::admit_dispute_models(pair, env)?;
                }
                if panel.active.is_some()
                    && panel
                        .private_check(
                            header,
                            env,
                            &candidate.state.rules.order,
                            &items::CheckPlan::All,
                            candidate.auxiliary_check_work,
                            scoring_memory,
                        )?
                        .is_some()
                {
                    return Err(Failure::Mismatch(id));
                }
            }
            // Persisted migration and landing versions must also be pinnable
            // when the live writer reaches the same checked block.
            env.store.pin(&candidate.state.release, |_| Ok(()))?;
            let cursor_bytes = cursor.buffers_capacity_bytes();
            cursor.push_checked(candidate.block)?;
            let chainwork = candidate.state.chainwork;
            resident += candidate.state.ledger.ledger().clone_index_bytes() * 2
                + candidate.state.replay_index_bytes()
                + capacity::snapshot_entry_memory()
                + cursor.buffers_capacity_bytes().saturating_sub(cursor_bytes)
                + candidate.state.receipts.capacity() as u128 * size_of::<Receipt>() as u128;
            if let Some(panel) = &candidate.panel {
                let retained = panel.capacity_bytes(max_job);
                let items = phase.category(Category::ItemChecks);
                items.additional_memory = items.additional_memory.saturating_sub(retained);
                plan.category(Category::ItemChecks).additional_memory += retained;
            }
            plan.add_phase(phase);
            orders.insert(id, cursor);
            states.insert(id, Arc::new(candidate.state));
            new_inputs.insert(id, input);
            ranked.insert((chainwork, Reverse(id)));
            if let Some((ruled_out, _, _)) = candidate.verdict.filter(|(_, _, v)| v.upheld) {
                let height = states
                    .get(&ruled_out)
                    .or_else(|| self.nodes.get(&ruled_out).map(|entry| &entry.state))
                    .map(|state| state.release.point.height);
                excluded.insert(ruled_out);
                if let Some(height) = height {
                    if height <= self.published.pin.0
                        && self.selected_order()?.id_at(height) == Some(ruled_out)
                    {
                        halted = true;
                        break;
                    }
                    excluded.extend(self.exclude_snapshot_branch(
                        &mut ranked,
                        &orders,
                        &states,
                        ruled_out,
                        height,
                    ));
                }
            }
        }
        let (order, height) = loop {
            let &(_, Reverse(best)) = ranked.last().ok_or(Failure::Pending)?;
            let best_state = states
                .get(&best)
                .or_else(|| self.nodes.get(&best).map(|entry| &entry.state))
                .ok_or(Failure::Pending)?;
            let height = best_state.release.point.height;
            let order = orders
                .get(&best)
                .or_else(|| {
                    orders
                        .values()
                        .find(|order| order.id_at(height) == Some(best))
                })
                .map_or_else(|| self.history_containing(best, height), Ok)?;
            if halted {
                break (order.clone(), height);
            }
            let (pin_height, pin) = self.published.pin;
            if height < pin_height || order.id_at(pin_height) != Some(pin) {
                Archive::plan_commit(
                    plan,
                    &self.root.join("chain"),
                    Category::Lookback,
                    self.batch_slot(new_inputs.len()),
                    Archive::STOP_BYTES,
                )?;
                break (order.clone(), height);
            }
            let common = order
                .common_ancestor(self.selected_order()?)?
                .min(height)
                .min(self.published.tip.release.point.height);
            let mut phase = Plan::default();
            self.plan_snapshot_selection(
                &mut phase,
                order,
                height,
                SnapshotLookback {
                    env,
                    inputs: &new_inputs,
                    states: &states,
                },
                allowance.reserve(resident + env.store.replay_memory_usage())?,
            )?;
            let stored = env.store.replay_memory_usage();
            let phase_memory = allowance.reserve(resident + stored)?;
            let reserved = phase_memory.reserve(phase.replay_memory())?;
            env.store
                .limit_replay_memory(stored + reserved.remaining().ok_or(Failure::Pending)?)?;
            let scoring_memory = phase.scoring_allowance(phase_memory)?;
            let order = order.clone();
            let selected = self.selected_order()?;
            for next in common + 1..=self.published.tip.release.point.height {
                let id = selected.id_at(next).expect("checked history");
                let location = self.inputs.record(&id).ok_or(Failure::Pending)?;
                if !repair_slots.contains(&location) {
                    self.inputs.verify_location(location)?;
                }
            }
            for next in 1..=height {
                let id = order.id_at(next).expect("checked history");
                if let Some(entry) = self.nodes.get(&id) {
                    for location in self
                        .inputs
                        .locations(&id)?
                        .chain(entry.filing_inputs.iter().copied())
                    {
                        if !repair_slots.contains(&location) {
                            self.inputs.verify_location(location)?;
                        }
                    }
                }
            }
            let mut failed = None;
            if common < self.published.tip.release.point.height {
                let mut cursor = order.clone();
                cursor.truncate(common)?;
                for next in common + 1..=height {
                    let id = order.id_at(next).expect("checked history");
                    let loaded;
                    let input = match originals.get(&id) {
                        Some(input) => *input,
                        None => {
                            loaded = self.inputs.load(&id)?;
                            &loaded
                        }
                    };
                    let prior = cursor.tip_id();
                    let parent = states
                        .get(&prior)
                        .unwrap_or_else(|| &self.nodes[&prior].state);
                    let history = ServiceBranch {
                        order: &cursor,
                        nodes: &self.nodes,
                        provisional: Some(&states),
                        lookback: Some(&originals),
                    };
                    let candidate = env.replay(
                        &history,
                        parent,
                        input,
                        self.source.writer(),
                        &self.inputs,
                        None,
                        scoring_memory,
                    )?;
                    if let Some(panel) = &candidate.panel
                        && !new_inputs.contains_key(&id)
                    {
                        let header = candidate.block.header();
                        let rules = &candidate.state.rules.order;
                        let auxiliary = candidate.auxiliary_check_work;
                        let audit = match self
                            .archive
                            .checked_plan(header, panel, rules, self.mode, auxiliary)?
                        {
                            SavedPlan::Valid(saved) => saved,
                            SavedPlan::Missing | SavedPlan::Unusable => items::CheckPlan::All,
                        };
                        if panel.is_safety() && matches!(audit, items::CheckPlan::All) {
                            panel
                                .safety_full_check(rules, self.mode, auxiliary)?
                                .admit()?;
                        }
                        if panel
                            .private_check(header, env, rules, &audit, auxiliary, scoring_memory)?
                            .is_some()
                        {
                            failed = Some((id, next));
                            break;
                        }
                    }
                    cursor.push_checked(candidate.block)?;
                }
            }
            plan.add_phase(phase);
            let Some((id, height)) = failed else {
                break (order, height);
            };
            self.exclude_snapshot_branch(&mut ranked, &orders, &states, id, height);
        };
        self.inputs.verify_missing_except(&repair_slots, |slot| {
            self.archive.verify_committed_location(slot)
        })?;
        plan.category(Category::Staging).additional_memory += resident + indexes;
        let Some((id, snapshot_height)) = target else {
            return Ok(None);
        };
        let state = states
            .get(&id)
            .or_else(|| self.nodes.get(&id).map(|entry| &entry.state))
            .ok_or(Failure::Pending)?;
        require(
            halted || (height >= snapshot_height && order.id_at(snapshot_height) == Some(id)),
            "snapshot off best branch",
        )?;
        let rules = if let Some(input) = new_inputs.get(&id) {
            Some(HeaderEnvelope::decode_framed(&input.header)?.fields().rules)
        } else {
            self.nodes[&id]
                .block
                .as_ref()
                .map(|block| block.header().rules)
        };
        Ok(Some(SnapshotTarget {
            state: state.clone(),
            rules,
        }))
    }

    fn exclude_snapshot_branch(
        &self,
        ranked: &mut BTreeSet<(u128, Reverse<Hash>)>,
        orders: &BTreeMap<Hash, BlockHistory>,
        states: &BTreeMap<Hash, Arc<Snapshot<D>>>,
        target: Hash,
        height: u64,
    ) -> Vec<Hash> {
        let mut removed = Vec::new();
        ranked.retain(|&(_, Reverse(id))| {
            let state = states.get(&id).unwrap_or_else(|| &self.nodes[&id].state);
            let tip = state.release.point.height;
            let order = orders
                .values()
                .find(|order| order.id_at(tip) == Some(id))
                .or_else(|| self.history_containing(id, tip).ok());
            let inherited =
                tip >= height && order.is_some_and(|order| order.id_at(height) == Some(target));
            if inherited {
                removed.push(id);
            }
            !inherited
        });
        removed
    }

    fn plan_snapshot_selection(
        &self,
        plan: &mut Plan,
        order: &BlockHistory,
        height: u64,
        lookback: SnapshotLookback<'_, D>,
        allowance: MemoryAllowance,
    ) -> Result<()> {
        let prior = &self.published.tip;
        let published_height = prior.release.point.height;
        let selected = self.selected_order()?;
        let common = order
            .common_ancestor(selected)?
            .min(height)
            .min(published_height);
        if common < published_height {
            self.plan_retained_replay(
                plan,
                [(order, height), (selected, published_height)],
                common,
                true,
                Some(lookback),
                allowance,
            )?;
        } else if order.id_at(height) != Some(prior.release.block_id) {
            let slot = self.batch_slot(lookback.inputs.len());
            self.plan_head_publication(plan, height - common, true, Some(slot))?;
        }
        self.plan_pin_refresh(plan)?;
        plan.category(Category::WorkHistory).additional_memory += order.clone_capacity_bytes();
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn check_retained_replay(
        &self,
        order: &BlockHistory,
        new_height: u64,
        old_order: &BlockHistory,
        old_height: u64,
        common: u64,
        write: bool,
    ) -> Result<()> {
        let mut plan = Plan::default();
        self.plan_pin_refresh(&mut plan)?;
        if write {
            self.plan_history_verification(&mut plan, order, new_height);
        }
        self.plan_retained_replay(
            &mut plan,
            [(order, new_height), (old_order, old_height)],
            common,
            write,
            None,
            MemoryAllowance::new(Some(u128::MAX)),
        )?;
        plan.report(self.env.capacity_source.as_ref())?.admit()
    }

    pub(super) fn plan_retained_replay(
        &self,
        plan: &mut Plan,
        [(order, new_height), (old_order, old_height)]: [(&BlockHistory, u64); 2],
        common: u64,
        write: bool,
        lookback: Option<SnapshotLookback<'_, D>>,
        allowance: MemoryAllowance,
    ) -> Result<()> {
        let held = self.usage.reserved();
        let allowance = allowance.reserve(held)?;
        if new_height > common {
            self.plan_attached_replay(
                plan,
                order,
                common..new_height,
                write,
                lookback.as_ref(),
                allowance,
            )?;
        } else if write {
            // Detach-only selection may still prepare different work keys.
            plan.category(Category::WorkHistory).additional_memory += capacity::light_work_memory();
        }
        let winner = order.id_at(new_height).expect("checked winner");
        let winner = self
            .nodes
            .get(&winner)
            .map(|entry| &entry.state)
            .or_else(|| {
                lookback
                    .as_ref()
                    .and_then(|batch| batch.states.get(&winner))
            })
            .ok_or(Failure::Pending)?;
        // Orphan validation owns a journal over the new tip and clones it
        // while checking each detached transaction.
        plan.category(Category::Ledger).additional_memory +=
            winner.ledger.ledger().clone_index_bytes() * 4;
        let changes = u128::from(new_height - common) + u128::from(old_height - common);
        plan.category(Category::WorkHistory).additional_memory += order.clone_capacity_bytes() * 2
            + old_order.clone_capacity_bytes()
            + (changes
                + u128::from(order.height() - common)
                + u128::from(old_order.height() - common))
                * size_of::<Hash>() as u128;
        let mut detached_peak = 0;
        let mut orphans = 0u128;
        for height in common + 1..=old_height {
            let id = old_order.id_at(height).expect("checked history");
            let record = self.inputs.record(&id).ok_or(Failure::Pending)?;
            let body = u128::from(record.body_bytes);
            let header = self.nodes[&id].header()?;
            let transactions = u128::from(header.tx_count);
            let reader = super::super::archive::RECORD_BUFFER_BYTES as u128;
            if transactions > 0 {
                detached_peak = detached_peak.max(
                    body.saturating_mul(3)
                        + u128::from(header.item_count) * 256
                        + transactions * 1024
                        + reader,
                );
                orphans = orphans.saturating_add(body + transactions * 64);
            } else {
                detached_peak = detached_peak.max(reader);
            }
        }
        plan.category(Category::Staging).additional_memory += detached_peak + orphans;
        plan.category(Category::Serving).additional_memory += held;
        let batch = lookback
            .as_ref()
            .map(|batch| self.batch_slot(batch.inputs.len()));
        self.plan_head_publication(plan, 0, write, batch)?;
        Ok(())
    }

    fn plan_attached_replay(
        &self,
        plan: &mut Plan,
        order: &BlockHistory,
        heights: std::ops::Range<u64>,
        write: bool,
        lookback: Option<&SnapshotLookback<'_, D>>,
        allowance: MemoryAllowance,
    ) -> Result<()> {
        let common = heights.start;
        let new_height = heights.end;
        let parent = &self.nodes[&order.id_at(common).expect("checked ancestor")].state;
        let model = parent.release.point.model;
        let model_read = self.manifest_workspace(model)?;
        allowance.check(model_read)?;
        plan.note_planning_peak(allowance.reserved_bytes() + model_read);
        let manifest = self.env.store.read_manifest(model)?;
        let allowance = allowance.reserve(manifest_memory(&manifest))?;
        let mut demand = ReplayDemand::default();
        let mut audits = false;
        let mut largest = std::borrow::Cow::Borrowed(&manifest);
        let mut ledger_indexes = 0;
        let mut snapshot_indexes = 0;
        let mut scoring_peak = 0;
        let mut filing_peak = 0;
        for height in common + 1..=new_height {
            let id = order.id_at(height).expect("checked history");
            let header;
            let active_rows;
            if let Some(incoming) = lookback
                .as_ref()
                .filter(|batch| batch.inputs.contains_key(&id))
            {
                let input = incoming.inputs[&id];
                let envelope = HeaderEnvelope::decode_framed(&input.header)?;
                let checked = envelope.fields();
                active_rows = envelope.version() == crate::BlockVersion::Active && checked.gain > 0;
                self.plan_input(plan, &mut demand, input, checked, InputWrite::No, None)?;
                if envelope.version() == crate::BlockVersion::Active {
                    demand.active_panel(input.body.len() as u128, checked.item_count, None);
                }
                let store = &incoming.env.store;
                let held = match &largest {
                    std::borrow::Cow::Owned(prior) => manifest_memory(prior),
                    std::borrow::Cow::Borrowed(_) => 0,
                };
                allowance.check(held + store.manifest_read_memory(checked.model)?)?;
                let model = store.read_manifest(checked.model)?;
                if incoming.states[&id].budget.auxiliary_work > 0 {
                    demand.provider_scoring = true;
                    demand.dispute_scoring = true;
                    let mut provider = Plan::default();
                    self.plan_provider_scoring(
                        &mut provider,
                        store,
                        order,
                        height,
                        &model,
                        allowance.reserve(held + manifest_memory(&model))?,
                    )?;
                    scoring_peak = scoring_peak.max(provider.replay_memory());
                }
                if model.stats().parameters > largest.stats().parameters {
                    largest = std::borrow::Cow::Owned(model);
                }
                let previous = incoming
                    .states
                    .get(&checked.parent)
                    .unwrap_or_else(|| &self.nodes[&checked.parent].state);
                ledger_indexes += previous.ledger.ledger().clone_index_bytes();
                snapshot_indexes = snapshot_indexes.max(previous.replay_index_bytes());
                demand.include_rules(&incoming.states[&id].rules.order);
                header = checked.clone();
            } else {
                let entry = &self.nodes[&id];
                active_rows = entry
                    .panel
                    .as_ref()
                    .is_some_and(|panel| panel.active.is_some());
                header = entry.header()?.clone();
                let version = entry
                    .block
                    .as_ref()
                    .map_or(crate::BlockVersion::Active, CheckedBlock::version);
                if let Some(panel) = &entry.panel {
                    for pair in panel.models.windows(2) {
                        scoring_peak = scoring_peak.max(items::dispute_models_memory(pair)?);
                    }
                    for model in &panel.models {
                        if model.stats().parameters > largest.stats().parameters {
                            largest = std::borrow::Cow::Borrowed(model);
                        }
                    }
                }
                let record = self.inputs.record(&id).ok_or(Failure::Pending)?;
                demand.add(
                    record.load_bytes(),
                    u128::from(record.body_bytes),
                    Some((&header, version)),
                );
                if let Some(active) = entry.panel.as_ref().and_then(|panel| panel.active.as_ref()) {
                    demand.active_panel(
                        u128::from(record.body_bytes),
                        header.item_count,
                        Some(active.schedule()),
                    );
                }
                let filing = entry
                    .filing_inputs
                    .iter()
                    .copied()
                    .map(capacity::sibling_record_memory)
                    .sum::<u128>();
                filing_peak = filing_peak.max(filing);
                let previous = &self.nodes[&header.parent].state;
                ledger_indexes += previous.ledger.ledger().clone_index_bytes();
                snapshot_indexes = snapshot_indexes.max(previous.replay_index_bytes());
                if entry.state.budget.auxiliary_work > 0 {
                    demand.dispute_scoring |= !entry.filing_inputs.is_empty();
                    if entry.filing_inputs.is_empty() {
                        let mut provider = Plan::default();
                        self.plan_provider_scoring(
                            &mut provider,
                            &self.env.store,
                            order,
                            header.height,
                            &manifest,
                            allowance,
                        )?;
                        scoring_peak = scoring_peak.max(provider.replay_memory());
                        ledger_indexes += previous.ledger.ledger().clone_index_bytes() * 2;
                    }
                }
                demand.include_rules(&entry.state.rules.order);
                if let Some(live) = previous.upgrades.due(height)
                    && order.rejection_at(height).is_none()
                {
                    self.plan_activation(plan, live, &manifest, lookback.is_none(), allowance)?;
                }
            }
            if write && header.item_count > 0 {
                audits = true;
                plan.writes(
                    &self.root.join("chain"),
                    Category::ItemChecks,
                    if active_rows {
                        u128::from(journal::ALL_BYTES)
                    } else {
                        Archive::plan_bytes(&header, Check::All)
                    },
                )?;
            }
        }
        let (_, max_job) = self.source.reader()?.capacity_index();
        demand.prepare(plan, &largest, &parent.rules.order, false, max_job)?;
        if filing_peak != 0 {
            plan.category(Category::ItemChecks).additional_memory +=
                capacity::draw_jobs_memory(max_job);
        }
        let cache = plan.category(Category::CacheAndScales);
        cache.additional_memory = cache
            .additional_memory
            .max(scoring_peak + demand.active_check_memory());
        if filing_peak != 0 {
            cache.additional_memory = filing_peak.max(
                cache.additional_memory
                    + filing::stored_claim_job_memory()
                    + 2 * manifest_memory(&largest),
            );
        }
        plan.category(Category::HistoricalViews).additional_memory +=
            2 * (snapshot_indexes + capacity::snapshot_entry_memory());
        plan.category(Category::Ledger).additional_memory += ledger_indexes;
        if audits {
            let id = order.id_at(new_height).expect("checked winner");
            plan.category(Category::WorkHistory).additional_memory += self.exclusion_memory(id);
            Archive::plan_commit(
                plan,
                &self.root.join("chain"),
                Category::ItemChecks,
                self.batch_slot(lookback.map_or(0, |batch| batch.inputs.len())),
                Archive::VERDICT_MAX_BYTES,
            )?;
        }
        Ok(())
    }

    pub(super) fn plan_history_verification(
        &self,
        plan: &mut Plan,
        order: &BlockHistory,
        height: u64,
    ) {
        let records = (1..=height).flat_map(|height| {
            let id = order.id_at(height).expect("checked history");
            self.inputs.locations(&id).into_iter().flatten().chain(
                self.nodes
                    .get(&id)
                    .into_iter()
                    .flat_map(|entry| entry.filing_inputs.iter().copied()),
            )
        });
        plan.category(Category::Lookback).additional_memory +=
            self.inputs.verification_growth(records);
    }

    /// The last slot an import batch commits at (12 §6). Its `inputs`
    /// new inputs take the slots from the archive's next one, then at most
    /// a verdict and the Head or Stop follow.
    fn batch_slot(&self, inputs: usize) -> u64 {
        self.archive
            .next_slot()
            .saturating_add(inputs as u64)
            .saturating_add(1)
    }

    /// `batch` is the slot of a batch commit; `None` plans the next append.
    pub(super) fn plan_head_publication(
        &self,
        plan: &mut Plan,
        attached: u64,
        write: bool,
        batch: Option<u64>,
    ) -> Result<()> {
        plan.category(Category::WorkHistory).additional_memory +=
            u128::from(attached) * size_of::<Hash>() as u128;
        plan.category(Category::Staging).additional_memory +=
            2 * super::super::archive::RECORD_BUFFER_BYTES as u128 + capacity::report_workspace();
        if write {
            if let Some(slot) = batch {
                Archive::plan_commit(
                    plan,
                    &self.root.join("chain"),
                    Category::Lookback,
                    slot,
                    Archive::HEAD_BYTES,
                )?;
            } else {
                self.archive
                    .plan_next(plan, Category::Lookback, Archive::HEAD_BYTES)?;
            }
        }
        Ok(())
    }

    pub(super) fn check_checkpoint_export(&self) -> Result<()> {
        self.running()?;
        let available = self.env.capacity_source.try_memory()?;
        let allowance = MemoryAllowance::new(available);
        let model = self.published.tip.release.point.model;
        allowance.check(self.manifest_workspace(model)?)?;
        let manifest = self.env.store.read_manifest(model)?;
        let mut plan =
            self.capacity_plan(&manifest, allowance.reserve(manifest_memory(&manifest))?)?;
        plan.category(Category::Export).additional_memory =
            crate::Checkpoint::MAX_ENCODED_LEN as u128;
        plan.report_with_memory(self.env.capacity_source.as_ref(), available)?
            .admit()
    }

    fn manifest_workspace(&self, id: Hash) -> Result<u128> {
        Ok(self.env.store.manifest_read_memory(id)?)
    }
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Admit one operation's staged request against the measured host
    /// less this node's other live reservations, or wait locally.
    pub(super) fn reserve(
        &self,
        request: usage::Request,
        memory: MemoryAllowance,
    ) -> Result<usage::Reservation> {
        self.usage
            .try_reserve_with_memory(request, self.env.capacity_source.as_ref(), memory)
    }

    /// A dispute checks the named job, then records its verdict. The
    /// endpoint models are released before the exclusion walk. An unstaged
    /// target's reservation already holds its select phase and grows in
    /// place; the claim stays held from there into the check.
    pub(super) fn dispute_reservation(
        &self,
        id: Hash,
        index: usize,
        sibling: Option<&filing::Claim>,
        select: SelectPhase,
    ) -> Result<usage::Reservation> {
        let scoring = match sibling {
            Some(claim) => claim.dispute_memory()?,
            None => self.dispute_panel(id).dispute_memory(index)?,
        };
        let held = select.reservation.is_some().then(|| select.bytes());
        let request = self.dispute_request(id, select.proof, held, scoring)?;
        match select.reservation {
            Some(mut reservation) => {
                reservation.try_grow(request, self.env.capacity_source.as_ref(), select.memory)?;
                Ok(reservation)
            }
            None => self.reserve(request, select.memory),
        }
    }

    fn dispute_request(
        &self,
        id: Hash,
        proof: usize,
        select: Option<u128>,
        scoring: u128,
    ) -> Result<usage::Request> {
        let mut request = usage::Request::new(usage::Row::Checks, &DISPUTE_PHASES)?;
        self.archive.plan_next(
            request.disk(),
            Category::ItemChecks,
            Archive::verdict_bytes(proof),
        )?;
        request
            .hold(usage::Use::ProofBuffers, dispute_proof_memory(proof), 0..=2)?
            .hold(
                usage::Use::AlternateWinners,
                self.exclusion_memory(id),
                2..=2,
            )?
            .hold(usage::Use::EndpointLoads, scoring, 1..=1)?
            .hold(
                usage::Use::Journal,
                2 * archive::RECORD_BUFFER_BYTES as u128,
                2..=2,
            )?;
        if let Some(select) = select {
            request.hold(usage::Use::Sibling, select, 0..=0)?;
        }
        Ok(request)
    }
}

/// A dispute selects its target, checks the named job, then records its
/// verdict.
pub(super) const DISPUTE_PHASES: [&str; 3] = ["select", "check", "record"];
pub(super) const DISPUTE_SELECT: usize = 0;
pub(super) const DISPUTE_CHECK: usize = 1;
pub(super) const DISPUTE_RECORD: usize = 2;

/// The select phase of an unstaged (retained sibling) target.
/// Replay checks each step against its one sample. A dispute holds each
/// step in its one shared reservation, regrown before the step allocates,
/// so the record is read only after the ledger admits it.
pub(super) struct SelectPhase {
    memory: MemoryAllowance,
    proof: usize,
    /// The retained input and history clone, live until the claim is read.
    held: u128,
    /// The largest step workspace beside them.
    work: u128,
    shared: bool,
    reservation: Option<usage::Reservation>,
}

impl SelectPhase {
    /// Replay: the operation's one sample.
    pub(super) fn sampled(memory: MemoryAllowance, proof: usize) -> Self {
        Self::new(memory, proof, false)
    }

    /// A dispute: the shared ledger, admitted against the one sample.
    pub(super) fn shared(memory: MemoryAllowance, proof: usize) -> Self {
        Self::new(memory, proof, true)
    }

    fn new(memory: MemoryAllowance, proof: usize, shared: bool) -> Self {
        Self {
            memory,
            proof,
            held: 0,
            work: 0,
            shared,
            reservation: None,
        }
    }

    /// The sample less the proof buffers and the held bytes, for checks
    /// that plan rather than allocate.
    pub(super) fn planning(&self) -> Result<MemoryAllowance> {
        self.memory
            .reserve(dispute_proof_memory(self.proof))?
            .reserve(self.held)
    }

    fn bytes(&self) -> u128 {
        self.held.saturating_add(self.work)
    }
}

impl<S: CatalogSource, D: Clone> capacity::ExportNode for Coordinator<S, D> {
    fn export_capacity_source(&self) -> &dyn capacity::Source {
        self.env.capacity_source.as_ref()
    }

    fn export_manifest(&self) -> Result<(Release, Manifest)> {
        self.running()?;
        let release = self.published.tip.release;
        capacity::check_planning_memory(
            self.manifest_workspace(release.point.model)?,
            self.env.capacity_source.memory(),
        )?;
        Ok((release, self.env.store.read_manifest(release.point.model)?))
    }

    fn pin_export_model(&self) -> Result<nacre_store::PinnedVersion> {
        self.model()
    }

    fn export_report(
        &self,
        manifest: &Manifest,
        destination: &Path,
        previous: Option<&Path>,
        demand: capacity::ExportDemand,
    ) -> Result<Report> {
        self.preflight_export(manifest, destination, previous, demand)
    }
}

#[derive(Clone, Copy)]
pub(in crate::node) struct ColdMigration {
    pub number: u64,
    pub id: Hash,
    pub parent: Release,
}

struct ColdReplayMemory {
    memory: u128,
    store: Store,
}

impl capacity::Source for ColdReplayMemory {
    fn memory(&self) -> Option<u128> {
        Some(self.memory.saturating_sub(self.store.replay_memory_usage()))
    }

    fn disk(&self, path: &Path) -> Option<u128> {
        capacity::Host.disk(path)
    }

    fn try_filesystem(&self, path: &Path) -> std::io::Result<Option<capacity::FilesystemCapacity>> {
        capacity::Host.try_filesystem(path)
    }
}

struct LocalReplayCatalog;

impl CatalogSource for LocalReplayCatalog {
    fn fetch(
        &mut self,
        _key: nacre_exam::ObjectKey,
        _limit: usize,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

struct ColdMigrationPrefix<'a> {
    path: &'a Path,
    genesis: &'a Genesis,
    archive: Archive,
    mode: Check,
    order: BlockHistory,
    env: Environment,
    targets: &'a [ColdMigration],
}

pub(in crate::node) fn cold_migration_candidates(
    (path, prefix): (&Path, &archive::JournalPrefix),
    (genesis, rules): (&Genesis, &Arc<Rules>),
    (public, tokenizer): (bool, Option<&Arc<Tokenizer>>),
    targets: &[ColdMigration],
    allowance: capacity::MemoryAllowance,
) -> Result<Vec<Hash>> {
    let (archive, mode, order) =
        Archive::inspect_planned(path, prefix, genesis, &rules.order, allowance)?;
    let (entries, _) = archive::catalog_capacity(path)?;
    let model = path.join("model");
    let allowance = allowance.reserve(
        prefix.memory_bytes()
            + prefix.identity_budget().1
            + u128::from(entries) * 128
            + Store::opening_memory_at(&model)?,
    )?;
    let tokenizer = if public {
        match tokenizer {
            Some(tokenizer) => Some(Arc::clone(tokenizer)),
            None => {
                allowance.check(nacre_text::LOAD_PEAK_HEAP_BYTES)?;
                let result = match Tokenizer::load(path.join("tokenizer")) {
                    Err(nacre_text::Error::Io(error))
                        if error.kind() == std::io::ErrorKind::NotFound =>
                    {
                        Tokenizer::load(path.join("upgrades"))
                    }
                    result => result,
                };
                Some(Arc::new(result.map_err(|error| match error {
                    nacre_text::Error::Io(error)
                        if error.kind() != std::io::ErrorKind::NotFound =>
                    {
                        Failure::Io(error)
                    }
                    _ => Failure::Pending,
                })?))
            }
        }
    } else {
        None
    };
    let allowance = allowance.reserve(if public {
        nacre_text::LOAD_RETAINED_HEAP_BYTES
    } else {
        0
    })?;
    let memory = allowance.remaining().ok_or(Failure::Pending)?;
    let store = Store::measure_replay_at(&model, memory)?;
    let env = Environment {
        scoring: Arc::new(scoring::backend::NodeScoring::new()),
        capacity_source: Arc::new(ColdReplayMemory {
            memory,
            store: store.clone(),
        }),
        store,
        tokenizer: tokenizer.clone(),
        rules: Arc::clone(rules),
        upgrade_objects: upgrade::Objects::inspect(path),
        recovering: false,
        #[cfg(any(test, feature = "fixture-replay"))]
        network: genesis.network,
        #[cfg(any(test, feature = "fixture-replay"))]
        zero_model: genesis.zero_model,
    };
    let prefix = ColdMigrationPrefix {
        path,
        genesis,
        archive,
        mode,
        order,
        env,
        targets,
    };
    let source = CatalogArchive::new_with_reads(
        path,
        LocalReplayCatalog,
        false,
        true,
        StorageAllowance::UNLIMITED,
        &mut None,
    )?;
    #[cfg(any(test, feature = "fixture-replay"))]
    if !public {
        return Coordinator::check_cold_migrations(
            prefix,
            source,
            upgrade::fixture_catalog,
            |source| {
                Catalog::stage_fixture(pins(genesis), genesis.network, genesis.zero_model, source)
            },
        );
    }
    let tokenizer = tokenizer.as_deref().ok_or(Failure::Pending)?;
    Coordinator::check_cold_migrations(prefix, source, upgrade::public_catalog, |source| {
        Catalog::stage(pins(genesis), tokenizer, source)
    })
}

impl<D: Clone> Coordinator<LocalReplayCatalog, D> {
    fn check_cold_migrations(
        prefix: ColdMigrationPrefix<'_>,
        mut source: CatalogArchive<LocalReplayCatalog>,
        catalog_stage: upgrade::CatalogStage<D>,
        stage: impl FnOnce(
            &mut GenesisCatalog<'_, LocalReplayCatalog>,
        ) -> nacre_exam::Result<Catalog<D>>,
    ) -> Result<Vec<Hash>> {
        let ColdMigrationPrefix {
            path,
            genesis,
            archive,
            mode,
            order,
            mut env,
            targets,
        } = prefix;
        let memory = archive::CatalogMemory {
            available: env.capacity_source.memory(),
            base: capacity::report_workspace(),
        };
        let mut check_stage = |_| Ok(());
        let mut recording = GenesisCatalog::new(&mut source, None, memory, None, &mut check_stage);
        let staged = stage(&mut recording);
        let (catalog, demand, visits, _) = recording.finish(staged)?;
        memory.check(demand)?;
        let available = memory.available.ok_or(Failure::Pending)? - demand.memory();
        env.store.limit_replay_memory(available)?;
        env.capacity_source = Arc::new(ColdReplayMemory {
            memory: available,
            store: env.store.clone(),
        });
        let upgrades = upgrade::Book::genesis(&catalog, visits, env.rules.table.upgrade_terms());
        #[cfg(test)]
        let upgrades = super::policy1::recovery::genesis_book(upgrades);
        let mut node = Self::start(
            genesis,
            path.canonicalize()?,
            order,
            env,
            CatalogAccess::new(source),
            archive,
            mode,
            catalog,
            upgrades,
            catalog_stage,
            Meter::inspection(),
            None,
            None,
        )?;
        node.inputs
            .bind_directory(node.archive.directory().canonicalize()?);
        let mut unchecked = Vec::new();
        let mut publications = Vec::new();
        let mut candidates = Vec::with_capacity(targets.len());
        for target in targets {
            while node.archive.next_slot() < target.number {
                let allowance =
                    capacity::MemoryAllowance::sample(node.env.capacity_source.as_ref())?;
                node.archive.reserve_planned_record(allowance)?;
                let (record, location, models) = node
                    .archive
                    .read_next_located_with_reads(&mut None)?
                    .ok_or(Failure::Pending)?;
                node.replay_record(
                    record,
                    location,
                    models,
                    (&mut unchecked, &mut publications),
                    None,
                    &mut None,
                )
                .map_err(|error| match error {
                    ReplayFailure::Record(error) => missing_journal_input(error),
                    ReplayFailure::Local(error) => error,
                })?;
                node.archive.accept_replayed(location)?;
                publications.clear();
            }
            node.writer_running()?;
            require(
                node.archive.next_slot() == target.number,
                "legacy migration slot",
            )?;
            let allowance =
                node.archive
                    .reserve_planned_record(capacity::MemoryAllowance::sample(
                        node.env.capacity_source.as_ref(),
                    )?)?;
            let input = match node.archive.read_next_located_with_reads(&mut None)? {
                Some((Record::Block(input, _, _) | Record::Sibling(input), _, None)) => input,
                _ => return Err(Failure::Pending),
            };
            if HeaderEnvelope::decode_framed(&input.header)?.id() != target.id
                || node.excluded.contains(&target.parent.block_id)
            {
                return Err(Failure::Pending);
            }
            let parent = &node
                .nodes
                .get(&target.parent.block_id)
                .ok_or(Failure::Pending)?
                .state;
            require(parent.release == target.parent, "legacy migration release")?;
            let cursor =
                node.history_containing(parent.release.block_id, parent.ledger.height())?;
            let allowance = allowance.reserve(
                cursor.clone_capacity_bytes()
                    + u128::from(cursor.height() - parent.ledger.height())
                        * size_of::<Hash>() as u128
                    + input.body.len() as u128 * 3,
            )?;
            let order = node.prefix(target.parent.block_id)?;
            for id in &unchecked {
                let entry = &node.nodes[id];
                let height = entry.state.release.point.height;
                if order.id_at(height) == Some(*id) {
                    let proof = entry
                        .panel
                        .as_ref()
                        .expect("scored journal entry")
                        .private_check(
                            entry.header()?,
                            &node.env,
                            &entry.state.rules.order,
                            &items::CheckPlan::All,
                            entry.state.budget.auxiliary_check_work,
                            allowance,
                        )?;
                    if proof.is_some() {
                        return Err(Failure::Pending);
                    }
                }
            }
            unchecked
                .retain(|id| order.id_at(node.nodes[id].state.release.point.height) != Some(*id));
            candidates.push(
                replay::cold_migration_candidate(&order, parent, &input)
                    .map_err(missing_journal_input)?,
            );
        }
        Ok(candidates)
    }
}
