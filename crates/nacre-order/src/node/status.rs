use super::super::{candidate_status, items::CheckPlan};
use super::read::{ExamTerms, ExamTrialState};
use super::*;
use crate::node::policy1::price::{PriceTerms, ScheduledPrice};
use nacre_rules::outcome::{FamilyClass, Schedule};
use nacre_rules::{
    admission::Registration,
    capacity::{
        CapacityParameters, ScoreDeliveryTerms, ScoreEnvelope, forward_reserve, score_envelope,
    },
    grants::{GrantExposure, GrantSnapshot, MiningGrantStatus, mining_grant_status},
};
use nacre_scorer::cost::{OUTCOME_BUILD, OUTCOME_CHECK, WorkCost};

const DEFAULT_GRANT_PAGE_LIMIT: u32 = 20;

#[derive(Clone, Copy, Debug, Default)]
pub struct BudgetStatus {
    pub live: Exponents,
    pub frozen: Option<Exponents>,
    pub effective: Exponents,
    /// Sum of regular endpoint evaluations, excluding position charges.
    pub regular_work: u128,
    pub position_work: u128,
    pub auxiliary_work: u128,
    pub positions: u128,
    pub raw_bytes: u128,
    pub live_budget: u128,
    pub landing_budget: u128,
    pub slots: u64,
    pub package_bytes: u64,
    pub checked_package_parts: u64,
    pub denominator: Option<ScoreDeliveryTerms>,
    pub points: [u64; 4],
    pub auxiliary_check_work: u128,
    pub promised_bounty: u128,
}

impl BudgetStatus {
    pub fn total_work(&self) -> u128 {
        self.regular_work + self.position_work + self.auxiliary_work
    }

    pub fn headroom(&self) -> u128 {
        self.live_budget - self.total_work()
    }
}

#[derive(Clone, Debug)]
pub struct ExamBudget {
    pub parent: At,
    pub next_update: Option<u64>,
    pub live: Exponents,
    pub frozen: Exponents,
    pub effective: Exponents,
    pub registration: ScoreEnvelope,
    pub landing: ScoreEnvelope,
    /// Worst endpoint production and slot bytes on the stated landing parent.
    pub endpoint_work: u128,
    pub comparison_bytes: Option<u128>,
    pub sampled_endpoint_work: Option<u128>,
    pub sample_positions: Option<u64>,
    /// Generated endpoint work, in Short then Retrieval class order.
    pub generated: Option<[OutcomeWork; 2]>,
    /// One-unit slots for this layout and frozen schedule.
    pub one_unit_slots: Option<u64>,
    pub parent_headroom: u128,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OutcomeWork {
    pub construction: u128,
    pub checker: u128,
    pub production: u128,
    pub sampled_causal: u128,
}

fn outcome_work(
    terms: PriceTerms,
    layout: &Manifest,
    schedule: &Schedule,
) -> Result<[OutcomeWork; 2]> {
    let cost = WorkCost::new(layout.config())?;
    let mut work = [OutcomeWork::default(); 2];
    for band in schedule.bands() {
        let class = match band.family().class {
            FamilyClass::Short => &mut work[0],
            FamilyClass::Retrieval => &mut work[1],
        };
        let factor = band.factor();
        let jobs = u128::from(band.quota());
        let factor_jobs = jobs * u128::from(factor);
        class.construction += OUTCOME_BUILD * factor_jobs;
        class.checker += OUTCOME_CHECK * factor_jobs;
        let sample = u128::from(terms.sample.quota(u64::from(band.quota()))?);
        let checked_add = |total: u128, one: u128, count: u128| {
            one.checked_mul(count)
                .and_then(|part| total.checked_add(part))
                .ok_or(crate::ARITHMETIC)
        };
        class.production = checked_add(
            class.production,
            cost.outcome_job(band.input_ids(), factor)?,
            jobs,
        )?;
        class.sampled_causal = checked_add(
            class.sampled_causal,
            cost.outcome_causal(band.input_ids(), factor)?,
            sample,
        )?;
    }
    Ok(work)
}

fn delivery_boundary(height: u64, parameters: CapacityParameters) -> (u64, u64, Option<u64>) {
    let matured = height.saturating_sub(parameters.finality);
    let boundary = matured - matured % parameters.window;
    let next = boundary
        .checked_add(parameters.window)
        .and_then(|next| next.checked_add(parameters.finality));
    (matured, boundary, next)
}

impl<D> ReadPin<'_, D> {
    pub(super) fn exam_budget(&self, terms: &ExamTerms<'_>) -> Result<Option<ExamBudget>> {
        if matches!(terms.state, ExamTrialState::Cancelled { .. }) {
            return Ok(None);
        }
        let heights = terms.deadline.heights;
        let anchor = &self.entry_at(heights.a - 1)?.state;
        let parent_height = self.at().height.min(heights.b - 1);
        let parent = &self.entry_at(parent_height)?.state;
        let parameters = parent.rules.order.capacity();
        let frozen = terms.frozen;
        let live = parent.capacity.exponents();
        let effective = live.landing(frozen);
        let promised = |state: &Snapshot<D>, child| -> Result<_> {
            Ok(state.ledger.ledger().promised_bounty_work(child)?)
        };
        let registration_promised = promised(anchor, heights.a)?;
        let landing_promised = promised(parent, parent_height + 1)?;
        let (
            registration,
            landing,
            endpoint_work,
            bytes,
            sample_work,
            sample_positions,
            generated,
            one_unit_slots,
        ) = if let Some(schedule) = terms.schedule() {
            let price = PriceTerms::from_table(&anchor.rules.table)?;
            let registration = ScheduledPrice::new(
                price,
                &self.exam_manifest(anchor.release.point.model)?,
                schedule,
                frozen,
            )?
            .limits(
                frozen,
                anchor.parent_delivery.service,
                registration_promised,
            )?;
            let manifest = self.exam_manifest(parent.release.point.model)?;
            let priced = ScheduledPrice::new(price, &manifest, schedule, effective)?;
            (
                registration,
                priced.limits(live, parent.parent_delivery.service, landing_promised)?,
                priced.worst(),
                Some(priced.comparison_bytes()),
                Some(priced.sample()?),
                Some(priced.sample_positions()?),
                Some(outcome_work(price, &manifest, schedule)?),
                Some(nacre_rules::capacity::slot_limit(
                    price.score_unit,
                    0,
                    priced.worst(),
                    Some(priced.comparison_bytes()),
                )?),
            )
        } else {
            (
                score_envelope(
                    anchor.rules.order.capacity().score_unit,
                    frozen,
                    frozen,
                    anchor.parent_delivery.panel,
                    anchor.parent_delivery.service,
                    registration_promised,
                )?,
                score_envelope(
                    parameters.score_unit,
                    live,
                    effective,
                    parent.parent_delivery.panel,
                    parent.parent_delivery.service,
                    landing_promised,
                )?,
                parent.parent_delivery.panel,
                None,
                None,
                None,
                None,
                None,
            )
        };
        Ok(Some(ExamBudget {
            parent: parent.release.into(),
            next_update: delivery_boundary(parent_height, parameters).2,
            live,
            frozen,
            effective,
            registration,
            landing,
            endpoint_work,
            comparison_bytes: bytes,
            sampled_endpoint_work: sample_work,
            sample_positions,
            generated,
            one_unit_slots,
            parent_headroom: parent.budget.headroom(),
        }))
    }
}

impl<D> Snapshot<D> {
    pub fn budget(&self) -> BudgetStatus {
        self.budget
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliveryPoints {
    pub full: [u128; 4],
    pub backed: [u128; 4],
}

#[derive(Clone, Copy, Debug)]
pub struct BudgetChecks {
    pub ordinary_q: usize,
    pub checked_pairs: Option<usize>,
    pub checked_rows: Option<u64>,
    pub sampled_classes: Option<[u64; 4]>,
    pub sample_quotas: Option<[u64; 4]>,
    pub pair_reservations: u128,
    pub reserved_work: u128,
    /// Price of the recorded local coverage, including mandatory jobs.
    pub local_work: Option<u128>,
}

impl BudgetChecks {
    pub(super) fn for_panel(
        panel: &Panel,
        header: &BlockHeader,
        table: &OrderParameters,
        auxiliary: u128,
        plan: Option<&CheckPlan>,
    ) -> Result<Self> {
        let pricing = (header.bond > 0)
            .then(|| panel.check_pricing(table, auxiliary))
            .transpose()?;
        let pair_reservations = pricing.as_ref().map_or(panel.work, |price| price.reserved);
        let fixed = pricing.as_ref().map_or(auxiliary, |price| price.fixed);
        let mut report = Self {
            ordinary_q: pricing.as_ref().map_or(0, |price| price.q),
            checked_pairs: None,
            checked_rows: None,
            sampled_classes: None,
            sample_quotas: pricing.as_ref().map(|price| price.quotas),
            pair_reservations,
            reserved_work: pair_reservations
                .checked_add(fixed)
                .ok_or(crate::ARITHMETIC)?,
            local_work: None,
        };
        match plan {
            Some(CheckPlan::All) => {
                report.checked_pairs = Some(panel.models.len() - 1);
                report.checked_rows = Some(header.item_count);
                report.local_work =
                    Some(panel.work.checked_add(auxiliary).ok_or(crate::ARITHMETIC)?);
            }
            Some(CheckPlan::Sample(rows)) => {
                let price = pricing.ok_or(Failure::Invalid("unbonded sample plan"))?;
                let pairs = price.sampled_pairs(rows)?;
                let work = pairs.iter().try_fold(fixed, |work, &i| {
                    work.checked_add(price.pair_prices[i])
                        .ok_or(crate::ARITHMETIC)
                })?;
                report.checked_pairs = Some(pairs.len());
                report.checked_rows = Some(rows.len() as u64 + panel.mandatory_check_rows());
                report.sampled_classes = Some(price.quotas);
                report.local_work = Some(work);
            }
            None => {}
        }
        Ok(report)
    }
}

#[derive(Clone, Debug)]
pub struct BudgetReport {
    pub at: Release,
    pub pinned: u64,
    pub selected: BudgetStatus,
    pub parameters: CapacityParameters,
    pub exponents: Exponents,
    /// Actual 03 panel price by endpoint, in comparison order.
    pub endpoint_work: Vec<u128>,
    /// 06 worst-panel price for the exact layout of each endpoint.
    pub endpoint_reservations: Vec<u128>,
    /// Parts from the verified package still available in the local inputs.
    pub available_package_parts: Option<u64>,
    pub forward: u128,
    pub protected_service: u128,
    pub delivery: Delivery,
    pub registered: usize,
    pub operation_delivery: Arc<[OperationDelivery]>,
    pub mode: nacre_rules::grants::ScoreMode,
    pub matured_through: u64,
    pub next_update: Option<u64>,
    pub window_points: DeliveryPoints,
    pub previous_window_points: Option<DeliveryPoints>,
    pub checks: Option<BudgetChecks>,
    pub dispute_deadline: Option<u64>,
    pub manifest: Manifest,
}

impl BudgetReport {
    /// Manifest 2 requires the corresponding block-local layout adapter.
    pub fn adapter_version(&self) -> Option<u16> {
        self.manifest.adapter_version()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrainingResult {
    Live,
    Landed,
    Forfeited,
    Cancelled,
}

#[derive(Clone, Copy, Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct ParentStatus {
    pub at: Release,
    pub pinned: u64,
    pub registered_at: Release,
    pub registration: Registration,
    pub deadline: Trial,
    pub attempt: TrainingResult,
    pub accepted: Option<nacre_ledger::AcceptedCommit>,
    pub due: Option<u64>,
    pub observed: Option<Release>,
}

impl ParentStatus {
    pub fn occupied(&self) -> bool {
        self.attempt == TrainingResult::Live
    }

    pub fn link(&self) -> &'static str {
        match (self.registration.expected, self.attempt, self.observed) {
            (None, _, _) => "independent",
            (_, TrainingResult::Cancelled, _) => "cancelled",
            (_, _, None) => "waiting",
            (Some(expected), _, Some(observed)) if expected == observed.point.model => "matched",
            _ => "parent-result",
        }
    }
}

impl<D> ReadPin<'_, D> {
    pub fn parent_status(&self, commit: Hash) -> Result<ParentStatus> {
        let (height, block, position) = self
            .registration_history
            .latest(commit, self.at().height)
            .ok_or(Failure::NotFound)?;
        // entry_at resolves the height through this pin's checked ancestry.
        let checked = &self.entry_at(height)?.state;
        if checked.release.block_id != block {
            return Err(Failure::Unverified);
        }
        let registration = checked
            .registered
            .get(position)
            .filter(|row| row.id == commit && row.height == height)
            .ok_or(Failure::Unverified)?;
        self.parent_status_for(*registration, checked.release)
    }

    pub(super) fn parent_status_for(
        &self,
        registration: Registration,
        registered_at: Release,
    ) -> Result<ParentStatus> {
        let state = &self.entry.state;
        let height_at = state.release.point.height;
        let anchor = self.ancestor(registration.start - 1)?;
        let (deadline, _) = self
            .order
            .start_trial_at(registration.start, anchor.height)?;
        let end = height_at.min(registration.landing);
        // A scheduled transition ends the turn even if the prior model
        // already matched the conditional parent at its due height.
        let mut cancelled = false;
        for height in registration.height + 1..=end {
            let block = self.order.block(height).ok_or(Failure::MissingData)?;
            if block.scheduled_transition() {
                cancelled = true;
                break;
            }
        }
        let accepted = if !cancelled && height_at >= registration.landing {
            match state
                .ledger
                .ledger()
                .get(&nacre_ledger::LedgerKey::AcceptedCommit(registration.id))?
            {
                Some(nacre_ledger::LedgerLeaf::AcceptedCommit(record))
                    if record.height == registration.landing
                        && record.author == registration.author =>
                {
                    Some(record)
                }
                None => None,
                Some(_) => return Err(Failure::Unverified),
            }
        } else {
            None
        };
        let attempt = if cancelled {
            TrainingResult::Cancelled
        } else if height_at < registration.landing {
            TrainingResult::Live
        } else if accepted.is_some() {
            TrainingResult::Landed
        } else {
            TrainingResult::Forfeited
        };
        let due = registration.expected.map(|_| registration.landing - 1);
        let observed = due
            .filter(|&due| !cancelled && due <= height_at)
            .map(|height| self.entry_at(height).map(|entry| entry.state.release))
            .transpose()?;
        Ok(ParentStatus {
            at: state.release,
            pinned: self.pinned_height,
            registered_at,
            registration,
            deadline,
            attempt,
            accepted,
            due,
            observed,
        })
    }
}

/// Current grant and most recent close at one checked parent.
pub struct MiningSummary {
    pub candidate: MiningCandidateStatus,
    pub grant: MiningGrantStatus,
    pub warning: Option<&'static str>,
}

#[derive(Clone, Debug)]
pub struct MiningStatus {
    pub at: Release,
    pub payout: Hash,
    pub candidate: MiningCandidateStatus,
    pub pinned: u64,
    pub grant: MiningGrantStatus,
    pub exposure: Vec<GrantExposure>,
    pub next_cursor: Option<GrantHistoryCursor>,
    pub warning: Option<&'static str>,
}

impl<D> ReadPin<'_, D> {
    pub fn budget_status(&self) -> Result<BudgetReport> {
        use nacre_rules::grants::ScoreMode;

        let read = self;
        let state = &read.entry.state;
        let table = &state.rules.order;
        let parameters = table.capacity();
        let selected = state.budget();
        let height = state.release.point.height;
        let endpoints = read.entry.panel.as_ref().map_or(0, |panel| {
            (panel.endpoint_work.len() + panel.models.len()) as u128 * size_of::<u128>() as u128
        });
        let verify_workspace = if height == 0 {
            0
        } else {
            match read.input_verification_workspace() {
                Ok(bytes) => bytes,
                Err(Failure::Pending | Failure::MissingData) => 0,
                Err(error) => return Err(error),
            }
        };
        read.admit_exam_read(
            endpoints
                + read
                    .check_plan_workspace()
                    .max(verify_workspace)
                    .max(read.manifest_workspace()?),
        )?;
        let (matured, boundary, next_update) = delivery_boundary(height, parameters);
        let points = |first, last| -> Result<_> {
            let mut sum = DeliveryPoints::default();
            for h in first..=last {
                let state = &read.entry_at(h)?.state;
                let points = match state.delivery_mode {
                    ScoreMode::FullCheck => &mut sum.full,
                    ScoreMode::Backed { .. } => &mut sum.backed,
                    ScoreMode::Rowless => continue,
                };
                for (total, contribution) in points.iter_mut().zip(state.budget.points) {
                    *total += u128::from(contribution);
                }
            }
            Ok(sum)
        };
        let mut endpoint_work = Vec::new();
        let mut endpoint_reservations = Vec::new();
        let mut checks = read
            .header()
            .is_some_and(|header| header.item_count == 0)
            .then_some(BudgetChecks {
                ordinary_q: 0,
                checked_pairs: Some(0),
                checked_rows: Some(0),
                sampled_classes: None,
                sample_quotas: None,
                pair_reservations: 0,
                reserved_work: selected.auxiliary_check_work,
                local_work: Some(selected.auxiliary_check_work),
            });
        if let Some(panel) = &read.entry.panel {
            endpoint_work.clone_from(&panel.endpoint_work);
            endpoint_reservations = panel
                .models
                .iter()
                .map(|manifest| items::worst_panel_cost(manifest.config(), panel.is_safety()))
                .collect::<std::result::Result<_, _>>()?;
            let header = read.entry.header()?;
            let plan = read.read_check_plan()?;
            checks = Some(BudgetChecks::for_panel(
                panel,
                header,
                table,
                selected.auxiliary_check_work,
                plan.as_ref(),
            )?);
        }
        let parent_price = state.parent_delivery;
        Ok(BudgetReport {
            at: state.release,
            pinned: read.pinned_height,
            selected,
            parameters,
            exponents: state.capacity.exponents(),
            endpoint_work,
            endpoint_reservations,
            available_package_parts: if height == 0 {
                None
            } else {
                // Verify the on-disk copy without loading dense payloads.
                Some(match read.verify_retained_inputs() {
                    Ok(()) => selected.checked_package_parts,
                    Err(Failure::Pending | Failure::MissingData) => 0,
                    Err(error) => return Err(error),
                })
            },
            forward: forward_reserve(parent_price.panel, parent_price.service, state.services[0])?,
            protected_service: parent_price.service,
            delivery: state.delivery,
            registered: state.registered.len(),
            operation_delivery: state.operation_delivery.clone(),
            mode: state.delivery_mode,
            matured_through: matured,
            next_update,
            window_points: points(boundary + 1, matured)?,
            previous_window_points: (boundary != 0)
                .then(|| points(boundary - parameters.window + 1, boundary))
                .transpose()?,
            checks,
            dispute_deadline: (state.delivery_mode != ScoreMode::Rowless)
                .then(|| height.checked_add(parameters.finality))
                .flatten(),
            manifest: read.read_manifest()?,
        })
    }
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    pub fn budget_status(&self, at: Option<Hash>) -> Result<BudgetReport> {
        self.read_block(at)?.budget_status()
    }

    pub fn parent_status(&self, commit: Hash, at: Option<Hash>) -> Result<ParentStatus> {
        self.read_block(at)?.parent_status(commit)
    }

    /// Read one creation-ordered page. A continuation resolves to its original
    /// checked block, even if the selected tip has since advanced.
    pub fn mining_exposure(
        &self,
        payout: Hash,
        at: Option<Hash>,
        limit: Option<u32>,
        cursor: Option<GrantHistoryCursor>,
    ) -> Result<GrantHistoryPage> {
        let limit = limit.unwrap_or(DEFAULT_GRANT_PAGE_LIMIT);
        if !(1..=100).contains(&limit) {
            return Err(Failure::Invalid("mining exposure page limit"));
        }
        let at = if let Some(cursor) = cursor {
            if cursor.payout != payout || at.is_some_and(|id| id != cursor.block) {
                return Err(Failure::StaleCursor);
            }
            Some(cursor.block)
        } else {
            at
        };
        let read = self.read_block(at).map_err(|error| match error {
            Failure::WrongBranch | Failure::NotFound if cursor.is_some() => Failure::StaleCursor,
            error => error,
        })?;
        read.grant_page(payout, limit, cursor)
    }

    pub fn mining_status(
        &self,
        payout: Hash,
        observation: Option<&MiningObservation<'_>>,
        at: Option<Hash>,
    ) -> Result<MiningStatus> {
        let read = self.read_block(at)?;
        let summary = read.mining_summary(payout, observation)?;
        let page = read.grant_page(payout, DEFAULT_GRANT_PAGE_LIMIT, None)?;
        Ok(MiningStatus {
            at: read.release(),
            payout,
            candidate: summary.candidate,
            pinned: read.pinned_height,
            grant: summary.grant,
            exposure: page.items,
            next_cursor: page.next_cursor,
            warning: summary.warning,
        })
    }
}

impl<D> ReadPin<'_, D> {
    fn checked_grant(&self, payout: Hash) -> Result<Option<nacre_ledger::MiningGrantEntry>> {
        let current = self
            .ledger()
            .ledger()
            .mining_grant(payout)
            .map_err(|_| Failure::Unverified)?;
        self.grant_history
            .check_current(payout, self.at().height, current.as_ref())?;
        Ok(current)
    }

    /// The caller binds the position to this pin and payout in its cursor.
    pub fn mining_exposure(
        &self,
        payout: Hash,
        limit: u32,
        after: Option<(u64, u64)>,
    ) -> Result<GrantHistoryPage> {
        let cursor = after.map(|(height, sequence)| GrantHistoryCursor {
            payout,
            block: self.at().block_id,
            revision: self.snapshot().revision,
            height,
            sequence,
        });
        self.grant_page(payout, limit, cursor)
    }

    /// One row at the end of creation order, with the same checked accounting
    /// and finality pin as a regular exposure page.
    pub fn current_grant_exposure(&self, payout: Hash, id: Hash) -> Result<GrantExposure> {
        let current = self.checked_grant(payout)?.ok_or(Failure::NotFound)?;
        if current.id != id {
            return Err(Failure::NotFound);
        }
        self.grant_history
            .current_exposure(payout, self.at().height, self.pinned_height, id)
    }

    fn grant_page(
        &self,
        payout: Hash,
        limit: u32,
        cursor: Option<GrantHistoryCursor>,
    ) -> Result<GrantHistoryPage> {
        if !(1..=100).contains(&limit) {
            return Err(Failure::Invalid("mining exposure page limit"));
        }
        let revision = self.snapshot().revision;
        if cursor.is_some_and(|cursor| cursor.revision != revision) {
            return Err(Failure::StaleCursor);
        }
        self.checked_grant(payout)?;
        self.grant_history.page(
            payout,
            self.release(),
            self.pinned_height,
            revision,
            limit as usize,
            cursor,
        )
    }

    pub fn mining_summary(
        &self,
        payout: Hash,
        observation: Option<&MiningObservation<'_>>,
    ) -> Result<MiningSummary> {
        let pinned = self.pinned_height;
        let height = self.at().height;
        let ledger = self.ledger().ledger();
        let current = self.checked_grant(payout)?;
        let epoch = ledger
            .account(payout)
            .map_err(|_| Failure::Unverified)?
            .map(|account| account.auth_epoch);
        if current.is_some() && epoch.is_none() {
            return Err(Failure::Unverified);
        }
        let parent_grant = current
            .as_ref()
            .zip(epoch)
            .map(|(entry, owner_epoch)| GrantSnapshot {
                grant: entry.view(payout),
                owner_epoch,
            });
        let (candidate, usable, warning) = candidate_status::observe(
            self.release(),
            self.publication,
            || self.order.fork_at(height.saturating_add(1)),
            payout,
            parent_grant,
            observation,
        )?;
        let configured = observation
            .filter(|observation| observation.payout == payout)
            .and_then(|observation| observation.configured);
        let closed = self.grant_history.latest_closed(payout, height, pinned);
        let grant = mining_grant_status(
            configured,
            current.as_ref().map(|g| g.view(payout)),
            usable,
            closed.as_slice(),
        )
        .map_err(|_| Failure::Unverified)?;
        Ok(MiningSummary {
            candidate,
            grant,
            warning,
        })
    }
}

impl<S, D> Coordinator<S, D> {
    pub fn scoring_status(&self) -> ScoringStatus {
        self.env.scoring.status()
    }
}
