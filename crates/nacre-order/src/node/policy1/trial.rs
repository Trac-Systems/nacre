//! The policy-1 training window (04:134–211, 05:837–924,
//! 06:395–495,528–614,1262–1272).
//!
//! A start freezes its terms on the checked anchor A before any
//! registration: the rule and Pool pins, the registry with its generator
//! versions, classes and weights, the Plan's levels and scale, the fee class
//! and the four capacity multipliers. The frozen terms are one immutable
//! value per live start, shared by every branch clone, so a later Plan,
//! registry or capacity update never reaches a live trial. After burial at
//! s+K the release binds the delay seed, the View rebuilt from that start's
//! own openings and the 05 Draw 2. A generated job resolves its band from
//! the absolute position alone. An idle landing derives no View, seed, draw
//! or job.

use std::sync::Arc;

use nacre_codec::{Encode, Hash, HashContext, h};
use nacre_exam::{Draw, ExamHistory, ExamTrial, Opening, TrialView};
use nacre_ledger::SettlementParameters;
use nacre_rules::{
    ParameterTable,
    admission::{RegistrationParameters, RegistrationStart, check_registration_root},
    capacity::Exponents,
    outcome::{GenerationKey, OutcomeDraw, Plan, Registry, Schedule},
    trials::{
        RevealBinding, RevealCore, TrainingContext, TrainingVersion, TrialDraw, TrialError,
        TrialHeights, registration_order_for,
    },
};

use super::super::{Failure, Result, registration_parameters, require};
use crate::{
    DelayProof, DrawInput, OrderParameters, TrialHeights as Calendar,
    parameters::profile::HistoricalProfile,
};

#[cfg(test)]
thread_local! {
    // Generated job derivations, so a test can show an idle landing makes none.
    static JOBS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn derived_jobs() -> u64 {
    JOBS.with(std::cell::Cell::get)
}

/// The checked ancestor A at a−1 with everything this branch installed
/// through A.height, including a Plan or capacity update at X = A.height.
#[derive(Clone, Copy)]
pub(crate) struct Anchor<'a> {
    /// Active network and fork.
    pub(crate) net: (u32, u32),
    pub(crate) id: Hash,
    pub(crate) height: u64,
    /// r(A): the latest improvement or scheduled activation through A.
    pub(crate) last_reset: u64,
    /// The latest scheduled transition through A.
    pub(crate) last_transition: u64,
    /// Effective rules ID installed on A.
    pub(crate) rules: Hash,
    pub(crate) order: &'a OrderParameters,
    pub(crate) table: &'a ParameterTable,
    /// Raw Pool ID installed on A. Every View of this start uses it as base.
    pub(crate) pool: Hash,
    /// The roster authenticated by that Pool, including disabled entries.
    pub(crate) registry: &'a Registry,
    /// The Plan derived on A, never a later one.
    pub(crate) plan: &'a Plan,
    /// k(A) for registration, data, positions and score.
    pub(crate) capacity: Exponents,
}

/// The burial facts of the checked branch for one release.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Burial {
    /// Height of the checked branch tip (P at a landing).
    pub(crate) checked: u64,
    /// Checked block ID at s on this branch, if available.
    pub(crate) block_at_s: Option<Hash>,
}

/// Policy-1 terms of one live start, frozen on A.
#[derive(Debug)]
pub(crate) struct FrozenTrial {
    start: RegistrationStart,
    reset: u64,
    rules: Hash,
    pool: Hash,
    order: OrderParameters,
    registration: RegistrationParameters,
    registry: Registry,
    plan: Plan,
    schedule: Schedule,
    draw_bytes: usize,
}

impl FrozenTrial {
    /// Open start a = A.height + 1 before its registrations. A scheduled
    /// transition block opens no start. Check every deadline, including
    /// b + Maturity, and the Plan against the frozen registry here.
    pub(crate) fn open(anchor: &Anchor<'_>, transition: bool) -> Result<Option<Arc<Self>>> {
        let a = anchor
            .height
            .checked_add(1)
            .ok_or(Failure::Invalid("trial start height"))?;
        if transition {
            return Ok(None);
        }
        require(
            anchor.order.historical_profile() == Some(HistoricalProfile::Active)
                && anchor.table.hash() == anchor.order.hash(),
            "policy-1 trial rules",
        )?;
        require(
            anchor.last_transition <= anchor.last_reset && anchor.last_reset <= anchor.height,
            "trial reset height",
        )?;
        let calendar = Calendar::new(anchor.order, anchor.last_reset, a)
            .map_err(|_| Failure::Invalid("trial schedule"))?;
        let terms = SettlementParameters::from_checked_table(&anchor.table.encode_to_vec())?;
        require(
            terms.authority_policy().training_version == TrainingVersion::Active,
            "policy-1 training version",
        )?;
        require(
            anchor.registry.enabled_count() > 0,
            "empty outcome registry",
        )?;
        let schedule = anchor.plan.schedule(anchor.registry)?;
        let draw_bytes = nacre_codec::exam::DRAW_BYTES
            .checked_add(Plan::wire_bytes(anchor.registry))
            .ok_or(Failure::Invalid("Draw 2 bytes"))?;
        Ok(Some(Arc::new(Self {
            start: RegistrationStart {
                context: TrainingContext {
                    net: anchor.net,
                    anchor: anchor.id,
                    start: a,
                    trial: calendar.j,
                },
                heights: TrialHeights {
                    start: a,
                    close: calendar.c,
                    draw_input: calendar.s,
                    buried: calendar.f - 1,
                    first_use: calendar.f,
                    landing: calendar.b,
                },
                frozen: anchor.capacity,
            },
            reset: anchor.last_reset,
            rules: anchor.rules,
            pool: anchor.pool,
            order: anchor.order.clone(),
            registration: registration_parameters(anchor.table, &terms)?,
            registry: anchor.registry.clone(),
            plan: anchor.plan.clone(),
            schedule,
            draw_bytes,
        })))
    }

    pub(crate) fn start(&self) -> &RegistrationStart {
        &self.start
    }

    pub(crate) fn context(&self) -> TrainingContext {
        self.start.context
    }

    pub(crate) fn heights(&self) -> TrialHeights {
        self.start.heights
    }

    /// k(A), never the live multipliers.
    pub(crate) fn capacity(&self) -> Exponents {
        self.start.frozen
    }

    /// r(A), the reset that fixed j.
    pub(crate) fn reset(&self) -> u64 {
        self.reset
    }

    pub(crate) fn rules(&self) -> Hash {
        self.rules
    }

    pub(crate) fn pool(&self) -> Hash {
        self.pool
    }

    pub(crate) fn registry(&self) -> &Registry {
        &self.registry
    }

    pub(crate) fn plan(&self) -> &Plan {
        &self.plan
    }

    pub(crate) fn schedule(&self) -> &Schedule {
        &self.schedule
    }

    /// The reduced allowance of one family under the frozen roster.
    pub(crate) fn weight(&self, id: u64) -> Result<(u64, u64)> {
        Ok(self.registry.weight(id)?)
    }

    /// Enrollment units, the 07 fee class and the stamp bits on A.
    pub(crate) fn registration(&self) -> RegistrationParameters {
        self.registration
    }

    /// Work-only iff a ≤ Maturity or j ≥ FreeTrial (06 Registration 2).
    pub(crate) fn work_only(&self) -> bool {
        let context = self.start.context;
        context.start <= self.registration.maturity || context.trial >= self.registration.free_trial
    }

    /// Exact Draw 2 length, 112780 plus the Plan bytes 6 + b(C) + C.
    pub(crate) fn draw_bytes(&self) -> usize {
        self.draw_bytes
    }

    /// A Commitment binds the base rules and Pool of this start.
    pub(crate) fn binds(&self, rules: Hash, pool: Hash) -> bool {
        (rules, pool) == (self.rules, self.pool)
    }

    pub(crate) fn exam_trial(&self) -> ExamTrial {
        let context = self.start.context;
        ExamTrial {
            anchor: context.anchor,
            start: context.start,
            trial: context.trial,
            draw_height: self.start.heights.draw_input,
        }
    }

    /// Whether h is this start's sole landing on a branch whose latest
    /// scheduled transition is `last_transition`. A transition at or after
    /// a cancels the start, even on a failed activation.
    pub(crate) fn due(&self, height: u64, last_transition: u64) -> Result<bool> {
        let due = self
            .order
            .trials()
            .due_with_maturity(
                height,
                last_transition,
                self.order.value(7, "Maturity") as u64,
            )
            .map_err(|_| Failure::Invalid("landing schedule"))?;
        Ok(due == Some(self.start.heights))
    }

    /// Record this start's View at s from its successful ExamOpen Tx IDs in
    /// height and execution order, even when empty. The exam history checks
    /// the c+1..s−1 heights, order, per-block count and novelty, and keeps
    /// its state unless every opening resolves.
    pub(crate) fn rebuild_view<'h, 'a, D>(
        &self,
        exams: &'h mut ExamHistory<D>,
        agreed: &[Hash],
        lookup: impl FnMut(Hash) -> nacre_exam::Result<Option<Opening<'a>>>,
    ) -> Result<&'h TrialView<D>> {
        let anchor = self.start.context.start - 1;
        require(
            exams.active().pins().pool == self.pool
                && exams.catalog_at(anchor).pins().pool == self.pool,
            "frozen View base",
        )?;
        Ok(exams.record_view(self.exam_trial(), agreed, lookup)?)
    }

    /// Release the draw after burial: check the claimed context and the
    /// block at s before any delay work, then the View, the complete delay
    /// proof under the frozen rules, the seed and the derived Draw 2 ID.
    pub(crate) fn release<D>(
        self: &Arc<Self>,
        burial: Burial,
        view: &TrialView<D>,
        delay: &DelayProof,
        claim: TrialDraw,
    ) -> Result<Released<D>> {
        let heights = self.start.heights;
        require(
            claim.context == self.start.context && claim.input_height == heights.draw_input,
            "trial draw context",
        )?;
        if burial.checked < heights.buried {
            return Err(Failure::Pending);
        }
        let block = burial.block_at_s.ok_or(Failure::Pending)?;
        require(claim.input_block == block, "draw block")?;
        require(
            view.trial() == self.exam_trial() && view.view().base() == self.pool,
            "frozen View",
        )?;
        let view_id = view.view().hash();
        require(claim.view == view_id, "trial View")?;
        let (network, fork) = self.start.context.net;
        let input = DrawInput {
            network,
            fork,
            s: heights.draw_input,
            block_id: block,
        };
        let seed = delay.verify(&input, &self.order)?.hash();
        require(claim.seed == seed, "delay seed")?;
        let stored = view.draw(seed)?;
        let draw = OutcomeDraw {
            base: stored.receipt(),
            plan: self.plan.clone(),
        };
        require(
            draw.base.seed == seed && draw.base.pool == view_id,
            "stored draw binding",
        )?;
        let wire = draw.encode_to_vec();
        require(wire.len() == self.draw_bytes, "Draw 2 bytes")?;
        require(
            claim.draw == h(HashContext::ExamItems, &wire),
            "changed draw",
        )?;
        Ok(Released {
            terms: Arc::clone(self),
            claim,
            stored,
            draw,
        })
    }

    /// The landing at h. None is an idle landing: no View, delay, draw or
    /// job, and no edit or outcome evidence. Some lists 1..slots openings
    /// under the exact registration root, each bound to the released Draw 2.
    pub(crate) fn land<D>(
        self: &Arc<Self>,
        height: u64,
        last_transition: u64,
        improvement: Option<Improvement<'_, D>>,
    ) -> Result<Landed<D>> {
        require(self.due(height, last_transition)?, "trial landing")?;
        let Some(u) = improvement else {
            return Ok(Landed::Idle);
        };
        require(
            (1..=u.slots).contains(&(u.reveals.len() as u64)),
            "slot count",
        )?;
        let ids: Vec<_> = u
            .reveals
            .iter()
            .map(|(_, binding)| binding.commit)
            .collect();
        require(
            ids.iter().enumerate().all(|(i, id)| !ids[..i].contains(id)),
            "repeated registration",
        )?;
        check_registration_root(&ids, Some(u.root))
            .map_err(|_| Failure::Invalid("registration root"))?;
        let released = self.release(
            Burial {
                checked: height - 1,
                block_at_s: u.block_at_s,
            },
            u.view,
            u.delay,
            u.claim,
        )?;
        for &(reveal, binding) in u.reveals {
            released.check_reveal(reveal, binding)?;
        }
        Ok(Landed::Regular(Box::new(released)))
    }

    /// Shared terms, counted once per distinct start by the caller.
    pub(crate) fn capacity_bytes(&self) -> u128 {
        (size_of::<Self>()
            + size_of_val(self.registry.families())
            + self.plan.levels().len()
            + size_of_val(self.schedule.bands())) as u128
    }
}

/// The claims of a listed improvement at the landing.
pub(crate) struct Improvement<'a, D> {
    pub(crate) block_at_s: Option<Hash>,
    pub(crate) view: &'a TrialView<D>,
    pub(crate) delay: &'a DelayProof,
    pub(crate) claim: TrialDraw,
    /// Selected Reveal cores with their registered bindings, in body order.
    pub(crate) reveals: &'a [(RevealCore, RevealBinding)],
    pub(crate) root: Hash,
    pub(crate) slots: u64,
}

pub(crate) enum Landed<D> {
    /// Zero regular rows and jobs, no edit or outcome evidence.
    Idle,
    Regular(Box<Released<D>>),
}

impl<D> Landed<D> {
    /// R for the landing's comparisons, none on an idle landing.
    pub(crate) fn rows(&self) -> Option<u64> {
        match self {
            Self::Idle => None,
            Self::Regular(released) => Some(released.rows()),
        }
    }
}

/// A draw released for one start: the verified seed, View and Draw 2.
pub(crate) struct Released<D> {
    terms: Arc<FrozenTrial>,
    claim: TrialDraw,
    stored: Draw<D>,
    draw: OutcomeDraw,
}

impl<D> Released<D> {
    pub(crate) fn terms(&self) -> &Arc<FrozenTrial> {
        &self.terms
    }

    pub(crate) fn claim(&self) -> TrialDraw {
        self.claim
    }

    /// The exam-items ID of the complete Draw 2.
    pub(crate) fn id(&self) -> Hash {
        self.claim.draw
    }

    pub(crate) fn draw(&self) -> &OutcomeDraw {
        &self.draw
    }

    /// The 1,544 stored selections with their pre-swap ordinals and windows.
    pub(crate) fn stored(&self) -> &Draw<D> {
        &self.stored
    }

    pub(crate) fn rows(&self) -> u64 {
        self.terms.schedule.rows()
    }

    /// The kind-25 job at an absolute position within a comparison. The
    /// band, factor and ordinal come from the frozen prefix counts alone.
    pub(crate) fn job(&self, position: u64) -> Result<GenerationKey> {
        #[cfg(test)]
        JOBS.with(|count| count.set(count.get() + 1));
        Ok(self.terms.schedule.job(self.claim.seed, position)?)
    }

    /// Check received Draw 2 bytes against the derived draw. A substituted
    /// Plan, seed, View or row fails even with a valid encoding.
    pub(crate) fn check_wire(&self, raw: &[u8]) -> Result<()> {
        OutcomeDraw::decode_exact(raw, &self.terms.registry)?
            .verify(&self.draw.base, &self.terms.plan)?;
        Ok(())
    }

    /// Bind one signed v7 Reveal to its registration and this draw.
    pub(crate) fn check_reveal(&self, reveal: RevealCore, binding: RevealBinding) -> Result<()> {
        reveal
            .check_for(binding, self.claim, self.id(), TrainingVersion::Active)
            .map_err(|error| {
                Failure::Invalid(match error {
                    TrialError::Draw => "reveal draw",
                    _ => "reveal opening",
                })
            })
    }

    /// Landing order key: enrollment height, the v7 registration-order hash
    /// on this seed, then the core ID.
    pub(crate) fn order_key(&self, enrolled: u64, core_id: Hash) -> (u64, Hash, Hash) {
        let order = registration_order_for(
            self.terms.start.context,
            self.claim.seed,
            core_id,
            TrainingVersion::Active,
        );
        (enrolled, order, core_id)
    }
}

#[cfg(test)]
#[path = "../tests/suite/training_window.rs"]
mod tests;
