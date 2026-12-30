//! The producer's landing decision for one released edit, as it decided.
//!
//! Every value is read from the same comparison that admits or skips the
//! candidate: the 05 statistics and guards, the 06 threshold and the block
//! demand. Nothing here recomputes or relaxes a rule.

use super::*;
use crate::node::policy1::admit::{Measured, Refusal};
use items::pair::Comparison;

pub use items::{GuardResult, RowTally};

/// Why a compared edit would not land, in the order the producer checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandingRefusal {
    /// At least one 05 no-regression guard failed.
    Guard,
    /// The measured gain D is negative.
    NegativeGain,
    /// D is zero without a strict size reduction and positive prune credit.
    NoGain,
    /// D + C does not exceed the growth charge K: the gain does not pay for
    /// the added size.
    UnpaidGrowth,
    /// The credited gain G = D + C - K is below Floor + ZScore x se.
    BelowRequiredGain,
    /// The block's summed gain is below the 06 demand.
    BelowDemand,
}

impl LandingRefusal {
    pub fn label(self) -> &'static str {
        match self {
            Self::Guard => "guard",
            Self::NegativeGain => "negative-gain",
            Self::NoGain => "no-gain",
            Self::UnpaidGrowth => "unpaid-growth",
            Self::BelowRequiredGain => "below-required-gain",
            Self::BelowDemand => "below-demand",
        }
    }
}

/// The paired test of one released edit against its landing parent on the
/// trial's draw. Raw units are 05 ticks (Q32.32, 2^32 per nat or score).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandingDecision {
    pub commitment: Hash,
    /// The checked parent the comparison ran on.
    pub parent: At,
    pub draw: Hash,
    /// The parent model and the edited child model.
    pub models: [Hash; 2],
    /// D, the measured gain of the child over the parent.
    pub gain: i64,
    pub standard_error: u64,
    pub floor: u128,
    pub z_score: u128,
    /// Floor + ZScore x se.
    pub required_gain: u128,
    /// D >= Floor + ZScore x se.
    pub gain_pass: bool,
    pub guards: Vec<GuardResult>,
    pub guards_pass: bool,
    /// The 04 prune credit C.
    pub credit: u64,
    /// G = D + C - K, once the guards and the sign, size and growth charge
    /// rules hold.
    pub credited_gain: Option<u64>,
    /// The 06 demand on the block's summed gain.
    pub demand: u64,
    /// The block's summed gain when the edit lands.
    pub accepted_gain: Option<u64>,
    pub tally: RowTally,
}

impl LandingDecision {
    /// The single-improvement comparison the producer just decided. A
    /// comparison always decides its first pair.
    pub(in crate::node) fn new(
        commitment: Hash,
        parent: At,
        models: [Hash; 2],
        comparison: &Comparison,
    ) -> Self {
        let decision = &comparison.decisions[0];
        let detail = &comparison.details[0];
        Self {
            commitment,
            parent,
            draw: comparison.draw,
            models,
            gain: decision.quality,
            standard_error: decision.se,
            floor: detail.floor,
            z_score: detail.z_score,
            required_gain: detail.required,
            gain_pass: decision.quality_pass,
            guards: detail.statistics.guards.clone(),
            guards_pass: decision.guards_pass,
            credit: decision.credit,
            credited_gain: detail.credited,
            demand: comparison.demand,
            accepted_gain: comparison.accepted.as_ref().map(|pairs| pairs.gain),
            tally: detail.statistics.tally,
        }
    }

    pub fn accepted(&self) -> bool {
        self.accepted_gain.is_some()
    }

    /// The first condition that kept the edit out, or `None` when it lands:
    /// the credited decision's own refusal, read back from the values
    /// it reported, then the block demand.
    pub fn refusal(&self) -> Option<LandingRefusal> {
        if self.accepted() {
            return None;
        }
        Some(
            match Refusal::reported(self.measured(), self.credited_gain) {
                Some(Refusal::Guard) => LandingRefusal::Guard,
                Some(Refusal::NegativeGain) => LandingRefusal::NegativeGain,
                // A reported decision never carries GainWidth: it has no G.
                Some(Refusal::NoGain | Refusal::GainWidth) => LandingRefusal::NoGain,
                Some(Refusal::UnpaidGrowth) => LandingRefusal::UnpaidGrowth,
                Some(Refusal::BelowRequiredGain) => LandingRefusal::BelowRequiredGain,
                None => LandingRefusal::BelowDemand,
            },
        )
    }

    /// The statistics the credited decision read, as reported.
    pub(in crate::node) fn measured(&self) -> Measured {
        Measured {
            quality: self.gain,
            se: self.standard_error,
            threshold: self.required_gain,
            guards_pass: self.guards_pass,
            quality_pass: self.gain_pass,
        }
    }

    /// The guards that failed, in kind and column order.
    pub fn failed_guards(&self) -> impl Iterator<Item = &GuardResult> {
        self.guards.iter().filter(|guard| !guard.pass)
    }
}
