//! B/S credited decision (04:423–499, 05:1580–1594,1699–1703,
//! 06:808–842,921–939).
//!
//! Application and price come first and never see a quality. The edit
//! engine applies each listed edit to the actual preceding accepted prefix
//! and prices it there ([`EditPrice`]): S, the record low, S′, the credit
//! `C = (low − min(low, S′)) div CellsPerTick` with no carried remainder and
//! the next low, and the growth charge K for `added = S′ − min(S, S′)`
//! ([`nacre_edit::growth_charge`]). The application compares the claimed
//! model and credit, which depend on nothing else.
//!
//! Final acceptance comes after the comparison is scored. [`decide`] is the
//! one decision over the measured statistics of either policy and that
//! price: guards_pass, then D ≥ 0, then at D = 0 **both** S′ < S and C > 0,
//! then `D + C > K` compared wide, then a positive checked u64
//! `G = D + C − K`, then the inclusive `G ≥ Floor + 8se` with C and K
//! outside the uncertainty.
//! quality_pass is reported and never required on its own, so a credited
//! edit can pass on G alone. [`Decision::check`] then compares
//! Accepted.quality, credit and gain exactly.
//!
//! [`Credited`] runs those decisions over one landing in order. Each edit is
//! priced on the record the previous *accepted* edit left, which installs
//! the next low even when C rounds to zero, so the low-water mark holds
//! across growth. A refused candidate leaves the record and the sum
//! untouched (a producer omits it and prices the next on the same record),
//! and a refused claim leaves the landing retriable. [`Credited::finish`]
//! tests the checked u64 ΣG against the header gain and P's live demand.

use nacre_codec::Hash;
use nacre_edit::EditPrice;

use crate::OrderParameters;
use crate::outcome_settlement::Claim;

/// A decision stage, in the order the Python reference reports it.
pub(crate) type Stage = &'static str;

/// What the decision reads from one comparison's statistics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Measured {
    /// D, the signed difference of the once-rounded endpoints.
    pub quality: i64,
    pub se: u64,
    /// Floor + ZScore × se, widened.
    pub threshold: u128,
    /// The old guards and, under policy 1, every band test.
    pub guards_pass: bool,
    /// D ≥ threshold. Reported only.
    pub quality_pass: bool,
}

impl Measured {
    /// The A/B/S statistics of one policy-1 comparison.
    pub(crate) fn policy1(stats: &crate::outcome_settlement::PairedStatistics) -> Self {
        Self {
            quality: stats.quality,
            se: stats.se,
            threshold: stats.threshold,
            guards_pass: stats.guards_pass,
            quality_pass: stats.quality_pass,
        }
    }

    /// The 05 statistics of one policy-0 comparison, with D narrowed to i64
    /// and se to u64.
    pub(crate) fn policy0(
        stats: &crate::node::items::PairedStatistics,
        params: &OrderParameters,
    ) -> crate::node::Result<Self> {
        use crate::node::Failure;
        Ok(Self {
            quality: i64::try_from(stats.delta).map_err(|_| Failure::Invalid("quality range"))?,
            se: u64::try_from(stats.se).map_err(|_| Failure::Invalid("standard error range"))?,
            threshold: crate::node::items::gain_threshold(stats.se, params),
            guards_pass: stats.guards_pass,
            quality_pass: stats.quality_pass,
        })
    }
}

/// The part of an edit's price the decision reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Priced {
    /// S of the preceding accepted prefix.
    pub size: u128,
    /// S′ of the candidate.
    pub candidate_size: u128,
    /// C on the preceding record low.
    pub credit: u64,
    /// K for the cells added over S, relative to S.
    pub charge: u64,
}

impl From<EditPrice> for Priced {
    fn from(price: EditPrice) -> Self {
        Self {
            size: price.size,
            candidate_size: price.candidate_size,
            credit: price.credit.credit,
            charge: price.charge,
        }
    }
}

/// Why a compared edit is not admitted, in decision order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Refusal {
    /// An old guard or band test failed.
    Guard,
    /// D < 0, whatever C would cover.
    NegativeGain,
    /// D = 0 without both S′ < S and C > 0.
    NoGain,
    /// D + C ≤ K: [`nacre_edit::UNPAID_GROWTH`].
    UnpaidGrowth,
    /// D + C − K does not fit a u64.
    GainWidth,
    /// G < Floor + ZScore × se.
    BelowRequiredGain,
}

impl Refusal {
    /// The refusal [`decide`] reached, read back in its order from the
    /// values a decision reports (recorded as the landing measurement and
    /// shown by work/results and work/release-status, 13 §2): the measured
    /// statistics and G. G is reported only past the guard, sign and size
    /// stages, and no reported decision carries [`Refusal::GainWidth`] (both
    /// policies' callers fail on it instead), so a missing G after the sign
    /// test is [`Refusal::NoGain`] at D = 0 and [`Refusal::UnpaidGrowth`] at
    /// D > 0.
    pub(crate) fn reported(measured: Measured, credited: Option<u64>) -> Option<Self> {
        if !measured.guards_pass {
            return Some(Self::Guard);
        }
        if measured.quality < 0 {
            return Some(Self::NegativeGain);
        }
        match credited {
            None if measured.quality == 0 => Some(Self::NoGain),
            None => Some(Self::UnpaidGrowth),
            Some(gain) => {
                (u128::from(gain) < measured.threshold).then_some(Self::BelowRequiredGain)
            }
        }
    }
}

/// One admission decision and everything it read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Decision {
    pub measured: Measured,
    pub price: Priced,
    /// G = D + C − K once the guards, sign, size, charge and width rules
    /// hold.
    pub credited: Option<u64>,
    pub refusal: Option<Refusal>,
}

/// The one credited decision over measured statistics and an edit's price
/// on the actual preceding record.
pub(crate) fn decide(measured: Measured, price: Priced) -> Decision {
    let refused = |refusal| Decision {
        measured,
        price,
        credited: None,
        refusal: Some(refusal),
    };
    let quality = measured.quality;
    if !measured.guards_pass {
        return refused(Refusal::Guard);
    }
    if quality < 0 {
        return refused(Refusal::NegativeGain);
    }
    if quality == 0 && !(price.candidate_size < price.size && price.credit > 0) {
        return refused(Refusal::NoGain);
    }
    // Widened: D ≤ i64::MAX and C ≤ u64::MAX cannot wrap a u128, and K is
    // compared before the subtraction. The sign and size rules above make
    // D + C positive.
    let gross = quality as u128 + u128::from(price.credit);
    if gross <= u128::from(price.charge) {
        return refused(Refusal::UnpaidGrowth);
    }
    let Ok(gain) = u64::try_from(gross - u128::from(price.charge)) else {
        return refused(Refusal::GainWidth);
    };
    Decision {
        measured,
        price,
        credited: Some(gain),
        refusal: (u128::from(gain) < measured.threshold).then_some(Refusal::BelowRequiredGain),
    }
}

impl Decision {
    /// G when the edit is admitted.
    pub(crate) fn gain(&self) -> Option<u64> {
        self.credited.filter(|_| self.refusal.is_none())
    }

    /// Compare a listed claim exactly. The caller binds the model first.
    pub(crate) fn check(&self, quality: i64, credit: u64, gain: u64) -> Result<u64, Stage> {
        if !self.measured.guards_pass || quality != self.measured.quality {
            return Err("quality");
        }
        match self.refusal {
            Some(Refusal::NegativeGain | Refusal::NoGain) => return Err("quality gain"),
            Some(Refusal::UnpaidGrowth) => return Err(nacre_edit::UNPAID_GROWTH),
            Some(Refusal::GainWidth) => return Err("gain width"),
            _ => {}
        }
        let expected = self.credited.ok_or("quality gain")?;
        if (gain, credit) != (expected, self.price.credit) {
            return Err("gain and credit");
        }
        if self.refusal.is_some() {
            return Err("quality");
        }
        Ok(expected)
    }
}

/// The actual preceding accepted record: S and the record low.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub size: u128,
    pub minimum: u128,
}

/// One landing's credited prefix, starting at P's model size and minimum.
/// The row scan binds each comparison to its consecutive models and draw.
/// Private until [`Credited::finish`] and the rest of the block pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Credited {
    record: Record,
    cells_per_tick: u128,
    growth: nacre_edit::GrowthRate,
    /// Widened, narrowed once at the end.
    total: u128,
    accepted: u64,
}

impl Credited {
    pub(crate) fn new(size: u128, minimum: u128, rules: &OrderParameters) -> Result<Self, Stage> {
        if minimum == 0 || minimum > size {
            return Err("prefix minimum");
        }
        Ok(Self {
            record: Record { size, minimum },
            cells_per_tick: rules.value(4, "CellsPerTick"),
            growth: rules.growth(),
            total: 0,
            accepted: 0,
        })
    }

    pub(crate) fn record(&self) -> Record {
        self.record
    }

    pub(crate) fn accepted(&self) -> u64 {
        self.accepted
    }

    /// Price a candidate of size S′ on the actual preceding accepted record.
    pub(crate) fn price(&self, candidate_size: u128) -> nacre_edit::Result<EditPrice> {
        EditPrice::new(
            self.record.size,
            self.record.minimum,
            candidate_size,
            self.cells_per_tick,
            self.growth,
        )
    }

    fn bind(&self, price: &EditPrice) -> Result<(), Stage> {
        if (price.size, price.minimum) != (self.record.size, self.record.minimum) {
            return Err("prefix record");
        }
        Ok(())
    }

    fn install(&mut self, price: &EditPrice, gain: u64) {
        let (size, minimum) = price.next();
        self.record = Record { size, minimum };
        self.total += u128::from(gain);
        self.accepted += 1;
    }

    /// Decide the next candidate. An admitted edit installs its record, a
    /// refused one leaves everything as it was for the next candidate.
    pub(crate) fn decide(
        &mut self,
        measured: Measured,
        price: EditPrice,
    ) -> Result<Decision, Stage> {
        self.bind(&price)?;
        let decision = decide(measured, price.into());
        if let Some(gain) = decision.gain() {
            self.install(&price, gain);
        }
        Ok(decision)
    }

    /// Check the next listed claim against the model the application
    /// produced. Any failure invalidates the landing and leaves this prefix
    /// unchanged, so an identical retry repeats it.
    pub(crate) fn admit(
        &mut self,
        measured: Measured,
        price: EditPrice,
        claim: Claim,
        after: Hash,
    ) -> Result<u64, Stage> {
        if claim.after != after {
            return Err("prefix model");
        }
        self.bind(&price)?;
        let gain = decide(measured, price.into()).check(claim.quality, claim.credit, claim.gain)?;
        self.install(&price, gain);
        Ok(gain)
    }

    /// The checked u64 ΣG of the admitted edits.
    pub(crate) fn gain(&self) -> Result<u64, Stage> {
        u64::try_from(self.total).map_err(|_| "prefix gain width")
    }

    /// ΣG meets P's live, retry-adjusted demand.
    pub(crate) fn meets(&self, demand: u64) -> Result<bool, Stage> {
        Ok(demand > 0 && self.gain()? >= demand)
    }

    /// 06: some edit, `ΣG == header.gain` and `ΣG ≥ demand`. Returns the
    /// record to install with the block.
    pub(crate) fn finish(&self, demand: u64, header_gain: u64) -> Result<Record, Stage> {
        let gain = self.gain()?;
        if self.accepted == 0 || gain != header_gain {
            return Err("header gain");
        }
        if !self.meets(demand)? {
            return Err("demand");
        }
        Ok(self.record)
    }
}

/// A policy-1 landing's final acceptance, after the row scan: the
/// application's prices in listed order, the A/B/S statistics of each scanned
/// comparison (bound to its consecutive models and the draw) and the listed
/// claims, from P's model size and minimum. Each price must be the one on
/// the record the previous admitted edit left. Returns ΣG and the record to
/// install, or the first failing stage with nothing installed.
pub(crate) fn admit_landing(
    start: Record,
    prices: &[EditPrice],
    measured: &[crate::outcome_settlement::PairedStatistics],
    claims: &[Claim],
    rules: &OrderParameters,
    (demand, header_gain): (u64, u64),
) -> Result<(u64, Record), Stage> {
    if prices.is_empty() || prices.len() != measured.len() || prices.len() != claims.len() {
        return Err("regular prefix count");
    }
    if measured.windows(2).any(|pair| {
        pair[0].binding.after != pair[1].binding.before
            || pair[0].binding.draw != pair[1].binding.draw
    }) {
        return Err("prefix model");
    }
    let mut prefix = Credited::new(start.size, start.minimum, rules)?;
    for ((price, stats), claim) in prices.iter().zip(measured).zip(claims) {
        prefix.admit(
            Measured::policy1(stats),
            *price,
            *claim,
            stats.binding.after,
        )?;
    }
    let record = prefix.finish(demand, header_gain)?;
    Ok((prefix.gain()?, record))
}

/// [`admit_landing`] over a regular application's own prices.
pub(crate) fn admit_applied(
    applied: &crate::node::regular::Applied,
    measured: &[crate::outcome_settlement::PairedStatistics],
    claims: &[Claim],
    rules: &OrderParameters,
    targets: (u64, u64),
) -> Result<(u64, Record), Stage> {
    let start = applied.models.first().ok_or("regular prefix count")?;
    let size = start.stats().parameters;
    let minimum = applied
        .prices
        .first()
        .ok_or("regular prefix count")?
        .minimum;
    if measured.first().map(|stats| stats.binding.before) != Some(start.model_hash()) {
        return Err("prefix model");
    }
    admit_landing(
        Record { size, minimum },
        &applied.prices,
        measured,
        claims,
        rules,
        targets,
    )
}
