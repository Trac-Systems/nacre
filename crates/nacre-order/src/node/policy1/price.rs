//! Deterministic policy-1 prices for one endpoint layout and one frozen
//! schedule (03:600–652,713–776, 06:1200–1258,1294–1320,1339–1374). The
//! arithmetic is `nacre_rules::outcome::LayoutPrice` over the 03 `WorkCost`.
//! This binds it to a checked manifest and to the parameter table that the
//! branch installed for the start, prepared or active.

use nacre_codec::Error;
use nacre_rules::{
    ParameterTable,
    capacity::{Exponents, ScoreEnvelope},
    outcome::{Band, FamilyClass, LayoutPrice, MAX_SCALE, SampleRate, Schedule},
};
use nacre_scorer::cost::{OUTCOME_BUILD, OUTCOME_CHECK, WorkItem};
use nacre_store::Manifest;

const NO_TERMS: Error = Error::InvalidValue("no policy-1 price terms");

/// Table inputs of the policy-1 price. Everything else is derived from the
/// endpoint layout and the frozen schedule, never from a signed hint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PriceTerms {
    pub(crate) score_unit: u128,
    pub(crate) reveal_bytes: u128,
    pub(crate) check_load: u128,
    pub(crate) sample: SampleRate,
}

impl PriceTerms {
    /// The prepared and active tables carry identical price rows. The
    /// original 160-row table has no outcome rows and no policy-1 price.
    /// The fixed rows must equal the compiled charges, so a changed
    /// definition has to reprice explicitly rather than silently.
    pub(crate) fn from_table(table: &ParameterTable) -> Result<Self, Error> {
        Self::from_values(|file, name| table.value(file, name))
    }

    fn from_values(lookup: impl Fn(u8, &str) -> Option<u128>) -> Result<Self, Error> {
        let value = |file, name| lookup(file, name).ok_or(NO_TERMS);
        for (name, fixed) in [
            ("OutcomeBuild", OUTCOME_BUILD),
            ("OutcomeCheck", OUTCOME_CHECK),
            ("OutcomeJobs", FamilyClass::Short.jobs().into()),
            ("OutcomeLongJobs", FamilyClass::Retrieval.jobs().into()),
            ("OutcomeMaxScale", MAX_SCALE.into()),
        ] {
            if value(5, name)? != fixed {
                return Err(Error::InvalidValue("outcome price definition"));
            }
        }
        let narrow = |name| {
            u64::try_from(value(6, name)?).map_err(|_| Error::InvalidValue("sample rate width"))
        };
        Ok(Self {
            score_unit: value(6, "ScoreUnit")?,
            reveal_bytes: value(6, "RevealBytes")?,
            check_load: value(6, "CheckLoad")?,
            sample: SampleRate {
                numerator: narrow("SampleNumerator")?,
                denominator: narrow("SampleDenominator")?,
                minimum: narrow("SampleMin")?,
            },
        })
    }
}

/// One endpoint layout priced on one frozen schedule.
#[derive(Clone, Debug)]
pub(crate) struct ScheduledPrice {
    terms: PriceTerms,
    layout: LayoutPrice,
}

impl ScheduledPrice {
    /// `effective` is k(A) for a registration preflight on P = A and
    /// min(k(A), k(P)) per resource at landing.
    pub(crate) fn new(
        terms: PriceTerms,
        endpoint: &Manifest,
        schedule: &Schedule,
        effective: Exponents,
    ) -> Result<Self, Error> {
        let layout = LayoutPrice::new(
            endpoint.config(),
            schedule,
            terms.reveal_bytes,
            terms.score_unit,
            effective,
        )?;
        Ok(Self { terms, layout })
    }

    /// P₀, the old worst panel with one load. Every protected floor uses it.
    pub(crate) fn small(&self) -> u128 {
        self.layout.small()
    }

    /// Pᵣ = P₀ + Σ quota A(n,h), the worst production charge per endpoint.
    pub(crate) fn worst(&self) -> u128 {
        self.layout.worst().work
    }

    /// Eᵣ = rows_bytes + RevealBytes + 56, the slot's comparison bytes.
    pub(crate) fn comparison_bytes(&self) -> u128 {
        self.layout.worst().comparison_bytes
    }

    /// Actual endpoint charge: the small draw's stored jobs priced as the
    /// policy-0 node prices them (one load, actual graded prefixes, loss
    /// windows and guard maxima) plus the full outcome increment. No
    /// discount for reuse, early stops, rejection or late failure.
    pub(crate) fn actual(&self, stored: impl IntoIterator<Item = WorkItem>) -> Result<u128, Error> {
        self.layout.actual_items(stored)
    }

    /// Local check units of one sampled endpoint, one packed load included.
    pub(crate) fn sample(&self) -> Result<u128, Error> {
        self.layout.sample(self.terms.sample, self.terms.check_load)
    }

    pub(crate) fn sample_positions(&self) -> Result<u64, Error> {
        self.layout.sample_positions(self.terms.sample)
    }

    /// One generated job, as for a dispute: production with the full load
    /// and manifest, and the local causal check with one packed load.
    pub(crate) fn single_job(&self, band: Band) -> Result<(u128, u128), Error> {
        self.layout.single_job(band, self.terms.check_load)
    }

    /// Ceilings at `live` with every floor at P₀ and slots on this schedule.
    pub(crate) fn limits(
        &self,
        live: Exponents,
        service: u128,
        promised: u128,
    ) -> Result<ScoreEnvelope, Error> {
        self.layout.limits(live, service, promised)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct SafetyPrice(nacre_scorer::cost::SafetyPrice);

impl SafetyPrice {
    pub(crate) fn new(endpoint: &Manifest, check_load: u128) -> super::super::Result<Self> {
        Ok(Self(nacre_scorer::cost::safety_price(
            endpoint.config(),
            endpoint.stats().encoded_bytes,
            check_load,
        )?))
    }

    /// The price of a founding comparison under Pool `policy`, its sampled
    /// side at that policy's selected stratum counts.
    pub(crate) fn sampled(
        endpoint: &Manifest,
        check_load: u128,
        policy: u16,
    ) -> super::super::Result<Self> {
        Ok(Self(nacre_scorer::cost::safety_price_sampled(
            endpoint.config(),
            endpoint.stats().encoded_bytes,
            check_load,
            super::sample::safety_sample_takes(policy)?,
        )?))
    }

    pub(crate) fn sample_side(self) -> u128 {
        self.0.sample_side
    }

    pub(crate) fn mandatory_side(self) -> u128 {
        self.0.mandatory_side
    }

    pub(crate) fn single_job(self) -> Result<u128, Error> {
        self.0
            .load
            .checked_add(self.0.job)
            .ok_or(Error::LengthOverflow)
    }

    pub(crate) fn panel(self) -> u128 {
        self.0.max_panel
    }

    pub(crate) fn limits(
        self,
        terms: PriceTerms,
        live: Exponents,
        effective: Exponents,
        service: u128,
        promised: u128,
    ) -> Result<ScoreEnvelope, Error> {
        // The endpoint price of every founding path, with B at least this
        // installed layout's own standalone job.
        let price = nacre_rules::capacity::PanelPrice {
            panel: self.panel(),
            test: self.0.job,
            single: self.single_job()?,
        };
        let mut envelope = nacre_rules::capacity::priced_envelope(
            terms.score_unit,
            live,
            effective,
            price,
            nacre_rules::capacity::Maxima {
                service,
                job: price.single,
            },
            promised,
        )?;
        let bytes = (nacre_codec::exam::SAFETY_PAIR_BYTES as u128)
            .checked_add(terms.reveal_bytes)
            .and_then(|bytes| bytes.checked_add(56))
            .ok_or(Error::LengthOverflow)?;
        envelope.slots = nacre_rules::capacity::slot_limit(
            terms.score_unit,
            effective.score,
            price.reserve()?,
            Some(bytes),
        )?;
        Ok(envelope)
    }
}

#[cfg(test)]
#[path = "../tests/suite/deterministic_price.rs"]
mod tests;
