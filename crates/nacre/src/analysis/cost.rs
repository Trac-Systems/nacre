//! Attempted-cost accounting for independently reconciled operator meters.
#![allow(
    dead_code,
    reason = "Some items await the checked operator inputs and report owners"
)]

use std::{io, mem::size_of};

use nacre_codec::Hash;
use nacre_scorer::arithmetic::SignedMagnitude;

use super::effect::Ratio;
use super::retention::Components;
use super::{Budget, Endpoint, Error, Resource, Result, count};

const HOUR_NS: u128 = 3_600_000_000_000;
const MILLIJOULES_PER_KWH: u128 = 3_600_000_000;
const BASIS_POINTS: u128 = 10_000;
const MAX_GAP_BPS: u16 = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Currency {
    pub id: Hash,
    pub quanta_per_unit: u128,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Invoice {
    pub currency: Currency,
    pub quanta: u128,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum HostPrice {
    Bundled,
    Separate(Option<u128>),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DevicePrice {
    pub class: Hash,
    /// Currency quanta per device-hour.
    pub device_hour: Option<u128>,
    /// Bundled host cores are measured but already paid. A separate rate
    /// is in currency quanta per host core-hour.
    pub host: HostPrice,
}

#[derive(Clone, Copy)]
pub(crate) struct Prices<'a> {
    pub currency: Currency,
    pub reference_gpu_hour: Option<u128>,
    pub cpu_core_hour: Option<u128>,
    /// Strictly ordered by class. Replaying the same frozen receipts with
    /// another predeclared table yields a price sensitivity calculation.
    pub devices: &'a [DevicePrice],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    Contributor,
    Verification,
    Submission,
    Mining,
    Delay,
    Rebuild,
    Recovery,
    Preparation,
    Storage,
    Network,
    Audit,
}

impl Stage {
    fn is_compute(self) -> bool {
        (self as usize) < Self::Preparation as usize
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Completed,
    Idle,
    Failed,
    Rejected,
    Withheld,
    Orphan,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Meter {
    Device {
        class: Hash,
        assigned_device_ns: u128,
        host_core_ns: u128,
    },
    Cpu {
        core_ns: u128,
    },
    Provider {
        calls: u128,
        tokens: u128,
        device_ns: Option<u128>,
        charge: Option<Invoice>,
    },
    Expense {
        charge: Option<Invoice>,
    },
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Receipt {
    /// The reviewed identity of the charge group. A bundled GPU and its
    /// host use one group. Retransmissions use the original identity.
    pub id: Hash,
    pub stage: Stage,
    pub outcome: Outcome,
    pub meter: Meter,
    pub energy_millijoules: Option<u128>,
    pub chain_fees_base_units: u128,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Observed {
    pub known: u128,
    pub missing: usize,
}

impl Observed {
    fn add(&mut self, value: Self) -> Result<()> {
        self.known = add(self.known, value.known)?;
        self.missing = self
            .missing
            .checked_add(value.missing)
            .ok_or(Error::Overflow)?;
        Ok(())
    }

    pub(crate) fn complete(self) -> Option<u128> {
        (self.missing == 0).then_some(self.known)
    }
}

impl From<Option<u128>> for Observed {
    fn from(value: Option<u128>) -> Self {
        Self {
            known: value.unwrap_or_default(),
            missing: usize::from(value.is_none()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Quantity {
    pub numerator: u128,
    pub denominator: u128,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Totals {
    pub receipts: usize,
    /// Exact currency quanta multiplied by nanoseconds per hour.
    pub cost: Observed,
    pub cpu_core_ns: u128,
    pub provider_calls: u128,
    pub provider_tokens: u128,
    pub provider_quanta: Observed,
    pub provider_device_ns: Observed,
    pub energy_millijoules: Observed,
    pub chain_fees_base_units: u128,
}

impl Totals {
    fn add(&mut self, part: Self) -> Result<()> {
        self.receipts = self
            .receipts
            .checked_add(part.receipts)
            .ok_or(Error::Overflow)?;
        self.cost.add(part.cost)?;
        self.cpu_core_ns = add(self.cpu_core_ns, part.cpu_core_ns)?;
        self.provider_calls = add(self.provider_calls, part.provider_calls)?;
        self.provider_tokens = add(self.provider_tokens, part.provider_tokens)?;
        self.provider_quanta.add(part.provider_quanta)?;
        self.provider_device_ns.add(part.provider_device_ns)?;
        self.energy_millijoules.add(part.energy_millijoules)?;
        self.chain_fees_base_units = add(self.chain_fees_base_units, part.chain_fees_base_units)?;
        Ok(())
    }

    pub(crate) fn cpu_core_hours(self) -> Quantity {
        quantity(self.cpu_core_ns, HOUR_NS)
    }

    pub(crate) fn known_energy_kwh(self) -> Quantity {
        quantity(self.energy_millijoules.known, MILLIJOULES_PER_KWH)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct DeviceTotals {
    pub class: Hash,
    pub contributor_ns: u128,
    pub all_in_ns: u128,
    pub experiment_ns: u128,
    pub idle_ns: u128,
}

impl DeviceTotals {
    fn add(&mut self, receipt: Receipt, ns: u128) -> Result<()> {
        self.experiment_ns = add(self.experiment_ns, ns)?;
        if receipt.stage.is_compute() {
            self.all_in_ns = add(self.all_in_ns, ns)?;
        }
        if receipt.stage == Stage::Contributor {
            self.contributor_ns = add(self.contributor_ns, ns)?;
        }
        if receipt.outcome == Outcome::Idle {
            self.idle_ns = add(self.idle_ns, ns)?;
        }
        Ok(())
    }

    pub(crate) fn hours(ns: u128) -> Quantity {
        quantity(ns, HOUR_NS)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Spend {
    pub currency: Currency,
    exact: Option<u128>,
}

impl Spend {
    /// Import a checked cumulative amount already expressed in whole quanta.
    pub(crate) fn from_quanta(currency: Currency, quanta: Option<u128>) -> Result<Self> {
        check_currency(currency)?;
        Ok(Self {
            currency,
            exact: quanta.map(|quanta| multiply(quanta, HOUR_NS)).transpose()?,
        })
    }

    pub(crate) fn quanta(self) -> Option<Quantity> {
        self.exact.map(|cost| quantity(cost, HOUR_NS))
    }

    /// Presentation only. Round the sum once, to nearest with ties to even.
    pub(crate) fn rounded_quanta(self) -> Result<Option<u128>> {
        self.exact
            .map(|cost| {
                SignedMagnitude::new(false, cost)
                    .rn(HOUR_NS)
                    .map(|rounded| rounded.magnitude())
                    .map_err(|_| Error::Overflow)
            })
            .transpose()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ComputeRates {
    pub equivalents: Option<Quantity>,
    pub rates: Option<Components<Ratio>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Rates {
    pub contributor: ComputeRates,
    pub all_in: ComputeRates,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Report<'a> {
    pub currency: Currency,
    pub reference_gpu_hour: u128,
    pub all_in: Totals,
    pub experiment: Totals,
    pub devices: &'a [DeviceTotals],
    stages: [Totals; Stage::Audit as usize + 1],
    outcomes: [Totals; Outcome::Orphan as usize + 1],
}

impl Report<'_> {
    pub(crate) fn stage(&self, stage: Stage) -> Totals {
        self.stages[stage as usize]
    }

    pub(crate) fn outcome(&self, outcome: Outcome) -> Totals {
        self.outcomes[outcome as usize]
    }

    pub(crate) fn spend(&self, totals: Totals) -> Spend {
        Spend {
            currency: self.currency,
            exact: totals.cost.complete(),
        }
    }

    pub(crate) fn rates(&self, effects: Components<Ratio>) -> Result<Rates> {
        let per_scope = |totals| rate(self.spend(totals), self.reference_gpu_hour, effects);
        Ok(Rates {
            contributor: per_scope(self.stage(Stage::Contributor))?,
            all_in: per_scope(self.all_in)?,
        })
    }
}

pub(crate) fn layout(receipts: usize, classes: usize) -> Result<usize> {
    fn bytes<T>(len: usize) -> Result<usize> {
        len.checked_mul(size_of::<T>())
            .filter(|&bytes| bytes <= isize::MAX as usize)
            .ok_or(Error::Overflow)
    }

    bytes::<Receipt>(receipts)?
        .checked_add(bytes::<DeviceTotals>(classes)?)
        .ok_or(Error::Overflow)
}

/// The review supplies one arm's charge groups through the measured endpoint
/// and the independently established count. It resolves overlapping sources
/// and binds charge identities before analysis. Use the same stage definitions
/// on each arm, including its preparation, storage, network and audit meters.
/// Scratch stays reserved through the callback and is released on return.
pub(crate) fn with_report<O>(
    prices: Prices<'_>,
    expected_receipts: usize,
    budget: &mut Budget,
    read: impl FnMut() -> io::Result<Option<Receipt>>,
    evaluate: impl FnOnce(&Report<'_>, &mut Budget) -> Result<O>,
) -> Result<O> {
    check_currency(prices.currency)?;
    let reference = prices
        .reference_gpu_hour
        .filter(|&price| price != 0)
        .ok_or(Error::Invalid("reference GPU-hour price"))?;
    budget.charge(Resource::Work, prices.devices.len())?;
    let mut previous = [0; 32];
    for price in prices.devices {
        if price.class <= previous {
            return Err(Error::Invalid("cost price class order"));
        }
        if price.device_hour.is_none() || matches!(price.host, HostPrice::Separate(None)) {
            return Err(Error::Invalid("missing device or device host price"));
        }
        previous = price.class;
    }

    let memory = layout(expected_receipts, prices.devices.len())?;
    budget.charge(Resource::Memory, memory)?;
    let result = reconcile(prices, reference, expected_receipts, budget, read, evaluate);
    budget.remaining[Resource::Memory as usize] += memory;
    result
}

fn reconcile<O>(
    prices: Prices<'_>,
    reference: u128,
    expected: usize,
    budget: &mut Budget,
    mut read: impl FnMut() -> io::Result<Option<Receipt>>,
    evaluate: impl FnOnce(&Report<'_>, &mut Budget) -> Result<O>,
) -> Result<O> {
    let mut receipts = Vec::new();
    let mut devices = Vec::new();
    receipts
        .try_reserve_exact(expected)
        .map_err(|_| Error::Allocation)?;
    devices
        .try_reserve_exact(prices.devices.len())
        .map_err(|_| Error::Allocation)?;

    for actual in 0..expected {
        budget.charge(Resource::Reader, 1)?;
        receipts.push(read().map_err(Error::Reader)?.ok_or(Error::Count {
            field: "cost receipts",
            expected,
            actual,
        })?);
    }
    budget.charge(Resource::Reader, 1)?;
    if read().map_err(Error::Reader)?.is_some() {
        count("cost receipts", expected, expected + 1)?;
    }
    // Charge for the sort depth and the adjacent identity check.
    let sort_work = expected
        .checked_mul(lookup_work(expected))
        .ok_or(Error::Overflow)?;
    budget.charge(Resource::Work, sort_work)?;
    receipts.sort_unstable_by_key(|receipt| receipt.id);
    if receipts
        .first()
        .is_some_and(|receipt| receipt.id == [0; 32])
    {
        return Err(Error::Invalid("missing cost receipt identity"));
    }
    if receipts.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(Error::Invalid("duplicate cost receipt"));
    }

    devices.extend(prices.devices.iter().map(|price| DeviceTotals {
        class: price.class,
        ..DeviceTotals::default()
    }));
    let mut report = Report {
        currency: prices.currency,
        reference_gpu_hour: reference,
        all_in: Totals::default(),
        experiment: Totals::default(),
        devices: &[],
        stages: [Totals::default(); Stage::Audit as usize + 1],
        outcomes: [Totals::default(); Outcome::Orphan as usize + 1],
    };
    for receipt in receipts {
        budget.charge(Resource::Work, 1)?;
        let part = price_receipt(prices, receipt, &mut devices, budget)?;
        report.stages[receipt.stage as usize].add(part)?;
        report.outcomes[receipt.outcome as usize].add(part)?;
        if receipt.stage.is_compute() {
            report.all_in.add(part)?;
        }
        report.experiment.add(part)?;
    }
    report.devices = &devices;
    evaluate(&report, budget)
}

fn price_receipt(
    prices: Prices<'_>,
    receipt: Receipt,
    devices: &mut [DeviceTotals],
    budget: &mut Budget,
) -> Result<Totals> {
    let mut totals = Totals {
        receipts: 1,
        energy_millijoules: receipt.energy_millijoules.into(),
        chain_fees_base_units: receipt.chain_fees_base_units,
        ..Totals::default()
    };
    let cost = match receipt.meter {
        Meter::Cpu { core_ns } => {
            totals.cpu_core_ns = core_ns;
            let rate = prices
                .cpu_core_hour
                .ok_or(Error::Invalid("missing CPU price"))?;
            Some(multiply(core_ns, rate)?)
        }
        Meter::Device {
            class,
            assigned_device_ns,
            host_core_ns,
        } => {
            budget.charge(Resource::Work, lookup_work(prices.devices.len()))?;
            let index = prices
                .devices
                .binary_search_by_key(&class, |price| price.class)
                .map_err(|_| Error::Invalid("unpriced device class"))?;
            let price = prices.devices[index];
            let device = multiply(
                assigned_device_ns,
                price.device_hour.expect("checked price"),
            )?;
            let host = match price.host {
                HostPrice::Bundled => 0,
                HostPrice::Separate(rate) => multiply(host_core_ns, rate.expect("checked price"))?,
            };
            devices[index].add(receipt, assigned_device_ns)?;
            totals.cpu_core_ns = host_core_ns;
            Some(add(device, host)?)
        }
        Meter::Provider {
            calls,
            tokens,
            device_ns,
            charge,
        } => {
            totals.provider_calls = calls;
            totals.provider_tokens = tokens;
            totals.provider_device_ns = device_ns.into();
            let quanta = invoice_quanta(prices.currency, charge)?;
            totals.provider_quanta = quanta.into();
            quanta.map(|quanta| multiply(quanta, HOUR_NS)).transpose()?
        }
        Meter::Expense { charge } => {
            if receipt.stage.is_compute() {
                return Err(Error::Invalid("expense in compute stage"));
            }
            invoice_quanta(prices.currency, charge)?
                .map(|quanta| multiply(quanta, HOUR_NS))
                .transpose()?
        }
    };
    totals.cost = cost.into();
    Ok(totals)
}

fn lookup_work(len: usize) -> usize {
    (usize::BITS - len.leading_zeros()) as usize + 1
}

fn invoice_quanta(currency: Currency, invoice: Option<Invoice>) -> Result<Option<u128>> {
    invoice
        .map(|invoice| {
            if invoice.currency != currency {
                return Err(Error::Invalid("cost invoice currency or quantum"));
            }
            Ok(invoice.quanta)
        })
        .transpose()
}

fn check_currency(currency: Currency) -> Result<()> {
    if currency.id == [0; 32] || currency.quanta_per_unit == 0 {
        return Err(Error::Invalid("cost currency or quantum"));
    }
    Ok(())
}

pub(crate) fn rate(
    spend: Spend,
    reference: u128,
    effects: Components<Ratio>,
) -> Result<ComputeRates> {
    if reference == 0 {
        return Err(Error::Invalid("reference GPU-hour price"));
    }
    if [effects.loss, effects.grade, effects.combined]
        .iter()
        .any(|effect| effect.denominator == 0)
    {
        return Err(Error::Invalid("effect denominator"));
    }
    let equivalents = spend
        .exact
        .map(|cost| fraction([cost], [HOUR_NS, reference]))
        .transpose()?;
    let rates = spend
        .exact
        .filter(|&cost| cost != 0)
        .map(|cost| {
            let per_equivalent = |effect: Ratio| -> Result<Ratio> {
                let exact = fraction(
                    [effect.numerator.unsigned_abs(), HOUR_NS, reference],
                    [effect.denominator, cost],
                )?;
                let signed = SignedMagnitude::new(effect.numerator < 0, exact.numerator);
                Ok(Ratio {
                    numerator: signed.to_i128().map_err(|_| Error::Overflow)?,
                    denominator: exact.denominator,
                })
            };
            Ok(Components {
                loss: per_equivalent(effects.loss)?,
                grade: per_equivalent(effects.grade)?,
                combined: per_equivalent(effects.combined)?,
            })
        })
        .transpose()?;
    Ok(ComputeRates { equivalents, rates })
}

fn quantity(numerator: u128, denominator: u128) -> Quantity {
    let divisor = gcd(numerator, denominator);
    Quantity {
        numerator: numerator / divisor,
        denominator: denominator / divisor,
    }
}

fn fraction<const N: usize, const D: usize>(
    mut top: [u128; N],
    mut bottom: [u128; D],
) -> Result<Quantity> {
    for n in &mut top {
        for d in &mut bottom {
            let divisor = gcd(*n, *d);
            *n /= divisor;
            *d /= divisor;
        }
    }
    Ok(Quantity {
        numerator: top.into_iter().try_fold(1, multiply)?,
        denominator: bottom.into_iter().try_fold(1, multiply)?,
    })
}

fn gcd(mut left: u128, mut right: u128) -> u128 {
    while right != 0 {
        (left, right) = (right, left % right);
    }
    left
}

fn add(left: u128, right: u128) -> Result<u128> {
    left.checked_add(right).ok_or(Error::Overflow)
}

fn multiply(left: u128, right: u128) -> Result<u128> {
    left.checked_mul(right).ok_or(Error::Overflow)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Checkpoint {
    pub ordinal: usize,
    pub endpoint: Endpoint,
    pub elapsed_ns: u128,
    pub spend: Spend,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cut {
    Matched(Checkpoint),
    NoEligibleCheckpoint,
    MissingSpend,
    BelowSpendFloor { last: Checkpoint, floor: Spend },
}

/// Apply a priced cut to the independently checked capture history. The caller
/// supplies the history eligible for this comparison, including the separate
/// physical, access and wall-time constraints when applicable. Use cumulative
/// contributor spend for the contributor cut and cumulative compute spend for
/// the all-in cut. At tied capture times the later receipt ordinal wins.
pub(crate) fn match_cut(
    checkpoints: &[Checkpoint],
    allowance: Spend,
    gap_bps: u16,
    budget: &mut Budget,
) -> Result<Cut> {
    if gap_bps > MAX_GAP_BPS {
        return Err(Error::Invalid("cost cut tolerance"));
    }
    let Some(cap) = allowance.exact else {
        return Ok(Cut::MissingSpend);
    };
    let mut missing = false;
    let mut previous = None::<Checkpoint>;
    let mut spent = 0;
    let mut last = None;
    for &point in checkpoints {
        budget.charge(Resource::Reader, 1)?;
        budget.charge(Resource::Work, 1)?;
        if point.spend.currency != allowance.currency {
            return Err(Error::Invalid("cost cut currency or quantum"));
        }
        if let Some(prior) = previous
            && (point.ordinal <= prior.ordinal || point.elapsed_ns < prior.elapsed_ns)
        {
            return Err(Error::Invalid("cost checkpoint order"));
        }
        previous = Some(point);
        let Some(cost) = point.spend.exact else {
            missing = true;
            continue;
        };
        if cost < spent || missing {
            return Err(Error::Invalid("inconsistent cumulative cost"));
        }
        spent = cost;
        if cost <= cap {
            last = Some(point);
        }
    }
    if missing && spent <= cap {
        return Ok(Cut::MissingSpend);
    }
    let gap = u128::from(gap_bps);
    let floor = cap - (cap / BASIS_POINTS * gap + cap % BASIS_POINTS * gap / BASIS_POINTS);
    Ok(match last {
        None => Cut::NoEligibleCheckpoint,
        Some(last) if last.spend.exact < Some(floor) => Cut::BelowSpendFloor {
            last,
            floor: Spend {
                exact: Some(floor),
                ..allowance
            },
        },
        Some(last) => Cut::Matched(last),
    })
}
