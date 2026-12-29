//! Offline private-repeat decision at the frozen blind cut.

use std::num::NonZeroUsize;

use nacre_codec::Hash;
use nacre_host::Budget as HostBudget;
use nacre_rules::ParameterTable;

use crate::{
    analysis::{
        self, Endpoint, PairedRows,
        behavior::Behavior,
        cost::Quantity,
        effect::Ratio,
        retention::Components,
        uncertainty::{self, Arm, Comparison, Contrast, Effects, Findings, Interval, RateBasis},
    },
    decision, learning,
};

const DAY_NS: u128 = 86_400_000_000_000;
const COMBINED: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ControlKind {
    Matched,
    Reference,
}

impl ControlKind {
    const ALL: [Self; 2] = [Self::Matched, Self::Reference];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Measure {
    ElapsedTime,
    TotalCompute,
}

impl Measure {
    const ALL: [Self; 2] = [Self::ElapsedTime, Self::TotalCompute];

    fn basis(self, [network, control]: [Option<Quantity>; 2]) -> RateBasis {
        match self {
            Self::ElapsedTime => RateBasis::ElapsedNs(
                [network, control].map(|q| q.map_or(0, |q| q.numerator as u64)),
            ),
            Self::TotalCompute => RateBasis::AttemptedCompute([network, control]),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Competence {
    /// Independent assessment from the frozen review, checked by custody.
    pub review: Hash,
    pub competent: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Cut<'a, 'scores, Amount> {
    pub endpoint: Endpoint,
    pub pairs: Option<&'a PairedRows<Behavior<'scores>>>,
    pub amount: Amount,
}

#[derive(Clone, Copy)]
pub(crate) struct Control<'a, 'scores> {
    pub arm: Hash,
    pub origin: Endpoint,
    pub competence: Option<Competence>,
    /// Custody supplies the checked deadline-matched checkpoint and the
    /// actual elapsed interval, including downtime.
    pub elapsed: Option<Cut<'a, 'scores, u64>>,
    /// The separately matched all-in compute checkpoint and its actual
    /// attempted compute in reference GPU-hour equivalents.
    pub compute: Option<Cut<'a, 'scores, Option<Quantity>>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrainingRates {
    pub network: Option<Components<Ratio>>,
    pub matched: Option<Components<Ratio>>,
    pub reference: Option<Components<Ratio>>,
}

pub(crate) struct Evidence<'a, 'scores> {
    pub learning: learning::Evidence<'a, 'scores>,
    pub matched: Option<Control<'a, 'scores>>,
    pub reference: Option<Control<'a, 'scores>>,
    /// Release through the independent pin, within the frozen deadline.
    pub network_elapsed_ns: Option<u64>,
    pub network_compute: Option<Quantity>,
    /// Reconciliation covers the expected receipts for the frozen cuts.
    pub cost_records_complete: bool,
    pub training_only: TrainingRates,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Bound {
    Competitive,
    TooCostly,
    Inconclusive,
    Invalid,
}

pub(crate) fn classify(interval: Interval) -> Bound {
    let [lower, upper] = interval.bounds;
    if !lower.is_finite()
        || !upper.is_finite()
        || lower > upper
        || !interval.standard_deviation.is_finite()
        || interval.standard_deviation < 0.0
    {
        Bound::Invalid
    } else if upper < 0.0 {
        Bound::TooCostly
    } else if lower >= 0.0 {
        Bound::Competitive
    } else {
        Bound::Inconclusive
    }
}

pub(crate) fn positive_rate(rate: Effects) -> bool {
    rate[COMBINED].is_finite() && rate[COMBINED] > 0.0
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct ComparisonResult {
    pub endpoint: Option<Endpoint>,
    pub paired_rows: bool,
    pub denominator_available: bool,
    pub rate: Option<Effects>,
    pub stationary: bool,
    pub contrast: Option<Effects>,
    pub interval: Option<Interval>,
    pub bound: Option<Bound>,
}

impl ComparisonResult {
    fn qualifies(self, assessment: Option<Competence>) -> bool {
        assessment.is_some_and(|a| a.competent)
            && !self.stationary
            && self.rate.is_some_and(positive_rate)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct MeasureResult {
    pub network_denominator_available: bool,
    pub network_rate: Option<Effects>,
    /// Matched zero-start, then ordinary-start reference.
    pub controls: [ComparisonResult; 2],
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Sampling {
    pub findings: Findings,
    pub planned: usize,
    pub completed: usize,
}

impl Sampling {
    pub(crate) fn complete(self) -> bool {
        self.completed == self.planned && self.findings.unstable_replicates == 0
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct Decision {
    pub learning: learning::Decision,
    pub assessments: [Option<Competence>; 2],
    pub present: [bool; 2],
    pub cost_records_complete: bool,
    pub sampling: Option<Sampling>,
    pub elapsed: MeasureResult,
    pub compute: MeasureResult,
    pub training_only: TrainingRates,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reason {
    Validity(decision::Shortfall),
    Learning(learning::Shortfall),
    Retention(learning::Dimension),
    IncompleteCosts,
    MissingControl(ControlKind),
    UnresolvedCompetence(ControlKind),
    ReferenceNotCompetent,
    IncompleteRun,
    IncompleteReplicates,
    MissingNetworkDenominator(Measure),
    MissingNetworkRate(Measure),
    NonpositiveNetworkRate(Measure),
    MissingControlCut(Measure, ControlKind),
    MissingControlPair(Measure, ControlKind),
    MissingControlDenominator(Measure, ControlKind),
    MissingControlRate(Measure, ControlKind),
    NoCompetentPositiveControl(Measure),
    MissingInterval(Measure, ControlKind),
    InvalidInterval(Measure, ControlKind),
    TooCostly(Measure, ControlKind),
    InconclusiveInterval(Measure, ControlKind),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    PrivateRepeat,
    StopLearningClaim,
    TooCostly,
    Inconclusive,
}

impl Decision {
    pub(crate) fn reasons(&self) -> impl Iterator<Item = Reason> + '_ {
        let retention = [learning::Dimension::Loss, learning::Dimension::Grade]
            .into_iter()
            .enumerate()
            .filter_map(|(i, dimension)| {
                let established = self.learning.blind.is_some_and(|blind| {
                    let gain = blind.gains[i];
                    gain.midpoint_effect.is_some_and(|r| r.numerator > 0)
                        && gain.retention_contrast.is_some_and(|r| r.numerator >= 0)
                        && gain.retention_interval.is_some()
                });
                (!established).then_some(Reason::Retention(dimension))
            });

        self.learning
            .validity
            .shortfalls()
            .map(Reason::Validity)
            .chain(self.learning.shortfalls().map(Reason::Learning))
            .chain(retention)
            .chain((!self.cost_records_complete).then_some(Reason::IncompleteCosts))
            .chain(
                ControlKind::ALL
                    .into_iter()
                    .enumerate()
                    .flat_map(|(i, kind)| {
                        [
                            (!self.present[i]).then_some(Reason::MissingControl(kind)),
                            (self.present[i] && self.assessments[i].is_none())
                                .then_some(Reason::UnresolvedCompetence(kind)),
                            (kind == ControlKind::Reference
                                && self.assessments[i].is_some_and(|a| !a.competent))
                            .then_some(Reason::ReferenceNotCompetent),
                        ]
                        .into_iter()
                        .flatten()
                    }),
            )
            .chain(self.sampling.into_iter().flat_map(|sampling| {
                [
                    sampling
                        .findings
                        .incomplete_run
                        .then_some(Reason::IncompleteRun),
                    (!sampling.complete()).then_some(Reason::IncompleteReplicates),
                ]
                .into_iter()
                .flatten()
            }))
            .chain(
                Measure::ALL
                    .into_iter()
                    .zip([self.elapsed, self.compute])
                    .flat_map(|(measure, result)| self.measure_reasons(measure, result)),
            )
    }

    fn measure_reasons(
        &self,
        measure: Measure,
        result: MeasureResult,
    ) -> impl Iterator<Item = Reason> + '_ {
        use Reason::*;

        let eligible: [bool; 2] =
            std::array::from_fn(|i| result.controls[i].qualifies(self.assessments[i]));
        [
            (!result.network_denominator_available).then_some(MissingNetworkDenominator(measure)),
            (result.network_denominator_available && result.network_rate.is_none())
                .then_some(MissingNetworkRate(measure)),
            result
                .network_rate
                .is_some_and(|rate| !positive_rate(rate))
                .then_some(NonpositiveNetworkRate(measure)),
            (!eligible.into_iter().any(|positive| positive))
                .then_some(NoCompetentPositiveControl(measure)),
        ]
        .into_iter()
        .flatten()
        .chain(
            ControlKind::ALL
                .into_iter()
                .enumerate()
                .flat_map(move |(i, kind)| {
                    let cut = result.controls[i];
                    [
                        (self.present[i] && cut.endpoint.is_none())
                            .then_some(MissingControlCut(measure, kind)),
                        (cut.endpoint.is_some() && !cut.paired_rows)
                            .then_some(MissingControlPair(measure, kind)),
                        (cut.endpoint.is_some() && !cut.denominator_available)
                            .then_some(MissingControlDenominator(measure, kind)),
                        (cut.paired_rows && cut.denominator_available && cut.rate.is_none())
                            .then_some(MissingControlRate(measure, kind)),
                        eligible[i]
                            .then(|| match cut.bound {
                                Some(Bound::Competitive) => None,
                                Some(Bound::TooCostly) => Some(TooCostly(measure, kind)),
                                Some(Bound::Inconclusive) => {
                                    Some(InconclusiveInterval(measure, kind))
                                }
                                Some(Bound::Invalid) => Some(InvalidInterval(measure, kind)),
                                None if cut.interval.is_none() => {
                                    Some(MissingInterval(measure, kind))
                                }
                                None => None,
                            })
                            .flatten(),
                    ]
                    .into_iter()
                    .flatten()
                }),
        )
    }

    pub(crate) fn outcome(&self) -> Outcome {
        use learning::Shortfall::*;
        if self.learning.shortfalls().any(|reason| {
            matches!(
                reason,
                StationaryNetwork
                    | FinalGainAtOrBelowTwoSe(_)
                    | ToolDecline
                    | CriticalPermissionRegression
            )
        }) {
            return Outcome::StopLearningClaim;
        }

        let mut outcome = Outcome::PrivateRepeat;
        for reason in self.reasons() {
            if matches!(reason, Reason::TooCostly(_, _)) {
                outcome = Outcome::TooCostly;
            } else {
                return Outcome::Inconclusive;
            }
        }
        outcome
    }
}

#[derive(Debug)]
pub(crate) enum Error {
    Learning(learning::Error),
    Clusters(uncertainty::Error),
    RepeatedArm(Hash),
}

pub(crate) struct Work {
    pub learning: learning::Work,
    pub rates: uncertainty::Work,
}

pub(crate) fn decide(
    evidence: Evidence<'_, '_>,
    parameters: &ParameterTable,
    rows: &mut analysis::Budget,
    work: &mut Work,
    host: &HostBudget,
    workers: NonZeroUsize,
) -> Result<Decision, Error> {
    let controls = [evidence.matched, evidence.reference];
    let blind = evidence.learning.blind;
    if let [Some(a), Some(b)] = controls
        && a.arm == b.arm
    {
        return Err(Error::RepeatedArm(a.arm));
    }
    for arm in controls.into_iter().flatten().map(|control| control.arm) {
        if blind.is_some_and(|network| network.arm == arm) {
            return Err(Error::RepeatedArm(arm));
        }
    }

    let learning = learning::decide(
        evidence.learning,
        parameters,
        rows,
        &mut work.learning,
        host,
        workers,
    )
    .map_err(Error::Learning)?;
    let network = [
        evidence.network_elapsed_ns.map(elapsed),
        evidence.network_compute,
    ]
    .map(available);
    let elapsed_inputs = controls.map(|c| {
        c.and_then(|c| {
            c.elapsed
                .map(|cut| cut_input(c, cut, Some(elapsed(cut.amount))))
        })
    });
    let compute_inputs =
        controls.map(|c| c.and_then(|c| c.compute.map(|cut| cut_input(c, cut, cut.amount))));
    let inputs = [elapsed_inputs, compute_inputs];
    let mut measures = std::array::from_fn(|m| MeasureResult {
        network_denominator_available: network[m].is_some(),
        network_rate: None,
        controls: inputs[m].map(|input| {
            input.map_or_else(ComparisonResult::default, |cut| ComparisonResult {
                endpoint: Some(cut.comparison.endpoints[1]),
                paired_rows: cut.pair.is_some(),
                denominator_available: cut.amount.is_some(),
                stationary: cut.comparison.endpoints[0].model == cut.comparison.endpoints[1].model,
                ..ComparisonResult::default()
            })
        }),
    });

    let sampling = blind
        .map(|blind| {
            paired_rates(
                blind,
                network,
                inputs,
                &mut measures,
                &mut work.rates,
                host,
                workers,
            )
        })
        .transpose()
        .map_err(Error::Clusters)?;
    let assessments =
        controls.map(|control| control.and_then(|c| c.competence.filter(|a| a.review != [0; 32])));
    let full_plan = inputs.iter().flatten().all(Option::is_some);
    if full_plan && sampling.is_some_and(|s| s.complete() && !s.findings.incomplete_run) {
        for measure in &mut measures {
            for (cut, assessment) in measure.controls.iter_mut().zip(assessments) {
                if cut.qualifies(assessment) {
                    cut.bound = cut.interval.map(classify);
                }
            }
        }
    }
    let [elapsed, compute] = measures;
    Ok(Decision {
        learning,
        assessments,
        present: controls.map(|control| control.is_some()),
        cost_records_complete: evidence.cost_records_complete,
        sampling,
        elapsed,
        compute,
        training_only: evidence.training_only,
    })
}

#[derive(Clone, Copy)]
struct CutInput<'a, 'scores> {
    comparison: Comparison,
    pair: Option<&'a PairedRows<Behavior<'scores>>>,
    amount: Option<Quantity>,
}

fn cut_input<'a, 'scores, T>(
    control: Control<'a, 'scores>,
    cut: Cut<'a, 'scores, T>,
    amount: Option<Quantity>,
) -> CutInput<'a, 'scores> {
    CutInput {
        comparison: Comparison {
            arm: control.arm,
            endpoints: [control.origin, cut.endpoint],
            role: Arm::Control,
        },
        pair: cut.pairs,
        amount: available(amount),
    }
}

fn elapsed(ns: u64) -> Quantity {
    Quantity {
        numerator: u128::from(ns),
        denominator: DAY_NS,
    }
}

fn available(amount: Option<Quantity>) -> Option<Quantity> {
    amount.filter(|q| q.numerator != 0 && q.denominator != 0)
}

fn rate(effect: Option<Effects>, amount: Option<Quantity>) -> Option<Effects> {
    let amount = amount?;
    Some(effect?.map(|gain| gain * amount.denominator as f64 / amount.numerator as f64))
}

fn paired_rates(
    blind: learning::Blind<'_, '_>,
    network: [Option<Quantity>; 2],
    inputs: [[Option<CutInput<'_, '_>>; 2]; 2],
    measures: &mut [MeasureResult; 2],
    work: &mut uncertainty::Work,
    host: &HostBudget,
    workers: NonZeroUsize,
) -> Result<Sampling, uncertainty::Error> {
    let final_comparison = Comparison {
        arm: blind.arm,
        endpoints: [blind.pins[0].endpoint, blind.pins[2].endpoint],
        role: Arm::Network,
    };
    // Two protocol controls at two cuts, plus the shared network endpoint.
    // Keep every declared endpoint in the plan, even when its rows are
    // missing. A wholly missing cut leaves the comparison plan incomplete.
    let mut comparisons = [final_comparison; 5];
    let mut pairs = [blind.pairs[1]; 5];
    let mut contrasts = [Contrast::Rate {
        network: 0,
        control: 0,
        basis: RateBasis::ElapsedNs([0; 2]),
    }; 4];
    let mut columns = [[None; 2]; 2];
    let mut comparison_count = 1;
    let mut contrast_count = 0;
    for (m, measure) in Measure::ALL.into_iter().enumerate() {
        for (c, cut) in inputs[m].into_iter().enumerate() {
            let Some(cut) = cut else {
                continue;
            };
            let column = comparison_count;
            comparisons[column] = cut.comparison;
            pairs[column] = cut.pair;
            comparison_count += 1;
            let contrast = if network[m].is_some() && cut.amount.is_some() {
                let index = contrast_count;
                contrasts[index] = Contrast::Rate {
                    network: 0,
                    control: column,
                    basis: measure.basis([network[m], cut.amount]),
                };
                contrast_count += 1;
                Some(index)
            } else {
                None
            };
            columns[m][c] = Some((column, contrast));
        }
    }
    let plan = uncertainty::Plan {
        assignment: blind.assignment,
        packs: std::slice::from_ref(blind.unused_final_pack),
        comparisons: &comparisons[..comparison_count],
        contrasts: &contrasts[..contrast_count],
        primary: 0,
        bootstrap: blind.bootstrap,
    };
    let input = uncertainty::Input {
        pairs: &pairs[..comparison_count],
        run_complete: blind.run_complete,
    };
    uncertainty::with_report(&plan, &input, work, host, workers, |report| {
        let sampling = Sampling {
            findings: report.findings,
            planned: report.bootstrap.replicates,
            completed: report.completed_replicates,
        };
        for (m, result) in measures.iter_mut().enumerate() {
            result.network_rate = rate(report.estimates[0].effect, network[m]);
            for (c, result) in result.controls.iter_mut().enumerate() {
                let Some((column, contrast)) = columns[m][c] else {
                    continue;
                };
                result.rate = rate(
                    report.estimates[column].effect,
                    inputs[m][c].and_then(|cut| cut.amount),
                );
                if let Some(contrast) = contrast {
                    let estimate = report.estimates[comparison_count + contrast];
                    result.contrast = estimate.effect;
                    result.interval = estimate.intervals.map(|values| values[COMBINED]);
                }
            }
        }
        sampling
    })
}
