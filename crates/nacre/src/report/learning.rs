//! Offline learning decision at the frozen network cut.

use std::{io, num::NonZeroUsize};

use nacre_codec::Hash;
use nacre_host::{Budget as HostBudget, Request, Reservation};
use nacre_rules::ParameterTable;

use crate::{
    analysis::{
        self, Endpoint, FrozenPack, PairedRows,
        behavior::{Behavior, BehaviorSummary, SuccessCounts},
        effect::Ratio,
        retention::{PinnedEndpoint, retention_contrast},
        uncertainty::{self, Arm, Bootstrap, Comparison, Contrast, Findings, Interval},
    },
    decision as report,
};

const MIDPOINT: u64 = 1008;
const FINAL: u64 = 2016;
const PIN_DEPTH: u64 = 24;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Quality {
    /// Checked raw policy-0 quality delta D, before size credit.
    pub delta: i64,
    pub quality_pass: bool,
    pub guards_pass: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Landing {
    pub block: Hash,
    pub height: u64,
    /// Checked descendants on the frozen selected history. None means the
    /// landing has no checked confirmation on that history.
    pub checked_descendants: Option<u64>,
    pub quality: Option<Quality>,
}

#[derive(Clone, Copy)]
pub(crate) struct Blind<'a, 'scores> {
    pub arm: Hash,
    pub pins: [PinnedEndpoint; 3],
    /// Custody has verified this was the precommitted, unused final pack.
    pub unused_final_pack: &'a FrozenPack<'a>,
    pub assignment: Hash,
    pub bootstrap: Bootstrap,
    /// Genesis to midpoint, then genesis to final, over the same frozen rows.
    pub pairs: [Option<&'a PairedRows<Behavior<'scores>>>; 2],
    pub run_complete: bool,
}

pub(crate) struct Evidence<'a, 'scores> {
    pub validity: report::Decision,
    /// Reconciled landing summaries for the network arm on the same frozen run.
    pub landings: Option<&'a [Landing]>,
    pub blind: Option<Blind<'a, 'scores>>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Landings {
    pub positive_pinned: usize,
    pub after_midpoint: usize,
    pub outside_cut: usize,
    pub without_pin: usize,
    pub without_quality: usize,
    pub failed_quality: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Dimension {
    Loss,
    Grade,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Gain {
    pub final_effect: Option<Ratio>,
    pub midpoint_effect: Option<Ratio>,
    pub final_interval: Option<Interval>,
    pub retention_contrast: Option<Ratio>,
    pub retention_interval: Option<Interval>,
    pub late_transfer: bool,
}

impl Gain {
    pub(crate) fn clears_two_se(self) -> Option<bool> {
        let effect = self.final_effect?;
        let se = self.final_interval?.standard_deviation;
        // Exact row totals yield the point estimate. The uncertainty report supplies the SE in
        // matching units. A measured SE of zero still requires positive gain.
        let point = effect.numerator as f64 / effect.denominator as f64;
        Some(point > 2.0 * se)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Guards {
    pub tools: SuccessCounts,
    pub permission_complete: bool,
    pub newly_critical: usize,
}

impl From<BehaviorSummary> for Guards {
    fn from(summary: BehaviorSummary) -> Self {
        Self {
            tools: summary.tool_guards(),
            // The checked behavior summary returns an error for incomplete
            // permission coverage and a boolean for the two behavioral vetoes.
            permission_complete: summary.decision_guards_pass().is_ok(),
            // These are paired transitions. A repaired case cannot cancel a
            // different case's new confirmed critical regression.
            newly_critical: summary.permission.iter().map(|p| p.newly_critical).sum(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct BlindDecision {
    pub gains: [Gain; 2],
    pub guards: Option<Guards>,
    pub findings: Findings,
    pub completed_replicates: usize,
    pub stationary: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Decision {
    pub validity: report::Decision,
    pub landings: Option<Landings>,
    pub blind: Option<BlindDecision>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Shortfall {
    MissingLandings,
    TooFewPinnedPositiveLandings,
    NoPostMidpointLanding,
    MissingFinalBlindPack,
    MissingFinalPair,
    MissingMidpointPair,
    InconclusiveClusters,
    StationaryNetwork,
    MissingFinalSe(Dimension),
    FinalGainAtOrBelowTwoSe(Dimension),
    RetentionBelowThreshold(Dimension),
    RetentionUnestablished(Dimension),
    MissingToolGuards,
    ToolDecline,
    MissingPermissionClassifications,
    CriticalPermissionRegression,
}

impl Decision {
    pub(crate) fn shortfalls(&self) -> impl Iterator<Item = Shortfall> {
        use Shortfall::*;

        let landing_shortfalls = [
            (self.landings.is_none(), MissingLandings),
            (
                self.landings.is_some_and(|l| l.positive_pinned < 2),
                TooFewPinnedPositiveLandings,
            ),
            (
                self.landings.is_some_and(|l| l.after_midpoint == 0),
                NoPostMidpointLanding,
            ),
            (self.blind.is_none(), MissingFinalBlindPack),
        ];

        let blind_shortfalls = self.blind.into_iter().flat_map(|blind| {
            let [loss, grade] = blind.gains;
            let [old, new] = blind.guards.map_or([0, 0], |guards| guards.tools.successes);
            [
                (loss.final_effect.is_none(), MissingFinalPair),
                (loss.midpoint_effect.is_none(), MissingMidpointPair),
                (blind.findings.inconclusive(), InconclusiveClusters),
                (blind.stationary, StationaryNetwork),
                (
                    loss.final_effect.is_some() && blind.guards.is_none_or(|g| g.tools.cases == 0),
                    MissingToolGuards,
                ),
                (new < old, ToolDecline),
                (
                    blind.guards.is_some_and(|g| !g.permission_complete),
                    MissingPermissionClassifications,
                ),
                (
                    blind.guards.is_some_and(|g| g.newly_critical != 0),
                    CriticalPermissionRegression,
                ),
            ]
            .into_iter()
            .chain(
                [Dimension::Loss, Dimension::Grade]
                    .into_iter()
                    .zip([loss, grade])
                    .flat_map(|(dimension, gain)| {
                        let clears = gain.clears_two_se();
                        [
                            (
                                gain.final_effect.is_some() && clears.is_none(),
                                MissingFinalSe(dimension),
                            ),
                            (clears == Some(false), FinalGainAtOrBelowTwoSe(dimension)),
                            (
                                gain.retention_contrast.is_some_and(|r| r.numerator < 0),
                                RetentionBelowThreshold(dimension),
                            ),
                            (
                                gain.midpoint_effect.is_some_and(|r| r.numerator <= 0),
                                RetentionUnestablished(dimension),
                            ),
                        ]
                    }),
            )
        });

        landing_shortfalls
            .into_iter()
            .chain(blind_shortfalls)
            .filter_map(|(failed, reason)| failed.then_some(reason))
    }

    /// The table tests retention against each positive midpoint dimension.
    /// A private-repeat decision also requires established retention on both.
    pub(crate) fn meets_learning_criteria(&self) -> bool {
        self.shortfalls()
            .all(|reason| matches!(reason, Shortfall::RetentionUnestablished(_)))
    }

    pub(crate) fn retains_both_dimensions(&self) -> bool {
        self.blind.is_some_and(|blind| {
            blind.gains.iter().all(|gain| {
                gain.retention_contrast.is_some_and(|r| r.numerator >= 0)
                    && gain.retention_interval.is_some()
            })
        })
    }
}

#[derive(Debug)]
pub(crate) enum Error {
    LandingWorkspace(report::Error),
    ConflictingLanding(Hash),
    Pin {
        expected_height: u64,
        supplied: PinnedEndpoint,
    },
    RepeatedCheckpoint(Hash),
    Rows(analysis::Error),
    Clusters(uncertainty::Error),
}

pub(crate) struct Work {
    pub landing_steps: usize,
    pub clusters: uncertainty::Work,
}

/// Read-only evaluation of checked network landings and blind rows. Public
/// panels, conventional baselines, issuance and size credits are outside its inputs.
pub(crate) fn decide(
    evidence: Evidence<'_, '_>,
    parameters: &ParameterTable,
    rows: &mut analysis::Budget,
    work: &mut Work,
    host: &HostBudget,
    workers: NonZeroUsize,
) -> Result<Decision, Error> {
    let landings = evidence
        .landings
        .map(|landings| count_landings(landings, &mut work.landing_steps, host))
        .transpose()?;
    let blind = evidence
        .blind
        .map(|blind| decide_blind(blind, parameters, rows, &mut work.clusters, host, workers))
        .transpose()?;
    Ok(Decision {
        validity: evidence.validity,
        landings,
        blind,
    })
}

pub(crate) fn landing_steps(len: usize) -> Result<usize, report::Error> {
    let depth = usize::BITS - len.saturating_sub(1).leading_zeros();
    len.checked_mul(2 + depth as usize)
        .ok_or(report::Error::Overflow)
}

fn reserve_landing_indices(host: &HostBudget, bytes: u64) -> Result<Reservation, report::Error> {
    host.try_reserve_with_status(&Request {
        fixed_bytes: bytes,
        setup_bytes: 0,
        workers: NonZeroUsize::MIN,
        max_buffers: 0,
        bytes_per_buffer: 0,
    })
    .map_err(report::Error::Host)?
    .map_err(|kind| match kind {
        io::ErrorKind::OutOfMemory => report::Error::Scratch,
        io::ErrorKind::ResourceBusy => report::Error::Workers,
        _ => report::Error::Host(kind.into()),
    })
}

fn count_landings(
    records: &[Landing],
    remaining: &mut usize,
    host: &HostBudget,
) -> Result<Landings, Error> {
    let mut counts = Landings::default();
    if records.is_empty() {
        return Ok(counts);
    }
    let workspace = Error::LandingWorkspace;
    let units = landing_steps(records.len()).map_err(workspace)?;
    let bytes = report::scratch_bytes(records.len()).map_err(workspace)?;
    let left = remaining
        .checked_sub(units)
        .ok_or(workspace(report::Error::Work))?;
    let _reservation = reserve_landing_indices(host, bytes).map_err(workspace)?;
    let mut order = Vec::new();
    order
        .try_reserve_exact(records.len())
        .map_err(|_| workspace(report::Error::Allocation))?;
    if order.capacity() != records.len() {
        return Err(workspace(report::Error::Allocation));
    }
    *remaining = left;
    order.extend(0..records.len());
    order.sort_unstable_by_key(|&i| records[i].block);

    let mut previous: Option<Landing> = None;
    for index in order {
        let landing = records[index];
        if let Some(prior) = previous.filter(|prior| prior.block == landing.block) {
            if prior != landing {
                return Err(Error::ConflictingLanding(landing.block));
            }
            continue;
        }
        previous = Some(landing);

        if !(1..=FINAL).contains(&landing.height) {
            counts.outside_cut += 1;
        } else if landing
            .checked_descendants
            .is_none_or(|depth| depth < PIN_DEPTH)
        {
            counts.without_pin += 1;
        } else {
            match landing.quality {
                None => counts.without_quality += 1,
                Some(q) if q.delta > 0 && q.quality_pass && q.guards_pass => {
                    counts.positive_pinned += 1;
                    counts.after_midpoint += usize::from(landing.height > MIDPOINT);
                }
                Some(_) => counts.failed_quality += 1,
            }
        }
    }
    Ok(counts)
}

fn check_pins(pins: [PinnedEndpoint; 3]) -> Result<[Endpoint; 3], Error> {
    for (pin, expected_height) in pins.into_iter().zip([0, MIDPOINT, FINAL]) {
        let checked = if expected_height == 0 {
            pin.checked_tip == 0
        } else {
            pin.checked_tip
                .checked_sub(expected_height)
                .is_some_and(|d| d >= PIN_DEPTH)
        };
        if pin.height != expected_height || !checked {
            return Err(Error::Pin {
                expected_height,
                supplied: pin,
            });
        }
    }
    let endpoints = pins.map(|pin| pin.endpoint);
    let [g, m, f] = endpoints.map(|endpoint| endpoint.checkpoint);
    for (a, b) in [(g, m), (g, f), (m, f)] {
        if a == b {
            return Err(Error::RepeatedCheckpoint(a));
        }
    }
    Ok(endpoints)
}

fn decide_blind(
    blind: Blind<'_, '_>,
    parameters: &ParameterTable,
    rows: &mut analysis::Budget,
    work: &mut uncertainty::Work,
    host: &HostBudget,
    workers: NonZeroUsize,
) -> Result<BlindDecision, Error> {
    let [genesis, mid, end] = check_pins(blind.pins)?;
    let comparisons = [mid, end].map(|endpoint| Comparison {
        arm: blind.arm,
        endpoints: [genesis, endpoint],
        role: Arm::Network,
    });
    let plan = uncertainty::Plan {
        assignment: blind.assignment,
        packs: std::slice::from_ref(blind.unused_final_pack),
        comparisons: &comparisons,
        contrasts: &[Contrast::Retention {
            midpoint: 0,
            final_gain: 1,
        }],
        primary: 1,
        bootstrap: blind.bootstrap,
    };
    let input = uncertainty::Input {
        pairs: &blind.pairs,
        run_complete: blind.run_complete,
    };

    let summarize = |pair: Option<&PairedRows<Behavior<'_>>>, rows: &mut analysis::Budget| {
        pair.map(|pair| {
            let loss = pair.loss_summary(rows)?;
            let behavior = pair.behavior_summary(rows, parameters)?;
            let grade = behavior.grade_effect();
            Ok((
                [
                    Ratio {
                        numerator: loss.reduction_ticks,
                        denominator: loss.denominator,
                    },
                    Ratio {
                        numerator: grade.increase_ticks,
                        denominator: grade.denominator,
                    },
                ],
                Guards::from(behavior),
            ))
        })
        .transpose()
    };

    // The row and behavior checks precede bootstrap work. The uncertainty report verifies both
    // pair identities and the shared genesis observations before sampling.
    let midpoint = summarize(blind.pairs[0], rows).map_err(Error::Rows)?;
    let final_gain = summarize(blind.pairs[1], rows).map_err(Error::Rows)?;
    uncertainty::with_report(&plan, &input, work, host, workers, |clustered| {
        let gain = |i| -> Result<Gain, analysis::Error> {
            let final_effect = final_gain.map(|(effect, _)| effect[i]);
            let midpoint_effect = midpoint.map(|(effect, _)| effect[i]);
            let retention_contrast = final_effect
                .zip(midpoint_effect)
                .map(|(final_gain, midpoint_gain)| retention_contrast(final_gain, midpoint_gain))
                .transpose()?
                .flatten();
            Ok(Gain {
                final_effect,
                midpoint_effect,
                final_interval: clustered.estimates[1].intervals.map(|i_values| i_values[i]),
                retention_contrast,
                retention_interval: retention_contrast
                    .and(clustered.estimates[2].intervals.map(|i_values| i_values[i])),
                late_transfer: midpoint_effect.is_some_and(|r| r.numerator <= 0)
                    && final_effect.is_some_and(|r| r.numerator > 0),
            })
        };
        Ok(BlindDecision {
            gains: [gain(0)?, gain(1)?],
            guards: final_gain.map(|(_, guards)| guards),
            findings: clustered.findings,
            completed_replicates: clustered.completed_replicates,
            stationary: genesis.model == end.model,
        })
    })
    .map_err(Error::Clusters)?
    .map_err(Error::Rows)
}
