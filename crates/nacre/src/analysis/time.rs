//! Elapsed rates for frozen effects and independently timed checkpoints.
#![allow(
    dead_code,
    reason = "Some items await the checked audit input and report owners"
)]

use nacre_codec::Hash;

use super::effect::{CombinedEffect, Ratio};
use super::retention::Components;
use super::{Budget, Endpoint, Error, Resource, Result};

const DAY_NS: u64 = 86_400_000_000_000;
const MILLIS_NS: u64 = 1_000_000;

/// A point projected from the run's clock fields using the checked finish tick.
/// Wall timestamps share the run's reviewed Unix time basis across origins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Stamp {
    pub origin: Hash,
    pub tick_ns: u64,
    pub unix_ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TimedEndpoint {
    pub endpoint: Endpoint,
    pub at: Stamp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ActivityKind {
    Training,
    FailedTraining,
    AssignedIdle,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Activity {
    pub end: Stamp,
    pub elapsed_ns: u64,
    pub kind: ActivityKind,
}

/// A control's frozen time target and selected checkpoint. The two millisecond
/// offsets are measured from release. The target uses the last whole ms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ControlCut {
    pub target_ms: u64,
    pub capture_ms: u64,
    pub model: Hash,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Controls {
    pub zero_start: Option<ControlCut>,
    pub ordinary_start: Option<ControlCut>,
}

pub(crate) struct Timeline<'a> {
    pub release: Option<TimedEndpoint>,
    pub checkpoint: Option<TimedEndpoint>,
    /// Ordered, independently checked pins of this checkpoint. The first
    /// gives the usable cut. The archive reviewer checks finality before
    /// handing these observations to the elapsed analysis.
    pub pins: &'a [TimedEndpoint],
    pub deadline_unix_ns: u64,
    /// Reconciled, nonoverlapping wall intervals for this arm in time order.
    /// None means the activity ledger is unavailable. Gaps contribute to
    /// wall elapsed time. Concurrent device accounting belongs in cost.
    pub activity: Option<&'a [Activity]>,
    pub checkpoint_controls: Controls,
    pub usable_controls: Controls,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ActivityTotals {
    /// Elapsed training includes time spent in failed attempts.
    pub training_ns: u64,
    pub failed_training_ns: u64,
    pub assigned_idle_ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Cut {
    pub elapsed_ns: u64,
    pub met_deadline: bool,
    /// Absent for zero elapsed time. A late cut retains its observed rate
    /// for the timing record, with its deadline status carried separately.
    pub per_day: Option<Components<Ratio>>,
    pub activity: Option<ActivityTotals>,
    pub controls: Controls,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Rates {
    pub checkpoint: Cut,
    pub usable: Option<Cut>,
}

/// Evaluate both cuts against the same frozen effect. Work is charged before
/// each point, activity interval, control conversion and component calculation.
/// No allocation or history lookup is needed.
pub(crate) fn rates(
    timeline: &Timeline<'_>,
    effect: CombinedEffect<'_>,
    budget: &mut Budget,
) -> Result<Rates> {
    let release = timeline
        .release
        .ok_or(Error::Invalid("missing release time"))?;
    let release = check_point(release, effect.policy.endpoints[0], budget)?;
    let checkpoint = timeline
        .checkpoint
        .ok_or(Error::Invalid("missing checkpoint time"))?;
    let checkpoint = check_point(checkpoint, effect.policy.endpoints[1], budget)?;
    let checkpoint_elapsed = elapsed(release, checkpoint)?;
    let deadline = timeline
        .deadline_unix_ns
        .checked_sub(release.unix_ns)
        .ok_or(Error::Invalid("deadline before release"))?;

    let mut previous = checkpoint;
    for &pin in timeline.pins {
        let pin = check_point(pin, effect.policy.endpoints[1], budget)?;
        elapsed(previous, pin)?;
        previous = pin;
    }
    let usable_elapsed = timeline
        .pins
        .first()
        .map(|pin| elapsed(release, pin.at))
        .transpose()?;
    if usable_elapsed.is_none() && timeline.usable_controls != Controls::default() {
        return Err(Error::Invalid("time-matched controls without a pin"));
    }

    let [checkpoint_activity, usable_activity] = timeline
        .activity
        .map(|records| {
            summarize_activity(
                records,
                release.unix_ns,
                [
                    checkpoint_elapsed,
                    usable_elapsed.unwrap_or(checkpoint_elapsed),
                ],
                budget,
            )
        })
        .transpose()?
        .map_or([None; 2], |totals| totals.map(Some));

    let components = Components::from(effect);
    let checkpoint = cut(
        checkpoint_elapsed,
        deadline,
        components,
        checkpoint_activity,
        timeline.checkpoint_controls,
        budget,
    )?;
    let usable = usable_elapsed
        .map(|elapsed| {
            cut(
                elapsed,
                deadline,
                components,
                usable_activity,
                timeline.usable_controls,
                budget,
            )
        })
        .transpose()?;
    Ok(Rates { checkpoint, usable })
}

fn check_point(point: TimedEndpoint, endpoint: Endpoint, budget: &mut Budget) -> Result<Stamp> {
    budget.charge(Resource::Work, 1)?;
    if point.endpoint != endpoint {
        return Err(Error::Invalid("timed endpoint identity"));
    }
    Ok(point.at)
}

fn elapsed(start: Stamp, end: Stamp) -> Result<u64> {
    if start.origin == end.origin && end.tick_ns < start.tick_ns {
        return Err(Error::Invalid("inverted monotonic time"));
    }
    end.unix_ns
        .checked_sub(start.unix_ns)
        .ok_or(Error::Invalid("inverted wall time"))
}

fn summarize_activity(
    records: &[Activity],
    release: u64,
    cuts: [u64; 2],
    budget: &mut Budget,
) -> Result<[ActivityTotals; 2]> {
    let mut totals = [ActivityTotals::default(); 2];
    let mut previous = None;
    for record in records {
        budget.charge(Resource::Work, 1)?;
        let start = Stamp {
            origin: record.end.origin,
            tick_ns: record
                .end
                .tick_ns
                .checked_sub(record.elapsed_ns)
                .ok_or(Error::Invalid("activity monotonic start"))?,
            unix_ns: record
                .end
                .unix_ns
                .checked_sub(record.elapsed_ns)
                .ok_or(Error::Invalid("activity wall start"))?,
        };
        if let Some(previous) = previous {
            elapsed(previous, start)?;
        }
        previous = Some(record.end);

        let start = start.unix_ns.saturating_sub(release);
        let end = record.end.unix_ns.saturating_sub(release);
        for (total, cut) in totals.iter_mut().zip(cuts) {
            let duration = end.min(cut) - start.min(cut);
            match record.kind {
                ActivityKind::Training => total.training_ns += duration,
                ActivityKind::FailedTraining => {
                    total.training_ns += duration;
                    total.failed_training_ns += duration;
                }
                ActivityKind::AssignedIdle => total.assigned_idle_ns += duration,
            }
        }
    }
    // Disjoint clipped intervals sum to at most the elapsed cut.
    Ok(totals)
}

fn cut(
    elapsed_ns: u64,
    deadline: u64,
    effects: Components<Ratio>,
    activity: Option<ActivityTotals>,
    controls: Controls,
    budget: &mut Budget,
) -> Result<Cut> {
    let met_deadline = elapsed_ns <= deadline;
    for control in [controls.zero_start, controls.ordinary_start]
        .into_iter()
        .flatten()
    {
        let capture_ns = millis_to_nanos(control.capture_ms, budget)?;
        if control.target_ms != elapsed_ns / MILLIS_NS || capture_ns > elapsed_ns.min(deadline) {
            return Err(Error::Invalid("time-matched control cut"));
        }
    }

    let per_day = match (
        per_day(effects.loss, elapsed_ns, budget)?,
        per_day(effects.grade, elapsed_ns, budget)?,
        per_day(effects.combined, elapsed_ns, budget)?,
    ) {
        (Some(loss), Some(grade), Some(combined)) => Some(Components {
            loss,
            grade,
            combined,
        }),
        _ => None,
    };
    Ok(Cut {
        elapsed_ns,
        met_deadline,
        per_day,
        activity,
        controls,
    })
}

pub(crate) fn millis_to_nanos(ms: u64, budget: &mut Budget) -> Result<u64> {
    budget.charge(Resource::Work, 1)?;
    ms.checked_mul(MILLIS_NS).ok_or(Error::Overflow)
}

pub(crate) fn per_day(
    effect: Ratio,
    elapsed_ns: u64,
    budget: &mut Budget,
) -> Result<Option<Ratio>> {
    budget.charge(Resource::Work, 1)?;
    if effect.denominator == 0 {
        return Err(Error::Invalid("effect denominator"));
    }
    if elapsed_ns == 0 {
        return Ok(None);
    }
    let mut magnitude = effect.numerator.unsigned_abs();
    let mut day = u128::from(DAY_NS);
    let mut denominator = effect.denominator;
    let mut elapsed = u128::from(elapsed_ns);

    // Reduce both factors and cross-cancel before multiplying. The final
    // representability checks therefore apply to the exact reduced ratio.
    cancel(&mut magnitude, &mut denominator);
    cancel(&mut day, &mut elapsed);
    cancel(&mut day, &mut denominator);
    cancel(&mut magnitude, &mut elapsed);
    let magnitude = magnitude.checked_mul(day).ok_or(Error::Overflow)?;
    let numerator = if effect.numerator < 0 {
        -i128::try_from(magnitude - 1).map_err(|_| Error::Overflow)? - 1
    } else {
        i128::try_from(magnitude).map_err(|_| Error::Overflow)?
    };
    let denominator = denominator.checked_mul(elapsed).ok_or(Error::Overflow)?;
    Ok(Some(Ratio {
        numerator,
        denominator,
    }))
}

fn cancel(numerator: &mut u128, denominator: &mut u128) {
    let (mut common, mut remainder) = (*numerator, *denominator);
    while remainder != 0 {
        (common, remainder) = (remainder, common % remainder);
    }
    *numerator /= common;
    *denominator /= common;
}
