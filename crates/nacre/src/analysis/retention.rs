//! Fixed-panel retention for a single frozen run and its diagnostic panels.
#![allow(
    dead_code,
    reason = "Some items await the checked audit input and report owners"
)]

use nacre_codec::Hash;
use nacre_rules::ParameterTable;

use super::behavior::Behavior;
use super::effect::{CheckedPolicy, CombinedEffect, Ratio, analyze};
use super::{
    Budget, Endpoint, Error, FrozenComparison, FrozenPack, Observation, Resource, Result, count,
};

const HEIGHTS: [u64; 3] = [0, 1008, 2016];
const PIN_DEPTH: u64 = 24;

#[derive(Clone, Copy, Debug)]
pub(crate) struct PinnedEndpoint {
    pub endpoint: Endpoint,
    pub height: u64,
    /// Checked tip descending from this endpoint, supplied by the independent reviewer.
    pub checked_tip: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Comparisons<T> {
    pub final_genesis: T,
    pub midpoint_genesis: T,
    pub final_midpoint: T,
}

#[derive(Clone, Copy)]
pub(crate) struct PanelInput<'a, 'scores> {
    pub packs: &'a [FrozenPack<'a>],
    /// Immutable observations for genesis, midpoint and final. Each pair reads
    /// the same columns, including the original grade checks and guard histories.
    pub columns: &'a [&'a [Observation<Behavior<'scores>>]],
    pub policy: Comparisons<CheckedPolicy<'a>>,
}

pub(crate) struct RunInput<'a, 'scores, 'pins> {
    pub arm: Hash,
    pub endpoints: &'pins [PinnedEndpoint],
    /// The caller supplies the separately frozen, unused final pack.
    pub fresh_final: PanelInput<'a, 'scores>,
    pub repeated_midpoint: Option<PanelInput<'a, 'scores>>,
    pub preregistered_public: Option<PanelInput<'a, 'scores>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Components<T> {
    pub loss: T,
    pub grade: T,
    pub combined: T,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Retention {
    /// Final gain minus 4/5 of midpoint gain. A nonnegative contrast meets
    /// the point threshold. None means there was no positive midpoint gain.
    pub contrast: Option<Ratio>,
    /// Positive amount of the midpoint gain lost by final, capped at that gain.
    pub lost_gain: Option<Ratio>,
    pub late_gain: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PublicComparison {
    pub public_minus_blind: Ratio,
    pub public_win_without_blind_gain: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct PublicDiagnostic<'a> {
    pub effects: Comparisons<CombinedEffect<'a>>,
    pub gaps: Comparisons<Components<PublicComparison>>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Report<'a> {
    pub fresh_final: Comparisons<CombinedEffect<'a>>,
    pub retention: Components<Retention>,
    pub repeated_midpoint_diagnostic: Option<Comparisons<CombinedEffect<'a>>>,
    pub preregistered_public_diagnostic: Option<PublicDiagnostic<'a>>,
}

/// The row allowance applies to each frozen panel set. Reader and work charges
/// accumulate across the three comparisons and any diagnostics. Each comparison
/// releases its pairing workspace before the next begins.
pub(crate) fn report<'a>(
    run: &RunInput<'a, '_, '_>,
    budget: &mut Budget,
    row_allowance: usize,
    parameters: &ParameterTable,
) -> Result<Report<'a>> {
    let endpoints = check_endpoints(run.endpoints)?;
    check_packs(run, budget)?;
    let mut measure =
        |input| measure_panels(input, run.arm, endpoints, budget, row_allowance, parameters);

    let fresh_final = measure(run.fresh_final)?;
    let retention = summarize(fresh_final)?;
    let repeated_midpoint_diagnostic = run.repeated_midpoint.map(&mut measure).transpose()?;
    let preregistered_public_diagnostic = run
        .preregistered_public
        .map(|input| {
            let effects = measure(input)?;
            Ok(PublicDiagnostic {
                gaps: Comparisons {
                    final_genesis: public_gap(fresh_final.final_genesis, effects.final_genesis)?,
                    midpoint_genesis: public_gap(
                        fresh_final.midpoint_genesis,
                        effects.midpoint_genesis,
                    )?,
                    final_midpoint: public_gap(fresh_final.final_midpoint, effects.final_midpoint)?,
                },
                effects,
            })
        })
        .transpose()?;
    Ok(Report {
        fresh_final,
        retention,
        repeated_midpoint_diagnostic,
        preregistered_public_diagnostic,
    })
}

fn check_endpoints(pins: &[PinnedEndpoint]) -> Result<[Endpoint; 3]> {
    let &[genesis, midpoint, final_pin] = pins else {
        return Err(Error::Count {
            field: "retention endpoints",
            expected: HEIGHTS.len(),
            actual: pins.len(),
        });
    };
    for (pin, height) in pins.iter().zip(HEIGHTS) {
        if pin.height != height {
            return Err(Error::Invalid("retention endpoint height"));
        }
        let depth = pin.checked_tip.checked_sub(height);
        let pinned = if height == 0 {
            depth == Some(0)
        } else {
            depth.is_some_and(|depth| depth >= PIN_DEPTH)
        };
        if !pinned {
            return Err(Error::Invalid("retention pin depth"));
        }
    }
    let endpoints = [genesis.endpoint, midpoint.endpoint, final_pin.endpoint];
    let [g, m, f] = endpoints.map(|endpoint| endpoint.checkpoint);
    if g == m || m == f || g == f {
        return Err(Error::Invalid("repeated checkpoint"));
    }
    Ok(endpoints)
}

fn check_packs(run: &RunInput<'_, '_, '_>, budget: &mut Budget) -> Result<()> {
    count("fresh final packs", 1, run.fresh_final.packs.len())?;
    let final_pack = run.fresh_final.packs[0].id;
    let midpoint_pack = if let Some(repeated) = run.repeated_midpoint {
        count("repeated midpoint packs", 1, repeated.packs.len())?;
        let pack = repeated.packs[0].id;
        if pack == final_pack {
            return Err(Error::Invalid("retention panel sets share a pack"));
        }
        Some(pack)
    } else {
        None
    };
    if let Some(public) = run.preregistered_public {
        budget.charge(Resource::Work, public.packs.len())?;
        if public
            .packs
            .iter()
            .any(|pack| pack.id == final_pack || Some(pack.id) == midpoint_pack)
        {
            return Err(Error::Invalid("retention panel sets share a pack"));
        }
    }
    Ok(())
}

fn measure_panels<'a>(
    input: PanelInput<'a, '_>,
    arm: Hash,
    endpoints: [Endpoint; 3],
    budget: &mut Budget,
    row_allowance: usize,
    parameters: &ParameterTable,
) -> Result<Comparisons<CombinedEffect<'a>>> {
    let &[genesis, midpoint, final_column] = input.columns else {
        return Err(Error::Count {
            field: "retention score columns",
            expected: HEIGHTS.len(),
            actual: input.columns.len(),
        });
    };
    let mut pair = |endpoints, policy, old: &[_], new: &[_]| {
        let frozen = FrozenComparison {
            arm,
            endpoints,
            packs: input.packs,
        };
        let mut records = old.iter().chain(new).copied();
        analyze(
            &frozen,
            policy,
            budget,
            row_allowance,
            || Ok(records.next()),
            parameters,
        )
    };
    let [g, m, f] = endpoints;
    Ok(Comparisons {
        final_genesis: pair([g, f], input.policy.final_genesis, genesis, final_column)?,
        midpoint_genesis: pair([g, m], input.policy.midpoint_genesis, genesis, midpoint)?,
        final_midpoint: pair([m, f], input.policy.final_midpoint, midpoint, final_column)?,
    })
}

impl From<CombinedEffect<'_>> for Components<Ratio> {
    fn from(effect: CombinedEffect<'_>) -> Self {
        Self {
            loss: Ratio {
                numerator: effect.loss.reduction_ticks,
                denominator: effect.loss.denominator,
            },
            grade: Ratio {
                numerator: effect.grade.increase_ticks,
                denominator: effect.grade.denominator,
            },
            combined: effect.combined,
        }
    }
}

fn summarize(effects: Comparisons<CombinedEffect<'_>>) -> Result<Components<Retention>> {
    let final_gain = Components::from(effects.final_genesis);
    let midpoint = Components::from(effects.midpoint_genesis);
    let after_midpoint = Components::from(effects.final_midpoint);
    Ok(Components {
        loss: summarize_retention(final_gain.loss, midpoint.loss, after_midpoint.loss)?,
        grade: summarize_retention(final_gain.grade, midpoint.grade, after_midpoint.grade)?,
        combined: summarize_retention(
            final_gain.combined,
            midpoint.combined,
            after_midpoint.combined,
        )?,
    })
}

fn summarize_retention(
    final_gain: Ratio,
    midpoint: Ratio,
    after_midpoint: Ratio,
) -> Result<Retention> {
    let change = difference(final_gain, midpoint)?;
    if difference(change, after_midpoint)?.numerator != 0 {
        return Err(Error::Invalid("retention effects do not telescope"));
    }
    let lost_gain = if midpoint.numerator > 0 && after_midpoint.numerator < 0 {
        let remaining = Ratio {
            numerator: final_gain.numerator.max(0),
            denominator: final_gain.denominator,
        };
        Some(difference(midpoint, remaining)?)
    } else {
        None
    };
    Ok(Retention {
        contrast: retention_contrast(final_gain, midpoint)?,
        lost_gain,
        late_gain: midpoint.numerator <= 0 && final_gain.numerator > 0,
    })
}

pub(crate) fn retention_contrast(final_gain: Ratio, midpoint: Ratio) -> Result<Option<Ratio>> {
    if final_gain.denominator == 0 || midpoint.denominator == 0 {
        return Err(Error::Invalid("effect denominator"));
    }
    if midpoint.numerator <= 0 {
        return Ok(None);
    }
    let numerator = midpoint.numerator.checked_mul(4).ok_or(Error::Overflow)?;
    let denominator = midpoint.denominator.checked_mul(5).ok_or(Error::Overflow)?;
    difference(
        final_gain,
        Ratio {
            numerator,
            denominator,
        },
    )
    .map(Some)
}

fn public_gap(
    blind: CombinedEffect<'_>,
    public: CombinedEffect<'_>,
) -> Result<Components<PublicComparison>> {
    let blind = Components::from(blind);
    let public = Components::from(public);
    let compare = |blind: Ratio, public: Ratio| -> Result<_> {
        Ok(PublicComparison {
            public_minus_blind: difference(public, blind)?,
            public_win_without_blind_gain: public.numerator > 0 && blind.numerator <= 0,
        })
    };
    Ok(Components {
        loss: compare(blind.loss, public.loss)?,
        grade: compare(blind.grade, public.grade)?,
        combined: compare(blind.combined, public.combined)?,
    })
}

fn difference(left: Ratio, right: Ratio) -> Result<Ratio> {
    let (mut common, mut remainder) = (left.denominator, right.denominator);
    while remainder != 0 {
        (common, remainder) = (remainder, common % remainder);
    }
    let left_scale = right.denominator / common;
    let right_scale = left.denominator / common;
    let scale = |numerator: i128, by: u128| {
        let by = i128::try_from(by).map_err(|_| Error::Overflow)?;
        numerator.checked_mul(by).ok_or(Error::Overflow)
    };
    let numerator = scale(left.numerator, left_scale)?
        .checked_sub(scale(right.numerator, right_scale)?)
        .ok_or(Error::Overflow)?;
    let denominator = left
        .denominator
        .checked_mul(left_scale)
        .ok_or(Error::Overflow)?;
    Ok(Ratio {
        numerator,
        denominator,
    })
}
