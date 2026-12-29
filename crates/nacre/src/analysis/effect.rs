//! Combine the exact audit means and carry the checked policy results by draw.
#![allow(
    dead_code,
    reason = "Some items await the checked audit input and report owners"
)]

use std::io;

use nacre_codec::Hash;
use nacre_rules::ParameterTable;

use super::behavior::{Behavior, GradeEffect};
use super::{
    Budget, DRAW_ROWS, Endpoint, Error, FrozenComparison, LossSummary, Observation, Resource,
    Result, count, with_pairs,
};

/// Policy 0 results supplied by the independent checker for a complete draw.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PolicyPanel {
    pub pack: Hash,
    pub panel: Hash,
    pub draw: Hash,
    pub delta: i64,
    pub se: u64,
    pub guards_pass: bool,
    pub quality_pass: bool,
}

/// The checker binds the statistics to the frozen draws and both ordered
/// endpoints. Include failed decisions and supply one entry per panel in
/// committed pack and panel order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CheckedPolicy<'a> {
    pub arm: Hash,
    pub endpoints: [Endpoint; 2],
    pub panels: &'a [PolicyPanel],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Ratio {
    pub numerator: i128,
    pub denominator: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CombinedEffect<'a> {
    pub loss: LossSummary,
    pub grade: GradeEffect,
    pub combined: Ratio,
    pub policy: CheckedPolicy<'a>,
}

/// The allowance counts families once each across all panels. Pair joining
/// reserves temporary bytes and meters endpoint reads and work in `budget`.
pub(crate) fn analyze<'policy, 'scores>(
    frozen: &FrozenComparison<'_>,
    policy: CheckedPolicy<'policy>,
    budget: &mut Budget,
    row_allowance: usize,
    read: impl FnMut() -> io::Result<Option<Observation<Behavior<'scores>>>>,
    parameters: &ParameterTable,
) -> Result<CombinedEffect<'policy>> {
    check_coverage(frozen, policy, budget, row_allowance)?;
    with_pairs(frozen, budget, read, |pairs, budget| {
        let loss = pairs.loss_summary(budget)?;
        let grade = pairs.behavior_summary(budget, parameters)?.grade_effect();
        let combined = combine(
            loss.reduction_ticks,
            loss.denominator,
            grade.increase_ticks,
            grade.denominator,
        )?;
        Ok(CombinedEffect {
            loss,
            grade,
            combined,
            policy,
        })
    })
}

fn check_coverage(
    frozen: &FrozenComparison<'_>,
    policy: CheckedPolicy<'_>,
    budget: &mut Budget,
    row_allowance: usize,
) -> Result<()> {
    if frozen.arm != policy.arm || frozen.endpoints != policy.endpoints {
        return Err(Error::Invalid("policy arm or ordered endpoints"));
    }

    budget.charge(Resource::Work, frozen.packs.len())?;
    let panels = frozen.packs.iter().try_fold(0usize, |total, pack| {
        total.checked_add(pack.panels.len()).ok_or(Error::Overflow)
    })?;
    check_row_allowance(panels, row_allowance)?;
    count("policy panels", panels, policy.panels.len())?;
    budget.charge(Resource::Work, panels)?;
    let frozen_panels = frozen
        .packs
        .iter()
        .flat_map(|pack| pack.panels.iter().map(|panel| (pack.id, panel)));
    for ((pack, panel), checked) in frozen_panels.zip(policy.panels) {
        if (pack, panel.id, panel.draw) != (checked.pack, checked.panel, checked.draw) {
            return Err(Error::Invalid("policy pack, panel or draw coverage"));
        }
    }
    Ok(())
}

pub(crate) fn check_row_allowance(panels: usize, available: usize) -> Result<()> {
    let rows = panels.checked_mul(DRAW_ROWS).ok_or(Error::Overflow)?;
    if rows > available {
        count("combined effect row allowance", rows, available)?;
    }
    Ok(())
}

/// Add the loss mean to one quarter of the graded mean using a common
/// denominator. Signed magnitudes allow cancellation across the i128 limits.
pub(crate) fn combine(
    loss: i128,
    loss_denominator: u128,
    grade: i128,
    grade_denominator: u128,
) -> Result<Ratio> {
    if loss_denominator == 0 || grade_denominator == 0 {
        return Err(Error::Invalid("effect denominator"));
    }
    let quarter_denominator = grade_denominator.checked_mul(4).ok_or(Error::Overflow)?;
    let shared = gcd(loss_denominator, quarter_denominator);
    let loss_scale = quarter_denominator / shared;
    let grade_scale = loss_denominator / shared;
    let left = loss
        .unsigned_abs()
        .checked_mul(loss_scale)
        .ok_or(Error::Overflow)?;
    let right = grade
        .unsigned_abs()
        .checked_mul(grade_scale)
        .ok_or(Error::Overflow)?;
    let (negative, magnitude) = if loss.is_negative() == grade.is_negative() {
        (
            loss.is_negative(),
            left.checked_add(right).ok_or(Error::Overflow)?,
        )
    } else if left >= right {
        (loss.is_negative(), left - right)
    } else {
        (grade.is_negative(), right - left)
    };
    if magnitude == 0 {
        return Ok(Ratio {
            numerator: 0,
            denominator: 1,
        });
    }
    let numerator = if negative {
        -i128::try_from(magnitude - 1).map_err(|_| Error::Overflow)? - 1
    } else {
        i128::try_from(magnitude).map_err(|_| Error::Overflow)?
    };
    let denominator = loss_denominator
        .checked_mul(loss_scale)
        .ok_or(Error::Overflow)?;
    Ok(Ratio {
        numerator,
        denominator,
    })
}

fn gcd(mut left: u128, mut right: u128) -> u128 {
    while right != 0 {
        (left, right) = (right, left % right);
    }
    left
}
