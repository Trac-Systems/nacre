//! Work pacing uses timestamps. Trials and gain feedback use only heights.

use nacre_codec::Error;

use crate::{ARITHMETIC, OrderParameters, narrow};

/// Inclusive bounds named as in 06. The anchor is at a−1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrialHeights {
    /// Last improvement or scheduled transition (initially genesis).
    pub r: u64,
    /// Number of complete failed trials since r.
    pub j: u64,
    /// First registration.
    pub a: u64,
    /// Last registration.
    pub c: u64,
    /// Draw block.
    pub s: u64,
    /// Earliest publication after burial.
    pub f: u64,
    /// Last possible carrying block.
    pub b: u64,
}

impl TrialHeights {
    /// Derive one opening using its start and the last reset through A.
    pub fn new(table: &OrderParameters, r: u64, start: u64) -> Result<Self, Error> {
        let calendar = table.trials();
        let invalid = |_| Error::InvalidValue("trial schedule");
        let heights = calendar
            .opening_with_maturity(start, table.value(7, "Maturity") as u64)
            .map_err(invalid)?;
        Ok(Self {
            r,
            j: calendar.trial_number(heights, r).map_err(invalid)?,
            a: start,
            c: heights.close,
            s: heights.draw_input,
            f: heights.first_use,
            b: heights.landing,
        })
    }

    pub fn registers(&self, height: u64) -> bool {
        (self.a..=self.c).contains(&height)
    }

    pub fn opens(&self, height: u64) -> bool {
        self.c < height && height < self.s
    }

    pub fn can_improve(&self, height: u64) -> bool {
        height == self.b && height >= self.f
    }
}

/// Upper median of the last min(index+1, Median) timestamps through index.
/// The caller supplies the branch's checked history starting at genesis.
pub fn median_time(table: &OrderParameters, times: &[u64], index: u64) -> Result<u64, Error> {
    let index = usize::try_from(index).map_err(|_| ARITHMETIC)?;
    let through = times
        .get(..=index)
        .ok_or(Error::InvalidValue("missing median history"))?;
    let count = through.len().min(table.get("Median") as usize);
    let tail = &through[through.len() - count..];
    // Median is at most 31 by the checked parameter table.
    let mut sorted = [0; 31];
    let sorted = &mut sorted[..tail.len()];
    sorted.copy_from_slice(tail);
    sorted.sort_unstable();
    Ok(sorted[sorted.len() / 2])
}

fn adjusted_demand(previous: u64, goal: u128, span: u128) -> Result<u128, Error> {
    let span = span.clamp(goal / 2, goal.checked_mul(2).ok_or(ARITHMETIC)?);
    u128::from(previous)
        .checked_mul(goal)
        .and_then(|product| product.checked_div(span))
        .ok_or(ARITHMETIC)
}

/// Difficulty for the child of the last entry in a checked timestamp history.
/// Supply genesis at zero and the parent's work (ignored at genesis).
pub fn next_work(table: &OrderParameters, times: &[u64], previous: u64) -> Result<u64, Error> {
    let p = times
        .len()
        .checked_sub(1)
        .ok_or(Error::InvalidValue("missing genesis time"))? as u64;
    next_work_at(table, p, times, previous)
}

/// Header-only pages carry only the needed authenticated retarget tail.
pub(crate) fn next_work_at(
    table: &OrderParameters,
    p: u64,
    times: &[u64],
    previous: u64,
) -> Result<u64, Error> {
    if p == 0 {
        return Ok(table.get("InitialWork"));
    }
    let min = table.get("WorkMin");
    let max = table.get("WorkMax");
    if !(min..=max).contains(&previous) {
        return Err(Error::InvalidValue("parent work"));
    }
    let window = table.get("WorkWindow");
    let start = u128::from(window).checked_mul(2).ok_or(ARITHMETIC)?;
    if u128::from(p) < start || !p.is_multiple_of(window) {
        return Ok(previous);
    }
    let goal = u128::from(window)
        .checked_mul(u128::from(table.get("BlockMillis")))
        .ok_or(ARITHMETIC)?;
    let last = times.len().checked_sub(1).ok_or(ARITHMETIC)? as u64;
    let span = u128::from(median_time(table, times, last)?)
        .checked_sub(u128::from(median_time(
            table,
            times,
            last.checked_sub(window).ok_or(ARITHMETIC)?,
        )?))
        .ok_or(ARITHMETIC)?;
    narrow(adjusted_demand(previous, goal, span)?.clamp(u128::from(min), u128::from(max)))
}

/// The exact gain demand given L (zero followed by actual success heights),
/// the last successful demand Q after retry reduction, and the trial number j.
pub fn improvement_target(
    table: &OrderParameters,
    successes: &[u64],
    previous: u64,
    trial: u64,
) -> Result<u64, Error> {
    if successes.first() != Some(&0) || successes.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::InvalidValue("success heights"));
    }
    checked_target(table, successes, previous, trial)
}

/// The branch index maintains strictly increasing L, so no rescan is needed.
pub(crate) fn checked_target(
    table: &OrderParameters,
    successes: &[u64],
    previous: u64,
    trial: u64,
) -> Result<u64, Error> {
    let floor = u128::from(table.get("Floor"));
    let maximum = u128::from(table.get("TargetMax"));
    let prior = u128::from(previous);
    if !(floor..=maximum).contains(&prior) {
        return Err(Error::InvalidValue(
            "parent target outside effective bounds",
        ));
    }
    let count = successes.len().checked_sub(1).ok_or(ARITHMETIC)?;
    let window = table.get("Window") as usize;
    let median = table.get("Median") as usize;
    let base = if count == 0 {
        u128::from(table.get("InitialTarget"))
    } else if count < window.checked_add(median).ok_or(ARITHMETIC)? {
        prior
    } else {
        let goal = (window as u128)
            .checked_mul(u128::from(table.get("ImprovementBlocks")))
            .ok_or(ARITHMETIC)?;
        // Both windows are full and L is ordered. The upper median is at
        // offset (Median−1)/2 from the end of each window.
        let end = count - (median - 1) / 2;
        let span = u128::from(successes[end])
            .checked_sub(u128::from(successes[end - window]))
            .ok_or(ARITHMETIC)?;
        let lower = floor.max(prior.checked_sub(prior / 8).ok_or(ARITHMETIC)?);
        let upper = maximum.min(prior.checked_add((prior / 8).max(1)).ok_or(ARITHMETIC)?);
        adjusted_demand(previous, goal, span)?.clamp(lower, upper)
    };
    let divisor = 1u128.checked_shl(trial.min(63) as u32).ok_or(ARITHMETIC)?;
    narrow(floor.max(base / divisor))
}
