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

/// The work adjustment committed by an authenticated definition. Current
/// definitions bind WorkMemory and adjust on every parent. Earlier
/// definitions bind WorkWindow, whose periodic rule archived replay keeps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WorkRule {
    PerBlock { memory: u64 },
    Periodic { window: u64 },
}

/// Timestamps through a parent that its child's work and median checks
/// need, fewer only when the history reaches genesis.
pub(crate) fn work_history(table: &OrderParameters) -> u64 {
    let median = table.get("Median");
    match table.work_rule() {
        WorkRule::PerBlock { .. } => median.max(4),
        WorkRule::Periodic { window } => window.saturating_add(median),
    }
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

/// Header-only pages carry only the needed authenticated tail through the
/// parent at absolute height `p`.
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
    match table.work_rule() {
        WorkRule::PerBlock { memory } => {
            let step = filtered_step(table, p, times)?;
            Ok(step_work(table, memory, step, previous)?.1)
        }
        WorkRule::Periodic { window } => narrow(
            periodic_work(table, window, p, times, previous)?
                .clamp(u128::from(min), u128::from(max)),
        ),
    }
}

/// `near(a,b) = (a + b div 2) div b` for a nonnegative dividend and a
/// positive divisor, rounding ties up.
fn near(a: u128, b: u128) -> Result<u128, Error> {
    a.checked_add(b / 2)
        .and_then(|sum| sum.checked_div(b))
        .ok_or(ARITHMETIC)
}

/// F(i) from t[i−2..=i] (fewer at heights 1 and 0). Each older time is
/// advanced by T per missing height and the newest is limited to half an
/// interval around the middle of the three.
fn filtered_time(
    i: u64,
    t: &impl Fn(u64) -> Result<i128, Error>,
    period: i128,
) -> Result<i128, Error> {
    let now = t(i)?;
    if i == 0 {
        return Ok(now);
    }
    let b = t(i - 1)?.checked_add(period).ok_or(ARITHMETIC)?;
    let c = if i == 1 {
        b
    } else {
        t(i - 2)?
            .checked_add(period.checked_mul(2).ok_or(ARITHMETIC)?)
            .ok_or(ARITHMETIC)?
    };
    let mut three = [now, b, c];
    three.sort_unstable();
    let middle = three[1];
    let half = period / 2;
    let low = middle.checked_sub(half).ok_or(ARITHMETIC)?;
    let high = middle.checked_add(half).ok_or(ARITHMETIC)?;
    Ok(now.clamp(low, high))
}

/// F(p) − F(p−1) from t[p−3..=p], or all of them back to genesis.
pub(crate) fn filtered_step(table: &OrderParameters, p: u64, times: &[u64]) -> Result<i128, Error> {
    let needed = usize::try_from(p.min(3) + 1).map_err(|_| ARITHMETIC)?;
    if p == 0 || times.len() < needed {
        return Err(Error::InvalidValue("missing work history"));
    }
    // t[i] for p−3 ≤ i ≤ p, counted back from the parent's own timestamp.
    let t = |i: u64| -> Result<i128, Error> {
        let back = usize::try_from(p - i).map_err(|_| ARITHMETIC)?;
        Ok(i128::from(times[times.len() - 1 - back]))
    };
    let period = i128::from(table.get("BlockMillis"));
    filtered_time(p, &t, period)?
        .checked_sub(filtered_time(p - 1, &t, period)?)
        .ok_or(ARITHMETIC)
}

/// The final factor f and the bounded child work for a filtered step s,
/// which is first clamped to ±BlockDrift.
pub(crate) fn step_work(
    table: &OrderParameters,
    memory: u64,
    step: i128,
    previous: u64,
) -> Result<(u128, u64), Error> {
    let min = table.get("WorkMin");
    let max = table.get("WorkMax");
    if !(min..=max).contains(&previous) {
        return Err(Error::InvalidValue("parent work"));
    }
    let period = i128::from(table.get("BlockMillis"));
    let drift = i128::from(table.get("BlockDrift"));
    let step = step.clamp(-drift, drift);
    let x = period.checked_sub(step).ok_or(ARITHMETIC)?;
    let d = i128::from(memory)
        .checked_mul(period)
        .and_then(|span| span.checked_mul(1 << 17))
        .ok_or(ARITHMETIC)?;
    let positive = |value: i128| u128::try_from(value).map_err(|_| ARITHMETIC);
    let numerator = positive(d.checked_add(x).ok_or(ARITHMETIC)?)?;
    let denominator = positive(d.checked_sub(x).ok_or(ARITHMETIC)?)?;
    if denominator == 0 {
        return Err(ARITHMETIC);
    }
    const S: u128 = 1 << 56;
    let mut f = near(S.checked_mul(numerator).ok_or(ARITHMETIC)?, denominator)?;
    for _ in 0..16 {
        f = near(f.checked_mul(f).ok_or(ARITHMETIC)?, S)?;
    }
    let prior = u128::from(previous);
    let mut v = near(prior.checked_mul(f).ok_or(ARITHMETIC)?, S)?;
    // One unit when rounding would hold work more than half a unit from the
    // rate a positive step implies, and on any nonpositive step.
    let away = prior
        .checked_mul(2)
        .and_then(|twice| twice.checked_mul(x.unsigned_abs()))
        .ok_or(ARITHMETIC)?;
    if v == prior && away > positive(step.max(0))? {
        v = if x > 0 { prior + 1 } else { prior - 1 };
    }
    Ok((f, narrow(v.clamp(u128::from(min), u128::from(max)))?))
}

/// The archived periodic rule: a retarget every WorkWindow blocks from
/// 2·WorkWindow, on the span between two medians.
fn periodic_work(
    table: &OrderParameters,
    window: u64,
    p: u64,
    times: &[u64],
    previous: u64,
) -> Result<u128, Error> {
    let start = u128::from(window).checked_mul(2).ok_or(ARITHMETIC)?;
    if u128::from(p) < start || !p.is_multiple_of(window) {
        return Ok(u128::from(previous));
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
    adjusted_demand(previous, goal, span)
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

#[cfg(test)]
mod tests {
    use super::*;

    const T: i128 = 600_000;

    fn filtered(times: &[u64], i: u64) -> i128 {
        filtered_time(i, &|j: u64| Ok(i128::from(times[j as usize])), T).unwrap()
    }

    #[test]
    fn filtered_times_follow_the_06_vectors() {
        for (spacing, expected) in [
            (300_000, [300_000, 600_000]),
            (600_000, [600_000, 1_200_000]),
            (1_200_000, [900_000, 2_100_000]),
        ] {
            let times: Vec<u64> = (0..=4).map(|i| i * spacing).collect();
            assert_eq!([filtered(&times, 1), filtered(&times, 2)], expected);
            assert_eq!(filtered(&times, 0), 0);
        }
        // A reversal: t[i] = i·T through 10, then 17T, 18T, 13T, 14T.
        let mut times: Vec<u64> = (0..=10).map(|i| i * 600_000).collect();
        times.extend([17, 18, 13, 14].map(|n| n * 600_000));
        assert_eq!(
            [11, 12, 13, 14].map(|i| filtered(&times, i)),
            [6_900_000, 10_800_000, 11_100_000, 8_400_000]
        );
        // Filtered times may exceed u64.
        let top = [u64::MAX - 1, u64::MAX];
        assert_eq!(filtered(&top, 1), i128::from(u64::MAX - 1) + 300_000);
        assert_eq!(filtered(&top, 0), i128::from(u64::MAX - 1));
    }

    #[test]
    fn first_division_and_sixteenth_square_are_exact() {
        let table = OrderParameters::default();
        let d = 865_075_200_000u128;
        assert_eq!((1u128 << 17) * 11 * 600_000, d, "D at the fixed settings");
        let x = 300_000;
        assert_eq!(
            near((1 << 56) * (d + x), d - x).unwrap(),
            72_057_644_015_746_530
        );
        assert_eq!(
            step_work(&table, 11, 300_000, 6_000_000).unwrap(),
            (75_408_519_692_552_727, 6_279_021)
        );
        // near rounds ties up and never divides by zero.
        assert_eq!(near(5, 2).unwrap(), 3);
        assert_eq!(near(4, 3).unwrap(), 1);
        assert!(near(1, 0).is_err());
    }

    #[test]
    fn the_history_needs_its_absolute_height() {
        let table = OrderParameters::default();
        assert_eq!(work_history(&table), 11);
        assert!(filtered_step(&table, 0, &[0]).is_err());
        assert!(filtered_step(&table, 1, &[0]).is_err());
        assert_eq!(filtered_step(&table, 1, &[0, 300_000]).unwrap(), 300_000);
        assert!(filtered_step(&table, 3, &[0, 1, 2]).is_err());
        // Four timestamps suffice at any height from 3, as a page tail.
        let times = [0, 600_000, 1_800_000, 2_400_000];
        assert_eq!(filtered_step(&table, 3, &times).unwrap(), 900_000);
        assert_eq!(filtered_step(&table, 9, &times).unwrap(), 900_000);
        assert_eq!(
            filtered_step(&table, 3, &[7, 0, 600_000, 1_800_000, 2_400_000]).unwrap(),
            900_000
        );
        // Below height 3 the history reaches genesis.
        let start = [0, 1_200_000];
        assert_eq!(filtered_step(&table, 1, &start).unwrap(), 900_000);
        assert_eq!(
            filtered_step(&table, 5, &start),
            Err(Error::InvalidValue("missing work history"))
        );
    }
}
