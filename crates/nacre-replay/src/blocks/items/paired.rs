//! Policy 0 for the tiny synthetic panel. All three edits have zero credit.
//! Compute 05's guards and paired gain before accepting the fixture summaries.

use nacre_codec::{Decode, Reader};
use nacre_model::Config;
use serde_json::{Value, json};

use super::{Error, Item, Result, Score, number};
use crate::blocks::amount;

pub(super) const QUOTAS: [usize; 25] = [
    300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48, 64, 4, 4, 4, 4, 4, 4, 4,
    4,
];

fn rounded(x: i128, divisor: i128) -> i128 {
    let q = x.div_euclid(divisor);
    let r = x.rem_euclid(divisor);
    q + i128::from(2 * r > divisor || (2 * r == divisor && q % 2 != 0))
}

pub(super) fn loss_utility(sum: u64) -> i128 {
    -rounded(i128::from(sum), 128)
}

// The synthetic choice sets omit both diagonal predictors. Each ternary
// node has exactly one winning continuation. Guards run to the token limit.
pub(super) fn check_behavior(kind: u8, score: &Score) -> Result<()> {
    const F: i128 = 1 << 32;
    let third = rounded(F, 3);
    let value = match kind {
        7 => rounded(rounded(third, 3), 3),
        15 => F - rounded((F - third).pow(2), F),
        8..=16 => third,
        _ => 0,
    };
    let checks: &[u64] = match kind {
        9 => &[third as u64],
        15 => &[F as u64],
        16 => &[F as u64, F as u64],
        _ => &[],
    };
    if i128::from(score.value) != value || score.checks.as_slice() != checks {
        return Err(Error::invalid("incorrect synthetic graded or guard row"));
    }
    Ok(())
}

#[derive(Default)]
struct Endpoint {
    loss: i128,
    behavior: i128,
}

impl Endpoint {
    fn utility(&self) -> i128 {
        rounded(2048 * self.loss + 1000 * self.behavior, 2_048_000)
    }

    fn summary(&self) -> Value {
        json!({"L":self.loss, "B":self.behavior, "U":self.utility()})
    }
}

// Rows have already been checked against the exact tiny witnesses. Sums,
// differences and squared deviations fit i128 by the bounds in 05.
pub(super) fn compare(mut rows: &[Item], expected: &Value, wire: &[u8], gain: u64) -> Result<()> {
    let mut before = Endpoint::default();
    let mut after = Endpoint::default();
    let mut guards = Vec::new();
    let mut variance = Vec::new();
    for (kind, n) in QUOTAS.into_iter().enumerate() {
        let (group, rest) = rows.split_at(n);
        rows = rest;
        let n = n as i128;
        for column in 0..=group[0].baseline.checks.as_slice().len() {
            let utility = |s: &Score| {
                if column != 0 {
                    i128::from(s.checks.as_slice()[column - 1])
                } else if kind < 7 {
                    loss_utility(s.value)
                } else {
                    i128::from(s.value)
                }
            };
            let (mut left, mut right, mut squares) = (0, 0, 0);
            for item in group {
                let x = utility(&item.baseline);
                let y = utility(&item.child);
                left += x;
                right += y;
                squares += (y - x).pow(2);
            }
            let margin = match (kind, column) {
                (0..=6, 0) => 42_949_673,
                (7..=16, 0) => 21_474_836,
                _ => 0,
            };
            if right + n * margin < left {
                return Err(Error::invalid("failed score guard"));
            }
            guards.push(json!({"kind":kind,"column":column,"n":n,"margin":margin,
                "before":left, "after":right, "passed":true}));
            if column == 0 && kind < 17 {
                let weight = if kind < 7 {
                    before.loss += left;
                    after.loss += right;
                    1000
                } else {
                    before.behavior += left;
                    after.behavior += right;
                    2048
                };
                let numerator = n * squares - (right - left).pow(2);
                variance.push((numerator as u128).div_ceil(((n - 1) * weight * weight) as u128));
            }
        }
    }
    let sum = variance.iter().sum::<u128>();
    let root = sum.isqrt();
    let se = root + u128::from(root * root != sum);
    let threshold = 4295 + 8 * se;
    let delta = after.utility() - before.utility();
    let mut r = Reader::new(wire);
    if i128::from(gain) != delta
        || u128::from(gain) < threshold
        || i128::from(i64::decode(&mut r)?) != delta
        || u128::from(u64::decode(&mut r)?) != se
        || !bool::decode(&mut r)?
        || !bool::decode_exact(r.remaining_bytes())?
        || expected
            != &json!({"D":delta,"se":se,"threshold":threshold,"guards_pass":true,
            "quality_pass":true,"guards":guards,"variance":variance,
            "before":before.summary(),"after":after.summary()})
    {
        return Err(Error::invalid("incorrect paired comparison or gain"));
    }
    Ok(())
}

// Both sides have the same tiny layout. Sum W(l) over each prefix using
// 03, including the cold load on each side of a single-item dispute.
pub(super) fn work(scoring: &Value, budget: u128) -> Result<u128> {
    let cfg = Config::nacre_tiny();
    let layout = cfg
        .layout_stats()
        .map_err(|e| Error::invalid(e.to_string()))?;
    let counts = cfg
        .parameter_counts()
        .map_err(|e| Error::invalid(e.to_string()))?;
    let cold = 16_384 * layout.parameters + 4096 * layout.encoded_bytes;
    // Three linear layers, one sparse layer.
    let base = counts.active + (64 * cfg.v + 65536 * cfg.n + 4 * 3 * cfg.b * cfg.c.pow(2)) as u128;
    let mut cost = vec![0_u128; 8257];
    for length in 1..cost.len() {
        let pools = length / 4;
        let visible = 4 * pools.min(512) + length % 4;
        let sparse = pools * (cfg.j * (cfg.i + 2) + 16) + visible * cfg.a * (cfg.u + cfg.w + 16);
        cost[length] = cost[length - 1] + base + sparse as u128;
    }
    let generate = |n: usize| 64 * cost[n + 64] - 63 * cost[n];
    let loss = 940 * cost[160] + 60 * cost[2048];
    let generation = 28 * generate(256) + 4 * generate(8192);
    // Kind 7 descends three nodes. All other scenario prompts use 17 tokens.
    let mut graded = 64 * (cost[17] + cost[20] + cost[23]);
    for (n, cases) in QUOTAS[8..=16].iter().zip([2, 2, 3, 2, 2, 2, 4, 1, 2]) {
        graded += *n as u128 * cases * cost[17];
    }
    let usage = json!({"cold":cold, "loss":loss, "graded":graded, "generation":generation});
    let change = 3_u128 << 30;
    let total = 2 * (cold + loss + graded + generation) + change;
    if scoring["work"] != json!([usage, usage])
        || number(&scoring["footprint"], "positions")? != 3
        || u128::from(number(scoring, "change")?) != change
        || u128::from(number(scoring, "total")?) != total
        || amount(scoring, "budget")? != budget
        || total > budget
    {
        return Err(Error::invalid("wrong panel work"));
    }
    Ok(2 * (cold + cost[160]))
}
