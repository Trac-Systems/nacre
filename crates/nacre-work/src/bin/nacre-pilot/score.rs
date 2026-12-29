//! An exact integer loss panel and the single-loss-stratum case of 05.
use std::collections::BTreeMap;

use nacre_scorer::{A, F, Scorer, Sequence, ceilroot, jobs, rn, token_loss};

use super::Result;
use super::fixture::{FAMILY, MAX_TARGETS, TOKENS};

#[derive(Debug, PartialEq, Eq)]
pub struct Scores {
    pub sum: u64,
    means: Vec<i64>,
    endpoint: i64,
}

impl Scores {
    pub fn measure(scorer: &Scorer, panel: &[Sequence]) -> Result<Self> {
        if !(2..=MAX_TARGETS / FAMILY).contains(&panel.len())
            || panel
                .iter()
                .any(|s| s.first != 1 || s.ids.len() != FAMILY + 1)
        {
            return Err("invalid synthetic loss panel".into());
        }
        Self::from_losses(Self::sequence_losses(scorer, panel)?)
    }

    pub fn sequence_losses(scorer: &Scorer, panel: &[Sequence]) -> Result<Vec<u64>> {
        jobs::validate_sequences(panel)?;
        if panel
            .iter()
            .any(|s| s.ids.iter().any(|&id| id as usize >= TOKENS))
        {
            return Err("token outside synthetic support".into());
        }
        // Genesis + the gate's three-owner allowlist guarantees zero
        // attention and FFN outputs at *every* position. All eight mixes
        // still run. A token's exact hidden state is independent of history.
        // Deduplicate only within this immutable model, including identical
        // hidden vectors. Compute a full V-way projection and normalization.
        let mut rows = [[0u64; TOKENS]; TOKENS];
        let mut cache = BTreeMap::new();
        for (id, row) in rows.iter_mut().enumerate() {
            let mut session = scorer.session()?;
            let hidden = session.push_hidden(id as u32)?;
            if let Some(values) = cache.get(&hidden) {
                *row = *values;
                continue;
            }
            let logits = session.logits_for(&hidden)?;
            let base = i64::try_from(token_loss(&logits, 0)?)?;
            // 03's only target-dependent term is -x[y] * 65536. The
            // difference fits i32 (activation clamp +/-256 A).
            for (loss, &logit) in row.iter_mut().zip(&logits) {
                *loss = u64::try_from(base + i64::from(logits[0] - logit) * i64::from(A))?;
            }
            cache.insert(hidden, *row);
        }
        let losses = panel.iter().map(|s| {
            s.ids[s.first as usize - 1..]
                .windows(2)
                .map(|p| rows[p[0] as usize][p[1] as usize])
                .sum()
        });
        Ok(losses.collect())
    }

    fn from_losses(losses: impl IntoIterator<Item = u64>) -> Result<Self> {
        let mut sum = 0u64;
        let mut means = Vec::new();
        for loss in losses {
            if loss > FAMILY as u64 * 525 * F || means.len() >= MAX_TARGETS / FAMILY {
                return Err("loss panel bounds".into());
            }
            sum += loss; // <= 2^20 * 525 * F
            means.push(i64::try_from(rn(loss.into(), FAMILY as u128)?)?);
        }
        if means.len() < 2 {
            return Err("paired test requires at least two families".into());
        }
        let endpoint = rn(
            means.iter().copied().map(i128::from).sum(),
            means.len() as u128,
        )?;
        Ok(Self {
            sum,
            means,
            endpoint: endpoint.try_into()?,
        })
    }

    // One equally weighted loss kind, w=n. Only Gate calls this on the
    // same ordered, immutable panel, reusing the accepted child's column.
    pub fn paired(&self, child: &Self) -> Result<Paired> {
        if self.means.len() != child.means.len() {
            return Err("unmatched families".into());
        }
        let n = self.means.len() as u128;
        let mut a = 0i128;
        let mut b = 0u128;
        for (&before, &after) in self.means.iter().zip(&child.means) {
            let d = i128::from(before - after);
            a += d;
            b += d.unsigned_abs().pow(2);
        }
        // |d| <= 525 F, n <= 8192, so both products fit below 2^110.
        let variance = (n * b - a.unsigned_abs().pow(2)).div_ceil((n - 1) * n * n);
        Ok(Paired {
            gain: self.endpoint - child.endpoint,
            se: ceilroot(variance).try_into()?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Paired {
    pub gain: i64,
    pub se: u64,
}

impl Paired {
    pub fn passes(self) -> bool {
        // 06 Floor and ZScore. Fixed-size writes have C=0, G=D. Passing
        // implies improvement of the only loss kind, hence its guard.
        i128::from(self.gain) >= 4295 + 8 * i128::from(self.se)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn panel(means: &[u64]) -> Scores {
        Scores::from_losses(means.iter().map(|x| x * FAMILY as u64)).unwrap()
    }

    #[test]
    fn paired_differences_round_endpoints_then_ceil_variance_and_root() {
        let before = panel(&[5001, 5002]);
        let after = panel(&[706, 707]);
        assert_eq!(before.paired(&after).unwrap(), Paired { gain: 4296, se: 0 });
        assert_eq!(after.paired(&before).unwrap().gain, -4296);
        assert_eq!(
            panel(&[0, 0, 0, 5]).paired(&panel(&[0; 4])).unwrap(),
            Paired { gain: 1, se: 2 }
        );
        assert_eq!(panel(&[1, 0]).paired(&panel(&[0; 2])).unwrap().se, 1);
        assert!(before.paired(&panel(&[0; 3])).is_err());
        let halves = Scores::from_losses([64, 192]).unwrap();
        assert_eq!(halves.means, [0, 2]);
        assert!(!Paired { gain: 4310, se: 2 }.passes());
        assert!(Paired { gain: 4311, se: 2 }.passes());
        assert!(
            !Paired {
                gain: i64::MAX,
                se: u64::MAX
            }
            .passes()
        );
    }
}
