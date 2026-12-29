//! Synthetic IDs only. The builders get the build stream, never the source or panel.
use nacre_scorer::Sequence;

use super::Result;

pub const KEYS: usize = 8;
pub const MEMBERS: usize = 8;
pub const TOKENS: usize = KEYS * MEMBERS;
pub const FAMILY: usize = 128;
pub const MAX_TARGETS: usize = 1 << 20;

// SplitMix64. Separate initial states keep exam draws independent of build length.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
        x ^ (x >> 31)
    }
}

// Given key k, the next group is permutation[k] half the time and otherwise
// uniform. Independently, the high member bit copies k's parity with p=7/8.
// The other two member bits are fair. Each draw uses nine disjoint bits.
fn transition(permutation: &[u32; KEYS], key: usize, bits: u64) -> u32 {
    let group = if bits & 1 == 0 {
        permutation[key]
    } else {
        (bits >> 1) as u32 & 7
    };
    let high = (key as u32 & 1) ^ u32::from((bits >> 4) & 7 == 0);
    group * 8 + high * 4 + ((bits >> 7) as u32 & 3)
}

fn stream(permutation: &[u32; KEYS], draws: &mut Draws, targets: usize) -> Vec<u32> {
    // The group transition matrix is doubly stochastic. One draw from a
    // uniform predecessor therefore starts the *token* process in stationarity.
    let mut key = draws.next() as usize % KEYS;
    (0..=targets)
        .map(|_| {
            let id = transition(permutation, key, draws.next());
            key = id as usize / MEMBERS;
            id
        })
        .collect()
}

pub fn generate(seed: u64, build: usize, exam: usize) -> Result<(Vec<u32>, Vec<Sequence>)> {
    if !(1..=MAX_TARGETS).contains(&build)
        || !(2 * FAMILY..=MAX_TARGETS).contains(&exam)
        || !exam.is_multiple_of(FAMILY)
    {
        return Err(
            "expected 1..=1048576 build targets and 256..=1048576 exam targets in multiples of 128"
                .into(),
        );
    }
    let mut source = Draws(seed);
    let mut order = std::array::from_fn(|i| (source.next(), i as u32));
    order.sort_unstable();
    let permutation = order.map(|(_, id)| id);
    let mut training = Draws(source.next());
    let mut held_out = Draws(source.next());
    let build = stream(&permutation, &mut training, build);
    let panel = (0..exam / FAMILY)
        .map(|_| Sequence {
            ids: stream(&permutation, &mut held_out, FAMILY),
            first: 1,
        })
        .collect();
    Ok((build, panel))
}

/// (H(Y), H(Y|X)) in nats. Given the next group, the high bit agrees
/// with its unique preferred predecessor's parity with p=(7/8+1/2)/2.
pub fn entropies() -> (f64, f64) {
    let binary = |p: f64| -p * p.ln() - (1.0 - p) * (1.0 - p).ln();
    let group_given_key = 16f64.ln() - (9.0 / 16.0) * 9f64.ln();
    (
        32f64.ln() + binary(11.0 / 16.0),
        group_given_key + 4f64.ln() + binary(7.0 / 8.0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_entropies_from_all_transition_outcomes() {
        let permutation = [3, 5, 6, 0, 4, 2, 1, 7];
        let entropy = |p: &[f64]| -p.iter().map(|x| x * x.ln()).sum::<f64>();
        let mut marginal = [0.0; TOKENS];
        let (unigram, rate) = entropies();
        for key in 0..KEYS {
            let mut row = [0.0; TOKENS];
            for bits in 0..512 {
                let y = transition(&permutation, key, bits) as usize;
                row[y] += 1.0 / 512.0;
                marginal[y] += 1.0 / (512 * KEYS) as f64;
            }
            assert!((entropy(&row) - rate).abs() < 1e-12);
        }
        assert!((entropy(&marginal) - unigram).abs() < 1e-12);
        for group in marginal.as_chunks::<MEMBERS>().0 {
            assert_eq!(group.iter().sum::<f64>(), 1.0 / KEYS as f64);
        }
    }

    #[test]
    fn separate_streams_and_size_checks() {
        let (build, exam) = generate(7, 256, 256).unwrap();
        assert_ne!(build[..129], exam[0].ids);
        assert_eq!(exam, generate(7, 1024, 256).unwrap().1);
        assert_ne!(exam, generate(8, 256, 256).unwrap().1);
        for (build, exam) in [
            (0, 256),
            (1, 128),
            (2, 257),
            (usize::MAX, 256),
            (1, usize::MAX),
        ] {
            assert!(generate(7, build, exam).is_err());
        }
    }
}
