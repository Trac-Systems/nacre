use std::collections::BTreeMap;

use nacre_codec::Hash;

use super::{DrawUsage, Error, Job, JobSource, Result, WorkLimits};

const MAX_RANGE: u64 = 1 << 32;

/// One successful draw, in execution order. Raw words have no range.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Draw {
    pub stream: u8,
    pub index: u32,
    pub range: Option<u64>,
}

/// Indexed streams and a single word allowance for one job's build.
/// Call in field order, with stream 0 unless specified otherwise.
pub struct Streams<'a, R: JobSource> {
    job: &'a Job<R>,
    limits: WorkLimits,
    indices: [u32; 256],
    usage: DrawUsage,
    #[cfg(test)]
    prescribed: Option<BTreeMap<(u8, u32), (u64, u32)>>,
    #[cfg(test)]
    observer: Option<Box<dyn FnMut(Draw) + 'a>>,
}

impl<'a, R: JobSource> Streams<'a, R> {
    pub(super) fn new(job: &'a Job<R>) -> Self {
        Self {
            job,
            limits: WorkLimits::for_family(job.resolved().family),
            indices: [0; 256],
            usage: DrawUsage::default(),
            #[cfg(test)]
            prescribed: None,
            #[cfg(test)]
            observer: None,
        }
    }

    pub fn usage(&self) -> DrawUsage {
        self.usage
    }

    fn check_words(&self, count: u32) -> Result<(), R> {
        if self.usage.words > self.limits.words || count > self.limits.words - self.usage.words {
            return Err(Error::InvalidRules("generated word limit"));
        }
        Ok(())
    }

    pub fn word(&mut self, stream: u8) -> Result<Hash, R> {
        self.check_words(1)?;
        #[cfg(test)]
        if self.prescribed.is_some() {
            return Err(Error::InvalidRules("prescribed picks supply no words"));
        }
        let slot = usize::from(stream);
        let index = self.indices[slot];
        let word = R::word(&self.job.resolved().key, stream, index);
        self.indices[slot] += 1;
        self.usage.words += 1;
        #[cfg(test)]
        self.record_draw(Draw {
            stream,
            index,
            range: None,
        });
        Ok(word)
    }

    fn check_range(n: u64) -> Result<(), R> {
        if !(1..=MAX_RANGE).contains(&n) {
            return Err(Error::InvalidRules("generated pick range"));
        }
        Ok(())
    }

    fn pick_at(&self, stream: u8, index: u32, n: u64) -> Result<u32, R> {
        #[cfg(test)]
        if let Some(picks) = &self.prescribed {
            let &(range, pick) = picks
                .get(&(stream, index))
                .ok_or(Error::InvalidRules("missing prescribed pick"))?;
            if range != n {
                return Err(Error::InvalidRules("prescribed pick range mismatch"));
            }
            return Ok(pick);
        }
        R::pick(&self.job.resolved().key, stream, index, n)
            .map_err(|_| Error::InvalidRules("generated pick"))
    }

    pub fn pick(&mut self, stream: u8, n: u64) -> Result<u32, R> {
        Self::check_range(n)?;
        self.check_words(1)?;
        let slot = usize::from(stream);
        let index = self.indices[slot];
        let pick = self.pick_at(stream, index, n)?;
        if u64::from(pick) >= n {
            return Err(Error::InvalidRules("generated pick result"));
        }
        self.indices[slot] += 1;
        self.usage.words += 1;
        #[cfg(test)]
        self.record_draw(Draw {
            stream,
            index,
            range: Some(n),
        });
        Ok(pick)
    }

    /// Draw U(b) from 0..b. Use stream 0 unless the family specifies a stream.
    pub fn u(&mut self, stream: u8, b: u64) -> Result<u32, R> {
        self.pick(stream, b)
    }

    /// Draw P(b) from 1..=b, including b = 2^32.
    pub fn p(&mut self, stream: u8, b: u64) -> Result<u64, R> {
        Ok(u64::from(self.u(stream, b)?) + 1)
    }

    /// Draw S(b) from -b..=b with zero skipped.
    pub fn s(&mut self, stream: u8, b: u64) -> Result<i64, R> {
        let n = b
            .checked_mul(2)
            .ok_or(Error::InvalidRules("generated pick range"))?;
        let x = u64::from(self.u(stream, n)?);
        Ok(x as i64 - b as i64 + i64::from(x >= b))
    }

    fn check_swaps(&self, entries: usize) -> Result<(), R> {
        if entries > self.limits.swap_entries {
            return Err(Error::InvalidRules("generated swap entry limit"));
        }
        Ok(())
    }

    /// Fill the caller's bounded buffer with distinct draws from 0..n.
    /// An error ends generation. Discard any partial output.
    pub fn distinct(&mut self, stream: u8, n: u64, out: &mut [u32]) -> Result<(), R> {
        Self::check_range(n)?;
        let count = u32::try_from(out.len())
            .ok()
            .filter(|&count| u64::from(count) <= n)
            .ok_or(Error::InvalidRules("generated distinct count"))?;
        self.check_words(count)?;
        self.check_swaps(self.usage.swap_entries)?;

        // Spec 12 §6: keep both slots of each non-self swap through the end of
        // this shuffle. An absent slot still holds its own ordinal.
        let mut swaps = BTreeMap::new();
        for (t, value) in (0..count).zip(out) {
            let j = t + self.pick(stream, n - u64::from(t))?;
            let at_t = swaps.get(&t).copied();
            if t == j {
                // A self-swap still consumes its word and emits the current slot.
                *value = at_t.unwrap_or(t);
                continue;
            }
            let at_j = swaps.get(&j).copied();
            let entries = swaps.len() + usize::from(at_t.is_none()) + usize::from(at_j.is_none());
            self.check_swaps(entries)?;
            swaps.insert(j, at_t.unwrap_or(t));
            swaps.insert(t, at_j.unwrap_or(j));
            self.usage.swap_entries = self.usage.swap_entries.max(entries);
            *value = at_j.unwrap_or(j);
        }
        Ok(())
    }
}

#[cfg(test)]
impl<'a, R: JobSource> Streams<'a, R> {
    /// Observe successful word and pick operations in the order they execute.
    pub fn observe_draws(&mut self, observer: impl FnMut(Draw) + 'a) {
        self.observer = Some(Box::new(observer));
    }

    fn record_draw(&mut self, draw: Draw) {
        if let Some(observer) = &mut self.observer {
            observer(draw);
        }
    }

    /// Supply prescribed picks as (stream, index, range, pick) tuples.
    pub(super) fn prescribed(job: &'a Job<R>, picks: &[(u8, u32, u64, u32)]) -> Result<Self, R> {
        let mut streams = Self::new(job);
        streams.check_words(
            u32::try_from(picks.len()).map_err(|_| Error::InvalidRules("generated word limit"))?,
        )?;
        let mut indexed = BTreeMap::new();
        for &(stream, index, range, pick) in picks {
            Self::check_range(range)?;
            if index >= streams.limits.words || u64::from(pick) >= range {
                return Err(Error::InvalidRules("invalid prescribed pick"));
            }
            if indexed.insert((stream, index), (range, pick)).is_some() {
                return Err(Error::InvalidRules("duplicate prescribed pick"));
            }
        }
        streams.prescribed = Some(indexed);
        Ok(streams)
    }
}

#[cfg(test)]
mod tests {
    use nacre_codec::{HashContext, h};
    use nacre_rules::outcome::MAX_SCALE;

    use super::*;
    use crate::families::{
        GENERATED_KIND,
        api::test_support::{RuleJobs, shadow_jobs, shadow_registry},
    };

    fn band_job(source: &RuleJobs, family: u64, level: u8, last: bool) -> Job<RuleJobs> {
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        let ordinal = if last { band.quota() - 1 } else { 0 };
        Job::validate(
            source,
            band.first() + u64::from(ordinal),
            GENERATED_KIND,
            ordinal,
        )
        .unwrap()
    }

    #[test]
    fn indexed_words_use_exact_domain_bytes_through_the_last_word() {
        let source = shadow_jobs(&shadow_registry(), MAX_SCALE, 7);
        let job = band_job(&source, 3, 7, true);
        let mut streams = Streams::new(&job);

        let domain = HashContext::ExamGenerate;
        assert_eq!(domain.derive_key_context(), "nacre/v1/exam-generate");
        let mut bytes = [0; 52];
        bytes[..2].copy_from_slice(&[1, 0]);
        bytes[2..34].fill(7);
        bytes[34] = 3;
        bytes[42] = 7;
        bytes[43..47].copy_from_slice(&[255, 255, 3, 0]);
        bytes[47] = 255;

        assert_eq!(streams.word(255).unwrap(), h(domain, &bytes));
        let limit = 1 << 17;
        for _ in 1..limit - 1 {
            streams.word(255).unwrap();
        }
        assert_eq!(streams.usage().words, limit - 1);
        bytes[48..].copy_from_slice(&[255, 255, 1, 0]);
        assert_eq!(streams.word(255).unwrap(), h(domain, &bytes));
        assert_eq!(streams.usage().words, limit);
        assert_eq!(
            streams.word(0),
            Err(Error::InvalidRules("generated word limit"))
        );
        assert_eq!(streams.usage().words, limit);
        assert_eq!(streams.indices[0], 0);
    }

    #[test]
    fn words_and_picks_share_an_index_only_within_their_stream() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let job = band_job(&source, 0, 0, false);
        let mut streams = Streams::new(&job);
        let replay_job = band_job(&source, 0, 0, false);
        let mut replay = Streams::new(&replay_job);
        let mut prefix = [0; 52];
        prefix[0] = 1;
        prefix[2..34].fill(7);
        let expected = |stream, index: u8| {
            let mut bytes = prefix;
            bytes[47] = stream;
            bytes[48] = index;
            h(HashContext::ExamGenerate, &bytes)
        };

        assert_eq!(streams.word(0).unwrap(), expected(0, 0));
        assert_eq!(streams.pick(255, 1).unwrap(), 0);
        assert_eq!(streams.word(255).unwrap(), expected(255, 1));
        let expected_pick = u32::from_le_bytes(expected(0, 1)[4..8].try_into().unwrap());
        assert_eq!(streams.pick(0, MAX_RANGE).unwrap(), expected_pick);
        assert_eq!(streams.word(0).unwrap(), expected(0, 2));
        assert_eq!(streams.word(255).unwrap(), expected(255, 2));
        assert_eq!(replay.word(255).unwrap(), expected(255, 0));
        assert_eq!(streams.usage().words, 6);
        assert_eq!(replay.usage().words, 1);
    }

    #[test]
    fn pick_range_boundaries_do_not_consume_words_on_error() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let job = band_job(&source, 0, 0, false);
        let mut streams = Streams::new(&job);

        assert_eq!(
            streams.pick(0, 0),
            Err(Error::InvalidRules("generated pick range"))
        );
        assert_eq!(streams.pick(0, 1).unwrap(), 0);
        for n in [2, MAX_RANGE - 1, MAX_RANGE] {
            assert!(u64::from(streams.pick(0, n).unwrap()) < n);
        }
        assert_eq!(
            streams.pick(0, MAX_RANGE + 1),
            Err(Error::InvalidRules("generated pick range"))
        );
        assert_eq!(streams.usage().words, 4);
        assert_eq!(streams.indices[0], 4);

        let mut lowest = [255; 32];
        lowest[..8].fill(0);
        let mut highest = [0; 32];
        highest[..8].fill(255);
        for n in [1, 2, MAX_RANGE - 1, MAX_RANGE] {
            assert_eq!(nacre_codec::exam::pick(lowest, n).unwrap(), 0);
            assert_eq!(
                u64::from(nacre_codec::exam::pick(highest, n).unwrap()),
                n - 1
            );
        }
    }

    #[test]
    fn draw_observer_reports_stream_index_and_range_in_order() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let job = band_job(&source, 0, 0, false);
        let trace = |first, second| {
            let mut observed = Vec::new();
            let mut streams = Streams::new(&job);
            streams.observe_draws(|draw| observed.push(draw));
            streams.pick(first, 1).unwrap();
            streams.pick(second, 1).unwrap();
            streams.distinct(1, 2, &mut [0; 2]).unwrap();
            assert!(streams.pick(1, 0).is_err());
            streams.word(1).unwrap();
            assert_eq!(streams.usage().words, 5);
            drop(streams);
            observed
        };
        let draw = |stream, index, range| Draw {
            stream,
            index,
            range,
        };
        assert_eq!(
            trace(0, 1),
            [
                draw(0, 0, Some(1)),
                draw(1, 0, Some(1)),
                draw(1, 1, Some(2)),
                draw(1, 2, Some(1)),
                draw(1, 3, None),
            ]
        );
        assert_eq!(
            &trace(1, 0)[..2],
            &[draw(1, 0, Some(1)), draw(0, 0, Some(1))]
        );
        assert_eq!(
            &trace(0, 0)[..2],
            &[draw(0, 0, Some(1)), draw(0, 1, Some(1))]
        );
    }

    #[test]
    fn prescribed_fields_cover_u_p_and_signed_extremes() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let job = band_job(&source, 4, 0, false);
        let mut streams = Streams::prescribed(
            &job,
            &[
                (0, 0, 1, 0),
                (0, 1, MAX_RANGE, u32::MAX),
                (0, 2, 6, 0),
                (0, 3, 6, 2),
                (0, 4, 6, 3),
                (0, 5, 6, 5),
                (0, 6, MAX_RANGE, 0),
                (0, 7, MAX_RANGE, u32::MAX),
                (0, 8, MAX_RANGE - 2, 0),
                (0, 9, MAX_RANGE - 2, u32::MAX - 2),
            ],
        )
        .unwrap();
        assert_eq!(streams.u(0, 1).unwrap(), 0);
        assert_eq!(streams.p(0, MAX_RANGE).unwrap(), MAX_RANGE);
        for expected in [-3, -1, 1, 3] {
            assert_eq!(streams.s(0, 3).unwrap(), expected);
        }
        for expected in [-(1 << 31), 1 << 31] {
            assert_eq!(streams.s(0, 1 << 31).unwrap(), expected);
        }
        for expected in [-i64::from(i32::MAX), i64::from(i32::MAX)] {
            assert_eq!(streams.s(0, i32::MAX as u64).unwrap(), expected);
        }
        for b in [0, (MAX_RANGE / 2) + 1, u64::MAX] {
            assert_eq!(
                streams.s(0, b),
                Err(Error::InvalidRules("generated pick range"))
            );
        }
        assert_eq!(streams.usage().words, 10);
    }

    #[test]
    fn prescribed_picks_require_valid_unique_keys_and_exact_ranges() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let job = band_job(&source, 4, 0, false);
        for picks in [&[(0, 0, 1, 1)][..], &[(0, 256, 1, 0)][..]] {
            assert!(matches!(
                Streams::prescribed(&job, picks),
                Err(Error::InvalidRules("invalid prescribed pick"))
            ));
        }
        assert!(matches!(
            Streams::prescribed(&job, &[(0, 0, 1, 0), (0, 0, 2, 1)]),
            Err(Error::InvalidRules("duplicate prescribed pick"))
        ));
        assert!(matches!(
            Streams::prescribed(&job, &[(0, 0, 0, 0)]),
            Err(Error::InvalidRules("generated pick range"))
        ));

        let mut streams = Streams::prescribed(&job, &[(1, 0, 2, 1), (0, 0, 1, 0)]).unwrap();
        assert_eq!(
            streams.word(0),
            Err(Error::InvalidRules("prescribed picks supply no words"))
        );
        assert_eq!(
            streams.pick(0, 2),
            Err(Error::InvalidRules("prescribed pick range mismatch"))
        );
        assert_eq!(
            streams.pick(2, 1),
            Err(Error::InvalidRules("missing prescribed pick"))
        );
        assert_eq!(streams.usage(), DrawUsage::default());
        assert_eq!(streams.pick(0, 1).unwrap(), 0);
        assert_eq!(streams.pick(1, 2).unwrap(), 1);
        assert_eq!(
            streams.pick(1, 2),
            Err(Error::InvalidRules("missing prescribed pick"))
        );
        assert_eq!(streams.usage().words, 2);
    }

    #[test]
    fn distinct_draws_restart_identity_and_include_the_last_self_swap() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let job = band_job(&source, 4, 0, false);
        let mut streams = Streams::prescribed(
            &job,
            &[
                (0, 0, 4, 3),
                (0, 1, 3, 2),
                (0, 2, 2, 1),
                (0, 3, 1, 0),
                (0, 4, 4, 0),
                (0, 5, 3, 0),
            ],
        )
        .unwrap();
        let mut full = [0; 4];
        streams.distinct(0, 4, &mut full).unwrap();
        assert_eq!(full, [3, 0, 1, 2]);
        assert_eq!(streams.usage().words, 4);
        assert_eq!(streams.usage().swap_entries, 4);

        let mut partial = [0; 2];
        streams.distinct(0, 4, &mut partial).unwrap();
        assert_eq!(partial, [0, 1]);
        assert_eq!(streams.usage().words, 6);
        assert_eq!(streams.usage().swap_entries, 4);
    }

    #[test]
    fn distinct_checks_length_and_allows_the_largest_population() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let job = band_job(&source, 0, 0, false);
        let mut streams =
            Streams::prescribed(&job, &[(0, 0, MAX_RANGE, u32::MAX), (0, 1, 2, 1)]).unwrap();
        assert_eq!(
            streams.distinct(0, 2, &mut [0; 3]),
            Err(Error::InvalidRules("generated distinct count"))
        );
        streams.distinct(0, 2, &mut []).unwrap();
        assert_eq!(streams.usage(), DrawUsage::default());

        let mut out = [0];
        streams.distinct(0, MAX_RANGE, &mut out).unwrap();
        assert_eq!(out, [u32::MAX]);
        streams.distinct(0, 2, &mut out).unwrap();
        assert_eq!(out, [1]);
        assert_eq!(streams.usage().words, 2);
        assert_eq!(streams.usage().swap_entries, 2);
    }

    #[test]
    fn job_word_and_script_limits_for_both_family_groups() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);

        for (family, limit) in [(0, 1 << 17), (4, 256)] {
            let job = band_job(&source, family, 0, false);
            let mut scripts: Vec<_> = (0..=limit).map(|j| (0, j, 1, 0)).collect();
            for len in [limit - 1, limit] {
                assert!(Streams::prescribed(&job, &scripts[..len as usize]).is_ok());
            }
            scripts[limit as usize] = (1, 0, 1, 0);
            assert!(matches!(
                Streams::prescribed(&job, &scripts),
                Err(Error::InvalidRules("generated word limit"))
            ));

            let mut streams = Streams::new(&job);
            streams.usage.words = limit - 1;
            let mut out = [u32::MAX; 2];
            assert_eq!(
                streams.distinct(0, 2, &mut out),
                Err(Error::InvalidRules("generated word limit"))
            );
            assert_eq!(out, [u32::MAX; 2]);
            assert_eq!(streams.usage().words, limit - 1);
            assert_eq!(streams.pick(0, 1).unwrap(), 0);
            assert_eq!(streams.usage().words, limit);
            assert_eq!(
                streams.pick(1, 1),
                Err(Error::InvalidRules("generated word limit"))
            );
            streams.usage.words = limit + 1;
            assert_eq!(
                streams.distinct(0, 1, &mut []),
                Err(Error::InvalidRules("generated word limit"))
            );
            assert_eq!(streams.indices[0], 1);
            assert_eq!(streams.indices[1], 0);
        }
    }

    #[test]
    fn sparse_entry_limits_for_both_family_groups() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);

        for (family, limit) in [(0, 1u32 << 17), (4, 256)] {
            let job = band_job(&source, family, 0, false);
            for entries in [limit - 1, limit, limit + 1] {
                // Pick disjoint partners in the upper half of the population.
                // For an odd entry count, steps 0 and 1 share a partner.
                let count = entries.div_ceil(2);
                let shared = u32::from(entries % 2 != 0);
                let scripts: Vec<_> = (0..count)
                    .map(|j| {
                        let partner = count + j.saturating_sub(shared);
                        (0, j, MAX_RANGE - u64::from(j), partner - j)
                    })
                    .collect();
                let mut streams = Streams::prescribed(&job, &scripts).unwrap();
                let mut out = vec![u32::MAX; count as usize];
                let result = streams.distinct(0, MAX_RANGE, &mut out);
                assert_eq!(streams.usage().words, count);
                if entries <= limit {
                    result.unwrap();
                    assert_eq!(streams.usage().swap_entries, entries as usize);
                    assert_ne!(out[count as usize - 1], u32::MAX);
                } else {
                    assert_eq!(
                        result,
                        Err(Error::InvalidRules("generated swap entry limit"))
                    );
                    assert_eq!(streams.usage().swap_entries, limit as usize - 1);
                    assert_eq!(out[count as usize - 1], u32::MAX);
                }
            }

            let mut streams = Streams::new(&job);
            streams.usage.swap_entries = limit as usize + 1;
            assert_eq!(
                streams.distinct(0, 1, &mut [0]),
                Err(Error::InvalidRules("generated swap entry limit"))
            );
            assert_eq!(streams.usage().words, 0);
        }
    }

    #[test]
    fn retrieval_at_maximum_factor_measures_words_and_sparse_entries() {
        let source = shadow_jobs(&shadow_registry(), 2, 7);
        let job = band_job(&source, 3, 7, false);
        assert_eq!(job.resolved().factor, 126);
        let records = 512 * usize::from(job.resolved().factor) - 1;
        let mut ids = vec![0; records];
        let mut streams = Streams::new(&job);
        streams.distinct(0, 9_000_000, &mut ids).unwrap();
        for _ in 0..records {
            streams.pick(1, 9_000_000).unwrap();
        }
        let target_range = 64 * u64::from(job.resolved().factor);
        let target = streams.pick(2, target_range).unwrap();
        assert!(u64::from(target) < target_range);
        ids.sort_unstable();
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(streams.usage().words, 129_023);
        assert!(streams.usage().swap_entries <= 129_022);
        eprintln!("maximum-factor retrieval: {:?}", streams.usage());
        for _ in streams.usage().words..WorkLimits::for_family(3).words {
            streams.pick(2, 1).unwrap();
        }
        assert_eq!(
            streams.pick(2, 1),
            Err(Error::InvalidRules("generated word limit"))
        );
        assert_eq!(streams.usage().words, 131_072);

        for target in [0, 8_063] {
            let mut streams = Streams::prescribed(&job, &[(2, 0, target_range, target)]).unwrap();
            assert_eq!(streams.pick(2, target_range).unwrap(), target);
            assert_eq!(streams.usage().words, 1);
        }

        // 05's worst case: each of the 64,511 steps touches two new slots.
        let count = u32::try_from(records).unwrap();
        let picks: Vec<_> = (0..count)
            .map(|step| (0, step, 9_000_000 - u64::from(step), count))
            .collect();
        let mut streams = Streams::prescribed(&job, &picks).unwrap();
        streams.distinct(0, 9_000_000, &mut ids).unwrap();
        assert_eq!(streams.usage().swap_entries, 129_022);
    }
}
