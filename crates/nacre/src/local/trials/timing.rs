//! What a running `work/check-trial` job tells its contributor about the
//! release deadline (spec 13 §1.1, CheckTiming). The job counts the rows it has
//! scored as they complete. `jobs/status` of the job and `work/release-status`
//! of its commitment show the last head height at which the opening can still
//! be released for its landing, the blocks left until then, the rows scored out
//! of the total and a finish time estimated from the rate measured so far.

use std::{collections::VecDeque, sync::Arc};

use nacre_codec::Hash;
use nacre_exam::CatalogSource;
use nacre_order::node::{Coordinator, ReadPin, RowProgress, Select};

use super::super::{codec::Value, daemon::object, manifest::schema::Code};

/// The host clock in milliseconds since the Unix epoch.
pub(in crate::local) fn clock() -> Result<u64, Code> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Code::Unavailable)?
        .as_millis()
        .try_into()
        .map_err(|_| Code::Unavailable)
}

/// The most recent check-trial jobs this process keeps timing for.
const KEPT: usize = 64;
/// Blocks behind the head that the block spacing is measured over.
const SPACING_BLOCKS: u64 = 8;

/// One check-trial job's scoring, kept while this process runs.
pub(in crate::local) struct Run {
    principal: String,
    commit: Hash,
    /// The trial's sole landing height b.
    landing: u64,
    progress: Arc<RowProgress>,
    finished_ms: Option<u64>,
}

#[derive(Default)]
pub(in crate::local) struct Runs(VecDeque<(Hash, Run)>);

impl Runs {
    /// Track the job `job`, queued to check a validated opening of `commit`
    /// that lands at `landing`. From here on it is the principal's latest check
    /// of that commitment, queued or cancelled before it scores included.
    pub(in crate::local) fn queue(
        &mut self,
        job: Hash,
        principal: &str,
        commit: Hash,
        landing: u64,
    ) {
        self.0.retain(|(id, _)| *id != job);
        if self.0.len() >= KEPT {
            self.0.pop_front();
        }
        self.0.push_back((
            job,
            Run {
                principal: principal.into(),
                commit,
                landing,
                progress: Arc::default(),
                finished_ms: None,
            },
        ));
    }

    /// The counter the scoring of `job` reports to. The entry queued with
    /// the job is reused in place; one no longer kept is tracked again.
    pub(in crate::local) fn start(
        &mut self,
        job: Hash,
        principal: &str,
        commit: Hash,
        landing: u64,
    ) -> Arc<RowProgress> {
        if let Some((_, run)) = self.0.iter().find(|(id, run)| {
            *id == job
                && run.principal == principal
                && run.commit == commit
                && run.landing == landing
        }) {
            return Arc::clone(&run.progress);
        }
        self.queue(job, principal, commit, landing);
        Arc::clone(&self.0.back().expect("just queued").1.progress)
    }

    /// The job's scoring ended at `now_ms`, with or without a decision.
    pub(in crate::local) fn finish(&mut self, job: Hash, now_ms: u64) {
        if let Some((_, run)) = self.0.iter_mut().find(|(id, _)| *id == job) {
            run.finished_ms.get_or_insert(now_ms);
        }
    }

    /// The principal's own job.
    pub(in crate::local) fn job(&self, principal: &str, job: Hash) -> Option<&Run> {
        self.0
            .iter()
            .find(|(id, run)| *id == job && run.principal == principal)
            .map(|(_, run)| run)
    }

    /// The principal's latest job on an opening of `commit`.
    pub(in crate::local) fn latest(&self, principal: &str, commit: Hash) -> Option<(Hash, &Run)> {
        self.0
            .iter()
            .rev()
            .find(|(_, run)| run.principal == principal && run.commit == commit)
            .map(|(id, run)| (*id, run))
    }
}

impl Run {
    /// The job's `CheckTiming` against `head`, the node's checked head, at
    /// `now_ms`. Times are Unix milliseconds. The release deadline's time
    /// is estimated from the mean spacing of the last blocks' header times.
    /// The finish is extrapolated only while the job runs.
    pub(in crate::local) fn value<S: CatalogSource, D: Clone>(
        &self,
        job: Hash,
        state: &str,
        node: &Coordinator<S, D>,
        head: &ReadPin<'_, D>,
        now_ms: u64,
    ) -> Result<Value, Code> {
        let height = head.at().height;
        // A release filed on head b-1 is still consumed by the producer of
        // the landing block b. After that head the attempt cannot land.
        let release_by = self.landing.checked_sub(1).ok_or(Code::Unverified)?;
        let blocks_left = release_by.saturating_sub(height);
        let time = |height: u64| -> Result<u64, Code> {
            let pin = node
                .read_on(head.snapshot(), Select::Height(height))
                .map_err(|error| super::read_code(&error))?;
            Ok(pin
                .header()
                .map_or(pin.genesis().time_ms, |header| header.time_ms))
        };
        let spaced = SPACING_BLOCKS.min(height);
        let spacing = if spaced == 0 {
            None
        } else {
            let now = time(height)?;
            let then = time(height - spaced)?;
            Some((now.saturating_sub(then) / spaced, now))
        };
        let release_by_ms = match spacing {
            Some((spacing, now)) if height <= release_by => {
                Some(now.saturating_add(spacing.saturating_mul(blocks_left)))
            }
            _ => None,
        };
        let rows = self.progress.read();
        let finish_ms = match (self.finished_ms, rows.started_ms) {
            (Some(finished), _) => Some(finished),
            (None, Some(started)) if rows.scored > 0 && state == "running" => {
                let elapsed = u128::from(now_ms.saturating_sub(started));
                let remaining = u128::from(rows.total.saturating_sub(rows.scored));
                let left = elapsed * remaining / u128::from(rows.scored);
                Some(now_ms.saturating_add(u64::try_from(left).unwrap_or(u64::MAX)))
            }
            _ => None,
        };
        let in_time = match (finish_ms, release_by_ms) {
            (Some(finish), Some(deadline)) => Some(finish <= deadline),
            _ if height > release_by && self.finished_ms.is_none() => Some(false),
            _ => None,
        };
        let number = |value: u64| Value::String(value.to_string());
        Ok(object([
            (
                "job_id",
                Value::String(blake3::Hash::from_bytes(job).to_hex().to_string()),
            ),
            ("state", Value::String(state.into())),
            ("release_by", number(release_by)),
            ("blocks_left", number(blocks_left)),
            ("release_by_ms", release_by_ms.map_or(Value::Null, number)),
            ("rows_scored", number(rows.scored)),
            ("rows_total", number(rows.total)),
            ("finish_ms", finish_ms.map_or(Value::Null, number)),
            ("in_time", in_time.map_or(Value::Null, Value::Bool)),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_keep_the_latest_job_per_commit_and_principal() {
        let mut runs = Runs::default();
        let first = runs.start([1; 32], "a", [7; 32], 18);
        runs.start([2; 32], "b", [7; 32], 18);
        runs.start([3; 32], "a", [7; 32], 18);
        assert_eq!(runs.latest("a", [7; 32]).map(|(id, _)| id), Some([3; 32]));
        assert_eq!(runs.latest("b", [7; 32]).map(|(id, _)| id), Some([2; 32]));
        assert!(runs.latest("a", [8; 32]).is_none());
        assert!(runs.job("b", [1; 32]).is_none());
        assert!(runs.job("a", [1; 32]).is_some());
        runs.finish([1; 32], 5);
        runs.finish([1; 32], 9);
        assert_eq!(runs.job("a", [1; 32]).unwrap().finished_ms, Some(5));
        assert_eq!(first.read().total, 0);
        // Starting the scoring of a queued job reuses its entry in place.
        runs.queue([4; 32], "a", [7; 32], 18);
        runs.queue([5; 32], "a", [7; 32], 18);
        let started = runs.start([4; 32], "a", [7; 32], 18);
        assert!(Arc::ptr_eq(
            &started,
            &runs.job("a", [4; 32]).unwrap().progress
        ));
        assert_eq!(runs.latest("a", [7; 32]).map(|(id, _)| id), Some([5; 32]));
        for job in 10..10 + KEPT as u8 {
            runs.start([job; 32], "c", [9; 32], 18);
        }
        assert_eq!(runs.0.len(), KEPT);
        assert!(runs.job("a", [3; 32]).is_none());
    }
}
