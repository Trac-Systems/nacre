//! Bench loss, closed-choice and guard execution over verified weights.

use std::{io, num::NonZeroUsize};

use nacre_scorer::{
    Error, MAX_INPUT_IDS, MAX_JOBS, Projector, QuantizedWeights, ScoredLoss, Scorer, Sequence,
};

use crate::Result;

#[path = "backend/choices.rs"]
mod choices;
pub use choices::{ChoiceColumn, ChoiceInput, ChoiceJobs, graded_choice_inputs};
#[path = "backend/guards.rs"]
mod guards;
pub use guards::{GuardColumn, GuardJob, GuardJobs, GuardRow, GuardTurn};

pub struct LossJobs<'a> {
    items: &'a [Sequence],
    jobs_per_call: usize,
    prefill_rows: usize,
}

#[derive(Debug)]
pub struct LossColumn {
    pub rows: Vec<ScoredLoss>,
    pub cpu_retry: Option<Error>,
}

impl<'a> LossJobs<'a> {
    /// Validate the whole ordered workload before preparing a projector.
    /// Each slab is a separate 03 call under both of its input bounds.
    pub fn new(
        items: &'a [Sequence],
        jobs_per_call: NonZeroUsize,
        prefill_rows: NonZeroUsize,
    ) -> nacre_scorer::Result<Self> {
        if items.is_empty() {
            return Err(Error::InvalidInput("number of score jobs"));
        }
        for item in items {
            item.validate()?;
        }
        Ok(Self {
            items,
            jobs_per_call: jobs_per_call.get().min(MAX_JOBS),
            prefill_rows: prefill_rows.get(),
        })
    }

    pub fn slabs(&self) -> impl Iterator<Item = &'a [Sequence]> {
        slabs(self.items, self.jobs_per_call, |item| item.ids.len())
    }

    /// Prepare a strict projector using the exact snapshot it will see in
    /// every call. Supplying a CPU scorer permits a whole-column local retry.
    /// The projector must surface backend-internal misses as local errors.
    pub fn score_with_projector<P: Projector>(
        &self,
        weights: QuantizedWeights,
        prepare: impl FnOnce(&QuantizedWeights) -> nacre_scorer::Result<P>,
        cpu_retry: Option<&Scorer>,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<LossColumn> {
        if let Some(cpu) = cpu_retry {
            let reference = cpu.quantized_weights();
            if reference.model_hash() != weights.model_hash()
                || reference.definitions() != weights.definitions()
            {
                return Err(Error::Projection("CPU retry snapshot differs").into());
            }
        }
        check_cancelled(&mut cancelled)?;
        let mut column = Vec::new();
        column
            .try_reserve_exact(self.items.len())
            .map_err(|_| Error::Allocation("loss column"))?;
        let attempted: Result<()> = (|| {
            let projector = prepare(&weights)?;
            let scorer = Scorer::from_quantized_with_projector(weights, projector);
            self.collect_strict(&mut column, &mut cancelled, &scorer)
        })();
        match attempted {
            Ok(()) => Ok(LossColumn {
                rows: column,
                cpu_retry: None,
            }),
            Err(error) => {
                if let Some(cpu) = cpu_retry
                    && let Some(reason) = error.downcast_ref::<Error>()
                    && reason.is_local_failure()
                {
                    column.clear();
                    self.collect(&mut column, &mut cancelled, |slab| {
                        cpu.score_prefill(slab, self.prefill_rows)
                    })?;
                    return Ok(LossColumn {
                        rows: column,
                        cpu_retry: Some(reason.clone()),
                    });
                }
                Err(error)
            }
        }
    }

    /// Run a caller-owned strict scorer and keep it available for collecting
    /// backend statistics after the loss column has completed.
    pub fn score_with_prepared<P: Projector>(
        &self,
        scorer: &Scorer<P>,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<LossColumn> {
        check_cancelled(&mut cancelled)?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(self.items.len())
            .map_err(|_| Error::Allocation("loss column"))?;
        self.collect_strict(&mut rows, &mut cancelled, scorer)?;
        Ok(LossColumn {
            rows,
            cpu_retry: None,
        })
    }

    fn collect_strict<P: Projector>(
        &self,
        column: &mut Vec<ScoredLoss>,
        cancelled: &mut impl FnMut() -> bool,
        scorer: &Scorer<P>,
    ) -> Result<()> {
        self.collect(column, cancelled, |slab| {
            let (rows, counters) = scorer.score_prefill_profiled(slab, self.prefill_rows)?;
            if counters.fallbacks != Default::default() {
                return Err(Error::Projection("checked projection used CPU fallback"));
            }
            Ok(rows)
        })
    }

    fn collect(
        &self,
        column: &mut Vec<ScoredLoss>,
        cancelled: &mut impl FnMut() -> bool,
        mut score: impl FnMut(&[Sequence]) -> nacre_scorer::Result<Vec<ScoredLoss>>,
    ) -> Result<()> {
        check_cancelled(cancelled)?;
        for slab in self.slabs() {
            let rows = score(slab)?;
            if rows.len() != slab.len() {
                return Err(Error::Projection("incomplete loss slab").into());
            }
            column.extend(rows);
            check_cancelled(cancelled)?;
        }
        Ok(())
    }
}

fn slabs<T>(
    mut remaining: &[T],
    jobs_per_call: usize,
    ids: impl Fn(&T) -> usize,
) -> impl Iterator<Item = &[T]> {
    std::iter::from_fn(move || {
        if remaining.is_empty() {
            return None;
        }
        let mut ids_left = MAX_INPUT_IDS;
        let count = remaining
            .iter()
            .take(jobs_per_call)
            .map_while(|item| {
                ids_left = ids_left.checked_sub(ids(item))?;
                Some(())
            })
            .count();
        let (slab, rest) = remaining.split_at(count);
        remaining = rest;
        Some(slab)
    })
}

fn check_cancelled(cancelled: &mut impl FnMut() -> bool) -> io::Result<()> {
    if cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "loss column cancelled",
        ));
    }
    Ok(())
}
