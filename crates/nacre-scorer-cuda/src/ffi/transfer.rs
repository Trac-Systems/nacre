//! Host-side ownership and completion, independent of the CUDA driver.
use std::mem::ManuallyDrop;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use nacre_scorer::allowance::{Attempt, DeviceCall, Hold, Outcome};
use nacre_scorer::{Error, ProjectionOutput, arithmetic::ACTIVATION_MAX};

use super::{
    Result, budget,
    strict::{DeviceBudget, host_scratch_bytes, host_vector},
};

pub(super) trait Wait {
    /// Success must establish completion of every submitted host transfer.
    fn wait(&mut self) -> Result<()>;
}

pub(super) struct Completion<S> {
    pub(super) issue: fn(&mut S) -> Result<Attempt>,
    pub(super) finish: fn(&mut S, bool),
}

/// At most one submission may be outstanding. In particular, a failed wait
/// cannot return its staging to the caller or permit another submission.
pub(super) struct Transfers<S, W: Wait> {
    wait: W,
    wait_calls: usize,
    wait_elapsed: Duration,
    // Outside the guard's exclusive borrow, Some means a failed wait left
    // work outstanding and the backend is quarantined.
    pending: Option<S>,
    completion: Option<Completion<S>>,
}

impl<S, W: Wait> Transfers<S, W> {
    pub(super) fn new(wait: W) -> Self {
        Self {
            wait,
            wait_calls: 0,
            wait_elapsed: Duration::ZERO,
            pending: None,
            completion: None,
        }
    }

    pub(super) fn ready(&self) -> Result<()> {
        if self.pending.is_some() {
            return Err(
                Error::Projection("CUDA device quarantined after failed synchronization").into(),
            );
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn waiter(&mut self) -> &mut W {
        &mut self.wait
    }

    #[cfg(test)]
    pub(super) fn pending(&self) -> Option<&S> {
        self.pending.as_ref()
    }

    pub(super) fn take_wait_stats(&mut self) -> (usize, Duration) {
        (
            std::mem::take(&mut self.wait_calls),
            std::mem::take(&mut self.wait_elapsed),
        )
    }

    /// Install ownership before invoking code that might enqueue a copy.
    /// Even a failed enqueue may have submitted work (e.g. event recording
    /// failed after the copy/launch). Wait on every exit and preserve the
    /// original submission error if cleanup also fails.
    pub(super) fn submit(
        &mut self,
        staging: S,
        enqueue: impl FnOnce(&mut S) -> Result<()>,
    ) -> Result<S> {
        self.submit_with_completion(staging, None, enqueue)
    }

    pub(super) fn submit_with_completion(
        &mut self,
        staging: S,
        completion: Option<Completion<S>>,
        enqueue: impl FnOnce(&mut S) -> Result<()>,
    ) -> Result<S> {
        self.ready()?;
        let attempt = budget::issue(DeviceCall::Submit)?;
        self.pending = Some(staging);
        self.completion = completion;
        let mut submission = Submission(Some(self));
        let (result, pending) = budget::submission(|| {
            enqueue(submission.0.as_mut().unwrap().pending.as_mut().unwrap())
        });
        let completed = submission.finish();
        if completed.is_ok() {
            for attempt in pending {
                attempt.finish(Outcome::Completed);
            }
        }
        budget::finish(attempt, result.is_ok() && completed.is_ok());
        result.and(completed)
    }
}

fn wait_with_account<S>(
    staging: &mut S,
    completion: Option<&Completion<S>>,
    wait: impl FnOnce() -> Result<()>,
) -> (Result<()>, Result<()>) {
    // Strict transfers need a staging-owned credit before calling the waiter.
    let attempt = match completion.map(|hook| (hook.issue)(staging)).transpose() {
        Ok(attempt) => attempt,
        Err(error) => {
            (completion.unwrap().finish)(staging, false);
            return (Err(error), Ok(()));
        }
    };
    // The operation-scoped path still drains submitted work if its accounting fails.
    let budget_attempt = budget::issue(DeviceCall::Wait);
    let result = wait();
    if let Some(hook) = completion {
        (hook.finish)(staging, result.is_ok());
    }
    budget::finish(attempt, result.is_ok());
    let accounted = budget_attempt.map(|attempt| budget::finish(attempt, result.is_ok()));
    (result, accounted)
}

/// Guard the interval between taking ownership and proving completion,
/// including unwinding from an enqueue or a driver call.
struct Submission<'a, S, W: Wait>(Option<&'a mut Transfers<S, W>>);

impl<S, W: Wait> Submission<'_, S, W> {
    fn finish(&mut self) -> Result<S> {
        let transfers = self.0.take().unwrap();
        let (completed, accounted) = wait_with_account(
            transfers.pending.as_mut().unwrap(),
            transfers.completion.as_ref(),
            || {
                transfers.wait_calls += 1;
                let started = Instant::now();
                let result = wait_for_completion(&mut transfers.wait);
                transfers.wait_elapsed += started.elapsed();
                result
            },
        );
        completed?;
        transfers.completion = None;
        let staging = transfers.pending.take().unwrap();
        accounted.map(|()| staging)
    }
}

impl<S, W: Wait> Drop for Submission<'_, S, W> {
    fn drop(&mut self) {
        if self.0.is_some() {
            // Unwinding must also keep host storage alive. A failed cleanup
            // leaves it in the quarantine even though no error can be returned.
            let _ = self.finish();
        }
    }
}

fn wait_for_completion(wait: &mut impl Wait) -> Result<()> {
    // Dynamic CUDA calls can panic. Contain a panic in the cleanup wait so
    // it cannot escape the submission guard during another unwind.
    match catch_unwind(AssertUnwindSafe(|| wait.wait())) {
        Ok(result) => result,
        Err(payload) => {
            // Even a panic payload with a panicking destructor must not
            // interfere with the lifetime of the quarantined host memory.
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                std::mem::forget(payload);
            }
            Err(Error::Projection("CUDA synchronization panicked").into())
        }
    }
}

impl<S, W: Wait> Drop for Transfers<S, W> {
    fn drop(&mut self) {
        if let Some(staging) = self.pending.take() {
            // Keep the stream alive through a second completion attempt.
            // Destruction of a CUDA stream or release of a shared primary
            // context is not itself proof of completion. If the retry fails,
            // deliberately retain this one outstanding host allocation set
            // for the process lifetime, even if teardown itself unwinds.
            let mut staging = ManuallyDrop::new(staging);
            if wait_with_account(&mut *staging, self.completion.as_ref(), || {
                wait_for_completion(&mut self.wait)
            })
            .0
            .is_ok()
            {
                drop(ManuallyDrop::into_inner(staging));
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Readback {
    pub(super) values: Vec<i32>,
    pub(super) clamped: Vec<u8>,
    pub(super) head: Vec<u64>,
    pub(super) intermediate: Vec<u32>,
    // Drop the vectors before their holds.
    pub(super) storage: [Option<Hold>; 3],
}

impl Readback {
    /// Set exact active lengths and initialize every element, independently
    /// of retained capacity. Invalid sentinels also detect skipped/short
    /// copies which would otherwise look like a legitimate zero output.
    pub(super) fn prepare(&mut self, count: usize) -> Result<()> {
        initialize(&mut self.values, count, i32::MIN, "CUDA readback values")?;
        initialize(&mut self.clamped, count, u8::MAX, "CUDA readback flags")?;
        Ok(())
    }

    pub(super) fn prepare_activation(
        &mut self,
        count: usize,
        intermediate: usize,
        output_bytes: u128,
        budget: Option<&DeviceBudget>,
    ) -> Result<Option<Hold>> {
        let Some(budget) = budget else {
            self.prepare(count)?;
            initialize(
                &mut self.intermediate,
                intermediate,
                u32::MAX,
                "CUDA intermediate counts",
            )?;
            return Ok(None);
        };
        // Claim the copied result alongside the readback before preparing
        // either. The caller owns the returned projection after conversion.
        let output = budget.host_scratch(output_bytes)?;
        let values = readback_growth::<i32>(self.values.capacity(), count, budget)?;
        let flags = readback_growth::<u8>(self.clamped.capacity(), count, budget)?;
        let counts = readback_growth::<u32>(self.intermediate.capacity(), intermediate, budget)?;
        init_metered(
            &mut self.values,
            &mut self.storage[0],
            values,
            count,
            i32::MIN,
        )?;
        init_metered(
            &mut self.clamped,
            &mut self.storage[1],
            flags,
            count,
            u8::MAX,
        )?;
        init_metered(
            &mut self.intermediate,
            &mut self.storage[2],
            counts,
            intermediate,
            u32::MAX,
        )?;
        Ok(Some(output))
    }

    pub(super) fn quarantine(&mut self) {
        for hold in self.storage.iter_mut().flatten() {
            hold.quarantine();
        }
    }

    pub(super) fn outputs(&self, rows: usize, tokens: usize) -> Result<Vec<ProjectionOutput>> {
        checked_outputs(&self.values, &self.clamped, rows, tokens)
    }

    pub(super) fn prepare_pair(&mut self, count: usize) -> Result<()> {
        initialize(
            &mut self.values,
            count + count.div_ceil(size_of::<i32>()),
            i32::MIN,
            "CUDA pair readback",
        )?;
        initialize(
            &mut self.clamped,
            count,
            u8::MAX,
            "CUDA pair readback flags",
        )
    }

    pub(super) fn pair_outputs(
        &mut self,
        rows: [usize; 2],
        tokens: usize,
    ) -> Result<[Vec<ProjectionOutput>; 2]> {
        let split = rows[0] * tokens;
        let (values, packed_flags) = self.values.split_at(self.clamped.len());
        for (flags, word) in self.clamped.chunks_mut(size_of::<i32>()).zip(packed_flags) {
            flags.copy_from_slice(&word.to_ne_bytes()[..flags.len()]);
        }
        let (first_values, second_values) = values.split_at(split);
        let (first_flags, second_flags) = self.clamped.split_at(split);
        Ok([
            checked_outputs(first_values, first_flags, rows[0], tokens)?,
            checked_outputs(second_values, second_flags, rows[1], tokens)?,
        ])
    }
}

fn readback_growth<T>(
    capacity: usize,
    count: usize,
    budget: &DeviceBudget,
) -> Result<Option<Hold>> {
    if count > capacity {
        Ok(Some(budget.host_scratch(host_vector::<T>(count)?)?))
    } else {
        Ok(None)
    }
}

fn init_metered<T: Copy>(
    buffer: &mut Vec<T>,
    storage: &mut Option<Hold>,
    replacement: Option<Hold>,
    count: usize,
    sentinel: T,
) -> Result<()> {
    if let Some(mut hold) = replacement {
        let mut next = Vec::new();
        initialize(&mut next, count, sentinel, "CUDA activation readback")?;
        hold.record_allocation(host_scratch_bytes(host_vector::<T>(next.capacity())?))?;
        *buffer = next;
        *storage = Some(hold);
    } else {
        buffer.resize(count, sentinel);
        buffer.fill(sentinel);
    }
    Ok(())
}

pub(super) fn initialize<T: Copy>(
    buffer: &mut Vec<T>,
    count: usize,
    sentinel: T,
    allocation: &'static str,
) -> Result<()> {
    buffer.clear();
    buffer
        .try_reserve_exact(count)
        .map_err(|_| Error::Allocation(allocation))?;
    buffer.resize(count, sentinel);
    Ok(())
}

pub(super) fn checked_outputs(
    values: &[i32],
    clamped: &[u8],
    rows: usize,
    tokens: usize,
) -> Result<Vec<ProjectionOutput>> {
    let invalid = || Error::Projection("invalid CUDA output");
    if rows == 0 || rows.checked_mul(tokens) != Some(values.len()) || values.len() != clamped.len()
    {
        return Err(invalid().into());
    }
    for (&value, &flag) in values.iter().zip(clamped) {
        let magnitude = value.unsigned_abs();
        if magnitude > ACTIVATION_MAX as u32
            || flag > 1
            || (flag == 1 && magnitude != ACTIVATION_MAX as u32)
        {
            return Err(invalid().into());
        }
    }
    let mut results = Vec::new();
    results
        .try_reserve_exact(tokens)
        .map_err(|_| Error::Allocation("CUDA readback results"))?;
    for (values, clamped) in values.chunks_exact(rows).zip(clamped.chunks_exact(rows)) {
        let mut row = Vec::new();
        row.try_reserve_exact(rows)
            .map_err(|_| Error::Allocation("CUDA result values"))?;
        row.extend_from_slice(values);
        let saturations = clamped.iter().map(|&flag| u64::from(flag)).sum();
        results.push(ProjectionOutput {
            values: row,
            saturations,
        });
    }
    Ok(results)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[test]
fn metered_submission_refuses_unfunded_copy_and_charges_failed_wait() {
    use nacre_scorer::allowance::{
        Amounts, Cancellation, Cause, Meter, Phase, Placement, ResourceKind,
    };

    struct FailOnce(bool);
    impl Wait for FailOnce {
        fn wait(&mut self) -> Result<()> {
            if std::mem::take(&mut self.0) {
                return Err(Error::Projection("injected first wait failure").into());
            }
            Ok(())
        }
    }

    let staging = vec![0; size_of::<u64>()];
    let bytes = staging.len() as u128;
    let placement = Placement::Simulated { worker: 0 };
    let plan = Amounts::default()
        .with(ResourceKind::UploadBytes, bytes)
        .with(ResourceKind::UploadCalls, 1)
        .with(ResourceKind::Work, 1)
        .with(ResourceKind::Submissions, 1)
        .with(ResourceKind::Waits, 1);
    let unfunded = plan.with(ResourceKind::UploadBytes, 0);
    let meter = Meter::new(unfunded, Cancellation::default());
    let mut transfers = Transfers::new(FailOnce(false));
    let hold = meter.reserve(unfunded, Phase::Forward, placement).unwrap();
    let result = budget::admitted(hold, || {
        transfers.submit(staging.clone(), |_| {
            budget::call(DeviceCall::Upload(bytes), || {
                panic!("unfunded upload reached CUDA")
            })
        })
    });
    assert!(
        matches!(result, Err(error) if matches!(error.error, Error::Resource(resource)
        if resource.kind == ResourceKind::UploadBytes && resource.cause == Cause::Limit))
    );
    assert_eq!(meter.usage().attempted.get(ResourceKind::UploadBytes), 0);
    assert!(transfers.pending().is_none());

    let meter = Meter::new(plan, Cancellation::default());
    let hold = meter.reserve(plan, Phase::Forward, placement).unwrap();
    transfers.waiter().0 = true;
    let result = budget::admitted(hold, || {
        transfers.submit(staging, |_| {
            budget::call(DeviceCall::Upload(bytes), || Ok(()))?;
            budget::launch(|| Ok(()))
        })
    });
    assert_eq!(
        result.unwrap_err().error,
        Error::Projection("injected first wait failure")
    );
    assert_eq!(transfers.pending().unwrap().len(), bytes as usize);
    assert_eq!(meter.usage().attempted, plan);
    assert_eq!(meter.usage().failed.get(ResourceKind::Waits), 1);
    assert_eq!(meter.usage().uncertain.get(ResourceKind::Work), 1);
    assert_eq!(
        meter.usage().uncertain.get(ResourceKind::UploadBytes),
        bytes
    );
    assert!(
        transfers
            .submit(Vec::new(), |_| panic!("quarantined transfer"))
            .is_err()
    );
}

#[cfg(test)]
#[test]
fn accounted_wait_keeps_live_grant_until_recovery() {
    use nacre_scorer::allowance::{
        Amounts, Cancellation, DeviceCall, Hold, Meter, Phase, Placement, ResourceKind,
    };

    struct FailOnce(bool);
    impl Wait for FailOnce {
        fn wait(&mut self) -> Result<()> {
            if std::mem::take(&mut self.0) {
                return Err(Error::Projection("injected first wait failure").into());
            }
            Ok(())
        }
    }

    let bytes = Amounts::default().with(ResourceKind::DeviceBytes, 1_024);
    let grant = bytes.with(ResourceKind::Waits, 2);
    let meter = Meter::new(grant, Cancellation::default());
    let mut hold = meter
        .reserve(grant, Phase::Completion, Placement::Simulated { worker: 0 })
        .unwrap();
    hold.record_allocation(bytes).unwrap();
    let mut transfer = Transfers::new(FailOnce(true));
    let result = transfer.submit_with_completion(
        hold,
        Some(Completion {
            issue: |hold: &mut Hold| Ok(hold.issue(DeviceCall::Wait)?),
            finish: |hold, completed| {
                if !completed {
                    hold.quarantine();
                }
            },
        }),
        |_| Err(Error::Projection("injected submission failure").into()),
    );
    assert!(
        matches!(result, Err(error) if matches!(error.error, Error::Projection("injected submission failure")))
    );
    assert!(transfer.ready().is_err());
    assert_eq!(meter.usage().live, bytes);
    assert_eq!(meter.usage().quarantined, bytes);
    assert_eq!(meter.usage().failed.get(ResourceKind::Waits), 1);
    drop(transfer);
    assert_eq!(meter.usage().attempted.get(ResourceKind::Waits), 2);
    assert_eq!(meter.usage().completed.get(ResourceKind::Waits), 1);
    assert_eq!(meter.usage().live, Amounts::default());
    assert_eq!(meter.usage().quarantined, Amounts::default());
}

#[cfg(test)]
#[test]
fn teardown_wait_requires_an_unspent_credit() {
    use nacre_scorer::allowance::{
        Amounts, Cancellation, DeviceCall, Hold, Meter, Phase, Placement, ResourceKind::Waits,
    };
    use std::{cell::Cell, rc::Rc};

    struct FailOnce(Rc<Cell<usize>>);
    impl Wait for FailOnce {
        fn wait(&mut self) -> Result<()> {
            let previous = self.0.replace(self.0.get() + 1);
            if previous == 0 {
                return Err(Error::Projection("injected first wait failure").into());
            }
            Ok(())
        }
    }

    let meter = Meter::new(Amounts::default().with(Waits, 1), Cancellation::default());
    let hold = meter
        .reserve(
            Amounts::default().with(Waits, 1),
            Phase::Forward,
            Placement::Simulated { worker: 0 },
        )
        .unwrap();
    let calls = Rc::new(Cell::new(0));
    let mut transfer = Transfers::new(FailOnce(calls.clone()));
    let result = transfer.submit_with_completion(
        hold,
        Some(Completion {
            issue: |hold: &mut Hold| Ok(hold.issue(DeviceCall::Wait)?),
            finish: |_, _| {},
        }),
        |_| Ok(()),
    );
    assert!(result.is_err());
    assert!(transfer.ready().is_err());
    drop(transfer);
    assert_eq!(meter.usage().attempted.get(Waits), 1);
    assert_eq!(calls.get(), 1);
}
