//! Allowance for a synchronous CUDA operation, shared by its body and head streams.

use std::cell::RefCell;

use nacre_scorer::allowance::{Attempt, DeviceCall, Hold, Outcome};
#[cfg(test)]
use nacre_scorer::allowance::{Meter, Phase, Placement};

use super::Result;

#[cfg_attr(
    test,
    allow(
        clippy::large_enum_variant,
        reason = "The live hold stays inline in thread-local storage"
    )
)]
enum Budget {
    Reserved(Hold),
    #[cfg(test)]
    Measure(Meter, Phase, Placement),
}

thread_local! {
    static ACTIVE: RefCell<Option<Budget>> = const { RefCell::new(None) };
    static PENDING: RefCell<Option<Vec<Attempt>>> = const { RefCell::new(None) };
}

fn with_budget<T>(budget: Budget, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<Budget>);
    impl Drop for Restore {
        fn drop(&mut self) {
            ACTIVE.set(self.0.take());
        }
    }

    let _restore = Restore(ACTIVE.replace(Some(budget)));
    run()
}

pub(crate) fn admitted<T>(hold: Hold, run: impl FnOnce() -> T) -> T {
    with_budget(Budget::Reserved(hold), run)
}

pub(super) fn submission<T>(run: impl FnOnce() -> T) -> (T, Vec<Attempt>) {
    if !ACTIVE.with_borrow(Option::is_some) {
        return (run(), Vec::new());
    }

    struct Restore(Option<Vec<Attempt>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            PENDING.set(self.0.take());
        }
    }

    let _restore = Restore(PENDING.replace(Some(Vec::new())));
    let result = run();
    (result, PENDING.take().unwrap())
}

#[cfg(test)]
pub(crate) fn measure<T>(
    meter: &Meter,
    phase: Phase,
    placement: Placement,
    run: impl FnOnce() -> T,
) -> T {
    with_budget(Budget::Measure(meter.clone(), phase, placement), run)
}

pub(super) fn issue(call: DeviceCall) -> Result<Option<Attempt>> {
    ACTIVE.with_borrow_mut(|budget| match budget {
        None => Ok(None),
        Some(Budget::Reserved(hold)) => Ok(Some(hold.issue(call)?)),
        #[cfg(test)]
        Some(Budget::Measure(meter, phase, placement)) => Ok(Some(
            meter
                .reserve(call.demand(), *phase, *placement)?
                .issue(call)?,
        )),
    })
}

pub(super) fn finish(attempt: Option<Attempt>, succeeded: bool) {
    if let Some(attempt) = attempt {
        attempt.finish(if succeeded {
            Outcome::Completed
        } else {
            Outcome::Failed
        });
    }
}

pub(super) fn call<T>(call: DeviceCall, run: impl FnOnce() -> Result<T>) -> Result<T> {
    PENDING.with_borrow_mut(|pending| {
        if let Some(pending) = pending {
            pending
                .try_reserve(1)
                .map_err(|_| nacre_scorer::Error::Allocation("CUDA pending call accounting"))?;
        }
        Ok::<(), super::CudaError>(())
    })?;
    let attempt = issue(call)?;
    let result = run();
    match (attempt, result.is_ok()) {
        (Some(attempt), true) => {
            PENDING.with_borrow_mut(|pending| match pending {
                Some(pending) => pending.push(attempt),
                None => attempt.finish(Outcome::Completed),
            });
        }
        (attempt, succeeded) => finish(attempt, succeeded),
    }
    result
}

pub(super) fn launch<T>(run: impl FnOnce() -> Result<T>) -> Result<T> {
    call(DeviceCall::Work(1), run)
}
