use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::{Rc, Weak};

use super::*;
use crate::CudaError;

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Enqueue(usize, &'static str),
    WaitFailed,
    WaitPanicked,
    Completed(usize),
    Released(usize),
    ReleasedWhilePending(usize),
}

#[derive(Default)]
struct Trace {
    pending: Option<usize>,
    events: Vec<Event>,
}

/// The double defers completion until Wait::wait. The drop log catches
/// premature release without actually dereferencing a dangling pointer.
struct Host<'a> {
    trace: &'a RefCell<Trace>,
    id: usize,
    readback: Readback,
}

impl Host<'_> {
    fn enqueue(&self, stage: &'static str) {
        let mut trace = self.trace.borrow_mut();
        assert!(trace.pending.is_none_or(|id| id == self.id));
        trace.pending = Some(self.id);
        trace.events.push(Event::Enqueue(self.id, stage));
    }
}

impl Drop for Host<'_> {
    fn drop(&mut self) {
        let mut trace = self.trace.borrow_mut();
        let event = if trace.pending == Some(self.id) {
            Event::ReleasedWhilePending(self.id)
        } else {
            Event::Released(self.id)
        };
        trace.events.push(event);
    }
}

fn host(trace: &RefCell<Trace>, id: usize) -> Host<'_> {
    Host {
        trace,
        id,
        readback: Readback::default(),
    }
}

#[derive(Clone, Copy)]
enum Outcome {
    Complete,
    Fail,
    Panic,
}

struct DeferredWait<'a> {
    trace: &'a RefCell<Trace>,
    outcomes: VecDeque<Outcome>,
}

impl Wait for DeferredWait<'_> {
    fn wait(&mut self) -> Result<()> {
        let mut trace = self.trace.borrow_mut();
        match self.outcomes.pop_front().unwrap_or(Outcome::Complete) {
            Outcome::Complete => {
                let id = trace.pending.take().expect("no outstanding transfer");
                trace.events.push(Event::Completed(id));
                Ok(())
            }
            Outcome::Fail => {
                trace.events.push(Event::WaitFailed);
                Err(Error::Projection("injected wait failure").into())
            }
            Outcome::Panic => {
                trace.events.push(Event::WaitPanicked);
                panic!("injected wait panic")
            }
        }
    }
}

fn transfers<'a>(
    trace: &'a RefCell<Trace>,
    outcomes: &[Outcome],
) -> Transfers<Host<'a>, DeferredWait<'a>> {
    Transfers::new(DeferredWait {
        trace,
        outcomes: outcomes.iter().copied().collect(),
    })
}

fn fake_copy<T: Copy + std::fmt::Debug + PartialEq>(
    destination: &mut [T],
    sentinel: T,
    source: &[T],
) {
    assert!(destination.iter().all(|value| *value == sentinel));
    destination[..source.len()].copy_from_slice(source);
}

#[test]
fn deferred_copy_completes_before_storage_release() {
    struct DeferredCopy<'a> {
        // The fake driver owns only a weak reference. The submission must
        // keep the destination alive until the pending writes complete.
        target: Weak<RefCell<Readback>>,
        log: &'a RefCell<Vec<&'static str>>,
    }
    impl Wait for DeferredCopy<'_> {
        fn wait(&mut self) -> Result<()> {
            let target = self
                .target
                .upgrade()
                .expect("destination released before wait");
            let mut readback = target.borrow_mut();
            fake_copy(&mut readback.values, i32::MIN, &[ACTIVATION_MAX, 0]);
            fake_copy(&mut readback.clamped, u8::MAX, &[1, 0]);
            self.log.borrow_mut().push("completion");
            Ok(())
        }
    }
    struct LoggedReadback<'a> {
        target: Rc<RefCell<Readback>>,
        log: &'a RefCell<Vec<&'static str>>,
    }
    impl Drop for LoggedReadback<'_> {
        fn drop(&mut self) {
            self.log.borrow_mut().push("release");
        }
    }

    let log = RefCell::new(Vec::new());
    let mut readback = Readback::default();
    readback.prepare(2).unwrap();
    let target = Rc::new(RefCell::new(readback));
    let mut transfers = Transfers::new(DeferredCopy {
        target: Rc::downgrade(&target),
        log: &log,
    });
    let completed = transfers
        .submit(LoggedReadback { target, log: &log }, |host| {
            assert_eq!(host.target.borrow().values, [i32::MIN; 2]);
            log.borrow_mut().push("enqueue");
            Ok(())
        })
        .unwrap();
    assert_eq!(*log.borrow(), ["enqueue", "completion"]);
    let outputs = completed.target.borrow().outputs(2, 1).unwrap();
    assert_eq!(outputs[0].values, [ACTIVATION_MAX, 0]);
    assert_eq!(outputs[0].saturations, 1);
    drop(completed);
    assert_eq!(*log.borrow(), ["enqueue", "completion", "release"]);
}

#[test]
fn initialized_active_slices_across_large_small_large_transfers() {
    let trace = RefCell::new(Trace::default());
    let mut transfers = transfers(&trace, &[]);
    let mut readback = Readback::default();
    let rows = 3;
    for (id, tokens) in [64, 1, 67].into_iter().enumerate() {
        let count = rows * tokens;
        let capacities = (readback.values.capacity(), readback.clamped.capacity());
        readback.prepare(count).unwrap();
        if tokens == 1 {
            assert_eq!(readback.values.capacity(), capacities.0);
            assert_eq!(readback.clamped.capacity(), capacities.1);
        }
        let values = vec![id as i32; count];
        let flags = vec![0; count];
        let mut completed = transfers
            .submit(
                Host {
                    trace: &trace,
                    id,
                    readback,
                },
                |host| {
                    assert_eq!(host.readback.values.len(), count);
                    assert_eq!(host.readback.clamped.len(), count);
                    host.enqueue("values copy");
                    fake_copy(&mut host.readback.values, i32::MIN, &values);
                    host.enqueue("flags copy");
                    fake_copy(&mut host.readback.clamped, u8::MAX, &flags);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(trace.borrow().events.last(), Some(&Event::Completed(id)));
        let results = completed.readback.outputs(rows, tokens).unwrap();
        assert_eq!(results.len(), tokens);
        for output in results {
            assert_eq!(output.values, vec![id as i32; rows]);
            assert_eq!(output.saturations, 0);
        }
        readback = std::mem::take(&mut completed.readback);
        drop(completed);
        assert_eq!(trace.borrow().events.last(), Some(&Event::Released(id)));
    }
}

#[test]
fn skipped_short_and_failed_copy_never_publish_stale_results() {
    let mut readback = Readback::default();
    readback.prepare(64).unwrap();
    fake_copy(&mut readback.values, i32::MIN, &[1; 64]);
    fake_copy(&mut readback.clamped, u8::MAX, &[0; 64]);
    assert!(readback.outputs(1, 64).is_ok());

    // Reuse initialized storage, even if a copy is skipped entirely or
    // only writes a prefix. A plausible previous result cannot escape.
    readback.prepare(64).unwrap();
    fake_copy(&mut readback.values, i32::MIN, &[0; 64]);
    assert!(readback.outputs(1, 64).is_err());
    readback.prepare(64).unwrap();
    fake_copy(&mut readback.values, i32::MIN, &[0; 63]);
    fake_copy(&mut readback.clamped, u8::MAX, &[0; 64]);
    assert!(readback.outputs(1, 64).is_err());
    readback.prepare(64).unwrap();
    fake_copy(&mut readback.values, i32::MIN, &[0; 64]);
    fake_copy(&mut readback.clamped, u8::MAX, &[0; 63]);
    assert!(readback.outputs(1, 64).is_err());

    let trace = RefCell::new(Trace::default());
    let mut transfers = transfers(&trace, &[]);
    readback.prepare(64).unwrap();
    let failed = transfers.submit(
        Host {
            trace: &trace,
            id: 1,
            readback,
        },
        |host| {
            host.enqueue("values copy");
            fake_copy(&mut host.readback.values, i32::MIN, &[3; 7]);
            Err(Error::Projection("fake copy failed").into())
        },
    );
    assert!(failed.is_err());
    assert_eq!(
        trace.borrow().events[1..],
        [Event::Completed(1), Event::Released(1)]
    );

    // A successful shorter request after failure has a fresh active prefix.
    let mut next = host(&trace, 2);
    next.readback.prepare(1).unwrap();
    let completed = transfers
        .submit(next, |host| {
            host.enqueue("values copy");
            fake_copy(&mut host.readback.values, i32::MIN, &[-7]);
            host.enqueue("flags copy");
            fake_copy(&mut host.readback.clamped, u8::MAX, &[0]);
            Ok(())
        })
        .unwrap();
    assert_eq!(completed.readback.outputs(1, 1).unwrap()[0].values, [-7]);
}

#[test]
fn staging_allocation_failure_is_recoverable() {
    let mut readback = Readback::default();
    let error = readback.prepare(usize::MAX).unwrap_err();
    assert_eq!(error.error, Error::Allocation("CUDA readback values"));
    let error = initialize(
        &mut readback.clamped,
        usize::MAX,
        u8::MAX,
        "CUDA readback flags",
    )
    .unwrap_err();
    assert_eq!(error.error, Error::Allocation("CUDA readback flags"));
    readback.prepare(1).unwrap();
    assert_eq!(readback.values, [i32::MIN]);
    assert_eq!(readback.clamped, [u8::MAX]);
}

const MATRIX_STEPS: &[&str] = &["matrix codes copy", "matrix scales copy"];
const PROJECT_STEPS: &[&str] = &[
    "input codes copy",
    "input scales copy",
    "kernel launch",
    "post-launch event record",
    "values copy",
    "flags copy",
];

fn enqueue_until_failure(
    host: &Host<'_>,
    steps: &[&'static str],
    fail: &'static str,
) -> Result<()> {
    for &stage in steps {
        host.enqueue(stage);
        if stage == fail {
            return Err(CudaError::diagnostic(stage, "original failure".into()));
        }
    }
    Ok(())
}

#[test]
fn every_enqueue_failure_waits_before_releasing() {
    for (steps, failures) in [
        (MATRIX_STEPS, &MATRIX_STEPS[1..]),
        (PROJECT_STEPS, &PROJECT_STEPS[1..]),
    ] {
        for &fail in failures {
            let trace = RefCell::new(Trace::default());
            let mut transfers = transfers(&trace, &[]);
            let error = transfers
                .submit(host(&trace, 1), |host| {
                    enqueue_until_failure(host, steps, fail)
                })
                .err()
                .unwrap();
            assert_eq!(error.error, Error::Projection(fail));
            assert_eq!(error.detail.as_deref(), Some("original failure"));
            assert!(
                trace
                    .borrow()
                    .events
                    .ends_with(&[Event::Completed(1), Event::Released(1)])
            );
            assert!(transfers.ready().is_ok());
            let next = transfers
                .submit(host(&trace, 2), |host| {
                    host.enqueue("next copy");
                    Ok(())
                })
                .unwrap();
            drop(next);
            assert!(
                trace
                    .borrow()
                    .events
                    .ends_with(&[Event::Completed(2), Event::Released(2)])
            );
        }
    }
}

#[test]
fn submission_wait_stats_include_failed_attempt() {
    let trace = RefCell::new(Trace::default());
    let mut transfers = transfers(&trace, &[Outcome::Complete, Outcome::Fail]);
    for (id, should_complete) in [(1, true), (2, false)] {
        let result = transfers.submit(host(&trace, id), |host| {
            host.enqueue("values copy");
            Ok(())
        });
        assert_eq!(result.is_ok(), should_complete);
        assert_eq!(transfers.take_wait_stats().0, 1);
    }
    assert!(
        transfers
            .submit(host(&trace, 3), |_| panic!("quarantined queue reused"))
            .is_err()
    );
    assert_eq!(transfers.take_wait_stats(), (0, Duration::ZERO));
}

#[test]
fn wait_failure_quarantines_even_if_second_wait_completes() {
    let trace = RefCell::new(Trace::default());
    let mut transfers = transfers(&trace, &[Outcome::Fail, Outcome::Complete]);
    let error = transfers
        .submit(host(&trace, 1), |host| {
            host.enqueue("values copy");
            host.enqueue("flags copy");
            Ok(())
        })
        .err()
        .unwrap();
    assert_eq!(error.error, Error::Projection("injected wait failure"));
    assert!(transfers.ready().is_err());
    assert_eq!(trace.borrow().pending, Some(1));
    assert!(
        transfers
            .submit(host(&trace, 2), |_| panic!("quarantined queue reused"))
            .is_err()
    );
    assert_eq!(trace.borrow().events.last(), Some(&Event::Released(2)));
    assert!(!trace.borrow().events.contains(&Event::Released(1)));
    drop(transfers);
    assert!(
        trace
            .borrow()
            .events
            .ends_with(&[Event::Completed(1), Event::Released(1)])
    );
}

#[test]
fn repeated_wait_failure_retains_storage_and_preserves_original_error() {
    let trace = RefCell::new(Trace::default());
    let mut transfers = transfers(&trace, &[Outcome::Fail, Outcome::Fail]);
    // There are no owned heap allocations in this drop probe, so Miri can
    // exercise the deliberate retention path without leaking an allocation.
    let error = transfers
        .submit(host(&trace, 1), |host| {
            enqueue_until_failure(host, PROJECT_STEPS, "flags copy")
        })
        .err()
        .unwrap();
    assert_eq!(error.error, Error::Projection("flags copy"));
    assert_eq!(error.detail.as_deref(), Some("original failure"));
    assert!(transfers.ready().is_err());
    drop(transfers);
    let trace = trace.borrow();
    assert_eq!(trace.pending, Some(1));
    assert!(
        trace
            .events
            .ends_with(&[Event::WaitFailed, Event::WaitFailed])
    );
    assert!(!trace.events.contains(&Event::Released(1)));
    assert!(!trace.events.contains(&Event::ReleasedWhilePending(1)));
}

#[test]
fn unwind_keeps_staging_until_completion_or_quarantine() {
    for outcome in [Outcome::Complete, Outcome::Fail, Outcome::Panic] {
        let trace = RefCell::new(Trace::default());
        let mut transfers = transfers(&trace, &[outcome, Outcome::Complete]);
        let unwind = catch_unwind(AssertUnwindSafe(|| {
            let _ = transfers.submit(host(&trace, 1), |host| {
                host.enqueue("pending copy");
                panic!("original submission panic");
            });
        }));
        assert_eq!(
            unwind.unwrap_err().downcast_ref::<&str>(),
            Some(&"original submission panic")
        );
        if matches!(outcome, Outcome::Complete) {
            assert!(transfers.ready().is_ok());
            assert!(
                trace
                    .borrow()
                    .events
                    .ends_with(&[Event::Completed(1), Event::Released(1)])
            );
        } else {
            assert!(transfers.ready().is_err());
            assert_eq!(trace.borrow().pending, Some(1));
            assert!(!trace.borrow().events.contains(&Event::Released(1)));
        }
        drop(transfers);
        assert!(
            trace
                .borrow()
                .events
                .ends_with(&[Event::Completed(1), Event::Released(1)])
        );
    }
}

#[test]
fn checked_outputs_validate_every_value_flag_pair() {
    let l = ACTIVATION_MAX;
    for (values, flags) in [
        ([l, 0], [0, 1]),
        ([l, l], [2, 0]),
        ([l + 1, 0], [0, 0]),
        ([-l - 1, 0], [0, 0]),
        ([i32::MIN, 0], [0, 0]),
        ([0, 0], [255, 0]),
    ] {
        assert_eq!(
            checked_outputs(&values, &flags, 2, 1).unwrap_err().error,
            Error::Projection("invalid CUDA output")
        );
    }
    let values = [l, -l, l, -l, l - 1, 0, -l + 1, 0];
    let flags = [0, 1, 1, 0, 0, 0, 0, 0];
    let outputs = checked_outputs(&values, &flags, 4, 2).unwrap();
    assert_eq!(outputs[0].values, values[..4]);
    assert_eq!(outputs[0].saturations, 2);
    assert_eq!(outputs[1].values, values[4..]);
    assert_eq!(outputs[1].saturations, 0);
    for (values, flags, rows, tokens) in [
        (&values[..], &flags[..7], 4, 2),
        (&values[..7], &flags[..], 4, 2),
        (&values[..7], &flags[..7], 4, 2),
        (&values[..], &flags[..], 4, 3),
        (&values[..], &flags[..], 0, 2),
        (&values[..], &flags[..], usize::MAX, 2),
    ] {
        assert!(checked_outputs(values, flags, rows, tokens).is_err());
    }
}

#[test]
fn paired_readback_checks_both_ranges_and_ignores_only_padding() {
    let mut readback = Readback::default();
    readback.prepare_pair(6).unwrap();
    readback.values.copy_from_slice(&[
        ACTIVATION_MAX,
        7,
        8,
        -ACTIVATION_MAX,
        9,
        10,
        i32::from_ne_bytes([1, 0, 0, 1]),
        i32::from_ne_bytes([0, 0, 0xff, 0xff]),
    ]);
    let [first, second] = readback.pair_outputs([1, 2], 2).unwrap();
    assert_eq!(first[0].values, [ACTIVATION_MAX]);
    assert_eq!(first[0].saturations, 1);
    assert_eq!(first[1].values, [7]);
    assert_eq!(first[1].saturations, 0);
    assert_eq!(second[0].values, [8, -ACTIVATION_MAX]);
    assert_eq!(second[0].saturations, 1);
    assert_eq!(second[1].values, [9, 10]);
    assert_eq!(second[1].saturations, 0);
    readback.values[7] = i32::from_ne_bytes([0, 0x80, 0xff, 0xff]);
    assert!(readback.pair_outputs([1, 2], 2).is_err());
    readback.prepare_pair(6).unwrap();
    assert!(readback.pair_outputs([1, 2], 2).is_err());
}

#[test]
fn ffi_avoids_allocating_copy_helpers() {
    for source in [include_str!("../../ffi.rs"), include_str!("../batch.rs")] {
        for helper in ["clone_dtoh(", "memcpy_dtov(", "clone_htod(", "memcpy_stod("] {
            assert!(!source.contains(helper), "found {helper}");
        }
    }
}
