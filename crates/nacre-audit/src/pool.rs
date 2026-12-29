//! Bounded worker pool: a fixed number of threads, a deadline for claiming
//! new items and the measured memory peak checked after every item.

use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::Instant,
};

use crate::{Limits, MemoryExceeded, Result};

/// How a pool run ended. Any error stops all workers and is returned.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    Complete,
    /// The deadline passed with this many items unclaimed.
    Time(usize),
}

/// Run `work` on every item with `limits.threads` workers and hand each
/// result to `sink` on the calling thread, in completion order.
pub(crate) fn run<I: Sync, R: Send>(
    items: &[I],
    limits: &Limits,
    work: impl Fn(&I) -> Result<R> + Sync,
    mut sink: impl FnMut(R) -> Result<()>,
) -> Result<Ended> {
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let finished = AtomicUsize::new(0);
    let (send, receive) = mpsc::sync_channel::<Result<R>>(limits.threads);
    let outcome = std::thread::scope(|scope| {
        for _ in 0..limits.threads.min(items.len()) {
            let send = send.clone();
            let (next, stop, work, scope_limits) = (&next, &stop, &work, &limits.scope);
            scope.spawn(move || {
                scope_limits.run(|| {
                    while !stop.load(Ordering::SeqCst) && Instant::now() < limits.deadline {
                        let index = next.fetch_add(1, Ordering::SeqCst);
                        let Some(item) = items.get(index) else {
                            break;
                        };
                        if send.send(work(item)).is_err() {
                            break;
                        }
                    }
                });
            });
        }
        drop(send);
        let mut failure = None;
        for result in receive {
            if failure.is_some() {
                continue;
            }
            let handled = result.and_then(&mut sink);
            match handled {
                Ok(()) => {
                    finished.fetch_add(1, Ordering::SeqCst);
                    if limits.over_memory() {
                        stop.store(true, Ordering::SeqCst);
                        failure = Some(Box::new(MemoryExceeded(limits.scope.peak())) as _);
                    }
                }
                Err(error) => {
                    stop.store(true, Ordering::SeqCst);
                    failure = Some(error);
                }
            }
        }
        failure.map_or(Ok(()), Err)
    });
    outcome?;
    let done = finished.load(Ordering::SeqCst);
    Ok(if done == items.len() {
        Ended::Complete
    } else {
        Ended::Time(items.len() - done)
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nacre_host::alloc::Scope;

    use super::*;

    fn limits(threads: usize, seconds: u64) -> Limits {
        Limits {
            threads,
            memory: usize::MAX,
            deadline: Instant::now() + Duration::from_secs(seconds),
            scope: Scope::new(usize::MAX),
        }
    }

    #[test]
    fn every_item_once_with_several_workers() {
        let items: Vec<u32> = (0..100).collect();
        let mut seen = Vec::new();
        let ended = run(
            &items,
            &limits(4, 60),
            |&x| Ok(x * 2),
            |y| {
                seen.push(y);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(ended, Ended::Complete);
        seen.sort_unstable();
        assert_eq!(seen, (0..100).map(|x| x * 2).collect::<Vec<_>>());
    }

    #[test]
    fn errors_stop_the_run_and_a_past_deadline_claims_nothing() {
        let items: Vec<u32> = (0..10).collect();
        let error = run(
            &items,
            &limits(2, 60),
            |&x| {
                if x == 3 {
                    Err("bad item".into())
                } else {
                    Ok(x)
                }
            },
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "bad item");
        let mut past = limits(2, 1);
        past.deadline = Instant::now();
        let ended = run(&items, &past, |&x| Ok(x), |_| Ok(())).unwrap();
        assert_eq!(ended, Ended::Time(10));
    }
}
