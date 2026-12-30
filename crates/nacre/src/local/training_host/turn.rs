//! Which producer makes this node's blocks: the training producer, or a
//! host miner the page started (spec 08 §11.5). A host miner holds the
//! turn while it runs, and the training producer makes no block meanwhile.
//! A hold waits for the producer step in flight, so the two never produce
//! at once.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

#[derive(Default)]
pub(in crate::local) struct Turn {
    state: Mutex<State>,
    ended: Condvar,
}

#[derive(Default)]
struct State {
    /// Host miners that hold production. A replacing start takes its hold
    /// before the miner it replaces lets go.
    holders: usize,
    /// A training producer step runs now.
    stepping: bool,
    /// Training producer steps begun so far.
    steps: u64,
}

impl Turn {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Begin one training producer step, unless a host miner holds
    /// production. The step ends when the returned value is dropped.
    pub(in crate::local) fn step(self: &Arc<Self>) -> Option<Step> {
        let mut state = self.state();
        if state.holders > 0 {
            return None;
        }
        state.stepping = true;
        state.steps = state.steps.wrapping_add(1);
        Some(Step(Arc::clone(self)))
    }

    /// Hand production to a host miner once the producer step in flight
    /// has ended. Production returns to the training producer when the
    /// last hold is dropped.
    pub(in crate::local) fn hold(self: &Arc<Self>) -> Hold {
        let mut state = self.state();
        state.holders = state.holders.saturating_add(1);
        while state.stepping {
            state = self
                .ended
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        Hold(Arc::clone(self))
    }

    /// Whether a host miner holds production, and the producer steps
    /// begun so far.
    #[cfg(test)]
    pub(in crate::local) fn seen(&self) -> (bool, u64) {
        let state = self.state();
        (state.holders > 0, state.steps)
    }
}

/// One training producer step. Dropping it, also by unwinding, ends it.
pub(in crate::local) struct Step(Arc<Turn>);

impl Drop for Step {
    fn drop(&mut self) {
        self.0.state().stepping = false;
        self.0.ended.notify_all();
    }
}

/// A host miner's hold on production.
pub(in crate::local) struct Hold(Arc<Turn>);

impl Drop for Hold {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.holders = state.holders.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, thread, time::Duration};

    use super::*;

    /// A hold waits for the step in flight, holds every later step while
    /// it lasts, and a replacing hold keeps production with the miners.
    #[test]
    fn a_hold_waits_for_the_step_in_flight_and_holds_the_producer() {
        let turn = Arc::new(Turn::default());
        let step = turn.step().expect("a free turn steps");
        let (held, holding) = mpsc::channel();
        let waiting = Arc::clone(&turn);
        let miner = thread::spawn(move || {
            let hold = waiting.hold();
            held.send(()).unwrap();
            hold
        });
        // The hold is taken at once, and the miner waits until the step ends.
        for _ in 0..1000 {
            if turn.seen().0 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(turn.seen().0, "the hold is taken before the step ends");
        assert!(holding.recv_timeout(Duration::from_millis(200)).is_err());
        assert!(turn.step().is_none(), "no second step starts meanwhile");
        drop(step);
        holding.recv_timeout(Duration::from_secs(10)).unwrap();
        let first = miner.join().unwrap();
        assert_eq!(turn.seen(), (true, 1));
        assert!(turn.step().is_none());
        // A replacing start holds before the first miner lets go.
        let second = turn.hold();
        drop(first);
        assert!(turn.step().is_none());
        assert_eq!(turn.seen(), (true, 1));
        drop(second);
        assert_eq!(turn.seen(), (false, 1));
        let _step = turn.step().expect("the producer steps again");
        assert_eq!(turn.seen(), (false, 2));
    }
}
