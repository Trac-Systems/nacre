#[cfg(not(test))]
compile_error!("NT1 fixture clock is test-only");

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// Unix milliseconds chosen by the test. Reading the clock has no side effect.
#[derive(Clone)]
pub(super) struct Clock(Arc<AtomicU64>);

impl Clock {
    pub(super) fn new(ms: u64) -> Self {
        Self(Arc::new(AtomicU64::new(ms)))
    }

    pub(super) fn now(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    pub(super) fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::Relaxed);
    }

    pub(super) fn advance(&self, ms: u64) {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |now| {
                now.checked_add(ms)
            })
            .expect("fixture clock overflow");
    }
}
