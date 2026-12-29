//! Staged local size requests and nested per-operation reservations
//! (12 §6; 00:258–269, 03:742–762,
//! 06:2026–2043, 12:178–209,311–317,575–622).
//!
//! An operation describes its buffers before it allocates. Each buffer is a
//! [`Use`] from one row of the memory table and is live over an inclusive
//! range of the operation's sequential phases. The operation's demand is the
//! largest sum of the buffers live together in one phase, not the total of
//! all its buffers, plus the request's own scratch. One sample of the host's
//! headroom, less every other live reservation, admits that peak and the
//! request's disk writes through the storage planner's report.
//!
//! The reservation is shared by everything the operation runs. A phase
//! starts only while it is live and only if the buffers carried into it fit
//! that phase's plan, so a buffer must be released at its last use. Nested
//! work debits the same reservation for one use and returns the bytes when
//! the debit drops. An operation that learns a size only from what it reads
//! regrows its reservation in place before it allocates, so the ledger holds
//! one amount for it. The ledger amount returns when the reservation and its
//! last debit are gone. Unknown, short or contended local capacity is a
//! typed local wait ([`Failure::CapacityPending`]), never an invalid block.
//! A request whose sizes overflow u128 cannot fit on any host and waits too.

use std::io;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::super::capacity::{
    self, Category, FilesystemCapacity, Fit, MemoryAllowance, Plan, Report, Source,
};
use super::super::{Failure, Result};

/// One row of the memory table.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Row {
    /// Ingress, activation and reopen.
    Ingress,
    /// Row scan and production.
    Rows,
    /// Generated and stored jobs.
    Jobs,
    /// Samples, proof and filing.
    Checks,
    /// History, fork switch, snapshot and reads.
    History,
}

impl Row {
    pub(crate) const ALL: [Self; 5] = [
        Self::Ingress,
        Self::Rows,
        Self::Jobs,
        Self::Checks,
        Self::History,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Ingress => "ingress, activation and reopen",
            Self::Rows => "row scan and production",
            Self::Jobs => "jobs",
            Self::Checks => "samples, proof and filing",
            Self::History => "history, fork switch, snapshot and reads",
        }
    }

    /// The default sequential phases of an operation on this row.
    pub(crate) fn phases(self) -> &'static [&'static str] {
        match self {
            Self::Ingress => &["probe", "verify", "replay", "publish"],
            Self::Rows => &["open", "scan", "close"],
            Self::Jobs => &["load", "run", "compare"],
            Self::Checks => &["price", "select", "check", "record"],
            Self::History => &["index", "switch", "publish"],
        }
    }

    pub(crate) fn uses(self) -> impl Iterator<Item = Use> {
        Use::ALL
            .iter()
            .copied()
            .filter(move |usage| usage.row() == self)
    }
}

macro_rules! uses {
    ($($row:ident { $($name:ident => $category:ident, $label:literal;)* })*) => {
        /// A buffer kind named by the memory table. The category places it in
        /// the planner's report.
        #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub(crate) enum Use {
            $($($name,)*)*
        }

        impl Use {
            pub(crate) const ALL: &'static [Self] = &[$($(Self::$name,)*)*];

            pub(crate) fn row(self) -> Row {
                match self {
                    $($(Self::$name => Row::$row,)*)*
                }
            }

            pub(crate) fn category(self) -> Category {
                match self {
                    $($(Self::$name => Category::$category,)*)*
                }
            }

            pub(crate) fn name(self) -> &'static str {
                match self {
                    $($(Self::$name => $label,)*)*
                }
            }
        }
    };
}

uses! {
    Ingress {
        HeaderProbe => Staging, "bounded header probe";
        PagedInput => Staging, "retained seekable paged input";
        Registrations => Seals, "actual registrations";
        Transactions => Staging, "decoded transactions and edits";
        SegmentIndex => Staging, "segment index";
        PayloadIndex => Staging, "payload index";
        Catalog => StagedPools, "active and staged catalog and visits";
        Transcripts => StagedPools, "transcripts";
        LedgerClones => Ledger, "ledger and cursor clones";
        Models => CanonicalModel, "original and replacement models";
        FieldRestoration => CanonicalModel, "field restoration";
        Locks => Other, "locks";
        WorkKeys => WorkHistory, "work keys and VM";
        IngressScratch => Staging, "verification scratch";
        Publication => Staging, "publication";
    }
    Rows {
        CurrentComparison => ItemChecks, "current comparison reader";
        PreviousComparison => ItemChecks, "previous comparison reader";
        MerkleFrontier => ItemChecks, "Merkle frontier";
        ScoresHash => ItemChecks, "incremental Scores hash";
        ComparisonIndex => ItemChecks, "comparison offsets, endpoint IDs, work, statistics and evidence";
        PagingIndex => ItemChecks, "paging index";
        ChildHistory => Staging, "previous child output or temporary history";
    }
    Jobs {
        StoredDraw => ItemChecks, "stored draw and jobs";
        Tokenizer => CacheAndScales, "tokenizer";
        TransientJob => CacheAndScales, "transient job per active worker";
        EndpointTranscript => CacheAndScales, "input IDs, replies, IDs and decoded spans";
        Parser => CacheAndScales, "parser and exact math";
        SparseMaps => CacheAndScales, "sparse maps";
        Weights => CacheAndScales, "native model weights";
        Activations => CacheAndScales, "activations, logits, attention and recurrent cache";
        SecondScorer => CacheAndScales, "second live scorer";
    }
    Checks {
        Selection => ItemChecks, "q selection and sparse band draws";
        Journal => ItemChecks, "private journal and index runs";
        EndpointLoads => CacheAndScales, "endpoint loads";
        FullFallback => ItemChecks, "full fallback";
        RowParse => ItemChecks, "all-row parsing";
        ProofBuffers => DisputeInputs, "proof frontier, path and page buffers";
        Dedup => DisputeInputs, "deduplication and queues";
        Sibling => DisputeInputs, "sibling storage, prefix rebuild and restored fields";
        TxPreflight => DisputeInputs, "transaction preflight";
        Verdict => DisputeInputs, "relay and verdict storage";
    }
    History {
        Plans => HistoricalViews, "shared Plans and registries";
        HeightRecords => Lookback, "height records and rollback deltas";
        Dependencies => Lookback, "indexed dependencies and proof knowledge";
        Observations => Lookback, "bands and observation buffers";
        Readers => Serving, "live readers";
        ImportPages => Staging, "import pages";
        OrphanScratch => Staging, "orphan scratch";
        BranchRecords => WorkHistory, "detached and attached records";
        AlternateWinners => WorkHistory, "proof-induced exclusion and alternate winners";
        PublicationJournal => WorkHistory, "publication journal";
        HeadStop => WorkHistory, "Head and Stop";
        Diagnostics => Serving, "diagnostics";
        Recovery => Staging, "recovery";
    }
}

impl Use {
    fn index(self) -> usize {
        self as usize
    }
}

const USES: usize = Use::ALL.len();
/// Phases of one operation.
pub(crate) const MAX_PHASES: usize = 16;
/// Held buffers of one request.
pub(crate) const MAX_HOLDS: usize = 256;
/// A waiting admission rechecks cancellation and the host at least this often.
const WAIT_TICK: Duration = Duration::from_millis(20);

/// A local accounting fault. The block may be valid. It is not a wait,
/// because retrying the same request cannot correct the plan.
fn misuse(reason: &'static str) -> Failure {
    Failure::StagingCapacity(reason)
}

#[derive(Clone, Copy, Debug)]
struct Hold {
    usage: Use,
    bytes: u128,
    first: usize,
    last: usize,
}

impl Hold {
    fn live(&self, phase: usize) -> bool {
        self.first <= phase && phase <= self.last
    }
}

/// The staged size request of one operation.
pub(crate) struct Request {
    row: Row,
    phases: &'static [&'static str],
    holds: Vec<Hold>,
    overflow: bool,
    disk: Plan,
}

impl Request {
    pub(crate) fn new(row: Row, phases: &'static [&'static str]) -> Result<Self> {
        if phases.is_empty() || phases.len() > MAX_PHASES {
            return Err(misuse("reservation phases"));
        }
        Ok(Self {
            row,
            phases,
            holds: Vec::new(),
            overflow: false,
            disk: Plan::default(),
        })
    }

    /// A request with the row's default phases.
    pub(crate) fn staged(row: Row) -> Self {
        Self::new(row, row.phases()).expect("row phases are bounded")
    }

    pub(crate) fn row(&self) -> Row {
        self.row
    }

    pub(crate) fn phases(&self) -> &'static [&'static str] {
        self.phases
    }

    /// One buffer live from the first through the last phase of the range.
    pub(crate) fn hold(
        &mut self,
        usage: Use,
        bytes: u128,
        phases: RangeInclusive<usize>,
    ) -> Result<&mut Self> {
        self.each(usage, bytes, 1, phases)
    }

    /// `count` equal buffers live together, such as one per worker, endpoint
    /// or page. A product that overflows u128 cannot fit.
    pub(crate) fn each(
        &mut self,
        usage: Use,
        bytes: u128,
        count: u128,
        phases: RangeInclusive<usize>,
    ) -> Result<&mut Self> {
        let (first, last) = phases.into_inner();
        if first > last || last >= self.phases.len() {
            return Err(misuse("reservation phase"));
        }
        if self.holds.len() == MAX_HOLDS {
            return Err(misuse("reservation holds"));
        }
        self.holds.try_reserve(1).map_err(|_| Failure::Pending)?;
        let bytes = match bytes.checked_mul(count) {
            Some(bytes) => bytes,
            None => {
                self.overflow = true;
                u128::MAX
            }
        };
        self.holds.push(Hold {
            usage,
            bytes,
            first,
            last,
        });
        Ok(self)
    }

    /// The request's disk writes, admitted per destination with its memory.
    pub(crate) fn disk(&mut self) -> &mut Plan {
        &mut self.disk
    }

    /// Bytes planned for one use in one phase, or None on overflow.
    pub(crate) fn planned(&self, phase: usize, usage: Use) -> Option<u128> {
        if self.overflow {
            return None;
        }
        self.holds
            .iter()
            .filter(|hold| hold.usage == usage && hold.live(phase))
            .try_fold(0u128, |sum, hold| sum.checked_add(hold.bytes))
    }

    /// The buffers live together in one phase, or None on overflow.
    pub(crate) fn live(&self, phase: usize) -> Option<u128> {
        if self.overflow {
            return None;
        }
        self.holds
            .iter()
            .filter(|hold| hold.live(phase))
            .try_fold(0u128, |sum, hold| sum.checked_add(hold.bytes))
    }

    /// The request's own state and heap, live in every phase while the
    /// reservation holds it, including the disk plan's indexes.
    pub(crate) fn scratch(&self) -> u128 {
        (size_of::<Inner>() + self.holds.capacity() * size_of::<Hold>()) as u128
            + self.disk.inventory_memory()
    }

    /// Memory the caller placed directly on the disk plan, live in every phase.
    fn fixed(&self) -> u128 {
        self.disk.replay_memory()
    }

    /// The admitted demand: the largest concurrent sum over the phases or the
    /// admission report's workspace, plus scratch and fixed memory. None when
    /// a size overflows.
    pub(crate) fn peak(&self) -> Option<u128> {
        self.demand(capacity::report_workspace())
    }

    /// A nested request makes no report of its own. Its disk writes belong
    /// in the enclosing operation's request.
    fn nested_peak(&self) -> Option<u128> {
        self.demand(0)
    }

    fn demand(&self, workspace: u128) -> Option<u128> {
        let mut phases = 0u128;
        for phase in 0..self.phases.len() {
            phases = phases.max(self.live(phase)?);
        }
        let scratch = self.scratch();
        let replay = phases.checked_add(self.fixed())?.checked_add(scratch)?;
        let planning = workspace.checked_add(scratch)?;
        Some(replay.max(planning).max(self.disk.additional_memory()))
    }

    /// The planner's report of this request against `available` memory.
    pub(crate) fn report(&self, source: &dyn Source, available: Option<u128>) -> Result<Report> {
        let mut plan = self.disk.checkpoint();
        for phase in 0..self.phases.len() {
            let mut live = Plan::default();
            for hold in self.holds.iter().filter(|hold| hold.live(phase)) {
                let row = live.category(hold.usage.category());
                row.additional_memory = row.additional_memory.saturating_add(hold.bytes);
            }
            plan.add_phase(live);
        }
        let scratch = self.scratch();
        let row = plan.category(Category::Staging);
        row.additional_memory = row.additional_memory.saturating_add(scratch);
        plan.note_planning_peak(capacity::report_workspace().saturating_add(scratch));
        let mut report = plan.report_with_memory(source, available)?;
        if self.peak().is_none() {
            report.additional_memory = u128::MAX;
            report.memory_shortfall = Some(u128::MAX);
        }
        Ok(report)
    }
}

#[derive(Default)]
struct Ledger {
    reserved: u128,
    live: u64,
    generation: u64,
    high: u128,
}

/// The node's shared ledger of live operation reservations.
#[derive(Default)]
pub(crate) struct Admission {
    ledger: Mutex<Ledger>,
    changed: Condvar,
}

/// Cancels a waiting admission and every later phase of its reservation.
#[derive(Clone, Default)]
pub(crate) struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub(crate) fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

impl Admission {
    fn lock(&self) -> MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Bytes held by live top-level reservations.
    pub(crate) fn reserved(&self) -> u128 {
        self.lock().reserved
    }

    pub(crate) fn live(&self) -> u64 {
        self.lock().live
    }

    pub(crate) fn high_water(&self) -> u128 {
        self.lock().high
    }

    /// Admit now, or return the typed local wait with the planner's report.
    pub(crate) fn try_reserve(
        self: &Arc<Self>,
        request: Request,
        source: &dyn Source,
    ) -> Result<Reservation> {
        self.admit(request, source, None, || source.try_memory())
    }

    /// Admit against a sample already taken during this operation's preflight.
    pub(crate) fn try_reserve_with_memory(
        self: &Arc<Self>,
        request: Request,
        source: &dyn Source,
        memory: MemoryAllowance,
    ) -> Result<Reservation> {
        self.admit(request, source, None, || Ok(memory.remaining()))
    }

    /// Wait while only other live reservations stand in the way. Short or
    /// unknown capacity returns its report at once and cancellation returns
    /// Pending. Neither leaves any state.
    pub(crate) fn reserve(
        self: &Arc<Self>,
        request: Request,
        source: &dyn Source,
        cancel: &Cancel,
    ) -> Result<Reservation> {
        self.admit(request, source, Some(cancel), || source.try_memory())
    }

    fn admit(
        self: &Arc<Self>,
        request: Request,
        source: &dyn Source,
        cancel: Option<&Cancel>,
        try_memory: impl Fn() -> io::Result<Option<u128>>,
    ) -> Result<Reservation> {
        let peak = request.peak();
        let checkpoint = || {
            if cancel.is_some_and(Cancel::cancelled) {
                Err(Failure::Pending)
            } else {
                Ok(())
            }
        };
        loop {
            checkpoint()?;
            let (others, generation) = {
                let ledger = self.lock();
                (ledger.reserved, ledger.generation)
            };
            // 12 §6: one error-preserving sample per attempt. The report
            // may measure disks, so it is built outside the ledger lock.
            let host = try_memory();
            checkpoint()?;
            let host = host?;
            let report = request.report(source, host.map(|bytes| bytes.saturating_sub(others)));
            checkpoint()?;
            let report = report?;
            if let (Fit::Fits, Some(peak)) = (report.fit(), peak) {
                let mut ledger = self.lock();
                if ledger.generation != generation {
                    continue;
                }
                checkpoint()?;
                ledger.reserved = others.saturating_add(peak);
                ledger.live += 1;
                ledger.generation = ledger.generation.wrapping_add(1);
                ledger.high = ledger.high.max(ledger.reserved);
                drop(ledger);
                return Ok(Reservation::new(
                    request,
                    peak,
                    Some(Arc::clone(self)),
                    cancel.cloned(),
                    None,
                ));
            }
            let Some(cancel) = cancel else {
                return Err(Failure::CapacityPending(Box::new(report)));
            };
            // Waiting helps only when the request fits this host alone.
            if peak.is_none() || others == 0 {
                return Err(Failure::CapacityPending(Box::new(report)));
            }
            let alone = request.report(source, host);
            checkpoint()?;
            if alone?.fit() != Fit::Fits {
                return Err(Failure::CapacityPending(Box::new(report)));
            }
            let ledger = self.lock();
            if ledger.generation == generation && !cancel.cancelled() {
                drop(
                    self.changed
                        .wait_timeout(ledger, WAIT_TICK)
                        .unwrap_or_else(PoisonError::into_inner),
                );
            }
        }
    }
}

struct State {
    phase: Option<usize>,
    used: u128,
    high: u128,
    by_use: [u128; USES],
    cancelled: bool,
}

struct Inner {
    request: Request,
    limit: u128,
    admission: Option<Arc<Admission>>,
    cancel: Option<Cancel>,
    state: Mutex<State>,
    // Dropped after the ledger release below; returns a nested
    // reservation's bytes to its parent.
    parent: Option<Debit>,
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(Cancel::cancelled)
            || self
                .parent
                .as_ref()
                .is_some_and(|parent| parent.inner.cancelled())
            || self.state().cancelled
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(admission) = &self.admission {
            let mut ledger = admission.lock();
            ledger.reserved = ledger.reserved.saturating_sub(self.limit);
            ledger.live = ledger.live.saturating_sub(1);
            ledger.generation = ledger.generation.wrapping_add(1);
            drop(ledger);
            admission.changed.notify_all();
        }
    }
}

/// One operation's live reservation. Clones share it.
#[derive(Clone)]
pub(crate) struct Reservation {
    inner: Arc<Inner>,
}

impl Reservation {
    fn new(
        request: Request,
        limit: u128,
        admission: Option<Arc<Admission>>,
        cancel: Option<Cancel>,
        parent: Option<Debit>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                request,
                limit,
                admission,
                cancel,
                state: Mutex::new(State {
                    phase: None,
                    used: 0,
                    high: 0,
                    by_use: [0; USES],
                    cancelled: false,
                }),
                parent,
            }),
        }
    }

    pub(crate) fn row(&self) -> Row {
        self.inner.request.row
    }

    /// The admitted peak, including scratch.
    pub(crate) fn limit(&self) -> u128 {
        self.inner.limit
    }

    pub(crate) fn used(&self) -> u128 {
        self.inner.state().used
    }

    /// Largest simultaneous debit so far.
    pub(crate) fn high_water(&self) -> u128 {
        self.inner.state().high
    }

    pub(crate) fn phase(&self) -> Option<usize> {
        self.inner.state().phase
    }

    pub(crate) fn cancel(&self) {
        self.inner.state().cancelled = true;
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.inner.cancelled()
    }

    fn live(&self) -> Result<MutexGuard<'_, State>> {
        if self.inner.cancelled() {
            return Err(Failure::Pending);
        }
        Ok(self.inner.state())
    }

    /// Start a phase. Phases run in order and may repeat. Every buffer
    /// carried in must be planned for this phase.
    pub(crate) fn enter(&self, phase: usize) -> Result<()> {
        let mut state = self.live()?;
        let request = &self.inner.request;
        if phase >= request.phases.len() || state.phase.is_some_and(|current| phase < current) {
            return Err(misuse("reservation phase"));
        }
        for &usage in Use::ALL {
            if state.by_use[usage.index()] > request.planned(phase, usage).unwrap_or(0) {
                return Err(misuse("buffer held past its last use"));
            }
        }
        state.phase = Some(phase);
        Ok(())
    }

    /// Debit one buffer of a planned use in the current phase. The bytes
    /// return when the debit drops.
    pub(crate) fn debit(&self, usage: Use, bytes: u128) -> Result<Debit> {
        let mut state = self.live()?;
        let phase = state.phase.ok_or(misuse("reservation phase"))?;
        let planned = self.inner.request.planned(phase, usage).unwrap_or(0);
        let held = &mut state.by_use[usage.index()];
        match held.checked_add(bytes) {
            Some(total) if total <= planned => *held = total,
            _ => return Err(misuse("unreserved local buffer")),
        }
        state.used += bytes;
        state.high = state.high.max(state.used);
        Ok(Debit {
            inner: Arc::clone(&self.inner),
            usage,
            bytes,
        })
    }

    /// A nested operation's own staged reservation, debited from this one's
    /// planned `usage` in the current phase. It makes no new host sample and
    /// returns its bytes when it and its debits drop.
    pub(crate) fn nest(&self, usage: Use, request: Request) -> Result<Self> {
        let peak = request
            .nested_peak()
            .ok_or(misuse("unreserved local buffer"))?;
        let debit = self.debit(usage, peak)?;
        Ok(Self::new(
            request,
            peak,
            None,
            self.inner.cancel.clone(),
            Some(debit),
        ))
    }

    /// Restage this top-level reservation with a request that names what
    /// the operation has learned, before it allocates that. The request is
    /// admitted against the operation's one sample, less every other live
    /// reservation. The current limit stays on the ledger until the new
    /// peak replaces it, so the operation never holds two amounts and what
    /// it already holds is never unaccounted. Short or contended capacity
    /// is the typed wait and keeps the current request. Nothing may be
    /// debited or shared meanwhile.
    pub(crate) fn try_grow(
        &mut self,
        request: Request,
        source: &dyn Source,
        memory: MemoryAllowance,
    ) -> Result<()> {
        let inner = Arc::get_mut(&mut self.inner).ok_or(misuse("shared reservation"))?;
        let admission = inner
            .admission
            .clone()
            .ok_or(misuse("nested reservation"))?;
        if request.row != inner.request.row || request.phases != inner.request.phases {
            return Err(misuse("reservation phases"));
        }
        let peak = request.peak();
        loop {
            if inner.cancelled() {
                return Err(Failure::Pending);
            }
            let (others, generation) = {
                let ledger = admission.lock();
                (
                    ledger.reserved.saturating_sub(inner.limit),
                    ledger.generation,
                )
            };
            let available = memory.remaining().map(|bytes| bytes.saturating_sub(others));
            let report = request.report(source, available)?;
            let (Fit::Fits, Some(peak)) = (report.fit(), peak) else {
                return Err(Failure::CapacityPending(Box::new(report)));
            };
            let mut ledger = admission.lock();
            if ledger.generation != generation {
                continue;
            }
            ledger.reserved = others.saturating_add(peak);
            ledger.generation = ledger.generation.wrapping_add(1);
            ledger.high = ledger.high.max(ledger.reserved);
            drop(ledger);
            if peak < inner.limit {
                admission.changed.notify_all();
            }
            inner.request = request;
            inner.limit = peak;
            return Ok(());
        }
    }

    /// The unused planned bytes of the current phase, for nested helpers
    /// that check their own buffers against one allowance.
    pub(crate) fn allowance(&self) -> Result<MemoryAllowance> {
        let state = self.live()?;
        let phase = state.phase.ok_or(misuse("reservation phase"))?;
        let live = self.inner.request.live(phase).unwrap_or(0);
        Ok(MemoryAllowance::new(Some(live.saturating_sub(state.used))))
    }

    /// How many of `wanted` equal per-worker buffers of `usage` still fit
    /// the current phase. A batch never exceeds the reserved bytes.
    pub(crate) fn workers(&self, usage: Use, per_worker: u128, wanted: u64) -> Result<u64> {
        let state = self.live()?;
        let phase = state.phase.ok_or(misuse("reservation phase"))?;
        let planned = self.inner.request.planned(phase, usage).unwrap_or(0);
        let free = planned.saturating_sub(state.by_use[usage.index()]);
        Ok(match free.checked_div(per_worker) {
            Some(fit) => u64::try_from(fit).unwrap_or(u64::MAX).min(wanted),
            None => wanted,
        })
    }

    /// The host source as nested code inside this operation sees it: memory
    /// is the unused planned bytes of the current phase.
    pub(crate) fn source<'a>(&'a self, host: &'a dyn Source) -> OperationSource<'a> {
        OperationSource {
            reservation: self,
            host,
        }
    }
}

/// A debit of one buffer from a live reservation.
pub(crate) struct Debit {
    inner: Arc<Inner>,
    usage: Use,
    bytes: u128,
}

impl Debit {
    pub(crate) fn bytes(&self) -> u128 {
        self.bytes
    }

    pub(crate) fn usage(&self) -> Use {
        self.usage
    }
}

impl Drop for Debit {
    fn drop(&mut self) {
        let mut state = self.inner.state();
        let held = &mut state.by_use[self.usage.index()];
        *held = held.saturating_sub(self.bytes);
        state.used = state.used.saturating_sub(self.bytes);
    }
}

/// The host measurement seen through one operation's reservation.
pub(crate) struct OperationSource<'a> {
    reservation: &'a Reservation,
    host: &'a dyn Source,
}

impl Source for OperationSource<'_> {
    fn disk(&self, path: &Path) -> Option<u128> {
        self.host.disk(path)
    }

    fn memory(&self) -> Option<u128> {
        self.reservation
            .allowance()
            .ok()
            .and_then(MemoryAllowance::remaining)
    }

    fn held_work_memory(&self) -> Option<u128> {
        self.host.held_work_memory()
    }

    fn try_disk(&self, path: &Path) -> io::Result<Option<u128>> {
        self.host.try_disk(path)
    }

    fn try_memory(&self) -> io::Result<Option<u128>> {
        Ok(self.memory())
    }

    fn filesystem(&self, path: &Path) -> Option<FilesystemCapacity> {
        self.host.filesystem(path)
    }

    fn try_filesystem(&self, path: &Path) -> io::Result<Option<FilesystemCapacity>> {
        self.host.try_filesystem(path)
    }
}
