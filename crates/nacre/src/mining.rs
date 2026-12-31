//! Local delay and header work on the published checked branch.

// The binary owns the signer. Other test targets include this work file
// directly and do not register the signer's host case.
#[allow(unused_macros, reason = "Only the binary registers the signer")]
macro_rules! declare_signer {
    () => {
        #[path = "signer.rs"]
        pub(crate) mod signer;
    };
}
#[allow(unused_imports)]
pub(crate) use declare_signer;

use std::{collections::BTreeMap, sync::Weak};

use nacre_codec::Hash;
use nacre_exam::CatalogSource;
use nacre_order::node::{BranchSnapshot, Coordinator, Failure, ReadPin, Result, Select};
use nacre_order::{DelayProof, DrawInput, OrderParameters, Trial, TrialProof, WorkDatasetKey};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WorkBinding {
    pub(crate) parent: BranchSnapshot,
    pub(crate) key: WorkDatasetKey,
}

impl WorkBinding {
    fn checked<D: Clone>(pin: &ReadPin<'_, D>) -> Result<Self> {
        Ok(Self {
            parent: pin.snapshot(),
            key: WorkDatasetKey::for_parent(pin)?,
        })
    }
}

#[allow(
    dead_code,
    reason = "The host search test exercises search before CLI integration"
)]
pub(crate) mod rowless {
    use std::num::NonZeroUsize;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use nacre_codec::{Hash, HashContext, h};
    use nacre_exam::CatalogSource;
    use nacre_order::node::{BlockInput, Coordinator, Failure, Result, Select};
    use nacre_order::{
        FullRowlessSearch, HEADER_PREFIX_BYTES, HeaderEnvelope, OrderParameters, WORK_UNAVAILABLE,
    };

    use super::WorkBinding;

    #[derive(Clone)]
    pub(crate) struct RowlessJob(Arc<RowlessTemplate>);

    struct RowlessTemplate {
        binding: WorkBinding,
        payout: Hash,
        time_ms: u64,
        /// Signed commitments the child registers, in order. An empty
        /// block registers none.
        registrations: Vec<Vec<u8>>,
        template: BlockInput,
        /// The work field of the template under its own header version,
        /// framed against the parent's rules.
        work: u64,
    }

    impl RowlessTemplate {
        fn checked<S: CatalogSource, D: Clone>(
            node: &Coordinator<S, D>,
            payout: Hash,
            time_ms: u64,
            registrations: &[Vec<u8>],
        ) -> Result<Self> {
            let pin = node.read(Select::Head)?;
            let binding = WorkBinding::checked(&pin)?;
            let rules = OrderParameters::from_checked(pin.parameters())?;
            let (template, parent, work_key) = if registrations.is_empty() {
                node.prepare_empty_block(binding.parent, payout, time_ms)?
            } else {
                // A keyless child with no transactions or score rows keeps
                // the rowless header shape.
                let (template, parent, work_key, _) = node.prepare_registration_block_with_budget(
                    binding.parent,
                    payout,
                    time_ms,
                    registrations.iter().map(Vec::as_slice),
                    registrations.len(),
                    registrations.iter().map(Vec::len).sum(),
                )?;
                (template, parent, work_key)
            };
            if parent != binding.parent || work_key != binding.key.ancestor_id() {
                return Err(WORK_UNAVAILABLE.into());
            }
            let work = HeaderEnvelope::decode_bounded(&template.header, &rules)?
                .fields()
                .work;
            Ok(Self {
                binding,
                payout,
                time_ms,
                registrations: registrations.to_vec(),
                template,
                work,
            })
        }
    }

    impl RowlessJob {
        pub(crate) fn checked<S: CatalogSource, D: Clone>(
            node: &Coordinator<S, D>,
            payout: Hash,
            time_ms: u64,
        ) -> Result<Self> {
            Self::registering(node, payout, time_ms, &[])
        }

        /// A rowless keyless child that registers these signed
        /// commitments. Completion rebuilds it from the same inputs.
        pub(crate) fn registering<S: CatalogSource, D: Clone>(
            node: &Coordinator<S, D>,
            payout: Hash,
            time_ms: u64,
            registrations: &[Vec<u8>],
        ) -> Result<Self> {
            Ok(Self(Arc::new(RowlessTemplate::checked(
                node,
                payout,
                time_ms,
                registrations,
            )?)))
        }

        /// Search the saved template while branch selection can advance.
        pub(crate) fn search(
            &self,
            engine: &mut FullRowlessSearch,
            start: u128,
            count: u64,
            workers: NonZeroUsize,
        ) -> Result<Option<RowlessHit>> {
            self.search_while(
                engine,
                (start, count),
                workers,
                &AtomicBool::new(false),
                |_| true,
            )
        }

        pub(super) fn search_while(
            &self,
            engine: &mut FullRowlessSearch,
            range: (u128, u64),
            workers: NonZeroUsize,
            stop: &AtomicBool,
            keep_running: impl FnMut(Option<u128>) -> bool,
        ) -> Result<Option<RowlessHit>> {
            Ok(engine
                .search_while_with_cancel(
                    self.0.binding.key,
                    &self.0.template.header,
                    range,
                    workers,
                    stop,
                    keep_running,
                )?
                .map(|(nonce, digest)| RowlessHit {
                    job: self.clone(),
                    nonce,
                    digest,
                }))
        }

        /// The ID of the exact checked template bytes, whose nonce is zero,
        /// under the header version the producer chose.
        pub(crate) fn template_id(&self) -> Result<Hash> {
            Ok(h(HashContext::BlockHeader, &self.0.template.header))
        }

        /// A hit for a nonce found outside the full search engine.
        #[cfg(test)]
        pub(crate) fn fixture_hit(&self, nonce: u128, digest: Hash) -> RowlessHit {
            RowlessHit {
                job: self.clone(),
                nonce,
                digest,
            }
        }

        pub(super) fn parent(&self) -> nacre_order::node::BranchSnapshot {
            self.0.binding.parent
        }
    }

    /// A full VM hit stays private until checked against the current mining intent.
    pub(crate) struct RowlessHit {
        job: RowlessJob,
        nonce: u128,
        digest: Hash,
    }

    impl RowlessHit {
        pub(crate) fn complete<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            payout: Hash,
            time_ms: u64,
        ) -> Result<(BlockInput, Hash)> {
            self.complete_while(node, payout, time_ms, || true)
        }

        fn complete_while<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            payout: Hash,
            time_ms: u64,
            keep_running: impl FnMut() -> bool,
        ) -> Result<(BlockInput, Hash)> {
            let job = &self.job.0;
            if payout != job.payout
                || time_ms != job.time_ms
                || node.read(Select::Head)?.snapshot() != job.binding.parent
            {
                return Err(Failure::WrongBranch);
            }
            let current = RowlessTemplate::checked(node, payout, time_ms, &job.registrations)?;
            if current.binding != job.binding
                || current.template.header != job.template.header
                || current.template.body != job.template.body
                || current.template.payloads != job.template.payloads
            {
                return Err(Failure::WrongBranch);
            }

            // Only the nonce changes. The version and every other byte stay
            // those of the checked template.
            let mut input = current.template;
            input.header[HEADER_PREFIX_BYTES + 1..].copy_from_slice(&self.nonce.to_le_bytes());
            let light = nacre_rules::work_hash_while(
                &current.binding.key.ancestor_id(),
                &input.header,
                keep_running,
            )?;
            if light != self.digest {
                return Err(WORK_UNAVAILABLE.into());
            }
            nacre_rules::check_work_digest(light, current.work)?;
            Ok((input, light))
        }

        pub(super) fn complete_pinned<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            keep_running: impl FnMut() -> bool,
        ) -> Result<(BlockInput, Hash)> {
            self.complete_while(node, self.job.0.payout, self.job.0.time_ms, keep_running)
        }
    }
}

/// A worker can carry this job while the checked branch advances.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DelayJob {
    split: Hash,
    revision: u64,
    trial: Trial,
    input: DrawInput,
    rules: Hash,
    parameters: OrderParameters,
}

impl DelayJob {
    fn checked<S: CatalogSource, D: Clone>(
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
        trial: Trial,
    ) -> Result<Self> {
        let snapshot = pin.snapshot();
        let draw = pin.ancestor(trial.heights.s)?;
        let anchor = node.read_on(snapshot, Select::Height(trial.heights.a - 1))?;
        if anchor.at().block_id != trial.anchor {
            return Err(Failure::WrongBranch);
        }
        Ok(Self {
            split: snapshot.split_id,
            revision: snapshot.revision,
            trial,
            input: DrawInput {
                network: draw.network,
                fork: draw.fork,
                s: draw.height,
                block_id: draw.block_id,
            },
            rules: anchor.header().map_or(anchor.genesis().rules, |h| h.rules),
            parameters: OrderParameters::from_checked(anchor.parameters())?,
        })
    }

    pub(crate) fn start(&self) -> u64 {
        self.trial.heights.a
    }

    #[cfg(test)]
    pub(crate) fn generate(&self) -> std::result::Result<DelayProof, nacre_codec::Error> {
        DelayProof::generate(&self.input, &self.parameters).map(|(proof, _)| proof)
    }
}

struct Entry {
    job: DelayJob,
    verified: Option<VerifiedDelay>,
    dispatch: Weak<()>,
}

struct VerifiedDelay {
    proof: TrialProof,
    _charge: DelayCharge,
}

enum DelayCharge {
    Reserved {
        _reservation: nacre_host::Reservation,
    },
    #[cfg(test)]
    Fixture,
}

impl Entry {
    fn record_verified(&mut self, delay: DelayProof, seed: Hash, charge: DelayCharge) {
        let job = &self.job;
        self.verified = Some(VerifiedDelay {
            proof: TrialProof {
                anchor: job.trial.anchor,
                start: job.start(),
                trial: job.trial.heights.j,
                draw_height: job.input.s,
                draw_block: job.input.block_id,
                seed,
                delay,
            },
            _charge: charge,
        });
        self.dispatch = Weak::new();
    }
}

#[derive(Default)]
pub(crate) struct DelayQueue {
    entries: BTreeMap<u64, Entry>,
}

impl DelayQueue {
    /// Reconcile against a fresh checked head. Return only newly queued jobs.
    pub(crate) fn refresh<S: CatalogSource, D: Clone>(
        &mut self,
        node: &Coordinator<S, D>,
    ) -> Result<Vec<DelayJob>> {
        let pin = node.read(Select::Head)?;
        let mut jobs = Vec::new();
        for start in pin.trial_starts() {
            let trial = pin.trial(start)?;
            if trial.heights.s > pin.at().height {
                break;
            }
            jobs.push(DelayJob::checked(node, &pin, trial)?);
        }
        Ok(self.reconcile(jobs))
    }

    fn reconcile(&mut self, jobs: Vec<DelayJob>) -> Vec<DelayJob> {
        let mut queued = Vec::new();
        let mut entries = BTreeMap::new();
        for job in jobs {
            let start = job.start();
            let entry = match self.entries.remove(&start) {
                Some(entry) if entry.job == job => entry,
                _ => {
                    queued.push(job.clone());
                    Entry {
                        job,
                        verified: None,
                        dispatch: Weak::new(),
                    }
                }
            };
            entries.insert(start, entry);
        }
        self.entries = entries;
        queued
    }

    pub(crate) fn active_jobs(&self) -> usize {
        self.entries.len()
    }

    /// Verify every segment against the queued input before recording the seed.
    #[cfg(test)]
    pub(crate) fn complete<S: CatalogSource, D: Clone>(
        &mut self,
        node: &Coordinator<S, D>,
        job: &DelayJob,
        proof: DelayProof,
    ) -> Result<()> {
        let pin = node.read(Select::Head)?;
        let current = DelayJob::checked(node, &pin, pin.trial(job.start())?)?;
        if current != *job {
            return Err(Failure::WrongBranch);
        }
        let entry = self.entry_for(job)?;
        let seed = proof
            .verify(&entry.job.input, &entry.job.parameters)?
            .hash();
        entry.record_verified(proof, seed, DelayCharge::Fixture);
        Ok(())
    }

    fn entry_for(&mut self, job: &DelayJob) -> Result<&mut Entry> {
        let entry = self
            .entries
            .get_mut(&job.start())
            .ok_or(Failure::NotFound)?;
        if entry.job != *job {
            return Err(Failure::WrongBranch);
        }
        Ok(entry)
    }

    /// A verified proof can be used for draw checks after checking through s+K.
    /// The caller still owns the View, draw and approval checks.
    pub(crate) fn eligible<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        start: u64,
    ) -> Result<Option<&TrialProof>> {
        let pin = node.read(Select::Head)?;
        self.eligible_at(node, &pin, start)
    }

    /// Return the delay result for a start when the next block is its landing.
    pub(crate) fn landing<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        start: u64,
    ) -> Result<Option<&TrialProof>> {
        let pin = node.read(Select::Head)?;
        let Some(next) = pin.at().height.checked_add(1) else {
            return Ok(None);
        };
        if !self
            .entries
            .get(&start)
            .is_some_and(|entry| entry.job.trial.heights.can_improve(next))
        {
            return Ok(None);
        }
        let Some(proof) = self.eligible_at(node, &pin, start)? else {
            return Ok(None);
        };
        // A scheduled transition has no ordinary opening or landing.
        match pin.training_wire(next) {
            Ok(_) => Ok(Some(proof)),
            Err(Failure::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn eligible_at<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
        start: u64,
    ) -> Result<Option<&TrialProof>> {
        let Some(entry) = self.entries.get(&start) else {
            return Ok(None);
        };
        if entry.verified.is_none() || !pin.trial_starts().contains(&start) {
            return Ok(None);
        }
        let trial = pin.trial(start)?;
        if pin.at().height < trial.heights.f - 1
            || DelayJob::checked(node, pin, trial)? != entry.job
        {
            return Ok(None);
        }
        Ok(entry.verified.as_ref().map(|verified| &verified.proof))
    }
}

#[allow(
    dead_code,
    reason = "Host lifecycle wiring follows the checked mining work API"
)]
pub(crate) mod lifecycle {
    use std::cell::Cell;
    use std::io::ErrorKind;
    use std::num::NonZeroUsize;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
    use std::thread;
    use std::time::Instant;

    use nacre_host::{Budget, Request, Reservation};
    use nacre_order::node::{
        At, BlockInput, CandidateObservation, MiningActivity, MiningMode, MiningObservation,
        MiningStatus,
    };
    use nacre_order::{
        BackedWork, BackedWorkTemplate, BackingRefusal, CheckedWorkHit, CheckedWorkTemplate,
        FullRowlessSearch, HeaderEnvelope, WORK_UNAVAILABLE, WorkSearchBudget,
    };

    use super::{rowless, *};

    #[derive(Debug)]
    pub(crate) enum WorkFailure {
        Stale,
        ReentrantSearch,
        Node(Failure),
    }

    impl From<Failure> for WorkFailure {
        fn from(error: Failure) -> Self {
            match error {
                Failure::WrongBranch => Self::Stale,
                error => Self::Node(error),
            }
        }
    }

    type WorkResult<T> = std::result::Result<T, WorkFailure>;

    enum WorkerKind {
        Delay { proof_bytes: u64 },
        Nonce(ActiveTemplate, Option<WorkSearchBudget>),
    }

    #[derive(Clone)]
    enum ActiveTemplate {
        Rowless(Hash),
        Checked(CheckedWorkTemplate),
    }

    impl WorkerKind {
        fn index(&self) -> usize {
            match self {
                Self::Delay { .. } => 0,
                Self::Nonce(..) => 1,
            }
        }
    }

    thread_local! {
        static ACTIVE_WORKERS: Cell<usize> = const { Cell::new(0) };
    }

    fn in_mining_worker() -> bool {
        ACTIVE_WORKERS.get() != 0
    }

    type Retirement = Box<dyn Send + Sync>;

    type Retire = dyn Fn(&WorkScope, Option<&mut FullRowlessSearch>) + Send + Sync;

    struct ScopeRegistration {
        coordinator: Weak<dyn Send + Sync>,
        retire: Box<Retire>,
        budget: &'static Budget,
    }

    #[derive(Default)]
    struct ScopeState {
        workers: [usize; 2],
        template: Option<ActiveTemplate>,
        engine: FullRowlessSearch,
        retirement: Option<Retirement>,
        removing_retirement: bool,
    }

    #[derive(Default)]
    struct ScopeWorkers {
        state: Mutex<ScopeState>,
        available: Condvar,
    }

    impl ScopeWorkers {
        fn drain(&self, wait: bool) -> bool {
            let state = self.state.lock().expect("mining scope state");
            let busy = |state: &ScopeState| state.workers != [0; 2] || state.removing_retirement;
            if !wait {
                return !busy(&state);
            }
            drop(
                self.available
                    .wait_while(state, |state| busy(state))
                    .expect("mining scope state"),
            );
            true
        }

        fn notify<'a>(&'a self, mut state: MutexGuard<'a, ScopeState>, cancelled: bool) {
            if cancelled && state.workers == [0; 2] {
                state.engine = FullRowlessSearch::default();
                if let Some(retirement) = state.retirement.take() {
                    // Finish removing the entry outside the scope lock before
                    // allowing a host draining this scope to return.
                    state.removing_retirement = true;
                    drop(state);
                    drop(retirement);
                    state = self.state.lock().expect("mining scope state");
                    state.removing_retirement = false;
                }
            }
            self.available.notify_all();
        }
    }

    pub(crate) struct WorkScope {
        binding: WorkBinding,
        cancelled: AtomicBool,
        workers: ScopeWorkers,
        nonce_workers: Box<dyn Fn() -> usize + Send + Sync>,
        registration: Option<ScopeRegistration>,
    }

    impl WorkScope {
        pub(crate) fn new(binding: WorkBinding) -> Self {
            Self::with_registration(binding, None, FullRowlessSearch::default())
        }

        fn with_registration(
            binding: WorkBinding,
            registration: Option<ScopeRegistration>,
            engine: FullRowlessSearch,
        ) -> Self {
            let state = ScopeState {
                engine,
                ..ScopeState::default()
            };
            let nonce_workers = Box::new(state.engine.worker_count());
            Self {
                binding,
                cancelled: AtomicBool::new(false),
                workers: ScopeWorkers {
                    state: Mutex::new(state),
                    available: Condvar::new(),
                },
                nonce_workers,
                registration,
            }
        }

        fn enter(&self, kind: WorkerKind) -> WorkResult<Worker<'_>> {
            let mut state = self.workers.state.lock().expect("mining scope state");
            self.check()?;
            let index = kind.index();
            let (engine, reservation) = match kind {
                WorkerKind::Nonce(template, budget) => {
                    if let Some(budget) = budget {
                        budget.remaining_at(Instant::now())?;
                    }
                    if state.template.is_some() && in_mining_worker() {
                        return Err(WorkFailure::ReentrantSearch);
                    }
                    while state.template.is_some() {
                        state = if let Some(budget) = budget {
                            self.workers
                                .available
                                .wait_timeout(state, budget.remaining_at(Instant::now())?)
                                .expect("mining scope state")
                                .0
                        } else {
                            self.workers
                                .available
                                .wait(state)
                                .expect("mining scope state")
                        };
                        self.check()?;
                    }
                    if let Some(budget) = budget {
                        budget.remaining_at(Instant::now())?;
                    }
                    state.template = Some(template);
                    (Some(std::mem::take(&mut state.engine)), None)
                }
                WorkerKind::Delay { proof_bytes } => {
                    let budget = self
                        .registration
                        .as_ref()
                        .expect("bound delay scope")
                        .budget;
                    let request = Request {
                        fixed_bytes: proof_bytes,
                        setup_bytes: 0,
                        workers: NonZeroUsize::MIN,
                        max_buffers: 0,
                        bytes_per_buffer: 0,
                    };
                    let reservation = loop {
                        match budget.try_reserve_with_status(&request) {
                            Ok(Ok(reservation)) => break reservation,
                            Ok(Err(ErrorKind::WouldBlock)) if !in_mining_worker() => {
                                // Another admission or release overlapped the
                                // reading. Let stop acquire the scope before retry.
                                drop(state);
                                thread::yield_now();
                                state = self.workers.state.lock().expect("mining scope state");
                                self.check()?;
                            }
                            _ => return Err(Failure::from(WORK_UNAVAILABLE).into()),
                        }
                    };
                    (None, Some(reservation))
                }
            };
            state.workers[index] += 1;
            ACTIVE_WORKERS.set(ACTIVE_WORKERS.get() + 1);
            Ok(Worker {
                scope: self,
                index,
                engine,
                reservation,
            })
        }

        fn belongs_to(&self, coordinator: &Weak<dyn Send + Sync>) -> bool {
            self.registration
                .as_ref()
                .is_some_and(|registration| Weak::ptr_eq(&registration.coordinator, coordinator))
        }

        pub(crate) fn cancelled(&self) -> bool {
            self.cancelled.load(Ordering::Acquire)
        }

        fn check(&self) -> WorkResult<()> {
            if self.cancelled() {
                return Err(WorkFailure::Stale);
            }
            Ok(())
        }

        pub(crate) fn active_workers(&self) -> [usize; 2] {
            let state = self.workers.state.lock().expect("mining scope state");
            let [delay, nonce] = state.workers;
            // The engine can move to a new scope once this range has drained.
            if nonce == 0 {
                return state.workers;
            }
            [delay, nonce.max((self.nonce_workers)())]
        }

        pub(crate) fn binding(&self) -> WorkBinding {
            self.binding
        }

        pub(crate) fn dataset_key(&self) -> Option<WorkDatasetKey> {
            self.workers
                .state
                .lock()
                .expect("mining scope state")
                .engine
                .dataset_key()
        }

        fn make_room_for_light_check(&self) -> bool {
            let key = {
                let state = self.workers.state.lock().expect("mining scope state");
                if state.template.is_some() {
                    return false;
                }
                state.engine.dataset_key()
            };
            let Some(key) = key else {
                return true;
            };
            match FullRowlessSearch::light_memory_pressure() {
                Some(false) => return true,
                None => return false,
                Some(true) => {}
            }
            let mut state = self.workers.state.lock().expect("mining scope state");
            if self.cancelled() {
                return true;
            }
            if state.template.is_some() || state.engine.dataset_key() != Some(key) {
                return false;
            }
            state.engine.release_dataset();
            true
        }

        pub(crate) fn cancel_if_stale(&self, current: WorkBinding) -> bool {
            let stale = self.binding != current;
            if stale {
                self.cancel_and_drain(None);
            }
            stale
        }

        /// A checkpoint can request cancellation and return to release its worker.
        pub(crate) fn request_stop(&self) {
            self.retire(None);
        }

        fn retire(&self, reuse: Option<&mut FullRowlessSearch>) {
            if let Some(registration) = &self.registration {
                (registration.retire)(self, reuse);
            } else {
                let state = self.workers.state.lock().expect("mining scope state");
                self.cancelled.store(true, Ordering::Release);
                self.finish_stop(state, None);
            }
        }

        fn finish_stop(
            &self,
            mut state: MutexGuard<'_, ScopeState>,
            retirement: Option<Retirement>,
        ) {
            if retirement.is_some() {
                debug_assert!(state.retirement.is_none());
                state.retirement = retirement;
            }
            self.workers.notify(state, true);
        }

        /// Return true once all workers have left the scope.
        fn cancel_and_drain(&self, reuse: Option<&mut FullRowlessSearch>) -> bool {
            self.retire(reuse);
            // A checkpoint can retire a scope and finish an idle drain. It
            // must return promptly if there are workers still using it.
            self.workers.drain(!in_mining_worker())
        }
    }

    struct Worker<'a> {
        scope: &'a WorkScope,
        index: usize,
        engine: Option<FullRowlessSearch>,
        reservation: Option<Reservation>,
    }

    impl Drop for Worker<'_> {
        fn drop(&mut self) {
            drop(self.reservation.take());
            let mut state = self.scope.workers.state.lock().expect("mining scope state");
            if let Some(engine) = self.engine.take() {
                state.template = None;
                if !self.scope.cancelled() {
                    state.engine = engine;
                }
            }
            state.workers[self.index] -= 1;
            ACTIVE_WORKERS.set(ACTIVE_WORKERS.get() - 1);
            self.scope.workers.notify(state, self.scope.cancelled());
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum SigningState {
        Locked,
        Unlocked,
    }

    /// Why backed signing did not authorize one exported candidate.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum SignerRefusal {
        Locked,
        Stale,
        Allowance,
        Template,
        Unverified,
        Grant(BackingRefusal),
    }

    impl SignerRefusal {
        /// The warning shown while keyless work continues to the same payout.
        pub(crate) fn warning(self) -> &'static str {
            match self {
                Self::Stale => "stale-template",
                Self::Grant(BackingRefusal::MissingGrant) => "missing-grant",
                Self::Grant(BackingRefusal::WrongGrant) => "wrong-grant",
                Self::Grant(BackingRefusal::StaleEpoch) => "stale-epoch",
                Self::Grant(BackingRefusal::Revoked) => "revoked",
                Self::Grant(BackingRefusal::ShortGrant) => "short-grant",
                Self::Locked | Self::Allowance | Self::Template | Self::Unverified => "unavailable",
                Self::Grant(BackingRefusal::Unverified) => "unavailable",
            }
        }

        /// Exhausted, revoked, replaced or expired authority stops backed
        /// signing until a fresh local unlock. A stale or locked candidate
        /// does not.
        fn stops_signing(self) -> bool {
            matches!(self, Self::Grant(_) | Self::Allowance | Self::Unverified)
        }
    }

    /// Local enablement seam for the isolated mining signer.
    pub(crate) trait MiningSigner: Send {
        fn enable(&mut self) -> Result<()>;

        /// Recheck the pinned grant on a newly bound checked parent. A
        /// refusal drops the signer until a fresh local unlock (spec 08 §11.5). A
        /// signer with no grant to recheck refuses.
        fn recheck(
            &mut self,
            _parent: At,
            _ledger: &nacre_ledger::Ledger,
        ) -> std::result::Result<(), SignerRefusal> {
            Err(SignerRefusal::Unverified)
        }

        /// Sign only the exact exported backed candidate for the current
        /// checked parent and work key.
        fn attest(
            &mut self,
            _current: WorkBinding,
            _work: &BackedWorkTemplate,
        ) -> std::result::Result<CheckedWorkTemplate, SignerRefusal> {
            Err(SignerRefusal::Locked)
        }

        /// The canonical enrolled public key, when the signer holds one.
        fn public_key(&self) -> Option<&[u8]> {
            None
        }
    }

    /// One issued template, kept read-only on the host (13 mining display).
    /// Records stay after their parent is replaced. Checked exposure is
    /// always reread from the branch, never from these records.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) struct TemplateRecord {
        pub(crate) parent: BranchSnapshot,
        pub(crate) payout: Hash,
        /// Header digest with nonce zero.
        pub(crate) template: Hash,
        pub(crate) mode: MiningMode,
        pub(crate) block_pay: u128,
        /// Gross improvement reward R.
        pub(crate) gross: u128,
        pub(crate) cut: u128,
        pub(crate) authors: u128,
        pub(crate) tips: u128,
        pub(crate) producer_award: u128,
        pub(crate) award_unlock: u64,
        /// BlockPay + R + tips.
        pub(crate) exposure: u128,
        pub(crate) required: u128,
        pub(crate) bond: u128,
        /// Free principal of the configured grant in the checked parent and
        /// after transactions, when the grant is present.
        pub(crate) free: (Option<u128>, Option<u128>),
        /// Height at which a backed lock returns.
        pub(crate) bond_return: Option<u64>,
        pub(crate) warning: Option<&'static str>,
    }

    /// The template the host searches, its warning and its record.
    pub(crate) struct ScoredSelection {
        pub(crate) template: CheckedWorkTemplate,
        pub(crate) warning: Option<&'static str>,
        pub(crate) record: TemplateRecord,
    }

    /// Bounded local template history.
    const TEMPLATE_RECORDS: usize = 256;

    pub(crate) struct HostMiningStatus {
        pub(crate) node: MiningStatus,
        pub(crate) signing: SigningState,
    }

    /// In-memory work owned by the host that publishes the checked head.
    /// Call refresh immediately after checked publication and before dispatch.
    /// A worker can request cancellation. The host drains the cancelled scope
    /// before issuing replacement jobs.
    pub(crate) struct MiningWork {
        payout: Hash,
        configured: Option<Hash>,
        running: bool,
        scope: Option<Arc<WorkScope>>,
        delay: DelayQueue,
        signer: Option<Box<dyn MiningSigner>>,
        /// The attested template and its export while it is current.
        backed: Option<(CheckedWorkTemplate, BackedWorkTemplate)>,
        records: Vec<TemplateRecord>,
    }

    impl MiningWork {
        /// A fresh or reopened host starts stopped with public configuration only.
        pub(crate) fn new(payout: Hash, configured: Option<Hash>) -> Self {
            Self {
                payout,
                configured,
                running: false,
                scope: None,
                delay: DelayQueue::default(),
                signer: None,
                backed: None,
                records: Vec::new(),
            }
        }

        /// Issued templates in order, oldest first.
        pub(crate) fn templates(&self) -> &[TemplateRecord] {
            &self.records
        }

        /// Select work for one exported scored candidate. Backed work needs
        /// a configured grant, both exported free checks and the unlocked
        /// signer's attestation of these exact bytes. Otherwise warn and
        /// continue keyless to the same payout. Exhausted, revoked or
        /// replaced authority drops the signer until a fresh local unlock.
        pub(crate) fn select_scored<S: CatalogSource, D: Clone>(
            &mut self,
            node: &Coordinator<S, D>,
            work: BackedWork,
        ) -> WorkResult<ScoredSelection> {
            let scope = Arc::clone(self.scope.as_ref().ok_or(WorkFailure::Stale)?);
            self.require_current(node, &scope)?;
            let BackedWork {
                keyless,
                backed,
                post_tx_free,
            } = work;
            if keyless.binding() != (scope.binding.parent, scope.binding.key)
                || keyless.header().producer != self.payout
            {
                return Err(WorkFailure::Stale);
            }
            self.backed = None;
            let (template, warning) = match (self.configured, backed) {
                // Never select a grant by payout alone.
                (None, _) => (keyless, None),
                (Some(id), Ok(export)) if export.grant() == id => {
                    let signed = match self.signer.as_mut() {
                        Some(signer) => signer.attest(scope.binding, &export),
                        None => Err(SignerRefusal::Locked),
                    };
                    match signed {
                        Ok(signed)
                            if signed.mode() == MiningMode::Backed
                                && signed.binding() == keyless.binding() =>
                        {
                            self.backed = Some((signed.clone(), export.clone()));
                            (signed, None)
                        }
                        Ok(_) => {
                            self.signer = None;
                            (keyless, Some("unavailable"))
                        }
                        Err(refusal) => {
                            if refusal.stops_signing() {
                                self.signer = None;
                            }
                            (keyless, Some(refusal.warning()))
                        }
                    }
                }
                (Some(_), Ok(_)) => {
                    self.signer = None;
                    let refusal = SignerRefusal::Grant(BackingRefusal::WrongGrant);
                    (keyless, Some(refusal.warning()))
                }
                (Some(_), Err(refusal)) => {
                    let refusal = SignerRefusal::Grant(refusal);
                    if refusal.stops_signing() {
                        self.signer = None;
                    }
                    (keyless, Some(refusal.warning()))
                }
            };
            let record = self.checked_record(node, &template, post_tx_free, warning)?;
            if self.records.len() == TEMPLATE_RECORDS {
                self.records.remove(0);
            }
            self.records.push(record.clone());
            Ok(ScoredSelection {
                template,
                warning,
                record,
            })
        }

        pub(super) fn checked_record<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            template: &CheckedWorkTemplate,
            post_tx_free: Option<u128>,
            warning: Option<&'static str>,
        ) -> WorkResult<TemplateRecord> {
            let parent = node.read(Select::Head)?;
            if parent.snapshot() != template.binding().0 {
                return Err(WorkFailure::Stale);
            }
            self.record(
                &parent,
                (
                    template.template_id(),
                    template.mode(),
                    template.header().bond,
                    template.repair(),
                ),
                (
                    template.required_bond(),
                    template.transactions().tips,
                    post_tx_free,
                ),
                warning,
            )
        }

        /// `repair` marks a founding standalone repair, whose rows earn no
        /// improvement subsidy.
        pub(super) fn record<D>(
            &self,
            pin: &nacre_order::node::ReadPin<'_, D>,
            (template, mode, bond, repair): (Hash, MiningMode, u128, bool),
            (required, tips, post_tx_free): (u128, u128, Option<u128>),
            warning: Option<&'static str>,
        ) -> WorkResult<TemplateRecord> {
            use nacre_codec::Encode;

            let invalid = || WorkFailure::Node(Failure::Unverified);
            let terms = nacre_ledger::SettlementParameters::from_checked_table(
                &pin.parameters().encode_to_vec(),
            )
            .map_err(|_| invalid())?
            .mining;
            let height = pin.at().height.checked_add(1).ok_or_else(invalid)?;
            let gross = if mode == MiningMode::Rowless || repair {
                0
            } else {
                pin.ledger()
                    .next_improvement_subsidy()
                    .map_err(|_| invalid())?
            };
            let cut = gross / 8;
            let (producer_award, authors) =
                nacre_rules::grants::block_shares(gross, tips).map_err(|_| invalid())?;
            let parent_free = if required > 0 && self.configured.is_some() {
                pin.ledger()
                    .ledger()
                    .mining_grant(self.payout)
                    .map_err(|_| invalid())?
                    .filter(|entry| Some(entry.id) == self.configured)
                    .map(|entry| entry.free)
            } else {
                None
            };
            Ok(TemplateRecord {
                parent: pin.snapshot(),
                payout: self.payout,
                template,
                mode,
                block_pay: terms.block_pay,
                gross,
                cut,
                authors,
                tips,
                producer_award,
                award_unlock: terms.award_unlock(height).map_err(|_| invalid())?,
                exposure: terms
                    .block_pay
                    .checked_add(gross)
                    .and_then(|sum| sum.checked_add(tips))
                    .ok_or_else(invalid)?,
                required,
                bond,
                free: (parent_free, post_tx_free),
                bond_return: (bond > 0)
                    .then(|| terms.grant_return(height))
                    .transpose()
                    .map_err(|_| invalid())?,
                warning,
            })
        }

        /// The configured payout every template must pay.
        pub(crate) fn payout(&self) -> Hash {
            self.payout
        }

        pub(crate) fn enable_signing(&mut self, mut signer: Box<dyn MiningSigner>) -> Result<()> {
            signer.enable()?;
            self.signer = Some(signer);
            Ok(())
        }

        pub(crate) fn status<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
        ) -> Result<HostMiningStatus> {
            let (activity, template) = self
                .scope
                .as_ref()
                .filter(|scope| scope.belongs_to(&node.mining_scope_identity()))
                .map_or((MiningActivity::Stopped, None), |scope| {
                    let state = scope.workers.state.lock().expect("mining scope state");
                    if scope.cancelled() {
                        (MiningActivity::Stopped, None)
                    } else {
                        (MiningActivity::Idle, state.template.clone())
                    }
                });
            let template = match (&self.scope, template) {
                (Some(scope), Some(template))
                    if node.read(Select::Head)?.snapshot() == scope.binding.parent =>
                {
                    Some(template)
                }
                _ => None,
            };
            let pin = node.read(Select::Head)?;
            // An attested template reports its exact replayed candidate.
            let backed = match &template {
                Some(ActiveTemplate::Checked(active)) => self
                    .backed
                    .as_ref()
                    .filter(|(signed, _)| signed.matches(active))
                    .map(|(signed, export)| {
                        (
                            signed,
                            // Bound to this checked publication, so a detach
                            // and return invalidates the replay evidence.
                            CandidateObservation::from_versioned_replay(
                                &pin,
                                self.configured,
                                &HeaderEnvelope::new(signed.version(), signed.header().clone()),
                                export.post_tx_ledger(),
                                export.terms(),
                                export.exposure(),
                                self.signer.as_ref().and_then(|signer| signer.public_key()),
                            ),
                        )
                    }),
                _ => None,
            };
            let observation = MiningObservation {
                payout: self.payout,
                configured: self.configured,
                activity: match (&template, &backed) {
                    (_, Some((signed, replay))) => MiningActivity::Candidate {
                        header: signed.header(),
                        replay,
                    },
                    (Some(ActiveTemplate::Checked(template)), None) => {
                        MiningActivity::Checked(template)
                    }
                    _ => activity,
                },
            };
            let mut status = node.mining_status(self.payout, Some(&observation), None)?;
            // The searched templates pin payout and zero bond at the checked parent.
            if let Some(ActiveTemplate::Rowless(id)) = template {
                status.candidate.mode = Some(MiningMode::Rowless);
                status.candidate.template = Some(id);
            }
            Ok(HostMiningStatus {
                node: status,
                signing: if self.signer.is_some() {
                    SigningState::Unlocked
                } else {
                    SigningState::Locked
                },
            })
        }

        pub(crate) fn start<S: CatalogSource, D: Clone>(
            &mut self,
            node: &Coordinator<S, D>,
        ) -> Result<Vec<DelayWork>> {
            self.running = true;
            self.refresh(node)
        }

        pub(crate) fn refresh<S: CatalogSource, D: Clone>(
            &mut self,
            node: &Coordinator<S, D>,
        ) -> Result<Vec<DelayWork>> {
            if !self.running {
                return Ok(Vec::new());
            }
            let result = self.reconcile(node);
            if result.is_err() {
                self.drain_scope(None);
            }
            result
        }

        fn reconcile<S: CatalogSource, D: Clone>(
            &mut self,
            node: &Coordinator<S, D>,
        ) -> Result<Vec<DelayWork>> {
            let binding = {
                let head = node.read(Select::Head)?;
                // Recheck the pinned grant before binding work here, even
                // if only rowless work follows. Revoked, replaced or
                // stale-epoch authority drops the signer, and work
                // continues keyless to the same payout (spec 08 §11.5).
                if let Some(signer) = self.signer.as_mut()
                    && signer.recheck(head.at(), head.ledger().ledger()).is_err()
                {
                    self.signer = None;
                }
                WorkBinding::checked(&head)?
            };
            let coordinator = node.mining_scope_identity();
            let mut retained = None;
            if let Some(scope) = &self.scope
                && (scope.cancelled()
                    || scope.binding != binding
                    || !scope.belongs_to(&coordinator))
            {
                // A new parent needs fresh jobs, but can use the completed
                // dataset and its existing reservation for the same rules and key.
                if scope.belongs_to(&coordinator) && scope.binding.key == binding.key {
                    retained = Some(FullRowlessSearch::default());
                }
                if !self.drain_scope(retained.as_mut()) {
                    return Ok(Vec::new());
                }
            }
            if self.scope.is_none() {
                let mut engine = retained.unwrap_or_default();
                if engine.dataset_key().is_some()
                    && FullRowlessSearch::light_memory_pressure() != Some(false)
                {
                    engine.release_dataset();
                }
                self.delay.refresh(node)?;
                for entry in self.delay.entries.values_mut() {
                    entry.dispatch = Weak::new();
                }
                let registration = loop {
                    if let Some(registration) = node.try_bind_mining_scope() {
                        break registration;
                    }
                    if in_mining_worker() {
                        return Ok(Vec::new());
                    }
                    let (ready, wait) = mpsc::channel();
                    node.notify_mining_scope_available(ready);
                    wait.recv().expect("mining retirement notification");
                };
                let retire = Box::new(
                    move |scope: &WorkScope, reuse: Option<&mut FullRowlessSearch>| {
                        let (mut state, retirement) =
                            registration.retire(&scope.cancelled, &scope.workers.state);
                        // Only the first retirement can hand off an idle engine. A running
                        // range owns its engine until it exits and discards it on cancellation.
                        if retirement.is_some()
                            && let Some(next) = reuse
                            && state.template.is_none()
                        {
                            std::mem::swap(&mut state.engine, next);
                        }
                        scope.finish_stop(state, retirement);
                    },
                );
                self.scope = Some(Arc::new(WorkScope::with_registration(
                    binding,
                    Some(ScopeRegistration {
                        coordinator,
                        retire,
                        budget: node.mining_work_budget(),
                    }),
                    engine,
                )));
            }
            let scope = self.scope.as_ref().expect("reconciled mining scope");
            // The ticket, running job or pending completion owns the dispatch.
            // Dropping any of them makes unfinished work eligible for retry.
            let queued = self
                .delay
                .entries
                .values_mut()
                .filter(|entry| entry.verified.is_none() && entry.dispatch.strong_count() == 0)
                .map(|entry| {
                    let dispatch = Arc::new(());
                    entry.dispatch = Arc::downgrade(&dispatch);
                    DelayWork {
                        scope: Arc::clone(scope),
                        job: entry.job.clone(),
                        _dispatch: dispatch,
                    }
                })
                .collect();
            Ok(queued)
        }

        pub(super) fn release_idle_dataset(&self) {
            if let Some(scope) = &self.scope {
                scope
                    .workers
                    .state
                    .lock()
                    .expect("mining scope state")
                    .engine
                    .release_dataset();
            }
        }

        pub(crate) fn stop(&mut self) {
            self.running = false;
            self.drain_scope(None);
            self.delay = DelayQueue::default();
        }

        fn drain_scope(&mut self, reuse: Option<&mut FullRowlessSearch>) -> bool {
            if let Some(scope) = &self.scope
                && !scope.cancel_and_drain(reuse)
            {
                return false;
            }
            self.scope = None;
            // The export holds two ledgers for one parent only.
            self.backed = None;
            true
        }

        fn require_current<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            scope: &WorkScope,
        ) -> WorkResult<()> {
            scope.check()?;
            if !self
                .scope
                .as_deref()
                .is_some_and(|active| std::ptr::eq(active, scope))
                || !scope.belongs_to(&node.mining_scope_identity())
                || scope.binding != WorkBinding::checked(&node.read(Select::Head)?)?
            {
                return Err(WorkFailure::Stale);
            }
            Ok(())
        }

        pub(crate) fn complete_delay<S: CatalogSource, D: Clone>(
            &mut self,
            node: &Coordinator<S, D>,
            done: DelayDone,
        ) -> WorkResult<()> {
            self.require_current(node, &done.work.scope)?;
            self.delay.entry_for(&done.work.job)?.record_verified(
                done.proof,
                done.seed,
                DelayCharge::Reserved {
                    _reservation: done.charge,
                },
            );
            Ok(())
        }

        pub(crate) fn eligible_delay<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            start: u64,
        ) -> WorkResult<Option<&TrialProof>> {
            let scope = self.scope.as_ref().ok_or(WorkFailure::Stale)?;
            self.require_current(node, scope)?;
            Ok(self.delay.eligible(node, start)?)
        }

        pub(crate) fn nonce<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            time_ms: u64,
        ) -> WorkResult<NonceWork> {
            self.registering_nonce(node, time_ms, &[])
        }

        /// Rowless keyless work whose child registers these signed
        /// commitments for the configured payout.
        pub(crate) fn registering_nonce<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            time_ms: u64,
            registrations: &[Vec<u8>],
        ) -> WorkResult<NonceWork> {
            let scope = self.scope.as_ref().ok_or(WorkFailure::Stale)?;
            self.require_current(node, scope)?;
            let job = rowless::RowlessJob::registering(node, self.payout, time_ms, registrations)?;
            Ok(NonceWork {
                scope: Arc::clone(scope),
                job: NonceJob::Rowless(job.template_id()?, job),
            })
        }

        pub(crate) fn checked_nonce<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            job: CheckedWorkTemplate,
            budget: WorkSearchBudget,
        ) -> WorkResult<NonceWork> {
            let scope = self.scope.as_ref().ok_or(WorkFailure::Stale)?;
            self.require_current(node, scope)?;
            if job.binding() != (scope.binding.parent, scope.binding.key)
                || job.header().producer != self.payout
            {
                return Err(WorkFailure::Stale);
            }
            Ok(NonceWork {
                scope: Arc::clone(scope),
                job: NonceJob::Checked(job, budget),
            })
        }

        pub(crate) fn complete_nonce<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            done: NonceDone,
        ) -> WorkResult<Option<(BlockInput, Hash)>> {
            self.require_current(node, &done.scope)?;
            let NonceOutcome::Rowless(hit) = done.outcome else {
                return Err(WorkFailure::Stale);
            };
            let result = hit.map(|hit| {
                hit.complete_pinned(node, || self.require_current(node, &done.scope).is_ok())
            });
            self.require_current(node, &done.scope)?;
            Ok(result.transpose()?)
        }

        /// Complete against the host's current checked selection.
        pub(crate) fn complete_checked_nonce<S: CatalogSource, D: Clone>(
            &self,
            node: &Coordinator<S, D>,
            done: NonceDone,
            current: &CheckedWorkTemplate,
        ) -> WorkResult<Option<(BlockInput, Hash)>> {
            self.require_current(node, &done.scope)?;
            let NonceOutcome::Checked { template, hit } = done.outcome else {
                return Err(WorkFailure::Stale);
            };
            if !template.matches(current) {
                return Err(WorkFailure::Stale);
            }
            let mut checked_headroom = false;
            let result = match hit {
                Some(hit) => hit
                    .complete(node, current, || {
                        if !checked_headroom && !done.scope.cancelled() {
                            // Resolve contention before the light check holds its
                            // own reservation and would skew the capacity reading.
                            checked_headroom = done.scope.make_room_for_light_check();
                        }
                        !done.scope.cancelled()
                    })
                    .map(Some),
                None => Ok(None),
            };
            self.require_current(node, &done.scope)?;
            Ok(result?)
        }
    }

    impl Drop for MiningWork {
        fn drop(&mut self) {
            self.stop();
        }
    }

    pub(crate) struct DelayWork {
        pub(crate) scope: Arc<WorkScope>,
        job: DelayJob,
        _dispatch: Arc<()>,
    }

    impl DelayWork {
        pub(crate) fn start(&self) -> u64 {
            self.job.start()
        }

        /// Checkpoints run on the calling thread and must return promptly.
        /// Use the scope's `request_stop` to signal cancellation. A checkpoint
        /// must never wait for a lock the host may hold while stopping.
        pub(crate) fn generate(self, checkpoint: impl FnMut()) -> WorkResult<DelayDone> {
            let scope = Arc::clone(&self.scope);
            let proof_bytes =
                DelayProof::allocation_bytes(&self.job.parameters).map_err(Failure::from)?;
            let mut worker = scope.enter(WorkerKind::Delay { proof_bytes })?;
            let mut charge = worker
                .reservation
                .as_mut()
                .expect("delay worker reservation")
                .split(proof_bytes, 0);
            // These locals drop before the worker guard, including on unwind.
            let (work, mut checkpoint) = (self, checkpoint);
            let mut keep_running = || {
                checkpoint();
                !scope.cancelled()
            };
            let result = DelayProof::generate_while(
                &work.job.input,
                &work.job.parameters,
                &mut keep_running,
            )
            .and_then(|generated| {
                let Some((proof, _)) = generated else {
                    return Ok(None);
                };
                charge.set_resident(proof_bytes);
                Ok(proof
                    .verify_while(&work.job.input, &work.job.parameters, keep_running)?
                    .map(|seed| (proof, seed.hash())))
            });
            scope.check()?;
            let (proof, seed) = result.map_err(Failure::from)?.ok_or(WorkFailure::Stale)?;
            Ok(DelayDone {
                work,
                proof,
                seed,
                charge,
            })
        }
    }

    pub(crate) struct DelayDone {
        work: DelayWork,
        proof: DelayProof,
        seed: Hash,
        charge: Reservation,
    }

    pub(crate) struct NonceWork {
        pub(crate) scope: Arc<WorkScope>,
        job: NonceJob,
    }

    enum NonceJob {
        Rowless(Hash, rowless::RowlessJob),
        Checked(CheckedWorkTemplate, WorkSearchBudget),
    }

    impl NonceWork {
        /// The checked parent and zero-nonce template ID of rowless work.
        pub(crate) fn rowless(&self) -> Option<(BranchSnapshot, Hash)> {
            match &self.job {
                NonceJob::Rowless(id, job) => Some((job.parent(), *id)),
                NonceJob::Checked(..) => None,
            }
        }

        /// The progress callback runs on the thread that owns the template.
        /// It must return promptly without blocking so the host can drain.
        /// It receives no digest or verdict.
        pub(crate) fn search(
            self,
            start: u128,
            count: u64,
            workers: NonZeroUsize,
            mut progress: impl FnMut(u128),
        ) -> WorkResult<NonceDone> {
            self.search_with_checkpoints(start, count, workers, move |nonce| {
                if let Some(nonce) = nonce {
                    progress(nonce);
                }
            })
        }

        /// Setup checkpoints receive no nonce. Both setup and nonce callbacks
        /// must return promptly without blocking. A busy template rejects a
        /// synchronous search from any mining callback with
        /// `WorkFailure::ReentrantSearch`.
        pub(crate) fn search_with_checkpoints(
            self,
            start: u128,
            count: u64,
            workers: NonZeroUsize,
            checkpoint: impl FnMut(Option<u128>),
        ) -> WorkResult<NonceDone> {
            let scope = Arc::clone(&self.scope);
            let (template, budget) = match &self.job {
                NonceJob::Rowless(id, _) => (ActiveTemplate::Rowless(*id), None),
                NonceJob::Checked(job, budget) => {
                    (ActiveTemplate::Checked(job.clone()), Some(*budget))
                }
            };
            let mut worker = scope.enter(WorkerKind::Nonce(template, budget))?;
            // Own the checkpoint below the guard so its captures drop first.
            let (work, mut checkpoint) = (self, checkpoint);
            let engine = worker.engine.as_mut().expect("nonce worker engine");
            let range = (start, count);
            let keep_running = |nonce| {
                if scope.cancelled() {
                    return false;
                }
                checkpoint(nonce);
                !scope.cancelled()
            };
            let result = match work.job {
                NonceJob::Rowless(_, job) => job
                    .search_while(engine, range, workers, &scope.cancelled, keep_running)
                    .map(NonceOutcome::Rowless),
                NonceJob::Checked(job, budget) => job
                    .search_while_with_cancel(
                        engine,
                        range,
                        workers,
                        budget,
                        &scope.cancelled,
                        keep_running,
                    )
                    .map(|hit| NonceOutcome::Checked { template: job, hit }),
            };
            scope.check()?;
            Ok(NonceDone {
                scope: Arc::clone(&scope),
                outcome: result?,
            })
        }
    }

    /// Opaque worker result. Completion rechecks the published head and
    /// the exact template before exposing a hit or exhaustion.
    pub(crate) struct NonceDone {
        scope: Arc<WorkScope>,
        outcome: NonceOutcome,
    }

    enum NonceOutcome {
        Rowless(Option<rowless::RowlessHit>),
        Checked {
            template: CheckedWorkTemplate,
            hit: Option<CheckedWorkHit>,
        },
    }
}

/// Pool templates are replayed on the checked head before any work.
#[allow(
    dead_code,
    reason = "Path-included delay and order tests do not run the host runner"
)]
pub(crate) mod pool {
    use nacre_codec::Hash;
    use nacre_exam::CatalogSource;
    use nacre_order::node::{Coordinator, Failure, Select};
    use nacre_order::{CheckedWorkRequest, CheckedWorkTemplate, HeaderEnvelope, OrderParameters};

    /// Why a pool template was not issued as work.
    #[derive(Debug)]
    pub(crate) enum PoolRefusal {
        /// The template pays a destination other than the configured payout.
        Payout,
        /// The package length or part root differs from the local replay.
        Package,
        /// The header is malformed, carries a nonce, bond or score authority,
        /// replay found no landing, or another field differs.
        Template,
        /// The template's parent is not the published head.
        Stale,
        /// Local replay failed.
        Node(Failure),
    }

    /// Replay a pool's claimed zero-nonce keyless header for `payout` on
    /// the published head. Only the locally replayed template is returned.
    /// Its header must equal the claim byte for byte, in the version the
    /// checked parent's rules select.
    pub(crate) fn check<S: CatalogSource, D: Clone>(
        node: &Coordinator<S, D>,
        payout: Hash,
        claimed: &[u8],
        request: CheckedWorkRequest<'_>,
    ) -> Result<CheckedWorkTemplate, PoolRefusal> {
        let (parent, rules) = {
            let pin = node.read(Select::Head).map_err(PoolRefusal::Node)?;
            let rules = OrderParameters::from_checked(pin.parameters())
                .map_err(|error| PoolRefusal::Node(error.into()))?;
            (pin.snapshot(), rules)
        };
        let envelope =
            HeaderEnvelope::decode_bounded(claimed, &rules).map_err(|_| PoolRefusal::Template)?;
        let claimed = envelope.fields();
        if claimed.nonce != 0 || claimed.bond != 0 || claimed.score_auth.is_some() {
            return Err(PoolRefusal::Template);
        }
        if claimed.producer != payout {
            return Err(PoolRefusal::Payout);
        }
        if claimed.parent != parent.head.block_id
            || Some(claimed.height) != parent.head.height.checked_add(1)
        {
            return Err(PoolRefusal::Stale);
        }
        let template =
            match CheckedWorkTemplate::prepare(node, parent, payout, claimed.time_ms, request) {
                Ok(Some(template)) => template,
                Ok(None) => return Err(PoolRefusal::Template),
                Err(Failure::WrongBranch) => return Err(PoolRefusal::Stale),
                Err(error) => return Err(PoolRefusal::Node(error)),
            };
        let local = template.header();
        if local.package_bytes != claimed.package_bytes || local.part_root != claimed.part_root {
            return Err(PoolRefusal::Package);
        }
        if HeaderEnvelope::new(template.version(), local.clone()) != envelope {
            return Err(PoolRefusal::Template);
        }
        Ok(template)
    }
}

/// The unattended keyless runner of the host that publishes the checked
/// head. Workers hash without the host lock. Every template is rebuilt on
/// the current checked parent and completion rechecks it under the lock.
/// Producer work the host feeds is mined before an empty block.
#[allow(
    dead_code,
    reason = "Path-included delay and order tests do not run the host runner"
)]
pub(crate) mod host {
    use std::num::NonZeroUsize;
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    use nacre_codec::Hash;
    use nacre_exam::CatalogSource;
    use nacre_order::node::{At, BlockInput, Coordinator, Failure, MiningMode, Select, Staging};
    use nacre_order::{BackedWork, CheckedWorkRequest, CheckedWorkTemplate, WorkSearchBudget};

    use super::lifecycle::{
        DelayWork, HostMiningStatus, MiningSigner, MiningWork, NonceDone, NonceWork,
        TemplateRecord, WorkFailure, WorkScope,
    };
    use super::pool::{self, PoolRefusal};

    /// What the runner tells status readers it is doing.
    #[derive(Clone, Copy)]
    pub(crate) enum Activity<'a> {
        Stopped,
        /// Running between searches.
        Idle,
        Candidate(&'a TemplateRecord),
        Finished(Option<At>),
    }

    /// Producer work for the next block, mined before an empty block.
    pub(crate) enum Fed {
        /// Replayed checked work: a scored landing or queued transfers.
        Checked(CheckedWorkTemplate),
        Scored(BackedWork),
        /// Signed commitments for a rowless keyless child.
        Registrations(Vec<Vec<u8>>),
    }

    /// One fed template and the commitments its block registers.
    pub(crate) struct Feed {
        pub(crate) work: Fed,
        pub(crate) registered: Vec<Hash>,
    }

    /// The inputs of the next template on the published head.
    pub(crate) struct Next {
        /// Host time clamped into the header window of the head's child.
        pub(crate) time_ms: u64,
        /// The producer input generation read with the feed.
        pub(crate) generation: u64,
        pub(crate) feed: Option<Feed>,
    }

    /// Access to the checked node owned by the host.
    pub(crate) trait Host: Sync {
        type Source: CatalogSource;
        type Data: Clone;
        type Error: From<WorkFailure>;

        /// Run on the checked node under the host lock. Refuse once stopping.
        fn node<T>(
            &self,
            run: impl FnOnce(&mut Coordinator<Self::Source, Self::Data>) -> Result<T, Self::Error>,
        ) -> Result<T, Self::Error>;

        /// Polled without the host lock at every worker checkpoint.
        fn stopping(&self) -> bool;

        /// Changes whenever new producer input may exist. Polled without
        /// the host lock at every worker checkpoint of an empty block.
        fn generation(&self) -> u64 {
            0
        }

        /// Read the child time and producer inputs on one published parent.
        /// A parent replaced during preparation returns `None` and rebinds.
        /// A current parent with no producer inputs yields empty work.
        fn next(&self, payout: Hash, now_ms: u64) -> Result<Option<Next>, Self::Error> {
            let _ = payout;
            let time_ms =
                self.node(|node| Ok(child_time(node, now_ms).map_err(WorkFailure::from)?))?;
            Ok(Some(Next {
                time_ms,
                generation: self.generation(),
                feed: None,
            }))
        }

        /// Run `stage` under the host lock. Once a fed block is staged as
        /// the head, the host records its registrations in the same
        /// critical section.
        fn stage(
            &self,
            registered: &[Hash],
            stage: impl FnOnce(&mut Coordinator<Self::Source, Self::Data>) -> Result<Mined, Self::Error>,
        ) -> Result<Mined, Self::Error> {
            let _ = registered;
            self.node(stage)
        }

        /// Record the host's activity on the checked head.
        fn publish(&mut self, activity: Activity<'_>) -> Result<(), Self::Error>;

        /// Publish the rate of completed nonce checkpoints, or `None` before
        /// a search that has none yet.
        fn hash_rate(&self, _rate: Option<u64>) {}

        /// Record the outcome of an issued search.
        fn searched(&self, _outcome: &Mined) {}

        /// Whether `run` may retry after this error, for example while VM
        /// capacity is held elsewhere.
        fn transient(error: &Self::Error) -> bool;

        /// Whether new work may start now. A host that is not ready
        /// publishes why and `run` waits. An error ends `run`.
        fn ready(&mut self) -> Result<bool, Self::Error> {
            Ok(true)
        }

        /// Polled without the host lock at every worker checkpoint: the
        /// running search must end now and release its work memory.
        fn shed(&self) -> bool {
            false
        }
    }

    /// Consecutive transient refusals `run` retries before it reports the
    /// last one, about ten minutes of one-second pauses. Readiness waits do
    /// not count.
    pub(crate) const TRANSIENT_RETRIES: u32 = 600;

    /// What one bounded nonce range produced.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Mined {
        /// A hit that matched the current template was staged as the head.
        Staged(At),
        /// The range ended with no hit.
        Exhausted,
        /// The parent, key or template changed, new producer input
        /// preempted an empty block, or stop was requested.
        Stale,
    }

    /// Counts completed nonces over the time spent hashing. Each range
    /// starts its clock at its first completed nonce, so building the
    /// dataset, preparing a template or a pause between two ranges is never
    /// part of a rate. Ranges on one parent share a sample, because a fast
    /// host finishes a whole range within one.
    #[derive(Default)]
    pub(crate) struct Sample {
        since: Option<Instant>,
        time: Duration,
        hashes: u64,
        /// This search had a full sample.
        full: bool,
    }

    impl Sample {
        const TIME: Duration = Duration::from_secs(1);

        /// Another range begins. Its first nonce starts the clock again.
        pub(crate) fn range(&mut self) {
            self.since = None;
        }

        /// Count one nonce completed at `now`. A full sample returns its
        /// rate and starts the next one there. The rate is at least one,
        /// because a zero would say that nothing was hashed.
        pub(crate) fn completed(&mut self, now: Instant) -> Option<u64> {
            let since = self.since.replace(now)?;
            self.time += now.saturating_duration_since(since);
            self.hashes = self.hashes.saturating_add(1);
            if self.time < Self::TIME {
                return None;
            }
            let rate = self.rate();
            (self.time, self.hashes, self.full) = (Duration::ZERO, 0, true);
            rate
        }

        /// The rate of a search that ended before its first full sample.
        pub(crate) fn short(&self) -> Option<u64> {
            if self.full { None } else { self.rate() }
        }

        fn rate(&self) -> Option<u64> {
            let time = self.time.as_nanos();
            if self.hashes == 0 || time == 0 {
                return None;
            }
            let rate = u128::from(self.hashes) * 1_000_000_000 / time;
            Some(u64::try_from(rate).unwrap_or(u64::MAX).max(1))
        }
    }

    /// Setup and hashing time allowed for one range of fed checked work.
    /// The process work account still bounds dataset and VM memory.
    const FED_RANGE_TIME: Duration = Duration::from_secs(3_600);

    /// Host mining to one configured payout.
    pub(crate) struct Runner<H: Host> {
        host: H,
        work: MiningWork,
        delays: Vec<DelayWork>,
        scope: Option<Arc<WorkScope>>,
        workers: NonZeroUsize,
        /// The sample of the last range, while the next one goes on with it.
        sample: Option<Sample>,
    }

    impl<H: Host> Runner<H> {
        /// Start stopped-and-locked work for `payout` with no grant and
        /// publish the idle host state.
        pub(crate) fn start(
            host: H,
            payout: Hash,
            workers: NonZeroUsize,
        ) -> Result<Self, H::Error> {
            Self::configured(host, payout, None, None, workers)
        }

        pub(crate) fn configured(
            mut host: H,
            payout: Hash,
            grant: Option<Hash>,
            signer: Option<Box<dyn MiningSigner>>,
            workers: NonZeroUsize,
        ) -> Result<Self, H::Error> {
            let mut work = MiningWork::new(payout, grant);
            if let Some(signer) = signer {
                work.enable_signing(signer).map_err(WorkFailure::from)?;
            }
            let delays = host.node(|node| Ok(work.start(node).map_err(WorkFailure::from)?))?;
            host.publish(Activity::Idle)?;
            Ok(Self {
                host,
                work,
                delays,
                scope: None,
                workers,
                sample: None,
            })
        }

        pub(crate) fn host(&self) -> &H {
            &self.host
        }

        pub(crate) fn host_mut(&mut self) -> &mut H {
            &mut self.host
        }

        /// The host view from `MiningWork::status`.
        pub(crate) fn status(&self) -> Result<HostMiningStatus, H::Error> {
            self.host
                .node(|node| Ok(self.work.status(node).map_err(WorkFailure::from)?))
        }

        /// Delay jobs the runner holds for the checked parent.
        pub(crate) fn delays(&self) -> usize {
            self.delays.len()
        }

        /// Rebind after a checked publication. A stale scope drains first.
        pub(crate) fn refresh(&mut self) -> Result<(), H::Error> {
            let Self {
                host,
                work,
                delays,
                sample,
                ..
            } = self;
            // The next search is on another parent or other inputs.
            *sample = None;
            host.node(|node| {
                // A held ticket keeps its job from being issued again, so
                // release them before asking for the current jobs.
                delays.clear();
                *delays = work.refresh(node).map_err(WorkFailure::from)?;
                Ok(())
            })
        }

        /// Replay a pool template for the configured payout on the head.
        pub(crate) fn pool(
            &self,
            claimed: &[u8],
            request: CheckedWorkRequest<'_>,
        ) -> Result<Result<CheckedWorkTemplate, PoolRefusal>, H::Error> {
            let payout = self.work.payout();
            self.host
                .node(|node| Ok(pool::check(node, payout, claimed, request)))
        }

        /// Search `count` nonces from `start` on a fresh rowless template.
        /// `observe` runs on this thread at each nonce checkpoint while the
        /// worker waits. A stopping host cancels the scope at the next
        /// checkpoint, including during dataset setup. A hit is staged only
        /// if the exact template is still current. The published host
        /// state shows the template while it is searched.
        pub(crate) fn search(
            &mut self,
            time_ms: u64,
            start: u128,
            count: u64,
            observe: impl FnMut(&Self, u128),
        ) -> Result<Mined, H::Error> {
            self.rowless(time_ms, (&[], &[]), None, (start, count), observe)
        }

        /// Search a checked template, for example one bounded full
        /// comparison from `pool`, within `budget`. The published host
        /// state shows the template while it is searched.
        pub(crate) fn search_checked(
            &mut self,
            template: &CheckedWorkTemplate,
            budget: WorkSearchBudget,
            start: u128,
            count: u64,
            observe: impl FnMut(&Self, u128),
        ) -> Result<Mined, H::Error> {
            self.checked(template, None, budget, &[], (start, count), observe)
        }

        /// A rowless template with these signed `registrations` (IDs in
        /// `registered`). An empty block searched with `preempt` ends as
        /// stale once the producer input generation leaves that value.
        fn rowless(
            &mut self,
            time_ms: u64,
            (registrations, registered): (&[Vec<u8>], &[Hash]),
            preempt: Option<u64>,
            range: (u128, u64),
            observe: impl FnMut(&Self, u128),
        ) -> Result<Mined, H::Error> {
            let Some((nonce, record)) = self.issue(|work, node| {
                let nonce = work.registering_nonce(node, time_ms, registrations)?;
                let (_, template) = nonce.rowless().expect("rowless nonce work");
                let pin = node.read(Select::Head)?;
                let record = work.record(
                    &pin,
                    (template, MiningMode::Rowless, 0, false),
                    (0, 0, None),
                    None,
                )?;
                Ok((nonce, record))
            })?
            else {
                return Ok(Mined::Stale);
            };
            self.searching(Activity::Candidate(&record), |runner| {
                runner.hash(
                    nonce,
                    range,
                    preempt,
                    registered,
                    observe,
                    |work, node, done| work.complete_nonce(node, done),
                )
            })
        }

        fn checked(
            &mut self,
            template: &CheckedWorkTemplate,
            record: Option<TemplateRecord>,
            budget: WorkSearchBudget,
            registered: &[Hash],
            range: (u128, u64),
            observe: impl FnMut(&Self, u128),
        ) -> Result<Mined, H::Error> {
            let Some((nonce, record)) = self.issue(|work, node| {
                let nonce = work.checked_nonce(node, template.clone(), budget)?;
                let record = match record {
                    Some(record) => record,
                    None => work.checked_record(node, template, None, None)?,
                };
                Ok((nonce, record))
            })?
            else {
                return Ok(Mined::Stale);
            };
            self.searching(Activity::Candidate(&record), |runner| {
                runner.hash(
                    nonce,
                    range,
                    None,
                    registered,
                    observe,
                    |work, node, done| work.complete_checked_nonce(node, done, template),
                )
            })
        }

        /// Publish the searched template, then clear it on every exit. Only
        /// the next range on the same parent goes on with the last sample.
        /// Any other search starts without a rate, before its template shows.
        fn searching(
            &mut self,
            activity: Activity<'_>,
            search: impl FnOnce(&mut Self) -> Result<Mined, H::Error>,
        ) -> Result<Mined, H::Error> {
            if self.sample.is_none() {
                self.host.hash_rate(None);
            }
            self.host.publish(activity)?;
            let mined = search(self);
            if !matches!(mined, Ok(Mined::Exhausted)) {
                self.sample = None;
            }
            let at = match &mined {
                Ok(Mined::Staged(at)) => Some(*at),
                _ => None,
            };
            let idle = self.host.publish(Activity::Finished(at));
            let mined = mined?;
            self.host.searched(&mined);
            idle?;
            Ok(mined)
        }

        fn issue<T>(
            &self,
            issue: impl FnOnce(&MiningWork, &Coordinator<H::Source, H::Data>) -> Result<T, WorkFailure>,
        ) -> Result<Option<T>, H::Error> {
            if self.host.stopping() {
                return Ok(None);
            }
            match self.host.node(|node| Ok(issue(&self.work, node))) {
                Ok(Ok(nonce)) => Ok(Some(nonce)),
                Ok(Err(WorkFailure::Stale)) => Ok(None),
                Ok(Err(error)) => Err(error.into()),
                Err(_) if self.host.stopping() => Ok(None),
                Err(error) => Err(error),
            }
        }

        fn hash(
            &mut self,
            nonce: NonceWork,
            (start, count): (u128, u64),
            preempt: Option<u64>,
            registered: &[Hash],
            mut observe: impl FnMut(&Self, u128),
            complete: impl FnOnce(
                &MiningWork,
                &Coordinator<H::Source, H::Data>,
                NonceDone,
            ) -> Result<Option<(BlockInput, Hash)>, WorkFailure>,
        ) -> Result<Mined, H::Error> {
            let scope = Arc::clone(&nonce.scope);
            self.scope = Some(Arc::clone(&scope));
            let (reached, progress) = mpsc::channel();
            let (resume, resumed) = mpsc::channel::<()>();
            let workers = self.workers;
            // Taken out while `observe` borrows the runner.
            let mut sample = self.sample.take().unwrap_or_default();
            sample.range();
            let host = &self.host;
            let done = std::thread::scope(|threads| {
                // Owned here so an unwinding `observe` releases the worker.
                let resume = resume;
                let worker = threads.spawn(move || {
                    nonce.search_with_checkpoints(start, count, workers, move |nonce| {
                        if host.stopping()
                            || host.shed()
                            || preempt.is_some_and(|seen| host.generation() != seen)
                        {
                            scope.request_stop();
                            return;
                        }
                        if let Some(nonce) = nonce
                            && reached.send(nonce).is_ok()
                        {
                            let _ = resumed.recv();
                        }
                    })
                });
                for nonce in progress {
                    if let Some(rate) = sample.completed(Instant::now()) {
                        host.hash_rate(Some(rate));
                    }
                    observe(self, nonce);
                    let _ = resume.send(());
                }
                worker.join().expect("mining worker")
            });
            if let Some(rate) = sample.short() {
                self.host.hash_rate(Some(rate));
            }
            self.sample = Some(sample);
            let done = match done {
                Ok(done) => done,
                Err(WorkFailure::Stale) => return Ok(Mined::Stale),
                Err(error) => return Err(error.into()),
            };
            // A stopping host accepts no new block, even a current hit.
            if self.host.stopping() || self.host.shed() {
                return Ok(Mined::Stale);
            }
            let work = &self.work;
            stage_found(&self.host, registered, preempt, |node| {
                complete(work, node, done).map(|found| found.map(|(input, _)| input))
            })
        }

        /// The last searched scope: cancelled, and its delay and nonce
        /// workers.
        pub(crate) fn scope(&self) -> Option<(bool, [usize; 2])> {
            self.scope
                .as_ref()
                .map(|scope| (scope.cancelled(), scope.active_workers()))
        }

        /// Mine on the checked head until the host stops or `until` accepts
        /// an outcome. Each round waits until the host is ready, then first
        /// takes the host's producer work for the head and otherwise an
        /// empty block. `clock` supplies the host time, clamped into the
        /// header window of each parent. Each staged or stale outcome
        /// rebinds to the new head. Transient refusals retry after a pause,
        /// at most [`TRANSIENT_RETRIES`] in a row.
        pub(crate) fn run(
            &mut self,
            mut clock: impl FnMut() -> u64,
            range: u64,
            mut until: impl FnMut(&Mined) -> bool,
        ) -> Result<(), H::Error> {
            let mut next = 0u128;
            let mut refused = 0u32;
            while !self.host.stopping() {
                match self.host.ready() {
                    Ok(true) => {}
                    Ok(false) => {
                        if self.host.shed() {
                            self.work.release_idle_dataset();
                        }
                        self.pause();
                        continue;
                    }
                    Err(_) if self.host.stopping() => break,
                    Err(error) => return Err(error),
                }
                let now = clock();
                let mined = self
                    .host
                    .next(self.work.payout(), now)
                    .and_then(|work| match work {
                        Some(work) => self.mine(work, (next, range)),
                        None => Ok(Mined::Stale),
                    });
                let mined = match mined {
                    Ok(mined) => {
                        refused = 0;
                        mined
                    }
                    Err(_) if self.host.stopping() => break,
                    Err(error) if H::transient(&error) && refused < TRANSIENT_RETRIES => {
                        refused += 1;
                        self.pause();
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                match mined {
                    Mined::Exhausted => {
                        // The next template may repeat a clamped time.
                        next = next.checked_add(u128::from(range)).unwrap_or(0);
                    }
                    Mined::Staged(_) | Mined::Stale => {
                        next = 0;
                        if !self.host.stopping()
                            && let Err(error) = self.refresh()
                            && !self.host.stopping()
                        {
                            return Err(error);
                        }
                    }
                }
                if until(&mined) {
                    break;
                }
            }
            Ok(())
        }

        /// One range on the host's next template.
        fn mine(&mut self, next: Next, range: (u128, u64)) -> Result<Mined, H::Error> {
            let Next {
                time_ms,
                generation,
                feed,
            } = next;
            let quiet = |_: &Self, _| {};
            match feed {
                None => self.rowless(time_ms, (&[], &[]), Some(generation), range, quiet),
                Some(Feed {
                    work: Fed::Registrations(signed),
                    registered,
                }) => self.rowless(time_ms, (&signed, &registered), None, range, quiet),
                Some(Feed { work, registered }) => {
                    let budget = WorkSearchBudget {
                        dataset_bytes: u64::MAX,
                        scratch_bytes: u64::MAX,
                        attempts: range.1,
                        deadline: Instant::now() + FED_RANGE_TIME,
                    };
                    let (template, record) = match work {
                        Fed::Checked(template) => (template, None),
                        Fed::Scored(scored) => {
                            match self
                                .host
                                .node(|node| Ok(self.work.select_scored(node, scored)))?
                            {
                                Ok(selected) => (selected.template, Some(selected.record)),
                                Err(WorkFailure::Stale) => return Ok(Mined::Stale),
                                Err(error) => return Err(error.into()),
                            }
                        }
                        Fed::Registrations(_) => unreachable!("registrations are rowless"),
                    };
                    self.checked(&template, record, budget, &registered, range, quiet)
                }
            }
        }

        fn pause(&self) {
            for _ in 0..10 {
                if self.host.stopping() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }

        /// Drain delays and VM work, publish the stopped state, then drop
        /// the runner's handle on the host. Returns the last searched
        /// scope's state after the drain.
        pub(crate) fn drain(mut self) -> Result<Option<(bool, [usize; 2])>, H::Error> {
            self.delays.clear();
            self.work.stop();
            let drained = self.scope();
            self.host.publish(Activity::Stopped)?;
            Ok(drained)
        }
    }

    /// Stage a found block as the head under the host lock. A private check
    /// that must score runs between two locked passes, with the lock released,
    /// so the host keeps serving while it scores (spec 03 Backends and node
    /// scoring). The second pass repeats every check of the first and uses the
    /// scored rows only for the same check.
    pub(crate) fn stage_found<H: Host>(
        host: &H,
        registered: &[Hash],
        preempt: Option<u64>,
        complete: impl FnOnce(
            &Coordinator<H::Source, H::Data>,
        ) -> Result<Option<BlockInput>, WorkFailure>,
    ) -> Result<Mined, H::Error> {
        let mut complete = Some(complete);
        let mut checked = None;
        loop {
            let mut deferred = None;
            let staged = host.stage(registered, |node| {
                if preempt.is_some_and(|seen| host.generation() != seen) {
                    return Ok(Mined::Stale);
                }
                let staging = match checked.take() {
                    Some(rows) => node.stage_checked(rows),
                    None => {
                        let complete = complete.take().expect("one completed block");
                        let input = match complete(node) {
                            Ok(Some(input)) => input,
                            Ok(None) => return Ok(Mined::Exhausted),
                            Err(WorkFailure::Stale) => return Ok(Mined::Stale),
                            Err(error) => return Err(error.into()),
                        };
                        node.stage_or_check(input)
                    }
                };
                let id = match staging.map_err(WorkFailure::from)? {
                    Staging::Staged(id) => id,
                    Staging::Check(check) => {
                        // Nothing is retained yet: the host records nothing
                        // for a block that is not staged.
                        deferred = Some(check);
                        return Ok(Mined::Stale);
                    }
                };
                node.follow([]).map_err(WorkFailure::from)?;
                let head = node.read(Select::Head).map_err(WorkFailure::from)?.at();
                // Another branch may still be heavier than the new block.
                Ok(if head.block_id == id {
                    Mined::Staged(head)
                } else {
                    Mined::Stale
                })
            });
            let Some(check) = deferred else {
                return match staged {
                    Err(_) if host.stopping() => Ok(Mined::Stale),
                    staged => staged,
                };
            };
            // A stopping host accepts no new block.
            if host.stopping() {
                return Ok(Mined::Stale);
            }
            checked = Some(check.run());
        }
    }

    /// Clamp a host time into the header window of the head's child.
    pub(crate) fn child_time<S: CatalogSource, D: Clone>(
        node: &Coordinator<S, D>,
        now_ms: u64,
    ) -> Result<u64, Failure> {
        let window = node.read(Select::Head)?.child_times()?;
        Ok(now_ms.clamp(*window.start(), *window.end()))
    }
}
