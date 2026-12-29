//! Branch work verification and local search using the shared RandomX engine
//! (06 Work definition).

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use nacre_codec::{Decode, Encode, Error, Hash};
use nacre_exam::CatalogSource;
use nacre_host::{Budget, Request, Reservation};
use nacre_randomx::{Cache, Dataset, Error as RandomxError, Vm};

use crate::node::{
    self, BlockInput, BranchSnapshot, Coordinator, Failure, MiningMode, ReadPin, ScoredBudget,
    Select, TransactionBudget, TransactionOutcome,
};
use crate::{BlockHeader, BlockVersion, HeaderEnvelope, TrialProof, wire::ROWS_PER_COMPARISON};

pub use nacre_rules::{WORK_UNAVAILABLE, work_hash, work_key_height};
pub(crate) use nacre_rules::{preparation_height, prepared_key_height};

#[path = "work/backed.rs"]
mod backed;
pub(crate) use backed::{BackedCommitments, BackedExport, BackedScoredTemplate};
pub use backed::{BackedWork, BackedWorkTemplate, BackingRefusal};

/// Dataset identity includes the active RuleSet, which commits the work definition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkDatasetKey {
    rules: Hash,
    key: Hash,
}

impl WorkDatasetKey {
    /// Resolve the raw key ID on the checked parent branch, including genesis.
    pub fn for_child(
        rules: Hash,
        height: u64,
        ancestor_id: impl FnOnce(u64) -> Option<Hash>,
    ) -> Result<Self, Error> {
        let key = ancestor_id(work_key_height(height)?).ok_or(WORK_UNAVAILABLE)?;
        Ok(Self { rules, key })
    }

    pub fn ancestor_id(self) -> Hash {
        self.key
    }

    /// Resolve the next child's key and RuleSet from a checked parent.
    pub fn for_parent<D: Clone>(pin: &ReadPin<'_, D>) -> node::Result<Self> {
        let height = pin
            .at()
            .height
            .checked_add(1)
            .ok_or(Failure::Invalid("height"))?;
        let rules = pin
            .header()
            .map_or_else(|| pin.genesis().rules, |h| h.rules);
        Ok(Self::for_child(rules, height, |height| {
            pin.ancestor(height).ok().map(|at| at.block_id)
        })?)
    }
}

/// The producer inputs for checked keyless work on the published head.
#[derive(Clone, Copy)]
pub enum CheckedWorkRequest<'a> {
    Transactions {
        registrations: &'a [&'a [u8]],
        transactions: &'a [&'a [u8]],
    },
    Scored {
        trial: &'a TrialProof,
        signed: &'a [&'a [u8]],
        payloads: &'a BTreeMap<Hash, Vec<u8>>,
        transactions: &'a [&'a [u8]],
        budget: Option<(ScoredBudget, TransactionBudget)>,
    },
}

/// Caller allowances for one range. The process work account also applies.
#[derive(Clone, Copy, Debug)]
pub struct WorkSearchBudget {
    pub dataset_bytes: u64,
    /// Peak bytes for cache setup or the active VM buffers.
    pub scratch_bytes: u64,
    pub attempts: u64,
    /// Setup and hashing must finish before this instant.
    pub deadline: Instant,
}

impl WorkSearchBudget {
    /// Check the exclusive end of the search allowance.
    pub fn remaining_at(self, now: Instant) -> node::Result<Duration> {
        self.deadline
            .checked_duration_since(now)
            .filter(|time| !time.is_zero())
            .ok_or(Failure::StagingCapacity("nonce search time"))
    }

    fn workers(
        self,
        now: Instant,
        count: u64,
        workers: NonZeroUsize,
        cold: bool,
    ) -> node::Result<NonZeroUsize> {
        if count > self.attempts {
            return Err(Failure::StagingCapacity("nonce attempts"));
        }
        self.remaining_at(now)?;
        if self.dataset_bytes < Dataset::memory_bytes() {
            return Err(Failure::StagingCapacity("nonce dataset bytes"));
        }
        if cold && self.scratch_bytes < Cache::MEMORY_BYTES {
            return Err(Failure::StagingCapacity("nonce scratch bytes"));
        }
        let slots = usize::try_from(self.scratch_bytes / Vm::MEMORY_BYTES).unwrap_or(usize::MAX);
        NonZeroUsize::new(workers.get().min(slots))
            .ok_or(Failure::StagingCapacity("nonce scratch bytes"))
    }
}

/// Exact, immutable output of production template replay. Raw block bytes
/// and claimed outcomes cannot be converted into a checked template.
#[derive(Clone)]
pub struct CheckedWorkTemplate(Arc<CheckedTemplate>);

struct CheckedTemplate {
    parent: BranchSnapshot,
    key: WorkDatasetKey,
    header: BlockHeader,
    input: BlockInput,
    transactions: TransactionOutcome,
    required_bond: u128,
    kind: HeaderKind,
}

impl CheckedTemplate {
    fn matches(&self, current: &Self) -> bool {
        self.parent == current.parent
            && self.key == current.key
            && self.kind == current.kind
            && self.input.header == current.input.header
            && self.input.body == current.input.body
            && self.input.payloads == current.input.payloads
    }
}

impl CheckedWorkTemplate {
    /// Replay the request against the expected published head before issuing work.
    pub fn prepare<S: CatalogSource, D: Clone>(
        node: &Coordinator<S, D>,
        parent: BranchSnapshot,
        payout: Hash,
        time_ms: u64,
        request: CheckedWorkRequest<'_>,
    ) -> node::Result<Option<Self>> {
        Self::prepare_explained(node, parent, payout, time_ms, request, &mut |_| {})
    }

    /// [`Self::prepare`], handing the landing decision of each compared
    /// released edit to `decided`, whether or not it lands.
    pub fn prepare_explained<S: CatalogSource, D: Clone>(
        node: &Coordinator<S, D>,
        parent: BranchSnapshot,
        payout: Hash,
        time_ms: u64,
        request: CheckedWorkRequest<'_>,
        decided: &mut dyn FnMut(node::LandingDecision),
    ) -> node::Result<Option<Self>> {
        let pin = node.read(Select::Head)?;
        if pin.snapshot() != parent {
            return Err(Failure::WrongBranch);
        }
        let key = WorkDatasetKey::for_parent(&pin)?;
        let (input, bound, work_key, outcome, kind) = match request {
            CheckedWorkRequest::Transactions {
                registrations,
                transactions,
            } => {
                // The ordinary producer replays the finished block when
                // given transaction inputs. Empty work has its own entry point.
                let activation = pin.next_exam_transition();
                if transactions.is_empty() && !activation {
                    return Err(Failure::Invalid("missing transaction inputs"));
                }
                let template = node.prepare_transaction_block(
                    parent,
                    payout,
                    time_ms,
                    registrations.iter().copied(),
                    transactions.iter().copied(),
                )?;
                (
                    template.input,
                    template.parent,
                    template.work_key,
                    template.transactions,
                    if activation {
                        HeaderKind::Activation
                    } else {
                        HeaderKind::Checked(None)
                    },
                )
            }
            CheckedWorkRequest::Scored {
                trial,
                signed,
                payloads,
                transactions,
                budget,
            } => {
                let Some(template) = node.prepare_scored_transaction_block_explained(
                    parent,
                    payout,
                    time_ms,
                    (trial, signed, payloads, transactions),
                    budget,
                    decided,
                )?
                else {
                    return Ok(None);
                };
                let scored = Scored::from_repair(template.repair);
                (
                    template.input,
                    template.parent,
                    template.work_key,
                    template.transactions,
                    HeaderKind::Checked(Some(scored)),
                )
            }
        };
        Self::from_preview_kind(
            (parent, key),
            payout,
            time_ms,
            (input, bound, work_key, outcome),
            kind,
            |scored, tips| {
                let terms = nacre_ledger::SettlementParameters::from_checked_table(
                    &pin.parameters().encode_to_vec(),
                )?;
                terms
                    .mining
                    .required(
                        scored.reward(pin.ledger().next_improvement_subsidy()?),
                        tips,
                    )
                    .map_err(|_| Failure::Invalid("score mode or liability"))
            },
        )
        .map(Some)
    }

    /// Issue work only from a successfully replayed production template.
    /// `score_bond` prices the replayed landing's rows for these tips.
    pub(crate) fn from_preview(
        (parent, key): (BranchSnapshot, WorkDatasetKey),
        payout: Hash,
        time_ms: u64,
        (input, bound, work_key, outcome): (BlockInput, BranchSnapshot, Hash, TransactionOutcome),
        scored: Scored,
        score_bond: impl FnOnce(Scored, u128) -> node::Result<u128>,
    ) -> node::Result<Self> {
        Self::from_preview_kind(
            (parent, key),
            payout,
            time_ms,
            (input, bound, work_key, outcome),
            HeaderKind::Checked(Some(scored)),
            score_bond,
        )
    }

    fn from_preview_kind(
        (parent, key): (BranchSnapshot, WorkDatasetKey),
        payout: Hash,
        time_ms: u64,
        (input, bound, work_key, outcome): (BlockInput, BranchSnapshot, Hash, TransactionOutcome),
        kind: HeaderKind,
        score_bond: impl FnOnce(Scored, u128) -> node::Result<u128>,
    ) -> node::Result<Self> {
        let height = parent.head.height.checked_add(1).ok_or(crate::ARITHMETIC)?;
        let (_, header) = search_header(key, &input.header, kind)?;
        if bound != parent || work_key != key.ancestor_id() {
            return Err(Failure::WrongBranch);
        }
        if header.height != height
            || header.parent != parent.head.block_id
            || header.producer != payout
            || header.time_ms != time_ms
        {
            return Err(Failure::Invalid("checked work binding"));
        }
        header.verify_body_id(&input.body)?;
        let required_bond = match kind {
            HeaderKind::Checked(Some(scored)) => score_bond(scored, outcome.tips)?,
            _ => 0,
        };
        Ok(Self(Arc::new(CheckedTemplate {
            parent,
            key,
            header,
            input,
            transactions: outcome,
            required_bond,
            kind,
        })))
    }

    pub fn header(&self) -> &BlockHeader {
        &self.0.header
    }

    pub fn binding(&self) -> (BranchSnapshot, WorkDatasetKey) {
        (self.0.parent, self.0.key)
    }

    /// Compare the exact checked work, including detached payload bytes.
    pub fn matches(&self, current: &Self) -> bool {
        Arc::ptr_eq(&self.0, &current.0) || self.0.matches(&current.0)
    }

    pub fn transactions(&self) -> &TransactionOutcome {
        &self.0.transactions
    }

    /// The exact template bytes, for node fixtures that mine without a dataset.
    #[cfg(test)]
    pub(crate) fn test_input(&self) -> &BlockInput {
        &self.0.input
    }

    /// Collateral required for sampling these rows. Keyless work locks zero.
    pub fn required_bond(&self) -> u128 {
        self.0.required_bond
    }

    pub fn version(&self) -> BlockVersion {
        checked_version(&self.0.input.header)
    }

    /// The rows are one founding standalone repair, which earns no
    /// improvement subsidy (16 Edit and repair acceptance).
    pub fn repair(&self) -> bool {
        matches!(
            self.0.kind,
            HeaderKind::Checked(Some(Scored::Repair)) | HeaderKind::Backed(Scored::Repair)
        )
    }

    /// Header ID with the nonce zero, using the checked wire version.
    pub fn template_id(&self) -> Hash {
        let mut header = self.0.header.clone();
        header.nonce = 0;
        header.id_for(self.version())
    }

    pub fn mode(&self) -> MiningMode {
        if self.0.header.item_count == 0 {
            MiningMode::Rowless
        } else if self.0.header.bond > 0 {
            MiningMode::Backed
        } else {
            MiningMode::Full
        }
    }

    /// Exercise the checked header decoder without issuing a template.
    #[cfg(feature = "fixture-replay")]
    #[doc(hidden)]
    pub fn fixture_check_header(&self, bytes: &[u8]) -> Result<BlockHeader, Error> {
        let (_, header) = search_header(self.0.key, bytes, self.0.kind)?;
        if header.rules != self.0.header.rules {
            return Err(Error::InvalidValue("checked work header"));
        }
        Ok(header)
    }

    /// Search only the nonce field. The returned hit needs checked completion.
    pub fn search_while(
        &self,
        engine: &mut FullRowlessSearch,
        start: u128,
        count: u64,
        workers: NonZeroUsize,
        budget: WorkSearchBudget,
        keep_running: impl FnMut(Option<u128>) -> bool,
    ) -> node::Result<Option<CheckedWorkHit>> {
        self.search_while_with_cancel(
            engine,
            (start, count),
            workers,
            budget,
            &AtomicBool::new(false),
            keep_running,
        )
    }

    /// Search with a stop flag also observed during setup and hashing.
    /// Once set, leave the flag set through return. Progress checkpoints run
    /// on the calling thread.
    pub fn search_while_with_cancel(
        &self,
        engine: &mut FullRowlessSearch,
        (start, count): (u128, u64),
        workers: NonZeroUsize,
        budget: WorkSearchBudget,
        stop: &AtomicBool,
        mut keep_running: impl FnMut(Option<u128>) -> bool,
    ) -> node::Result<Option<CheckedWorkHit>> {
        let template = &self.0;
        if count == 0 {
            return Ok(None);
        }
        let workers = budget.workers(
            Instant::now(),
            count,
            workers,
            engine.dataset_key() != Some(template.key),
        )?;
        check_nonce_range(start, count)?;
        let result = (|| {
            let range = SearchRange {
                bytes: HeaderBytes::new(&template.input.header).expect("checked header size"),
                start,
                count,
                work: template.header.work,
            };
            let mut cancelled = false;
            let mut checkpoint = |nonce| {
                cancelled = cancelled || stop.load(Ordering::Acquire) || !keep_running(nonce);
                !cancelled && Instant::now() < budget.deadline
            };
            let result = if checkpoint(None) {
                engine.run_range(
                    template.key,
                    range,
                    workers,
                    RangeWait {
                        stop,
                        deadline: Some(budget.deadline),
                    },
                    checkpoint,
                )
            } else {
                Ok(None)
            };
            if cancelled || stop.load(Ordering::Acquire) {
                engine.dataset = None;
                return Ok(None);
            }
            budget.remaining_at(Instant::now())?;
            Ok(result?.map(|(nonce, digest)| CheckedWorkHit {
                template: self.clone(),
                nonce,
                digest,
            }))
        })();
        if result.is_err() {
            engine.dataset = None;
        }
        result
    }
}

/// A full-VM hit tied to the exact template searched.
pub struct CheckedWorkHit {
    template: CheckedWorkTemplate,
    nonce: u128,
    digest: Hash,
}

impl CheckedWorkHit {
    /// Check the current producer selection and every digest byte on the light VM.
    pub fn complete<S: CatalogSource, D: Clone>(
        self,
        node: &Coordinator<S, D>,
        current: &CheckedWorkTemplate,
        mut keep_running: impl FnMut() -> bool,
    ) -> node::Result<(BlockInput, Hash)> {
        let old = &self.template.0;
        if !keep_running() {
            return Err(Failure::WrongBranch);
        }
        let head = node.read(Select::Head)?;
        if head.snapshot() != old.parent
            || WorkDatasetKey::for_parent(&head)? != old.key
            || !self.template.matches(current)
        {
            return Err(Failure::WrongBranch);
        }
        let current = &current.0;
        let mut bytes = HeaderBytes::new(&current.input.header).expect("checked header size");
        set_nonce(&mut bytes, self.nonce);
        let light = nacre_rules::work_hash_while(
            &current.key.ancestor_id(),
            bytes.as_slice(),
            &mut keep_running,
        );
        if !keep_running() {
            return Err(Failure::WrongBranch);
        }
        let light = light?;
        if light != self.digest {
            return Err(WORK_UNAVAILABLE.into());
        }
        nacre_rules::check_work_digest(light, current.header.work)?;
        let input = BlockInput {
            header: bytes.as_slice().to_vec(),
            body: current.input.body.clone(),
            payloads: current.input.payloads.clone(),
        };
        Ok((input, light))
    }
}

/// One local dataset for bounded searches. Raw header entry points accept
/// rowless templates only. A replayed template uses the same dataset and VM.
#[derive(Default)]
pub struct FullRowlessSearch {
    dataset: Option<(WorkDatasetKey, Dataset, Reservation)>,
    workers: Arc<AtomicUsize>,
}

impl FullRowlessSearch {
    /// Observe the full-mode workers owned by the current range.
    pub fn worker_count(&self) -> impl Fn() -> usize + Send + Sync + use<> {
        let workers = Arc::clone(&self.workers);
        move || workers.load(Ordering::Acquire)
    }

    pub fn dataset_key(&self) -> Option<WorkDatasetKey> {
        self.dataset.as_ref().map(|(key, ..)| *key)
    }

    /// Release the retained dataset between ranges.
    pub fn release_dataset(&mut self) {
        self.dataset = None;
    }

    /// Check whether a light cache and VM can fit alongside the retained dataset.
    /// A busy or unavailable process reading leaves the answer unknown.
    pub fn light_memory_pressure() -> Option<bool> {
        let request = Request {
            fixed_bytes: Cache::MEMORY_BYTES,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 1,
            bytes_per_buffer: Vm::MEMORY_BYTES,
        };
        match Vm::work_budget().try_reserve_with_status(&request) {
            Ok(Ok(_)) => Some(false),
            Ok(Err(ErrorKind::OutOfMemory)) => Some(true),
            _ => None,
        }
    }

    /// Try exactly the requested nonce range unless a hit is found first.
    /// Returns only the nonce and digest. The caller must recheck the template
    /// against the current branch and verify any hit with the light engine.
    pub fn search(
        &mut self,
        identity: WorkDatasetKey,
        template: &[u8],
        start: u128,
        count: u64,
        workers: NonZeroUsize,
    ) -> Result<Option<(u128, Hash)>, Error> {
        self.search_while(identity, template, start, count, workers, |_| true)
    }

    /// Stop when the caller's check returns false, releasing the dataset.
    /// The check receives the nonce after each VM call and `None` during setup.
    /// Both kinds of check run on the calling thread and must return promptly
    /// without blocking so the search can drain its workers.
    /// A cancelled range yields no hit. A caller distinguishing cancellation
    /// from exhaustion must retain its cancellation decision.
    pub fn search_while(
        &mut self,
        identity: WorkDatasetKey,
        template: &[u8],
        start: u128,
        count: u64,
        workers: NonZeroUsize,
        keep_running: impl FnMut(Option<u128>) -> bool,
    ) -> Result<Option<(u128, Hash)>, Error> {
        self.search_while_with_cancel(
            identity,
            template,
            (start, count),
            workers,
            &AtomicBool::new(false),
            keep_running,
        )
    }

    /// Search with a stop flag also observed during setup and hashing.
    /// Once set, leave the flag set through return. Progress checkpoints run
    /// on the calling thread.
    pub fn search_while_with_cancel(
        &mut self,
        identity: WorkDatasetKey,
        template: &[u8],
        (start, count): (u128, u64),
        workers: NonZeroUsize,
        stop: &AtomicBool,
        mut keep_running: impl FnMut(Option<u128>) -> bool,
    ) -> Result<Option<(u128, Hash)>, Error> {
        let mut cancelled = false;
        let mut checkpoint = |nonce| {
            cancelled = cancelled || stop.load(Ordering::Acquire) || !keep_running(nonce);
            !cancelled
        };
        if !checkpoint(None) {
            self.dataset = None;
            return Ok(None);
        }
        let (bytes, header) = search_header(identity, template, HeaderKind::Rowless)?;
        check_nonce_range(start, count)?;
        let result = self.run_range(
            identity,
            SearchRange {
                bytes,
                start,
                count,
                work: header.work,
            },
            workers,
            RangeWait {
                stop,
                deadline: None,
            },
            checkpoint,
        );
        if cancelled || stop.load(Ordering::Acquire) {
            self.dataset = None;
            return Ok(None);
        }
        result
    }

    fn run_range(
        &mut self,
        identity: WorkDatasetKey,
        range: SearchRange,
        workers: NonZeroUsize,
        wait: RangeWait<'_>,
        mut keep_running: impl FnMut(Option<u128>) -> bool,
    ) -> Result<Option<Hit>, Error> {
        let SearchRange {
            mut bytes,
            start,
            count,
            work,
        } = range;
        if count == 0 {
            return Ok(None);
        }
        let existing = self.dataset_key() == Some(identity);
        if !existing {
            // Release the previous allocation before initializing a replacement.
            self.dataset = None;
        }
        let budget = Vm::work_budget();
        let request = search_request(workers, count, !existing);
        let remaining = || wait.remaining().unwrap_or_default();
        let Some(mut reservation) = reserve_search(budget, &request, &mut keep_running, remaining)?
        else {
            return Ok(None);
        };
        let search_workers = reservation.buffers();
        if !existing {
            let dataset_charge = reservation.split(request.fixed_bytes, 0);
            let cache = Cache::new_reserved_while(&identity.key, &mut reservation, remaining)
                .map_err(|_| WORK_UNAVAILABLE)?;
            let writers =
                NonZeroUsize::new(reservation.workers()).expect("reserved dataset worker");
            let Some(dataset) = Dataset::new_while_reserved_within(
                &cache,
                writers,
                || keep_running(None),
                &dataset_charge,
                remaining,
            )
            .map_err(|_| WORK_UNAVAILABLE)?
            else {
                return Ok(None);
            };
            self.dataset = Some((identity, dataset, dataset_charge));
            reservation.set_resident(0);
            drop(cache);
        }
        // Dataset writers and search VMs run in successive phases.
        drop(reservation.split(
            reservation.bytes() - search_workers as u64 * Vm::MEMORY_BYTES,
            reservation.workers() - search_workers,
        ));
        if !keep_running(None) {
            return Ok(None);
        }
        let (_, dataset, _) = self.dataset.as_ref().expect("selected dataset");
        let _clear = ClearWorkerCount(&self.workers);
        if search_workers > 1 {
            return search_parallel(
                dataset,
                range,
                reservation,
                &self.workers,
                wait,
                keep_running,
            );
        }
        let mut vm = match Vm::full_reserved_within(dataset, reservation, || wait.remaining()) {
            Ok(vm) => vm,
            Err(RandomxError::Cancelled | RandomxError::Timeout) => return Ok(None),
            Err(_) => return Err(WORK_UNAVAILABLE),
        };
        self.workers.store(1, Ordering::Release);
        if !keep_running(None) {
            return Ok(None);
        }
        for offset in 0..count {
            let nonce = start + u128::from(offset);
            let Some(digest) = hash_nonce(&mut vm, &mut bytes, nonce, || wait.remaining())? else {
                return Ok(None);
            };
            if !keep_running(Some(nonce)) {
                return Ok(None);
            }
            if let Some(hit) = check_hit(nonce, digest, work)? {
                return Ok(Some(hit));
            }
        }
        Ok(None)
    }
}

/// The wire version of header bytes a checked template already holds.
fn checked_version(header: &[u8]) -> BlockVersion {
    match u16::from_le_bytes([header[0], header[1]]) {
        6 => BlockVersion::Prepared,
        7 => BlockVersion::Active,
        8 => BlockVersion::Founding,
        _ => unreachable!("checked block version"),
    }
}

/// The landing of a scored template, as producer replay selected it from
/// the body (16 Edit and repair acceptance).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Scored {
    /// An improvement with positive gain.
    Improvement,
    /// A founding standalone repair: exactly one 1552-row comparison with
    /// zero gain.
    Repair,
}

impl Scored {
    pub(crate) fn from_repair(repair: bool) -> Self {
        if repair {
            Self::Repair
        } else {
            Self::Improvement
        }
    }

    /// The gross improvement reward the rows' bond covers (07 Score
    /// liability): the next improvement subsidy, none for a repair.
    pub(crate) fn reward(self, subsidy: u128) -> u128 {
        match self {
            Self::Improvement => subsidy,
            Self::Repair => 0,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum HeaderKind {
    Rowless,
    Activation,
    /// Keyless checked work: transactions only, or one scored landing.
    Checked(Option<Scored>),
    /// One attested comparison with its positive bond.
    Backed(Scored),
}

/// The complete encoded header searched by one worker. Keyless headers have
/// the minimum length. A backed header carries its fixed mining proof.
#[derive(Clone, Copy)]
struct HeaderBytes {
    bytes: [u8; BlockHeader::MAX_ENCODED_LEN],
    len: usize,
}

impl HeaderBytes {
    fn new(header: &[u8]) -> Option<Self> {
        if header.len() != BlockHeader::MIN_ENCODED_LEN
            && header.len() != BlockHeader::MAX_ENCODED_LEN
        {
            return None;
        }
        let mut bytes = [0; BlockHeader::MAX_ENCODED_LEN];
        bytes[..header.len()].copy_from_slice(header);
        Some(Self {
            bytes,
            len: header.len(),
        })
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl PartialEq for HeaderBytes {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl std::fmt::Debug for HeaderBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderBytes")
            .field("len", &self.len)
            .finish()
    }
}

fn search_header(
    identity: WorkDatasetKey,
    template: &[u8],
    kind: HeaderKind,
) -> Result<(HeaderBytes, BlockHeader), Error> {
    let (length, length_error, shape_error) = match kind {
        HeaderKind::Rowless => (
            BlockHeader::MIN_ENCODED_LEN,
            "rowless work header length",
            "rowless work header",
        ),
        HeaderKind::Checked(_) | HeaderKind::Activation => (
            BlockHeader::MIN_ENCODED_LEN,
            "checked work header length",
            "checked work header",
        ),
        HeaderKind::Backed(_) => (
            BlockHeader::MAX_ENCODED_LEN,
            "backed work header length",
            "backed work header",
        ),
    };
    let bytes = HeaderBytes::new(template)
        .filter(|bytes| bytes.len == length)
        .ok_or(Error::InvalidValue(length_error))?;
    let envelope = HeaderEnvelope::decode_framed(bytes.as_slice())?;
    let header = envelope.fields();
    let scored_rows = match envelope.version() {
        BlockVersion::Prepared => header.item_count == ROWS_PER_COMPARISON,
        // The checked producer has already bound the exact count to the
        // landing's schedule. Raw rowless entry points carry no rows.
        BlockVersion::Active => header.item_count >= ROWS_PER_COMPARISON,
        // Founding comparisons come in whole blocks of one founding width
        // (1552 or 1008 rows); the checked producer bound the exact one.
        BlockVersion::Founding => {
            header.item_count != 0 && crate::wire::founding::whole_comparisons(header.item_count)
        }
    };
    // A standalone repair keeps its one founding comparison and gains nothing.
    let repair_rows = envelope.version() == BlockVersion::Founding
        && crate::wire::founding::one_comparison(header.item_count);
    let shape = match kind {
        HeaderKind::Rowless => header.tx_count == 0 && header.item_count == 0 && header.gain == 0,
        HeaderKind::Checked(None) => header.item_count == 0 && header.gain == 0,
        HeaderKind::Activation => header.gain == 0 && (header.item_count == 0 || scored_rows),
        HeaderKind::Checked(Some(Scored::Improvement))
        | HeaderKind::Backed(Scored::Improvement) => scored_rows && header.gain > 0,
        HeaderKind::Checked(Some(Scored::Repair)) | HeaderKind::Backed(Scored::Repair) => {
            repair_rows && header.gain == 0
        }
    };
    let authority = match kind {
        HeaderKind::Backed(_) => header.bond > 0 && header.score_auth.is_some(),
        _ => header.bond == 0 && header.score_auth.is_none(),
    };
    if !shape
        || !authority
        || header.height == 0
        || (kind != HeaderKind::Activation && header.rules != identity.rules)
        || header.nonce != 0
    {
        return Err(Error::InvalidValue(shape_error));
    }
    Ok((bytes, header.clone()))
}

fn check_nonce_range(start: u128, count: u64) -> Result<(), Error> {
    start
        .checked_add(u128::from(count.saturating_sub(1)))
        .map(|_| ())
        .ok_or(Error::InvalidValue("nonce range overflow"))
}

fn reserve_search(
    budget: &Budget,
    request: &Request,
    keep_running: &mut impl FnMut(Option<u128>) -> bool,
    mut remaining: impl FnMut() -> Duration,
) -> Result<Option<Reservation>, Error> {
    loop {
        let admission = budget.try_reserve_within(request, &mut remaining);
        if remaining().is_zero() {
            return Ok(None);
        }
        match admission.map_err(|_| WORK_UNAVAILABLE)? {
            Ok(reservation) => return Ok(Some(reservation)),
            Err(ErrorKind::OutOfMemory) => {
                if !keep_running(None) {
                    return Ok(None);
                }
                if !budget.reclaim_idle() {
                    return Err(WORK_UNAVAILABLE);
                }
                if !keep_running(None) {
                    return Ok(None);
                }
            }
            Err(_) => return Err(WORK_UNAVAILABLE),
        }
    }
}

fn search_request(workers: NonZeroUsize, count: u64, initializing: bool) -> Request {
    let max_buffers = workers
        .get()
        .min(usize::try_from(count).unwrap_or(usize::MAX));
    let mut request = Request {
        fixed_bytes: 0,
        setup_bytes: 0,
        workers,
        max_buffers,
        bytes_per_buffer: Vm::MEMORY_BYTES,
    };
    if initializing {
        request.fixed_bytes = Dataset::memory_bytes();
        request.setup_bytes = Cache::MEMORY_BYTES;
    } else {
        request.workers = NonZeroUsize::new(max_buffers).expect("nonempty search range");
    }
    request
}

fn hash_nonce(
    vm: &mut Vm<'_>,
    bytes: &mut HeaderBytes,
    nonce: u128,
    mut remaining: impl FnMut() -> Result<Duration, RandomxError>,
) -> Result<Option<Hash>, Error> {
    set_nonce(bytes, nonce);
    match vm.hash_within(bytes.as_slice(), &mut remaining) {
        Ok(digest) => Ok(Some(digest)),
        Err(RandomxError::Cancelled) => Ok(None),
        Err(RandomxError::Timeout) if remaining().is_ok_and(|time| time.is_zero()) => Ok(None),
        Err(_) => Err(WORK_UNAVAILABLE),
    }
}

/// The nonce is the final field of every header length.
fn set_nonce(bytes: &mut HeaderBytes, nonce: u128) {
    let end = bytes.len;
    bytes.bytes[end - 16..end].copy_from_slice(&nonce.to_le_bytes());
}

type Hit = (u128, Hash);

struct ClearWorkerCount<'a>(&'a AtomicUsize);

impl Drop for ClearWorkerCount<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

fn check_hit(nonce: u128, digest: Hash, work: u64) -> Result<Option<Hit>, Error> {
    match nacre_rules::check_work_digest(digest, work) {
        Ok(()) => Ok(Some((nonce, digest))),
        Err(Error::InvalidValue("block puzzle")) => Ok(None),
        Err(error) => Err(error),
    }
}

#[derive(Clone, Copy)]
struct SearchRange {
    bytes: HeaderBytes,
    start: u128,
    count: u64,
    work: u64,
}

#[derive(Clone, Copy)]
struct RangeWait<'a> {
    stop: &'a AtomicBool,
    deadline: Option<Instant>,
}

impl RangeWait<'_> {
    fn remaining(self) -> Result<Duration, RandomxError> {
        if self.stop.load(Ordering::Acquire) {
            return Err(RandomxError::Cancelled);
        }
        Ok(self.deadline.map_or(Duration::MAX, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        }))
    }
}

fn search_parallel(
    dataset: &Dataset,
    range: SearchRange,
    mut reservation: Reservation,
    active: &AtomicUsize,
    wait: RangeWait<'_>,
    mut keep_running: impl FnMut(Option<u128>) -> bool,
) -> Result<Option<Hit>, Error> {
    let workers = reservation.workers() as u64;
    // Keep both the slots and VM capacity in the caller until the scope joins.
    let mut vm_charges = Vec::new();
    vm_charges
        .try_reserve_exact(workers as usize)
        .map_err(|_| WORK_UNAVAILABLE)?;
    for _ in 0..workers {
        vm_charges.push(reservation.split(Vm::MEMORY_BYTES, 0));
    }
    let finished = &AtomicBool::new(false);
    thread::scope(|scope| {
        struct JoinOnDrop<'scope> {
            handles: Vec<thread::ScopedJoinHandle<'scope, ()>>,
            finished: &'scope AtomicBool,
        }
        impl Drop for JoinOnDrop<'_> {
            fn drop(&mut self) {
                self.finished.store(true, Ordering::Release);
                for handle in self.handles.drain(..) {
                    let _ = handle.join();
                }
            }
        }
        // Declare the handles before the channel so unwind wakes the workers
        // before explicitly joining them through thread-local teardown.
        let mut join = JoinOnDrop {
            handles: Vec::new(),
            finished,
        };
        // Each worker can be at most one hash ahead of the checkpoint.
        // Dropping the receiver wakes all workers, including on unwind.
        let (events, pending) = mpsc::sync_channel(0);
        join.handles
            .try_reserve_exact(workers as usize)
            .map_err(|_| WORK_UNAVAILABLE)?;
        let mut offset = 0;
        let mut outcome = Ok(None);
        for (index, charge) in (0..workers).zip(&mut vm_charges) {
            if !keep_running(None) {
                break;
            }
            let count = range.count / workers + u64::from(index < range.count % workers);
            let start = range.start + u128::from(offset);
            offset += count;
            let events = events.clone();
            let spawned = thread::Builder::new()
                .name("nacre-randomx-full".into())
                .spawn_scoped(scope, move || {
                    let mut bytes = range.bytes;
                    let remaining = || {
                        if finished.load(Ordering::Acquire) {
                            Err(RandomxError::Cancelled)
                        } else {
                            wait.remaining()
                        }
                    };
                    let mut vm = match Vm::full_scoped_within(dataset, charge, remaining) {
                        Ok(vm) => vm,
                        Err(RandomxError::Cancelled | RandomxError::Timeout) => return,
                        Err(_) => {
                            let _ = events.send(Err(WORK_UNAVAILABLE));
                            return;
                        }
                    };
                    for offset in 0..count {
                        let nonce = start + u128::from(offset);
                        let result = match hash_nonce(&mut vm, &mut bytes, nonce, remaining) {
                            Ok(Some(digest)) => check_hit(nonce, digest, range.work),
                            Ok(None) => break,
                            Err(error) => Err(error),
                        };
                        let done = !matches!(result, Ok(None));
                        if events.send(result.map(|hit| (nonce, hit))).is_err() || done {
                            break;
                        }
                    }
                });
            match spawned {
                Ok(handle) => join.handles.push(handle),
                Err(_) => {
                    outcome = Err(WORK_UNAVAILABLE);
                    break;
                }
            }
        }
        drop(events);
        active.store(join.handles.len(), Ordering::Release);
        if outcome.is_ok() && join.handles.len() as u64 == workers {
            while keep_running(None) {
                let time = wait.remaining().unwrap_or_default();
                if time.is_zero() {
                    break;
                }
                let event = match pending.recv_timeout(time.min(Duration::from_millis(5))) {
                    Ok(event) => event,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                let (nonce, hit) = match event {
                    Ok(progress) => progress,
                    Err(error) => {
                        outcome = Err(error);
                        break;
                    }
                };
                if !keep_running(Some(nonce)) {
                    break;
                }
                if hit.is_some() {
                    outcome = Ok(hit);
                    break;
                }
            }
        }
        finished.store(true, Ordering::Release);
        drop(pending);
        for handle in join.handles.drain(..) {
            if handle.join().is_err() {
                outcome = Err(WORK_UNAVAILABLE);
            }
        }
        outcome
    })
}

pub(crate) fn prepare_work(key: &Hash) {
    #[cfg(test)]
    if TEST_WORK.get() {
        return;
    }
    nacre_rules::prepare_work(key);
}

pub(crate) fn prepare_work_keys(current: Option<&Hash>, upcoming: Option<&Hash>) {
    #[cfg(test)]
    if TEST_WORK.get() {
        return;
    }
    nacre_rules::prepare_work_keys(current, upcoming);
}

/// Verify work over the original canonical bytes from a work header decoder.
pub fn verify_work_bytes(key: &Hash, header: &[u8], work: u64) -> Result<(), Error> {
    #[cfg(test)]
    if TEST_WORK.get() {
        let mut digest = nacre_codec::Hasher::new(nacre_codec::HashContext::BlockHeader);
        digest.update(key);
        digest.update(header);
        return nacre_rules::check_work_digest(digest.finalize(), work);
    }

    nacre_rules::verify_work_bytes(key, header, work)
}

#[cfg(test)]
thread_local! {
    static TEST_WORK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn using_test_work() -> bool {
    TEST_WORK.get()
}

/// Keep large synthetic clock, journal and restart tests independent of VM speed.
#[cfg(test)]
pub(crate) fn test_work() -> impl Drop {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_WORK.set(self.0);
        }
    }
    Restore(TEST_WORK.replace(true))
}

#[cfg(any(test, feature = "fixture-replay"))]
pub(crate) fn mine_for_test(mut header: crate::BlockHeader, key: &Hash) -> crate::BlockHeader {
    header.nonce = 0;
    loop {
        match header.verify_work(key) {
            Ok(()) => return header,
            Err(Error::InvalidValue("block puzzle")) => header.nonce += 1,
            Err(error) => panic!("test header work unavailable: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_codec::{Decode, Encode};
    use std::thread;

    const IMPROVEMENT: HeaderKind = HeaderKind::Checked(Some(Scored::Improvement));

    // Complete NBE headers and all result bytes from nacre_ref.consensus.Header
    // and work_hash on the pinned engine.
    const HEADERS: [(&[u8], &str, &str, u8); 2] = [
        (
            include_bytes!("../tests/fixtures/work-unsigned.nbe"),
            "0ea8ce8c82b4590f82f75abcd1728b1c68ee00142ba6761024ca53f051c9e6ea",
            "a21633244c9e3c33e9a2d5e4039741d2144b6c05387f564170463952299a7624",
            13,
        ),
        (
            include_bytes!("../tests/fixtures/work-signed.nbe"),
            "b415ba249fd9e10b029a78621347cf82a62c9b9fa7bfdae6c06cc098a6f7f3b5",
            "b2a2febf8491d4bcb5214c520ece911027ccf3167e8128e4d4dd815cca12777f",
            12,
        ),
    ];

    #[test]
    fn checked_search_shape_requires_the_exact_keyless_header() {
        let mut header = BlockHeader::decode_exact(HEADERS[0].0).unwrap();
        let key =
            WorkDatasetKey::for_child(header.rules, header.height, |_| Some([1; 32])).unwrap();
        header.gain = 1;
        header.item_count = ROWS_PER_COMPARISON;
        header.nonce = 0;
        let bytes = header.encode_to_vec();
        assert_eq!(bytes.len(), 591);
        for size in [590, 591, 592] {
            let mut raw = bytes.clone();
            raw.resize(size, 0);
            assert_eq!(
                search_header(key, &raw, IMPROVEMENT).map(|(_, header)| header),
                if size == 591 {
                    Ok(header.clone())
                } else {
                    Err(Error::InvalidValue("checked work header length"))
                }
            );
        }
        for nonce in [1, u128::MAX] {
            header.nonce = nonce;
            assert_eq!(
                search_header(key, &header.encode_to_vec(), IMPROVEMENT),
                Err(Error::InvalidValue("checked work header"))
            );
        }
        header.nonce = 0;
        header.bond = 1;
        assert_eq!(
            search_header(key, &header.encode_to_vec(), IMPROVEMENT),
            Err(Error::InvalidValue("mining proof or bond"))
        );
        assert_eq!(
            search_header(key, HEADERS[1].0, IMPROVEMENT),
            Err(Error::InvalidValue("checked work header length"))
        );
    }

    /// A standalone repair searches only as one BlockHeader 8 comparison
    /// with zero gain, keyless or backed. The improvement shape still
    /// needs positive gain, and neither shape takes the other's header.
    #[test]
    fn standalone_repair_search_shape_is_one_founding_comparison_with_zero_gain() {
        let repair = HeaderKind::Checked(Some(Scored::Repair));
        let mut header = BlockHeader::decode_exact(HEADERS[0].0).unwrap();
        let key =
            WorkDatasetKey::for_child(header.rules, header.height, |_| Some([1; 32])).unwrap();
        header.nonce = 0;
        header.gain = 0;
        header.item_count = crate::wire::founding::ROWS;
        let founding = |header: &BlockHeader| {
            HeaderEnvelope::new(BlockVersion::Founding, header.clone()).encode_to_vec()
        };
        let shape = Err(Error::InvalidValue("checked work header"));
        assert_eq!(
            search_header(key, &founding(&header), repair).map(|(_, header)| header),
            Ok(header.clone())
        );
        assert_eq!(search_header(key, &founding(&header), IMPROVEMENT), shape);
        // Two comparisons, a positive gain or an earlier version never
        // search as a repair.
        let mut two = header.clone();
        two.item_count *= 2;
        assert_eq!(search_header(key, &founding(&two), repair), shape);
        let mut gaining = header.clone();
        gaining.gain = 1;
        assert_eq!(search_header(key, &founding(&gaining), repair), shape);
        assert_eq!(
            search_header(key, &founding(&gaining), IMPROVEMENT).map(|(_, header)| header),
            Ok(gaining.clone())
        );
        let active = HeaderEnvelope::new(BlockVersion::Active, header.clone()).encode_to_vec();
        assert_eq!(search_header(key, &active, repair), shape);
        // The backed shape carries the bond and the attested proof.
        let mut backed = header.clone();
        backed.bond = 1;
        backed.score_auth = BlockHeader::decode_exact(HEADERS[1].0).unwrap().score_auth;
        assert_eq!(
            search_header(key, &founding(&backed), HeaderKind::Backed(Scored::Repair))
                .map(|(_, header)| header),
            Ok(backed.clone())
        );
        backed.gain = 1;
        assert_eq!(
            search_header(key, &founding(&backed), HeaderKind::Backed(Scored::Repair)),
            Err(Error::InvalidValue("backed work header"))
        );
    }

    /// Founding work searches one width per Pool policy: 1008 rows under
    /// policy 3 and 1552 under policy 2, whole comparisons for an
    /// improvement and exactly one for a standalone repair.
    #[test]
    fn founding_search_shapes_take_either_founding_width() {
        let repair = HeaderKind::Checked(Some(Scored::Repair));
        let mut header = BlockHeader::decode_exact(HEADERS[0].0).unwrap();
        let key =
            WorkDatasetKey::for_child(header.rules, header.height, |_| Some([1; 32])).unwrap();
        header.nonce = 0;
        let founding = |header: &BlockHeader| {
            HeaderEnvelope::new(BlockVersion::Founding, header.clone()).encode_to_vec()
        };
        let shape = Err(Error::InvalidValue("checked work header"));
        for rows in [1008, 1552] {
            header.gain = 0;
            header.item_count = rows;
            assert_eq!(
                search_header(key, &founding(&header), repair).map(|(_, header)| header),
                Ok(header.clone())
            );
            let mut two = header.clone();
            two.item_count = 2 * rows;
            assert_eq!(search_header(key, &founding(&two), repair), shape);
            two.gain = 1;
            assert_eq!(
                search_header(key, &founding(&two), IMPROVEMENT).map(|(_, header)| header),
                Ok(two.clone())
            );
        }
        // A count of neither width does not frame as founding comparisons.
        header.item_count = 1544;
        header.gain = 1;
        assert!(search_header(key, &founding(&header), IMPROVEMENT).is_err());
    }

    fn checked_fixture() -> CheckedTemplate {
        let header = BlockHeader::decode_exact(HEADERS[0].0).unwrap();
        CheckedTemplate {
            parent: BranchSnapshot {
                head: node::At {
                    network: header.network,
                    fork: header.fork,
                    height: header.height - 1,
                    block_id: header.parent,
                },
                split_id: [0; 32],
                revision: 1,
            },
            key: WorkDatasetKey {
                rules: header.rules,
                key: header.genesis,
            },
            input: BlockInput {
                header: header.encode_to_vec(),
                body: vec![1, 2],
                payloads: BTreeMap::from([([2; 32], vec![3])]),
            },
            header,
            transactions: TransactionOutcome::default(),
            required_bond: 0,
            kind: HeaderKind::Checked(None),
        }
    }

    #[test]
    fn checked_hit_binding_includes_revision_key_and_every_input() {
        let base = checked_fixture();
        assert!(base.matches(&checked_fixture()));
        for change in [
            |candidate: &mut CheckedTemplate| candidate.parent.revision += 1,
            |candidate: &mut CheckedTemplate| candidate.parent.head.block_id[0] ^= 1,
            |candidate: &mut CheckedTemplate| candidate.key.key[0] ^= 1,
            |candidate: &mut CheckedTemplate| candidate.key.rules[0] ^= 1,
            |candidate: &mut CheckedTemplate| candidate.input.header[0] ^= 1,
            |candidate: &mut CheckedTemplate| candidate.input.body.reverse(),
            |candidate: &mut CheckedTemplate| {
                candidate.input.payloads.get_mut(&[2; 32]).unwrap()[0] ^= 1
            },
        ] {
            let mut candidate = checked_fixture();
            change(&mut candidate);
            assert!(!base.matches(&candidate));
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "initializes a full dataset and takes the process memory reader"]
    fn checked_nonce_expires_during_scratchpad_first_touch() {
        use nacre_host::windows::capacity::MemoryBytes;

        let mut template = checked_fixture();
        template.header.nonce = 0;
        template.input.header = template.header.encode_to_vec();
        let template = CheckedWorkTemplate(Arc::new(template));
        let mut engine = FullRowlessSearch::default();
        let one = NonZeroUsize::MIN;
        let mut budget = WorkSearchBudget {
            dataset_bytes: Dataset::memory_bytes(),
            scratch_bytes: Cache::MEMORY_BYTES,
            attempts: 1,
            deadline: Instant::now() + Duration::from_secs(300),
        };
        template
            .search_while(&mut engine, 0, 1, one, budget, |_| true)
            .unwrap();
        assert_eq!(engine.dataset_key(), Some(template.0.key));

        let mut slot = Vm::work_budget()
            .try_reserve(&Request {
                fixed_bytes: 0,
                setup_bytes: 0,
                workers: one,
                max_buffers: 0,
                bytes_per_buffer: 0,
            })
            .unwrap()
            .unwrap();
        let blocker = slot.split(0, 0);
        drop(slot);
        let active = engine.worker_count();
        budget.scratch_bytes = Vm::MEMORY_BYTES;
        budget.deadline = Instant::now() + Duration::from_secs(2);
        let park_until = budget.deadline + Duration::from_secs(1);
        thread::scope(|scope| {
            let (start, starting) = mpsc::channel::<()>();
            let (entered, waiting) = mpsc::channel();
            let (release, parked) = mpsc::channel::<()>();
            scope.spawn(move || {
                if starting.recv().is_ok() {
                    blocker
                        .with_memory_handoff(MemoryBytes::default(), || {
                            entered.send(()).unwrap();
                            let _ = parked
                                .recv_timeout(park_until.saturating_duration_since(Instant::now()));
                            Ok(())
                        })
                        .unwrap()
                        .1
                        .unwrap();
                }
            });
            let mut start = Some(start);
            let result = template.search_while(&mut engine, 0, 1, one, budget, |nonce| {
                assert!(
                    nonce.is_none(),
                    "hash started while first touch was blocked"
                );
                if active() == 1
                    && let Some(start) = start.take()
                {
                    start.send(()).unwrap();
                    waiting.recv_timeout(Duration::from_secs(1)).unwrap();
                    let final_wait = budget.deadline - Duration::from_millis(10);
                    thread::sleep(
                        final_wait
                            .saturating_duration_since(Instant::now())
                            .saturating_sub(Duration::from_millis(20)),
                    );
                    while Instant::now() < final_wait {
                        thread::yield_now();
                    }
                    assert!(Instant::now() < budget.deadline);
                }
                true
            });
            let returned = Instant::now();
            drop(release);
            assert!(start.is_none(), "search never reached the first hash");
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("nonce search time"))
            ));
            assert!(returned < park_until, "search waited for the reader");
        });
        assert!(engine.dataset_key().is_none());
        assert_eq!(active(), 0);
    }

    #[test]
    fn checked_range_budgets_admit_exact_demands_and_exclusive_deadlines() {
        let now = Instant::now();
        let tick = std::time::Duration::from_nanos(1);
        let deadline = now + tick;
        let one = NonZeroUsize::MIN;
        let base = WorkSearchBudget {
            dataset_bytes: Dataset::memory_bytes(),
            scratch_bytes: Cache::MEMORY_BYTES,
            attempts: 2,
            deadline,
        };
        let check = |budget: WorkSearchBudget, at, cold, resource, fits| match budget
            .workers(at, 2, one, cold)
        {
            Ok(workers) => assert!(fits && workers == one),
            Err(Failure::StagingCapacity(at)) => assert!(!fits && at == resource),
            Err(other) => panic!("unexpected admission error {other:?}"),
        };
        for (limit, cold) in [(Cache::MEMORY_BYTES, true), (Vm::MEMORY_BYTES, false)] {
            for scratch_bytes in [limit - 1, limit, limit + 1] {
                check(
                    WorkSearchBudget {
                        scratch_bytes,
                        ..base
                    },
                    now,
                    cold,
                    "nonce scratch bytes",
                    scratch_bytes >= limit,
                );
            }
        }
        for dataset_bytes in [
            base.dataset_bytes - 1,
            base.dataset_bytes,
            base.dataset_bytes + 1,
        ] {
            check(
                WorkSearchBudget {
                    dataset_bytes,
                    ..base
                },
                now,
                true,
                "nonce dataset bytes",
                dataset_bytes >= base.dataset_bytes,
            );
        }
        for attempts in [1, 2, 3] {
            check(
                WorkSearchBudget { attempts, ..base },
                now,
                true,
                "nonce attempts",
                attempts >= 2,
            );
        }
        for at in [now, deadline, deadline + tick] {
            check(base, at, true, "nonce search time", at < deadline);
        }
        let requested = NonZeroUsize::new(4).unwrap();
        for slots in [2, 3, 4] {
            let scratch_bytes = slots * Vm::MEMORY_BYTES;
            let scaled = WorkSearchBudget {
                scratch_bytes,
                attempts: u64::MAX,
                ..base
            };
            assert_eq!(
                scaled
                    .workers(now, u64::MAX, requested, false)
                    .unwrap()
                    .get(),
                slots as usize
            );
        }
    }

    #[test]
    fn puzzle_uses_little_endian_and_strict_threshold() {
        let mut digest = [255; 32];
        let check = nacre_rules::check_work_digest;
        assert!(check(digest, 1).is_ok());
        assert!(check(digest, 0).is_err());
        assert!(check(digest, (1 << 63) + 1).is_err());
        for work in [3, 1 << 63] {
            let target = ((1u128 << 64) / u128::from(work)) as u64;
            digest[..8].copy_from_slice(&(target - 1).to_le_bytes());
            assert!(check(digest, work).is_ok());
            digest[..8].copy_from_slice(&target.to_le_bytes());
            assert!(check(digest, work).is_err());
        }
    }

    #[test]
    fn key_epoch_boundaries() {
        assert!(work_key_height(0).is_err());
        for (height, key, prepare) in [
            (1, 0, false),
            (1983, 0, false),
            (1984, 0, true),
            (1985, 0, false),
            (2048, 0, false),
            (2049, 1984, false),
            (2050, 1984, false),
            (4032, 1984, true),
            (4096, 1984, false),
            (4097, 4032, false),
            (4098, 4032, false),
        ] {
            assert_eq!(work_key_height(height), Ok(key));
            assert_eq!(preparation_height(height), prepare);
        }
        assert!(work_key_height(u64::MAX).unwrap() < u64::MAX);
        for (height, prepared) in [
            (1983, None),
            (1984, Some(1984)),
            (2047, Some(1984)),
            (2048, None),
            (4032, Some(4032)),
            (4095, Some(4032)),
            (4096, None),
        ] {
            assert_eq!(prepared_key_height(height), prepared);
        }
    }

    #[test]
    fn engine_failure_is_pending_at_the_node_boundary() {
        assert!(matches!(
            crate::node::Failure::from(WORK_UNAVAILABLE),
            crate::node::Failure::Pending
        ));
        assert!(matches!(
            crate::node::Failure::from(Error::InvalidValue("block puzzle")),
            crate::node::Failure::Encoding(Error::InvalidValue("block puzzle"))
        ));
    }

    fn budget(cores: NonZeroUsize, memory: u64) -> Budget {
        Budget::new(move || {
            Ok(nacre_host::Capacity {
                parallelism: cores,
                available_bytes: memory,
                byte_limit: memory,
            })
        })
    }

    #[test]
    fn search_admission_stops_during_a_capacity_reading() {
        let workers = NonZeroUsize::MIN;
        let request = search_request(workers, 1, false);
        let (entered, reading) = mpsc::channel();
        let (release, parked) = mpsc::channel::<()>();
        let parked = std::sync::Mutex::new(parked);
        let budget = Budget::new(move || {
            entered.send(Instant::now()).unwrap();
            let _ = parked.lock().unwrap().recv_timeout(Duration::from_secs(1));
            Ok(nacre_host::Capacity {
                parallelism: workers,
                available_bytes: Vm::MEMORY_BYTES,
                byte_limit: Vm::MEMORY_BYTES,
            })
        });
        let mut started = None;
        let remaining = || {
            if started.is_none() {
                started = reading.try_recv().ok();
            }
            started.map_or(Duration::from_secs(5), |start| {
                Duration::from_millis(10).saturating_sub(start.elapsed())
            })
        };
        let outcome = reserve_search(&budget, &request, &mut |_| true, remaining);
        drop(release);
        assert!(matches!(outcome, Ok(None)), "search continued after expiry");
        assert!(started.unwrap().elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn full_search_workers_fit_memory_cores_and_range() {
        let dataset = Dataset::memory_bytes();
        let cores = NonZeroUsize::new(4).unwrap();
        let search_workers = |memory, count| {
            let budget = budget(cores, memory);
            let mut setup = budget
                .try_reserve(&Request {
                    fixed_bytes: dataset,
                    setup_bytes: 0,
                    workers: NonZeroUsize::MIN,
                    max_buffers: 0,
                    bytes_per_buffer: 0,
                })
                .unwrap()
                .unwrap();
            let mut dataset_charge = setup.split(dataset, 0);
            dataset_charge.set_resident(dataset);
            drop(setup);

            reserve_search(
                &budget,
                &search_request(cores, count, false),
                &mut |_| true,
                || Duration::MAX,
            )
            .map(|reservation| reservation.unwrap().buffers() as u64)
        };
        for slots in 1..=4 {
            let boundary = dataset + slots * Vm::MEMORY_BYTES;
            for (memory, expected) in [
                (boundary - 1, slots - 1),
                (boundary, slots),
                (boundary + 1, slots),
            ] {
                let expected = if expected == 0 {
                    Err(WORK_UNAVAILABLE)
                } else {
                    Ok(expected)
                };
                assert_eq!(search_workers(memory, 16), expected, "{memory} bytes");
            }
        }
        let memory = dataset + 5 * Vm::MEMORY_BYTES;
        assert_eq!(search_workers(memory, 16), Ok(4));
        for count in [3, 4, 5] {
            assert_eq!(search_workers(memory, count), Ok(count.min(4)));
        }
    }

    #[test]
    fn cold_searches_share_memory_and_worker_slots() {
        const COLD: u64 = 2_449_539_008;
        let one = NonZeroUsize::MIN;
        let two = NonZeroUsize::new(2).unwrap();
        let request = search_request(one, 16, true);
        assert_eq!(request.fixed_bytes + request.setup_bytes, COLD);

        for (cores, boundary, first_fits, second_fits) in [
            (one, COLD, [false, true, true], [false; 3]),
            (two, 2 * COLD, [true; 3], [false, true, true]),
            (one, 2 * COLD, [true; 3], [false; 3]),
        ] {
            for ((memory, first_fits), second_fits) in [boundary - 1, boundary, boundary + 1]
                .into_iter()
                .zip(first_fits)
                .zip(second_fits)
            {
                let budget = budget(cores, memory);
                let mut first = reserve_search(&budget, &request, &mut |_| true, || Duration::MAX);
                assert_eq!(first.is_ok(), first_fits, "{cores} cores, {memory} bytes");
                if let Ok(Some(ref mut first)) = first {
                    let dataset_charge = first.split(request.fixed_bytes, 0);
                    first.set_resident(request.setup_bytes);
                    assert_eq!(
                        reserve_search(&budget, &request, &mut |_| true, || Duration::MAX).is_ok(),
                        second_fits,
                        "{cores} cores, {memory} bytes with the first engine running"
                    );
                    drop(dataset_charge);
                }
            }
        }

        for cores in [1, 2, 3].map(|count| NonZeroUsize::new(count).unwrap()) {
            let budget = budget(cores, COLD);
            let reservation = reserve_search(
                &budget,
                &search_request(two, 16, true),
                &mut |_| true,
                || Duration::MAX,
            )
            .unwrap()
            .unwrap();
            assert_eq!(reservation.workers(), cores.get().min(2));
        }
    }

    #[test]
    fn python_unsigned_and_signed_headers_agree_across_threads() {
        let start = std::sync::Barrier::new(2);
        thread::scope(|scope| {
            for order in [[0, 1], [1, 0]] {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for index in order {
                        let (bytes, expected, id, first_nonce_byte) = HEADERS[index];
                        let header = crate::BlockHeader::decode_exact(bytes).unwrap();
                        assert_eq!(header.encode_to_vec(), bytes);
                        assert_eq!(header.id(), nacre_replay::parse_hash(id).unwrap());
                        let nonce = [
                            first_nonce_byte,
                            1,
                            2,
                            3,
                            4,
                            5,
                            6,
                            7,
                            8,
                            9,
                            10,
                            11,
                            12,
                            13,
                            14,
                            15,
                        ];
                        assert_eq!(header.nonce, u128::from_le_bytes(nonce));
                        assert_eq!(
                            work_hash(&header.genesis, bytes).unwrap(),
                            nacre_replay::parse_hash(expected).unwrap()
                        );
                        assert!(header.verify_work(&header.genesis).is_ok());
                    }
                });
            }
        });
        let (bytes, _, _, _) = HEADERS[0];
        let wrong = [0xa5; 32];
        assert_eq!(
            work_hash(&wrong, bytes).unwrap(),
            nacre_replay::parse_hash(
                "a7172f456ae7c8bf8267d6d940803fd50a5895ffffd1e1dcac9a662dfcd7c639"
            )
            .unwrap()
        );
        assert_eq!(
            verify_work_bytes(&wrong, bytes, 8),
            Err(Error::InvalidValue("block puzzle"))
        );
    }

    #[test]
    fn search_bytes_set_the_final_nonce_of_keyless_and_backed_headers() {
        for (bytes, ..) in HEADERS {
            let mut header = crate::BlockHeader::decode_exact(bytes).unwrap();
            let mut search = HeaderBytes::new(bytes).unwrap();
            assert_eq!(search.as_slice(), bytes);
            for nonce in [0, 1, u128::MAX] {
                set_nonce(&mut search, nonce);
                header.nonce = nonce;
                assert_eq!(search.as_slice(), header.encode_to_vec());
            }
            for len in [bytes.len() - 1, bytes.len() + 1] {
                let mut probe = bytes.to_vec();
                probe.resize(len, 0);
                assert!(HeaderBytes::new(&probe).is_none());
            }
        }
        let signed = crate::BlockHeader::decode_exact(HEADERS[1].0).unwrap();
        assert!(signed.score_auth.is_some());
        let key = WorkDatasetKey {
            rules: signed.rules,
            key: signed.genesis,
        };
        let mut unmined = signed.clone();
        unmined.nonce = 0;
        let bytes = unmined.encode_to_vec();
        let (search, header) =
            search_header(key, &bytes, HeaderKind::Backed(Scored::Improvement)).unwrap();
        assert_eq!(
            (search.as_slice(), header),
            (bytes.as_slice(), unmined.clone())
        );
        assert_eq!(
            search_header(key, &bytes, IMPROVEMENT).err(),
            Some(Error::InvalidValue("checked work header length"))
        );
        let mut keyless = unmined;
        keyless.score_auth = None;
        keyless.bond = 0;
        assert_eq!(
            search_header(
                key,
                &keyless.encode_to_vec(),
                HeaderKind::Backed(Scored::Improvement)
            )
            .err(),
            Some(Error::InvalidValue("backed work header length"))
        );
    }

    #[test]
    #[ignore = "initializes the ~2 GiB full-memory dataset"]
    fn full_randomx_matches_the_signed_and_unsigned_python_headers() {
        let unsigned = crate::BlockHeader::decode_exact(HEADERS[0].0).unwrap();
        let cache = Cache::new(&unsigned.genesis).unwrap();
        let dataset = Dataset::new(&cache, NonZeroUsize::MIN).unwrap();
        let mut vm = Vm::full(&dataset).unwrap();
        for (bytes, expected, _, _) in HEADERS {
            let header = crate::BlockHeader::decode_exact(bytes).unwrap();
            assert_eq!(header.genesis, unsigned.genesis);
            assert_eq!(
                vm.hash(bytes).unwrap(),
                nacre_replay::parse_hash(expected).unwrap()
            );
        }
    }
}
