use super::archive::{
    Archive, CatalogArchive, GenesisCatalog, INSPECTION_READ_CAPACITY, InputLocation,
    InspectionReads, Record, RegistrationSummary, RepairInput, ReplayCatalog, SavedPlan,
    TemporaryDirectory, inspection_model_dir,
};
use super::retained::RetainedInputs;
use super::*;
use capacity::{Category, SwitchDemand, SwitchGrowth};
use filing::Meter;
use policy1::usage::Use;

#[path = "read.rs"]
mod read;
use read::index::{CheckedRegistrations, RegistrationIndex};
pub use read::{
    ActivityBlock, ActivityDeclaration, ActivityOutcome, At, BountyHistory, BountyTagHistory,
    BountyTagPlan, BranchSnapshot, CheckedSafetyFiling, CheckedSafetyTransaction, Comparison,
    EditActivity, EditCapacityProjection, EditSafety, EditSafetyPin, ExamPlan, FinalityConflict,
    ItemCheck, ItemProof, LiveProposal, NextRegistration, ReadPin, ScoreCheckCoverage, Select,
    TrainingWire,
};
#[path = "capacity_node.rs"]
mod capacity_node;
pub(super) use capacity_node::{ColdMigration, cold_migration_candidates};
use capacity_node::{DISPUTE_CHECK, DISPUTE_RECORD, SelectPhase};
#[cfg(feature = "fixture-replay")]
#[path = "fixture_exam_plan.rs"]
mod fixture_exam_plan;
#[cfg(any(test, feature = "fixture-replay"))]
#[path = "fixture_funds.rs"]
mod fixture_funds;
#[cfg(any(test, feature = "fixture-replay"))]
#[path = "fixture_payment.rs"]
mod fixture_payment;
#[cfg(feature = "fixture-replay")]
pub use fixture_funds::fixture_funds;
#[cfg(feature = "fixture-replay")]
#[path = "fixture_upgrade.rs"]
mod fixture_upgrade;
#[path = "producer.rs"]
mod producer;
#[path = "staged_check.rs"]
mod staged_check;
use staged_check::{CheckKey, CheckStep};
pub use staged_check::{CheckedRows, PrivateCheck, Staging};

#[path = "finality.rs"]
mod finality;
#[path = "status.rs"]
mod status;
use crate::{CheckedBlock, Conflict, HeaderEnvelope, Switch};
pub use finality::{FinalityChoice, FinalityHistory, History};
use nacre_exam::{Catalog, CatalogReadBudget};
use nacre_host::publish::StorageAllowance;
use nacre_ledger::SettlementState;
use nacre_rules::{Genesis, ParameterTable, UpgradeState};
use nacre_store::ModelAvailability;
use producer::CatalogAccess;
pub use producer::decision::{GuardResult, LandingDecision, LandingRefusal, RowTally};
pub use producer::scored::{LandingPin, ScoredBudget, ScoredTransactionTemplate, TrialCheck};
pub use producer::transactions::{Omission, TransactionBudget, TransactionOutcome};
pub use producer::{FilingReview, TransactionTemplate};
pub use status::{
    BudgetChecks, BudgetReport, BudgetStatus, DeliveryPoints, MiningStatus, MiningSummary,
    ParentStatus, TrainingResult,
};
use std::{
    cmp::Reverse,
    path::Path,
    sync::{
        Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

#[cfg(test)]
thread_local! {
    static CURSOR_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

static COORDINATOR_STARTED: AtomicBool = AtomicBool::new(false);

/// Durable head publication boundaries. The selected in-memory head is
/// installed after both observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publication {
    InputsSynced,
    HeadSynced,
}

#[derive(Default)]
struct MiningRetirements {
    pending: BTreeSet<usize>,
    ready: Vec<mpsc::Sender<()>>,
}

pub struct MiningScopeRegistration {
    retirements: Weak<Mutex<MiningRetirements>>,
}

impl MiningScopeRegistration {
    /// Publish retirement together with cancellation. Install the retirement
    /// before releasing the state lock, then drop it outside that lock when
    /// the last worker has finished.
    pub fn retire<'a, T>(
        &self,
        cancelled: &AtomicBool,
        state: &'a Mutex<T>,
    ) -> (MutexGuard<'a, T>, Option<Box<dyn Send + Sync>>) {
        let registry = self.retirements.upgrade();
        let mut retiring = registry
            .as_ref()
            .map(|registry| registry.lock().expect("mining retirements"));
        let state = state.lock().expect("mining scope state");
        let first = !cancelled.swap(true, Ordering::AcqRel);
        let retirement = retiring.as_mut().filter(|_| first).map(|retiring| {
            let identity = Arc::new(());
            retiring.pending.insert(Arc::as_ptr(&identity) as usize);
            Box::new(MiningRetirement {
                identity,
                retirements: self.retirements.clone(),
            }) as Box<dyn Send + Sync>
        });
        (state, retirement)
    }
}

struct MiningRetirement {
    identity: Arc<()>,
    retirements: Weak<Mutex<MiningRetirements>>,
}

impl Drop for MiningRetirement {
    fn drop(&mut self) {
        if let Some(registry) = self.retirements.upgrade() {
            let mut retiring = registry.lock().expect("mining retirements");
            retiring
                .pending
                .remove(&(Arc::as_ptr(&self.identity) as usize));
            if retiring.pending.is_empty() {
                let ready = std::mem::take(&mut retiring.ready);
                drop(retiring);
                for waiter in ready {
                    let _ = waiter.send(());
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Verdict {
    pub upheld: bool,
    pub proof: Vec<u8>,
    pub local: bool,
}

struct RecordedVerdict {
    verdict: Verdict,
    sibling_charge: Option<(u128, u128)>,
}

/// Scoring work used in the current dispute window, in raw work units.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DisputeUsage {
    pub peer: u128,
    pub target: u128,
}

impl DisputeUsage {
    /// Project a charge with the same checked arithmetic as the live meter.
    pub fn checked_charge(self, work: u128, limit: u128) -> Result<Self> {
        let checked = |used: u128| {
            used.checked_add(work)
                .filter(|&sum| sum <= limit)
                .ok_or(Failure::RateLimited)
        };
        Ok(Self {
            peer: checked(self.peer)?,
            target: checked(self.target)?,
        })
    }
}

/// The staged closure of a proposal accepted by the local admission check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProposalStaging {
    pub id: Hash,
    pub objects: u64,
    pub bytes: u64,
    pub supported: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeStatus {
    pub proposal: Hash,
    pub activation: u64,
    pub supported: bool,
    pub unsupported_parameters: Vec<(u8, String)>,
    pub missing_rules: bool,
    pub rejecting_split: bool,
}

impl UpgradeStatus {
    fn for_snapshot<D>(snapshot: &Snapshot<D>, order: &BlockHistory, height: u64) -> Option<Self> {
        let (live, activation) = snapshot
            .upgrades
            .live
            .values()
            .find_map(|live| live.row.activation.map(|height| (live, height)))?;
        let rejecting_split = order.rejection_at(activation).is_some();
        let supported = live.supported();
        Some(Self {
            proposal: live.row.id,
            activation,
            supported,
            unsupported_parameters: live.unsupported_parameters(&snapshot.rules),
            missing_rules: !rejecting_split
                && !supported
                && height.checked_add(1) == Some(activation),
            rejecting_split,
        })
    }
}

impl<D> ReadPin<'_, D> {
    /// Eligibility as known at this checked height.
    pub fn eligibility(&self) -> &super::Eligibility {
        self.entry.state.eligibility()
    }

    /// Read the upgrade notice at this checked point, including a frozen status view.
    pub fn upgrade_status(&self) -> Option<UpgradeStatus> {
        UpgradeStatus::for_snapshot(&self.entry.state, self.order, self.at().height)
    }

    /// Whether this anchor's checked rules protect stable service choices.
    pub fn protects_stable_service(&self) -> bool {
        stable::protects_stable(&self.entry.state.rules)
    }

    /// The band and last filing height of a request anchored at this
    /// checked view naming `release`, with eligibility as known here.
    /// Nonmembership is an error. The listed release must equal the checked
    /// ancestor at its height in every field. Missing history stays
    /// `MissingData`.
    pub fn service_band(&self, release: &Release) -> Result<(ServiceBand, u64)> {
        let anchor = self.entry.state.release.point.height;
        let r = release.point.height;
        require(r <= anchor, "service release branch")?;
        require(
            self.ancestor_release(r)? == *release,
            "service release branch",
        )?;
        let band = stable::band(self.entry.state.bands(), anchor, r)
            .ok_or(Failure::Invalid("release outside every service band"))?;
        let deadline =
            stable::deadline(anchor, r, band).ok_or(Failure::Invalid("service deadline"))?;
        Ok((band, deadline))
    }
}

struct Entry<D> {
    block: Option<CheckedBlock>,
    filing_inputs: Vec<InputLocation>,
    proposal_count: u64,
    state: Arc<Snapshot<D>>,
    panel: Option<Panel>,
    children: Vec<Hash>,
    #[cfg(windows)]
    detached: upgrade::DetachedInputs,
    // Closest ancestor that supplied detached inputs.
    #[cfg(windows)]
    detached_ancestor: Option<Hash>,
}
impl<D> Entry<D> {
    fn header(&self) -> Result<&BlockHeader> {
        self.block
            .as_ref()
            .map(CheckedBlock::header)
            .ok_or(Failure::Invalid("genesis has no rows"))
    }
}

/// Service evidence always resolves through the ancestry of the replay cursor.
pub(super) struct ServiceBranch<'a, D> {
    pub order: &'a BlockHistory,
    nodes: &'a BTreeMap<Hash, Entry<D>>,
    pub lookback: Option<&'a BTreeMap<Hash, &'a BlockInput>>,
    provisional: Option<&'a BTreeMap<Hash, Arc<Snapshot<D>>>>,
}

impl<D> ServiceBranch<'_, D> {
    pub(super) fn snapshot_at(&self, height: u64) -> Option<&Snapshot<D>> {
        let id = self.id_at(height)?;
        self.provisional
            .and_then(|nodes| nodes.get(&id))
            .or_else(|| self.nodes.get(&id).map(|entry| &entry.state))
            .map(|snapshot| &**snapshot)
    }
}

impl<D> ServiceHistory for ServiceBranch<'_, D> {
    fn id_at(&self, height: u64) -> Option<Hash> {
        self.order.id_at(height)
    }

    fn block_at(&self, height: u64) -> Option<nacre_ledger::ServiceBlock<'_>> {
        let snapshot = self.snapshot_at(height)?;
        Some(nacre_ledger::ServiceBlock {
            release: snapshot.release,
            ledger: snapshot.ledger.ledger(),
            score_budget: snapshot.budget.live_budget,
            check_load: snapshot.rules.order.value(6, "CheckLoad"),
            test_reserve: stable::test_reserve(snapshot),
        })
    }

    fn release_at(&self, height: u64) -> Option<Release> {
        self.snapshot_at(height).map(|snapshot| snapshot.release)
    }

    fn service_deadline(
        &self,
        anchor: u64,
        release: u64,
    ) -> std::result::Result<Option<u64>, nacre_codec::Error> {
        let snapshot = self.snapshot_at(anchor).ok_or(stable::MISSING_SERVICE)?;
        Ok(stable::band(snapshot.bands(), anchor, release)
            .and_then(|band| stable::deadline(anchor, release, band)))
    }

    fn stable_choices(&self, anchor: u64) -> std::result::Result<Vec<u64>, nacre_codec::Error> {
        let snapshot = self.snapshot_at(anchor).ok_or(stable::MISSING_SERVICE)?;
        Ok(match snapshot.bands() {
            stable::Bands::RecentOnly => Vec::new(),
            stable::Bands::Protected(eligibility) => stable::stable_choices(eligibility, anchor),
        })
    }
}

struct Target {
    id: Hash,
    index: usize,
    sibling: Option<filing::Claim>,
    domain: (u32, u32),
}

fn dispute_proof_memory(proof_len: usize) -> u128 {
    capacity::report_workspace() + 2 * proof_len as u128
}

struct RecoveredInput {
    location: InputLocation,
    proof: Option<Vec<u8>>,
    /// The tag 6 summary as recorded. Repair keeps the original tag.
    checked: Option<RegistrationSummary>,
    models: Option<Vec<Hash>>,
}

#[derive(Clone)]
struct Published<D> {
    tip: Arc<Snapshot<D>>,
    revision: u64,
    pin: (u64, Hash),
    orphans: Arc<Vec<Vec<u8>>>,
}

struct ModelPin {
    availability: ModelAvailability,
    retained_bytes: u128,
    verification_bytes: u128,
    manifest_bytes: u128,
}

impl ModelPin {
    fn new(store: &Store, manifest: &Manifest) -> Result<Self> {
        let availability = store
            .pin_availability(manifest.model_hash())
            .map_err(Failure::opening_store)?;
        let manifest_bytes = manifest.stats().encoded_bytes;
        // A manifest, its decoded indexes and the largest field can overlap
        // while rechecking a pin. Backing-file identities are retained.
        let largest_field = manifest.fields().values().copied().max().unwrap_or(0);
        let verification_bytes =
            4 * manifest_bytes + largest_field as u128 * size_of::<f32>() as u128;
        Ok(Self {
            availability,
            retained_bytes: size_of::<Self>() as u128 + 4 * manifest_bytes,
            verification_bytes,
            manifest_bytes,
        })
    }
}

pub(super) fn replay_entry_memory() -> u128 {
    // Snapshot allocation, its eligibility path and retained branch, ranking
    // and child indexes.
    size_of::<Snapshot<Public>>() as u128
        + stable::Eligibility::advance_bytes()
        + 2 * (size_of::<(Hash, Entry<Public>)>()
            + size_of::<(Hash, BlockHistory)>()
            + size_of::<(u128, Hash)>()
            + 96) as u128
}

pub(super) fn inspection_publication_memory() -> u128 {
    // The publication vector grows geometrically and holds shared snapshots.
    (2 * size_of::<Published<Public>>()) as u128
}

enum ArchiveAccess<'a> {
    Write(Check),
    WriteInPinnedCwd(Check),
    WriteWithStorageAllowances {
        mode: Check,
        catalog: StorageAllowance,
        upgrades: StorageAllowance,
        reads: Option<&'a mut dyn CatalogReadBudget>,
        dispute_clock: Option<fn() -> u128>,
    },
    /// A writer measured against an injected capacity source.
    #[cfg(test)]
    Measured(Check, Arc<dyn capacity::Source>),
    /// Inspection measured and admitted while opening.
    #[cfg(test)]
    Inspect {
        scratch: &'a Path,
        reads: &'a mut dyn CatalogReadBudget,
    },
    /// Inspection of the prefix that already passed admission.
    Prepared {
        scratch: &'a Path,
        snapshot: Box<super::archive::InspectionSnapshot>,
        bootstrap: Box<capacity::Bootstrap<'a>>,
        reads: &'a mut dyn CatalogReadBudget,
    },
}

#[cfg(test)]
impl ArchiveAccess<'_> {
    fn write(mode: Check) -> Self {
        Self::Write(mode)
    }
}

/// Single writer, with immutable read pins and one work index for all forks.
/// Order cursors are retained at leaves only. An ordinary append moves its
/// cursor in place and publishes the selected suffix separately.
pub struct Coordinator<S, D = Public> {
    genesis: Genesis,
    split_id: Hash,
    env: Environment,
    root: std::path::PathBuf,
    source: CatalogAccess<S>,
    mode: Check,
    archive: Archive,
    nodes: BTreeMap<Hash, Entry<D>>,
    inputs: RetainedInputs,
    model_pins: BTreeMap<Hash, ModelPin>,
    #[cfg(any(not(windows), test))]
    detached: upgrade::DetachedInputs,
    cursors: BTreeMap<Hash, BlockHistory>,
    // Staging cursors may extend beyond this exact checked publication.
    published_order: BlockHistory,
    ranked: BTreeSet<(u128, Reverse<Hash>)>,
    excluded: BTreeSet<Hash>,
    verdicts: BTreeMap<(Hash, usize), RecordedVerdict>,
    published: Published<D>,
    grant_history: grant_history::GrantHistory,
    registration_history: registration_history::RegistrationHistory,
    registration_index: RegistrationIndex,
    history_index: chain_history::Index,
    kem: service::KemAnnouncements,
    conflict: Option<Conflict>,
    /// The typed conflict whose Stop record is still unwritten.
    pending_stop: Option<Conflict>,
    /// The stopped publication's tip and pin, kept for the finality
    /// review when a complete read-only replay rolls it back.
    stopped: Option<(Release, (u64, Hash))>,
    /// A completed verdict awaiting its journal record.
    pending_verdict: Option<(Hash, usize)>,
    meters: Meter,
    inspection_gap: Option<InspectionGap>,
    inspected_plans: BTreeMap<Hash, items::CheckPlan>,
    mining_retirements: Arc<Mutex<MiningRetirements>>,
    /// Live local reservations of this node's operations.
    usage: Arc<super::policy1::usage::Admission>,
    _inspection_model: Option<TemporaryDirectory>,
}

#[derive(Clone, Copy)]
enum InspectionGap {
    MissingData,
    StagingCapacity(&'static str),
    Unverified,
    ExcludedHead,
}

impl InspectionGap {
    fn failure(self) -> Failure {
        match self {
            Self::MissingData => Failure::MissingData,
            Self::StagingCapacity(reason) => Failure::StagingCapacity(reason),
            Self::Unverified | Self::ExcludedHead => Failure::Unverified,
        }
    }
}

#[cfg(test)]
thread_local! {
    static RECOVERY_AUDIT_UNAVAILABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl<S: CatalogSource> Coordinator<S, Public> {
    /// Flush catalog writes before the owner releases the writer. Chain and
    /// registration publications sync their files and directories on commit.
    pub fn flush(&mut self) -> Result<()> {
        let source = self.env.capacity_source.clone();
        self.persist_stop(source.as_ref())?;
        self.source.writer().sync_measured()
    }

    /// Read the configured split before opening a writer. A new archive has
    /// no rejections. An existing identity must match the requested genesis.
    pub fn archive_rejections(path: &Path, genesis: Hash) -> Result<Vec<Rejection>> {
        Archive::startup_rejections(path, genesis)
    }

    /// Whether this process has started opening or inspecting a node.
    pub fn started_in_process() -> bool {
        COORDINATOR_STARTED.load(Ordering::Acquire)
    }

    /// Start at the locally authenticated genesis definition. Public staging
    /// requires the real pinned tokenizer and the checked 05 catalog.
    pub fn open(
        path: &Path,
        bundle: &nacre_rules::GenesisBundle,
        table: &ParameterTable,
        tokenizer: Arc<Tokenizer>,
        source: S,
        splits: Vec<Rejection>,
        mode: Check,
    ) -> Result<Self> {
        Self::open_public(
            path,
            bundle,
            table,
            tokenizer,
            source,
            splits,
            ArchiveAccess::Write(mode),
        )
    }

    /// Set separate retained bytes and entries allowances for catalog history
    /// and upgrade staging. Filesystem admission also applies to each write.
    /// Existing verified history and admitted redo remain readable when the
    /// supplied allowances are lower than current use.
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_storage_allowances(
        path: &Path,
        bundle: &nacre_rules::GenesisBundle,
        table: &ParameterTable,
        tokenizer: Arc<Tokenizer>,
        source: S,
        splits: Vec<Rejection>,
        mode: Check,
        catalog: StorageAllowance,
        upgrades: StorageAllowance,
    ) -> Result<Self> {
        Self::open_public(
            path,
            bundle,
            table,
            tokenizer,
            source,
            splits,
            ArchiveAccess::WriteWithStorageAllowances {
                mode,
                catalog,
                upgrades,
                reads: None,
                dispute_clock: None,
            },
        )
    }

    /// Open an exclusively controlled genesis-only archive with a caller's
    /// read meter and separate logical allowances for the two object stores.
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    pub fn open_genesis_metered(
        path: &Path,
        bundle: &nacre_rules::GenesisBundle,
        table: &ParameterTable,
        tokenizer: Arc<Tokenizer>,
        source: S,
        splits: Vec<Rejection>,
        catalog: StorageAllowance,
        upgrades: StorageAllowance,
        reads: &mut dyn CatalogReadBudget,
    ) -> Result<Self> {
        Self::open_public(
            path,
            bundle,
            table,
            tokenizer,
            source,
            splits,
            ArchiveAccess::WriteWithStorageAllowances {
                mode: Check::All,
                catalog,
                upgrades,
                reads: Some(reads),
                dispute_clock: None,
            },
        )
    }

    /// Open the foreground writer in a dedicated process whose cwd stays
    /// pinned to the approved data directory for the lifetime of the node.
    pub fn open_in_pinned_cwd(
        bundle: &nacre_rules::GenesisBundle,
        table: &ParameterTable,
        tokenizer: Arc<Tokenizer>,
        source: S,
        splits: Vec<Rejection>,
        mode: Check,
    ) -> Result<Self> {
        Self::open_public(
            Path::new("."),
            bundle,
            table,
            tokenizer,
            source,
            splits,
            ArchiveAccess::WriteInPinnedCwd(mode),
        )
    }

    /// Replay one stable journal prefix with a disposable model store.
    /// The caller's meter charges archive contents before reading them.
    /// Directory listings and metadata calls are uncharged. The callback
    /// has access only to the checked snapshot and read APIs.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect<R>(
        paths: (&Path, &Path),
        bundle: &nacre_rules::GenesisBundle,
        table: &ParameterTable,
        tokenizer: Arc<Tokenizer>,
        source: S,
        reads: &mut dyn CatalogReadBudget,
        read: impl FnOnce(&Self) -> Result<R>,
    ) -> Result<R> {
        let prepared =
            capacity::prepare_inspection(paths, &bundle.genesis, table, 0, &capacity::Host)?;
        Self::inspect_prepared(prepared, bundle, table, tokenizer, source, reads, read)
    }

    /// Replay the same prefix that passed inspection admission before loading
    /// inputs. The captured identity is charged to the meter like the
    /// metered identity read it replaces.
    pub fn inspect_prepared<R>(
        prepared: capacity::PreparedInspection<'_>,
        bundle: &nacre_rules::GenesisBundle,
        table: &ParameterTable,
        tokenizer: Arc<Tokenizer>,
        source: S,
        reads: &mut dyn CatalogReadBudget,
        read: impl FnOnce(&Self) -> Result<R>,
    ) -> Result<R> {
        prepared.snapshot.charge_identity(reads)?;
        let splits = prepared
            .snapshot
            .selected_rejections(bundle.genesis.hash())?;
        let node = Self::open_public(
            prepared.path,
            bundle,
            table,
            tokenizer,
            source,
            splits,
            ArchiveAccess::Prepared {
                scratch: prepared.scratch,
                snapshot: Box::new(prepared.snapshot),
                bootstrap: Box::new(prepared.bootstrap),
                reads,
            },
        )?;
        read(&node)
    }

    fn open_public(
        path: &Path,
        bundle: &nacre_rules::GenesisBundle,
        table: &ParameterTable,
        tokenizer: Arc<Tokenizer>,
        source: S,
        splits: Vec<Rejection>,
        access: ArchiveAccess<'_>,
    ) -> Result<Self> {
        let genesis = &bundle.genesis;
        let profile = bundle.zero_model.config().profile;
        require(
            bundle.rules.hash() == genesis.rules
                && bundle.state.hash() == genesis.initial_state
                && bundle.zero_model.model_hash() == genesis.zero_model
                && bundle.rules.scorer == nacre_rules::genesis_scorer(profile)?.hash()
                && bundle.rules.tokenizer == genesis.tokenizer
                && bundle.rules.parameters == table.hash()
                && bundle.rules.pool == genesis.pool
                && bundle.rules.guards == genesis.guards
                && bundle.rules.reward_table == genesis.reward_table
                && bundle.rules.predecessor == [0; 32]
                && bundle.rules.bridge.is_none(),
            "genesis rules",
        )?;
        Self::open_staged(
            path,
            genesis,
            table,
            Some(&bundle.rules),
            source,
            Some(tokenizer.clone()),
            upgrade::public_catalog,
            |recording| Catalog::stage(pins(genesis), &tokenizer, recording),
            splits,
            access,
        )
    }
}

fn pins(g: &Genesis) -> nacre_exam::CatalogPins {
    nacre_exam::CatalogPins {
        pool: g.pool,
        suites: g.guards,
        tokenizer: g.tokenizer,
    }
}

fn refresh_model_pins(pins: &mut BTreeMap<Hash, ModelPin>) -> Result<()> {
    for pin in pins.values_mut() {
        pin.availability.refresh().map_err(Failure::opening_store)?;
    }
    Ok(())
}

fn custody_result(result: Result<()>, env: &Environment) -> Result<()> {
    match result {
        Err(Failure::Io(error))
            if !env.recovering && error.kind() == std::io::ErrorKind::NotFound =>
        {
            Err(Failure::Pending)
        }
        result => result,
    }
}

#[cfg(any(test, feature = "fixture-replay"))]
impl<S: CatalogSource> Coordinator<S, nacre_exam::Fixture> {
    /// Open a synthetic replay fixture using the supplied genesis and catalog.
    pub fn fixture(
        path: &Path,
        genesis: &Genesis,
        table: &ParameterTable,
        source: S,
        splits: Vec<Rejection>,
    ) -> Result<Self> {
        Self::fixture_with_access(
            path,
            genesis,
            table,
            source,
            splits,
            ArchiveAccess::Write(Check::Sample),
        )
    }

    /// As [`Self::fixture`], with the pinned tokenizer in the environment
    /// while the archive replays at open, as founding landings need.
    #[cfg(test)]
    pub(crate) fn fixture_with_tokenizer(
        path: &Path,
        genesis: &Genesis,
        table: &ParameterTable,
        source: S,
        tokenizer: Arc<Tokenizer>,
    ) -> Result<Self> {
        Self::fixture_open(
            path,
            genesis,
            table,
            source,
            vec![],
            ArchiveAccess::Write(Check::Sample),
            Some(tokenizer),
        )
    }

    /// Open a synthetic replay fixture with a controlled dispute clock in Unix nanoseconds.
    pub fn fixture_with_dispute_clock(
        path: &Path,
        genesis: &Genesis,
        table: &ParameterTable,
        source: S,
        clock: fn() -> u128,
    ) -> Result<Self> {
        Self::fixture_with_access(
            path,
            genesis,
            table,
            source,
            vec![],
            ArchiveAccess::WriteWithStorageAllowances {
                mode: Check::Sample,
                catalog: StorageAllowance::UNLIMITED,
                upgrades: StorageAllowance::UNLIMITED,
                reads: None,
                dispute_clock: Some(clock),
            },
        )
    }

    /// Apply measured prior work to a retained fixture target without scoring a row.
    pub fn fixture_charge_dispute_usage(
        &mut self,
        peer: Hash,
        target: Hash,
        work: u128,
        limit: u128,
    ) -> Result<()> {
        require(
            self.inputs.record(&target).is_some(),
            "fixture dispute target",
        )?;
        self.meters.charge(peer, target, work, limit)
    }

    /// Interrupt the next usage publication after writing its stage.
    pub fn fixture_interrupt_dispute_usage_write(&mut self) {
        self.meters.interrupt_next_write();
    }

    fn fixture_with_access(
        path: &Path,
        genesis: &Genesis,
        table: &ParameterTable,
        source: S,
        splits: Vec<Rejection>,
        access: ArchiveAccess<'_>,
    ) -> Result<Self> {
        Self::fixture_open(path, genesis, table, source, splits, access, None)
    }

    fn fixture_open(
        path: &Path,
        genesis: &Genesis,
        table: &ParameterTable,
        source: S,
        splits: Vec<Rejection>,
        access: ArchiveAccess<'_>,
        tokenizer: Option<Arc<Tokenizer>>,
    ) -> Result<Self> {
        Self::open_staged(
            path,
            genesis,
            table,
            None,
            source,
            tokenizer,
            upgrade::fixture_catalog,
            |recording| {
                Catalog::stage_fixture(
                    pins(genesis),
                    genesis.network,
                    genesis.zero_model,
                    recording,
                )
            },
            splits,
            access,
        )
    }
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    #[allow(clippy::too_many_arguments)]
    fn open_staged(
        path: &Path,
        genesis: &Genesis,
        table: &ParameterTable,
        genesis_rules: Option<&nacre_rules::RuleSet>,
        source: S,
        tokenizer: Option<Arc<Tokenizer>>,
        catalog_stage: upgrade::CatalogStage<D>,
        stage_genesis: impl FnOnce(&mut GenesisCatalog<'_, S>) -> nacre_exam::Result<Catalog<D>>,
        splits: Vec<Rejection>,
        access: ArchiveAccess<'_>,
    ) -> Result<Self> {
        COORDINATOR_STARTED.store(true, Ordering::Release);
        // The environment carries the capacity source. Tests inject
        // one through `Measured`; production measures the host.
        let (access, capacity_source): (_, Arc<dyn capacity::Source>) = match access {
            #[cfg(test)]
            ArchiveAccess::Measured(mode, source) => (ArchiveAccess::Write(mode), source),
            ordinary => (ordinary, Arc::new(capacity::Host)),
        };
        let rules = Arc::new(Rules::new(table)?);
        let order = BlockHistory::new(genesis, &rules.order)?.with_rejections(splits)?;
        let pinned_cwd = matches!(access, ArchiveAccess::WriteInPinnedCwd(_));
        let allowances = match &access {
            ArchiveAccess::WriteWithStorageAllowances {
                catalog, upgrades, ..
            } => Some((*catalog, *upgrades)),
            _ => None,
        };
        let scratch = match &access {
            #[cfg(test)]
            ArchiveAccess::Inspect { scratch, .. } => Some(*scratch),
            ArchiveAccess::Prepared { scratch, .. } => Some(*scratch),
            _ => None,
        };
        let measure = |prefix: &super::archive::JournalPrefix, identity_bytes, memory| {
            let (identity, identity_memory) = prefix.identity_budget();
            let identity = identity.max(identity_bytes);
            capacity::Bootstrap::measure(
                (path, scratch),
                prefix,
                genesis,
                table,
                (identity, identity_memory.max(identity * 6)),
                (genesis_rules.is_some(), tokenizer.as_ref()),
                memory,
            )
        };
        #[cfg(not(windows))]
        let mut temporary = None;
        let mut fresh_bootstrap = None;
        if scratch.is_none() && !path.try_exists()? {
            let memory = capacity_source.try_memory()?;
            let prefix = super::archive::JournalPrefix::default();
            let identity = Archive::new_identity_bytes(&order);
            let bootstrap = measure(&prefix, identity, memory)?;
            bootstrap
                .report(Default::default(), capacity_source.as_ref())?
                .admit()?;
            // On Windows a fresh root is built in place. The archive pins
            // every component of its chain directory without delete sharing.
            // That prevents renaming a temporary root with an open archive.
            #[cfg(not(windows))]
            {
                temporary = Some(TemporaryDirectory::fresh_root(path)?);
            }
            fresh_bootstrap = Some(bootstrap);
        }
        #[cfg(not(windows))]
        let target = temporary.as_ref().map_or(path, |(_, target, _)| target);
        #[cfg(windows)]
        let target = path;
        let catalog_allowance =
            allowances.map_or(StorageAllowance::UNLIMITED, |(catalog, _)| catalog);
        let authenticate = |prefix: &super::archive::JournalPrefix,
                            bootstrap: &capacity::Bootstrap<'_>,
                            reads: &mut Option<&mut dyn CatalogReadBudget>|
         -> Result<_> {
            let probe = capacity::BootstrapProbe::new(capacity_source.as_ref());
            bootstrap.report(Default::default(), &probe)?.admit()?;
            let mut catalog_source = CatalogArchive::new_with_reads(
                target,
                source,
                false,
                prefix.has_records(),
                catalog_allowance,
                reads,
            )?;
            let mut check_stage = |demand| {
                let mut report = bootstrap.report(demand, &probe)?;
                if report.fit() != capacity::Fit::Fits {
                    report.inventory_complete = false;
                }
                report.admit()
            };
            let mut recording = GenesisCatalog::new(
                &mut catalog_source,
                scratch.is_none().then_some(target),
                bootstrap.catalog_memory(),
                reads
                    .as_deref_mut()
                    .map(|reads| reads as &mut dyn CatalogReadBudget),
                &mut check_stage,
            );
            let catalog = stage_genesis(&mut recording);
            let (catalog, demand, visits, stage) = recording.finish(catalog)?;
            bootstrap.report(demand, &probe)?.admit()?;
            if demand.append != 0 {
                bootstrap
                    .report_remaining(demand, capacity_source.as_ref())?
                    .admit()?;
            }
            Ok((catalog_source, catalog, visits, stage))
        };
        let (mut archive, mode, (mut source, catalog, visits, stage), mut reads, dispute_clock) =
            match access {
                ArchiveAccess::Write(mode)
                | ArchiveAccess::WriteInPinnedCwd(mode)
                | ArchiveAccess::WriteWithStorageAllowances { mode, .. } => {
                    let (mut reads, dispute_clock) = match access {
                        ArchiveAccess::WriteWithStorageAllowances {
                            reads,
                            dispute_clock,
                            ..
                        } => (reads, dispute_clock),
                        _ => (None, None),
                    };
                    let (archive, staged) = Archive::open_admitted(
                        target,
                        &order,
                        mode,
                        || capacity_source.memory(),
                        &mut reads,
                        |prefix, identity, memory, reads| {
                            if let Some(bootstrap) = fresh_bootstrap {
                                if path.try_exists()? {
                                    return Err(Failure::Pending);
                                }
                                authenticate(prefix, &bootstrap, reads)
                            } else {
                                let bootstrap = measure(prefix, identity, memory)?;
                                authenticate(prefix, &bootstrap, reads)
                            }
                        },
                    )?;
                    (archive, mode, staged, reads, dispute_clock)
                }
                #[cfg(test)]
                ArchiveAccess::Inspect { reads, .. } => {
                    let mut reads = Some(reads);
                    let memory = capacity_source.try_memory()?;
                    let (archive, mode) =
                        Archive::inspect_with_reads(path, &order, memory, &mut reads)?;
                    let bootstrap = measure(archive.prefix(), 0, memory)?;
                    let staged = authenticate(archive.prefix(), &bootstrap, &mut reads)?;
                    (archive, mode, staged, reads, None)
                }
                ArchiveAccess::Prepared {
                    snapshot,
                    bootstrap,
                    reads,
                    ..
                } => {
                    let mut reads = Some(reads);
                    let (archive, mode) = Archive::inspect_captured(path, &order, *snapshot)?;
                    let staged = authenticate(archive.prefix(), &bootstrap, &mut reads)?;
                    (archive, mode, staged, reads, None)
                }
                #[cfg(test)]
                ArchiveAccess::Measured(..) => unreachable!("resolved capacity source"),
            };
        let inspection_model = scratch
            .map(|scratch| inspection_model_dir(path, scratch).and_then(TemporaryDirectory::adopt))
            .transpose()?;
        let mut unlimited = upgrade::StagingReads::default();
        let (model_dir, upgrade_objects, meters) = if let Some(model) = &inspection_model {
            (
                model.path().to_owned(),
                upgrade::Objects::inspect(path),
                Meter::inspection(),
            )
        } else {
            archive.initialize()?;
            source = stage.install(
                source,
                target,
                &visits,
                archive.has_records(),
                catalog_allowance,
                &mut reads,
            )?;
            let meters = Meter::open(&target.join("chain"), dispute_clock, &mut reads)?;
            let objects = match allowances {
                Some((_, upgrades)) => upgrade::Objects::open_with_allowance(target, upgrades)?,
                None => upgrade::Objects::open(target)?,
            };
            if let Some(definition) = genesis_rules {
                // A metered writer reads a retained RuleSet through its
                // meter and writes it only when missing or different, on
                // every platform.
                objects.ensure_genesis_rules(
                    genesis.rules,
                    &definition.encode_to_vec(),
                    reads.as_deref_mut().unwrap_or(&mut unlimited),
                )?;
            }
            #[cfg(not(windows))]
            if let Some((temporary, target, destination)) = temporary {
                let store = Store::open(target.join("model")).map_err(Failure::opening_store)?;
                store
                    .put_manifest(&capacity::genesis_manifest(genesis)?)
                    .map_err(Failure::opening_store)?;
                temporary.install(&destination)?;
                archive.relocate(path)?;
                source.relocate(path)?;
                // The meter was opened in the temporary root; reopen it at
                // the installed path so later debits land beside the journal.
                drop(meters);
                let meters = Meter::open(&path.join("chain"), dispute_clock, &mut reads)?;
                (path.join("model"), upgrade::Objects::open(path)?, meters)
            } else {
                (path.join("model"), objects, meters)
            }
            #[cfg(windows)]
            (path.join("model"), objects, meters)
        };
        let store = if pinned_cwd {
            Store::open_in_pinned_cwd(model_dir)
        } else {
            Store::open(model_dir)
        }
        .map_err(Failure::opening_store)?;
        let upgrades = upgrade::Book::genesis(&catalog, visits, table.upgrade_terms());
        #[cfg(test)]
        let upgrades = super::policy1::recovery::genesis_book(upgrades);
        let env = Environment {
            scoring: Arc::new(scoring::backend::NodeScoring::new()),
            capacity_source,
            store,
            tokenizer,
            rules,
            upgrade_objects,
            recovering: !archive.read_only(),
            #[cfg(any(test, feature = "fixture-replay"))]
            network: genesis.network,
            #[cfg(any(test, feature = "fixture-replay"))]
            zero_model: genesis.zero_model,
        };
        let meter = reads.map(InspectionReads::new);
        let source = CatalogAccess::new(source);
        Self::start(
            genesis,
            path.canonicalize()?,
            order,
            env,
            source,
            archive,
            mode,
            catalog,
            upgrades,
            catalog_stage,
            meters,
            meter.as_ref(),
            inspection_model,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        genesis: &Genesis,
        root: std::path::PathBuf,
        order: BlockHistory,
        env: Environment,
        source: CatalogAccess<S>,
        archive: Archive,
        mode: Check,
        catalog: Catalog<D>,
        upgrades: upgrade::Book,
        catalog_stage: upgrade::CatalogStage<D>,
        meters: Meter,
        reads: Option<&InspectionReads<'_>>,
        inspection_model: Option<TemporaryDirectory>,
    ) -> Result<Self> {
        let rules = &env.rules;
        let id = genesis.hash();
        let tiny = Manifest::genesis(nacre_model::Profile::NacreTiny)?;
        let model = if tiny.model_hash() == genesis.zero_model
            && genesis.network != nacre_codec::Network::Mainnet
        {
            tiny
        } else {
            Manifest::genesis(nacre_model::Profile::Nacre)?
        };
        let state = SettlementState {
            ledger: [0; 32],
            minimum: model.stats().parameters,
            supply: 0,
            epoch_supply: 0,
            tail: false,
            base_rate: rules.order.value(7, "BaseInitial"),
            upgrade: UpgradeState::genesis(genesis.rules).hash(),
        };
        // A test-only genesis may hold one disposable allocation.
        #[cfg(test)]
        let (state, allocated) = tests::genesis_allocation(state)?;
        require(
            model.model_hash() == genesis.zero_model && state.hash() == genesis.initial_state,
            "genesis State or model",
        )?;
        let release = Release::new(
            order.network(),
            0,
            id,
            Point {
                height: 0,
                model: genesis.zero_model,
            },
        )?;
        #[cfg(test)]
        let ledger = match allocated {
            Some(ledger) => SettledLedger::fixture_genesis(state, ledger)?,
            None => SettledLedger::from_state(0, 0, state, Ledger::new())?,
        };
        #[cfg(not(test))]
        let ledger = SettledLedger::from_state(0, 0, state, Ledger::new())?;
        let genesis_price = items::panel_price(model.config(), rules.terms.safety().is_some())?;
        let parent_delivery = ParentDelivery {
            panel: genesis_price.panel,
            service: model
                .config()
                .service_work()
                .map_err(nacre_store::Error::from)?,
            coefficients: 0,
            test: genesis_price.test,
            job: genesis_price.single,
        };
        let capacity_rules = rules.order.capacity();
        let exponents = Exponents::default();
        let budget = parent_delivery.envelope(
            capacity_rules.score_unit,
            exponents,
            exponents,
            parent_delivery.service,
            0,
        )?;
        let service_history = vec![Arc::new(
            service::Point::new(
                model.config().profile,
                super::capacity::maxima::Source {
                    height: 0,
                    model: genesis.zero_model,
                    value: parent_delivery.service,
                },
                genesis_price,
                budget.live,
                rules,
                &ledger,
            )?
            .on_branch(None, stable::protects_stable(rules)),
        )];
        let zero = Arc::new(Snapshot {
            release,
            ledger,
            receipts: vec![],
            history_transactions: Arc::default(),
            wallet_events: Arc::from([]),
            exams: ExamHistory::new(catalog),
            chainwork: 0,
            score_work: 0,
            windows: BTreeMap::new(),
            trial_exams: BTreeMap::new(),
            live_registrations: LiveRegistrations::default(),
            registered: Vec::new(),
            mining_effects: Vec::new(),
            openings: BTreeMap::new(),
            rules: rules.clone(),
            upgrades,
            catalog_stage,
            capacity: CapacityController::new(capacity_rules)?,
            delivery: Delivery::default(),
            delivery_mode: nacre_rules::grants::ScoreMode::Rowless,
            parent_delivery,
            job_source: super::capacity::maxima::Source {
                height: 0,
                model: genesis.zero_model,
                value: parent_delivery.job,
            },
            services: vec![parent_delivery.service],
            service_history,
            eligibility: stable::Eligibility::genesis(),
            last_structure: 0,
            writes: Vec::new(),
            reads: Vec::new(),
            budget: BudgetStatus {
                live_budget: budget.live,
                landing_budget: budget.landing,
                slots: budget.slots,
                denominator: Some(capacity_rules.score_delivery_terms(exponents, parent_delivery)?),
                ..BudgetStatus::default()
            },
            operation_delivery: Arc::default(),
            landing: None,
        });
        let entry = Entry {
            state: zero.clone(),
            panel: None,
            block: None,
            filing_inputs: vec![],
            proposal_count: 0,
            children: vec![],
            #[cfg(windows)]
            detached: upgrade::DetachedInputs::default(),
            #[cfg(windows)]
            detached_ancestor: None,
        };
        env.store
            .put_manifest(&model)
            .map_err(Failure::opening_store)?;
        let model_pins = if env.store.measuring_replay() {
            BTreeMap::new()
        } else {
            BTreeMap::from([(genesis.zero_model, ModelPin::new(&env.store, &model)?)])
        };
        let mut node = Self {
            genesis: genesis.clone(),
            split_id: order.split_id(),
            env,
            root,
            mode,
            source,
            archive,
            nodes: BTreeMap::from([(id, entry)]),
            inputs: RetainedInputs::default(),
            model_pins,
            #[cfg(any(not(windows), test))]
            detached: upgrade::DetachedInputs::default(),
            published_order: order.clone(),
            cursors: BTreeMap::from([(id, order)]),
            ranked: BTreeSet::from([(0, Reverse(id))]),
            excluded: BTreeSet::new(),
            verdicts: BTreeMap::new(),
            published: Published {
                tip: zero,
                revision: 0,
                pin: (0, id),
                orphans: Arc::default(),
            },
            grant_history: grant_history::GrantHistory::default(),
            registration_history: registration_history::RegistrationHistory::default(),
            registration_index: RegistrationIndex::new(id),
            history_index: chain_history::Index::new(id),
            conflict: None,
            pending_stop: None,
            stopped: None,
            pending_verdict: None,
            meters,
            inspection_gap: None,
            kem: service::KemAnnouncements::default(),
            inspected_plans: BTreeMap::new(),
            mining_retirements: Arc::default(),
            usage: Arc::default(),
            _inspection_model: inspection_model,
        };
        if !node.env.store.measuring_replay() {
            node.recover(reads)?;
        }
        node.env.recovering = false;
        node.env.upgrade_objects.finish_recovery();
        node.source.writer().finish_recovery();
        Ok(node)
    }

    /// Try to bind under the same lock used to publish scope retirement.
    /// Checkpoints can use this operation while a scope is retiring.
    pub fn try_bind_mining_scope(&self) -> Option<MiningScopeRegistration> {
        let retiring = self.mining_retirements.lock().expect("mining retirements");
        retiring
            .pending
            .is_empty()
            .then(|| MiningScopeRegistration {
                retirements: Arc::downgrade(&self.mining_retirements),
            })
    }

    /// Subscribe without blocking for the end of the current retirements.
    /// If they finished before subscription, send the event immediately.
    pub fn notify_mining_scope_available(&self, ready: mpsc::Sender<()>) {
        let mut retiring = self.mining_retirements.lock().expect("mining retirements");
        if retiring.pending.is_empty() {
            drop(retiring);
            let _ = ready.send(());
        } else {
            retiring.ready.push(ready);
        }
    }

    /// An identity that survives moving the node state.
    pub fn mining_scope_identity(&self) -> Weak<dyn Send + Sync> {
        Arc::downgrade(&self.mining_retirements) as _
    }

    /// The process account used by both nonce and delay workers.
    pub fn mining_work_budget(&self) -> &'static nacre_host::Budget {
        nacre_randomx::Vm::work_budget()
    }

    #[cfg(feature = "fixture-replay")]
    pub fn fixture_mining_retirements(&self) -> (usize, usize) {
        let retiring = self.mining_retirements.lock().expect("mining retirements");
        (retiring.pending.len(), retiring.ready.len())
    }

    /// There is a checked publication, followed by an unavailable journal
    /// entry or dependency. Queries at the publication remain historical.
    pub fn inspection_incomplete(&self) -> bool {
        self.inspection_gap.is_some()
    }

    /// Return the captured journal extent for a read-only inspection.
    pub fn inspection_extent(&self) -> Option<super::InspectionExtent> {
        self.archive.inspection_extent()
    }

    /// The first committed journal slot whose file could not be verified.
    pub fn inspection_journal_slot(&self) -> Option<u64> {
        self.archive.inspection_gap()
    }

    /// Why the recorded current publication is unavailable, if recovery
    /// could authenticate only an earlier publication.
    pub fn inspection_failure(&self) -> Option<Failure> {
        self.inspection_gap.map(InspectionGap::failure)
    }

    /// Complete replay found a durable verdict ahead of the saved reversible head.
    /// A writer must publish the surviving head before the archive can serve it.
    pub fn inspection_needs_head_repair(&self) -> bool {
        matches!(self.inspection_gap, Some(InspectionGap::ExcludedHead))
    }

    /// Whether the checked `parent` is the activation parent of an upgrade
    /// this software does not support and the selected history does not
    /// reject. No child of it can be checked here, whatever a peer claims,
    /// so a follower ends its candidate at `parent`.
    pub fn unsupported_boundary(&self, parent: Hash) -> Result<bool> {
        self.running()?;
        let state = &self.nodes.get(&parent).ok_or(Failure::Pending)?.state;
        let height = state
            .release
            .point
            .height
            .checked_add(1)
            .ok_or(crate::ARITHMETIC)?;
        Ok(state
            .upgrades
            .due(height)
            .is_some_and(|live| !live.supported())
            && self.selected_order()?.rejection_at(height).is_none())
    }

    /// Software readiness and the configured split of the selected history.
    pub fn upgrade_status(&self) -> Result<Option<UpgradeStatus>> {
        self.upgrade_status_at(self.published.tip.release.point.height)
    }

    /// [`Self::upgrade_status`] of the published state, also while admitted
    /// evidence excludes its tip and the one replacement waits for every
    /// other admitted proof. A finality conflict still refuses.
    pub fn published_upgrade_status(&self) -> Result<Option<UpgradeStatus>> {
        self.writer_running()?;
        self.published_readiness(self.published.tip.release.point.height)
    }

    fn upgrade_status_at(&self, height: u64) -> Result<Option<UpgradeStatus>> {
        self.running()?;
        self.published_readiness(height)
    }

    fn published_readiness(&self, height: u64) -> Result<Option<UpgradeStatus>> {
        Ok(UpgradeStatus::for_snapshot(
            &self.published.tip,
            self.selected_order()?,
            height,
        ))
    }

    fn recover_records(
        &mut self,
        unchecked: &mut Vec<Hash>,
        publications: &mut Vec<Published<D>>,
        reads: Option<&InspectionReads<'_>>,
    ) -> Result<()> {
        let mut transport = reads.cloned();
        let mut budget = transport
            .as_mut()
            .map(|meter| meter as &mut dyn CatalogReadBudget);
        while let Some((record, location, models)) =
            self.archive.read_next_located_with_reads(&mut budget)?
        {
            if let Err(error) = self.replay_record(
                record,
                location,
                models,
                (unchecked, publications),
                reads,
                &mut budget,
            ) {
                self.archive.note_replay_gap();
                return Err(match error {
                    ReplayFailure::Record(error) => missing_journal_input(error),
                    ReplayFailure::Local(error) => error,
                });
            }
            self.archive.accept_replayed(location)?;
            if let Some(reads) = reads {
                reads.check()?;
            }
        }
        Ok(())
    }

    fn replay_record(
        &mut self,
        record: Record,
        location: InputLocation,
        models: Option<Vec<Hash>>,
        (unchecked, publications): (&mut Vec<Hash>, &mut Vec<Published<D>>),
        reads: Option<&InspectionReads<'_>>,
        budget: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> std::result::Result<(), ReplayFailure> {
        match record {
            Record::Block(input, proof, checked) => {
                let passed = proof.is_none();
                let id = self
                    .stage_inner(
                        input,
                        Some(RecoveredInput {
                            location,
                            proof,
                            checked,
                            models,
                        }),
                        reads,
                        CheckStep::Inline,
                    )?
                    .inline();
                let entry = &self.nodes[&id];
                if passed && let Some(panel) = &entry.panel {
                    match self.archive.checked_plan_with_reads(
                        entry.header()?,
                        panel,
                        &entry.state.rules.order,
                        self.mode,
                        entry.state.budget.auxiliary_check_work,
                        budget,
                    ) {
                        Ok(SavedPlan::Valid(plan)) => {
                            if self.archive.read_only() {
                                self.inspected_plans.insert(id, plan);
                            }
                        }
                        Ok(_) => unchecked.push(id),
                        Err(error @ (Failure::Io(_) | Failure::StagingCapacity(_))) => {
                            return Err(error.into());
                        }
                        Err(_) if self.archive.read_only() => unchecked.push(id),
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            Record::Sibling(input) => {
                self.save_sibling(
                    input,
                    Some(RecoveredInput {
                        location,
                        proof: None,
                        checked: None,
                        models,
                    }),
                    reads,
                )?;
            }
            Record::Proof(verdict) => {
                self.restore_recorded(verdict, reads)?;
            }
            Record::Head(id, pin) => {
                let source = self.env.capacity_source.clone();
                self.switch_with(id, Some(pin), reads, &mut |_| {}, source.as_ref())?;
                if self.archive.read_only() {
                    publications.push(self.published.clone());
                }
            }
            Record::Stop(conflict) => self.conflict = Some(conflict),
            Record::Recover(recovery) => self.apply_recovery(recovery)?,
        }
        Ok(())
    }

    fn publication_covers_none(
        &self,
        publication: &Published<D>,
        unchecked: &[Hash],
    ) -> Result<bool> {
        let order = self.order_at(publication.tip.release)?;
        Ok(unchecked.iter().all(|id| {
            let height = self.nodes[id].state.release.point.height;
            height > publication.tip.release.point.height || order.id_at(height) != Some(*id)
        }))
    }

    fn recover(&mut self, reads: Option<&InspectionReads<'_>>) -> Result<()> {
        self.inputs
            .bind_directory(self.archive.directory().canonicalize()?);
        #[cfg(test)]
        if self.archive.read_only() && RECOVERY_AUDIT_UNAVAILABLE.get() {
            return self.recover_with(reads, |_, _, _, _, _, _, _| Err(Failure::Pending));
        }
        self.recover_with(reads, Panel::private_check)
    }

    fn recover_with(
        &mut self,
        reads: Option<&InspectionReads<'_>>,
        audit: impl Fn(
            &Panel,
            &BlockHeader,
            &Environment,
            &OrderParameters,
            &items::CheckPlan,
            u128,
            capacity::MemoryAllowance,
        ) -> Result<Option<Vec<u8>>>,
    ) -> Result<()> {
        let mut unchecked = Vec::new();
        let mut publications = Vec::new();
        if self.archive.read_only() {
            publications.push(self.published.clone());
        }
        let records = self.recover_records(&mut unchecked, &mut publications, reads);
        if let Some(reads) = reads {
            reads.check()?;
        }
        if let Err(error) = records {
            if !self.archive.read_only()
                || matches!(error, Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
                || matches!(&error, Failure::Io(io) if io.kind() != std::io::ErrorKind::NotFound)
            {
                return Err(error);
            }
            self.inspection_gap = Some(match error {
                Failure::Pending | Failure::MissingData | Failure::CapacityPending(_) => {
                    InspectionGap::MissingData
                }
                Failure::StagingCapacity(reason) => InspectionGap::StagingCapacity(reason),
                Failure::Io(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    InspectionGap::MissingData
                }
                _ => InspectionGap::Unverified,
            });
        }
        let saved_head_excluded = self.excluded.contains(&self.published.tip.release.block_id);
        // Establish the recorded pin before auditing an entry whose private
        // plan was lost. A newly proved mismatch must respect that same pin.
        let mut unavailable = Vec::new();
        let mut audited_verdicts = Vec::new();
        for id in unchecked {
            if self.excluded.contains(&id) {
                continue;
            }
            let entry = &self.nodes[&id];
            let header = entry.header()?;
            let panel = entry.panel.as_ref().expect("scored journal entry");
            let full = items::CheckPlan::All;
            let proof = match (|| {
                if panel.is_safety() {
                    panel
                        .safety_full_check(
                            &entry.state.rules.order,
                            self.mode,
                            entry.state.budget.auxiliary_check_work,
                        )?
                        .admit()?;
                }
                audit(
                    panel,
                    header,
                    &self.env,
                    &entry.state.rules.order,
                    &full,
                    entry.state.budget.auxiliary_check_work,
                    capacity::MemoryAllowance::sample(self.env.capacity_source.as_ref())?,
                )
            })() {
                Err(error @ Failure::Io(_)) => return Err(error),
                Err(_) if self.archive.read_only() => {
                    unavailable.push(id);
                    continue;
                }
                other => other?,
            };
            if let Some(proof) = proof {
                let index = panel.authenticate(header, &proof)?;
                let verdict = Verdict {
                    proof,
                    local: true,
                    upheld: true,
                };
                if !self.archive.read_only() {
                    audited_verdicts.push((id, index));
                }
                self.record(id, index, verdict)?;
            } else if self.archive.read_only() {
                self.inspected_plans.insert(id, full);
            } else if self.mode != Check::All || !panel.is_safety() {
                self.archive.write_full_panel_check(header, panel)?;
            }
        }
        self.archive.finish_replay()?;
        for key in audited_verdicts {
            self.archive.verdict(
                &self.verdicts[&key].verdict,
                self.env.capacity_source.as_ref(),
            )?;
        }
        if self.archive.read_only()
            && (self.excluded.contains(&self.published.tip.release.block_id)
                || !self.publication_covers_none(&self.published, &unavailable)?)
        {
            // A complete replay keeps the stopped publication for the
            // finality review, so the terminal reviews the same stop that a
            // writable start resolves.
            if self.conflict.is_some() && self.inspection_gap.is_none() && unavailable.is_empty() {
                self.stopped = Some((self.published.tip.release, self.published.pin));
            }
            if self.inspection_gap.is_none() {
                self.inspection_gap = Some(
                    if saved_head_excluded && unavailable.is_empty() && self.conflict.is_none() {
                        InspectionGap::ExcludedHead
                    } else {
                        InspectionGap::Unverified
                    },
                );
            }
            for publication in publications.into_iter().rev() {
                if !self.excluded.contains(&publication.tip.release.block_id)
                    && self.publication_covers_none(&publication, &unavailable)?
                {
                    let order = self.prefix(publication.tip.release.block_id)?;
                    let mut history = grant_history::GrantHistory::default();
                    let mut chain = chain_history::Index::new(order.genesis_id());
                    let mut registrations = registration_history::RegistrationHistory::default();
                    for height in 1..=publication.tip.release.point.height {
                        let id = order.id_at(height).ok_or(Failure::MissingData)?;
                        let state = &self.nodes.get(&id).ok_or(Failure::MissingData)?.state;
                        history.attach(height, &state.mining_effects);
                        chain.attach(state);
                        registrations
                            .attach(state.release, state.registered.iter().map(|row| row.id));
                    }
                    self.registration_index = RegistrationIndex::rebuild(&order, &self.nodes)?;
                    self.grant_history = history;
                    self.history_index = chain;
                    self.registration_history = registrations;
                    self.published_order = order;
                    self.published = publication;
                    break;
                }
            }
        }
        if self.conflict.is_none() && self.inspection_gap.is_none() {
            let &(_, Reverse(best)) = self.ranked.last().expect("genesis");
            let (depth, checkpoint) = self.published.pin;
            let release = self.nodes[&best].state.release;
            let order = self.order_at(release)?;
            if (release.point.height < depth || order.id_at(depth) != Some(checkpoint))
                && unavailable
                    .iter()
                    .all(|id| order.id_at(self.nodes[id].state.release.point.height) != Some(*id))
            {
                self.conflict = Some(Conflict::SuperiorHistory {
                    checkpoint,
                    candidate: best,
                    common_height: order
                        .common_ancestor(&self.published_order)?
                        .min(release.point.height),
                });
                self.pending_stop = self.conflict.filter(|_| !self.archive.read_only());
                let source = self.env.capacity_source.clone();
                self.persist_stop(source.as_ref())?;
            }
        }
        // A verdict may have reached stable storage before the new Head.
        // Never expose the superseded reversible branch on reopening.
        if self.conflict.is_none() && self.excluded.contains(&self.published.tip.release.block_id) {
            if self.archive.read_only() {
                return Err(Failure::Unverified);
            }
            self.follow([])?;
        }
        // The rebuilt policy-1 clock must end at the published tip and
        // hold every record its next update reads.
        let tip = &self.published.tip;
        super::policy1::recovery::check_rebuilt(tip.upgrades.outcome(), tip.release.point.height)?;
        Ok(())
    }

    pub fn tip(&self) -> Arc<Snapshot<D>> {
        if self.conflict.is_some() || !self.selection_excluded() {
            return self.published.tip.clone();
        }
        let mut id = self.published.tip.release.block_id;
        while self.excluded.contains(&id) {
            id = self.nodes[&id].header().expect("excluded block").parent;
        }
        self.nodes[&id].state.clone()
    }

    /// Read the exact retained input for a previously checked block.
    /// Read-only nodes resolve IDs within their captured journal prefix.
    pub fn retained_input(&self, id: Hash) -> Result<BlockInput> {
        if self
            .nodes
            .get(&id)
            .and_then(|entry| entry.block.as_ref())
            .is_none()
        {
            return Err(Failure::Pending);
        }
        self.inputs
            .check_load(&id, self.env.capacity_source.as_ref())?;
        self.inputs.load(&id)
    }

    /// Authenticate a complete kind 59 copy from any peer at the selected tip.
    pub fn accept_kem_announcement(&mut self, raw: &[u8]) -> Result<()> {
        if self.running().is_err() || self.inspection_incomplete() {
            return Err(Failure::Pending);
        }
        self.kem.accept(raw, &self.published.tip)
    }

    /// Resolve a public discovery key against the selected branch at each use.
    pub fn discovered_kem_key(&self, account: Hash) -> Result<Option<nacre_crypto::KemPublicKey>> {
        if self.running().is_err() || self.inspection_incomplete() {
            return Ok(None);
        }
        self.kem.key_at(&self.published.tip, account)
    }

    pub fn checkpoint(&self) -> (u64, Hash) {
        self.published.pin
    }
    pub fn verify_ancestry(&self, page: &[u8], expected: Hash) -> Result<()> {
        self.running()?;
        let mut r = Reader::new(page);
        crate::BlockVersion::read(&mut r)?;
        let id = Hash::decode(&mut r)?;
        let prior = &self.nodes.get(&id).ok_or(Failure::Pending)?.state;
        let height = prior.ledger.height();
        let order = self
            .cursors
            .values()
            .find(|c| c.id_at(height) == Some(id))
            .ok_or(Failure::Pending)?;
        let activation = prior
            .upgrades
            .live
            .values()
            .find_map(|live| live.row.activation);
        order
            .check_page(height, page, expected, activation, |id| {
                if self.excluded.contains(id) {
                    return None;
                }
                self.nodes
                    .get(id)?
                    .block
                    .as_ref()
                    .map(CheckedBlock::active_rules)
            })
            .map_err(|error| {
                if error == crate::log::ANCESTRY_RULES_UNAVAILABLE {
                    Failure::Pending
                } else {
                    error.into()
                }
            })
    }

    pub fn export_checkpoint(&self) -> Result<crate::Checkpoint> {
        self.check_checkpoint_export()?;
        Ok(self.selected_order()?.checkpoint_at(self.published.pin.0))
    }
    pub fn conflict(&self) -> Option<Conflict> {
        self.conflict
    }
    pub fn orphans(&self) -> &[Vec<u8>] {
        if self.selection_excluded() {
            &[]
        } else {
            &self.published.orphans
        }
    }
    pub fn verdict(&self, id: Hash, index: usize) -> Option<&Verdict> {
        self.verdicts.get(&(id, index)).map(|entry| &entry.verdict)
    }

    /// Whether this block is already checked on a retained branch. A
    /// follower need not fetch it again.
    pub fn staged(&self, id: Hash) -> bool {
        self.nodes.contains_key(&id)
    }

    /// Whether this block failed its checks and was excluded.
    pub fn excluded(&self, id: Hash) -> bool {
        self.excluded.contains(&id)
    }

    /// The single-row endpoint work and owner limit from a checked sibling
    /// verdict. This becomes available once the checked charge is recorded.
    pub fn checked_sibling_dispute_charge(&self, id: Hash, index: usize) -> Result<(u128, u128)> {
        if self.inputs.record(&id).is_none() {
            return Err(Failure::NotFound);
        }
        self.verdicts
            .get(&(id, index))
            .and_then(|entry| entry.sibling_charge)
            .ok_or(Failure::Unverified)
    }

    /// Current peer and target totals for the live writer. An expired window
    /// reads as zero. Inspection returns [`Failure::Unsupported`].
    pub fn dispute_usage(&self, peer: Hash, target: Hash) -> Result<DisputeUsage> {
        if self.inputs.record(&target).is_none() {
            return Err(Failure::NotFound);
        }
        self.meters.usage(peer, target)
    }

    pub fn evidence(&self) -> impl Iterator<Item = &[u8]> {
        self.verdicts
            .values()
            .map(|entry| &entry.verdict)
            .filter(|v| v.upheld)
            .map(|v| v.proof.as_slice())
    }
    pub(super) fn pinned_manifest_bytes(&self, model: Hash) -> Option<u128> {
        self.model_pins.get(&model).map(|pin| pin.manifest_bytes)
    }

    pub fn model(&self) -> Result<nacre_store::PinnedVersion> {
        self.running()?;
        let release = &self.published.tip.release;
        let memory = self.env.capacity_source.try_memory()?;
        let store = &self.env.store;
        capacity::check_planning_memory(
            store
                .manifest_read_memory(release.point.model)
                .map_err(Failure::opening_store)?
                + store
                    .segment_refresh_memory()
                    .map_err(Failure::opening_store)?
                + 2 * nacre_store::CHUNK_BYTES as u128,
            memory,
        )?;
        store
            .pin(release, |_| Ok(()))
            .map_err(Failure::opening_store)
    }

    /// The complete stable Release for `wait` at the checked view `view`,
    /// with eligibility as known at that view. No other branch, cached
    /// neighbor or installed copy substitutes for the exact selection.
    pub fn stable_release(
        &self,
        view: Release,
        wait: u64,
    ) -> Result<std::result::Result<Release, Unavailable>> {
        let entry = self.nodes.get(&view.block_id).ok_or(Failure::NotFound)?;
        require(entry.state.release == view, "stable view")?;
        let height = match stable::stable(entry.state.eligibility(), view.point.height, wait) {
            Ok(height) => height,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let order = self.order_at(view)?;
        let selected = order
            .id_at(height)
            .and_then(|id| self.nodes.get(&id))
            .map(|entry| entry.state.release)
            .filter(|release| release.point.height == height);
        Ok(selected.ok_or(Unavailable::missing(height)))
    }

    /// Pin the verified data of the exact stable release, or decline with
    /// the selected height when it is not locally verifiable.
    pub fn stable_model(
        &self,
        view: Release,
        wait: u64,
    ) -> Result<std::result::Result<(Release, nacre_store::PinnedVersion), Unavailable>> {
        let release = match self.stable_release(view, wait)? {
            Ok(release) => release,
            Err(refusal) => return Ok(Err(refusal)),
        };
        match self.env.store.pin(&release, |_| Ok(())) {
            Ok(pinned) => Ok(Ok((release, pinned))),
            Err(nacre_store::Error::Unavailable(_)) => {
                Ok(Err(Unavailable::missing(release.point.height)))
            }
            Err(error) => Err(Failure::opening_store(error)),
        }
    }

    pub fn model_at(&self, pin: &ReadPin<'_, D>) -> Result<nacre_store::PinnedVersion> {
        self.read_on(pin.snapshot(), Select::At(pin.at()))?;
        self.env
            .store
            .pin(&pin.release(), |_| Ok(()))
            .map_err(Failure::opening_store)
    }

    /// Check current availability of the exact model on this checked view.
    pub fn check_model_at(&self, pin: &ReadPin<'_, D>) -> Result<()> {
        self.read_on(pin.snapshot(), Select::At(pin.at()))?;
        let model = pin.release().point.model;
        if let Some(retained) = self.model_pins.get(&model) {
            return retained
                .availability
                .check()
                .map_err(Failure::opening_store);
        }
        self.model_at(pin).map(drop)
    }

    /// Recheck score rows after the inspection replay has verified this
    /// block's work, history, body and auxiliary jobs in disposable storage.
    /// A sampled audit reuses its private recorded selection.
    pub fn audit_inspected_scores(&self, at: At, mode: Check) -> Result<ScoreCheckCoverage> {
        require(self.archive.read_only(), "audit requires inspection replay")?;
        if self.mode == Check::All && mode != Check::All {
            return Err(Failure::Invalid("cannot downgrade score checks"));
        }
        let pin = self.read(Select::At(at))?;
        let Some(header) = pin.header() else {
            return Ok(ScoreCheckCoverage::NoRows);
        };
        if header.item_count == 0 {
            return Ok(ScoreCheckCoverage::NoRows);
        }
        let entry = pin.entry;
        let panel = entry.panel.as_ref().ok_or(Failure::Unverified)?;
        let plan = if mode == Check::All || header.bond == 0 {
            items::CheckPlan::All
        } else {
            pin.recorded_check_plan()?.ok_or(Failure::Unverified)?
        };
        let rules = &entry.state.rules.order;
        let auxiliary = entry.state.budget.auxiliary_check_work;
        let memory = capacity::MemoryAllowance::sample(self.env.capacity_source.as_ref())?;
        if panel.is_safety() && matches!(plan, items::CheckPlan::All) {
            panel.safety_full_check(rules, mode, auxiliary)?.admit()?;
        }
        if panel
            .private_check(header, &self.env, rules, &plan, auxiliary, memory)?
            .is_some()
        {
            return Err(Failure::Mismatch(at.block_id));
        }
        let rows = header.item_count;
        Ok(match plan {
            items::CheckPlan::All => ScoreCheckCoverage::Full { rows },
            items::CheckPlan::Sample(checked) => ScoreCheckCoverage::Sampled {
                checked: checked.len() as u64 + panel.mandatory_check_rows(),
                rows,
            },
        })
    }

    /// Reproduce the local graded and guard diagnostics of a retained comparison.
    pub fn exam_diagnostics(
        &self,
        block: Hash,
        comparison: u64,
    ) -> Result<nacre_exam::ComparisonDiagnostics> {
        let pin = self.read_block(Some(block))?;
        let panel = pin.entry.panel.as_ref().ok_or(Failure::NotFound)?;
        panel.diagnostics(comparison, &self.env)
    }

    pub fn exam_plan(
        &self,
        select: Select,
        start: u64,
        delay: Option<&crate::DelayProof>,
    ) -> Result<ExamPlan> {
        self.read(select)?.exam_plan(start, delay)
    }

    fn running(&self) -> Result<()> {
        self.writer_running()?;
        if self.selection_excluded() {
            return Err(Failure::Pending);
        }
        Ok(())
    }

    fn selection_excluded(&self) -> bool {
        self.excluded.contains(&self.published.tip.release.block_id)
    }

    fn writer_running(&self) -> Result<()> {
        if let Some(c) = self.conflict {
            return Err(Failure::Conflict(c));
        }
        Ok(())
    }

    fn prefix(&self, id: Hash) -> Result<BlockHistory> {
        let release = self.nodes.get(&id).ok_or(Failure::Pending)?.state.release;
        let mut order = self.order_at(release)?.clone();
        order.truncate(release.point.height)?;
        Ok(order)
    }

    fn history_containing(&self, id: Hash, height: u64) -> Result<&BlockHistory> {
        self.cursors
            .get(&id)
            .or_else(|| self.cursors.values().find(|c| c.id_at(height) == Some(id)))
            .ok_or(Failure::Pending)
    }

    /// Store the exact bytes needed by an 08 filing without executing
    /// the sibling or making it eligible for selection.
    pub fn retain_sibling(&mut self, input: BlockInput) -> Result<Hash> {
        self.writer_running()?;
        let source = self.env.capacity_source.clone();
        self.persist_stop(source.as_ref())?;
        input.checked_staging_bytes()?;
        // Framing keeps the original version and ID. The checked transition
        // path authorizes the version against the parent.
        let envelope = HeaderEnvelope::decode_framed(&input.header)?;
        if input.body.len() as u64 > envelope.fields().package_bytes {
            return Err(Failure::Pending);
        }
        self.repair_retained_input(&envelope.id(), &input)?;
        self.save_sibling(input, None, None)
    }

    fn repair_retained_input(&mut self, id: &Hash, input: &BlockInput) -> Result<()> {
        self.archive.finish_repair()?;
        for expected in self.inputs.repairs(id) {
            // Only missing or damaged bytes are repaired. Any other read
            // error keeps the original record and is reported.
            match self.inputs.verify_location(expected.location) {
                Ok(()) => continue,
                Err(Failure::Pending) => (),
                Err(error) => return Err(error),
            }
            self.check_local_write(
                capacity::Category::Lookback,
                "chain",
                u128::from(expected.location.bytes),
            )?;
            self.archive.repair_input(input, expected)?;
            self.inputs.verify_location(expected.location)?;
        }
        Ok(())
    }

    fn save_sibling(
        &mut self,
        mut input: BlockInput,
        recovered: Option<RecoveredInput>,
        reads: Option<&InspectionReads<'_>>,
    ) -> Result<Hash> {
        let envelope = HeaderEnvelope::decode_framed(&input.header)?;
        let id = envelope.id();
        let header = envelope.fields();
        let recovering = recovered.is_some();
        if !recovering && input.body.len() as u64 > header.package_bytes {
            return Err(Failure::Pending);
        }
        let recovered_repair = recovered.map(|saved| RepairInput {
            location: saved.location,
            checked: None,
            payloads: Some(input.payloads.keys().copied().collect()),
            proof: None,
            models: saved.models,
        });
        if self.nodes.contains_key(&id) {
            if let Some(repair) = recovered_repair {
                self.inputs.remember(&id, repair);
            } else {
                input.checked_staging_bytes()?;
            }
            return Ok(id);
        }
        let prior = &self
            .nodes
            .get(&header.parent)
            .ok_or(Failure::Pending)?
            .state;
        let height = prior.release.point.height;
        let history = self.history_containing(header.parent, height)?;
        let next = height.checked_add(1).ok_or(crate::ARITHMETIC)?;
        let rejected = history.rejection_at(next).is_some();
        let activation = prior.upgrades.due(next).filter(|_| !rejected);
        let prior_load = if self.inputs.record(&id).is_some() {
            self.inputs.load_bytes(&id)?
        } else {
            0
        };
        let available = self.env.capacity_source.try_memory()?;
        let mut plan = capacity::Plan::default();
        let pairs = u128::from(crate::shape::max_comparisons(
            envelope.version(),
            header.item_count,
        ));
        plan.category(capacity::Category::Staging).additional_memory = prior_load
            + capacity::sibling_decode_memory(&input, header, envelope.version())
            + pairs * (3 * RetainedInputs::PAYLOAD_INDEX_BYTES)
            + u128::from(header.package_bytes.min(body::PACKAGE_PART_BYTES as u64))
            + capacity::report_workspace()
            + 2 * super::archive::RECORD_BUFFER_BYTES as u128;
        plan.category(capacity::Category::WorkHistory)
            .additional_memory = history.clone_capacity_bytes()
            + u128::from(history.height() - height) * size_of::<Hash>() as u128;
        if activation.is_some()
            || (envelope.version() == crate::BlockVersion::Active && pairs != 0 && !rejected)
        {
            let manifest_memory = self
                .env
                .store
                .manifest_read_memory(prior.release.point.model)
                .map_err(|error| self.env.store_error(error))?;
            let allowance = capacity::MemoryAllowance::new(available)
                .reserve(plan.additional_memory() + manifest_memory)?;
            plan.category(capacity::Category::Staging).additional_memory += manifest_memory;
            if let Some(live) = activation {
                let manifest = self
                    .env
                    .store
                    .read_manifest(prior.release.point.model)
                    .map_err(|error| self.env.store_error(error))?;
                self.plan_activation(
                    &mut plan,
                    live,
                    &manifest,
                    !self.archive.read_only(),
                    allowance,
                )?;
            }
        }
        plan.report_with_memory(self.env.capacity_source.as_ref(), available)?
            .admit()?;
        let order = self.prefix(header.parent)?;
        let prior = &self.nodes[&header.parent].state;
        let transition = rejected || activation.is_some();
        let mut bounds = order.sibling_wire_limits(header, transition)?;
        let mut payload_count =
            crate::shape::max_comparisons(envelope.version(), header.item_count);
        let (net, rejection) = self.env.domain(&order, prior)?;
        let body_matches = header.verify_body_id(&input.body).is_ok();
        let original_count = input.payloads.len();
        let mut wanted = None;
        let mut models = Vec::new();
        let mut conflict = false;
        let mut bad_transport = false;
        // A BlockBody 8 page's supplement, kept under its target model
        // beside the edit payloads, as a staged record keeps it.
        let mut page: Option<(Hash, u64)> = None;
        if rejection.is_none() {
            let prepared = if transition {
                self.env.prepare_activation(
                    &order,
                    prior,
                    net,
                    &mut ReplayCatalog {
                        source: self.source.writer(),
                        reads: reads.cloned(),
                    },
                )?
            } else {
                None
            };
            match filing::SiblingBody::read(
                &self.env,
                &order,
                prior,
                net,
                &envelope,
                &input,
                prepared.as_ref(),
            ) {
                Ok(sibling) => {
                    bounds = sibling.limits;
                    payload_count = sibling.comparisons;
                    let edits = || sibling.body.improvement.iter().flat_map(|u| u.edits.iter());
                    let signed_lengths = edits()
                        .map(|edit| (edit.opening.payload, edit.opening.length))
                        .collect::<BTreeMap<_, _>>();
                    let bad_payloads: BTreeSet<_> = input
                        .payloads
                        .iter()
                        .filter(|(key, raw)| {
                            signed_lengths.contains_key(*key)
                                && h(HashContext::EditPayload, raw) != **key
                        })
                        .map(|(&key, _)| key)
                        .collect();
                    // Keep the exact signed package when it proves an ID
                    // conflict. Otherwise discard only bad transport copies.
                    conflict = !body_matches
                        || (!bad_payloads.is_empty()
                            && matches!(
                                sibling.body.check_sibling_package(&input, header, bounds),
                                Err(Failure::Invalid("sibling payload ID"))
                            ));
                    bad_transport = !conflict && !bad_payloads.is_empty();
                    if bad_transport && recovering {
                        return Err(Failure::Pending);
                    }
                    if !conflict {
                        models.extend(edits().map(|edit| edit.after));
                    }
                    page = sibling
                        .body
                        .coverage
                        .map(|page| Ok::<_, Failure>((page.model, page.supplement_bytes()?)))
                        .transpose()?;
                    input.payloads.retain(|key, raw| {
                        (signed_lengths.contains_key(key)
                            && (conflict || !bad_payloads.contains(key)))
                            || page == Some((*key, raw.len() as u64))
                    });
                    wanted = Some(signed_lengths);
                }
                // A legacy record written before this check keeps its
                // recorded payloads if its body no longer parses. A sealed
                // record lists its models, so its body must parse.
                Err(_)
                    if body_matches
                        && recovered_repair
                            .as_ref()
                            .is_some_and(|saved| saved.models.is_none()) => {}
                Err(error) => return Err(error),
            }
        } else {
            header.validate_common(&prior.rules.order, false)?;
            if !body_matches {
                return Err(Failure::Pending);
            }
        }
        require(input.body.len() as u128 <= bounds.body, "sibling bounds")?;
        if recovered_repair
            .as_ref()
            .and_then(|saved| saved.models.as_ref())
            .is_some_and(|saved| saved != &models)
        {
            return Err(Failure::Pending);
        }
        let mut size = (input.header.len() + input.body.len()) as u128;
        let supplement = page.map(|(model, _)| model);
        for (key, raw) in &input.payloads {
            if supplement == Some(*key) {
                require(
                    raw.len() as u128 <= bounds.payload,
                    "sibling page supplement",
                )?;
                size += raw.len() as u128;
                continue;
            }
            let signed_length = if let Some(wanted) = &wanted {
                let Some(&length) = wanted.get(key) else {
                    continue;
                };
                Some(length)
            } else {
                None
            };
            if wanted.is_none() && h(HashContext::EditPayload, raw) != *key {
                return Err(Failure::Pending);
            }
            if let Some(length) = signed_length {
                require(length == raw.len() as u64, "signed payload length")?;
            }
            require(raw.len() as u128 <= bounds.payload, "sibling payload")?;
            size += raw.len() as u128;
        }
        if !recovering {
            input.checked_staging_bytes()?;
        }
        let payload_count = payload_count + u64::from(page.is_some());
        require(
            input.payloads.len() as u64 <= payload_count,
            "sibling bounds",
        )?;
        let result = if bad_transport {
            Err(Failure::Pending)
        } else {
            Ok(id)
        };
        // A later partial delivery must not remove data needed by an
        // earlier filing. A package that proves a conflict is kept intact.
        let mut selected = None;
        if self.inputs.record(&id).is_some() {
            let mut old = self.inputs.load_with_reads(&id, reads)?;
            let old_conflict = header.verify_body_id(&old.body).is_err()
                || old.payloads.iter().any(|(key, raw)| {
                    supplement != Some(*key) && h(HashContext::EditPayload, raw) != *key
                });
            if old_conflict
                || (!conflict
                    && input
                        .payloads
                        .keys()
                        .all(|key| old.payloads.contains_key(key)))
            {
                if let Some(repair) = recovered_repair {
                    self.inputs.remember(&id, repair);
                }
                return result;
            }
            if !conflict {
                for (key, raw) in std::mem::take(&mut old.payloads) {
                    if let std::collections::btree_map::Entry::Vacant(slot) =
                        input.payloads.entry(key)
                    {
                        if recovered_repair.is_some() {
                            selected
                                .get_or_insert_with(BTreeMap::new)
                                .insert(key, self.inputs.payload_record(&id, &key));
                        }
                        size += raw.len() as u128;
                        slot.insert(raw);
                    }
                }
            }
        }
        let block = if page.is_some() {
            bounds.block.saturating_add(bounds.payload)
        } else {
            bounds.block
        };
        require(
            input.payloads.len() as u64 <= payload_count && size <= block,
            "sibling size",
        )?;
        // Keep what the journal reader accepts on restart: the body and the
        // distinct payloads together never exceed the committed package.
        let package = input
            .payloads
            .values()
            .try_fold(input.body.len() as u128, |sum, raw| {
                sum.checked_add(raw.len() as u128)
            });
        require(
            package.is_some_and(|bytes| bytes <= u128::from(header.package_bytes)),
            "sibling package length",
        )?;
        let location = if let Some(recovered) = &recovered_repair {
            let location = recovered.location;
            if selected.is_some() || input.payloads.len() != original_count {
                let selected = selected.get_or_insert_with(BTreeMap::new);
                for &key in input.payloads.keys() {
                    selected.entry(key).or_insert(location);
                }
            }
            location
        } else {
            self.archive
                .sibling(&input, &models, self.env.capacity_source.as_ref())?
        };
        let repair = recovered_repair.unwrap_or_else(|| RepairInput {
            location,
            checked: None,
            payloads: Some(input.payloads.keys().copied().collect()),
            proof: None,
            models: Some(models),
        });
        self.inputs.insert(id, repair, selected);
        result
    }

    #[cfg(windows)]
    fn check_branch_inputs(&self, id: Hash, reads: Option<&InspectionReads<'_>>) -> Result<()> {
        let mut entry = self.nodes.get(&id).ok_or(Failure::Pending)?;
        loop {
            custody_result(
                entry
                    .detached
                    .refresh_with_reads(&self.env.upgrade_objects, reads),
                &self.env,
            )?;
            let Some(ancestor) = entry.detached_ancestor else {
                return Ok(());
            };
            entry = &self.nodes[&ancestor];
        }
    }

    fn refresh_inputs(&mut self, branch: Hash, reads: Option<&InspectionReads<'_>>) -> Result<()> {
        refresh_model_pins(&mut self.model_pins)?;
        #[cfg(not(windows))]
        {
            let _ = branch;
            custody_result(
                self.detached
                    .refresh_with_reads(&self.env.upgrade_objects, reads),
                &self.env,
            )
        }
        #[cfg(windows)]
        self.check_branch_inputs(branch, reads)
    }

    /// Persist a verified detached 10 object for a future proposal or replay.
    pub fn stage_upgrade_object(&self, kind: u8, id: Hash, raw: &[u8]) -> Result<()> {
        self.writer_running()?;
        require(!self.archive.read_only(), "read-only object archive")?;
        self.check_local_write(
            capacity::Category::StagedPools,
            "upgrades",
            raw.len() as u128,
        )?;
        self.env.upgrade_objects.put(kind, id, raw)
    }

    /// Check a proposal as the next block on the published tip would admit
    /// tag 50, without posting it. This covers the posting window, first
    /// appearance on this branch, a free bit with no locked successor, the
    /// proposer's spendable principal and the complete staged closure under
    /// the predecessor's grammar. Missing staged bytes return
    /// [`Failure::Pending`].
    pub fn check_proposal_staging(
        &self,
        proposal: &nacre_rules::Proposal,
        proposer: Hash,
    ) -> Result<ProposalStaging> {
        let tip = &self.published.tip;
        let order = self.selected_order()?;
        let height = tip
            .release
            .point
            .height
            .checked_add(1)
            .ok_or(Failure::Invalid("height"))?;
        let id = proposal.hash();
        require(!tip.upgrades.seen(id), "repeated proposal")?;
        require(
            !tip.upgrades.live.contains_key(&proposal.bit),
            "proposal bit in use",
        )?;
        require(
            !tip.upgrades
                .live
                .values()
                .any(|live| live.row.status == nacre_rules::ProposalStatus::LockedIn),
            "locked successor",
        )?;
        proposal
            .check_posting(
                order.active().rules,
                height,
                tip.rules.table.upgrade_terms(),
            )
            .map_err(|_| Failure::Invalid("proposal posting"))?;
        require(
            tip.ledger.ledger().spendable(proposer)? >= nacre_rules::PROPOSAL_PRINCIPAL,
            "proposal principal",
        )?;
        let mut attempted = upgrade::Attempted::with_reads(&tip.rules.order, None);
        let staged =
            self.env
                .stage_proposal(tip, proposal, &mut *self.source.reader()?, &mut attempted)?;
        let (objects, bytes, supported) = staged.summary();
        Ok(ProposalStaging {
            id,
            objects,
            bytes,
            supported,
        })
    }

    /// Check and retain a candidate privately. No head or pin changes here.
    /// The private check scores in place, under whatever the caller holds;
    /// [`Self::stage_or_check`] hands it back instead.
    pub fn stage(&mut self, input: BlockInput) -> Result<Hash> {
        self.stage_inner(input, None, None, CheckStep::Inline)
            .map(Staging::inline)
    }

    fn stage_with(&mut self, input: BlockInput, check: CheckStep) -> Result<Staging> {
        self.stage_inner(input, None, None, check)
    }

    fn stage_inner(
        &mut self,
        input: BlockInput,
        recover: Option<RecoveredInput>,
        reads: Option<&InspectionReads<'_>>,
        check: CheckStep,
    ) -> Result<Staging> {
        self.writer_running()?;
        input.checked_staging_bytes()?;
        // Keep the original version: `Environment::replay` selects and
        // confirms it against the checked parent and transition.
        let envelope = HeaderEnvelope::decode_framed(&input.header)?;
        let id = envelope.id();
        let header = envelope.fields();
        let parent = header.parent;
        if recover.is_none() {
            let source = self.env.capacity_source.clone();
            self.persist_stop(source.as_ref())?;
            self.repair_retained_input(&id, &input)?;
        }
        if self.excluded.contains(&id) || self.excluded.contains(&parent) {
            return Err(Failure::Mismatch(id));
        }
        let saved = recover.is_some();
        let already_staged = self.nodes.contains_key(&id);
        if already_staged {
            let mut plan = capacity::Plan::default();
            self.plan_pin_refresh(&mut plan)?;
            plan.report(self.env.capacity_source.as_ref())?.admit()?;
            self.refresh_inputs(id, reads)?;
            // Live staging never appends a second block record for this ID.
            require(recover.is_none(), "duplicate journal block")?;
            header
                .verify_body_id(&input.body)
                .map_err(|_| Failure::Pending)?;
            return Ok(Staging::Staged(id));
        }
        let available = self.env.capacity_source.try_memory()?;
        let allowance = capacity::MemoryAllowance::new(available);
        let previous = &self.nodes.get(&parent).ok_or(Failure::Pending)?.state;
        let height = previous.release.point.height;
        let order = self.history_containing(parent, height)?;
        let cursor = if self.cursors.contains_key(&parent) {
            0
        } else {
            order.clone_capacity_bytes()
        };
        let after_cursor = allowance.reserve(cursor)?;
        let mut branch = if self.cursors.contains_key(&parent) {
            None
        } else {
            Some(self.prefix(parent)?)
        };
        let order = branch.as_ref().unwrap_or_else(|| &self.cursors[&parent]);
        let (mut plan, measure_proposals) = self.plan_stage_capacity(
            previous,
            order,
            header,
            &input,
            recover.is_none(),
            after_cursor,
        )?;
        plan.category(capacity::Category::WorkHistory)
            .additional_memory += cursor;
        allowance.check(plan.additional_memory())?;
        if !already_staged {
            self.refresh_inputs(parent, reads)?;
        }
        let previous = &self.nodes[&parent].state;
        let order = branch.as_ref().unwrap_or_else(|| &self.cursors[&parent]);
        if recover.is_none() {
            if self.inputs.has_missing() {
                self.verify_history_inputs(order)?;
            } else if order.height() != 0 {
                self.verify_entry_inputs(&parent)?;
            }
        }
        let history = ServiceBranch {
            order,
            nodes: &self.nodes,
            lookback: None,
            provisional: None,
        };
        let scoring_memory = plan.scoring_allowance(allowance)?;
        if measure_proposals {
            let measurement = self
                .env
                .measure_replay(allowance.reserve(plan.additional_memory())?)?;
            let ((), catalog) = self.source.writer().measure(|source| {
                measurement
                    .replay(
                        &history,
                        previous,
                        &input,
                        source,
                        &self.inputs,
                        None,
                        scoring_memory,
                    )
                    .map(drop)
            })?;
            measurement.plan_measured_writes(&mut plan)?;
            capacity_node::plan_catalog_write(
                &mut plan,
                &self.root,
                capacity::Category::StagedPools,
                catalog,
            )?;
        }
        if self.env.store.measuring_replay() {
            let remaining = allowance.reserve(plan.additional_memory())?.remaining();
            self.env.store.limit_replay_memory(
                self.env.store.replay_memory_usage() + remaining.ok_or(Failure::Pending)?,
            )?;
        }
        plan.report_with_memory(self.env.capacity_source.as_ref(), available)?
            .admit()?;
        #[allow(unused_mut, reason = "Unix custody refresh and fixture funding")]
        let mut candidate = self.env.replay(
            &history,
            previous,
            &input,
            &mut ReplayCatalog {
                source: self.source.writer(),
                reads: reads.cloned(),
            },
            &self.inputs,
            reads,
            scoring_memory,
        )?;
        // A summary is evidence to recheck, never authority to enroll. A
        // mismatch leaves the slot missing before any history, index or
        // verdict changes.
        if let Some(checked) = recover.as_ref().and_then(|saved| saved.checked) {
            require(
                checked
                    == RegistrationSummary::checked(
                        candidate.state.release.point.height,
                        id,
                        &candidate.state.registered,
                    ),
                "journal registration summary",
            )?;
        }
        #[cfg(any(test, feature = "fixture-replay"))]
        fixture_funds::apply(&mut candidate.state.ledger)?;
        let endpoints: BTreeSet<_> = candidate
            .panel
            .iter()
            .flat_map(|panel| panel.models.iter().map(Manifest::model_hash))
            .chain(std::iter::once(candidate.state.release.point.model))
            .collect();
        let new_pins = endpoints
            .into_iter()
            .filter(|model| {
                !self.env.store.measuring_replay() && !self.model_pins.contains_key(model)
            })
            .map(|model| {
                let store = &self.env.store;
                let manifest = candidate
                    .panel
                    .iter()
                    .flat_map(|panel| &panel.models)
                    .find(|manifest| manifest.model_hash() == model);
                let pin = match manifest {
                    Some(manifest) => ModelPin::new(store, manifest)?,
                    None => {
                        let manifest =
                            store.read_manifest(model).map_err(Failure::opening_store)?;
                        ModelPin::new(store, &manifest)?
                    }
                };
                Ok((model, pin))
            })
            .collect::<Result<Vec<_>>>()?;
        let models = candidate
            .panel
            .iter()
            .flat_map(|panel| panel.models.iter().map(Manifest::model_hash))
            .collect::<Vec<_>>();
        let proof = match &recover {
            Some(saved) => {
                if saved
                    .models
                    .as_ref()
                    .is_some_and(|expected| *expected != models)
                {
                    return Err(Failure::Pending);
                }
                saved.proof.clone()
            }
            None => match &candidate.panel {
                Some(panel) => {
                    let rules = &candidate.state.rules.order;
                    let auxiliary = candidate.auxiliary_check_work;
                    let (plan, audited) = if panel.is_safety() {
                        let held = policy1::journal::HeldInputs {
                            package_bytes: header.package_bytes,
                            endpoints: models.len() as u64,
                        };
                        panel.choose_safety_plan(
                            &self.archive,
                            header,
                            rules,
                            self.mode,
                            held,
                            auxiliary,
                            scoring_memory,
                        )?
                    } else {
                        let saved = self
                            .archive
                            .checked_plan(header, panel, rules, self.mode, auxiliary)?;
                        match saved {
                            SavedPlan::Valid(plan) => (plan, false),
                            SavedPlan::Unusable => (items::CheckPlan::All, true),
                            SavedPlan::Missing => {
                                if panel.active.is_some() {
                                    self.archive.begin_private_check(id)?;
                                } else {
                                    self.archive.begin_check(header)?;
                                }
                                let plan = panel.check_plan(header, rules, self.mode, auxiliary)?;
                                if matches!(plan, items::CheckPlan::Sample(_)) {
                                    self.archive.write_plan(header, &plan)?;
                                    (plan, false)
                                } else {
                                    (plan, true)
                                }
                            }
                        }
                    };
                    // A caller that serves requests scores this
                    // check with its lock released. The rows it brings back
                    // stand in for the scoring only for this same check.
                    let proof = match check {
                        CheckStep::Inline => panel.private_check(
                            header,
                            &self.env,
                            rules,
                            &plan,
                            auxiliary,
                            scoring_memory,
                        )?,
                        check => {
                            let key = CheckKey::new(id, &plan, panel, auxiliary, rules);
                            match check {
                                CheckStep::Scored(scored, proof) if *scored == key => proof?,
                                _ => {
                                    let panel = candidate.panel.take().expect("replayed panel");
                                    return Ok(Staging::Check(Box::new(PrivateCheck::new(
                                        input,
                                        key,
                                        panel,
                                        header.clone(),
                                        self.pinned_environment(),
                                        Arc::clone(&candidate.state.rules),
                                        plan,
                                        auxiliary,
                                        scoring_memory,
                                    ))));
                                }
                            }
                        }
                    };
                    if audited && proof.is_none() {
                        self.archive.write_full_panel_check(header, panel)?;
                    }
                    proof
                }
                None => None,
            },
        };
        let mismatch = proof
            .as_deref()
            .map(|bytes| {
                let panel = candidate
                    .panel
                    .as_ref()
                    .ok_or(Failure::Invalid("unscored mismatch"))?;
                if panel.active.is_some() {
                    return super::policy1::verdict::confirm_sampled(
                        panel,
                        header,
                        bytes,
                        &self.env,
                        scoring_memory,
                    );
                }
                let index = panel.authenticate(header, bytes)?;
                if saved && !panel.recheck_dispute(index, &self.env, scoring_memory)? {
                    return Err(Failure::Pending);
                }
                Ok(index)
            })
            .transpose()?;
        custody_result(
            candidate
                .detached
                .refresh_with_reads(&self.env.upgrade_objects, reads),
            &self.env,
        )?;
        self.source.sync()?;
        // The history push follows the journal commit; its link check and
        // allocations run first, so a committed block is never left out of
        // the cursor and a retry never appends a second record.
        if mismatch.is_none() {
            branch
                .as_mut()
                .unwrap_or_else(|| self.cursors.get_mut(&parent).expect("parent cursor"))
                .prepare_push(&candidate.block)?;
        }
        let mut push_history = || {
            if mismatch.is_none() {
                let cursor = branch
                    .as_mut()
                    .unwrap_or_else(|| self.cursors.get_mut(&parent).expect("parent cursor"));
                cursor.push_checked(candidate.block.clone())?;
            }
            Ok(())
        };
        let (location, models, checked) = match recover {
            Some(saved) => {
                push_history()?;
                (saved.location, saved.models, saved.checked)
            }
            None => {
                let checked =
                    RegistrationSummary::checked(header.height, id, &candidate.state.registered);
                let location = self.archive.block(
                    &input,
                    proof.as_deref(),
                    checked,
                    &models,
                    self.env.capacity_source.as_ref(),
                    push_history,
                )?;
                (location, Some(models), Some(checked))
            }
        };
        if mismatch.is_none() {
            let history =
                branch.unwrap_or_else(|| self.cursors.remove(&parent).expect("parent cursor"));
            self.cursors.insert(id, history);
            self.ranked
                .insert((candidate.block.chainwork(), Reverse(id)));
        }
        self.nodes
            .get_mut(&parent)
            .expect("authenticated parent")
            .children
            .push(id);
        self.inputs.insert(
            id,
            RepairInput {
                location,
                checked,
                payloads: None,
                proof: proof.clone(),
                models,
            },
            None,
        );
        self.model_pins.extend(new_pins);
        #[cfg(not(windows))]
        self.detached.extend(candidate.detached);
        #[cfg(all(windows, test))]
        self.detached.extend(candidate.detached.clone());
        #[cfg(windows)]
        let detached_ancestor = {
            let parent_entry = &self.nodes[&parent];
            if parent_entry.detached.is_empty() {
                parent_entry.detached_ancestor
            } else {
                Some(parent)
            }
        };
        self.nodes.insert(
            id,
            Entry {
                block: Some(candidate.block),
                filing_inputs: candidate.filing_inputs,
                proposal_count: candidate.proposal_count,
                state: Arc::new(candidate.state),
                panel: candidate.panel,
                children: vec![],
                #[cfg(windows)]
                detached: candidate.detached,
                #[cfg(windows)]
                detached_ancestor,
            },
        );
        if let Some((target, index, verdict)) = candidate.verdict {
            self.record(target, index, verdict)?;
        }
        if let Some(index) = mismatch {
            self.record(
                id,
                index,
                Verdict {
                    upheld: true,
                    local: true,
                    proof: proof.expect("authenticated mismatch"),
                },
            )?;
            if !saved {
                return Err(Failure::Mismatch(id));
            }
        }
        Ok(Staging::Staged(id))
    }

    fn exclude(&mut self, id: Hash) -> Result<()> {
        self.exclude_subtree(id);
        if let Some(conflict) = self.pinned_error(id)? {
            self.conflict = Some(conflict);
        }
        Ok(())
    }

    /// Remove a block and all its staged descendants from selection.
    fn exclude_subtree(&mut self, id: Hash) {
        let mut pending = vec![id];
        while let Some(target) = pending.pop() {
            if self.excluded.insert(target) {
                let Some(node) = self.nodes.get(&target) else {
                    continue;
                };
                self.ranked.remove(&(node.state.chainwork, Reverse(target)));
                pending.extend_from_slice(&node.children);
            }
        }
    }

    pub(super) fn exclusion_memory(&self, id: Hash) -> u128 {
        // The exclusion set and the pending depth-first walk can coexist.
        // A filing-only sibling has no staged descendants.
        let entries = if self.nodes.contains_key(&id) {
            self.nodes.len()
        } else {
            1
        };
        entries as u128 * (4 * size_of::<Hash>() + 64) as u128
    }

    fn pinned_error(&self, id: Hash) -> Result<Option<Conflict>> {
        let Some(node) = self.nodes.get(&id) else {
            return Ok(None);
        };
        let height = node.state.release.point.height;
        if height <= self.published.pin.0 && self.selected_order()?.id_at(height) == Some(id) {
            return Ok(Some(Conflict::ProvenError {
                height,
                block_id: id,
            }));
        }
        Ok(None)
    }

    fn selected_order(&self) -> Result<&BlockHistory> {
        let tip = self.published.tip.release;
        if self.published_order.tip_id() != tip.block_id
            || self.published_order.height() != tip.point.height
        {
            return Err(Failure::Pending);
        }
        Ok(&self.published_order)
    }

    fn order_at(&self, at: Release) -> Result<&BlockHistory> {
        let covers = |order: &BlockHistory| order.id_at(at.point.height) == Some(at.block_id);
        if covers(&self.published_order)
            && (!cfg!(test) || self.published_order.split_id() == self.split_id)
        {
            return Ok(&self.published_order);
        }
        self.cursors
            .get(&at.block_id)
            .or_else(|| {
                self.cursors.values().find(|order| {
                    #[cfg(test)]
                    CURSOR_VISITS.set(CURSOR_VISITS.get() + 1);
                    covers(order)
                })
            })
            .ok_or(Failure::Pending)
    }

    fn verify_history_inputs(&self, order: &BlockHistory) -> Result<()> {
        for height in 1..=order.height() {
            let id = order.id_at(height).expect("checked history");
            self.verify_entry_inputs(&id)?;
        }
        Ok(())
    }

    fn verify_entry_inputs(&self, id: &Hash) -> Result<()> {
        let entry = &self.nodes[id];
        for record in self
            .inputs
            .locations(id)?
            .chain(entry.filing_inputs.iter().copied())
        {
            self.inputs.verify_location(record)?;
        }
        Ok(())
    }

    pub(super) fn service_branch<'a>(&'a self, order: &'a BlockHistory) -> ServiceBranch<'a, D> {
        ServiceBranch {
            order,
            nodes: &self.nodes,
            lookback: None,
            provisional: None,
        }
    }

    fn target(
        &mut self,
        proof: &[u8],
        reads: Option<&InspectionReads<'_>>,
        select: &mut SelectPhase,
    ) -> Result<Target> {
        select.planning()?;
        // ItemDispute 3 binds only to an installed target's retained rows.
        if let Some(evidence) = super::policy1::verdict::Evidence::read(proof)? {
            let entry = self.nodes.get(&evidence.target).ok_or(Failure::Pending)?;
            let panel = entry.panel.as_ref().ok_or(Failure::Invalid("unscored"))?;
            let header = entry.header()?;
            return Ok(Target {
                id: evidence.target,
                index: evidence.bind(panel, header, proof)?,
                sibling: None,
                domain: (header.network, header.fork),
            });
        }
        // ItemDispute 4 binds to an installed founding target's wide rows,
        // or to the committed row of a retained, mined founding sibling.
        if let Some(evidence) = super::policy1::verdict::SafetyEvidence::read(proof)? {
            if let Some(entry) = self.nodes.get(&evidence.target) {
                let panel = entry.panel.as_ref().ok_or(Failure::Invalid("unscored"))?;
                let header = entry.header()?;
                return Ok(Target {
                    id: evidence.target,
                    index: evidence.bind(panel, header, proof)?,
                    sibling: None,
                    domain: (header.network, header.fork),
                });
            }
            let target = self.sibling_target(
                evidence.target,
                reads,
                select,
                |env, order, parent, input, source, allowance| {
                    filing::Claim::read_safety_dispute(
                        env, order, parent, input, proof, source, allowance,
                    )
                },
            )?;
            require(target.index as u64 == evidence.index, "item proof index")?;
            return Ok(target);
        }
        let (id, item, path) = filing::read_proof(proof)?;
        require(filing::evidence_bounds(&item, &path), "filing position")?;
        if let Some(entry) = self.nodes.get(&id) {
            let panel = entry.panel.as_ref().ok_or(Failure::Invalid("unscored"))?;
            let header = entry.header()?;
            let index = panel.authenticate(header, proof)?;
            return Ok(Target {
                id,
                index,
                sibling: None,
                domain: (header.network, header.fork),
            });
        }
        self.sibling_target(
            id,
            reads,
            select,
            |env, order, parent, input, source, allowance| {
                filing::Claim::read_with_memory(
                    env, order, parent, input, proof, source, false, allowance,
                )
                .map(|(claim, _)| claim)
            },
        )
    }

    /// The claim of evidence about a retained sibling that is not staged,
    /// read on its checked common parent and history.
    fn sibling_target(
        &mut self,
        id: Hash,
        reads: Option<&InspectionReads<'_>>,
        select: &mut SelectPhase,
        read: impl FnOnce(
            &Environment,
            &BlockHistory,
            &Snapshot<D>,
            &BlockInput,
            &mut ReplayCatalog<'_, '_, S>,
            capacity::MemoryAllowance,
        ) -> Result<filing::Claim>,
    ) -> Result<Target> {
        // Each step reserves capacity before it allocates.
        self.hold_select(select, id, self.inputs.load_bytes(&id)?, 0)?;
        let input = self.inputs.load_with_reads(&id, reads)?;
        let envelope = HeaderEnvelope::decode_framed(&input.header)?;
        let header = envelope.fields();
        let parent = &self
            .nodes
            .get(&header.parent)
            .ok_or(Failure::Pending)?
            .state;
        let height = parent.release.point.height;
        let history = self.history_containing(header.parent, height)?;
        let clone = history.clone_capacity_bytes()
            + u128::from(history.height() - height) * size_of::<Hash>() as u128;
        self.hold_select(select, id, clone, 0)?;
        let allowance = self.check_sibling_dispute_capacity(
            id,
            parent,
            header,
            &input,
            envelope.version(),
            select,
        )?;
        let order = self.prefix(header.parent)?;
        let claim = read(
            &self.env,
            &order,
            parent,
            &input,
            &mut ReplayCatalog {
                source: self.source.writer(),
                reads: reads.cloned(),
            },
            allowance,
        )?;
        Ok(Target {
            id,
            index: claim.index,
            sibling: Some(claim),
            domain: (header.network, header.fork),
        })
    }

    fn restore_recorded(
        &mut self,
        verdict: Verdict,
        reads: Option<&InspectionReads<'_>>,
    ) -> std::result::Result<(), ReplayFailure> {
        let allowance = capacity::MemoryAllowance::sample(self.env.capacity_source.as_ref())?;
        let mut select = SelectPhase::sampled(allowance, verdict.proof.len());
        let Target {
            id, index, sibling, ..
        } = self.target(&verdict.proof, reads, &mut select)?;
        // The meter restores debits independently of verdicts, including work
        // that was admitted but never produced a verdict. That work figure is
        // local accounting, not a replay result of the record, so its failure
        // keeps its own error instead of marking the slot missing.
        let charge = sibling
            .as_ref()
            .map(filing::Claim::charge)
            .transpose()
            .map_err(ReplayFailure::Local)?;
        // A saved verdict is recomputed before it is trusted again.
        let upheld = match sibling {
            Some(claim) => claim.check_with_memory(&self.env, allowance),
            None => self
                .dispute_panel(id)
                .recheck_dispute(index, &self.env, allowance),
        }?;
        if upheld != verdict.upheld {
            return Err(Failure::Pending.into());
        }
        Ok(self.record_with_charge(id, index, verdict, charge)?)
    }

    fn check_dispute(
        &self,
        id: Hash,
        index: usize,
        sibling: Option<filing::Claim>,
        allowance: capacity::MemoryAllowance,
    ) -> Result<bool> {
        match sibling {
            Some(claim) => claim.check_with_memory(&self.env, allowance),
            // Public policy-1 evidence uses the reserved allowance and the
            // same verifier as restart and a sampled fault.
            None if self.dispute_panel(id).active.is_some() => {
                Ok(super::policy1::verdict::adjudicate(
                    self.dispute_panel(id),
                    index,
                    &self.env,
                    allowance,
                )?
                .upheld())
            }
            None => self.dispute_panel(id).dispute(
                index,
                &self.env.store,
                self.env.tokenizer.as_deref(),
            ),
        }
    }

    fn dispute_panel(&self, id: Hash) -> &Panel {
        self.nodes[&id].panel.as_ref().expect("authenticated panel")
    }

    fn record(&mut self, id: Hash, index: usize, verdict: Verdict) -> Result<()> {
        self.record_with_charge(id, index, verdict, None)
    }

    fn record_with_charge(
        &mut self,
        id: Hash,
        index: usize,
        verdict: Verdict,
        sibling_charge: Option<(u128, u128)>,
    ) -> Result<()> {
        if verdict.upheld {
            self.exclude(id)?;
        }
        self.verdicts.insert(
            (id, index),
            RecordedVerdict {
                verdict,
                sibling_charge,
            },
        );
        Ok(())
    }

    /// Authenticate before deduplication. Never use a peer's claimed row
    /// index, verdict or cost to populate a local cache.
    pub fn dispute(&mut self, peer: Hash, proof: &[u8]) -> Result<bool> {
        let upheld = self.admit(peer, proof)?;
        if self.excluded.contains(&self.published.tip.release.block_id) {
            self.follow([])?;
        }
        Ok(upheld)
    }

    fn admit(&mut self, peer: Hash, proof: &[u8]) -> Result<bool> {
        self.judge_dispute(peer, proof, None, true)
    }

    /// Check evidence on the current transport domain without publishing a verdict.
    pub fn verify_item_dispute(&mut self, principal: Hash, proof: &[u8]) -> Result<bool> {
        let tip = self.tip().release;
        self.judge_dispute(principal, proof, Some((tip.network.id(), tip.fork)), false)
    }

    /// Admit locally submitted evidence on the current transport domain.
    /// An upheld proof can exclude the selected tip without replacing it.
    /// The caller processes every other admitted proof first, then calls
    /// `reselect_excluded` once (06 Finality and recovery).
    pub fn submit_item_dispute(&mut self, principal: Hash, proof: &[u8]) -> Result<bool> {
        let tip = self.tip().release;
        self.judge_dispute(principal, proof, Some((tip.network.id(), tip.fork)), true)
    }

    /// Replace a selected tip that admitted evidence excluded with the best
    /// remaining checked tip. Returns whether it reselected. A finality
    /// conflict stops advancement, so nothing is reselected under one.
    pub fn reselect_excluded(&mut self) -> Result<bool> {
        if self.conflict.is_some() || !self.selection_excluded() {
            return Ok(false);
        }
        self.follow([]).map(|_| true)
    }

    fn judge_dispute(
        &mut self,
        peer: Hash,
        proof: &[u8],
        domain: Option<(u32, u32)>,
        record: bool,
    ) -> Result<bool> {
        let source = self.env.capacity_source.clone();
        // A verdict whose record is still unwritten is persisted first.
        if record {
            self.persist_stop(source.as_ref())?;
        }
        self.writer_running()?;
        let allowance = capacity::MemoryAllowance::sample(source.as_ref())?;
        // An unstaged target is read inside the dispute's one
        // shared reservation.
        let mut select = SelectPhase::shared(allowance, proof.len());
        let target = self.target(proof, None, &mut select)?;
        if domain.is_some_and(|domain| domain != target.domain) {
            return Err(Failure::WrongBranch);
        }
        let Target {
            id, index, sibling, ..
        } = target;
        // A recorded verdict answers a retry of the same proof without
        // scoring or charging again, whether or not its write was retried.
        if let Some(v) = self.verdict(id, index) {
            return Ok(v.upheld);
        }
        let reservation = self.dispute_reservation(id, index, sibling.as_ref(), select)?;
        reservation.enter(DISPUTE_CHECK)?;
        let _proof = reservation.debit(Use::ProofBuffers, 2 * proof.len() as u128)?;
        let scoring_memory = reservation
            .allowance()?
            .reserve(capacity::report_workspace())?;
        let (cost, limit) = match &sibling {
            Some(claim) => claim.charge()?,
            None => (
                self.dispute_panel(id).pair_work(index)?,
                self.nodes[&id].state.budget.live_budget,
            ),
        };
        require(cost <= limit, "dispute work")?;
        self.meters.charge(peer, id, cost, limit)?;
        let sibling_charge = sibling.as_ref().map(|_| (cost, limit));
        let upheld = self.check_dispute(id, index, sibling, scoring_memory)?;
        if !record {
            return Ok(upheld);
        }
        reservation.enter(DISPUTE_RECORD)?;
        let verdict = Verdict {
            proof: proof.to_vec(),
            upheld,
            local: false,
        };
        let source = reservation.source(source.as_ref());
        self.publish_verdict(id, index, verdict, sibling_charge, &source)
    }

    fn publish_verdict(
        &mut self,
        id: Hash,
        index: usize,
        verdict: Verdict,
        sibling_charge: Option<(u128, u128)>,
        source: &dyn capacity::Source,
    ) -> Result<bool> {
        let upheld = verdict.upheld;
        // A verdict against the pinned history stops at once. The Stop and
        // the verdict are written before ordinary work resumes.
        let pinned = if upheld && !self.archive.read_only() {
            self.pinned_error(id)?
        } else {
            None
        };
        if let Some(conflict) = pinned {
            self.conflict = Some(conflict);
        }
        // Exclude the fault as soon as scoring proves it, with its charge.
        // Until the record is written, every journal append and pin move
        // first retries this write (`persist_stop`). A retry of the same
        // proof finds the recorded verdict, so it never scores or charges
        // again and the journal gets exactly one record.
        self.record_with_charge(id, index, verdict, sibling_charge)?;
        self.pending_verdict = Some((id, index));
        self.write_verdict(source)?;
        self.persist_stop(source)?;
        if let Some(conflict) = pinned {
            // The verdict record is the durable form of a proven error; replay
            // re-derives the conflict from it. Only a superior history has a
            // Stop record (as on both lines).
            return Err(Failure::Conflict(conflict));
        }
        self.writer_running()?;
        Ok(upheld)
    }

    /// Process admitted disputes before selection, including at the finality boundary.
    /// Stage all available first-sync branches before the first call.
    pub fn follow<'a>(
        &mut self,
        proofs: impl IntoIterator<Item = (Hash, &'a [u8])>,
    ) -> Result<Switch> {
        self.follow_with_publication_observer(proofs, |_| {})
    }

    /// Observe publication in the publishing thread. Observations cannot
    /// return errors or change the journal, selection or verification rules.
    pub fn follow_with_publication_observer<'a>(
        &mut self,
        proofs: impl IntoIterator<Item = (Hash, &'a [u8])>,
        observe: impl FnMut(Publication),
    ) -> Result<Switch> {
        self.follow_with_observers(proofs, observe, || {})
    }

    fn follow_with_observers<'a>(
        &mut self,
        proofs: impl IntoIterator<Item = (Hash, &'a [u8])>,
        mut observe: impl FnMut(Publication),
        evidence_processed: impl FnOnce(),
    ) -> Result<Switch> {
        let source = self.env.capacity_source.clone();
        self.persist_stop(source.as_ref())?;
        self.writer_running()?;
        // Drain the whole batch before selection: one proof's own outcome
        // (pending, malformed, rate limited) never hides a verdict already
        // recorded for another. A local failure stops the batch, but an
        // excluded head is still never left published.
        let mut first = None;
        for (peer, proof) in proofs {
            match self.admit(peer, proof) {
                Ok(_) => {}
                Err(
                    e @ (Failure::Pending
                    | Failure::DiskShortage { .. }
                    | Failure::CapacityPending(_)
                    | Failure::Unsupported
                    | Failure::Invalid(_)
                    | Failure::Encoding(_)
                    | Failure::Mismatch(_)
                    | Failure::RateLimited),
                ) => {
                    first.get_or_insert(e);
                }
                Err(e) => {
                    first = Some(e);
                    break;
                }
            }
        }
        evidence_processed();
        let Some(e) = first else {
            return self.reselect(&mut observe);
        };
        if self.conflict.is_none() && self.excluded.contains(&self.published.tip.release.block_id) {
            let result = self.reselect(&mut observe);
            if !matches!(e, Failure::Io(_)) {
                result?;
            }
        }
        Err(e)
    }

    fn reselect(&mut self, observe: &mut impl FnMut(Publication)) -> Result<Switch> {
        loop {
            let &(_, Reverse(best)) = self.ranked.last().expect("genesis");
            let source = self.env.capacity_source.clone();
            match self.switch_with(best, None, None, observe, source.as_ref()) {
                Err(Failure::Mismatch(_)) if self.excluded.contains(&best) => continue,
                outcome => return outcome,
            }
        }
    }

    fn switch_capacity(
        &self,
        order: &BlockHistory,
        next: Release,
        common: u64,
        recovering: bool,
        source: &dyn capacity::Source,
    ) -> Result<capacity::Report> {
        let height = next.point.height;
        let old_order = &self.published_order;
        let detached = old_order.height() - common;
        let attached = height - common;
        let writes_head = !recovering && !self.archive.read_only();
        // A visible journal entry already occupies its allocation. The
        // writer still checks and syncs the exact bytes for this intent.
        let new_head = writes_head && !self.archive.next_slot_exists()?;
        let replays = detached != 0 && attached != 0;
        // A non-leaf candidate needs its own cursor. During a replacement
        // the replay cursor and the prefix for an orphan check can overlap.
        let copied_cursor = if self.cursors.contains_key(&next.block_id) {
            0
        } else {
            order.height()
        };
        let successes = order.success_heights().partition_point(|at| *at <= height);
        let grows_history =
            height > old_order.height() || successes > old_order.success_heights().len();
        // A growing publication can overlap its previous buffer until the
        // allocator moves it. The published history still has its old suffix
        // when reserve_replacement runs.
        let publication_copy = u128::from(grows_history) * u128::from(old_order.height());
        let common_history_blocks = u128::from(copied_cursor)
            + publication_copy
            + if detached == 0 {
                0
            } else {
                2 * u128::from(old_order.height())
            };
        let mut demand = SwitchDemand {
            common_history_blocks,
            attached_blocks: attached.into(),
            detached_blocks: detached.into(),
            retained_pin_bytes: self.model_pins.values().map(|pin| pin.retained_bytes).sum(),
            // Staging already pinned each incoming model. Allow its
            // verification workspace while the old pins remain resident, and
            // the pin refresh that the switch plan admits next (12 §6,
            // Capacity planning). Windows re-verifies every pin on refresh.
            new_pin_bytes: self
                .model_pins
                .values()
                .map(|pin| pin.verification_bytes)
                .max()
                .unwrap_or(0)
                + self.pin_refresh_memory()?,
            replace_tokenizer: self.env.tokenizer.is_some()
                && self.published.tip.exams.active().pins().tokenizer
                    != self.nodes[&next.block_id]
                        .state
                        .exams
                        .active()
                        .pins()
                        .tokenizer,
            ..SwitchDemand::default()
        };
        let registration_path = self.archive.registration_path(next.block_id);
        let registrations_dir = registration_path.parent().expect("registrations directory");
        let data = registrations_dir.parent().expect("node data directory");
        let chain = data.join("chain");
        let exam = data.join("exam");
        let mut registration_bytes = 0;
        let mut registration_files = 0;
        let mut scored = 0_u128;
        let mut full_plan_bytes = 34;
        let mut verdict_bytes = Archive::VERDICT_MAX_BYTES;
        let mut replay_peak = 0;
        let mut orphan_bytes = 0_u128;
        let mut last_key = None;
        let mut charge_key = |key| {
            if last_key != Some(key) {
                last_key = Some(key);
                if nacre_rules::work_key_observation(&key)
                    .is_none_or(|key| key.vms.iter().all(|vm| vm.charged_bytes == 0))
                {
                    demand.new_light_keys += 1;
                }
            }
        };
        for at in common + 1..=height {
            let id = order.id_at(at).expect("checked attachment");
            let entry = &self.nodes[&id];
            let state = &entry.state;
            let count = state.registered.len() as u128;
            demand.grant_entries += state.mining_effects.len() as u128;
            demand.registration_entries += count;
            if count != 0 {
                demand.replay_scratch_bytes +=
                    size_of::<(Release, Vec<Hash>)>() as u128 + count * size_of::<Hash>() as u128;
                if !self.archive.read_only() {
                    let (bytes, files) = publication_growth(8 + 32 + 32 * count, 64, true)?;
                    registration_bytes += bytes;
                    registration_files += files;
                }
            }
            if replays {
                let key_height = crate::work::work_key_height(at)?;
                charge_key(order.id_at(key_height).expect("checked work ancestor"));
                let header = entry.header()?;
                // Retained inputs are on disk. Their recorded sizes
                // bound the copy loaded for replay.
                let input = self.inputs.record(&id).ok_or(Failure::Pending)?;
                let mut scratch = 2 * u128::from(input.body_bytes)
                    + u128::from(header.tx_count) * (256 * 160)
                    + u128::from(header.item_count) * 640
                    + u128::from(input.bytes);
                if let Some(panel) = &entry.panel {
                    scored += 1;
                    if panel.active.is_some() {
                        full_plan_bytes = u128::from(super::policy1::journal::ALL_BYTES);
                    }
                    if entry.block.as_ref().expect("checked attachment").version()
                        == crate::BlockVersion::Active
                    {
                        verdict_bytes = Archive::ACTIVE_VERDICT_MAX_BYTES;
                    }
                    for model in &panel.models {
                        scratch += nacre_scorer::cost::packed_bytes(model.config())
                            .map_err(Failure::from)?
                            + 4 * model.stats().encoded_bytes;
                    }
                }
                replay_peak = replay_peak.max(scratch);
            }
        }
        if detached != 0 {
            for at in common + 1..=old_order.height() {
                let id = old_order.id_at(at).expect("checked detachment");
                let body = u128::from(self.inputs.record(&id).ok_or(Failure::Pending)?.body_bytes);
                let tx_count = self.nodes[&id].header()?.tx_count;
                orphan_bytes += body + u128::from(tx_count) * size_of::<Vec<u8>>() as u128;
                replay_peak = replay_peak.max(2 * body);
            }
            let child = height.checked_add(1).ok_or(crate::ARITHMETIC)?;
            let key_height = crate::work::work_key_height(child)?;
            charge_key(order.id_at(key_height).expect("checked next work ancestor"));
            if let Some(upcoming) = crate::work::prepared_key_height(height) {
                charge_key(
                    order
                        .id_at(upcoming)
                        .expect("checked upcoming work ancestor"),
                );
            }
        }
        demand.replay_scratch_bytes += replay_peak + orphan_bytes;

        // Head and Stop records have the same encoded length.
        let (head_bytes, head_files) = publication_growth(73 * u128::from(new_head), 24, false)?;
        let (plan_bytes, plan_files) = publication_growth(full_plan_bytes, 71, true)?;
        let (verdict_bytes, verdict_files) = publication_growth(verdict_bytes, 24, false)?;
        let may_audit = writes_head && scored != 0;
        let may_change_catalog = new_head || (recovering && replays && !self.archive.read_only());
        let (marker_bytes, marker_files) =
            publication_growth(8 * u128::from(may_change_catalog), "length.v1".len(), true)?;
        // Each journal commit also writes an inventory row and a
        // new committed end (Windows: both redo replacements). Charge them as
        // the append does (`plan_next`).
        let commits = u64::from(new_head) + u64::from(may_audit);
        let [(rows, row_files), (ends, end_files)] =
            self.archive.commit_metadata_growth(commits)?;
        capacity::preflight_switch(
            &demand,
            &[
                SwitchGrowth {
                    path: &chain,
                    category: Category::WorkHistory,
                    bytes: rows,
                    files: row_files,
                },
                SwitchGrowth {
                    path: &chain,
                    category: Category::WorkHistory,
                    bytes: ends,
                    files: end_files,
                },
                SwitchGrowth {
                    path: &chain,
                    category: Category::WorkHistory,
                    bytes: head_bytes,
                    files: head_files,
                },
                SwitchGrowth {
                    path: &chain,
                    category: Category::ItemChecks,
                    bytes: if may_audit {
                        scored * plan_bytes + verdict_bytes
                    } else {
                        0
                    },
                    files: if may_audit {
                        scored * plan_files + verdict_files
                    } else {
                        0
                    },
                },
                SwitchGrowth {
                    path: registrations_dir,
                    category: Category::HistoricalViews,
                    bytes: registration_bytes,
                    files: registration_files,
                },
                SwitchGrowth {
                    path: &exam,
                    category: Category::LivePools,
                    bytes: marker_bytes,
                    files: marker_files,
                },
            ],
            source,
        )
    }

    /// Write the pending verdict, then the typed pending conflict,
    /// before any further journal append, checkpoint advance or ordinary
    /// work. Capacity is checked before each write.
    fn persist_stop(&mut self, source: &dyn capacity::Source) -> Result<()> {
        if let Some(key) = self.pending_verdict {
            // A retried verdict write is the dispute's record phase.
            // It waits for the shared capacity ledger. A wait
            // keeps the verdict cached with its original score and charge.
            let proof = self.verdicts[&key].verdict.proof.len();
            let mut request =
                policy1::usage::Request::new(policy1::usage::Row::Checks, &["record"])?;
            self.archive.plan_next(
                request.disk(),
                Category::ItemChecks,
                Archive::verdict_bytes(proof),
            )?;
            request
                .hold(Use::ProofBuffers, dispute_proof_memory(proof), 0..=0)?
                .hold(
                    Use::Journal,
                    2 * super::archive::RECORD_BUFFER_BYTES as u128,
                    0..=0,
                )?;
            let reservation = self.usage.try_reserve(request, source)?;
            reservation.enter(0)?;
            self.write_verdict(&reservation.source(source))?;
        }
        if let Some(conflict) = self.pending_stop {
            self.plan_control_record(source)?;
            self.archive.stop(conflict, source)?;
            self.pending_stop = None;
        }
        Ok(())
    }

    /// Admit one Stop or Recover record, which share their encoded length.
    fn plan_control_record(&self, source: &dyn capacity::Source) -> Result<()> {
        let mut plan = capacity::Plan::default();
        plan.category(Category::Staging).additional_memory =
            2 * super::archive::RECORD_BUFFER_BYTES as u128;
        plan.category(Category::WorkHistory).additional_memory = Archive::STOP_BYTES;
        self.archive
            .plan_next(&mut plan, Category::Lookback, Archive::STOP_BYTES)?;
        plan.report(source)?.admit()
    }

    /// Write the pending verdict with memory seen through the caller's
    /// record-phase reservation.
    fn write_verdict(&mut self, source: &dyn capacity::Source) -> Result<()> {
        if let Some(key) = self.pending_verdict {
            let verdict = &self.verdicts[&key].verdict;
            let mut plan = capacity::Plan::default();
            plan.category(Category::Staging).additional_memory =
                capacity::report_workspace() + 2 * super::archive::RECORD_BUFFER_BYTES as u128;
            self.archive.plan_next(
                &mut plan,
                Category::ItemChecks,
                Archive::verdict_bytes(verdict.proof.len()),
            )?;
            plan.report(source)?.admit()?;
            self.source.sync()?;
            self.archive.verdict(verdict, source)?;
            self.pending_verdict = None;
        }
        Ok(())
    }

    #[cfg(feature = "fixture-replay")]
    pub fn fixture_select_with_capacity(
        &mut self,
        source: &dyn capacity::Source,
    ) -> Result<Switch> {
        let &(_, Reverse(best)) = self.ranked.last().expect("genesis");
        self.switch_with_capacity(best, None, source)
    }

    /// Exclude a staged block and its descendants, as an upheld dispute
    /// does, without a proof. Selection is unchanged until a reselection.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_exclude(&mut self, id: Hash) -> Result<()> {
        self.exclude(id)
    }

    /// Publish one checked tip, ranked best or not. Fixtures use this to
    /// journal a return to an earlier publication. A raw record copy does
    /// not create a commit inventory entry.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_select(&mut self, id: Hash) -> Result<Switch> {
        let source = self.env.capacity_source.clone();
        self.switch_with_capacity(id, None, source.as_ref())
    }

    /// Install a derived eligibility root on the current fixture publication.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_set_eligibility(&mut self, eligibility: super::Eligibility) {
        let id = self.published.tip.release.block_id;
        let entry = self.nodes.get_mut(&id).unwrap();
        Arc::make_mut(&mut entry.state).eligibility = eligibility;
        self.published.tip = Arc::clone(&entry.state);
    }

    #[cfg(test)]
    fn switch(&mut self, id: Hash, recover: Option<(u64, Hash)>) -> Result<Switch> {
        let source = self.env.capacity_source.clone();
        self.switch_with_capacity(id, recover, source.as_ref())
    }

    #[cfg(any(test, feature = "fixture-replay"))]
    fn switch_with_capacity(
        &mut self,
        id: Hash,
        recover: Option<(u64, Hash)>,
        source: &dyn capacity::Source,
    ) -> Result<Switch> {
        self.switch_with(id, recover, None, &mut |_| {}, source)
    }

    fn switch_with(
        &mut self,
        id: Hash,
        recover: Option<(u64, Hash)>,
        reads: Option<&InspectionReads<'_>>,
        observe: &mut impl FnMut(Publication),
        source: &dyn capacity::Source,
    ) -> Result<Switch> {
        // Moving away from an excluded publication must stay possible.
        self.writer_running()?;
        self.persist_stop(source)?;
        require(!self.excluded.contains(&id), "excluded tip")?;
        let old = self.published.tip.release;
        // Re-selecting the published tip writes nothing, unless the
        // registration index must still be rebuilt for it.
        if recover.is_none() && id == old.block_id && self.registration_index.tip() == id {
            let mut plan = capacity::Plan::default();
            self.plan_pin_refresh(&mut plan)?;
            plan.report(source)?.admit()?;
            self.refresh_inputs(id, reads)?;
            // Catalog sync refuses a missing or stale length marker;
            // the commit check covers the objects file.
            self.source.sync()?;
            self.source.writer().check_commit()?;
            return Ok(Switch {
                common_height: old.point.height,
                detach: vec![],
                attach: vec![],
            });
        }
        let next = self.nodes.get(&id).ok_or(Failure::Pending)?.state.release;
        let order = match self.cursors.get(&id) {
            Some(order) => order,
            None => self.order_at(next)?,
        };
        let (depth, pin) = self.published.pin;
        let old_order = self.selected_order()?;
        let old_height = old_order.height();
        let next_height = next.point.height;
        // The released race fixture installs its split on the staging
        // cursor. In that case compare against a cursor covering the same
        // published prefix in the fixture's configured domain.
        #[cfg(test)]
        let comparison = if old_order.splits != order.splits && order.split_id() == self.split_id {
            self.order_at(self.published.tip.release)?
        } else {
            old_order
        };
        #[cfg(not(test))]
        let comparison = old_order;
        let common = order
            .common_ancestor(comparison)?
            .min(old_height)
            .min(next_height);
        let conflicts = depth > next_height || order.id_at(depth) != Some(pin);
        if conflicts {
            let conflict = Conflict::SuperiorHistory {
                checkpoint: pin,
                candidate: id,
                common_height: common,
            };
            // Both histories are already checked and their records are durable.
            // Close ordinary reads even if publishing the Stop needs a retry.
            self.conflict = Some(conflict);
            if !self.archive.read_only() {
                self.pending_stop = Some(conflict);
                self.persist_stop(source)?;
            }
            return Err(Failure::Conflict(conflict));
        }
        let switch = self.switch_capacity(order, next, common, recover.is_some(), source)?;
        let available = switch.available_memory;
        switch.admit()?;
        // The retained-input and measured-proposal plan is admitted after
        // the branch-switch estimate. Both charge the Head commit the same
        // way (record, inventory row, committed end), so a supply that fits
        // the switch estimate also fits the Head append.
        let allowance = capacity::MemoryAllowance::new(available);
        let mut plan = capacity::Plan::default();
        self.plan_pin_refresh(&mut plan)?;
        if recover.is_none() {
            self.plan_history_verification(&mut plan, order, next_height);
        }
        if common < old_height {
            self.plan_retained_replay(
                &mut plan,
                [(order, next_height), (old_order, old_height)],
                common,
                recover.is_none(),
                None,
                allowance,
            )?;
            if !self.archive.read_only()
                && (common + 1..=next_height).any(|height| {
                    let id = order.id_at(height).expect("checked history");
                    self.nodes[&id].proposal_count != 0
                })
            {
                let scoring_memory = plan.scoring_allowance(allowance)?;
                let env = self
                    .env
                    .measure_replay(allowance.reserve(plan.additional_memory())?)?;
                let order = order.clone();
                let mut cursor = order.clone();
                cursor.truncate(common)?;
                let nodes = &self.nodes;
                let inputs = &self.inputs;
                let ((), catalog) = self.source.writer().measure(|source| {
                    for height in common + 1..=next_height {
                        let id = order.id_at(height).expect("checked history");
                        let input = inputs.load(&id)?;
                        let parent = &nodes[&cursor.tip_id()].state;
                        let branch = ServiceBranch {
                            order: &cursor,
                            nodes,
                            lookback: None,
                            provisional: None,
                        };
                        let candidate = env.replay(
                            &branch,
                            parent,
                            &input,
                            source,
                            inputs,
                            None,
                            scoring_memory,
                        )?;
                        cursor.push_checked(candidate.block)?;
                    }
                    Ok(())
                })?;
                env.plan_measured_writes(&mut plan)?;
                capacity_node::plan_catalog_write(
                    &mut plan,
                    &self.root,
                    capacity::Category::StagedPools,
                    catalog,
                )?;
            }
        } else {
            self.plan_head_publication(&mut plan, next_height - common, recover.is_none(), None)?;
            if !self.cursors.contains_key(&id) {
                plan.category(capacity::Category::WorkHistory)
                    .additional_memory += order.clone_capacity_bytes()
                    + u128::from(order.height() - next_height) * size_of::<Hash>() as u128;
            }
        }
        let scoring_memory = plan.scoring_allowance(allowance)?;
        plan.report_with_memory(source, available)?.admit()?;
        self.refresh_inputs(id, reads)?;

        if !self.cursors.contains_key(&id) {
            let fallback = self.prefix(id)?;
            self.cursors.insert(id, fallback);
        }
        let order = &self.cursors[&id];
        let depth = order.finalized_from(depth)?;
        let pin = (depth, order.id_at(depth).expect("checked pin"));
        if let Some(expected) = recover {
            require(expected == pin, "recovered pin")?;
        }
        let revision = self
            .published
            .revision
            .checked_add(u64::from(common < old_height))
            .ok_or(crate::ARITHMETIC)?;

        let mut change = Switch {
            common_height: common,
            detach: vec![],
            attach: vec![],
        };
        let reserve = |v: &mut Vec<Hash>, n: u64| {
            v.try_reserve_exact(usize::try_from(n).map_err(|_| crate::ARITHMETIC)?)
                .map_err(|_| Failure::StagingCapacity("publication suffix"))
        };
        reserve(&mut change.detach, old_height - common)?;
        reserve(&mut change.attach, next_height - common)?;
        for h in (common + 1..=old_height).rev() {
            change
                .detach
                .push(self.published_order.id_at(h).expect("checked"));
        }
        for h in common + 1..=next_height {
            change.attach.push(order.id_at(h).expect("checked"));
        }
        self.published_order
            .reserve_replacement(order)
            .map_err(|_| Failure::StagingCapacity("published history"))?;
        let mut registrations = Vec::new();
        registrations
            .try_reserve_exact(
                change
                    .attach
                    .iter()
                    .filter(|id| !self.nodes[*id].state.registered.is_empty())
                    .count(),
            )
            .map_err(|_| Failure::StagingCapacity("publication registrations"))?;

        let rebuilt = if self.registration_index.tip() != self.published.tip.release.block_id {
            Some(RegistrationIndex::rebuild(
                self.selected_order()?,
                &self.nodes,
            )?)
        } else {
            None
        };
        let mut checked_registrations = Vec::new();
        checked_registrations
            .try_reserve_exact(change.attach.len())
            .map_err(|_| Failure::StagingCapacity("registration index"))?;
        let mut tip = self.nodes[&id].state.clone();
        let mut orphans = Vec::new();
        if !change.detach.is_empty() {
            // Recompute the exact winning suffix from the retained common
            // snapshot, with each candidate's previously committed private checks.
            let mut cursor = self.published_order.clone();
            cursor.splits = Arc::clone(&order.splits);
            cursor.truncate(common)?;
            cursor.reserve_replacement(order)?;
            let mut state = self.nodes[&cursor.tip_id()].state.clone();
            for next in &change.attach {
                let input = self.inputs.load_with_reads(next, reads)?;
                let history = ServiceBranch {
                    order: &cursor,
                    nodes: &self.nodes,
                    lookback: None,
                    provisional: None,
                };
                #[cfg_attr(windows, allow(unused_mut))]
                let mut candidate = self.env.replay(
                    &history,
                    &state,
                    &input,
                    &mut ReplayCatalog {
                        source: self.source.writer(),
                        reads: reads.cloned(),
                    },
                    &self.inputs,
                    reads,
                    scoring_memory,
                )?;
                custody_result(
                    candidate
                        .detached
                        .refresh_with_reads(&self.env.upgrade_objects, reads),
                    &self.env,
                )?;
                if recover.is_none()
                    && let Some(panel) = &candidate.panel
                {
                    let header = candidate.block.header();
                    let rules = &candidate.state.rules.order;
                    let auxiliary = candidate.auxiliary_check_work;
                    let saved = self
                        .archive
                        .checked_plan(header, panel, rules, self.mode, auxiliary)?;
                    let (plan, audited) = match saved {
                        SavedPlan::Valid(plan) => (plan, false),
                        SavedPlan::Missing | SavedPlan::Unusable => (items::CheckPlan::All, true),
                    };
                    if panel.is_safety() && matches!(plan, items::CheckPlan::All) {
                        panel
                            .safety_full_check(rules, self.mode, auxiliary)?
                            .admit()?;
                    }
                    if let Some(proof) = panel.private_check(
                        header,
                        &self.env,
                        rules,
                        &plan,
                        auxiliary,
                        scoring_memory,
                    )? {
                        let index = if panel.active.is_some() {
                            super::policy1::verdict::confirm_sampled(
                                panel,
                                header,
                                &proof,
                                &self.env,
                                scoring_memory,
                            )?
                        } else {
                            panel.authenticate(header, &proof)?
                        };
                        let verdict = Verdict {
                            proof,
                            local: true,
                            upheld: true,
                        };
                        drop(candidate);
                        drop(input);
                        let source = self.env.capacity_source.clone();
                        self.publish_verdict(*next, index, verdict, None, source.as_ref())?;
                        return Err(Failure::Mismatch(*next));
                    }
                    if audited && (self.mode != Check::All || !panel.is_safety()) {
                        self.archive.write_full_panel_check(header, panel)?;
                    }
                }
                cursor.push_checked(candidate.block)?;
                state = Arc::new(candidate.state);
            }
            tip = state;
            orphans =
                self.revalidate_orphans(&change, &tip, &cursor, self.selected_order()?, reads)?;
        }
        if !change.detach.is_empty() {
            self.refresh_inputs(id, reads)?;
        }
        let order = &self.cursors[&id];
        for id in &change.attach {
            let state = &self.nodes[id].state;
            if !state.registered.is_empty() {
                let ids = self
                    .archive
                    .registration_ids(state.release, &state.registered)?;
                registrations.push((state.release, ids));
            }
            checked_registrations.push(CheckedRegistrations::from_entry(order, &self.nodes[id])?);
        }
        let orphans = Arc::new(orphans);
        if recover.is_none() {
            // Every retained input of the new branch, and every slot still
            // missing on any branch, is verified before the Head is written.
            self.inputs
                .verify_missing(|location| self.archive.verify_committed_location(location))?;
            self.verify_history_inputs(order)?;
            replay_descriptors!("reselection exam sync", self.source.sync())?;
            observe(Publication::InputsSynced);
            let source = self.env.capacity_source.clone();
            self.archive.head(id, pin, source.as_ref())?;
            observe(Publication::HeadSynced);
        } else if !change.detach.is_empty() && !change.attach.is_empty() {
            // Replay of a recorded replacement can restore catalog inputs.
            self.source.sync()?;
        }
        if let Some(rebuilt) = rebuilt {
            self.registration_index = rebuilt;
        }
        for id in &change.detach {
            self.registration_index.detach(&self.nodes[id]);
            let state = &self.nodes[id].state;
            self.history_index.detach(state);
            self.grant_history
                .detach(state.release.point.height, &state.mining_effects);
            self.registration_history
                .detach(state.release, &state.registered);
        }
        for id in &change.attach {
            let state = &self.nodes[id].state;
            self.history_index.attach(state);
            self.grant_history
                .attach(state.release.point.height, &state.mining_effects);
        }
        for (release, ids) in registrations {
            self.registration_history.attach(release, ids);
        }
        for checked in checked_registrations {
            self.registration_index.attach(checked);
        }
        let order = &self.cursors[&id];
        self.published_order.splits = Arc::clone(&order.splits);
        self.published_order.replace_suffix(order, common);
        self.published = Published {
            tip,
            revision,
            pin,
            orphans,
        };
        if !change.detach.is_empty() {
            order.prepare_branch_work();
        }
        Ok(change)
    }

    fn revalidate_orphans(
        &self,
        change: &Switch,
        tip: &Snapshot<D>,
        cursor: &BlockHistory,
        old_order: &BlockHistory,
        reads: Option<&InspectionReads<'_>>,
    ) -> Result<Vec<Vec<u8>>> {
        use nacre_ledger::{BlockContext, BlockKind};
        let (net, activation) = self.env.domain(cursor, tip)?;
        let kind = if activation.is_some() || tip.upgrades.due(tip.ledger.height() + 1).is_some() {
            BlockKind::Activation { migration: false }
        } else {
            BlockKind::Ordinary(attempt(net, cursor.opening()?.0))
        };
        let context = BlockContext {
            net,
            genesis: cursor.genesis_id(),
            parent: cursor.tip_id(),
            pool: cursor.active().pool,
            kind,
        };
        let journal = tip.ledger.begin_height_with_upgrades(
            &tip.rules.terms,
            context,
            tip.upgrades.due(tip.ledger.height() + 1).map(|p| p.row.id),
            tip.upgrades.retiring(),
        )?;
        let mut keep = Vec::new();
        for id in change.detach.iter().rev() {
            let entry = &self.nodes[id];
            let block = entry
                .block
                .as_ref()
                .ok_or(Failure::Invalid("genesis has no rows"))?;
            let header = block.header();
            if header.tx_count == 0 {
                self.inputs.verify_with_reads(id, reads)?;
                continue;
            }
            let mut branch = old_order.clone();
            branch.truncate(header.height - 1)?;
            let prior = &self.nodes[&header.parent].state;
            let transition = branch.rejection_at(header.height).is_some()
                || prior.upgrades.due(header.height).is_some();
            let starts = if transition {
                BTreeMap::new()
            } else {
                branch
                    .registrations()?
                    .into_iter()
                    .map(|(trial, terms)| (trial.heights.a, terms))
                    .collect()
            };
            let raw = self.inputs.load_body_with_reads(id, reads)?;
            // The block's checked version and settling rules select the
            // grammar: an activation's own body follows its successor.
            // Its checked envelope bounds the edits, whatever the
            // row width of that version.
            let live = branch.wire_limits_for(header, transition)?;
            let body = policy1::row::ContextualBody::read(
                &raw,
                block.envelope(),
                &entry.state.rules,
                &starts,
                body::BodyBounds {
                    live,
                    landing: Some(live),
                    max_edits: entry.state.budget.slots.max(1),
                    migration: block.scheduled_transition() && header.item_count != 0,
                },
            )?;
            for tx in body.prefix.txs {
                let request = tx.request(net, tip.ledger.state().base_rate);
                let Ok(authority) = journal.clone().include_transaction(&request) else {
                    continue;
                };
                // Generic inclusion establishes no reservation. A 59 returns
                // only with its live 30, original 58 and dates on the
                // replacement branch.
                if let Some(nacre_ledger::evidence::SafetyAction::Open(open)) =
                    authority.safety_action()
                {
                    let replaced = Replaced {
                        tip,
                        order: cursor,
                        nodes: &self.nodes,
                    };
                    let next = tip.ledger.height().saturating_add(1);
                    if !safety::opening_returns(
                        &replaced,
                        open,
                        authority.sender(),
                        authority.valid_until(),
                        next,
                    ) {
                        continue;
                    }
                }
                keep.push(tx.wire.to_vec());
            }
        }
        Ok(keep)
    }
}

/// The replacement branch of a reorg, read for displaced openings.
struct Replaced<'a, D> {
    tip: &'a Snapshot<D>,
    order: &'a BlockHistory,
    nodes: &'a BTreeMap<Hash, Entry<D>>,
}

impl<D> safety::ReplacementBranch for Replaced<'_, D> {
    fn reservation(&self, id: &Hash) -> Option<nacre_ledger::evidence::Reservation> {
        let leaf = self.tip.ledger.ledger().reservation(*id).ok()??;
        Some(safety::reservation(&leaf))
    }

    fn executed(&self, height: u64, id: &Hash) -> Option<Hash> {
        let state = &self.nodes.get(&self.order.id_at(height)?)?.state;
        let index = state
            .history_transactions
            .iter()
            .position(|tx| tx.tx_id == *id)?;
        (state.receipts.get(index)?.outcome == nacre_ledger::Outcome::Success)
            .then(|| state.history_transactions[index].sender)
    }

    fn block_id(&self, height: u64) -> Option<Hash> {
        self.order.id_at(height)
    }

    fn genesis(&self) -> Hash {
        self.order.genesis_id()
    }
}

/// Why one journal record did not replay. A record failure is judged by
/// [`missing_journal_input`]; local accounting that is not a replay result of
/// the record keeps its own error.
enum ReplayFailure {
    Record(Failure),
    Local(Failure),
}

impl From<Failure> for ReplayFailure {
    fn from(error: Failure) -> Self {
        Self::Record(error)
    }
}

fn missing_journal_input(error: Failure) -> Failure {
    // A matching journal fingerprint does not establish a replay result.
    // Local read and write errors keep their own failure.
    match error {
        Failure::Invalid(_)
        | Failure::Encoding(_)
        | Failure::Ledger(_)
        | Failure::Edit(_)
        | Failure::Exam(_)
        | Failure::Model(_)
        | Failure::Score(_)
        | Failure::MissingData => Failure::Pending,
        error => error,
    }
}

// On Unix the pending file becomes the destination. The native writer can
// hold the supplied stream, a replacement stage and a redo stream together.
fn publication_growth(bytes: u128, name_len: usize, replaces: bool) -> Result<(u128, u128)> {
    if bytes == 0 {
        return Ok((0, 0));
    }
    #[cfg(windows)]
    {
        use nacre_host::windows::{commit::Journal, files::Name};
        let name = Name::text(&"0".repeat(name_len))?;
        let length = u64::try_from(bytes).map_err(|_| crate::ARITHMETIC)?;
        let redo = u128::from(Journal::first_redo_size(&name, length)?)
            + u128::from(replaces) * size_of::<u64>() as u128;
        let copies = 2 + u128::from(replaces);
        Ok((copies * bytes + redo, copies + 1))
    }
    #[cfg(not(windows))]
    {
        let _ = (name_len, replaces);
        Ok((bytes, 1))
    }
}

#[cfg(test)]
#[path = "tests.rs"]
pub(super) mod tests;

#[cfg(test)]
pub(super) use tests::input_allocations::raw_buffer;

#[path = "snapshot.rs"]
mod snapshot;
pub use snapshot::SnapshotIndex;

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Fetch one checked catalog Document by its typed content ID. Callers
    /// establish membership using the selected publication's loss edges.
    pub fn contributor_document(&self, id: Hash, max: usize) -> Result<Vec<u8>> {
        let kind = nacre_exam::ObjectKind::Document;
        self.source.reader()?.contributor_copy(
            nacre_exam::ObjectKey::new(kind, id),
            max.min(kind.max_bytes()),
        )
    }

    /// Check exact candidate bytes against the checked archive before local review.
    pub fn verify_exam_candidate(
        &self,
        expected: BranchSnapshot,
        candidate: &nacre_ledger::ExamOpen,
    ) -> Result<bool> {
        let pin = self.read_on(expected, Select::At(expected.head))?;
        let head = pin.entry_at(expected.head.height)?;
        let mut source = self.source.reader()?;
        self.env.verify_exam_candidate(
            &head.state.exams,
            &mut *source,
            pin.ledger().ledger(),
            candidate,
        )
    }
}

#[cfg(test)]
mod publication_tests {
    use super::*;
    use nacre_crypto::{HybridSecretKey, SigningPurpose};
    use nacre_exam::{Fixture, ObjectKey};
    use nacre_ledger::{AuthRule, AuthorityContent, Proof, Signer, SigningContext};
    use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
    use nacre_rules::{
        GenesisBundle, PoolCommitments, admission::CommitmentCore, trials::RevealCore,
    };
    use std::{path::PathBuf, sync::OnceLock};

    #[derive(Clone, Copy)]
    pub(super) struct Publisher;

    impl CatalogSource for Publisher {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            Ok(objects().get(key.kind.name(), &key.id).map(|object| {
                assert!(object.wire().len() <= max);
                object.wire().to_vec()
            }))
        }
    }

    fn repo() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn objects() -> &'static TraceFile {
        static OBJECTS: OnceLock<TraceFile> = OnceLock::new();
        OBJECTS.get_or_init(|| fixture_genesis_objects(repo()).unwrap())
    }

    pub(super) struct FixturePath(PathBuf);

    impl FixturePath {
        pub(super) fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "nacre-publication-{}-{}",
                std::process::id(),
                nacre_crypto::private_sample_word().unwrap()
            )))
        }

        pub(super) fn open(&self) -> Coordinator<Publisher, Fixture> {
            self.open_with_rejections(Vec::new())
        }

        pub(super) fn open_with_rejections(
            &self,
            rejections: Vec<Rejection>,
        ) -> Coordinator<Publisher, Fixture> {
            let table = ParameterTable::private_tiny()
                .with_values(&[(6, "InitialWork", 1), (6, "InitialTarget", 800_000_000)])
                .unwrap();
            let object = |kind, name| {
                let id = parse_hash(objects().summary(name).unwrap().as_str().unwrap()).unwrap();
                objects().get(kind, &id).unwrap().wire()
            };
            let pool =
                PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards"))
                    .unwrap();
            let bundle = GenesisBundle::build(
                nacre_codec::Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
                1_800_000_000_000,
                nacre_model::Profile::NacreTiny,
                &live_documents(&repo()).unwrap(),
                &table,
                pool,
            )
            .unwrap();
            Coordinator::fixture(&self.0, &bundle.genesis, &table, Publisher, rejections).unwrap()
        }
    }

    impl Drop for FixturePath {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(super) struct Training {
        net: Net,
        key: HybridSecretKey,
        identity: AuthRule,
        caps: nacre_ledger::AuthorityCaps,
        registration: Vec<u8>,
        opening: RevealCore,
        raw: Vec<u8>,
    }

    /// One single-value replacement in a named tensor at a cell offset
    /// along each axis, for the fixture edits.
    pub(super) fn replace_cell(
        manifest: &Manifest,
        name: &str,
        at: &[u32],
        value: f32,
    ) -> nacre_edit::Op {
        use nacre_edit::{Op, Region, Span};
        let (id, tensor) = manifest
            .tensors()
            .iter()
            .enumerate()
            .find(|(_, tensor)| tensor.name() == name)
            .unwrap();
        let axes = (0..tensor.shape().len())
            .map(|axis| {
                let lo = at.get(axis).copied().unwrap_or(0);
                Span { lo, hi: lo + 1 }
            })
            .collect();
        Op::Replace {
            dst: Region {
                tensor_id: id as u64,
                slot: None,
                axes,
            },
            values: vec![value.to_bits()],
        }
    }

    impl Training {
        pub(super) fn new(node: &Coordinator<Publisher, Fixture>) -> Self {
            // Greedy ID 0 stays the choice on every prefix.
            Self::with_operations(node, |manifest| {
                ["embed_tokens.weight", "norm.weight", "lm_head.weight"]
                    .into_iter()
                    .map(|name| replace_cell(manifest, name, &[], 1.0))
                    .collect()
            })
        }

        /// The fixture commitment for another edit of the zero model.
        pub(super) fn with_operations(
            node: &Coordinator<Publisher, Fixture>,
            operations: impl FnOnce(&Manifest) -> Vec<nacre_edit::Op>,
        ) -> Self {
            use nacre_edit::{EditPayload, Kind, Origin, Recipe};
            use nacre_rules::trials::hiding_preimage;

            let pin = node.read(Select::Head).unwrap();
            let parent = &pin.entry.state;
            let (_, start) = pin.order.opening().unwrap();
            let net = Net::new(start.context.net.0, start.context.net.1).unwrap();
            let key = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
            let identity = AuthRule::Single(Box::new(key.public_key().unwrap()));
            let author = h(HashContext::Account, &identity.encode_to_vec());
            let manifest = node
                .env
                .store
                .read_manifest(parent.release.point.model)
                .unwrap();
            let operations = operations(&manifest);
            let edit = EditPayload {
                kind: Kind::Replace,
                rebase: false,
                operations,
                recipe: Recipe {
                    method: "test".into(),
                    probes: Vec::new(),
                    data: Vec::new(),
                    optimizer: "none".into(),
                    settings: Vec::new(),
                    seed: [0; 32],
                    contributor: Origin::Script {
                        builder_id: "r".into(),
                    },
                },
            };
            let limits = Window::opening_limits(&parent.rules, start, parent).unwrap();
            let raw = edit.encode(&limits).unwrap();
            let payload = h(HashContext::EditPayload, &raw);
            let declaration = edit.declaration(pin.at().height, &limits).unwrap();
            let (fee, bits) = parent
                .rules
                .registrations
                .terms(start.context, declaration.uses.len() as u128, false)
                .unwrap();
            let declaration = declaration.encode(&limits).unwrap();
            let salt = [1; 32];
            let mut commit = CommitmentCore {
                context: start.context,
                rules: pin.order.active().rules,
                pool: pin.order.active().pool,
                author,
                payer: author,
                hidden: h(
                    HashContext::CommitHide,
                    &hiding_preimage(start.context, author, salt, payload),
                ),
                bounty: None,
                expected: Some(manifest.model_hash()),
                declaration: &declaration,
                fee,
                stamp: 0,
            };
            let caps = parent.rules.terms.authority_policy().caps;
            let mut registration = loop {
                let wire = commit.wire();
                if nacre_rules::admission::stamp_passes(&wire, bits) {
                    break wire;
                }
                commit.stamp += 1;
            };
            registration.extend(
                Self::authority(
                    net,
                    &key,
                    &identity,
                    SigningPurpose::CommitSign,
                    &registration,
                )
                .to_nbe(caps)
                .unwrap(),
            );
            registration.push(0);
            let opening = RevealCore {
                context: start.context,
                commit: h(HashContext::Commit, &registration),
                author,
                draw: [0; 32],
                salt,
                payload,
                length: raw.len() as u64,
                signals: 0,
            };
            Self {
                net,
                key,
                identity,
                caps,
                registration,
                opening,
                raw,
            }
        }

        fn authority(
            net: Net,
            key: &HybridSecretKey,
            identity: &AuthRule,
            purpose: SigningPurpose,
            core: &[u8],
        ) -> AuthorityContent {
            let context =
                SigningContext::from_core(net, purpose, purpose.signer_role(), core).unwrap();
            AuthorityContent {
                signer: Signer::Master,
                initial: Some(identity.clone()),
                proof: Proof::new(vec![key.sign(context.message()).unwrap()]).unwrap(),
            }
        }

        pub(super) fn enrollment(
            &self,
            node: &Coordinator<Publisher, Fixture>,
            producer: Hash,
        ) -> BlockInput {
            let head = node.read(Select::Head).unwrap();
            let (input, _, key, commits) = node
                .prepare_registration_block_with_budget(
                    head.snapshot(),
                    producer,
                    head.order.median_at(0).unwrap() + 600_000,
                    [self.registration.as_slice()],
                    1,
                    self.registration.len(),
                )
                .unwrap();
            assert_eq!(commits, [self.opening.commit]);
            mine(input, key)
        }

        pub(super) fn reveal(self, draw: Hash) -> (Vec<u8>, BTreeMap<Hash, Vec<u8>>) {
            let opening = RevealCore {
                draw,
                ..self.opening
            };
            let mut reveal = opening.wire();
            reveal.extend(
                Self::authority(
                    self.net,
                    &self.key,
                    &self.identity,
                    SigningPurpose::RevealSign,
                    &reveal,
                )
                .to_nbe(self.caps)
                .unwrap(),
            );
            (reveal, BTreeMap::from([(opening.payload, self.raw)]))
        }
    }

    pub(super) fn stage_empty(
        node: &mut Coordinator<Publisher, Fixture>,
        parent: Hash,
        producer: Hash,
    ) -> Hash {
        let input = fixture_payment::payment(node, parent, producer, &[]).unwrap();
        node.stage(input).unwrap()
    }

    pub(super) fn mine(mut input: BlockInput, key: Hash) -> BlockInput {
        let header = BlockHeader::decode_exact(&input.header).unwrap();
        input.header = crate::work::mine_for_test(header, &key).encode_to_vec();
        input
    }

    struct Available {
        disk: u128,
        memory: u128,
    }

    impl capacity::Source for Available {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(self.disk)
        }
        fn memory(&self) -> Option<u128> {
            Some(self.memory)
        }
    }

    #[test]
    fn orphan_finding_undo_and_restart_rebuild() {
        let _work = crate::work::test_work();
        let dir = FixturePath::new();
        let mut node = dir.open();
        let genesis = node.tip().release.block_id;
        let intervals = |node: &Coordinator<Publisher, Fixture>, id: &Hash| {
            node.nodes
                .get(id)
                .map(|entry| entry.state.eligibility().intervals())
        };
        // One branch files a finding at 2 against the edit at 1 while the
        // live baseline stays unsafe.
        let open = BehaviorStatus {
            count: 1,
            cleared_through: 0,
            open_since: Some(2),
        };
        let a1 = stage_empty(&mut node, genesis, [1; 32]);
        stable::tests::inject(a1, Some(1), open);
        let a2 = stage_empty(&mut node, a1, [1; 32]);
        stable::tests::inject(a2, None, open);
        let a3 = stage_empty(&mut node, a2, [1; 32]);
        node.follow([]).unwrap();
        assert_eq!(node.tip().release.block_id, a3);
        assert_eq!(intervals(&node, &a1), Some(vec![(0, 1)]));
        assert_eq!(intervals(&node, &a2), Some(vec![(0, 0)]));
        assert_eq!(intervals(&node, &a3), Some(vec![(0, 0)]));

        // A heavier clean branch from genesis replaces it. The selected
        // tip uses only its own ancestry, and the orphan keeps its roots for
        // a possible return.
        let b = (0..4).fold(genesis, |id, _| stage_empty(&mut node, id, [2; 32]));
        node.follow([]).unwrap();
        assert_eq!(node.tip().release.block_id, b);
        assert_eq!(node.tip().eligibility().intervals(), [(0, 4)]);
        assert_eq!(intervals(&node, &a3), Some(vec![(0, 0)]));
        let young = node
            .stable_release(node.tip().release, STABLE_WAIT)
            .unwrap()
            .unwrap_err();
        assert_eq!(young.reason, StableRefusal::Young);
        assert_eq!(young.earliest, Some(STABLE_WAIT));
        assert_eq!(
            node.stable_release(node.tip().release, STABLE_WAIT - 1)
                .unwrap()
                .unwrap_err()
                .reason,
            StableRefusal::Wait
        );

        // Restart replays the journal and rebuilds every derived root.
        let ids: Vec<_> = node.nodes.keys().copied().collect();
        let before: Vec<_> = ids.iter().map(|id| intervals(&node, id)).collect();
        drop(node);
        let node = dir.open();
        assert_eq!(node.tip().release.block_id, b);
        for (id, before) in ids.iter().zip(before) {
            let after = intervals(&node, id);
            assert!(after.is_none() || after == before);
        }
        assert_eq!(intervals(&node, &b), Some(vec![(0, 4)]));
    }

    #[test]
    fn service_band_requires_the_exact_release() {
        let _work = crate::work::test_work();
        let dir = FixturePath::new();
        let mut node = dir.open();
        let genesis = node.tip().release.block_id;
        (0..3).fold(genesis, |id, _| stage_empty(&mut node, id, [3; 32]));
        node.follow([]).unwrap();
        let pin = node.read(Select::Head).unwrap();
        assert_eq!(pin.at().height, 3);
        let exact = pin.ancestor_release(1).unwrap();
        assert_eq!(
            pin.service_band(&exact).unwrap(),
            (ServiceBand::Recent, 1 + stable::SERVICE_WINDOW)
        );
        // The correct height and block ID with any other field is no
        // listed release of this branch.
        let mut model = exact;
        model.point.model = [0xd7; 32];
        let mut fork = exact;
        fork.fork += 1;
        let mut network = exact;
        network.network = match exact.network {
            nacre_codec::Network::Mainnet => nacre_codec::Network::Testnet,
            _ => nacre_codec::Network::Mainnet,
        };
        let refused = |release: &Release| {
            matches!(
                pin.service_band(release),
                Err(Failure::Invalid("service release branch"))
            )
        };
        for wrong in [model, fork, network] {
            assert!(refused(&wrong), "{wrong:?}");
        }
        let mut later = pin.release();
        later.point.height += 1;
        assert!(refused(&later));
    }

    #[test]
    fn finality_conflict_stops_with_less_memory_than_a_switch() {
        let _work = crate::work::test_work();
        for (disk_short, memory_delta) in [(false, 0), (false, 1), (true, 0)] {
            let dir = FixturePath::new();
            let mut node = dir.open();
            let genesis = node.tip().release.block_id;
            let training = Training::new(&node);
            let old_input = training.enrollment(&node, [1; 32]);
            let new_input = training.enrollment(&node, [2; 32]);
            let advance = |node: &mut Coordinator<Publisher, Fixture>, input, producer, last| {
                let first = node.stage(input).unwrap();
                let tip = (1..last).fold(first, |id, _| stage_empty(node, id, producer));
                (first, tip)
            };
            let (old_start, old) = advance(&mut node, old_input, [1; 32], 25);
            node.follow([]).unwrap();
            let head = node.read(Select::Head).unwrap().snapshot();
            assert_eq!(head.head.block_id, old);
            assert_eq!(node.checkpoint(), (1, old_start));
            let (new_start, candidate) = advance(&mut node, new_input, [2; 32], 26);
            assert!(node.nodes[&candidate].state.chainwork > node.tip().chainwork);
            let records = node.archive.last_record().unwrap();
            let old_index = node.archive.registration_path(old_start);
            let index_bytes = std::fs::read(&old_index).unwrap();
            let new_index = node.archive.registration_path(new_start);
            let commit = training.opening.commit;
            let check_publication = |node: &Coordinator<Publisher, Fixture>| {
                assert_eq!(node.read_status().unwrap().snapshot(), head);
                assert_eq!(node.checkpoint(), (1, old_start));
                assert_eq!(node.published_order.id_at(0), Some(genesis));
                assert_eq!(
                    node.registration_history.latest(commit, 26),
                    Some((1, old_start, 0))
                );
                assert_eq!(std::fs::read(&old_index).unwrap(), index_bytes);
                assert!(!new_index.exists());
                for payout in [[1; 32], [2; 32]] {
                    node.grant_history.check_current(payout, 26, None).unwrap();
                }
            };
            let full = Available {
                disk: u128::MAX,
                memory: u128::MAX,
            };
            let report = node
                .switch_capacity(
                    &node.cursors[&candidate],
                    node.nodes[&candidate].state.release,
                    0,
                    false,
                    &full,
                )
                .unwrap();
            let disk = report
                .filesystems
                .iter()
                .map(|fs| fs.required)
                .max()
                .unwrap();
            let memory = report.additional_memory;
            let expected = Conflict::SuperiorHistory {
                checkpoint: old_start,
                candidate,
                common_height: 0,
            };
            let available = Available {
                disk: if disk_short { 0 } else { disk },
                memory: memory - 1 + memory_delta,
            };
            let result = node.switch_with_capacity(candidate, None, &available);
            let count = node.archive.last_record().unwrap();
            if disk_short {
                assert!(matches!(result, Err(Failure::CapacityPending(_))));
                assert_eq!(count, records);
            } else {
                assert!(matches!(result, Err(Failure::Conflict(conflict)) if conflict == expected));
                assert_eq!(count, records + 1);
            }
            assert_eq!(node.conflict(), Some(expected));
            assert!(
                matches!(node.read(Select::Head), Err(Failure::Conflict(conflict)) if conflict == expected)
            );
            check_publication(&node);

            drop(node);
            let node = dir.open();
            assert_eq!(node.conflict(), Some(expected));
            assert_eq!(node.archive.last_record().unwrap(), records + 1);
            check_publication(&node);
        }
    }
}
