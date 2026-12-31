//! Full block replay and branch publication. Only the node orchestrator can
//! promote a header. Remote inputs consist exclusively of wire bytes.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod descriptor_tests;

macro_rules! replay_descriptors {
    ($step:literal, $operation:expr) => {{
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        let _pressure = crate::node::descriptor_tests::hold_for($step);
        $operation
    }};
}

mod archive;
mod body;
mod bounty;
mod candidate_status;
pub mod capacity;
mod chain_history;
mod coordinator;
pub mod coverage;
mod delivery;
mod filing;
mod grant_history;
mod items;
#[allow(dead_code, reason = "internal entry point for replay-input reassembly")]
mod package;
mod policy1;
mod registration_history;
mod regular;
mod replay;
mod retained;
pub mod safety;
mod scoring;
mod service;
mod stable;
mod upgrade;
#[cfg(all(feature = "fixture-replay", not(windows)))]
pub use archive::{fixture_bind_journal_inventory, fixture_replace_journal_record};
/// Bytes of the per-slot seal that ends each sealed journal record.
#[cfg(feature = "fixture-replay")]
pub const SEAL_FIXTURE_BYTES: usize = archive::SEAL_BYTES as usize;
#[cfg(not(windows))]
pub use archive::prepare_writer_lease;
pub use archive::{
    InspectionExtent, InspectionReadBudget, journal_identity, journal_recovery_slot,
    restore_journal_copy,
};
pub use bounty::BountyTagCheck;
pub use candidate_status::{
    CandidateObservation, MiningActivity, MiningCandidateStatus, MiningMode, MiningObservation,
};
pub use chain_history::{HistoryKind, HistoryMatch, HistoryTransaction};
/// Credit the fixture account at height one of a disposable test network.
#[cfg(feature = "fixture-replay")]
pub use coordinator::fixture_funds;
pub use coordinator::{
    ActivityBlock, ActivityDeclaration, ActivityOutcome, At, BountyHistory, BountyTagHistory,
    BountyTagPlan, BranchSnapshot, BudgetChecks, BudgetReport, BudgetStatus, CheckedRows,
    CheckedSafetyFiling, CheckedSafetyTransaction, Comparison, Coordinator, DeliveryPoints,
    EditActivity, EditCapacityProjection, EditSafety, EditSafetyPin, FilingReview, FinalityChoice,
    FinalityConflict, FinalityHistory, GuardResult, History, ItemCheck, ItemProof, LandingDecision,
    LandingPin, LandingRefusal, LiveProposal, MiningStatus, MiningSummary, NextRegistration,
    Omission, ParentStatus, PrivateCheck, ProposalStaging, Publication, ReadPin, RowTally,
    ScoreCheckCoverage, ScoredBudget, ScoredTransactionTemplate, Select, SnapshotIndex, Staging,
    TrainingResult, TrainingWire, TransactionBudget, TransactionOutcome, TransactionTemplate,
    TrialCheck, UpgradeStatus, Verdict,
};
pub use delivery::OperationDelivery;
pub use grant_history::{GrantHistoryCursor, GrantHistoryPage};
/// Founding edit and standalone repair acceptance.
pub use regular::founding as founding_landing;
pub use stable::{
    BehaviorStatus, Eligibility, LONGEST_WAIT, STABLE_WAIT, ServiceBand, StableRefusal, Unavailable,
};
/// Founding migration effects and successor date headroom.
pub use upgrade::founding as founding_migration;
pub use upgrade::{ClosedSignalWindow, ProposalReceipt, SignalWindow, SignalWindowOutcome};

pub use scoring::allowance::ScoreAllowance;
pub use scoring::backend::{JobWorkers, ScoringStatus};
pub use scoring::execution::{
    CheckedScoreRules, CheckedScoring, EndpointBinding, LossJob, LossRow, PreparedProjector,
    ProducerCandidateReport, ProducerReplayReport, ProjectorInput, ScoreExecution, ScoreFamilies,
    ScoreReport, ScoreRun, ScoreSide, ScoredLossSlice, WorkerScoreReport,
};
pub use scoring::{RowCount, RowProgress, ScoreRow, ScoredColumn};

use crate::{BlockHeader, BlockHistory, OrderParameters, Rejection, Trial};
use body::Body;
use items::Panel;
use nacre_codec::{Decode, Encode, Hash, HashContext, Reader, h};
use nacre_crypto::Net;
use nacre_exam::{CatalogSource, ExamHistory, ExamTrial, Public};
use nacre_ledger::{
    Ledger, Receipt, ServiceHistory, SettledLedger, SettlementParameters, TrainingAttempt,
};
use nacre_rules::{
    admission::{LiveRegistrations, RegistrationParameters},
    capacity::{CapacityController, Delivery, Exponents, ParentDelivery},
};
use nacre_store::{Manifest, Point, Release, Store};
use nacre_text::Tokenizer;
use regular::Window;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[derive(Debug)]
pub enum Failure {
    Pending,
    CapacityPending(Box<capacity::Report>),
    DiskShortage {
        required: u128,
        available: u128,
    },
    /// Local block staging or journal capacity. The block may be valid.
    StagingCapacity(&'static str),
    Unsupported,
    MissingData,
    Unverified,
    NotFound,
    WrongBranch,
    WriterBusy,
    StaleCursor,
    Invalid(&'static str),
    Encoding(nacre_codec::Error),
    Ledger(nacre_ledger::SettlementError),
    Edit(nacre_edit::Error),
    Exam(nacre_exam::Error),
    Model(nacre_store::Error),
    Score(nacre_scorer::Error),
    Io(std::io::Error),
    Mismatch(Hash),
    Conflict(crate::Conflict),
    RateLimited,
}
impl Failure {
    pub fn is_pending(&self) -> bool {
        matches!(self, Self::Pending | Self::CapacityPending(_))
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CapacityPending(report) => {
                write!(f, "capacity pending ({})", report.fit().name())?;
                for fs in &report.filesystems {
                    match fs.shortfall {
                        Some(bytes) if bytes > 0 => {
                            write!(f, ", {} needs {bytes} more bytes", fs.path.display())?
                        }
                        None => write!(f, ", {} available space unknown", fs.path.display())?,
                        _ => {}
                    }
                }
                match report.memory_shortfall {
                    Some(bytes) if bytes > 0 => write!(f, ", memory needs {bytes} more bytes"),
                    None => write!(f, ", available memory unknown"),
                    _ => Ok(()),
                }
            }
            _ => write!(f, "{self:?}"),
        }
    }
}
impl std::error::Error for Failure {}
pub type Result<T> = std::result::Result<T, Failure>;

impl Failure {
    pub(super) fn opening_store(error: nacre_store::Error) -> Self {
        error.into()
    }

    fn is_callback_cause(&self) -> bool {
        matches!(
            self,
            Self::Io(_)
                | Self::DiskShortage { .. }
                | Self::CapacityPending(_)
                | Self::StagingCapacity(_)
        )
    }
}
impl From<nacre_codec::Error> for Failure {
    fn from(e: nacre_codec::Error) -> Self {
        match e {
            nacre_codec::Error::InvalidValue("unsupported rules") => Self::Unsupported,
            crate::WORK_UNAVAILABLE
            | nacre_codec::Error::AllocationFailed
            | nacre_codec::Error::InvalidValue("missing-data") => Self::Pending,
            _ => Self::Encoding(e),
        }
    }
}
impl From<nacre_ledger::SettlementError> for Failure {
    fn from(e: nacre_ledger::SettlementError) -> Self {
        match e {
            nacre_ledger::SettlementError::Ledger(inner) => inner.into(),
            _ => Self::Ledger(e),
        }
    }
}
impl From<nacre_edit::Error> for Failure {
    fn from(e: nacre_edit::Error) -> Self {
        match e {
            nacre_edit::Error::Io(error) => Self::Io(error),
            nacre_edit::Error::Store(inner) => inner.into(),
            nacre_edit::Error::Encoding(inner) => inner.into(),
            nacre_edit::Error::Limit("allocation") => Self::Pending,
            _ => Self::Edit(e),
        }
    }
}
impl From<nacre_rules::admission::AdmissionError> for Failure {
    fn from(error: nacre_rules::admission::AdmissionError) -> Self {
        use nacre_rules::admission::AdmissionError;
        use nacre_rules::trials::TrialError;
        match error {
            AdmissionError::Trial(TrialError::Pending) => Self::Pending,
            AdmissionError::Trial(TrialError::ParentResult) => Self::Invalid("parent-result"),
            AdmissionError::Trial(TrialError::ParentPosition) => Self::Invalid("parent-position"),
            AdmissionError::Trial(TrialError::StaleStructure) => Self::Invalid("stale-structure"),
            _ => Self::Invalid("registration or admission"),
        }
    }
}
impl From<nacre_exam::Error> for Failure {
    fn from(e: nacre_exam::Error) -> Self {
        use nacre_exam::Error::*;
        match e {
            // The exam adapter carries opening errors, including the typed
            // disk shortage, through its I/O channel.
            Text(nacre_text::Error::Io(error)) => Self::Io(error),
            Missing(_) | WrongCopy(_) | MissingOpening(_) | WrongOpening(_) | Storage(_) => {
                Self::Pending
            }
            _ => Self::Exam(e),
        }
    }
}
impl From<nacre_store::Error> for Failure {
    fn from(e: nacre_store::Error) -> Self {
        use nacre_store::Error::*;
        match e {
            Unavailable(_) | Allocation(_) => Self::Pending,
            // An unresolved filesystem measurement waits like missing data.
            CapacityUnknown => Self::Pending,
            Io(error) => Self::Io(error),
            Capacity {
                required,
                available,
            } => Self::DiskShortage {
                required,
                available,
            },
            _ => Self::Model(e),
        }
    }
}
impl From<nacre_scorer::Error> for Failure {
    fn from(e: nacre_scorer::Error) -> Self {
        if e.is_local_failure() {
            Self::Pending
        } else {
            Self::Score(e)
        }
    }
}
impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
fn require(valid: bool, message: &'static str) -> Result<()> {
    if valid {
        Ok(())
    } else {
        Err(Failure::Invalid(message))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Check {
    #[default]
    Sample,
    All,
    #[cfg(test)]
    MissFirst,
}

/// Exact detached objects by digest. Missing or corrupt copies can be retried.
#[cfg_attr(not(test), derive(Clone))]
#[derive(Default)]
pub struct BlockInput {
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub payloads: BTreeMap<Hash, Vec<u8>>,
}

/// A scored template and its checked production comparison receipt.
pub struct ScoredPreview {
    pub input: BlockInput,
    pub parent: BranchSnapshot,
    pub work_key: Hash,
    pub draw: Hash,
    pub models: [Hash; 2],
    pub pair_ids: Vec<Hash>,
    pub pair_root: Hash,
}

const MAX_STAGED_PAYLOADS: u64 = 64;

impl BlockInput {
    fn checked_staging_bytes(&self) -> Result<u64> {
        require(
            self.header.len() <= BlockHeader::MAX_ENCODED_LEN,
            "header bytes",
        )?;
        if self.payloads.len() as u64 > MAX_STAGED_PAYLOADS {
            return Err(Failure::StagingCapacity("distinct payload count"));
        }
        let size = self.body.len() as u128 + self.supplied_payload_bytes();
        if size > u128::from(archive::BLOCK_BYTES) {
            return Err(Failure::StagingCapacity("body and distinct payload bytes"));
        }
        Ok(size as u64 + self.header.len() as u64)
    }

    fn supplied_payload_bytes(&self) -> u128 {
        self.payloads
            .values()
            .map(|bytes| bytes.len() as u128)
            .sum()
    }

    fn check_supplied_with<T>(
        &self,
        header: &BlockHeader,
        live: nacre_rules::capacity::WireLimits,
        detached: nacre_rules::capacity::WireLimits,
        check_package: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        // The authenticated package can prove an invalid length even when
        // the supplied copies exceed local storage or intake limits.
        let package = check_package()?;
        let size = u128::from(self.checked_staging_bytes()?);
        // A BlockBody 8 may carry one coverage supplement with its own live
        // PayloadBudget besides the payloads under `detached`.
        let page = u128::from(self.body.get(..2) == Some(&[8, 0]));
        // One edit payload per comparison. Before its rules apply, a
        // BlockBody 8 is bounded by the narrowest founding width (1008 rows
        // under Pool policy 3, 1552 under policy 2).
        let rows = if page == 1 {
            crate::shape::min_comparison_rows(crate::BlockVersion::Founding)
        } else {
            crate::wire::ROWS_PER_COMPARISON
        };
        if self.body.len() as u128 > live.body
            || self.payloads.len() as u128 > u128::from(header.item_count / rows) + page
            || size - self.header.len() as u128 - self.body.len() as u128
                > detached.payload.saturating_add(page * live.payload)
            || size > detached.block.saturating_add(page * live.payload)
        {
            return Err(Failure::Pending);
        }
        Ok(package)
    }
}

struct Rules {
    documents: Option<(nacre_rules::RuleSet, nacre_rules::Formats)>,
    table: nacre_rules::ParameterTable,
    order: OrderParameters,
    terms: SettlementParameters,
    limits: nacre_edit::Limits,
    registrations: RegistrationParameters,
}
impl Rules {
    /// The terms settlement applies to a child of a parent at rate `base`:
    /// the same derivation as height begin, with the first-use deposit
    /// max(1, ceil(64 x B / 1000000)) per byte. Every node pre-check of a
    /// child uses these terms, never the table's BaseInitial deposit.
    fn terms_at(&self, base: u128) -> Result<SettlementParameters> {
        self.terms
            .at_base_rate(base)
            .map_err(|error| nacre_ledger::SettlementError::Rewards(error).into())
    }

    /// The authority policy of [`Rules::terms_at`].
    fn policy_at(&self, base: u128) -> Result<nacre_ledger::AuthorityPolicy> {
        Ok(self.terms_at(base)?.authority_policy())
    }

    fn scaled_limits(&self, frozen: Exponents) -> nacre_edit::Limits {
        self.limits.scale_delivery(nacre_edit::DeliveryExponents {
            data: frozen.data,
            positions: frozen.positions,
            registration: frozen.registration,
        })
    }

    fn resource_units(&self) -> nacre_rules::admission::EditResourceUnits {
        let limits = self.limits;
        nacre_rules::admission::EditResourceUnits {
            cells: limits.cells,
            structural_cells: limits.structural_cells,
            rank: limits.rank,
            operations: limits.operations,
            uses: limits.uses,
            declaration_bytes: limits.declaration_bytes,
        }
    }

    /// The rules of a genesis table. The caller has authenticated the
    /// genesis: a founding table only through its founding definition.
    fn new(table: &nacre_rules::ParameterTable) -> Result<Self> {
        if table.is_founding() {
            return Self::with_order(table, OrderParameters::from_founding(table)?, None);
        }
        Self::project(table, None)
    }

    /// The rules of a founding successor table staged under a founding
    /// predecessor.
    fn project_founding(
        table: &nacre_rules::ParameterTable,
        unsupported_terms: Option<SettlementParameters>,
    ) -> Result<Self> {
        Self::with_order(
            table,
            OrderParameters::from_founding(table)?,
            unsupported_terms,
        )
    }

    fn project(
        table: &nacre_rules::ParameterTable,
        unsupported_terms: Option<SettlementParameters>,
    ) -> Result<Self> {
        Self::with_order(
            table,
            OrderParameters::from_table(table)?,
            unsupported_terms,
        )
    }

    fn with_order(
        table: &nacre_rules::ParameterTable,
        order: OrderParameters,
        unsupported_terms: Option<SettlementParameters>,
    ) -> Result<Self> {
        let terms = match unsupported_terms {
            Some(terms) => terms,
            None => SettlementParameters::from_checked_table(&table.encode_to_vec())?,
        };
        let edit = |name| order.value(4, name);
        let block = |name| order.value(6, name);
        let capacity = order.capacity();
        let limits = nacre_edit::Limits {
            payload_bytes: capacity.payload_unit,
            operations: edit("Operations"),
            uses: edit("Uses"),
            declaration_bytes: edit("DeclarationBytes"),
            cells: edit("Cells"),
            values: capacity.payload_unit / 4,
            rank: edit("Rank"),
            products: capacity.product_unit,
            structural_cells: edit("StructuralCells"),
            recipe_bytes: edit("RecipeBytes"),
            probes: edit("Probes"),
            data: edit("Data"),
            requests: edit("Requests"),
            text_bytes: edit("TextBytes"),
            locator_bytes: edit("LocatorBytes"),
            config_bytes: edit("ConfigBytes"),
            settings_bytes: edit("SettingsBytes"),
            ref_bytes: edit("RefBytes"),
            cells_per_tick: edit("CellsPerTick"),
            growth: order.growth(),
            chunks: capacity.chunk_limits(Default::default()),
            winners: block("Winners"),
            // Admission checks actual 04 Uses per opening and across the
            // selected list. The legacy declaration-lock counter is inert.
            declared_uses: u128::MAX,
            edits: 1,
            block_payload_bytes: capacity.payload_unit,
            block_products: capacity.product_unit,
            score_budget: capacity.score_unit,
            historical_job_work: 0,
        };
        limits.validate()?;
        Ok(Self {
            documents: None,
            table: table.clone(),
            order,
            terms,
            limits,
            registrations: registration_parameters(table, &terms)?,
        })
    }
}

/// Registration terms of one checked table: the 06 enrollment units, the
/// 07 fee class and the stamp bits. A policy-1 start freezes these on A.
fn registration_parameters(
    table: &nacre_rules::ParameterTable,
    terms: &SettlementParameters,
) -> Result<RegistrationParameters> {
    let capacity = nacre_rules::capacity::CapacityParameters::from_table(table);
    let value = |name| {
        table
            .value(6, name)
            .ok_or(Failure::Invalid("registration parameter"))
    };
    let bits =
        |name| u32::try_from(value(name)?).map_err(|_| Failure::Invalid("registration stamp bits"));
    Ok(RegistrationParameters {
        registrations: capacity.registrations,
        group_bytes: capacity.registration_bytes,
        record_bytes: value("CommitBytes")?,
        winners: value("Winners")?,
        maturity: terms.commitment.maturity,
        free_trial: terms.commitment.free_trial,
        commit_base: terms.commitment.base,
        commit_use: terms.commitment.per_use,
        commit_structure: terms.commitment.structure,
        stamp_bits: bits("StampBits")?,
        structure_bits: bits("StructureBits")?,
        free_bits: bits("FreeBits")?,
    })
}
struct Environment {
    scoring: Arc<scoring::backend::NodeScoring>,
    capacity_source: Arc<dyn capacity::Source>,
    store: Store,
    tokenizer: Option<Arc<Tokenizer>>,
    rules: Arc<Rules>,
    upgrade_objects: upgrade::Objects,
    recovering: bool,
    #[cfg(any(test, feature = "fixture-replay"))]
    network: nacre_codec::Network,
    #[cfg(any(test, feature = "fixture-replay"))]
    zero_model: Hash,
}

impl Environment {
    fn store_error(&self, error: nacre_store::Error) -> Failure {
        self.input_error(error.into())
    }

    fn edit_error(&self, error: nacre_edit::Error) -> Failure {
        self.input_error(error.into())
    }

    fn input_error(&self, failure: Failure) -> Failure {
        let failure = match failure {
            Failure::Io(error) => error.downcast::<Failure>().unwrap_or_else(Failure::Io),
            other => other,
        };
        match failure {
            Failure::Io(error)
                if !self.recovering && error.kind() == std::io::ErrorKind::NotFound =>
            {
                Failure::Pending
            }
            other => other,
        }
    }
}

/// An agreed opening core with the Tx version of the rules that included
/// it. The View and interrupted retirement decode it under that version.
#[derive(Clone)]
struct Opened {
    height: u64,
    index: u32,
    tx: Vec<u8>,
    tx_version: u16,
}

/// Immutable reader pin, including the actual trial state of this branch.
/// The node retains historical snapshots for old Views and evidence.
#[derive(Clone)]
pub struct Snapshot<D = Public> {
    pub release: Release,
    pub ledger: SettledLedger,
    pub receipts: Vec<Receipt>,
    history_transactions: Arc<[chain_history::Transaction]>,
    wallet_events: Arc<[nacre_ledger::WalletEvent]>,
    pub exams: ExamHistory<D>,
    pub chainwork: u128,
    pub score_work: u128,
    windows: BTreeMap<u64, Arc<Window>>,
    trial_exams: BTreeMap<u64, Arc<ExamHistory<D>>>,
    live_registrations: LiveRegistrations,
    registered: Vec<nacre_rules::admission::Registration>,
    mining_effects: Vec<nacre_ledger::MiningEffect>,
    openings: BTreeMap<Hash, Opened>,
    rules: Arc<Rules>,
    upgrades: upgrade::Book,
    catalog_stage: upgrade::CatalogStage<D>,
    pub capacity: CapacityController,
    pub delivery: Delivery,
    pub delivery_mode: nacre_rules::grants::ScoreMode,
    parent_delivery: ParentDelivery,
    /// The endpoint that reached B in `parent_delivery.job`: its height,
    /// model and value, kept and undone with the snapshot.
    job_source: capacity::maxima::Source,
    services: Vec<u128>,
    service_history: Vec<Arc<service::Point>>,
    eligibility: stable::Eligibility,
    last_structure: u64,
    writes: Vec<(u64, Arc<[nacre_edit::Binding]>)>,
    reads: Vec<(u64, Arc<[nacre_edit::Binding]>)>,
    budget: BudgetStatus,
    operation_delivery: Arc<[OperationDelivery]>,
    /// The checked origin facts of a landing at this height.
    landing: Option<Arc<safety::block::Landed>>,
}
fn attempt(net: Net, t: Trial) -> TrainingAttempt {
    TrainingAttempt {
        net,
        anchor: t.anchor,
        start: t.heights.a,
        trial: t.heights.j,
    }
}
fn exam_trial(t: Trial) -> ExamTrial {
    ExamTrial {
        anchor: t.anchor,
        start: t.heights.a,
        trial: t.heights.j,
        draw_height: t.heights.s,
    }
}

#[cfg(test)]
fn parity_section(index: usize) -> Reader<'static> {
    let raw = include_bytes!("../tests/fixtures/read-write-parity.nbe");
    let mut reader = Reader::new(raw);
    assert_eq!(nacre_codec::VarU64::decode(&mut reader).unwrap().0, 6);
    for next in 0..=index {
        let length = nacre_codec::VarU64::decode(&mut reader).unwrap().0 as usize;
        let section = reader.take(length).unwrap();
        if next == index {
            return Reader::new(section);
        }
    }
    unreachable!()
}

#[cfg(test)]
mod intake_tests {
    use super::*;

    #[test]
    fn pilot_package_staging_reports_distinct_payload_capacity() {
        let mut input = BlockInput {
            header: Vec::new(),
            payloads: (0..64u8)
                .map(|byte| (h(HashContext::EditPayload, &[byte]), vec![byte]))
                .collect(),
            body: vec![6, 0, 0, 0, 0, 0, 0],
        };
        assert_eq!(input.checked_staging_bytes().unwrap(), 71);
        input
            .payloads
            .insert(h(HashContext::EditPayload, &[64]), vec![64]);
        assert!(matches!(
            input.checked_staging_bytes(),
            Err(Failure::StagingCapacity("distinct payload count"))
        ));
    }
}
