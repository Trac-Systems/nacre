//! Offline conventional-control receipt import. The caller supplies the checked
//! launch and the independently authenticated manifest and receipt histories.
//! Training and provenance authentication belong to the independent operators.
//! Checkpoints retain their conventional model identities.

use std::io::{self, BufReader, Read};

#[cfg(windows)]
use nacre_host::windows::files::{Directory, FileIdentity, Name, ReaderShare};
#[cfg(unix)]
use std::{fs::File, os::unix::fs::MetadataExt};

use nacre_codec::Hash;
use nacre_model::{Config, Profile};
use nacre_order::node::ReadPin;
use nacre_store::{Manifest, Release, Store, validate_scored_bytes, zero_hash};
use nacre_text::{TOKENIZER_ID, Tokenizer};

const MISSING: Hash = [0; 32];
const BASIS_POINTS: u128 = 10_000;
const MAX_SPEND_GAP_BPS: u16 = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resource {
    Manifest,
    Samples,
    History,
    Files,
    Comparisons,
}

#[derive(Clone, Debug)]
pub struct Budget([u128; 5]);

impl Budget {
    /// Declaration rows and model manifest bytes, sample entries, history
    /// entries, canonical file bytes, and logical comparison work.
    pub fn new(manifest: u128, samples: u128, history: u128, files: u128, compare: u128) -> Self {
        Self([manifest, samples, history, files, compare])
    }

    pub fn remaining(&self, resource: Resource) -> u128 {
        self.0[resource as usize]
    }

    pub fn charge(&mut self, resource: Resource, count: u128, width: u128) -> Result<()> {
        let units = multiply(count, width)?;
        let remaining = &mut self.0[resource as usize];
        *remaining = remaining
            .checked_sub(units)
            .ok_or(Error::Budget(resource))?;
        Ok(())
    }
}

#[derive(Debug)]
pub enum Error {
    Busy,
    Budget(Resource),
    Overflow,
    Allocation,
    Launch(nacre_order::node::Failure),
    Invalid(&'static str),
    ManifestDrift,
    HistoryDrift { arm: usize, ordinal: usize },
    IncomparableDevice(Hash),
    MissingPrice,
    DuplicateBundledCharge(Hash),
    Store(nacre_store::Error),
    Io(std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => out.write_str("control store is busy"),
            Self::Budget(resource) => write!(out, "control import exhausted {resource:?}"),
            Self::Overflow => out.write_str("control receipt arithmetic overflow"),
            Self::Allocation => out.write_str("control import allocation failed"),
            Self::Launch(error) => error.fmt(out),
            Self::Invalid(reason) => write!(out, "invalid control receipt ({reason})"),
            Self::ManifestDrift => out.write_str("control manifest differs from the frozen review"),
            Self::HistoryDrift { arm, ordinal } => {
                write!(
                    out,
                    "control history differs at arm {arm}, receipt {ordinal}"
                )
            }
            Self::IncomparableDevice(device) => write!(out, "incomparable device {device:02x?}"),
            Self::MissingPrice => out.write_str("control receipt has missing pricing"),
            Self::DuplicateBundledCharge(device) => {
                write!(
                    out,
                    "duplicate host charge for bundled device {device:02x?}"
                )
            }
            Self::Store(error) => error.fmt(out),
            Self::Io(error) => error.fmt(out),
        }
    }
}

impl std::error::Error for Error {}

impl From<nacre_store::Error> for Error {
    fn from(error: nacre_store::Error) -> Self {
        match error {
            nacre_store::Error::Io(error) if transient(&error) => Self::Busy,
            other => Self::Store(other),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        if transient(&error) {
            Self::Busy
        } else {
            Self::Io(error)
        }
    }
}

fn transient(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
        || (cfg!(windows) && matches!(error.raw_os_error(), Some(32 | 33)))
}

type Result<T> = std::result::Result<T, Error>;

fn add(a: u128, b: u128) -> Result<u128> {
    a.checked_add(b).ok_or(Error::Overflow)
}

fn multiply(a: u128, b: u128) -> Result<u128> {
    a.checked_mul(b).ok_or(Error::Overflow)
}

fn require(condition: bool, reason: &'static str) -> Result<()> {
    condition.then_some(()).ok_or(Error::Invalid(reason))
}

/// Workspace and log IDs use a common filesystem scope identity domain.
/// The other scopes use their respective identity domains. Private input
/// IDs include off-inventory inputs, private startup material and lineage.
/// Model, optimizer and sample IDs in this list use their canonical IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Isolation<'a> {
    pub operator: Hash,
    pub principal: Hash,
    pub workspace: Hash,
    pub credentials: Hash,
    pub signing_scope: Hash,
    pub provider_account: Hash,
    pub log: Hash,
    pub private_inputs: &'a [Hash],
}

impl Isolation<'_> {
    fn scopes(&self) -> [Hash; 7] {
        [
            self.operator,
            self.principal,
            self.workspace,
            self.credentials,
            self.signing_scope,
            self.provider_account,
            self.log,
        ]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    Scheduled,
    ExamScore,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Arm<'a> {
    pub isolation: Isolation<'a>,
    pub start_model: Hash,
    /// Reviewed optimizer configuration, seed, precision and startup procedure.
    pub method: Hash,
    pub initial_optimizer_state: Hash,
    pub selection: Selection,
    pub transferred_proposals: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Exposure {
    pub tokens: u128,
    pub passes: u128,
    pub provider_calls: u128,
    pub provider_tokens: u128,
    pub provider_spend: u128,
}

impl Exposure {
    fn accumulate(&mut self, rhs: Self) -> Result<()> {
        *self = Self {
            tokens: add(self.tokens, rhs.tokens)?,
            passes: add(self.passes, rhs.passes)?,
            provider_calls: add(self.provider_calls, rhs.provider_calls)?,
            provider_tokens: add(self.provider_tokens, rhs.provider_tokens)?,
            provider_spend: add(self.provider_spend, rhs.provider_spend)?,
        };
        Ok(())
    }

    fn within(self, limit: Self) -> bool {
        self.tokens <= limit.tokens
            && self.passes <= limit.passes
            && self.provider_calls <= limit.provider_calls
            && self.provider_tokens <= limit.provider_tokens
            && self.provider_spend <= limit.provider_spend
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostPrice {
    Bundled,
    Separate(Option<u128>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevicePrice {
    pub class: Hash,
    pub per_tick: Option<u128>,
    pub host: HostPrice,
    pub attempted_ticks: u128,
}

/// All amounts use the frozen integer charge unit. The reference GPU-hour
/// price is retained as a denominator, so matching never rounds equivalents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prices<'a> {
    pub unit: Hash,
    pub reference_gpu_hour: u128,
    pub cpu_core_tick: Option<u128>,
    pub devices: &'a [DevicePrice],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunManifest<'a> {
    pub run: Hash,
    pub launch_release: Hash,
    pub tokenizer: Hash,
    pub inventory: Hash,
    pub allowed_samples: &'a [Hash],
    pub access: Hash,
    pub environment: Hash,
    pub contributor: Isolation<'a>,
    pub zero_start: Arm<'a>,
    pub ordinary_start: Arm<'a>,
    /// Independent review of reference competence, frozen before the run.
    pub reference_review: Hash,
    pub prices: Prices<'a>,
    pub time_cut_ms: u64,
    pub attempted_cpu_core_ticks: u128,
    pub attempted_exposure: Exposure,
    pub attempted_spend: u128,
    pub total_compute_cut: u128,
    pub spend_gap_bps: u16,
    /// Common arm ceilings include any scheduled continuation.
    pub end_ms: u64,
    pub exposure_ceiling: Exposure,
    pub compute_ceiling: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    pub digest: Hash,
    pub tokens: u64,
    pub passes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceUse {
    pub class: Hash,
    /// Assigned device ticks, including idle or failed allocations.
    pub ticks: u128,
    pub host_core_ticks: u128,
    pub separately_billed_host_core_ticks: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Completed,
    Failed,
    Idle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gradient {
    Zero,
    Nonzero,
    Unobserved,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture {
    pub model: Hash,
    pub gradient: Gradient,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt<'a> {
    pub ordinal: usize,
    pub run: Hash,
    pub operator: Hash,
    pub provenance: Hash,
    /// The checked positive-zero model ID identifies the frozen geometry.
    pub geometry: Hash,
    pub optimizer_before: Hash,
    pub optimizer_after: Hash,
    pub selection: Selection,
    pub transferred_proposals: bool,
    /// Interval start as an elapsed offset from the genesis release.
    pub start_ms: u64,
    pub end_ms: u64,
    pub continuation: bool,
    pub outcome: Outcome,
    pub samples: &'a [Sample],
    pub devices: &'a [DeviceUse],
    pub cpu_core_ticks: u128,
    pub provider_calls: u128,
    pub provider_tokens: u128,
    pub provider_spend: Option<u128>,
    pub steps: u64,
    pub capture: Option<Capture>,
}

/// Resolve the launch from the checked branch, including after later appends.
#[derive(Clone, Copy)]
pub struct CheckedLaunch(Release);

impl CheckedLaunch {
    pub fn from_pin<D>(pin: &ReadPin<'_, D>) -> Result<Self> {
        pin.ancestor_release(0).map(Self).map_err(Error::Launch)
    }

    pub fn release(self) -> Release {
        self.0
    }
}

/// The approved manifest is fixed before startup. The reviewer supplies the
/// complete, ordered histories after independent checkpoint freeze. Receipt
/// equality binds the ordinal, model, method state, meters and provenance.
pub struct Review<'a> {
    pub launch: CheckedLaunch,
    pub profile: Profile,
    pub tokenizer: &'a Tokenizer,
    pub manifest: &'a RunManifest<'a>,
    pub zero_history: &'a [Receipt<'a>],
    pub ordinary_history: &'a [Receipt<'a>],
    pub stores: [Option<ReviewedStore>; 2],
    /// The authenticated review covers the source and completeness of the
    /// declared private inputs, including startup material for both arms.
    pub lineage: Lineage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lineage {
    IndependentlyReviewed,
    Inconclusive,
}

/// The review binds a workspace ID to the local filesystem identity of its
/// model store root. Reopening the same store preserves this binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewedStore {
    workspace: Hash,
    origin: StoreOrigin,
}

impl ReviewedStore {
    pub fn inspect(workspace: Hash, store: &Store) -> Result<Self> {
        Ok(Self {
            workspace,
            origin: StoreOrigin::inspect(store)?,
        })
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StoreOrigin(FileIdentity);

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StoreOrigin {
    device: u64,
    inode: u64,
}

impl StoreOrigin {
    fn inspect(store: &Store) -> Result<Self> {
        let manifest = store.manifest_path(MISSING);
        let root = manifest
            .parent()
            .and_then(std::path::Path::parent)
            .ok_or(Error::Invalid("control store root"))?;
        #[cfg(unix)]
        {
            let stat = root.metadata()?;
            require(stat.is_dir(), "control store root")?;
            Ok(Self {
                device: stat.dev(),
                inode: stat.ino(),
            })
        }
        #[cfg(windows)]
        {
            Ok(Self(Directory::open_private(root)?.identity()))
        }
    }

    fn observe(store: &Store) -> Result<Option<Self>> {
        match Self::inspect(store) {
            Err(Error::Busy) => Err(Error::Busy),
            result => Ok(result.ok()),
        }
    }
}

pub struct Import<'a> {
    pub manifest: &'a RunManifest<'a>,
    pub zero: ArmImport<'a>,
    pub ordinary: ArmImport<'a>,
}

pub struct ArmImport<'a> {
    pub store: &'a Store,
    pub receipts: &'a [Receipt<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub ordinal: usize,
    pub model: Hash,
    pub elapsed_ms: u64,
    pub continuation_ms: u64,
    pub failed_ms: u64,
    pub idle_ms: u64,
    pub failed_intervals: u128,
    pub steps: u128,
    pub cpu_core_ticks: u128,
    pub exposure: Exposure,
    pub spend: u128,
    pub unchanged_from_previous: bool,
    pub unchanged_from_start: bool,
    pub gradient: Gradient,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cut {
    Matched(Checkpoint),
    NoEligibleCheckpoint,
    BelowSpendFloor { last: Checkpoint, floor: u128 },
}

#[derive(Debug, Eq, PartialEq)]
pub struct Matches {
    pub time: Cut,
    pub attempted_training: Cut,
    pub total_compute: Cut,
    pub checkpoints: Vec<Checkpoint>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Controls {
    pub run: Hash,
    pub launch_release: Hash,
    pub ordinary_origin: Hash,
    pub reference_review: Hash,
    pub lineage: Lineage,
    pub zero_start: Matches,
    pub ordinary_start: Matches,
    pub charge_unit: Hash,
    pub reference_gpu_hour: u128,
}

pub fn import(review: &Review<'_>, input: &Import<'_>, budget: &mut Budget) -> Result<Controls> {
    let run = review.manifest;
    admit_manifest(run, budget)?;
    admit_manifest(input.manifest, budget)?;
    if input.manifest != run {
        return Err(Error::ManifestDrift);
    }
    validate_manifest(run, review, budget)?;
    let origins = [
        StoreOrigin::observe(input.zero.store)?,
        StoreOrigin::observe(input.ordinary.store)?,
    ];
    let lineage = check_store_origins(review, origins)?;

    let config = match review.profile {
        Profile::Nacre => Config::nacre(),
        Profile::NacreTiny => Config::nacre_tiny(),
    };
    let stats = Manifest::layout_stats(&config)?;
    budget.charge(Resource::Manifest, stats.encoded_bytes, 1)?;
    let layout = Manifest::zero(config)?;
    require(
        review.launch.release().point.model == layout.model_hash()
            && run.zero_start.start_model == layout.model_hash(),
        "positive-zero launch model",
    )?;
    require(
        run.ordinary_start.start_model != layout.model_hash(),
        "ordinary reference startup",
    )?;
    let zero_start = replay(
        run,
        &run.zero_start,
        review.zero_history,
        &input.zero,
        &layout,
        budget,
    )?;
    let ordinary_start = replay(
        run,
        &run.ordinary_start,
        review.ordinary_history,
        &input.ordinary,
        &layout,
        budget,
    )?;
    let after = [
        StoreOrigin::observe(input.zero.store)?,
        StoreOrigin::observe(input.ordinary.store)?,
    ];
    require(
        after == origins,
        "control store origin changed during import",
    )?;
    Ok(Controls {
        run: run.run,
        launch_release: run.launch_release,
        ordinary_origin: run.ordinary_start.start_model,
        reference_review: run.reference_review,
        lineage,
        zero_start,
        ordinary_start,
        charge_unit: run.prices.unit,
        reference_gpu_hour: run.prices.reference_gpu_hour,
    })
}

fn check_store_origins(review: &Review<'_>, origins: [Option<StoreOrigin>; 2]) -> Result<Lineage> {
    if let [Some(zero), Some(ordinary)] = origins {
        require(zero != ordinary, "shared control store")?;
    }
    let mut lineage = review.lineage;
    for ((arm, reviewed), origin) in [review.manifest.zero_start, review.manifest.ordinary_start]
        .into_iter()
        .zip(review.stores)
        .zip(origins)
    {
        if let Some(reviewed) = reviewed {
            require(
                reviewed.workspace == arm.isolation.workspace,
                "reviewed store workspace",
            )?;
            if let Some(origin) = origin {
                require(reviewed.origin == origin, "control store origin")?;
                continue;
            }
        }
        lineage = Lineage::Inconclusive;
    }
    Ok(lineage)
}

fn admit_manifest(run: &RunManifest<'_>, budget: &mut Budget) -> Result<()> {
    budget.charge(Resource::Manifest, 1, 1)?;
    for count in [
        run.allowed_samples.len(),
        run.prices.devices.len(),
        run.contributor.private_inputs.len(),
        run.zero_start.isolation.private_inputs.len(),
        run.ordinary_start.isolation.private_inputs.len(),
    ] {
        budget.charge(Resource::Manifest, count as u128, 1)?;
    }
    Ok(())
}

fn validate_manifest(
    run: &RunManifest<'_>,
    review: &Review<'_>,
    budget: &mut Budget,
) -> Result<()> {
    let launch = review.launch.release();
    require(
        launch.point.height == 0 && launch.fork == 0 && run.launch_release == launch.id(),
        "checked genesis release",
    )?;
    require(
        run.tokenizer == TOKENIZER_ID && review.tokenizer.id() == run.tokenizer,
        "tokenizer profile 0",
    )?;
    require(
        ![
            run.run,
            run.inventory,
            run.access,
            run.environment,
            run.reference_review,
        ]
        .contains(&MISSING),
        "manifest provenance",
    )?;
    require(run.spend_gap_bps <= MAX_SPEND_GAP_BPS, "spend tolerance")?;
    require(
        run.time_cut_ms <= run.end_ms
            && run.total_compute_cut <= run.compute_ceiling
            && run.attempted_spend <= run.compute_ceiling
            && run.attempted_exposure.within(run.exposure_ceiling),
        "inconsistent run allowances",
    )?;
    if run.prices.unit == MISSING
        || run.prices.reference_gpu_hour == 0
        || run.prices.cpu_core_tick.is_none()
    {
        return Err(Error::MissingPrice);
    }
    let mut previous = MISSING;
    for price in run.prices.devices {
        require(previous < price.class, "device price order")?;
        if price.per_tick.is_none() || price.host == HostPrice::Separate(None) {
            return Err(Error::MissingPrice);
        }
        previous = price.class;
    }
    for arm in [run.zero_start, run.ordinary_start] {
        require(
            ![arm.method, arm.start_model, arm.initial_optimizer_state].contains(&MISSING),
            "startup provenance",
        )?;
        require(
            arm.selection == Selection::Scheduled,
            "selection by exam score",
        )?;
        require(!arm.transferred_proposals, "transferred proposals")?;
    }
    check_sorted(run.allowed_samples)?;
    let [contributor, zero, ordinary] = [
        run.contributor,
        run.zero_start.isolation,
        run.ordinary_start.isolation,
    ];
    for party in [contributor, zero, ordinary] {
        require(!party.scopes().contains(&MISSING), "isolation provenance")?;
        check_sorted(party.private_inputs)?;
    }
    for (a, b) in [
        (contributor, zero),
        (contributor, ordinary),
        (zero, ordinary),
    ] {
        require(
            a.scopes().into_iter().zip(b.scopes()).all(|(a, b)| a != b)
                && a.workspace != b.log
                && a.log != b.workspace,
            "shared operator or access scope",
        )?;
        disjoint(a.private_inputs, b.private_inputs, budget)?;
    }
    for party in [contributor, zero, ordinary] {
        disjoint(party.private_inputs, run.allowed_samples, budget)?;
    }
    // Both arms can use the checked public zero model.
    let ordinary_model = [run.ordinary_start.start_model];
    for party in [contributor, zero] {
        disjoint(party.private_inputs, &ordinary_model, budget)?;
    }
    check_optimizer(
        run.zero_start.initial_optimizer_state,
        [contributor, ordinary],
        budget,
    )?;
    check_optimizer(
        run.ordinary_start.initial_optimizer_state,
        [contributor, zero],
        budget,
    )?;
    Ok(())
}

fn check_sorted(ids: &[Hash]) -> Result<()> {
    require(
        ids.first() != Some(&MISSING) && ids.windows(2).all(|pair| pair[0] < pair[1]),
        "missing or unordered inventory or private input",
    )
}

fn disjoint(mut a: &[Hash], mut b: &[Hash], budget: &mut Budget) -> Result<()> {
    while let (Some((first, tail_a)), Some((second, tail_b))) = (a.split_first(), b.split_first()) {
        budget.charge(Resource::Comparisons, 1, 1)?;
        match first.cmp(second) {
            std::cmp::Ordering::Less => a = tail_a,
            std::cmp::Ordering::Greater => b = tail_b,
            std::cmp::Ordering::Equal => return Err(Error::Invalid("shared private input")),
        }
    }
    Ok(())
}

fn check_optimizer(optimizer: Hash, others: [Isolation<'_>; 2], budget: &mut Budget) -> Result<()> {
    for party in others {
        let mut ids = party.private_inputs;
        while !ids.is_empty() {
            let middle = ids.len() / 2;
            budget.charge(Resource::Comparisons, 1, 1)?;
            match optimizer.cmp(&ids[middle]) {
                std::cmp::Ordering::Less => ids = &ids[..middle],
                std::cmp::Ordering::Greater => ids = &ids[middle + 1..],
                std::cmp::Ordering::Equal => return Err(Error::Invalid("shared private input")),
            }
        }
    }
    Ok(())
}

fn replay(
    run: &RunManifest<'_>,
    arm: &Arm<'_>,
    reviewed: &[Receipt<'_>],
    input: &ArmImport<'_>,
    layout: &Manifest,
    budget: &mut Budget,
) -> Result<Matches> {
    budget.charge(Resource::History, reviewed.len() as u128, 1)?;
    budget.charge(Resource::History, input.receipts.len() as u128, 1)?;
    let arm_index = usize::from(arm.start_model != layout.model_hash());
    let other = if arm_index == 0 {
        run.ordinary_start
    } else {
        run.zero_start
    };
    let drift = |ordinal| Error::HistoryDrift {
        arm: arm_index,
        ordinal,
    };
    // Index by reviewed ordinal. This is linear even for reverse delivery and
    // rejects gaps, truncation and duplicates before any checkpoint file opens.
    if input.receipts.len() != reviewed.len() {
        return Err(drift(input.receipts.len().min(reviewed.len())));
    }
    let mut ordered = Vec::new();
    ordered
        .try_reserve_exact(reviewed.len())
        .map_err(|_| Error::Allocation)?;
    ordered.resize(reviewed.len(), None);
    for receipt in input.receipts {
        let entry = ordered
            .get_mut(receipt.ordinal)
            .ok_or_else(|| drift(receipt.ordinal))?;
        if entry.replace(receipt).is_some() {
            return Err(drift(receipt.ordinal));
        }
    }

    // Ordinary initialization is independently checked even for an empty
    // history. The zero-start model is the canonical synthesized launch.
    if arm_index != 0 {
        verify_model(input.store, layout, arm.start_model, budget)?;
    }
    let mut devices = Vec::new();
    devices
        .try_reserve_exact(run.prices.devices.len())
        .map_err(|_| Error::Allocation)?;
    devices.resize(run.prices.devices.len(), 0);
    let mut meter = Meter {
        devices,
        ..Meter::default()
    };
    let mut elapsed = 0;
    let mut continuation_start = None;
    let mut prior = arm.start_model;
    let mut optimizer = arm.initial_optimizer_state;
    let mut checkpoints = Vec::new();
    let mut time = None;
    let mut attempted = None;
    let mut total = None;

    for (ordinal, (receipt, expected)) in ordered.into_iter().zip(reviewed).enumerate() {
        let receipt = receipt.ok_or_else(|| drift(ordinal))?;
        // Admit the variable portions before comparing the reviewed records.
        budget.charge(Resource::Samples, receipt.samples.len() as u128, 1)?;
        budget.charge(Resource::Comparisons, receipt.devices.len() as u128, 1)?;
        if receipt != expected || expected.ordinal != ordinal {
            return Err(drift(ordinal));
        }
        require(
            receipt.run == run.run
                && receipt.operator == arm.isolation.operator
                && receipt.provenance != MISSING
                && receipt.optimizer_before == optimizer
                && receipt.optimizer_after != MISSING,
            "receipt provenance or optimizer continuity",
        )?;
        // The manifest already checked the first receipt's startup state.
        if ordinal != 0 {
            check_optimizer(
                receipt.optimizer_before,
                [run.contributor, other.isolation],
                budget,
            )?;
        }
        require(receipt.geometry == layout.model_hash(), "receipt layout")?;
        require(
            receipt.selection == Selection::Scheduled,
            "selection by exam score",
        )?;
        require(!receipt.transferred_proposals, "transferred proposals")?;
        require(
            elapsed <= receipt.start_ms
                && receipt.start_ms <= receipt.end_ms
                && receipt.end_ms <= run.end_ms,
            "receipt interval",
        )?;
        require(
            receipt.continuation || continuation_start.is_none(),
            "receipt after continuation",
        )?;
        if receipt.continuation {
            require(
                receipt.start_ms >= run.time_cut_ms,
                "continuation before time cut",
            )?;
            continuation_start.get_or_insert(receipt.start_ms);
        }
        elapsed = receipt.end_ms;
        optimizer = receipt.optimizer_after;
        meter.record(run, receipt, budget)?;
        if let Some(capture) = receipt.capture {
            require(
                receipt.outcome == Outcome::Completed,
                "checkpoint from failed or idle interval",
            )?;
            // A repeated model is still checked when read on a new reopen.
            if capture.model != layout.model_hash() {
                verify_model(input.store, layout, capture.model, budget)?;
            }
            let point = Checkpoint {
                ordinal,
                model: capture.model,
                elapsed_ms: elapsed,
                continuation_ms: continuation_start.map_or(0, |start| elapsed - start),
                failed_ms: meter.failed_ms,
                idle_ms: meter.idle_ms,
                failed_intervals: meter.failed_intervals,
                steps: meter.steps,
                cpu_core_ticks: meter.cpu,
                exposure: meter.exposure,
                spend: meter.spend,
                unchanged_from_previous: prior == capture.model,
                unchanged_from_start: arm.start_model == capture.model,
                gradient: capture.gradient,
            };
            prior = capture.model;
            budget.charge(Resource::Comparisons, 3, 1)?;
            if elapsed <= run.time_cut_ms && !receipt.continuation {
                time = Some(point);
            }
            budget.charge(Resource::Comparisons, meter.devices.len() as u128, 1)?;
            if meter.within_attempted(run) {
                attempted = Some(point);
            }
            if meter.spend <= run.total_compute_cut {
                total = Some(point);
            }
            checkpoints.try_reserve(1).map_err(|_| Error::Allocation)?;
            checkpoints.push(point);
        }
    }

    Ok(Matches {
        time: time.map_or(Cut::NoEligibleCheckpoint, Cut::Matched),
        attempted_training: priced_cut(attempted, run.attempted_spend, run.spend_gap_bps),
        total_compute: priced_cut(total, run.total_compute_cut, run.spend_gap_bps),
        checkpoints,
    })
}

fn priced_cut(point: Option<Checkpoint>, allowance: u128, gap_bps: u16) -> Cut {
    // Splitting the product keeps the floor exact even with a u128 allowance.
    let gap = u128::from(gap_bps);
    let floor = allowance
        - (allowance / BASIS_POINTS * gap + allowance % BASIS_POINTS * gap / BASIS_POINTS);
    match point {
        Some(last) if last.spend < floor => Cut::BelowSpendFloor { last, floor },
        Some(last) => Cut::Matched(last),
        None => Cut::NoEligibleCheckpoint,
    }
}

#[derive(Default)]
struct Meter {
    devices: Vec<u128>,
    cpu: u128,
    exposure: Exposure,
    spend: u128,
    failed_ms: u64,
    idle_ms: u64,
    failed_intervals: u128,
    steps: u128,
}

impl Meter {
    fn record(
        &mut self,
        run: &RunManifest<'_>,
        receipt: &Receipt<'_>,
        budget: &mut Budget,
    ) -> Result<()> {
        let mut exposure = Exposure {
            provider_calls: receipt.provider_calls,
            provider_tokens: receipt.provider_tokens,
            provider_spend: receipt.provider_spend.ok_or(Error::MissingPrice)?,
            ..Exposure::default()
        };
        let duration = receipt.end_ms - receipt.start_ms;
        match receipt.outcome {
            Outcome::Completed => {}
            Outcome::Failed => {
                self.failed_ms = self
                    .failed_ms
                    .checked_add(duration)
                    .ok_or(Error::Overflow)?;
                self.failed_intervals = add(self.failed_intervals, 1)?;
            }
            Outcome::Idle => {
                self.idle_ms = self.idle_ms.checked_add(duration).ok_or(Error::Overflow)?;
                require(
                    receipt.samples.is_empty()
                        && receipt.steps == 0
                        && receipt.optimizer_before == receipt.optimizer_after,
                    "training in idle interval",
                )?;
            }
        }
        self.steps = add(self.steps, u128::from(receipt.steps))?;
        for sample in receipt.samples {
            // slice::binary_search performs at most this many comparisons.
            let lookups = usize::BITS - run.allowed_samples.len().leading_zeros() + 1;
            budget.charge(Resource::Comparisons, u128::from(lookups), 1)?;
            require(
                sample.tokens > 0
                    && sample.passes > 0
                    && run.allowed_samples.binary_search(&sample.digest).is_ok(),
                "sample access or usage",
            )?;
            exposure.tokens = add(exposure.tokens, u128::from(sample.tokens))?;
            exposure.passes = add(exposure.passes, u128::from(sample.passes))?;
        }
        self.exposure.accumulate(exposure)?;
        self.cpu = add(self.cpu, receipt.cpu_core_ticks)?;
        self.spend = add(self.spend, exposure.provider_spend)?;
        self.spend = add(
            self.spend,
            multiply(
                receipt.cpu_core_ticks,
                run.prices.cpu_core_tick.ok_or(Error::MissingPrice)?,
            )?,
        )?;

        let prices = run.prices.devices;
        let meters = receipt.devices;
        if prices.len() != meters.len() {
            let at = prices.len().min(meters.len());
            return Err(Error::IncomparableDevice(
                meters
                    .get(at)
                    .map_or_else(|| prices[at].class, |meter| meter.class),
            ));
        }
        budget.charge(Resource::Comparisons, meters.len() as u128, 1)?;
        for ((used, price), device) in self.devices.iter_mut().zip(prices).zip(meters) {
            if price.class != device.class {
                return Err(Error::IncomparableDevice(device.class));
            }
            *used = add(*used, device.ticks)?;
            self.cpu = add(self.cpu, device.host_core_ticks)?;
            self.spend = add(
                self.spend,
                multiply(device.ticks, price.per_tick.ok_or(Error::MissingPrice)?)?,
            )?;
            match price.host {
                HostPrice::Bundled => {
                    if device.separately_billed_host_core_ticks != 0 {
                        return Err(Error::DuplicateBundledCharge(device.class));
                    }
                }
                HostPrice::Separate(rate) => {
                    require(
                        device.host_core_ticks == device.separately_billed_host_core_ticks,
                        "incomplete host billing",
                    )?;
                    self.spend = add(
                        self.spend,
                        multiply(device.host_core_ticks, rate.ok_or(Error::MissingPrice)?)?,
                    )?;
                }
            }
        }
        require(
            self.spend <= run.compute_ceiling && self.exposure.within(run.exposure_ceiling),
            "arm allowance exceeded",
        )
    }

    fn within_attempted(&self, run: &RunManifest<'_>) -> bool {
        self.cpu <= run.attempted_cpu_core_ticks
            && self.exposure.within(run.attempted_exposure)
            && self.spend <= run.attempted_spend
            && self
                .devices
                .iter()
                .zip(run.prices.devices)
                .all(|(used, price)| *used <= price.attempted_ticks)
    }
}

fn verify_model(store: &Store, layout: &Manifest, model: Hash, budget: &mut Budget) -> Result<()> {
    require(model != MISSING, "missing checkpoint model ID")?;
    let size = layout.stats().encoded_bytes;
    budget.charge(Resource::Manifest, size, 1)?;
    budget.charge(Resource::Files, size, 1)?;
    let manifest = read_checkpoint(store, layout, model, size)?;
    require(manifest.config() == layout.config(), "checkpoint layout")?;
    require(
        manifest.model_hash() == model,
        "substituted checkpoint model",
    )?;
    budget.charge(Resource::Comparisons, manifest.fields().len() as u128, 1)?;
    for (&digest, &elements) in manifest.fields() {
        if digest != zero_hash(elements)? {
            budget.charge(Resource::Files, elements as u128, 4)?;
            validate_scored_bytes(&store.read_field(digest, elements)?)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_checkpoint(store: &Store, layout: &Manifest, model: Hash, size: u128) -> Result<Manifest> {
    // The fixed geometry supplies an exact size before the parser can allocate.
    // Open once and bound reads on that handle, even if the file grows.
    let fd = rustix::fs::open(
        store.manifest_path(model),
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    require(
        meta.is_file() && u128::from(meta.len()) == size,
        "checkpoint layout or file length",
    )?;
    let reader = BufReader::new((&file).take(meta.len()));
    let manifest = Manifest::read_sized_at_format(reader, size, layout.format())?;
    require(
        file.metadata()?.len() == meta.len(),
        "checkpoint file changed length",
    )?;
    Ok(manifest)
}

#[cfg(windows)]
fn read_checkpoint(store: &Store, layout: &Manifest, model: Hash, size: u128) -> Result<Manifest> {
    let path = store.manifest_path(model);
    let parent = Directory::open_private(path.parent().ok_or(Error::Invalid("checkpoint path"))?)?;
    let name = Name::native(path.file_name().ok_or(Error::Invalid("checkpoint path"))?)?;
    let file = parent.open_read(&name, ReaderShare::Pinned)?;
    let before = file.stamp()?;
    require(
        u128::from(before.length) == size,
        "checkpoint layout or file length",
    )?;
    struct PinnedReader<'a> {
        file: &'a nacre_host::windows::files::PinnedFile,
        end: u64,
        offset: u64,
    }

    impl Read for PinnedReader<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let count = (bytes.len() as u64).min(self.end - self.offset) as usize;
            self.file
                .io()
                .read_exact_at(self.offset, &mut bytes[..count])?;
            self.offset += count as u64;
            Ok(count)
        }
    }

    let read = PinnedReader {
        file: &file,
        end: before.length,
        offset: 0,
    };
    let manifest = Manifest::read_sized_at_format(BufReader::new(read), size, layout.format())?;
    require(
        file.stamp()? == before && parent.verify_name(&name, file.identity())? == before,
        "checkpoint file changed during import",
    )?;
    Ok(manifest)
}
