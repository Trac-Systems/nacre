//! Local capacity accounting. A report contains logical file sizes and working
//! memory estimates. Admission uses headroom, excluding already resident data.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};

use nacre_codec::{Decode, Hash};
pub use nacre_store::{FilesystemCapacity, Headroom, SharedCapacity};
use nacre_store::{Manifest, Store};

use super::retained::RetainedInputs;
use super::{Failure, Result, archive};
use crate::HeaderEnvelope;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Category {
    CanonicalModel,
    CacheAndScales,
    LivePools,
    StagedPools,
    Ledger,
    PermanentFacts,
    Lookback,
    WorkHistory,
    Seals,
    Novelty,
    HistoricalViews,
    DisputeInputs,
    ItemChecks,
    Migration,
    Staging,
    Serving,
    Export,
    Other,
}

impl Category {
    pub const ALL: [Self; 18] = [
        Self::CanonicalModel,
        Self::CacheAndScales,
        Self::LivePools,
        Self::StagedPools,
        Self::Ledger,
        Self::PermanentFacts,
        Self::Lookback,
        Self::WorkHistory,
        Self::Seals,
        Self::Novelty,
        Self::HistoricalViews,
        Self::DisputeInputs,
        Self::ItemChecks,
        Self::Migration,
        Self::Staging,
        Self::Serving,
        Self::Export,
        Self::Other,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::CanonicalModel => "canonical-model",
            Self::CacheAndScales => "cache-and-scales",
            Self::LivePools => "live-pools",
            Self::StagedPools => "staged-pools",
            Self::Ledger => "ledger",
            Self::PermanentFacts => "permanent-facts",
            Self::Lookback => "lookback",
            Self::WorkHistory => "work-history",
            Self::Seals => "seals",
            Self::Novelty => "novelty",
            Self::HistoricalViews => "historical-views",
            Self::DisputeInputs => "dispute-inputs",
            Self::ItemChecks => "item-checks",
            Self::Migration => "migration",
            Self::Staging => "staging",
            Self::Serving => "serving",
            Self::Export => "export",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bytes {
    pub current_disk: u128,
    pub additional_disk: u128,
    pub retained_memory: u128,
    pub additional_memory: u128,
    /// Logical content bytes, which may share storage or be virtual zeros.
    pub logical: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filesystem {
    pub id: String,
    pub path: PathBuf,
    pub current: u128,
    pub peak: u128,
    pub additional: u128,
    pub allocated_current: Option<u128>,
    pub required: u128,
    pub available: Option<u128>,
    pub shortfall: Option<u128>,
    pub required_files: u128,
    pub available_files: Option<u128>,
    pub file_shortfall: Option<u128>,
    constraints_known: bool,
}

impl Filesystem {
    /// A byte-only row from a source without allocation units or file slots.
    pub fn bytes_only(
        path: PathBuf,
        current: u128,
        additional: u128,
        allocated_current: Option<u128>,
        required: u128,
        available: Option<u128>,
    ) -> Self {
        Self {
            id: "unknown-volume".into(),
            path,
            current,
            peak: current.saturating_add(additional),
            additional,
            allocated_current,
            required,
            available,
            shortfall: available.map(|bytes| required.saturating_sub(bytes)),
            required_files: 0,
            available_files: None,
            file_shortfall: None,
            constraints_known: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub categories: BTreeMap<Category, Bytes>,
    pub filesystems: Vec<Filesystem>,
    pub retained_memory: u128,
    pub additional_memory: u128,
    pub available_memory: Option<u128>,
    pub memory_shortfall: Option<u128>,
    pub inventory_complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fit {
    Fits,
    Short,
    Unknown,
}

impl Fit {
    pub fn name(self) -> &'static str {
        match self {
            Self::Fits => "fits",
            Self::Short => "would-not-fit",
            Self::Unknown => "unknown",
        }
    }
}

#[cfg(any(not(windows), test))]
pub(super) fn unmeasured_disk(path: &Path, bytes: u64) -> Failure {
    let bytes = u128::from(bytes);
    Failure::CapacityPending(Box::new(Report {
        categories: BTreeMap::new(),
        filesystems: vec![Filesystem {
            id: fs::metadata(path).map_or_else(
                |_| "unknown-volume".into(),
                |meta| nacre_store::volume_id(&meta),
            ),
            path: path.to_owned(),
            current: 0,
            peak: bytes,
            additional: bytes,
            allocated_current: None,
            required: bytes,
            available: None,
            shortfall: None,
            required_files: 0,
            available_files: None,
            file_shortfall: None,
            constraints_known: false,
        }],
        retained_memory: 0,
        additional_memory: 0,
        available_memory: None,
        memory_shortfall: None,
        inventory_complete: true,
    }))
}

impl Report {
    pub fn has_headroom_measurements(&self) -> bool {
        self.available_memory.is_some() && self.filesystems.iter().all(|fs| fs.available.is_some())
    }

    pub fn fit(&self) -> Fit {
        if self.memory_shortfall.is_some_and(|n| n > 0)
            || self.filesystems.iter().any(|fs| {
                fs.shortfall.is_some_and(|n| n > 0) || fs.file_shortfall.is_some_and(|n| n > 0)
            })
        {
            Fit::Short
        } else if !self.inventory_complete
            || self.available_memory.is_none()
            || self.filesystems.iter().any(|fs| {
                (fs.required > 0 && fs.available.is_none())
                    || (fs.required_files > 0 && fs.available_files.is_none())
                    || ((fs.required > 0 || fs.required_files > 0) && !fs.constraints_known)
            })
        {
            Fit::Unknown
        } else {
            Fit::Fits
        }
    }

    pub fn check(&self) -> Result<()> {
        if self.fit() == Fit::Fits {
            Ok(())
        } else {
            Err(Failure::CapacityPending(Box::new(self.clone())))
        }
    }

    pub fn admit(self) -> Result<()> {
        match self.fit() {
            Fit::Fits => Ok(()),
            _ => Err(Failure::CapacityPending(Box::new(self))),
        }
    }
}

/// The probe reports available headroom. A missing measurement is `None`.
/// Startup uses the fallible methods to distinguish I/O errors from an
/// absent measurement. The filesystem probe receives an existing path.
pub trait Source: Send + Sync {
    fn disk(&self, path: &Path) -> Option<u128>;
    fn memory(&self) -> Option<u128>;

    /// Light work memory already charged in this process, including setup
    /// and teardown. Headroom is measured with those bytes already held.
    fn held_work_memory(&self) -> Option<u128> {
        None
    }

    fn try_disk(&self, path: &Path) -> io::Result<Option<u128>> {
        Ok(self.disk(path))
    }

    fn try_memory(&self) -> io::Result<Option<u128>> {
        Ok(self.memory())
    }

    /// Byte-only sources keep their `disk` headroom while allocation units,
    /// file slots and mount scopes come from the host measurement.
    fn filesystem(&self, path: &Path) -> Option<FilesystemCapacity> {
        let mut measured = host_filesystem(path).ok().flatten()?;
        measured.available.bytes = self.disk(path);
        Some(measured)
    }

    /// Planning reads this. A denied byte probe stays an error; the host
    /// overrides it to keep filesystem errors too.
    fn try_filesystem(&self, path: &Path) -> io::Result<Option<FilesystemCapacity>> {
        self.try_disk(path)?;
        Ok(self.filesystem(path))
    }
}

#[cfg(windows)]
fn host_filesystem(path: &Path) -> io::Result<Option<FilesystemCapacity>> {
    use nacre_host::windows::{capacity::DiskBudget, files::Directory};
    let directory = if fs::metadata(path)?.is_dir() {
        path
    } else {
        path.parent().ok_or(io::ErrorKind::InvalidInput)?
    };
    let directory = Directory::open(directory)?;
    let volume = format!("vol-{:x}", directory.identity().volume_serial);
    let disk = DiskBudget::new(directory.handle().try_clone_to_owned()?)?.measure()?;
    // NTFS and ReFS grow their file tables. Only bytes limit new files.
    Ok(Some(FilesystemCapacity {
        mount: volume.clone(),
        volume,
        allocation_unit: Some(disk.allocation_unit),
        available: Headroom {
            bytes: Some(u128::from(disk.available_bytes)),
            files: Some(u128::MAX),
        },
        quota: None,
        pool: None,
    }))
}

#[cfg(not(windows))]
fn host_filesystem(path: &Path) -> io::Result<Option<FilesystemCapacity>> {
    match nacre_store::filesystem_capacity(path) {
        Ok(measured) => Ok(measured),
        Err(nacre_store::Error::Io(error)) => Err(error),
        Err(error) => Err(io::Error::other(error)),
    }
}

pub(super) fn check_planning_memory(required: u128, available: Option<u128>) -> Result<()> {
    if required == 0 || available.is_some_and(|available| available >= required) {
        return Ok(());
    }
    let mut plan = Plan::default();
    plan.category(Category::Staging).additional_memory = required;
    Err(Failure::CapacityPending(Box::new(
        plan.report_with_memory(&Host, available)?,
    )))
}

pub(super) fn report_workspace() -> u128 {
    // Report rows and the filesystem measurement can coexist with a writer
    // or a retained input. Allow for partially occupied map nodes.
    Category::ALL.len() as u128 * (4 * size_of::<(Category, Bytes)>() + 64) as u128
        + 2 * super::archive::RECORD_BUFFER_BYTES as u128
}

/// A single sample shared by overlapping planning and replay allocations.
#[derive(Clone, Copy)]
pub(super) struct MemoryAllowance {
    available: Option<u128>,
    reserved: u128,
}

impl MemoryAllowance {
    /// One error-preserving sample per operation. Light work memory
    /// this process already holds is outside the measured headroom.
    pub fn sample(source: &dyn Source) -> Result<Self> {
        Ok(Self::new(source.try_memory()?))
    }

    pub fn new(available: Option<u128>) -> Self {
        Self {
            available,
            reserved: 0,
        }
    }

    pub fn check(self, bytes: u128) -> Result<()> {
        check_planning_memory(self.reserved.saturating_add(bytes), self.available)
    }

    /// The caller keeps this narrower allowance only while its buffers live.
    pub fn reserve(self, bytes: u128) -> Result<Self> {
        self.check(bytes)?;
        Ok(Self {
            reserved: self.reserved.saturating_add(bytes),
            ..self
        })
    }

    /// Name the reservation where its row, job or scorer becomes live.
    pub fn reserve_scoring(
        self,
        _phase: super::policy1::panel_memory::ScoreReservation,
        bytes: u128,
    ) -> Result<Self> {
        #[cfg(test)]
        let bytes = super::policy1::panel_memory::reservations::requested(_phase, bytes);
        let held = self.reserve(bytes)?;
        #[cfg(test)]
        super::policy1::panel_memory::reservations::record(_phase, bytes);
        Ok(held)
    }

    pub fn reserved_bytes(self) -> u128 {
        self.reserved
    }

    pub fn remaining(self) -> Option<u128> {
        self.available
            .map(|bytes| bytes.saturating_sub(self.reserved))
    }
}

pub struct Host;

impl Host {
    /// Sample available memory while preserving errors from the host reader.
    pub fn sample_memory() -> io::Result<Option<u128>> {
        available_memory()
    }
}

impl Source for Host {
    fn disk(&self, path: &Path) -> Option<u128> {
        self.try_disk(path).unwrap_or_default()
    }

    fn memory(&self) -> Option<u128> {
        self.try_memory().unwrap_or_default()
    }

    fn held_work_memory(&self) -> Option<u128> {
        nacre_rules::work_light_charged_bytes().map(u128::from)
    }

    fn try_disk(&self, path: &Path) -> io::Result<Option<u128>> {
        match nacre_store::available_disk_bytes(path) {
            Ok(available) => Ok(available),
            Err(nacre_store::Error::Io(error)) => Err(error),
            Err(error) => Err(io::Error::other(error)),
        }
    }

    fn try_memory(&self) -> io::Result<Option<u128>> {
        Self::sample_memory()
    }

    fn filesystem(&self, path: &Path) -> Option<FilesystemCapacity> {
        host_filesystem(path).ok().flatten()
    }

    fn try_filesystem(&self, path: &Path) -> io::Result<Option<FilesystemCapacity>> {
        host_filesystem(path)
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn memory_source<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(sample) => Ok(Some(sample)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn available_memory() -> io::Result<Option<u128>> {
    match nacre_host::available_memory() {
        Ok(bytes) => Ok(Some(u128::from(bytes))),
        Err(error) if error.kind() == io::ErrorKind::Unsupported => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn available_memory() -> io::Result<Option<u128>> {
    let host = memory_source(nacre_host::available_memory())?.map(u128::from);
    // The cgroup and address-space reader leaves unresolved controllers
    // unknown. Both measurements bound the same process.
    #[cfg(target_os = "linux")]
    let host = host
        .zip(host_capacity::available_memory())
        .map(|(host, limits)| host.min(limits));
    Ok(host)
}

// The cgroup parser reads Linux `/`-rooted paths, so its tests stay on Unix:
// a Windows `Path` has no drive prefix for `/root/job` and calls it relative.
#[cfg(any(target_os = "linux", all(test, unix)))]
#[path = "host_capacity.rs"]
mod host_capacity;

#[cfg(target_os = "macos")]
fn available_memory() -> io::Result<Option<u128>> {
    match memory_source(nacre_host::available_memory())? {
        Some(bytes) => Ok(Some(u128::from(bytes))),
        None => macos_available_memory(|path, args| {
            std::process::Command::new(path).args(args).output()
        }),
    }
}

#[cfg(target_os = "macos")]
fn macos_available_memory(
    mut run: impl FnMut(&str, &[&str]) -> io::Result<std::process::Output>,
) -> io::Result<Option<u128>> {
    let output = memory_source(run("/usr/bin/memory_pressure", &["-Q"]))?;
    if let Some(available) = output
        .filter(|output| output.status.success())
        .and_then(|output| macos_pressure_bytes(&output.stdout))
    {
        return Ok(Some(available));
    }
    let output = memory_source(run("/usr/bin/vm_stat", &[]))?;
    Ok(output
        .filter(|output| output.status.success())
        .and_then(|output| macos_vm_stat(&output.stdout)))
}

#[cfg(target_os = "macos")]
fn macos_vm_stat(raw: &[u8]) -> Option<u128> {
    let raw = std::str::from_utf8(raw).ok()?;
    let page = raw
        .lines()
        .next()?
        .split("page size of ")
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse::<u128>()
        .ok()?;
    let pages = |label| {
        raw.lines().find_map(|line| {
            line.strip_prefix(label)?
                .trim()
                .trim_end_matches('.')
                .parse::<u128>()
                .ok()
        })
    };
    // Free and speculative pages can be reclaimed without paging out active data.
    page.checked_mul(pages("Pages free:")? + pages("Pages speculative:")?)
}

#[cfg(target_os = "macos")]
fn macos_pressure_bytes(raw: &[u8]) -> Option<u128> {
    let raw = std::str::from_utf8(raw).ok()?;
    let total = raw.lines().find_map(|line| {
        line.strip_prefix("The system has ")?
            .split_whitespace()
            .next()?
            .parse::<u128>()
            .ok()
    })?;
    let percent = raw.lines().find_map(|line| {
        line.strip_prefix("System-wide memory free percentage: ")?
            .strip_suffix('%')?
            .parse::<u128>()
            .ok()
    })?;
    // The command gives an integer percentage. Budget the lower endpoint.
    (percent <= 100).then(|| total.saturating_mul(percent.saturating_sub(1)) / 100)
}

#[derive(Default)]
pub(super) struct Plan {
    phase_memory: BTreeMap<Category, u128>,
    phase_peak: u128,
    planning_peak: u128,
    categories: BTreeMap<Category, Bytes>,
    disks: BTreeMap<PathBuf, DiskPlan>,
    inventory_paths: BTreeMap<Volume, PathBuf>,
    // Deduplicate hard links and overlapping inventory roots.
    files: BTreeSet<(Volume, FileId)>,
    roots: BTreeSet<PathBuf>,
    inventory_allowance: Option<MemoryAllowance>,
}

#[derive(Clone, Default)]
struct DiskPlan {
    current: u128,
    allocated: u128,
    additional: u128,
    writes: BTreeMap<WriteSize, u128>,
    moved_here: BTreeMap<PathBuf, BTreeMap<WriteSize, u128>>,
}

impl DiskPlan {
    fn record(&mut self, bytes: u128, size: WriteSize, count: u128) {
        self.additional = self.additional.saturating_add(bytes);
        if count > 0 {
            let total = self.writes.entry(size).or_default();
            *total = total.saturating_add(count);
        }
    }

    fn required(
        sizes: &BTreeMap<WriteSize, u128>,
        unit: Option<std::num::NonZeroU64>,
    ) -> (u128, u128) {
        let unit = unit.map_or(1, |unit| u128::from(unit.get()));
        sizes
            .iter()
            .fold((0u128, 0u128), |(bytes, files), (size, count)| {
                let (extra, entries) = size.required(unit);
                (
                    bytes.saturating_add(extra.saturating_mul(*count)),
                    files.saturating_add(entries.saturating_mul(*count)),
                )
            })
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum WriteSize {
    File(u128),
    Growth(u128),
    Group { bytes: u128, files: u128 },
    Directory,
}

impl WriteSize {
    fn required(self, unit: u128) -> (u128, u128) {
        let round = |bytes: u128| bytes.div_ceil(unit).saturating_mul(unit);
        match self {
            Self::File(bytes) => (round(bytes), 1),
            Self::Growth(bytes) => (round(bytes), 0),
            Self::Group { bytes: 0, files } => (0, files),
            Self::Group { bytes, files } => {
                (bytes.saturating_add(files.saturating_mul(unit - 1)), files)
            }
            Self::Directory => (unit, 1),
        }
    }
}

#[derive(Default)]
struct ScopedDemand {
    bytes: u128,
    files: u128,
    available: Option<Headroom>,
    volumes: BTreeSet<String>,
}

impl ScopedDemand {
    fn add(&mut self, volume: &str, available: Headroom, bytes: u128, files: u128) {
        self.volumes.insert(volume.to_owned());
        self.available = Some(
            self.available
                .map_or(available, |prior| prior.intersect(available)),
        );
        self.bytes = self.bytes.saturating_add(bytes);
        self.files = self.files.saturating_add(files);
    }

    fn apply(self, volumes: &mut BTreeMap<String, Filesystem>) {
        let available = self.available.unwrap_or(Headroom::UNKNOWN);
        let shortfall = available
            .bytes
            .map(|bytes| self.bytes.saturating_sub(bytes))
            .or((self.bytes == 0).then_some(0));
        let file_shortfall = available
            .files
            .map(|files| self.files.saturating_sub(files))
            .or((self.files == 0).then_some(0));
        for volume in self.volumes {
            let Some(row) = volumes.get_mut(&volume) else {
                continue;
            };
            row.constraints_known &= shortfall.is_some() && file_shortfall.is_some();
            row.shortfall = row.shortfall.max(shortfall);
            row.file_shortfall = row.file_shortfall.max(file_shortfall);
        }
    }
}

struct Placement {
    volume: Volume,
    file: Option<FileId>,
    allocated: Option<u128>,
}

#[cfg(any(unix, windows))]
type Volume = u64;
#[cfg(unix)]
type FileId = u64;
#[cfg(windows)]
type FileId = [u8; 16];
#[cfg(not(any(unix, windows)))]
type Volume = PathBuf;
#[cfg(not(any(unix, windows)))]
type FileId = ();

#[cfg(unix)]
fn placement(meta: &Metadata, _: &Path) -> io::Result<Placement> {
    use std::os::unix::fs::MetadataExt;
    Ok(Placement {
        volume: meta.dev(),
        file: (meta.is_file() && meta.nlink() > 1).then(|| meta.ino()),
        allocated: meta.is_file().then(|| u128::from(meta.blocks()) * 512),
    })
}

#[cfg(windows)]
fn placement(meta: &Metadata, path: &Path) -> io::Result<Placement> {
    use nacre_host::windows::files::{Directory, Name};
    if meta.is_dir() {
        let directory = Directory::open(path)?;
        return Ok(Placement {
            volume: directory.identity().volume_serial,
            file: None,
            allocated: None,
        });
    }
    let directory = Directory::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    let name = Name::native(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)?;
    let stamp = directory.probe(&name)?.ok_or(io::ErrorKind::NotFound)?;
    Ok(Placement {
        volume: stamp.identity.volume_serial,
        file: (stamp.links > 1).then_some(stamp.identity.id),
        allocated: Some(u128::from(stamp.allocated)),
    })
}

#[cfg(not(any(unix, windows)))]
fn placement(_: &Metadata, path: &Path) -> io::Result<Placement> {
    Ok(Placement {
        volume: path
            .components()
            .next()
            .map_or_else(PathBuf::new, |root| root.as_os_str().into()),
        file: None,
        allocated: None,
    })
}

fn existing(path: &Path) -> io::Result<(PathBuf, Metadata)> {
    let mut path = std::path::absolute(path)?;
    loop {
        match fs::metadata(&path) {
            Ok(meta) => return Ok((path, meta)),
            Err(e) if e.kind() == io::ErrorKind::NotFound && path.pop() => {}
            Err(e) => return Err(e),
        }
    }
}

impl Plan {
    pub fn additional_memory(&self) -> u128 {
        self.replay_memory().max(self.planning_peak)
    }

    pub fn replay_memory(&self) -> u128 {
        self.categories
            .values()
            .map(|bytes| bytes.additional_memory)
            .fold(self.phase_peak, u128::saturating_add)
    }

    pub fn scoring_allowance(&self, allowance: MemoryAllowance) -> Result<MemoryAllowance> {
        let scoring = self
            .categories
            .get(&Category::CacheAndScales)
            .map_or(0, |row| row.additional_memory);
        allowance.reserve(self.replay_memory().saturating_sub(scoring))
    }

    pub fn note_planning_peak(&mut self, peak: u128) {
        self.planning_peak = self.planning_peak.max(peak);
    }

    /// Writes from successive phases can remain live together. Workspaces
    /// released between phases share the same memory allowance.
    pub fn add_phase(&mut self, phase: Self) {
        let peak = phase.replay_memory();
        self.note_planning_peak(phase.planning_peak);
        for (path, disk) in phase.disks {
            let target = self.disks.entry(path).or_default();
            target.additional = target.additional.saturating_add(disk.additional);
            for (staging, moved) in disk.moved_here {
                let sizes = target.moved_here.entry(staging).or_default();
                for (size, count) in moved {
                    let total = sizes.entry(size).or_default();
                    *total = total.saturating_add(count);
                }
            }
            for (size, count) in disk.writes {
                let total = target.writes.entry(size).or_default();
                *total = total.saturating_add(count);
            }
        }
        if peak > self.phase_peak {
            self.phase_peak = peak;
            self.phase_memory = phase.phase_memory;
            for (&category, bytes) in &phase.categories {
                let total = self.phase_memory.entry(category).or_default();
                *total = total.saturating_add(bytes.additional_memory);
            }
        }
        for (category, bytes) in phase.categories {
            let row = self.category(category);
            row.additional_disk = row.additional_disk.saturating_add(bytes.additional_disk);
            row.logical = row.logical.max(bytes.logical);
        }
    }

    /// Reuse measured demand without copying the filesystem traversal indexes.
    pub fn checkpoint(&self) -> Self {
        Self {
            phase_memory: self.phase_memory.clone(),
            phase_peak: self.phase_peak,
            planning_peak: self.planning_peak,
            categories: self.categories.clone(),
            disks: self.disks.clone(),
            ..Self::default()
        }
    }

    pub fn directory(&mut self, path: &Path, category: Category) -> Result<()> {
        self.record_writes(path, category, 0, WriteSize::Directory, 1)
    }

    pub fn new_directory(&mut self, path: &Path, category: Category) -> Result<()> {
        if let Err(error) = fs::symlink_metadata(path) {
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error.into());
            }
            self.directory(path, category)?;
        }
        Ok(())
    }

    pub fn new_lock(&mut self, path: &Path, category: Category) -> Result<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => Ok(()),
            Ok(_) => Err(Failure::Pending),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.record_writes(path, category, 0, WriteSize::File(0), 1)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub fn bound_inventory(&mut self, allowance: MemoryAllowance) {
        self.inventory_allowance = Some(allowance);
    }

    pub fn inventory_memory(&self) -> u128 {
        let link = (2 * size_of::<(Volume, FileId)>() + 64) as u128;
        self.files.len() as u128 * link
            + self
                .roots
                .iter()
                .chain(self.disks.keys())
                .map(|path| 2 * path.as_os_str().len() as u128 + 384)
                .sum::<u128>()
    }

    fn check_inventory(&mut self, workspace: u128) -> Result<()> {
        if let Some(allowance) = self.inventory_allowance {
            let bytes = self.inventory_memory() + report_workspace() + workspace;
            allowance.check(bytes)?;
            self.note_planning_peak(allowance.reserved + bytes);
        }
        Ok(())
    }

    pub fn category(&mut self, category: Category) -> &mut Bytes {
        self.categories.entry(category).or_default()
    }

    pub fn writes(&mut self, path: &Path, category: Category, bytes: u128) -> Result<()> {
        self.writes_repeated(path, category, bytes, 1)
    }

    pub fn append(&mut self, path: &Path, category: Category, bytes: u128) -> Result<()> {
        self.record_writes(path, category, bytes, WriteSize::Growth(bytes), 1)
    }

    pub fn writes_repeated(
        &mut self,
        path: &Path,
        category: Category,
        each: u128,
        files: u128,
    ) -> Result<()> {
        let count = if each == 0 { 0 } else { files };
        self.record_writes(
            path,
            category,
            each.saturating_mul(files),
            WriteSize::File(each),
            count,
        )
    }

    pub fn writes_files(
        &mut self,
        path: &Path,
        category: Category,
        bytes: u128,
        files: u128,
    ) -> Result<()> {
        match (bytes, files) {
            (0, 0) => Ok(()),
            (0, count) => self.record_writes(path, category, 0, WriteSize::File(0), count),
            (_, 0 | 1) => self.writes(path, category, bytes),
            _ => self.record_writes(path, category, bytes, WriteSize::Group { bytes, files }, 1),
        }
    }

    fn record_writes(
        &mut self,
        path: &Path,
        category: Category,
        bytes: u128,
        size: WriteSize,
        count: u128,
    ) -> Result<()> {
        let (path, _) = existing(path)?;
        self.disks
            .entry(path)
            .or_default()
            .record(bytes, size, count);
        let row = self.category(category);
        row.additional_disk = row.additional_disk.saturating_add(bytes);
        Ok(())
    }

    pub fn reclassify(&mut self, from: Category, to: Category, bytes: u128) {
        let from = self.category(from);
        let bytes = bytes.min(from.current_disk);
        from.current_disk -= bytes;
        self.category(to).current_disk += bytes;
    }

    pub fn inventory(&mut self, root: &Path, classify: impl Fn(&Path) -> Category) -> Result<()> {
        self.check_inventory((4 * root.as_os_str().len() + 512) as u128)?;
        let (existing_root, meta) = existing(root)?;
        self.inventory_paths.clear();
        self.inventory_paths.insert(
            placement(&meta, &existing_root)?.volume,
            existing_root.clone(),
        );
        self.disks.entry(existing_root).or_default();
        let root = match root.canonicalize() {
            Ok(root) => root,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if self.roots.iter().any(|tracked| root.starts_with(tracked)) {
            return Ok(());
        }
        self.visit(&root, &root, &classify, 0)?;
        self.roots.insert(root);
        Ok(())
    }

    fn visit(
        &mut self,
        root: &Path,
        path: &Path,
        classify: &impl Fn(&Path) -> Category,
        parents: u128,
    ) -> Result<()> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if !meta.is_dir() && !meta.is_file() {
            return Ok(());
        }
        let paths = parents + (4 * path.as_os_str().len() + 512) as u128;
        let location = placement(&meta, path)?;
        #[cfg(not(any(unix, windows)))]
        let device = location.volume.clone();
        #[cfg(any(unix, windows))]
        let device = location.volume;
        if !self.inventory_paths.contains_key(&device) {
            self.check_inventory(paths)?;
            #[cfg(any(unix, windows))]
            self.inventory_paths.insert(device, path.to_owned());
            #[cfg(not(any(unix, windows)))]
            self.inventory_paths.insert(device.clone(), path.to_owned());
            self.disks.entry(path.to_owned()).or_default();
        }
        if meta.is_dir() {
            self.check_inventory(paths)?;
            for entry in fs::read_dir(path)? {
                self.visit(root, &entry?.path(), classify, paths)?;
            }
        } else {
            if let Some(id) = location.file {
                let key = (location.volume, id);
                if self.files.contains(&key) {
                    return Ok(());
                }
                self.check_inventory(paths + (2 * size_of::<(Volume, FileId)>() + 64) as u128)?;
                self.files.insert(key);
            }
            let disk_path = &self.inventory_paths[&device];
            let disk = self.disks.entry(disk_path.clone()).or_default();
            let size = u128::from(meta.len());
            disk.current = disk.current.saturating_add(size);
            disk.allocated = disk
                .allocated
                .saturating_add(location.allocated.unwrap_or(0));
            let category = classify(path.strip_prefix(root).expect("inventory under root"));
            self.category(category).current_disk += size;
        }
        Ok(())
    }

    pub fn model(&mut self, manifest: &Manifest) {
        self.category(Category::CanonicalModel).logical =
            manifest.stats().parameters.saturating_mul(4);
    }

    pub fn report(self, source: &dyn Source) -> Result<Report> {
        let available = source.try_memory()?;
        self.report_with_memory(source, available)
    }

    pub(super) fn report_with_memory(
        mut self,
        source: &dyn Source,
        available_memory: Option<u128>,
    ) -> Result<Report> {
        for category in Category::ALL {
            let row = self.categories.entry(category).or_default();
            row.additional_memory = row
                .additional_memory
                .saturating_add(self.phase_memory.get(&category).copied().unwrap_or(0));
        }
        let retained_memory = self
            .categories
            .values()
            .map(|b| b.retained_memory)
            .fold(0u128, u128::saturating_add);
        let replay_memory = self
            .categories
            .values()
            .map(|b| b.additional_memory)
            .fold(0u128, u128::saturating_add);
        let additional_memory = replay_memory.max(self.planning_peak);
        self.category(Category::Staging).additional_memory += additional_memory - replay_memory;
        let mut volumes = BTreeMap::new();
        let mut scopes = BTreeMap::<_, ScopedDemand>::new();
        let measurements = self
            .disks
            .iter()
            .filter(|(_, disk)| !disk.moved_here.is_empty())
            .flat_map(|(path, disk)| std::iter::once(path).chain(disk.moved_here.keys()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|path| Ok((path.clone(), source.try_filesystem(path)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        for (path, disk) in self.disks {
            let measurement = match measurements.get(&path) {
                Some(measurement) => measurement.clone(),
                None => source.try_filesystem(&path)?,
            };
            let id = measurement
                .as_ref()
                .map(|fs| fs.volume.clone())
                .unwrap_or_else(|| {
                    fs::metadata(&path).ok().map_or_else(
                        || "unknown-volume".into(),
                        |meta| nacre_store::volume_id(&meta),
                    )
                });
            let measured = measurement
                .as_ref()
                .map_or(Headroom::UNKNOWN, |fs| fs.available);
            let unit = measurement.as_ref().and_then(|fs| fs.allocation_unit);
            let (required, files) = DiskPlan::required(&disk.writes, unit);
            let writes = files > 0 || required > 0;
            if writes && let Some(measurement) = &measurement {
                for (pool, scope) in [(false, &measurement.quota), (true, &measurement.pool)] {
                    if let Some(scope) = scope {
                        scopes.entry((pool, scope.id.clone())).or_default().add(
                            &id,
                            scope.available,
                            required,
                            files,
                        );
                    }
                }
            }
            for (staging, sizes) in disk.moved_here {
                let from = measurements[&staging].as_ref().ok_or(Failure::Pending)?;
                let to = measurement.as_ref().ok_or(Failure::Pending)?;
                let (bytes, files) = DiskPlan::required(&sizes, unit);
                // The allocation is already reserved on the staging
                // volume. A rename can move it into a different quota.
                for (pool, before, after) in [
                    (false, &from.quota, &to.quota),
                    (true, &from.pool, &to.pool),
                ] {
                    if let Some(after) = after
                        && before.as_ref().is_none_or(|before| before.id != after.id)
                    {
                        scopes.entry((pool, after.id.clone())).or_default().add(
                            &id,
                            after.available,
                            bytes,
                            files,
                        );
                    }
                }
            }
            let row = volumes.entry(id.clone()).or_insert_with(|| Filesystem {
                id,
                path,
                current: 0,
                peak: 0,
                additional: 0,
                allocated_current: cfg!(any(unix, windows)).then_some(0),
                required: 0,
                available: measured.bytes,
                shortfall: None,
                required_files: 0,
                available_files: measured.files,
                file_shortfall: None,
                constraints_known: true,
            });
            // Inventory-only paths can have different permissions from write
            // destinations. Once there is demand, use the write measurements.
            let prior_writes = row.required_files > 0 || row.required > 0;
            if !prior_writes || writes {
                let available = if !prior_writes {
                    measured
                } else {
                    measured.intersect(Headroom {
                        bytes: row.available,
                        files: row.available_files,
                    })
                };
                row.available = available.bytes;
                row.available_files = available.files;
            }
            row.current = row.current.saturating_add(disk.current);
            row.additional = row.additional.saturating_add(disk.additional);
            row.peak = row.current.saturating_add(row.additional);
            row.allocated_current = row
                .allocated_current
                .map(|n| n.saturating_add(disk.allocated));
            row.required = row.required.saturating_add(required);
            row.required_files = row.required_files.saturating_add(files);
            row.constraints_known &= !writes || unit.is_some();
        }
        for row in volumes.values_mut() {
            row.shortfall = row.available.map(|free| row.required.saturating_sub(free));
            row.file_shortfall = row
                .available_files
                .map(|free| row.required_files.saturating_sub(free));
        }
        for scope in scopes.into_values() {
            scope.apply(&mut volumes);
        }
        Ok(Report {
            inventory_complete: true,
            categories: self.categories,
            filesystems: volumes.into_values().collect(),
            retained_memory,
            additional_memory,
            available_memory,
            memory_shortfall: available_memory.map(|n| additional_memory.saturating_sub(n)),
        })
    }
}

impl super::Environment {
    pub(super) fn measure_replay(&self, allowance: MemoryAllowance) -> Result<Self> {
        allowance.check(1)?;
        let available = allowance.remaining();
        Ok(Self {
            scoring: self.scoring.clone(),
            capacity_source: self.capacity_source.clone(),
            store: self
                .store
                .measure_replay(available.expect("admitted memory")),
            tokenizer: self.tokenizer.clone(),
            rules: self.rules.clone(),
            upgrade_objects: self.upgrade_objects.measure(),
            recovering: self.recovering,
            #[cfg(any(test, feature = "fixture-replay"))]
            network: self.network,
            #[cfg(any(test, feature = "fixture-replay"))]
            zero_model: self.zero_model,
        })
    }

    pub(super) fn plan_measured_writes(&self, plan: &mut Plan) -> Result<()> {
        plan_replay_model_writes(plan, &self.store)?;
        self.upgrade_objects.plan_transcripts(plan)
    }

    pub(super) fn admit_loose_changes(
        &self,
        manifest: &Manifest,
        fields: impl Iterator<Item = (nacre_codec::Hash, usize)>,
    ) -> Result<()> {
        if self.store.measuring_replay() {
            return Ok(());
        }
        let mut plan = Plan::default();
        self.plan_loose_changes(&mut plan, Category::CanonicalModel, manifest, fields)?;
        if plan.disks.is_empty() {
            return Ok(());
        }
        plan.report(self.capacity_source.as_ref())?.admit()
    }

    pub(super) fn plan_loose_changes(
        &self,
        plan: &mut Plan,
        category: Category,
        manifest: &Manifest,
        fields: impl Iterator<Item = (nacre_codec::Hash, usize)>,
    ) -> Result<()> {
        let root = self.store.root();
        let mut shards = BTreeSet::new();
        let staging = root.join(".staging");
        for (digest, elements) in fields {
            if !self.store.loose_field_present(digest, elements)? {
                let path = self.store.chunk_path(digest);
                if shards.insert(digest[0]) {
                    plan.new_directory(path.parent().expect("chunk shard"), category)?;
                }
                plan.writes(&staging, category, elements as u128 * 4)?;
            }
        }
        if !self.store.manifest_reusable(manifest)? {
            plan.writes(&staging, category, manifest.stats().encoded_bytes)?;
        }
        Ok(())
    }
}

fn plan_replay_model_writes(plan: &mut Plan, store: &Store) -> Result<()> {
    let mut shards = BTreeSet::new();
    let staging = store.root().join(".staging");
    let category = Category::CanonicalModel;
    let memory = store.replay_writes(|field, bytes| {
        if let Some(id) = field
            && shards.insert(id[0])
        {
            let path = store.chunk_path(id);
            plan.new_directory(path.parent().expect("chunk shard"), category)?;
        }
        plan.writes(&staging, category, bytes)
    })?;
    plan.category(Category::Staging).additional_memory += memory;
    Ok(())
}

pub(super) fn model_file(path: &Path) -> Category {
    match path
        .components()
        .next()
        .and_then(|part| part.as_os_str().to_str())
    {
        Some(".staging") => Category::Staging,
        Some("scorer" | "cache" | "scales") => Category::CacheAndScales,
        _ => Category::CanonicalModel,
    }
}

pub(super) fn node_file(path: &Path) -> Category {
    let mut components = path.components();
    match components.next().and_then(|part| part.as_os_str().to_str()) {
        Some("model") => model_file(components.as_path()),
        Some("chain") => match path.file_name().and_then(|part| part.to_str()) {
            Some("pending" | "sample-pending") => Category::Staging,
            Some(name) if name.ends_with(".sample") => Category::ItemChecks,
            _ => Category::Lookback,
        },
        Some("exam" | "objects") => Category::LivePools,
        Some(archive::REGISTRATION_DIR) => match path.file_name().and_then(|part| part.to_str()) {
            Some("pending") => Category::Staging,
            _ => Category::HistoricalViews,
        },
        Some("upgrades") => match path.file_name().and_then(|part| part.to_str()) {
            Some("pending") => Category::Staging,
            Some(name)
                if name.starts_with("16-")
                    || name.starts_with("17-")
                    || name.starts_with("46-") =>
            {
                Category::Migration
            }
            _ => Category::StagedPools,
        },
        Some("cache" | "scorer" | "scales") => Category::CacheAndScales,
        Some(".nacre-export-staging") => Category::Staging,
        Some("exports" | "export") => Category::Export,
        Some("serve" | "serving") => Category::Serving,
        Some("local-objects") if path.ends_with("incoming") => Category::Staging,
        Some("local-objects") => Category::Serving,
        _ => Category::Other,
    }
}

/// Exact logical export bytes, number of staged files, and peak scratch.
#[derive(Clone, Copy, Debug)]
pub struct ExportDemand {
    pub bytes: u128,
    pub files: u128,
    pub memory: u128,
}

const EXPORT_STAGING: &str = ".nacre-export-staging";
const EXPORT_FOLDERS: &str = "folders";

pub(super) fn export_plan(
    plan: &mut Plan,
    destination: &Path,
    previous: Option<&Path>,
    demand: ExportDemand,
    source: &dyn Source,
) -> Result<()> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staging = parent.join(EXPORT_STAGING);
    let folders = staging.join(EXPORT_FOLDERS);
    check_export_volume_using(parent, &folders, source)?;
    if let Some(previous) = previous {
        plan.inventory(previous, |_| Category::Export)?;
    }
    plan.inventory(&staging, |_| Category::Staging)?;
    for (directory, entry) in [
        (parent, &staging),
        (&staging, &folders),
        (&staging, &staging.join("lock")),
    ] {
        if !entry.try_exists()? {
            let size = if entry.ends_with("lock") {
                WriteSize::File(0)
            } else {
                WriteSize::Directory
            };
            plan.record_writes(directory, Category::Staging, 0, size, 1)?;
        }
    }
    // Include previously published siblings whose readers remain pinned.
    if parent.is_dir() {
        for entry in fs::read_dir(parent)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && ["export-index.nbe", "local-export-index.nbe"]
                    .iter()
                    .any(|name| entry.path().join(name).is_file())
            {
                plan.inventory(&entry.path(), |_| Category::Export)?;
            }
        }
    }
    plan.record_writes(&folders, Category::Staging, 0, WriteSize::Directory, 1)?;
    plan.writes_files(&folders, Category::Export, demand.bytes, demand.files)?;
    let staging = existing(&folders)?.0;
    let parent = existing(parent)?.0;
    if staging != parent {
        let payload = match (demand.bytes, demand.files) {
            (0, files) => WriteSize::Group { bytes: 0, files },
            (bytes, 0 | 1) => WriteSize::File(bytes),
            (bytes, files) => WriteSize::Group { bytes, files },
        };
        plan.disks.entry(parent).or_default().moved_here.insert(
            staging,
            BTreeMap::from([(WriteSize::Directory, 1), (payload, 1)]),
        );
    }
    plan.category(Category::Export).additional_memory = demand.memory;
    Ok(())
}

/// Atomic publication requires the stage and destination to permit a rename.
pub fn check_export_volume(parent: &Path, staging: &Path) -> Result<()> {
    check_export_volume_using(parent, staging, &Host)
}

pub fn check_export_volume_using(parent: &Path, staging: &Path, source: &dyn Source) -> Result<()> {
    let (parent, _) = existing(parent)?;
    let (staging, _) = existing(staging)?;
    if parent == staging {
        return Ok(());
    }
    let from = source.try_filesystem(&staging)?.ok_or(Failure::Pending)?;
    let to = source.try_filesystem(&parent)?.ok_or(Failure::Pending)?;
    super::require(from.rename_compatible(&to), "export staging filesystem")
}

/// Sample the staging and publication headroom after the writer locks its
/// export folder. All lengths include the fallback copy for reused files.
pub fn admit_export_payload(
    staging: &Path,
    sizes: impl Iterator<Item = u128>,
    memory: u128,
    source: &dyn Source,
) -> Result<()> {
    let mut plan = Plan::default();
    let disk = plan.disks.entry(staging.to_owned()).or_default();
    disk.record(0, WriteSize::Directory, 1);
    for size in sizes {
        disk.record(size, WriteSize::File(size), 1);
    }
    let bytes = disk.additional;
    if staging.ends_with(Path::new(EXPORT_STAGING).join(EXPORT_FOLDERS))
        && let Some(parent) = staging.parent().and_then(Path::parent)
    {
        let moved = disk.writes.clone();
        plan.disks
            .entry(parent.to_owned())
            .or_default()
            .moved_here
            .insert(staging.to_owned(), moved);
    }
    let export = plan.category(Category::Export);
    export.additional_disk = bytes;
    export.additional_memory = memory;
    plan.report(source)?.admit()
}

/// Live node context for an exporter. The writer supplies its exact payload
/// and peak scratch estimates. The node supplies the other resources.
pub trait ExportNode {
    fn export_capacity_source(&self) -> &dyn Source {
        &Host
    }

    fn export_manifest(&self) -> Result<(nacre_store::Release, Manifest)>;

    fn pin_export_model(&self) -> Result<nacre_store::PinnedVersion>;

    fn export_report(
        &self,
        manifest: &Manifest,
        destination: &Path,
        previous: Option<&Path>,
        demand: ExportDemand,
    ) -> Result<Report>;
}

/// Preflight a model export when no live node owns the pinned model.
/// If the store belongs to a node, include the persisted node inventory.
pub fn preflight_export(
    store: &Store,
    manifest: &Manifest,
    destination: &Path,
    previous: Option<&Path>,
    demand: ExportDemand,
    source: &dyn Source,
) -> Result<Report> {
    let available = source.try_memory()?;
    let mut plan = Plan::default();
    plan.bound_inventory(MemoryAllowance::new(available));
    let root = store.root();
    if let Some(node) = root
        .parent()
        .filter(|node| root.ends_with("model") && node.join("chain").is_dir())
    {
        plan.inventory(node, node_file)?;
    } else {
        plan.inventory(root, model_file)?;
    }
    plan.model(manifest);
    let probe = BootstrapProbe::new(source);
    export_plan(&mut plan, destination, previous, demand, &probe)?;
    plan.report_with_memory(&probe, available)
}

const fn light_work_bytes(keys: u128) -> u128 {
    keys.saturating_mul(
        nacre_rules::WORK_LIGHT_CACHE_BYTES as u128 + nacre_rules::WORK_LIGHT_VM_BYTES as u128,
    )
}

/// Replay holds the light verifier's two key caches with their VMs.
pub(super) const LIGHT_WORK_BYTES: u128 = light_work_bytes(2);

fn history_bytes(blocks: u128) -> u128 {
    // The branch cursor and published history both retain checked entries
    // and independent times and successes vectors. Allow Vec growth.
    let entry = (size_of::<crate::CheckedBlock>() + 2 * size_of::<u64>()) as u128;
    4u128.saturating_mul(entry).saturating_mul(blocks)
}

// Charge a full B-tree node per possible entry. Allow room for the eleven
// payload slots, links, node metadata, alignment and allocator overhead.
const fn tree_entry_bytes<T>() -> u128 {
    (12 * size_of::<T>() + 24 * size_of::<usize>()) as u128
}

/// A block with a checked registration summary, kept while planning
/// which registration lists replay rebuilds.
struct RegistrationBlock {
    parent: Hash,
    height: u64,
    scored: bool,
    estimate: archive::RegistrationEstimate,
}

const REGISTRATION_PLAN_BYTES: u128 = tree_entry_bytes::<(Hash, RegistrationBlock)>()
    + tree_entry_bytes::<Hash>()
    + tree_entry_bytes::<(Hash, Vec<Hash>)>()
    + 4 * size_of::<Hash>() as u128;

fn registration_replay_blocks(
    blocks: &BTreeMap<Hash, RegistrationBlock>,
    head: Option<archive::Publication>,
    publications: &BTreeSet<Hash>,
) -> BTreeSet<Hash> {
    // Replay attaches the ancestry of every recorded Head.
    let mut selected = BTreeSet::new();
    for &tip in publications {
        let mut id = tip;
        while let Some(block) = blocks.get(&id) {
            if !selected.insert(id) {
                break;
            }
            id = block.parent;
        }
    }

    let Some(head) = head else { return selected };
    let mut head_path = BTreeSet::new();
    let mut forks = Vec::new();
    let mut id = head.tip;
    let mut can_exclude = false;
    while let Some(block) = blocks.get(&id) {
        if block.height <= head.finalized_height || !head_path.insert(id) {
            break;
        }
        can_exclude |= block.scored;
        id = block.parent;
        if can_exclude {
            forks.push(id);
        }
    }
    if forks.is_empty() {
        return selected;
    }

    // To replace an excluded Head, a branch must share the finalized pin
    // and diverge before an unpinned scored block. Exclusion removes that
    // block's entire subtree, including unpublished descendants of Head.
    let mut children = BTreeMap::<_, Vec<_>>::new();
    for (&id, block) in blocks {
        if block.height > head.finalized_height && !head_path.contains(&id) {
            children.entry(block.parent).or_default().push(id);
        }
    }
    while let Some(parent) = forks.pop() {
        if let Some(branches) = children.remove(&parent) {
            selected.extend(&branches);
            forks.extend(branches);
        }
    }
    selected
}

pub(super) fn light_work_memory() -> u128 {
    #[cfg(test)]
    if crate::work::using_test_work() {
        return 0;
    }
    LIGHT_WORK_BYTES
}

#[derive(Clone)]
struct ModelInput {
    number: u64,
    id: nacre_codec::Hash,
    through: u64,
    rows: u64,
    models: Option<Vec<nacre_codec::Hash>>,
}

fn consume_sibling_prefix(
    siblings: &BTreeMap<nacre_codec::Hash, ModelInput>,
    consumed: &mut BTreeMap<u64, ModelInput>,
    (id, through): (nacre_codec::Hash, u64),
    allowance: MemoryAllowance,
    retained: &std::cell::Cell<u128>,
) -> Result<()> {
    let Some(sibling) = siblings
        .get(&id)
        .filter(|sibling| through <= sibling.through)
    else {
        return Ok(());
    };
    let copy = consumed
        .entry(sibling.number)
        .or_insert_with(|| ModelInput {
            models: sibling.models.as_ref().map(|_| Vec::new()),
            through: 0,
            ..*sibling
        });
    if let (Some(copy), Some(ids)) = (&mut copy.models, &sibling.models) {
        let end = usize::try_from(through)
            .map_err(|_| Failure::Pending)?
            .min(ids.len());
        if end > copy.len() {
            let bytes = end as u128 * size_of::<nacre_codec::Hash>() as u128;
            allowance.check(bytes)?;
            let previous = copy.len();
            copy.try_reserve_exact(end - previous)
                .map_err(|_| Failure::Pending)?;
            copy.extend_from_slice(&ids[previous..end]);
            retained
                .set(retained.get() + ((end - previous) * size_of::<nacre_codec::Hash>()) as u128);
        }
    }
    copy.through = copy.through.max(through);
    Ok(())
}

fn historical_rules(
    id: nacre_codec::Hash,
    genesis: &std::sync::Arc<super::Rules>,
    objects: &super::upgrade::Objects,
    allowance: MemoryAllowance,
) -> Result<std::sync::Arc<super::Rules>> {
    if id == genesis.terms.hash() {
        Ok(genesis.clone())
    } else {
        Ok(std::sync::Arc::new(objects.capacity_rules(id, allowance)?))
    }
}

fn framing_exponents(
    rules: &crate::OrderParameters,
    height: u64,
) -> nacre_rules::capacity::Exponents {
    // At most one increase per completed delivery window. This bound is
    // used to decode historical bytes, not to reserve model writes.
    let exponent = height / rules.capacity().window;
    nacre_rules::capacity::Exponents {
        score: exponent,
        data: exponent,
        positions: exponent,
        registration: exponent,
    }
}

#[derive(Default)]
pub(super) struct ReplayDemand {
    pub records: u128,
    pub raw: u128,
    pub body: u128,
    pub transactions: u128,
    pub actions: u128,
    pub rows: u128,
    pub panels: u128,
    active_panels: u128,
    active_rows: u128,
    active_retained: u128,
    active_scan: u128,
    active_check: u128,
    consumed_siblings: u128,
    pub endpoints: u128,
    pub provider_scoring: bool,
    pub dispute_scoring: bool,
    largest_input: u128,
    largest_body: u128,
    sibling_payload_slots: u128,
    model_inputs: Vec<ModelInput>,
    releases: BTreeMap<Hash, (nacre_store::Release, Hash)>,
    canonical_model: Option<Hash>,
    model_ids: BTreeSet<nacre_codec::Hash>,
    prefix_memory: u128,
    proofs: u128,
    proof_bytes: u128,
    heads: u128,
    controls: u128,
    journal_bytes: u128,
    producers: BTreeSet<nacre_codec::Hash>,
    unknown_producers: u128,
    retained_cursor_entries: u128,
    journal_index_entries: Option<u128>,
    max_maturity: u128,
    planning_peak: u128,
    registration_candidates: u128,
    registration_bytes: u128,
    registration_files: u128,
    registration_staging: u128,
}

impl ReplayDemand {
    /// Add the wide-row lifetimes after recording the enclosing input.
    pub fn active_panel(
        &mut self,
        body: u128,
        rows: u64,
        schedule: Option<&nacre_rules::outcome::Schedule>,
    ) {
        use super::policy1::panel_memory::{PanelMemory, ScoreReservation};

        if rows != 0 {
            let memory = PanelMemory::new(body, rows, schedule);
            self.active_panels += 1;
            // A stored-only wide migration still materializes its fixed
            // comparison. Until the schedule is known, keep that allowance.
            if schedule.is_some() || rows > crate::shape::STORED_ROWS {
                self.active_rows += u128::from(rows);
            }
            self.active_retained += ScoreReservation::ReplayPanelRows.planned(memory.retained);
            self.active_scan = self
                .active_scan
                .max(ScoreReservation::ReplayPanelScan.planned(memory.scan));
            // The retained wire, both scorer layouts and one transient job
            // coexist. The checker debits the retained wire itself.
            self.active_check = self.active_check.max(
                ScoreReservation::ReplayCheckedRows.planned(memory.retained)
                    + ScoreReservation::ReplayJob.planned(memory.job),
            );
        }
    }

    pub fn add(
        &mut self,
        raw: u128,
        body: u128,
        header: Option<(&super::BlockHeader, crate::BlockVersion)>,
    ) {
        self.records += 1;
        self.raw += raw;
        self.body += body;
        self.largest_input = self.largest_input.max(raw);
        self.largest_body = self.largest_body.max(body);
        if let Some((header, version)) = header {
            self.producers.insert(header.producer);
            self.transactions += u128::from(header.tx_count);
            self.actions += u128::from(header.tx_count);
            let rows = u128::from(header.item_count);
            self.rows += rows;
            if rows > 0 {
                self.panels += 1;
                let endpoints =
                    u128::from(crate::shape::max_comparisons(version, header.item_count)) + 1;
                self.endpoints += endpoints;
            }
        } else {
            self.unknown_producers += 1;
        }
    }

    pub fn journal(
        path: &Path,
        prefix: &super::archive::JournalPrefix,
        genesis: &nacre_rules::Genesis,
        rules: &std::sync::Arc<super::Rules>,
        allowance: MemoryAllowance,
    ) -> Result<Self> {
        use super::archive::{CapacityRecord, capacity_proof_target};
        use nacre_store::{Point, Release};
        let zero = Release::new(
            genesis.network.id(),
            0,
            genesis.hash(),
            Point {
                height: 0,
                model: genesis.zero_model,
            },
        )?;
        let mut demand = Self {
            prefix_memory: prefix.memory_bytes(),
            releases: BTreeMap::from([(zero.block_id, (zero, genesis.rules))]),
            ..Self::default()
        };
        let mut siblings = BTreeMap::<_, ModelInput>::new();
        let mut consumed = BTreeMap::new();
        let mut sibling_reads = BTreeMap::<_, u128>::new();
        let mut block_peak = 0;
        let mut sibling_peak = 0;
        let mut tips = BTreeMap::<_, u64>::new();
        let mut branch_actions = BTreeMap::<_, u128>::new();
        let mut registration_blocks = BTreeMap::new();
        let mut publications = BTreeSet::new();
        let mut last_head = None;
        demand.include_rules(&rules.order);
        // Release, ancestry, model and sibling metadata coexist throughout
        // the pass, even when transaction bodies are streamed one at a time.
        let planner = allowance.reserve(prefix.memory_bytes() + 1024 * prefix.record_count())?;
        let objects = super::upgrade::Objects::inspect(path);
        let retained_models = std::cell::Cell::new(0);
        super::archive::capacity_records(
            path,
            prefix,
            planner,
            &retained_models,
            |record, allowance| {
                let retained_before = retained_models.get();
                demand.planning_peak = demand.planning_peak.max(allowance.reserved_bytes());
                let (number, file, body, header, sibling, models, transactions, registrations) =
                    match record {
                        CapacityRecord::Input {
                            number,
                            file,
                            body,
                            header,
                            sibling,
                            models,
                            transaction_body,
                            registrations,
                        } => (
                            number,
                            file,
                            body,
                            header,
                            sibling,
                            models,
                            transaction_body,
                            registrations,
                        ),
                        CapacityRecord::Proof(size, target) => {
                            demand.journal_bytes += u128::from(size);
                            demand.proofs += 1;
                            demand.proof_bytes += u128::from(
                                size.min(super::archive::Archive::ACTIVE_VERDICT_MAX_BYTES as u64),
                            );
                            if let Some((id, edit)) = target
                                && !demand.releases.contains_key(&id)
                            {
                                consume_sibling_prefix(
                                    &siblings,
                                    &mut consumed,
                                    (id, edit),
                                    allowance,
                                    &retained_models,
                                )?;
                            }
                            return Ok(());
                        }
                        CapacityRecord::Head(size, publication) => {
                            demand.journal_bytes += u128::from(size);
                            demand.heads += 1;
                            if publications.insert(publication.tip) {
                                allowance.check(
                                    retained_models.get() - retained_before
                                        + tree_entry_bytes::<Hash>(),
                                )?;
                                retained_models
                                    .set(retained_models.get() + tree_entry_bytes::<Hash>());
                            }
                            // Capture checks only the length, so a Head is a
                            // sizing hint until replay checks its seal. Keep
                            // the last one whose tip is a recorded block;
                            // replay reports a damaged slot itself.
                            if demand.releases.contains_key(&publication.tip) {
                                last_head = Some(publication);
                            }
                            return Ok(());
                        }
                        CapacityRecord::Stop(size) | CapacityRecord::Other(size) => {
                            demand.journal_bytes += u128::from(size);
                            demand.controls += 1;
                            return Ok(());
                        }
                    };
                let id = header.map(HeaderEnvelope::id);
                if !sibling
                    && header.is_some_and(|envelope| {
                        envelope.version() == crate::BlockVersion::Active
                            && envelope.fields().item_count != 0
                    })
                {
                    let rows = header.expect("active header").fields().item_count;
                    demand.active_panel(u128::from(body), rows, None);
                }
                let version = header.map(HeaderEnvelope::version);
                let header = header.map(HeaderEnvelope::fields);
                if let (Some(id), Some(header), Some(estimate), false) =
                    (id, header, registrations, sibling)
                {
                    demand.registration_candidates += u128::from(estimate.count());
                    allowance.check(REGISTRATION_PLAN_BYTES)?;
                    retained_models.set(retained_models.get() + REGISTRATION_PLAN_BYTES);
                    registration_blocks.insert(
                        id,
                        RegistrationBlock {
                            parent: header.parent,
                            height: header.height,
                            scored: header.item_count > 0,
                            estimate,
                        },
                    );
                }
                demand.journal_bytes += u128::from(file);
                demand.add(
                    u128::from(file),
                    u128::from(body),
                    header.zip(version).filter(|_| !sibling),
                );
                if let (Some(id), Some(header)) = (id, header) {
                    let mut actions = u128::from(header.tx_count);
                    if let Some(raw) = transactions {
                        let framed =
                            historical_rules(header.parameters, rules, &objects, allowance)
                                .and_then(|active| {
                                    demand.include_rules(&active.order);
                                    super::body::capacity_body(
                                        raw,
                                        header,
                                        &active,
                                        framing_exponents(&active.order, header.height),
                                    )
                                });
                        if matches!(framed, Err(Failure::CapacityPending(_))) {
                            return framed.map(|_| ());
                        }
                        if let Ok((txs, _)) = framed {
                            actions = txs.iter().map(|tx| tx.tags().len() as u128).sum();
                            demand.actions += actions.saturating_sub(u128::from(header.tx_count));
                            demand.provider_scoring |= txs.iter().any(|tx| tx.tags() == [53]);
                            demand.dispute_scoring |= txs.iter().any(|tx| tx.tags() == [55]);
                            for (id, edit) in txs
                                .iter()
                                .filter_map(|tx| tx.dispute_proof().and_then(capacity_proof_target))
                                .filter(|(id, _)| !demand.releases.contains_key(id))
                            {
                                consume_sibling_prefix(
                                    &siblings,
                                    &mut consumed,
                                    (id, edit),
                                    allowance.reserve(retained_models.get() - retained_before)?,
                                    &retained_models,
                                )?;
                            }
                        } else {
                            // Sizing must let replay report the first unavailable
                            // record while reserving for a possible scoring action.
                            demand.provider_scoring = true;
                            demand.dispute_scoring = true;
                        }
                    }
                    if !sibling {
                        let prefix = branch_actions.get(&header.parent).copied().unwrap_or(0);
                        branch_actions.insert(id, prefix + actions);
                        demand.releases.insert(
                            id,
                            (
                                Release::new(
                                    genesis.network.id(),
                                    header.fork,
                                    id,
                                    Point {
                                        height: header.height,
                                        model: header.model,
                                    },
                                )?,
                                header.rules,
                            ),
                        );
                    }
                    if header.item_count > 0 {
                        let bytes = models.map_or(0, <[_]>::len) as u128 * 128;
                        let working = allowance.reserve(retained_models.get() - retained_before)?;
                        working.check(bytes)?;
                        demand.planning_peak =
                            demand.planning_peak.max(working.reserved_bytes() + bytes);
                        retained_models.set(retained_models.get() + bytes);
                        let prefix = version.map_or(0, |version| {
                            crate::shape::max_comparisons(version, header.item_count)
                        });
                        let through = models.map_or(prefix, |ids| {
                            ids.len().saturating_sub(usize::from(!sibling)) as u64
                        });
                        let model = ModelInput {
                            id,
                            number,
                            through,
                            rows: header.item_count,
                            models: models.map(|ids| {
                                // Block panels start with the checked parent.
                                // Sibling records contain only edit outputs.
                                ids.iter().skip(usize::from(!sibling)).copied().collect()
                            }),
                        };
                        if sibling {
                            // Each successive delivery can contain more detached
                            // bytes, but a proof sees only the copies before it.
                            siblings.insert(id, model);
                        } else {
                            if let Some(ids) = &model.models {
                                demand.model_ids.extend(ids);
                            }
                            demand.model_inputs.push(model);
                        }
                    }
                }
                let slots = header.zip(version).map_or(0, |(header, version)| {
                    u128::from(crate::shape::max_comparisons(version, header.item_count))
                        .min(u128::from(file.saturating_sub(body) / 33))
                });
                let load = u128::from(file)
                    + slots * (2 * size_of::<(nacre_codec::Hash, Vec<u8>)>() + 64) as u128;
                if sibling {
                    demand.sibling_payload_slots += slots;
                    let overlap = if let (Some(id), Some(header)) = (id, header) {
                        let retained = sibling_reads.entry(id).or_default();
                        let overlap = retained.saturating_add(load);
                        *retained = retained
                            .saturating_add(u128::from(file.saturating_sub(body)))
                            .min(
                                u128::from(header.package_bytes.saturating_sub(body))
                                    + u128::from(header.item_count),
                            );
                        overlap + u128::from(body) + header.encoded_len() as u128
                    } else {
                        load
                    };
                    sibling_peak = sibling_peak.max(overlap);
                } else {
                    block_peak = block_peak.max(load);
                    if let (Some(id), Some(header)) = (id, header) {
                        tips.remove(&header.parent);
                        tips.insert(id, header.height);
                    }
                }
                Ok(())
            },
        )?;
        for mut sibling in consumed.into_values() {
            if let Some(ids) = &mut sibling.models {
                ids.truncate(usize::try_from(sibling.through).map_err(|_| Failure::Pending)?);
                demand.model_ids.extend(ids.iter().copied());
            }
            if sibling.through == 0 {
                sibling.models = None;
            }
            demand.consumed_siblings += 1;
            demand.rows += u128::from(sibling.rows);
            demand.endpoints += u128::from(sibling.through.max(1)) + 1;
            demand.model_inputs.push(sibling);
        }
        // A filing can overlap the candidate and a checked sibling or block.
        demand.largest_input = if demand.dispute_scoring {
            block_peak + sibling_peak.max(block_peak)
        } else {
            block_peak.max(sibling_peak)
        };
        demand.retained_cursor_entries = tips.values().map(|&height| u128::from(height)).sum();
        if let Some(head) = last_head {
            let model = demand
                .releases
                .get(&head.tip)
                .ok_or(Failure::Pending)?
                .0
                .point
                .model;
            demand.canonical_model = Some(model);
            demand.model_ids.insert(model);
        }
        // Registration lists live outside the commit inventory. Count each
        // list that replay must rebuild for a selected block.
        let registrations = path.join(archive::REGISTRATION_DIR);
        for id in registration_replay_blocks(&registration_blocks, last_head, &publications) {
            let estimate = registration_blocks[&id].estimate;
            if let Some(bytes) = archive::registration_rebuild(&registrations, id, estimate)? {
                let bytes = u128::from(bytes);
                demand.registration_bytes += bytes;
                demand.registration_files += 1;
                demand.registration_staging = demand.registration_staging.max(bytes);
            }
        }
        let producers = demand.producers.len() as u128 + demand.unknown_producers;
        demand.journal_index_entries = Some(
            demand
                .releases
                .iter()
                .map(|(id, (release, _))| {
                    let height = u128::from(release.point.height);
                    height.min(producers)
                        + height.min(demand.max_maturity)
                        + branch_actions.get(id).copied().unwrap_or(0) * 4
                })
                .sum(),
        );
        Ok(demand)
    }

    fn recover_geometry(
        &mut self,
        (data, prefix): (&Path, &super::archive::JournalPrefix),
        genesis: &Manifest,
        (definition, rules): (&nacre_rules::Genesis, &std::sync::Arc<super::Rules>),
        catalog: (bool, Option<&std::sync::Arc<super::Tokenizer>>),
        allowance: MemoryAllowance,
    ) -> Result<Option<Store>> {
        use super::coordinator::{ColdMigration, cold_migration_candidates};
        let root = data.join("model");
        let objects = super::upgrade::Objects::inspect(data);
        let mut reusable = BTreeMap::from([(genesis.model_hash(), true)]);
        let mut fields = BTreeMap::new();
        let mut store: Option<Store> = None;
        let mut legacy_losses = Vec::new();
        let planner = allowance.reserve(self.planner_memory() + report_workspace())?;
        self.model_inputs.sort_unstable_by_key(|input| input.number);
        for record in &self.model_inputs {
            let planner =
                planner.reserve((legacy_losses.capacity() * size_of::<ColdMigration>()) as u128)?;
            let mut needs_replay = record.models.is_none();
            for id in record.models.iter().flatten() {
                if let Some(&reusable) = reusable.get(id) {
                    needs_replay |= !reusable;
                    continue;
                }
                let path = root.join("manifests").join(hex(id));
                let used = (fields.len() as u128 + reusable.len() as u128 + 1) * 128
                    + store.as_ref().map_or(0, Store::replay_memory_usage);
                let allowance = planner.reserve(used)?;
                if let Ok(meta) = path.metadata() {
                    let bytes = u128::from(meta.len()) * 8;
                    allowance.check(bytes)?;
                    self.planning_peak = self.planning_peak.max(allowance.reserved_bytes() + bytes);
                }
                let mut complete = true;
                match Store::read_manifest_at(&root, *id) {
                    Ok(version) => {
                        for (&digest, &elements) in version.fields() {
                            let bytes = (fields.len() as u128 + 1) * 128
                                + manifest_memory(&version)
                                + 2 * nacre_store::CHUNK_BYTES as u128;
                            allowance.check(bytes)?;
                            self.planning_peak =
                                self.planning_peak.max(allowance.reserved_bytes() + bytes);
                            let (length, present) = match fields.entry(digest) {
                                std::collections::btree_map::Entry::Occupied(slot) => *slot.get(),
                                std::collections::btree_map::Entry::Vacant(slot) => {
                                    // Windows counts every field as a
                                    // possible write (no path helpers).
                                    #[cfg(not(windows))]
                                    let present =
                                        Store::loose_field_present_at(&root, digest, elements)?;
                                    #[cfg(windows)]
                                    let present = false;
                                    *slot.insert((elements, present))
                                }
                            };
                            super::require(length == elements, "model field length")?;
                            complete &= present;
                        }
                    }
                    Err(nacre_store::Error::Unavailable(_)) => complete = false,
                    Err(error) => return Err(error.into()),
                }
                reusable.insert(*id, complete);
                needs_replay |= !complete;
            }
            if !needs_replay {
                continue;
            }
            let indexes = (fields.len() as u128 + reusable.len() as u128) * 128;
            let stored = store.as_ref().map_or(0, Store::replay_memory_usage);
            let budget = planner.reserve(indexes)?;
            let (input, bytes) =
                prefix.load_capacity_input(data, record.number, budget.reserve(stored)?)?;
            let budget = budget.reserve(bytes + u128::from(input.body.len() as u64) * 2)?;
            budget.check(stored)?;
            self.planning_peak = self.planning_peak.max(budget.reserved_bytes() + stored);
            let envelope = HeaderEnvelope::decode_framed(&input.header)?;
            if envelope.id() != record.id {
                return Err(Failure::Pending);
            }
            let header = envelope.fields();
            let (parent, parent_rules) =
                self.releases.get(&header.parent).ok_or(Failure::Pending)?;
            let active =
                historical_rules(header.parameters, rules, &objects, budget.reserve(stored)?)?;
            let bound = framing_exponents(&active.order, header.height);
            let installed = (header.model != parent.point.model).then_some(header.model);
            let legacy_unchanged = installed.is_none()
                && header.rules == *parent_rules
                && record.models.is_none()
                && !prefix.seals(record.number);
            let improvement =
                if legacy_unchanged && envelope.version() == crate::BlockVersion::Active {
                    // The checked predecessor selects the active body grammar.
                    None
                } else {
                    super::body::capacity_body(&input.body, header, &active, bound)
                        .map_err(|_| Failure::Pending)?
                        .1
                };
            let legacy_loss = legacy_unchanged && improvement.is_none();
            let segments = Store::opening_memory_at(&root)?;
            let budget = budget.reserve(segments + 4 * nacre_store::CHUNK_BYTES as u128)?;
            budget.check(stored)?;
            let available = budget.remaining().ok_or(Failure::Pending)?;
            if store.is_none() {
                #[cfg(not(windows))]
                let measurement = Store::measure_replay_at(&root, available)?;
                #[cfg(windows)]
                let measurement = if legacy_loss {
                    Store::measure_replay_at(&root, available)?
                } else {
                    Store::open(&root)?.measure_replay(available)
                };
                measurement.put_manifest(genesis)?;
                store = Some(measurement);
            }
            let store = store.as_ref().expect("model geometry store");
            store.limit_replay_memory(available)?;
            if let Some(improvement) = improvement {
                let through = usize::try_from(record.through).map_err(|_| Failure::Pending)?;
                let edits = improvement.edits.get(..through).ok_or(Failure::Pending)?;
                let ids: Vec<_> = edits.iter().map(|edit| edit.after).collect();
                if record
                    .models
                    .as_ref()
                    .is_some_and(|expected| *expected != ids)
                {
                    return Err(Failure::Pending);
                }
                let (anchor, _) = self
                    .releases
                    .get(&improvement.trial.anchor)
                    .ok_or(Failure::Pending)?;
                super::regular::recover_prefix_geometry(
                    store,
                    (*parent, *anchor),
                    &active,
                    bound,
                    edits,
                    &input,
                )
                .map_err(|_| Failure::Pending)?;
                self.model_ids.extend(ids);
            } else {
                // A failed comparison still needs its candidate for replay.
                // Checked journals record that endpoint even when the head
                // keeps the predecessor. Legacy wins also identify it in
                // the installed model field.
                let candidate = match record.models.as_deref() {
                    Some([candidate]) => {
                        super::require(
                            installed.is_none_or(|model| model == *candidate),
                            "migration candidate model",
                        )?;
                        Some(*candidate)
                    }
                    Some(_) => return Err(Failure::Pending),
                    None => {
                        if legacy_loss {
                            budget.reserve(store.replay_memory_usage())?.check(
                                (legacy_losses.len() as u128 + 1)
                                    * 2
                                    * size_of::<ColdMigration>() as u128,
                            )?;
                            legacy_losses.push(ColdMigration {
                                number: record.number,
                                id: record.id,
                                parent: *parent,
                            });
                        }
                        installed
                    }
                };
                if let Some(candidate) = candidate {
                    let predecessor = store.read_manifest(parent.point.model)?;
                    objects.recover_comparison_geometry(
                        store,
                        &predecessor,
                        candidate,
                        budget.reserve(store.replay_memory_usage())?.remaining(),
                    )?;
                    self.model_ids.insert(candidate);
                }
            }
            self.planning_peak = self
                .planning_peak
                .max(budget.reserved_bytes() + store.replay_memory_usage());
        }
        if !legacy_losses.is_empty() {
            let store = store.as_ref().expect("legacy comparison geometry store");
            let mut replay = Plan::default();
            let (_, max_job) = super::archive::catalog_capacity(data)?;
            self.prepare(&mut replay, genesis, &rules.order, true, max_job)?;
            let geometry = planner.reserve(
                (legacy_losses.capacity() * size_of::<ColdMigration>()) as u128
                    + legacy_losses.len() as u128 * 128
                    + (fields.len() + reusable.len()) as u128 * 128
                    + Store::opening_memory_at(&root)?
                    + 4 * nacre_store::CHUNK_BYTES as u128,
            )?;
            let replay_workspace = geometry
                .reserve(store.replay_memory_usage())?
                .reserve(replay.additional_memory())?;
            let candidates = cold_migration_candidates(
                (data, prefix),
                (definition, rules),
                catalog,
                &legacy_losses,
                replay_workspace,
            )?;
            self.planning_peak = self.planning_peak.max(replay_workspace.reserved_bytes());
            let available = geometry.remaining().ok_or(Failure::Pending)?;
            store.limit_replay_memory(available)?;
            for (record, candidate) in legacy_losses.into_iter().zip(candidates) {
                let budget = geometry.reserve(store.replay_memory_usage())?;
                let prior = record.parent.point.model;
                let prior_memory = store.manifest_read_memory(prior)?;
                let budget = budget.reserve(prior_memory)?;
                let predecessor = store.read_manifest(prior)?;
                objects.recover_comparison_geometry(
                    store,
                    &predecessor,
                    candidate,
                    budget.remaining(),
                )?;
                self.model_ids.insert(candidate);
                self.planning_peak = self
                    .planning_peak
                    .max(geometry.reserved_bytes() + prior_memory + store.replay_memory_usage());
            }
        }
        Ok(store)
    }

    fn planner_memory(&self) -> u128 {
        self.prefix_memory
            + self.releases.len() as u128 * 256
            + self.model_inputs.len() as u128 * 192
            + self.model_ids.len() as u128 * 128
            + self
                .model_inputs
                .iter()
                .filter_map(|input| input.models.as_ref())
                .map(|ids| (ids.capacity() * size_of::<nacre_codec::Hash>()) as u128)
                .sum::<u128>()
    }

    fn scoring_memory(&self, manifest: &Manifest) -> Result<u128> {
        let mut bytes = 0;
        if self.panels > 0 || self.consumed_siblings > 0 || self.dispute_scoring {
            let (endpoint, scratch) = super::scoring::endpoint_memory(manifest, true)?;
            bytes = super::policy1::panel_memory::ScoreReservation::ReplayBackend
                .planned(endpoint * 2 + scratch);
        }
        bytes += self.active_check;
        if self.provider_scoring {
            bytes = bytes.max(provider_scoring_memory(manifest)?);
        }
        Ok(bytes)
    }

    pub fn active_check_memory(&self) -> u128 {
        self.active_check
    }

    pub fn include_rules(&mut self, rules: &crate::OrderParameters) {
        self.max_maturity = self.max_maturity.max(rules.value(7, "Maturity"));
    }

    pub fn prepare(
        &self,
        plan: &mut Plan,
        manifest: &Manifest,
        rules: &crate::OrderParameters,
        extend_index: bool,
        max_problem: u128,
    ) -> Result<()> {
        plan.category(Category::WorkHistory).additional_memory += self.prefix_memory;
        plan.category(Category::DisputeInputs).additional_memory += self.proof_bytes
            + self
                .proofs
                .saturating_mul(2 * (size_of::<super::Verdict>() + 64) as u128);
        if self.records == 0 {
            return Ok(());
        }
        let histories = history_bytes(self.records)
            + self.records * tree_entry_bytes::<(Hash, crate::CheckedBlock)>();
        let work = plan.category(Category::WorkHistory);
        work.retained_memory += histories;
        work.additional_memory += LIGHT_WORK_BYTES
            + histories
            + self.records
                * (size_of::<crate::CheckedBlock>() + size_of::<super::BlockHeader>() + 64) as u128
            + self.retained_cursor_entries.saturating_mul(
                (2 * (size_of::<crate::CheckedBlock>() + 2 * size_of::<u64>())) as u128,
            );
        if extend_index {
            plan.category(Category::DisputeInputs).additional_memory += self.records
                * RetainedInputs::INDEX_BYTES
                + self.sibling_payload_slots * RetainedInputs::PAYLOAD_INDEX_BYTES;
        }
        plan.category(Category::Staging).additional_memory +=
            self.largest_input + 2 * super::archive::RECORD_BUFFER_BYTES as u128;
        let resident_ledger = self.journal_index_entries.map_or_else(
            || {
                nacre_ledger::Ledger::replay_capacity_bytes(
                    self.records,
                    self.actions,
                    self.max_maturity.max(rules.value(7, "Maturity")),
                    self.producers.len() as u128 + self.unknown_producers,
                )
            },
            |entries| {
                nacre_ledger::Ledger::replay_tree_growth_bytes(self.records, self.actions)
                    + nacre_ledger::Ledger::replay_index_growth_bytes(entries)
            },
        );
        plan.category(Category::Ledger).additional_memory += resident_ledger;
        // Decoding one body is transient. Do not retain its payloads in the
        // per-branch index estimate.
        plan.category(Category::Staging).additional_memory += self.largest_body.saturating_mul(2);
        plan.category(Category::PermanentFacts).additional_memory += self.records * 256;
        let registration_index =
            self.registration_candidates * tree_entry_bytes::<((Hash, u64), (Hash, usize))>();
        let historical = plan.category(Category::HistoricalViews);
        historical.retained_memory += registration_index;
        historical.additional_memory += self.records * (8192 + snapshot_entry_memory())
            + self.body.min(self.records * rules.value(6, "CommitBytes"))
            + registration_index;
        plan.category(Category::Seals).additional_memory += self.body.min(
            self.records * nacre_ledger::EXAM_POSTS as u128 * nacre_ledger::EXAM_POST_BYTES as u128,
        );
        plan.category(Category::Novelty).additional_memory += self.body.min(
            self.records * nacre_ledger::EXAM_POSTS as u128 * nacre_ledger::EXAM_POST_BYTES as u128,
        );
        if self.panels > 0 || self.consumed_siblings > 0 || self.dispute_scoring {
            plan.category(Category::CacheAndScales).logical =
                nacre_scorer::cost::packed_bytes(manifest.config())?;
            let jobs = draw_jobs_memory(max_problem);
            plan.category(Category::ItemChecks).additional_memory += (self.rows - self.active_rows)
                * 640
                + self.panels.saturating_mul(jobs)
                + self.active_retained
                + self.active_scan
                + self
                    .consumed_siblings
                    .saturating_mul(max_problem.saturating_mul(2))
                + self
                    .endpoints
                    .saturating_mul(manifest.stats().encoded_bytes * 4);
        }
        plan.category(Category::CacheAndScales).additional_memory +=
            self.scoring_memory(manifest)?;
        Ok(())
    }
}

pub(super) fn snapshot_entry_memory() -> u128 {
    super::coordinator::replay_entry_memory()
}

pub(super) fn sibling_decode_memory(
    input: &super::BlockInput,
    header: &super::BlockHeader,
    version: crate::BlockVersion,
) -> u128 {
    let rows = if version == crate::BlockVersion::Prepared {
        u128::from(header.item_count)
            .min(input.body.len() as u128 / super::body::Item::MIN_ENCODED_LEN as u128)
    } else {
        0
    };
    3 * input.body.len() as u128
        + u128::from(header.tx_count).min(input.body.len() as u128) * 1024
        + rows * size_of::<super::body::Item>() as u128
}

pub(super) fn sibling_record_memory(record: archive::InputLocation) -> u128 {
    // A prepared row can occupy the decoded Item and its bounded lists.
    // An active row scan only needs its bounded window and frontier.
    let body = u128::from(record.body_bytes);
    record.load_bytes() + 8 * body
}

pub(super) fn draw_jobs_memory(largest_object: u128) -> u128 {
    nacre_exam::DRAW_ROWS as u128
        * (2 * largest_object + 2 * size_of::<super::scoring::Job>() as u128)
}

pub(super) fn provider_scoring_memory(manifest: &Manifest) -> Result<u128> {
    let (endpoint, scratch) = super::scoring::endpoint_memory(manifest, false)?;
    Ok(endpoint + scratch + 2 * manifest_memory(manifest))
}

#[cfg(not(windows))]
pub(super) fn genesis_manifest(genesis: &nacre_rules::Genesis) -> Result<Manifest> {
    genesis_manifest_bounded(genesis, Some(u128::MAX))
}

fn genesis_manifest_bounded(
    genesis: &nacre_rules::Genesis,
    memory: Option<u128>,
) -> Result<Manifest> {
    use nacre_model::{Config, Profile};
    let admit = |config: Config| {
        let layout = Manifest::layout_stats(&config)?;
        check_planning_memory(
            2 * layout.encoded_bytes
                + layout.tensors as u128 * 512
                + layout.chunk_references as u128 * 96,
            memory,
        )
    };
    admit(Config::nacre_tiny())?;
    let tiny = Manifest::genesis(Profile::NacreTiny)?;
    if genesis.network != nacre_codec::Network::Mainnet && tiny.model_hash() == genesis.zero_model {
        return Ok(tiny);
    }
    drop(tiny);
    admit(Config::nacre())?;
    let model = Manifest::genesis(Profile::Nacre)?;
    super::require(model.model_hash() == genesis.zero_model, "genesis model")?;
    Ok(model)
}

pub(super) fn manifest_memory(manifest: &Manifest) -> u128 {
    // The canonical table has decoded tensor geometry and two digest indexes
    // in addition to the file encoding. Count distinct fields independently.
    manifest.stats().encoded_bytes * 2
        + manifest.tensors().len() as u128 * 512
        + manifest.fields().len() as u128 * 96
}

pub(super) fn model_pin_memory(manifest: &Manifest, store: &Path) -> u128 {
    // At most one path per distinct field plus the manifest. A segment can
    // share one path across several verified fields.
    let entry = 2 * size_of::<(std::sync::Arc<Path>, Metadata)>() + store.as_os_str().len() + 192;
    (manifest.fields().len() as u128 + 1) * entry as u128
}

fn cold_plan(
    data: &Path,
    scratch: Option<&Path>,
    manifest: &Manifest,
    rules: &crate::OrderParameters,
    demand: &ReplayDemand,
    recovered: Option<&Store>,
    available: Option<u128>,
) -> Result<Plan> {
    let mut plan = Plan::default();
    let inventory = MemoryAllowance::new(available).reserve(
        manifest_memory(manifest)
            + demand.planner_memory()
            + recovered.map_or(0, Store::replay_memory_usage),
    )?;
    plan.bound_inventory(inventory);
    if scratch.is_none() {
        plan.inventory(data, node_file)?;
    }
    let lookback = plan.category(Category::Lookback);
    lookback.logical = demand.journal_bytes;
    lookback.additional_memory += demand.controls * (size_of::<crate::Conflict>() as u128 + 64);
    if scratch.is_some() {
        // Readers retain earlier publications until the audit boundary is known.
        lookback.additional_memory +=
            demand.heads * super::coordinator::inspection_publication_memory();
    }
    plan.model(manifest);
    plan.category(Category::CanonicalModel).additional_memory += 2 * manifest_memory(manifest);
    plan.category(Category::Staging).additional_memory +=
        2 * super::archive::RECORD_BUFFER_BYTES as u128;
    plan.category(Category::CacheAndScales).logical =
        nacre_scorer::cost::packed_bytes(manifest.config())?;
    let (catalog_entries, max_job) = super::archive::catalog_capacity(data)?;
    plan.category(Category::LivePools).additional_memory = u128::from(catalog_entries) * 128;
    let encoded = manifest.stats().encoded_bytes;
    let root = data.join("model");
    let target = scratch.unwrap_or(&root);
    plan.category(Category::CanonicalModel).additional_memory += model_pin_memory(manifest, target);
    let initial = if scratch.is_some() {
        encoded
    } else if let Some(store) = recovered {
        plan_replay_model_writes(&mut plan, store)?;
        0
    } else if Store::manifest_reusable_at(&root, manifest)? {
        0
    } else {
        encoded
    };
    let install = target.join(".staging");
    let mut fields = BTreeMap::new();
    let mut new_shards = BTreeSet::new();
    let mut largest = None::<Manifest>;
    let mut largest_scoring = demand.scoring_memory(manifest)?;
    for &id in &demand.model_ids {
        if id == manifest.model_hash() {
            continue;
        }
        let file = root.join("manifests").join(hex(&id));
        if let Ok(metadata) = fs::symlink_metadata(file) {
            let bytes =
                u128::from(metadata.len()) * 8 + largest.as_ref().map_or(0, manifest_memory);
            let allowance =
                inventory.reserve(plan.inventory_memory() + fields.len() as u128 * 128)?;
            allowance.check(bytes)?;
            plan.note_planning_peak(allowance.reserved_bytes() + bytes);
        }
        let version = match Store::read_manifest_at(&root, id) {
            Ok(version) => version,
            Err(nacre_store::Error::Unavailable(_)) => {
                recovered.ok_or(Failure::Pending)?.read_manifest(id)?
            }
            Err(error) => return Err(error.into()),
        };
        if demand.canonical_model == Some(id) {
            plan.model(&version);
        }
        if scratch.is_some() {
            plan.writes(
                &install,
                Category::CanonicalModel,
                version.stats().encoded_bytes,
            )?;
            for (&digest, &elements) in version.fields() {
                let bytes = plan.inventory_memory()
                    + manifest_memory(&version)
                    + largest.as_ref().map_or(0, manifest_memory)
                    + (fields.len() as u128 + 1) * 128;
                inventory.check(bytes)?;
                plan.note_planning_peak(inventory.reserved_bytes() + bytes);
                match fields.entry(digest) {
                    std::collections::btree_map::Entry::Occupied(prior) => {
                        super::require(*prior.get() == elements, "model field length")?;
                    }
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        if digest != nacre_store::zero_hash(elements)? {
                            plan.writes(&install, Category::CanonicalModel, elements as u128 * 4)?;
                            if new_shards.insert(digest[0]) {
                                let shard =
                                    target.join("chunks").join(format!("{:02x}", digest[0]));
                                plan.new_directory(&shard, Category::CanonicalModel)?;
                            }
                        }
                        slot.insert(elements);
                    }
                }
            }
        }
        plan.category(Category::CanonicalModel).additional_memory +=
            model_pin_memory(&version, target);
        largest_scoring = largest_scoring.max(demand.scoring_memory(&version)?);
        if manifest_memory(&version) > manifest_memory(largest.as_ref().unwrap_or(manifest)) {
            largest = Some(version);
        }
    }
    let work_model = largest.as_ref().unwrap_or(manifest);
    demand.prepare(&mut plan, work_model, rules, true, max_job)?;
    plan.category(Category::CacheAndScales).additional_memory = largest_scoring;
    plan.note_planning_peak(demand.planning_peak);
    plan.writes(&install, Category::CanonicalModel, initial)?;
    if scratch.is_none() {
        let chain = data.join("chain");
        for (size, count) in [
            (
                archive::Archive::VERDICT_MAX_BYTES,
                demand.panels - demand.active_panels,
            ),
            (
                archive::Archive::ACTIVE_VERDICT_MAX_BYTES,
                demand.active_panels,
            ),
        ] {
            plan.writes_repeated(&chain, Category::ItemChecks, size, count)?;
            // Native Windows publication keeps a redo copy of each recovery file.
            if cfg!(windows) {
                plan.writes_repeated(&chain, Category::Staging, size, count)?;
            }
        }
        let registrations = data.join(archive::REGISTRATION_DIR);
        plan.new_directory(&registrations, Category::HistoricalViews)?;
        plan.writes_files(
            &registrations,
            Category::HistoricalViews,
            demand.registration_bytes,
            demand.registration_files,
        )?;
        plan.writes(
            &registrations,
            Category::Staging,
            demand.registration_staging,
        )?;
    }
    // The tokenizer remains loaded during replay. Its retained bytes are
    // also new headroom for a cold process. Loading peaks before replay.
    let serving = plan.category(Category::Serving);
    serving.retained_memory += nacre_text::LOAD_RETAINED_HEAP_BYTES;
    serving.additional_memory += nacre_text::LOAD_RETAINED_HEAP_BYTES;
    plan.note_planning_peak(manifest.stats().encoded_bytes + nacre_text::LOAD_PEAK_HEAP_BYTES);
    Ok(plan)
}

/// The bootstrap footprint common to a read-only report and the opener.
pub(super) struct Bootstrap<'a> {
    path: &'a Path,
    scratch: Option<&'a Path>,
    plan: Plan,
    memory: Option<u128>,
    base_memory: u128,
    establish_catalog_marker: bool,
}

impl<'a> Bootstrap<'a> {
    pub fn measure(
        (path, scratch): (&'a Path, Option<&'a Path>),
        prefix: &super::archive::JournalPrefix,
        genesis: &nacre_rules::Genesis,
        table: &nacre_rules::ParameterTable,
        identity: (u128, u128),
        catalog: (bool, Option<&std::sync::Arc<super::Tokenizer>>),
        memory: Option<u128>,
    ) -> Result<Self> {
        use super::archive::Archive;
        let (public, _) = catalog;
        let allowance = MemoryAllowance::new(memory).reserve(identity.1)?;
        let genesis_memory = allowance.reserve(prefix.memory_bytes())?;
        let model = genesis_manifest_bounded(genesis, genesis_memory.remaining())?;
        let rules = std::sync::Arc::new(super::Rules::new(table)?);
        let workspace = allowance.reserve(manifest_memory(&model) + report_workspace())?;
        let mut demand = ReplayDemand::journal(path, prefix, genesis, &rules, workspace)?;
        let recovered = demand.recover_geometry(
            (path, prefix),
            &model,
            (genesis, &rules),
            catalog,
            workspace,
        )?;
        let mut plan = cold_plan(
            path,
            scratch,
            &model,
            &rules.order,
            &demand,
            recovered.as_ref(),
            memory,
        )?;
        plan.category(Category::Lookback).additional_memory += identity.1;
        let target = scratch.unwrap_or(path);
        if scratch.is_some() {
            plan.new_directory(target, Category::Staging)?;
            plan.directory(target, Category::CanonicalModel)?;
            for _ in 0..4 {
                plan.directory(target, Category::CanonicalModel)?;
            }
            plan.record_writes(target, Category::CanonicalModel, 0, WriteSize::File(0), 1)?;
        } else {
            Archive::plan_open(path, &mut plan)?;
            let chain = path.join("chain");
            plan.writes(&chain, Category::Lookback, identity.0)?;
            prefix.plan_inventory_install(&mut plan, &chain)?;
            Archive::plan_commit_metadata(
                &mut plan,
                &chain,
                Category::ItemChecks,
                prefix.next_slot(),
                demand.panels,
            )?;
            let upgrades = path.join("upgrades");
            plan.new_directory(&upgrades, Category::StagedPools)?;
            plan.category(Category::StagedPools).additional_memory +=
                super::upgrade::opening_memory(path)?;
            if public && !super::upgrade::genesis_rules_present(path, genesis.rules) {
                plan.writes(
                    &upgrades,
                    Category::StagedPools,
                    super::upgrade::GENESIS_RULES_BYTES as u128,
                )?;
            }
            let exam = path.join("exam");
            plan.new_directory(&exam, Category::LivePools)?;
            plan.new_lock(&exam.join("objects.v1"), Category::LivePools)?;
            let store = path.join("model");
            plan.category(Category::CanonicalModel).additional_memory +=
                Store::opening_memory_at(&store)?;
            plan.new_directory(&store, Category::CanonicalModel)?;
            for name in ["chunks", "manifests", ".staging", "segments"] {
                plan.new_directory(&store.join(name), Category::CanonicalModel)?;
            }
            plan.new_lock(&store.join(".write-lock"), Category::CanonicalModel)?;
        }
        let establish_catalog_marker = scratch.is_none()
            && prefix.has_records()
            && !path.join("exam").join("length.v1").try_exists()?;
        plan.files.clear();
        plan.roots.clear();
        plan.inventory_paths.clear();
        let base_memory = plan.replay_memory();
        Ok(Self {
            path,
            scratch,
            plan,
            memory,
            base_memory,
            establish_catalog_marker,
        })
    }

    pub fn catalog_memory(&self) -> super::archive::CatalogMemory {
        super::archive::CatalogMemory {
            base: self.base_memory,
            available: self.memory,
        }
    }

    pub fn report(
        &self,
        catalog: super::archive::CatalogDemand,
        source: &dyn Source,
    ) -> Result<Report> {
        self.report_with_stage(catalog, source, true)
    }

    pub fn report_remaining(
        &self,
        catalog: super::archive::CatalogDemand,
        source: &dyn Source,
    ) -> Result<Report> {
        self.report_with_stage(catalog, source, false)
    }

    fn report_with_stage(
        &self,
        catalog: super::archive::CatalogDemand,
        source: &dyn Source,
        include_stage: bool,
    ) -> Result<Report> {
        let mut plan = self.plan.checkpoint();
        plan.category(Category::LivePools).additional_memory += catalog.memory();
        if self.scratch.is_none() && catalog.append != 0 {
            plan.category(Category::Staging).additional_memory +=
                2 * super::archive::COPY_BUFFER_BYTES as u128;
            let exam = self.path.join("exam");
            if include_stage {
                plan.writes(&exam, Category::Staging, catalog.append)?;
            }
            plan.append(&exam, Category::LivePools, catalog.append)?;
            plan.writes(&exam, Category::LivePools, 8)?;
            if self.establish_catalog_marker {
                plan.writes(&exam, Category::LivePools, 8)?;
            }
        }
        plan.report_with_memory(source, self.memory)
    }
}

/// A capacity-admitted inspection of one captured journal prefix.
pub struct PreparedInspection<'a> {
    pub(super) path: &'a Path,
    pub(super) scratch: &'a Path,
    pub(super) snapshot: super::archive::InspectionSnapshot,
    pub(super) bootstrap: Bootstrap<'a>,
}

/// Admit the scratch volume and the replay set before loading inspection inputs.
/// The allowance for caller-owned input decoding is measured from its local files.
pub fn prepare_inspection<'a>(
    (path, scratch): (&'a Path, &'a Path),
    genesis: &nacre_rules::Genesis,
    table: &nacre_rules::ParameterTable,
    input_memory: u128,
    source: &dyn Source,
) -> Result<PreparedInspection<'a>> {
    super::require(genesis.parameters == table.hash(), "genesis parameters")?;
    let (scratch_parent, _) = existing(scratch)?;
    super::require(
        !scratch_parent
            .canonicalize()?
            .starts_with(path.canonicalize()?),
        "inspection scratch directory",
    )?;
    let memory = source.try_memory()?;
    check_planning_memory(input_memory, memory)?;
    let snapshot = super::archive::InspectionSnapshot::capture(path, memory)?;
    let mut bootstrap = Bootstrap::measure(
        (path, Some(scratch)),
        &snapshot.prefix,
        genesis,
        table,
        (0, snapshot.identity_memory()),
        (true, None),
        memory,
    )?;
    bootstrap.plan.category(Category::Staging).additional_memory += input_memory;
    bootstrap.base_memory += input_memory;
    bootstrap.report(Default::default(), source)?.admit()?;
    Ok(PreparedInspection {
        path,
        scratch,
        snapshot,
        bootstrap,
    })
}

/// Cache the headroom snapshot used to reserve an incrementally measured
/// disposable stage. Every check charges the entire stage through its peak.
pub(super) struct BootstrapProbe<'a> {
    source: &'a dyn Source,
    filesystems: std::sync::Mutex<BTreeMap<PathBuf, Option<FilesystemCapacity>>>,
}

impl<'a> BootstrapProbe<'a> {
    pub fn new(source: &'a dyn Source) -> Self {
        Self {
            source,
            filesystems: Default::default(),
        }
    }
}

impl Source for BootstrapProbe<'_> {
    fn disk(&self, path: &Path) -> Option<u128> {
        self.source.disk(path)
    }

    fn memory(&self) -> Option<u128> {
        self.source.memory()
    }

    fn held_work_memory(&self) -> Option<u128> {
        self.source.held_work_memory()
    }

    fn try_disk(&self, path: &Path) -> io::Result<Option<u128>> {
        self.source.try_disk(path)
    }

    fn try_memory(&self) -> io::Result<Option<u128>> {
        self.source.try_memory()
    }

    fn try_filesystem(&self, path: &Path) -> io::Result<Option<FilesystemCapacity>> {
        let mut cache = self.filesystems.lock().expect("bootstrap measurements");
        if let Some(measured) = cache.get(path) {
            return Ok(measured.clone());
        }
        let measured = self.source.try_filesystem(path)?;
        cache.insert(path.to_owned(), measured.clone());
        Ok(measured)
    }
}

/// Report a local node without opening a writer or consulting a publisher.
pub fn preflight_local(
    data: &Path,
    genesis: &nacre_rules::Genesis,
    table: &nacre_rules::ParameterTable,
    source: &dyn Source,
) -> Result<Report> {
    preflight_bootstrap(data, genesis, table, source, true, None)
}

/// Windows node startup: finish an interrupted writer's redo
/// publications under the existing writer lease before the startup
/// preflight measures the root. Preflight and inspection stay read-only.
#[cfg(windows)]
pub fn recover_startup(
    data: &Path,
    genesis: &nacre_rules::Genesis,
    source: &dyn Source,
) -> Result<()> {
    super::archive::Archive::recover_startup(data, genesis.hash(), source.try_memory()?)
}

/// Extend local preflight with verified copies from an operator's local input directory.
pub fn preflight_local_with_catalog(
    data: &Path,
    genesis: &nacre_rules::Genesis,
    table: &nacre_rules::ParameterTable,
    source: &dyn Source,
    catalog: &mut impl nacre_exam::CatalogSource,
) -> Result<Report> {
    preflight_bootstrap(data, genesis, table, source, true, Some(catalog))
}

pub(super) fn preflight_bootstrap(
    data: &Path,
    genesis: &nacre_rules::Genesis,
    table: &nacre_rules::ParameterTable,
    source: &dyn Source,
    public: bool,
    fallback: Option<&mut dyn nacre_exam::CatalogSource>,
) -> Result<Report> {
    use super::archive::{JournalPrefix, measure_genesis_catalog};
    super::require(genesis.parameters == table.hash(), "genesis parameters")?;
    let available = source.try_memory()?;
    let result = (|| {
        let prefix = JournalPrefix::inspect(data, available)?;
        let identity = prefix.identity_budget();
        let bootstrap = Bootstrap::measure(
            (data, None),
            &prefix,
            genesis,
            table,
            identity,
            (public, None),
            available,
        )?;
        let probe = BootstrapProbe::new(source);
        let mut initial = bootstrap.report(Default::default(), &probe)?;
        if initial.memory_shortfall.is_some_and(|bytes| bytes > 0)
            || initial.available_memory.is_none()
        {
            initial.inventory_complete = false;
            return Ok(initial);
        }
        let local_inputs = fallback.is_some();
        // A damaged catalog marker is missing data. It stays
        // `Pending`, as the journal gaps found by `JournalPrefix::inspect` do.
        let (catalog, complete) = match measure_genesis_catalog(
            data,
            genesis,
            prefix.has_records(),
            fallback,
            bootstrap.catalog_memory(),
        ) {
            Ok(measured) => measured,
            Err(Failure::Encoding(_)) => (Default::default(), false),
            Err(error) => return Err(error),
        };
        // With the node's own inputs as the source, a catalog object found
        // nowhere is missing data, not an unmeasured figure. Without a source
        // a fresh root's catalog stays unmeasured (`Unknown`).
        if !complete && local_inputs {
            return Err(Failure::Pending);
        }
        let mut report = bootstrap.report(catalog, &probe)?;
        report.inventory_complete = complete;
        Ok(report)
    })();
    match result {
        Err(Failure::CapacityPending(mut report)) => {
            report.inventory_complete = false;
            Ok(*report)
        }
        other => other,
    }
}

/// Additional working set of a proposed publication, while existing
/// readers, both histories and all backing generations are still pinned.
/// Callers derive the counts from the exact published and incoming suffixes.
#[derive(Clone, Copy, Debug, Default)]
pub struct SwitchDemand {
    /// Checked common prefix copied while constructing the new histories.
    pub common_history_blocks: u128,
    pub attached_blocks: u128,
    pub detached_blocks: u128,
    pub grant_entries: u128,
    pub registration_entries: u128,
    pub retained_pin_bytes: u128,
    pub new_pin_bytes: u128,
    pub replay_scratch_bytes: u128,
    /// Newly required cache and light VM pairs. Current VMs remain charged.
    pub new_light_keys: u128,
    /// Load another tokenizer while the previous generation remains pinned.
    pub replace_tokenizer: bool,
}

/// Writes belonging to one destination, including separately allocated
/// temporary files, replacement metadata and any native redo or backup files.
#[derive(Clone, Copy, Debug)]
pub struct SwitchGrowth<'a> {
    pub path: &'a Path,
    pub category: Category,
    pub bytes: u128,
    pub files: u128,
}

/// Check a switch before staging the suffix or writing its publication.
/// This is an admission report. The writers still acquire measured growth
/// at the destination, while the work account holds actual VM reservations.
pub fn preflight_switch(
    demand: &SwitchDemand,
    growth: &[SwitchGrowth<'_>],
    source: &dyn Source,
) -> Result<Report> {
    let mut plan = Plan::default();
    let work = plan.category(Category::WorkHistory);
    work.retained_memory = source.held_work_memory().unwrap_or(0);
    work.additional_memory = history_bytes(
        demand
            .common_history_blocks
            .saturating_add(demand.attached_blocks),
    )
    .saturating_add(light_work_bytes(demand.new_light_keys));
    let last_pins = plan.category(Category::CanonicalModel);
    last_pins.retained_memory = demand.retained_pin_bytes;
    last_pins.additional_memory = demand.new_pin_bytes;
    plan.category(Category::HistoricalViews).additional_memory = demand
        .grant_entries
        .saturating_mul(tree_entry_bytes::<(Hash, u64)>())
        .saturating_add(
            demand
                .registration_entries
                .saturating_mul(tree_entry_bytes::<((Hash, u64), (Hash, usize))>()),
        );
    let suffix = demand
        .attached_blocks
        .saturating_add(demand.detached_blocks);
    plan.category(Category::Staging).additional_memory = suffix
        .saturating_mul(size_of::<Hash>() as u128)
        .saturating_add(demand.replay_scratch_bytes);
    let serving = plan.category(Category::Serving);
    serving.retained_memory = nacre_text::LOAD_RETAINED_HEAP_BYTES;
    if demand.replace_tokenizer {
        serving.additional_memory = nacre_text::LOAD_RETAINED_HEAP_BYTES;
        // A replacement may be loaded before replay, with the old generation
        // still reflected in measured headroom.
        plan.note_planning_peak(nacre_text::LOAD_PEAK_HEAP_BYTES);
    }
    for write in growth.iter().filter(|write| write.bytes != 0) {
        plan.writes_files(write.path, write.category, write.bytes, write.files)?;
    }
    plan.report(source)
}

fn hex(hash: &nacre_codec::Hash) -> String {
    use std::fmt::Write;
    let mut value = String::with_capacity(64);
    for byte in hash {
        write!(value, "{byte:02x}").expect("writing to String");
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "nacre-capacity-{}-{}",
                std::process::id(),
                nacre_crypto::private_sample_word().unwrap(),
            ));
            archive::private_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Limit(u128);
    impl Source for Limit {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(self.0)
        }
        fn memory(&self) -> Option<u128> {
            Some(self.0)
        }
    }

    #[test]
    fn append_requires_measured_byte_headroom() {
        struct NoMeasurement;
        impl Source for NoMeasurement {
            fn disk(&self, _: &Path) -> Option<u128> {
                None
            }

            fn memory(&self) -> Option<u128> {
                Some(u128::MAX)
            }
        }

        let dir = Scratch::new();
        let file = dir.0.join("append");
        fs::write(&file, []).unwrap();
        let mut plan = Plan::default();
        plan.append(&file, Category::Lookback, 4096).unwrap();
        let report = plan.report(&NoMeasurement).unwrap();
        assert_eq!(report.filesystems[0].required, 4096);
        assert_eq!(report.filesystems[0].required_files, 0);
        assert_eq!(report.fit(), Fit::Unknown);
        assert!(matches!(report.admit(), Err(Failure::CapacityPending(_))));
    }

    #[test]
    fn standalone_export_keeps_original_memory_measurement() {
        struct GrowingMemory(std::sync::atomic::AtomicUsize);
        impl Source for GrowingMemory {
            fn disk(&self, _: &Path) -> Option<u128> {
                Some(u128::MAX)
            }

            fn memory(&self) -> Option<u128> {
                use std::sync::atomic::Ordering;
                Some(if self.0.fetch_add(1, Ordering::Relaxed) == 0 {
                    1_000_000
                } else {
                    u128::MAX
                })
            }
        }
        let dir = Scratch::new();
        let store = Store::open(dir.0.join("model")).unwrap();
        let manifest =
            Manifest::build(nacre_model::Config::nacre_tiny(), |_, geometry, ordinal| {
                nacre_store::zero_hash(geometry.chunk_elements(ordinal)?)
            })
            .unwrap();
        let report = preflight_export(
            &store,
            &manifest,
            &dir.0.join("export"),
            None,
            ExportDemand {
                bytes: 1,
                files: 1,
                memory: 2_000_000,
            },
            &GrowingMemory(std::sync::atomic::AtomicUsize::new(0)),
        )
        .unwrap();
        assert_eq!(report.available_memory, Some(1_000_000));
        assert_eq!(report.fit(), Fit::Short);
    }

    #[test]
    fn successive_phases_share_memory_but_keep_overlapping_buffers() {
        let mut plan = Plan::default();
        plan.category(Category::Ledger).additional_memory = 64;
        let mut read = Plan::default();
        read.category(Category::Staging).additional_memory = 32;
        read.category(Category::Lookback).additional_memory = 80;
        plan.add_phase(read);
        let mut score = Plan::default();
        score.category(Category::CacheAndScales).additional_memory = 96;
        plan.add_phase(score);

        assert_eq!(plan.additional_memory(), 176);
        assert_eq!(
            plan.checkpoint().report(&Limit(175)).unwrap().fit(),
            Fit::Short
        );
        assert_eq!(plan.report(&Limit(176)).unwrap().fit(), Fit::Fits);
    }

    #[test]
    fn each_replay_audit_reserves_its_own_file_block() {
        // Measured on an absolute directory: the Windows host opens only
        // drive-absolute paths.
        let scratch = Scratch::new();
        let path = scratch.0.as_path();
        let block = u128::from(
            Host.filesystem(path)
                .unwrap()
                .allocation_unit
                .unwrap()
                .get(),
        );
        let build = |available| {
            let mut plan = Plan::default();
            plan.writes_repeated(path, Category::ItemChecks, 34, 3)
                .unwrap();
            plan.report(&Limit(available)).unwrap()
        };
        let report = build(3 * block);
        assert_eq!(report.filesystems[0].required, 3 * block);
        assert_eq!(
            report.categories[&Category::ItemChecks].additional_disk,
            102
        );
        report.check().unwrap();
        let short = build(3 * block - 1);
        assert!(matches!(short.admit(), Err(Failure::CapacityPending(_))));
    }

    #[test]
    fn catalog_marker_rounds_separately_and_nested_volumes_share_pool_headroom() {
        struct Mounts<'a>(&'a Path, u128, u128, u128);
        impl Source for Mounts<'_> {
            fn disk(&self, _: &Path) -> Option<u128> {
                None
            }
            fn filesystem(&self, path: &Path) -> Option<FilesystemCapacity> {
                let (volume, pool) = if path.starts_with(self.0.join("nested")) {
                    ("nested", true)
                } else if path.starts_with(self.0.join("source")) {
                    ("source", false)
                } else {
                    ("destination", true)
                };
                Some(FilesystemCapacity {
                    volume: volume.into(),
                    mount: volume.into(),
                    allocation_unit: std::num::NonZeroU64::new(1024),
                    available: Headroom {
                        bytes: Some(999_999),
                        files: Some(self.3),
                    },
                    quota: (volume == "destination").then(|| SharedCapacity {
                        id: "destination-quota".into(),
                        available: Headroom {
                            bytes: Some(self.1),
                            files: Some(10),
                        },
                    }),
                    pool: pool.then(|| SharedCapacity {
                        id: "shared-pool".into(),
                        available: Headroom {
                            bytes: Some(self.2),
                            files: Some(10),
                        },
                    }),
                })
            }
            fn memory(&self) -> Option<u128> {
                Some(u128::MAX)
            }
        }

        let root = std::env::temp_dir().join(format!(
            "nacre-capacity-mounts-{}-{}",
            std::process::id(),
            nacre_crypto::private_sample_word().unwrap(),
        ));
        let nested = root.join("nested");
        let source = root.join("source");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir(&source).unwrap();
        let limit = |quota, pool, files| {
            let mut plan = Plan::default();
            // The activation and proposal planners reserve the catalog append
            // and its eight-byte marker with two calls to writes.
            plan.writes(&root, Category::StagedPools, 1016).unwrap();
            plan.writes(&root, Category::StagedPools, 8).unwrap();
            plan.writes(&nested.join("missing-stage"), Category::Export, 1)
                .unwrap();
            plan.writes(&source, Category::CanonicalModel, 1).unwrap();
            plan.report(&Mounts(&root, quota, pool, files)).unwrap()
        };
        let report = limit(2048, 3072, 2);
        assert_eq!(report.fit(), Fit::Fits);
        assert_eq!(report.filesystems.len(), 3);
        assert_eq!(report.filesystems[0].required, 2048);
        assert_eq!(report.filesystems[0].required_files, 2);
        assert_eq!(report.filesystems[1].required, 1024);
        assert_eq!(limit(2047, 3072, 2).filesystems[0].shortfall, Some(1));
        assert_eq!(limit(2048, 3071, 2).fit(), Fit::Short);
        assert_eq!(limit(2048, 3072, 1).filesystems[0].file_shortfall, Some(1));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cold_recovery_reserves_an_allocation_for_each_panel_file() {
        struct DiskLimit(u128);
        impl Source for DiskLimit {
            fn disk(&self, _: &Path) -> Option<u128> {
                Some(self.0)
            }

            fn memory(&self) -> Option<u128> {
                Some(u128::MAX)
            }
        }

        let tree = Scratch::new();
        let chain = tree.0.join("chain");
        let manifests = tree.0.join("model").join("manifests");
        for dir in [&chain, &manifests, &tree.0.join(archive::REGISTRATION_DIR)] {
            archive::private_dir(dir).unwrap();
        }
        let rules =
            crate::OrderParameters::from_table(&nacre_rules::ParameterTable::private_tiny())
                .unwrap();
        let model = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        fs::write(manifests.join(hex(&model.model_hash())), []).unwrap();
        let unit = u128::from(
            Host.filesystem(&chain)
                .unwrap()
                .allocation_unit
                .unwrap()
                .get(),
        );
        let file_bytes = archive::Archive::VERDICT_MAX_BYTES;
        let files = if cfg!(windows) { 6 } else { 3 };
        let report = |panels, available| {
            let demand = ReplayDemand {
                records: 3,
                panels,
                ..Default::default()
            };
            cold_plan(
                &tree.0,
                None,
                &model,
                &rules,
                &demand,
                None,
                Some(u128::MAX),
            )
            .unwrap()
            .report(&DiskLimit(available))
            .unwrap()
        };
        // The merged cold plan also charges the journal and model writes on
        // this volume. The panel files add one allocation each on top.
        let base = report(0, u128::MAX).filesystems[0].clone();
        let required = base.required + files * file_bytes.div_ceil(unit) * unit;

        for (available, fit) in [
            (required - 1, Fit::Short),
            (required, Fit::Fits),
            (required + 1, Fit::Fits),
        ] {
            let report = report(3, available);
            assert_eq!(report.filesystems.len(), 1);
            assert_eq!(report.filesystems[0].required, required, "{report:?}");
            assert_eq!(
                report.filesystems[0].additional,
                base.additional + files * file_bytes
            );
            assert_eq!(report.fit(), fit);
            println!(
                "Recovery files: unit={unit} required={required} available={available} {fit:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn registration_planning_groups_demand_by_destination_volume() {
        let tree = Scratch::new();
        let chain = tree.0.join("chain");
        fs::create_dir(&chain).unwrap();
        let registrations = tree.0.join(archive::REGISTRATION_DIR);
        std::os::unix::fs::symlink("/dev", &registrations).unwrap();
        // The planning walk follows the prospective destination. The test
        // only samples metadata on the separate filesystem.
        if placement(&fs::metadata(&chain).unwrap(), &chain)
            .unwrap()
            .volume
            == placement(&fs::metadata(&registrations).unwrap(), &registrations)
                .unwrap()
                .volume
        {
            return;
        }

        struct MissingIndex;
        impl Source for MissingIndex {
            fn disk(&self, path: &Path) -> Option<u128> {
                path.ends_with("chain").then_some(u128::MAX)
            }

            fn memory(&self) -> Option<u128> {
                Some(u128::MAX)
            }
        }

        let mut plan = Plan::default();
        plan.writes(&chain, Category::ItemChecks, 73).unwrap();
        plan.writes_files(&registrations, Category::HistoricalViews, 72, 1)
            .unwrap();
        let report = plan.report(&MissingIndex).unwrap();
        let index = report
            .filesystems
            .iter()
            .find(|filesystem| filesystem.path == registrations)
            .unwrap();
        assert_eq!(report.filesystems.len(), 2);
        assert_eq!(index.additional, 72);
        assert_eq!(index.available, None);
        // A volume without free file slots
        // (devfs) is a known shortage even while its byte figure is unknown.
        let expected = if index.file_shortfall.is_some_and(|files| files > 0) {
            Fit::Short
        } else {
            Fit::Unknown
        };
        assert_eq!(report.fit(), expected, "{report:?}");
    }

    #[test]
    fn retained_endpoints_count_toward_serving_disk_use() {
        let tree = Scratch::new();
        let objects = tree.0.join("local-objects");
        fs::create_dir(&objects).unwrap();
        fs::write(objects.join("genesis"), vec![0; 274]).unwrap();
        fs::write(objects.join("header"), vec![0; 591]).unwrap();
        let mut plan = Plan::default();
        plan.inventory(&tree.0, node_file).unwrap();
        let report = plan.report(&Limit(0)).unwrap();
        assert_eq!(
            report.categories[&Category::Serving].current_disk,
            274 + 591
        );
        assert_eq!(report.filesystems[0].current, 274 + 591);
        assert_eq!(report.filesystems[0].required, 0);
    }

    #[test]
    fn registration_planning_follows_publications_and_eligible_fallbacks() {
        let id = |n| [n; 32];
        let mut blocks = BTreeMap::new();
        let mut block = |n, parent, height, scored| {
            blocks.insert(
                id(n),
                RegistrationBlock {
                    parent: id(parent),
                    height,
                    scored,
                    estimate: archive::RegistrationEstimate::unchecked(0),
                },
            );
        };
        block(1, 0, 1, false);
        block(2, 1, 2, true);
        block(3, 2, 3, false);
        // Prior publication and its staged child diverge below the pin.
        block(4, 0, 1, true);
        block(5, 4, 2, false);
        // The fallback forks at the pin before the scored block.
        block(6, 1, 2, false);
        block(7, 6, 3, false);
        // This fork shares the only scored block on the published path.
        block(8, 2, 3, true);
        let publications = BTreeSet::from([id(3), id(4)]);
        for n in 9..=73 {
            block(n, if n == 9 { 3 } else { n - 1 }, u64::from(n) - 5, true);
        }
        for (finalized_height, expected) in [
            (0, &[1, 2, 3, 4, 5, 6, 7][..]),
            (1, &[1, 2, 3, 4, 6, 7][..]),
            (2, &[1, 2, 3, 4][..]),
        ] {
            let head = archive::Publication {
                tip: id(3),
                finalized_height,
            };
            assert_eq!(
                registration_replay_blocks(&blocks, Some(head), &publications),
                expected.iter().copied().map(id).collect(),
            );
        }
    }

    #[test]
    fn cold_start_refuses_previous_tokenizer_estimate_before_opening_writer() {
        let tree = Scratch::new();
        let table = nacre_rules::ParameterTable::private_tiny();
        let model = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        let genesis = nacre_rules::Genesis {
            network: nacre_codec::Network::from_id(4).unwrap(),
            time_ms: 1,
            zero_model: model.model_hash(),
            initial_state: [0; 32],
            rules: [0; 32],
            parameters: table.hash(),
            reward_table: [0; 32],
            pool: [0; 32],
            guards: [0; 32],
            tokenizer: [0; 32],
        };
        struct Memory(u128);
        impl Source for Memory {
            fn disk(&self, _: &Path) -> Option<u128> {
                Some(u128::MAX)
            }
            fn memory(&self) -> Option<u128> {
                Some(self.0)
            }
        }
        let required = model.stats().encoded_bytes + nacre_text::LOAD_PEAK_HEAP_BYTES;
        for (available, fit) in [
            (20_253_355, Fit::Short),
            (required - 1, Fit::Short),
            (required, Fit::Fits),
            (required + 1, Fit::Fits),
        ] {
            let report = preflight_local(&tree.0, &genesis, &table, &Memory(available)).unwrap();
            // Without a catalog source the genesis catalog stays unmeasured.
            // Fit is unknown if memory suffices. A memory shortage is
            // still reported.
            let fit = if fit == Fit::Fits { Fit::Unknown } else { fit };
            assert_eq!(report.fit(), fit, "{available}: {report:?}");
            assert_eq!(report.additional_memory, required);
            assert_eq!(report.retained_memory, nacre_text::LOAD_RETAINED_HEAP_BYTES);
            assert!(!tree.0.join("chain").exists());
            assert!(!tree.0.join("model").exists());
        }
    }

    #[test]
    fn tokenizer_transition_admits_peak_with_existing_generations_and_vms_held() {
        struct Warm(u128);
        impl Source for Warm {
            fn disk(&self, _: &Path) -> Option<u128> {
                Some(u128::MAX)
            }
            fn memory(&self) -> Option<u128> {
                Some(self.0)
            }
            fn held_work_memory(&self) -> Option<u128> {
                Some(light_work_bytes(1))
            }
        }
        let demand = SwitchDemand {
            retained_pin_bytes: 4096,
            replace_tokenizer: true,
            ..Default::default()
        };
        let peak = nacre_text::LOAD_PEAK_HEAP_BYTES;
        for (available, fit) in [
            (20_253_355, Fit::Short),
            (peak - 1, Fit::Short),
            (peak, Fit::Fits),
            (peak + 1, Fit::Fits),
        ] {
            let report = preflight_switch(&demand, &[], &Warm(available)).unwrap();
            assert_eq!(report.fit(), fit);
            assert_eq!(report.additional_memory, peak);
            assert_eq!(
                report.retained_memory,
                demand.retained_pin_bytes
                    + light_work_bytes(1)
                    + nacre_text::LOAD_RETAINED_HEAP_BYTES
            );
            assert_eq!(
                report.memory_shortfall,
                Some(peak.saturating_sub(available))
            );
        }
        let next = SwitchDemand {
            common_history_blocks: 8,
            attached_blocks: 3,
            detached_blocks: 1,
            grant_entries: 5,
            registration_entries: 7,
            new_pin_bytes: 8192,
            new_light_keys: 1,
            ..demand
        };
        let report = preflight_switch(&next, &[], &Warm(u128::MAX)).unwrap();
        assert_eq!(
            report.categories[&Category::WorkHistory].additional_memory,
            history_bytes(11) + light_work_bytes(1)
        );
        assert_eq!(
            report.categories[&Category::Serving].additional_memory,
            nacre_text::LOAD_RETAINED_HEAP_BYTES
        );
        assert_eq!(
            report.categories[&Category::CanonicalModel].additional_memory,
            8192
        );
        let required = report.additional_memory;
        assert_eq!(
            preflight_switch(&next, &[], &Warm(required - 1))
                .unwrap()
                .memory_shortfall,
            Some(1)
        );
        assert_eq!(
            preflight_switch(&next, &[], &Warm(required)).unwrap().fit(),
            Fit::Fits
        );
        assert_eq!(
            preflight_switch(&next, &[], &Warm(required + 1))
                .unwrap()
                .fit(),
            Fit::Fits
        );
    }

    // One plan accounts for all 100 distinct dense replacements as new
    // writes to the 64 GiB disk. Memory holds only the location index.
    #[test]
    fn launch_dense_retained_inputs_do_not_fit_a_64_gib_host() {
        let limit = Limit(64 << 30);
        let manifest = Manifest::genesis(nacre_model::Profile::Nacre).unwrap();
        let rules =
            crate::OrderParameters::from_table(&nacre_rules::ParameterTable::private_tiny())
                .unwrap();
        let dense = manifest.stats().parameters * 4;
        assert_eq!(dense, 2_199_653_888);
        assert_eq!(
            nacre_scorer::cost::packed_bytes(manifest.config()).unwrap(),
            607_627_264
        );
        let dir = Scratch::new();
        let chain = dir.0.join("chain");
        fs::create_dir_all(&chain).unwrap();
        let plan = |payload_per_block| {
            let mut demand = ReplayDemand::default();
            let mut plan = Plan::default();
            for _ in 0..100 {
                demand.add(591 + payload_per_block, 7, None);
                plan.append(&chain, Category::Lookback, 591 + payload_per_block)
                    .unwrap();
            }
            demand
                .prepare(&mut plan, &manifest, &rules, true, 0)
                .unwrap();
            plan.report(&limit).unwrap()
        };
        // A launch workload that fits (12-node 604).
        assert_eq!(plan(0).fit(), Fit::Fits);
        let saturation = plan(dense);
        assert_eq!(saturation.fit(), Fit::Short);
        assert!(
            saturation
                .filesystems
                .iter()
                .any(|fs| fs.shortfall.is_some_and(|n| n > 0))
        );
        assert_eq!(saturation.memory_shortfall, Some(0));
        // Publish the disk needed for saturation (06-consensus 2227).
        assert_eq!(
            saturation.categories[&Category::Lookback].additional_disk,
            100 * (591 + dense)
        );
        assert_eq!(
            saturation.categories[&Category::DisputeInputs].additional_memory,
            100 * RetainedInputs::INDEX_BYTES,
        );
        assert!(saturation.additional_memory < 100 * dense);
    }

    #[cfg(unix)]
    #[test]
    fn each_filesystem_must_fit_even_if_another_has_capacity() {
        let mut plan = Plan::default();
        let a = std::env::temp_dir();
        let b = Path::new("/dev");
        let volume = |path: &Path| {
            placement(&fs::metadata(path).unwrap(), path)
                .unwrap()
                .volume
        };
        if !b.is_dir() || volume(&a) == volume(b) {
            return;
        }
        plan.writes(&a, Category::CanonicalModel, 1).unwrap();
        plan.writes(b, Category::Export, 1 << 20).unwrap();
        let report = plan.report(&Limit(64 << 10)).unwrap();
        assert_eq!(report.filesystems.len(), 2);
        assert!(report.filesystems.iter().any(|fs| fs.shortfall == Some(0)));
        assert_eq!(report.fit(), Fit::Short);
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[test]
fn memory_reader_converts_only_missing_sources_to_absence() {
    assert_eq!(
        memory_source::<String>(Err(io::Error::from_raw_os_error(2))).unwrap(),
        None
    );
    for errno in [5, 13, 23, 24] {
        assert_eq!(
            memory_source::<String>(Err(io::Error::from_raw_os_error(errno)))
                .unwrap_err()
                .raw_os_error(),
            Some(errno),
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn macos_memory_reader_selects_fallback_only_for_an_absent_sample() {
    use std::{
        os::unix::process::ExitStatusExt,
        process::{ExitStatus, Output},
    };

    let pressure = b"The system has 10000 bytes.\nSystem-wide memory free percentage: 41%\n";
    let vm = b"Mach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free: 8.\nPages speculative: 2.\n";
    let sample = |mode: &str, stdout: &[u8]| match mode {
        "missing" => Err(io::Error::from_raw_os_error(2)),
        "denied" => Err(io::Error::from_raw_os_error(13)),
        "failed" | "ok" => Ok(Output {
            status: ExitStatus::from_raw(if mode == "ok" { 0 } else { 1 << 8 }),
            stdout: stdout.to_vec(),
            stderr: vec![],
        }),
        _ => unreachable!(),
    };
    for (first, second, expected, fallback) in [
        ("missing", "ok", Ok(Some(40_960)), true),
        ("failed", "ok", Ok(Some(40_960)), true),
        ("failed", "failed", Ok(None), true),
        ("missing", "missing", Ok(None), true),
        ("denied", "ok", Err(Some(13)), false),
        ("missing", "denied", Err(Some(13)), true),
        ("ok", "denied", Ok(Some(4_000)), false),
    ] {
        let mut used_fallback = false;
        let result = macos_available_memory(|command, args| match command {
            "/usr/bin/memory_pressure" => {
                assert_eq!(args, ["-Q"]);
                sample(first, pressure)
            }
            "/usr/bin/vm_stat" => {
                assert!(args.is_empty());
                used_fallback = true;
                sample(second, vm)
            }
            _ => panic!("unexpected command {command}"),
        });
        assert_eq!(
            result.map_err(|error| error.raw_os_error()),
            expected,
            "{first}/{second}"
        );
        assert_eq!(used_fallback, fallback, "{first}/{second}");
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[test]
fn disk_measurement_with_no_free_descriptors() {
    use super::descriptor_tests::{child, hold};

    let name = concat!(
        module_path!(),
        "::disk_measurement_with_no_free_descriptors"
    );
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let path = std::env::temp_dir();
    let report = |free| {
        let mut plan = Plan::default();
        plan.writes(&path, Category::Staging, 1).unwrap();
        let held = hold(free);
        let result = plan.report_with_memory(&Host, Some(u128::MAX));
        drop(held);
        result
    };
    // macOS measures the path without a descriptor. Linux opens it once and
    // refuses with EMFILE when no descriptor is free.
    let needed = nacre_store::DISK_SAMPLE_DESCRIPTORS;
    if let Some(short) = needed.checked_sub(1) {
        let result = report(short);
        assert!(
            matches!(&result, Err(Failure::Io(error)) if error.raw_os_error() == Some(24)),
            "{:?}",
            result.err()
        );
    }
    assert!(report(needed).unwrap().filesystems[0].available.is_some());
}

/// The two founding branch maxima since genesis with their source
/// coordinates: V over installed releases and B over installed and accepted
/// intermediate endpoints. Unelected page candidates never enter. Kept
/// across switches, undone on rollback and reproduced from checked history.
pub mod maxima {
    use nacre_codec::Hash;
    use nacre_rules::capacity::{Maxima, SafetyPrice};

    use crate::node::{Failure, Result};

    /// The endpoint that reached a maximum.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Source {
        pub height: u64,
        pub model: Hash,
        pub value: u128,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct BranchMaxima {
        pub service: Source,
        pub job: Source,
    }

    /// Prior values of one height's updates.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Undo(BranchMaxima);

    /// How an endpoint entered the branch at a height.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Endpoint {
        /// An installed release: both V and B.
        Installed,
        /// An accepted intermediate endpoint of a batch: B only.
        Intermediate,
    }

    impl BranchMaxima {
        pub fn genesis(model: Hash, price: &SafetyPrice) -> Result<Self> {
            let job = price
                .single()
                .map_err(|_| Failure::Invalid("safety price"))?;
            Ok(Self {
                service: Source {
                    height: 0,
                    model,
                    value: price.service,
                },
                job: Source {
                    height: 0,
                    model,
                    value: job,
                },
            })
        }

        pub fn values(&self) -> Maxima {
            Maxima {
                service: self.service.value,
                job: self.job.value,
            }
        }

        /// Record the endpoints of one checked height in order. A tie keeps
        /// the earlier source.
        pub fn record(
            &mut self,
            height: u64,
            endpoints: &[(Hash, SafetyPrice, Endpoint)],
        ) -> Result<Undo> {
            let undo = Undo(*self);
            for (model, price, kind) in endpoints {
                let job = price
                    .single()
                    .map_err(|_| Failure::Invalid("safety price"))?;
                if job > self.job.value {
                    self.job = Source {
                        height,
                        model: *model,
                        value: job,
                    };
                }
                if *kind == Endpoint::Installed && price.service > self.service.value {
                    self.service = Source {
                        height,
                        model: *model,
                        value: price.service,
                    };
                }
            }
            Ok(undo)
        }

        pub fn undo(&mut self, undo: Undo) {
            *self = undo.0;
        }

        /// Reproduce from checked history on restart.
        pub fn replay<'a>(
            genesis: (Hash, &SafetyPrice),
            heights: impl IntoIterator<Item = (u64, &'a [(Hash, SafetyPrice, Endpoint)])>,
        ) -> Result<Self> {
            let mut maxima = Self::genesis(genesis.0, genesis.1)?;
            for (height, endpoints) in heights {
                maxima.record(height, endpoints)?;
            }
            Ok(maxima)
        }
    }

    #[cfg(test)]
    #[test]
    fn maxima_keep_sources_and_undo() {
        let price = |load: u128, job: u128, service: u128| SafetyPrice {
            load,
            job,
            check: 0,
            panel: 0,
            packed_load: 0,
            service,
        };
        let mut maxima = BranchMaxima::genesis([0; 32], &price(10, 5, 80)).unwrap();
        assert_eq!(
            maxima.values(),
            Maxima {
                service: 80,
                job: 15
            }
        );
        // An intermediate endpoint raises B only.
        let first = [([1; 32], price(20, 10, 200), Endpoint::Intermediate)];
        let undo = maxima.record(5, &first).unwrap();
        assert_eq!(
            maxima.values(),
            Maxima {
                service: 80,
                job: 30
            }
        );
        assert_eq!(maxima.job.height, 5);
        // An installed smaller endpoint keeps the larger earlier values.
        let second = [([2; 32], price(1, 1, 81), Endpoint::Installed)];
        let undo_second = maxima.record(6, &second).unwrap();
        assert_eq!(
            maxima.values(),
            Maxima {
                service: 81,
                job: 30
            }
        );
        assert_eq!((maxima.service.height, maxima.job.model), (6, [1; 32]));
        let replayed = BranchMaxima::replay(
            ([0; 32], &price(10, 5, 80)),
            [(5, &first[..]), (6, &second[..])],
        )
        .unwrap();
        assert_eq!(replayed, maxima);
        maxima.undo(undo_second);
        maxima.undo(undo);
        assert_eq!(
            maxima,
            BranchMaxima::genesis([0; 32], &price(10, 5, 80)).unwrap()
        );
    }
}
