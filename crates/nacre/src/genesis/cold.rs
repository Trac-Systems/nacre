//! Offline, genesis-only verification of retained public-format inputs.
#![allow(
    dead_code,
    reason = "The operator command and checked host handoff callers are pending"
)]

use std::{io, num::NonZeroU64};

use nacre_codec::Hash;
use nacre_exam::StageUsage;
use nacre_host::publish::{StorageAllowance, StorageCharge};
use nacre_rules::ParameterTable;

const PART_BYTES: u64 = 1_048_576;
const VISIT_BYTES: u64 = 1 + 33 + 8;
const EDGE_BYTES: u64 = 1 + 2 * 33;
// The coordinator's packed catalog frame prefixes each wire object with its
// kind, ID and wire length.
const PACKED_CATALOG_HEADER: u64 = 1 + 32 + 8;
// RuleSet links, Formats entries, tokenizer files, and scorer tables.
const DEFINITION_EDGES: u64 = 8 + nacre_rules::DEFINITION_FILES.len() as u64 + 3 + 2;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    kind: u8,
    id: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dependency {
    key: Key,
    bytes: u64,
}

impl Dependency {
    fn new(kind: u8, id: Hash, bytes: u64) -> Self {
        Self {
            key: Key { kind, id },
            bytes,
        }
    }

    fn parts(self) -> u64 {
        self.bytes.div_ceil(PART_BYTES)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Reads {
    bytes: u64,
    files: u64,
}

impl Reads {
    fn add(&mut self, length: u64) -> io::Result<()> {
        *self = Self {
            bytes: add(self.bytes, length)?,
            files: add(self.files, 1)?,
        };
        Ok(())
    }

    fn plus(self, other: Self) -> io::Result<Self> {
        Ok(Self {
            bytes: add(self.bytes, other.bytes)?,
            files: add(self.files, other.files)?,
        })
    }

    fn debit(&mut self, length: u64) -> io::Result<()> {
        *self = self.remaining(Self {
            bytes: length,
            files: 1,
        })?;
        Ok(())
    }

    fn remaining(self, used: Self) -> io::Result<Self> {
        Ok(Self {
            bytes: self.bytes.checked_sub(used.bytes).ok_or_else(capacity)?,
            files: self.files.checked_sub(used.files).ok_or_else(capacity)?,
        })
    }
}

/// All numbers are per retained archive. The storage allowance combines
/// per-file allocation for unpacked dependencies with encoded bytes and
/// frame entries for the packed catalog.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub definition: crate::genesis::Bytes,
    pub read_bytes: u64,
    pub read_files: u64,
    pub copy_bytes: usize,
    pub record_bytes: u64,
    pub storage: StorageAllowance,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Closure {
    stage: StageUsage,
    storage_bytes: u64,
    entries: u64,
}

impl Closure {
    fn include(&mut self, item: Dependency, unit: Option<NonZeroU64>) -> io::Result<()> {
        if item.bytes == 0 {
            return Err(invalid("empty genesis dependency"));
        }
        let stage = StageUsage {
            objects: add(self.stage.objects, 1)?,
            bytes: add(self.stage.bytes, item.bytes)?,
            parts: add(self.stage.parts, item.parts())?,
        };
        if let Some(unit) = unit {
            self.retain(item.bytes, unit)?;
        }
        self.stage = stage;
        Ok(())
    }

    fn retain(&mut self, length: u64, unit: NonZeroU64) -> io::Result<()> {
        let storage_bytes = add(self.storage_bytes, allocated_bytes(length, unit)?)?;
        let entries = add(self.entries, 1)?;
        self.storage_bytes = storage_bytes;
        self.entries = entries;
        Ok(())
    }

    fn include_definition(&mut self, dependencies: &mut Vec<Dependency>) -> io::Result<()> {
        dependencies.sort_unstable_by_key(|item| item.key);
        if dependencies
            .windows(2)
            .any(|pair| pair[0].key == pair[1].key && pair[0].bytes != pair[1].bytes)
        {
            return Err(invalid("ambiguous typed genesis dependency length"));
        }
        // Per-file readers have already been included in physical storage and
        // read admission. Matching format references share one staged object.
        dependencies.dedup_by_key(|item| item.key);
        for &item in dependencies.iter() {
            self.include(item, None)?;
        }
        Ok(())
    }

    fn check_predecessor(self, predecessor: &ParameterTable) -> io::Result<()> {
        // At genesis, active/live and previous attempts are empty. With one
        // complete closure the candidate, live-new and attempted union agree.
        for (name, value) in [
            ("StageBytes", self.stage.bytes),
            ("StageObjects", self.stage.objects),
            ("StageParts", self.stage.parts),
        ] {
            let maximum = predecessor
                .value(10, name)
                .ok_or_else(|| invalid("missing predecessor stage parameter"))?;
            if u128::from(value) > maximum {
                return Err(io::Error::new(io::ErrorKind::StorageFull, name));
            }
        }
        Ok(())
    }

    fn remaining_storage(self, limit: StorageAllowance) -> io::Result<StorageAllowance> {
        limit.check(StorageCharge {
            allocation_unit: NonZeroU64::MIN,
            allocation_units: self.storage_bytes,
            entries: self.entries,
        })?;
        Ok(StorageAllowance {
            bytes: limit.bytes - self.storage_bytes,
            entries: limit.entries - self.entries,
        })
    }
}

fn catalog_record_allowance(total: u64, definition_visits: u64) -> io::Result<u64> {
    let visits = definition_visits
        .checked_mul(VISIT_BYTES)
        .ok_or_else(capacity)?;
    let records = add(visits, DEFINITION_EDGES * EDGE_BYTES)?;
    total.checked_sub(records).ok_or_else(capacity)
}

fn allocated_bytes(bytes: u64, unit: NonZeroU64) -> io::Result<u64> {
    bytes
        .div_ceil(unit.get())
        .checked_mul(unit.get())
        .ok_or_else(capacity)
}

fn add(a: u64, b: u64) -> io::Result<u64> {
    a.checked_add(b).ok_or_else(capacity)
}

fn capacity() -> io::Error {
    io::Error::new(
        io::ErrorKind::StorageFull,
        "local genesis dependency capacity",
    )
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn decode_public_genesis(raw: &[u8]) -> Result<nacre_rules::Genesis, nacre_codec::Error> {
    use nacre_codec::Decode;

    let genesis = nacre_rules::Genesis::decode_exact(raw)?;
    if genesis.network.id() == u32::from_le_bytes(*b"NT1\0") {
        return Err(nacre_codec::Error::InvalidValue("fixture genesis network"));
    }
    Ok(genesis)
}

/// Reject the reserved replay convention even when a Source has legal
/// public-format NBE and uses a tiny private model.
fn fixture_source(source: &nacre_exam::Source) -> bool {
    source.uri.as_str().starts_with("urn:t1:") || source.transform.as_str() == "t1-symbols-v1"
}

fn fixture_notice() -> nacre_exam::ObjectKey {
    use nacre_codec::Encode;
    use nacre_exam::{Blob, ObjectKey, ObjectKind};

    let blob = Blob {
        data: nacre_codec::BoundedBytes::new(b"Apache-2.0/T1/TEST-ONLY".to_vec())
            .expect("fixed fixture notice length"),
    };
    ObjectKey::from_wire(ObjectKind::Blob, &blob.encode_to_vec())
}

/// The entries of a journal that holds only the genesis identity: the writer
/// lease, the identity and, on the sealed journal layout (spec 12 §2), the
/// commit gate and the commit inventory that names the identity.
const GENESIS_JOURNAL: [&str; 5] = [
    "writer",
    "00000000000000000000.nbe",
    "commit",
    "commit-index",
    "committed-end",
];

/// Only the empty journal and genesis identity are in scope. The caller
/// holds exclusive control of the approved archive tree through the open.
fn check_genesis_journal(archive: &std::path::Path) -> io::Result<()> {
    use std::fs;

    if !fs::symlink_metadata(archive)?.is_dir() {
        return Err(invalid("invalid genesis archive directory"));
    }
    let chain = archive.join("chain");
    match fs::symlink_metadata(&chain) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err(invalid("invalid genesis journal directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    for entry in fs::read_dir(chain)? {
        let entry = entry?;
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| GENESIS_JOURNAL.contains(&name))
            || !entry.file_type()?.is_file()
        {
            return Err(invalid("genesis journal contains a non-genesis entry"));
        }
    }
    Ok(())
}

/// A defect in a published archive that only the writing recovery path can
/// close. The read-only check reports it without creating, changing or
/// removing anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gap {
    /// The journal directory, its identity record or its writer lease file
    /// is absent, as after an interrupted publication.
    Journal,
    /// The retained genesis RuleSet is absent from the upgrade store.
    RuleSet,
    /// The packed catalog directory, marker or object file is absent.
    Catalog,
    /// The committed catalog prefix has no copy of a reviewed object.
    Unpacked,
    /// Bytes follow the committed catalog prefix, as after a torn append.
    Tail,
    /// The latest committed copy of a reviewed object fails authentication.
    Damaged,
    /// The model store differs from the layout its writer creates, an
    /// interrupted write would be discarded on open, or the genesis model
    /// manifest is absent or differs from the one its writer stores.
    Layout,
}

impl Gap {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Journal => "journal",
            Self::RuleSet => "rule-set",
            Self::Catalog => "catalog",
            Self::Unpacked => "unpacked",
            Self::Tail => "tail",
            Self::Damaged => "damaged",
            Self::Layout => "layout",
        }
    }
}

impl std::fmt::Display for Gap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(unix)]
#[allow(
    unused_imports,
    reason = "The operator command and checked host callers are pending"
)]
pub(crate) use disk::{
    CheckedArchive, CheckedGenesis, Retained, StorageReport, load, reconcile, verify_published,
};

#[cfg(unix)]
mod disk {
    use std::{
        fs::{self, File},
        io::{Read, Seek, SeekFrom},
        num::NonZeroUsize,
        path::Path,
        sync::Arc,
    };

    use nacre_codec::{Decode, Encode, Hash};
    use nacre_exam::{
        Blob, CatalogPins, CatalogReadBudget, CatalogSource, ObjectKey, ObjectKind, Public, Source,
        StagedObject,
    };
    use nacre_host::{Budget, Request, Reservation, publish};
    use nacre_order::{
        Checkpoint, Rejection,
        node::{Coordinator, Select},
    };
    use nacre_rules::capacity::Delivery;
    use nacre_rules::{
        ARTIFACTS, COEFFICIENTS_HASH, DEFINITION_FILES, Formats, Genesis, ParameterTable, RuleSet,
    };
    use nacre_store::Manifest;
    use nacre_text::Tokenizer;

    use super::*;
    use crate::{
        genesis::{self, Definition, Pins},
        local::{
            objects::DiskCatalog,
            readiness::{ReadBudget, StageLimits, reconcile as catalog},
            roots::Root,
        },
    };

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    // Fixture generator input is seed bytes 0..31, one kind, and a u32 index.
    // Blob encodes this with a two-byte version and a one-byte length.
    const GENERATOR_DATA_BYTES: usize = 32 + 1 + 4;
    const GENERATOR_WIRE_BYTES: u64 = (2 + 1 + GENERATOR_DATA_BYTES) as u64;

    /// Retained inputs for a single replica. The caller supplies approved,
    /// exclusively controlled roots, including the immutable tokenizer directory
    /// and the archive path. The units are measured on the respective roots.
    pub(crate) struct Retained<'a> {
        pub definitions: &'a Root,
        pub objects: &'a Root,
        pub tokenizer_dir: &'a Path,
        pub archive: &'a Path,
        pub definition_unit: NonZeroU64,
        pub catalog_unit: NonZeroU64,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct DefinitionReceipt<'a> {
        revision: Hash,
        spec_name: &'a str,
        splits: &'a [Rejection],
        preimages: [&'a [u8]; 6],
        inputs: Vec<Dependency>,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct GenesisSnapshot {
        release: [u8; nacre_store::RELEASE_BYTES],
        ledger: Hash,
        state: Hash,
        work: u128,
        checkpoint: Vec<u8>,
        split_id: Hash,
        trials: Vec<u64>,
        delivery: Delivery,
    }

    /// Retained storage for the definition, tokenizer, catalog and upgrade stores.
    /// The catalog writer's frame count and encoded bytes are logical quantities.
    /// The allocation report includes each retained file, including the marker.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct StorageReport {
        pub allowance: StorageAllowance,
        pub packed: StorageAllowance,
        pub allocated: StorageAllowance,
    }

    /// The receipts are constructed only after opening a public coordinator.
    /// No cached claim can substitute for this type.
    pub(crate) struct CheckedArchive<'a> {
        definition: genesis::Checked,
        receipt: DefinitionReceipt<'a>,
        inventory: &'a [StagedObject],
        catalog: catalog::Checked<Public>,
        snapshot: GenesisSnapshot,
        closure: Closure,
        roots: [publish::EntryIdentity; 4],
        storage: StorageReport,
        reads: Reads,
        host_bytes: u64,
        memory: Reservation,
        recovery: Option<Gap>,
    }

    impl CheckedArchive<'_> {
        pub(crate) fn storage(&self) -> &StorageReport {
            &self.storage
        }

        /// `None` when the published archive was verified in place. A gap
        /// names why the caller ran the writing recovery path instead.
        pub(crate) fn recovery(&self) -> Option<Gap> {
            self.recovery
        }

        /// Record that this result came from the writing recovery path,
        /// which ran because the read-only check reported `gap`.
        pub(crate) fn recovered(self, gap: Gap) -> Self {
            Self {
                recovery: Some(gap),
                ..self
            }
        }

        /// Check a prior, independently recovered result against current pins
        /// and reached data. The old result cannot be used to open a replica.
        pub(crate) fn matches(&self, prior: &Self) -> io::Result<()> {
            if self.receipt != prior.receipt {
                return Err(invalid("genesis definition receipt differs"));
            }
            if self.inventory != prior.inventory || self.closure.stage != prior.closure.stage {
                return Err(invalid("genesis inventory receipt differs"));
            }
            if self.snapshot != prior.snapshot {
                return Err(invalid("checked genesis snapshot differs"));
            }
            Ok(())
        }
    }

    /// Paired genesis evidence for the offline operator and checked host.
    pub(crate) struct CheckedGenesis<'a> {
        definition: genesis::Checked,
        receipt: DefinitionReceipt<'a>,
        inventory: &'a [StagedObject],
        catalog: catalog::Receipt<Public>,
        snapshot: GenesisSnapshot,
        recovery: [Option<Gap>; 2],
        _memory: [Reservation; 2],
    }

    impl CheckedGenesis<'_> {
        pub(crate) fn definition(&self) -> &genesis::Checked {
            &self.definition
        }

        /// Per replica, in argument order: whether the result needed the
        /// writing recovery path and the gap that required it.
        pub(crate) fn recovery(&self) -> [Option<Gap>; 2] {
            self.recovery
        }

        pub(crate) fn inventory(&self) -> &[StagedObject] {
            self.inventory
        }
    }

    /// Compare complete checked archives. The comparison covers all catalog buckets,
    /// traversal records, completion pins and the recomputed differences.
    pub(crate) fn reconcile<'a>(
        a: CheckedArchive<'a>,
        b: CheckedArchive<'a>,
    ) -> Result<CheckedGenesis<'a>> {
        a.matches(&b)?;
        if a.roots.iter().any(|root| b.roots.contains(root)) {
            return Err(invalid("genesis retained root alias").into());
        }
        let g = &a.definition.bundle.genesis;
        let reviewed = catalog::Reviewed::new(catalog_pins(g), a.inventory)?;
        let catalog = reviewed.reconcile(a.catalog, b.catalog)?;
        Ok(CheckedGenesis {
            definition: a.definition,
            receipt: a.receipt,
            inventory: a.inventory,
            catalog,
            snapshot: a.snapshot,
            recovery: [a.recovery, b.recovery],
            _memory: [a.memory, b.memory],
        })
    }

    fn catalog_pins(g: &Genesis) -> CatalogPins {
        CatalogPins {
            pool: g.pool,
            suites: g.guards,
            tokenizer: g.tokenizer,
        }
    }

    fn find(inventory: &[StagedObject], key: ObjectKey) -> nacre_exam::Result<StagedObject> {
        inventory
            .binary_search_by_key(&key, |item| item.key)
            .map(|index| inventory[index])
            .map_err(|_| nacre_exam::Error::Missing(key))
    }

    fn authenticated(
        source: &mut DiskCatalog,
        item: StagedObject,
        reads: &mut Reads,
    ) -> Result<Vec<u8>> {
        let key = item.key;
        let max = usize::try_from(item.bytes).map_err(|_| capacity())?;
        reads.debit(item.bytes)?;
        let raw = source
            .fetch(key, max)?
            .ok_or(nacre_exam::Error::Missing(key))?;
        if raw.len() as u64 != item.bytes || ObjectKey::from_wire(key.kind, &raw) != key {
            return Err(nacre_exam::Error::WrongCopy(key).into());
        }
        Ok(raw)
    }

    fn fixture_generator(data: &[u8]) -> bool {
        data.len() == GENERATOR_DATA_BYTES && data[..32].iter().copied().eq(0..32) && data[32] < 25
    }

    fn check_public_sources(
        disk: &mut DiskCatalog,
        inventory: &[StagedObject],
        reads: &mut Reads,
    ) -> Result<()> {
        for &item in inventory
            .iter()
            .filter(|item| item.key.kind == ObjectKind::Source)
        {
            let source = Source::decode_exact(&authenticated(disk, item, reads)?)?;
            if fixture_source(&source) {
                return Err(invalid("fixture catalog source").into());
            }
            let provenance = find(
                inventory,
                ObjectKey::new(ObjectKind::Blob, source.provenance),
            )?;
            if provenance.bytes != GENERATOR_WIRE_BYTES {
                continue;
            }
            let blob = Blob::decode_exact(&authenticated(disk, provenance, reads)?)?;
            if fixture_generator(blob.data.as_slice()) {
                return Err(invalid("fixture catalog generator provenance").into());
            }
        }
        Ok(())
    }

    fn regular(file: &File) -> io::Result<u64> {
        let metadata = file.metadata()?;
        if !metadata.is_file() || rustix::fs::fstat(file)?.st_nlink != 1 {
            return Err(invalid("genesis dependency is shared or irregular"));
        }
        Ok(metadata.len())
    }

    impl CatalogReadBudget for Reads {
        fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
            if self.files == 0 {
                return Err(self.exhausted());
            }
            Ok(self.bytes.min(max_bytes as u64) as usize)
        }

        fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
            self.debit(bytes as u64).map_err(|_| self.exhausted())
        }

        fn settle(&mut self, reserved: usize, consumed: usize) {
            self.bytes += (reserved - consumed) as u64;
            self.files += u64::from(consumed == 0);
        }

        fn exhausted(&mut self) -> nacre_exam::Error {
            nacre_exam::Error::Storage("local genesis dependency capacity".into())
        }
    }

    fn optional_file(path: &Path) -> io::Result<Option<(File, u64)>> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => {
                let file = File::open(path)?;
                let length = regular(&file)?;
                Ok(Some((file, length)))
            }
            Ok(_) => Err(invalid("invalid genesis archive file")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn optional_dir(path: &Path) -> io::Result<Option<File>> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => Ok(Some(File::open(path)?)),
            Ok(_) => Err(invalid("invalid genesis archive directory")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    struct ArchivePlan {
        packed: StorageAllowance,
        upgrades: StorageAllowance,
        upgrade_allocation: u64,
        upgrade_admission: u64,
        upgrade_name_bytes: u64,
        reads: Reads,
    }

    impl Default for ArchivePlan {
        fn default() -> Self {
            let empty = StorageAllowance {
                bytes: 0,
                entries: 0,
            };
            Self {
                packed: empty,
                upgrades: empty,
                upgrade_allocation: 0,
                upgrade_admission: 0,
                upgrade_name_bytes: 0,
                reads: Reads::default(),
            }
        }
    }

    impl ArchivePlan {
        fn retain_pack(&mut self, length: u64) -> io::Result<()> {
            self.packed.bytes = add(self.packed.bytes, add(PACKED_CATALOG_HEADER, length)?)?;
            self.packed.entries = add(self.packed.entries, 1)?;
            if self.packed.bytes > i64::MAX as u64 {
                return Err(capacity());
            }
            Ok(())
        }

        fn include_upgrades(
            &mut self,
            path: &Path,
            rules: &str,
            rule_bytes: u64,
            unit: NonZeroU64,
        ) -> io::Result<()> {
            let mut rule_length = None;
            let unit = if let Some(directory) = optional_dir(path)? {
                let unit = publish::allocation_unit(&directory)?;
                for entry in fs::read_dir(path)? {
                    let entry = entry?;
                    let metadata = entry.path().symlink_metadata()?;
                    if !metadata.is_file() {
                        return Err(invalid("invalid genesis upgrade file"));
                    }
                    let name = entry.file_name();
                    // Objects::open discards a pending Unix write.
                    if name == "pending" {
                        continue;
                    }
                    self.upgrade_name_bytes = add(
                        self.upgrade_name_bytes,
                        name.as_encoded_bytes().len() as u64,
                    )?;
                    let length = metadata.len();
                    let retained = if name == rules {
                        rule_length = Some(length);
                        rule_bytes
                    } else {
                        length
                    };
                    self.retain_upgrade(length, retained, unit)?;
                }
                unit
            } else {
                unit
            };
            if rule_length.is_none() {
                self.retain_upgrade(0, rule_bytes, unit)?;
                self.upgrade_name_bytes = add(self.upgrade_name_bytes, rules.len() as u64)?;
            }
            if rule_length == Some(rule_bytes) {
                self.reads.add(rule_bytes)?;
            }
            Ok(())
        }

        fn retain_upgrade(
            &mut self,
            existing: u64,
            retained: u64,
            unit: NonZeroU64,
        ) -> io::Result<()> {
            let demand = existing.max(retained);
            self.upgrades.bytes = add(self.upgrades.bytes, demand)?;
            self.upgrades.entries = add(self.upgrades.entries, 1)?;
            self.upgrade_admission = add(self.upgrade_admission, allocated_bytes(demand, unit)?)?;
            self.upgrade_allocation =
                add(self.upgrade_allocation, allocated_bytes(retained, unit)?)?;
            Ok(())
        }
    }

    fn check_copy(file: &mut File, item: StagedObject, length: u64) -> io::Result<bool> {
        let (id, consumed) = nacre_codec::h_reader(item.key.kind.context(), file.take(length))?;
        Ok(id == item.key.id && consumed == item.bytes)
    }

    /// Scan the committed prefix in frame order, then inspect each latest
    /// copy. The writer also uses the last frame for an ID after a repair.
    fn plan_packed(
        archive: &Path,
        upgrades: &Path,
        inventory: &[StagedObject],
        reads: &mut Reads,
        plan: &mut ArchivePlan,
    ) -> io::Result<()> {
        let exam = archive.join("exam");
        optional_dir(&exam)?;
        let committed = if let Some((mut marker, length)) = optional_file(&exam.join("length.v1"))?
        {
            if length != 8 {
                return Err(invalid("invalid genesis packed marker"));
            }
            reads.debit(length)?;
            let mut raw = [0; 8];
            marker.read_exact(&mut raw)?;
            // Catalog open and sync each check the published marker.
            plan.reads.add(length)?;
            plan.reads.add(length)?;
            u64::from_le_bytes(raw)
        } else {
            0
        };
        let mut packed = optional_file(&exam.join("objects.v1"))?;
        if packed.as_ref().map_or(0, |(_, length)| *length) < committed
            || committed > i64::MAX as u64
        {
            return Err(invalid("invalid genesis packed prefix"));
        }
        let mut offsets = Vec::new();
        offsets
            .try_reserve_exact(inventory.len())
            .map_err(|_| capacity())?;
        offsets.resize(inventory.len(), None);
        if let Some((file, _)) = &mut packed {
            while plan.packed.bytes < committed {
                if committed - plan.packed.bytes < PACKED_CATALOG_HEADER {
                    return Err(invalid("incomplete genesis packed header"));
                }
                let offset = add(plan.packed.bytes, PACKED_CATALOG_HEADER)?;
                reads.debit(PACKED_CATALOG_HEADER)?;
                plan.reads.add(PACKED_CATALOG_HEADER)?;
                let mut header = [0; PACKED_CATALOG_HEADER as usize];
                file.read_exact(&mut header)?;
                let index = inventory
                    .binary_search_by_key(&(header[0], &header[1..33]), |item| {
                        (item.key.kind as u8, item.key.id.as_slice())
                    })
                    .map_err(|_| invalid("unreviewed genesis packed frame"))?;
                let length = u64::from_le_bytes(header[33..].try_into().expect("frame length"));
                if length != inventory[index].bytes || length > committed - offset {
                    return Err(invalid("invalid genesis packed frame length"));
                }
                plan.retain_pack(length)?;
                offsets[index] = Some(offset);
                file.seek(SeekFrom::Start(plan.packed.bytes))?;
            }
        }

        for (&item, offset) in inventory.iter().zip(offsets) {
            if let Some(offset) = offset {
                let (file, _) = packed.as_mut().expect("indexed packed file");
                reads.debit(item.bytes)?;
                plan.reads.add(item.bytes)?;
                file.seek(SeekFrom::Start(offset))?;
                if check_copy(file, item, item.bytes)? {
                    continue;
                }
            }
            let legacy = upgrades.join(DiskCatalog::relative_path(item.key));
            let mut copied_from_upgrades = false;
            if let Some((mut file, length)) = optional_file(&legacy)?
                && length <= item.key.kind.max_bytes() as u64
            {
                reads.debit(length)?;
                plan.reads.add(length)?;
                copied_from_upgrades = check_copy(&mut file, item, length)?;
            }
            if !copied_from_upgrades {
                plan.reads.add(item.bytes)?;
            }
            plan.retain_pack(item.bytes)?;
        }
        Ok(())
    }

    fn memory_demand(
        inventory: &[StagedObject],
        pinned: &Pins<'_>,
        table_bytes: u64,
        archive: &ArchivePlan,
    ) -> io::Result<(u64, u64)> {
        let array = |count: u64, size: usize| count.checked_mul(size as u64).ok_or_else(capacity);
        let sum = |sizes: &[u64]| sizes.iter().copied().try_fold(0, add);
        let words = size_of::<usize>();
        let objects = inventory.len() as u64;
        // A retained checked catalog owns the bucket and novelty indexes,
        // plus the admitted inventory. Attribute spare tree and Vec slots
        // per reached object. The decoded definition and manifest stay live.
        let receipt = sum(&[
            array(objects, 64 * words)?,
            array(table_bytes, 16)?,
            array(pinned.manifest.bytes.len() as u64, 4)?,
            size_of::<CheckedArchive<'_>>() as u64,
        ])?;
        // The pinned tokenizer loader holds the tokenizer JSON, parsed maps and
        // their BPE clones together during initialization. Admit the observed
        // expansion rounded up to 12 input lengths for the pinned loader.
        let d3 = ARTIFACTS.iter().map(|pin| pin.length).try_fold(0, add)?;
        let problem_lengths = inventory
            .iter()
            .filter(|item| item.key.kind == ObjectKind::Problem)
            .map(|item| item.bytes);
        let problems = problem_lengths.clone().try_fold(0, add)?;
        let largest_problem = problem_lengths.max().unwrap_or(0);
        let largest_copy = inventory.iter().map(|item| item.bytes).max().unwrap_or(0);
        let bytes = sum(&[
            receipt,
            array(d3, 12)?,
            // Coordinator and staging inventories, including construction
            // maps, sorted frontiers, and the packed and upgrade indexes.
            array(objects, 128 * words)?,
            array(archive.upgrades.entries, 16 * words)?,
            array(archive.upgrade_name_bytes, 2)?,
            // Only one raw and decoded body is live at a time. Problem
            // source lists also survive as shared links into the catalog walk.
            array(largest_copy, 3)?,
            array(problems, 2)?,
            // Guard validation can hold decoded text and parsed tool arguments.
            array(largest_problem, 64)?,
            array(pinned.splits.len() as u64, 4 * size_of::<Rejection>())?,
            nacre_store::CHUNK_BYTES as u64,
        ])?;
        Ok((bytes, receipt))
    }

    fn storage_report(
        closure: Closure,
        archive: &ArchivePlan,
        exam_unit: NonZeroU64,
    ) -> io::Result<StorageReport> {
        let unpacked = add(closure.storage_bytes, archive.upgrade_allocation)?;
        let files = add(closure.entries, archive.upgrades.entries)?;
        Ok(StorageReport {
            allowance: StorageAllowance {
                bytes: add(
                    add(closure.storage_bytes, archive.upgrade_admission)?,
                    archive.packed.bytes,
                )?,
                entries: add(files, archive.packed.entries)?,
            },
            packed: archive.packed,
            allocated: StorageAllowance {
                bytes: add(
                    unpacked,
                    add(
                        allocated_bytes(archive.packed.bytes, exam_unit)?,
                        allocated_bytes(8, exam_unit)?,
                    )?,
                )?,
                entries: add(files, 2)?,
            },
        })
    }

    struct Raw {
        name: String,
        file: File,
        item: Dependency,
    }

    fn raw(name: &str, file: File, kind: u8, id: Hash) -> io::Result<Raw> {
        let bytes = regular(&file)?;
        Ok(Raw {
            name: name.into(),
            file,
            item: Dependency::new(kind, id, bytes),
        })
    }

    /// Use the same typed bytes for the definition's direct root reads and
    /// catalog traversal. They add one entry to the closure per (kind, ID).
    fn catalog_root(retained: &Root, name: &str, item: StagedObject) -> Result<Raw> {
        let key = item.key;
        // The typed inventory uses kind-prefixed files. The legacy status inspector's bare
        // hash namespace is a separate input layout.
        let file = retained.open_read(&DiskCatalog::relative_path(key))?;
        let root = raw(name, file, key.kind as u8, key.id)?;
        if root.item.bytes != item.bytes {
            return Err(nacre_exam::Error::WrongCopy(key).into());
        }
        Ok(root)
    }

    fn check_spec_name(name: &str) -> io::Result<()> {
        // A definition selector denotes one file inside the approved root.
        let path = Path::new(name);
        if path.file_name().and_then(|part| part.to_str()) != Some(name) {
            return Err(invalid("genesis spec filename"));
        }
        Ok(())
    }

    fn files(
        retained: &Root,
        pins: &Pins<'_>,
        rules: &RuleSet,
        formats: &Formats,
    ) -> Result<Vec<Raw>> {
        check_spec_name(pins.spec_name)?;
        let scorer = nacre_rules::genesis_scorer(pins.profile)?;
        let mut files = Vec::new();
        for (name, kind, id) in [
            (pins.spec_name, 43, pins.spec_hash),
            ("parameters.nbe", 32, rules.parameters),
            ("reward-table.nbe", 33, rules.reward_table),
            ("tokenizer.nbe", 34, rules.tokenizer),
            ("scorer.nbe", 36, rules.scorer),
            ("coefficients.nbe", 37, COEFFICIENTS_HASH),
            ("inverse-root.nbe", 38, scorer.inverse_root_id()),
        ]
        .into_iter()
        .chain(
            DEFINITION_FILES
                .into_iter()
                .zip(formats.catalog())
                .map(|(name, pin)| (name, 44, pin.definition)),
        ) {
            if files.iter().any(|entry: &Raw| entry.name == name) {
                return Err(invalid("duplicate genesis definition filename").into());
            }
            files.push(raw(name, retained.open_read(name)?, kind, id)?);
        }
        retained.visit_regular_files(files.len(), |name| {
            if files.iter().any(|file| file.name == name) {
                return Ok(());
            }
            Err(invalid("unreviewed raw definition file"))
        })?;
        Ok(files)
    }

    fn checked_snapshot<S: CatalogSource>(
        node: &Coordinator<S>,
        genesis: &Genesis,
    ) -> Result<GenesisSnapshot> {
        let read = node.read(Select::Head)?;
        let tip = node.tip();
        let checkpoint = node.export_checkpoint()?;
        let ledger = read.ledger().ledger().root();
        let state = read.ledger().state().hash();
        if read.at().height != 0
            || read.at().block_id != genesis.hash()
            || read.at().fork != 0
            || tip.chainwork != 0
            || checkpoint.height != 0
            || checkpoint.chainwork != 0
            || checkpoint.genesis != genesis.hash()
            || checkpoint.block_id != genesis.hash()
            || checkpoint.network != genesis.network.id()
            || checkpoint.fork != 0
            || checkpoint.lookback_start != 0
            || node.checkpoint() != (0, genesis.hash())
            || tip.release.point.model != genesis.zero_model
            || ledger != [0; 32]
            || state != genesis.initial_state
            || !read.trial_starts().is_empty()
            || tip.delivery != Delivery::default()
        {
            return Err(invalid("checked coordinator differs from genesis").into());
        }
        Ok(GenesisSnapshot {
            release: read.release().encode(),
            ledger,
            state,
            work: tip.chainwork,
            checkpoint: Checkpoint::encode_to_vec(&checkpoint),
            split_id: read.snapshot().split_id,
            trials: read.trial_starts().collect(),
            delivery: tip.delivery,
        })
    }

    /// Checks shared by recovery and in-place verification: pins, the raw
    /// definition, tokenizer, catalog sources, the read set-aside and the host
    /// reservation. The archive is only listed and measured here, read-only.
    struct Begun<'a> {
        pinned: Genesis,
        reviewed: catalog::Reviewed<'a>,
        inputs: Vec<Dependency>,
        closure: Closure,
        catalog_reads: Reads,
        admitted_reads: Reads,
        remaining: Reads,
        source: DiskCatalog,
        tokenizer_dir: File,
        archive_dir: File,
        exam_unit: NonZeroU64,
        upgrades: std::path::PathBuf,
        plan: ArchivePlan,
        host_bytes: u64,
        receipt_bytes: u64,
        record_bytes: u64,
        checked: genesis::Checked,
        memory: Reservation,
    }

    /// Recover from one replica's retained inputs. Run before making any
    /// receipt authoritative, and repeat after interruptions. There is no
    /// publisher or second replica in this call.
    pub(crate) fn load<'a>(
        retained: Retained<'_>,
        definition: &Definition<'_>,
        pins: &'a Pins<'a>,
        inventory: &'a [StagedObject],
        limits: Limits,
        host: &Budget,
    ) -> Result<CheckedArchive<'a>> {
        let Begun {
            pinned,
            reviewed,
            inputs,
            closure,
            catalog_reads,
            admitted_reads,
            mut remaining,
            source,
            tokenizer_dir,
            archive_dir,
            exam_unit,
            upgrades,
            mut plan,
            host_bytes,
            receipt_bytes,
            record_bytes,
            checked,
            mut memory,
        } = begin(&retained, definition, pins, inventory, limits, host)?;
        plan_packed(
            retained.archive,
            &upgrades,
            inventory,
            &mut remaining,
            &mut plan,
        )?;
        remaining.remaining(plan.reads)?;
        let storage = storage_report(closure, &plan, exam_unit)?;
        limits
            .storage
            .check(StorageCharge {
                allocation_unit: NonZeroU64::MIN,
                allocation_units: storage.allowance.bytes,
                entries: storage.allowance.entries,
            })
            .map_err(|_| capacity())?;

        let tokenizer = Arc::new(Tokenizer::load(retained.tokenizer_dir)?);
        let mut read_budget = ReadBudget::new(catalog_reads.bytes, catalog_reads.files);
        let catalog = reviewed.stage(
            retained.objects.clone(),
            &checked.parameters,
            StageLimits {
                copy_bytes: limits.copy_bytes,
                record_bytes,
            },
            &mut read_budget,
            &tokenizer,
        )?;
        let before_open = remaining;
        let node = Coordinator::open_genesis_metered(
            retained.archive,
            &checked.bundle,
            &checked.parameters,
            tokenizer,
            source,
            pins.splits.to_vec(),
            plan.packed,
            plan.upgrades,
            &mut remaining,
        )?;
        let snapshot = checked_snapshot(&node, &pinned)?;
        let roots = [
            retained.definitions.identity()?,
            retained.objects.identity()?,
            publish::EntryIdentity::from_metadata(&tokenizer_dir.metadata()?),
            publish::EntryIdentity::from_metadata(&archive_dir.metadata()?),
        ];
        drop(node);
        if before_open.remaining(remaining)? != plan.reads {
            return Err(invalid("genesis archive changed during open").into());
        }

        Ok(CheckedArchive {
            definition: checked,
            receipt: DefinitionReceipt {
                revision: pins.revision,
                spec_name: pins.spec_name,
                splits: pins.splits,
                preimages: [
                    pins.genesis.bytes,
                    pins.rules.bytes,
                    pins.formats.bytes,
                    pins.manifest.bytes,
                    pins.state.bytes,
                    pins.upgrade.bytes,
                ],
                inputs,
            },
            inventory,
            catalog,
            snapshot,
            closure,
            roots,
            storage,
            reads: admitted_reads.remaining(remaining)?,
            host_bytes,
            memory: memory.split(receipt_bytes, 0),
            recovery: None,
        })
    }

    fn begin<'a>(
        retained: &Retained<'_>,
        definition: &Definition<'_>,
        pins: &'a Pins<'a>,
        inventory: &'a [StagedObject],
        limits: Limits,
        host: &Budget,
    ) -> Result<Begun<'a>> {
        let pinned = decode_public_genesis(pins.genesis.bytes)?;
        let rules = RuleSet::decode_exact(pins.rules.bytes)?;
        let formats = Formats::decode_exact(pins.formats.bytes)?;
        let reviewed = catalog::Reviewed::new(catalog_pins(&pinned), inventory)?;
        let notice = fixture_notice();
        if inventory.iter().any(|item| item.key == notice) {
            return Err(invalid("fixture catalog marker").into());
        }
        check_genesis_journal(retained.archive)?;

        let mut files = files(retained.definitions, pins, &rules, &formats)?;
        let mut inputs: Vec<_> = files.iter().map(|file| file.item).collect();
        let mut closure = Closure::default();
        let mut reads = Reads::default();
        for &item in &inputs {
            closure.retain(item.bytes, retained.definition_unit)?;
            reads.add(item.bytes)?;
        }
        let tokenizer_dir = File::open(retained.tokenizer_dir)?;
        let tokenizer_unit = publish::allocation_unit(&tokenizer_dir)?;
        for pin in ARTIFACTS {
            let path = retained.tokenizer_dir.join(pin.name);
            if !fs::symlink_metadata(&path)?.is_file() {
                return Err(invalid("invalid tokenizer artifact entry").into());
            }
            let bytes = regular(&File::open(path)?)?;
            if bytes != pin.length {
                return Err(genesis::Error::Length {
                    name: pin.name.into(),
                    actual: bytes,
                    min: pin.length,
                    max: pin.length,
                }
                .into());
            }
            let item = Dependency::new(35, pin.sha256, bytes);
            inputs.push(item);
            closure.retain(bytes, tokenizer_unit)?;
            // Both the raw definition verifier and Tokenizer::load read the
            // tokenizer files.
            reads.add(bytes)?;
            reads.add(bytes)?;
        }
        for (kind, pin) in [(17, pins.manifest), (41, pins.rules), (42, pins.formats)] {
            let item = Dependency::new(kind, pin.id, pin.bytes.len() as u64);
            inputs.push(item);
        }
        closure.include_definition(&mut inputs)?;

        for (name, key) in [
            ("pool.nbe", ObjectKey::new(ObjectKind::Pool, pinned.pool)),
            (
                "suites.nbe",
                ObjectKey::new(ObjectKind::Suites, pinned.guards),
            ),
        ] {
            if files.iter().any(|file| file.name == name) {
                return Err(invalid("duplicate genesis definition filename").into());
            }
            let item = find(inventory, key)?;
            reads.add(item.bytes)?;
            files.push(catalog_root(retained.objects, name, item)?);
        }

        let mut catalog_reads = Reads::default();
        for item in inventory {
            closure.include(
                Dependency::new(item.key.kind as u8, item.key.id, item.bytes),
                Some(retained.catalog_unit),
            )?;
            catalog_reads.add(item.bytes)?;
        }
        let admitted_reads = Reads {
            bytes: limits.read_bytes,
            files: limits.read_files,
        };
        // Raw definition reads and both tokenizer passes have known framed lengths.
        // Set aside the independent catalog stage before any optional reads.
        let mut remaining = admitted_reads.remaining(reads.plus(catalog_reads)?)?;
        let mut source = DiskCatalog::new(retained.objects.clone());
        check_public_sources(&mut source, inventory, &mut remaining)?;
        let archive_dir = File::open(retained.archive)?;
        let archive_unit = publish::allocation_unit(&archive_dir)?;
        let exam_unit = match optional_dir(&retained.archive.join("exam"))? {
            Some(dir) => publish::allocation_unit(&dir)?,
            None => archive_unit,
        };
        let rule_name = pins
            .rules
            .id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let upgrades = retained.archive.join("upgrades");
        let mut plan = ArchivePlan::default();
        plan.include_upgrades(
            &upgrades,
            &format!("41-{rule_name}"),
            pins.rules.bytes.len() as u64,
            archive_unit,
        )?;
        if let Some((_, length)) =
            optional_file(&retained.archive.join("chain/00000000000000000000.nbe"))?
        {
            plan.reads.add(length)?;
        }

        let table_bytes = files
            .iter()
            .find(|raw| raw.item.key.kind == 32)
            .expect("definition includes parameters")
            .item
            .bytes;
        let (host_bytes, receipt_bytes) = memory_demand(inventory, pins, table_bytes, &plan)?;
        let record_bytes = catalog_record_allowance(limits.record_bytes, inputs.len() as u64)?;

        let checked = genesis::verify(
            definition,
            Some(pins),
            |name| {
                let index = files
                    .iter()
                    .position(|file| file.name == name)
                    .ok_or(io::ErrorKind::NotFound)?;
                let raw = files.swap_remove(index);
                Ok((raw.item.bytes, raw.file))
            },
            retained.tokenizer_dir,
            limits.definition,
            host,
        )?;
        if !files.is_empty() || checked.bundle.genesis != pinned {
            return Err(invalid("incomplete genesis definition").into());
        }
        closure.check_predecessor(&checked.parameters)?;

        let memory = host
            .try_reserve(&Request {
                fixed_bytes: host_bytes,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            })?
            .ok_or(genesis::Error::HostCapacity)?;
        Ok(Begun {
            pinned,
            reviewed,
            inputs,
            closure,
            catalog_reads,
            admitted_reads,
            remaining,
            source,
            tokenizer_dir,
            archive_dir,
            exam_unit,
            upgrades,
            plan,
            host_bytes,
            receipt_bytes,
            record_bytes,
            checked,
            memory,
        })
    }

    fn rule_file_name(pins: &Pins<'_>) -> String {
        let hex = pins
            .rules
            .id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        format!("41-{hex}")
    }

    /// Device, inode and length of one archive entry. A writer that
    /// replaces, truncates or rewrites an entry changes at least one.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Pinned {
        device: u64,
        inode: u64,
        length: u64,
    }

    impl Pinned {
        fn of(file: &File) -> io::Result<Self> {
            use std::os::unix::fs::MetadataExt;

            let metadata = file.metadata()?;
            Ok(Self {
                device: metadata.dev(),
                inode: metadata.ino(),
                length: metadata.len(),
            })
        }
    }

    /// The committed state one check observed. Bytes appended after the
    /// committed catalog prefix leave it unchanged. A new commit or a
    /// replaced entry changes it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct ArchiveView {
        committed: u64,
        identity: Pinned,
        writer: Pinned,
        rules: Pinned,
        marker: Pinned,
        objects: (u64, u64),
    }

    struct Opened {
        identity: File,
        rules: File,
        objects: File,
        objects_length: u64,
        view: ArchiveView,
    }

    /// Open every published entry read-only and read the committed catalog
    /// length. No entry is created, and no lock is taken.
    fn open_published(
        archive: &Path,
        rules: &str,
        reads: &mut Reads,
    ) -> Result<std::result::Result<Opened, Gap>> {
        let chain = archive.join("chain");
        if optional_dir(&chain)?.is_none() {
            return Ok(Err(Gap::Journal));
        }
        let (Some((identity, _)), Some((writer, _))) = (
            optional_file(&chain.join("00000000000000000000.nbe"))?,
            optional_file(&chain.join("writer"))?,
        ) else {
            return Ok(Err(Gap::Journal));
        };
        // The coordinator replays journal records outside its metered open.
        // Only the genesis identity and the writer lease file are in scope,
        // here and in the final observation.
        check_genesis_journal(archive)?;
        let upgrades = archive.join("upgrades");
        if optional_dir(&upgrades)?.is_none() {
            return Ok(Err(Gap::RuleSet));
        }
        // Objects::open discards an interrupted Unix write.
        if fs::symlink_metadata(upgrades.join("pending")).is_ok() {
            return Ok(Err(Gap::Layout));
        }
        let Some((rules, _)) = optional_file(&upgrades.join(rules))? else {
            return Ok(Err(Gap::RuleSet));
        };
        let exam = archive.join("exam");
        if optional_dir(&exam)?.is_none() {
            return Ok(Err(Gap::Catalog));
        }
        for entry in fs::read_dir(&exam)? {
            // A catalog writer removes any other staged entry on open.
            if !matches!(
                entry?.file_name().to_str(),
                Some("objects.v1" | "length.v1")
            ) {
                return Ok(Err(Gap::Layout));
            }
        }
        let (Some((mut marker, marker_length)), Some((objects, objects_length))) = (
            optional_file(&exam.join("length.v1"))?,
            optional_file(&exam.join("objects.v1"))?,
        ) else {
            return Ok(Err(Gap::Catalog));
        };
        if marker_length != 8 {
            return Err(invalid("invalid genesis packed marker").into());
        }
        reads.debit(marker_length)?;
        let mut raw = [0; 8];
        marker.read_exact(&mut raw)?;
        let committed = u64::from_le_bytes(raw);
        if objects_length < committed || committed > i64::MAX as u64 {
            return Err(invalid("invalid genesis packed prefix").into());
        }
        let objects_pin = Pinned::of(&objects)?;
        let view = ArchiveView {
            committed,
            identity: Pinned::of(&identity)?,
            writer: Pinned::of(&writer)?,
            rules: Pinned::of(&rules)?,
            marker: Pinned::of(&marker)?,
            objects: (objects_pin.device, objects_pin.inode),
        };
        Ok(Ok(Opened {
            identity,
            rules,
            objects,
            objects_length,
            view,
        }))
    }

    /// Compare the remaining bytes of `file` with `expected` in bounded
    /// chunks, and require the end of the file after them.
    fn same_bytes(file: &mut File, expected: &[u8]) -> io::Result<bool> {
        let mut chunk = [0; 8192];
        let mut rest = expected;
        while !rest.is_empty() {
            let want = rest.len().min(chunk.len());
            let read = file.read(&mut chunk[..want])?;
            if read == 0 || chunk[..read] != rest[..read] {
                return Ok(false);
            }
            rest = &rest[read..];
        }
        Ok(file.read(&mut chunk[..1])? == 0)
    }

    /// Compares the bytes an encoder writes with the next bytes of a file,
    /// through a bounded buffer, so no encoded copy is held in memory.
    /// After the first difference it reads no further.
    struct SameWrite<'f> {
        file: io::BufReader<&'f mut File>,
        same: bool,
    }

    impl io::Write for SameWrite<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut chunk = [0; 8192];
            let length = bytes.len().min(chunk.len());
            if self.same {
                match self.file.read_exact(&mut chunk[..length]) {
                    Ok(()) => self.same = chunk[..length] == bytes[..length],
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                        self.same = false;
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(length)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The journal identity must be exactly the record nacre-order writes
    /// for this genesis, full checking and the pinned rejected splits.
    /// Every byte is compared, from the magic to the last split.
    fn check_identity(
        file: &mut File,
        length: u64,
        genesis: &Genesis,
        table: &ParameterTable,
        splits: &[Rejection],
        reads: &mut Reads,
    ) -> Result<()> {
        let expected = nacre_order::node::journal_identity(genesis, table, splits.to_vec())?;
        if length != expected.len() as u64 {
            return Err(nacre_order::node::Failure::Invalid("archive network or split").into());
        }
        reads.debit(length)?;
        file.seek(SeekFrom::Start(0))?;
        if !same_bytes(file, &expected)? {
            return Err(nacre_order::node::Failure::Invalid("archive network or split").into());
        }
        Ok(())
    }

    const ABSENT: u8 = 0;
    const DAMAGED: u8 = 1;
    const AUTHENTIC: u8 = 2;

    /// Two bits per reviewed object for the state of its latest committed
    /// copy. This is the only per-object state of the archive scan.
    struct Coverage(Vec<u8>);

    impl Coverage {
        fn new(objects: usize) -> io::Result<Self> {
            let bytes = objects.div_ceil(4);
            let mut bits = Vec::new();
            bits.try_reserve_exact(bytes).map_err(|_| capacity())?;
            bits.resize(bytes, 0);
            Ok(Self(bits))
        }

        fn set(&mut self, index: usize, state: u8) {
            let shift = (index % 4) * 2;
            let byte = &mut self.0[index / 4];
            *byte = (*byte & !(3 << shift)) | (state << shift);
        }

        fn get(&self, index: usize) -> u8 {
            (self.0[index / 4] >> ((index % 4) * 2)) & 3
        }
    }

    /// Scan the committed prefix once in frame order and authenticate every
    /// copy as it streams past. The writer serves the last frame for an ID.
    /// `inspect` receives the reads of the coordinator's own replay.
    fn scan_catalog(
        file: &mut File,
        committed: u64,
        inventory: &[StagedObject],
        reads: &mut Reads,
        plan: &mut ArchivePlan,
        inspect: &mut Reads,
    ) -> Result<std::result::Result<(), Gap>> {
        let mut coverage = Coverage::new(inventory.len())?;
        file.seek(SeekFrom::Start(0))?;
        while plan.packed.bytes < committed {
            if committed - plan.packed.bytes < PACKED_CATALOG_HEADER {
                return Err(invalid("incomplete genesis packed header").into());
            }
            let offset = add(plan.packed.bytes, PACKED_CATALOG_HEADER)?;
            reads.debit(PACKED_CATALOG_HEADER)?;
            inspect.add(PACKED_CATALOG_HEADER)?;
            let mut header = [0; PACKED_CATALOG_HEADER as usize];
            file.read_exact(&mut header)?;
            let index = inventory
                .binary_search_by_key(&(header[0], &header[1..33]), |item| {
                    (item.key.kind as u8, item.key.id.as_slice())
                })
                .map_err(|_| invalid("unreviewed genesis packed frame"))?;
            let length = u64::from_le_bytes(header[33..].try_into().expect("frame length"));
            if length != inventory[index].bytes || length > committed - offset {
                return Err(invalid("invalid genesis packed frame length").into());
            }
            reads.debit(length)?;
            let state = if check_copy(file, inventory[index], length)? {
                AUTHENTIC
            } else {
                DAMAGED
            };
            coverage.set(index, state);
            plan.retain_pack(length)?;
            file.seek(SeekFrom::Start(plan.packed.bytes))?;
        }
        for (index, item) in inventory.iter().enumerate() {
            match coverage.get(index) {
                AUTHENTIC => inspect.add(item.bytes)?,
                DAMAGED => return Ok(Err(Gap::Damaged)),
                _ => return Ok(Err(Gap::Unpacked)),
            }
        }
        Ok(Ok(()))
    }

    /// The model store as its writer publishes it: the layout it creates on
    /// open, no interrupted staging file for it to discard, and exactly the
    /// genesis manifest it stores. A missing or differing manifest is a gap
    /// that the writer's open closes by rewriting it. Any other manifest,
    /// chunk or segment entry is refused, because no writer open removes
    /// it. The manifest read is charged before it happens.
    fn model_store(
        archive: &Path,
        genesis: &Manifest,
        reads: &mut Reads,
    ) -> Result<std::result::Result<(), Gap>> {
        let model = archive.join("model");
        if optional_dir(&model)?.is_none() {
            return Ok(Err(Gap::Layout));
        }
        for name in ["chunks", "manifests", ".staging", "segments"] {
            if optional_dir(&model.join(name))?.is_none() {
                return Ok(Err(Gap::Layout));
            }
        }
        if optional_file(&model.join(".write-lock"))?.is_none() {
            return Ok(Err(Gap::Layout));
        }
        for entry in fs::read_dir(model.join(".staging"))? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry.file_name().as_encoded_bytes().starts_with(b".tmp-")
            {
                return Ok(Err(Gap::Layout));
            }
        }
        let name = genesis
            .model_hash()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        for directory in ["chunks", "manifests", "segments"] {
            for entry in fs::read_dir(model.join(directory))? {
                if directory != "manifests" || entry?.file_name() != name.as_str() {
                    return Err(invalid("unexpected genesis model store entry").into());
                }
            }
        }
        let Some((mut file, length)) = optional_file(&model.join("manifests").join(&name))? else {
            return Ok(Err(Gap::Layout));
        };
        if u128::from(length) != genesis.stats().encoded_bytes {
            return Ok(Err(Gap::Layout));
        }
        reads.debit(length)?;
        let mut compare = SameWrite {
            file: io::BufReader::new(&mut file),
            same: true,
        };
        genesis.write(&mut compare)?;
        if !compare.same || compare.file.read(&mut [0])? != 0 {
            return Ok(Err(Gap::Layout));
        }
        Ok(Ok(()))
    }

    #[cfg(test)]
    thread_local! {
        /// Runs once after the coordinator replay and before the final
        /// observation, so a test can act as a concurrent writer.
        pub(super) static DURING_CHECK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
        /// Runs once after the scan and admission and before the replay.
        pub(super) static BEFORE_REPLAY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
        /// Replaces the replay meter's allowance once, so a test can drive
        /// the meter itself below, at and above the replay's demand.
        pub(super) static REPLAY_ALLOWANCE: std::cell::Cell<Option<Reads>> =
            const { std::cell::Cell::new(None) };
    }

    /// The coordinator replay's read meter. The archive charges each read
    /// before it happens. A refused charge is remembered, so the check
    /// reports it as a capacity refusal whatever error the replay returns.
    struct ReplayReads {
        left: Reads,
        refused: bool,
    }

    impl ReplayReads {
        fn new(allowance: Reads) -> Self {
            Self {
                left: allowance,
                refused: false,
            }
        }
    }

    impl CatalogReadBudget for ReplayReads {
        fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
            let limit = self.left.limit(max_bytes);
            self.refused |= limit.is_err();
            limit
        }

        fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
            let charged = self.left.charge(bytes);
            self.refused |= charged.is_err();
            charged
        }

        fn settle(&mut self, reserved: usize, consumed: usize) {
            self.left.settle(reserved, consumed);
        }

        fn exhausted(&mut self) -> nacre_exam::Error {
            self.refused = true;
            self.left.exhausted()
        }
    }

    /// Verify one published replica in place from its committed journal,
    /// retained RuleSet and committed catalog prefix. Nothing in the
    /// retained roots or the archive is created, changed or removed, and no
    /// lock is taken: a live writer keeps its lease. Files are read in
    /// bounded chunks against the caller's read allowance, and the decoded
    /// state is admitted against the host budget as for recovery.
    ///
    /// `scratch` is a private directory outside the archive for the
    /// coordinator's disposable inspection model store. No archive data is
    /// copied into it.
    ///
    /// The inner `Err` is a gap that only the writing recovery path can
    /// close. The outer error is a typed refusal, including a typed retry
    /// ([`io::ErrorKind::WouldBlock`]) when a writer commits or replaces an
    /// entry during the check.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_published<'a>(
        retained: Retained<'_>,
        definition: &Definition<'_>,
        pins: &'a Pins<'a>,
        inventory: &'a [StagedObject],
        limits: Limits,
        host: &Budget,
        scratch: &Path,
    ) -> Result<std::result::Result<CheckedArchive<'a>, Gap>> {
        let Begun {
            pinned,
            reviewed,
            inputs,
            closure,
            catalog_reads,
            admitted_reads,
            mut remaining,
            source,
            tokenizer_dir,
            archive_dir,
            exam_unit,
            upgrades: _,
            mut plan,
            host_bytes,
            receipt_bytes,
            record_bytes,
            checked,
            mut memory,
        } = begin(&retained, definition, pins, inventory, limits, host)?;
        let rules = rule_file_name(pins);
        let mut opened = match open_published(retained.archive, &rules, &mut remaining)? {
            Ok(opened) => opened,
            Err(gap) => return Ok(Err(gap)),
        };
        let view = opened.view;
        // The coordinator replay reads the identity once, in one read with
        // its commit inventory (the committed end and the index header; a
        // genesis journal has no rows), then the marker, each frame header
        // and each latest copy once. Split selection reuses the captured
        // identity (spec 12 §2). This is its ceiling, admitted before it starts.
        let mut inspect = Reads::default();
        let mut journal = view.identity.length;
        for name in ["committed-end", "commit-index"] {
            if let Some((_, length)) = optional_file(&retained.archive.join("chain").join(name))? {
                journal = add(journal, length)?;
            }
        }
        inspect.add(journal)?;
        inspect.add(8)?;
        // The final observation rereads the marker.
        let reread = Reads { bytes: 8, files: 1 };
        check_identity(
            &mut opened.identity,
            view.identity.length,
            &pinned,
            &checked.parameters,
            pins.splits,
            &mut remaining,
        )?;
        if view.rules.length != pins.rules.bytes.len() as u64 {
            return Err(invalid("genesis retained RuleSet differs").into());
        }
        remaining.debit(view.rules.length)?;
        if !same_bytes(&mut opened.rules, pins.rules.bytes)? {
            return Err(invalid("genesis retained RuleSet differs").into());
        }
        if let Err(gap) = scan_catalog(
            &mut opened.objects,
            view.committed,
            inventory,
            &mut remaining,
            &mut plan,
            &mut inspect,
        )? {
            return Ok(Err(gap));
        }
        if opened.objects_length != view.committed {
            return Ok(Err(Gap::Tail));
        }
        // The replay builds its own model store in scratch, so the
        // published one is checked here against the pinned zero model.
        let zero_model = Manifest::genesis(pins.profile)?;
        if zero_model.model_hash() != pinned.zero_model {
            return Err(invalid("genesis model differs").into());
        }
        if let Err(gap) = model_store(retained.archive, &zero_model, &mut remaining)? {
            return Ok(Err(gap));
        }
        drop(zero_model);
        drop(opened);
        remaining = remaining.remaining(inspect.plus(reread)?)?;
        let storage = storage_report(closure, &plan, exam_unit)?;
        limits
            .storage
            .check(StorageCharge {
                allocation_unit: NonZeroU64::MIN,
                allocation_units: storage.allowance.bytes,
                entries: storage.allowance.entries,
            })
            .map_err(|_| capacity())?;

        let tokenizer = Arc::new(Tokenizer::load(retained.tokenizer_dir)?);
        let mut read_budget = ReadBudget::new(catalog_reads.bytes, catalog_reads.files);
        let catalog = reviewed.stage(
            retained.objects.clone(),
            &checked.parameters,
            StageLimits {
                copy_bytes: limits.copy_bytes,
                record_bytes,
            },
            &mut read_budget,
            &tokenizer,
        )?;
        #[cfg(test)]
        if let Some(writer) = BEFORE_REPLAY.with_borrow_mut(Option::take) {
            writer();
        }
        // Physical reads are charged as they happen, within the ceiling.
        let mut meter = ReplayReads::new(inspect);
        #[cfg(test)]
        if let Some(allowance) = REPLAY_ALLOWANCE.take() {
            meter = ReplayReads::new(allowance);
        }
        let allowance = meter.left;
        let replayed = Coordinator::inspect(
            (retained.archive, scratch),
            &checked.bundle,
            &checked.parameters,
            tokenizer,
            source,
            &mut meter,
            |node| Ok((node.inspection_failure(), checked_snapshot(node, &pinned))),
        );
        #[cfg(test)]
        if let Some(writer) = DURING_CHECK.with_borrow_mut(Option::take) {
            writer();
        }
        // Any entry that is now missing, replaced or unreadable, or a new
        // journal entry, is a change. A writer that commits during the
        // replay can make it read past its ceiling: that is a typed retry
        // too, never a capacity refusal or a mixed view.
        let mut observe = reread;
        let unchanged = matches!(
            open_published(retained.archive, &rules, &mut observe),
            Ok(Ok(after)) if after.view == view
        );
        if !unchanged {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "genesis archive changed during check",
            )
            .into());
        }
        if meter.refused {
            return Err(capacity().into());
        }
        let (failure, snapshot) = replayed?;
        if let Some(failure) = failure {
            return Err(failure.into());
        }
        let snapshot = snapshot?;
        // Return the unused part of the admitted ceiling.
        let spent = allowance.remaining(meter.left)?;
        remaining = remaining.plus(inspect.remaining(spent)?)?;
        let roots = [
            retained.definitions.identity()?,
            retained.objects.identity()?,
            publish::EntryIdentity::from_metadata(&tokenizer_dir.metadata()?),
            publish::EntryIdentity::from_metadata(&archive_dir.metadata()?),
        ];

        Ok(Ok(CheckedArchive {
            definition: checked,
            receipt: DefinitionReceipt {
                revision: pins.revision,
                spec_name: pins.spec_name,
                splits: pins.splits,
                preimages: [
                    pins.genesis.bytes,
                    pins.rules.bytes,
                    pins.formats.bytes,
                    pins.manifest.bytes,
                    pins.state.bytes,
                    pins.upgrade.bytes,
                ],
                inputs,
            },
            inventory,
            catalog,
            snapshot,
            closure,
            roots,
            storage,
            reads: admitted_reads.remaining(remaining)?,
            host_bytes,
            memory: memory.split(receipt_bytes, 0),
            recovery: None,
        }))
    }

    /// The founding catalog on network 1: the cold load takes the founding
    /// definition with the exact 189-row table, Pool 4 policy 2 and the
    /// production model profile, opens the archive on the founding rules,
    /// and refuses a plain table under the founding documents.
    #[cfg(test)]
    pub(super) fn test_founding_archive(d3: &Path, tokenizer: &Tokenizer) {
        use std::path::PathBuf;

        use nacre_host::Capacity;
        use nacre_model::Profile;
        use nacre_order::node::Select;

        use super::tests::{Temp, catalog_fixture, definition_fixture, with_first_provenance};

        let workspace = Temp::new();
        let private = |path: PathBuf| {
            rustix::fs::mkdir(&path, rustix::fs::Mode::RWXU).unwrap();
            path
        };
        fn unit(path: &Path) -> NonZeroU64 {
            publish::allocation_unit(&File::open(path).unwrap()).unwrap()
        }
        let provenance = [b'p'; GENERATOR_DATA_BYTES];
        let catalog = with_first_provenance(catalog_fixture::packed(tokenizer, None), &provenance);
        let stored = ObjectKey::new(ObjectKind::Pool, catalog.commitments.pool());
        let suites = ObjectKey::new(ObjectKind::Suites, catalog.commitments.guards());
        // The stored Pool 2 in its Pool 4 policy 2 form: generator 1, quota 8.
        let raw = &catalog.objects[&stored];
        let pool4 = [&[4, 0, 0, 2, 0][..], &raw[5..], &[1, 0, 8]].concat();
        let mut objects = catalog.objects.clone();
        objects.remove(&stored);
        objects.insert(
            ObjectKey::from_wire(ObjectKind::Pool, &pool4),
            pool4.clone(),
        );
        let roster: Vec<_> = objects
            .iter()
            .map(|(&key, raw)| StagedObject {
                key,
                bytes: raw.len() as u64,
                parts: (raw.len() as u64).div_ceil(PART_BYTES),
            })
            .collect();
        let profile = Profile::Nacre;
        let mut fixture =
            definition_fixture::Fixture::founding_with_catalog(profile, &pool4, &objects[&suites]);
        let revision = fixture.source_revision();
        let documents: [genesis::Document<'static>; 16] =
            std::array::from_fn(|i| genesis::Document {
                name: DEFINITION_FILES[i],
                version: definition_fixture::FOUNDING_VERSIONS[i],
                revision,
            });
        let network = nacre_codec::Network::Mainnet.id();
        let reference = fixture.reference(network, definition_fixture::TIME);
        let pins = Pins {
            revision,
            network,
            ..reference.pins(profile)
        };
        let definition = Definition {
            network,
            spec_revision: revision,
            ..definition_fixture::definition(profile, &documents)
        };
        let host = Budget::new(|| {
            Ok(Capacity {
                parallelism: NonZeroUsize::MIN,
                available_bytes: nacre_host::available_memory()?,
                byte_limit: u64::MAX,
            })
        });
        let slack = Limits {
            definition: genesis::Bytes {
                input: u64::MAX,
                scratch: u64::MAX,
                output: u64::MAX,
            },
            read_bytes: u64::MAX,
            read_files: u64::MAX,
            copy_bytes: usize::MAX,
            record_bytes: u64::MAX,
            storage: StorageAllowance::UNLIMITED,
        };
        let replica = |name: &str, fixture: &definition_fixture::Fixture| {
            let path = private(workspace.0.join(name));
            let objects_dir = private(path.join("objects"));
            let definition = private(path.join("definition"));
            let tokenizer = private(path.join("tokenizer"));
            private(path.join("archive"));
            for (&name, bytes) in &fixture.raw {
                if !matches!(name, "pool.nbe" | "suites.nbe") {
                    fs::write(definition.join(name), bytes).unwrap();
                }
            }
            for entry in ARTIFACTS {
                fs::copy(d3.join(entry.name), tokenizer.join(entry.name)).unwrap();
            }
            for (&key, raw) in &objects {
                fs::write(objects_dir.join(DiskCatalog::relative_path(key)), raw).unwrap();
            }
            path
        };
        let open = |path: &Path, pins: &Pins<'_>| {
            let definition_dir = path.join("definition");
            let object_dir = path.join("objects");
            load(
                Retained {
                    definitions: &Root::test_approved(&definition_dir),
                    objects: &Root::test_approved(&object_dir),
                    tokenizer_dir: &path.join("tokenizer"),
                    archive: &path.join("archive"),
                    definition_unit: unit(&definition_dir),
                    catalog_unit: unit(&object_dir),
                },
                &definition,
                pins,
                &roster,
                slack,
                &host,
            )
            .map(|checked| {
                let genesis = checked.definition.bundle.genesis.clone();
                (genesis, checked.definition.parameters.is_founding())
            })
        };
        let a = replica("a", &fixture);
        let (genesis, founding) = open(&a, &pins).unwrap();
        assert_eq!(genesis.network, nacre_codec::Network::Mainnet);
        assert!(founding);
        // The in-place check that `genesis check` runs on a published
        // archive finds no gap in the founding archive.
        let inspection = private(workspace.0.join("a-inspection"));
        let (definition_dir, object_dir) = (a.join("definition"), a.join("objects"));
        let published = verify_published(
            Retained {
                definitions: &Root::test_approved(&definition_dir),
                objects: &Root::test_approved(&object_dir),
                tokenizer_dir: &a.join("tokenizer"),
                archive: &a.join("archive"),
                definition_unit: unit(&definition_dir),
                catalog_unit: unit(&object_dir),
            },
            &definition,
            &pins,
            &roster,
            slack,
            &host,
            &inspection,
        )
        .unwrap()
        .unwrap_or_else(|gap| panic!("published founding archive gap: {gap}"));
        assert_eq!(published.recovery(), None);
        assert!(published.definition.parameters.is_founding());
        assert_eq!(published.definition.bundle.genesis, genesis);
        drop(published);
        assert_eq!(genesis.encode_to_vec(), pins.genesis.bytes);
        assert_eq!(
            genesis.pool,
            ObjectKey::from_wire(ObjectKind::Pool, &pool4).id
        );
        // The archive opened on the founding rules at genesis.
        let tokenizer_dir = a.join("tokenizer");
        let opened = Coordinator::open_genesis_metered(
            &a.join("archive"),
            &crate::genesis::verify(
                &definition,
                Some(&pins),
                |name| {
                    let path = match name {
                        "pool.nbe" | "suites.nbe" => {
                            let key = if name == "pool.nbe" {
                                ObjectKey::from_wire(ObjectKind::Pool, &pool4)
                            } else {
                                suites
                            };
                            a.join("objects").join(DiskCatalog::relative_path(key))
                        }
                        _ => a.join("definition").join(name),
                    };
                    let file = File::open(path)?;
                    Ok((file.metadata()?.len(), file))
                },
                &tokenizer_dir,
                slack.definition,
                &host,
            )
            .unwrap()
            .bundle,
            &fixture_table(&fixture),
            Arc::new(Tokenizer::load(&tokenizer_dir).unwrap()),
            DiskCatalog::new(Root::test_approved(&a.join("objects"))),
            Vec::new(),
            StorageAllowance::UNLIMITED,
            StorageAllowance::UNLIMITED,
            &mut Reads {
                bytes: u64::MAX,
                files: u64::MAX,
            },
        )
        .unwrap();
        let head = opened.read(Select::Head).unwrap();
        assert!(head.parameters().is_founding());
        assert_eq!(head.at().block_id, genesis.hash());
        drop(opened);

        // A plain table under the founding documents is refused before the
        // archive is touched.
        fixture.raw.insert(
            "parameters.nbe",
            nacre_rules::ParameterTable::default().encode_to_vec(),
        );
        let b = replica("b", &fixture);
        let error = open(&b, &pins).err().unwrap();
        assert!(
            error
                .to_string()
                .contains("parameters.nbe has length 11911"),
            "{error}"
        );
        assert!(!b.join("archive/chain").exists());
    }

    #[cfg(test)]
    fn fixture_table(fixture: &super::tests::definition_fixture::Fixture) -> ParameterTable {
        ParameterTable::decode_founding(&fixture.raw["parameters.nbe"]).unwrap()
    }

    // Loaded from `genesis/disk/published.rs`.
    #[cfg(test)]
    pub(super) mod published;

    #[cfg(test)]
    pub(super) fn test_archives(d3: &Path, tokenizer: &Tokenizer) {
        use std::{num::NonZeroUsize, path::PathBuf};

        use nacre_codec::{HashContext, h};
        use nacre_host::Capacity;
        use nacre_model::Profile;
        use nacre_order::node::Failure;

        use super::tests::{Temp, catalog_fixture, definition_fixture, with_first_provenance};

        let workspace = Temp::new();
        let private = |path: PathBuf| {
            rustix::fs::mkdir(&path, rustix::fs::Mode::RWXU).unwrap();
            path
        };
        fn unit(path: &Path) -> NonZeroU64 {
            publish::allocation_unit(&File::open(path).unwrap()).unwrap()
        }
        let generator: Vec<_> = (0u8..32).chain([0; 5]).collect();
        assert!(fixture_generator(&generator));
        assert!(!fixture_generator(&generator[1..]));
        assert!(!fixture_generator(&[&b"x"[..], &generator].concat()));
        for kind in [24, 25, 26] {
            let mut data = generator.clone();
            data[32] = kind;
            assert_eq!(fixture_generator(&data), kind == 24);
        }
        let provenance = [b'p'; GENERATOR_DATA_BYTES];
        let catalog = with_first_provenance(catalog_fixture::packed(tokenizer, None), &provenance);
        let provenance_wire_bytes = Blob {
            data: nacre_codec::BoundedBytes::new(provenance.to_vec()).unwrap(),
        }
        .encode_to_vec()
        .len() as u64;
        assert_eq!(provenance_wire_bytes, GENERATOR_WIRE_BYTES);
        let roster = catalog_fixture::inventory(&catalog.objects);
        let pool = ObjectKey::new(ObjectKind::Pool, catalog.commitments.pool());
        let suites = ObjectKey::new(ObjectKind::Suites, catalog.commitments.guards());
        let fixture = definition_fixture::Fixture::with_catalog(
            Profile::NacreTiny,
            &catalog.objects[&pool],
            &catalog.objects[&suites],
        );
        let network = definition_fixture::NETWORK;
        let time = definition_fixture::TIME;
        let reference = fixture.reference(network, time);
        let pins = reference.pins(fixture.profile);
        let documents = definition_fixture::files();
        let definition = definition_fixture::definition(fixture.profile, &documents);
        let inventory = catalog::Reviewed::new(
            CatalogPins {
                pool: pool.id,
                suites: suites.id,
                tokenizer: tokenizer.id(),
            },
            &roster,
        )
        .unwrap();

        let publisher = private(workspace.0.join("publisher"));
        let allocated = |length: u64, directory_unit: NonZeroU64| {
            length.div_ceil(directory_unit.get()) * directory_unit.get()
        };
        let publisher_unit = unit(&publisher);
        let catalog_space = StorageAllowance {
            bytes: roster
                .iter()
                .map(|item| allocated(item.bytes, publisher_unit))
                .sum(),
            entries: roster.len() as u64,
        };
        // Exercise catalog-only disk admission before supplying the files.
        // Missing the first object proves admission reached the install loop.
        let error = inventory
            .install::<File>(
                &Root::test_approved(&publisher),
                std::iter::empty(),
                catalog_space,
            )
            .unwrap_err();
        assert!(matches!(error, nacre_exam::Error::Missing(key) if key == roster[0].key));
        for (&key, raw) in &catalog.objects {
            fs::write(publisher.join(DiskCatalog::relative_path(key)), raw).unwrap();
        }

        let host = Budget::new(|| {
            Ok(Capacity {
                parallelism: NonZeroUsize::MIN,
                available_bytes: nacre_host::available_memory()?,
                byte_limit: u64::MAX,
            })
        });
        let slack = Limits {
            definition: genesis::Bytes {
                input: u64::MAX,
                scratch: u64::MAX,
                output: u64::MAX,
            },
            read_bytes: u64::MAX,
            read_files: u64::MAX,
            copy_bytes: usize::MAX,
            record_bytes: u64::MAX,
            storage: StorageAllowance::UNLIMITED,
        };
        let prepare_replica = |name, fixture: &definition_fixture::Fixture| {
            let path = private(workspace.0.join(name));
            private(path.join("objects"));
            let definition = private(path.join("definition"));
            let tokenizer = private(path.join("tokenizer"));
            private(path.join("archive"));

            for (&name, bytes) in &fixture.raw {
                if !matches!(name, "pool.nbe" | "suites.nbe") {
                    fs::write(definition.join(name), bytes).unwrap();
                }
            }
            for entry in ARTIFACTS {
                fs::copy(d3.join(entry.name), tokenizer.join(entry.name)).unwrap();
            }
            path
        };
        let a = prepare_replica("a", &fixture);
        let b = prepare_replica("b", &fixture);
        for item in &roster {
            let name = DiskCatalog::relative_path(item.key);
            for path in [&a, &b] {
                assert_eq!(
                    fs::copy(publisher.join(&name), path.join("objects").join(&name)).unwrap(),
                    item.bytes
                );
            }
        }

        // Add one real raw file and keep the untested storage limit slack.
        let spec_bytes = fs::metadata(a.join("definition").join(pins.spec_name))
            .unwrap()
            .len();
        let mut with_raw = Closure {
            storage_bytes: catalog_space.bytes,
            entries: catalog_space.entries,
            ..Closure::default()
        };
        with_raw.retain(spec_bytes, publisher_unit).unwrap();
        for storage in [
            StorageAllowance {
                entries: u64::MAX,
                ..catalog_space
            },
            StorageAllowance {
                bytes: u64::MAX,
                ..catalog_space
            },
        ] {
            assert_eq!(
                with_raw.remaining_storage(storage).unwrap_err().kind(),
                io::ErrorKind::StorageFull
            );
        }

        fn open<'a>(
            path: &Path,
            definition: &Definition<'_>,
            pins: &'a Pins<'a>,
            inventory: &'a [StagedObject],
            limits: Limits,
            host: &Budget,
        ) -> Result<CheckedArchive<'a>> {
            let definition_dir = path.join("definition");
            let object_dir = path.join("objects");
            load(
                Retained {
                    definitions: &Root::test_approved(&definition_dir),
                    objects: &Root::test_approved(&object_dir),
                    tokenizer_dir: &path.join("tokenizer"),
                    archive: &path.join("archive"),
                    definition_unit: unit(&definition_dir),
                    catalog_unit: unit(&object_dir),
                },
                definition,
                pins,
                inventory,
                limits,
                host,
            )
        }
        let open_a = |limits| open(&a, &definition, &pins, &roster, limits, &host);
        let open_b = |limits| open(&b, &definition, &pins, &roster, limits, &host);
        let partial = Definition {
            files: &documents[..documents.len() - 1],
            ..definition
        };
        let error = open(&b, &partial, &pins, &roster, slack, &host)
            .err()
            .expect("a 15-file definition must fail");
        assert!(
            matches!(
                error.downcast_ref::<genesis::Error>(),
                Some(genesis::Error::Length { name, actual: 15, min: 16, max: 16 })
                    if name == "definitions"
            ),
            "{error}"
        );
        assert!(!b.join("archive/chain").exists());
        let nt1 = u32::from_le_bytes(*b"NT1\0");
        let nt1_reference = fixture.reference(nt1, time);
        let nt1_pins = Pins {
            network: nt1,
            ..nt1_reference.pins(fixture.profile)
        };
        let nt1_definition = Definition {
            network: nt1,
            ..definition
        };
        let error = open(&b, &nt1_definition, &nt1_pins, &roster, slack, &host)
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref::<nacre_codec::Error>(),
            Some(&nacre_codec::Error::InvalidValue("fixture genesis network"))
        );
        assert!(!b.join("archive/chain").exists());

        // Derive the retained file lengths and traversal records independently.
        let raw_lengths: Vec<_> = fixture
            .raw
            .iter()
            .filter(|&(&name, _)| !matches!(name, "pool.nbe" | "suites.nbe"))
            .map(|(_, raw)| raw.len() as u64)
            .collect();
        let tokenizer_lengths = ARTIFACTS.map(|pin| {
            fs::metadata(b.join("tokenizer").join(pin.name))
                .unwrap()
                .len()
        });
        let raw_count = raw_lengths.len() as u64;
        let tokenizer_count = tokenizer_lengths.len() as u64;
        let object_count = roster.len() as u64;
        let count = |kind| roster.iter().filter(|item| item.key.kind == kind).count() as u64;
        // One source per problem, three blobs per Source, and one Source
        // and one rendered blob per Document. Each loss problem links its
        // Document, each shard links its problems, and Pool links Suites.
        let catalog_edges = 1
            + count(ObjectKind::Shard)
            + 2 * count(ObjectKind::Problem)
            + 3 * count(ObjectKind::Document)
            + 3 * count(ObjectKind::Source);
        let catalog_records = 42 * object_count + 67 * catalog_edges;
        let definition_records = 42 * (raw_count + tokenizer_count + 3) + 67 * 29;
        let first = open_a(slack).unwrap();
        let initial_reads = first.reads;
        let read_bytes = initial_reads.bytes;
        let read_files = initial_reads.files;
        let packed_bytes = fs::metadata(a.join("archive/exam/objects.v1"))
            .unwrap()
            .len();
        let tokenizer_unit = unit(&b.join("tokenizer"));
        let definition_unit = unit(&b.join("definition"));
        let catalog_unit = unit(&b.join("objects"));
        let storage_bytes = raw_lengths
            .iter()
            .map(|&len| allocated(len, definition_unit))
            .sum::<u64>()
            + tokenizer_lengths
                .iter()
                .map(|&len| allocated(len, tokenizer_unit))
                .sum::<u64>()
            + roster
                .iter()
                .map(|item| allocated(item.bytes, catalog_unit))
                .sum::<u64>()
            + allocated(pins.rules.bytes.len() as u64, unit(&b.join("archive")))
            + packed_bytes;
        let storage_entries = raw_count + tokenizer_count + 2 * object_count + 1;
        let record_bytes = definition_records + catalog_records;
        println!(
            "Combined demand: storage {storage_bytes} bytes / {storage_entries} entries, reads {read_bytes} bytes / {read_files} files, records {record_bytes} bytes",
        );
        type LimitField = fn(&mut Limits) -> &mut u64;
        // The offsets here select successes that need a separate open.
        // The first A open, reconciliation and recovery cover the rest.
        let bounds: [(&str, u64, LimitField, &[u64]); 5] = [
            (
                "storage bytes",
                storage_bytes,
                |l| &mut l.storage.bytes,
                &[0, 1],
            ),
            (
                "storage entries",
                storage_entries,
                |l| &mut l.storage.entries,
                &[0],
            ),
            ("read bytes", read_bytes, |l| &mut l.read_bytes, &[]),
            ("read files", read_files, |l| &mut l.read_files, &[]),
            ("record bytes", record_bytes, |l| &mut l.record_bytes, &[]),
        ];
        for (name, demand, field, _) in bounds {
            let mut limits = slack;
            *field(&mut limits) = demand - 1;
            let error = open_b(limits)
                .err()
                .unwrap_or_else(|| panic!("{name} accepted demand minus one"));
            let reason = if name == "record bytes" {
                "local staging record capacity"
            } else {
                "local genesis dependency capacity"
            };
            assert!(error.to_string().contains(reason), "{name}: {error}");
            if matches!(name, "read bytes" | "read files") {
                assert_eq!(
                    error.downcast_ref::<io::Error>().map(io::Error::kind),
                    Some(io::ErrorKind::StorageFull),
                    "{name}: {error}"
                );
            }
            assert!(!b.join("archive/chain").exists(), "{name}");
        }
        let reset_b = || {
            fs::remove_dir_all(b.join("archive")).unwrap();
            private(b.join("archive"));
        };
        let read_limits = |demand: Reads| Limits {
            read_bytes: demand.bytes,
            read_files: demand.files,
            ..slack
        };
        for offset in [0, 1] {
            let opened = open_b(read_limits(Reads {
                bytes: read_bytes + offset,
                files: read_files + offset,
            }))
            .unwrap();
            assert_eq!(opened.reads, initial_reads);
            opened.matches(&first).unwrap();
            reset_b();
        }
        let stored_exam = a.join("archive/exam");
        let object_file = stored_exam.join("objects.v1");
        let marker_file = stored_exam.join("length.v1");
        let packed = fs::read(&object_file).unwrap();
        let marker = fs::read(&marker_file).unwrap();
        assert_eq!(
            first.storage().allowance,
            StorageAllowance {
                bytes: storage_bytes,
                entries: storage_entries,
            }
        );
        assert_eq!(
            first.storage().packed,
            StorageAllowance {
                bytes: packed.len() as u64,
                entries: object_count,
            }
        );
        let exam_unit = unit(&stored_exam);
        assert_eq!(
            first.storage().allocated,
            StorageAllowance {
                bytes: storage_bytes - packed_bytes
                    + allocated(packed_bytes, exam_unit)
                    + allocated(marker.len() as u64, exam_unit),
                entries: storage_entries - object_count + 2,
            }
        );

        let verify_read_bounds = |demand: Reads, storage: StorageAllowance, reset: &dyn Fn()| {
            for short in [
                Reads {
                    bytes: demand.bytes - 1,
                    files: u64::MAX,
                },
                Reads {
                    bytes: u64::MAX,
                    files: demand.files - 1,
                },
            ] {
                reset();
                let error = open_a(read_limits(short)).err().unwrap();
                assert_eq!(
                    error.downcast_ref::<io::Error>().map(io::Error::kind),
                    Some(io::ErrorKind::StorageFull),
                    "{error}"
                );
            }
            for extra in [0, 1] {
                reset();
                let mut limits = read_limits(Reads {
                    bytes: demand.bytes + extra,
                    files: demand.files + extra,
                });
                limits.storage = storage;
                let opened = open_a(limits).unwrap();
                assert_eq!(opened.reads, demand);
                assert_eq!(opened.storage().allowance, storage);
                opened.matches(&first).unwrap();
            }
        };
        let clean_reads = open_a(slack).unwrap().reads;
        assert!(clean_reads.bytes > initial_reads.bytes + pins.rules.bytes.len() as u64);
        assert!(clean_reads.files > initial_reads.files + 1);
        verify_read_bounds(clean_reads, first.storage().allowance, &|| {});

        let first_payload = u64::from_le_bytes(packed[33..41].try_into().unwrap());
        let mut damaged = packed;
        damaged[41] ^= 1;
        let reset_damage = || {
            fs::write(&object_file, &damaged).unwrap();
            fs::write(&marker_file, &marker).unwrap();
        };
        reset_damage();
        let repaired = open_a(slack).unwrap();
        let repair_reads = repaired.reads;
        let repair_storage = repaired.storage().allowance;
        assert_eq!(
            repair_reads,
            Reads {
                bytes: clean_reads.bytes + first_payload,
                files: clean_reads.files + 1,
            }
        );
        assert_eq!(
            repair_storage,
            StorageAllowance {
                bytes: storage_bytes + 41 + first_payload,
                entries: storage_entries + 1,
            }
        );
        assert_eq!(
            fs::metadata(&object_file).unwrap().len(),
            packed_bytes + 41 + first_payload
        );
        verify_read_bounds(repair_reads, repair_storage, &reset_damage);
        let reopened = open_a(Limits {
            storage: repair_storage,
            ..slack
        })
        .unwrap();
        assert_eq!(reopened.storage(), repaired.storage());
        drop((reopened, repaired));
        for reset in [&reset_damage as &dyn Fn(), &|| {}] {
            for storage in [
                StorageAllowance {
                    bytes: repair_storage.bytes - 1,
                    entries: u64::MAX,
                },
                StorageAllowance {
                    bytes: u64::MAX,
                    entries: repair_storage.entries - 1,
                },
            ] {
                reset();
                let previous = fs::metadata(&object_file).unwrap().len();
                let error = open_a(Limits { storage, ..slack }).err().unwrap();
                assert_eq!(
                    error.downcast_ref::<io::Error>().map(io::Error::kind),
                    Some(io::ErrorKind::StorageFull),
                    "{error}"
                );
                assert_eq!(fs::metadata(&object_file).unwrap().len(), previous);
            }
            open_a(Limits {
                storage: StorageAllowance {
                    bytes: repair_storage.bytes + 1,
                    entries: repair_storage.entries + 1,
                },
                ..slack
            })
            .unwrap();
        }

        let unrelated = Blob {
            data: nacre_codec::BoundedBytes::new(b"unrelated".to_vec()).unwrap(),
        }
        .encode_to_vec();
        let key = ObjectKey::from_wire(ObjectKind::Blob, &unrelated);
        assert!(!catalog.objects.contains_key(&key));
        let mut frame = vec![key.kind as u8];
        key.id.encode(&mut frame);
        (unrelated.len() as u64).encode(&mut frame);
        frame.extend(unrelated);
        assert_eq!(frame.len(), 53);
        let exam = private(b.join("archive/exam"));
        fs::write(exam.join("objects.v1"), &frame).unwrap();
        fs::write(exam.join("length.v1"), 53u64.to_le_bytes()).unwrap();
        let error = open_b(slack).err().unwrap();
        assert_eq!(error.to_string(), "unreviewed genesis packed frame");
        assert!(!b.join("archive/chain").exists());
        assert_eq!(fs::read(exam.join("objects.v1")).unwrap(), frame);
        reset_b();

        let upgrades = private(b.join("archive/upgrades"));
        let pool_copy = &catalog.objects[&pool];
        fs::write(upgrades.join(DiskCatalog::relative_path(pool)), pool_copy).unwrap();
        let extra_space = StorageAllowance {
            bytes: storage_bytes + allocated(pool_copy.len() as u64, unit(&upgrades)),
            entries: storage_entries + 1,
        };
        for storage in [
            StorageAllowance {
                bytes: extra_space.bytes - 1,
                entries: u64::MAX,
            },
            StorageAllowance {
                bytes: u64::MAX,
                entries: extra_space.entries - 1,
            },
        ] {
            let error = open_b(Limits { storage, ..slack }).err().unwrap();
            assert_eq!(
                error.downcast_ref::<io::Error>().map(io::Error::kind),
                Some(io::ErrorKind::StorageFull),
                "{error}"
            );
            assert!(!b.join("archive/chain").exists());
        }
        for extra in [0, 1] {
            let checked = open_b(Limits {
                storage: StorageAllowance {
                    bytes: extra_space.bytes + extra,
                    entries: extra_space.entries + extra,
                },
                ..slack
            })
            .unwrap();
            assert_eq!(checked.storage().allowance, extra_space);
            checked.matches(&first).unwrap();
        }
        reset_b();

        let open_host = |available| {
            let limited = Budget::new(move || {
                Ok(Capacity {
                    parallelism: NonZeroUsize::MIN,
                    available_bytes: available,
                    byte_limit: available,
                })
            });
            open(&b, &definition, &pins, &roster, slack, &limited)
        };
        let host_bytes = first.host_bytes;
        for available in [32 << 20, host_bytes - 1] {
            let error = open_host(available).err().unwrap();
            assert!(matches!(
                error.downcast_ref::<genesis::Error>(),
                Some(genesis::Error::HostCapacity)
            ));
            assert!(!b.join("archive/chain").exists());
        }
        for available in [host_bytes, host_bytes + 1] {
            let opened = open_host(available).unwrap();
            assert!(opened.memory.bytes() < available);
            assert_eq!(opened.memory.workers(), 0);
            opened.matches(&first).unwrap();
        }
        reset_b();
        println!(
            "Cold host {host_bytes} bytes. Packed {:?}, allocated {:?}. Initial reads {initial_reads:?}, clean reopen {clean_reads:?}, repair {repair_reads:?}. Retained Pool storage {extra_space:?}",
            first.storage().packed,
            first.storage().allocated,
        );
        for (name, demand, field, offsets) in bounds {
            for &offset in offsets {
                let available = demand + offset;
                let mut limits = slack;
                *field(&mut limits) = available;
                let result =
                    open_b(limits).unwrap_or_else(|error| panic!("{name} at {available}: {error}"));
                result.matches(&first).unwrap();
            }
        }

        for (definitions, tokenizer) in [(&b, &a), (&a, &b)] {
            let shared = load(
                Retained {
                    definitions: &Root::test_approved(&definitions.join("definition")),
                    objects: &Root::test_approved(&b.join("objects")),
                    tokenizer_dir: &tokenizer.join("tokenizer"),
                    archive: &b.join("archive"),
                    definition_unit: unit(&definitions.join("definition")),
                    catalog_unit: unit(&b.join("objects")),
                },
                &definition,
                &pins,
                &roster,
                slack,
                &host,
            )
            .unwrap();
            assert_eq!(
                reconcile(open_a(slack).unwrap(), shared)
                    .err()
                    .unwrap()
                    .to_string(),
                "genesis retained root alias"
            );
        }

        // Both independently opened archives have been dropped before
        // reconciliation, as after an interruption before publication.
        drop(first);
        fs::remove_dir_all(&publisher).unwrap();
        let record_limits = |available| Limits {
            record_bytes: available,
            ..slack
        };
        let checked = reconcile(
            open_a(Limits {
                storage: StorageAllowance {
                    entries: repair_storage.entries + 1,
                    ..slack.storage
                },
                ..slack
            })
            .unwrap(),
            open_b(record_limits(record_bytes)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            checked.definition().bundle.genesis.encode_to_vec(),
            pins.genesis.bytes
        );
        assert_eq!(
            checked.definition().bundle.rules.encode_to_vec(),
            pins.rules.bytes
        );
        assert_eq!(checked.inventory(), roster);
        let (first_report, second_report) = checked.catalog.reports();
        assert_eq!(first_report.transport, second_report.transport);
        assert_eq!(first_report.records, second_report.records);
        assert_eq!(first_report.records.bytes, catalog_records);
        fs::remove_dir_all(&a).unwrap();

        let baseline = open_b(record_limits(record_bytes + 1)).unwrap();
        assert_eq!(baseline.receipt, checked.receipt);
        assert_eq!(baseline.snapshot, checked.snapshot);
        assert_eq!(baseline.inventory, checked.inventory());
        drop(checked);
        let last = roster.last().expect("nonempty catalog inventory");
        let member = b.join("objects").join(DiskCatalog::relative_path(last.key));
        let authentic = fs::read(&member).unwrap();
        assert_eq!(ObjectKey::from_wire(last.key.kind, &authentic), last.key);
        let legacy = b
            .join("objects")
            .join(blake3::Hash::from_bytes(last.key.id).to_hex().as_str());
        fs::rename(&member, &legacy).unwrap();
        assert!(
            open_b(slack).is_err(),
            "a bare-hash path cannot supply a typed inventory object"
        );
        fs::rename(&legacy, &member).unwrap();

        let mut damaged = authentic.clone();
        let byte = damaged.last_mut().expect("nonempty authenticated object");
        *byte ^= 1;
        fs::write(&member, damaged).unwrap();
        assert!(
            open_b(slack).is_err(),
            "a corrupt retained copy must prevent opening"
        );
        fs::write(&member, &authentic).unwrap();

        let retry = open_b(Limits {
            read_bytes: baseline.reads.bytes + 1,
            ..slack
        })
        .unwrap();
        retry.matches(&baseline).unwrap();

        let variant = prepare_replica("pin-variant", &fixture);
        for (&key, raw) in &catalog.objects {
            fs::write(
                variant
                    .join("objects")
                    .join(DiskCatalog::relative_path(key)),
                raw,
            )
            .unwrap();
        }
        let check_pin_variant = |definition: &Definition<'_>, pins: &Pins<'_>| {
            let changed = open(&variant, definition, pins, &roster, slack, &host).unwrap();
            let mismatch = "genesis definition receipt differs";
            assert_eq!(
                changed.matches(&baseline).unwrap_err().to_string(),
                mismatch
            );
            assert_eq!(
                reconcile(open_b(slack).unwrap(), changed)
                    .err()
                    .unwrap()
                    .to_string(),
                mismatch
            );
        };
        let revision = [20; 32];
        let revised_documents = documents.map(|mut document| {
            document.revision = revision;
            document
        });
        let revised = fixture.reference(network, time);
        check_pin_variant(
            &Definition {
                spec_revision: revision,
                files: &revised_documents,
                ..definition
            },
            &Pins {
                revision,
                ..revised.pins(fixture.profile)
            },
        );

        let renamed = fixture.reference(network, time);
        let spec_name = "different-spec.md";
        let original_spec = variant.join("definition").join(pins.spec_name);
        let renamed_spec = variant.join("definition").join(spec_name);
        fs::rename(&original_spec, &renamed_spec).unwrap();
        check_pin_variant(
            &Definition {
                spec_name,
                ..definition
            },
            &Pins {
                spec_name,
                ..renamed.pins(fixture.profile)
            },
        );
        fs::rename(&renamed_spec, &original_spec).unwrap();

        // A changed genesis preimage also needs its own empty journal.
        fs::rename(variant.join("archive"), variant.join("previous-archive")).unwrap();
        private(variant.join("archive"));
        let time_ms = time + 1;
        let retimed = fixture.reference(network, time_ms);
        check_pin_variant(
            &Definition {
                time_ms,
                ..definition
            },
            &Pins {
                time_ms,
                ..retimed.pins(fixture.profile)
            },
        );

        let mut fork = vec![1, 0];
        network.encode(&mut fork);
        0u32.encode(&mut fork);
        1u64.encode(&mut fork);
        [1u8; 32].encode(&mut fork);
        0u32.encode(&mut fork);
        let splits = [Rejection {
            activation: 1,
            parent: pins.genesis.id,
            proposal: [1; 32],
            artifact: None,
            digest: h(HashContext::ForkId, &fork),
        }];
        let rejections = Definition {
            splits: Some(&splits),
            ..definition
        };
        let split_pins = Pins {
            splits: &splits,
            ..pins
        };
        let other_network = network + 1;
        let other = fixture.reference(other_network, time);
        let other_pins = Pins {
            network: other_network,
            ..other.pins(fixture.profile)
        };
        let other_definition = Definition {
            network: other_network,
            ..definition
        };
        let identity = b.join("archive/chain/00000000000000000000.nbe");
        let original_identity = fs::read(&identity).unwrap();
        for (definition, pins) in [(&rejections, &split_pins), (&other_definition, &other_pins)] {
            let error = open(&b, definition, pins, &roster, slack, &host)
                .err()
                .unwrap();
            assert!(
                matches!(
                    error.downcast_ref::<Failure>(),
                    Some(Failure::Invalid("archive network or split"))
                ),
                "{error}"
            );
            assert_eq!(fs::read(&identity).unwrap(), original_identity);
        }

        let generator_catalog = with_first_provenance(catalog, &generator);
        let trace_id = definition_fixture::id(
            "d503d36ab5360c691a4b1704ae34d8eee2bebfbf9a2d1c13a21631528178d01d",
        );
        assert!(generator_catalog.objects.iter().any(|(key, raw)| {
            key.kind == ObjectKind::Source
                && Source::decode_exact(raw).unwrap().provenance == trace_id
        }));
        for (name, marked, reason) in [
            (
                "fixture-uri",
                catalog_fixture::packed(tokenizer, Some("urn:t1:cold-source-refusal")),
                "fixture catalog source",
            ),
            (
                "fixture-generator",
                generator_catalog,
                "fixture catalog generator provenance",
            ),
        ] {
            let marked_roster = catalog_fixture::inventory(&marked.objects);
            let marked_pool = ObjectKey::new(ObjectKind::Pool, marked.commitments.pool());
            let marked_suites = ObjectKey::new(ObjectKind::Suites, marked.commitments.guards());
            let marked_fixture = definition_fixture::Fixture::with_catalog(
                Profile::NacreTiny,
                &marked.objects[&marked_pool],
                &marked.objects[&marked_suites],
            );
            let marked_reference = marked_fixture.reference(network, time);
            let marked_pins = marked_reference.pins(marked_fixture.profile);
            let marked_path = prepare_replica(name, &marked_fixture);
            let marked_objects = marked_path.join("objects");
            for (&key, raw) in &marked.objects {
                fs::write(marked_objects.join(DiskCatalog::relative_path(key)), raw).unwrap();
            }
            let error = open(
                &marked_path,
                &definition,
                &marked_pins,
                &marked_roster,
                slack,
                &host,
            )
            .err()
            .unwrap();
            assert_eq!(error.to_string(), reason);
            assert!(!marked_path.join("archive/chain").exists());
        }
    }
}

#[cfg(test)]
// Only the Unix children below are loaded by path.
#[cfg_attr(not(unix), allow(unused_attributes))]
#[path = ""]
mod tests {
    //! The disposable public-format inputs prove the mechanism only.
    //! The check with operator-reviewed material stays open.

    #[cfg(unix)]
    use crate::genesis;

    #[cfg(unix)]
    #[allow(
        dead_code,
        reason = "The operator report target exercises catalog review and export"
    )]
    #[path = "../catalog/build.rs"]
    mod build;
    #[cfg(unix)]
    #[allow(
        dead_code,
        reason = "The catalog importer has separate integration targets"
    )]
    #[path = "../catalog.rs"]
    mod catalog;
    #[cfg(unix)]
    #[allow(
        dead_code,
        reason = "The report target exercises the shared builder's review evidence"
    )]
    #[path = "../../tests/support/pilot_catalog.rs"]
    pub(super) mod catalog_fixture;
    #[cfg(unix)]
    #[allow(
        dead_code,
        reason = "The raw definition target tests the other reference inputs"
    )]
    #[path = "../../tests/support/pilot_definition.rs"]
    pub(super) mod definition_fixture;
    #[cfg(unix)]
    #[allow(
        dead_code,
        reason = "The operator report target exercises prefix review"
    )]
    #[path = "../catalog/prefixes.rs"]
    mod prefixes;
    use std::{fs, path::PathBuf};

    use nacre_codec::{BoundedString, Decode, Encode};
    use nacre_exam::{ObjectKind, Source};
    use nacre_rules::{GENESIS_BYTES, Genesis};

    use super::*;

    #[cfg(unix)]
    pub(super) fn with_first_provenance(
        mut catalog: build::BuiltCatalog,
        provenance: &[u8],
    ) -> build::BuiltCatalog {
        use nacre_codec::SortedSet;
        use nacre_exam::{Body, Document, Problem};

        use catalog_fixture::{get, put};

        let mut problems: Vec<_> = catalog
            .objects
            .iter()
            .filter(|(key, _)| key.kind == ObjectKind::Problem)
            .map(|(_, raw)| Problem::decode_exact(raw).unwrap())
            .collect();
        let first = problems
            .iter_mut()
            .find(|problem| problem.kind == 0 && problem.family == catalog_fixture::label(1))
            .unwrap();
        let Body::Loss(document) = first.body else {
            panic!("expected a loss document");
        };
        let mut document: Document = get(&catalog.objects, ObjectKind::Document, document);
        let mut source: Source = get(
            &catalog.objects,
            ObjectKind::Source,
            document.sources.as_slice()[0],
        );
        source.provenance = catalog_fixture::blob(&mut catalog.objects, provenance);
        let source = put(&mut catalog.objects, ObjectKind::Source, &source);
        first.sources = SortedSet::new(vec![source]).unwrap();
        document.sources = first.sources.clone();
        first.body = Body::Loss(put(&mut catalog.objects, ObjectKind::Document, &document));
        build::pack(
            &catalog.objects,
            problems.iter().map(Encode::encode_to_vec).collect(),
            catalog_fixture::LIMITS,
        )
        .unwrap()
    }

    pub(super) struct Temp(pub(super) PathBuf);

    #[cfg(unix)]
    type Scratch = Temp;

    impl Temp {
        pub(super) fn new() -> Self {
            let path = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("nacre-cold-{:016x}", getrandom::u64().unwrap()));
            #[cfg(unix)]
            rustix::fs::mkdir(&path, rustix::fs::Mode::RWXU).unwrap();
            #[cfg(not(unix))]
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        #[cfg(unix)]
        fn file(&self, name: &str) -> fs::File {
            fs::File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(self.0.join(name))
                .unwrap()
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0) {
                if std::thread::panicking() {
                    eprintln!("remove test directory {}: {error}", self.0.display());
                } else {
                    panic!("remove test directory {}: {error}", self.0.display());
                }
            }
        }
    }

    #[test]
    fn combined_dependency_limits() {
        let catalog = Dependency::new(30, [7; 32], PART_BYTES);
        let unit = NonZeroU64::new(4096).unwrap();
        let mut combined = Closure::default();
        combined.include(catalog, Some(unit)).unwrap();
        let catalog_storage = StorageAllowance {
            bytes: combined.storage_bytes,
            entries: combined.entries,
        };
        assert!(combined.remaining_storage(catalog_storage).is_ok());

        // The same ID in a different kind is a distinct staged object.
        combined
            .include(Dependency::new(43, catalog.key.id, 1), Some(unit))
            .unwrap();
        assert_eq!(
            combined.stage,
            StageUsage {
                bytes: PART_BYTES + 1,
                parts: 2,
                objects: 2
            }
        );
        assert!(combined.remaining_storage(catalog_storage).is_err());
        let predecessor = ParameterTable::default();
        let limit = predecessor
            .value(10, "StageBytes")
            .unwrap()
            .try_into()
            .unwrap();
        let mut catalog_at_limit = Closure::default();
        catalog_at_limit
            .include(Dependency::new(30, [7; 32], limit), None)
            .unwrap();
        assert!(catalog_at_limit.check_predecessor(&predecessor).is_ok());
        catalog_at_limit
            .include(Dependency::new(43, [7; 32], 1), None)
            .unwrap();
        assert_eq!(
            catalog_at_limit
                .check_predecessor(&predecessor)
                .unwrap_err()
                .to_string(),
            "StageBytes"
        );
        let definition = Dependency::new(44, [8; 32], 32);
        let mut repeated = vec![definition, definition];
        let mut retained = Closure::default();
        for item in &repeated {
            retained.retain(item.bytes, unit).unwrap();
        }
        retained.include_definition(&mut repeated).unwrap();
        assert_eq!(repeated, [definition]);
        assert_eq!(retained.entries, 2);
        assert_eq!(
            retained.stage,
            StageUsage {
                bytes: 32,
                parts: 1,
                objects: 1
            }
        );
        repeated.push(Dependency {
            bytes: 33,
            ..definition
        });
        assert!(retained.include_definition(&mut repeated).is_err());
        for (byte_delta, entry_delta, accepted) in [
            (-1, 0, false),
            (0, 0, true),
            (1, 0, true),
            (0, -1, false),
            (0, 1, true),
        ] {
            let storage = StorageAllowance {
                bytes: combined
                    .storage_bytes
                    .checked_add_signed(byte_delta)
                    .unwrap(),
                entries: combined.entries.checked_add_signed(entry_delta).unwrap(),
            };
            assert_eq!(combined.remaining_storage(storage).is_ok(), accepted);
        }

        for (length, parts) in [
            (0, None),
            (1, Some(1)),
            (2, Some(1)),
            (PART_BYTES - 1, Some(1)),
            (PART_BYTES, Some(1)),
            (PART_BYTES + 1, Some(2)),
        ] {
            let mut closure = Closure::default();
            let result = closure.include(Dependency::new(35, [2; 32], length), Some(unit));
            assert_eq!(result.map(|()| closure.stage.parts).ok(), parts);
        }

        for predecessor in [
            ParameterTable::default(),
            ParameterTable::default()
                .with_values(&[
                    (10, "StageBytes", 1u128 << 34),
                    (10, "StageObjects", 4_000_000),
                    (10, "StageParts", 4_200_000),
                ])
                .unwrap(),
        ] {
            for (name, setter) in [
                (
                    "StageBytes",
                    (|s: &mut StageUsage, value| s.bytes = value) as fn(&mut StageUsage, u64),
                ),
                ("StageObjects", |s: &mut StageUsage, value| {
                    s.objects = value
                }),
                ("StageParts", |s: &mut StageUsage, value| s.parts = value),
            ] {
                let maximum = u64::try_from(predecessor.value(10, name).unwrap()).unwrap();
                for (value, accepts) in [(maximum - 1, true), (maximum, true), (maximum + 1, false)]
                {
                    let mut closure = combined;
                    setter(&mut closure.stage, value);
                    assert_eq!(
                        closure.check_predecessor(&predecessor).is_ok(),
                        accepts,
                        "{name} at {value}"
                    );
                }
            }
        }

        let mut reads = Reads::default();
        for length in [32, 63, 1] {
            reads.add(length).unwrap();
        }
        assert_eq!((reads.bytes, reads.files), (96, 3));
        for (bytes, files, accepted) in [
            (95, 3, false),
            (96, 3, true),
            (97, 3, true),
            (96, 2, false),
            (96, 4, true),
        ] {
            assert_eq!(Reads { bytes, files }.remaining(reads).is_ok(), accepted);
        }
        let mut bigger = reads;
        bigger.add(2 * PART_BYTES).unwrap();
        assert!(reads.remaining(bigger).is_err());
        assert_eq!(bigger.remaining(bigger).unwrap(), Reads::default());
        let mut overflow = Reads {
            bytes: 0,
            files: u64::MAX,
        };
        assert!(overflow.add(1).is_err());
        assert_eq!(overflow.bytes, 0);
        assert!(allocated_bytes(u64::MAX, unit).is_err());
        let definition_records = DEFINITION_EDGES * EDGE_BYTES + 2 * VISIT_BYTES;
        for (total, remaining) in [
            (definition_records - 1, None),
            (definition_records, Some(0)),
            (definition_records + 1, Some(1)),
        ] {
            assert_eq!(catalog_record_allowance(total, 2).ok(), remaining);
        }
        assert!(catalog_record_allowance(u64::MAX, u64::MAX).is_err());
        assert!(
            combined
                .include(Dependency::new(35, [4; 32], u64::MAX), None)
                .is_err()
        );
    }

    #[test]
    fn cold_input_refusals() {
        let root = Temp::new();
        check_genesis_journal(&root.0).unwrap();
        let chain = root.0.join("chain");
        fs::create_dir(&chain).unwrap();
        fs::write(chain.join("00000000000000000000.nbe"), []).unwrap();
        check_genesis_journal(&root.0).unwrap();
        let later = chain.join("00000000000000000001.nbe");
        fs::write(&later, []).unwrap();
        assert!(check_genesis_journal(&root.0).is_err());
        fs::remove_file(later).unwrap();
        check_genesis_journal(&root.0).unwrap();
        // The commit gate and inventory belong to a genesis journal;
        // a recovery fence of an interrupted commit does not.
        for name in ["commit", "commit-index", "committed-end"] {
            fs::write(chain.join(name), []).unwrap();
        }
        check_genesis_journal(&root.0).unwrap();
        let fence = chain.join("committed-end-previous");
        fs::write(&fence, []).unwrap();
        assert!(check_genesis_journal(&root.0).is_err());
        fs::remove_file(fence).unwrap();
        check_genesis_journal(&root.0).unwrap();

        let mut source = Source {
            corpus: BoundedString::new("reviewed-test".into()).unwrap(),
            uri: BoundedString::new("urn:test:document".into()).unwrap(),
            revision: BoundedString::new("one".into()).unwrap(),
            license: BoundedString::new("Apache-2.0".into()).unwrap(),
            license_uri: BoundedString::new("urn:test:license".into()).unwrap(),
            notices: [0; 32],
            provenance: [0; 32],
            original: [0; 32],
            transform: BoundedString::new("utf8".into()).unwrap(),
        };
        assert!(!fixture_source(
            &Source::decode_exact(&source.encode_to_vec()).unwrap()
        ));
        source.corpus = BoundedString::new("T1".into()).unwrap();
        assert!(!fixture_source(&source));
        source.transform = BoundedString::new("t1-symbols-v1".into()).unwrap();
        assert!(fixture_source(
            &Source::decode_exact(&source.encode_to_vec()).unwrap()
        ));
        assert_eq!(fixture_notice().kind, ObjectKind::Blob);

        let genesis = Genesis {
            network: nacre_codec::Network::from_id(4).unwrap(),
            time_ms: 1,
            zero_model: [0; 32],
            initial_state: [0; 32],
            rules: [0; 32],
            parameters: [0; 32],
            reward_table: [0; 32],
            pool: [0; 32],
            guards: [0; 32],
            tokenizer: [0; 32],
        };
        let fixture = Genesis {
            network: nacre_codec::Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            ..genesis.clone()
        };
        assert!(matches!(
            decode_public_genesis(&fixture.encode_to_vec()),
            Err(nacre_codec::Error::InvalidValue("fixture genesis network"))
        ));
        let genesis = genesis.encode_to_vec();
        assert_eq!(genesis.len(), GENESIS_BYTES);
        let mut trailing = genesis.clone();
        trailing.push(0);
        for (wire, valid) in [
            (&genesis[..GENESIS_BYTES - 1], false),
            (genesis.as_slice(), true),
            (trailing.as_slice(), false),
        ] {
            assert_eq!(decode_public_genesis(wire).is_ok(), valid);
        }
    }

    /// The module name keeps these cases under the `genesis::` filter.
    mod published_genesis {
        // In-place archive verification needs Unix approved roots.
        #[cfg(unix)]
        #[test]
        fn verify_published_in_place() {
            let tokenizer = std::path::PathBuf::from(
                std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
                    .expect("profile 0 tokenizer directory is required"),
            );
            let d3 = nacre_text::Tokenizer::load(&tokenizer)
                .expect("all three pinned profile 0 files must load");
            assert_eq!(d3.id(), nacre_text::TOKENIZER_ID);
            super::super::disk::published::test_published(&tokenizer, &d3);
        }
    }

    // The approved-root stage and DiskCatalog are Unix-only.
    #[cfg(unix)]
    #[test]
    fn pilot_domain_two_cold_archives() {
        combined_dependency_limits();
        cold_input_refusals();
        let tokenizer = PathBuf::from(
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
                .expect("profile 0 tokenizer directory is required"),
        );
        let d3 = nacre_text::Tokenizer::load(&tokenizer)
            .expect("all three pinned profile 0 files must load");
        assert_eq!(d3.id(), nacre_text::TOKENIZER_ID);
        super::disk::test_archives(&tokenizer, &d3);
    }

    #[cfg(unix)]
    #[test]
    fn pilot_domain_founding_cold_archive() {
        let tokenizer = PathBuf::from(
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
                .expect("profile 0 tokenizer directory is required"),
        );
        let d3 = nacre_text::Tokenizer::load(&tokenizer)
            .expect("all three pinned profile 0 files must load");
        super::disk::test_founding_archive(&tokenizer, &d3);
    }
}
