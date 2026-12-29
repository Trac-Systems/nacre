//! Independent disk copies of the reviewed catalog and their checked receipt.

use std::io::{self, Read, Write};

use nacre_codec::{Hash, h_reader};
use nacre_exam::{
    Catalog, CatalogPins, Error, Member, ObjectKey, ObjectKind, Public, QUOTAS, Result, StageUsage,
    StagedObject,
};
use nacre_host::publish::{self, EntryIdentity, StorageAllowance, StorageCharge};
use nacre_rules::ParameterTable;
use nacre_text::Tokenizer;
use rustix::fs::{self, AtFlags};

use super::{Block, Branch, PART_BYTES, ReadBudget, Report, StageLimits, add_length};
use crate::local::{objects::DiskCatalog, private, roots::Root};

const CLOSURE_CAP: StageUsage = StageUsage {
    objects: 1 << 28,
    bytes: 1 << 44,
    parts: u64::MAX,
};
const CLOSURE_LIMIT: &str = "catalog closure";
const DISK_LIMIT: &str = "local catalog disk capacity";

/// The sorted roster and pins from the review, independent of the store being
/// checked. Readers for installation must supply only the cleared preimages.
pub(crate) struct Reviewed<'a> {
    pins: CatalogPins,
    inventory: &'a [StagedObject],
    usage: StageUsage,
}

impl<'a> Reviewed<'a> {
    pub(crate) fn new(pins: CatalogPins, inventory: &'a [StagedObject]) -> Result<Self> {
        let mut usage = StageUsage::default();
        let mut previous: Option<StagedObject> = None;
        for &object in inventory {
            if let Some(last) = previous {
                if last.key == object.key && last.bytes != object.bytes {
                    return Err(Error::Invalid("ambiguous staged length"));
                }
                if last.key >= object.key {
                    return Err(Error::Invalid("reviewed catalog inventory order"));
                }
            }
            check_length(object.key.kind, object.bytes)?;
            if object.parts != object.bytes.div_ceil(PART_BYTES) {
                return Err(Error::Invalid("reviewed catalog parts"));
            }
            usage = add_length(usage, object.bytes, CLOSURE_CAP, CLOSURE_LIMIT)?;
            previous = Some(object);
        }
        let reviewed = Self {
            pins,
            inventory,
            usage,
        };
        for key in [
            ObjectKey::new(ObjectKind::Pool, pins.pool),
            ObjectKey::new(ObjectKind::Suites, pins.suites),
        ] {
            if !reviewed.contains(key) {
                return Err(Error::Missing(key));
            }
        }
        Ok(reviewed)
    }

    fn contains(&self, key: ObjectKey) -> bool {
        self.inventory
            .binary_search_by_key(&key, |object| object.key)
            .is_ok()
    }

    /// Fill an empty, exclusively controlled approved root. Files and their
    /// names are synced before returning. The caller can close every handle
    /// here and run `stage` later using an independently reopened root.
    pub(crate) fn install<R: Read>(
        &self,
        root: &Root,
        files: impl IntoIterator<Item = (ObjectKey, io::Result<R>)>,
        allowance: StorageAllowance,
    ) -> Result<()> {
        private::check_private_dir(root).map_err(storage)?;
        root.visit_regular_files(0, |_| Ok(())).map_err(storage)?;
        self.disk_admission(root, allowance)?;
        let mut files = files.into_iter();
        let mut created = 0;
        let result = (|| {
            for &object in self.inventory {
                let Some((key, input)) = files.next() else {
                    return Err(Error::Missing(object.key));
                };
                if key > object.key {
                    return Err(Error::Missing(object.key));
                }
                if key < object.key {
                    return Err(Error::Invalid("unreviewed catalog input"));
                }
                let mut input = input.map_err(|error| match error.kind() {
                    io::ErrorKind::NotFound => Error::Missing(object.key),
                    _ => storage(error),
                })?;
                let name = DiskCatalog::relative_path(object.key);
                let mut file = root.create_private(&name).map_err(storage)?;
                created += 1;
                copy(object, &mut input, &mut file)?;
                file.sync_all().map_err(storage)?;
            }
            if files.next().is_some() {
                return Err(Error::Invalid("unreviewed catalog input"));
            }
            publish::sync_directory(root.launcher_dir()).map_err(storage)?;
            Ok(())
        })();
        if result.is_err() && created != 0 {
            // Reclaim precisely the entries created by this installation.
            let mut cleanup = Ok(());
            for object in &self.inventory[..created] {
                let name = DiskCatalog::relative_path(object.key);
                if let Err(error) =
                    fs::unlinkat(root.launcher_dir(), name.as_str(), AtFlags::empty())
                {
                    cleanup = Err(storage(error.into()));
                }
            }
            publish::sync_directory(root.launcher_dir()).map_err(storage)?;
            cleanup?;
        }
        result
    }

    fn disk_admission(&self, root: &Root, allowance: StorageAllowance) -> Result<()> {
        let dir = root.launcher_dir();
        let allocation_unit = publish::allocation_unit(dir).map_err(storage)?;
        let allocation_units = self.inventory.iter().try_fold(0u64, |total, object| {
            total
                .checked_add(object.bytes.div_ceil(allocation_unit.get()))
                .ok_or_else(|| Error::Storage(DISK_LIMIT.into()))
        })?;
        allowance
            .check(StorageCharge {
                allocation_unit,
                allocation_units,
                entries: self.usage.objects,
            })
            .map_err(|_| Error::Storage(DISK_LIMIT.into()))?;
        let volume = fs::fstatvfs(dir).map_err(|error| storage(error.into()))?;
        let block_bytes = if volume.f_frsize == 0 {
            volume.f_bsize
        } else {
            volume.f_frsize
        };
        let free = u128::from(volume.f_bavail) * u128::from(block_bytes);
        if u128::from(allocation_units) * u128::from(allocation_unit.get()) > free
            || (volume.f_files != 0 && self.usage.objects > volume.f_favail)
        {
            return Err(Error::Storage(DISK_LIMIT.into()));
        }
        Ok(())
    }

    /// Recover and authenticate independently from a fresh disk source and
    /// branch. A successful installation alone never yields a stage report.
    pub(crate) fn stage(
        &self,
        root: Root,
        predecessor: &ParameterTable,
        limits: StageLimits,
        reads: &mut ReadBudget,
        tokenizer: &Tokenizer,
    ) -> Result<Checked<Public>> {
        self.stage_with(root, predecessor, limits, |block, branch, disk| {
            block.stage(branch, disk, reads, self.pins, tokenizer)
        })
    }

    fn stage_with<D>(
        &self,
        root: Root,
        predecessor: &ParameterTable,
        limits: StageLimits,
        stage: impl FnOnce(&mut Block, &mut Branch, &mut DiskCatalog) -> Result<Report<D>>,
    ) -> Result<Checked<D>> {
        self.check_names(&root)?;
        let identity =
            EntryIdentity::from_metadata(&root.launcher_dir().metadata().map_err(storage)?);
        let mut block = Block::from_predecessor(predecessor, limits)?;
        let mut branch = Branch::default();
        let report = stage(&mut block, &mut branch, &mut DiskCatalog::new(root))?;
        self.check_reached(&report)?;
        if block.attempted_usage() != self.usage || branch.live_usage() != self.usage {
            return Err(Error::Invalid("catalog staging unions"));
        }
        Ok(Checked { identity, report })
    }

    fn check_names(&self, root: &Root) -> Result<()> {
        private::check_private_dir(root).map_err(storage)?;
        // Scan once on reopen. A private store must remain under the caller's
        // exclusive control from this scan through staging.
        root.visit_regular_files(self.inventory.len(), |name| {
            let key = inventory_key(name).ok_or(io::ErrorKind::InvalidData)?;
            if !self.contains(key) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if fs::statat(root.launcher_dir(), name, AtFlags::SYMLINK_NOFOLLOW)?.st_nlink != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "shared catalog file",
                ));
            }
            Ok(())
        })
        .map_err(|error| match error.kind() {
            io::ErrorKind::InvalidData => Error::Invalid("disk catalog roster"),
            _ => storage(error),
        })
    }

    fn check_reached<D>(&self, report: &Report<D>) -> Result<()> {
        let mut reached = report.inventory();
        for &expected in self.inventory {
            let Some(actual) = reached.next() else {
                return Err(Error::Missing(expected.key));
            };
            if actual.key > expected.key {
                return Err(Error::Missing(expected.key));
            }
            if actual.key < expected.key {
                return Err(Error::Invalid("unreviewed reached catalog object"));
            }
            if actual.bytes != expected.bytes {
                return Err(Error::Invalid("ambiguous staged length"));
            }
            if actual.parts != expected.parts {
                return Err(Error::Invalid("reached catalog parts"));
            }
        }
        if reached.next().is_some() {
            return Err(Error::Invalid("unreviewed reached catalog object"));
        }
        if report.catalog.pins() != self.pins
            || report.usage() != self.usage
            || report.catalog.usage() != self.usage
        {
            return Err(Error::Invalid("reached catalog pins or usage"));
        }
        Ok(())
    }

    /// Both reports must independently match the review. The returned receipt
    /// contains checked state and has no dependency on either root descriptor.
    pub(crate) fn reconcile<D>(&self, first: Checked<D>, second: Checked<D>) -> Result<Receipt<D>> {
        if first.identity == second.identity {
            return Err(Error::Invalid("catalog store alias"));
        }
        let first = first.report;
        let second = second.report;
        self.check_reached(&first)?;
        self.check_reached(&second)?;
        let a = &first.catalog;
        let b = &second.catalog;
        let reopened_a = b.reuse(&a.completion(), self.pins)?;
        let reopened_b = a.reuse(&b.completion(), self.pins)?;
        if reopened_a.usage() != self.usage || reopened_b.usage() != self.usage {
            return Err(Error::Invalid("reopened catalog completion usage"));
        }
        for kind in 0..QUOTAS.len() as u8 {
            let bucket = a.bucket(kind);
            if b.bucket(kind) != bucket
                || reopened_a.bucket(kind) != bucket
                || reopened_b.bucket(kind) != bucket
            {
                return Err(Error::Invalid("reopened catalog bucket"));
            }
        }
        if a.difference(b).next().is_some() || !additions(&reopened_a).eq(additions(&reopened_b)) {
            return Err(Error::Invalid("reopened catalog difference"));
        }
        if first.records != second.records {
            return Err(Error::Invalid("reopened catalog traversal records"));
        }
        Ok(Receipt { first, second })
    }
}

pub(crate) struct Checked<D> {
    identity: EntryIdentity,
    report: Report<D>,
}

pub(crate) struct Receipt<D> {
    first: Report<D>,
    second: Report<D>,
}

impl<D> Receipt<D> {
    pub(crate) fn reports(&self) -> (&Report<D>, &Report<D>) {
        (&self.first, &self.second)
    }

    /// Genesis differences are additions from the empty roster. Emit the
    /// same sorted 67-byte tuples as the review, with bounded merge state.
    pub(crate) fn write_additions(&self, mut sink: impl Write) -> io::Result<()> {
        for (family, member) in additions(&self.second.catalog) {
            let mut row = [0; 67];
            row[..32].copy_from_slice(&family);
            row[32..35].copy_from_slice(&[0, 1, member.kind]);
            row[35..].copy_from_slice(&member.problem);
            sink.write_all(&row)?;
        }
        sink.flush()
    }
}

fn additions<D>(catalog: &Catalog<D>) -> impl Iterator<Item = (Hash, Member)> + '_ {
    let mut buckets: [_; QUOTAS.len()] =
        std::array::from_fn(|kind| catalog.bucket(kind as u8).unwrap_or_default());
    std::iter::from_fn(move || {
        let (kind, entries) = buckets
            .iter_mut()
            .enumerate()
            .filter(|(_, entries)| !entries.is_empty())
            .min_by_key(|(_, entries)| entries[0].entry.family)?;
        let (head, rest) = entries.split_first()?;
        *entries = rest;
        Some((
            head.entry.family,
            Member {
                kind: kind as u8,
                problem: head.entry.problem,
            },
        ))
    })
}

fn check_length(kind: ObjectKind, length: u64) -> Result<()> {
    if !(1..=kind.max_bytes() as u64).contains(&length) {
        return Err(Error::Limit("catalog object bytes"));
    }
    Ok(())
}

const KINDS: [ObjectKind; 7] = [
    ObjectKind::Blob,
    ObjectKind::Source,
    ObjectKind::Document,
    ObjectKind::Problem,
    ObjectKind::Shard,
    ObjectKind::Suites,
    ObjectKind::Pool,
];

fn inventory_key(name: &str) -> Option<ObjectKey> {
    let (kind, id) = name.split_once('-')?;
    let selector = kind.parse::<u8>().ok()?;
    let kind = KINDS.into_iter().find(|&kind| kind as u8 == selector)?;
    let id = *blake3::Hash::from_hex(id).ok()?.as_bytes();
    let key = ObjectKey::new(kind, id);
    (DiskCatalog::relative_path(key) == name).then_some(key)
}

fn copy(object: StagedObject, input: &mut impl Read, output: &mut impl Write) -> Result<()> {
    struct Copy<'a, R, W> {
        input: R,
        output: &'a mut W,
    }

    impl<R: Read, W: Write> Read for Copy<'_, R, W> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let count = self.input.read(buf)?;
            self.output.write_all(&buf[..count])?;
            Ok(count)
        }
    }

    let copied = h_reader(
        object.key.kind.context(),
        Copy {
            input: input.take(object.bytes),
            output,
        },
    )
    .map_err(storage)?;
    if copied != (object.key.id, object.bytes) || input.read(&mut [0]).map_err(storage)? != 0 {
        return Err(Error::WrongCopy(object.key));
    }
    Ok(())
}

fn storage(error: io::Error) -> Error {
    Error::Storage(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        fs::{self, File},
        io::Cursor,
        path::{Path, PathBuf},
    };

    use nacre_codec::{BoundedBytes, BoundedString, Decode, Encode, List, SortedSet, VarU64};
    use nacre_exam::{
        Blob, Body, Bucket, CatalogCopy, CatalogReadBudget, CatalogSource, Document, Fixture, Pool,
        Problem, Shard, Source, Suites,
    };
    use nacre_rules::Genesis;

    use super::super::{BLOCK_CAP, CANDIDATE_CAP, LIVE_CAP, PLANNING_BYTES, ReadUsage};
    use super::*;
    use crate::{local::roots::tests::TestTree, status::CatalogFile};

    const LIMITS: StageLimits = StageLimits {
        copy_bytes: usize::MAX,
        record_bytes: u64::MAX,
    };

    struct Replay {
        genesis: Genesis,
        pins: CatalogPins,
        roster: Vec<StagedObject>,
        objects: BTreeMap<ObjectKey, Vec<u8>>,
    }

    impl Replay {
        fn load() -> Self {
            // Use the offline trace and private staging domain from the base inventory test.
            let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let trace = nacre_replay::fixture_genesis_objects(repo).unwrap();
            let genesis = Genesis::decode_exact(
                trace
                    .records()
                    .find(|row| row.kind() == "Genesis")
                    .unwrap()
                    .wire(),
            )
            .unwrap();
            let mut objects = BTreeMap::new();
            for row in trace.records() {
                if let Some(kind) = KINDS.into_iter().find(|kind| kind.name() == row.kind()) {
                    let key = ObjectKey::new(kind, row.id());
                    assert!(objects.insert(key, row.wire().to_vec()).is_none());
                }
            }
            let roots = |kind| {
                let mut keys = objects.keys().filter(|key| key.kind == kind);
                let key = keys.next().unwrap();
                assert!(keys.next().is_none());
                key.id
            };
            let pins = CatalogPins {
                pool: roots(ObjectKind::Pool),
                suites: roots(ObjectKind::Suites),
                tokenizer: nacre_text::TOKENIZER_ID,
            };
            let roster = objects
                .iter()
                .map(|(&key, raw)| record(key, raw.len() as u64))
                .collect();
            Self {
                genesis,
                pins,
                roster,
                objects,
            }
        }

        fn reviewed(&self) -> Reviewed<'_> {
            Reviewed::new(self.pins, &self.roster).unwrap()
        }

        fn reader(&self, key: ObjectKey) -> io::Result<Cursor<&[u8]>> {
            self.objects
                .get(&key)
                .map(|wire| Cursor::new(wire.as_slice()))
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        }

        fn readers(&self) -> impl Iterator<Item = (ObjectKey, io::Result<Cursor<&[u8]>>)> {
            self.roster
                .iter()
                .map(|object| (object.key, self.reader(object.key)))
        }

        fn stage<S: CatalogSource>(
            &self,
            pins: CatalogPins,
            block: &mut Block,
            branch: &mut Branch,
            disk: &mut S,
            reads: &mut ReadBudget,
        ) -> Result<Report<Fixture>> {
            block.measure(branch, disk, reads, |meter| {
                Catalog::stage_fixture(pins, self.genesis.network, self.genesis.zero_model, meter)
            })
        }

        fn reopen(
            &self,
            path: &Path,
            reviewed: &Reviewed<'_>,
            limits: StageLimits,
            reads: &mut ReadBudget,
        ) -> Result<Checked<Fixture>> {
            reviewed.stage_with(
                Root::test_approved(path),
                &ParameterTable::default(),
                limits,
                |block, branch, disk| self.stage(reviewed.pins, block, branch, disk, reads),
            )
        }

        fn expected_graph(&self) -> (Vec<Edge>, BTreeMap<Hash, Member>) {
            let mut edges = Vec::new();
            let mut members = BTreeMap::new();
            for (&parent, wire) in &self.objects {
                let mut edge = |kind, id| edges.push((parent, ObjectKey::new(kind, id)));
                match parent.kind {
                    ObjectKind::Blob => {}
                    ObjectKind::Source => {
                        let source = Source::decode_exact(wire).unwrap();
                        for id in [source.original, source.notices, source.provenance] {
                            edge(ObjectKind::Blob, id);
                        }
                    }
                    ObjectKind::Document => {
                        let document = Document::decode_exact(wire).unwrap();
                        edge(ObjectKind::Blob, document.rendered);
                        for &id in document.sources.as_slice() {
                            edge(ObjectKind::Source, id);
                        }
                    }
                    ObjectKind::Problem => {
                        let problem = Problem::decode_exact(wire).unwrap();
                        if let Body::Loss(id) = problem.body {
                            edge(ObjectKind::Document, id);
                        }
                        for &id in problem.sources.as_slice() {
                            edge(ObjectKind::Source, id);
                        }
                    }
                    ObjectKind::Shard => {
                        let shard = Shard::decode_exact(wire).unwrap();
                        for entry in shard.entries.as_slice() {
                            edge(ObjectKind::Problem, entry.problem);
                            let member = Member {
                                kind: shard.kind,
                                problem: entry.problem,
                            };
                            assert!(members.insert(entry.family, member).is_none());
                        }
                    }
                    ObjectKind::Suites => {
                        for bucket in Suites::decode_exact(wire).unwrap().buckets.into_inner() {
                            for id in bucket.shards.into_inner() {
                                edge(ObjectKind::Shard, id);
                            }
                        }
                    }
                    ObjectKind::Pool => {
                        let pool = Pool::decode_exact(wire).unwrap();
                        edge(ObjectKind::Suites, pool.suites);
                        for bucket in pool.loss.into_inner() {
                            for id in bucket.shards.into_inner() {
                                edge(ObjectKind::Shard, id);
                            }
                        }
                    }
                }
            }
            edges.sort_unstable();
            (edges, members)
        }
    }

    type Edge = (ObjectKey, ObjectKey);

    struct RecordedDisk {
        disk: DiskCatalog,
        cache: BTreeMap<ObjectKey, Vec<u8>>,
        visits: Vec<StagedObject>,
        edges: Vec<Edge>,
    }

    impl RecordedDisk {
        fn new(root: Root) -> Self {
            Self {
                disk: DiskCatalog::new(root),
                cache: BTreeMap::new(),
                visits: Vec::new(),
                edges: Vec::new(),
            }
        }
    }

    impl CatalogSource for RecordedDisk {
        fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> Result<Option<Vec<u8>>> {
            self.disk.fetch(key, max_bytes)
        }

        fn stage_copy_metered(
            &mut self,
            key: ObjectKey,
            max_bytes: usize,
            budget: &mut dyn CatalogReadBudget,
        ) -> Result<Option<CatalogCopy>> {
            if let Some(raw) = self.cache.get(&key) {
                assert!(raw.len() <= max_bytes);
                return CatalogCopy::from_wire(key, raw.clone()).map(Some);
            }
            self.disk.stage_copy_metered(key, max_bytes, budget)
        }

        fn admit(&mut self, object: StagedObject) -> Result<()> {
            self.visits.push(object);
            Ok(())
        }

        fn retain(&mut self, object: StagedObject, raw: &[u8]) -> Result<()> {
            self.cache.entry(object.key).or_insert_with(|| raw.to_vec());
            self.admit(object)
        }

        fn edge(&mut self, parent: ObjectKey, child: ObjectKey) -> Result<()> {
            self.edges.push((parent, child));
            Ok(())
        }
    }

    fn record(key: ObjectKey, bytes: u64) -> StagedObject {
        StagedObject {
            key,
            bytes,
            parts: bytes.div_ceil(PART_BYTES),
        }
    }

    fn unlimited_reads() -> ReadBudget {
        ReadBudget::new(u64::MAX, u64::MAX)
    }

    fn path(root: &Path, key: ObjectKey) -> PathBuf {
        root.join(DiskCatalog::relative_path(key))
    }

    fn check_transport(replay: &Replay, directory: &Path, first: &Report<Fixture>) {
        let usage = first.usage();
        let record_bytes = first.records.bytes;
        let copy_bytes = replay
            .roster
            .iter()
            .map(|object| object.bytes)
            .max()
            .unwrap();
        let defaults = [u64::MAX, u64::MAX, u64::MAX, usize::MAX as u64];
        let demands = [usage.bytes, usage.objects, record_bytes, copy_bytes];
        let reviewed = replay.reviewed();
        for (index, demand) in demands.into_iter().enumerate() {
            for available in [demand - 1, demand, demand + 1] {
                let mut amounts = defaults;
                amounts[index] = available;
                let [bytes, reads, record_bytes, copy_bytes] = amounts;
                let limits = StageLimits {
                    copy_bytes: copy_bytes as usize,
                    record_bytes,
                };
                let mut reads = ReadBudget::new(bytes, reads);
                let result = replay.reopen(directory, &reviewed, limits, &mut reads);
                if available < demand {
                    let resource = match index {
                        0 | 1 => "local staging read capacity",
                        2 => "local staging record capacity",
                        _ => "local staging copy capacity",
                    };
                    assert!(matches!(result, Err(Error::Storage(message)) if message == resource));
                } else {
                    let reopened = result.unwrap().report;
                    assert!(reopened.inventory().eq(first.inventory()));
                    assert_eq!(reopened.records, first.records);
                    assert_eq!(reopened.transport, first.transport);
                }
            }
        }
        let mut reads = ReadBudget::new(usage.bytes * 2, usage.objects * 2 - 1);
        assert!(
            replay
                .reopen(directory, &reviewed, LIMITS, &mut reads)
                .is_ok()
        );
        assert_eq!(
            reads.remaining,
            ReadUsage {
                bytes: usage.bytes,
                reads: usage.objects - 1
            }
        );
        assert!(matches!(
            replay.reopen(directory, &reviewed, LIMITS, &mut reads),
            Err(Error::Storage(message)) if message == "local staging read capacity"
        ));
        assert_eq!(reads.remaining.reads, 0);
        assert!(reads.remaining.bytes > 0);
        let mut reads = ReadBudget::new(usage.bytes * 2, usage.objects * 2);
        for _ in 0..2 {
            assert_eq!(
                replay
                    .reopen(directory, &reviewed, LIMITS, &mut reads)
                    .unwrap()
                    .report
                    .transport,
                first.transport
            );
        }
        assert_eq!(reads.remaining, ReadUsage::default());
    }

    fn check_cold_and_cache(
        replay: &Replay,
        directory: &Path,
        first: &Report<Fixture>,
        expected: &[Edge],
    ) {
        let mut source = RecordedDisk::new(Root::test_approved(directory));
        let predecessor = ParameterTable::default();
        for cache_hit in [false, true] {
            let mut block = Block::from_predecessor(&predecessor, LIMITS).unwrap();
            let mut branch = Branch::with_active(first);
            let mut reads = if cache_hit {
                ReadBudget::new(0, 0)
            } else {
                unlimited_reads()
            };
            let staged = replay
                .stage(
                    replay.pins,
                    &mut block,
                    &mut branch,
                    &mut source,
                    &mut reads,
                )
                .unwrap();
            let mut visits = std::mem::take(&mut source.visits);
            visits.sort_unstable_by_key(|object| object.key);
            assert_eq!(visits, replay.roster);
            let mut edges = std::mem::take(&mut source.edges);
            edges.sort_unstable();
            assert_eq!(edges, expected);
            assert!(edges.iter().all(|(parent, child)| parent.kind > child.kind));
            assert_eq!(staged.records, first.records);
            assert_eq!(
                staged.transport,
                if cache_hit {
                    ReadUsage::default()
                } else {
                    first.transport
                }
            );
            assert_eq!(block.attempted_usage(), first.usage());
            assert_eq!(branch.live_usage(), StageUsage::default());
        }
    }

    fn second_inventory(replay: &Replay) {
        let reviewed = replay.reviewed();
        let a = TestTree::new();
        let b = TestTree::new();
        let root = Root::test_approved(&a.0);
        let unit = publish::allocation_unit(root.launcher_dir()).unwrap().get();
        let bytes = replay
            .roster
            .iter()
            .map(|object| object.bytes.div_ceil(unit) * unit)
            .sum();
        let entries = reviewed.usage.objects;
        let exact = StorageAllowance { bytes, entries };
        for delta in [-1, 0, 1] {
            let allowances = [
                StorageAllowance {
                    bytes: bytes.checked_add_signed(delta).unwrap(),
                    ..StorageAllowance::UNLIMITED
                },
                StorageAllowance {
                    entries: entries.checked_add_signed(delta).unwrap(),
                    ..StorageAllowance::UNLIMITED
                },
            ];
            for allowance in allowances {
                let result = reviewed.disk_admission(&root, allowance);
                if delta < 0 {
                    assert!(
                        matches!(result, Err(Error::Storage(message)) if message == DISK_LIMIT)
                    );
                } else {
                    assert!(result.is_ok());
                }
            }
        }
        for allowance in [
            StorageAllowance {
                bytes: bytes - 1,
                entries,
            },
            StorageAllowance {
                bytes,
                entries: entries - 1,
            },
        ] {
            assert!(matches!(
                reviewed.install(&root, std::iter::from_fn::<(ObjectKey, io::Result<Cursor<&[u8]>>), _>(|| panic!("disk admission must precede input")), allowance),
                Err(Error::Storage(message)) if message == DISK_LIMIT
            ));
            assert_eq!(fs::read_dir(&a.0).unwrap().count(), 0);
        }
        let second = replay.roster[1];
        assert!(matches!(
            reviewed.install(&root, replay.readers().map(|(key, input)| {
                (key, input.map(|input| {
                    if key == second.key {
                        Cursor::new(&input.into_inner()[..second.bytes as usize - 1])
                    } else {
                        input
                    }
                }))
            }), exact),
            Err(Error::WrongCopy(key)) if key == second.key
        ));
        assert_eq!(fs::read_dir(&a.0).unwrap().count(), 0);
        assert!(matches!(
            reviewed.install(&root, replay.readers().take(1), exact),
            Err(Error::Missing(key)) if key == second.key
        ));
        let first_object = (replay.roster[0].key, replay.reader(replay.roster[0].key));
        assert!(matches!(
            reviewed.install(
                &root,
                std::iter::once(first_object).chain(replay.readers()),
                exact
            ),
            Err(Error::Invalid("unreviewed catalog input"))
        ));
        assert_eq!(fs::read_dir(&a.0).unwrap().count(), 0);
        reviewed.install(&root, replay.readers(), exact).unwrap();
        drop(root);
        let first = replay
            .reopen(&a.0, &reviewed, LIMITS, &mut unlimited_reads())
            .unwrap();

        let b_root = Root::test_approved(&b.0);
        reviewed
            .install(
                &b_root,
                replay.readers(),
                StorageAllowance {
                    bytes: bytes + 1,
                    entries: entries + 1,
                },
            )
            .unwrap();
        drop(b_root);
        // Stop after durable data. Remove the first store, then acquire a new
        // approved root for B. There is no completion or retained source for B.
        let a_path = a.0.clone();
        drop(a);
        assert!(!a_path.exists());
        let second = replay
            .reopen(&b.0, &reviewed, LIMITS, &mut unlimited_reads())
            .unwrap();
        let receipt = reviewed.reconcile(first, second).unwrap();
        let (first, second) = receipt.reports();
        let (edges, members) = replay.expected_graph();
        assert_eq!(members.len(), 1569);
        assert_eq!(
            QUOTAS.into_iter().sum::<u32>() as usize,
            nacre_exam::DRAW_ROWS
        );
        assert_eq!(first.records.edges as usize, edges.len());
        assert_eq!(first.records.visits, entries);
        assert_eq!(first.records.bytes, entries * 42 + edges.len() as u64 * 67);
        assert_eq!(
            first.transport,
            ReadUsage {
                bytes: reviewed.usage.bytes,
                reads: entries
            }
        );
        assert_eq!(second.transport, first.transport);
        let mut regenerated = Vec::new();
        receipt.write_additions(&mut regenerated).unwrap();
        let expected: Vec<_> = members
            .iter()
            .flat_map(|(family, member)| {
                family
                    .iter()
                    .copied()
                    .chain([0, 1, member.kind])
                    .chain(member.problem)
            })
            .collect();
        assert_eq!(regenerated, expected);
        assert!(second.within_planning_target());
        eprintln!(
            "checked two independent stores: {:?}; {:?}; {} additions; allocation {} bytes / {} entries",
            second.usage(),
            second.records,
            members.len(),
            bytes,
            entries
        );
        check_transport(replay, &b.0, second);
        check_cold_and_cache(replay, &b.0, second, &edges);
        rejected_copies(replay, &b.0, second);
        planning_crossing(second);
    }

    fn rejected_copies(replay: &Replay, directory: &Path, good: &Report<Fixture>) {
        let reviewed = replay.reviewed();
        let key = ObjectKey::new(ObjectKind::Suites, replay.pins.suites);
        let suite_path = path(directory, key);
        let raw = &replay.objects[&key];
        let reopen = |reviewed: &Reviewed<'_>| {
            replay.reopen(directory, reviewed, LIMITS, &mut unlimited_reads())
        };
        let other = TestTree::new();
        let saved = other.0.join("suites");
        fs::rename(&suite_path, &saved).unwrap();
        assert!(matches!(reopen(&reviewed), Err(Error::Missing(actual)) if actual == key));
        fs::hard_link(&saved, &suite_path).unwrap();
        assert!(matches!(
            reopen(&reviewed),
            Err(Error::Invalid("disk catalog roster"))
        ));
        fs::remove_file(&suite_path).unwrap();
        fs::rename(&saved, &suite_path).unwrap();

        let mut changed = raw.clone();
        changed[0] ^= 1;
        let wrong_kind = &replay.objects[&ObjectKey::new(ObjectKind::Pool, replay.pins.pool)];
        for wire in [&changed[..], &raw[..raw.len() - 1], wrong_kind] {
            fs::write(&suite_path, wire).unwrap();
            assert!(matches!(reopen(&reviewed), Err(Error::WrongCopy(actual)) if actual == key));
        }
        fs::write(&suite_path, raw).unwrap();

        let other_key = ObjectKey::from_wire(ObjectKind::Blob, b"unreachable test object");
        let other_path = path(directory, other_key);
        fs::write(&other_path, b"unreachable test object").unwrap();
        assert!(matches!(
            reopen(&reviewed),
            Err(Error::Invalid("disk catalog roster"))
        ));
        let mut roster = replay.roster.clone();
        roster.push(record(other_key, b"unreachable test object".len() as u64));
        roster.sort_unstable_by_key(|object| object.key);
        let expanded = Reviewed::new(replay.pins, &roster).unwrap();
        assert!(matches!(reopen(&expanded), Err(Error::Missing(actual)) if actual == other_key));
        fs::remove_file(other_path).unwrap();

        let first = replay.roster[0];
        let mut roster = replay.roster.clone();
        roster.remove(0);
        let omitted = Reviewed::new(replay.pins, &roster).unwrap();
        assert!(matches!(
            omitted.check_reached(good),
            Err(Error::Invalid("unreviewed reached catalog object"))
        ));
        roster.insert(0, record(first.key, first.bytes + 1));
        let ambiguous = Reviewed::new(replay.pins, &roster).unwrap();
        assert!(matches!(
            reopen(&ambiguous),
            Err(Error::Invalid("ambiguous staged length"))
        ));
        roster.insert(0, first);
        assert!(matches!(
            Reviewed::new(replay.pins, &roster),
            Err(Error::Invalid("ambiguous staged length"))
        ));
        roster[1] = first;
        assert!(matches!(
            Reviewed::new(replay.pins, &roster),
            Err(Error::Invalid("reviewed catalog inventory order"))
        ));
        roster.remove(1);
        roster[0].parts += 1;
        assert!(matches!(
            Reviewed::new(replay.pins, &roster),
            Err(Error::Invalid("reviewed catalog parts"))
        ));

        let allowance = 16u64 << 30;
        let predecessor = ParameterTable::default()
            .with_values(&[(10, "StageBytes", allowance.into())])
            .unwrap();
        let sparse = File::options().write(true).open(&suite_path).unwrap();
        sparse.set_len((8 << 30) + 1).unwrap();
        drop(sparse);
        let limits = StageLimits {
            copy_bytes: allowance as usize,
            record_bytes: u64::MAX,
        };
        let mut reads = ReadBudget::new(100, 1);
        let before = reads.remaining;
        let result = reviewed.stage_with(
            Root::test_approved(directory),
            &predecessor,
            limits,
            |block, branch, disk| {
                let result = replay.stage(replay.pins, block, branch, disk, &mut reads);
                assert_eq!(block.attempted_usage(), StageUsage::default());
                assert_eq!(branch.live_usage(), StageUsage::default());
                result
            },
        );
        assert!(
            matches!(result, Err(Error::Storage(message)) if message == "local staging read capacity")
        );
        assert_eq!(reads.remaining, before);
        assert_eq!(fs::metadata(&suite_path).unwrap().len(), (8 << 30) + 1);
        fs::write(&suite_path, raw).unwrap();
        let retried = reopen(&reviewed).unwrap();
        assert!(retried.report.inventory().eq(good.inventory()));
        let same = reopen(&reviewed).unwrap();
        assert!(matches!(
            reviewed.reconcile(retried, same),
            Err(Error::Invalid("catalog store alias"))
        ));
    }

    fn rejected_graphs(replay: &Replay) {
        let tree = TestTree::new();
        let suite_key = ObjectKey::new(ObjectKind::Suites, replay.pins.suites);
        let pool_key = ObjectKey::new(ObjectKind::Pool, replay.pins.pool);
        let suites: Suites = Suites::decode_exact(&replay.objects[&suite_key]).unwrap();
        let pool: Pool = Pool::decode_exact(&replay.objects[&pool_key]).unwrap();
        fs::write(path(&tree.0, suite_key), &replay.objects[&suite_key]).unwrap();
        let attempt = |pins, block: &mut Block, branch: &mut Branch, reads: &mut ReadBudget| {
            let mut disk = DiskCatalog::new(Root::test_approved(&tree.0));
            replay.stage(pins, block, branch, &mut disk, reads)
        };
        let put = |kind, raw: &[u8]| {
            let key = ObjectKey::from_wire(kind, raw);
            fs::write(path(&tree.0, key), raw).unwrap();
            key
        };
        let mut loss = pool.loss.clone().into_inner();
        loss[0].shards = suites.buckets.as_slice()[0].shards.clone();
        let duplicate = Pool {
            loss: List::new(loss).unwrap(),
            ..pool.clone()
        };
        let duplicate_key = put(ObjectKind::Pool, &duplicate.encode_to_vec());
        let mut branch = Branch::default();
        let mut block = Block::from_predecessor(&ParameterTable::default(), LIMITS).unwrap();
        assert!(matches!(
            attempt(
                CatalogPins {
                    pool: duplicate_key.id,
                    ..replay.pins
                },
                &mut block,
                &mut branch,
                &mut unlimited_reads()
            ),
            Err(Error::Invalid("repeated shard ID"))
        ));
        assert_eq!(block.attempted_usage().objects, 2);
        assert_eq!(branch.live_usage(), StageUsage::default());

        // A suites edge cannot point back to the Pool: the traversal always
        // asks for a typed Shard and rejects the Pool preimage at that slot.
        let mut buckets = suites.buckets.into_inner();
        let imitation = ObjectKey::new(ObjectKind::Shard, pool_key.id);
        buckets[0].shards = List::new(vec![imitation.id]).unwrap();
        let suites_key = put(
            ObjectKind::Suites,
            &Suites {
                buckets: List::new(buckets).unwrap(),
            }
            .encode_to_vec(),
        );
        let pool = Pool {
            suites: suites_key.id,
            ..pool
        };
        let pool_key = put(ObjectKind::Pool, &pool.encode_to_vec());
        for (&key, wire) in replay
            .objects
            .iter()
            .filter(|(key, _)| key.kind == ObjectKind::Shard)
        {
            fs::write(path(&tree.0, key), wire).unwrap();
        }
        fs::write(
            path(&tree.0, imitation),
            &replay.objects[&ObjectKey::new(ObjectKind::Pool, replay.pins.pool)],
        )
        .unwrap();
        let mut block = Block::from_predecessor(&ParameterTable::default(), LIMITS).unwrap();
        assert!(matches!(
            attempt(CatalogPins { pool: pool_key.id, suites: suites_key.id, ..replay.pins }, &mut block, &mut branch, &mut unlimited_reads()),
            Err(Error::WrongCopy(actual)) if actual == imitation
        ));
        assert!((2..27).contains(&block.attempted_usage().objects));
        assert_eq!(branch.live_usage(), StageUsage::default());

        for (len, expected_error) in [(8, "decode"), (1_048_577, "owner limit")] {
            let bad = put(ObjectKind::Suites, &vec![0; len]);
            let mut block = Block::from_predecessor(&ParameterTable::default(), LIMITS).unwrap();
            let mut reads = ReadBudget::new(len as u64, 1);
            let result = attempt(
                CatalogPins {
                    suites: bad.id,
                    ..replay.pins
                },
                &mut block,
                &mut branch,
                &mut reads,
            );
            match expected_error {
                "decode" => assert!(matches!(
                    result,
                    Err(Error::Codec(nacre_codec::Error::UnsupportedVersion {
                        expected: 2,
                        actual: 0
                    }))
                )),
                _ => assert!(matches!(result, Err(Error::Limit("catalog object bytes")))),
            }
            assert_eq!(
                block.attempted_usage(),
                StageUsage {
                    bytes: len as u64,
                    objects: 1,
                    parts: (len as u64).div_ceil(PART_BYTES)
                }
            );
            assert_eq!(reads.remaining, ReadUsage::default());
            assert_eq!(branch.live_usage(), StageUsage::default());
        }
    }

    fn short_read_settlement() {
        let dir = TestTree::new();
        let path = dir.0.join("short");
        fs::write(&path, [1; 8]).unwrap();
        let input = File::open(&path).unwrap();
        let framed = CatalogFile::new(input, 8);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(2)
            .unwrap();
        let mut reads = ReadBudget::new(8, 2);
        let mut stream = framed.reserve(8, &mut reads).unwrap();
        let mut output = [0; 8];
        assert_eq!(
            stream.reader.read_exact(&mut output).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(output[..2], [1; 2]);
        drop(stream);
        assert_eq!(reads.remaining, ReadUsage { bytes: 6, reads: 1 });
        let input = CatalogFile::new(File::open(&path).unwrap(), 2);
        drop(input.reserve(2, &mut reads).unwrap());
        assert_eq!(reads.remaining, ReadUsage { bytes: 6, reads: 1 });
        let mut stream = CatalogFile::new(File::open(&path).unwrap(), 2)
            .reserve(2, &mut reads)
            .unwrap();
        stream.reader.read_exact(&mut output[..2]).unwrap();
        drop(stream);
        assert_eq!(reads.remaining, ReadUsage { bytes: 4, reads: 0 });
        assert!(
            matches!(reads.limit(4), Err(Error::Storage(message)) if message == "local staging read capacity")
        );
    }

    fn checked_sizes() {
        let key = ObjectKey::new(ObjectKind::Blob, [0; 32]);
        for (size, parts) in [
            (0, 0),
            (1, 1),
            (2, 1),
            (PART_BYTES - 1, 1),
            (PART_BYTES, 1),
            (PART_BYTES + 1, 2),
        ] {
            assert_eq!(
                add_length(StageUsage::default(), size, CLOSURE_CAP, CLOSURE_LIMIT).unwrap(),
                StageUsage {
                    bytes: size,
                    objects: 1,
                    parts
                }
            );
            // Multipart tests feed real byte streams, including one missing
            // final byte and one exceeding the approved extent.
            let wire = vec![7; size as usize];
            let object = record(ObjectKey::from_wire(ObjectKind::Blob, &wire), size);
            let mut output = Vec::new();
            copy(object, &mut Cursor::new(&wire), &mut output).unwrap();
            assert_eq!(output, wire);
            if size > 0 {
                assert!(
                    matches!(copy(object, &mut Cursor::new(&wire[..wire.len() - 1]), &mut io::sink()), Err(Error::WrongCopy(actual)) if actual == object.key)
                );
            }
            assert!(
                matches!(copy(object, &mut wire.as_slice().chain(&[7][..]), &mut io::sink()), Err(Error::WrongCopy(actual)) if actual == object.key)
            );
        }
        assert_eq!(record(key, 0).parts, 0);
        for (kind, maximum) in KINDS.into_iter().zip([
            16_777_222, 16_384, 16_777_216, 1_048_576, 65_541, 1_048_576, 1_048_576,
        ]) {
            for size in [0, 1, 2, maximum - 1, maximum, maximum + 1] {
                assert_eq!(
                    check_length(kind, size).is_ok(),
                    (1..=maximum).contains(&size),
                    "{kind:?} at {size}"
                );
            }
        }
        for metric in METRICS[..2].iter().copied() {
            let mut caps = CLOSURE_CAP;
            let maximum = *metric(&mut caps);
            for requested in [maximum - 1, maximum, maximum + 1] {
                let mut before = StageUsage::default();
                *metric(&mut before) = requested - 1;
                let result = add_length(before, 1, CLOSURE_CAP, CLOSURE_LIMIT);
                assert_eq!(
                    result.map(|mut usage| *metric(&mut usage)).ok(),
                    (requested <= maximum).then_some(requested)
                );
            }
        }
        let maximal = StageUsage {
            bytes: u64::MAX,
            objects: u64::MAX,
            parts: u64::MAX,
        };
        for metric in METRICS {
            let mut before = StageUsage::default();
            *metric(&mut before) = u64::MAX;
            assert!(matches!(
                add_length(before, 1, maximal, CLOSURE_LIMIT),
                Err(Error::Limit(CLOSURE_LIMIT))
            ));
        }
        let mut records = super::super::Records {
            bytes: u64::MAX,
            ..Default::default()
        };
        assert!(
            matches!(records.charge(1, u64::MAX), Err(Error::Storage(message)) if message == "local staging record capacity")
        );
        assert_eq!(records.bytes, u64::MAX);
    }

    type Metric = fn(&mut StageUsage) -> &mut u64;
    const METRICS: [Metric; 3] = [
        |usage| &mut usage.bytes,
        |usage| &mut usage.objects,
        |usage| &mut usage.parts,
    ];

    fn predecessor_limits() {
        let default = ParameterTable::default();
        let raised = default
            .with_values(&[
                (10, "StageBytes", 16 << 30),
                (10, "StageObjects", 4_000_000),
                (10, "StageParts", 4_200_000),
            ])
            .unwrap();
        let tree = TestTree::new();
        let mut disk = DiskCatalog::new(Root::test_approved(&tree.0));
        let object = record(ObjectKey::new(ObjectKind::Blob, [0; 32]), 1);
        let mut reads = unlimited_reads();
        for (table, expected) in [
            (&default, [8 << 30, 2_000_000, 2_100_000]),
            (&raised, [16 << 30, 4_000_000, 4_200_000]),
        ] {
            for (metric, maximum) in METRICS.into_iter().zip(expected) {
                for requested in [maximum - 1, maximum, maximum + 1] {
                    let mut before = StageUsage::default();
                    *metric(&mut before) = requested - 1;
                    for scope in [CANDIDATE_CAP, BLOCK_CAP, LIVE_CAP] {
                        let mut block = Block::from_predecessor(table, LIMITS).unwrap();
                        assert_eq!(*metric(&mut block.caps), maximum);
                        let mut branch = Branch::default();
                        let mut meter = block.meter(&mut disk, &mut reads);
                        match scope {
                            CANDIDATE_CAP => meter.candidate.usage = before,
                            BLOCK_CAP => meter.attempted.usage = before,
                            _ => std::sync::Arc::make_mut(&mut branch.live).usage = before,
                        }
                        meter.pending = Some((object.key, object.bytes));
                        let result = meter
                            .visit(object)
                            .and_then(|()| branch.post(&meter.candidate, meter.caps));
                        if requested <= maximum {
                            assert!(result.is_ok(), "{scope} at {requested}");
                            let mut usage = match scope {
                                CANDIDATE_CAP => meter.candidate.usage,
                                BLOCK_CAP => meter.attempted.usage,
                                _ => branch.live_usage(),
                            };
                            assert_eq!(*metric(&mut usage), requested);
                        } else {
                            assert!(
                                matches!(result, Err(Error::Limit(label)) if label == scope),
                                "{scope} at {requested}: {result:?}"
                            );
                            assert_eq!(
                                branch.live_usage(),
                                if scope == LIVE_CAP {
                                    before
                                } else {
                                    StageUsage::default()
                                }
                            );
                            assert_eq!(
                                *metric(&mut meter.attempted.usage),
                                if scope == BLOCK_CAP {
                                    requested - 1
                                } else if scope == LIVE_CAP {
                                    1
                                } else {
                                    0
                                }
                            );
                        }
                    }
                }
            }
        }
    }

    fn codec_owner_bounds(replay: &Replay) {
        let source_key = replay
            .roster
            .iter()
            .find(|object| object.key.kind == ObjectKind::Source)
            .unwrap()
            .key;
        let source = Source::decode_exact(&replay.objects[&source_key]).unwrap();
        let fields = [
            source.corpus.as_str(),
            source.uri.as_str(),
            source.revision.as_str(),
            source.license.as_str(),
            source.license_uri.as_str(),
            source.transform.as_str(),
        ];
        for (field, maximum) in [128, 2048, 256, 64, 2048, 4096].into_iter().enumerate() {
            for size in [maximum - 1, maximum, maximum + 1] {
                let mut wire = 1u16.encode_to_vec();
                let value = "x".repeat(size);
                for (index, original) in fields.into_iter().enumerate() {
                    if index == 5 {
                        for id in [source.notices, source.provenance, source.original] {
                            id.encode(&mut wire);
                        }
                    }
                    let text = if index == field {
                        value.as_str()
                    } else {
                        original
                    };
                    VarU64(text.len() as u64).encode(&mut wire);
                    wire.extend_from_slice(text.as_bytes());
                }
                assert_eq!(
                    Source::decode_exact(&wire).is_ok(),
                    size <= maximum,
                    "Source field {field} at {size}"
                );
            }
        }
        for size in [16_777_215, 16_777_216, 16_777_217] {
            let mut wire = 1u16.encode_to_vec();
            VarU64(size as u64).encode(&mut wire);
            wire.resize(wire.len() + size, b'a');
            assert_eq!(Blob::decode_exact(&wire).is_ok(), size <= 16_777_216);
        }
        for count in [4095, 4096, 4097] {
            let mut roster = VarU64(count as u64).encode_to_vec();
            for index in 0..count {
                let mut id = [0; 32];
                id[..8].copy_from_slice(&(index as u64).to_be_bytes());
                id.encode(&mut roster);
            }
            let mut document = 1u16.encode_to_vec();
            document.extend_from_slice(&roster);
            [0u8; 32].encode(&mut document);
            VarU64(0).encode(&mut document);
            let mut problem = 2u16.encode_to_vec();
            [0u8; 32].encode(&mut problem);
            problem.extend_from_slice(&roster);
            0u8.encode(&mut problem);
            [0u8; 32].encode(&mut problem);
            assert_eq!(Document::decode_exact(&document).is_ok(), count <= 4096);
            assert_eq!(Problem::decode_exact(&problem).is_ok(), count <= 4096);
        }
        for count in [2_097_151, 2_097_152, 2_097_153] {
            let mut wire = 1u16.encode_to_vec();
            VarU64(1).encode(&mut wire);
            [0u8; 32].encode(&mut wire);
            [0u8; 32].encode(&mut wire);
            VarU64(count as u64).encode(&mut wire);
            wire.resize(wire.len() + count * 4, 0);
            assert_eq!(Document::decode_exact(&wire).is_ok(), count <= 2_097_152);
        }
        for count in [1023, 1024, 1025] {
            let mut shard = [2, 0, 0].to_vec();
            VarU64(count as u64).encode(&mut shard);
            shard.resize(shard.len() + count * 64, 0);
            assert_eq!(Shard::decode_exact(&shard).is_ok(), count <= 1024);
            let mut bucket = [0].to_vec();
            1_048_576u32.encode(&mut bucket);
            VarU64(count as u64).encode(&mut bucket);
            bucket.resize(bucket.len() + count * 32, 0);
            assert_eq!(Bucket::decode_exact(&bucket).is_ok(), count <= 1024);
        }
    }

    fn variant(
        replay: &Replay,
        pins: CatalogPins,
        mut source: impl CatalogSource,
    ) -> Result<Report<Fixture>> {
        let limits = StageLimits {
            copy_bytes: ObjectKind::Blob.max_bytes(),
            ..LIMITS
        };
        let mut block = Block::from_predecessor(&ParameterTable::default(), limits).unwrap();
        replay.stage(
            pins,
            &mut block,
            &mut Branch::default(),
            &mut source,
            &mut unlimited_reads(),
        )
    }

    fn catalog_roster_bounds(replay: &Replay) {
        let check_roots = |counts: &[u32; QUOTAS.len()], loss: usize, suite: usize| {
            let buckets: Vec<_> = counts
                .iter()
                .enumerate()
                .map(|(kind, &count)| {
                    let shards = (0..count.div_ceil(1024)).map(|ordinal| {
                        let mut id = [0; 32];
                        id[0] = kind as u8;
                        id[1..5].copy_from_slice(&ordinal.to_be_bytes());
                        id
                    });
                    // The encoded list test below drives the 1025-shard case.
                    let shards = List::new(shards.take(1024).collect()).unwrap();
                    Bucket {
                        kind: kind as u8,
                        count,
                        shards,
                    }
                })
                .collect();
            let pack = |first: usize, count: usize, size: usize, mut wire: Vec<u8>| {
                VarU64(size as u64).encode(&mut wire);
                for at in 0..size {
                    buckets[first + at.min(count - 1)].encode(&mut wire);
                }
                wire
            };
            let suite_wire = pack(7, 18, suite, 2u16.encode_to_vec());
            let suites = ObjectKey::from_wire(ObjectKind::Suites, &suite_wire);
            let mut pool_wire = pack(0, 7, loss, vec![2, 0, 0, 0, 0]);
            suites.id.encode(&mut pool_wire);
            let pool = ObjectKey::from_wire(ObjectKind::Pool, &pool_wire);
            let pins = CatalogPins {
                pool: pool.id,
                suites: suites.id,
                ..replay.pins
            };
            variant(replay, pins, |key, _| {
                Ok(match key {
                    key if key == suites => Some(suite_wire.clone()),
                    key if key == pool => Some(pool_wire.clone()),
                    _ => None,
                })
            })
        };
        let at_shards = |result: Result<Report<Fixture>>| {
            let error = result
                .err()
                .expect("synthetic roster has no shard preimages");
            assert!(
                matches!(error, Error::Missing(key) if key.kind == ObjectKind::Shard),
                "{error}"
            );
        };
        for (loss, suite) in [(6, 18), (7, 17)] {
            assert!(matches!(
                check_roots(&QUOTAS, loss, suite),
                Err(Error::Invalid("bucket roster"))
            ));
        }
        for (loss, suite) in [(8, 18), (7, 19)] {
            assert!(matches!(
                check_roots(&QUOTAS, loss, suite),
                Err(Error::Codec(nacre_codec::Error::LengthLimit { .. }))
            ));
        }
        at_shards(check_roots(&QUOTAS, 7, 18));
        for (kind, quota) in QUOTAS.into_iter().enumerate() {
            for count in [quota - 1, quota, quota + 1, 1_048_575, 1_048_576, 1_048_577] {
                let mut counts = QUOTAS;
                counts[kind] = count;
                let result = check_roots(&counts, 7, 18);
                if (quota..=1_048_576).contains(&count) {
                    at_shards(result);
                } else {
                    assert!(
                        matches!(result, Err(Error::Invalid("bucket kind/count"))),
                        "kind {kind} count {count}"
                    );
                }
            }
        }
        for total in [4_194_303, 4_194_304, 4_194_305] {
            let mut counts = QUOTAS;
            counts[..3].fill(1_048_576);
            counts[3] = total - 3 * 1_048_576 - counts[4..].iter().sum::<u32>();
            let result = check_roots(&counts, 7, 18);
            if total <= 4_194_304 {
                at_shards(result);
            } else {
                assert!(matches!(result, Err(Error::Invalid("pool family limit"))));
            }
        }
        for count in [
            1023,
            1024,
            1025,
            1024 * 1023,
            1024 * 1023 + 1,
            1024 * 1023 + 2,
        ] {
            let mut counts = QUOTAS;
            counts[0] = count;
            at_shards(check_roots(&counts, 7, 18));
        }
    }

    fn loss_minima(replay: &Replay) {
        let decode = |key| replay.objects.get(&key).unwrap().as_slice();
        for (kind, window) in [(0, 160), (6, 2048)] {
            let pool: Pool =
                Pool::decode_exact(decode(ObjectKey::new(ObjectKind::Pool, replay.pins.pool)))
                    .unwrap();
            let buckets = pool.loss.clone().into_inner();
            let shards = buckets[kind].shards.clone().into_inner();
            let shard: Shard =
                Shard::decode_exact(decode(ObjectKey::new(ObjectKind::Shard, shards[0]))).unwrap();
            let entries = shard.entries.into_inner();
            let problem = Problem::decode_exact(decode(ObjectKey::new(
                ObjectKind::Problem,
                entries[0].problem,
            )))
            .unwrap();
            let Body::Loss(document) = problem.body else {
                panic!("expected a Document")
            };
            let document =
                Document::decode_exact(decode(ObjectKey::new(ObjectKind::Document, document)))
                    .unwrap();
            let stage =
                |document: Document, problem: Problem, extra: Option<(ObjectKey, Vec<u8>)>| {
                    let mut objects: BTreeMap<_, _> = extra.into_iter().collect();
                    let mut put = |kind, raw: Vec<u8>| {
                        let key = ObjectKey::from_wire(kind, &raw);
                        objects.insert(key, raw);
                        key.id
                    };
                    let document = put(ObjectKind::Document, document.encode_to_vec());
                    let problem = Problem {
                        body: Body::Loss(document),
                        ..problem
                    };
                    let mut entries = entries.clone();
                    entries[0].problem = put(ObjectKind::Problem, problem.encode_to_vec());
                    let mut shards = shards.clone();
                    shards[0] = put(
                        ObjectKind::Shard,
                        Shard {
                            kind: kind as u8,
                            entries: List::new(entries).unwrap(),
                        }
                        .encode_to_vec(),
                    );
                    let mut buckets = buckets.clone();
                    buckets[kind].shards = List::new(shards).unwrap();
                    let pool = Pool {
                        loss: List::new(buckets).unwrap(),
                        ..pool
                    };
                    let pool = put(ObjectKind::Pool, pool.encode_to_vec());
                    variant(
                        replay,
                        CatalogPins {
                            pool,
                            ..replay.pins
                        },
                        |key, _| {
                            Ok(objects
                                .get(&key)
                                .or_else(|| replay.objects.get(&key))
                                .cloned())
                        },
                    )
                };
            for count in [0, window - 1, window, window + 1] {
                let document = Document {
                    tokens: List::new(vec![100; count]).unwrap(),
                    ..document.clone()
                };
                let result = stage(document, problem.clone(), None);
                if count < window {
                    assert!(matches!(
                        result,
                        Err(Error::Invalid("document window length"))
                    ));
                } else {
                    assert!(result.is_ok(), "valid loss window at {count}");
                }
            }
            for length in [0, 1, 2] {
                let wire = Blob {
                    data: BoundedBytes::new(vec![b'x'; length]).unwrap(),
                }
                .encode_to_vec();
                let key = ObjectKey::from_wire(ObjectKind::Blob, &wire);
                let result = stage(
                    Document {
                        rendered: key.id,
                        ..document.clone()
                    },
                    problem.clone(),
                    Some((key, wire)),
                );
                if length == 0 {
                    assert!(matches!(result, Err(Error::Invalid("empty blob"))));
                } else {
                    assert!(result.is_ok());
                }
            }
            if kind == 0 {
                let id = problem.sources.as_slice()[0];
                let source =
                    Source::decode_exact(decode(ObjectKey::new(ObjectKind::Source, id))).unwrap();
                let stage_source = |source: Source| {
                    let wire = source.encode_to_vec();
                    let key = ObjectKey::from_wire(ObjectKind::Source, &wire);
                    let mut sources = problem.sources.clone().into_inner();
                    sources[0] = key.id;
                    sources.sort_unstable();
                    let sources = SortedSet::new(sources).unwrap();
                    stage(
                        Document {
                            sources: sources.clone(),
                            ..document.clone()
                        },
                        Problem {
                            sources,
                            ..problem.clone()
                        },
                        Some((key, wire)),
                    )
                };
                for field in 0..6 {
                    for length in [0, 1, 2] {
                        let text = "x".repeat(length);
                        let mut source = source.clone();
                        match field {
                            0 => source.corpus = BoundedString::new(text).unwrap(),
                            1 => source.uri = BoundedString::new(text).unwrap(),
                            2 => source.revision = BoundedString::new(text).unwrap(),
                            3 => source.license = BoundedString::new(text).unwrap(),
                            4 => source.license_uri = BoundedString::new(text).unwrap(),
                            _ => source.transform = BoundedString::new(text).unwrap(),
                        }
                        let result = stage_source(source);
                        if length == 0 {
                            assert!(matches!(result, Err(Error::Invalid("empty source field"))));
                        } else if [0, 1, 5].contains(&field) {
                            assert!(matches!(
                                result,
                                Err(Error::Invalid("fixture source convention"))
                            ));
                        } else {
                            assert!(result.is_ok());
                        }
                    }
                }
                // The same parent can refer to the notice Blob twice when it
                // also serves as the original and both role checks succeed.
                assert!(
                    stage_source(Source {
                        original: source.notices,
                        ..source
                    })
                    .is_ok()
                );
            }
            let problem_without_sources = Problem {
                sources: SortedSet::new(Vec::new()).unwrap(),
                ..problem.clone()
            };
            assert!(matches!(
                stage(document.clone(), problem_without_sources, None),
                Err(Error::Invalid("problem sources"))
            ));
            let document_without_sources = Document {
                sources: SortedSet::new(Vec::new()).unwrap(),
                ..document
            };
            assert!(matches!(
                stage(document_without_sources, problem, None),
                Err(Error::Invalid("document source links"))
            ));
        }
    }

    fn planning_crossing(report: &Report<Fixture>) {
        for bytes in [PLANNING_BYTES - 1, PLANNING_BYTES, PLANNING_BYTES + 1] {
            let synthetic = Report {
                catalog: report
                    .catalog
                    .reuse(&report.catalog.completion(), report.catalog.pins())
                    .unwrap(),
                records: report.records,
                transport: report.transport,
                inventory: std::sync::Arc::new(super::super::Inventory {
                    usage: StageUsage {
                        bytes,
                        ..report.usage()
                    },
                    ..Default::default()
                }),
            };
            assert_eq!(synthetic.within_planning_target(), bytes <= PLANNING_BYTES);
        }
        eprintln!(
            "planning target {} bytes; first crossing {} bytes",
            PLANNING_BYTES,
            PLANNING_BYTES + 1
        );
    }

    #[test]
    fn pilot_stage_second_inventory() {
        checked_sizes();
        predecessor_limits();
        short_read_settlement();
        // The base inventory test includes the two valid attempts, rollback/new
        // block, the four-part worked example and repeated edge-role checks.
        super::super::tests::run();
        let replay = Replay::load();
        rejected_graphs(&replay);
        codec_owner_bounds(&replay);
        catalog_roster_bounds(&replay);
        loss_minima(&replay);
        second_inventory(&replay);
    }
}
