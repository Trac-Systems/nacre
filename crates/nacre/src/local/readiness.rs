//! Offline catalog staging measurements for the operator.

#![allow(dead_code, reason = "The operator staging entry point is pending.")]

use std::{collections::BTreeMap, sync::Arc};

use nacre_exam::{
    Catalog, CatalogCopy, CatalogPins, CatalogReadBudget, CatalogSource, Error, ObjectKey, Public,
    Result, StageUsage, StagedObject,
};
use nacre_rules::ParameterTable;
use nacre_text::Tokenizer;

use super::objects::staging_copy_capacity;

#[cfg(unix)]
pub(crate) mod reconcile;

const PART_BYTES: u64 = 1_048_576;
pub(crate) const PLANNING_BYTES: u64 = 4 << 30;
const CANDIDATE_CAP: &str = "proposal staging cap";
const BLOCK_CAP: &str = "block upgrade staging cap";
const LIVE_CAP: &str = "live upgrade staging cap";

fn stage_caps(predecessor: &ParameterTable) -> Result<StageUsage> {
    let checked = |name| {
        predecessor
            .value(10, name)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or(Error::Invalid("predecessor staging parameters"))
    };
    Ok(StageUsage {
        bytes: checked("StageBytes")?,
        objects: checked("StageObjects")?,
        parts: checked("StageParts")?,
    })
}

fn check_cap(usage: StageUsage, caps: StageUsage, scope: &'static str) -> Result<StageUsage> {
    if usage.bytes > caps.bytes || usage.objects > caps.objects || usage.parts > caps.parts {
        return Err(Error::Limit(scope));
    }
    Ok(usage)
}

fn add_length(
    usage: StageUsage,
    bytes: u64,
    caps: StageUsage,
    scope: &'static str,
) -> Result<StageUsage> {
    let next = StageUsage {
        bytes: usage.bytes.checked_add(bytes).ok_or(Error::Limit(scope))?,
        objects: usage.objects.checked_add(1).ok_or(Error::Limit(scope))?,
        parts: usage
            .parts
            .checked_add(bytes.div_ceil(PART_BYTES))
            .ok_or(Error::Limit(scope))?,
    };
    check_cap(next, caps, scope)
}

#[derive(Clone, Default)]
struct Inventory {
    lengths: BTreeMap<ObjectKey, u64>,
    usage: StageUsage,
}

impl Inventory {
    fn contains(&self, key: ObjectKey, bytes: u64) -> Result<bool> {
        match self.lengths.get(&key) {
            Some(&previous) if previous != bytes => Err(Error::Invalid("ambiguous staged length")),
            previous => Ok(previous.is_some()),
        }
    }

    fn next(
        &self,
        object: StagedObject,
        caps: StageUsage,
        scope: &'static str,
    ) -> Result<Option<StageUsage>> {
        if self.contains(object.key, object.bytes)? {
            return Ok(None);
        }
        add_length(self.usage, object.bytes, caps, scope).map(Some)
    }

    fn commit(&mut self, object: StagedObject, next: Option<StageUsage>) {
        if let Some(usage) = next {
            self.lengths.insert(object.key, object.bytes);
            self.usage = usage;
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ReadUsage {
    pub bytes: u64,
    pub reads: u64,
}

/// Shared by staging and later catalog reads. An archive or disk source
/// can reserve a framed read and refund its unused portion on drop.
pub(crate) struct ReadBudget {
    remaining: ReadUsage,
}

impl ReadBudget {
    pub(crate) fn new(bytes: u64, reads: u64) -> Self {
        Self {
            remaining: ReadUsage { bytes, reads },
        }
    }
}

impl CatalogReadBudget for ReadBudget {
    fn limit(&mut self, max_bytes: usize) -> Result<usize> {
        if self.remaining.reads == 0 {
            return Err(self.exhausted());
        }
        Ok(self.remaining.bytes.min(max_bytes as u64) as usize)
    }

    fn charge(&mut self, bytes: usize) -> Result<()> {
        let bytes = bytes as u64;
        if self.remaining.reads == 0 || bytes > self.remaining.bytes {
            return Err(self.exhausted());
        }
        self.remaining.reads -= 1;
        self.remaining.bytes -= bytes;
        Ok(())
    }

    fn settle(&mut self, reserved: usize, consumed: usize) {
        self.remaining.bytes += (reserved - consumed) as u64;
        self.remaining.reads += u64::from(consumed == 0);
    }

    fn exhausted(&mut self) -> Error {
        Error::Storage("local staging read capacity".into())
    }
}

/// Logical traversal records, in the upgrade transcript's visit and edge sizes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Records {
    pub visits: u64,
    pub edges: u64,
    pub bytes: u64,
}

impl Records {
    fn charge(&mut self, bytes: u64, limit: u64) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|&next| next <= limit)
            .ok_or_else(|| Error::Storage("local staging record capacity".into()))?;
        Ok(())
    }
}

/// Branch snapshots share inventories until a posting changes the live union.
/// Stage on an action copy. Discarding that copy restores the predecessor's
/// live totals while the block retains the staging attempts.
#[derive(Clone, Default)]
pub(crate) struct Branch {
    active: Arc<Inventory>,
    live: Arc<Inventory>,
}

impl Branch {
    pub(crate) fn with_active<D>(active: &Report<D>) -> Self {
        Self {
            active: Arc::clone(&active.inventory),
            ..Self::default()
        }
    }

    pub(crate) fn live_usage(&self) -> StageUsage {
        self.live.usage
    }

    fn post(&mut self, candidate: &Inventory, caps: StageUsage) -> Result<()> {
        let mut usage = check_cap(self.live.usage, caps, LIVE_CAP)?;
        let mut new = Vec::new();
        for (&key, &bytes) in &candidate.lengths {
            if !self.active.contains(key, bytes)? && !self.live.contains(key, bytes)? {
                usage = add_length(usage, bytes, caps, LIVE_CAP)?;
                new.push((key, bytes));
            }
        }
        if !new.is_empty() {
            let live = Arc::make_mut(&mut self.live);
            live.lengths.extend(new);
            live.usage = usage;
        }
        Ok(())
    }
}

/// Local staging limits independent of reads and the predecessor's schedule.
#[derive(Clone, Copy)]
pub(crate) struct StageLimits {
    /// Maximum framed bytes in one staged copy.
    pub copy_bytes: usize,
    /// Maximum logical visit and edge bytes per traversal.
    pub record_bytes: u64,
}

pub(crate) struct Block {
    caps: StageUsage,
    attempted: Inventory,
    limits: StageLimits,
}

impl Block {
    pub(crate) fn from_predecessor(
        predecessor: &ParameterTable,
        limits: StageLimits,
    ) -> Result<Self> {
        Ok(Self {
            caps: stage_caps(predecessor)?,
            attempted: Inventory::default(),
            limits,
        })
    }

    pub(crate) fn attempted_usage(&self) -> StageUsage {
        self.attempted.usage
    }

    /// Stage from the bounded disk publisher or a source with verified cache hits.
    pub(crate) fn stage(
        &mut self,
        branch: &mut Branch,
        source: &mut impl CatalogSource,
        reads: &mut ReadBudget,
        pins: CatalogPins,
        tokenizer: &Tokenizer,
    ) -> Result<Report<Public>> {
        self.measure(branch, source, reads, |meter| {
            Catalog::stage(pins, tokenizer, meter)
        })
    }

    fn measure<D, S: CatalogSource>(
        &mut self,
        branch: &mut Branch,
        source: &mut S,
        reads: &mut ReadBudget,
        stage: impl FnOnce(&mut Meter<'_, S>) -> Result<Catalog<D>>,
    ) -> Result<Report<D>> {
        let before = reads.remaining;
        let mut meter = self.meter(source, reads);
        let catalog = stage(&mut meter)?;
        if meter.pending.is_some() || catalog.usage() != meter.candidate.usage {
            return Err(Error::Invalid("catalog traversal accounting"));
        }
        let Meter {
            candidate, records, ..
        } = meter;
        branch.post(&candidate, self.caps)?;
        Ok(Report {
            catalog,
            inventory: Arc::new(candidate),
            records,
            transport: ReadUsage {
                bytes: before.bytes - reads.remaining.bytes,
                reads: before.reads - reads.remaining.reads,
            },
        })
    }

    fn meter<'a, S: CatalogSource>(
        &'a mut self,
        source: &'a mut S,
        reads: &'a mut ReadBudget,
    ) -> Meter<'a, S> {
        Meter {
            source,
            reads,
            caps: self.caps,
            limits: self.limits,
            records: Records::default(),
            candidate: Inventory::default(),
            attempted: &mut self.attempted,
            pending: None,
        }
    }
}

/// Produced only after complete catalog verification and the live-union check.
pub(crate) struct Report<D> {
    pub catalog: Catalog<D>,
    pub records: Records,
    pub transport: ReadUsage,
    inventory: Arc<Inventory>,
}

impl<D> Report<D> {
    pub(crate) fn inventory(&self) -> impl ExactSizeIterator<Item = StagedObject> + '_ {
        self.inventory
            .lengths
            .iter()
            .map(|(&key, &bytes)| StagedObject {
                key,
                bytes,
                parts: bytes.div_ceil(PART_BYTES),
            })
    }

    pub(crate) fn usage(&self) -> StageUsage {
        self.inventory.usage
    }

    pub(crate) fn within_planning_target(&self) -> bool {
        self.usage().bytes <= PLANNING_BYTES
    }
}

struct Meter<'a, S> {
    source: &'a mut S,
    reads: &'a mut ReadBudget,
    caps: StageUsage,
    limits: StageLimits,
    records: Records,
    candidate: Inventory,
    attempted: &'a mut Inventory,
    pending: Option<(ObjectKey, u64)>,
}

impl<S: CatalogSource> CatalogSource for Meter<'_, S> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        self.source.fetch_metered(key, max_bytes, self.reads)
    }

    fn stage_copy(&mut self, key: ObjectKey) -> Result<Option<CatalogCopy>> {
        let copy = self
            .source
            .stage_copy_metered(key, self.limits.copy_bytes, self.reads)?;
        self.pending = if let Some(copy) = &copy {
            let bytes = copy.length(key)?;
            if bytes > self.limits.copy_bytes as u64 {
                return Err(staging_copy_capacity());
            }
            Some((key, bytes))
        } else {
            None
        };
        Ok(copy)
    }

    fn admit(&mut self, object: StagedObject) -> Result<()> {
        self.visit(object)?;
        self.source.admit(object)
    }

    fn retain(&mut self, object: StagedObject, raw: &[u8]) -> Result<()> {
        if raw.len() as u64 != object.bytes {
            return Err(Error::Invalid("ambiguous staged length"));
        }
        self.visit(object)?;
        self.source.retain(object, raw)
    }

    fn edge(&mut self, parent: ObjectKey, child: ObjectKey) -> Result<()> {
        self.records.charge(1 + 2 * 33, self.limits.record_bytes)?;
        self.records.edges += 1;
        // The catalog validates the role of each edge during staging, including
        // links to a child already reached from another parent or role.
        self.source.edge(parent, child)
    }
}

impl<S> Meter<'_, S> {
    fn visit(&mut self, object: StagedObject) -> Result<()> {
        if self.pending.take() != Some((object.key, object.bytes))
            || object.parts != object.bytes.div_ceil(PART_BYTES)
        {
            return Err(Error::Invalid("ambiguous staged length"));
        }
        self.records.charge(1 + 33 + 8, self.limits.record_bytes)?;
        self.records.visits += 1;
        let candidate = self.candidate.next(object, self.caps, CANDIDATE_CAP)?;
        let attempted = self.attempted.next(object, self.caps, BLOCK_CAP)?;
        self.candidate.commit(object, candidate);
        self.attempted.commit(object, attempted);
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn pilot_stage_attempt_union() {
    tests::run();
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use nacre_codec::{BoundedBytes, Decode, Encode, List, SortedSet};
    use nacre_exam::{Blob, Body, Document, Fixture, ObjectKind, Pool, Problem, Shard, Source};
    use nacre_rules::Genesis;

    use super::*;
    #[cfg(unix)]
    use crate::local::roots::Root;
    use crate::local::{objects::DiskCatalog, roots::tests::TestTree};

    fn usage(bytes: u64, objects: u64, parts: u64) -> StageUsage {
        StageUsage {
            bytes,
            objects,
            parts,
        }
    }

    const LIMITS: StageLimits = StageLimits {
        copy_bytes: usize::MAX,
        record_bytes: u64::MAX,
    };

    fn reads_for_fixture() -> ReadBudget {
        ReadBudget::new(8 << 30, 2_000_000)
    }

    fn block(caps: StageUsage) -> Block {
        Block {
            caps,
            attempted: Inventory::default(),
            limits: LIMITS,
        }
    }

    fn write(dir: &TestTree, kind: ObjectKind, raw: &[u8]) -> ObjectKey {
        let key = ObjectKey::from_wire(kind, raw);
        fs::write(dir.0.join(DiskCatalog::relative_path(key)), raw).unwrap();
        key
    }

    fn read<T: Decode>(dir: &TestTree, key: ObjectKey) -> T {
        T::decode_exact(&fs::read(dir.0.join(DiskCatalog::relative_path(key))).unwrap()).unwrap()
    }

    fn disk(dir: &TestTree) -> DiskCatalog {
        #[cfg(unix)]
        let root = Root::test_approved(&dir.0);
        #[cfg(windows)]
        let root = dir.root();
        DiskCatalog::new(root)
    }

    struct FixtureInventory {
        dir: TestTree,
        pins: CatalogPins,
        genesis: Genesis,
        expected: StageUsage,
    }

    impl FixtureInventory {
        fn open() -> Self {
            let dir = TestTree::new();
            let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let trace = nacre_replay::fixture_genesis_objects(repo).unwrap();
            let genesis = Genesis::decode_exact(
                trace
                    .records()
                    .find(|r| r.kind() == "Genesis")
                    .unwrap()
                    .wire(),
            )
            .unwrap();
            let kinds = [
                ObjectKind::Blob,
                ObjectKind::Source,
                ObjectKind::Document,
                ObjectKind::Problem,
                ObjectKind::Shard,
                ObjectKind::Suites,
                ObjectKind::Pool,
            ];
            let mut expected = StageUsage::default();
            let mut pool = None;
            let mut suites = None;
            for record in trace.records() {
                let Some(&kind) = kinds.iter().find(|kind| kind.name() == record.kind()) else {
                    continue;
                };
                let wire = record.wire();
                let key = write(&dir, kind, wire);
                assert_eq!(key.id, record.id());
                expected.bytes += wire.len() as u64;
                expected.objects += 1;
                expected.parts += (wire.len() as u64).div_ceil(PART_BYTES);
                match kind {
                    ObjectKind::Pool => pool = Some(key.id),
                    ObjectKind::Suites => suites = Some(key.id),
                    _ => {}
                }
            }
            Self {
                dir,
                pins: CatalogPins {
                    pool: pool.unwrap(),
                    suites: suites.unwrap(),
                    tokenizer: nacre_text::TOKENIZER_ID,
                },
                genesis,
                expected,
            }
        }

        fn stage<S: CatalogSource>(
            &self,
            block: &mut Block,
            branch: &mut Branch,
            source: &mut S,
            reads: &mut ReadBudget,
        ) -> Result<Report<Fixture>> {
            self.stage_pins(self.pins, block, branch, source, reads)
        }

        fn stage_pins<S: CatalogSource>(
            &self,
            pins: CatalogPins,
            block: &mut Block,
            branch: &mut Branch,
            source: &mut S,
            reads: &mut ReadBudget,
        ) -> Result<Report<Fixture>> {
            block.measure(branch, source, reads, |meter| {
                Catalog::stage_fixture(pins, self.genesis.network, self.genesis.zero_model, meter)
            })
        }

        fn edit_loss(&self, edit: impl FnOnce(&mut Problem, &mut Document)) -> CatalogPins {
            let mut pool: Pool = read(&self.dir, ObjectKey::new(ObjectKind::Pool, self.pins.pool));
            let mut buckets = pool.loss.into_inner();
            let mut shards = buckets[0].shards.clone().into_inner();
            let mut shard: Shard = read(&self.dir, ObjectKey::new(ObjectKind::Shard, shards[0]));
            let mut entries = shard.entries.into_inner();
            let mut problem: Problem = read(
                &self.dir,
                ObjectKey::new(ObjectKind::Problem, entries[0].problem),
            );
            let Body::Loss(document) = problem.body else {
                panic!("expected loss document");
            };
            let mut document: Document =
                read(&self.dir, ObjectKey::new(ObjectKind::Document, document));
            edit(&mut problem, &mut document);
            let document = write(&self.dir, ObjectKind::Document, &document.encode_to_vec());
            problem.body = Body::Loss(document.id);
            entries[0].problem = write(&self.dir, ObjectKind::Problem, &problem.encode_to_vec()).id;
            shard.entries = List::new(entries).unwrap();
            shards[0] = write(&self.dir, ObjectKind::Shard, &shard.encode_to_vec()).id;
            buckets[0].shards = List::new(shards).unwrap();
            pool.loss = List::new(buckets).unwrap();
            CatalogPins {
                pool: write(&self.dir, ObjectKind::Pool, &pool.encode_to_vec()).id,
                ..self.pins
            }
        }
    }

    // Private cache for testing the same catalog traversal without transport.
    struct CachedDisk {
        disk: DiskCatalog,
        cache: BTreeMap<ObjectKey, Vec<u8>>,
        visits: Vec<StagedObject>,
        edges: Vec<(ObjectKey, ObjectKey)>,
    }

    impl CachedDisk {
        fn new(dir: &TestTree) -> Self {
            Self {
                disk: disk(dir),
                cache: BTreeMap::new(),
                visits: Vec::new(),
                edges: Vec::new(),
            }
        }
    }

    impl CatalogSource for CachedDisk {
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
                if raw.len() > max_bytes {
                    return Err(staging_copy_capacity());
                }
                return CatalogCopy::from_wire(key, raw.clone()).map(Some);
            }
            self.disk.stage_copy_metered(key, max_bytes, budget)
        }

        fn admit(&mut self, object: StagedObject) -> Result<()> {
            self.visits.push(object);
            self.disk.admit(object)
        }

        fn retain(&mut self, object: StagedObject, raw: &[u8]) -> Result<()> {
            self.cache.entry(object.key).or_insert_with(|| raw.to_vec());
            self.visits.push(object);
            self.disk.retain(object, raw)
        }

        fn edge(&mut self, parent: ObjectKey, child: ObjectKey) -> Result<()> {
            self.edges.push((parent, child));
            self.disk.edge(parent, child)
        }
    }

    fn exact_fixture_caps_and_cache(fixture: &FixtureInventory) {
        let exact = fixture.expected;
        let mut source = CachedDisk::new(&fixture.dir);
        let suites = ObjectKey::new(ObjectKind::Suites, fixture.pins.suites);
        let suite_bytes = fs::metadata(fixture.dir.0.join(DiskCatalog::relative_path(suites)))
            .unwrap()
            .len();
        let mut reads = ReadBudget::new(exact.bytes + suite_bytes, exact.objects + 1);
        let mut cold_block = block(exact);
        let mut cold_branch = Branch::default();
        let cold = fixture
            .stage(&mut cold_block, &mut cold_branch, &mut source, &mut reads)
            .unwrap();
        assert_eq!(
            cold.transport,
            ReadUsage {
                bytes: exact.bytes,
                reads: exact.objects
            }
        );
        assert_eq!(cold.usage(), exact);
        assert_eq!(cold.catalog.usage(), exact);
        assert_eq!(cold_block.attempted_usage(), exact);
        assert_eq!(cold_branch.live_usage(), exact);
        assert!(cold.within_planning_target());
        assert_eq!(cold.records.visits, exact.objects);
        assert_eq!(cold.records.edges, source.edges.len() as u64);
        assert_eq!(
            cold.records.bytes,
            exact.objects * 42 + cold.records.edges * 67
        );
        // Suites is a direct root and also reached from the Pool.
        assert!(
            source
                .edges
                .contains(&(ObjectKey::new(ObjectKind::Pool, fixture.pins.pool), suites))
        );
        assert_eq!(source.visits.iter().filter(|v| v.key == suites).count(), 1);
        let cold_visits = std::mem::take(&mut source.visits);
        let cold_edges = std::mem::take(&mut source.edges);

        let mut warm_block = block(exact);
        let mut warm_branch = Branch::with_active(&cold);
        let warm = fixture
            .stage(&mut warm_block, &mut warm_branch, &mut source, &mut reads)
            .unwrap();
        assert_eq!(warm.catalog.usage(), exact);
        assert_eq!(warm.usage(), exact);
        assert_eq!(warm_block.attempted_usage(), exact);
        assert_eq!(warm_branch.live_usage(), StageUsage::default());
        assert_eq!(warm.records, cold.records);
        assert_eq!(
            (source.visits.as_slice(), source.edges.as_slice()),
            (&cold_visits[..], &cold_edges[..])
        );
        assert_eq!(warm.transport, ReadUsage::default());
        assert_eq!(
            reads.remaining,
            ReadUsage {
                bytes: suite_bytes,
                reads: 1
            }
        );
        assert!(
            disk(&fixture.dir)
                .fetch_metered(suites, suite_bytes as usize, &mut reads)
                .unwrap()
                .is_some()
        );
        assert_eq!(reads.remaining, ReadUsage::default());

        for caps in [
            usage(exact.bytes - 1, exact.objects, exact.parts),
            usage(exact.bytes, exact.objects - 1, exact.parts),
            usage(exact.bytes, exact.objects, exact.parts - 1),
        ] {
            let mut candidate = block(caps);
            let mut branch = Branch::default();
            assert!(matches!(
                fixture.stage(&mut candidate, &mut branch, &mut source, &mut reads),
                Err(Error::Limit(CANDIDATE_CAP))
            ));
            assert_eq!(branch.live_usage(), StageUsage::default());
            assert_eq!(candidate.attempted_usage().objects, exact.objects - 1);
        }

        eprintln!(
            "tiny catalog: {:?}; records {:?}; cold read {:?}; warm read {:?}; planning target {} bytes",
            cold.usage(),
            cold.records,
            cold.transport,
            warm.transport,
            PLANNING_BYTES
        );
    }

    fn stage_blob(meter: &mut impl CatalogSource, key: ObjectKey) -> Result<()> {
        let copy = meter.stage_copy(key)?.ok_or(Error::Missing(key))?;
        let bytes = copy.length(key)?;
        let object = StagedObject {
            key,
            bytes,
            parts: bytes.div_ceil(PART_BYTES),
        };
        let raw = copy.raw().expect("within Blob owner limit");
        meter.retain(object, raw)?;
        Blob::decode_exact(raw)?;
        Ok(())
    }

    fn two_attempts_and_rollback() {
        let dir = TestTree::new();
        let [shared, first, second] = [(1_048_572, 1), (97, 2), (97, 3)].map(|(len, byte)| {
            let blob = Blob {
                data: BoundedBytes::new(vec![byte; len]).unwrap(),
            };
            write(&dir, ObjectKind::Blob, &blob.encode_to_vec())
        });
        let mut source = CachedDisk::new(&dir);
        let mut reads = reads_for_fixture();
        let union = usage(1_048_777, 3, 4);
        let single = usage(1_048_677, 2, 3);
        let empty = StageUsage::default();
        let mut current = block(union);
        let genesis = Branch::default();
        let mut branch = genesis.clone();
        let attempt =
            |block: &mut Block, source: &mut CachedDisk, reads: &mut ReadBudget, extra| {
                let mut meter = block.meter(source, reads);
                stage_blob(&mut meter, shared)?;
                stage_blob(&mut meter, extra)?;
                assert_eq!(meter.candidate.usage, single);
                assert_eq!(meter.records.visits, 2);
                Ok(meter.candidate)
            };

        let candidate = attempt(&mut current, &mut source, &mut reads, first).unwrap();
        branch.post(&candidate, union).unwrap();
        assert_eq!(branch.live_usage(), single);
        assert_eq!(current.attempted_usage(), single);

        // Roll back the first posting and keep its block charges.
        branch = genesis.clone();
        assert_eq!(branch.live_usage(), empty);
        let candidate = attempt(&mut current, &mut source, &mut reads, second).unwrap();
        branch.post(&candidate, union).unwrap();
        assert_eq!(current.attempted_usage(), union);
        assert_eq!(branch.live_usage(), single);
        assert!(!branch.live.lengths.contains_key(&first));

        // A later block gets a fresh attempt inventory, and a sibling branch
        // can start from the saved predecessor snapshot.
        let mut later = block(union);
        assert_eq!(later.attempted_usage(), empty);
        let candidate = attempt(&mut later, &mut source, &mut reads, first).unwrap();
        branch.post(&candidate, union).unwrap();
        assert_eq!(later.attempted_usage(), single);
        assert_eq!(branch.live_usage(), union);
        branch = genesis;
        assert_eq!(branch.live_usage(), empty);

        for caps in [
            usage(union.bytes - 1, union.objects, union.parts),
            usage(union.bytes, union.objects - 1, union.parts),
            usage(union.bytes, union.objects, union.parts - 1),
        ] {
            let mut current = block(caps);
            let first_candidate = attempt(&mut current, &mut source, &mut reads, first).unwrap();
            assert!(matches!(
                attempt(&mut current, &mut source, &mut reads, second),
                Err(Error::Limit(BLOCK_CAP))
            ));
            assert_eq!(current.attempted_usage(), single);

            let mut branch = Branch::default();
            branch.post(&first_candidate, caps).unwrap();
            // The second proposal can fit the attempted union in a fresh
            // block and still exceed the outstanding live union.
            let mut later = block(caps);
            let second_candidate = attempt(&mut later, &mut source, &mut reads, second).unwrap();
            assert!(matches!(
                branch.post(&second_candidate, caps),
                Err(Error::Limit(LIVE_CAP))
            ));
            assert_eq!(later.attempted_usage(), single);
            assert_eq!(branch.live_usage(), single);
        }

        let mut inconsistent = block(union);
        let candidate = attempt(&mut inconsistent, &mut source, &mut reads, first).unwrap();
        let mut meter = inconsistent.meter(&mut source, &mut reads);
        stage_blob(&mut meter, shared).unwrap();
        stage_blob(&mut meter, shared).unwrap();
        assert_eq!(meter.records.visits, 2);
        assert_eq!(meter.candidate.usage, usage(1_048_577, 1, 2));
        assert_eq!(meter.attempted.usage, single);
        let object = StagedObject {
            key: shared,
            bytes: 100,
            parts: 1,
        };
        assert!(matches!(
            candidate.next(object, union, CANDIDATE_CAP),
            Err(Error::Invalid("ambiguous staged length"))
        ));
        assert!(matches!(
            inconsistent.attempted.next(object, union, BLOCK_CAP),
            Err(Error::Invalid("ambiguous staged length"))
        ));
        let mut bad_candidate = Inventory::default();
        bad_candidate.lengths.insert(shared, 100);
        let mut branch = Branch::default();
        branch.post(&candidate, union).unwrap();
        assert!(matches!(
            branch.post(&bad_candidate, union),
            Err(Error::Invalid("ambiguous staged length"))
        ));
        assert_eq!(branch.live_usage(), single);
    }

    #[test]
    fn pilot_stage_caller_limits() {
        let gib = 1u64 << 30;
        let predecessor = ParameterTable::default()
            .with_values(&[
                (10, "StageBytes", 16 << 30),
                (10, "StageObjects", 4_000_000),
                (10, "StageParts", 4_200_000),
            ])
            .unwrap();
        let mut block = Block::from_predecessor(
            &predecessor,
            StageLimits {
                copy_bytes: (8 * gib).try_into().unwrap(),
                record_bytes: 16 * gib,
            },
        )
        .unwrap();
        assert_eq!(block.caps, usage(16 * gib, 4_000_000, 4_200_000));

        let mut reads = ReadBudget::new(16 * gib, 4_000_000);
        let before = reads.remaining;
        let dir = TestTree::new();
        let mut source = disk(&dir);
        let key = ObjectKey::new(ObjectKind::Suites, [7; 32]);
        let path = dir.0.join(DiskCatalog::relative_path(key));
        // No write handle stays open while the catalog reads the object: a
        // Windows read shares with readers only.
        let resize = |bytes| fs::File::create(&path).unwrap().set_len(bytes).unwrap();
        resize(8 * gib + 1);
        assert!(matches!(
            block.meter(&mut source, &mut reads).stage_copy(key),
            Err(Error::Storage(message)) if message == "local staging copy capacity"
        ));
        assert_eq!(reads.remaining, before);
        assert_eq!(block.attempted_usage(), StageUsage::default());

        let mut block = Block::from_predecessor(
            &predecessor,
            StageLimits {
                copy_bytes: (16 * gib).try_into().unwrap(),
                record_bytes: 16 * gib,
            },
        )
        .unwrap();
        let mut reads = ReadBudget::new(100, 1);
        let before = reads.remaining;
        // A larger copy allowance reaches the read budget check using only
        // metadata. The small control exercises the same check.
        for bytes in [8 * gib + 1, 101] {
            resize(bytes);
            assert!(matches!(
                block.meter(&mut source, &mut reads).stage_copy(key),
                Err(Error::Storage(message)) if message == "local staging read capacity"
            ));
            assert_eq!(reads.remaining, before);
        }

        let mut meter = block.meter(&mut source, &mut reads);
        meter.records.bytes = 8 * gib;
        meter.edge(key, key).unwrap();
        assert_eq!(meter.records.bytes, 8 * gib + 67);
    }

    fn failed_traversals(fixture: &FixtureInventory) {
        let exact = fixture.expected;
        let mut source = CachedDisk::new(&fixture.dir);
        let mut branch = Branch::default();
        let mut reads = reads_for_fixture();
        let suites_kind = ObjectKind::Suites;
        let absent = ObjectKey::new(suites_kind, [1; 32]);
        let pins = CatalogPins {
            suites: absent.id,
            ..fixture.pins
        };
        let mut attempt = block(exact);
        assert!(matches!(
            fixture.stage_pins(pins, &mut attempt, &mut branch, &mut source, &mut reads),
            Err(Error::Missing(key)) if key == absent
        ));
        assert_eq!(attempt.attempted_usage(), StageUsage::default());

        let wrong = [1; 8];
        fs::write(
            fixture.dir.0.join(DiskCatalog::relative_path(absent)),
            wrong,
        )
        .unwrap();
        let before = reads.remaining;
        assert!(matches!(
            fixture.stage_pins(pins, &mut attempt, &mut branch, &mut source, &mut reads),
            Err(Error::WrongCopy(key)) if key == absent
        ));
        assert_eq!(reads.remaining.bytes, before.bytes - wrong.len() as u64);
        assert_eq!(reads.remaining.reads, before.reads - 1);
        assert_eq!(attempt.attempted_usage(), StageUsage::default());
        assert!(source.visits.is_empty());

        let oversize = vec![0; suites_kind.max_bytes() + 1];
        let key = write(&fixture.dir, suites_kind, &oversize);
        let pins = CatalogPins {
            suites: key.id,
            ..fixture.pins
        };
        let oversized = usage(1_048_577, 1, 2);
        let mut attempt = block(oversized);
        let mut reads = ReadBudget::new(oversized.bytes - 1, 1);
        assert!(matches!(
            fixture.stage_pins(pins, &mut attempt, &mut branch, &mut source, &mut reads),
            Err(Error::Storage(message)) if message == "local staging read capacity"
        ));
        assert_eq!(
            reads.remaining,
            ReadUsage {
                bytes: oversized.bytes - 1,
                reads: 1
            }
        );
        assert!(source.visits.is_empty());
        assert_eq!(attempt.attempted_usage(), StageUsage::default());

        let mut reads = ReadBudget::new(oversized.bytes, 1);
        assert!(matches!(
            fixture.stage_pins(pins, &mut attempt, &mut branch, &mut source, &mut reads),
            Err(Error::Limit("catalog object bytes"))
        ));
        assert_eq!(attempt.attempted_usage(), oversized);
        assert_eq!(reads.remaining, ReadUsage::default());
        assert_eq!(
            source.visits,
            [StagedObject {
                key,
                bytes: oversized.bytes,
                parts: 2
            }]
        );
        assert!(!source.cache.contains_key(&key));
        assert_eq!(branch.live_usage(), StageUsage::default());

        let mut reads = reads_for_fixture();
        let mut record_limited = Block {
            limits: StageLimits {
                record_bytes: 42,
                ..LIMITS
            },
            ..block(exact)
        };
        let suites = ObjectKey::new(suites_kind, fixture.pins.suites);
        let mut source = CachedDisk::new(&fixture.dir);
        let before = reads.remaining;
        assert!(matches!(
            fixture.stage(&mut record_limited, &mut branch, &mut source, &mut reads),
            Err(Error::Storage(message)) if message == "local staging record capacity"
        ));
        assert_eq!(source.visits.len(), 1);
        assert_eq!(source.visits[0].key, suites);
        assert_eq!(reads.remaining.bytes, before.bytes - source.visits[0].bytes);
        assert_eq!(reads.remaining.reads, before.reads - 1);
        assert_eq!(branch.live_usage(), StageUsage::default());

        let malformed = write(&fixture.dir, ObjectKind::Blob, &[0; 8]);
        let pins = fixture.edit_loss(|_, document| document.rendered = malformed.id);
        let mut attempt = Block::from_predecessor(&ParameterTable::default(), LIMITS).unwrap();
        let mut source = CachedDisk::new(&fixture.dir);
        assert!(matches!(
            fixture.stage_pins(pins, &mut attempt, &mut branch, &mut source, &mut reads),
            Err(Error::Codec(nacre_codec::Error::UnsupportedVersion {
                expected: 1,
                actual: 0
            }))
        ));
        assert_eq!(source.visits.last().unwrap().key, malformed);
        assert!(
            source
                .visits
                .iter()
                .any(|object| object.key.kind == ObjectKind::Document)
        );
        assert!(
            source
                .edges
                .iter()
                .any(|(parent, child)| parent.kind == ObjectKind::Document && *child == malformed)
        );
        assert_eq!(
            attempt.attempted_usage().objects,
            source.visits.len() as u64
        );
        assert_eq!(branch.live_usage(), StageUsage::default());
    }

    fn duplicate_edge_roles(fixture: &FixtureInventory) {
        let mut duplicate = None;
        let pins = fixture.edit_loss(|problem, document| {
            let mut sources = problem.sources.clone().into_inner();
            let key = ObjectKey::new(ObjectKind::Source, sources[0]);
            let mut source: Source = read(&fixture.dir, key);
            // Fixture provenance is a valid Blob and fails the notice predicate.
            source.notices = source.provenance;
            let parent = write(&fixture.dir, ObjectKind::Source, &source.encode_to_vec());
            duplicate = Some((parent, ObjectKey::new(ObjectKind::Blob, source.provenance)));
            sources[0] = parent.id;
            sources.sort_unstable();
            problem.sources = SortedSet::new(sources).unwrap();
            document.sources = problem.sources.clone();
        });
        let mut source = CachedDisk::new(&fixture.dir);
        let mut attempt = Block::from_predecessor(&ParameterTable::default(), LIMITS).unwrap();
        let mut branch = Branch::default();
        assert!(matches!(
            fixture.stage_pins(
                pins,
                &mut attempt,
                &mut branch,
                &mut source,
                &mut reads_for_fixture()
            ),
            Err(Error::Invalid("fixture notice"))
        ));
        let edge = duplicate.unwrap();
        assert_eq!(
            source
                .edges
                .iter()
                .filter(|&&checked| checked == edge)
                .count(),
            2
        );
        assert_eq!(
            source
                .visits
                .iter()
                .filter(|visit| visit.key == edge.1)
                .count(),
            1
        );
        assert_eq!(branch.live_usage(), StageUsage::default());
    }

    pub(super) fn run() {
        let predecessor = ParameterTable::default();
        assert_eq!(
            Block::from_predecessor(&predecessor, LIMITS).unwrap().caps,
            usage(8 << 30, 2_000_000, 2_100_000)
        );
        let updated = predecessor
            .with_values(&[
                (10, "StageBytes", (8 << 30) + 1),
                (10, "StageObjects", 2_000_001),
                (10, "StageParts", 2_100_001),
            ])
            .unwrap();
        assert_eq!(
            Block::from_predecessor(&updated, LIMITS).unwrap().caps,
            usage((8 << 30) + 1, 2_000_001, 2_100_001)
        );
        assert!(matches!(
            add_length(
                usage(u64::MAX, 1, 1),
                1,
                usage(u64::MAX, 2, 2),
                CANDIDATE_CAP
            ),
            Err(Error::Limit(CANDIDATE_CAP))
        ));

        let fixture = FixtureInventory::open();
        exact_fixture_caps_and_cache(&fixture);
        two_attempts_and_rollback();
        failed_traversals(&fixture);
        duplicate_edge_roles(&fixture);
    }
}
