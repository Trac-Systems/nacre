//! Contributor model reads scoped to one checked Release.

use std::{
    io,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use nacre_codec::Hash;
use nacre_crypto::Net;
use nacre_exam::CatalogSource;
use nacre_host::{Budget, Request, Reservation};
use nacre_model::Profile;
use nacre_order::node::{At, BranchSnapshot, Coordinator, Failure, ReadPin, Select};
use nacre_store::{PinnedVersion, Release};

use super::{codec::Value, manifest::schema::Code};

type Result<T> = std::result::Result<T, Code>;
pub(super) const MODEL_INFO: &str = "model/info";
pub(super) const WORK_CHECK_LOCAL: &str = "work/check-local";

#[path = "source/check.rs"]
pub(in crate::local) mod check;

#[path = "source/diagnostics.rs"]
pub(in crate::local) mod diagnostics;

#[path = "source/release.rs"]
pub(in crate::local) mod release;

#[path = "source/install.rs"]
pub(in crate::local) mod install;

/// The Verdict document of one checked release.
pub(in crate::local) fn verdict_document(
    release: nacre_store::Release,
    valid: bool,
    detail: &str,
) -> std::result::Result<Vec<u8>, Code> {
    super::codec::encode_document(
        &super::daemon::object([
            ("at", super::branch::at_value(release.into())),
            ("valid", Value::Bool(valid)),
            ("detail", Value::String(detail.into())),
        ]),
        "Verdict",
    )
}

#[derive(Clone, Copy)]
pub(crate) struct Access<'a> {
    pub principal: &'a str,
    pub operation: &'static str,
    pub job: Option<Hash>,
    pub net: Net,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Layout {
    pub profile: Profile,
    pub format: u16,
}

/// The job owner restores this record from its trusted storage. A request
/// never supplies a snapshot, model ID, or lineage revision as authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Binding {
    pub principal: Box<str>,
    pub operation: &'static str,
    pub job: Option<Hash>,
    pub net: Net,
    pub genesis: Hash,
    pub snapshot: BranchSnapshot,
    pub release: Release,
    pub layout: Layout,
}

impl Binding {
    fn authorize(&self, access: Access<'_>) -> Result<()> {
        if self.principal.as_ref() != access.principal
            || self.operation != access.operation
            || self.job != access.job
            || self.net != access.net
        {
            return Err(Code::PermissionDenied);
        }
        Ok(())
    }

    pub(crate) fn revalidate<'a, S: CatalogSource, D: Clone>(
        &self,
        node: &'a Coordinator<S, D>,
        access: Access<'_>,
    ) -> Result<ReadPin<'a, D>> {
        self.authorize(access)?;
        let pin = node
            .read_on(self.snapshot, Select::At(self.release.into()))
            .map_err(|error| match error {
                Failure::WrongBranch => Code::StaleReference,
                error => read_code(error),
            })?;
        if pin.genesis().hash() != self.genesis || pin.release() != self.release {
            return Err(Code::StaleReference);
        }
        Ok(pin)
    }
}

/// Caller allowances for local reads of a version already verified by the
/// store owner. Metadata is the canonical manifest extent. Reads and bytes
/// count logical fields, including synthesized zeros. Memory covers the live
/// source binding and field buffer; the owner accounts for its model cache.
pub(crate) struct Allowance {
    pub metadata: u64,
    pub reads: u64,
    pub bytes: u64,
    pub memory: u64,
}

pub(crate) struct Pool {
    active: Arc<AtomicU64>,
    max_pins: u64,
    host: Arc<Budget>,
}

struct Slot(Arc<AtomicU64>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Held {
    binding: Binding,
    version: Arc<PinnedVersion>,
    binding_bytes: u64,
    host: Arc<Budget>,
    _memory: Reservation,
    _slot: Slot,
}

/// Clones share both the store pin and its reservations. A detached job can
/// let its current readers drain while its publication fails revalidation.
#[derive(Clone)]
pub(crate) struct Source(Arc<Held>);

impl PartialEq for Source {
    fn eq(&self, other: &Self) -> bool {
        self.binding() == other.binding()
    }
}

impl Eq for Source {}

impl Pool {
    pub(crate) fn new(host: Budget, max_pins: u64) -> Self {
        Self {
            active: Arc::default(),
            max_pins,
            host: Arc::new(host),
        }
    }

    /// The trusted model owner supplies an indexed lookup of resident store
    /// pins. Cold verification and its allowance remain with that owner.
    pub(crate) fn resolve<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        select: Select,
        access: Access<'_>,
        expected: Option<Layout>,
        allowance: &mut Allowance,
        lookup: impl FnOnce(&Release) -> Result<Option<Arc<PinnedVersion>>>,
    ) -> Result<Source> {
        let pin = node.read(select).map_err(read_code)?;
        let head = pin.snapshot().head;
        if (head.network, head.fork) != (access.net.network_id(), access.net.fork_id()) {
            return Err(Code::WrongBranch);
        }
        self.hold(&pin, access, expected, allowance, lookup)
    }

    pub(crate) fn resume<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        saved: &Binding,
        access: Access<'_>,
        allowance: &mut Allowance,
        lookup: impl FnOnce(&Release) -> Result<Option<Arc<PinnedVersion>>>,
    ) -> Result<Source> {
        let pin = saved.revalidate(node, access)?;
        self.hold(&pin, access, Some(saved.layout), allowance, lookup)
    }

    fn hold<D>(
        &self,
        pin: &ReadPin<'_, D>,
        access: Access<'_>,
        expected: Option<Layout>,
        allowance: &mut Allowance,
        lookup: impl FnOnce(&Release) -> Result<Option<Arc<PinnedVersion>>>,
    ) -> Result<Source> {
        let binding_bytes = binding_bytes(access.principal.len())?;
        if binding_bytes > allowance.memory {
            return Err(Code::LimitExceeded);
        }
        self.active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                (active < self.max_pins).then(|| active + 1)
            })
            .map_err(|_| Code::LimitExceeded)?;
        let slot = Slot(Arc::clone(&self.active));
        let release = pin.release();
        let version = lookup(&release)?.ok_or(Code::MissingData)?;
        let manifest = version.manifest();
        if *version.release() != release || manifest.model_hash() != release.point.model {
            return Err(Code::Unverified);
        }
        let layout = Layout {
            profile: manifest.config().profile,
            format: manifest.format(),
        };
        if expected.is_some_and(|expected| expected != layout) {
            return Err(Code::Unverified);
        }
        let metadata =
            u64::try_from(manifest.stats().encoded_bytes).map_err(|_| Code::LimitExceeded)?;
        let remaining = allowance
            .metadata
            .checked_sub(metadata)
            .ok_or(Code::LimitExceeded)?;
        let mut memory = reserve(&self.host, binding_bytes)?;
        // Retaining a read pin does not occupy a worker while the caller waits.
        let memory = memory.split(binding_bytes, 0);
        allowance.metadata = remaining;
        Ok(Source(Arc::new(Held {
            binding: Binding {
                principal: access.principal.into(),
                operation: access.operation,
                job: access.job,
                net: access.net,
                genesis: pin.genesis().hash(),
                snapshot: pin.snapshot(),
                release,
                layout,
            },
            version,
            binding_bytes,
            host: Arc::clone(&self.host),
            _memory: memory,
            _slot: slot,
        })))
    }
}

fn reserve(host: &Budget, bytes: u64) -> Result<Reservation> {
    let granted = host.try_reserve_with_status(&Request {
        fixed_bytes: bytes,
        setup_bytes: 0,
        workers: NonZeroUsize::MIN,
        max_buffers: 0,
        bytes_per_buffer: 0,
    });
    granted
        .map_err(|_| Code::Unavailable)?
        .map_err(|why| match why {
            io::ErrorKind::OutOfMemory => Code::LimitExceeded,
            _ => Code::Busy,
        })
}

impl Source {
    pub(crate) fn read_chunk<T>(
        &self,
        access: Access<'_>,
        (tensor, chunk): (usize, usize),
        allowance: &mut Allowance,
        read: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        self.binding().authorize(access)?;
        let version = &self.0.version;
        let tensor = version
            .manifest()
            .tensors()
            .get(tensor)
            .ok_or(Code::NotFound)?;
        let digest = *tensor.chunks().get(chunk).ok_or(Code::NotFound)?;
        let count = tensor
            .geometry()
            .chunk_elements(chunk)
            .map_err(store_code)?;
        let bytes = field_bytes(count)?;
        let resident = self
            .0
            .binding_bytes
            .checked_add(bytes)
            .ok_or(Code::LimitExceeded)?;
        if resident > allowance.memory {
            return Err(Code::LimitExceeded);
        }
        let reads = allowance.reads.checked_sub(1).ok_or(Code::LimitExceeded)?;
        let remaining = allowance
            .bytes
            .checked_sub(bytes)
            .ok_or(Code::LimitExceeded)?;
        let _memory = reserve(&self.0.host, bytes)?;
        allowance.reads = reads;
        allowance.bytes = remaining;
        let field = version
            .store()
            .read_field(digest, count)
            .map_err(store_code)?;
        read(&field)
    }
    pub(crate) fn binding(&self) -> &Binding {
        &self.0.binding
    }

    /// Check again while publication is serialized with branch updates. The
    /// callback may use this checked pin to publish through the existing job API.
    pub(crate) fn publish<T, S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        access: Access<'_>,
        publish: impl FnOnce(&ReadPin<'_, D>) -> Result<T>,
    ) -> Result<T> {
        publish(&self.binding().revalidate(node, access)?)
    }
}

fn binding_bytes(principal_bytes: usize) -> Result<u64> {
    let principal_bytes = u64::try_from(principal_bytes).map_err(|_| Code::LimitExceeded)?;
    // The Arc allocation includes the data and two reference counts.
    let fixed = (size_of::<Held>() + 2 * size_of::<usize>()) as u64;
    fixed
        .checked_add(principal_bytes)
        .ok_or(Code::LimitExceeded)
}

fn field_bytes(elements: usize) -> Result<u64> {
    if !(1..=nacre_store::CHUNK_ELEMENTS).contains(&elements) {
        return Err(Code::InvalidArgument);
    }
    Ok(elements as u64 * size_of::<f32>() as u64)
}

fn read_code(error: Failure) -> Code {
    super::branch::read_code(&error)
}

pub(super) fn store_code(error: nacre_store::Error) -> Code {
    match error {
        nacre_store::Error::Unavailable(_) => Code::MissingData,
        nacre_store::Error::Limit(_) | nacre_store::Error::Allocation(_) => Code::LimitExceeded,
        nacre_store::Error::Io(error) if error.kind() == io::ErrorKind::NotFound => {
            Code::MissingData
        }
        _ => Code::Unverified,
    }
}

fn select(value: &Value) -> Result<Select> {
    let object = value.as_object().ok_or(Code::InvalidArgument)?;
    if object.len() != 1 {
        return Err(Code::InvalidArgument);
    }
    let bad = Code::InvalidArgument;
    let height = |value: &Value| value.as_str().and_then(|n| n.parse().ok()).ok_or(bad);
    if let Some(at) = value.get("at") {
        if at.as_object().ok_or(bad)?.len() != 4 {
            return Err(bad);
        }
        let u32_field = |field| match at.get(field) {
            Some(Value::Integer(number)) => u32::try_from(*number).map_err(|_| bad),
            _ => Err(bad),
        };
        let block_id = at.get("block_id").and_then(Value::as_str).ok_or(bad)?;
        Ok(Select::At(At {
            network: u32_field("network")?,
            fork: u32_field("fork")?,
            height: height(at.get("height").ok_or(bad)?)?,
            block_id: *blake3::Hash::from_hex(block_id)
                .map_err(|_| bad)?
                .as_bytes(),
        }))
    } else if let Some(number) = value.get("height") {
        Ok(Select::Height(height(number)?))
    } else if value.get("head") == Some(&Value::Bool(true)) {
        Ok(Select::Head)
    } else {
        Err(bad)
    }
}

fn info(release: Release) -> Value {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    Value::String(URL_SAFE_NO_PAD.encode(release.encode()))
}

pub(super) mod operation {
    use std::any::Any;

    use super::*;
    use crate::local::{
        admit::{Check, Identity, Policy},
        registry::Start,
        units::WorkHeight,
    };

    type Lookup = dyn Fn(&Release) -> Result<Option<Arc<PinnedVersion>>> + Send;
    type Allow = dyn Fn(Access<'_>) -> Result<Allowance> + Send;

    pub(crate) struct ModelInfo {
        host: Box<dyn Host>,
        pool: Pool,
        lookup: Box<Lookup>,
        allowance: Box<Allow>,
    }

    impl ModelInfo {
        pub(crate) fn new<S, D>(
            node: Coordinator<S, D>,
            pool: Pool,
            lookup: impl Fn(&Release) -> Result<Option<Arc<PinnedVersion>>> + Send + 'static,
            allowance: impl Fn(Access<'_>) -> Result<Allowance> + Send + 'static,
        ) -> Self
        where
            S: CatalogSource + Send + 'static,
            D: Clone + Send + Sync + 'static,
        {
            Self {
                host: Box::new(node),
                pool,
                lookup: Box::new(lookup),
                allowance: Box::new(allowance),
            }
        }

        pub(crate) fn node_mut<S: 'static, D: 'static>(
            &mut self,
        ) -> Result<&mut Coordinator<S, D>> {
            (&mut *self.host as &mut dyn Any)
                .downcast_mut()
                .ok_or(Code::Internal)
        }
    }

    trait Host: Any + Send {
        fn checked_height(&self) -> Result<WorkHeight>;
        fn resolve(&self, owner: &ModelInfo, select: Select, access: Access<'_>) -> Result<Source>;
        fn revalidate(&self, source: &Source, access: Access<'_>) -> Result<()>;
    }

    impl<S: CatalogSource + Send + 'static, D: Clone + Send + Sync + 'static> Host
        for Coordinator<S, D>
    {
        fn checked_height(&self) -> Result<WorkHeight> {
            Ok(WorkHeight::new(
                self.read(Select::Height(0))
                    .map_err(read_code)?
                    .snapshot()
                    .head
                    .height,
            ))
        }

        fn resolve(&self, owner: &ModelInfo, select: Select, access: Access<'_>) -> Result<Source> {
            let mut allowance = (owner.allowance)(access)?;
            owner
                .pool
                .resolve(self, select, access, None, &mut allowance, &owner.lookup)
        }

        fn revalidate(&self, source: &Source, access: Access<'_>) -> Result<()> {
            source.publish(self, access, |_| Ok(()))
        }
    }

    fn access<'a>(check: &Check<'a, (), Source>) -> Result<Access<'a>> {
        if check.operation != MODEL_INFO {
            return Err(Code::PermissionDenied);
        }
        let Identity::Scoped { invoking, .. } = check.identity else {
            // Contributor jobs reopen their saved binding instead of
            // starting another immediate read with a mutable selector.
            return Err(Code::PermissionDenied);
        };
        Ok(Access {
            principal: invoking.principal,
            operation: check.operation,
            job: None,
            net: check.net,
        })
    }

    impl Policy for ModelInfo {
        type Intent = Source;
        type HumanReview = ();

        fn height(&self) -> Result<WorkHeight> {
            self.host.checked_height()
        }

        fn read(&self, check: &Check<'_, (), Source>) -> Result<Source> {
            let access = access(check)?;
            let selector = select(check.input.get("source").ok_or(Code::InvalidArgument)?)?;
            self.host.resolve(self, selector, access)
        }

        fn read_live(&self, check: &Check<'_, (), Source>, source: &Source) -> Result<()> {
            self.host.revalidate(source, access(check)?)
        }
    }

    pub(in crate::local) fn execute(start: Start<'_>) -> Result<Value> {
        // Admission has just rechecked the source under the same lock.
        let (_, source, _) = start.into_owner::<ModelInfo, Source>()?;
        Ok(info(source.binding().release))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        env::current_exe,
        fs::{self, File},
        path::{Path, PathBuf},
        process::Command,
        sync::OnceLock,
    };

    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nacre_codec::Network;
    use nacre_exam::{Fixture, ObjectKey};
    use nacre_host::Capacity;
    use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
    use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};
    use nacre_store::{CHUNK_ELEMENTS, Chunk, Geometry, Manifest, Store};
    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::local::{codec::OperationCodec, registry};

    pub(super) struct Scratch(pub(super) PathBuf);

    impl Scratch {
        pub(super) fn new() -> Self {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            #[cfg(unix)]
            let parent = std::env::temp_dir().canonicalize().unwrap();
            // A canonical Windows path is verbatim (`\\?\`), which no approved
            // root spelling accepts; the native temporary spelling is one.
            #[cfg(windows)]
            let parent = std::env::temp_dir();
            let path = parent.join(format!("nacre-source-{:032x}", u128::from_le_bytes(random)));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[derive(Clone)]
    pub(super) struct Catalog(pub(super) Arc<AtomicU64>);

    impl CatalogSource for Catalog {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(objects().get(key.kind.name(), &key.id).map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
        }
    }

    type Node = Coordinator<Catalog, Fixture>;

    fn repository() -> &'static Path {
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
    }

    fn objects() -> &'static TraceFile {
        static OBJECTS: OnceLock<TraceFile> = OnceLock::new();
        OBJECTS.get_or_init(|| fixture_genesis_objects(repository()).unwrap())
    }

    pub(super) fn node(path: &Path, catalog: Catalog) -> Node {
        let table = ParameterTable::private_tiny()
            .with_values(&[(6, "InitialWork", 1)])
            .unwrap();
        let objects = objects();
        let object = |kind, summary| {
            let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
            objects.get(kind, &id).unwrap().wire()
        };
        let pool =
            PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap();
        let bundle = GenesisBundle::build(
            Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            1_800_000_000_000,
            Profile::NacreTiny,
            &live_documents(repository()).unwrap(),
            &table,
            pool,
        )
        .unwrap();
        Coordinator::fixture(path, &bundle.genesis, &table, catalog, vec![]).unwrap()
    }

    pub(super) fn pool(pins: u64, memory: u64) -> Pool {
        pool_with_workers(pins, memory, NonZeroUsize::MIN)
    }

    fn pool_with_workers(pins: u64, memory: u64, parallelism: NonZeroUsize) -> Pool {
        Pool::new(
            Budget::new(move || {
                Ok(Capacity {
                    parallelism,
                    available_bytes: memory,
                    byte_limit: memory,
                })
            }),
            pins,
        )
    }

    pub(super) fn allowance() -> Allowance {
        Allowance {
            metadata: u64::MAX,
            reads: u64::MAX,
            bytes: u64::MAX,
            memory: u64::MAX,
        }
    }

    pub(super) fn pinned(store: &Store, release: Release) -> Arc<PinnedVersion> {
        Arc::new(store.pin(&release, |_| Ok(())).unwrap())
    }

    fn error<T>(result: Result<T>, expected: Code) {
        assert_eq!(result.err(), Some(expected));
    }

    fn selectors(release: Release) {
        let codec = OperationCodec::new(MODEL_INFO).unwrap();
        for (request, wanted) in [
            (r#"{"source":{"head":true}}"#, Select::Head),
            (r#"{"source":{"height":"0"}}"#, Select::Height(0)),
        ] {
            let input = codec.decode_request(request.as_bytes()).unwrap();
            assert_eq!(select(input.get("source").unwrap()), Ok(wanted));
        }
        let at = At::from(release);
        let request = format!(
            r#"{{"source":{{"at":{{"network":{},"fork":{},"height":"{}","block_id":"{}"}}}}}}"#,
            at.network,
            at.fork,
            at.height,
            blake3::Hash::from_bytes(at.block_id).to_hex(),
        );
        let input = codec.decode_request(request.as_bytes()).unwrap();
        assert_eq!(select(input.get("source").unwrap()), Ok(Select::At(at)));
        for request in [
            br#"{"source":{}}"#.as_slice(),
            br#"{"source":{"head":true,"height":"0"}}"#,
            br#"{"source":{"head":false}}"#,
            br#"{"source":{"provisional":"group-model"}}"#,
        ] {
            assert_eq!(codec.decode_request(request), Err(Code::InvalidArgument));
        }
        assert_eq!(
            select(&Value::Object(Default::default())),
            Err(Code::InvalidArgument)
        );
        assert_eq!(
            select(&Value::Object(
                [
                    ("head".into(), Value::Bool(true)),
                    ("height".into(), Value::String("0".into())),
                ]
                .into()
            )),
            Err(Code::InvalidArgument)
        );

        let raw = release.encode();
        let mut extended = raw.to_vec();
        extended.push(0);
        for bytes in [&raw[..81], &raw[..], &extended] {
            let value = Value::String(URL_SAFE_NO_PAD.encode(bytes));
            assert_eq!(Release::decode(bytes).is_ok(), bytes.len() == 82);
            assert_eq!(codec.encode_result(&value).is_ok(), bytes.len() == 82);
        }
        let expected = format!(r#"{{"ok":true,"data":"{}"}}"#, URL_SAFE_NO_PAD.encode(raw));
        assert_eq!(
            codec.encode_result(&info(release)).unwrap(),
            expected.as_bytes()
        );
        assert!(registry::has_owner(MODEL_INFO));
    }

    fn geometry() {
        for size in [CHUNK_ELEMENTS - 1, CHUNK_ELEMENTS, CHUNK_ELEMENTS + 1] {
            let geometry = Geometry::linear(&[size]).unwrap();
            let count = size.div_ceil(CHUNK_ELEMENTS);
            assert_eq!(geometry.chunk_count(), count);
            assert_eq!(
                geometry.chunk_elements(count - 1).unwrap(),
                (size - 1) % CHUNK_ELEMENTS + 1
            );
            assert!(geometry.chunk_elements(count).is_err());
            let bytes = 1.0f32.to_le_bytes().repeat(size);
            assert_eq!(Chunk::new(bytes).is_ok(), size <= CHUNK_ELEMENTS);
            assert_eq!(field_bytes(size).is_ok(), size <= CHUNK_ELEMENTS);

            // The production checked geometry calculates the large extent
            // without allocating a tensor or a table of chunk references.
            let large = Geometry::linear(&[size, CHUNK_ELEMENTS]).unwrap();
            assert_eq!(large.chunk_count(), size);
            assert_eq!(large.chunk_elements(size - 1).unwrap(), CHUNK_ELEMENTS);
            assert!(large.chunk_elements(size).is_err());
        }
        assert!(Geometry::linear(&[0]).is_err());
        assert_eq!(field_bytes(0), Err(Code::InvalidArgument));
        assert_eq!(field_bytes(1), Ok(4));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(binding_bytes(usize::MAX), Err(Code::LimitExceeded));
    }

    fn budgets(node: &Node, access: Access<'_>, model: &Arc<PinnedVersion>) {
        let version = || Ok(Some(Arc::clone(model)));
        let manifest = model.manifest();
        let meta = manifest.encode().unwrap().len() as u64;
        let binding = (size_of::<Held>() + 2 * size_of::<usize>() + access.principal.len()) as u64;
        let shape = manifest.tensors()[0].shape();
        let width = 4 * shape.iter().product::<usize>().min(CHUNK_ELEMENTS) as u64;
        let read = |field: &[u8]| {
            assert_eq!(field.len() as u64, width);
            assert!(field.iter().all(|&byte| byte == 0));
            Ok(field.len())
        };

        // Each dimension is varied independently at C-1 / C / C+1.
        for delta in [-1, 0, 1] {
            let open = pool(1, u64::MAX);
            for (metadata, memory) in [
                (meta.checked_add_signed(delta).unwrap(), u64::MAX),
                (u64::MAX, binding.checked_add_signed(delta).unwrap()),
            ] {
                let mut limits = Allowance {
                    metadata,
                    memory,
                    ..allowance()
                };
                let result =
                    open.resolve(node, Select::Height(0), access, None, &mut limits, |_| {
                        version()
                    });
                if delta < 0 {
                    error(result, Code::LimitExceeded);
                    assert_eq!(limits.metadata, metadata);
                    assert_eq!(open.active.load(Ordering::Relaxed), 0);
                } else {
                    assert_eq!(result.unwrap().binding().release, *model.release());
                    assert_eq!(limits.metadata, metadata - meta);
                }
            }

            let memory = (binding + width).checked_add_signed(delta).unwrap();
            let shared = open
                .resolve(
                    node,
                    Select::Height(0),
                    access,
                    None,
                    &mut allowance(),
                    |_| version(),
                )
                .unwrap();
            for (reads, bytes, memory) in [
                (1u64.checked_add_signed(delta).unwrap(), u64::MAX, u64::MAX),
                (u64::MAX, width.checked_add_signed(delta).unwrap(), u64::MAX),
                (u64::MAX, u64::MAX, memory),
            ] {
                let mut limits = Allowance {
                    reads,
                    bytes,
                    memory,
                    ..allowance()
                };
                let result = shared.read_chunk(access, (0, 0), &mut limits, read);
                if delta < 0 {
                    error(result, Code::LimitExceeded);
                    assert_eq!((limits.reads, limits.bytes), (reads, bytes));
                } else {
                    assert_eq!(result, Ok(width as usize));
                    assert_eq!((limits.reads, limits.bytes), (reads - 1, bytes - width));
                }
            }

            let constrained = pool(3, memory);
            let held = constrained
                .resolve(
                    node,
                    Select::Height(0),
                    access,
                    None,
                    &mut allowance(),
                    |_| version(),
                )
                .unwrap();
            let result = held.read_chunk(access, (0, 0), &mut allowance(), read);
            if delta < 0 {
                error(result, Code::LimitExceeded);
            } else {
                assert_eq!(result, Ok(width as usize));
            }
        }

        for slots in [1, 2, 3] {
            let pool = pool(slots, u64::MAX);
            let first = pool
                .resolve(
                    node,
                    Select::Height(0),
                    access,
                    None,
                    &mut allowance(),
                    |_| version(),
                )
                .unwrap();
            let draining = first.clone();
            drop(first);
            let second = pool.resolve(
                node,
                Select::Height(0),
                access,
                None,
                &mut allowance(),
                |_| version(),
            );
            if slots == 1 {
                error(second, Code::LimitExceeded);
            } else {
                assert!(second.is_ok());
            }
            drop(draining);
            assert!(
                pool.resolve(
                    node,
                    Select::Height(0),
                    access,
                    None,
                    &mut allowance(),
                    |_| version()
                )
                .is_ok()
            );
        }

        let empty = pool(0, u64::MAX);
        error(
            empty.resolve(
                node,
                Select::Height(0),
                access,
                None,
                &mut allowance(),
                |_| panic!("pin lookup without a slot"),
            ),
            Code::LimitExceeded,
        );
        let concurrent = pool_with_workers(1, binding + width, NonZeroUsize::new(2).unwrap());
        let held = concurrent
            .resolve(
                node,
                Select::Height(0),
                access,
                None,
                &mut allowance(),
                |_| version(),
            )
            .unwrap();
        std::thread::scope(|scope| {
            let (entered, reading) = std::sync::mpsc::channel();
            let (release, drain) = std::sync::mpsc::channel();
            let other = held.clone();
            let reader = scope.spawn(move || {
                other.read_chunk(access, (0, 0), &mut allowance(), |field| {
                    entered.send(()).unwrap();
                    drain.recv().unwrap();
                    read(field)
                })
            });
            reading.recv().unwrap();
            let result = held.read_chunk(access, (0, 0), &mut allowance(), read);
            release.send(()).unwrap();
            assert_eq!(reader.join().unwrap(), Ok(width as usize));
            error(result, Code::LimitExceeded);
        });
        assert_eq!(
            held.read_chunk(access, (0, 0), &mut allowance(), read),
            Ok(width as usize)
        );

        let pool = pool(1, u64::MAX);
        let held = pool
            .resolve(
                node,
                Select::Height(0),
                access,
                None,
                &mut allowance(),
                |_| version(),
            )
            .unwrap();
        for count in [2, 5] {
            let mut limits = Allowance {
                reads: count,
                bytes: count * width,
                ..allowance()
            };
            for _ in 0..count {
                assert_eq!(
                    held.read_chunk(access, (0, 0), &mut limits, read),
                    Ok(width as usize)
                );
            }
            error(
                held.read_chunk(access, (0, 0), &mut limits, read),
                Code::LimitExceeded,
            );
            assert_eq!((limits.reads, limits.bytes), (0, 0));
        }
        let mut limits = allowance();
        error(
            held.read_chunk(access, (0, 0), &mut limits, |_| {
                Err::<(), _>(Code::Cancelled)
            }),
            Code::Cancelled,
        );
        assert_eq!(
            (limits.reads, limits.bytes),
            (u64::MAX - 1, u64::MAX - width)
        );
    }

    fn last_record(journal: &Path) -> PathBuf {
        fs::read_dir(journal)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_stem()
                    .and_then(|stem| stem.to_str())
                    .is_some_and(|stem| stem.parse::<u64>().is_ok())
            })
            .max()
            .unwrap()
    }

    const RESTART_ROOT: &str = "NACRE_TEST_RELEASE_RESTART_ROOT";
    const JOB_OPERATION: &str = "work/regions";

    #[derive(Serialize, Deserialize)]
    #[serde(remote = "At")]
    struct SavedAt {
        network: u32,
        fork: u32,
        height: u64,
        block_id: Hash,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(remote = "BranchSnapshot")]
    struct SavedSnapshot {
        #[serde(with = "SavedAt")]
        head: At,
        split_id: Hash,
        revision: u64,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(remote = "Profile")]
    enum SavedProfile {
        Nacre,
        NacreTiny,
    }

    // The fixture job owner saves every field needed by resume.
    #[derive(Serialize, Deserialize)]
    struct SavedBinding {
        principal: Box<str>,
        operation: String,
        job: Option<Hash>,
        net: (u32, u32),
        genesis: Hash,
        #[serde(with = "SavedSnapshot")]
        snapshot: BranchSnapshot,
        release: Vec<u8>,
        #[serde(with = "SavedProfile")]
        profile: Profile,
        format: u16,
    }

    impl SavedBinding {
        fn save(path: &Path, binding: &Binding) {
            let record = Self {
                principal: binding.principal.clone(),
                operation: binding.operation.into(),
                job: binding.job,
                net: (binding.net.network_id(), binding.net.fork_id()),
                genesis: binding.genesis,
                snapshot: binding.snapshot,
                release: binding.release.encode().to_vec(),
                profile: binding.layout.profile,
                format: binding.layout.format,
            };
            let file = File::create_new(path).unwrap();
            serde_json::to_writer(&file, &record).unwrap();
            file.sync_all().unwrap();
        }

        fn restore(path: &Path) -> Binding {
            let record: Self = serde_json::from_reader(File::open(path).unwrap()).unwrap();
            assert_eq!(record.operation, JOB_OPERATION);
            Binding {
                principal: record.principal,
                operation: JOB_OPERATION,
                job: record.job,
                net: Net::new(record.net.0, record.net.1).unwrap(),
                genesis: record.genesis,
                snapshot: record.snapshot,
                release: Release::decode(&record.release).unwrap(),
                layout: Layout {
                    profile: record.profile,
                    format: record.format,
                },
            }
        }
    }

    fn restart_access() -> Access<'static> {
        Access {
            principal: "alice",
            operation: JOB_OPERATION,
            job: Some([7; 32]),
            net: Net::new(u32::from_le_bytes(*b"NT1\0"), 0).unwrap(),
        }
    }

    #[test]
    fn pilot_release_owner_restart() {
        let scratch = Scratch::new();
        let path = scratch.0.join("node");
        {
            let mut node = node(&path, Catalog(Arc::default()));
            let zero = node.read(Select::Head).unwrap().release();
            let first = node.stage_fixture_payment(zero.block_id, [1; 32]).unwrap();
            node.follow([]).unwrap();
            let store = Store::open(path.join("model")).unwrap();
            let source = pool(1, u64::MAX)
                .resolve(
                    &node,
                    Select::Head,
                    restart_access(),
                    None,
                    &mut allowance(),
                    |release| Ok(Some(pinned(&store, *release))),
                )
                .unwrap();
            assert_eq!(source.binding().release.block_id, first);
            SavedBinding::save(&scratch.0.join("job-binding.json"), source.binding());
            node.stage_fixture_payment(first, [1; 32]).unwrap();
            node.follow([]).unwrap();
        }
        let child = current_exe()
            .and_then(|exe| {
                Command::new(exe)
                    .args([
                        "--ignored",
                        "--exact",
                        concat!(module_path!(), "::release_owner_restore_child")
                            .split_once("::")
                            .unwrap()
                            .1,
                    ])
                    .env(RESTART_ROOT, &scratch.0)
                    .output()
            })
            .unwrap();
        let output = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success()
                && output.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "{output}\n{}",
            String::from_utf8_lossy(&child.stderr)
        );
    }

    #[test]
    #[ignore = "launched by pilot_release_owner_restart"]
    fn release_owner_restore_child() {
        let root = PathBuf::from(std::env::var_os(RESTART_ROOT).unwrap());
        let path = root.join("node");
        let saved = SavedBinding::restore(&root.join("job-binding.json"));
        let node = node(&path, Catalog(Arc::default()));
        let store = Store::open(path.join("model")).unwrap();
        let head = node.read(Select::Head).unwrap().release();
        assert_ne!(saved.release, head);
        assert_eq!(saved.release.point.model, head.point.model);

        let pool = pool(1, u64::MAX);
        let access = restart_access();
        error(
            pool.resume(&node, &saved, access, &mut allowance(), |release| {
                assert_eq!(*release, saved.release);
                Ok(Some(pinned(&store, head)))
            }),
            Code::Unverified,
        );
        let source = pool
            .resume(&node, &saved, access, &mut allowance(), |release| {
                assert_eq!(*release, saved.release);
                Ok(Some(pinned(&store, *release)))
            })
            .unwrap();
        assert_eq!(source.binding(), &saved);
        source
            .read_chunk(access, (0, 0), &mut allowance(), |bytes| {
                assert!(!bytes.is_empty());
                assert!(bytes.iter().all(|&byte| byte == 0));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            source.publish(&node, access, |pin| Ok(pin.release())),
            Ok(saved.release)
        );
    }

    #[test]
    fn pilot_local_checked_release() {
        let scratch = Scratch::new();
        let path = scratch.0.join("node");
        let catalog = Catalog(Arc::default());
        let mut node = self::node(&path, catalog.clone());
        let store = Store::open(path.join("model")).unwrap();
        let zero = node.read(Select::Head).unwrap().release();
        assert_eq!(zero.point.height, 0);
        let net = Net::new(zero.network.id(), zero.fork).unwrap();
        let access = Access {
            principal: "alice",
            operation: "work/regions",
            job: Some([7; 32]),
            net,
        };

        selectors(zero);
        geometry();
        let zero_model = pinned(&store, zero);
        budgets(&node, access, &zero_model);

        let pool = pool(4, u64::MAX);
        let pin_zero = pool
            .resolve(
                &node,
                Select::Height(0),
                access,
                None,
                &mut allowance(),
                |_| Ok(Some(Arc::clone(&zero_model))),
            )
            .unwrap();
        assert_eq!(pin_zero.binding().genesis, zero.block_id);
        for other in [
            Access {
                principal: "bob",
                ..access
            },
            Access {
                operation: "work/check-local",
                ..access
            },
            Access {
                job: Some([8; 32]),
                ..access
            },
        ] {
            error(
                pin_zero.publish::<(), _, _>(&node, other, |_| panic!("foreign publication")),
                Code::PermissionDenied,
            );
            error(
                pin_zero
                    .read_chunk::<()>(other, (0, 0), &mut allowance(), |_| panic!("foreign read")),
                Code::PermissionDenied,
            );
        }

        let layout = pin_zero.binding().layout;
        for expected in [
            Layout {
                profile: Profile::Nacre,
                ..layout
            },
            Layout {
                format: 2,
                ..layout
            },
        ] {
            error(
                pool.resolve(
                    &node,
                    Select::Head,
                    access,
                    Some(expected),
                    &mut allowance(),
                    |_| Ok(Some(Arc::clone(&zero_model))),
                ),
                Code::Unverified,
            );
        }
        let missing = Store::open(scratch.0.join("missing")).unwrap();
        error(
            pool.resolve(
                &node,
                Select::Head,
                access,
                None,
                &mut allowance(),
                |release| {
                    missing
                        .pin(release, |_| Ok(()))
                        .map(Arc::new)
                        .map(Some)
                        .map_err(store_code)
                },
            ),
            Code::MissingData,
        );

        // A genuine manifest and valid stored chunks do not authorize a model
        // offered by a group. Use another tiny stored model under a claimed At.
        let provisional = Store::open(scratch.0.join("provisional")).unwrap();
        let changed = &zero_model.manifest().tensors()[0];
        let elements = changed.geometry().chunk_elements(0).unwrap();
        let field = 1.0f32.to_le_bytes().repeat(elements);
        let digest = provisional.put_field(&field).unwrap();
        let offered = Manifest::build(
            zero_model.manifest().config().clone(),
            |spec, geometry, chunk| {
                let elements = geometry.chunk_elements(chunk)?;
                if spec.name == changed.name() && chunk == 0 {
                    Ok(digest)
                } else {
                    nacre_store::zero_hash(elements)
                }
            },
        )
        .unwrap();
        assert_ne!(offered.model_hash(), zero.point.model);
        provisional.put_manifest(&offered).unwrap();
        let mut claimed = zero;
        claimed.point.model = offered.model_hash();
        let offered = pinned(&provisional, claimed);
        error(
            pool.resolve(&node, Select::Head, access, None, &mut allowance(), |_| {
                Ok(Some(offered))
            }),
            Code::Unverified,
        );

        let first = node.stage_fixture_payment(zero.block_id, [1; 32]).unwrap();
        let staged = At {
            height: 1,
            block_id: first,
            ..zero.into()
        };
        error(
            pool.resolve(
                &node,
                Select::At(staged),
                access,
                None,
                &mut allowance(),
                |_| panic!("unchecked model lookup"),
            ),
            Code::WrongBranch,
        );
        error(
            pool.resolve(
                &node,
                Select::Height(1),
                access,
                None,
                &mut allowance(),
                |_| panic!("unchecked height lookup"),
            ),
            Code::NotFound,
        );
        node.follow([]).unwrap();

        // Save the real checked Head extent for a later replay to the same tip.
        let journal = path.join("chain");
        let original_head = fs::read(last_record(&journal)).unwrap();
        assert_eq!(original_head[0], 3);
        let first_release = node.read(Select::Head).unwrap().release();
        assert_eq!(first_release.point.model, zero.point.model);
        assert_ne!(first_release, zero);
        let first_model = pinned(&store, first_release);
        let weak = Arc::downgrade(&first_model);
        let lookups = Cell::new(0);
        let lookup = |release: &Release| {
            lookups.set(lookups.get() + 1);
            Ok([&zero_model, &first_model]
                .into_iter()
                .find(|version| version.release() == release)
                .map(Arc::clone))
        };
        let sibling = node.stage_fixture_payment(zero.block_id, [2; 32]).unwrap();
        for producer in [3, 4, 5] {
            node.stage_fixture_payment(zero.block_id, [producer; 32])
                .unwrap();
        }
        let competing = At {
            fork: staged.fork + 1,
            ..staged
        };
        for at in [
            competing,
            At {
                block_id: sibling,
                ..staged
            },
        ] {
            error(
                pool.resolve(
                    &node,
                    Select::At(at),
                    access,
                    None,
                    &mut allowance(),
                    lookup,
                ),
                Code::WrongBranch,
            );
        }
        assert_eq!(lookups.get(), 0);

        let fetches = catalog.0.load(Ordering::Relaxed);
        for (selector, release) in [
            (Select::Head, first_release),
            (Select::Height(0), zero),
            (Select::Height(1), first_release),
            (Select::At(staged), first_release),
        ] {
            let source = pool
                .resolve(
                    &node,
                    selector,
                    access,
                    Some(layout),
                    &mut allowance(),
                    lookup,
                )
                .unwrap();
            assert_eq!(source.binding().release, release);
        }
        error(
            pool.resolve(
                &node,
                Select::Height(2),
                access,
                None,
                &mut allowance(),
                lookup,
            ),
            Code::NotFound,
        );
        assert_eq!(lookups.get(), 4);
        assert_eq!(catalog.0.load(Ordering::Relaxed), fetches);
        error(
            pool.resolve(&node, Select::Head, access, None, &mut allowance(), |_| {
                Ok(Some(Arc::clone(&zero_model)))
            }),
            Code::Unverified,
        );

        let source = pool
            .resolve(
                &node,
                Select::Head,
                access,
                Some(layout),
                &mut allowance(),
                lookup,
            )
            .unwrap();
        let saved = source.binding().clone();
        let reader = source.clone();
        let appended = node.stage_fixture_payment(first, [1; 32]).unwrap();
        node.follow([]).unwrap();
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, appended);
        let resumed = pool
            .resume(&node, &saved, access, &mut allowance(), lookup)
            .unwrap();
        assert_eq!(resumed.binding(), &saved);
        assert_eq!(
            resumed.publish(&node, access, |pin| Ok(pin.release())),
            Ok(first_release)
        );
        drop(resumed);

        let alternate = node.stage_fixture_payment(sibling, [2; 32]).unwrap();
        let alternate = node.stage_fixture_payment(alternate, [2; 32]).unwrap();
        node.follow([]).unwrap();
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, alternate);
        error(
            source.publish::<(), _, _>(&node, access, |_| panic!("stale publication")),
            Code::StaleReference,
        );
        drop(source);
        drop(first_model);
        assert!(weak.upgrade().is_some());
        assert!(
            reader
                .read_chunk(access, (0, 0), &mut allowance(), |_| Ok(()))
                .is_ok()
        );
        drop(reader);
        assert!(weak.upgrade().is_none());

        // Reopening reconstructs the detach and reattach revisions from the
        // fixture journal even if the current checked tip equals the old one.
        // Records past the commit inventory's end are an uncommitted
        // suffix and a sealed record is bound to its slot, so the saved Head
        // can no longer be appended as a raw copy. The writer publishes the
        // original tip again, which journals the same Head (tag and block ID).
        node.fixture_select(first_release.block_id).unwrap();
        drop(node);
        assert_eq!(
            fs::read(last_record(&journal)).unwrap()[..33],
            original_head[..33]
        );
        let node = self::node(&path, catalog);
        let current = node.read(Select::Head).unwrap().snapshot();
        assert_eq!(current.head, saved.snapshot.head);
        assert_eq!(current.split_id, saved.snapshot.split_id);
        assert_eq!(current.revision, saved.snapshot.revision + 2);
        error(
            pool.resume(&node, &saved, access, &mut allowance(), |_| {
                panic!("obsolete job lookup on restart")
            }),
            Code::StaleReference,
        );

        #[cfg(unix)]
        registered_operation(node, pinned(&store, first_release), net, &scratch.0);
    }

    #[cfg(unix)]
    fn registered_operation(node: Node, version: Arc<PinnedVersion>, net: Net, root: &Path) {
        use crate::local::{
            admit::{Admission, Attempt, Caller, Hosting},
            auth::{Auth, Client, Invoker, Peer},
            grants::POLICY_FILE,
            journal::Journal,
            private,
            roots::Root,
        };

        for directory in ["auth-data", "auth-config"] {
            rustix::fs::mkdir(root.join(directory), rustix::fs::Mode::RWXU).unwrap();
        }
        let path = root.join("auth-data");
        let data = Root::approve_data(path.to_str().unwrap()).unwrap();
        let config = Root::test_approved(&root.join("auth-config"));
        let network = net.network_id();
        let fork = net.fork_id();
        let principal = Invoker {
            principal: "alice",
            client: Client::Cli,
        };
        let necessary = r#"["model/info"]"#;
        private::replace(&config, POLICY_FILE, format!(
            r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{network},"fork":{fork},"operations":{necessary}}}]}}"#,
        ).as_bytes()).unwrap();
        let mut auth = Auth::start(&data, config, net).unwrap();
        auth.set_test_clock(|| 1_000);
        let bootstrap = Auth::read_bootstrap(&data).unwrap();
        let attachment = auth.dispatch(
            "/v1/auth/attach",
            format!(r#"{{"principal":"alice","client":"cli","network":{network},"fork":{fork},"operations":{necessary},"seconds":60}}"#).as_bytes(),
            Peer::test_launcher(principal),
            Some(&bootstrap),
        ).unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&attachment).unwrap();
        let secret = reply["data"]["handle"].as_str().unwrap();
        let expected = *version.release();
        let admission = Admission::new(
            auth,
            Journal::open(&data).unwrap(),
            operation::ModelInfo::new(
                node,
                pool(2, u64::MAX),
                move |release| Ok((release == version.release()).then(|| Arc::clone(&version))),
                |_| Ok(allowance()),
            ),
            Hosting::Standalone,
        );

        let caller = || Caller::Bearer {
            invoking: principal,
            secret,
        };
        let head = br#"{"source":{"head":true}}"#;
        assert_eq!(
            admission.dispatch(caller(), MODEL_INFO, head, Attempt::Read),
            Ok(info(expected))
        );
        error(
            admission.dispatch(
                Caller::Bearer {
                    invoking: Invoker {
                        principal: "bob",
                        ..principal
                    },
                    secret,
                },
                MODEL_INFO,
                head,
                Attempt::Read,
            ),
            Code::PermissionDenied,
        );
        error(
            admission.dispatch(
                caller(),
                MODEL_INFO,
                br#"{"source":{"height":"0"}}"#,
                Attempt::Read,
            ),
            Code::MissingData,
        );

        let permit = admission
            .admit(caller(), MODEL_INFO, head, Attempt::Read)
            .unwrap();
        admission
            .update(|_, policy| {
                let node = policy.node_mut::<Catalog, Fixture>().unwrap();
                node.follow([]).unwrap();
                assert_ne!(node.read(Select::Head).unwrap().release(), expected);
            })
            .unwrap();
        error(
            permit.execute::<()>(|_, _, _| panic!("stale operation owner invoked")),
            Code::StaleReference,
        );
    }
}
