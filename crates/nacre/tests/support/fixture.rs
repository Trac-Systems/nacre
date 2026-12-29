//! An isolated, selectable copy of the checked test network fixture inputs.

#[cfg(not(test))]
compile_error!("NT1 fixture history is test-only");

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::OnceLock,
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use nacre_codec::{Decode, Encode, Hash};
use nacre_order::{
    BlockHeader,
    node::{At, Failure, Result, Select},
};
use nacre_replay::{Archive, Record, Stage, Traces, fixture_dir, parse_hash};
use serde::{Deserialize, Serialize};

#[path = "isolated.rs"]
mod isolated;
pub(crate) use isolated::TempTree;

pub(super) fn traces() -> &'static Traces {
    static TRACES: OnceLock<Traces> = OnceLock::new();
    TRACES.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let traces = Traces::load_from(&root, fixture_dir(&root)).expect("checked NT1 traces");
        assert_eq!(traces.archive(), Archive::Current);
        traces
    })
}

pub(super) fn hash_text(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

#[allow(
    dead_code,
    reason = "Used by the production daemon cases and its unit tests."
)]
pub(crate) fn write_node_definition(data: &Path) -> nacre_rules::Genesis {
    let fixture = node_fixture();
    let genesis =
        nacre_rules::Genesis::decode_exact(fixture.get("Genesis", &fixture.tip()).unwrap().wire())
            .unwrap();
    let table = nacre_rules::ParameterTable::private_tiny();
    assert_eq!(genesis.parameters, table.hash());
    atomic_write(&data.join("genesis.nbe"), &genesis.encode_to_vec()).unwrap();
    atomic_write(&data.join("parameters.nbe"), &table.encode_to_vec()).unwrap();
    let objects = data.join("objects");
    create_product_dir(&objects).unwrap();
    for (kind, id) in [("Pool", genesis.pool), ("Suites", genesis.guards)] {
        let record = fixture.get(kind, &id).unwrap();
        fs::write(objects.join(hash_text(id)), record.wire()).unwrap();
    }
    genesis
}

fn node_fixture() -> &'static nacre_replay::TraceFile {
    static SOURCE: OnceLock<nacre_replay::TraceFile> = OnceLock::new();
    SOURCE.get_or_init(|| {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        nacre_replay::fixture_genesis_objects(repo).unwrap()
    })
}

#[allow(
    dead_code,
    reason = "The daemon unit test starts with publisher objects."
)]
pub(crate) fn copy_node_catalog(data: &Path) {
    let objects = data.join("objects");
    for record in node_fixture().records().filter(|record| {
        matches!(
            record.kind(),
            "Blob" | "Source" | "Document" | "Problem" | "Shard"
        )
    }) {
        fs::write(objects.join(hash_text(record.id())), record.wire()).unwrap();
    }
}

#[allow(
    dead_code,
    reason = "Used by the production daemon cases and its unit tests."
)]
pub(crate) fn copy_tokenizer(data: &Path) {
    let source = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer")
        });
    let target = data.join("tokenizer");
    create_product_dir(&target).unwrap();
    for pin in nacre_text::ARTIFACTS {
        fs::copy(source.join(pin.name), target.join(pin.name)).unwrap();
    }
}

/// A directory the product opens as one of its data children. Windows opens
/// those only with a protected owner-only DACL, which a plain `create_dir`
/// below a private parent does not have.
fn create_product_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    return fs::create_dir(path);
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};

        let parent = Directory::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        let name = Name::native(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)?;
        parent.create_private_child(&name).map(drop)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    trace: String,
    height: u64,
    block: String,
}

pub(super) struct History {
    dir: PathBuf,
}

impl History {
    #[allow(
        dead_code,
        reason = "The daemon child creates the history for the interface runner."
    )]
    pub(super) fn create(dir: &Path) -> Result<Self> {
        fs::create_dir(dir)?;
        fs::create_dir(dir.join("objects"))?;
        let history = Self { dir: dir.into() };
        history.install(Stage::Genesis, 0)?;
        history.publish(Stage::Genesis, 0)?;
        Ok(history)
    }

    pub(super) fn reopen(dir: &Path) -> Result<Self> {
        let history = Self { dir: dir.into() };
        history.selection()?;
        Ok(history)
    }

    fn selection(&self) -> Result<(Stage, At)> {
        let mut bytes = Vec::new();
        File::open(self.dir.join("selected.json"))?
            .take(257)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 256 {
            return Err(Failure::Unverified);
        }
        let selected: Selection =
            serde_json::from_slice(&bytes).map_err(|_| Failure::Unverified)?;
        let stage = Stage::ALL
            .into_iter()
            .find(|stage| stage.filename() == selected.trace)
            .ok_or(Failure::Unverified)?;
        let head = point(stage, selected.height).map_err(|_| Failure::Unverified)?;
        if hash_text(head.block_id) != selected.block {
            return Err(Failure::Unverified);
        }
        Ok((stage, head))
    }

    fn selection_lock(&self) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join("selection.lock"))
    }

    /// Keep publication out of the admission check and its durable commit.
    #[allow(dead_code)] // Only the daemon driver uses this end of the lock.
    pub(super) fn lock_for_admission(&self) -> io::Result<File> {
        let lock = self.selection_lock()?;
        lock.lock_shared()?;
        Ok(lock)
    }

    /// Check the full requested prefix before returning its exact point.
    pub(super) fn read(&self, source: Select) -> Result<At> {
        let (stage, head) = self.selection()?;
        let height = match source {
            Select::Head => head.height,
            Select::Height(height) => height,
            Select::At(at) => at.height,
        };
        if height > head.height {
            return Err(match source {
                Select::At(_) => Failure::WrongBranch,
                _ => Failure::NotFound,
            });
        }
        let at = point(stage, height)?;
        if matches!(source, Select::At(expected) if at != expected) {
            return Err(Failure::WrongBranch);
        }
        self.visit(stage, height, check)?;
        Ok(at)
    }

    /// Copy the known exact bytes without changing selection. Install can also
    /// restore a deliberately withheld input.
    pub(super) fn install(&self, stage: Stage, height: u64) -> Result<()> {
        let lock = self.selection_lock()?;
        lock.lock()?;
        self.visit(stage, height, |file, record| {
            atomic_write(file, record.wire()).map_err(Failure::Io)
        })
    }

    /// Select only a prefix whose retained inputs match the checked traces.
    pub(super) fn publish(&self, stage: Stage, height: u64) -> Result<At> {
        let lock = self.selection_lock()?;
        lock.lock()?;
        let head = point(stage, height)?;
        self.visit(stage, height, check)?;
        let selection = Selection {
            trace: stage.filename().into(),
            height,
            block: hash_text(head.block_id),
        };
        let bytes = serde_json::to_vec(&selection).expect("selection is encodable");
        atomic_write(&self.dir.join("selected.json"), &bytes)?;
        Ok(head)
    }

    pub(super) fn object_path(&self, kind: &str, id: Hash) -> PathBuf {
        self.dir
            .join("objects")
            .join(format!("{kind}-{}", hash_text(id)))
    }

    fn visit(
        &self,
        stage: Stage,
        height: u64,
        mut use_record: impl FnMut(&Path, &Record) -> Result<()>,
    ) -> Result<()> {
        let checked = traces();
        if height > checked.height(stage) {
            return Err(Failure::NotFound);
        }
        let mut visit = |kind, id| {
            let record = checked
                .get(stage, kind, &id)
                .map_err(|_| Failure::Unverified)?;
            use_record(&self.object_path(kind, id), record)
        };
        visit("Genesis", checked.file(Stage::Genesis).tip())?;
        for h in 1..=height {
            let block = checked.block(stage, h).map_err(|_| Failure::Unverified)?;
            visit("BlockHeader", block.id)?;
            visit("BlockBody", block.body)?;
            for payload in block.summary["inputs"]["payloads"]
                .as_array()
                .ok_or(Failure::Unverified)?
            {
                let id = payload
                    .as_str()
                    .and_then(|text| parse_hash(text).ok())
                    .ok_or(Failure::Unverified)?;
                visit("EditPayload", id)?;
            }
        }
        Ok(())
    }
}

fn point(stage: Stage, height: u64) -> Result<At> {
    let checked = traces();
    if height == 0 {
        let genesis = checked.genesis().map_err(|_| Failure::Unverified)?;
        return Ok(At {
            network: genesis.network.id(),
            fork: 0,
            height,
            block_id: genesis.hash(),
        });
    }
    let block = checked
        .block(stage, height)
        .map_err(|_| Failure::NotFound)?;
    let wire = checked
        .get(stage, "BlockHeader", &block.id)
        .map_err(|_| Failure::Unverified)?;
    let header = BlockHeader::decode_exact(wire.wire())?;
    Ok(At {
        network: header.network,
        fork: header.fork,
        height,
        block_id: block.id,
    })
}

fn check(file: &Path, record: &Record) -> Result<()> {
    let mut bytes = Vec::new();
    File::open(file)
        .and_then(|file| {
            file.take(record.wire().len() as u64 + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Failure::MissingData
            } else {
                Failure::Io(error)
            }
        })?;
    if bytes != record.wire() {
        return Err(Failure::Unverified);
    }
    Ok(())
}

pub(super) fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("next");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    // A Windows file inherits the owner-only entry of its private directory.
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    replace(&temporary, path)?;
    sync_parent(path)
}

#[cfg(unix)]
fn replace(temporary: &Path, path: &Path) -> io::Result<()> {
    fs::rename(temporary, path)
}

/// A product reader opens without FILE_SHARE_DELETE for its short check, so
/// a rename over that name can meet a sharing violation. Retry briefly.
#[cfg(windows)]
fn replace(temporary: &Path, path: &Path) -> io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match fs::rename(temporary, path) {
            // ERROR_ACCESS_DENIED or ERROR_SHARING_VIOLATION.
            Err(error)
                if matches!(error.raw_os_error(), Some(5 | 32))
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> {
    File::open(path.parent().expect("fixture file has parent"))?.sync_all()
}

/// `std` cannot flush a directory on Windows. No case cuts power between
/// the rename and a later read, so the fixture only needs the rename.
#[cfg(windows)]
fn sync_parent(_: &Path) -> io::Result<()> {
    Ok(())
}
