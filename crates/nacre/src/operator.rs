//! Offline operator commands and the private handoff between invocations.
//!
//! The parent of `--objects` is the launcher-approved data root. That root
//! contains separate private children for the objects workspace, the cleared
//! inventory, the tokenizer and the input definition. `--inventory`, `--tokenizer` and
//! `--definition` select those children by relative name. `--report` names
//! the specification with its appended catalog report under `objects/built`.
//!
//! The clearance has an independently supplied `inventory.json`, the pinned
//! `base-spec.md`, the published `generations`, the private `custodian`
//! and the typed input `objects`. The definition has `definition.json`,
//! canonical expected preimages under `pins` and raw inputs under `raw`.
//! JSON descriptors and receipts use the private `{version,data}` wrapper.
//! Each publication publishes its synced `complete` digest last.
//!
//! Genesis checking selects `operator-stages/<definition>` under the approved
//! `--data` root. Each of its two replicas owns its raw inputs, tokenizer, catalog
//! and genesis journal. The retained definition pins are shared expectations
//! against which both archives are checked.

#[cfg(not(test))]
use std::{ffi::OsString, path::Path};

#[cfg(not(test))]
use crate::failure::Failure;

#[cfg(not(test))]
enum Command<'a> {
    Import {
        inventory: &'a str,
        objects: &'a Path,
        tokenizer: &'a str,
    },
    Build {
        objects: &'a Path,
        report: &'a str,
        /// 0, or 3 for the text founding base (`--policy 3`).
        policy: u16,
    },
    Stage {
        definition: &'a str,
        objects: &'a Path,
        tokenizer: &'a str,
    },
    Check {
        definition: &'a str,
        data: &'a Path,
    },
}

#[cfg(not(test))]
fn member(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && !value.ends_with('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(not(test))]
fn parse<'a, const N: usize>(
    args: &'a [OsString],
    names: [&str; N],
) -> Result<[&'a str; N], Failure> {
    let mut values = [None; N];
    for [name, value] in crate::options(args)? {
        let index = names
            .iter()
            .position(|&expected| name == expected)
            .ok_or(Failure::Usage("Unknown operator option."))?;
        let text = value
            .to_str()
            .ok_or(Failure::Usage("Expected a UTF-8 operator option value."))?;
        if values[index].replace(text).is_some() {
            return Err(Failure::Usage("Repeated operator option."));
        }
        if match names[index] {
            "--objects" | "--data" => !Path::new(text).is_absolute(),
            _ => !member(text),
        } {
            return Err(Failure::Usage(
                "Expected an approved absolute path or a relative member.",
            ));
        }
    }
    if values.iter().any(Option::is_none) {
        return Err(Failure::Usage("Missing operator option."));
    }
    Ok(values.map(|value| value.expect("all options supplied")))
}

#[cfg(not(test))]
pub(crate) fn run(args: &[OsString]) -> Result<String, Failure> {
    let command = match args[0].to_str() {
        Some("import") => {
            let [inventory, objects, tokenizer] =
                parse(&args[1..], ["--inventory", "--objects", "--tokenizer"])?;
            Command::Import {
                inventory,
                objects: Path::new(objects),
                tokenizer,
            }
        }
        Some("build") => {
            let named = |name: &str| args[1..].iter().any(|arg| arg == name);
            let (objects, report, policy) = if named("--policy") {
                let [objects, report, policy] =
                    parse(&args[1..], ["--objects", "--report", "--policy"])?;
                let policy = match policy {
                    "3" => nacre_codec::exam::TEXT_POLICY,
                    _ => return Err(Failure::Usage("Expected --policy 3.")),
                };
                (objects, report, policy)
            } else {
                let [objects, report] = parse(&args[1..], ["--objects", "--report"])?;
                (objects, report, 0)
            };
            Command::Build {
                objects: Path::new(objects),
                report,
                policy,
            }
        }
        Some("stage") => {
            let [definition, objects, tokenizer] =
                parse(&args[1..], ["--definition", "--objects", "--tokenizer"])?;
            Command::Stage {
                definition,
                objects: Path::new(objects),
                tokenizer,
            }
        }
        Some("check") => {
            let [definition, data] = parse(&args[1..], ["--definition", "--data"])?;
            Command::Check {
                definition,
                data: Path::new(data),
            }
        }
        _ => return Err(Failure::Usage("Unknown operator command.")),
    };
    #[cfg(unix)]
    {
        offline::run(command)
    }
    #[cfg(not(unix))]
    {
        match command {
            Command::Import {
                inventory,
                objects,
                tokenizer,
            } => {
                let _ = (inventory, objects, tokenizer);
            }
            Command::Build {
                objects,
                report,
                policy,
            } => {
                let _ = (objects, report, policy);
            }
            Command::Stage {
                definition,
                objects,
                tokenizer,
            } => {
                let _ = (definition, objects, tokenizer);
            }
            Command::Check { definition, data } => {
                let _ = (definition, data);
            }
        }
        Err(Failure::Unsupported)
    }
}

#[cfg(all(unix, not(test)))]
mod offline {
    use std::{
        error::Error,
        ffi::OsStr,
        fs::{self, File},
        io::{self, Read, Write},
        path::{Path, PathBuf},
    };

    use nacre_codec::{BoundedBytes, Decode, Encode, Hash};
    use nacre_exam::{
        Blob, CatalogPins, ObjectKey, ObjectKind, Source, StagedObject, offline::FamilyBudget,
    };
    use nacre_host::{
        Budget, Capacity,
        publish::{self, Entry, EntryIdentity, StorageAllowance},
    };
    use nacre_model::{Config, Profile};
    use nacre_order::Rejection;
    use nacre_rules::{Formats, Genesis, MAX_DOCUMENT_BYTES, RuleSet, State, UpgradeState};
    use rustix::fs::{self as unix, FlockOperation, Mode, OFlags};
    use serde::{Deserialize, Serialize, de::DeserializeOwned};

    use super::{Command, Failure, charge_output, member, recovery_note};
    use crate::{
        build::{CatalogLimits, ReviewBudget, ReviewError},
        cold::{self, Retained},
        genesis::{self, Definition, Document, Expected, Pins, Rate},
        inventory::{self, InventoryBudget, InventoryLimits, Predecessor, ReviewAuthority, Roster},
        local::{
            launcher::{Launcher, RootKind},
            manifest::schema::Code,
            objects::DiskCatalog,
            readiness::reconcile::Reviewed,
            roots::Root,
        },
        records::{self, Approved, Receipt, Reopened, Replay, Roots},
        report::Observations,
    };

    type Result<T> = std::result::Result<T, Box<dyn Error>>;
    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    const PRIVATE_DIR: Mode = Mode::RWXU;
    const PRIVATE_FILE: Mode = Mode::RUSR.union(Mode::WUSR);
    const STAGES: &str = "operator-stages";
    const PIN_FILES: [&str; 6] = [
        "formats.nbe",
        "manifest.nbe",
        "state.nbe",
        "upgrade.nbe",
        "rules.nbe",
        "genesis.nbe",
    ];

    fn invalid() -> io::Error {
        io::ErrorKind::InvalidData.into()
    }

    fn exhausted() -> io::Error {
        io::ErrorKind::StorageFull.into()
    }

    fn require(valid: bool) -> io::Result<()> {
        if valid { Ok(()) } else { Err(invalid()) }
    }

    // The launcher authenticates the absolute data root. All further
    // selections are single components below it. The operator owns the
    // private tree for the duration of a command.
    struct Directory {
        path: PathBuf,
        fd: File,
        root: Root,
    }

    impl Directory {
        fn open(path: PathBuf, fd: File, root: Root) -> io::Result<Self> {
            let stat = unix::fstat(&fd)?;
            if stat.st_uid != nix::unistd::geteuid().as_raw()
                || Mode::from_raw_mode(stat.st_mode) != PRIVATE_DIR
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(Self { path, fd, root })
        }

        fn child(&self, name: &str) -> io::Result<Self> {
            let root = self.root.open_dir(name)?;
            let fd = unix::openat(&self.fd, name, DIR, Mode::empty())?;
            Self::open(self.path.join(name), fd.into(), root)
        }

        fn create(&self, name: &str) -> io::Result<Self> {
            unix::mkdirat(&self.fd, name, PRIVATE_DIR)?;
            self.child(name)
        }

        fn optional(&self, name: &str) -> io::Result<Option<Self>> {
            match self.child(name) {
                Ok(dir) => Ok(Some(dir)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
            }
        }

        fn identity(&self) -> io::Result<EntryIdentity> {
            Ok(EntryIdentity::from_metadata(&self.fd.metadata()?))
        }

        fn file(&self, name: &str) -> io::Result<(File, u64)> {
            let file = self.root.open_read(name)?;
            let stat = unix::fstat(&file)?;
            require(
                stat.st_nlink == 1
                    && stat.st_uid == nix::unistd::geteuid().as_raw()
                    && stat.st_mode & 0o022 == 0,
            )?;
            let length = u64::try_from(stat.st_size).map_err(|_| invalid())?;
            Ok((file, length))
        }

        fn read(&self, name: &str, max: u64, remaining: &mut u64) -> io::Result<Vec<u8>> {
            let (mut file, length) = self.file(name)?;
            require(length <= max)?;
            debit(remaining, length)?;
            let size = usize::try_from(length).map_err(|_| exhausted())?;
            let mut raw = Vec::new();
            raw.try_reserve_exact(size).map_err(|_| exhausted())?;
            raw.resize(size, 0);
            file.read_exact(&mut raw)?;
            require(file.read(&mut [0])? == 0)?;
            Ok(raw)
        }

        fn sync(&self) -> io::Result<()> {
            publish::sync_directory(&self.fd)?;
            Ok(())
        }
    }

    fn debit(remaining: &mut u64, length: u64) -> io::Result<()> {
        *remaining = remaining.checked_sub(length).ok_or_else(exhausted)?;
        Ok(())
    }

    fn disjoint(dirs: &[&Directory]) -> io::Result<()> {
        let mut identities = Vec::new();
        for dir in dirs {
            let identity = dir.identity()?;
            require(!identities.contains(&identity))?;
            identities.push(identity);
        }
        Ok(())
    }

    // Storage for simultaneous publications is charged in allocation units on
    // the destination volume. File counts from fstatvfs may be unavailable.
    fn capacity(dir: &Directory) -> io::Result<StorageAllowance> {
        let volume = unix::fstatvfs(&dir.fd)?;
        let block = if volume.f_frsize == 0 {
            volume.f_bsize
        } else {
            volume.f_frsize
        };
        Ok(StorageAllowance {
            bytes: volume.f_bavail.checked_mul(block).ok_or_else(exhausted)?,
            entries: if volume.f_files == 0 {
                u64::MAX
            } else {
                volume.f_favail
            },
        })
    }

    struct Output {
        available: StorageAllowance,
        unit: std::num::NonZeroU64,
    }

    impl Output {
        fn new(dir: &Directory) -> io::Result<Self> {
            Ok(Self {
                available: capacity(dir)?,
                unit: publish::allocation_unit(&dir.fd)?,
            })
        }

        fn charge(&mut self, length: u64) -> io::Result<()> {
            charge_output(&mut self.available, self.unit, length)
        }

        fn used_since(&self, before: StorageAllowance) -> StorageAllowance {
            StorageAllowance {
                bytes: before.bytes - self.available.bytes,
                entries: before.entries - self.available.entries,
            }
        }

        fn write(&mut self, dir: &Directory, name: &str, raw: &[u8]) -> io::Result<()> {
            self.charge(raw.len() as u64)?;
            write_file(dir, name, raw)
        }

        fn copy(
            &mut self,
            source: &Directory,
            dest: &Directory,
            name: &str,
            max: u64,
        ) -> io::Result<()> {
            let (input, length) = source.file(name)?;
            require(length <= max)?;
            self.copy_file(dest, name, input, length)
        }

        fn copy_file(
            &mut self,
            dest: &Directory,
            name: &str,
            input: File,
            length: u64,
        ) -> io::Result<()> {
            self.charge(length)?;
            let mut file = private_file(dest, name)?;
            let mut bounded = input.take(length);
            require(io::copy(&mut bounded, &mut file)? == length)?;
            require(bounded.into_inner().read(&mut [0])? == 0)?;
            file.sync_all()
        }
    }

    fn private_file(dir: &Directory, name: &str) -> io::Result<File> {
        let file = dir.root.create_private(name)?;
        unix::fchmod(&file, PRIVATE_FILE)?;
        Ok(file)
    }

    fn write_file(dir: &Directory, name: &str, raw: &[u8]) -> io::Result<()> {
        let mut file = private_file(dir, name)?;
        file.write_all(raw)?;
        file.sync_all()
    }

    // Pending names are owned by this CLI and only reused under the data
    // writer lease. An interrupted or failed write cannot replace a previous
    // completion.
    struct Pending<'a> {
        parent: &'a Directory,
        name: String,
        dir: Directory,
    }

    impl<'a> Pending<'a> {
        fn new(parent: &'a Directory, name: &str) -> io::Result<Self> {
            let name = format!(".pending-{name}");
            if let Some(old) = parent.optional(&name)? {
                fs::remove_dir_all(&old.path)?;
            }
            let dir = parent.create(&name)?;
            Ok(Self { parent, name, dir })
        }

        fn scratch(parent: &'a Directory, output: &mut Output) -> io::Result<Self> {
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|error| io::Error::other(error.to_string()))?;
            let name = format!(".operator-check-{:032x}", u128::from_le_bytes(id));
            let dir = create_charged(parent, &name, output)?;
            Ok(Self { parent, name, dir })
        }

        fn publish(&self, name: &str) -> Result<()> {
            self.dir.sync()?;
            let staged = Entry::open(
                &self.parent.fd,
                OsStr::new(&self.name),
                self.dir.identity()?,
            )?;
            publish::publish_directory(&staged, &self.parent.fd, OsStr::new(name))?;
            self.parent.sync()?;
            Ok(())
        }
    }

    impl Drop for Pending<'_> {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir.path);
        }
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Record<T> {
        version: u8,
        data: T,
    }

    fn digest(bytes: &[u8]) -> Hash {
        *blake3::hash(bytes).as_bytes()
    }

    fn descriptor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
        let record: Record<T> = serde_json::from_slice(bytes)?;
        require(record.version == 1)?;
        Ok(record.data)
    }

    #[derive(Default)]
    struct Measure(u64);

    impl Write for Measure {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len() as u64)
                .ok_or_else(exhausted)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn complete<T: Serialize>(dir: &Directory, output: &mut Output, data: T) -> Result<()> {
        let record = Record { version: 1, data };
        let mut measure = Measure::default();
        serde_json::to_writer(&mut measure, &record)?;
        output.charge(measure.0)?;
        output.charge(32)?;
        let mut file = private_file(dir, "record.json")?;
        serde_json::to_writer(&mut file, &record)?;
        file.sync_all()?;
        let (file, length) = dir.file("record.json")?;
        require(length == measure.0)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(file.take(length.checked_add(1).ok_or_else(exhausted)?))?;
        require(hasher.count() == length)?;
        dir.sync()?;
        write_file(dir, "complete", hasher.finalize().as_bytes())?;
        Ok(())
    }

    fn completed<T: DeserializeOwned>(dir: &Directory, memory: &mut u64) -> Result<(Hash, T)> {
        let marker = dir.read("complete", 32, memory)?;
        let bytes = dir.read("record.json", *memory, memory)?;
        let hash = digest(&bytes);
        require(marker == hash)?;
        Ok((hash, descriptor(&bytes)?))
    }

    #[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DirectoryPin {
        device: u64,
        inode: u64,
    }

    fn directory_pin(dir: &Directory) -> io::Result<DirectoryPin> {
        let stat = unix::fstat(&dir.fd)?;
        #[allow(
            clippy::unnecessary_cast,
            reason = "stat widths vary between Unix targets"
        )]
        Ok(DirectoryPin {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
        })
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Clearance {
        generation: Hash,
        generation_bytes: u64,
        revision: Hash,
        operator: Hash,
        custodian: Hash,
        operator_reference: Hash,
        custodian_reference: Hash,
        excluded_count: usize,
        excluded_digest: Hash,
        contributors: Vec<Hash>,
        spec: Hash,
    }

    impl Clearance {
        fn authority(&self) -> ReviewAuthority<'_> {
            ReviewAuthority {
                operator: self.operator,
                custodian: self.custodian,
                operator_reference: self.operator_reference,
                custodian_reference: self.custodian_reference,
                excluded_roster: Roster {
                    count: self.excluded_count,
                    digest: self.excluded_digest,
                },
                contributors: &self.contributors,
                predecessor: None,
            }
        }

        fn receipt(&self) -> Receipt {
            Receipt {
                digest: self.generation,
                bytes: self.generation_bytes,
            }
        }
    }

    #[derive(PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ImportRecord {
        clearance: String,
        clearance_pin: Hash,
        tokenizer: String,
        tokenizer_pin: DirectoryPin,
    }

    #[derive(PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct InventoryItem {
        kind: u8,
        id: Hash,
        bytes: u64,
        parts: u64,
    }

    impl From<StagedObject> for InventoryItem {
        fn from(item: StagedObject) -> Self {
            Self {
                kind: item.key.kind as u8,
                id: item.key.id,
                bytes: item.bytes,
                parts: item.parts,
            }
        }
    }

    impl InventoryItem {
        fn typed(&self) -> io::Result<StagedObject> {
            let kind = match self.kind {
                24 => ObjectKind::Blob,
                25 => ObjectKind::Source,
                26 => ObjectKind::Document,
                27 => ObjectKind::Problem,
                28 => ObjectKind::Shard,
                29 => ObjectKind::Suites,
                30 => ObjectKind::Pool,
                _ => return Err(invalid()),
            };
            Ok(StagedObject {
                key: ObjectKey::new(kind, self.id),
                bytes: self.bytes,
                parts: self.parts,
            })
        }
    }

    #[derive(PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BuildRecord {
        imported: Hash,
        report: String,
        report_pin: Hash,
        pool: Hash,
        suites: Hash,
        inventory: Vec<InventoryItem>,
    }

    impl BuildRecord {
        fn pins(&self) -> CatalogPins {
            CatalogPins {
                pool: self.pool,
                suites: self.suites,
                tokenizer: nacre_text::TOKENIZER_ID,
            }
        }

        fn inventory(&self) -> io::Result<Vec<StagedObject>> {
            self.inventory.iter().map(InventoryItem::typed).collect()
        }
    }

    struct ReviewedInput<'a> {
        generations: Directory,
        custodian: Directory,
        tokenizer: Directory,
        clearance: Clearance,
        record: ImportRecord,
        spec: String,
        memory: u64,
        data: &'a Directory,
    }

    fn cleared_spec(selection: &Directory, read: &mut u64) -> Result<(Hash, Clearance, Vec<u8>)> {
        let record = selection.read("inventory.json", *read, read)?;
        let clearance = descriptor::<Clearance>(&record)?;
        let spec = selection.read("base-spec.md", MAX_DOCUMENT_BYTES as u64, read)?;
        require(digest(&spec) == clearance.spec)?;
        Ok((digest(&record), clearance, spec))
    }

    impl<'a> ReviewedInput<'a> {
        fn open(
            data: &'a Directory,
            objects: &Directory,
            name: &str,
            tokenizer: &str,
        ) -> Result<Self> {
            require(member(name) && member(tokenizer))?;
            let selection = data.child(name)?;
            let tokenizer_dir = data.child(tokenizer)?;
            disjoint(&[data, objects, &selection, &tokenizer_dir])?;
            let generations = selection.child("generations")?;
            let custodian = selection.child("custodian")?;
            disjoint(&[&generations, &custodian, objects, &tokenizer_dir])?;
            let memory = nacre_host::available_memory()?;
            let mut input = memory / 8;
            let (clearance_pin, clearance, bytes) = cleared_spec(&selection, &mut input)?;
            let spec = String::from_utf8(bytes)?;
            check_tokenizer_files(&tokenizer_dir)?;
            let record = ImportRecord {
                clearance: name.into(),
                clearance_pin,
                tokenizer: tokenizer.into(),
                tokenizer_pin: directory_pin(&tokenizer_dir)?,
            };
            Ok(Self {
                generations,
                custodian,
                tokenizer: tokenizer_dir,
                clearance,
                record,
                spec,
                memory,
                data,
            })
        }

        fn budget(&self) -> io::Result<InventoryBudget> {
            let limit = usize::try_from(self.memory / 8).unwrap_or(usize::MAX);
            let space = capacity(self.data)?.bytes;
            let parallelism = nacre_host::available_parallelism()?.get() as u64;
            Ok(InventoryBudget {
                reconciliation: InventoryLimits {
                    rows: limit,
                    content_bytes: limit,
                    evidence_bytes: limit,
                    retained_bytes: limit,
                },
                catalog: ReviewBudget {
                    preparation: self.catalog_limits(),
                    family: FamilyBudget {
                        index_bytes: limit,
                        pair_bytes: limit,
                        workspace_bytes: limit,
                        work: space.checked_mul(parallelism).ok_or_else(exhausted)?,
                    },
                },
                family_disk_bytes: space / 2,
                transcript_bytes: space - space / 2,
            })
        }

        fn catalog_limits(&self) -> CatalogLimits {
            let bytes = usize::try_from(self.memory / 8).unwrap_or(usize::MAX);
            CatalogLimits {
                rows: bytes,
                source_visits: bytes,
                bytes,
                tokenization_bytes: bytes,
                retained_bytes: bytes,
                output_bytes: bytes,
            }
        }

        fn replay<T>(
            &self,
            run: impl FnOnce(&Reopened, Replay<'_, '_>, &mut records::Limits) -> Result<T>,
        ) -> Result<T> {
            let capacity = usize::try_from(self.memory / 8).unwrap_or(usize::MAX);
            let mut limits = records::Limits {
                visits: capacity,
                handles: capacity,
                read: capacity,
                output: capacity,
                retained: capacity,
            };
            let roots = Roots {
                generations: &self.generations.path,
                custodian: &self.custodian.path,
                tokenizer_dir: &self.tokenizer.path,
            };
            let authority = self.clearance.authority();
            let approved = Approved {
                revision: self.clearance.revision,
                authority: &authority,
            };
            let opened = Reopened::open(
                roots.generations,
                self.clearance.receipt(),
                None,
                &mut limits,
            )?;
            let replay = Replay {
                roots: &roots,
                approved: &approved,
                predecessor: Predecessor::First,
                budget: self.budget()?,
            };
            run(&opened, replay, &mut limits)
        }
    }

    fn check_tokenizer_files(dir: &Directory) -> io::Result<()> {
        for artifact in nacre_text::ARTIFACTS {
            let (_, length) = dir.file(artifact.name)?;
            require(length == artifact.length)?;
        }
        Ok(())
    }

    fn read_object(dir: &Directory, key: ObjectKey) -> io::Result<File> {
        dir.file(&DiskCatalog::relative_path(key))
            .map(|(file, _)| file)
    }

    fn reject_fixture(key: ObjectKey, raw: &[u8], notice: ObjectKey) -> Result<()> {
        require(key != notice)?;
        if key.kind == ObjectKind::Source {
            let source = Source::decode_exact(raw)?;
            require(
                !source.uri.as_str().starts_with("urn:t1:")
                    && source.transform.as_str() != "t1-symbols-v1",
            )?;
        }
        Ok(())
    }

    fn import(data: &Directory, objects: &Directory, name: &str, tokenizer: &str) -> Result<()> {
        let notice = Blob {
            data: BoundedBytes::new(b"Apache-2.0/T1/TEST-ONLY".to_vec())?,
        };
        let notice = ObjectKey::from_wire(ObjectKind::Blob, &notice.encode_to_vec());
        let input = ReviewedInput::open(data, objects, name, tokenizer)?;
        let source = data.child(name)?.child("objects")?;
        let mut output = Output::new(objects)?;
        let mut memory = input.memory / 8;
        let existing = objects.optional("imported")?;
        let pending = if let Some(dir) = &existing {
            let (_, prior): (_, ImportRecord) = completed(dir, &mut memory)?;
            require(prior == input.record)?;
            None
        } else {
            output.charge(output.unit.get())?;
            Some(Pending::new(objects, "imported")?)
        };
        let destination = if let Some(pending) = &pending {
            output.charge(output.unit.get())?;
            pending.dir.create("objects")?
        } else {
            existing
                .as_ref()
                .expect("existing import")
                .child("objects")?
        };
        disjoint(&[&source, &destination, &input.custodian, &input.generations])?;
        input.replay(|opened, replay, limits| {
            let budget = replay.budget;
            let scratch = replay.roots.custodian;
            opened.replay(
                replay,
                |key| read_object(&source, key),
                limits,
                |input, lineage, approval, tokenizer| {
                    let preimages = input.catalog.preimages;
                    let suites = input.catalog.suites;
                    let objects = || {
                        preimages
                            .iter()
                            .map(|(&key, raw)| (key, raw.as_slice()))
                            .chain(suites.iter().filter_map(|suite| {
                                let key = suite.review.problem;
                                (!preimages.contains_key(&key))
                                    .then_some((key, suite.wire.as_slice()))
                            }))
                    };
                    for (key, raw) in objects() {
                        reject_fixture(key, raw, notice).map_err(|_| {
                            ReviewError::InvalidRecord(nacre_exam::Error::Invalid(
                                "fixture catalog input",
                            ))
                        })?;
                    }
                    // Validate the approval and the review before publishing any copied bytes.
                    let _checked = inventory::review_inventory(
                        input, lineage, approval, tokenizer, budget, scratch,
                    )?;
                    for (key, raw) in objects() {
                        let name = DiskCatalog::relative_path(key);
                        if pending.is_some() {
                            output
                                .write(&destination, &name, raw)
                                .map_err(ReviewError::Incomplete)?;
                        } else {
                            let same = destination
                                .read(&name, raw.len() as u64, &mut memory)
                                .map_err(ReviewError::Incomplete)?;
                            require(same == raw).map_err(ReviewError::Incomplete)?;
                        }
                    }
                    destination.sync().map_err(ReviewError::Incomplete)?;
                    Ok(())
                },
            )?;
            Ok(())
        })?;
        if let Some(pending) = pending {
            complete(&pending.dir, &mut output, input.record)?;
            pending.publish("imported")?;
        } else {
            objects.sync()?;
        }
        Ok(())
    }

    fn build(data: &Directory, objects: &Directory, report: &str, policy: u16) -> Result<()> {
        require(!matches!(report, "complete" | "record.json" | "objects"))?;
        let imported = objects.child("imported")?;
        let mut memory = nacre_host::available_memory()? / 8;
        let (import_pin, record): (_, ImportRecord) = completed(&imported, &mut memory)?;
        let input = ReviewedInput::open(data, objects, &record.clearance, &record.tokenizer)?;
        require(input.record == record)?;
        let preimages = imported.child("objects")?;
        let published = input.replay(|opened, replay, limits| {
            Ok(opened.build_for(
                policy,
                replay,
                |key| read_object(&preimages, key),
                limits,
                records::Build {
                    spec: &input.spec,
                    observations: Observations { draws: None },
                    packing: &mut input.catalog_limits(),
                    verification: &mut input.catalog_limits(),
                },
                io::sink(),
            )?)
        })?;
        let roster = published.inventory;
        let record = BuildRecord {
            imported: import_pin,
            report: report.to_owned(),
            report_pin: digest(published.document.as_bytes()),
            pool: published.built.commitments.pool(),
            suites: published.built.commitments.guards(),
            inventory: roster.iter().copied().map(InventoryItem::from).collect(),
        };
        if let Some(dir) = objects.optional("built")? {
            let (_, prior): (_, BuildRecord) = completed(&dir, &mut memory)?;
            require(prior == record)?;
            checked_report(&dir, &prior, &mut memory)?;
            let copy = dir.child("objects")?;
            checked_objects(&copy, &roster)?;
            objects.sync()?;
            return Ok(());
        }
        let mut output = Output::new(objects)?;
        output.charge(output.unit.get())?;
        output.charge(output.unit.get())?;
        let pending = Pending::new(objects, "built")?;
        let destination = pending.dir.create("objects")?;
        Reviewed::new(record.pins(), &roster)?.install(
            &destination.root,
            published
                .built
                .objects
                .iter()
                .map(|(&key, raw)| (key, Ok(raw.as_slice()))),
            output.available,
        )?;
        for entry in &roster {
            output.charge(entry.bytes)?;
        }
        output.write(&pending.dir, report, published.document.as_bytes())?;
        complete(&pending.dir, &mut output, record)?;
        pending.publish("built")?;
        Ok(())
    }

    fn checked_objects(objects: &Directory, roster: &[StagedObject]) -> Result<()> {
        for item in roster {
            let (file, length) = objects.file(&DiskCatalog::relative_path(item.key))?;
            require(
                length == item.bytes
                    && nacre_codec::h_reader(item.key.kind.context(), file.take(length + 1))?
                        == (item.key.id, length),
            )?;
        }
        Ok(())
    }

    fn checked_report(dir: &Directory, record: &BuildRecord, memory: &mut u64) -> Result<()> {
        require(member(&record.report))?;
        let raw = dir.read(&record.report, MAX_DOCUMENT_BYTES as u64, memory)?;
        require(digest(&raw) == record.report_pin)?;
        Ok(())
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum ProfileName {
        Nacre,
        NacreTiny,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DocumentPin {
        name: String,
        version: u16,
        revision: Hash,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Split {
        activation: u64,
        parent: Hash,
        proposal: Hash,
        artifact: Option<Hash>,
        digest: Hash,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Calibration {
        hashes: u64,
        seconds: u64,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DefinitionRecord {
        revision: Hash,
        spec: String,
        spec_hash: Hash,
        network: u32,
        time_ms: u64,
        profile: ProfileName,
        documents: [DocumentPin; nacre_rules::DEFINITION_FILES.len()],
        splits: Vec<Split>,
        calibration: Option<Calibration>,
        // formats, manifest, state, upgrade, rules, genesis
        expected: [Hash; 6],
    }

    struct Network {
        descriptor: DefinitionRecord,
        raw: Vec<u8>,
        profile: Profile,
        expected: [Vec<u8>; 6],
        splits: Vec<Rejection>,
    }

    impl Network {
        fn open(dir: &Directory, memory: &mut u64) -> Result<Self> {
            let raw = dir.read("definition.json", *memory, memory)?;
            let descriptor: DefinitionRecord = descriptor(&raw)?;
            require(member(&descriptor.spec))?;
            let (profile, config) = match descriptor.profile {
                ProfileName::Nacre => (Profile::Nacre, Config::nacre()),
                ProfileName::NacreTiny => (Profile::NacreTiny, Config::nacre_tiny()),
            };
            let limits = [
                Formats::MAX_ENCODED_LEN as u64,
                nacre_store::Manifest::layout_stats(&config)?.encoded_bytes as u64,
                State::MIN_ENCODED_LEN as u64,
                UpgradeState::MIN_ENCODED_LEN as u64,
                RuleSet::MIN_ENCODED_LEN as u64,
                nacre_rules::GENESIS_BYTES as u64,
            ];
            let pins = dir.child("pins")?;
            let mut expected = std::array::from_fn(|_| Vec::new());
            for ((bytes, name), max) in expected.iter_mut().zip(PIN_FILES).zip(limits) {
                *bytes = pins.read(name, max, memory)?;
            }
            let splits = descriptor
                .splits
                .iter()
                .map(|split| Rejection {
                    activation: split.activation,
                    parent: split.parent,
                    proposal: split.proposal,
                    artifact: split.artifact,
                    digest: split.digest,
                })
                .collect();
            Ok(Self {
                descriptor,
                raw,
                profile,
                expected,
                splits,
            })
        }

        fn documents(&self) -> [Document<'_>; nacre_rules::DEFINITION_FILES.len()] {
            self.descriptor.documents.each_ref().map(|file| Document {
                name: &file.name,
                version: file.version,
                revision: file.revision,
            })
        }

        fn definition<'a>(&'a self, documents: &'a [Document<'a>]) -> Definition<'a> {
            Definition {
                network: self.descriptor.network,
                time_ms: self.descriptor.time_ms,
                profile: self.profile,
                spec_name: &self.descriptor.spec,
                spec_revision: self.descriptor.revision,
                files: documents,
                splits: Some(&self.splits),
            }
        }

        fn pins(&self) -> Pins<'_> {
            let [formats, manifest, state, upgrade, rules, genesis] =
                std::array::from_fn(|i| Expected {
                    id: self.descriptor.expected[i],
                    bytes: &self.expected[i],
                });
            Pins {
                revision: self.descriptor.revision,
                spec_name: &self.descriptor.spec,
                spec_hash: self.descriptor.spec_hash,
                network: self.descriptor.network,
                time_ms: self.descriptor.time_ms,
                profile: self.profile,
                splits: &self.splits,
                calibration: self.descriptor.calibration.as_ref().map(|rate| Rate {
                    hashes: rate.hashes,
                    seconds: rate.seconds,
                }),
                formats,
                manifest,
                state,
                upgrade,
                rules,
                genesis,
            }
        }

        fn raw_names(&self) -> impl Iterator<Item = &str> {
            [
                self.descriptor.spec.as_str(),
                "parameters.nbe",
                "reward-table.nbe",
                "tokenizer.nbe",
                "scorer.nbe",
                "coefficients.nbe",
                "inverse-root.nbe",
            ]
            .into_iter()
            .chain(nacre_rules::DEFINITION_FILES)
        }
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StageRecord {
        definition: Hash,
        genesis: Hash,
        build: BuildRecord,
    }

    fn host_budget() -> Budget {
        Budget::new(|| {
            let memory = nacre_host::available_memory()?;
            Ok(Capacity {
                parallelism: nacre_host::available_parallelism()?,
                available_bytes: memory,
                byte_limit: memory,
            })
        })
    }

    fn definition_limits(memory: u64) -> genesis::Bytes {
        genesis::Bytes {
            input: memory,
            scratch: memory,
            output: memory,
        }
    }

    fn archive_tree(
        source: &Directory,
        mut copy: Option<(&Directory, &mut u64)>,
        output: &mut Output,
    ) -> io::Result<()> {
        for entry in fs::read_dir(&source.path)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or_else(invalid)?;
            if entry.file_type()?.is_dir() {
                let source = source.child(name)?;
                if let Some((dest, read)) = &mut copy {
                    let dest = create_charged(dest, name, output)?;
                    archive_tree(&source, Some((&dest, read)), output)?;
                } else {
                    output.charge(output.unit.get())?;
                    archive_tree(&source, None, output)?;
                }
            } else {
                let (input, length) = source.file(name)?;
                if let Some((dest, read)) = &mut copy {
                    // Copy once and reread both copies after recovery.
                    debit(read, length.checked_mul(3).ok_or_else(exhausted)?)?;
                    output.copy_file(dest, name, input, length)?;
                } else {
                    output.charge(length)?;
                }
            }
        }
        Ok(())
    }

    // A published archive must be complete before recovery. Detect any files
    // the cold loader had to create, remove, or change in the disposable copy.
    fn compare_archive(source: &Directory, copy: &Directory) -> Result<()> {
        let mut count = 0usize;
        for entry in fs::read_dir(&copy.path)? {
            let entry = entry?;
            count += 1;
            let name = entry.file_name();
            let name = name.to_str().ok_or_else(invalid)?;
            if entry.file_type()?.is_dir() {
                compare_archive(&source.child(name)?, &copy.child(name)?)?;
            } else {
                let (before, length) = source.file(name)?;
                let (after, copied) = copy.file(name)?;
                require(length == copied)?;
                let hash = |file: File| -> io::Result<blake3::Hash> {
                    let mut hasher = blake3::Hasher::new();
                    hasher.update_reader(file.take(length + 1))?;
                    require(hasher.count() == length)?;
                    Ok(hasher.finalize())
                };
                require(hash(before)? == hash(after)?)?;
            }
        }
        for entry in fs::read_dir(&source.path)? {
            entry?;
            count = count.checked_sub(1).ok_or_else(invalid)?;
        }
        require(count == 0)?;
        Ok(())
    }

    enum ArchiveWork<'a> {
        Initialize(&'a mut Output),
        /// Check the published archive in place. Only a reported gap runs
        /// the writing recovery, on a private copy in `scratch`.
        Published {
            scratch: &'a Directory,
            output: &'a mut Output,
        },
    }

    // Measure the coordinator's inspection model store in the check scratch.
    // Its size does not depend on the catalog.
    fn charge_scratch(path: &Path, output: &mut Output) -> io::Result<()> {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let metadata = entry.path().symlink_metadata()?;
            if metadata.is_dir() {
                output.charge(output.unit.get())?;
                charge_scratch(&entry.path(), output)?;
            } else {
                output.charge(metadata.len())?;
            }
        }
        Ok(())
    }

    const JOURNAL_IDENTITY: &str = "chain/00000000000000000000.nbe";

    fn retained_roots<'r>(
        [definitions, objects, tokenizer]: [&'r Directory; 3],
        archive: &'r Directory,
        definition_unit: std::num::NonZeroU64,
        catalog_unit: std::num::NonZeroU64,
    ) -> Retained<'r> {
        Retained {
            definitions: &definitions.root,
            objects: &objects.root,
            tokenizer_dir: &tokenizer.path,
            archive: &archive.path,
            definition_unit,
            catalog_unit,
        }
    }

    fn archive_load<'a>(
        replica: &Directory,
        definition: &Definition<'_>,
        pins: &'a Pins<'a>,
        roster: &'a [StagedObject],
        report_pin: Hash,
        memory: u64,
        work: &mut ArchiveWork<'_>,
    ) -> Result<cold::CheckedArchive<'a>> {
        let definitions = replica.child("raw")?;
        let objects = replica.child("objects")?;
        let tokenizer = replica.child("tokenizer")?;
        let retained_archive = replica.child("archive")?;
        let (report, length) = definitions.file(pins.spec_name)?;
        require(length <= MAX_DOCUMENT_BYTES as u64)?;
        let mut read_bytes = memory;
        debit(&mut read_bytes, length)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(report.take(length + 1))?;
        require(hasher.count() == length && hasher.finalize().as_bytes() == &report_pin)?;

        let definition_unit = publish::allocation_unit(&definitions.fd)?;
        let catalog_unit = publish::allocation_unit(&objects.fd)?;
        let tokenizer_unit = publish::allocation_unit(&tokenizer.fd)?;
        let mut retained_bytes = 0u64;
        for (dir, unit) in [
            (&definitions, definition_unit),
            (&objects, catalog_unit),
            (&tokenizer, tokenizer_unit),
        ] {
            let mut measure = Output {
                available: StorageAllowance::UNLIMITED,
                unit,
            };
            archive_tree(dir, None, &mut measure)?;
            retained_bytes = retained_bytes
                .checked_add(measure.used_since(StorageAllowance::UNLIMITED).bytes)
                .ok_or_else(exhausted)?;
        }

        let roots = [&definitions, &objects, &tokenizer];
        let retained = |archive| retained_roots(roots, archive, definition_unit, catalog_unit);
        // The cold loader counts catalog records as entries, including records
        // already packed in one file. Physical entries are charged separately.
        let limits = |read_bytes, retained_bytes: u64, output: &Output| -> io::Result<_> {
            Ok(cold::Limits {
                definition: definition_limits(memory),
                read_bytes,
                read_files: memory,
                copy_bytes: usize::try_from(memory).unwrap_or(usize::MAX),
                record_bytes: memory,
                storage: StorageAllowance {
                    bytes: retained_bytes
                        .checked_add(output.available.bytes)
                        .ok_or_else(exhausted)?,
                    entries: memory,
                },
            })
        };
        let (scratch, output) = match work {
            ArchiveWork::Initialize(output) => {
                let checked = cold::load(
                    retained(&retained_archive),
                    definition,
                    pins,
                    roster,
                    limits(read_bytes, retained_bytes, output)?,
                    &host_budget(),
                )?;
                archive_tree(&retained_archive, None, output)?;
                retained_archive.sync()?;
                replica.sync()?;
                return Ok(checked);
            }
            ArchiveWork::Published { scratch, output } => (&**scratch, &mut **output),
        };
        let name = replica
            .path
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(invalid)?;
        // The published archive is retained storage, measured in place.
        let mut measure = Output {
            available: StorageAllowance::UNLIMITED,
            unit: publish::allocation_unit(&retained_archive.fd)?,
        };
        archive_tree(&retained_archive, None, &mut measure)?;
        let published_bytes = retained_bytes
            .checked_add(measure.used_since(StorageAllowance::UNLIMITED).bytes)
            .ok_or_else(exhausted)?;
        let start = output.available;
        let inspection = create_charged(scratch, &format!("{name}-inspection"), output)?;
        // Reserve the coordinator's inspection model store before it exists.
        // It holds the same genesis model as the published store.
        let before = output.available;
        if let Some(model) = retained_archive.optional("model")? {
            output.charge(output.unit.get())?;
            archive_tree(&model, None, output)?;
        }
        let reserved = output.used_since(before);
        let gap = match cold::verify_published(
            retained(&retained_archive),
            definition,
            pins,
            roster,
            limits(read_bytes, published_bytes, output)?,
            &host_budget(),
            &inspection.path,
        )? {
            Ok(checked) => {
                let mut used = Output {
                    available: StorageAllowance::UNLIMITED,
                    unit: output.unit,
                };
                charge_scratch(&inspection.path, &mut used)?;
                let used = used.used_since(StorageAllowance::UNLIMITED);
                if used.bytes > reserved.bytes || used.entries > reserved.entries {
                    return Err(exhausted().into());
                }
                return Ok(checked);
            }
            Err(gap) => gap,
        };
        // A gap is reported before the inspection store is created.
        fs::remove_dir(&inspection.path)?;
        output.available = start;

        // Only a reported gap reaches the writing recovery. It runs on a
        // private copy, and any file it had to create, remove or change
        // refuses the check.
        let before = output.available;
        let private = create_charged(scratch, name, output)?;
        archive_tree(&retained_archive, Some((&private, &mut read_bytes)), output)?;
        let copied_usage = output.used_since(before);
        retained_bytes = retained_bytes
            .checked_add(copied_usage.bytes)
            .ok_or_else(exhausted)?;
        let checked = cold::load(
            retained(&private),
            definition,
            pins,
            roster,
            limits(read_bytes, retained_bytes, output)?,
            &host_budget(),
        )?;
        compare_archive(&retained_archive, &private)?;
        Ok(checked.recovered(gap))
    }

    fn paired(
        stage: &Directory,
        network: &Network,
        record: &StageRecord,
        memory: u64,
        mut work: ArchiveWork<'_>,
    ) -> Result<[Option<cold::Gap>; 2]> {
        require(record.definition == digest(&network.raw))?;
        let roster = record.build.inventory()?;
        Reviewed::new(record.build.pins(), &roster)?;
        let pins = network.pins();
        let docs = network.documents();
        let definition = network.definition(&docs);
        let a = stage.child("first")?;
        let b = stage.child("second")?;
        disjoint(&[&a, &b])?;
        let checked = cold::reconcile(
            archive_load(
                &a,
                &definition,
                &pins,
                &roster,
                record.build.report_pin,
                memory,
                &mut work,
            )?,
            archive_load(
                &b,
                &definition,
                &pins,
                &roster,
                record.build.report_pin,
                memory,
                &mut work,
            )?,
        )?;
        require(
            checked.definition().bundle.genesis.hash() == record.genesis
                && checked.inventory() == roster,
        )?;
        Ok(checked.recovery())
    }

    fn check(data: &Directory, stage: &Directory) -> Result<[Option<cold::Gap>; 2]> {
        let memory = nacre_host::available_memory()? / 4;
        let mut read = memory;
        let (_, record): (_, StageRecord) = completed(stage, &mut read)?;
        let network = Network::open(stage, &mut read)?;
        for name in ["first", "second"] {
            stage
                .child(name)?
                .child("archive")?
                .file(JOURNAL_IDENTITY)?;
        }
        let mut output = Output::new(data)?;
        let scratch = Pending::scratch(data, &mut output)?;
        paired(
            stage,
            &network,
            &record,
            memory,
            ArchiveWork::Published {
                scratch: &scratch.dir,
                output: &mut output,
            },
        )
    }

    fn create_charged(
        parent: &Directory,
        name: &str,
        output: &mut Output,
    ) -> io::Result<Directory> {
        output.charge(output.unit.get())?;
        parent.create(name)
    }

    struct StageInputs<'a> {
        network: &'a Network,
        raw: &'a Directory,
        catalog: &'a Directory,
        tokenizer: &'a Directory,
    }

    fn prepare_replica(
        replica: &Directory,
        inputs: &StageInputs<'_>,
        review: &Reviewed<'_>,
        roster: &[StagedObject],
        output: &mut Output,
    ) -> Result<()> {
        let definitions = create_charged(replica, "raw", output)?;
        let objects = create_charged(replica, "objects", output)?;
        let d3 = create_charged(replica, "tokenizer", output)?;
        create_charged(replica, "archive", output)?;
        for name in inputs.network.raw_names() {
            output.copy(inputs.raw, &definitions, name, MAX_DOCUMENT_BYTES as u64)?;
        }
        for artifact in nacre_text::ARTIFACTS {
            output.copy(inputs.tokenizer, &d3, artifact.name, artifact.length)?;
        }
        review.install(
            &objects.root,
            roster
                .iter()
                .map(|entry| (entry.key, read_object(inputs.catalog, entry.key))),
            output.available,
        )?;
        for entry in roster {
            output.charge(entry.bytes)?;
        }
        d3.sync()?;
        definitions.sync()?;
        replica.sync()?;
        Ok(())
    }

    fn stage(
        data: &Directory,
        objects: &Directory,
        name: &str,
        tokenizer: &str,
    ) -> Result<[Option<cold::Gap>; 2]> {
        let selected = data.child(name)?;
        let tokenizer_dir = data.child(tokenizer)?;
        disjoint(&[data, objects, &selected, &tokenizer_dir])?;
        check_tokenizer_files(&tokenizer_dir)?;
        let memory = nacre_host::available_memory()? / 4;
        let mut read = memory;
        let imported = objects.child("imported")?;
        let built = objects.child("built")?;
        let (import_pin, import): (_, ImportRecord) = completed(&imported, &mut read)?;
        require(
            import.tokenizer == tokenizer && import.tokenizer_pin == directory_pin(&tokenizer_dir)?,
        )?;
        require(member(&import.clearance))?;
        let (clearance_pin, _, _) = cleared_spec(&data.child(&import.clearance)?, &mut read)?;
        require(clearance_pin == import.clearance_pin)?;
        let (_, build): (_, BuildRecord) = completed(&built, &mut read)?;
        require(build.imported == import_pin)?;
        checked_report(&built, &build, &mut read)?;
        let roster = build.inventory()?;
        Reviewed::new(build.pins(), &roster)?;
        let catalog = built.child("objects")?;
        let network = Network::open(&selected, &mut read)?;
        let pins = network.pins();
        let raw = selected.child("raw")?;
        let raw_names = network.raw_names();
        raw.root.visit_regular_files(raw_names.count(), |name| {
            require(network.raw_names().any(|entry| entry == name))
        })?;
        let docs = network.documents();
        let raw_report = raw.read(pins.spec_name, MAX_DOCUMENT_BYTES as u64, &mut read)?;
        require(digest(&raw_report) == build.report_pin)?;
        let genesis = Genesis::decode_exact(pins.genesis.bytes)?;
        require(
            genesis.network.id() != u32::from_le_bytes(*b"NT1\0")
                && genesis.pool == build.pool
                && genesis.guards == build.suites,
        )?;
        let checked = genesis::verify(
            &network.definition(&docs),
            Some(&pins),
            |name| {
                let key = match name {
                    "pool.nbe" => ObjectKey::new(ObjectKind::Pool, build.pool),
                    "suites.nbe" => ObjectKey::new(ObjectKind::Suites, build.suites),
                    _ => return raw.file(name).map(|(file, length)| (length, file)),
                };
                catalog
                    .file(&DiskCatalog::relative_path(key))
                    .map(|(file, length)| (length, file))
            },
            &tokenizer_dir.path,
            definition_limits(memory),
            &host_budget(),
        )?;
        let record = StageRecord {
            definition: digest(&network.raw),
            genesis: checked.bundle.genesis.hash(),
            build,
        };
        let stages = data.optional(STAGES)?;
        if let Some(stages) = &stages {
            disjoint(&[stages, &selected, &tokenizer_dir, objects])?;
            data.sync()?;
            if let Some(dir) = stages.optional(name)? {
                let (_, prior): (_, StageRecord) = completed(&dir, &mut read)?;
                require(
                    prior.definition == record.definition
                        && prior.genesis == record.genesis
                        && prior.build == record.build,
                )?;
                checked_objects(&catalog, &roster)?;
                let recovery = check(data, &dir)?;
                stages.sync()?;
                return Ok(recovery);
            }
        }
        let mut output = Output::new(stages.as_ref().unwrap_or(data))?;
        let stages = if let Some(stages) = stages {
            stages
        } else {
            let stages = create_charged(data, STAGES, &mut output)?;
            data.sync()?;
            stages
        };
        output.charge(output.unit.get())?;
        let pending = Pending::new(&stages, name)?;
        output.write(&pending.dir, "definition.json", &network.raw)?;
        let expected = create_charged(&pending.dir, "pins", &mut output)?;
        for (name, raw) in PIN_FILES.into_iter().zip(&network.expected) {
            output.write(&expected, name, raw)?;
        }
        expected.sync()?;
        let reviewed = Reviewed::new(record.build.pins(), &roster)?;
        let inputs = StageInputs {
            network: &network,
            raw: &raw,
            catalog: &catalog,
            tokenizer: &tokenizer_dir,
        };
        for replica in ["first", "second"] {
            let replica = create_charged(&pending.dir, replica, &mut output)?;
            prepare_replica(&replica, &inputs, &reviewed, &roster, &mut output)?;
        }
        paired(
            &pending.dir,
            &network,
            &record,
            memory,
            ArchiveWork::Initialize(&mut output),
        )?;
        complete(&pending.dir, &mut output, record)?;
        pending.publish(name)?;
        Ok([None; 2])
    }

    fn error_code(error: &(dyn Error + 'static)) -> Code {
        if let Some(error) = error.downcast_ref::<io::Error>() {
            return match error.kind() {
                io::ErrorKind::PermissionDenied => Code::PermissionDenied,
                io::ErrorKind::NotFound => Code::MissingData,
                io::ErrorKind::StorageFull | io::ErrorKind::OutOfMemory => Code::LimitExceeded,
                io::ErrorKind::WouldBlock => Code::Busy,
                _ => error
                    .get_ref()
                    .map_or(Code::Unverified, |inner| error_code(inner)),
            };
        }
        if let Some(ReviewError::Incomplete(error)) = error.downcast_ref::<ReviewError>() {
            return error_code(error);
        }
        if let Some(error) = error.downcast_ref::<nacre_order::node::Failure>() {
            return match error {
                nacre_order::node::Failure::StagingCapacity(_) => Code::LimitExceeded,
                nacre_order::node::Failure::Io(error) => error_code(error),
                _ => Code::Unverified,
            };
        }
        if let Some(error) = error.downcast_ref::<genesis::Error>() {
            return match error {
                genesis::Error::Budget { .. }
                | genesis::Error::HostCapacity
                | genesis::Error::Overflow => Code::LimitExceeded,
                genesis::Error::Io(error) => error_code(error),
                _ => Code::Unverified,
            };
        }
        match error.downcast_ref::<nacre_exam::Error>() {
            Some(nacre_exam::Error::Limit(_)) => Code::LimitExceeded,
            Some(nacre_exam::Error::Missing(_)) => Code::MissingData,
            _ => Code::Unverified,
        }
    }

    pub(super) fn run(command: Command<'_>) -> std::result::Result<String, Failure> {
        let data = match command {
            Command::Import { objects, .. }
            | Command::Build { objects, .. }
            | Command::Stage { objects, .. } => objects.parent().ok_or(Failure::DataRootDenied)?,
            Command::Check { data, .. } => data,
        };
        let launcher = Launcher::for_data(data)?;
        let root = launcher.root(RootKind::Data)?.clone();
        let dir = || -> io::Result<Directory> {
            let file = unix::open(data, DIR, Mode::empty())?;
            let dir = Directory::open(data.to_path_buf(), file.into(), root)?;
            unix::flock(&dir.fd, FlockOperation::NonBlockingLockExclusive)?;
            Ok(dir)
        };
        let dir = dir().map_err(|error| Failure::Interface(error_code(&error)))?;
        let objects = |path: &Path| -> Result<Directory> {
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .filter(|name| member(name))
                .ok_or_else(invalid)?;
            require(
                path.as_os_str() == dir.path.join(name).as_os_str()
                    && !name.eq_ignore_ascii_case(STAGES),
            )?;
            Ok(dir.child(name)?)
        };
        let execute = || -> Result<String> {
            match command {
                Command::Import {
                    inventory,
                    objects: path,
                    tokenizer,
                } => {
                    import(&dir, &objects(path)?, inventory, tokenizer)?;
                    Ok("Exam import checked.\n".to_owned())
                }
                Command::Build {
                    objects: path,
                    report,
                    policy,
                } => {
                    build(&dir, &objects(path)?, report, policy)?;
                    Ok("Exam build checked.\n".to_owned())
                }
                Command::Stage {
                    definition,
                    objects: path,
                    tokenizer,
                } => {
                    let recovery = stage(&dir, &objects(path)?, definition, tokenizer)?;
                    Ok(recovery_note("Exam stage checked.\n", recovery))
                }
                Command::Check { definition, .. } => {
                    let recovery = check(&dir, &dir.child(STAGES)?.child(definition)?)?;
                    Ok(recovery_note("Genesis checked.\n", recovery))
                }
            }
        };
        execute().map_err(|error| Failure::Interface(error_code(error.as_ref())))
    }
}
// A check that needed the writing recovery path says so after its ordinary
// confirmation.
#[cfg(unix)]
fn recovery_note(confirmation: &str, recovery: [Option<crate::cold::Gap>; 2]) -> String {
    let mut text = confirmation.to_owned();
    for (replica, gap) in ["first", "second"].into_iter().zip(recovery) {
        if let Some(gap) = gap {
            text.push_str(&format!("Recovered {replica} archive: {gap}.\n"));
        }
    }
    text
}

#[cfg(all(unix, test))]
#[test]
fn operator_check_names_recovery_in_its_confirmation() {
    use crate::cold::Gap;

    assert_eq!(
        recovery_note("Genesis checked.\n", [None, None]),
        "Genesis checked.\n"
    );
    assert_eq!(
        recovery_note(
            "Exam stage checked.\n",
            [Some(Gap::Tail), Some(Gap::RuleSet)]
        ),
        "Exam stage checked.\nRecovered first archive: tail.\nRecovered second archive: rule-set.\n"
    );
    assert_eq!(
        recovery_note("Genesis checked.\n", [None, Some(Gap::Damaged)]),
        "Genesis checked.\nRecovered second archive: damaged.\n"
    );
}

#[cfg(unix)]
fn charge_output(
    available: &mut nacre_host::publish::StorageAllowance,
    unit: std::num::NonZeroU64,
    length: u64,
) -> std::io::Result<()> {
    let allocation_units = length.div_ceil(unit.get());
    available.check(nacre_host::publish::StorageCharge {
        allocation_unit: unit,
        allocation_units,
        entries: 1,
    })?;
    available.bytes -= allocation_units * unit.get();
    available.entries -= 1;
    Ok(())
}

#[cfg(all(unix, test))]
#[test]
fn operator_publication_allowances_are_cumulative() {
    use nacre_host::publish::StorageAllowance;

    let unit = std::num::NonZeroU64::new(4096).unwrap();
    let demand = 3 * unit.get();
    for bytes in [demand - 1, demand, demand + 1] {
        let mut available = StorageAllowance { bytes, entries: 2 };
        charge_output(&mut available, unit, 1).unwrap();
        let previous = available;
        assert_eq!(
            charge_output(&mut available, unit, 4097).is_ok(),
            bytes >= demand
        );
        if bytes < demand {
            assert_eq!(available, previous);
            charge_output(&mut available, unit, 4096).unwrap();
        } else {
            assert_eq!(available.bytes, bytes - demand);
        }
        assert_eq!(available.entries, 0);
    }
    for entries in [1, 2, 3] {
        let mut available = StorageAllowance {
            bytes: demand,
            entries,
        };
        charge_output(&mut available, unit, 1).unwrap();
        assert_eq!(
            charge_output(&mut available, unit, 4097).is_ok(),
            entries >= 2
        );
    }
    let mut available = StorageAllowance::UNLIMITED;
    assert!(charge_output(&mut available, unit, u64::MAX).is_err());
    assert_eq!(available, StorageAllowance::UNLIMITED);
}
