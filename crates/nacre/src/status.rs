//! Pinned node definition and daemon catalog source.

use std::{
    fmt::Write,
    fs::File,
    io::{self, Read, Take},
};

use nacre_codec::{Decode, Hash};
use nacre_exam::{CatalogReadBudget, CatalogSource, CatalogStream, ObjectKey};
use nacre_model::Profile;
use nacre_rules::{
    DEFINITION_FILES, FOUNDING_TYPED_INPUTS, FoundingProfile, GENESIS_BYTES, Genesis,
    GenesisBundle, GenesisDocuments, MAX_DOCUMENT_BYTES, MAX_TABLE_BYTES, ParameterTable,
    PoolCommitments, is_founding_document_name,
};

use crate::{
    failure::Failure,
    local::{manifest::schema::Code, roots::Root, startup_step},
};

const OVERSIZED: &str = "object exceeds its byte limit";
pub(crate) const INITIAL_INPUTS: &str = "initial-inputs";
/// The directory of the seventeen founding sources of a founding definition
/// (spec 16 Founding catalog), as the founding export writes it: the
/// report-bearing founding document under its own name and the sixteen
/// definitions 00..15 under their published filenames. Typed `.nbe` inputs
/// may sit beside them. An earlier definition takes its documents from the
/// executable and has no such directory.
pub(crate) const FOUNDING_DEFINITION: &str = "definition";
/// The most entries a founding definition directory may hold: the sources
/// and the typed inputs of the export.
const DEFINITION_ENTRIES: usize = 64;

/// Keep the installed definition together. Older data roots have the
/// same files directly under the root.
pub(crate) fn definition_root(dir: &Root) -> Result<(Root, &'static str), Failure> {
    match dir.open_dir(INITIAL_INPUTS) {
        Ok(inputs) => Ok((inputs, INITIAL_INPUTS)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok((dir.clone(), "")),
        Err(error) => Err(Failure::input_io(error)),
    }
}

pub(crate) fn open_tokenizer_dir(dir: &Root) -> Result<Root, Failure> {
    definition_root(dir)?
        .0
        .open_dir("tokenizer")
        .map_err(Failure::input_io)
}

fn hex(value: &Hash) -> String {
    hex_bytes(value)
}

fn hex_bytes(value: &[u8]) -> String {
    let mut result = String::with_capacity(2 * value.len());
    for byte in value {
        write!(result, "{byte:02x}").expect("write to string");
    }
    result
}

fn read(root: &Root, path: &str, max: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    root.open_read(path)?
        .take((max as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, OVERSIZED));
    }
    Ok(bytes)
}

#[derive(Clone)]
pub(crate) struct Objects(Root, Layout);

/// Object filenames under the approved objects root. The legacy read
/// fixtures name objects by ID. Typed inventory names carry the kind as well.
#[derive(Clone, Copy)]
enum Layout {
    Legacy,
    #[cfg(test)]
    #[cfg_attr(
        not(unix),
        allow(
            dead_code,
            reason = "Only the Unix checked-archive harness opens a node from this layout"
        )
    )]
    Inventory,
}

pub(crate) fn local_genesis(dir: &Root) -> Result<(Genesis, ParameterTable), Failure> {
    read_genesis(&definition_root(dir)?.0)
}

fn read_genesis(dir: &Root) -> Result<(Genesis, ParameterTable), Failure> {
    use Code::{Unverified, WrongBranch};

    let genesis = Genesis::decode_exact(
        &startup_step!(
            "definition-genesis",
            read(dir, "genesis.nbe", GENESIS_BYTES)
        )
        .map_err(Failure::input_io)?,
    )
    .map_err(|_| Unverified)?;
    let table = decode_table(
        &startup_step!(
            "definition-parameters",
            read(dir, "parameters.nbe", MAX_TABLE_BYTES)
        )
        .map_err(Failure::input_io)?,
    )?;
    if table.hash() != genesis.parameters {
        return Err(WrongBranch.into());
    }
    Ok((genesis, table))
}

/// Decode an installed table under the one schema that takes it: the
/// prepared and active tables, or the 193-row founding table. The schemas
/// are disjoint, so no table decodes under both.
fn decode_table(raw: &[u8]) -> Result<ParameterTable, Failure> {
    ParameterTable::decode_exact(raw)
        .or_else(|_| ParameterTable::decode_founding(raw))
        .map_err(|_| Code::Unverified.into())
}

pub(crate) fn local_definition(
    dir: &Root,
) -> Result<(GenesisBundle, ParameterTable, Objects, Hash), Failure> {
    read_definition(&definition_root(dir)?.0)
}

/// The installed definition of a home, as `read_definition` checks it.
pub(crate) fn local_installed(dir: &Root) -> Result<Installed, Failure> {
    read_installed(&definition_root(dir)?.0)
}

pub(crate) fn read_definition(
    dir: &Root,
) -> Result<(GenesisBundle, ParameterTable, Objects, Hash), Failure> {
    let installed = read_installed(dir)?;
    let order_definition = installed.order_definition();
    Ok((
        installed.bundle,
        installed.table,
        installed.objects,
        order_definition,
    ))
}

/// A checked installed definition: the genesis objects it derives, its
/// parameter table, its catalog and the format catalog of its documents.
pub(crate) struct Installed {
    pub bundle: GenesisBundle,
    pub table: ParameterTable,
    pub objects: Objects,
    pub formats: nacre_rules::Formats,
}

impl Installed {
    /// The 06 format definition of the installed documents.
    pub(crate) fn order_definition(&self) -> Hash {
        self.formats.catalog()[6].definition
    }

    /// Whether the definition is the founding catalog: the exact founding
    /// table, Pool 4 policy 2 and the seventeen founding sources.
    pub(crate) fn founding(&self) -> bool {
        self.table.is_founding()
    }
}

/// Rebuild the installed genesis from its own inputs. An earlier table
/// takes the documents pinned in the executable, the Pool 2 commitments and
/// the policy-0 derivation. The founding table takes only the installed
/// founding sources, Pool 4 policy 2 and the founding derivation, checked
/// again with `verify_founding`. A definition that mixes the two (founding
/// sources beside an earlier table, either Pool under the other table, or a
/// founding table without its sources) is refused.
pub(crate) fn read_installed(dir: &Root) -> Result<Installed, Failure> {
    use Code::{Unverified, WrongBranch};

    let (genesis, table) = read_genesis(dir)?;
    let objects =
        startup_step!("definition-objects", dir.open_dir("objects")).map_err(Failure::input_io)?;
    let pool = startup_step!(
        "definition-pool",
        read(&objects, &hex(&genesis.pool), MAX_DOCUMENT_BYTES)
    )
    .map_err(Failure::input_io)?;
    let guards = startup_step!(
        "definition-guards",
        read(&objects, &hex(&genesis.guards), MAX_DOCUMENT_BYTES)
    )
    .map_err(Failure::input_io)?;
    let tiny = nacre_store::Manifest::genesis(Profile::NacreTiny)
        .map_err(|_| Unverified)?
        .model_hash();
    let profile = if genesis.zero_model == tiny {
        Profile::NacreTiny
    } else {
        Profile::Nacre
    };
    let documents = match dir.open_dir(FOUNDING_DEFINITION) {
        Ok(documents) => Some(documents),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(Failure::input_io(error)),
    };
    let (bundle, formats) = if table.is_founding() {
        let documents = documents.ok_or(Code::MissingData)?;
        let sources = founding_sources(&documents)?;
        let derived = nacre_rules::founding(
            &sources.document,
            sources.definitions.each_ref().map(Vec::as_slice),
            &table,
            FoundingProfile {
                network: genesis.network,
                time_ms: genesis.time_ms,
                model: profile,
                pool: &pool,
                suites: &guards,
            },
        )
        .map_err(|_| Unverified)?;
        if derived.genesis != genesis {
            return Err(WrongBranch.into());
        }
        nacre_rules::verify_founding(
            &derived,
            &genesis,
            &derived.rules,
            derived.formats(),
            &table,
        )
        .map_err(|_| Unverified)?;
        let formats = derived.formats().clone();
        let bundle = GenesisBundle {
            genesis: derived.genesis,
            rules: derived.rules,
            state: derived.state,
            upgrade: derived.upgrade,
            zero_model: derived.zero_model,
            initial_target: derived.initial_target,
        };
        (bundle, formats)
    } else {
        // Founding sources select only the founding table.
        if documents.is_some() {
            return Err(Unverified.into());
        }
        let documents = GenesisDocuments::pinned().map_err(|_| Unverified)?;
        let pool = PoolCommitments::from_raw(&pool, &guards).map_err(|_| Unverified)?;
        let bundle = GenesisBundle::build(
            genesis.network,
            genesis.time_ms,
            profile,
            &documents,
            &table,
            pool,
        )
        .map_err(|_| Unverified)?;
        if bundle.genesis != genesis {
            return Err(WrongBranch.into());
        }
        (bundle, documents.formats().clone())
    };
    Ok(Installed {
        bundle,
        table,
        objects: Objects(objects, Layout::Legacy),
        formats,
    })
}

/// The raw founding sources of a founding definition directory.
pub(crate) struct FoundingSources {
    /// The founding document's name in the directory.
    pub name: String,
    pub document: Vec<u8>,
    /// Definitions 00..15 in file order.
    pub definitions: [Vec<u8>; 16],
}

/// Read the founding sources of a founding definition directory, each
/// within the 10 document limit. The founding document is its one member
/// outside the exact reserved definition and typed input names.
pub(crate) fn founding_sources(documents: &Root) -> Result<FoundingSources, Failure> {
    let mut names = Vec::new();
    startup_step!(
        "definition-documents",
        documents.visit_regular_files(DEFINITION_ENTRIES, |name| {
            if !DEFINITION_FILES.contains(&name) && !FOUNDING_TYPED_INPUTS.contains(&name) {
                names.push(name.to_owned());
            }
            Ok(())
        })
    )
    .map_err(Failure::input_io)?;
    let name = match names.as_slice() {
        [name] if is_founding_document_name(name) => name.clone(),
        [] => return Err(Code::MissingData.into()),
        _ => return Err(Code::Unverified.into()),
    };
    let read = |name: &str| {
        startup_step!(
            "definition-documents",
            read(documents, name, MAX_DOCUMENT_BYTES)
        )
        .map_err(Failure::input_io)
    };
    let document = read(&name)?;
    let mut definitions: [Vec<u8>; 16] = Default::default();
    for (raw, file) in definitions.iter_mut().zip(DEFINITION_FILES) {
        *raw = read(file)?;
    }
    Ok(FoundingSources {
        name,
        document,
        definitions,
    })
}

pub(crate) fn catalog_io(error: io::Error) -> nacre_exam::Error {
    // The catalog API already carries a typed I/O error through its text error.
    nacre_exam::Error::Text(nacre_text::Error::Io(error))
}

impl Objects {
    /// Serve the typed inventory that the raw definition loader checked. Only
    /// the private checked-archive harness opens a node from this layout.
    #[cfg(test)]
    #[cfg_attr(
        not(unix),
        allow(
            dead_code,
            reason = "Only the Unix checked-archive harness opens a node from this layout"
        )
    )]
    pub(crate) fn inventory(root: Root) -> Self {
        Self(root, Layout::Inventory)
    }

    fn open(&self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<CatalogFile>> {
        let name = match self.1 {
            Layout::Legacy => hex(&key.id),
            #[cfg(test)]
            Layout::Inventory => crate::local::objects::DiskCatalog::relative_path(key),
        };
        let file = match self.0.open_read(&name) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(catalog_io(error)),
        };
        CatalogFile::checked(file, max_bytes, || {
            nacre_exam::Error::Storage(OVERSIZED.into())
        })
        .map(Some)
    }

    /// A launch inventory never carries the reserved replay convention,
    /// even as legal public-format NBE. Sources are always copied whole.
    fn launch_object(&self, key: ObjectKey, raw: Vec<u8>) -> nacre_exam::Result<Vec<u8>> {
        #[cfg(test)]
        if matches!(self.1, Layout::Inventory) && key.kind == nacre_exam::ObjectKind::Source {
            let source = nacre_exam::Source::decode_exact(&raw)?;
            if source.uri.as_str().starts_with("urn:t1:")
                || source.transform.as_str() == "t1-symbols-v1"
            {
                return Err(nacre_exam::Error::Invalid("fixture source"));
            }
        }
        let _ = key;
        Ok(raw)
    }

    fn streamed(&self, key: ObjectKey) -> nacre_exam::Result<()> {
        #[cfg(test)]
        if matches!(self.1, Layout::Inventory) && key.kind == nacre_exam::ObjectKind::Source {
            return Err(nacre_exam::Error::Invalid("streamed launch source"));
        }
        let _ = key;
        Ok(())
    }
}

impl CatalogSource for Objects {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        let Some(mut file) = startup_step!("publisher", self.open(key, max_bytes))? else {
            return Ok(None);
        };
        let length = file.length();
        let raw = read_catalog_bytes(&mut file, length, key)?;
        self.launch_object(key, raw).map(Some)
    }

    fn fetch_metered(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        let Some(file) = startup_step!("publisher", self.open(key, max_bytes))? else {
            return Ok(None);
        };
        let CatalogStream { length, mut reader } = file.reserve(max_bytes, budget)?;
        let raw = read_catalog_bytes(&mut reader, length, key)?;
        self.launch_object(key, raw).map(Some)
    }

    fn open_metered<'a>(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &'a mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<CatalogStream<'a>>> {
        self.streamed(key)?;
        let Some(file) = startup_step!("publisher-stream", self.open(key, max_bytes))? else {
            return Ok(None);
        };
        file.reserve(max_bytes, budget).map(Some)
    }
}

/// Collect an exact frame from a catalog file or its reserved stream.
pub(crate) fn read_catalog_bytes(
    input: &mut dyn Read,
    length: usize,
    key: ObjectKey,
) -> nacre_exam::Result<Vec<u8>> {
    let mut raw = Vec::new();
    raw.try_reserve_exact(length)
        .map_err(|_| nacre_codec::Error::AllocationFailed)?;
    raw.resize(length, 0);
    input.read_exact(&mut raw).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof && error.raw_os_error().is_none() {
            nacre_exam::Error::WrongCopy(key)
        } else {
            catalog_io(error)
        }
    })?;
    if length == 0 {
        // An empty frame still needs an EOF check.
        let mut extra = [0];
        match input.read(&mut extra) {
            Ok(0) => {}
            Ok(_) => return Err(nacre_exam::Error::WrongCopy(key)),
            Err(error) => return Err(catalog_io(error)),
        }
    }
    Ok(raw)
}

/// A framed catalog copy from a file opened at byte zero.
pub(crate) struct CatalogFile {
    length: usize,
    input: Take<File>,
}

impl CatalogFile {
    #[cfg(test)]
    #[cfg_attr(
        not(unix),
        allow(
            dead_code,
            reason = "Only the Unix checked-archive harness opens a node from this layout"
        )
    )]
    pub(crate) fn new(file: File, length: usize) -> Self {
        Self {
            length,
            input: file.take(length as u64),
        }
    }

    pub(crate) fn checked(
        file: File,
        max_bytes: usize,
        overlength: impl FnOnce() -> nacre_exam::Error,
    ) -> nacre_exam::Result<Self> {
        let length = file.metadata().map_err(catalog_io)?.len();
        if length > max_bytes as u64 {
            return Err(overlength());
        }
        Ok(Self {
            length: length as usize,
            input: file.take(length),
        })
    }

    pub(crate) fn length(&self) -> usize {
        self.length
    }

    pub(crate) fn bytes_read(&self) -> usize {
        self.length - self.input.limit() as usize
    }

    pub(crate) fn reserve(
        self,
        max_bytes: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<CatalogStream<'_>> {
        let length = self.length;
        if length > budget.limit(max_bytes)? {
            return Err(budget.exhausted());
        }
        budget.charge(length)?;
        Ok(CatalogStream {
            length,
            reader: Box::new(ReservedCatalogFile { file: self, budget }),
        })
    }
}

impl Read for CatalogFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.input.read(buf)?;
        // Check for growth without reading past the approved framing length.
        if !buf.is_empty()
            && self.input.limit() == 0
            && self.input.get_ref().metadata()?.len() > self.length as u64
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "catalog file grew during read",
            ));
        }
        Ok(count)
    }
}

struct ReservedCatalogFile<'a> {
    file: CatalogFile,
    budget: &'a mut dyn CatalogReadBudget,
}

impl Read for ReservedCatalogFile<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl Drop for ReservedCatalogFile<'_> {
    fn drop(&mut self) {
        self.budget.settle(self.file.length, self.file.bytes_read());
    }
}

/// A status reply without its live host measurements (`resources`).
/// Memory and disk use change between two reads; every other field of two
/// answers from the same checked pin must still match.
#[cfg(test)]
pub(crate) fn without_live_resources(reply: &serde_json::Value) -> serde_json::Value {
    let mut reply = reply.clone();
    if let Some(data) = reply
        .get_mut("data")
        .and_then(serde_json::Value::as_object_mut)
    {
        data.remove("resources");
    }
    reply
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use nacre_codec::Encode;
    use nacre_exam::{Error, ObjectKind};

    use super::*;
    use crate::local::roots::tests::TestTree;

    fn approved(tree: &TestTree) -> Root {
        #[cfg(unix)]
        return Root::test_approved(&tree.0);
        #[cfg(windows)]
        return tree.root();
    }

    #[derive(Debug, Default)]
    struct Meter {
        remaining: usize,
        settled: Vec<(usize, usize)>,
    }

    impl CatalogReadBudget for Meter {
        fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
            Ok(max_bytes.min(self.remaining))
        }

        fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
            self.remaining = self
                .remaining
                .checked_sub(bytes)
                .ok_or_else(|| self.exhausted())?;
            Ok(())
        }

        fn settle(&mut self, reserved: usize, consumed: usize) {
            self.remaining += reserved - consumed;
            self.settled.push((reserved, consumed));
        }

        fn exhausted(&mut self) -> Error {
            Error::Limit("test read allowance")
        }
    }

    #[test]
    fn definition_checks_each_input_from_the_daemon_root() {
        let tree = TestTree::new();
        let root = approved(&tree);
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let fixture = nacre_replay::fixture_genesis_objects(repo).unwrap();
        let genesis =
            Genesis::decode_exact(fixture.get("Genesis", &fixture.tip()).unwrap().wire()).unwrap();
        let parameters = ParameterTable::private_tiny();
        let objects = tree.0.join("objects");
        fs::create_dir(&objects).unwrap();
        let files = [
            (tree.0.join("genesis.nbe"), genesis.encode_to_vec()),
            (tree.0.join("parameters.nbe"), parameters.encode_to_vec()),
            (
                objects.join(hex(&genesis.pool)),
                fixture.get("Pool", &genesis.pool).unwrap().wire().to_vec(),
            ),
            (
                objects.join(hex(&genesis.guards)),
                fixture
                    .get("Suites", &genesis.guards)
                    .unwrap()
                    .wire()
                    .to_vec(),
            ),
        ];
        for (path, raw) in &files {
            fs::write(path, raw).unwrap();
        }
        let (bundle, table, _, definition) = local_definition(&root).unwrap();
        assert_eq!(bundle.genesis, genesis);
        assert_eq!(table.hash(), parameters.hash());
        assert_eq!(
            definition,
            GenesisDocuments::pinned().unwrap().formats().catalog()[6].definition
        );

        for (path, raw) in &files {
            fs::remove_file(path).unwrap();
            assert!(
                matches!(
                    local_definition(&root),
                    Err(Failure::Interface(Code::MissingData))
                ),
                "{path:?}"
            );
            fs::write(path, [raw.as_slice(), &[0]].concat()).unwrap();
            assert!(
                matches!(
                    local_definition(&root),
                    Err(Failure::Interface(Code::Unverified))
                ),
                "{path:?}"
            );
            fs::write(path, raw).unwrap();
        }
        let mut wrong = genesis;
        wrong.initial_state[0] ^= 1;
        fs::write(&files[0].0, wrong.encode_to_vec()).unwrap();
        assert!(matches!(
            local_definition(&root),
            Err(Failure::Interface(Code::WrongBranch))
        ));
        fs::write(&files[0].0, &files[0].1).unwrap();
        fs::rename(objects, tree.0.join("local-objects")).unwrap();
        assert!(matches!(
            local_definition(&root),
            Err(Failure::Interface(Code::MissingData))
        ));
    }

    #[test]
    fn limited_fetch_distinguishes_absence_and_refusals() {
        let tree = TestTree::new();
        let mut source = Objects(approved(&tree), Layout::Legacy);
        let key = ObjectKey::new(ObjectKind::Pool, [1; 32]);
        let path = tree.0.join(hex(&key.id));
        let mut meter = Meter {
            remaining: 3,
            ..Meter::default()
        };

        assert!(source.fetch_metered(key, 5, &mut meter).unwrap().is_none());
        assert!(source.open_metered(key, 5, &mut meter).unwrap().is_none());
        fs::create_dir(&path).unwrap();
        let refused = source.fetch_metered(key, 5, &mut meter);
        #[cfg(unix)]
        assert!(matches!(
            refused,
            Err(Error::Text(nacre_text::Error::Io(error))) if error.kind() == io::ErrorKind::InvalidData
        ));
        #[cfg(windows)]
        assert!(matches!(
            refused,
            Err(Error::Text(nacre_text::Error::Io(_)))
        ));
        fs::remove_dir(&path).unwrap();
        fs::write(&path, b"copy").unwrap();
        assert!(matches!(
            source.fetch_metered(key, 5, &mut meter),
            Err(Error::Limit("test read allowance"))
        ));
        assert!(matches!(
            source.open_metered(key, 5, &mut meter),
            Err(Error::Limit("test read allowance"))
        ));
        meter.remaining = 5;
        assert!(
            matches!(source.fetch_metered(key, 3, &mut meter), Err(Error::Storage(message)) if message == OVERSIZED)
        );
        assert!(
            matches!(source.open_metered(key, 3, &mut meter), Err(Error::Storage(message)) if message == OVERSIZED)
        );
        assert_eq!(meter.remaining, 5);
        assert!(meter.settled.is_empty());
        assert_eq!(
            source.fetch_metered(key, 4, &mut meter).unwrap().unwrap(),
            b"copy"
        );
        assert_eq!(meter.remaining, 1);
        assert_eq!(meter.settled, [(4, 4)]);
        meter.remaining = 4;
        assert_eq!(
            source.fetch_metered(key, 5, &mut meter).unwrap().unwrap(),
            b"copy"
        );
        assert_eq!(meter.remaining, 0);
        fs::write(&path, []).unwrap();
        assert_eq!(
            source.fetch_metered(key, 0, &mut meter).unwrap(),
            Some(Vec::new())
        );
        assert_eq!(meter.settled, [(4, 4), (4, 4), (0, 0)]);
    }

    // Windows pins the file against the concurrent writes this fixture uses.
    #[cfg(unix)]
    #[test]
    fn stream_settles_unread_partial_short_and_failed_reads() {
        let tree = TestTree::new();
        let mut source = Objects(approved(&tree), Layout::Legacy);
        let key = ObjectKey::new(ObjectKind::Pool, [1; 32]);
        let path = tree.0.join(hex(&key.id));
        let mut meter = Meter {
            remaining: 12,
            ..Meter::default()
        };
        fs::write(&path, b"copy").unwrap();

        drop(source.open_metered(key, 4, &mut meter).unwrap().unwrap());
        let mut stream = source.open_metered(key, 4, &mut meter).unwrap().unwrap();
        let mut prefix = [0; 1];
        stream.reader.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"c");
        drop(stream);

        let mut stream = source.open_metered(key, 4, &mut meter).unwrap().unwrap();
        assert_eq!(stream.length, 4);
        fs::write(&path, b"co").unwrap();
        assert!(
            matches!(read_catalog_bytes(&mut stream.reader, stream.length, key), Err(Error::WrongCopy(actual)) if actual == key)
        );
        drop(stream);

        fs::write(&path, b"copy").unwrap();
        let mut stream = source.open_metered(key, 4, &mut meter).unwrap().unwrap();
        fs::write(&path, b"copy+").unwrap();
        assert_eq!(
            stream.reader.read_exact(&mut [0; 4]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        drop(stream);

        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        let file = CatalogFile::checked(file, 5, || unreachable!()).unwrap();
        let mut stream = file.reserve(5, &mut meter).unwrap();
        assert!(matches!(
            read_catalog_bytes(&mut stream.reader, stream.length, key),
            Err(Error::Text(nacre_text::Error::Io(error))) if error.raw_os_error() == Some(rustix::io::Errno::BADF.raw_os_error())
        ));
        drop(stream);

        assert_eq!(meter.settled, [(4, 0), (4, 1), (4, 2), (4, 4), (5, 0)]);
        assert_eq!(meter.remaining, 5);
    }
}
