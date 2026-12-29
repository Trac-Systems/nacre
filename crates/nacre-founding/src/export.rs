//! Export exactly the public files of a checked founding definition.
//!
//! The definition is re-derived from its `raw/` inputs and compared with its
//! record and `pins/` first. Catalog objects are copied from the offline
//! workspace, where staging names them `<kind>-<id>`, to the bare `<id>`
//! names the installer reads. Each object is reconciled by kind, ID, length
//! and bytes while the catalog is walked from its roots: an ID reached as
//! two kinds, a missing object or a catalog beyond the installer bounds
//! refuses. The finished bundle is verified exactly as a receiving host
//! would verify it before it is published, then its inventory is written
//! separately.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use nacre_codec::Hash;
use nacre_exam::{Catalog, CatalogPins, CatalogSource, ObjectKey, StagedObject};
use nacre_rules::DEFINITION_FILES;

use crate::{
    Error, Result,
    bundle::{
        BUNDLE_NAME, DEFINITION_DIR, Entry, GENESIS, INVENTORY_VERSION, Inventory, LICENSE,
        MAX_CATALOG_BYTES, MAX_CATALOG_OBJECTS, OBJECTS_DIR, PARAMETERS, Role, TOKENIZER_DIR,
    },
    derive::{self, Derived, PIN_FILES, Settings, TYPED_INPUTS},
    files,
    generate::{self, DefinitionRecord, PINS_DIR, RAW_DIR},
    hex,
    verify::{self, Expectations, Verified},
};

pub struct Export {
    pub definition: PathBuf,
    pub objects: PathBuf,
    pub tokenizer: PathBuf,
    pub bundle: PathBuf,
    pub inventory: PathBuf,
}

/// Re-derive a definition directory and require its record and pins.
pub fn checked_definition(
    definition: &Path,
    objects: &Path,
) -> Result<(Settings, Derived, derive::Sources)> {
    let record = DefinitionRecord::read(definition)?;
    let settings = record.settings()?;
    let sources =
        generate::read_sources(&definition.join(RAW_DIR), &settings.spec, settings.profile)?;
    let (pool, suites) = generate::staged_roots(objects, derive::report_roots(&sources.spec)?)?;
    let derived = derive::derive(&settings, &sources, &pool, &suites)?;
    let pins = definition.join(PINS_DIR);
    for ((name, pin), (id, expected)) in PIN_FILES
        .iter()
        .zip(&derived.pins)
        .zip(derived.ids.iter().zip(&record.expected))
    {
        let raw = files::read(&pins.join(name), pin.len() as u64)?;
        if raw != *pin || id != expected {
            return Err(Error::refused(format!(
                "definition pin {name} differs from the derivation"
            )));
        }
    }
    if record.spec_hash != derived.spec_hash {
        return Err(Error::refused(
            "definition spec_hash differs from the derivation",
        ));
    }
    Ok((settings, derived, sources))
}

/// Copy the reached catalog from the staged `<kind>-<id>` workspace to bare
/// IDs, reconciling every object.
struct StagedCatalog<'a> {
    staged: &'a Path,
    output: PathBuf,
    written: BTreeMap<Hash, StagedObject>,
    bytes: u64,
    failure: Option<Error>,
}

impl StagedCatalog<'_> {
    fn fail(&mut self, error: Error) -> nacre_exam::Error {
        let text = error.to_string();
        self.failure.get_or_insert(error);
        nacre_exam::Error::Storage(text)
    }
}

impl CatalogSource for StagedCatalog<'_> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        let path = self.staged.join(generate::staged_name(key.kind, &key.id));
        if std::fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(None);
        }
        let max = max_bytes.min(key.kind.max_bytes()) as u64;
        files::read(&path, max)
            .map(Some)
            .map_err(|error| self.fail(error))
    }

    fn retain(&mut self, object: StagedObject, raw: &[u8]) -> nacre_exam::Result<()> {
        if let Some(previous) = self.written.insert(object.key.id, object) {
            let error = Error::refused(format!(
                "object ID {} collides as {} and {}",
                hex::encode(&object.key.id),
                previous.key.kind.name(),
                object.key.kind.name()
            ));
            return Err(self.fail(error));
        }
        self.bytes = self.bytes.saturating_add(object.bytes);
        if self.written.len() as u64 > MAX_CATALOG_OBJECTS || self.bytes > MAX_CATALOG_BYTES {
            let error = Error::refused(format!(
                "the catalog exceeds the installer bounds of {MAX_CATALOG_OBJECTS} objects \
                 and {MAX_CATALOG_BYTES} bytes"
            ));
            return Err(self.fail(error));
        }
        if raw.len() as u64 != object.bytes {
            return Err(self.fail(Error::refused("staged object length changed")));
        }
        files::write_new(&self.output.join(hex::encode(&object.key.id)), raw)
            .map_err(|error| self.fail(error))
    }
}

pub fn export(args: &Export) -> Result<Verified> {
    if args.bundle.file_name().and_then(|name| name.to_str()) != Some(BUNDLE_NAME) {
        return Err(Error::usage(format!(
            "the bundle directory is named {BUNDLE_NAME}"
        )));
    }
    files::absent(&args.inventory)?;
    if args.inventory.starts_with(&args.bundle) {
        return Err(Error::usage("the inventory is written outside the bundle"));
    }
    let (settings, derived, sources) = checked_definition(&args.definition, &args.objects)?;
    generate::check_tokenizer_dir(&args.tokenizer)?;
    let tokenizer = nacre_text::Tokenizer::load(&args.tokenizer)?;

    let publication = files::Publication::new(&args.bundle)?;
    let root = publication.path();
    files::write_new(&root.join(GENESIS), &derived.pins[5])?;
    files::write_new(&root.join(PARAMETERS), &sources.parameters)?;

    let definition = root.join(DEFINITION_DIR);
    files::create_dir(&definition)?;
    let spec = &settings.spec;
    files::write_new(&definition.join(spec), &sources.spec)?;
    for (name, raw) in DEFINITION_FILES.iter().zip(&sources.definitions) {
        files::write_new(&definition.join(name), raw)?;
    }
    for name in &TYPED_INPUTS[1..] {
        files::write_new(&definition.join(name), sources.typed(name))?;
    }

    let tokenizer_dir = root.join(TOKENIZER_DIR);
    files::create_dir(&tokenizer_dir)?;
    for pin in nacre_text::ARTIFACTS {
        let raw = files::read(&args.tokenizer.join(pin.name), pin.length)?;
        files::write_new(&tokenizer_dir.join(pin.name), &raw)?;
    }
    files::write_new(&tokenizer_dir.join(LICENSE), nacre_text::TOKENIZER_LICENSE)?;

    let output = root.join(OBJECTS_DIR);
    files::create_dir(&output)?;
    let mut catalog = StagedCatalog {
        staged: &args.objects,
        output,
        written: BTreeMap::new(),
        bytes: 0,
        failure: None,
    };
    let genesis = &derived.bundle.genesis;
    let pins = CatalogPins {
        pool: genesis.pool,
        suites: genesis.guards,
        tokenizer: genesis.tokenizer,
    };
    if let Err(error) = Catalog::stage(pins, &tokenizer, &mut catalog) {
        return Err(catalog.failure.take().unwrap_or_else(|| error.into()));
    }

    let mut entries = Vec::new();
    for name in files::tree(root)? {
        let raw = files::read(&files::join(root, &name), u64::MAX)?;
        let kind = match Role::of(&name)? {
            Role::Object(id) => catalog.written[&id].key.kind.name(),
            role => role.kind().expect("member kind"),
        };
        entries.push(Entry {
            name,
            kind: kind.into(),
            length: raw.len() as u64,
            sha256: verify::sha256(&raw),
        });
    }
    let inventory = Inventory {
        version: INVENTORY_VERSION,
        genesis: hex::encode(&derived.genesis_id()),
        source_revision: hex::encode(&derived.source_revision),
        files: entries,
    };
    let verified = verify::verify_with(
        root,
        &inventory,
        &Expectations {
            genesis: Some(derived.genesis_id()),
            revision: Some(derived.source_revision),
        },
    )?;
    publication.publish()?;
    files::write_new(&args.inventory, &inventory.to_bytes())?;
    Ok(verified)
}

/// G, the bundle and catalog counts and the inventory path.
pub fn summary(verified: &Verified, inventory: &Path) -> String {
    format!(
        "G {}\nbundle-files {}\nbundle-bytes {}\ncatalog-objects {}\ncatalog-bytes {}\ninventory {}\n",
        hex::encode(&verified.derived.genesis_id()),
        verified.files,
        verified.bytes,
        verified.catalog_objects,
        verified.catalog_bytes,
        inventory.display()
    )
}
