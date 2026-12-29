//! A disposable founding definition laid out as provisioning reads it.
//!
//! The genesis is derived as the order crate's founding network tests derive
//! theirs: the founding sources of this tree (spec 16 as the founding
//! document, then definitions 00..15), the exact starting founding table of
//! the model profile with the default bound money, and a test-only catalog:
//! for tiny the checked fixture catalog with its stored Pool in the Pool 4
//! policy 2 form, for production the synthetic policy 3 catalog of
//! `tests/fixtures`. No production amount, time or catalog is used.

use std::{fs, path::Path};

use nacre_codec::{Decode, Encode, Network};
use nacre_exam::{Pool, SafetyPool};
use nacre_model::Profile;
use nacre_rules::{
    DEFINITION_FILES, DEFINITION_PATHS, FoundingBundle, FoundingProfile, Genesis, ParameterTable,
    SafetyMoney,
};

#[path = "../fixtures/text_catalog.rs"]
pub(crate) mod text_catalog;

pub(crate) const FOUNDING_TIME: u64 = 1_800_000_000_000;

/// The founding definition directory of a bundle and the founding
/// document's name in it, as the founding export writes them.
pub(crate) const DOCUMENTS: &str = "definition";
pub(crate) const DOCUMENT: &str = "founding.md";

fn repo() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// The exact starting founding table of a model profile.
pub(crate) fn founding_table(profile: Profile) -> ParameterTable {
    let money = SafetyMoney::default();
    match profile {
        Profile::NacreTiny => ParameterTable::founding_tiny(money),
        Profile::Nacre => ParameterTable::founding(money),
    }
    .unwrap()
}

/// The raw founding document and definitions 00..15 of this tree.
pub(crate) fn founding_sources() -> (Vec<u8>, [Vec<u8>; 16]) {
    let spec = repo().join("spec");
    let document = fs::read(spec.join("16-safety.md")).unwrap();
    let definitions = DEFINITION_PATHS.map(|name| fs::read(spec.join(name)).unwrap());
    (document, definitions)
}

fn hex(id: nacre_codec::Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

/// Write `genesis.nbe`, `parameters.nbe`, the whole catalog under
/// `objects/` by lowercase ID and the founding sources under `definition/`
/// into `dir`. `create_dir` makes each child directory as the platform's
/// product directories need. Returns the derivation.
pub(crate) fn write_founding_definition(
    dir: &Path,
    network: Network,
    profile: Profile,
    create_dir: impl Fn(&Path),
) -> FoundingBundle {
    // The founding catalog of the profile: kind, ID and wire of every
    // object but the Pool, then the founding Pool and Suites.
    let (objects, pool, suites) = match profile {
        Profile::NacreTiny => {
            let fixture = nacre_replay::fixture_genesis_objects(repo()).unwrap();
            let stored =
                Genesis::decode_exact(fixture.get("Genesis", &fixture.tip()).unwrap().wire())
                    .unwrap();
            let pool =
                Pool::decode_exact(fixture.get("Pool", &stored.pool).unwrap().wire()).unwrap();
            let suites = fixture
                .get("Suites", &stored.guards)
                .unwrap()
                .wire()
                .to_vec();
            let pool = SafetyPool {
                loss: pool.loss,
                suites: pool.suites,
            }
            .encode_to_vec();
            let objects: Vec<_> = fixture
                .records()
                .filter(|record| {
                    matches!(
                        record.kind(),
                        "Blob" | "Source" | "Document" | "Problem" | "Shard" | "Suites"
                    )
                })
                .map(|record| (record.id(), record.wire().to_vec()))
                .collect();
            (objects, pool, suites)
        }
        Profile::Nacre => {
            let catalog = text_catalog::text_catalog();
            let objects = catalog
                .objects
                .into_iter()
                .map(|object| (object.id, object.wire))
                .collect();
            (objects, catalog.pool_wire, catalog.suites_wire)
        }
    };
    let table = founding_table(profile);
    let (document, definitions) = founding_sources();
    let bundle = nacre_rules::founding(
        &document,
        definitions.each_ref().map(Vec::as_slice),
        &table,
        FoundingProfile {
            network,
            time_ms: FOUNDING_TIME,
            model: profile,
            pool: &pool,
            suites: &suites,
        },
    )
    .unwrap();
    fs::write(dir.join("genesis.nbe"), bundle.genesis.encode_to_vec()).unwrap();
    fs::write(dir.join("parameters.nbe"), table.encode_to_vec()).unwrap();
    let objects_dir = dir.join("objects");
    create_dir(&objects_dir);
    for (id, wire) in &objects {
        fs::write(objects_dir.join(hex(*id)), wire).unwrap();
    }
    fs::write(objects_dir.join(hex(bundle.genesis.pool)), &pool).unwrap();
    let documents = dir.join(DOCUMENTS);
    create_dir(&documents);
    fs::write(documents.join(DOCUMENT), &document).unwrap();
    for (name, raw) in DEFINITION_FILES.into_iter().zip(&definitions) {
        fs::write(documents.join(name), raw).unwrap();
    }
    // A typed input of the export, which the node does not read.
    fs::write(documents.join("parameters.nbe"), table.encode_to_vec()).unwrap();
    bundle
}

/// The stored Pool 2 of the fixture catalog under its own ID, for a mixed
/// definition that pairs it with founding inputs.
#[allow(dead_code, reason = "Only the provisioning test mixes the Pool forms")]
pub(crate) fn write_stored_pool(objects: &Path) -> nacre_codec::Hash {
    let fixture = nacre_replay::fixture_genesis_objects(repo()).unwrap();
    let stored =
        Genesis::decode_exact(fixture.get("Genesis", &fixture.tip()).unwrap().wire()).unwrap();
    let wire = fixture.get("Pool", &stored.pool).unwrap().wire();
    fs::write(objects.join(hex(stored.pool)), wire).unwrap();
    stored.pool
}
