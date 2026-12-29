use std::{path::Path, sync::OnceLock};

use nacre_codec::Network;
use nacre_exam::{CatalogSource, Fixture, ObjectKey};
use nacre_model::Profile;
use nacre_order::node::Coordinator;
use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};

#[derive(Clone, Copy)]
pub(in crate::local) struct Source;

pub(in crate::local) type Node = Coordinator<Source, Fixture>;

fn fixture_objects() -> &'static TraceFile {
    static OBJECTS: OnceLock<TraceFile> = OnceLock::new();
    OBJECTS.get_or_init(|| fixture_genesis_objects(repository()).unwrap())
}

fn repository() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

impl CatalogSource for Source {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(fixture_objects()
            .get(key.kind.name(), &key.id)
            .map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
    }
}

pub(in crate::local) fn open_node(path: &Path) -> Node {
    let objects = fixture_objects();
    let object = |kind, summary| {
        let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects.get(kind, &id).unwrap().wire()
    };
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let documents = live_documents(repository()).unwrap();
    let pool =
        PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap();
    let bundle = GenesisBundle::build(
        Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &documents,
        &table,
        pool,
    )
    .unwrap();
    Coordinator::fixture(path, &bundle.genesis, &table, Source, vec![]).unwrap()
}
