//! Checked test network archives for the parent-status and live-trial cases.

use std::{
    path::Path,
    sync::{Arc, OnceLock},
};

use nacre_exam::{CatalogSource, ObjectKey};
use nacre_model::Profile;
use nacre_order::node::{At, BlockInput, Check, Coordinator, Select};
use nacre_replay::{Archive, Stage, Traces, fixture_dir, parse_hash};
use nacre_rules::{Genesis, GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments};

pub(super) fn traces() -> &'static Traces {
    static TRACES: OnceLock<Traces> = OnceLock::new();
    TRACES.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let archive = Traces::load_from(&root, fixture_dir(&root)).unwrap();
        assert_eq!(archive.archive(), Archive::Current);
        archive
    })
}

pub(super) fn bundle(genesis: &Genesis) -> GenesisBundle {
    let pool = PoolCommitments::from_raw(
        traces()
            .get(Stage::Genesis, "Pool", &genesis.pool)
            .unwrap()
            .wire(),
        traces()
            .get(Stage::Genesis, "Suites", &genesis.guards)
            .unwrap()
            .wire(),
    )
    .unwrap();
    GenesisBundle::build(
        genesis.network,
        genesis.time_ms,
        Profile::NacreTiny,
        &GenesisDocuments::pinned().unwrap(),
        &ParameterTable::private_tiny(),
        pool,
    )
    .unwrap()
}

pub(super) fn registration_ids(stage: Stage, height: u64) -> Vec<&'static str> {
    traces().block(stage, height).unwrap().summary["inputs"]["registrations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect()
}

/// The first trial's ranking: the landing at height 18, the last block of
/// the trial that starts at height 1, orders every commitment it considered.
fn first_trial_landing() -> &'static serde_json::Value {
    &traces().block(Stage::MainOne, 18).unwrap().summary["improvement"]
}

/// The landing's entry for a commitment enrolled at height 1.
fn first_trial_entry(commit: &str) -> &'static serde_json::Value {
    first_trial_landing()["ordered"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["height"] == 1 && entry["id"] == commit)
        .unwrap_or_else(|| panic!("the first trial's landing does not rank {commit}"))
}

/// Two commitments enrolled at height 1, so both had the trial that starts
/// there: one the landing did not admit, then the one it admitted. The roles
/// come from the landing's decisions. A later block may repeat either
/// registration, and the landing ignores that repeat.
pub(super) fn first_trial_commitments() -> (&'static str, &'static str) {
    let enrolled = registration_ids(Stage::MainOne, 1);
    let admitted = first_trial_landing()["admitted"].as_array().unwrap();
    let [landed] = admitted.as_slice() else {
        panic!("expected one admitted commitment");
    };
    let landed = landed.as_str().unwrap();
    assert!(enrolled.contains(&landed));
    assert_eq!(first_trial_entry(landed)["decision"], "selected");
    let missed = enrolled
        .iter()
        .copied()
        .find(|&id| id != landed)
        .expect("expected an enrolled commitment that did not land");
    assert_ne!(first_trial_entry(missed)["decision"], "selected");
    (missed, landed)
}

/// The author the first trial's landing records for a commitment enrolled
/// at height 1.
pub(super) fn first_trial_author(commit: &str) -> &'static str {
    first_trial_entry(commit)["author"].as_str().unwrap()
}

pub(super) fn open(
    data: &Path,
    bundle: &GenesisBundle,
    table: &ParameterTable,
) -> Coordinator<impl CatalogSource + Clone + use<>> {
    let source = |key: ObjectKey, _| {
        Ok(traces()
            .get(Stage::Genesis, key.kind.name(), &key.id)
            .ok()
            .map(|record| record.wire().to_vec()))
    };
    Coordinator::open(
        data,
        bundle,
        table,
        Arc::new(nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap()),
        source,
        vec![],
        Check::Sample,
    )
    .unwrap()
}

pub(super) fn publish(
    data: &Path,
    bundle: &GenesisBundle,
    stage: Stage,
    heights: std::ops::RangeInclusive<u64>,
) -> At {
    let mut node = open(data, bundle, &ParameterTable::private_tiny());
    let bytes = |kind, id| traces().get(stage, kind, &id).unwrap().wire().to_vec();
    let mut last = None;
    for height in heights {
        let block = traces().block(stage, height).unwrap();
        let payloads = block.summary["inputs"]["payloads"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| {
                let id = parse_hash(id.as_str().unwrap()).unwrap();
                (id, bytes("EditPayload", id))
            })
            .collect();
        let id = node
            .stage(BlockInput {
                header: bytes("BlockHeader", block.id),
                body: bytes("BlockBody", block.body),
                payloads,
            })
            .unwrap();
        assert_eq!(id, block.id);
        last = Some(id);
    }
    node.follow([]).unwrap();
    let at = node.read(Select::Head).unwrap().at();
    assert_eq!(Some(at.block_id), last);
    at
}
