use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nacre_codec::{Decode, Encode, Hash, HashContext, Network, h, merkle_root};
use nacre_model::Profile;
use nacre_replay::{NodeFilePin, NodePins, NodeTrace, Traces};
use nacre_rules::{Formats, GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "nacre-t4-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn bytes(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn object(kind: &str, tag: HashContext, wire: &[u8], transport: Option<u8>) -> Value {
    let prefix = transport.map_or_else(Vec::new, |kind| vec![1, 0, kind]);
    let id = h(tag, &[prefix.as_slice(), wire].concat());
    json!({ "type": kind, "tag": tag.as_str(), "id": hex(&id),
        "nbe": hex(wire), "prefix": hex(&prefix), "inputs": {} })
}

fn wire(record: &Value) -> Vec<u8> {
    bytes(record["nbe"].as_str().unwrap())
}

fn test_origin() -> (GenesisBundle, Hash, Value) {
    let official: Value =
        serde_json::from_slice(&fs::read(root().join("spec/traces/00-genesis.json")).unwrap())
            .unwrap();
    let records = official["objects"].as_array().unwrap();
    let one = |kind: &str| records.iter().find(|row| row["type"] == kind).unwrap();
    let formats = Formats::decode_exact(&wire(one("Formats"))).unwrap();
    let definitions: [Vec<u8>; 16] = std::array::from_fn(|file| {
        let id = hex(&formats.catalog()[file].definition);
        wire(
            records
                .iter()
                .find(|row| row["type"] == "FormatDefinition" && row["id"] == id)
                .unwrap(),
        )
    });
    let mut spec = wire(one("UpgradeSpec"));
    spec.extend_from_slice(b"\nDisposable T4 reader test, isolated definition.\n");
    let documents =
        GenesisDocuments::from_raw(&spec, definitions.each_ref().map(Vec::as_slice)).unwrap();
    let pool = PoolCommitments::from_raw(&wire(one("Pool")), &wire(one("Suites"))).unwrap();
    let origin = GenesisBundle::build(
        Network::from_id(4).unwrap(),
        600_000,
        Profile::NacreTiny,
        &documents,
        &ParameterTable::private_tiny(),
        pool,
    )
    .unwrap();
    let mut selected: Vec<_> = records
        .iter()
        .filter(|row| {
            matches!(
                row["type"].as_str(),
                Some(
                    "Formats"
                        | "FormatDefinition"
                        | "Pool"
                        | "Suites"
                        | "ParameterTable"
                        | "RewardTable"
                        | "Scorer"
                        | "Coefficients"
                        | "InverseRoot"
                        | "Tokenizer"
                        | "Manifest"
                )
            )
        })
        .cloned()
        .collect();
    selected.extend([
        object("UpgradeSpec", HashContext::UpgradeSpec, &spec, None),
        object(
            "Genesis",
            HashContext::Genesis,
            &origin.genesis.encode_to_vec(),
            None,
        ),
        object(
            "RuleSet",
            HashContext::Rules,
            &origin.rules.encode_to_vec(),
            None,
        ),
        object(
            "State",
            HashContext::State,
            &origin.state.encode_to_vec(),
            None,
        ),
        object(
            "UpgradeState",
            HashContext::UpgradeState,
            &origin.upgrade.encode_to_vec(),
            None,
        ),
    ]);
    let file = json!({ "block": hex(&origin.genesis.hash()), "height": 0, "objects": selected });
    (origin, documents.source_revision(), file)
}

fn empty_child(origin: &GenesisBundle) -> (Hash, Hash, Value) {
    let genesis = origin.genesis.hash();
    let body = [6, 0, 0, 0, 0, 0, 0];
    let body_id = h(HashContext::BlockBody, &body);
    let mut state = origin.state.clone();
    state.supply = nacre_rewards::BLOCK_PAY;
    let state_id = state.hash();
    let empty = h(HashContext::MerkleEmpty, &[]);
    let mut wire = vec![6, 0];
    4u32.encode(&mut wire);
    0u32.encode(&mut wire);
    genesis.encode(&mut wire);
    1u64.encode(&mut wire);
    genesis.encode(&mut wire);
    1_200_000u64.encode(&mut wire);
    8u64.encode(&mut wire);
    for id in [
        [0; 32],
        origin.genesis.rules,
        origin.genesis.parameters,
        origin.genesis.pool,
        origin.genesis.guards,
        origin.genesis.zero_model,
        state_id,
    ] {
        id.encode(&mut wire);
    }
    0u32.encode(&mut wire);
    for _ in 0..3 {
        empty.encode(&mut wire);
    }
    0u64.encode(&mut wire);
    empty.encode(&mut wire);
    0u64.encode(&mut wire);
    origin.initial_target.encode(&mut wire);
    0u64.encode(&mut wire);
    body_id.encode(&mut wire);
    (body.len() as u64).encode(&mut wire);
    merkle_root(&[body]).encode(&mut wire);
    0u128.encode(&mut wire);
    false.encode(&mut wire);
    wire.resize(591, 0);
    for nonce in 0u128.. {
        wire[575..].copy_from_slice(&nonce.to_le_bytes());
        let hash = nacre_rules::work_hash(&genesis, &wire).unwrap();
        if nacre_rules::check_work_digest(hash, 8).is_ok() {
            break;
        }
    }
    let id = h(HashContext::BlockHeader, &wire);
    let mut ancestry = 6u16.encode_to_vec();
    genesis.encode(&mut ancestry);
    1u8.encode(&mut ancestry);
    ancestry.extend_from_slice(&wire);
    let file = json!({ "block": hex(&id), "height": 1,
        "blocks": [{
            "block": hex(&id), "height": 1, "parent": hex(&genesis), "body": hex(&body_id),
            "state": hex(&state_id), "model": hex(&origin.genesis.zero_model), "chainwork": 8,
            "inputs": {"registrations":[], "transactions":[], "receipts":[], "payloads":[]},
            "settlement": {"burned":0, "closing_supply":nacre_rewards::BLOCK_PAY}
        }],
        "objects": [
            object("BlockHeader", HashContext::BlockHeader, &wire, None),
            object("BlockBody", HashContext::BlockBody, &body, None),
            object("State", HashContext::State, &state.encode_to_vec(), None),
            object("Ancestry", HashContext::TransportObject, &ancestry, Some(56)),
            object("UpgradeState", HashContext::UpgradeState, &origin.upgrade.encode_to_vec(), None)
        ]
    });
    (id, state_id, file)
}

fn write_files(directory: &Path, revision: Hash, files: &[(&str, &Value)]) {
    let mut sums = String::new();
    for (name, value) in files {
        let json = serde_json::to_vec(value).unwrap();
        fs::write(directory.join(name), &json).unwrap();
        use std::fmt::Write;
        writeln!(sums, "{}  {name}", hex(&Sha256::digest(&json))).unwrap();
    }
    fs::write(directory.join("SHA256SUMS"), sums).unwrap();
    fs::write(directory.join("SOURCE_REVISION"), hex(&revision)).unwrap();
}

#[test]
fn isolated_origin_occurrences_and_rehashed_corruption() {
    let scratch = Scratch::new();
    let (origin, revision, genesis_file) = test_origin();
    let (tip, state, mut child) = empty_child(&origin);
    let genesis = origin.genesis.hash();
    let files = [
        NodeFilePin {
            name: "origin.json",
            parent: None,
            tip: genesis,
            height: 0,
            state: origin.state.hash(),
        },
        NodeFilePin {
            name: "child.json",
            parent: Some(genesis),
            tip,
            height: 1,
            state,
        },
    ];
    let pins = NodePins {
        source_revision: revision,
        genesis,
        activation: None,
        files: &files,
    };
    write_files(
        &scratch.0,
        revision,
        &[("origin.json", &genesis_file), ("child.json", &child)],
    );
    let trace = NodeTrace::load(&scratch.0, &pins).unwrap();
    let inventory = trace.coverage();
    assert_eq!(inventory["UpgradeState"], 2);
    assert_eq!(inventory["BlockHeader"], 1);
    assert_eq!(
        inventory.values().sum::<usize>(),
        genesis_file["objects"].as_array().unwrap().len()
            + child["objects"].as_array().unwrap().len()
    );
    assert!(Traces::load_from(root(), &scratch.0).is_err());
    let wrong = NodePins {
        source_revision: nacre_rules::SOURCE_REVISION,
        ..pins.clone()
    };
    assert!(
        NodeTrace::load(&scratch.0, &wrong)
            .unwrap_err()
            .to_string()
            .contains("source revision")
    );
    let bad_pins = [
        files[0],
        NodeFilePin {
            state: [55; 32],
            ..files[1]
        },
    ];
    let wrong = NodePins {
        files: &bad_pins,
        ..pins.clone()
    };
    assert!(
        NodeTrace::load(&scratch.0, &wrong)
            .unwrap_err()
            .to_string()
            .contains("closing state")
    );

    let ancestry = &mut child["objects"][3];
    let mut valid = wire(ancestry);
    valid[2] ^= 1;
    *ancestry = object("Ancestry", HashContext::TransportObject, &valid, Some(56));
    write_files(
        &scratch.0,
        revision,
        &[("origin.json", &genesis_file), ("child.json", &child)],
    );
    let error = NodeTrace::load(&scratch.0, &pins).unwrap_err().to_string();
    assert!(error.contains("Ancestry checked links"), "{error}");
    println!("{error}");
}

#[test]
fn rehashed_active_history_checks_each_side_and_count() {
    let scratch = Scratch::new();
    let (origin, revision, mut file) = test_origin();
    let genesis = origin.genesis.hash();
    let files = [NodeFilePin {
        name: "origin.json",
        parent: None,
        tip: genesis,
        height: 0,
        state: origin.state.hash(),
    }];
    let pins = NodePins {
        source_revision: revision,
        genesis,
        activation: None,
        files: &files,
    };
    let vectors =
        fs::read_to_string(root().join("reference/traces-node/wire/reader-vectors.txt")).unwrap();
    let row = vectors
        .lines()
        .find_map(|line| line.strip_prefix("high "))
        .unwrap();
    let row = bytes(row);
    let mut result = vec![3, 0];
    result.resize(98, 0);
    result.extend_from_slice(&row);
    let records = file["objects"].as_array_mut().unwrap();
    let index = records.len();
    records.push(object("ExamResult", HashContext::ExamResult, &result, None));
    write_files(&scratch.0, revision, &[("origin.json", &file)]);
    assert_eq!(
        NodeTrace::load(&scratch.0, &pins).unwrap().coverage()["ExamResult"],
        1
    );
    let history_offset = 98 + 39;
    for (row, reason) in [
        (
            {
                let mut wrong = result.clone();
                wrong[history_offset] = 0;
                wrong
            },
            "item history count",
        ),
        (
            {
                let mut wrong = result.clone();
                wrong[history_offset] |= 128;
                wrong.insert(history_offset + 1, 0);
                wrong
            },
            "non-minimal varint",
        ),
        (
            {
                let mut wrong = result.clone();
                wrong[history_offset + 1..history_offset + 5]
                    .copy_from_slice(&154_880u32.to_le_bytes());
                wrong
            },
            "item history vocabulary",
        ),
        (
            {
                let mut wrong = result.clone();
                let tail = wrong.len();
                wrong[tail - 4..].copy_from_slice(&154_880u32.to_le_bytes());
                wrong
            },
            "item history vocabulary",
        ),
        (
            {
                let mut wrong = result.clone();
                wrong.push(1);
                wrong
            },
            "trailing ExamResult",
        ),
        (
            {
                let mut wrong = result.clone();
                wrong[0] = 4;
                wrong
            },
            "record version 4",
        ),
    ] {
        file["objects"][index] = object("ExamResult", HashContext::ExamResult, &row, None);
        write_files(&scratch.0, revision, &[("origin.json", &file)]);
        let error = NodeTrace::load(&scratch.0, &pins).unwrap_err().to_string();
        assert!(
            error
                .to_lowercase()
                .contains(reason.to_lowercase().as_str()),
            "{error}"
        );
        println!("{error}");
    }
}
