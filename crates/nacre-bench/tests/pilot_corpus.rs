mod support;

use std::{collections::BTreeMap, fs, path::Path};

use nacre_bench::{
    Result,
    block::{
        Allowance, Block, Case, CheckedExample, Definition, Error, Example, Expected, Model, Pin,
        Receipt, RejectionReceipt, Resource, Workload, check_closure, owner_length, package_bytes,
        preflight, verify_package,
    },
    hex,
};
use nacre_codec::{Decode, Encode, Hash, HashContext, h, merkle_root};
use nacre_exam::{ObjectKey, ObjectKind, StageUsage};
use nacre_model::Profile;
use nacre_order::{BlockHeader, node::At};
use nacre_rules::{DEFINITION_PATHS, Genesis, ParameterTable};
use nacre_store::{Point, Release};
use nacre_text::ARTIFACTS;
use serde_json::Value;

const PART: u64 = 1_048_576;
const KINDS: [ObjectKind; 7] = [
    ObjectKind::Blob,
    ObjectKind::Source,
    ObjectKind::Document,
    ObjectKind::Problem,
    ObjectKind::Shard,
    ObjectKind::Suites,
    ObjectKind::Pool,
];

fn unhex(raw: &str) -> Vec<u8> {
    assert_eq!(raw.len() % 2, 0);
    (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect()
}

fn id(value: &Value) -> Hash {
    unhex(value.as_str().unwrap()).try_into().unwrap()
}

fn record<'a>(trace: &'a Value, owner: &str, key: Option<Hash>) -> &'a Value {
    let objects = trace["objects"].as_array().unwrap();
    let mut matched = objects
        .iter()
        .filter(|object| object["type"] == owner && key.is_none_or(|key| key == id(&object["id"])));
    let object = matched.next().unwrap();
    assert!(matched.next().is_none());
    object
}

fn raw(object: &Value) -> Vec<u8> {
    unhex(object["nbe"].as_str().unwrap())
}

fn name(kind: &str, id: Hash) -> String {
    format!("{kind}-{}", hex(&id))
}

fn write_object(root: &Path, object: &Value) -> Result<Pin> {
    let pin = Pin {
        id: id(&object["id"]),
        bytes: raw(object).len() as u64,
    };
    fs::write(
        root.join(name(object["type"].as_str().unwrap(), pin.id)),
        raw(object),
    )?;
    Ok(pin)
}

fn copy(root: &Path, src: &Path, member: &str) -> Result<u64> {
    let bytes = fs::read(src.join(member))?;
    fs::write(root.join(Path::new(member).file_name().unwrap()), &bytes)?;
    Ok(bytes.len() as u64)
}

fn test_dir(parent: &Path, name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};
        Directory::open(&parent.canonicalize()?)?.create_private_child(&Name::text(name)?)?;
    }
    #[cfg(not(windows))]
    fs::create_dir(parent.join(name))?;
    Ok(())
}

fn block(root: &Path, trace: &Value, summary: &Value, genesis: &Genesis) -> Result<Block<'static>> {
    let header = write_object(
        root,
        record(trace, "BlockHeader", Some(id(&summary["block"]))),
    )?;
    let body = write_object(root, record(trace, "BlockBody", Some(id(&summary["body"]))))?;
    let receipt = Receipt {
        release: Release::new(
            genesis.network.id(),
            0,
            header.id,
            Point {
                height: summary["height"].as_u64().unwrap(),
                model: id(&summary["model"]),
            },
        )?,
        state: id(&summary["state"]),
        ledger: id(&summary["settlement"]["ledger"]),
        receipts: h(HashContext::MerkleEmpty, &[]),
        chainwork: summary["chainwork"].as_u64().unwrap().into(),
        checkpoint: (0, genesis.hash()),
    };
    Ok(Block {
        header,
        body,
        detached: &[],
        payloads: &[],
        expected: Expected::Applied(receipt),
    })
}

fn check(
    case: &Example<'_>,
    scratch: &Path,
    limits: Allowance,
) -> std::result::Result<CheckedExample, Error> {
    let result = preflight(&[Case::PinnedExample(case)], scratch, limits);
    assert_eq!(fs::read_dir(scratch).unwrap().count(), 0);
    result
}

fn add_one(limits: Allowance, resource: Resource, delta: i64) -> Allowance {
    let mut limits = limits;
    let value = match resource {
        Resource::Input => &mut limits.input_bytes,
        Resource::ColdFiles => &mut limits.cold_files,
        Resource::Index => &mut limits.index_entries,
        Resource::Memory => &mut limits.memory_bytes,
        Resource::Scratch => &mut limits.scratch_bytes,
        Resource::Verification => &mut limits.verification_bytes,
    };
    *value = value.checked_add_signed(delta).unwrap();
    limits
}

fn resources() -> [Resource; 6] {
    [
        Resource::Input,
        Resource::ColdFiles,
        Resource::Index,
        Resource::Memory,
        Resource::Scratch,
        Resource::Verification,
    ]
}

fn bounds(case: &mut Example<'_>, scratch: &Path, demand: Allowance) -> Result<()> {
    assert!(matches!(
        preflight(&[], scratch, demand),
        Err(Error::Damaged(_))
    ));
    assert!(matches!(
        preflight(
            &[Case::PinnedExample(case), Case::PinnedExample(case)],
            scratch,
            demand
        ),
        Err(Error::Damaged("expected exactly one case record"))
    ));
    assert!(matches!(
        preflight(&[Case::HostRecord], scratch, demand),
        Err(Error::Unmeasured("public-format host reader"))
    ));
    for resource in resources() {
        let limits = add_one(demand, resource, -1);
        assert!(
            matches!(check(case, scratch, limits), Err(Error::Exhausted {resource: refused, required, available}) if refused == resource && required == available + 1)
        );
    }

    let slack = resources()
        .into_iter()
        .fold(demand, |limits, resource| add_one(limits, resource, 2));
    for resource in resources() {
        for delta in [-1, 0, 1] {
            assert_eq!(
                demand.check(add_one(slack, resource, delta - 2)).is_ok(),
                delta >= 0
            );
        }
    }

    let table = ParameterTable::private_tiny();
    for (name, stage) in [
        (
            "StageBytes",
            (|bytes| StageUsage {
                bytes,
                ..StageUsage::default()
            }) as fn(u64) -> StageUsage,
        ),
        ("StageObjects", |objects| StageUsage {
            objects,
            ..StageUsage::default()
        }),
        ("StageParts", |parts| StageUsage {
            parts,
            ..StageUsage::default()
        }),
    ] {
        let cap = table.value(10, name).unwrap() as u64;
        for value in [cap - 1, cap, cap + 1] {
            assert_eq!(check_closure(&table, stage(value)).is_ok(), value <= cap);
        }
    }
    let workload = case.workload;
    for height in [0, 1, 2] {
        case.workload.parent.height = height;
        assert_eq!(case.demand().is_ok(), height == 1);
    }
    case.workload = workload;
    for extent in [0, 1, 2] {
        case.workload.block_count = extent;
        assert_eq!(case.demand().is_ok(), extent == 1);
    }
    case.workload = workload;

    let old = case.definition.genesis.bytes;
    for bytes in [old - 1, old, old + 1] {
        case.definition.genesis.bytes = bytes;
        assert_eq!(case.demand().is_ok(), bytes == old);
    }
    case.definition.genesis.bytes = old;
    let old = case.definition.spec_bytes;
    for (bytes, ok) in [
        (0, false),
        (1, true),
        (2, true),
        (PART - 1, true),
        (PART, true),
        (PART + 1, false),
    ] {
        case.definition.spec_bytes = bytes;
        assert_eq!(case.demand().is_ok(), ok);
    }
    case.definition.spec_bytes = old;

    for kind in KINDS {
        let max = kind.max_bytes() as u64;
        for (bytes, ok) in [
            (0, false),
            (1, true),
            (2, true),
            (max - 1, true),
            (max, true),
            (max + 1, false),
        ] {
            assert_eq!(owner_length(kind.name(), bytes, 1, max).is_ok(), ok);
        }
    }

    for (body, payloads, expected) in [
        (0, [0, 0], 0),
        (1, [4, 3], 8),
        (1, [3, 4], 8),
        (1, [4, 4], 9),
    ] {
        assert_eq!(package_bytes(body, payloads)?, expected);
    }
    assert_eq!(package_bytes(u64::MAX - 2, [1, 1])?, u64::MAX);
    assert!(matches!(
        package_bytes(u64::MAX - 2, [1, 2]),
        Err(Error::Overflow)
    ));
    Ok(())
}

fn ordered_parts(mut header: BlockHeader) -> Result<()> {
    let a = vec![1; 4];
    let b = vec![2; 3];
    let a_pin = Pin {
        id: h(HashContext::EditPayload, &a),
        bytes: 4,
    };
    let b_pin = Pin {
        id: h(HashContext::EditPayload, &b),
        bytes: 3,
    };
    let payloads = BTreeMap::from([(a_pin.id, a.clone()), (b_pin.id, b.clone())]);
    for actual in [PART - 1, PART, PART + 1, 2 * PART + 1] {
        let body = vec![3; (actual - 11) as usize];
        let raw = [body.as_slice(), &a, &b, &a].concat();
        header.part_root = merkle_root(&raw.chunks(PART as usize).collect::<Vec<_>>());
        for declared in [actual - 1, actual, actual + 1] {
            header.package_bytes = declared;
            assert_eq!(
                verify_package(&header, &body, &[a_pin, b_pin, a_pin], &payloads).is_ok(),
                declared == actual
            );
        }
        header.package_bytes = actual;
        assert!(matches!(
            verify_package(&header, &body, &[b_pin, a_pin, a_pin], &payloads),
            Err(Error::Damaged("ordered package part root"))
        ));
        let short = Pin { bytes: 3, ..a_pin };
        header.package_bytes = actual - 1;
        assert!(matches!(
            verify_package(&header, &body, &[a_pin, b_pin, short], &payloads),
            Err(Error::Length {
                owner: "payload length",
                actual: 4,
                expected: 3
            })
        ));
    }
    Ok(())
}

#[test]
fn pilot_block_authenticated_corpus() -> Result<()> {
    let root = support::TestDirectory::new("corpus")?;
    for name in ["inputs", "scratch", "destination"] {
        test_dir(root.path(), name)?;
    }
    let inputs = root.path().join("inputs");
    let scratch = root.path().join("scratch");
    let destination = root.path().join("destination");
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let spec = repo.join("spec");
    let trace: Value = serde_json::from_slice(&fs::read(spec.join("traces/00-genesis.json"))?)?;
    let branch: Value = serde_json::from_slice(&fs::read(spec.join("traces/01.json"))?)?;
    let genesis_raw = raw(record(&trace, "Genesis", None));
    let genesis = Genesis::decode_exact(&genesis_raw)?;
    let genesis_id = id(&trace["block"]);
    assert_eq!(genesis.hash(), genesis_id);
    assert_eq!(id(&trace["source_revision"]), nacre_rules::SOURCE_REVISION);
    fs::write(inputs.join("Genesis"), &genesis_raw)?;
    let definition_bytes = DEFINITION_PATHS.map(|name| copy(&inputs, &spec, name).unwrap());
    let spec_bytes = copy(&inputs, &spec, "README.md")?;
    let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .map(Into::into)
        .unwrap_or_else(|| repo.join(".local/inputs/tokenizer"));
    for artifact in ARTIFACTS {
        assert_eq!(copy(&inputs, &tokenizer, artifact.name)?, artifact.length);
    }
    let mut catalog = Vec::new();
    let mut usage = StageUsage::default();
    for object in trace["objects"].as_array().unwrap() {
        if let Some(kind) = KINDS.iter().find(|kind| object["type"] == kind.name()) {
            let pin = write_object(&inputs, object)?;
            catalog.push((ObjectKey::new(*kind, pin.id), pin.bytes));
            usage.bytes += pin.bytes;
            usage.objects += 1;
            usage.parts += pin.bytes.div_ceil(PART);
        }
    }
    assert!(usage.objects > 0);
    catalog.sort_unstable();
    let parameters = raw(record(&trace, "ParameterTable", None));
    fs::write(inputs.join("ParameterTable"), &parameters)?;
    let write = |kind| -> Result<u64> {
        let bytes = raw(record(&trace, kind, None));
        fs::write(inputs.join(kind), &bytes)?;
        Ok(bytes.len() as u64)
    };
    let manifest = write_object(&inputs, record(&trace, "Manifest", None))?;
    let history = [block(&inputs, &branch, &branch["blocks"][0], &genesis)?];
    let blocks = [block(&inputs, &branch, &branch["blocks"][1], &genesis)?];
    let Expected::Applied(parent) = history[0].expected else {
        unreachable!()
    };
    let mut case = Example {
        root: &inputs,
        definition: Definition {
            genesis: Pin {
                id: genesis_id,
                bytes: 274,
            },
            source_revision: nacre_rules::SOURCE_REVISION,
            spec_bytes,
            definition_bytes,
            parameters: Pin {
                id: id(&trace["parameters"]),
                bytes: parameters.len() as u64,
            },
            reward_bytes: write("RewardTable")?,
            coefficients_bytes: write("Coefficients")?,
            inverse_root_bytes: write("InverseRoot")?,
            pool: id(&trace["pool"]),
            suites: id(&trace["guards"]),
            profile: Profile::NacreTiny,
            splits: &[],
            split_id: h(HashContext::ForkId, b"nacre branch snapshot splits v1"),
            catalog: &catalog,
            catalog_usage: usage,
        },
        model: Model {
            manifest,
            fields: &[],
        },
        genesis: Receipt {
            release: Release::new(
                genesis.network.id(),
                0,
                genesis_id,
                Point {
                    height: 0,
                    model: manifest.id,
                },
            )?,
            state: id(&trace["initial_state"]),
            ledger: id(&trace["ledger"]),
            receipts: h(HashContext::MerkleEmpty, &[]),
            chainwork: 0,
            checkpoint: (0, genesis_id),
        },
        workload: Workload {
            run: [1; 32],
            controller: [2; 32],
            attempt: [3; 32],
            build: None,
            device: None,
            parent: At {
                network: genesis.network.id(),
                fork: 0,
                height: 1,
                block_id: parent.release.block_id,
            },
            block_count: 1,
        },
        history: &history,
        blocks: &blocks,
    };
    let demand = case.demand()?;
    // Count demand with the actual staged files and package extents as an oracle.
    let entries = fs::read_dir(&inputs)?.collect::<std::io::Result<Vec<_>>>()?;
    let bytes = entries
        .iter()
        .map(|file| file.metadata().unwrap().len())
        .sum::<u64>();
    let extra = catalog
        .iter()
        .filter(|(key, _)| [ObjectKind::Pool, ObjectKind::Suites].contains(&key.kind))
        .map(|(_, length)| length)
        .sum::<u64>();
    let packages = history[0].body.bytes + blocks[0].body.bytes;
    assert_eq!(demand.cold_files, entries.len() as u64 + 2);
    assert_eq!(demand.input_bytes, bytes + extra);
    assert_eq!(demand.verification_bytes, bytes + extra + packages);
    assert_eq!(demand.index_entries, catalog.len() as u64 + 2);
    assert_eq!(
        demand.memory_bytes,
        bytes + extra + history[0].body.bytes.max(blocks[0].body.bytes)
    );
    assert_eq!(demand.scratch_bytes, bytes - manifest.bytes);
    println!("example preflight demand {demand:?}");
    bounds(&mut case, &scratch, demand)?;
    let exact = check(&case, &scratch, demand)?;
    assert_eq!(exact.parent, parent);
    assert_eq!(exact.outcome, blocks[0].expected);
    assert_eq!(exact.usage, demand);
    let more = resources()
        .into_iter()
        .fold(demand, |limits, resource| add_one(limits, resource, 1));
    assert_eq!(check(&case, &scratch, more)?, exact);
    assert_eq!(fs::read_dir(&destination)?.count(), 0);

    let header_file = inputs.join(name("BlockHeader", blocks[0].header.id));
    let header = BlockHeader::decode_exact(&fs::read(header_file)?)?;
    ordered_parts(header.clone())?;
    for length in [590, 591, 592, 3996, 3997, 3998] {
        let altered = [Block {
            header: Pin {
                bytes: length,
                ..blocks[0].header
            },
            ..blocks[0]
        }];
        let probe = Example {
            blocks: &altered,
            ..case
        };
        assert_eq!(probe.demand().is_ok(), [591, 3997].contains(&length));
    }

    let mut wrong_difficulty = header.clone();
    wrong_difficulty.work += 1;
    let altered_id = wrong_difficulty.id();
    let altered_name = inputs.join(name("BlockHeader", altered_id));
    fs::write(&altered_name, wrong_difficulty.encode_to_vec())?;
    let rejected = [Block {
        header: Pin {
            id: altered_id,
            ..blocks[0].header
        },
        expected: Expected::Rejected(RejectionReceipt::EncodingInvalid("block difficulty")),
        ..blocks[0]
    }];
    let negative = Example {
        blocks: &rejected,
        ..case
    };
    assert_eq!(
        check(&negative, &scratch, demand)?.outcome,
        rejected[0].expected
    );
    fs::remove_file(altered_name)?;

    let mut stale = header;
    stale.parent = genesis_id;
    fs::write(
        inputs.join(name("BlockHeader", stale.id())),
        stale.encode_to_vec(),
    )?;
    let stale_blocks = [Block {
        header: Pin {
            id: stale.id(),
            ..blocks[0].header
        },
        ..blocks[0]
    }];
    let stale_case = Example {
        blocks: &stale_blocks,
        ..case
    };
    assert!(matches!(
        check(&stale_case, &scratch, demand),
        Err(Error::Damaged("stale block parent"))
    ));
    let crossed = [Block {
        body: history[0].body,
        ..blocks[0]
    }];
    let crossed_case = Example {
        blocks: &crossed,
        ..case
    };
    assert!(matches!(
        check(&crossed_case, &scratch, crossed_case.demand()?),
        Err(Error::Damaged("block body key"))
    ));

    let last = inputs.join(name("BlockBody", blocks[0].body.id));
    let last_bytes = fs::read(&last)?;
    fs::remove_file(&last)?;
    assert!(
        matches!(check(&case, &scratch, demand), Err(Error::Missing(file)) if file == name("BlockBody", blocks[0].body.id))
    );
    fs::write(&last, &last_bytes[..last_bytes.len() - 1])?;
    assert!(
        matches!(check(&case, &scratch, demand), Err(Error::Length { owner: "file bytes", actual, expected }) if actual + 1 == expected && expected == blocks[0].body.bytes)
    );
    fs::write(&last, &last_bytes)?;
    assert_eq!(check(&case, &scratch, demand)?, exact);

    let third = block(&inputs, &branch, &branch["blocks"][2], &genesis)?;
    let longer = [blocks[0], third];
    let larger = Example {
        workload: Workload {
            block_count: 2,
            ..case.workload
        },
        blocks: &longer,
        ..case
    };
    let larger_demand = larger.demand()?;
    assert!(matches!(
        check(&larger, &scratch, demand),
        Err(Error::Exhausted { .. })
    ));
    assert_eq!(
        check(&larger, &scratch, larger_demand)?.outcome,
        third.expected
    );
    assert_eq!(fs::read_dir(&destination)?.count(), 0);

    // Check an authenticated, nonzero field from the published tiny trace.
    // Its manifest belongs to a later block, so it cannot substitute for P.
    let later = write_object(&inputs, record(&branch, "Manifest", None))?;
    let mut fields = Vec::new();
    for object in branch["objects"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["type"] == "Chunk")
    {
        let chunk = nacre_store::Chunk::read(raw(object).as_slice())?;
        let pin = Pin {
            id: id(&object["id"]),
            bytes: chunk.data().len() as u64,
        };
        assert_eq!(chunk.digest(), pin.id);
        fs::write(inputs.join(name("Field", pin.id)), chunk.data())?;
        fields.push(pin);
    }
    assert_eq!(fields.len(), 2);
    fields.sort_by_key(|pin| pin.id);
    let substitute = Example {
        model: Model {
            manifest: later,
            fields: &fields,
        },
        ..case
    };
    let limit = substitute.demand()?;
    let file = inputs.join(name("Field", fields[1].id));
    let field_bytes = fs::read(&file)?;
    let mut wrong = field_bytes.clone();
    wrong[0] ^= 1;
    fs::write(&file, wrong)?;
    assert!(matches!(
        check(&substitute, &scratch, limit),
        Err(Error::Damaged("model field bytes"))
    ));
    fs::write(&file, field_bytes)?;
    assert!(matches!(
        check(&substitute, &scratch, limit),
        Err(Error::Damaged("parent model pin"))
    ));
    Ok(())
}
