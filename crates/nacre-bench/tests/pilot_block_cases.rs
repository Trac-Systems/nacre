use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

use nacre_bench::{
    Result,
    block::cases::{Deadline, PROOF_TARGET, REACTION_TARGET, deadline},
};
use serde_json::{Value, json};

#[path = "support/mod.rs"]
mod support;

fn command(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nacre-bench"));
    let scratch = root.join("scratch");
    command
        .current_dir(root)
        .env("TMPDIR", &scratch)
        .env("TMP", &scratch)
        .env("TEMP", &scratch);
    command
}

fn records(output: &Output) -> Result<Vec<Value>> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}

fn run(root: &Path, corpus: &Path, case: &Path, trials: u64, shape: &str) -> Result<Output> {
    run_backend(root, corpus, case, trials, shape, "cpu")
}

fn run_backend(
    root: &Path,
    corpus: &Path,
    case: &Path,
    trials: u64,
    shape: &str,
    backend: &str,
) -> Result<Output> {
    Ok(command(root)
        .args(["block", "--shape", shape, "--backend", backend])
        .arg("--corpus")
        .arg(corpus)
        .arg("--case")
        .arg(case)
        .arg("--fresh-trials")
        .arg(trials.to_string())
        .output()?)
}

fn write_case(path: &Path, case: &Value) -> Result<()> {
    Ok(fs::write(path, serde_json::to_vec(case)?)?)
}

fn create_private(parent: &Path, name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};
        Directory::open(&parent.canonicalize()?)?.create_private_child(&Name::text(name)?)?;
    }
    #[cfg(not(windows))]
    fs::create_dir(parent.join(name))?;
    Ok(())
}

fn case_for(role: &str, genesis: &str, head: &str, block: &str, expected: Value) -> Value {
    json!({
        "version": 1,
        "role": role,
        "transport": "local",
        "genesis": genesis,
        "source_revision": nacre_bench::hex(&nacre_rules::SOURCE_REVISION),
        "head": head,
        "split_id": "0".repeat(64),
        "revision": 0,
        "block": block,
        "index": 0,
        "limits": {
            "definition_bytes": u64::MAX,
            "read_bytes": u64::MAX,
            "work": u128::MAX.to_string(),
            "response_bytes": u64::MAX,
            "scratch_bytes": u64::MAX,
            "elapsed_ns": 2_400_000_000_000u64,
        },
        "expected": expected,
    })
}

#[test]
fn block_case_rejects_duplicate_members_before_identifying_request() -> Result<()> {
    let root = support::TestDirectory::new("block-case-duplicate")?;
    let zero = "0".repeat(64);
    let case = case_for(
        "proof",
        &zero,
        &zero,
        &zero,
        json!({"nested": [{"value": 2}]}),
    );
    let clean = serde_json::to_string(&case)?;
    let path = root.path().join("case.json");
    let mut actual = Vec::new();
    for request in [
        format!("{{\"role\":\"sample\",{}", &clean[1..]),
        clean.replace("\"value\":2", "\"value\":1,\"valu\\u0065\":2"),
    ] {
        fs::write(&path, request)?;
        let output = run(root.path(), root.path(), &path, 1, "tiny")?;
        assert!(!output.status.success());
        let record = &records(&output)?[0];
        actual.push((record["status"].clone(), record["case_digest"].clone()));
    }
    assert_eq!(actual, vec![(json!("invalid_case"), Value::Null); 2]);
    Ok(())
}

#[test]
fn block_case_reports_unstarted_trials() -> Result<()> {
    let root = support::TestDirectory::new("block-case-setup")?;
    create_private(root.path(), "scratch")?;
    let corpus = root.path().join("corpus");
    let path = root.path().join("missing.json");
    let mut actual = Vec::new();
    for trials in [0, 1, 2] {
        let output = run(root.path(), &corpus, &path, trials, "tiny")?;
        assert!(!output.status.success());
        actual.push(records(&output)?);
    }
    assert_eq!(actual[0][0]["failure"]["code"], "invalid_options");
    assert_eq!(actual[1][0]["failure"]["detail"]["kind"], "NotFound");
    assert_eq!(actual[2][0]["stage"], "block_trial_setup");
    assert_eq!(actual[2][0]["failure"]["detail"]["kind"], "NotFound");
    assert_eq!(actual[2][0]["fresh_trials"], 2);
    assert_eq!(
        actual[2][0]["unstarted_trials"],
        json!({"first": 1, "last": 2})
    );
    assert_eq!(fs::read_dir(root.path().join("scratch"))?.count(), 0);
    Ok(())
}

#[test]
fn block_case_rejects_wrong_snapshot_empty_follow_and_linked_definition() -> Result<()> {
    let root = support::TestDirectory::new("block-case-admission")?;
    create_private(root.path(), "scratch")?;
    checked::exercise(root.path(), checked::Scenario::Admission)
}

#[test]
#[cfg_attr(debug_assertions, ignore = "scored timing gate requires release build")]
fn pilot_block_cases_scored() -> Result<()> {
    let root = support::TestDirectory::new("block-case-scored")?;
    create_private(root.path(), "scratch")?;
    let backend =
        std::env::var("NACRE_TEST_BLOCK_CASE_SCORED_BACKEND").unwrap_or_else(|_| "cpu".into());
    checked::exercise(root.path(), checked::Scenario::Scored(&backend))
}

fn parse_and_exit(root: &Path) -> Result<()> {
    let case_path = root.join("case.json");
    let corpus = root.join("corpus");
    let zero = "0".repeat(64);
    let mut case = case_for("proof", &zero, &zero, &zero, json!({}));
    case["transport"] = json!("private_service");
    write_case(&case_path, &case)?;
    for (flag, value) in [
        ("--corpus", "corpus"),
        ("--case", "case.json"),
        ("--fresh-trials", "1"),
    ] {
        let base = [
            ("--corpus", "corpus"),
            ("--case", "case.json"),
            ("--fresh-trials", "1"),
        ];
        for count in 0..=2 {
            let mut invocation = command(root);
            invocation.args(["block", "--shape", "launch", "--backend", "cpu"]);
            for (name, value) in base {
                if name != flag {
                    invocation.args([name, value]);
                }
            }
            for _ in 0..count {
                invocation.args([flag, value]);
            }
            let output = invocation.output()?;
            assert!(!output.status.success());
            if count == 1 {
                assert_eq!(records(&output)?[0]["status"], "unavailable");
            } else {
                assert_eq!(records(&output)?[0]["status"], "invalid_options");
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(
                    error.contains(&format!("specify {flag} exactly once")),
                    "{error}"
                );
            }
        }
    }
    for trials in ["0", "-1", "18446744073709551616"] {
        let output = command(root)
            .args([
                "block",
                "--corpus",
                "corpus",
                "--case",
                "case.json",
                "--fresh-trials",
                trials,
            ])
            .output()?;
        assert!(!output.status.success());
        assert_eq!(records(&output)?[0]["status"], "invalid_options");
        assert!(String::from_utf8_lossy(&output.stderr).contains("must be a positive integer"));
    }
    // No corpus or sidecar is needed to exercise a fail-closed private request.
    // A failed process still occupies its configured trial at each repetition.
    for trials in [4, 5, 6] {
        let output = run(root, &corpus, &case_path, trials, "launch")?;
        assert!(!output.status.success());
        let records = records(&output)?;
        assert_eq!(records.len(), 3 * trials as usize);
        let mut pids = std::collections::BTreeSet::new();
        for (i, group) in records.as_chunks::<3>().0.iter().enumerate() {
            let ordinal = i + 1;
            assert_eq!(group[0]["stage"], "block_trial_start");
            assert_eq!(group[0]["trial"], ordinal);
            assert_eq!(group[0]["fresh_trials"], trials);
            assert_eq!(group[1]["stage"], "block_case");
            assert_eq!(group[1]["transport"], "private_service");
            assert_eq!(
                group[1]["failure"]["detail"],
                "private proof service and phase counters"
            );
            assert_eq!(group[1]["proof_service_complete"], false);
            assert!(group[1]["result"].is_null());
            assert!(pids.insert(group[1]["pid"].as_u64().unwrap()));
            assert_eq!(group[2]["stage"], "block_trial_exit");
            assert_eq!(group[2]["trial"], ordinal);
            assert_eq!(group[2]["exit"]["code"], 1);
        }
        println!("{trials} configured private trials, {trials} unavailable child exits retained");
    }
    assert!(!corpus.exists());
    let output = command(root)
        .args(["replay", "--shape", "tiny", "--corpus", "corpus"])
        .output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown option --corpus"));
    Ok(())
}

#[test]
fn pilot_block_cases_roles() -> Result<()> {
    let tick = Duration::from_nanos(1);
    for (limit, clock) in [
        (PROOF_TARGET, Deadline::Proof),
        (REACTION_TARGET, Deadline::Reaction),
    ] {
        for (measured, hit) in [(limit - tick, false), (limit, true), (limit + tick, true)] {
            let (proof, reaction) = match clock {
                Deadline::Proof => (measured, Duration::ZERO),
                Deadline::Reaction => (Duration::ZERO, measured),
                Deadline::Caller => unreachable!(),
            };
            assert_eq!(
                deadline(Duration::MAX, Duration::ZERO, proof, reaction),
                hit.then_some(clock)
            );
        }
    }
    for (elapsed, expired) in [(Duration::ZERO, false), (tick, true), (2 * tick, true)] {
        assert_eq!(
            deadline(tick, elapsed, Duration::ZERO, Duration::ZERO),
            expired.then_some(Deadline::Caller)
        );
    }
    let root = support::TestDirectory::new("block-cases")?;
    create_private(root.path(), "scratch")?;
    parse_and_exit(root.path())?;
    checked::exercise(root.path(), checked::Scenario::Roles)
}

mod checked {
    use super::*;
    use nacre_bench::{block::follower, hex};
    use nacre_codec::{
        Decode, Encode, Hash, HashContext, List, ListProof, Reader, VarU64, h, merkle_root,
    };
    use nacre_exam::{DRAW_ROWS, ObjectKey, ObjectKind};
    use nacre_order::{
        BlockHeader, OrderParameters, Rejection, TrialHeights,
        node::{BlockInput, BranchSnapshot, Check, Coordinator, Failure, Select},
    };
    use nacre_rules::trials::RevealCore;
    use nacre_rules::{
        DEFINITION_FILES, Genesis, GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments,
    };
    use std::{collections::BTreeMap, sync::Arc};

    const KINDS: [ObjectKind; 7] = [
        ObjectKind::Blob,
        ObjectKind::Source,
        ObjectKind::Document,
        ObjectKind::Problem,
        ObjectKind::Shard,
        ObjectKind::Suites,
        ObjectKind::Pool,
    ];

    fn bytes(wire: &Value) -> Vec<u8> {
        let text = wire.as_str().unwrap();
        assert!(text.len().is_multiple_of(2));
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hash(wire: &Value) -> Hash {
        bytes(wire).try_into().unwrap()
    }

    fn object(trace: &Value, kind: &str, id: Option<&Value>) -> Vec<u8> {
        let mut found = trace["objects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["type"] == kind && id.is_none_or(|id| entry["id"] == *id));
        let raw = bytes(
            &found
                .next()
                .unwrap_or_else(|| panic!("missing {kind} {id:?}"))["nbe"],
        );
        assert!(found.next().is_none());
        raw
    }

    fn input(trace: &Value, block: &Value) -> BlockInput {
        BlockInput {
            header: object(trace, "BlockHeader", Some(&block["block"])),
            body: object(trace, "BlockBody", Some(&block["body"])),
            payloads: block["inputs"]["payloads"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| (hash(id), object(trace, "EditPayload", Some(id))))
                .collect(),
        }
    }

    fn comparison_oracle(
        trace: &Value,
        landing: &Value,
        input: &BlockInput,
    ) -> Result<(Value, [Vec<u8>; 3])> {
        let header = BlockHeader::decode_exact(&input.header)?;
        assert_eq!(header.item_count, DRAW_ROWS as u64);
        let honest = landing["negative"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["reason"] == "item-correct")
            .unwrap();
        let correct = object(trace, "ItemDispute", Some(&honest["proof"]));
        let prefix = [
            VarU64(DRAW_ROWS as u64).encode_to_vec().as_slice(),
            &correct[34..67],
        ]
        .concat();
        let mut offsets = input
            .body
            .windows(prefix.len())
            .enumerate()
            .filter(|(_, bytes)| *bytes == prefix);
        let (offset, _) = offsets.next().ok_or("pinned row table absent")?;
        assert!(offsets.next().is_none());
        let mut reader = Reader::new(&input.body[offset + prefix.len() - 33..]);
        let mut rows = Vec::new();
        for index in 0..DRAW_ROWS {
            let raw = reader.remaining_bytes();
            assert_eq!(u64::decode(&mut reader)?, 1);
            assert_eq!(usize::from(u16::decode(&mut reader)?), index);
            let kind = u8::decode(&mut reader)?;
            u32::decode(&mut reader)?;
            for _ in 0..2 {
                u64::decode(&mut reader)?;
                List::<u64, 4>::decode(&mut reader)?;
            }
            if kind >= 17 {
                for _ in 0..2 {
                    assert!(!List::<u32, 64>::decode(&mut reader)?.as_slice().is_empty());
                }
            }
            rows.push(&raw[..raw.len() - reader.remaining()]);
        }
        assert_eq!(reader.remaining(), 0);
        let previous = &trace["blocks"][DRAW_LANDING - 2];
        let previous_header =
            BlockHeader::decode_exact(&object(trace, "BlockHeader", Some(&previous["block"])))?;
        let improvement = &landing["improvement"];
        let draw = hash(&improvement["draw"]);
        let binding = [
            previous_header.rules,
            hash(&improvement["view"]),
            draw,
            previous_header.model,
            header.model,
        ];
        let context = [&[2, 0][..], &draw, &previous_header.model, &header.model].concat();
        let ids = rows
            .iter()
            .map(|row| h(HashContext::ExamResult, &[context.as_slice(), row].concat()))
            .collect::<Vec<_>>();
        assert_eq!(merkle_root(&ids), header.item_root);
        let mut encoded = vec![1, 0];
        header.id().encode(&mut encoded);
        for key in &binding[2..] {
            key.encode(&mut encoded);
        }
        VarU64(DRAW_ROWS as u64).encode(&mut encoded);
        let mut selected = [Vec::new(), Vec::new(), Vec::new()];
        for (index, row) in rows.iter().enumerate() {
            let start = encoded.len();
            2u16.encode(&mut encoded);
            header.id().encode(&mut encoded);
            encoded.extend_from_slice(row);
            ListProof::build(&ids, index as u64)?.encode(&mut encoded);
            if index == 0 {
                assert_eq!(encoded[start..], correct);
            }
            if let Some(position) = [0, 1, DRAW_ROWS - 1].iter().position(|&i| i == index) {
                selected[position].extend_from_slice(&encoded[start..]);
            }
        }
        Ok((
            json!({
                "binding": binding.iter().map(hex).collect::<Vec<_>>(),
                "migration": false,
                "rows": DRAW_ROWS,
                "encoded_digest": hex(&h(HashContext::MerkleLeaf, &encoded)),
                "encoded_bytes": encoded.len(),
            }),
            selected,
        ))
    }

    const DRAW_LANDING: usize = 18;

    fn on_snapshot(mut case: Value, snapshot: BranchSnapshot) -> Value {
        assert_eq!(case["head"], hex(&snapshot.head.block_id));
        case["split_id"] = json!(hex(&snapshot.split_id));
        case["revision"] = json!(snapshot.revision);
        case
    }

    fn sample_oracle(input: &BlockInput) -> Result<Value> {
        let header = BlockHeader::decode_exact(&input.header)?;
        // Both exercised packages fit in one part. The scored fixture's one
        // detached occurrence follows the body without padding.
        assert!(input.payloads.len() <= 1);
        let package = std::iter::once(&input.body)
            .chain(input.payloads.values())
            .cloned()
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(package.len() as u64, header.package_bytes);
        assert!(package.len() <= 1_048_576);
        let path = ListProof::build(&[&package], 0)?;
        assert_eq!(merkle_root(&[&package]), header.part_root);
        Ok(json!({
            "part_digest": hex(&h(HashContext::MerkleLeaf, &package)),
            "part_bytes": package.len(),
            "path_bytes": path.encode_to_vec().len(),
            "count": 1,
            "siblings": [],
        }))
    }

    fn check_multipart_wire(template: &BlockHeader) -> Result<()> {
        use nacre_order::node::ReadPin;
        use nacre_p2p::{
            Find, Inv, Net,
            gossip::transport_hasher,
            sample::{SampleHeader, encode_part_prefix, part_proof_length, verify_part},
            transfer::PART_BYTES,
        };

        let package = BlockInput {
            body: (0..2 * PART_BYTES + 137)
                .map(|offset| ((offset / PART_BYTES) + 1) as u8)
                .collect(),
            ..BlockInput::default()
        };
        let parts = package.body.chunks(PART_BYTES).collect::<Vec<_>>();
        let header = BlockHeader {
            package_bytes: package.body.len() as u64,
            part_root: merkle_root(&parts),
            ..template.clone()
        };
        let sample = SampleHeader {
            net: Net {
                network: header.network,
                fork: header.fork,
            },
            block: header.id(),
            package_bytes: header.package_bytes,
            part_root: header.part_root,
            item_count: 0,
            item_root: [0; 32],
        };
        for (index, &expected) in parts.iter().enumerate() {
            let (part, path) = ReadPin::<nacre_exam::Fixture>::fixture_package_part(
                &package,
                &header,
                &[],
                index as u64,
            )?;
            assert_eq!(part, expected);
            assert_eq!(path, ListProof::build(&parts, index as u64)?);
            let allocated = part_proof_length(part.len(), path.siblings().len())?;
            let mut response = Vec::new();
            encode_part_prefix(sample.block, part.len(), &mut response);
            response.extend_from_slice(&part);
            path.encode(&mut response);
            assert_eq!(response.len(), allocated);
            let query = Find {
                request: 1,
                kind: 71,
                anchor: sample.block,
                key: [0; 32],
                index: index as u64,
            };
            let mut digest = transport_hasher(71).unwrap();
            digest.update(&response);
            let inv = Inv {
                net: sample.net,
                kind: 71,
                id: digest.finalize(),
                length: allocated as u64,
            };
            verify_part(&sample, query, inv, &response)?;
            assert!(
                verify_part(
                    &sample,
                    Find {
                        index: parts.len() as u64,
                        ..query
                    },
                    inv,
                    &response
                )
                .is_err()
            );
        }
        for index in [parts.len() as u64, u64::MAX] {
            assert!(matches!(
                ReadPin::<nacre_exam::Fixture>::fixture_package_part(&package, &header, &[], index),
                Err(Failure::NotFound)
            ));
        }
        Ok(())
    }

    fn observe(root: &Path, corpus: &Path, case: &Value, status: &str) -> Result<Value> {
        let path = root.join("checked-case.json");
        write_case(&path, case)?;
        let output = run(root, corpus, &path, 1, "tiny")?;
        let records = records(&output)?;
        assert_eq!(
            records.len(),
            1,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let record = records.into_iter().next().unwrap();
        assert_eq!(record["status"], status, "{record}");
        assert_eq!(output.status.success(), status == "local_match");
        assert_eq!(record["proof_service_complete"], false);
        assert!(record["receipt"].is_object() || status == "timeout" || status == "byte_budget");
        if status == "local_match" {
            assert_eq!(record["result"], case["expected"]);
        }
        assert_eq!(fs::read_dir(root.join("scratch"))?.count(), 0);
        Ok(record)
    }

    fn stage_fixture_child<S: nacre_exam::CatalogSource>(
        node: &mut Coordinator<S>,
        interval_ms: u64,
    ) -> Result<Hash> {
        let parent = node.read(Select::Head)?;
        let time_ms = parent
            .header()
            .ok_or("missing fixture parent header")?
            .time_ms
            .checked_add(interval_ms)
            .ok_or("fixture time overflow")?;
        let (mut child, _, key) = node.prepare_empty_block(parent.snapshot(), [1; 32], time_ms)?;
        let mut header = BlockHeader::decode_exact(&child.header)?;
        loop {
            match header.verify_work(&key) {
                Ok(()) => break,
                Err(nacre_codec::Error::InvalidValue("block puzzle")) => {
                    header.nonce = header
                        .nonce
                        .checked_add(1)
                        .ok_or("fixture nonce overflow")?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        child.header = header.encode_to_vec();
        Ok(node.stage(child)?)
    }

    fn five(root: &Path, corpus: &Path, case: &Value) -> Result<Value> {
        five_on_backend(root, corpus, case, "cpu")
    }

    fn five_on_backend(root: &Path, corpus: &Path, case: &Value, backend: &str) -> Result<Value> {
        let path = root.join("checked-case.json");
        write_case(&path, case)?;
        let output = run_backend(root, corpus, &path, 5, "tiny", backend)?;
        let records = records(&output)?;
        assert!(
            output.status.success(),
            "{}\nexpected {}\nactual {:?}",
            String::from_utf8_lossy(&output.stderr),
            case["expected"],
            records
                .iter()
                .find(|row| row["stage"] == "block_case")
                .map(|row| (&row["failure"], &row["result"], &row["producer_scoring"]))
        );
        assert_eq!(records.len(), 15);
        let mut pids = std::collections::BTreeSet::new();
        let digest = &records[1]["case_digest"];
        for (index, group) in records.as_chunks::<3>().0.iter().enumerate() {
            assert_eq!(group[0]["trial"], index + 1);
            assert_eq!(group[1]["status"], "local_match");
            assert_eq!(group[1]["result"], case["expected"]);
            assert_eq!(&group[1]["case_digest"], digest);
            assert_eq!(group[1]["proof_service_complete"], false);
            assert_eq!(group[1]["branch_snapshot"]["split_id"], case["split_id"]);
            assert_eq!(group[1]["branch_snapshot"]["revision"], case["revision"]);
            if case["role"] == "follower" {
                let replay = &group[1]["follower_replay"];
                assert!(replay["staged_blocks"].as_u64().unwrap() > 0);
                for phase in ["Assemble", "CheckAndStage", "Publish", "Reopen", "Verify"] {
                    assert!(
                        replay["phases"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|entry| entry["phase"] == phase)
                    );
                }
            } else {
                assert_eq!(group[1]["archive_extent"], records[1]["archive_extent"]);
                assert!(group[1]["archive_process_usage"]["after"].is_object());
            }
            assert!(pids.insert(group[1]["pid"].as_u64().unwrap()));
            assert_eq!(group[2]["trial"], index + 1);
            assert_eq!(group[2]["exit"]["code"], 0);
        }
        assert_eq!(fs::read_dir(root.join("scratch"))?.count(), 0);
        println!(
            "{} matched independent output in five fresh processes",
            case["role"]
        );
        Ok(records[1].clone())
    }

    fn scored<S: nacre_exam::CatalogSource>(
        root: &Path,
        corpus: &Path,
        trace: &Value,
        table: &ParameterTable,
        node: &Coordinator<S>,
        backend: &str,
    ) -> Result<()> {
        let landing = &trace["blocks"][DRAW_LANDING - 1];
        let previous = &trace["blocks"][DRAW_LANDING - 2];
        let mut header =
            BlockHeader::decode_exact(&object(trace, "BlockHeader", Some(&landing["block"])))?;
        header.nonce = 0;
        let snapshot = node.read(Select::Head)?.snapshot();
        let parent = previous["block"].as_str().unwrap();
        let mut case = on_snapshot(
            case_for(
                "producer",
                &hex(&header.genesis),
                parent,
                parent,
                json!({
                    "accepted": true,
                    "template_id": hex(&header.id()),
                    "body": landing["body"],
                    "state": landing["state"],
                    "model": landing["model"],
                    "draw": landing["improvement"]["draw"],
                    "endpoints": [previous["model"].clone(), landing["model"].clone()],
                    "item_root": hex(&header.item_root),
                }),
            ),
            snapshot,
        );
        let wire_pin = |context, wire: &[u8]| -> Result<Value> {
            let digest = hex(&h(context, wire));
            fs::write(corpus.join(format!("Input-{digest}")), wire)?;
            Ok(json!({"digest": digest, "bytes": wire.len()}))
        };
        let reveal = object(trace, "Reveal", None);
        let start = RevealCore::decode(&mut Reader::new(&reveal))?.context.start;
        let heights = TrialHeights::new(&OrderParameters::from_table(table)?, 0, start)?;
        assert_eq!(heights.b, DRAW_LANDING as u64);
        let improvement = &landing["improvement"];
        let delay = object(trace, "DelayProof", Some(&improvement["delay"]));
        let payloads = input(trace, landing)
            .payloads
            .values()
            .map(|bytes| wire_pin(HashContext::EditPayload, bytes))
            .collect::<Result<Vec<_>>>()?;
        let workers = if backend == "metal" {
            1
        } else {
            std::thread::available_parallelism()?.get()
        };
        case["scored"] = json!({
            "payout": hex(&header.producer), "time_ms": header.time_ms, "host_bytes": u64::MAX,
            "workers": workers, "slab_rows": 32,
            "trial": {
                "anchor": hex(&RevealCore::decode(&mut Reader::new(&reveal))?.context.anchor),
                "start": heights.a, "trial": heights.j, "draw_height": heights.s,
                "draw_block": improvement["draw_block"], "seed": improvement["seed"],
                "delay": wire_pin(HashContext::MerkleLeaf, &delay)?,
            },
            "reveals": [wire_pin(HashContext::MerkleLeaf, &reveal)?],
            "payloads": payloads,
        });
        let journal = corpus.join("archive/chain");
        let entries = fs::read_dir(&journal)?.count();
        let result = five_on_backend(root, corpus, &case, backend)?;
        let scoring = &result["producer_scoring"];
        assert_eq!(scoring["failure"], Value::Null, "{scoring}");
        assert_eq!(scoring["cpu_replay"]["completed_rows"], DRAW_ROWS);
        assert!(
            scoring["positions_completed"]
                .as_str()
                .unwrap()
                .parse::<u128>()?
                > 0
        );
        for side in ["Baseline", "Child"] {
            let rows = scoring["endpoint_workers"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|entry| entry["side"] == side && entry["failure"].is_null())
                .map(|entry| entry["rows"].as_u64().unwrap())
                .sum::<u64>();
            assert_eq!(rows, DRAW_ROWS as u64);
        }
        assert_eq!(node.read(Select::Head)?.snapshot(), snapshot);
        assert_eq!(fs::read_dir(journal)?.count(), entries);
        Ok(())
    }

    pub(super) enum Scenario<'a> {
        Admission,
        Roles,
        Scored(&'a str),
    }

    pub(super) fn exercise(root: &Path, scenario: Scenario<'_>) -> Result<()> {
        let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
        let corpus = root.join("corpus");
        create_private(root, "corpus")?;
        let tokenizer = PathBuf::from(
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
                .ok_or("set NACRE_TEXT_TOKENIZER_DIR to the tokenizer artifact directory")?,
        );
        create_private(&corpus, "tokenizer")?;
        for artifact in nacre_text::ARTIFACTS {
            assert_eq!(
                fs::copy(
                    tokenizer.join(artifact.name),
                    corpus.join("tokenizer").join(artifact.name)
                )?,
                artifact.length
            );
        }
        let genesis_trace: Value =
            serde_json::from_slice(&fs::read(spec.join("traces/00-genesis.json"))?)?;
        let trace: Value = serde_json::from_slice(&fs::read(spec.join("traces/01.json"))?)?;
        let genesis = Genesis::decode_exact(&object(&genesis_trace, "Genesis", None))?;
        let documents =
            nacre_rules::DEFINITION_PATHS.map(|name| fs::read(spec.join(name)).unwrap());
        let decisions = fs::read(spec.join("README.md"))?;
        for (name, raw) in DEFINITION_FILES
            .into_iter()
            .zip(&documents)
            .chain([("README.md", &decisions)])
        {
            fs::write(corpus.join(name), raw)?;
        }
        let documents =
            GenesisDocuments::from_raw(&decisions, documents.each_ref().map(Vec::as_slice))?;
        let parameters = object(&genesis_trace, "ParameterTable", None);
        let table = ParameterTable::decode_exact(&parameters)?;
        fs::write(corpus.join("ParameterTable"), parameters)?;
        for name in ["Genesis", "RewardTable", "Coefficients", "InverseRoot"] {
            fs::write(corpus.join(name), object(&genesis_trace, name, None))?;
        }
        let catalog = genesis_trace["objects"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| {
                let kind = KINDS.iter().find(|kind| entry["type"] == kind.name())?;
                Some((
                    ObjectKey::new(*kind, hash(&entry["id"])),
                    bytes(&entry["nbe"]),
                ))
            })
            .collect::<BTreeMap<_, _>>();
        let pool = &catalog[&ObjectKey::new(ObjectKind::Pool, genesis.pool)];
        let suites = &catalog[&ObjectKey::new(ObjectKind::Suites, genesis.guards)];
        fs::write(corpus.join(format!("Pool-{}", hex(&genesis.pool))), pool)?;
        fs::write(
            corpus.join(format!("Suites-{}", hex(&genesis.guards))),
            suites,
        )?;
        let bundle = GenesisBundle::build(
            genesis.network,
            genesis.time_ms,
            nacre_model::Profile::NacreTiny,
            &documents,
            &table,
            PoolCommitments::from_raw(pool, suites)?,
        )?;
        assert_eq!(bundle.genesis, genesis);
        let archive = corpus.join("archive");
        let source = |key, max| -> nacre_exam::Result<_> {
            match catalog.get(&key) {
                Some(raw) if raw.len() <= max => Ok(Some(raw.clone())),
                Some(_) => Err(nacre_exam::Error::WrongCopy(key)),
                None => Ok(None),
            }
        };
        let tokenizer = Arc::new(nacre_text::Tokenizer::load(tokenizer)?);
        let mut node = Coordinator::open(
            &archive,
            &bundle,
            &table,
            tokenizer.clone(),
            source,
            vec![],
            Check::All,
        )?;
        let blocks = trace["blocks"].as_array().unwrap();
        assert_eq!(blocks.len(), DRAW_LANDING);
        if let Scenario::Scored(backend) = scenario {
            for block in &blocks[..DRAW_LANDING - 1] {
                assert_eq!(node.stage(input(&trace, block))?, hash(&block["block"]));
            }
            node.follow([])?;
            return scored(root, &corpus, &trace, &table, &node, backend);
        }
        if matches!(scenario, Scenario::Admission) {
            let genesis_id = hex(&genesis.hash());
            let path = root.join("admission-case.json");
            let run_case = |case: &Value| -> Result<Value> {
                write_case(&path, case)?;
                let output = run(root, &corpus, &path, 1, "tiny")?;
                let record = records(&output)?.pop().ok_or("missing block case record")?;
                assert_eq!(output.status.success(), record["status"] == "local_match");
                Ok(record)
            };
            let snapshot = node.read(Select::Head)?.snapshot();
            let mut follower = case_for(
                "follower",
                &genesis_id,
                &genesis_id,
                &genesis_id,
                json!({
                    "network": genesis.network.id(), "fork": 0, "head": genesis_id,
                    "height": 0, "checkpoint": [0, genesis_id], "chainwork": "0",
                    "state": hex(&genesis.initial_state), "model": hex(&genesis.zero_model),
                }),
            );
            follower["split_id"] = json!(hex(&snapshot.split_id));
            follower["revision"] = json!(snapshot.revision);
            for resource in ["read_bytes", "scratch_bytes"] {
                follower["limits"][resource] = json!(0);
            }
            follower["limits"]["work"] = json!("0");
            let empty = run_case(&follower)?;

            for block in &blocks[..2] {
                node.stage(input(&trace, block))?;
            }
            node.follow([])?;
            let block = &blocks[1];
            let head = block["block"].as_str().unwrap();
            let snapshot = node.read(Select::Head)?.snapshot();
            let mut sample = case_for(
                "sample",
                &genesis_id,
                head,
                head,
                sample_oracle(&input(&trace, block))?,
            );
            sample["split_id"] = json!(hex(&snapshot.split_id));
            sample["revision"] = json!(snapshot.revision);
            let matched = run_case(&sample)?;
            assert_eq!(matched["status"], "local_match");
            let size = matched["owner_counters"]["response_bytes_written"]
                .as_u64()
                .unwrap();
            assert_eq!(size, 5_784);
            for (bytes, status) in [
                (size - 1, "byte_budget"),
                (size, "local_match"),
                (size + 1, "local_match"),
            ] {
                let mut bounded = sample.clone();
                bounded["limits"]["response_bytes"] = json!(bytes);
                assert_eq!(run_case(&bounded)?["status"], status);
            }
            node.stage(input(&trace, &blocks[2]))?;
            let staged = run_case(&sample)?;
            assert_eq!(staged["status"], "local_match");
            assert_eq!(staged["case_digest"], matched["case_digest"]);
            assert_eq!(staged["receipt"], matched["receipt"]);
            assert_eq!(
                staged["archive_extent"]["last_record"].as_u64().unwrap(),
                matched["archive_extent"]["last_record"].as_u64().unwrap() + 1,
            );
            assert!(
                staged["owner_counters"]["archive_metered_read_bytes"]
                    .as_u64()
                    .unwrap()
                    > matched["owner_counters"]["archive_metered_read_bytes"]
                        .as_u64()
                        .unwrap()
            );

            let mut wrong_revision = sample.clone();
            wrong_revision["revision"] = json!(snapshot.revision + 1);
            let revision = run_case(&wrong_revision)?;
            let link = root.join("ParameterTable-link");
            fs::hard_link(corpus.join("ParameterTable"), &link)?;
            let linked = run_case(&sample)?;
            fs::remove_file(link)?;
            let missing = corpus.join("tokenizer/chat_template.jinja");
            let saved = root.join("chat_template.jinja");
            fs::rename(&missing, &saved)?;
            let partial = run_case(&sample)?;
            fs::rename(&saved, &missing)?;
            let completed = &partial["owner_counters"]["definition_completed_bytes"];
            let expected = matched["owner_counters"]["definition_completed_bytes"]
                .as_u64()
                .unwrap()
                - fs::metadata(missing)?.len();
            assert_eq!(*completed, expected);

            drop(node);
            fs::rename(&archive, root.join("original-archive"))?;
            let mut split_wire = 1u16.encode_to_vec();
            genesis.network.id().encode(&mut split_wire);
            0u32.encode(&mut split_wire);
            3u64.encode(&mut split_wire);
            [1u8; 32].encode(&mut split_wire);
            0u32.encode(&mut split_wire);
            let mut split_node = Coordinator::open(
                &archive,
                &bundle,
                &table,
                tokenizer,
                source,
                vec![Rejection {
                    activation: 3,
                    parent: hash(&block["block"]),
                    proposal: [1; 32],
                    digest: h(HashContext::ForkId, &split_wire),
                    artifact: None,
                }],
                Check::All,
            )?;
            for block in &blocks[..2] {
                split_node.stage(input(&trace, block))?;
            }
            split_node.follow([])?;
            assert!(matches!(
                split_node.read_on(snapshot, Select::Head),
                Err(Failure::WrongBranch)
            ));
            let split = run_case(&sample)?;
            assert_eq!(split["case_digest"], matched["case_digest"]);
            assert_ne!(
                split["branch_snapshot"]["split_id"],
                matched["branch_snapshot"]["split_id"]
            );
            assert_eq!(
                [
                    &empty["status"],
                    &split["status"],
                    &revision["status"],
                    &linked["status"]
                ],
                ["unavailable", "wrong_branch", "wrong_branch", "unavailable"],
            );
            follower["index"] = json!(u64::MAX);
            assert_eq!(run_case(&follower)?["status"], "invalid_case");
            return Ok(());
        }
        for block in &blocks[..2] {
            assert_eq!(node.stage(input(&trace, block))?, hash(&block["block"]));
        }
        node.follow([])?;
        let copies = corpus.join("copies");
        create_private(&corpus, "copies")?;
        create_private(&copies, "catalog")?;
        for (key, bytes) in &catalog {
            fs::write(
                copies
                    .join("catalog")
                    .join(format!("{}-{}", key.kind.name(), hex(&key.id))),
                bytes,
            )?;
        }
        let mut packages = Vec::new();
        let mut package_bound = 0u64;
        for block in &blocks[..2] {
            let input = input(&trace, block);
            let header = BlockHeader::decode_exact(&input.header)?;
            assert!(input.payloads.is_empty());
            for (context, id, wire) in [
                (HashContext::BlockHeader, header.id(), &input.header),
                (HashContext::BlockBody, header.body_id, &input.body),
            ] {
                fs::write(follower::copy_path(&copies, context, id), wire)?;
                package_bound += wire.len() as u64;
            }
            packages.push(json!({"parent": hex(&header.parent), "block": hex(&header.id())}));
        }
        let genesis_id = hex(&genesis.hash());
        let snapshot = node.read(Select::Head)?.snapshot();
        let head = blocks[1]["block"].as_str().unwrap();
        let receipt = follower::receipt(&node)?;
        assert_eq!(receipt["branch"][3], json!(snapshot.head.block_id));
        assert_eq!(
            receipt["branch"][5],
            blocks[1]["chainwork"].as_u64().unwrap().to_string()
        );
        assert_eq!(receipt["state"][0], json!(hash(&blocks[1]["state"])));
        assert_eq!(receipt["model"], json!(hash(&blocks[1]["model"])));
        let mut follower_case = on_snapshot(
            case_for("follower", &genesis_id, head, head, receipt),
            snapshot,
        );
        follower_case["follow"] = json!({
            "retained_bytes": package_bound,
            "splits": [],
            "batches": [{
                "selected": {"network": genesis.network.id(), "fork": 0, "height": 2, "block": head},
                "undo": false,
                "packages": packages,
            }],
        });
        let followed = five(root, &corpus, &follower_case)?;
        let reads = followed["follower_replay"]["package_read_bytes"]
            .as_u64()
            .unwrap();
        for (limit, status) in [
            (reads - 1, "owner_budget"),
            (reads, "local_match"),
            (reads + 1, "local_match"),
        ] {
            follower_case["limits"]["read_bytes"] = json!(limit);
            let path = root.join("follow-case.json");
            write_case(&path, &follower_case)?;
            let output = run(root, &corpus, &path, 1, "tiny")?;
            assert_eq!(records(&output)?[0]["status"], status);
            assert_eq!(output.status.success(), status == "local_match");
        }
        for block in &blocks[2..DRAW_LANDING - 1] {
            assert_eq!(node.stage(input(&trace, block))?, hash(&block["block"]));
        }
        node.follow([])?;
        let landing = &blocks[DRAW_LANDING - 1];
        let landing_input = input(&trace, landing);
        check_multipart_wire(&BlockHeader::decode_exact(&landing_input.header)?)?;
        let mut absent = landing_input.clone();
        assert_eq!(absent.payloads.len(), 1);
        absent.payloads.clear();
        let before = node.tip();
        assert!(matches!(
            node.stage(absent),
            Err(Failure::Pending | Failure::MissingData)
        ));
        assert_eq!(node.tip().release, before.release);
        assert_eq!(node.tip().chainwork, before.chainwork);
        assert_eq!(node.stage(landing_input.clone())?, hash(&landing["block"]));
        node.follow([])?;
        let head = landing["block"].as_str().unwrap();
        let snapshot = node.read(Select::Head)?.snapshot();
        let genesis_id = hex(&genesis.hash());
        let (comparison, [honest, honest_boundary, final_row]) =
            comparison_oracle(&trace, landing, &landing_input)?;
        let checkpoint = node.checkpoint();
        let receipt = json!({
            "network": genesis.network.id(),
            "fork": 0,
            "head": head,
            "height": DRAW_LANDING,
            "checkpoint": [json!(0), json!(genesis_id)],
            "chainwork": landing["chainwork"].as_u64().unwrap().to_string(),
            "state": landing["state"],
            "model": landing["model"],
        });
        assert_eq!(
            node.read(Select::Head)?.at().block_id,
            hash(&landing["block"])
        );
        assert_eq!(checkpoint, (0, genesis.hash()));
        five(
            root,
            &corpus,
            &on_snapshot(
                case_for("inspection", &genesis_id, head, head, receipt),
                snapshot,
            ),
        )?;

        let next: Value = serde_json::from_slice(&fs::read(spec.join("traces/02.json"))?)?;
        let first = &next["blocks"][0];
        let next_input = input(&next, first);
        assert!(
            first["inputs"]["transactions"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let mut header = BlockHeader::decode_exact(&next_input.header)?;
        assert_eq!(header.parent, hash(&landing["block"]));
        header.nonce = 0;
        let mut regs = first["inputs"]["registrations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| {
                let raw = object(&next, "Commitment", Some(id));
                let offset = next_input
                    .body
                    .windows(raw.len())
                    .position(|window| window == raw)
                    .unwrap();
                (offset, id, raw)
            })
            .collect::<Vec<_>>();
        regs.sort_unstable_by_key(|(offset, _, _)| *offset);
        let mut registered = regs
            .iter()
            .map(|(_, id, _)| id.as_str().unwrap())
            .collect::<Vec<_>>();
        registered.sort_unstable();
        let mut producer = on_snapshot(
            case_for(
                "producer",
                &genesis_id,
                head,
                head,
                json!({
                    "template_id": hex(&header.id()),
                    "body": first["body"],
                    "state": first["state"],
                    "model": first["model"],
                    "registrations": registered,
                    "included": [],
                    "omitted": [],
                    "receipts": hex(&header.receipt_root),
                    "units": "0",
                    "tips": "0",
                }),
            ),
            snapshot,
        );
        let registered_bytes = regs.iter().map(|(_, _, raw)| raw.len()).sum::<usize>();
        let mut registration_pins = Vec::new();
        for (_, _, raw) in regs.iter().rev() {
            let digest = hex(&h(HashContext::MerkleLeaf, raw));
            fs::write(corpus.join(format!("Input-{digest}")), raw)?;
            registration_pins.push(json!({"digest": digest, "bytes": raw.len()}));
        }
        producer["ordinary"] = json!({
            "payout": hex(&header.producer),
            "time_ms": header.time_ms,
            "registration_budget": {"entries": registration_pins.len(), "bytes": registered_bytes},
            "transaction_budget": {"entries": 0, "bytes": 0},
            "registrations": registration_pins,
            "transactions": [],
        });
        let preview = five(root, &corpus, &producer)?;
        assert_eq!(
            preview["owner_counters"]["producer_input_bytes"],
            registered_bytes.to_string()
        );
        assert!(
            preview["producer_unavailable"]
                .as_array()
                .is_some_and(|phases| !phases.is_empty())
        );
        println!("ordinary template matched independent height 19, {registered_bytes} input bytes");
        for (limit, status) in [
            (registered_bytes - 1, "producer_failure"),
            (registered_bytes, "local_match"),
            (registered_bytes + 1, "local_match"),
        ] {
            producer["limits"]["read_bytes"] = json!(limit);
            let observed = observe(root, &corpus, &producer, status)?;
            if status == "local_match" {
                assert_eq!(
                    observed["owner_counters"]["producer_read_bytes"],
                    registered_bytes
                );
            }
        }
        let last = producer["ordinary"]["registrations"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        let last_path = corpus.join(format!("Input-{}", last["digest"].as_str().unwrap()));
        let saved = root.join("saved-input");
        fs::rename(&last_path, &saved)?;
        let partial = observe(root, &corpus, &producer, "corpus_failure")?;
        fs::rename(&saved, &last_path)?;
        assert_eq!(
            partial["owner_counters"]["producer_read_bytes"],
            registered_bytes as u64 - last["bytes"].as_u64().unwrap(),
        );

        let mut sample = on_snapshot(
            case_for(
                "sample",
                &genesis_id,
                head,
                head,
                sample_oracle(&landing_input)?,
            ),
            snapshot,
        );
        let seen = five(root, &corpus, &sample)?;
        let counters = &seen["owner_counters"];
        let defined = fs::metadata(corpus.join("Genesis"))?.len()
            + fs::read_dir(&corpus)?
                .filter_map(|entry| {
                    let entry = entry.unwrap();
                    let metadata = entry.metadata().unwrap();
                    (metadata.is_file()
                        && !entry.file_name().to_string_lossy().starts_with("Input-"))
                    .then_some(metadata.len())
                })
                .sum::<u64>()
            + nacre_text::ARTIFACTS
                .iter()
                .map(|artifact| artifact.length)
                .sum::<u64>();
        assert_eq!(counters["definition_completed_bytes"], defined);
        let response = counters["response_bytes_written"].as_u64().unwrap();
        let content = sample["expected"]["part_bytes"].as_u64().unwrap();
        let path = sample["expected"]["path_bytes"].as_u64().unwrap();
        let prefix = 2 + size_of::<Hash>() as u64 + VarU64(content).encode_to_vec().len() as u64;
        assert_eq!(response, content + path + prefix);
        assert_eq!(counters["part_content_bytes_written"], content);
        assert_eq!(counters["part_path_bytes_written"], path);
        assert_eq!(counters["part_prefix_bytes_written"], prefix);
        assert!(response > 0);
        let read = counters["proof_read_bytes"].as_u64().unwrap();
        assert!(read > 0);
        for (resource, demand, failure) in [
            ("response_bytes", response, "byte_budget"),
            ("read_bytes", read, "owner_budget"),
            ("definition_bytes", defined, "byte_budget"),
            (
                "scratch_bytes",
                counters["proof_scratch_bytes_needed"].as_u64().unwrap(),
                "owner_budget",
            ),
        ] {
            for (provided, status) in [
                (demand - 1, failure),
                (demand, "local_match"),
                (demand + 1, "local_match"),
            ] {
                sample["limits"][resource] = json!(provided);
                observe(root, &corpus, &sample, status)?;
            }
            sample["limits"][resource] = json!(u64::MAX);
        }
        println!("scored package read={read} response={response}");

        let work: u128 = counters["metered_proof_work"].as_str().unwrap().parse()?;
        for (limit, status) in [
            (work - 1, "owner_budget"),
            (work, "local_match"),
            (work + 1, "local_match"),
        ] {
            sample["limits"]["work"] = json!(limit.to_string());
            observe(root, &corpus, &sample, status)?;
        }
        sample["limits"]["work"] = json!(u128::MAX.to_string());

        let first = &blocks[0];
        let first_sample = on_snapshot(
            case_for(
                "sample",
                &genesis_id,
                head,
                first["block"].as_str().unwrap(),
                sample_oracle(&input(&trace, first))?,
            ),
            snapshot,
        );
        let small = observe(root, &corpus, &first_sample, "local_match")?;
        assert!(
            small["owner_counters"]["response_bytes_written"]
                .as_u64()
                .unwrap()
                < response
        );
        sample["index"] = json!(1);
        assert!(observe(root, &corpus, &sample, "not_found")?["result"].is_null());
        sample["index"] = json!(0);
        sample["limits"]["elapsed_ns"] = json!(0);
        observe(root, &corpus, &sample, "timeout")?;

        let mut comparison = on_snapshot(
            case_for("comparison", &genesis_id, head, head, comparison),
            snapshot,
        );
        let seen = five(root, &corpus, &comparison)?;
        assert_eq!(seen["result"]["rows"], DRAW_ROWS);
        assert!(
            seen["phases"]
                .as_array()
                .unwrap()
                .iter()
                .any(|phase| phase["phase"] == "membership")
        );
        println!("comparison proof bytes={}", seen["result"]["encoded_bytes"]);
        let counters = &seen["owner_counters"];
        for (resource, demand, failure) in [
            (
                "response_bytes",
                seen["result"]["encoded_bytes"].as_u64().unwrap(),
                "byte_budget",
            ),
            (
                "scratch_bytes",
                counters["proof_scratch_bytes_needed"].as_u64().unwrap(),
                "owner_budget",
            ),
        ] {
            for (provided, status) in [
                (demand - 1, failure),
                (demand, "local_match"),
                (demand + 1, "local_match"),
            ] {
                comparison["limits"][resource] = json!(provided);
                observe(root, &corpus, &comparison, status)?;
            }
            comparison["limits"][resource] = json!(u64::MAX);
        }
        let work: u128 = counters["metered_proof_work"].as_str().unwrap().parse()?;
        for (provided, status) in [
            (work - 1, "owner_budget"),
            (work, "local_match"),
            (work + 1, "local_match"),
        ] {
            comparison["limits"]["work"] = json!(provided.to_string());
            observe(root, &corpus, &comparison, status)?;
        }
        comparison["limits"]["work"] = json!(u128::MAX.to_string());
        comparison["index"] = json!(1);
        observe(root, &corpus, &comparison, "not_found")?;
        comparison["index"] = json!(0);
        comparison["expected"]["encoded_digest"] = json!("independent digest changed");
        let changed = observe(root, &corpus, &comparison, "result_mismatch")?;
        assert_eq!(changed["result"], seen["result"]);
        assert_eq!(changed["failure"]["detail"]["field"], "encoded_digest");

        let item_case = |index, proof: &[u8]| {
            let mut item = on_snapshot(
                case_for(
                    "item",
                    &genesis_id,
                    head,
                    head,
                    json!({
                        "encoded_digest": hex(&h(HashContext::MerkleLeaf, proof)),
                        "encoded_bytes": proof.len(),
                        "baseline_match": true,
                        "child_match": true,
                    }),
                ),
                snapshot,
            );
            item["index"] = json!(index);
            item
        };
        let mut item = item_case(0, &honest);
        let verified = five(root, &corpus, &item)?;
        let phases = verified["phases"].as_array().unwrap();
        for endpoint in ["verify_baseline", "verify_child"] {
            assert!(phases.iter().any(
                |entry| entry["phase"] == endpoint && entry["elapsed_ns"].as_u64().unwrap() > 0
            ));
        }
        for (limit, status) in [
            (honest.len() - 1, "byte_budget"),
            (honest.len(), "local_match"),
            (honest.len() + 1, "local_match"),
        ] {
            item["limits"]["response_bytes"] = json!(limit);
            observe(root, &corpus, &item, status)?;
        }
        let mut final_item = item_case(DRAW_ROWS - 1, &final_row);
        observe(root, &corpus, &final_item, "local_match")?;
        for index in [DRAW_ROWS as u64, u64::MAX] {
            final_item["index"] = json!(index);
            observe(root, &corpus, &final_item, "not_found")?;
        }

        let checkpoint_before = node.checkpoint();
        let old_head = node.tip();
        assert!(!node.dispute([1; 32], &honest)?);
        assert_eq!(node.tip().release, old_head.release);
        assert_eq!(node.tip().chainwork, old_head.chainwork);
        assert_eq!(
            node.tip().ledger.state().hash(),
            old_head.ledger.state().hash()
        );
        assert_eq!(node.checkpoint(), checkpoint_before);
        assert!(node.evidence().next().is_none());
        assert!(!node.verdict(hash(&landing["block"]), 0).unwrap().upheld);
        println!(
            "untimed node check verified the row and dismissed the dispute with the receipt intact"
        );

        let later = next["blocks"].as_array().unwrap();
        for block in later {
            assert_eq!(node.stage(input(&next, block))?, hash(&block["block"]));
        }
        node.follow([])?;
        let end = later.last().unwrap();
        let height = end["height"].as_u64().unwrap();
        let head = end["block"].as_str().unwrap();
        let snapshot = node.read(Select::Head)?.snapshot();
        let finality = u64::try_from(table.value(6, "Finality").unwrap())?;
        assert_eq!(finality, 24);
        for descendants in [finality - 1, finality, finality + 1] {
            let block = &blocks[usize::try_from(height - descendants - 1)?];
            let sample = on_snapshot(
                case_for(
                    "sample",
                    &genesis_id,
                    head,
                    block["block"].as_str().unwrap(),
                    sample_oracle(&input(&trace, block))?,
                ),
                snapshot,
            );
            let sample = observe(root, &corpus, &sample, "local_match")?;
            assert_eq!(sample["receipt"]["descendants"], descendants);
            assert_eq!(sample["receipt"]["pinned"], descendants >= finality);
        }
        println!("observed selected archive at 23, 24 and 25 descendants");
        let target = hash(&landing["block"]);
        let landing_height = u64::try_from(DRAW_LANDING)?;
        let last = BlockHeader::decode_exact(&input(&next, end).header)?;
        let penultimate = BlockHeader::decode_exact(&input(&next, &later[later.len() - 2]).header)?;
        let interval_ms = last.time_ms - penultimate.time_ms;
        for _ in height..landing_height + finality - 1 {
            stage_fixture_child(&mut node, interval_ms)?;
            node.follow([])?;
        }
        let before = node.checkpoint();
        assert_eq!(before.0, landing_height - 1);
        assert!(node.verdict(target, 1).is_none());
        let child = stage_fixture_child(&mut node, interval_ms)?;
        assert_eq!(node.checkpoint(), before);
        let change = node.follow([([1; 32], honest_boundary.as_slice())])?;
        assert_eq!(change.attach.as_slice(), [child]);
        assert!(change.detach.is_empty());
        assert!(!node.verdict(target, 1).unwrap().upheld);
        assert_eq!(node.checkpoint(), (landing_height, target));
        println!("verified the filing with block 24 staged before checkpoint publication");
        Ok(())
    }
}
