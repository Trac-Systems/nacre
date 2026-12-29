mod support;

use std::process::Command;

use nacre_bench::Result;
use serde_json::Value;

#[test]
fn pilot_device_metal_preserves_ordinary_cpu_warm() -> Result<()> {
    let store = support::TestDirectory::new("cpu-warm")?;
    let path = store.path().join("módèl");
    let output = Command::new(env!("CARGO_BIN_EXE_nacre-bench"))
        .args([
            "warm",
            "--shape",
            "tiny",
            "--sequences",
            "1",
            "--length",
            "2",
            "--passes",
            "1",
            "--workers",
            "1",
            "--store",
        ])
        .arg(&path)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout)?;
    let records = stdout
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut scores = records
        .iter()
        .filter(|record| record["stage"] == "warm_scoring");
    let result = &scores.next().expect("CPU warm scoring result")["result"];
    assert_eq!(result["backend"], "cpu");
    assert_eq!(result["pass"], 1);
    assert_eq!(result["sequences_finished"], 1);
    assert_eq!(result["targets_scored"], 1);
    assert_eq!(result["complete"], true);
    assert_eq!(result["results_compared"], 0);
    assert_eq!(
        result["digest"],
        "fde4a42a60a3a8f18274bdc0df98eae048f996b71ed5488adf66a190d71a2564"
    );
    assert!(scores.next().is_none());

    let summary = records
        .iter()
        .find(|record| record["stage"] == "warm_summary")
        .expect("CPU warm summary");
    assert_eq!(summary["backend"], "cpu");
    assert_eq!(summary["completed_passes"], 1);
    assert_eq!(summary["attempted_passes"], 1);
    assert_eq!(summary["gate_status"], "different_workload");
    let marker = std::fs::read_to_string(path.join("synthetic-v1-tiny.id"))?;
    assert_eq!(marker.len(), 65);
    assert!(marker.ends_with('\n') && marker[..64].bytes().all(|byte| byte.is_ascii_hexdigit()));
    #[cfg(windows)]
    {
        let machine = &summary["machine"];
        assert_eq!(machine["architecture"], std::env::consts::ARCH);
        assert!(machine["native_architecture"].is_string());
        if machine["architecture"] != machine["native_architecture"] {
            assert_eq!(machine["emulated"], true);
        }
        let timing = records
            .iter()
            .find(|row| row["stage"] == "warm_scoring")
            .unwrap();
        assert!(timing["elapsed_nanoseconds"].as_u64().unwrap() > 0);
        for endpoint in ["before", "after"] {
            let sample = &timing[endpoint];
            assert!(sample["resident_bytes"].is_u64());
            assert!(sample["process_usage"]["peak_rss_bytes"].is_u64());
            assert!(sample["process_usage"]["page_faults_requiring_io"].is_null());
        }
    }
    Ok(())
}

#[path = "support/metal.rs"]
mod metal;

use std::{fs, io::Write, path::Path};

use nacre_bench::{Shape, digest, hex, oracle, sequences, store_fixture};
use nacre_scorer::{QuantizedWeights, Scorer, ScorerDefinitions};
use nacre_store::Store;
use serde_json::json;

fn tiny_command(store: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nacre-bench"));
    command
        .args([
            "warm",
            "--shape",
            "tiny",
            "--sequences",
            "3",
            "--length",
            "2",
            "--passes",
            "1",
            "--workers",
            "1",
            "--sequence-batch",
            "1",
            "--stage-counters",
            "--store",
        ])
        .arg(store);
    command
}

fn read_output(output: &std::process::Output) -> Result<Vec<Value>> {
    if !output.status.success() {
        return Err(format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    metal::records(output.stdout.as_slice())
}

fn rejected(command: &mut Command, reason: &str) -> Result<()> {
    let output = command.output()?;
    let error = String::from_utf8(output.stderr)?;
    assert!(
        !output.status.success() && error.contains(reason),
        "{error}"
    );
    println!("Rejected: {}", error.trim());
    Ok(())
}

#[test]
fn pilot_device_metal_receipt_checks() -> Result<()> {
    let _ = receipt_checks(false)?;
    Ok(())
}

#[test]
#[ignore = "strict Metal hardware qualification: cargo test --release -- --ignored with NACRE_B49_RECEIPTS"]
fn pilot_device_metal_oracle_five() -> Result<()> {
    if !cfg!(target_os = "macos") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "strict Metal hardware qualification requires macOS",
        )
        .into());
    }
    if cfg!(debug_assertions) {
        return Err("strict Metal hardware qualification requires cargo test --release".into());
    }
    let smoke = receipt_checks(true)?.expect("release smoke test result");
    println!("Strict Metal tiny binary: {smoke}");
    let directory = std::env::var_os("NACRE_B49_RECEIPTS").ok_or_else(|| {
        format!("NACRE_B49_RECEIPTS is missing; five designated launch outputs and telemetry are required. Strict Metal tiny binary: {smoke}")
    })?;
    metal::operator_receipts(
        Path::new(&directory),
        Path::new(env!("CARGO_BIN_EXE_nacre-bench")),
    )
}

fn receipt_checks(release: bool) -> Result<Option<String>> {
    let root = support::TestDirectory::new("metal-receipts")?;
    let directory = root.path();
    let store = Store::open(directory)?;
    let config = Shape::Tiny.config();
    let manifest = store_fixture(&store, config.clone())?;
    let model = hex(&manifest.model_hash());
    fs::write(directory.join("synthetic-v1-tiny.id"), format!("{model}\n"))?;
    let packed = QuantizedWeights::from_store(&store, &manifest)?;
    let inputs = sequences(3, 2);
    let key = oracle::Key::new(&manifest, &packed, &inputs)?;
    let foreign = if packed.definitions() == ScorerDefinitions::FILES_3_4_4 {
        ScorerDefinitions::CURRENT
    } else {
        ScorerDefinitions::FILES_3_4_4
    };
    let other = QuantizedWeights::from_store_with_definitions(&store, &manifest, foreign)?;
    let wrong_definition = oracle::Key::new(&manifest, &other, &inputs)?;
    let mut reversed = inputs.clone();
    reversed.reverse();
    let wrong_order = oracle::Key::new(&manifest, &packed, &reversed)?;

    let scorer = Scorer::from_quantized(packed);
    let outputs = scorer
        .score_prefill(&inputs, 32)?
        .into_iter()
        .map(oracle::output)
        .collect::<Vec<_>>();
    let path = directory.join("cpu.oracle");
    let compare = || {
        let mut command = tiny_command(directory);
        command.arg("--oracle").arg(&path);
        command
    };
    let strict = || {
        let mut command = compare();
        command.args(["--backend", "metal", "--strict-device"]);
        command
    };
    rejected(&mut strict(), "(os error 2)")?;
    wrong_definition.write(&path, &outputs)?;
    rejected(&mut strict(), "oracle key differs")?;
    wrong_order.write(&path, &outputs)?;
    rejected(&mut strict(), "oracle key differs")?;
    key.write(&path, &outputs)?;
    let mut bytes = fs::read(&path)?;
    bytes[17] ^= 1; // First model ID byte after the versioned oracle magic.
    fs::write(&path, bytes)?;
    rejected(&mut strict(), "oracle key differs")?;
    let mut bad = outputs.clone();
    bad.last_mut().expect("last CPU row")[7] ^= 1;
    key.write(&path, &bad)?;
    rejected(&mut compare(), "disagrees with the oracle at sequence 2")?;
    key.write(&path, &outputs)?;

    let mut cpu = read_output(&compare().output()?)?;
    let pack = &cpu[3]["result"];
    let mut upload = [0, 0];
    for spec in config.tensor_table()? {
        if spec.shape.len() != 1 && !spec.name.ends_with("index_kpool_compress_ape") {
            for block in scorer.quantized_weights().blocks(&spec.name)? {
                upload[0] += 2;
                upload[1] += block.codes().len() as u64 + 4 * block.scales().len() as u64;
            }
        }
    }
    let reference = metal::Reference {
        model,
        digest: digest(
            outputs
                .iter()
                .enumerate()
                .flat_map(|(i, row)| [i as u64, row[0] as u64]),
        ),
        dimensions: [3, 2, 3],
        packing: [
            metal::number(pack, "codes")?,
            metal::number(pack, "scales")?,
            metal::number(pack, "packed_bytes")?,
        ],
        weights: metal::number(&cpu[2]["result"], "bytes_read")?,
        setup_uploads: upload,
        layers: config.layers.len(),
    };
    let smoke = if release {
        let recorded = tiny_command(directory)
            .arg("--write-oracle")
            .arg(&path)
            .output()?;
        reference.check(&read_output(&recorded)?, false, u64::MAX)?;
        assert_eq!(key.read(&path)?, outputs);
        let probe = strict().output()?;
        let rows = metal::records(probe.stdout.as_slice())?;
        if probe.status.success() {
            reference.check(&rows, true, u64::MAX)?;
            Some("attributed and compared all three rows".into())
        } else {
            let error = String::from_utf8(probe.stderr)?;
            let diagnostic = rows
                .iter()
                .find(|row| {
                    matches!(
                        row["stage"].as_str(),
                        Some("metal_prepare_error" | "metal_pass_error")
                    )
                })
                .ok_or("missing Metal failure record")?;
            assert_ne!(diagnostic["device_qualified"], true);
            assert!(
                error.contains("no Metal device available")
                    || error.contains("strict Metal rejected CPU projection selection"),
                "{diagnostic}\n{error}"
            );
            Some(diagnostic.to_string())
        }
    } else {
        None
    };

    // Exercise the checker with real tiny CPU timings and an inert Metal receipt.
    // The test data never enter the operator receipt path.
    let mut prepare = cpu[3].clone();
    prepare["stage"] = json!("metal_prepare");
    prepare["result"] = json!({
        "model": reference.model, "backend": "metal", "strict_device": true, "device_ready": true,
        "device_counts": {
            "submissions": 0, "completion_waits": 0, "host_to_device_copies": upload[0],
            "host_to_device_bytes": upload[1], "device_to_host_copies": 0, "device_to_host_bytes": 0,
            "cpu_selections": 0, "failed_device_calls": 0,
        },
    });
    let machine = json!({"hardware": "tiny receipt fixture", "os": "Darwin fixture", "swap": "0"});
    cpu[0]["machine"] = machine.clone();
    // Normalize process lifetime samples for this fabricated setup stage.
    for row in &mut cpu[1..5] {
        for endpoint in ["before", "after"] {
            row[endpoint]["process_usage"]["peak_rss_bytes"] = json!(16);
        }
    }
    for endpoint in ["before", "after"] {
        prepare[endpoint]["process_usage"]["peak_rss_bytes"] = json!(16);
    }
    cpu.insert(4, prepare);
    let result = cpu[5]["result"].as_object_mut().unwrap();
    result.extend(
        json!({
            "backend": "metal", "strict_device": true, "independent_oracle": true,
            "setup_fallback": false, "device_qualified": true, "device_status": "qualified",
            "device_counts": {
                "submissions": 3, "completion_waits": 3, "host_to_device_copies": 6,
                "host_to_device_bytes": 72, "device_to_host_copies": 3, "device_to_host_bytes": 48,
                "cpu_selections": 0, "failed_device_calls": 0,
            },
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    // CPU records aggregate worker counters, so use a separate serial timing basis.
    cpu[5]["result"]["stage_counters"]["time_basis"] = json!("pass_wall");
    cpu[6]["backend"] = json!("metal");
    cpu[6]["device_qualified"] = json!(true);
    cpu[6]["machine_eligible"] = json!(false);
    cpu[6]["machine"] = machine;

    let estimate = metal::number(&cpu[0], "estimated_peak_bytes")?;
    for budget in [estimate - 1, estimate, estimate + 1] {
        assert_eq!(
            reference.check(&cpu, true, budget).is_ok(),
            budget >= estimate
        );
    }
    let run = reference.check(&cpu, true, estimate)?;
    for (row, path, values) in [
        (
            5,
            "/result/device_counts/completion_waits",
            [json!(2), json!(4)],
        ),
        (
            5,
            "/result/device_counts/cpu_selections",
            [json!(1), Value::Null],
        ),
        (
            5,
            "/result/device_counts/failed_device_calls",
            [json!(1), Value::Null],
        ),
        (
            5,
            "/result/device_counts/host_to_device_copies",
            [json!(5), json!(7)],
        ),
        (
            5,
            "/result/device_counts/device_to_host_bytes",
            [json!(0), json!(47)],
        ),
        (5, "/result/independent_oracle", [json!(false), Value::Null]),
        (5, "/result/digest", [json!("wrong"), Value::Null]),
        (5, "/result/complete", [json!(false), Value::Null]),
        (5, "/result/results_compared", [json!(2), json!(4)]),
        (
            5,
            "/result/stage_counters/cpu_fallbacks/projections",
            [json!(1), Value::Null],
        ),
        (4, "/result/device_ready", [json!(false), Value::Null]),
        (
            4,
            "/result/device_counts/host_to_device_bytes",
            [json!(0), Value::Null],
        ),
        (0, "/cutoff_seconds", [json!(120), json!(121)]),
    ] {
        for value in values {
            let mut altered = cpu.clone();
            *altered[row].pointer_mut(path).expect(path) = value;
            let error = reference.check(&altered, true, u64::MAX).err().expect(path);
            println!("Receipt {path}: {error}");
        }
    }
    assert!(reference.check(&cpu[..6], true, u64::MAX).is_err());
    let mut extra = cpu.clone();
    extra.push(cpu[5].clone());
    assert!(reference.check(&extra, true, u64::MAX).is_err());

    let wall = metal::total(
        cpu[1..=5]
            .iter()
            .map(|row| row["elapsed_nanoseconds"].as_u64().unwrap()),
    )?;
    let evidence = json!({
        "pass": 1, "exit_code": 0, "warm_elapsed_ns": run.elapsed,
        "gpu_completed": 3, "gpu_failed": 0, "gpu_active_ns": 1,
        "wall_elapsed_ns": wall, "peak_memory_bytes": estimate,
        "started_unix_seconds": cpu[1]["before"]["unix_seconds"],
        "ended_unix_seconds": cpu[5]["after"]["unix_seconds"],
        "thermal_before": "nominal", "thermal_after": "nominal",
        "gpu_device": "fixture", "capture_tool": "fixture",
        "clocks": "fixture", "power": "fixture", "swap": "fixture",
    });
    assert_eq!(run.telemetry(&evidence, 1, estimate)?, wall);
    for (field, value) in [
        ("gpu_completed", json!(2)),
        ("gpu_failed", json!(1)),
        ("gpu_active_ns", json!(0)),
        ("gpu_active_ns", json!(run.elapsed + 1)),
        ("wall_elapsed_ns", json!(wall - 1)),
        ("warm_elapsed_ns", json!(run.elapsed + 1)),
        ("peak_memory_bytes", json!(estimate + 1)),
        ("thermal_after", Value::Null),
        ("exit_code", json!(1)),
        ("pass", json!(2)),
    ] {
        let mut altered = evidence.clone();
        altered[field] = value;
        assert!(run.telemetry(&altered, 1, estimate).is_err(), "{field}");
    }
    if release {
        check_receipt_files(directory, &reference, &cpu, &evidence)?;
    }
    boundary_checks()?;
    println!("Tiny CPU oracle, receipt attribution, and warm boundaries checked");
    Ok(smoke)
}

fn check_receipt_files(
    root: &Path,
    reference: &metal::Reference,
    records: &[Value],
    evidence: &Value,
) -> Result<()> {
    let mut passes = Vec::new();
    for pass in 1..=metal::PASSES + 1 {
        let directory = root.join(format!("pass-{pass}"));
        fs::create_dir(&directory)?;
        for file in ["stderr", "gpu-capture", "resource-capture"] {
            fs::write(directory.join(file), "tiny fixture")?;
        }
        let mut records = records.to_vec();
        let started = 10 * pass;
        records[1]["before"]["unix_seconds"] = json!(started);
        records[5]["after"]["unix_seconds"] = json!(started + 1);
        let mut output = fs::File::create(directory.join("stdout.jsonl"))?;
        for record in records {
            serde_json::to_writer(&mut output, &record)?;
            writeln!(output)?;
        }
        drop(output);
        let mut evidence = evidence.clone();
        evidence["pass"] = json!(pass);
        evidence["started_unix_seconds"] = json!(started);
        evidence["ended_unix_seconds"] = json!(started + 1);
        evidence["stdout_sha256"] = json!(metal::sha256(&directory.join("stdout.jsonl"))?);
        passes.push(evidence);
    }
    let total = metal::total(
        passes[..metal::PASSES]
            .iter()
            .map(|pass| pass["wall_elapsed_ns"].as_u64().unwrap()),
    )?;
    let mut receipt = json!({
        "memory_budget_bytes": evidence["peak_memory_bytes"],
        "elapsed_budget_ns": total,
        "designated_unix_seconds": 1,
        "passes": &passes[..metal::PASSES],
    });
    for budget in [total - 1, total, total + 1] {
        receipt["elapsed_budget_ns"] = json!(budget);
        let mut report = Vec::new();
        assert_eq!(
            metal::check_launches(root, &receipt, reference, &mut report).is_ok(),
            budget >= total
        );
        let elapsed = evidence["warm_elapsed_ns"].as_u64().unwrap();
        let report = String::from_utf8(report)?;
        assert!(report.contains(&format!("median_ns={elapsed} worst_ns={elapsed}")));
    }
    // A sixth intact capture is already present on disk.
    receipt["passes"][2]["gpu_failed"] = json!(1);
    let check =
        |receipt: &Value| metal::check_launches(root, receipt, reference, &mut std::io::sink());
    let error = check(&receipt).expect_err("failed third slot");
    assert!(
        error
            .to_string()
            .contains("designated pass 3: trace failed GPU waits"),
        "{error}"
    );
    for count in [metal::PASSES - 1, metal::PASSES + 1] {
        receipt["passes"] = json!(&passes[..count]);
        let error = check(&receipt).expect_err("wrong pass count");
        assert!(error.to_string().contains("designated passes"), "{error}");
    }
    receipt["passes"] = json!(&passes[..metal::PASSES]);
    fs::copy(
        root.join("pass-2/stdout.jsonl"),
        root.join("pass-3/stdout.jsonl"),
    )?;
    receipt["passes"][2]["stdout_sha256"] = passes[1]["stdout_sha256"].clone();
    let error = check(&receipt).expect_err("reused output");
    assert!(
        error
            .to_string()
            .contains("designated pass 3: duplicate benchmark output"),
        "{error}"
    );
    Ok(())
}

fn boundary_checks() -> Result<()> {
    let expected = [metal::SEQUENCES, metal::IDS, metal::TARGETS];
    for (slot, &limit) in expected.iter().enumerate() {
        for demand in [limit - 1, limit, limit + 1] {
            let mut input = expected;
            input[slot] = demand;
            assert_eq!(
                metal::workload(input[0], input[1], 1, input[2], expected).is_ok(),
                demand == limit
            );
        }
    }
    for context in 0..=2 {
        assert_eq!(
            metal::workload(expected[0], expected[1], context, expected[2], expected).is_ok(),
            context == 1
        );
    }
    let [a, b, c, d, e] = [10, 20, 30, 40, 50];
    let times = [c, a, e, b, d, 1];
    for count in [4, 5, 6] {
        assert_eq!(
            metal::statistics(&times[..count]).ok(),
            (count == 5).then_some((c, e))
        );
    }
    for index in 0..metal::PASSES {
        for elapsed in [metal::WARM_NS - 1, metal::WARM_NS, metal::WARM_NS + 1] {
            let mut passes = [metal::WARM_NS - 1; metal::PASSES];
            passes[index] = elapsed;
            assert_eq!(
                metal::warm_deadline(&passes).is_ok(),
                elapsed <= metal::WARM_NS
            );
            assert_eq!(metal::statistics(&passes)?, (metal::WARM_NS - 1, elapsed));
        }
    }
    for values in [&[6, 9][..], &[0, 5, 6, 7, 8, 9][..]] {
        let demand = metal::total(values.iter().copied())?;
        for budget in [demand - 1, demand, demand + 1] {
            assert_eq!(
                metal::at_most("cumulative elapsed", demand, budget).is_ok(),
                budget >= demand
            );
        }
    }
    assert_eq!(metal::total([0].into_iter())?, 0);
    assert!(metal::total([u64::MAX, 1].into_iter()).is_err());
    Ok(())
}
