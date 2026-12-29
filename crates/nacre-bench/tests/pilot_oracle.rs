mod support;

use std::{fs, process::Command};

use nacre_bench::{Result, Shape, hex, oracle, sequences, store_fixture};
use nacre_model::FeedForward;
use nacre_scorer::{QuantizedWeights, Scorer, ScorerDefinitions};
use nacre_store::Store;

#[test]
fn pilot_oracle_rejects_late_disk_corruption_and_wrong_inputs() -> Result<()> {
    let root = support::TestDirectory::new("oracle")?;
    let store_dir = root.path().join("store");
    let oracle_path = store_dir.join("cpu.oracle");
    let store = Store::open(&store_dir)?;
    let manifest = store_fixture(&store, Shape::Tiny.config())?;
    fs::write(
        store_dir.join("synthetic-v1-tiny.id"),
        hex(&manifest.model_hash()),
    )?;
    let packed = QuantizedWeights::from_store(&store, &manifest)?;
    let inputs = sequences(3, 2);
    let key = oracle::Key::new(&manifest, &packed, &inputs)?;
    let mut reversed = inputs.clone();
    reversed.reverse();
    let wrong_key = oracle::Key::new(&manifest, &packed, &reversed)?;
    let entries: Vec<_> = Scorer::from_quantized(packed)
        .score_prefill(&inputs, 32)?
        .into_iter()
        .map(oracle::output)
        .collect();
    for count in [entries.len() - 1, entries.len(), entries.len() + 1] {
        let supplied: Vec<_> = entries.iter().copied().cycle().take(count).collect();
        let expected = count == entries.len();
        let observed = key.write(&oracle_path, &supplied).is_ok();
        println!("oracle entry count {count}: expected published={expected}, observed {observed}");
        assert_eq!(observed, expected);
        assert_eq!(oracle_path.exists(), count >= entries.len());
    }
    assert_eq!(key.read(&oracle_path)?, entries);
    assert!(wrong_key.read(&oracle_path).is_err());
    let other_definitions = QuantizedWeights::from_store_with_definitions(
        &store,
        &manifest,
        ScorerDefinitions::FILES_3_4_4,
    )?;
    let wrong_key = oracle::Key::new(&manifest, &other_definitions, &inputs)?;
    assert!(wrong_key.read(&oracle_path).is_err());

    // Use an ordinary copy from another machine to exercise comparison of an
    // input reference, including a same-size corruption that reaches scoring.
    let input_oracle = store_dir.join("imported.oracle");
    fs::copy(&oracle_path, &input_oracle)?;
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_nacre-bench"))
            .args([
                "warm",
                "--shape",
                "tiny",
                "--passes",
                "1",
                "--sequences",
                "3",
                "--length",
                "2",
                "--store",
            ])
            .arg(&store_dir)
            .arg("--oracle")
            .arg(&input_oracle)
            .output()
    };
    let good = run()?;
    assert!(
        good.status.success(),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    let stdout = String::from_utf8(good.stdout)?;
    let timed = stdout
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .find_map(|record| {
            record
                .ok()
                .filter(|record| record["stage"] == "warm_scoring")
        })
        .expect("timed warm record");
    assert_eq!(timed["result"]["results_compared"], 3);

    let mut bytes = fs::read(&input_oracle)?;
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&input_oracle, &bytes)?;
    let corrupt = run()?;
    assert!(!corrupt.status.success());
    let stderr = String::from_utf8(corrupt.stderr)?;
    assert!(
        stderr.contains("disagrees with the oracle at sequence 2"),
        "{stderr}"
    );
    let stdout = String::from_utf8(corrupt.stdout)?;
    assert!(
        stdout
            .lines()
            .any(|line| line.contains("\"stage\":\"warm_scoring\"") && line.contains("\"error\":"))
    );
    let expected_length = bytes.len();
    bytes.push(0);
    for (length, expected) in [
        (expected_length - 1, false),
        (expected_length, true),
        (expected_length + 1, false),
    ] {
        fs::write(&input_oracle, &bytes[..length])?;
        let observed = key.read(&input_oracle).is_ok();
        println!(
            "oracle envelope {length} bytes: expected decoded={expected}, observed {observed}"
        );
        assert_eq!(observed, expected);
    }
    Ok(())
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn perf_warm_cuda() -> Result<()> {
    if !nacre_scorer_cuda::benchmark::device_available(0)? {
        println!(
            r#"
{{"test":"perf_warm_cuda","skipped":"no_cuda_device"}}"#
        );
        return Ok(());
    }

    let root = support::TestDirectory::new("perf-warm-cuda")?;
    let store_dir = root.path().join("store");
    let oracle_path = store_dir.join("cpu.oracle");
    let store = Store::open(&store_dir)?;
    let config = Shape::Tiny.config();
    let layers = config.layers.len();
    let router_bytes = config
        .layers
        .iter()
        .filter_map(|layer| match &layer.feed_forward {
            FeedForward::Moe { slots, .. } => {
                Some(size_of::<u64>() + slots.len() * size_of::<i32>())
            }
            FeedForward::Dense { .. } => None,
        })
        .sum::<usize>();
    let resident_bytes = nacre_scorer_cuda::warm_mixing_parameter_bytes(&config) as u64;
    let manifest = store_fixture(&store, config)?;
    fs::write(
        store_dir.join("synthetic-v1-tiny.id"),
        hex(&manifest.model_hash()),
    )?;
    let packed = QuantizedWeights::from_store(&store, &manifest)?;
    let inputs = sequences(2, 10);
    let key = oracle::Key::new(&manifest, &packed, &inputs)?;
    let entries: Vec<_> = Scorer::from_quantized(packed)
        .score_prefill(&inputs, 32)?
        .into_iter()
        .map(oracle::output)
        .collect();
    key.write(&oracle_path, &entries)?;

    let expected_digest = nacre_bench::digest(
        entries
            .iter()
            .cycle()
            .take(4)
            .enumerate()
            .flat_map(|(index, output)| [index as u64, u64::try_from(output[0]).unwrap()]),
    );
    let mut shared_bytes = None;
    let mut measurements = Vec::new();
    let mut mixing_upload = None;
    for (mixing, workers) in [
        ("upload", 1),
        ("resident", 1),
        ("upload", 4),
        ("resident", 4),
    ] {
        let resident = mixing == "resident";
        let extra_bytes = if resident { resident_bytes } else { 0 };
        let run = Command::new(env!("CARGO_BIN_EXE_nacre-bench"))
            .args([
                "warm",
                "--shape",
                "tiny",
                "--backend",
                "cuda",
                "--strict-device",
                "--stage-counters",
                "--cuda-mixing",
                mixing,
                "--workers",
                &workers.to_string(),
                "--passes",
                "2",
                "--sequences",
                "4",
                "--repeat-oracle",
                "2",
                "--length",
                "10",
                "--batch",
                "3",
                "--store",
            ])
            .arg(&store_dir)
            .arg("--oracle")
            .arg(&oracle_path)
            .output()?;
        let stdout = String::from_utf8(run.stdout)?;
        assert!(
            run.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&run.stderr)
        );
        let records = stdout
            .lines()
            .map(serde_json::from_str::<serde_json::Value>)
            .collect::<serde_json::Result<Vec<_>>>()?;
        let prep = records
            .iter()
            .find(|r| r["stage"] == "cuda_prepare")
            .expect("CUDA prepare record");
        let uploaded = prep["result"]["shared_device_bytes"].as_u64().unwrap();
        assert!(uploaded > 0);
        assert_eq!(prep["result"]["host_to_device_bytes"], uploaded);
        let base_bytes = uploaded - extra_bytes;
        assert_eq!(*shared_bytes.get_or_insert(base_bytes), base_bytes);
        assert_eq!(prep["result"]["cuda_mixing"], mixing);
        assert_eq!(prep["result"]["cuda_streams"], workers * 2);
        measurements.push(prep.clone());

        let timed = records
            .iter()
            .filter(|r| r["stage"] == "warm_scoring")
            .collect::<Vec<_>>();
        assert_eq!(timed.len(), 2);
        for (pass, record) in timed.into_iter().enumerate() {
            let result = &record["result"];
            assert_eq!(result["results_compared"], 4);
            assert_eq!(result["oracle_source_sequences"], 2);
            assert_eq!(result["targets_scored"], 36);
            assert_eq!(result["digest"], expected_digest);
            assert_eq!(result["workers"], workers);
            assert_eq!(result["cuda_streams"], workers * 2);
            assert_eq!(result["cuda_mixing"], mixing);
            let per_worker = result["device_scratch_bytes_by_worker"].as_array().unwrap();
            assert_eq!(per_worker.len(), workers);
            let bytes = per_worker
                .iter()
                .map(|bytes| bytes.as_u64().unwrap())
                .sum::<u64>();
            assert_eq!(result["device_scratch_bytes"], bytes);
            for bytes in per_worker {
                // Three logits rows in each independently active worker's head scratch.
                assert!(bytes.as_u64().unwrap() >= (3 * 5 * nacre_scorer::V) as u64);
            }
            let stages = result["device_stages"].as_object().unwrap();
            for (name, stage) in stages {
                assert_eq!(stage["fallbacks"], 0, "{name}");
                assert_eq!(stage["rejected_fallbacks"], 0, "{name}");
                assert_eq!(stage["failed_device_calls"], 0, "{name}");
            }
            let attention = &stages["attention"];
            // One worker receives one three-sequence claim and one
            // one-sequence claim. Four workers each score one sequence.
            let runs = if workers == 1 { 30 } else { 12 };
            assert_eq!(attention["device_to_host_bytes"], runs * size_of::<u64>());
            let sparse_kernels = &attention["sparse_kernel_launches"];
            for name in [
                "sparse_append",
                "sparse_compress",
                "sparse_attend",
                "sparse_count_runs",
            ] {
                assert_eq!(sparse_kernels[name], attention["device_calls"], "{name}");
            }
            assert!(sparse_kernels["sparse_pool_score"].as_u64().unwrap() > 0);
            assert_eq!(sparse_kernels["sparse_select"], 0);
            assert_eq!(result["host_stages"]["seconds"]["sparse_attention"], 0.0);
            let kda = &stages["recurrent_state"];
            assert!(kda["device_calls"].as_u64().unwrap() > 0);
            assert!(kda["state_initialization_bytes"].as_u64().unwrap() > 0);
            assert!(kda["state_read_bytes"].as_u64().unwrap() > 0);
            assert_eq!(kda["state_read_bytes"], kda["state_write_bytes"]);
            assert_eq!(
                stages["depthwise"]["fused_activation_pack_launches"],
                kda["device_calls"]
            );
            for name in [
                "attention",
                "feed_forward",
                "mixing",
                "norms",
                "recurrent_state",
            ] {
                assert_eq!(
                    stages[name]["submission_waits"], stages[name]["device_calls"],
                    "{name}"
                );
            }
            assert!(
                stages["depthwise"]["activation_pack_launches"]
                    .as_u64()
                    .unwrap()
                    > 0
            );
            assert!(
                stages["attention"]["resident_requantizations"]
                    .as_u64()
                    .unwrap()
                    > 0
            );
            assert!(
                stages["head_loss"]["activation_pack_launches"]
                    .as_u64()
                    .unwrap()
                    > 0
            );
            let ff = &stages["feed_forward"];
            let targets = 36;
            // Each FF layer returns clamp counts. Each MoE router also
            // returns its clamp count and all logits for host routing.
            assert_eq!(
                ff["device_to_host_bytes"],
                targets * (layers * size_of::<u64>() + router_bytes)
            );
            let mix = &stages["mixing"];
            let calls = mix["device_calls"].as_u64().unwrap();
            let bytes = mix["host_to_device_bytes"].as_u64().unwrap();
            let copies = mix["host_to_device_copies"].as_u64().unwrap();
            let slabs = calls / (2 * layers as u64);
            let restored = if resident {
                (bytes + slabs * resident_bytes, copies + 3 * calls)
            } else {
                (bytes, copies)
            };
            if !resident && pass == 0 {
                mixing_upload = Some(restored);
            }
            assert_eq!(Some(restored), mixing_upload);
            assert!(
                stages["feed_forward"]["body_scratch_reuses"]
                    .as_u64()
                    .unwrap()
                    > 0
            );
            assert_eq!(stages["head_loss"]["device_to_host_bytes"], 36 * 24);
            let host = &result["host_stages"]["seconds"];
            for key in [
                "activation_quantization_and_packing",
                "activations",
                "mixing",
                "norms",
                "convolution_history",
            ] {
                assert_eq!(host[key], 0.0, "{key}");
            }
            for key in ["recurrent_state", "routing", "conversions"] {
                assert!(host[key].as_f64().unwrap() > 0.0, "{key}");
            }
            let kernels = &result["device_body_kernel_seconds"];
            for key in [
                "norms",
                "gates",
                "activations",
                "stream_mixing",
                "activation_quantization_and_packing",
                "projection",
                "depthwise",
                "recurrent_state",
                "sparse_append",
                "sparse_compress",
                "sparse_pool_score",
                "sparse_attend",
            ] {
                assert!(kernels[key].as_f64().unwrap() > 0.0, "{key}");
            }
            measurements.push(record.clone());
        }
    }
    println!(
        "\n{}",
        serde_json::json!({"test": "perf_warm_cuda", "measurements": measurements})
    );
    Ok(())
}

#[test]
fn reference_short_io_keeps_the_previous_generation() -> Result<()> {
    use std::io::Read;

    let root = support::TestDirectory::new("reference-short-io")?;
    let path = root.path().join("private");
    let _store = Store::open(&path)?;
    let path = path.join("reference");
    let old = b"old";
    oracle::write_reference(&path, old.as_slice(), old.len() as u64, false)?;
    let demand = 4;
    for count in [demand - 1, demand, demand + 1] {
        let expected = count == demand;
        let bytes = b"abcde";
        // A stream which can return a single byte at a time.
        struct ByteAtATime<'a>(&'a [u8]);
        impl Read for ByteAtATime<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let limit = buf.len().min(1);
                self.0.read(&mut buf[..limit])
            }
        }
        let input = ByteAtATime(&bytes[..count]);
        let observed = oracle::write_reference(&path, input, demand as u64, true).is_ok();
        println!(
            "reference stream {count} bytes, declared {demand}: expected published={expected}, observed {observed}"
        );
        assert_eq!(observed, expected);
        let mut read = Vec::new();
        oracle::open_reference(&path)?.read_to_end(&mut read)?;
        if count < demand {
            assert_eq!(read, old);
        } else {
            assert_eq!(read, &bytes[..demand]);
        }
    }
    Ok(())
}
