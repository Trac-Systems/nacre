use std::{
    collections::HashSet,
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    path::Path,
    process::Command,
    time::Duration,
};

use nacre_bench::{Result, Shape, digest, hex, oracle, sequences};
use nacre_scorer::{QuantizedWeights, ScorerBundle};
use nacre_store::Store;
use serde_json::{Value, json};

pub const SEQUENCES: u64 = 4_000;
pub const IDS: u64 = 251;
pub const TARGETS: u64 = 1_000_000;
pub const PASSES: usize = 5;
pub const WARM_NS: u64 = 120_000_000_000;

pub fn require(field: &str, actual: &Value, expected: Value) -> Result<()> {
    if *actual != expected {
        return Err(format!("{field}: expected {expected}, observed {actual}").into());
    }
    Ok(())
}

pub fn number(record: &Value, field: &str) -> Result<u64> {
    record[field].as_u64().ok_or_else(|| {
        format!(
            "{field}: expected an unsigned integer, observed {}",
            record[field]
        )
        .into()
    })
}

pub fn nonzero(record: &Value, field: &str) -> Result<u64> {
    let count = number(record, field)?;
    if count == 0 {
        return Err(format!("{field}: expected a positive value, observed 0").into());
    }
    Ok(count)
}

pub fn text<'a>(record: &'a Value, field: &str) -> Result<&'a str> {
    record[field]
        .as_str()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            format!(
                "{field}: expected nonempty text, observed {}",
                record[field]
            )
            .into()
        })
}

pub fn at_most(field: &str, demand: u64, budget: u64) -> Result<()> {
    if demand > budget {
        return Err(format!("{field}: observed {demand}, budget {budget}").into());
    }
    Ok(())
}

pub fn workload(
    sequences: u64,
    ids: u64,
    context: u64,
    targets: u64,
    expected: [u64; 3],
) -> Result<()> {
    for (field, actual, wanted) in [
        ("sequences", sequences, expected[0]),
        ("IDs per sequence", ids, expected[1]),
        ("context IDs", context, 1),
        ("scored targets", targets, expected[2]),
    ] {
        require(field, &json!(actual), json!(wanted))?;
    }
    Ok(())
}

pub fn total(mut values: impl Iterator<Item = u64>) -> Result<u64> {
    values
        .try_fold(0_u64, |sum, value| sum.checked_add(value))
        .ok_or_else(|| "elapsed total overflow".into())
}

pub fn statistics(passes: &[u64]) -> Result<(u64, u64)> {
    designated_count(passes.len())?;
    let mut sorted = <[u64; PASSES]>::try_from(passes)?;
    sorted.sort_unstable();
    Ok((sorted[PASSES / 2], sorted[PASSES - 1]))
}

fn designated_count(count: usize) -> Result<()> {
    require("designated passes", &json!(count), json!(PASSES))
}

pub fn warm_deadline(passes: &[u64]) -> Result<()> {
    for (index, &elapsed) in passes.iter().enumerate() {
        at_most(
            &format!("pass {} warm nanoseconds", index + 1),
            elapsed,
            WARM_NS,
        )?;
    }
    Ok(())
}

pub fn records(input: impl BufRead) -> Result<Vec<Value>> {
    input
        .lines()
        .enumerate()
        .map(|(line, record)| {
            serde_json::from_str(&record?)
                .map_err(|error| format!("JSONL line {}: {error}", line + 1).into())
        })
        .collect()
}

fn next<'a>(records: &mut impl Iterator<Item = &'a Value>, stage: &str) -> Result<&'a Value> {
    let record = records
        .next()
        .ok_or_else(|| format!("missing {stage} record"))?;
    if let Some(error) = record.get("error") {
        return Err(format!(
            "expected {stage}, observed {}: {error}; device counts {}",
            record["stage"], record["device_counts"]
        )
        .into());
    }
    require("stage", &record["stage"], json!(stage))?;
    Ok(record)
}

fn seconds(value: &Value, elapsed: u64, field: &str) -> Result<()> {
    let expected = Duration::from_nanos(elapsed).as_secs_f64();
    let actual = value
        .as_f64()
        .ok_or_else(|| format!("missing {field} seconds"))?;
    if (expected - actual).abs() > expected.max(1.0) * f64::EPSILON * 4.0 {
        return Err(format!("{field}: expected {expected} seconds, observed {actual}").into());
    }
    Ok(())
}

fn timed(record: &Value, peak: &mut u64) -> Result<u64> {
    let elapsed = nonzero(record, "elapsed_nanoseconds")?;
    seconds(&record["seconds"], elapsed, text(record, "stage")?)?;
    for endpoint in ["before", "after"] {
        let observed = nonzero(&record[endpoint]["process_usage"], "peak_rss_bytes")?;
        if observed < *peak {
            return Err(format!(
                "{} {endpoint} peak RSS decreased from {peak} to {observed}",
                record["stage"]
            )
            .into());
        }
        *peak = observed;
    }
    Ok(elapsed)
}

fn device_counts(counts: &Value, setup_uploads: Option<[u64; 2]>) -> Result<u64> {
    let submissions = number(counts, "submissions")?;
    require(
        "completion_waits",
        &counts["completion_waits"],
        json!(submissions),
    )?;
    for field in ["cpu_selections", "failed_device_calls"] {
        require(field, &counts[field], json!(0))?;
    }
    let [uploads, upload_bytes] = if let Some(setup) = setup_uploads {
        require("setup submissions", &json!(submissions), json!(0))?;
        setup
    } else {
        nonzero(counts, "submissions")?;
        let uploads = submissions
            .checked_mul(2)
            .ok_or("projection upload count overflow")?;
        let bytes = nonzero(counts, "host_to_device_bytes")?;
        if bytes < uploads {
            return Err(format!("upload bytes {bytes} below copy count {uploads}").into());
        }
        let bytes_read = nonzero(counts, "device_to_host_bytes")?;
        let output_cell_bytes = size_of::<[i32; 2]>() as u64;
        if !bytes_read.is_multiple_of(output_cell_bytes)
            || bytes_read / output_cell_bytes < submissions
        {
            return Err(format!(
                "readback bytes {bytes_read} inconsistent with {submissions} projection readbacks"
            )
            .into());
        }
        [uploads, bytes]
    };
    require(
        "host_to_device_copies",
        &counts["host_to_device_copies"],
        json!(uploads),
    )?;
    require(
        "host_to_device_bytes",
        &counts["host_to_device_bytes"],
        json!(upload_bytes),
    )?;
    require(
        "device_to_host_copies",
        &counts["device_to_host_copies"],
        json!(submissions),
    )?;
    if setup_uploads.is_some() {
        require(
            "setup readback bytes",
            &counts["device_to_host_bytes"],
            json!(0),
        )?;
    }
    Ok(submissions)
}

fn host_stages(record: &Value, elapsed: u64, layers: usize) -> Result<()> {
    require(
        "stage time basis",
        &record["time_basis"],
        json!("pass_wall"),
    )?;
    for field in ["embeddings", "projections", "batches", "batch_rows"] {
        require(field, &record["cpu_fallbacks"][field], json!(0))?;
    }
    let actual_layers = record["layers"]
        .as_array()
        .ok_or("missing layer counters")?;
    require("layer count", &json!(actual_layers.len()), json!(layers))?;
    for (index, layer) in actual_layers.iter().enumerate() {
        require("layer ordinal", &layer["layer"], json!(index))?;
    }
    let span = record["elapsed_seconds"]
        .as_f64()
        .filter(|&value| value > 0.0)
        .ok_or("missing stage counter wall time")?;
    let sum = [
        "mixing",
        "kda",
        "sparse_attention",
        "dense_feed_forward",
        "routed_feed_forward",
        "head",
        "softmax_loss",
        "other",
    ]
    .into_iter()
    .try_fold(0.0, |sum, field| {
        record["seconds"][field]
            .as_f64()
            .filter(|&value| value >= 0.0)
            .map(|value| sum + value)
            .ok_or_else(|| format!("missing or negative stage time: {field}"))
    })?;
    if (span - sum).abs() > span.max(1.0) * f64::EPSILON * 16.0
        || span > Duration::from_nanos(elapsed).as_secs_f64()
    {
        return Err(
            format!("stage times {sum}s and span {span}s disagree with {elapsed}ns pass").into(),
        );
    }
    Ok(())
}

pub fn sha256(path: &Path) -> Result<String> {
    let output = Command::new("/usr/bin/shasum")
        .args(["-a", "256", "--"])
        .arg(path)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "{}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let stdout = String::from_utf8(output.stdout)?;
    Ok(stdout
        .split_whitespace()
        .next()
        .ok_or("missing SHA-256 output")?
        .to_owned())
}

pub struct Reference {
    pub model: String,
    pub digest: String,
    pub dimensions: [u64; 3],
    pub packing: [u64; 3],
    pub weights: u64,
    pub setup_uploads: [u64; 2],
    pub layers: usize,
}

impl Reference {
    fn launch(root: &Path, pin: &Value) -> Result<Self> {
        let path = root.join("cpu.oracle");
        let sum = sha256(&path)?;
        require(
            "CPU oracle SHA-256",
            &json!(sum),
            json!(text(pin, "oracle_sha256")?),
        )?;
        let store = root.join("store");
        if !store.is_dir() {
            return Err("missing launch model store".into());
        }
        let store = Store::open(store)?;
        let mut id = [0; 32];
        let model = text(pin, "model")?;
        if model.len() != 64 || !model.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!("model: expected 64 hex digits, observed {model}").into());
        }
        for (byte, pair) in id.iter_mut().zip(model.as_bytes().as_chunks::<2>().0) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
        }
        let manifest = store.read_manifest(id)?;
        let config = Shape::Launch.config();
        if manifest.config() != &config || manifest.model_hash() != id {
            return Err("receipt model differs from pinned launch shape or ID".into());
        }
        let packed = QuantizedWeights::from_store(&store, &manifest)?;
        let inputs = sequences(SEQUENCES as usize, IDS as usize);
        let mut targets = 0_u64;
        for input in &inputs {
            require("ordered input IDs", &json!(input.ids.len()), json!(IDS))?;
            require("ordered input context", &json!(input.first), json!(1))?;
            targets = targets
                .checked_add(u64::try_from(input.ids.len())? - u64::from(input.first))
                .ok_or("target count overflow")?;
        }
        workload(
            inputs.len() as u64,
            IDS,
            1,
            targets,
            [SEQUENCES, IDS, TARGETS],
        )?;
        let outputs = oracle::Key::new(&manifest, &packed, &inputs)?.read(&path)?;
        let digest = digest(
            outputs
                .iter()
                .enumerate()
                .map(|(index, row)| Ok([index as u64, u64::try_from(row[0])?]))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .flatten(),
        );
        let mut codes = 0_u64;
        let mut scales = 0_u64;
        let mut uploads = [0, 0];
        for spec in config.tensor_table()? {
            for block in packed.blocks(&spec.name)? {
                if block.codes().contains(&0) || block.scales().iter().any(|&scale| scale <= 128) {
                    return Err(format!(
                        "nonzero launch fixture: first divergent tensor {}",
                        spec.name
                    )
                    .into());
                }
                codes += block.codes().len() as u64;
                scales += block.scales().len() as u64;
                if spec.shape.len() != 1 && !spec.name.ends_with("index_kpool_compress_ape") {
                    uploads[0] += 2;
                    uploads[1] += block.codes().len() as u64 + 4 * block.scales().len() as u64;
                }
            }
        }
        println!(
            "Model {} scorer bundle {} selectors {:?} ordered oracle {sum}",
            hex(&id),
            hex(&ScorerBundle::for_manifest(&manifest)?.hash()),
            packed.definitions().selectors()
        );
        Ok(Self {
            model: hex(&id),
            digest,
            dimensions: [SEQUENCES, IDS, TARGETS],
            packing: [codes, scales, codes + 4 * scales],
            weights: 4 * u64::try_from(manifest.stats().parameters)?,
            setup_uploads: uploads,
            layers: config.layers.len(),
        })
    }

    pub fn check(&self, records: &[Value], metal: bool, memory: u64) -> Result<Run> {
        let mut records = records.iter();
        let plan = next(&mut records, "plan")?;
        let estimate = nonzero(plan, "estimated_peak_bytes")?;
        at_most("planned peak bytes", estimate, memory)?;
        at_most(
            "planned peak bytes",
            estimate,
            nonzero(plan, "memory_limit_bytes")?,
        )?;
        require(
            "plan memory admission",
            &plan["fits_memory_limit"],
            json!(true),
        )?;
        require("elapsed cutoff", &plan["cutoff_seconds"], Value::Null)?;
        if !plan
            .as_object()
            .is_some_and(|object| object.contains_key("cutoff_seconds"))
        {
            return Err("missing elapsed cutoff field".into());
        }
        require("planned passes", &plan["passes"], json!(1))?;
        let [count, _, targets] = self.dimensions;
        workload(
            number(plan, "sequences")?,
            number(plan, "length")?,
            1,
            targets,
            self.dimensions,
        )?;
        let shape = if self.dimensions == [SEQUENCES, IDS, TARGETS] {
            "launch"
        } else {
            "tiny"
        };
        require("shape", &plan["shape"], json!(shape))?;

        let mut peak = 0;
        if !metal
            && records
                .clone()
                .next()
                .is_some_and(|record| record["stage"] == "synthetic_fixture")
        {
            let fixture = next(&mut records, "synthetic_fixture")?;
            require(
                "CPU fixture model",
                &fixture["result"]["model"],
                json!(self.model),
            )?;
            timed(fixture, &mut peak)?;
        }
        let manifest = next(&mut records, "manifest_decode")?;
        require("model", &manifest["result"]["model"], json!(self.model))?;
        let read = next(&mut records, "weight_reads")?;
        require(
            "weight bytes read",
            &read["result"]["bytes_read"],
            json!(self.weights),
        )?;
        let pack = next(&mut records, "initial_quantization")?;
        for (field, value) in ["codes", "scales", "packed_bytes"]
            .into_iter()
            .zip(self.packing)
        {
            require(field, &pack["result"][field], json!(value))?;
        }
        let cold_ns = [manifest, read, pack].map(|record| timed(record, &mut peak));
        let [decode, read, pack] = cold_ns;
        let mut setup = [decode?, read?, pack?, 0];
        if metal {
            let machine = &plan["machine"];
            if !text(machine, "os")?.starts_with("Darwin ") {
                return Err(format!("Metal host: observed {}", machine["os"]).into());
            }
            text(machine, "hardware")?;
            text(machine, "swap")?;
            let prepare = next(&mut records, "metal_prepare")?;
            setup[3] = timed(prepare, &mut peak)?;
            for (field, expected) in [
                ("model", json!(self.model)),
                ("backend", json!("metal")),
                ("strict_device", json!(true)),
                ("device_ready", json!(true)),
            ] {
                require(field, &prepare["result"][field], expected)?;
            }
            device_counts(
                &prepare["result"]["device_counts"],
                Some(self.setup_uploads),
            )?;
        }
        let pass = next(&mut records, "warm_scoring")?;
        let elapsed = timed(pass, &mut peak)?;
        let result = &pass["result"];
        let backend = if metal { "metal" } else { "cpu" };
        for (field, expected) in [
            ("backend", json!(backend)),
            ("pass", json!(1)),
            ("complete", json!(true)),
            ("sequences_finished", json!(count)),
            ("targets_scored", json!(targets)),
            ("results_compared", json!(if metal { count } else { 0 })),
            ("digest", json!(self.digest)),
        ] {
            require(field, &result[field], expected)?;
        }
        let submissions = if metal {
            for (field, expected) in [
                ("device_status", json!("qualified")),
                ("device_qualified", json!(true)),
                ("strict_device", json!(true)),
                ("setup_fallback", json!(false)),
                ("independent_oracle", json!(true)),
            ] {
                require(field, &result[field], expected)?;
            }
            host_stages(&result["stage_counters"], elapsed, self.layers)?;
            device_counts(&result["device_counts"], None)?
        } else {
            0
        };
        at_most("measured process peak bytes", peak, memory)?;
        let summary = next(&mut records, "warm_summary")?;
        for (field, expected) in [
            ("backend", json!(backend)),
            ("completed_passes", json!(1)),
            ("attempted_passes", json!(1)),
            (
                "timing_status",
                json!(if elapsed > WARM_NS {
                    "missed"
                } else {
                    "incomplete_pass_count"
                }),
            ),
        ] {
            require(field, &summary[field], expected)?;
        }
        if shape == "launch" {
            require("gate workload", &summary["gate_workload"], json!("launch"))?;
            require("nonzero fixture", &summary["fixture_nonzero"], json!(true))?;
        }
        if metal {
            require(
                "summary device qualification",
                &summary["device_qualified"],
                json!(true),
            )?;
            require(
                "machine eligibility",
                &summary["machine_eligible"],
                json!(false),
            )?;
            require(
                "summary machine hardware",
                &summary["machine"]["hardware"],
                plan["machine"]["hardware"].clone(),
            )?;
        } else {
            let written = next(&mut records, "oracle_written")?;
            require(
                "written oracle sequences",
                &written["sequences"],
                json!(count),
            )?;
            require("written oracle model", &written["model"], json!(self.model))?;
        }
        seconds(&summary["median_seconds_completed"], elapsed, "median")?;
        seconds(&summary["worst_seconds_completed"], elapsed, "worst")?;
        if let Some(extra) = records.next() {
            return Err(format!("unexpected additional record: {}", extra["stage"]).into());
        }
        Ok(Run {
            elapsed,
            setup,
            peak,
            submissions,
            first: number(&manifest["before"], "unix_seconds")?,
            end: number(&pass["after"], "unix_seconds")?,
            hardware: plan["machine"]["hardware"].clone(),
            counts: result["device_counts"].clone(),
        })
    }
}

pub struct Run {
    pub elapsed: u64,
    setup: [u64; 4],
    peak: u64,
    submissions: u64,
    first: u64,
    end: u64,
    hardware: Value,
    counts: Value,
}

impl Run {
    pub fn telemetry(&self, evidence: &Value, slot: usize, memory: u64) -> Result<u64> {
        require("designated pass", &evidence["pass"], json!(slot))?;
        require("launch exit status", &evidence["exit_code"], json!(0))?;
        require(
            "warm timing in telemetry",
            &evidence["warm_elapsed_ns"],
            json!(self.elapsed),
        )?;
        require(
            "trace GPU completions",
            &evidence["gpu_completed"],
            json!(self.submissions),
        )?;
        require("trace failed GPU waits", &evidence["gpu_failed"], json!(0))?;
        at_most(
            "active GPU nanoseconds",
            nonzero(evidence, "gpu_active_ns")?,
            self.elapsed,
        )?;
        let peak = nonzero(evidence, "peak_memory_bytes")?;
        at_most("bench RSS versus measured peak bytes", self.peak, peak)?;
        at_most("telemetry peak bytes", peak, memory)?;
        let wall = nonzero(evidence, "wall_elapsed_ns")?;
        at_most(
            "sum of measured stages",
            total(self.setup.into_iter().chain([self.elapsed]))?,
            wall,
        )?;
        let first = number(evidence, "started_unix_seconds")?;
        let end = number(evidence, "ended_unix_seconds")?;
        if first > self.first || self.first > self.end || self.end > end {
            return Err(format!(
                "launch window {first}..{end} does not cover benchmark {}..{}",
                self.first, self.end
            )
            .into());
        }
        for field in [
            "thermal_before",
            "thermal_after",
            "gpu_device",
            "capture_tool",
            "clocks",
            "power",
            "swap",
        ] {
            text(evidence, field)?;
        }
        Ok(wall)
    }
}

fn read_log(path: &Path) -> Result<Vec<Value>> {
    records(BufReader::new(File::open(path)?))
        .map_err(|error| format!("{}: {error}", path.display()).into())
}

pub fn operator_receipts(root: &Path, executable: &Path) -> Result<()> {
    let receipt: Value = serde_json::from_reader(File::open(root.join("receipt.json"))?)?;
    designated_passes(&receipt)?;
    let memory = nonzero(&receipt, "memory_budget_bytes")?;
    let estimate =
        nacre_bench::memory_estimate(&Shape::Launch.config(), IDS as usize, 1, true, false)?;
    at_most(
        "launch verification memory preflight",
        nonzero(&estimate, "peak_estimate_bytes")?,
        memory,
    )?;
    require(
        "release binary SHA-256",
        &receipt["metal_binary_sha256"],
        json!(sha256(executable)?),
    )?;
    require(
        "CPU oracle process exit",
        &receipt["cpu_exit_code"],
        json!(0),
    )?;
    File::open(root.join("cpu.stderr"))?;
    let reference = Reference::launch(root, &receipt)?;
    reference.check(&read_log(&root.join("cpu.jsonl"))?, false, memory)?;
    let mut report = Vec::new();
    let checked = check_launches(root, &receipt, &reference, &mut report);
    print!("{}", String::from_utf8(report)?);
    checked
}

fn designated_passes(receipt: &Value) -> Result<&[Value]> {
    let passes = receipt["passes"]
        .as_array()
        .ok_or("missing designated passes")?;
    designated_count(passes.len())?;
    Ok(passes)
}

pub fn check_launches(
    root: &Path,
    receipt: &Value,
    reference: &Reference,
    report: &mut impl Write,
) -> Result<()> {
    let designated = designated_passes(receipt)?;
    let memory = nonzero(receipt, "memory_budget_bytes")?;
    let wall_budget = nonzero(receipt, "elapsed_budget_ns")?;
    let mut runs = Vec::new();
    let mut wall = Vec::new();
    let mut prev_end = nonzero(receipt, "designated_unix_seconds")?;
    let mut hardware = None;
    let mut device = None;
    let mut observed_logs = HashSet::new();
    for (index, evidence) in designated.iter().enumerate() {
        let slot = index + 1;
        let mut check = || -> Result<(Run, u64)> {
            let directory = root.join(format!("pass-{slot}"));
            File::open(directory.join("stderr"))?;
            for name in ["gpu-capture", "resource-capture"] {
                let capture = fs::metadata(directory.join(name))?;
                if !capture.is_file() || capture.len() == 0 {
                    return Err(format!("missing raw {name} data").into());
                }
            }
            at_most(
                "previous launch end",
                prev_end,
                number(evidence, "started_unix_seconds")?,
            )?;
            let path = directory.join("stdout.jsonl");
            let log_pin = sha256(&path)?;
            require(
                "captured benchmark stdout SHA-256",
                &evidence["stdout_sha256"],
                json!(log_pin),
            )?;
            if !observed_logs.insert(log_pin) {
                return Err("duplicate benchmark output for designated launches".into());
            }
            let run = reference.check(&read_log(&path)?, true, memory)?;
            let wall = run.telemetry(evidence, slot, memory)?;
            Ok((run, wall))
        };
        let (run, elapsed) = check().map_err(|error| format!("designated pass {slot}: {error}"))?;
        require(
            "host hardware",
            &run.hardware,
            hardware.get_or_insert_with(|| run.hardware.clone()).clone(),
        )?;
        let gpu = text(evidence, "gpu_device")?;
        require("GPU device", &json!(gpu), json!(*device.get_or_insert(gpu)))?;
        prev_end = number(evidence, "ended_unix_seconds")?;
        writeln!(
            report,
            "Metal pass {slot} warm_ns={} manifest_ns={} reads_ns={} packing_ns={} prepare_ns={} wall_ns={elapsed}",
            run.elapsed, run.setup[0], run.setup[1], run.setup[2], run.setup[3]
        )?;
        writeln!(
            report,
            "Metal pass {slot} device_counts={} gpu_active_ns={} peak_memory_bytes={} thermal={} / {}",
            run.counts,
            evidence["gpu_active_ns"],
            evidence["peak_memory_bytes"],
            evidence["thermal_before"],
            evidence["thermal_after"]
        )?;
        runs.push(run.elapsed);
        wall.push(elapsed);
    }
    let (median, worst) = statistics(&runs)?;
    writeln!(
        report,
        "Metal designated passes {PASSES} median_ns={median} worst_ns={worst}"
    )?;
    at_most(
        "cumulative launch elapsed nanoseconds",
        total(wall.into_iter())?,
        wall_budget,
    )?;
    warm_deadline(&runs)
}
