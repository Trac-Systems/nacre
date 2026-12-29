use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    io::{self, Read},
    num::{NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use nacre_bench::{
    GIB, REPLACE_SEED, Result, Shape, TOKEN_SEED, WEIGHT_SEED, block::cases, cold, emit, hex,
    machine, measure, memory_estimate, oracle, profile, replay, safety, scoring, sequences,
    store_fixture, timing,
};
use nacre_model::AttentionShape;
use nacre_scorer::{QuantizedWeights, Scorer, Sequence, cost, jobs::validate_sequences};
use nacre_scorer_cuda::{
    CudaProjector, DeviceCapacity, WarmMixing, warm_body_scratch_bound_with_head,
    warm_kda_scratch_bound, warm_mixing_parameter_bytes, warm_resident_head_rows,
    warm_scratch_bound_with_head, warm_sparse_scratch_bound,
};
use nacre_store::{Hash, Store};
use serde_json::json;

// Scoring admission refuses with `HostBytes / Measurement` unless scoped host
// allocations are measured through Rust's global allocator. Block case trials
// run the checked scored producer inside this process.
#[global_allocator]
static ALLOCATOR: nacre_host::alloc::CountingAllocator = nacre_host::alloc::CountingAllocator;

const HELP: &str =
    "nacre-bench <plan|cold|warm|long|profile|replay|safety|block|storage|header|delay|all> [OPTIONS]
  safety prepare <tiny|launch> <STORE> <INPUT-REVISION>
  safety <full|sampled|concurrent|coverage|decay> <cpu|cuda|metal> <STORE> [--smoke]
  --shape <tiny|launch|10b>     Model shape (default launch)
  --backend <cpu|metal|both|cuda>  Scoring backend (default cpu, CUDA requires warm and --oracle)
  --store <PATH>                Dedicated synthetic store (default directory depends on shape)
  --memory-gib <N>              Override the memory ceiling (CPU/Metal default 48 GB on Unix,
                                host-measured on Windows; CUDA uses device capacity)
  --workers <N|auto>            CPU workers, capped at available cores (default up to 4).
                                CUDA warm streams (default auto from cores, device and memory)
  --sequence-batch <N>          Independent sequences per CPU worker claim (default 1)
  --batch <N>                   Requested vocabulary head batch (default 32)
  --passes <N>                  Warm repeats (default 5)
  --sequences <N>               Warm sequences (default 4000)
  --length <N>                  Warm IDs per sequence, including context (default 251)
  --long-length <N>             IDs in one long context (default profile maximum T)
  --seconds <N>                 Per-pass and long-context cutoff at work boundaries (default none)
  --write-oracle <PATH>         Write completed warm CPU outputs from a release build
  --oracle <PATH>               Require a complete warm pass and compare every output
  --repeat-oracle <N>            Repeat N ordered CPU oracle inputs to fill a CUDA warm pass
  --strict-device               Reject CPU fallbacks in CUDA or Metal warm
                                CUDA uses device KDA and sparse attention. Metal requires --oracle
  --cuda-mixing <upload|resident>  Strict CUDA mixing parameters (default upload)
  --hashes <N>                  Header hashes per RandomX mode (default 128)
  --segments <N>                Delay segments (default from the checkout's order table)
  --steps <N>                   Delay steps per segment (default from the checkout's order table)
  --iterations <N>              Profile repeat count (default 3)
  --stage-counters              Include CPU stage counters in warm and profile, or CUDA host stages
  --corpus <DIRECTORY>          Frozen private archive and definition for block
  --case <PATH>                 Version-1 JSON request and independent result for block
  --fresh-trials <N>            Positive number of fresh block processes
  --help                        Print help

Results are JSON Lines on stdout. See crates/nacre-bench/README.md.";

#[derive(Clone, Copy, PartialEq)]
enum Task {
    Plan,
    Cold,
    Warm,
    Long,
    Profile,
    Replay,
    Storage,
    Header,
    Delay,
    All,
}

#[derive(Clone, Copy, PartialEq)]
enum Backend {
    Cpu,
    Metal,
    Both,
    Cuda,
}

enum OracleMode {
    Write(PathBuf),
    Check(PathBuf),
}

struct Options {
    task: Task,
    backend: Backend,
    shape: Shape,
    shape_name: String,
    store: Option<PathBuf>,
    memory_gib: Option<u64>,
    count: usize,
    length: usize,
    long_length: Option<usize>,
    iterations: usize,
    warm: scoring::WarmOptions,
    oracle: Option<OracleMode>,
    repeat_oracle: Option<usize>,
    strict_device: bool,
    cuda_mixing: WarmMixing,
    cuda_auto_workers: bool,
    hashes: usize,
    delay_segments: Option<u64>,
    delay_steps: Option<u64>,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self> {
        let task = match args
            .next()
            .and_then(|task| task.into_string().ok())
            .as_deref()
        {
            Some("plan") => Task::Plan,
            Some("cold") => Task::Cold,
            Some("warm") => Task::Warm,
            Some("long") => Task::Long,
            Some("profile") => Task::Profile,
            Some("replay") => Task::Replay,
            Some("storage") => Task::Storage,
            Some("header") => Task::Header,
            Some("delay") => Task::Delay,
            Some("all") => Task::All,
            _ => return Err("select a benchmark command; use --help".into()),
        };
        let available = available_workers().unwrap_or(1);
        let mut options = Self {
            task,
            backend: Backend::Cpu,
            shape: Shape::Launch,
            shape_name: "launch".into(),
            store: None,
            memory_gib: None,
            count: 4000,
            length: 251,
            long_length: None,
            iterations: 3,
            oracle: None,
            repeat_oracle: None,
            strict_device: false,
            cuda_mixing: WarmMixing::Upload,
            cuda_auto_workers: false,
            hashes: 128,
            delay_segments: None,
            delay_steps: None,
            warm: scoring::WarmOptions {
                passes: 5,
                batch: 32,
                workers: available.min(4),
                sequence_batch: 1,
                limit: None,
                stage_counters: false,
            },
        };
        let mut requested_workers = None;
        let mut auto_workers = false;
        let mut cuda_mixing_requested = false;
        while let Some(flag) = args.next() {
            let flag = flag.to_str().ok_or("benchmark option must be UTF-8")?;
            if flag == "--stage-counters" {
                options.warm.stage_counters = true;
                continue;
            }
            if flag == "--strict-device" {
                options.strict_device = true;
                continue;
            }
            let value = args
                .next()
                .ok_or_else(|| format!("{flag} requires a value"))?;
            match flag {
                "--store" => {
                    options.store = Some(value.into());
                    continue;
                }
                "--write-oracle" | "--oracle" => {
                    if task != Task::Warm || options.oracle.is_some() {
                        return Err("specify one oracle option with warm".into());
                    }
                    options.oracle = Some(if flag == "--write-oracle" {
                        OracleMode::Write(value.into())
                    } else {
                        OracleMode::Check(value.into())
                    });
                    continue;
                }
                _ => {}
            }
            let value = value
                .to_str()
                .ok_or_else(|| format!("{flag} requires a UTF-8 value"))?;
            match flag {
                "--shape" => {
                    options.shape = match value {
                        "tiny" => Shape::Tiny,
                        "launch" => Shape::Launch,
                        "10b" => Shape::TenB,
                        _ => return Err(format!("unknown shape {value}").into()),
                    };
                    options.shape_name = value.to_owned();
                }
                "--backend" => {
                    options.backend = match value {
                        "cpu" => Backend::Cpu,
                        "metal" => Backend::Metal,
                        "both" => Backend::Both,
                        "cuda" => Backend::Cuda,
                        _ => return Err(format!("unknown backend {value}").into()),
                    }
                }
                "--memory-gib" => options.memory_gib = Some(value.parse()?),
                "--workers" => {
                    auto_workers = value == "auto";
                    requested_workers = if auto_workers {
                        None
                    } else {
                        Some(value.parse::<usize>()?)
                    };
                }
                "--sequence-batch" => options.warm.sequence_batch = value.parse()?,
                "--batch" => options.warm.batch = value.parse()?,
                "--passes" => options.warm.passes = value.parse()?,
                "--sequences" => options.count = value.parse()?,
                "--length" => options.length = value.parse()?,
                "--repeat-oracle" => options.repeat_oracle = Some(value.parse()?),
                "--cuda-mixing" => {
                    options.cuda_mixing = match value {
                        "upload" => WarmMixing::Upload,
                        "resident" => WarmMixing::Resident,
                        _ => return Err(format!("invalid --cuda-mixing value {value}").into()),
                    };
                    cuda_mixing_requested = true;
                }
                "--long-length" => options.long_length = Some(value.parse()?),
                "--seconds" => {
                    let seconds: u64 = value.parse()?;
                    if seconds == 0 {
                        return Err("--seconds must be positive".into());
                    }
                    options.warm.limit = Some(Duration::from_secs(seconds));
                }
                "--iterations" => options.iterations = value.parse()?,
                "--hashes" if task == Task::Header => options.hashes = value.parse()?,
                "--segments" if task == Task::Delay => {
                    options.delay_segments = Some(value.parse()?)
                }
                "--steps" if task == Task::Delay => options.delay_steps = Some(value.parse()?),
                _ => return Err(format!("unknown option {flag}").into()),
            }
        }
        if options.backend == Backend::Cuda {
            options.cuda_auto_workers = requested_workers.is_none();
            options.warm.workers = requested_workers.unwrap_or(available);
            if options.warm.workers == 0 {
                return Err("CUDA --workers must be positive".into());
            }
        } else if auto_workers {
            options.warm.workers = available;
        } else if let Some(workers) = requested_workers {
            options.warm.workers = admitted_workers(workers, available, usize::MAX);
        }
        if options.backend == Backend::Cuda
            && (task != Task::Warm || !matches!(options.oracle, Some(OracleMode::Check(_))))
        {
            return Err("--backend cuda requires warm with --oracle".into());
        }
        if options.strict_device {
            match options.backend {
                Backend::Cuda => {}
                Backend::Metal
                    if task == Task::Warm
                        && matches!(options.oracle, Some(OracleMode::Check(_))) => {}
                Backend::Metal => return Err("strict Metal requires warm with --oracle".into()),
                _ => return Err("--strict-device requires --backend cuda or metal".into()),
            }
        }
        if options.backend != Backend::Cuda && options.repeat_oracle.is_some() {
            return Err("--repeat-oracle requires --backend cuda".into());
        }
        if cuda_mixing_requested {
            if options.backend != Backend::Cuda {
                return Err("--cuda-mixing requires --backend cuda".into());
            }
            if !options.strict_device {
                return Err("--cuda-mixing requires --strict-device".into());
            }
        }
        if options
            .repeat_oracle
            .is_some_and(|count| count == 0 || count > options.count)
        {
            return Err("--repeat-oracle must be between 1 and --sequences".into());
        }
        Ok(options)
    }
}

fn block_options(args: impl Iterator<Item = OsString>) -> Result<cases::Invocation> {
    let mut args = args;
    let mut options = BTreeMap::new();
    while let Some(flag) = args.next() {
        let name = match flag.to_str() {
            Some("--shape") => "--shape",
            Some("--backend") => "--backend",
            Some("--corpus") => "--corpus",
            Some("--case") => "--case",
            Some("--fresh-trials") => "--fresh-trials",
            _ => return Err(format!("unknown block option {flag:?}").into()),
        };
        let value = args
            .next()
            .ok_or_else(|| format!("{name} requires a value"))?;
        if options.insert(name, value).is_some() {
            return Err(format!("specify {name} exactly once").into());
        }
    }
    let shape = options.remove("--shape").unwrap_or_else(|| "launch".into());
    let shape = match shape.to_str() {
        Some("tiny") => Shape::Tiny,
        Some("launch") => Shape::Launch,
        Some("10b") => Shape::TenB,
        _ => return Err(format!("unknown block shape {shape:?}").into()),
    };
    let backend = options.remove("--backend").unwrap_or_else(|| "cpu".into());
    let backend = match backend.to_str() {
        Some("cpu") => "cpu",
        Some("metal") => "metal",
        Some("cuda") => "cuda",
        Some("both") => "both",
        _ => return Err(format!("unknown block backend {backend:?}").into()),
    };
    let mut required = |name| {
        options
            .remove(name)
            .ok_or_else(|| format!("specify {name} exactly once"))
    };
    let corpus = required("--corpus")?.into();
    let case = required("--case")?.into();
    let repetitions = required("--fresh-trials")?;
    let fresh_trials = repetitions
        .to_str()
        .and_then(|value| value.parse::<NonZeroU64>().ok())
        .ok_or("--fresh-trials must be a positive integer")?;
    Ok(cases::Invocation {
        corpus,
        case,
        fresh_trials,
        backend,
        shape,
    })
}

fn available_workers() -> Option<usize> {
    #[cfg(windows)]
    let capacity = nacre_host::available_parallelism();
    #[cfg(not(windows))]
    let capacity = std::thread::available_parallelism();
    capacity.ok().map(usize::from)
}

fn create_fresh_store(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};
        let path = std::path::absolute(path)?;
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        Directory::open(parent)?.create_private_child(&Name::native(name)?)?;
        Ok(())
    }
    #[cfg(not(windows))]
    std::fs::create_dir(path)
}

#[cfg(windows)]
fn reserve_memory(estimated: u64, workers: usize, ceiling: u64) -> Result<nacre_host::Reservation> {
    use nacre_host::{Budget, windows::capacity::memory_headroom};
    let account = Budget::new_with_memory(move || {
        Ok((
            memory_headroom()?,
            nacre_host::available_parallelism()?,
            ceiling,
        ))
    });
    reserve_plan(&account, estimated, workers)
}

#[cfg(windows)]
fn reserve_plan(
    account: &nacre_host::Budget,
    estimated: u64,
    workers: usize,
) -> Result<nacre_host::Reservation> {
    let reservation = account
        .try_reserve_with_status(&nacre_host::Request {
            fixed_bytes: estimated,
            setup_bytes: 0,
            workers: NonZeroUsize::new(workers).ok_or("positive worker count required")?,
            max_buffers: 0,
            bytes_per_buffer: 0,
        })
        .map_err(|error| format!("benchmark capacity measurement failed: {error}"))?;
    let reservation = reservation.map_err(|reason| {
        format!("estimated benchmark demand exceeds measured host capacity: {reason:?}")
    })?;
    if reservation.workers() != workers {
        return Err("benchmark worker capacity changed while planning".into());
    }
    Ok(reservation)
}

fn parse_hash(s: &str) -> Result<Hash> {
    let mut hash = [0; 32];
    let bytes = s.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err("malformed fixture marker".into());
    }
    for (out, pair) in hash.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *out = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(hash)
}

fn read_fixture_marker(input: impl Read) -> Result<Hash> {
    // The marker is 64 hex bytes, optionally followed by LF or CRLF.
    let mut bytes = Vec::new();
    input.take(68).read_to_end(&mut bytes)?;
    if bytes.len() > 66 {
        return Err("malformed fixture marker".into());
    }
    let text = std::str::from_utf8(&bytes)?;
    parse_hash(
        text.strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text),
    )
}

fn validate_plan(options: &Options, long_length: usize, max_context: usize) -> Result<()> {
    if options.warm.batch == 0
        || options.warm.workers == 0
        || options.warm.sequence_batch == 0
        || options.warm.passes == 0
        || !(1..=10_000).contains(&options.iterations)
        || !(2..=max_context).contains(&long_length)
        || !(2..=max_context).contains(&options.length)
        || options.count == 0
        || options.count > nacre_scorer::MAX_JOBS
        || options.count.saturating_mul(options.length) > nacre_scorer::MAX_INPUT_IDS
    {
        return Err("invalid workload size, batch, worker count, passes, or iterations".into());
    }
    Ok(())
}

fn admitted_workers(requested: usize, available: usize, claims: usize) -> usize {
    requested.min(available).min(claims)
}

fn plan_cuda(
    config: &nacre_model::Config,
    options: &mut Options,
    capacity: &DeviceCapacity,
    host_available: Option<u64>,
    benchmark_limit: u64,
) -> Result<serde_json::Value> {
    let (mut input, mut output) = (0, 0);
    for tensor in config.tensor_table()? {
        match tensor.shape.as_slice() {
            [rows, columns] => {
                input = input.max(*columns);
                if !matches!(
                    tensor.name.as_str(),
                    "lm_head.weight" | "embed_tokens.weight"
                ) {
                    output = output.max(*rows);
                }
            }
            [channels, 1, 4] if tensor.name.ends_with("_conv1d.weight") => {
                input = input.max(*channels);
                output = output.max(*channels);
            }
            _ => {}
        }
    }
    let batch = options.warm.batch;
    let group = (nacre_scorer::forward::SHARED_CONTEXT_IDS / options.length).max(1);
    let available = capacity.available_bytes(host_available);
    if options.cuda_auto_workers {
        options.warm.workers = options.warm.workers.min(capacity.multiprocessors.max(1));
    }
    let pinned_by_worker = if options.strict_device {
        nacre_scorer_cuda::warm_head_pinned_bytes() as u128
    } else {
        0
    };
    let mixing_bytes = if options.cuda_mixing == WarmMixing::Resident {
        warm_mixing_parameter_bytes(config)
    } else {
        0
    };
    loop {
        let workers = options.warm.workers;
        let sequences = options.count.div_ceil(workers).min(group);
        let recurrent = config.layers.iter().filter_map(|layer| match layer.shape {
            AttentionShape::Linear { b, c } if !layer.bypass => Some((b, c)),
            _ => None,
        });
        let sparse = config.layers.iter().filter_map(|layer| match layer.shape {
            AttentionShape::Sparse { a, u, w, i, .. } if !layer.bypass => Some((a, u, w, i)),
            _ => None,
        });
        let resident_head = if options.strict_device {
            warm_resident_head_rows(batch, sequences)
        } else {
            0
        };
        let common = warm_scratch_bound_with_head(batch, resident_head, input, output);
        let strict_body = if options.strict_device {
            warm_body_scratch_bound_with_head(batch, resident_head, input, output)
                + warm_kda_scratch_bound(batch, sequences, recurrent)
                + warm_sparse_scratch_bound(batch, sequences, options.length - 1, sparse)
        } else {
            0
        };
        let scratch = (common + strict_body) * workers as u128;
        let pinned = pinned_by_worker * workers as u128;
        let mut memory = memory_estimate(
            config,
            options.length,
            (workers * sequences).min(options.count),
            true,
            false,
        )?;
        let bytes = |key| {
            memory[key]
                .as_u64()
                .map(u128::from)
                .ok_or("CUDA memory estimate")
        };
        let device = bytes("packed_allowance_bytes")? + scratch + mixing_bytes;
        let scoring = bytes("scoring_allowance_bytes")? + scratch + pinned + 2 * mixing_bytes;
        let peak = bytes("peak_estimate_bytes")?.max(scoring);
        let fits_device = device <= u128::from(available);
        let peak_limit = if capacity.integrated {
            benchmark_limit.min(available)
        } else {
            benchmark_limit
        };
        let fits_benchmark = (options.memory_gib.is_none() && !capacity.integrated)
            || peak <= u128::from(peak_limit);
        if options.cuda_auto_workers && workers > 1 && (!fits_device || !fits_benchmark) {
            options.warm.workers -= 1;
            continue;
        }
        if !fits_device {
            return Err(format!(
                "CUDA warm needs an estimated {device} device bytes for {workers} workers, with {available} available"
            ).into());
        }
        if !fits_benchmark {
            return Err(format!(
                "CUDA warm needs an estimated {peak} peak bytes for {workers} workers, with an allowance of {peak_limit}"
            ).into());
        }
        memory["cuda_streams"] = json!(workers * (1 + usize::from(options.strict_device)));
        memory["cuda_resident_mixing_bytes"] = json!(u64::try_from(mixing_bytes)?);
        memory["cuda_pinned_allowance_bytes"] = json!(u64::try_from(pinned)?);
        memory["cuda_multiprocessors"] = json!(capacity.multiprocessors);
        memory["cuda_integrated"] = json!(capacity.integrated);
        memory["cuda_host_available_bytes"] = json!(host_available);
        memory["cuda_available_bytes"] = json!(available);
        memory["cuda_free_bytes"] = json!(capacity.free_bytes);
        memory["cuda_total_bytes"] = json!(capacity.total_bytes);
        memory["cuda_device_scratch_allowance_bytes"] = json!(u64::try_from(scratch)?);
        memory["cuda_device_estimate_bytes"] = json!(u64::try_from(device)?);
        memory["scoring_allowance_bytes"] = json!(u64::try_from(scoring)?);
        memory["peak_estimate_bytes"] = json!(u64::try_from(peak)?);
        return Ok(memory);
    }
}

fn run(mut options: Options) -> Result<()> {
    let requested_memory_limit = options
        .memory_gib
        .map(|gib| {
            gib.checked_mul(GIB as u64)
                .ok_or("memory limit in bytes overflows u64")
        })
        .transpose()?;
    #[cfg(windows)]
    let default_memory_limit = None;
    #[cfg(not(windows))]
    let default_memory_limit = Some(48_000_000_000);
    let mut memory_limit = requested_memory_limit.or(default_memory_limit);
    if options.task == Task::Header {
        if memory_limit.is_some_and(|bytes| u128::from(bytes) < 4 * GIB) {
            return Err("header timing requires a memory allowance of at least 4 GiB".into());
        }
        emit(
            &json!({"stage": "header_plan", "machine": machine(), "memory_limit_bytes": memory_limit}),
        )?;
        let workers = NonZeroUsize::new(options.warm.workers)
            .ok_or("positive dataset worker count required")?;
        #[cfg(windows)]
        let _reservation = reserve_memory(
            4 * GIB as u64,
            workers.get(),
            memory_limit.unwrap_or(u64::MAX),
        )?;
        return timing::headers(options.hashes, workers);
    }
    if options.task == Task::Delay {
        emit(&json!({"stage": "delay_plan", "machine": machine()}))?;
        return timing::delay(options.delay_segments, options.delay_steps);
    }
    if matches!(options.oracle, Some(OracleMode::Write(_)))
        && (cfg!(debug_assertions) || options.backend != Backend::Cpu)
    {
        return Err("--write-oracle requires a release build with --backend cpu".into());
    }
    let config = options.shape.config();
    let long_length = options.long_length.unwrap_or(config.t);
    let warm = matches!(options.task, Task::Warm | Task::All);
    let long = matches!(options.task, Task::Long | Task::All);
    let fresh = options.task == Task::Storage;
    let edit = matches!(options.task, Task::Replay | Task::Storage | Task::All);
    validate_plan(&options, long_length, config.t)?;
    options.warm.sequence_batch = options.warm.sequence_batch.min(options.count);
    let cuda = options.backend == Backend::Cuda;
    let claims = if cuda {
        options.count
    } else {
        options.count.div_ceil(options.warm.sequence_batch)
    };
    options.warm.workers = admitted_workers(options.warm.workers, usize::MAX, claims);
    let stats = nacre_store::Manifest::layout_stats(&config)?;
    let warm_work = cost::WorkCost::new(&config)?.prefix(options.length)? * options.count as u128;
    let metal = matches!(options.backend, Backend::Metal | Backend::Both);
    let with_plan = options.task == Task::Plan;
    #[cfg(windows)]
    let host_limit = nacre_host::available_memory().ok();
    #[cfg(not(windows))]
    let host_limit: Option<u64> = None;
    let warm_memory = if cuda {
        let capacity = CudaProjector::device_capacity(0)?;
        let host_available = match std::env::var_os("NACRE_BENCH_HOST_AVAILABLE_BYTES") {
            Some(bytes) => Some(
                bytes
                    .to_str()
                    .ok_or("invalid host available memory")?
                    .parse::<u64>()?,
            ),
            None => host_limit,
        };
        let available = capacity.available_bytes(host_available);
        memory_limit = Some(match requested_memory_limit {
            Some(limit) if capacity.integrated => limit.min(available),
            Some(limit) => limit,
            None => available,
        });
        plan_cuda(
            &config,
            &mut options,
            &capacity,
            host_available,
            memory_limit.expect("CUDA capacity supplies a limit"),
        )?
    } else {
        memory_estimate(
            &config,
            options.length,
            (options.warm.workers * options.warm.sequence_batch).min(options.count),
            metal,
            edit || with_plan,
        )?
    };
    let long_memory = memory_estimate(&config, long_length, 1, metal, false)?;
    let memory = match (warm || edit || with_plan, long || with_plan) {
        (true, true) => [Some(&warm_memory), Some(&long_memory)],
        (true, false) => [Some(&warm_memory), None],
        (false, true) => [None, Some(&long_memory)],
        (false, false) => [None, None],
    };
    let cold_memory = warm_memory["cold_allowance_bytes"]
        .as_u64()
        .map(u128::from)
        .ok_or("cold estimate")?;
    let estimated = memory
        .into_iter()
        .flatten()
        .map(|m| m["peak_estimate_bytes"].as_u64().map(u128::from))
        .try_fold(cold_memory, |peak, estimate| {
            estimate.map(|n| n.max(peak)).ok_or("memory estimate")
        })?;
    let fits_host = host_limit.map(|bytes| estimated <= u128::from(bytes));
    let worker_capacity = available_workers();
    // CUDA already checked its device and peak allowances in plan_cuda.
    let fits_memory = if cuda {
        Some(true)
    } else {
        memory_limit.map(|limit| estimated <= u128::from(limit))
    };
    emit(
        &json!({"stage": "plan", "shape": options.shape_name, "machine": machine(), "arch": env::consts::ARCH,
        "parameter_count": stats.parameters, "chunk_references": stats.chunk_references,
        "manifest_bytes": stats.encoded_bytes, "packed_bytes_expected": cost::packed_bytes(&config)?,
        "warm_raw_work_excluding_load": warm_work, "estimated_peak_bytes": estimated, "memory_limit_bytes": memory_limit,
        "fits_memory_limit": fits_memory, "host_memory_available_bytes": host_limit, "fits_host_memory": fits_host,
        "worker_capacity": worker_capacity, "warm_memory": warm_memory, "long_memory": long_memory,
        "weight_seed": WEIGHT_SEED.to_string(), "token_seed": TOKEN_SEED.to_string(), "replace_seed": REPLACE_SEED.to_string(),
        "sequences": options.count, "length": options.length, "long_length": long_length,
        "batch": options.warm.batch, "workers_cpu": options.warm.workers, "sequences_per_claim": options.warm.sequence_batch, "passes": options.warm.passes,
        "cutoff_seconds": options.warm.limit.map(|limit| limit.as_secs())}),
    )?;
    if with_plan {
        return Ok(());
    }
    if fits_memory == Some(false) {
        return Err(
            "estimated benchmark peak exceeds the memory ceiling; stopped before allocating weights"
                .into(),
        );
    }
    #[cfg(windows)]
    let _reservation = reserve_memory(
        u64::try_from(estimated)?,
        if warm && !cuda {
            options.warm.workers
        } else {
            1
        },
        requested_memory_limit.unwrap_or(u64::MAX),
    )?;
    let path = if fresh {
        let path = options
            .store
            .ok_or("storage requires a new --store directory")?;
        create_fresh_store(&path).map_err(|error| {
            format!(
                "cannot create fresh benchmark store {}: {error}",
                path.display()
            )
        })?;
        path
    } else {
        options
            .store
            .unwrap_or_else(|| PathBuf::from(format!(".local/bench-{}", options.shape_name)))
    };
    let marker = path.join(format!("synthetic-v1-{}.id", options.shape_name));
    let store = Store::open(&path)?;
    if edit {
        emit(
            &json!({"stage": "storage_capacity", "available_bytes": nacre_store::available_disk_bytes(&path)?}),
        )?;
    }
    let read_marker = || -> Result<Hash> { read_fixture_marker(oracle::open_reference(&marker)?) };
    let id = match read_marker() {
        Ok(id) => id,
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) =>
        {
            let (id, _) = measure("synthetic_fixture", || {
                let manifest = store_fixture(&store, config.clone())?;
                let id = manifest.model_hash();
                Ok((
                    id,
                    json!({"model": hex(&id), "canonical_bytes": manifest.stats().parameters * 4}),
                ))
            })?;
            let bytes = format!("{}\n", hex(&id));
            if let Err(error) =
                oracle::write_reference(&marker, bytes.as_bytes(), bytes.len() as u64, false)
            {
                let exists = error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::AlreadyExists);
                if !exists || read_marker()? != id {
                    return Err(error);
                }
            }
            id
        }
        Err(error) => return Err(error),
    };
    if store.read_manifest(id)?.config() != &config {
        return Err("fixture marker is for a different configuration".into());
    }
    let (manifest, packed) = cold(&store, id, options.shape)?;
    if matches!(options.task, Task::All | Task::Profile) {
        profile::run(&packed, options.iterations)?;
    }
    if options.task == Task::Profile {
        return profile::warm_sequence(
            &Scorer::from_quantized(packed),
            options.warm.stage_counters,
        );
    }
    if edit {
        replay::run(&store, &manifest, options.shape, &packed, fresh)?;
    }
    if long {
        profile::indexing(&config, long_length)?;
    }
    if !warm && !long {
        return Ok(());
    }

    let mut inputs = if warm {
        sequences(
            options.repeat_oracle.unwrap_or(options.count),
            options.length,
        )
    } else {
        Vec::new()
    };
    if warm {
        validate_sequences(&inputs)?;
    }
    let context = long.then(|| sequences(1, long_length).remove(0));
    let oracle_key = options
        .oracle
        .as_ref()
        .map(|_| oracle::Key::new(&manifest, &packed, &inputs))
        .transpose()?;
    let mut warm_reference = match &options.oracle {
        Some(OracleMode::Write(_)) => scoring::WarmReference::Capture,
        Some(OracleMode::Check(path)) => {
            let outputs = oracle_key.as_ref().expect("oracle key").read(path)?;
            if options.repeat_oracle.is_some() {
                inputs = inputs.iter().cycle().take(options.count).cloned().collect();
                scoring::WarmReference::RepeatedOracle(outputs)
            } else {
                scoring::WarmReference::Oracle(outputs)
            }
        }
        None => scoring::WarmReference::Losses(vec![None; inputs.len()]),
    };
    let mut long_reference = Vec::new();
    let mut packed = Some(packed);
    if cuda {
        let packed = packed.take().expect("prepared CUDA snapshot");
        let (projectors, _) = measure("cuda_prepare", || {
            let (projectors, preparation) = CudaProjector::for_warm_workers_with_mixing(
                &packed,
                0,
                options.warm.workers,
                options.strict_device,
                options.warm.stage_counters,
                options.cuda_mixing,
            )?;
            let mixing = projectors[0].warm_mixing();
            Ok((
                projectors,
                json!({
                    "model": hex(&id),
                    "backend": "cuda",
                    "ordinal": 0,
                    "workers": options.warm.workers,
                    "cuda_streams": options.warm.workers * (1 + usize::from(options.strict_device)),
                    "cuda_mixing": mixing.as_str(),
                    "shared_device_bytes": preparation.shared_device_bytes,
                    "host_to_device_bytes": preparation.transfers.upload_bytes,
                    "device_to_host_bytes": preparation.transfers.download_bytes,
                }),
            ))
        })?;
        let packed = Arc::new(packed);
        let scorers: Vec<_> = projectors
            .into_iter()
            .map(|projector| Scorer::with_shared_quantized(packed.clone(), projector))
            .collect();
        scoring::warm_cuda(
            &scorers,
            &inputs,
            &options.warm,
            &mut warm_reference,
            options.strict_device,
        )?;
    }
    if matches!(options.backend, Backend::Cpu | Backend::Both) {
        let scorer = Scorer::from_quantized(packed.take().expect("prepared CPU snapshot"));
        if warm {
            scoring::warm_cpu(&scorer, &inputs, &options.warm, &mut warm_reference)?;
        }
        if let Some(context) = &context {
            scoring::long(
                "cpu",
                &scorer,
                context,
                options.warm.batch,
                options.warm.limit,
                &mut long_reference,
            )?;
        }
    }
    if metal {
        let packed = match packed {
            Some(packed) => packed,
            None => {
                measure("metal_snapshot_reload_and_pack", || {
                    let packed = QuantizedWeights::from_store(&store, &manifest)?;
                    Ok((
                        packed,
                        json!({"model": hex(&id), "weight_bytes": stats.parameters * 4}),
                    ))
                })?
                .0
            }
        };
        run_metal(
            packed,
            &inputs,
            context.as_ref(),
            &options.warm,
            options.strict_device,
            &mut warm_reference,
            &mut long_reference,
        )?;
    }
    if let Some(OracleMode::Write(path)) = options.oracle {
        let scoring::WarmReference::Oracle(outputs) = warm_reference else {
            return Err("CPU oracle capture did not complete".into());
        };
        oracle_key.expect("oracle key").write(&path, &outputs)?;
        emit(
            &json!({"stage": "oracle_written", "path": path.display().to_string(), "sequences": outputs.len(), "model": hex(&id)}),
        )?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_metal(
    packed: QuantizedWeights,
    inputs: &[Sequence],
    context: Option<&Sequence>,
    options: &scoring::WarmOptions,
    strict: bool,
    warm_reference: &mut scoring::WarmReference,
    long_reference: &mut Vec<u64>,
) -> Result<()> {
    let mut setup = nacre_scorer_metal::WarmStats::default();
    let (projector, _) = measure("metal_prepare", || {
        let projector =
            nacre_scorer_metal::MetalProjector::new_for_warm(&packed, strict, &mut setup);
        let mut record = json!({
            "model": hex(&packed.model_hash()), "backend": "metal",
            "strict_device": strict, "device_ready": projector.is_ok(),
            "device_counts": scoring::metal_counts(setup),
        });
        let projector = projector
            .map_err(nacre_bench::Error::from)
            .and_then(|projector| {
                if strict && setup.has_fallback() {
                    return Err("strict Metal setup has a failed device call".into());
                }
                Ok(projector)
            });
        match projector {
            Ok(projector) => Ok((projector, record)),
            Err(error) => {
                record["stage"] = json!("metal_prepare_error");
                record["error"] = json!(error.to_string());
                record["device_qualified"] = json!(false);
                emit(&record)?;
                Err(error)
            }
        }
    })?;
    let scorer = Scorer::with_quantized(packed, projector);
    if !inputs.is_empty() {
        scoring::warm_serial(&scorer, inputs, options, warm_reference, strict, setup)?;
    }
    if let Some(context) = context {
        scoring::long(
            "metal",
            &scorer,
            context,
            options.batch,
            options.limit,
            long_reference,
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn run_metal(
    _: QuantizedWeights,
    _: &[Sequence],
    _: Option<&Sequence>,
    _: &scoring::WarmOptions,
    _: bool,
    _: &mut scoring::WarmReference,
    _: &mut Vec<u64>,
) -> Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Metal is only available on macOS",
    )
    .into())
}

fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    if let Err(error) = nacre_host::windows::security::own_new_objects() {
        eprintln!("nacre-bench: could not set the process default owner: {error}");
        return std::process::ExitCode::FAILURE;
    }
    let mut args = env::args_os().skip(1).peekable();
    if args
        .peek()
        .is_none_or(|arg| matches!(arg.to_str(), Some("--help" | "-h" | "help")))
    {
        println!("{HELP}");
        return std::process::ExitCode::SUCCESS;
    }
    let result = if args.peek().is_some_and(|command| command == "block") {
        args.next();
        match block_options(args) {
            Ok(options) => options.run(),
            Err(error) => emit(&json!({
                "stage": "block_trial_setup",
                "status": "invalid_options",
                "failure": {"code": "invalid_options", "detail": error.to_string()},
                "fresh_trials": null,
                "unstarted_trials": null,
            }))
            .and(Err(error)),
        }
    } else if args.peek().is_some_and(|command| command == "safety") {
        args.next();
        safety::measurement::command(args)
    } else {
        Options::parse(args).and_then(run)
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nacre-bench: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &str) -> Result<Options> {
        Options::parse(args.split_whitespace().map(OsString::from))
    }

    #[test]
    fn marker_width_and_existing_line_endings() -> Result<()> {
        for (width, expected) in [(63, false), (64, true), (65, false)] {
            let marker = "a".repeat(width);
            let observed = read_fixture_marker(marker.as_bytes()).is_ok();
            println!("marker {width} hex bytes: expected accepted={expected}, observed {observed}");
            assert_eq!(observed, expected);
        }
        let hex = "ab".repeat(32);
        for end in ["\n", "\r\n"] {
            assert_eq!(
                read_fixture_marker(format!("{hex}{end}").as_bytes())?,
                [0xab; 32]
            );
        }
        assert!(read_fixture_marker(format!("{hex}\r\n ").as_bytes()).is_err());
        assert!(read_fixture_marker(format!("+a{}", &hex[2..]).as_bytes()).is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn win_plan_memory_and_worker_admission_boundaries() -> Result<()> {
        use nacre_host::{Budget, windows::capacity::MemoryBytes};
        use std::sync::{Arc, Mutex};

        let live = Arc::new(Mutex::new((
            MemoryBytes::default(),
            NonZeroUsize::new(4).unwrap(),
            20,
        )));
        let samples = Arc::clone(&live);
        let account = Budget::new_with_memory(move || Ok(*samples.lock().unwrap()));
        for dimension in 0..4 {
            for demand in [5, 10] {
                let update = |supply| {
                    let mut sample = live.lock().unwrap();
                    sample.0 = MemoryBytes {
                        physical: 20,
                        commit: 20,
                        address_space: 20,
                    };
                    sample.2 = 20;
                    match dimension {
                        0 => sample.0.physical = supply,
                        1 => sample.0.commit = supply,
                        2 => sample.0.address_space = supply,
                        _ => sample.2 = supply,
                    }
                };
                update(20);
                let prior = (demand == 10)
                    .then(|| reserve_plan(&account, 5, 1))
                    .transpose()?;
                for (supply, expected) in [(demand - 1, false), (demand, true), (demand + 1, true)]
                {
                    update(supply);
                    let observed = reserve_plan(&account, 5, 1).is_ok();
                    println!(
                        "memory dimension {dimension}: {supply} bytes against {demand}, expected granted={expected}, observed {observed}"
                    );
                    assert_eq!(observed, expected);
                }
                drop(prior);
            }
        }
        for (slots, expected) in [(1, false), (2, true), (3, true)] {
            live.lock().unwrap().1 = NonZeroUsize::new(slots).unwrap();
            let observed = reserve_plan(&account, 5, 2).is_ok();
            println!(
                "worker slots {slots}: 2 requested, expected granted={expected}, observed {observed}"
            );
            assert_eq!(observed, expected);
        }
        Ok(())
    }

    #[test]
    fn plan_input_and_worker_boundaries() -> Result<()> {
        let mut options = parse("plan --shape tiny --sequences 3 --length 2 --long-length 2")?;
        let max = options.shape.config().t;
        let check = |label: &str,
                     values: [usize; 3],
                     expected: [bool; 3],
                     test: &mut dyn FnMut(usize) -> bool| {
            for (value, accepted) in values.into_iter().zip(expected) {
                let observed = test(value);
                println!("{label}: {value} expected accepted={accepted}, observed {observed}");
                assert_eq!(observed, accepted, "{label} {value}");
            }
        };
        check(
            "sequence count minimum",
            [0, 1, 2],
            [false, true, true],
            &mut |count| {
                options.count = count;
                validate_plan(&options, 2, max).is_ok()
            },
        );
        let count = nacre_scorer::MAX_JOBS;
        check(
            "sequence count maximum",
            [count - 1, count, count + 1],
            [true, true, false],
            &mut |count| {
                options.count = count;
                validate_plan(&options, 2, max).is_ok()
            },
        );
        options.count = 1;
        for (values, expected) in [
            ([1, 2, 3], [false, true, true]),
            ([max - 1, max, max + 1], [true, true, false]),
        ] {
            check(
                "warm sequence length IDs",
                values,
                expected,
                &mut |length| {
                    options.length = length;
                    validate_plan(&options, 2, max).is_ok()
                },
            );
            options.length = 2;
            check("long context length IDs", values, expected, &mut |length| {
                validate_plan(&options, length, max).is_ok()
            });
        }
        // 64 IDs per sequence reaches the aggregate ID limit at MAX_JOBS.
        // Keep count slack by using 128 IDs and vary only the count.
        options.length = 128;
        let count = nacre_scorer::MAX_INPUT_IDS / options.length;
        check(
            "aggregate IDs (128 per sequence)",
            [count - 1, count, count + 1],
            [true, true, false],
            &mut |count| {
                options.count = count;
                validate_plan(&options, 2, max).is_ok()
            },
        );
        options.length = 2;
        options.count = 1;
        for (flag, values, expected) in [
            ("--workers", [0, 1, 2], [false, true, true]),
            ("--batch", [0, 1, 2], [false, true, true]),
            ("--sequence-batch", [0, 1, 2], [false, true, true]),
            ("--passes", [0, 1, 2], [false, true, true]),
            ("--iterations", [0, 1, 2], [false, true, true]),
            ("--iterations", [9999, 10_000, 10_001], [true, true, false]),
            ("--seconds", [0, 1, 2], [false, true, true]),
        ] {
            check(flag, values, expected, &mut |value| {
                parse(&format!("plan --shape tiny --length 2 {flag} {value}"))
                    .and_then(|options| validate_plan(&options, 2, max))
                    .is_ok()
            });
        }
        for cap in [1, 2, 64, 65] {
            for (request, expected) in [(cap - 1, cap - 1), (cap, cap), (cap + 1, cap)] {
                for (supply, claims) in [(cap, usize::MAX), (usize::MAX, cap)] {
                    let observed = admitted_workers(request, supply, claims);
                    println!(
                        "workers: request {request}, slots {supply}, claims {claims}, expected {expected}, observed {observed}"
                    );
                    assert_eq!(observed, expected);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn pilot_device_metal_options() -> Result<()> {
        let options = parse("warm --backend metal --strict-device --oracle cpu.oracle")?;
        assert!(options.backend == Backend::Metal);
        assert!(options.strict_device);
        assert!(
            matches!(options.oracle, Some(OracleMode::Check(path)) if path == std::path::Path::new("cpu.oracle"))
        );
        assert_eq!(
            parse("warm --backend metal --strict-device --oracle cpu.oracle --repeat-oracle 1")
                .err()
                .expect("CUDA-only repeat option")
                .to_string(),
            "--repeat-oracle requires --backend cuda",
        );
        for invalid in [
            "warm --backend metal --strict-device",
            "warm --backend metal --strict-device --write-oracle cpu.oracle",
            "warm --backend metal --strict-device --oracle cpu.oracle --cuda-mixing resident",
            "long --backend metal --strict-device",
            "warm --backend both --strict-device --oracle cpu.oracle",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
        assert!(!parse("warm --backend metal")?.strict_device);
        Ok(())
    }

    #[test]
    fn cuda_warm_options() -> Result<()> {
        let options = parse(
            "warm --strict-device --backend cuda --oracle cpu.oracle --sequences 256 --repeat-oracle 16",
        )?;
        assert!(options.backend == Backend::Cuda);
        assert!(options.strict_device);
        assert_eq!(options.warm.workers, available_workers().unwrap_or(1));
        assert!(options.cuda_auto_workers);
        assert_eq!(options.repeat_oracle, Some(16));
        assert_eq!(options.count, 256);
        assert_eq!(options.cuda_mixing, WarmMixing::Upload);
        let variant = parse(
            "warm --strict-device --backend cuda --oracle cpu.oracle --cuda-mixing resident",
        )?;
        assert_eq!(variant.cuda_mixing, WarmMixing::Resident);
        assert!(
            matches!(options.oracle, Some(OracleMode::Check(path)) if path == std::path::Path::new("cpu.oracle"))
        );
        assert!(!parse("warm --backend cuda --oracle cpu.oracle")?.strict_device);
        assert_eq!(
            parse("warm --workers 16 --backend cuda --oracle cpu.oracle")?
                .warm
                .workers,
            16
        );
        assert_eq!(
            parse("warm --backend cuda --workers auto --oracle cpu.oracle")?
                .warm
                .workers,
            available_workers().unwrap_or(1)
        );
        assert_eq!(
            parse("warm --backend cuda --workers 17 --oracle cpu.oracle")?
                .warm
                .workers,
            17
        );
        for invalid in [
            "warm --backend cuda --workers 0 --oracle cpu.oracle",
            "warm --backend cuda",
            "warm --backend cuda --write-oracle cpu.oracle",
            "long --backend cuda",
            "warm --strict-device",
            "warm --backend metal --strict-device",
            "warm --oracle cpu.oracle --repeat-oracle 1",
            "warm --backend cuda --oracle cpu.oracle --repeat-oracle 0",
            "warm --backend cuda --oracle cpu.oracle --sequences 1 --repeat-oracle 2",
            "warm --backend cuda --oracle cpu.oracle --cuda-mixing resident",
            "warm --strict-device --backend cuda --oracle cpu.oracle --cuda-mixing other",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
        Ok(())
    }

    #[test]
    fn cuda_auto_workers_fit_device_capacity() -> Result<()> {
        let mut options =
            parse("warm --strict-device --backend cuda --oracle cpu.oracle --sequences 256")?;
        let config = options.shape.config();
        options.warm.workers = 32;
        let mut capacity = DeviceCapacity {
            free_bytes: usize::try_from(80 * GIB)?,
            total_bytes: usize::try_from(96 * GIB)?,
            multiprocessors: 24,
            integrated: false,
        };
        let memory = plan_cuda(&config, &mut options, &capacity, None, u64::MAX)?;
        assert_eq!(options.warm.workers, 24);
        capacity.free_bytes =
            usize::try_from(memory["cuda_device_estimate_bytes"].as_u64().unwrap() / 2)?;
        let memory = plan_cuda(&config, &mut options, &capacity, None, u64::MAX)?;
        assert!((1..24).contains(&options.warm.workers));
        assert!(
            memory["cuda_device_estimate_bytes"].as_u64().unwrap() <= capacity.free_bytes as u64
        );
        Ok(())
    }
    #[test]
    fn cuda_allowance_boundaries_for_integrated_and_discrete_devices() -> Result<()> {
        let options = || {
            parse(
                "warm --strict-device --backend cuda --oracle cpu.oracle --sequences 256 --workers 8 --batch 256",
            )
        };
        let config = options()?.shape.config();
        let mut capacity = DeviceCapacity {
            free_bytes: usize::try_from(80 * GIB)?,
            total_bytes: usize::try_from(96 * GIB)?,
            multiprocessors: 24,
            integrated: false,
        };
        let estimates = plan_cuda(&config, &mut options()?, &capacity, None, u64::MAX)?;
        let device = estimates["cuda_device_estimate_bytes"].as_u64().unwrap();
        let peak = estimates["peak_estimate_bytes"].as_u64().unwrap();
        assert!(peak > device);
        for (reading, fits) in [(device - 1, false), (device, true), (device + 1, true)] {
            capacity.free_bytes = usize::try_from(reading)?;
            let result = plan_cuda(&config, &mut options()?, &capacity, Some(peak), u64::MAX);
            assert_eq!(result.is_ok(), fits, "discrete device reading {reading}");
        }

        capacity.integrated = true;
        capacity.free_bytes = usize::try_from(device - 1)?;
        for (reading, fits) in [(peak - 1, false), (peak, true), (peak + 1, true)] {
            let result = plan_cuda(&config, &mut options()?, &capacity, Some(reading), u64::MAX);
            assert_eq!(result.is_ok(), fits, "integrated host reading {reading}");
            if let Ok(actual) = result {
                assert_eq!(actual["peak_estimate_bytes"], peak);
                assert_eq!(actual["cuda_device_estimate_bytes"], device);
                assert_eq!(actual["cuda_available_bytes"], reading);
            }
        }
        capacity.free_bytes = usize::try_from(peak)?;
        assert!(
            plan_cuda(
                &config,
                &mut options()?,
                &capacity,
                Some(peak - 1),
                u64::MAX
            )
            .is_ok()
        );
        Ok(())
    }
}
