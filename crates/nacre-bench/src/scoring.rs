use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    thread,
    time::{Duration, Instant},
};

use nacre_model::Config;
use nacre_scorer::{
    GroupProjector, Projector, ScoredLoss, Scorer, Sequence, V, forward::StageCounters,
    jobs::token_loss,
};
use nacre_scorer_cuda::{CudaProjector, HOST_STAGES, StageStats, WarmMixing, WarmStats};
#[cfg(target_os = "macos")]
use nacre_scorer_metal::{MetalProjector, WarmStats as MetalStats};
use serde_json::{Value, json};

use crate::{Result, Shape, digest, emit, machine, measure, oracle, resident_bytes};

pub mod backend;

pub const GATE_TARGETS: usize = 1_000_000;
pub const GATE_SECONDS: f64 = 120.0;
const GATE_PASSES: usize = 5;

pub struct WarmOptions {
    pub passes: usize,
    pub batch: usize,
    pub workers: usize,
    pub sequence_batch: usize,
    pub limit: Option<Duration>,
    pub stage_counters: bool,
}

pub enum WarmReference {
    Losses(Vec<Option<u64>>),
    Capture,
    Oracle(Vec<oracle::Output>),
    RepeatedOracle(Vec<oracle::Output>),
}

impl WarmReference {
    fn check(
        &mut self,
        backend: &str,
        pass: usize,
        expected_count: usize,
        output: &[(usize, ScoredLoss)],
    ) -> Result<usize> {
        if let Self::Losses(losses) = self {
            let mut compared = 0;
            for &(index, scored) in output {
                match &mut losses[index] {
                    Some(expected) if *expected != scored.loss => {
                        return Err(format!(
                            "{backend} pass {pass} disagrees at sequence {index}: {} vs {expected}",
                            scored.loss
                        )
                        .into());
                    }
                    Some(_) => compared += 1,
                    slot => *slot = Some(scored.loss),
                }
            }
            return Ok(compared);
        }
        if output.len() != expected_count {
            return Err(format!(
                "{backend} pass {pass} is incomplete: {} of {expected_count} sequences",
                output.len()
            )
            .into());
        }
        if let Some((index, _)) = output
            .iter()
            .enumerate()
            .find(|&(index, (actual, _))| index != *actual)
        {
            return Err(format!(
                "{backend} pass {pass} has a missing or duplicate sequence at {index}"
            )
            .into());
        }
        let expected = match self {
            Self::Oracle(expected) if expected.len() == expected_count => Some(expected),
            Self::RepeatedOracle(expected) if (1..=expected_count).contains(&expected.len()) => {
                Some(expected)
            }
            Self::Capture => None,
            _ => return Err("invalid CPU oracle output count".into()),
        };
        if let Some(expected) = expected {
            for (&(index, scored), expected) in output.iter().zip(expected.iter().cycle()) {
                let actual = oracle::output(scored);
                if actual != *expected {
                    return Err(format!("{backend} pass {pass} disagrees with the oracle at sequence {index}: {actual:?} vs {expected:?}").into());
                }
            }
            return Ok(expected_count);
        }
        *self = Self::Oracle(
            output
                .iter()
                .map(|&(_, scored)| oracle::output(scored))
                .collect(),
        );
        Ok(0)
    }
}

#[derive(Default)]
struct Pass {
    scores: Vec<(usize, ScoredLoss)>,
    counters: Option<StageCounters>,
    worker_elapsed: Duration,
    device: Option<CudaPass>,
    #[cfg(target_os = "macos")]
    metal: Option<MetalPass>,
}

struct CudaPass {
    stats: WarmStats,
    strict: bool,
    mixing: WarmMixing,
    scratch_by_worker: Vec<usize>,
}

impl Pass {
    fn score(
        &mut self,
        scorer: &Scorer<impl Projector>,
        inputs: &[Sequence],
        first: usize,
        options: &WarmOptions,
    ) -> Result<()> {
        let scored = if options.stage_counters {
            let (scored, counters) = scorer.score_prefill_profiled(inputs, options.batch)?;
            self.merge_counters(counters);
            scored
        } else {
            scorer.score_prefill(inputs, options.batch)?
        };
        self.record_scores(first, scored);
        Ok(())
    }

    fn record_scores(&mut self, first: usize, scored: Vec<ScoredLoss>) {
        self.scores.extend(
            scored
                .into_iter()
                .enumerate()
                .map(|(offset, item)| (first + offset, item)),
        );
    }

    fn merge_counters(&mut self, counters: StageCounters) {
        let Some(total) = &mut self.counters else {
            self.counters = Some(counters);
            return;
        };
        for (total, layer) in total.layers.iter_mut().zip(counters.layers) {
            total.mixing += layer.mixing;
            total.attention += layer.attention;
            total.feed_forward += layer.feed_forward;
            for (slot, count) in layer.routes {
                *total.routes.entry(slot).or_default() += count;
            }
        }
        total.head += counters.head;
        total.loss += counters.loss;
        total.fallbacks.embeddings += counters.fallbacks.embeddings;
        total.fallbacks.projections += counters.fallbacks.projections;
        total.fallbacks.batches += counters.fallbacks.batches;
        total.fallbacks.batch_rows += counters.fallbacks.batch_rows;
    }
}

pub fn warm_cpu(
    scorer: &Scorer,
    inputs: &[Sequence],
    options: &WarmOptions,
    reference: &mut WarmReference,
) -> Result<()> {
    if options.workers == 0
        || options.sequence_batch == 0
        || options.batch == 0
        || options.passes == 0
    {
        return Err("CPU warm requires positive worker, batch and pass counts".into());
    }
    let workers = options
        .workers
        .min(inputs.len().div_ceil(options.sequence_batch));
    #[cfg(windows)]
    let cpu = nacre_host::windows::capacity::available_cpu()?;
    #[cfg(windows)]
    if workers > cpu.workers()?.get() {
        return Err("CPU worker capacity changed before scoring".into());
    }
    warm(
        "cpu",
        scorer.config(),
        inputs,
        options,
        reference,
        || fixture_nonzero(scorer),
        |start| {
            let next = AtomicUsize::new(0);
            thread::scope(|scope| {
                let mut handles = Vec::new();
                handles.try_reserve_exact(workers)?;
                for worker in 0..workers {
                    let next = &next;
                    #[cfg(windows)]
                    let cpu = &cpu;
                    handles.push(
                        thread::Builder::new()
                            .name(format!("bench-cpu-{worker}"))
                            .spawn_scoped(scope, move || {
                                #[cfg(windows)]
                                cpu.place_current_worker(worker)?;
                                let worker_start = options.stage_counters.then(Instant::now);
                                let mut pass = Pass::default();
                                while within(start, options.limit) {
                                    let range = claim(next, options.sequence_batch, inputs.len());
                                    if range.is_empty() {
                                        break;
                                    }
                                    pass.score(
                                        scorer,
                                        &inputs[range.clone()],
                                        range.start,
                                        options,
                                    )?;
                                }
                                if let Some(worker_start) = worker_start {
                                    pass.worker_elapsed = worker_start.elapsed();
                                }
                                Ok::<_, crate::Error>(pass)
                            })?,
                    );
                }
                let mut output = Pass::default();
                for handle in handles {
                    let worker = handle.join().map_err(|_| "CPU scorer thread panicked")??;
                    output.scores.extend(worker.scores);
                    if let Some(counters) = worker.counters {
                        output.merge_counters(counters);
                    }
                    output.worker_elapsed += worker.worker_elapsed;
                }
                Ok(output)
            })
        },
    )
}

fn claim(next: &AtomicUsize, batch: usize, total: usize) -> std::ops::Range<usize> {
    let end = |start: usize| start.saturating_add(batch).min(total);
    let start = next
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |start| {
            (start < total).then(|| end(start))
        })
        .unwrap_or(total);
    start..end(start)
}

#[cfg(target_os = "macos")]
pub fn warm_serial(
    scorer: &Scorer<MetalProjector>,
    inputs: &[Sequence],
    options: &WarmOptions,
    reference: &mut WarmReference,
    strict: bool,
    setup: MetalStats,
) -> Result<()> {
    warm(
        "metal",
        scorer.config(),
        inputs,
        options,
        reference,
        || fixture_nonzero(scorer),
        |start| {
            let mut pass = Pass::default();
            let scored = inputs
                .iter()
                .enumerate()
                .take_while(|_| within(start, options.limit))
                .try_for_each(|(index, item)| {
                    pass.score(scorer, std::slice::from_ref(item), index, options)
                });
            pass.metal = Some(MetalPass {
                stats: scorer.projector().take_warm_stats(),
                setup_fallback: setup.has_fallback(),
                strict,
                scored,
            });
            Ok(pass)
        },
    )
}

#[cfg(target_os = "macos")]
pub fn metal_counts(stats: MetalStats) -> Value {
    json!({
        "submissions": stats.submissions,
        "completion_waits": stats.completion_waits,
        "host_to_device_bytes": stats.transfers.upload_bytes,
        "device_to_host_bytes": stats.transfers.readback_bytes,
        "host_to_device_copies": stats.transfers.uploads,
        "device_to_host_copies": stats.transfers.readbacks,
        "cpu_selections": stats.cpu_selections,
        "failed_device_calls": stats.failed_device_calls,
    })
}

#[cfg(target_os = "macos")]
struct MetalPass {
    stats: MetalStats,
    setup_fallback: bool,
    strict: bool,
    scored: Result<()>,
}

#[cfg(target_os = "macos")]
impl MetalPass {
    fn check(
        self,
        pass: usize,
        expected: usize,
        finished: usize,
        independent_oracle: bool,
        compare: impl FnOnce() -> Result<usize>,
    ) -> (Result<usize>, Value) {
        let checked = self.scored.and_then(|()| compare());
        let complete = finished == expected;
        let status = if self.setup_fallback || self.stats.has_fallback() {
            "device_fallback"
        } else if !complete {
            "incomplete_pass"
        } else if checked.is_err() {
            "scoring_or_oracle_error"
        } else if !independent_oracle || !matches!(checked, Ok(count) if count == expected) {
            "missing_independent_oracle"
        } else if self.stats.submissions == 0
            || self.stats.completion_waits != self.stats.submissions
        {
            "unconfirmed_device_work"
        } else {
            "qualified"
        };
        let qualified = status == "qualified";
        let checked = checked.and_then(|compared| {
            if self.strict && !qualified {
                return Err(format!("strict Metal pass {pass} rejected ({status})").into());
            }
            Ok(compared)
        });
        let mut report = json!({
            "backend": "metal", "pass": pass, "sequences_finished": finished,
            "complete": complete, "strict_device": self.strict,
            "device_counts": metal_counts(self.stats), "setup_fallback": self.setup_fallback,
            "independent_oracle": independent_oracle, "device_status": status,
            "device_qualified": qualified,
        });
        if let Err(error) = &checked {
            report["error"] = json!(error.to_string());
        }
        (checked, report)
    }
}

pub fn warm_cuda(
    scorers: &[Scorer<CudaProjector>],
    inputs: &[Sequence],
    options: &WarmOptions,
    reference: &mut WarmReference,
    strict: bool,
) -> Result<()> {
    let mixing = scorers[0].projector().warm_mixing();
    warm(
        "cuda",
        scorers[0].config(),
        inputs,
        options,
        reference,
        || fixture_nonzero(&scorers[0]),
        |start| {
            let stop = AtomicBool::new(false);
            let mut pass = Pass::default();
            let mut stats = WarmStats::default();
            let mut scratch_by_worker = Vec::with_capacity(scorers.len());
            let mut first_error = None;
            thread::scope(|scope| {
                let handles: Vec<_> = scorers
                    .iter()
                    .enumerate()
                    .map(|(worker, scorer)| {
                        let range = worker_sequences(inputs.len(), scorers.len(), worker);
                        let stop = &stop;
                        scope.spawn(move || {
                            let worker_start = Instant::now();
                            let mut output = Pass::default();
                            let scored = inputs[range.clone()]
                                .chunks(options.batch)
                                .enumerate()
                                .take_while(|_| {
                                    !stop.load(Ordering::Relaxed) && within(start, options.limit)
                                })
                                .try_for_each(|(batch, rows)| {
                                    output.record_scores(
                                        range.start + batch * options.batch,
                                        scorer.score_prefill(rows, options.batch)?,
                                    );
                                    Ok::<_, crate::Error>(())
                                });
                            output.worker_elapsed = worker_start.elapsed();
                            if scored.is_err() {
                                stop.store(true, Ordering::Relaxed);
                            }
                            (output, scored, scorer.projector().take_warm_stats())
                        })
                    })
                    .collect();
                for handle in handles {
                    match handle.join() {
                        Ok((output, scored, stats_result)) => {
                            pass.scores.extend(output.scores);
                            pass.worker_elapsed += output.worker_elapsed;
                            if let Err(error) = scored {
                                first_error.get_or_insert(error);
                            }
                            match stats_result {
                                Ok(worker_stats) => {
                                    scratch_by_worker.push(worker_stats.scratch_bytes);
                                    stats += worker_stats;
                                }
                                Err(error) => {
                                    first_error.get_or_insert(error.into());
                                }
                            }
                        }
                        Err(_) => {
                            stop.store(true, Ordering::Relaxed);
                            first_error.get_or_insert("CUDA scorer thread panicked".into());
                        }
                    }
                }
            });
            if let Some(error) = first_error {
                emit(&json!({
                    "stage": "cuda_device_error", "error": error.to_string(),
                    "strict_device": strict, "device_stages": device_stages(stats),
                    "device_scratch_bytes": stats.scratch_bytes,
                }))?;
                return Err(error);
            }
            pass.device = Some(CudaPass {
                stats,
                strict,
                mixing,
                scratch_by_worker,
            });
            Ok(pass)
        },
    )
}

fn worker_sequences(count: usize, workers: usize, worker: usize) -> std::ops::Range<usize> {
    let extra = count % workers;
    let base = count / workers;
    let first = worker * base + worker.min(extra);
    first..first + base + usize::from(worker < extra)
}

fn device_totals(stats: WarmStats) -> StageStats {
    let mut total = StageStats::default();
    for stage in [
        stats.mixing,
        stats.attention,
        stats.recurrent_state,
        stats.norms,
        stats.depthwise,
        stats.feed_forward,
        stats.head_loss,
        stats.other,
    ] {
        total += stage;
    }
    total
}

fn host_stages(stats: WarmStats, worker_elapsed: Duration) -> serde_json::Value {
    let mut seconds = serde_json::Map::new();
    for (name, stage) in HOST_STAGES {
        seconds.insert(
            name.to_owned(),
            json!(stats.host_times[stage as usize].as_secs_f64()),
        );
    }
    let measured = stats.host_times.into_iter().sum::<Duration>();
    let device = device_totals(stats).synchronized_time;
    seconds.insert(
        "other".to_owned(),
        json!(
            worker_elapsed
                .saturating_sub(measured + device)
                .as_secs_f64()
        ),
    );
    json!({
        "time_basis": "sum_of_worker_elapsed",
        "worker_elapsed_seconds": worker_elapsed.as_secs_f64(),
        "device_synchronized_seconds": device.as_secs_f64(),
        "seconds": seconds,
    })
}

fn device_stages(stats: WarmStats) -> serde_json::Value {
    fn stage(stats: StageStats) -> serde_json::Value {
        json!({
            "device_calls": stats.device_calls,
            "failed_device_calls": stats.failed_device_calls,
            "fallbacks": stats.fallbacks,
            "rejected_fallbacks": stats.rejected_fallbacks,
            "host_to_device_bytes": stats.upload_bytes,
            "device_to_host_bytes": stats.download_bytes,
            "host_to_device_copies": stats.uploads,
            "device_to_host_copies": stats.downloads,
            "synchronized_seconds": stats.synchronized_time.as_secs_f64(),
            "stage_kernel_seconds": stats.kernel_time.as_secs_f64(),
            "host_wait_seconds": stats.host_wait_time.as_secs_f64(),
            "submission_waits": stats.submission_waits,
            "submission_wait_seconds": stats.submission_wait_time.as_secs_f64(),
            "body_kernel_launches": stats.body_kernel_launches,
            "head_tile_batches": stats.head_tile_batches,
            "head_tile_kernel_seconds": stats.head_tile_kernel_time.as_secs_f64(),
            "body_scratch_allocations": stats.body_allocations,
            "body_scratch_allocated_bytes": stats.body_allocation_bytes,
            "body_scratch_reuses": stats.body_buffer_reuses,
            "activation_pack_launches": stats.activation_packs,
            "fused_activation_pack_launches": stats.fused_activation_packs,
            "resident_requantizations": stats.resident_requantizations,
            "activation_gathers": stats.activation_gathers,
            "activation_pack_event_seconds": stats.activation_pack_time.as_secs_f64(),
        })
    }
    let mut recurrence = stage(stats.recurrent_state);
    recurrence["kernel_seconds"] = json!(stats.kda_traffic.kernel_time.as_secs_f64());
    recurrence["state_initialization_bytes"] = json!(stats.kda_traffic.initialization_bytes);
    recurrence["state_read_bytes"] = json!(stats.kda_traffic.state_read_bytes);
    recurrence["state_write_bytes"] = json!(stats.kda_traffic.state_write_bytes);
    let mut sparse = stage(stats.sparse_attention);
    let launches: serde_json::Map<_, _> = nacre_scorer_cuda::SPARSE_KERNEL_NAMES
        .into_iter()
        .zip(stats.sparse_attention.sparse_kernel_launches)
        .map(|(name, count)| (name.to_owned(), json!(count)))
        .collect();
    let launches = json!(launches);
    sparse["sparse_kernel_launches"] = launches.clone();
    let mut attention = stage(stats.attention);
    attention["sparse_kernel_launches"] = launches;
    json!({
        "norms": stage(stats.norms),
        "mixing": stage(stats.mixing),
        "attention": attention,
        "sparse_attention": sparse,
        "recurrent_state": recurrence,
        "depthwise": stage(stats.depthwise),
        "feed_forward": stage(stats.feed_forward),
        "head_loss": stage(stats.head_loss),
        "other": stage(stats.other),
    })
}

fn within(start: Instant, limit: Option<Duration>) -> bool {
    limit.is_none_or(|limit| within_elapsed(start.elapsed(), limit))
}

fn within_elapsed(elapsed: Duration, limit: Duration) -> bool {
    elapsed < limit
}

fn timing_status(
    backend: &str,
    cuda_strict: bool,
    full: usize,
    misses: usize,
    options: &WarmOptions,
) -> &'static str {
    if backend == "cuda" && !cuda_strict {
        "strict_device_required"
    } else if full < options.passes
        && options
            .limit
            .is_some_and(|limit| limit.as_secs_f64() < GATE_SECONDS)
    {
        "short_cutoff"
    } else if misses > 0 {
        "missed"
    } else if options.passes != GATE_PASSES {
        "incomplete_pass_count"
    } else {
        "within_target"
    }
}

fn gate_workload(
    config: &Config,
    inputs: &[Sequence],
    reference: &WarmReference,
) -> Option<&'static str> {
    if inputs.len() != 4000
        || inputs
            .iter()
            .any(|item| item.ids.len() != 251 || item.first != 1)
        || matches!(reference, WarmReference::RepeatedOracle(_))
    {
        return None;
    }
    if config == &Shape::Launch.config() {
        Some("launch")
    } else if config == &Shape::TenB.config() {
        Some("10b")
    } else {
        None
    }
}

fn fixture_nonzero(scorer: &Scorer<impl Projector>) -> Result<bool> {
    // The benchmark fixture uses the same nonzero range in every stored group.
    let weights = scorer.quantized_weights();
    for spec in scorer.config().tensor_table()? {
        for block in weights.blocks(&spec.name)? {
            if block.codes().contains(&0) || block.scales().iter().any(|&scale| scale <= 128) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn gate_machine(machine: &Value) -> bool {
    let native = machine["architecture"] == "aarch64"
        && (machine["os"] != "Windows"
            || (machine["native_architecture"] == "aarch64" && machine["emulated"] == false));
    native
        && machine["model"].as_str().is_some_and(|model| {
            model.eq_ignore_ascii_case("NVIDIA DGX Spark")
                || model.eq_ignore_ascii_case("DGX Spark")
        })
        && machine["nvidia_gpus"].as_array().is_some_and(
            |gpus| matches!(gpus.as_slice(), [gpu] if gpu == "NVIDIA GB10" || gpu == "GB10"),
        )
}

fn warm(
    backend: &str,
    config: &Config,
    inputs: &[Sequence],
    options: &WarmOptions,
    reference: &mut WarmReference,
    check_fixture: impl FnOnce() -> Result<bool>,
    run: impl Fn(Instant) -> Result<Pass>,
) -> Result<()> {
    let valid_reference = match reference {
        WarmReference::Losses(losses) => losses.len() == inputs.len(),
        WarmReference::Capture => true,
        WarmReference::Oracle(outputs) => outputs.len() == inputs.len(),
        WarmReference::RepeatedOracle(outputs) => (1..=inputs.len()).contains(&outputs.len()),
    };
    if !valid_reference {
        return Err("warm reference must have one slot per input sequence".into());
    }
    let mut timings = Vec::new();
    let mut full = 0;
    let mut misses = 0;
    let mut cuda_strict = false;
    #[cfg(target_os = "macos")]
    let independent_oracle = matches!(reference, WarmReference::Oracle(_));
    #[cfg(target_os = "macos")]
    let mut metal_qualified_passes = 0;
    let workload = gate_workload(config, inputs, reference);
    let machine = machine();
    let machine_eligible = gate_machine(&machine);
    let fixture_nonzero = workload.map(|_| check_fixture()).transpose()?;
    for pass in 1..=options.passes {
        let (complete, elapsed) = measure("warm_scoring", || {
            let start = Instant::now();
            let Pass {
                scores: mut output,
                counters,
                worker_elapsed,
                device,
                #[cfg(target_os = "macos")]
                metal,
            } = run(start)?;
            output.sort_unstable_by_key(|&(index, _)| index);
            let mut compare = || reference.check(backend, pass, inputs.len(), &output);
            #[cfg(target_os = "macos")]
            let (checked, metal_report) = if let Some(metal) = metal {
                let (checked, mut report) = metal.check(
                    pass,
                    inputs.len(),
                    output.len(),
                    independent_oracle,
                    compare,
                );
                if checked.is_err() {
                    report["stage"] = json!("metal_pass_error");
                    emit(&report)?;
                }
                (checked, Some(report))
            } else {
                (compare(), None)
            };
            #[cfg(not(target_os = "macos"))]
            let checked = compare();
            let compared = match checked {
                Ok(compared) => compared,
                Err(error) => {
                    if let Some(CudaPass { stats, strict, .. }) = device {
                        emit(
                            &json!({"stage": "cuda_oracle_error", "error": error.to_string(),
                            "strict_device": strict, "device_stages": device_stages(stats)}),
                        )?;
                    }
                    return Err(error);
                }
            };
            let targets: usize = output
                .iter()
                .map(|&(index, _)| inputs[index].ids.len() - inputs[index].first as usize)
                .sum();
            let complete = output.len() == inputs.len();
            let finished = output.len();
            let digest = digest(
                output
                    .into_iter()
                    .flat_map(|(index, scored)| [index as u64, scored.loss]),
            );
            let mut result = json!({
                "backend": backend, "pass": pass, "sequences_finished": finished,
                "targets_scored": targets, "complete": complete, "results_compared": compared,
                "digest": digest,
            });
            #[cfg(target_os = "macos")]
            if let Some(Value::Object(report)) = metal_report {
                metal_qualified_passes += usize::from(report["device_qualified"] == true);
                result
                    .as_object_mut()
                    .expect("warm result object")
                    .extend(report);
            }
            if let Some(CudaPass {
                stats,
                strict,
                mixing,
                scratch_by_worker,
            }) = device
            {
                cuda_strict = strict;
                let transfers = device_totals(stats);
                result["device_stages"] = device_stages(stats);
                result["device_stage_time_basis"] = json!("sum_of_worker_elapsed");
                result["host_to_device_bytes"] = json!(transfers.upload_bytes);
                result["device_to_host_bytes"] = json!(transfers.download_bytes);
                result["workers"] = json!(scratch_by_worker.len());
                result["cuda_streams"] = json!(scratch_by_worker.len() * (1 + usize::from(strict)));
                result["cuda_mixing"] = json!(mixing.as_str());
                result["device_scratch_bytes"] = json!(stats.scratch_bytes);
                result["device_scratch_bytes_by_worker"] = json!(scratch_by_worker);
                result["strict_device"] = json!(strict);
                if options.stage_counters {
                    result["host_stages"] = host_stages(stats, worker_elapsed);
                    let kernels: serde_json::Map<_, _> = nacre_scorer_cuda::BODY_KERNEL_NAMES
                        .into_iter()
                        .zip(stats.body_kernel_times)
                        .map(|(name, time)| (name.to_owned(), json!(time.as_secs_f64())))
                        .collect();
                    result["device_body_kernel_seconds"] = json!(kernels);
                }
                result["targets_per_second"] =
                    json!(targets as f64 / start.elapsed().as_secs_f64());
                if let WarmReference::RepeatedOracle(outputs) = reference {
                    result["oracle_source_sequences"] = json!(outputs.len());
                }
            }
            if options.stage_counters && backend != "cuda" {
                let (span, basis) = if backend == "cpu" && options.workers > 1 {
                    (worker_elapsed, "sum_of_worker_elapsed")
                } else {
                    (start.elapsed(), "pass_wall")
                };
                result["stage_counters"] = crate::profile::stage_counters(
                    config,
                    &counters.unwrap_or_default(),
                    span,
                    basis,
                );
            }
            Ok((complete, result))
        })?;
        if complete {
            full += 1;
            timings.push(elapsed.as_secs_f64());
        }
        if !complete || elapsed.as_secs_f64() > GATE_SECONDS {
            misses += 1;
        }
    }
    timings.sort_by(f64::total_cmp);
    let median = if timings.is_empty() {
        None
    } else {
        Some((timings[(timings.len() - 1) / 2] + timings[timings.len() / 2]) / 2.0)
    };
    let timing_status = timing_status(backend, cuda_strict, full, misses, options);
    let gate_status = if workload.is_none() {
        "different_workload"
    } else if fixture_nonzero != Some(true) {
        "different_fixture"
    } else if !machine_eligible {
        "different_machine"
    } else if timing_status == "within_target" {
        "passed"
    } else {
        timing_status
    };
    let summary = json!({
        "stage": "warm_summary", "backend": backend, "completed_passes": full,
        "attempted_passes": options.passes, "median_seconds_completed": median,
        "worst_seconds_completed": timings.last(), "gate_status": gate_status,
        "timing_status": timing_status, "gate_workload": workload, "fixture_nonzero": fixture_nonzero,
        "machine": machine, "machine_eligible": machine_eligible,
        "gate_targets": GATE_TARGETS, "gate_seconds": GATE_SECONDS,
    });
    #[cfg(target_os = "macos")]
    let summary = {
        let mut summary = summary;
        if backend == "metal" {
            summary["device_qualified"] =
                json!(options.passes != 0 && metal_qualified_passes == options.passes);
        }
        summary
    };
    emit(&summary)
}

/// Run one causal cache through all supplied IDs, stopping only on a batch
/// boundary if a deadline is requested. The scorer's private prefill callback
/// is unavailable here, so use public session and projection entry points.
pub fn long(
    backend: &str,
    scorer: &Scorer<impl Projector>,
    input: &Sequence,
    batch: usize,
    limit: Option<Duration>,
    reference: &mut Vec<u64>,
) -> Result<()> {
    input.validate()?;
    if input.first != 1 || batch == 0 {
        return Err("long scoring requires one context ID and a positive batch size".into());
    }
    let head = scorer.quantized_weights().matrix("lm_head.weight")?;
    let slabs = batch.min((64 * (1 << 20)) / (head.rows * size_of::<i32>()));
    measure("long_context_scoring", || {
        let start = Instant::now();
        let mut session = scorer.session()?;
        let mut losses = Vec::new();
        let mut compared = 0;
        let resident_start = resident_bytes();
        let mut resident_peak = resident_start;
        for (page, tokens) in input.ids[1..].chunks(slabs).enumerate() {
            if !within(start, limit) {
                break;
            }
            let offset = page * slabs;
            let hidden = input.ids[offset..offset + tokens.len()]
                .iter()
                .map(|&id| session.push_hidden(id))
                .collect::<nacre_scorer::Result<Vec<_>>>()?;
            let inputs = hidden.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let logits = scorer
                .projector()
                .project_batch(head, &inputs)
                .or_else(|error| {
                    if matches!(error, nacre_scorer::Error::Allocation(_)) {
                        Err(error)
                    } else {
                        GroupProjector.project_batch(head, &inputs)
                    }
                })?;
            if logits.len() != tokens.len() {
                return Err("wrong long-context output batch size".into());
            }
            resident_peak = resident_peak.max(resident_bytes());
            for (output, &target) in logits.into_iter().zip(tokens) {
                if output.values.len() != V {
                    return Err("long-context output lacks full vocabulary".into());
                }
                let loss = token_loss(&output.values, target)?;
                let position = losses.len();
                if let Some(&expected) = reference.get(position) {
                    if expected != loss {
                        return Err(format!(
                            "{backend} long context differs at token {}",
                            position + 1
                        )
                        .into());
                    }
                    compared += 1;
                } else {
                    reference.push(loss);
                }
                losses.push(loss);
            }
        }
        let targets = losses.len();
        let loss_sum = losses
            .iter()
            .try_fold(0u64, |sum, &loss| sum.checked_add(loss))
            .ok_or("long-context loss overflow")?;
        Ok((
            (),
            json!({
                "backend": backend, "length_requested": input.ids.len(), "positions_processed": session.position(),
                "targets_scored": targets, "completed": targets == input.ids.len() - 1,
                "results_compared": compared, "loss": loss_sum, "digest": digest(losses),
            "resident_bytes_at_start": resident_start, "sampled_peak_resident_bytes": resident_peak,
            }),
        ))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn warm_claim_pass_and_deadline_boundaries() {
        let total = 3;
        for batch in [total - 1, total, total + 1, usize::MAX] {
            let index = AtomicUsize::new(0);
            let first = claim(&index, batch, total);
            let second = claim(&index, batch, total);
            println!(
                "claim batch {batch} sequences: expected ordered partition, observed {first:?}, {second:?}"
            );
            assert_eq!(first.chain(second).collect::<Vec<_>>(), [0, 1, 2]);
            assert!(claim(&index, batch, total).is_empty());
        }
        let index = AtomicUsize::new(usize::MAX - 1);
        assert_eq!(claim(&index, 2, usize::MAX), usize::MAX - 1..usize::MAX);
        assert!(claim(&index, 2, usize::MAX).is_empty());
        let cutoff = Duration::from_secs(120);
        for (elapsed, expected) in [
            (cutoff - Duration::from_nanos(1), true),
            (cutoff, false),
            (cutoff + Duration::from_nanos(1), false),
        ] {
            let live = within_elapsed(elapsed, cutoff);
            println!(
                "warm deadline: {} ns, expected live={expected}, observed {live}",
                elapsed.as_nanos()
            );
            assert_eq!(live, expected);
        }
        for (passes, expected) in [
            (GATE_PASSES - 1, "incomplete_pass_count"),
            (GATE_PASSES, "within_target"),
            (GATE_PASSES + 1, "incomplete_pass_count"),
        ] {
            let options = WarmOptions {
                passes,
                batch: 1,
                workers: 1,
                sequence_batch: 1,
                limit: None,
                stage_counters: false,
            };
            let observed = timing_status("cpu", false, passes, 0, &options);
            println!("warm gate: {passes} passes, expected {expected}, observed {observed}");
            assert_eq!(observed, expected);
        }
    }

    #[test]
    fn reference_machine_requires_matching_native_identity() {
        let mut machine = json!({"os": "Windows", "architecture": "aarch64", "native_architecture": "aarch64",
            "model": "NVIDIA DGX Spark", "nvidia_gpus": ["NVIDIA GB10"], "emulated": false});
        assert!(gate_machine(&machine));
        for emulated in [json!(true), Value::Null] {
            machine["emulated"] = emulated;
            assert!(!gate_machine(&machine));
        }
        machine["emulated"] = json!(false);
        machine["architecture"] = json!("x86_64");
        assert!(!gate_machine(&machine));
        machine["architecture"] = json!("aarch64");
        machine["model"] = json!("DGX Spark compatible");
        assert!(!gate_machine(&machine));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pilot_device_metal_pass_acceptance() {
        let clean = MetalStats {
            submissions: 2,
            completion_waits: 2,
            transfers: nacre_scorer_metal::TransferCounts {
                uploads: 4,
                upload_bytes: 288,
                readbacks: 2,
                readback_bytes: 2048,
            },
            ..MetalStats::default()
        };
        for (stats, setup_fallback, finished, independent, scoring_failed, status) in [
            (clean, false, 2, true, false, "qualified"),
            (
                MetalStats {
                    cpu_selections: 1,
                    ..clean
                },
                false,
                2,
                true,
                false,
                "device_fallback",
            ),
            (
                MetalStats {
                    failed_device_calls: 1,
                    ..clean
                },
                false,
                2,
                true,
                false,
                "device_fallback",
            ),
            (clean, true, 2, true, false, "device_fallback"),
            (clean, false, 1, true, false, "incomplete_pass"),
            (clean, false, 2, false, false, "missing_independent_oracle"),
            (
                MetalStats::default(),
                false,
                2,
                true,
                false,
                "unconfirmed_device_work",
            ),
            (
                MetalStats {
                    completion_waits: 1,
                    ..clean
                },
                false,
                2,
                true,
                false,
                "unconfirmed_device_work",
            ),
            (clean, false, 1, true, true, "incomplete_pass"),
        ] {
            for strict in [false, true] {
                let (checked, report) = MetalPass {
                    stats,
                    setup_fallback,
                    strict,
                    scored: if scoring_failed {
                        Err("fake scoring failure".into())
                    } else {
                        Ok(())
                    },
                }
                .check(2, 2, finished, independent, || Ok(finished));
                assert_eq!(
                    checked.is_err(),
                    scoring_failed || (strict && status != "qualified")
                );
                assert_eq!(report["device_status"], status);
                assert_eq!(report["device_qualified"], status == "qualified");
                assert_eq!(report["complete"], finished == 2);
                assert_eq!(report["pass"], 2);
                assert_eq!(
                    report["device_counts"],
                    json!({
                        "submissions": stats.submissions,
                        "completion_waits": stats.completion_waits,
                        "host_to_device_bytes": stats.transfers.upload_bytes,
                        "device_to_host_bytes": stats.transfers.readback_bytes,
                        "host_to_device_copies": stats.transfers.uploads,
                        "device_to_host_copies": stats.transfers.readbacks,
                        "cpu_selections": stats.cpu_selections,
                        "failed_device_calls": stats.failed_device_calls,
                    })
                );
                if scoring_failed {
                    assert_eq!(report["error"], "fake scoring failure");
                }
            }
        }

        let (checked, report) = MetalPass {
            stats: clean,
            setup_fallback: false,
            strict: false,
            scored: Ok(()),
        }
        .check(1, 2, 2, true, || {
            Err("fake oracle mismatch at sequence 1".into())
        });
        assert!(checked.is_err());
        assert_eq!(report["device_qualified"], false);
        assert_eq!(report["device_counts"]["completion_waits"], 2);
        assert_eq!(report["error"], "fake oracle mismatch at sequence 1");
    }

    #[test]
    fn warm_gate_requires_production_shape() {
        let mut inputs = crate::sequences(4001, 251);
        let launch = Shape::Launch.config();
        let workload = WarmReference::Capture;
        for (count, expected) in [(3999, None), (4000, Some("launch")), (4001, None)] {
            let observed = gate_workload(&launch, &inputs[..count], &workload);
            println!(
                "production gate: {count} sequences, expected {expected:?}, observed {observed:?}"
            );
            assert_eq!(observed, expected);
        }
        inputs.pop();
        for (first, expected) in [(0, None), (1, Some("launch")), (2, None)] {
            inputs[0].first = first;
            let observed = gate_workload(&launch, &inputs, &workload);
            println!(
                "production gate: first target {first}, expected {expected:?}, observed {observed:?}"
            );
            assert_eq!(observed, expected);
        }
        inputs[0].first = 1;
        for (length, expected) in [(250, None), (251, Some("launch")), (252, None)] {
            inputs[0].ids.resize(length, 0);
            let observed = gate_workload(&launch, &inputs, &workload);
            println!("production gate: {length} IDs, expected {expected:?}, observed {observed:?}");
            assert_eq!(observed, expected);
        }
        inputs[0].ids.truncate(251);
        let reference = WarmReference::Capture;
        assert_eq!(
            gate_workload(&Shape::Tiny.config(), &inputs, &reference),
            None
        );
        assert_eq!(
            gate_workload(&Shape::Launch.config(), &inputs, &reference),
            Some("launch")
        );
        assert_eq!(
            gate_workload(&Shape::TenB.config(), &inputs, &reference),
            Some("10b")
        );
        assert_eq!(
            gate_workload(
                &Shape::Launch.config(),
                &inputs,
                &WarmReference::RepeatedOracle(vec![])
            ),
            None
        );
        assert!(gate_machine(
            &json!({"architecture": "aarch64", "model": "NVIDIA DGX Spark", "nvidia_gpus": ["NVIDIA GB10"]})
        ));
        assert!(!gate_machine(
            &json!({"architecture": "aarch64", "model": "NVIDIA DGX Spark", "nvidia_gpus": ["NVIDIA GB10", "NVIDIA GB10"]})
        ));
        assert!(!gate_machine(&json!({"model": "NVIDIA DGX Spark"})));
    }

    #[test]
    fn cuda_workers_partition_inputs_with_no_gaps_or_empty_shards() {
        for (count, workers) in [(16, 1), (16, 16), (19, 16), (256, 8)] {
            let shards = (0..workers)
                .map(|w| worker_sequences(count, workers, w))
                .collect::<Vec<_>>();
            assert!(shards.iter().all(|shard| (count / workers..=count.div_ceil(workers)).contains(&shard.len())));
            assert_eq!(
                shards.into_iter().flatten().collect::<Vec<_>>(),
                (0..count).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn repeated_cuda_oracle_checks_the_last_sequence_and_diagnostics() {
        let scored = ScoredLoss {
            loss: 42,
            saturations: Default::default(),
        };
        let mut reference = WarmReference::RepeatedOracle(vec![oracle::output(scored)]);
        let mut output = vec![(0, scored), (1, scored), (2, scored)];
        assert_eq!(reference.check("cuda", 1, 3, &output).unwrap(), 3);
        output[2].1.saturations.head.add(1).unwrap();
        let error = reference.check("cuda", 1, 3, &output).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("disagrees with the oracle at sequence 2")
        );
    }

    #[test]
    fn pilot_oracle_rejects_partial_and_duplicate_passes() {
        let inputs = crate::sequences(3, 2);
        let scored = ScoredLoss {
            loss: 42,
            saturations: Default::default(),
        };
        let options = WarmOptions {
            passes: 1,
            batch: 1,
            workers: 1,
            sequence_batch: 1,
            limit: Some(Duration::ZERO),
            stage_counters: false,
        };
        for mut reference in [
            WarmReference::Capture,
            WarmReference::Oracle(vec![oracle::output(scored); 3]),
        ] {
            let error = warm(
                "cpu",
                &Config::nacre_tiny(),
                &inputs,
                &options,
                &mut reference,
                || Ok(false),
                |start| {
                    assert!(!within(start, options.limit));
                    Ok(Pass {
                        scores: vec![(0, scored), (1, scored)],
                        ..Pass::default()
                    })
                },
            )
            .unwrap_err();
            assert!(error.to_string().contains("incomplete: 2 of 3"));
            let error = warm(
                "cpu",
                &Config::nacre_tiny(),
                &inputs,
                &options,
                &mut reference,
                || Ok(false),
                |_| {
                    Ok(Pass {
                        scores: vec![(0, scored), (1, scored), (1, scored)],
                        ..Pass::default()
                    })
                },
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("missing or duplicate sequence at 2")
            );
        }
    }
}
