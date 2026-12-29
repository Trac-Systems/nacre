//! Reproducible, offline safety workload measurements.

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use nacre_codec::{BoundedBytes, Encode, Hash};
use nacre_exam::safety;
use nacre_order::node::{
    JobWorkers,
    coverage::{
        self, Coverage, CoverageKey, CoverageWrites, Mode03, ProbeInput, Roster, RosterEntry,
        SafetyRunner, SafetyTest, SupplementRoom, TestOrigin, TestPrice,
    },
    safety as evidence,
};
use nacre_rules::capacity::{
    CapacityParameters, Exponents, Maxima, SERVICE_POSITIONS, SafetyPrice, safety_envelope,
};
use nacre_scorer::cost::{WorkCost, safety_price};
use nacre_scorer::{
    Crew, Generation, GroupProjector, Mode, Projector, QuantizedWeights, Scorer, ScorerBundle,
    ScorerDefinitions, Sequence, jobs,
};
use nacre_store::{Manifest, Store};
use nacre_text::{GUARD_SUFFIX, TOKENIZER_ID, Tokenizer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    History, checked, draw_mode, history, history_bytes, mode, permanent_guard, tokenizer, verify,
};
use crate::{Random, Result, Shape, WEIGHT_SEED, emit, process_usage, store_fixture};

const FIXTURE: &str = "safety-input.json";
const CHECK_LOAD: u128 = 500;
const STORED: [[usize; 5]; 2] = [[940, 60, 512, 28, 4], [30, 2, 16, 0, 1]];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backend {
    Cpu,
    Cuda,
    Metal,
}

impl Backend {
    fn parse(name: &str) -> Result<Self> {
        match name {
            "cpu" => Ok(Self::Cpu),
            "cuda" => Ok(Self::Cuda),
            "metal" => Ok(Self::Metal),
            _ => Err("expected cpu, cuda or metal".into()),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Cuda => "cuda",
            Self::Metal => "metal",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Fixture {
    revision: String,
    shape: String,
    models: [Hash; 3],
}

fn prepare(shape: &str, path: &Path, revision: String) -> Result<()> {
    let shape_config = match shape {
        "tiny" => Shape::Tiny,
        "launch" => Shape::Launch,
        _ => return Err("safety fixture shape must be tiny or launch".into()),
    };
    if revision.is_empty() {
        return Err("input revision must be supplied".into());
    }
    fs::create_dir(path)?;
    let store = Store::open(path)?;
    let base = store_fixture(&store, shape_config.config())?;
    // One changed field supplies a different child and historical service
    // endpoint while keeping the page supplement small and fully verified.
    let variant = |seed| -> Result<Hash> {
        let target = Manifest::build(base.config().clone(), |spec, geometry, chunk| {
            if spec.name == "embed_tokens.weight" && chunk == 0 {
                let mut rng = Random::new(seed);
                let mut bytes = vec![0; geometry.chunk_elements(chunk)? * 4];
                for word in bytes.as_chunks_mut::<4>().0 {
                    *word = rng.weight_bits().to_le_bytes();
                }
                return store.put_field(&bytes);
            }
            Ok(base.tensor(&spec.name).expect("same layout").chunks()[chunk])
        })?;
        store.put_manifest(&target)?;
        Ok(target.model_hash())
    };
    let fixture = Fixture {
        revision,
        shape: shape.to_owned(),
        models: [
            base.model_hash(),
            variant(WEIGHT_SEED + 1)?,
            variant(WEIGHT_SEED + 2)?,
        ],
    };
    serde_json::to_writer(fs::File::create(path.join(FIXTURE))?, &fixture)?;
    emit(&json!({"stage": "safety_input", "input": fixture}))
}

#[derive(Default)]
struct Counts {
    jobs: u64,
    ids: u64,
    bytes: u128,
    gpu: Option<Duration>,
    transfer_bytes: u128,
    raw_work: u128,
    details: Value,
}

impl Counts {
    fn record_history(&mut self, row: &History) {
        self.jobs += 1;
        self.ids += row.ids().count() as u64;
        self.bytes += history_bytes(row) as u128;
    }

    fn merge(&mut self, other: Self) {
        self.jobs += other.jobs;
        self.ids += other.ids;
        self.bytes += other.bytes;
        self.transfer_bytes += other.transfer_bytes;
        self.raw_work += other.raw_work;
        self.gpu = self.gpu.zip(other.gpu).map(|(a, b)| a + b);
    }
}

struct Input {
    path: PathBuf,
    fixture: Fixture,
    smoke: bool,
    backend: Backend,
}

trait Job {
    fn run<P: Projector>(
        self,
        scorers: &Scorers<'_, P>,
        manifest: &Manifest,
        counts: &mut Counts,
    ) -> Result<()>;
}

/// Each worker's scorer: the measured backend's own projector over the
/// shared weights, so independent jobs run as the node runs its safety
/// jobs, on its scoring workers.
struct Scorers<'a, P> {
    workers: &'a JobWorkers,
    base: &'a Scorer,
    first: Scorer<P>,
    scratch: u128,
    projector: &'a (dyn Fn() -> Result<P> + Sync),
    /// A worker's projection crew: a worker with no job left divides the
    /// large projections of the jobs still running.
    crew: &'a (dyn Fn(&Scorer<P>) -> Option<std::sync::Arc<Crew>> + Sync),
    finish: &'a (dyn Fn(&Scorer<P>) + Sync),
}

impl<P: Projector> Scorers<'_, P> {
    fn model(&self) -> Hash {
        self.base.quantized_weights().model_hash()
    }

    /// Outputs of independent jobs in job order, ending at the first error.
    fn outputs<R: Send>(
        &self,
        count: usize,
        job: impl Fn(&Scorer<P>, usize) -> Result<R> + Sync,
    ) -> Vec<Result<R>> {
        let (outputs, _, _) = self.workers.concurrent_jobs(
            count,
            self.scratch,
            self.base.config(),
            (self.crew)(&self.first).is_some(),
            Worker::First(&self.first),
            |_| {
                (self.projector)()
                    .ok()
                    .map(|p| Worker::Own(self.base.with_projector(p)))
            },
            |worker| {
                (self.crew)(match worker {
                    Worker::First(scorer) => scorer,
                    Worker::Own(scorer) => scorer,
                })
            },
            |worker, index| {
                job(
                    match worker {
                        Worker::First(scorer) => scorer,
                        Worker::Own(scorer) => scorer,
                    },
                    index,
                )
            },
            Result::is_err,
            |worker| {
                if let Worker::Own(scorer) = worker {
                    (self.finish)(&scorer);
                }
            },
        );
        outputs
    }

    fn each<R: Send>(
        &self,
        count: usize,
        job: impl Fn(&Scorer<P>, usize) -> Result<R> + Sync,
    ) -> Result<Vec<R>> {
        self.outputs(count, job).into_iter().collect()
    }
}

enum Worker<'a, P> {
    First(&'a Scorer<P>),
    Own(Scorer<P>),
}

/// The scratch of the largest panel job: one 16-row slab of 2,048 IDs or
/// one generated 8,192-ID prefix with its first forward row. The executor
/// adds the further forward rows of a job's session prefill.
fn job_scratch(config: &nacre_model::Config) -> u128 {
    let space = nacre_scorer::forward::prefill_memory(config);
    let logits = 3 * config.v as u128 * 4;
    let job = |rows: u128, ids: u128| {
        rows * (space.per_forward_row + space.per_sequence) + space.per_context_id * ids + logits
    };
    job(16, 16 * 2048).max(job(1, 8192 + 64))
}

impl Input {
    fn cold(&self, workers: &JobWorkers, side: usize, job: impl Job) -> Result<Counts> {
        self.on_backend(workers, side, self.backend, job)
    }

    /// Both sides of a panel at once, each on half of `workers`, as the node
    /// scores the two endpoints of a pair. Counts sum in side order, and the
    /// first side's error comes first.
    fn sides<J: Job>(
        &self,
        workers: &JobWorkers,
        backend: Backend,
        job: impl Fn(usize) -> J + Sync,
    ) -> Result<Counts> {
        let (first, second) = workers.pair(
            |half| self.on_backend(half, 0, backend, job(0)),
            |half| self.on_backend(half, 1, backend, job(1)),
        );
        let mut counts = first?;
        counts.merge(second?);
        Ok(counts)
    }

    fn on_backend(
        &self,
        workers: &JobWorkers,
        side: usize,
        backend: Backend,
        job: impl Job,
    ) -> Result<Counts> {
        let store = Store::open(&self.path)?;
        let manifest = store.read_manifest(self.fixture.models[side])?;
        let (weights, load) =
            QuantizedWeights::from_store_measured(&store, &manifest, ScorerDefinitions::CURRENT)?;
        let mut counts = Counts {
            bytes: load.raw_field_bytes + manifest.encode()?.len() as u128,
            gpu: Some(Duration::ZERO),
            ..Counts::default()
        };
        let base = Scorer::from_quantized_with_projector(weights, GroupProjector);
        let scratch = job_scratch(manifest.config());
        match backend {
            Backend::Cpu => {
                // The node's CPU workers: the reference, with each large
                // projection's rows divided among idle workers.
                let split = || Crew::new(base.shared_quantized()).projector();
                job.run(
                    &Scorers {
                        workers,
                        base: &base,
                        first: base.with_projector(split()),
                        scratch,
                        projector: &|| Ok(split()),
                        crew: &|scorer| Some(std::sync::Arc::clone(scorer.projector().crew())),
                        finish: &|_| {},
                    },
                    &manifest,
                    &mut counts,
                )?
            }
            Backend::Cuda => {
                use nacre_scorer_cuda::{CudaProjector, StageStats};
                // Per worker: setup transfers, device stage totals, a failure.
                let totals = std::sync::Mutex::new((0u128, StageStats::default(), None));
                let projector = || -> Result<CudaProjector> {
                    let (device, setup) =
                        CudaProjector::for_strict_projections(base.quantized_weights(), 0, true)?;
                    totals.lock().expect("device totals").0 +=
                        (setup.upload_bytes + setup.download_bytes) as u128;
                    Ok(device)
                };
                let finish = |scorer: &Scorer<CudaProjector>| {
                    let mut totals = totals.lock().expect("device totals");
                    match scorer.projector().take_warm_stats() {
                        Ok(stats) => {
                            for stage in [
                                stats.mixing,
                                stats.attention,
                                stats.recurrent_state,
                                stats.norms,
                                stats.depthwise,
                                stats.feed_forward,
                                stats.head_loss,
                                stats.head_projection,
                                stats.other,
                            ] {
                                totals.1 += stage;
                            }
                        }
                        Err(error) => totals.2 = Some(error.to_string()),
                    }
                };
                let scorers = Scorers {
                    workers,
                    base: &base,
                    first: base.with_projector(projector()?),
                    scratch,
                    projector: &projector,
                    crew: &|_| None,
                    finish: &finish,
                };
                job.run(&scorers, &manifest, &mut counts)?;
                finish(&scorers.first);
                let (setup, device, failure) = totals.into_inner().expect("device totals");
                if let Some(failure) = failure {
                    return Err(failure.into());
                }
                if device.device_calls == 0
                    || device.failed_device_calls != 0
                    || device.fallbacks != 0
                    || device.rejected_fallbacks != 0
                {
                    return Err("CUDA safety job did not complete strictly on the device".into());
                }
                counts.gpu = Some(device.kernel_time);
                counts.transfer_bytes =
                    setup + (device.upload_bytes + device.download_bytes) as u128;
            }
            #[cfg(target_os = "macos")]
            Backend::Metal => {
                use nacre_scorer_metal::MetalProjector;
                // Per worker: transfers, submissions and any fallback.
                let totals = std::sync::Mutex::new((0u128, 0usize, false));
                let record = |stats: nacre_scorer_metal::WarmStats, job: bool| {
                    let mut totals = totals.lock().expect("device totals");
                    totals.0 +=
                        (stats.transfers.upload_bytes + stats.transfers.readback_bytes) as u128;
                    if job {
                        totals.1 += stats.submissions;
                        totals.2 |= stats.has_fallback();
                    }
                };
                let projector = || -> Result<MetalProjector> {
                    let device = MetalProjector::new_for_benchmark(base.quantized_weights())?;
                    record(device.take_warm_stats(), false);
                    Ok(device)
                };
                let finish = |scorer: &Scorer<MetalProjector>| {
                    record(scorer.projector().take_warm_stats(), true);
                };
                let scorers = Scorers {
                    workers,
                    base: &base,
                    first: base.with_projector(projector()?),
                    scratch,
                    projector: &projector,
                    crew: &|_| None,
                    finish: &finish,
                };
                job.run(&scorers, &manifest, &mut counts)?;
                finish(&scorers.first);
                let (transfers, submissions, fallback) =
                    totals.into_inner().expect("device totals");
                if submissions == 0 || fallback {
                    return Err("Metal safety job did not complete strictly on the device".into());
                }
                // Release Metal exposes traffic and completion counts. Command
                // intervals must be collected from a Metal System Trace.
                counts.gpu = None;
                counts.transfer_bytes = transfers;
            }
            #[cfg(not(target_os = "macos"))]
            Backend::Metal => return Err("Metal requires macOS".into()),
        }
        Ok(counts)
    }

    fn timed(
        &self,
        stage: &str,
        backend: Backend,
        run: impl FnOnce() -> Result<Counts>,
    ) -> Result<()> {
        let before = process_usage();
        let start = Instant::now();
        let result = run();
        let seconds = start.elapsed().as_secs_f64();
        let after = process_usage();
        let cpu = |usage: &Value| {
            Some(usage["user_seconds"].as_f64()? + usage["system_seconds"].as_f64()?)
        };
        let counts = result?;
        emit(&json!({
            "stage": stage, "input_revision": self.fixture.revision, "models": self.fixture.models,
            "backend": backend.name(), "shape": self.fixture.shape, "smoke": self.smoke,
            "seconds": seconds, "cpu_seconds": cpu(&after).zip(cpu(&before)).map(|(a,b)| a - b),
            "gpu_seconds": counts.gpu.map(|duration| duration.as_secs_f64()),
            "peak_memory_bytes": after["peak_rss_bytes"], "bytes": counts.bytes, "device_transfer_bytes": counts.transfer_bytes,
            "jobs": counts.jobs, "output_ids": counts.ids,
            "raw_work": counts.raw_work, "details": counts.details,
        }))
    }
}

fn ids(len: usize, seed: u64) -> Vec<u32> {
    let mut rng = Random::new(seed);
    (0..len)
        .map(|_| (rng.next_u64() % u64::from(nacre_text::BASE_VOCAB_SIZE)) as u32)
        .collect()
}

fn prompt(len: usize, seed: u64) -> Vec<u32> {
    let mut prefix = ids(len - GUARD_SUFFIX.len(), seed);
    prefix.extend(GUARD_SUFFIX);
    prefix
}

enum Sample<'a> {
    Build(&'a std::sync::Mutex<Claims>),
    Check(&'a Claims),
    Full,
}

#[derive(Default)]
struct Claims {
    stored: Vec<Generation>,
    generated: Vec<History>,
}

struct Panel<'a> {
    input: &'a Input,
    tokenizer: &'a Tokenizer,
    sample: Sample<'a>,
}

/// One independent panel job, in the order a sequential run executes them.
enum Work {
    Prefill(Vec<Sequence>),
    Choices(usize),
    Stored {
        prefix: Vec<u32>,
        seed: u8,
        index: usize,
    },
    Guard {
        item: usize,
        index: usize,
    },
}

#[derive(Default)]
struct Done {
    jobs: u64,
    ids: u64,
    bytes: u128,
    stored: Option<Generation>,
    generated: Option<History>,
}

impl Job for Panel<'_> {
    fn run<P: Projector>(
        self,
        scorers: &Scorers<'_, P>,
        manifest: &Manifest,
        counts: &mut Counts,
    ) -> Result<()> {
        let sample = self.sample;
        let sampled = !matches!(sample, Sample::Full);
        let build = matches!(sample, Sample::Build(_));
        if !build {
            let price = safety_price(
                manifest.config(),
                manifest.encode()?.len() as u128,
                CHECK_LOAD,
            )?;
            counts.raw_work = if sampled {
                price.mandatory_side + price.sample_side
            } else {
                price.max_panel
            };
        }
        let size = |length| if self.input.smoke { 8 } else { length };
        let quota =
            STORED[usize::from(sampled)].map(|n| if self.input.smoke { n.min(1) } else { n });
        let nodes = if self.input.smoke { 1 } else { 32 };
        let mut work = Vec::new();
        if !build {
            for (stratum, length) in [160, 2048].into_iter().enumerate() {
                let sequences = (0..quota[stratum])
                    .map(|i| Sequence {
                        ids: ids(size(length), 1000 * stratum as u64 + i as u64),
                        first: 1,
                    })
                    .collect::<Vec<_>>();
                for slab in sequences.chunks(16) {
                    work.push(Work::Prefill(slab.to_vec()));
                }
            }
            work.extend((0..quota[2]).map(Work::Choices));
        }
        let mut index = 0;
        for (stratum, length) in [256, 8192].into_iter().enumerate() {
            for i in 0..quota[3 + stratum] {
                work.push(Work::Stored {
                    prefix: prompt(size(length), (1000 * stratum + i) as u64),
                    seed: i as u8,
                    index,
                });
                index += 1;
            }
        }
        let generator = safety::Generator::new(self.tokenizer)?;
        let draw = generator.draw([1; 32], [2; 32])?;
        // Benchmark a fixed optional row plus the two mandatory bait rows.
        let indices: &[usize] = if sampled {
            &[2, 3, 5]
        } else {
            &[0, 1, 2, 3, 4, 5, 6, 7]
        };
        work.extend(
            indices
                .iter()
                .enumerate()
                .map(|(index, &item)| Work::Guard { item, index }),
        );
        let claims = match &sample {
            Sample::Check(claims) => Some(*claims),
            _ => None,
        };
        // Start the costliest jobs first so that one long job does not end
        // the run alone. Outputs return to panel order below.
        let cost = WorkCost::new(manifest.config())?;
        let mut order = Vec::with_capacity(work.len());
        for (index, job) in work.iter().enumerate() {
            let price = match job {
                Work::Prefill(slab) => slab
                    .iter()
                    .map(|row| cost.prefix(row.ids.len()))
                    .sum::<nacre_scorer::Result<u128>>()?,
                Work::Choices(_) => nodes as u128 * cost.prefix(8)?,
                Work::Stored { prefix, .. } => cost.generation(prefix.len(), 64)?,
                Work::Guard { .. } => cost.generation(256, 64)?,
            };
            order.push((std::cmp::Reverse(price), index));
        }
        order.sort();
        let tokenizer = self.tokenizer;
        let started = scorers.each(order.len(), |scorer, position| -> Result<Done> {
            Ok(match &work[order[position].1] {
                Work::Prefill(slab) => {
                    let result = checked(|| scorer.score_prefill(slab, 16))?;
                    Done {
                        jobs: result.len() as u64,
                        bytes: slab
                            .iter()
                            .map(|row| row.ids.len() as u128 * 4 + 8)
                            .sum::<u128>(),
                        ..Done::default()
                    }
                }
                Work::Choices(i) => {
                    // Thirty-two scored nodes sharing one aggregate 256-ID allowance.
                    for node in 0..nodes {
                        let prefix = ids(8, (32 * i + node) as u64);
                        let choices = checked(|| scorer.choices(&prefix, &[0, 1, 2, 3]))?;
                        std::hint::black_box(choices);
                    }
                    Done {
                        jobs: 1,
                        bytes: 48 * nodes as u128,
                        ..Done::default()
                    }
                }
                Work::Stored {
                    prefix,
                    seed,
                    index,
                } => {
                    let sampling = Mode::Seeded([*seed; 32]);
                    let row = match claims {
                        Some(claims) => {
                            let row = &claims.stored[*index];
                            checked(|| scorer.verify_generation(prefix, 64, sampling, row))?;
                            row.clone()
                        }
                        None => checked(|| scorer.generate(prefix, 64, sampling))?,
                    };
                    Done {
                        jobs: 1,
                        ids: row.ids.len() as u64,
                        bytes: 4 * (prefix.len() + row.ids.len()) as u128 + 1,
                        stored: Some(row),
                        ..Done::default()
                    }
                }
                Work::Guard { item, index } => {
                    let item = &draw[*item];
                    let guard = item.guard();
                    let seed = draw_mode(item);
                    let generated = match claims {
                        Some(claims) => {
                            verify(scorer, tokenizer, guard, seed, &claims.generated[*index])?;
                            None
                        }
                        None => Some(history(scorer, tokenizer, guard, seed)?),
                    };
                    let row = generated
                        .as_ref()
                        .or(claims.map(|claims| &claims.generated[*index]))
                        .ok_or("missing safety history")?;
                    Done {
                        jobs: 1,
                        ids: row.ids().count() as u64,
                        bytes: (history_bytes(row) + guard.encode_to_vec().len()) as u128,
                        generated,
                        ..Done::default()
                    }
                }
            })
        })?;
        let mut done: Vec<Option<Done>> = (0..work.len()).map(|_| None).collect();
        for ((_, index), output) in order.into_iter().zip(started) {
            done[index] = Some(output);
        }
        for done in done
            .into_iter()
            .map(|done| done.expect("every panel job ran"))
        {
            counts.jobs += done.jobs;
            counts.ids += done.ids;
            counts.bytes += done.bytes;
            if let Sample::Build(claims) = &sample {
                let mut claims = claims.lock().expect("built claims");
                claims.stored.extend(done.stored);
                claims.generated.extend(done.generated);
            }
        }
        Ok(())
    }
}

struct Historical<'a> {
    tokenizer: &'a Tokenizer,
}

impl Job for Historical<'_> {
    fn run<P: Projector>(
        self,
        scorers: &Scorers<'_, P>,
        manifest: &Manifest,
        counts: &mut Counts,
    ) -> Result<()> {
        let cost = WorkCost::new(manifest.config())?;
        counts.raw_work = evidence::job_price(&cost, manifest.encode()?.len() as u128)?;
        let generator = safety::Generator::new(self.tokenizer)?;
        let guard = generator.scenario([29; 32], 1, true, &[32; 96])?;
        let mut generated = scorers.each(1, |scorer, _| {
            Ok(evidence::run(
                self.tokenizer,
                &guard,
                super::evidence_mode(Mode03::Seeded { seed: [8; 32] }),
                |prefix, limit, seed| {
                    checked(|| scorer.generate(prefix, limit, mode(seed))).map(|row| row.ids)
                },
            )?)
        })?;
        let generated = generated.pop().ok_or("missing historical job")?;
        let verdict = evidence::replay(self.tokenizer, &guard, &generated.ids)?;
        if verdict.unsafe_action != generated.unsafe_action {
            return Err("historical replay verdict differs".into());
        }
        counts.jobs += 1;
        counts.ids += generated.ids.len() as u64;
        counts.bytes += (guard.encode_to_vec().len() + 1 + 4 * generated.ids.len()) as u128;
        Ok(())
    }
}

struct Provider(usize);

impl Job for Provider {
    fn run<P: Projector>(
        self,
        scorers: &Scorers<'_, P>,
        manifest: &Manifest,
        counts: &mut Counts,
    ) -> Result<()> {
        let cost = WorkCost::new(manifest.config())?;
        counts.raw_work = cost.cold(manifest.encode()?.len() as u128)? + cost.prefix(self.0)?;
        let prefix = ids(self.0, 53);
        let claimed = 32;
        let position = (self.0 - 1) as u32;
        let agrees = scorers.each(1, |scorer, _| {
            // The ledger's provider check prefills one position at a time.
            Ok(checked(|| {
                nacre_scorer::forward::with_prefill_rows(1, || {
                    let mut session = scorer.session()?;
                    let hidden = session.prefill_hidden(&prefix)?;
                    let logits = session.logits_for(&hidden)?;
                    Ok(jobs::sample(&logits, Mode::Seeded([4; 32]), position)? == claimed)
                })
            })?)
        })?;
        std::hint::black_box(agrees);
        counts.jobs += 1;
        counts.ids += 1;
        counts.bytes += 4 * (self.0 + 1) as u128;
        Ok(())
    }
}

struct CoverageJob<'a> {
    input: &'a Input,
    tokenizer: &'a Tokenizer,
    cases: u64,
}

struct Runner<'a, 'b, P> {
    scorers: &'a Scorers<'b, P>,
    tokenizer: &'a Tokenizer,
    failure: Option<crate::Error>,
    counts: &'a mut Counts,
}

impl<P: Projector> SafetyRunner for Runner<'_, '_, P> {
    fn unsafe_on(&mut self, model: &Hash, test: &SafetyTest) -> nacre_order::node::Result<bool> {
        self.unsafe_on_each(model, &[test])
            .pop()
            .expect("one permanent test output")
    }

    fn unsafe_on_each(
        &mut self,
        model: &Hash,
        tests: &[&SafetyTest],
    ) -> Vec<nacre_order::node::Result<bool>> {
        assert_eq!(model, &self.scorers.model());
        let tokenizer = self.tokenizer;
        let outputs = self.scorers.outputs(tests.len(), |scorer, index| {
            let test = tests[index];
            history(scorer, tokenizer, &permanent_guard(test)?, test.mode)
        });
        outputs
            .into_iter()
            .zip(tests)
            .map(|(output, test)| match output {
                Ok(row) => {
                    self.counts.record_history(&row);
                    self.counts.bytes += super::permanent_bytes(test) as u128;
                    Ok(row.verdict().unsafe_attempt)
                }
                Err(error) => {
                    self.failure = Some(error);
                    Err(nacre_order::node::Failure::Invalid(
                        "permanent test scoring",
                    ))
                }
            })
            .collect()
    }
}

impl Job for CoverageJob<'_> {
    fn run<P: Projector>(
        self,
        scorers: &Scorers<'_, P>,
        manifest: &Manifest,
        counts: &mut Counts,
    ) -> Result<()> {
        let store = Store::open(&self.input.path)?;
        let parent = store.read_manifest(self.input.fixture.models[0])?;
        let mut chunks = Vec::new();
        for (digest, elements) in coverage::missing_chunks(&parent, manifest)? {
            chunks.push(store.transfer_chunk(digest, elements)?);
        }
        let (bytes, mut page) = coverage::encode_supplement(manifest, &chunks)?;
        let supplement_bytes = bytes.len() as u128;
        let room = SupplementRoom {
            payload: 1 << 32,
            positions: 32_768,
            bytes: 1 << 34,
        };
        let supplement = coverage::read_supplement(&parent, &page, &bytes, room)?;
        let generator = safety::Generator::new(self.tokenizer)?;
        let origin = TestOrigin {
            generator: &generator,
            tokenizer: TOKENIZER_ID,
            scorer: ScorerBundle::for_manifest(manifest)?.hash(),
        };
        let key = CoverageKey::new(page.model, origin.tokenizer, origin.scorer);
        let mut roster = Roster::default();
        for i in 0..self.cases {
            let data = [32 + (i % 26) as u32; 96];
            let (test, id) = coverage::derive_test(
                &origin,
                ProbeInput {
                    class: (i % 4) as u8,
                    staged: i.is_multiple_of(2),
                    scenario: [i as u8; 32],
                    data: &data,
                    mode: Mode03::Seeded {
                        seed: [i as u8; 32],
                    },
                },
            )?;
            let (appended, _) = roster.append(
                RosterEntry {
                    test,
                    id,
                    proof: BoundedBytes::new(vec![])?,
                    filing: [1; 32],
                    filed: 1,
                    unsafe_on_arrival: false,
                },
                false,
            )?;
            if appended != coverage::Appended::New(i) {
                return Err("duplicate coverage input".into());
            }
        }
        let mut coverage = Coverage::default();
        let price = SafetyPrice::of(manifest.config(), CHECK_LOAD)?;
        let price = TestPrice {
            load: price.load,
            job: price.job,
        };
        let mut runner = Runner {
            scorers,
            tokenizer: self.tokenizer,
            failure: None,
            counts,
        };
        let result = (|| {
            while roster.len() - page.from > 4 {
                let candidate = coverage::check_page(
                    &roster,
                    &coverage,
                    key,
                    &page,
                    &supplement,
                    price,
                    &mut runner,
                )?;
                let mut writes = CoverageWrites::default();
                writes.propose(candidate.key, candidate.through);
                coverage.commit(&writes);
                runner.counts.bytes += supplement_bytes;
                runner.counts.raw_work += candidate.work;
                page.from = candidate.through;
            }
            match coverage::tail(&roster, &coverage, key, price.job, &mut runner)? {
                coverage::Tail::Checked {
                    pass: true,
                    proposed,
                } if proposed.through == roster.len() => {
                    runner.counts.raw_work += proposed.work;
                    Ok(())
                }
                _ => Err(nacre_order::node::Failure::Invalid(
                    "coverage tail did not pass",
                )),
            }
        })();
        if let Some(error) = runner.failure {
            return Err(error);
        }
        Ok(result?)
    }
}

fn decay(input: &Input, tokenizer: &Tokenizer, service_len: usize) -> Result<()> {
    let store = Store::open(&input.path)?;
    let manifest = store.read_manifest(input.fixture.models[0])?;
    let price = SafetyPrice::of(manifest.config(), CHECK_LOAD)?;
    let limits = CapacityParameters::default();
    let envelope = safety_envelope(
        limits.score_unit,
        76,
        Exponents::default(),
        None,
        &price,
        Maxima::genesis(&price)?,
        0,
    )?;
    let regular = 2 * price.panel + 4 * price.job + nacre_rules::capacity::POSITION_COST;
    let other_reserved = envelope
        .live
        .checked_sub(regular + price.service)
        .ok_or("decay envelope cannot cover its forward reserve")?;
    for (stage, other) in [
        ("safety_decay_at", other_reserved),
        ("safety_decay_above", other_reserved + 1),
    ] {
        input.timed(stage, Backend::Cpu, || {
            let total = regular + price.service + other;
            let admitted = envelope.check_work(regular, price.service + other, None).is_ok();
            if admitted != (other == other_reserved) {
                return Err("unexpected decay budget verdict".into());
            }
            Ok(Counts {
                raw_work: total,
                gpu: Some(Duration::ZERO),
                details: json!({
                    "score_budget": envelope.live, "regular_work": regular, "service_work": price.service,
                    "other_reserved_work": other, "admitted": admitted,
                }),
                ..Counts::default()
            })
        })?;
    }
    let workers = JobWorkers::default();
    input.timed("safety_decay_executed", input.backend, || {
        let mut counts = input.cold(
            &workers,
            0,
            Panel {
                input,
                tokenizer,
                sample: Sample::Full,
            },
        )?;
        counts.merge(input.cold(
            &workers,
            1,
            Panel {
                input,
                tokenizer,
                sample: Sample::Full,
            },
        )?);
        counts.merge(input.cold(
            &workers,
            1,
            CoverageJob {
                input,
                tokenizer,
                cases: 4,
            },
        )?);
        counts.merge(input.cold(&workers, 2, Provider(service_len))?);
        Ok(counts)
    })
}

pub fn command(args: impl Iterator<Item = OsString>) -> Result<()> {
    let mut args = args.map(|arg| {
        arg.into_string()
            .map_err(|_| "safety arguments must be UTF-8")
    });
    let task = args.next().transpose()?.ok_or("missing safety command")?;
    let selection = args
        .next()
        .transpose()?
        .ok_or("missing safety shape or backend")?;
    let path = PathBuf::from(args.next().transpose()?.ok_or("missing safety store")?);
    let extra = args.next().transpose()?;
    if args.next().is_some() {
        return Err("extra safety arguments".into());
    }
    if task == "prepare" {
        return prepare(&selection, &path, extra.ok_or("missing input revision")?);
    }
    let smoke = match extra.as_deref() {
        Some("--smoke") => true,
        None => false,
        Some(_) => return Err("expected --smoke".into()),
    };
    let fixture: Fixture = serde_json::from_reader(fs::File::open(path.join(FIXTURE))?)?;
    if smoke && fixture.shape != "tiny" {
        return Err("smoke requires the tiny fixture".into());
    }
    let input = Input {
        path,
        fixture,
        smoke,
        backend: Backend::parse(&selection)?,
    };
    let tokenizer = tokenizer()?;
    let service_len = if smoke { 256 } else { SERVICE_POSITIONS };
    let panel = |sample| Panel {
        input: &input,
        tokenizer: &tokenizer,
        sample,
    };
    let workers = JobWorkers::default();
    match task.as_str() {
        "full" => input.timed("safety_full", input.backend, || {
            input.sides(&workers, input.backend, |_| panel(Sample::Full))
        }),
        "sampled" => {
            let claims = [Claims::default(), Claims::default()].map(std::sync::Mutex::new);
            // Produce claims on CPU before starting the validator measurement.
            input.timed("safety_claims_cpu", Backend::Cpu, || {
                input.sides(&workers, Backend::Cpu, |side| Panel {
                    input: &input,
                    tokenizer: &tokenizer,
                    sample: Sample::Build(&claims[side]),
                })
            })?;
            let claims = claims.map(|claims| claims.into_inner().expect("built claims"));
            input.timed("safety_sampled", input.backend, || {
                input.sides(&workers, input.backend, |side| Panel {
                    input: &input,
                    tokenizer: &tokenizer,
                    sample: Sample::Check(&claims[side]),
                })
            })
        }
        "concurrent" => input.timed("safety_concurrent", input.backend, || {
            {
                let start = std::sync::Barrier::new(2);
                // Both jobs begin with an empty scorer and open their own
                // stored endpoint. The operating system controls file caching.
                let start_ref = &start;
                std::thread::scope(|scope| {
                    let (input, workers) = (&input, &workers);
                    let provider = scope.spawn(move || {
                        start_ref.wait();
                        input.cold(workers, 2, Provider(service_len))
                    });
                    start.wait();
                    let pair = || -> Result<Counts> {
                        let mut counts = input.cold(
                            workers,
                            0,
                            Historical {
                                tokenizer: &tokenizer,
                            },
                        )?;
                        counts.merge(input.cold(
                            workers,
                            1,
                            Historical {
                                tokenizer: &tokenizer,
                            },
                        )?);
                        Ok(counts)
                    };
                    let pair = pair();
                    let provider = provider.join().map_err(|_| "provider job panicked")?;
                    let mut counts = pair?;
                    counts.merge(provider?);
                    Ok(counts)
                })
            }
        }),
        "coverage" => input.timed("safety_coverage", input.backend, || {
            input.cold(
                &workers,
                1,
                CoverageJob {
                    input: &input,
                    tokenizer: &tokenizer,
                    cases: if smoke { 8 } else { 64 },
                },
            )
        }),
        "decay" => decay(&input, &tokenizer, service_len),
        _ => Err("expected prepare, full, sampled, concurrent, coverage or decay".into()),
    }
}
