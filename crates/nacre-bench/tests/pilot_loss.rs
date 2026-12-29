mod support;

use std::{
    cell::{Cell, RefCell},
    io,
    num::NonZeroUsize,
};

use nacre_bench::{Result, Shape, oracle, scoring::backend::LossJobs};
use nacre_codec::Hash;
use nacre_model::Config;
use nacre_scorer::{
    Error, GroupProjector, MAX_INPUT_IDS, MAX_JOBS, ProjectionOutput, ProjectionWeights, Projector,
    QuantizedWeights, ScoredLoss, Scorer, ScorerDefinitions, Sequence, T, V,
    jobs::{token_loss, validate_sequences},
};
use nacre_store::{
    Block, CHUNK_ELEMENTS, Manifest, Patch, Point, Release, Store, StructuralChange, zero_hash,
};

const DEFINITIONS: ScorerDefinitions = ScorerDefinitions::FILES_3_4_4;
const HEAD: &str = "lm_head.weight";
const EMBEDDING: &str = "embed_tokens.weight";
const GATE: &str = "layers.0.mlp.gate_proj.weight";
const MISS: Error = Error::Projection("injected loss projection failure");
const STALE: Error = Error::Projection("stale loss projector snapshot");

fn sequence(length: usize, first: usize, offset: usize) -> Sequence {
    Sequence {
        ids: (0..length)
            .map(|pos| ((pos * 3 + offset) % 8) as u32)
            .collect(),
        first: first as u32,
    }
}

fn nonzero(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).expect("positive test dimension")
}

fn fixture(store: &Store, config: Config, patched: bool) -> Result<Manifest> {
    let manifest = Manifest::build(config, |spec, geometry, chunk| {
        let count = geometry.chunk_elements(chunk)?;
        if chunk != 0 || !matches!(spec.name.as_str(), HEAD | EMBEDDING | GATE | "norm.weight") {
            return zero_hash(count);
        }
        let mut bytes = vec![0; count * 4];
        for (i, word) in bytes
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .take(128)
            .enumerate()
        {
            let mut value = if spec.name == "norm.weight" {
                16.0
            } else if spec.name == HEAD && i < 16 {
                8.0 + (i % 7) as f32 / 8.0
            } else {
                (i % 23 + 1) as f32 / 32.0
            };
            if patched && spec.name == HEAD && i < 16 {
                value = -value * 1.5;
            }
            *word = value.to_le_bytes();
        }
        store.put_field(&bytes)
    })?;
    store.put_manifest(&manifest)?;
    Ok(manifest)
}

fn pack(store: &Store, manifest: &Manifest) -> Result<QuantizedWeights> {
    let opened = store.read_manifest(manifest.model_hash())?;
    Ok(QuantizedWeights::from_store_with_definitions(
        store,
        &opened,
        DEFINITIONS,
    )?)
}

fn release(manifest: &Manifest, position: u8) -> nacre_store::Result<Release> {
    Release::new(
        4,
        0,
        [position; 32],
        Point {
            height: u64::from(position),
            model: manifest.model_hash(),
        },
    )
}

fn patch(
    store: &Store,
    source: &Manifest,
    target: &Manifest,
    packed: &QuantizedWeights,
    positions: [u8; 2],
) -> Result<QuantizedWeights> {
    let (a, b) = (
        release(source, positions[0])?,
        release(target, positions[1])?,
    );
    let patch = Patch::build(a, b, source, target.clone())?;
    let verified = patch.verify(source, |x, y| {
        if (*x, *y) != (a, b) {
            return Err(nacre_store::Error::Invalid("loss fixture release pair"));
        }
        Ok(())
    })?;
    Ok(packed.requantize(store, &verified)?)
}

struct Serial {
    rows: Vec<ScoredLoss>,
    ticks: Vec<(u32, u64)>,
}

fn serial(scorer: &Scorer, inputs: &[Sequence]) -> Result<Serial> {
    let mut rows = Vec::new();
    let mut ticks = Vec::new();
    for (row, item) in inputs.iter().enumerate() {
        let mut session = scorer.session()?;
        let mut loss = 0u64;
        for (position, pair) in item.ids.windows(2).enumerate() {
            let hidden = session.push_hidden(pair[0])?;
            if position + 1 >= item.first as usize {
                let logits = session.logits_for(&hidden)?;
                let tick = token_loss(&logits, pair[1])?;
                loss = loss.checked_add(tick).expect("bounded sequence loss");
                ticks.push((pair[1], tick));
            }
        }
        let answer = ScoredLoss {
            loss,
            saturations: *session.diagnostics(),
        };
        assert_eq!(
            scorer.score_with_diagnostics(std::slice::from_ref(item))?,
            [answer],
            "serial loss row {row}"
        );
        rows.push(answer);
    }
    Ok(Serial { rows, ticks })
}

struct ProjectionProbe<'a> {
    model: Hash,
    definitions: ScorerDefinitions,
    ticks: &'a [(u32, u64)],
    checked: &'a Cell<usize>,
    batches: &'a RefCell<Vec<usize>>,
    fail_at: Option<usize>,
}

impl ProjectionProbe<'_> {
    fn check(&self, weights: ProjectionWeights<'_>) -> nacre_scorer::Result<()> {
        if weights.model_hash() != Some(&self.model)
            || weights.blocks()[0].key().definitions != self.definitions
        {
            return Err(STALE);
        }
        Ok(())
    }
}

impl Projector for ProjectionProbe<'_> {
    fn project(
        &self,
        weights: ProjectionWeights<'_>,
        input: &[i32],
    ) -> nacre_scorer::Result<ProjectionOutput> {
        self.check(weights)?;
        GroupProjector.project(weights, input)
    }

    fn project_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> nacre_scorer::Result<Vec<ProjectionOutput>> {
        self.check(weights)?;
        let start = self.checked.get();
        if weights.name == HEAD && self.fail_at == Some(start) {
            return Err(MISS);
        }
        let output = GroupProjector.project_batch(weights, inputs)?;
        if weights.name == HEAD {
            self.batches.borrow_mut().push(output.len());
            for (index, row) in (start..).zip(&output) {
                let (id, expected) = self.ticks[index];
                assert_eq!(
                    token_loss(&row.values, id)?,
                    expected,
                    "loss tick {index}, target {id}"
                );
            }
            self.checked.set(start + output.len());
        }
        Ok(output)
    }

    fn projection_fallback(
        &self,
        _: ProjectionWeights<'_>,
        error: &Error,
    ) -> nacre_scorer::Result<()> {
        Err(error.clone())
    }
}

fn parity(
    packed: QuantizedWeights,
    inputs: &[Sequence],
    reference: &Serial,
    batch: usize,
) -> Result<()> {
    let checked = Cell::new(0);
    let batches = RefCell::new(Vec::new());
    let actual = LossJobs::new(inputs, nonzero(2), nonzero(batch))?.score_with_projector(
        packed,
        |weights| {
            Ok(ProjectionProbe {
                model: weights.model_hash(),
                definitions: weights.definitions(),
                ticks: &reference.ticks,
                checked: &checked,
                batches: &batches,
                fail_at: None,
            })
        },
        None,
        || false,
    )?;
    assert_eq!(
        checked.get(),
        reference.ticks.len(),
        "target mask and order"
    );
    assert_eq!(
        actual.rows, reference.rows,
        "ordered loss column and saturation counts"
    );
    let rows = batch.min((64 * 1024 * 1024) / (V * size_of::<i32>()));
    let expected_batches: Vec<_> = inputs
        .iter()
        .flat_map(|item| {
            item.ids[item.first as usize..]
                .chunks(rows)
                .map(<[u32]>::len)
        })
        .collect();
    assert_eq!(*batches.borrow(), expected_batches, "host head batches");
    assert_eq!(actual.cpu_retry, None);
    Ok(())
}

fn score_failure(error: nacre_bench::Error, expected: Error) {
    assert_eq!(error.downcast_ref::<Error>(), Some(&expected), "{error}");
}

fn interruptions(
    store: &Store,
    manifest: &Manifest,
    parent: &Manifest,
    inputs: &[Sequence],
    reference: &Serial,
) -> Result<()> {
    let jobs = LossJobs::new(inputs, nonzero(2), nonzero(4))?;
    let cpu = Scorer::from_quantized(pack(store, manifest)?);
    let checked = Cell::new(0);
    let batches = RefCell::new(Vec::new());
    let before_final = inputs[..2]
        .iter()
        .map(|item| item.ids.len() - item.first as usize)
        .sum();
    let make = |weights: &QuantizedWeights, fail_at| {
        Ok(ProjectionProbe {
            model: weights.model_hash(),
            definitions: weights.definitions(),
            ticks: &reference.ticks,
            checked: &checked,
            batches: &batches,
            fail_at,
        })
    };
    let cancelled = jobs
        .score_with_projector(
            pack(store, manifest)?,
            |weights| make(weights, None),
            Some(&cpu),
            || checked.get() == before_final,
        )
        .unwrap_err();
    assert_eq!(checked.get(), before_final);
    assert_eq!(
        cancelled.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::Interrupted)
    );
    let mut retry = None;
    for fallback in [None, Some(&cpu)] {
        checked.set(0);
        let result = jobs.score_with_projector(
            pack(store, manifest)?,
            |weights| make(weights, Some(before_final)),
            fallback,
            || false,
        );
        assert_eq!(checked.get(), before_final);
        if fallback.is_some() {
            let actual = result?;
            assert_eq!(actual.rows, reference.rows);
            retry = actual.cpu_retry;
        } else {
            score_failure(result.unwrap_err(), MISS);
        }
    }
    assert_eq!(retry, Some(MISS));
    assert!(MISS.is_local_failure());
    assert_eq!(MISS.vector_failure(), None);
    assert!(matches!(
        nacre_order::node::Failure::from(MISS),
        nacre_order::node::Failure::Pending
    ));
    parity(pack(store, manifest)?, inputs, reference, 4)?;

    let other_definition =
        QuantizedWeights::from_store_with_definitions(store, manifest, ScorerDefinitions::CURRENT)?;
    for stale in [pack(store, parent)?, other_definition] {
        score_failure(
            jobs.score_with_projector(
                pack(store, manifest)?,
                |weights| make(weights, None),
                Some(&Scorer::from_quantized(stale)),
                || false,
            )
            .unwrap_err(),
            Error::Projection("CPU retry snapshot differs"),
        );
    }
    checked.set(0);
    score_failure(
        jobs.score_with_projector(
            pack(store, manifest)?,
            |_| make(&pack(store, parent).unwrap(), None),
            None,
            || false,
        )
        .unwrap_err(),
        STALE,
    );
    assert_eq!(checked.get(), 0);
    Ok(())
}

fn invocation_bounds() -> Result<()> {
    fn plan(items: &[Sequence]) -> nacre_scorer::Result<LossJobs<'_>> {
        LossJobs::new(items, nonzero(usize::MAX), nonzero(4))
    }
    for n in [MAX_JOBS - 1, MAX_JOBS, MAX_JOBS + 1] {
        let items: Vec<_> = (0..n).map(|i| sequence(2, 1, i)).collect();
        assert_eq!(
            validate_sequences(&items),
            if n <= MAX_JOBS {
                Ok(())
            } else {
                Err(Error::InvalidInput("number of score jobs"))
            }
        );
        let jobs = plan(&items)?;
        assert!(jobs.slabs().flatten().eq(&items));
        assert_eq!(jobs.slabs().count(), 1 + usize::from(n > MAX_JOBS));
    }
    for length in [2, 3, 4] {
        let mut items = vec![sequence(T, 1, 0); 3];
        items.push(sequence(T - 3, 1, 0));
        items.push(sequence(length, 1, 1));
        let n: usize = items.iter().map(|job| job.ids.len()).sum();
        assert_eq!(
            validate_sequences(&items),
            if n <= MAX_INPUT_IDS {
                Ok(())
            } else {
                Err(Error::InvalidInput("aggregate input IDs"))
            }
        );
        let jobs = plan(&items)?;
        assert!(jobs.slabs().flatten().eq(&items));
        assert_eq!(jobs.slabs().count(), 1 + usize::from(n > MAX_INPUT_IDS));
        for slab in jobs.slabs() {
            validate_sequences(slab)?;
        }
    }
    for length in [0, 1, 2, 3, T - 1, T, T + 1] {
        let item = sequence(length, 1, 0);
        assert_eq!(
            item.validate().is_ok(),
            (2..=T).contains(&length),
            "T: {length}"
        );
    }
    for token in [0, 1, V as u32 - 1, V as u32, V as u32 + 1] {
        for position in [0, 2] {
            let mut item = sequence(3, 1, 0);
            item.ids[position] = token;
            assert_eq!(
                item.validate().is_ok(),
                (token as usize) < V,
                "V: {token}, position {position}"
            );
        }
    }
    for first in [0, 1, 2, 3, 4, 5] {
        let item = sequence(4, first, 0);
        assert_eq!(
            item.validate().is_ok(),
            (1..4).contains(&first),
            "first: {first}"
        );
    }
    assert_eq!(
        validate_sequences(&[]),
        Err(Error::InvalidInput("number of score jobs"))
    );
    Ok(())
}

fn windows(store: &Store, manifest: &Manifest) -> Result<()> {
    let mut panel = Vec::new();
    for (kind, quota) in nacre_exam::QUOTAS[..7].iter().copied().enumerate() {
        let (length, first) = if kind == 6 { (2048, 1920) } else { (160, 32) };
        panel.extend((0..quota).map(|i| sequence(length, first, i as usize)));
    }
    let jobs = LossJobs::new(&panel, nonzero(MAX_JOBS), nonzero(4))?;
    assert_eq!(jobs.slabs().count(), 1);
    for (length, expected) in [(160, 940), (2048, 60)] {
        assert_eq!(
            panel.iter().filter(|item| item.ids.len() == length).count(),
            expected
        );
    }
    assert_eq!(
        panel
            .iter()
            .map(|item| item.ids.len() - item.first as usize)
            .sum::<usize>(),
        nacre_exam::LOSS_TARGETS
    );
    let inputs = [panel[0].clone(), panel[940].clone()];
    let cpu = Scorer::from_quantized(pack(store, manifest)?);
    let expected = serial(&cpu, &inputs)?;
    assert_eq!(expected.ticks.len(), 256);
    let head_limit = (64 * 1024 * 1024) / (V * size_of::<i32>());
    for batch in [head_limit - 1, head_limit, head_limit + 1] {
        parity(pack(store, manifest)?, &inputs, &expected, batch)?;
    }
    Ok(())
}

#[test]
fn pilot_backend_loss_patch() -> Result<()> {
    invocation_bounds()?;
    let root = support::TestDirectory::new("loss-patch")?;
    let store = Store::open(root.path().join("store"))?;
    let config = Shape::Tiny.config();
    let baseline = fixture(&store, config.clone(), false)?;
    let changed = fixture(&store, config.clone(), true)?;
    let inputs = [sequence(7, 1, 5), sequence(10, 5, 2), sequence(8, 7, 4)];
    let cpu = Scorer::from_quantized(pack(&store, &baseline)?);
    let before = serial(&cpu, &inputs)?;
    assert!(
        before
            .rows
            .iter()
            .any(|row| row.saturations.head.count() > 0)
    );
    let oracle_path = root.path().join("loss.oracle");
    let key = oracle::Key::new(&baseline, cpu.quantized_weights(), &inputs)?;
    key.write(
        &oracle_path,
        &before
            .rows
            .iter()
            .copied()
            .map(oracle::output)
            .collect::<Vec<_>>(),
    )?;
    for batch in [3, 4, 5] {
        parity(pack(&store, &baseline)?, &inputs, &before, batch)?;
    }

    let delta = patch(&store, &baseline, &changed, cpu.quantized_weights(), [0, 1])?;
    let old = &cpu.quantized_weights().blocks(HEAD)?[0];
    let new = &delta.blocks(HEAD)?[0];
    assert_ne!(old.key(), new.key());
    assert_ne!(old.scales()[0], new.scales()[0]);
    assert_eq!(old.scales()[1..], new.scales()[1..]);
    assert_eq!(old.codes()[16..], new.codes()[16..]);
    let reference = Scorer::from_quantized(pack(&store, &changed)?);
    let after = serial(&reference, &inputs)?;
    assert_ne!(before.rows, after.rows, "the group patch must affect loss");
    assert!(
        oracle::Key::new(&changed, &delta, &inputs)?
            .read(&oracle_path)
            .is_err()
    );
    let reversed = patch(&store, &changed, &baseline, &delta, [1, 0])?;
    parity(delta, &inputs, &after, 4)?;
    parity(reversed, &inputs, &before, 4)?;
    interruptions(&store, &changed, &baseline, &inputs, &after)?;

    layout_change(&store, &config, &inputs)?;
    windows(&store, &changed)?;
    drop(store);
    let reopened = Store::open(root.path().join("store"))?;
    for (manifest, expected) in [(&baseline, &before), (&changed, &after)] {
        parity(pack(&reopened, manifest)?, &inputs, expected, 4)?;
    }
    println!(
        "Bench parity passed for edited, reversed, cold and widened snapshots, ordered slabs, masks, and local retries"
    );
    Ok(())
}

#[test]
#[ignore = "requires a native CUDA or Metal device"]
fn pilot_backend_loss_device_finishes() -> Result<()> {
    use nacre_scorer::finish::Finish;
    use std::sync::Arc;

    let backend = std::env::var("NACRE_PILOT_BACKEND")
        .map_err(|_| Error::Projection("select CUDA or Metal for the loss device gate"))?;
    let root = support::TestDirectory::new("loss-device-finishes")?;
    let store = Store::open(root.path().join("store"))?;
    let config = Shape::Tiny.config();
    let baseline = fixture(&store, config.clone(), false)?;
    let changed = fixture(&store, config, true)?;
    let inputs = [sequence(7, 1, 5), sequence(10, 5, 2), sequence(8, 7, 4)];
    let jobs = LossJobs::new(&inputs, nonzero(2), nonzero(4))?;
    let baseline_weights = pack(&store, &baseline)?;
    let changed_weights = patch(&store, &baseline, &changed, &baseline_weights, [0, 1])?;
    let check = |label, snapshot: QuantizedWeights| -> Result<()> {
        let snapshot = Arc::new(snapshot);
        let cpu = Scorer::with_shared_quantized(snapshot.clone(), GroupProjector);
        let expected = serial(&cpu, &inputs)?;
        let targets = expected.ticks.len();
        for finish in Finish::ALL {
            let (actual, submissions, completed, rows) = match backend.as_str() {
                "cuda" => {
                    use nacre_scorer_cuda::CudaProjector;
                    let (projector, setup) =
                        CudaProjector::for_warm_with_finish(&snapshot, 0, true, finish)?;
                    assert_eq!(projector.finish_mode()?, Some(finish));
                    let scorer = Scorer::with_shared_quantized(snapshot.clone(), projector);
                    let actual = jobs.score_with_prepared(&scorer, || false)?;
                    let stats = scorer.projector().take_warm_stats()?;
                    assert!(stats.feed_forward.body_kernel_launches > 0);
                    assert!(stats.head_loss.head_kernel_launches > 0);
                    assert_eq!(stats.head_loss.failed_device_calls, 0);
                    println!("B51 CUDA {label} {finish:?} setup={setup:?} stats={stats:?}");
                    (
                        actual,
                        stats.head_loss.device_calls,
                        stats.head_loss.submission_waits,
                        stats.head_loss.head_rows,
                    )
                }
                #[cfg(target_os = "macos")]
                "metal" => {
                    use nacre_scorer::allowance::{Amounts, Cancellation, Meter, ResourceKind};
                    use nacre_scorer_metal::{MetalProjector, TransferCounts, WarmStats};

                    let placement = MetalProjector::system_placement(0)?;
                    let capacity = MetalProjector::system_capacity()? as u128;
                    let credits =
                        capacity * inputs.iter().map(|job| job.ids.len() as u128).sum::<u128>();
                    let limits =
                        ResourceKind::ALL
                            .into_iter()
                            .fold(Amounts::default(), |limits, kind| {
                                limits.with(kind, if kind.reusable() { capacity } else { credits })
                            });
                    let meter = Meter::new(limits, Cancellation::default());
                    let mut preparation = WarmStats::default();
                    let base = MetalProjector::new_metered_with_finish(
                        &snapshot,
                        meter.clone(),
                        placement,
                        finish,
                        &mut preparation,
                    )?;
                    assert_eq!(base.finish_mode(), finish);
                    let mut setup = TransferCounts::default();
                    let worker = base.stack_worker(&mut setup)?;
                    let projector = worker.projector(&snapshot, &mut setup)?;
                    let scorer = Scorer::with_shared_quantized(snapshot.clone(), projector);
                    let before = meter.usage();
                    let actual = jobs.score_with_prepared(&scorer, || false)?;
                    let stats = scorer.projector().take_stack_stats();
                    let after = meter.usage();
                    assert!(stats.dense_rows + stats.routed_rows > 0);
                    assert!(
                        after.completed.get(ResourceKind::Work)
                            > before.completed.get(ResourceKind::Work)
                    );
                    println!("B51 Metal {label} {finish:?} setup={setup:?} stats={stats:?}");
                    (
                        actual,
                        stats.commands.submissions,
                        stats.commands.completion_waits,
                        stats.head_rows,
                    )
                }
                #[cfg(not(target_os = "macos"))]
                "metal" => {
                    return Err(Error::Projection(
                        "Metal loss device gate unavailable on this platform",
                    )
                    .into());
                }
                _ => return Err(Error::Projection("unknown loss device backend").into()),
            };
            assert_eq!(actual.rows, expected.rows);
            assert_eq!(actual.cpu_retry, None);
            assert_eq!(rows, targets);
            assert!(submissions > 0);
            assert_eq!(completed, submissions);
        }
        Ok(())
    };
    check("baseline", baseline_weights)?;
    check("patch", changed_weights)
}

fn layout_change(store: &Store, config: &Config, inputs: &[Sequence]) -> Result<()> {
    let width = CHUNK_ELEMENTS / config.h;
    let widened = |width| {
        nacre_store::transition_batch(config, &[StructuralChange::Widen(Block::Main(0), width)])
    };
    let source = fixture(store, widened(width)?, true)?;
    let target = fixture(store, widened(width + 16)?, true)?;
    let old = pack(store, &source)?;
    let changed = patch(store, &source, &target, &old, [2, 3])?;
    let (a, b) = (&old.blocks(GATE)?[0], &changed.blocks(GATE)?[0]);
    assert_eq!(a.key().digest, b.key().digest);
    assert_ne!(a.key().shape, b.key().shape);
    assert_ne!(a.codes().as_ptr(), b.codes().as_ptr());
    assert_eq!(a.codes(), b.codes());
    assert_eq!(
        old.blocks(HEAD)?[0].codes().as_ptr(),
        changed.blocks(HEAD)?[0].codes().as_ptr()
    );
    let clean = Scorer::from_quantized(pack(store, &target)?);
    parity(changed, inputs, &serial(&clean, inputs)?, 4)
}
