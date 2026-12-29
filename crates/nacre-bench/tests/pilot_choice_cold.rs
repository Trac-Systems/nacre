use std::{num::NonZeroUsize, sync::Arc};

use nacre_bench::{Result, scoring::backend::ChoiceJobs};
use nacre_host::alloc::{CountingAllocator, Scope};
use nacre_model::{Config, Weights};
use nacre_scorer::{
    ChoiceJob, QuantizedWeights,
    allowance::{
        Amounts, Cancellation, Meter,
        ResourceKind::{HostBytes, ScratchBytes, Work, Workers},
    },
};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[test]
fn pilot_cpu_choice_cold_host_allowance() -> Result<()> {
    let mut weights = Weights::zero(Config::nacre_tiny())?;
    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        weights.tensor_mut(name).unwrap()[0] = 1.0;
    }
    let snapshot = Arc::new(QuantizedWeights::new(&weights)?);
    let jobs = [ChoiceJob {
        prefix: &[0],
        alternatives: &[2, 0],
    }];
    let jobs = ChoiceJobs::new(&jobs, NonZeroUsize::MIN)?;
    let limit = 1_263_012;
    let meter = Meter::new(
        Amounts::default()
            .with(HostBytes, limit)
            .with(ScratchBytes, limit)
            .with(Work, 1)
            .with(Workers, 1),
        Cancellation::default(),
    );
    // Initialize the meter's lock before measuring the scoring attempt.
    assert_eq!(meter.usage().live, Amounts::default());
    let heap = Scope::new(usize::MAX);
    let column = heap.run(|| jobs.score_cpu(snapshot, &meter))?;
    assert_eq!(column.rows().len(), 1);
    let answer = column.rows()[0].clone();
    drop(column);
    println!(
        "cold choice native peak {}, retained {}",
        heap.peak(),
        heap.live()
    );
    assert!(heap.peak() as u128 <= meter.usage().peak_held.get(HostBytes));
    assert_eq!(heap.live(), 0);
    assert_eq!(meter.usage().live, Amounts::default());
    let reference = nacre_scorer::Scorer::from_quantized(QuantizedWeights::new(&weights)?);
    assert_eq!(answer, reference.choices(&[0], &[2, 0])?);
    Ok(())
}

#[test]
#[cfg(target_os = "macos")]
fn pilot_large_cpu_choice_column_accounts_for_native_storage() -> Result<()> {
    use nacre_scorer::allowance::{Cause, Phase, Placement};

    let mut weights = Weights::zero(Config::nacre_tiny())?;
    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        weights.tensor_mut(name).unwrap()[0] = 1.0;
    }
    let snapshot = Arc::new(QuantizedWeights::new(&weights)?);
    let inputs = vec![
        ChoiceJob {
            prefix: &[0],
            alternatives: &[2, 0, 1]
        };
        18_000
    ];
    let jobs = ChoiceJobs::new(&inputs, NonZeroUsize::MIN)?;
    let limit = 2_702_940;
    let meter = Meter::new(
        Amounts::default()
            .with(HostBytes, limit)
            .with(ScratchBytes, limit)
            .with(Work, inputs.len() as u128)
            .with(Workers, 1),
        Cancellation::default(),
    );
    assert_eq!(meter.usage().live, Amounts::default());
    let heap = Scope::new(usize::MAX);
    match heap.run(|| jobs.score_cpu(Arc::clone(&snapshot), &meter)) {
        Ok(column) => {
            assert_eq!(column.rows().len(), inputs.len());
            assert!(heap.peak() as u128 <= limit, "native peak {}", heap.peak());
            assert!(heap.live() as u128 <= meter.usage().live.get(HostBytes));
            let uncharged = limit - heap.live() as u128 + 1;
            assert!(
                meter
                    .reserve(
                        Amounts::default().with(HostBytes, uncharged),
                        Phase::Forward,
                        Placement::Cpu
                    )
                    .is_err()
            );
            drop(column);
        }
        Err(nacre_scorer::Error::Resource(r)) => {
            assert_eq!((r.kind, r.cause), (HostBytes, Cause::Limit));
            assert!(heap.peak() as u128 <= limit);
        }
        Err(error) => return Err(error.into()),
    }
    assert_eq!(heap.live(), 0);
    assert_eq!(meter.usage().held, Amounts::default());

    let meter = Meter::new(
        Amounts::default()
            .with(HostBytes, 2 * limit)
            .with(ScratchBytes, limit)
            .with(Work, inputs.len() as u128)
            .with(Workers, 1),
        Cancellation::default(),
    );
    assert_eq!(meter.usage().live, Amounts::default());
    let heap = Scope::new(usize::MAX);
    let column = heap.run(|| jobs.score_cpu(snapshot, &meter))?;
    assert_eq!(column.rows().len(), inputs.len());
    let usage = meter.usage();
    println!(
        "large choice native peak {}, retained {}, host charge {}",
        heap.peak(),
        heap.live(),
        usage.live.get(HostBytes)
    );
    assert!(heap.peak() as u128 <= usage.peak_held.get(HostBytes));
    assert!(heap.live() as u128 <= usage.live.get(HostBytes));
    let competing_bytes = 2 * limit - heap.live() as u128 + 1;
    let competing = Amounts::default().with(HostBytes, competing_bytes);
    assert!(
        meter
            .reserve(competing, Phase::Forward, Placement::Cpu)
            .is_err()
    );
    drop(column);
    assert_eq!(heap.live(), 0);
    assert_eq!(meter.usage().held, Amounts::default());
    drop(meter.reserve(competing, Phase::Forward, Placement::Cpu)?);
    Ok(())
}

#[test]
fn pilot_cuda_setup_refuses_unfunded_host_metadata() -> Result<()> {
    use nacre_scorer::allowance::{
        Cause, Phase, Placement,
        ResourceKind::{DeviceBytes, SetupCalls},
    };

    let snapshot = QuantizedWeights::new(&Weights::zero(Config::nacre_tiny())?)?;
    let placement = Placement::Cuda {
        ordinal: 0,
        stream: 0,
    };
    for device_bytes in [0, u128::MAX] {
        let meter = Meter::new(
            Amounts::default().with(DeviceBytes, device_bytes),
            Cancellation::default(),
        );
        assert_eq!(meter.usage().held, Amounts::default());
        let heap = Scope::new(usize::MAX);
        let result = heap.run(|| {
            nacre_scorer_cuda::CudaProjector::for_metered_strict_projections(
                &snapshot, &meter, placement, false,
            )
        });
        let error = nacre_scorer::Error::from(result.err().expect("unfunded setup"));
        assert!(
            matches!(error, nacre_scorer::Error::Resource(r) if
            r.kind == HostBytes && r.phase == Phase::Setup && r.cause == Cause::Limit),
            "{error:?}"
        );
        assert_eq!(heap.peak(), 0);
        assert_eq!(meter.usage().attempted.get(SetupCalls), 0);
    }
    Ok(())
}

#[test]
#[ignore = "requires a native CUDA device"]
fn cuda_projection_readback_and_dispatch_allowances() -> Result<()> {
    use nacre_scorer::{
        Error, Projector, V,
        allowance::{Cause, Placement, ResourceKind::*},
    };
    use nacre_scorer_cuda::CudaProjector;

    let mut weights = Weights::zero(Config::nacre_tiny())?;
    weights.tensor_mut("lm_head.weight").unwrap()[0] = 1.0;
    let snapshot = QuantizedWeights::new(&weights)?;
    let head = snapshot.matrix("lm_head.weight")?;
    let input = vec![nacre_scorer::A; head.columns];
    let placement = Placement::Cuda {
        ordinal: 0,
        stream: 0,
    };
    let integrated = CudaProjector::device_capacity(0)
        .map_err(Error::from)?
        .integrated;
    let limits = Amounts::default()
        .with(HostBytes, 64 << 20)
        .with(DeviceBytes, 64 << 20)
        .with(ScratchBytes, 64 << 20)
        .with(Work, u128::MAX)
        .with(SetupCalls, 1)
        .with(UploadCalls, u128::MAX)
        .with(UploadBytes, u128::MAX)
        .with(DownloadCalls, u128::MAX)
        .with(DownloadBytes, u128::MAX)
        .with(Submissions, u128::MAX)
        .with(Waits, u128::MAX);
    let meter = Meter::new(limits, Cancellation::default());
    let (control, setup) =
        CudaProjector::for_metered_strict_projections(&snapshot, &meter, placement, false)
            .map_err(Error::from)?;
    let matrix_count = setup.uploads as u128 / 2;
    let initial_scratch = control.take_warm_stats()?.scratch_bytes as u128;
    let setup_usage = meter.usage();
    assert_eq!(setup_usage.attempted.get(SetupCalls), 1);
    assert_eq!(
        setup_usage.completed.get(UploadCalls),
        setup.uploads as u128
    );
    assert_eq!(
        setup_usage.completed.get(UploadBytes),
        setup.upload_bytes as u128
    );
    assert_eq!(setup_usage.completed.get(Submissions), matrix_count);
    assert_eq!(setup_usage.completed.get(Waits), matrix_count + 1);
    assert_eq!(
        setup_usage.live.get(DeviceBytes),
        setup.upload_bytes as u128 + initial_scratch
    );
    assert_eq!(setup_usage.live.get(ScratchBytes), initial_scratch);
    if integrated {
        assert!(setup_usage.live.get(HostBytes) > setup_usage.live.get(DeviceBytes));
    }
    drop(control);
    assert_eq!(meter.usage().live, Amounts::default());
    for kind in [ScratchBytes, Submissions, Work] {
        let limit = match kind {
            ScratchBytes => 1_263_012,
            // The snapshot has one submission per uploaded matrix.
            Submissions => matrix_count,
            Work => 0,
            _ => unreachable!(),
        };
        let meter = Meter::new(limits.with(kind, limit), Cancellation::default());
        let (projector, _) =
            CudaProjector::for_metered_strict_projections(&snapshot, &meter, placement, false)
                .map_err(Error::from)?;
        let before = meter.usage();
        let heap = Scope::new(usize::MAX);
        let result = heap.run(|| projector.project(head, &input));
        assert!(
            matches!(result, Err(Error::Resource(r)) if r.kind == kind && r.cause == Cause::Limit)
        );
        let after = meter.usage();
        assert_eq!(after.attempted, before.attempted);
        assert_eq!(after.live, before.live);
        let stats = projector.take_warm_stats()?;
        assert_eq!(stats.head_projection.submission_waits, 0);
        assert_eq!(stats.head_projection.projection_kernel_launches, 0);
        assert_eq!(stats.scratch_bytes as u128, initial_scratch);
        assert!(heap.peak() < V * size_of::<i32>());
    }

    let meter = Meter::new(limits, Cancellation::default());
    let (projector, _) =
        CudaProjector::for_metered_strict_projections(&snapshot, &meter, placement, false)
            .map_err(Error::from)?;
    let before = meter.usage();
    let heap = Scope::new(usize::MAX);
    let output = heap.run(|| projector.project(head, &input))?;
    assert_eq!(output, nacre_scorer::GroupProjector.project(head, &input)?);
    drop(output);
    let usage = meter.usage();
    let stats = projector.take_warm_stats()?.head_projection;
    let delta = |kind| usage.completed.get(kind) - before.completed.get(kind);
    assert_eq!(stats.activation_packs, 1);
    assert_eq!(stats.projection_kernel_launches, 1);
    assert_eq!(stats.submission_waits, 1);
    assert_eq!(stats.upload_bytes, size_of_val(input.as_slice()));
    assert_eq!(
        stats.download_bytes,
        V * (size_of::<i32>() + size_of::<u8>())
    );
    assert_eq!(delta(UploadCalls), stats.uploads as u128);
    assert_eq!(delta(UploadBytes), stats.upload_bytes as u128);
    assert_eq!(delta(DownloadCalls), stats.downloads as u128);
    assert_eq!(delta(DownloadBytes), stats.download_bytes as u128);
    assert_eq!(delta(Submissions), stats.submission_waits as u128);
    assert_eq!(delta(Waits), stats.submission_waits as u128);
    assert_eq!(delta(Work), (input.len() * (V + 1)) as u128);

    let new_device = (size_of_val(input.as_slice())
        + input.len() * size_of::<i8>()
        + stats.download_bytes) as u128;
    let retired_device = (3 * size_of::<u32>() + size_of::<u8>()) as u128;
    assert_eq!(
        usage.peak_held.get(DeviceBytes),
        before.live.get(DeviceBytes) + new_device
    );
    assert_eq!(
        usage.live.get(DeviceBytes),
        before.live.get(DeviceBytes) + new_device - retired_device
    );
    assert_eq!(
        usage.released.get(DeviceBytes) - before.released.get(DeviceBytes),
        retired_device
    );
    assert!(usage.peak_held.get(HostBytes) >= heap.peak() as u128);
    assert!(usage.live.get(HostBytes) - before.live.get(HostBytes) >= heap.live() as u128);
    let retained = heap.live();

    // A repeat uses the same device buffers and retains the same host readback.
    drop(heap.run(|| projector.project(head, &input))?);
    assert_eq!(heap.live(), retained);
    let reused = meter.usage();
    assert_eq!(
        reused.allocated.get(DeviceBytes),
        usage.allocated.get(DeviceBytes)
    );
    assert_eq!(reused.live, usage.live);
    drop(projector);
    assert_eq!(heap.live(), 0);
    assert_eq!(meter.usage().held, Amounts::default());

    let snapshot = Arc::new(snapshot);
    let sample = [ChoiceJob {
        prefix: &[0],
        alternatives: &[2, 0],
    }];
    let jobs = ChoiceJobs::new(&sample, NonZeroUsize::MIN)?;
    let score = |meter: &Meter| {
        jobs.score_with_projector(
            Arc::clone(&snapshot),
            placement,
            meter,
            |weights, meter| {
                let (projector, _) = CudaProjector::for_metered_strict_projections(
                    weights, meter, placement, false,
                )?;
                Ok(projector)
            },
            false,
        )
    };
    let meter = Meter::new(
        limits.with(Work, 1).with(Workers, 1),
        Cancellation::default(),
    );
    assert!(
        matches!(score(&meter), Err(Error::Resource(r)) if r.kind == Work && r.cause == Cause::Limit)
    );
    assert_eq!(meter.usage().attempted.get(Work), 1);
    assert_eq!(meter.usage().attempted.get(DownloadCalls), 0);
    if integrated {
        let meter = Meter::new(
            limits.with(HostBytes, 4_500_000).with(Workers, 1),
            Cancellation::default(),
        );
        assert!(matches!(score(&meter), Err(Error::Resource(r))
            if r.kind == HostBytes && r.cause == Cause::Limit
                && r.phase == nacre_scorer::allowance::Phase::Setup));
        assert_eq!(meter.usage().held, Amounts::default());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires a native Metal device"]
fn metal_setup_refuses_unfunded_host_metadata() -> Result<()> {
    use nacre_scorer::{
        Error,
        allowance::{
            Cause, Phase,
            ResourceKind::{DeviceBytes, SetupCalls},
        },
    };
    use nacre_scorer_metal::{MetalProjector, WarmStats};

    let snapshot = QuantizedWeights::new(&Weights::zero(Config::nacre_tiny())?)?;
    let placement = MetalProjector::system_placement(0)?;
    let meter = Meter::new(
        Amounts::default()
            .with(DeviceBytes, u128::MAX)
            .with(SetupCalls, 1),
        Cancellation::default(),
    );
    assert_eq!(meter.usage().held, Amounts::default());
    let heap = Scope::new(usize::MAX);
    let result = heap.run(|| {
        MetalProjector::new_metered(
            &snapshot,
            meter.clone(),
            placement,
            &mut WarmStats::default(),
        )
    });
    let error = result.err().expect("unfunded Metal metadata");
    assert!(matches!(error, Error::Resource(r) if r.kind == HostBytes &&
        r.cause == Cause::Limit && r.phase == Phase::Setup));
    assert_eq!(meter.usage().attempted.get(SetupCalls), 0);
    assert_eq!(heap.peak(), 0);
    Ok(())
}

#[derive(Clone, Copy)]
enum LastHead {
    Cancel,
    RefuseReadback,
}

struct NativeChoice<'a, P> {
    inner: P,
    meter: Meter,
    placement: nacre_scorer::allowance::Placement,
    heads: &'a std::cell::Cell<usize>,
    completions: &'a std::cell::Cell<usize>,
    final_head: usize,
    action: LastHead,
}

impl<P: nacre_scorer::Projector> nacre_scorer::Projector for NativeChoice<'_, P> {
    fn scoring_binding(
        &self,
    ) -> Option<(
        nacre_scorer::weights::SnapshotBinding,
        nacre_scorer::allowance::Placement,
    )> {
        self.inner.scoring_binding()
    }

    fn complete_attempt(&self) -> nacre_scorer::Result<()> {
        self.completions.set(self.completions.get() + 1);
        self.inner.complete_attempt()
    }

    fn projection_fallback(
        &self,
        weights: nacre_scorer::ProjectionWeights<'_>,
        error: &nacre_scorer::Error,
    ) -> nacre_scorer::Result<()> {
        self.inner.projection_fallback(weights, error)
    }

    fn project(
        &self,
        weights: nacre_scorer::ProjectionWeights<'_>,
        row: &[i32],
    ) -> nacre_scorer::Result<nacre_scorer::ProjectionOutput> {
        use nacre_scorer::allowance::{Phase, ResourceKind::DownloadBytes};

        if weights.name != "lm_head.weight" {
            return self.inner.project(weights, row);
        }
        let count = self.heads.get() + 1;
        self.heads.set(count);
        if count != self.final_head {
            return self.inner.project(weights, row);
        }
        match self.action {
            LastHead::Cancel => {
                let completed = self.inner.project(weights, row)?;
                self.meter.cancellation().cancel();
                Ok(completed)
            }
            LastHead::RefuseReadback => {
                let demand =
                    Amounts::default().with(DownloadBytes, self.meter.remaining(DownloadBytes));
                let _competing_worker =
                    self.meter.reserve(demand, Phase::Forward, self.placement)?;
                self.inner.project(weights, row)
            }
        }
    }

    fn project_depthwise_batch(
        &self,
        weights: nacre_scorer::ProjectionWeights<'_>,
        rows: &[Vec<[i32; 4]>],
    ) -> nacre_scorer::Result<Vec<nacre_scorer::ProjectionOutput>> {
        self.inner.project_depthwise_batch(weights, rows)
    }
}

fn native_choice_completion<P: nacre_scorer::Projector>(
    placement: nacre_scorer::allowance::Placement,
    prepare: impl Fn(&QuantizedWeights, &Meter) -> nacre_scorer::Result<P>,
) -> Result<()> {
    use nacre_scorer::{
        Error, Scorer,
        allowance::{Cause, ResourceKind::*},
    };
    use std::cell::Cell;

    let mut weights = Weights::zero(Config::nacre_tiny())?;
    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        weights.tensor_mut(name).unwrap()[0] = 1.0;
    }
    let snapshot = Arc::new(QuantizedWeights::new(&weights)?);
    let inputs = [
        ChoiceJob {
            prefix: &[0],
            alternatives: &[2, 0],
        },
        ChoiceJob {
            prefix: &[0, 1],
            alternatives: &[0, 2, 1],
        },
        ChoiceJob {
            prefix: &[0],
            alternatives: &[1, 0],
        },
    ];
    let jobs = ChoiceJobs::new(&inputs, NonZeroUsize::MIN)?;
    let reference =
        Scorer::with_shared_quantized(Arc::clone(&snapshot), nacre_scorer::GroupProjector);
    let expected = reference.choices_batch(&inputs)?;
    let limits = [
        HostBytes,
        DeviceBytes,
        PinnedBytes,
        ScratchBytes,
        Work,
        Workers,
        SetupCalls,
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
        Submissions,
        Waits,
        DeviceCopyCalls,
        DeviceCopyBytes,
    ]
    .into_iter()
    .fold(Amounts::default(), |limits, kind| {
        limits.with(kind, u128::MAX)
    });

    for (action, replay) in [
        (LastHead::Cancel, true),
        (LastHead::RefuseReadback, false),
        (LastHead::RefuseReadback, true),
    ] {
        let meter = Meter::new(limits, Cancellation::default());
        let heads = Cell::new(0);
        let completions = Cell::new(0);
        let result = jobs.score_with_projector(
            Arc::clone(&snapshot),
            placement,
            &meter,
            |weights, meter| {
                Ok(NativeChoice {
                    inner: prepare(weights, meter)?,
                    placement,
                    meter: meter.clone(),
                    heads: &heads,
                    completions: &completions,
                    final_head: inputs.len(),
                    action,
                })
            },
            replay,
        );
        let typed_limit = |error: &Error| {
            matches!(error, Error::Resource(r) if r.kind == DownloadBytes
                && r.cause == Cause::Limit && r.placement == placement)
        };
        match (action, replay) {
            (LastHead::Cancel, _) => {
                assert!(matches!(result, Err(Error::Resource(r)) if r.cause == Cause::Cancelled))
            }
            (LastHead::RefuseReadback, false) => {
                assert!(typed_limit(&result.err().expect("native strict refusal")));
            }
            (LastHead::RefuseReadback, true) => {
                let column = result?;
                assert!(typed_limit(
                    column.cpu_retry().expect("original device refusal")
                ));
                assert_eq!(column.rows(), expected);
            }
        }
        assert_eq!((heads.get(), completions.get()), (inputs.len(), 1));
        assert!(meter.usage().completed.get(DownloadBytes) > 0);
        assert!(meter.usage().completed.get(Submissions) > 0);
        assert!(meter.usage().attempted.get(SetupCalls) > 0);
        assert_eq!(meter.usage().held, Amounts::default());
    }
    Ok(())
}

#[test]
#[ignore = "requires a native CUDA device"]
fn cuda_choice_cancellation_failure_and_replay() -> Result<()> {
    let placement = nacre_scorer::allowance::Placement::Cuda {
        ordinal: 0,
        stream: 0,
    };
    native_choice_completion(placement, |weights, meter| {
        let (projector, _) = nacre_scorer_cuda::CudaProjector::for_metered_strict_projections(
            weights, meter, placement, false,
        )?;
        Ok(projector)
    })
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires a native Metal device"]
fn metal_choice_cancellation_failure_and_replay() -> Result<()> {
    use nacre_scorer_metal::{MetalProjector, WarmStats};

    let placement = MetalProjector::system_placement(0)?;
    native_choice_completion(placement, |weights, meter| {
        MetalProjector::new_metered(weights, meter.clone(), placement, &mut WarmStats::default())
    })
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires a native Metal device"]
fn metal_setup_and_projection_ledger() -> Result<()> {
    use nacre_scorer::{GroupProjector, Projector, V, allowance::ResourceKind::*};
    use nacre_scorer_metal::{MetalProjector, WarmStats};

    let mut weights = Weights::zero(Config::nacre_tiny())?;
    weights.tensor_mut("lm_head.weight").unwrap()[0] = 1.0;
    let snapshot = QuantizedWeights::new(&weights)?;
    let head = snapshot.matrix("lm_head.weight")?;
    let input = vec![nacre_scorer::A; head.columns];
    let placement = MetalProjector::system_placement(0)?;
    let limits = [
        HostBytes,
        DeviceBytes,
        PinnedBytes,
        ScratchBytes,
        Work,
        SetupCalls,
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
        Submissions,
        Waits,
    ]
    .into_iter()
    .fold(Amounts::default(), |limits, kind| {
        limits.with(kind, u128::MAX)
    });
    let meter = Meter::new(limits, Cancellation::default());
    assert_eq!(meter.usage().held, Amounts::default());
    let setup_heap = Scope::new(usize::MAX);
    let mut setup = WarmStats::default();
    let projector = setup_heap
        .run(|| MetalProjector::new_metered(&snapshot, meter.clone(), placement, &mut setup))?;
    let before = meter.usage();
    let mut bytes = 0;
    let mut copies = 0;
    for (name, shape) in snapshot.tensor_shapes() {
        if shape.len() == 1 || name.ends_with("index_kpool_compress_ape") {
            continue;
        }
        for block in snapshot.blocks(name)? {
            bytes += size_of_val(block.codes()) + size_of_val(block.scales());
            copies += 2;
        }
    }
    assert_eq!(setup.transfers.uploads, copies);
    assert_eq!(setup.transfers.upload_bytes, bytes);
    assert_eq!(before.completed.get(UploadCalls), copies as u128);
    assert_eq!(before.completed.get(UploadBytes), bytes as u128);
    assert!(before.live.get(DeviceBytes) >= bytes as u128);
    assert!(before.live.get(HostBytes) > before.live.get(DeviceBytes));
    assert!(before.peak_held.get(HostBytes) >= setup_heap.peak() as u128);

    let heap = Scope::new(usize::MAX);
    let output = heap.run(|| projector.project(head, &input))?;
    assert_eq!(output, GroupProjector.project(head, &input)?);
    drop(output);
    let observed = projector.take_warm_stats();
    let usage = meter.usage();
    let delta = |kind| usage.completed.get(kind) - before.completed.get(kind);
    assert_eq!(observed.cpu_selections, 0);
    assert_eq!(observed.failed_device_calls, 0);
    assert_eq!(
        observed.transfers.upload_bytes,
        size_of_val(input.as_slice())
    );
    assert_eq!(observed.transfers.readback_bytes, V * size_of::<[i32; 2]>());
    assert_eq!(delta(UploadCalls), observed.transfers.uploads as u128);
    assert_eq!(delta(UploadBytes), observed.transfers.upload_bytes as u128);
    assert_eq!(delta(DownloadCalls), observed.transfers.readbacks as u128);
    assert_eq!(
        delta(DownloadBytes),
        observed.transfers.readback_bytes as u128
    );
    assert_eq!(delta(Submissions), observed.submissions as u128);
    assert_eq!(delta(Waits), observed.completion_waits as u128);
    assert!(delta(Work) >= V as u128 * input.len() as u128);
    assert!(usage.peak_held.get(HostBytes) >= heap.peak() as u128);
    assert_eq!(usage.live, before.live);
    drop(projector);
    assert_eq!(meter.usage().held, Amounts::default());
    assert_eq!(meter.usage().live, Amounts::default());
    Ok(())
}
