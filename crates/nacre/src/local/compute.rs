//! Local scorer discovery and a bounded, CPU-checked benchmark.

use std::{
    num::NonZeroUsize,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use nacre_codec::Hash;
use nacre_host::{Budget, Capacity, Request};
use nacre_order::node::{At, ReadPin};
use nacre_scorer::{GroupProjector, Projector, QuantizedWeights, ScoredLoss, Scorer, Sequence};
use nacre_store::Release;

use super::{
    capacity::Metrics,
    codec::{OperationCodec, Value},
    daemon::Node,
    manifest::schema::Code,
    registry::Start,
    source::install::{open, store_failure},
    telemetry::NextWorkKey,
};

pub(super) const BACKENDS: &str = "compute/scorer-backends";
pub(super) const BENCHMARK: &str = "compute/benchmark";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Backend {
    Cpu,
    Metal,
    Cuda,
}

impl Backend {
    pub(super) const ALL: [Self; 3] = [Self::Cpu, Self::Metal, Self::Cuda];

    pub(super) fn parse(input: &Value) -> Result<Self, Code> {
        let label = input.get("backend").and_then(Value::as_str);
        Self::ALL
            .into_iter()
            .find(|backend| Some(backend.label()) == label)
            .ok_or(Code::InvalidArgument)
    }

    pub(super) fn index(self) -> usize {
        self as usize
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Metal => "metal",
            Self::Cuda => "cuda",
        }
    }

    pub(super) fn available(self) -> Option<bool> {
        match self {
            Self::Cpu => Some(true),
            #[cfg(target_os = "macos")]
            Self::Metal => Some(nacre_scorer_metal::MetalProjector::system_placement(0).is_ok()),
            #[cfg(target_os = "linux")]
            Self::Cuda => nacre_scorer_cuda::benchmark::device_available(0).ok(),
            _ => Some(false),
        }
    }
}

pub(super) fn backends(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let page = node.1.page_admitted(
        &intent.principal,
        &OperationCodec::new(BACKENDS)?,
        &input,
        &node.0,
        (intent.branch, intent.at),
        |_, offset, count| {
            Ok(Backend::ALL
                .into_iter()
                .filter(|backend| backend.available() == Some(true))
                .skip(offset as usize)
                .take(count)
                .map(|backend| Value::String(backend.label().into()))
                .collect())
        },
    )?;
    Ok(page.into_value())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Scope {
    model: Hash,
    key: Option<Hash>,
}

impl Scope {
    pub(super) fn for_pin<D>(pin: &ReadPin<'_, D>) -> Self {
        Self {
            model: pin.release().point.model,
            key: NextWorkKey::for_pin(pin).hash,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Measurement {
    Missing,
    Unavailable,
    Compared { parity: bool, elapsed: Duration },
}

impl Measurement {
    pub(super) fn rate(self) -> Option<u128> {
        match self {
            Self::Compared {
                parity: true,
                elapsed,
            } => 1_000_000_000u128.checked_div(elapsed.as_nanos()),
            _ => None,
        }
    }

    pub(super) fn metrics(self, at: At, backend: Backend) -> Vec<Value> {
        let mut out = Metrics::new(at, 0, usize::MAX);
        let prefix = backend.label();
        match self {
            Self::Missing => out.flag(format_args!("{prefix}.missing"), true),
            Self::Unavailable => out.flag(format_args!("{prefix}.unavailable"), true),
            Self::Compared { parity, elapsed } => {
                out.flag(format_args!("{prefix}.cpu-parity"), parity);
                out.push(format_args!("{prefix}.elapsed"), elapsed.as_nanos(), "ns");
            }
        }
        out.measured(
            format_args!("{prefix}.throughput"),
            self.rate(),
            "scored-tokens-per-second",
        );
        out.items
    }
}

pub(super) fn measure(
    backend: Backend,
    release: Release,
    check: impl Fn() -> Result<(), Code>,
    model: &Path,
) -> Result<Measurement, Code> {
    match backend.available() {
        Some(true) => {}
        Some(false) => return Ok(Measurement::Missing),
        None => return Ok(Measurement::Unavailable),
    }
    let store = open(model)?;
    let manifest = store
        .read_manifest(release.point.model)
        .map_err(store_failure)?;
    let config = manifest.config();
    let space = nacre_scorer::forward::prefill_memory(config);
    let bytes = nacre_scorer::cost::packed_bytes(config)
        .map_err(score_code)?
        .checked_mul(if backend == Backend::Cpu { 1 } else { 3 })
        .and_then(|bytes| {
            bytes.checked_add(
                2 * space.per_context_id
                    + space.per_sequence
                    + space.per_forward_row
                    + 16 * 1024 * 1024,
            )
        })
        .and_then(|bytes| u64::try_from(bytes).ok())
        .ok_or(Code::LimitExceeded)?;
    let budget = Budget::new(|| {
        Ok(Capacity {
            parallelism: NonZeroUsize::MIN,
            available_bytes: nacre_host::available_memory()?,
            byte_limit: u64::MAX,
        })
    });
    let _reservation = budget
        .try_reserve(&Request {
            fixed_bytes: bytes,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        })
        .map_err(|error| crate::failure::Failure::input_io(error).details().1)?
        .ok_or(Code::LimitExceeded)?;
    let version = store.pin(&release, |_| Ok(())).map_err(store_failure)?;
    let snapshot = Arc::new(
        QuantizedWeights::from_store(version.store(), version.manifest()).map_err(score_code)?,
    );
    let inputs = nacre_scorer::jobs::parity_sample();
    check()?;
    let cpu = Scorer::with_shared_quantized(Arc::clone(&snapshot), GroupProjector);
    let (expected, cpu_elapsed) = score(&cpu, &inputs).map_err(score_code)?;
    check()?;
    let observed: nacre_scorer::Result<_> = match backend {
        Backend::Cpu => Ok((expected.clone(), cpu_elapsed)),
        #[cfg(target_os = "macos")]
        Backend::Metal => metal(snapshot, &inputs),
        #[cfg(target_os = "linux")]
        Backend::Cuda => cuda(snapshot, &inputs),
        _ => return Ok(Measurement::Missing),
    };
    Ok(match observed {
        Ok((result, elapsed)) => Measurement::Compared {
            parity: result == expected,
            elapsed,
        },
        Err(_) => Measurement::Unavailable,
    })
}

fn score(
    scorer: &Scorer<impl Projector>,
    inputs: &[Sequence],
) -> nacre_scorer::Result<(Vec<ScoredLoss>, Duration)> {
    let start = Instant::now();
    let result = scorer.score_with_diagnostics(inputs)?;
    Ok((result, start.elapsed()))
}

#[cfg(target_os = "macos")]
fn metal(
    snapshot: Arc<QuantizedWeights>,
    inputs: &[Sequence],
) -> nacre_scorer::Result<(Vec<ScoredLoss>, Duration)> {
    use nacre_scorer_metal::MetalProjector;
    let projector = MetalProjector::new_for_benchmark(&snapshot)
        .map_err(|_| nacre_scorer::Error::Projection("Metal initialization"))?;
    score(&Scorer::with_shared_quantized(snapshot, projector), inputs)
}

#[cfg(target_os = "linux")]
fn cuda(
    snapshot: Arc<QuantizedWeights>,
    inputs: &[Sequence],
) -> nacre_scorer::Result<(Vec<ScoredLoss>, Duration)> {
    use nacre_scorer_cuda::CudaProjector;
    let (projector, _) = CudaProjector::for_warm(&snapshot, 0, true)
        .map_err(|_| nacre_scorer::Error::Projection("CUDA initialization"))?;
    score(&Scorer::with_shared_quantized(snapshot, projector), inputs)
}

fn score_code(error: nacre_scorer::Error) -> Code {
    match error {
        nacre_scorer::Error::Allocation(_) | nacre_scorer::Error::Resource(_) => {
            Code::LimitExceeded
        }
        _ if error.is_local_failure() => Code::Unavailable,
        _ => Code::Unverified,
    }
}

#[cfg(test)]
#[test]
fn measured_backend_zero_and_work_key_change() {
    use crate::local::telemetry::WorkObservation;

    let at = At {
        network: 1,
        fork: 0,
        height: 0,
        block_id: [1; 32],
    };
    let zero = Measurement::Compared {
        parity: true,
        elapsed: Duration::from_secs(2),
    };
    assert_eq!(zero.rate(), Some(0));
    assert_eq!(Measurement::Missing.rate(), None);
    assert_eq!(
        Measurement::Compared {
            parity: false,
            elapsed: Duration::from_secs(1)
        }
        .rate(),
        None
    );
    let model = [2; 32];
    let old = Scope {
        model,
        key: WorkObservation::sample_at(2047, |_| Some([1; 32]), |_| None)
            .key
            .hash,
    };
    let new = Scope {
        model,
        key: WorkObservation::sample_at(2048, |_| Some([3; 32]), |_| None)
            .key
            .hash,
    };
    let samples = [Some((old, zero)), None, None];
    let read = |scope| {
        let mut out = Metrics::new(at, 0, usize::MAX);
        super::capacity::scorer_metrics(scope, &samples, &mut out);
        out.items
    };
    let observed = |scope, name| {
        read(scope)
            .into_iter()
            .find(|row| row.get("name").and_then(Value::as_str) == Some(name))
            .and_then(|row| row.get("value").and_then(Value::as_str).map(str::to_owned))
    };
    assert_eq!(observed(old, "scorer.cpu.throughput").as_deref(), Some("0"));
    assert_eq!(
        observed(new, "scorer.cpu.throughput.unmeasured").as_deref(),
        Some("1")
    );
}
