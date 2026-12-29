use std::collections::{BTreeMap, VecDeque};

use nacre_model::{AttentionShape, FeedForward};
use nacre_scorer::{
    SaturationCounter, SaturationCounts,
    allowance::{Amounts, Cancellation, Meter, Phase, ResourceKind},
    forward::device::RoutedSlot,
    kda::{self, HeadState},
    mixing::{self, STREAMS},
    nonlinear::{rms_fixed, sig_a, silu},
    routing::{self, RouterChoice},
    token_loss,
    weights::count_fallbacks,
};

use super::*;

pub(super) struct Serial<'a> {
    snapshot: &'a QuantizedWeights,
    layer: usize,
    history: [VecDeque<Vec<i32>>; 3],
    state: Vec<HeadState>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Reference {
    attention_input: Vec<i32>,
    ff_input: Vec<i32>,
    pub(super) first_streams: Vec<i32>,
    first_mixing: u128,
    pub(super) streams: Vec<i32>,
    mean: Vec<i32>,
    taps: [Vec<i32>; 3],
    reads: Vec<i32>,
    routes: Vec<RouterChoice>,
    counts: SaturationCounts,
}

fn project(
    weights: ProjectionWeights<'_>,
    row: &[i32],
    counts: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    let output = LinearLayerCpuOracle.project(weights, row)?;
    counts.add(u128::from(output.saturations))?;
    Ok(output.values)
}

pub(super) fn collapse(
    snapshot: &QuantizedWeights,
    scope: &str,
    site: &str,
    gain: &str,
    streams: &[i32],
    prefix: usize,
    counts: &mut SaturationCounter,
) -> Result<(Vec<i32>, mixing::Mix)> {
    let config = snapshot.config();
    let normalized = rms_fixed(streams, None, STREAMS * config.initial_h(), counts)?;
    let input: Vec<_> = normalized
        .chunks_exact(config.h)
        .flat_map(|stream| stream[..prefix].iter().copied())
        .collect();
    let logits = project(
        snapshot.matrix(&format!("{scope}.hc_{site}_fn"))?,
        &input,
        counts,
    )?;
    let mix = mixing::mix(
        &logits,
        &snapshot.direct(&format!("{scope}.hc_{site}_scale"))?,
        &snapshot.direct(&format!("{scope}.hc_{site}_base"))?,
        counts,
    )?;
    let row = rms_fixed(
        &mix.collapse(streams, counts)?,
        Some(&snapshot.direct(&format!("{scope}.{gain}"))?),
        config.initial_h(),
        counts,
    )?;
    Ok((row, mix))
}

fn network(
    snapshot: &QuantizedWeights,
    scope: &str,
    row: &[i32],
    counts: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    let gate = project(
        snapshot.matrix(&format!("{scope}.gate_proj.weight"))?,
        row,
        counts,
    )?;
    let up = project(
        snapshot.matrix(&format!("{scope}.up_proj.weight"))?,
        row,
        counts,
    )?;
    let activated = routing::swiglu(&gate, &up, counts)?;
    project(
        snapshot.matrix(&format!("{scope}.down_proj.weight"))?,
        &activated,
        counts,
    )
}

pub(super) fn reference_feed_forward(
    snapshot: &QuantizedWeights,
    layer: usize,
    input: &[i32],
    counts: &mut SaturationCounter,
) -> Result<(Vec<i32>, Vec<RouterChoice>)> {
    let mlp = format!("layers.{layer}.mlp");
    Ok(match &snapshot.config().layers[layer].feed_forward {
        FeedForward::Dense { .. } => (network(snapshot, &mlp, input, counts)?, Vec::new()),
        FeedForward::Moe { slots, .. } => {
            let logits = project(
                snapshot.matrix(&format!("{mlp}.gate.weight"))?,
                input,
                counts,
            )?;
            let bias = snapshot.direct(&format!("{mlp}.gate.e_score_correction_bias"))?;
            let routes = routing::route(&logits, &bias, slots)?;
            let mut ordered = routes.clone();
            ordered.sort_unstable_by_key(|route| route.slot);
            let mut experts = Vec::new();
            for route in &ordered {
                experts.push(network(
                    snapshot,
                    &format!("{mlp}.experts.{}", route.slot),
                    input,
                    counts,
                )?);
            }
            let shared = network(snapshot, &format!("{mlp}.shared_experts"), input, counts)?;
            (
                routing::combine(&ordered, &experts, &shared, counts)?,
                routes,
            )
        }
    })
}

impl<'a> Serial<'a> {
    pub(super) fn new(snapshot: &'a QuantizedWeights, layer: usize) -> Result<Self> {
        let AttentionShape::Linear { b, c } = snapshot.config().layers[layer].shape else {
            return Err(Error::Shape("linear reference layer"));
        };
        Ok(Self {
            snapshot,
            layer,
            history: Default::default(),
            state: (0..b).map(|_| HeadState::new(c)).collect::<Result<_>>()?,
        })
    }

    fn tap(
        &mut self,
        scope: &str,
        branch: usize,
        row: &[i32],
        counts: &mut SaturationCounter,
    ) -> Result<Vec<i32>> {
        let name = ["q", "k", "v"][branch];
        let current = project(
            self.snapshot
                .matrix(&format!("{scope}.{name}_proj.weight"))?,
            row,
            counts,
        )?;
        let name = format!("{scope}.{name}_conv1d.weight");
        let weights = self.snapshot.convolution(&name)?;
        let history = &mut self.history[branch];
        let mut output = Vec::new();
        for (column, &value) in current.iter().enumerate() {
            let mut taps = [0; 4];
            for (dst, past) in taps[3 - history.len()..3].iter_mut().zip(history.iter()) {
                *dst = past[column];
            }
            taps[3] = value;
            let mut weight = weights;
            weight.first_row += column;
            weight.rows = 1;
            let filtered = project(weight, &taps, counts)?;
            output.push(silu(filtered[0], counts)?);
        }
        if history.len() == 3 {
            history.pop_front();
        }
        history.push_back(current);
        Ok(output)
    }

    pub(super) fn step(&mut self, streams: &[i32]) -> Result<Reference> {
        let snapshot = self.snapshot;
        let config = snapshot.config();
        let layer = &config.layers[self.layer];
        let scope = format!("layers.{}", self.layer);
        let mut counts = SaturationCounts::default();
        let (attention_input, mix) = collapse(
            snapshot,
            &scope,
            "attn",
            "input_layernorm.weight",
            streams,
            layer.h,
            &mut counts.mixing,
        )?;
        let attn = format!("{scope}.self_attn");
        let [q, k, v] = [
            self.tap(&attn, 0, &attention_input, &mut counts.kda)?,
            self.tap(&attn, 1, &attention_input, &mut counts.kda)?,
            self.tap(&attn, 2, &attention_input, &mut counts.kda)?,
        ];
        let mut projection = |name, row: &[i32]| {
            project(
                snapshot.matrix(&format!("{attn}.{name}.weight"))?,
                row,
                &mut counts.kda,
            )
        };
        let f_a = projection("f_a_proj", &attention_input)?;
        let mut f = projection("f_b_proj", &f_a)?;
        let beta = projection("b_proj", &attention_input)?;
        let g_a = projection("g_a_proj", &attention_input)?;
        let gate = projection("g_b_proj", &g_a)?;
        let a_log = snapshot.direct(&format!("{attn}.A_log"))?;
        let gain = snapshot.direct(&format!("{attn}.o_norm.weight"))?;
        let width = gain.len();
        for (value, bias) in f
            .iter_mut()
            .zip(snapshot.direct(&format!("{attn}.dt_bias"))?)
        {
            *value = counts.kda.sat(i128::from(*value) + i128::from(bias))?;
        }
        let mut reads = Vec::new();
        let mut gated = Vec::new();
        for (head, state) in self.state.iter_mut().enumerate() {
            let range = head * width..(head + 1) * width;
            let normalized = kda::normalize_scaled(&q[range.clone()], &k[range.clone()], config.c)?;
            let decay = kda::decays(a_log[head], &f[range.clone()])?;
            let read = state.step(
                &normalized,
                &v[range.clone()],
                &decay,
                sig_a(beta[head])?,
                &mut counts.kda,
            )?;
            let norm = rms_fixed(&read, Some(&gain), config.c, &mut counts.kda)?;
            reads.extend(read);
            for (value, &gate) in norm.into_iter().zip(&gate[range]) {
                gated.push(counts.kda.gate(value, i64::from(sig_a(gate)?))?);
            }
        }
        let output = project(
            snapshot.matrix(&format!("{attn}.o_proj.weight"))?,
            &gated,
            &mut counts.kda,
        )?;
        let first_streams = mix.update(streams, &output, &mut counts.mixing)?;
        let first_mixing = counts.mixing.count();
        let (ff_input, mix) = collapse(
            snapshot,
            &scope,
            "ffn",
            "post_attention_layernorm.weight",
            &first_streams,
            layer.h,
            &mut counts.mixing,
        )?;
        let (ff, routes) =
            reference_feed_forward(snapshot, self.layer, &ff_input, &mut counts.feed_forward)?;
        let streams = mix.update(&first_streams, &ff, &mut counts.mixing)?;
        let mean = mixing::head_mean(&streams)?;
        Ok(Reference {
            attention_input,
            ff_input,
            first_streams,
            first_mixing,
            streams,
            mean,
            taps: [q, k, v],
            reads,
            routes,
            counts,
        })
    }

    pub(super) fn cells(&self) -> impl Iterator<Item = i64> + '_ {
        self.state
            .iter()
            .flat_map(|head| head.cells().iter().copied())
    }

    pub(super) fn history(&self, channels: usize) -> Vec<i32> {
        self.history
            .iter()
            .flat_map(|history| {
                (0..channels).flat_map(move |channel| {
                    (0usize..3).map(move |at| {
                        let missing = 3 - history.len();
                        at.checked_sub(missing)
                            .map_or(0, |row| history[row][channel])
                    })
                })
            })
            .collect()
    }
}

fn input_row(width: usize, sequence: usize, position: usize) -> Vec<i32> {
    (0..STREAMS * width)
        .map(|column| {
            let integer = ((column * 53 + sequence * 59 + position * 71) % 211) as i32 - 105;
            let scale = if (sequence + position).is_multiple_of(3) {
                A
            } else {
                A / 8
            };
            integer * scale
        })
        .collect()
}

fn allowance() -> Amounts {
    use ResourceKind::*;
    [
        (Workers, 1),
        (HostBytes, 1 << 35),
        (PinnedBytes, 1 << 35),
        (DeviceBytes, 1 << 35),
        (ScratchBytes, 1 << 35),
        (Work, 1 << 56),
        (UploadBytes, 1 << 37),
        (DownloadBytes, 1 << 37),
        (DeviceCopyBytes, 1 << 37),
        (DeviceCopyCalls, 1 << 24),
        (SetupCalls, 1 << 24),
        (UploadCalls, 1 << 24),
        (DownloadCalls, 1 << 24),
        (Submissions, 1 << 24),
        (Waits, 1 << 24),
    ]
    .into_iter()
    .fold(Amounts::default(), |limits, (kind, n)| limits.with(kind, n))
}

fn routed_index(config: &Config) -> usize {
    config
        .layers
        .iter()
        .position(|layer| {
            matches!(layer.shape, AttentionShape::Linear { .. })
                && matches!(layer.feed_forward, FeedForward::Moe { .. })
        })
        .expect("fixture has a routed linear layer")
}

// Authentication, body-group edit, rollback and cold reopen use the normal
// store and quantization paths. On launch, only the consumed layer tensors
// have data so the gate can exercise growth without a model download.
fn fixture_manifest(store: &Store, config: Config, changed: bool) -> Manifest {
    let patch_tensor = "layers.0.self_attn.o_proj.weight";
    let routed = format!("layers.{}.", routed_index(&config));
    let manifest = Manifest::build(config, |spec, geometry, chunk| {
        let n = geometry.chunk_elements(chunk)?;
        let active = spec.name.starts_with("layers.0.")
            || spec.name.starts_with(&routed)
            || matches!(spec.name.as_str(), "norm.weight" | "lm_head.weight");
        if !active || chunk >= 2 {
            return nacre_store::zero_hash(n);
        }
        let seed = spec.name.bytes().fold(0usize, |seed, byte| {
            seed.wrapping_mul(31).wrapping_add(byte as usize)
        });
        let bytes: Vec<_> = (0..n)
            .flat_map(|i| {
                let k = seed.wrapping_add(i * 19).wrapping_add(chunk * 37);
                let mut f = ((k % 23) as i32 - 11) as f32 * 0.125;
                if spec.name.ends_with("norm.weight") {
                    f = 1.0;
                } else if spec.name.ends_with("A_log") {
                    f *= 0.25;
                } else if changed && spec.name == patch_tensor && chunk == 0 && i < 16 {
                    f = -3.0;
                }
                f.to_le_bytes()
            })
            .collect();
        store.put_field(&bytes)
    })
    .unwrap();
    let hash = store.put_manifest(&manifest).unwrap();
    store.read_manifest(hash).unwrap()
}

fn snapshots(
    config: Config,
    check: impl FnOnce([Arc<QuantizedWeights>; 4]) -> Result<()>,
) -> Result<()> {
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let original = fixture_manifest(&store, config.clone(), false);
    let modified = fixture_manifest(&store, config, true);
    let apply = |weights: &QuantizedWeights, from: &Manifest, to: &Manifest, height| {
        let patch = Patch::build(
            release(from, height),
            release(to, height + 1),
            from,
            to.clone(),
        )
        .unwrap();
        let checked = patch.verify(from, |_, _| Ok(())).unwrap();
        store
            .apply(&checked, |_, _| panic!("fields are present"))
            .unwrap();
        weights.requantize(&store, &checked)
    };
    let before = Arc::new(QuantizedWeights::from_store(&store, &original)?);
    let changed = Arc::new(apply(&before, &original, &modified, 0)?);
    let rolled = Arc::new(apply(&changed, &modified, &original, 1)?);
    drop(store);
    let reopened = Store::open(&scratch.0).unwrap();
    let original = reopened.read_manifest(original.model_hash()).unwrap();
    let cold = Arc::new(QuantizedWeights::from_store(&reopened, &original)?);
    check([before, changed, rolled, cold])
}

fn launch_snapshots(mut check: impl FnMut(&QuantizedWeights) -> Result<()>) -> Result<()> {
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let launch = Config::nacre();
    let grown = launch.grown(None, GrowthAxis::Residual, 768).unwrap();
    let routed = routed_index(&launch);
    assert!(grown.layers[0].h < grown.h && grown.layers[routed].h < grown.h);
    let routed_gate = format!("layers.{routed}.mlp.experts.0.gate_proj.weight");
    let original = fixture_manifest(&store, launch, false);
    let grown = fixture_manifest(&store, grown, false);
    assert_ne!(original.model_hash(), grown.model_hash());
    for name in [
        "layers.0.self_attn.q_proj.weight",
        "layers.0.mlp.down_proj.weight",
        &routed_gate,
    ] {
        assert_eq!(
            original.tensor(name).unwrap().chunks(),
            grown.tensor(name).unwrap().chunks()
        );
    }
    for manifest in [original, grown] {
        let snapshot = QuantizedWeights::from_store(&store, &manifest)?;
        check(&snapshot)?;
    }
    Ok(())
}

fn target_ticks<'a>(
    snapshot: &QuantizedWeights,
    rows: impl Iterator<Item = &'a [i32]>,
) -> Result<Vec<Option<u64>>> {
    let gain = snapshot.direct("norm.weight")?;
    let head = snapshot.matrix("lm_head.weight")?;
    rows.enumerate()
        .map(|(index, mean)| {
            if index < 1 {
                return Ok(None);
            }
            let normalized = rms_fixed(
                mean,
                Some(&gain),
                snapshot.config().initial_h(),
                &mut SaturationCounter::default(),
            )?;
            let logits = LinearLayerCpuOracle.project(head, &normalized)?.values;
            token_loss(&logits, (index % 7) as u32).map(Some)
        })
        .collect()
}

fn expert_names(index: usize, ff: &FeedForward) -> Vec<[String; 3]> {
    match ff {
        FeedForward::Dense { .. } => Vec::new(),
        FeedForward::Moe { slots, .. } => slots
            .iter()
            .map(|slot| {
                ["gate", "up", "down"].map(|part| {
                    format!("layers.{index}.mlp.experts.{}.{part}_proj.weight", slot.id)
                })
            })
            .collect(),
    }
}

fn slot_bindings<'a>(
    snapshot: &'a QuantizedWeights,
    ff: &FeedForward,
    names: &'a [[String; 3]],
) -> Result<Option<Vec<RoutedSlot<'a>>>> {
    let FeedForward::Moe { slots, .. } = ff else {
        return Ok(None);
    };
    slots
        .iter()
        .zip(names)
        .map(|(&slot, [gate, up, down])| {
            let projections = slot
                .enabled
                .then(|| -> Result<_> {
                    Ok([
                        snapshot.matrix(gate)?,
                        snapshot.matrix(up)?,
                        snapshot.matrix(down)?,
                    ])
                })
                .transpose()?;
            Ok(RoutedSlot { slot, projections })
        })
        .collect::<Result<_>>()
        .map(Some)
}

fn projector(snapshot: &QuantizedWeights, device: Rc<ffi::Device>) -> Result<MetalProjector> {
    let mut setup = WarmStats::default();
    let routed = format!("layers.{}.", routed_index(snapshot.config()));
    let mut tensors = Vec::new();
    for spec in snapshot
        .config()
        .tensor_table()
        .map_err(|_| Error::Shape("linear tensor table"))?
    {
        // The gate provisions only the exercised layers' matrix weights.
        if !(spec.name.starts_with("layers.0.") || spec.name.starts_with(&routed))
            || spec.shape.len() == 1
        {
            continue;
        }
        let tensor =
            ResidentTensor::upload(&device, snapshot.blocks(&spec.name)?, None, &mut setup)?;
        tensors.push(tensor);
    }
    tensors.sort_unstable_by(|a, b| a.name().cmp(b.name()));
    println!("P70MU projection setup={setup:?}");
    Ok(MetalProjector {
        device,
        tensors: crate::ResidentTensors(tensors),
        model_hash: snapshot.model_hash(),
        definitions: snapshot.definitions(),
        binding: snapshot.binding(),
        strict: true,
        force_device: false,
        warm_stats: Cell::default(),
        _index_storage: None,
        _device_storage: None,
    })
}

struct Trial<'a> {
    worker: &'a MetalLinearWorker<'a>,
    layer: &'a MetalLinearLayer<'a>,
    meter: &'a Meter,
    snapshot: &'a QuantizedWeights,
    index: usize,
}

impl<'a> Trial<'a> {
    fn verify(
        &self,
        output: &MetalLinearOutput,
        stats: &MetalLinearStats,
        expected: &[Reference],
        start: usize,
    ) -> Result<()> {
        let mut readback = MetalLinearStats::default();
        let width = self.snapshot.config().h;
        let mut streams = vec![0; expected.len() * STREAMS * width];
        let mut mean = vec![0; expected.len() * width];
        self.worker
            .download(&output.streams, &mut streams, &mut readback)?;
        self.worker
            .download(&output.hidden, &mut mean, &mut readback)?;
        let mut routes = BTreeMap::new();
        let mut reference_routes = BTreeMap::new();
        for (row, want) in expected.iter().enumerate() {
            let at = start + row;
            let streams = &streams[row * STREAMS * width..][..STREAMS * width];
            let mean = &mean[row * width..][..width];
            assert_eq!(
                streams, want.streams,
                "layer {} position {at} streams",
                self.index
            );
            assert_eq!(mean, want.mean, "layer {} position {at} hidden", self.index);
            assert_eq!(
                output.saturations()[row],
                want.counts,
                "layer {} position {at} counts",
                self.index
            );
            if stats.0.audit {
                let trace = stats.0.trace.as_ref().unwrap();
                assert_eq!(
                    trace.first_mixing[row], want.first_mixing,
                    "layer {} position {at} attention mixing clamps",
                    self.index
                );

                for (observed, expected) in [
                    (&*trace.first_streams, &want.first_streams),
                    (&*trace.reads, &want.reads),
                    (&*trace.attention_input, &want.attention_input),
                    (&*trace.ff_input, &want.ff_input),
                ] {
                    let len = expected.len();
                    assert_eq!(
                        &observed[row * len..][..len],
                        expected,
                        "layer {} position {at} intermediate",
                        self.index
                    );
                }
                for (branch, expected_branch) in want.taps.iter().enumerate() {
                    let len = expected_branch.len();
                    let from = (branch * expected.len() + row) * len;
                    assert_eq!(
                        &trace.taps[from..][..len],
                        expected_branch,
                        "layer {} position {at} tap {branch}",
                        self.index
                    );
                }
                match &trace.routes {
                    None => assert!(want.routes.is_empty()),
                    Some(actual) => {
                        let FeedForward::Moe { slots, .. } =
                            &self.snapshot.config().layers[self.index].feed_forward
                        else {
                            panic!("routes on dense layer");
                        };
                        for (cells, expected) in actual[row * 8..][..8].iter().zip(&want.routes) {
                            let [slot_row, score, weight, _, _] = *cells;
                            let id = slots[slot_row as usize].id;
                            assert_eq!(
                                (id, slot_row, score, u64::from(weight)),
                                (
                                    expected.slot,
                                    expected.row as u32,
                                    expected.score,
                                    expected.weight as u64
                                )
                            );
                            *routes.entry(id).or_insert(0) += 1;
                            *reference_routes.entry(expected.slot).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(routes, reference_routes);
        if stats.0.audit {
            println!(
                "P70MU layer={} start={start} rows={} ordered_routes={routes:?} output_transfers={:?} instrumentation_transfers={:?}",
                self.index,
                expected.len(),
                readback.transfers(),
                stats.0.instrumentation()
            );
        }
        Ok(())
    }

    fn checkpoint(&self, state: &MetalLinearState<'_, '_>, cpu: &Serial<'_>) -> Result<()> {
        let (history, cells) = self
            .layer
            .0
            .checkpoint(&state.0, &mut MetalLinearStats::default().0)?;
        let state_width = self
            .snapshot
            .direct(&format!("layers.{}.self_attn.o_norm.weight", self.index))?
            .len();
        let state_cells: Vec<_> = cpu.cells().collect();
        assert_eq!(&*history, cpu.history(cpu.state.len() * state_width));
        assert_eq!(&*cells, state_cells);
        Ok(())
    }

    fn advance(
        &self,
        input: &MetalLinearRows,
        state: &mut MetalLinearState<'_, 'a>,
        scratch: &mut MetalLinearScratch,
        stats: &mut MetalLinearStats,
        expected: &[Reference],
    ) -> Result<(MetalLinearOutput, Amounts)> {
        let start = state.position();
        let before = self.meter.usage();
        let clock = Instant::now();
        let (output, fallbacks) =
            count_fallbacks(|| self.layer.advance(input, state, start, scratch, stats));
        let output = output?;
        let after = self.meter.usage();
        assert_eq!(fallbacks, Default::default());
        assert_eq!(state.position(), start + expected.len());
        assert_eq!(stats.submissions(), stats.completion_waits());
        assert!(stats.0.tile_launches() >= 10);
        assert!(stats.0.completed_gpu_ns() > 0);
        assert_eq!(stats.0.failed_completions(), 0);
        assert_eq!(stats.0.dependency_counts(), (12, 8));
        let transfers = stats.transfers();
        let (device_copy_calls, device_copy_bytes) = stats.device_copies();
        let mut demand = Amounts::default();
        for (kind, count) in [
            (ResourceKind::Submissions, stats.submissions()),
            (ResourceKind::Waits, stats.completion_waits()),
            (ResourceKind::UploadBytes, transfers.upload_bytes),
            (ResourceKind::UploadCalls, transfers.uploads),
            (ResourceKind::DownloadBytes, transfers.readback_bytes),
            (ResourceKind::DownloadCalls, transfers.readbacks),
            (ResourceKind::DeviceCopyCalls, device_copy_calls),
            (ResourceKind::DeviceCopyBytes, device_copy_bytes),
        ] {
            demand = demand.with(kind, count as u128);
            assert_eq!(
                after.completed.get(kind) - before.completed.get(kind),
                count as u128,
                "{kind:?}"
            );
            assert_eq!(after.failed.get(kind), before.failed.get(kind), "{kind:?}");
        }
        let work =
            after.completed.get(ResourceKind::Work) - before.completed.get(ResourceKind::Work);
        assert!(work > 0);
        assert_eq!(
            after.attempted.get(ResourceKind::Work) - before.attempted.get(ResourceKind::Work),
            work
        );
        assert!(
            after.reused.get(ResourceKind::DeviceBytes)
                > before.reused.get(ResourceKind::DeviceBytes)
        );
        self.verify(&output, stats, expected, start)?;
        println!(
            "P70MU Metal layer={} position={start} rows={} audited={} work={work} submits={} waits={} failures=0 transfers={transfers:?} device_copy_calls={device_copy_calls} device_copy_bytes={device_copy_bytes} gpu_ns={} verified_wall_ns={}",
            self.index,
            expected.len(),
            stats.0.audit,
            stats.submissions(),
            stats.completion_waits(),
            stats.0.completed_gpu_ns(),
            clock.elapsed().as_nanos(),
        );
        Ok((output, demand.with(ResourceKind::Work, work)))
    }

    fn ragged_batch(&self) -> Result<()> {
        let width = self.snapshot.config().h;
        let inputs = [(11, 3), (10, 2)].map(|(sequence, rows)| {
            (0..rows)
                .map(|pos| input_row(width, sequence, pos))
                .collect::<Vec<_>>()
        });
        let mut first_cpu = Serial::new(self.snapshot, self.index)?;
        let mut second_cpu = Serial::new(self.snapshot, self.index)?;
        let [first_expected, second_expected] = [
            steps(&mut first_cpu, &inputs[0])?,
            steps(&mut second_cpu, &inputs[1])?,
        ];
        let [first, second] = [
            upload(self.worker, &inputs[0], width)?,
            upload(self.worker, &inputs[1], width)?,
        ];
        let mut first_state = self.layer.state(11, &mut MetalLinearStats::default())?;
        let mut second_state = self.layer.state(10, &mut MetalLinearStats::default())?;
        let mut first_scratch = self.layer.scratch(3)?;
        let mut second_scratch = self.layer.scratch(2)?;
        let mut duplicate = self.layer.state(11, &mut MetalLinearStats::default())?;
        let mut rejected = MetalLinearStats::default();
        let placement = self.worker.inner.placement();
        let work = ResourceKind::Work;
        let host = ResourceKind::HostBytes;
        let blocked = self.meter.reserve(
            Amounts::default()
                .with(work, self.meter.remaining(work))
                .with(host, self.meter.remaining(host)),
            Phase::Forward,
            placement,
        )?;
        let before = self.meter.usage();
        {
            let mut runs = [
                MetalLinearRun::new(&first, &mut first_state, 0, &mut first_scratch),
                MetalLinearRun::new(&second, &mut duplicate, 0, &mut second_scratch),
            ];
            assert!(matches!(
                self.layer.advance_batch(&mut runs, &mut rejected),
                Err(Error::Shape("duplicate Metal linear sequence"))
            ));
            assert!(runs.iter_mut().all(|run| run.take_output().is_none()));
        }
        assert_eq!(rejected.submissions(), 0);
        assert_eq!(rejected.transfers(), TransferCounts::default());
        assert_eq!(self.meter.usage().attempted, before.attempted);
        assert_eq!(first_state.position(), 0);
        assert_eq!(duplicate.position(), 0);
        drop(blocked);
        drop(duplicate);
        let mut stats = MetalLinearStats::default();
        stats.0.fault = ffi::linear::Fault::FinalCompletion;
        stats.0.fault_sequence = Some(10);
        let before = self.meter.usage();
        {
            let mut runs = [
                MetalLinearRun::new(&first, &mut first_state, 0, &mut first_scratch),
                MetalLinearRun::new(&second, &mut second_state, 0, &mut second_scratch),
            ];
            assert!(matches!(self.layer.advance_batch(&mut runs, &mut stats),
                Err(Error::Resource(r)) if r.cause == nacre_scorer::allowance::Cause::Device));
            assert!(runs.iter_mut().all(|run| run.take_output().is_none()));
        }
        assert_eq!(stats.0.failed_completions(), 1);
        assert!(
            stats.transfers().readbacks > 0,
            "first run completed provisionally"
        );
        assert_eq!(self.meter.usage().live, before.live);
        assert_eq!(first_state.position(), 0);
        assert_eq!(second_state.position(), 0);
        let mut stats = MetalLinearStats::default();
        {
            // Retry in the opposite order, preserving each sequence's output.
            let mut runs = [
                MetalLinearRun::new(&second, &mut second_state, 0, &mut second_scratch),
                MetalLinearRun::new(&first, &mut first_state, 0, &mut first_scratch),
            ];
            self.layer.advance_batch(&mut runs, &mut stats)?;
            self.verify(&runs[0].take_output().unwrap(), &stats, &second_expected, 0)?;
            self.verify(&runs[1].take_output().unwrap(), &stats, &first_expected, 0)?;
        }
        assert_eq!(stats.0.dependency_counts(), (24, 16));
        assert_eq!(stats.submissions(), stats.completion_waits());
        assert_eq!(stats.0.failed_completions(), 0);
        assert_eq!(first_state.position(), 3);
        assert_eq!(second_state.position(), 2);
        self.checkpoint(&first_state, &first_cpu)?;
        self.checkpoint(&second_state, &second_cpu)?;
        println!(
            "P70MU ragged rollback on second run and reordered retry layers={} rows=2,3",
            self.index
        );
        Ok(())
    }

    fn faults(
        &self,
        input: &MetalLinearRows,
        first: &MetalLinearRows,
        prefix: &[Reference],
        rest: &[Reference],
        inputs: &[Vec<i32>],
    ) -> Result<()> {
        use ResourceKind::{Waits, Work};
        let mut state = self.layer.state(7, &mut MetalLinearStats::default())?;
        let mut scratch = self.layer.scratch(rest.len())?;
        let start = prefix.len();
        self.advance(
            first,
            &mut state,
            &mut self.layer.scratch(start)?,
            &mut MetalLinearStats::default(),
            prefix,
        )?;
        let mut copies = TransferCounts::default();
        for fault in [
            ffi::linear::Fault::BeforeFinalUpdate,
            ffi::linear::Fault::FinalCompletion,
        ] {
            state.0.poison_pending(&mut copies);
            let mut stats = MetalLinearStats::default();
            stats.0.fault = fault;
            let mut checkpoint_stats = MetalLinearStats::default();
            let (old_taps, old_state) =
                self.layer.0.checkpoint(&state.0, &mut checkpoint_stats.0)?;
            let before = self.meter.usage();
            let result = self
                .layer
                .advance(input, &mut state, start, &mut scratch, &mut stats);
            let after = self.meter.usage();
            assert!(
                matches!(result, Err(Error::Resource(r)) if r.cause == nacre_scorer::allowance::Cause::Device)
            );
            assert_eq!(state.position(), start);
            assert_eq!(stats.submissions(), stats.completion_waits());
            assert!(stats.submissions() > 0);
            assert_eq!(stats.transfers().readbacks, 0);
            assert!(after.completed.get(Work) > before.completed.get(Work));
            let failed_wait = u128::from(fault == ffi::linear::Fault::FinalCompletion);
            assert_eq!(
                after.failed.get(Waits) - before.failed.get(Waits),
                failed_wait
            );
            assert_eq!(after.live, before.live);
            assert_eq!(after.held, before.held);
            assert_eq!(after.quarantined, before.quarantined);
            let (taps, cells) = self.layer.0.checkpoint(&state.0, &mut checkpoint_stats.0)?;
            assert_eq!(&*taps, &*old_taps);
            assert_eq!(&*cells, &*old_state);
            println!(
                "P70MU layer={} fault={fault:?} position={start} work={} commands={} poison={copies:?}",
                self.index,
                after.attempted.get(Work) - before.attempted.get(Work),
                stats.submissions()
            );
        }
        let mut replay_boundary = Serial::new(self.snapshot, self.index)?;
        assert_eq!(steps(&mut replay_boundary, &inputs[..start])?, prefix);
        self.checkpoint(&state, &replay_boundary)?;
        replay(self, &mut replay_boundary, &inputs[start..], start, rest)?;
        self.advance(
            input,
            &mut state,
            &mut scratch,
            &mut MetalLinearStats::default(),
            rest,
        )?;
        Ok(())
    }

    fn admission(
        &self,
        input: &MetalLinearRows,
        reference: &[Reference],
        demand: Amounts,
    ) -> Result<()> {
        use ResourceKind::*;
        let mut scratch = self.layer.scratch(reference.len())?;
        let mut state = self.layer.state(9, &mut MetalLinearStats::default())?;
        let mut stats = MetalLinearStats::default();
        let (output, capacity) = self.worker.inner.measure_capacity(|| {
            self.layer
                .advance(input, &mut state, 0, &mut scratch, &mut stats)
        });
        self.verify(&output?, &stats, reference, 0)?;
        drop(state);
        for kind in [
            Work,
            Submissions,
            Waits,
            UploadCalls,
            UploadBytes,
            DownloadCalls,
            DownloadBytes,
            DeviceCopyCalls,
            DeviceCopyBytes,
            HostBytes,
            DeviceBytes,
            ScratchBytes,
        ] {
            let reusable = matches!(kind, HostBytes | DeviceBytes | ScratchBytes);
            let demand = if reusable { capacity } else { demand };
            let demand = demand.get(kind);
            if demand == 0 {
                assert!(matches!(kind, UploadCalls | UploadBytes));
                continue;
            }
            for credit in [0, demand - 1, demand, demand + 1] {
                let mut state = self.layer.state(9, &mut MetalLinearStats::default())?;
                let held = self.meter.reserve(
                    Amounts::default().with(kind, self.meter.remaining(kind) - credit),
                    Phase::Forward,
                    self.worker.inner.placement(),
                )?;
                let mut stats = MetalLinearStats::default();
                let before = self.meter.usage();
                let result = self
                    .layer
                    .advance(input, &mut state, 0, &mut scratch, &mut stats);
                let after = self.meter.usage();
                assert!(after.attempted.get(kind) - before.attempted.get(kind) <= credit);
                assert!(after.live.get(kind) <= before.live.get(kind) + credit);
                if credit < demand {
                    assert!(
                        matches!(result, Err(Error::Resource(r)) if r.kind == kind && r.cause == nacre_scorer::allowance::Cause::Limit),
                        "{kind:?} credit={credit}"
                    );
                    assert_eq!(state.position(), 0);
                    assert_eq!(after.live, before.live);
                    assert_eq!(after.held, before.held);
                } else {
                    drop(held);
                    let result = result?;
                    self.verify(&result, &stats, reference, 0)?;
                    assert_eq!(state.position(), reference.len());
                    continue;
                }
                drop(held);
            }
            println!(
                "P70MU layer={} {kind:?} admission zero and D-1/D/D+1 with D={demand}",
                self.index
            );
        }
        Ok(())
    }

    fn tile_edges(&self) -> Result<()> {
        let config = self.snapshot.config();
        let name = format!("layers.{}.self_attn.q_proj.weight", self.index);
        let width = self.snapshot.matrix(&name)?.group_width();
        let tile = self.worker.inner.tile_tokens(width)?;
        let extents = [tile.saturating_sub(1).max(1), tile, tile + 1];
        for rows in extents {
            let inputs: Vec<_> = (0..rows).map(|pos| input_row(config.h, 2, pos)).collect();
            let references = steps(&mut Serial::new(self.snapshot, self.index)?, &inputs)?;
            let input = upload(self.worker, &inputs, config.h)?;
            let mut state = self.layer.state(2, &mut MetalLinearStats::default())?;
            self.advance(
                &input,
                &mut state,
                &mut self.layer.scratch(rows)?,
                &mut MetalLinearStats::default(),
                &references,
            )?;
        }
        println!(
            "P70MU layer={} projection token tile={tile} rows={extents:?}",
            self.index
        );
        Ok(())
    }
}

fn steps(cpu: &mut Serial<'_>, inputs: &[Vec<i32>]) -> Result<Vec<Reference>> {
    inputs.iter().map(|row| cpu.step(row)).collect()
}

fn upload(
    worker: &MetalLinearWorker<'_>,
    inputs: &[Vec<i32>],
    width: usize,
) -> Result<MetalLinearRows> {
    worker.upload_streams(
        &inputs.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        width,
        &mut MetalLinearStats::default(),
    )
}

fn replay(
    trial: &Trial<'_>,
    cpu: &mut Serial<'_>,
    inputs: &[Vec<i32>],
    prefix: usize,
    expected: &[Reference],
) -> Result<()> {
    use nacre_scorer::allowance::{DeviceCall, Outcome, Placement, ResourceKind::Work};
    let before = trial.meter.usage();
    let ([terms, _, _], _) = trial
        .snapshot
        .config()
        .work_position_terms()
        .map_err(|_| Error::Shape("linear CPU replay work"))?;
    let work = terms * inputs.len() as u128;
    let mut held = trial.meter.reserve(
        Amounts::default().with(Work, work),
        Phase::Replay,
        Placement::Cpu,
    )?;
    let call = held.issue(DeviceCall::Work(work))?;
    let replayed = steps(cpu, inputs);
    call.finish(if replayed.is_ok() {
        Outcome::Completed
    } else {
        Outcome::Failed
    });
    assert_eq!(replayed?, expected);
    let after = trial.meter.usage();
    assert_eq!(after.completed.get(Work) - before.completed.get(Work), work);
    assert_eq!(
        after.completed.get(ResourceKind::Submissions),
        before.completed.get(ResourceKind::Submissions)
    );
    println!(
        "P70MU explicit CPU replay layer={} start={prefix} metered_work={work} real_device_work=0",
        trial.index
    );
    Ok(())
}

fn pair(
    snapshot: &QuantizedWeights,
    device: Rc<ffi::Device>,
    meter: &Meter,
    exercise_faults: bool,
) -> Result<Vec<i32>> {
    let projector = projector(snapshot, device)?;
    let mut setup = TransferCounts::default();
    let setup_start = Instant::now();
    let worker = projector.linear_worker(&mut setup)?;
    let dense = worker.layer(snapshot, 0, None, &mut setup)?;
    let index = routed_index(snapshot.config());
    let ff = &snapshot.config().layers[index].feed_forward;
    let names = expert_names(index, ff);
    let slots = slot_bindings(snapshot, ff, &names)?;
    let routed = worker.layer(snapshot, index, slots.as_deref(), &mut setup)?;
    println!(
        "P70MU shape H={} dense_h={} routed_h={} setup={setup:?} setup_ns={}",
        snapshot.config().h,
        snapshot.config().layers[0].h,
        snapshot.config().layers[index].h,
        setup_start.elapsed().as_nanos()
    );
    let dense = Trial {
        worker: &worker,
        layer: &dense,
        meter,
        snapshot,
        index: 0,
    };
    let routed = Trial {
        worker: &worker,
        layer: &routed,
        meter,
        snapshot,
        index,
    };
    let width = snapshot.config().h;
    let mut digest = Vec::new();
    for (sequence, rows) in [(1, 3), (0, 4)] {
        let inputs: Vec<_> = (0..rows)
            .map(|pos| input_row(width, sequence, pos))
            .collect();
        let mut serial = Serial::new(snapshot, 0)?;
        let mut serial_routed = Serial::new(snapshot, index)?;
        let dense_ref = steps(&mut serial, &inputs)?;
        let routed_inputs: Vec<_> = dense_ref.iter().map(|row| row.streams.clone()).collect();
        let routed_ref = steps(&mut serial_routed, &routed_inputs)?;
        let embedded = upload(&worker, &inputs, width)?;
        let mut dense_scratch = dense.layer.scratch(rows)?;
        let mut routed_scratch = routed.layer.scratch(rows)?;
        let mut dense_state = dense
            .layer
            .state(sequence, &mut MetalLinearStats::default())?;
        let mut routed_state = routed
            .layer
            .state(sequence, &mut MetalLinearStats::default())?;
        let mut audit = MetalLinearStats::default();
        audit.0.audit = true;
        let (first, _) = dense.advance(
            &embedded,
            &mut dense_state,
            &mut dense_scratch,
            &mut audit,
            &dense_ref,
        )?;
        dense.checkpoint(&dense_state, &serial)?;
        let mut audit = MetalLinearStats::default();
        audit.0.audit = true;
        let (output, _) = routed.advance(
            &first.streams,
            &mut routed_state,
            &mut routed_scratch,
            &mut audit,
            &routed_ref,
        )?;
        routed.checkpoint(&routed_state, &serial_routed)?;
        let mut actual = vec![0; rows * width];
        worker.download(
            &output.hidden,
            &mut actual,
            &mut MetalLinearStats::default(),
        )?;
        digest.extend(&actual);
        let got = target_ticks(snapshot, actual.chunks_exact(width))?;
        let want = target_ticks(snapshot, routed_ref.iter().map(|row| row.mean.as_slice()))?;
        assert_eq!(got, want);
        let total: u64 = got.iter().flatten().sum();
        println!(
            "P70MU sequence={sequence} positions={rows} target_ticks={got:?} total={total} CPU norm and head continuation"
        );
        if exercise_faults && sequence == 0 {
            worker.inner.checked_cells()?;
            dense.ragged_batch()?;
            routed.ragged_batch()?;
            dense.tile_edges()?;
            routed.tile_edges()?;
            let at = 2;
            let first = upload(&worker, &inputs[..at], width)?;
            let second = upload(&worker, &inputs[at..], width)?;
            dense.faults(&second, &first, &dense_ref[..at], &dense_ref[at..], &inputs)?;
            let first = upload(&worker, &routed_inputs[..at], width)?;
            let second = upload(&worker, &routed_inputs[at..], width)?;
            routed.faults(
                &second,
                &first,
                &routed_ref[..at],
                &routed_ref[at..],
                &routed_inputs,
            )?;

            let routed_input = upload(&worker, &routed_inputs, width)?;
            let mut state = routed
                .layer
                .state(sequence, &mut MetalLinearStats::default())?;
            let mut stats = MetalLinearStats::default();
            let (_, demand) = routed.advance(
                &routed_input,
                &mut state,
                &mut routed_scratch,
                &mut stats,
                &routed_ref,
            )?;
            routed.admission(&routed_input, &routed_ref, demand)?;

            let mut timings = Vec::new();
            for attempt in 0..4 {
                let mut state = dense
                    .layer
                    .state(sequence, &mut MetalLinearStats::default())?;
                let mut stats = MetalLinearStats::default();
                let start = Instant::now();
                let (_, work) = dense.advance(
                    &embedded,
                    &mut state,
                    &mut dense_scratch,
                    &mut stats,
                    &dense_ref,
                )?;
                if attempt == 0 {
                    dense.admission(&embedded, &dense_ref, work)?;
                } else {
                    timings.push((start.elapsed().as_nanos(), stats.0.completed_gpu_ns()));
                }
            }
            println!("P70MU resident dense repeats wall/gpu_ns={timings:?}");
            timings.sort_unstable_by_key(|sample| sample.0);
            let wall = (timings[1].0, timings[2].0);
            timings.sort_unstable_by_key(|sample| sample.1);
            println!(
                "P70MU median/worst wall_ns={wall:?} gpu_ns={:?}",
                (timings[1].1, timings[2].1)
            );
        }
    }
    Ok(digest)
}

pub(super) fn streamed_layers(
    snapshot: &QuantizedWeights,
    worker: &MetalLinearWorker<'_>,
    meter: &Meter,
    device: &ffi::Device,
) -> Result<()> {
    let rows = 3;
    let width = snapshot.config().h;
    let inputs = (0..rows)
        .map(|pos| input_row(width, 0, pos))
        .collect::<Vec<_>>();
    let resident = upload(worker, &inputs, width)?;
    for index in [0, routed_index(snapshot.config())] {
        let ff = &snapshot.config().layers[index].feed_forward;
        let names = expert_names(index, ff);
        let slots = slot_bindings(snapshot, ff, &names)?;
        let start = Instant::now();
        let mut setup = TransferCounts::default();
        let layer = worker.layer(snapshot, index, slots.as_deref(), &mut setup)?;
        println!(
            "RF57C streamed linear layer={index} bind={:?} {setup:?}",
            start.elapsed()
        );
        let trial = Trial {
            worker,
            layer: &layer,
            meter,
            snapshot,
            index,
        };
        let expected = steps(&mut Serial::new(snapshot, index)?, &inputs)?;
        let mut scratch = layer.scratch(rows)?;
        for sample in 0..4 {
            let mut stats = MetalLinearStats::default();
            let mut state = layer.state(0, &mut MetalLinearStats::default())?;
            let before = meter.usage();
            let begin = Instant::now();
            let mut advance = || layer.advance(&resident, &mut state, 0, &mut scratch, &mut stats);
            let (output, trace) = if sample == 0 {
                let ((output, trace), memory) =
                    device.allocation_samples(|| super::ffi::kernel_commands(advance));
                println!("RF57C streamed linear layer={index} warmup_mtl_bytes={memory:?}");
                (output, Some(trace))
            } else {
                (advance(), None)
            };
            let elapsed = begin.elapsed();
            let after = meter.usage();
            trial.verify(&output?, &stats, &expected, 0)?;
            if let Some(trace) = trace {
                super::causal_stack::reconcile_commands(before, after, &trace);
            }
            println!(
                "RF57C streamed linear layer={index} sample={sample} wall={elapsed:?} gpu_ns={}",
                stats.0.completed_gpu_ns()
            );
        }
    }
    Ok(())
}

pub(super) fn launch_admission(
    snapshot: &QuantizedWeights,
    worker: &MetalLinearWorker<'_>,
    meter: &Meter,
) -> Result<()> {
    let width = snapshot.config().h;
    let input = input_row(width, 0, 0);
    let resident = upload(worker, std::slice::from_ref(&input), width)?;
    for index in [0, routed_index(snapshot.config())] {
        let ff = &snapshot.config().layers[index].feed_forward;
        let names = expert_names(index, ff);
        let slots = slot_bindings(snapshot, ff, &names)?;
        let layer = worker.layer(
            snapshot,
            index,
            slots.as_deref(),
            &mut TransferCounts::default(),
        )?;
        let trial = Trial {
            worker,
            layer: &layer,
            meter,
            snapshot,
            index,
        };
        let reference = [Serial::new(snapshot, index)?.step(&input)?];
        let mut scratch = layer.scratch(1)?;
        let mut state = layer.state(0, &mut MetalLinearStats::default())?;
        let (_, demand) = trial.advance(
            &resident,
            &mut state,
            &mut scratch,
            &mut MetalLinearStats::default(),
            &reference,
        )?;
        trial.admission(&resident, &reference, demand)?;
    }
    Ok(())
}

fn cancel_last(snapshot: &QuantizedWeights, placement: Placement) -> Result<()> {
    let meter = Meter::new(allowance(), Cancellation::default());
    let device = Rc::new(ffi::Device::new_metered(meter.clone(), placement)?);
    let projector = projector(snapshot, device)?;
    let mut setup = TransferCounts::default();
    let worker = projector.linear_worker(&mut setup)?;
    let layer = worker.layer(snapshot, 0, None, &mut setup)?;
    let width = snapshot.config().h;
    let input = upload(&worker, &[input_row(width, 0, 0)], width)?;
    let mut scratch = layer.scratch(1)?;
    let mut stats = MetalLinearStats::default();
    let mut state = layer.state(0, &mut stats)?;
    let before = meter.usage();
    stats.0.fault = ffi::linear::Fault::CancelBeforeFinal;
    let result = layer.advance(&input, &mut state, 0, &mut scratch, &mut stats);
    let after = meter.usage();
    assert!(
        matches!(result, Err(Error::Resource(r)) if r.cause == nacre_scorer::allowance::Cause::Cancelled)
    );
    assert_eq!(state.position(), 0);
    assert!(after.completed.get(ResourceKind::Work) > before.completed.get(ResourceKind::Work));
    assert_eq!(stats.submissions(), stats.completion_waits());
    assert_eq!(after.live, before.live);
    let attempted = after.attempted;
    assert!(
        matches!(layer.advance(&input, &mut state, 0, &mut scratch, &mut stats), Err(Error::Resource(r)) if r.cause == nacre_scorer::allowance::Cause::Cancelled)
    );
    assert_eq!(meter.usage().attempted, attempted);
    println!(
        "P70MU cancellation after useful work submissions={} committed_position=0",
        stats.submissions()
    );
    Ok(())
}

#[test]
fn linear_snapshot_slot_validation() -> Result<()> {
    snapshots(Config::nacre_tiny(), |[snapshot, ..]| {
        let ff = &snapshot.config().layers[1].feed_forward;
        let names = expert_names(1, ff);
        let mut slots = slot_bindings(&snapshot, ff, &names)?.unwrap();
        crate::body::check_linear_slots(&snapshot, 1, Some(&slots))?;
        let projections = slots[0].projections;
        slots[0].slot.enabled = false;
        slots[0].projections = None;
        assert!(matches!(
            crate::body::check_linear_slots(&snapshot, 1, Some(&slots)),
            Err(Error::Shape(_))
        ));
        slots[0].slot.enabled = true;
        for part in 0..3 {
            let mut wrong = projections.unwrap();
            wrong[part] = slots[1].projections.unwrap()[part];
            slots[0].projections = Some(wrong);
            assert!(matches!(
                crate::body::check_linear_slots(&snapshot, 1, Some(&slots)),
                Err(Error::Shape(_))
            ));
        }
        Ok(())
    })
}

#[test]
fn linear_layer_rejects_mismatched_expert_bindings() -> Result<()> {
    let placement = MetalProjector::system_placement(0)?;
    let meter = Meter::new(allowance(), Cancellation::default());
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    weights
        .tensor_mut("layers.1.post_attention_layernorm.weight")
        .unwrap()
        .fill(1.0);
    for (part, value) in [("gate", 1.0), ("up", 2.0), ("down", 3.0)] {
        weights
            .tensor_mut(&format!("layers.1.mlp.experts.0.{part}_proj.weight"))
            .unwrap()
            .fill(value);
    }
    let directory = Scratch::new();
    let store = Store::open(&directory.0).unwrap();
    let manifest = store.ingest(&weights).unwrap();
    let snapshot = QuantizedWeights::from_store(&store, &manifest)?;
    let projector = MetalProjector::new_metered(
        &snapshot,
        meter.clone(),
        placement,
        &mut WarmStats::default(),
    )?;
    let worker = projector.linear_worker(&mut TransferCounts::default())?;
    let ff = &snapshot.config().layers[1].feed_forward;
    let names = expert_names(1, ff);
    let mut slots = slot_bindings(&snapshot, ff, &names)?.unwrap();
    assert_eq!(slots.len(), 12);
    assert!(slots.iter().all(|slot| slot.slot.enabled));
    let projections = slots[0].projections;
    let mut setup = TransferCounts::default();
    // Both changes are internally consistent and leave enough enabled experts.
    let before = meter.usage();
    slots[0].slot.enabled = false;
    slots[0].projections = None;
    let disabled = worker.layer(&snapshot, 1, Some(&slots), &mut setup);
    assert!(matches!(disabled, Err(Error::Shape(_))));
    drop(disabled);
    slots[0].slot.enabled = true;
    for part in 0..3 {
        let mut wrong = projections.unwrap();
        wrong[part] = slots[1].projections.unwrap()[part];
        slots[0].projections = Some(wrong);
        let swapped = worker.layer(&snapshot, 1, Some(&slots), &mut setup);
        assert!(matches!(swapped, Err(Error::Shape(_))));
    }
    assert_eq!(setup, TransferCounts::default());
    assert_eq!(meter.usage(), before);
    slots[0].projections = projections;
    let layer = worker.layer(&snapshot, 1, Some(&slots), &mut setup)?;
    let input = vec![A; STREAMS * snapshot.config().h];
    let mut serial = Serial::new(&snapshot, 1)?;
    let expected = serial.step(&input)?;
    let expert = network(
        &snapshot,
        "layers.1.mlp.experts.0",
        &expected.ff_input,
        &mut SaturationCounter::default(),
    )?;
    assert!(expert.iter().any(|&value| value != 0));
    assert_eq!(
        expected
            .routes
            .iter()
            .map(|choice| choice.slot)
            .collect::<Vec<_>>(),
        (0..8).collect::<Vec<_>>()
    );
    Trial {
        worker: &worker,
        layer: &layer,
        meter: &meter,
        snapshot: &snapshot,
        index: 1,
    }
    .advance(
        &upload(&worker, &[input], snapshot.config().h)?,
        &mut layer.state(0, &mut MetalLinearStats::default())?,
        &mut layer.scratch(1)?,
        &mut MetalLinearStats::default(),
        &[expected],
    )?;
    Ok(())
}

#[test]
fn linear_layer_admits_host_parameters_before_upload() -> Result<()> {
    let placement = MetalProjector::system_placement(0)?;
    let meter = Meter::new(allowance(), Cancellation::default());
    let device = Rc::new(ffi::Device::new_metered(meter.clone(), placement)?);
    snapshots(Config::nacre_tiny(), |[snapshot, ..]| {
        let projector = projector(&snapshot, device)?;
        let worker = projector.linear_worker(&mut TransferCounts::default())?;
        let mut setup = TransferCounts::default();
        let host = ResourceKind::HostBytes;
        let competing = meter.reserve(
            Amounts::default().with(host, meter.remaining(host)),
            Phase::Setup,
            placement,
        )?;
        let before = meter.usage();
        let gain_bytes =
            (snapshot.direct_len("layers.0.input_layernorm.weight")? * size_of::<i32>()) as u128;
        assert!(
            matches!(worker.layer(&snapshot, 0, None, &mut setup), Err(Error::Resource(r)) if r.kind == host && r.phase == Phase::Setup && r.requested == gain_bytes)
        );
        assert_eq!(setup, TransferCounts::default());
        assert_eq!(meter.usage(), before);
        drop(competing);
        let dense = worker.layer(&snapshot, 0, None, &mut setup)?;
        let host_only = || {
            let live = meter.usage().live;
            live.get(host)
                .saturating_sub(live.get(ResourceKind::DeviceBytes))
        };
        let baseline = before
            .live
            .get(host)
            .saturating_sub(before.live.get(ResourceKind::DeviceBytes));
        if projector.device.has_unified_memory() {
            assert_eq!(host_only(), baseline);
        }
        drop(dense);
        let ff = &snapshot.config().layers[1].feed_forward;
        let names = expert_names(1, ff);
        let slots = slot_bindings(&snapshot, ff, &names)?.unwrap();
        let routed = worker.layer(&snapshot, 1, Some(&slots), &mut setup)?;
        if projector.device.has_unified_memory() {
            assert_eq!(
                host_only() - baseline,
                (slots.len() * size_of::<i32>()) as u128
            );
        }
        drop(routed);
        assert_eq!(meter.usage().live.get(host), before.live.get(host));
        Ok(())
    })
}

pub(super) fn device_gate() -> Result<()> {
    let placement = ffi::Device::system_placement(0)?;
    let meter = Meter::new(allowance(), Cancellation::default());
    let device = Rc::new(ffi::Device::new_metered(meter.clone(), placement)?);
    println!("P70MU placement={placement:?}");
    snapshots(Config::nacre_tiny(), |[original, patch, rollback, cold]| {
        let baseline = pair(&original, device.clone(), &meter, true)?;
        assert_ne!(pair(&patch, device.clone(), &meter, false)?, baseline);
        assert_eq!(pair(&rollback, device.clone(), &meter, false)?, baseline);
        assert_eq!(pair(&cold, device.clone(), &meter, false)?, baseline);
        cancel_last(&original, placement)
    })?;
    launch_snapshots(|snapshot| {
        pair(snapshot, device.clone(), &meter, false)?;
        Ok(())
    })
}

#[test]
fn serial_linear_intermediates_and_body_patch() -> Result<()> {
    snapshots(Config::nacre_tiny(), |snapshots| {
        let records = snapshots.each_ref().map(|snapshot| -> Result<_> {
            let inputs: Vec<_> = (0..3)
                .map(|position| input_row(snapshot.config().h, 0, position))
                .collect();
            let dense = steps(&mut Serial::new(snapshot, 0)?, &inputs)?;
            assert!(dense.iter().all(|row| row.routes.is_empty()));
            let after: Vec<_> = dense.iter().map(|row| row.streams.clone()).collect();
            let routed = steps(&mut Serial::new(snapshot, 1)?, &after)?;
            assert!(routed.iter().all(|row| row.routes.len() == 8));
            Ok((dense, routed))
        });
        let [original, patch, rollback, cold] = records;
        let original = original?;
        assert_ne!(original, patch?);
        assert_eq!(original, rollback?);
        assert_eq!(original, cold?);
        println!("P70MU serial layer intermediates dense and routed, real_device_work=0");
        Ok(())
    })
}

#[test]
fn serial_linear_launch_and_growth() -> Result<()> {
    launch_snapshots(|snapshot| {
        let width = snapshot.config().h;
        let index = routed_index(snapshot.config());
        let routed = format!("layers.{index}.");
        for spec in snapshot.config().tensor_table().unwrap() {
            if spec.shape.len() > 1
                && (spec.name.starts_with("layers.0.") || spec.name.starts_with(&routed))
            {
                assert!(
                    Layout::from_blocks(snapshot.blocks(&spec.name)?).is_some(),
                    "{}",
                    spec.name
                );
            }
        }
        let mut dense = Serial::new(snapshot, 0)?;
        let mut routed = Serial::new(snapshot, index)?;
        for position in 0..2 {
            let first = dense.step(&input_row(width, 0, position))?;
            let next = routed.step(&first.streams)?;
            assert_eq!(next.streams.len(), STREAMS * width);
            assert_eq!(next.routes.len(), 8);
            assert!(next.streams.iter().any(|&value| value != 0));
        }
        println!("P70MU launch CPU H={width} dense and routed real_device_work=0");
        Ok(())
    })
}
