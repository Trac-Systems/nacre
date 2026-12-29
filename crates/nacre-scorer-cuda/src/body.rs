use std::{any::Any, collections::HashMap, ops::Deref, sync::Arc};

use nacre_scorer::{
    A, Error, M, ProjectionOutput, ProjectionWeights, QuantizedWeights, Result,
    forward::device::{
        ExpertBatch, HeadSelection, KdaBatch, MixCollapse, ResidentCounts, ResidentOutput,
        RoutedBlock, RoutedOutput, SparseBatch, SparseShape, WarmBody, WarmInput, WarmKda,
        WarmRoutedBlock, WarmSlab, WarmSparse, WarmStreams,
    },
    kda::Run,
    nonlinear::inverse_root,
    weights::{HostStage, time_host_stage},
};

use crate::{
    CudaError, CudaProjector, ResidentMatrices,
    ffi::{
        self,
        body::{
            Body, Coefficients, ExpertFault, HeadRows, Layer, Norm, RecurrentState, ResidentMixing,
            RoutedExpert, Rows, SparseInputs, SparseState, Staging, local_expert_meter,
        },
    },
    warm::WarmStats,
};

impl CudaProjector {
    fn body_layer(&self, weights: ProjectionWeights<'_>) -> Result<Layer<'_>> {
        Ok(Layer {
            projection: self.resident_projection(weights)?,
            group: weights.group_width(),
        })
    }

    fn body_stage<T>(
        &self,
        rows: usize,
        stage: impl FnOnce(&mut WarmStats) -> &mut crate::StageStats,
        run: impl FnOnce(&mut ffi::body::Body<'_>) -> std::result::Result<T, crate::CudaError>,
    ) -> Result<(T, Staging)> {
        self.run_stage(stage, |device| device.body(rows, run))
            .map_err(|error| error.error)
    }
}

fn checked(values: &[i32]) -> Result<Vec<i32>> {
    if values.iter().any(|&v| v.unsigned_abs() > M as u32) {
        return Err(Error::Domain("CUDA body coefficient range"));
    }
    Ok(values.to_vec())
}

fn output_rows(values: Vec<i32>, counts: &[u64]) -> Result<Vec<ProjectionOutput>> {
    if counts.is_empty()
        || values.is_empty()
        || !values.len().is_multiple_of(counts.len())
        || values.iter().any(|&v| v.unsigned_abs() > M as u32)
    {
        return Err(Error::Projection("invalid CUDA body activation readback"));
    }
    Ok(values
        .chunks_exact(values.len() / counts.len())
        .zip(counts)
        .map(|(row, &saturations)| ProjectionOutput {
            values: row.to_vec(),
            saturations,
        })
        .collect())
}

fn single_output(mut host: Staging) -> Result<Vec<ProjectionOutput>> {
    let values = host
        .values
        .pop()
        .ok_or(Error::Projection("missing CUDA body output"))?;
    output_rows(values, &host.counts)
}

fn resident_rows(storage: &dyn Any) -> Result<&Rows> {
    storage
        .downcast_ref::<Rows>()
        .ok_or(Error::Projection("incompatible CUDA resident rows"))
}

fn row_count(input: WarmInput<'_>) -> Result<usize> {
    Ok(match input {
        WarmInput::Host(rows) => rows.len(),
        WarmInput::Resident(storage) => resident_rows(storage)?.rows,
    })
}

enum LoadedRows<'a> {
    Uploaded(Rows),
    Resident(&'a Rows),
}

impl Deref for LoadedRows<'_> {
    type Target = Rows;
    fn deref(&self) -> &Rows {
        match self {
            Self::Uploaded(rows) => rows,
            Self::Resident(rows) => rows,
        }
    }
}

fn load<'a>(
    body: &mut Body<'_>,
    input: WarmInput<'a>,
    width: usize,
) -> std::result::Result<LoadedRows<'a>, crate::CudaError> {
    Ok(match input {
        WarmInput::Host(rows) => LoadedRows::Uploaded(body.rows(rows, width)?),
        WarmInput::Resident(storage) => {
            let rows = resident_rows(storage)?;
            body.check_rows(rows, width)?;
            LoadedRows::Resident(rows)
        }
    })
}

fn retained(rows: Rows, host: Staging) -> ResidentOutput {
    ResidentOutput {
        storage: Box::new(rows),
        saturations: host.counts.into(),
    }
}

struct Streams<'a> {
    projector: &'a CudaProjector,
    values: WarmSlab,
    coeff: Option<Coefficients>,
    pending: Option<WarmSlab>,
    rows: usize,
    width: usize,
}

const MIXING_SITES: [(&str, &str); 2] = [
    ("attn", "input_layernorm.weight"),
    ("ffn", "post_attention_layernorm.weight"),
];

pub(crate) type MixingParameters = HashMap<String, Arc<ResidentMixing>>;

/// Shared device bytes for the resident collapse inputs of the active layers.
pub fn warm_mixing_parameter_bytes(config: &nacre_model::Config) -> u128 {
    config
        .layers
        .iter()
        .filter(|layer| !layer.bypass)
        .map(|layer| {
            MIXING_SITES.len() as u128
                * size_of::<i32>() as u128
                * (layer.h as u128 + nacre_scorer::mixing::MIX_ROWS as u128 + 3)
        })
        .sum()
}

pub(crate) fn prepare_mixing(
    snapshot: &QuantizedWeights,
    device: &mut ffi::Device,
) -> std::result::Result<MixingParameters, crate::CudaError> {
    let mut parameters = HashMap::new();
    for (index, _) in snapshot
        .config()
        .layers
        .iter()
        .enumerate()
        .filter(|(_, l)| !l.bypass)
    {
        for (site, norm) in MIXING_SITES {
            let prefix = format!("layers.{index}");
            let projection = format!("{prefix}.hc_{site}_fn");
            let load = |name| checked(&snapshot.direct(name)?);
            let values = [
                load(&format!("{prefix}.hc_{site}_scale"))?,
                load(&format!("{prefix}.hc_{site}_base"))?,
                load(&format!("{prefix}.{norm}"))?,
            ];
            parameters.insert(projection, device.upload_mixing(values)?);
        }
    }
    Ok(parameters)
}

impl Streams<'_> {
    fn current<'a>(
        &'a self,
        body: &mut Body<'_>,
    ) -> std::result::Result<LoadedRows<'a>, crate::CudaError> {
        let values = load(body, self.values.input(), self.width)?;
        if let Some(output) = &self.pending {
            let coeff = self
                .coeff
                .as_ref()
                .ok_or(Error::Projection("missing CUDA stream coefficients"))?;
            let input = output.input();
            let width = match input {
                WarmInput::Host(rows) => rows.first().map_or(0, Vec::len),
                WarmInput::Resident(storage) => resident_rows(storage)?.width,
            };
            let output = load(body, input, width)?;
            return Ok(LoadedRows::Uploaded(
                body.mix_update(&values, coeff, &output)?,
            ));
        }
        Ok(values)
    }
}

impl WarmStreams for Streams<'_> {
    fn collapse(&mut self, stage: MixCollapse<'_>) -> Result<ResidentOutput> {
        let width = stage.projection.columns;
        let divisor = stage
            .initial_width
            .checked_mul(4)
            .ok_or(Error::Shape("CUDA stream RMS divisor"))?;
        let layer = self.projector.body_layer(stage.projection)?;
        let inputs = [stage.scale, stage.base, stage.gain];
        let resident = self
            .projector
            .warm
            .as_ref()
            .and_then(|warm| warm.mixing.as_ref())
            .and_then(|parameters| parameters.get(stage.projection.name))
            // WarmStreams accepts explicit parameters as well as snapshot inputs.
            .filter(|mixing| mixing.host.each_ref().map(Vec::as_slice) == inputs);
        let upload = resident
            .is_none()
            .then(|| {
                Ok::<_, Error>([
                    checked(stage.scale)?,
                    checked(stage.base)?,
                    checked(stage.gain)?,
                ])
            })
            .transpose()?;
        let ((values, coeff, hidden), host) = self
            .projector
            .run_stage(
                |s| &mut s.mixing,
                |device| {
                    device.body_mixing(self.rows, resident, |body| {
                        let uploaded;
                        let [scale, base, gain] = if let Some([scale, base, gain]) = upload {
                            uploaded =
                                [body.upload(scale)?, body.upload(base)?, body.upload(gain)?];
                            uploaded.each_ref().map(|buffer| &**buffer)
                        } else {
                            resident.unwrap().device.each_ref()
                        };
                        let values = self.current(body)?;
                        #[cfg(test)]
                        {
                            if ffi::causal_trace_active() {
                                body.trace_rows("mix.streams", &values)?;
                            }
                            body.trace_counts("mix.prior_update")?;
                        }
                        let input = body.norm(&values, Norm::Gather { width, divisor })?;
                        #[cfg(test)]
                        body.trace_rows("mix.gather_rms", &input)?;
                        let projected = body.project_one(&input, layer)?;
                        #[cfg(test)]
                        body.trace_rows("mix.projected", &projected)?;
                        let coeff = body.mix_coeff(&projected, scale, base, false)?;
                        let collapsed = body.mix_collapse(&values, &coeff)?;
                        let hidden = body.norm(
                            &collapsed,
                            Norm::Rms {
                                gain: Some(gain),
                                divisor: stage.initial_width,
                            },
                        )?;
                        #[cfg(test)]
                        body.trace_rows("mix.hidden", &hidden)?;
                        let values = match values {
                            LoadedRows::Uploaded(rows) => Some(rows),
                            LoadedRows::Resident(_) => None,
                        };
                        Ok((values, coeff, hidden))
                    })
                },
            )
            .map_err(|error| error.error)?;
        if let Some(values) = values {
            self.values = WarmSlab::Resident(Box::new(values));
        }
        self.coeff = Some(coeff);
        self.pending = None;
        Ok(retained(hidden.share_packing(), host))
    }

    fn update(&mut self, output: WarmSlab) -> Result<()> {
        if self.coeff.is_none() || self.pending.is_some() {
            return Err(Error::Projection("unexpected CUDA stream update"));
        }
        self.pending = Some(output);
        Ok(())
    }

    fn finish(
        self: Box<Self>,
        gain: &[i32],
        divisor: usize,
    ) -> Result<(ResidentOutput, ResidentCounts)> {
        let gain = checked(gain)?;
        let (output, mut host) = self.projector.body_stage(
            self.rows,
            |s| &mut s.norms,
            |body| {
                body.separate_stream_finish_counts(self.rows)?;
                let gain = body.upload(gain)?;
                let values = self.current(body)?;
                body.count_stream_finish(self.rows);
                let mean = body.mix_mean(&values)?;
                let output = body.norm(
                    &mean,
                    Norm::Rms {
                        gain: Some(&gain),
                        divisor,
                    },
                )?;
                #[cfg(test)]
                if ffi::causal_trace_active() {
                    body.trace_rows("head.streams", &values)?;
                    body.trace_rows("head.normalized", &output)?;
                }
                Ok(output)
            },
        )?;
        let head = host.counts.split_off(self.rows);
        let mixing = std::mem::replace(&mut host.counts, head);
        Ok((
            ResidentOutput {
                storage: Box::new(output.into_head()),
                saturations: host.counts.into(),
            },
            mixing.into(),
        ))
    }
}

#[cfg(test)]
thread_local! {
    static TEST_RESIDENT_EXPERTS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn with_resident_experts<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_RESIDENT_EXPERTS.set(self.0);
        }
    }
    let _mode = Restore(TEST_RESIDENT_EXPERTS.replace(true));
    run()
}

pub(super) fn resident_expert_mode() -> bool {
    #[cfg(test)]
    if TEST_RESIDENT_EXPERTS.get() {
        return true;
    }
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED
        .get_or_init(|| std::env::var_os("NACRE_CUDA_RESIDENT_EXPERTS").is_some_and(|v| v == "1"))
}

pub(super) fn bind_snapshot_experts(
    snapshot: &QuantizedWeights,
    device: &mut ffi::Device,
    matrices: &mut ResidentMatrices,
) -> std::result::Result<(), CudaError> {
    use nacre_model::FeedForward;

    let config = snapshot.config();
    let layers = config
        .layers
        .iter()
        .enumerate()
        .map(|(index, layer)| (format!("layers.{index}.mlp"), layer))
        .chain(std::iter::once(("mtp.mlp".to_owned(), &config.mtp)));
    for (prefix, layer) in layers {
        let FeedForward::Moe { slots, .. } = &layer.feed_forward else {
            continue;
        };
        if layer.bypass {
            continue;
        }
        let mut experts = Vec::new();
        experts
            .try_reserve_exact(slots.len())
            .map_err(|_| Error::Allocation("CUDA snapshot expert bindings"))?;
        for slot in slots {
            let expert = slot
                .enabled
                .then(|| {
                    let name = format!("{prefix}.experts.{}", slot.id);
                    let [gate, up, down] = ["gate_proj", "up_proj", "down_proj"]
                        .map(|part| format!("{name}.{part}.weight"));
                    let resolve = |name| -> Result<Layer<'_>> {
                        let weights = snapshot.matrix(name)?;
                        let resident = matrices
                            .get(name)
                            .ok_or(Error::Projection("missing CUDA expert weights"))?;
                        Ok(Layer {
                            projection: ffi::Projection {
                                matrix: &resident.matrix,
                                first: 0,
                                rows: resident.rows,
                            },
                            group: weights.group_width(),
                        })
                    };
                    Ok::<_, Error>([resolve(&gate)?, resolve(&up)?, resolve(&down)?])
                })
                .transpose()?;
            experts.push(expert);
        }
        let bias = snapshot.direct(&format!("{prefix}.gate.e_score_correction_bias"))?;
        let binding = device.bind_experts(slots, &bias, &experts, layer.h, layer.h)?;
        matrices
            .get_mut(&format!("{prefix}.gate.weight"))
            .ok_or(Error::Projection("missing CUDA router weights"))?
            .experts = Some(binding);
    }
    Ok(())
}

impl WarmRoutedBlock for CudaProjector {
    fn run(
        &self,
        input: WarmInput<'_>,
        block: RoutedBlock<'_>,
        histogram: bool,
    ) -> Result<RoutedOutput> {
        let router = self.body_layer(block.router)?;
        let shared = self.network_layers(block.shared)?;
        // The router view authenticates the binding to the same snapshot.
        // Slot IDs, correction bias and expert projections were taken from
        // that immutable snapshot at preparation, before workers forked.
        let binding = self
            .resident(block.router)
            .and_then(|r| r.experts.clone())
            .ok_or(Error::Projection("missing CUDA snapshot expert binding"))?;
        if block.slots.len() != router.projection.rows
            || block.correction_bias.len() != router.projection.rows
        {
            return Err(Error::Shape("CUDA routed block metadata"));
        }
        let width = block.router.columns;
        let meter = local_expert_meter();
        let (output, mut host) = self
            .run_stage(
                |s| &mut s.feed_forward,
                |device| {
                    device.expert_body(
                        row_count(input)?,
                        binding,
                        &meter,
                        histogram,
                        false,
                        |body| {
                            let input = load(body, input, width)?;
                            let output =
                                body.resident_experts(&input, router, shared, ExpertFault::None)?;
                            #[cfg(test)]
                            body.trace_rows("ff.output", &output)?;
                            Ok(output)
                        },
                    )
                },
            )
            .map_err(|error| error.error)?;
        #[cfg(test)]
        if ffi::body::trace_enabled() {
            use nacre_scorer::allowance::ResourceKind::{Submissions, Waits, Work};
            let usage = meter.usage();
            assert_eq!(usage.attempted.get(Submissions), 8);
            assert_eq!(usage.completed.get(Submissions), 8);
            assert_eq!(usage.attempted.get(Waits), 1);
            assert_eq!(usage.completed.get(Waits), 1);
            assert!(usage.completed.get(Work) > 0);
            assert_eq!(usage.failed, Default::default());
            assert_eq!(usage.uncertain, Default::default());
            println!("resident grouped FF ledger {usage:?}");
        }
        let histogram = std::mem::take(&mut host.expert_histogram)
            .into_iter()
            .map(u64::from)
            .collect::<Vec<_>>();
        Ok(RoutedOutput {
            output: retained(output, host),
            histogram: histogram.into(),
        })
    }
}

impl WarmBody for CudaProjector {
    fn routed_block(&self) -> Option<&dyn WarmRoutedBlock> {
        resident_expert_mode().then_some(self)
    }

    fn streams(&self, input: Vec<Vec<i32>>) -> Result<Box<dyn WarmStreams + '_>> {
        let rows = input.len();
        let width = input.first().map_or(0, Vec::len);
        Ok(Box::new(Streams {
            projector: self,
            values: WarmSlab::Host(input),
            coeff: None,
            pending: None,
            rows,
            width,
        }))
    }

    fn moe_router(
        &self,
        weights: ProjectionWeights<'_>,
        input: WarmInput<'_>,
    ) -> Result<Vec<ProjectionOutput>> {
        let layer = self.body_layer(weights)?;
        let (_, host) = self.body_stage(
            row_count(input)?,
            |s| &mut s.feed_forward,
            |body| {
                let input = load(body, input, weights.columns)?;
                let output = body.project_one(&input, layer)?;
                body.download(&output)
            },
        )?;
        single_output(host)
    }

    fn moe_experts(
        &self,
        input: WarmInput<'_>,
        routed: &[ExpertBatch<'_>],
        shared: [ProjectionWeights<'_>; 3],
    ) -> Result<ResidentOutput> {
        let width = shared[0].columns;
        let shared = self.network_layers(shared)?;
        let routed = routed
            .iter()
            .map(|expert| {
                if expert.weights[0].columns != width {
                    return Err(Error::Shape("CUDA routed expert input width"));
                }
                Ok(RoutedExpert {
                    layers: self.network_layers(expert.weights)?,
                    rows: expert.rows,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let (output, host) = self.body_stage(
            row_count(input)?,
            |s| &mut s.feed_forward,
            |body| {
                let input = load(body, input, width)?;
                body.experts(&input, &routed, shared)
            },
        )?;
        Ok(retained(output, host))
    }

    fn swiglu_resident(
        &self,
        weights: [ProjectionWeights<'_>; 3],
        input: WarmInput<'_>,
    ) -> Result<ResidentOutput> {
        let layers = self.network_layers(weights)?;
        let rows = row_count(input)?;
        let (output, host) = self
            .run_stage(
                |stats| &mut stats.feed_forward,
                |device| {
                    #[cfg(test)]
                    let failure = tests::take_feed_forward_failure(device);
                    device.body(rows, |body| {
                        let input = load(body, input, weights[0].columns)?;
                        let output = body.network(&input, layers)?;
                        #[cfg(test)]
                        {
                            body.trace_rows("ff.output", &output)?;
                            if failure == Some(tests::FeedForwardFailure::BeforeResidual) {
                                return Err(Error::Projection(
                                    "injected CUDA failure before FF residual",
                                )
                                .into());
                            }
                        }
                        Ok(output)
                    })
                },
            )
            .map_err(|error| error.error)?;
        Ok(retained(output, host))
    }

    fn sparse_layer(
        &self,
        sequence_lengths: &[usize],
        shape: SparseShape,
    ) -> Result<Box<dyn WarmSparse + '_>> {
        let state = SparseState::new(sequence_lengths, shape).map_err(|error| error.error)?;
        Ok(Box::new(Sparse {
            projector: self,
            state,
            index_norm_width: shape.initial_index_width,
        }))
    }

    fn head_loss(
        &self,
        weights: ProjectionWeights<'_>,
        selection: &[HeadSelection<'_>],
        targets: &[u32],
    ) -> Result<Vec<(u64, u64)>> {
        if weights.name != "lm_head.weight"
            || weights.first_row != 0
            || weights.rows != nacre_scorer::V
        {
            return Err(Error::Shape("full CUDA vocabulary head"));
        }
        let projection = self.resident_projection(weights)?;
        let segments = selection
            .iter()
            .map(|selection| {
                Ok(ffi::HeadSegment {
                    rows: selection
                        .storage
                        .downcast_ref::<HeadRows>()
                        .ok_or(Error::Projection("expected CUDA head rows"))?,
                    indices: selection.indices,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let reductions = self
            .run_head(|device| {
                device.project_resident_head(projection, &segments, weights.group_width(), targets)
            })
            .map_err(|error| error.error)?;
        time_host_stage(self, HostStage::HeadLog, || {
            reductions
                .into_iter()
                .map(|result| {
                    let peak = result.peak;
                    let mass_sum = result
                        .mass_sum
                        .ok_or(Error::Projection("missing CUDA head mass"))?;
                    let loss = nacre_scorer::jobs::token_loss_from_denominator(
                        peak.max,
                        peak.target,
                        mass_sum,
                    )?;
                    Ok((loss, peak.clamps))
                })
                .collect()
        })
    }

    fn readback(&self, storage: &dyn Any) -> Result<Vec<Vec<i32>>> {
        let (_, host) = if let Some(rows) = storage.downcast_ref::<HeadRows>() {
            self.body_stage(rows.rows, |s| &mut s.other, |body| body.download_head(rows))?
        } else {
            let rows = resident_rows(storage)?;
            self.body_stage(rows.rows, |s| &mut s.other, |body| body.download(rows))?
        };
        Ok(single_output(host)?
            .into_iter()
            .map(|output| output.values)
            .collect())
    }

    fn depthwise_silu(
        &self,
        weights: ProjectionWeights<'_>,
        input: &[Vec<[i32; 4]>],
    ) -> Result<Vec<ProjectionOutput>> {
        let layer = self.body_layer(weights)?;
        let (_, host) = self.body_stage(
            input.len(),
            |s| &mut s.depthwise,
            |body| {
                let projected = body.depthwise(input, layer)?;
                let activated = body.activate(&projected, None)?;
                body.download(&activated)
            },
        )?;
        single_output(host)
    }

    fn kda_layer(
        &self,
        sequences: usize,
        heads: usize,
        width: usize,
    ) -> Result<Box<dyn WarmKda + '_>> {
        let state = RecurrentState::new(sequences, heads, width).map_err(|error| error.error)?;
        Ok(Box::new(Recurrent {
            projector: self,
            state,
        }))
    }
}

impl CudaProjector {
    fn network_layers(&self, weights: [ProjectionWeights<'_>; 3]) -> Result<[Layer<'_>; 3]> {
        let [gate, up, down] = weights;
        if gate.columns != up.columns || gate.rows != up.rows || down.columns != gate.rows {
            return Err(Error::Shape("CUDA feed-forward chain"));
        }
        Ok([
            self.body_layer(gate)?,
            self.body_layer(up)?,
            self.body_layer(down)?,
        ])
    }
}

struct Sparse<'a> {
    projector: &'a CudaProjector,
    state: SparseState,
    index_norm_width: usize,
}

impl WarmSparse for Sparse<'_> {
    fn advance(
        &mut self,
        runs: &[Run],
        batch: SparseBatch<'_>,
        input: WarmInput<'_>,
    ) -> Result<ResidentOutput> {
        let (output, host) = self.advance_with(runs, batch, input, true, |_, _| Ok(()))?;
        Ok(retained(output, host))
    }
}

impl Sparse<'_> {
    fn advance_with(
        &mut self,
        runs: &[Run],
        batch: SparseBatch<'_>,
        input: WarmInput<'_>,
        compact_counts: bool,
        inspect: impl FnOnce(
            &mut Body<'_>,
            &SparseInputs<'_>,
        ) -> std::result::Result<(), crate::CudaError>,
    ) -> Result<(Rows, Staging)> {
        let rms = [batch.query, batch.key_value];
        let width = batch.query.projection.columns;
        let shape = self.state.dimensions;
        if batch.query.next.len() != 2
            || batch.key_value.next.len() != 1
            || rms.iter().any(|stage| {
                stage.projection.columns != width
                    || stage.next.iter().any(|p| p.columns != stage.gain.len())
            })
            || batch.query.next[0].rows != shape.q
            || batch.query.next[1].rows != shape.index_query
            || batch.key_value.next[0].rows != shape.kv
            || batch.output.columns != shape.heads_out
            || batch.index_key.columns != width
            || batch.index_branches.iter().any(|p| p.columns != width)
        {
            return Err(Error::Shape("CUDA sparse input projections"));
        }
        let rms = rms
            .into_iter()
            .map(|stage| {
                let first = self.projector.body_layer(stage.projection)?;
                let next = stage
                    .next
                    .iter()
                    .map(|&weights| self.projector.body_layer(weights))
                    .collect::<Result<Vec<_>>>()?;
                Ok((first, next, checked(stage.gain)?, stage.divisor))
            })
            .collect::<Result<Vec<_>>>()?;
        let key = self.projector.body_layer(batch.index_key)?;
        let [gate, weights] = batch.index_branches.map(|w| self.projector.body_layer(w));
        let branches = [gate?, weights?];
        let index_gain = checked(batch.index_gain)?;
        let index_bias = checked(batch.index_bias)?;
        let ape = checked(batch.ape)?;
        let output = self.projector.body_layer(batch.output)?;
        let rows = row_count(input)?;
        self.projector
            .run_stage(
                |stats| &mut stats.sparse_attention,
                |device| {
                    device.body_sparse(rows, runs, &mut self.state, |body, plan| {
                        let rms = rms
                            .into_iter()
                            .map(|(first, next, gain, divisor)| {
                                Ok((first, next, body.upload(gain)?, divisor))
                            })
                            .collect::<std::result::Result<Vec<_>, crate::CudaError>>()?;
                        let index_gain = body.upload(index_gain)?;
                        let index_bias = body.upload(index_bias)?;
                        let input = load(body, input, width)?;
                        let mut projected = Vec::with_capacity(3);
                        for (first, next, gain, divisor) in rms {
                            let projection = body.project_one(&input, first)?;
                            let normalized = body.norm(
                                &projection,
                                Norm::Rms {
                                    gain: Some(&gain),
                                    divisor,
                                },
                            )?;
                            projected.extend(body.project(&normalized, &next)?);
                        }
                        let [q, query, kv] = projected.as_slice() else {
                            return Err(
                                Error::Projection("CUDA sparse query or KV projections").into()
                            );
                        };
                        let key = body.project_one(&input, key)?;
                        let key = body.norm(
                            &key,
                            Norm::Centered {
                                gain: &index_gain,
                                bias: &index_bias,
                                width: self.index_norm_width,
                            },
                        )?;
                        let index = body.project(&input, &branches)?;
                        let inputs = SparseInputs {
                            query: q,
                            kv,
                            index_query: query,
                            index_key: &key,
                            index_gate: &index[0],
                            index_weights: &index[1],
                        };
                        inspect(body, &inputs)?;
                        #[cfg(test)]
                        if ffi::causal_trace_active() {
                            for (name, rows) in [
                                ("sparse.q", q),
                                ("sparse.kv", kv),
                                ("sparse.index_query", query),
                                ("sparse.index_key", &key),
                                ("sparse.index_gate", &index[0]),
                                ("sparse.index_weights", &index[1]),
                            ] {
                                body.trace_rows(name, rows)?;
                            }
                        }
                        let (heads, plan) = body.sparse_attention(plan, shape, inputs, ape)?;
                        let output = if compact_counts {
                            body.sparse_project_output(&plan, &heads, output)
                        } else {
                            body.project_one(&heads, output)
                        }?;
                        #[cfg(test)]
                        if ffi::causal_trace_active() {
                            body.trace_rows("sparse.output", &output)?;
                        }
                        Ok(output)
                    })
                },
            )
            .map_err(|error| error.error)
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::verify_linear_retry;

struct Recurrent<'a> {
    projector: &'a CudaProjector,
    state: RecurrentState,
}

impl WarmKda for Recurrent<'_> {
    fn advance(&mut self, runs: &[Run], input: KdaBatch<'_>) -> Result<ResidentOutput> {
        let KdaBatch {
            hidden,
            qkv_weights,
            tap_weights,
            gate_weights,
            output,
            bias,
            a_log,
            gain,
            initial_width,
        } = input;
        let width = self.state.width;
        let heads = self.state.heads;
        let channels = heads * width;
        let rows = row_count(hidden)?;
        if tap_weights.iter().any(|w| w.rows != channels)
            || qkv_weights.iter().any(|w| w.rows != channels)
            || output.columns != channels
            || a_log.len() != heads
            || gain.len() != width
            || bias.len() != channels
            || gate_weights[1].rows != channels
            || gate_weights[2].rows != heads
            || gate_weights[4].rows != channels
        {
            return Err(Error::Shape("CUDA recurrent body dimensions"));
        }
        if a_log.iter().any(|v| v.unsigned_abs() > (16 * A) as u32) {
            return Err(Error::InvalidWeight("A_log"));
        }
        let inverse = inverse_root(initial_width)?;
        let (bias, a_log, gain) = (checked(bias)?, checked(a_log)?, checked(gain)?);
        let table = self
            .state
            .run_table(runs, rows)
            .map_err(|error| error.error)?;
        let [q, k, v] = qkv_weights.map(|w| self.projector.body_layer(w));
        let qkv = [q?, k?, v?];
        let [q_tap, k_tap, v_tap] = tap_weights.map(|w| self.projector.body_layer(w));
        let [q_tap, k_tap, v_tap] = [q_tap?, k_tap?, v_tap?];
        let [f_a, f, beta, g_a, gate] = gate_weights.map(|w| self.projector.body_layer(w));
        let [f_a, f, beta, g_a, gate] = [f_a?, f?, beta?, g_a?, gate?];
        let output = self.projector.body_layer(output)?;
        let (output, host) = self
            .projector
            .run_stage(
                |s| &mut s.recurrent_state,
                |device| {
                    device.body_recurrent(rows, runs.len(), &mut self.state, |body| {
                        let table = body.upload_runs(table)?;
                        let bias = body.upload(bias)?;
                        let a_log = body.upload(a_log)?;
                        let gain = body.upload(gain)?;
                        let x = load(body, hidden, gate_weights[0].columns)?;
                        let projected = body.project(&x, &qkv)?;
                        #[cfg(test)]
                        for (name, value) in ["kda.q", "kda.k", "kda.v"].into_iter().zip(&projected)
                        {
                            body.trace_rows(name, value)?;
                        }
                        let [q, k, v] =
                            body.convolve_qkv(&projected, [q_tap, k_tap, v_tap], &table)?;
                        #[cfg(test)]
                        {
                            body.trace_rows("kda.q_tap", &q)?;
                            body.trace_rows("kda.k_tap", &k)?;
                            body.trace_rows("kda.v_tap", &v)?;
                            body.trace_counts("kda.after_taps")?;
                        }
                        let projected = body.project(&x, &[f_a, beta, g_a])?;
                        let f = body.project_one(&projected[0], f)?;
                        let gate = body.project_one(&projected[2], gate)?;
                        #[cfg(test)]
                        {
                            body.trace_rows("kda.f_a", &projected[0])?;
                            body.trace_rows("kda.beta", &projected[1])?;
                            body.trace_rows("kda.g_a", &projected[2])?;
                            body.trace_rows("kda.f", &f)?;
                            body.trace_rows("kda.gate", &gate)?;
                        }
                        let normalized = body.kda_norm(&q, &k, width, inverse)?;
                        let gates = body.kda_gates(&f, &projected[1], &bias, &a_log)?;
                        #[cfg(test)]
                        {
                            body.trace_wide("kda.normalized", &normalized)?;
                            body.trace_wide("kda.gates", &gates)?;
                            body.trace_counts("kda.after_gates")?;
                        }
                        let read = body.recurrent(&table, &normalized, &gates, &v, width)?;
                        #[cfg(test)]
                        {
                            body.trace_rows("kda.read", &read)?;
                            body.trace_counts("kda.after_read")?;
                            body.trace_recurrent_state()?;
                        }
                        let head = body.norm(
                            &read,
                            Norm::Gated {
                                gain: &gain,
                                gate: &gate,
                                groups: heads,
                                divisor: initial_width,
                            },
                        )?;
                        #[cfg(test)]
                        body.trace_rows("kda.gated_read", &head)?;
                        let output = body.project_one(&head, output)?;
                        #[cfg(test)]
                        body.trace_rows("kda.output", &output)?;
                        Ok(output)
                    })
                },
            )
            .map_err(|error| error.error)?;
        Ok(retained(output, host))
    }
}
