//! An opt-in resident linear layer for a metered Metal projector.

use nacre_scorer::{SaturationCounts, forward::device::RoutedSlot};

use crate::{
    Error, MetalProjector, QuantizedWeights, Result, TransferCounts,
    ffi::{HostStorage, linear},
};

/// Compiled layer kernels on the projector's metered queue.
pub struct MetalLinearWorker<'a> {
    projector: &'a MetalProjector,
    pub(crate) inner: linear::Worker<'a>,
}

/// Prepared parameters for a linear block in a single model snapshot.
pub struct MetalLinearLayer<'a>(pub(crate) linear::Layer<'a>);

/// The two committed causal caches for a sequence in a prepared layer.
pub struct MetalLinearState<'layer, 'device>(pub(crate) linear::State<'layer, 'device>);

/// Reusable feed-forward storage for a specific number of rows.
pub struct MetalLinearScratch(linear::Scratch);

/// One sequence's portion of a ragged layer batch.
pub struct MetalLinearRun<'run, 'layer, 'device> {
    inner: linear::Run<'run, 'layer, 'device>,
    original_order: usize,
}

impl<'run, 'layer, 'device> MetalLinearRun<'run, 'layer, 'device> {
    pub fn new(
        streams: &'run MetalLinearRows,
        state: &'run mut MetalLinearState<'layer, 'device>,
        start: usize,
        scratch: &'run mut MetalLinearScratch,
    ) -> Self {
        Self {
            inner: linear::Run {
                streams: &streams.0,
                state: &mut state.0,
                start,
                scratch: &mut scratch.0,
                output: None,
            },
            original_order: 0,
        }
    }

    pub fn take_output(&mut self) -> Option<MetalLinearOutput> {
        self.inner
            .output
            .take()
            .map(MetalLinearOutput::from_resident)
    }
}

/// An immutable resident matrix bound to its Metal queue.
pub struct MetalLinearRows(linear::Rows);

/// Completed streams and their mean, in the same order as the input.
pub struct MetalLinearOutput {
    pub streams: MetalLinearRows,
    pub hidden: MetalLinearRows,
    saturations: linear::HostVector<SaturationCounts>,
}

impl MetalLinearOutput {
    fn from_resident(output: linear::Output) -> Self {
        Self {
            streams: MetalLinearRows(output.streams),
            hidden: MetalLinearRows(output.hidden),
            saturations: output.saturations,
        }
    }

    pub fn saturations(&self) -> &[SaturationCounts] {
        &self.saturations
    }
}

/// Accumulated transfer and command counts for a metered layer.
#[derive(Default)]
pub struct MetalLinearStats(pub(crate) linear::Stats);

impl MetalLinearStats {
    pub fn submissions(&self) -> usize {
        self.0.submissions()
    }

    pub fn completion_waits(&self) -> usize {
        self.0.waits()
    }

    pub fn transfers(&self) -> TransferCounts {
        self.0.transfers()
    }

    /// Completed device staging copies, in calls and bytes.
    pub fn device_copies(&self) -> (usize, usize) {
        self.0.device_copies()
    }
}

impl MetalProjector {
    pub fn linear_worker(&self, setup: &mut TransferCounts) -> Result<MetalLinearWorker<'_>> {
        Ok(MetalLinearWorker {
            projector: self,
            inner: linear::Worker::new(&self.device, setup)?,
        })
    }
}

impl MetalLinearWorker<'_> {
    /// Prepare a linear layer using the projector's bound snapshot. For a
    /// routed layer the caller supplies the scheduler's ordered slot bindings.
    pub fn layer<'a>(
        &'a self,
        snapshot: &'a QuantizedWeights,
        index: usize,
        slots: Option<&'a [RoutedSlot<'a>]>,
        setup: &mut TransferCounts,
    ) -> Result<MetalLinearLayer<'a>> {
        if snapshot.binding() != self.projector.binding {
            return Err(Error::Projection("Metal linear layer snapshot mismatch"));
        }
        let config = snapshot.config();
        let layer = config
            .layers
            .get(index)
            .ok_or(Error::Shape("Metal linear layer index"))?;
        if layer.bypass || (layer.feed_forward.address_space() != 0) != slots.is_some() {
            return Err(Error::Shape("Metal linear feed-forward configuration"));
        }
        check_linear_slots(snapshot, index, slots)?;
        let direct = |name: &str| HostStorage::direct(&self.projector.device, snapshot, name);
        let scope = format!("layers.{index}");
        let matrix = |name: &str| self.projector.resident_projection(snapshot.matrix(name)?);
        let mix = |site, gain| -> Result<_> {
            let gain = direct(&format!("{scope}.{gain}"))?;
            let mut scale = [0; 3];
            let mut base = [0; nacre_scorer::mixing::MIX_ROWS];
            snapshot.direct_into(&format!("{scope}.hc_{site}_scale"), &mut scale)?;
            snapshot.direct_into(&format!("{scope}.hc_{site}_base"), &mut base)?;
            Ok(linear::MixWeights {
                projection: matrix(&format!("{scope}.hc_{site}_fn"))?,
                scale,
                base,
                gain,
            })
        };
        let attention = format!("{scope}.self_attn");
        let project = |name| matrix(&format!("{attention}.{name}.weight"));
        let [q_tap, k_tap, v_tap] =
            ["q", "k", "v"].map(|branch| format!("{attention}.{branch}_conv1d.weight"));
        let base_scope = if slots.is_some() {
            format!("{scope}.mlp.shared_experts")
        } else {
            format!("{scope}.mlp")
        };
        let [gate, up, down] =
            ["gate", "up", "down"].map(|part| format!("{base_scope}.{part}_proj.weight"));
        let route = slots
            .map(|slots| -> Result<_> {
                Ok(linear::RouteWeights {
                    projection: matrix(&format!("{scope}.mlp.gate.weight"))?,
                    correction: direct(&format!("{scope}.mlp.gate.e_score_correction_bias"))?,
                    slots,
                })
            })
            .transpose()?;
        Ok(MetalLinearLayer(linear::Layer::new(
            &self.inner,
            linear::Weights {
                layer: index,
                width: config.h,
                initial_width: config.initial_h(),
                prefix: layer.h,
                initial_channels: config.c,
                mix: [
                    mix("attn", "input_layernorm.weight")?,
                    mix("ffn", "post_attention_layernorm.weight")?,
                ],
                qkv: [project("q_proj")?, project("k_proj")?, project("v_proj")?],
                convolution: [
                    snapshot.convolution(&q_tap)?,
                    snapshot.convolution(&k_tap)?,
                    snapshot.convolution(&v_tap)?,
                ],
                gates: [
                    project("f_a_proj")?,
                    project("f_b_proj")?,
                    project("b_proj")?,
                    project("g_a_proj")?,
                    project("g_b_proj")?,
                ],
                output: project("o_proj")?,
                bias: direct(&format!("{attention}.dt_bias"))?,
                a_log: direct(&format!("{attention}.A_log"))?,
                gain: direct(&format!("{attention}.o_norm.weight"))?,
                base: [
                    snapshot.matrix(&gate)?,
                    snapshot.matrix(&up)?,
                    snapshot.matrix(&down)?,
                ],
                route,
            },
            setup,
        )?))
    }

    /// Upload rows laid out as four consecutive streams per position.
    pub fn upload_streams(
        &self,
        rows: &[&[i32]],
        width: usize,
        stats: &mut MetalLinearStats,
    ) -> Result<MetalLinearRows> {
        self.inner
            .upload(rows, width, &mut stats.0)
            .map(MetalLinearRows)
    }

    /// Explicitly materialize an output at a caller-owned boundary.
    pub fn download(
        &self,
        rows: &MetalLinearRows,
        out: &mut [i32],
        stats: &mut MetalLinearStats,
    ) -> Result<()> {
        self.inner.download(&rows.0, out, &mut stats.0)
    }
}

pub(crate) fn check_linear_slots(
    snapshot: &QuantizedWeights,
    index: usize,
    slots: Option<&[RoutedSlot<'_>]>,
) -> Result<()> {
    let expected = snapshot.config().layers[index].feed_forward.slots();
    let supplied = slots.unwrap_or_default();
    if supplied.len() != expected.len() {
        return Err(Error::Shape("Metal linear snapshot slot count"));
    }
    for (binding, slot) in supplied.iter().zip(expected) {
        if binding.slot != *slot || binding.projections.is_some() != slot.enabled {
            return Err(Error::Shape("Metal linear snapshot slot metadata"));
        }
        if let Some(projections) = binding.projections {
            for (projection, suffix) in projections.into_iter().zip([
                "gate_proj.weight",
                "up_proj.weight",
                "down_proj.weight",
            ]) {
                let scope = projection
                    .name
                    .strip_prefix("layers.")
                    .and_then(|name| name.split_once(".mlp.experts."))
                    .and_then(|(layer, expert)| {
                        let (id, part) = expert.split_once('.')?;
                        Some((layer.parse::<usize>().ok()?, id.parse::<u32>().ok()?, part))
                    });
                if scope != Some((index, slot.id, suffix)) {
                    return Err(Error::Shape("Metal linear snapshot expert tensor name"));
                }
                let canonical = snapshot.matrix(projection.name)?;
                if projection.first_row != 0
                    || projection.rows != canonical.rows
                    || projection.columns != canonical.columns
                    || projection.model_hash() != canonical.model_hash()
                    || !std::ptr::eq(projection.blocks(), canonical.blocks())
                {
                    return Err(Error::Shape("Metal linear snapshot expert tensor view"));
                }
            }
        }
    }
    Ok(())
}

impl MetalLinearRows {
    pub fn shape(&self) -> (usize, usize) {
        (self.0.rows, self.0.width)
    }
}

impl MetalLinearState<'_, '_> {
    pub fn position(&self) -> usize {
        self.0.position()
    }
}

impl<'a> MetalLinearLayer<'a> {
    pub fn state(
        &self,
        sequence: usize,
        stats: &mut MetalLinearStats,
    ) -> Result<MetalLinearState<'_, 'a>> {
        self.0.state(sequence, &mut stats.0).map(MetalLinearState)
    }

    pub fn scratch(&self, rows: usize) -> Result<MetalLinearScratch> {
        self.0.scratch(rows).map(MetalLinearScratch)
    }

    /// Advance a contiguous slab from the sequence's committed position.
    /// Both caches publish only after both stream updates and result checks.
    pub fn advance(
        &self,
        streams: &MetalLinearRows,
        state: &mut MetalLinearState<'_, 'a>,
        start: usize,
        scratch: &mut MetalLinearScratch,
        stats: &mut MetalLinearStats,
    ) -> Result<MetalLinearOutput> {
        let output = self.0.advance(
            &streams.0,
            &mut state.0,
            start,
            &mut scratch.0,
            &mut stats.0,
        )?;
        Ok(MetalLinearOutput::from_resident(output))
    }

    /// Advance independent runs in caller order. A failure anywhere in the
    /// batch leaves all positions and output slots at their previous boundary.
    pub fn advance_batch<'run, 'layer: 'run>(
        &self,
        runs: &mut [MetalLinearRun<'run, 'layer, 'a>],
        stats: &mut MetalLinearStats,
    ) -> Result<()>
    where
        'a: 'layer,
    {
        if runs.is_empty() {
            return Err(Error::Shape("empty Metal linear batch"));
        }
        if runs.iter().any(|run| run.inner.output.is_some()) {
            return Err(Error::Shape(
                "Metal linear batch already returned an output",
            ));
        }
        // Check identities without staging memory, then restore submission order.
        for (order, run) in runs.iter_mut().enumerate() {
            run.original_order = order;
        }
        runs.sort_unstable_by_key(|run| run.inner.state.sequence());
        let duplicate = runs
            .windows(2)
            .any(|pair| pair[0].inner.state.sequence() == pair[1].inner.state.sequence());
        runs.sort_unstable_by_key(|run| run.original_order);
        if duplicate {
            return Err(Error::Shape("duplicate Metal linear sequence"));
        }
        self.0
            .advance_batch(runs.iter_mut().map(|run| &mut run.inner), &mut stats.0)
    }
}

/// Compiled resident stack stages on a strict metered Metal projector.
pub struct MetalStackWorker<'a> {
    projector: &'a MetalProjector,
    inner: crate::ffi::stack::Worker<'a>,
}

/// A strict projection backend with resident body and compact loss prefill.
/// Choice and generation sessions use the same metered device projections.
pub struct MetalStackProjector<'worker, 'device> {
    projector: &'device MetalProjector,
    pub(crate) inner: crate::ffi::stack::Stack<'worker, 'device>,
}

/// Synchronized work recorded by one worker since the previous read.
#[derive(Debug, Default)]
pub struct MetalStackStats {
    pub commands: crate::WarmStats,
    pub embedding: std::time::Duration,
    pub exact_log: std::time::Duration,
    pub host_conversions: std::time::Duration,
    pub route_diagnostics: std::time::Duration,
    pub run_planning: std::time::Duration,
    pub linear_rows: usize,
    pub sparse_rows: usize,
    pub dense_rows: usize,
    pub routed_rows: usize,
    pub head_rows: usize,
    pub device_copy_calls: usize,
    pub device_copy_bytes: usize,
    #[cfg(test)]
    pub(crate) launches: usize,
    #[cfg(test)]
    pub(crate) cooperative_launches: usize,
    #[cfg(test)]
    pub(crate) failed_completions: usize,
    #[cfg(test)]
    pub(crate) active_ns: u128,
    #[cfg(test)]
    pub(crate) head_kernel: Option<&'static str>,
}

impl MetalProjector {
    /// Opt in to resident prefill on this metered projector.
    pub fn stack_worker(&self, setup: &mut TransferCounts) -> Result<MetalStackWorker<'_>> {
        Ok(MetalStackWorker {
            projector: self,
            inner: crate::ffi::stack::Worker::new(self, setup)?,
        })
    }
}

impl<'device> MetalStackWorker<'device> {
    /// Bind the worker's resident caches and kernels to this exact snapshot.
    pub fn projector(
        &self,
        snapshot: &QuantizedWeights,
        setup: &mut TransferCounts,
    ) -> Result<MetalStackProjector<'_, 'device>> {
        Ok(MetalStackProjector {
            projector: self.projector,
            inner: self.inner.bind(snapshot, setup)?,
        })
    }
}

impl MetalStackProjector<'_, '_> {
    pub fn take_stack_stats(&self) -> MetalStackStats {
        let stats = self.inner.take_stats();
        MetalStackStats {
            commands: stats.commands,
            embedding: stats.embedding,
            exact_log: stats.exact_log,
            host_conversions: stats.host_conversions,
            route_diagnostics: stats.route_diagnostics,
            run_planning: stats.run_planning,
            linear_rows: stats.linear_rows,
            sparse_rows: stats.sparse_rows,
            dense_rows: stats.dense_rows,
            routed_rows: stats.routed_rows,
            head_rows: stats.head_rows,
            device_copy_calls: stats.device_copy_calls,
            device_copy_bytes: stats.device_copy_bytes,
            #[cfg(test)]
            launches: stats.launches,
            #[cfg(test)]
            cooperative_launches: stats.cooperative_launches,
            #[cfg(test)]
            failed_completions: stats.failed_completions,
            #[cfg(test)]
            active_ns: stats.active_ns,
            #[cfg(test)]
            head_kernel: stats.head_kernel,
        }
    }
}

impl nacre_scorer::Projector for MetalStackProjector<'_, '_> {
    fn scoring_binding(
        &self,
    ) -> Option<(
        nacre_scorer::weights::SnapshotBinding,
        nacre_scorer::allowance::Placement,
    )> {
        self.projector.scoring_binding()
    }

    fn project(
        &self,
        weights: crate::ProjectionWeights<'_>,
        input: &[i32],
    ) -> Result<nacre_scorer::ProjectionOutput> {
        self.projector.project(weights, input)
    }

    fn project_batch(
        &self,
        weights: crate::ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> Result<Vec<nacre_scorer::ProjectionOutput>> {
        self.projector.project_batch(weights, inputs)
    }

    fn projection_fallback(
        &self,
        weights: crate::ProjectionWeights<'_>,
        error: &Error,
    ) -> Result<()> {
        self.projector.projection_fallback(weights, error)
    }

    fn warm_body(&self) -> Option<&dyn nacre_scorer::forward::device::WarmBody> {
        Some(&self.inner)
    }

    fn compact_prefill_limits(&self) -> Option<(usize, usize)> {
        Some(self.inner.limits())
    }

    fn profiles_host_stages(&self) -> bool {
        true
    }

    fn record_host_stage(
        &self,
        stage: nacre_scorer::weights::HostStage,
        elapsed: std::time::Duration,
    ) {
        self.inner.host_stage(stage, elapsed);
    }
}
