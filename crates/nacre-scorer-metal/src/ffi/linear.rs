//! Strict resident linear layer. The tap continuation owns the transaction.

use nacre_scorer::{
    SaturationCounts,
    forward::device::RoutedSlot,
    mixing::{MIX_ROWS, STREAMS},
};

use super::{
    kda, mixing,
    nonlinear::{self, NonlinearRows, Stage},
    packing::{CheckedRows, RawRows, RawView, RowTransfers},
    router, *,
};

pub(crate) struct Worker<'a> {
    pub(super) device: &'a Device,
    transfer: RowTransfers,
    mixing: mixing::Kernels,
    nonlinear: nonlinear::Kernels,
    taps: kda::TapKernel<'a>,
    sequence: kda::SequenceKernel<'a>,
    router: router::Router<'a>,
}

impl<'a> Worker<'a> {
    pub(crate) fn new(device: &'a Device, copies: &mut TransferCounts) -> Result<Self> {
        if device.account.is_none() {
            return Err(Error::Projection(
                "Metal linear layer requires a metered projector",
            ));
        }
        autoreleasepool(|_| {
            Ok(Self {
                device,
                transfer: RowTransfers::new(device)?,
                mixing: mixing::Kernels::new(device, copies)?,
                nonlinear: nonlinear::Kernels::new(device, copies)?,
                taps: kda::TapKernel::new(device, copies)?,
                sequence: kda::SequenceKernel::resident(device)?,
                router: router::Router::new(device, copies)?,
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn tile_tokens(&self, group: usize) -> Result<usize> {
        Ok(self
            .device
            .tile
            .as_ref()
            .ok_or(Error::Projection("linear tile pipeline unavailable"))?
            .geometry(group)?
            .tokens)
    }

    #[cfg(test)]
    pub(crate) fn placement(&self) -> Placement {
        self.device.placement().expect("metered linear worker")
    }

    pub(crate) fn upload(&self, rows: &[&[i32]], width: usize, stats: &mut Stats) -> Result<Rows> {
        let width = width.checked_mul(STREAMS).ok_or_else(|| {
            self.device.resource(
                Phase::Forward,
                ResourceKind::DeviceBytes,
                Cause::SizeOverflow,
                width as u128 * STREAMS as u128 * size_of::<i32>() as u128,
                usize::MAX as u128,
            )
        })?;
        autoreleasepool(|_| {
            Ok(Rows {
                raw: self
                    .device
                    .upload_raw_rows(rows, width, 1, &mut stats.compute)?,
                rows: rows.len(),
                width,
            })
        })
    }

    pub(crate) fn download(&self, rows: &Rows, out: &mut [i32], stats: &mut Stats) -> Result<()> {
        let view = rows.raw.view(self.device, 0..rows.rows, rows.width)?;
        self.transfer
            .download(self.device, view.buffer, out, &mut stats.compute)
    }
}

#[cfg(test)]
impl Worker<'_> {
    pub(crate) fn measure_capacity<T>(&self, run: impl FnOnce() -> T) -> (T, Amounts) {
        let meter = &self.device.account.as_ref().unwrap().0;
        let baseline = meter.usage().held;
        assert!(self.device.linear_peak.replace(Some(baseline)).is_none());
        let result = run();
        let peak = self.device.linear_peak.take().unwrap();
        let capacity = LINEAR_CAPACITY
            .into_iter()
            .fold(Amounts::default(), |capacity, kind| {
                capacity.with(kind, peak.get(kind) - baseline.get(kind))
            });
        (result, capacity)
    }

    pub(crate) fn checked_cells(&self) -> Result<()> {
        let device = self.device;
        let mut stats = Submission::default();
        let mut cells = Buffer::new(device, 2)?;
        let data = [[ACTIVATION_MAX, 1], [7, 0]];
        let mut hold = device.reserve(
            Amounts::default()
                .with(ResourceKind::UploadBytes, size_of_val(&data) as u128)
                .with(ResourceKind::UploadCalls, 1),
            Phase::Forward,
        )?;
        cells.upload_metered(0, &data, &mut stats.transfers, &mut hold)?;
        let ready = self.transfer.unpack(device, &cells, 1, 2, &mut stats)?;
        assert_eq!(ready.check(device, &mut stats)?, [1]);
        let mut actual = [0; 2];
        self.transfer.download(
            device,
            ready.rows.view(device, 0..1, 2)?.buffer,
            &mut actual,
            &mut stats,
        )?;
        assert_eq!(actual, [ACTIVATION_MAX, 7]);
        for bad in [
            [ACTIVATION_MAX, 2],
            [7, 1],
            [ACTIVATION_MAX + 1, 0],
            [i32::MIN, i32::MIN],
        ] {
            let mut hold = device.reserve(
                Amounts::default()
                    .with(ResourceKind::UploadBytes, size_of_val(&bad) as u128)
                    .with(ResourceKind::UploadCalls, 1),
                Phase::Forward,
            )?;
            cells.upload_metered(1, &[bad], &mut stats.transfers, &mut hold)?;
            let invalid = self.transfer.unpack(device, &cells, 1, 2, &mut stats)?;
            assert!(matches!(invalid.check(device, &mut stats),
                Err(Error::Resource(resource)) if resource.cause == Cause::Device));
        }
        Ok(())
    }
}

pub(crate) struct Rows {
    raw: RawRows,
    pub(crate) rows: usize,
    pub(crate) width: usize,
}

pub(crate) struct Output {
    pub(crate) streams: Rows,
    pub(crate) hidden: Rows,
    pub(crate) saturations: HostVector<SaturationCounts>,
}

pub(crate) struct MixWeights<'a> {
    pub(crate) projection: Projection<'a>,
    pub(crate) scale: [i32; 3],
    pub(crate) base: [i32; MIX_ROWS],
    pub(crate) gain: HostStorage<i32>,
}

pub(crate) struct RouteWeights<'a> {
    pub(crate) projection: Projection<'a>,
    pub(crate) correction: HostStorage<i32>,
    pub(crate) slots: &'a [RoutedSlot<'a>],
}

pub(crate) struct Weights<'a, 'weights> {
    pub(crate) layer: usize,
    pub(crate) width: usize,
    pub(crate) initial_width: usize,
    pub(crate) prefix: usize,
    pub(crate) initial_channels: usize,
    pub(crate) mix: [MixWeights<'a>; 2],
    pub(crate) qkv: [Projection<'a>; 3],
    pub(crate) convolution: [crate::ProjectionWeights<'weights>; 3],
    pub(crate) gates: [Projection<'a>; 5],
    pub(crate) output: Projection<'a>,
    pub(crate) bias: HostStorage<i32>,
    pub(crate) a_log: HostStorage<i32>,
    pub(crate) gain: HostStorage<i32>,
    pub(crate) base: [crate::ProjectionWeights<'weights>; 3],
    pub(crate) route: Option<RouteWeights<'a>>,
}

struct VectorRows {
    raw: RawRows,
    len: usize,
}

impl VectorRows {
    fn new(device: &Device, data: &[i32], copies: &mut TransferCounts) -> Result<Self> {
        if data
            .iter()
            .any(|value| value.unsigned_abs() > ACTIVATION_MAX as u32)
        {
            return Err(Error::InvalidWeight("Metal linear activation parameter"));
        }
        let mut buffer = Buffer::allocate(device, data.len(), true, Phase::Setup)?;
        device.upload_weight_block(&mut buffer, 0, data, copies)?;
        Ok(Self {
            raw: RawRows::from_buffer(device, buffer, 1, data.len())?,
            len: data.len(),
        })
    }

    fn view(&self, device: &Device) -> Result<NonlinearRows<'_>> {
        NonlinearRows::new(device, &self.raw, 0..1, self.len)
    }
}

struct Mix<'a> {
    projection: Projection<'a>,
    parameters: mixing::Parameters,
    gain: VectorRows,
}

pub(crate) struct Layer<'a> {
    worker: &'a Worker<'a>,
    layer: usize,
    width: usize,
    initial_width: usize,
    prefix: usize,
    channels: usize,
    heads: usize,
    initial_channels: usize,
    qkv: [Projection<'a>; 3],
    gates: [Projection<'a>; 5],
    output: Projection<'a>,
    mix: [Mix<'a>; 2],
    bias: VectorRows,
    rates: nonlinear::Rates,
    gain: VectorRows,
    taps: kda::TapLayer<'a, 'a>,
    block: router::ExpertBlock<'a>,
    block_weights: router::BlockWeights<'a>,
    route: Option<RouteWeights<'a>>,
}

pub(crate) struct State<'layer, 'device> {
    recurrence: kda::SequenceState<'device>,
    taps: kda::TapHistory<'layer>,
}

impl State<'_, '_> {
    pub(crate) fn position(&self) -> usize {
        self.recurrence.position()
    }

    pub(crate) fn sequence(&self) -> usize {
        self.recurrence.sequence()
    }
}

pub(crate) struct Run<'run, 'layer, 'device> {
    pub(crate) streams: &'run Rows,
    pub(crate) state: &'run mut State<'layer, 'device>,
    pub(crate) start: usize,
    pub(crate) scratch: &'run mut Scratch,
    pub(crate) output: Option<Output>,
}

struct Pending<'state, 'layer, 'device> {
    output: Output,
    sequence: kda::ReadySequence<'state, 'device>,
    taps: kda::PendingTap<'state, 'layer>,
}

impl Pending<'_, '_, '_> {
    fn publish(self) -> Output {
        self.sequence.publish();
        self.taps.publish();
        self.output
    }
}

pub(crate) struct Scratch(router::BlockScratch);

#[derive(Default)]
pub(crate) struct Stats {
    compute: Submission,
    mix: mixing::Execution,
    route: router::Execution,
    block: router::BlockExecution,
    #[cfg(test)]
    pub(crate) trace: Option<Trace>,
    #[cfg(test)]
    pub(crate) audit: bool,
    #[cfg(test)]
    pub(crate) fault: Fault,
    #[cfg(test)]
    pub(crate) fault_sequence: Option<usize>,
    #[cfg(test)]
    instrumentation: Submission,
}

impl Stats {
    pub(crate) fn submissions(&self) -> usize {
        self.parts().map(|stats| stats.submissions).sum()
    }

    pub(crate) fn waits(&self) -> usize {
        self.parts().map(|stats| stats.completion_waits).sum()
    }

    pub(crate) fn transfers(&self) -> TransferCounts {
        self.parts()
            .fold(TransferCounts::default(), |mut total, stats| {
                let transfers = stats.transfers;
                total.uploads += transfers.uploads;
                total.upload_bytes += transfers.upload_bytes;
                total.readbacks += transfers.readbacks;
                total.readback_bytes += transfers.readback_bytes;
                total
            })
    }

    pub(crate) fn device_copies(&self) -> (usize, usize) {
        self.parts().fold((0, 0), |(calls, bytes), stats| {
            (calls + stats.device_copies, bytes + stats.device_copy_bytes)
        })
    }

    fn parts(&self) -> impl Iterator<Item = &Submission> {
        [
            &self.compute,
            &self.mix.submission,
            &self.route.stats,
            &self.block.stats,
            &self.block.pair.stats,
            #[cfg(test)]
            &self.instrumentation,
        ]
        .into_iter()
    }
}

impl<'a> Layer<'a> {
    pub(crate) fn new(
        worker: &'a Worker<'a>,
        weights: Weights<'a, '_>,
        copies: &mut TransferCounts,
    ) -> Result<Self> {
        autoreleasepool(|_| {
            let device = worker.device;
            let channels = weights.gain.len();
            let heads = weights.a_log.len();
            let projected = channels
                .checked_mul(heads)
                .ok_or(Error::Overflow("Metal linear head extent"))?;
            let [f_a, f_b, beta, g_a, g_b] = weights.gates;
            let shape = |p: Projection<'_>, columns, rows| {
                p.matrix.layout.columns == columns && p.rows == rows
            };
            let mix_columns = weights.prefix.checked_mul(STREAMS);
            if weights.prefix == 0
                || weights.prefix > weights.width
                || weights.initial_width == 0
                || weights.initial_width > weights.width
                || channels == 0
                || heads == 0
                || weights.bias.len() != projected
                || weights
                    .qkv
                    .iter()
                    .any(|p| !shape(*p, weights.prefix, projected))
                || weights.convolution.iter().any(|p| p.rows != projected)
                || !shape(f_a, weights.prefix, f_a.rows)
                || !shape(f_b, f_a.rows, projected)
                || !shape(g_a, weights.prefix, g_a.rows)
                || !shape(g_b, g_a.rows, projected)
                || !shape(beta, weights.prefix, heads)
                || !shape(weights.output, projected, weights.prefix)
                || weights.base[0].columns != weights.prefix
                || weights.mix.iter().any(|mix| {
                    mix.gain.len() != weights.prefix
                        || Some(mix.projection.matrix.layout.columns) != mix_columns
                        || mix.projection.rows != MIX_ROWS
                })
                || weights.route.as_ref().is_some_and(|route| {
                    !shape(route.projection, weights.prefix, route.slots.len())
                        || route.correction.len() != route.slots.len()
                })
            {
                return Err(Error::Shape("Metal linear layer dimensions"));
            }
            let mut prepare_mix = |mix: MixWeights<'a>| -> Result<_> {
                Ok(Mix {
                    projection: mix.projection,
                    parameters: mixing::Parameters::upload(device, &mix.scale, &mix.base, copies)?,
                    gain: VectorRows::new(device, &mix.gain, copies)?,
                })
            };
            let [attention, feed_forward] = weights.mix;
            let mix = [prepare_mix(attention)?, prepare_mix(feed_forward)?];
            Ok(Self {
                worker,
                layer: weights.layer,
                width: weights.width,
                initial_width: weights.initial_width,
                prefix: weights.prefix,
                channels,
                heads,
                initial_channels: weights.initial_channels,
                qkv: weights.qkv,
                gates: weights.gates,
                output: weights.output,
                mix,
                bias: VectorRows::new(device, &weights.bias, copies)?,
                rates: nonlinear::Rates::upload(device, &weights.a_log, copies)?,
                gain: VectorRows::new(device, &weights.gain, copies)?,
                taps: worker
                    .taps
                    .layer(weights.layer, weights.convolution, copies)?,
                block: router::ExpertBlock::new(&worker.router)?,
                block_weights: router::BlockWeights::prepare(
                    device,
                    weights.base,
                    weights.route.as_ref().map(|route| route.slots),
                    copies,
                )?,
                route: weights.route,
            })
        })
    }

    pub(crate) fn state(&self, sequence: usize, stats: &mut Stats) -> Result<State<'_, 'a>> {
        let device = self.worker.device;
        let size = self
            .channels
            .checked_mul(self.channels)
            .and_then(|size| size.checked_mul(self.heads))
            .ok_or_else(|| {
                device.resource(
                    Phase::Setup,
                    ResourceKind::DeviceBytes,
                    Cause::SizeOverflow,
                    u128::MAX,
                    usize::MAX as u128,
                )
            })?;
        let zeros = HostVector::allocate(device, size, 0i64, Phase::Setup)?;
        autoreleasepool(|_| {
            Ok(State {
                recurrence: self.worker.sequence.state(
                    (sequence, self.layer),
                    0,
                    self.channels,
                    self.heads,
                    &zeros,
                    &mut stats.compute,
                )?,
                taps: self.taps.history(sequence)?,
            })
        })
    }

    pub(crate) fn scratch(&self, rows: usize) -> Result<Scratch> {
        autoreleasepool(|_| {
            self.block
                .scratch(&self.block_weights, rows, false)
                .map(Scratch)
        })
    }

    fn transform(&self, index: usize) -> mixing::Transform<'_> {
        mixing::Transform {
            projection: self.mix[index].projection,
            parameters: &self.mix[index].parameters,
            prefix: self.prefix,
            initial_width: self.initial_width,
        }
    }

    fn norm(
        &self,
        source: &mixing::ActivationRows<'_>,
        gain: &VectorRows,
        stats: &mut Submission,
    ) -> Result<nonlinear::Output> {
        let device = self.worker.device;
        let input = NonlinearRows::from_activation(device, source)?;
        self.worker.nonlinear.run(
            device,
            &input,
            source.width(),
            Stage::Rms {
                divisor: self.initial_width,
                gain: Some(gain.view(device)?),
            },
            stats,
        )
    }

    fn project(
        &self,
        projection: Projection<'_>,
        inputs: &Inputs,
        stats: &mut Submission,
    ) -> Result<CheckedRows> {
        let device = self.worker.device;
        let cells = device.project_cells_resident(projection, inputs, stats)?;
        self.worker
            .transfer
            .unpack(device, &cells, inputs.tokens, projection.rows, stats)
    }

    fn pack(
        &self,
        view: RawView<'_>,
        projection: Projection<'_>,
        stats: &mut Submission,
    ) -> Result<Inputs> {
        let layout = projection.matrix.layout;
        self.worker
            .device
            .pack_resident(view, layout.columns, layout.width, stats)
    }

    fn project_raw(
        &self,
        input: &RawRows,
        tokens: usize,
        projection: Projection<'_>,
        stats: &mut Submission,
    ) -> Result<CheckedRows> {
        let view = input.view(
            self.worker.device,
            0..tokens,
            projection.matrix.layout.columns,
        )?;
        let packed = self.pack(view, projection, stats)?;
        self.project(projection, &packed, stats)
    }

    pub(crate) fn advance(
        &self,
        old: &Rows,
        state: &mut State<'_, 'a>,
        start: usize,
        scratch: &mut Scratch,
        stats: &mut Stats,
    ) -> Result<Output> {
        autoreleasepool(|_| {
            let ready = self.stage(old, state, start, scratch, stats)?;
            self.check_publication()?;
            Ok(ready.publish())
        })
    }

    pub(crate) fn advance_batch<'run, 'state: 'run, 'layer: 'state>(
        &self,
        runs: impl ExactSizeIterator<Item = &'run mut Run<'state, 'layer, 'a>>,
        stats: &mut Stats,
    ) -> Result<()>
    where
        'a: 'layer,
    {
        let mut pending = HostVector::reserve(self.worker.device, runs.len(), Phase::Forward)?;
        for run in runs {
            let ready = autoreleasepool(|_| {
                self.stage(run.streams, run.state, run.start, run.scratch, stats)
            })?;
            pending.values.push((&mut run.output, ready));
        }
        self.check_publication()?;
        for (slot, ready) in pending.values.drain(..) {
            *slot = Some(ready.publish());
        }
        Ok(())
    }

    fn check_publication(&self) -> Result<()> {
        if let Some((meter, placement)) = &self.worker.device.account {
            meter.cancellation().check(Phase::Completion, *placement)?;
        }
        Ok(())
    }

    fn stage<'state, 'layer>(
        &self,
        old: &Rows,
        state: &'state mut State<'layer, 'a>,
        start: usize,
        scratch: &mut Scratch,
        stats: &mut Stats,
    ) -> Result<Pending<'state, 'layer, 'a>> {
        let device = self.worker.device;
        let rows = old.rows;
        if state.position() != start || self.width.checked_mul(STREAMS) != Some(old.width) {
            return Err(Error::Shape("Metal linear input boundary"));
        }
        let Stats {
            compute,
            mix,
            route,
            block,
            #[cfg(test)]
            audit,
            #[cfg(test)]
            trace,
            #[cfg(test)]
            fault,
            #[cfg(test)]
            fault_sequence,
            #[cfg(test)]
            instrumentation,
        } = stats;
        #[cfg(test)]
        let fault = if fault_sequence.is_none_or(|id| id == state.recurrence.sequence()) {
            *fault
        } else {
            Fault::None
        };
        #[cfg(test)]
        {
            *trace = None;
        }
        let old = mixing::MixingRows::new(device, &old.raw, 0..rows, STREAMS, self.width)?;
        let attn = self
            .worker
            .mixing
            .begin(device, &old, &self.transform(0), mix)?;
        let hidden = self.norm(&attn.hidden(), &self.mix[0].gain, compute)?;
        let hidden_view = &hidden.activations()?.0;
        // Matrices can have distinct group widths. Share one pack among
        // projections with the same grouping.
        let [f_a, f_b, beta, g_a, g_b] = self.gates;
        let [q, k, v] = self.qkv;
        let input = self.pack(raw_view(hidden_view), q, compute)?;
        let mut from_hidden = |projection: Projection<'_>| {
            if projection.matrix.layout.width == input.width {
                return self.project(projection, &input, compute);
            }
            let packed = self.pack(raw_view(hidden_view), projection, compute)?;
            self.project(projection, &packed, compute)
        };
        let [q, k, v, f_a, beta, g_a] = [
            from_hidden(q)?,
            from_hidden(k)?,
            from_hidden(v)?,
            from_hidden(f_a)?,
            from_hidden(beta)?,
            from_hidden(g_a)?,
        ];
        let f = self.project_raw(&f_a.rows, rows, f_b, compute)?;
        let gate = self.project_raw(&g_a.rows, rows, g_b, compute)?;
        let channels = self.heads * self.channels;
        let inputs = [
            kda::TapRows::new(device, &q.rows, 0..rows, channels)?,
            kda::TapRows::new(device, &k.rows, 0..rows, channels)?,
            kda::TapRows::new(device, &v.rows, 0..rows, channels)?,
        ];
        let ((output, sequence), taps) =
            self.taps
                .stage(&mut state.taps, start, inputs, compute, |tap, compute| {
                    let stage = |branch, op, stats: &mut Submission| {
                        let input = NonlinearRows::from_taps(device, tap.branch(branch)?)?;
                        self.worker
                            .nonlinear
                            .run(device, &input, self.channels, op, stats)
                    };
                    let query = stage(
                        0,
                        Stage::Query {
                            initial_channels: self.initial_channels,
                        },
                        compute,
                    )?;
                    let key = stage(1, Stage::Unit, compute)?;
                    let forget = self.worker.nonlinear.run(
                        device,
                        &NonlinearRows::new(device, &f.rows, 0..rows, channels)?,
                        self.channels,
                        Stage::Forget {
                            beta: NonlinearRows::new(device, &beta.rows, 0..rows, self.heads)?,
                            bias: self.bias.view(device)?,
                            rates: &self.rates,
                        },
                        compute,
                    )?;
                    let pending = self.worker.sequence.advance_resident(
                        kda::ResidentSequenceRun {
                            state: &mut state.recurrence,
                            taps: tap,
                            key: &key,
                            query: &query,
                            forget: &forget,
                        },
                        compute,
                    )?;
                    let reads = self.worker.transfer.unpack(
                        device,
                        &pending.reads,
                        rows,
                        channels,
                        compute,
                    )?;
                    let normalized = self.worker.nonlinear.run(
                        device,
                        &NonlinearRows::new(device, &reads.rows, 0..rows, channels)?,
                        self.channels,
                        Stage::Rms {
                            divisor: self.initial_channels,
                            gain: Some(self.gain.view(device)?),
                        },
                        compute,
                    )?;
                    let gated = self.worker.nonlinear.run(
                        device,
                        &normalized.activations()?,
                        channels,
                        Stage::Gated {
                            gate: NonlinearRows::new(device, &gate.rows, 0..rows, channels)?,
                        },
                        compute,
                    )?;
                    let packed = self.pack(gated.activations()?.0, self.output, compute)?;
                    let attn_out = self.project(self.output, &packed, compute)?;
                    let first = self.worker.mixing.finish(
                        device,
                        &attn,
                        Some(&mixing::ActivationRows::new(
                            device,
                            &attn_out.rows,
                            0..rows,
                            self.prefix,
                        )?),
                        mix,
                    )?;
                    let middle = first.streams();
                    let ff = self
                        .worker
                        .mixing
                        .begin(device, &middle, &self.transform(1), mix)?;
                    let ff_hidden = self.norm(&ff.hidden(), &self.mix[1].gain, compute)?;
                    let (columns, group) = self.block_weights.grouping();
                    let ff_packed = device.pack_resident(
                        ff_hidden.activations()?.0,
                        columns,
                        group,
                        compute,
                    )?;
                    let plan = self
                        .route
                        .as_ref()
                        .map(|weights| {
                            self.worker.router.run(
                                &ff_packed,
                                0..rows,
                                weights.projection,
                                &weights.correction,
                                weights.slots,
                                route,
                            )
                        })
                        .transpose()?;
                    let input = plan.as_ref().map_or_else(
                        || router::BlockInput::Dense(&ff_packed, 0..rows),
                        router::BlockInput::Routed,
                    );
                    let ff_out = self.block.run(
                        input,
                        &self.block_weights,
                        &mut scratch.0,
                        router::ExpertTiles::Grouped,
                        block,
                    )?;
                    let checked_ff = ff_out.activations(device, &self.worker.transfer, compute)?;
                    let ff_values = mixing::ActivationRows::new(
                        device,
                        &checked_ff.rows,
                        0..rows,
                        self.prefix,
                    )?;
                    #[cfg(test)]
                    match fault {
                        Fault::BeforeFinalUpdate => {
                            return Err(device.resource(
                                Phase::Forward,
                                ResourceKind::Submissions,
                                Cause::Device,
                                1,
                                0,
                            ));
                        }
                        Fault::FinalCompletion => device.fail_next_completion.set(true),
                        Fault::CancelBeforeFinal => {
                            device.account.as_ref().unwrap().0.cancellation().cancel()
                        }
                        Fault::None => {}
                    }
                    let result = self
                        .worker
                        .mixing
                        .finish(device, &ff, Some(&ff_values), mix);
                    #[cfg(test)]
                    if fault == Fault::FinalCompletion {
                        device.fail_next_completion.set(false);
                    }
                    let (streams, mean, finish_clamps) = result?.into_rows(device)?;
                    let mut counts = self.counts(rows)?;
                    self.mix_counts(&mut counts, &attn, &first.clamps, &hidden, compute)?;
                    #[cfg(test)]
                    let first_mix = audit
                        .then(|| {
                            let mut first_mix = HostVector::new(device, rows, 0)?;
                            for (dst, row) in first_mix.iter_mut().zip(counts.iter()) {
                                *dst = row.mixing.count();
                            }
                            Ok::<_, Error>(first_mix)
                        })
                        .transpose()?;

                    self.mix_counts(&mut counts, &ff, &finish_clamps, &ff_hidden, compute)?;
                    for projection in [&q, &k, &v, &f_a, &f, &beta, &g_a, &gate, &reads, &attn_out]
                    {
                        for (counts, &clamps) in
                            counts.iter_mut().zip(projection.check(device, compute)?)
                        {
                            counts.kda.add(u128::from(clamps))?;
                        }
                    }
                    let taps = self.read(tap.clamps(), 0, compute)?;
                    for branch in taps.chunks_exact(rows * channels) {
                        for (counts, row) in counts.iter_mut().zip(branch.chunks_exact(channels)) {
                            for &cell in row {
                                counts.kda.add(u128::from(cell))?;
                            }
                        }
                    }
                    for output in [&forget, &normalized, &gated] {
                        let summaries = self.read(
                            output.buffers(device)?.1,
                            nonlinear::Summary::default(),
                            compute,
                        )?;
                        let width = summaries.len() / rows;
                        for (counts, summary) in
                            counts.iter_mut().zip(summaries.chunks_exact(width))
                        {
                            for entry in summary {
                                counts.kda.add(u128::from(entry.clamps))?;
                            }
                        }
                    }
                    let totals = self.read(ff_out.counts(), [[0; 4]; 3], compute)?;
                    let ff_clamps = checked_ff.check(device, compute)?;
                    for ((counts, groups), &final_flags) in
                        counts.iter_mut().zip(totals.iter()).zip(ff_clamps)
                    {
                        if final_flags
                            != if plan.is_some() {
                                groups[2][0]
                            } else {
                                groups[0][3]
                            }
                        {
                            return Err(Error::Projection(
                                "Metal feed-forward clamp count mismatch",
                            ));
                        }
                        for clamps in groups.iter().flatten().copied() {
                            counts.feed_forward.add(u128::from(clamps))?;
                        }
                    }
                    if let Some(plan) = &plan {
                        for (counts, clamps) in counts
                            .iter_mut()
                            .zip(self.read(plan.saturations(), 0, compute)?.iter().copied())
                        {
                            counts.feed_forward.add(u128::from(clamps))?;
                        }
                    }
                    #[cfg(test)]
                    let captured = first_mix
                        .map(|first_mix| {
                            Trace::capture(
                                self,
                                &first,
                                tap,
                                (&reads, first_mix),
                                [&hidden, &ff_hidden],
                                plan.as_ref(),
                                instrumentation,
                            )
                        })
                        .transpose()?;
                    let ready = pending.check(compute)?;
                    let result = Output {
                        streams: Rows {
                            raw: streams,
                            rows,
                            width: old.values.elements.len() / rows,
                        },
                        hidden: Rows {
                            raw: mean,
                            rows,
                            width: self.width,
                        },
                        saturations: counts,
                    };
                    #[cfg(test)]
                    {
                        *trace = captured;
                    }
                    Ok((result, ready))
                })?;
        Ok(Pending {
            output,
            sequence,
            taps,
        })
    }

    fn mix_counts(
        &self,
        counts: &mut [SaturationCounts],
        pending: &mixing::Pending<'_>,
        finish: &Buffer<u64>,
        hidden: &nonlinear::Output,
        stats: &mut Submission,
    ) -> Result<()> {
        let device = self.worker.device;
        let coefficients = self.read(
            &pending.coefficients,
            mixing::Coefficients::default(),
            stats,
        )?;
        let rms = self.read(&pending.rms, mixing::Rms::default(), stats)?;
        let collapse = self.read(&pending.collapse_clamps, 0, stats)?;
        let finish = self.read(finish, 0, stats)?;
        let hidden = self.read(
            hidden.buffers(device)?.1,
            nonlinear::Summary::default(),
            stats,
        )?;
        for ((((counts, coeff), rms), collapse), (finish, hidden)) in counts
            .iter_mut()
            .zip(coefficients.iter())
            .zip(rms.iter())
            .zip(collapse.iter().copied())
            .zip(finish.iter().copied().zip(hidden.iter()))
        {
            for clamps in [
                coeff.clamps,
                coeff.projection_clamps,
                rms.clamps,
                collapse,
                finish,
                hidden.clamps,
            ] {
                counts.mixing.add(u128::from(clamps))?;
            }
        }
        Ok(())
    }

    fn counts(&self, rows: usize) -> Result<HostVector<SaturationCounts>> {
        HostVector::new(self.worker.device, rows, SaturationCounts::default())
    }

    fn read<T: Copy>(
        &self,
        buffer: &Buffer<T>,
        zero: T,
        stats: &mut Submission,
    ) -> Result<HostVector<T>> {
        let mut values = HostVector::new(self.worker.device, buffer.len, zero)?;
        self.worker
            .transfer
            .download(self.worker.device, buffer, &mut values, stats)?;
        Ok(values)
    }
}

pub(crate) struct HostVector<T> {
    values: Vec<T>,
    _charge: Option<Hold>,
}

impl<T: Copy> HostVector<T> {
    fn new(device: &Device, len: usize, initial: T) -> Result<Self> {
        Self::allocate(device, len, initial, Phase::Forward)
    }

    fn allocate(device: &Device, len: usize, initial: T, phase: Phase) -> Result<Self> {
        let mut reserved = Self::reserve(device, len, phase)?;
        reserved.values.resize(len, initial);
        Ok(reserved)
    }
}

impl<T> HostVector<T> {
    fn reserve(device: &Device, len: usize, phase: Phase) -> Result<Self> {
        let bytes = len as u128 * size_of::<T>() as u128;
        if bytes > isize::MAX as u128 {
            return Err(device.resource(
                phase,
                ResourceKind::HostBytes,
                Cause::SizeOverflow,
                bytes,
                isize::MAX as u128,
            ));
        }
        let demand = |bytes| Amounts::default().with(ResourceKind::HostBytes, bytes);
        let mut charge = device.reserve(demand(bytes), phase)?;
        let mut values = Vec::new();
        values.try_reserve_exact(len).map_err(|_| {
            device.resource(phase, ResourceKind::HostBytes, Cause::Allocation, bytes, 0)
        })?;
        if let Some(charge) = &mut charge {
            charge.record_allocation(demand(values.capacity() as u128 * size_of::<T>() as u128))?;
        }
        Ok(Self {
            values,
            _charge: charge,
        })
    }
}

impl<T> std::ops::Deref for HostVector<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.values
    }
}

impl<T> std::ops::DerefMut for HostVector<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.values
    }
}

fn raw_view<'a>(view: &RawView<'a>) -> RawView<'a> {
    RawView {
        buffer: view.buffer,
        elements: view.elements.clone(),
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) enum Fault {
    #[default]
    None,
    BeforeFinalUpdate,
    FinalCompletion,
    CancelBeforeFinal,
}

#[cfg(test)]
pub(crate) struct Trace {
    pub(crate) first_streams: HostVector<i32>,
    pub(crate) first_mixing: HostVector<u128>,
    pub(crate) taps: HostVector<i32>,
    pub(crate) reads: HostVector<i32>,
    pub(crate) attention_input: HostVector<i32>,
    pub(crate) ff_input: HostVector<i32>,
    pub(crate) routes: Option<HostVector<[u32; 5]>>,
}

#[cfg(test)]
impl Trace {
    fn capture(
        layer: &Layer<'_>,
        first: &mixing::Finished<'_>,
        tap: &kda::TapOutput<'_>,
        (reads, first_mixing): (&CheckedRows, HostVector<u128>),
        hidden: [&nonlinear::Output; 2],
        plan: Option<&router::Plan<'_>>,
        stats: &mut Submission,
    ) -> Result<Self> {
        let device = layer.worker.device;
        let values = tap.values();
        let rows = values.len / (3 * layer.heads * layer.channels);
        Ok(Self {
            first_streams: layer.read(first.streams().values.buffer, 0, stats)?,
            first_mixing,
            taps: layer.read(values, 0, stats)?,
            reads: layer.read(
                reads
                    .rows
                    .view(device, 0..rows, layer.heads * layer.channels)?
                    .buffer,
                0,
                stats,
            )?,
            attention_input: layer.read(hidden[0].buffers(device)?.0, 0, stats)?,
            ff_input: layer.read(hidden[1].buffers(device)?.0, 0, stats)?,
            routes: plan
                .map(|plan| layer.read(plan.assignments(), [0; 5], stats))
                .transpose()?,
        })
    }
}

#[cfg(test)]
impl Layer<'_> {
    pub(crate) fn checkpoint(
        &self,
        state: &State<'_, '_>,
        stats: &mut Stats,
    ) -> Result<(HostVector<i32>, HostVector<i64>)> {
        let device = self.worker.device;
        let mut history = HostVector::new(device, self.heads * self.channels * 9, 0)?;
        let mut cells = HostVector::new(device, self.heads * self.channels * self.channels, 0)?;
        assert_eq!(
            self.taps
                .checkpoint(&state.taps, &mut history, &mut stats.compute)?,
            state.position()
        );
        assert_eq!(
            state
                .recurrence
                .checkpoint(&mut cells, &mut stats.compute)?,
            state.position()
        );
        Ok((history, cells))
    }
}

#[cfg(test)]
impl State<'_, '_> {
    pub(crate) fn poison_pending(&mut self, copies: &mut TransferCounts) {
        self.taps.poison_pending(copies);
        self.recurrence.poison_pending(copies);
    }
}

#[cfg(test)]
impl Stats {
    pub(crate) fn instrumentation(&self) -> TransferCounts {
        self.instrumentation.transfers
    }

    pub(crate) fn dependency_counts(&self) -> (usize, usize) {
        self.mix.dependency_counts()
    }

    pub(crate) fn completed_gpu_ns(&self) -> u128 {
        self.parts().map(|stats| stats.linear_gpu_ns).sum()
    }

    pub(crate) fn failed_completions(&self) -> usize {
        self.parts().map(|stats| stats.failed_completions).sum()
    }

    pub(crate) fn tile_launches(&self) -> usize {
        self.parts().map(|stats| stats.tile_launches).sum()
    }
}
