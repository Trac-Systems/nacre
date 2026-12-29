//! Device route selection and stable bucket construction.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "The expert consumer will activate resident routing"
    )
)]
use nacre_model::{ExpertSlot, MAX_DIMENSION};
use nacre_scorer::{
    allowance::{
        Amounts, Attempt, Cause, DeviceCall, Hold, Meter, Outcome, Phase, Placement, Resource,
        ResourceKind,
    },
    routing::WINNERS,
};

use super::*;

const FIELDS: usize = 4;
const KERNELS: [&str; 4] = [
    "router_select",
    "router_rank",
    "router_prefix",
    "router_scatter",
];
// Upload, two timing events, two charges per kernel, three audit fills and four audit downloads.
const PENDING_CALLS: usize = 1 + 2 + 2 * KERNELS.len() + 3 + 4;

#[derive(Clone)]
pub(super) struct Kernels([CudaFunction; KERNELS.len()]);

impl Kernels {
    pub(super) fn load(module: &Arc<CudaModule>) -> Result<Self> {
        let [select, rank, prefix, scatter] = KERNELS.map(|name| module.load_function(name));
        Ok(Self([select?, rank?, prefix?, scatter?]))
    }
}

#[derive(Clone, Copy, Debug)]
struct Layout {
    rows: u32,
    slots: u32,
    routes: u32,
    assignments: usize,
    buckets: usize,
    metadata: usize,
    trace: usize,
    audit: bool,
}

impl Layout {
    fn new(rows: usize, slots: usize, audit: bool, placement: Placement) -> Result<Self> {
        let overflow = || {
            Error::from(Resource {
                kind: ResourceKind::ScratchBytes,
                phase: Phase::Forward,
                placement,
                cause: Cause::SizeOverflow,
                requested: rows as u128 * slots as u128,
                available: 0,
                used: 0,
            })
        };
        if rows == 0 || !(WINNERS..=MAX_DIMENSION).contains(&slots) {
            return Err(Error::Shape("CUDA router dimensions").into());
        }
        let routes = rows.checked_mul(WINNERS).ok_or_else(overflow)?;
        let metadata = slots.checked_mul(2).ok_or_else(overflow)?;
        let size = |words: Option<usize>, width| {
            words
                .filter(|&words| words <= isize::MAX as usize / width)
                .ok_or_else(overflow)
        };
        Ok(Self {
            routes: u32::try_from(routes).map_err(|_| overflow())?,
            rows: u32::try_from(rows).map_err(|_| overflow())?,
            slots: u32::try_from(slots).map_err(|_| overflow())?,
            assignments: size(routes.checked_mul(FIELDS), size_of::<u32>())?,
            buckets: size(
                metadata.checked_add(1).and_then(|n| n.checked_add(routes)),
                size_of::<u32>(),
            )?,
            metadata: size(Some(metadata), size_of::<i32>())?,
            trace: if audit {
                size(rows.checked_mul(metadata), size_of::<i64>())?
            } else {
                // A valid unused allocation keeps the kernel ABI uniform.
                1
            },
            audit,
        })
    }

    fn upload(self) -> u128 {
        self.metadata as u128 * size_of::<i32>() as u128
    }

    fn download(self) -> u128 {
        if self.audit {
            (self.assignments as u128
                + self.buckets as u128
                + self.rows as u128 * self.slots as u128)
                * size_of::<u32>() as u128
                + self.trace as u128 * size_of::<i64>() as u128
        } else {
            0
        }
    }

    fn device_bytes(self) -> u128 {
        self.upload()
            + (self.assignments as u128 + self.buckets as u128) * size_of::<u32>() as u128
            + self.trace as u128 * size_of::<i64>() as u128
    }

    fn work(self) -> [u128; 4] {
        let slots = u128::from(self.slots);
        let routes = u128::from(self.routes);
        [u128::from(self.rows) * slots, routes * slots, slots, routes]
    }

    fn demand(self) -> Amounts {
        use ResourceKind::*;
        Amounts::default()
            .with(DeviceBytes, self.device_bytes())
            .with(ScratchBytes, self.device_bytes())
            .with(
                HostBytes,
                self.upload() + self.download() + (PENDING_CALLS * size_of::<Attempt>()) as u128,
            )
            .with(UploadCalls, 1)
            .with(UploadBytes, self.upload())
            .with(DownloadCalls, if self.audit { 4 } else { 0 })
            .with(DownloadBytes, self.download())
            // One free-space measurement, four allocations, one event pair
            // and two event recordings. Audit also poisons three buffers.
            .with(SetupCalls, if self.audit { 12 } else { 9 })
            .with(Submissions, KERNELS.len() as u128)
            // Hold one recovery wait in case normal completion fails.
            .with(Waits, 2)
            .with(Work, self.work().into_iter().sum())
    }
}

/// The allocation pair consumed by grouped expert dispatch and gather.
/// Assignments are in input row / winner order. Each record contains slot
/// ordinal, weight, stable rank and inverse index. Buckets contain counts,
/// exclusive offsets (with terminal offset), then original assignment IDs.
pub(super) struct Buckets {
    pub(super) assignments: CudaSlice<u32>,
    pub(super) offsets_and_order: CudaSlice<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    None,
    BeforeScatter,
}

#[derive(Default)]
struct Audit {
    logits: Vec<i32>,
    trace: Vec<i64>,
    assignments: Vec<u32>,
    buckets: Vec<u32>,
}

pub(in crate::ffi) struct RouteSubmission {
    layout: Layout,
    placement: Placement,
    // Preserve all device and host pointers until successful completion or
    // quarantine. Keep the hold after the allocations in drop order.
    input: HeadRows,
    plan: Option<Buckets>,
    partial_plan: Option<CudaSlice<u32>>,
    metadata: Option<CudaSlice<i32>>,
    trace: Option<CudaSlice<i64>>,
    events: Option<CopyInterval>,
    host_metadata: Vec<i32>,
    audit: Audit,
    pending: Vec<Attempt>,
    hold: Hold,
    meter: Meter,
}

impl RouteSubmission {
    pub(super) fn new(
        meter: &Meter,
        placement: Placement,
        input: HeadRows,
        slots: &[ExpertSlot],
        bias: &[i32],
        audit: bool,
    ) -> Result<Self> {
        let layout = Layout::new(input.rows, slots.len(), audit, placement)?;
        if input.width != slots.len()
            || bias.len() != slots.len()
            || slots.windows(2).any(|pair| pair[0].id >= pair[1].id)
            || slots.iter().filter(|slot| slot.enabled).count() < WINNERS
        {
            return Err(Error::Shape("CUDA router slot metadata").into());
        }
        if bias
            .iter()
            .any(|b| b.unsigned_abs() > nacre_scorer::M as u32)
        {
            return Err(Error::Domain("CUDA router correction bias").into());
        }

        let mut hold = meter.reserve(layout.demand(), Phase::Forward, placement)?;
        let mut host_metadata = buffer(layout.metadata)?;
        host_metadata.extend_from_slice(bias);
        host_metadata.extend(slots.iter().map(|slot| i32::from(slot.enabled)));
        let audit = if audit {
            Audit {
                logits: sentinels(layout.trace / 2, i32::MIN)?,
                trace: sentinels(layout.trace, i64::MIN)?,
                assignments: sentinels(layout.assignments, u32::MAX)?,
                buckets: sentinels(layout.buckets, u32::MAX)?,
            }
        } else {
            Audit::default()
        };
        let pending = buffer(PENDING_CALLS)?;
        hold.record_allocation(Amounts::default().with(
            ResourceKind::HostBytes,
            (host_metadata.capacity() as u128
                + audit.logits.capacity() as u128
                + audit.assignments.capacity() as u128
                + audit.buckets.capacity() as u128)
                * size_of::<u32>() as u128
                + audit.trace.capacity() as u128 * size_of::<i64>() as u128
                + pending.capacity() as u128 * size_of::<Attempt>() as u128,
        ))?;
        Ok(Self {
            layout,
            placement,
            input,
            plan: None,
            partial_plan: None,
            metadata: None,
            trace: None,
            events: None,
            host_metadata,
            audit,
            pending,
            hold,
            meter: meter.clone(),
        })
    }

    pub(super) fn buckets(&self) -> Result<&Buckets> {
        self.plan
            .as_ref()
            .ok_or_else(|| Error::Projection("missing CUDA route buckets").into())
    }

    fn completion(&mut self, completed: bool) {
        if !completed {
            self.hold.quarantine();
        }
        for attempt in self.pending.drain(..) {
            attempt.finish(if completed {
                Outcome::Completed
            } else {
                Outcome::Uncertain
            });
        }
    }

    fn issue_wait(&mut self) -> Result<Attempt> {
        Ok(self.hold.issue(DeviceCall::Wait)?)
    }

    fn resource(
        &self,
        kind: ResourceKind,
        cause: Cause,
        requested: u128,
        available: u128,
    ) -> Error {
        Resource {
            kind,
            phase: Phase::Forward,
            placement: self.placement,
            cause,
            requested,
            available,
            used: 0,
        }
        .into()
    }

    fn setup<T>(&mut self, call: impl FnOnce() -> Result<T>) -> Result<T> {
        let attempt = self.hold.issue(DeviceCall::Setup)?;
        let result = call();
        attempt.finish(if result.is_ok() {
            Outcome::Completed
        } else {
            Outcome::Failed
        });
        result
    }

    fn allocate<T: DeviceRepr>(
        &mut self,
        stream: &Arc<CudaStream>,
        count: usize,
    ) -> Result<CudaSlice<T>> {
        let bytes = count as u128 * size_of::<T>() as u128;
        let buffer = self
            .setup(|| write_buffer(stream, count))
            .map_err(|error| {
                if matches!(error.error, Error::Resource(_)) {
                    return error;
                }
                CudaError {
                    error: self.resource(ResourceKind::DeviceBytes, Cause::Allocation, bytes, 0),
                    detail: Some(error.to_string()),
                }
            })?;
        let capacity = buffer.num_bytes() as u128;
        self.hold.record_allocation(
            Amounts::default()
                .with(ResourceKind::DeviceBytes, capacity)
                .with(ResourceKind::ScratchBytes, capacity),
        )?;
        Ok(buffer)
    }
}

fn sentinels<T: Copy>(count: usize, sentinel: T) -> Result<Vec<T>> {
    let mut values = buffer(count)?;
    values.resize(count, sentinel);
    Ok(values)
}

fn enqueue_route(
    launch: cudarc::driver::LaunchArgs<'_>,
    config: LaunchConfig,
    hold: &mut Hold,
    pending: &mut Vec<Attempt>,
    work: u128,
) -> Result<()> {
    let work = hold.issue(DeviceCall::Work(work))?;
    let submit = hold.issue(DeviceCall::Submit)?;
    let mut launch = launch;
    // SAFETY: Each caller supplies the matching ABI and checked extents.
    // The rank/scan/scatter phases execute in order on one stream. Every
    // possible device source and destination remains owned by the guard.
    budget::launch(|| {
        driver("CUDA router kernel launch", unsafe {
            launch.launch(config)
        })
    })?;
    pending.extend([submit, work]);
    Ok(())
}

fn enqueue_copy(
    hold: &mut Hold,
    pending: &mut Vec<Attempt>,
    call: DeviceCall,
    copy: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let attempt = hold.issue(call)?;
    copy()?;
    pending.push(attempt);
    Ok(())
}

fn poison<T: DeviceRepr>(
    hold: &mut Hold,
    pending: &mut Vec<Attempt>,
    stream: &CudaStream,
    buffer: &mut CudaSlice<T>,
) -> Result<()> {
    let attempt = hold.issue(DeviceCall::Setup)?;
    let bytes = buffer.num_bytes();
    let (ptr, _access) = buffer.device_ptr_mut(stream);
    // SAFETY: The buffer has precisely this active byte extent, belongs
    // to the current stream, and each concrete type accepts every bit pattern.
    driver("CUDA router audit poison", unsafe {
        cudarc::driver::result::memset_d8_async(ptr, 0xff, bytes, stream.cu_stream())
    })?;
    // Calls are charged before the asynchronous fills, which are ordered
    // before device selection on the same stream.
    pending.push(attempt);
    Ok(())
}

impl RouteSubmission {
    fn enqueue(&mut self, device: RouteDevice<'_>, fault: Fault) -> Result<()> {
        let RouteDevice {
            stream,
            counts,
            kernels,
            tables,
            launches,
        } = device;
        let layout = self.layout;
        let (free, _) = self
            .setup(|| Ok(stream.context().mem_get_info()?))
            .map_err(|error| {
                if matches!(error.error, Error::Resource(_)) {
                    return error;
                }
                CudaError {
                    error: self.resource(
                        ResourceKind::DeviceBytes,
                        Cause::Measurement,
                        layout.device_bytes(),
                        0,
                    ),
                    detail: Some(error.to_string()),
                }
            })?;
        if layout.device_bytes() > free as u128 {
            return Err(self
                .resource(
                    ResourceKind::DeviceBytes,
                    Cause::Limit,
                    layout.device_bytes(),
                    free as u128,
                )
                .into());
        }
        self.metadata = Some(self.allocate(stream, layout.metadata)?);
        self.trace = Some(self.allocate(stream, layout.trace)?);
        // Keep the first allocation in staging if the second fails.
        self.partial_plan = Some(self.allocate(stream, layout.assignments)?);
        let offsets_and_order = self.allocate(stream, layout.buckets)?;
        self.plan = Some(Buckets {
            assignments: self.partial_plan.take().unwrap(),
            offsets_and_order,
        });
        self.events = Some(CopyInterval {
            start: self.setup(|| {
                Ok(stream
                    .context()
                    .new_event(Some(CUevent_flags::CU_EVENT_DEFAULT))?)
            })?,
            end: self.setup(|| {
                Ok(stream
                    .context()
                    .new_event(Some(CUevent_flags::CU_EVENT_DEFAULT))?)
            })?,
        });

        let metadata = self.metadata.as_mut().unwrap();
        enqueue_copy(
            &mut self.hold,
            &mut self.pending,
            DeviceCall::Upload(layout.upload()),
            || {
                counts.upload(
                    stream,
                    "CUDA router metadata upload",
                    &self.host_metadata,
                    metadata,
                )
            },
        )?;
        let Buckets {
            assignments,
            offsets_and_order,
        } = self.plan.as_mut().unwrap();
        let trace = self.trace.as_mut().unwrap();
        if layout.audit {
            poison(&mut self.hold, &mut self.pending, stream, assignments)?;
            poison(&mut self.hold, &mut self.pending, stream, offsets_and_order)?;
            poison(&mut self.hold, &mut self.pending, stream, trace)?;
        }
        let events = self.events.as_ref().unwrap();
        let begin = self.hold.issue(DeviceCall::Setup)?;
        driver("CUDA route start event", events.start.record(stream))?;
        self.pending.push(begin);

        let [select, rank, prefix, scatter] = &kernels.0;
        let [select_work, rank_work, prefix_work, scatter_work] = layout.work();
        let mut args = stream.launch_builder(select);
        let audit = u32::from(layout.audit);
        args.arg(&**self.input.values)
            .arg(&*metadata)
            .arg(&tables.sigmoids)
            .arg(&layout.rows)
            .arg(&layout.slots)
            .arg(&audit)
            .arg(&mut *assignments)
            .arg(&mut *trace);
        *launches += 1;
        enqueue_route(
            args,
            grid((layout.rows as usize).div_ceil(BLOCK as usize), BLOCK)?,
            &mut self.hold,
            &mut self.pending,
            select_work,
        )?;

        let mut args = stream.launch_builder(rank);
        args.arg(&layout.routes)
            .arg(&layout.slots)
            .arg(&mut *assignments)
            .arg(&mut *offsets_and_order);
        *launches += 1;
        enqueue_route(
            args,
            grid((layout.slots as usize).div_ceil(BLOCK as usize), BLOCK)?,
            &mut self.hold,
            &mut self.pending,
            rank_work,
        )?;

        let mut args = stream.launch_builder(prefix);
        args.arg(&layout.slots).arg(&mut *offsets_and_order);
        *launches += 1;
        enqueue_route(
            args,
            grid(1, 1)?,
            &mut self.hold,
            &mut self.pending,
            prefix_work,
        )?;

        if fault == Fault::BeforeScatter {
            self.hold.issue(DeviceCall::Submit)?.finish(Outcome::Failed);
            return Err(self
                .resource(ResourceKind::Submissions, Cause::Device, 1, 0)
                .into());
        }

        let mut args = stream.launch_builder(scatter);
        args.arg(&layout.routes)
            .arg(&layout.slots)
            .arg(&mut *assignments)
            .arg(&mut *offsets_and_order);
        *launches += 1;
        enqueue_route(
            args,
            grid((layout.routes as usize).div_ceil(BLOCK as usize), BLOCK)?,
            &mut self.hold,
            &mut self.pending,
            scatter_work,
        )?;
        let end = self.hold.issue(DeviceCall::Setup)?;
        driver("CUDA route end event", events.end.record(stream))?;
        self.pending.push(end);

        if layout.audit {
            let hold = &mut self.hold;
            let pending = &mut self.pending;
            enqueue_copy(
                hold,
                pending,
                DeviceCall::Download(self.input.values.num_bytes() as u128),
                || {
                    counts.download(
                        stream,
                        "CUDA router audit logits",
                        &**self.input.values,
                        &mut self.audit.logits,
                    )
                },
            )?;
            enqueue_copy(
                hold,
                pending,
                DeviceCall::Download(trace.num_bytes() as u128),
                || {
                    counts.download(
                        stream,
                        "CUDA router audit scores",
                        trace,
                        &mut self.audit.trace,
                    )
                },
            )?;
            enqueue_copy(
                hold,
                pending,
                DeviceCall::Download(assignments.num_bytes() as u128),
                || {
                    counts.download(
                        stream,
                        "CUDA router audit assignments",
                        assignments,
                        &mut self.audit.assignments,
                    )
                },
            )?;
            enqueue_copy(
                hold,
                pending,
                DeviceCall::Download(offsets_and_order.num_bytes() as u128),
                || {
                    counts.download(
                        stream,
                        "CUDA router audit buckets",
                        offsets_and_order,
                        &mut self.audit.buckets,
                    )
                },
            )?;
        }
        Ok(())
    }
}

struct RouteDevice<'a> {
    stream: &'a Arc<CudaStream>,
    counts: &'a mut TransferCounts,
    kernels: &'a Kernels,
    tables: &'a Tables,
    launches: &'a mut usize,
}

impl Device {
    pub(super) fn resident_routes(
        &mut self,
        submission: RouteSubmission,
        fault: Fault,
    ) -> Result<RouteSubmission> {
        if !matches!(submission.placement, Placement::Cuda { ordinal, .. }
            if ordinal as usize == self.stream.context().ordinal())
            || !Arc::ptr_eq(submission.input.values.stream(), &self.stream)
            || submission.input.rows.checked_mul(submission.input.width)
                != Some(submission.input.values.len())
        {
            return Err(submission
                .resource(ResourceKind::DeviceBytes, Cause::StaleBinding, 0, 0)
                .into());
        }
        let table = self
            .body_tables
            .as_ref()
            .ok_or(Error::Projection("missing CUDA router sigmoid table"))?;
        let route = RouteDevice {
            stream: &self.stream,
            counts: &mut self.counts,
            kernels: &self.body_kernels.router,
            tables: table,
            launches: &mut self.body_launches,
        };
        let placement = submission.placement;
        let batch = self.transfers.submit_with_completion(
            HostStaging {
                route: Some(submission),
                _body_tables: Some(table.clone()),
                ..Default::default()
            },
            Some(transfer::Completion {
                issue: |host| host.route.as_mut().unwrap().issue_wait(),
                finish: |host, completed| host.route.as_mut().unwrap().completion(completed),
            }),
            |host| host.route.as_mut().unwrap().enqueue(route, fault),
        );
        let mut batch = batch.map_err(|error| {
            if self.transfers.ready().is_ok() || matches!(error.error, Error::Resource(_)) {
                return error;
            }
            CudaError {
                error: Resource {
                    kind: ResourceKind::Waits,
                    phase: Phase::Completion,
                    placement,
                    cause: Cause::Device,
                    requested: 1,
                    available: 0,
                    used: 1,
                }
                .into(),
                detail: Some(error.to_string()),
            }
        })?;
        let submission = batch.route.take().unwrap();
        submission
            .meter
            .cancellation()
            .check(Phase::Completion, placement)?;
        Ok(submission)
    }
}

#[cfg(test)]
use nacre_scorer::{
    A, M, ProjectionWeights, QuantizedMatrix, QuantizedWeights, SaturationCounter,
    allowance::Cancellation, jobs::token_loss, nonlinear::sig_a, rn, routing,
};

#[cfg(test)]
const PLACEMENT: Placement = Placement::Cuda {
    ordinal: 0,
    stream: 0,
};

#[cfg(test)]
fn projection_oracle(weights: ProjectionWeights<'_>, inputs: &[Vec<i32>]) -> Vec<ProjectionOutput> {
    let group = weights.group_width();
    inputs
        .iter()
        .map(|input| {
            let activations = input
                .chunks_exact(group)
                .map(|values| {
                    let maximum = values.iter().map(|v| v.unsigned_abs()).max().unwrap();
                    let codes = values
                        .iter()
                        .map(|&v| {
                            if maximum == 0 {
                                0
                            } else {
                                rn(127 * i128::from(v), u128::from(maximum)).unwrap() as i32
                            }
                        })
                        .collect::<Vec<_>>();
                    (maximum, codes)
                })
                .collect::<Vec<_>>();
            let mut clamps = 0;
            let values = (0..weights.rows)
                .map(|row| {
                    let groups = weights.row_segments(row).unwrap().flat_map(|segment| {
                        segment
                            .codes
                            .chunks_exact(group)
                            .zip(segment.scales.iter().copied())
                    });
                    let sum: i128 = groups
                        .zip(&activations)
                        .map(|((codes, scale), (maximum, activations))| {
                            let dot: i32 = codes
                                .iter()
                                .zip(activations)
                                .map(|(&w, &a)| i32::from(w) * a)
                                .sum();
                            i128::from(dot) * i128::from(scale) * i128::from(*maximum)
                        })
                        .sum();
                    let value = rn(sum, 270_599_716_864).unwrap();
                    let clamped = value.clamp(-i128::from(M), i128::from(M));
                    clamps += u64::from(value != clamped);
                    clamped as i32
                })
                .collect();
            ProjectionOutput {
                values,
                saturations: clamps,
            }
        })
        .collect()
}

#[cfg(test)]
fn audit_routes(
    expected: &[ProjectionOutput],
    slots: &[ExpertSlot],
    bias: &[i32],
    audit: &Audit,
) -> (u64, u64) {
    let mut by_slot = vec![Vec::new(); slots.len()];
    let mut inverse = vec![0; expected.len() * WINNERS];
    let mut losses = 0u64;
    let mut clamps = 0u64;
    let mut vocabulary = vec![0; nacre_scorer::V];
    for (row, projection) in expected.iter().enumerate() {
        let start = row * slots.len();
        assert_eq!(
            &audit.logits[start..start + slots.len()],
            projection.values,
            "logits row {row}"
        );
        for (slot, &logit) in projection.values.iter().enumerate() {
            let score = i64::from(sig_a(logit).unwrap());
            let corrected = score + 16384 * i64::from(bias[slot]);
            let at = 2 * (start + slot);
            assert_eq!(
                audit.trace[at..at + 2],
                [score, corrected],
                "sigmoid and correction at row {row}, slot {}",
                slots[slot].id
            );
        }
        let choices = routing::route(&projection.values, bias, slots).unwrap();
        let mut actual = Vec::new();
        for (winner, choice) in choices.iter().enumerate() {
            let index = row * WINNERS + winner;
            let fields = &audit.assignments[index * FIELDS..][..FIELDS];
            let slot = fields[0] as usize;
            assert_eq!(
                (slot, i64::from(fields[1])),
                (choice.row, choice.weight),
                "selected row {row}, rank {winner}"
            );
            assert_eq!(
                fields[2] as usize,
                by_slot[slot].len(),
                "stable rank row {row}, slot {}",
                choice.slot
            );
            by_slot[slot].push(index as u32);
            actual.push(routing::RouterChoice {
                slot: slots[slot].id,
                row: slot,
                score: audit.trace[2 * (start + slot)] as u32,
                weight: i64::from(fields[1]),
            });
        }
        // Continue both routes on the host with deterministic expert rows.
        // This exercises weighted gather and loss using the returned device
        // choices, independently of the pending grouped CUDA consumer.
        let make_rows = |choices: &[routing::RouterChoice]| {
            choices
                .iter()
                .map(|choice| {
                    vec![
                        M,
                        -((choice.slot % 11) as i32) * A,
                        projection.values[choice.row],
                    ]
                })
                .collect::<Vec<_>>()
        };
        let shared = [M, A, -A];
        let loss = |choices: &[routing::RouterChoice], logits: &mut [i32]| {
            let mut sat = SaturationCounter::default();
            let output = routing::combine(choices, &make_rows(choices), &shared, &mut sat).unwrap();
            logits[..3].copy_from_slice(&output);
            (
                output,
                token_loss(logits, (row % 3) as u32).unwrap(),
                sat.count() as u64,
            )
        };
        let reference = loss(&choices, &mut vocabulary);
        let observed = loss(&actual, &mut vocabulary);
        assert_eq!(observed, reference, "host continuation at row {row}");
        losses += observed.1;
        clamps += observed.2;
    }

    let counts = by_slot
        .iter()
        .map(|bucket| bucket.len() as u32)
        .collect::<Vec<_>>();
    let mut offsets = vec![0];
    let mut order = Vec::new();
    for bucket in by_slot {
        order.extend(bucket);
        offsets.push(order.len() as u32);
    }
    for (destination, &index) in order.iter().enumerate() {
        inverse[index as usize] = destination as u32;
    }
    assert_eq!(audit.buckets[..slots.len()], counts, "bucket counts");
    assert_eq!(
        audit.buckets[slots.len()..2 * slots.len() + 1],
        offsets,
        "bucket offsets"
    );
    assert_eq!(audit.buckets[2 * slots.len() + 1..], order, "bucket order");
    for (index, &destination) in inverse.iter().enumerate() {
        assert_eq!(
            audit.assignments[index * FIELDS + 3],
            destination,
            "inverse assignment {index}"
        );
    }
    (losses, clamps)
}

#[cfg(test)]
fn projected(
    device: &mut Device,
    weights: ProjectionWeights<'_>,
    inputs: &[Vec<i32>],
    expected: &[ProjectionOutput],
) -> HeadRows {
    use nacre_scorer::weights::{FallbackCounts, count_fallbacks};

    let matrix = device
        .upload(PackedRows::weights(weights).unwrap(), false)
        .unwrap();
    let (result, fallbacks) = count_fallbacks(|| {
        device.body(inputs.len(), |body| {
            let input = body.rows(inputs, weights.columns)?;
            body.project_one(
                &input,
                Layer {
                    projection: Projection {
                        matrix: &matrix,
                        first: 0,
                        rows: weights.rows,
                    },
                    group: weights.group_width(),
                },
            )
        })
    });
    assert_eq!(fallbacks, FallbackCounts::default());
    let (logits, host) = result.unwrap();
    let counts = expected.iter().map(|p| p.saturations).collect::<Vec<_>>();
    assert_eq!(host.counts, counts, "router projection clamps");
    logits.into_head()
}

#[cfg(test)]
fn gate_run(
    device: &mut Device,
    logits: HeadRows,
    slots: &[ExpertSlot],
    bias: &[i32],
    expected: &[ProjectionOutput],
    label: &str,
) {
    use std::hash::{Hash, Hasher};

    let layout = Layout::new(logits.rows, slots.len(), true, PLACEMENT).unwrap();
    let before = device.transfer_counts();
    device.take_submission_stats();
    let meter = Meter::new(layout.demand(), Cancellation::default());
    let start = Instant::now();
    let out = device
        .resident_routes(
            RouteSubmission::new(&meter, PLACEMENT, logits.clone(), slots, bias, true).unwrap(),
            Fault::None,
        )
        .unwrap();
    let events = out.events.as_ref().unwrap();
    let elapsed = event_duration(&events.start, &events.end).unwrap();
    assert!(!elapsed.is_zero(), "missing routing device interval");
    let (losses, clamps) = audit_routes(expected, slots, bias, &out.audit);
    let elapsed_wall = start.elapsed();
    let audit_transfers = device.transfer_counts().since(before);
    let trace = device.take_submission_stats();
    let usage = meter.usage();
    use ResourceKind::*;
    assert_eq!(trace.submission_waits, 1);
    assert_eq!(trace.body_kernel_launches, KERNELS.len());
    assert_eq!(
        audit_transfers,
        TransferCounts {
            uploads: 1,
            upload_bytes: layout.upload() as usize,
            downloads: 4,
            download_bytes: layout.download() as usize
        }
    );
    assert_eq!(usage.completed.get(Submissions), KERNELS.len() as u128);
    assert_eq!(
        usage.completed.get(Work),
        layout.work().into_iter().sum::<u128>()
    );
    assert_eq!(usage.completed.get(UploadBytes), layout.upload());
    assert_eq!(usage.completed.get(DownloadBytes), layout.download());
    assert_eq!(usage.live.get(DeviceBytes), layout.device_bytes());
    assert_eq!(usage.failed, Amounts::default());
    assert_eq!(usage.uncertain, Amounts::default());

    let mut digest = std::hash::DefaultHasher::new();
    out.audit.assignments.hash(&mut digest);
    out.audit.buckets.hash(&mut digest);
    println!(
        "CUDA routes: case={label} rows={} slots={} kernels={KERNELS:?} ordinal=0 stream=0 work={} route_ns={} wall_with_host_oracle_ns={} audit_transfers={audit_transfers:?} digest={:016x} ordered_loss_sum={losses} continuation_clamps={clamps}",
        layout.rows,
        layout.slots,
        usage.completed.get(Work),
        elapsed.as_nanos(),
        elapsed_wall.as_nanos(),
        digest.finish()
    );
    let traced = out;
    let traced_meter = meter;

    let layout = Layout::new(logits.rows, slots.len(), false, PLACEMENT).unwrap();
    let meter = Meter::new(layout.demand(), Cancellation::default());
    let before = device.transfer_counts();
    let start = Instant::now();
    let out = device
        .resident_routes(
            RouteSubmission::new(&meter, PLACEMENT, logits, slots, bias, false).unwrap(),
            Fault::None,
        )
        .unwrap();
    let traffic = device.transfer_counts().since(before);
    let elapsed_wall = start.elapsed();
    let trace = device.take_submission_stats();
    assert_eq!(trace.submission_waits, 1);
    assert_eq!(trace.body_kernel_launches, KERNELS.len());
    assert_eq!(
        traffic,
        TransferCounts {
            uploads: 1,
            upload_bytes: layout.upload() as usize,
            ..TransferCounts::default()
        }
    );
    assert_eq!(meter.usage().attempted.get(DownloadCalls), 0);
    assert!(out.audit.assignments.is_empty());
    let buckets = out.buckets().unwrap();
    assert_eq!(buckets.assignments.len(), layout.assignments);
    assert_eq!(buckets.offsets_and_order.len(), layout.buckets);
    let events = out.events.as_ref().unwrap();
    let elapsed = event_duration(&events.start, &events.end).unwrap();
    assert!(
        !elapsed.is_zero(),
        "missing untraced routing device interval"
    );
    // Read the untraced plan only after checking that its entire scheduling
    // interval performed zero downloads. Keep this instrumented copy out
    // of the timed interval and retain its owner through the wait.
    let before = device.transfer_counts();
    let staged = device
        .transfers
        .submit(
            HostStaging {
                route: Some(out),
                readback: Readback {
                    intermediate: sentinels(layout.assignments + layout.buckets, u32::MAX).unwrap(),
                    ..Readback::default()
                },
                ..HostStaging::default()
            },
            |host| {
                let plan = host.route.as_ref().unwrap().buckets()?;
                let (assignments, buckets) =
                    host.readback.intermediate.split_at_mut(layout.assignments);
                device.counts.download(
                    &device.stream,
                    "CUDA router verification assignments",
                    &plan.assignments,
                    assignments,
                )?;
                device.counts.download(
                    &device.stream,
                    "CUDA router verification buckets",
                    &plan.offsets_and_order,
                    buckets,
                )
            },
        )
        .unwrap();
    let (assignments, buckets) = staged.readback.intermediate.split_at(layout.assignments);
    assert_eq!(
        assignments, traced.audit.assignments,
        "untraced assignments"
    );
    assert_eq!(buckets, traced.audit.buckets, "untraced buckets");
    let verification = device.transfer_counts().since(before);
    assert_eq!(verification.downloads, 2);
    assert_eq!(
        verification.download_bytes,
        (layout.assignments + layout.buckets) * size_of::<u32>()
    );
    assert_eq!(device.take_submission_stats().submission_waits, 1);
    drop(traced);
    assert_eq!(traced_meter.usage().live, Amounts::default());
    println!(
        "CUDA routes: case={label} untraced_route_ns={} synchronized_wall_ns={} scheduling_transfers={traffic:?} post_verification_transfers={verification:?}",
        elapsed.as_nanos(),
        elapsed_wall.as_nanos()
    );
}

#[cfg(test)]
fn fixture(rows: usize, slots: usize) -> (QuantizedMatrix, Vec<Vec<i32>>, Vec<ExpertSlot>) {
    let columns = 512;
    let values = (0..slots)
        .flat_map(|slot| {
            let mut w = [0.0; 512];
            w[0] = 16.0;
            w[64] = ((slot % 19) as f32 - 9.0) / 8.0;
            w[65] = ((slot % 5) as f32 - 2.0) / 8.0;
            w
        })
        .collect::<Vec<_>>();
    let matrix = QuantizedMatrix::new(
        "gate.weight",
        nacre_store::Geometry::linear(&[slots, columns]).unwrap(),
        &values,
    )
    .unwrap();
    let inputs = (0..rows)
        .map(|row| {
            let mut input = vec![0; columns];
            match row % 5 {
                0 => input[0] = -M,
                1 => input[0] = M,
                2 => (),
                _ => {
                    input[0] = A / 8;
                    input[64] = (row as i32 % 17 - 8) * (A / 2);
                    input[65] = 256;
                }
            }
            input
        })
        .collect();
    let slots = (0..slots)
        .map(|slot| ExpertSlot {
            id: (slot * 71 + 1) as u32,
            enabled: slot % 13 != 10,
        })
        .collect();
    (matrix, inputs, slots)
}

#[cfg(test)]
#[test]
fn route_admission_matches_checked_layout() {
    use ResourceKind::*;
    let (rows, slots) = (7, 11);
    let layout = Layout::new(rows, slots, true, PLACEMENT).unwrap();
    let demand = layout.demand();
    let routes = 7 * 8;
    let plan = 4 * (4 * routes + 2 * 11 + 1 + routes);
    let audit_bytes = 16 * 7 * 11;
    let device_bytes = plan + 8 * 11 + audit_bytes;
    let downloads = plan + (16 + 4) * 7 * 11;
    let expected = [
        (DeviceBytes, device_bytes),
        (ScratchBytes, device_bytes),
        (
            HostBytes,
            8 * 11 + downloads + (PENDING_CALLS * size_of::<Attempt>()) as u128,
        ),
        (UploadCalls, 1),
        (UploadBytes, 8 * 11),
        (DownloadCalls, 4),
        (DownloadBytes, downloads),
        (Submissions, 4),
        (Waits, 2),
        (SetupCalls, 12),
        (Work, 7 * 11 + routes * 11 + 11 + routes),
    ];
    for (kind, bytes) in expected {
        assert_eq!(demand.get(kind), bytes, "{kind:?}");
        for limit in [0, bytes - 1, bytes, bytes + 1] {
            let meter = Meter::new(demand.with(kind, limit), Cancellation::default());
            let granted = meter.reserve(demand, Phase::Forward, PLACEMENT);
            if limit < bytes {
                assert!(matches!(granted, Err(Error::Resource(resource))
                    if resource.kind == kind && resource.cause == Cause::Limit && resource.requested == bytes && resource.available == limit));
                assert_eq!(meter.usage().attempted, Amounts::default());
            } else {
                let live = granted.unwrap();
                std::thread::scope(|scope| {
                    let result = scope
                        .spawn(|| meter.reserve(demand, Phase::Forward, PLACEMENT))
                        .join()
                        .unwrap();
                    assert!(result.is_err(), "live grant reused concurrently");
                });
                drop(live);
                assert!(meter.reserve(demand, Phase::Forward, PLACEMENT).is_ok());
            }
        }
    }
    assert!(
        matches!(Layout::new(0, slots, false, PLACEMENT), Err(error) if matches!(error.error, Error::Shape(_)))
    );
    assert!(
        matches!(Layout::new(usize::MAX, slots, true, PLACEMENT), Err(error)
        if matches!(error.error, Error::Resource(resource) if resource.cause == Cause::SizeOverflow))
    );
    let large = Layout::new(rows + 1, slots, true, PLACEMENT)
        .unwrap()
        .demand();
    let meter = Meter::new(demand, Cancellation::default());
    assert!(meter.reserve(large, Phase::Forward, PLACEMENT).is_err());
    let meter = Meter::new(large, Cancellation::default());
    assert!(meter.reserve(large, Phase::Forward, PLACEMENT).is_ok());

    let (matrix, inputs, slots) = fixture(5, 11);
    let projections = projection_oracle(matrix.view(), &inputs);
    let zero_sum = routing::route(&projections[0].values, &[0; 11], &slots).unwrap();
    assert!(
        zero_sum
            .iter()
            .all(|choice| choice.score == 0 && choice.weight == 0)
    );
    let tie = routing::route(&projections[2].values, &[0; 11], &slots).unwrap();
    assert!(
        tie.iter()
            .all(|choice| choice.score == (nacre_scorer::P / 2) as u32)
    );
    assert_eq!(
        tie.iter().map(|c| c.slot).collect::<Vec<_>>(),
        slots[..8].iter().map(|slot| slot.id).collect::<Vec<_>>()
    );
    assert_eq!(projections[0].saturations, 11);
    println!("CUDA routes: CPU admission and projection control, real_device_work=0");
}

#[cfg(test)]
fn checked_tiny_versions(
    mut run: impl FnMut(
        &str,
        ProjectionWeights<'_>,
        &[ExpertSlot],
        &[i32],
        &[Vec<i32>],
    ) -> Vec<ProjectionOutput>,
) {
    use nacre_model::{Block, Config, FeedForward, Weights};
    use nacre_store::{Manifest, Patch, Point, Release, Store};

    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn patch(
        store: &Store,
        snapshot: &QuantizedWeights,
        from: &Manifest,
        to: &Manifest,
        height: u64,
    ) -> QuantizedWeights {
        let release = |manifest: &Manifest, height| {
            Release::new(
                3,
                0,
                [height as u8; 32],
                Point {
                    height,
                    model: manifest.model_hash(),
                },
            )
            .unwrap()
        };
        let patch = Patch::build(
            release(from, height),
            release(to, height + 1),
            from,
            to.clone(),
        )
        .unwrap();
        snapshot
            .requantize(store, &patch.verify(from, |_, _| Ok(())).unwrap())
            .unwrap()
    }

    let mut tiny = Weights::zero(Config::nacre_tiny()).unwrap();
    let layer = tiny
        .config()
        .layers
        .iter()
        .position(|layer| matches!(&layer.feed_forward, FeedForward::Moe { .. }))
        .unwrap();
    let name = format!("layers.{layer}.mlp.gate.weight");
    let bias_name = format!("layers.{layer}.mlp.gate.e_score_correction_bias");
    let columns = tiny.config().layers[layer].h;
    let weights = tiny.tensor_mut(&name).unwrap();
    for (row, group) in weights.chunks_mut(columns).enumerate() {
        group[0] = 2.0;
        group[1] = (row as f32 - 6.0) / 8.0;
    }
    tiny.tensor_mut(&bias_name).unwrap()[11] = 0.125;
    let mut inputs = vec![vec![0; columns]; 5];
    for (index, row) in inputs.iter_mut().enumerate() {
        row[0] = (index as i32 - 2) * A;
        row[1] = A / 2;
    }

    // The CPU control and the device gate share one process when tests run
    // in parallel, so each call needs its own directory.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "nacre-p70cm-{}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    ));
    std::fs::create_dir(&path)
        .unwrap_or_else(|error| panic!("CUDA routes: create store {}: {error}", path.display()));
    let root = Scratch(path);
    let store = Store::open(&root.0).unwrap();
    let genesis = store.ingest(&tiny).unwrap();
    let initial = QuantizedWeights::from_store(&store, &genesis).unwrap();
    let mut compare = |label, snapshot: &QuantizedWeights| {
        let FeedForward::Moe { slots, .. } = &snapshot.config().layers[layer].feed_forward else {
            panic!("expected routed layer");
        };
        run(
            label,
            snapshot.matrix(&name).unwrap(),
            slots,
            &snapshot.direct(&bias_name).unwrap(),
            &inputs,
        )
    };
    let before = compare("tiny-original", &initial);
    tiny.tensor_mut(&name).unwrap()[0] = -2.0;
    let edited = store.ingest(&tiny).unwrap();
    let edited_snapshot = patch(&store, &initial, &genesis, &edited, 0);
    let after = compare("tiny-patch", &edited_snapshot);
    assert_ne!(
        before[0].values[0], after[0].values[0],
        "patch did not change the first router row"
    );
    for (i, (before, after)) in before.iter().zip(&after).enumerate() {
        assert_eq!(
            before.values[1..],
            after.values[1..],
            "patch changed a second group at input {i}"
        );
    }
    let rolled_back = patch(&store, &edited_snapshot, &edited, &genesis, 1);
    assert_eq!(compare("tiny-rollback", &rolled_back), before);
    drop(store);
    let reopened = Store::open(&root.0).unwrap();
    let cold = reopened.read_manifest(genesis.model_hash()).unwrap();
    let cold_snapshot = QuantizedWeights::from_store(&reopened, &cold).unwrap();
    assert_eq!(compare("tiny-cold", &cold_snapshot), before);

    let mut grown = reopened.materialize(&cold).unwrap();
    grown.allocate_slot(Block::Main(layer), 4_096).unwrap();
    let grown = reopened.ingest(&grown).unwrap();
    let grown_snapshot = patch(&reopened, &cold_snapshot, &cold, &grown, 2);
    let grown_outputs = compare("tiny-grown", &grown_snapshot);
    for (i, (before, grown)) in before.iter().zip(&grown_outputs).enumerate() {
        assert_eq!(
            &grown.values[..before.values.len()],
            before.values,
            "grown slot modified logits at input {i}"
        );
        assert_eq!(grown.values[before.values.len()], 0);
    }
    let old = cold_snapshot.matrix(&name).unwrap();
    let new = grown_snapshot.matrix(&name).unwrap();
    for row in 0..old.rows {
        let codes = |weights: ProjectionWeights<'_>| {
            weights
                .row_segments(row)
                .unwrap()
                .flat_map(|group| group.codes.iter().copied())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            codes(old),
            codes(new),
            "packed bytes changed for router row {row}"
        );
    }
}

#[cfg(test)]
#[test]
fn route_snapshot_cpu_control() {
    use nacre_scorer::{GroupProjector, Projector};
    checked_tiny_versions(|label, weights, slots, bias, rows| {
        let oracle = projection_oracle(weights, rows);
        for (row, (input, expected)) in rows.iter().zip(&oracle).enumerate() {
            assert_eq!(
                GroupProjector.project(weights, input).unwrap(),
                *expected,
                "{label} input {row}"
            );
            assert_eq!(
                routing::route(&expected.values, bias, slots).unwrap().len(),
                WINNERS
            );
        }
        oracle
    });
    println!("CUDA routes: authenticated CPU route control, real_device_work=0");
}

#[cfg(test)]
#[test]
#[ignore = "needs a CUDA device at ordinal 0: run with --ignored on a host with a CUDA device"]
fn pilot_cuda_routes() {
    use ResourceKind::*;

    assert!(
        device_available(0).expect("CUDA ordinal 0 detection"),
        "the CUDA route pilot requires a real CUDA device at ordinal 0"
    );
    route_admission_matches_checked_layout();
    let cold = Instant::now();
    let mut device = Device::new(0).unwrap();
    println!(
        "CUDA routes: CUDA device={:?} load_and_compile_ns={}",
        device.benchmark_info().unwrap(),
        cold.elapsed().as_nanos()
    );
    let setup = Instant::now();
    device.prepare_body_tables().unwrap();
    device.prepare_head_table().unwrap();
    println!(
        "CUDA routes: table_setup_ns={} transfers={:?}",
        setup.elapsed().as_nanos(),
        device.transfer_counts()
    );

    checked_tiny_versions(|label, weights, slots, bias, inputs| {
        let expected = projection_oracle(weights, inputs);
        let source = projected(&mut device, weights, inputs, &expected);
        gate_run(&mut device, source, slots, bias, &expected, label);
        expected
    });

    for (rows, slots) in [(1, 127), (3, 128), (5, 129), (63, 31), (64, 32), (65, 33)] {
        let (matrix, inputs, metadata) = fixture(rows, slots);
        let weights = matrix.view();
        let zero = vec![0; slots];
        let mut biased = vec![0; slots];
        biased[10] = M; // Disabled, including under a maximal correction.
        biased[slots - 1] = A / 8;
        let variants = [&zero, &biased];
        let mut samples = [Vec::new(), Vec::new()];
        for trial in 0..4 {
            for index in [trial % 2, (trial + 1) % 2] {
                let mut reordered = inputs.clone();
                if trial % 2 == 1 {
                    reordered.reverse();
                }
                for chunk in reordered.chunks(LAUNCH_TOKENS) {
                    let expected = projection_oracle(weights, chunk);
                    let source = projected(&mut device, weights, chunk, &expected);
                    let start = Instant::now();
                    gate_run(
                        &mut device,
                        source,
                        &metadata,
                        variants[index],
                        &expected,
                        "launch-slice",
                    );
                    samples[index].push(start.elapsed());
                }
            }
        }
        for (bias, times) in samples.iter_mut().enumerate() {
            println!(
                "CUDA routes: shape={rows}x{slots} variant={bias} synchronized_samples={times:?}"
            );
            times.sort_unstable();
            println!(
                "CUDA routes: shape={rows}x{slots} variant={bias} median={:?} worst={:?}",
                times[times.len() / 2],
                times.last().unwrap()
            );
        }
    }

    let (matrix, inputs, slots) = fixture(5, 12);
    let bias = [0; 12];
    let expected = projection_oracle(matrix.view(), &inputs);
    let source = projected(&mut device, matrix.view(), &inputs, &expected);
    let layout = Layout::new(inputs.len(), slots.len(), true, PLACEMENT).unwrap();
    let replay_units = inputs.len() as u128 * slots.len() as u128;
    let demand = layout.demand();
    let meter = Meter::new(
        demand.with(Work, demand.get(Work) + replay_units),
        Cancellation::default(),
    );
    let fail =
        RouteSubmission::new(&meter, PLACEMENT, source.clone(), &slots, &bias, true).unwrap();
    device.take_submission_stats();
    let error = nacre_scorer::allowance::strict_attempt(
        meter.cancellation(),
        Phase::Forward,
        PLACEMENT,
        || device.resident_routes(fail, Fault::BeforeScatter),
    )
    .err()
    .unwrap();
    assert!(
        matches!(error.error, Error::Resource(resource) if resource.kind == Submissions && resource.cause == Cause::Device)
    );
    let attempt = meter.usage();
    assert_eq!(attempt.attempted.get(Submissions), 4);
    assert_eq!(attempt.completed.get(Submissions), 3);
    assert_eq!(attempt.failed.get(Submissions), 1);
    assert_eq!(attempt.attempted.get(DownloadCalls), 0);
    assert_eq!(attempt.live, Amounts::default());
    let trace = device.take_submission_stats();
    assert_eq!((trace.body_kernel_launches, trace.submission_waits), (3, 1));
    println!("CUDA routes: fault=before_scatter {attempt:?}");
    let before = device.transfer_counts();
    let mut cpu = meter
        .reserve(
            Amounts::default().with(Work, replay_units),
            Phase::Replay,
            Placement::Cpu,
        )
        .unwrap();
    let work = cpu.issue(DeviceCall::Work(replay_units)).unwrap();
    let replay = expected
        .iter()
        .map(|row| routing::route(&row.values, &bias, &slots).unwrap())
        .collect::<Vec<_>>();
    work.finish(Outcome::Completed);
    assert_eq!(before, device.transfer_counts());
    println!(
        "CUDA routes: replay=cpu_boundary rows={} work={replay_units} real_device_work=0",
        replay.len()
    );

    let cancellation = Cancellation::default();
    let cancel_meter = Meter::new(layout.demand(), cancellation.clone());
    let cancelled = RouteSubmission::new(
        &cancel_meter,
        PLACEMENT,
        source.clone(),
        &slots,
        &bias,
        true,
    )
    .unwrap();
    cancellation.cancel();
    let error = device
        .resident_routes(cancelled, Fault::None)
        .err()
        .unwrap();
    assert!(matches!(error.error, Error::Resource(resource) if resource.cause == Cause::Cancelled));
    assert_eq!(cancel_meter.usage().attempted.get(Submissions), 0);
    assert_eq!(cancel_meter.usage().live, Amounts::default());

    gate_run(
        &mut device,
        source.clone(),
        &slots,
        &bias,
        &expected,
        "retry",
    );
    let pending = Meter::new(layout.demand(), Cancellation::default());
    let fail = RouteSubmission::new(&pending, PLACEMENT, source, &slots, &bias, true).unwrap();
    device.transfers.waiter().failures = 1;
    let error = device.resident_routes(fail, Fault::None).err().unwrap();
    assert!(matches!(error.error, Error::Resource(resource)
        if resource.kind == Waits && resource.phase == Phase::Completion && resource.cause == Cause::Device));
    let usage = pending.usage();
    assert_eq!(usage.failed.get(Waits), 1);
    assert_eq!(usage.uncertain.get(Submissions), 4);
    assert_eq!(usage.quarantined.get(DeviceBytes), layout.device_bytes());
    assert!(device.transfers.ready().is_err());
    println!("CUDA routes: fault=completion {usage:?}");
    drop(device);
    assert_eq!(pending.usage().completed.get(Waits), 1);
    assert_eq!(pending.usage().live, Amounts::default());

    let mut retry = Device::new(0).unwrap();
    retry.prepare_head_table().unwrap();
    let source = projected(&mut retry, matrix.view(), &inputs, &expected);
    gate_run(
        &mut retry,
        source,
        &slots,
        &bias,
        &expected,
        "retry-after-completion-failure",
    );
}
