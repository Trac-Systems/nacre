//! Two projections over one uploaded ready batch, with a single readback.
use super::*;
use crate::benchmark::{GroupReuseFault, GroupReuseTiming};

const TRACE_WORDS: usize = 5;

pub(crate) fn pair_layout(tokens: usize, rows: [usize; 2], trace: bool) -> Result<(usize, usize)> {
    let count = rows[0]
        .checked_add(rows[1])
        .and_then(|total| total.checked_mul(tokens))
        .ok_or(Error::Allocation("resident CUDA batch output count"))?;
    let words = count
        .checked_mul(if trace { TRACE_WORDS } else { 1 })
        .and_then(|values| values.checked_add(count.div_ceil(size_of::<i32>())))
        .ok_or(Error::Allocation("resident CUDA batch output words"))?;
    Ok((count, words))
}

#[derive(Clone, Copy)]
pub(crate) struct Projection<'a> {
    pub(crate) matrix: &'a Matrix,
    pub(crate) first: usize,
    pub(crate) rows: usize,
}

pub(crate) struct ReadyBatch {
    input: Matrix,
    rows: [usize; 2],
    trace_kernels: Option<(CudaFunction, Option<MmaKernels>)>,
    // Both i32 value ranges followed by both byte-flag ranges. Only the
    // tail of the allocation may contain padding, for the i32 readback.
    output: CudaSlice<i32>,
}

#[derive(Default)]
pub(crate) struct PairTiming {
    pub(crate) kernels: [Duration; 2],
    pub(crate) paths: [KernelPath; 2],
    pub(crate) before_readback: TransferCounts,
}

impl Device {
    #[cfg(test)]
    pub(crate) fn fail_after_next_launch(&mut self) {
        self.fault = Some(Fault::AfterLaunch);
    }

    pub(crate) fn prepare_pair(
        &mut self,
        input: PackedRows,
        rows: [usize; 2],
    ) -> Result<ReadyBatch> {
        if !(1..=LAUNCH_TOKENS).contains(&input.rows) {
            return Err(Error::Projection("invalid resident CUDA batch dimensions").into());
        }
        self.allocate_pair(input, rows, None)
    }

    pub(crate) fn prepare_measured_pair(
        &mut self,
        input: PackedRows,
        rows: [usize; 2],
        trace: bool,
        trace_compile: &mut Duration,
    ) -> Result<ReadyBatch> {
        let trace_kernels = if trace {
            let started = Instant::now();
            let context = self.stream.context();
            let (major, minor) = context.compute_capability()?;
            let source = concat!(
                "#define NACRE_PROJECTION_SUM_TRACE 1\n",
                shader!("wide.cu"),
                "\n",
                shader!("projection.cu"),
            );
            let module = context.load_module(compile_source(source, major, minor)?)?;
            let kernels = load_projection_kernels(&module, major >= 8)?;
            *trace_compile = started.elapsed();
            Some(kernels)
        } else {
            None
        };
        self.allocate_pair(input, rows, trace_kernels)
    }

    fn allocate_pair(
        &mut self,
        input: PackedRows,
        rows: [usize; 2],
        trace_kernels: Option<(CudaFunction, Option<MmaKernels>)>,
    ) -> Result<ReadyBatch> {
        if !(1..=MAX_LAUNCH_TOKENS).contains(&input.rows) || rows.contains(&0) {
            return Err(Error::Projection("invalid resident CUDA batch dimensions").into());
        }
        let (_, words) = pair_layout(input.rows, rows, trace_kernels.is_some())?;
        let input = self.upload(input, false)?;
        let output = driver("resident CUDA batch output", self.stream.alloc_zeros(words))?;
        Ok(ReadyBatch {
            input,
            rows,
            trace_kernels,
            output,
        })
    }

    pub(crate) fn project_pair(
        &mut self,
        batch: &mut ReadyBatch,
        pair: [Projection<'_>; 2],
        timing: Option<&mut PairTiming>,
    ) -> Result<[Vec<ProjectionOutput>; 2]> {
        self.project_pair_with_mode(batch, pair, KernelMode::Auto, timing, None)
    }

    pub(crate) fn measure_pair(
        &mut self,
        batch: &mut ReadyBatch,
        pair: [Projection<'_>; 2],
        mode: KernelMode,
        fault: GroupReuseFault,
        timing: &mut GroupReuseTiming,
    ) -> Result<[Vec<ProjectionOutput>; 2]> {
        *timing = GroupReuseTiming::default();
        self.transfers.ready()?;
        self.transfers.take_wait_stats();
        let before = self.counts;
        let mut pair_timing = PairTiming::default();
        let result = self.project_pair_with_mode(
            batch,
            pair,
            mode,
            Some(&mut pair_timing),
            Some((fault, timing)),
        );
        timing.kernels = pair_timing.kernels;
        timing.transfers = self.counts.since(before);
        (timing.waits, timing.wait_wall) = self.transfers.take_wait_stats();
        timing.failed_waits = usize::from(self.transfers.ready().is_err());
        timing.completed_launches = if timing.failed_waits == 0 && timing.waits == 1 {
            timing.submitted_launches
        } else {
            0
        };
        result
    }

    pub(crate) fn project_pair_with_mode(
        &mut self,
        batch: &mut ReadyBatch,
        pair: [Projection<'_>; 2],
        mode: KernelMode,
        timing: Option<&mut PairTiming>,
        mut measure: Option<(GroupReuseFault, &mut GroupReuseTiming)>,
    ) -> Result<[Vec<ProjectionOutput>; 2]> {
        self.transfers.ready()?;
        let ReadyBatch {
            input,
            rows,
            trace_kernels,
            output,
        } = batch;
        let trace = trace_kernels.is_some();
        if trace && measure.is_none() {
            return Err(Error::Projection("missing CUDA pair sum trace destination").into());
        }
        let (dp4a, mma) = trace_kernels
            .as_ref()
            .map(|(dp4a, mma)| (dp4a, mma))
            .unwrap_or((&self.dp4a, &self.mma));
        let stream = &self.stream;
        if !Arc::ptr_eq(input.codes.stream(), stream) || !Arc::ptr_eq(output.stream(), stream) {
            return Err(Error::Projection("resident CUDA batch stream mismatch").into());
        }
        for (projection, rows) in pair.iter().zip(*rows) {
            let matrix = projection.matrix;
            if !self.matches_resident_context(matrix)
                || projection.rows != rows
                || projection
                    .first
                    .checked_add(rows)
                    .is_none_or(|end| end > matrix.rows)
                || matrix.groups != input.groups
                || matrix.words != input.words
            {
                return Err(Error::Projection("invalid resident CUDA batch projection").into());
            }
        }
        let choose = |projection: Projection<'_>| {
            select_launch(
                projection.rows as u32,
                input.groups as u32,
                input.words as u32,
                input.rows as u32,
                mma.is_some(),
                projection.matrix.prefer_shared,
                mode,
            )
        };
        let [(first_path, first_cfg), (second_path, second_cfg)] =
            [choose(pair[0])?, choose(pair[1])?];
        let first = Self::kernel(mma, dp4a, first_path, input.words as u32)?;
        let second = Self::kernel(mma, dp4a, second_path, input.words as u32)?;
        let split = rows[0] * input.rows;
        let count = split + rows[1] * input.rows;
        let stride = if trace { TRACE_WORDS } else { 1 };
        if let Some((_, stats)) = measure.as_mut() {
            stats.paths = [first_path, second_path];
            stats.resources = [
                kernel_resources(first, &first_cfg)?,
                kernel_resources(second, &second_cfg)?,
            ];
        }
        if trace {
            transfer::initialize(
                &mut self.readback.values,
                output.len(),
                i32::MIN,
                "CUDA pair sum readback",
            )?;
            transfer::initialize(
                &mut self.readback.clamped,
                count,
                u8::MAX,
                "CUDA pair clamp readback",
            )?;
        } else {
            self.readback.prepare_pair(count)?;
        }
        let mut events = [None, None];
        let before = self.counts;
        let mut before_readback = TransferCounts::default();
        #[cfg(test)]
        let fault = self.fault.take();
        if matches!(measure, Some((GroupReuseFault::Completion, _))) {
            // This benchmark owns its worker exclusively and there are no
            // outstanding submissions. Exercise the normal quarantine path.
            self.transfers = Transfers::new(StreamWait {
                stream: stream.clone(),
                #[cfg(not(test))]
                fail_pair_wait: true,
                #[cfg(test)]
                failures: 1,
            });
        }
        let staging = self.transfers.submit(
            HostStaging {
                readback: std::mem::take(&mut self.readback),
                _matrices: self.shared_matrices.clone(),
                ..Default::default()
            },
            |host| {
                // Invalidate both outputs before use. A stale value or flag
                // must fail checked readback, even after an identical run.
                driver("CUDA pair context", stream.context().bind_to_thread())?;
                let result = {
                    let bytes = output.num_bytes();
                    let (ptr, _record) = output.device_ptr_mut(stream);
                    // SAFETY: this is the full owned CUDA allocation on the
                    // submission stream. All resulting i32 values are valid
                    // representations and invalid as projection output.
                    unsafe {
                        cudarc::driver::result::memset_d8_async(
                            ptr,
                            0x80,
                            bytes,
                            stream.cu_stream(),
                        )
                    }
                };
                copy_result(stream, "CUDA pair output initialization", result)?;
                let (mut values, mut packed_flags) = output.split_at_mut(count * stride);
                // SAFETY: the flag storage is disjoint from the values and
                // contains at least count bytes. u8 has no alignment or
                // representation restrictions.
                let mut flags = unsafe { packed_flags.transmute_mut::<u8>(count) }
                    .ok_or(Error::Projection("invalid resident CUDA flag extent"))?;
                let (first_values, second_values) = values.split_at_mut(split * stride);
                let (first_flags, second_flags) = flags.split_at_mut(split);
                let make_tile = |projection, values, clamped| ResidentTile {
                    projection,
                    codes: input.codes.slice(..),
                    scales: input.scales.slice(..),
                    values,
                    clamped,
                    tokens: input.rows as u32,
                };
                if let Some((_, stats)) = measure.as_mut() {
                    stats.attempted_launches += 1;
                }
                events[0] = make_tile(pair[0], first_values, first_flags).launch(
                    stream,
                    first,
                    first_cfg,
                    timing.is_some(),
                )?;
                if let Some((fault, stats)) = measure.as_mut() {
                    stats.submitted_launches += 1;
                    match fault {
                        GroupReuseFault::AfterFirstLaunch => {
                            return Err(
                                Error::Projection("injected CUDA pair launch failure").into()
                            );
                        }
                        GroupReuseFault::CancelAfterFirstLaunch => {
                            return Err(Error::Projection("CUDA pair cancelled").into());
                        }
                        _ => {}
                    }
                    stats.attempted_launches += 1;
                }
                #[cfg(test)]
                inject(fault, Fault::AfterLaunch)?;
                events[1] = make_tile(pair[1], second_values, second_flags).launch(
                    stream,
                    second,
                    second_cfg,
                    timing.is_some(),
                )?;
                if let Some((_, stats)) = measure.as_mut() {
                    stats.submitted_launches += 1;
                    stats.before_readback = self.counts.since(before);
                }
                before_readback = self.counts.since(before);
                self.counts.download(
                    stream,
                    "CUDA resident pair download",
                    output,
                    host.readback.values.as_mut_slice(),
                )
            },
        )?;
        self.readback = staging.readback;
        if let Some(timing) = timing {
            timing.paths = [first_path, second_path];
            timing.before_readback = before_readback;
            for (elapsed, event) in timing.kernels.iter_mut().zip(events) {
                let (start, end) =
                    event.ok_or(Error::Projection("missing CUDA pair timing events"))?;
                *elapsed = event_duration(&start, &end)?;
            }
        }
        if trace {
            let Some((_, stats)) = measure.as_mut() else {
                return Err(Error::Projection("missing CUDA pair sum trace destination").into());
            };
            stats
                .sums
                .try_reserve_exact(count)
                .map_err(|_| Error::Allocation("CUDA pair sum results"))?;
            let values = &mut self.readback.values;
            for index in 0..count {
                let base = index * TRACE_WORDS;
                let bits = values[base + 1..base + TRACE_WORDS]
                    .iter()
                    .enumerate()
                    .fold(0_u128, |bits, (word, &part)| {
                        bits | (u128::from(part as u32) << (32 * word))
                    });
                stats.sums.push(bits as i128);
                values[index] = values[base];
            }
            values.copy_within(count * TRACE_WORDS.., count);
            values.truncate(count + count.div_ceil(size_of::<i32>()));
        }
        let result = self.readback.pair_outputs(*rows, input.rows)?;
        if let Some((_, stats)) = measure.as_mut() {
            stats
                .flags
                .try_reserve_exact(count)
                .map_err(|_| Error::Allocation("CUDA pair clamp results"))?;
            stats.flags.extend_from_slice(&self.readback.clamped);
        }
        Ok(result)
    }
}
