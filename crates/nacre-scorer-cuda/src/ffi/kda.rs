use std::ops::Range;

use nacre_scorer::{
    ProjectionOutput,
    arithmetic::ACTIVATION_MAX,
    kda::{Run, Step},
};

use super::transfer::initialize;
use super::*;

const THREADS: u32 = 128;
const COLUMNS_PER_BLOCK: u32 = 4;
const UNWRITTEN: i32 = 0x7f7f_7f7f;

pub(crate) struct State {
    sequences: usize,
    heads: usize,
    width: usize,
    cells: usize,
    device: Option<CudaSlice<i64>>,
    poisoned: bool,
    #[cfg(test)]
    initial: Vec<i64>,
}

impl State {
    pub(crate) fn new(sequences: usize, heads: usize, width: usize) -> Result<Self> {
        if !(1..=usize::from(u16::MAX)).contains(&sequences)
            || heads == 0
            || u32::try_from(width).is_err()
            || !(width == 8 || (width != 0 && width.is_multiple_of(64)))
            || heads
                .checked_mul(width.div_ceil(COLUMNS_PER_BLOCK as usize))
                .is_none_or(|blocks| blocks > i32::MAX as usize)
        {
            return Err(Error::Shape("CUDA KDA state").into());
        }
        let cells = sequences
            .checked_mul(heads)
            .and_then(|n| n.checked_mul(width))
            .and_then(|n| n.checked_mul(width))
            .filter(|&n| n <= isize::MAX as usize / size_of::<i64>())
            .ok_or(Error::Allocation("CUDA KDA state"))?;
        Ok(Self {
            sequences,
            heads,
            width,
            cells,
            device: None,
            poisoned: false,
            #[cfg(test)]
            initial: Vec::new(),
        })
    }

    fn pack(&self, runs: &[Run], steps: &[Step<'_>]) -> Result<Vec<i32>> {
        let positions = steps.len() / self.heads;
        if runs.is_empty()
            || runs.len() > self.sequences
            || !steps.len().is_multiple_of(self.heads)
            || positions > i32::MAX as usize
        {
            return Err(Error::Shape("CUDA KDA slab").into());
        }
        let words = (4 * self.width + 1)
            .checked_mul(steps.len())
            .and_then(|n| n.checked_add(3 * runs.len()))
            .ok_or(Error::Allocation("CUDA KDA inputs"))?;
        let mut packed = Vec::new();
        packed
            .try_reserve_exact(words)
            .map_err(|_| Error::Allocation("CUDA KDA inputs"))?;
        let mut next = 0;
        let mut previous = None;
        for run in runs {
            if run.sequence >= self.sequences
                || previous.is_some_and(|seq| seq >= run.sequence)
                || run.rows.start != next
                || run.rows.is_empty()
                || run.rows.end > positions
            {
                return Err(Error::Shape("CUDA KDA run").into());
            }
            packed.extend([
                run.sequence as i32,
                run.rows.start as i32,
                run.rows.end as i32,
            ]);
            next = run.rows.end;
            previous = Some(run.sequence);
        }
        if next != positions {
            return Err(Error::Shape("CUDA KDA slab coverage").into());
        }
        for step in steps {
            step.validate(self.width)?;
            packed.extend(step.normalized.key.iter().map(|&x| x as i32));
            packed.extend(step.normalized.query.iter().map(|&x| x as i32));
            packed.extend(step.decay.iter().map(|&x| x as i32));
            packed.extend_from_slice(step.value);
            packed.push(step.beta as i32);
        }
        Ok(packed)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Traffic {
    pub initialization_bytes: u128,
    pub state_read_bytes: u128,
    pub state_write_bytes: u128,
    pub kernel_time: Duration,
}

impl std::ops::AddAssign for Traffic {
    fn add_assign(&mut self, other: Self) {
        self.initialization_bytes += other.initialization_bytes;
        self.state_read_bytes += other.state_read_bytes;
        self.state_write_bytes += other.state_write_bytes;
        self.kernel_time += other.kernel_time;
    }
}

pub(super) struct Buffers {
    input: CudaSlice<i32>,
    reads: CudaSlice<i32>,
    trace: CudaSlice<i64>,
}

impl Buffers {
    fn new(stream: &Arc<CudaStream>) -> Result<Self> {
        Ok(Self {
            input: stream.alloc_zeros(1)?,
            reads: stream.alloc_zeros(1)?,
            trace: stream.alloc_zeros(1)?,
        })
    }

    pub(super) fn bytes(&self) -> usize {
        self.input.num_bytes() + self.reads.num_bytes() + self.trace.num_bytes()
    }

    fn invalidate_reads(&mut self, stream: &Arc<CudaStream>, count: usize) -> Result<()> {
        driver("CUDA KDA output context", stream.context().bind_to_thread())?;
        let mut reads = self.reads.slice_mut(..count);
        let (ptr, _record) = reads.device_ptr_mut(stream);
        // SAFETY: reads is the owned active portion of this stream's output
        // buffer. Byte filling i32s with the sentinel is valid.
        let result = unsafe {
            cudarc::driver::result::memset_d8_async(
                ptr,
                UNWRITTEN as u8,
                count * size_of::<i32>(),
                stream.cu_stream(),
            )
        };
        copy_result(stream, "CUDA KDA output initialization", result)
    }
}

pub(super) struct Submission {
    input: Vec<i32>,
    reads: Vec<i32>,
    trace: Vec<i64>,
    state: CudaSlice<i64>,
    #[cfg(test)]
    initial: Vec<i64>,
}

pub(crate) struct Output {
    pub(crate) rows: Vec<ProjectionOutput>,
    #[cfg(test)]
    trace: Vec<i64>,
}

fn decode(reads: &mut [i32], width: usize) -> Result<Vec<ProjectionOutput>> {
    if reads.contains(&i32::MIN) {
        return Err(Error::Projection("CUDA KDA recurrence overflow").into());
    }
    let mut rows = Vec::new();
    rows.try_reserve_exact(reads.len() / width)
        .map_err(|_| Error::Allocation("CUDA KDA result rows"))?;
    for row in reads.chunks_exact_mut(width) {
        let mut saturations = 0;
        for value in &mut *row {
            let magnitude = value.unsigned_abs();
            if magnitude > ACTIVATION_MAX as u32 + 1 {
                return Err(Error::Projection("invalid CUDA KDA read").into());
            }
            if magnitude == ACTIVATION_MAX as u32 + 1 {
                *value = (*value).clamp(-ACTIVATION_MAX, ACTIVATION_MAX);
                saturations += 1;
            }
        }
        let mut values = Vec::new();
        values
            .try_reserve_exact(row.len())
            .map_err(|_| Error::Allocation("CUDA KDA read row"))?;
        values.extend_from_slice(row);
        rows.push(ProjectionOutput {
            values,
            saturations,
        });
    }
    Ok(rows)
}

impl Device {
    pub(crate) fn take_kda_traffic(&mut self) -> Traffic {
        std::mem::take(&mut self.kda_traffic)
    }

    pub(crate) fn advance_kda(
        &mut self,
        state: &mut State,
        runs: &[Run],
        steps: &[Step<'_>],
        columns: Range<usize>,
        capture: bool,
    ) -> Result<Output> {
        self.transfers.ready()?;
        if state.poisoned {
            return Err(Error::Projection("CUDA KDA state after failed slab").into());
        }
        if columns.is_empty() || columns.end > state.width {
            return Err(Error::Shape("CUDA KDA columns").into());
        }
        let started = self.host_conversion.map(|_| Instant::now());
        let input = state.pack(runs, steps)?;
        let count = steps
            .len()
            .checked_mul(columns.len())
            .ok_or(Error::Allocation("CUDA KDA readback"))?;
        let trace_count = if capture {
            count
                .checked_mul(state.width)
                .ok_or(Error::Allocation("CUDA KDA trace"))?
        } else {
            0
        };
        let mut reads = Vec::new();
        initialize(&mut reads, count, UNWRITTEN, "CUDA KDA readback")?;
        let mut trace = Vec::new();
        initialize(&mut trace, trace_count, i64::MIN, "CUDA KDA state trace")?;
        if let Some((elapsed, started)) = self.host_conversion.as_mut().zip(started) {
            *elapsed += started.elapsed();
        }

        let stream = &self.stream;
        if self.kda_buffers.is_none() {
            self.kda_buffers = Some(Buffers::new(stream)?);
        }
        let buffers = self.kda_buffers.as_mut().unwrap();
        ensure_capacity(stream, &mut buffers.input, input.len())?;
        ensure_capacity(stream, &mut buffers.reads, count)?;
        ensure_capacity(stream, &mut buffers.trace, trace_count)?;
        let timed = self.host_conversion.is_some() || capture;
        let interval = timed.then(|| CopyInterval::new(stream)).transpose()?;
        if state
            .device
            .as_ref()
            .is_some_and(|storage| !Arc::ptr_eq(stream, storage.stream()))
        {
            return Err(Error::Projection("CUDA KDA state stream").into());
        }
        let storage = if let Some(device) = state.device.take() {
            device
        } else {
            let storage = driver("CUDA KDA state allocation", stream.alloc_zeros(state.cells))?;
            self.kda_traffic.initialization_bytes += storage.num_bytes() as u128;
            storage
        };
        // A failed slab can have updated a subset of the device state.
        // Transfer staging keeps that allocation alive if the wait fails.
        state.poisoned = true;
        let cols = columns.len() as u32;
        let first = columns.start as u32;
        let tiles = cols.div_ceil(COLUMNS_PER_BLOCK);
        let heads = state.heads as u32;
        let width = state.width as u32;
        let capture_flag = u32::from(capture);
        let cfg = LaunchConfig {
            grid_dim: (tiles * heads, runs.len() as u32, 1),
            block_dim: (THREADS, 1, 1),
            shared_mem_bytes: 0,
        };
        let staging = self.transfers.submit(
            HostStaging {
                kda: Some(Submission {
                    input,
                    reads,
                    trace,
                    state: storage,
                    #[cfg(test)]
                    initial: std::mem::take(&mut state.initial),
                }),
                ..Default::default()
            },
            |host| {
                let host = host.kda.as_mut().unwrap();
                #[cfg(test)]
                if !host.initial.is_empty() {
                    self.counts.upload(
                        stream,
                        "CUDA KDA initial state upload",
                        &host.initial,
                        &mut host.state,
                    )?;
                }
                self.counts.upload(
                    stream,
                    "CUDA KDA slab upload",
                    &host.input,
                    &mut buffers.input,
                )?;
                buffers.invalidate_reads(stream, count)?;
                if let Some(interval) = &interval {
                    driver("CUDA KDA start", interval.start.record(stream))?;
                }
                let mut launch = stream.launch_builder(&self.kda_kernel);
                launch
                    .arg(&mut host.state)
                    .arg(&buffers.input)
                    .arg(&mut buffers.reads)
                    .arg(&mut buffers.trace)
                    .arg(&width)
                    .arg(&heads)
                    .arg(&tiles)
                    .arg(&first)
                    .arg(&cols)
                    .arg(&capture_flag);
                // SAFETY: pack validates the contiguous run table, distinct
                // sequence indices and every input. Grid and column limits
                // are bounded by State::new and the checked column range.
                // All buffers span the indexed elements on this stream.
                budget::launch(|| driver("CUDA KDA launch", unsafe { launch.launch(cfg) }))?;
                if let Some(interval) = &interval {
                    driver("CUDA KDA end", interval.end.record(stream))?;
                }
                self.counts.download(
                    stream,
                    "CUDA KDA reads",
                    &buffers.reads.slice(..count),
                    &mut host.reads,
                )?;
                if capture {
                    self.counts.download(
                        stream,
                        "CUDA KDA state trace",
                        &buffers.trace.slice(..trace_count),
                        &mut host.trace,
                    )?;
                }
                Ok(())
            },
        )?;
        let Submission {
            mut reads,
            state: storage,
            #[cfg(test)]
            trace,
            ..
        } = staging.kda.unwrap();

        #[cfg(test)]
        if self
            .fault
            .take_if(|fault| *fault == Fault::KdaReadOverflow)
            .is_some()
        {
            reads[0] = i32::MIN;
        }
        if let Some(interval) = &interval {
            let time = event_duration(&interval.start, &interval.end)?;
            self.kda_traffic.kernel_time += time;
            self.pack_stats.kernel_time += time;
        }
        let started = self.host_conversion.map(|_| Instant::now());
        let rows = decode(&mut reads, state.heads * columns.len());
        if let Some((elapsed, started)) = self.host_conversion.as_mut().zip(started) {
            *elapsed += started.elapsed();
        }
        let rows = rows?;
        let state_words = if matches!(state.width, 8 | 64) {
            runs.len() as u128 * u128::from(heads) * u128::from(cols)
        } else {
            // The generic width path writes and rereads D in device memory.
            2 * count as u128
        } * u128::from(width);
        let bytes = state_words * size_of::<i64>() as u128;
        self.kda_traffic.state_read_bytes += bytes;
        self.kda_traffic.state_write_bytes += bytes;
        state.device = Some(storage);
        state.poisoned = false;
        Ok(Output {
            rows,
            #[cfg(test)]
            trace,
        })
    }
}

#[cfg(test)]
mod tests;
