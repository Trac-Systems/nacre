//! One projection's output rows divided among threads.
//!
//! Every output row of a projection is computed alone: `project_tile_with`
//! sums one exact integer group dot per group of that row, in logical group
//! order, then rounds once and saturates once. Nothing is carried from one
//! row to the next, and the saturation count is an integer sum over rows.
//! Contiguous row ranges computed on separate threads and joined in row
//! order therefore give the same values and the same count as one pass.
//!
//! A [`Crew`] belongs to one job's thread. Threads with no job of their own
//! join it with [`Crew::serve`] and take row ranges of its projections; the
//! job's thread takes ranges too, so a projection never waits for a helper
//! that has not started. Helpers read only the job's shared weights and
//! the published codes, and write only buffers the job's thread reserved.

use std::{
    borrow::Borrow,
    ops::Range,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use super::{
    ActivationCodes, BatchProjection, GroupProjector, ProjectionOutput, ProjectionWeights,
    Projector, QuantizedWeights, project_inputs,
};
use crate::{Result, buffer};

/// Smallest projection, in rows × columns × inputs, worth dividing: about
/// 0.2 ms on one core. A decode step's layer projections (about 2^18 cells
/// at launch shape, some 15 µs) stay whole: dividing them made a launch
/// coverage page 2.1 times slower on a loaded 18-core Mac, because a helper
/// preempted inside its range stalls the job's thread. The vocabulary head
/// and prefill slabs are divided.
const MINIMUM_CELLS: usize = 1 << 22;
/// Fewest rows one range holds.
const MINIMUM_ROWS: usize = 32;
/// How long a helper polls for the next projection before it sleeps.
const POLL: Duration = Duration::from_micros(50);

/// The helpers of one job's projections.
pub struct Crew {
    weights: Arc<QuantizedWeights>,
    minimum_cells: usize,
    minimum_rows: usize,
    state: Mutex<State>,
    wake: Condvar,
    posted: AtomicU64,
    helpers: AtomicUsize,
}

#[derive(Default)]
struct State {
    posted: u64,
    task: Option<Arc<Task>>,
    sleeping: usize,
    closed: bool,
}

/// One published projection: its weights by name, the inputs' codes, and
/// one reserved output buffer per range and input.
struct Task {
    name: Box<str>,
    first_row: usize,
    rows: usize,
    ranges: Vec<Range<usize>>,
    inputs: Vec<ActivationCodes>,
    next: AtomicUsize,
    lanes: Vec<Mutex<Lane>>,
    done: AtomicUsize,
}

struct Lane {
    outputs: Vec<ProjectionOutput>,
    result: Option<Result<()>>,
}

struct Done<'a>(&'a AtomicUsize);

impl Drop for Done<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

impl Task {
    /// Take unclaimed ranges until none is left.
    fn work(&self, weights: &QuantizedWeights) {
        loop {
            let lane = self.next.fetch_add(1, Ordering::AcqRel);
            let Some(range) = self.ranges.get(lane) else {
                return;
            };
            // Counted even while unwinding, so the job's thread never
            // waits on a range that cannot finish. A range without a result
            // fails the projection.
            let _done = Done(&self.done);
            let mut slot = self.lanes[lane].lock().expect("projection lane");
            let outputs = std::mem::take(&mut slot.outputs);
            let (outputs, result) = self.range(weights, range.clone(), outputs);
            slot.outputs = outputs;
            slot.result = Some(result);
        }
    }

    fn range(
        &self,
        weights: &QuantizedWeights,
        range: Range<usize>,
        outputs: Vec<ProjectionOutput>,
    ) -> (Vec<ProjectionOutput>, Result<()>) {
        let mut batch: Vec<BatchProjection<&ActivationCodes>> = self
            .inputs
            .iter()
            .zip(outputs)
            .map(|(input, output)| BatchProjection { input, output })
            .collect();
        let result = weights.matrix(&self.name).and_then(|matrix| {
            let view = ProjectionWeights {
                first_row: self.first_row,
                rows: self.rows,
                ..matrix
            };
            let start = self.first_row + range.start;
            project_inputs(view, start..self.first_row + range.end, &mut batch)
        });
        (
            batch.into_iter().map(|input| input.output).collect(),
            result,
        )
    }

    fn finished(&self) -> bool {
        self.done.load(Ordering::Acquire) == self.ranges.len()
    }
}

impl Crew {
    /// A crew for projections on `weights`, the job scorer's own snapshot.
    pub fn new(weights: Arc<QuantizedWeights>) -> Arc<Self> {
        Self::with_minimum(weights, MINIMUM_CELLS, MINIMUM_ROWS)
    }

    /// A crew that divides every projection of two or more rows while
    /// helpers serve, so small test models take the divided path.
    #[doc(hidden)]
    pub fn dividing_all(weights: Arc<QuantizedWeights>) -> Arc<Self> {
        Self::with_minimum(weights, 0, 1)
    }

    fn with_minimum(
        weights: Arc<QuantizedWeights>,
        minimum_cells: usize,
        minimum_rows: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            weights,
            minimum_cells,
            minimum_rows,
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            posted: AtomicU64::new(0),
            helpers: AtomicUsize::new(0),
        })
    }

    /// The CPU reference whose large projections this crew divides.
    pub fn projector(self: &Arc<Self>) -> SplitProjector {
        SplitProjector {
            crew: Arc::clone(self),
        }
    }

    /// Threads serving this crew now.
    pub fn helpers(&self) -> usize {
        self.helpers.load(Ordering::Acquire)
    }

    /// Whether the job has ended.
    pub fn closed(&self) -> bool {
        self.state.lock().expect("crew state").closed
    }

    /// The job has ended: every helper returns from [`Crew::serve`].
    pub fn close(&self) {
        let mut state = self.state.lock().expect("crew state");
        state.closed = true;
        state.task = None;
        drop(state);
        self.wake.notify_all();
    }

    /// Take row ranges of this crew's projections until it closes.
    pub fn serve(&self) {
        let state = self.state.lock().expect("crew state");
        if state.closed {
            return;
        }
        self.helpers.fetch_add(1, Ordering::AcqRel);
        let mut seen = state.posted;
        drop(state);
        loop {
            // Poll briefly: a decode step posts its next projection within
            // microseconds. Then sleep until one is posted or the job ends.
            let polled = Instant::now();
            while self.posted.load(Ordering::Acquire) == seen && polled.elapsed() < POLL {
                std::hint::spin_loop();
            }
            let mut state = self.state.lock().expect("crew state");
            while state.posted == seen && !state.closed {
                state.sleeping += 1;
                state = self.wake.wait(state).expect("crew state");
                state.sleeping -= 1;
            }
            if state.closed {
                break;
            }
            seen = state.posted;
            let task = state.task.clone();
            drop(state);
            if let Some(task) = task {
                task.work(&self.weights);
            }
        }
        self.helpers.fetch_sub(1, Ordering::AcqRel);
    }

    /// The outputs of one projection divided across the current helpers, or
    /// `None` to compute it whole: no helper, a small projection, weights
    /// from another snapshot, or anything the whole path decides itself
    /// (validation, zero scales, input shape and quantization errors).
    fn split<I: Borrow<[i32]>>(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[I],
    ) -> Result<Option<Vec<ProjectionOutput>>> {
        let helpers = self.helpers();
        let cells = weights
            .rows
            .saturating_mul(weights.columns)
            .saturating_mul(inputs.len());
        let lanes = (helpers + 1).min(weights.rows / self.minimum_rows);
        if helpers == 0 || lanes < 2 || cells < self.minimum_cells || inputs.is_empty() {
            return Ok(None);
        }
        if weights.validate().is_err()
            || weights.tensor.max_scale == 0
            || weights.columns == 4
            || !self
                .weights
                .matrix(weights.name)
                .is_ok_and(|own| std::ptr::eq(own.tensor, weights.tensor))
        {
            return Ok(None);
        }
        let mut codes = Vec::with_capacity(inputs.len());
        for input in inputs {
            match ActivationCodes::new(weights, input.borrow()) {
                Ok(input) => codes.push(input),
                Err(_) => return Ok(None),
            }
        }
        // One buffer per range and input, then the whole outputs. A buffer
        // the account refuses leaves the projection whole, so the whole
        // path meets the account exactly as it would have.
        let ranges: Vec<Range<usize>> = (0..lanes)
            .map(|lane| weights.rows * lane / lanes..weights.rows * (lane + 1) / lanes)
            .collect();
        let empty = |rows| {
            Some(ProjectionOutput {
                values: buffer(rows).ok()?,
                saturations: 0,
            })
        };
        let mut slots = Vec::with_capacity(lanes);
        for range in &ranges {
            let mut lane = Vec::with_capacity(inputs.len());
            for _ in inputs {
                let Some(output) = empty(range.len()) else {
                    return Ok(None);
                };
                lane.push(output);
            }
            slots.push(Mutex::new(Lane {
                outputs: lane,
                result: None,
            }));
        }
        let mut outputs = Vec::with_capacity(inputs.len());
        for _ in inputs {
            let Some(output) = empty(weights.rows) else {
                return Ok(None);
            };
            outputs.push(output);
        }
        let task = Arc::new(Task {
            name: weights.name.into(),
            first_row: weights.first_row,
            rows: weights.rows,
            ranges,
            inputs: codes,
            next: AtomicUsize::new(0),
            lanes: slots,
            done: AtomicUsize::new(0),
        });
        self.post(Some(Arc::clone(&task)));
        task.work(&self.weights);
        // Every range is claimed. Wait for the ranges helpers are computing.
        let mut spins = 0u32;
        while !task.finished() {
            if spins < 1 << 12 {
                spins += 1;
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
        self.post(None);
        // Join in row order. The first range that failed gives the error.
        for lane in &task.lanes {
            let mut lane = lane
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            lane.result
                .take()
                .unwrap_or(Err(crate::Error::Projection("projection lane panic")))?;
            for (output, part) in outputs.iter_mut().zip(&lane.outputs) {
                output.values.extend_from_slice(&part.values);
                output.saturations += part.saturations;
            }
        }
        Ok(Some(outputs))
    }

    fn post(&self, task: Option<Arc<Task>>) {
        let mut state = self.state.lock().expect("crew state");
        let publish = task.is_some();
        state.task = task;
        if publish {
            state.posted += 1;
            self.posted.store(state.posted, Ordering::Release);
        }
        let sleeping = publish && state.sleeping > 0;
        drop(state);
        if sleeping {
            self.wake.notify_all();
        }
    }
}

/// The production CPU reference ([`GroupProjector`]) with each large
/// projection's output rows divided among its crew's helpers. Outputs and
/// errors are the reference's own; only the threads differ.
#[derive(Clone)]
pub struct SplitProjector {
    crew: Arc<Crew>,
}

impl SplitProjector {
    pub fn crew(&self) -> &Arc<Crew> {
        &self.crew
    }
}

impl Projector for SplitProjector {
    fn batches_prefill_layers(&self) -> bool {
        GroupProjector.batches_prefill_layers()
    }

    fn project(&self, weights: ProjectionWeights<'_>, input: &[i32]) -> Result<ProjectionOutput> {
        match self.crew.split(weights, &[input])? {
            Some(mut outputs) if outputs.len() == 1 => Ok(outputs.pop().expect("one output")),
            _ => GroupProjector.project(weights, input),
        }
    }

    fn project_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> Result<Vec<ProjectionOutput>> {
        // The reference projects zero or one input, and zero-scale tensors,
        // one input at a time.
        if inputs.len() <= 1 || weights.validate().is_err() || weights.tensor.max_scale == 0 {
            weights.validate()?;
            let mut outputs = buffer(inputs.len())?;
            for input in inputs {
                outputs.push(self.project(weights, input)?);
            }
            return Ok(outputs);
        }
        match self.crew.split(weights, inputs)? {
            Some(outputs) => {
                let mut collected = buffer(outputs.len())?;
                collected.extend(outputs);
                Ok(collected)
            }
            None => GroupProjector.project_batch(weights, inputs),
        }
    }

    fn project_depthwise_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[Vec<[i32; 4]>],
    ) -> Result<Vec<ProjectionOutput>> {
        GroupProjector.project_depthwise_batch(weights, inputs)
    }
}

#[cfg(test)]
mod tests {
    use nacre_model::{Config, Weights};

    use super::*;
    use crate::{Mode, Scorer, Sequence};

    fn weights() -> Weights {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        let names: Vec<String> = weights
            .table()
            .iter()
            .map(|spec| spec.name.clone())
            .collect();
        for (tensor, name) in names.iter().enumerate() {
            let values = weights.tensor_mut(name).unwrap();
            for (index, value) in values.iter_mut().enumerate() {
                *value = [0.25, -0.5, 0.125, 0.0, -0.25, 0.75][(index + index / 13 + tensor) % 6];
            }
        }
        weights
    }

    /// Run `work` on the job's thread while `helpers` threads serve `crew`.
    /// The crew closes even if `work` panics.
    fn with_helpers<T>(crew: &Arc<Crew>, helpers: usize, work: impl FnOnce() -> T) -> T {
        struct Close<'a>(&'a Crew);
        impl Drop for Close<'_> {
            fn drop(&mut self) {
                self.0.close();
            }
        }
        std::thread::scope(|scope| {
            let _close = Close(crew);
            for _ in 0..helpers {
                scope.spawn(|| crew.serve());
            }
            while crew.helpers() < helpers {
                std::thread::yield_now();
            }
            work()
        })
    }

    /// Divided projections give the reference's values and saturation
    /// counts for one input and for batches, on every matrix of the model.
    #[test]
    fn divided_projections_match_the_reference() {
        let reference = Scorer::from_weights(&weights()).unwrap();
        let weights = reference.quantized_weights();
        let crew = Crew::dividing_all(reference.shared_quantized());
        let split = crew.projector();
        let names: Vec<String> = weights
            .tensor_shapes()
            .filter(|(name, _)| weights.matrix(name).is_ok())
            .map(|(name, _)| name.to_owned())
            .collect();
        assert!(names.iter().any(|name| name == "lm_head.weight"));
        with_helpers(&crew, 3, || {
            for (n, name) in names.iter().enumerate() {
                let matrix = weights.matrix(name).unwrap();
                let inputs: Vec<Vec<i32>> = (0..5)
                    .map(|i| {
                        (0..matrix.columns)
                            .map(|c| ((c * 37 + i * 11 + n) % 97) as i32 * 4099 - 190_000)
                            .collect()
                    })
                    .collect();
                let views: Vec<&[i32]> = inputs.iter().map(Vec::as_slice).collect();
                for input in &views {
                    assert_eq!(
                        split.project(matrix, input).unwrap(),
                        GroupProjector.project(matrix, input).unwrap(),
                        "{name}"
                    );
                }
                for count in [2, 5] {
                    assert_eq!(
                        split.project_batch(matrix, &views[..count]).unwrap(),
                        GroupProjector
                            .project_batch(matrix, &views[..count])
                            .unwrap(),
                        "{name}"
                    );
                }
            }
        });
    }

    /// Scoring and generation with divided projections equal the reference
    /// with no helper and with several.
    #[test]
    fn divided_scoring_and_generation_match_the_reference() {
        let reference = Scorer::from_weights(&weights()).unwrap();
        let items = [
            Sequence {
                ids: (0..24).map(|p| (p * 5 + 1) % 16).collect(),
                first: 3,
            },
            Sequence {
                ids: (0..9).map(|p| p % 7).collect(),
                first: 1,
            },
        ];
        let prompt: Vec<u32> = (0..12).map(|p| (p * 3) % 16).collect();
        let expected = (
            reference.score_with_diagnostics(&items).unwrap(),
            reference.score_prefill(&items, 2).unwrap(),
            reference
                .generate(&prompt, 6, Mode::Seeded([7; 32]))
                .unwrap(),
        );
        for helpers in [0, 1, 4] {
            let crew = Crew::dividing_all(reference.shared_quantized());
            let split = reference.with_projector(crew.projector());
            let observed = with_helpers(&crew, helpers, || {
                (
                    split.score_with_diagnostics(&items).unwrap(),
                    split.score_prefill(&items, 2).unwrap(),
                    split.generate(&prompt, 6, Mode::Seeded([7; 32])).unwrap(),
                )
            });
            assert_eq!(observed, expected, "{helpers} helpers");
            split
                .verify_generation(&prompt, 6, Mode::Seeded([7; 32]), &expected.2)
                .unwrap();
        }
    }
}
