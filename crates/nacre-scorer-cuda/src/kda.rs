use nacre_scorer::{
    ProjectionOutput, Result,
    kda::{PrefillBackend, PrefillLayer, Run, Step},
};

use crate::{CudaProjector, LAUNCH_TOKENS, ffi};

pub use ffi::kda::Traffic as KdaTraffic;

/// State for the active sequence group plus transient input/output scratch.
pub fn warm_kda_scratch_bound(
    batch: usize,
    sequences_per_worker: usize,
    layers: impl Iterator<Item = (usize, usize)>,
) -> u128 {
    let rows = batch.min(LAUNCH_TOKENS) as u128;
    let sequences = rows.min(sequences_per_worker as u128);
    let mut state = 0;
    let mut max_io = 0;
    for (heads, width) in layers {
        let heads = heads as u128;
        let width = width as u128;
        state += sequences
            * heads
            * width
            * (width * size_of::<i64>() as u128 + 9 * size_of::<i32>() as u128);
        let io_words = 3 * sequences + rows * heads * (5 * width + 1);
        max_io = max_io.max(io_words * size_of::<i32>() as u128);
    }
    state + 2 * (max_io + size_of::<i64>() as u128)
}

struct Layer<'a> {
    projector: &'a CudaProjector,
    state: ffi::kda::State,
    width: usize,
}

impl PrefillBackend for CudaProjector {
    fn new_layer(
        &self,
        sequences: usize,
        heads: usize,
        width: usize,
    ) -> Result<Box<dyn PrefillLayer + '_>> {
        let state = ffi::kda::State::new(sequences, heads, width).map_err(|error| error.error)?;
        Ok(Box::new(Layer {
            projector: self,
            state,
            width,
        }))
    }
}

impl PrefillLayer for Layer<'_> {
    fn advance(&mut self, runs: &[Run], steps: &[Step<'_>]) -> Result<Vec<ProjectionOutput>> {
        self.projector
            .run_stage(
                |stats| &mut stats.recurrent_state,
                |device| device.advance_kda(&mut self.state, runs, steps, 0..self.width, false),
            )
            .map(|output| output.rows)
            .map_err(|error| error.error)
    }
}
