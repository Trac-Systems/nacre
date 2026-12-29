//! Optional strict warm backend operations. The CPU path uses the scalar
//! operations in the layer schedule and never constructs a device slab.
use std::any::Any;

use nacre_model::ExpertSlot;

use crate::{Error, ProjectionOutput, ProjectionWeights, Result, allowance::Hold, kda};

pub struct MixCollapse<'a> {
    pub projection: ProjectionWeights<'a>,
    pub scale: &'a [i32],
    pub base: &'a [i32],
    pub gain: &'a [i32],
    pub initial_width: usize,
}

// Owned, backend-specific storage moves across independent warm submissions.
pub struct ResidentOutput {
    pub storage: Box<dyn Any>,
    pub saturations: ResidentCounts,
}

/// Host counts produced by a resident stage, with their allocation charge.
#[derive(Default)]
pub struct ResidentCounts {
    values: Vec<u64>,
    _memory: Option<Hold>,
}

impl ResidentCounts {
    pub fn new(values: Vec<u64>, memory: Option<Hold>) -> Self {
        Self {
            values,
            _memory: memory,
        }
    }
}

impl From<Vec<u64>> for ResidentCounts {
    fn from(values: Vec<u64>) -> Self {
        Self::new(values, None)
    }
}

impl std::ops::Deref for ResidentCounts {
    type Target = [u64];

    fn deref(&self) -> &[u64] {
        &self.values
    }
}

#[derive(Clone, Copy)]
pub enum WarmInput<'a> {
    Host(&'a [Vec<i32>]),
    Resident(&'a dyn Any),
}

pub enum WarmSlab {
    Host(Vec<Vec<i32>>),
    Resident(Box<dyn Any>),
}

impl WarmSlab {
    pub fn input(&self) -> WarmInput<'_> {
        match self {
            Self::Host(rows) => WarmInput::Host(rows),
            Self::Resident(rows) => WarmInput::Resident(&**rows),
        }
    }
}

pub trait WarmStreams {
    fn collapse(&mut self, stage: MixCollapse<'_>) -> Result<ResidentOutput>;
    fn update(&mut self, output: WarmSlab) -> Result<()>;
    fn finish(
        self: Box<Self>,
        gain: &[i32],
        divisor: usize,
    ) -> Result<(ResidentOutput, ResidentCounts)>;
}

#[derive(Clone, Copy)]
pub struct RmsProjection<'a> {
    pub projection: ProjectionWeights<'a>,
    pub next: &'a [ProjectionWeights<'a>],
    pub gain: &'a [i32],
    pub divisor: usize,
}

pub struct SparseBatch<'a> {
    pub query: RmsProjection<'a>,
    pub key_value: RmsProjection<'a>,
    pub index_key: ProjectionWeights<'a>,
    pub index_gain: &'a [i32],
    pub index_bias: &'a [i32],
    pub index_branches: [ProjectionWeights<'a>; 2],
    pub ape: &'a [i32],
    pub output: ProjectionWeights<'a>,
}

#[derive(Clone, Copy)]
pub struct SparseShape {
    pub heads: usize,
    pub key_width: usize,
    pub value_width: usize,
    pub index_heads: usize,
    pub index_width: usize,
    pub initial_key_width: usize,
    pub initial_index_heads: usize,
    pub initial_index_width: usize,
}

/// The sparse device path aggregates counts across all six projection
/// branches and their norms. In the six-slot projection convention this
/// total belongs to the Q slot. Only the aggregate is defined, and the fused
/// return carries it together with the attention and output projection counts.
pub trait WarmSparse {
    fn advance(
        &mut self,
        runs: &[kda::Run],
        batch: SparseBatch<'_>,
        input: WarmInput<'_>,
    ) -> Result<ResidentOutput>;
}

pub struct KdaBatch<'a> {
    pub hidden: WarmInput<'a>,
    pub qkv_weights: [ProjectionWeights<'a>; 3],
    pub tap_weights: [ProjectionWeights<'a>; 3],
    pub gate_weights: [ProjectionWeights<'a>; 5],
    pub output: ProjectionWeights<'a>,
    pub bias: &'a [i32],
    pub a_log: &'a [i32],
    pub gain: &'a [i32],
    pub initial_width: usize,
}

pub trait WarmKda {
    fn advance(&mut self, runs: &[kda::Run], input: KdaBatch<'_>) -> Result<ResidentOutput>;
}

pub struct HeadSelection<'a> {
    pub storage: &'a dyn Any,
    pub indices: &'a [u32],
}

/// A packed vocabulary input retained on the worker across file-backed tiles.
pub trait WarmLogitRow {
    fn project_tile(&self, first: usize, out: &mut [[u8; 4]]) -> Result<u64>;
}

pub struct ExpertBatch<'a> {
    pub weights: [ProjectionWeights<'a>; 3],
    pub rows: &'a [(usize, u32)],
}

pub struct RoutedSlot<'a> {
    pub slot: ExpertSlot,
    pub projections: Option<[ProjectionWeights<'a>; 3]>,
}

pub struct RoutedBlock<'a> {
    pub router: ProjectionWeights<'a>,
    pub correction_bias: &'a [i32],
    /// Ordered like the router matrix rows, including disabled slots.
    /// Each enabled slot has gate, up and down projections.
    pub slots: &'a [RoutedSlot<'a>],
    pub shared: [ProjectionWeights<'a>; 3],
}

pub struct RoutedOutput {
    /// Rows and combined saturation counts in original input order.
    pub output: ResidentOutput,
    /// Assignment count per router matrix row, including disabled slots.
    /// Empty when diagnostics were not requested.
    pub histogram: ResidentCounts,
}

pub trait WarmRoutedBlock {
    /// Route, dispatch and gather on this worker. Keep the route plan
    /// device-owned and return only completed outputs and summaries.
    fn run(
        &self,
        input: WarmInput<'_>,
        block: RoutedBlock<'_>,
        histogram: bool,
    ) -> Result<RoutedOutput>;
}

pub trait WarmBody {
    fn streams(&self, input: Vec<Vec<i32>>) -> Result<Box<dyn WarmStreams + '_>>;

    fn routed_block(&self) -> Option<&dyn WarmRoutedBlock> {
        None
    }

    fn moe_router(
        &self,
        weights: ProjectionWeights<'_>,
        input: WarmInput<'_>,
    ) -> Result<Vec<ProjectionOutput>>;

    fn moe_experts(
        &self,
        input: WarmInput<'_>,
        routed: &[ExpertBatch<'_>],
        shared: [ProjectionWeights<'_>; 3],
    ) -> Result<ResidentOutput>;

    fn swiglu_resident(
        &self,
        weights: [ProjectionWeights<'_>; 3],
        input: WarmInput<'_>,
    ) -> Result<ResidentOutput>;

    fn sparse_layer(
        &self,
        sequence_lengths: &[usize],
        shape: SparseShape,
    ) -> Result<Box<dyn WarmSparse + '_>>;

    fn head_loss(
        &self,
        weights: ProjectionWeights<'_>,
        selection: &[HeadSelection<'_>],
        targets: &[u32],
    ) -> Result<Vec<(u64, u64)>>;

    /// The backend can project a resident hidden row into file-backed tiles.
    fn supports_logit_spill(&self) -> bool {
        false
    }

    fn logit_row(
        &self,
        _weights: ProjectionWeights<'_>,
        _storage: &dyn Any,
        _index: u32,
    ) -> Result<Box<dyn WarmLogitRow + '_>> {
        Err(Error::Projection("resident logit spill unavailable"))
    }

    fn readback(&self, storage: &dyn Any) -> Result<Vec<Vec<i32>>>;

    fn depthwise_silu(
        &self,
        weights: ProjectionWeights<'_>,
        input: &[Vec<[i32; 4]>],
    ) -> Result<Vec<ProjectionOutput>>;

    fn kda_layer(
        &self,
        sequences: usize,
        heads: usize,
        width: usize,
    ) -> Result<Box<dyn WarmKda + '_>>;
}
