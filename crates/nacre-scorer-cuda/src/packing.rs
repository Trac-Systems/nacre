//! Device layout in logical row order, independent of physical chunk layout.
use std::time::{Duration, Instant};

use nacre_scorer::{Error, ProjectionWeights, Result, quantize_activations};

use crate::benchmark::MAX_LAUNCH_TOKENS;

// Keep even a launch with one 16-row, 8-token tile per block within CUDA's
// grid-x limit. Larger matrices use the CPU projector.
const MAX_PACKED_ROWS: usize = i32::MAX as usize / MAX_LAUNCH_TOKENS.div_ceil(8) * 16;

/// Codes are four signed bytes in a little-endian word. Every group starts
/// at a new word; the last word of a short group is padded with zeros.
/// Both matrices and activation batches use [row][group][word] order.
pub(crate) struct PackedRows {
    pub(crate) codes: Vec<u32>,
    pub(crate) scales: Vec<u32>,
    pub(crate) rows: usize,
    pub(crate) groups: usize,
    pub(crate) words: usize,
}

impl PackedRows {
    pub(crate) fn bytes(weights: ProjectionWeights<'_>) -> u128 {
        let width = weights.group_width();
        let groups = weights.rows as u128 * (weights.columns / width) as u128;
        groups * (1 + width.div_ceil(4)) as u128 * size_of::<u32>() as u128
    }

    pub(crate) fn host_bytes(weights: ProjectionWeights<'_>) -> Result<u128> {
        let width = weights.group_width();
        let scales = weights
            .rows
            .checked_mul(weights.columns / width)
            .ok_or(Error::Overflow("CUDA packed scale count"))?;
        let codes = scales
            .checked_mul(width.div_ceil(4))
            .ok_or(Error::Overflow("CUDA packed code count"))?;
        let bytes = |count| {
            nacre_host::alloc::collection_bytes::<u32>(count)
                .ok_or(Error::Overflow("CUDA packed host bytes"))
        };
        Ok(bytes(scales)? + bytes(codes)?)
    }

    pub(crate) fn supports(weights: ProjectionWeights<'_>) -> bool {
        let width = weights.group_width();
        (1..=64).contains(&width)
            && Self::supports_dimensions(weights.rows, weights.columns / width, width.div_ceil(4))
    }

    pub(crate) fn supports_dimensions(rows: usize, groups: usize, words: usize) -> bool {
        (1..=MAX_PACKED_ROWS).contains(&rows)
            && (1..=16).contains(&words)
            && (1..=u32::MAX as usize / words).contains(&groups)
    }

    fn new(rows: usize, columns: usize, width: usize) -> Result<Self> {
        if !(1..=64).contains(&width) || columns == 0 || !columns.is_multiple_of(width) {
            return Err(Error::Shape("CUDA packed group geometry"));
        }
        let groups = columns / width;
        let words = width.div_ceil(4);
        let scale_count = rows
            .checked_mul(groups)
            .ok_or(Error::Allocation("CUDA scale count"))?;
        let code_count = scale_count
            .checked_mul(words)
            .ok_or(Error::Allocation("CUDA packed code count"))?;
        let mut codes = Vec::new();
        let mut scales = Vec::new();
        codes
            .try_reserve_exact(code_count)
            .map_err(|_| Error::Allocation("CUDA packed codes"))?;
        scales
            .try_reserve_exact(scale_count)
            .map_err(|_| Error::Allocation("CUDA packed scales"))?;
        Ok(Self {
            codes,
            scales,
            rows,
            groups,
            words,
        })
    }

    fn append_group(&mut self, codes: &[i8], scale: u32) {
        self.scales.push(scale);
        for word in codes.chunks(4) {
            let mut bytes = [0; 4];
            for (byte, &code) in bytes.iter_mut().zip(word) {
                *byte = code as u8;
            }
            self.codes.push(u32::from_le_bytes(bytes));
        }
    }

    pub(crate) fn weights(weights: ProjectionWeights<'_>) -> Result<Self> {
        weights.validate()?;
        let width = weights.group_width();
        let mut packed = Self::new(weights.rows, weights.columns, width)?;
        for row in 0..weights.rows {
            for segment in weights.row_segments(row)? {
                for (codes, &scale) in segment.codes.chunks_exact(width).zip(segment.scales) {
                    packed.append_group(codes, scale);
                }
            }
        }
        Ok(packed)
    }

    pub(crate) fn inputs(inputs: &[&[i32]], columns: usize, width: usize) -> Result<Self> {
        Self::inputs_with_timing(inputs, columns, width, None)
    }

    pub(crate) fn inputs_with_timing(
        inputs: &[&[i32]],
        columns: usize,
        width: usize,
        mut quantization: Option<&mut Duration>,
    ) -> Result<Self> {
        let mut packed = Self::new(inputs.len(), columns, width)?;
        for input in inputs {
            if input.len() != columns {
                return Err(Error::Shape("projection dimensions"));
            }
            let started = quantization.as_ref().map(|_| Instant::now());
            let (codes, scales) = quantize_activations(input, width)?;
            if let Some((started, elapsed)) = started.zip(quantization.as_deref_mut()) {
                *elapsed += started.elapsed();
            }
            for (codes, scale) in codes.chunks_exact(width).zip(scales) {
                packed.append_group(codes, scale);
            }
        }
        Ok(packed)
    }
}
