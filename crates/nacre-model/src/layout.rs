//! Allocation-independent accounting for the canonical 02 manifest.

use crate::config::{product, shape_count, sum};
use crate::{AttentionKind, Config, Error, FeedForward, Result};

pub const CHUNK_ELEMENTS: usize = 65_536;
pub const MAX_TENSORS: usize = usize::MAX;
pub const MAX_CHUNK_REFS: usize = usize::MAX;
pub const MAX_MANIFEST_BYTES: u128 = u64::MAX as u128;
pub const MAX_NAME_BYTES: usize = 128;

/// All counts are checked in u128 before a host-sized allocation is made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LayoutStats {
    pub parameters: u128,
    pub tensors: u128,
    pub chunk_references: u128,
    pub encoded_bytes: u128,
}

fn var_len(n: u128) -> u128 {
    u128::from((u128::BITS - n.leading_zeros()).max(1).div_ceil(7))
}

/// Canonical tensor chunk count. The profile-0 vocabulary matrices have a
/// whole number of 256x256 tiles, so their reference count is also exactly
/// the linear element count divided by CHUNK_ELEMENTS.
pub fn tensor_chunk_count(shape: &[usize]) -> Result<u128> {
    if !(1..=3).contains(&shape.len())
        || shape
            .iter()
            .any(|&d| d == 0 || d as u128 > u32::MAX as u128)
    {
        return Err(Error::InvalidConfig("manifest tensor shape".into()));
    }
    let chunks = shape_count(shape)?.div_ceil(CHUNK_ELEMENTS as u128);
    if chunks > MAX_CHUNK_REFS as u128 {
        return Err(Error::Capacity("per-tensor chunk references"));
    }
    Ok(chunks)
}

impl LayoutStats {
    pub(crate) fn new(config: &Config) -> Result<Self> {
        let mut encoded_bytes = sum(&[4, var_len(config.n as u128)])?;
        if config.manifest_format() == 2 {
            encoded_bytes = sum(&[encoded_bytes, 4])?;
        }
        for layer in config.layers.iter().chain(std::iter::once(&config.mtp)) {
            let slots = match &layer.feed_forward {
                FeedForward::Dense { .. } => 0,
                FeedForward::Moe { slots, .. } => slots.len() as u128,
            };
            let dimensions = match (config.manifest_format(), layer.attention) {
                (2, AttentionKind::Linear) => 12,
                (2, AttentionKind::Sparse) => 32,
                _ => 0,
            };
            encoded_bytes = sum(&[
                encoded_bytes,
                5,
                var_len(slots),
                product(&[5, slots])?,
                dimensions,
            ])?;
        }
        Ok(Self {
            encoded_bytes,
            ..Self::default()
        })
    }

    /// Add identical-size tensor records. Expert names with the same decimal
    /// ID length can be accounted for together without allocating any names.
    pub(crate) fn record(
        &mut self,
        name_bytes: usize,
        shape: &[usize],
        repetitions: u128,
    ) -> Result<()> {
        if !(1..=MAX_NAME_BYTES).contains(&name_bytes) {
            return Err(Error::Capacity("manifest tensor name"));
        }
        let chunks = tensor_chunk_count(shape)?;
        let b = name_bytes as u128;
        let rank = shape.len() as u128;
        let record_bytes = sum(&[
            var_len(b),
            b,
            var_len(rank),
            product(&[4, rank])?,
            var_len(chunks),
            product(&[32, chunks])?,
        ])?;
        self.parameters = sum(&[
            self.parameters,
            product(&[shape_count(shape)?, repetitions])?,
        ])?;
        self.tensors = sum(&[self.tensors, repetitions])?;
        self.chunk_references = sum(&[self.chunk_references, product(&[chunks, repetitions])?])?;
        self.encoded_bytes = sum(&[self.encoded_bytes, product(&[record_bytes, repetitions])?])?;
        self.check_limits()
    }

    fn check_limits(&self) -> Result<()> {
        if self.tensors > MAX_TENSORS as u128 {
            return Err(Error::Capacity("manifest tensor count"));
        }
        if self.chunk_references > MAX_CHUNK_REFS as u128 {
            return Err(Error::Capacity("total chunk references"));
        }
        if sum(&[self.encoded_bytes, var_len(self.tensors)])? > MAX_MANIFEST_BYTES {
            return Err(Error::Capacity("manifest bytes"));
        }
        Ok(())
    }

    pub(crate) fn check_historical_limits(&self) -> Result<()> {
        if self.tensors > 4_194_304 {
            return Err(Error::Capacity("manifest tensor count"));
        }
        if self.chunk_references > 67_108_864 {
            return Err(Error::Capacity("total chunk references"));
        }
        if self.encoded_bytes > 4_294_967_296 {
            return Err(Error::Capacity("manifest bytes"));
        }
        Ok(())
    }

    pub(crate) fn finish(mut self, parameters: u128) -> Result<Self> {
        self.check_limits()?;
        if self.parameters != parameters {
            return Err(Error::InvalidConfig(
                "tensor layout total differs from formula".into(),
            ));
        }
        self.encoded_bytes = sum(&[self.encoded_bytes, var_len(self.tensors)])?;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inclusive_manifest_limits_without_large_allocations() {
        let chunks = tensor_chunk_count(&[65_536, 100_000_000]).unwrap();
        assert_eq!(chunks, 100_000_000);
        let mut wide = LayoutStats::default();
        wide.record(8, &[65_536, 100_000_000], 2).unwrap();
        assert!(wide.encoded_bytes > u128::from(u32::MAX));
        assert!(tensor_chunk_count(&[0]).is_err());

        let mut stats = LayoutStats {
            tensors: 1,
            encoded_bytes: MAX_MANIFEST_BYTES - 1,
            ..LayoutStats::default()
        };
        assert!(stats.check_limits().is_ok());
        stats.encoded_bytes += 1;
        assert!(stats.check_limits().is_err());
    }
}
