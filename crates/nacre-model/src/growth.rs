use crate::{Config, Error, GrowthAxis, Result};

/// Maps final tensor coordinates directly back to surviving input words.
/// Packed axes are interpreted using the independent dimensions at each end.
#[derive(Clone, Copy, Debug)]
pub struct GrowMap {
    old: [usize; 3],
    new: [usize; 3],
    keys: Option<(usize, usize)>,
}

impl GrowMap {
    pub fn new(
        before: &Config,
        after: &Config,
        _axis: GrowthAxis,
        name: &str,
        old_shape: &[usize],
        new_shape: &[usize],
    ) -> Result<Self> {
        Self::between(before, after, name, old_shape, new_shape)
    }

    pub fn between(
        before: &Config,
        after: &Config,
        name: &str,
        old_shape: &[usize],
        new_shape: &[usize],
    ) -> Result<Self> {
        if !(1..=3).contains(&old_shape.len())
            || old_shape.len() != new_shape.len()
            || old_shape.contains(&0)
            || new_shape.contains(&0)
        {
            return Err(invalid());
        }
        let old_axis = before.packed_axis(name);
        let new_axis = after.packed_axis(name);
        let keys = match (old_axis, new_axis) {
            (Some(old), Some(new))
                if old.second_width != 0 && old.first_width != new.first_width =>
            {
                Some((old.first_width, new.first_width))
            }
            _ => None,
        };
        let extents = |shape: &[usize], axis: Option<crate::PackedAxis>| -> Result<[usize; 3]> {
            let mut dimensions = [1; 4];
            let mut count = 0;
            for (i, &length) in shape.iter().enumerate() {
                if let Some(axis) = axis.filter(|axis| i == usize::from(axis.dimension)) {
                    dimensions[count] = axis.segments;
                    dimensions[count + 1] = axis.first_width + axis.second_width;
                    count += 2;
                } else {
                    dimensions[count] = length;
                    count += 1;
                }
            }
            let mut aligned = [1; 3];
            if count > aligned.len() {
                return Err(invalid());
            }
            aligned[3 - count..].copy_from_slice(&dimensions[..count]);
            Ok(aligned)
        };
        // Singleton ordinary axes must stay present while aligning endpoints
        // if they grow. Canonical packed conv tensors alone carry an invariable
        // singleton in addition to the three independent dimensions.
        let shape = |shape: &[usize], axis: Option<crate::PackedAxis>| {
            if shape.len() == 3 && axis.is_some() && shape[1] == 1 {
                extents(&[shape[0], shape[2]], axis)
            } else {
                extents(shape, axis)
            }
        };
        let old = shape(old_shape, old_axis)?;
        let new = shape(new_shape, new_axis)?;
        Ok(Self { old, new, keys })
    }

    /// The prefix of words with identical linear physical offsets.
    pub fn identity_cells(&self) -> u128 {
        let mut stride = 1u128;
        for axis in (0..3).rev() {
            if axis == 1
                && let Some((keys, _)) = self.keys
            {
                return keys as u128 * stride;
            }
            stride *= self.old[axis] as u128;
            if self.old[axis] != self.new[axis] {
                break;
            }
        }
        stride
    }

    /// Old index and length of a contiguous run, or a run of new +0 words.
    /// The caller bounds index and end to the destination tensor.
    pub fn source_run(&self, index: u128, end: u128) -> (Option<u128>, u128) {
        let [_, rows, cols] = self.new.map(|v| v as u128);
        let plane = rows * cols;
        let outer = index / plane;
        let row = index % plane / cols;
        let col = index % cols;
        let [old_outer, old_rows, old_cols] = self.old.map(|v| v as u128);
        let remaining = end - index;
        if outer >= old_outer {
            return (None, remaining);
        }
        if self.keys.is_none() && rows == old_rows && cols == old_cols {
            return (Some(index), remaining.min(old_outer * plane - index));
        }
        let old_row = if let Some((keys, new_keys)) = self.keys {
            let (keys, new_keys) = (keys as u128, new_keys as u128);
            if row < keys {
                row
            } else if row < new_keys {
                return (None, remaining.min((new_keys - row) * cols - col));
            } else {
                row - (new_keys - keys)
            }
        } else {
            row
        };
        if old_row >= old_rows {
            return (None, remaining.min(plane - index % plane));
        }
        if col >= old_cols {
            return (None, remaining.min(cols - col));
        }
        let source = (outer * old_rows + old_row) * old_cols + col;
        (Some(source), remaining.min(old_cols - col))
    }
}

fn invalid() -> Error {
    Error::InvalidConfig("Grow tensor coordinate map".into())
}
