//! Selection, local finality and the ordered undo/replay list for the caller.

use std::cmp::Ordering;

use nacre_codec::{Error, Hash, merkle_root_iter};

use super::{BlockHistory, CheckedBlock};
use crate::{ARITHMETIC, Checkpoint};

/// Apply the detachments from the old tip down, then the attachments from
/// the common ancestor's child up. Publish all dependent state atomically.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Switch {
    pub common_height: u64,
    pub detach: Vec<Hash>,
    pub attach: Vec<Hash>,
}

/// A local stop requiring explicit recovery. The checked branch is preserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Conflict {
    SuperiorHistory {
        checkpoint: Hash,
        candidate: Hash,
        common_height: u64,
    },
    ProvenError {
        height: u64,
        block_id: Hash,
    },
}

impl BlockHistory {
    pub fn conflict(&self) -> Option<Conflict> {
        self.conflict
    }

    pub(super) fn ensure_running(&self) -> Result<(), Error> {
        if self.conflict.is_some() {
            return Err(Error::InvalidValue("checkpoint conflict"));
        }
        Ok(())
    }

    pub fn pinned_height(&self) -> u64 {
        self.pinned
    }

    /// Call on the selected history after processing admitted proofs, including
    /// those arriving with the last descendant required by the origin's
    /// Finality. Compare all available checked histories before pinning on
    /// initial sync.
    pub fn advance_checkpoint(&mut self) -> Result<u64, Error> {
        self.ensure_running()?;
        self.pinned = self.finalized_from(self.pinned)?;
        Ok(self.pinned)
    }

    pub(crate) fn finalized_from(&self, mut pinned: u64) -> Result<u64, Error> {
        while pinned < self.height() {
            let origin = pinned.checked_add(1).ok_or(ARITHMETIC)?;
            let block = self.block(origin).expect("checked origin");
            if self.height() - origin < block.active.parameters.get("Finality") {
                break;
            }
            pinned = origin;
        }
        Ok(pinned)
    }

    /// Commit the complete authenticated lookback, from genesis through the
    /// local pin inclusive. Construct the Merkle root only when exporting.
    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint_at(self.pinned)
    }

    pub(crate) fn checkpoint_at(&self, pinned: u64) -> Checkpoint {
        let items = (0..=pinned).map(|height| {
            let mut leaf = [0; 40];
            leaf[..8].copy_from_slice(&height.to_le_bytes());
            leaf[8..].copy_from_slice(&self.id_at(height).expect("checked ancestor"));
            leaf
        });
        let block = self.block(pinned);
        Checkpoint {
            network: self.network,
            fork: block.map_or(0, |b| b.header().fork),
            genesis: self.genesis,
            height: pinned,
            block_id: self.id_at(pinned).expect("checked pin"),
            chainwork: block.map_or(0, CheckedBlock::chainwork),
            lookback_start: 0,
            lookback_root: merkle_root_iter(items),
        }
    }

    fn check_domain(&self, other: &Self) -> Result<(), Error> {
        if self.network != other.network
            || self.genesis != other.genesis
            || self.splits != other.splits
            || (self.splits.is_empty() && self.active().fork != other.active().fork)
        {
            return Err(Error::InvalidValue("different block domains"));
        }
        Ok(())
    }

    /// IDs commit the chain of parent links, so equal prefixes are contiguous.
    pub fn common_ancestor(&self, other: &Self) -> Result<u64, Error> {
        self.check_domain(other)?;
        let mut low = 0;
        let mut high = self.height().min(other.height());
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            if self.id_at(mid) == other.id_at(mid) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        Ok(low)
    }

    fn preference(&self, other: &Self) -> Ordering {
        self.chainwork()
            .cmp(&other.chainwork())
            .then_with(|| other.tip_id().cmp(&self.tip_id()))
    }

    /// Include the current checked tip in the comparison. The local pin
    /// survives a switch, regardless of a candidate's own checkpoint depth.
    /// Halt without detaching if the highest-ranked eligible history
    /// contradicts the local pin.
    pub fn select<'a>(
        &mut self,
        candidates: impl IntoIterator<Item = &'a Self>,
    ) -> Result<Option<Switch>, Error> {
        self.ensure_running()?;
        let mut best = None;
        for candidate in candidates {
            self.check_domain(candidate)?;
            if candidate.conflict().is_some()
                || !candidate.preference(best.unwrap_or(self)).is_gt()
                || self
                    .excluded
                    .iter()
                    .any(|&(height, id)| candidate.id_at(height) == Some(id))
            {
                continue;
            }
            best = Some(candidate);
        }
        let Some(best) = best else {
            return Ok(None);
        };
        let common = self.common_ancestor(best)?;
        if common < self.pinned {
            self.conflict = Some(Conflict::SuperiorHistory {
                checkpoint: self.id_at(self.pinned).expect("checked pin"),
                candidate: best.tip_id(),
                common_height: common,
            });
            return Err(Error::InvalidValue("checkpoint conflict"));
        }
        let offset = usize::try_from(common).map_err(|_| ARITHMETIC)?;
        let suffix = &best.entries[offset..];
        let mut attach = Vec::new();
        attach
            .try_reserve_exact(suffix.len())
            .map_err(|_| Error::AllocationFailed)?;
        self.reserve_replacement(best)?;
        let mut change = self.truncate(common)?;
        change.attach = attach;
        change.attach.extend(suffix.iter().map(CheckedBlock::id));
        self.replace_suffix(best, common);
        self.prepare_branch_work();
        Ok(Some(change))
    }

    /// Reserve before committing a checked branch switch to the journal.
    pub(crate) fn reserve_replacement(&mut self, checked: &Self) -> Result<(), Error> {
        self.entries
            .try_reserve(checked.entries.len().saturating_sub(self.entries.len()))
            .map_err(|_| Error::AllocationFailed)?;
        self.times
            .try_reserve(checked.times.len().saturating_sub(self.times.len()))
            .map_err(|_| Error::AllocationFailed)?;
        self.successes
            .try_reserve(checked.successes.len().saturating_sub(self.successes.len()))
            .map_err(|_| Error::AllocationFailed)
    }

    /// Install the suffix of a checked replacement after reserving capacity.
    /// The caller has verified the common ancestor and the local pin.
    pub(crate) fn replace_suffix(&mut self, checked: &Self, common: u64) {
        let offset = common as usize;
        self.entries.truncate(offset);
        self.times.truncate(offset + 1);
        self.successes
            .truncate(self.successes.partition_point(|&height| height <= common));
        self.entries.extend_from_slice(&checked.entries[offset..]);
        self.times.extend_from_slice(&checked.times[offset + 1..]);
        self.successes
            .extend_from_slice(&checked.successes[self.successes.len()..]);
    }

    /// Retain the checked prefix through height. A rollback request alone
    /// cannot change the local pin or establish evidence of a fault.
    pub fn truncate(&mut self, height: u64) -> Result<Switch, Error> {
        self.ensure_running()?;
        if height < self.pinned || height > self.height() {
            return Err(Error::InvalidValue("unavailable block prefix"));
        }
        let offset = usize::try_from(height).map_err(|_| ARITHMETIC)?;
        let mut detach = Vec::new();
        detach
            .try_reserve_exact(self.entries.len() - offset)
            .map_err(|_| Error::AllocationFailed)?;
        detach.extend(self.entries.drain(offset..).rev().map(|b| b.id));
        self.times.truncate(offset + 1);
        self.successes
            .truncate(self.successes.partition_point(|&h| h <= height));
        Ok(Switch {
            common_height: height,
            detach,
            attach: Vec::new(),
        })
    }

    /// Apply a fault already proven by the caller against this exact block.
    /// The caller persists proof inputs. The local verdict also excludes
    /// previously staged headers and candidate histories containing the fault.
    pub fn invalidate(&mut self, height: u64, block_id: Hash) -> Result<Switch, Error> {
        self.ensure_running()?;
        if self.id_at(height) != Some(block_id) {
            return Err(Error::InvalidValue("fault on different branch"));
        }
        if height <= self.pinned {
            self.conflict = Some(Conflict::ProvenError { height, block_id });
            return Err(Error::InvalidValue("checkpoint conflict"));
        }
        self.excluded.insert((height, block_id));
        self.truncate(height - 1)
    }
}
