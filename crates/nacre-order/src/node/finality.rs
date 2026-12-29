//! Explicit local recovery after a finality stop (06, Finality and recovery).
//!
//! A stop keeps both checked histories. Only an operator's choice resolves it:
//! the choice is journaled after the stop, the other history is declined for
//! good, and selection then resumes among the remaining checked tips.

use super::super::archive::Recovery;
use super::*;

/// One of the two retained histories of a finality stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum History {
    /// The stopped publication with the recorded pin.
    Selected,
    /// The superior checked history, or the verified prefix before a fault.
    Alternative,
}

/// One retained history as the operator reviews it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalityHistory {
    pub tip: At,
    pub chainwork: u128,
    /// Blocks after the common ancestor.
    pub blocks: u64,
    /// Locally pinned blocks after the common ancestor. Choosing the other
    /// history reverses them.
    pub pinned: u64,
}

/// Both retained histories of a finality stop with the recorded pin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalityChoice {
    pub conflict: FinalityConflict,
    /// The recorded local pin of the stopped publication.
    pub finalized: At,
    pub selected: FinalityHistory,
    pub alternative: FinalityHistory,
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Both retained histories while the node is stopped on a finality
    /// conflict, or `None` while it is not. A complete read-only replay
    /// reviews the stopped publication even where it rolled back to an
    /// earlier one, so the review matches the writable start that applies
    /// the choice. An incomplete one has no review.
    pub fn finality_choice(&self) -> Result<Option<FinalityChoice>> {
        let Some(stop) = self.conflict else {
            return Ok(None);
        };
        let (tip, (depth, pin), conflict) = match self.stopped {
            Some((tip, pin)) => (tip, pin, self.stopped_conflict(stop, tip.block_id)?),
            None => {
                if self.archive.read_only()
                    && let Some(failure) = self.inspection_failure()
                {
                    return Err(failure);
                }
                let conflict = self.finality_conflict()?.ok_or(Failure::MissingData)?;
                (self.published.tip.release, self.published.pin, conflict)
            }
        };
        let common = conflict.common_ancestor.height;
        let finalized = self
            .nodes
            .get(&pin)
            .map(|entry| At::from(entry.state.release))
            .ok_or(Failure::MissingData)?;
        let chainwork = |id: &Hash| {
            self.nodes
                .get(id)
                .map(|entry| entry.state.chainwork)
                .ok_or(Failure::MissingData)
        };
        let blocks = |height: u64| height.checked_sub(common).ok_or(Failure::Unverified);
        Ok(Some(FinalityChoice {
            conflict,
            finalized,
            selected: FinalityHistory {
                tip: tip.into(),
                chainwork: chainwork(&tip.block_id)?,
                blocks: blocks(tip.point.height)?,
                pinned: depth.saturating_sub(common),
            },
            alternative: FinalityHistory {
                tip: conflict.alternative,
                chainwork: chainwork(&conflict.alternative.block_id)?,
                blocks: blocks(conflict.alternative.height)?,
                pinned: 0,
            },
        }))
    }

    /// The retained conflict resolved along the ancestry of the stopped
    /// tip, as [`Self::finality_conflict`] resolves it against the stopped
    /// publication. A proven fault leaves its parent as the alternative.
    fn stopped_conflict(&self, conflict: Conflict, tip: Hash) -> Result<FinalityConflict> {
        let retained_at = |id: Hash| {
            self.nodes
                .get(&id)
                .map(|entry| At::from(entry.state.release))
                .ok_or(Failure::MissingData)
        };
        let on_tip = |height: u64| retained_at(self.ancestor_at(tip, height)?);
        Ok(match conflict {
            Conflict::SuperiorHistory {
                candidate,
                common_height,
                ..
            } => FinalityConflict {
                alternative: retained_at(candidate)?,
                common_ancestor: on_tip(common_height)?,
                fault: None,
            },
            Conflict::ProvenError { height, block_id } => {
                let prefix = on_tip(height.checked_sub(1).ok_or(Failure::Unverified)?)?;
                FinalityConflict {
                    alternative: prefix,
                    common_ancestor: prefix,
                    fault: Some(retained_at(block_id)?),
                }
            }
        })
    }

    /// Resolve the stop reviewed as `reviewed` by keeping `history`.
    /// The choice is journaled before it takes effect, so a restart replays
    /// it. Selection then resumes, never on the declined history. Another
    /// history that still contradicts the pin is a new stop. Once it
    /// is journaled, the choice has still resolved the reviewed stop.
    pub fn choose_history(
        &mut self,
        reviewed: &FinalityChoice,
        history: History,
    ) -> Result<Switch> {
        if self.archive.read_only() {
            return Err(Failure::Unsupported);
        }
        let source = self.env.capacity_source.clone();
        // A stop or verdict still awaiting its record is written first, so
        // the recovery always follows the stop it resolves.
        self.persist_stop(source.as_ref())?;
        let conflict = self.conflict.ok_or(Failure::NotFound)?;
        if self.finality_choice()?.as_ref() != Some(reviewed) {
            return Err(Failure::WrongBranch);
        }
        let recovery = self.recovery(conflict, history)?;
        self.plan_control_record(source.as_ref())?;
        self.archive.recover(recovery, source.as_ref())?;
        self.apply_recovery(recovery)?;
        match self.follow([]) {
            Err(Failure::Conflict(next))
                if self.conflict == Some(next) && self.pending_stop.is_none() =>
            {
                Ok(Switch {
                    common_height: self.published.tip.release.point.height,
                    detach: vec![],
                    attach: vec![],
                })
            }
            outcome => outcome,
        }
    }

    fn recovery(&self, conflict: Conflict, history: History) -> Result<Recovery> {
        let order = self.selected_order()?;
        let on_selected = |height: u64| order.id_at(height).ok_or(Failure::MissingData);
        match (conflict, history) {
            (
                Conflict::SuperiorHistory {
                    candidate,
                    common_height,
                    ..
                },
                History::Selected,
            ) => Ok(Recovery {
                pin: self.published.pin,
                declined: self.ancestor_at(candidate, common_height + 1)?,
            }),
            (Conflict::SuperiorHistory { common_height, .. }, History::Alternative) => {
                Ok(Recovery {
                    pin: (common_height, on_selected(common_height)?),
                    declined: on_selected(common_height + 1)?,
                })
            }
            // A proven fault leaves no checked history through it.
            (Conflict::ProvenError { .. }, History::Selected) => Err(Failure::Unverified),
            (Conflict::ProvenError { height, block_id }, History::Alternative) => {
                let parent = height.checked_sub(1).ok_or(Failure::Unverified)?;
                Ok(Recovery {
                    pin: (parent, on_selected(parent)?),
                    declined: block_id,
                })
            }
        }
    }

    fn ancestor_at(&self, mut id: Hash, height: u64) -> Result<Hash> {
        loop {
            let entry = self.nodes.get(&id).ok_or(Failure::MissingData)?;
            match entry.state.release.point.height.cmp(&height) {
                std::cmp::Ordering::Equal => return Ok(id),
                std::cmp::Ordering::Less => return Err(Failure::MissingData),
                std::cmp::Ordering::Greater => id = entry.header()?.parent,
            }
        }
    }

    /// Apply a journaled recovery, live or on replay after its stop. The pin
    /// can only stay or move down the stopped publication, and the declined
    /// history is excluded from selection with all its descendants.
    pub(super) fn apply_recovery(&mut self, recovery: Recovery) -> Result<()> {
        let conflict = self
            .conflict
            .ok_or(Failure::Invalid("recovery without a stop"))?;
        let (depth, pin) = recovery.pin;
        let order = self.selected_order()?;
        require(
            depth <= self.published.pin.0 && order.id_at(depth) == Some(pin),
            "recovered pin",
        )?;
        let height = self
            .nodes
            .get(&recovery.declined)
            .ok_or(Failure::Invalid("declined history"))?
            .state
            .release
            .point
            .height;
        // Declining the stopped publication reverses it from just above the
        // lowered pin. Declining another history keeps the pin.
        let reversed = order.id_at(height) == Some(recovery.declined);
        require(
            if reversed {
                height == depth + 1
            } else {
                height != 0 && depth == self.published.pin.0
            },
            "declined history",
        )?;
        if let Conflict::ProvenError { block_id, .. } = conflict {
            require(recovery.declined == block_id, "declined fault")?;
        }
        self.exclude_subtree(recovery.declined);
        self.conflict = None;
        self.pending_stop = None;
        self.published.pin = recovery.pin;
        Ok(())
    }
}
