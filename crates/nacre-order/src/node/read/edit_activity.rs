//! Public edit activity derived from the selected checked history.

use super::*;
use nacre_edit::{CheckedDeclaration, Mode};
use nacre_ledger::evidence::Target;
use nacre_store::{Binding, Region, StructuralPlan};
use std::ops::Range;

pub struct EditActivity {
    pub after: Release,
    pub after_rules: Hash,
    pub head: Release,
    pub head_rules: Hash,
    pub next: Option<Trial>,
    pub live: Vec<ParentStatus>,
    pub blocks: Vec<ActivityBlock>,
    pub accepted: u64,
}

pub struct ActivityBlock {
    pub at: At,
    pub parent: Hash,
    pub scheduled_transition: bool,
    pub rules: Hash,
    pub manifest: Hash,
    pub repair: bool,
    pub outcome: ActivityOutcome,
    pub edits: Vec<(Hash, Hash)>,
    pub targets: Vec<Target>,
}

/// `Ordinary` outside a scheduled activation, otherwise its checked outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivityOutcome {
    Ordinary,
    Active,
    Failed,
    Rejected,
}

pub struct ActivityDeclaration<'a> {
    pub commit: Hash,
    pub author: Hash,
    pub deadline: Trial,
    pub repair_only: bool,
    pub expected: Option<Hash>,
    pub bounty: Option<Hash>,
    pub bytes: &'a [u8],
    pub changes: &'a [nacre_edit::Change],
    checked: &'a CheckedDeclaration,
    before: Hash,
}

type ActivityAccess = (Mode, Region, Binding);

impl ActivityDeclaration<'_> {
    /// The number of explicit Uses at the start of the resolved accesses.
    pub fn explicit_access_count(&self) -> usize {
        self.checked.accesses().len()
    }

    /// Declared accesses followed by the structural write reservations.
    pub fn access_count(&self) -> usize {
        self.checked.accesses().len() + self.checked.implicit_writes().count()
    }
}

fn charge(remaining: &mut u64, amount: u64) -> Result<()> {
    *remaining = remaining.checked_sub(amount).ok_or(Failure::RateLimited)?;
    Ok(())
}

impl<D> ReadPin<'_, D> {
    /// Count installed edits in the selected ancestry after a checked height.
    pub fn activity_count(&self, after: u64) -> Result<u128> {
        let head = self.at().height;
        if after > head {
            return Err(Failure::NotFound);
        }
        let count = |height| {
            self.order
                .accepted_edits(height)
                .ok_or(Failure::MissingData)
        };
        count(head)?
            .checked_sub(count(after)?)
            .ok_or(Failure::Unverified)
    }

    /// Enumerate the live registrations and the complete accepted interval.
    /// Charge each visited block and record before retaining any result.
    pub fn edit_activity(&self, after: u64, remaining: &mut u64) -> Result<EditActivity> {
        let head = self.at().height;
        if after > head {
            return Err(Failure::NotFound);
        }
        let endpoint = self.entry_at(after)?;
        let after_release = endpoint.state.release;
        let effective_rules = |entry: &Entry<D>| {
            entry
                .block
                .as_ref()
                .map_or(self.genesis().rules, |block| block.active_rules().rules)
        };
        let live = self.activity_live(remaining)?;
        let blocks = self
            .activity_interval(after, remaining)?
            .collect::<Result<Vec<_>>>()?;
        let accepted = blocks.iter().map(|block| block.targets.len() as u64).sum();
        let next = if self.next_exam_transition() {
            None
        } else {
            Some(self.training_trial(head.checked_add(1).ok_or(Failure::Unverified)?)?)
        };
        Ok(EditActivity {
            after: after_release,
            after_rules: effective_rules(endpoint),
            head: self.release(),
            head_rules: effective_rules(self.entry),
            next,
            live,
            blocks,
            accepted,
        })
    }

    /// Iterate the complete interval in checked block order, precharging
    /// the visited heights. Each item also meters its acceptance lookups.
    pub fn activity_interval<'a>(
        &'a self,
        after: u64,
        remaining: &'a mut u64,
    ) -> Result<impl Iterator<Item = Result<ActivityBlock>> + 'a> {
        let head = self.at().height;
        let count = head.checked_sub(after).ok_or(Failure::NotFound)?;
        charge(remaining, count)?;
        Ok((after..head).map(move |height| self.activity_block_at(height + 1, remaining)))
    }

    /// The successful registrations that still occupy turns on this pin,
    /// ordered by registration height and signed ID.
    pub fn activity_live(&self, remaining: &mut u64) -> Result<Vec<ParentStatus>> {
        let head = self.at().height;
        let first = *self.trial_starts().start();
        charge(remaining, head.saturating_sub(first.saturating_sub(1)))?;
        let mut live = Vec::new();
        for height in first..=head {
            let entry = self.entry_at(height)?;
            charge(remaining, entry.state.registered.len() as u64)?;
            for record in &entry.state.registered {
                if self.entry.state.live_registrations.get(&record.id) != Some(record) {
                    continue;
                }
                let status = self.registration(record.id, remaining)?;
                require(status.attempt == TrainingResult::Live, "live registration")?;
                live.push(status);
            }
        }
        live.sort_unstable_by_key(|row| (row.registered_at.point.height, row.registration.id));
        Ok(live)
    }

    /// Read one block, including every accepted position in prefix order.
    pub fn activity_block(&self, height: u64, remaining: &mut u64) -> Result<ActivityBlock> {
        charge(remaining, 1)?;
        self.activity_block_at(height, remaining)
    }

    fn activity_block_at(&self, height: u64, remaining: &mut u64) -> Result<ActivityBlock> {
        let entry = self.entry_at(height)?;
        let block = entry.block.as_ref().ok_or(Failure::NotFound)?;
        let parent_entry = self.entry_at(height - 1)?;
        let parent = parent_entry.state.release;
        let release = entry.state.release;
        let header = block.header();
        require(header.parent == parent.block_id, "activity parent")?;
        let scheduled = block.scheduled_transition();
        let outcome = if scheduled {
            require(entry.state.landing.is_none(), "activity scheduled landing")?;
            self.scheduled_outcome(height, parent_entry, entry)?
        } else {
            ActivityOutcome::Ordinary
        };
        let repair = entry
            .state
            .landing
            .as_ref()
            .is_some_and(|landing| landing.repair);
        let historical;
        let landing = match &entry.state.landing {
            Some(landing) => Some((landing.draw, landing.accepted.as_ref())),
            None if !scheduled && header.gain > 0 => {
                let (raw, starts, bounds) = self.exam_body(entry, 0)?;
                let (body, _) = self.parse_exam_body(entry, &raw, &starts, bounds)?;
                let improvement = body.prefix.improvement.ok_or(Failure::MissingData)?;
                historical = improvement
                    .edits
                    .into_iter()
                    .map(|edit| super::super::safety::OriginEdit {
                        commit: edit.opening.commit,
                        author: edit.opening.author,
                        after: edit.after,
                        award: 0,
                    })
                    .collect::<Vec<_>>();
                Some((improvement.draw, historical.as_slice()))
            }
            None => None,
        };
        let mut edits = Vec::new();
        let mut targets = Vec::new();
        if let Some((draw, accepted)) = landing {
            charge(remaining, accepted.len() as u64)?;
            let mut before = parent.point.model;
            for (position, edit) in accepted.iter().enumerate() {
                let position = position as u64;
                let fact = self
                    .ledger()
                    .ledger()
                    .accepted_commit(edit.commit)?
                    .ok_or(Failure::Unverified)?;
                require(
                    (fact.height, fact.accepted_position, fact.author)
                        == (height, position, edit.author)
                        && (repair || fact.gain > 0),
                    "activity acceptance fact",
                )?;
                edits.push((edit.commit, edit.author));
                targets.push(Target {
                    net: (header.network, header.fork),
                    genesis: self.order.genesis_id(),
                    height,
                    block: block.id(),
                    position,
                    commit: edit.commit,
                    rules: header.rules,
                    draw,
                    before,
                    after: edit.after,
                });
                before = edit.after;
            }
            require(
                !targets.is_empty() && before == release.point.model,
                "activity installed endpoint",
            )?;
        }
        Ok(ActivityBlock {
            at: release.into(),
            parent: parent.block_id,
            scheduled_transition: scheduled,
            rules: block.active_rules().rules,
            manifest: release.point.model,
            repair,
            outcome,
            edits,
            targets,
        })
    }

    /// The outcome replay recorded for the proposal due at this activation.
    /// The retained rules alone cannot tell a failure from a rejection.
    fn scheduled_outcome(
        &self,
        height: u64,
        parent: &Entry<D>,
        entry: &Entry<D>,
    ) -> Result<ActivityOutcome> {
        let Some(locked) = parent.state.upgrades.due(height) else {
            // A configured split without a locked proposal only rejects.
            return self
                .order
                .rejection_at(height)
                .map(|_| ActivityOutcome::Rejected)
                .ok_or(Failure::Unverified);
        };
        let receipt = entry
            .state
            .upgrades
            .signal_window(locked.row.id)
            .and_then(|window| window.receipt)
            .ok_or(Failure::MissingData)?;
        require(receipt.height == height, "activity transition receipt")?;
        match receipt.outcome {
            0 => Ok(ActivityOutcome::Active),
            1 => Ok(ActivityOutcome::Failed),
            3 => Ok(ActivityOutcome::Rejected),
            _ => Err(Failure::Unverified),
        }
    }

    /// Reopen the start at the successful registration's checked block.
    /// Its stable bindings are the ones replay requires on any accepted
    /// prefix, even when the ordinal changes as the declaration is rebound.
    pub fn activity_declaration(
        &self,
        id: Hash,
        remaining: &mut u64,
    ) -> Result<CheckedDeclaration> {
        Ok(self.activity_registration(id, remaining)?.checked.clone())
    }

    fn activity_registration(
        &self,
        id: Hash,
        remaining: &mut u64,
    ) -> Result<ActivityDeclaration<'_>> {
        let status = self.registration(id, remaining)?;
        let reg = status.registration;
        let entry = self.entry_at(reg.height)?;
        let window = entry
            .state
            .windows
            .get(&reg.start)
            .ok_or(Failure::MissingData)?;
        let (raw, signed, checked) = window.activity_registration(id)?;
        require(
            signed.id() == id && signed.author() == reg.author,
            "activity registration",
        )?;
        let context = checked.context();
        require(
            context.anchor == window.anchor()
                && context.start == reg.start
                && context.last_inclusion == reg.landing
                && self
                    .order
                    .start_trial_at(reg.start, context.anchor.point.height)?
                    .0
                    == status.deadline,
            "activity deadline",
        )?;
        // The enrollment already decoded and checked this declaration.
        let len = usize::try_from(checked.encoded_bytes()).map_err(|_| Failure::Unverified)?;
        let mut reader = Reader::new(raw);
        let declaration = |reader: &mut Reader<'_>| -> Result<()> {
            reader.take(len)?;
            Ok(())
        };
        let bytes = if signed.policy().safety {
            nacre_rules::PledgedCore::decode_prefix(&mut reader, declaration)?.declaration
        } else {
            nacre_rules::admission::CommitmentCore::decode_prefix_for(
                &mut reader,
                signed.policy().training_version,
                declaration,
            )?
            .declaration
        };
        Ok(ActivityDeclaration {
            commit: id,
            author: signed.author(),
            deadline: status.deadline,
            repair_only: signed.repair_only().unwrap_or(false),
            expected: reg.expected,
            bounty: signed.bounty(),
            bytes,
            changes: &checked.declaration().changes,
            checked,
            before: context.anchor.point.model,
        })
    }

    /// Read signed terms and select the anchor or the exact accepted prefix.
    pub fn activity_terms(
        &self,
        id: Hash,
        target: Option<&Target>,
        remaining: &mut u64,
    ) -> Result<ActivityDeclaration<'_>> {
        let mut public = self.activity_registration(id, remaining)?;
        if let Some(target) = target {
            let block = self.activity_block(target.height, remaining)?;
            let position = usize::try_from(target.position).map_err(|_| Failure::Unverified)?;
            require(
                block.targets.get(position) == Some(target),
                "activity prefix",
            )?;
            let fact = self
                .ledger()
                .ledger()
                .accepted_commit(id)?
                .ok_or(Failure::Unverified)?;
            require(
                id == target.commit
                    && fact.height == target.height
                    && fact.accepted_position == target.position
                    && fact.author == public.author
                    && fact.bounty == public.bounty
                    && public.deadline.heights.b == target.height,
                "activity signed acceptance",
            )?;
            public.before = target.before;
        }
        Ok(public)
    }

    /// Project only the requested part of the checked reservation set.
    pub fn activity_accesses(
        &self,
        edit: &ActivityDeclaration<'_>,
        range: Range<usize>,
        remaining: &mut u64,
    ) -> Result<Vec<ActivityAccess>> {
        if range.is_empty() {
            return Ok(Vec::new());
        }
        require(range.end <= edit.access_count(), "activity access range")?;
        charge(remaining, range.len() as u64)?;
        let before = self.exam_manifest(edit.before)?;
        let changes = edit
            .changes
            .iter()
            .map(|change| change.store_change())
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let structure = (!changes.is_empty())
            .then(|| StructuralPlan::preflight_batch(&before, &changes, u128::MAX))
            .transpose()?;
        let resolve_after = |binding: &Binding| match &structure {
            Some(plan) => binding.rebind(plan.layout()),
            None => binding.rebind(&before),
        };
        let declared = edit.checked.accesses();
        let declared_range = range.start.min(declared.len())..range.end.min(declared.len());
        let mut accesses = Vec::with_capacity(range.len());
        for access in &declared[declared_range] {
            let binding = &access.binding;
            accesses.push((access.mode, resolve_after(binding)?, binding.clone()));
        }
        let implicit_start = range.start.saturating_sub(declared.len());
        let implicit_end = range.end.saturating_sub(declared.len());
        if implicit_end > implicit_start {
            for binding in edit
                .checked
                .implicit_writes()
                .skip(implicit_start)
                .take(implicit_end - implicit_start)
            {
                let region = binding
                    .rebind(&before)
                    .or_else(|_| resolve_after(binding))?;
                accesses.push((Mode::Write, region, binding.clone()));
            }
        }
        Ok(accesses)
    }

    /// Find a signed registration carried on this prefix, including skips.
    /// Charge retained body bytes before reading and match a framed record.
    pub fn carried_training_registration(
        &self,
        start: u64,
        close: u64,
        id: Hash,
        remaining: &mut u64,
    ) -> Result<Option<At>> {
        for height in start..=close.min(self.at().height) {
            let entry = self.entry_at(height)?;
            let block = entry.state.release.block_id;
            let record = self.inputs.record(&block).ok_or(Failure::MissingData)?;
            charge(remaining, record.body_bytes)?;
            let (raw, starts, bounds) = self.exam_body(entry, 0)?;
            let (body, _) = self.parse_exam_body(entry, &raw, &starts, bounds)?;
            if body
                .prefix
                .registrations
                .iter()
                .any(|row| h(HashContext::Commit, row.raw) == id)
            {
                return Ok(Some(entry.state.release.into()));
            }
        }
        Ok(None)
    }
}
