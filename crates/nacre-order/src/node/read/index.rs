//! Registration history derived from the checked publication.

use super::*;
use nacre_ledger::{LedgerKey, LedgerLeaf};
use nacre_rules::admission::Registration;

#[cfg(test)]
thread_local! {
    pub(super) static BLOCK_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static REGISTRATION_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy)]
struct Record {
    registration: Registration,
    at: Release,
    deadline: Trial,
}

pub(in crate::node::coordinator) struct CheckedRegistrations {
    at: Release,
    transition: bool,
    rows: Vec<Record>,
}

impl CheckedRegistrations {
    pub(in crate::node::coordinator) fn from_entry<D>(
        order: &BlockHistory,
        entry: &Entry<D>,
    ) -> Result<Self> {
        let at = entry.state.release;
        let mut rows = Vec::new();
        rows.try_reserve_exact(entry.state.registered.len())
            .map_err(|_| Failure::StagingCapacity("registration index"))?;
        for &registration in &entry.state.registered {
            let anchor = registration
                .start
                .checked_sub(1)
                .ok_or(Failure::Unverified)?;
            // Use the frozen opening at the anchor, including across later
            // changes to the trial parameters.
            let (deadline, _) = order.start_trial_at(registration.start, anchor)?;
            if deadline.heights.b != registration.landing || registration.height != at.point.height
            {
                return Err(Failure::Unverified);
            }
            rows.push(Record {
                registration,
                at,
                deadline,
            });
        }
        let transition = entry
            .block
            .as_ref()
            .is_some_and(CheckedBlock::scheduled_transition);
        Ok(Self {
            at,
            transition,
            rows,
        })
    }
}

pub(in crate::node::coordinator) struct RegistrationIndex {
    tip: Hash,
    by_id: BTreeMap<Hash, Record>,
    by_account: BTreeMap<Hash, Vec<(u64, Hash)>>,
    transitions: BTreeSet<u64>,
    due_counts: BTreeMap<u64, usize>,
    observed: BTreeMap<u64, Release>,
}

impl RegistrationIndex {
    pub(in crate::node::coordinator) fn new(tip: Hash) -> Self {
        Self {
            tip,
            by_id: BTreeMap::new(),
            by_account: BTreeMap::new(),
            transitions: BTreeSet::new(),
            due_counts: BTreeMap::new(),
            observed: BTreeMap::new(),
        }
    }

    /// Replay the checked branch when opening an archive or restoring a
    /// different checked publication after inspection.
    pub(in crate::node::coordinator) fn rebuild<D>(
        order: &BlockHistory,
        nodes: &BTreeMap<Hash, Entry<D>>,
    ) -> Result<Self> {
        let mut index = Self::new(order.genesis_id());
        for height in 1..=order.height() {
            let id = order.id_at(height).ok_or(Failure::MissingData)?;
            let entry = nodes.get(&id).ok_or(Failure::MissingData)?;
            index.attach(CheckedRegistrations::from_entry(order, entry)?);
        }
        Ok(index)
    }

    pub(in crate::node::coordinator) fn tip(&self) -> Hash {
        self.tip
    }

    pub(in crate::node::coordinator) fn attach(&mut self, checked: CheckedRegistrations) {
        let height = checked.at.point.height;
        if checked.transition {
            self.transitions.insert(height);
        }
        for row in checked.rows {
            let reg = row.registration;
            self.by_id.insert(reg.id, row);
            for account in accounts(reg) {
                self.by_account
                    .entry(account)
                    .or_default()
                    .push((height, reg.id));
            }
            if let Some(due) = due(reg) {
                *self.due_counts.entry(due).or_default() += 1;
            }
        }
        if self.due_counts.contains_key(&height) {
            self.observed.insert(height, checked.at);
        }
        self.tip = checked.at.block_id;
    }

    pub(in crate::node::coordinator) fn detach<D>(&mut self, entry: &Entry<D>) {
        let height = entry.state.release.point.height;
        self.transitions.remove(&height);
        self.observed.remove(&height);
        for &reg in entry.state.registered.iter().rev() {
            self.by_id.remove(&reg.id);
            for account in accounts(reg) {
                let rows = self.by_account.get_mut(&account).expect("indexed account");
                let removed = rows.pop();
                debug_assert_eq!(removed, Some((height, reg.id)));
                if rows.is_empty() {
                    self.by_account.remove(&account);
                }
            }
            if let Some(due) = due(reg)
                && let std::collections::btree_map::Entry::Occupied(mut count) =
                    self.due_counts.entry(due)
            {
                *count.get_mut() -= 1;
                if *count.get() == 0 {
                    count.remove_entry();
                }
            }
        }
        self.tip = entry
            .block
            .as_ref()
            .expect("detached checked block")
            .header()
            .parent;
    }
}

fn accounts(reg: Registration) -> impl Iterator<Item = Hash> {
    std::iter::once(reg.author).chain((reg.author != reg.payer).then_some(reg.payer))
}

fn due(reg: Registration) -> Option<u64> {
    reg.expected.map(|_| reg.landing - 1)
}

fn charge(remaining: &mut u64, demand: usize) -> Result<()> {
    let demand = u64::try_from(demand).map_err(|_| Failure::RateLimited)?;
    *remaining = remaining.checked_sub(demand).ok_or(Failure::RateLimited)?;
    Ok(())
}

impl<D> ReadPin<'_, D> {
    /// Resolve a checked registration by its complete signed ID. One lookup
    /// includes the bounded transition, observed release and ledger evidence.
    pub fn registration(&self, commit: Hash, remaining: &mut u64) -> Result<ParentStatus> {
        charge(remaining, 1)?;
        let row = self
            .registrations
            .by_id
            .get(&commit)
            .filter(|row| row.registration.height <= self.at().height)
            .ok_or(Failure::NotFound)?;
        self.registration_status(row)
    }

    /// Return registrations involving this account in checked block and
    /// enrollment order. Charge one account lookup plus one lookup per row.
    /// Use the same pin for each page, and include lookahead in count.
    pub fn account_registrations(
        &self,
        account: Hash,
        offset: u64,
        count: usize,
        remaining: &mut u64,
    ) -> Result<Vec<ParentStatus>> {
        charge(remaining, 1)?;
        let positions = self
            .registrations
            .by_account
            .get(&account)
            .map_or(&[][..], Vec::as_slice);
        let len = positions.partition_point(|(height, _)| *height <= self.at().height);
        let offset = usize::try_from(offset).map_err(|_| Failure::StaleCursor)?;
        let rows = positions.get(offset..len).ok_or(Failure::StaleCursor)?;
        let count = count.min(rows.len());
        charge(remaining, count)?;
        let mut page = Vec::new();
        page.try_reserve_exact(count)
            .map_err(|_| Failure::RateLimited)?;
        for &(_, id) in &rows[..count] {
            let row = self
                .registrations
                .by_id
                .get(&id)
                .ok_or(Failure::Unverified)?;
            page.push(self.registration_status(row)?);
        }
        Ok(page)
    }

    /// First transition after registration and through the landing, on this checked prefix.
    pub fn training_cancellation_height(&self, registered: u64, landing: u64) -> Option<u64> {
        let end = self.at().height.min(landing);
        if registered >= end {
            return None;
        }
        self.registrations
            .transitions
            .range((
                std::ops::Bound::Excluded(registered),
                std::ops::Bound::Included(end),
            ))
            .next()
            .copied()
    }

    fn registration_status(&self, row: &Record) -> Result<ParentStatus> {
        #[cfg(test)]
        REGISTRATION_READS.set(REGISTRATION_READS.get() + 1);
        let reg = row.registration;
        let height = self.at().height;
        let cancelled = self
            .training_cancellation_height(reg.height, reg.landing)
            .is_some();
        let accepted = if !cancelled && height >= reg.landing {
            match self
                .ledger()
                .ledger()
                .get(&LedgerKey::AcceptedCommit(reg.id))?
            {
                Some(LedgerLeaf::AcceptedCommit(record))
                    if record.height == reg.landing && record.author == reg.author =>
                {
                    Some(record)
                }
                None => None,
                Some(_) => return Err(Failure::Unverified),
            }
        } else {
            None
        };
        let attempt = if cancelled {
            TrainingResult::Cancelled
        } else if height < reg.landing {
            TrainingResult::Live
        } else if accepted.is_some() {
            TrainingResult::Landed
        } else {
            TrainingResult::Forfeited
        };
        let due = due(reg);
        let observed = due
            .filter(|&due| !cancelled && due <= height)
            .map(|due| {
                self.registrations
                    .observed
                    .get(&due)
                    .copied()
                    .ok_or(Failure::Unverified)
            })
            .transpose()?;
        Ok(ParentStatus {
            at: self.release(),
            pinned: self.pinned_height,
            registered_at: row.at,
            registration: reg,
            deadline: row.deadline,
            attempt,
            accepted,
            due,
            observed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::coordinator::{
        fixture_payment::payment,
        tests::{Source, Temp},
    };
    use nacre_replay::{fixture_genesis_objects, live_documents, parse_hash};
    use nacre_rules::{GenesisBundle, PoolCommitments};
    use std::path::Path;

    fn fixture(path: &Path) -> Coordinator<Source, nacre_exam::Fixture> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let objects = fixture_genesis_objects(&root).unwrap();
        let object = |kind, summary| {
            let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
            objects.get(kind, &id).unwrap().wire()
        };
        let table = ParameterTable::private_tiny();
        let bundle = GenesisBundle::build(
            nacre_codec::Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            1_800_000_000_000,
            nacre_model::Profile::NacreTiny,
            &live_documents(&root).unwrap(),
            &table,
            PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap(),
        )
        .unwrap();
        Coordinator::fixture(path, &bundle.genesis, &table, Source, vec![]).unwrap()
    }

    #[test]
    fn activity_covers_empty_blocks_and_refuses_a_short_read_budget() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let mut node = fixture(&dir.0);
        let genesis = node.tip().release.block_id;
        let first = node
            .stage(payment(&node, genesis, [1; 32], &[]).unwrap())
            .unwrap();
        let second = node
            .stage(payment(&node, first, [1; 32], &[]).unwrap())
            .unwrap();
        node.follow([]).unwrap();
        let pin = node.read(Select::Head).unwrap();
        assert!(matches!(
            pin.edit_activity(0, &mut 1),
            Err(Failure::RateLimited)
        ));
        let page = pin.edit_activity(0, &mut 16).unwrap();
        assert_eq!(page.after.block_id, genesis);
        assert_eq!(page.head.block_id, second);
        assert_eq!(page.accepted, 0);
        assert!(page.live.is_empty());
        assert_eq!(
            page.blocks
                .iter()
                .map(|block| (block.parent, block.at.block_id))
                .collect::<Vec<_>>(),
            [(genesis, first), (first, second)]
        );
        assert!(page.blocks.iter().all(|block| block.edits.is_empty()));
        assert_eq!(
            pin.carried_training_registration(1, 2, [42; 32], &mut 4096)
                .unwrap(),
            None
        );
        assert!(matches!(
            pin.carried_training_registration(1, 2, [42; 32], &mut 0),
            Err(Failure::RateLimited)
        ));
        assert!(matches!(
            pin.edit_activity(3, &mut 16),
            Err(Failure::NotFound)
        ));
        drop(node);
        let node = fixture(&dir.0);
        let pin = node.read(Select::Head).unwrap();
        assert_eq!(
            pin.edit_activity(1, &mut 16).unwrap().blocks[0].at.block_id,
            second
        );
    }

    #[test]
    fn parent_status_reads_no_blocks_in_registration_history() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let mut node = fixture(&dir.0);
        let mut tip = node.tip().release.block_id;
        for _ in 0..256 {
            tip = node
                .stage(payment(&node, tip, [1; 32], &[]).unwrap())
                .unwrap();
        }
        node.follow([]).unwrap();

        let commit = [42; 32];
        let pin = node.read(Select::Head).unwrap();
        BLOCK_READS.set(0);
        // The former lookup had to inspect every block for an absent ID.
        assert!((1..=pin.at().height).rev().all(|height| {
            pin.entry_at(height)
                .unwrap()
                .state
                .registered
                .iter()
                .all(|record| record.id != commit)
        }));
        let before = BLOCK_READS.replace(0);
        assert!(matches!(
            node.parent_status(commit, None),
            Err(Failure::NotFound)
        ));
        let after = BLOCK_READS.get();
        assert_eq!((before, after), (256, 0));
        println!("registration lookup block reads: {before} before, {after} after");

        node.registration_index.tip = [42; 32];
        node.follow([]).unwrap();
        assert_eq!(node.registration_index.tip(), tip);
        drop(node);
        let node = fixture(&dir.0);
        assert_eq!(node.registration_index.tip(), tip);
        assert!(matches!(
            node.parent_status(commit, None),
            Err(Failure::NotFound)
        ));
    }

    #[test]
    fn account_pages_meter_only_requested_rows() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let mut node = fixture(&dir.0);
        let input = payment(&node, node.tip().release.block_id, [1; 32], &[]).unwrap();
        let first = node.stage(input).unwrap();
        node.follow([]).unwrap();
        let at = node.tip().release;
        let deadline = node.read(Select::Head).unwrap().trial(1).unwrap();
        let author = [3; 32];
        let payer = [4; 32];
        let synthetic_rows = 32_768_u64;
        let rows = (0..synthetic_rows)
            .map(|number| {
                let mut id = [1; 32];
                id[..8].copy_from_slice(&number.to_le_bytes());
                Record {
                    at,
                    deadline,
                    registration: Registration {
                        id,
                        core_id: [5; 32],
                        author,
                        payer,
                        hidden: [0; 32],
                        expected: None,
                        start: 1,
                        landing: deadline.heights.b,
                        height: 1,
                        fee: 237,
                        uses: 2,
                    },
                }
            })
            .collect();
        node.registration_index.attach(CheckedRegistrations {
            at,
            transition: false,
            rows,
        });

        let pin = node.read(Select::Head).unwrap();
        let offset = synthetic_rows - 4;
        for allowance in [4, 5, 6] {
            REGISTRATION_READS.set(0);
            let mut remaining = allowance;
            let page = pin.account_registrations(payer, offset, 4, &mut remaining);
            if allowance < 5 {
                assert!(matches!(page, Err(Failure::RateLimited)));
                assert_eq!(REGISTRATION_READS.get(), 0);
            } else {
                let rows = page.unwrap();
                assert_eq!(REGISTRATION_READS.get(), 4);
                assert_eq!(remaining, allowance - 5);
                for (i, row) in rows.iter().enumerate() {
                    let reg = row.registration;
                    assert_eq!(reg.id[..8], (offset + i as u64).to_le_bytes());
                    assert_eq!(
                        (reg.author, reg.payer, reg.fee, reg.height),
                        (author, payer, 237, 1)
                    );
                    assert_eq!(row.deadline.anchor, deadline.anchor);
                    assert_eq!(row.attempt, TrainingResult::Live);
                    assert_eq!(row.registered_at.block_id, first);
                }
                let id = rows[0].registration.id;
                assert_eq!(
                    pin.registration(id, &mut 1).unwrap().registration,
                    rows[0].registration
                );
                assert!(matches!(
                    pin.registration(rows[0].registration.core_id, &mut 1),
                    Err(Failure::NotFound)
                ));
            }
        }
        let mut remaining = 4;
        for i in 0..2 {
            assert_eq!(
                pin.account_registrations(author, i, 1, &mut remaining)
                    .unwrap()
                    .len(),
                1
            );
        }
        assert_eq!(remaining, 0);
        assert!(matches!(
            pin.account_registrations(author, 2, 1, &mut remaining),
            Err(Failure::RateLimited)
        ));
        assert!(
            pin.account_registrations(author, synthetic_rows, 1, &mut 1)
                .unwrap()
                .is_empty()
        );
        for overflow in [synthetic_rows + 1, u64::MAX] {
            assert!(matches!(
                pin.account_registrations(author, overflow, 1, &mut 1),
                Err(Failure::StaleCursor)
            ));
        }
        assert!(
            node.read(Select::Height(0))
                .unwrap()
                .account_registrations(author, 0, 4, &mut 1)
                .unwrap()
                .is_empty()
        );
    }
}
