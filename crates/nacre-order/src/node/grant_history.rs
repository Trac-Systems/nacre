use super::*;
use nacre_ledger::{MiningEffect, MiningGrantEntry};
use nacre_rules::grants::GrantExposure;
use std::ops::Bound::{Excluded, Included, Unbounded};

type Position = (u64, u64);

#[cfg(test)]
pub(super) mod test_counts {
    thread_local! {
        pub(in crate::node) static MATERIALIZED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
}

/// Continuation for one payout at one checked block on one publication revision.
/// The service layer can wrap it in its principal- and operation-scoped cursor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrantHistoryCursor {
    pub(super) payout: Hash,
    pub(super) block: Hash,
    pub(super) revision: u64,
    pub(super) height: u64,
    pub(super) sequence: u64,
}

impl GrantHistoryCursor {
    pub fn position(self) -> (u64, u64) {
        (self.height, self.sequence)
    }
}

nacre_codec::impl_nbe_struct!(GrantHistoryCursor {
    payout: Hash,
    block: Hash,
    revision: u64,
    height: u64,
    sequence: u64,
});

#[derive(Clone, Debug)]
pub struct GrantHistoryPage {
    pub at: Release,
    pub pinned: u64,
    pub items: Vec<GrantExposure>,
    pub next_cursor: Option<GrantHistoryCursor>,
}

/// Reconcile principal-changing effects against the checked leaf on both
/// sides of the height. Settlement emits effects only after successful
/// receipts, in transaction order, and checks each signed action and its
/// intermediate leaf. The closing State also checks score locks and due
/// returns, which move principal between free and locked without changing it.
pub(super) fn reconcile(
    parent: &Ledger,
    child: &Ledger,
    effects: &[MiningEffect],
    backed_producer: Option<Hash>,
) -> Result<()> {
    #[derive(PartialEq, Eq)]
    struct Principal {
        id: Hash,
        limit: u128,
        remaining: u128,
        epoch: u64,
        revoked: bool,
    }

    fn principal(ledger: &Ledger, payout: Hash) -> Result<Option<Principal>> {
        ledger
            .mining_grant(payout)
            .map_err(|_| Failure::Unverified)?
            .map(|leaf| {
                Ok(Principal {
                    id: leaf.id,
                    limit: leaf.limit,
                    remaining: leaf
                        .view(payout)
                        .remaining_loss()
                        .map_err(|_| Failure::Unverified)?,
                    epoch: leaf.epoch,
                    revoked: leaf.revoked,
                })
            })
            .transpose()
    }

    let mut owners = BTreeMap::new();
    if let Some(payout) = backed_producer {
        owners.insert(payout, (principal(parent, payout)?, false));
    }
    for &effect in effects {
        let payout = payout(effect);
        let (entry, opened_here) = match owners.entry(payout) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert((principal(parent, payout)?, false))
            }
        };
        match effect {
            MiningEffect::Opened {
                grant,
                limit,
                epoch,
                ..
            } if entry.is_none() && limit > 0 => {
                *opened_here = true;
                *entry = Some(Principal {
                    id: grant,
                    limit,
                    remaining: limit,
                    epoch,
                    revoked: false,
                });
            }
            MiningEffect::Revoked { grant, .. } => {
                entry
                    .as_mut()
                    .filter(|row| row.id == grant)
                    .ok_or(Failure::Unverified)?
                    .revoked = true;
            }
            MiningEffect::Closed {
                grant, returned, ..
            } if entry
                .as_ref()
                .is_some_and(|row| row.id == grant && row.remaining == returned) =>
            {
                *entry = None;
            }
            MiningEffect::Collected { grant, amount, .. } if !*opened_here && amount > 0 => {
                let row = entry
                    .as_mut()
                    .filter(|row| row.id == grant)
                    .ok_or(Failure::Unverified)?;
                row.remaining = row
                    .remaining
                    .checked_sub(amount)
                    .ok_or(Failure::Unverified)?;
            }
            _ => return Err(Failure::Unverified),
        }
    }
    for (payout, (expected, _)) in owners {
        if principal(child, payout)? != expected {
            return Err(Failure::Unverified);
        }
    }
    Ok(())
}

fn payout(effect: MiningEffect) -> Hash {
    match effect {
        MiningEffect::Opened { payout, .. }
        | MiningEffect::Revoked { payout, .. }
        | MiningEffect::Closed { payout, .. }
        | MiningEffect::Collected { payout, .. } => payout,
    }
}

#[derive(Default)]
pub(super) struct GrantHistory(BTreeMap<Hash, PayoutHistory>);

#[derive(Default)]
struct PayoutHistory {
    created: BTreeMap<Position, GrantRecord>,
    // Equal-height deletions are ordered by creation.
    closed: BTreeSet<(u64, Position)>,
}

struct GrantRecord {
    id: Hash,
    limit: u128,
    // These are cumulative loss checkpoints. No entry is needed for an
    // ordinary height, a revocation, or a move between free and locked.
    losses: BTreeMap<Position, u128>,
    closed: Option<(u64, u128)>,
}

impl GrantRecord {
    fn lost(&self, height: u64) -> u128 {
        self.losses
            .range(..=(height, u64::MAX))
            .next_back()
            .map_or(0, |(_, &lost)| lost)
    }

    fn exposure(&self, opened: u64, at: u64, pin: u64) -> GrantExposure {
        #[cfg(test)]
        test_counts::MATERIALIZED.set(test_counts::MATERIALIZED.get() + 1);
        let closed = self.closed.filter(|(height, _)| *height <= at);
        let first = opened.max(pin);
        // Checked remaining principal can only fall while the grant exists.
        // On the close height itself it is absent, even for a same-block open.
        let rollback_risk = if first < at && closed.is_none_or(|(height, _)| first < height) {
            self.limit - self.lost(first)
        } else {
            0
        };
        GrantExposure {
            id: self.id,
            limit: self.limit,
            lost: self.lost(at),
            closed: closed.map(|(height, _)| height),
            returned: closed.map_or(0, |(_, returned)| returned),
            pinned: closed.is_some_and(|(height, _)| height <= pin),
            rollback_risk,
        }
    }
}

impl GrantHistory {
    /// Apply checked effects only when publishing their branch. A replacement
    /// detaches in reverse order and attaches in transaction order.
    pub(super) fn attach(&mut self, height: u64, effects: &[MiningEffect]) {
        for (sequence, &effect) in effects.iter().enumerate() {
            let position = (height, sequence as u64);
            let owner = self.0.entry(payout(effect)).or_default();
            match effect {
                MiningEffect::Opened { grant, limit, .. } => {
                    owner.created.insert(
                        position,
                        GrantRecord {
                            id: grant,
                            limit,
                            losses: BTreeMap::new(),
                            closed: None,
                        },
                    );
                }
                MiningEffect::Closed { returned, .. } => {
                    let mut row = owner
                        .created
                        .last_entry()
                        .expect("checked close has a grant");
                    owner.closed.insert((height, *row.key()));
                    row.get_mut().closed = Some((height, returned));
                }
                MiningEffect::Collected { amount, .. } => {
                    let mut row = owner
                        .created
                        .last_entry()
                        .expect("checked collection has a grant");
                    let grant = row.get_mut();
                    grant.losses.insert(position, grant.lost(height) + amount);
                }
                MiningEffect::Revoked { .. } => {}
            }
        }
    }

    pub(super) fn detach(&mut self, height: u64, effects: &[MiningEffect]) {
        for (sequence, &effect) in effects.iter().enumerate().rev() {
            let payout = payout(effect);
            let owner = self.0.get_mut(&payout).expect("attached mining effects");
            let mut row = owner.created.last_entry().expect("attached grant");
            match effect {
                MiningEffect::Opened { .. } => {
                    row.remove();
                    if owner.created.is_empty() {
                        self.0.remove(&payout);
                    }
                }
                MiningEffect::Closed { .. } => {
                    owner.closed.remove(&(height, *row.key()));
                    row.get_mut().closed = None;
                }
                MiningEffect::Collected { .. } => {
                    row.get_mut().losses.remove(&(height, sequence as u64));
                }
                MiningEffect::Revoked { .. } => {}
            }
        }
    }

    pub(super) fn latest_closed(&self, payout: Hash, at: u64, pin: u64) -> Option<GrantExposure> {
        let owner = self.0.get(&payout)?;
        let &(_, position) = owner
            .closed
            .range(..=(at, (u64::MAX, u64::MAX)))
            .next_back()?;
        Some(owner.created[&position].exposure(position.0, at, pin))
    }

    fn latest(&self, payout: Hash, at: u64) -> Option<(&Position, &GrantRecord)> {
        self.0
            .get(&payout)?
            .created
            .range(..=(at, u64::MAX))
            .next_back()
    }

    pub(super) fn current_exposure(
        &self,
        payout: Hash,
        at: u64,
        pin: u64,
        current: Hash,
    ) -> Result<GrantExposure> {
        let ((height, _), row) = self.latest(payout, at).ok_or(Failure::Unverified)?;
        if row.id != current || row.closed.is_some_and(|(closed, _)| closed <= at) {
            return Err(Failure::Unverified);
        }
        Ok(row.exposure(*height, at, pin))
    }

    pub(super) fn check_current(
        &self,
        payout: Hash,
        at: u64,
        leaf: Option<&MiningGrantEntry>,
    ) -> Result<()> {
        let current = self
            .latest(payout, at)
            .map(|(_, row)| row)
            .filter(|row| row.closed.is_none_or(|(closed, _)| closed > at));
        match (current, leaf) {
            (None, None) => Ok(()),
            (Some(row), Some(leaf))
                if row.id == leaf.id
                    && row.limit == leaf.limit
                    && leaf.free.checked_add(leaf.locked) == Some(row.limit - row.lost(at)) =>
            {
                Ok(())
            }
            _ => Err(Failure::Unverified),
        }
    }

    pub(super) fn page(
        &self,
        payout: Hash,
        at: Release,
        pin: u64,
        revision: u64,
        limit: usize,
        cursor: Option<GrantHistoryCursor>,
    ) -> Result<GrantHistoryPage> {
        let mut page = GrantHistoryPage {
            at,
            pinned: pin,
            items: Vec::new(),
            next_cursor: None,
        };
        let owner = self.0.get(&payout);
        let lower = if let Some(cursor) = cursor {
            let position = (cursor.height, cursor.sequence);
            if cursor.payout != payout
                || cursor.block != at.block_id
                || cursor.height > at.point.height
                || owner.is_none_or(|owner| !owner.created.contains_key(&position))
            {
                return Err(Failure::StaleCursor);
            }
            Excluded(position)
        } else {
            Unbounded
        };
        if let Some(owner) = owner {
            let mut rows = owner
                .created
                .range((lower, Included((at.point.height, u64::MAX))));
            for (&(height, sequence), row) in rows.by_ref().take(limit) {
                page.items.push(row.exposure(height, at.point.height, pin));
                page.next_cursor = Some(GrantHistoryCursor {
                    payout,
                    block: at.block_id,
                    revision,
                    height,
                    sequence,
                });
            }
            if rows.next().is_none() {
                page.next_cursor = None;
            }
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_exposure_materializes_one_row_across_page_boundaries() {
        let payout = [1; 32];
        for count in [0_u8, 19, 20, 21, 41, 99, 100, 101] {
            let mut history = GrantHistory::default();
            for index in 1..=count {
                let height = u64::from(index) * 2;
                let grant = [index; 32];
                history.attach(
                    height,
                    &[MiningEffect::Opened {
                        payout,
                        grant,
                        limit: 2000,
                        epoch: 0,
                    }],
                );
                if index < count {
                    history.attach(
                        height + 1,
                        &[MiningEffect::Closed {
                            payout,
                            grant,
                            returned: 2000,
                        }],
                    );
                }
            }
            let opened = u64::from(count) * 2;
            let current = [count; 32];
            test_counts::MATERIALIZED.set(0);
            let result = history.current_exposure(payout, opened + 1, opened, current);
            if count == 0 {
                assert!(matches!(result, Err(Failure::Unverified)));
                assert_eq!(test_counts::MATERIALIZED.get(), 0);
            } else {
                let row = result.unwrap();
                assert_eq!(row.id, current);
                assert_eq!(row.rollback_risk, 2000);
                assert_eq!(row.closed, None);
                assert_eq!(test_counts::MATERIALIZED.get(), 1);
            }
        }
    }
}
