//! Shared transport reservations. Dropping the last owner releases once.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use nacre_codec::Hash;

pub(crate) const PEER_PENDING_BYTES: u64 = 33_554_432;

pub const PART_SAMPLES: u64 = 16;
pub const PART_SAMPLE_BYTES: u64 = 1_050_680;
pub const COMPARISON_SAMPLE_BYTES: u64 = 4_194_304;
pub const SAMPLE_RESPONSE_BYTES: u64 = PART_SAMPLES * PART_SAMPLE_BYTES + COMPARISON_SAMPLE_BYTES;

/// Byte meter for a single partial attempt. The caller admits the announced
/// size before starting bulk transfer and charges each exact response once.
pub struct SampleQuota {
    total: u64,
    comparison: u64,
    comparison_limit: u64,
    parts: u64,
}

impl SampleQuota {
    pub fn new(comparison_limit: u64) -> Self {
        Self {
            total: 0,
            comparison: 0,
            comparison_limit: comparison_limit.min(COMPARISON_SAMPLE_BYTES),
            parts: 0,
        }
    }

    pub fn remaining(&self, kind: u8) -> u64 {
        let allowance = match kind {
            71 if self.parts < PART_SAMPLES => PART_SAMPLE_BYTES,
            72 => self.comparison_limit - self.comparison,
            _ => 0,
        };
        allowance.min(SAMPLE_RESPONSE_BYTES - self.total)
    }

    pub fn charge(&mut self, kind: u8, bytes: u64) -> bool {
        if bytes == 0 || bytes > self.remaining(kind) {
            return false;
        }
        self.total += bytes;
        match kind {
            71 => self.parts += 1,
            72 => self.comparison += bytes,
            _ => unreachable!("unrecognized sample kind has no allowance"),
        }
        true
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn comparison(&self) -> u64 {
        self.comparison
    }
}

#[derive(Default)]
struct Usage {
    total: u64,
    peers: BTreeMap<Hash, u64>,
}

pub(crate) struct PendingBudget {
    limit: u64,
    used: Mutex<Usage>,
}

impl PendingBudget {
    pub(crate) fn new(limit: u64) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: Mutex::default(),
        })
    }

    pub(crate) fn reserve(
        self: &Arc<Self>,
        peer: Hash,
        bytes: u64,
        priority: bool,
    ) -> Option<Arc<Reservation>> {
        let mut used = self.used.lock().expect("pending quota lock poisoned");
        let peer_bytes = used.peers.get(&peer).copied().unwrap_or(0);
        let reserve = if priority {
            0
        } else {
            (4 * crate::transfer::PART_BYTES) as u64
        };
        let peer_limit = PEER_PENDING_BYTES - reserve;
        let global_limit = self.limit - reserve.min(self.limit / 4);
        if bytes > peer_limit.saturating_sub(peer_bytes)
            || bytes > global_limit.saturating_sub(used.total)
        {
            return None;
        }
        if bytes != 0 {
            used.total += bytes;
            used.peers.insert(peer, peer_bytes + bytes);
        }
        Some(Arc::new(Reservation {
            budget: Arc::clone(self),
            peer,
            bytes,
        }))
    }
}

pub(crate) struct Reservation {
    budget: Arc<PendingBudget>,
    peer: Hash,
    bytes: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let mut used = self
            .budget
            .used
            .lock()
            .expect("pending quota lock poisoned");
        used.total -= self.bytes;
        let peer_bytes = used.peers.get_mut(&self.peer).expect("reserved peer");
        *peer_bytes -= self.bytes;
        if *peer_bytes == 0 {
            used.peers.remove(&self.peer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Part, transfer::PART_BYTES};

    #[test]
    fn pending_budget_bounds_and_priority_promotion() {
        let part = PART_BYTES as u64;
        let peer = [7; 32];
        let other = [8; 32];
        let ordinary = PEER_PENDING_BYTES - 4 * part;
        for (limit, priority) in [(ordinary, false), (PEER_PENDING_BYTES, true)] {
            for count in [limit - 1, limit, limit + 1] {
                let quota = PendingBudget::new(2 * PEER_PENDING_BYTES);
                let lease = quota.reserve(peer, count, priority);
                let expected = count <= limit;
                let observed = lease.is_some();
                println!(
                    "peer {count} bytes, priority {priority}: expected {expected}, observed {observed}"
                );
                assert_eq!(observed, expected);
                drop(lease);
                assert!(quota.reserve(peer, limit, priority).is_some());
            }
        }

        let quota = PendingBudget::new(2 * PEER_PENDING_BYTES);
        let ordinary_lease = quota.reserve(peer, ordinary, false).unwrap();
        for count in [4 * part - 1, 4 * part, 4 * part + 1] {
            assert!(quota.reserve(peer, 1, false).is_none());
            let observed = quota.reserve(peer, count, true).is_some();
            let expected = count <= 4 * part;
            println!("priority reserve {count} bytes: expected {expected}, observed {observed}");
            assert_eq!(observed, expected);
        }
        drop(ordinary_lease);
        assert!(quota.reserve(peer, PEER_PENDING_BYTES, true).is_some());

        for (capacity, cap) in [
            (16 * part - 1, 12 * part),
            (16 * part, 12 * part),
            (16 * part + 1, 12 * part + 1),
        ] {
            let quota = PendingBudget::new(capacity);
            let lease = quota.reserve(peer, cap - part, false).unwrap();
            for priority in [false, true] {
                let remaining = if priority { capacity } else { cap } - (cap - part);
                for count in [remaining - 1, remaining, remaining + 1] {
                    let observed = quota.reserve(other, count, priority).is_some();
                    let expected = count <= remaining;
                    println!(
                        "global supply {capacity} bytes, additional {count} bytes, priority {priority}: expected {expected}, observed {observed}"
                    );
                    assert_eq!(observed, expected);
                }
            }
            drop(lease);
            assert!(quota.reserve(other, cap, false).is_some());
        }
        for capacity in [0u64, 1] {
            let quota = PendingBudget::new(capacity);
            let empty = quota.reserve(peer, 0, true).unwrap();
            let full = quota.reserve(peer, 1, true);
            let expected = capacity == 1;
            println!(
                "global supply {capacity} bytes, demand 1 byte: expected {expected}, observed {}",
                full.is_some()
            );
            assert_eq!(full.is_some(), expected);
            drop(full);
            drop(empty);
        }
    }

    #[test]
    fn pending_bytes_follow_the_part_across_clones_and_release_once() {
        let quota = PendingBudget::new(PEER_PENDING_BYTES + 1);
        let peer = [7; 32];
        let other = [8; 32];
        let reservations: Vec<_> = (0..31)
            .map(|_| quota.reserve(peer, PART_BYTES as u64, true).unwrap())
            .collect();
        let lease = quota.reserve(peer, PART_BYTES as u64, true).unwrap();
        let mut part = Part::new(vec![1]).unwrap();
        part.reserve(lease);
        assert!(quota.reserve(peer, 1, true).is_none());
        assert!(quota.reserve(other, 2, true).is_none());
        let next_queue = part.clone();
        drop(part);
        assert!(quota.reserve(peer, 1, true).is_none());
        drop(next_queue);
        assert!(quota.reserve(peer, PART_BYTES as u64, true).is_some());
        drop(reservations);
        assert!(quota.reserve(peer, PEER_PENDING_BYTES, true).is_some());
    }
}
