//! An operator selects a complete history before syncing even its common prefix.
use super::*;
use nacre_codec::{Encode, Hash, HashContext, h};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rejection {
    pub activation: u64,
    pub parent: Hash,
    pub proposal: Hash,
    pub artifact: Option<Hash>,
    pub digest: Hash,
}

impl Rejection {
    fn fork(&self) -> u32 {
        u32::from_le_bytes(self.digest[..4].try_into().expect("wire fork"))
    }
}

impl BlockHistory {
    /// Identify the complete selected split configuration, including choices
    /// whose activation is still ahead of the checked tip.
    pub(crate) fn split_id(&self) -> Hash {
        let mut bytes = b"nacre branch snapshot splits v1".to_vec();
        for split in self.splits.iter() {
            split.activation.encode(&mut bytes);
            split.parent.encode(&mut bytes);
            split.proposal.encode(&mut bytes);
            split.artifact.encode(&mut bytes);
            split.digest.encode(&mut bytes);
        }
        h(HashContext::ForkId, &bytes)
    }

    pub fn with_rejections(mut self, choices: Vec<Rejection>) -> Result<Self, Error> {
        if self.height() != 0 {
            return Err(Error::InvalidValue("late split selection"));
        }
        let (mut prior, mut old) = (0u64, 0u32);
        let mut used = BTreeSet::from([0u32]);
        for split in &choices {
            if split.activation <= prior
                || split.activation == 1 && split.parent != self.genesis_id()
            {
                return Err(Error::InvalidValue("split ancestry"));
            }
            let mut prefix = vec![1, 0];
            self.network().encode(&mut prefix);
            old.encode(&mut prefix);
            split.activation.encode(&mut prefix);
            split.proposal.encode(&mut prefix);
            let digest = (0..=u32::MAX).find_map(|counter| {
                let mut wire = prefix.clone();
                counter.encode(&mut wire);
                let d = h(HashContext::ForkId, &wire);
                (!used.contains(&u32::from_le_bytes(d[..4].try_into().expect("wire fork"))))
                    .then_some(d)
            });
            if digest != Some(split.digest) {
                return Err(Error::InvalidValue("split digest"));
            }
            old = split.fork();
            used.insert(old);
            prior = split.activation;
        }
        self.splits = choices.into();
        Ok(self)
    }

    pub fn fork_at(&self, height: u64) -> u32 {
        self.split_at(height).map_or(0, Rejection::fork)
    }

    pub(crate) fn split_at(&self, height: u64) -> Option<&Rejection> {
        let after = self.splits.partition_point(|split| {
            #[cfg(test)]
            FORK_COMPARISONS.set(FORK_COMPARISONS.get() + 1);
            split.activation <= height
        });
        self.splits[..after].last()
    }

    pub fn rejection_at(&self, height: u64) -> Option<&Rejection> {
        self.splits
            .binary_search_by_key(&height, |split| {
                #[cfg(test)]
                REJECTION_COMPARISONS.set(REJECTION_COMPARISONS.get() + 1);
                split.activation
            })
            .ok()
            .map(|index| &self.splits[index])
    }
}

impl BlockHistory {
    pub(crate) fn check_split(&self, height: u64, parent: Hash, id: Hash) -> Result<(), Error> {
        if self
            .rejection_at(height)
            .is_some_and(|s| s.parent != parent)
            || height
                .checked_add(1)
                .and_then(|h| self.rejection_at(h))
                .is_some_and(|s| s.parent != id)
        {
            return Err(Error::InvalidValue("split ancestry"));
        }
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static FORK_COMPARISONS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    static REJECTION_COMPARISONS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejection_lookup_matches_only_activation_and_is_logarithmic() {
        let parameters = OrderParameters::private_tiny();
        let genesis = nacre_rules::Genesis {
            network: nacre_codec::Network::Devnet,
            time_ms: 0,
            zero_model: [0; 32],
            initial_state: [0; 32],
            rules: [0; 32],
            parameters: parameters.hash(),
            reward_table: [0; 32],
            pool: [0; 32],
            guards: [0; 32],
            tokenizer: [0; 32],
        };
        let mut order = BlockHistory::new(&genesis, &parameters).unwrap();
        for count in [0_u32, 1, 2, 15, 16, 17, 127, 128, 129] {
            order.splits = (0..count)
                .map(|index| {
                    let mut digest = [0; 32];
                    digest[..4].copy_from_slice(&(index + 1).to_le_bytes());
                    Rejection {
                        activation: 3 + u64::from(index) * 2,
                        parent: [0; 32],
                        proposal: [0; 32],
                        artifact: None,
                        digest,
                    }
                })
                .collect();
            let bound = count.checked_ilog2().map_or(0, |log| log as usize + 2);
            for height in (0..=u64::from(count) * 2 + 3).chain([u64::MAX]) {
                let expected = order.splits.iter().find(|split| split.activation == height);
                REJECTION_COMPARISONS.set(0);
                assert_eq!(order.rejection_at(height), expected, "{count} at {height}");
                let comparisons = REJECTION_COMPARISONS.get();
                assert!(comparisons <= bound, "{count} at {height}: {comparisons}");
                assert_eq!(comparisons == 0, count == 0);

                let predecessor = order
                    .splits
                    .iter()
                    .rfind(|split| split.activation <= height);
                assert_eq!(
                    order.fork_at(height),
                    predecessor.map_or(0, Rejection::fork)
                );
            }
        }
    }
}
