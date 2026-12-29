//! The direct 05 Pool and Suites preimages required by the rule commitment.
//!
//! The exam catalog owner must additionally verify the complete reachable
//! catalog, publication, provenance and policy semantics before use.

use std::collections::BTreeSet;

use nacre_codec::{Decode, Error, Hash, HashContext, Hasher, List, Reader, VarU64, h};

use crate::require_version;

use crate::outcome::{MAX_POOL_BYTES, Registry};
use nacre_codec::exam::QUOTAS;

const MAX_FAMILIES: u32 = 4_194_304;
const MAX_SHARDS: usize = 1024;
const SHARD_ENTRIES: u32 = 1024;

/// The checked direct roots for the pinned tokenizer. Pool 3 additionally
/// authenticates the registry against the supplied Rules roster.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolCommitments {
    pool: Hash,
    guards: Hash,
    policy: u16,
    stored_pool: Hash,
}

impl PoolCommitments {
    pub fn from_raw(pool: &[u8], suites: &[u8]) -> Result<Self, Error> {
        Self::read(pool, suites, None)
    }

    pub fn from_policy1_raw(
        pool: &[u8],
        suites: &[u8],
        registry: &Registry,
    ) -> Result<Self, Error> {
        Self::read(pool, suites, Some(registry))
    }

    fn read(pool: &[u8], suites: &[u8], registry: Option<&Registry>) -> Result<Self, Error> {
        let policy = if registry.is_some() {
            1
        } else if pool.starts_with(&4u16.to_le_bytes()) {
            2
        } else {
            0
        };
        let mut pool_reader = bounded(pool)?;
        let mut suites_reader = bounded(suites)?;
        require_version(&mut pool_reader, 2 + policy)?;
        // Both model profiles use tokenizer profile 0.
        if u8::decode(&mut pool_reader)? != 0 || u16::decode(&mut pool_reader)? != policy {
            return Err(Error::InvalidValue("unsupported Pool tokenizer or policy"));
        }
        require_version(&mut suites_reader, 2)?;
        let mut shards = BTreeSet::new();
        let loss_count = read_buckets(&mut pool_reader, 0, 7, &mut shards)?;
        let suite_count = read_buckets(&mut suites_reader, 7, 25, &mut shards)?;
        if loss_count
            .checked_add(suite_count)
            .ok_or(Error::LengthOverflow)?
            > MAX_FAMILIES
        {
            return Err(Error::InvalidValue("Pool family count"));
        }
        let guards = h(HashContext::ExamSuites, suites);
        if Hash::decode(&mut pool_reader)? != guards {
            return Err(Error::InvalidValue("Pool suites commitment"));
        }
        let pool_id = h(HashContext::ExamPool, pool);
        let end = pool.len() - pool_reader.remaining();
        if let Some(registry) = registry {
            Registry::decode_extension(pool_reader.remaining_bytes(), registry)?;
            pool_reader.take(pool_reader.remaining())?;
        } else if policy == 2 {
            nacre_codec::exam::decode_safety_selector(&mut pool_reader)?;
        }
        let stored_pool = if policy != 0 {
            let mut stored = Hasher::new(HashContext::ExamPool);
            stored.update(&[2, 0, 0, 0, 0]); // Pool 2, tokenizer 0, policy 0
            stored.update(&pool[5..end]);
            stored.finalize()
        } else {
            pool_id
        };
        if pool_reader.remaining() != 0 || suites_reader.remaining() != 0 {
            return Err(Error::InvalidValue("trailing Pool or Suites bytes"));
        }
        Ok(Self {
            pool: pool_id,
            guards,
            policy,
            stored_pool,
        })
    }

    /// Require the exact policy-0 loss buckets and Suites on first enablement.
    pub fn check_outcome_enablement(&self, next: &Self) -> Result<(), Error> {
        if (self.policy, next.policy) != (0, 1) || self.stored_pool != next.stored_pool {
            return Err(Error::InvalidValue(
                "enablement Pool loss buckets or Suites",
            ));
        }
        Ok(())
    }

    /// Pool 2 identity of the same stored membership and Suites.
    pub fn stored_pool(&self) -> Hash {
        self.stored_pool
    }

    pub fn pool(&self) -> Hash {
        self.pool
    }

    pub fn policy(&self) -> u16 {
        self.policy
    }

    pub fn guards(&self) -> Hash {
        self.guards
    }
}

fn bounded(raw: &[u8]) -> Result<Reader<'_>, Error> {
    if raw.len() > MAX_POOL_BYTES {
        return Err(Error::LengthLimit {
            length: raw.len() as u64,
            max: MAX_POOL_BYTES,
        });
    }
    Ok(Reader::new(raw))
}

fn read_buckets(
    reader: &mut Reader<'_>,
    start: usize,
    end: usize,
    seen: &mut BTreeSet<Hash>,
) -> Result<u32, Error> {
    if VarU64::decode(reader)?.0 != (end - start) as u64 {
        return Err(Error::InvalidValue("Pool bucket count"));
    }
    let mut total = 0u32;
    for (kind, &quota) in QUOTAS.iter().enumerate().take(end).skip(start) {
        if usize::from(u8::decode(reader)?) != kind {
            return Err(Error::InvalidValue("Pool bucket order"));
        }
        let count = u32::decode(reader)?;
        if !(quota..=1_048_576).contains(&count) {
            return Err(Error::InvalidValue("Pool bucket family count"));
        }
        let shards = List::<Hash, MAX_SHARDS>::decode(reader)?;
        if shards.as_slice().len() != count.div_ceil(SHARD_ENTRIES) as usize
            || shards.as_slice().iter().any(|id| !seen.insert(*id))
        {
            return Err(Error::InvalidValue("Pool shard sequence"));
        }
        total = total.checked_add(count).ok_or(Error::LengthOverflow)?;
    }
    Ok(total)
}

#[cfg(test)]
#[test]
fn safety_pool_binds_the_original_membership() {
    let stored = include_bytes!("../tests/fixtures/pool.nbe");
    let suites = include_bytes!("../tests/fixtures/suites.nbe");
    let original = PoolCommitments::from_raw(stored, suites).unwrap();
    let mut safety = vec![4, 0, 0, 2, 0];
    safety.extend_from_slice(&stored[5..]);
    nacre_codec::exam::encode_safety_selector(&mut safety);
    let checked = PoolCommitments::from_raw(&safety, suites).unwrap();
    assert_eq!(checked.policy(), 2);
    assert_eq!(checked.stored_pool(), original.pool());
    assert_eq!(checked.guards(), original.guards());
    assert_eq!(checked.pool(), h(HashContext::ExamPool, &safety));
    let quota = safety.len() - 1;
    safety[quota] = 9;
    assert!(PoolCommitments::from_raw(&safety, suites).is_err());
}
