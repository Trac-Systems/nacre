//! The direct 05 Pool and Suites preimages required by the rule commitment.
//!
//! The exam catalog owner must additionally verify the complete reachable
//! catalog, publication, provenance and policy semantics before use.

use std::collections::BTreeSet;

use nacre_codec::{Decode, Error, Hash, HashContext, Hasher, List, Reader, VarU64, h};

use crate::require_version;

use crate::outcome::{MAX_POOL_BYTES, Registry};
use nacre_codec::exam::{is_safety_policy, quotas};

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
        Self::read(pool, suites, None, None)
    }

    /// The stored Pool 2 of a catalog built for `policy`: policy 0 on the
    /// wire, buckets checked against that policy's quotas. Under policy 3
    /// this stored form has empty quota-0 buckets and becomes a network
    /// Pool only in its Pool 4 founding form.
    pub fn from_stored_raw(pool: &[u8], suites: &[u8], policy: u16) -> Result<Self, Error> {
        Self::read(pool, suites, None, Some(policy))
    }

    pub fn from_policy1_raw(
        pool: &[u8],
        suites: &[u8],
        registry: &Registry,
    ) -> Result<Self, Error> {
        Self::read(pool, suites, Some(registry), None)
    }

    fn read(
        pool: &[u8],
        suites: &[u8],
        registry: Option<&Registry>,
        stored: Option<u16>,
    ) -> Result<Self, Error> {
        // Pool 2 has policy 0, Pool 3 policy 1 and Pool 4 a safety policy:
        // 2, or 3 for the text founding base.
        let version = if registry.is_some() {
            3
        } else if stored.is_some() {
            2
        } else if pool.starts_with(&4u16.to_le_bytes()) {
            4
        } else {
            2
        };
        let mut pool_reader = bounded(pool)?;
        let mut suites_reader = bounded(suites)?;
        require_version(&mut pool_reader, version)?;
        // Both model profiles use tokenizer profile 0.
        let tokenizer = u8::decode(&mut pool_reader)?;
        let policy = u16::decode(&mut pool_reader)?;
        let selector = match version {
            2 => policy == 0,
            3 => policy == 1,
            _ => is_safety_policy(policy),
        };
        if tokenizer != 0 || !selector {
            return Err(Error::InvalidValue("unsupported Pool tokenizer or policy"));
        }
        require_version(&mut suites_reader, 2)?;
        let mut shards = BTreeSet::new();
        let quotas = quotas(stored.unwrap_or(policy));
        let loss_count = read_buckets(&mut pool_reader, 0, 7, quotas, &mut shards)?;
        let suite_count = read_buckets(&mut suites_reader, 7, 25, quotas, &mut shards)?;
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
        } else if is_safety_policy(policy) {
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

/// A bucket holds at least its policy quota; a quota-0 bucket is empty.
fn read_buckets(
    reader: &mut Reader<'_>,
    start: usize,
    end: usize,
    quotas: &[u32; 25],
    seen: &mut BTreeSet<Hash>,
) -> Result<u32, Error> {
    if VarU64::decode(reader)?.0 != (end - start) as u64 {
        return Err(Error::InvalidValue("Pool bucket count"));
    }
    let mut total = 0u32;
    for (kind, &quota) in quotas.iter().enumerate().take(end).skip(start) {
        if usize::from(u8::decode(reader)?) != kind {
            return Err(Error::InvalidValue("Pool bucket order"));
        }
        let count = u32::decode(reader)?;
        let valid = if quota == 0 {
            count == 0
        } else {
            (quota..=1_048_576).contains(&count)
        };
        if !valid {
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
    // The same membership under policy 3 has a nonempty kind 5 bucket.
    safety[quota] = 8;
    safety[3] = 3;
    assert!(PoolCommitments::from_raw(&safety, suites).is_err());
}

#[cfg(test)]
#[test]
fn text_pool_reads_empty_buckets_under_its_quotas() {
    use nacre_codec::{Encode, exam::TEXT_QUOTAS};
    let bucket = |out: &mut Vec<u8>, kind: u8, count: u32, tag: u8| {
        kind.encode(out);
        count.encode(out);
        let shards: Vec<Hash> = (0..count.div_ceil(SHARD_ENTRIES))
            .map(|i| [tag, kind, i as u8, 1].repeat(8).try_into().unwrap())
            .collect();
        List::<Hash, MAX_SHARDS>::new(shards).unwrap().encode(out);
    };
    let suites_with = |count: u32| {
        let mut suites = Vec::new();
        2u16.encode(&mut suites);
        VarU64(18).encode(&mut suites);
        for kind in 7..25 {
            bucket(&mut suites, kind, if kind == 7 { count } else { 0 }, 2);
        }
        suites
    };
    let pool_with = |policy: u16, counts: [u32; 7], suites: &[u8]| {
        let mut pool = Vec::new();
        4u16.encode(&mut pool);
        0u8.encode(&mut pool);
        policy.encode(&mut pool);
        VarU64(7).encode(&mut pool);
        for (kind, &count) in counts.iter().enumerate() {
            bucket(&mut pool, kind as u8, count, 1);
        }
        h(HashContext::ExamSuites, suites).encode(&mut pool);
        nacre_codec::exam::encode_safety_selector(&mut pool);
        pool
    };
    let counts: [u32; 7] = TEXT_QUOTAS[..7].try_into().unwrap();
    let empty = suites_with(0);
    let pool = pool_with(3, counts, &empty);
    let checked = PoolCommitments::from_raw(&pool, &empty).unwrap();
    assert_eq!(checked.policy(), 3);
    assert_eq!(checked.guards(), h(HashContext::ExamSuites, &empty));
    // A nonempty quota-0 bucket, a short paid bucket and policy 2 over the
    // empty Suites are refused.
    let mut with_kind5 = counts;
    with_kind5[5] = 1;
    let mut short = counts;
    short[4] = 110;
    let one = suites_with(1);
    for (pool, suites) in [
        (pool_with(3, with_kind5, &empty), &empty),
        (pool_with(3, short, &empty), &empty),
        (pool_with(3, counts, &one), &one),
        (pool_with(2, counts, &empty), &empty),
        (pool_with(4, counts, &empty), &empty),
    ] {
        assert!(PoolCommitments::from_raw(&pool, suites).is_err());
    }
}
