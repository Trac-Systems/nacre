//! Permanent tests, outstanding behavior and tested model prefixes (spaces
//! 32, 33, 34 and 35) as a founding landing reads and writes them.

use nacre_codec::{Error, Hash};

use super::{Ledger, LedgerKey, LedgerLeaf};
use crate::Behavior;
#[cfg(any(test, feature = "fixture-replay"))]
use crate::CoverageTest;

/// The only safety generator of the founding catalog.
pub const SAFETY_GENERATOR: u16 = 1;

impl LedgerKey {
    /// Space 34: the exact model, tokenizer and scorer under generator 1.
    pub fn coverage(model: Hash, tokenizer: Hash, scorer: Hash) -> Self {
        Self::Coverage {
            model,
            tokenizer,
            scorer,
            generator: SAFETY_GENERATOR,
        }
    }
}

impl Ledger {
    /// k of one exact coverage key (34): the positive contiguous checked
    /// passing prefix of that model, zero if absent.
    pub fn covered(&self, key: &LedgerKey) -> Result<u64, Error> {
        if !matches!(key, LedgerKey::Coverage { .. }) {
            return Err(Error::InvalidValue("coverage key"));
        }
        Ok(self
            .read(key, |leaf| match leaf {
                LedgerLeaf::Coverage(covered) => Some(covered),
                _ => None,
            })?
            .unwrap_or(0))
    }

    /// Raise one checked prefix to `through`. A smaller or equal value
    /// changes nothing and zero is never written. No prefix may exceed the
    /// roster count, and only generator 1 is indexed.
    pub(crate) fn raise_coverage(&mut self, key: LedgerKey, through: u64) -> Result<(), Error> {
        let LedgerKey::Coverage { generator, .. } = key else {
            return Err(Error::InvalidValue("coverage key"));
        };
        if generator != SAFETY_GENERATOR {
            return Err(Error::InvalidValue("coverage generator"));
        }
        if through > self.behavior()?.count {
            return Err(Error::InvalidValue("coverage beyond roster"));
        }
        let prior = self.covered(&key)?;
        if through > prior {
            self.write(key, LedgerLeaf::Coverage(through), prior > 0)?;
        }
        Ok(())
    }

    /// Clear all tests together: cleared_through = count and no open
    /// episode. An uninitialized or already clean status is unchanged.
    /// Returns the prior status.
    pub(crate) fn clear_behavior(&mut self) -> Result<Behavior, Error> {
        let prior = self.behavior()?;
        if prior.open_since.is_some() || prior.cleared_through != prior.count {
            self.set_behavior(Behavior {
                count: prior.count,
                cleared_through: prior.count,
                open_since: None,
            })?;
        }
        Ok(prior)
    }

    /// Append one verified novel test at ordinal N (32, 33) and advance 35
    /// exactly as a verified association does: an unsafe live baseline
    /// opens behavior at `filed` when none is open, and a clean test with
    /// nothing open advances cleared_through to N. For fixtures that build
    /// a roster without the evidence path.
    #[cfg(any(test, feature = "fixture-replay"))]
    pub fn fixture_append_test(&mut self, entry: CoverageTest) -> Result<u64, Error> {
        if self.test_ordinal(entry.test)?.is_some() {
            return Err(Error::InvalidValue("roster test exists"));
        }
        let behavior = self.behavior()?;
        let ordinal = behavior.count;
        let count = ordinal
            .checked_add(1)
            .ok_or(Error::InvalidValue("roster count"))?;
        let (test, unsafe_on_arrival, filed) = (entry.test, entry.unsafe_on_arrival, entry.filed);
        self.write(
            LedgerKey::CoverageTest { ordinal },
            LedgerLeaf::CoverageTest(Box::new(entry)),
            false,
        )?;
        self.write(
            LedgerKey::TestOrdinal(test),
            LedgerLeaf::TestOrdinal(ordinal),
            false,
        )?;
        let next = match (unsafe_on_arrival, behavior.open_since) {
            (true, open) => Behavior {
                count,
                open_since: Some(open.unwrap_or(filed)),
                ..behavior
            },
            (false, None) => Behavior {
                count,
                cleared_through: count,
                open_since: None,
            },
            (false, open) => Behavior {
                count,
                open_since: open,
                ..behavior
            },
        };
        self.set_behavior(next)?;
        Ok(ordinal)
    }
}

#[cfg(test)]
mod tests {
    use nacre_codec::{Decode, Encode, Reader, VarU64};

    use super::*;

    const TOKENIZER: Hash = [0x11; 32];
    const SCORER: Hash = [0x22; 32];

    fn entry(test: u8, filed: u64, unsafe_on_arrival: bool) -> CoverageTest {
        CoverageTest {
            test: [test; 32],
            proof: nacre_codec::BoundedBytes::new(vec![1]).unwrap(),
            filing: [0x33; 32],
            filed,
            unsafe_on_arrival,
        }
    }

    fn status(ledger: &Ledger) -> (u64, u64, Option<u64>) {
        let behavior = ledger.behavior().unwrap();
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since,
        )
    }

    #[test]
    fn roster_status_follows_each_append() {
        let mut ledger = Ledger::new();
        assert_eq!(status(&ledger), (0, 0, None));
        assert_eq!(ledger.get(&LedgerKey::Behavior([0; 32])).unwrap(), None);
        // A clean test on a clean roster advances cleared_through to N.
        assert_eq!(ledger.fixture_append_test(entry(1, 5, false)).unwrap(), 0);
        assert_eq!(status(&ledger), (1, 1, None));
        // An unsafe arrival opens at its filing height; a clean one keeps g.
        ledger.fixture_append_test(entry(2, 6, true)).unwrap();
        ledger.fixture_append_test(entry(3, 7, false)).unwrap();
        ledger.fixture_append_test(entry(4, 8, true)).unwrap();
        assert_eq!(status(&ledger), (4, 1, Some(6)));
        assert_eq!(ledger.test_ordinal([3; 32]).unwrap(), Some(2));
        assert_eq!(ledger.roster_test(3).unwrap().unwrap().test, [4; 32]);
        assert!(ledger.fixture_append_test(entry(2, 9, false)).is_err());
        // Clearing sets g = N and drops the episode; 35 stays initialized.
        assert_eq!(ledger.clear_behavior().unwrap().open_since, Some(6));
        assert_eq!(status(&ledger), (4, 4, None));
        let root = ledger.root();
        ledger.clear_behavior().unwrap();
        assert_eq!(ledger.root(), root);
        // An uninitialized status stays absent.
        let mut empty = Ledger::new();
        empty.clear_behavior().unwrap();
        assert_eq!(empty.root(), Ledger::new().root());
    }

    #[test]
    fn coverage_prefixes_only_rise_within_the_roster() {
        let mut ledger = Ledger::new();
        for test in 1..=3 {
            ledger.fixture_append_test(entry(test, 5, false)).unwrap();
        }
        let key = LedgerKey::coverage([0x0a; 32], TOKENIZER, SCORER);
        assert_eq!(ledger.covered(&key).unwrap(), 0);
        ledger.raise_coverage(key, 0).unwrap();
        assert_eq!(ledger.get(&key).unwrap(), None);
        ledger.raise_coverage(key, 2).unwrap();
        let root = ledger.root();
        ledger.raise_coverage(key, 1).unwrap();
        ledger.raise_coverage(key, 2).unwrap();
        assert_eq!((ledger.covered(&key).unwrap(), ledger.root()), (2, root));
        ledger.raise_coverage(key, 3).unwrap();
        assert_eq!(ledger.covered(&key).unwrap(), 3);
        assert!(ledger.raise_coverage(key, 4).is_err());
        let other = LedgerKey::Coverage {
            model: [0x0a; 32],
            tokenizer: TOKENIZER,
            scorer: SCORER,
            generator: 2,
        };
        assert!(ledger.raise_coverage(other, 1).is_err());
        assert!(ledger.covered(&LedgerKey::Behavior([0; 32])).is_err());
        // Another model, tokenizer or scorer starts at zero.
        for key in [
            LedgerKey::coverage([0x0b; 32], TOKENIZER, SCORER),
            LedgerKey::coverage([0x0a; 32], [0x12; 32], SCORER),
            LedgerKey::coverage([0x0a; 32], TOKENIZER, [0x23; 32]),
        ] {
            assert_eq!(ledger.covered(&key).unwrap(), 0);
        }
    }

    /// The snapshot stream carries the 98-byte coverage tuple; the bound of
    /// every other space stays 64 bytes.
    #[test]
    fn snapshot_writer_carries_the_coverage_tuple() {
        assert_eq!(LedgerKey::snapshot_id_limit(34), 98);
        for space in (1..=39).filter(|&space| space != 34) {
            assert_eq!(LedgerKey::snapshot_id_limit(space), 64);
        }
        let mut ledger = Ledger::new();
        ledger.fixture_append_test(entry(1, 5, false)).unwrap();
        let key = LedgerKey::coverage([0x0a; 32], TOKENIZER, SCORER);
        ledger.raise_coverage(key, 1).unwrap();
        let mut stream = Vec::new();
        ledger.write_snapshot(&mut stream).unwrap();
        let mut reader = Reader::new(&stream);
        assert_eq!(u16::decode(&mut reader).unwrap(), 1);
        let mut found = None;
        for _ in 0..u64::decode(&mut reader).unwrap() {
            let space = u8::decode(&mut reader).unwrap();
            let id = VarU64::decode(&mut reader).unwrap().0 as usize;
            let id = reader.take(id).unwrap().to_vec();
            let value = VarU64::decode(&mut reader).unwrap().0 as usize;
            let value = reader.take(value).unwrap().to_vec();
            if space == 34 {
                found = Some((id, value));
            }
        }
        let (id, value) = found.unwrap();
        assert_eq!(id, key.encode_to_vec()[1..]);
        assert_eq!(id.len(), 98);
        assert_eq!(value, [1, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(LedgerKey::from_parts(34, &id).unwrap(), key);
    }
}
