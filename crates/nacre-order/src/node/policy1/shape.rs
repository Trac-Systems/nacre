//! Comparison counts and positions under the resolved landing or migration.

use nacre_codec::Error;
use nacre_rules::outcome::Schedule;

use crate::{ARITHMETIC, BlockVersion, narrow};

pub(crate) const STORED_ROWS: u64 = nacre_exam::DRAW_ROWS as u64;
const SAFETY_ROWS: u64 = nacre_codec::exam::SAFETY_ROWS as u64;
const COUNT: Error = Error::InvalidValue("comparison row count");

/// Exact u64 row count and indexing for an idle block, a scored migration,
/// or the accepted prefix of a regular landing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ComparisonShape {
    rows_per_pair: u64,
    comparisons: u64,
    item_count: u64,
    first_comparison: u64,
    safety: bool,
}

impl ComparisonShape {
    pub fn ordinary() -> Self {
        Self {
            rows_per_pair: STORED_ROWS,
            comparisons: 0,
            item_count: 0,
            first_comparison: 1,
            safety: false,
        }
    }

    pub fn migration() -> Self {
        Self {
            rows_per_pair: STORED_ROWS,
            comparisons: 1,
            item_count: STORED_ROWS,
            first_comparison: 0,
            safety: false,
        }
    }

    pub fn safety(measured_migration: bool, accepted: u64) -> Result<Self, Error> {
        let migration = u64::from(measured_migration);
        let comparisons = migration.checked_add(accepted).ok_or(ARITHMETIC)?;
        Ok(Self {
            rows_per_pair: SAFETY_ROWS,
            comparisons,
            item_count: narrow(u128::from(SAFETY_ROWS) * u128::from(comparisons))?,
            first_comparison: 1 - migration,
            safety: true,
        })
    }

    pub fn rows_per_comparison(self) -> u64 {
        self.rows_per_pair
    }

    pub fn is_safety(self) -> bool {
        self.rows_per_pair == SAFETY_ROWS && self.safety
    }

    /// Use the landing anchor's checked schedule for v7, including at scale zero.
    pub fn regular(
        version: BlockVersion,
        schedule: Option<&Schedule>,
        accepted: u64,
    ) -> Result<Self, Error> {
        Self::regular_with_rows(Self::regular_rows(version, schedule)?, accepted)
    }

    fn regular_rows(version: BlockVersion, schedule: Option<&Schedule>) -> Result<u64, Error> {
        match (version, schedule) {
            (BlockVersion::Prepared, None) => Ok(STORED_ROWS),
            (BlockVersion::Active, Some(schedule)) => Ok(schedule.rows()),
            _ => Err(Error::InvalidValue(
                "missing or unexpected landing schedule",
            )),
        }
    }

    fn regular_with_rows(rows_per_pair: u64, comparisons: u64) -> Result<Self, Error> {
        if comparisons == 0 {
            return Err(COUNT);
        }
        let item_count = narrow(u128::from(rows_per_pair) * u128::from(comparisons))?;
        Ok(Self {
            rows_per_pair,
            comparisons,
            item_count,
            first_comparison: 1,
            safety: false,
        })
    }

    /// Intake checks the header's possible form. Replay must independently
    /// count Accepted and establish whether a migration was actually scored.
    pub(crate) fn for_header(
        version: BlockVersion,
        schedule: Option<&Schedule>,
        transition: bool,
        gain: u64,
        count: u64,
    ) -> Result<Self, Error> {
        match (transition, gain, count) {
            (_, 0, 0) => Ok(Self::ordinary()),
            (true, 0, STORED_ROWS) => Ok(Self::migration()),
            (true, 0, _) => Err(Error::InvalidValue("transition target or comparison count")),
            (false, 0, _) => Err(Error::InvalidValue("unexpected score rows")),
            (true, _, _) | (false, _, 0) => Err(Error::InvalidValue("improvement progress")),
            (false, _, _) => {
                let rows = Self::regular_rows(version, schedule)?;
                Self::regular_with_rows(rows, Self::divide(count, rows)?)
            }
        }
    }

    /// A filing authenticates the scheduled form and rows without using gain.
    pub(crate) fn for_filing(
        version: BlockVersion,
        schedule: Option<&Schedule>,
        transition: bool,
        count: u64,
    ) -> Result<Self, Error> {
        match (transition, count) {
            (_, 0) => Ok(Self::ordinary()),
            (true, STORED_ROWS) => Ok(Self::migration()),
            (true, _) => Err(Error::InvalidValue("transition target or comparison count")),
            (false, _) => {
                let rows = Self::regular_rows(version, schedule)?;
                Self::regular_with_rows(rows, Self::divide(count, rows)?)
            }
        }
    }

    /// The founding profile fixes the comparison width before body replay.
    pub(crate) fn safety_header(transition: bool, gain: u64, count: u64) -> Result<Self, Error> {
        match (transition, gain, count) {
            (_, 0, 0) => Ok(Self::ordinary()),
            (true, 0, SAFETY_ROWS) => Self::safety(true, 0),
            // A standalone repair: zero gain and one comparison numbered 1.
            (false, 0, SAFETY_ROWS) => Self::safety(false, 1),
            (false, 1.., 1..) => Self::safety(false, Self::divide(count, SAFETY_ROWS)?),
            _ => Err(COUNT),
        }
    }

    /// Compatibility for v6-only readers that do not yet have the body.
    pub(crate) fn prepared_comparisons(count: u64) -> Result<u64, Error> {
        Self::divide(count, STORED_ROWS)
    }

    fn divide(count: u64, rows: u64) -> Result<u64, Error> {
        if !count.is_multiple_of(rows) {
            return Err(COUNT);
        }
        Ok(count / rows)
    }

    pub fn comparisons(self) -> u64 {
        self.comparisons
    }

    pub fn item_count(self) -> u64 {
        self.item_count
    }

    pub fn check_counts(self, header_count: u64, list_count: u64) -> Result<(), Error> {
        if header_count != self.item_count || list_count != self.item_count {
            return Err(COUNT);
        }
        Ok(())
    }

    /// Convert a flat leaf index to the wire comparison and position.
    pub fn locate(self, index: u64) -> Result<(u64, u64), Error> {
        if index >= self.item_count {
            return Err(Error::InvalidValue("comparison row index"));
        }
        Ok((
            self.first_comparison + index / self.rows_per_pair,
            index % self.rows_per_pair,
        ))
    }

    /// Convert the exact wire comparison and position to a flat leaf index.
    pub fn index(self, comparison: u64, position: u64) -> Result<u64, Error> {
        let pair = comparison
            .checked_sub(self.first_comparison)
            .ok_or(ARITHMETIC)?;
        if pair >= self.comparisons || position >= self.rows_per_pair {
            return Err(Error::InvalidValue("comparison row position"));
        }
        // The entire product was checked when constructing the shape.
        Ok(pair * self.rows_per_pair + position)
    }
}

#[cfg(test)]
#[test]
fn wide_comparison_coordinates() {
    let regular = ComparisonShape::safety(false, 3).unwrap();
    assert_eq!(regular.item_count(), 4656);
    assert_eq!(regular.index(2, 0).unwrap(), 1552);
    assert_eq!(regular.locate(4655).unwrap(), (3, 1551));
    let migration = ComparisonShape::safety(true, 0).unwrap();
    assert_eq!(migration.item_count(), 1552);
    assert_eq!(migration.locate(0).unwrap(), (0, 0));
    assert_eq!(ComparisonShape::safety(false, 0).unwrap().item_count(), 0);
    let wide = ComparisonShape::safety(false, 44).unwrap();
    assert_eq!(wide.index(44, 1551).unwrap(), 68287);
    assert!(u16::try_from(wide.index(44, 1551).unwrap()).is_err());
}
