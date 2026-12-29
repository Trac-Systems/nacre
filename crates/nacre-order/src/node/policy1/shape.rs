//! Comparison counts and positions under the resolved landing or migration.

use nacre_codec::Error;
use nacre_rules::outcome::Schedule;

use crate::{ARITHMETIC, BlockVersion, narrow};

pub(crate) const STORED_ROWS: u64 = nacre_exam::DRAW_ROWS as u64;
const SAFETY_ROWS: u64 = nacre_codec::exam::SAFETY_ROWS as u64;
const COUNT: Error = Error::InvalidValue("comparison row count");

/// The narrowest comparison a header of `version` can carry, for framing
/// upper bounds before replay checks the exact shape: a founding block's
/// width follows its Pool policy (1008 rows under policy 3, 1552 under
/// policy 2); every earlier block has 1544 stored rows.
pub(crate) fn min_comparison_rows(version: BlockVersion) -> u64 {
    if version == BlockVersion::Founding {
        nacre_codec::exam::TEXT_ROWS as u64
    } else {
        STORED_ROWS
    }
}

/// The most comparisons a header of `version` with `rows` rows can carry,
/// for sizing before replay resolves the Pool policy. A founding block
/// divides by the narrowest founding width that divides `rows` (1008 rows
/// under policy 3, else 1552 under policy 2), or by 1008 when neither
/// does; so policy 2 counts below 63 comparisons keep their 1552 divisor.
/// Every earlier block has 1544 stored rows.
pub(crate) fn max_comparisons(version: BlockVersion, rows: u64) -> u64 {
    if version != BlockVersion::Founding {
        return rows / STORED_ROWS;
    }
    let width = [nacre_codec::exam::TEXT_ROWS as u64, SAFETY_ROWS]
        .into_iter()
        .find(|&width| rows.is_multiple_of(width))
        .unwrap_or(nacre_codec::exam::TEXT_ROWS as u64);
    rows / width
}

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

    /// A policy 2 founding comparison (1552 rows).
    pub fn safety(measured_migration: bool, accepted: u64) -> Result<Self, Error> {
        Self::safety_rows(SAFETY_ROWS, measured_migration, accepted)
    }

    /// A founding comparison of `rows` logical rows: 1552 under policy 2 and
    /// 1008 under policy 3.
    pub fn safety_rows(rows: u64, measured_migration: bool, accepted: u64) -> Result<Self, Error> {
        let rows_usize = usize::try_from(rows).map_err(|_| COUNT)?;
        if nacre_codec::exam::safety_policy_by_rows(rows_usize).is_none() {
            return Err(COUNT);
        }
        let migration = u64::from(measured_migration);
        let comparisons = migration.checked_add(accepted).ok_or(ARITHMETIC)?;
        Ok(Self {
            rows_per_pair: rows,
            comparisons,
            item_count: narrow(u128::from(rows) * u128::from(comparisons))?,
            first_comparison: 1 - migration,
            safety: true,
        })
    }

    pub fn rows_per_comparison(self) -> u64 {
        self.rows_per_pair
    }

    /// The founding Pool policy of a founding shape, read from its width:
    /// 2 for 1552 rows and 3 for 1008. None for any earlier shape.
    pub fn safety_policy(self) -> Option<u16> {
        if !self.safety {
            return None;
        }
        usize::try_from(self.rows_per_pair)
            .ok()
            .and_then(nacre_codec::exam::safety_policy_by_rows)
    }

    pub fn is_safety(self) -> bool {
        self.safety
            && usize::try_from(self.rows_per_pair)
                .is_ok_and(|rows| nacre_codec::exam::safety_policy_by_rows(rows).is_some())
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

    /// The founding Pool policy fixes the comparison width, `rows`, before
    /// body replay.
    pub(crate) fn safety_header(
        rows: u64,
        transition: bool,
        gain: u64,
        count: u64,
    ) -> Result<Self, Error> {
        match (transition, gain, count) {
            (_, 0, 0) => Ok(Self::ordinary()),
            (true, 0, count) if count == rows => Self::safety_rows(rows, true, 0),
            // A standalone repair: zero gain and one comparison numbered 1.
            (false, 0, count) if count == rows => Self::safety_rows(rows, false, 1),
            (false, 1.., 1..) => Self::safety_rows(rows, false, Self::divide(count, rows)?),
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
    // Policy 3 comparisons have 1008 rows; other widths are refused.
    let text = ComparisonShape::safety_rows(1008, false, 3).unwrap();
    assert!(text.is_safety());
    assert_eq!(text.item_count(), 3024);
    assert_eq!(text.locate(3023).unwrap(), (3, 1007));
    assert!(text.index(1, 1008).is_err());
    assert_eq!(
        ComparisonShape::safety_rows(1552, false, 3).unwrap(),
        regular
    );
    for rows in [1000, 1009, 1544] {
        assert!(ComparisonShape::safety_rows(rows, false, 1).is_err());
    }
}

#[cfg(test)]
#[test]
fn founding_header_width_follows_the_pool_policy() {
    for (rows, other) in [(1008, 1552), (1552, 1008)] {
        let header =
            |transition, gain, count| ComparisonShape::safety_header(rows, transition, gain, count);
        assert_eq!(header(false, 0, 0).unwrap(), ComparisonShape::ordinary());
        let migration = header(true, 0, rows).unwrap();
        assert_eq!((migration.comparisons(), migration.item_count()), (1, rows));
        assert_eq!(migration.locate(0).unwrap(), (0, 0));
        let repair = header(false, 0, rows).unwrap();
        assert_eq!(repair.locate(rows - 1).unwrap(), (1, rows - 1));
        let landing = header(false, 1, 3 * rows).unwrap();
        assert_eq!(landing.comparisons(), 3);
        assert_eq!(landing.rows_per_comparison(), rows);
        // The other policy's width, or a partial comparison, is refused.
        assert!(header(true, 0, other).is_err());
        assert!(header(false, 0, other).is_err());
        assert!(header(false, 1, rows + 1).is_err());
    }
}

#[cfg(test)]
#[test]
fn sizing_comparisons_follow_the_founding_width() {
    use BlockVersion::{Active, Founding};
    // Policy 2 counts keep their 1552 divisor; policy 3 counts divide by 1008.
    for n in [1, 2, 4, 62] {
        assert_eq!(max_comparisons(Founding, n * 1552), n);
        assert_eq!(max_comparisons(Founding, n * 1008), n);
    }
    // A count both widths divide, or neither, takes the larger bound.
    assert_eq!(max_comparisons(Founding, 97_776), 97);
    assert_eq!(max_comparisons(Founding, 1009), 1);
    assert_eq!(max_comparisons(Founding, 0), 0);
    // Earlier blocks keep 1544 stored rows.
    assert_eq!(max_comparisons(Active, 3 * 1544), 3);
    assert_eq!(max_comparisons(Active, 1008), 0);
}
