//! Select a historical exam column from the rules installed on a checked branch.

use nacre_codec::{Error, Hash};
use nacre_rules::{FORMAT_VERSIONS, Formats, ParameterTable, PoolCommitments, RuleSet};

const LEGACY_FORMATS: Hash = [
    0x5d, 0xee, 0x35, 0x6c, 0xe7, 0xd2, 0xba, 0xf9, 0x14, 0xc5, 0x9b, 0x00, 0xd5, 0x8b, 0xdf, 0xb3,
    0x76, 0x32, 0xd5, 0x88, 0x3b, 0xe0, 0x38, 0x1c, 0x2d, 0x2a, 0x02, 0x55, 0xe8, 0xf8, 0x60, 0x03,
];
const LEGACY_VERSIONS: [u16; 16] = [7, 3, 5, 5, 7, 7, 7, 7, 7, 7, 8, 7, 7, 7, 5, 7];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DefinitionProfile {
    Legacy,
    Prepared,
}

impl DefinitionProfile {
    /// `prepared_pin` comes from the authenticated origin, before reading a
    /// candidate's rules. The two columns of a prepared definition share it.
    pub(crate) fn resolve(formats: &Formats, prepared_pin: Hash) -> Result<Self, Error> {
        let id = formats.hash();
        let (profile, versions) = if id == LEGACY_FORMATS {
            (Self::Legacy, LEGACY_VERSIONS)
        } else if id == prepared_pin {
            (Self::Prepared, FORMAT_VERSIONS)
        } else {
            return Err(Error::InvalidValue("unsupported historical definition pin"));
        };
        if formats.vm.is_some()
            || formats.retirement.is_some()
            || formats.catalog().iter().map(|f| f.version).ne(versions)
        {
            return Err(Error::InvalidValue("historical definition selectors"));
        }
        Ok(profile)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HistoricalProfile {
    Legacy,
    Prepared,
    Active,
}

pub(crate) struct HistoricalDefinitions<'a> {
    /// Effective rules ID from checked genesis, prior history, or a recomputed
    /// scheduled transition. For Failed and Rejected, use the predecessor ID.
    pub(crate) installed: Hash,
    pub(crate) rules: &'a RuleSet,
    pub(crate) formats: &'a Formats,
    pub(crate) prepared_pin: Hash,
    pub(crate) table: &'a ParameterTable,
    pub(crate) pool: PoolCommitments,
}

impl HistoricalDefinitions<'_> {
    pub(crate) fn resolve(&self) -> Result<HistoricalProfile, Error> {
        let Self {
            installed,
            rules,
            formats,
            prepared_pin,
            table,
            pool,
        } = *self;
        if installed != rules.hash()
            || rules.formats != formats.hash()
            || rules.parameters != table.hash()
            || rules.pool != pool.pool()
            || rules.guards != pool.guards()
        {
            return Err(Error::InvalidValue("historical rule commitments"));
        }
        let definition = DefinitionProfile::resolve(formats, prepared_pin)?;
        let column = match (
            definition,
            table.value(6, "Version"),
            table.value(5, "OutcomeEnabled"),
            pool.policy(),
        ) {
            (DefinitionProfile::Legacy, Some(6), None, 0) => HistoricalProfile::Legacy,
            (DefinitionProfile::Prepared, Some(6), Some(0), 0) => HistoricalProfile::Prepared,
            (DefinitionProfile::Prepared, Some(7), Some(1), 1) => HistoricalProfile::Active,
            _ => return Err(Error::InvalidValue("mixed historical exam profile")),
        };
        if column == HistoricalProfile::Active && rules.predecessor == [0; 32] {
            return Err(Error::InvalidValue("answer credit at genesis"));
        }
        if column != HistoricalProfile::Active && rules.bridge.is_some() {
            return Err(Error::InvalidValue("bridge on disabled exam profile"));
        }
        Ok(column)
    }
}

#[cfg(test)]
#[path = "../tests/suite/profile_resolver.rs"]
pub(crate) mod tests;
