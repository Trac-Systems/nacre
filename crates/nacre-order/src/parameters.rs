//! Order projection of the complete validated 06 inventory.
use std::sync::{Arc, LazyLock};

use nacre_codec::{Error, Hash};
use nacre_rules::{Formats, Genesis, ParameterTable, PoolCommitments, RuleSet};

#[path = "node/policy1/profile.rs"]
pub(crate) mod profile;

use profile::{HistoricalDefinitions, HistoricalProfile};

use crate::clock::WorkRule;
use crate::narrow;

static DEFAULTS: LazyLock<OrderParameters> = LazyLock::new(|| {
    OrderParameters::from_table(&ParameterTable::default()).expect("validated order defaults")
});

/// Immutable, cheap to share across a branch. Authentication and the other
/// owners' joint constraints belong to the network definition / rule resolver.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderParameters {
    table: Arc<ParameterTable>,
    hash: Hash,
    profile: Option<HistoricalProfile>,
    founding_policy: Option<u16>,
}

impl Default for OrderParameters {
    fn default() -> Self {
        DEFAULTS.clone()
    }
}

impl OrderParameters {
    /// Project order parameters from a validated table with answer credit disabled.
    pub fn from_table(table: &ParameterTable) -> Result<Self, Error> {
        if table.outcome_enabled() {
            return Err(Error::InvalidValue("no approved answer credit activation"));
        }
        if table.row(5, "OutcomeEnabled").is_none() {
            return Err(Error::InvalidValue(
                "legacy parameters need historical rules",
            ));
        }
        if table.is_founding() {
            return Err(Error::InvalidValue(
                "founding parameters need the founding rules",
            ));
        }
        Ok(Self::project(table, None))
    }

    /// Project a founding table selected by an authenticated founding
    /// definition. It never passes through the earlier projection.
    pub fn from_founding(table: &ParameterTable) -> Result<Self, Error> {
        if !table.is_founding() || table.outcome_enabled() {
            return Err(Error::InvalidValue("founding parameter table"));
        }
        Ok(Self {
            founding_policy: table.founding_policy(),
            ..Self::project(table, None)
        })
    }

    /// Project the table recorded on a checked branch. Only an authenticated
    /// founding definition installs a founding table, so it takes the
    /// founding projection. Every earlier table keeps `from_table`.
    pub fn from_checked(table: &ParameterTable) -> Result<Self, Error> {
        if table.is_founding() {
            return Self::from_founding(table);
        }
        Self::from_table(table)
    }

    pub fn is_founding(&self) -> bool {
        self.table.is_founding()
    }

    /// The founding safety terms, or None on an earlier schema.
    pub fn founding_terms(&self) -> Option<nacre_rules::FoundingTerms> {
        self.table.founding_terms()
    }

    /// Bind an already authenticated genesis to its prepared definition.
    /// The caller verifies the pinned genesis, source documents, and catalog
    /// under their respective owners before projecting the order rules.
    pub fn from_verified_genesis(
        genesis: &Genesis,
        rules: &RuleSet,
        formats: &Formats,
        prepared_pin: Hash,
        table: &ParameterTable,
        pool: PoolCommitments,
    ) -> Result<Self, Error> {
        if rules.predecessor != [0; 32]
            || genesis.parameters != rules.parameters
            || genesis.pool != rules.pool
            || genesis.guards != rules.guards
            || genesis.tokenizer != rules.tokenizer
            || genesis.reward_table != rules.reward_table
        {
            return Err(Error::InvalidValue("genesis rule commitments"));
        }
        let resolved = Self::from_verified_rules(HistoricalDefinitions {
            installed: genesis.rules,
            rules,
            formats,
            prepared_pin,
            table,
            pool,
        })?;
        if resolved.historical_profile() != Some(HistoricalProfile::Prepared) {
            return Err(Error::InvalidValue("prepared genesis profile"));
        }
        Ok(resolved)
    }

    /// Project the effective rules after the consensus owner has checked the
    /// branch selection and any activation approval.
    pub(crate) fn from_verified_rules(
        definitions: HistoricalDefinitions<'_>,
    ) -> Result<Self, Error> {
        let profile = definitions.resolve()?;
        Ok(Self::project(definitions.table, Some(profile)))
    }

    fn project(table: &ParameterTable, profile: Option<HistoricalProfile>) -> Self {
        Self {
            table: Arc::new(table.clone()),
            hash: table.hash(),
            profile,
            founding_policy: None,
        }
    }

    /// The active founding Pool policy, or None before the founding rules.
    pub fn founding_policy(&self) -> Option<u16> {
        self.founding_policy
    }

    /// Logical rows of one founding comparison, `rows(policy)` of the
    /// active founding Pool: 1008 under policy 3 and 1552 under policy 2.
    /// Earlier rules have no founding comparison and keep policy 2's width.
    pub fn safety_rows(&self) -> u64 {
        nacre_codec::exam::rows(
            self.founding_policy
                .unwrap_or(nacre_codec::exam::SAFETY_POLICY),
        ) as u64
    }

    pub(crate) fn historical_profile(&self) -> Option<HistoricalProfile> {
        self.profile
    }

    /// The six overrides in 06, for private tiny histories only.
    pub fn private_tiny() -> Self {
        Self::from_table(&ParameterTable::private_tiny()).expect("tiny order constraints")
    }

    /// Apply value changes without changing any key, unit or range. Bind the
    /// resulting table to historical rules separately.
    pub fn with_values(&self, changes: &[(u8, &str, u128)]) -> Result<Self, Error> {
        let table = self.table.with_values(changes)?;
        if self.is_founding() {
            return Self::from_founding(&table);
        }
        Self::from_table(&table)
    }

    pub(crate) fn capacity(&self) -> nacre_rules::capacity::CapacityParameters {
        nacre_rules::capacity::CapacityParameters::from_table(&self.table)
    }

    pub(crate) fn trials(&self) -> nacre_rules::trials::TrialParameters {
        nacre_rules::trials::TrialParameters {
            blocks: self.get("TrialBlocks"),
            register_blocks: self.get("RegisterBlocks"),
            exam_delay: self.exam_delay(),
            burial: self.get("K"),
        }
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub(crate) fn value(&self, file: u8, name: &str) -> u128 {
        self.table
            .value(file, name)
            .expect("complete parameter inventory")
    }

    /// 04 GrowthCells and GrowthCellsPerTick of these rules. The legacy
    /// schema predates both rows and charges no growth.
    pub(crate) fn growth(&self) -> nacre_edit::GrowthRate {
        match (
            self.table.value(4, "GrowthCells"),
            self.table.value(4, "GrowthCellsPerTick"),
        ) {
            (Some(cells), Some(cells_per_tick)) => nacre_edit::GrowthRate {
                cells,
                cells_per_tick,
            },
            _ => nacre_edit::GrowthRate::NONE,
        }
    }

    pub(crate) fn get(&self, name: &str) -> u64 {
        narrow(self.value(6, name)).expect("06 order parameter fits u64")
    }

    pub(crate) fn exam_delay(&self) -> u64 {
        narrow(self.value(5, "ExamDelay")).expect("05 ExamDelay fits u64")
    }

    /// The per-block rule where the definition binds WorkMemory. Only the
    /// legacy schema still carries the periodic WorkWindow row.
    pub(crate) fn work_rule(&self) -> WorkRule {
        match self.table.value(6, "WorkMemory") {
            Some(memory) => WorkRule::PerBlock {
                memory: narrow(memory).expect("fixed 06 WorkMemory"),
            },
            None => WorkRule::Periodic {
                window: self.get("WorkWindow"),
            },
        }
    }

    /// Equal work rows under the same rule: WorkMemory for the per-block
    /// definition and WorkWindow on earlier rules. A change between the two
    /// rules is never the same work.
    pub(crate) fn same_work_rules(&self, other: &Self) -> bool {
        self.work_rule() == other.work_rule()
            && [
                "Median",
                "BlockDrift",
                "BlockMillis",
                "InitialWork",
                "WorkMin",
                "WorkMax",
            ]
            .iter()
            .all(|name| self.get(name) == other.get(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn founding_rows_follow_the_profile_pool_policy() {
        let money = nacre_rules::SafetyMoney::default();
        let production =
            OrderParameters::from_founding(&ParameterTable::founding(money).unwrap()).unwrap();
        assert_eq!(
            (production.founding_policy(), production.safety_rows()),
            (Some(3), 1008)
        );
        let tiny =
            OrderParameters::from_founding(&ParameterTable::founding_tiny(money).unwrap()).unwrap();
        assert_eq!(
            (tiny.founding_policy(), tiny.safety_rows()),
            (Some(2), 1552)
        );
        assert_eq!(OrderParameters::default().founding_policy(), None);
    }

    #[test]
    fn founding_parameters_use_only_their_own_projection() {
        let founding = ParameterTable::founding(nacre_rules::SafetyMoney::default()).unwrap();
        assert_eq!(
            OrderParameters::from_table(&founding),
            Err(Error::InvalidValue(
                "founding parameters need the founding rules"
            ))
        );
        let order = OrderParameters::from_founding(&founding).unwrap();
        assert!(order.is_founding());
        assert_eq!(order.hash(), founding.hash());
        assert_eq!(order.founding_terms().unwrap().coverage_page, 4);
        assert_eq!(order.get("CoveragePage"), 4);
        let changed = order.with_values(&[(6, "Retain", 200)]).unwrap();
        assert!(changed.is_founding());
        assert!(OrderParameters::from_founding(&ParameterTable::default()).is_err());
        assert!(OrderParameters::default().founding_terms().is_none());
    }

    #[test]
    fn checked_tables_select_their_own_projection() {
        let founding = ParameterTable::founding_tiny(nacre_rules::SafetyMoney::default()).unwrap();
        assert_eq!(
            OrderParameters::from_checked(&founding).unwrap(),
            OrderParameters::from_founding(&founding).unwrap()
        );
        let tiny = ParameterTable::private_tiny();
        assert_eq!(
            OrderParameters::from_checked(&tiny).unwrap(),
            OrderParameters::from_table(&tiny).unwrap()
        );
        assert!(!OrderParameters::from_checked(&tiny).unwrap().is_founding());
        assert_eq!(
            OrderParameters::from_checked(&ParameterTable::active()),
            Err(Error::InvalidValue("no approved answer credit activation"))
        );
    }

    #[test]
    fn legacy_tables_keep_the_periodic_work_rule() {
        use nacre_codec::{BoundedString, Encode, SortedSet, Versioned};
        let mut rows: Vec<_> = ParameterTable::default()
            .rows()
            .iter()
            .filter(|row| {
                !(row.file == 5 && row.name.as_str().starts_with("Outcome")
                    || row.file == 4 && row.name.as_str().starts_with("Growth"))
            })
            .cloned()
            .collect();
        let row = rows
            .iter_mut()
            .find(|row| row.name.as_str() == "WorkMemory")
            .unwrap();
        row.name = BoundedString::new("WorkWindow".to_owned()).unwrap();
        (row.value, row.low, row.high) = (120, 32, 2_016);
        rows.sort_by_cached_key(Encode::encode_to_vec);
        let bytes = Versioned::<_, 1>(SortedSet::<_, 8192>::new(rows).unwrap()).encode_to_vec();
        let legacy =
            OrderParameters::project(&ParameterTable::decode_legacy(&bytes).unwrap(), None);
        let current = OrderParameters::default();
        assert_eq!(legacy.work_rule(), WorkRule::Periodic { window: 120 });
        assert_eq!(current.work_rule(), WorkRule::PerBlock { memory: 11 });
        assert!(!legacy.same_work_rules(&current));
        assert!(legacy.same_work_rules(&legacy.clone()));
        assert_eq!(crate::clock::work_history(&legacy), 131);
        let times: Vec<_> = (0..=240).map(|i| i * 300_000).collect();
        let work = |table: &OrderParameters, end: usize| {
            crate::next_work(table, &times[..=end], 6_000_000)
        };
        assert_eq!(work(&legacy, 239), Ok(6_000_000));
        assert_eq!(work(&legacy, 240), Ok(12_000_000));
        assert_eq!(work(&current, 1), Ok(6_279_021));
    }

    #[test]
    fn active_parameters_are_rejected_at_order_admission() {
        let active = ParameterTable::active();
        assert!(active.outcome_enabled());
        assert_eq!(
            OrderParameters::from_table(&active),
            Err(Error::InvalidValue("no approved answer credit activation"))
        );
    }
}
