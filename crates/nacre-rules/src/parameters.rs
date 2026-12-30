//! 06 ParameterTable. Construction and decoding enforce the whole schema.

use std::collections::BTreeSet;

use nacre_codec::{
    BoundedString, Decode, Encode, Error, Hash, HashContext, Reader, SortedSet, hash_object,
    impl_nbe_struct,
};

use nacre_rewards::SafetyTerms;

use crate::inventory::LEGACY_WORK_WINDOW;
use crate::{
    FOUNDING_ADDITIONS, FOUNDING_VERSION, MONEY_RANGES, PARAMETER_DEFINITIONS, ParameterDefinition,
    require_version,
};

pub const MAX_ROWS: usize = 8192;
pub const MAX_LABEL_BYTES: usize = 64;
pub const MAX_TABLE_BYTES: usize = 2_097_152;
const TINY_OVERRIDES: [(u8, &str, u128); 6] = [
    (6, "InitialWork", 8),
    (6, "WorkMin", 1),
    (6, "Segments", 4),
    (6, "Steps", 32),
    (6, "StampBits", 8),
    (6, "FreeBits", 1),
];

/// The two 10 rows of the founding table on the tiny profile, which serves
/// test networks only: no bootstrap period and a lock after one window.
/// Production founding binds the [`FOUNDING_ADDITIONS`] values instead.
const TINY_UPGRADE_TERMS: [(u8, &str, u128); 2] =
    [(10, "UpgradeBootstrap", 0), (10, "UpgradeStreak", 1)];

fn outcome_row(file: u8, name: &str) -> bool {
    file == 5 && name.starts_with("Outcome")
}

/// A row the 160-row legacy schema predates: the answer rows and the two
/// 04 growth charge rows.
fn after_legacy(file: u8, name: &str) -> bool {
    outcome_row(file, name) || (file == 4 && matches!(name, "GrowthCells" | "GrowthCellsPerTick"))
}

/// The row schema selected by an authenticated definition. A table never
/// selects its own schema from an untrusted hint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Schema {
    /// The 160-row inventory without answer rows or growth charge rows.
    Legacy,
    /// The 176-row inventory, with the prepared or active 06 Version.
    Prepared,
    /// The 193-row founding safety inventory with 06 Version (8,8,8).
    Founding,
}

impl Schema {
    fn definitions(self) -> impl Iterator<Item = ParameterDefinition> {
        let base = PARAMETER_DEFINITIONS
            .iter()
            .copied()
            .filter(move |def| self != Self::Legacy || !after_legacy(def.file, def.name));
        let additions = FOUNDING_ADDITIONS
            .iter()
            .copied()
            .filter(move |_| self == Self::Founding);
        base.chain(additions).map(move |mut def| {
            if self == Self::Founding && (def.file, def.name) == (6, "Version") {
                (def.value, def.low, def.high) =
                    (FOUNDING_VERSION, FOUNDING_VERSION, FOUNDING_VERSION);
            }
            // Legacy bytes keep the row of the periodic work definition.
            if self == Self::Legacy && (def.file, def.name) == (6, "WorkMemory") {
                def = LEGACY_WORK_WINDOW;
            }
            def
        })
    }
}

/// The six monetary founding values, each bound once with low = high = value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafetyMoney {
    pub fund_bps: u128,
    pub finder_bps: u128,
    pub finder_minimum: u128,
    pub repair_payment: u128,
    pub author_pledge: u128,
    pub reporter_principal: u128,
}

impl Default for SafetyMoney {
    /// The bound founding values, the only money a founding table accepts.
    fn default() -> Self {
        Self::from_values(nacre_rewards::MONEY_BOUNDS.map(|bound| bound.default))
    }
}

impl SafetyMoney {
    fn from_values(values: [u128; 6]) -> Self {
        let [
            fund_bps,
            finder_bps,
            finder_minimum,
            repair_payment,
            author_pledge,
            reporter_principal,
        ] = values;
        Self {
            fund_bps,
            finder_bps,
            finder_minimum,
            repair_payment,
            author_pledge,
            reporter_principal,
        }
    }

    /// The six values in [`MONEY_RANGES`] order.
    fn values(self) -> [u128; 6] {
        [
            self.fund_bps,
            self.finder_bps,
            self.finder_minimum,
            self.repair_payment,
            self.author_pledge,
            self.reporter_principal,
        ]
    }

    /// `bp(x,b) = (x div 10000) × b + ((x mod 10000) × b div 10000)`.
    pub fn bp(x: u128, b: u128) -> Option<u128> {
        nacre_rewards::bp(x, b).ok()
    }

    /// Every bound value and
    /// `max(FinderMinimum, bp(AuthorPledge, SafetyFinderBps)) + RepairPayment < AuthorPledge`.
    pub fn check(self) -> Result<(), Error> {
        nacre_rewards::check_money(self.values())
            .map_err(|_| Error::InvalidValue("founding money terms"))
    }
}

/// The founding safety terms read from a validated founding table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FoundingTerms {
    pub money: SafetyMoney,
    pub coverage_page: u64,
    pub review_blocks: u64,
    pub vest_step: u64,
    pub vest_steps: u64,
    pub safety_commits: u64,
    pub safety_opens: u64,
    pub safety_lifetime: u64,
    pub stable_max: u64,
}

impl FoundingTerms {
    /// The terms the money code settles with: the review window, the vesting
    /// step and the six bound money values.
    pub fn safety(&self) -> SafetyTerms {
        let money = self.money;
        SafetyTerms {
            review: self.review_blocks,
            step: self.vest_step,
            fund_bps: money.fund_bps,
            finder_bps: money.finder_bps,
            finder_minimum: money.finder_minimum,
            repair_payment: money.repair_payment,
            author_pledge: money.author_pledge,
            reporter_principal: money.reporter_principal,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParameterRow {
    pub file: u8,
    pub name: BoundedString<MAX_LABEL_BYTES>,
    pub value: u128,
    pub low: u128,
    pub high: u128,
    pub unit: BoundedString<MAX_LABEL_BYTES>,
}

impl_nbe_struct!(ParameterRow {
    file: u8,
    name: BoundedString<MAX_LABEL_BYTES>,
    value: u128,
    low: u128,
    high: u128,
    unit: BoundedString<MAX_LABEL_BYTES>,
});

impl ParameterDefinition {
    /// Form a row with the proposed value and immutable format-1 schema.
    pub(crate) fn row(self) -> ParameterRow {
        ParameterRow {
            file: self.file,
            name: BoundedString::new(self.name.to_owned()).expect("registry name"),
            value: self.value,
            low: self.low,
            high: self.high,
            unit: BoundedString::new(self.unit.to_owned()).expect("registry unit"),
        }
    }
}

/// The validated, complete format-1 parameter table in NBE byte order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParameterTable {
    rows: SortedSet<ParameterRow, MAX_ROWS>,
}

impl Default for ParameterTable {
    fn default() -> Self {
        Self::new(PARAMETER_DEFINITIONS.iter().map(|def| def.row()).collect())
            .expect("valid proposed parameter registry")
    }
}

impl ParameterTable {
    /// Construct from an unordered inventory, canonicalizing the row order.
    /// A duplicate key, even with a different value, is an error.
    pub fn new(rows: Vec<ParameterRow>) -> Result<Self, Error> {
        Self::from_rows(rows, Schema::Prepared)
    }

    fn from_rows(mut rows: Vec<ParameterRow>, schema: Schema) -> Result<Self, Error> {
        validate_rows(&rows, schema)?;
        rows.sort_by_cached_key(Encode::encode_to_vec);
        let table = Self {
            rows: SortedSet::new(rows)?,
        };
        table.validate_joint_constraints()?;
        Ok(table)
    }

    /// Construct the policy-1 table for validation and shadow evaluations.
    pub fn active() -> Self {
        Self::new(
            PARAMETER_DEFINITIONS
                .iter()
                .map(|&def| {
                    let mut row = def.row();
                    match (def.file, def.name) {
                        (5, "OutcomeEnabled") => row.value = 1,
                        (6, "Version") => {
                            row.value = 7;
                            row.low = 7;
                            row.high = 7;
                        }
                        _ => {}
                    }
                    row
                })
                .collect(),
        )
        .expect("valid active parameter registry")
    }

    pub fn outcome_enabled(&self) -> bool {
        self.value(5, "OutcomeEnabled") == Some(1)
    }

    /// Decode the 160-row schema selected by an authenticated legacy definition.
    pub fn decode_legacy(raw: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(raw);
        let table = Self::decode_schema(&mut reader, Schema::Legacy)?;
        if reader.remaining() != 0 {
            return Err(Error::InvalidValue("trailing legacy parameter bytes"));
        }
        Ok(table)
    }

    /// Check the exact first-enable delta, preserving every ordinary value
    /// including any tiny puzzle overrides.
    pub fn check_outcome_enablement(&self, next: &Self) -> Result<(), Error> {
        if self.value(5, "OutcomeEnabled") != Some(0)
            || !next.outcome_enabled()
            || self.rows().len() != next.rows().len()
            || self.rows().iter().zip(next.rows()).any(|(before, after)| {
                !matches!(
                    (before.file, before.name.as_str()),
                    (5, "OutcomeEnabled") | (6, "Version")
                ) && before != after
            })
        {
            return Err(Error::InvalidValue("enablement parameter changes"));
        }
        Ok(())
    }

    /// The disposable Python tiny replay's six puzzle overrides. All other
    /// rows (including the bounds and units) retain the proposed values.
    pub fn private_tiny() -> Self {
        Self::default()
            .with_values(&TINY_OVERRIDES)
            .expect("valid tiny replay parameters")
    }

    pub fn rows(&self) -> &[ParameterRow] {
        self.rows.as_slice()
    }

    pub fn row(&self, file: u8, name: &str) -> Option<&ParameterRow> {
        self.rows()
            .iter()
            .find(|row| row.file == file && row.name.as_str() == name)
    }

    pub fn value(&self, file: u8, name: &str) -> Option<u128> {
        self.row(file, name).map(|row| row.value)
    }

    /// Apply a group of selected values atomically, then check all constraints
    /// together. A range or joint constraint cannot be changed by this API.
    pub fn with_values(&self, values: &[(u8, &str, u128)]) -> Result<Self, Error> {
        let mut rows = self.rows().to_vec();
        let mut keys = BTreeSet::new();
        for &(file, name, value) in values {
            if !keys.insert((file, name)) {
                return Err(Error::InvalidValue("duplicate parameter override"));
            }
            let row = rows
                .iter_mut()
                .find(|row| row.file == file && row.name.as_str() == name)
                .ok_or(Error::InvalidValue("unknown parameter override"))?;
            row.value = value;
        }
        Self::from_rows(rows, self.schema())
    }

    fn schema(&self) -> Schema {
        if self.row(5, "OutcomeEnabled").is_none() {
            Schema::Legacy
        } else if self.value(6, "Version") == Some(FOUNDING_VERSION) {
            Schema::Founding
        } else {
            Schema::Prepared
        }
    }

    /// Construct the 193-row founding safety table from the 176-row inventory,
    /// 06 Version (8,8,8), the seventeen fixed additions and the bound money.
    pub fn founding(money: SafetyMoney) -> Result<Self, Error> {
        money.check()?;
        let rows = Schema::Founding
            .definitions()
            .map(|def| {
                let mut row = def.row();
                if let Some(i) = MONEY_RANGES
                    .iter()
                    .position(|money| (money.file, money.name) == (def.file, def.name))
                {
                    let value = money.values()[i];
                    (row.value, row.low, row.high) = (value, value, value);
                }
                row
            })
            .collect();
        Self::from_rows(rows, Schema::Founding)
    }

    /// The founding table with the six disposable tiny overrides and the
    /// tiny upgrade terms, each bound with low = high = value.
    pub fn founding_tiny(money: SafetyMoney) -> Result<Self, Error> {
        let table = Self::founding(money)?.with_values(&TINY_OVERRIDES)?;
        let mut rows = table.rows().to_vec();
        for (file, name, value) in TINY_UPGRADE_TERMS {
            let row = rows
                .iter_mut()
                .find(|row| (row.file, row.name.as_str()) == (file, name))
                .expect("founding upgrade row");
            (row.value, row.low, row.high) = (value, value, value);
        }
        Self::from_rows(rows, Schema::Founding)
    }

    /// Require exactly the starting founding inventory of one genesis model
    /// profile: the 176-row inventory with the six tiny overrides only on
    /// the tiny profile, Version (8,8,8), the fixed additions and this
    /// table's own six money terms. Schema, ranges and joint predicates alone
    /// admit the other profile's puzzle values as well.
    ///
    /// The production table also binds the InitialWork measured at founding
    /// (06 Network measurements): its own InitialWork value within the row
    /// range and WorkMin..=WorkMax, with every other row the production
    /// reference. The tiny table admits only its fixed overrides.
    pub fn check_founding_profile(&self, tiny: bool) -> Result<(), Error> {
        let terms = self
            .founding_terms()
            .ok_or(Error::InvalidValue("founding parameter table"))?;
        let required = if tiny {
            Some(Self::founding_tiny(terms.money)?)
        } else {
            let work = self.required_value(6, "InitialWork");
            Self::founding(terms.money)?
                .with_values(&[(6, "InitialWork", work)])
                .ok()
        };
        if required.as_ref() != Some(self) {
            return Err(Error::InvalidValue("founding profile parameters"));
        }
        Ok(())
    }

    /// The production founding table of these money terms with the
    /// InitialWork measured at founding and every other row unchanged.
    pub fn founding_measured(money: SafetyMoney, initial_work: u64) -> Result<Self, Error> {
        Self::founding(money)?.with_values(&[(6, "InitialWork", u128::from(initial_work))])
    }

    /// Decode a table selected by an authenticated founding definition.
    pub fn decode_founding(raw: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(raw);
        let table = Self::decode_schema(&mut reader, Schema::Founding)?;
        if reader.remaining() != 0 {
            return Err(Error::InvalidValue("trailing founding parameter bytes"));
        }
        Ok(table)
    }

    pub fn is_founding(&self) -> bool {
        self.schema() == Schema::Founding
    }

    /// The founding Pool policy of a founding table, None for any earlier
    /// schema. The founding derivation binds the model profile to both the
    /// table and the Pool policy: the production founding table, with the
    /// reference or a measured InitialWork, founds on policy 3 and every
    /// other founding table (the tiny profile) on 2.
    pub fn founding_policy(&self) -> Option<u16> {
        if !self.is_founding() {
            return None;
        }
        Some(if self.check_founding_profile(false).is_ok() {
            nacre_codec::exam::TEXT_POLICY
        } else {
            nacre_codec::exam::SAFETY_POLICY
        })
    }

    /// The founding safety terms, or None for any earlier schema.
    pub fn founding_terms(&self) -> Option<FoundingTerms> {
        if !self.is_founding() {
            return None;
        }
        let r = |file, name| self.required_value(file, name);
        let n = |file, name| u64::try_from(r(file, name)).expect("fixed founding row");
        Some(FoundingTerms {
            money: SafetyMoney {
                fund_bps: r(7, "SafetyFundBps"),
                finder_bps: r(7, "SafetyFinderBps"),
                finder_minimum: r(7, "FinderMinimum"),
                repair_payment: r(7, "RepairPayment"),
                author_pledge: r(7, "AuthorPledge"),
                reporter_principal: r(7, "ReporterPrincipal"),
            },
            coverage_page: n(6, "CoveragePage"),
            review_blocks: n(7, "ReviewBlocks"),
            vest_step: n(7, "VestStep"),
            vest_steps: n(7, "VestSteps"),
            safety_commits: n(8, "SafetyCommits"),
            safety_opens: n(8, "SafetyOpens"),
            safety_lifetime: n(8, "SafetyLifetime"),
            stable_max: n(14, "StableMax"),
        })
    }

    /// The 10 §3 bootstrap period and sustained-support count: the two
    /// fixed founding rows, or bootstrap 0 and streak 1 without them.
    pub fn upgrade_terms(&self) -> crate::UpgradeTerms {
        let mut terms = crate::UpgradeTerms::default();
        if let Some(bootstrap) = self.value(10, "UpgradeBootstrap") {
            terms.bootstrap = u64::try_from(bootstrap).expect("fixed founding row");
        }
        if let Some(streak) = self.value(10, "UpgradeStreak") {
            terms.streak = u8::try_from(streak).expect("fixed founding row");
        }
        terms
    }

    pub fn hash(&self) -> Hash {
        hash_object(HashContext::Parameters, self)
    }

    pub(crate) fn required_value(&self, file: u8, name: &str) -> u128 {
        self.value(file, name)
            .expect("complete parameter inventory")
    }

    fn validate_joint_constraints(&self) -> Result<(), Error> {
        let c = |name| self.required_value(6, name);
        let r = |name| self.required_value(7, name);
        let tx = |name| self.required_value(8, name);
        let median = c("Median");
        let register = c("RegisterBlocks");
        let delay = self.required_value(5, "ExamDelay");
        let trial = c("TrialBlocks");
        let finality = c("Finality");
        let maturity = r("Maturity");
        let winners = c("Winners");
        let arithmetic = Error::InvalidValue("parameter arithmetic");
        let add = |a: u128, b: u128| a.checked_add(b).ok_or(arithmetic.clone());
        let mul = |a: u128, b: u128| a.checked_mul(b).ok_or(arithmetic.clone());
        let earliest = add(add(register, delay)?, add(c("K"), 2)?)?;
        let retention = maturity.max(add(finality, 1)?).max(add(trial, finality)?);
        if !(c("WorkMin")..=c("WorkMax")).contains(&c("InitialWork"))
            || median.is_multiple_of(2)
            // Only the legacy periodic work row has a width predicate.
            || self
                .value(6, "WorkWindow")
                .is_some_and(|window| window < median)
            || c("BlockDrift") < mul(add(median / 2, 1)?, c("BlockMillis"))?
            || earliest > trial
            || mul(register, c("Registrations"))? < winners
            || winners == 0
            || c("DeliveryDown") == 0
            || c("DeliveryDown") >= c("DeliveryUp")
            || c("DeliveryUp") > c("DeliveryWindow")
            || c("UnbondedBudget") > c("ScoreUnit")
            || !(c("Floor")..=c("TargetMax")).contains(&c("InitialTarget"))
            || c("SampleNumerator") > c("SampleDenominator")
            || (c("Version") == 7) != self.outcome_enabled()
            || (self.outcome_enabled()
                && (c("SampleNumerator"), c("SampleDenominator"), c("SampleMin")) != (1, 32, 1))
            || maturity <= finality
            || c("Retain") < retention
            || tx("ExamPosts") > 8
            || tx("ExamPostBytes") > tx("SignedTxBytes")
            || c("MessageLimit") < 1_048_646
        {
            return Err(Error::InvalidValue("06 joint parameter constraints"));
        }
        if self.is_founding() {
            self.validate_founding_constraints()?;
        }
        // 07 imposes the base-rate range, fee limit ratio, and bond coverage.
        let a = r("ReporterNumerator");
        let d = r("ReporterDenominator");
        if !(r("BaseMin")..=r("BaseMax")).contains(&r("BaseInitial"))
            || r("FeeLimit") != mul(2, r("FeeTarget"))?
            || a == 0
            || a >= d
            || d > r("ScoreBond")
            || mul(r("BondFactor"), d - a)? <= d
        {
            return Err(Error::InvalidValue("07 joint parameter constraints"));
        }
        self.validate_minimum_improvement()
    }

    /// The founding catalog replaces policy equality by `OutcomeEnabled=0`
    /// with the fixed 1/32 sample, and requires W > Finality and the
    /// self-report cycle bound on the bound money.
    fn validate_founding_constraints(&self) -> Result<(), Error> {
        let c = |name| self.required_value(6, name);
        let terms = self.founding_terms().expect("founding schema");
        if self.outcome_enabled()
            || (c("SampleNumerator"), c("SampleDenominator"), c("SampleMin")) != (1, 32, 1)
            || u128::from(terms.review_blocks) <= c("Finality")
        {
            return Err(Error::InvalidValue("founding joint parameter constraints"));
        }
        // Both upgrade rows take the production values or both the tiny ones.
        let upgrade = self.upgrade_terms();
        if upgrade != crate::UpgradeTerms::FOUNDING && upgrade != crate::UpgradeTerms::default() {
            return Err(Error::InvalidValue("founding upgrade rows"));
        }
        terms.money.check()
    }

    // 06 requires one usable first-use Single(Hybrid) path. The ledger
    // checks the actual rules and witness combinations at admission.
    fn validate_minimum_improvement(&self) -> Result<(), Error> {
        let c = |name| self.required_value(6, name);
        let edit = |name| self.required_value(4, name);
        const KEY: u128 = 1 + 1952 + 32;
        const WITNESS: u128 = 1 + 3309 + 64;
        const AUTHORITY: u128 = 2 + 1 + 1 + (1 + KEY) + 1 + WITNESS;
        const COUNTED_AUTHORITY: u128 = AUTHORITY + (AUTHORITY.ilog2() / 7 + 1) as u128;
        const HEADER: u128 = 591 + 32 + WITNESS;
        const DECLARATION: u128 = 13 + 27; // v2 framing and one rank-one Use
        const COMMIT: u128 = 244 + DECLARATION + COUNTED_AUTHORITY + 1;
        const REVEAL: u128 = 230 + COUNTED_AUTHORITY;
        const PAYLOAD: u128 = 76; // one-cell Replace with a minimal Script Recipe
        // The commitment is in an earlier registration block. The carrying
        // body includes one accepted opening and a full 1544-row pair.
        let segments = c("Segments");
        let count_bytes = if segments < 128 { 1 } else { 2 }; // 1..=1024
        let fixed = 2 + 4 + 184 + 2 + count_bytes + 32 + 1 + REVEAL + 56 + 2 + 70_984;
        let body = segments
            .checked_mul(32)
            .and_then(|ends| fixed.checked_add(ends))
            .ok_or(Error::InvalidValue("delay proof size"))?;
        if KEY > c("KeyBytes")
            || WITNESS > c("SigBytes")
            || AUTHORITY > c("AuthorityBytes")
            || HEADER > c("HeaderBytes")
            || DECLARATION > edit("DeclarationBytes")
            || COMMIT > c("CommitBytes")
            || COMMIT + 1 > c("RegistrationBytes")
            || REVEAL > c("RevealBytes")
            || body > c("BodyBase") + (1 << 20)
            || body.checked_add(HEADER + PAYLOAD).is_none_or(|size| {
                size > c("HeaderBytes") + c("BodyBase") + (1 << 20) + c("PayloadUnit")
            })
            || PAYLOAD > c("PayloadUnit")
            || edit("TextBytes") < 4
        {
            return Err(Error::InvalidValue("minimum improvement capacity"));
        }
        Ok(())
    }
}

fn validate_rows(rows: &[ParameterRow], schema: Schema) -> Result<(), Error> {
    if rows.len() != schema.definitions().count() {
        return Err(Error::InvalidValue("parameter row count"));
    }
    let mut keys = BTreeSet::new();
    for row in rows {
        let key = (row.file, row.name.as_str());
        if !keys.insert(key) {
            return Err(Error::InvalidValue("duplicate parameter key"));
        }
        let def = schema
            .definitions()
            .find(|def| (def.file, def.name) == key)
            .ok_or(Error::InvalidValue("unsupported parameter key"))?;
        if schema == Schema::Prepared
            && key == (6, "Version")
            && (row.value, row.low, row.high) == (7, 7, 7)
            && row.unit.as_str() == def.unit
        {
            continue;
        }
        if schema == Schema::Founding
            && let Some(money) = MONEY_RANGES
                .iter()
                .find(|money| (money.file, money.name) == key)
        {
            // Each money row carries its one bound value, with no range.
            if row.low != row.value
                || row.high != row.value
                || row.unit.as_str() != money.unit
                || !(money.low..=money.high).contains(&row.value)
            {
                return Err(Error::InvalidValue("founding money row"));
            }
            continue;
        }
        if schema == Schema::Founding
            && let Some(&(_, _, tiny)) = TINY_UPGRADE_TERMS
                .iter()
                .find(|(file, name, _)| (*file, *name) == key)
        {
            // The production value or, on the tiny profile, the tiny one;
            // the exact profile check selects which.
            if row.low != row.value
                || row.high != row.value
                || row.unit.as_str() != def.unit
                || (row.value != def.value && row.value != tiny)
            {
                return Err(Error::InvalidValue("founding upgrade row"));
            }
            continue;
        }
        if row.low != def.low
            || row.high != def.high
            || row.unit.as_str() != def.unit
            || !(def.low..=def.high).contains(&row.value)
        {
            return Err(Error::InvalidValue("parameter value, range or unit"));
        }
    }
    Ok(())
}

impl Encode for ParameterTable {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.rows.encode(out);
    }
}

impl Decode for ParameterTable {
    const MIN_ENCODED_LEN: usize = 3;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::decode_schema(reader, Schema::Prepared)
    }
}

impl ParameterTable {
    fn decode_schema(reader: &mut Reader<'_>, schema: Schema) -> Result<Self, Error> {
        let before = reader.remaining();
        require_version(reader, 1)?;
        let rows = SortedSet::decode(reader)?;
        let length = before - reader.remaining();
        if length > MAX_TABLE_BYTES {
            return Err(Error::LengthLimit {
                length: length as u64,
                max: MAX_TABLE_BYTES,
            });
        }
        validate_rows(rows.as_slice(), schema)?;
        let table = Self { rows };
        table.validate_joint_constraints()?;
        Ok(table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_improvement_uses_the_rank_one_declaration_wire_size() {
        let wire = include_bytes!("../../../sidecar/test/fixtures/rank-one-declaration.nbe");
        let mut rows = ParameterTable::default().rows().to_vec();
        // Exercise the size estimate below the frozen schema bounds.
        let mut with_limit = |file, name, limit| {
            rows.iter_mut()
                .find(|row| row.file == file && row.name.as_str() == name)
                .unwrap()
                .value = limit;
            rows.sort_by_cached_key(Encode::encode_to_vec);
            ParameterTable {
                rows: SortedSet::new(rows.clone()).unwrap(),
            }
            .validate_minimum_improvement()
        };
        assert_eq!(wire.len(), 40);
        for (file, name, minimum) in [
            (4, "DeclarationBytes", wire.len() as u128),
            (6, "CommitBytes", 5_652),
            (6, "RegistrationBytes", 5_653),
        ] {
            assert_eq!(
                with_limit(file, name, minimum - 1),
                Err(Error::InvalidValue("minimum improvement capacity"))
            );
            assert_eq!(with_limit(file, name, minimum), Ok(()));
            assert_eq!(with_limit(file, name, minimum + 1), Ok(()));
        }
    }
}
