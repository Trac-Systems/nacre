//! The complete format-1 numeric inventory, expanded from 06 and each owner.
//!
//! This is the supported schema. The network supplies the actual values within
//! these ranges. Names, file numbers, bounds and units are part of the schema.

use nacre_rewards::{
    AUTHOR_PLEDGE, FINDER_MINIMUM, MONEY_BOUNDS, MoneyBound, REPAIR_PAYMENT, REPORTER_PRINCIPAL,
    REVIEW_BLOCKS, SAFETY_FINDER_BPS, SAFETY_FUND_BPS, VEST_STEP, VEST_STEP_COUNT,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParameterDefinition {
    pub file: u8,
    pub name: &'static str,
    pub value: u128,
    pub low: u128,
    pub high: u128,
    pub unit: &'static str,
}

const fn ranged(
    file: u8,
    name: &'static str,
    value: u128,
    low: u128,
    high: u128,
    unit: &'static str,
) -> ParameterDefinition {
    ParameterDefinition {
        file,
        name,
        value,
        low,
        high,
        unit,
    }
}

const fn fixed(
    file: u8,
    name: &'static str,
    value: u128,
    unit: &'static str,
) -> ParameterDefinition {
    ranged(file, name, value, value, value, unit)
}

/// The 06 work row of the legacy 160-row schema, whose definition commits
/// the periodic adjustment. Current definitions bind WorkMemory instead.
pub(crate) const LEGACY_WORK_WINDOW: ParameterDefinition =
    ranged(6, "WorkWindow", 120, 32, 2_016, "blocks");

pub const PARAMETER_DEFINITIONS: &[ParameterDefinition] = &[
    // 04 Parameters and 06’s 04 index.
    fixed(4, "Version", 2, "version"),
    fixed(4, "Operations", 65_536, "elements"),
    fixed(4, "Axes", 3, "elements"),
    fixed(4, "Uses", 131_072, "elements"),
    fixed(4, "DeclarationBytes", 8_388_608, "bytes"),
    fixed(4, "Cells", 1_073_741_824, "cells"),
    fixed(4, "Rank", 64, "elements"),
    fixed(4, "StructuralCells", 2_147_483_648, "cells"),
    ranged(4, "RecipeBytes", 65_536, 1_024, 262_144, "bytes"),
    ranged(4, "Probes", 64, 1, 256, "elements"),
    ranged(4, "Data", 128, 1, 1_024, "elements"),
    ranged(4, "Requests", 256, 1, 1_024, "elements"),
    ranged(4, "TextBytes", 256, 1, 1_024, "bytes"),
    ranged(4, "LocatorBytes", 1_024, 1, 4_096, "bytes"),
    ranged(4, "ConfigBytes", 4_096, 1, 16_384, "bytes"),
    ranged(4, "SettingsBytes", 16_384, 1, 65_536, "bytes"),
    ranged(4, "RefBytes", 1_073_741_824, 1, 4_294_967_296, "bytes"),
    ranged(4, "CellsPerTick", 1_281, 1, 4_294_967_296, "cells-per-tick"),
    fixed(4, "GrowthCells", 549_913_472, "cells"),
    fixed(4, "GrowthCellsPerTick", 5_124, "cells-per-tick"),
    // 05 entries explicitly imported by 06.
    fixed(5, "ExamDelay", 2, "blocks"),
    ranged(5, "LossMargin", 42_949_673, 0, 4_294_967_296, "ticks05"),
    ranged(5, "GradedMargin", 21_474_836, 0, 4_294_967_296, "ticks05"),
    ranged(5, "StrictMargin", 0, 0, 4_294_967_296, "ticks05"),
    ranged(5, "OutcomeEnabled", 0, 0, 1, "flag"),
    fixed(5, "OutcomeBuild", 134_217_728, "raw-work"),
    fixed(5, "OutcomeCheck", 134_217_728, "raw-work"),
    fixed(5, "OutcomeJobs", 16, "entries"),
    fixed(5, "OutcomeLongJobs", 64, "entries"),
    fixed(5, "OutcomeProbes", 16, "entries"),
    fixed(5, "OutcomeMaxScale", 8_192, "ratio"),
    fixed(5, "OutcomeHeights", 96, "blocks"),
    fixed(5, "OutcomePass", 12, "entries"),
    fixed(5, "OutcomeWindows", 2, "windows"),
    fixed(5, "OutcomeWeightNumerator", 1, "ratio"),
    fixed(5, "OutcomeWeightDenominator", 16, "ratio"),
    fixed(5, "OutcomeMarginNumerator", 1, "ratio"),
    fixed(5, "OutcomeMarginDenominator", 64, "ratio"),
    // 06 parameters.
    fixed(6, "Version", 6, "version"),
    fixed(6, "Rows", 8_192, "rows"),
    fixed(6, "Label", 64, "bytes"),
    fixed(6, "TableBytes", 2_097_152, "bytes"),
    ranged(6, "ListLimit", 16_777_216, 1_024, 67_108_864, "elements"),
    ranged(
        6,
        "ObjectLimit",
        268_435_456,
        1_048_576,
        1_073_741_824,
        "bytes",
    ),
    ranged(6, "MessageLimit", 16_777_216, 65_536, 268_435_456, "bytes"),
    fixed(6, "GenesisBytes", 512, "bytes"),
    ranged(6, "HeaderBytes", 65_536, 16_384, 262_144, "bytes"),
    fixed(6, "BodyBase", 33_554_432, "bytes"),
    ranged(6, "KeyBytes", 4_096, 2_048, 16_384, "bytes"),
    ranged(6, "SigBytes", 8_192, 4_096, 32_768, "bytes"),
    ranged(6, "AuthorityBytes", 32_768, 8_192, 131_072, "bytes"),
    fixed(6, "CommitBytes", 9_437_184, "bytes"),
    ranged(6, "RevealBytes", 65_536, 16_384, 262_144, "bytes"),
    fixed(6, "RegistrationBytes", 16_777_216, "bytes"),
    fixed(6, "Registrations", 4, "entries"),
    ranged(6, "Median", 11, 3, 31, "timestamps"),
    fixed(6, "BlockDrift", 14_400_000, "ms"),
    fixed(6, "WorkMemory", 11, "blocks"),
    ranged(
        6,
        "InitialWork",
        6_000_000,
        1,
        9_223_372_036_854_775_808,
        "work",
    ),
    ranged(6, "WorkMin", 1_024, 1, 4_294_967_296, "work"),
    ranged(
        6,
        "WorkMax",
        281_474_976_710_656,
        4_294_967_296,
        9_223_372_036_854_775_808,
        "work",
    ),
    ranged(6, "K", 2, 2, 64, "blocks"),
    ranged(6, "TrialBlocks", 18, 4, 1_024, "blocks"),
    ranged(6, "RegisterBlocks", 2, 1, 32, "blocks"),
    fixed(6, "ImprovementBlocks", 1, "blocks"),
    ranged(6, "Segments", 1_024, 1, 1_024, "hashes"),
    ranged(6, "Steps", 16_777_216, 1, 16_777_216, "hashes"),
    ranged(6, "StampBits", 20, 8, 40, "bits"),
    ranged(6, "StructureBits", 4, 0, 16, "bits"),
    ranged(6, "FreeBits", 4, 1, 16, "bits"),
    fixed(6, "Winners", 8, "commitments"),
    fixed(6, "DeliveryWindow", 144, "blocks"),
    fixed(6, "DeliveryUp", 8, "blocks"),
    fixed(6, "DeliveryDown", 4, "blocks"),
    ranged(6, "SamplePairs", 4, 1, 64, "comparisons"),
    fixed(6, "CheckBudget", 1_120_000_000_000_000, "check-work"),
    fixed(6, "CheckLoad", 500, "check-work-per-byte"),
    fixed(6, "UnbondedBudget", 300_000_000_000_000, "raw-work"),
    ranged(6, "SampleNumerator", 1, 1, 1_024, "ratio"),
    ranged(6, "SampleDenominator", 32, 1, 1_024, "ratio"),
    ranged(6, "SampleMin", 1, 1, 32, "items"),
    fixed(6, "ScoreUnit", 720_000_000_000_000, "raw-work"),
    fixed(6, "PayloadUnit", 4_294_967_296, "bytes"),
    fixed(6, "PositionUnit", 32_768, "positions"),
    fixed(6, "ProductUnit", 4_294_967_296, "products"),
    fixed(6, "ZScore", 8, "errors"),
    ranged(6, "Floor", 4_295, 1, 4_294_967_296, "ticks05"),
    ranged(6, "InitialTarget", 17_180, 1, 4_294_967_296, "ticks05"),
    ranged(
        6,
        "TargetMax",
        9_223_372_036_854_775_807,
        1,
        9_223_372_036_854_775_807,
        "ticks05",
    ),
    fixed(6, "BlockMillis", 600_000, "ms"),
    ranged(6, "Window", 144, 12, 2_016, "improvements"),
    ranged(6, "BlockTx", 8_192, 1, 65_536, "transactions"),
    fixed(6, "Finality", 24, "descendants"),
    ranged(6, "Retain", 100, 32, 4_096, "blocks"),
    // 07 Parameters and 06's 07 index.
    fixed(7, "Version", 2, "version"),
    fixed(7, "Coin", 100_000_000, "units"),
    fixed(7, "Peak", 5_000_000_000, "units"),
    fixed(7, "Ramp", 12_960, "blocks"),
    fixed(7, "HalfLife", 210_000, "blocks"),
    fixed(7, "Epoch", 2016, "blocks"),
    fixed(7, "Year", 52_560, "blocks"),
    fixed(7, "TailNumerator", 1, "ratio"),
    fixed(7, "TailDenominator", 100, "ratio"),
    fixed(7, "BlockPay", 25_000_000, "units"),
    fixed(7, "ProducerDivisor", 8, "ratio"),
    fixed(7, "Rates", 3358, "entries"),
    fixed(7, "Checks", 7, "entries"),
    fixed(7, "TableBytes", 65_536, "bytes"),
    ranged(7, "Maturity", 100, 6, 4096, "blocks"),
    ranged(
        7,
        "BaseInitial",
        1,
        1,
        1_000_000_000_000,
        "units-per-million-work",
    ),
    ranged(
        7,
        "BaseMin",
        1,
        1,
        1_000_000_000_000,
        "units-per-million-work",
    ),
    ranged(
        7,
        "BaseMax",
        1_000_000_000_000,
        1,
        1_000_000_000_000,
        "units-per-million-work",
    ),
    ranged(7, "FeeTarget", 8_388_608, 1024, 1_073_741_824, "work"),
    ranged(7, "FeeLimit", 16_777_216, 2048, 2_147_483_648, "work"),
    ranged(7, "Adjustment", 8, 2, 64, "ratio"),
    ranged(7, "CommitBase", 1000, 1, 100_000_000, "units"),
    ranged(7, "CommitUse", 100, 1, 1_000_000, "units"),
    ranged(7, "CommitStructure", 100_000, 1, 100_000_000, "units"),
    ranged(7, "FreeTrial", 3, 1, 16, "trials"),
    ranged(7, "ScoreBond", 1_000_000, 1, 100_000_000_000, "units"),
    ranged(7, "BondFactor", 2, 2, 16, "ratio"),
    ranged(7, "ReporterNumerator", 1, 1, 100, "ratio"),
    ranged(7, "ReporterDenominator", 4, 2, 100, "ratio"),
    // 08 §10. First-use deposits are max(1, ceil(64 x B / 1000000)) per
    // byte at the parent rate B; the row fixes the 64 work per byte.
    fixed(8, "state_deposit_per_byte", 64, "work-per-byte"),
    fixed(8, "min_account_balance", 2, "units"),
    fixed(8, "TxUnits", 8_000_000, "work"),
    ranged(8, "ScoreDeposit", 100_000, 1, 1_000_000_000, "units"),
    fixed(8, "ExamPosts", 4, "transactions"),
    fixed(8, "ExamPostBytes", 32_768, "bytes"),
    ranged(8, "ExamDeposit", 1_000_000, 1, 1_000_000_000, "units"),
    fixed(8, "SignedTxBytes", 65_536, "bytes"),
    fixed(8, "LargeTxBytes", 196_608, "bytes"),
    fixed(8, "StateValueBytes", 1_048_576, "bytes"),
    fixed(8, "LedgerProofBytes", 2_097_152, "bytes"),
    fixed(8, "Intrinsic", 1000, "work"),
    fixed(8, "SignedByte", 16, "work-per-byte"),
    fixed(8, "Dispatch", 1000, "work"),
    fixed(8, "BatchOutput", 1000, "work"),
    fixed(8, "WriteByte", 64, "work-per-byte"),
    fixed(8, "FuelDivisor", 100, "fuel-per-work"),
    fixed(8, "day_blocks", 144, "blocks"),
    fixed(8, "RecoveryDelayMax", 52_560, "blocks"),
    fixed(8, "StakeDelayMax", 52_560, "blocks"),
    fixed(8, "SessionCount", 16, "entries"),
    fixed(8, "BountyWindow", 16, "blocks"),
    fixed(8, "BountyDivisor", 10, "divisor"),
    fixed(8, "NameYear", 52_560, "blocks"),
    fixed(8, "NameGrace", 4320, "blocks"),
    fixed(8, "NamePrice3", 1_000_000_000, "units"),
    fixed(8, "NamePrice4", 100_000_000, "units"),
    fixed(8, "NamePrice5", 10_000_000, "units"),
    fixed(8, "NamePrice6Plus", 1_000_000, "units"),
    // 09 Parameters.
    fixed(9, "PurposeBytes", 32, "bytes"),
    fixed(9, "AuthenticatorBytes", 512, "bytes"),
    fixed(9, "ClientDataBytes", 1024, "bytes"),
    // 10 Parameters.
    fixed(10, "upgrade_window", 2016, "blocks"),
    fixed(10, "lock_in_threshold", 90, "percent"),
    fixed(10, "refund_threshold", 10, "percent"),
    fixed(10, "max_timeout", 26, "windows"),
    fixed(10, "activation_delay", 1, "windows"),
    fixed(10, "proposal_deposit", 10_000_000_000, "units"),
    fixed(10, "min_rotation_window", 52_560, "blocks"),
    fixed(10, "DocumentBytes", 1_048_576, "bytes"),
    ranged(
        10,
        "StageBytes",
        8_589_934_592,
        8_589_934_592,
        35_184_372_088_832,
        "bytes",
    ),
    ranged(
        10,
        "StageObjects",
        2_000_000,
        2_000_000,
        536_870_912,
        "objects",
    ),
    ranged(10, "StageParts", 2_100_000, 2_100_000, 570_425_344, "parts"),
    // 14 Parameters.
    fixed(14, "min_provider_bond", 100_000_000_000, "units"),
    fixed(14, "tab_grace", 144, "blocks"),
    fixed(14, "tau_logit", 0, "raw-Q16.16"),
    fixed(14, "tau_cdf", 0, "raw-UQ2.30"),
    fixed(14, "max_dispute_tokens", 32_768, "tokens"),
    fixed(14, "dispute_window", 16, "blocks"),
    fixed(14, "challenge_escrow", 1_000_000, "units"),
    fixed(14, "freeze_blocks", 4032, "blocks"),
    fixed(14, "PriceDivisor", 1_000_000, "tokens"),
    fixed(14, "ReporterDivisor", 2, "divisor"),
];

/// The 06 Version triple of the founding safety catalog.
pub const FOUNDING_VERSION: u128 = 8;

/// A 07 row with the name, value, inclusive range and unit of one founding
/// money or vesting bound. The bounds are defined once, with the money
/// arithmetic, in the rewards crate.
const fn money_range(bound: MoneyBound) -> ParameterDefinition {
    ranged(
        7,
        bound.name,
        bound.default,
        bound.low,
        bound.high,
        bound.unit,
    )
}

/// The same row as a fixed founding row: low = high = value.
const fn money_fixed(bound: MoneyBound) -> ParameterDefinition {
    fixed(7, bound.name, bound.default, bound.unit)
}

/// The seventeen fixed rows the founding catalog adds to the 176-row inventory.
/// The six monetary rows carry their bound values, as in [`MONEY_RANGES`].
/// AuthorVesting exists only as this fixed founding row.
pub const FOUNDING_ADDITIONS: [ParameterDefinition; 17] = [
    fixed(6, "CoveragePage", 4, "entries"),
    fixed(7, "AuthorVesting", 1, "flag"),
    money_fixed(REVIEW_BLOCKS),
    money_fixed(VEST_STEP),
    money_fixed(VEST_STEP_COUNT),
    money_fixed(SAFETY_FUND_BPS),
    money_fixed(SAFETY_FINDER_BPS),
    money_fixed(FINDER_MINIMUM),
    money_fixed(REPAIR_PAYMENT),
    money_fixed(AUTHOR_PLEDGE),
    money_fixed(REPORTER_PRINCIPAL),
    fixed(8, "SafetyCommits", 4, "transactions"),
    fixed(8, "SafetyOpens", 1, "transactions"),
    fixed(8, "SafetyLifetime", 32, "blocks"),
    fixed(10, "UpgradeBootstrap", 52_560, "blocks"),
    fixed(10, "UpgradeStreak", 3, "windows"),
    fixed(14, "StableMax", 4032, "blocks"),
];

/// The inclusive range of each monetary founding row, in table order. Each
/// range holds only the row's bound value: low = high = value.
pub const MONEY_RANGES: [ParameterDefinition; 6] = [
    money_range(MONEY_BOUNDS[0]),
    money_range(MONEY_BOUNDS[1]),
    money_range(MONEY_BOUNDS[2]),
    money_range(MONEY_BOUNDS[3]),
    money_range(MONEY_BOUNDS[4]),
    money_range(MONEY_BOUNDS[5]),
];
