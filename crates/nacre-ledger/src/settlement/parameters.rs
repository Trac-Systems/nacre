//! Settlement's projection of the 06 parameter inventory.
use nacre_codec::{Decode, Error, Hash, HashContext, SortedSet, Versioned, h};
use nacre_rewards::{self as rewards, CommitmentParameters, FeeParameters, SafetyTerms};
use nacre_rules::{
    FOUNDING_ADDITIONS, FOUNDING_VERSION, MAX_ROWS, MAX_TABLE_BYTES, PARAMETER_DEFINITIONS,
    ParameterRow, ParameterTable,
    grants::{GrantParameters, STORED_ROWS},
    trials::TrainingVersion,
};
use std::collections::BTreeMap;

/// The founding safety money terms of a founding table (16 Founding
/// amounts), read through the founding selector itself: the complete
/// 193-row schema with every money row bound once. There is no optional,
/// partial or ranged money row and no runtime fallback.
fn founding_safety(bytes: &[u8], finality: u64) -> Result<SafetyTerms, Error> {
    let terms = ParameterTable::decode_founding(bytes)?
        .founding_terms()
        .ok_or(Error::InvalidValue("founding money terms"))?
        .safety();
    terms
        .validate(finality)
        .map_err(|_| Error::InvalidValue("founding money terms"))?;
    Ok(terms)
}

use crate::{AuthorityPolicy, EXAM_DELAY, EXAM_POST_BYTES, EXAM_POSTS, TX_UNITS};

/// Origin terms and the hash of the full authenticated table.
#[derive(Clone, Copy, Debug)]
pub struct SettlementParameters {
    id: Hash,
    policy: AuthorityPolicy,
    pub(super) fees: FeeParameters,
    pub commitment: CommitmentParameters,
    pub(super) edits: u64,
    pub(super) finality: u64,
    pub(super) block_tx: u64,
    pub(super) score_budget: u128,
    pub(super) first_offset: u64,
    pub(crate) trial_blocks: u64,
    pub(super) register_blocks: u64,
    pub(crate) exam_deposit: u128,
    pub(crate) deposit_rate: u128,
    pub(super) score_deposit: u128,
    pub(super) bounty_window: u64,
    pub(super) bounty_divisor: u128,
    pub mining: GrantParameters,
    /// The founding safety money profile, selected at genesis by the
    /// founding table. Plain tables keep one unlock height for author
    /// awards and have no pledge, fund or collection.
    pub(crate) safety: Option<SafetyTerms>,
    /// Logical rows of one founding comparison under the table's founding
    /// Pool policy: 1008 under policy 3 and 1552 under policy 2.
    pub(crate) founding_rows: Option<u64>,
}

impl SettlementParameters {
    pub fn hash(&self) -> Hash {
        self.id
    }

    /// The 06 block version of these terms: 6 under policy 0, 7 once
    /// answer credit is enabled and 8 for the founding table. Signed score
    /// prefixes use the same version. Row arithmetic keeps the training
    /// rules of [`Self::policy_version`].
    pub fn block_version(&self) -> u16 {
        self.policy.training_wire_version()
    }

    /// The founding safety money terms, when the genesis table selects them.
    pub fn safety(&self) -> Option<&SafetyTerms> {
        self.safety.as_ref()
    }

    /// Rows of one founding comparison under the founding Pool policy, or
    /// None before the founding rules.
    pub fn founding_rows(&self) -> Option<u64> {
        self.founding_rows
    }

    /// The founding catalog requires the safety money profile.
    pub fn require_safety(&self) -> Result<&SafetyTerms, Error> {
        self.safety
            .as_ref()
            .ok_or(Error::InvalidValue("founding table required"))
    }

    pub fn is_active(&self) -> bool {
        self.policy.training_version == TrainingVersion::Active
    }

    pub(crate) fn policy_version(&self) -> TrainingVersion {
        self.policy.training_version
    }

    /// Storage deposit rate per byte for new leaves and first auth funding,
    /// as charged for grant setup: max(1, ceil(64 x B / 1000000)) at the
    /// parent rate B. Unbound terms carry the rate at BaseInitial.
    pub fn deposit_rate(&self) -> u128 {
        self.deposit_rate
    }

    /// The same terms with the first-use deposit rate of parent rate `base`.
    /// Stored leaves keep their own rate for resizing and refunds.
    pub fn at_base_rate(&self, base: u128) -> Result<Self, rewards::Error> {
        let mut terms = *self;
        terms.policy = self.policy.at_base_rate(base)?;
        terms.deposit_rate = terms.policy.deposit_rate;
        Ok(terms)
    }

    pub fn authority_policy(&self) -> AuthorityPolicy {
        self.policy
    }

    /// The rules layer must first validate the entire 06 schema, units,
    /// ranges and joint constraints. Decode the same canonical bytes here
    /// so active and historical parameters cannot be mixed or defaulted.
    pub fn from_checked_table(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_TABLE_BYTES {
            return Err(Error::LengthLimit {
                length: bytes.len() as u64,
                max: MAX_TABLE_BYTES,
            });
        }
        let rows = Versioned::<SortedSet<ParameterRow, MAX_ROWS>, 1>::decode_exact(bytes)?.0;
        let mut values = BTreeMap::new();
        for row in rows.as_slice() {
            if !(row.low..=row.high).contains(&row.value)
                || values
                    .insert((row.file, row.name.as_str()), row.value)
                    .is_some()
            {
                return Err(Error::InvalidValue("invalid or duplicate parameter"));
            }
        }
        let value = |file, name: &str| {
            values
                .get(&(file, name))
                .copied()
                .ok_or(Error::InvalidValue("missing settlement parameter"))
        };
        let small = |file, name: &str| {
            u64::try_from(value(file, name)?)
                .map_err(|_| Error::InvalidValue("settlement parameter width"))
        };
        // The 06 Version selects the schema: the 176-row plain table, or
        // the 193-row founding table, which alone carries the safety money.
        let founding = value(6, "Version")? == FOUNDING_VERSION;
        let added = if founding {
            FOUNDING_ADDITIONS.len()
        } else {
            0
        };
        let count = PARAMETER_DEFINITIONS.len() + added;
        if rows.as_slice().len() != count {
            return Err(Error::InvalidValue("settlement parameter count"));
        }
        let (safety, founding_rows) = if founding {
            let policy = ParameterTable::decode_founding(bytes)?
                .founding_policy()
                .ok_or(Error::InvalidValue("founding Pool policy"))?;
            (
                Some(founding_safety(bytes, small(6, "Finality")?)?),
                Some(nacre_codec::exam::rows(policy) as u64),
            )
        } else {
            (None, None)
        };
        // Only the Version triple and OutcomeEnabled differ between the two
        // plain columns. The order owner admits an enabled table only after
        // a checked scheduled transition, never at genesis. The founding
        // table keeps answers disabled.
        if !matches!(
            (value(6, "Version")?, value(5, "OutcomeEnabled")?),
            (6, 0) | (7, 1) | (8, 0)
        ) || value(7, "Version")? != u128::from(rewards::VERSION)
            || value(7, "BlockPay")? != rewards::BLOCK_PAY
            || value(7, "ProducerDivisor")? != u128::from(rewards::PRODUCER_DIVISOR)
            || value(8, "TxUnits")? != u128::from(TX_UNITS)
            || value(8, "ExamPosts")? != EXAM_POSTS as u128
            || value(8, "ExamPostBytes")? != EXAM_POST_BYTES as u128
            || value(5, "ExamDelay")? != EXAM_DELAY as u128
        {
            return Err(Error::InvalidValue("unsupported settlement parameters"));
        }
        let k = small(6, "K")?;
        let policy = AuthorityPolicy::from_values(value)?;
        let terms = Self {
            id: h(HashContext::Parameters, bytes),
            policy,
            fees: FeeParameters {
                base_initial: value(7, "BaseInitial")?,
                base_min: value(7, "BaseMin")?,
                base_max: value(7, "BaseMax")?,
                target: small(7, "FeeTarget")?,
                limit: small(7, "FeeLimit")?,
                adjustment: small(7, "Adjustment")?,
            },
            commitment: CommitmentParameters {
                maturity: small(7, "Maturity")?,
                free_trial: small(7, "FreeTrial")?,
                base: value(7, "CommitBase")?,
                per_use: value(7, "CommitUse")?,
                structure: value(7, "CommitStructure")?,
            },
            // Actual slots are derived in 06 from the checked parent and
            // frozen start. This is only an upper bound for award arithmetic,
            // valid for every R at least the narrowest width: 1544, or 1008
            // on a policy 3 founding table. Closing checks R x (m + n) <=
            // u64::MAX with the trusted R of the landing.
            edits: u64::MAX / founding_rows.map_or(STORED_ROWS, |rows| rows.min(STORED_ROWS)),
            finality: small(6, "Finality")?,
            block_tx: small(6, "BlockTx")?,
            score_budget: value(6, "ScoreUnit")?,
            first_offset: small(6, "RegisterBlocks")?
                .checked_add(EXAM_DELAY as u64 + 1)
                .and_then(|offset| offset.checked_add(k))
                .ok_or(Error::InvalidValue("trial window"))?,
            trial_blocks: small(6, "TrialBlocks")?,
            register_blocks: small(6, "RegisterBlocks")?,
            exam_deposit: value(8, "ExamDeposit")?,
            deposit_rate: policy.deposit_rate,
            score_deposit: value(8, "ScoreDeposit")?,
            bounty_window: small(8, "BountyWindow")?,
            bounty_divisor: value(8, "BountyDivisor")?,
            mining: GrantParameters {
                block_pay: value(7, "BlockPay")?,
                floor: value(7, "ScoreBond")?,
                bond_factor: value(7, "BondFactor")?,
                finality: small(6, "Finality")?,
                maturity: small(7, "Maturity")?,
                unbonded_budget: value(6, "UnbondedBudget")?,
                reporter_numerator: value(7, "ReporterNumerator")?,
                reporter_denominator: value(7, "ReporterDenominator")?,
                score_deposit: value(8, "ScoreDeposit")?,
            },
            safety,
            founding_rows,
        };
        if terms.trial_blocks <= terms.first_offset
            || terms.register_blocks == 0
            || terms.deposit_rate == 0
            || terms.mining.reporter_numerator == 0
            || terms.mining.reporter_denominator <= terms.mining.reporter_numerator
            || terms.mining.floor < terms.mining.reporter_denominator
            || terms
                .mining
                .bond_factor
                .checked_mul(terms.mining.reporter_denominator - terms.mining.reporter_numerator)
                .is_none_or(|net| net <= terms.mining.reporter_denominator)
            || terms.finality >= terms.commitment.maturity
            || terms.commitment.maturity > small(6, "Retain")?
        {
            return Err(Error::InvalidValue("settlement parameters"));
        }
        Ok(terms)
    }
}
