//! Keyless and backed score modes and non-replenishing grant accounting.

use nacre_codec::Hash;

use crate::trials::TrainingVersion;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    Pending,
    Arithmetic,
    ScoreMode,
    Grant,
    Funding,
    Schedule,
    Event,
    Filing,
    /// The claimed item count, version or trusted row context disagree.
    Shape,
}

/// The invariant stored positions of every comparison. Policy 0 and every
/// executed migration use exactly this many rows per comparison (06 Blocks).
pub const STORED_ROWS: u64 = nacre_codec::exam::DRAW_ROWS as u64;

/// Trusted row context of one block. R comes from the landing anchor's frozen
/// Plan and registry (1544 + N_total under policy 1, 1544 under policy 0 and
/// for an executed migration). m is the actual execution decision and n the
/// count of Accepted. Neither is read from the header, its gain or its count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoreRows {
    /// R, rows per comparison.
    pub rows_per_comparison: u64,
    /// m: an executed migration comparison, even on measured failure.
    pub migration: bool,
    /// n: accepted regular edits.
    pub regular: u64,
}

impl ScoreRows {
    /// No comparison: no regular landing and no executed migration.
    pub const NONE: Self = Self {
        rows_per_comparison: STORED_ROWS,
        migration: false,
        regular: 0,
    };

    /// The small migration draw, on the predecessor base Pool.
    pub const MIGRATION: Self = Self {
        rows_per_comparison: STORED_ROWS,
        migration: true,
        regular: 0,
    };

    pub const fn regular(rows_per_comparison: u64, accepted: u64) -> Self {
        Self {
            rows_per_comparison,
            migration: false,
            regular: accepted,
        }
    }

    /// m + n, checked.
    pub fn pairs(self) -> Result<u64, GrantError> {
        self.regular
            .checked_add(u64::from(self.migration))
            .ok_or(GrantError::Arithmetic)
    }

    /// `R × (m + n)` in u128, required to fit u64. Under policy 0 R is 1544.
    /// Under policy 1 R is at least the 1544 stored positions. A migration
    /// uses R=1544 and no transition has edits. A founding comparison has
    /// its Pool policy's width: 1552 under policy 2 or 1008 under policy 3.
    pub fn item_count(self, version: TrainingVersion) -> Result<u64, GrantError> {
        let rows = self.rows_per_comparison;
        let stored_only = version == TrainingVersion::Prepared || self.migration;
        let founding = usize::try_from(rows)
            .ok()
            .and_then(nacre_codec::exam::safety_policy_by_rows)
            .is_some();
        if (rows < STORED_ROWS && !founding)
            || (stored_only && rows != STORED_ROWS && !founding)
            || (self.migration && self.regular != 0)
        {
            return Err(GrantError::Shape);
        }
        let total = u128::from(rows)
            .checked_mul(u128::from(self.pairs()?))
            .ok_or(GrantError::Arithmetic)?;
        u64::try_from(total).map_err(|_| GrantError::Arithmetic)
    }

    /// Bind the header count to the trusted rows before any row allocation.
    /// Returns the pair count.
    pub fn check_item_count(
        self,
        version: TrainingVersion,
        claimed: u64,
    ) -> Result<u64, GrantError> {
        if self.item_count(version)? != claimed {
            return Err(GrantError::Shape);
        }
        self.pairs()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantParameters {
    pub block_pay: u128,
    pub floor: u128,
    pub bond_factor: u128,
    pub reporter_numerator: u128,
    pub reporter_denominator: u128,
    pub unbonded_budget: u128,
    pub finality: u64,
    pub maturity: u64,
    pub score_deposit: u128,
}

impl Default for GrantParameters {
    fn default() -> Self {
        Self {
            block_pay: 100_000,
            floor: 1_000_000,
            bond_factor: 2,
            reporter_numerator: 1,
            reporter_denominator: 4,
            unbonded_budget: 300_000_000_000_000,
            finality: 24,
            maturity: 100,
            score_deposit: 100_000,
        }
    }
}

impl GrantParameters {
    pub fn required(self, reward: u128, tips: u128) -> Result<u128, GrantError> {
        self.block_pay
            .checked_add(reward)
            .and_then(|exposure| exposure.checked_add(tips))
            .and_then(|exposure| exposure.checked_mul(self.bond_factor))
            .map(|scaled| scaled.max(self.floor))
            .ok_or(GrantError::Arithmetic)
    }

    pub fn split_loss(self, amount: u128) -> Result<(u128, u128), GrantError> {
        let a = self.reporter_numerator;
        let d = self.reporter_denominator;
        if d == 0 || a > d {
            return Err(GrantError::Arithmetic);
        }
        let fraction = (amount % d).checked_mul(a).ok_or(GrantError::Arithmetic)? / d;
        let share = (amount / d) * a + fraction;
        Ok((share, amount - share))
    }

    pub fn award_unlock(self, height: u64) -> Result<u64, GrantError> {
        height
            .checked_add(self.maturity)
            .ok_or(GrantError::Schedule)
    }

    pub fn grant_return(self, height: u64) -> Result<u64, GrantError> {
        height
            .checked_add(self.finality)
            .and_then(|h| h.checked_add(1))
            .ok_or(GrantError::Schedule)
    }
}

/// Producer award and author pool of one block, as settlement pays them:
/// BlockPay, one eighth of the gross improvement reward rounded down and
/// all tips to the producer, the remaining reward to authors.
pub fn block_shares(gross: u128, tips: u128) -> Result<(u128, u128), GrantError> {
    nacre_rewards::block_awards(gross, tips)
        .map(|awards| (awards.producer, awards.authors))
        .map_err(|_| GrantError::Arithmetic)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoreShape {
    /// m + n. Build it with [`ScoreShape::checked`] from the trusted rows.
    pub comparisons: u64,
    /// All application, position, data and registration-resource checks of the
    /// edit or migration were made at one unit of each, using its measured charges
    /// and the actual frozen schedule (slots and bytes), never a replanned scale.
    pub within_one_unit: bool,
    /// Both full panels including loads, plus actual position cost, for one pair.
    pub full_check_work: u128,
}

impl ScoreShape {
    /// Take the pair count from the trusted rows after binding the header's
    /// item count to `R × (m + n)` under the selected block version.
    pub fn checked(
        rows: ScoreRows,
        version: TrainingVersion,
        item_count: u64,
        within_one_unit: bool,
        full_check_work: u128,
    ) -> Result<Self, GrantError> {
        Ok(Self {
            comparisons: rows.check_item_count(version, item_count)?,
            within_one_unit,
            full_check_work,
        })
    }
}

/// Fixed per-comparison maximum of the 1544 stored wide rows (05).
pub const STORED_ROWS_BYTES: u128 = 80_248;
/// Bytes of one score unit's comparison slot, `1048576 x_S` at x_S=1.
pub const ONE_UNIT_SLOT_BYTES: u128 = 1 << 20;
/// Fixed quality, credit, gain and after fields of one Accepted (06 Slots).
pub const ACCEPTED_FIXED_BYTES: u128 = 56;

/// One derived band of the frozen schedule, at its own factor f.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowBand {
    pub quota: u64,
    pub factor: u64,
}

/// `rows_bytes = 80248 + Σ_b quota[b] (43 + 1024 f[b])`, empty at zero scale.
pub fn rows_bytes(bands: impl IntoIterator<Item = RowBand>) -> Result<u128, GrantError> {
    bands.into_iter().try_fold(STORED_ROWS_BYTES, |sum, band| {
        if band.factor == 0 {
            return Err(GrantError::Shape);
        }
        u128::from(band.factor)
            .checked_mul(1024)
            .and_then(|width| width.checked_add(43))
            .and_then(|width| width.checked_mul(u128::from(band.quota)))
            .and_then(|bytes| sum.checked_add(bytes))
            .ok_or(GrantError::Arithmetic)
    })
}

/// Comparison slots at one score unit with the actual frozen schedule, for
/// the keyless route. With x_S=1 the work term `max(1, ...)` is at least one,
/// so only `1048576 div Eᵣ` can make it zero. `Eᵣ = rows_bytes + RevealBytes
/// + 56` uses the full Reveal maximum. Equality fits (06 Slots, inclusive).
pub fn one_unit_slots(rows_bytes: u128, reveal_bytes: u128) -> Result<u64, GrantError> {
    let slot = rows_bytes
        .checked_add(reveal_bytes)
        .and_then(|bytes| bytes.checked_add(ACCEPTED_FIXED_BYTES))
        .ok_or(GrantError::Arithmetic)?;
    Ok(u64::from(slot <= ONE_UNIT_SLOT_BYTES))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScoreMode {
    Rowless,
    FullCheck,
    Backed { amount: u128 },
}

/// No rows requires bond 0 and no proof and skips the liability calculation.
/// With rows, 07 exposure and required are checked before the mode, so an
/// overflow invalidates the block even when it could lock zero. Zero bond is
/// one keyless comparison within one unit and UnbondedBudget. Positive bond
/// needs a proof and exactly the required amount for the actual reward and tips.
pub fn score_mode(
    parameters: GrantParameters,
    shape: ScoreShape,
    bond: u128,
    has_proof: bool,
    reward: u128,
    tips: u128,
) -> Result<ScoreMode, GrantError> {
    if shape.comparisons == 0 {
        return match (bond, has_proof) {
            (0, false) => Ok(ScoreMode::Rowless),
            _ => Err(GrantError::ScoreMode),
        };
    }
    let required = parameters.required(reward, tips)?;
    match (shape.comparisons, bond, has_proof) {
        (1, 0, false)
            if shape.within_one_unit && shape.full_check_work <= parameters.unbonded_budget =>
        {
            Ok(ScoreMode::FullCheck)
        }
        (_, 1.., true) if bond == required => Ok(ScoreMode::Backed { amount: bond }),
        _ => Err(GrantError::ScoreMode),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MiningGrant<'a> {
    pub owner: Hash,
    pub id: Hash,
    pub epoch: u64,
    /// The complete canonical, checked tag-0 MiningKey.
    pub key: &'a [u8],
    pub limit: u128,
    pub free: u128,
    pub locked: u128,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantSnapshot<'a> {
    pub grant: MiningGrant<'a>,
    pub owner_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantAuthorization<'a> {
    pub producer: Hash,
    pub grant_id: Hash,
    pub verified_key: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantEvent {
    pub due: u64,
    pub owner: Hash,
    pub grant_id: Hash,
    pub amount: u128,
}

impl<'a> MiningGrant<'a> {
    /// Setup arithmetic after sole-action Master and key checks. The caller
    /// checks that space 26 is vacant and debits this alongside fees.
    pub fn open(
        owner: Hash,
        id: Hash,
        epoch: u64,
        key: &'a [u8],
        limit: u128,
        deposit: u128,
        spendable: u128,
    ) -> Result<(Self, u128), GrantError> {
        if limit == 0 || key.len() != 1985 || key[0] != 0 {
            return Err(GrantError::Grant);
        }
        let debit = limit.checked_add(deposit).ok_or(GrantError::Arithmetic)?;
        if spendable < debit {
            return Err(GrantError::Funding);
        }
        Ok((
            Self {
                owner,
                id,
                epoch,
                key,
                limit,
                free: limit,
                locked: 0,
                revoked: false,
            },
            debit,
        ))
    }

    /// Maximum principal that can still be forfeited on one surviving branch.
    pub fn remaining_loss(self) -> Result<u128, GrantError> {
        self.free
            .checked_add(self.locked)
            .filter(|&sum| sum <= self.limit && self.limit != 0)
            .ok_or(GrantError::Grant)
    }

    pub fn reconcile_events(
        self,
        events: impl IntoIterator<Item = GrantEvent>,
    ) -> Result<(), GrantError> {
        self.remaining_loss()?;
        let mut due_heights = std::collections::BTreeSet::new();
        let sum = events.into_iter().try_fold(0u128, |sum, event| {
            if event.owner != self.owner
                || event.grant_id != self.id
                || event.amount == 0
                || !due_heights.insert(event.due)
            {
                return Err(GrantError::Event);
            }
            sum.checked_add(event.amount).ok_or(GrantError::Arithmetic)
        })?;
        if sum != self.locked {
            return Err(GrantError::Event);
        }
        Ok(())
    }

    /// Consume the exact height-start event from 21. The checked event key
    /// and amount must be removed atomically with the principal movement.
    pub fn return_lock(mut self, height: u64, event: GrantEvent) -> Result<Self, GrantError> {
        self.remaining_loss()?;
        if event.due != height
            || event.owner != self.owner
            || event.grant_id != self.id
            || event.amount == 0
        {
            return Err(GrantError::Event);
        }
        self.locked = self
            .locked
            .checked_sub(event.amount)
            .ok_or(GrantError::Event)?;
        self.free += event.amount;
        Ok(self)
    }

    pub fn revoke_or_close(mut self) -> Result<GrantClose<'a>, GrantError> {
        self.remaining_loss()?;
        if self.locked == 0 {
            return Ok(GrantClose::Closed {
                principal: self.free,
            });
        }
        if self.revoked {
            return Err(GrantError::Grant);
        }
        self.revoked = true;
        Ok(GrantClose::Revoked(self))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantClose<'a> {
    Revoked(MiningGrant<'a>),
    Closed { principal: u128 },
}

/// Normal settlement checks the checked parent and the post-Tx state. A
/// filing checks the common parent and the restored grant on the replacement.
fn check_backing<'a>(
    parent: Option<GrantSnapshot<'_>>,
    current: Option<GrantSnapshot<'a>>,
    auth: GrantAuthorization<'_>,
    amount: u128,
) -> Result<MiningGrant<'a>, GrantError> {
    if amount == 0 {
        return Err(GrantError::ScoreMode);
    }
    let parent = parent.ok_or(GrantError::Grant)?;
    let current = current.ok_or(GrantError::Grant)?;
    if parent.grant.limit != current.grant.limit || parent.grant.epoch != current.grant.epoch {
        return Err(GrantError::Grant);
    }
    parent.check_authorization(auth, amount)?;
    current.check_authorization(auth, amount)?;
    Ok(current.grant)
}

impl GrantSnapshot<'_> {
    /// This also serves the common-parent-only check of the bounded sibling
    /// package, before its disputed prefix or scoring work.
    pub fn check_authorization(
        self,
        auth: GrantAuthorization<'_>,
        amount: u128,
    ) -> Result<(), GrantError> {
        if amount == 0 {
            return Err(GrantError::ScoreMode);
        }
        let grant = self.grant;
        grant.remaining_loss()?;
        if grant.owner != auth.producer
            || grant.id != auth.grant_id
            || grant.key.len() != 1985
            || grant.key[0] != 0
            || grant.key != auth.verified_key
            || grant.epoch != self.owner_epoch
            || grant.revoked
        {
            return Err(GrantError::Grant);
        }
        if grant.free < amount {
            return Err(GrantError::Funding);
        }
        Ok(())
    }
}

pub fn lock_score<'a>(
    parameters: GrantParameters,
    height: u64,
    parent: Option<GrantSnapshot<'_>>,
    post_tx: Option<GrantSnapshot<'a>>,
    auth: GrantAuthorization<'_>,
    mode: ScoreMode,
) -> Result<(MiningGrant<'a>, GrantEvent), GrantError> {
    let ScoreMode::Backed { amount } = mode else {
        return Err(GrantError::ScoreMode);
    };
    let mut grant = check_backing(parent, post_tx, auth, amount)?;
    let due = parameters.grant_return(height)?;
    grant.free -= amount;
    grant.locked += amount;
    Ok((
        grant,
        GrantEvent {
            due,
            owner: grant.owner,
            grant_id: grant.id,
            amount,
        },
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilingContext {
    pub height: u64,
    pub net: (u32, u32),
    pub parent: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilingTarget<'a> {
    pub context: FilingContext,
    pub authorization: GrantAuthorization<'a>,
    pub bond: u128,
    pub reward: u128,
    pub tips: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemVerdict {
    Equal,
    Mismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilingResult<'a> {
    pub grant: MiningGrant<'a>,
    pub reporter_credit: u128,
    pub reporter_unlock: Option<u64>,
    pub principal_burn: u128,
    pub deposit_return: u128,
    pub deposit_burn: u128,
}

#[derive(Debug)]
pub struct PreparedFiling<'a> {
    grant: MiningGrant<'a>,
    bond: u128,
    reporter_credit: u128,
    reporter_unlock: Option<u64>,
    principal_burn: u128,
    deposit: u128,
}

/// After the bounded sibling verifier, before the single-pair check. The
/// ledger enforces first position and the sole action and must reserve the
/// filing fees separately before passing the available deposit funds.
pub fn prepare_filing<'a>(
    parameters: GrantParameters,
    replacement: FilingContext,
    target: FilingTarget<'_>,
    parent: Option<GrantSnapshot<'_>>,
    restored: Option<GrantSnapshot<'a>>,
    spendable_after_fee_reserve: u128,
) -> Result<PreparedFiling<'a>, GrantError> {
    if replacement != target.context
        || replacement.net.0 == 0
        || target.bond != parameters.required(target.reward, target.tips)?
    {
        return Err(GrantError::Filing);
    }
    if spendable_after_fee_reserve < parameters.score_deposit {
        return Err(GrantError::Funding);
    }
    let grant = check_backing(parent, restored, target.authorization, target.bond)?;
    let (reporter_credit, principal_burn) = parameters.split_loss(target.bond)?;
    let reporter_unlock = if reporter_credit == 0 {
        None
    } else {
        Some(parameters.award_unlock(replacement.height)?)
    };
    Ok(PreparedFiling {
        grant,
        bond: target.bond,
        reporter_credit,
        reporter_unlock,
        principal_burn,
        deposit: parameters.score_deposit,
    })
}

impl<'a> PreparedFiling<'a> {
    /// Complete the charged pair once against the previously staged grant.
    pub fn settle(mut self, verdict: ItemVerdict) -> FilingResult<'a> {
        if verdict == ItemVerdict::Equal {
            return FilingResult {
                grant: self.grant,
                reporter_credit: 0,
                reporter_unlock: None,
                principal_burn: 0,
                deposit_return: 0,
                deposit_burn: self.deposit,
            };
        }
        self.grant.free -= self.bond;
        FilingResult {
            grant: self.grant,
            reporter_credit: self.reporter_credit,
            reporter_unlock: self.reporter_unlock,
            principal_burn: self.principal_burn,
            deposit_return: self.deposit,
            deposit_burn: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantSetupQuote {
    pub signed_bytes: u128,
    pub units: u128,
    pub deposit: u128,
}

/// Sole unsponsored 42 with an empty memo and a Single(Hybrid) Master.
pub fn grant_setup_quote(installed: bool, rate: u128) -> Result<GrantSetupQuote, GrantError> {
    let (signed_bytes, account_write) = if installed {
        (5485, 2243)
    } else {
        (7471, 2243)
    };
    let deposit = rate
        .checked_mul(2172)
        .filter(|&value| value > 0)
        .ok_or(GrantError::Arithmetic)?;
    Ok(GrantSetupQuote {
        signed_bytes,
        units: 2000 + 16 * signed_bytes + 64 * (account_write + 2172),
        deposit,
    })
}

/// Configured candidate capacity before signing. An error supplies the status
/// reason and corresponds to usable_bond zero.
pub fn usable_bond(
    required: u128,
    parent: Option<GrantSnapshot<'_>>,
    post_tx: Option<GrantSnapshot<'_>>,
    configured: GrantAuthorization<'_>,
) -> Result<u128, GrantError> {
    if required > 0 {
        check_backing(parent, post_tx, configured, required)?;
    }
    Ok(required)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantExposurePoint {
    pub height: u64,
    pub remaining: Option<u128>,
    pub collected: u128,
    pub returned: Option<u128>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantExposure {
    pub id: Hash,
    pub limit: u128,
    pub lost: u128,
    pub closed: Option<u64>,
    pub returned: u128,
    pub pinned: bool,
    pub rollback_risk: u128,
}

/// Supply observations of one grant on the selected branch, from creation
/// through At inclusive. The caller authenticates 42/43/55 and reconciles
/// epochs, locks and returns before supplying each observation.
pub fn grant_exposure(
    id: Hash,
    limit: u128,
    opened: u64,
    at: u64,
    pin: u64,
    history: impl IntoIterator<Item = GrantExposurePoint>,
) -> Result<GrantExposure, GrantError> {
    if limit == 0 || opened == 0 || opened > at {
        return Err(GrantError::Grant);
    }
    let mut previous = limit;
    let mut result = GrantExposure {
        id,
        limit,
        lost: 0,
        closed: None,
        returned: 0,
        pinned: false,
        rollback_risk: 0,
    };
    let mut rows = history.into_iter();
    for height in opened..=at {
        let row = rows
            .next()
            .filter(|row| row.height == height)
            .ok_or(GrantError::Pending)?;
        if height == opened && row.collected != 0 {
            return Err(GrantError::Grant);
        }
        previous = previous
            .checked_sub(row.collected)
            .ok_or(GrantError::Grant)?;
        result.lost += row.collected;
        if let Some(returned) = row.returned {
            if result.closed.is_some() || row.remaining.is_some() || returned != previous {
                return Err(GrantError::Grant);
            }
            result.closed = Some(height);
            result.returned = returned;
            previous = 0;
        } else if row.remaining != result.closed.is_none().then_some(previous) {
            return Err(GrantError::Grant);
        }
        if pin <= height && height < at {
            result.rollback_risk = result.rollback_risk.max(previous);
        }
    }
    if rows.next().is_some() {
        return Err(GrantError::Grant);
    }
    result.pinned = result.closed.is_some_and(|height| height <= pin);
    if result.pinned {
        result.rollback_risk = 0;
    }
    Ok(result)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MiningGrantStatus {
    pub configured: Option<Hash>,
    pub current: Option<Hash>,
    pub limit: u128,
    pub free: u128,
    pub locked: u128,
    pub lost: u128,
    pub remaining_risk: u128,
    pub usable_bond: u128,
    pub last_closed: Option<GrantExposure>,
}

/// Project status alongside the checked payout's creation-ordered exposure rows.
pub fn mining_grant_status(
    configured: Option<Hash>,
    current: Option<MiningGrant<'_>>,
    usable: u128,
    exposures: &[GrantExposure],
) -> Result<MiningGrantStatus, GrantError> {
    let last_closed = exposures
        .iter()
        .copied()
        .filter(|risk| risk.closed.is_some())
        .max_by_key(|risk| risk.closed);
    let id = current.map(|grant| grant.id);
    let (limit, free, locked, remaining) = match current {
        Some(grant) => (
            grant.limit,
            grant.free,
            grant.locked,
            grant.remaining_loss()?,
        ),
        None => (0, 0, 0, 0),
    };
    if usable > free || (usable > 0 && configured != id) {
        return Err(GrantError::Grant);
    }
    Ok(MiningGrantStatus {
        configured,
        current: id,
        limit,
        free,
        locked,
        lost: limit - remaining,
        remaining_risk: remaining,
        usable_bond: usable,
        last_closed,
    })
}
