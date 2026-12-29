use nacre_codec::{BoundedString, Error, Hash, HashContext, SortedSet, hash_object, impl_nbe_enum};
use std::collections::BTreeSet;

use crate::RuleSet;

pub const UPGRADE_WINDOW: u64 = 2016;
pub const PROPOSAL_PRINCIPAL: u128 = 10_000_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProposalKind {
    Rules,
    RuleData,
    Migration,
}

impl_nbe_enum!(ProposalKind { 0 => Rules, 1 => RuleData, 2 => Migration });

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub kind: ProposalKind,
    pub title: BoundedString<120>,
    pub spec: Hash,
    pub base: Hash,
    pub successor: Hash,
    pub artifact: Option<Hash>,
    pub roots: SortedSet<Hash, 64>,
    pub bit: u8,
    pub start: u64,
    pub timeout: u64,
    pub activation_delay: u32,
}

impl_versioned_struct!(1, Proposal {
    kind: ProposalKind,
    title: BoundedString<120>,
    spec: Hash,
    base: Hash,
    successor: Hash,
    artifact: Option<Hash>,
    roots: SortedSet<Hash, 64>,
    bit: u8,
    start: u64,
    timeout: u64,
    activation_delay: u32,
});

impl Proposal {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::Proposal, self)
    }

    /// Check the authenticated successor's direct commitments. A reference
    /// reached only through a descendant never belongs in the root set.
    pub fn check_successor(&self, next: &RuleSet) -> Result<(), Error> {
        if self.successor != next.hash()
            || self.successor == self.base
            || next.predecessor != self.base
            || next.spec_hash != self.spec
            || self.artifact.is_some() != (self.kind == ProposalKind::Migration)
        {
            return Err(Error::InvalidValue("proposal successor binding"));
        }
        let roots: BTreeSet<_> = [
            self.successor,
            next.spec_hash,
            next.formats,
            next.parameters,
            next.tokenizer,
            next.scorer,
            next.pool,
            next.guards,
            next.reward_table,
        ]
        .into_iter()
        .chain(next.bridge)
        .chain(self.artifact)
        .collect();
        if roots.into_iter().ne(self.roots.as_slice().iter().copied()) {
            return Err(Error::InvalidValue("proposal direct roots"));
        }
        Ok(())
    }

    /// The 10 §3 posting predicate at height `height` under the network's
    /// bootstrap period and sustained-support count.
    pub fn check_posting(
        &self,
        active: Hash,
        height: u64,
        terms: UpgradeTerms,
    ) -> Result<(), Error> {
        let w = UPGRADE_WINDOW;
        if self.base != active
            || self.successor == active
            || self.artifact.is_some() != (self.kind == ProposalKind::Migration)
            || self.bit >= 32
            || self.activation_delay != 1
            || self.start % w != 1
            || self.timeout % w != 1
            || u128::from(self.start) < u128::from(height) + u128::from(w)
            || self.start >= self.timeout
            || u128::from(self.timeout) > u128::from(height) + 27 * u128::from(w)
            || self.timeout.checked_add(w).is_none()
            || height <= terms.bootstrap
            || u128::from(self.timeout - self.start) < u128::from(terms.streak) * u128::from(w)
            || [Some(self.spec), Some(self.successor), self.artifact]
                .into_iter()
                .flatten()
                .any(|id| self.roots.as_slice().binary_search(&id).is_err())
        {
            return Err(Error::InvalidValue("proposal posting"));
        }
        Ok(())
    }
}

/// The 10 §3 bootstrap period and sustained-support count. The founding
/// table fixes both as rows; a table without them keeps bootstrap 0 and
/// streak 1, so a proposal may post from height 1 and lock after one window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradeTerms {
    /// No proposal is posted at or below this height.
    pub bootstrap: u64,
    /// Consecutive qualifying complete windows that lock a proposal.
    pub streak: u8,
}

impl Default for UpgradeTerms {
    fn default() -> Self {
        Self {
            bootstrap: 0,
            streak: 1,
        }
    }
}

impl UpgradeTerms {
    /// The founding values of the two fixed rows.
    pub const FOUNDING: Self = Self {
        bootstrap: 52_560,
        streak: 3,
    };
}

/// The conservative standalone bill of one sole safety action with sponsor.
pub const SAFETY_STANDALONE_UNITS: u128 = 6_339_536;

/// Rows of a founding table that no successor may change: the seventeen
/// founding additions and producer maturity, which with the fixed finality
/// fix every safety date and term.
const FIXED_DATES: [(u8, &str); 1] = [(7, "Maturity")];

/// Check the immutable founding terms between a base and a successor table.
/// A network without the founding allocation can never introduce it by a
/// rules proposal. A founding network keeps every monetary term, date and
/// the capacity to file. The caller also requires the identical reward table.
pub fn check_founding_successor(
    base: &crate::ParameterTable,
    next: &crate::ParameterTable,
) -> Result<(), Error> {
    match (base.is_founding(), next.is_founding()) {
        (false, false) => return Ok(()),
        (false, true) => return Err(Error::InvalidValue("founding allocation by proposal")),
        (true, false) => return Err(Error::InvalidValue("founding schema removed")),
        (true, true) => {}
    }
    let keys = crate::FOUNDING_ADDITIONS
        .iter()
        .map(|def| (def.file, def.name))
        .chain(FIXED_DATES);
    for (file, name) in keys {
        if base.row(file, name) != next.row(file, name) {
            return Err(Error::InvalidValue("immutable founding term"));
        }
    }
    let value = |file, name| next.value(file, name).unwrap_or(0);
    let filings = value(8, "SafetyCommits") + value(8, "SafetyOpens");
    if value(8, "TxUnits").min(value(7, "FeeLimit")) < SAFETY_STANDALONE_UNITS
        || value(6, "BlockTx") < filings
    {
        return Err(Error::InvalidValue("founding filing capacity"));
    }
    Ok(())
}

/// The rule-level founding checks of a successor: the same reward table and
/// no change of the founding schema.
pub fn check_founding_rules(
    base: (&RuleSet, &crate::ParameterTable),
    next: (&RuleSet, &crate::ParameterTable),
) -> Result<(), Error> {
    if base.0.parameters != base.1.hash() || next.0.parameters != next.1.hash() {
        return Err(Error::InvalidValue("proposal parameter binding"));
    }
    if base.1.is_founding() && next.0.reward_table != base.0.reward_table {
        return Err(Error::InvalidValue("immutable founding reward table"));
    }
    check_founding_successor(base.1, next.1)
}

#[test]
fn empty_proposal_title_is_canonical() {
    let proposal = Proposal {
        kind: ProposalKind::Rules,
        title: BoundedString::new(String::new()).unwrap(),
        spec: [1; 32],
        base: [2; 32],
        successor: [3; 32],
        artifact: None,
        roots: SortedSet::new(vec![[1; 32], [3; 32]]).unwrap(),
        bit: 1,
        start: 6049,
        timeout: 8065,
        activation_delay: 1,
    };
    let plain = UpgradeTerms::default();
    assert!(proposal.check_posting(proposal.base, 3000, plain).is_ok());

    let height = 18_446_744_073_709_542_529;
    let mut boundary = proposal;
    boundary.start = height + UPGRADE_WINDOW;
    boundary.timeout = height + 2 * UPGRADE_WINDOW;
    assert!(boundary.check_posting(boundary.base, height, plain).is_ok());
    boundary.timeout += 2 * UPGRADE_WINDOW;
    assert!(
        boundary
            .check_posting(boundary.base, height, plain)
            .is_err()
    );
}

#[cfg(test)]
fn founding_example() -> Proposal {
    Proposal {
        kind: ProposalKind::Rules,
        title: BoundedString::new(String::new()).unwrap(),
        spec: [1; 32],
        base: [2; 32],
        successor: [3; 32],
        artifact: None,
        roots: SortedSet::new(vec![[1; 32], [3; 32]]).unwrap(),
        bit: 1,
        start: 56_449,
        timeout: 62_497,
        activation_delay: 1,
    }
}

#[test]
fn founding_posting_is_refused_during_the_bootstrap_period() {
    let founding = UpgradeTerms::FOUNDING;
    let proposal = founding_example();
    // The same dates are accepted without the founding rows.
    assert!(
        proposal
            .check_posting(proposal.base, 52_560, UpgradeTerms::default())
            .is_ok()
    );
    // No posting at the last bootstrap height or earlier.
    for height in [1, 4_000, 52_559, 52_560] {
        let mut early = proposal.clone();
        early.start = (height + UPGRADE_WINDOW).next_multiple_of(UPGRADE_WINDOW) + 1;
        early.timeout = early.start + 3 * UPGRADE_WINDOW;
        assert!(
            early.check_posting(early.base, height, founding).is_err(),
            "{height}"
        );
        assert!(
            early
                .check_posting(early.base, height, UpgradeTerms::default())
                .is_ok(),
            "{height}"
        );
    }
    assert!(
        proposal
            .check_posting(proposal.base, 52_561, founding)
            .is_ok()
    );
    assert_eq!(
        founding,
        UpgradeTerms {
            bootstrap: 52_560,
            streak: 3
        }
    );

    // Small nonzero terms: a one-window bootstrap period.
    let short = UpgradeTerms {
        bootstrap: UPGRADE_WINDOW,
        streak: 2,
    };
    let mut early = proposal.clone();
    early.start = 2 * UPGRADE_WINDOW + 1;
    early.timeout = early.start + 2 * UPGRADE_WINDOW;
    for height in [1, UPGRADE_WINDOW] {
        assert!(
            early.check_posting(early.base, height, short).is_err(),
            "{height}"
        );
    }
    assert!(
        early
            .check_posting(early.base, UPGRADE_WINDOW + 1, short)
            .is_ok()
    );
}

#[test]
fn founding_posting_is_refused_when_the_timeout_cannot_fit_three_windows() {
    let founding = UpgradeTerms::FOUNDING;
    let mut proposal = founding_example();
    proposal.timeout = 60_481;
    assert!(
        proposal
            .check_posting(proposal.base, 52_561, founding)
            .is_err()
    );
    assert!(
        proposal
            .check_posting(proposal.base, 52_561, UpgradeTerms::default())
            .is_ok()
    );
    proposal.timeout = 62_497;
    assert!(
        proposal
            .check_posting(proposal.base, 52_561, founding)
            .is_ok()
    );

    // Small nonzero terms: two windows of sustained support.
    let short = UpgradeTerms {
        bootstrap: UPGRADE_WINDOW,
        streak: 2,
    };
    proposal.start = 2 * UPGRADE_WINDOW + 1;
    proposal.timeout = proposal.start + UPGRADE_WINDOW;
    assert!(
        proposal
            .check_posting(proposal.base, UPGRADE_WINDOW + 1, short)
            .is_err()
    );
    proposal.timeout += UPGRADE_WINDOW;
    assert!(
        proposal
            .check_posting(proposal.base, UPGRADE_WINDOW + 1, short)
            .is_ok()
    );
}

/// The mapping-zero candidate commitment. Branch and inventory binding is
/// checked using the authenticated predecessor and the manifested fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Migration {
    pub old_rules: Hash,
    pub candidate: Hash,
    pub transform: Hash,
    pub comparison: Hash,
    pub inventory: Hash,
    pub staging_bytes: u64,
    pub staging_parts: u64,
    pub mapping: u8,
}

impl_versioned_struct!(
    1,
    Migration {
        old_rules: Hash,
        candidate: Hash,
        transform: Hash,
        comparison: Hash,
        inventory: Hash,
        staging_bytes: u64,
        staging_parts: u64,
        mapping: u8,
    }
);

#[test]
fn founding_terms_survive_every_successor() {
    use crate::{ParameterTable, SafetyMoney};
    let prepared = ParameterTable::default();
    let founding = ParameterTable::founding(SafetyMoney::default()).unwrap();
    // An existing network cannot introduce the allocation by a proposal.
    assert_eq!(
        check_founding_successor(&prepared, &founding),
        Err(Error::InvalidValue("founding allocation by proposal"))
    );
    assert!(check_founding_successor(&founding, &prepared).is_err());
    assert!(check_founding_successor(&prepared, &ParameterTable::private_tiny()).is_ok());
    // Unrelated values may change. Dates and filing capacity may not.
    assert!(check_founding_successor(&founding, &founding).is_ok());
    let unrelated = founding.with_values(&[(6, "Retain", 200)]).unwrap();
    assert!(check_founding_successor(&founding, &unrelated).is_ok());
    for changes in [
        &[(7, "Maturity", 101), (6, "Retain", 200)][..],
        &[(7, "Maturity", 99)],
        &[(7, "FeeTarget", 3_000_000), (7, "FeeLimit", 6_000_000)],
        &[(6, "BlockTx", 4)],
    ] {
        let next = founding.with_values(changes).unwrap();
        assert!(
            check_founding_successor(&founding, &next).is_err(),
            "{changes:?}"
        );
    }
    let at_bound = founding
        .with_values(&[
            (7, "FeeTarget", 3_169_768),
            (7, "FeeLimit", 6_339_536),
            (6, "BlockTx", 5),
        ])
        .unwrap();
    assert!(check_founding_successor(&founding, &at_bound).is_ok());
    // Money other than the bound values is no founding table, so no
    // successor can carry it.
    let money = SafetyMoney {
        fund_bps: 101,
        ..Default::default()
    };
    assert_eq!(
        ParameterTable::founding(money),
        Err(Error::InvalidValue("founding money terms"))
    );
    assert!(founding.with_values(&[(7, "SafetyFundBps", 101)]).is_err());
    let rules = |table: &ParameterTable, reward| RuleSet {
        predecessor: [0; 32],
        spec_hash: [1; 32],
        formats: [2; 32],
        parameters: table.hash(),
        tokenizer: [3; 32],
        scorer: [4; 32],
        pool: [5; 32],
        guards: [6; 32],
        reward_table: reward,
        bridge: None,
    };
    let base = rules(&founding, [7; 32]);
    assert!(
        check_founding_rules(
            (&base, &founding),
            (&rules(&unrelated, [7; 32]), &unrelated)
        )
        .is_ok()
    );
    assert!(
        check_founding_rules(
            (&base, &founding),
            (&rules(&unrelated, [8; 32]), &unrelated)
        )
        .is_err()
    );
    assert!(
        check_founding_rules((&base, &founding), (&rules(&founding, [7; 32]), &unrelated)).is_err()
    );
}
