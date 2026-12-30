//! Prescribed production work and mandatory auxiliary check work (03, 06).

use super::super::{Failure, Result, require};
use crate::ARITHMETIC;
use nacre_rules::capacity::{POSITION_COST, ScoreEnvelope};

pub(in crate::node) fn add(a: u128, b: u128) -> Result<u128> {
    a.checked_add(b).ok_or(ARITHMETIC.into())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::node) struct PanelWork {
    pub endpoints: u128,
    pub positions: u128,
    total: u128,
}

impl PanelWork {
    /// Price a checked prefix or migration from its ordered endpoints. The
    /// first edit supplies P and its child. Each further edit adds only its
    /// child, including when a model ID recurs at a different endpoint.
    pub fn new(prices: &[u128], positions: u128) -> Result<Self> {
        require(
            prices.len() >= 2 || (prices.is_empty() && positions == 0),
            "panel endpoints",
        )?;
        let endpoints = prices.iter().copied().try_fold(0, add)?;
        let position_work = positions.checked_mul(POSITION_COST).ok_or(ARITHMETIC)?;
        Ok(Self {
            endpoints,
            positions,
            total: add(endpoints, position_work)?,
        })
    }

    pub fn total(self) -> u128 {
        self.total
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::node) struct Evaluation {
    pub work: u128,
    pub check: u128,
}

#[derive(Clone, Copy, Debug)]
pub(in crate::node) enum Auxiliary {
    Bounty,
    ProviderDispute,
    ScoreDispute,
    /// The performed jobs of a completed 59.
    Safety,
    /// A per executed permanent test on a measured founding migration.
    MigrationTests,
    /// A listed coverage page: one cold L, A per test and its positions.
    CoveragePage,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::node) struct Statement {
    pub regular_work: u128,
    pub auxiliary_work: u128,
    pub auxiliary_check_work: u128,
    pub positions: u128,
    pub position_work: u128,
    pub total: u128,
}

/// One statement for the block. The opening envelope already intersects the
/// applicable live ceilings when the successor is selected. An attempted
/// migration is billed independently of its verdict.
#[derive(Clone, Copy)]
pub(in crate::node) struct BlockBill {
    envelope: ScoreEnvelope,
    statement: Statement,
    /// The regular panels with their positions and permanent tests.
    regular: u128,
    /// A per uncovered permanent test on the landing children.
    tests: u128,
}

impl BlockBill {
    pub fn new(envelope: ScoreEnvelope, regular: PanelWork, migration: PanelWork) -> Result<Self> {
        require(
            regular == PanelWork::default() || migration == PanelWork::default(),
            "regular work with migration",
        )?;
        envelope.check_work(regular.total, migration.total)?;
        let positions = add(regular.positions, migration.positions)?;
        let position_work = positions.checked_mul(POSITION_COST).ok_or(ARITHMETIC)?;
        Ok(Self {
            envelope,
            statement: Statement {
                regular_work: regular.endpoints,
                auxiliary_work: migration.endpoints,
                auxiliary_check_work: 0,
                positions,
                position_work,
                total: add(regular.total, migration.total)?,
            },
            regular: regular.total,
            tests: 0,
        })
    }

    /// A per uncovered permanent test on each landing child (16 Capacity):
    /// part of the regular work, within the landing budget. Every validator
    /// executes these tests, so they are also mandatory local check work
    /// that must fit before any private draw.
    pub fn charge_tests(&mut self, work: u128) -> Result<()> {
        let regular = add(self.regular, work)?;
        let total = add(self.statement.total, work)?;
        require(
            regular <= self.envelope.landing && total <= self.envelope.live,
            "permanent test work",
        )?;
        self.regular = regular;
        self.tests = add(self.tests, work)?;
        self.statement = Statement {
            regular_work: add(self.statement.regular_work, work)?,
            auxiliary_check_work: add(self.statement.auxiliary_check_work, work)?,
            total,
            ..self.statement
        };
        Ok(())
    }

    /// Whether `work` more permanent-test work fits before any test
    /// executes: the regular and total budgets of [`Self::charge_tests`]
    /// and, for a zero-bond comparison of `panel_work`, `unbonded`
    /// (UnbondedBudget) over its known work with these tests.
    pub fn affords_tests(&self, work: u128, panel_work: u128, unbonded: Option<u128>) -> bool {
        add(self.regular, work).is_ok_and(|regular| regular <= self.envelope.landing)
            && add(self.statement.total, work).is_ok_and(|total| total <= self.envelope.live)
            && unbonded.is_none_or(|limit| {
                self.comparison_work(panel_work)
                    .and_then(|known| add(known, work))
                    .is_ok_and(|total| total <= limit)
            })
    }

    /// The work of a zero-bond comparison: its panels and positions plus
    /// the uncovered tests charged on its child.
    pub fn comparison_work(&self, panel_work: u128) -> Result<u128> {
        add(panel_work, self.tests)
    }

    pub fn remaining(&self) -> u128 {
        self.envelope.live - self.statement.total
    }

    /// Called once per performed auxiliary evaluation. Callers with an
    /// external preflight API pass `remaining()` to it before the kernel.
    /// An execution revert never rolls back the work already admitted.
    pub fn charge(&mut self, kind: Auxiliary, evaluation: Evaluation) -> Result<()> {
        let reason = match kind {
            Auxiliary::Bounty => "bounty block work",
            Auxiliary::ProviderDispute => "provider dispute block score budget",
            Auxiliary::ScoreDispute => "total work",
            Auxiliary::Safety => "safety block work",
            Auxiliary::MigrationTests => "migration test work",
            Auxiliary::CoveragePage => "coverage page work",
        };
        if evaluation.work > self.remaining() {
            return Err(Failure::Invalid(reason));
        }
        let auxiliary_check_work = add(self.statement.auxiliary_check_work, evaluation.check)?;
        self.statement = Statement {
            auxiliary_check_work,
            auxiliary_work: add(self.statement.auxiliary_work, evaluation.work)?,
            total: add(self.statement.total, evaluation.work)?,
            ..self.statement
        };
        Ok(())
    }

    pub fn statement(&self) -> Statement {
        self.statement
    }
}
