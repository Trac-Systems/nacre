//! Offline validity decision over one frozen run's reconciled summaries.
#![allow(dead_code, reason = "The offline custody handoff is pending")]

use std::{io, mem::size_of, num::NonZeroUsize, time::Duration};

use nacre_codec::Hash;
use nacre_host::{Budget, Request, Reservation};

const SCHEDULED: u64 = 84;
const COMPLETE: u64 = 60;
const SCRIPTED: u64 = 12;
const OUTSIDE: u64 = 24;
const TIMELY_PERCENT: u128 = 95;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Role {
    Scripted,
    Outside,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Attempted,
    Registered,
    Incomplete,
    Compared {
        preparation: Option<Duration>,
    },
    /// A complete protocol check can reject before scoring a comparison.
    ProtocolRejected {
        comparison_complete: bool,
        preparation: Option<Duration>,
    },
    OperatorFailed,
    Excluded,
    Reversed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Attempt {
    /// Stable identity of a reconciled attempt within this opportunity.
    pub id: Hash,
    /// The submission met the frozen eligibility and arrival rules.
    /// This fact survives a later exclusion or reversal.
    pub eligible_timely: bool,
    pub outcome: Outcome,
}

pub(crate) struct Opportunity<'a> {
    /// Identity from the frozen schedule, shared across branches and retries.
    pub id: Hash,
    pub role: Role,
    /// Terminal summaries after applying any reversals. Repeated copies of
    /// the same terminal summary are allowed.
    pub attempts: &'a [Attempt],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Verification {
    IndependentFullMatch,
    Partial,
    SharedOperator,
    Mismatch,
    Missing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ScoredBlock {
    pub id: Hash,
    pub verification: Verification,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Custody {
    /// Counts of distinct events still unresolved at the reconciled cut.
    pub unresolved_disputes: u64,
    pub unresolved_leaks: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Funnel {
    pub scheduled: u64,
    pub complete: u64,
    pub eligible_timely: u64,
    pub processed_in_budget: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Counts {
    pub aggregate: Funnel,
    pub scripted: Funnel,
    pub outside: Funnel,
}

pub(crate) struct Evidence<'a> {
    pub preparation_cutoff: Duration,
    pub opportunities: &'a [Opportunity<'a>],
    /// The independently reported opportunity totals at the same cut.
    pub counts: Counts,
    /// The entire scored-block roster, including reversed blocks.
    /// An empty roster asserts that the archives reported no scored blocks.
    pub scored_blocks: Option<&'a [ScoredBlock]>,
    pub custody: Option<Custody>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Incidents {
    /// Unique attempts. An opportunity can have more than one incident.
    pub operator_failures: u64,
    pub exclusions: u64,
    pub missing_preparation: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Coverage {
    pub scored: u64,
    pub independent_full_matches: u64,
    pub first_unverified: Option<ScoredBlock>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Decision {
    pub counts: Counts,
    pub incidents: Incidents,
    pub coverage: Option<Coverage>,
    pub custody: Option<Custody>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Shortfall {
    Scheduled,
    Complete,
    Scripted,
    Outside,
    NoEligibleTimelySubmissions,
    TimelyProcessing,
    MissingPreparation,
    MissingScoredBlockRoster,
    ScoredBlockVerification,
    MissingCustody,
    UnresolvedDisputes,
    UnresolvedLeaks,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Efficiency {
    Inconclusive,
    MayEvaluate,
}

impl Decision {
    pub(crate) fn shortfalls(&self) -> impl Iterator<Item = Shortfall> {
        use Shortfall::*;

        let aggregate = self.counts.aggregate;
        let eligible = aggregate.eligible_timely;
        // Widen before multiplying so this remains exact even at u64::MAX.
        let timely = u128::from(aggregate.processed_in_budget) * 100;
        let needed = u128::from(eligible) * TIMELY_PERCENT;
        [
            (aggregate.scheduled != SCHEDULED, Scheduled),
            (aggregate.complete < COMPLETE, Complete),
            (self.counts.scripted.complete < SCRIPTED, Scripted),
            (self.counts.outside.complete < OUTSIDE, Outside),
            (eligible == 0, NoEligibleTimelySubmissions),
            (eligible != 0 && timely < needed, TimelyProcessing),
            (self.incidents.missing_preparation != 0, MissingPreparation),
            (self.coverage.is_none(), MissingScoredBlockRoster),
            (
                self.coverage.is_some_and(|c| c.first_unverified.is_some()),
                ScoredBlockVerification,
            ),
            (self.custody.is_none(), MissingCustody),
            (
                self.custody.is_some_and(|c| c.unresolved_disputes != 0),
                UnresolvedDisputes,
            ),
            (
                self.custody.is_some_and(|c| c.unresolved_leaks != 0),
                UnresolvedLeaks,
            ),
        ]
        .into_iter()
        .filter_map(|(failed, reason)| failed.then_some(reason))
    }

    pub(crate) fn efficiency(&self) -> Efficiency {
        if self.shortfalls().next().is_none() {
            Efficiency::MayEvaluate
        } else {
            Efficiency::Inconclusive
        }
    }
}

#[derive(Debug)]
pub(crate) enum Error {
    Overflow,
    Work,
    Scratch,
    Workers,
    Allocation,
    Host(io::Error),
    ConflictingIdentity {
        record: &'static str,
        id: Hash,
    },
    Count {
        scope: &'static str,
        stage: &'static str,
        expected: u64,
        actual: u64,
    },
}

type Result<T> = std::result::Result<T, Error>;

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(Error::Overflow)
}

impl Funnel {
    fn add(self, other: Self) -> Result<Self> {
        Ok(Self {
            scheduled: add(self.scheduled, other.scheduled)?,
            complete: add(self.complete, other.complete)?,
            eligible_timely: add(self.eligible_timely, other.eligible_timely)?,
            processed_in_budget: add(self.processed_in_budget, other.processed_in_budget)?,
        })
    }

    fn check(self, scope: &'static str, reported: Self) -> Result<()> {
        for (stage, expected, actual) in [
            ("scheduled", self.scheduled, reported.scheduled),
            ("complete", self.complete, reported.complete),
            (
                "eligible timely",
                self.eligible_timely,
                reported.eligible_timely,
            ),
            (
                "processed in budget",
                self.processed_in_budget,
                reported.processed_in_budget,
            ),
        ] {
            if actual != expected {
                return Err(Error::Count {
                    scope,
                    stage,
                    expected,
                    actual,
                });
            }
        }
        Ok(())
    }
}

pub(crate) fn scratch_bytes(entries: usize) -> Result<u64> {
    let bytes = size_of::<usize>()
        .checked_mul(entries)
        .ok_or(Error::Overflow)?;
    isize::try_from(bytes).map_err(|_| Error::Overflow)?;
    u64::try_from(bytes).map_err(|_| Error::Overflow)
}

fn reserve(host: &Budget, entries: usize) -> Result<Reservation> {
    host.try_reserve_with_status(&Request {
        fixed_bytes: scratch_bytes(entries)?,
        setup_bytes: 0,
        workers: NonZeroUsize::MIN,
        max_buffers: 0,
        bytes_per_buffer: 0,
    })
    .map_err(Error::Host)?
    .map_err(|kind| match kind {
        io::ErrorKind::OutOfMemory => Error::Scratch,
        io::ErrorKind::ResourceBusy => Error::Workers,
        _ => Error::Host(kind.into()),
    })
}

fn charge(work: &mut usize, units: usize) -> Result<()> {
    *work = work.checked_sub(units).ok_or(Error::Work)?;
    Ok(())
}

fn ordered_indices(
    indices: &mut Vec<usize>,
    len: usize,
    work: &mut usize,
    key: impl Fn(usize) -> Hash,
) -> Result<()> {
    // Logical work covers index construction, sorting depth, and the scan.
    let depth = usize::BITS - len.saturating_sub(1).leading_zeros();
    let per_entry = 2 + depth as usize;
    charge(work, len.checked_mul(per_entry).ok_or(Error::Overflow)?)?;
    indices.clear();
    indices.extend(0..len);
    indices.sort_unstable_by_key(|&index| key(index));
    Ok(())
}

fn visit_unique<T: Copy + Eq>(
    records: &[T],
    indices: &mut Vec<usize>,
    work: &mut usize,
    record: &'static str,
    key: impl Fn(T) -> Hash,
    mut visit: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    ordered_indices(indices, records.len(), work, |i| key(records[i]))?;
    let mut previous = None;
    for &index in indices.iter() {
        let value = records[index];
        let id = key(value);
        if let Some((prior_id, prior)) = previous
            && id == prior_id
        {
            if prior != value {
                return Err(Error::ConflictingIdentity { record, id });
            }
            continue;
        }
        visit(value)?;
        previous = Some((id, value));
    }
    Ok(())
}

impl Incidents {
    fn observe(&mut self, funnel: &mut Funnel, attempt: Attempt, cutoff: Duration) -> Result<()> {
        use Outcome::*;

        funnel.eligible_timely |= u64::from(attempt.eligible_timely);
        match attempt.outcome {
            outcome @ (Compared { preparation } | ProtocolRejected { preparation, .. }) => {
                let compared = matches!(
                    outcome,
                    Compared { .. }
                        | ProtocolRejected {
                            comparison_complete: true,
                            ..
                        }
                );
                funnel.complete |= u64::from(compared);
                self.missing_preparation =
                    add(self.missing_preparation, u64::from(preparation.is_none()))?;
                let processed = attempt.eligible_timely && preparation.is_some_and(|t| t <= cutoff);
                funnel.processed_in_budget |= u64::from(processed);
            }
            OperatorFailed => self.operator_failures = add(self.operator_failures, 1)?,
            Excluded | Reversed => self.exclusions = add(self.exclusions, 1)?,
            Attempted | Registered | Incomplete => {}
        }
        Ok(())
    }
}

/// Evaluate only the fixed evidence. The caller reconciles archive history and
/// verifies the frozen schedule, timing policy, and custody before projection.
pub(crate) fn decide(evidence: Evidence<'_>, host: &Budget, work: &mut usize) -> Result<Decision> {
    evidence
        .counts
        .scripted
        .add(evidence.counts.outside)?
        .check("aggregate from roles", evidence.counts.aggregate)?;

    charge(work, evidence.opportunities.len())?;
    let mut entries = evidence.scored_blocks.map_or(0, <[_]>::len);
    entries = entries.max(evidence.opportunities.len());
    for opportunity in evidence.opportunities {
        entries = entries.max(opportunity.attempts.len());
    }
    let _reservation = reserve(host, entries)?;
    let mut indices = Vec::new();
    indices
        .try_reserve_exact(entries)
        .map_err(|_| Error::Allocation)?;
    if indices.capacity() != entries {
        return Err(Error::Allocation);
    }

    let opportunities = evidence.opportunities;
    ordered_indices(&mut indices, opportunities.len(), work, |i| {
        opportunities[i].id
    })?;
    for pair in indices.windows(2) {
        let id = opportunities[pair[0]].id;
        if id == opportunities[pair[1]].id {
            return Err(Error::ConflictingIdentity {
                record: "opportunity",
                id,
            });
        }
    }

    let mut counts = Counts::default();
    let mut incidents = Incidents::default();
    for opportunity in opportunities {
        let mut funnel = Funnel {
            scheduled: 1,
            ..Funnel::default()
        };
        visit_unique(
            opportunity.attempts,
            &mut indices,
            work,
            "attempt",
            |attempt| attempt.id,
            |attempt| incidents.observe(&mut funnel, attempt, evidence.preparation_cutoff),
        )?;
        let role = match opportunity.role {
            Role::Scripted => &mut counts.scripted,
            Role::Outside => &mut counts.outside,
        };
        *role = role.add(funnel)?;
    }
    counts.aggregate = counts.scripted.add(counts.outside)?;
    counts
        .scripted
        .check("scripted", evidence.counts.scripted)?;
    counts.outside.check("outside", evidence.counts.outside)?;

    let coverage = evidence
        .scored_blocks
        .map(|blocks| {
            let mut coverage = Coverage::default();
            visit_unique(
                blocks,
                &mut indices,
                work,
                "scored block",
                |block| block.id,
                |block| {
                    coverage.scored = add(coverage.scored, 1)?;
                    if block.verification == Verification::IndependentFullMatch {
                        coverage.independent_full_matches =
                            add(coverage.independent_full_matches, 1)?;
                    } else {
                        coverage.first_unverified.get_or_insert(block);
                    }
                    Ok(())
                },
            )?;
            Ok(coverage)
        })
        .transpose()?;

    Ok(Decision {
        counts,
        incidents,
        coverage,
        custody: evidence.custody,
    })
}
