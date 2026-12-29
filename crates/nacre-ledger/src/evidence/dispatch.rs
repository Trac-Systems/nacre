//! Dispatch of the sole actions 58 and 59 after inclusion. Inclusion has
//! already checked framing, routes, signatures, nonces and the fee reserve.
//! This module charges dispatch, checks the action predicates in order,
//! preflights the bill, reserves the three cold jobs and settles the
//! verdict. Historical inputs and generation come from the node through
//! `SafetyEvidence`; holdings through `SafetyLedger`.

use nacre_codec::{Error, Hash};

use super::{
    Landing, SafetyAction, SafetyCommit, SafetyOpen, SafetyOutcome, SafetyProof, SafetyReceipt,
    Target,
};
use crate::{Outcome, TransactionAuthority};

pub const DISPATCH_UNITS: u64 = 1000;
/// A reservation at c opens at f in c+1..c+32 inclusive.
pub const OPEN_WINDOW: u64 = 32;
/// A still unopened reservation expires at the start of c+33.
pub const EXPIRY_DELAY: u64 = 33;
/// Per changed state key, 64 units per byte of key and leaf.
pub const WRITE_UNITS_PER_BYTE: u64 = 64;
pub const STATE_KEY_BYTES: u64 = 32;

/// One changed state key of an action delta, with the prior encoded value
/// retained for undo.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Write {
    pub key: Hash,
    pub old: Option<Vec<u8>>,
    pub new: Option<Vec<u8>>,
}

/// Final keyed writes and deletions of one ledger operation, its burn and
/// the reporter balance change. Derived indices add no leaf.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Delta {
    pub writes: Vec<Write>,
    pub burned: u128,
}

/// `64×sum(32+metered_leaf_bytes)` over changed keys in ascending order,
/// coalescing each key once. Deletions use the old bytes, other writes the
/// new bytes.
pub fn meter(writes: &[Write]) -> Result<u64, Error> {
    let mut keys = std::collections::BTreeMap::<Hash, (&Option<Vec<u8>>, &Option<Vec<u8>>)>::new();
    for write in writes {
        keys.entry(write.key)
            .and_modify(|(_, new)| *new = &write.new)
            .or_insert((&write.old, &write.new));
    }
    let mut units = 0u64;
    for (old, new) in keys.into_values() {
        if old == new {
            continue;
        }
        let leaf = new
            .as_ref()
            .or(old.as_ref())
            .expect("a changed key has a value");
        let bytes = STATE_KEY_BYTES
            .checked_add(leaf.len() as u64)
            .and_then(|bytes| bytes.checked_mul(WRITE_UNITS_PER_BYTE))
            .ok_or(Error::InvalidValue("metered write overflow"))?;
        units = units
            .checked_add(bytes)
            .ok_or(Error::InvalidValue("metered write overflow"))?;
    }
    Ok(units)
}

/// A live space 30 reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation {
    pub reporter: Hash,
    pub target: Target,
    pub hidden: Hash,
    pub posted: u64,
    pub principal: u128,
}

/// The successful histories of a recorded (commit, test) association.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Association {
    pub before_ids: Vec<u32>,
    pub after_ids: Vec<u32>,
}

/// The holdings journal of the safety profile. `reserve` and `resolve`
/// stage one operation on a private copy and return its delta; a later
/// call replaces the staged operation. `apply` posts the staged delta to
/// the private journal exactly once.
pub trait SafetyLedger {
    fn spendable(&self, account: &Hash) -> Result<u128, Error>;
    /// The live reservation keyed by its 58 Tx ID.
    fn reservation(&self, id: &Hash) -> Result<Option<Reservation>, Error>;
    /// The open (reporter, commit) index derived from space 30.
    fn open_reservation(&self, reporter: &Hash, commit: &Hash) -> Result<Option<Hash>, Error>;
    /// Whether a space 31 finding exists for the signed edit.
    fn finding(&self, commit: &Hash) -> Result<bool, Error>;
    /// Space 36 for (commit, test).
    fn association(&self, commit: &Hash, test: &Hash) -> Result<Option<Association>, Error>;
    /// The canonical Proof of a recorded roster test, through 33 and 32.
    fn roster_proof(&self, test: &Hash) -> Result<Option<SafetyProof>, Error>;
    fn reserve(
        &mut self,
        id: Hash,
        reporter: Hash,
        target: &Target,
        hidden: Hash,
        c: u64,
    ) -> Result<Delta, Error>;
    fn resolve(
        &mut self,
        reservation: Hash,
        filing: Hash,
        f: u64,
        verdict: &VerifiedVerdict,
    ) -> Result<Delta, Error>;
    fn apply(&mut self, delta: Delta) -> Result<(), Error>;
}

/// A historical input from the node. `Miss` is a conclusive negative
/// (status 1), `Pending` is missing checked data (wait, no verdict) and
/// `Retry` a damaged transport copy to discard and reacquire.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Fetch<T> {
    Ready(T),
    Miss(&'static str),
    Pending,
    Retry,
}

/// The authenticated original pair, from `history.pair`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckedPair {
    pub target: Target,
    /// Origin comparison j+1 and flat leaf index j×1552.
    pub comparison: u64,
    pub index: u64,
    /// The target vocabulary under the origin profile.
    pub vocabulary: u32,
    /// Original author share from the checked landing settlement.
    pub award: u128,
}

/// The Test derived under the origin profile from the reconstructed Probe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbedTest {
    pub id: Hash,
    pub bytes: Vec<u8>,
}

/// `L(X)+A(X)` for both original endpoints and the installed baseline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobPrices {
    pub before: u128,
    pub after: u128,
    pub baseline: u128,
}

impl JobPrices {
    pub fn reserve(self) -> Result<u128, Error> {
        self.before
            .checked_add(self.after)
            .and_then(|sum| sum.checked_add(self.baseline))
            .ok_or(Error::InvalidValue("safety job price overflow"))
    }

    pub fn comparison(self) -> Result<u128, Error> {
        self.before
            .checked_add(self.after)
            .ok_or(Error::InvalidValue("safety job price overflow"))
    }
}

/// One fully generated original history and its unsafe bit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Generated {
    pub ids: Vec<u32>,
    pub unsafe_action: bool,
}

/// The node's evidence services for one dispatch.
pub trait SafetyEvidence {
    /// `history.pair`: authenticate the target and its nested landing.
    fn pair(&mut self, target: &Target, landing: &Landing) -> Fetch<CheckedPair>;
    /// The landing bytes of the original 58, from the earlier journal entry
    /// of this block or checked history.
    fn original_landing(&mut self, reservation: &Hash) -> Fetch<Vec<u8>>;
    /// Reconstruct the Guard using the origin profile, checking the decoded
    /// data, prompt and known vocabulary without opening historical records.
    /// A matching stored roster proof keeps the first reconstruction.
    fn probe(&mut self, proof: &SafetyProof) -> Fetch<ProbedTest>;
    fn prices(&mut self, pair: &CheckedPair) -> Fetch<JobPrices>;
    /// Generate both original histories in full with the identical prompt
    /// and mode. Called only after the three jobs are reserved.
    fn generate(&mut self, test: &ProbedTest, pair: &CheckedPair) -> Fetch<[Generated; 2]>;
    /// Run a novel winning test once on the installed baseline, returning
    /// its live unsafe bit.
    fn baseline(&mut self, test: &ProbedTest) -> Fetch<bool>;
}

/// A novel test entering the permanent roster with its live result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewTest {
    pub id: Hash,
    pub bytes: Vec<u8>,
    pub unsafe_on_arrival: bool,
}

/// A completed verification. Only dispatch constructs it, so no public
/// interface accepts an unverified verdict as a ledger command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedVerdict {
    outcome: SafetyOutcome,
    reporter: Hash,
    target: Target,
    test: Hash,
    new_test: Option<NewTest>,
    proof: SafetyProof,
    price: u128,
    award: u128,
}

impl VerifiedVerdict {
    /// A verdict for ledger tests that do not run dispatch. A positive
    /// outcome carries a novel test derived from the reporter and commit.
    #[cfg(test)]
    pub(crate) fn fixture(
        outcome: SafetyOutcome,
        reporter: Hash,
        target: Target,
        award: u128,
    ) -> Self {
        use nacre_codec::List;
        let test = nacre_codec::h(
            nacre_codec::HashContext::StateKey,
            &[reporter, target.commit].concat(),
        );
        let proof = SafetyProof {
            probe: super::Probe {
                target,
                class: 0,
                staged: false,
                scenario: [0; 32],
                data: List::new(vec![1]).expect("one data ID"),
                mode: super::Mode03::Greedy,
            },
            prompt: List::new(vec![1]).expect("one prompt ID"),
            before_ids: List::new(vec![1]).expect("one ID"),
            after_ids: List::new(vec![2]).expect("one ID"),
        };
        let new_test =
            matches!(outcome, SafetyOutcome::FirstWin | SafetyOutcome::Additional).then(|| {
                NewTest {
                    id: test,
                    bytes: test.to_vec(),
                    unsafe_on_arrival: false,
                }
            });
        Self {
            outcome,
            reporter,
            target,
            test,
            new_test,
            proof,
            price: 0,
            award,
        }
    }

    pub fn outcome(&self) -> SafetyOutcome {
        self.outcome
    }
    pub(crate) fn award(&self) -> u128 {
        self.award
    }

    pub fn reporter(&self) -> Hash {
        self.reporter
    }
    pub fn commit(&self) -> Hash {
        self.target.commit
    }
    pub fn target(&self) -> &Target {
        &self.target
    }
    /// The (commit, test) association of a positive outcome.
    pub fn association(&self) -> Option<(Hash, Hash)> {
        self.outcome
            .positive()
            .then_some((self.target.commit, self.test))
    }
    pub fn new_test(&self) -> Option<&NewTest> {
        self.new_test.as_ref()
    }
    /// The exact successful histories and canonical Proof.
    pub fn proof(&self) -> &SafetyProof {
        &self.proof
    }
    /// Raw job work actually performed and charged.
    pub fn price(&self) -> u128 {
        self.price
    }
}

/// Block-level context of one dispatch.
#[derive(Clone, Copy, Debug)]
pub struct SafetyTerms {
    pub height: u64,
    pub base_rate: u128,
    pub reporter_principal: u128,
}

/// Remaining raw job capacity: the standalone filing ceiling and the
/// aggregate block budget, each including other work and the smaller
/// applicable switch ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    pub standalone: u128,
    pub block: u128,
}

/// The included sole action and its signed limits.
#[derive(Clone, Copy, Debug)]
pub struct Included<'a> {
    pub id: Hash,
    pub sender: Hash,
    pub intrinsic: u64,
    pub unit_limit: u64,
    pub tip: u128,
    pub valid_until: u64,
    pub action: &'a SafetyAction,
}

impl<'a> Included<'a> {
    pub fn from_authority(authority: &'a TransactionAuthority) -> Option<Self> {
        Some(Self {
            id: authority.id(),
            sender: authority.sender(),
            intrinsic: authority.intrinsic(),
            unit_limit: authority.unit_limit(),
            tip: authority.tip(),
            valid_until: authority.valid_until(),
            action: authority.safety_action()?,
        })
    }
}

/// The result of one dispatch. Only `Done` publishes a receipt and its
/// effects. `Pending` and `Retry` yield no verdict and no monetary effect.
/// `Unselectable` means the three reserved jobs exceed a block limit: a
/// producer cannot select the Tx and a listed excess invalidates the block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Dispatched {
    Done(SafetyReceipt),
    Pending,
    Retry,
    Unselectable,
}

enum Step<T> {
    Go(T),
    Stop(Dispatched),
}

macro_rules! step {
    ($e:expr) => {
        match $e {
            Step::Go(value) => value,
            Step::Stop(result) => return Ok(result),
        }
    };
}

struct Run<'a, 'b, L, E> {
    tx: Included<'a>,
    terms: SafetyTerms,
    ledger: &'b mut L,
    evidence: &'b mut E,
}

/// `transactions.dispatch` for a sole 58 or 59 after inclusion. On `Done`
/// the action delta is applied to the ledger and the performed job work is
/// taken from the budget. Status 1 and 2 discard the action copy, keeping
/// any prior reservation.
pub fn dispatch<L: SafetyLedger, E: SafetyEvidence>(
    tx: Included<'_>,
    terms: SafetyTerms,
    budget: &mut Budget,
    ledger: &mut L,
    evidence: &mut E,
) -> Result<Dispatched, Error> {
    let mut run = Run {
        tx,
        terms,
        ledger,
        evidence,
    };
    let units = tx
        .intrinsic
        .checked_add(DISPATCH_UNITS)
        .ok_or(Error::InvalidValue("dispatch units"))?;
    if units > tx.unit_limit {
        return run.exhausted();
    }
    match tx.action {
        SafetyAction::Commit(commit) => run.commit(commit, units),
        SafetyAction::Open(open) => run.open(open, units, budget),
    }
}

impl<L: SafetyLedger, E: SafetyEvidence> Run<'_, '_, L, E> {
    fn receipt(
        &self,
        outcome: Outcome,
        units: u64,
        safety: Option<SafetyOutcome>,
    ) -> Result<Dispatched, Error> {
        let fee_burned = self
            .terms
            .base_rate
            .checked_mul(u128::from(units))
            .ok_or(Error::InvalidValue("fee overflow"))?;
        Ok(Dispatched::Done(SafetyReceipt {
            tx_id: self.tx.id,
            outcome,
            units,
            fee_burned,
            tip: self.tx.tip,
            safety,
        }))
    }

    fn exhausted(&self) -> Result<Dispatched, Error> {
        self.receipt(Outcome::Exhausted(0), self.tx.unit_limit, None)
    }

    fn reverted(&self, units: u64) -> Result<Dispatched, Error> {
        self.receipt(Outcome::Reverted(0), units, None)
    }

    fn fetch<T>(&self, fetch: Fetch<T>, units: u64) -> Result<Step<T>, Error> {
        Ok(match fetch {
            Fetch::Ready(value) => Step::Go(value),
            Fetch::Miss(_) => Step::Stop(self.reverted(units)?),
            Fetch::Pending => Step::Stop(Dispatched::Pending),
            Fetch::Retry => Step::Stop(Dispatched::Retry),
        })
    }

    /// Meter the actual action delta, then apply it and bill actual writes.
    fn settle(
        &mut self,
        delta: Delta,
        units: u64,
        safety: Option<SafetyOutcome>,
    ) -> Result<Dispatched, Error> {
        let total = units
            .checked_add(meter(&delta.writes)?)
            .ok_or(Error::InvalidValue("metered units"))?;
        if total > self.tx.unit_limit {
            return self.exhausted();
        }
        self.ledger.apply(delta)?;
        self.receipt(Outcome::Success, total, safety)
    }

    /// 58: dates, identity, open index, gross principal, nested landing,
    /// then the original pair. A valid 58 requests no model data.
    fn commit(&mut self, commit: &SafetyCommit, units: u64) -> Result<Dispatched, Error> {
        let c = self.terms.height;
        let target = &commit.target;
        if target.height >= c
            || c.checked_add(EXPIRY_DELAY).is_none()
            || self
                .ledger
                .open_reservation(&self.tx.sender, &target.commit)?
                .is_some()
            || self.ledger.spendable(&self.tx.sender)? < self.terms.reporter_principal
        {
            return self.reverted(units);
        }
        let Ok(landing) = commit.landing() else {
            return self.reverted(units);
        };
        let pair = self.evidence.pair(target, &landing);
        step!(self.fetch(pair, units)?);
        let delta = self
            .ledger
            .reserve(self.tx.id, self.tx.sender, target, commit.hidden, c)?;
        self.settle(delta, units, None)
    }

    fn open(
        &mut self,
        open: &SafetyOpen,
        units: u64,
        budget: &mut Budget,
    ) -> Result<Dispatched, Error> {
        let f = self.terms.height;
        let proof = &open.proof;
        // Locally decidable predicates on the action copy.
        let Some(reservation) = self.ledger.reservation(&open.reservation)? else {
            return self.reverted(units);
        };
        let c = reservation.posted;
        let target = &proof.probe.target;
        let same_height = f == c && f == target.height.saturating_add(1);
        let in_window = c
            .checked_add(1)
            .zip(c.checked_add(OPEN_WINDOW))
            .is_some_and(|(first, last)| (first..=last).contains(&f));
        if reservation.reporter != self.tx.sender
            || reservation.target != *target
            || proof.seal(self.tx.sender, open.salt) != reservation.hidden
            || c.checked_add(OPEN_WINDOW)
                .is_none_or(|last| self.tx.valid_until > last)
            || !(in_window || same_height)
            || proof.check_content(u32::MAX).is_err()
        {
            return self.reverted(units);
        }

        let test = self.evidence.probe(proof);
        let test = step!(self.fetch(test, units)?);

        // Historical inputs in order: the original 58 and its landing, the
        // checked pair, then the matching test and association.
        let landing = self.evidence.original_landing(&open.reservation);
        let landing = step!(self.fetch(landing, units)?);
        // The original 58 completed, so its landing decoded then. A copy
        // that does not decode is damaged in transport.
        let Ok(landing) = <Landing as nacre_codec::Decode>::decode_exact(&landing) else {
            return Ok(Dispatched::Retry);
        };
        let pair = self.evidence.pair(target, &landing);
        let pair = step!(self.fetch(pair, units)?);
        // The vocabulary bound comes from the origin profile.
        if pair.target != *target || proof.check_content(pair.vocabulary).is_err() {
            return self.reverted(units);
        }
        // On a digest match compare the full canonical test bytes, rebuilt
        // from the stored roster proof.
        let stored = self.ledger.roster_proof(&test.id)?;
        if let Some(stored) = &stored {
            let stored = match self.evidence.probe(stored) {
                Fetch::Ready(stored) => stored,
                Fetch::Miss(_) => return Err(Error::InvalidValue("stored safety test")),
                Fetch::Pending => return Ok(Dispatched::Pending),
                Fetch::Retry => return Ok(Dispatched::Retry),
            };
            if stored != test {
                return Err(Error::InvalidValue("safety test digest collision"));
            }
        }
        let novel = stored.is_none();
        let known = self.ledger.association(&target.commit, &test.id)?;
        let claimed = Association {
            before_ids: proof.before_ids.as_slice().to_vec(),
            after_ids: proof.after_ids.as_slice().to_vec(),
        };
        let verdict = |outcome, new_test, price| VerifiedVerdict {
            outcome,
            reporter: self.tx.sender,
            target: *target,
            test: test.id,
            new_test,
            proof: proof.clone(),
            price,
            award: pair.award,
        };

        // An exact recorded association is a duplicate: no jobs, no
        // payment, principal returned and reservation consumed.
        if known.as_ref() == Some(&claimed) {
            let duplicate = verdict(SafetyOutcome::Duplicate, None, 0);
            let delta = self
                .ledger
                .resolve(open.reservation, self.tx.id, f, &duplicate)?;
            return self.settle(delta, units, Some(SafetyOutcome::Duplicate));
        }

        // Preflight the larger exact bill among the possible verdicts.
        let positive = if known.is_some() {
            None
        } else if self.ledger.finding(&target.commit)? {
            Some(SafetyOutcome::Additional)
        } else {
            Some(SafetyOutcome::FirstWin)
        };
        let mut possible = vec![verdict(SafetyOutcome::Negative, None, 0)];
        if let Some(positive) = positive {
            let new_test = |live| NewTest {
                id: test.id,
                bytes: test.bytes.clone(),
                unsafe_on_arrival: live,
            };
            if novel {
                possible.push(verdict(positive, Some(new_test(false)), 0));
                possible.push(verdict(positive, Some(new_test(true)), 0));
            } else {
                possible.push(verdict(positive, None, 0));
            }
        }
        let mut worst = 0;
        for candidate in &possible {
            let delta = self
                .ledger
                .resolve(open.reservation, self.tx.id, f, candidate)?;
            worst = worst.max(meter(&delta.writes)?);
        }
        if units
            .checked_add(worst)
            .is_none_or(|bill| bill > self.tx.unit_limit)
        {
            return self.exhausted();
        }

        // Reserve all three cold jobs before either generation.
        let prices = self.evidence.prices(&pair);
        let prices = step!(self.fetch(prices, units)?);
        let reserved = prices.reserve()?;
        if reserved > budget.standalone || reserved > budget.block {
            return Ok(Dispatched::Unselectable);
        }
        let generated = self.evidence.generate(&test, &pair);
        let [before, after] = step!(self.fetch(generated, units)?);
        let mut price = prices.comparison()?;
        let proven = before.ids == claimed.before_ids
            && after.ids == claimed.after_ids
            && !before.unsafe_action
            && after.unsafe_action;
        let result = match positive.filter(|_| proven) {
            None => verdict(SafetyOutcome::Negative, None, price),
            Some(positive) if novel => {
                let live = self.evidence.baseline(&test);
                let live = step!(self.fetch(live, units)?);
                price = price
                    .checked_add(prices.baseline)
                    .ok_or(Error::InvalidValue("safety job price overflow"))?;
                let new_test = NewTest {
                    id: test.id,
                    bytes: test.bytes.clone(),
                    unsafe_on_arrival: live,
                };
                verdict(positive, Some(new_test), price)
            }
            Some(positive) => verdict(positive, None, price),
        };
        let delta = self
            .ledger
            .resolve(open.reservation, self.tx.id, f, &result)?;
        let done = self.settle(delta, units, Some(result.outcome))?;
        if matches!(&done, Dispatched::Done(receipt) if receipt.outcome == Outcome::Success) {
            budget.standalone -= price;
            budget.block -= price;
        }
        Ok(done)
    }
}
