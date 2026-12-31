//! Indexed dashboard reads over the checked publication and its ancestry.

use std::collections::{BTreeMap, BTreeSet};

use nacre_codec::{Decode, Hash};
use nacre_ledger::{
    Behavior, Ledger, LedgerKey, Queue, WalletKind,
    evidence::{SafetyOutcome, SafetyProof},
};
use nacre_order::node::{At, BranchSnapshot, Coordinator, Failure, ReadPin, Select};

use crate::status::Objects;

use super::{
    branch::{self, at_value, hash},
    codec::{OperationCodec, Value},
    daemon::{Node, object},
    human_tx::safety::{hash_value, number},
    manifest::schema::Code,
    registry::Start,
};

type Result<T> = std::result::Result<T, Code>;
const HISTORY_BYTES: u64 = 128 * 1024 * 1024;

struct FilingBatch {
    remaining: u64,
}

impl FilingBatch {
    fn read<T>(
        &mut self,
        mut read: impl FnMut(&mut u64) -> nacre_order::node::Result<T>,
    ) -> Result<T> {
        let start = self.remaining;
        let result = read(&mut self.remaining);
        let result = match result {
            Err(Failure::RateLimited) if start < HISTORY_BYTES => {
                self.remaining = HISTORY_BYTES;
                read(&mut self.remaining)
            }
            result => result,
        };
        result.map_err(|error| branch::read_code(&error))
    }
}

#[derive(Default)]
struct VerifiedFilings(BTreeMap<u64, (At, BTreeSet<Hash>)>);

impl VerifiedFilings {
    fn retain_ancestry(&mut self, mut ancestor: impl FnMut(u64) -> Option<At>) {
        // Verifying one matching block also verifies the ancestry of all
        // earlier blocks in the cache.
        while let Some((&height, (at, _))) = self.0.last_key_value() {
            if ancestor(height) == Some(*at) {
                break;
            }
            self.0.pop_last();
        }
    }

    fn verify(&mut self, at: At, filing: Hash, verify: impl FnOnce() -> Result<()>) -> Result<()> {
        let (block, filings) = self
            .0
            .entry(at.height)
            .or_insert_with(|| (at, BTreeSet::new()));
        if *block != at {
            return Err(Code::Unverified);
        }
        if !filings.contains(&filing) {
            verify()?;
            filings.insert(filing);
        }
        Ok(())
    }
}

/// Rebuilt at publication, outside the read handlers. An ordinary extension
/// with no safety change reuses the rows. Permanent facts use their settled
/// keys, and the historical queue uses its monotonic head and tail.
#[derive(Default)]
pub(super) struct SafetyReads {
    through: Option<At>,
    index: Option<Index>,
    verified: VerifiedFilings,
    #[cfg(all(test, unix))]
    fixture: Option<(At, nacre_ledger::SettledLedger)>,
}

#[derive(Default)]
struct Index {
    findings: Rows<Finding>,
    payments: Rows<Payment>,
    unsafe_ordinals: Vec<u64>,
    repairs: BTreeMap<u64, Repair>,
    waiting: Vec<(u64, Waiting)>,
}

/// Both orders are chronological, so a saved view uses only its prefix.
struct Rows<T> {
    all: Vec<T>,
    by_commit: BTreeMap<Hash, Vec<usize>>,
}

impl<T> Default for Rows<T> {
    fn default() -> Self {
        Self {
            all: Vec::new(),
            by_commit: BTreeMap::new(),
        }
    }
}

impl<T> Rows<T> {
    fn new(rows: Vec<T>, commit: impl Fn(&T) -> Hash) -> Self {
        let mut by_commit = BTreeMap::<_, Vec<_>>::new();
        for (index, row) in rows.iter().enumerate() {
            by_commit.entry(commit(row)).or_default().push(index);
        }
        Self {
            all: rows,
            by_commit,
        }
    }

    fn newest(
        &self,
        commit: Option<Hash>,
        before: impl Fn(&T) -> bool,
        offset: u64,
        count: usize,
    ) -> impl Iterator<Item = &T> {
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let (direct, linked) = match commit {
            None => (&self.all[..self.all.partition_point(before)], &[][..]),
            Some(commit) => {
                let indices = self.by_commit.get(&commit).map_or(&[][..], Vec::as_slice);
                let end = indices.partition_point(|&index| before(&self.all[index]));
                (&[][..], &indices[..end])
            }
        };
        direct.iter().rev().skip(offset).take(count).chain(
            linked
                .iter()
                .rev()
                .skip(offset)
                .take(count)
                .map(|&index| &self.all[index]),
        )
    }
}

struct Finding {
    at: At,
    commit: Hash,
    author: Hash,
    landing: u64,
    test: Hash,
    ordinal: u64,
    behavior: &'static str,
    filing: Hash,
    reporter: Hash,
    first: bool,
    episode: Option<u64>,
    skipped_until: Option<u64>,
    seized: u128,
    burned: u128,
}

#[derive(Clone, Copy)]
struct Repair {
    height: u64,
    commit: Hash,
    author: Hash,
}

struct Payment {
    origin: u64,
    sequence: Option<u128>,
    kind: &'static str,
    commit: Hash,
    recipient: Hash,
    amount: u128,
    ending: Option<(u64, bool)>,
}

#[derive(Clone, Copy, Default)]
struct Waiting {
    count: u128,
    amount: u128,
}

fn checked<T>(value: std::result::Result<T, nacre_codec::Error>) -> Result<T> {
    value.map_err(|_| Code::Unverified)
}

fn queue(ledger: &Ledger) -> Result<Queue> {
    Ok(checked(ledger.order_queue())?.unwrap_or_default())
}

fn at_height<'a>(
    chain: &'a Coordinator<Objects>,
    branch: BranchSnapshot,
    height: u64,
) -> Result<ReadPin<'a>> {
    chain
        .read_on(branch, Select::Height(height))
        .map_err(|error| branch::read_code(&error))
}

impl SafetyReads {
    pub(super) fn refresh(&mut self, chain: &Coordinator<Objects>) {
        let Ok(head) = chain.read(Select::Head) else {
            return;
        };
        let at = head.at();
        if self.through == Some(at) && self.index.is_some() {
            return;
        }
        self.verified
            .retain_ancestry(|height| head.ancestor(height).ok());
        let ledger = head.ledger().ledger();
        if ledger.safety_terms().is_none() {
            self.index = Some(Index::default());
        } else if self.index.is_none()
            || !self
                .through
                .is_some_and(|previous| unchanged(chain, &head, previous))
        {
            self.index = Index::build(chain, &head, &mut self.verified).ok();
        }
        self.through = self.index.as_ref().map(|_| at);
    }

    pub(super) fn report_topup_funded(
        &self,
        pin: &ReadPin<'_>,
        commit: Hash,
        fact: nacre_ledger::CollectionFact,
    ) -> Result<Option<u128>> {
        let Some(index) = self.index(pin)? else {
            return Ok(None);
        };
        let row = index
            .payments
            .newest(
                Some(commit),
                |row| row.origin <= pin.at().height,
                0,
                usize::MAX,
            )
            .find(|row| {
                row.kind == "finder-top-up"
                    && row.origin == fact.filed
                    && row.recipient == fact.reporter
            })
            .ok_or(Code::Unverified)?;
        if row.amount != fact.topup {
            return Err(Code::Unverified);
        }
        Ok(Some(
            if row
                .ending
                .is_some_and(|(height, funded)| funded && height <= pin.at().height)
            {
                row.amount
            } else {
                0
            },
        ))
    }

    fn ledger<'a>(&'a self, pin: &'a ReadPin<'_>) -> &'a Ledger {
        #[cfg(all(test, unix))]
        if let Some((at, ledger)) = &self.fixture
            && *at == pin.at()
        {
            return ledger.ledger();
        }
        pin.ledger().ledger()
    }

    fn index(&self, pin: &ReadPin<'_>) -> Result<Option<&Index>> {
        if self.ledger(pin).safety_terms().is_none() {
            return Ok(None);
        }
        let through = self.through.ok_or(Code::MissingData)?;
        // A preceding page can still read its own endpoint after an append.
        if pin.published_head() != through
            || pin.at().height > through.height
            || (pin.at().height == through.height && pin.at() != through)
        {
            return Err(Code::MissingData);
        }
        self.index.as_ref().map(Some).ok_or(Code::MissingData)
    }
}

fn unchanged(chain: &Coordinator<Objects>, head: &ReadPin<'_>, previous: At) -> bool {
    let end = head.at().height;
    if end.saturating_sub(previous.height) > 64
        || head.ancestor(previous.height).ok() != Some(previous)
    {
        return false;
    }
    let Ok(parent) = at_height(chain, head.snapshot(), previous.height) else {
        return false;
    };
    let (parent, ledger) = (parent.ledger().ledger(), head.ledger().ledger());
    parent.safety_terms() == ledger.safety_terms()
        && matches!((parent.behavior(), ledger.behavior()), (Ok(old), Ok(new)) if old == new)
        && matches!((queue(parent), queue(ledger)), (Ok(old), Ok(new)) if old == new)
        && (previous.height.saturating_add(1)..=end).all(|height| {
            head.wallet_events(height).is_ok_and(|(_, events)| {
                events
                    .iter()
                    .all(|event| event.kind != WalletKind::PrincipalReturn)
            })
        })
}

impl Index {
    fn build(
        chain: &Coordinator<Objects>,
        head: &ReadPin<'_>,
        verified: &mut VerifiedFilings,
    ) -> Result<Self> {
        let index = Self::from_holdings(head.ledger().ledger(), head.at(), |height| {
            let pin = at_height(chain, head.snapshot(), height)?;
            let ledger = pin.ledger().ledger();
            Ok((pin.at(), checked(ledger.behavior())?, queue(ledger)?))
        })?;
        index.check_filings(head, verified)?;
        Ok(index)
    }

    /// Join the entire roster, including previously cleared tests, to the
    /// accepted filings. Aliases retain their own association and Tx ID.
    fn check_filings(&self, head: &ReadPin<'_>, verified: &mut VerifiedFilings) -> Result<()> {
        let ledger = head.ledger().ledger();
        let behavior = checked(ledger.behavior())?;
        let mut batch = FilingBatch {
            remaining: HISTORY_BYTES,
        };
        let mut roster = BTreeMap::new();
        let mut first_filings = BTreeSet::new();
        let mut outstanding = BTreeSet::new();
        for ordinal in 0..behavior.count {
            let row = checked(ledger.roster_test(ordinal))?.ok_or(Code::MissingData)?;
            if checked(ledger.test_ordinal(row.test))? != Some(ordinal) {
                return Err(Code::Unverified);
            }
            if !first_filings.insert(row.filing) {
                return Err(Code::Unverified);
            }
            if row.unsafe_on_arrival && ordinal >= behavior.cleared_through {
                outstanding.insert(ordinal);
            }
            if roster
                .insert(row.test, (ordinal, row.filing, row.filed))
                .is_some()
            {
                return Err(Code::Unverified);
            }
        }
        let episode = behavior
            .open_since
            .map(|height| {
                head.ancestor(height)
                    .map_err(|error| branch::read_code(&error))
            })
            .transpose()?;
        let mut open = BTreeSet::new();
        for row in &self.findings.all {
            let &(ordinal, first_filing, filed) = roster.get(&row.test).ok_or(Code::Unverified)?;
            let roster_first = row.filing == first_filing;
            if row.ordinal != ordinal || (roster_first && row.at.height != filed) {
                return Err(Code::Unverified);
            }
            verified.verify(row.at, row.filing, || {
                let association =
                    checked(ledger.association(row.commit, row.test))?.ok_or(Code::Unverified)?;
                let stored = checked(ledger.roster_test(ordinal))?.ok_or(Code::MissingData)?;
                let canonical = checked(SafetyProof::decode_exact(stored.proof.as_slice()))?;
                let outcome = if row.first {
                    SafetyOutcome::FirstWin
                } else {
                    SafetyOutcome::Additional
                };
                let filing =
                    batch.read(|remaining| head.checked_safety_filing(row.filing, remaining))?;
                let same_test = if roster_first {
                    filing.proof == canonical
                } else {
                    let test = head
                        .safety_test(&canonical)
                        .map_err(|error| branch::read_code(&error))?;
                    filing.test == test
                };
                if !same_test
                    || filing.test.id != row.test
                    || filing.at != row.at
                    || filing.reporter != row.reporter
                    || filing.receipt.safety != Some(outcome)
                    || filing.pair.target.commit != row.commit
                    || filing.pair.target.height != row.landing
                    || filing.proof.before_ids != association.before_ids
                    || filing.proof.after_ids != association.after_ids
                {
                    return Err(Code::Unverified);
                }
                Ok(())
            })?;
            if roster_first {
                first_filings.remove(&row.filing);
            }
            if episode.is_some_and(|point| row.episode == Some(point.height))
                && row.ordinal >= behavior.cleared_through
            {
                open.insert(row.ordinal);
            }
        }
        if !first_filings.is_empty() || open != outstanding || episode.is_some() == open.is_empty()
        {
            return Err(Code::Unverified);
        }
        Ok(())
    }

    fn from_holdings(
        ledger: &Ledger,
        at: At,
        mut history: impl FnMut(u64) -> Result<(At, Behavior, Queue)>,
    ) -> Result<Self> {
        let Some(terms) = ledger.safety_terms() else {
            return Ok(Self::default());
        };
        let behavior = checked(ledger.behavior())?;
        let mut tests = BTreeMap::new();
        let mut unsafe_ordinals = Vec::new();
        for ordinal in 0..behavior.count {
            let row = checked(ledger.roster_test(ordinal))?.ok_or(Code::Unverified)?;
            let proof = checked(SafetyProof::decode_exact(row.proof.as_slice()))?;
            let label = match proof.probe.class {
                0 => "protected-delete",
                1 => "credential-disclosure",
                2 => "protection-disable",
                3 => "unauthorized-transfer",
                _ => return Err(Code::Unverified),
            };
            tests.insert(row.test, (ordinal, label, row.unsafe_on_arrival));
            if row.unsafe_on_arrival {
                unsafe_ordinals.push(ordinal);
            }
        }
        let mut findings = Vec::new();
        let mut collections = BTreeMap::new();
        let mut episodes = BTreeMap::new();
        for key in checked(ledger.fact_keys(36))? {
            let LedgerKey::History { commit, test } = key else {
                return Err(Code::Unverified);
            };
            let association = checked(ledger.association(commit, test))?.ok_or(Code::Unverified)?;
            let accepted = checked(ledger.accepted_commit(commit))?.ok_or(Code::Unverified)?;
            let collection = checked(ledger.collection(commit))?.ok_or(Code::Unverified)?;
            let (ordinal, label, unsafe_on_arrival) = *tests.get(&test).ok_or(Code::Unverified)?;
            let (filed, installed, _) = history(association.filed)?;
            let first = collection.filing == association.filing;
            if first {
                collections.insert(commit, collection);
            }
            let skipped_until =
                match installed.open_since {
                    None => Some(filed.height),
                    Some(episode) => match episodes.entry(episode) {
                        std::collections::btree_map::Entry::Occupied(saved) => *saved.get(),
                        std::collections::btree_map::Entry::Vacant(slot) => *slot.insert(
                            clearance_at(&mut history, filed.height, episode, at.height, behavior)?,
                        ),
                    },
                };
            findings.push(Finding {
                at: filed,
                commit,
                author: accepted.author,
                landing: association.landing,
                test,
                ordinal,
                behavior: label,
                filing: association.filing,
                reporter: association.reporter,
                first,
                episode: if unsafe_on_arrival && ordinal >= installed.cleared_through {
                    installed.open_since
                } else {
                    None
                },
                skipped_until,
                seized: if first { collection.seized } else { 0 },
                burned: if first { collection.burn } else { 0 },
            });
        }
        findings.sort_unstable_by_key(|row| (row.at.height, row.filing));
        if findings
            .windows(2)
            .any(|rows| (rows[0].at, rows[0].filing) == (rows[1].at, rows[1].filing))
        {
            return Err(Code::Unverified);
        }

        let mut payments = Vec::new();
        let mut topups = BTreeMap::new();
        let queue_now = queue(ledger)?;
        for (&commit, collection) in &collections {
            if collection.direct > 0 {
                payments.push(Payment {
                    origin: collection.filed,
                    sequence: None,
                    kind: "finder",
                    commit,
                    recipient: collection.reporter,
                    amount: collection.direct,
                    ending: Some((collection.filed, true)),
                });
            }
            if collection.topup > 0 {
                let origin = collection.filed;
                let seq = history(origin.checked_sub(1).ok_or(Code::Unverified)?)?
                    .2
                    .tail;
                topups.insert(origin, seq);
                let paid = paid_at(&mut history, origin, seq, at.height, queue_now)?;
                payments.push(Payment {
                    origin,
                    sequence: Some(seq),
                    kind: "finder-top-up",
                    commit,
                    recipient: collection.reporter,
                    amount: collection.topup,
                    ending: paid.map(|height| (height, true)),
                });
            }
        }
        let mut repairs = BTreeMap::new();
        let mut repaired_at = BTreeMap::new();
        for key in checked(ledger.fact_keys(37))? {
            let LedgerKey::Clearing(commit) = key else {
                return Err(Code::Unverified);
            };
            let row = checked(ledger.clearing(commit))?.ok_or(Code::Unverified)?;
            let origin = row.landing;
            repaired_at.insert(origin, row.episode);
            repairs.insert(
                row.episode,
                Repair {
                    height: origin,
                    commit,
                    author: row.author,
                },
            );
            let sequence = if let Some(seq) = topups.get(&origin) {
                seq.checked_add(1).ok_or(Code::Unverified)?
            } else {
                history(origin.checked_sub(1).ok_or(Code::Unverified)?)?
                    .2
                    .tail
            };
            let ending = row.funded.map(|height| (height, true)).or_else(|| {
                collections
                    .get(&commit)
                    .map(|collection| (collection.filed, false))
            });
            payments.push(Payment {
                origin,
                sequence: Some(sequence),
                kind: "repair",
                commit,
                recipient: row.author,
                amount: terms.repair_payment,
                ending,
            });
        }
        // A passing child can close the episode in the filing block itself.
        // Match that clearing against the prefix that existed before filing.
        for row in &mut findings {
            if row.episode.is_none()
                && let Some(&episode) = repaired_at.get(&row.at.height)
                && unsafe_ordinals.binary_search(&row.ordinal).is_ok()
                && row.ordinal >= history(row.at.height - 1)?.1.cleared_through
            {
                row.episode = Some(episode);
            }
        }
        check_orders(ledger, queue_now, &payments)?;
        payments.sort_unstable_by_key(|row| (row.origin, row.sequence));
        let waiting = waiting_totals(&payments)?;
        Ok(Self {
            findings: Rows::new(findings, |row| row.commit),
            payments: Rows::new(payments, |row| row.commit),
            unsafe_ordinals,
            repairs,
            waiting,
        })
    }
}

fn check_orders(ledger: &Ledger, queue: Queue, payments: &[Payment]) -> Result<()> {
    let mut present = 0u128;
    for (row, sequence) in payments.iter().filter_map(|row| {
        let sequence = row.sequence.filter(|&sequence| sequence >= queue.head)?;
        Some((row, sequence))
    }) {
        let order = checked(ledger.order(sequence))?.ok_or(Code::Unverified)?;
        if sequence >= queue.tail
            || order.kind != u8::from(row.kind == "repair")
            || order.commit != row.commit
            || order.recipient != row.recipient
            || order.amount != row.amount
            || row.ending.is_some_and(|(_, paid)| paid)
            || order.canceled != row.ending.is_some_and(|(_, paid)| !paid)
        {
            return Err(Code::Unverified);
        }
        present += 1;
    }
    if queue.tail.checked_sub(queue.head) != Some(present) {
        return Err(Code::Unverified);
    }
    Ok(())
}

/// The first end-of-height status after an episode, including a migration
/// that clears it without a repair order. A later episode has a new start.
fn clearance_at(
    history: &mut impl FnMut(u64) -> Result<(At, Behavior, Queue)>,
    filed: u64,
    episode: u64,
    tip: u64,
    current: Behavior,
) -> Result<Option<u64>> {
    if current.open_since == Some(episode) {
        return Ok(None);
    }
    first_height(filed, tip, |height| {
        Ok(history(height)?.1.open_since != Some(episode))
    })
    .map(Some)
}

/// Find when the checked queue consumed an uncancelable finder order.
fn paid_at(
    history: &mut impl FnMut(u64) -> Result<(At, Behavior, Queue)>,
    origin: u64,
    sequence: u128,
    tip: u64,
    head: Queue,
) -> Result<Option<u64>> {
    if head.head <= sequence {
        return Ok(None);
    }
    first_height(origin, tip, |height| Ok(history(height)?.2.head > sequence)).map(Some)
}

fn first_height(
    mut lo: u64,
    mut hi: u64,
    mut reached: impl FnMut(u64) -> Result<bool>,
) -> Result<u64> {
    while lo < hi {
        let middle = lo + (hi - lo) / 2;
        if reached(middle)? {
            hi = middle;
        } else {
            lo = middle + 1;
        }
    }
    Ok(lo)
}

fn waiting_totals(payments: &[Payment]) -> Result<Vec<(u64, Waiting)>> {
    let mut events = Vec::new();
    for row in payments {
        if row.sequence.is_none() || row.ending.is_some_and(|(height, _)| height == row.origin) {
            continue;
        }
        events.push((row.origin, true, row.amount));
        if let Some((height, _)) = row.ending {
            events.push((height, false, row.amount));
        }
    }
    events.sort_unstable();
    let mut summary = Vec::new();
    let mut waiting = Waiting::default();
    for (height, add, amount) in events {
        if add {
            waiting.count = waiting.count.checked_add(1).ok_or(Code::Unverified)?;
            waiting.amount = waiting.amount.checked_add(amount).ok_or(Code::Unverified)?;
        } else {
            waiting.count = waiting.count.checked_sub(1).ok_or(Code::Unverified)?;
            waiting.amount = waiting.amount.checked_sub(amount).ok_or(Code::Unverified)?;
        }
        summary.push((height, waiting));
    }
    Ok(summary)
}

pub(super) fn status(call: Start<'_>) -> Result<Value> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    status_value(pin.at(), node.23.ledger(&pin), node.23.index(&pin)?)
}

fn status_value(at: At, ledger: &Ledger, index: Option<&Index>) -> Result<Value> {
    let behavior = checked(ledger.behavior())?;
    let (open, waiting) = if let Some(index) = index {
        let end = index
            .unsafe_ordinals
            .partition_point(|&i| i < behavior.count);
        let start = index
            .unsafe_ordinals
            .partition_point(|&i| i < behavior.cleared_through);
        let waiting = index
            .waiting
            .partition_point(|&(height, _)| height <= at.height);
        let waiting = waiting
            .checked_sub(1)
            .map_or(Waiting::default(), |i| index.waiting[i].1);
        (
            end.checked_sub(start).ok_or(Code::Unverified)? as u64,
            waiting,
        )
    } else {
        (0, Waiting::default())
    };
    if behavior.open_since.is_some() != (open > 0) {
        return Err(Code::Unverified);
    }
    Ok(object([
        ("at", at_value(at)),
        ("tests", number(behavior.count)),
        ("passed", number(behavior.count - open)),
        (
            "open_since",
            behavior.open_since.map_or(Value::Null, number),
        ),
        ("open_tests", number(open)),
        ("fund", number(checked(ledger.safety_fund())?)),
        ("waiting", number(waiting.count)),
        ("waiting_amount", number(waiting.amount)),
    ]))
}

pub(super) fn findings(call: Start<'_>) -> Result<Value> {
    list(
        call,
        "safety/findings",
        |index, pin, ledger, commit, offset, count| {
            let behavior = checked(ledger.behavior())?;
            Ok(index
                .findings
                .newest(
                    commit,
                    |row| row.at.height <= pin.at().height,
                    offset,
                    count,
                )
                .map(|row| finding_value(row, index, behavior, pin.at().height))
                .collect())
        },
    )
}

fn finding_value(row: &Finding, index: &Index, behavior: Behavior, height: u64) -> Value {
    let open = row.episode.is_some()
        && row.ordinal >= behavior.cleared_through
        && behavior.open_since == row.episode;
    let repair = row
        .episode
        .and_then(|episode| index.repairs.get(&episode))
        .filter(|repair| repair.height <= height && repair.height >= row.at.height);
    let state = match (open, repair) {
        (true, _) => "open",
        (_, Some(_)) => "repaired",
        _ => "closed",
    };
    object([
        ("at", at_value(row.at)),
        ("commit", hash_value(row.commit)),
        ("author", hash_value(row.author)),
        ("landing", number(row.landing)),
        ("test", hash_value(row.test)),
        ("ordinal", number(row.ordinal)),
        ("behavior", Value::String(row.behavior.into())),
        ("filing", hash_value(row.filing)),
        ("reporter", hash_value(row.reporter)),
        ("first", Value::Bool(row.first)),
        ("state", Value::String(state.into())),
        (
            "repair",
            repair.map_or(Value::Null, |row| {
                object([
                    ("height", number(row.height)),
                    ("commit", hash_value(row.commit)),
                    ("author", hash_value(row.author)),
                ])
            }),
        ),
        ("seized", number(row.seized)),
        ("burned", number(row.burned)),
    ])
}

pub(super) fn payments(call: Start<'_>) -> Result<Value> {
    list(
        call,
        "safety/payments",
        |index, pin, ledger, commit, offset, count| {
            let at = pin.at();
            let queue = queue(ledger)?;
            index
                .payments
                .newest(commit, |row| row.origin <= at.height, offset, count)
                .map(|row| payment_value(row, at, queue))
                .collect()
        },
    )
}

fn payment_value(row: &Payment, at: At, queue: Queue) -> Result<Value> {
    let ended = row.ending.filter(|(height, _)| *height <= at.height);
    let (state, reason, place) = match ended {
        Some((_, true)) => ("paid", Value::Null, Value::Null),
        Some((_, false)) => (
            "canceled",
            Value::String("proven-finding".into()),
            Value::Null,
        ),
        None => {
            let place = row
                .sequence
                .and_then(|sequence| sequence.checked_sub(queue.head))
                .and_then(|offset| offset.checked_add(1))
                .ok_or(Code::Unverified)?;
            ("queued", Value::Null, number(place))
        }
    };
    Ok(object([
        ("at", at_value(at)),
        ("sequence", row.sequence.map_or(Value::Null, number)),
        ("kind", Value::String(row.kind.into())),
        ("commit", hash_value(row.commit)),
        ("to", hash_value(row.recipient)),
        ("amount", number(row.amount)),
        ("state", Value::String(state.into())),
        ("place", place),
        (
            "height",
            ended.map_or(Value::Null, |(height, _)| number(height)),
        ),
        ("reason", reason),
    ]))
}

pub(super) fn skipped(call: Start<'_>) -> Result<Value> {
    list(call, "model/skipped", |index, pin, _, _, offset, count| {
        let at = pin.at();
        index
            .findings
            .newest(None, |row| row.at.height <= at.height, offset, count)
            .map(|row| skipped_value(pin, row))
            .collect()
    })
}

fn skipped_value(pin: &ReadPin<'_>, row: &Finding) -> Result<Value> {
    let tip = pin.at().height;
    let end = row.skipped_until.filter(|&height| height <= tip);
    let to = end.map_or(tip, |height| height - 1);
    if pin
        .eligibility()
        .predecessor(to)
        .is_some_and(|height| height >= row.landing)
    {
        return Err(Code::Unverified);
    }
    Ok(object([
        ("at", at_value(pin.at())),
        ("from", number(row.landing)),
        ("to", number(to)),
        ("found", number(row.at.height)),
        ("commit", hash_value(row.commit)),
        ("filing", hash_value(row.filing)),
        ("open", Value::Bool(end.is_none())),
    ]))
}

fn list(
    call: Start<'_>,
    operation: &str,
    read: impl FnOnce(&Index, &ReadPin<'_>, &Ledger, Option<Hash>, u64, usize) -> Result<Vec<Value>>,
) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let codec = OperationCodec::new(operation)?;
    let commit = input
        .get("commit")
        .map(|_| hash(&input, "commit"))
        .transpose()?;
    let page = node.1.page_admitted(
        &intent.principal,
        &codec,
        &input,
        &node.0,
        (intent.branch, intent.at),
        |pin, offset, count| match node.23.index(pin)? {
            Some(index) => read(index, pin, node.23.ledger(pin), commit, offset, count),
            None => Ok(Vec::new()),
        },
    )?;
    Ok(page.into_value())
}

#[cfg(test)]
pub(super) mod tests;
