//! Carry supplied signed transactions through the production inclusion,
//! execution and settlement owners on a private height journal.
//!
//! The parent snapshot is never written. Each transaction runs on a private
//! copy of the running journal, which replaces the running journal only when
//! inclusion and execution complete within the block's consensus room. The
//! finished template is then replayed from the exact published parent with
//! only the survivors.

use super::*;
use nacre_codec::VarU64;
use nacre_ledger::{
    AuthorityPolicy, HeightJournal, Outcome, Receipt, SessionEntry, SettlementError, SignedTx,
};
use nacre_rules::capacity::WireLimits;

const ENTRIES: Failure = Failure::StagingCapacity("transaction queue entries");
const BYTES: Failure = Failure::StagingCapacity("transaction queue bytes");

/// Caller-owned local intake limits for supplied signed transactions. Every
/// supplied record counts, including exact duplicates, before any
/// deduplication or parsing. Consensus limits still come from the parent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionBudget {
    pub entries: usize,
    pub bytes: usize,
}

impl TransactionBudget {
    /// Derive the intake from measured available memory.
    pub(in crate::node) fn measured() -> Result<Self> {
        let (entries, bytes) = queue::limits_for_memory(queue::measure_memory()?);
        Ok(Self { entries, bytes })
    }
}

/// Why one supplied record is absent from a template. No reason claims that
/// a well-formed transaction is invalid in another block.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Omission {
    /// The bytes do not frame as exactly one signed transaction under the
    /// parent's authority policy, or its domain, inclusive validity height or
    /// signer roles exclude this child.
    Framing,
    /// The same transaction ID was supplied with different witness bytes.
    /// The earliest supplied copy is kept.
    Duplicate,
    /// The transaction cannot be included or its filing or proposal
    /// did not complete successfully.
    Inclusion,
    /// The parent's block transaction count, body bytes or fee limit has no
    /// room for it after the earlier survivors, or the staging union is full.
    Capacity,
    /// The preview cannot execute this form under the available rules
    /// and branch context.
    Unsupported,
    /// Required filing or proposal inputs are missing or damaged locally.
    Pending,
}

/// What one preview did with the supplied transactions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TransactionOutcome {
    /// Included transaction IDs in block order.
    pub included: Vec<Hash>,
    /// First supplied position and reason for each omitted record. Exact
    /// duplicate copies share their first position and are not listed.
    pub omitted: Vec<(usize, Omission)>,
    /// Production receipts for the included transactions, in block order.
    pub receipts: Vec<Receipt>,
    /// Tips paid by the included transactions.
    pub tips: u128,
    /// Units charged by the included transactions.
    pub units: u128,
    session_after: Option<SessionEntry>,
}

impl TransactionOutcome {
    /// Session state after a successful single-transaction preview.
    pub fn session_after(&self) -> Option<&SessionEntry> {
        self.session_after.as_ref()
    }
}

/// Consensus room for the transaction list of one child.
#[derive(Clone, Copy, Debug)]
pub(in crate::node) struct Room {
    /// The parent's `BlockTx`.
    pub count: u64,
    /// Bytes available to the encoded list, including its count prefix.
    pub bytes: u128,
    /// The parent's `FeeLimit`, less units already charged in the journal.
    pub fee_units: u128,
}

impl Room {
    /// Bytes for the list once the rest of the body, the header and any
    /// detached bytes are fixed. Every supplied limit set must hold.
    pub(in crate::node) fn new<D>(
        parent: &Snapshot<D>,
        journal: &HeightJournal<'_>,
        fixed_body: usize,
        detached: u128,
        limits: &[WireLimits],
    ) -> Result<Self> {
        Self::with_header(
            parent,
            journal,
            fixed_body,
            detached,
            limits,
            BlockHeader::MIN_ENCODED_LEN,
        )
    }

    /// The same room for a header of the given encoded length. A backed
    /// header carries its mining proof inside the block byte limit.
    pub(in crate::node) fn with_header<D>(
        parent: &Snapshot<D>,
        journal: &HeightJournal<'_>,
        fixed_body: usize,
        detached: u128,
        limits: &[WireLimits],
        header_bytes: usize,
    ) -> Result<Self> {
        let header = header_bytes as u128;
        let fixed = fixed_body as u128;
        let bytes = limits
            .iter()
            .map(|limits| {
                limits
                    .body
                    .min(limits.block.saturating_sub(header + detached))
                    .saturating_sub(fixed)
            })
            .min()
            .unwrap_or(0);
        let charged = journal
            .receipts()
            .iter()
            .try_fold(0u128, |sum, receipt| {
                sum.checked_add(u128::from(receipt.units))
            })
            .ok_or(crate::ARITHMETIC)?;
        Ok(Self {
            count: parent.rules.order.get("BlockTx"),
            bytes,
            fee_units: parent
                .rules
                .order
                .value(7, "FeeLimit")
                .saturating_sub(charged),
        })
    }
}

/// The survivors' signed bytes and the preview outcome.
pub(in crate::node) struct Carried<'a> {
    pub raw: Vec<&'a [u8]>,
    pub outcome: TransactionOutcome,
    pub openings: BTreeMap<Hash, Opened>,
}

impl Carried<'_> {
    pub fn empty() -> Self {
        Self {
            raw: Vec::new(),
            outcome: TransactionOutcome::default(),
            openings: BTreeMap::new(),
        }
    }

    /// The encoded transaction list for the block body.
    pub(in crate::node) fn encode(&self, body: &mut Vec<u8>) {
        VarU64(self.raw.len() as u64).encode(body);
        for raw in &self.raw {
            body.extend_from_slice(raw);
        }
    }
}

type OpenExam<'a> = dyn FnMut(&mut HeightJournal<'_>) -> Result<()> + 'a;
type ExecuteFiling<'a> = dyn FnMut(&mut HeightJournal<'_>) -> Result<(u128, u128)> + 'a;
/// Dispatch the included sole 58 or 59 with the signed bytes already
/// listed in the block and the remaining raw job capacity.
type ExecuteSafety<'a> = dyn FnMut(
        &mut HeightJournal<'_>,
        &SignedTx<'_>,
        &[&[u8]],
        u128,
    ) -> Result<crate::node::safety::block::Filed>
    + 'a;

/// Context for ordinary previews with filings, exam openings or objective bounty work.
pub(in crate::node) struct OrdinaryActions<'a> {
    pub env: &'a Environment,
    pub order: &'a BlockHistory,
    pub score_budget: u128,
    pub open_exam: &'a mut OpenExam<'a>,
    pub execute_filing: &'a mut ExecuteFiling<'a>,
    pub execute_safety: &'a mut ExecuteSafety<'a>,
}

type ExecuteProposals<'a> = dyn FnMut(
        &mut HeightJournal<'_>,
        (u128, u128),
        u128,
        &BTreeMap<Hash, Opened>,
    ) -> Result<(u128, u128)>
    + 'a;

/// Select proposal transactions using the same staged action ledger and
/// preflight as replay. Only listed attempts count toward the block union.
pub(super) struct ProposalSelection<'a, D> {
    context: replay::ProposalContext<'a, D>,
    upgrades: &'a mut upgrade::Book,
    attempted: upgrade::Attempted<'static>,
    catalogs: upgrade::Catalogs<'static>,
    score_budget: u128,
    work_room: u128,
}

impl<'a, D: Clone> ProposalSelection<'a, D> {
    pub fn new(
        context: replay::ProposalContext<'a, D>,
        upgrades: &'a mut upgrade::Book,
        score_budget: u128,
        work_room: u128,
    ) -> Self {
        let rules = &context.rules.order;
        Self {
            attempted: upgrade::Attempted::with_reads(rules, None),
            catalogs: upgrade::Catalogs::with_reads(rules, None),
            context,
            upgrades,
            score_budget,
            work_room,
        }
    }

    pub fn execute(
        &mut self,
        journal: &mut HeightJournal<'_>,
        source: &mut impl CatalogSource,
        (work, local): (u128, u128),
        fee_room: u128,
        openings: &BTreeMap<Hash, Opened>,
    ) -> Result<(u128, u128)> {
        let mut book = self.upgrades.clone();
        let mut checks = bounty::Checks {
            env: self.context.env,
            order: self.context.order,
            budget: self.work_room,
            work,
            local,
            local_failure: None,
        };
        let included = self.attempted.select(|attempted| {
            let result = self.context.execute(
                journal,
                &mut book,
                source,
                attempted,
                &mut self.catalogs,
                openings,
                |contract, test| checks.evaluate(contract, test),
                self.score_budget,
            );
            if let Some(error) = checks.local_failure.take() {
                return Err(error);
            }
            result?;
            let receipt = journal
                .receipts()
                .last()
                .expect("executed proposal receipt");
            if u128::from(receipt.units) > fee_room {
                return Err(SettlementError::BlockFeeLimitExceeded.into());
            }
            Ok(receipt.outcome == Outcome::Success)
        })?;
        if included {
            *self.upgrades = book;
        }
        Ok((checks.work, checks.local))
    }
}

/// Bounded intake of supplied signed transactions for one preview.
pub(in crate::node) struct TransactionQueue<'a> {
    /// First supplied position and bytes, exact duplicates removed.
    records: Vec<(usize, &'a [u8])>,
}

impl<'a> TransactionQueue<'a> {
    pub(in crate::node) fn empty() -> Self {
        Self {
            records: Vec::new(),
        }
    }

    /// Charge each supplied record, duplicates included, before comparing or
    /// parsing any signed bytes.
    pub(in crate::node) fn from_attempts(
        signed: impl IntoIterator<Item = &'a [u8]>,
        budget: TransactionBudget,
    ) -> Result<Self> {
        let mut entries = budget.entries;
        let mut bytes = budget.bytes;
        let mut seen = BTreeSet::new();
        let mut records = Vec::new();
        for (index, raw) in signed.into_iter().enumerate() {
            entries = entries.checked_sub(1).ok_or(ENTRIES)?;
            bytes = bytes.checked_sub(raw.len()).ok_or(BYTES)?;
            if seen.insert(raw) {
                records.push((index, raw));
            }
        }
        Ok(Self { records })
    }

    pub(in crate::node) fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Include and execute every survivor in consensus order on `journal`.
    /// Omitted records leave the journal exactly as before their attempt.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit transaction execution inputs"
    )]
    pub(in crate::node) fn execute(
        &self,
        journal: &mut HeightJournal<'_>,
        net: Net,
        base_rate: u128,
        policy: AuthorityPolicy,
        room: Room,
        mut ordinary: Option<OrdinaryActions<'_>>,
        mut proposals: Option<&mut ExecuteProposals<'_>>,
    ) -> Result<Carried<'a>> {
        let mut outcome = TransactionOutcome::default();
        let mut planned = BTreeMap::new();
        for &(index, raw) in &self.records {
            let mut reader = Reader::new(raw);
            let framed = SignedTx::read(&mut reader, policy)
                .ok()
                .filter(|_| reader.remaining() == 0)
                .and_then(|tx| Some((tx.sibling_frame(net, journal.height()).ok()?, tx)));
            let Some((frame, tx)) = framed else {
                outcome.omitted.push((index, Omission::Framing));
                continue;
            };
            if !supported(tx.tags(), ordinary.is_some(), proposals.is_some()) {
                outcome.omitted.push((index, Omission::Unsupported));
                continue;
            }
            // One ID has one core, so it has one sender, lane and nonce.
            let follows_filing = tx.tags() != [55];
            let order = (
                follows_filing,
                frame.sender,
                frame.lane,
                frame.nonce,
                frame.id,
            );
            if planned.contains_key(&order) {
                outcome.omitted.push((index, Omission::Duplicate));
                continue;
            }
            planned.insert(order, (index, tx));
        }
        let mut raw = Vec::new();
        let mut openings = BTreeMap::new();
        let mut bytes = 0u128;
        let mut score_work = 0;
        let mut check_work = 0;
        for (index, tx) in planned.into_values() {
            let count = raw.len() as u64 + 1;
            let encoded =
                bytes + tx.wire.len() as u128 + VarU64(count).encode_to_vec().len() as u128;
            if count > room.count || encoded > room.bytes {
                outcome.omitted.push((index, Omission::Capacity));
                continue;
            }
            let mut trial = journal.clone();
            let Ok(authority) = trial.include_transaction(&tx.request(net, base_rate)) else {
                outcome.omitted.push((index, Omission::Inclusion));
                continue;
            };
            let mut work = score_work;
            let mut local = check_work;
            let executed = match tx.tags() {
                [42 | 43] => trial.execute_mining_grant().map_err(Failure::from),
                [55] => match ordinary.as_mut() {
                    Some(context) => (context.execute_filing)(&mut trial).map(|charge| {
                        (work, local) = charge;
                    }),
                    None => Err(Failure::Unsupported),
                },
                [56] => trial.execute_seal().map_err(Failure::from),
                [58 | 59] => {
                    use nacre_ledger::evidence::Dispatched;
                    let context = ordinary.as_mut().expect("checked ordinary action");
                    let available = context.score_budget.saturating_sub(work);
                    match (context.execute_safety)(&mut trial, &tx, &raw, available) {
                        Ok(filed) => match filed.dispatched {
                            Dispatched::Done(_) => {
                                work += filed.work;
                                Ok(())
                            }
                            Dispatched::Pending | Dispatched::Retry => {
                                outcome.omitted.push((index, Omission::Pending));
                                continue;
                            }
                            Dispatched::Unselectable => {
                                outcome.omitted.push((index, Omission::Capacity));
                                continue;
                            }
                        },
                        Err(Failure::Pending | Failure::MissingData) => {
                            outcome.omitted.push((index, Omission::Pending));
                            continue;
                        }
                        // Fee room is decided below like any other action.
                        Err(error @ Failure::Ledger(SettlementError::BlockFeeLimitExceeded)) => {
                            Err(error)
                        }
                        // Replay refuses what the hook refuses here.
                        Err(Failure::Ledger(_) | Failure::Encoding(_) | Failure::Invalid(_)) => {
                            outcome.omitted.push((index, Omission::Inclusion));
                            continue;
                        }
                        Err(error) => Err(error),
                    }
                }
                [57] => {
                    let context = ordinary.as_mut().expect("checked ordinary action");
                    (context.open_exam)(&mut trial)
                }
                [22..=24] => {
                    let context = ordinary.as_ref().expect("checked ordinary action");
                    let mut checks = bounty::Checks {
                        env: context.env,
                        order: context.order,
                        budget: context.score_budget,
                        work,
                        local,
                        local_failure: None,
                    };
                    let result = trial.execute_actions_with_context(
                        |_, _| unreachable!("bounty action contains no proposal"),
                        |record, test| checks.evaluate(record, test),
                        context.score_budget,
                    );
                    if let Some(error) = checks.local_failure {
                        return Err(error);
                    }
                    if checks.work > context.score_budget {
                        outcome.omitted.push((index, Omission::Capacity));
                        continue;
                    }
                    work = checks.work;
                    local = checks.local;
                    result.map_err(Failure::from)
                }
                tags if tags.contains(&50) => {
                    let execute = proposals.as_mut().expect("checked proposal action");
                    execute(
                        &mut trial,
                        (work, local),
                        room.fee_units - outcome.units,
                        &openings,
                    )
                    .map(|charges| {
                        (work, local) = charges;
                    })
                }
                _ => trial.execute_actions().map_err(Failure::from),
            };
            match executed {
                Ok(()) => {}
                Err(Failure::Ledger(SettlementError::BlockFeeLimitExceeded)) => {
                    outcome.omitted.push((index, Omission::Capacity));
                    continue;
                }
                Err(Failure::Ledger(SettlementError::UnsupportedValidSemantics { .. })) => {
                    outcome.omitted.push((index, Omission::Unsupported));
                    continue;
                }
                Err(Failure::Pending | Failure::MissingData) if tx.tags() == [55] => {
                    outcome.omitted.push((index, Omission::Inclusion));
                    continue;
                }
                Err(Failure::Unsupported) if tx.tags() == [55] => {
                    outcome.omitted.push((index, Omission::Unsupported));
                    continue;
                }
                Err(error) if tx.tags().contains(&50) => {
                    let reason = match error {
                        Failure::Pending | Failure::MissingData => Omission::Pending,
                        Failure::Unsupported => Omission::Unsupported,
                        Failure::Encoding(nacre_codec::Error::InvalidValue(
                            upgrade::CONSENSUS_STAGE_BLOCK,
                        )) => Omission::Capacity,
                        Failure::Encoding(nacre_codec::Error::InvalidValue(
                            "bounty work or score",
                        )) => Omission::Inclusion,
                        Failure::Encoding(nacre_codec::Error::InvalidValue(
                            "bounty historical scoring rules",
                        )) => Omission::Unsupported,
                        error => return Err(error),
                    };
                    outcome.omitted.push((index, reason));
                    continue;
                }
                Err(error) => return Err(error),
            }
            let receipt = trial
                .receipts()
                .last()
                .cloned()
                .ok_or(Failure::Invalid("transaction receipt"))?;
            // Select only successful filings and postings. An omitted
            // candidate consumes neither the sender's nonce nor block fees.
            if (tx.tags() == [55] || tx.tags().contains(&50)) && receipt.outcome != Outcome::Success
            {
                outcome.omitted.push((index, Omission::Inclusion));
                continue;
            }
            let units = outcome
                .units
                .checked_add(u128::from(receipt.units))
                .ok_or(crate::ARITHMETIC)?;
            if units > room.fee_units {
                outcome.omitted.push((index, Omission::Capacity));
                continue;
            }
            if self.records.len() == 1
                && receipt.outcome == nacre_ledger::Outcome::Success
                && let Some(key_id) = authority.session_id()
            {
                outcome.session_after = trial.ledger().session(authority.sender(), key_id)?;
            }
            score_work = work;
            check_work = local;
            outcome.units = units;
            outcome.tips = outcome
                .tips
                .checked_add(receipt.tip)
                .ok_or(crate::ARITHMETIC)?;
            if receipt.outcome == Outcome::Opened(nacre_ledger::PostVerdict::Agreement) {
                openings.insert(
                    receipt.tx_id,
                    Opened {
                        height: journal.height(),
                        index: raw.len() as u32,
                        tx: tx.core.to_vec(),
                        tx_version: authority.policy().transaction_version(),
                    },
                );
            }
            outcome.included.push(receipt.tx_id);
            outcome.receipts.push(receipt);
            bytes += tx.wire.len() as u128;
            raw.push(tx.wire);
            *journal = trial;
        }
        outcome.omitted.sort_unstable();
        Ok(Carried {
            raw,
            outcome,
            openings,
        })
    }
}

/// Only ordinary previews resolve exam, bounty and safety context here.
fn supported(tags: &[u8], ordinary: bool, proposals: bool) -> bool {
    if proposals && tags.contains(&50) {
        return tags.iter().all(|&tag| matches!(tag, 0..=39 | 50..=52));
    }
    (ordinary && matches!(tags, [22..=24 | 57..=59]))
        || matches!(tags, [42 | 43 | 55 | 56])
        || tags
            .iter()
            .all(|&tag| matches!(tag, 0..=21 | 25..=39 | 51 | 52))
}
