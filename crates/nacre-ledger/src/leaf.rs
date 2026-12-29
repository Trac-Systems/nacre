use nacre_codec::{Decode, Encode, Error, Hash, Reader, Versioned, impl_nbe_enum, impl_nbe_struct};
use nacre_rules::{PROPOSAL_PRINCIPAL, Proposal};
use nacre_state::{Key, MAX_VALUE_BYTES};

use crate::objects::*;
use crate::{AuthRule, DueSubject, LedgerKey, PendingRecovery, SessionEntry};

/// Space 1 body. The initial account has no installed authorization, and
/// crediting it does not install one. Deposits and counters are retained.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Account {
    pub auth: Option<AuthRule>,
    pub balance: u128,
    pub locked_deposit: u128,
    pub lanes: [u64; 16],
    pub session_key_next_id: u32,
    pub auth_epoch: u64,
    pub session_count: u8,
    pub pending_recovery: Option<PendingRecovery>,
    pub auth_rate: u128,
    pub auth_deposit: u128,
    pub pending_deposit: u128,
}

impl Account {
    pub fn with_balance(balance: u128) -> Self {
        Self {
            balance,
            ..Self::default()
        }
    }

    fn encoded_len(&self) -> usize {
        // Body without either optional payload (including both option tags).
        223 + self.auth.as_ref().map_or(0, AuthRule::encoded_len)
            + self
                .pending_recovery
                .as_ref()
                .map_or(0, PendingRecovery::encoded_len)
    }
}

impl Encode for Account {
    fn encode(&self, out: &mut Vec<u8>) {
        self.auth.encode(out);
        self.balance.encode(out);
        self.locked_deposit.encode(out);
        for lane in self.lanes {
            lane.encode(out);
        }
        self.session_key_next_id.encode(out);
        self.auth_epoch.encode(out);
        self.session_count.encode(out);
        self.pending_recovery.encode(out);
        self.auth_rate.encode(out);
        self.auth_deposit.encode(out);
        self.pending_deposit.encode(out);
    }
}

impl Decode for Account {
    const MIN_ENCODED_LEN: usize = 223;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let auth = Option::decode(reader)?;
        let balance = u128::decode(reader)?;
        let locked_deposit = u128::decode(reader)?;
        let mut lanes = [0; 16];
        for lane in &mut lanes {
            *lane = u64::decode(reader)?;
        }
        Ok(Self {
            auth,
            balance,
            locked_deposit,
            lanes,
            session_key_next_id: u32::decode(reader)?,
            auth_epoch: u64::decode(reader)?,
            session_count: u8::decode(reader)?,
            pending_recovery: Option::decode(reader)?,
            auth_rate: u128::decode(reader)?,
            auth_deposit: u128::decode(reader)?,
            pending_deposit: u128::decode(reader)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImmatureCredit {
    pub amount: u128,
}
impl_nbe_struct!(ImmatureCredit { amount: u128 });

/// The 248-byte embedded safety Target, without a version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafetyTarget {
    pub network: u32,
    pub fork: u32,
    pub genesis: Hash,
    pub height: u64,
    pub block: Hash,
    pub position: u64,
    pub commit: Hash,
    pub rules: Hash,
    pub draw: Hash,
    pub before: Hash,
    pub after: Hash,
}
impl_nbe_struct!(SafetyTarget {
    network: u32,
    fork: u32,
    genesis: Hash,
    height: u64,
    block: Hash,
    position: u64,
    commit: Hash,
    rules: Hash,
    draw: Hash,
    before: Hash,
    after: Hash,
});

impl From<crate::evidence::Target> for SafetyTarget {
    fn from(target: crate::evidence::Target) -> Self {
        Self {
            network: target.net.0,
            fork: target.net.1,
            genesis: target.genesis,
            height: target.height,
            block: target.block,
            position: target.position,
            commit: target.commit,
            rules: target.rules,
            draw: target.draw,
            before: target.before,
            after: target.after,
        }
    }
}

impl From<SafetyTarget> for crate::evidence::Target {
    fn from(target: SafetyTarget) -> Self {
        Self {
            net: (target.network, target.fork),
            genesis: target.genesis,
            height: target.height,
            block: target.block,
            position: target.position,
            commit: target.commit,
            rules: target.rules,
            draw: target.draw,
            before: target.before,
            after: target.after,
        }
    }
}

/// Space 27: one author lot. `unpaid` is the sum of parts `next..=6`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorLot {
    pub author: Hash,
    /// The original landing height H.
    pub landing: u64,
    /// The origin O: H for kind 0, the funding height for kind 1.
    pub origin: u64,
    pub amount: u128,
    pub unpaid: u128,
    pub next: u8,
}
impl_nbe_struct!(AuthorLot {
    author: Hash,
    landing: u64,
    origin: u64,
    amount: u128,
    unpaid: u128,
    next: u8,
});

/// Space 29: one registration's author pledge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pledge {
    pub author: Hash,
    /// The assigned landing b.
    pub landing: u64,
    pub principal: u128,
    pub landed: bool,
}
impl_nbe_struct!(Pledge {
    author: Hash,
    landing: u64,
    principal: u128,
    landed: bool,
});

/// Space 30: one open reporter reservation, keyed by the reserving Tx ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation {
    pub reporter: Hash,
    pub target: SafetyTarget,
    pub hidden: Hash,
    pub posted: u64,
    pub principal: u128,
}
impl_nbe_struct!(Reservation {
    reporter: Hash,
    target: SafetyTarget,
    hidden: Hash,
    posted: u64,
    principal: u128,
});

/// Space 31: the permanent collection record of one edit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CollectionFact {
    pub landing: u64,
    pub block: Hash,
    pub filing: Hash,
    pub filed: u64,
    pub reporter: Hash,
    pub seized: u128,
    pub direct: u128,
    pub burn: u128,
    pub topup: u128,
}
impl_nbe_struct!(CollectionFact {
    landing: u64,
    block: Hash,
    filing: Hash,
    filed: u64,
    reporter: Hash,
    seized: u128,
    direct: u128,
    burn: u128,
    topup: u128,
});

/// Space 32: one appended coverage test with its canonical Proof bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoverageTest {
    pub test: Hash,
    pub proof: nacre_codec::BoundedBytes<2560>,
    pub filing: Hash,
    pub filed: u64,
    pub unsafe_on_arrival: bool,
}
impl_nbe_struct!(CoverageTest {
    test: Hash,
    proof: nacre_codec::BoundedBytes<2560>,
    filing: Hash,
    filed: u64,
    unsafe_on_arrival: bool,
});

/// Space 35: outstanding unsafe behavior.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Behavior {
    pub count: u64,
    pub cleared_through: u64,
    pub open_since: Option<u64>,
}
impl_nbe_struct!(Behavior {
    count: u64,
    cleared_through: u64,
    open_since: Option<u64>,
});

/// Space 36: the complete successful histories of one association.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct History {
    pub filed: u64,
    pub filing: Hash,
    pub reporter: Hash,
    pub landing: u64,
    pub before_ids: nacre_codec::List<u32, 64>,
    pub after_ids: nacre_codec::List<u32, 64>,
}
impl_nbe_struct!(History {
    filed: u64,
    filing: Hash,
    reporter: Hash,
    landing: u64,
    before_ids: nacre_codec::List<u32, 64>,
    after_ids: nacre_codec::List<u32, 64>,
});

/// Space 37: the permanent record of a clearing edit, funded once.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Clearing {
    pub episode: u64,
    pub landing: u64,
    pub before: Hash,
    pub after: Hash,
    pub count: u64,
    pub quality: i64,
    pub author: Hash,
    pub funded: Option<u64>,
}
impl_nbe_struct!(Clearing {
    episode: u64,
    landing: u64,
    before: Hash,
    after: Hash,
    count: u64,
    quality: i64,
    author: Hash,
    funded: Option<u64>,
});

/// Space 38: the order queue [head, tail).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Queue {
    pub head: u128,
    pub tail: u128,
}
impl_nbe_struct!(Queue {
    head: u128,
    tail: u128
});

/// Space 39: one fund order. Kind 0 pays a finder, kind 1 a repair author.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Order {
    pub kind: u8,
    pub commit: Hash,
    pub recipient: Hash,
    pub amount: u128,
    pub canceled: bool,
}
impl_nbe_struct!(Order {
    kind: u8,
    commit: Hash,
    recipient: Hash,
    amount: u128,
    canceled: bool,
});

/// Space 21 events. Each variant contains
/// the complete 08 event/amount/recipient tuple, in that order on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DueEvent {
    Mature {
        amount: u128,
        recipient: Hash,
    },
    ReturnMiningLock {
        amount: u128,
        recipient: Hash,
    },
    ExpireVerdict {
        amount: u128,
        recipient: Hash,
    },
    RefundProposal {
        amount: u128,
        recipient: Hash,
    },
    BurnProposal {
        amount: u128,
        recipient: Hash,
    },
    /// The next positive part of an author lot.
    Installment {
        amount: u128,
        recipient: Hash,
    },
    /// The return of an author pledge.
    ReturnPledge {
        amount: u128,
        recipient: Hash,
    },
    /// The expiry of a reporter reservation.
    ExpireReservation {
        amount: u128,
        recipient: Hash,
    },
}
impl_nbe_enum!(DueEvent {
    0 => Mature { amount: u128, recipient: Hash },
    1 => ReturnMiningLock { amount: u128, recipient: Hash },
    2 => ExpireVerdict { amount: u128, recipient: Hash },
    3 => RefundProposal { amount: u128, recipient: Hash },
    4 => BurnProposal { amount: u128, recipient: Hash },
    5 => Installment { amount: u128, recipient: Hash },
    6 => ReturnPledge { amount: u128, recipient: Hash },
    7 => ExpireReservation { amount: u128, recipient: Hash },
});

impl DueEvent {
    /// The payee or source account of the event.
    pub fn recipient(&self) -> Hash {
        match *self {
            Self::Mature { recipient, .. }
            | Self::ReturnMiningLock { recipient, .. }
            | Self::ExpireVerdict { recipient, .. }
            | Self::RefundProposal { recipient, .. }
            | Self::BurnProposal { recipient, .. }
            | Self::Installment { recipient, .. }
            | Self::ReturnPledge { recipient, .. }
            | Self::ExpireReservation { recipient, .. } => recipient,
        }
    }
}

/// Space 22, keyed by the complete signed commitment ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcceptedCommit {
    pub height: u64,
    pub accepted_position: u64,
    pub author: Hash,
    pub gain: u64,
    pub bounty: Option<Hash>,
}
impl_nbe_struct!(AcceptedCommit {
    height: u64,
    accepted_position: u64,
    author: Hash,
    gain: u64,
    bounty: Option<Hash>,
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockFact {
    pub gain: u64,
    pub model: Hash,
}
impl_nbe_struct!(BlockFact {
    gain: u64,
    model: Hash
});

/// Space 15. The envelope retains the original storage rate and prepaid amount.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalEntry {
    pub depositor: Hash,
    pub rate: u128,
    pub deposit: u128,
    pub proposer: Hash,
    pub proposal: Proposal,
    pub principal: u128,
}
impl_nbe_struct!(ProposalEntry {
    depositor: Hash,
    rate: u128,
    deposit: u128,
    proposer: Hash,
    proposal: Proposal,
    principal: u128,
});

impl ProposalEntry {
    fn encoded_len(&self) -> usize {
        112 + self.proposal.encode_to_vec().len()
    }

    pub(crate) fn new(proposer: Hash, rate: u128, proposal: Proposal) -> Result<Self, Error> {
        let mut entry = Self {
            depositor: proposer,
            rate,
            deposit: 0,
            proposer,
            proposal,
            principal: PROPOSAL_PRINCIPAL,
        };
        entry.deposit = rate
            .checked_mul((34 + entry.encoded_len()) as u128)
            .ok_or(Error::InvalidValue("proposal storage deposit"))?;
        Ok(entry)
    }
}

/// Class E and D ledger leaves. The typed key selects the body and its
/// single version prefix. Use v2 for spaces 7 and 22 and v1 elsewhere.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LedgerLeaf {
    AssetBalance(Box<Stored<u128>>),
    Lock(Box<Stored<Lock>>),
    Escrow(Box<Stored<Escrow>>),
    Stream(Box<Stored<Stream>>),
    Stake(Box<Stored<Stake>>),
    Name(Box<Stored<NameEntry>>),
    Asset(Box<Stored<AssetEntry>>),
    UniqueItem(Box<Stored<UniqueItem>>),
    Schedule(Box<Stored<Schedule>>),
    Tab(Box<Stored<Tab>>),
    Provider(Box<Stored<Provider>>),
    Account(Box<Account>),
    Session(Box<SessionEntry>),
    Proposal(Box<ProposalEntry>),
    Bounty(Box<crate::BountyRecord>),
    ImmatureCredit(ImmatureCredit),
    ProviderVerdict(ProviderVerdict),
    Due(DueEvent),
    AcceptedCommit(AcceptedCommit),
    BlockFact(BlockFact),
    BountyFact(crate::BountyFact),
    MiningGrant(Box<crate::MiningGrantEntry>),
    AuthorLot(AuthorLot),
    SafetyFund(u128),
    Pledge(Pledge),
    Reservation(Box<Reservation>),
    Collection(CollectionFact),
    CoverageTest(Box<CoverageTest>),
    TestOrdinal(u64),
    Coverage(u64),
    Behavior(Behavior),
    History(Box<History>),
    Clearing(Clearing),
    Queue(Queue),
    Order(Order),
}

impl LedgerLeaf {
    pub(crate) fn storage(&self) -> Option<(Hash, u128)> {
        Some(match self {
            Self::AssetBalance(e) => (e.depositor, e.deposit),
            Self::Lock(e) => (e.depositor, e.deposit),
            Self::Escrow(e) => (e.depositor, e.deposit),
            Self::Stream(e) => (e.depositor, e.deposit),
            Self::Schedule(e) => (e.depositor, e.deposit),
            Self::Bounty(e) => (e.depositor, e.deposit),
            Self::Stake(e) => (e.depositor, e.deposit),
            Self::Tab(e) => (e.depositor, e.deposit),
            Self::Provider(e) => (e.depositor, e.deposit),
            Self::Name(e) => (e.depositor, e.deposit),
            Self::Asset(e) => (e.depositor, e.deposit),
            Self::UniqueItem(e) => (e.depositor, e.deposit),
            _ => return None,
        })
    }

    pub(crate) fn native_principal(&self) -> Result<u128, Error> {
        let amount = |principal: Principal, count: u64, paid: u128| {
            if principal.asset != [0; 32] {
                return Ok(0);
            }
            principal
                .amount
                .checked_mul(u128::from(count))
                .and_then(|total| total.checked_sub(paid))
                .ok_or(Error::InvalidValue("deferred principal"))
        };
        match self {
            Self::Lock(entry) => match entry.body.kind {
                LockKind::Time { principal, .. } | LockKind::Hash { principal, .. } => {
                    amount(principal, 1, 0)
                }
            },
            Self::Escrow(entry) => amount(entry.body.principal, 1, 0),
            Self::Stream(entry) => amount(entry.body.principal, 1, entry.body.paid),
            Self::Schedule(entry) => {
                amount(entry.body.principal, entry.body.count, entry.body.paid)
            }
            Self::Bounty(entry) => Ok(entry.terms.amount),
            Self::Stake(entry) => Ok(entry.body.amount),
            Self::Tab(entry) => Ok(entry.body.deposit),
            _ => Ok(0),
        }
    }

    pub(crate) fn blocks_close(&self, key: &LedgerKey, account: Hash, height: u64) -> bool {
        match (key, self) {
            (
                LedgerKey::AssetBalance {
                    account: holder, ..
                },
                _,
            ) => *holder == account,
            (_, Self::Name(e)) => {
                e.body.owner == account && height < e.body.expiry.saturating_add(NAME_GRACE)
            }
            (_, Self::Asset(e)) => e.body.authority == Some(account),
            (_, Self::UniqueItem(e)) => e.body.owner == account,
            (_, Self::Tab(e)) => e.body.provider == account && height < e.body.expiry + TAB_GRACE,
            (_, Self::Bounty(e)) => {
                e.creator == account || e.tags.as_slice().iter().any(|tag| tag.author == account)
            }
            (_, Self::Lock(e)) => match e.body.kind {
                LockKind::Time { principal, .. } => principal.to == account,
                LockKind::Hash {
                    principal,
                    height: deadline,
                    ..
                } => height < deadline && principal.to == account,
            },
            (_, Self::Escrow(e)) => {
                height < e.body.deadline
                    && (e.body.principal.to == account || e.body.arbiter == account)
            }
            (_, Self::Stream(e)) => e.body.principal.to == account,
            (_, Self::Schedule(e)) => e.body.principal.to == account,
            _ => false,
        }
    }

    pub fn space(&self) -> u8 {
        match self {
            Self::AssetBalance(_) => 2,
            Self::Lock(_) => 4,
            Self::Escrow(_) => 5,
            Self::Stream(_) => 6,
            Self::Stake(_) => 8,
            Self::Name(_) => 9,
            Self::Asset(_) => 10,
            Self::UniqueItem(_) => 11,
            Self::Schedule(_) => 18,
            Self::Tab(_) => 12,
            Self::Provider(_) => 16,
            Self::Account(_) => 1,
            Self::Session(_) => 3,
            Self::Proposal(_) => 15,
            Self::Bounty(_) => 7,
            Self::ImmatureCredit(_) => 17,
            Self::ProviderVerdict(_) => 20,
            Self::Due(_) => 21,
            Self::AcceptedCommit(_) => 22,
            Self::BlockFact(_) => 23,
            Self::BountyFact(_) => 24,
            Self::MiningGrant(_) => 26,
            Self::AuthorLot(_) => 27,
            Self::SafetyFund(_) => 28,
            Self::Pledge(_) => 29,
            Self::Reservation(_) => 30,
            Self::Collection(_) => 31,
            Self::CoverageTest(_) => 32,
            Self::TestOrdinal(_) => 33,
            Self::Coverage(_) => 34,
            Self::Behavior(_) => 35,
            Self::History(_) => 36,
            Self::Clearing(_) => 37,
            Self::Queue(_) => 38,
            Self::Order(_) => 39,
        }
    }

    /// Actual value bytes, including the version and excluding the state key.
    pub fn encoded_len(&self) -> usize {
        2 + match self {
            Self::AssetBalance(entry) => entry.encode_to_vec().len(),
            Self::Lock(entry) => entry.encode_to_vec().len(),
            Self::Escrow(entry) => entry.encode_to_vec().len(),
            Self::Stream(entry) => entry.encode_to_vec().len(),
            Self::Stake(entry) => entry.encode_to_vec().len(),
            Self::Name(entry) => entry.encode_to_vec().len(),
            Self::Asset(entry) => entry.encode_to_vec().len(),
            Self::UniqueItem(entry) => entry.encode_to_vec().len(),
            Self::Schedule(entry) => entry.encode_to_vec().len(),
            Self::Tab(entry) => entry.encode_to_vec().len(),
            Self::Provider(entry) => entry.encode_to_vec().len(),
            Self::Account(account) => account.encoded_len(),
            Self::Session(entry) => entry.encoded_len(),
            Self::Proposal(entry) => entry.encoded_len(),
            Self::Bounty(record) => record.encoded_len() - 2,
            Self::ImmatureCredit(_) => 16,
            Self::ProviderVerdict(_) => ProviderVerdict::MIN_ENCODED_LEN,
            Self::Due(_) => 1 + 16 + 32,
            Self::AcceptedCommit(commit) => {
                8 + 8 + 32 + 8 + 1 + if commit.bounty.is_some() { 32 } else { 0 }
            }
            Self::BlockFact(_) => 8 + 32,
            Self::BountyFact(fact) => 8 + 1 + 1 + fact.payees.as_slice().len() * 48 + 16,
            Self::MiningGrant(_) => crate::MiningGrantEntry::MIN_ENCODED_LEN,
            Self::AuthorLot(_) => 32 + 8 + 8 + 16 + 16 + 1,
            Self::SafetyFund(_) => 16,
            Self::Pledge(_) => 32 + 8 + 16 + 1,
            Self::Reservation(_) => 32 + 248 + 32 + 8 + 16,
            Self::Collection(_) => 8 + 32 + 32 + 8 + 32 + 4 * 16,
            Self::CoverageTest(test) => test.encode_to_vec().len(),
            Self::TestOrdinal(_) | Self::Coverage(_) => 8,
            Self::Behavior(behavior) => 17 + 8 * usize::from(behavior.open_since.is_some()),
            Self::History(history) => history.encode_to_vec().len(),
            Self::Clearing(clearing) => 129 + 8 * usize::from(clearing.funded.is_some()),
            Self::Queue(_) => 32,
            Self::Order(_) => 1 + 32 + 32 + 16 + 1,
        }
    }

    /// Declared value capacity for 08 §2.2. Space 7 prepays two tags and gains.
    /// Class E is deposit-exempt and account increments are governed by §2.3.
    pub fn declared_len(&self) -> usize {
        match self {
            Self::Bounty(_) => crate::BountyRecord::DECLARED_LEN,
            _ => self.encoded_len(),
        }
    }

    /// The actual write footprint used in 08 §7, before multiplication.
    pub fn write_len(&self) -> usize {
        32 + self.encoded_len()
    }

    pub fn validate_for(&self, key: &LedgerKey) -> Result<(), Error> {
        let valid = match (key, self) {
            (LedgerKey::AssetBalance { asset, .. }, Self::AssetBalance(value)) => {
                value.paid_for(self.write_len()) && (*asset != [0; 32] && value.body > 0)
            }
            (LedgerKey::Lock(_), Self::Lock(value)) => {
                let principal = match value.body.kind {
                    LockKind::Time { principal, .. } | LockKind::Hash { principal, .. } => {
                        principal
                    }
                };
                value.paid_for(self.write_len())
                    && value.depositor == value.body.creator
                    && principal.amount > 0
            }
            (LedgerKey::Escrow(_), Self::Escrow(value)) => {
                value.paid_for(self.write_len())
                    && (value.depositor == value.body.creator && value.body.principal.amount > 0)
            }
            (LedgerKey::Stream(_), Self::Stream(value)) => {
                value.paid_for(self.write_len())
                    && (value.depositor == value.body.creator
                        && value.body.start <= value.body.cliff
                        && value.body.cliff <= value.body.end
                        && value.body.start < value.body.end
                        && value.body.paid < value.body.principal.amount)
            }
            (LedgerKey::Stake(_), Self::Stake(value)) => {
                value.paid_for(self.write_len())
                    && (value.depositor == value.body.owner
                        && value.body.amount > 0
                        && (1..=STAKE_DELAY).contains(&value.body.delay))
            }
            (LedgerKey::Name(_), Self::Name(value)) => {
                value.paid_for(self.write_len())
                    && (NameEntry::valid(&value.body.name)
                        && NameEntry::key(&value.body.name) == *key
                        && value.body.expiry.checked_add(NAME_GRACE).is_some())
            }
            (LedgerKey::Asset(id), Self::Asset(value)) => {
                value.paid_for(self.write_len())
                    && (*id != [0; 32]
                        && match value.body.kind {
                            AssetKind::Fungible { decimals, cap } => {
                                decimals <= 18
                                    && value.body.issued == 0
                                    && cap.is_none_or(|cap| value.body.outstanding <= cap)
                            }
                            AssetKind::Unique { cap } => {
                                value.body.outstanding <= u128::from(value.body.issued)
                                    && cap.is_none_or(|cap| value.body.issued <= cap)
                            }
                        })
            }
            (LedgerKey::UniqueItem { asset, item }, Self::UniqueItem(value)) => {
                value.paid_for(self.write_len()) && (*asset != [0; 32] && *item > 0)
            }
            (LedgerKey::Schedule(_), Self::Schedule(value)) => {
                value.paid_for(self.write_len())
                    && (value.depositor == value.body.creator
                        && value.body.every > 0
                        && value
                            .body
                            .count
                            .checked_sub(1)
                            .and_then(|n| n.checked_mul(value.body.every))
                            .and_then(|last| value.body.first.checked_add(last))
                            .is_some()
                        && value.body.paid
                            < value
                                .body
                                .principal
                                .amount
                                .checked_mul(u128::from(value.body.count))
                                .unwrap_or(0))
            }
            (LedgerKey::Tab(_), Self::Tab(value)) => {
                value.paid_for(self.write_len())
                    && (value.depositor == value.body.client
                        && value.body.deposit > 0
                        && value.body.expiry.checked_add(TAB_GRACE).is_some()
                        && hybrid_shape(value.body.total_key.as_slice()))
            }
            (LedgerKey::Provider(id), Self::Provider(value)) => {
                value.paid_for(self.write_len())
                    && (*id == value.depositor
                        && *id == value.body.owner
                        && value.body.status <= 2
                        && hybrid_shape(value.body.signing.as_slice()))
            }
            (LedgerKey::Account(_), Self::Account(account)) => {
                if let Some(auth) = &account.auth {
                    auth.validate()?;
                }
                if let Some(pending) = &account.pending_recovery {
                    pending.new_auth.validate()?;
                }
                account.session_count <= 16
            }
            (LedgerKey::Session { .. }, Self::Session(entry)) => {
                entry.validate()?;
                true
            }
            (LedgerKey::Proposal(id), Self::Proposal(entry)) => {
                *id == entry.proposal.hash()
                    && entry.depositor == entry.proposer
                    && entry.rate > 0
                    && entry.rate.checked_mul(self.write_len() as u128) == Some(entry.deposit)
                    && matches!(entry.principal, 0 | PROPOSAL_PRINCIPAL)
            }
            (LedgerKey::Bounty(_), Self::Bounty(record)) => record.validate(),
            (LedgerKey::ImmatureCredit { .. }, Self::ImmatureCredit(credit)) => credit.amount > 0,
            (LedgerKey::ProviderVerdict(_), Self::ProviderVerdict(verdict)) => {
                verdict.filing > 0
                    && verdict.expiry().is_some()
                    && if verdict.violation {
                        verdict.reward > 0
                            && verdict
                                .burned
                                .checked_sub(verdict.reward)
                                .is_some_and(|n| n <= 1)
                    } else {
                        verdict.reward == 0 && verdict.burned == 0
                    }
            }
            (
                LedgerKey::Due {
                    subject_space: DueSubject::MiningGrant,
                    subject_key,
                    ..
                },
                Self::Due(DueEvent::ReturnMiningLock { amount, recipient }),
            ) => *amount > 0 && LedgerKey::MiningGrant(*recipient).state_key() == *subject_key,
            (
                LedgerKey::Due {
                    due,
                    subject_space: DueSubject::ImmatureCredit,
                    subject_key,
                },
                Self::Due(DueEvent::Mature { amount, recipient }),
            ) => {
                *amount > 0
                    && LedgerKey::ImmatureCredit {
                        unlock: *due,
                        account: *recipient,
                    }
                    .state_key()
                        == *subject_key
            }
            (
                LedgerKey::Due {
                    subject_space: DueSubject::Verdict,
                    ..
                },
                Self::Due(DueEvent::ExpireVerdict { amount, recipient }),
            ) => *amount == 0 && *recipient == [0; 32],
            (
                LedgerKey::Due {
                    subject_space: DueSubject::Proposal,
                    ..
                },
                Self::Due(DueEvent::RefundProposal { amount, .. }),
            ) => *amount == PROPOSAL_PRINCIPAL,
            (
                LedgerKey::Due {
                    subject_space: DueSubject::Proposal,
                    ..
                },
                Self::Due(DueEvent::BurnProposal { amount, recipient }),
            ) => *amount == PROPOSAL_PRINCIPAL && *recipient == [0; 32],
            (LedgerKey::AcceptedCommit(_), Self::AcceptedCommit(commit)) => {
                commit.height > 0
                    && (commit.gain > 0
                        || (commit.accepted_position == 0 && commit.bounty.is_none()))
            }
            (LedgerKey::BlockFact { height }, Self::BlockFact(_)) => *height > 0,
            (LedgerKey::BountyFact(_), Self::BountyFact(fact)) => {
                fact.settled > 0 && (fact.refund > 0) == fact.payees.as_slice().is_empty()
            }
            (LedgerKey::MiningGrant(owner), Self::MiningGrant(grant)) => grant.validate(*owner)?,
            (
                LedgerKey::Due {
                    subject_space: DueSubject::AuthorLot,
                    ..
                },
                Self::Due(DueEvent::Installment { amount, .. }),
            )
            | (
                LedgerKey::Due {
                    subject_space: DueSubject::Pledge,
                    ..
                },
                Self::Due(DueEvent::ReturnPledge { amount, .. }),
            )
            | (
                LedgerKey::Due {
                    subject_space: DueSubject::Reservation,
                    ..
                },
                Self::Due(DueEvent::ExpireReservation { amount, .. }),
            ) => *amount > 0,
            (LedgerKey::AuthorLot { kind, .. }, Self::AuthorLot(lot)) => *kind <= 1 && lot.valid(),
            (LedgerKey::SafetyFund(_), Self::SafetyFund(balance)) => *balance > 0,
            (LedgerKey::Pledge(_), Self::Pledge(pledge)) => pledge.principal > 0,
            (LedgerKey::Reservation(_), Self::Reservation(reservation)) => {
                reservation.principal > 0 && reservation.target.network != 0
            }
            (LedgerKey::Collection(_), Self::Collection(fact)) => {
                fact.seized.checked_sub(fact.direct) == Some(fact.burn)
            }
            (LedgerKey::CoverageTest { .. }, Self::CoverageTest(_))
            | (LedgerKey::TestOrdinal(_), Self::TestOrdinal(_))
            | (LedgerKey::History { .. }, Self::History(_))
            | (LedgerKey::Behavior(_), Self::Behavior(_)) => true,
            (LedgerKey::Coverage { .. }, Self::Coverage(covered)) => *covered > 0,
            (LedgerKey::Clearing(_), Self::Clearing(_)) => true,
            (LedgerKey::Queue(_), Self::Queue(queue)) => queue.head <= queue.tail,
            (LedgerKey::Order { .. }, Self::Order(order)) => order.kind <= 1 && order.amount > 0,
            _ => return Err(Error::InvalidValue("ledger leaf space")),
        };
        if !valid || !key.singleton_zero() {
            return Err(Error::InvalidValue("ledger leaf fields"));
        }
        let length = self.encoded_len();
        if length > MAX_VALUE_BYTES {
            return Err(Error::LengthLimit {
                length: length as u64,
                max: MAX_VALUE_BYTES,
            });
        }
        Ok(())
    }

    /// Checked encoding at the typed ledger boundary.
    pub fn encode_for(&self, key: &LedgerKey) -> Result<Vec<u8>, Error> {
        self.validate_for(key)?;
        Ok(self.encode_to_vec())
    }

    /// Decode an embedded typed leaf using the external requested key.
    pub fn decode_for(key: &LedgerKey, reader: &mut Reader<'_>) -> Result<Self, Error> {
        let leaf = match key {
            LedgerKey::AssetBalance { .. } => {
                Self::AssetBalance(Box::new(Versioned::<Stored<u128>, 1>::decode(reader)?.0))
            }
            LedgerKey::Lock(_) => {
                Self::Lock(Box::new(Versioned::<Stored<Lock>, 1>::decode(reader)?.0))
            }
            LedgerKey::Escrow(_) => {
                Self::Escrow(Box::new(Versioned::<Stored<Escrow>, 1>::decode(reader)?.0))
            }
            LedgerKey::Stream(_) => {
                Self::Stream(Box::new(Versioned::<Stored<Stream>, 1>::decode(reader)?.0))
            }
            LedgerKey::Stake(_) => {
                Self::Stake(Box::new(Versioned::<Stored<Stake>, 1>::decode(reader)?.0))
            }
            LedgerKey::Name(_) => Self::Name(Box::new(
                Versioned::<Stored<NameEntry>, 1>::decode(reader)?.0,
            )),
            LedgerKey::Asset(_) => Self::Asset(Box::new(
                Versioned::<Stored<AssetEntry>, 1>::decode(reader)?.0,
            )),
            LedgerKey::UniqueItem { .. } => Self::UniqueItem(Box::new(
                Versioned::<Stored<UniqueItem>, 1>::decode(reader)?.0,
            )),
            LedgerKey::Schedule(_) => Self::Schedule(Box::new(
                Versioned::<Stored<Schedule>, 1>::decode(reader)?.0,
            )),
            LedgerKey::Tab(_) => {
                Self::Tab(Box::new(Versioned::<Stored<Tab>, 1>::decode(reader)?.0))
            }
            LedgerKey::Provider(_) => Self::Provider(Box::new(
                Versioned::<Stored<Provider>, 1>::decode(reader)?.0,
            )),
            LedgerKey::Account(_) => {
                Self::Account(Box::new(Versioned::<Account, 1>::decode(reader)?.0))
            }
            LedgerKey::Session { .. } => {
                Self::Session(Box::new(Versioned::<SessionEntry, 1>::decode(reader)?.0))
            }
            LedgerKey::Proposal(_) => {
                Self::Proposal(Box::new(Versioned::<ProposalEntry, 1>::decode(reader)?.0))
            }
            LedgerKey::Bounty(_) => Self::Bounty(Box::new(Versioned::<_, 2>::decode(reader)?.0)),
            LedgerKey::ImmatureCredit { .. } => {
                Self::ImmatureCredit(Versioned::<ImmatureCredit, 1>::decode(reader)?.0)
            }
            LedgerKey::ProviderVerdict(_) => {
                Self::ProviderVerdict(Versioned::<ProviderVerdict, 1>::decode(reader)?.0)
            }
            LedgerKey::Due { .. } => Self::Due(Versioned::<DueEvent, 1>::decode(reader)?.0),
            LedgerKey::AcceptedCommit(_) => {
                Self::AcceptedCommit(Versioned::<AcceptedCommit, 2>::decode(reader)?.0)
            }
            LedgerKey::BlockFact { .. } => {
                Self::BlockFact(Versioned::<BlockFact, 1>::decode(reader)?.0)
            }
            LedgerKey::BountyFact(_) => Self::BountyFact(Versioned::<_, 1>::decode(reader)?.0),
            LedgerKey::MiningGrant(_) => {
                Self::MiningGrant(Box::new(Versioned::<_, 1>::decode(reader)?.0))
            }
            LedgerKey::AuthorLot { .. } => Self::AuthorLot(Versioned::<_, 1>::decode(reader)?.0),
            LedgerKey::SafetyFund(_) => Self::SafetyFund(Versioned::<_, 1>::decode(reader)?.0),
            LedgerKey::Pledge(_) => Self::Pledge(Versioned::<_, 1>::decode(reader)?.0),
            LedgerKey::Reservation(_) => {
                Self::Reservation(Box::new(Versioned::<_, 1>::decode(reader)?.0))
            }
            LedgerKey::Collection(_) => Self::Collection(Versioned::<_, 1>::decode(reader)?.0),
            LedgerKey::CoverageTest { .. } => {
                Self::CoverageTest(Box::new(Versioned::<_, 1>::decode(reader)?.0))
            }
            LedgerKey::TestOrdinal(_) => Self::TestOrdinal(Versioned::<_, 1>::decode(reader)?.0),
            LedgerKey::Coverage { .. } => Self::Coverage(Versioned::<_, 1>::decode(reader)?.0),
            LedgerKey::Behavior(_) => Self::Behavior(Versioned::<_, 1>::decode(reader)?.0),
            LedgerKey::History { .. } => {
                Self::History(Box::new(Versioned::<_, 1>::decode(reader)?.0))
            }
            LedgerKey::Clearing(_) => Self::Clearing(Versioned::<_, 1>::decode(reader)?.0),
            LedgerKey::Queue(_) => Self::Queue(Versioned::<_, 1>::decode(reader)?.0),
            LedgerKey::Order { .. } => Self::Order(Versioned::<_, 1>::decode(reader)?.0),
        };
        leaf.validate_for(key)?;
        Ok(leaf)
    }

    /// Decode a complete value, including length cap and exact consumption.
    pub fn decode_exact_for(key: &LedgerKey, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_VALUE_BYTES {
            return Err(Error::LengthLimit {
                length: bytes.len() as u64,
                max: MAX_VALUE_BYTES,
            });
        }
        let mut reader = Reader::new(bytes);
        let leaf = Self::decode_for(key, &mut reader)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(leaf)
    }

    /// Leaf callback for StateTree's LedgerProof and BalanceProof verifiers.
    pub fn decode_proven(
        key: &LedgerKey,
        proven_key: &Key,
        reader: &mut Reader<'_>,
    ) -> Result<Self, Error> {
        key.require_state_key(proven_key)?;
        Self::decode_for(key, reader)
    }
}

impl Encode for LedgerLeaf {
    fn encode(&self, out: &mut Vec<u8>) {
        let version = if matches!(self, Self::Bounty(_) | Self::AcceptedCommit(_)) {
            2u16
        } else {
            1u16
        };
        version.encode(out);
        match self {
            Self::AssetBalance(entry) => entry.encode(out),
            Self::Lock(entry) => entry.encode(out),
            Self::Escrow(entry) => entry.encode(out),
            Self::Stream(entry) => entry.encode(out),
            Self::Stake(entry) => entry.encode(out),
            Self::Name(entry) => entry.encode(out),
            Self::Asset(entry) => entry.encode(out),
            Self::UniqueItem(entry) => entry.encode(out),
            Self::Schedule(entry) => entry.encode(out),
            Self::Tab(entry) => entry.encode(out),
            Self::Provider(entry) => entry.encode(out),
            Self::Account(account) => account.encode(out),
            Self::Session(entry) => entry.encode(out),
            Self::Proposal(entry) => entry.encode(out),
            Self::Bounty(record) => record.encode(out),
            Self::ImmatureCredit(credit) => credit.encode(out),
            Self::ProviderVerdict(verdict) => verdict.encode(out),
            Self::Due(event) => event.encode(out),
            Self::AcceptedCommit(commit) => commit.encode(out),
            Self::BlockFact(fact) => fact.encode(out),
            Self::BountyFact(fact) => fact.encode(out),
            Self::MiningGrant(grant) => grant.encode(out),
            Self::AuthorLot(lot) => lot.encode(out),
            Self::SafetyFund(balance) => balance.encode(out),
            Self::Pledge(pledge) => pledge.encode(out),
            Self::Reservation(reservation) => reservation.encode(out),
            Self::Collection(fact) => fact.encode(out),
            Self::CoverageTest(test) => test.encode(out),
            Self::TestOrdinal(value) | Self::Coverage(value) => value.encode(out),
            Self::Behavior(behavior) => behavior.encode(out),
            Self::History(history) => history.encode(out),
            Self::Clearing(clearing) => clearing.encode(out),
            Self::Queue(queue) => queue.encode(out),
            Self::Order(order) => order.encode(out),
        }
    }
}

impl AuthorLot {
    /// The seven installments of this lot under `terms`.
    pub fn parts(
        &self,
        terms: &nacre_rewards::SafetyTerms,
    ) -> Result<[nacre_rewards::VestingPart; nacre_rewards::VEST_PARTS], Error> {
        terms
            .parts(self.amount, self.origin)
            .map_err(|_| Error::InvalidValue("lot due height"))
    }

    /// The exact remainder rule: `next` is the least positive unpaid part
    /// and unpaid is the sum of parts next..=6.
    fn valid(&self) -> bool {
        let next = usize::from(self.next);
        if next >= nacre_rewards::VEST_PARTS || self.amount == 0 {
            return false;
        }
        let parts = nacre_rewards::vesting_amounts(self.amount);
        parts[next] > 0
            && parts[next..]
                .iter()
                .try_fold(0u128, |sum, part| sum.checked_add(*part))
                == Some(self.unpaid)
    }
}
