use nacre_codec::{Decode, Encode, Error, Hash, HashContext, h, impl_nbe_enum};
use nacre_state::Key;

/// The subject discriminants of the derived due index (space 21).
/// The discriminant is the subject's ledger space, not its event number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DueSubject {
    Proposal,
    ImmatureCredit,
    Verdict,
    MiningGrant,
    AuthorLot,
    Pledge,
    Reservation,
}

impl_nbe_enum!(DueSubject {
    15 => Proposal,
    17 => ImmatureCredit,
    20 => Verdict,
    26 => MiningGrant,
    27 => AuthorLot,
    29 => Pledge,
    30 => Reservation,
});

impl DueSubject {
    /// The subject's ledger space, which orders events of one due height.
    pub fn space(self) -> u8 {
        match self {
            Self::Proposal => 15,
            Self::ImmatureCredit => 17,
            Self::Verdict => 20,
            Self::MiningGrant => 26,
            Self::AuthorLot => 27,
            Self::Pledge => 29,
            Self::Reservation => 30,
        }
    }
}

/// The preimage of a state key: the space byte and its typed ID tuple.
/// Its hash, not these preimage bytes, is stored in the sparse tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerKey {
    Account(Hash),
    Session {
        account: Hash,
        key_id: u32,
    },
    AssetBalance {
        account: Hash,
        asset: Hash,
    },
    Lock(Hash),
    Escrow(Hash),
    Stream(Hash),
    Bounty(Hash),
    Stake(Hash),
    Name(Hash),
    Asset(Hash),
    UniqueItem {
        asset: Hash,
        item: u64,
    },
    Schedule(Hash),
    Tab(Hash),
    Provider(Hash),
    Proposal(Hash),
    ImmatureCredit {
        unlock: u64,
        account: Hash,
    },
    ProviderVerdict(Hash),
    Due {
        due: u64,
        subject_space: DueSubject,
        subject_key: Key,
    },
    AcceptedCommit(Hash),
    BlockFact {
        height: u64,
    },
    BountyFact(Hash),
    MiningGrant(Hash),
    /// Kind 0 is an ordinary author lot, kind 1 a funded repair lot.
    AuthorLot {
        commit: Hash,
        kind: u8,
    },
    /// The singleton safety fund, keyed by Z.
    SafetyFund(Hash),
    Pledge(Hash),
    Reservation(Hash),
    Collection(Hash),
    CoverageTest {
        ordinal: u64,
    },
    TestOrdinal(Hash),
    Coverage {
        model: Hash,
        tokenizer: Hash,
        scorer: Hash,
        generator: u16,
    },
    /// The singleton outstanding-behavior counter, keyed by Z.
    Behavior(Hash),
    History {
        commit: Hash,
        test: Hash,
    },
    Clearing(Hash),
    /// The singleton order queue bounds, keyed by Z.
    Queue(Hash),
    Order {
        sequence: u128,
    },
}

impl_nbe_enum!(LedgerKey {
    1 => Account(account: Hash),
    3 => Session { account: Hash, key_id: u32 },
    2 => AssetBalance { account: Hash, asset: Hash },
    4 => Lock(id: Hash),
    5 => Escrow(id: Hash),
    6 => Stream(id: Hash),
    7 => Bounty(id: Hash),
    8 => Stake(id: Hash),
    9 => Name(id: Hash),
    10 => Asset(id: Hash),
    11 => UniqueItem { asset: Hash, item: u64 },
    18 => Schedule(id: Hash),
    12 => Tab(id: Hash),
    16 => Provider(id: Hash),
    15 => Proposal(proposal: Hash),
    17 => ImmatureCredit { unlock: u64, account: Hash },
    20 => ProviderVerdict(id: Hash),
    21 => Due { due: u64, subject_space: DueSubject, subject_key: Key },
    22 => AcceptedCommit(commit: Hash),
    23 => BlockFact { height: u64 },
    24 => BountyFact(id: Hash),
    26 => MiningGrant(account: Hash),
    27 => AuthorLot { commit: Hash, kind: u8 },
    28 => SafetyFund(zero: Hash),
    29 => Pledge(commit: Hash),
    30 => Reservation(reservation: Hash),
    31 => Collection(commit: Hash),
    32 => CoverageTest { ordinal: u64 },
    33 => TestOrdinal(test: Hash),
    34 => Coverage { model: Hash, tokenizer: Hash, scorer: Hash, generator: u16 },
    35 => Behavior(zero: Hash),
    36 => History { commit: Hash, test: Hash },
    37 => Clearing(commit: Hash),
    38 => Queue(zero: Hash),
    39 => Order { sequence: u128 },
});

impl LedgerKey {
    pub fn from_parts(space: u8, id: &[u8]) -> Result<Self, Error> {
        // Largest supported ID is the coverage tuple (98 bytes).
        if id.len() > 98 {
            return Err(Error::InvalidValue("ledger ID length"));
        }
        let mut bytes = Vec::with_capacity(1 + id.len());
        bytes.push(space);
        bytes.extend_from_slice(id);
        let key = Self::decode_exact(&bytes)?;
        if !key.singleton_zero() {
            return Err(Error::InvalidValue("singleton ledger ID"));
        }
        Ok(key)
    }

    /// The raw ID bound of one snapshot leaf: 12 §4.2 `id:bytes<64>`, and
    /// the exact 98-byte tuple of space 34 (model, tokenizer, scorer,
    /// generator). Both lengths take one length byte, so the snapshot bytes
    /// of every other space are unchanged.
    pub const fn snapshot_id_limit(space: u8) -> usize {
        if space == 34 { 98 } else { 64 }
    }

    pub fn space(&self) -> u8 {
        match self {
            Self::Account(_) => 1,
            Self::Session { .. } => 3,
            Self::AssetBalance { .. } => 2,
            Self::Lock(_) => 4,
            Self::Escrow(_) => 5,
            Self::Stream(_) => 6,
            Self::Bounty(_) => 7,
            Self::Stake(_) => 8,
            Self::Name(_) => 9,
            Self::Asset(_) => 10,
            Self::UniqueItem { .. } => 11,
            Self::Schedule(_) => 18,
            Self::Tab(_) => 12,
            Self::Provider(_) => 16,
            Self::Proposal(_) => 15,
            Self::ImmatureCredit { .. } => 17,
            Self::ProviderVerdict(_) => 20,
            Self::Due { .. } => 21,
            Self::AcceptedCommit(_) => 22,
            Self::BlockFact { .. } => 23,
            Self::BountyFact(_) => 24,
            Self::MiningGrant(_) => 26,
            Self::AuthorLot { .. } => 27,
            Self::SafetyFund(_) => 28,
            Self::Pledge(_) => 29,
            Self::Reservation(_) => 30,
            Self::Collection(_) => 31,
            Self::CoverageTest { .. } => 32,
            Self::TestOrdinal(_) => 33,
            Self::Coverage { .. } => 34,
            Self::Behavior(_) => 35,
            Self::History { .. } => 36,
            Self::Clearing(_) => 37,
            Self::Queue(_) => 38,
            Self::Order { .. } => 39,
        }
    }

    /// Singleton spaces are keyed by the zero Hash only.
    pub(crate) fn singleton_zero(&self) -> bool {
        match self {
            Self::SafetyFund(id) | Self::Behavior(id) | Self::Queue(id) => *id == [0; 32],
            _ => true,
        }
    }

    /// Length of the complete unhashed space/ID tuple.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Account(_)
            | Self::Proposal(_)
            | Self::Bounty(_)
            | Self::AcceptedCommit(_)
            | Self::BountyFact(_)
            | Self::MiningGrant(_)
            | Self::SafetyFund(_)
            | Self::Pledge(_)
            | Self::Reservation(_)
            | Self::Collection(_)
            | Self::TestOrdinal(_)
            | Self::Behavior(_)
            | Self::Clearing(_)
            | Self::Queue(_) => 33,
            Self::AuthorLot { .. } => 34,
            Self::CoverageTest { .. } => 9,
            Self::Coverage { .. } => 99,
            Self::History { .. } => 65,
            Self::Order { .. } => 17,
            Self::Session { .. } => 37,
            Self::ImmatureCredit { .. } => 41,
            Self::BlockFact { .. } => 9,
            Self::AssetBalance { .. } => 65,
            Self::Lock(_) => 33,
            Self::Escrow(_) => 33,
            Self::Stream(_) => 33,
            Self::Stake(_) => 33,
            Self::Name(_) => 33,
            Self::Asset(_) => 33,
            Self::UniqueItem { .. } => 41,
            Self::Schedule(_) => 33,
            Self::Tab(_) => 33,
            Self::Provider(_) => 33,
            Self::ProviderVerdict(_) => 33,
            Self::Due { .. } => 42,
        }
    }

    pub fn state_key(&self) -> Key {
        h(HashContext::StateKey, &self.encode_to_vec())
    }

    /// Derive the due-index key from the complete hashed subject key.
    pub fn due_key(&self, due: u64) -> Result<Self, Error> {
        let subject_space = match self {
            Self::Proposal(_) => DueSubject::Proposal,
            Self::ProviderVerdict(_) => DueSubject::Verdict,
            Self::ImmatureCredit { unlock, .. } if *unlock == due => DueSubject::ImmatureCredit,
            Self::MiningGrant(_) => DueSubject::MiningGrant,
            Self::AuthorLot { .. } => DueSubject::AuthorLot,
            Self::Pledge(_) => DueSubject::Pledge,
            Self::Reservation(_) => DueSubject::Reservation,
            _ => return Err(Error::InvalidValue("due-index subject")),
        };
        Ok(Self::Due {
            due,
            subject_space,
            subject_key: self.state_key(),
        })
    }

    /// Bind an external typed request to the key passed to a proof callback.
    pub(crate) fn require_state_key(&self, key: &Key) -> Result<(), Error> {
        if self.state_key() != *key {
            return Err(Error::InvalidValue("typed ledger proof key"));
        }
        Ok(())
    }
}
