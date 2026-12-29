use crate::{Encode, Error};

pub type Hash = [u8; 32];

// One definition drives the enum, exact tag parsing and the BLAKE3 context.
macro_rules! hash_contexts {
    ($($variant:ident => $tag:literal),+ $(,)?) => {
        /// The exhaustive v1 H registry, including contexts used by archived records. A registered context,
        /// including a reserved VM context, only identifies a hash domain.
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub enum HashContext {
            $($variant),+
        }

        impl HashContext {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $tag),+
                }
            }

            pub const fn derive_key_context(self) -> &'static str {
                match self {
                    $(Self::$variant => concat!("nacre/v1/", $tag)),+
                }
            }
        }

        impl TryFrom<&str> for HashContext {
            type Error = Error;

            fn try_from(tag: &str) -> Result<Self, Self::Error> {
                match tag {
                    $($tag => Ok(Self::$variant),)+
                    _ => Err(Error::InvalidValue("hash context")),
                }
            }
        }

        impl std::str::FromStr for HashContext {
            type Err = Error;

            fn from_str(tag: &str) -> Result<Self, Self::Err> {
                Self::try_from(tag)
            }
        }
    };
}

hash_contexts! {
    MerkleLeaf => "merkle-leaf",
    MerkleNode => "merkle-node",
    MerkleEmpty => "merkle-empty",
    Tokenizer => "tokenizer",
    Chunk => "chunk",
    Manifest => "manifest",
    Release => "release",
    Patch => "patch",
    Coefficients => "coefficients",
    InverseRoot => "inverse-root",
    Scorer => "scorer",
    Sample => "sample",
    ScoreVector => "score-vector",
    EditDeclaration => "edit-declaration",
    EditPayload => "edit-payload",
    RecipeInput => "recipe-input",
    ProbeResult => "probe-result",
    ExamBlob => "exam-blob",
    ExamSource => "exam-source",
    ExamDocument => "exam-document",
    ExamProblem => "exam-problem",
    ExamShard => "exam-shard",
    ExamSuites => "exam-suites",
    ExamPool => "exam-pool",
    ExamSeal => "exam-seal",
    ExamView => "exam-view",
    ExamDraw => "exam-draw",
    ExamItems => "exam-items",
    ExamGenerate => "exam-generate",
    ExamBridge => "exam-bridge",
    GuardSample => "guard-sample",
    ExamScores => "exam-scores",
    ExamResult => "exam-result",
    Genesis => "genesis",
    DrawInput => "draw-input",
    DrawStep => "draw-step",
    Seed => "seed",
    EditOpening => "edit-opening",
    CommitStamp => "commit-stamp",
    CommitCore => "commit-core",
    CommitHide => "commit-hide",
    RegistrationOrder => "registration-order",
    TrainingDelegation => "training-delegation",
    Commit => "commit",
    RevealCore => "reveal-core",
    Reveal => "reveal",
    ScoreCore => "score-core",
    BlockHeader => "block-header",
    BlockBody => "block-body",
    State => "state",
    Parameters => "parameters",
    RewardTable => "reward-table",
    Account => "account",
    StateKey => "state-key",
    StateValue => "state-value",
    StateLeaf => "state-leaf",
    StateNode => "state-node",
    ObjectId => "object-id",
    Name => "name",
    Htlc => "htlc",
    BountyTest => "bounty-test",
    Tx => "tx",
    TxWitness => "tx-witness",
    ContractCode => "contract-code",
    ContractAccount => "contract-account",
    StorageKey => "storage-key",
    WebAuthnChallenge => "webauthn-challenge",
    HybridKem => "hybrid-kem",
    Rules => "rules",
    Formats => "formats",
    Proposal => "proposal",
    UpgradeState => "upgrade-state",
    UpgradeSpec => "upgrade-spec",
    FormatDefinition => "format-definition",
    Retirement => "retirement",
    Transition => "transition",
    ForkId => "fork-id",
    Migration => "migration",
    MigrationTransform => "migration-transform",
    MigrationDraw => "migration-draw",
    SwarmTopic => "swarm-topic",
    KemAnnounce => "kem-announce",
    TransportObject => "transport-object",
    SnapshotIndex => "snapshot-index",
    SnapshotPart => "snapshot-part",
    ExportIndex => "export-index",
    ExportFile => "export-file",
    ApiObject => "api-object",
    ProviderQuote => "provider-quote",
    ProviderResponse => "provider-response",
    TabTotal => "tab-total",
    InferRequest => "infer-request",
    InferOutput => "infer-output",
    DisputeId => "dispute-id",
}

/// The successor contexts the founding safety revision registers under 00,
/// outside the frozen v1 registry. They derive keys in the same namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SafetyContext {
    /// `word(j)` of the safety generator.
    Field,
    /// The seeded base of a reproducible behavior probe.
    Sample,
    /// The hidden commitment of a behavior reservation.
    Claim,
    /// The identity of a permanent safety test.
    Test,
}

impl SafetyContext {
    pub const ALL: [Self; 4] = [Self::Field, Self::Sample, Self::Claim, Self::Test];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Field => "safety-field",
            Self::Sample => "safety-sample",
            Self::Claim => "safety-claim",
            Self::Test => "safety-test",
        }
    }

    pub const fn derive_key_context(self) -> &'static str {
        match self {
            Self::Field => "nacre/v1/safety-field",
            Self::Sample => "nacre/v1/safety-sample",
            Self::Claim => "nacre/v1/safety-claim",
            Self::Test => "nacre/v1/safety-test",
        }
    }
}

/// H under a founding safety context.
pub fn h_safety(context: SafetyContext, data: &[u8]) -> Hash {
    blake3::derive_key(context.derive_key_context(), data)
}

/// H of an object's canonical NBE encoding under a founding safety context.
pub fn hash_safety_object<T: Encode + ?Sized>(context: SafetyContext, value: &T) -> Hash {
    h_safety(context, &value.encode_to_vec())
}

/// Nacre's domain-separated consensus hash.
///
/// ```compile_fail
/// use nacre_codec::h;
/// h("unregistered", b"data");
/// ```
pub fn h(context: HashContext, data: &[u8]) -> Hash {
    blake3::derive_key(context.derive_key_context(), data)
}

/// Unregistered derivation for fixture-local IDs (e.g. t1/PublicKey) and tests.
/// Protocol IDs must use `h` with a registered `HashContext`.
pub fn h_fixture_unchecked(tag: &str, data: &[u8]) -> Hash {
    blake3::derive_key(&format!("nacre/v1/{tag}"), data)
}

/// Hash raw bytes from a reader with the same domain as `h`, returning the
/// digest and actual number of bytes consumed.
///
/// ```compile_fail
/// use nacre_codec::h_reader;
/// h_reader("TX", &b"data"[..]);
/// ```
pub fn h_reader(context: HashContext, reader: impl std::io::Read) -> std::io::Result<(Hash, u64)> {
    let mut hasher = blake3::Hasher::new_derive_key(context.derive_key_context());
    hasher.update_reader(reader)?;
    Ok((*hasher.finalize().as_bytes(), hasher.count()))
}

/// Hash an object's complete canonical NBE encoding, including its version
/// prefix if it is a top-level object.
///
/// ```compile_fail
/// use nacre_codec::hash_object;
/// hash_object("tést", &7u8);
/// ```
pub fn hash_object<T: Encode + ?Sized>(context: HashContext, value: &T) -> Hash {
    h(context, &value.encode_to_vec())
}

/// Compute the binary Merkle root of the supplied encoded items, in order.
///
/// Each item is hashed once as a leaf. At each level an unpaired node is
/// promoted unchanged.
pub fn merkle_root(items: &[impl AsRef<[u8]>]) -> Hash {
    merkle_root_iter(items)
}

/// Streaming equivalent of [`merkle_root`] over [`MerkleFrontier`].
pub fn merkle_root_iter(items: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Hash {
    let mut frontier = MerkleFrontier::new();
    for item in items {
        frontier
            .push(item.as_ref())
            .expect("an iterated list has fewer than 2^64 items");
    }
    frontier.root()
}

/// The 00 empty root `H("merkle-empty", "")` with zero input bytes.
pub fn merkle_empty() -> Hash {
    h(HashContext::MerkleEmpty, b"")
}

/// The 00 ordered root of a stream, holding one peak per level and never
/// a leaf, an ID array or a level. A peak at level k is the last complete
/// subtree of 2^k leaves. The unpaired suffix folds from the right, so an
/// odd tail is promoted unchanged and never hashed twice. Counts are u64,
/// independent of the host index width.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerkleFrontier {
    peaks: [Option<Hash>; 64],
    count: u64,
}

impl Default for MerkleFrontier {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleFrontier {
    pub const fn new() -> Self {
        Self {
            peaks: [None; 64],
            count: 0,
        }
    }

    /// Append one item, hashed exactly once as `H("merkle-leaf", item)`.
    /// For item and registration roots the item is the raw 32-byte ID.
    pub fn push(&mut self, item: &[u8]) -> Result<(), Error> {
        self.push_leaf(h(HashContext::MerkleLeaf, item))
    }

    /// Append a leaf that is already `H("merkle-leaf", item)`.
    pub fn push_leaf(&mut self, leaf: Hash) -> Result<(), Error> {
        let count = self.count.checked_add(1).ok_or(Error::LengthOverflow)?;
        let mut carry = leaf;
        // The old count is below 2^64 - 1, so it has fewer than 64
        // trailing ones and some peak at or below level 63 is free.
        for peak in &mut self.peaks {
            match peak.take() {
                Some(left) => carry = merkle_node(&left, &carry),
                None => {
                    *peak = Some(carry);
                    self.count = count;
                    return Ok(());
                }
            }
        }
        Err(Error::LengthOverflow)
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    /// The root of the items pushed so far; the empty root for none.
    pub fn root(&self) -> Hash {
        self.peaks
            .iter()
            .flatten()
            .copied()
            .reduce(|right, left| merkle_node(&left, &right))
            .unwrap_or_else(merkle_empty)
    }
}

pub(crate) fn merkle_node(left: &Hash, right: &Hash) -> Hash {
    let mut children = [0; 64];
    children[..32].copy_from_slice(left);
    children[32..].copy_from_slice(right);
    h(HashContext::MerkleNode, &children)
}

/// Incremental domain-separated hash for large canonical objects. A clone
/// continues from the same state, e.g. after a shared preimage prefix.
#[derive(Clone, Debug)]
pub struct Hasher(blake3::Hasher);

impl Hasher {
    /// Start hashing with a registered context.
    ///
    /// ```compile_fail
    /// use nacre_codec::Hasher;
    /// Hasher::new("unregistered");
    /// ```
    pub fn new(context: HashContext) -> Self {
        Self(blake3::Hasher::new_derive_key(context.derive_key_context()))
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(&self) -> Hash {
        *self.0.finalize().as_bytes()
    }
}

impl std::io::Write for Hasher {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct(items: &[&[u8]]) -> Hash {
        if items.is_empty() {
            return merkle_empty();
        }
        let mut level: Vec<Hash> = items
            .iter()
            .map(|item| h(HashContext::MerkleLeaf, item))
            .collect();
        while level.len() > 1 {
            level = level
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => merkle_node(left, right),
                    [tail] => *tail,
                    _ => unreachable!(),
                })
                .collect();
        }
        level[0]
    }

    #[test]
    fn frontier_matches_level_order_roots_on_small_lists() {
        let items: Vec<[u8; 3]> = (0..40u8).map(|i| [i, i ^ 0x5a, 1]).collect();
        let items: Vec<&[u8]> = items.iter().map(|item| &item[..]).collect();
        for n in 0..=items.len() {
            let mut frontier = MerkleFrontier::new();
            for item in &items[..n] {
                frontier.push(item).unwrap();
            }
            assert_eq!(frontier.root(), direct(&items[..n]), "{n} items");
            assert_eq!(frontier.root(), merkle_root(&items[..n]));
            let mut leaves = MerkleFrontier::default();
            for item in &items[..n] {
                leaves.push_leaf(h(HashContext::MerkleLeaf, item)).unwrap();
            }
            assert_eq!(leaves, frontier);
        }
        assert_eq!(
            MerkleFrontier::new().root(),
            h(HashContext::MerkleEmpty, b"")
        );
    }

    #[test]
    fn frontier_holds_the_last_u64_leaf_and_refuses_the_next() {
        // 2^64 - 2 leaves occupy every peak above level 0.
        let mut peaks = [Some([7; 32]); 64];
        peaks[0] = None;
        let mut frontier = MerkleFrontier {
            peaks,
            count: u64::MAX - 1,
        };
        frontier.push(b"last").unwrap();
        assert_eq!(frontier.count(), u64::MAX);
        assert!(frontier.peaks.iter().all(Option::is_some));
        let full = frontier.clone();
        assert_eq!(frontier.push(b"next"), Err(Error::LengthOverflow));
        assert_eq!(frontier, full);
    }

    #[test]
    fn hasher_clone_continues_from_a_shared_prefix() {
        let mut prefix = Hasher::new(HashContext::ExamResult);
        prefix.update(b"prefix ");
        let mut a = prefix.clone();
        a.update(b"row");
        assert_eq!(a.finalize(), h(HashContext::ExamResult, b"prefix row"));
        assert_eq!(prefix.finalize(), h(HashContext::ExamResult, b"prefix "));
    }
}
