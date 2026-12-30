//! The exact 06 Genesis and State encodings and derived initial commitments.

use std::fmt;

use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Network, Reader, h, hash_object};
use nacre_model::Profile;
use nacre_rewards::canonical_reward_table;
use nacre_store::Manifest;

use crate::{
    COEFFICIENTS_HASH, GenesisDocuments, ParameterTable, PoolCommitments, RuleSet, ScorerBundle,
    TokenizerBundle, UpgradeState, require_version,
};

pub const GENESIS_BYTES: usize = 274;
pub const STATE_BYTES: usize = State::MIN_ENCODED_LEN;
const ZERO: Hash = [0; 32];
const PRODUCTION_INVERSE_ROOT: Hash = [
    0x7d, 0x85, 0x5b, 0x2f, 0x42, 0x72, 0xf4, 0x16, 0xcc, 0xd5, 0xce, 0x33, 0x85, 0x52, 0xa8, 0xb9,
    0x87, 0xe8, 0x6c, 0x73, 0xd3, 0x0c, 0xc3, 0xb3, 0x12, 0x84, 0xc9, 0xf4, 0x40, 0x88, 0xd8, 0xff,
];

/// Verify the 03 scorer commitment and local implementation for a genesis profile.
pub fn genesis_scorer(profile: Profile) -> Result<ScorerBundle, Error> {
    if profile == Profile::NacreTiny {
        return ScorerBundle::pinned();
    }
    let mut wire = Vec::with_capacity(ScorerBundle::MIN_ENCODED_LEN);
    1u16.encode(&mut wire);
    COEFFICIENTS_HASH.encode(&mut wire);
    PRODUCTION_INVERSE_ROOT.encode(&mut wire);
    2u16.encode(&mut wire);
    2u16.encode(&mut wire);
    ScorerBundle::decode_exact(&wire)
}

/// The genesis network always has fork ID zero. The wire embeds Net in the
/// 00 network/fork order, with the validated Network type ruling out ID zero.
/// Decoding checks the envelope. Authenticate the bytes against the pinned
/// network definition and compare with the locally derived GenesisBundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Genesis {
    pub network: Network,
    pub time_ms: u64,
    pub zero_model: Hash,
    pub initial_state: Hash,
    pub rules: Hash,
    pub parameters: Hash,
    pub reward_table: Hash,
    pub pool: Hash,
    pub guards: Hash,
    pub tokenizer: Hash,
}

impl Genesis {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::Genesis, self)
    }
}

impl Encode for Genesis {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.network.id().encode(out);
        0u32.encode(out);
        self.time_ms.encode(out);
        self.zero_model.encode(out);
        self.initial_state.encode(out);
        self.rules.encode(out);
        self.parameters.encode(out);
        self.reward_table.encode(out);
        self.pool.encode(out);
        self.guards.encode(out);
        self.tokenizer.encode(out);
    }
}

impl Decode for Genesis {
    const MIN_ENCODED_LEN: usize = GENESIS_BYTES;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        require_version(reader, 1)?;
        let network = Network::from_id(u32::decode(reader)?)
            .ok_or(Error::InvalidValue("genesis network ID"))?;
        if u32::decode(reader)? != 0 {
            return Err(Error::InvalidValue("genesis fork ID"));
        }
        Ok(Self {
            network,
            time_ms: u64::decode(reader)?,
            zero_model: Hash::decode(reader)?,
            initial_state: Hash::decode(reader)?,
            rules: Hash::decode(reader)?,
            parameters: Hash::decode(reader)?,
            reward_table: Hash::decode(reader)?,
            pool: Hash::decode(reader)?,
            guards: Hash::decode(reader)?,
            tokenizer: Hash::decode(reader)?,
        })
    }
}

/// 06 State v2, with the 0/1 tail flag represented as a Boolean.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub ledger: Hash,
    pub minimum: u128,
    pub supply: u128,
    pub epoch_supply: u128,
    pub tail: bool,
    pub base_rate: u128,
    pub upgrade: Hash,
}

impl_versioned_struct!(
    2,
    State {
        ledger: Hash,
        minimum: u128,
        supply: u128,
        epoch_supply: u128,
        tail: bool,
        base_rate: u128,
        upgrade: Hash,
    }
);

impl State {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::State, self)
    }
}

/// All the locally derived genesis objects. Height, chainwork, gain and
/// improvement count start at zero. The genesis ID anchors the work chain
/// and `initial_target` supplies its starting last_target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenesisBundle {
    pub genesis: Genesis,
    pub rules: RuleSet,
    pub state: State,
    pub upgrade: UpgradeState,
    pub zero_model: Manifest,
    pub initial_target: u64,
}

impl GenesisBundle {
    /// Derive the exact genesis commitments for a network definition.
    ///
    /// The caller supplies the pinned source documents, parameters and direct
    /// Pool/Suites commitments. The network loader must also verify the full
    /// pool catalog and the tokenizer files pinned in 01, “Tokenizer, chat
    /// and tool calls.”
    /// These dependencies have no alternate or implicit fallback values.
    pub fn build(
        network: Network,
        time_ms: u64,
        profile: Profile,
        documents: &GenesisDocuments,
        parameters: &ParameterTable,
        pool: PoolCommitments,
    ) -> Result<Self, GenesisError> {
        if network == Network::Mainnet && profile != Profile::Nacre {
            return Err(Error::InvalidValue("mainnet genesis model profile").into());
        }
        if parameters.outcome_enabled() || pool.policy() != 0 {
            return Err(Error::InvalidValue("answer credit at genesis").into());
        }
        if parameters.row(5, "OutcomeEnabled").is_none() {
            return Err(Error::InvalidValue("prepared genesis parameter schema").into());
        }
        let zero_model = Manifest::genesis(profile)?;
        let config = zero_model.config();
        let panel = config
            .worst_panel_work()
            .map_err(nacre_store::Error::from)?;
        crate::capacity::check_after_decay(
            crate::capacity::CapacityParameters::from_table(parameters),
            crate::capacity::PanelPrice::plain(panel),
            crate::capacity::Maxima {
                service: config.service_work().map_err(nacre_store::Error::from)?,
                job: 0,
            },
            crate::capacity::shortest_editable_field(&zero_model)?,
            parameters.required_value(4, "TextBytes"),
        )?;
        let reward_table = canonical_reward_table()?.hash();
        let tokenizer = TokenizerBundle::pinned()?.hash();
        let scorer = genesis_scorer(profile)?.hash();
        let rules = RuleSet {
            predecessor: ZERO,
            spec_hash: documents.spec_hash(),
            formats: documents.formats().hash(),
            parameters: parameters.hash(),
            tokenizer,
            scorer,
            pool: pool.pool(),
            guards: pool.guards(),
            reward_table,
            bridge: None,
        };
        let upgrade = UpgradeState::genesis(rules.hash());
        let state = State {
            ledger: ZERO,
            minimum: zero_model.stats().parameters,
            supply: 0,
            epoch_supply: 0,
            tail: false,
            base_rate: parameters.required_value(7, "BaseInitial"),
            upgrade: upgrade.hash(),
        };
        let genesis = Genesis {
            network,
            time_ms,
            zero_model: zero_model.model_hash(),
            initial_state: state.hash(),
            rules: rules.hash(),
            parameters: rules.parameters,
            reward_table: rules.reward_table,
            pool: rules.pool,
            guards: rules.guards,
            tokenizer: rules.tokenizer,
        };
        let initial_target = u64::try_from(parameters.required_value(6, "InitialTarget"))
            .map_err(|_| Error::InvalidValue("initial target"))?;
        Ok(Self {
            genesis,
            rules,
            state,
            upgrade,
            zero_model,
            initial_target,
        })
    }
}

#[derive(Debug)]
pub enum GenesisError {
    Codec(Error),
    Store(nacre_store::Error),
    Reward(nacre_rewards::Error),
}

impl fmt::Display for GenesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => error.fmt(f),
            Self::Store(error) => error.fmt(f),
            Self::Reward(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for GenesisError {}

impl From<Error> for GenesisError {
    fn from(error: Error) -> Self {
        Self::Codec(error)
    }
}
impl From<nacre_store::Error> for GenesisError {
    fn from(error: nacre_store::Error) -> Self {
        Self::Store(error)
    }
}
impl From<nacre_rewards::Error> for GenesisError {
    fn from(error: nacre_rewards::Error) -> Self {
        Self::Reward(error)
    }
}

/// Every file selector of the founding safety catalog.
pub const FOUNDING_FORMAT_VERSION: u16 = 10;

/// Typed input filenames reserved by the founding source layout.
pub const FOUNDING_TYPED_INPUTS: [&str; 6] = [
    "parameters.nbe",
    "reward-table.nbe",
    "tokenizer.nbe",
    "scorer.nbe",
    "coefficients.nbe",
    "inverse-root.nbe",
];

/// Whether a single filename can name the founding document. The definition
/// and typed roles use exact names, and the document can have any extension.
pub fn is_founding_document_name(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && !name.ends_with('.')
        && name.len() <= 255
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && !crate::DEFINITION_FILES.contains(&name)
        && !FOUNDING_TYPED_INPUTS.contains(&name)
}

/// The pinned founding sources: one nonempty founding document including the
/// Pool report, followed by the sixteen complete definitions 00..15. The
/// source revision is the SHA-256 of each u64 LE length and raw document in
/// that order. No formatting conversion is applied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FoundingDocuments {
    spec_hash: Hash,
    formats: crate::Formats,
    source_revision: Hash,
}

impl FoundingDocuments {
    pub fn from_raw(document: &[u8], definitions: [&[u8]; 16]) -> Result<Self, Error> {
        // The same document limits, recipe and work algorithm pin as 10.
        let sources = GenesisDocuments::from_raw(document, definitions)?;
        let catalog = sources
            .formats()
            .catalog()
            .iter()
            .map(|format| crate::Format {
                version: FOUNDING_FORMAT_VERSION,
                ..*format
            })
            .collect();
        Ok(Self {
            spec_hash: sources.spec_hash(),
            formats: crate::Formats::new(catalog, None, None)?,
            source_revision: sources.source_revision(),
        })
    }

    pub fn spec_hash(&self) -> Hash {
        self.spec_hash
    }

    pub fn formats(&self) -> &crate::Formats {
        &self.formats
    }

    pub fn source_revision(&self) -> Hash {
        self.source_revision
    }

    pub fn verify_source_revision(&self, expected: Hash) -> Result<(), Error> {
        if self.source_revision != expected {
            return Err(Error::InvalidValue("founding source revision SHA-256"));
        }
        Ok(())
    }
}

/// The direct Pool 4 and Suites 2 roots of the founding exam catalog:
/// `Pool = 4:u16, tokenizer:u8, policy:u16=2|3, loss:list<Bucket>, suites:Hash,
/// generator:u16=1, quota:u8=8`. Policy 3, the text founding base, is the
/// production founding; policy 2 keeps the full quotas for the tiny and test
/// profiles. Buckets keep their 05 rules under the policy's quotas. The exam
/// owner verifies the reachable catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FoundingPool {
    pool: Hash,
    guards: Hash,
    policy: u16,
}

const FOUNDING_POOL_VERSION: u16 = 4;

/// The founding Pool policy of a model profile: the production founding
/// uses the text founding base (policy 3) and the tiny test profile keeps
/// policy 2 with the full quotas.
pub const fn founding_policy(profile: Profile) -> u16 {
    match profile {
        Profile::Nacre => nacre_codec::exam::TEXT_POLICY,
        Profile::NacreTiny => nacre_codec::exam::SAFETY_POLICY,
    }
}
const SAFETY_GENERATOR: u16 = 1;
const SAFETY_QUOTA: u8 = 8;

impl FoundingPool {
    pub fn from_raw(pool: &[u8], suites: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(pool);
        require_version(&mut reader, FOUNDING_POOL_VERSION)?;
        let tokenizer = u8::decode(&mut reader)?;
        let policy = u16::decode(&mut reader)?;
        if tokenizer != 0 || !nacre_codec::exam::is_safety_policy(policy) {
            return Err(Error::InvalidValue("founding Pool tokenizer or policy"));
        }
        let tail = pool
            .len()
            .checked_sub(3)
            .filter(|&end| end >= 5)
            .ok_or(Error::InvalidValue("founding Pool length"))?;
        let mut suffix = Reader::new(&pool[tail..]);
        if u16::decode(&mut suffix)? != SAFETY_GENERATOR || u8::decode(&mut suffix)? != SAFETY_QUOTA
        {
            return Err(Error::InvalidValue("founding Pool generator or quota"));
        }
        // Check loss buckets and the Suites edge under the policy's quotas.
        let commitments = PoolCommitments::from_raw(pool, suites)?;
        Ok(Self {
            pool: h(HashContext::ExamPool, pool),
            guards: commitments.guards(),
            policy,
        })
    }

    pub fn pool(&self) -> Hash {
        self.pool
    }

    /// Pool.policy: 2, or 3 for the text founding base.
    pub fn policy(&self) -> u16 {
        self.policy
    }

    /// Logical draw rows per comparison: 1552 under policy 2, 1008 under 3.
    pub fn rows(&self) -> usize {
        nacre_codec::exam::rows(self.policy)
    }

    /// `guards = Pool.suites`.
    pub fn guards(&self) -> Hash {
        self.guards
    }
}

/// Pinned network inputs of one founding network: identity, time origin,
/// model profile and the typed Pool and Suites dependencies.
#[derive(Clone, Copy, Debug)]
pub struct FoundingProfile<'a> {
    pub network: Network,
    pub time_ms: u64,
    pub model: Profile,
    pub pool: &'a [u8],
    pub suites: &'a [u8],
}

/// The founding catalog, rules, genesis and initial state for one network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FoundingBundle {
    pub documents: FoundingDocuments,
    pub genesis: Genesis,
    pub rules: RuleSet,
    pub state: State,
    pub upgrade: UpgradeState,
    pub zero_model: Manifest,
    pub initial_target: u64,
}

impl FoundingBundle {
    pub fn formats(&self) -> &crate::Formats {
        self.documents.formats()
    }
}

/// Derive one separate founding revision with no predecessor activation,
/// optional profile, delayed reservation or override. Each network
/// recomputes its full pins from its own profile and table.
pub fn founding(
    document: &[u8],
    definitions: [&[u8]; 16],
    table: &ParameterTable,
    profile: FoundingProfile<'_>,
) -> Result<FoundingBundle, GenesisError> {
    if !table.is_founding() || table.outcome_enabled() {
        return Err(Error::InvalidValue("founding parameter table").into());
    }
    // The production table may carry the InitialWork measured at founding;
    // every other row is the profile's reference.
    table.check_founding_profile(profile.model == Profile::NacreTiny)?;
    if profile.network == Network::Mainnet && profile.model != Profile::Nacre {
        return Err(Error::InvalidValue("mainnet genesis model profile").into());
    }
    let documents = FoundingDocuments::from_raw(document, definitions)?;
    let formats = documents.formats();
    if formats.catalog().len() != 16
        || formats
            .catalog()
            .iter()
            .any(|format| format.version != FOUNDING_FORMAT_VERSION)
        || formats.vm.is_some()
        || formats.retirement.is_some()
    {
        return Err(Error::InvalidValue("founding format catalog").into());
    }
    let pool = FoundingPool::from_raw(profile.pool, profile.suites)?;
    // Production founds on policy 3 and the tiny profile on policy 2.
    if pool.policy() != founding_policy(profile.model) {
        return Err(Error::InvalidValue("founding Pool policy for the model profile").into());
    }
    let zero_model = Manifest::genesis(profile.model)?;
    crate::capacity::check_founding_capacity(table, &zero_model)?;
    let rules = RuleSet {
        predecessor: ZERO,
        spec_hash: documents.spec_hash(),
        formats: formats.hash(),
        parameters: table.hash(),
        tokenizer: TokenizerBundle::pinned()?.hash(),
        scorer: genesis_scorer(profile.model)?.hash(),
        pool: pool.pool(),
        guards: pool.guards(),
        reward_table: canonical_reward_table()?.hash(),
        bridge: None,
    };
    let upgrade = UpgradeState::genesis(rules.hash());
    let state = State {
        ledger: ZERO,
        minimum: zero_model.stats().parameters,
        supply: 0,
        epoch_supply: 0,
        tail: false,
        base_rate: table.required_value(7, "BaseInitial"),
        upgrade: upgrade.hash(),
    };
    let genesis = Genesis {
        network: profile.network,
        time_ms: profile.time_ms,
        zero_model: zero_model.model_hash(),
        initial_state: state.hash(),
        rules: rules.hash(),
        parameters: rules.parameters,
        reward_table: rules.reward_table,
        pool: rules.pool,
        guards: rules.guards,
        tokenizer: rules.tokenizer,
    };
    let initial_target = u64::try_from(table.required_value(6, "InitialTarget"))
        .map_err(|_| Error::InvalidValue("initial target"))?;
    Ok(FoundingBundle {
        documents,
        genesis,
        rules,
        state,
        upgrade,
        zero_model,
        initial_target,
    })
}

/// Check that an authenticated genesis, its direct roots and its parameter
/// table are exactly the founding derivation, verifying each typed edge even
/// when hashes coincide. The table must be the starting inventory of the
/// genesis model profile, on production with its committed InitialWork.
pub fn verify_founding(
    bundle: &FoundingBundle,
    genesis: &Genesis,
    rules: &RuleSet,
    formats: &crate::Formats,
    table: &ParameterTable,
) -> Result<(), Error> {
    table.check_founding_profile(bundle.zero_model.config().profile == Profile::NacreTiny)?;
    if genesis != &bundle.genesis
        || table.hash() != rules.parameters
        || genesis.zero_model != bundle.zero_model.model_hash()
        || rules != &bundle.rules
        || formats != bundle.formats()
        || genesis.rules != rules.hash()
        || rules.formats != formats.hash()
        || rules.predecessor != ZERO
        || rules.bridge.is_some()
        || genesis.parameters != rules.parameters
        || genesis.reward_table != rules.reward_table
        || genesis.pool != rules.pool
        || genesis.guards != rules.guards
        || genesis.tokenizer != rules.tokenizer
        || genesis.initial_state != bundle.state.hash()
        || bundle.state.upgrade != bundle.upgrade.hash()
        || bundle.upgrade.active != genesis.rules
        || !bundle.upgrade.proposals().is_empty()
    {
        return Err(Error::InvalidValue("founding genesis roots"));
    }
    Ok(())
}
