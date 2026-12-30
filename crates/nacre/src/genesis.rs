//! Offline verification of an operator-pinned private genesis definition.
#![allow(
    dead_code,
    reason = "The offline command and cold-open integration callers are pending"
)]

use std::{
    fmt,
    io::{self, Read},
    num::NonZeroUsize,
    path::Path,
};

use nacre_codec::{
    Decode, Encode, Hash, HashContext, Network, PrivateNetworkId, Reader, VarU64, h,
};
use nacre_host::{Budget, Request};
use nacre_model::{Config, Profile};
use nacre_order::{BlockHistory, OrderParameters, Rejection};
use nacre_rules::{
    ARTIFACTS, DEFINITION_FILES, FORMAT_VERSIONS, FOUNDING_FORMAT_VERSION, Formats,
    FoundingDocuments, FoundingPool, FoundingProfile, GENESIS_BYTES, Genesis, GenesisBundle,
    GenesisDocuments, MAX_DOCUMENT_BYTES, ParameterTable, PoolCommitments, RuleSet, SafetyMoney,
    ScorerBundle, State, TokenizerBundle, UpgradeState, genesis_scorer, verify_founding,
    verify_reward_table,
};
use nacre_store::Manifest;

/// The immutable source revision is an opaque operator identifier. The source
/// supplies the revision on each document and the expected bytes authenticate
/// its content through the spec and format commitments.
#[derive(Clone, Copy)]
pub(crate) struct Document<'a> {
    pub name: &'a str,
    pub version: u16,
    pub revision: Hash,
}

pub(crate) struct Definition<'a> {
    pub network: u32,
    pub time_ms: u64,
    pub profile: Profile,
    pub spec_name: &'a str,
    pub spec_revision: Hash,
    pub files: &'a [Document<'a>],
    /// Explicitly select a history. An empty slice selects the accepting branch.
    pub splits: Option<&'a [Rejection]>,
}

#[derive(Clone, Copy)]
pub(crate) struct Expected<'a> {
    pub bytes: &'a [u8],
    pub id: Hash,
}

pub(crate) struct Pins<'a> {
    pub revision: Hash,
    pub spec_name: &'a str,
    pub spec_hash: Hash,
    pub network: u32,
    pub time_ms: u64,
    pub profile: Profile,
    pub splits: &'a [Rejection],
    pub calibration: Option<Rate>,
    pub formats: Expected<'a>,
    pub manifest: Expected<'a>,
    pub state: Expected<'a>,
    pub upgrade: Expected<'a>,
    pub rules: Expected<'a>,
    pub genesis: Expected<'a>,
}

/// Counts raw bytes, staged byte buffers and canonical output preimages.
/// These are logical bytes. The host reservation excludes caller-owned pins
/// and is separate from allocator overhead in the codec and model metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Bytes {
    pub input: u64,
    pub scratch: u64,
    pub output: u64,
}

pub(crate) struct Checked {
    pub bundle: GenesisBundle,
    pub parameters: ParameterTable,
    /// The format catalog of the checked documents.
    pub formats: Formats,
    pub history: BlockHistory,
    pub bytes: Bytes,
}

#[derive(Debug)]
pub(crate) enum Error {
    MissingPins,
    Mismatch(&'static str),
    PinByte {
        name: &'static str,
        offset: usize,
        expected: Option<u8>,
        actual: Option<u8>,
    },
    PinId {
        name: &'static str,
        expected: Hash,
        actual: Hash,
    },
    Length {
        name: String,
        actual: u64,
        min: u64,
        max: u64,
    },
    Budget {
        kind: &'static str,
        needed: u64,
        available: u64,
    },
    HostCapacity,
    Overflow,
    Io(io::Error),
    Codec(nacre_codec::Error),
    Genesis(nacre_rules::GenesisError),
    Store(nacre_store::Error),
    Tokenizer(nacre_text::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPins => out.write_str("operator definition pins are required"),
            Self::Mismatch(name) => write!(out, "definition differs at {name}"),
            Self::PinByte {
                name,
                offset,
                expected,
                actual,
            } => write!(
                out,
                "{name} differs at byte {offset} (expected {expected:02x?}, got {actual:02x?})"
            ),
            Self::PinId {
                name,
                expected,
                actual,
            } => write!(
                out,
                "{name} ID differs (expected {expected:02x?}, got {actual:02x?})"
            ),
            Self::Length {
                name,
                actual,
                min,
                max,
            } => write!(out, "{name} has length {actual}, expected {min}..={max}"),
            Self::Budget {
                kind,
                needed,
                available,
            } => write!(
                out,
                "definition {kind} requires {needed} bytes with {available} available"
            ),
            Self::HostCapacity => out.write_str("host cannot reserve definition scratch"),
            Self::Overflow => out.write_str("definition size overflow"),
            Self::Io(error) => error.fmt(out),
            Self::Codec(error) => error.fmt(out),
            Self::Genesis(error) => error.fmt(out),
            Self::Store(error) => error.fmt(out),
            Self::Tokenizer(error) => error.fmt(out),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<nacre_codec::Error> for Error {
    fn from(error: nacre_codec::Error) -> Self {
        Self::Codec(error)
    }
}

// A new network starts on the prepared profile (10 §2, OutcomeEnabled=0).
// 06's policy 1 registry delta and the 04 growth rows give both the launch and tiny tables 176
// rows in 12084 bytes. The 160-row, 10888-byte counts are the original
// profile's and are refused here.
const TABLE_BYTES: u64 = 12_084;
const TABLE_ROWS: u64 = 176;
// The founding catalog selects its own 193-row table in 13287 bytes. A
// plain definition never takes it, nor a plain table with founding rows.
const FOUNDING_TABLE_BYTES: u64 = 13_287;
const FOUNDING_TABLE_ROWS: u64 = 193;
const DOCUMENT_MAX: u64 = MAX_DOCUMENT_BYTES as u64;
const TOKENIZER_BYTES: u64 = TokenizerBundle::MIN_ENCODED_LEN as u64;

fn check_length(name: &str, actual: u64, min: u64, max: u64) -> Result<(), Error> {
    if !(min..=max).contains(&actual) {
        return Err(Error::Length {
            name: name.into(),
            actual,
            min,
            max,
        });
    }
    Ok(())
}

pub(crate) fn sum(lengths: impl IntoIterator<Item = u64>) -> Result<u64, Error> {
    lengths.into_iter().try_fold(0u64, |total, length| {
        total.checked_add(length).ok_or(Error::Overflow)
    })
}

fn admit(bytes: Bytes, limit: Bytes) -> Result<(), Error> {
    for (kind, needed, available) in [
        ("input", bytes.input, limit.input),
        ("scratch", bytes.scratch, limit.scratch),
        ("output", bytes.output, limit.output),
    ] {
        if needed > available {
            return Err(Error::Budget {
                kind,
                needed,
                available,
            });
        }
    }
    Ok(())
}

fn private_network(id: u32) -> Result<Network, Error> {
    PrivateNetworkId::new(id)
        .map(Network::Private)
        .ok_or(Error::Mismatch("private network ID"))
}

/// The network of a definition whose pins and document selectors have
/// been checked. A founding definition resolves its authenticated ID as
/// any network: network 1 only on the production model profile, or a
/// private network. An earlier definition stays on private IDs, and no
/// definition takes the unassigned IDs 0, 2 and 3.
fn definition_network(id: u32, founding: bool, profile: Profile) -> Result<Network, Error> {
    if !founding {
        return private_network(id);
    }
    match Network::from_id(id) {
        Some(Network::Mainnet) if profile == Profile::Nacre => Ok(Network::Mainnet),
        Some(Network::Mainnet) => Err(Error::Mismatch("mainnet genesis model profile")),
        Some(network @ Network::Private(_)) => Ok(network),
        Some(Network::Testnet | Network::Devnet) | None => {
            Err(Error::Mismatch("founding network ID"))
        }
    }
}

/// A definition selects the founding catalog when every file uses the
/// founding format selector 10; otherwise each must be the prepared one.
fn is_founding(definition: &Definition<'_>) -> bool {
    !definition.files.is_empty()
        && definition
            .files
            .iter()
            .all(|file| file.version == FOUNDING_FORMAT_VERSION)
}

fn check_documents(definition: &Definition<'_>, pins: &Pins<'_>) -> Result<(), Error> {
    check_length("definitions", definition.files.len() as u64, 16, 16)?;
    let founding = is_founding(definition);
    if definition.spec_name.is_empty()
        || definition.spec_name != pins.spec_name
        || DEFINITION_FILES.contains(&definition.spec_name)
    {
        return Err(Error::Mismatch("spec file selector"));
    }
    if definition.spec_revision != pins.revision {
        return Err(Error::Mismatch("spec source revision"));
    }
    for ((file, name), version) in definition
        .files
        .iter()
        .zip(DEFINITION_FILES)
        .zip(FORMAT_VERSIONS)
    {
        let version = if founding {
            FOUNDING_FORMAT_VERSION
        } else {
            version
        };
        if file.revision != pins.revision || file.name != name || file.version != version {
            return Err(Error::Mismatch(name));
        }
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct ReportRoots<'a> {
    version: u8,
    pool: &'a str,
    suites: &'a str,
    draw_rows: usize,
}

fn check_report(raw: &[u8], roots: (Hash, Hash), draw_rows: usize) -> Result<(), Error> {
    let bad_report = || Error::Mismatch("embedded exam catalog report");
    let text = std::str::from_utf8(raw).map_err(|_| bad_report())?;
    // The catalog report writer appends a final fenced JSON block.
    let (_, json) = text
        .rsplit_once("\n\n## Exam catalog report\n\n```json\n")
        .ok_or_else(bad_report)?;
    let json = json.strip_suffix("\n```\n").ok_or_else(bad_report)?;
    let report: ReportRoots<'_> = serde_json::from_str(json).map_err(|_| bad_report())?;
    if report.version != 1
        || report.draw_rows != draw_rows
        || nacre_replay::parse_hash(report.pool).ok() != Some(roots.0)
        || nacre_replay::parse_hash(report.suites).ok() != Some(roots.1)
    {
        return Err(bad_report());
    }
    Ok(())
}

struct Input<R> {
    length: u64,
    reader: R,
}

impl<R: Read> Input<R> {
    fn read(mut self) -> Result<Vec<u8>, Error> {
        let length = usize::try_from(self.length).map_err(|_| Error::Overflow)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| nacre_codec::Error::AllocationFailed)?;
        bytes.resize(length, 0);
        self.reader.read_exact(&mut bytes)?;
        if self.reader.take(1).read(&mut [0])? != 0 {
            return Err(Error::Mismatch("approved reader length"));
        }
        Ok(bytes)
    }
}

fn compare(name: &'static str, actual: &[u8], id: Hash, pin: Expected<'_>) -> Result<(), Error> {
    if actual != pin.bytes {
        let offset = actual
            .iter()
            .zip(pin.bytes)
            .position(|(actual, expected)| actual != expected)
            .unwrap_or(actual.len().min(pin.bytes.len()));
        return Err(Error::PinByte {
            name,
            offset,
            expected: pin.bytes.get(offset).copied(),
            actual: actual.get(offset).copied(),
        });
    }
    if id != pin.id {
        return Err(Error::PinId {
            name,
            expected: pin.id,
            actual: id,
        });
    }
    Ok(())
}

fn parameters(raw: &[u8], pins: &Pins<'_>) -> Result<ParameterTable, Error> {
    check_length("ParameterTable", raw.len() as u64, TABLE_BYTES, TABLE_BYTES)?;
    let mut reader = Reader::new(raw);
    if u16::decode(&mut reader)? != 1 {
        return Err(Error::Mismatch("ParameterTable version"));
    }
    let count = VarU64::decode(&mut reader)?.0;
    check_length("ParameterTable rows", count, TABLE_ROWS, TABLE_ROWS)?;
    let actual = ParameterTable::decode_exact(raw)?;
    let expected = match (pins.profile, pins.calibration) {
        (Profile::NacreTiny, None) => ParameterTable::private_tiny(),
        (Profile::Nacre, None) => ParameterTable::default(),
        (Profile::Nacre, Some(rate)) => ParameterTable::default().with_values(&[(
            6,
            "InitialWork",
            u128::from(initial_work(rate, 0)?),
        )])?,
        (Profile::NacreTiny, Some(_)) => return Err(Error::Mismatch("tiny calibration")),
    };
    if actual != expected || raw != expected.encode_to_vec() {
        return Err(Error::Mismatch("ParameterTable values"));
    }
    Ok(actual)
}

/// The exact founding table of the rules crate for this profile: the
/// 193-row founding shape with the operator's bound money values, the tiny
/// overrides or the calibrated InitialWork, and nothing else.
fn founding_parameters(raw: &[u8], pins: &Pins<'_>) -> Result<ParameterTable, Error> {
    check_length(
        "ParameterTable",
        raw.len() as u64,
        FOUNDING_TABLE_BYTES,
        FOUNDING_TABLE_BYTES,
    )?;
    let mut reader = Reader::new(raw);
    if u16::decode(&mut reader)? != 1 {
        return Err(Error::Mismatch("ParameterTable version"));
    }
    let count = VarU64::decode(&mut reader)?.0;
    check_length(
        "ParameterTable rows",
        count,
        FOUNDING_TABLE_ROWS,
        FOUNDING_TABLE_ROWS,
    )?;
    let actual = ParameterTable::decode_founding(raw)?;
    let money: SafetyMoney = actual
        .founding_terms()
        .ok_or(Error::Mismatch("founding money terms"))?
        .money;
    // Without a rate the production table binds the reference InitialWork;
    // with one, the value calibrated from it at height zero. The founding
    // tool derives the same value from the same rate.
    let expected = match (pins.profile, pins.calibration) {
        (Profile::NacreTiny, None) => ParameterTable::founding_tiny(money)?,
        (Profile::Nacre, None) => ParameterTable::founding(money)?,
        (Profile::Nacre, Some(rate)) => {
            ParameterTable::founding_measured(money, initial_work(rate, 0)?)?
        }
        (Profile::NacreTiny, Some(_)) => return Err(Error::Mismatch("tiny calibration")),
    };
    if actual != expected || raw != expected.encode_to_vec() {
        return Err(Error::Mismatch("ParameterTable values"));
    }
    Ok(actual)
}

/// The opener resolves names only inside the caller's approved source. It
/// returns finite readers at offset zero and lengths from those same handles.
/// The tokenizer directory is separately approved and immutable for the
/// verification.
/// The operator's independent expected preimages and IDs are required even
/// when all raw files are available.
pub(crate) fn verify<R: Read>(
    definition: &Definition<'_>,
    pins: Option<&Pins<'_>>,
    mut open: impl FnMut(&str) -> io::Result<(u64, R)>,
    tokenizer_dir: &Path,
    limit: Bytes,
    host: &Budget,
) -> Result<Checked, Error> {
    let pins = pins.ok_or(Error::MissingPins)?;
    if definition.network != pins.network
        || definition.time_ms != pins.time_ms
        || definition.profile != pins.profile
    {
        return Err(Error::Mismatch("network, time or profile"));
    }
    if definition.splits != Some(pins.splits) {
        return Err(Error::Mismatch("explicit split selection"));
    }
    check_documents(definition, pins)?;
    let founding = is_founding(definition);
    // The network follows the pins and selectors: a founding definition
    // may name network 1, an earlier one only a private network.
    let network = definition_network(definition.network, founding, pins.profile)?;
    let table_bytes = if founding {
        FOUNDING_TABLE_BYTES
    } else {
        TABLE_BYTES
    };

    let mut sized = |name: &str, min, max| -> Result<_, Error> {
        let (length, reader) = open(name)?;
        check_length(name, length, min, max)?;
        Ok(Input { length, reader })
    };
    let spec = sized(definition.spec_name, 1, DOCUMENT_MAX)?;
    let files = DEFINITION_FILES
        .map(|name| sized(name, 1, DOCUMENT_MAX))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let table = sized("parameters.nbe", table_bytes, table_bytes)?;
    let scorer_bytes = ScorerBundle::MIN_ENCODED_LEN as u64;
    let scorer = sized("scorer.nbe", scorer_bytes, scorer_bytes)?;
    let coefficients = sized("coefficients.nbe", 218, 218)?;
    let root_length = match pins.profile {
        Profile::Nacre => 34,
        Profile::NacreTiny => 26,
    };
    let inverse_root = sized("inverse-root.nbe", root_length, root_length)?;
    let reward = sized("reward-table.nbe", 1, 65_536)?;
    let pool = sized("pool.nbe", 1, DOCUMENT_MAX)?;
    let suites = sized("suites.nbe", 1, DOCUMENT_MAX)?;
    let tokenizer = sized("tokenizer.nbe", TOKENIZER_BYTES, TOKENIZER_BYTES)?;

    let d3 = sum(ARTIFACTS.map(|pin| pin.length))?;
    let input = sum(files.iter().map(|file| file.length).chain([
        spec.length,
        table.length,
        scorer.length,
        coefficients.length,
        inverse_root.length,
        reward.length,
        pool.length,
        suites.length,
        tokenizer.length,
        d3,
    ]))?;
    let config = match pins.profile {
        Profile::Nacre => Config::nacre(),
        Profile::NacreTiny => Config::nacre_tiny(),
    };
    let layout = Manifest::layout_stats(&config).map_err(Error::Store)?;
    let manifest_length = u64::try_from(layout.encoded_bytes).map_err(|_| Error::Overflow)?;
    let output = sum([
        manifest_length,
        State::MIN_ENCODED_LEN as u64,
        UpgradeState::MIN_ENCODED_LEN as u64,
        RuleSet::MIN_ENCODED_LEN as u64,
        GENESIS_BYTES as u64,
        Formats::MIN_ENCODED_LEN as u64,
    ])?;
    let split_bytes = (pins.splits.len() as u64)
        .checked_mul((2 * size_of::<Rejection>() + size_of::<u32>()) as u64)
        .ok_or(Error::Overflow)?;
    let bytes = Bytes {
        input,
        // Three parameter preimages can coexist during decode, comparison and
        // sorting. The model stores only manifest metadata and virtual zeros.
        scratch: sum([
            input,
            output,
            table.length,
            table.length,
            manifest_length,
            nacre_store::CHUNK_BYTES as u64,
            split_bytes,
        ])?,
        output,
    };
    admit(bytes, limit)?;
    let _reservation = host
        .try_reserve(&Request {
            fixed_bytes: bytes.scratch,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        })?
        .ok_or(Error::HostCapacity)?;

    let raw_spec = spec.read()?;
    let raw_files = files
        .into_iter()
        .map(Input::read)
        .collect::<Result<Vec<_>, _>>()?;
    let raw_files: [Vec<u8>; 16] = raw_files
        .try_into()
        .map_err(|_| Error::Mismatch("definition count"))?;
    // The founding source revision is the published SHA-256 over the
    // seventeen sources; a prepared revision is an opaque identifier.
    let (spec_hash, formats) = if founding {
        let documents =
            FoundingDocuments::from_raw(&raw_spec, raw_files.each_ref().map(Vec::as_slice))?;
        documents.verify_source_revision(pins.revision)?;
        (documents.spec_hash(), documents.formats().clone())
    } else {
        let documents =
            GenesisDocuments::from_raw(&raw_spec, raw_files.each_ref().map(Vec::as_slice))?;
        (documents.spec_hash(), documents.formats().clone())
    };
    if spec_hash != pins.spec_hash {
        return Err(Error::Mismatch("report-bearing spec"));
    }
    let checked_formats = formats.clone();
    let formats = &formats;
    let expected_formats = Formats::decode_exact(pins.formats.bytes)?;
    for ((actual, expected), name) in formats
        .catalog()
        .iter()
        .zip(expected_formats.catalog())
        .zip(DEFINITION_FILES)
    {
        if actual != expected {
            return Err(Error::Mismatch(name));
        }
    }
    compare(
        "Formats",
        &formats.encode_to_vec(),
        formats.hash(),
        pins.formats,
    )?;

    let tokenizer = TokenizerBundle::decode_exact(&tokenizer.read()?)?;
    let scorer = ScorerBundle::decode_exact(&scorer.read()?)?;
    if scorer != genesis_scorer(pins.profile)? {
        return Err(Error::Mismatch("Scorer profile"));
    }
    scorer.verify_tables(&coefficients.read()?, &inverse_root.read()?)?;
    let raw_reward = reward.read()?;
    verify_reward_table(&raw_reward)?;
    let (raw_pool, raw_suites) = (pool.read()?, suites.read()?);
    let (bundle, parameters, order) = if founding {
        let roots = FoundingPool::from_raw(&raw_pool, &raw_suites)?;
        check_report(&raw_spec, (roots.pool(), roots.guards()), roots.rows())?;
        let parameters = founding_parameters(&table.read()?, pins)?;
        let derived = nacre_rules::founding(
            &raw_spec,
            raw_files.each_ref().map(Vec::as_slice),
            &parameters,
            FoundingProfile {
                network,
                time_ms: definition.time_ms,
                model: pins.profile,
                pool: &raw_pool,
                suites: &raw_suites,
            },
        )
        .map_err(Error::Genesis)?;
        verify_founding(
            &derived,
            &derived.genesis,
            &derived.rules,
            derived.formats(),
            &parameters,
        )?;
        let order = OrderParameters::from_founding(&parameters)?;
        let bundle = GenesisBundle {
            genesis: derived.genesis,
            rules: derived.rules,
            state: derived.state,
            upgrade: derived.upgrade,
            zero_model: derived.zero_model,
            initial_target: derived.initial_target,
        };
        (bundle, parameters, order)
    } else {
        let pool = PoolCommitments::from_raw(&raw_pool, &raw_suites)?;
        check_report(
            &raw_spec,
            (pool.pool(), pool.guards()),
            nacre_exam::DRAW_ROWS,
        )?;
        let parameters = parameters(&table.read()?, pins)?;
        let bundle = GenesisBundle::build(
            network,
            definition.time_ms,
            pins.profile,
            &GenesisDocuments::from_raw(&raw_spec, raw_files.each_ref().map(Vec::as_slice))?,
            &parameters,
            pool,
        )
        .map_err(Error::Genesis)?;
        let order = OrderParameters::from_table(&parameters)?;
        (bundle, parameters, order)
    };
    if bundle.rules.scorer != scorer.hash()
        || bundle.rules.tokenizer != tokenizer.hash()
        || bundle.rules.reward_table != h(HashContext::RewardTable, &raw_reward)
    {
        return Err(Error::Mismatch("scorer, tokenizer or reward commitment"));
    }
    check_length(
        "Genesis",
        pins.genesis.bytes.len() as u64,
        GENESIS_BYTES as u64,
        GENESIS_BYTES as u64,
    )?;
    Genesis::decode_exact(pins.genesis.bytes)?;
    compare(
        "Manifest",
        &bundle.zero_model.encode().map_err(Error::Store)?,
        bundle.zero_model.model_hash(),
        pins.manifest,
    )?;
    compare(
        "RuleSet",
        &bundle.rules.encode_to_vec(),
        bundle.rules.hash(),
        pins.rules,
    )?;
    compare(
        "UpgradeState",
        &bundle.upgrade.encode_to_vec(),
        bundle.upgrade.hash(),
        pins.upgrade,
    )?;
    compare(
        "State",
        &bundle.state.encode_to_vec(),
        bundle.state.hash(),
        pins.state,
    )?;
    compare(
        "Genesis",
        &bundle.genesis.encode_to_vec(),
        bundle.genesis.hash(),
        pins.genesis,
    )?;
    let history =
        BlockHistory::new(&bundle.genesis, &order)?.with_rejections(pins.splits.to_vec())?;
    tokenizer
        .verify_files(tokenizer_dir)
        .map_err(Error::Tokenizer)?;

    Ok(Checked {
        bundle,
        parameters,
        formats: checked_formats,
        history,
        bytes,
    })
}

/// An operator-supplied sustained rate in hashes per elapsed second, with
/// fractional rates represented exactly by the ratio.
#[derive(Clone, Copy)]
pub(crate) struct Rate {
    pub hashes: u64,
    pub seconds: u64,
}

const SPACE: u128 = 1 << 64;
const TARGET_SECS: u128 = 600;

pub(crate) fn in_time_band(work: u64, rate: Rate) -> Result<bool, Error> {
    if !(1..=1 << 63).contains(&work) || rate.hashes == 0 || rate.seconds == 0 {
        return Err(Error::Mismatch("initial work or sustained rate"));
    }
    let numerator = SPACE * u128::from(rate.seconds);
    let denominator = (SPACE / u128::from(work)) * u128::from(rate.hashes);
    // Compare the exact rational time to [480, 720] seconds inclusively.
    let lower = denominator.checked_mul(TARGET_SECS * 4 / 5);
    let upper = denominator.checked_mul(TARGET_SECS * 6 / 5);
    Ok(lower.is_some_and(|end| end <= numerator) && upper.is_none_or(|end| numerator <= end))
}

/// The height-zero InitialWork of a measured rate: the hashes expected in
/// one BlockMillis interval at that rate, rounded half up and clamped to
/// WorkMin..=WorkMax. A clamped value whose interval leaves the target band
/// refuses. The reference value is not kept for a rate that differs from
/// it, even one inside its band. No later height takes a calibration.
pub(crate) fn initial_work(rate: Rate, height: u64) -> Result<u64, Error> {
    if height != 0 {
        return Err(Error::Mismatch("post-genesis InitialWork edit"));
    }
    if rate.hashes == 0 || rate.seconds == 0 {
        return Err(Error::Mismatch("initial work or sustained rate"));
    }
    let table = ParameterTable::default();
    let get = |name| table.value(6, name).expect("work parameter");
    let seconds = u128::from(rate.seconds);
    let rounded = (TARGET_SECS * u128::from(rate.hashes) + seconds / 2) / seconds;
    let work = rounded.clamp(get("WorkMin"), get("WorkMax")) as u64;
    if !in_time_band(work, rate)? {
        return Err(Error::Mismatch(
            "InitialWork clamps cannot support the target",
        ));
    }
    Ok(work)
}
