//! Spec 11 §§3,6. Transport admission only. A matching object digest is
//! neither a proof nor permission to forward an unchecked object.

use crate::{
    DataProtocol,
    message::{MAX_CHANNEL, MAX_INLINE, VERSION},
};
use nacre_codec::{
    BoundedString, Decode, Encode, Error, Hash, HashContext, Hasher, Reader, VarU64,
    exam::{
        DRAW_BYTES, SAFETY_DISPUTE_BYTES, SAFETY_DISPUTE_INLINE_BYTES, SAFETY_DISPUTE_VERSION,
        SAFETY_DRAW_BYTES, TEXT_DRAW_BYTES,
    },
    h,
};
use nacre_rules::{
    FORMAT_VERSIONS, FOUNDING_FORMAT_VERSION, RuleSet,
    outcome::{
        ExamBridge as Bridge, FACTORS, Family as OutcomeFamily, INITIAL_FAMILIES, OutcomeDraw,
        Plan, Registry,
    },
    trials::TrainingVersion,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Net {
    pub network: u32,
    pub fork: u32,
}

impl Encode for Net {
    fn encode(&self, out: &mut Vec<u8>) {
        self.network.encode(out);
        self.fork.encode(out);
    }
}

impl Decode for Net {
    const MIN_ENCODED_LEN: usize = 8;
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let net = Self {
            network: u32::decode(reader)?,
            fork: u32::decode(reader)?,
        };
        net.check()?;
        Ok(net)
    }
}

impl Net {
    pub(crate) fn check(self) -> Result<(), Error> {
        if self.network == 0 {
            return Err(Error::InvalidValue("network"));
        }
        Ok(())
    }
}

/// Kinds permitted for direct exchange, including advisory 58 and 59.
/// A much smaller subset may appear in Gossip.
pub fn enabled(kind: u8) -> bool {
    matches!(kind, 0 | 5..=9 | 13..=59 | 64..=65 | 67..=74)
}

/// The pending signed item kind (11 §2.2): a signed transaction, training
/// commitment or training opening not yet on the selected branch, announced
/// by inventory and fetched by Get. It never travels in Gossip.
pub const PENDING_KIND: u8 = 74;
/// The whole object cap of one pending signed item, in four parts.
pub const PENDING_BYTES: u64 = 4_194_304;

const LIST_PROOF_BYTES: u64 = 19 + 64 * 32;
const LEDGER_PROOF_BYTES: u64 = 2 + 32 + 1 + 3 + 1_048_576 + 2 + 256 * 32 + 65;
const TX_PROOF_BYTES: u64 = 34 + 196_608 + 2 * LIST_PROOF_BYTES;
const RECEIPT_BYTES: u64 = 79 + 32 * 290;
// The shortest package is the seven-byte empty body with a singleton path.
const MIN_PART_PROOF_BYTES: u64 = 34 + 1 + 7 + 19;
// A four-sibling comparison path belongs to a row with histories. A path
// for a shorter row has at least five siblings.
const MIN_COMPARISON_PROOF_BYTES: u64 = 147 + 34 + 49 + 19 + 4 * 32;
// The 1544-row legacy comparison at the minimum path depths, with
// 54856 row bytes and 16936 siblings across its paths.
const MIN_PREPARED_COMPARISON_BYTES: u64 = 132 + 1544 * (34 + 19) + 54_856 + 16_936 * 32;
pub(crate) const ACTIVE_DISPUTE_BYTES: u64 = 131_168;
pub(crate) const INLINE_DISPUTE_BYTES: usize = SAFETY_DISPUTE_INLINE_BYTES;
pub(crate) const PREPARED_PARAMETER_BYTES: u64 = 12_084;
pub(crate) const FOUNDING_PARAMETER_BYTES: u64 = 13_287;
const FOUNDING_POOL_VERSION: u16 = 4;
const FIRST_FORMAT_VERSION: usize = 4; // version, count, file

/// Wire formats selected by the object's authenticated historical rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum WireProfile {
    Prepared = 6,
    Active = 7,
    Safety = nacre_rules::PLEDGED_VERSION,
}

impl From<TrainingVersion> for WireProfile {
    fn from(version: TrainingVersion) -> Self {
        match version {
            TrainingVersion::Prepared => Self::Prepared,
            TrainingVersion::Active => Self::Active,
        }
    }
}

impl WireProfile {
    pub(crate) fn tx_version(self) -> u16 {
        self as u16 - 5
    }

    pub(crate) fn dispute_version(self) -> u16 {
        self.tx_version() + 1
    }

    pub(crate) fn dispute_limit(self) -> u64 {
        match self {
            Self::Prepared => INLINE_DISPUTE_BYTES as u64,
            Self::Active => ACTIVE_DISPUTE_BYTES,
            Self::Safety => SAFETY_DISPUTE_BYTES as u64,
        }
    }

    pub(crate) fn for_dispute(bytes: &[u8]) -> Result<Self, Error> {
        match u16::decode(&mut Reader::new(bytes))? {
            2 => Ok(Self::Prepared),
            3 => Ok(Self::Active),
            SAFETY_DISPUTE_VERSION => Ok(Self::Safety),
            _ => Err(Error::InvalidValue("dispute version")),
        }
    }

    pub(crate) fn for_training(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.starts_with(&nacre_rules::PLEDGED_VERSION.to_le_bytes()) {
            return Ok(Self::Safety);
        }
        training_version(bytes).map(Self::from)
    }
}

/// Whole object caps, including framing, for the current transport profile.
/// The u64 limits on streamed indexes and files do not authorize an allocation.
pub fn object_limit(kind: u8) -> Option<u64> {
    if !enabled(kind) {
        return None;
    }
    Some(match kind {
        0 => 274,
        5 => 3_997,
        // The body and commitment owner limits depend on checked ancestry.
        // This is a streaming offset limit. The owner applies its own bounds.
        6 | 8 | 17 | 19..=21 | 52 => u64::MAX,
        7 => 32_772,
        9 => 262_144,
        13..=15 => 196_608,
        16 => 262_149,
        18 => 82,
        22 => 16_483,
        23 => 131,
        24 => 16_777_222,
        25 => 16_384,
        26 => 16_777_216,
        27 | 29 | 30 | 43 | 44 | 46 | 47 | 51 => 1_048_576,
        28 => 65_541,
        31 => OutcomeDraw::MAX_WIRE_BYTES as u64,
        32 => FOUNDING_PARAMETER_BYTES,
        33 => 54_118,
        34 => 123,
        35 => 20_217_442,
        36 => 70,
        37 => 218,
        38 => 34,
        39 => 8_388_608,
        40 => 2_323,
        41 => 323,
        42 => 565,
        45 => 179,
        48 => 3_011,
        49 => 148,
        50 => 285,
        53 => LEDGER_PROOF_BYTES,
        54 => 165 + LEDGER_PROOF_BYTES,
        55 => 2 + TX_PROOF_BYTES + RECEIPT_BYTES + LIST_PROOF_BYTES,
        56 => 36 + 128 * 3_997,
        57 => RECEIPT_BYTES,
        58 => 463 + 2 + 1 + 7_856 + 64,
        59 => 1_274 + 3 + 131_072,
        // The fields fit inside the sole-action SignedTx at settlement.
        64 => 196_608,
        65 => 43,
        67 => TX_PROOF_BYTES,
        68 => 1 << 44,
        69 => 44 + 128 * (45 + LIST_PROOF_BYTES),
        70 => ACTIVE_DISPUTE_BYTES,
        71 => 1_050_680,
        72 => 4_194_304,
        73 => Bridge::MAX_ENCODED_LEN as u64,
        PENDING_KIND => PENDING_BYTES,
        _ => 1_073_741_824,
    })
}

/// Draw 3 of either founding Pool policy: 112783 bytes under policy 2 and
/// 73071 under policy 3. The owner binds the receipt's policy to the
/// historical Pool when it checks the copy against the draw.
fn safety_draw_length(length: u64) -> bool {
    length == SAFETY_DRAW_BYTES as u64 || length == TEXT_DRAW_BYTES as u64
}

/// A context-free transport length check. Owners further constrain streamed
/// lengths and the selected rule table before admitting or staging objects.
pub fn possible_length(kind: u8, length: u64) -> bool {
    if length == 0 || object_limit(kind).is_none_or(|cap| length > cap) {
        return false;
    }
    match kind {
        0 | 18 | 23 | 33 | 34 | 36 | 37 | 50 | 65 | 73 => object_limit(kind) == Some(length),
        5 => matches!(length, 591 | 3_997),
        16 => [1, 2, 3].into_iter().any(|count| {
            let raw = length.saturating_sub(2 + count);
            (4..=262_144).contains(&raw)
                && raw.is_multiple_of(4)
                && (u64::from(raw.ilog2()) / 7 + 1) == count
        }),
        31 => {
            length == DRAW_BYTES as u64
                || safety_draw_length(length)
                || OutcomeDraw::possible_wire_length(length)
        }
        32 => matches!(length, PREPARED_PARAMETER_BYTES | FOUNDING_PARAMETER_BYTES),
        35 => matches!(length, 761 | 10_950 | 20_217_442),
        38 => matches!(length, 26 | 34),
        41 => matches!(length, 291 | 323),
        49 => matches!(length, 116 | 148),
        71 => length >= MIN_PART_PROOF_BYTES,
        72 => length >= MIN_COMPARISON_PROOF_BYTES,
        _ => true,
    }
}

/// A locator whose digest identifies a transport copy. Discover the copy
/// and its length through inventory before starting a download.
pub(crate) fn transport_only(kind: u8) -> bool {
    matches!(kind, 7 | 13 | 53..=59 | 64 | 65 | 67 | 69..=72 | PENDING_KIND)
}

/// Selector shared by the inline and historical transport paths.
pub(crate) fn recovery_version(kind: u8) -> Option<u16> {
    match kind {
        5 | 6 => Some(6),
        64 => Some(1),
        70 => Some(2),
        _ => None,
    }
}

pub(crate) fn training_version(bytes: &[u8]) -> Result<TrainingVersion, Error> {
    match u16::decode(&mut Reader::new(bytes))? {
        6 => Ok(TrainingVersion::Prepared),
        7 => Ok(TrainingVersion::Active),
        actual => Err(Error::UnsupportedVersion {
            expected: 6,
            actual,
        }),
    }
}

pub(crate) fn transaction_version(reader: &mut Reader<'_>) -> Result<u16, Error> {
    match u16::decode(reader)? {
        format @ (1..=3) => Ok(format),
        actual => Err(Error::UnsupportedVersion {
            expected: 1,
            actual,
        }),
    }
}

pub(crate) fn transport_id(kind: u8, bytes: &[u8]) -> Hash {
    let mut hasher = transport_hasher(kind).expect("transport locator kind");
    hasher.update(bytes);
    hasher.finalize()
}

/// Initialize a hash of the exact transport copy for a kind listed with †.
pub fn transport_hasher(kind: u8) -> Option<Hasher> {
    if !transport_only(kind) {
        return None;
    }
    let mut hasher = Hasher::new(HashContext::TransportObject);
    hasher.update(&VERSION.to_le_bytes());
    hasher.update(&[kind]);
    Some(hasher)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Family {
    Blocks,
    Commits,
    Reveals,
    Txs,
    Providers,
    Relays,
    Proposals,
    Disputes,
    Releases,
    Headers,
}

impl Family {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "blocks" => Self::Blocks,
            "commits" => Self::Commits,
            "reveals" => Self::Reveals,
            "txs" => Self::Txs,
            "providers" => Self::Providers,
            "relays" => Self::Relays,
            "proposals" => Self::Proposals,
            "disputes" => Self::Disputes,
            "releases" => Self::Releases,
            "headers" => Self::Headers,
            _ => return None,
        })
    }

    fn for_kind(kind: u8) -> Option<Self> {
        Some(match kind {
            5 | 6 => Self::Blocks,
            8 => Self::Commits,
            9 => Self::Reveals,
            13 => Self::Txs,
            // Proposal plus the predecessor staging closure (10 §2.1).
            16..=17 | 24..=30 | 32..=38 | 40..=47 | 73 => Self::Proposals,
            70 => Self::Disputes,
            18 | 19 | 50 | 52 => Self::Releases,
            _ => return None,
        })
    }

    fn threshold(self) -> Option<usize> {
        Some(match self {
            Self::Blocks => MAX_INLINE,
            Self::Commits => 8_192,
            Self::Reveals => 16_384,
            Self::Txs | Self::Releases => 65_536,
            Self::Proposals => 1_048_576,
            Self::Disputes => INLINE_DISPUTE_BYTES,
            Self::Headers => 0,
            Self::Providers | Self::Relays => return None,
        })
    }
}

/// A canonical, enabled branch channel. Reserved names never become handles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Channel {
    name: BoundedString<MAX_CHANNEL>,
    net: Net,
    family: Family,
}

fn decimal(value: Option<&str>) -> Option<u32> {
    let value = value?;
    if (value.len() > 1 && value.starts_with('0')) || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

impl Channel {
    pub fn new(name: String) -> Result<Self, Error> {
        let name = BoundedString::new(name)?;
        let mut parts = name.as_str().split('/');
        let invalid = Error::InvalidValue("channel");
        if parts.next() != Some("nacre") {
            return Err(invalid);
        }
        let net = Net {
            network: decimal(parts.next()).ok_or(invalid.clone())?,
            fork: decimal(parts.next()).ok_or(invalid.clone())?,
        };
        net.check()?;
        let family = parts
            .next()
            .and_then(Family::parse)
            .ok_or(invalid.clone())?;
        if parts.next().is_some() || family.threshold().is_none() {
            return Err(invalid);
        }
        Ok(Self { name, net, family })
    }

    pub fn as_str(&self) -> &str {
        self.name.as_str()
    }

    pub fn net(&self) -> Net {
        self.net
    }

    pub fn inline_limit(&self, kind: u8) -> Option<usize> {
        if (self.family == Family::Headers && kind == 5)
            || Family::for_kind(kind) == Some(self.family)
        {
            self.family.threshold()
        } else {
            None
        }
    }

    fn admit(&self, inv: &Inv, inline: bool) -> Result<(), Error> {
        let limit = self
            .inline_limit(inv.kind)
            .ok_or(Error::InvalidValue("gossip family"))?;
        if self.net != inv.net || (inline && inv.length > limit as u64) {
            return Err(Error::InvalidValue("gossip route"));
        }
        Ok(())
    }
}

impl Encode for Channel {
    fn encode(&self, out: &mut Vec<u8>) {
        self.name.encode(out);
    }
}

impl Decode for Channel {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::new(BoundedString::<MAX_CHANNEL>::decode(reader)?.into_inner())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inv {
    pub net: Net,
    pub kind: u8,
    pub id: Hash,
    pub length: u64,
}

impl Inv {
    pub(crate) fn check(&self) -> Result<(), Error> {
        self.net.check()?;
        if !possible_length(self.kind, self.length) {
            return Err(Error::InvalidValue("inventory length"));
        }
        Ok(())
    }

    /// Once the owner has selected a historical policy, apply its object
    /// envelope before fetching a candidate copy.
    pub fn check_historical_length(&self, policy: impl Into<WireProfile>) -> Result<(), Error> {
        self.check()?;
        let policy = policy.into();
        let valid = match (policy, self.kind) {
            (WireProfile::Prepared, 31) => self.length == DRAW_BYTES as u64,
            (WireProfile::Active, 31) => OutcomeDraw::possible_wire_length(self.length),
            (WireProfile::Safety, 31) => safety_draw_length(self.length),
            (_, 70) => self.length <= policy.dispute_limit(),
            (WireProfile::Prepared, 72) => self.length >= MIN_PREPARED_COMPARISON_BYTES,
            (WireProfile::Safety, 72) => self.length <= crate::sample::SAFETY_PAGE_BYTES,
            _ => true,
        };
        if !valid {
            return Err(Error::InvalidValue("historical inventory length"));
        }
        Ok(())
    }

    /// Check a completed copy against the transport route and the object's
    /// original domain and policy, as supplied by the historical owner.
    /// The caller still verifies the committed object and any proof path.
    pub fn check_historical_copy(
        &self,
        route: crate::Route,
        original: Net,
        policy: impl Into<WireProfile>,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let policy = policy.into();
        self.check_copy_digest(route, original, policy, bytes)?;
        crate::inline::check_historical(self.kind, route.genesis, original, policy, bytes)
    }

    /// Stage a bulk dispute whose target may still need to be authenticated.
    pub fn check_bulk_dispute_copy(&self, route: crate::Route, bytes: &[u8]) -> Result<(), Error> {
        if self.kind != 70 {
            return Err(Error::InvalidValue("dispute kind"));
        }
        let policy = if bytes.starts_with(&SAFETY_DISPUTE_VERSION.to_le_bytes()) {
            WireProfile::Safety
        } else {
            WireProfile::Active
        };
        self.check_historical_copy(route, route.net, policy, bytes)
    }

    fn check_copy_digest(
        &self,
        route: crate::Route,
        original: Net,
        policy: WireProfile,
        bytes: &[u8],
    ) -> Result<(), Error> {
        self.check_historical_length(policy)?;
        original.check()?;
        if self.net != route.net || original.network != route.net.network {
            return Err(Error::InvalidValue("inventory domain"));
        }
        if self.length != bytes.len() as u64 {
            return Err(Error::InvalidValue("copy length"));
        }
        use HashContext::*;
        let context = match self.kind {
            5 => BlockHeader,
            6 => BlockBody,
            8 => Commit,
            9 => Reveal,
            14 => Tx,
            31 => ExamItems,
            13 | 55 | 56 | 67 | 70..=72 => TransportObject,
            _ => return Err(Error::InvalidValue("historical copy kind")),
        };
        let digest = if context == TransportObject {
            transport_id(self.kind, bytes)
        } else {
            h(context, bytes)
        };
        if self.id != digest {
            return Err(Error::InvalidValue("copy digest"));
        }
        Ok(())
    }

    /// Decode the active Draw against the checked roster and frozen Plan.
    /// The caller obtains the expected Draw ID from the owning block.
    pub fn check_active_draw(
        &self,
        route: crate::Route,
        registry: &Registry,
        frozen: &Plan,
        bytes: &[u8],
    ) -> Result<OutcomeDraw, Error> {
        if self.kind != 31 {
            return Err(Error::InvalidValue("draw kind"));
        }
        self.check_copy_digest(route, route.net, WireProfile::Active, bytes)?;
        let draw = OutcomeDraw::decode_exact(bytes, registry)?;
        if &draw.plan != frozen {
            return Err(Error::InvalidValue("frozen Draw plan"));
        }
        Ok(draw)
    }
}

impl Encode for Inv {
    fn encode(&self, out: &mut Vec<u8>) {
        VERSION.encode(out);
        self.net.encode(out);
        self.kind.encode(out);
        self.id.encode(out);
        self.length.encode(out);
    }
}

pub(crate) fn version(reader: &mut Reader<'_>, expected: u16) -> Result<(), Error> {
    let actual = u16::decode(reader)?;
    if actual != expected {
        return Err(Error::UnsupportedVersion { expected, actual });
    }
    Ok(())
}

impl Decode for Inv {
    const MIN_ENCODED_LEN: usize = 51;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        version(reader, VERSION)?;
        let inv = Self {
            net: Net::decode(reader)?,
            kind: u8::decode(reader)?,
            id: Hash::decode(reader)?,
            length: u64::decode(reader)?,
        };
        inv.check()?;
        Ok(inv)
    }
}

// Only wire selectors fixed by the predecessor (10 §2.1). Cross-references,
// catalog pins, model layout and rule predicates belong to the owning codecs.
fn staging_selectors(kind: u8, format: u16, reader: &mut Reader<'_>) -> Result<(), Error> {
    let bad = Error::InvalidValue("staging selector");
    let valid = match kind {
        27 => {
            reader.take(32)?;
            let sources = VarU64::decode(reader)?.0;
            if !(1..=4096).contains(&sources) {
                return Err(bad);
            }
            reader.take(sources as usize * 32)?;
            u8::decode(reader)? <= 24
        }
        28 => u8::decode(reader)? <= 24,
        29 | 30 => {
            let pool = kind == 30;
            if pool && (u8::decode(reader)? != 0 || u16::decode(reader)? != format - 2) {
                return Err(bad);
            }
            let kinds = if pool { 0..7 } else { 7..25 };
            if VarU64::decode(reader)?.0 != kinds.len() as u64 {
                return Err(bad);
            }
            for expected in kinds {
                if u8::decode(reader)? != expected {
                    return Err(bad);
                }
                reader.take(4)?;
                let shards = VarU64::decode(reader)?.0;
                if !(1..=1024).contains(&shards) {
                    return Err(bad);
                }
                reader.take(shards as usize * 32)?;
            }
            if pool {
                reader.take(32)?;
                if format == 3 {
                    check_pool_registry(reader)?;
                } else if format == FOUNDING_POOL_VERSION {
                    nacre_codec::exam::decode_safety_selector(reader)?;
                }
            }
            reader.remaining() == 0
        }
        34 => u8::decode(reader)? == 0 && reader.remaining() == 120,
        36 => {
            reader.take(64)?;
            let arithmetic = u16::decode(reader)?;
            let cost = u16::decode(reader)?;
            matches!(arithmetic, 1 | 2) && cost == arithmetic && reader.remaining() == 0
        }
        40 => u8::decode(reader)? <= 2,
        42 => {
            if VarU64::decode(reader)?.0 != 16 {
                return Err(bad);
            }
            let versions = if reader.remaining_bytes().get(1..3)
                == Some(&FOUNDING_FORMAT_VERSION.to_le_bytes())
            {
                [FOUNDING_FORMAT_VERSION; FORMAT_VERSIONS.len()]
            } else {
                FORMAT_VERSIONS
            };
            for (file, expected) in versions.into_iter().enumerate() {
                if usize::from(u8::decode(reader)?) != file {
                    return Err(bad);
                }
                version(reader, expected)?;
                reader.take(32)?;
            }
            !bool::decode(reader)? && !bool::decode(reader)? && reader.remaining() == 0
        }
        45 => {
            reader.take(5 * 32 + 2 * 8)?;
            u8::decode(reader)? == 0 && reader.remaining() == 0
        }
        _ => true,
    };
    if valid { Ok(()) } else { Err(bad) }
}

fn check_pool_registry(reader: &mut Reader<'_>) -> Result<(), Error> {
    let bad = Error::InvalidValue("Pool registry");
    version(reader, 2)?;
    for factor in FACTORS {
        if u16::decode(reader)? != factor {
            return Err(bad);
        }
    }
    let count = VarU64::decode(reader)?.0;
    if count < INITIAL_FAMILIES || count.checked_mul(12) != Some(reader.remaining() as u64) {
        return Err(bad);
    }
    let mut previous = None;
    let mut enabled = false;
    for index in 0..count {
        let family = OutcomeFamily::decode(reader)?;
        if (index < INITIAL_FAMILIES && family.id != index)
            || previous.is_some_and(|id| family.id <= id)
            || family.generator == 0
        {
            return Err(bad);
        }
        previous = Some(family.id);
        enabled |= family.enabled;
    }
    if enabled { Ok(()) } else { Err(bad) }
}

/// The owner ID of a complete encoded 02 Chunk record at kind 16: only its
/// raw field after the format and byte count enters `H("chunk", raw)`.
pub fn chunk_id(record: &[u8]) -> Result<Hash, Error> {
    let mut reader = Reader::new(record);
    version(&mut reader, VERSION)?;
    chunk_field(&mut reader)
}

fn chunk_field(reader: &mut Reader<'_>) -> Result<Hash, Error> {
    let size = VarU64::decode(reader)?.0;
    let data = reader.remaining_bytes();
    if size != data.len() as u64
        || !(4..=262_144).contains(&size)
        || !size.is_multiple_of(4)
        || data.iter().all(|&b| b == 0)
    {
        return Err(Error::InvalidValue("chunk"));
    }
    Ok(h(HashContext::Chunk, data))
}

pub(crate) fn check_manifest_profile(reader: &mut Reader<'_>, format: u16) -> Result<(), Error> {
    let profile = u8::decode(reader)?;
    let mapping = u8::decode(reader)?;
    if mapping != 0 || !matches!((format, profile), (1, 1) | (2, 0)) {
        return Err(Error::InvalidValue("manifest profile or mapping"));
    }
    Ok(())
}

/// Bind staged scorer tables or export metadata to an authenticated
/// manifest format. For an export, use the manifest named by its Release.
pub fn check_manifest_selector(kind: u8, bytes: &[u8], manifest_format: u16) -> Result<(), Error> {
    let bad = Error::InvalidValue("selected manifest profile");
    if !matches!(manifest_format, 1 | 2) {
        return Err(bad);
    }
    let mut r = Reader::new(bytes);
    match kind {
        36 => {
            version(&mut r, 1)?;
            r.take(64)?;
            if u16::decode(&mut r)? != manifest_format
                || u16::decode(&mut r)? != manifest_format
                || r.remaining() != 0
            {
                return Err(bad);
            }
        }
        38 => {
            version(&mut r, manifest_format)?;
            if bytes.len() != if manifest_format == 1 { 26 } else { 34 } {
                return Err(bad);
            }
        }
        52 => {
            version(&mut r, 1)?;
            version(&mut r, 1)?;
            Net::decode(&mut r)?;
            r.take(72)?;
            if r.take(4)? != [0, 1, b'0' + manifest_format as u8, 0] {
                return Err(bad);
            }
        }
        _ => return Err(bad),
    }
    Ok(())
}

/// Compute the 00/11 ID of a gossip object, checking its wire selector and
/// public domain prefix. The owning codec still has to validate the object.
pub fn gossip_id(net: Net, kind: u8, bytes: &[u8]) -> Result<Hash, Error> {
    use HashContext::*;
    net.check()?;
    if bytes.is_empty() || Family::for_kind(kind).is_none() {
        return Err(Error::InvalidValue("gossip object"));
    }
    let mut reader = Reader::new(bytes);
    let mut format = VERSION;
    match kind {
        35 => {
            return Ok(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
                .as_ref()
                .try_into()
                .expect("SHA256 length"));
        }
        43 | 44 | 46 | 47 => {
            std::str::from_utf8(bytes).map_err(|_| Error::InvalidUtf8)?;
        }
        73 => return Ok(Bridge::decode_exact(bytes)?.hash()),
        41 => return Ok(RuleSet::decode_exact(bytes)?.hash()),
        5 | 6 | 8 | 9 => {
            format = WireProfile::for_training(bytes)? as u16;
            version(&mut reader, format)?;
        }
        13 => format = transaction_version(&mut reader)?,
        70 => {
            let policy = WireProfile::for_dispute(bytes)?;
            if policy == WireProfile::Safety && bytes.len() as u64 > policy.dispute_limit() {
                return Err(Error::InvalidValue("dispute length"));
            }
            reader.take(2)?;
        }
        27..=29 | 50 => version(&mut reader, 2)?,
        30 => {
            format = u16::decode(&mut reader)?;
            if !matches!(format, 2 | 3 | FOUNDING_POOL_VERSION)
                || !possible_length(kind, bytes.len() as u64)
            {
                return Err(Error::InvalidValue("Pool format or length"));
            }
        }
        17 | 19 | 38 => {
            format = u16::decode(&mut reader)?;
            if !matches!(format, 1 | 2) {
                return Err(Error::InvalidValue("gossip object version"));
            }
        }
        33 => version(&mut reader, nacre_rewards::VERSION)?,
        _ => version(&mut reader, VERSION)?,
    }
    if kind == 13 {
        version(&mut reader, format)?;
    } else if kind == 52 {
        version(&mut reader, VERSION)?; // embedded Release
    }
    if matches!(kind, 5 | 8 | 9 | 13 | 18 | 50 | 52) && Net::decode(&mut reader)? != net {
        return Err(Error::InvalidValue("inline domain"));
    }
    match kind {
        5 | 70 => {
            reader.take(32)?; // genesis or dispute target
        }
        17 => check_manifest_profile(&mut reader, format)?,
        18 if bytes.len() != 82 => return Err(Error::InvalidValue("release length")),
        19 => {
            // 02 permits a cross-fork source. The target names this Net.
            version(&mut reader, VERSION)?;
            if Net::decode(&mut reader)?.network != net.network {
                return Err(Error::InvalidValue("patch source network"));
            }
            reader.take(72)?;
            version(&mut reader, VERSION)?;
            if Net::decode(&mut reader)? != net {
                return Err(Error::InvalidValue("patch target domain"));
            }
            reader.take(72)?;
            version(&mut reader, format)?;
            check_manifest_profile(&mut reader, format)?;
        }
        38 if bytes.len() != if format == 1 { 26 } else { 34 } => {
            return Err(Error::InvalidValue("inverse root length"));
        }
        50 => {
            reader.take(8 + 32)?;
            version(&mut reader, 2)?; // State
            if bytes.len() != 285 {
                return Err(Error::InvalidValue("snapshot index length"));
            }
        }
        52 => {
            reader.take(72)?; // remainder of Release
            if !matches!(reader.take(4)?, [0, 1, b'1' | b'2', 0]) {
                return Err(Error::InvalidValue("export codec"));
            }
        }
        _ => staging_selectors(kind, format, &mut reader)?,
    }
    let context = match kind {
        5 => BlockHeader,
        6 => BlockBody,
        8 => Commit,
        9 => Reveal,
        13 | 70 => return Ok(transport_id(kind, bytes)),
        16 => return chunk_field(&mut reader),
        17 => Manifest,
        18 => Release,
        19 => Patch,
        24 => ExamBlob,
        25 => ExamSource,
        26 => ExamDocument,
        27 => ExamProblem,
        28 => ExamShard,
        29 => ExamSuites,
        30 => ExamPool,
        32 => Parameters,
        33 => {
            if h(RewardTable, bytes) != nacre_rewards::REWARD_TABLE_HASH {
                return Err(Error::InvalidValue("noncanonical reward table"));
            }
            return Ok(nacre_rewards::REWARD_TABLE_HASH);
        }
        34 => Tokenizer,
        36 => Scorer,
        37 => Coefficients,
        38 => InverseRoot,
        40 => Proposal,
        42 => Formats,
        43 => UpgradeSpec,
        44 => FormatDefinition,
        45 => Migration,
        46 => MigrationTransform,
        47 => Retirement,
        50 => SnapshotIndex,
        52 => ExportIndex,
        _ => return Err(Error::InvalidValue("gossip kind")),
    };
    if kind == 32 {
        match bytes.len() as u64 {
            PREPARED_PARAMETER_BYTES => nacre_rules::ParameterTable::decode_exact(bytes)?,
            FOUNDING_PARAMETER_BYTES => nacre_rules::ParameterTable::decode_founding(bytes)?,
            _ => return Err(Error::InvalidValue("parameter table length")),
        };
    }
    Ok(h(context, bytes))
}

/// Exact signed Gossip bytes plus the already checked inventory. Keep
/// construction private so publishing never needs to rehash cached bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Payload {
    bytes: Vec<u8>,
    inv: Inv,
    inline: bool,
}

impl Payload {
    pub fn new(bytes: Vec<u8>) -> Result<Self, Error> {
        let mut reader = Reader::new(&bytes);
        let (inv, inline) = read_gossip(&mut reader, None)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(Self { bytes, inv, inline })
    }

    /// Build an announcement. If the object is too large for this route or
    /// the caller's encoded payload budget, send just the inventory.
    pub fn announce(
        channel: &Channel,
        inv: Inv,
        object: Option<&[u8]>,
        budget: usize,
    ) -> Result<Self, Error> {
        inv.check()?;
        channel.admit(&inv, false)?;
        let mut bytes = VERSION.encode_to_vec();
        inv.encode(&mut bytes);
        if bytes.len() + 1 > budget {
            return Err(Error::InvalidValue("inventory budget"));
        }
        let mut inline = false;
        if let Some(data) = object {
            if inv.length != data.len() as u64 {
                return Err(Error::InvalidValue("inline length"));
            }
            let count = VarU64(inv.length).encode_to_vec();
            if channel.admit(&inv, true).is_ok()
                && bytes.len() + 1 + count.len() + data.len() <= budget
            {
                crate::inline::check(inv.kind, data)?;
                if gossip_id(inv.net, inv.kind, data)? != inv.id {
                    return Err(Error::InvalidValue("inline ID"));
                }
                inline = true;
                bytes.push(1);
                bytes.extend(count);
                bytes.extend_from_slice(data);
            }
        }
        if !inline {
            bytes.push(0);
        }
        Ok(Self { bytes, inv, inline })
    }

    pub fn inventory(&self) -> Inv {
        self.inv
    }

    pub fn inline(&self) -> Option<&[u8]> {
        self.inline
            .then(|| &self.bytes[self.bytes.len() - self.inv.length as usize..])
    }

    /// BlockHeader repeats genesis after its version and Net (06, Blocks).
    /// An inventory without bytes remains an untrusted fetch hint.
    pub fn matches_genesis(&self, genesis: &Hash) -> bool {
        self.inv.kind != 5
            || self
                .inline()
                .is_none_or(|header| header.get(10..42) == Some(genesis))
    }

    /// Bind the checked Pool or Formats selector to the negotiated profile.
    /// IPC validates the framing of both profiles before domain admission.
    pub(crate) fn matches_proposal_profile(&self, protocol: DataProtocol) -> bool {
        let founding = match (self.inv.kind, self.inline()) {
            (30, Some(bytes)) => bytes.starts_with(&FOUNDING_POOL_VERSION.to_le_bytes()),
            (42, Some(bytes)) => {
                bytes.get(FIRST_FORMAT_VERSION..FIRST_FORMAT_VERSION + 2)
                    == Some(&FOUNDING_FORMAT_VERSION.to_le_bytes())
            }
            _ => return true,
        };
        founding == (protocol == DataProtocol::Founding)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.bytes
    }

    pub(crate) fn admit(&self, channel: &Channel) -> Result<(), Error> {
        channel.admit(&self.inv, self.inline)
    }

    pub(crate) fn read(reader: &mut Reader<'_>, channel: Option<&Channel>) -> Result<Self, Error> {
        let before = reader.remaining_bytes();
        let (inv, inline) = read_gossip(reader, channel)?;
        let size = before.len() - reader.remaining();
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size)
            .map_err(|_| Error::AllocationFailed)?;
        bytes.extend_from_slice(&before[..size]);
        Ok(Self { bytes, inv, inline })
    }
}

impl Encode for Payload {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.bytes);
    }
}

impl Decode for Payload {
    const MIN_ENCODED_LEN: usize = 2 + Inv::MIN_ENCODED_LEN + 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::read(reader, None)
    }
}

fn read_gossip(reader: &mut Reader<'_>, channel: Option<&Channel>) -> Result<(Inv, bool), Error> {
    version(reader, VERSION)?;
    let inv = Inv::decode(reader)?;
    let family = Family::for_kind(inv.kind).ok_or(Error::InvalidValue("gossip kind"))?;
    let inline = bool::decode(reader)?;
    if let Some(channel) = channel {
        channel.admit(&inv, inline)?;
    }
    if inline {
        let count = VarU64::decode(reader)?.0;
        if count != inv.length || count > family.threshold().unwrap_or(0) as u64 {
            return Err(Error::InvalidValue("inline length"));
        }
        let data = reader.take(count as usize)?;
        crate::inline::check(inv.kind, data)?;
        if gossip_id(inv.net, inv.kind, data)? != inv.id {
            return Err(Error::InvalidValue("inline ID"));
        }
    }
    Ok((inv, inline))
}

/// A Draw 3 inventory of either founding Pool policy passes transport and
/// the historical Safety profile: 112783 bytes under policy 2 and 73071
/// under policy 3. Other lengths stay refused.
#[cfg(test)]
#[test]
fn draw_inventory_takes_either_founding_draw_length() {
    let inv = |length: usize| Inv {
        net: Net {
            network: 1,
            fork: 0,
        },
        kind: 31,
        id: [1; 32],
        length: length as u64,
    };
    for length in [SAFETY_DRAW_BYTES, TEXT_DRAW_BYTES] {
        assert!(possible_length(31, length as u64));
        inv(length)
            .check_historical_length(WireProfile::Safety)
            .unwrap();
        assert!(
            inv(length)
                .check_historical_length(WireProfile::Prepared)
                .is_err()
        );
    }
    for length in [TEXT_DRAW_BYTES - 1, TEXT_DRAW_BYTES + 1, DRAW_BYTES] {
        assert!(
            inv(length)
                .check_historical_length(WireProfile::Safety)
                .is_err()
        );
    }
}
