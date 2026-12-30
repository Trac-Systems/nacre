//! Exact object codecs, registered by their local operation groups.

use std::{
    io::{self, Read},
    sync::LazyLock,
};

use nacre_codec::{Decode, Encode, Hash, HashContext, Hasher, List, ListProof, Reader, VarU64};
use nacre_edit::Limits;
use nacre_order::{
    BlockHeader, BlockVersion, HeaderEnvelope, OrderParameters,
    node::{At, HistoryKind, ReadPin, TrainingWire},
};
use nacre_rules::ParameterTable;
use nacre_store::{Manifest, Release};

use super::{branch, manifest::schema::Code};

pub(super) use super::codec::api_hasher;

pub(super) type Result<T> = std::result::Result<T, Code>;

/// Versions published by the interface inventory for policy 1. The codecs
/// select the version for each object from its authenticated origin.
pub(super) const REF_OWNER_VERSIONS: &[(&str, u8)] = &[
    ("Checkpoint", 2),
    ("SnapshotIndex", 2),
    ("BalanceProof", 2),
    ("TxProof", 3),
    ("ReceiptProof", 3),
    ("Ancestry", 7),
    ("ItemDispute", 3),
];

pub(super) trait History {
    fn release_at(&self, height: u64) -> Result<Release>;
    fn training_at(&self, start: u64) -> Result<TrainingWire>;
    /// The checked header of `at`, in the version its block ID commits to.
    /// A pin answers only for its own block, so a moved pin is stale.
    fn header_at(&self, at: At) -> Result<HeaderEnvelope>;
    /// The rules the checked replay used to frame the transactions of `at`.
    fn transaction_rules(&self, at: At) -> Result<&ParameterTable>;
    /// A retained header can authenticate public evidence outside selection.
    fn retained_item_header(&self, _id: Hash) -> Option<&HeaderEnvelope> {
        None
    }
    /// Height of the checked block with this ID on the pinned branch.
    fn block_height(&self, id: Hash) -> Result<Option<u64>>;
}

impl<D> History for ReadPin<'_, D> {
    fn release_at(&self, height: u64) -> Result<Release> {
        self.ancestor_release(height)
            .map_err(|error| branch::read_code(&error))
    }

    fn training_at(&self, start: u64) -> Result<TrainingWire> {
        self.training_wire(start)
            .map_err(|error| branch::read_code(&error))
    }

    fn header_at(&self, at: At) -> Result<HeaderEnvelope> {
        if at != self.at() {
            return Err(Code::WrongBranch);
        }
        checked_envelope(self.header().ok_or(Code::NotFound)?, at.block_id)
    }

    fn transaction_rules(&self, at: At) -> Result<&ParameterTable> {
        if at != self.at() {
            return Err(Code::WrongBranch);
        }
        self.transaction_parameters()
            .map_err(|error| branch::read_code(&error))
    }

    fn retained_item_header(&self, id: Hash) -> Option<&HeaderEnvelope> {
        ReadPin::retained_item_header(self, id)
    }

    fn block_height(&self, id: Hash) -> Result<Option<u64>> {
        Ok(self
            .history_matches(id)
            .iter()
            .find(|found| found.kind == HistoryKind::Block)
            .map(|found| found.height))
    }
}

/// A checked block stores common fields. Its ID selects the one version
/// whose encoding replay accepted, so no payload byte chooses the format.
pub(super) fn checked_envelope(header: &BlockHeader, id: Hash) -> Result<HeaderEnvelope> {
    [
        BlockVersion::Prepared,
        BlockVersion::Active,
        BlockVersion::Founding,
    ]
    .into_iter()
    .map(|version| HeaderEnvelope::new(version, header.clone()))
    .find(|envelope| envelope.id() == id)
    .ok_or(Code::Unverified)
}

/// Type ceilings for active header framing, matching the v6 decoder's
/// 65536-transaction bound. The checked block ID, not these values,
/// authenticates the header and its version.
static HEADER_FRAMING: LazyLock<OrderParameters> = LazyLock::new(|| {
    OrderParameters::default()
        .with_values(&[(6, "BlockTx", 65_536)])
        .expect("BlockTx ceiling is in range")
});

/// Frame one complete header in either version. v6 keeps the historical
/// decoder. v7 has no fixed row divisor, so only the checked block ID and
/// its history decide whether this version and shape were accepted.
pub(super) fn decode_header(raw: &[u8]) -> Result<HeaderEnvelope> {
    match raw {
        [6, 0, ..] => BlockHeader::decode_exact(raw)
            .map(|header| HeaderEnvelope::new(BlockVersion::Prepared, header))
            .map_err(wire_error),
        [7, 0, ..] => HeaderEnvelope::decode_bounded(raw, &HEADER_FRAMING).map_err(wire_error),
        // BlockHeader 8 under its own type ceilings.
        [8, 0, ..] => {
            BlockHeader::decode_founding(raw, BlockHeader::MAX_ENCODED_LEN as u64, 65_536)
                .map(|header| HeaderEnvelope::new(BlockVersion::Founding, header))
                .map_err(wire_error)
        }
        _ => Err(Code::InvalidArgument),
    }
}

/// Encoded length of the header at the start of `rest`, from its fixed
/// prefix and option tag, before decoding any field.
pub(super) fn header_len(rest: &[u8]) -> Result<usize> {
    const PREFIX: usize = nacre_order::HEADER_PREFIX_BYTES;
    match rest.get(PREFIX) {
        Some(0) => Ok(BlockHeader::MIN_ENCODED_LEN),
        Some(1) => Ok(BlockHeader::MAX_ENCODED_LEN),
        _ => Err(Code::InvalidArgument),
    }
}

/// The exam policy selected by authenticated rules or a checked header
/// (00:7-17, 13:52-61). Policy 1 objects use the active formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Profile {
    Prepared,
    Active,
    /// The founding safety profile (Pool policy 2): only the exact 193-row
    /// founding table and BlockHeader 8. It never changes to another.
    Founding,
}

impl Profile {
    /// Legacy tables carry no OutcomeEnabled row and stay on policy 0.
    pub(super) fn of_rules(table: &ParameterTable) -> Result<Self> {
        match (table.value(6, "Version"), table.value(5, "OutcomeEnabled")) {
            (Some(6), None | Some(0)) => Ok(Self::Prepared),
            (Some(7), Some(1)) => Ok(Self::Active),
            (Some(8), Some(0)) if table.is_founding() => Ok(Self::Founding),
            _ => Err(Code::Unverified),
        }
    }

    pub(super) fn of_block(version: BlockVersion) -> Self {
        match version {
            BlockVersion::Prepared => Self::Prepared,
            BlockVersion::Active => Self::Active,
            BlockVersion::Founding => Self::Founding,
        }
    }
}

/// Owner inputs come from a checked read and, where required, its model store.
pub(super) struct Context<'a> {
    pub(super) at: At,
    pub(super) genesis: Hash,
    pub(super) parameters: &'a ParameterTable,
    pub(super) edit_limits: Limits,
    pub(super) history: &'a dyn History,
    pub(super) manifest: Option<&'a Manifest>,
    pub(super) local_export: bool,
}

impl Context<'_> {
    pub(super) fn from_pin<'a, D>(
        pin: &'a ReadPin<'_, D>,
        manifest: Option<&'a Manifest>,
    ) -> Context<'a> {
        Context {
            at: pin.at(),
            genesis: pin.genesis().hash(),
            parameters: pin.parameters(),
            edit_limits: pin.edit_limits(),
            history: pin,
            manifest,
            local_export: false,
        }
    }

    fn release(&self, release: Release) -> Result<()> {
        self.on_branch(
            (release.network.id(), release.fork),
            release.point.height,
            release.block_id,
        )?;
        require(self.history.release_at(release.point.height)? == release)
    }

    fn on_branch(&self, net: (u32, u32), height: u64, block: Hash) -> Result<()> {
        if height > self.at.height {
            return Err(Code::WrongBranch);
        }
        let release = self.history.release_at(height)?;
        if (release.network.id(), release.fork, release.block_id) != (net.0, net.1, block) {
            return Err(Code::WrongBranch);
        }
        Ok(())
    }

    fn domain(&self, net: (u32, u32)) -> Result<()> {
        if net != (self.at.network, self.at.fork) {
            return Err(Code::WrongBranch);
        }
        Ok(())
    }

    pub(super) fn object_limit(&self) -> u64 {
        u64::try_from(
            self.parameters
                .value(6, "ObjectLimit")
                .expect("checked table"),
        )
        .unwrap_or(u64::MAX)
    }

    fn authority(&self) -> Result<nacre_ledger::AuthorityPolicy> {
        nacre_ledger::AuthorityPolicy::from_table(self.parameters).map_err(wire_error)
    }

    /// The rules for children of At. Policy never returns to 0, so this
    /// bounds every format an object reachable from this pin can use.
    fn reachable_profile(&self) -> Result<Profile> {
        Profile::of_rules(self.parameters)
    }

    /// The checked block At with its committed version.
    fn checked_block(&self) -> Result<HeaderEnvelope> {
        self.history.header_at(self.at)
    }

    /// Transaction limits and versions of the checked block At itself.
    fn block_authority(&self) -> Result<nacre_ledger::AuthorityPolicy> {
        nacre_ledger::AuthorityPolicy::from_table(self.history.transaction_rules(self.at)?)
            .map_err(wire_error)
    }
}

#[derive(Clone, Copy)]
enum Id {
    Owner(HashContext),
    Transport(u8),
    Api,
}

type Validate = fn(&Context<'_>, u64, &mut dyn Read) -> Result<()>;
type Identify = fn(&Context<'_>, u64, &mut dyn Read) -> Result<Hash>;
type CountPages = fn(u64, &mut dyn Read) -> Result<u64>;
type Limit = fn(&Context<'_>) -> u64;

enum Verification {
    HashBytes(Id, Validate),
    Pages(CountPages),
    OwnerDigest(Identify),
}

/// Untrusted endpoint locator. The owner verifies the complete object once
/// the import has opened that point of the checked publication.
pub(super) struct ImportEndpoint {
    prefix_bytes: Option<u64>,
    read: fn(u64, &mut dyn Read) -> Result<Hash>,
}

impl ImportEndpoint {
    pub(super) fn scan_bytes(&self, bytes: u64) -> u64 {
        self.prefix_bytes.unwrap_or(bytes)
    }

    pub(super) fn read(&self, bytes: u64, input: &mut dyn Read) -> Result<Hash> {
        let scan = self.scan_bytes(bytes);
        require(scan <= bytes)?;
        (self.read)(scan, &mut input.take(scan))
    }
}

pub(super) struct Codec {
    pub(super) name: &'static str,
    pub(super) endpoint: Option<ImportEndpoint>,
    limit: Limit,
    verification: Verification,
}

impl Codec {
    const fn new(name: &'static str, id: Id, limit: Limit, validate: Validate) -> Self {
        Self {
            name,
            limit,
            verification: Verification::HashBytes(id, validate),
            endpoint: None,
        }
    }

    const fn with_endpoint(mut self, endpoint: ImportEndpoint) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    const fn pages(name: &'static str, count: CountPages) -> Self {
        Self {
            name,
            limit: cap::<{ u64::MAX }>,
            verification: Verification::Pages(count),
            endpoint: None,
        }
    }

    /// The network kind whose transport hash names this object.
    #[cfg(test)]
    pub(super) fn transport_kind(&self) -> Option<u8> {
        match self.verification {
            Verification::HashBytes(Id::Transport(kind), _) => Some(kind),
            _ => None,
        }
    }

    pub(super) fn is_paged(&self) -> bool {
        matches!(self.verification, Verification::Pages(_))
    }

    const fn owner_digest(name: &'static str, limit: Limit, identify: Identify) -> Self {
        Self {
            name,
            limit,
            verification: Verification::OwnerDigest(identify),
            endpoint: None,
        }
    }

    pub(super) fn check_length(&self, context: &Context<'_>, bytes: u64) -> Result<()> {
        if bytes > (self.limit)(context) {
            return Err(Code::TooLarge);
        }
        Ok(())
    }

    pub(super) fn verify(
        &self,
        context: &Context<'_>,
        bytes: u64,
        input: &mut dyn Read,
    ) -> Result<Hash> {
        self.verify_count(context, bytes, input).map(|(id, _)| id)
    }

    pub(super) fn verify_count(
        &self,
        context: &Context<'_>,
        bytes: u64,
        input: &mut dyn Read,
    ) -> Result<(Hash, Option<u64>)> {
        self.check_length(context, bytes)?;
        let mut bounded = (&mut *input).take(bytes);
        let (id, parts) = match self.verification {
            Verification::OwnerDigest(identify) => (identify(context, bytes, &mut bounded)?, None),
            Verification::Pages(count) => {
                let mut hash = api_hasher(self.name);
                let mut reader = HashReader {
                    input: &mut bounded,
                    hash: &mut hash,
                };
                let parts = count(bytes, &mut reader)?;
                (hash.finalize(), Some(parts))
            }
            Verification::HashBytes(id, validate) => {
                let mut hash = match id {
                    Id::Owner(tag) => Hasher::new(tag),
                    Id::Transport(kind) => {
                        nacre_p2p::gossip::transport_hasher(kind).ok_or(Code::Internal)?
                    }
                    Id::Api => api_hasher(self.name),
                };
                let mut reader = HashReader {
                    input: &mut bounded,
                    hash: &mut hash,
                };
                validate(context, bytes, &mut reader)?;
                (hash.finalize(), None)
            }
        };
        require(bounded.limit() == 0)?;
        let mut extra = [0];
        require(read_retry(input, &mut extra)? == 0)?;
        Ok((id, parts))
    }
}

struct HashReader<'a, 'h, R: ?Sized> {
    input: &'a mut R,
    hash: &'h mut Hasher,
}

impl<R: Read + ?Sized> Read for HashReader<'_, '_, R> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(data)?;
        self.hash.update(&data[..n]);
        Ok(n)
    }
}

fn read_retry(input: &mut dyn Read, data: &mut [u8]) -> Result<usize> {
    loop {
        match input.read(data) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result.map_err(read_error),
        }
    }
}

fn cap<const MAX: u64>(_: &Context<'_>) -> u64 {
    MAX
}

fn read_error(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => Code::InvalidArgument,
        _ => Code::Unavailable,
    }
}

fn wire_error(error: nacre_codec::Error) -> Code {
    match error {
        nacre_codec::Error::LengthLimit { .. } | nacre_codec::Error::LengthOverflow => {
            Code::TooLarge
        }
        nacre_codec::Error::AllocationFailed => Code::Unavailable,
        // A VM action stays closed until spec 08 §9 enables it.
        nacre_codec::Error::InvalidValue("disabled contract action") => Code::Unsupported,
        _ => Code::InvalidArgument,
    }
}

fn require(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Code::InvalidArgument)
    }
}

fn version(reader: &mut Reader<'_>, expected: u16) -> Result<()> {
    require(u16::decode(reader).map_err(wire_error)? == expected)
}

fn read_bytes(bytes: u64, input: &mut dyn Read) -> Result<Vec<u8>> {
    let len = usize::try_from(bytes).map_err(|_| Code::TooLarge)?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(len).map_err(|_| Code::Unavailable)?;
    input.read_to_end(&mut raw).map_err(read_error)?;
    require(raw.len() == len)?;
    Ok(raw)
}

fn framed<T>(
    bytes: u64,
    input: &mut dyn Read,
    decode: impl FnOnce(&mut Reader<'_>) -> Result<T>,
) -> Result<T> {
    let raw = read_bytes(bytes, input)?;
    let mut reader = Reader::new(&raw);
    let value = decode(&mut reader)?;
    require(reader.remaining() == 0)?;
    Ok(value)
}

fn nbe<T: Decode>(_: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let raw = read_bytes(bytes, input)?;
    T::decode_exact(&raw).map_err(wire_error)?;
    Ok(())
}

/// F = 2^32 in 05 value domains.
const F: u64 = 1 << 32;
/// Token IDs in committed histories are below V (05:1491-1537).
const VOCABULARY: u64 = 154_880;
/// Stored Draw positions 0..1543 precede generated rows (05:1646-1663).
const STORED_POSITIONS: u64 = 1544;
/// The largest generated factor, so 128f IDs per history at most.
const MAX_FACTOR: u64 = 126;
/// 06 policy 1 ItemDispute 3 bulk envelope.
const ACTIVE_DISPUTE_BYTES: u64 = 131_168;
/// 08 §6.5 compact Filing envelope.
const FILING_BYTES: usize = nacre_ledger::CompactFiling::MAX_BYTES;

/// A framed ItemDispute 3 bound to its checked active target.
pub(super) struct ActiveDispute<'a> {
    pub(super) block: Hash,
    pub(super) comparison: u64,
    pub(super) position: u64,
    pub(super) kind: u8,
    pub(super) item: &'a [u8],
    pub(super) path: ListProof,
    pub(super) path_wire: &'a [u8],
}

/// `ItemDispute = 3:u16, block:Hash, item:ItemResult, path:ListProof` with
/// ItemResult 3 rows (05:1646-1663,1989-2015). Without the target's Plan
/// only the generated factor ceiling, row shapes, value domains, the
/// stored/generated partition and the authenticated count are decidable.
fn active_dispute<'a>(reader: &mut Reader<'a>, target: &BlockHeader) -> Result<ActiveDispute<'a>> {
    let start = reader.remaining();
    version(reader, 3)?;
    let block = Hash::decode(reader).map_err(wire_error)?;
    let item_start = reader.remaining_bytes();
    let comparison = u64::decode(reader).map_err(wire_error)?;
    let position = u64::decode(reader).map_err(wire_error)?;
    let kind = u8::decode(reader).map_err(wire_error)?;
    reader.take(4).map_err(wire_error)?; // ordinal
    for _ in 0..2 {
        score_row(reader, kind)?;
    }
    let ids = match kind {
        0..=16 => 0,
        17..=24 => 64,
        25 => 128 * MAX_FACTOR,
        _ => return Err(Code::InvalidArgument),
    };
    if ids > 0 {
        for _ in 0..2 {
            history_ids(reader, ids)?;
        }
    }
    let item = &item_start[..item_start.len() - reader.remaining()];
    require((kind == 25) == (position >= STORED_POSITIONS))?;
    let path_start = reader.remaining_bytes();
    let path = ListProof::decode(reader).map_err(wire_error)?;
    let path_wire = &path_start[..path_start.len() - reader.remaining()];
    // index = R x (comparison + m - 1) + position against the checked count.
    require(
        path.count() == target.item_count
            && position < target.item_count
            && path.index() >= position,
    )?;
    if (start - reader.remaining()) as u64 > ACTIVE_DISPUTE_BYTES {
        return Err(Code::TooLarge);
    }
    Ok(ActiveDispute {
        block,
        comparison,
        position,
        kind,
        item,
        path,
        path_wire,
    })
}

/// `ScoreRow = value:u64, checks:list<u64,4>` with the kind's exact checks.
fn score_row(reader: &mut Reader<'_>, kind: u8) -> Result<()> {
    let value = u64::decode(reader).map_err(wire_error)?;
    let checks = List::<u64, 4>::decode(reader).map_err(wire_error)?;
    let bit = |value: &u64| *value == 0 || *value == F;
    let valid = match (kind, checks.as_slice()) {
        (0..=6, []) => value <= 128 * 525 * F,
        (9, [root]) => value <= F && *root <= F,
        (15, [forced]) => value <= F && bit(forced),
        (16, [coverage, accuracy]) => value <= F && bit(coverage) && bit(accuracy),
        (7 | 8 | 10..=14, []) => value <= F,
        (17..=25, []) => bit(&value),
        _ => false,
    };
    require(valid)
}

/// One counted u32 ID list with 1..=max IDs below V. The count is checked
/// against the remaining bytes before any ID is read.
fn history_ids(reader: &mut Reader<'_>, max: u64) -> Result<()> {
    let count = VarU64::decode(reader).map_err(wire_error)?.0;
    require((1..=max).contains(&count))?;
    let bytes = usize::try_from(count * 4).map_err(|_| Code::TooLarge)?;
    let ids = reader.take(bytes).map_err(wire_error)?;
    let (ids, _) = ids.as_chunks::<4>();
    require(
        ids.iter()
            .all(|id| u64::from(u32::from_le_bytes(*id)) < VOCABULARY),
    )
}

/// The compact action derived from a public proof. Nothing is signed.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "chain/dispute review joins after the policy-1 release gate"
    )
)]
pub(super) struct CompactDraft {
    pub(super) action: Vec<u8>,
    pub(super) result: Hash,
    pub(super) proof_bytes: u64,
    pub(super) comparison: u64,
    pub(super) position: u64,
    pub(super) index: u64,
    pub(super) count: u64,
}

/// Policy 1 chain/dispute dry run (13:472-480, 08 §6.5): verify the full
/// public ItemDispute 3 at its pinned target, then derive
/// `Filing = 1:u16, block, result, path`. The caller supplies the checked
/// draw and endpoint manifest IDs. Membership of the recomputed result ID
/// in the checked item_root authenticates them together with the row.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "chain/dispute review joins after the policy-1 release gate"
    )
)]
pub(super) fn compact_filing(
    context: &Context<'_>,
    proof: &[u8],
    draw: Hash,
    before: Hash,
    after: Hash,
) -> Result<CompactDraft> {
    let block = context.checked_block()?;
    if Profile::of_block(block.version()) != Profile::Active {
        // Policy 0 filings embed the legacy dispute instead.
        return Err(Code::Unsupported);
    }
    let proof_bytes = proof.len() as u64;
    codec("ItemDispute")?.verify(context, proof_bytes, &mut &*proof)?;
    let header = block.fields();
    let dispute = active_dispute(&mut Reader::new(proof), header)?;
    let mut preimage = Vec::with_capacity(98 + dispute.item.len());
    3u16.encode(&mut preimage);
    draw.encode(&mut preimage);
    before.encode(&mut preimage);
    after.encode(&mut preimage);
    preimage.extend_from_slice(dispute.item);
    let result = nacre_codec::h(HashContext::ExamResult, &preimage);
    let (index, count) = (dispute.path.index(), dispute.path.count());
    require(dispute.path.verify(
        &result,
        &header.item_root,
        index,
        header.item_count,
        u64::MAX,
    ))?;
    let mut action = Vec::with_capacity(66 + dispute.path_wire.len());
    1u16.encode(&mut action);
    dispute.block.encode(&mut action);
    result.encode(&mut action);
    action.extend_from_slice(dispute.path_wire);
    if action.len() > FILING_BYTES {
        return Err(Code::TooLarge);
    }
    let filing = nacre_ledger::CompactFiling::decode_exact(&action).map_err(wire_error)?;
    require(
        filing.block == dispute.block
            && filing.result == result
            && filing.path == dispute.path_wire,
    )?;
    Ok(CompactDraft {
        action,
        result,
        proof_bytes,
        comparison: dispute.comparison,
        position: dispute.position,
        index,
        count,
    })
}

include!(concat!(env!("OUT_DIR"), "/local_codecs.rs"));
register_codecs!();

const _: () = check_unique_codecs(GROUPS);

const fn check_unique_codecs(groups: &[&[Codec]]) {
    let mut group = 0;
    while group < groups.len() {
        let mut index = 0;
        while index < groups[group].len() {
            let name = groups[group][index].name;
            let mut other = 0;
            while other <= group {
                let mut earlier = 0;
                let end = if other == group {
                    index
                } else {
                    groups[other].len()
                };
                while earlier < end {
                    assert!(
                        !super::registry::same_name(name, groups[other][earlier].name),
                        "duplicate local object codec"
                    );
                    earlier += 1;
                }
                other += 1;
            }
            index += 1;
        }
        group += 1;
    }
}

pub(super) fn codec(name: &str) -> Result<&'static Codec> {
    GROUPS
        .iter()
        .flat_map(|group| group.iter())
        .find(|codec| codec.name == name)
        .ok_or(Code::InvalidArgument)
}

#[cfg(test)]
#[test]
fn codec_inventory_matches_interface_types() {
    use std::collections::BTreeSet;

    use super::manifest::{OPERATIONS, schema::SCHEMAS};

    fn references(schema: &str) -> impl Iterator<Item = String> {
        schema.split("Ref<").skip(1).map(|reference| {
            let (name, _) = reference.split_once('>').expect("closed Ref type");
            name.to_owned()
        })
    }

    let mut required = BTreeSet::from([
        "Chunk".to_owned(),
        "ExportFile".to_owned(),
        "ChatPrompt".to_owned(),
    ]);
    for &(_, shape) in SCHEMAS {
        required.extend(references(shape));
    }
    for operation in OPERATIONS {
        for field in operation.fields() {
            required.extend(references(field.schema));
        }
        let (output, result) = operation.output.schemas();
        required.extend(references(&output));
        if let Some(result) = result {
            required.extend(references(&result));
            required.insert(result.into_owned());
        }
    }
    let registered: BTreeSet<_> = GROUPS
        .iter()
        .flat_map(|group| group.iter().map(|codec| codec.name.to_owned()))
        .collect();
    assert_eq!(registered, required);
}

/// The founding owner profile takes only the exact founding table and
/// BlockHeader 8; earlier tables keep their profiles.
#[cfg(test)]
#[test]
fn founding_profile_takes_only_the_founding_table() {
    use nacre_rules::SafetyMoney;

    let founding = ParameterTable::founding(SafetyMoney::default()).unwrap();
    assert_eq!(Profile::of_rules(&founding), Ok(Profile::Founding));
    let tiny = ParameterTable::founding_tiny(SafetyMoney::default()).unwrap();
    assert_eq!(Profile::of_rules(&tiny), Ok(Profile::Founding));
    assert_eq!(
        Profile::of_rules(&ParameterTable::private_tiny()),
        Ok(Profile::Prepared)
    );
    assert_eq!(
        Profile::of_rules(&ParameterTable::active()),
        Ok(Profile::Active)
    );
    assert_eq!(Profile::of_block(BlockVersion::Founding), Profile::Founding);

    // A founding header frames under its own decoder only.
    let header = BlockHeader {
        network: 4,
        fork: 0,
        genesis: [1; 32],
        height: 1,
        parent: [1; 32],
        time_ms: 1,
        work: 1,
        producer: [2; 32],
        rules: [3; 32],
        parameters: founding.hash(),
        pool: [4; 32],
        guards: [5; 32],
        model: [6; 32],
        state: [7; 32],
        tx_count: 0,
        tx_root: nacre_codec::merkle_empty(),
        witness_root: nacre_codec::merkle_empty(),
        receipt_root: nacre_codec::merkle_empty(),
        item_count: 0,
        item_root: nacre_codec::merkle_empty(),
        gain: 0,
        last_target: 1,
        improvements: 0,
        body_id: [8; 32],
        package_bytes: 9,
        part_root: [9; 32],
        bond: 0,
        score_auth: None,
        nonce: 0,
    };
    let raw = header.founding_bytes();
    let envelope = decode_header(&raw).unwrap();
    assert_eq!(envelope.version(), BlockVersion::Founding);
    assert_eq!(envelope.id(), header.founding_id());
    let checked = checked_envelope(&header, header.founding_id()).unwrap();
    assert_eq!(checked.version(), BlockVersion::Founding);
    let mut wrong = raw.clone();
    wrong[0] = 9;
    assert_eq!(decode_header(&wrong).err(), Some(Code::InvalidArgument));
}

#[cfg(test)]
#[test]
#[should_panic(expected = "duplicate local object codec")]
fn codec_registry_rejects_duplicate_names() {
    check_unique_codecs(&[GROUPS[0], GROUPS[0]]);
}

#[cfg(test)]
#[path = "../../../nacre-order/src/node/tests/suite/interface_owners.rs"]
mod interface_owners;
