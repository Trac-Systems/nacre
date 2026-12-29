//! Canonical work headers and local checkpoints (06).

use nacre_codec::{BoundedBytes, Decode, Encode, Error, Hash, HashContext, Reader, h, hash_object};

use crate::{ComparisonShape, OrderParameters, require_version};

/// Raw grant ID followed by the fixed tag-0 Hybrid witness.
pub type ScoreAuthority = BoundedBytes<131_072>;

// The remaining users are v6 body, producer, scoring and storage paths.
pub(crate) use crate::shape::STORED_ROWS as ROWS_PER_COMPARISON;
pub const HEADER_PREFIX_BYTES: usize = 574;
const MINING_PROOF_BYTES: usize = 32 + 3374;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum BlockVersion {
    Prepared = 6,
    Active = 7,
    /// BlockHeader 8 and BlockBody 8 of the founding safety profile.
    Founding = 8,
}

use crate::parameters::profile::HistoricalProfile;

impl BlockVersion {
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, Error> {
        match u16::decode(reader)? {
            6 => Ok(Self::Prepared),
            7 => Ok(Self::Active),
            8 => Ok(Self::Founding),
            actual => Err(Error::UnsupportedVersion {
                expected: 6,
                actual,
            }),
        }
    }

    pub(crate) fn for_parameters(table: &OrderParameters) -> Self {
        if table.is_founding() {
            return Self::Founding;
        }
        match table.historical_profile() {
            Some(HistoricalProfile::Active) => Self::Active,
            Some(HistoricalProfile::Legacy | HistoricalProfile::Prepared) | None => Self::Prepared,
        }
    }

    /// The header version a settlement's terms select: BlockHeader 8 under
    /// the founding safety policy, 7 under policy 1 and 6 before.
    pub(crate) fn for_terms(terms: &nacre_ledger::SettlementParameters) -> Self {
        match terms.block_version() {
            8 => Self::Founding,
            7 => Self::Active,
            _ => Self::Prepared,
        }
    }

    pub(crate) fn check(self, actual: Self) -> Result<(), Error> {
        if actual != self {
            return Err(Error::UnsupportedVersion {
                expected: self as u16,
                actual: actual as u16,
            });
        }
        Ok(())
    }

    pub(crate) fn check_body_prefix(self, bytes: &[u8]) -> Result<(), Error> {
        require_version(&mut Reader::new(bytes), self as u16)
    }
}

/// A bounded common header with its original version. Framing alone carries no
/// authority to select rules, infer the comparison shape or credit work.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeaderEnvelope {
    version: BlockVersion,
    fields: BlockHeader,
}

impl HeaderEnvelope {
    pub fn new(version: BlockVersion, fields: BlockHeader) -> Self {
        Self { version, fields }
    }

    pub fn version(&self) -> BlockVersion {
        self.version
    }

    pub fn fields(&self) -> &BlockHeader {
        &self.fields
    }

    pub fn id(&self) -> Hash {
        match self.version {
            BlockVersion::Founding => self.fields.founding_id(),
            version => self.fields.id_for(version),
        }
    }

    /// Use the checked parent's key and the complete original versioned bytes.
    pub fn verify_work(&self, key: &Hash) -> Result<(), Error> {
        self.fields.verify_work_for(self.version, key)
    }

    /// Check the version of a body copy after authenticating its committed ID.
    pub fn check_body_prefix(&self, bytes: &[u8]) -> Result<(), Error> {
        self.version.check_body_prefix(bytes)
    }

    /// Parse only common framing under the caller's enclosing byte and Tx caps.
    pub fn decode_bounded(bytes: &[u8], table: &OrderParameters) -> Result<Self, Error> {
        let cap = table
            .get("HeaderBytes")
            .min(BlockHeader::MAX_ENCODED_LEN as u64);
        check_length(bytes.len() as u64, cap as usize)?;
        if !matches!(
            bytes.len(),
            BlockHeader::MIN_ENCODED_LEN | BlockHeader::MAX_ENCODED_LEN
        ) {
            return Err(Error::InvalidValue("block header length"));
        }
        let envelope = Self::read_exact(bytes)?;
        // BlockHeader 8 frames only under the founding table, which takes no
        // earlier version.
        if (envelope.version == BlockVersion::Founding) != table.is_founding() {
            return Err(Error::UnsupportedVersion {
                expected: BlockVersion::for_parameters(table) as u16,
                actual: envelope.version as u16,
            });
        }
        if envelope.version == BlockVersion::Founding {
            let header = BlockHeader::decode_founding(bytes, cap, table.get("BlockTx"))?;
            // The table's founding Pool policy fixes the width exactly.
            if !header.item_count.is_multiple_of(table.safety_rows()) {
                return Err(Error::InvalidValue("block header counts"));
            }
            header.validate_common(table, true)?;
            return Ok(Self::new(BlockVersion::Founding, header));
        }
        envelope.fields.validate_common(table, true)?;
        Ok(envelope)
    }

    /// Decode from locally bounded storage before historical rules are selected.
    pub fn decode_framed(bytes: &[u8]) -> Result<Self, Error> {
        let envelope = Self::read_exact(bytes)?;
        match envelope.version {
            BlockVersion::Prepared => check_prepared_framing(envelope.fields.item_count)?,
            BlockVersion::Founding => {
                BlockHeader::decode_founding(bytes, BlockHeader::MAX_ENCODED_LEN as u64, 65_536)?;
            }
            BlockVersion::Active => {}
        }
        envelope.fields.check_counts(65_536)?;
        Ok(envelope)
    }

    fn read_exact(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        let envelope = Self::read(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(envelope)
    }

    /// Decode one embedded header. Its enclosing verifier selects historical rules.
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let version = BlockVersion::read(reader)?;
        Ok(Self::new(version, BlockHeader::read_fields(reader)?))
    }
}

impl Encode for HeaderEnvelope {
    fn encode(&self, out: &mut Vec<u8>) {
        self.fields.encode_for(self.version, out);
    }
}

/// Common header fields. The historical Encode and Decode APIs use v6.
/// Use HeaderEnvelope to retain the selected version on a mixed history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockHeader {
    pub network: u32,
    pub fork: u32,
    pub genesis: Hash,
    pub height: u64,
    pub parent: Hash,
    pub time_ms: u64,
    pub work: u64,
    pub producer: Hash,
    pub rules: Hash,
    pub parameters: Hash,
    pub pool: Hash,
    pub guards: Hash,
    pub model: Hash,
    pub state: Hash,
    pub tx_count: u32,
    pub tx_root: Hash,
    pub witness_root: Hash,
    pub receipt_root: Hash,
    pub item_count: u64,
    pub item_root: Hash,
    pub gain: u64,
    pub last_target: u64,
    pub improvements: u64,
    pub body_id: Hash,
    pub package_bytes: u64,
    pub part_root: Hash,
    pub bond: u128,
    pub score_auth: Option<ScoreAuthority>,
    pub nonce: u128,
}

impl BlockHeader {
    pub fn id(&self) -> Hash {
        hash_object(HashContext::BlockHeader, self)
    }

    /// Verify this complete header using the key from its checked parent branch.
    pub fn verify_work(&self, key: &Hash) -> Result<(), Error> {
        self.verify_work_for(BlockVersion::Prepared, key)
    }

    pub(crate) fn verify_work_for(&self, version: BlockVersion, key: &Hash) -> Result<(), Error> {
        if self.height == 0 {
            return Err(Error::InvalidValue("genesis has no header work"));
        }
        let mut bytes = Vec::with_capacity(self.encoded_len());
        self.encode_for(version, &mut bytes);
        crate::verify_work_bytes(key, &bytes, self.work)
    }

    pub(crate) fn id_for(&self, version: BlockVersion) -> Hash {
        if version == BlockVersion::Founding {
            return self.founding_id();
        }
        let mut bytes = Vec::with_capacity(self.encoded_len());
        self.encode_for(version, &mut bytes);
        h(HashContext::BlockHeader, &bytes)
    }
    /// Check only the commitment. The caller must still validate the body
    /// and all its dependencies before giving this block any weight.
    pub fn verify_body_id(&self, bytes: &[u8]) -> Result<(), Error> {
        if h(HashContext::BlockBody, bytes) != self.body_id {
            return Err(Error::InvalidValue("block body ID"));
        }
        Ok(())
    }

    pub fn encoded_len(&self) -> usize {
        Self::MIN_ENCODED_LEN
            + self
                .score_auth
                .as_ref()
                .map_or(0, |proof| proof.as_slice().len())
    }

    /// Network decoding applies both enclosing limits before copying bytes.
    pub fn decode_with(bytes: &[u8], table: &OrderParameters) -> Result<Self, Error> {
        Self::decode_checked(bytes, table, true)
    }

    /// Read one header in a bounded enclosing object and apply active limits.
    pub fn read_with(reader: &mut Reader<'_>, table: &OrderParameters) -> Result<Self, Error> {
        let header = Self::read(reader)?;
        header.validate(table)?;
        Ok(header)
    }

    /// 08 §6.5 filing target: the same framing and limits, but receipts are
    /// not a sibling predicate, so a zero-transaction receipt root is not checked.
    pub fn decode_filing(bytes: &[u8], table: &OrderParameters) -> Result<Self, Error> {
        Self::decode_checked(bytes, table, false)
    }

    fn decode_checked(
        bytes: &[u8],
        table: &OrderParameters,
        receipts: bool,
    ) -> Result<Self, Error> {
        check_length(bytes.len() as u64, table.get("HeaderBytes") as usize)?;
        let mut reader = Reader::new(bytes);
        let header = Self::read(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        header.validate_with(table, receipts)?;
        Ok(header)
    }

    pub(crate) fn validate(&self, table: &OrderParameters) -> Result<(), Error> {
        self.validate_with(table, true)
    }

    pub(crate) fn validate_with(
        &self,
        table: &OrderParameters,
        receipts: bool,
    ) -> Result<(), Error> {
        if table.is_founding() {
            // The founding Pool policy's width: 1552 or 1008 rows.
            if !self.item_count.is_multiple_of(table.safety_rows()) {
                return Err(Error::InvalidValue("block header counts"));
            }
        } else {
            check_prepared_count(self.item_count)?;
        }
        self.validate_common(table, receipts)
    }

    pub(crate) fn validate_common(
        &self,
        table: &OrderParameters,
        receipts: bool,
    ) -> Result<(), Error> {
        check_length(self.encoded_len() as u64, table.get("HeaderBytes") as usize)?;
        self.check_counts(table.get("BlockTx"))?;
        let empty = h(HashContext::MerkleEmpty, &[]);
        let receipt = if receipts { self.receipt_root } else { empty };
        if (self.item_count == 0 && self.item_root != empty)
            || (self.tx_count == 0 && [self.tx_root, self.witness_root, receipt] != [empty; 3])
        {
            return Err(Error::InvalidValue("empty block roots"));
        }
        Ok(())
    }

    fn check_counts(&self, transactions: u64) -> Result<(), Error> {
        if u64::from(self.tx_count) > transactions || self.package_bytes == 0 {
            return Err(Error::InvalidValue("block header counts"));
        }
        match (self.item_count, self.bond, &self.score_auth) {
            (_, 0, None) => Ok(()),
            (1.., 1.., Some(proof))
                if proof.as_slice().len() == MINING_PROOF_BYTES && proof.as_slice()[32] == 0 =>
            {
                Ok(())
            }
            _ => Err(Error::InvalidValue("mining proof or bond")),
        }
    }

    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, Error> {
        require_version(reader, BlockVersion::Prepared as u16)?;
        Self::read_fields(reader)
    }

    fn read_fields(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let header = Self {
            network: u32::decode(reader)?,
            fork: u32::decode(reader)?,
            genesis: Hash::decode(reader)?,
            height: u64::decode(reader)?,
            parent: Hash::decode(reader)?,
            time_ms: u64::decode(reader)?,
            work: u64::decode(reader)?,
            producer: Hash::decode(reader)?,
            rules: Hash::decode(reader)?,
            parameters: Hash::decode(reader)?,
            pool: Hash::decode(reader)?,
            guards: Hash::decode(reader)?,
            model: Hash::decode(reader)?,
            state: Hash::decode(reader)?,
            tx_count: u32::decode(reader)?,
            tx_root: Hash::decode(reader)?,
            witness_root: Hash::decode(reader)?,
            receipt_root: Hash::decode(reader)?,
            item_count: u64::decode(reader)?,
            item_root: Hash::decode(reader)?,
            gain: u64::decode(reader)?,
            last_target: u64::decode(reader)?,
            improvements: u64::decode(reader)?,
            body_id: Hash::decode(reader)?,
            package_bytes: u64::decode(reader)?,
            part_root: Hash::decode(reader)?,
            bond: u128::decode(reader)?,
            score_auth: match u8::decode(reader)? {
                0 => None,
                1 => Some(ScoreAuthority::new(
                    reader.take(MINING_PROOF_BYTES)?.to_vec(),
                )?),
                tag => return Err(Error::InvalidOptionTag(tag)),
            },
            nonce: u128::decode(reader)?,
        };
        Ok(header)
    }
}

/// Framing before the rules are selected admits whole founding comparisons
/// of either founding width (1552 or 1008 rows); validation under the
/// selected rules requires the active Pool policy's width.
fn check_prepared_framing(count: u64) -> Result<(), Error> {
    if count.is_multiple_of(nacre_codec::exam::SAFETY_ROWS as u64)
        || count.is_multiple_of(nacre_codec::exam::TEXT_ROWS as u64)
    {
        Ok(())
    } else {
        check_prepared_count(count)
    }
}

fn check_prepared_count(count: u64) -> Result<(), Error> {
    ComparisonShape::prepared_comparisons(count)
        .map(|_| ())
        .map_err(|_| Error::InvalidValue("block header counts"))
}

fn check_length(length: u64, max: usize) -> Result<usize, Error> {
    if length > max as u64 {
        return Err(Error::LengthLimit { length, max });
    }
    Ok(length as usize)
}

impl Encode for BlockHeader {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_for(BlockVersion::Prepared, out);
    }
}

impl BlockHeader {
    fn encode_for(&self, version: BlockVersion, out: &mut Vec<u8>) {
        if version == BlockVersion::Founding {
            out.extend(self.founding_bytes());
            return;
        }
        self.encode_version(version as u16, out);
    }

    fn encode_version(&self, version: u16, out: &mut Vec<u8>) {
        version.encode(out);
        self.network.encode(out);
        self.fork.encode(out);
        self.genesis.encode(out);
        self.height.encode(out);
        self.parent.encode(out);
        self.time_ms.encode(out);
        self.work.encode(out);
        self.producer.encode(out);
        self.rules.encode(out);
        self.parameters.encode(out);
        self.pool.encode(out);
        self.guards.encode(out);
        self.model.encode(out);
        self.state.encode(out);
        self.tx_count.encode(out);
        self.tx_root.encode(out);
        self.witness_root.encode(out);
        self.receipt_root.encode(out);
        self.item_count.encode(out);
        self.item_root.encode(out);
        self.gain.encode(out);
        self.last_target.encode(out);
        self.improvements.encode(out);
        self.body_id.encode(out);
        self.package_bytes.encode(out);
        self.part_root.encode(out);
        self.bond.encode(out);
        self.score_auth.is_some().encode(out);
        if let Some(proof) = &self.score_auth {
            out.extend_from_slice(proof.as_slice());
        }
        self.nonce.encode(out);
    }
}

impl Decode for BlockHeader {
    const MIN_ENCODED_LEN: usize = HEADER_PREFIX_BYTES + 1 + 16;
    const MAX_ENCODED_LEN: usize = Self::MIN_ENCODED_LEN + MINING_PROOF_BYTES;

    /// Structural decoding against type ceilings. Use decode_with for active limits.
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let header = Self::read(reader)?;
        check_prepared_framing(header.item_count)?;
        header.check_counts(65_536)?;
        Ok(header)
    }
}

/// A checkpoint commits the ordered (height, block ID) lookback, inclusive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub network: u32,
    pub fork: u32,
    pub genesis: Hash,
    pub height: u64,
    pub block_id: Hash,
    pub chainwork: u128,
    pub lookback_start: u64,
    pub lookback_root: Hash,
}

impl Encode for Checkpoint {
    fn encode(&self, out: &mut Vec<u8>) {
        2u16.encode(out);
        self.network.encode(out);
        self.fork.encode(out);
        self.genesis.encode(out);
        self.height.encode(out);
        self.block_id.encode(out);
        self.chainwork.encode(out);
        self.lookback_start.encode(out);
        self.lookback_root.encode(out);
    }
}

impl Decode for Checkpoint {
    const MIN_ENCODED_LEN: usize = 138;
    const MAX_ENCODED_LEN: usize = 138;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        require_version(reader, 2)?;
        let checkpoint = Self {
            network: u32::decode(reader)?,
            fork: u32::decode(reader)?,
            genesis: Hash::decode(reader)?,
            height: u64::decode(reader)?,
            block_id: Hash::decode(reader)?,
            chainwork: u128::decode(reader)?,
            lookback_start: u64::decode(reader)?,
            lookback_root: Hash::decode(reader)?,
        };
        if checkpoint.lookback_start > checkpoint.height {
            return Err(Error::InvalidValue("checkpoint lookback"));
        }
        Ok(checkpoint)
    }
}

/// The founding safety block grammar: BlockHeader 8 and BlockBody 8.
pub mod founding {
    use nacre_codec::{
        Decode, Encode, Error, Hash, HashContext, List, Reader, VarU64, h, merkle_empty,
    };

    use super::{BlockHeader, MINING_PROOF_BYTES};
    use crate::{DelayProof, require_version};

    pub use crate::node::coverage::{PAGE_BYTES, Page};

    /// The record version of founding headers, bodies and training records.
    pub const VERSION: u16 = 8;
    /// ScoreRows and ItemResults per comparison under Pool policy 2.
    pub const ROWS: u64 = nacre_codec::exam::SAFETY_ROWS as u64;
    /// The comparison width of each founding Pool policy: 1552 rows under
    /// policy 2 and 1008 under policy 3.
    pub const WIDTHS: [u64; 2] = [ROWS, nacre_codec::exam::TEXT_ROWS as u64];

    /// Whether `count` is whole comparisons of one founding width, for
    /// framing before the rules select the Pool policy.
    pub fn whole_comparisons(count: u64) -> bool {
        WIDTHS.iter().any(|&rows| count.is_multiple_of(rows))
    }

    /// Whether `count` is exactly one comparison of a founding width.
    pub fn one_comparison(count: u64) -> bool {
        WIDTHS.contains(&count)
    }
    /// Fixed Reveal 8 core bytes before the counted author authority.
    pub const REVEAL_CORE_BYTES: usize = 230;
    pub const PART_BYTES: u64 = 1_048_576;
    /// The exact empty BlockBody 8.
    pub const EMPTY_BODY: [u8; 9] = [8, 0, 0, 0, 0, 0, 0, 0, 0];
    /// An empty BlockBody 8 with one coverage page.
    pub const PAGE_BODY_BYTES: usize = EMPTY_BODY.len() + PAGE_BYTES;

    impl BlockHeader {
        /// BlockHeader 8: the common fields with record version 8.
        pub fn founding_bytes(&self) -> Vec<u8> {
            let mut out = Vec::with_capacity(self.encoded_len());
            self.encode_version(VERSION, &mut out);
            out
        }

        /// `H("block-header", BlockHeader 8)`.
        pub fn founding_id(&self) -> Hash {
            h(HashContext::BlockHeader, &self.founding_bytes())
        }

        /// The 606-byte score-attest preimage: the first 574 header bytes
        /// through bond followed by the raw grant ID.
        pub fn founding_score_preimage(&self, grant: &Hash) -> Vec<u8> {
            let mut out = self.founding_bytes();
            out.truncate(super::HEADER_PREFIX_BYTES);
            out.extend_from_slice(grant);
            out
        }

        /// Decode a version-8 header. Other versions are rejected before use.
        /// Comparisons come in whole blocks of one founding width (1552 or
        /// 1008 rows; the rules bind the exact one), and no comparison
        /// implies zero items, an empty item root, zero bond and no proof.
        pub fn decode_founding(
            bytes: &[u8],
            header_bytes: u64,
            block_tx: u64,
        ) -> Result<Self, Error> {
            if bytes.len() as u64 > header_bytes {
                return Err(Error::LengthLimit {
                    length: bytes.len() as u64,
                    max: header_bytes as usize,
                });
            }
            let mut reader = Reader::new(bytes);
            require_version(&mut reader, VERSION)?;
            let header = Self::read_fields(&mut reader)?;
            if reader.remaining() != 0 {
                return Err(Error::TrailingBytes(reader.remaining()));
            }
            header.check_founding(block_tx)?;
            Ok(header)
        }

        fn check_founding(&self, block_tx: u64) -> Result<(), Error> {
            if !whole_comparisons(self.item_count) {
                return Err(Error::InvalidValue("block header counts"));
            }
            self.check_counts(block_tx)?;
            let empty = merkle_empty();
            if (self.item_count == 0 && self.item_root != empty)
                || (self.tx_count == 0
                    && [self.tx_root, self.witness_root, self.receipt_root] != [empty; 3])
            {
                return Err(Error::InvalidValue("empty block roots"));
            }
            debug_assert!(
                self.score_auth
                    .as_ref()
                    .is_none_or(|proof| proof.as_slice().len() == MINING_PROOF_BYTES)
            );
            Ok(())
        }
    }

    /// The trial coordinates shared by the founding training tuples.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct TrialTuple {
        pub network: u32,
        pub fork: u32,
        pub anchor: Hash,
        pub start: u64,
        pub trial: u64,
    }

    impl TrialTuple {
        fn prefix(&self, out: &mut Vec<u8>, start: bool) {
            VERSION.encode(out);
            self.network.encode(out);
            self.fork.encode(out);
            self.anchor.encode(out);
            if start {
                self.start.encode(out);
            }
            self.trial.encode(out);
        }
    }

    /// `commit-hide (8:u16,Net,anchor,start,trial,author,salt,payload)`.
    pub fn commit_hide(tuple: TrialTuple, author: &Hash, salt: &Hash, payload: &Hash) -> Hash {
        let mut wire = Vec::with_capacity(154);
        tuple.prefix(&mut wire, true);
        author.encode(&mut wire);
        salt.encode(&mut wire);
        payload.encode(&mut wire);
        h(HashContext::CommitHide, &wire)
    }

    /// `registration-order (8:u16,Net,anchor,trial,seed,core_id)` with
    /// `core_id = H("commit-core", core)`.
    pub fn registration_order(tuple: TrialTuple, seed: &Hash, core: &[u8]) -> Hash {
        let mut wire = Vec::with_capacity(114);
        tuple.prefix(&mut wire, false);
        seed.encode(&mut wire);
        h(HashContext::CommitCore, core).encode(&mut wire);
        h(HashContext::RegistrationOrder, &wire)
    }

    /// `training-delegate (8:u16,Net,anchor,start,trial,author,delegate:Key)`
    /// over the exact encoded delegate key.
    pub fn training_delegate(tuple: TrialTuple, author: &Hash, delegate_key: &[u8]) -> Hash {
        let mut wire = Vec::with_capacity(122 + delegate_key.len());
        tuple.prefix(&mut wire, true);
        author.encode(&mut wire);
        wire.extend_from_slice(delegate_key);
        h(HashContext::TrainingDelegation, &wire)
    }

    /// Delimits the list elements whose grammars belong to other owners:
    /// Commitment 8 and SignedTx 3. Each returns one complete element.
    pub trait Elements {
        fn registration<'a>(&self, reader: &mut Reader<'a>) -> Result<&'a [u8], Error>;
        fn transaction<'a>(&self, reader: &mut Reader<'a>) -> Result<&'a [u8], Error>;
    }

    /// `Reveal 8`: the fixed 230-byte core and its counted author authority.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct RevealFrame<'a> {
        pub raw: &'a [u8],
        pub commit: Hash,
        pub draw: Hash,
        pub payload: Hash,
        pub length: u64,
        pub signals: u32,
    }

    impl<'a> RevealFrame<'a> {
        fn read(reader: &mut Reader<'a>, authority_bytes: u64) -> Result<Self, Error> {
            let start = reader.remaining_bytes();
            let core = reader.take(REVEAL_CORE_BYTES)?;
            require_version(&mut Reader::new(core), VERSION)?;
            let authority = VarU64::decode(reader)?.0;
            if authority == 0 || authority > authority_bytes {
                return Err(Error::InvalidValue("reveal authority"));
            }
            reader.take(authority as usize)?;
            let raw = &start[..start.len() - reader.remaining()];
            let hash = |at: usize| -> Hash { core[at..at + 32].try_into().expect("hash field") };
            Ok(Self {
                raw,
                commit: hash(58),
                draw: hash(122),
                payload: hash(186),
                length: u64::from_le_bytes(core[218..226].try_into().expect("u64 field")),
                signals: u32::from_le_bytes(core[226..230].try_into().expect("u32 field")),
            })
        }
    }

    /// `Accepted = opening:Reveal, quality:i64, credit:u64, gain:u64, after:Hash`.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct AcceptedFrame<'a> {
        pub opening: RevealFrame<'a>,
        pub quality: i64,
        pub credit: u64,
        pub gain: u64,
        pub after: Hash,
    }

    /// `Improvement`, shared by the ordinary and standalone repair modes.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct ImprovementFrame<'a> {
        pub anchor: Hash,
        pub start: u64,
        pub trial: u64,
        pub draw_height: u64,
        pub draw_block: Hash,
        pub seed: Hash,
        pub view: Hash,
        pub draw: Hash,
        pub delay: DelayProof,
        pub registration_root: Hash,
        pub edits: Vec<AcceptedFrame<'a>>,
    }

    impl<'a> ImprovementFrame<'a> {
        fn read(reader: &mut Reader<'a>, limits: &BodyLimits) -> Result<Self, Error> {
            let anchor = Hash::decode(reader)?;
            let start = u64::decode(reader)?;
            let trial = u64::decode(reader)?;
            let draw_height = u64::decode(reader)?;
            let draw_block = Hash::decode(reader)?;
            let seed = Hash::decode(reader)?;
            let view = Hash::decode(reader)?;
            let draw = Hash::decode(reader)?;
            let delay = DelayProof::decode_count(reader, Some(limits.segments))?;
            let registration_root = Hash::decode(reader)?;
            let count = VarU64::decode(reader)?.0;
            if count == 0 || count > limits.winners {
                return Err(Error::InvalidValue("accepted edit count"));
            }
            let mut edits = Vec::new();
            for _ in 0..count {
                edits.push(AcceptedFrame {
                    opening: RevealFrame::read(reader, limits.authority_bytes)?,
                    quality: i64::decode(reader)?,
                    credit: u64::decode(reader)?,
                    gain: u64::decode(reader)?,
                    after: Hash::decode(reader)?,
                });
            }
            Ok(Self {
                anchor,
                start,
                trial,
                draw_height,
                draw_block,
                seed,
                view,
                draw,
                delay,
                registration_root,
                edits,
            })
        }
    }

    /// `ScoreRow = value:u64, checks:list<u64,4>`.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct ScoreRow {
        pub value: u64,
        pub checks: List<u64, 4>,
    }

    /// One ItemResult with both complete histories for kinds 17..24 and 26.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct ItemFrame {
        pub comparison: u64,
        pub position: u64,
        pub kind: u8,
        pub ordinal: u32,
        pub baseline: ScoreRow,
        pub child: ScoreRow,
        pub histories: Option<[List<u32, 64>; 2]>,
    }

    fn histories(kind: u8) -> bool {
        (17..=24).contains(&kind) || kind == 26
    }

    impl Encode for ItemFrame {
        fn encode(&self, out: &mut Vec<u8>) {
            self.comparison.encode(out);
            self.position.encode(out);
            self.kind.encode(out);
            self.ordinal.encode(out);
            for row in [&self.baseline, &self.child] {
                row.value.encode(out);
                row.checks.encode(out);
            }
            if let Some([before, after]) = &self.histories {
                before.encode(out);
                after.encode(out);
            }
        }
    }

    impl Decode for ItemFrame {
        const MIN_ENCODED_LEN: usize = 8 + 8 + 1 + 4 + 2 * 9;

        fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
            let comparison = u64::decode(reader)?;
            let position = u64::decode(reader)?;
            let kind = u8::decode(reader)?;
            if kind > 26 || kind == 25 {
                return Err(Error::InvalidValue("item kind"));
            }
            let ordinal = u32::decode(reader)?;
            let mut row = || -> Result<ScoreRow, Error> {
                Ok(ScoreRow {
                    value: u64::decode(reader)?,
                    checks: List::decode(reader)?,
                })
            };
            let baseline = row()?;
            let child = row()?;
            let histories = if histories(kind) {
                let lists = [List::decode(reader)?, List::decode(reader)?];
                if lists
                    .iter()
                    .any(|ids: &List<u32, 64>| ids.as_slice().is_empty())
                {
                    return Err(Error::InvalidValue("generated history length"));
                }
                Some(lists)
            } else {
                None
            };
            Ok(Self {
                comparison,
                position,
                kind,
                ordinal,
                baseline,
                child,
                histories,
            })
        }
    }

    /// Bounds a body is framed under, from the selected parent rules.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct BodyLimits {
        pub registrations: u64,
        pub transactions: u64,
        pub items: u64,
        pub segments: u64,
        pub winners: u64,
        pub authority_bytes: u64,
    }

    /// `BlockBody 8`. Exactly zero or one of transition, improvement and
    /// repair is present. Ordinary coverage may coexist with either edit
    /// mode or neither.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct Body<'a> {
        pub registrations: Vec<&'a [u8]>,
        pub transactions: Vec<&'a [u8]>,
        pub transition: Option<Hash>,
        pub improvement: Option<ImprovementFrame<'a>>,
        pub repair: Option<ImprovementFrame<'a>>,
        pub items: Vec<ItemFrame>,
        pub coverage: Option<Page>,
    }

    fn count(reader: &mut Reader<'_>, max: u64, min: usize) -> Result<usize, Error> {
        let n = VarU64::decode(reader)?.0;
        if n > max || u128::from(n) * min as u128 > reader.remaining() as u128 {
            return Err(Error::InvalidValue("body count"));
        }
        Ok(n as usize)
    }

    fn option<T>(
        reader: &mut Reader<'_>,
        read: impl FnOnce(&mut Reader<'_>) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        match u8::decode(reader)? {
            0 => Ok(None),
            1 => read(reader).map(Some),
            tag => Err(Error::InvalidOptionTag(tag)),
        }
    }

    impl<'a> Body<'a> {
        /// Decode exactly, checking tx_count and item_count against the
        /// header before allocating or reading the elements.
        pub fn read(
            bytes: &'a [u8],
            header: &BlockHeader,
            limits: &BodyLimits,
            elements: &impl Elements,
        ) -> Result<Self, Error> {
            let mut reader = Reader::new(bytes);
            require_version(&mut reader, VERSION)?;
            let n = count(&mut reader, limits.registrations, 1)?;
            let mut registrations = Vec::with_capacity(n);
            for _ in 0..n {
                registrations.push(elements.registration(&mut reader)?);
            }
            let n = count(&mut reader, limits.transactions.min(65_536), 1)?;
            if n as u64 != u64::from(header.tx_count) {
                return Err(Error::InvalidValue("body transaction count"));
            }
            let mut transactions = Vec::with_capacity(n);
            for _ in 0..n {
                transactions.push(elements.transaction(&mut reader)?);
            }
            let transition = option(&mut reader, Hash::decode)?;
            let mut improvement = None;
            let mut repair = None;
            for slot in [&mut improvement, &mut repair] {
                *slot = match u8::decode(&mut reader)? {
                    0 => None,
                    1 => Some(ImprovementFrame::read(&mut reader, limits)?),
                    tag => return Err(Error::InvalidOptionTag(tag)),
                };
            }
            let n = count(&mut reader, limits.items, ItemFrame::MIN_ENCODED_LEN)?;
            if n as u64 != header.item_count {
                return Err(Error::InvalidValue("body item count"));
            }
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                items.push(ItemFrame::decode(&mut reader)?);
            }
            let coverage = option(&mut reader, Page::decode)?;
            if reader.remaining() != 0 {
                return Err(Error::TrailingBytes(reader.remaining()));
            }
            Ok(Self {
                registrations,
                transactions,
                transition,
                improvement,
                repair,
                items,
                coverage,
            })
        }

        /// The accepted openings of either edit mode, in order.
        pub fn openings(&self) -> impl Iterator<Item = &RevealFrame<'a>> {
            self.improvement
                .iter()
                .chain(&self.repair)
                .flat_map(|frame| frame.edits.iter().map(|edit| &edit.opening))
        }

        /// The comparisons of this body: m = 1 for a measured migration and
        /// n accepted edits including a standalone repair.
        pub fn comparisons(&self, measured: bool) -> u64 {
            u64::from(measured) + self.openings().count() as u64
        }

        /// The body alternatives for an ordinary or scheduled height.
        /// `measured` is the resolver's decision for a scheduled outcome.
        pub fn check_shape(
            &self,
            scheduled: bool,
            measured: bool,
            header: &BlockHeader,
        ) -> Result<(), Error> {
            let modes = usize::from(self.transition.is_some())
                + usize::from(self.improvement.is_some())
                + usize::from(self.repair.is_some());
            if modes > 1
                || self.transition.is_some() != scheduled
                || (scheduled && (!self.registrations.is_empty() || self.coverage.is_some()))
                || (measured && !scheduled)
                || self
                    .repair
                    .as_ref()
                    .is_some_and(|repair| repair.edits.len() != 1)
            {
                return Err(Error::InvalidValue("block body shape"));
            }
            let comparisons = self.comparisons(measured);
            let count = Error::InvalidValue("block item count");
            if comparisons == 0 {
                if header.item_count != 0 || !self.items.is_empty() {
                    return Err(count);
                }
                if header.bond != 0 || header.score_auth.is_some() {
                    return Err(Error::InvalidValue("mining proof or bond"));
                }
                return Ok(());
            }
            // One founding width per comparison: 1552 rows under Pool
            // policy 2, 1008 under policy 3.
            let rows = header.item_count / comparisons;
            if !header.item_count.is_multiple_of(comparisons) || !WIDTHS.contains(&rows) {
                return Err(count);
            }
            let shape = crate::ComparisonShape::safety_rows(
                rows,
                measured,
                comparisons - u64::from(measured),
            )
            .map_err(|_| count.clone())?;
            if shape.item_count() != header.item_count
                || self.items.len() as u64 != header.item_count
            {
                return Err(count);
            }
            // Index r × (comparison + m − 1) + position, adding first.
            for (index, item) in self.items.iter().enumerate() {
                if Ok((item.comparison, item.position)) != shape.locate(index as u64) {
                    return Err(Error::InvalidValue("item order"));
                }
            }
            Ok(())
        }
    }

    /// `package_bytes = len(BlockBody) + sum(opening.length) + manifest_bytes
    /// + chunk_bytes`, both supplement lengths zero when absent.
    pub fn package_bytes(body_bytes: usize, body: &Body<'_>) -> Result<u64, Error> {
        let overflow = Error::InvalidValue("package bytes");
        let mut total = body_bytes as u64;
        for opening in body.openings() {
            total = total.checked_add(opening.length).ok_or(overflow.clone())?;
        }
        if let Some(page) = &body.coverage {
            total = total
                .checked_add(page.manifest_bytes)
                .and_then(|total| total.checked_add(page.chunk_bytes))
                .ok_or(overflow)?;
        }
        Ok(total)
    }

    /// ceil(package_bytes / 1048576).
    pub fn part_count(package_bytes: u64) -> u64 {
        package_bytes.div_ceil(PART_BYTES)
    }

    /// Split the full stream at offsets from zero into 1 MiB parts, only the
    /// final part possibly shorter, and return the count and the 00 ordered
    /// root over the raw part contents. The stream must equal package_bytes.
    pub fn part_root(stream: &[&[u8]], package_bytes: u64) -> Result<(u64, Hash), Error> {
        let total: u64 = stream.iter().map(|piece| piece.len() as u64).sum();
        if total != package_bytes || total == 0 {
            return Err(Error::InvalidValue("package stream length"));
        }
        let mut frontier = nacre_codec::MerkleFrontier::new();
        let mut part = Vec::with_capacity(PART_BYTES.min(total) as usize);
        for piece in stream {
            let mut piece = *piece;
            while !piece.is_empty() {
                let take = (PART_BYTES as usize - part.len()).min(piece.len());
                part.extend_from_slice(&piece[..take]);
                piece = &piece[take..];
                if part.len() == PART_BYTES as usize {
                    frontier.push(&part)?;
                    part.clear();
                }
            }
        }
        if !part.is_empty() {
            frontier.push(&part)?;
        }
        debug_assert_eq!(frontier.count(), part_count(total));
        Ok((frontier.count(), frontier.root()))
    }

    /// The additional BlockBytes allowance of a block carrying a page: one
    /// live PayloadBudget, bounded independently of the edit payloads.
    pub fn block_bytes(block: u128, payload: u128, page: bool) -> u128 {
        if page {
            block.saturating_add(payload)
        } else {
            block
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Length-prefixed stand-ins for the externally owned element grammars.
        struct Counted;

        impl Elements for Counted {
            fn registration<'a>(&self, reader: &mut Reader<'a>) -> Result<&'a [u8], Error> {
                let n = VarU64::decode(reader)?.0 as usize;
                reader.take(n)
            }
            fn transaction<'a>(&self, reader: &mut Reader<'a>) -> Result<&'a [u8], Error> {
                self.registration(reader)
            }
        }

        const LIMITS: BodyLimits = BodyLimits {
            registrations: 4,
            transactions: 8192,
            items: 1552 * 9,
            segments: 4,
            winners: 8,
            authority_bytes: 32_768,
        };

        fn header() -> BlockHeader {
            let empty = merkle_empty();
            BlockHeader {
                network: 1,
                fork: 0,
                genesis: [1; 32],
                height: 1,
                parent: [2; 32],
                time_ms: 0,
                work: 1,
                producer: [3; 32],
                rules: [4; 32],
                parameters: [5; 32],
                pool: [6; 32],
                guards: [7; 32],
                model: [8; 32],
                state: [9; 32],
                tx_count: 0,
                tx_root: empty,
                witness_root: empty,
                receipt_root: empty,
                item_count: 0,
                item_root: empty,
                gain: 0,
                last_target: 17_180,
                improvements: 0,
                body_id: h(HashContext::BlockBody, &EMPTY_BODY),
                package_bytes: 9,
                part_root: [0; 32],
                bond: 0,
                score_auth: None,
                nonce: 0,
            }
        }

        fn improvement(edits: usize, length: u64) -> Vec<u8> {
            let mut out = Vec::new();
            [1u8; 32].encode(&mut out);
            7u64.encode(&mut out);
            7u64.encode(&mut out);
            11u64.encode(&mut out);
            [2u8; 32].encode(&mut out);
            [3u8; 32].encode(&mut out);
            [4u8; 32].encode(&mut out);
            [5u8; 32].encode(&mut out);
            DelayProof::new(vec![[6; 32]; 4], &crate::OrderParameters::private_tiny())
                .unwrap()
                .encode(&mut out);
            [7u8; 32].encode(&mut out);
            VarU64(edits as u64).encode(&mut out);
            for i in 0..edits {
                let mut core = vec![0u8; REVEAL_CORE_BYTES];
                core[..2].copy_from_slice(&VERSION.to_le_bytes());
                core[186] = i as u8;
                core[218..226].copy_from_slice(&length.to_le_bytes());
                out.extend(&core);
                VarU64(3).encode(&mut out);
                out.extend([1, 2, 3]);
                0i64.encode(&mut out);
                0u64.encode(&mut out);
                0u64.encode(&mut out);
                [8u8; 32].encode(&mut out);
            }
            out
        }

        fn item(comparison: u64, position: u64) -> Vec<u8> {
            let mut out = Vec::new();
            comparison.encode(&mut out);
            position.encode(&mut out);
            0u8.encode(&mut out);
            0u32.encode(&mut out);
            for _ in 0..2 {
                0u64.encode(&mut out);
                VarU64(0).encode(&mut out);
            }
            out
        }

        struct Parts {
            registrations: usize,
            transition: bool,
            improvement: Option<usize>,
            repair: Option<usize>,
            comparisons: u64,
            first: u64,
            page: Option<Page>,
        }

        const PLAIN: Parts = Parts {
            registrations: 0,
            transition: false,
            improvement: None,
            repair: None,
            comparisons: 0,
            first: 1,
            page: None,
        };

        fn body(parts: &Parts) -> Vec<u8> {
            body_rows(parts, ROWS)
        }

        /// A body of `rows`-row comparisons.
        fn body_rows(parts: &Parts, rows: u64) -> Vec<u8> {
            let mut out = VERSION.encode_to_vec();
            VarU64(parts.registrations as u64).encode(&mut out);
            for _ in 0..parts.registrations {
                VarU64(1).encode(&mut out);
                out.push(0xaa);
            }
            VarU64(0).encode(&mut out);
            match parts.transition {
                false => out.push(0),
                true => {
                    out.push(1);
                    [9u8; 32].encode(&mut out);
                }
            }
            for edits in [parts.improvement, parts.repair] {
                match edits {
                    None => out.push(0),
                    Some(edits) => {
                        out.push(1);
                        out.extend(improvement(edits, 76));
                    }
                }
            }
            VarU64(parts.comparisons * rows).encode(&mut out);
            for c in 0..parts.comparisons {
                for position in 0..rows {
                    out.extend(item(parts.first + c, position));
                }
            }
            parts.page.encode(&mut out);
            out
        }

        fn read<'a>(bytes: &'a [u8], header: &BlockHeader) -> Result<Body<'a>, Error> {
            Body::read(bytes, header, &LIMITS, &Counted)
        }

        const PAGE: Page = Page {
            model: [0xee; 32],
            from: 0,
            manifest_bytes: 1000,
            chunk_count: 2,
            chunk_bytes: 524_294,
        };

        #[test]
        fn empty_and_page_bodies_and_header_sizes() {
            let header = header();
            assert_eq!(body(&PLAIN), EMPTY_BODY);
            let empty = read(&EMPTY_BODY, &header).unwrap();
            empty.check_shape(false, false, &header).unwrap();
            assert_eq!(package_bytes(EMPTY_BODY.len(), &empty), Ok(9));
            assert_eq!(part_count(9), 1);
            let unbacked = header.founding_bytes();
            assert_eq!(unbacked.len(), 591);
            assert_eq!(unbacked.len() + EMPTY_BODY.len(), 600);
            assert_eq!(&unbacked[..2], &[8, 0]);
            assert_eq!(
                BlockHeader::decode_founding(&unbacked, 65_536, 8192).unwrap(),
                header
            );
            assert_ne!(header.founding_id(), header.id());
            assert_eq!(header.founding_score_preimage(&[0xab; 32]).len(), 606);
            // Origin versions are rejected before use.
            for version in [6u16, 7] {
                let mut old = unbacked.clone();
                old[..2].copy_from_slice(&version.to_le_bytes());
                assert!(BlockHeader::decode_founding(&old, 65_536, 8192).is_err());
            }
            let mut v6 = Vec::new();
            header.encode(&mut v6);
            assert!(BlockHeader::decode_founding(&v6, 65_536, 8192).is_err());
            let mut bad = EMPTY_BODY.to_vec();
            bad[0] = 6;
            assert!(read(&bad, &header).is_err());

            let with_page = body(&Parts {
                page: Some(PAGE),
                ..PLAIN
            });
            assert_eq!(with_page.len(), PAGE_BODY_BYTES);
            assert_eq!(PAGE_BODY_BYTES, 73);
            let decoded = read(&with_page, &header).unwrap();
            assert_eq!(decoded.coverage, Some(PAGE));
            decoded.check_shape(false, false, &header).unwrap();
            assert_eq!(
                package_bytes(with_page.len(), &decoded),
                Ok(73 + 1000 + 524_294)
            );
            assert_eq!(block_bytes(100, 7, true), 107);
            assert_eq!(block_bytes(100, 7, false), 100);
        }

        #[test]
        fn founding_header_counts_follow_the_pool_policy() {
            let money = nacre_rules::SafetyMoney::default();
            let founding = |table: nacre_rules::ParameterTable| {
                crate::OrderParameters::from_founding(&table).unwrap()
            };
            let production = founding(nacre_rules::ParameterTable::founding(money).unwrap());
            let tiny = founding(nacre_rules::ParameterTable::founding_tiny(money).unwrap());
            let with = |count: u64| BlockHeader {
                item_count: count,
                item_root: [1; 32],
                ..header()
            };
            for (table, rows, other) in [(&production, 1008, 1552), (&tiny, 1552, 1008)] {
                assert_eq!(table.safety_rows(), rows);
                with(2 * rows).validate_with(table, false).unwrap();
                assert_eq!(
                    with(other).validate_with(table, false),
                    Err(Error::InvalidValue("block header counts"))
                );
            }
            // Framing before the rules admits whole comparisons of either width.
            for count in [1008, 1552, 3 * 1008, 1544] {
                crate::wire::check_prepared_framing(count).unwrap();
            }
            assert!(crate::wire::check_prepared_framing(1009).is_err());

            // BlockHeader 8 frames whole comparisons of either founding width
            // before the rules are selected; bounded decoding under a table
            // binds that table's own width.
            let framed = |count: u64| {
                crate::HeaderEnvelope::new(crate::BlockVersion::Founding, with(count))
                    .encode_to_vec()
            };
            for count in [1008, 2 * 1008, 1552, 2 * 1552] {
                crate::HeaderEnvelope::decode_framed(&framed(count)).unwrap();
            }
            for count in [1544, 1009] {
                assert_eq!(
                    crate::HeaderEnvelope::decode_framed(&framed(count)),
                    Err(Error::InvalidValue("block header counts"))
                );
            }
            for (table, rows, other) in [(&production, 1008, 1552), (&tiny, 1552, 1008)] {
                let decoded = crate::HeaderEnvelope::decode_bounded(&framed(rows), table).unwrap();
                assert_eq!(decoded.fields().item_count, rows);
                assert_eq!(
                    crate::HeaderEnvelope::decode_bounded(&framed(other), table),
                    Err(Error::InvalidValue("block header counts"))
                );
            }

            // The body shape takes the width of its comparisons: one or two
            // accepted edits at 1008 rows, in row order.
            for (edits, rows) in [(1, 1008), (2, 1008), (1, 1552)] {
                let parts = Parts {
                    improvement: Some(edits),
                    comparisons: edits as u64,
                    ..PLAIN
                };
                let bytes = body_rows(&parts, rows);
                let header = with(edits as u64 * rows);
                read(&bytes, &header)
                    .unwrap()
                    .check_shape(false, false, &header)
                    .unwrap();
            }
            let parts = Parts {
                improvement: Some(1),
                comparisons: 1,
                ..PLAIN
            };
            let bytes = body_rows(&parts, 1008);
            let short = with(1000);
            assert!(
                read(&bytes, &with(1008))
                    .unwrap()
                    .check_shape(false, false, &short)
                    .is_err()
            );
        }

        #[test]
        fn body_alternatives_and_counts() {
            let header = header();
            let scored = |comparisons: u64| BlockHeader {
                item_count: comparisons * ROWS,
                item_root: [1; 32],
                ..header.clone()
            };
            // Both edit modes, a scheduled page, registration or repair.
            let both = body(&Parts {
                improvement: Some(1),
                repair: Some(1),
                comparisons: 2,
                ..PLAIN
            });
            assert!(
                read(&both, &scored(2))
                    .unwrap()
                    .check_shape(false, false, &scored(2))
                    .is_err()
            );
            for parts in [
                Parts {
                    transition: true,
                    page: Some(PAGE),
                    ..PLAIN
                },
                Parts {
                    transition: true,
                    registrations: 1,
                    ..PLAIN
                },
                Parts {
                    transition: true,
                    repair: Some(1),
                    comparisons: 1,
                    ..PLAIN
                },
            ] {
                let bytes = body(&parts);
                let h = scored(parts.comparisons);
                assert!(
                    read(&bytes, &h)
                        .unwrap()
                        .check_shape(true, false, &h)
                        .is_err()
                );
            }
            // A transition exactly when scheduled; transactions remain possible.
            let scheduled = body(&Parts {
                transition: true,
                ..PLAIN
            });
            let decoded = read(&scheduled, &header).unwrap();
            decoded.check_shape(true, false, &header).unwrap();
            assert!(decoded.check_shape(false, false, &header).is_err());
            assert!(
                read(&EMPTY_BODY, &header)
                    .unwrap()
                    .check_shape(true, false, &header)
                    .is_err()
            );
            // A measured transition uses comparison 0.
            let measured = body(&Parts {
                transition: true,
                comparisons: 1,
                first: 0,
                ..PLAIN
            });
            let decoded = read(&measured, &scored(1)).unwrap();
            decoded.check_shape(true, true, &scored(1)).unwrap();
            assert!(decoded.check_shape(true, false, &scored(1)).is_err());
            // A standalone repair has exactly one edit and one comparison.
            let repair = body(&Parts {
                repair: Some(1),
                comparisons: 1,
                page: Some(PAGE),
                ..PLAIN
            });
            let decoded = read(&repair, &scored(1)).unwrap();
            decoded.check_shape(false, false, &scored(1)).unwrap();
            assert_eq!(decoded.openings().count(), 1);
            let two = body(&Parts {
                repair: Some(2),
                comparisons: 2,
                ..PLAIN
            });
            assert!(
                read(&two, &scored(2))
                    .unwrap()
                    .check_shape(false, false, &scored(2))
                    .is_err()
            );
            // Ordinary edits with registrations and a page.
            let ordinary = body(&Parts {
                registrations: 2,
                improvement: Some(3),
                comparisons: 3,
                page: Some(PAGE),
                ..PLAIN
            });
            let decoded = read(&ordinary, &scored(3)).unwrap();
            decoded.check_shape(false, false, &scored(3)).unwrap();
            assert_eq!(
                package_bytes(ordinary.len(), &decoded),
                Ok(ordinary.len() as u64 + 3 * 76 + 1000 + 524_294)
            );
            // Counts are checked against the header before reading elements.
            assert!(read(&ordinary, &scored(2)).is_err());
            let mut more_tx = header.clone();
            more_tx.tx_count = 1;
            assert!(read(&EMPTY_BODY, &more_tx).is_err());
            // No comparison implies zero bond and no proof.
            let mut bonded = header.clone();
            bonded.bond = 1;
            assert!(
                read(&EMPTY_BODY, &bonded)
                    .unwrap()
                    .check_shape(false, false, &bonded)
                    .is_err()
            );
            // Rows in increasing comparison and position order.
            let misordered = body(&Parts {
                improvement: Some(1),
                comparisons: 1,
                first: 2,
                ..PLAIN
            });
            assert!(
                read(&misordered, &scored(1))
                    .unwrap()
                    .check_shape(false, false, &scored(1))
                    .is_err()
            );
            let mut trailing = EMPTY_BODY.to_vec();
            trailing.push(0);
            assert!(read(&trailing, &header).is_err());
        }

        #[test]
        fn training_tuples_use_record_version_eight() {
            let tuple = TrialTuple {
                network: 1,
                fork: 0,
                anchor: [1; 32],
                start: 7,
                trial: 3,
            };
            let hide = commit_hide(tuple, &[2; 32], &[3; 32], &[4; 32]);
            let mut wire = vec![8, 0, 1, 0, 0, 0, 0, 0, 0, 0];
            wire.extend([1; 32]);
            wire.extend(7u64.to_le_bytes());
            wire.extend(3u64.to_le_bytes());
            wire.extend([2; 32]);
            wire.extend([3; 32]);
            wire.extend([4; 32]);
            assert_eq!(wire.len(), 154);
            assert_eq!(hide, h(HashContext::CommitHide, &wire));
            wire[0] = 6;
            assert_ne!(hide, h(HashContext::CommitHide, &wire));
            let core = [5u8; 261];
            let mut order = vec![8, 0, 1, 0, 0, 0, 0, 0, 0, 0];
            order.extend([1; 32]);
            order.extend(3u64.to_le_bytes());
            order.extend([6; 32]);
            order.extend(h(HashContext::CommitCore, &core));
            assert_eq!(order.len(), 114);
            assert_eq!(
                registration_order(tuple, &[6; 32], &core),
                h(HashContext::RegistrationOrder, &order)
            );
            let other = TrialTuple { start: 8, ..tuple };
            assert_eq!(
                registration_order(other, &[6; 32], &core),
                registration_order(tuple, &[6; 32], &core)
            );
            // Admission and the producer use the same version 8 tuples.
            let context = nacre_rules::trials::TrainingContext {
                net: (1, 0),
                anchor: [1; 32],
                start: 7,
                trial: 3,
            };
            assert_eq!(
                nacre_rules::trials::pledged_registration_order(
                    context,
                    [6; 32],
                    h(HashContext::CommitCore, &core)
                ),
                registration_order(tuple, &[6; 32], &core)
            );
            let opening = nacre_rules::trials::RevealCore {
                context,
                commit: [7; 32],
                author: [2; 32],
                draw: [8; 32],
                salt: [3; 32],
                payload: [4; 32],
                length: 9,
                signals: 0,
            };
            let binding = nacre_rules::trials::RevealBinding {
                context,
                commit: [7; 32],
                author: [2; 32],
                hidden: hide,
                declaration_matches: true,
                actual_payload: [4; 32],
                actual_length: 9,
            };
            let draw = nacre_rules::trials::TrialDraw {
                context,
                input_height: 6,
                input_block: [0; 32],
                seed: [0; 32],
                view: [0; 32],
                draw: [8; 32],
            };
            assert_eq!(opening.check_pledged(binding, draw, [8; 32]), Ok(()));
            assert!(
                opening
                    .check_for(
                        binding,
                        draw,
                        [8; 32],
                        nacre_rules::trials::TrainingVersion::Active
                    )
                    .is_err()
            );
            assert_ne!(
                training_delegate(other, &[2; 32], &[9; 8]),
                training_delegate(tuple, &[2; 32], &[9; 8])
            );
        }

        #[test]
        fn package_parts_split_at_one_mebibyte() {
            let body = vec![1u8; 9];
            for (total, parts) in [
                (1_048_576u64, 1u64),
                (1_048_577, 2),
                (2_097_152, 2),
                (2_097_153, 3),
            ] {
                let rest = vec![2u8; total as usize - body.len()];
                let (count, root) = part_root(&[&body, &rest], total).unwrap();
                assert_eq!((count, part_count(total)), (parts, parts));
                let stream = [body.as_slice(), rest.as_slice()].concat();
                let chunks: Vec<&[u8]> = stream.chunks(PART_BYTES as usize).collect();
                assert_eq!(root, nacre_codec::merkle_root(&chunks));
            }
            assert!(part_root(&[&body], 10).is_err());
            assert!(part_root(&[&body], 8).is_err());
            let (one, _) = part_root(&[&EMPTY_BODY], 9).unwrap();
            assert_eq!(one, 1);
        }
    }
}
