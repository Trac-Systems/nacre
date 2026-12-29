use crate::Archive;
use std::collections::BTreeMap;

use nacre_codec::{
    Decode, Hash, HashContext, List, ListProof, Reader, VarU64, Versioned, h, h_fixture_unchecked,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{Error, Result, decode_hex, metadata::Metadata, parse_hash};

// The reader is for the disposable tiny fixtures, not a bulk-transfer codec.
pub(crate) const MAX_WIRE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawRecord {
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
    pub id: String,
    pub nbe: String,
    pub inputs: Metadata,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub skip: usize,
}

/// One authenticated fixture record. Inputs are descriptive JSON annotations;
/// the ID authenticates the designated wire preimage only.
#[derive(Debug)]
pub struct Record {
    kind: String,
    tag: String,
    id: Hash,
    wire: Vec<u8>,
    prefix: Vec<u8>,
    skip: usize,
    inputs: BTreeMap<String, Value>,
}

impl Record {
    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn id(&self) -> Hash {
        self.id
    }

    /// Original bytes, including any transfer framing.
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    pub fn skip(&self) -> usize {
        self.skip
    }

    pub fn inputs(&self) -> &BTreeMap<String, Value> {
        &self.inputs
    }

    #[cfg(test)]
    fn authenticate(raw: RawRecord) -> Result<Self> {
        Self::authenticate_in(Archive::First, raw)
    }

    pub(crate) fn authenticate_in(archive: Archive, raw: RawRecord) -> Result<Self> {
        Self::authenticate_with(archive, raw, false)
    }

    pub(crate) fn authenticate_node(raw: RawRecord) -> Result<Self> {
        Self::authenticate_with(Archive::Current, raw, true)
    }

    fn authenticate_with(archive: Archive, raw: RawRecord, node: bool) -> Result<Self> {
        let tag = match (archive, raw.kind.as_str()) {
            (_, "ExamBridge") if node => Some(RecordContext::Protocol(HashContext::ExamBridge)),
            (_, "TxProof" | "ReceiptProof" | "PartProof" | "ComparisonProof") if node => {
                Some(RecordContext::Protocol(HashContext::TransportObject))
            }
            (_, "ExamBridge" | "TxProof" | "ReceiptProof" | "PartProof" | "ComparisonProof") => {
                None
            }
            (Archive::Current, "EditOpening") => {
                Some(RecordContext::Protocol(HashContext::CommitHide))
            }
            (Archive::Current, "ScoreCore") if !node => None,
            _ => tag_for(&raw.kind),
        };
        let expected_tag =
            tag.ok_or_else(|| Error::invalid(format!("unknown record type {}", raw.kind)))?;
        if raw.tag != expected_tag.as_str() {
            return Err(Error::invalid("incorrect tag for record type"));
        }
        let id = parse_hash(&raw.id)?;
        let wire = decode_hex(
            &raw.nbe,
            if node {
                4 * MAX_WIRE_BYTES
            } else {
                MAX_WIRE_BYTES
            },
        )?;
        let prefix = decode_hex(&raw.prefix, 3)?;
        let expected_prefix = transport_kind(&raw.kind).map(|kind| [1, 0, kind]);
        if prefix.as_slice() != expected_prefix.as_ref().map_or(&[][..], |p| &p[..]) {
            return Err(Error::invalid("incorrect transport prefix"));
        }
        if node {
            validate_node_wire(&raw.kind, &wire)?;
        } else {
            validate_wire(archive, &raw.kind, &wire)?;
        }
        let skip = if raw.kind == "Chunk" {
            // The store decoder rejects nonminimal counts, wrong lengths, trailing
            // bytes, nonfinite words, and transfers of synthesizable zero fields.
            let chunk = nacre_store::Chunk::decode(&wire)?;
            wire.len() - chunk.data().len()
        } else {
            0
        };
        if raw.skip != skip {
            return Err(Error::invalid("incorrect record skip"));
        }
        let computed = if prefix.is_empty() {
            expected_tag.digest(&wire[skip..])
        } else {
            let mut input = prefix.clone();
            input.extend_from_slice(&wire[skip..]);
            expected_tag.digest(&input)
        };
        if computed != id {
            return Err(Error::invalid("object ID mismatch"));
        }
        Ok(Self {
            kind: raw.kind,
            tag: raw.tag,
            id,
            wire,
            prefix,
            skip,
            inputs: raw.inputs.0,
        })
    }
}

// The type/tag association is part of the trace grammar. In particular, a
// sender cannot choose a local t1 tag or transport locator for a protocol ID.
enum RecordContext {
    Protocol(HashContext),
    Fixture(&'static str),
}

impl RecordContext {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Protocol(context) => context.as_str(),
            Self::Fixture(tag) => tag,
        }
    }

    fn digest(&self, data: &[u8]) -> Hash {
        match self {
            Self::Protocol(context) => h(*context, data),
            Self::Fixture(tag) => h_fixture_unchecked(tag, data),
        }
    }
}

fn tag_for(kind: &str) -> Option<RecordContext> {
    use HashContext::*;
    Some(RecordContext::Protocol(match kind {
        "Accepted" => return Some(RecordContext::Fixture("t1/Accepted")),
        "AuthRule" => Account,
        "Blob" => ExamBlob,
        "BlockBody" => BlockBody,
        "BlockHeader" => BlockHeader,
        "Chunk" => Chunk,
        "Coefficients" => Coefficients,
        "Commitment" => Commit,
        "CommitmentCore" => CommitCore,
        "Declaration" => EditDeclaration,
        "Document" => ExamDocument,
        "Draw" => ExamItems,
        "ExamResult" => ExamResult,
        "DrawInput" => DrawInput,
        "DrawKey" => ExamDraw,
        "EditOpening" => return Some(RecordContext::Fixture("edit-opening")),
        "CommitHide" => CommitHide,
        "EditPayload" => EditPayload,
        "FormatDefinition" => FormatDefinition,
        "Formats" => Formats,
        "Genesis" => Genesis,
        "InverseRoot" => InverseRoot,
        "Manifest" => Manifest,
        "Migration" => Migration,
        "MigrationTransform" => MigrationTransform,
        "ParameterTable" => Parameters,
        "Patch" => Patch,
        "Pool" => ExamPool,
        "Problem" => ExamProblem,
        "Proposal" => Proposal,
        "RegistrationOrder" => RegistrationOrder,
        "Release" => Release,
        "Reveal" => Reveal,
        "RevealCore" => RevealCore,
        "RewardTable" => RewardTable,
        "RuleSet" => Rules,
        "Scorer" => Scorer,
        "Scores" => ExamScores,
        "ScoreCore" => ScoreCore,
        "View" => ExamView,
        "Tx" => Tx,
        "WitnessBundle" => TxWitness,
        "SeedInput" => Seed,
        "Shard" => ExamShard,
        "Source" => ExamSource,
        "StampInput" => CommitStamp,
        "State" => State,
        "StateKey" => StateKey,
        "StateLeaf" => StateLeaf,
        "StateValue" => StateValue,
        "Suites" => ExamSuites,
        "Tokenizer" => Tokenizer,
        "Transition" => Transition,
        "Turn" => GuardSample,
        "UpgradeSpec" => UpgradeSpec,
        "UpgradeState" => UpgradeState,
        "Vector" => ScoreVector,
        "Authority" => return Some(RecordContext::Fixture("t1/Authority")),
        "Generation" => return Some(RecordContext::Fixture("t1/Generation")),
        "ListProof" => return Some(RecordContext::Fixture("t1/ListProof")),
        "PairedTest" => return Some(RecordContext::Fixture("t1/PairedTest")),
        "PublicKey" => return Some(RecordContext::Fixture("t1/PublicKey")),
        "SigningMessage" => return Some(RecordContext::Fixture("t1/SigningMessage")),
        _ if transport_kind(kind).is_some() => TransportObject,
        _ => return None,
    }))
}

fn transport_kind(kind: &str) -> Option<u8> {
    Some(match kind {
        "DelayProof" => 7,
        "SignedTx" => 13,
        "LedgerProof" => 53,
        "BalanceProof" => 54,
        "Ancestry" => 56,
        "Receipt" => 57,
        "ItemDispute" => 70,
        "TxProof" => 67,
        "ReceiptProof" => 55,
        "PartProof" => 71,
        "ComparisonProof" => 72,
        _ => return None,
    })
}

fn validate_wire(archive: Archive, kind: &str, wire: &[u8]) -> Result<()> {
    let current_layout = archive == Archive::Current;
    match kind {
        "UpgradeSpec" | "FormatDefinition" | "MigrationTransform" => {
            if wire.is_empty() || wire.len() > nacre_rules::MAX_DOCUMENT_BYTES {
                return Err(Error::invalid("rule document length"));
            }
            std::str::from_utf8(wire)
                .map_err(|_| Error::invalid("invalid raw UTF-8 definition"))?;
        }
        "Proposal" => {
            nacre_rules::Proposal::decode_exact(wire)?;
        }
        "Migration" => {
            nacre_rules::Migration::decode_exact(wire)?;
        }
        "Transition" => {
            nacre_rules::Transition::decode_exact(wire)?;
        }
        // These are raw preimages or embedded fields without a version.
        "AuthRule" | "Authority" | "Generation" | "PairedTest" | "PublicKey" | "SigningMessage"
        | "StateKey" | "StateLeaf" => {}
        // The archived parameter and reward pins are checked in definitions.
        "RewardTable" => {
            if !matches!(wire.get(..2), Some([1 | 2, 0])) {
                return Err(Error::invalid("missing or unsupported RewardTable version"));
            }
        }
        // Accepted embeds a Reveal without a separate version.
        "Accepted" | "Ancestry" | "BlockBody" | "BlockHeader" | "Commitment" | "CommitmentCore"
        | "EditOpening" | "RegistrationOrder" | "Reveal" | "RevealCore" | "StampInput"
            if current_layout =>
        {
            if !wire.starts_with(&[6, 0]) {
                return Err(Error::invalid("missing or unsupported record version"));
            }
        }
        "Declaration" | "EditPayload" | "ExamResult" | "ItemDispute" if current_layout => {
            if !wire.starts_with(&[2, 0]) {
                return Err(Error::invalid("missing or unsupported record version"));
            }
        }
        "Problem" | "Shard" | "Suites" | "Pool" | "Accepted" | "Ancestry" | "BalanceProof"
        | "BlockBody" | "BlockHeader" | "Commitment" | "CommitmentCore" | "EditOpening"
        | "RegistrationOrder" | "Reveal" | "RevealCore" | "ScoreCore" | "StampInput" | "State" => {
            if !wire.starts_with(&[2, 0]) {
                return Err(Error::invalid("missing or unsupported record version"));
            }
        }
        "StateValue" => {
            if !matches!(
                (archive, wire.len(), wire.get(..2)),
                (_, 18 | 42 | 51, Some([1, 0]))
                    | (Archive::First, 53, Some([1, 0]))
                    | (Archive::Current, 59, Some([2, 0]))
            ) {
                return Err(Error::invalid("invalid tiny state value"));
            }
        }
        _ => {
            if !wire.starts_with(&[1, 0]) {
                return Err(Error::invalid("missing or unsupported record version"));
            }
        }
    }
    // Fixed-width preimages and records, including unversioned raw tuples.
    let fixed_len = match kind {
        "Genesis" => nacre_rules::GENESIS_BYTES,
        "CommitmentCore" | "StampInput" if current_layout => 354,
        "Commitment" if current_layout => 5722,
        "Reveal" if current_layout => 5597,
        "RevealCore" if current_layout => 230,
        "Accepted" if current_layout => 5653,
        "Declaration" if current_layout => 110,
        "EditPayload" if current_layout => 167,
        "ExamResult" if current_layout => 131,
        "ItemDispute" if current_layout => 438,
        "ScoreCore" => 530,
        "Scores" => 15756,
        "ExamResult" => 125, // tiny disputes always target loss row zero
        "ItemDispute" => 432,
        "CommitmentCore" | "StampInput" => 332,
        "Commitment" => 5700,
        "Reveal" => 5565,
        "Accepted" => 5621,
        "Authority" => 5367,
        "AuthRule" => 1986,
        "PublicKey" => 1985,
        "WitnessBundle" => 3378,
        "Vector" => 58,
        "Release" => nacre_store::RELEASE_BYTES,
        "Tokenizer" => 123,
        "Scorer" => 70,
        "DrawInput" | "SeedInput" => 50,
        "DrawKey" => 72,
        "Draw" => 112780,
        "EditOpening" => 154,
        "RegistrationOrder" => 114,
        "RevealCore" => 198,
        "Declaration" => 89,
        "EditPayload" => 154,
        "State" => nacre_rules::STATE_BYTES,
        "StateLeaf" => 64,
        "Turn" => 35,
        "PairedTest" => 18,
        _ => 0,
    };
    if fixed_len != 0 && wire.len() != fixed_len {
        return Err(Error::invalid(format!("invalid {kind} byte length")));
    }
    // The file loader decodes the sole Manifest once. The selected path
    // supplies the companion records needed to verify variable layouts.
    match kind {
        "Patch" => {
            nacre_store::Patch::decode(wire)?;
        }
        "Release" => {
            nacre_store::Release::decode(wire)?;
        }
        "State" => {
            nacre_rules::State::decode_exact(wire)?;
        }
        "DelayProof" => {
            let proof = Versioned::<List<Hash, 4>, 1>::decode_exact(wire)?;
            if proof.0.as_slice().len() != 4 {
                return Err(Error::invalid("invalid tiny delay proof length"));
            }
        }
        "ListProof" => {
            ListProof::decode_exact(wire)?;
        }
        "Generation" => {
            // Policy-0 guard histories can end at a stop before the 64-ID limit.
            const VOCABULARY: u32 = 154_880;
            const STOPS: [u32; 3] = [154_820, 154_827, 154_829];
            let mut reader = nacre_codec::Reader::new(wire);
            let ids = List::<u32, 64>::decode(&mut reader)?;
            let reason = u8::decode(&mut reader)?;
            let Some((last, prefix)) = ids.as_slice().split_last() else {
                return Err(Error::invalid("invalid tiny Generation shape"));
            };
            if reason > 1
                || reader.remaining() != 0
                || ids.as_slice().iter().any(|&id| id >= VOCABULARY)
            {
                return Err(Error::invalid("invalid tiny Generation shape"));
            }
            if prefix.iter().any(|id| STOPS.contains(id)) || (reason == 0) != STOPS.contains(last) {
                return Err(Error::invalid("invalid tiny Generation stop"));
            }
        }
        "StateKey" => {
            let len = match wire.first() {
                Some(17) => 41,
                Some(21) => 42,
                Some(22) => 33,
                Some(23) => 9,
                _ => return Err(Error::invalid("unsupported tiny ledger space")),
            };
            if wire.len() != len {
                return Err(Error::invalid("invalid state key length"));
            }
        }
        "BlockHeader" => {
            crate::blocks::Header::read(archive, wire)?;
        }
        "BlockBody" if !current_layout && !matches!(wire.len(), 7 | 5707 | 11407 | 51249) => {
            return Err(Error::invalid("invalid tiny body length"));
        }
        "Ancestry" => {
            let mut reader = nacre_codec::Reader::new(wire);
            if current_layout {
                Versioned::<Hash, 6>::decode(&mut reader)?;
            } else {
                Versioned::<Hash, 2>::decode(&mut reader)?;
            }
            let count = nacre_codec::VarU64::decode(&mut reader)?.0;
            if !(1..=128).contains(&count) {
                return Err(Error::invalid("ancestry page count"));
            }
            for _ in 0..count {
                crate::blocks::Header::read_from(archive, &mut reader)?;
            }
            if reader.remaining() != 0 {
                return Err(Error::invalid("trailing ancestry bytes"));
            }
        }
        "Receipt" if !matches!(wire.len(), 77 | 113) => {
            return Err(Error::invalid("invalid tiny receipt length"));
        }
        "SignedTx" if !matches!(wire.len(), 3565 | 4633) => {
            return Err(Error::invalid("invalid tiny signed transaction length"));
        }
        "Tx" if !matches!(wire.len(), 187 | 1255) => {
            return Err(Error::invalid("invalid tiny transaction length"));
        }
        "View" => {
            let mut reader = nacre_codec::Reader::new(wire);
            Versioned::<Hash, 1>::decode(&mut reader)?;
            List::<Hash, 8>::decode_exact(reader.remaining_bytes())?;
        }
        _ => {}
    }
    Ok(())
}

/// Parse record framing before its use in a branch. Version choices for
/// embedded records are subsequently checked against the selected rules.
fn validate_node_wire(kind: &str, wire: &[u8]) -> Result<()> {
    let mut reader = Reader::new(wire);
    match kind {
        "BlockHeader" => {
            crate::blocks::Header::read_node(wire)?;
        }
        "ScoreCore" => {
            version(&mut reader, 6, 7)?;
            if wire.len() != 606 || wire[558..574] == [0; 16] {
                return Err(Error::invalid("mining score core bytes"));
            }
        }
        "BlockBody" | "Commitment" | "CommitmentCore" | "RegistrationOrder" | "StampInput"
        | "CommitHide" | "EditOpening" => {
            version(&mut reader, 6, 7)?;
            let minimum = match kind {
                "BlockBody" => 7,
                "RegistrationOrder" => 114,
                "CommitHide" | "EditOpening" => 154,
                "CommitmentCore" | "StampInput" => 257,
                _ => 264,
            };
            let fixed = matches!(kind, "RegistrationOrder" | "CommitHide" | "EditOpening");
            if wire.len() < minimum || (fixed && wire.len() != minimum) {
                return Err(Error::invalid("invalid training or body length"));
            }
        }
        "Reveal" | "RevealCore" | "Accepted" => {
            let training = training_version(wire)?;
            nacre_rules::trials::RevealCore::decode_for(&mut reader, training)?;
            if kind != "RevealCore" {
                read_training_authority(&mut reader)?;
            }
            if kind == "Accepted" {
                reader.take(56)?;
            }
            finish(&reader, kind)?;
        }
        "Tx" | "SignedTx" => {
            let column = version(&mut reader, 1, 2)?;
            if kind == "SignedTx" && u16::decode(&mut reader)? != column {
                return Err(Error::invalid("mixed SignedTx/Tx versions"));
            }
            reader.take(8)?;
        }
        "WitnessBundle" => {
            version(&mut reader, 1, 1)?;
            if reader.remaining() < 2 {
                return Err(Error::invalid("truncated witness bundle"));
            }
        }
        "Receipt" => {
            read_node_receipt(&mut reader)?;
            finish(&reader, kind)?;
        }
        "Pool" => {
            let format = version(&mut reader, 2, 3)?;
            if u8::decode(&mut reader)? != 0 || u16::decode(&mut reader)? != format - 2 {
                return Err(Error::invalid("Pool version, tokenizer or policy"));
            }
        }
        "Draw" => {
            if version(&mut reader, 1, 2)? == 1 {
                nacre_codec::exam::DrawReceipt::decode_exact(wire)?;
            } else if !nacre_rules::outcome::OutcomeDraw::possible_wire_length(wire.len() as u64) {
                return Err(Error::invalid("Draw 2 length"));
            }
        }
        "Scores" => {
            version(&mut reader, 1, 2)?;
            reader.take(64)?;
            let count = VarU64::decode(&mut reader)?.0;
            if count < 1544 || count > reader.remaining() as u64 / 9 {
                return Err(Error::invalid("Scores row count"));
            }
            if wire[0] == 1 && count != 1544 {
                return Err(Error::invalid("Scores 1 row count"));
            }
            let kinds = nacre_codec::exam::QUOTAS
                .iter()
                .enumerate()
                .flat_map(|(kind, &quota)| std::iter::repeat_n(kind as u8, quota as usize))
                .chain(std::iter::repeat(25));
            for kind in kinds.take(count as usize) {
                read_score(&mut reader, kind)?;
            }
            finish(&reader, kind)?;
        }
        "ExamResult" | "ItemDispute" => {
            let column = version(&mut reader, 2, 3)?;
            reader.take(if kind == "ExamResult" { 96 } else { 32 })?;
            read_node_item(&mut reader, column == 3, None)?;
            if kind == "ItemDispute" {
                ListProof::decode(&mut reader)?;
            }
            finish(&reader, kind)?;
        }
        "ExamBridge" => {
            nacre_rules::outcome::ExamBridge::decode_exact(wire)?;
        }
        "Ancestry" => {
            let column = version(&mut reader, 6, 7)?;
            Hash::decode(&mut reader)?;
            let count = VarU64::decode(&mut reader)?.0;
            if !(1..=128).contains(&count) {
                return Err(Error::invalid("ancestry page count"));
            }
            let mut last_version = 6;
            for _ in 0..count {
                let header = crate::blocks::Header::read_node_from(&mut reader)?;
                if header.version < last_version {
                    return Err(Error::invalid("ancestry version downgrade"));
                }
                last_version = header.version;
            }
            if last_version != column {
                return Err(Error::invalid("ancestry closing version"));
            }
            finish(&reader, kind)?;
        }
        "TxProof" | "ReceiptProof" => {
            let column = version(&mut reader, 2, 3)?;
            if kind == "ReceiptProof" && u16::decode(&mut reader)? != column {
                return Err(Error::invalid("mixed ReceiptProof/TxProof versions"));
            }
            Hash::decode(&mut reader)?;
            version(&mut reader, column - 1, column - 1)?;
            version(&mut reader, column - 1, column - 1)?;
        }
        "PartProof" => {
            version(&mut reader, 1, 1)?;
            Hash::decode(&mut reader)?;
            let len = VarU64::decode(&mut reader)?.0;
            if !(1..=1_048_576).contains(&len) {
                return Err(Error::invalid("part proof content size"));
            }
            reader.take(len as usize)?;
            ListProof::decode(&mut reader)?;
            finish(&reader, kind)?;
        }
        "ComparisonProof" => {
            let column = version(&mut reader, 1, 2)?;
            reader.take(128)?;
            if column == 2 {
                reader.take(16)?;
            }
            let count = VarU64::decode(&mut reader)?.0;
            let cap = if column == 2 { 31 } else { 1544 };
            if !(1..=cap).contains(&count) {
                return Err(Error::invalid("comparison proof count"));
            }
            for _ in 0..count {
                version(&mut reader, column + 1, column + 1)?;
                Hash::decode(&mut reader)?;
                read_node_item(&mut reader, column == 2, None)?;
                ListProof::decode(&mut reader)?;
            }
            finish(&reader, kind)?;
        }
        "Manifest" => {
            nacre_store::Manifest::decode(wire)?;
        }
        "ParameterTable" => {
            nacre_rules::ParameterTable::decode_exact(wire)?;
        }
        "Genesis" => {
            nacre_rules::Genesis::decode_exact(wire)?;
        }
        "RuleSet" => {
            nacre_rules::RuleSet::decode_exact(wire)?;
        }
        "UpgradeState" => {
            nacre_rules::UpgradeState::decode_exact(wire)?;
        }
        "Formats" => {
            nacre_rules::Formats::decode_exact(wire)?;
        }
        "RewardTable" => {
            nacre_rewards::RewardTable::decode_verified(wire)
                .map_err(|error| Error::invalid(error.to_string()))?;
        }
        "Declaration" | "EditPayload" => {
            version(&mut reader, 2, 2)?;
        }
        _ => validate_wire(Archive::Current, kind, wire)?,
    }
    Ok(())
}

pub(super) fn version(reader: &mut Reader<'_>, low: u16, high: u16) -> Result<u16> {
    let value = u16::decode(reader)?;
    if !(low..=high).contains(&value) {
        return Err(Error::invalid(format!(
            "record version {value}, expected {low}..={high}"
        )));
    }
    Ok(value)
}

pub(super) fn finish(reader: &Reader<'_>, name: &str) -> Result<()> {
    if reader.remaining() != 0 {
        return Err(Error::invalid(format!("trailing {name} bytes")));
    }
    Ok(())
}

pub(super) fn training_version(wire: &[u8]) -> Result<nacre_rules::trials::TrainingVersion> {
    use nacre_rules::trials::TrainingVersion;
    match version(&mut Reader::new(wire), 6, 7)? {
        6 => Ok(TrainingVersion::Prepared),
        _ => Ok(TrainingVersion::Active),
    }
}

pub(super) fn read_training_authority(reader: &mut Reader<'_>) -> Result<()> {
    let count = VarU64::decode(reader)?.0;
    if !(1..=131_072).contains(&count) {
        return Err(Error::invalid("training authority size"));
    }
    reader.take(count as usize)?;
    Ok(())
}

pub(super) fn read_node_receipt(reader: &mut Reader<'_>) -> Result<(Hash, u128)> {
    version(reader, 1, 1)?;
    let id = Hash::decode(reader)?;
    let status = u8::decode(reader)?;
    let action = Option::<u16>::decode(reader)?;
    u64::decode(reader)?;
    let burns = u128::decode(reader)?;
    u128::decode(reader)?;
    let count = VarU64::decode(reader)?.0;
    if status > 2 || action.is_some() != (status != 0) || count > 32 || (status != 0 && count != 0)
    {
        return Err(Error::invalid(
            "receipt status, failed action or event count",
        ));
    }
    for _ in 0..count {
        Hash::decode(reader)?;
        let len = VarU64::decode(reader)?.0;
        if len > 256 {
            return Err(Error::invalid("receipt event byte count"));
        }
        reader.take(len as usize)?;
    }
    Ok((id, burns))
}

pub(super) struct NodeItem<'a> {
    pub comparison: u64,
    pub position: u64,
    pub kind: u8,
    pub ordinal: u32,
    pub score: [&'a [u8]; 2],
    pub history: [&'a [u8]; 2],
    pub raw: &'a [u8],
}

pub(super) fn read_node_item<'a>(
    reader: &mut Reader<'a>,
    active: bool,
    outcome_cap: Option<usize>,
) -> Result<NodeItem<'a>> {
    let start = reader.remaining_bytes();
    let comparison = u64::decode(reader)?;
    let position = if active {
        u64::decode(reader)?
    } else {
        u64::from(u16::decode(reader)?)
    };
    let kind = u8::decode(reader)?;
    let ordinal = u32::decode(reader)?;
    let cap = match kind {
        0..=16 => 0,
        17..=24 => 64,
        25 if active => outcome_cap.unwrap_or(128 * 126),
        _ => return Err(Error::invalid("invalid item kind")),
    };
    let score = [read_score(reader, kind)?, read_score(reader, kind)?];
    let history = [read_history(reader, cap)?, read_history(reader, cap)?];
    Ok(NodeItem {
        comparison,
        position,
        kind,
        ordinal,
        score,
        history,
        raw: &start[..start.len() - reader.remaining()],
    })
}

pub(super) fn read_score<'a>(reader: &mut Reader<'a>, kind: u8) -> Result<&'a [u8]> {
    const F: u64 = 1 << 32;
    let score = reader.remaining_bytes();
    let value = u64::decode(reader)?;
    let expected = match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    };
    let bound = if kind <= 6 { 128 * 525 * F } else { F };
    if value > bound
        || (kind >= 17 && !matches!(value, 0 | F))
        || VarU64::decode(reader)?.0 != expected
    {
        return Err(Error::invalid("score value or check count"));
    }
    for _ in 0..expected {
        let check = u64::decode(reader)?;
        if check > F || (kind != 9 && !matches!(check, 0 | F)) {
            return Err(Error::invalid("score check value"));
        }
    }
    Ok(&score[..score.len() - reader.remaining()])
}

fn read_history<'a>(reader: &mut Reader<'a>, cap: usize) -> Result<&'a [u8]> {
    if cap == 0 {
        return Ok(&[]);
    }
    let history = reader.remaining_bytes();
    let count = VarU64::decode(reader)?.0;
    if count == 0 || count > cap as u64 {
        return Err(Error::invalid("item history count"));
    }
    let ids = reader.take(count as usize * 4)?;
    if ids
        .as_chunks::<4>()
        .0
        .iter()
        .any(|id| u32::from_le_bytes(*id) >= 154_880)
    {
        return Err(Error::invalid("item history vocabulary"));
    }
    Ok(&history[..history.len() - reader.remaining()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use serde_json::json;

    fn raw(kind: &str, tag: &str, wire: &[u8], prefix: &[u8], skip: usize) -> RawRecord {
        let mut preimage = prefix.to_vec();
        preimage.extend_from_slice(&wire[skip..]);
        RawRecord {
            kind: kind.into(),
            tag: tag.into(),
            id: hex(&match HashContext::try_from(tag) {
                Ok(context) => h(context, &preimage),
                Err(_) => h_fixture_unchecked(tag, &preimage),
            }),
            nbe: hex(wire),
            inputs: Metadata(BTreeMap::new()),
            prefix: hex(prefix),
            skip,
        }
    }

    fn dispute() -> Vec<u8> {
        let mut wire = vec![0; 432];
        wire[0] = 1;
        wire
    }

    #[test]
    fn generation_accepts_a_short_stop_and_requires_an_exact_count() {
        let mut wire = vec![1];
        wire.extend_from_slice(&154820u32.to_le_bytes());
        wire.push(0);
        let authenticate =
            |wire: &[u8]| Record::authenticate(raw("Generation", "t1/Generation", wire, &[], 0));
        assert!(authenticate(&wire).is_ok());
        assert!(authenticate(&wire[..5]).is_err());
        assert!(authenticate(&[0, 0]).is_err());
        wire[0] = 2;
        assert!(authenticate(&wire).is_err());
        wire[0] = 1;
        wire.push(0);
        assert!(authenticate(&wire).is_err());
    }

    #[test]
    fn generation_checks_vocabulary_and_first_stop() {
        let accept = |ids: &[u32], reason: u8| {
            let mut wire = vec![ids.len() as u8];
            for id in ids {
                wire.extend_from_slice(&id.to_le_bytes());
            }
            wire.push(reason);
            Record::authenticate(raw("Generation", "t1/Generation", &wire, &[], 0)).is_ok()
        };
        assert!(accept(&[154879; 64], 1));
        assert!(accept(&[0, 154827], 0));
        assert_eq!(
            [
                accept(&[0], 0),
                accept(&[154880], 1),
                accept(&[154820, 154827], 0),
                accept(&[154829], 1),
                accept(&[0; 65], 1),
            ],
            [false; 5]
        );
    }

    #[test]
    fn altered_bytes_truncated_hex_and_wrong_id() {
        let mut wire = dispute();
        let mut wrong = raw("ItemDispute", "transport-object", &wire, &[1, 0, 70], 0);
        assert!(
            Record::authenticate(raw(
                "ItemDispute",
                "transport-object",
                &wire,
                &[1, 0, 70],
                0
            ))
            .is_ok()
        );
        wire[5] = 10;
        wrong.nbe = hex(&wire);
        assert!(
            Record::authenticate(wrong)
                .unwrap_err()
                .to_string()
                .contains("ID mismatch")
        );
        let mut wrong = raw("ItemDispute", "transport-object", &wire, &[1, 0, 70], 0);
        wrong.nbe.pop();
        assert!(Record::authenticate(wrong).is_err());
        let mut wrong = raw("ItemDispute", "transport-object", &wire, &[1, 0, 70], 0);
        wrong.id.truncate(62);
        assert!(Record::authenticate(wrong).is_err());
        // Even self-consistent hashes cannot authorize a malformed length.
        wire.pop();
        assert!(
            Record::authenticate(raw(
                "ItemDispute",
                "transport-object",
                &wire,
                &[1, 0, 70],
                0
            ))
            .is_err()
        );
    }

    #[test]
    fn type_tag_and_prefix_are_independent_of_supplied_hash() {
        let wire = dispute();
        for prefix in [&[][..], &[1, 0, 4], &[2, 0, 70], &[1, 0, 70, 0]] {
            assert!(
                Record::authenticate(raw("ItemDispute", "transport-object", &wire, prefix, 0))
                    .is_err()
            );
        }
        assert!(Record::authenticate(raw("ItemDispute", "t1/ItemDispute", &wire, &[], 0)).is_err());
        assert!(
            Record::authenticate(raw(
                "ItemDispute",
                "transport-object",
                &wire,
                &[1, 0, 70],
                1
            ))
            .is_err()
        );
        assert!(Record::authenticate(raw("Unknown", "t1/Unknown", &wire, &[], 0)).is_err());
        let local = raw("PairedTest", "t1/PairedTest", &[0; 18], &[], 0);
        assert!(Record::authenticate(local).is_ok());
    }

    #[test]
    fn chunk_skip_is_exact_canonical_transfer_framing() {
        let chunk = nacre_store::Chunk::new(1f32.to_le_bytes().to_vec()).unwrap();
        let wire = chunk.encode().unwrap();
        assert_eq!(wire.len(), 7);
        assert!(Record::authenticate(raw("Chunk", "chunk", &wire, &[], 3)).is_ok());
        for wrong in [0, 2, 4, wire.len()] {
            assert!(Record::authenticate(raw("Chunk", "chunk", &wire, &[], wrong)).is_err());
        }
        let mut wrong = raw("Chunk", "chunk", &wire, &[], 3);
        wrong.skip = usize::MAX;
        assert!(Record::authenticate(wrong).is_err());
        // The raw field still hashes correctly, but its NBE count is nonminimal.
        let mut nonminimal = vec![1, 0, 0x84, 0];
        nonminimal.extend_from_slice(chunk.data());
        assert!(Record::authenticate(raw("Chunk", "chunk", &nonminimal, &[], 4)).is_err());
        assert!(
            Record::authenticate(raw("Chunk", "chunk", &[1, 0, 4, 0, 0, 0, 0], &[], 3)).is_err()
        );
        let mut extra = wire;
        extra.push(0);
        assert!(Record::authenticate(raw("Chunk", "chunk", &extra, &[], 3)).is_err());
    }

    #[test]
    fn record_json_requires_fixed_shape_and_unique_fields() {
        let wire = dispute();
        let record = raw("ItemDispute", "transport-object", &wire, &[1, 0, 70], 0);
        let value = json!({
            "type": record.kind, "tag": record.tag, "id": record.id,
            "nbe": record.nbe, "prefix": record.prefix, "inputs": {},
        });
        assert!(serde_json::from_value::<RawRecord>(value.clone()).is_ok());
        let mut wrong = value.clone();
        wrong["unknown"] = json!(0);
        assert!(serde_json::from_value::<RawRecord>(wrong).is_err());
        let mut wrong = value.clone();
        wrong.as_object_mut().unwrap().remove("inputs");
        assert!(serde_json::from_value::<RawRecord>(wrong).is_err());
        let mut wrong = value.clone();
        wrong["skip"] = json!(-1);
        assert!(serde_json::from_value::<RawRecord>(wrong).is_err());
        let mut wrong = value.clone();
        wrong["prefix"] = json!(null);
        assert!(serde_json::from_value::<RawRecord>(wrong).is_err());
        let serialized = value.to_string();
        let duplicate = serialized.replace("\"inputs\":{}", "\"inputs\":{},\"inputs\":{}");
        assert!(serde_json::from_str::<RawRecord>(&duplicate).is_err());
        let nested = serialized.replace("\"inputs\":{}", "\"inputs\":{\"a\":{\"b\":1,\"b\":2}}");
        assert!(serde_json::from_str::<RawRecord>(&nested).is_err());
    }
}
