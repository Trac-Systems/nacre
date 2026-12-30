//! Rule commitments and the versioned format catalog from 10 §§1–2.

use std::collections::BTreeSet;

use nacre_codec::{
    Decode, Encode, Error, Hash, HashContext, List, Reader, h, hash_object, impl_nbe_enum,
    impl_nbe_struct,
};
use sha2::{Digest, Sha256};

use crate::require_version;

pub const MAX_DOCUMENT_BYTES: usize = 1_048_576;
macro_rules! definitions {
    ($($name:literal $(in $dir:literal)?),+ $(,)?) => {
        pub const DEFINITION_FILES: [&str; 16] = [$($name),+];
        /// Specification paths for the answer-credit replay. Keep the published filenames unchanged.
        pub const DEFINITION_PATHS: [&str; 16] = [$(concat!($($dir,)? $name)),+];
        const DEFINITION_BYTES: [&[u8]; 16] = [$(include_bytes!(concat!("../../../spec/", $($dir,)? $name))),+];
    };
}
definitions![
    "00-conventions.md",
    "01-model.md",
    "02-manifest.md",
    "03-scorer.md",
    "04-edits.md",
    "05-exam.md" in "frozen/d24/",
    "06-consensus.md" in "frozen/d24/",
    "07-rewards.md",
    "08-transactions.md",
    "09-crypto.md",
    "10-upgrades.md" in "frozen/d24/",
    "11-p2p.md",
    "12-node.md" in "frozen/d24/",
    "13-interfaces.md" in "frozen/d24/",
    "14-inference-market.md",
    "15-incentives.md" in "frozen/d24/",
];
pub const FORMAT_VERSIONS: [u16; 16] = [8, 3, 5, 6, 7, 8, 8, 8, 8, 8, 9, 8, 8, 8, 5, 8];
pub const SOURCE_REVISION: Hash = [
    0x8a, 0x3f, 0xd8, 0xdf, 0x99, 0x94, 0x32, 0x94, 0x9c, 0x12, 0x2f, 0x8c, 0xfe, 0xcd, 0x65, 0xc3,
    0xe2, 0xaf, 0xfd, 0x70, 0x99, 0xf0, 0x90, 0x05, 0x60, 0xf5, 0x88, 0x75, 0x7e, 0xe0, 0x27, 0x04,
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleSet {
    pub predecessor: Hash,
    pub spec_hash: Hash,
    pub formats: Hash,
    pub parameters: Hash,
    pub tokenizer: Hash,
    pub scorer: Hash,
    pub pool: Hash,
    pub guards: Hash,
    pub reward_table: Hash,
    pub bridge: Option<Hash>,
}

impl_versioned_struct!(1, RuleSet {
    predecessor: Hash,
    spec_hash: Hash,
    formats: Hash,
    parameters: Hash,
    tokenizer: Hash,
    scorer: Hash,
    pool: Hash,
    guards: Hash,
    reward_table: Hash,
    bridge: Option<Hash>,
});

impl RuleSet {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::Rules, self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Format {
    pub file: u8,
    pub version: u16,
    pub definition: Hash,
}

impl_nbe_struct!(Format {
    file: u8,
    version: u16,
    definition: Hash
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Retirement {
    pub key_tag: u8,
    pub notice: u64,
    pub retire: u64,
    pub treatment: Hash,
}

impl_nbe_struct!(Retirement {
    key_tag: u8,
    notice: u64,
    retire: u64,
    treatment: Hash
});

/// The format-1 catalog always contains exactly one definition for each of
/// files 00–15. Future versions may be represented for staging. Activation
/// must establish implementation support and compatibility for each entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Formats {
    catalog: List<Format, 16>,
    pub vm: Option<Hash>,
    pub retirement: Option<Retirement>,
}

impl Formats {
    pub fn new(
        catalog: Vec<Format>,
        vm: Option<Hash>,
        retirement: Option<Retirement>,
    ) -> Result<Self, Error> {
        let catalog = List::new(catalog)?;
        if catalog.as_slice().len() != DEFINITION_FILES.len()
            || catalog
                .as_slice()
                .iter()
                .enumerate()
                .any(|(i, entry)| usize::from(entry.file) != i || entry.version == 0)
        {
            return Err(Error::InvalidValue("format catalog order or version"));
        }
        Ok(Self {
            catalog,
            vm,
            retirement,
        })
    }

    pub fn catalog(&self) -> &[Format] {
        self.catalog.as_slice()
    }

    pub fn hash(&self) -> Hash {
        hash_object(HashContext::Formats, self)
    }
}

impl Encode for Formats {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.catalog.encode(out);
        self.vm.encode(out);
        self.retirement.encode(out);
    }
}

impl Decode for Formats {
    const MIN_ENCODED_LEN: usize = 2 + 1 + 16 * Format::MIN_ENCODED_LEN + 2;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        require_version(reader, 1)?;
        let catalog = List::<Format, 16>::decode(reader)?.into_inner();
        let vm = Option::<Hash>::decode(reader)?;
        let retirement = Option::<Retirement>::decode(reader)?;
        Self::new(catalog, vm, retirement)
    }
}

/// Commit the exact genesis source documents. The caller obtains the raw
/// documents from its pinned network revision, including the publication
/// report when required by 05. No Markdown transformation is performed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenesisDocuments {
    spec_hash: Hash,
    formats: Formats,
    source_revision: Hash,
}

impl GenesisDocuments {
    /// Reproduce the pinned definitions without a source checkout at runtime.
    pub fn pinned() -> Result<Self, Error> {
        let documents =
            Self::from_raw(include_bytes!("../../../spec/README.md"), DEFINITION_BYTES)?;
        documents.verify_source_revision(SOURCE_REVISION)?;
        Ok(documents)
    }

    /// Form the frozen catalog from the spec document followed by all 16
    /// definition documents with the file selectors in 10 §2.
    /// The returned SHA-256 pin uses the tiny replay's
    /// length-prefixed source revision scheme (10 §2), separate from NBE IDs.
    pub fn from_raw(spec: &[u8], definitions: [&[u8]; 16]) -> Result<Self, Error> {
        let documents = Self::from_raw_with_versions(spec, definitions, FORMAT_VERSIONS)?;
        check_randomx_pin(definitions[6])?;
        Ok(documents)
    }

    /// Rebuild the preceding tiny archive's definition commitments.
    pub fn from_archived_raw(spec: &[u8], definitions: [&[u8]; 16]) -> Result<Self, Error> {
        Self::from_raw_with_versions(
            spec,
            definitions,
            [2, 1, 2, 2, 2, 3, 2, 2, 2, 2, 3, 2, 2, 2, 2, 2],
        )
    }

    fn from_raw_with_versions(
        spec: &[u8],
        definitions: [&[u8]; 16],
        versions: [u16; 16],
    ) -> Result<Self, Error> {
        check_document(spec)?;
        let mut revision = Sha256::new();
        let mut catalog = Vec::with_capacity(DEFINITION_FILES.len());
        revision.update((spec.len() as u64).to_le_bytes());
        revision.update(spec);
        for (i, raw) in definitions.into_iter().enumerate() {
            check_document(raw)?;
            revision.update((raw.len() as u64).to_le_bytes());
            revision.update(raw);
            catalog.push(Format {
                file: i as u8,
                version: versions[i],
                definition: h(HashContext::FormatDefinition, raw),
            });
        }
        Ok(Self {
            spec_hash: h(HashContext::UpgradeSpec, spec),
            formats: Formats::new(catalog, None, None)?,
            source_revision: revision.finalize().into(),
        })
    }

    pub fn spec_hash(&self) -> Hash {
        self.spec_hash
    }

    pub fn formats(&self) -> &Formats {
        &self.formats
    }

    pub fn source_revision(&self) -> Hash {
        self.source_revision
    }

    pub fn verify_source_revision(&self, expected: Hash) -> Result<(), Error> {
        if self.source_revision != expected {
            return Err(Error::InvalidValue("source revision SHA-256"));
        }
        Ok(())
    }
}

fn check_randomx_pin(definition: &[u8]) -> Result<(), Error> {
    let text = std::str::from_utf8(definition).map_err(|_| Error::InvalidUtf8)?;
    for (field, expected) in [
        ("| RandomXRelease |", "v2.0.1 |"),
        (
            "| RandomXCommit |",
            "aaafe71322df6602c21a5c72937ac284724ae561 |",
        ),
    ] {
        let mut rows = text
            .lines()
            .filter_map(|line| line.trim().strip_prefix(field));
        if rows.next().map(str::trim) != Some(expected) || rows.next().is_some() {
            return Err(Error::InvalidValue("unsupported RandomX source pin"));
        }
    }
    Ok(())
}

fn check_document(raw: &[u8]) -> Result<(), Error> {
    if raw.is_empty() {
        return Err(Error::InvalidValue("empty rule document"));
    }
    if raw.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::LengthLimit {
            length: raw.len() as u64,
            max: MAX_DOCUMENT_BYTES,
        });
    }
    std::str::from_utf8(raw).map_err(|_| Error::InvalidUtf8)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProposalStatus {
    Defined,
    Started,
    LockedIn,
}

impl_nbe_enum!(ProposalStatus { 0 => Defined, 1 => Started, 2 => LockedIn });

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalState {
    pub id: Hash,
    pub bit: u8,
    pub status: ProposalStatus,
    pub window_start: u64,
    pub yes: u128,
    pub total: u128,
    /// Consecutive complete windows of this proposal with sustained support.
    pub streak: u8,
    pub lock: Option<u64>,
    pub activation: Option<u64>,
    pub refunded: bool,
}

impl_nbe_struct!(ProposalState {
    id: Hash,
    bit: u8,
    status: ProposalStatus,
    window_start: u64,
    yes: u128,
    total: u128,
    streak: u8,
    lock: Option<u64>,
    activation: Option<u64>,
    refunded: bool,
});

impl ProposalState {
    /// `100 × yes ≥ 90 × total` over a complete window with positive total.
    /// A lock needs this in [`UpgradeTerms::streak`] consecutive windows.
    ///
    /// [`UpgradeTerms::streak`]: crate::UpgradeTerms
    pub fn lock_qualifies(&self) -> bool {
        self.total > 0 && self.yes >= self.total - self.total / 10
    }

    /// `10 × yes ≥ total` over a complete window with positive total.
    pub fn refund_qualifies(&self) -> bool {
        self.total > 0 && self.yes >= self.total.div_ceil(10)
    }

    /// Close one complete window of a Started proposal: sustained support
    /// in this window extends the streak and any other window ends it.
    pub fn close_window(&mut self) {
        self.streak = if self.lock_qualifies() {
            self.streak.saturating_add(1)
        } else {
            0
        };
    }

    /// 10 §3 lock qualification after [`Self::close_window`]: a Started
    /// proposal whose last `terms.streak` complete windows all qualified.
    pub fn locks(&self, terms: crate::UpgradeTerms) -> bool {
        self.status == ProposalStatus::Started && self.streak >= terms.streak.max(1)
    }
}

#[cfg(test)]
mod streak_tests {
    use super::*;
    use crate::UpgradeTerms;

    fn started() -> ProposalState {
        ProposalState {
            id: [7; 32],
            bit: 1,
            status: ProposalStatus::Started,
            window_start: 56_449,
            yes: 0,
            total: 0,
            streak: 0,
            lock: None,
            activation: None,
            refunded: false,
        }
    }

    fn close(row: &mut ProposalState, yes: u128, total: u128) {
        (row.yes, row.total) = (yes, total);
        row.close_window();
        (row.yes, row.total) = (0, 0);
    }

    #[test]
    fn a_window_below_ninety_percent_resets_sustained_support() {
        let founding = UpgradeTerms::FOUNDING;
        let mut row = started();
        close(&mut row, 90_000, 100_000);
        close(&mut row, 90_000, 100_000);
        assert_eq!(row.streak, 2);
        assert!(!row.locks(founding));
        close(&mut row, 89_999, 100_000);
        assert_eq!(row.streak, 0);
        assert!(!row.locks(founding));
        // A window without accepted gain does not qualify either.
        close(&mut row, 90_000, 100_000);
        close(&mut row, 0, 0);
        assert_eq!(row.streak, 0);
        // Three further qualifying windows are needed after the reset.
        for _ in 0..2 {
            close(&mut row, 90_000, 100_000);
            assert!(!row.locks(founding));
        }
        close(&mut row, 90_000, 100_000);
        assert!(row.locks(founding));

        // Small nonzero terms: two windows, reset by one missed window.
        let short = UpgradeTerms {
            bootstrap: 2_016,
            streak: 2,
        };
        let mut row = started();
        close(&mut row, 90_000, 100_000);
        close(&mut row, 89_999, 100_000);
        close(&mut row, 90_000, 100_000);
        assert!(!row.locks(short));
        close(&mut row, 90_000, 100_000);
        assert!(row.locks(short));
    }

    #[test]
    fn three_consecutive_qualifying_windows_lock_a_founding_proposal() {
        let founding = UpgradeTerms::FOUNDING;
        let mut row = started();
        for window in 1..=3 {
            assert!(!row.locks(founding));
            close(&mut row, 90_000, 100_000);
            assert_eq!(row.streak, window);
            // Without the founding rows the first qualifying window locks.
            assert!(row.locks(UpgradeTerms::default()));
        }
        assert!(row.locks(founding));
        let mut defined = row.clone();
        defined.status = ProposalStatus::Defined;
        assert!(!defined.locks(founding));
    }
}

/// Committed live proposals in numeric bit order. Window arithmetic, voting,
/// and branch-relative proposal admission are performed by the upgrade logic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeState {
    pub active: Hash,
    proposals: List<ProposalState, 32>,
}

impl UpgradeState {
    pub fn new(active: Hash, proposals: Vec<ProposalState>) -> Result<Self, Error> {
        let proposals = List::new(proposals)?;
        let rows = proposals.as_slice();
        let mut ids = BTreeSet::new();
        if rows.windows(2).any(|pair| pair[0].bit >= pair[1].bit)
            || rows
                .iter()
                .any(|p| p.bit >= 32 || p.yes > p.total || !ids.insert(p.id))
        {
            return Err(Error::InvalidValue("upgrade proposal state"));
        }
        Ok(Self { active, proposals })
    }

    pub fn genesis(active: Hash) -> Self {
        Self::new(active, Vec::new()).expect("empty proposal state")
    }

    pub fn proposals(&self) -> &[ProposalState] {
        self.proposals.as_slice()
    }

    pub fn hash(&self) -> Hash {
        hash_object(HashContext::UpgradeState, self)
    }
}

impl Encode for UpgradeState {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.active.encode(out);
        self.proposals.encode(out);
    }
}

impl Decode for UpgradeState {
    const MIN_ENCODED_LEN: usize = 35;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        require_version(reader, 1)?;
        let active = Hash::decode(reader)?;
        let proposals = List::<ProposalState, 32>::decode(reader)?.into_inner();
        Self::new(active, proposals)
    }
}

/// 10 §4 activation outcomes. Superseded (2) belongs only to UpgradeReceipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionOutcome {
    Active,
    Failed,
    Rejected,
}

impl_nbe_enum!(TransitionOutcome { 0 => Active, 1 => Failed, 3 => Rejected });

/// Version-2 scheduled activation result before ordinary edits. The upgrade
/// logic derives the effective rules, model and minimum from the actual parent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transition {
    pub proposal: Hash,
    pub artifact: Option<Hash>,
    pub outcome: TransitionOutcome,
    pub rules: Hash,
    pub model: Hash,
    pub minimum: u128,
}

impl Transition {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::Transition, self)
    }
}

impl Encode for Transition {
    fn encode(&self, out: &mut Vec<u8>) {
        2u16.encode(out);
        self.proposal.encode(out);
        self.artifact.encode(out);
        self.outcome.encode(out);
        self.rules.encode(out);
        self.model.encode(out);
        self.minimum.encode(out);
    }
}

impl Decode for Transition {
    const MIN_ENCODED_LEN: usize = 116;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        require_version(reader, 2)?;
        Ok(Self {
            proposal: Hash::decode(reader)?,
            artifact: Option::<Hash>::decode(reader)?,
            outcome: TransitionOutcome::decode(reader)?,
            rules: Hash::decode(reader)?,
            model: Hash::decode(reader)?,
            minimum: u128::decode(reader)?,
        })
    }
}

/// Commitment and Reveal version under the safety profile.
pub const PLEDGED_VERSION: u16 = 8;

/// The Commitment 8 core through stamp. It inserts the author pledge
/// `deposit` and `repair_only` between fee and stamp. The signed record
/// appends `author_auth`, the optional sponsor and `risk_auth`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PledgedCore<'a> {
    pub context: crate::trials::TrainingContext,
    pub rules: Hash,
    pub pool: Hash,
    pub author: Hash,
    pub payer: Hash,
    pub hidden: Hash,
    pub bounty: Option<Hash>,
    pub expected: Option<Hash>,
    /// Complete canonical Declaration bytes.
    pub declaration: &'a [u8],
    pub fee: u128,
    pub deposit: u128,
    pub repair_only: bool,
    pub stamp: u64,
}

/// Byte offsets inside the Commitment 8 core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PledgedOffsets {
    pub declaration: usize,
    pub fee: usize,
    pub deposit: usize,
    pub repair_only: usize,
    pub stamp: usize,
    pub len: usize,
}

impl<'a> PledgedCore<'a> {
    /// Decode the core through stamp, leaving the proofs unread. The 04
    /// decoder must consume exactly one declaration.
    pub fn decode_prefix<E: From<Error>>(
        reader: &mut Reader<'a>,
        decode_declaration: impl FnOnce(&mut Reader<'a>) -> Result<(), E>,
    ) -> Result<Self, E> {
        require_version(reader, PLEDGED_VERSION)?;
        let net = (u32::decode(reader)?, u32::decode(reader)?);
        if net.0 == 0 {
            return Err(Error::InvalidValue("training network").into());
        }
        let context = crate::trials::TrainingContext {
            net,
            anchor: Hash::decode(reader)?,
            start: u64::decode(reader)?,
            trial: u64::decode(reader)?,
        };
        let rules = Hash::decode(reader)?;
        let pool = Hash::decode(reader)?;
        let author = Hash::decode(reader)?;
        let payer = Hash::decode(reader)?;
        let hidden = Hash::decode(reader)?;
        let bounty = Option::decode(reader)?;
        let expected = Option::decode(reader)?;
        let remaining = reader.remaining_bytes();
        decode_declaration(reader)?;
        let declaration = &remaining[..remaining.len() - reader.remaining()];
        Ok(Self {
            context,
            rules,
            pool,
            author,
            payer,
            hidden,
            bounty,
            expected,
            declaration,
            fee: u128::decode(reader)?,
            deposit: u128::decode(reader)?,
            repair_only: bool::decode(reader)?,
            stamp: u64::decode(reader)?,
        })
    }

    /// The entire core through stamp, hashed under commit-stamp and
    /// commit-core and signed by commit-sign, commit-pay and safety-pledge.
    pub fn wire(self) -> Vec<u8> {
        let mut wire = Vec::with_capacity(self.offsets().len);
        PLEDGED_VERSION.encode(&mut wire);
        self.context.net.0.encode(&mut wire);
        self.context.net.1.encode(&mut wire);
        self.context.anchor.encode(&mut wire);
        self.context.start.encode(&mut wire);
        self.context.trial.encode(&mut wire);
        for id in [self.rules, self.pool, self.author, self.payer, self.hidden] {
            id.encode(&mut wire);
        }
        self.bounty.encode(&mut wire);
        self.expected.encode(&mut wire);
        wire.extend(self.declaration);
        self.fee.encode(&mut wire);
        self.deposit.encode(&mut wire);
        self.repair_only.encode(&mut wire);
        self.stamp.encode(&mut wire);
        wire
    }

    pub fn offsets(&self) -> PledgedOffsets {
        let options =
            32 * (usize::from(self.bounty.is_some()) + usize::from(self.expected.is_some()));
        let declaration = 220 + options;
        let fee = declaration + self.declaration.len();
        PledgedOffsets {
            declaration,
            fee,
            deposit: fee + 16,
            repair_only: fee + 32,
            stamp: fee + 33,
            len: fee + 41,
        }
    }

    pub fn stamp_id(self) -> Hash {
        h(HashContext::CommitStamp, &self.wire())
    }

    pub fn core_id(self) -> Hash {
        h(HashContext::CommitCore, &self.wire())
    }
}

/// The Reveal 8 core keeps the 230-byte layout of earlier versions.
pub fn pledged_reveal_wire(core: crate::trials::RevealCore) -> Vec<u8> {
    let mut wire = core.wire_for(crate::trials::TrainingVersion::Active);
    wire[..2].copy_from_slice(&PLEDGED_VERSION.to_le_bytes());
    wire
}
