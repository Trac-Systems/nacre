//! 05 and 08 §6.6. Seal principal and novelty are derived from authenticated
//! history. They travel with the ledger snapshot but never enter the sparse tree.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use nacre_codec::{
    BoundedBytes, BoundedString, Decode, Encode, Error, Hash, HashContext, List, Reader, Versioned,
    h, impl_nbe_struct,
};

use crate::TrainingAttempt;

pub const EXAM_POSTS: usize = 4;
pub const EXAM_DELAY: usize = 2;
pub const EXAM_POST_BYTES: usize = 32768;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExamSeal {
    pub base: Hash,
    pub kind: u8,
    pub digest: Hash,
    pub deposit: u128,
}

impl_nbe_struct!(ExamSeal {
    base: Hash,
    kind: u8,
    digest: Hash,
    deposit: u128
});

#[derive(Clone, Debug)]
struct Source {
    corpus: BoundedString<128>,
    uri: BoundedString<2048>,
    revision: BoundedString<256>,
    license: BoundedString<64>,
    license_uri: BoundedString<2048>,
    notices: Hash,
    provenance: Hash,
    original: Hash,
    transform: BoundedString<4096>,
}
impl_nbe_struct!(Source {
    corpus: BoundedString<128>, uri: BoundedString<2048>, revision: BoundedString<256>,
    license: BoundedString<64>, license_uri: BoundedString<2048>, notices: Hash, provenance: Hash,
    original: Hash, transform: BoundedString<4096>,
});

#[derive(Clone, Debug)]
pub struct ExamOpen {
    pub seal: Hash,
    salted: Vec<u8>,
    base: Hash,
    kind: u8,
    source: Source,
    original: Vec<u8>,
    notices: Vec<u8>,
    provenance: Vec<u8>,
    tokens: Vec<u32>,
    deposit: u128,
    pub length: usize,
}

fn blob_id(data: &[u8]) -> Hash {
    let mut blob = vec![1, 0];
    nacre_codec::VarU64(data.len() as u64).encode(&mut blob);
    blob.extend_from_slice(data);
    h(HashContext::ExamBlob, &blob)
}

/// Step 1 of 05's comparison copy. CR and LF collapse in the same run.
fn normalized_id(bytes: &[u8]) -> Hash {
    let mut copy = Vec::new();
    let mut space = false;
    for &byte in bytes {
        if matches!(byte, 9..=13 | 32) {
            space = !copy.is_empty();
        } else {
            if space {
                copy.push(32);
            }
            copy.push(byte);
            space = false;
        }
    }
    blob_id(&copy)
}

/// The base-history owner looks up family/rendered/normalized IDs and exact
/// token sequences. The tokenizer must be the pinned 01 plain-document encoder.
/// Return an error for missing support or inputs, never a mismatch verdict.
pub trait ExamChecks {
    fn duplicate(&self, original: Hash, normalized: Hash, tokens: &[u32]) -> Result<bool, Error>;
    fn tokenize(&self, text: &str) -> Result<Vec<u32>, Error>;
}

impl ExamOpen {
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let seal = Hash::decode(reader)?;
        let signed = reader.remaining_bytes();
        reader.take(32)?; // salt
        let base = Hash::decode(reader)?;
        let kind = u8::decode(reader)?;
        if kind > 6 {
            return Err(Error::InvalidValue("exam loss kind"));
        }
        let start = reader.remaining();
        let source = Versioned::<Source, 1>::decode(reader)?.0;
        if start - reader.remaining() > 4096 {
            return Err(Error::InvalidValue("exam source size"));
        }
        let original = Versioned::<BoundedBytes<8192>, 1>::decode(reader)?
            .0
            .into_inner();
        let notices = Versioned::<BoundedBytes<4096>, 1>::decode(reader)?
            .0
            .into_inner();
        let provenance = Versioned::<BoundedBytes<4096>, 1>::decode(reader)?
            .0
            .into_inner();
        let tokens = List::<u32, 4096>::decode(reader)?.into_inner();
        let deposit = u128::decode(reader)?;
        let bytes = &signed[..signed.len() - reader.remaining()];
        let length = 1 + 32 + bytes.len();
        if length > EXAM_POST_BYTES {
            return Err(Error::InvalidValue("exam opening size"));
        }
        Ok(Self {
            seal,
            salted: bytes.to_vec(),
            base,
            kind,
            source,
            original,
            notices,
            provenance,
            tokens,
            deposit,
            length,
        })
    }

    pub fn from_action(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        if u8::decode(&mut reader)? != 57 {
            return Err(Error::InvalidValue("expected ExamOpen"));
        }
        let open = Self::read(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(open)
    }

    pub fn exact_action(&self, bytes: &[u8]) -> bool {
        bytes.first() == Some(&57)
            && bytes.get(1..33) == Some(self.seal.as_slice())
            && bytes.get(33..) == Some(self.salted.as_slice())
    }

    pub fn terms(&self) -> ExamSeal {
        ExamSeal {
            base: self.base,
            kind: self.kind,
            digest: h(HashContext::ExamSeal, &self.salted),
            deposit: self.deposit,
        }
    }

    pub fn matches(&self, escrow: &SealEscrow) -> bool {
        self.length == escrow.length && self.terms() == escrow.terms
    }

    pub fn verify(&self, ledger: &crate::Ledger, checks: &impl ExamChecks) -> Result<bool, Error> {
        let original = blob_id(&self.original);
        let normalized = normalized_id(&self.original);
        let novelty = &ledger.seals.novelty;
        if !self.eligible()
            || novelty.originals.contains(&original)
            || novelty.normalized.contains(&normalized)
            || novelty.tokens.contains(self.tokens.as_slice())
            || checks.duplicate(original, normalized, &self.tokens)?
        {
            return Ok(false);
        }
        self.valid_preimages(checks)
    }

    pub fn disclosure(&self) -> String {
        use std::fmt::Write as _;
        let mut salt = String::with_capacity(64);
        for byte in &self.salted[..32] {
            let _ = write!(salt, "{byte:02x}");
        }
        format!(
            "Salt {salt}\nSource {:?}\nOriginal {:?}\nNotices {:?}\nProvenance {:?}\nTokens {:?}",
            self.source,
            String::from_utf8_lossy(&self.original),
            String::from_utf8_lossy(&self.notices),
            String::from_utf8_lossy(&self.provenance),
            self.tokens,
        )
    }

    fn eligible(&self) -> bool {
        let source = &self.source;
        let license = match source.license.as_str() {
            "Public-Domain" | "CC0-1.0" | "CC-BY-4.0" | "CC-BY-SA-4.0" | "ODC-By-1.0" => true,
            "MIT" | "BSD-2-Clause" | "BSD-3-Clause" | "Apache-2.0" => self.kind == 1,
            _ => false,
        };
        let mut provenance = Reader::new(&self.provenance);
        license
            && !source.corpus.as_str().is_empty()
            && !source.uri.as_str().is_empty()
            && !source.revision.as_str().is_empty()
            && !source.license_uri.as_str().is_empty()
            && source.transform.as_str() == "verbatim"
            && !self.original.is_empty()
            && !self.notices.is_empty()
            && self.tokens.len() >= if self.kind == 6 { 2048 } else { 160 }
            && self.tokens.iter().all(|&id| id < 154880)
            && matches!(u16::decode(&mut provenance), Ok(1))
            && matches!(u8::decode(&mut provenance), Ok(0 | 1))
            && BoundedString::<4091>::decode_exact(provenance.remaining_bytes())
                .is_ok_and(|report| !report.as_str().is_empty())
    }

    pub(crate) fn agrees(
        &self,
        escrow: &SealEscrow,
        checks: &impl ExamChecks,
    ) -> Result<bool, Error> {
        if self.terms().digest != escrow.terms.digest {
            return Ok(false);
        }
        self.valid_preimages(checks)
    }

    fn valid_preimages(&self, checks: &impl ExamChecks) -> Result<bool, Error> {
        if blob_id(&self.original) != self.source.original
            || blob_id(&self.notices) != self.source.notices
            || blob_id(&self.provenance) != self.source.provenance
        {
            return Ok(false);
        }
        let Ok(text) = std::str::from_utf8(&self.original) else {
            return Ok(false);
        };
        Ok(checks.tokenize(text)? == self.tokens)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealEscrow {
    pub sender: Hash,
    pub terms: ExamSeal,
    pub price: u128,
    pub maturity: u64,
    pub length: usize,
    pub sealed_at: u64,
    pub assigned: Option<(TrainingAttempt, u64)>,
    deadline: u64,
    period: u64,
}

impl SealEscrow {
    pub fn deadline(&self) -> u64 {
        self.deadline
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SealIndex {
    pending: BTreeMap<Hash, SealEscrow>,
    base: Option<Hash>,
    period: u64,
    view: Vec<Hash>,
    views: BTreeMap<u64, Vec<Hash>>,
    cancelled_through: u64,
    // Ordinary payments and failed attempts share the immutable history.
    novelty: Arc<Novelty>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Novelty {
    originals: BTreeSet<Hash>,
    normalized: BTreeSet<Hash>,
    tokens: BTreeSet<Arc<[u32]>>,
}

impl SealIndex {
    pub(crate) fn capacity_bytes(
        &self,
        seen: &mut impl nacre_codec::SeenAddresses,
    ) -> (u128, u128) {
        let seals = self.pending.len() * (size_of::<(Hash, SealEscrow)>() + 24)
            + self.view.capacity() * size_of::<Hash>()
            + self
                .views
                .values()
                .map(|view| 64 + view.capacity() * size_of::<Hash>())
                .sum::<usize>();
        let mut novelty = 0;
        if seen.insert(Arc::as_ptr(&self.novelty) as usize) {
            novelty += (self.novelty.originals.len() + self.novelty.normalized.len()) * 56;
            for tokens in &self.novelty.tokens {
                novelty += 40;
                if seen.insert(tokens.as_ptr() as usize) {
                    novelty += std::mem::size_of_val(tokens.as_ref());
                }
            }
        }
        (seals as u128, novelty as u128)
    }

    pub(crate) fn principal(&self) -> Result<u128, Error> {
        self.pending.values().try_fold(0u128, |sum, seal| {
            sum.checked_add(seal.terms.deposit)
                .ok_or(Error::InvalidValue("exam escrow overflow"))
        })
    }

    pub(crate) fn escrow(&self, id: &Hash) -> Option<&SealEscrow> {
        self.pending.get(id)
    }

    pub(crate) fn active_escrow(&self, id: &Hash) -> Option<&SealEscrow> {
        self.escrow(id).filter(|seal| {
            seal.period == self.period
                && seal
                    .assigned
                    .is_some_and(|(attempt, _)| attempt.start > self.cancelled_through)
        })
    }

    pub(crate) fn blocks_close(&self, account: Hash) -> bool {
        self.pending.values().any(|seal| seal.sender == account)
    }

    pub(crate) fn next_count(&self) -> usize {
        self.pending
            .values()
            .filter(|s| s.assigned.is_none())
            .count()
    }

    pub(crate) fn view(&self) -> &[Hash] {
        &self.view
    }

    pub(crate) fn view_at(&self, start: u64) -> &[Hash] {
        self.views.get(&start).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn discard_view(&mut self, start: u64) {
        self.views.remove(&start);
    }

    /// The caller resolves actual trial starts from the checked ancestry.
    /// Keep the scheduled b even when the trial succeeds or is interrupted.
    pub(crate) fn begin(
        &mut self,
        height: u64,
        base: Hash,
        trial: Option<(TrainingAttempt, u64)>,
    ) -> Result<u128, Error> {
        if self.base != Some(base) {
            self.base = Some(base);
            self.period = height;
        }
        if trial.is_none() || trial.is_some_and(|(a, _)| a.start == height) {
            self.view.clear();
        }
        if trial.is_none() {
            self.cancelled_through = height;
            self.views.clear();
        }
        let mut burned = 0u128;
        for entry in self.pending.values_mut() {
            if entry.assigned.is_none()
                && entry.sealed_at.checked_add(1) == Some(height)
                && trial.is_some_and(|(a, _)| a.start == height)
            {
                entry.assigned = trial;
            }
            if entry.deadline < height {
                return Err(Error::InvalidValue("overdue seal"));
            }
            if entry.deadline == height {
                burned = burned
                    .checked_add(entry.terms.deposit)
                    .ok_or(Error::InvalidValue("exam burn overflow"))?;
            }
        }
        self.pending.retain(|_, s| s.deadline != height);
        Ok(burned)
    }

    pub(crate) fn insert(
        &mut self,
        id: Hash,
        sender: Hash,
        seal: ExamSeal,
        terms: &crate::SettlementParameters,
        height: u64,
    ) -> Result<bool, Error> {
        if self.pending.contains_key(&id) {
            return Err(Error::InvalidValue("duplicate seal"));
        }
        let Some(variable) = seal.deposit.checked_sub(terms.exam_deposit) else {
            return Ok(false);
        };
        let price = terms.deposit_rate;
        let length = variable / price;
        if Some(seal.base) != self.base
            || !variable.is_multiple_of(price)
            || !(1..=EXAM_POST_BYTES as u128).contains(&length)
            || u128::from(height)
                + u128::from(terms.trial_blocks)
                + u128::from(terms.commitment.maturity)
                > u128::from(u64::MAX)
        {
            return Ok(false);
        }
        self.pending.insert(
            id,
            SealEscrow {
                sender,
                terms: seal,
                price,
                maturity: terms.commitment.maturity,
                length: length as usize,
                sealed_at: height,
                assigned: None,
                deadline: height + terms.trial_blocks,
                period: self.period,
            },
        );
        Ok(true)
    }

    pub(crate) fn opening(
        &self,
        open: &ExamOpen,
        sender: Hash,
        trial: TrainingAttempt,
        checks: &impl ExamChecks,
    ) -> Result<Option<SealEscrow>, Error> {
        let Some(seal) = self.escrow(&open.seal) else {
            return Ok(None);
        };
        if !seal.assigned.is_some_and(|(a, _)| a == trial)
            || trial.start <= self.cancelled_through
            || seal.period != self.period
            || sender != seal.sender
            || open.base != seal.terms.base
            || open.kind != seal.terms.kind
            || open.deposit != seal.terms.deposit
            || open.length != seal.length
            || !open.eligible()
        {
            return Ok(None);
        }
        let original = blob_id(&open.original);
        let normalized = normalized_id(&open.original);
        if self.novelty.originals.contains(&original)
            || self.novelty.normalized.contains(&normalized)
            || self.novelty.tokens.contains(open.tokens.as_slice())
            || checks.duplicate(original, normalized, &open.tokens)?
        {
            return Ok(None);
        }
        Ok(Some(*seal))
    }

    pub(crate) fn consume(&mut self, open: &ExamOpen, tx: Hash, agreed: bool) {
        let seal = self.pending.remove(&open.seal).expect("checked exam seal");
        if agreed {
            self.view.push(tx);
            let (attempt, _) = seal.assigned.expect("assigned exam seal");
            self.views.entry(attempt.start).or_default().push(tx);
            let history = Arc::make_mut(&mut self.novelty);
            history.originals.insert(blob_id(&open.original));
            history.normalized.insert(normalized_id(&open.original));
            history.tokens.insert(Arc::from(open.tokens.as_slice()));
        }
    }
}
