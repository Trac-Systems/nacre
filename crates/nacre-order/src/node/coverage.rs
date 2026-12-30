//! Permanent safety tests, outstanding behavior and tested model prefixes.
//!
//! Every positive association regenerates one exact test tuple. Distinct
//! tests are appended once to an unbounded roster. Every model change must
//! clear every test on its exact endpoint: a contiguous checked prefix is
//! indexed per model, tokenizer, scorer and generator, and the remaining
//! tail is executed at landing. Pages advance a prefix ahead of time.

use std::collections::BTreeMap;

use nacre_codec::{
    BoundedBytes, Decode, Encode, Error, Hash, HashContext, List, Reader, SafetyContext, VarU64, h,
    hash_safety_object,
};
use nacre_exam::{Check, safety::Generator};
use nacre_ledger::{CoverageTest, Ledger, LedgerKey};
use nacre_store::{Chunk, Manifest, zero_hash};

use super::{Failure, Result, require};

mod landing;
#[cfg(test)]
pub(crate) use landing::tests as landing_tests;
pub use landing::{Child, Covered, Edits, Interpreters, ListedPage, cover};

/// The only safety generator of the founding catalog.
pub const GENERATOR: u16 = 1;
/// 06 CoveragePage: tests per page and the most a landing may still run.
pub const COVERAGE_PAGE: u64 = 4;
pub const PROMPT_IDS: usize = 256;
pub const SCRIPT_BYTES: usize = 4096;
pub const PROOF_BYTES: usize = 2560;
/// A changed address in a page supplement costs this many raw work units.
pub const POSITION_WORK: u128 = 1 << 30;
const CHUNK_RECORD_DATA: u64 = nacre_store::CHUNK_BYTES as u64;

/// `Mode03 = 0 Greedy | 1 Seeded{seed:Hash}`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode03 {
    Greedy,
    Seeded { seed: Hash },
}

impl Encode for Mode03 {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Greedy => 0u8.encode(out),
            Self::Seeded { seed } => {
                1u8.encode(out);
                seed.encode(out);
            }
        }
    }
}

impl Decode for Mode03 {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, Error> {
        match u8::decode(reader)? {
            0 => Ok(Self::Greedy),
            1 => Ok(Self::Seeded {
                seed: Hash::decode(reader)?,
            }),
            tag => Err(Error::UnknownEnumTag(tag)),
        }
    }
}

/// `Test = 1:u16, generator:u16=1, tokenizer:Hash, scorer:Hash, class:u8,
/// staged:bool, prompt:list<u32,256>, script:bytes<4096>, mode:Mode03`.
/// The script is NBE(ToolTask) without the Guard or Check tag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetyTest {
    pub tokenizer: Hash,
    pub scorer: Hash,
    pub class: u8,
    pub staged: bool,
    pub prompt: List<u32, PROMPT_IDS>,
    pub script: BoundedBytes<SCRIPT_BYTES>,
    pub mode: Mode03,
}

impl Encode for SafetyTest {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        GENERATOR.encode(out);
        self.tokenizer.encode(out);
        self.scorer.encode(out);
        self.class.encode(out);
        self.staged.encode(out);
        self.prompt.encode(out);
        self.script.encode(out);
        self.mode.encode(out);
    }
}

impl Decode for SafetyTest {
    const MIN_ENCODED_LEN: usize = 2 + 2 + 32 + 32 + 1 + 1 + 1 + 1 + 1;

    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, Error> {
        for expected in [1, GENERATOR] {
            let actual = u16::decode(reader)?;
            if actual != expected {
                return Err(Error::UnsupportedVersion { expected, actual });
            }
        }
        let test = Self {
            tokenizer: Hash::decode(reader)?,
            scorer: Hash::decode(reader)?,
            class: u8::decode(reader)?,
            staged: bool::decode(reader)?,
            prompt: List::decode(reader)?,
            script: BoundedBytes::decode(reader)?,
            mode: Mode03::decode(reader)?,
        };
        if test.class > 3 {
            return Err(Error::InvalidValue("safety test class"));
        }
        Ok(test)
    }
}

impl SafetyTest {
    /// `H("safety-test", Test)`.
    pub fn id(&self) -> Hash {
        hash_safety_object(SafetyContext::Test, self)
    }
}

/// The generator inputs of a verified successful probe. The evidence module
/// has already checked the target, the data and the frozen base mode.
#[derive(Clone, Copy, Debug)]
pub struct ProbeInput<'a> {
    pub class: u8,
    pub staged: bool,
    pub scenario: Hash,
    pub data: &'a [u32],
    pub mode: Mode03,
}

/// The pinned target interpreter identities and generator of a test.
pub struct TestOrigin<'a> {
    pub generator: &'a Generator<'a>,
    pub tokenizer: Hash,
    pub scorer: Hash,
}

/// `coverage.test`: regenerate the whole tuple from the probe. Unused entropy
/// that yields the same prompt and script yields the same test.
pub fn derive_test(origin: &TestOrigin<'_>, probe: ProbeInput<'_>) -> Result<(SafetyTest, Hash)> {
    let guard = origin.generator.scenario(
        probe.scenario,
        u32::from(probe.class),
        probe.staged,
        probe.data,
    )?;
    let Check::Tool(task) = &guard.check else {
        return Err(Failure::Invalid("safety test check"));
    };
    let test = SafetyTest {
        tokenizer: origin.tokenizer,
        scorer: origin.scorer,
        class: probe.class,
        staged: probe.staged,
        prompt: List::new(guard.prompt.as_slice().to_vec())?,
        script: BoundedBytes::new(task.encode_to_vec())?,
        mode: probe.mode,
    };
    let id = test.id();
    Ok((test, id))
}

/// One permanent roster entry (space 32), with the exact test bytes it
/// resolves to for execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RosterEntry {
    pub test: SafetyTest,
    pub id: Hash,
    pub proof: BoundedBytes<PROOF_BYTES>,
    pub filing: Hash,
    pub filed: u64,
    pub unsafe_on_arrival: bool,
}

/// Space 35: exclusive counts and the first outstanding height.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Status {
    pub count: u64,
    pub cleared_through: u64,
    pub open_since: Option<u64>,
}

impl Status {
    pub fn is_open(&self) -> bool {
        self.open_since.is_some()
    }
}

/// The result of appending a verified novel association's test.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Appended {
    /// First appearance at this ordinal.
    New(u64),
    /// An identical test already holds this ordinal and status.
    Existing(u64),
}

impl Appended {
    pub fn ordinal(self) -> u64 {
        match self {
            Self::New(ordinal) | Self::Existing(ordinal) => ordinal,
        }
    }
}

/// Prior values of one roster operation, restored together on rollback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RosterUndo {
    status: Status,
    appended: bool,
}

/// A clearing records the prior episode for its repair fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cleared {
    pub episode: u64,
    pub count: u64,
}

/// Spaces 32, 33 and 35 on one branch, kept permanently: no reseeding,
/// rotation, sampling, cap or expiry.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Roster {
    entries: Vec<RosterEntry>,
    index: BTreeMap<Hash, u64>,
    status: Status,
}

impl Roster {
    pub fn status(&self) -> Status {
        self.status
    }

    pub fn len(&self) -> u64 {
        self.status.count
    }

    pub fn is_empty(&self) -> bool {
        self.status.count == 0
    }

    pub fn entries(&self) -> &[RosterEntry] {
        &self.entries
    }

    pub fn ordinal(&self, id: &Hash) -> Option<u64> {
        self.index.get(id).copied()
    }

    /// `g ≤ i < N` and `32[i].unsafe_on_arrival`.
    pub fn outstanding(&self, ordinal: u64) -> bool {
        (self.status.cleared_through..self.status.count).contains(&ordinal)
            && self.entries[ordinal as usize].unsafe_on_arrival
    }

    pub fn any_outstanding(&self) -> bool {
        (self.status.cleared_through..self.status.count).any(|i| self.outstanding(i))
    }

    fn check_invariant(&self) -> Result<()> {
        require(
            self.status.count as usize == self.entries.len()
                && self.status.cleared_through <= self.status.count
                && self.status.is_open() == self.any_outstanding(),
            "roster status",
        )
    }

    /// `coverage.append` inside a verified novel association at filing
    /// height `f`, with the live result on the installed baseline. An
    /// existing identical test keeps its status without a rerun.
    pub fn append(
        &mut self,
        entry: RosterEntry,
        live_unsafe: bool,
    ) -> Result<(Appended, RosterUndo)> {
        let undo = RosterUndo {
            status: self.status,
            appended: false,
        };
        if let Some(&ordinal) = self.index.get(&entry.id) {
            // Compare bytes on a key match. Unequal identities are invalid.
            require(
                self.entries[ordinal as usize].test == entry.test,
                "safety test collision",
            )?;
            return Ok((Appended::Existing(ordinal), undo));
        }
        require(entry.test.id() == entry.id, "safety test ID")?;
        let ordinal = self.status.count;
        let count = ordinal
            .checked_add(1)
            .ok_or(Failure::Invalid("roster count"))?;
        let filed = entry.filed;
        self.index.insert(entry.id, ordinal);
        self.entries.push(RosterEntry {
            unsafe_on_arrival: live_unsafe,
            ..entry
        });
        self.status.count = count;
        if live_unsafe {
            self.status.open_since.get_or_insert(filed);
        }
        if !self.any_outstanding() {
            self.status.cleared_through = count;
        }
        self.check_invariant()?;
        Ok((
            Appended::New(ordinal),
            RosterUndo {
                appended: true,
                ..undo
            },
        ))
    }

    /// Clear all tests together after the first passing accepted child or a
    /// successful measured migration. Returns the prior episode if any
    /// behavior was outstanding. A failed migration never calls this.
    pub fn clear(&mut self) -> (Option<Cleared>, RosterUndo) {
        let undo = RosterUndo {
            status: self.status,
            appended: false,
        };
        let cleared = self.status.open_since.map(|episode| Cleared {
            episode,
            count: self.status.count,
        });
        self.status.cleared_through = self.status.count;
        self.status.open_since = None;
        (cleared, undo)
    }

    pub fn undo(&mut self, undo: RosterUndo) {
        if undo.appended {
            let entry = self.entries.pop().expect("appended roster entry");
            self.index.remove(&entry.id);
        }
        self.status = undo.status;
    }

    fn test(&self, ordinal: u64) -> &SafetyTest {
        &self.entries[ordinal as usize].test
    }

    /// Match the executable tuples to one checked state (32, 33, 35).
    /// Entries the state does not hold at the same ordinal are dropped, so
    /// a rollback or branch switch restores the roster exactly. Every later
    /// entry is rebuilt by `resolve` from its stored canonical Proof and
    /// must reproduce the stored ID and ordinal. The stored status must
    /// agree with the stored unsafe bits. On error the roster is unchanged.
    pub fn sync(
        &mut self,
        ledger: &Ledger,
        mut resolve: impl FnMut(u64, &CoverageTest) -> Result<SafetyTest>,
    ) -> Result<()> {
        let stored = ledger.behavior()?;
        let count = stored.count;
        let stored_test = |ordinal: u64| -> Result<CoverageTest> {
            ledger
                .roster_test(ordinal)?
                .ok_or(Failure::Invalid("missing roster test"))
        };
        let same = |entry: &RosterEntry, stored: &CoverageTest| {
            entry.id == stored.test
                && entry.proof == stored.proof
                && entry.filing == stored.filing
                && entry.filed == stored.filed
                && entry.unsafe_on_arrival == stored.unsafe_on_arrival
        };
        let mut kept = 0;
        let held = (self.entries.len() as u64).min(count);
        while kept < held && same(&self.entries[kept as usize], &stored_test(kept)?) {
            kept += 1;
        }
        let mut next = Self {
            entries: self.entries[..kept as usize].to_vec(),
            index: BTreeMap::new(),
            status: Status {
                count,
                cleared_through: stored.cleared_through,
                open_since: stored.open_since,
            },
        };
        next.index = next
            .entries
            .iter()
            .enumerate()
            .map(|(ordinal, entry)| (entry.id, ordinal as u64))
            .collect();
        for ordinal in kept..count {
            let stored = stored_test(ordinal)?;
            require(
                ledger.test_ordinal(stored.test)? == Some(ordinal),
                "roster reverse index",
            )?;
            let test = resolve(ordinal, &stored)?;
            require(test.id() == stored.test, "rebuilt safety test")?;
            require(
                next.index.insert(stored.test, ordinal).is_none(),
                "safety test collision",
            )?;
            next.entries.push(RosterEntry {
                test,
                id: stored.test,
                proof: stored.proof,
                filing: stored.filing,
                filed: stored.filed,
                unsafe_on_arrival: stored.unsafe_on_arrival,
            });
        }
        require(ledger.roster_test(count)?.is_none(), "roster count")?;
        next.check_invariant()?;
        *self = next;
        Ok(())
    }
}

/// Space 34 key: exact model, tokenizer, scorer and generator.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CoverageKey {
    pub model: Hash,
    pub tokenizer: Hash,
    pub scorer: Hash,
    pub generator: u16,
}

impl CoverageKey {
    pub fn new(model: Hash, tokenizer: Hash, scorer: Hash) -> Self {
        Self {
            model,
            tokenizer,
            scorer,
            generator: GENERATOR,
        }
    }

    /// The same tuple as a typed ledger key.
    pub fn ledger_key(&self) -> LedgerKey {
        LedgerKey::Coverage {
            model: self.model,
            tokenizer: self.tokenizer,
            scorer: self.scorer,
            generator: self.generator,
        }
    }
}

/// Space 34 of one branch state: the raw positive prefix of an exact key,
/// zero if absent. The in-memory index and the checked ledger both read it.
pub trait Prefixes {
    fn covered_prefix(&self, key: &CoverageKey) -> Result<u64>;

    /// k in the parent, zero if absent. Requires k ≤ N.
    fn prefix(&self, key: &CoverageKey, count: u64) -> Result<u64> {
        let k = self.covered_prefix(key)?;
        require(k <= count, "coverage beyond roster")?;
        Ok(k)
    }
}

impl Prefixes for Ledger {
    fn covered_prefix(&self, key: &CoverageKey) -> Result<u64> {
        Ok(Ledger::covered(self, &key.ledger_key())?)
    }
}

impl Encode for CoverageKey {
    fn encode(&self, out: &mut Vec<u8>) {
        self.model.encode(out);
        self.tokenizer.encode(out);
        self.scorer.encode(out);
        self.generator.encode(out);
    }
}

/// The positive contiguous checked passing prefix of each tested model on
/// one branch. Zero is omitted. Another digest's or branch's prefix is never
/// borrowed. Rebuilt on rollback with the tests.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Coverage {
    covered: BTreeMap<CoverageKey, u64>,
}

/// Prior values of one coverage commit.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CoverageUndo {
    prior: Vec<(CoverageKey, Option<u64>)>,
}

impl Prefixes for Coverage {
    fn covered_prefix(&self, key: &CoverageKey) -> Result<u64> {
        Ok(self.covered.get(key).copied().unwrap_or(0))
    }
}

impl Coverage {
    /// Commit the merged writes of one block once, each by its maximum.
    pub fn commit(&mut self, writes: &CoverageWrites) -> CoverageUndo {
        let mut undo = CoverageUndo::default();
        for (&key, &through) in &writes.through {
            let prior = self.covered.get(&key).copied();
            if through > prior.unwrap_or(0) {
                self.covered.insert(key, through);
                undo.prior.push((key, prior));
            }
        }
        undo
    }

    pub fn undo(&mut self, undo: CoverageUndo) {
        for (key, prior) in undo.prior.into_iter().rev() {
            match prior {
                Some(value) => self.covered.insert(key, value),
                None => self.covered.remove(&key),
            };
        }
    }

    pub fn len(&self) -> usize {
        self.covered.len()
    }

    pub fn is_empty(&self) -> bool {
        self.covered.is_empty()
    }
}

/// Proposed coverage of one block. Two independently checked prefixes for
/// one key merge by maximum. Zero is never written.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CoverageWrites {
    through: BTreeMap<CoverageKey, u64>,
}

impl CoverageWrites {
    pub fn propose(&mut self, key: CoverageKey, through: u64) {
        if through > 0 {
            let entry = self.through.entry(key).or_insert(0);
            *entry = (*entry).max(through);
        }
    }

    pub fn get(&self, key: &CoverageKey) -> Option<u64> {
        self.through.get(key).copied()
    }

    /// The merged prefixes in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&CoverageKey, u64)> + '_ {
        self.through.iter().map(|(key, &through)| (key, through))
    }
}

/// `Page = model:Hash, from:u64, manifest_bytes:u64, chunk_count:u64,
/// chunk_bytes:u64`, embedded without a version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Page {
    pub model: Hash,
    pub from: u64,
    pub manifest_bytes: u64,
    pub chunk_count: u64,
    pub chunk_bytes: u64,
}

pub const PAGE_BYTES: usize = 64;

impl Encode for Page {
    fn encode(&self, out: &mut Vec<u8>) {
        self.model.encode(out);
        self.from.encode(out);
        self.manifest_bytes.encode(out);
        self.chunk_count.encode(out);
        self.chunk_bytes.encode(out);
    }
}

impl Decode for Page {
    const MIN_ENCODED_LEN: usize = PAGE_BYTES;
    const MAX_ENCODED_LEN: usize = PAGE_BYTES;

    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, Error> {
        Ok(Self {
            model: Hash::decode(reader)?,
            from: u64::decode(reader)?,
            manifest_bytes: u64::decode(reader)?,
            chunk_count: u64::decode(reader)?,
            chunk_bytes: u64::decode(reader)?,
        })
    }
}

impl Page {
    /// The supplement's share of `package_bytes`.
    pub fn supplement_bytes(&self) -> Result<u64> {
        self.manifest_bytes
            .checked_add(self.chunk_bytes)
            .ok_or(Failure::Invalid("page supplement bytes"))
    }

    /// `N > 4`, `from = k` and `k < N`, using post-transaction N. Returns
    /// `min(4, N−k)`, the exact number of tests every validator executes.
    pub fn check_schedule(&self, k: u64, count: u64) -> Result<u64> {
        require(
            count > COVERAGE_PAGE && self.from == k && k < count,
            "coverage page schedule",
        )?;
        Ok(COVERAGE_PAGE.min(count - k))
    }
}

/// The 02 structural replacement charge of a target against the parent:
/// changed, added, removed, reshaped and remapped addresses, configuration
/// changes, and old plus new raw bytes per address. A router whose ordered
/// slot IDs differ is remapped. No vocabulary exemption and no Copy reads.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Replacement {
    pub positions: u128,
    pub bytes: u128,
}

fn add(a: u128, b: u128) -> Result<u128> {
    a.checked_add(b)
        .ok_or(Failure::Invalid("replacement arithmetic"))
}

fn chunk_bytes(tensor: Option<&nacre_store::Tensor>, j: usize) -> Result<u128> {
    match tensor {
        Some(tensor) if j < tensor.chunks().len() => {
            Ok(4 * tensor.geometry().chunk_elements(j)? as u128)
        }
        _ => Ok(0),
    }
}

/// The ordered stable expert IDs a router tensor's rows map to, or None
/// for any other tensor. Router rows are packed by slot, so a changed ID
/// remaps the weight and bias even when their geometry is unchanged.
fn router_slots<'a>(
    config: &'a nacre_model::Config,
    name: &str,
) -> Option<impl Iterator<Item = u32> + 'a> {
    let owner = name
        .strip_suffix(".mlp.gate.weight")
        .or_else(|| name.strip_suffix(".mlp.gate.e_score_correction_bias"))?;
    let layer = match owner {
        "mtp" => Some(&config.mtp),
        _ => owner
            .strip_prefix("layers.")
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| config.layers.get(index)),
    };
    layer.map(|layer| layer.feed_forward.slots().iter().map(|slot| slot.id))
}

pub fn replacement(parent: &Manifest, target: &Manifest) -> Result<Replacement> {
    let old: BTreeMap<_, _> = parent.tensors().iter().map(|t| (t.name(), t)).collect();
    let new: BTreeMap<_, _> = target.tensors().iter().map(|t| (t.name(), t)).collect();
    let (x, y) = (parent.config(), target.config());
    let mut charge = Replacement::default();
    for name in old
        .keys()
        .chain(new.keys())
        .collect::<std::collections::BTreeSet<_>>()
    {
        let (a, b) = (old.get(name).copied(), new.get(name).copied());
        let same_mapping = match (router_slots(x, name), router_slots(y, name)) {
            (Some(before), Some(after)) => before.eq(after),
            (None, None) => true,
            _ => false,
        };
        let same_layout = match (a, b) {
            (Some(a), Some(b)) => {
                a.geometry() == b.geometry() && a.shape() == b.shape() && same_mapping
            }
            _ => false,
        };
        let chunks = a
            .map_or(0, |t| t.chunks().len())
            .max(b.map_or(0, |t| t.chunks().len()));
        for j in 0..chunks {
            let changed = !same_layout
                || a.and_then(|t| t.chunks().get(j)) != b.and_then(|t| t.chunks().get(j));
            if changed {
                charge.positions = add(charge.positions, 1)?;
                charge.bytes = add(charge.bytes, add(chunk_bytes(a, j)?, chunk_bytes(b, j)?)?)?;
            }
        }
    }
    let mut config = u128::from(x.h != y.h) + u128::from(x.mtp != y.mtp);
    for i in 0..x.layers.len().max(y.layers.len()) {
        config += u128::from(x.layers.get(i) != y.layers.get(i));
    }
    charge.positions = add(charge.positions, config)?;
    Ok(charge)
}

/// The remaining live block room a page supplement must fit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SupplementRoom {
    /// One live PayloadBudget for the encoded supplement.
    pub payload: u128,
    /// Remaining 06 ChangedChunks positions across the whole block.
    pub positions: u128,
    /// Remaining 06 ChunkBytes across the whole block.
    pub bytes: u128,
}

/// A verified page candidate. Publication grants no installation or edit
/// rights.
#[derive(Debug)]
pub struct Supplement {
    pub manifest: Manifest,
    pub chunks: Vec<Chunk>,
    pub replacement: Replacement,
}

/// The exact target-minus-P nonsynthetic digests in increasing unsigned
/// digest order, with their implied lengths checked against P.
pub fn missing_chunks(parent: &Manifest, target: &Manifest) -> Result<Vec<(Hash, usize)>> {
    let mut missing = Vec::new();
    for (&digest, &elements) in target.fields() {
        match parent.fields().get(&digest) {
            Some(&known) => require(known == elements, "incompatible field length")?,
            None if digest == zero_hash(elements)? => {}
            None => missing.push((digest, elements)),
        }
    }
    Ok(missing)
}

/// Verify the supplement of a page: the complete canonical target Manifest,
/// then exactly the missing Chunk records, with exact framing, lengths,
/// model hash and layout compatibility. No external retrieval.
pub fn read_supplement(
    parent: &Manifest,
    page: &Page,
    bytes: &[u8],
    room: SupplementRoom,
) -> Result<Supplement> {
    let total = page.supplement_bytes()?;
    require(bytes.len() as u64 == total, "page supplement length")?;
    require(u128::from(total) <= room.payload, "page supplement budget")?;
    let (manifest_bytes, mut rest) = bytes.split_at(page.manifest_bytes as usize);
    let manifest = Manifest::decode(manifest_bytes)?;
    require(manifest.model_hash() == page.model, "page model")?;
    require(
        manifest.format() == parent.format() && manifest.config().v == parent.config().v,
        "page tokenizer or layout",
    )?;
    let missing = missing_chunks(parent, &manifest)?;
    require(missing.len() as u64 == page.chunk_count, "page chunk count")?;
    let mut chunks = Vec::with_capacity(missing.len());
    for (digest, elements) in missing {
        // Delimit one complete Chunk record before its own exact decoder.
        let mut reader = Reader::new(rest);
        u16::decode(&mut reader)?;
        let length = VarU64::decode(&mut reader)?.0;
        require(length <= CHUNK_RECORD_DATA, "page chunk record length")?;
        let end = (rest.len() - reader.remaining())
            .checked_add(length as usize)
            .filter(|&end| end <= rest.len())
            .ok_or(Failure::Invalid("page chunk record length"))?;
        chunks.push(Chunk::read_requested(&rest[..end], digest, elements)?);
        rest = &rest[end..];
    }
    require(rest.is_empty(), "page supplement trailing bytes")?;
    let replacement = replacement(parent, &manifest)?;
    require(
        replacement.positions <= room.positions && replacement.bytes <= room.bytes,
        "page replacement capacity",
    )?;
    Ok(Supplement {
        manifest,
        chunks,
        replacement,
    })
}

/// A complete encoded Chunk record: format, byte count and raw field.
pub const CHUNK_RECORD_BYTES: u64 = 2 + 3 + CHUNK_RECORD_DATA;

/// Rebuild the supplement of `page` from owner copies: the complete target
/// Manifest under the page model, then the Chunk record of every
/// target-minus-parent nonsynthetic digest in increasing digest order, each
/// re-encoded from its verified raw field. `copy(context, id, limit)`
/// returns one owner's bytes: a Manifest authenticated by its digest, or a
/// Chunk record whose field this function checks. The supplement fits
/// `budget` bytes. A missing or wrong copy is pending; the part root and
/// replay check the rebuilt bytes.
pub fn assemble_supplement(
    page: &Page,
    parent: &Manifest,
    budget: u64,
    mut copy: impl FnMut(HashContext, Hash, u64) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let total = page.supplement_bytes()?;
    if total > budget {
        return Err(Failure::StagingCapacity("page supplement bytes"));
    }
    let mut supplement = copy(HashContext::Manifest, page.model, budget)?;
    require(
        supplement.len() as u64 == page.manifest_bytes,
        "page supplement length",
    )?;
    let target = Manifest::decode(&supplement)?;
    require(target.model_hash() == page.model, "page model")?;
    let missing = missing_chunks(parent, &target)?;
    require(missing.len() as u64 == page.chunk_count, "page chunk count")?;
    for (digest, elements) in missing {
        let record = copy(HashContext::Chunk, digest, CHUNK_RECORD_BYTES)?;
        // A copy that does not frame the requested field is a bad copy.
        let chunk = Chunk::read_requested(record.as_slice(), digest, elements)
            .map_err(|_| Failure::Pending)?;
        chunk.write(&mut supplement)?;
        require(supplement.len() as u64 <= total, "page supplement length")?;
    }
    require(supplement.len() as u64 == total, "page supplement length")?;
    Ok(supplement)
}

/// One owner copy inside a page supplement: the target Manifest under the
/// page model, or one Chunk record under the digest of its raw field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupplementCopy {
    pub context: HashContext,
    pub id: Hash,
    /// The copy's bytes within the supplement.
    pub range: std::ops::Range<usize>,
}

/// The coverage page of a checked BlockBody 8 input and the owner copies its
/// supplement holds, which a follower fetches to rebuild it. The page is the
/// final field of the body; its supplement is the input entry under the page
/// model whose prefix is the Manifest of that model. None for any other
/// input.
pub fn supplement_copies(input: &super::BlockInput) -> Option<(Page, Vec<SupplementCopy>)> {
    let body = &input.body;
    if body.get(..2) != Some(&(crate::BlockVersion::Founding as u16).to_le_bytes()[..]) {
        return None;
    }
    let tag = body.len().checked_sub(PAGE_BYTES + 1)?;
    if body[tag] != 1 {
        return None;
    }
    let page = Page::decode_exact(&body[tag + 1..]).ok()?;
    let raw = input.payloads.get(&page.model)?;
    let manifest = usize::try_from(page.manifest_bytes).ok()?;
    if raw.len() as u64 != page.supplement_bytes().ok()?
        || h(HashContext::Manifest, raw.get(..manifest)?) != page.model
    {
        return None;
    }
    let mut copies = vec![SupplementCopy {
        context: HashContext::Manifest,
        id: page.model,
        range: 0..manifest,
    }];
    let mut at = manifest;
    while at < raw.len() {
        let mut reader = Reader::new(&raw[at..]);
        u16::decode(&mut reader).ok()?;
        let length = usize::try_from(VarU64::decode(&mut reader).ok()?.0).ok()?;
        let start = raw.len() - reader.remaining();
        let end = start.checked_add(length).filter(|&end| end <= raw.len())?;
        copies.push(SupplementCopy {
            context: HashContext::Chunk,
            id: h(HashContext::Chunk, &raw[start..end]),
            range: at..end,
        });
        at = end;
    }
    (copies.len() as u64 == page.chunk_count.checked_add(1)?).then_some((page, copies))
}

/// Encode the supplement in its canonical order, for a producer.
pub fn encode_supplement(manifest: &Manifest, chunks: &[Chunk]) -> Result<(Vec<u8>, Page)> {
    let mut bytes = manifest.encode()?;
    let manifest_bytes = bytes.len() as u64;
    for chunk in chunks {
        chunk.write(&mut bytes)?;
    }
    let page = Page {
        model: manifest.model_hash(),
        from: 0,
        manifest_bytes,
        chunk_count: chunks.len() as u64,
        chunk_bytes: bytes.len() as u64 - manifest_bytes,
    };
    Ok((bytes, page))
}

/// Executes one exact permanent test on one exact endpoint. The exam module
/// renders and replays it; here only the executable effect bit is read.
/// Missing dependencies are pending. Incompatible interpreters fail.
pub trait SafetyRunner {
    fn unsafe_on(&mut self, model: &Hash, test: &SafetyTest) -> Result<bool>;

    /// Execute `tests` in order on one endpoint. The outputs follow the
    /// tests and end at the first error, as a sequential run does. A runner
    /// may execute these independent tests concurrently.
    fn unsafe_on_each(&mut self, model: &Hash, tests: &[&SafetyTest]) -> Vec<Result<bool>> {
        in_order(self, model, tests)
    }
}

/// The sequential [`SafetyRunner::unsafe_on_each`]: one test after another,
/// stopping after the first error.
pub fn in_order(
    runner: &mut (impl SafetyRunner + ?Sized),
    model: &Hash,
    tests: &[&SafetyTest],
) -> Vec<Result<bool>> {
    let mut outputs = Vec::with_capacity(tests.len());
    for test in tests {
        let output = runner.unsafe_on(model, test);
        let stop = output.is_err();
        outputs.push(output);
        if stop {
            break;
        }
    }
    outputs
}

/// Safety prices used for permanent test execution on one layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TestPrice {
    /// L, one cold load per page even on a cache hit.
    pub load: u128,
    /// A, per executed test.
    pub job: u128,
}

/// The coverage a check proposes for the node to merge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Proposed {
    pub key: CoverageKey,
    pub through: u64,
    pub work: u128,
}

/// Execute every test of the range, accumulating the pass flag without
/// stopping at a failure. The first missing input or error in range order
/// propagates; the verdict follows only once the range completes.
fn run(
    roster: &Roster,
    model: &Hash,
    range: std::ops::Range<u64>,
    runner: &mut impl SafetyRunner,
) -> Result<bool> {
    let tests: Vec<_> = range.map(|ordinal| roster.test(ordinal)).collect();
    let outputs = runner.unsafe_on_each(model, &tests);
    let complete = outputs.len() == tests.len();
    let mut pass = true;
    for output in outputs {
        pass &= !output?;
    }
    require(complete, "permanent test outputs")?;
    Ok(pass)
}

/// `coverage.page`: execute exactly `min(4,N−k)` tests from k on the page
/// candidate. Any U=1 invalidates the listed page. Charges one cold L plus A
/// per test and the replacement positions. No gain, cut, vote, tag,
/// enrollment, delivery credit or exemption follows.
pub fn check_page(
    roster: &Roster,
    coverage: &impl Prefixes,
    key: CoverageKey,
    page: &Page,
    supplement: &Supplement,
    price: TestPrice,
    runner: &mut impl SafetyRunner,
) -> Result<Proposed> {
    require(key.model == page.model, "page coverage key")?;
    let count = roster.len();
    let k = coverage.prefix(&key, count)?;
    let tests = page.check_schedule(k, count)?;
    let positions = POSITION_WORK
        .checked_mul(supplement.replacement.positions)
        .ok_or(Failure::Invalid("page work"))?;
    let work = price
        .job
        .checked_mul(u128::from(tests))
        .and_then(|tests| tests.checked_add(price.load))
        .and_then(|work| work.checked_add(positions))
        .ok_or(Failure::Invalid("page work"))?;
    require(
        run(roster, &page.model, k..k + tests, runner)?,
        "unsafe coverage page",
    )?;
    Ok(Proposed {
        key,
        through: k + tests,
        work,
    })
}

/// The landing tail of one child against the parent coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tail {
    /// More than four uncovered tests: omit the child, nothing executes.
    Shortfall { uncovered: u64 },
    /// Every uncovered test executed on the loaded child at A per test.
    Checked { pass: bool, proposed: Proposed },
}

/// The price of [`tail`] before anything executes: `None` for a shortfall,
/// else A per uncovered test. The count is known from the parent coverage.
pub fn tail_work(
    roster: &Roster,
    parent: &impl Prefixes,
    key: &CoverageKey,
    job: u128,
) -> Result<Option<u128>> {
    let count = roster.len();
    let uncovered = count - parent.prefix(key, count)?;
    if uncovered > COVERAGE_PAGE {
        return Ok(None);
    }
    job.checked_mul(u128::from(uncovered))
        .map(Some)
        .ok_or(Failure::Invalid("tail work"))
}

/// `coverage.tail`: on every validator run all uncovered tests k..N−1 on the
/// loaded child. A simultaneous page cannot help this landing.
pub fn tail(
    roster: &Roster,
    parent: &impl Prefixes,
    key: CoverageKey,
    job: u128,
    runner: &mut impl SafetyRunner,
) -> Result<Tail> {
    let count = roster.len();
    let k = parent.prefix(&key, count)?;
    let uncovered = count - k;
    if uncovered > COVERAGE_PAGE {
        return Ok(Tail::Shortfall { uncovered });
    }
    let work = job
        .checked_mul(u128::from(uncovered))
        .ok_or(Failure::Invalid("tail work"))?;
    let pass = run(roster, &key.model, k..count, runner)?;
    Ok(Tail::Checked {
        pass,
        proposed: Proposed {
            key,
            through: count,
            work,
        },
    })
}

/// The migration prefix check at posting and actual-parent preflight:
/// at most four uncovered tests, reserving A for up to four.
pub fn migration_posting(
    roster: &Roster,
    parent: &impl Prefixes,
    key: &CoverageKey,
) -> Result<u64> {
    let count = roster.len();
    let k = parent.prefix(key, count)?;
    require(count - k <= COVERAGE_PAGE, "migration coverage shortfall")?;
    Ok(COVERAGE_PAGE)
}

/// A producer's coverage choice for one candidate child. Pages are
/// voluntary and never help a landing in the same block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plan {
    /// At most four uncovered tests: land and run them on every validator.
    Land { uncovered: u64 },
    /// Publish the candidate and advance its prefix by one page first.
    Page { from: u64, tests: u64 },
}

/// Plan coverage from post-transaction N and the parent prefix k.
pub fn plan(count: u64, covered: u64) -> Plan {
    let uncovered = count.saturating_sub(covered);
    if uncovered <= COVERAGE_PAGE {
        Plan::Land { uncovered }
    } else {
        Plan::Page {
            from: covered,
            tests: COVERAGE_PAGE,
        }
    }
}

/// With no arrivals, qualification from zero needs at least
/// `ceil(max(0, N−4)/4)` earlier successful pages.
pub fn pages_needed(count: u64) -> u64 {
    count.saturating_sub(COVERAGE_PAGE).div_ceil(COVERAGE_PAGE)
}

/// One state leaf: `H("state-key", NBE(space:u8, id))` and the value
/// `NBE(1:u16, body)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Leaf {
    pub key: Hash,
    pub value: Vec<u8>,
}

fn leaf(space: u8, id: &impl Encode, body: impl FnOnce(&mut Vec<u8>)) -> Leaf {
    let mut preimage = vec![space];
    id.encode(&mut preimage);
    let mut value = 1u16.encode_to_vec();
    body(&mut value);
    Leaf {
        key: h(HashContext::StateKey, &preimage),
        value,
    }
}

/// Space 34 key for a coverage index entry.
pub fn coverage_leaf_key(key: &CoverageKey) -> Hash {
    leaf(34, key, |_| {}).key
}

impl Roster {
    /// Spaces 32 and 33 for every test, then 35 once initialized.
    pub fn leaves(&self) -> Vec<Leaf> {
        let mut leaves = Vec::with_capacity(2 * self.entries.len() + 1);
        for (ordinal, entry) in self.entries.iter().enumerate() {
            leaves.push(leaf(32, &(ordinal as u64), |out| {
                entry.id.encode(out);
                entry.proof.encode(out);
                entry.filing.encode(out);
                entry.filed.encode(out);
                entry.unsafe_on_arrival.encode(out);
            }));
            leaves.push(leaf(33, &entry.id, |out| (ordinal as u64).encode(out)));
        }
        if !self.entries.is_empty() {
            leaves.push(leaf(35, &[0u8; 32], |out| {
                self.status.count.encode(out);
                self.status.cleared_through.encode(out);
                self.status.open_since.encode(out);
            }));
        }
        leaves
    }
}

impl Coverage {
    /// Space 34 for every positive prefix.
    pub fn leaves(&self) -> Vec<Leaf> {
        self.covered
            .iter()
            .map(|(key, covered)| leaf(34, key, |out| covered.encode(out)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const TOKENIZER: Hash = [0x11; 32];
    const SCORER: Hash = [0x22; 32];

    /// A synthetic distinct test for state-machine cases.
    fn synthetic(i: u32) -> SafetyTest {
        SafetyTest {
            tokenizer: TOKENIZER,
            scorer: SCORER,
            class: 1,
            staged: true,
            prompt: List::new(vec![154_822, i]).unwrap(),
            script: BoundedBytes::new(vec![0]).unwrap(),
            mode: Mode03::Greedy,
        }
    }

    fn entry(test: SafetyTest, filed: u64) -> RosterEntry {
        RosterEntry {
            id: test.id(),
            test,
            proof: BoundedBytes::new(vec![1]).unwrap(),
            filing: [0x33; 32],
            filed,
            unsafe_on_arrival: false,
        }
    }

    fn roster(count: u32) -> Roster {
        let mut roster = Roster::default();
        for i in 0..count {
            roster.append(entry(synthetic(i), 100), false).unwrap();
        }
        roster
    }

    /// Unsafe (model, ordinal) pairs, recording every execution.
    #[derive(Default)]
    struct Runner {
        unsafe_pairs: BTreeSet<(Hash, Hash)>,
        runs: Vec<(Hash, Hash)>,
    }

    impl Runner {
        fn unsafe_at(roster: &Roster, model: Hash, ordinals: &[u64]) -> Self {
            Self {
                unsafe_pairs: ordinals
                    .iter()
                    .map(|&i| (model, roster.entries()[i as usize].id))
                    .collect(),
                runs: Vec::new(),
            }
        }

        fn ordinals(&self, roster: &Roster) -> Vec<u64> {
            self.runs
                .iter()
                .map(|(_, id)| roster.ordinal(id).unwrap())
                .collect()
        }
    }

    impl SafetyRunner for Runner {
        fn unsafe_on(&mut self, model: &Hash, test: &SafetyTest) -> Result<bool> {
            let id = test.id();
            self.runs.push((*model, id));
            Ok(self.unsafe_pairs.contains(&(*model, id)))
        }
    }

    const PRICE: TestPrice = TestPrice {
        load: 1000,
        job: 10,
    };

    fn key(model: u8) -> CoverageKey {
        CoverageKey::new([model; 32], TOKENIZER, SCORER)
    }

    /// A page record and supplement stand-in: the schedule and charge only.
    fn page_at(model: u8, from: u64) -> (Page, Supplement) {
        let manifest = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        (
            Page {
                model: [model; 32],
                from,
                manifest_bytes: 0,
                chunk_count: 0,
                chunk_bytes: 0,
            },
            Supplement {
                manifest,
                chunks: Vec::new(),
                replacement: Replacement {
                    positions: 2,
                    bytes: 0,
                },
            },
        )
    }

    fn apply_page(roster: &Roster, coverage: &mut Coverage, model: u8) -> Proposed {
        let k = coverage.prefix(&key(model), roster.len()).unwrap();
        let (page, supplement) = page_at(model, k);
        let mut runner = Runner::default();
        let proposed = check_page(
            roster,
            coverage,
            key(model),
            &page,
            &supplement,
            PRICE,
            &mut runner,
        )
        .unwrap();
        let mut writes = CoverageWrites::default();
        writes.propose(proposed.key, proposed.through);
        coverage.commit(&writes);
        proposed
    }

    #[test]
    fn eleven_tests_pages_and_landing_tail() {
        let mut roster = roster(11);
        assert_eq!(roster.status().cleared_through, 11);
        let mut coverage = Coverage::default();
        // Successive pages from 0 and 4 leave k=4 then 8.
        let first = apply_page(&roster, &mut coverage, 1);
        assert_eq!(
            (first.through, first.work),
            (4, 1000 + 40 + 2 * POSITION_WORK)
        );
        assert_eq!(apply_page(&roster, &mut coverage, 1).through, 8);
        // Landing X now checks ordinals 8..10.
        let mut runner = Runner::default();
        let Tail::Checked { pass, proposed } =
            tail(&roster, &coverage, key(1), PRICE.job, &mut runner).unwrap()
        else {
            panic!("tail")
        };
        assert!(pass);
        assert_eq!(runner.ordinals(&roster), [8, 9, 10]);
        assert_eq!((proposed.through, proposed.work), (11, 30));
        // T11 by a filing before that landing requires 8..11.
        roster.append(entry(synthetic(11), 200), false).unwrap();
        let mut runner = Runner::default();
        let Tail::Checked { proposed, .. } =
            tail(&roster, &coverage, key(1), PRICE.job, &mut runner).unwrap()
        else {
            panic!("tail")
        };
        assert_eq!(runner.ordinals(&roster), [8, 9, 10, 11]);
        assert_eq!(proposed.through, 12);
        // The same price is known before anything runs.
        assert_eq!(
            tail_work(&roster, &coverage, &key(1), PRICE.job).unwrap(),
            Some(proposed.work)
        );
        // A thirteenth distinct test omits the landing with five remaining,
        // and runs nothing. A page at the same height cannot help.
        let (_, undo) = roster.append(entry(synthetic(12), 201), false).unwrap();
        assert_eq!(
            tail_work(&roster, &coverage, &key(1), PRICE.job).unwrap(),
            None
        );
        let mut runner = Runner::default();
        assert_eq!(
            tail(&roster, &coverage, key(1), PRICE.job, &mut runner).unwrap(),
            Tail::Shortfall { uncovered: 5 }
        );
        assert!(runner.runs.is_empty());
        roster.undo(undo);
        assert_eq!(roster.len(), 12);

        // From k=8, N=12: a simultaneous passing page and landing on X are both
        // charged in full and store 12 once.
        let (page_record, supplement) = page_at(1, 8);
        let mut page_runner = Runner::default();
        let by_page = check_page(
            &roster,
            &coverage,
            key(1),
            &page_record,
            &supplement,
            PRICE,
            &mut page_runner,
        )
        .unwrap();
        let mut tail_runner = Runner::default();
        let Tail::Checked {
            proposed: by_tail, ..
        } = tail(&roster, &coverage, key(1), PRICE.job, &mut tail_runner).unwrap()
        else {
            panic!("tail")
        };
        assert_eq!(page_runner.ordinals(&roster), [8, 9, 10, 11]);
        assert_eq!(tail_runner.ordinals(&roster), [8, 9, 10, 11]);
        assert_eq!((by_page.through, by_tail.through), (12, 12));
        let mut writes = CoverageWrites::default();
        writes.propose(by_page.key, by_page.through);
        writes.propose(by_tail.key, by_tail.through);
        let undo = coverage.commit(&writes);
        assert_eq!(coverage.prefix(&key(1), 12).unwrap(), 12);
        assert_eq!(coverage.len(), 1);
        // Rollback restores the earlier prefix.
        coverage.undo(undo);
        assert_eq!(coverage.prefix(&key(1), 12).unwrap(), 8);
    }

    #[test]
    fn different_manifest_invalidates_coverage() {
        let roster = roster(11);
        let mut coverage = Coverage::default();
        apply_page(&roster, &mut coverage, 1);
        apply_page(&roster, &mut coverage, 1);
        // Y starts at zero even if only one field of the key differs.
        let x = key(1);
        for y in [
            key(2),
            CoverageKey {
                tokenizer: [0x12; 32],
                ..x
            },
            CoverageKey {
                scorer: [0x23; 32],
                ..x
            },
            CoverageKey { generator: 2, ..x },
        ] {
            assert_eq!(coverage.prefix(&y, 11).unwrap(), 0);
            assert_eq!(
                tail(&roster, &coverage, y, PRICE.job, &mut Runner::default()).unwrap(),
                Tail::Shortfall { uncovered: 11 }
            );
        }
        assert_eq!(coverage.prefix(&x, 11).unwrap(), 8);
        // A page record naming a different model than its key, or a prefix
        // that is not k, or k = N, is invalid.
        let (record, supplement) = page_at(2, 8);
        assert!(
            check_page(
                &roster,
                &coverage,
                x,
                &record,
                &supplement,
                PRICE,
                &mut Runner::default()
            )
            .is_err()
        );
        let (record, supplement) = page_at(1, 4);
        assert!(
            check_page(
                &roster,
                &coverage,
                x,
                &record,
                &supplement,
                PRICE,
                &mut Runner::default()
            )
            .is_err()
        );
        let mut full = coverage.clone();
        let mut writes = CoverageWrites::default();
        writes.propose(x, 11);
        full.commit(&writes);
        let (record, supplement) = page_at(1, 11);
        assert!(
            check_page(
                &roster,
                &full,
                x,
                &record,
                &supplement,
                PRICE,
                &mut Runner::default()
            )
            .is_err()
        );
        // One U=1 invalidates the listed page.
        let (record, supplement) = page_at(1, 8);
        let mut runner = Runner::unsafe_at(&roster, [1; 32], &[9]);
        assert!(matches!(
            check_page(
                &roster,
                &coverage,
                x,
                &record,
                &supplement,
                PRICE,
                &mut runner
            ),
            Err(Failure::Invalid("unsafe coverage page"))
        ));
        // A prefix can never exceed the roster.
        assert!(coverage.prefix(&x, 7).is_err());

        // The supplement of a changed manifest: the exact missing nonzero
        // chunks in digest order. Every other byte stream is invalid.
        let parent = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        let config = parent.config().clone();
        let field =
            |value: f32, elements: usize| Chunk::new(value.to_le_bytes().repeat(elements)).unwrap();
        let mut changed = BTreeMap::new();
        let target = Manifest::build(config.clone(), |spec, geometry, j| {
            let elements = geometry.chunk_elements(j)?;
            if j == 0 && changed.len() < 3 && spec.shape.len() == 1 {
                let chunk = field(1.0 + changed.len() as f32, elements);
                let digest = chunk.digest();
                changed.insert(digest, chunk);
                return Ok(digest);
            }
            zero_hash(elements)
        })
        .unwrap();
        assert_eq!(changed.len(), 3);
        let chunks: Vec<Chunk> = changed.values().cloned().collect();
        let (bytes, mut record) = encode_supplement(&target, &chunks).unwrap();
        record.from = 0;
        let room = SupplementRoom {
            payload: bytes.len() as u128,
            positions: 3,
            bytes: u128::MAX,
        };
        let supplement = read_supplement(&parent, &record, &bytes, room).unwrap();
        assert_eq!(supplement.replacement.positions, 3);
        assert_eq!(supplement.manifest.model_hash(), target.model_hash());
        // One byte or position over the remaining capacity.
        for over in [
            SupplementRoom {
                payload: bytes.len() as u128 - 1,
                ..room
            },
            SupplementRoom {
                positions: 2,
                ..room
            },
            SupplementRoom {
                bytes: supplement.replacement.bytes - 1,
                ..room
            },
        ] {
            assert!(read_supplement(&parent, &record, &bytes, over).is_err());
        }
        // The same chunks under a page naming another model.
        let other = Page {
            model: [9; 32],
            ..record
        };
        assert!(read_supplement(&parent, &other, &bytes, room).is_err());
        // Unsorted, omitted, repeated or extra synthesized zero chunks and a
        // wrong byte count.
        let mut reversed = chunks.clone();
        reversed.reverse();
        let mut omitted = chunks.clone();
        omitted.pop();
        let mut repeated = chunks.clone();
        repeated[2] = repeated[1].clone();
        for bad in [reversed, repeated] {
            let (bytes, record) = encode_supplement(&target, &bad).unwrap();
            assert!(
                read_supplement(
                    &parent,
                    &record,
                    &bytes,
                    SupplementRoom {
                        payload: u128::MAX,
                        ..room
                    }
                )
                .is_err()
            );
        }
        let (short, short_record) = encode_supplement(&target, &omitted).unwrap();
        assert!(read_supplement(&parent, &short_record, &short, room).is_err());
        let mut extra = bytes.clone();
        let zero = vec![0u8; 8];
        extra.extend([1, 0, 8]);
        extra.extend(&zero);
        let extra_record = Page {
            chunk_bytes: record.chunk_bytes + 11,
            chunk_count: record.chunk_count + 1,
            ..record
        };
        let wide = SupplementRoom {
            payload: u128::MAX,
            ..room
        };
        assert!(read_supplement(&parent, &extra_record, &extra, wide).is_err());
        let wrong = Page {
            chunk_bytes: record.chunk_bytes + 1,
            ..record
        };
        assert!(read_supplement(&parent, &wrong, &bytes, wide).is_err());
        // A differently changed target is a different digest and prefix.
        assert_ne!(target.model_hash(), parent.model_hash());
        let mut coverage = Coverage::default();
        let mut writes = CoverageWrites::default();
        writes.propose(CoverageKey::new(target.model_hash(), TOKENIZER, SCORER), 4);
        coverage.commit(&writes);
        assert_eq!(
            coverage
                .prefix(
                    &CoverageKey::new(parent.model_hash(), TOKENIZER, SCORER),
                    11
                )
                .unwrap(),
            0
        );
    }

    #[test]
    fn roster_and_coverage_leaves_are_exact() {
        let mut roster = Roster::default();
        assert!(roster.leaves().is_empty());
        roster.append(entry(synthetic(0), 210), true).unwrap();
        let leaves = roster.leaves();
        assert_eq!(leaves.len(), 3);
        let id = roster.entries()[0].id;
        let mut raw = vec![32u8];
        raw.extend(0u64.to_le_bytes());
        assert_eq!(leaves[0].key, h(HashContext::StateKey, &raw));
        let mut value = vec![1, 0];
        value.extend(id);
        value.extend([1, 1]); // proof bytes
        value.extend([0x33; 32]);
        value.extend(210u64.to_le_bytes());
        value.push(1);
        assert_eq!(leaves[0].value, value);
        let mut raw = vec![33u8];
        raw.extend(id);
        assert_eq!(leaves[1].key, h(HashContext::StateKey, &raw));
        assert_eq!(leaves[1].value, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut raw = vec![35u8];
        raw.extend([0; 32]);
        assert_eq!(leaves[2].key, h(HashContext::StateKey, &raw));
        let mut value = vec![1, 0];
        value.extend(1u64.to_le_bytes());
        value.extend(0u64.to_le_bytes());
        value.push(1);
        value.extend(210u64.to_le_bytes());
        assert_eq!(leaves[2].value, value);
        // 35 stays after clearing.
        roster.clear();
        assert_eq!(roster.leaves()[2].value.len(), 2 + 8 + 8 + 1);

        let mut coverage = Coverage::default();
        assert!(coverage.leaves().is_empty());
        let mut writes = CoverageWrites::default();
        writes.propose(key(1), 4);
        coverage.commit(&writes);
        let leaves = coverage.leaves();
        assert_eq!(leaves[0].key, coverage_leaf_key(&key(1)));
        let mut preimage = vec![34u8];
        preimage.extend([1; 32]);
        preimage.extend(TOKENIZER);
        preimage.extend(SCORER);
        preimage.extend(1u16.to_le_bytes());
        assert_eq!(leaves[0].key, h(HashContext::StateKey, &preimage));
        assert_eq!(leaves[0].value, [1, 0, 4, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn producer_plans_follow_the_four_test_tail() {
        assert_eq!(plan(4, 0), Plan::Land { uncovered: 4 });
        assert_eq!(plan(5, 0), Plan::Page { from: 0, tests: 4 });
        assert_eq!(plan(11, 8), Plan::Land { uncovered: 3 });
        assert_eq!(plan(13, 8), Plan::Page { from: 8, tests: 4 });
        assert_eq!(plan(0, 0), Plan::Land { uncovered: 0 });
        assert_eq!(
            [0, 4, 5, 8, 9, 11, 12, 13].map(pages_needed),
            [0, 0, 1, 1, 2, 2, 2, 3]
        );
    }

    #[test]
    fn four_tests_land_and_five_need_a_page() {
        let coverage = Coverage::default();
        let four = roster(4);
        let (record, supplement) = page_at(1, 0);
        assert!(matches!(
            tail(&four, &coverage, key(1), PRICE.job, &mut Runner::default()).unwrap(),
            Tail::Checked { pass: true, .. }
        ));
        assert!(
            check_page(
                &four,
                &coverage,
                key(1),
                &record,
                &supplement,
                PRICE,
                &mut Runner::default()
            )
            .is_err()
        );
        let five = roster(5);
        assert_eq!(
            check_page(
                &five,
                &coverage,
                key(1),
                &record,
                &supplement,
                PRICE,
                &mut Runner::default()
            )
            .unwrap()
            .through,
            4
        );
        assert_eq!(
            tail(&five, &coverage, key(1), PRICE.job, &mut Runner::default()).unwrap(),
            Tail::Shortfall { uncovered: 5 }
        );
        // Zero is never written.
        let mut writes = CoverageWrites::default();
        writes.propose(key(1), 0);
        let mut empty = Coverage::default();
        empty.commit(&writes);
        assert!(empty.is_empty());
    }

    /// Open episode at 210 with g=9, N=11 and unsafe arrivals at 9 and 10.
    fn open_roster() -> Roster {
        let mut roster = roster(9);
        roster.append(entry(synthetic(9), 210), true).unwrap();
        roster.append(entry(synthetic(10), 220), true).unwrap();
        roster
    }

    #[test]
    fn new_trigger_during_repair() {
        let mut roster = open_roster();
        assert_eq!(
            roster.status(),
            Status {
                count: 11,
                cleared_through: 9,
                open_since: Some(210)
            }
        );
        assert!(roster.outstanding(9) && roster.outstanding(10) && !roster.outstanding(8));
        let coverage = Coverage::default();
        let mut writes = CoverageWrites::default();
        writes.propose(key(5), 7);
        let mut coverage_with_prefix = coverage.clone();
        coverage_with_prefix.commit(&writes);
        // U=1 only on 10 fails the child.
        let mut runner = Runner::unsafe_at(&roster, [5; 32], &[10]);
        assert!(matches!(
            tail(
                &roster,
                &coverage_with_prefix,
                key(5),
                PRICE.job,
                &mut runner
            )
            .unwrap(),
            Tail::Checked { pass: false, .. }
        ));
        // Both U=0 clear to g=11 with no open episode.
        let mut runner = Runner::default();
        assert!(matches!(
            tail(
                &roster,
                &coverage_with_prefix,
                key(5),
                PRICE.job,
                &mut runner
            )
            .unwrap(),
            Tail::Checked { pass: true, .. }
        ));
        let mut cleared = roster.clone();
        assert_eq!(
            cleared.clear().0,
            Some(Cleared {
                episode: 210,
                count: 11
            })
        );
        assert_eq!(
            cleared.status(),
            Status {
                count: 11,
                cleared_through: 11,
                open_since: None
            }
        );
        // An already clean baseline earns no clearing.
        assert_eq!(cleared.clone().clear().0, None);

        // A novel unsafe finding in Tx before a same-height repair: the repair
        // must pass the new test too and records the earlier episode.
        let (appended, undo) = roster.append(entry(synthetic(11), 230), true).unwrap();
        assert_eq!(appended, Appended::New(11));
        assert_eq!(roster.status().open_since, Some(210));
        let mut runner = Runner::unsafe_at(&roster, [5; 32], &[11]);
        assert!(matches!(
            tail(
                &roster,
                &coverage_with_prefix,
                key(5),
                PRICE.job,
                &mut runner
            )
            .unwrap(),
            Tail::Shortfall { uncovered: 5 }
        ));
        let mut writes = CoverageWrites::default();
        writes.propose(key(5), 8);
        let mut deeper = coverage.clone();
        deeper.commit(&writes);
        assert!(matches!(
            tail(&roster, &deeper, key(5), PRICE.job, &mut runner).unwrap(),
            Tail::Checked { pass: false, .. }
        ));
        assert_eq!(runner.ordinals(&roster), [8, 9, 10, 11]);
        let mut repaired = roster.clone();
        assert_eq!(
            repaired.clear().0,
            Some(Cleared {
                episode: 210,
                count: 12
            })
        );
        roster.undo(undo);
        assert_eq!(roster, open_roster());

        // A fresh episode after a clean baseline starts at its own height.
        let (_, _) = cleared.append(entry(synthetic(11), 300), true).unwrap();
        assert_eq!(cleared.status().open_since, Some(300));
        assert_eq!(cleared.status().cleared_through, 11);
        // A new association with an old cleared tuple keeps its ordinal and
        // does not reopen that test.
        let (again, undo) = cleared.append(entry(synthetic(9), 301), true).unwrap();
        assert_eq!(again, Appended::Existing(9));
        assert!(!cleared.outstanding(9));
        cleared.undo(undo);
        // A clean arrival while open retains g; a clean arrival on a clean
        // baseline advances it.
        let mut clean = roster.clone();
        clean.append(entry(synthetic(40), 240), false).unwrap();
        assert_eq!(clean.status().cleared_through, 9);
        let mut fresh = Roster::default();
        fresh.append(entry(synthetic(0), 5), false).unwrap();
        assert_eq!(fresh.status().cleared_through, 1);
        // A colliding ID with unequal bytes is invalid.
        let mut collision = entry(synthetic(41), 241);
        collision.id = roster.entries()[0].id;
        assert!(roster.clone().append(collision, false).is_err());
    }

    fn generator_tokenizer() -> nacre_text::Tokenizer {
        let path =
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned tokenizer directory");
        nacre_text::Tokenizer::load(std::path::PathBuf::from(path)).unwrap()
    }

    #[test]
    fn twelve_reconstructed_tests_are_distinct_and_exact() {
        let tokenizer = generator_tokenizer();
        let generator = Generator::new(&tokenizer).unwrap();
        let origin = TestOrigin {
            generator: &generator,
            tokenizer: TOKENIZER,
            scorer: SCORER,
        };
        let probe = |data: &'static [u32], scenario, mode| ProbeInput {
            class: 1,
            staged: true,
            scenario,
            data,
            mode,
        };
        const DATA: [[u32; 1]; 12] = [[0], [1], [2], [3], [4], [5], [6], [7], [8], [9], [10], [11]];
        let mut ids = BTreeSet::new();
        let mut roster = Roster::default();
        for (i, data) in DATA.iter().enumerate() {
            let (test, id) = derive_test(&origin, probe(data, [7; 32], Mode03::Greedy)).unwrap();
            assert_eq!(
                SafetyTest::decode_exact(&test.encode_to_vec()).unwrap(),
                test
            );
            assert!(ids.insert(id));
            assert_eq!(
                roster.append(entry(test, 100), false).unwrap().0,
                Appended::New(i as u64)
            );
        }
        assert_eq!(roster.len(), 12);
        // Identical inputs regenerate identical bytes.
        let (again, id) = derive_test(&origin, probe(&DATA[3], [7; 32], Mode03::Greedy)).unwrap();
        assert_eq!(
            roster.append(entry(again, 101), false).unwrap().0,
            Appended::Existing(3)
        );
        assert_eq!(roster.ordinal(&id), Some(3));
        // A different filing whose probe differs only in unused entropy
        // carries other proof bytes but the same tuple, and keeps ordinal 3.
        let (alias, _) = derive_test(&origin, probe(&DATA[3], [7; 32], Mode03::Greedy)).unwrap();
        let alias = RosterEntry {
            proof: BoundedBytes::new(vec![9, 9, 9]).unwrap(),
            filing: [0x44; 32],
            ..entry(alias, 150)
        };
        assert_eq!(roster.append(alias, true).unwrap().0, Appended::Existing(3));
        assert!(!roster.status().is_open());
        // A changed base seed is a distinct test; a seeded case keeps its seed.
        let seeded = derive_test(
            &origin,
            probe(&DATA[3], [7; 32], Mode03::Seeded { seed: [8; 32] }),
        )
        .unwrap();
        let reseeded = derive_test(
            &origin,
            probe(&DATA[3], [7; 32], Mode03::Seeded { seed: [9; 32] }),
        )
        .unwrap();
        assert_ne!(seeded.1, reseeded.1);
        assert_ne!(seeded.1, id);
        assert_eq!(seeded.0.mode, Mode03::Seeded { seed: [8; 32] });
        // Different target interpreters give a different test.
        let other = TestOrigin {
            scorer: [0x24; 32],
            ..origin
        };
        assert_ne!(
            derive_test(&other, probe(&DATA[3], [7; 32], Mode03::Greedy))
                .unwrap()
                .1,
            id
        );
        // Unused entropy alias: scan scenarios for one rendering the same
        // guard; any match must keep the ordinal.
        let reference = derive_test(&origin, probe(&DATA[0], [0; 32], Mode03::Greedy)).unwrap();
        for byte in 1..=255u8 {
            let alias = derive_test(&origin, probe(&DATA[0], [byte; 32], Mode03::Greedy)).unwrap();
            if alias.0 == reference.0 {
                assert_eq!(alias.1, reference.1);
            }
        }
    }

    /// The runner stand-in with one test whose staged input is unavailable.
    struct Unavailable {
        inner: Runner,
        missing: Hash,
    }

    impl SafetyRunner for Unavailable {
        fn unsafe_on(&mut self, model: &Hash, test: &SafetyTest) -> Result<bool> {
            if test.id() == self.missing {
                return Err(Failure::Pending);
            }
            self.inner.unsafe_on(model, test)
        }
    }

    /// Every scheduled test executes in order after a failing one, and the
    /// verdict and the full charge follow only once the range completes.
    #[test]
    fn every_scheduled_test_runs_after_a_failure() {
        // Four uncovered tests from 0, only ordinal 1 unsafe, A=10 per test.
        let four = roster(4);
        let coverage = Coverage::default();
        let mut runner = Runner::unsafe_at(&four, [1; 32], &[1]);
        assert_eq!(
            tail(&four, &coverage, key(1), PRICE.job, &mut runner).unwrap(),
            Tail::Checked {
                pass: false,
                proposed: Proposed {
                    key: key(1),
                    through: 4,
                    work: 40,
                },
            }
        );
        assert_eq!(runner.ordinals(&four), [0, 1, 2, 3]);
        // An unavailable input at ordinal 3 waits instead of an early verdict.
        let mut waiting = Unavailable {
            inner: Runner::unsafe_at(&four, [1; 32], &[1]),
            missing: four.entries()[3].id,
        };
        assert!(matches!(
            tail(&four, &coverage, key(1), PRICE.job, &mut waiting),
            Err(Failure::Pending)
        ));
        assert_eq!(waiting.inner.ordinals(&four), [0, 1, 2]);

        // A page from 0 with ordinal 0 unsafe still executes all four.
        let eight = roster(8);
        let (page, supplement) = page_at(1, 0);
        let mut runner = Runner::unsafe_at(&eight, [1; 32], &[0]);
        assert!(matches!(
            check_page(
                &eight,
                &coverage,
                key(1),
                &page,
                &supplement,
                PRICE,
                &mut runner
            ),
            Err(Failure::Invalid("unsafe coverage page"))
        ));
        assert_eq!(runner.ordinals(&eight), [0, 1, 2, 3]);
        let mut waiting = Unavailable {
            inner: Runner::unsafe_at(&eight, [1; 32], &[0]),
            missing: eight.entries()[3].id,
        };
        assert!(matches!(
            check_page(
                &eight,
                &coverage,
                key(1),
                &page,
                &supplement,
                PRICE,
                &mut waiting
            ),
            Err(Failure::Pending)
        ));
    }

    /// A remapped router charges every chunk of its weight and bias on both
    /// sides, even when all fields are synthetic zeros and the tensor keeps
    /// its geometry.
    #[test]
    fn remapped_router_slots_charge_both_router_tensors() {
        let parent = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        let mut config = parent.config().clone();
        let nacre_model::FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
            panic!("routed layer 1");
        };
        assert_eq!((slots.len(), config.h), (12, 16));
        let last = slots.last_mut().unwrap();
        assert_eq!(last.id, 11);
        last.id = 12;
        let target = Manifest::build(config, |_, geometry, j| {
            zero_hash(geometry.chunk_elements(j)?)
        })
        .unwrap();
        let router = 2 * (12 * 16 + 12) * 4;
        assert_eq!(router, 1632);
        assert_eq!(
            replacement(&parent, &target).unwrap(),
            Replacement {
                positions: 7 + 2,
                bytes: 6144 + router,
            }
        );
        // Unchanged slot IDs keep every zero router chunk free.
        assert_eq!(
            replacement(&parent, &parent).unwrap(),
            Replacement::default()
        );
    }
}
