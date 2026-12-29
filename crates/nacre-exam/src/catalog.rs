//! Complete bounded typed closure verification and a compact random-access index.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, btree_map::Entry as MapEntry},
    marker::PhantomData,
    rc::Rc,
    sync::Arc,
};

use nacre_codec::{Decode, Encode, Hash, HashContext, Hasher, VarU64, hash_object};
use nacre_rules::{PoolCommitments, outcome::Registry};
use nacre_text::{TOKENIZER_ID, Tokenizer};

use crate::{
    Blob, Body, Bucket, DerivedEntry, Document, Entry, Error, ObjectKey, ObjectKind, Pool, Problem,
    Result, SafetyPool, Shard, Source, Suites,
    guard::Decoder,
    records::{BLOB_DATA_BYTES, BLOB_VERSION, MAX_BUCKET_FAMILIES, MAX_FAMILIES, SHARD_ENTRIES},
    require, valid_ids, window_shape,
};

const POOL_OBJECTS: u64 = 1 << 28;
const POOL_BYTES: u64 = 1 << 44;
const STAGE_BYTES: u64 = 35_184_372_088_832;
const STAGE_OBJECTS: u64 = 536_870_912;
const STAGE_PARTS: u64 = 570_425_344;
const PART_BYTES: u64 = 1_048_576;
const FIXTURE_NOTICE: &[u8] = b"Apache-2.0/T1/TEST-ONLY";

/// The exact roots and tokenizer from the selected RuleSet or genesis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatalogPins {
    pub pool: Hash,
    pub suites: Hash,
    pub tokenizer: Hash,
}

/// Authenticated encoded length and bulk part count, for 10 §2.1 accounting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StagedObject {
    pub key: ObjectKey,
    pub bytes: u64,
    pub parts: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StageUsage {
    pub objects: u64,
    pub bytes: u64,
    pub parts: u64,
}

impl StageUsage {
    /// Pending IDs are already known to be distinct typed objects. Their
    /// count can prove excess without fetching any of their preimages.
    fn check_pending(&self, pending: usize) -> Result<()> {
        if pending as u64 > POOL_OBJECTS.min(STAGE_OBJECTS).saturating_sub(self.objects) {
            return Err(Error::Limit("catalog closure"));
        }
        Ok(())
    }

    fn add(&mut self, object: StagedObject) -> Result<()> {
        let next = Self {
            objects: self.objects.checked_add(1).ok_or(Error::Limit("objects"))?,
            bytes: self
                .bytes
                .checked_add(object.bytes)
                .ok_or(Error::Limit("bytes"))?,
            parts: self
                .parts
                .checked_add(object.parts)
                .ok_or(Error::Limit("parts"))?,
        };
        if next.objects > POOL_OBJECTS.min(STAGE_OBJECTS)
            || next.bytes > POOL_BYTES.min(STAGE_BYTES)
            || next.parts > STAGE_PARTS
        {
            return Err(Error::Limit("catalog closure"));
        }
        *self = next;
        Ok(())
    }
}

/// Local transport allowance, separate from authenticated catalog visits.
pub trait CatalogReadBudget {
    fn limit(&mut self, max_bytes: usize) -> Result<usize>;
    fn charge(&mut self, bytes: usize) -> Result<()>;
    /// Settle an outstanding stream reservation made with `charge`.
    /// The stream holds exclusive access to the budget until this call.
    fn settle(&mut self, reserved: usize, consumed: usize);
    fn exhausted(&mut self) -> Error;
}

/// A checked catalog copy. Overlength copies need only their authenticated
/// length after staging has verified and retained the complete wire bytes.
pub struct CatalogCopy {
    key: ObjectKey,
    length: u64,
    raw: Option<Vec<u8>>,
}

impl CatalogCopy {
    pub fn from_wire(key: ObjectKey, raw: Vec<u8>) -> Result<Self> {
        if ObjectKey::from_wire(key.kind, &raw) != key {
            return Err(Error::WrongCopy(key));
        }
        Ok(Self {
            key,
            length: raw.len() as u64,
            raw: (raw.len() <= key.kind.max_bytes()).then_some(raw),
        })
    }

    pub fn verify_overlength(
        key: ObjectKey,
        length: u64,
        input: impl std::io::Read,
    ) -> Result<Self> {
        require(
            length > key.kind.max_bytes() as u64,
            "overlength catalog copy",
        )?;
        let checked =
            nacre_codec::h_reader(key.kind.context(), input.take(length.saturating_add(1)))
                .map_err(|error| Error::Storage(error.to_string()))?;
        if checked != (key.id, length) {
            return Err(Error::WrongCopy(key));
        }
        Ok(Self {
            key,
            length,
            raw: None,
        })
    }

    pub fn length(&self, key: ObjectKey) -> Result<u64> {
        if self.key != key {
            return Err(Error::WrongCopy(key));
        }
        Ok(self.length)
    }

    pub fn raw(&self) -> Option<&[u8]> {
        self.raw.as_deref()
    }
}

/// A complete source response, with its framing length before authentication.
pub struct CatalogStream<'a> {
    pub length: usize,
    pub reader: Box<dyn std::io::Read + 'a>,
}

/// Local checked staging storage. Fetch only the requested typed ID, with a
/// bounded read using `max_bytes`. `None` means unavailable. An incorrect
/// copy is recoverable and is distinguished from authenticated malformed data.
///
/// `admit` is called once per reached typed object, in canonical breadth-first
/// order, at the verified encoded length before decoding. A proposal executor
/// can charge its prefix union/dependency meter here, including on cache hits
/// and for objects whose subsequent decoding fails. The callback may fail the
/// staging attempt and its charges belong to the caller's attempt journal.
/// The caller controls retention and publication; this crate performs no I/O.
pub trait CatalogSource {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> Result<Option<Vec<u8>>>;

    /// A source with fallback copies charges each read before trying the next.
    /// A transport error may have consumed the full requested allowance.
    fn fetch_metered(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> Result<Option<Vec<u8>>> {
        let limit = budget.limit(max_bytes)?;
        match self.fetch(key, limit) {
            Ok(Some(raw)) => {
                budget.charge(raw.len().min(limit))?;
                if raw.len() > limit {
                    return Err(if limit < max_bytes {
                        budget.exhausted()
                    } else {
                        Error::WrongCopy(key)
                    });
                }
                Ok(Some(raw))
            }
            Ok(None) if limit == max_bytes => Ok(None),
            Ok(None) => Err(budget.exhausted()),
            Err(error) => {
                budget.charge(limit)?;
                Err(if limit < max_bytes {
                    budget.exhausted()
                } else {
                    error
                })
            }
        }
    }

    fn stage_copy(&mut self, key: ObjectKey) -> Result<Option<CatalogCopy>> {
        self.fetch(key, key.kind.max_bytes())?
            .map(|raw| CatalogCopy::from_wire(key, raw))
            .transpose()
    }

    fn stage_copy_metered(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> Result<Option<CatalogCopy>> {
        self.fetch_metered(key, max_bytes, budget)?
            .map(|raw| CatalogCopy::from_wire(key, raw))
            .transpose()
    }

    /// File-backed sources can stream large copies through the read allowance.
    fn open_metered<'a>(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &'a mut dyn CatalogReadBudget,
    ) -> Result<Option<CatalogStream<'a>>> {
        Ok(self
            .fetch_metered(key, max_bytes, budget)?
            .map(|raw| CatalogStream {
                length: raw.len(),
                reader: Box::new(std::io::Cursor::new(raw)),
            }))
    }

    /// Share a replay transport budget with a detached archive dependency.
    fn charge_detached_read(&mut self, _length: u64) -> Result<()> {
        Ok(())
    }

    fn admit(&mut self, _object: StagedObject) -> Result<()> {
        Ok(())
    }

    fn retain(&mut self, object: StagedObject, _raw: &[u8]) -> Result<()> {
        self.admit(object)
    }

    fn edge(&mut self, _parent: ObjectKey, _child: ObjectKey) -> Result<()> {
        Ok(())
    }
}

impl<F> CatalogSource for F
where
    F: FnMut(ObjectKey, usize) -> Result<Option<Vec<u8>>>,
{
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        self(key, max_bytes)
    }
}

fn authenticated(source: &mut impl CatalogSource, key: ObjectKey) -> Result<Vec<u8>> {
    let raw = source
        .fetch(key, key.kind.max_bytes())?
        .ok_or(Error::Missing(key))?;
    if ObjectKey::from_wire(key.kind, &raw) != key {
        return Err(Error::WrongCopy(key));
    }
    Ok(raw)
}

struct Staging<'a, S> {
    source: &'a mut S,
    usage: StageUsage,
}

impl<S: CatalogSource> Staging<'_, S> {
    fn read<T: Decode>(&mut self, kind: ObjectKind, id: Hash) -> Result<T> {
        self.read_with(kind, id, T::decode_exact)
    }

    fn read_with<T>(
        &mut self,
        kind: ObjectKind,
        id: Hash,
        decode: impl FnOnce(&[u8]) -> std::result::Result<T, nacre_codec::Error>,
    ) -> Result<T> {
        self.usage.check_pending(1)?;
        let key = ObjectKey::new(kind, id);
        let copy = self.source.stage_copy(key)?.ok_or(Error::Missing(key))?;
        let bytes = copy.length(key)?;
        let object = StagedObject {
            key,
            bytes,
            parts: bytes.div_ceil(PART_BYTES),
        };
        self.usage.add(object)?;
        match copy.raw {
            Some(raw) => {
                self.source.retain(object, &raw)?;
                Ok(decode(&raw)?)
            }
            None => {
                self.source.admit(object)?;
                Err(Error::Limit("catalog object bytes"))
            }
        }
    }

    fn edges(
        &mut self,
        parent: ObjectKey,
        kind: ObjectKind,
        ids: impl IntoIterator<Item = Hash>,
    ) -> Result<()> {
        for id in ids {
            self.source.edge(parent, ObjectKey::new(kind, id))?;
        }
        Ok(())
    }
}

/// Public catalog domain. Only the pinned 01 tokenizer decoder is used for staging.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Public;

/// Explicit offline test domain. This type cannot enter an API requiring
/// `Catalog<Public>`, and is absent from ordinary production builds.
#[cfg(any(test, feature = "fixture-replay"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fixture;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LossDocument {
    pub document: Hash,
    pub ids: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexedEntry {
    pub entry: Entry,
    pub loss: Option<LossDocument>,
}

/// The roster and exclusion pins supplied by the authenticated measurement definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy1 {
    registry: Arc<Registry>,
    counterparts: Arc<BTreeSet<Hash>>,
}

impl Policy1 {
    pub fn new(registry: Arc<Registry>, counterparts: Arc<BTreeSet<Hash>>) -> Self {
        Self {
            registry,
            counterparts,
        }
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    pub(crate) fn excludes(&self, id: Hash) -> bool {
        self.counterparts.contains(&id)
    }
}

/// A catalog can only be obtained after the complete authenticated graph has
/// passed staging. The index retains each original bucket ordinal and loss
/// document length without retaining all large problem and token bodies in RAM.
#[derive(Debug)]
pub struct Catalog<D = Public> {
    pins: CatalogPins,
    stored_pool: Hash,
    pool_bytes: u64,
    policy1: Option<Policy1>,
    /// Pool.policy: 0 or 1, or the safety policy 2 or 3.
    policy: u16,
    buckets: Arc<[Vec<IndexedEntry>]>,
    pub(crate) novelty: Arc<BaseIndex>,
    usage: StageUsage,
    fixture: bool,
    domain: PhantomData<D>,
}

/// Locally retained, immutable catalog structure. Only staging constructs it.
#[derive(Clone, Debug)]
pub struct CatalogCompletion {
    pins: CatalogPins,
    stored_pool: Hash,
    pool_bytes: u64,
    policy1: Option<Policy1>,
    /// Pool.policy: 0 or 1, or the safety policy 2 or 3.
    policy: u16,
    buckets: Arc<[Vec<IndexedEntry>]>,
    novelty: Arc<BaseIndex>,
    usage: StageUsage,
    fixture: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Member {
    pub kind: u8,
    pub problem: Hash,
}

/// Staged once, including sources outside the loss buckets. A token lookup
/// retrieves only documents with a matching key, then compares the full IDs.
/// The key alone never establishes equality. Long documents cannot equal a
/// post, so no document bodies need to stay resident in this index.
#[derive(Clone, Debug, Default)]
pub(crate) struct BaseIndex {
    pub(crate) ids: BTreeSet<Hash>,
    pub(crate) originals: BTreeMap<Hash, Hash>,
    copies: BTreeSet<Hash>,
    paid_copies: BTreeSet<Hash>,
    documents: BTreeMap<Hash, Vec<Hash>>,
}

fn comparison_blob(length: usize) -> Hasher {
    let mut prefix = Vec::with_capacity(2 + 4);
    BLOB_VERSION.encode(&mut prefix);
    VarU64(length as u64).encode(&mut prefix);
    let mut hasher = Hasher::new(HashContext::ExamBlob);
    hasher.update(&prefix);
    hasher
}

pub(crate) fn comparison_id(data: &[u8]) -> Result<Hash> {
    let words = data
        .split(|byte| matches!(byte, 9..=13 | 32))
        .filter(|word| !word.is_empty());
    let mut length = 0usize;
    for word in words.clone() {
        length = length
            .saturating_add(word.len())
            .saturating_add(usize::from(length != 0));
        if length > BLOB_DATA_BYTES {
            return Err(Error::Limit("normalized comparison bytes"));
        }
    }
    let mut hasher = comparison_blob(length);
    for (index, word) in words.enumerate() {
        if index != 0 {
            hasher.update(b" ");
        }
        hasher.update(word);
    }
    Ok(hasher.finalize())
}

pub(crate) fn token_key(tokens: &[u32]) -> Result<Hash> {
    // Local lookup key only. Encode the little-endian array as a Blob.
    let length = tokens
        .len()
        .checked_mul(size_of::<u32>())
        .filter(|&length| length <= BLOB_DATA_BYTES)
        .ok_or(Error::Limit("token comparison bytes"))?;
    let mut hasher = comparison_blob(length);
    for token in tokens {
        hasher.update(&token.to_le_bytes());
    }
    Ok(hasher.finalize())
}

/// Keep the retired records shared with their historical panels. A base
/// switch can query this index even for a trial interrupted before its draw.
#[derive(Clone, Debug, Default)]
pub(crate) struct PostIndex {
    ids: BTreeSet<Hash>,
    copies: BTreeSet<Hash>,
    paid_copies: BTreeSet<Hash>,
    documents: BTreeMap<Hash, Vec<Arc<DerivedEntry>>>,
}

impl PostIndex {
    pub(crate) fn capacity_bytes(&self, seen: &mut impl nacre_codec::SeenAddresses) -> u128 {
        if !seen.insert(self as *const Self as usize) {
            return 0;
        }
        let mut bytes =
            ((self.ids.len() + self.copies.len() + self.paid_copies.len()) * 56) as u128;
        for records in self.documents.values() {
            bytes += (80 + records.capacity() * size_of::<Arc<DerivedEntry>>()) as u128;
            for post in records {
                if seen.insert(Arc::as_ptr(post) as usize) {
                    bytes += 2 * crate::opening::MAX_OPEN_BYTES as u128;
                }
            }
        }
        bytes
    }

    pub(crate) fn insert(&mut self, post: &Arc<DerivedEntry>) {
        self.ids.insert(post.problem.family);
        self.copies.insert(post.normalized);
        self.documents
            .entry(post.token_key)
            .or_default()
            .push(Arc::clone(post));
    }

    fn contains_tokens(&self, key: Hash, tokens: &[u32]) -> bool {
        self.documents.get(&key).is_some_and(|posts| {
            posts
                .iter()
                .any(|post| post.document.tokens.as_slice() == tokens)
        })
    }

    pub(crate) fn contains(&self, post: &DerivedEntry) -> bool {
        self.ids.contains(&post.problem.family)
            || self.copies.contains(&post.normalized)
            || self.contains_tokens(post.token_key, post.document.tokens.as_slice())
    }

    pub(crate) fn check_base(
        &self,
        base: &BaseIndex,
        source: &mut impl CatalogSource,
    ) -> Result<()> {
        if self.ids.is_empty() {
            return Ok(());
        }
        require(
            self.ids.is_disjoint(&base.ids) && self.copies.is_disjoint(&base.copies),
            "retired post in base",
        )?;
        // Only a token key hit needs an authenticated document read.
        for (&key, ids) in &base.documents {
            if self.documents.contains_key(&key) {
                for &id in ids {
                    let document = load_document(id, source)?;
                    require(
                        !self.contains_tokens(key, document.tokens.as_slice()),
                        "retired post in base",
                    )?;
                }
            }
        }
        Ok(())
    }
}

impl BaseIndex {
    pub(crate) fn capacity_bytes(&self) -> u128 {
        ((self.ids.len() + self.copies.len() + self.paid_copies.len()) * 56
            + self.originals.len() * 88
            + self
                .documents
                .values()
                .map(|ids| 80 + ids.capacity() * size_of::<Hash>())
                .sum::<usize>()) as u128
    }

    pub(crate) fn include(&mut self, base: &Self) {
        self.ids.extend(&base.ids);
        self.copies.extend(&base.copies);
        for (&key, documents) in &base.documents {
            let ids = self.documents.entry(key).or_default();
            ids.extend(documents);
            ids.sort_unstable();
            ids.dedup();
        }
    }

    pub(crate) fn duplicate(
        &self,
        posts: &PostIndex,
        original: Hash,
        normalized: Hash,
        tokens: &[u32],
        source: &mut impl CatalogSource,
    ) -> Result<bool> {
        if self.ids.contains(&original)
            || self.copies.contains(&normalized)
            || posts.ids.contains(&original)
            || posts.copies.contains(&normalized)
        {
            return Ok(true);
        }
        if tokens.len() > 4096 {
            return Err(Error::Limit("opening tokens"));
        }
        let key = token_key(tokens)?;
        if posts.contains_tokens(key, tokens) {
            return Ok(true);
        }
        if let Some(ids) = self.documents.get(&key) {
            for &id in ids {
                if load_document(id, source)?.tokens.as_slice() == tokens {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

impl Catalog<Public> {
    pub fn stage(
        pins: CatalogPins,
        tokenizer: &Tokenizer,
        source: &mut impl CatalogSource,
    ) -> Result<Self> {
        Self::stage_with_policy(pins, tokenizer, source, None)
    }

    pub fn stage_with_policy(
        pins: CatalogPins,
        tokenizer: &Tokenizer,
        source: &mut impl CatalogSource,
        policy1: Option<Policy1>,
    ) -> Result<Self> {
        require(
            pins.tokenizer == TOKENIZER_ID && tokenizer.id() == pins.tokenizer,
            "tokenizer commitment",
        )?;
        stage(pins, Decoder::Public(tokenizer), source, policy1)
    }
}

#[cfg(any(test, feature = "fixture-replay"))]
impl Catalog<Fixture> {
    /// Offline nacre-tiny replay only. Supply the commitments and network
    /// from a checked private genesis. Require the exact tiny zero model,
    /// tokenizer pin, roots and synthetic fixture source convention. No public
    /// catalog entry point selects this decoder.
    pub fn stage_fixture(
        pins: CatalogPins,
        network: nacre_codec::Network,
        zero_model: Hash,
        source: &mut impl CatalogSource,
    ) -> Result<Self> {
        Self::stage_fixture_with_policy(pins, network, zero_model, source, None)
    }

    pub fn stage_fixture_with_policy(
        pins: CatalogPins,
        network: nacre_codec::Network,
        zero_model: Hash,
        source: &mut impl CatalogSource,
        policy1: Option<Policy1>,
    ) -> Result<Self> {
        let tiny_model = nacre_store::Manifest::genesis(nacre_model::Profile::NacreTiny)
            .map_err(|error| Error::Storage(error.to_string()))?
            .model_hash();
        require(
            matches!(network, nacre_codec::Network::Private(_))
                && zero_model == tiny_model
                && pins.tokenizer == TOKENIZER_ID,
            "fixture genesis domain",
        )?;
        stage(pins, Decoder::Fixture, source, policy1)
    }

    /// An in-memory index with `extra` more entries than each quota of
    /// `policy` and empty quota-0 kinds, under synthetic pins. It draws real
    /// rows of the policy's width without staging any object; for unit tests
    /// of row-count handling only.
    pub fn indexed_fixture(policy: u16, extra: u32) -> Self {
        let quotas = nacre_codec::exam::quotas(policy);
        let entry = |kind: u8, ordinal: u32| {
            let mut family = [kind; 32];
            family[1..5].copy_from_slice(&ordinal.to_be_bytes());
            let mut problem = family;
            problem[31] ^= 0xff;
            Entry { family, problem }
        };
        let buckets: Vec<Vec<IndexedEntry>> = (0..25u8)
            .map(|kind| {
                let quota = quotas[usize::from(kind)];
                let count = if quota == 0 { 0 } else { quota + extra };
                (0..count)
                    .map(|i| IndexedEntry {
                        entry: entry(kind, i),
                        loss: (kind < 7).then(|| LossDocument {
                            document: entry(kind, i).problem,
                            ids: 4096,
                        }),
                    })
                    .collect()
            })
            .collect();
        Catalog {
            pins: CatalogPins {
                pool: [policy as u8; 32],
                suites: [9; 32],
                tokenizer: TOKENIZER_ID,
            },
            stored_pool: [policy as u8; 32],
            pool_bytes: 0,
            policy1: None,
            policy,
            buckets: buckets.into(),
            novelty: Arc::default(),
            usage: StageUsage::default(),
            fixture: true,
            domain: PhantomData,
        }
    }
}

impl<D> Catalog<D> {
    pub fn pins(&self) -> CatalogPins {
        self.pins
    }
    pub fn is_safety(&self) -> bool {
        nacre_codec::exam::is_safety_policy(self.policy)
    }

    /// The Pool policy selecting quotas, rows and the safety jobs.
    pub fn policy(&self) -> u16 {
        self.policy
    }

    /// Per-kind draw quotas of this catalog's policy.
    pub fn quotas(&self) -> &'static [u32; 25] {
        nacre_codec::exam::quotas(self.policy)
    }

    /// Logical rows per comparison under this catalog's policy.
    pub fn rows(&self) -> usize {
        nacre_codec::exam::rows(self.policy)
    }

    pub fn policy1(&self) -> Option<&Policy1> {
        self.policy1.as_ref()
    }

    pub fn capacity_bytes(&self, seen: &mut impl nacre_codec::SeenAddresses) -> u128 {
        let mut bytes = 0;
        if seen.insert(self.buckets.as_ptr() as usize) {
            bytes += (std::mem::size_of_val(self.buckets.as_ref())
                + self
                    .buckets
                    .iter()
                    .map(|bucket| bucket.capacity() * size_of::<IndexedEntry>())
                    .sum::<usize>()) as u128;
        }
        if seen.insert(Arc::as_ptr(&self.novelty) as usize) {
            bytes += self.novelty.capacity_bytes();
        }
        if let Some(policy) = &self.policy1 {
            if seen.insert(Arc::as_ptr(&policy.registry) as usize) {
                bytes += std::mem::size_of_val(policy.registry.families()) as u128;
            }
            if seen.insert(Arc::as_ptr(&policy.counterparts) as usize) {
                bytes += policy.counterparts.len() as u128 * 56;
            }
        }
        bytes
    }

    pub fn usage(&self) -> StageUsage {
        self.usage
    }

    pub fn completion(&self) -> CatalogCompletion {
        CatalogCompletion {
            pins: self.pins,
            stored_pool: self.stored_pool,
            pool_bytes: self.pool_bytes,
            policy1: self.policy1.clone(),
            policy: self.policy,
            buckets: Arc::clone(&self.buckets),
            novelty: Arc::clone(&self.novelty),
            usage: self.usage,
            fixture: self.fixture,
        }
    }

    /// Restore a completion within the same staging domain and tokenizer.
    pub fn reuse(&self, checked: &CatalogCompletion, pins: CatalogPins) -> Result<Self> {
        require(
            checked.pins == pins
                && self.pins.tokenizer == pins.tokenizer
                && self.fixture == checked.fixture,
            "catalog completion binding",
        )?;
        Ok(Self {
            pins,
            stored_pool: checked.stored_pool,
            pool_bytes: checked.pool_bytes,
            policy1: checked.policy1.clone(),
            policy: checked.policy,
            buckets: Arc::clone(&checked.buckets),
            novelty: Arc::clone(&checked.novelty),
            usage: checked.usage,
            fixture: checked.fixture,
            domain: PhantomData,
        })
    }

    /// Reuse a checked stored closure for an independently authorized Rules
    /// bridge. Check the exact Pool 3 preimage and replace its charged visit.
    pub fn rebind_policy1(
        &self,
        pins: CatalogPins,
        raw: &[u8],
        suites: &[u8],
        policy1: Policy1,
    ) -> Result<Self> {
        require(!self.is_safety(), "mixed exam policies")?;
        policy1.registry.check_generator_one_classes()?;
        let pool = PoolCommitments::from_policy1_raw(raw, suites, &policy1.registry)?;
        require(
            pins.pool == pool.pool()
                && pins.suites == pool.guards()
                && pins.suites == self.pins.suites
                && pins.tokenizer == self.pins.tokenizer
                && pool.stored_pool() == self.stored_pool,
            "bridge catalog binding",
        )?;
        let mut checked = self.completion();
        checked.pins = pins;
        checked.policy = pool.policy();
        checked.policy1 = Some(policy1);
        checked.usage.objects -= 1;
        checked.usage.bytes -= self.pool_bytes;
        checked.usage.parts -= self.pool_bytes.div_ceil(PART_BYTES);
        checked.pool_bytes = raw.len() as u64;
        checked.usage.add(StagedObject {
            key: ObjectKey::new(ObjectKind::Pool, pins.pool),
            bytes: checked.pool_bytes,
            parts: checked.pool_bytes.div_ceil(PART_BYTES),
        })?;
        let next = self.reuse(&checked, pins)?;
        next.check_counterparts()?;
        Ok(next)
    }

    fn check_counterparts(&self) -> Result<()> {
        if let Some(policy) = &self.policy1 {
            let paid_family = |id| {
                self.buckets[..17].iter().any(|bucket| {
                    bucket
                        .binary_search_by_key(&id, |entry| entry.entry.family)
                        .is_ok()
                })
            };
            for &id in policy.counterparts.iter() {
                require(
                    !self.novelty.paid_copies.contains(&id)
                        && !paid_family(id)
                        && !self
                            .novelty
                            .originals
                            .get(&id)
                            .is_some_and(|&family| paid_family(family)),
                    "stored outcome counterpart in paid material",
                )?;
            }
        }
        Ok(())
    }

    fn members(&self) -> impl Iterator<Item = (Hash, Member)> + '_ {
        let mut heads: BinaryHeap<_> = self
            .buckets
            .iter()
            .enumerate()
            .filter_map(|(kind, entries)| {
                entries.first().map(|e| Reverse((e.entry.family, kind, 0)))
            })
            .collect();
        std::iter::from_fn(move || {
            let Reverse((family, kind, ordinal)) = heads.pop()?;
            if let Some(next) = self.buckets[kind].get(ordinal + 1) {
                heads.push(Reverse((next.entry.family, kind, ordinal + 1)));
            }
            Some((
                family,
                Member {
                    kind: kind as u8,
                    problem: self.buckets[kind][ordinal].entry.problem,
                },
            ))
        })
    }

    /// Stream one old/new member tuple for each changed family.
    pub fn difference<'a>(
        &'a self,
        next: &'a Self,
    ) -> impl Iterator<Item = (Hash, Option<Member>, Option<Member>)> + 'a {
        let mut old = self.members().peekable();
        let mut new = next.members().peekable();
        std::iter::from_fn(move || {
            loop {
                match (old.peek(), new.peek()) {
                    (Some(&(a, x)), Some(&(b, y))) if a == b => {
                        old.next();
                        new.next();
                        if x != y {
                            return Some((a, Some(x), Some(y)));
                        }
                    }
                    (Some(&(a, x)), Some(&(b, _))) if a < b => {
                        old.next();
                        return Some((a, Some(x), None));
                    }
                    (_, Some(&(b, y))) => {
                        new.next();
                        return Some((b, None, Some(y)));
                    }
                    (Some(&(a, x)), None) => {
                        old.next();
                        return Some((a, Some(x), None));
                    }
                    (None, None) => return None,
                }
            }
        })
    }

    pub fn family_count(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }
    pub fn bucket(&self, kind: u8) -> Option<&[IndexedEntry]> {
        self.buckets.get(usize::from(kind)).map(Vec::as_slice)
    }
    pub fn entry(&self, kind: u8, ordinal: u32) -> Option<&IndexedEntry> {
        self.bucket(kind)?.get(ordinal as usize)
    }

    /// Reload an immutable problem from the checked store for scoring. A
    /// missing or bad copy after staging is still a data availability error.
    pub fn load_problem(
        &self,
        kind: u8,
        ordinal: u32,
        source: &mut impl CatalogSource,
    ) -> Result<Problem> {
        let entry = self
            .entry(kind, ordinal)
            .ok_or(Error::Invalid("catalog ordinal"))?
            .entry;
        let raw = authenticated(source, ObjectKey::new(ObjectKind::Problem, entry.problem))?;
        let problem = Problem::decode_exact(&raw)?;
        require(
            problem.kind == kind && problem.family == entry.family,
            "problem index commitment",
        )?;
        Ok(problem)
    }
}

type ProblemPositions = BTreeMap<Hash, (u8, usize, Hash)>;
type SourceFamilies = BTreeMap<Hash, Option<(Hash, bool)>>;

struct DocumentEdges {
    sources: Rc<Vec<Hash>>,
    positions: Vec<(u8, usize)>,
}

#[derive(Default)]
struct BlobEdges {
    original: bool,
    rendered: bool,
    notices: bool,
    provenance: bool,
    paid: bool,
}

fn stage<D>(
    pins: CatalogPins,
    decoder: Decoder<'_>,
    source: &mut impl CatalogSource,
    policy1: Option<Policy1>,
) -> Result<Catalog<D>> {
    let mut staging = Staging {
        source,
        usage: StageUsage::default(),
    };
    // Both are direct roots in the selected RuleSet. Suites precedes Pool
    // numerically; children are reached only in the following frontier.
    let suites: Suites = staging.read(ObjectKind::Suites, pins.suites)?;
    let mut shard_ids = BTreeSet::new();
    // The policy is known only after the Pool; quotas are checked below.
    let suite_count = validate_roster(suites.buckets.as_slice(), 7, 25, &mut shard_ids)?;
    staging.edges(
        ObjectKey::new(ObjectKind::Suites, pins.suites),
        ObjectKind::Shard,
        shard_ids.iter().copied(),
    )?;
    let before_pool = staging.usage.bytes;
    let (mut pool, safety) =
        staging.read_with(ObjectKind::Pool, pins.pool, |raw| match &policy1 {
            Some(policy) => Ok((Pool::decode_policy1(raw, &policy.registry)?, false)),
            None if raw.starts_with(&4u16.to_le_bytes()) => {
                let (policy, pool) = SafetyPool::decode_policy(raw)?;
                Ok((
                    Pool {
                        tokenizer: 0,
                        policy,
                        loss: pool.loss,
                        suites: pool.suites,
                    },
                    true,
                ))
            }
            None => Ok((Pool::decode_exact(raw)?, false)),
        })?;
    let pool_bytes = staging.usage.bytes - before_pool;
    let policy = if safety {
        pool.policy
    } else {
        u16::from(policy1.is_some())
    };
    require(
        pool.tokenizer == 0 && pool.policy == policy && pool.suites == pins.suites,
        "pool selectors/suites commitment",
    )?;
    if safety {
        crate::safety::Generator::stage(decoder)?;
    }
    let loss_count = validate_roster(pool.loss.as_slice(), 0, 7, &mut shard_ids)?;
    check_quotas(policy, pool.loss.as_slice())?;
    check_quotas(policy, suites.buckets.as_slice())?;
    require(
        suite_count
            .checked_add(loss_count)
            .ok_or(Error::Limit("families"))?
            <= MAX_FAMILIES,
        "pool family limit",
    )?;
    let pool_key = ObjectKey::new(ObjectKind::Pool, pins.pool);
    staging.edges(
        pool_key,
        ObjectKind::Shard,
        pool.loss
            .as_slice()
            .iter()
            .flat_map(|bucket| bucket.shards.as_slice().iter().copied()),
    )?;
    staging.edges(pool_key, ObjectKind::Suites, [pins.suites])?;
    pool.policy = 0;
    let stored_pool = if policy1.is_some() || safety {
        hash_object(HashContext::ExamPool, &pool)
    } else {
        pins.pool
    };
    let buckets: Vec<_> = pool
        .loss
        .into_inner()
        .into_iter()
        .chain(suites.buckets.into_inner())
        .collect();
    let (mut index, problems) = stage_shards(&mut staging, &buckets)?;
    let (documents, sources) = stage_problems(&mut staging, problems, decoder)?;
    let mut novelty = BaseIndex::default();
    novelty
        .ids
        .extend(index.iter().flatten().map(|e| e.entry.family));
    // Source and Document share one frontier (Source is lower kind). A loss
    // document's source list must equal its referring problem's list, so every
    // Document -> Source edge is already reached by the Problem -> Source edge.
    let mut blobs = BTreeMap::new();
    let mut remaining = sources.len() + documents.len();
    for (id, family) in sources {
        remaining -= 1;
        let source: Source = staging.read(ObjectKind::Source, id)?;
        stage_source(&source, decoder.is_fixture())?;
        let (family, paid) = family.ok_or(Error::Invalid("source in multiple families"))?;
        require(
            novelty
                .originals
                .insert(source.original, family)
                .is_none_or(|old| old == family),
            "original in multiple families",
        )?;
        blob_edges(&mut blobs, source.notices, &staging.usage, remaining)?.notices = true;
        blob_edges(&mut blobs, source.provenance, &staging.usage, remaining)?.provenance = true;
        let original = blob_edges(&mut blobs, source.original, &staging.usage, remaining)?;
        original.original = true;
        original.paid |= paid;
        staging.edges(
            ObjectKey::new(ObjectKind::Source, id),
            ObjectKind::Blob,
            [source.notices, source.provenance, source.original],
        )?;
    }
    for (id, edges) in documents {
        remaining -= 1;
        let document: Document = staging.read(ObjectKind::Document, id)?;
        require(
            document.sources.as_slice() == edges.sources.as_slice(),
            "document source links",
        )?;
        let ids = document.tokens.as_slice();
        valid_ids(ids)?;
        if ids.len() <= 4096 {
            novelty
                .documents
                .entry(token_key(ids)?)
                .or_default()
                .push(id);
        }
        for (kind, ordinal) in edges.positions {
            let (length, _) = window_shape(kind).ok_or(Error::Invalid("loss kind"))?;
            require(ids.len() >= length as usize, "document window length")?;
            index[usize::from(kind)][ordinal].loss = Some(LossDocument {
                document: id,
                ids: ids.len() as u32,
            });
        }
        let rendered = blob_edges(&mut blobs, document.rendered, &staging.usage, remaining)?;
        rendered.rendered = true;
        rendered.paid = true;
        let key = ObjectKey::new(ObjectKind::Document, id);
        staging.edges(
            key,
            ObjectKind::Source,
            document.sources.as_slice().iter().copied(),
        )?;
        staging.edges(key, ObjectKind::Blob, [document.rendered])?;
    }
    for (id, edges) in blobs {
        let blob: Blob = staging.read(ObjectKind::Blob, id)?;
        if edges.original || edges.rendered {
            novelty.ids.insert(id);
            let normalized = comparison_id(blob.data.as_slice())?;
            novelty.copies.insert(normalized);
            if edges.paid {
                novelty.paid_copies.insert(normalized);
                if edges.rendered {
                    novelty.paid_copies.insert(id);
                }
            }
        }
        stage_blob(blob.data.as_slice(), edges, decoder.is_fixture())?;
    }
    let catalog = Catalog {
        pins,
        stored_pool,
        pool_bytes,
        policy1,
        policy,
        buckets: index.into(),
        novelty: Arc::new(novelty),
        usage: staging.usage,
        fixture: decoder.is_fixture(),
        domain: PhantomData,
    };
    catalog.check_counterparts()?;
    Ok(catalog)
}

fn validate_roster(
    buckets: &[Bucket],
    first: usize,
    end: usize,
    seen: &mut BTreeSet<Hash>,
) -> Result<u32> {
    require(buckets.len() == end - first, "bucket roster")?;
    let mut total = 0u32;
    for (offset, bucket) in buckets.iter().enumerate() {
        let kind = first + offset;
        require(
            usize::from(bucket.kind) == kind && bucket.count <= MAX_BUCKET_FAMILIES,
            "bucket kind/count",
        )?;
        total = total
            .checked_add(bucket.count)
            .ok_or(Error::Limit("families"))?;
        require(total <= MAX_FAMILIES, "pool family limit")?;
        require(
            bucket.shards.as_slice().len() == (bucket.count as usize).div_ceil(SHARD_ENTRIES),
            "bucket shard count",
        )?;
        for &id in bucket.shards.as_slice() {
            require(seen.insert(id), "repeated shard ID")?;
        }
    }
    Ok(total)
}

/// Each bucket holds at least its policy's quota. A quota-0 bucket is empty:
/// count 0 and no shards, so policy 3 has exactly one Suites object.
fn check_quotas(policy: u16, buckets: &[Bucket]) -> Result<()> {
    let quotas = nacre_codec::exam::quotas(policy);
    for bucket in buckets {
        let quota = quotas[usize::from(bucket.kind)];
        require(
            if quota == 0 {
                bucket.count == 0
            } else {
                bucket.count >= quota
            },
            "bucket kind/count",
        )?;
    }
    Ok(())
}

/// The two direct roots have already passed validate_roster. Verify each
/// shard in frontier order, checking a boundary as soon as both sides have
/// arrived, then flatten each bucket in its committed shard order.
fn stage_shards<S: CatalogSource>(
    staging: &mut Staging<'_, S>,
    buckets: &[Bucket],
) -> Result<(Vec<Vec<IndexedEntry>>, ProblemPositions)> {
    let mut remaining_shards = buckets
        .iter()
        .map(|bucket| bucket.shards.as_slice().len())
        .sum();
    staging.usage.check_pending(remaining_shards)?;
    let mut shard_keys = BTreeMap::new();
    let mut pieces = Vec::new();
    for (kind, bucket) in buckets.iter().enumerate() {
        let count = bucket.count as usize;
        pieces.push(vec![Vec::<Entry>::new(); bucket.shards.as_slice().len()]);
        for (ordinal, &shard) in bucket.shards.as_slice().iter().enumerate() {
            let size = (count - ordinal * SHARD_ENTRIES).min(SHARD_ENTRIES);
            shard_keys.insert(shard, (kind, ordinal, size));
        }
    }
    let mut families = BTreeSet::new();
    let mut problems = ProblemPositions::new();
    for (id, (kind, ordinal, count)) in shard_keys {
        remaining_shards -= 1;
        let shard: Shard = staging.read(ObjectKind::Shard, id)?;
        require(
            usize::from(shard.kind) == kind && shard.entries.as_slice().len() == count,
            "shard kind/count",
        )?;
        let entries = shard.entries.into_inner();
        require(
            entries
                .windows(2)
                .all(|pair| pair[0].family < pair[1].family),
            "bucket family order",
        )?;
        let bucket = &mut pieces[kind];
        let first = entries.first().expect("nonempty verified shard").family;
        let last = entries.last().expect("nonempty verified shard").family;
        if ordinal > 0 {
            require(
                bucket[ordinal - 1]
                    .last()
                    .is_none_or(|entry| entry.family < first),
                "bucket family order",
            )?;
        }
        if let Some(next) = bucket.get(ordinal + 1).and_then(|entries| entries.first()) {
            require(last < next.family, "bucket family order")?;
        }
        for (offset, entry) in entries.iter().enumerate() {
            require(families.insert(entry.family), "duplicate catalog family")?;
            let pending = remaining_shards + problems.len() + 1;
            match problems.entry(entry.problem) {
                MapEntry::Occupied(_) => return Err(Error::Invalid("repeated problem ID")),
                MapEntry::Vacant(position) => {
                    staging.usage.check_pending(pending)?;
                    position.insert((kind as u8, ordinal * SHARD_ENTRIES + offset, entry.family));
                }
            }
        }
        staging.edges(
            ObjectKey::new(ObjectKind::Shard, id),
            ObjectKind::Problem,
            entries.iter().map(|entry| entry.problem),
        )?;
        bucket[ordinal] = entries;
    }
    let index = pieces
        .into_iter()
        .map(|bucket| {
            bucket
                .into_iter()
                .flatten()
                .map(|entry| IndexedEntry { entry, loss: None })
                .collect()
        })
        .collect();
    Ok((index, problems))
}

fn stage_problems<S: CatalogSource>(
    staging: &mut Staging<'_, S>,
    problems: ProblemPositions,
    decoder: Decoder<'_>,
) -> Result<(BTreeMap<Hash, DocumentEdges>, SourceFamilies)> {
    let mut documents: BTreeMap<Hash, DocumentEdges> = BTreeMap::new();
    let mut sources = BTreeMap::new();
    // Intern by exact content. Each distinct list moves out of an already
    // charged Problem; document edges hold only shared references to it.
    let mut source_lists: BTreeSet<Rc<Vec<Hash>>> = BTreeSet::new();
    let mut multilingual = None;
    let mut remaining_problems = problems.len();
    staging.usage.check_pending(remaining_problems)?;
    for (id, (kind, ordinal, family)) in problems {
        remaining_problems -= 1;
        let problem: Problem = staging.read(ObjectKind::Problem, id)?;
        require(
            kind == problem.kind && family == problem.family,
            "problem kind/family commitment",
        )?;
        require(!problem.sources.as_slice().is_empty(), "problem sources")?;
        for &source in problem.sources.as_slice() {
            if let Some(known) = sources.get_mut(&source) {
                if *known != Some((family, kind < 17)) {
                    *known = None;
                }
            } else {
                staging
                    .usage
                    .check_pending(remaining_problems + sources.len() + documents.len() + 1)?;
                sources.insert(source, Some((family, kind < 17)));
            }
        }
        let key = ObjectKey::new(ObjectKind::Problem, id);
        match problem.body {
            Body::Loss(document) => {
                let pending = remaining_problems + sources.len() + documents.len() + 1;
                match documents.entry(document) {
                    MapEntry::Occupied(mut entry) => {
                        let edges = entry.get_mut();
                        require(
                            edges.sources.as_slice() == problem.sources.as_slice(),
                            "shared document source links",
                        )?;
                        edges.positions.push((kind, ordinal));
                    }
                    MapEntry::Vacant(entry) => {
                        staging.usage.check_pending(pending)?;
                        let list = problem.sources.as_slice().to_vec();
                        let list = if let Some(existing) = source_lists.get(&list) {
                            Rc::clone(existing)
                        } else {
                            let list = Rc::new(list);
                            source_lists.insert(Rc::clone(&list));
                            list
                        };
                        entry.insert(DocumentEdges {
                            sources: list,
                            positions: vec![(kind, ordinal)],
                        });
                    }
                }
                staging.edges(key, ObjectKind::Document, [document])?;
            }
            Body::Graded(body) => {
                if let Some(tags) = body.validate(kind)? {
                    require(
                        multilingual
                            .as_ref()
                            .is_none_or(|previous| previous == &tags),
                        "bucket multilingual tags",
                    )?;
                    multilingual = Some(tags);
                }
            }
            Body::Guard(body) => body.validate(kind, decoder)?,
        }
        staging.edges(
            key,
            ObjectKind::Source,
            problem.sources.as_slice().iter().copied(),
        )?;
    }
    Ok((documents, sources))
}

fn stage_source(source: &Source, fixture: bool) -> Result<()> {
    require(
        [
            source.corpus.as_str(),
            source.uri.as_str(),
            source.revision.as_str(),
            source.license.as_str(),
            source.license_uri.as_str(),
            source.transform.as_str(),
        ]
        .iter()
        .all(|text| !text.is_empty()),
        "empty source field",
    )?;
    if fixture {
        require(
            source.corpus.as_str() == "T1"
                && source.uri.as_str().starts_with("urn:t1:")
                && source.transform.as_str() == "t1-symbols-v1",
            "fixture source convention",
        )?;
    }
    Ok(())
}

fn blob_edges<'a>(
    blobs: &'a mut BTreeMap<Hash, BlobEdges>,
    id: Hash,
    usage: &StageUsage,
    remaining: usize,
) -> Result<&'a mut BlobEdges> {
    let pending = remaining + blobs.len() + 1;
    match blobs.entry(id) {
        MapEntry::Occupied(entry) => Ok(entry.into_mut()),
        MapEntry::Vacant(entry) => {
            usage.check_pending(pending)?;
            Ok(entry.insert(BlobEdges::default()))
        }
    }
}

fn stage_blob(data: &[u8], edges: BlobEdges, fixture: bool) -> Result<()> {
    require(!data.is_empty(), "empty blob")?;
    if edges.rendered {
        require(std::str::from_utf8(data).is_ok(), "rendered UTF-8")?;
    }
    if fixture {
        if edges.notices {
            require(data == FIXTURE_NOTICE, "fixture notice")?;
        }
        if edges.provenance {
            require(
                data.len() == 37 && data[..32].iter().copied().eq(0..32) && data[32] < 25,
                "fixture generator input",
            )?;
        }
    }
    Ok(())
}

pub(crate) fn load_document(id: Hash, source: &mut impl CatalogSource) -> Result<Document> {
    let raw = authenticated(source, ObjectKey::new(ObjectKind::Document, id))?;
    Ok(Document::decode_exact(&raw)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QUOTAS;
    use nacre_codec::{BoundedBytes, BoundedString, Encode, List, SortedSet};

    #[derive(Clone, Default)]
    struct RecordingSource {
        records: BTreeMap<ObjectKey, Vec<u8>>,
        fetched: Vec<ObjectKey>,
        admitted: Vec<StagedObject>,
    }

    impl RecordingSource {
        fn put(&mut self, kind: ObjectKind, object: &impl Encode) -> ObjectKey {
            let raw = object.encode_to_vec();
            let key = ObjectKey::from_wire(kind, &raw);
            self.records.insert(key, raw);
            key
        }
    }

    impl CatalogSource for RecordingSource {
        fn fetch(&mut self, key: ObjectKey, _: usize) -> Result<Option<Vec<u8>>> {
            self.fetched.push(key);
            Ok(self.records.get(&key).cloned())
        }

        fn admit(&mut self, object: StagedObject) -> Result<()> {
            self.admitted.push(object);
            Ok(())
        }
    }

    fn entry(kind: u8, ordinal: u32) -> Entry {
        let mut family = [kind; 32];
        family[1..5].copy_from_slice(&ordinal.to_be_bytes());
        let mut problem = family;
        problem[31] ^= 0xff;
        Entry { family, problem }
    }

    #[test]
    fn original_ordinals_span_full_and_final_shards() {
        // Shard-only test data; these hashes are deliberately not published
        // or admitted as a complete catalog.
        let mut records = BTreeMap::new();
        let mut buckets = Vec::new();
        for (kind, quota) in QUOTAS.into_iter().enumerate() {
            let kind = kind as u8;
            let count = if kind == 0 { 1025 } else { quota };
            let entries: Vec<_> = (0..count).map(|ordinal| entry(kind, ordinal)).collect();
            let mut ids = Vec::new();
            for entries in entries.chunks(SHARD_ENTRIES) {
                let shard = Shard {
                    kind,
                    entries: List::new(entries.to_vec()).unwrap(),
                };
                let raw = shard.encode_to_vec();
                if entries.len() == SHARD_ENTRIES {
                    assert_eq!(raw.len(), 65541);
                }
                let key = ObjectKey::from_wire(ObjectKind::Shard, &raw);
                records.insert(key, raw);
                ids.push(key.id);
            }
            buckets.push(Bucket {
                kind,
                count,
                shards: List::new(ids).unwrap(),
            });
        }
        validate_roster(&buckets, 0, 25, &mut BTreeSet::new()).unwrap();
        let mut source = |key: ObjectKey, _: usize| Ok(records.get(&key).cloned());
        let mut staging = Staging {
            source: &mut source,
            usage: StageUsage::default(),
        };
        let (index, problems) = stage_shards(&mut staging, &buckets).unwrap();
        assert_eq!(index[0].len(), 1025);
        assert_eq!(index[0][1023].entry, entry(0, 1023));
        assert_eq!(index[0][1024].entry, entry(0, 1024));
        assert_eq!(
            problems[&entry(0, 1024).problem],
            (0, 1024, entry(0, 1024).family)
        );
        assert_eq!(staging.usage.objects, 26);

        // Swapping the two shard IDs preserves the declared count but breaks
        // the canonical consecutive slicing (1 then 1024).
        let mut ids = buckets[0].shards.as_slice().to_vec();
        ids.swap(0, 1);
        buckets[0].shards = List::new(ids).unwrap();
        let mut staging = Staging {
            source: &mut source,
            usage: StageUsage::default(),
        };
        assert!(matches!(
            stage_shards(&mut staging, &buckets),
            Err(Error::Invalid("shard kind/count"))
        ));
    }

    fn shard_case(repeated: bool) -> (RecordingSource, CatalogPins, [ObjectKey; 3], ObjectKey) {
        let mut store = RecordingSource::default();
        let mut buckets = Vec::new();
        // Make bucket 0's shard last, choosing its digest to precede every
        // other shard in the traversal. No Problem preimages are needed.
        for kind in (1..25).chain([0]) {
            let count = QUOTAS[kind];
            let mut entries: Vec<_> = (0..count).map(|i| entry(kind as u8, i)).collect();
            if kind == 0 && repeated {
                entries[1].problem = entries[0].problem;
            }
            let mut shard = Shard {
                kind: kind as u8,
                entries: List::new(entries).unwrap(),
            };
            if kind == 0 {
                let next = *store.records.first_key_value().unwrap().0;
                let mut nonce = 0u32;
                loop {
                    let key = ObjectKey::from_wire(ObjectKind::Shard, &shard.encode_to_vec());
                    if key < next {
                        break;
                    }
                    nonce += 1;
                    let mut entries = shard.entries.into_inner();
                    entries.last_mut().unwrap().problem[5..9].copy_from_slice(&nonce.to_be_bytes());
                    shard.entries = List::new(entries).unwrap();
                }
            }
            let key = store.put(ObjectKind::Shard, &shard);
            buckets.push(Bucket {
                kind: kind as u8,
                count,
                shards: List::new(vec![key.id]).unwrap(),
            });
        }
        buckets.sort_by_key(|bucket| bucket.kind);
        let mut shards = store.records.keys().copied();
        let first = shards.next().unwrap();
        let second = shards.next().unwrap();
        assert_eq!(buckets[0].shards.as_slice(), [first.id]);
        let suites = store.put(
            ObjectKind::Suites,
            &Suites {
                buckets: List::new(buckets.split_off(7)).unwrap(),
            },
        );
        let pool = store.put(
            ObjectKind::Pool,
            &Pool {
                tokenizer: 0,
                policy: 0,
                loss: List::new(buckets).unwrap(),
                suites: suites.id,
            },
        );
        let pins = CatalogPins {
            pool: pool.id,
            suites: suites.id,
            tokenizer: TOKENIZER_ID,
        };
        (store, pins, [suites, pool, first], second)
    }

    #[test]
    fn safety_policy_requires_its_pool_selector() {
        let (mut store, mut pins, prefix, _) = shard_case(true);
        let mut stored = Pool::decode_exact(&store.records[&prefix[1]]).unwrap();
        stored.policy = 2;
        pins.pool = store.put(ObjectKind::Pool, &stored).id;
        assert!(matches!(
            stage::<Fixture>(pins, Decoder::Fixture, &mut store, None),
            Err(Error::Invalid("pool selectors/suites commitment"))
        ));
        let wide = SafetyPool {
            loss: stored.loss,
            suites: stored.suites,
        };
        pins.pool = store.put(ObjectKind::Pool, &wide).id;
        assert!(matches!(
            stage::<Fixture>(pins, Decoder::Fixture, &mut store, None),
            Err(Error::Invalid("repeated problem ID"))
        ));
    }

    #[test]
    fn repeated_problem_stops_before_next_shard_fetch() {
        let (store, pins, prefix, _) = shard_case(true);
        for later_available in [true, false] {
            let mut store = store.clone();
            if !later_available {
                store.records.retain(|key, _| prefix.contains(key));
            }
            assert!(matches!(
                stage::<Fixture>(pins, Decoder::Fixture, &mut store, None),
                Err(Error::Invalid("repeated problem ID"))
            ));
            assert_eq!(store.fetched, prefix);
            assert_eq!(
                store
                    .admitted
                    .iter()
                    .map(|object| object.key)
                    .collect::<Vec<_>>(),
                prefix
            );
        }
        let (mut store, pins, prefix, missing) = shard_case(false);
        store.records.retain(|key, _| prefix.contains(key));
        assert!(matches!(
            stage::<Fixture>(pins, Decoder::Fixture, &mut store, None),
            Err(Error::Missing(key)) if key == missing
        ));
        assert_eq!(&store.fetched[..3], &prefix);
        assert_eq!(store.fetched[3..], [missing]);
        assert_eq!(
            store
                .admitted
                .iter()
                .map(|object| object.key)
                .collect::<Vec<_>>(),
            prefix
        );
    }

    #[test]
    fn stage_accounting_boundary_checks() {
        let key = ObjectKey::new(ObjectKind::Blob, [0; 32]);
        let object = StagedObject {
            key,
            bytes: 1,
            parts: 1,
        };
        let mut usage = StageUsage {
            objects: POOL_OBJECTS - 1,
            bytes: POOL_BYTES - 1,
            parts: STAGE_PARTS - 1,
        };
        usage.add(object).unwrap();
        assert_eq!(
            usage,
            StageUsage {
                objects: POOL_OBJECTS,
                bytes: POOL_BYTES,
                parts: STAGE_PARTS
            }
        );
        let before = usage;
        assert!(matches!(usage.add(object), Err(Error::Limit(_))));
        assert_eq!(usage, before);
        for mut usage in [
            StageUsage {
                bytes: POOL_BYTES,
                ..StageUsage::default()
            },
            StageUsage {
                objects: POOL_OBJECTS,
                ..StageUsage::default()
            },
            StageUsage {
                parts: STAGE_PARTS,
                ..StageUsage::default()
            },
        ] {
            assert!(usage.add(object).is_err());
        }
    }

    #[test]
    fn exhausted_object_slots_stop_before_fetch_and_admission() {
        let blob = Blob {
            data: BoundedBytes::new(vec![7]).unwrap(),
        };
        let wire = blob.encode_to_vec();
        let key = ObjectKey::from_wire(ObjectKind::Blob, &wire);
        for available in [true, false] {
            let mut source = RecordingSource::default();
            if available {
                source.records.insert(key, wire.clone());
            }
            let usage = StageUsage {
                objects: POOL_OBJECTS,
                ..StageUsage::default()
            };
            let mut staging = Staging {
                source: &mut source,
                usage,
            };
            assert!(matches!(
                staging.read::<Blob>(key.kind, key.id),
                Err(Error::Limit("catalog closure"))
            ));
            assert_eq!(staging.usage, usage);
            assert!(source.fetched.is_empty());
            assert!(source.admitted.is_empty());

            let mut staging = Staging {
                source: &mut source,
                usage: StageUsage {
                    objects: POOL_OBJECTS - 1,
                    ..StageUsage::default()
                },
            };
            let result = staging.read::<Blob>(key.kind, key.id);
            if available {
                assert_eq!(result.unwrap(), blob);
                assert_eq!(staging.usage.objects, POOL_OBJECTS);
                assert_eq!(staging.usage.bytes, wire.len() as u64);
                assert_eq!(staging.usage.parts, 1);
                assert_eq!(
                    source.admitted,
                    [StagedObject {
                        key,
                        bytes: wire.len() as u64,
                        parts: 1,
                    }]
                );
            } else {
                assert!(matches!(result, Err(Error::Missing(id)) if id == key));
                assert_eq!(staging.usage.objects, POOL_OBJECTS - 1);
                assert!(source.admitted.is_empty());
            }
            assert_eq!(source.fetched, [key]);
        }
    }

    fn digest(n: u32) -> Hash {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id
    }

    fn loss_problems(
        count: u32,
        document: impl Fn(u32) -> Hash,
        sources: impl Fn(u32) -> Vec<Hash>,
    ) -> (RecordingSource, ProblemPositions) {
        let mut store = RecordingSource::default();
        let mut positions = ProblemPositions::new();
        for ordinal in 0..count {
            let problem = Problem {
                family: digest(ordinal),
                sources: SortedSet::new(sources(ordinal)).unwrap(),
                kind: 0,
                body: Body::Loss(document(ordinal)),
            };
            let wire = problem.encode_to_vec();
            let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
            store.records.insert(key, wire);
            positions.insert(key.id, (0, ordinal as usize, problem.family));
        }
        (store, positions)
    }

    #[test]
    fn distinct_pending_references_exhaust_remaining_slots() {
        let (mut store, positions) =
            loss_problems(3, digest, |i| (4 * i..4 * i + 4).map(digest).collect());
        // Simulate an effective nine-object cap after earlier admissions.
        // Three Problems plus the first list and Document fit; the second
        // list proves excess even before any Source or Document is fetched.
        let mut staging = Staging {
            source: &mut store,
            usage: StageUsage {
                objects: POOL_OBJECTS - 9,
                ..StageUsage::default()
            },
        };
        assert!(matches!(
            stage_problems(&mut staging, positions, Decoder::Fixture),
            Err(Error::Limit("catalog closure"))
        ));
        assert_eq!(staging.usage.objects, POOL_OBJECTS - 7);
        assert_eq!(store.fetched.len(), 2);
        assert_eq!(store.admitted.len(), 2);
        assert!(
            store
                .fetched
                .iter()
                .all(|key| key.kind == ObjectKind::Problem)
        );
    }

    #[test]
    fn shared_source_lists_are_interned_by_content() {
        let shared: Vec<_> = (0..4096).map(digest).collect();
        let count = 64;
        // Document IDs intentionally overlap Source IDs. Their typed
        // identities still consume separate slots.
        let (mut store, positions) = loss_problems(count, digest, |_| shared.clone());
        let mut staging = Staging {
            source: &mut store,
            usage: StageUsage {
                objects: POOL_OBJECTS - u64::from(2 * count) - shared.len() as u64,
                ..StageUsage::default()
            },
        };
        let (documents, sources) =
            stage_problems(&mut staging, positions, Decoder::Fixture).unwrap();
        assert_eq!(documents.len(), count as usize);
        assert_eq!(sources.len(), shared.len());
        assert_eq!(
            staging.usage.objects,
            POOL_OBJECTS - u64::from(count) - shared.len() as u64
        );
        let first = &documents[&digest(0)].sources;
        assert_eq!(first.as_slice(), shared);
        for (i, (id, edges)) in documents.iter().enumerate() {
            assert_eq!(*id, digest(i as u32));
            assert_eq!(edges.positions, [(0, i)]);
            assert!(Rc::ptr_eq(&edges.sources, first));
        }
        assert_eq!(Rc::strong_count(first), count as usize);
    }

    #[test]
    fn shared_document_requires_equal_source_lists() {
        let (mut store, positions) =
            loss_problems(2, |_| digest(0), |i| vec![digest(0), digest(i + 1)]);
        let mut staging = Staging {
            source: &mut store,
            usage: StageUsage::default(),
        };
        assert!(matches!(
            stage_problems(&mut staging, positions, Decoder::Fixture),
            Err(Error::Invalid("shared document source links"))
        ));
    }

    #[test]
    fn pending_blob_edges_respect_slots_and_merge_roles() {
        let mut blobs = BTreeMap::new();
        let usage = StageUsage {
            objects: POOL_OBJECTS - 2,
            ..StageUsage::default()
        };
        // One slot belongs to an unvisited Source or Document.
        blob_edges(&mut blobs, digest(0), &usage, 1)
            .unwrap()
            .notices = true;
        blob_edges(&mut blobs, digest(0), &usage, 1)
            .unwrap()
            .rendered = true;
        assert!(blobs[&digest(0)].notices && blobs[&digest(0)].rendered);
        assert!(matches!(
            blob_edges(&mut blobs, digest(1), &usage, 1),
            Err(Error::Limit("catalog closure"))
        ));
        assert_eq!(blobs.len(), 1);
    }

    #[test]
    fn public_source_labels_and_private_fixture_checks() {
        let mut source = Source {
            corpus: BoundedString::new("T1".to_owned()).unwrap(),
            uri: BoundedString::new("urn:t1:test".to_owned()).unwrap(),
            revision: BoundedString::new("1".to_owned()).unwrap(),
            license: BoundedString::new("Apache-2.0".to_owned()).unwrap(),
            license_uri: BoundedString::new(
                "https://www.apache.org/licenses/LICENSE-2.0".to_owned(),
            )
            .unwrap(),
            notices: [0; 32],
            provenance: [1; 32],
            original: [2; 32],
            transform: BoundedString::new("t1-symbols-v1".to_owned()).unwrap(),
        };
        assert!(stage_source(&source, false).is_ok());
        assert!(stage_source(&source, true).is_ok());
        source.uri = BoundedString::new("https://example.org/corpus".to_owned()).unwrap();
        source.transform = BoundedString::new("extract-text-v1".to_owned()).unwrap();
        assert!(stage_source(&source, false).is_ok());
        assert!(matches!(
            stage_source(&source, true),
            Err(Error::Invalid("fixture source convention"))
        ));
        assert!(stage_blob(FIXTURE_NOTICE, BlobEdges::default(), false).is_ok());
        assert!(
            stage_blob(
                FIXTURE_NOTICE,
                BlobEdges {
                    original: false,
                    rendered: true,
                    notices: true,
                    provenance: true,
                    paid: false,
                },
                false
            )
            .is_ok()
        );
        assert!(
            stage_blob(
                b"wrong marker",
                BlobEdges {
                    notices: true,
                    ..BlobEdges::default()
                },
                true
            )
            .is_err()
        );
        assert!(
            stage_blob(
                &[0; 36],
                BlobEdges {
                    provenance: true,
                    ..BlobEdges::default()
                },
                true
            )
            .is_err()
        );
        assert!(
            stage_blob(
                &[0xff],
                BlobEdges {
                    rendered: true,
                    ..BlobEdges::default()
                },
                false
            )
            .is_err()
        );
    }

    /// Shard-only text-policy roots: loss buckets at the policy 3 quotas
    /// with kind 5 empty, and the one empty Suites object.
    fn text_case(counts: [u32; 7], suites: Suites) -> (RecordingSource, CatalogPins) {
        let mut store = RecordingSource::default();
        let mut loss = Vec::new();
        for (kind, &count) in counts.iter().enumerate() {
            let kind = kind as u8;
            let entries: Vec<_> = (0..count).map(|i| entry(kind, i)).collect();
            let shards = entries
                .chunks(SHARD_ENTRIES)
                .map(|entries| {
                    store
                        .put(
                            ObjectKind::Shard,
                            &Shard {
                                kind,
                                entries: List::new(entries.to_vec()).unwrap(),
                            },
                        )
                        .id
                })
                .collect();
            loss.push(Bucket {
                kind,
                count,
                shards: List::new(shards).unwrap(),
            });
        }
        let suites = store.put(ObjectKind::Suites, &suites).id;
        let pool = store
            .put(
                ObjectKind::Pool,
                &crate::TextPool(SafetyPool {
                    loss: List::new(loss).unwrap(),
                    suites,
                }),
            )
            .id;
        let pins = CatalogPins {
            pool,
            suites,
            tokenizer: TOKENIZER_ID,
        };
        (store, pins)
    }

    fn text_counts() -> [u32; 7] {
        nacre_codec::exam::TEXT_QUOTAS[..7].try_into().unwrap()
    }

    #[test]
    fn text_policy_roots_take_empty_buckets_for_quota_zero_kinds() {
        let suites = Suites::text();
        assert!(
            suites
                .buckets
                .as_slice()
                .iter()
                .all(|bucket| bucket.count == 0 && bucket.shards.as_slice().is_empty())
        );
        // The roots and every shard pass; staging then needs the first Problem.
        let (mut store, pins) = text_case(text_counts(), Suites::text());
        let result = stage::<Fixture>(pins, Decoder::Fixture, &mut store, None);
        assert!(
            matches!(result, Err(Error::Missing(key)) if key.kind == ObjectKind::Problem),
            "{result:?}"
        );
        assert_eq!(
            pins.suites,
            hash_object(HashContext::ExamSuites, &Suites::text())
        );

        // A nonempty quota-0 bucket, a short paid bucket or a nonempty suite
        // is refused before any shard is read.
        let mut with_kind5 = text_counts();
        with_kind5[5] = 1;
        let mut short = text_counts();
        short[0] = 300;
        let mut suites = Suites::text().buckets.into_inner();
        let (mut store, _) = text_case(text_counts(), Suites::text());
        let shard = store
            .put(
                ObjectKind::Shard,
                &Shard {
                    kind: 7,
                    entries: List::new(vec![entry(7, 0)]).unwrap(),
                },
            )
            .id;
        suites[0] = Bucket {
            kind: 7,
            count: 1,
            shards: List::new(vec![shard]).unwrap(),
        };
        let nonempty = Suites {
            buckets: List::new(suites).unwrap(),
        };
        for (counts, suites) in [
            (with_kind5, Suites::text()),
            (short, Suites::text()),
            (text_counts(), nonempty),
        ] {
            let (mut store, pins) = text_case(counts, suites);
            assert!(matches!(
                stage::<Fixture>(pins, Decoder::Fixture, &mut store, None),
                Err(Error::Invalid("bucket kind/count"))
            ));
            assert!(
                store
                    .fetched
                    .iter()
                    .all(|key| !matches!(key.kind, ObjectKind::Shard | ObjectKind::Problem))
            );
        }

        // Policy 2 keeps its full quotas: the empty roots are refused there.
        let (mut store, mut pins) = text_case(text_counts(), Suites::text());
        let text: crate::TextPool =
            Decode::decode_exact(&store.records[&ObjectKey::new(ObjectKind::Pool, pins.pool)])
                .unwrap();
        pins.pool = store.put(ObjectKind::Pool, &text.0).id;
        assert!(matches!(
            stage::<Fixture>(pins, Decoder::Fixture, &mut store, None),
            Err(Error::Invalid("bucket kind/count"))
        ));
    }

    /// An index of `extra` more entries than each quota, quota-0 kinds empty.
    fn indexed(policy: u16, extra: u32) -> Catalog<Fixture> {
        Catalog::indexed_fixture(policy, extra)
    }

    #[test]
    fn text_policy_draws_its_stored_rows_in_kind_order() {
        use nacre_codec::exam::{SAFETY_POLICY, SafetyDrawReceipt, TEXT_POLICY, TEXT_QUOTAS};
        let catalog = indexed(TEXT_POLICY, 7);
        assert!(catalog.is_safety());
        assert_eq!((catalog.policy(), catalog.rows()), (TEXT_POLICY, 1008));
        let draw = catalog.draw([5; 32]).unwrap();
        assert_eq!((draw.items().len(), draw.rows()), (1000, 1008));
        assert_eq!(draw.policy(), TEXT_POLICY);
        let expected: Vec<(u8, u32)> = (0..25u8)
            .flat_map(|kind| (0..TEXT_QUOTAS[usize::from(kind)]).map(move |i| (kind, i)))
            .collect();
        let actual: Vec<(u8, u32)> = draw
            .items()
            .iter()
            .map(|item| (item.row.kind, item.row.i))
            .collect();
        assert_eq!(actual, expected);
        assert!(draw.items().iter().all(|item| item.row.kind != 5
            && item.row.kind < 7
            && item.window.is_some()
            && item.ordinal < TEXT_QUOTAS[usize::from(item.row.kind)] + 7));
        assert_eq!(draw.loss_targets(), 128_000);
        let bytes = draw.encode_to_vec();
        assert_eq!(bytes.len(), nacre_codec::exam::TEXT_DRAW_BYTES);
        let receipt = SafetyDrawReceipt::decode_exact(&bytes).unwrap();
        assert_eq!(receipt.policy(), TEXT_POLICY);
        draw.verify_receipt(&bytes).unwrap();

        // Policy 2 keeps 1544 stored and 1552 logical rows.
        let full = indexed(SAFETY_POLICY, 7).draw([5; 32]).unwrap();
        assert_eq!((full.items().len(), full.rows()), (1544, 1552));
        assert!(full.verify_receipt(&bytes).is_err());
        assert_eq!(
            SafetyDrawReceipt::decode_exact(&full.encode_to_vec())
                .unwrap()
                .policy(),
            SAFETY_POLICY
        );
    }
}
