//! Operator-side inventory checks before family building and splitting.

mod components;
mod shingles;

pub use components::{
    Family, FamilyBlock, FamilyBudget, FamilyCandidate, FamilyLink, FamilyProvenance, FamilyRecord,
    FamilyRepresentative, FamilyReview, JoinReason, Relationship, original_blob_id,
    review_families,
};
pub use shingles::find_shingle_pairs;

#[cfg(windows)]
pub use components::review_families_with_private_scratch;

use std::{
    cell::RefCell,
    cmp::Ordering,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    rc::Rc,
};

use nacre_codec::{Hash, HashContext, Hasher};

use crate::catalog::{comparison_id, token_key};

/// Admission for writes to a caller's private spill file.
pub trait ScratchAllowance {
    /// Begin a spill at offset zero, clearing the previous contents.
    fn start(&self, file: &mut File, append_error: &'static str) -> io::Result<()>;

    /// Admit an extent of `bytes` bytes before a write extends the file.
    fn reserve(&self, file: &File, bytes: u64) -> io::Result<()>;
}

type BoundScratch = (*const File, Rc<dyn ScratchAllowance>);

thread_local! {
    static BOUND_SCRATCH: RefCell<Option<BoundScratch>> = const { RefCell::new(None) };
}

struct ScratchScope(Option<BoundScratch>);

impl Drop for ScratchScope {
    fn drop(&mut self) {
        BOUND_SCRATCH.replace(self.0.take());
    }
}

/// Run a family review with admission on each scratch extension. The scope
/// follows this borrowed file through the two spill phases and is restored
/// when the review returns or unwinds, including across nested reviews.
pub fn review_families_with_allowance<Id: Ord + Clone>(
    records: Vec<FamilyRecord<'_, Id>>,
    links: &[FamilyLink<Id>],
    budget: FamilyBudget,
    file: &mut File,
    allowance: Rc<dyn ScratchAllowance>,
    record_join: impl FnMut(&Id, &Id, JoinReason) -> io::Result<()>,
) -> io::Result<FamilyReview<Id>> {
    review_families_with_shingles_and_allowance(
        records,
        |_| std::iter::empty(),
        links,
        budget,
        file,
        allowance,
        record_join,
    )
}

/// Add substantive token spans to the shingle search for each member.
pub fn review_families_with_shingles_and_allowance<
    'a,
    Id: Ord + Clone,
    I: IntoIterator<Item = &'a [u32]>,
>(
    records: Vec<FamilyRecord<'a, Id>>,
    additional_shingles: impl Fn(&Id) -> I,
    links: &[FamilyLink<Id>],
    budget: FamilyBudget,
    file: &mut File,
    allowance: Rc<dyn ScratchAllowance>,
    record_join: impl FnMut(&Id, &Id, JoinReason) -> io::Result<()>,
) -> io::Result<FamilyReview<Id>> {
    review_families_with_relations_and_allowance(
        records,
        additional_shingles,
        FamilyRelationships {
            reviewed: links,
            contained_calls: &[],
        },
        budget,
        file,
        allowance,
        record_join,
    )
}

pub struct FamilyRelationships<'a, Id> {
    pub reviewed: &'a [FamilyLink<Id>],
    pub contained_calls: &'a [(Id, Id)],
}

/// Reconcile derived call containment alongside reviewed links and shingles.
pub fn review_families_with_relations_and_allowance<
    'a,
    Id: Ord + Clone,
    I: IntoIterator<Item = &'a [u32]>,
>(
    records: Vec<FamilyRecord<'a, Id>>,
    additional_shingles: impl Fn(&Id) -> I,
    relationships: FamilyRelationships<'_, Id>,
    budget: FamilyBudget,
    file: &mut File,
    allowance: Rc<dyn ScratchAllowance>,
    record_join: impl FnMut(&Id, &Id, JoinReason) -> io::Result<()>,
) -> io::Result<FamilyReview<Id>> {
    review_family_streams_with_allowance(
        records,
        |id| components::ShingleStreams::WithOriginals(additional_shingles(id)),
        relationships,
        budget,
        file,
        allowance,
        record_join,
    )
}

/// Supply the complete shingle selection for members with reviewed source spans.
/// Members without a selection use their complete original and rendering IDs.
pub fn review_families_with_shingle_streams_and_allowance<'a, Id: Ord + Clone>(
    records: Vec<FamilyRecord<'a, Id>>,
    selected_shingles: impl Fn(&Id) -> Option<&'a [&'a [u32]]>,
    relationships: FamilyRelationships<'_, Id>,
    budget: FamilyBudget,
    file: &mut File,
    allowance: Rc<dyn ScratchAllowance>,
    record_join: impl FnMut(&Id, &Id, JoinReason) -> io::Result<()>,
) -> io::Result<FamilyReview<Id>> {
    review_family_streams_with_allowance(
        records,
        |id| match selected_shingles(id) {
            Some(streams) => components::ShingleStreams::Complete(streams.iter().copied()),
            None => components::ShingleStreams::WithOriginals([].iter().copied()),
        },
        relationships,
        budget,
        file,
        allowance,
        record_join,
    )
}

fn review_family_streams_with_allowance<'a, Id: Ord + Clone, I: IntoIterator<Item = &'a [u32]>>(
    records: Vec<FamilyRecord<'a, Id>>,
    shingle_streams: impl Fn(&Id) -> components::ShingleStreams<I>,
    relationships: FamilyRelationships<'_, Id>,
    budget: FamilyBudget,
    file: &mut File,
    allowance: Rc<dyn ScratchAllowance>,
    record_join: impl FnMut(&Id, &Id, JoinReason) -> io::Result<()>,
) -> io::Result<FamilyReview<Id>> {
    let _scope = ScratchScope(BOUND_SCRATCH.replace(Some((std::ptr::from_ref(file), allowance))));
    components::review_families_inner(
        records,
        shingle_streams,
        relationships.reviewed,
        relationships.contained_calls,
        budget,
        Some(&mut SpillFile::Borrowed(file)),
        record_join,
    )
}

fn scratch_allowance(file: &File) -> Option<Rc<dyn ScratchAllowance>> {
    BOUND_SCRATCH.with_borrow(|scope| {
        scope
            .as_ref()
            .filter(|(bound, _)| std::ptr::eq(*bound, file))
            .map(|(_, allowance)| Rc::clone(allowance))
    })
}

fn start_spill(file: &mut File, append_error: &'static str) -> io::Result<()> {
    if let Some(allowance) = scratch_allowance(file) {
        return allowance.start(file, append_error);
    }
    // A seek followed by a write must overwrite the existing byte.
    file.set_len(1)?;
    file.rewind()?;
    file.write_all(&[0])?;
    if file.metadata()?.len() != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, append_error));
    }
    file.set_len(0)?;
    file.rewind()
}

fn admit_spill(file: &File, bytes: u64) -> io::Result<()> {
    if let Some(allowance) = scratch_allowance(file) {
        allowance.reserve(file, bytes)?;
    }
    Ok(())
}

// The caller lends an exclusive cursor, including while replaying a spill.
// Check the exclusive end before seeking so Windows and Unix reject the
// same out-of-range record without a partial transfer.
fn spill_end(offset: u64, length: u64) -> io::Result<u64> {
    offset
        .checked_add(length)
        .filter(|&end| end <= i64::MAX as u64)
        .ok_or_else(|| io::Error::other("comparison scratch offset overflow"))
}

fn read_spill_at(file: &mut (impl Read + Seek), offset: u64, bytes: &mut [u8]) -> io::Result<()> {
    spill_end(offset, bytes.len() as u64)?;
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(bytes)
}

fn write_spill_at(file: &mut (impl Write + Seek), offset: u64, bytes: &[u8]) -> io::Result<()> {
    spill_end(offset, bytes.len() as u64)?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(bytes)
}

enum SpillFile<'a> {
    Borrowed(&'a mut File),
    #[cfg(windows)]
    Private(nacre_host::windows::files::PinnedFile),
}

impl SpillFile<'_> {
    #[cfg(windows)]
    fn create(directory: &std::path::Path) -> io::Result<Self> {
        use nacre_host::windows::files::Directory;

        let path = std::path::absolute(directory)?;
        Ok(Self::Private(
            Directory::open_private(&path)?.create_scratch()?,
        ))
    }

    fn start(&mut self, append_error: &'static str) -> io::Result<()> {
        match self {
            Self::Borrowed(file) => start_spill(file, append_error),
            #[cfg(windows)]
            Self::Private(file) => file.io().set_len(0),
        }
    }

    fn admit(&self, bytes: u64) -> io::Result<()> {
        match self {
            Self::Borrowed(file) => admit_spill(file, bytes),
            #[cfg(windows)]
            Self::Private(_) => Ok(()),
        }
    }

    fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Borrowed(file) => read_spill_at(*file, offset, bytes),
            #[cfg(windows)]
            Self::Private(file) => Ok(file.io().read_exact_at(offset, bytes)?),
        }
    }

    fn write_at(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Borrowed(file) => write_spill_at(*file, offset, bytes),
            #[cfg(windows)]
            Self::Private(file) => Ok(file.io().write_all_at(offset, bytes)?),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InventoryRole {
    Proposed,
    Retained,
    Retired,
    Training,
    Control,
    Audit,
    Excluded,
}

impl InventoryRole {
    fn historical(self) -> bool {
        matches!(self, Self::Retained | Self::Retired)
    }
}

/// One entry from the operator's inventory, with an ID shared across roles.
/// Include each available stream. `None` denotes absence and `Some(&[])`
/// denotes a present, empty stream.
pub struct InventoryEntry<'a, Id> {
    pub id: Id,
    pub role: InventoryRole,
    pub original: Option<&'a [u8]>,
    pub rendering: Option<&'a [u8]>,
    pub tokens: Option<&'a [u32]>,
}

/// A successful local check. Share only whether the check returned `Some`
/// with contributors.
pub struct ExactCopyPass<Id> {
    proposed_ids: Vec<Id>,
}

impl<Id> ExactCopyPass<Id> {
    /// Proposed IDs in ascending order for subsequent family review.
    /// Historical IDs carry no freshness credit.
    pub fn proposed_ids(&self) -> &[Id] {
        &self.proposed_ids
    }
}

/// Check a complete operator inventory. Any conflict or unindexable entry
/// fails the batch with `None`. Use the budgeted entry point for inventories
/// that need to spill the comparison index to disk.
pub fn check_exact_copies<'a, Id: Ord>(
    inventory: impl IntoIterator<Item = InventoryEntry<'a, Id>>,
) -> Option<ExactCopyPass<Id>> {
    let mut entries = Vec::new();
    for entry in inventory {
        entries.try_reserve(1).ok()?;
        entries.push(entry);
    }
    check_exact_copies_with_budget(entries, usize::MAX, None)
        .ok()
        .flatten()
}

/// Sort the supplied inventory in place and use at most `index_bytes` of heap
/// storage for comparison keys. If the keys do not fit, use the caller's
/// private, disposable random-access read/write scratch file with append mode
/// disabled, overwriting its contents. Keep its file cursor exclusive to
/// the review, including when a duplicate handle exists.
/// Inventory records and returned IDs are caller input and output storage.
pub fn check_exact_copies_with_budget<Id: Ord>(
    inventory: Vec<InventoryEntry<'_, Id>>,
    index_bytes: usize,
    scratch: Option<&mut File>,
) -> io::Result<Option<ExactCopyPass<Id>>> {
    check_exact_copies_inner(
        inventory,
        index_bytes,
        scratch.map(SpillFile::Borrowed).as_mut(),
    )
}

/// Check exact copies using a delete-on-close file in an owner-private scratch directory.
#[cfg(windows)]
pub fn check_exact_copies_with_private_scratch<Id: Ord>(
    inventory: Vec<InventoryEntry<'_, Id>>,
    index_bytes: usize,
    directory: &std::path::Path,
) -> io::Result<Option<ExactCopyPass<Id>>> {
    let mut scratch = SpillFile::create(directory)?;
    check_exact_copies_inner(inventory, index_bytes, Some(&mut scratch))
}

fn check_exact_copies_inner<Id: Ord>(
    mut inventory: Vec<InventoryEntry<'_, Id>>,
    index_bytes: usize,
    scratch: Option<&mut SpillFile<'_>>,
) -> io::Result<Option<ExactCopyPass<Id>>> {
    inventory.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    if !exact_copies_clear(
        &inventory,
        |entry| entry,
        |_| &[],
        |_| &[],
        index_bytes,
        scratch,
    )? {
        return Ok(None);
    }
    let mut proposed_ids = Vec::new();
    proposed_ids
        .try_reserve_exact(
            inventory
                .iter()
                .filter(|entry| entry.role == InventoryRole::Proposed)
                .count(),
        )
        .map_err(io::Error::other)?;
    proposed_ids.extend(
        inventory
            .into_iter()
            .filter_map(|entry| (entry.role == InventoryRole::Proposed).then_some(entry.id)),
    );
    Ok(Some(ExactCopyPass { proposed_ids }))
}

// The caller sorts rows by ID. Every source stream is indexed, including
// streams supplied on repeated historical rows.
fn exact_copies_clear<'a, T, Id: Ord + 'a>(
    inventory: &'a [T],
    entry: impl Fn(&'a T) -> &'a InventoryEntry<'a, Id>,
    originals: impl Fn(&'a T) -> &'a [&'a [u8]],
    sources: impl Fn(&'a T) -> &'a [&'a [u32]],
    index_bytes: usize,
    scratch: Option<&mut SpillFile<'_>>,
) -> io::Result<bool> {
    let repeated =
        |row: usize| row != 0 && entry(&inventory[row - 1]).id == entry(&inventory[row]).id;
    let mut max_keys = Some(0usize);
    for (row, record) in inventory.iter().enumerate() {
        let current = entry(record);
        if current.content() == (None, None, None)
            && originals(record).is_empty()
            && sources(record).is_empty()
        {
            return Ok(false);
        }
        let base_keys = if repeated(row) {
            let previous = entry(&inventory[row - 1]);
            if !(current.role.historical()
                && previous.role.historical()
                && current.content() == previous.content())
            {
                return Ok(false);
            }
            0
        } else {
            usize::from(current.original.is_some())
                + usize::from(current.rendering.is_some())
                + usize::from(current.tokens.is_some())
        };
        max_keys = max_keys
            .and_then(|total| total.checked_add(base_keys))
            .and_then(|total| total.checked_add(originals(record).len()))
            .and_then(|total| total.checked_add(sources(record).len()));
    }
    let mut memory = Vec::new();
    let mut index = if max_keys.is_some_and(|count| {
        count <= index_bytes / size_of::<Key>() && memory.try_reserve_exact(count).is_ok()
    }) {
        Index::Memory(memory)
    } else {
        let scratch =
            scratch.ok_or_else(|| io::Error::other("comparison index needs scratch space"))?;
        scratch.start("comparison scratch uses append mode")?;
        Index::Disk(scratch, 0)
    };

    for (row, record) in inventory.iter().enumerate() {
        let current = entry(record);
        if !repeated(row) {
            let Ok(original) = current.original.map(comparison_id).transpose() else {
                return Ok(false);
            };
            let Ok(rendering) = current.rendering.map(comparison_id).transpose() else {
                return Ok(false);
            };
            for digest in [original, rendering.filter(|key| Some(*key) != original)]
                .into_iter()
                .flatten()
            {
                index.push(Key::new(digest, false, row, 0)?)?;
            }
            if let Some(tokens) = current.tokens {
                let Ok(digest) = token_key(tokens) else {
                    return Ok(false);
                };
                index.push(Key::new(digest, true, row, 0)?)?;
            }
        }
        for bytes in originals(record) {
            let Ok(digest) = comparison_id(bytes) else {
                return Ok(false);
            };
            index.push(Key::new(digest, false, row, 0)?)?;
        }
        for (stream, tokens) in sources(record).iter().enumerate() {
            // An original source stream can exceed the Blob size used for
            // catalog token keys. The digest only groups exact comparisons.
            let digest = token_key(tokens).unwrap_or_else(|_| {
                let mut hasher = Hasher::new(HashContext::ExamBlob);
                for token in *tokens {
                    hasher.update(&token.to_le_bytes());
                }
                hasher.finalize()
            });
            index.push(Key::new(digest, true, row, stream + 1)?)?;
        }
    }

    let tokens = |key: &Key| {
        let record = &inventory[key.row()];
        if key.stream() == 0 {
            entry(record).tokens.unwrap()
        } else {
            sources(record)[key.stream() - 1]
        }
    };
    let compare = |a: &Key, b: &Key| {
        a.prefix().cmp(b.prefix()).then_with(|| {
            if a.is_token() {
                tokens(a).cmp(tokens(b))
            } else {
                Ordering::Equal
            }
        })
    };
    let different_entries =
        |a: &Key, b: &Key| entry(&inventory[a.row()]).id != entry(&inventory[b.row()]).id;
    Ok(!index.has_duplicates(compare, different_entries)?)
}

type InventoryContent<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, Option<&'a [u32]>);

impl<Id> InventoryEntry<'_, Id> {
    fn content(&self) -> InventoryContent<'_> {
        (self.original, self.rendering, self.tokens)
    }
}

const KEY_BYTES: usize = 1 + size_of::<Hash>() + 2 * size_of::<u64>();

#[derive(Clone, Copy)]
struct Key([u8; KEY_BYTES]);

impl Key {
    fn new(digest: Hash, token: bool, row: usize, stream: usize) -> io::Result<Self> {
        let mut bytes = [0; KEY_BYTES];
        bytes[0] = u8::from(token);
        bytes[1..33].copy_from_slice(&digest);
        bytes[33..41].copy_from_slice(&u64::try_from(row).map_err(io::Error::other)?.to_le_bytes());
        bytes[41..].copy_from_slice(
            &u64::try_from(stream)
                .map_err(io::Error::other)?
                .to_le_bytes(),
        );
        Ok(Self(bytes))
    }

    fn prefix(&self) -> &[u8] {
        &self.0[..33]
    }

    fn is_token(&self) -> bool {
        self.0[0] == 1
    }

    fn row(&self) -> usize {
        u64::from_le_bytes(self.0[33..41].try_into().unwrap()) as usize
    }

    fn stream(&self) -> usize {
        u64::from_le_bytes(self.0[41..].try_into().unwrap()) as usize
    }
}

enum Index<'a, 'file> {
    Memory(Vec<Key>),
    Disk(&'a mut SpillFile<'file>, u64),
}

impl Index<'_, '_> {
    fn push(&mut self, key: Key) -> io::Result<()> {
        match self {
            Self::Memory(keys) => keys.push(key),
            Self::Disk(scratch, count) => {
                let next = count
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("comparison index count overflow"))?;
                scratch.admit(disk_offset(next)?)?;
                write_key(scratch, *count, key)?;
                *count = next;
            }
        }
        Ok(())
    }

    fn has_duplicates(
        &mut self,
        compare: impl Fn(&Key, &Key) -> Ordering,
        different_entries: impl Fn(&Key, &Key) -> bool,
    ) -> io::Result<bool> {
        // Equal values form one contiguous run. If that run spans entries,
        // at least one adjacent pair crosses an entry boundary.
        let duplicate = |a: &Key, b: &Key| compare(a, b).is_eq() && different_entries(a, b);
        match self {
            Self::Memory(keys) => {
                keys.sort_unstable_by(&compare);
                Ok(keys.windows(2).any(|pair| duplicate(&pair[0], &pair[1])))
            }
            Self::Disk(file, count) => {
                // In-place heapsort keeps the working set independent of the
                // inventory size. Check neighboring maxima as they leave the heap.
                for root in (0..*count / 2).rev() {
                    sift_down(file, root, *count, &compare)?;
                }
                let mut previous = None;
                for remaining in (0..*count).rev() {
                    let largest = read_key(file, 0)?;
                    if previous.is_some_and(|key| duplicate(&key, &largest)) {
                        return Ok(true);
                    }
                    previous = Some(largest);
                    if remaining != 0 {
                        let last = read_key(file, remaining)?;
                        write_key(file, 0, last)?;
                        sift_down(file, 0, remaining, &compare)?;
                    }
                }
                Ok(false)
            }
        }
    }
}

fn disk_offset(index: u64) -> io::Result<u64> {
    let index = index
        .checked_mul(KEY_BYTES as u64)
        .ok_or_else(|| io::Error::other("comparison index offset overflow"))?;
    spill_end(0, index)
}

fn read_key(file: &mut SpillFile<'_>, index: u64) -> io::Result<Key> {
    let mut key = Key([0; KEY_BYTES]);
    file.read_at(disk_offset(index)?, &mut key.0)?;
    Ok(key)
}

fn write_key(file: &mut SpillFile<'_>, index: u64, key: Key) -> io::Result<()> {
    file.write_at(disk_offset(index)?, &key.0)
}

fn sift_down(
    file: &mut SpillFile<'_>,
    mut root: u64,
    count: u64,
    compare: &impl Fn(&Key, &Key) -> Ordering,
) -> io::Result<()> {
    let key = read_key(file, root)?;
    while root < count / 2 {
        let mut child = 2 * root + 1;
        let mut largest = read_key(file, child)?;
        if child + 1 < count {
            let right = read_key(file, child + 1)?;
            if compare(&right, &largest).is_gt() {
                child += 1;
                largest = right;
            }
        }
        if !compare(&largest, &key).is_gt() {
            break;
        }
        write_key(file, root, largest)?;
        root = child;
    }
    write_key(file, root, key)
}

#[derive(Clone, Copy)]
struct Workspace {
    remaining: usize,
}

impl Workspace {
    fn new(bytes: usize) -> Self {
        Self { remaining: bytes }
    }

    fn charge<T>(&mut self, count: usize) -> io::Result<()> {
        self.remaining = size_of::<T>()
            .checked_mul(count)
            .and_then(|bytes| self.remaining.checked_sub(bytes))
            .ok_or_else(|| io::Error::other("incomplete review: workspace budget exhausted"))?;
        Ok(())
    }

    fn vec<T>(&mut self, count: usize) -> io::Result<Vec<T>> {
        self.charge::<T>(count)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(count)
            .map_err(workspace_allocation)?;
        Ok(values)
    }

    fn reserve_one<T>(&mut self, values: &mut Vec<T>) -> io::Result<()> {
        if values.len() == values.capacity() {
            let extra = values
                .len()
                .max(1)
                .min(self.remaining / size_of::<T>().max(1));
            self.charge::<T>(extra.max(1))?;
            values
                .try_reserve_exact(extra.max(1))
                .map_err(workspace_allocation)?;
        }
        Ok(())
    }
}

fn workspace_allocation(error: std::collections::TryReserveError) -> io::Error {
    io::Error::other(format!(
        "incomplete review: workspace allocation failed: {error}"
    ))
}

#[cfg(test)]
fn test_scratch(append: bool) -> io::Result<(File, std::path::PathBuf)> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let path = std::env::temp_dir().join(format!(
        "nacre-exam-{}-{}-{}",
        std::process::id(),
        nonce.as_nanos(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    ));
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;

        let file = File::options()
            .read(true)
            .write(true)
            .append(append)
            .mode(0o600)
            .create_new(true)
            .open(&path)?;
        std::fs::remove_file(&path)?;
        file
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;

        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const FILE_APPEND_DATA: u32 = 4;
        const DELETE: u32 = 0x0001_0000;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        File::options()
            .read(true)
            .write(true)
            .append(append)
            .create_new(true)
            .access_mode(
                GENERIC_READ
                    | DELETE
                    | if append {
                        FILE_APPEND_DATA
                    } else {
                        GENERIC_WRITE
                    },
            )
            .share_mode(0)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?
    };
    assert!(File::open(&path).is_err());
    Ok((file, path))
}

#[cfg(test)]
fn assert_append_rejected(error: &io::Error, message: &str) {
    // An append-only Windows handle can refuse truncation before the probe.
    if cfg!(windows) && error.kind() == io::ErrorKind::PermissionDenied {
        return;
    }
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(error.to_string(), message);
}

#[cfg(test)]
mod tests {
    use super::{
        InventoryEntry, InventoryRole::*, check_exact_copies, check_exact_copies_with_budget,
    };
    use crate::offline::InventoryRole;

    const ROLES: [InventoryRole; 7] = [
        Proposed, Retained, Retired, Training, Control, Audit, Excluded,
    ];

    fn row<'a>(
        id: u8,
        role: InventoryRole,
        original: Option<&'a [u8]>,
        rendering: Option<&'a [u8]>,
        tokens: Option<&'a [u32]>,
    ) -> InventoryEntry<'a, u8> {
        InventoryEntry {
            id,
            role,
            original,
            rendering,
            tokens,
        }
    }

    #[test]
    fn scratch_offsets_and_short_io() -> std::io::Result<()> {
        use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

        use super::{KEY_BYTES, disk_offset, read_spill_at, spill_end, write_spill_at};

        struct ShortFile {
            bytes: Cursor<[u8; 8]>,
            interrupted: bool,
            stop_at: u64,
        }

        impl Seek for ShortFile {
            fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
                self.bytes.seek(to)
            }
        }

        impl Write for ShortFile {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if std::mem::take(&mut self.interrupted) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let remaining = self.stop_at.saturating_sub(self.bytes.position());
                self.bytes
                    .write(&bytes[..bytes.len().min(2).min(remaining as usize)])
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl Read for ShortFile {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                let remaining = self.stop_at.saturating_sub(self.bytes.position());
                let length = bytes.len().min(2).min(remaining as usize);
                self.bytes.read(&mut bytes[..length])
            }
        }

        let mut file = ShortFile {
            bytes: Cursor::new(*b"abcdefgh"),
            interrupted: true,
            stop_at: 8,
        };
        write_spill_at(&mut file, 1, b"XYZ")?;
        write_spill_at(&mut file, 2, b"x")?;
        let mut observed = [0; 8];
        read_spill_at(&mut file, 0, &mut observed)?;
        assert_eq!(&observed, b"aXxZefgh");
        file.stop_at = 6;
        assert_eq!(
            write_spill_at(&mut file, 4, b"123").unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        assert_eq!(
            read_spill_at(&mut file, 4, &mut observed[..3])
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(&file.bytes.into_inner(), b"aXxZ12gh");

        let max = i64::MAX as u64;
        for (end, expected) in [(max - 1, true), (max, true), (max + 1, false)] {
            let observed = spill_end(end - 1, 1).is_ok();
            println!("scratch end={end} bytes expected={expected} observed={observed}");
            assert_eq!(observed, expected);
        }
        let max_keys = max / KEY_BYTES as u64;
        for (count, expected) in [
            (max_keys - 1, true),
            (max_keys, true),
            (max_keys + 1, false),
        ] {
            let observed = disk_offset(count).is_ok();
            println!("scratch count={count} keys expected={expected} observed={observed}");
            assert_eq!(observed, expected);
        }
        Ok(())
    }

    #[test]
    fn pilot_families_exact_bounds_comparison_keys() {
        use crate::catalog::{comparison_id, token_key};
        use crate::records::BLOB_DATA_BYTES;
        use nacre_codec::{BoundedBytes, HashContext, hash_object};

        let canonical = |bytes| {
            hash_object(
                HashContext::ExamBlob,
                &crate::Blob {
                    data: BoundedBytes::new(bytes).unwrap(),
                },
            )
        };
        assert_eq!(
            comparison_id(b"\t a\x0b\x0c b\r\n").unwrap(),
            canonical(b"a b".to_vec())
        );
        assert_eq!(
            token_key(&[0x0102_0304]).unwrap(),
            canonical(vec![4, 3, 2, 1])
        );

        let mut bytes = vec![b'x'; BLOB_DATA_BYTES];
        let at_limit = comparison_id(&bytes).unwrap();
        bytes.extend_from_slice(b" \r\n");
        assert_eq!(comparison_id(&bytes).unwrap(), at_limit);
        bytes.push(b'x');
        assert!(matches!(
            comparison_id(&bytes),
            Err(crate::Error::Limit("normalized comparison bytes"))
        ));

        let mut tokens = vec![1; BLOB_DATA_BYTES / size_of::<u32>()];
        assert!(token_key(&tokens).is_ok());
        tokens.push(2);
        assert!(matches!(
            token_key(&tokens),
            Err(crate::Error::Limit("token comparison bytes"))
        ));
    }

    #[test]
    fn pilot_families_exact_spills_and_checks_all_keys() -> std::io::Result<()> {
        let (mut scratch, path) = super::test_scratch(false)?;
        {
            let rows = || {
                vec![
                    row(
                        5,
                        Proposed,
                        Some(b"same entry"),
                        Some(b"same\tentry"),
                        Some(&[4, 8]),
                    ),
                    row(1, Retained, Some(b"prior data"), None, Some(&[4, 7])),
                    row(8, Proposed, Some(b"other"), Some(b"another"), Some(&[4, 9])),
                    row(1, Retired, Some(b"prior data"), None, Some(&[4, 7])),
                ]
            };
            assert!(check_exact_copies_with_budget(rows(), 0, None).is_err());
            assert_eq!(
                check_exact_copies_with_budget(rows(), 0, Some(&mut scratch))?
                    .unwrap()
                    .proposed_ids(),
                &[5, 8]
            );
            assert!(scratch.metadata()?.len() > 0);
            for other in [
                row(2, Excluded, None, Some(b"prior\r\ndata"), None),
                row(2, Audit, None, None, Some(&[4, 9])),
            ] {
                let mut entries = rows();
                entries.push(other);
                entries.reverse();
                assert!(check_exact_copies_with_budget(entries, 0, Some(&mut scratch))?.is_none());
            }
        }
        drop(scratch);
        assert!(!path.try_exists()?);
        Ok(())
    }

    #[test]
    fn pilot_families_exact_all_inventory_and_byte_roles() {
        for left in ROLES {
            for right in ROLES {
                for (original, rendering) in [(Some(&b"a b"[..]), None), (None, Some(&b"a b"[..]))]
                {
                    for (other_original, other_rendering) in [
                        (Some(&b"\ta\r\n\x0b\x0c b\r "[..]), None),
                        (None, Some(&b"\ta\r\n\x0b\x0c b\r "[..])),
                    ] {
                        assert!(
                            check_exact_copies([
                                row(1, left, original, rendering, None),
                                row(2, right, other_original, other_rendering, None),
                            ])
                            .is_none()
                        );
                    }
                }
                assert!(
                    check_exact_copies([
                        row(1, left, Some(b"left"), None, Some(&[1, 2, 3])),
                        row(2, right, None, Some(b"right"), Some(&[1, 2, 3])),
                    ])
                    .is_none()
                );
            }
        }
    }

    #[test]
    fn pilot_families_exact_excluded_fixture() {
        let fixture = b"fixture: synthetic span";
        assert!(
            check_exact_copies([
                row(1, Excluded, Some(fixture), None, None),
                row(
                    2,
                    Proposed,
                    Some(b"other"),
                    Some(b"fixture:\r\n synthetic span"),
                    None
                ),
            ])
            .is_none()
        );
    }

    #[test]
    fn pilot_families_exact_preserves_bytes_and_complete_token_order() {
        let original = b"\x09Word\x0b\x0c tail\r\n".to_vec();
        let rendering = b"Word tail\r".to_vec();
        let tokens = vec![3, 5, 7];
        let accepted = check_exact_copies([
            row(
                1,
                Proposed,
                Some(&original),
                Some(&rendering),
                Some(&tokens),
            ),
            row(2, Training, Some(b"word tail"), None, Some(&[3, 5, 8])),
            row(
                3,
                Audit,
                Some("Word\u{a0}tail".as_bytes()),
                None,
                Some(&[3, 5]),
            ),
            row(
                4,
                Control,
                Some("\u{2003}Word tail".as_bytes()),
                None,
                Some(&[7, 5, 3]),
            ),
            row(5, Retired, Some(b"Word tail!"), None, Some(&[3, 5, 7, 9])),
            row(6, Excluded, Some(b"Word\x08tail"), None, None),
        ])
        .unwrap();
        assert_eq!(accepted.proposed_ids(), &[1]);
        assert_eq!(original, b"\x09Word\x0b\x0c tail\r\n");
        assert_eq!(rendering, b"Word tail\r");
        assert_eq!(tokens, [3, 5, 7]);
    }

    #[test]
    fn pilot_families_exact_separate_key_domains() {
        let bytes = *b"a\0\x01\0";
        let tokens = [u32::from_le_bytes(bytes)];
        assert!(
            check_exact_copies([
                row(1, Excluded, Some(&bytes), None, None),
                row(2, Proposed, None, None, Some(&tokens)),
            ])
            .is_some()
        );
        assert!(
            check_exact_copies([
                row(1, Excluded, Some(b"\r\n \x0c"), None, Some(&[])),
                row(2, Proposed, None, Some(b""), None),
            ])
            .is_none()
        );
        assert!(
            check_exact_copies([
                row(1, Excluded, Some(b""), None, None),
                row(2, Proposed, None, None, Some(&[])),
            ])
            .is_some()
        );
    }

    #[test]
    fn pilot_families_exact_history_and_shuffled_input() {
        for order in [[0, 1, 2, 3, 4], [4, 2, 0, 3, 1], [4, 3, 2, 1, 0]] {
            let inventory = |last_id, last_role, last_bytes| {
                order.map(|position| match position {
                    0 => row(8, Proposed, Some(b"new 8"), None, Some(&[8])),
                    1 => row(3, Proposed, Some(b"new 3"), None, Some(&[3])),
                    2 => row(
                        1,
                        Retained,
                        Some(b"old \r\nitem"),
                        Some(b"old item"),
                        Some(&[1]),
                    ),
                    3 => row(2, Audit, Some(b"audit"), None, Some(&[2])),
                    _ => row(
                        last_id,
                        last_role,
                        Some(last_bytes),
                        Some(b"old item"),
                        Some(&[1]),
                    ),
                })
            };
            let accepted = check_exact_copies(inventory(1, Retired, b"old \r\nitem")).unwrap();
            assert_eq!(accepted.proposed_ids(), &[3, 8]);
            assert!(check_exact_copies(inventory(1, Proposed, b"old \r\nitem")).is_none());
            assert!(check_exact_copies(inventory(6, Retained, b"old \r\nitem")).is_none());
            assert!(check_exact_copies(inventory(1, Retained, b"old item")).is_none());
        }
    }

    #[test]
    fn pilot_families_exact_matches_exhaustive_tiny_oracle() {
        fn words(bytes: &[u8]) -> Vec<&[u8]> {
            bytes
                .split(|byte| [9, 10, 11, 12, 13, 32].contains(byte))
                .filter(|word| !word.is_empty())
                .collect()
        }

        let variants = [
            (Some(&b"x y"[..]), None, Some(&[1, 2][..])),
            (None, Some(&b"\rx\ny  "[..]), Some(&[1, 3][..])),
            (Some(&b"X y"[..]), Some(&b"z"[..]), Some(&[1, 2][..])),
            (Some(&b"z"[..]), None, Some(&[2, 1][..])),
            (Some(&b""[..]), None, None),
            (None, None, Some(&[][..])),
        ];
        let mut rows = Vec::new();
        for id in [0, 1] {
            for role in ROLES {
                for (original, rendering, tokens) in variants {
                    rows.push((id, role, original, rendering, tokens));
                }
            }
        }

        for &(id, role, original, rendering, tokens) in &rows {
            for &(other_id, other_role, other_original, other_rendering, other_tokens) in &rows {
                let expected = if id == other_id {
                    matches!((role, other_role), (Retained | Retired, Retained | Retired))
                        && original == other_original
                        && rendering == other_rendering
                        && tokens == other_tokens
                } else {
                    [original, rendering].into_iter().flatten().all(|bytes| {
                        [other_original, other_rendering]
                            .into_iter()
                            .flatten()
                            .all(|other| words(bytes) != words(other))
                    }) && (tokens.is_none() || tokens != other_tokens)
                };
                assert_eq!(
                    check_exact_copies([
                        row(id, role, original, rendering, tokens),
                        row(
                            other_id,
                            other_role,
                            other_original,
                            other_rendering,
                            other_tokens
                        ),
                    ])
                    .is_some(),
                    expected
                );
            }
        }
    }
}
