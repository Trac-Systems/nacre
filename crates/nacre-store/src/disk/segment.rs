//! The local segment format is a versioned index followed by packed raw fields.
//! Each index entry is a digest and byte length. Offsets are implicit.

#[cfg(not(windows))]
use std::collections::{BTreeSet, HashMap};
#[cfg(not(windows))]
use std::fs;
#[cfg(not(windows))]
use std::io::BufReader;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(windows)]
use std::{io, num::NonZeroUsize, sync::OnceLock};

#[cfg(windows)]
use nacre_host::{
    Budget, Request, Reservation,
    windows::{
        capacity::{MemoryBytes, memory_headroom},
        files::Name,
    },
};

use nacre_codec::{HashContext, h};

use super::{BackingStamp, ReadFile, Store, check_read, read_stamp, stamp_length};
use crate::{CHUNK_BYTES, Error, Hash, Manifest, Result, add, host, reserve, verify_field};

const MAGIC: [u8; 8] = *b"NCRSEG\x01\0";
const HEADER_BYTES: u64 = 16;
const ENTRY_BYTES: u64 = 36;

pub(super) fn index_bytes(count: u64) -> u128 {
    u128::from(HEADER_BYTES) + u128::from(count) * u128::from(ENTRY_BYTES)
}

fn index_start(count: u64, size: u128) -> Result<u128> {
    let start = index_bytes(count);
    if count == 0 || add(start, u128::from(count) * 4)? > size {
        return Err(Error::Invalid("segment index size"));
    }
    Ok(start)
}

fn field_end(offset: u128, length: u32, size: u128) -> Result<u128> {
    let end = add(offset, u128::from(length))?;
    if !(4..=CHUNK_BYTES as u32).contains(&length) || !length.is_multiple_of(4) || end > size {
        return Err(Error::Invalid("segment field index"));
    }
    Ok(end)
}

fn next_id(last: u64) -> Result<u64> {
    last.checked_add(1)
        .ok_or(Error::Limit("segment identifier"))
}

pub(super) fn encode_index(manifest: &Manifest, missing: &[Hash]) -> Result<Vec<u8>> {
    let mut index = Vec::new();
    reserve(&mut index, host(index_bytes(missing.len() as u64))?)?;
    index.extend_from_slice(&MAGIC);
    index.extend_from_slice(&(missing.len() as u64).to_le_bytes());
    for digest in missing {
        index.extend_from_slice(digest);
        index.extend_from_slice(&((manifest.fields()[digest] * 4) as u32).to_le_bytes());
    }
    Ok(index)
}

pub(super) fn path(dir: &Path, id: u64, index: &[u8]) -> PathBuf {
    // Include the index identity so that repairing a deleted segment with a
    // different field set cannot reuse a path with cached offsets.
    let fingerprint = super::hex(h(HashContext::ExportFile, index));
    dir.join(format!("{id:016x}-{fingerprint}"))
}

#[cfg(windows)]
pub(super) fn parse_name(name: &str) -> Option<(u64, &str)> {
    let (id, fingerprint) = name.split_once('-')?;
    if id.len() != 16
        || fingerprint.len() != 64
        || !id
            .bytes()
            .chain(fingerprint.bytes())
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let id = u64::from_str_radix(id, 16).ok()?;
    (id != 0).then_some((id, fingerprint))
}

#[derive(Clone, Debug)]
pub(super) struct Field {
    #[cfg(not(windows))]
    segment: u64,
    path: Arc<Path>,
    offset: u64,
    length: u32,
    #[cfg(windows)]
    stamp: BackingStamp,
}

impl Field {
    pub(super) fn read(
        self,
        store: &Store,
        digest: Hash,
        elements: usize,
        bytes: &mut [u8],
        observe: &mut impl FnMut(&Path, BackingStamp) -> Result<()>,
    ) -> Result<()> {
        if self.length as usize != elements * 4 {
            return Err(Error::Unavailable(digest));
        }
        let file = store.open_read(&self.path).map_err(|e| match e.kind() {
            ErrorKind::NotFound => Error::Unavailable(digest),
            _ => e.into(),
        })?;
        let stamp = read_stamp(&file).map_err(|e| match e.kind() {
            ErrorKind::NotFound => Error::Unavailable(digest),
            _ => e.into(),
        })?;
        #[cfg(windows)]
        if stamp != self.stamp {
            return Err(Error::Unavailable(digest));
        }
        let mut input = &file;
        input.seek(SeekFrom::Start(self.offset))?;
        input.read_exact(bytes).map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => Error::Unavailable(digest),
            _ => e.into(),
        })?;
        verify_field(digest, elements, bytes).map_err(|_| Error::Unavailable(digest))?;
        check_read(&file, &stamp).map_err(|e| match e.kind() {
            ErrorKind::NotFound => Error::Unavailable(digest),
            _ => e.into(),
        })?;
        observe(&self.path, stamp)?;
        Ok(())
    }
}

#[cfg(not(windows))]
#[derive(Debug, Default)]
pub(super) struct Catalog {
    revision: Arc<()>,
    indexed: BTreeSet<(u64, PathBuf)>,
    fields: HashMap<Hash, Field>,
}

#[cfg(not(windows))]
impl Catalog {
    pub(super) fn field(&self, digest: Hash, _store: &Store) -> Option<Field> {
        self.fields.get(&digest).cloned()
    }

    pub(super) fn next_id(&self) -> Result<u64> {
        next_id(self.indexed.last().map_or(0, |(id, _)| *id))
    }

    /// Scratch and newly decoded entries for the next segment index refresh.
    pub(super) fn refresh_memory(&self, dir: &Path) -> Result<u128> {
        let entries = match unix_entries(dir) {
            Ok(entries) => entries,
            Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        };
        let mut paths = 0;
        let mut new_fields = 0;
        let mut present = 0;
        for key in &entries {
            paths += 3 * key.1.as_os_str().len() as u128 + 384;
            if self.indexed.contains(key) {
                present += 1;
            } else {
                new_fields += index_memory(&key.1)?;
            }
        }
        if present < self.indexed.len() {
            return opening_memory(dir);
        }
        // Growing the hash table can copy its current field index.
        let old_index = if new_fields > 0 {
            self.fields.capacity() as u128 * size_of::<(Hash, Field)>() as u128
        } else {
            0
        };
        Ok(paths + old_index + new_fields)
    }

    /// Renames are atomic and segments are immutable. Index only new files.
    /// A later segment can supply a repaired copy of an earlier field.
    pub(super) fn refresh(store: &Store) -> Result<()> {
        let directory = store.segment_dir();
        Self::refresh_with(store, || unix_entries(&directory))
    }

    fn refresh_with(
        store: &Store,
        mut enumerate: impl FnMut() -> Result<BTreeSet<(u64, PathBuf)>>,
    ) -> Result<()> {
        loop {
            let previous = Arc::clone(&store.catalog().revision);
            let mut present = enumerate()?;
            let rebuild = {
                let catalog = store.catalog();
                if !Arc::ptr_eq(&previous, &catalog.revision) {
                    continue;
                }
                if catalog.indexed == present {
                    return Ok(());
                }
                // External loss can expose an older valid copy. Rebuild in
                // that case, otherwise read only the entries still missing.
                let rebuild = !catalog.indexed.is_subset(&present);
                if !rebuild {
                    present.retain(|key| !catalog.indexed.contains(key));
                }
                rebuild
            };

            let mut indexed = Vec::new();
            let scanned = present.into_iter().try_for_each(|key| {
                if let Some(fields) = read_unix_fields(store, key.0, &key.1)? {
                    reserve(&mut indexed, 1)?;
                    indexed.push((key, fields));
                }
                Ok(())
            });
            let mut catalog = store.catalog();
            if !Arc::ptr_eq(&previous, &catalog.revision) {
                // A concurrent refresh moved the catalog forward while we
                // were reading. Re-enumerate before publishing any results.
                continue;
            }
            if rebuild {
                *catalog = Self::default();
            } else if !indexed.is_empty() {
                catalog.revision = Arc::new(());
            }
            // Publish the successfully scanned prefix even if a later
            // segment reported an I/O or allocation error.
            for (key, fields) in indexed {
                catalog
                    .fields
                    .try_reserve(fields.len())
                    .map_err(|_| Error::Allocation("segment catalog"))?;
                for (digest, field) in fields {
                    if catalog
                        .fields
                        .get(&digest)
                        .is_none_or(|old| old.segment < field.segment)
                    {
                        catalog.fields.insert(digest, field);
                    }
                }
                catalog.indexed.insert(key);
            }
            return scanned;
        }
    }
}

#[cfg(not(windows))]
fn read_unix_fields(store: &Store, id: u64, path: &Path) -> Result<Option<Vec<(Hash, Field)>>> {
    let file = match store.open_read(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let stamp = read_stamp(&file)?;
    let backing: Arc<Path> = Arc::from(path);
    let mut fields = Vec::new();
    let scanned = read_index(&file, &stamp, |digest, offset, length| {
        reserve(&mut fields, 1)?;
        fields.push((
            digest,
            Field {
                segment: id,
                path: backing.clone(),
                offset,
                length,
            },
        ));
        Ok(())
    });
    check_read(&file, &stamp)?;
    if !accept_index(scanned)? {
        fields.clear();
    }
    Ok(Some(fields))
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SegmentEntry {
    id: u64,
    fingerprint: Hash,
    stamp: Option<BackingStamp>,
}

#[cfg(windows)]
impl SegmentEntry {
    fn path(self, store: &Store) -> PathBuf {
        store
            .segment_dir()
            .join(format!("{:016x}-{}", self.id, super::hex(self.fingerprint)))
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, Default)]
struct CatalogField {
    digest: Hash,
    segment: u64,
    offset: u64,
    length: u32,
}

#[cfg(windows)]
#[derive(Debug, Default)]
pub(super) struct Catalog {
    entries: Arc<CatalogRows<SegmentEntry>>,
    fields: CatalogRows<CatalogField>,
}

#[cfg(windows)]
impl Catalog {
    pub(super) fn field(&self, digest: Hash, store: &Store) -> Option<Field> {
        let fields = self.fields.as_slice();
        let row = fields[fields
            .binary_search_by_key(&digest, |row| row.digest)
            .ok()?];
        let entries = self.entries.as_slice();
        let entry = entries[entries
            .binary_search_by_key(&row.segment, |entry| entry.id)
            .ok()?];
        Some(Field {
            path: Arc::from(entry.path(store)),
            offset: row.offset,
            length: row.length,
            stamp: entry.stamp?,
        })
    }

    pub(super) fn next_id(&self) -> Result<u64> {
        next_id(self.entries.as_slice().last().map_or(0, |entry| entry.id))
    }

    pub(super) fn refresh(store: &Store) -> Result<()> {
        let budget = store.windows.catalog_budget;
        loop {
            let (mut previous, mut field_len, mut field_capacity) = {
                let catalog = store.catalog();
                (
                    Arc::clone(&catalog.entries),
                    catalog.fields.len,
                    catalog.fields.slots.len(),
                )
            };
            let entries = windows_entries(store, budget)?;
            if previous.as_slice() == entries.as_slice() {
                if Arc::ptr_eq(&previous, &store.catalog().entries) {
                    return Ok(());
                }
                continue;
            }
            if previous.as_slice().iter().any(|entry| {
                entries
                    .as_slice()
                    .binary_search_by_key(&entry.id, |row| row.id)
                    .ok()
                    .map(|pos| entries.as_slice()[pos])
                    != Some(*entry)
            }) {
                // Invalidate old offsets before scanning replacements. Release
                // obsolete fields before charging the replacement rows.
                let mut catalog = store.catalog();
                if !Arc::ptr_eq(&previous, &catalog.entries) {
                    continue;
                }
                *catalog = Self::default();
                previous = Arc::clone(&catalog.entries);
                field_len = 0;
                field_capacity = 0;
            }

            let prepared = scan_windows_fields(store, &previous, &entries).and_then(|fields| {
                let mut grown = CatalogRows::default();
                if field_len != 0 && fields.len != 0 {
                    let end = field_len
                        .checked_add(fields.len)
                        .ok_or(Error::Limit("segment catalog size"))?;
                    if end > field_capacity {
                        grown.grow_for(budget, field_capacity, end)?;
                    }
                }
                Ok((fields, grown))
            });
            let mut catalog = store.catalog();
            if !Arc::ptr_eq(&previous, &catalog.entries) {
                continue;
            }
            let (fields, mut grown) = prepared?;
            if catalog.fields.len == 0 {
                catalog.fields = fields;
            } else if fields.len != 0 {
                if !grown.slots.is_empty() {
                    grown.append(catalog.fields.as_slice());
                    grown.append(fields.as_slice());
                    catalog.fields = grown;
                } else {
                    catalog.fields.append(fields.as_slice());
                }
            }
            catalog
                .fields
                .as_mut_slice()
                .sort_unstable_by_key(|row| (row.digest, std::cmp::Reverse(row.segment)));
            catalog.fields.dedup_by_key(|row| row.digest);
            catalog.entries = Arc::new(entries);
            return Ok(());
        }
    }
}

#[cfg(windows)]
fn scan_windows_fields(
    store: &Store,
    previous: &CatalogRows<SegmentEntry>,
    entries: &CatalogRows<SegmentEntry>,
) -> Result<CatalogRows<CatalogField>> {
    let budget = store.windows.catalog_budget;
    let mut fields = CatalogRows::default();
    for entry in entries.as_slice() {
        let Some(stamp) = entry.stamp else {
            continue;
        };
        if previous
            .as_slice()
            .binary_search_by_key(&entry.id, |row| row.id)
            .is_ok()
        {
            continue;
        }
        let file = match store.open_read(&entry.path(store)) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if read_stamp(&file)? != stamp {
            return Err(Error::Invalid("segment changed during enumeration"));
        }
        let start = fields.len;
        let scanned = read_index(&file, &stamp, |digest, offset, length| {
            fields.push(
                budget,
                CatalogField {
                    digest,
                    segment: entry.id,
                    offset,
                    length,
                },
            )
        })
        .and_then(|fingerprint| {
            if fingerprint != entry.fingerprint {
                return Err(Error::Invalid("segment index fingerprint"));
            }
            Ok(())
        });
        check_read(&file, &stamp)?;
        if !accept_index(scanned)? {
            fields.len = start;
        }
    }
    Ok(fields)
}

#[cfg(windows)]
fn windows_entries(store: &Store, budget: &Budget) -> Result<CatalogRows<SegmentEntry>> {
    let directory = &store.windows.segments;
    let mut entries: CatalogRows<SegmentEntry> = CatalogRows::default();
    let mut admission_error = None;
    directory
        .entries(|entry| {
            let name = entry.name.to_str().ok_or(ErrorKind::InvalidData)?;
            if entry.reparse {
                return Err(ErrorKind::InvalidData.into());
            }
            if name == ".publish-lease" {
                return Ok(());
            }
            let target = name.strip_prefix("redo-").unwrap_or(name);
            let Some((id, hex)) = parse_name(target) else {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "noncanonical segment name",
                ));
            };
            let native = Name::native(&entry.name)?;
            let stamp = if target == name {
                let stamp = match super::windows::named_stamp(directory, &native, entry.identity) {
                    Ok(stamp) => stamp,
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                    Err(e) => return Err(e),
                };
                if stamp.directory {
                    return Err(ErrorKind::InvalidData.into());
                }
                (!store
                    .windows
                    .record_unavailable(directory, &native, stamp.identity))
                .then_some(stamp)
            } else {
                if directory.open_private_child(&native)?.identity() != entry.identity {
                    return Err(ErrorKind::InvalidData.into());
                }
                None
            };
            let fingerprint = std::array::from_fn(|i| {
                u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("validated hex")
            });
            entries
                .push(
                    budget,
                    SegmentEntry {
                        id,
                        fingerprint,
                        stamp,
                    },
                )
                .map_err(|error| {
                    admission_error = Some(error);
                    io::Error::other("segment catalog admission failed")
                })
        })
        .map_err(|error| admission_error.unwrap_or_else(|| error.into()))?;
    entries
        .as_mut_slice()
        .sort_unstable_by_key(|entry| (entry.id, entry.stamp.is_none()));
    for pair in entries.as_slice().windows(2) {
        if pair[0].id == pair[1].id && pair[0].fingerprint != pair[1].fingerprint {
            return Err(
                io::Error::new(ErrorKind::InvalidData, "duplicate segment identifier").into(),
            );
        }
    }
    // A data file and its workspace share the ID. Keep the data file when
    // both are present. A workspace alone still prevents ID reuse.
    entries.dedup_by_key(|entry| entry.id);
    Ok(entries)
}

#[cfg(windows)]
pub(super) fn catalog_budget() -> &'static Budget {
    static BUDGET: OnceLock<Budget> = OnceLock::new();
    BUDGET.get_or_init(|| {
        Budget::new_with_memory(|| {
            Ok((
                memory_headroom()?,
                nacre_host::available_parallelism()?,
                u64::MAX,
            ))
        })
    })
}

/// Heap storage for catalog rows. Growth holds both allocations until the
/// copy completes. Initialize spare slots so their charge can be handed off
/// to the host reading together with the occupied portion.
#[cfg(windows)]
#[derive(Default)]
struct CatalogRows<T> {
    slots: Vec<T>,
    len: usize,
    _charge: Option<Reservation>,
}

#[cfg(windows)]
impl<T> std::fmt::Debug for CatalogRows<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogRows")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

#[cfg(windows)]
impl<T: Copy + Default> CatalogRows<T> {
    fn as_slice(&self) -> &[T] {
        &self.slots[..self.len]
    }

    fn as_mut_slice(&mut self) -> &mut [T] {
        &mut self.slots[..self.len]
    }

    fn push(&mut self, budget: &Budget, value: T) -> Result<()> {
        self.extend(budget, &[value])
    }

    fn extend(&mut self, budget: &Budget, values: &[T]) -> Result<()> {
        let end = self
            .len
            .checked_add(values.len())
            .ok_or(Error::Limit("segment catalog size"))?;
        if end > self.slots.len() {
            self.grow_for(budget, self.slots.len(), end)?;
        }
        self.append(values);
        Ok(())
    }

    fn grow_for(&mut self, budget: &Budget, old_capacity: usize, end: usize) -> Result<()> {
        let capacity = end.max(old_capacity.saturating_mul(2));
        match self.grow(budget, capacity) {
            Err(Error::Io(e)) if e.kind() == ErrorKind::OutOfMemory && end < capacity => {
                self.grow(budget, end)
            }
            other => other,
        }
    }

    fn append(&mut self, values: &[T]) {
        let end = self.len + values.len();
        self.slots[self.len..end].copy_from_slice(values);
        self.len = end;
    }

    fn grow(&mut self, budget: &Budget, capacity: usize) -> Result<()> {
        let bytes = (capacity as u64)
            .checked_mul(size_of::<T>() as u64)
            .ok_or(Error::Limit("segment catalog size"))?;
        let mut admission = budget
            .try_reserve_with_status(&Request {
                fixed_bytes: bytes,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            })?
            .map_err(io::Error::from)?;
        // Catalog memory outlives the short allocation step and takes no
        // worker slot after admission.
        let charge = admission.split(bytes, 0);
        drop(admission);
        let allocate = || -> io::Result<_> {
            let mut slots = Vec::new();
            slots
                .try_reserve_exact(capacity)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            if slots.capacity() != capacity {
                return Err(ErrorKind::OutOfMemory.into());
            }
            slots.resize_with(capacity, T::default);
            slots[..self.len].copy_from_slice(self.as_slice());
            Ok(slots)
        };
        let consumed = MemoryBytes {
            physical: bytes,
            commit: bytes,
            address_space: bytes,
        };
        let (slots, status) = charge.with_memory_handoff(consumed, allocate)?;
        status?;
        self.slots = slots;
        self._charge = Some(charge);
        Ok(())
    }

    fn dedup_by_key<K: Eq>(&mut self, key: impl Fn(&T) -> K) {
        let mut unique = 0;
        for i in 0..self.len {
            if unique == 0 || key(&self.slots[unique - 1]) != key(&self.slots[i]) {
                self.slots[unique] = self.slots[i];
                unique += 1;
            }
        }
        self.len = unique;
    }
}

#[cfg(not(windows))]
fn unix_entries(dir: &Path) -> Result<BTreeSet<(u64, PathBuf)>> {
    let mut present = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some((id, _)) = name.to_str().and_then(|name| name.split_once('-')) else {
            continue;
        };
        let Ok(id) = u64::from_str_radix(id, 16) else {
            continue;
        };
        if entry.file_type()?.is_file() {
            present.insert((id, entry.path()));
        }
    }
    Ok(present)
}

/// Decoded segment indexes loaded when opening a store at this directory.
#[cfg(not(windows))]
pub(super) fn opening_memory(dir: &Path) -> Result<u128> {
    let entries = match unix_entries(dir) {
        Ok(entries) => entries,
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let mut memory = 0;
    for (_, path) in &entries {
        memory += 3 * path.as_os_str().len() as u128 + 384;
        memory += index_memory(path)?;
    }
    Ok(memory)
}

/// Field-map entries for one segment index. A damaged index adds none, as
/// refresh leaves its fields unavailable.
#[cfg(not(windows))]
fn index_memory(path: &Path) -> Result<u128> {
    let mut file = fs::File::open(path)?;
    let size = u128::from(file.metadata()?.len());
    let mut header = [0; HEADER_BYTES as usize];
    let count = file
        .read_exact(&mut header)
        .map_err(Error::from)
        .and_then(|()| {
            if header[..8] != MAGIC {
                return Err(Error::Invalid("segment format"));
            }
            let count = u64::from_le_bytes(header[8..].try_into().unwrap());
            index_start(count, size)?;
            Ok(count)
        });
    match count {
        Ok(count) => Ok(u128::from(count) * (4 * size_of::<(Hash, Field)>()) as u128),
        Err(Error::Invalid(_)) => Ok(0),
        Err(Error::Io(error)) if error.kind() == ErrorKind::UnexpectedEof => Ok(0),
        Err(error) => Err(error),
    }
}

// A damaged index cannot identify any fields safely. Leave those fields
// unavailable so normal repair can fetch them.
fn accept_index(result: Result<()>) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(Error::Invalid(_)) => Ok(false),
        Err(Error::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
type IndexIdentity = Hash;
#[cfg(not(windows))]
type IndexIdentity = ();

fn read_index(
    file: &ReadFile,
    stamp: &BackingStamp,
    mut visit: impl FnMut(Hash, u64, u32) -> Result<()>,
) -> Result<IndexIdentity> {
    let size = u128::from(stamp_length(stamp));
    #[cfg(not(windows))]
    let mut in_file = BufReader::new(file);
    #[cfg(windows)]
    let mut in_file = file;
    #[cfg(windows)]
    let mut fingerprint = nacre_codec::Hasher::new(HashContext::ExportFile);
    let mut header = [0; HEADER_BYTES as usize];
    in_file.read_exact(&mut header)?;
    if header[..8] != MAGIC {
        return Err(Error::Invalid("segment format"));
    }
    #[cfg(windows)]
    fingerprint.update(&header);
    let count = u64::from_le_bytes(header[8..].try_into().unwrap());
    let mut offset = index_start(count, size)?;
    let mut previous = None;
    let mut entry = [0; ENTRY_BYTES as usize];
    for _ in 0..count {
        in_file.read_exact(&mut entry)?;
        #[cfg(windows)]
        fingerprint.update(&entry);
        let digest: Hash = entry[..32].try_into().unwrap();
        let length = u32::from_le_bytes(entry[32..].try_into().unwrap());
        if previous.is_some_and(|p| p >= digest) {
            return Err(Error::Invalid("segment field index"));
        }
        let end = field_end(offset, length, size)?;
        visit(digest, offset as u64, length)?;
        offset = end;
        previous = Some(digest);
    }
    if offset != size {
        return Err(Error::Invalid("segment length"));
    }
    #[cfg(windows)]
    return Ok(fingerprint.finalize());
    #[cfg(not(windows))]
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_stale_enumeration_cannot_replace_a_newer_catalog() {
        let root =
            std::env::temp_dir().join(format!("nacre-catalog-refresh-{}", std::process::id()));
        let store = Store::open(&root).unwrap();
        let dir = store.segment_dir();
        fs::write(dir.join("0000000000000001-first"), []).unwrap();
        store.refresh_segments().unwrap();
        fs::write(dir.join("0000000000000002-next"), []).unwrap();

        let cloned = store.clone();
        let mut scans = 0;
        Catalog::refresh_with(&store, || {
            scans += 1;
            let present = unix_entries(&dir)?;
            if scans == 1 {
                // A clone publishes a newer enumeration before this one
                // returns. The stale observation is complete but obsolete.
                fs::write(dir.join("0000000000000003-newest"), [])?;
                cloned.refresh_segments()?;
            }
            Ok(present)
        })
        .unwrap();
        assert_eq!(scans, 2);
        assert_eq!(store.catalog().next_id().unwrap(), 4);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn segment_index_numeric_boundaries() {
        let smallest = index_bytes(1) + 4;
        for (size, expected) in [
            (smallest - 1, false),
            (smallest, true),
            (smallest + 1, true),
        ] {
            let observed = index_start(1, size).is_ok();
            println!(
                "minimum index size={smallest} supplied={size} bytes expected={expected} observed={observed}"
            );
            assert_eq!(observed, expected);
        }
        let count = 3;
        let size = index_bytes(count) + 4 * u128::from(count);
        for (count, expected) in [(0, false), (1, true), (2, true), (3, true), (4, false)] {
            let observed = index_start(count, size).is_ok();
            println!(
                "supplied={size} bytes count={count} fields expected={expected} observed={observed}"
            );
            assert_eq!(observed, expected);
        }
        let size = u128::from(u64::MAX);
        let limit = ((size - u128::from(HEADER_BYTES)) / (u128::from(ENTRY_BYTES) + 4)) as u64;
        for (count, expected) in [(limit - 1, true), (limit, true), (limit + 1, false)] {
            let observed = index_start(count, size).is_ok();
            println!(
                "supplied={size} bytes count={count} fields expected={expected} observed={observed}"
            );
            assert_eq!(observed, expected);
        }
        assert!(index_start(u64::MAX, size).is_err());
    }

    #[test]
    fn segment_field_and_catalog_boundaries() {
        let offset = index_bytes(1);
        let maximum = CHUNK_BYTES as u32;
        for (length, expected) in [
            (0, false),
            (1, false),
            (3, false),
            (4, true),
            (5, false),
            (8, true),
            (maximum - 4, true),
            (maximum - 1, false),
            (maximum, true),
            (maximum + 1, false),
            (maximum + 4, false),
        ] {
            let observed = field_end(offset, length, u128::from(u64::MAX)).is_ok();
            println!("field length={length} bytes expected={expected} observed={observed}");
            assert_eq!(observed, expected);
        }
        let required = offset + 4;
        for (size, expected) in [
            (required - 1, false),
            (required, true),
            (required + 1, true),
        ] {
            let observed = field_end(offset, 4, size).is_ok();
            println!(
                "minimum field end={required} supplied={size} bytes expected={expected} observed={observed}"
            );
            assert_eq!(observed, expected);
        }
        for last in [
            0_u128,
            1,
            u128::from(u64::MAX) - 2,
            u128::from(u64::MAX) - 1,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
        ] {
            let expected = last < u128::from(u64::MAX);
            let observed = u64::try_from(last).ok().and_then(|last| next_id(last).ok());
            println!("last catalog ID={last} expected next={expected} observed={observed:?}");
            assert_eq!(observed, expected.then(|| (last + 1) as u64));
        }
    }

    #[cfg(windows)]
    #[test]
    fn win_catalog_accounts_for_transient_growth_and_release() {
        let row = size_of::<CatalogField>() as u64;
        let directory_entry = size_of::<SegmentEntry>() as u64;
        let peak = 3 * row + directory_entry;
        for available in [peak - 1, peak, peak + 1] {
            let budget = Budget::new_with_memory(move || {
                let headroom = MemoryBytes {
                    physical: available,
                    commit: available,
                    address_space: available,
                };
                Ok((headroom, NonZeroUsize::MIN, available))
            });
            let mut entries = CatalogRows::<SegmentEntry>::default();
            let mut fields = CatalogRows::<CatalogField>::default();
            entries.push(&budget, SegmentEntry::default()).unwrap();
            fields.push(&budget, CatalogField::default()).unwrap();
            let growth = fields.push(&budget, CatalogField::default());
            assert_eq!(growth.is_ok(), available >= peak);
            if let Err(error) = growth {
                assert!(matches!(error, Error::Io(e) if e.kind() == ErrorKind::OutOfMemory));
                assert_eq!(fields.len, 1);
            }
            println!(
                "catalog peak={peak} supplied={available} bytes grew={}",
                fields.len == 2
            );
            drop(entries);
            // Dropping the transient enumeration releases its allowance.
            // A failed growth leaves the retained row and charge intact.
            if fields.len == 1 {
                fields.push(&budget, CatalogField::default()).unwrap();
            }
            drop(fields);
            // Both retained and transient memory are available again.
            let mut rows = CatalogRows::<u8>::default();
            rows.grow(&budget, available as usize).unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn win_segment_catalog_canonical_names() {
        let fingerprint = "ab".repeat(32);
        for (id, expected) in [
            ("000000000000000", false),
            ("0000000000000000", false),
            ("0000000000000001", true),
            ("ffffffffffffffff", true),
            ("Ffffffffffffffff", false),
            ("10000000000000000", false),
        ] {
            let observed = parse_name(&format!("{id}-{fingerprint}")).is_some();
            println!(
                "segment ID spelling={id} width={} expected={expected} observed={observed}",
                id.len()
            );
            assert_eq!(observed, expected);
        }
        for (width, expected) in [(63, false), (64, true), (65, false)] {
            let observed = parse_name(&format!("0000000000000001-{}", "a".repeat(width))).is_some();
            println!(
                "fingerprint width={width} ASCII characters expected={expected} observed={observed}"
            );
            assert_eq!(observed, expected);
        }
        assert!(
            parse_name(&format!(
                "0000000000000001-{}",
                fingerprint.to_ascii_uppercase()
            ))
            .is_none()
        );
    }
}
