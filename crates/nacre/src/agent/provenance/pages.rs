use crate::local::agent::storage::{self, FileExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, Seek, Write},
    ops::Range,
};

use nacre_codec::Hash;
use serde::{Deserialize, Serialize};

use super::{
    ComparisonKeys, Coverage, History, HistoryCheckpoint, Inventory, legacy::LegacyInventory,
};
use crate::local::{
    agent::{Error, HashReader, Result, Scheduler, digest, hex, provenance_io},
    private,
    roots::Root,
};

pub(super) const DIRECTORY: &str = "agent-history-pages";
const PAGE_ROWS: usize = 32;
const TARGET_PAGE_BYTES: usize = 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::local::agent) struct HistoryRoot {
    pub(super) catalog_revision: [u8; 32],
    pub(super) opening_checkpoint: [u8; 32],
    index: PageIndex,
    index_digest: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PageIndex {
    active: Partition,
    retired: Partition,
    proposed: Partition,
    openings: Partition,
    audit: Partition,
    reserved: Partition,
    excluded: Partition,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Partition {
    count: u64,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    head: Option<[u8; 32]>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Page {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next: Option<[u8; 32]>,
    #[serde(deserialize_with = "read_rows")]
    rows: Vec<History>,
}

fn read_rows<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Vec<History>, D::Error> {
    use serde::de::{Error as _, IgnoredAny, SeqAccess, Visitor};
    struct Rows;
    impl<'de> Visitor<'de> for Rows {
        type Value = Vec<History>;

        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(out, "a page of at most {PAGE_ROWS} history rows")
        }

        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut rows = Vec::new();
            while rows.len() < PAGE_ROWS {
                match seq.next_element()? {
                    Some(row) => rows.push(row),
                    None => return Ok(rows),
                }
            }
            if seq.next_element::<IgnoredAny>()?.is_some() {
                return Err(A::Error::invalid_length(PAGE_ROWS + 1, &self));
            }
            Ok(rows)
        }
    }

    input.deserialize_seq(Rows)
}

fn read_page(dir: &Root, address: [u8; 32]) -> Result<Page> {
    let mut input = BufReader::new(HashReader {
        input: private::open(dir, &hex(&address)).map_err(provenance_io)?,
        hash: blake3::Hasher::new(),
    });
    let page: Page = serde_json::from_reader(&mut input).map_err(|_| Error::Provenance)?;
    if *input.get_ref().hash.finalize().as_bytes() != address || page.rows.is_empty() {
        return Err(Error::Provenance);
    }
    Ok(page)
}

impl PageIndex {
    fn partitions(&self) -> [&Partition; 7] {
        [
            &self.active,
            &self.retired,
            &self.proposed,
            &self.openings,
            &self.audit,
            &self.reserved,
            &self.excluded,
        ]
    }

    fn coverage(&self) -> Coverage {
        let [
            active,
            retired,
            proposed,
            openings,
            audit,
            reserved,
            excluded,
        ] = self.partitions().map(|partition| partition.count);
        Coverage {
            active,
            retired,
            proposed,
            openings,
            audit,
            reserved,
            excluded,
        }
    }
}

fn canonical_digest(value: &impl Serialize) -> Result<[u8; 32]> {
    serde_json::to_vec(value)
        .map(|bytes| digest(&bytes))
        .map_err(|_| Error::Provenance)
}

#[cfg(test)]
pub(super) fn read<T: serde::de::DeserializeOwned>(config: &Root, name: &str) -> Result<T> {
    let file = private::open(config, name).map_err(|_| Error::Provenance)?;
    serde_json::from_reader(BufReader::new(file)).map_err(|_| Error::Provenance)
}

impl Inventory<HistoryRoot> {
    pub(in crate::local::agent) fn verify_paged<'a>(
        &'a self,
        config: &'a Root,
        expected: &HistoryCheckpoint,
        encode: &impl Fn(&str) -> Result<Vec<u32>>,
    ) -> Result<super::VerifiedInventory<'a>> {
        let root = &self.history;
        if self.version != 3
            || expected.version != 1
            || root.catalog_revision == [0; 32]
            || root.catalog_revision != expected.catalog_revision
            || root.opening_checkpoint == [0; 32]
            || root.opening_checkpoint != expected.opening_checkpoint
            || root.index.coverage() != expected.counts
            || canonical_digest(&root.index)? != root.index_digest
            || canonical_digest(root)? != expected.index_digest
        {
            return Err(Error::Provenance);
        }
        let directory = if root
            .index
            .partitions()
            .iter()
            .any(|partition| partition.head.is_some())
        {
            let dir = config.open_dir(DIRECTORY).map_err(|_| Error::Provenance)?;
            private::check_private_dir(&dir).map_err(|_| Error::Provenance)?;
            Some(dir)
        } else {
            None
        };
        let history = Rows::Paged {
            root,
            directory,
            config,
        };
        history.visit(false, |_, row| verify_row(row, encode))?;
        history.visit(true, |_, row| verify_row(row, encode))?;
        Ok(super::VerifiedInventory {
            reviews: &self.reviews,
            catalog_revision: root.catalog_revision,
            opening_checkpoint: root.opening_checkpoint,
            history,
        })
    }
}

fn verify_row(row: &History, encode: &impl Fn(&str) -> Result<Vec<u32>>) -> Result<()> {
    row.original.verify(encode)?;
    row.rendered.verify(encode)
}

pub(super) enum Rows<'a> {
    #[cfg(test)]
    Memory(&'a super::HistoryIndex),
    LegacySpool {
        inventory: &'a LegacyInventory,
        config: &'a Root,
    },
    Paged {
        root: &'a HistoryRoot,
        directory: Option<Root>,
        config: &'a Root,
    },
}

impl Rows<'_> {
    pub(super) fn visit(
        &self,
        held_out: bool,
        mut visit: impl FnMut(u64, &History) -> Result<()>,
    ) -> Result<()> {
        let mut index = 0u64;
        let mut row = |history: &History| {
            visit(index, history)?;
            index = index.checked_add(1).ok_or(Error::Provenance)?;
            Ok(())
        };
        match self {
            Self::LegacySpool { inventory, .. } => inventory.visit(held_out, row),
            #[cfg(test)]
            Self::Memory(index) => {
                if held_out {
                    index.held_out().try_for_each(&mut row)
                } else {
                    index.comparable().try_for_each(&mut row)
                }
            }
            Self::Paged {
                root, directory, ..
            } => {
                let partitions = root.index.partitions();
                let range = if held_out {
                    &partitions[4..]
                } else {
                    &partitions[..4]
                };
                for partition in range {
                    let mut remaining = partition.count;
                    let mut head = partition.head;
                    while let Some(address) = head {
                        if remaining == 0 {
                            return Err(Error::Provenance);
                        }
                        #[cfg(test)]
                        let _held = PageHeld::new();
                        let page =
                            read_page(directory.as_ref().ok_or(Error::Provenance)?, address)?;
                        remaining = remaining
                            .checked_sub(page.rows.len() as u64)
                            .ok_or(Error::Provenance)?;
                        page.rows.iter().try_for_each(&mut row)?;
                        head = page.next;
                    }
                    if remaining != 0 {
                        return Err(Error::Provenance);
                    }
                }
                Ok(())
            }
        }
    }

    pub(super) fn reached(&self) -> Reached<'_> {
        let (config, comparable) = match self {
            Self::LegacySpool { config, inventory } => (*config, inventory.comparable_count()),
            Self::Paged { config, root, .. } => (
                *config,
                root.index.partitions()[..4]
                    .iter()
                    .map(|partition| partition.count)
                    .fold(0, u64::saturating_add),
            ),
            #[cfg(test)]
            Self::Memory(_) => return Reached::Memory(std::collections::BTreeMap::new()),
        };
        Reached::Disk {
            config,
            comparable,
            files: None,
        }
    }
}

pub(super) enum Reached<'a> {
    Disk {
        config: &'a Root,
        comparable: u64,
        files: Option<ReachedFiles>,
    },
    #[cfg(test)]
    Memory(std::collections::BTreeMap<u64, History>),
}

pub(super) struct ReachedFiles {
    config: Root,
    marks: File,
    rows: File,
    buckets: File,
    postings: File,
    bucket_count: u64,
}

// Group zero contains exact IDs and links. Other groups index shingle sets
// with that many distinct shingles.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct IndexKey {
    hash: Hash,
    group: u64,
}

struct BucketEntry {
    hash: Hash,
    next_key: u64,
    exact_head: u64,
    groups: u64,
}

impl BucketEntry {
    const BYTES: usize = 56;

    fn read(file: &File, offset: u64) -> Result<Self> {
        let mut bytes = [0; Self::BYTES];
        file.read_exact_at(&mut bytes, offset)?;
        Ok(Self {
            hash: bytes[..32].try_into().expect("hash"),
            next_key: word(&bytes[32..40]),
            exact_head: word(&bytes[40..48]),
            groups: word(&bytes[48..]),
        })
    }

    fn write(&self, file: &File, offset: u64) -> Result<()> {
        let mut bytes = [0; Self::BYTES];
        bytes[..32].copy_from_slice(&self.hash);
        bytes[32..40].copy_from_slice(&self.next_key.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.exact_head.to_le_bytes());
        bytes[48..].copy_from_slice(&self.groups.to_le_bytes());
        Ok(file.write_all_at(&bytes, offset)?)
    }
}

// Only positive groups are linked from `BucketEntry::groups`. Group zero
// has its own posting head because exact matches use no size or frequency.
struct ShingleGroup {
    length: u64,
    next: u64,
    head: u64,
    frequency: u64,
}

impl ShingleGroup {
    const BYTES: usize = 32;

    fn read(file: &File, offset: u64) -> Result<Self> {
        let mut bytes = [0; Self::BYTES];
        file.read_exact_at(&mut bytes, offset)?;
        Ok(Self {
            length: word(&bytes[..8]),
            next: word(&bytes[8..16]),
            head: word(&bytes[16..24]),
            frequency: word(&bytes[24..]),
        })
    }

    fn write(&self, file: &File, offset: u64) -> Result<()> {
        let mut bytes = [0; Self::BYTES];
        bytes[..8].copy_from_slice(&self.length.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.next.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.head.to_le_bytes());
        bytes[24..].copy_from_slice(&self.frequency.to_le_bytes());
        Ok(file.write_all_at(&bytes, offset)?)
    }
}

struct BucketWrite {
    offset: Option<u64>,
    entry: BucketEntry,
    exact: bool,
    groups: Range<usize>,
    update_entry: bool,
}

struct GroupWrite {
    offset: Option<u64>,
    entry: ShingleGroup,
}

const POSTING_BYTES: usize = 24;

fn append_posting(
    file: &File,
    position: &mut u64,
    row_offset: u64,
    index: u64,
    head: u64,
) -> Result<u64> {
    let mut posting = [0; POSTING_BYTES];
    posting[..8].copy_from_slice(&row_offset.to_le_bytes());
    posting[8..16].copy_from_slice(&index.to_le_bytes());
    posting[16..].copy_from_slice(&head.to_le_bytes());
    file.write_all_at(&posting, *position)?;
    let pointer = *position + 1;
    *position += POSTING_BYTES as u64;
    Ok(pointer)
}

fn word(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("eight bytes"))
}

fn minimum_shared(left: usize, right: usize) -> usize {
    let (left, right) = (left as u128, right as u128);
    // Rearrange the Jaccard and containment tests in Record::similar.
    (4 * (left + right))
        .div_ceil(9)
        .min((9 * left.min(right)).div_ceil(10)) as usize
}

impl Reached<'_> {
    pub(super) fn contains(&self, index: u64) -> Result<bool> {
        match self {
            Self::Disk { files: None, .. } => Ok(false),
            Self::Disk {
                files: Some(files), ..
            } => Ok(files.mark(index)? != 0),
            #[cfg(test)]
            Self::Memory(rows) => Ok(rows.contains_key(&index)),
        }
    }

    pub(super) fn insert(&mut self, index: u64, row: &History) -> Result<()> {
        match self {
            Self::Disk {
                config,
                comparable,
                files,
            } => {
                let files = match files {
                    Some(files) => files,
                    None => files.insert(ReachedFiles::new(config, *comparable)?),
                };
                files.insert(index, row)
            }
            #[cfg(test)]
            Self::Memory(rows) => {
                rows.insert(index, row.clone());
                Ok(())
            }
        }
    }

    pub(super) fn any(
        &mut self,
        keys: impl FnOnce() -> ComparisonKeys,
        matches: impl FnMut(&History) -> bool,
    ) -> Result<bool> {
        match self {
            Self::Disk { files: None, .. } => Ok(false),
            Self::Disk {
                files: Some(files), ..
            } => files.any(keys(), matches),
            #[cfg(test)]
            Self::Memory(rows) => Ok(rows.values().any(matches)),
        }
    }
}

impl ReachedFiles {
    fn new(config: &Root, count: u64) -> Result<Self> {
        Scheduler(config).write_scratch(|mut space| {
            for _ in 0..4 {
                space.charge_file(0)?;
            }
            Ok(Self {
                config: config.clone(),
                marks: storage::scratch(config)?,
                rows: storage::scratch(config)?,
                buckets: storage::scratch(config)?,
                postings: storage::scratch(config)?,
                bucket_count: count.saturating_mul(16).clamp(64, u64::MAX / 8),
            })
        })
    }

    fn read_slot(file: &File, offset: u64) -> Result<u64> {
        let mut bytes = [0; 8];
        match file.read_at(&mut bytes, offset)? {
            0 | 8 => {}
            _ => file.read_exact_at(&mut bytes, offset)?,
        }
        Ok(u64::from_le_bytes(bytes))
    }

    fn mark(&self, index: u64) -> Result<u64> {
        Self::read_slot(&self.marks, index.checked_mul(8).ok_or(Error::Storage)?)
    }

    fn set_mark(&self, index: u64, value: u64) -> Result<()> {
        self.marks.write_all_at(
            &value.to_le_bytes(),
            index.checked_mul(8).ok_or(Error::Storage)?,
        )?;
        Ok(())
    }

    fn bucket_offset(&self, hash: Hash) -> u64 {
        (word(&hash[..8]) % self.bucket_count) * 8
    }

    fn lookup(&self, hash: Hash) -> Result<Option<(u64, BucketEntry)>> {
        #[cfg(test)]
        REACHED_LOOKUPS.with(|count| count.set(count.get() + 1));
        let mut pointer = Self::read_slot(&self.buckets, self.bucket_offset(hash))?;
        while pointer != 0 {
            let entry = BucketEntry::read(&self.postings, pointer - 1)?;
            if entry.hash == hash {
                return Ok(Some((pointer - 1, entry)));
            }
            pointer = entry.next_key;
        }
        Ok(None)
    }

    fn insert(&mut self, index: u64, row: &History) -> Result<()> {
        let row_offset = self.rows.seek(std::io::SeekFrom::End(0))?;
        let mut bytes = serde_json::to_vec(row).map_err(|_| Error::Storage)?;
        bytes.push(b'\n');
        let ComparisonKeys { exact, shingles } = super::history_keys(row);
        let mut keys: Vec<_> = exact
            .into_iter()
            .map(|hash| IndexKey { hash, group: 0 })
            .collect();
        for record in shingles {
            let group = record.len() as u64;
            keys.extend(record.into_iter().map(|hash| IndexKey { hash, group }));
        }
        keys.sort_unstable();
        keys.dedup();

        let mut buckets = Vec::new();
        let mut groups = Vec::new();
        for same_hash in keys.chunk_by(|a, b| a.hash == b.hash) {
            let hash = same_hash[0].hash;
            let (offset, entry) = match self.lookup(hash)? {
                Some((offset, entry)) => (Some(offset), entry),
                None => (
                    None,
                    BucketEntry {
                        hash,
                        next_key: 0,
                        exact_head: 0,
                        groups: 0,
                    },
                ),
            };
            let exact = same_hash[0].group == 0;
            let start = groups.len();
            groups.extend(
                same_hash[usize::from(exact)..]
                    .iter()
                    .map(|key| GroupWrite {
                        offset: None,
                        entry: ShingleGroup {
                            length: key.group,
                            next: 0,
                            head: 0,
                            frequency: 0,
                        },
                    }),
            );
            let requested_groups = &mut groups[start..];
            let mut remaining = requested_groups.len();
            let mut pointer = entry.groups;
            while remaining != 0 && pointer != 0 {
                let offset = pointer - 1;
                let group = ShingleGroup::read(&self.postings, offset)?;
                pointer = group.next;
                if let Ok(i) =
                    requested_groups.binary_search_by_key(&group.length, |g| g.entry.length)
                {
                    requested_groups[i] = GroupWrite {
                        offset: Some(offset),
                        entry: group,
                    };
                    remaining -= 1;
                }
            }
            buckets.push(BucketWrite {
                offset,
                entry,
                exact,
                groups: start..groups.len(),
                update_entry: exact || remaining != 0,
            });
        }

        let append = [
            (keys.len(), POSTING_BYTES),
            (
                buckets
                    .iter()
                    .filter(|write| write.offset.is_none())
                    .count(),
                BucketEntry::BYTES,
            ),
            (
                groups.iter().filter(|write| write.offset.is_none()).count(),
                ShingleGroup::BYTES,
            ),
        ]
        .into_iter()
        .try_fold(0usize, |total, (count, size)| {
            total.checked_add(count.checked_mul(size)?)
        })
        .ok_or(Error::Storage)?;
        let mut position = self.postings.metadata()?.len();
        position.checked_add(append as u64).ok_or(Error::Storage)?;
        let config = self.config.clone();
        Scheduler(&config).write_scratch(|mut space| {
            space.charge_scratch_write(&self.rows, row_offset, bytes.len())?;
            space.charge_scratch_write(
                &self.marks,
                index.checked_mul(8).ok_or(Error::Storage)?,
                8,
            )?;
            space.charge_scratch_extents(
                &self.postings,
                std::iter::once((position, append))
                    .chain(
                        buckets
                            .iter()
                            .filter(|write| write.update_entry)
                            .filter_map(|write| {
                                write.offset.map(|offset| (offset, BucketEntry::BYTES))
                            }),
                    )
                    .chain(groups.iter().filter_map(|write| {
                        write.offset.map(|offset| (offset, ShingleGroup::BYTES))
                    })),
            )?;
            space.charge_scratch_extents(
                &self.buckets,
                buckets
                    .iter()
                    .filter(|write| write.offset.is_none())
                    .map(|write| (self.bucket_offset(write.entry.hash), 8)),
            )?;

            self.rows.write_all(&bytes)?;
            for mut write in buckets {
                let bucket = self.bucket_offset(write.entry.hash);
                let offset = match write.offset {
                    Some(offset) => offset,
                    None => {
                        let offset = position;
                        position += BucketEntry::BYTES as u64;
                        write.entry.next_key = Self::read_slot(&self.buckets, bucket)?;
                        offset
                    }
                };
                if write.exact {
                    write.entry.exact_head = append_posting(
                        &self.postings,
                        &mut position,
                        row_offset,
                        index,
                        write.entry.exact_head,
                    )?;
                }
                for group in &mut groups[write.groups] {
                    let group_offset = match group.offset {
                        Some(offset) => offset,
                        None => {
                            let offset = position;
                            position += ShingleGroup::BYTES as u64;
                            group.entry.next = write.entry.groups;
                            write.entry.groups = offset + 1;
                            offset
                        }
                    };
                    group.entry.head = append_posting(
                        &self.postings,
                        &mut position,
                        row_offset,
                        index,
                        group.entry.head,
                    )?;
                    group.entry.frequency += 1;
                    group.entry.write(&self.postings, group_offset)?;
                }
                if write.update_entry {
                    write.entry.write(&self.postings, offset)?;
                }
                if write.offset.is_none() {
                    self.buckets
                        .write_all_at(&(offset + 1).to_le_bytes(), bucket)?;
                }
            }
            self.set_mark(index, 1)
        })
    }

    fn any(
        &mut self,
        keys: ComparisonKeys,
        mut matches: impl FnMut(&History) -> bool,
    ) -> Result<bool> {
        use std::io::BufRead;
        let mut visited = BTreeSet::new();
        let mut line = Vec::new();
        let mut rows = &self.rows;
        let mut scan = |mut pointer| -> Result<bool> {
            while pointer != 0 {
                let mut posting = [0; POSTING_BYTES];
                self.postings.read_exact_at(&mut posting, pointer - 1)?;
                pointer = word(&posting[16..]);
                #[cfg(test)]
                REACHED_POSTINGS.with(|count| count.set(count.get() + 1));
                let index = word(&posting[8..16]);
                if !visited.insert(index) || self.mark(index)? == 0 {
                    continue;
                }
                line.clear();
                rows.seek(std::io::SeekFrom::Start(word(&posting[..8])))?;
                BufReader::new(&mut rows).read_until(b'\n', &mut line)?;
                #[cfg(test)]
                REACHED_DECODES.with(|count| count.set(count.get() + 1));
                let row = serde_json::from_slice(&line).map_err(|_| Error::Storage)?;
                if matches(&row) {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        // Exact matches don't use the similarity thresholds.
        for hash in keys.exact {
            if let Some((_, entry)) = self.lookup(hash)?
                && scan(entry.exact_head)?
            {
                return Ok(true);
            }
        }
        for shingles in keys.shingles {
            let mut groups = BTreeMap::<_, Vec<_>>::new();
            for &hash in &shingles {
                let Some((_, entry)) = self.lookup(hash)? else {
                    continue;
                };
                let mut pointer = entry.groups;
                while pointer != 0 {
                    let group = ShingleGroup::read(&self.postings, pointer - 1)?;
                    groups
                        .entry(group.length as usize)
                        .or_default()
                        .push((group.frequency, group.head));
                    pointer = group.next;
                }
            }
            for (length, mut present) in groups {
                let required = minimum_shared(shingles.len(), length);
                if present.len() < required {
                    continue;
                }
                // A match must share at least one of these shingles. Probe
                // the shortest posting lists so common syntax costs no row
                // decodes when rarer shingles can supply the same guarantee.
                let probes = present.len() - required + 1;
                present.select_nth_unstable(probes - 1);
                for &(_, head) in &present[..probes] {
                    if scan(head)? {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::local::agent) struct PackInput {
    catalog_revision: [u8; 32],
    opening_checkpoint: [u8; 32],
}

pub(in crate::local::agent) fn pack_history(config: &Root, input: PackInput) -> Result<String> {
    if input.catalog_revision == [0; 32] || input.opening_checkpoint == [0; 32] {
        return Err(Error::Provenance);
    }
    let source = config.open_dir("agent-history-input")?;
    private::check_private_dir(&source)?;
    let target = storage::create_private_dir(config, DIRECTORY)?;
    private::check_private_dir(&target)?;
    let partition = |name| {
        let input = BufReader::new(private::open(&source, name)?);
        pack_partition(
            &target,
            serde_json::Deserializer::from_reader(input).into_iter(),
        )
    };
    let index = PageIndex {
        active: partition("active.jsonl")?,
        retired: partition("retired.jsonl")?,
        proposed: partition("proposed.jsonl")?,
        openings: partition("openings.jsonl")?,
        audit: partition("audit.jsonl")?,
        reserved: partition("reserved.jsonl")?,
        excluded: partition("excluded.jsonl")?,
    };
    let root = HistoryRoot {
        catalog_revision: input.catalog_revision,
        opening_checkpoint: input.opening_checkpoint,
        index_digest: canonical_digest(&index)?,
        index,
    };
    storage::sync(&target)?;
    storage::sync(config)?;
    let checkpoint = HistoryCheckpoint {
        version: 1,
        catalog_revision: root.catalog_revision,
        opening_checkpoint: root.opening_checkpoint,
        counts: root.index.coverage(),
        index_digest: canonical_digest(&root)?,
    };
    let mut output = serde_json::to_string(&serde_json::json!({
        "history": root,
        "checkpoint": checkpoint,
    }))
    .map_err(|_| Error::Storage)?;
    output.push('\n');
    Ok(output)
}

fn pack_partition(
    dir: &Root,
    input: impl Iterator<Item = serde_json::Result<History>>,
) -> Result<Partition> {
    let mut partition = Partition::default();
    let mut rows = Vec::new();
    let mut bytes = 0usize;
    for row in input {
        let row = row.map_err(|_| Error::Provenance)?;
        let size = serde_json::to_vec(&row).map_err(|_| Error::Storage)?.len();
        if !rows.is_empty()
            && (rows.len() == PAGE_ROWS || bytes.saturating_add(size) > TARGET_PAGE_BYTES)
        {
            prepend(dir, &mut partition, std::mem::take(&mut rows))?;
            bytes = 0;
        }
        rows.push(row);
        bytes = bytes.saturating_add(size);
    }
    if !rows.is_empty() {
        prepend(dir, &mut partition, rows)?;
    }
    Ok(partition)
}

fn prepend(dir: &Root, partition: &mut Partition, rows: Vec<History>) -> Result<()> {
    // Prepend the latest page. Rows are compared as sets, and the root
    // commits to this exact traversal order and all of the input rows.
    partition.count = partition
        .count
        .checked_add(rows.len() as u64)
        .ok_or(Error::Storage)?;
    let page = Page {
        next: partition.head,
        rows,
    };
    let bytes = serde_json::to_vec(&page).map_err(|_| Error::Storage)?;
    let address = digest(&bytes);
    let name = hex(&address);
    match private::open(dir, &name) {
        Ok(_) => {
            read_page(dir, address)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            private::replace(dir, &name, &bytes)?
        }
        Err(error) => return Err(error.into()),
    }
    partition.head = Some(address);
    Ok(())
}

#[cfg(test)]
thread_local! {
    static REACHED_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static REACHED_POSTINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static REACHED_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn take_page_counts() -> (usize, usize) {
    PAGE_COUNT.with(|count| count.replace((0, 0)))
}

#[cfg(test)]
thread_local! {
    static PAGE_COUNT: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(test)]
struct PageHeld;

#[cfg(test)]
impl PageHeld {
    fn new() -> Self {
        PAGE_COUNT.with(|count| {
            let (live, peak) = count.get();
            count.set((live + 1, peak.max(live + 1)));
        });
        Self
    }
}

#[cfg(test)]
impl Drop for PageHeld {
    fn drop(&mut self) {
        PAGE_COUNT.with(|count| {
            let (live, peak) = count.get();
            count.set((live - 1, peak));
        });
    }
}

#[cfg(test)]
fn colliding_family_row(n: u64) -> History {
    let material = || super::Material {
        text: format!("r{n}"),
        tokens: vec![10, n as u32, 20],
    };
    let mut family = [0; 32];
    family[8..16].copy_from_slice(&n.to_le_bytes()); // identical bucket for all rows
    History {
        original: material(),
        rendered: material(),
        links: vec![],
        family,
    }
}
#[test]
fn reached_row_lookup_skips_unreached_rows_in_colliding_buckets() {
    let tree = crate::local::agent::tests::TestTree::new();
    let config = tree.root();
    for size in [1, 64, 129] {
        let mut files = ReachedFiles::new(&config, 130).unwrap();
        assert_eq!(files.mark(0).unwrap(), 0);
        assert!(files.mark(u64::MAX).is_err());
        assert!(files.set_mark(u64::MAX, 1).is_err());
        for i in 0..size {
            files.insert(i, &colliding_family_row(i)).unwrap();
        }
        // Model a write interrupted after publishing the postings but before
        // marking the row as reached.
        files.insert(129, &colliding_family_row(129)).unwrap();
        files.set_mark(129, 0).unwrap();
        for i in 0..130 {
            let row = colliding_family_row(i);
            assert_eq!(files.mark(i).unwrap() != 0, i < size);
            REACHED_DECODES.set(0);
            let hit = files
                .any(super::history_keys(&row), |found| {
                    found.family == row.family
                })
                .unwrap();
            let decodes = REACHED_DECODES.replace(0);
            assert_eq!(decodes, usize::from(i < size), "size {size}, row {i}");
            assert_eq!(hit, i < size, "size {size}, row {i}");
        }
        drop(files);
        assert!(std::fs::read_dir(&tree.0).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".agent-scratch-")
        }));
    }
}
#[test]
fn reached_shingle_lookups_follow_shared_groups() {
    fn measure(files: &mut ReachedFiles, tokens: &[u32]) -> (usize, usize, usize) {
        let query = super::Record::new([[0; 32]; 2], tokens);
        let mut keys = super::comparison_keys([&query], std::iter::empty());
        keys.exact.clear();
        REACHED_LOOKUPS.set(0);
        REACHED_POSTINGS.set(0);
        REACHED_DECODES.set(0);
        assert!(!files.any(keys, |_| false).unwrap());
        (
            REACHED_LOOKUPS.replace(0),
            REACHED_POSTINGS.replace(0),
            REACHED_DECODES.replace(0),
        )
    }

    let tree = crate::local::agent::tests::TestTree::new();
    let config = tree.root();
    let shared: Vec<_> = (0..13).chain(100..107).collect();
    let disjoint: Vec<_> = (200..220).collect();
    let mut measurements = Vec::new();
    for groups in [16, 64, 256] {
        let mut files = ReachedFiles::new(&config, groups).unwrap();
        for i in 0..groups {
            let mut row = colliding_family_row(i);
            row.family = digest(row.original.text.as_bytes());
            let start = 1024 + i as u32 * 256;
            row.original.tokens = (0..13).chain(start..start + i as u32).collect();
            row.rendered = row.original.clone();
            assert_eq!(row.original.record().shingles().len() as u64, i + 1);
            files.insert(i, &row).unwrap();
        }
        let absent = measure(&mut files, &disjoint);
        let common = measure(&mut files, &shared);
        let single = measure(&mut files, &shared[..13]);
        eprintln!(
            "{groups} sizes (lookups, postings, decodes): disjoint {absent:?}, common {common:?}, single shingle {single:?}"
        );
        measurements.push((groups as usize, absent, common, single));
    }
    for (groups, absent, common, single) in measurements {
        assert_eq!(absent, (8, 0, 0), "{groups} sizes");
        assert_eq!(common, (8, 1, 1), "{groups} sizes");
        assert_eq!(single, (1, groups, groups), "{groups} sizes");
    }
}

#[test]
fn reached_row_insert_preserves_space_for_an_active_completion() {
    use crate::local::agent::{
        policy::{Lane, Role},
        scheduler::{Outcome, TEST_SPACE},
        tests::{FLASH, at, capacity, job},
    };
    let t = crate::local::agent::tests::TestTree::new();
    let config = t.root();
    let task = job("reserved", FLASH, "interactive", false);
    let scheduler = Scheduler(&config);
    let key = scheduler
        .update(|s| {
            s.reserve(
                &task,
                Role::Contributor,
                Lane::FlashNext,
                &capacity(100, 1, 0),
                100,
                [0; 32],
            )
        })
        .unwrap();
    // Independently limit available blocks and inodes after admission.
    for (bytes, inodes) in [(12 * 4096, 5), (12 * 4096, 100), (1024 * 4096, 5)] {
        TEST_SPACE.set(Some((bytes, 4096, Some(inodes))));
        let allowance = scheduler.write_scratch(|_| Ok(()));
        let result = ReachedFiles::new(&config, 256);
        TEST_SPACE.set(None);
        assert_eq!(allowance, Ok(()));
        assert!(
            matches!(result, Err(Error::Storage)),
            "{bytes} bytes and {inodes} inodes"
        );
    }
    let mut files = ReachedFiles::new(&config, 256).unwrap();
    TEST_SPACE.set(Some((12 * 4096, 4096, Some(5))));
    let result = files.insert(0, &colliding_family_row(0));
    let completion = scheduler.settle(|state| {
        state.finish(
            &task,
            &key,
            Outcome::Completed {
                id: "request-0".into(),
                output: Some([1; 32]),
            },
            at(100),
            0,
            [0; 32],
        )
    });
    TEST_SPACE.set(None);
    assert_eq!(result, Err(Error::Storage));
    assert_eq!(completion, Ok(()));
    assert_eq!(files.mark(0).unwrap(), 0);
    for file in [&files.marks, &files.rows, &files.buckets, &files.postings] {
        assert_eq!(file.metadata().unwrap().len(), 0);
    }
    for i in 0..128 {
        files.insert(i, &colliding_family_row(i)).unwrap();
    }
    assert_eq!(files.mark(127).unwrap(), 1);
}

#[test]
fn reached_shingle_groups_preserve_both_similarity_thresholds() {
    fn row(name: &str, tokens: Vec<u32>) -> History {
        let material = super::Material {
            text: name.into(),
            tokens,
        };
        History {
            original: material.clone(),
            rendered: material,
            family: digest(name.as_bytes()),
            links: vec![],
        }
    }
    let tree = crate::local::agent::tests::TestTree::new();
    let config = tree.root();
    let at_jaccard = row("jaccard boundary", (0..20).chain([100]).collect());
    let below_jaccard = row("below jaccard", (0..19).chain([100, 101]).collect());
    let at_containment = row("containment boundary", (0..21).chain(100..200).collect());
    let below_containment = row("below containment", (0..20).chain(100..200).collect());
    let base_jaccard = row("jaccard original", (0..21).collect());
    let base_containment = row("containment original", (0..22).collect());
    for (prior, query, expected) in [
        (&base_jaccard, &at_jaccard, true),
        (&base_jaccard, &below_jaccard, false),
        (&base_containment, &at_containment, true),
        (&at_containment, &base_containment, true),
        (&base_containment, &below_containment, false),
    ] {
        let mut reached = ReachedFiles::new(&config, 2).unwrap();
        reached.insert(0, prior).unwrap();
        let query = query.original.record();
        assert_eq!(prior.original.record().similar(&query), expected);
        let keys = super::comparison_keys([&query], std::iter::empty());
        assert_eq!(
            reached
                .any(keys, |found| found.original.record().similar(&query))
                .unwrap(),
            expected,
        );
    }
}

#[test]
fn page_targets_and_index_entry_widths() {
    let tree = crate::local::agent::tests::TestTree::new();
    let config = tree.root();
    let row = colliding_family_row(0);
    for count in [31, 32, 33] {
        let partition = pack_partition(&config, (0..count).map(|_| Ok(row.clone()))).unwrap();
        let page = read_page(&config, partition.head.unwrap()).unwrap();
        assert_eq!(page.rows.len(), if count > 32 { 1 } else { count });
        if let Some(previous) = page.next {
            assert_eq!(read_page(&config, previous).unwrap().rows.len(), 32);
        }
    }

    // The byte target is the sum of encoded rows. A single oversized
    // row is kept intact. Page metadata doesn't reduce the row allowance.
    let overhead = serde_json::to_vec(&row).unwrap().len() - row.original.text.len();
    let last_size = serde_json::to_vec(&row).unwrap().len();
    for size in [
        TARGET_PAGE_BYTES - 1,
        TARGET_PAGE_BYTES,
        TARGET_PAGE_BYTES + 1,
    ] {
        let mut first = row.clone();
        first.original.text = "a".repeat(size - last_size - overhead);
        let partition = pack_partition(&config, [Ok(first), Ok(row.clone())].into_iter()).unwrap();
        let page = read_page(&config, partition.head.unwrap()).unwrap();
        assert_eq!(
            page.rows.len(),
            if size <= TARGET_PAGE_BYTES { 2 } else { 1 }
        );
        assert_eq!(page.next.is_some(), size > TARGET_PAGE_BYTES);
    }

    let file = storage::scratch(&config).unwrap();
    let bucket = BucketEntry {
        hash: [1; 32],
        next_key: 2,
        exact_head: 3,
        groups: 4,
    };
    bucket.write(&file, 0).unwrap();
    assert_eq!(file.metadata().unwrap().len(), 56);
    let group = ShingleGroup {
        length: 2,
        head: 4,
        frequency: 1,
        next: 0,
    };
    group.write(&file, 56).unwrap();
    assert_eq!(file.metadata().unwrap().len(), 56 + 32);
    let mut end = 56 + 32;
    append_posting(&file, &mut end, 2, 1, 0).unwrap();
    assert_eq!(end, 56 + 32 + 24);
    assert_eq!(file.metadata().unwrap().len(), end);
}
