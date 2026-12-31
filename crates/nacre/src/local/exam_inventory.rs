//! Disposable indexes for the checked exam exclusion inventory.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
};

use nacre_codec::{Decode, Encode, Hash, HashContext, h};
use nacre_exam::{CatalogPins, CatalogSource, Document};
use nacre_order::node::{BranchSnapshot, Coordinator, ReadPin};
use sha2::{Digest, Sha256};

use super::{
    branch::{at_value, read_code},
    codec::Value,
    daemon::object,
    manifest::schema::Code,
    objects::Reference,
    private,
    roots::Root,
};

type Result<T> = std::result::Result<T, Code>;
const KIND: u8 = 26;
const RECORD: usize = 86;
const CHUNK: usize = 1024;
const WORKSPACE: u64 = 3 * Document::MAX_ENCODED_LEN as u64 + 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default)]
struct Entry {
    id: Hash,
    bytes: u64,
    sha: Hash,
    tokens: u32,
    kinds: u8,
    base: bool,
    position: u64,
}

impl Entry {
    fn read(input: &mut impl Read) -> Result<Self> {
        let mut raw = [0; RECORD];
        input.read_exact(&mut raw).map_err(storage)?;
        Ok(Self {
            id: raw[..32].try_into().unwrap(),
            bytes: u64::from_le_bytes(raw[32..40].try_into().unwrap()),
            sha: raw[40..72].try_into().unwrap(),
            tokens: u32::from_le_bytes(raw[72..76].try_into().unwrap()),
            kinds: raw[76],
            base: raw[77] != 0,
            position: u64::from_le_bytes(raw[78..86].try_into().unwrap()),
        })
    }

    fn digest_bytes(self, wire: &mut Vec<u8>) {
        self.id.encode(wire);
        self.bytes.encode(wire);
        KIND.encode(wire);
        self.sha.encode(wire);
        self.tokens.encode(wire);
        // A list of at most seven kinds has a one-byte NBE count.
        (self.kinds.count_ones() as u8).encode(wire);
        wire.extend(self.loss_kinds());
        self.base.encode(wire);
    }

    fn loss_kinds(self) -> impl Iterator<Item = u8> {
        (0..7).filter(move |&kind| self.kinds & (1 << kind) != 0)
    }

    fn write(self, output: &mut impl Write) -> Result<()> {
        let mut raw = [0; RECORD];
        raw[..32].copy_from_slice(&self.id);
        raw[32..40].copy_from_slice(&self.bytes.to_le_bytes());
        raw[40..72].copy_from_slice(&self.sha);
        raw[72..76].copy_from_slice(&self.tokens.to_le_bytes());
        raw[76] = self.kinds;
        raw[77] = u8::from(self.base);
        raw[78..].copy_from_slice(&self.position.to_le_bytes());
        output.write_all(&raw).map_err(storage)
    }

    fn combine(mut self, other: Self) -> Result<Self> {
        if (self.tokens, self.bytes, self.sha) != (other.tokens, other.bytes, other.sha) {
            return Err(Code::Unverified);
        }
        self.kinds |= other.kinds;
        self.base |= other.base;
        Ok(self)
    }

    fn check_bytes(self, raw: &[u8]) -> Result<()> {
        if self.bytes != raw.len() as u64
            || self.sha != <[u8; 32]>::from(Sha256::digest(raw))
            || self.id != h(HashContext::ExamDocument, raw)
        {
            return Err(Code::Unverified);
        }
        Ok(())
    }

    fn value(self, binding: &Value, index: u64) -> Result<Value> {
        Ok(object([
            ("binding", binding.clone()),
            ("index", Value::String(index.to_string())),
            (
                "document",
                Reference::declared("Document", self.bytes, self.id)?.into_value(),
            ),
            ("kind", Value::Integer(KIND.into())),
            ("sha256", hash_value(self.sha)),
            ("token_count", Value::Integer(self.tokens.into())),
            (
                "loss_kinds",
                Value::Array(
                    self.loss_kinds()
                        .map(|kind| Value::Integer(kind.into()))
                        .collect(),
                ),
            ),
            ("base", Value::Bool(self.base)),
        ]))
    }
}

struct Run {
    file: File,
    total: u64,
}

impl Run {
    fn get(&self, index: u64) -> Result<Entry> {
        let mut file = &self.file;
        file.seek(SeekFrom::Start(record_bytes(index)?))
            .map_err(storage)?;
        Entry::read(&mut file)
    }

    fn rows(&self) -> Result<impl Iterator<Item = Result<Entry>>> {
        let mut file = &self.file;
        file.rewind().map_err(storage)?;
        let mut reader = BufReader::new(file);
        Ok((0..self.total).map(move |_| Entry::read(&mut reader)))
    }

    fn write(
        root: &Root,
        count: u64,
        rows: impl IntoIterator<Item = Result<Entry>>,
    ) -> Result<Self> {
        let file = scratch(root, record_bytes(count)?)?;
        let mut output = BufWriter::new(file);
        let mut total = 0;
        for row in rows {
            if total == count {
                return Err(Code::Internal);
            }
            row?.write(&mut output)?;
            total += 1;
        }
        let file = output
            .into_inner()
            .map_err(|error| storage(error.into_error()))?;
        Ok(Self { file, total })
    }

    fn merge(&self, other: &Self, root: &Root) -> Result<Self> {
        let mut left = self.rows()?.peekable();
        let mut right = other.rows()?.peekable();
        let total = self
            .total
            .checked_add(other.total)
            .ok_or(Code::LimitExceeded)?;
        Self::write(
            root,
            total,
            std::iter::from_fn(|| match (left.peek(), right.peek()) {
                (Some(Ok(a)), Some(Ok(b))) if a.id == b.id => Some(
                    left.next()?
                        .and_then(|a| a.combine(right.next().ok_or(Code::Internal)??)),
                ),
                (Some(Ok(a)), Some(Ok(b))) if a.id <= b.id => left.next(),
                (Some(Ok(_)), Some(Ok(_))) => right.next(),
                (Some(Err(_)), _) | (_, None) => left.next(),
                (_, Some(Err(_))) | (None, _) => right.next(),
            }),
        )
    }
}

/// Sort fixed-size runs and merge pairs as they become available. Memory
/// is independent of total size, including while merging a large run.
fn sort(root: &Root, entries: impl Iterator<Item = Result<Entry>>) -> Result<Run> {
    let mut runs: Vec<Option<Run>> = Vec::new();
    let mut entries = entries.peekable();
    let mut chunk = Vec::<Entry>::with_capacity(CHUNK);
    while entries.peek().is_some() {
        chunk.clear();
        for entry in entries.by_ref().take(CHUNK) {
            chunk.push(entry?);
        }
        chunk.sort_unstable_by_key(|entry| entry.id);
        let mut ordered = chunk.iter().copied().peekable();
        let mut run = Run::write(
            root,
            chunk.len() as u64,
            std::iter::from_fn(|| {
                let mut entry = ordered.next()?;
                while ordered.peek().is_some_and(|next| next.id == entry.id) {
                    entry = match entry.combine(ordered.next().unwrap()) {
                        Ok(entry) => entry,
                        Err(code) => return Some(Err(code)),
                    };
                }
                Some(Ok(entry))
            }),
        )?;
        let mut level = 0;
        while let Some(previous) = runs.get_mut(level).and_then(Option::take) {
            run = previous.merge(&run, root)?;
            level += 1;
        }
        if level == runs.len() {
            runs.push(Some(run));
        } else {
            runs[level] = Some(run);
        }
    }
    let mut result = None::<Run>;
    for run in runs.into_iter().flatten() {
        result = Some(match result {
            Some(tail) => run.merge(&tail, root)?,
            None => run,
        });
    }
    result.map_or_else(|| Run::write(root, 0, []), Ok)
}

fn record_bytes(total: u64) -> Result<u64> {
    total.checked_mul(RECORD as u64).ok_or(Code::LimitExceeded)
}

fn storage(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded | io::ErrorKind::OutOfMemory => {
            Code::LimitExceeded
        }
        io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData => Code::Unverified,
        _ => crate::failure::input_io_code(&error),
    }
}

fn scratch(root: &Root, length: u64) -> Result<File> {
    private::check_edit_disk(root, &[length.max(1)]).map_err(|_| Code::LimitExceeded)?;
    #[cfg(unix)]
    let file = private::scratch(root);
    #[cfg(windows)]
    let file = private::scratch(root, &[]);
    file.map_err(storage)
}

#[derive(Default)]
pub(super) struct Cache {
    base: Option<(CatalogPins, Run)>,
    publication: Option<Inventory>,
}

pub(super) struct Inventory {
    snapshot: BranchSnapshot,
    entries: Run,
    derived: File,
    binding: Value,
    pub(super) binding_id: Hash,
    // Any issued page has a chain of authenticated predecessors for this
    // principal, so its prefix is enough to authorize later part reads.
    issued: BTreeMap<String, u64>,
}

impl Cache {
    pub(super) fn select<S: CatalogSource, D: Clone>(
        &mut self,
        root: &Root,
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
    ) -> Result<()> {
        let snapshot = pin.snapshot();
        if self
            .publication
            .as_ref()
            .is_some_and(|index| index.snapshot == snapshot)
        {
            return Ok(());
        }
        self.publication = None;
        super::jobs::Allowance::measure()?.charge(0, WORKSPACE)?;
        let catalog = pin.contributor_catalog();
        let pins = catalog.pins();
        if self.base.as_ref().is_none_or(|(saved, _)| *saved != pins) {
            self.base = None;
            let ids = sort(
                root,
                pin.contributor_base_documents().map(|(kind, loss)| {
                    Ok(Entry {
                        id: loss.document,
                        tokens: loss.ids,
                        kinds: 1 << kind,
                        base: true,
                        ..Entry::default()
                    })
                }),
            )?;
            let base = Run::write(
                root,
                ids.total,
                ids.rows()?.map(|entry| {
                    let mut entry = entry?;
                    let raw = node
                        .contributor_document(entry.id, Document::MAX_ENCODED_LEN)
                        .map_err(inventory_code)?;
                    let document = Document::decode_exact(&raw).map_err(|_| Code::Unverified)?;
                    if document.tokens.as_slice().len() != entry.tokens as usize
                        || entry.tokens == 0
                    {
                        return Err(Code::Unverified);
                    }
                    entry.bytes = raw.len() as u64;
                    entry.sha = Sha256::digest(&raw).into();
                    Ok(entry)
                }),
            )?;
            self.base = Some((pins, base));
        }
        let base = &self.base.as_ref().ok_or(Code::Internal)?.1;
        let mut derived = scratch(root, 0)?;
        let mut position = 0u64;
        let additions = sort(
            root,
            pin.contributor_opening_documents().map(|opening| {
                let (id, kind, document) = opening.map_err(inventory_code)?;
                let raw = document.encode_to_vec();
                let bytes = raw.len() as u64;
                private::check_edit_disk(root, &[bytes]).map_err(|_| Code::LimitExceeded)?;
                derived.write_all(&raw).map_err(storage)?;
                let entry = Entry {
                    id,
                    bytes,
                    sha: Sha256::digest(&raw).into(),
                    tokens: document.tokens.as_slice().len() as u32,
                    kinds: 1 << kind,
                    base: false,
                    position,
                };
                position = position.checked_add(bytes).ok_or(Code::LimitExceeded)?;
                Ok(entry)
            }),
        )?;
        let entries = base.merge(&additions, root)?;
        if entries.total == 0 {
            return Err(Code::Unverified);
        }
        let rules = pin.contributor_rules();
        let digest = digest(rules, pins, &entries)?;
        let release = pin.release();
        let binding = object([
            ("at", at_value(pin.at())),
            ("rules", hash_value(rules)),
            ("release", hash_value(release.id())),
            ("manifest", hash_value(release.point.model)),
            ("pool", hash_value(pins.pool)),
            ("suites", hash_value(pins.suites)),
            ("policy", Value::Integer(catalog.policy().into())),
            ("tokenizer", hash_value(pins.tokenizer)),
            ("total", Value::String(entries.total.to_string())),
            ("digest", hash_value(digest)),
        ]);
        self.publication = Some(Inventory {
            snapshot,
            entries,
            derived,
            binding_id: *blake3::hash(&super::codec::encode_document(&binding, "ExamInventory")?)
                .as_bytes(),
            binding,
            issued: BTreeMap::new(),
        });
        Ok(())
    }

    pub(super) fn current(&mut self) -> Result<&mut Inventory> {
        self.publication.as_mut().ok_or(Code::Internal)
    }

    pub(super) fn read<S: CatalogSource, D: Clone>(
        &self,
        principal: &str,
        node: &Coordinator<S, D>,
        snapshot: BranchSnapshot,
        id: Hash,
        admit: impl FnOnce(u64, u64) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let inventory = self
            .publication
            .as_ref()
            .filter(|inventory| inventory.snapshot == snapshot)
            .ok_or(Code::NotFound)?;
        let mut high = inventory
            .issued
            .get(principal)
            .copied()
            .ok_or(Code::NotFound)?;
        let mut low = 0;
        while low < high {
            let index = low + (high - low) / 2;
            let entry = inventory.entries.get(index)?;
            match entry.id.cmp(&id) {
                std::cmp::Ordering::Less => low = index + 1,
                std::cmp::Ordering::Greater => high = index,
                std::cmp::Ordering::Equal => {
                    admit(entry.bytes, WORKSPACE)?;
                    let raw = if entry.base {
                        node.contributor_document(id, Document::MAX_ENCODED_LEN)
                            .map_err(inventory_code)?
                    } else {
                        let mut file = &inventory.derived;
                        file.seek(SeekFrom::Start(entry.position))
                            .map_err(storage)?;
                        let mut raw = vec![0; entry.bytes as usize];
                        file.read_exact(&mut raw).map_err(storage)?;
                        raw
                    };
                    entry.check_bytes(&raw)?;
                    return Ok(raw);
                }
            }
        }
        Err(Code::NotFound)
    }
}

impl Inventory {
    pub(super) fn page(&self, limit: u32, offset: u64) -> Result<(Vec<Value>, Option<u64>)> {
        if offset >= self.entries.total {
            return Err(Code::StaleCursor);
        }
        let end = offset
            .saturating_add(u64::from(limit))
            .min(self.entries.total);
        let mut file = &self.entries.file;
        file.seek(SeekFrom::Start(record_bytes(offset)?))
            .map_err(storage)?;
        let mut input = BufReader::new(file);
        let rows = (offset..end)
            .map(|index| Entry::read(&mut input)?.value(&self.binding, index))
            .collect::<Result<Vec<_>>>()?;
        Ok((rows, (end < self.entries.total).then_some(end)))
    }

    pub(super) fn issue(&mut self, principal: &str, end: u64) {
        let issued = self.issued.entry(principal.to_owned()).or_default();
        *issued = (*issued).max(end);
    }
}

fn digest(rules: Hash, pins: CatalogPins, entries: &Run) -> Result<Hash> {
    let mut wire = Vec::with_capacity(106);
    1u16.encode(&mut wire);
    rules.encode(&mut wire);
    pins.pool.encode(&mut wire);
    pins.tokenizer.encode(&mut wire);
    entries.total.encode(&mut wire);
    let mut digest = Sha256::new();
    digest.update(&wire);
    for entry in entries.rows()? {
        wire.clear();
        entry?.digest_bytes(&mut wire);
        digest.update(&wire);
    }
    Ok(digest.finalize().into())
}

fn hash_value(hash: Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(hash).to_hex().to_string())
}

fn inventory_code(error: nacre_order::node::Failure) -> Code {
    match error {
        nacre_order::node::Failure::StagingCapacity(_) => Code::LimitExceeded,
        _ => read_code(&error),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::local::roots::Root;

    #[test]
    fn exam_inventory_index_refuses_truncation() {
        let tree = crate::local::roots::tests::TestTree::new();
        let data = Root::test_approved(&tree.0);
        let entries = (0..4096u32).rev().map(|index| {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&(index % 2048).to_be_bytes());
            Ok(Entry {
                id,
                kinds: 1 << (index / 2048),
                base: index >= 2048,
                tokens: 3,
                bytes: 100,
                sha: [8; 32],
                ..Entry::default()
            })
        });
        let run = sort(&data, entries).unwrap();
        assert_eq!(run.total, 2048);
        for (index, row) in run.rows().unwrap().enumerate() {
            let row = row.unwrap();
            assert_eq!(row.id[..4], (index as u32).to_be_bytes());
            assert!(row.base);
            assert_eq!(row.kinds, 0b11);
        }
        let pins = CatalogPins {
            pool: [2; 32],
            suites: [3; 32],
            tokenizer: [4; 32],
        };
        assert!(digest([1; 32], pins, &run).is_ok());
        run.file
            .set_len(record_bytes(run.total - 1).unwrap())
            .unwrap();
        assert_eq!(digest([1; 32], pins, &run), Err(Code::Unverified));
    }
}
