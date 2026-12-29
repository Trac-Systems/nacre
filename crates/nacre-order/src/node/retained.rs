use super::{
    archive::{self, InputLocation, RepairInput},
    *,
};
use std::{path::PathBuf, sync::Mutex};

struct Location {
    current: RepairInput,
    earlier: Vec<RepairInput>,
    // Older sibling records can contain payloads now filtered by the signed
    // openings. Keep locations for the accepted keys if replay combined copies.
    selected: Option<BTreeMap<Hash, InputLocation>>,
    additional_records: BTreeSet<InputLocation>,
    #[cfg(test)]
    fixture_input: std::sync::OnceLock<BlockInput>,
}

#[derive(Default)]
pub(super) struct RetainedInputs {
    dir: PathBuf,
    entries: BTreeMap<Hash, Location>,
    availability: Mutex<Availability>,
}

#[derive(Default)]
struct Availability {
    verified: BTreeMap<u64, archive::FileStamp>,
    missing: BTreeMap<u64, InputLocation>,
}

impl RetainedInputs {
    #[cfg(test)]
    pub fn contains_key(&self, id: &Hash) -> bool {
        self.entries.contains_key(id)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn bind_directory(&mut self, dir: PathBuf) {
        self.dir = dir;
    }

    // Allow for partially occupied B-tree nodes and allocator overhead.
    pub const INDEX_BYTES: u128 = 2 * (size_of::<Hash>() + size_of::<Location>() + 16) as u128;
    pub const PAYLOAD_INDEX_BYTES: u128 =
        2 * (size_of::<Hash>() + size_of::<InputLocation>() + 16) as u128;

    pub fn insert(
        &mut self,
        id: Hash,
        repair: RepairInput,
        selected: Option<BTreeMap<Hash, InputLocation>>,
    ) {
        let record = repair.location;
        let mut additional_records = BTreeSet::new();
        if let Some(keys) = &selected {
            additional_records.extend(keys.values().copied().filter(|&old| old != record));
        }
        let mut earlier = Vec::new();
        if let Some(old) = self.entries.remove(&id) {
            earlier = old.earlier;
            earlier.push(old.current);
        }
        self.entries.insert(
            id,
            Location {
                current: repair,
                earlier,
                selected,
                additional_records,
                #[cfg(test)]
                fixture_input: std::sync::OnceLock::new(),
            },
        );
    }

    pub fn record(&self, id: &Hash) -> Option<InputLocation> {
        self.entries.get(id).map(|entry| entry.current.location)
    }

    pub fn remember(&mut self, id: &Hash, record: RepairInput) {
        self.entries
            .get_mut(id)
            .expect("retained input")
            .earlier
            .push(record);
    }

    pub fn repairs(&self, id: &Hash) -> impl Iterator<Item = &RepairInput> {
        self.entries
            .get(id)
            .into_iter()
            .flat_map(|entry| entry.earlier.iter().chain(std::iter::once(&entry.current)))
    }

    pub fn payload_record(&self, id: &Hash, payload: &Hash) -> InputLocation {
        let entry = &self.entries[id];
        entry
            .selected
            .as_ref()
            .map_or(entry.current.location, |selected| selected[payload])
    }

    pub fn load(&self, id: &Hash) -> Result<BlockInput> {
        self.load_with_reads(id, None)
    }

    pub fn load_with_reads(
        &self,
        id: &Hash,
        reads: Option<&archive::InspectionReads<'_>>,
    ) -> Result<BlockInput> {
        let entry = self.entries.get(id).ok_or(Failure::Pending)?;
        let location = entry.current.location;
        let load = |record: InputLocation| {
            if let Some(reads) = reads {
                reads.debit(record.bytes)?;
            }
            archive::load_input(&self.dir, id, record).inspect_err(|_| self.note_missing(record))
        };
        let mut input = load(location)?;
        if let Some(selected) = &entry.selected {
            input
                .payloads
                .retain(|key, _| selected.get(key) == Some(&location));
            for &record in &entry.additional_records {
                let mut old = load(record)?;
                input.payloads.extend(
                    std::mem::take(&mut old.payloads)
                        .into_iter()
                        .filter(|(key, _)| selected.get(key) == Some(&record)),
                );
            }
            require(
                input.payloads.len() == selected.len(),
                "retained payload index",
            )
            .map_err(|_| Failure::Pending)?;
        }
        Ok(input)
    }

    pub fn locations<'a>(
        &'a self,
        id: &Hash,
    ) -> Result<impl Iterator<Item = InputLocation> + use<'a>> {
        let entry = self.entries.get(id).ok_or(Failure::Pending)?;
        Ok(std::iter::once(entry.current.location).chain(entry.additional_records.iter().copied()))
    }

    pub fn verification_growth(&self, records: impl Iterator<Item = InputLocation>) -> u128 {
        let availability = self.availability.lock().expect("availability cache");
        let new = records
            .filter(|record| !availability.verified.contains_key(&record.number))
            .count() as u128;
        let entry = size_of::<(u64, archive::FileStamp)>().max(size_of::<(u64, InputLocation)>());
        (new + availability.missing.len() as u128 + 1) * (2 * entry + 64) as u128
    }

    pub fn verify(&self, id: &Hash) -> Result<()> {
        self.verify_with_reads(id, None)
    }

    pub fn verify_with_reads(
        &self,
        id: &Hash,
        reads: Option<&archive::InspectionReads<'_>>,
    ) -> Result<()> {
        for record in self.locations(id)? {
            self.verify_location_with_reads(record, reads)?;
        }
        Ok(())
    }

    pub fn verify_location(&self, record: InputLocation) -> Result<()> {
        self.verify_location_with_reads(record, None)
    }

    fn verify_location_with_reads(
        &self,
        record: InputLocation,
        reads: Option<&archive::InspectionReads<'_>>,
    ) -> Result<()> {
        // All journal writes are immutable renames. A changed inode, length,
        // mtime or ctime requires streaming the original fingerprint again.
        let stamp =
            archive::input_stamp(&self.dir, record).inspect_err(|_| self.note_missing(record))?;
        let mut availability = self.availability.lock().expect("availability cache");
        if stamp.is_some_and(|stamp| availability.verified.get(&record.number) == Some(&stamp)) {
            return Ok(());
        }
        if let Some(reads) = reads {
            reads.debit(record.bytes)?;
        }
        availability.verified.remove(&record.number);
        match archive::verify_input(&self.dir, record) {
            Ok(stamp) => {
                availability.missing.remove(&record.number);
                if let Some(stamp) = stamp {
                    availability.verified.insert(record.number, stamp);
                }
                Ok(())
            }
            Err(error) => {
                availability.missing.insert(record.number, record);
                Err(error)
            }
        }
    }

    pub fn memory_bytes(&self) -> u128 {
        let availability = self.availability.lock().expect("availability cache");
        self.entries.len() as u128 * Self::INDEX_BYTES
            + availability.verified.len() as u128
                * (2 * size_of::<(u64, archive::FileStamp)>() as u128)
            + availability.missing.len() as u128 * (2 * size_of::<(u64, InputLocation)>()) as u128
            + self
                .entries
                .values()
                .map(|entry| {
                    let keys = entry.selected.as_ref().map_or(0, BTreeMap::len);
                    (keys + entry.additional_records.len()) as u128 * Self::PAYLOAD_INDEX_BYTES
                        + entry.earlier.capacity() as u128 * size_of::<RepairInput>() as u128
                        + entry
                            .earlier
                            .iter()
                            .chain(std::iter::once(&entry.current))
                            .map(|repair| {
                                (repair.payloads.as_ref().map_or(0, Vec::capacity)
                                    * size_of::<Hash>()
                                    + repair.models.as_ref().map_or(0, Vec::capacity)
                                        * size_of::<Hash>()
                                    + repair.proof.as_ref().map_or(0, Vec::capacity))
                                    as u128
                            })
                            .sum::<u128>()
                })
                .sum::<u128>()
    }

    pub fn load_bytes(&self, id: &Hash) -> Result<u128> {
        Ok(self.locations(id)?.map(InputLocation::load_bytes).sum())
    }

    pub fn check_load(&self, id: &Hash, source: &dyn capacity::Source) -> Result<()> {
        Self::admit_read(self.load_bytes(id)?, source)
    }

    fn admit_read(bytes: u128, source: &dyn capacity::Source) -> Result<()> {
        let available = source.try_memory()?;
        if available.is_some_and(|available| available >= bytes) {
            return Ok(());
        }
        let mut plan = capacity::Plan::default();
        plan.category(capacity::Category::Staging).additional_memory = bytes;
        plan.report_with_memory(source, available)?.admit()
    }

    pub fn load_body(&self, id: &Hash) -> Result<Vec<u8>> {
        self.load_body_with_reads(id, None)
    }

    pub fn load_body_with_reads(
        &self,
        id: &Hash,
        reads: Option<&archive::InspectionReads<'_>>,
    ) -> Result<Vec<u8>> {
        let record = self.record(id).ok_or(Failure::Pending)?;
        if let Some(reads) = reads {
            reads.debit(record.bytes)?;
        }
        archive::load_body(&self.dir, id, record).inspect_err(|_| self.note_missing(record))
    }

    pub fn load_body_range(
        &self,
        id: &Hash,
        range: std::ops::Range<usize>,
        source: &dyn capacity::Source,
    ) -> Result<Vec<u8>> {
        let record = self.record(id).ok_or(Failure::MissingData)?;
        require(
            range.start <= range.end && range.end as u128 <= u128::from(record.body_bytes),
            "retained transaction span",
        )
        .map_err(|_| Failure::Unverified)?;
        let bytes = range.len() as u128 + archive::BODY_STREAM_BYTES;
        Self::admit_read(bytes, source)?;
        archive::load_body_range(&self.dir, id, record, range.start as u64..range.end as u64)
            .inspect_err(|error| {
                if matches!(error, Failure::Pending) {
                    self.note_missing(record);
                }
            })
    }

    pub fn with_body_stream<T>(
        &self,
        id: &Hash,
        read: impl FnOnce(&mut dyn std::io::Read) -> Result<T>,
    ) -> Result<T> {
        let record = self.record(id).ok_or(Failure::MissingData)?;
        archive::with_body_stream(&self.dir, id, record, read).inspect_err(|error| {
            if matches!(error, Failure::Pending) {
                self.note_missing(record);
            }
        })
    }

    fn note_missing(&self, record: InputLocation) {
        let mut availability = self.availability.lock().expect("availability cache");
        availability.verified.remove(&record.number);
        availability.missing.insert(record.number, record);
    }

    pub fn verify_missing(
        &self,
        check_expected: impl Fn(InputLocation) -> Result<()>,
    ) -> Result<()> {
        self.verify_missing_except(&BTreeSet::new(), check_expected)
    }

    pub fn verify_missing_except(
        &self,
        repaired: &BTreeSet<InputLocation>,
        check_expected: impl Fn(InputLocation) -> Result<()>,
    ) -> Result<()> {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut after = 0;
        loop {
            let next = self
                .availability
                .lock()
                .expect("availability cache")
                .missing
                .range((Excluded(after), Unbounded))
                .next()
                .map(|(_, record)| *record);
            let Some(record) = next else {
                return Ok(());
            };
            after = record.number;
            if !repaired.contains(&record) {
                check_expected(record)?;
                self.verify_location(record)?;
            }
        }
    }

    pub fn has_missing(&self) -> bool {
        !self
            .availability
            .lock()
            .expect("availability cache")
            .missing
            .is_empty()
    }
}

impl InputLocation {
    pub fn load_bytes(self) -> u128 {
        u128::from(self.bytes)
            + u128::from(self.payload_count) * (2 * size_of::<(Hash, Vec<u8>)>() + 64) as u128
            + archive::RECORD_BUFFER_BYTES as u128
    }
}

// The owner-maintained race fixtures borrow fields through Index. Keep their
// copies lazy and test-only. Production and spill tests use owned, checked loads.
#[cfg(test)]
impl std::ops::Index<&Hash> for RetainedInputs {
    type Output = BlockInput;

    fn index(&self, id: &Hash) -> &Self::Output {
        self.entries[id]
            .fixture_input
            .get_or_init(|| self.load(id).expect("retained fixture input"))
    }
}
