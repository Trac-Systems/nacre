//! Versioned private check records for policy 1 (06:1077–1087,
//! 1147–1155,1191–1196, 12:178–209,375–392).
//!
//! 12 prescribes no encoding. This local record binds the choices to the
//! complete v7 mined ID and to the checked historical shape of its item
//! list: rows per comparison R, the comparison count, the first wire
//! comparison, the four stored strata and every nonempty generated band.
//! The policy-0 plan keeps its version 2 bytes under its v6 ID.
//!
//! A check holds the complete package and every endpoint first. It then
//! reads the record, or durably marks the start, draws, and durably writes
//! the record. Only then does it score. A missing, damaged or foreign record
//! never rerolls: it checks every row when local capacity allows and waits
//! otherwise. Every field has a fixed width, so the record's name, length
//! and write order are the same for every possible choice.

use nacre_codec::{Hash, HashContext, Hasher};
use nacre_exam::CatalogReadBudget;
use nacre_rules::outcome::{STORED_STRATA, SampleRate, Schedule};

use super::super::{
    Check, Failure, Result,
    archive::{Archive, PrivateMarker, PrivateRecord},
    capacity::{self, MemoryAllowance},
    require,
};
use crate::{BlockVersion, ComparisonShape, HeaderEnvelope, shape::STORED_ROWS};

/// Local record version. The policy-0 v6 plan is version 2.
pub(crate) const RECORD_VERSION: u8 = 3;
const LEGACY_VERSION: u8 = 2;
const MODE_ALL: u8 = 0;
const MODE_SAMPLE: u8 = 1;
const SEAL_TYPE: &[u8] = b"NacreLocalSampleChoices";
const LAYOUT_TYPE: &[u8] = b"NacreLocalSampleLayout";
/// Version, block, header version, R, comparisons, first comparison,
/// layout digest and mode.
pub(crate) const PREFIX_BYTES: u64 = 1 + 32 + 2 + 8 + 8 + 8 + 32 + 1;
pub(crate) const SEAL_BYTES: u64 = 32;
/// A retained full result.
pub(crate) const ALL_BYTES: u64 = PREFIX_BYTES + SEAL_BYTES;
const RECORD_CAPACITY: Failure = Failure::StagingCapacity("private sample record");

/// The mined v7 target of a private check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Target {
    id: Hash,
    bond: u128,
    item_count: u64,
    package_bytes: u64,
    version: BlockVersion,
}

impl Target {
    pub(crate) fn active(header: &HeaderEnvelope) -> Result<Self> {
        require(
            header.version() == BlockVersion::Active,
            "policy-1 sample target",
        )?;
        let fields = header.fields();
        Ok(Self {
            id: header.id(),
            bond: fields.bond,
            item_count: fields.item_count,
            package_bytes: fields.package_bytes,
            version: header.version(),
        })
    }

    pub(crate) fn safety(header: &HeaderEnvelope) -> Self {
        let fields = header.fields();
        Self {
            id: header.id(),
            bond: fields.bond,
            item_count: fields.item_count,
            package_bytes: fields.package_bytes,
            version: header.version(),
        }
    }

    pub(crate) fn id(&self) -> Hash {
        self.id
    }
}

/// One sampled range of positions, the same in every comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Stratum {
    pub(crate) first: u64,
    pub(crate) size: u64,
    pub(crate) quota: u64,
}

/// The checked historical shape a record must match exactly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SampleShape {
    items: ComparisonShape,
    rows: u64,
    first_comparison: u64,
    strata: Vec<Stratum>,
    positions: u64,
    q: u64,
    layout: Hash,
}

impl SampleShape {
    /// `schedule` is the landing anchor's frozen schedule, or `None` for the
    /// stored-only migration comparison. `q` is the priced comparison count.
    /// The four stored strata and each nonempty band (family, e) take
    /// `rate.quota(z)` distinct positions (06:1054–1062,1147–1152).
    pub(crate) fn new(
        items: ComparisonShape,
        schedule: Option<&Schedule>,
        rate: SampleRate,
        q: u64,
    ) -> Result<Self> {
        let comparisons = items.comparisons();
        require(comparisons > 0, "sample without rows")?;
        let rows = items.item_count() / comparisons;
        let (first_comparison, _) = items.locate(0)?;
        require(
            rows == schedule.map_or(STORED_ROWS, Schedule::rows),
            "sample shape rows",
        )?;
        require((1..=comparisons).contains(&q), "sample comparison count")?;
        let bands = schedule.map_or(&[][..], Schedule::bands);
        let mut strata = Vec::new();
        strata
            .try_reserve_exact(STORED_STRATA.len() + bands.len())
            .map_err(|_| Failure::Pending)?;
        let mut first = 0u64;
        let sizes = STORED_STRATA.into_iter().map(|size| (None, size)).chain(
            bands
                .iter()
                .map(|band| (Some(band.first()), band.quota().into())),
        );
        for (band_first, size) in sizes {
            // Bands are already in (id, e) order with checked prefix sums.
            require(
                band_first.is_none_or(|band| band == first),
                "sample band layout",
            )?;
            strata.push(Stratum {
                first,
                size,
                quota: rate.quota(size)?,
            });
            first = first.checked_add(size).ok_or(RECORD_CAPACITY)?;
        }
        require(first == rows, "sample band layout")?;
        let positions = strata
            .iter()
            .try_fold(0u64, |sum, stratum| sum.checked_add(stratum.quota))
            .ok_or(RECORD_CAPACITY)?;
        let layout = layout(rows, &strata);
        Ok(Self {
            items,
            rows,
            first_comparison,
            strata,
            positions,
            q,
            layout,
        })
    }

    pub(crate) fn safety(items: ComparisonShape, q: u64) -> Result<Self> {
        require(
            items.is_safety() && (1..=items.comparisons()).contains(&q),
            "safety sample shape",
        )?;
        let safety = super::sample::Strata::safety(
            items
                .safety_policy()
                .ok_or(Failure::Invalid("safety sample shape"))?,
        )?;
        let strata: Vec<_> = safety
            .strata()
            .iter()
            .map(|stratum| Stratum {
                first: stratum.first,
                size: stratum.size,
                quota: stratum.take,
            })
            .collect();
        let rows = items.rows_per_comparison();
        let (first_comparison, _) = items.locate(0)?;
        Ok(Self {
            items,
            rows,
            first_comparison,
            positions: safety.per_pair(),
            q,
            layout: layout(rows, &strata),
            strata,
        })
    }

    pub(crate) fn comparisons(&self) -> u64 {
        self.items.comparisons()
    }

    pub(crate) fn q(&self) -> u64 {
        self.q
    }

    /// Distinct sampled positions in each chosen comparison.
    pub(crate) fn positions(&self) -> u64 {
        self.positions
    }

    pub(crate) fn strata(&self) -> &[Stratum] {
        &self.strata
    }

    pub(crate) fn rows_per_comparison(&self) -> u64 {
        self.rows
    }

    /// The exact length of a sample record, from the shape alone.
    pub(crate) fn sample_bytes(&self) -> Result<u64> {
        let pair = if self.items.is_safety() { 0 } else { 16 } + 8 * u128::from(self.positions);
        u128::from(self.q)
            .checked_mul(pair)
            .and_then(|pairs| pairs.checked_add(u128::from(PREFIX_BYTES + 8 + SEAL_BYTES)))
            .and_then(|total| u64::try_from(total).ok())
            .ok_or(RECORD_CAPACITY)
    }

    // The bounded raw read plus the decoded choices. Both are below 2^66.
    fn read_memory(&self) -> Result<u128> {
        let raw = self.sample_bytes()?.max(ALL_BYTES);
        let decoded =
            u128::from(self.q) * (size_of::<PairChoice>() as u128 + 8 * u128::from(self.positions));
        Ok(u128::from(raw) + decoded)
    }

    fn bind(&self, target: &Target) -> Result<()> {
        require(
            target.item_count == self.items.item_count(),
            "sample target rows",
        )
    }

    /// Validate one draw or one reload. The same rules apply to both, so a
    /// faulty draw is never persisted.
    pub(crate) fn check(&self, choices: &Choices) -> std::result::Result<(), &'static str> {
        if choices.0.len() as u64 != self.q {
            return Err("sample comparison count");
        }
        let mut previous = None;
        for choice in &choices.0 {
            if choice.pair >= self.comparisons() {
                return Err("sample comparison index");
            }
            match previous {
                Some(last) if choice.pair == last => return Err("duplicate sample comparison"),
                Some(last) if choice.pair < last => return Err("sample comparison order"),
                _ => previous = Some(choice.pair),
            }
            self.check_positions(&choice.positions)?;
        }
        Ok(())
    }

    fn check_positions(&self, positions: &[u64]) -> std::result::Result<(), &'static str> {
        if positions.len() as u64 != self.positions {
            return Err("sample position count");
        }
        // One running count for the current stratum: the reload admits only
        // the raw record and the decoded choices. A quota
        // mismatch is reported after every structural check has passed.
        if self.items.is_safety() {
            let strata = self
                .items
                .safety_policy()
                .and_then(|policy| super::sample::Strata::safety(policy).ok())
                .ok_or("safety sample shape")?;
            if !positions.windows(2).all(|pair| pair[0] < pair[1]) {
                return Err("sample position order");
            }
            let mut rows = positions.iter().copied();
            for stratum in strata.strata() {
                for _ in 0..stratum.take {
                    if !rows
                        .next()
                        .is_some_and(|position| strata.contains(*stratum, position))
                    {
                        return Err("sample band count");
                    }
                }
            }
            return Ok(());
        }
        let mut stratum = 0;
        let mut count = 0u64;
        let mut mismatch = false;
        let mut previous = None;
        for &position in positions {
            if position >= self.rows {
                return Err("sample position");
            }
            match previous {
                Some(last) if position == last => return Err("duplicate sample position"),
                Some(last) if position < last => return Err("sample position order"),
                _ => previous = Some(position),
            }
            // The strata partition 0..R in order, so first + size ≤ R.
            while self
                .strata
                .get(stratum)
                .is_some_and(|range| position >= range.first + range.size)
            {
                mismatch |= count != self.strata[stratum].quota;
                count = 0;
                stratum += 1;
            }
            if stratum == self.strata.len() {
                return Err("sample position");
            }
            count += 1;
        }
        // The last reached stratum, then every trailing one with count zero.
        mismatch |= self
            .strata
            .get(stratum)
            .is_some_and(|range| count != range.quota)
            || self
                .strata
                .iter()
                .skip(stratum + 1)
                .any(|range| range.quota != 0);
        if mismatch {
            return Err("sample band count");
        }
        Ok(())
    }

    fn prefix(&self, target: &Target, mode: u8, capacity: u64) -> Result<Vec<u8>> {
        let mut raw = Vec::new();
        raw.try_reserve_exact(usize::try_from(capacity).map_err(|_| RECORD_CAPACITY)?)
            .map_err(|_| Failure::Pending)?;
        raw.push(RECORD_VERSION);
        raw.extend_from_slice(&target.id);
        raw.extend_from_slice(&(target.version as u16).to_le_bytes());
        raw.extend_from_slice(&self.rows.to_le_bytes());
        raw.extend_from_slice(&self.comparisons().to_le_bytes());
        raw.extend_from_slice(&self.first_comparison.to_le_bytes());
        raw.extend_from_slice(&self.layout);
        raw.push(mode);
        Ok(raw)
    }

    /// The retained result of a passing full check.
    pub(crate) fn encode_all(&self, target: &Target) -> Result<Vec<u8>> {
        self.bind(target)?;
        let mut raw = self.prefix(target, MODE_ALL, ALL_BYTES)?;
        let seal = seal(&raw);
        raw.extend_from_slice(&seal);
        Ok(raw)
    }

    pub(crate) fn encode_sample(&self, target: &Target, choices: &Choices) -> Result<Vec<u8>> {
        self.bind(target)?;
        self.check(choices).map_err(Failure::Invalid)?;
        let length = self.sample_bytes()?;
        let mut raw = self.prefix(target, MODE_SAMPLE, length)?;
        raw.extend_from_slice(&self.q.to_le_bytes());
        for choice in &choices.0 {
            if self.items.is_safety() {
                for &position in &choice.positions {
                    let index = self
                        .items
                        .index(self.first_comparison + choice.pair, position)?;
                    raw.extend_from_slice(&index.to_le_bytes());
                }
            } else {
                raw.extend_from_slice(&choice.pair.to_le_bytes());
                raw.extend_from_slice(&(choice.positions.len() as u64).to_le_bytes());
                for position in &choice.positions {
                    raw.extend_from_slice(&position.to_le_bytes());
                }
            }
        }
        let seal = seal(&raw);
        raw.extend_from_slice(&seal);
        debug_assert_eq!(raw.len() as u64, length);
        Ok(raw)
    }

    /// Decode a record found under the target's name. A reason means the
    /// record is unusable, never that the block is invalid. Only a local
    /// allocation failure is an error, and it waits.
    fn decode(
        &self,
        target: &Target,
        raw: &[u8],
    ) -> Result<std::result::Result<Choice, &'static str>> {
        Ok(match self.decode_fields(target, raw) {
            Err(Unread::Memory) => return Err(Failure::Pending),
            Err(Unread::Unusable(reason)) => Err(reason),
            Ok(choice) => Ok(choice),
        })
    }

    fn decode_fields(&self, target: &Target, raw: &[u8]) -> std::result::Result<Choice, Unread> {
        match raw.first() {
            None => return Err(Unread::Unusable("empty sample record")),
            // A policy-0 record splits flat indices by 1544. It never
            // describes a v7 item list, even at zero scale.
            Some(&LEGACY_VERSION) => return Err(Unread::Unusable("legacy sample record")),
            Some(&RECORD_VERSION) => {}
            Some(_) => return Err(Unread::Unusable("sample record version")),
        }
        let length = raw.len() as u64;
        if length < ALL_BYTES {
            return Err(Unread::Unusable("sample record length"));
        }
        let (content, sealed) = raw.split_at(raw.len() - SEAL_BYTES as usize);
        if seal(content) != *sealed {
            return Err(Unread::Unusable("sample record seal"));
        }
        let mut fields = Fields(&content[1..]);
        if fields.hash() != target.id {
            return Err(Unread::Unusable("sample record block"));
        }
        if fields.u16() != target.version as u16 {
            return Err(Unread::Unusable("sample record header version"));
        }
        if (fields.u64(), fields.u64(), fields.u64())
            != (self.rows, self.comparisons(), self.first_comparison)
        {
            return Err(Unread::Unusable("sample record shape"));
        }
        if fields.hash() != self.layout {
            return Err(Unread::Unusable("sample record layout"));
        }
        match fields.u8() {
            MODE_ALL if length == ALL_BYTES => Ok(Choice::All),
            MODE_ALL => Err(Unread::Unusable("sample record length")),
            MODE_SAMPLE => {
                if length < ALL_BYTES + 8 {
                    return Err(Unread::Unusable("sample record length"));
                }
                if fields.u64() != self.q {
                    return Err(Unread::Unusable("sample comparison count"));
                }
                if self.sample_bytes().ok() != Some(length) {
                    return Err(Unread::Unusable("sample record length"));
                }
                // The memory for these was admitted before the read.
                let mut pairs = Vec::new();
                reserve(&mut pairs, self.q)?;
                for _ in 0..self.q {
                    let mut positions = Vec::new();
                    reserve(&mut positions, self.positions)?;
                    let pair = if self.items.is_safety() {
                        let (comparison, position) = self
                            .items
                            .locate(fields.u64())
                            .map_err(|_| Unread::Unusable("sample leaf index"))?;
                        positions.push(position);
                        for _ in 1..self.positions {
                            let (other, position) = self
                                .items
                                .locate(fields.u64())
                                .map_err(|_| Unread::Unusable("sample leaf index"))?;
                            if other != comparison {
                                return Err(Unread::Unusable("sample comparison index"));
                            }
                            positions.push(position);
                        }
                        comparison - self.first_comparison
                    } else {
                        let pair = fields.u64();
                        if fields.u64() != self.positions {
                            return Err(Unread::Unusable("sample position count"));
                        }
                        for _ in 0..self.positions {
                            positions.push(fields.u64());
                        }
                        pair
                    };
                    pairs.push(PairChoice { pair, positions });
                }
                let choices = Choices(pairs);
                self.check(&choices)?;
                Ok(Choice::Sample(choices))
            }
            _ => Err(Unread::Unusable("sample record mode")),
        }
    }
}

enum Unread {
    Unusable(&'static str),
    Memory,
}

impl From<&'static str> for Unread {
    fn from(reason: &'static str) -> Self {
        Self::Unusable(reason)
    }
}

fn reserve<T>(list: &mut Vec<T>, count: u64) -> std::result::Result<(), Unread> {
    let count = usize::try_from(count).map_err(|_| Unread::Memory)?;
    list.try_reserve_exact(count).map_err(|_| Unread::Memory)
}

// Reads within a record whose exact length was already checked.
struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (head, rest) = self.0.split_at(N);
        self.0 = rest;
        head.try_into().expect("checked record length")
    }
    fn u8(&mut self) -> u8 {
        self.take::<1>()[0]
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.take())
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take())
    }
    fn hash(&mut self) -> Hash {
        self.take()
    }
}

fn layout(rows: u64, strata: &[Stratum]) -> Hash {
    let mut digest = Hasher::new(HashContext::ApiObject);
    digest.update(&[LAYOUT_TYPE.len() as u8]);
    digest.update(LAYOUT_TYPE);
    digest.update(&rows.to_le_bytes());
    digest.update(&(strata.len() as u64).to_le_bytes());
    for stratum in strata {
        digest.update(&stratum.first.to_le_bytes());
        digest.update(&stratum.size.to_le_bytes());
        digest.update(&stratum.quota.to_le_bytes());
    }
    digest.finalize()
}

/// Local integrity of the whole record. It detects damage, not authority.
pub(crate) fn seal(content: &[u8]) -> Hash {
    let mut digest = Hasher::new(HashContext::ApiObject);
    digest.update(&[SEAL_TYPE.len() as u8]);
    digest.update(SEAL_TYPE);
    digest.update(content);
    digest.finalize()
}

/// Positions chosen in one comparison, by zero-based pair index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PairChoice {
    pub(crate) pair: u64,
    pub(crate) positions: Vec<u64>,
}

/// The q chosen comparisons in increasing order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Choices(Vec<PairChoice>);

impl Choices {
    pub(crate) fn new(pairs: Vec<PairChoice>) -> Self {
        Self(pairs)
    }

    pub(crate) fn pairs(&self) -> &[PairChoice] {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Choice {
    All,
    Sample(Choices),
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Saved {
    Missing,
    Unusable(&'static str),
    Valid(Choice),
}

/// Read the fixed-size record for a caller that checks the whole panel.
pub(crate) fn saved_full(
    archive: &Archive,
    target: &Target,
    shape: &SampleShape,
    reads: &mut Option<&mut dyn CatalogReadBudget>,
) -> Result<Saved> {
    shape.bind(target)?;
    let (raw, changed) = match archive.read_private_record(target.id, ALL_BYTES, reads)? {
        PrivateRecord::Missing => return Ok(Saved::Missing),
        PrivateRecord::Oversized => return Ok(Saved::Unusable("full check record length")),
        PrivateRecord::Bytes(raw) => (raw, None::<std::io::Error>),
        #[cfg(windows)]
        PrivateRecord::Changed(raw, error) => (raw, Some(error)),
    };
    match shape.decode(target, &raw)? {
        Ok(Choice::All) => {
            if let Some(error) = changed {
                return Err(error.into());
            }
            Ok(Saved::Valid(Choice::All))
        }
        Ok(Choice::Sample(_)) => Ok(Saved::Unusable("expected full check record")),
        Err(reason) => Ok(Saved::Unusable(reason)),
    }
}

/// Read and verify the saved choice for `target` without writing.
pub(crate) fn saved(
    archive: &Archive,
    target: &Target,
    shape: &SampleShape,
    memory: MemoryAllowance,
    reads: &mut Option<&mut dyn CatalogReadBudget>,
) -> Result<Saved> {
    shape.bind(target)?;
    // Admit the bounded read and the decoded choices before any I/O.
    memory.check(shape.read_memory()?)?;
    let limit = shape.sample_bytes()?.max(ALL_BYTES);
    let marker = archive.private_marker(target.id)?;
    let (raw, changed) = match archive.read_private_record(target.id, limit, reads)? {
        PrivateRecord::Missing => {
            return Ok(match marker {
                PrivateMarker::Absent => Saved::Missing,
                // A draw may have started. Never draw again.
                PrivateMarker::Started => Saved::Unusable("interrupted sample record"),
                PrivateMarker::Corrupt => Saved::Unusable("corrupt sample marker"),
            });
        }
        PrivateRecord::Oversized => return Ok(Saved::Unusable("sample record length")),
        PrivateRecord::Bytes(raw) => (raw, None::<std::io::Error>),
        #[cfg(windows)]
        PrivateRecord::Changed(raw, error) => (raw, Some(error)),
    };
    let choice = match shape.decode(target, &raw)? {
        Ok(choice) => choice,
        Err(reason) => return Ok(Saved::Unusable(reason)),
    };
    // Windows (12 §2): a target that differs from its redo copy is damage
    // when it is unusable. A usable one waits for a verified read.
    if let Some(error) = changed {
        return Err(error.into());
    }
    // A sample is usable only with the marker that its draw wrote first.
    // A retained full result needs none.
    if matches!(choice, Choice::Sample(_)) {
        match marker {
            PrivateMarker::Started => {}
            PrivateMarker::Absent => return Ok(Saved::Unusable("missing sample marker")),
            PrivateMarker::Corrupt => return Ok(Saved::Unusable("corrupt sample marker")),
        }
    }
    Ok(Saved::Valid(choice))
}

/// Local capacity to check every row of the target. `None` is unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FullCheck {
    pub(crate) required: u128,
    pub(crate) available: Option<u128>,
}

impl FullCheck {
    // A local shortage never changes validity or shrinks the check: wait.
    pub(crate) fn admit(self) -> Result<()> {
        if self
            .available
            .is_some_and(|available| available >= self.required)
        {
            Ok(())
        } else {
            Err(Failure::Pending)
        }
    }
}

/// Inputs already held before any choice: the complete package and every
/// endpoint of the item list. Nothing fetched later depends on a choice,
/// and a download never discloses one (06:1072–1081).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HeldInputs {
    pub(crate) package_bytes: u64,
    pub(crate) endpoints: u64,
}

impl HeldInputs {
    fn cover(self, target: &Target, shape: &SampleShape) -> Result<()> {
        let endpoints = shape.comparisons().checked_add(1);
        if self.package_bytes != target.package_bytes || Some(self.endpoints) != endpoints {
            // Missing input waits.
            return Err(Failure::Pending);
        }
        Ok(())
    }
}

/// What public status may report: the mode and counts, never a position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ChoiceStatus {
    pub(crate) full: bool,
    pub(crate) comparisons: u64,
    pub(crate) positions: u64,
}

/// A durable choice. Only `choose` makes one, after every write it needs.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Persisted {
    choice: Choice,
    retain_full: bool,
}

impl Persisted {
    pub(crate) fn choice(&self) -> &Choice {
        &self.choice
    }

    /// A passing full check must be kept so the block is never sampled.
    pub(crate) fn retains_full(&self) -> bool {
        self.retain_full
    }

    pub(crate) fn status(&self, shape: &SampleShape) -> ChoiceStatus {
        match &self.choice {
            Choice::All => ChoiceStatus {
                full: true,
                comparisons: shape.comparisons(),
                positions: shape.rows,
            },
            Choice::Sample(_) => ChoiceStatus {
                full: false,
                comparisons: shape.q,
                positions: shape.positions,
            },
        }
    }

    /// Flat leaf indices in increasing order through the shape's one checked
    /// conversion from (comparison, position).
    pub(crate) fn rows<'a>(
        &'a self,
        shape: &'a SampleShape,
    ) -> Box<dyn Iterator<Item = Result<u64>> + 'a> {
        self.choice.rows(shape)
    }
}

impl Choice {
    pub(crate) fn rows<'a>(
        &'a self,
        shape: &'a SampleShape,
    ) -> Box<dyn Iterator<Item = Result<u64>> + 'a> {
        match self {
            Choice::All => Box::new((0..shape.items.item_count()).map(Ok)),
            Choice::Sample(choices) => Box::new(choices.0.iter().flat_map(move |choice| {
                choice.positions.iter().map(move |&position| {
                    let comparison = shape
                        .first_comparison
                        .checked_add(choice.pair)
                        .ok_or(Failure::Invalid("sample comparison index"))?;
                    Ok(shape.items.index(comparison, position)?)
                })
            })),
        }
    }
}

/// Decide the private check for one mined target and make it durable
/// before returning. `draw` gets fresh private randomness and returns
/// `None` when that fails. It is called at most once per mined ID, after
/// the start marker is durable.
#[allow(clippy::too_many_arguments)]
pub(crate) fn choose(
    archive: &Archive,
    target: &Target,
    shape: &SampleShape,
    mode: Check,
    held: HeldInputs,
    full: FullCheck,
    memory: MemoryAllowance,
    draw: impl FnOnce(&SampleShape) -> Option<Choices>,
) -> Result<Persisted> {
    shape.bind(target)?;
    held.cover(target, shape)?;
    let all = |retain_full| {
        full.admit().map(|()| Persisted {
            choice: Choice::All,
            retain_full,
        })
    };
    // Zero bond replays every row (06:1142–1147). An operator audit is
    // separate from the private sample and leaves it untouched.
    if target.bond == 0 || mode == Check::All {
        return all(false);
    }
    match saved(archive, target, shape, memory, &mut None)? {
        Saved::Valid(Choice::Sample(choices)) => {
            archive.sync_private_records()?;
            Ok(Persisted {
                choice: Choice::Sample(choices),
                retain_full: false,
            })
        }
        Saved::Valid(Choice::All) => all(false),
        Saved::Unusable(_) => all(true),
        Saved::Missing => {
            archive.begin_private_check(target.id)?;
            let Some(choices) = draw(shape).filter(|choices| shape.check(choices).is_ok()) else {
                return all(true);
            };
            let raw = shape.encode_sample(target, &choices)?;
            archive.publish_private_record(target.id, &raw)?;
            Ok(Persisted {
                choice: Choice::Sample(choices),
                retain_full: false,
            })
        }
    }
}

/// Keep a passing full check (12:190–192). Nothing to do for a sample.
pub(crate) fn retain_full(
    archive: &Archive,
    target: &Target,
    shape: &SampleShape,
    persisted: &Persisted,
) -> Result<()> {
    if persisted.retain_full {
        archive.publish_private_record(target.id, &shape.encode_all(target)?)?;
    }
    Ok(())
}

/// Reserve the start marker and the largest record this target can need.
pub(crate) fn plan_write(
    archive: &Archive,
    plan: &mut capacity::Plan,
    target: &Target,
    shape: &SampleShape,
) -> Result<()> {
    shape.bind(target)?;
    let bytes = if target.bond == 0 {
        0
    } else {
        shape.sample_bytes()?.max(ALL_BYTES)
    };
    archive.plan_private_write(plan, target.id, bytes)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Passed,
    Mismatch(u64),
}

/// Choose, persist, and only then score each chosen row. `score` returns
/// whether the row at a flat index differs from its endpoints. The first
/// difference ends the check for the caller to prove (06:1089–1116).
#[allow(clippy::too_many_arguments)]
pub(crate) fn check(
    archive: &Archive,
    target: &Target,
    shape: &SampleShape,
    mode: Check,
    held: HeldInputs,
    full: FullCheck,
    memory: MemoryAllowance,
    draw: impl FnOnce(&SampleShape) -> Option<Choices>,
    mut score: impl FnMut(u64) -> Result<bool>,
) -> Result<Outcome> {
    let persisted = choose(archive, target, shape, mode, held, full, memory, draw)?;
    if matches!(persisted.choice(), Choice::Sample(_)) {
        for index in super::sample::mandatory_indices(shape.items) {
            if score(index)? {
                return Ok(Outcome::Mismatch(index));
            }
        }
    }
    for index in persisted.rows(shape) {
        let index = index?;
        if score(index)? {
            return Ok(Outcome::Mismatch(index));
        }
    }
    retain_full(archive, target, shape, &persisted)?;
    Ok(Outcome::Passed)
}

#[cfg(test)]
#[path = "../tests/suite/private_persistence.rs"]
mod tests;

#[cfg(test)]
#[test]
fn safety_record_preserves_flat_choices() {
    use super::sample::{self, Rows, Strata};

    let items = ComparisonShape::safety(false, 3).unwrap();
    let shape = SampleShape::safety(items, 1).unwrap();
    let target = Target {
        id: [19; 32],
        bond: 1,
        item_count: items.item_count(),
        package_bytes: 987,
        version: BlockVersion::Prepared,
    };
    let rows = Rows::new(items).unwrap();
    let indices = sample::draw(
        rows,
        &Strata::safety(2).unwrap(),
        1,
        &mut |bound| Some(bound - 1),
        MemoryAllowance::new(Some(u128::MAX)),
    )
    .unwrap()
    .unwrap();
    let positions = indices
        .iter()
        .map(|&index| rows.locate(index).unwrap().1)
        .collect();
    let choice = Choices::new(vec![PairChoice { pair: 2, positions }]);
    let raw = shape.encode_sample(&target, &choice).unwrap();
    let first = PREFIX_BYTES as usize + 8;
    assert_eq!(
        u64::from_le_bytes(raw[first..first + 8].try_into().unwrap()),
        indices[0]
    );
    assert_eq!(
        shape.decode(&target, &raw).unwrap().unwrap(),
        Choice::Sample(choice)
    );

    let mut broken = raw;
    let duplicate = broken[first..first + 8].to_vec();
    broken[first + 8..first + 16].copy_from_slice(&duplicate);
    let content = broken.len() - SEAL_BYTES as usize;
    let digest = seal(&broken[..content]);
    broken[content..].copy_from_slice(&digest);
    assert!(shape.decode(&target, &broken).unwrap().is_err());
}
