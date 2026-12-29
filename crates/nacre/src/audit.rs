//! Private audit custody rehearsal. The caller authenticates principals and
//! supplies independent inventory review and checked checkpoint evidence.
//! The store holds references and lifecycle records, never openings or keys.
//!
//! Recovery requires a consistent snapshot of the journal and its
//! acknowledgment. Restoring only the immediately preceding acknowledgment
//! makes recovery treat the newest entry as an interrupted publication. After
//! verifying the acknowledged prefix, recovery discards that entry even if it
//! was previously acknowledged.

use std::{
    collections::{HashMap, HashSet},
    io::{self, Read, Write},
    path::Path,
};

use nacre_codec::{Decode, Encode, Hash, Reader, impl_nbe_enum, impl_nbe_struct};
use nacre_exam::{DRAW_ROWS, QUOTAS};
use nacre_text::MAX_TOKENS;
#[cfg(unix)]
use nix::unistd::Uid;
#[cfg(unix)]
use rustix::fs::{self, AtFlags, Dir, FileType, FlockOperation, Mode, OFlags};
#[cfg(unix)]
use std::{fs::File, os::unix::fs::MetadataExt};

#[cfg(windows)]
use nacre_host::{
    publish::{Entry, StorageAllowance, remove_entry, sync_directory},
    windows::{
        capacity::{DiskBudget, DiskGrowth},
        commit::{Journal, PublishError, Stage},
        files::{Directory, Name, PinnedFile, ReaderShare, Stamp},
        lease::{Lease, Mode},
    },
};

#[cfg(unix)]
type Directory = File;

#[cfg(unix)]
#[derive(Eq, PartialEq)]
struct Evidence {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

#[cfg(windows)]
type Evidence = Stamp;

const PART_BYTES: u64 = 1 << 20;
const PANEL_COUNT: usize = 8;
const LONG_COUNT: usize = 60;
const MAX_DOCUMENT_IDS: usize = 2 * MAX_TOKENS;
const LONG_PANEL: usize = PANEL_COUNT + 1;
const BASE_FAMILIES: usize = PANEL_COUNT * DRAW_ROWS + LONG_COUNT;
const PACK_FILES_PER_RUN: usize = 3;
const FINALITY: u64 = 24;
const ZERO: Hash = [0; 32];
const STAGING: &str = ".pending";
const ACK: &str = ".ack";
const ACK_STAGING: &str = ".ack.pending";
#[cfg(windows)]
const ACK_REDO: &str = ".ack-redo";
#[cfg(windows)]
const RECORD_STAGES: &str = ".record-stages";

#[derive(Debug)]
pub(crate) enum Error {
    Invalid(&'static str),
    Limit(&'static str),
    Denied,
    Busy,
    Corrupt,
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        #[cfg(windows)]
        match (error.kind(), error.raw_os_error()) {
            (_, Some(32 | 33)) | (io::ErrorKind::WouldBlock, _) => return Self::Busy,
            (io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded, _) => {
                return Self::Limit("journal bytes");
            }
            _ => {}
        }
        Self::Io(error)
    }
}

#[cfg(unix)]
impl From<rustix::io::Errno> for Error {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Io(error.into())
    }
}

impl From<nacre_codec::Error> for Error {
    fn from(_: nacre_codec::Error) -> Self {
        Self::Corrupt
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(reason) => write!(out, "invalid audit input: {reason}"),
            Self::Limit(resource) => write!(out, "audit allowance exhausted: {resource}"),
            Self::Denied => out.write_str("audit access denied"),
            Self::Busy => out.write_str("audit store already locked"),
            Self::Corrupt => out.write_str("audit journal is incomplete or corrupt"),
            Self::Io(error) => error.fmt(out),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Authority {
    pub(crate) custodian: Hash,
    pub(crate) reviewer: Hash,
}
impl_nbe_struct!(Authority {
    custodian: Hash,
    reviewer: Hash
});

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    /// Numbered entries and the acknowledgment, including its staged replacement.
    pub(crate) journal_bytes: u64,
    /// Numbered entries in the acknowledged history.
    pub(crate) records: u64,
    pub(crate) indexed_families: usize,
}

/// Cumulative I/O and record/member visits. Buffer is the maximum temporary
/// journal buffer for this caller. The index has a separate retained allowance.
#[derive(Clone, Copy)]
pub(crate) struct Meter {
    pub(crate) read: u64,
    pub(crate) write: u64,
    pub(crate) visits: u64,
    pub(crate) buffer: u64,
}

fn charge(available: &mut u64, demand: u64, name: &'static str) -> Result<()> {
    *available = available.checked_sub(demand).ok_or(Error::Limit(name))?;
    Ok(())
}

impl Meter {
    fn visit(&mut self) -> Result<()> {
        self.visit_many(1)
    }

    fn visit_many(&mut self, count: u64) -> Result<()> {
        charge(&mut self.visits, count, "visits")
    }

    fn check_buffer(&self, len: u64) -> Result<()> {
        if len > self.buffer {
            return Err(Error::Limit("buffer"));
        }
        Ok(())
    }

    fn buffer(&self, len: u64) -> Result<Vec<u8>> {
        self.check_buffer(len)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(usize::try_from(len).map_err(|_| Error::Limit("buffer"))?)
            .map_err(|_| Error::Limit("buffer allocation"))?;
        Ok(bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SealedFile {
    pub(crate) digest: Hash,
    pub(crate) bytes: u64,
    pub(crate) parts: u64,
}
impl_nbe_struct!(SealedFile {
    digest: Hash,
    bytes: u64,
    parts: u64
});

impl SealedFile {
    fn check(self) -> Result<()> {
        if self.bytes == 0 || self.parts != self.bytes.div_ceil(PART_BYTES) || self.digest == ZERO {
            return Err(Error::Invalid("sealed inventory descriptor"));
        }
        Ok(())
    }

    fn demand(self, limits: FileLimits) -> Result<u64> {
        self.check()?;
        if self.bytes > limits.bytes || self.parts > limits.parts {
            return Err(Error::Limit("sealed inventory storage"));
        }
        self.bytes.checked_add(1).ok_or(Error::Limit("read"))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FileLimits {
    pub(crate) bytes: u64,
    pub(crate) parts: u64,
}

pub(crate) fn sealed_inventory_hasher() -> blake3::Hasher {
    blake3::Hasher::new_derive_key("nacre private audit encrypted inventory v1")
}

/// The custodian supplies an already opened, authorized file. Check the
/// declared length, part count, owner digest and EOF before accepting it.
pub(crate) fn verify_file(
    file: SealedFile,
    input: &mut dyn Read,
    limits: FileLimits,
    meter: &mut Meter,
) -> Result<()> {
    let demand = file.demand(limits)?;
    if demand > meter.read {
        return Err(Error::Limit("read"));
    }
    let mut hash = sealed_inventory_hasher();
    let mut block = [0; 8192];
    let mut remaining = file.bytes;
    while remaining > 0 {
        let count = remaining.min(block.len() as u64) as usize;
        let got = input.read(&mut block[..count])?;
        if got == 0 {
            charge(&mut meter.read, 1, "read")?;
            return Err(Error::Invalid("short sealed inventory"));
        }
        charge(&mut meter.read, got as u64, "read")?;
        remaining -= got as u64;
        hash.update(&block[..got]);
    }
    charge(&mut meter.read, 1, "read")?;
    if input.read(&mut block[..1])? != 0 {
        return Err(Error::Invalid("extra sealed inventory bytes"));
    }
    if hash.finalize().as_bytes() != &file.digest {
        return Err(Error::Invalid("sealed inventory digest"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Pack {
    Midpoint,
    Final,
}
impl_nbe_enum!(Pack { 0 => Midpoint, 1 => Final });

impl Pack {
    fn index(self) -> usize {
        match self {
            Self::Midpoint => 0,
            Self::Final => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Checkpoint {
    Genesis,
    Midpoint,
    Final,
}
impl_nbe_enum!(Checkpoint { 0 => Genesis, 1 => Midpoint, 2 => Final });

impl Checkpoint {
    fn index(self) -> usize {
        match self {
            Self::Genesis => 0,
            Self::Midpoint => 1,
            Self::Final => 2,
        }
    }

    fn height(self) -> u64 {
        match self {
            Self::Genesis => 0,
            Self::Midpoint => 1008,
            Self::Final => 2016,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PlanInputs {
    pub(crate) run: Hash,
    pub(crate) inventory: SealedFile,
    pub(crate) midpoint: SealedFile,
    pub(crate) final_pack: SealedFile,
    pub(crate) final_long: SealedFile,
    pub(crate) inventory_revision: Hash,
    pub(crate) split_review: Hash,
    pub(crate) scoring_version: Hash,
    pub(crate) draw_procedure: Hash,
    pub(crate) randomness: Hash,
    pub(crate) budget: Hash,
    pub(crate) analysis: Hash,
    pub(crate) endpoint_plan: Hash,
}

impl_nbe_struct!(PlanInputs {
    run: Hash,
    inventory: SealedFile,
    midpoint: SealedFile,
    final_pack: SealedFile,
    final_long: SealedFile,
    inventory_revision: Hash,
    split_review: Hash,
    scoring_version: Hash,
    draw_procedure: Hash,
    randomness: Hash,
    budget: Hash,
    analysis: Hash,
    endpoint_plan: Hash,
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Plan<'a> {
    pub(crate) inputs: PlanInputs,
    /// One pack assignment per additional complete quota panel, in panel order.
    pub(crate) extra_panels: &'a [Pack],
}

impl Plan<'_> {
    pub(crate) fn digest(self) -> Hash {
        let mut hash = blake3::Hasher::new_derive_key("nacre private audit plan v1");
        hash.update(&self.inputs.encode_to_vec());
        hash.update(&self.panel_header());
        for &pack in self.extra_panels {
            hash.update(&[pack.index() as u8]);
        }
        *hash.finalize().as_bytes()
    }

    fn panel_header(self) -> Vec<u8> {
        match self.extra_panels.len() {
            0 => vec![0],
            1 => vec![1],
            count => {
                let mut header = vec![2];
                (count as u64).encode(&mut header);
                header
            }
        }
    }

    fn encoded_len(self) -> Result<usize> {
        PlanInputs::MIN_ENCODED_LEN
            .checked_add(if self.extra_panels.len() < 2 { 1 } else { 9 })
            .and_then(|len| len.checked_add(self.extra_panels.len()))
            .ok_or(Error::Limit("journal bytes"))
    }

    fn encode(self, out: &mut Vec<u8>) {
        self.inputs.encode(out);
        out.extend_from_slice(&self.panel_header());
        for pack in self.extra_panels {
            pack.encode(out);
        }
    }
}

impl PlanInputs {
    fn files(self) -> [SealedFile; 4] {
        let [midpoint, final_pack, final_long] = self.pack_files();
        [self.inventory, midpoint, final_pack, final_long]
    }

    fn pack_files(self) -> [SealedFile; PACK_FILES_PER_RUN] {
        [self.midpoint, self.final_pack, self.final_long]
    }

    fn opening(self, pack: Pack) -> PackOpening {
        match pack {
            Pack::Midpoint => PackOpening {
                primary: self.midpoint,
                long: None,
            },
            Pack::Final => PackOpening {
                primary: self.final_pack,
                long: Some(self.final_long),
            },
        }
    }

    fn check(self) -> Result<()> {
        if [
            self.run,
            self.inventory_revision,
            self.split_review,
            self.scoring_version,
            self.draw_procedure,
            self.randomness,
            self.budget,
            self.analysis,
            self.endpoint_plan,
        ]
        .contains(&ZERO)
        {
            return Err(Error::Invalid("missing plan reference"));
        }
        let files = self.files();
        for (index, file) in files.into_iter().enumerate() {
            file.check()?;
            if files[..index]
                .iter()
                .any(|other| other.digest == file.digest)
            {
                return Err(Error::Invalid("audit files must be distinct"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PackOpening {
    pub(crate) primary: SealedFile,
    pub(crate) long: Option<SealedFile>,
}

pub(crate) fn randomness_commitment(run: Hash, opening: &[u8; 32]) -> Hash {
    let mut hash = blake3::Hasher::new_derive_key("nacre private audit randomness v1");
    hash.update(&run);
    hash.update(opening);
    *hash.finalize().as_bytes()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PriorExposure {
    NoKnownExposure,
    Uncertain,
    Known,
}
impl_nbe_enum!(PriorExposure { 0 => NoKnownExposure, 1 => Uncertain, 2 => Known });

/// Authenticated handoff from the independent reviewer in the custodian domain.
/// The revision includes all seven review rosters and their explicit empty sets.
/// Exclusions contain the canonical components outside the fresh audit set,
/// including retained, retired, control, training and excluded materials.
pub(crate) struct Review<'a> {
    pub(crate) reviewer: Hash,
    pub(crate) expected_plan: Hash,
    pub(crate) inventory_revision: Hash,
    pub(crate) access_evidence: Hash,
    pub(crate) roster: Hash,
    pub(crate) participants: &'a [Hash],
    pub(crate) blocked_components: &'a [Hash],
    pub(crate) prior_exposure: PriorExposure,
}

impl Review<'_> {
    pub(crate) fn reference(&self, meter: &mut Meter) -> Result<Hash> {
        self.reference_for(None, meter).map(|(hash, _)| hash)
    }

    fn reference_for(
        &self,
        authority: Option<Authority>,
        meter: &mut Meter,
    ) -> Result<(Hash, bool)> {
        if [
            self.reviewer,
            self.inventory_revision,
            self.access_evidence,
            self.roster,
        ]
        .contains(&ZERO)
        {
            return Err(Error::Invalid("missing independent split evidence"));
        }

        let mut hash = blake3::Hasher::new_derive_key("nacre private audit split review v1");
        for reference in [
            self.reviewer,
            self.inventory_revision,
            self.access_evidence,
            self.roster,
        ] {
            hash.update(&reference);
        }
        hash.update(&self.prior_exposure.encode_to_vec());
        let mut overlap = false;
        for (is_participants, list) in [(true, self.participants), (false, self.blocked_components)]
        {
            let count = u64::try_from(list.len()).map_err(|_| Error::Limit("review roster"))?;
            hash.update(&count.to_le_bytes());
            let mut previous = ZERO;
            for &id in list {
                meter.visit()?;
                if id <= previous {
                    return Err(Error::Invalid("noncanonical split review roster"));
                }
                if is_participants {
                    overlap |= authority.is_some_and(|a| id == a.custodian || id == a.reviewer);
                }
                hash.update(&id);
                previous = id;
            }
        }
        Ok((*hash.finalize().as_bytes(), overlap))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Family {
    pub(crate) component: Hash,
    /// Base panels are 0..8, the first extra is 8, and 9 is the long set.
    /// Additional extras use 10 and up.
    pub(crate) panel: usize,
    /// 05 quota kind, or 0 for the separate long set.
    pub(crate) kind: u8,
    /// Checked document length for the separate long set, zero in quota panels.
    pub(crate) ids: u32,
}

pub(crate) fn roster_hasher() -> blake3::Hasher {
    blake3::Hasher::new_derive_key("nacre private audit family roster v1")
}

impl Family {
    fn extra_index(self) -> usize {
        self.panel - PANEL_COUNT - usize::from(self.panel > LONG_PANEL)
    }

    fn pack(self, extra_panels: &[Pack]) -> Pack {
        match self.panel {
            0..=3 => Pack::Midpoint,
            4..=7 | LONG_PANEL => Pack::Final,
            _ => extra_panels[self.extra_index()],
        }
    }

    fn width(extended: bool) -> usize {
        32 + if extended { 8 } else { 1 } + 1 + 4
    }

    fn decode(bytes: &[u8], extended: bool) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        Ok(Self {
            component: Hash::decode(&mut reader)?,
            panel: if extended {
                usize::try_from(u64::decode(&mut reader)?).map_err(|_| Error::Corrupt)?
            } else {
                usize::from(u8::decode(&mut reader)?)
            },
            kind: u8::decode(&mut reader)?,
            ids: u32::decode(&mut reader)?,
        })
    }

    fn panel_bytes(self, extended: bool) -> ([u8; 8], usize) {
        let width = if extended { 8 } else { 1 };
        ((self.panel as u64).to_le_bytes(), width)
    }

    fn encode(self, extended: bool, out: &mut Vec<u8>) {
        let (panel, width) = self.panel_bytes(extended);
        self.component.encode(out);
        out.extend_from_slice(&panel[..width]);
        self.kind.encode(out);
        self.ids.encode(out);
    }

    pub(crate) fn update_roster(self, extended: bool, hash: &mut blake3::Hasher) {
        let (panel, width) = self.panel_bytes(extended);
        hash.update(&self.component);
        hash.update(&panel[..width]);
        hash.update(&[self.kind]);
        hash.update(&self.ids.to_le_bytes());
    }
}

pub(crate) fn check_family_count(packs: usize, total: usize, extras: usize) -> Result<()> {
    let expected = extras
        .checked_mul(DRAW_ROWS)
        .and_then(|extra| BASE_FAMILIES.checked_add(extra))
        .ok_or(Error::Limit("audit families"))?;
    if packs != 2 || total != expected {
        return Err(Error::Invalid("audit pack or family count"));
    }
    Ok(())
}

fn install_visits(families: usize, passes: u64) -> Result<u64> {
    (families as u64)
        .checked_mul(passes)
        .and_then(|visits| visits.checked_add(PACK_FILES_PER_RUN as u64 + 1))
        .ok_or(Error::Limit("visits"))
}

fn verify_families<T>(
    extras: usize,
    families: impl Iterator<Item = T>,
    read_family: impl Fn(T, &mut Meter) -> Result<Family>,
    index: &HashMap<Hash, (Hash, Pack)>,
    blocked: &[Hash],
    resident_buffer: u64,
    meter: &mut Meter,
) -> Result<Hash> {
    let mut quotas = [QUOTAS; PANEL_COUNT + 1];
    if extras == 0 {
        quotas[PANEL_COUNT] = [0; QUOTAS.len()];
    }
    // The base and first extra quotas fit the original fixed scratch space.
    let additional = extras.saturating_sub(1);
    let quota_bytes = additional
        .checked_mul(size_of_val(&QUOTAS))
        .and_then(|bytes| resident_buffer.checked_add(bytes as u64))
        .ok_or(Error::Limit("buffer"))?;
    meter.check_buffer(quota_bytes)?;
    let mut more_quotas = Vec::new();
    more_quotas
        .try_reserve_exact(additional)
        .map_err(|_| Error::Limit("panel quota allocation"))?;
    meter.visit_many(additional as u64)?;
    more_quotas.resize(additional, QUOTAS);

    let mut long = LONG_COUNT as u32;
    let mut previous = ZERO;
    let mut blocked = blocked.iter().peekable();
    let mut roster = roster_hasher();
    for family in families {
        let family = read_family(family, meter)?;
        meter.visit()?;
        while blocked.peek().is_some_and(|id| **id < family.component) {
            meter.visit()?;
            blocked.next();
        }
        if family.component <= previous
            || blocked.peek() == Some(&&family.component)
            || index.contains_key(&family.component)
        {
            return Err(Error::Invalid("overlapping or unavailable audit component"));
        }
        let left = match (family.panel, family.kind, family.ids as usize) {
            (LONG_PANEL, 0, MAX_TOKENS..=MAX_DOCUMENT_IDS) => &mut long,
            (panel, kind, 0) => {
                let panel = if panel < LONG_PANEL {
                    quotas.get_mut(panel)
                } else if panel > LONG_PANEL {
                    more_quotas.get_mut(panel - LONG_PANEL - 1)
                } else {
                    None
                };
                panel
                    .and_then(|panel| panel.get_mut(kind as usize))
                    .ok_or(Error::Invalid("audit panel or kind"))?
            }
            _ => return Err(Error::Invalid("audit long document length or kind")),
        };
        *left = left
            .checked_sub(1)
            .ok_or(Error::Invalid("excess audit quota"))?;
        family.update_roster(extras >= 2, &mut roster);
        previous = family.component;
    }
    // The caller checked the total, so any quota deficit would also require a surplus.
    Ok(*roster.finalize().as_bytes())
}

pub(crate) struct Freeze<'a> {
    pub(crate) plan: Plan<'a>,
    pub(crate) review: Option<&'a Review<'a>>,
    pub(crate) packs: usize,
    pub(crate) families: &'a [Family],
    /// Inventory metadata, midpoint, final, and final long set, in that order.
    pub(crate) encrypted_files: [&'a mut dyn Read; 4],
    pub(crate) inventory_limits: FileLimits,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Endpoint {
    pub(crate) chain_model: Hash,
    /// Reference to the independently frozen, ordered model hashes of all
    /// predeclared control arms at this cut.
    pub(crate) controls: Hash,
}
impl_nbe_struct!(Endpoint {
    chain_model: Hash,
    controls: Hash
});

#[derive(Clone, Copy)]
pub(crate) struct CheckedPin {
    /// From the authenticated checked-history adapter. The tip must descend
    /// from this checkpoint on that history. A network claim is insufficient.
    pub(crate) height: u64,
    pub(crate) checked_tip: u64,
    pub(crate) endpoint: Endpoint,
    pub(crate) evidence: Hash,
}

impl CheckedPin {
    fn check(self, checkpoint: Checkpoint) -> Result<()> {
        let height = checkpoint.height();
        if self.height != height
            || self.evidence == ZERO
            || self.endpoint.chain_model == ZERO
            || self.endpoint.controls == ZERO
        {
            return Err(Error::Invalid("checked endpoint evidence"));
        }
        if height == 0 {
            if self.checked_tip != 0 {
                return Err(Error::Invalid("genesis endpoint age"));
            }
        } else if self
            .checked_tip
            .checked_sub(height)
            .is_none_or(|age| age < FINALITY)
        {
            return Err(Error::Invalid("endpoint descendants"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FamilyStatus {
    pub(crate) reserved: bool,
    pub(crate) used: bool,
    pub(crate) exposed: bool,
    pub(crate) retired: bool,
}

#[derive(Clone, Copy, Default)]
enum Phase {
    #[default]
    Reserved,
    Opened,
    InUse,
    Sealed(Hash),
    Aborted {
        exposed: bool,
        used: bool,
    },
}

impl Phase {
    fn status(self) -> FamilyStatus {
        FamilyStatus {
            reserved: matches!(self, Self::Reserved),
            used: matches!(
                self,
                Self::InUse | Self::Sealed(_) | Self::Aborted { used: true, .. }
            ),
            exposed: matches!(
                self,
                Self::Opened | Self::InUse | Self::Sealed(_) | Self::Aborted { exposed: true, .. }
            ),
            retired: matches!(self, Self::Sealed(_) | Self::Aborted { .. }),
        }
    }
}

#[derive(Clone, Copy)]
struct Run {
    inputs: PlanInputs,
    plan_digest: Hash,
    exposure: PriorExposure,
    released: bool,
    endpoints: [Option<LockedEndpoint>; 3],
    phases: [Phase; 2],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LockedEndpoint {
    endpoint: Endpoint,
    evidence: Hash,
    confirmed_tip: u64,
}
impl_nbe_struct!(LockedEndpoint {
    endpoint: Endpoint,
    evidence: Hash,
    confirmed_tip: u64
});

#[derive(Clone, Copy)]
enum Change {
    Pin {
        checkpoint: Checkpoint,
        locked: LockedEndpoint,
    },
    Release,
    Open(Pack),
    Seal {
        pack: Pack,
        result: Hash,
    },
    Abort(Pack),
    Use(Pack),
}
impl_nbe_enum!(Change {
    0 => Pin { checkpoint: Checkpoint, locked: LockedEndpoint },
    1 => Release,
    2 => Open(pack: Pack),
    3 => Seal { pack: Pack, result: Hash },
    4 => Abort(pack: Pack),
    5 => Use(pack: Pack),
});

impl Change {
    fn encoded_len(self) -> usize {
        let payload = match self {
            Self::Pin { .. } => Checkpoint::MIN_ENCODED_LEN + LockedEndpoint::MIN_ENCODED_LEN,
            Self::Release => 0,
            Self::Open(_) | Self::Abort(_) | Self::Use(_) => Pack::MIN_ENCODED_LEN,
            Self::Seal { .. } => Pack::MIN_ENCODED_LEN + ZERO.len(),
        };
        u8::MIN_ENCODED_LEN + payload
    }
}

impl Run {
    fn confirm_opening(&self, opening: &[u8; 32]) -> Result<()> {
        if randomness_commitment(self.inputs.run, opening) != self.inputs.randomness {
            return Err(Error::Invalid("audit randomness opening"));
        }
        Ok(())
    }

    fn endpoints(&self, pack: Pack) -> Result<impl Iterator<Item = Endpoint> + '_> {
        let endpoints = &self.endpoints[..pack.index() + 2];
        if endpoints.iter().any(Option::is_none) {
            return Err(Error::Invalid("missing independently locked endpoint"));
        }
        Ok(endpoints.iter().flatten().map(|locked| locked.endpoint))
    }

    /// Check the transition on a copy before making it durable.
    fn apply(mut self, change: Change) -> Result<Self> {
        match change {
            Change::Pin { checkpoint, locked } => {
                let index = checkpoint.index();
                CheckedPin {
                    height: checkpoint.height(),
                    checked_tip: locked.confirmed_tip,
                    endpoint: locked.endpoint,
                    evidence: locked.evidence,
                }
                .check(checkpoint)?;
                if self.endpoints[index].is_some()
                    || (index == 0 && self.released)
                    || (index > 0 && (!self.released || self.endpoints[index - 1].is_none()))
                {
                    return Err(Error::Invalid("endpoint lock order or replacement"));
                }
                self.endpoints[index] = Some(locked);
            }
            Change::Release if !self.released && self.endpoints[0].is_some() => {
                self.released = true
            }
            Change::Open(pack)
                if self.released
                    && matches!(self.phases[pack.index()], Phase::Reserved)
                    && (pack == Pack::Midpoint || self.phases[0].status().retired) =>
            {
                let _ = self.endpoints(pack)?;
                self.phases[pack.index()] = Phase::Opened;
            }
            Change::Use(pack) if matches!(self.phases[pack.index()], Phase::Opened) => {
                self.phases[pack.index()] = Phase::InUse;
            }
            Change::Seal { pack, result }
                if result != ZERO && matches!(self.phases[pack.index()], Phase::InUse) =>
            {
                self.phases[pack.index()] = Phase::Sealed(result);
            }
            Change::Abort(pack)
                if self.released
                    && !self.phases[pack.index()].status().retired
                    && (pack == Pack::Midpoint || self.phases[0].status().retired) =>
            {
                let phase = &mut self.phases[pack.index()];
                let status = phase.status();
                *phase = Phase::Aborted {
                    exposed: status.exposed,
                    used: status.used,
                };
            }
            _ => return Err(Error::Invalid("audit release or pack transition")),
        }
        Ok(self)
    }
}

#[derive(Clone, Copy)]
struct Header {
    format: u16,
    previous: Hash,
    authority: Authority,
    run: Hash,
    freeze: bool,
}
impl_nbe_struct!(Header {
    format: u16,
    previous: Hash,
    authority: Authority,
    run: Hash,
    freeze: bool
});

#[derive(Clone, Copy)]
struct Acknowledged {
    format: u16,
    authority: Authority,
    position: u64,
    tail: Hash,
}
impl_nbe_struct!(Acknowledged {
    format: u16,
    authority: Authority,
    position: u64,
    tail: Hash
});

const ACK_BYTES: u64 = (Acknowledged::MIN_ENCODED_LEN + ZERO.len()) as u64;

impl Acknowledged {
    fn read(dir: &Directory, authority: Authority, meter: &mut Meter) -> Result<Self> {
        meter.visit()?;
        let (file, len) = private_file(dir, ACK)?;
        if len != ACK_BYTES {
            return Err(Error::Corrupt);
        }
        let mut bytes = meter.buffer(len)?;
        charge(&mut meter.read, len, "read")?;
        bytes.resize(len as usize, 0);
        read_private(dir, ACK, file, &mut bytes)?;
        let (payload, checksum) = bytes.split_at(Acknowledged::MIN_ENCODED_LEN);
        if checksum != digest("nacre private audit acknowledgment v1", payload) {
            return Err(Error::Corrupt);
        }
        let ack = Self::decode_exact(payload)?;
        if ack.format != 1 || ack.authority != authority {
            return Err(Error::Corrupt);
        }
        Ok(ack)
    }

    fn write(self, dir: &Directory, mut bytes: Vec<u8>, available: &mut u64) -> Result<()> {
        bytes.clear();
        self.encode(&mut bytes);
        digest("nacre private audit acknowledgment v1", &bytes).encode(&mut bytes);
        #[cfg(unix)]
        publish_entry(dir, ACK_STAGING, ACK, &bytes, available)?;
        #[cfg(windows)]
        {
            let budget = DiskBudget::new(dir.handle().try_clone_to_owned()?)?;
            let unit = budget.measure()?.allocation_unit.get();
            let reservation = budget
                .try_reserve_growth(&[
                    DiskGrowth {
                        physical_bytes: unit,
                        stream_bytes: 0,
                    },
                    DiskGrowth {
                        physical_bytes: ACK_BYTES,
                        stream_bytes: ACK_BYTES,
                    },
                ])?
                .ok_or(Error::Limit("journal bytes"))?;
            let stage = dir.create_file(&Name::text(ACK_STAGING)?)?;
            match stage.io().write_all_at(0, &bytes) {
                Ok(()) => *available -= ACK_BYTES,
                Err(error) => {
                    *available -= error.transferred as u64;
                    return Err(error.error.into());
                }
            }
            stage.io().flush()?;
            let staged_id = stage.identity();
            drop(stage);
            drop(reservation);

            let mut journal = acknowledgment_journal(dir)?;
            journal
                .commit(bytes.as_slice(), ACK_BYTES, false, |_| Ok(()), &mut |_| {
                    Ok(())
                })
                .map_err(journal_error)?;
            remove_entry(Entry::open(dir, ACK_STAGING.as_ref(), staged_id)?)?;
        }

        Ok(())
    }
}

fn digest(domain: &str, bytes: &[u8]) -> Hash {
    let mut hash = blake3::Hasher::new_derive_key(domain);
    hash.update(bytes);
    *hash.finalize().as_bytes()
}

fn record_digest(bytes: &[u8]) -> Hash {
    digest("nacre private audit journal v1", bytes)
}

fn record_name(index: u64) -> String {
    format!("{index:016x}")
}

pub(crate) fn journal_end(written: u64, next: u64, limit: u64) -> Result<u64> {
    written
        .checked_add(next)
        .filter(|end| *end <= limit)
        .ok_or(Error::Limit("journal bytes"))
}

pub(crate) fn record_size(payload: usize) -> Result<u64> {
    (Header::MIN_ENCODED_LEN + ZERO.len())
        .checked_add(payload)
        .and_then(|len| u64::try_from(len).ok())
        .ok_or(Error::Limit("journal bytes"))
}

#[cfg(unix)]
fn private_file(dir: &Directory, name: &str) -> Result<(File, u64)> {
    let fd = fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let stat = fs::fstat(&fd)?;
    if stat.st_uid != Uid::effective().as_raw()
        || stat.st_mode & 0o7777 != 0o600
        || stat.st_nlink != 1
        || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
    {
        return Err(Error::Denied);
    }
    Ok((
        File::from(fd),
        u64::try_from(stat.st_size).map_err(|_| Error::Corrupt)?,
    ))
}

#[cfg(unix)]
fn read_private(_: &Directory, _: &str, mut file: File, bytes: &mut [u8]) -> Result<()> {
    file.read_exact(bytes)?;
    Ok(())
}

#[cfg(unix)]
fn publish_entry(
    dir: &Directory,
    name: &str,
    target: &str,
    bytes: &[u8],
    available: &mut u64,
) -> Result<()> {
    let file = fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    let mut file = File::from(file);
    fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
    write_metered(&mut file, bytes, available)?;
    file.sync_all()?;
    fs::renameat(dir, name, dir, target)?;
    dir.sync_all()?;
    Ok(())
}

#[cfg(any(unix, test))]
fn write_metered(mut file: impl Write, mut bytes: &[u8], available: &mut u64) -> Result<()> {
    debug_assert!(bytes.len() as u64 <= *available, "write preflight");
    while !bytes.is_empty() {
        let written = file.write(bytes)?;
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero).into());
        }
        *available -= written as u64;
        bytes = &bytes[written..];
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn charges_only_bytes_written_after_a_short_write() {
    let bytes = b"data";
    for capacity in [bytes.len() - 1, bytes.len(), bytes.len() + 1] {
        let mut destination = vec![0; capacity];
        let mut available = bytes.len() as u64;
        let result = write_metered(destination.as_mut_slice(), bytes, &mut available);
        let written = capacity.min(bytes.len());
        assert_eq!(&destination[..written], &bytes[..written]);
        assert_eq!(available, (bytes.len() - written) as u64);
        if capacity < bytes.len() {
            assert!(
                matches!(result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::WriteZero)
            );
        } else {
            result.unwrap();
        }
    }
}

pub(crate) struct Store {
    dir: Directory,
    #[cfg(windows)]
    _lease: Lease,
    #[cfg(windows)]
    disk: DiskBudget,
    ack_evidence: Option<Evidence>,
    tail_evidence: Option<Evidence>,
    authority: Authority,
    limits: Limits,
    records: u64,
    bytes: u64,
    tail: Hash,
    usable: bool,
    discarded_tail: bool,
    runs: HashMap<Hash, Run>,
    families: HashMap<Hash, (Hash, Pack)>,
    sealed: HashSet<Hash>,
}

impl Store {
    /// Hold the private directory's exclusive lock across checking and
    /// publication. Replay once here, then look up only the indexed run/family.
    pub(crate) fn open(
        root: &Path,
        authority: Authority,
        limits: Limits,
        meter: &mut Meter,
    ) -> Result<Self> {
        if authority.custodian == authority.reviewer
            || [authority.custodian, authority.reviewer].contains(&ZERO)
        {
            return Err(Error::Invalid("missing independent reviewer"));
        }
        #[cfg(unix)]
        let dir = {
            let dir = File::from(fs::open(
                root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            let stat = fs::fstat(&dir)?;
            if stat.st_uid != Uid::effective().as_raw() || stat.st_mode & 0o7777 != 0o700 {
                return Err(Error::Denied);
            }
            match fs::flock(&dir, FlockOperation::NonBlockingLockExclusive) {
                Err(rustix::io::Errno::WOULDBLOCK) => return Err(Error::Busy),
                result => result?,
            }
            dir
        };
        #[cfg(windows)]
        let (dir, lease, disk) = {
            let dir = Directory::open_private(root).map_err(|error| {
                if error.kind() == io::ErrorKind::PermissionDenied {
                    Error::Denied
                } else {
                    error.into()
                }
            })?;
            let disk = DiskBudget::new(dir.handle().try_clone_to_owned()?)?;
            let lease = Lease::try_acquire_budgeted(
                &dir,
                &Name::text(".audit-lease")?,
                Mode::Exclusive,
                &disk,
            )?
            .ok_or(Error::Busy)?;
            (dir, lease, disk)
        };
        let mut store = Self {
            dir,
            #[cfg(windows)]
            _lease: lease,
            #[cfg(windows)]
            disk,
            ack_evidence: None,
            tail_evidence: None,
            authority,
            limits,
            records: 0,
            bytes: 0,
            tail: ZERO,
            usable: true,
            discarded_tail: false,
            runs: HashMap::new(),
            families: HashMap::new(),
            sealed: HashSet::new(),
        };
        let mut count = 0u64;
        let mut highest = 0u64;
        let mut pending = false;
        let mut has_ack = false;
        let mut ack_pending = false;
        let mut visit = |name: &str| {
            meter.visit()?;
            match name {
                "." | ".." => {}
                STAGING => pending = true,
                ACK => has_ack = true,
                ACK_STAGING => ack_pending = true,
                _ => {
                    let index = u64::from_str_radix(name, 16).map_err(|_| Error::Corrupt)?;
                    if index == 0 || record_name(index) != name {
                        return Err(Error::Corrupt);
                    }
                    count = count
                        .checked_add(1)
                        .ok_or(Error::Limit("journal records"))?;
                    highest = highest.max(index);
                }
            }
            Ok(())
        };
        #[cfg(unix)]
        for entry in Dir::read_from(&store.dir)? {
            let entry = entry?;
            visit(entry.file_name().to_str().map_err(|_| Error::Corrupt)?)?;
        }
        #[cfg(windows)]
        {
            // Account for the directory entries which the Windows iterator suppresses.
            visit(".")?;
            visit("..")?;
            let mut failure = None;
            let entries = store.dir.entries(|entry| {
                let name = entry.name.to_str().ok_or(io::ErrorKind::InvalidData)?;
                if entry.reparse {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if !matches!(
                    name,
                    ".audit-lease" | ".publish-lease" | ACK_REDO | RECORD_STAGES
                ) {
                    visit(name).map_err(|error| {
                        failure = Some(error);
                        io::ErrorKind::InvalidData
                    })?;
                }
                Ok(())
            });
            if let Some(error) = failure {
                return Err(error);
            }
            entries.map_err(|error| {
                if error.kind() == io::ErrorKind::InvalidData {
                    Error::Corrupt
                } else {
                    error.into()
                }
            })?;

            // The first numbered record is never staged until an initial
            // acknowledgment exists. Atomic replacement never leaves it absent.
            if !has_ack && (count != 0 || pending) {
                return Err(Error::Corrupt);
            }
            if store.dir.probe(&Name::text(ACK_REDO)?)?.is_some() {
                drop(acknowledgment_journal(&store.dir)?);
                has_ack = entry_evidence(&store.dir, ACK)?.is_some();
            }
        }
        store.ack_evidence = entry_evidence(&store.dir, ACK)?;

        journal_end(0, ACK_BYTES, limits.journal_bytes)?;
        if !has_ack {
            if count != 0 || pending {
                return Err(Error::Corrupt);
            }
            // Only initial creation can leave a staged acknowledgment in an empty store.
            let bytes = meter.buffer(ACK_BYTES)?;
            if ACK_BYTES > meter.write {
                return Err(Error::Limit("write"));
            }
            if ack_pending {
                remove(&store.dir, ACK_STAGING)?;
                store.discarded_tail = true;
            }
            store
                .acknowledgment(0, ZERO)
                .write(&store.dir, bytes, &mut meter.write)?;
            store.ack_evidence = entry_evidence(&store.dir, ACK)?;
            #[cfg(windows)]
            {
                store.discarded_tail |= clean_record_stages(&store.dir, meter)?;
            }
            return Ok(store);
        }

        let ack = Acknowledged::read(&store.dir, authority, meter)?;
        if count != highest
            || count
                .checked_sub(ack.position)
                .is_none_or(|extra| extra > 1)
        {
            return Err(Error::Corrupt);
        }
        if ack.position > limits.records {
            return Err(Error::Limit("journal records"));
        }
        for index in 1..=ack.position {
            store.replay(index, meter)?;
        }
        if store.tail != ack.tail {
            return Err(Error::Corrupt);
        }

        // Treat the entry beyond the acknowledgment as an interrupted
        // publication, after verifying the acknowledged prefix.
        if ack_pending {
            remove(&store.dir, ACK_STAGING)?;
        }
        if pending {
            remove(&store.dir, STAGING)?;
        }
        if count > ack.position {
            remove(&store.dir, &record_name(count))?;
        }
        store.discarded_tail = ack_pending || pending || count > ack.position;
        // Also makes a visible acknowledgment durable after interruption at its rename.
        #[cfg(unix)]
        store.dir.sync_all()?;
        store.verify_entries()?;
        #[cfg(windows)]
        {
            store.discarded_tail |= clean_record_stages(&store.dir, meter)?;
        }
        Ok(store)
    }

    /// Recovery discarded a staged file or a numbered entry beyond the acknowledgment.
    pub(crate) fn discarded_unacknowledged_tail(&self) -> bool {
        self.discarded_tail
    }

    fn acknowledgment(&self, position: u64, tail: Hash) -> Acknowledged {
        Acknowledged {
            format: 1,
            authority: self.authority,
            position,
            tail,
        }
    }

    fn replay(&mut self, index: u64, meter: &mut Meter) -> Result<()> {
        meter.visit()?;
        let name = record_name(index);
        let evidence = entry_evidence(&self.dir, &name)?;
        let (file, len) = private_file(&self.dir, &name)?;
        let end = self.admit_record(len)?;
        if len > meter.read {
            return Err(Error::Limit("read"));
        }
        let mut bytes = meter.buffer(len)?;
        charge(&mut meter.read, len, "read")?;
        bytes.resize(len as usize, 0);
        read_private(&self.dir, &name, file, &mut bytes)?;
        let payload = bytes.len().checked_sub(ZERO.len()).ok_or(Error::Corrupt)?;
        let (raw, checksum) = bytes.split_at(payload);
        let hash = record_digest(raw);
        if checksum != hash {
            return Err(Error::Corrupt);
        }
        let mut reader = Reader::new(raw);
        let header = Header::decode(&mut reader)?;
        if header.format != 1 || header.previous != self.tail || header.authority != self.authority
        {
            return Err(Error::Corrupt);
        }
        if header.freeze {
            let plan_bytes = reader.remaining_bytes();
            let inputs = PlanInputs::decode(&mut reader)?;
            let extras = match u8::decode(&mut reader)? {
                0 => 0,
                1 => 1,
                2 => {
                    let count = usize::try_from(u64::decode(&mut reader)?)
                        .map_err(|_| Error::Limit("audit families"))?;
                    if count < 2 {
                        return Err(Error::Corrupt);
                    }
                    count
                }
                _ => return Err(Error::Corrupt),
            };
            let assignments = reader.take(extras)?;
            let plan_bytes = &plan_bytes[..plan_bytes.len() - reader.remaining()];
            let exposure = PriorExposure::decode(&mut reader)?;
            if inputs.run != header.run || exposure == PriorExposure::Known {
                return Err(Error::Corrupt);
            }
            inputs.check()?;
            let extended = extras >= 2;
            let size = Family::width(extended);
            let roster = reader.remaining_bytes();
            if !roster.len().is_multiple_of(size) {
                return Err(Error::Corrupt);
            }
            let count = roster.len() / size;
            check_family_count(2, count, extras)?;
            self.check_index(inputs.run, count, meter)?;
            self.check_sealed(inputs, meter)?;

            let extra_bytes = extras
                .checked_mul(size_of::<Pack>())
                .and_then(|bytes| len.checked_add(bytes as u64))
                .ok_or(Error::Limit("buffer"))?;
            meter.check_buffer(extra_bytes)?;
            let mut extra_panels = Vec::new();
            extra_panels
                .try_reserve_exact(extras)
                .map_err(|_| Error::Limit("panel assignment allocation"))?;
            for assignment in assignments {
                meter.visit()?;
                extra_panels.push(Pack::decode_exact(std::slice::from_ref(assignment))?);
            }
            verify_families(
                extras,
                roster.chunks_exact(size),
                |row, meter| {
                    meter.visit()?;
                    Family::decode(row, extended)
                },
                &self.families,
                &[],
                extra_bytes,
                meter,
            )?;
            let visits = install_visits(count, 2)?;
            if meter.visits < visits {
                return Err(Error::Limit("visits"));
            }
            self.reserve_run(count)?;
            meter.visit_many(visits)?;
            self.install_run(
                Plan {
                    inputs,
                    extra_panels: &extra_panels,
                },
                digest("nacre private audit plan v1", plan_bytes),
                exposure,
                roster
                    .chunks_exact(size)
                    .map(|row| Family::decode(row, extended).expect("validated roster row")),
            );
        } else {
            let change = Change::decode_exact(reader.remaining_bytes())?;
            let next = self.run(header.run, meter)?.apply(change)?;
            meter.visit()?;
            *self.runs.get_mut(&header.run).expect("existing run") = next;
        }
        self.records = index;
        self.bytes = end;
        self.tail = hash;
        if evidence.is_none() || entry_evidence(&self.dir, &name)? != evidence {
            return Err(Error::Corrupt);
        }
        self.tail_evidence = evidence;
        Ok(())
    }

    fn check_index(&self, run: Hash, families: usize, meter: &mut Meter) -> Result<()> {
        meter.visit()?;
        if self.runs.contains_key(&run) {
            return Err(Error::Invalid("run already has a frozen audit plan"));
        }
        if self
            .families
            .len()
            .checked_add(families)
            .is_none_or(|total| total > self.limits.indexed_families)
        {
            return Err(Error::Limit("indexed families"));
        }
        Ok(())
    }

    fn check_sealed(&self, inputs: PlanInputs, meter: &mut Meter) -> Result<()> {
        // Inventory metadata may recur, but it cannot reuse a reserved pack.
        for file in inputs.files() {
            meter.visit()?;
            if self.sealed.contains(&file.digest) {
                return Err(Error::Invalid("sealed audit identity already reserved"));
            }
        }
        Ok(())
    }

    fn reserve_run(&mut self, families: usize) -> Result<()> {
        self.runs
            .try_reserve(1)
            .map_err(|_| Error::Limit("run index allocation"))?;
        self.families
            .try_reserve(families)
            .map_err(|_| Error::Limit("family index allocation"))?;
        self.sealed
            .try_reserve(PACK_FILES_PER_RUN)
            .map_err(|_| Error::Limit("sealed identity index allocation"))?;
        Ok(())
    }

    fn install_run(
        &mut self,
        plan: Plan<'_>,
        plan_digest: Hash,
        exposure: PriorExposure,
        families: impl Iterator<Item = Family>,
    ) {
        for family in families {
            self.families.insert(
                family.component,
                (plan.inputs.run, family.pack(plan.extra_panels)),
            );
        }
        self.sealed
            .extend(plan.inputs.pack_files().map(|file| file.digest));
        self.runs.insert(
            plan.inputs.run,
            Run {
                inputs: plan.inputs,
                plan_digest,
                exposure,
                released: false,
                endpoints: [None; 3],
                phases: [Phase::Reserved; 2],
            },
        );
    }

    fn admit_record(&self, len: u64) -> Result<u64> {
        if self.records >= self.limits.records {
            return Err(Error::Limit("journal records"));
        }
        let limit = self.limits.journal_bytes.saturating_sub(ACK_BYTES);
        journal_end(self.bytes, len, limit)
    }

    fn write_demand(&self, len: u64, meter: &Meter) -> Result<u64> {
        let end = self.admit_record(len)?;
        journal_end(end, 2 * ACK_BYTES, self.limits.journal_bytes)?;
        let write = len.checked_add(ACK_BYTES).ok_or(Error::Limit("write"))?;
        if write > meter.write {
            return Err(Error::Limit("write"));
        }
        Ok(write)
    }

    fn start_record(
        &self,
        run: Hash,
        freeze: bool,
        payload: usize,
        meter: &Meter,
    ) -> Result<Vec<u8>> {
        let len = record_size(payload)?;
        self.write_demand(len, meter)?;
        let mut bytes = meter.buffer(len.max(ACK_BYTES))?;
        Header {
            format: 1,
            previous: self.tail,
            authority: self.authority,
            run,
            freeze,
        }
        .encode(&mut bytes);
        Ok(bytes)
    }

    fn publish(&mut self, mut bytes: Vec<u8>, meter: &mut Meter) -> Result<()> {
        let hash = record_digest(&bytes);
        hash.encode(&mut bytes);
        let len = bytes.len() as u64;
        let end = self.admit_record(len)?;
        let index = self
            .records
            .checked_add(1)
            .ok_or(Error::Limit("journal records"))?;
        self.write_demand(len, meter)?;

        // Any interruption after staging starts requires recovery before further use.
        self.usable = false;
        let name = record_name(index);
        #[cfg(unix)]
        publish_entry(&self.dir, STAGING, &name, &bytes, &mut meter.write)?;
        #[cfg(windows)]
        self.publish_record(&name, &bytes, &mut meter.write)?;

        self.acknowledgment(index, hash)
            .write(&self.dir, bytes, &mut meter.write)?;
        self.ack_evidence = entry_evidence(&self.dir, ACK)?;
        self.tail_evidence = entry_evidence(&self.dir, &name)?;
        self.records = index;
        self.bytes = end;
        self.tail = hash;
        self.usable = true;
        Ok(())
    }

    fn permit(&self, actor: Hash, principal: Hash) -> Result<()> {
        if actor != principal {
            return Err(Error::Denied);
        }
        if !self.usable {
            return Err(Error::Corrupt);
        }
        self.verify_entries()
    }

    fn verify_entries(&self) -> Result<()> {
        if entry_evidence(&self.dir, ACK)? != self.ack_evidence
            || (self.records != 0
                && entry_evidence(&self.dir, &record_name(self.records))? != self.tail_evidence)
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    fn run(&self, run: Hash, meter: &mut Meter) -> Result<Run> {
        meter.visit()?;
        self.runs
            .get(&run)
            .copied()
            .ok_or(Error::Invalid("unknown audit run"))
    }

    fn change(&mut self, run: Hash, change: Change, meter: &mut Meter) -> Result<()> {
        let current = self.run(run, meter)?;
        self.publish_change(current, change, meter)
    }

    fn publish_change(&mut self, current: Run, change: Change, meter: &mut Meter) -> Result<()> {
        let run = current.inputs.run;
        let next = current.apply(change)?;
        if meter.visits == 0 {
            return Err(Error::Limit("visits"));
        }
        let payload_len = change.encoded_len();
        let mut record = self.start_record(run, false, payload_len, meter)?;
        change.encode(&mut record);
        debug_assert_eq!(record.len(), Header::MIN_ENCODED_LEN + payload_len);
        self.publish(record, meter)?;
        meter.visits -= 1;
        *self.runs.get_mut(&run).expect("existing run") = next;
        Ok(())
    }

    pub(crate) fn freeze(
        &mut self,
        actor: Hash,
        age: u64,
        freeze: Freeze<'_>,
        meter: &mut Meter,
    ) -> Result<Hash> {
        self.permit(actor, self.authority.custodian)?;
        if age != 0 {
            return Err(Error::Invalid(
                "audit plan must freeze before genesis release",
            ));
        }
        let plan = freeze.plan;
        let inputs = plan.inputs;
        inputs.check()?;
        let review = freeze
            .review
            .ok_or(Error::Invalid("missing independent reviewer"))?;
        if review.reviewer != self.authority.reviewer
            || review.inventory_revision != inputs.inventory_revision
            || review.prior_exposure == PriorExposure::Known
        {
            return Err(Error::Invalid("independent split review or prior exposure"));
        }
        let extras = plan.extra_panels.len();
        meter.visit_many(extras as u64)?;
        let plan_digest = plan.digest();
        if review.expected_plan != plan_digest {
            return Err(Error::Invalid("independent split review or prior exposure"));
        }
        let (reference, overlap) = review.reference_for(Some(self.authority), meter)?;
        if reference != inputs.split_review {
            return Err(Error::Invalid("independent split review or prior exposure"));
        }
        if overlap {
            return Err(Error::Invalid("review and participant roles overlap"));
        }
        let count = freeze.families.len();
        check_family_count(freeze.packs, count, extras)?;
        self.check_index(inputs.run, count, meter)?;
        let roster = verify_families(
            extras,
            freeze.families.iter().copied(),
            |family, _| Ok(family),
            &self.families,
            review.blocked_components,
            0,
            meter,
        )?;
        if roster != review.roster {
            return Err(Error::Invalid("audit roster differs from review"));
        }
        self.check_sealed(inputs, meter)?;
        let files = inputs.files();
        let read = files.iter().try_fold(0u64, |total, file| {
            total
                .checked_add(file.demand(freeze.inventory_limits)?)
                .ok_or(Error::Limit("read"))
        })?;
        if read > meter.read {
            return Err(Error::Limit("read"));
        }
        let plan_bytes = plan.encoded_len()?;
        let extended = extras >= 2;
        let payload = count
            .checked_mul(Family::width(extended))
            .and_then(|len| len.checked_add(plan_bytes))
            .and_then(|len| len.checked_add(PriorExposure::MIN_ENCODED_LEN))
            .ok_or(Error::Limit("journal bytes"))?;
        let encode_visits = (count as u64)
            .checked_add(extras as u64)
            .ok_or(Error::Limit("visits"))?;
        let index_visits = install_visits(count, 1)?;
        if meter
            .visits
            .checked_sub(encode_visits)
            .is_none_or(|left| left < index_visits)
        {
            return Err(Error::Limit("visits"));
        }
        let mut record = self.start_record(inputs.run, true, payload, meter)?;
        for (file, input) in files.into_iter().zip(freeze.encrypted_files) {
            verify_file(file, input, freeze.inventory_limits, meter)?;
        }
        self.reserve_run(count)?;
        meter.visit_many(encode_visits)?;
        plan.encode(&mut record);
        review.prior_exposure.encode(&mut record);
        for family in freeze.families {
            family.encode(extended, &mut record);
        }
        self.publish(record, meter)?;
        meter.visits -= index_visits;
        self.install_run(
            plan,
            plan_digest,
            review.prior_exposure,
            freeze.families.iter().copied(),
        );
        Ok(plan_digest)
    }

    pub(crate) fn lock_endpoint(
        &mut self,
        actor: Hash,
        run: Hash,
        plan: Hash,
        checkpoint: Checkpoint,
        pin: CheckedPin,
        meter: &mut Meter,
    ) -> Result<()> {
        self.permit(actor, self.authority.reviewer)?;
        pin.check(checkpoint)?;
        let record = self.run(run, meter)?;
        if record.plan_digest != plan {
            return Err(Error::Invalid("endpoint lock plan"));
        }
        let locked = LockedEndpoint {
            endpoint: pin.endpoint,
            evidence: pin.evidence,
            confirmed_tip: pin.checked_tip,
        };
        if record.endpoints[checkpoint.index()]
            .is_some_and(|old| old.endpoint == locked.endpoint && old.evidence == locked.evidence)
        {
            return Ok(());
        }
        self.publish_change(record, Change::Pin { checkpoint, locked }, meter)
    }

    pub(crate) fn release_genesis(
        &mut self,
        actor: Hash,
        run: Hash,
        age: u64,
        meter: &mut Meter,
    ) -> Result<()> {
        self.permit(actor, self.authority.custodian)?;
        if age != 0 {
            return Err(Error::Invalid("genesis release age"));
        }
        self.change(run, Change::Release, meter)
    }

    /// Return only the selected pack's opaque references after exposure is durable.
    /// Actual endpoint hashes must match the independent locks in checkpoint order.
    pub(crate) fn open_pack(
        &mut self,
        actor: Hash,
        run: Hash,
        pack: Pack,
        actual: &[Endpoint],
        opening: &[u8; 32],
        meter: &mut Meter,
    ) -> Result<PackOpening> {
        self.permit(actor, self.authority.custodian)?;
        let record = self.run(run, meter)?;
        if !record.endpoints(pack)?.eq(actual.iter().copied()) {
            return Err(Error::Invalid("audit endpoint differs from lock"));
        }
        record.confirm_opening(opening)?;
        self.publish_change(record, Change::Open(pack), meter)?;
        Ok(record.inputs.opening(pack))
    }

    pub(crate) fn review_opening(
        &self,
        actor: Hash,
        run: Hash,
        pack: Pack,
        opening: &[u8; 32],
        meter: &mut Meter,
    ) -> Result<PackOpening> {
        self.permit(actor, self.authority.reviewer)?;
        let record = self.run(run, meter)?;
        if !record.phases[pack.index()].status().exposed {
            return Err(Error::Invalid("audit pack still sealed"));
        }
        record.confirm_opening(opening)?;
        Ok(record.inputs.opening(pack))
    }

    /// Mark the pack used durably before calling the external scorer.
    pub(crate) fn begin_scoring(
        &mut self,
        actor: Hash,
        run: Hash,
        pack: Pack,
        meter: &mut Meter,
    ) -> Result<()> {
        self.permit(actor, self.authority.custodian)?;
        self.change(run, Change::Use(pack), meter)
    }

    pub(crate) fn seal_result(
        &mut self,
        actor: Hash,
        run: Hash,
        pack: Pack,
        result: Hash,
        meter: &mut Meter,
    ) -> Result<()> {
        self.permit(actor, self.authority.custodian)?;
        self.change(run, Change::Seal { pack, result }, meter)
    }

    pub(crate) fn abort(
        &mut self,
        actor: Hash,
        run: Hash,
        pack: Pack,
        meter: &mut Meter,
    ) -> Result<()> {
        self.permit(actor, self.authority.custodian)?;
        self.change(run, Change::Abort(pack), meter)
    }

    pub(crate) fn results(
        &self,
        actor: Hash,
        run: Hash,
        meter: &mut Meter,
    ) -> Result<[Option<Hash>; 2]> {
        self.permit(actor, self.authority.reviewer)?;
        let run = self.run(run, meter)?;
        if run.endpoints[Checkpoint::Final.index()].is_none()
            || !run.phases.iter().all(|phase| phase.status().retired)
        {
            return Err(Error::Invalid("audit results still sealed"));
        }
        Ok(run.phases.map(|phase| match phase {
            Phase::Sealed(result) => Some(result),
            _ => None,
        }))
    }

    pub(crate) fn prior_exposure(
        &self,
        actor: Hash,
        run: Hash,
        meter: &mut Meter,
    ) -> Result<PriorExposure> {
        self.permit(actor, self.authority.reviewer)?;
        // A digest binds these declarations. It cannot establish secrecy.
        Ok(self.run(run, meter)?.exposure)
    }

    pub(crate) fn family_status(
        &self,
        actor: Hash,
        family: Hash,
        meter: &mut Meter,
    ) -> Result<Option<FamilyStatus>> {
        self.permit(actor, self.authority.custodian)?;
        meter.visit()?;
        let Some(&(run, pack)) = self.families.get(&family) else {
            return Ok(None);
        };
        Ok(Some(self.run(run, meter)?.phases[pack.index()].status()))
    }
}

#[cfg(unix)]
fn remove(dir: &Directory, name: &str) -> Result<()> {
    fs::unlinkat(dir, name, AtFlags::empty())?;
    Ok(())
}

#[cfg(windows)]
fn private_file(dir: &Directory, name: &str) -> Result<(PinnedFile, u64)> {
    let file = dir
        .open_read(&Name::text(name)?, ReaderShare::Pinned)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::PermissionDenied {
                Error::Denied
            } else {
                error.into()
            }
        })?;
    let length = file.stamp()?.length;
    Ok((file, length))
}

#[cfg(windows)]
fn read_private(dir: &Directory, name: &str, file: PinnedFile, bytes: &mut [u8]) -> Result<()> {
    let before = file.stamp()?;
    file.io().read_exact_at(0, bytes).map_err(io::Error::from)?;
    if file.stamp()? != before || dir.verify_name(&Name::text(name)?, file.identity())? != before {
        return Err(Error::Corrupt);
    }
    Ok(())
}

#[cfg(unix)]
fn entry_evidence(dir: &Directory, name: &str) -> Result<Option<Evidence>> {
    let file = match private_file(dir, name) {
        Ok((file, _)) => file,
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    Ok(Some(Evidence {
        device: meta.dev(),
        inode: meta.ino(),
        size: meta.len(),
        modified: (meta.mtime(), meta.mtime_nsec()),
        changed: (meta.ctime(), meta.ctime_nsec()),
    }))
}

#[cfg(windows)]
fn entry_evidence(dir: &Directory, name: &str) -> Result<Option<Evidence>> {
    Ok(dir.probe(&Name::text(name)?)?)
}

#[cfg(windows)]
fn remove(dir: &Directory, name: &str) -> Result<()> {
    let entry = entry_evidence(dir, name)?
        .ok_or(Error::Corrupt)?
        .require_single_link()?;
    if entry.directory {
        return Err(Error::Corrupt);
    }
    remove_entry(Entry::open(dir, name.as_ref(), entry.identity)?)?;
    Ok(())
}

#[cfg(windows)]
fn require_empty_stage(dir: &Directory, name: &str) -> Result<()> {
    if entry_evidence(dir, name)?.is_some() {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
    }
    Ok(())
}

#[cfg(windows)]
fn journal_error(error: PublishError) -> Error {
    if error.error.kind() == io::ErrorKind::InvalidData {
        Error::Corrupt
    } else {
        error.error.into()
    }
}

#[cfg(windows)]
fn acknowledgment_journal(dir: &Directory) -> Result<Journal<'_>> {
    let (journal, _) = Journal::open_with_allowance(
        dir,
        &Name::text(ACK_REDO)?,
        &Name::text(ACK)?,
        StorageAllowance::UNLIMITED,
        |length| {
            if length != ACK_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(())
        },
        &mut |_| Ok(()),
    )
    .map_err(journal_error)?;
    Ok(journal)
}

#[cfg(windows)]
fn clean_record_stages(dir: &Directory, meter: &mut Meter) -> Result<bool> {
    let stages = match dir.open_private_child(&Name::text(RECORD_STAGES)?) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        result => result?,
    };
    let mut limit = None;
    let mut removed = false;
    let result = stages.entries(|entry| {
        meter.visit().map_err(|error| {
            limit = Some(error);
            io::ErrorKind::InvalidData
        })?;
        let name = Name::native(&entry.name)?;
        let stem = entry
            .name
            .to_str()
            .and_then(|name| name.strip_prefix("stage-"));
        if entry.reparse
            || !stem.is_some_and(|stem| {
                stem.len() == 32
                    && stem
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            })
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let stamp = stages
            .verify_name(&name, entry.identity)?
            .require_single_link()?;
        if stamp.directory {
            return Err(io::ErrorKind::InvalidData.into());
        }
        remove_entry(Entry::open(&stages, &entry.name, entry.identity)?)?;
        removed = true;
        Ok(())
    });
    if let Some(error) = limit {
        return Err(error);
    }
    result?;
    Ok(removed)
}

#[cfg(windows)]
impl Store {
    fn publish_record(&self, name: &str, bytes: &[u8], available: &mut u64) -> Result<()> {
        require_empty_stage(&self.dir, STAGING)?;
        let unit = self.disk.measure()?.allocation_unit.get();
        let data = DiskGrowth {
            physical_bytes: bytes.len() as u64,
            stream_bytes: bytes.len() as u64,
        };
        let namespace = DiskGrowth {
            physical_bytes: unit,
            stream_bytes: 0,
        };
        let _reservation = self
            .disk
            .try_reserve_growth(&[data, namespace, namespace])?
            .ok_or(Error::Limit("journal bytes"))?;
        let stages = match self.dir.open_private_child(&Name::text(RECORD_STAGES)?) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.dir.create_private_child(&Name::text(RECORD_STAGES)?)?
            }
            result => result?,
        };
        let mut stage = Stage::create(&stages)?;
        let written = stage.write_at(0, bytes);
        *available -= stage.file()?.length()?;
        written?;
        stage
            .publish_new(&self.dir, &Name::text(name)?, &mut |_| Ok(()))
            .map_err(journal_error)?;
        sync_directory(&self.dir)?;
        Ok(())
    }
}
