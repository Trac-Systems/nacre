//! Private attempt telemetry for a caller-owned local directory.
//!
//! The input is a closed projection of public IDs and aggregate measurements.
//! Callers resolve those IDs and classify outcomes before recording an event.
//! This store is independent of authorization and submission.

use std::{
    hash::{BuildHasher, RandomState},
    io::{self, Read},
    mem::size_of,
    num::NonZeroUsize,
};

#[cfg(unix)]
use std::{
    fs::{File, TryLockError},
    io::{Seek, Write},
    os::unix::fs::{FileExt, MetadataExt},
};

use nacre_codec::{Decode, Encode, Hash, Reader};
#[cfg(windows)]
use nacre_host::{
    publish::{Entry, remove_entry},
    windows::{
        capacity::{DiskBudget, DiskGrowth},
        commit::{Journal, PublishError},
        files::{Directory, Name, PinnedFile, ReaderShare, Stamp},
        lease::{Lease, Mode},
    },
};
#[cfg(unix)]
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags},
    io::Errno,
};

#[cfg(unix)]
type Directory = File;

const LOG: &str = "events";
const CHECKPOINT: &str = "events.checkpoint";
const STAGED: &str = "events.checkpoint.next";
#[cfg(windows)]
const REDO: &str = ".events-redo";
const MAGIC: &[u8; 4] = b"NEVT";
const LEGACY_VERSION: u16 = 1;
const VERSION: u16 = 2;
const DIGEST: usize = size_of::<Hash>();
const HEADER: usize = MAGIC.len() + size_of::<u16>() + 2 * size_of::<u64>() + DIGEST;
const CHECKPOINT_MAGIC: &[u8; 8] = b"NACEVCP1";
const CHECKPOINT_BYTES: usize = CHECKPOINT_MAGIC.len() + size_of::<u64>() + 2 * DIGEST;

trait WireSize {
    const MAX: usize;

    fn wire_size(&self) -> usize;
}

macro_rules! fixed_width {
    ($($ty:ty),+ $(,)?) => {$(
        impl WireSize for $ty {
            const MAX: usize = size_of::<Self>();

            fn wire_size(&self) -> usize {
                size_of::<Self>()
            }
        }
    )+};
}

fixed_width!(u8, u16, u64, u128, Hash);

impl<T: WireSize> WireSize for Option<T> {
    const MAX: usize = 1 + T::MAX;

    fn wire_size(&self) -> usize {
        1 + self.as_ref().map_or(0, WireSize::wire_size)
    }
}

// These structs contain only fixed-width fields and tagged options or enums.
macro_rules! projection {
    ($(#[$doc:meta])* $name:ident $(<$param:ident = $default:ty>)? { $($field:ident: $ty:ty),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub(crate) struct $name $(<$param = $default>)? {
            $(pub(crate) $field: $ty,)+
        }

        impl $(<$param: WireSize>)? WireSize for $name $(<$param>)? {
            const MAX: usize = 0 $(+ <$ty as WireSize>::MAX)+;

            fn wire_size(&self) -> usize {
                0 $(+ self.$field.wire_size())+
            }
        }

        impl $(<$param: Encode>)? Encode for $name $(<$param>)? {
            fn encode(&self, out: &mut Vec<u8>) {
                $(self.$field.encode(out);)+
            }
        }

        impl $(<$param: Decode>)? Decode for $name $(<$param>)? {
            const MIN_ENCODED_LEN: usize = 0 $(+ <$ty>::MIN_ENCODED_LEN)+;

            fn decode(input: &mut Reader<'_>) -> Result<Self, nacre_codec::Error> {
                Ok(Self {
                    $($field: <$ty>::decode(input)?,)+
                })
            }
        }
    };
}

macro_rules! tags {
    ($name:ident { $($variant:ident = $tag:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(u8)]
        pub(crate) enum $name {
            $($variant = $tag,)+
        }

        fixed_width!($name);

        impl Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                (*self as u8).encode(out);
            }
        }

        impl Decode for $name {
            const MIN_ENCODED_LEN: usize = 1;

            fn decode(input: &mut Reader<'_>) -> Result<Self, nacre_codec::Error> {
                match u8::decode(input)? {
                    $($tag => Ok(Self::$variant),)+
                    tag => Err(nacre_codec::Error::UnknownEnumTag(tag)),
                }
            }
        }
    };
}

tags!(Role {
    Contributor = 0, Producer = 1, Verifier = 2, Auditor = 3,
    Control = 4, Publisher = 5, Custodian = 6,
});

tags!(Stage {
    Scheduled = 0, Started = 1, Produced = 2, Preflight = 3, Sent = 4,
    Enrolled = 5, Opened = 6, Checked = 7, Qualified = 8, Included = 9, Pinned = 10,
});

tags!(Failure {
    Data = 0, Quota = 1, Budget = 2, Cancelled = 3, Deadline = 4, Timeout = 5,
    Stamp = 6, Turn = 7, Stale = 8, Parent = 9, Conflict = 10, Quality = 11,
    Guard = 12, Demand = 13, Capacity = 14, Omitted = 15, Rollback = 16, Unknown = 17,
});

tags!(Missing {
    NotApplicable = 0, NotMeasured = 1, Unavailable = 2, Withheld = 3, Unknown = 4,
});

tags!(Finality {
    Unobserved = 0, Provisional = 1, Reversed = 2, Pinned = 3,
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Succeeded,
    Failed(Failure),
    Unavailable(Missing),
}

impl WireSize for Outcome {
    const MAX: usize = 2;

    fn wire_size(&self) -> usize {
        match self {
            Self::Succeeded => 1,
            Self::Failed(_) | Self::Unavailable(_) => 2,
        }
    }
}

impl Encode for Outcome {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Succeeded => 0u8.encode(out),
            Self::Failed(cause) => {
                1u8.encode(out);
                cause.encode(out);
            }
            Self::Unavailable(reason) => {
                2u8.encode(out);
                reason.encode(out);
            }
        }
    }
}

impl Decode for Outcome {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(input: &mut Reader<'_>) -> Result<Self, nacre_codec::Error> {
        match u8::decode(input)? {
            0 => Ok(Self::Succeeded),
            1 => Ok(Self::Failed(Failure::decode(input)?)),
            2 => Ok(Self::Unavailable(Missing::decode(input)?)),
            tag => Err(nacre_codec::Error::UnknownEnumTag(tag)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reading<T> {
    Measured(T),
    Unavailable(Missing),
}

impl<T: WireSize> WireSize for Reading<T> {
    const MAX: usize = 1 + if T::MAX > 1 { T::MAX } else { 1 };

    fn wire_size(&self) -> usize {
        1 + match self {
            Self::Measured(value) => value.wire_size(),
            Self::Unavailable(reason) => reason.wire_size(),
        }
    }
}

impl<T: Encode> Encode for Reading<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Measured(value) => {
                0u8.encode(out);
                value.encode(out);
            }
            Self::Unavailable(reason) => {
                1u8.encode(out);
                reason.encode(out);
            }
        }
    }
}

impl<T: Decode> Decode for Reading<T> {
    const MIN_ENCODED_LEN: usize = 1 + if T::MIN_ENCODED_LEN == 0 { 0 } else { 1 };

    fn decode(input: &mut Reader<'_>) -> Result<Self, nacre_codec::Error> {
        match u8::decode(input)? {
            0 => Ok(Self::Measured(T::decode(input)?)),
            1 => Ok(Self::Unavailable(Missing::decode(input)?)),
            tag => Err(nacre_codec::Error::UnknownEnumTag(tag)),
        }
    }
}

projection!(
    /// Tick and duration are nanoseconds in one monotonic clock session. The
    /// wall endpoint is an independent observation in Unix nanoseconds.
    Clock {
        origin: Hash,
        started_ns: u64,
        elapsed_ns: u64,
        wall_finished_unix_ns: u64,
    }
);

impl Clock {
    pub(crate) fn from_ticks(
        origin: Hash,
        started_ns: u64,
        finished_ns: u64,
        wall_finished_unix_ns: u64,
    ) -> Result<Self, Error> {
        let elapsed_ns = finished_ns.checked_sub(started_ns).ok_or(Error::Clock)?;
        Ok(Self {
            origin,
            started_ns,
            elapsed_ns,
            wall_finished_unix_ns,
        })
    }

    pub(crate) fn finished_ns(&self) -> Result<u64, Error> {
        self.started_ns
            .checked_add(self.elapsed_ns)
            .ok_or(Error::Clock)
    }
}

projection!(
    /// All digests identify public records or approved operator metadata.
    Keys<P = u64> {
        run: Hash,
        controller: Hash,
        attempt: Hash,
        height: Option<u64>,
        anchor: Option<Hash>,
        start: Option<u64>,
        commitment: Option<Hash>,
        draw: Option<Hash>,
        block: Option<Hash>,
        position: Option<P>,
        build: Option<Hash>,
        device: Option<Hash>,
    }
);

projection!(
    Costs {
        cpu_core_ns: Reading<u64>,
        gpu_ns: Reading<u64>,
        provider_calls: Reading<u64>,
        provider_tokens: Reading<u64>,
        energy_millijoules: Reading<u64>,
        provider_charge: Reading<u128>,
        charge_unit: Option<Hash>,
        chain_base_units: Reading<u128>,
        read_bytes: Reading<u64>,
        written_bytes: Reading<u64>,
        work_units: Reading<u64>,
    }
);

projection!(Record<P = u64> {
    id: Hash,
    keys: Keys<P>,
    role: Role,
    clock: Clock,
    costs: Costs,
    stage: Stage,
    outcome: Outcome,
    finality: Finality,
    reversal_of: Option<Hash>,
    missing: Option<Missing>,
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Event {
    pub(crate) record: Record,
    /// Ordered public model IDs. External model labels use an approved ID
    /// mapping supplied by the caller.
    pub(crate) models: Box<[Hash]>,
}

impl<P> Record<P> {
    pub(super) fn map_position<Q>(self, convert: impl FnOnce(P) -> Q) -> Record<Q> {
        let Keys {
            run,
            controller,
            attempt,
            height,
            anchor,
            start,
            commitment,
            draw,
            block,
            position,
            build,
            device,
        } = self.keys;
        Record {
            id: self.id,
            keys: Keys {
                run,
                controller,
                attempt,
                height,
                anchor,
                start,
                commitment,
                draw,
                block,
                position: position.map(convert),
                build,
                device,
            },
            role: self.role,
            clock: self.clock,
            costs: self.costs,
            stage: self.stage,
            outcome: self.outcome,
            finality: self.finality,
            reversal_of: self.reversal_of,
            missing: self.missing,
        }
    }
}

impl Record {
    fn validate(&self) -> Result<(), Error> {
        self.clock.finished_ns()?;
        if (self.finality == Finality::Reversed) != self.reversal_of.is_some()
            || self.reversal_of == Some(self.id)
            || (self.keys.position.is_some() && self.keys.block.is_none())
            || matches!(self.costs.provider_charge, Reading::Measured(_))
                != self.costs.charge_unit.is_some()
        {
            return Err(Error::Projection);
        }
        Ok(())
    }
}

impl Event {
    fn payload_len(&self) -> Result<u64, Error> {
        extent(
            self.models.len() as u64,
            DIGEST as u64,
            self.record.wire_size() as u64,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Resource {
    Write,
    Disk,
    Index,
    Replay,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Busy,
    Permission,
    Exhausted(Resource),
    Allocation,
    Overflow,
    Corrupt { offset: u64 },
    Version,
    Clock,
    Projection,
    Conflict,
    Gap(Gap),
    ReopenRequired,
    Io(io::ErrorKind),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        #[cfg(windows)]
        match (error.kind(), error.raw_os_error()) {
            (_, Some(32 | 33)) | (io::ErrorKind::WouldBlock, _) => return Self::Busy,
            (io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded, _) => {
                return Self::Exhausted(Resource::Disk);
            }
            (io::ErrorKind::PermissionDenied, _) => return Self::Permission,
            _ => {}
        }
        Self::Io(error.kind())
    }
}

#[cfg(unix)]
impl From<Errno> for Error {
    fn from(error: Errno) -> Self {
        io::Error::from(error).into()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Gap {
    pub(crate) offset: u64,
    pub(crate) bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Append {
    Recorded,
    AlreadyRecorded,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Logical file bytes, including checkpoint staging while both names exist.
    pub(crate) disk_bytes: u64,
    /// Retained event and lookup slots plus public model IDs.
    pub(crate) index_bytes: u64,
    /// Bytes read to verify the checkpoint and replay the log on open.
    pub(crate) replay_bytes: u64,
}

pub(crate) struct Writes {
    remaining: u64,
}

impl Writes {
    pub(crate) fn new(bytes: u64) -> Self {
        Self { remaining: bytes }
    }

    pub(crate) fn remaining(&self) -> u64 {
        self.remaining
    }

    fn check(&self, bytes: u64) -> Result<(), Error> {
        limit(bytes, self.remaining, Resource::Write)
    }

    #[cfg(unix)]
    fn write(&mut self, file: &mut File, mut bytes: &[u8]) -> Result<(), Error> {
        while !bytes.is_empty() {
            let count = file.write(bytes)?;
            if count == 0 {
                return Err(Error::Io(io::ErrorKind::WriteZero));
            }
            self.remaining -= count as u64;
            bytes = &bytes[count..];
        }
        Ok(())
    }
    #[cfg(windows)]
    fn write_at(&mut self, file: &PinnedFile, offset: u64, bytes: &[u8]) -> io::Result<()> {
        match file.io().write_all_at(offset, bytes) {
            Ok(()) => {
                self.remaining -= bytes.len() as u64;
                Ok(())
            }
            Err(error) => {
                self.remaining -= error.transferred as u64;
                Err(error.error)
            }
        }
    }
}

fn limit(demand: u64, available: u64, resource: Resource) -> Result<(), Error> {
    if demand > available {
        return Err(Error::Exhausted(resource));
    }
    Ok(())
}

pub(super) fn extent(count: u64, width: u64, prefix: u64) -> Result<u64, Error> {
    count
        .checked_mul(width)
        .and_then(|bytes| bytes.checked_add(prefix))
        .ok_or(Error::Overflow)
}

fn reserve<T>(vec: &mut Vec<T>, count: usize) -> Result<(), Error> {
    vec.try_reserve_exact(count).map_err(|_| Error::Allocation)
}

fn frame_digest() -> blake3::Hasher {
    blake3::Hasher::new_derive_key("nacre local telemetry frame v1")
}

fn checksum(bytes: &[u8]) -> Hash {
    let mut hash = frame_digest();
    hash.update(bytes);
    *hash.finalize().as_bytes()
}

fn prefix_digest() -> blake3::Hasher {
    blake3::Hasher::new_derive_key("nacre local telemetry checkpoint prefix v1")
}

#[cfg(unix)]
fn file(dir: &File, name: &str, extra: OFlags) -> Result<File, Error> {
    let mode = Mode::RUSR | Mode::WUSR;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = fs::openat(dir, name, OFlags::RDWR | flags | extra, mode)?;
    let stat = fs::fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || Mode::from_raw_mode(stat.st_mode) != mode
        || stat.st_nlink != 1
        || stat.st_uid != nix::unistd::geteuid().as_raw()
    {
        return Err(Error::Permission);
    }
    Ok(fd.into())
}

#[cfg(unix)]
fn existing(dir: &File, name: &str) -> Result<Option<File>, Error> {
    match file(dir, name, OFlags::empty()) {
        Ok(file) => Ok(Some(file)),
        Err(Error::Io(io::ErrorKind::NotFound)) => Ok(None),
        Err(error) => Err(error),
    }
}

struct Checkpoint {
    end: u64,
    digest: Hash,
}

impl Checkpoint {
    fn from_file(file: &mut impl Read) -> Result<Self, Error> {
        let mut bytes = [0; CHECKPOINT_BYTES];
        file.read_exact(&mut bytes)?;
        let (body, digest) = bytes.split_at(CHECKPOINT_BYTES - DIGEST);
        if &body[..CHECKPOINT_MAGIC.len()] != CHECKPOINT_MAGIC || checksum(body) != digest {
            return Err(Error::Corrupt { offset: 0 });
        }
        Ok(Self {
            end: u64::from_le_bytes(body[8..16].try_into().expect("checkpoint extent width")),
            digest: body[16..].try_into().expect("checkpoint digest width"),
        })
    }

    fn bytes(&self) -> [u8; CHECKPOINT_BYTES] {
        let mut bytes = [0; CHECKPOINT_BYTES];
        bytes[..8].copy_from_slice(CHECKPOINT_MAGIC);
        bytes[8..16].copy_from_slice(&self.end.to_le_bytes());
        bytes[16..48].copy_from_slice(&self.digest);
        let digest = checksum(&bytes[..48]);
        bytes[48..].copy_from_slice(&digest);
        bytes
    }
}

#[derive(Default)]
struct Index {
    events: Vec<Event>,
    // Store event indices in a half-full open-addressed table. Its allocation
    // geometry is explicit, and the IDs live only in the events.
    slots: Box<[Option<NonZeroUsize>]>,
    hash: RandomState,
    model_bytes: u64,
}

fn index_bytes(events: usize, slots: usize, model_bytes: u64) -> Result<u64, Error> {
    let events = extent(events as u64, size_of::<Event>() as u64, model_bytes)?;
    extent(
        slots as u64,
        size_of::<Option<NonZeroUsize>>() as u64,
        events,
    )
}

impl Index {
    fn slot(&self, slots: &[Option<NonZeroUsize>], id: &Hash) -> usize {
        let mask = slots.len() - 1;
        let mut slot = self.hash.hash_one(id) as usize & mask;
        while let Some(index) = slots[slot] {
            if self.events[index.get() - 1].record.id == *id {
                break;
            }
            slot = (slot + 1) & mask;
        }
        slot
    }

    fn get(&self, id: &Hash) -> Option<&Event> {
        if self.slots.is_empty() {
            return None;
        }
        self.slots[self.slot(&self.slots, id)].map(|index| &self.events[index.get() - 1])
    }

    fn reserve(&mut self, models: u64, ceiling: u64) -> Result<u64, Error> {
        let next = self.events.len().checked_add(1).ok_or(Error::Overflow)?;
        let model_bytes = extent(models, DIGEST as u64, self.model_bytes)?;
        if next <= self.slots.len() / 2 {
            limit(
                index_bytes(self.events.capacity(), self.slots.len(), model_bytes)?,
                ceiling,
                Resource::Index,
            )?;
            return Ok(model_bytes);
        }
        let capacity = next.checked_next_power_of_two().ok_or(Error::Overflow)?;
        let slots = capacity.checked_mul(2).ok_or(Error::Overflow)?;
        limit(
            index_bytes(capacity, slots, model_bytes)?,
            ceiling,
            Resource::Index,
        )?;

        let mut events = Vec::new();
        reserve(&mut events, capacity)?;
        limit(
            index_bytes(events.capacity(), slots, model_bytes)?,
            ceiling,
            Resource::Index,
        )?;
        let mut table = Vec::new();
        reserve(&mut table, slots)?;
        table.resize(slots, None);
        for (index, event) in self.events.iter().enumerate() {
            let slot = self.slot(&table, &event.record.id);
            table[slot] = NonZeroUsize::new(index + 1);
        }
        events.append(&mut self.events);
        self.events = events;
        self.slots = table.into_boxed_slice();
        Ok(model_bytes)
    }

    fn push(&mut self, event: Event, model_bytes: u64) {
        let slot = self.slot(&self.slots, &event.record.id);
        self.events.push(event);
        self.slots[slot] = NonZeroUsize::new(self.events.len());
        self.model_bytes = model_bytes;
    }
}

/// Exclusive local reader and writer. The log is updated in place.
pub(crate) struct Store {
    dir: Directory,
    #[cfg(unix)]
    log: File,
    #[cfg(windows)]
    log: Log,
    #[cfg(windows)]
    _lease: Lease,
    #[cfg(windows)]
    budget: DiskBudget,
    #[cfg(unix)]
    checkpoint_id: Option<(u64, u64)>,
    #[cfg(windows)]
    checkpoint_stamp: Option<Stamp>,
    limits: Limits,
    index: Index,
    checkpoint_end: Option<u64>,
    end: u64,
    previous: Hash,
    digest: blake3::Hasher,
    gap: Option<Gap>,
    replay_remaining: u64,
    reopen_required: bool,
}

impl Store {
    pub(crate) fn open(dir: &Directory, limits: Limits) -> Result<Self, Error> {
        #[cfg(unix)]
        let (log, mut checkpoint, staged, physical) = {
            let stat = fs::fstat(dir)?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
                || Mode::from_raw_mode(stat.st_mode) != Mode::RWXU
                || stat.st_uid != nix::unistd::geteuid().as_raw()
            {
                return Err(Error::Permission);
            }

            let log = match existing(dir, LOG)? {
                Some(log) => log,
                None => {
                    if existing(dir, CHECKPOINT)?.is_some() || existing(dir, STAGED)?.is_some() {
                        return Err(Error::Corrupt { offset: 0 });
                    }
                    file(dir, LOG, OFlags::CREATE)?
                }
            };
            match log.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => return Err(Error::Busy),
                Err(TryLockError::Error(error)) => return Err(error.into()),
            }
            let physical = log.metadata()?.len();
            (
                log,
                existing(dir, CHECKPOINT)?,
                existing(dir, STAGED)?,
                physical,
            )
        };
        #[cfg(windows)]
        let (log, mut checkpoint, staged, physical, lease, budget) = {
            let budget = DiskBudget::new(dir.handle().try_clone_to_owned()?)?;
            let lease = Lease::try_acquire_budgeted(
                dir,
                &Name::text(".events-lease")?,
                Mode::Exclusive,
                &budget,
            )?
            .ok_or(Error::Busy)?;
            let name = Name::text(LOG)?;
            let file = match dir.open_mutable(&name) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    if [CHECKPOINT, STAGED, REDO]
                        .into_iter()
                        .try_fold(false, |found, name| {
                            Ok::<_, io::Error>(found || dir.probe(&Name::text(name)?)?.is_some())
                        })?
                    {
                        return Err(Error::Corrupt { offset: 0 });
                    }
                    let unit = budget.measure()?.allocation_unit.get();
                    let _entry = budget
                        .try_reserve_growth(&[DiskGrowth {
                            physical_bytes: unit,
                            stream_bytes: 0,
                        }])?
                        .ok_or(Error::Exhausted(Resource::Disk))?;
                    let file = dir.create_file(&name)?;
                    file.io().flush()?;
                    file
                }
                Err(error) => return Err(error.into()),
            };
            let physical = file.stamp()?.length;
            if dir.probe(&Name::text(REDO)?)?.is_some() {
                drop(checkpoint_journal(dir)?);
            }
            (
                Log::new(file),
                existing(dir, CHECKPOINT)?,
                existing(dir, STAGED)?,
                physical,
                lease,
                budget,
            )
        };
        let checkpoint_len = file_len(checkpoint.as_ref())?;
        let readable = extent(1, checkpoint_len, physical)?;
        let disk = extent(1, file_len(staged.as_ref())?, readable)?;
        limit(disk, limits.disk_bytes, Resource::Disk)?;
        limit(readable, limits.replay_bytes, Resource::Replay)?;
        let mut store = Self {
            #[cfg(unix)]
            dir: dir.try_clone()?,
            #[cfg(windows)]
            dir: dir.clone(),
            log,
            #[cfg(windows)]
            _lease: lease,
            #[cfg(windows)]
            budget,
            #[cfg(unix)]
            checkpoint_id: checkpoint.as_ref().map(unix_identity).transpose()?,
            #[cfg(windows)]
            checkpoint_stamp: checkpoint
                .as_ref()
                .map(|file| file.file.stamp())
                .transpose()?,
            limits,
            index: Index::default(),
            checkpoint_end: None,
            end: 0,
            previous: [0; DIGEST],
            digest: prefix_digest(),
            gap: None,
            replay_remaining: limits.replay_bytes - readable,
            reopen_required: false,
        };
        if let Some(file) = &mut checkpoint {
            if checkpoint_len != CHECKPOINT_BYTES as u64 {
                return Err(Error::Corrupt { offset: 0 });
            }
            let checkpoint = Checkpoint::from_file(file)?;
            if checkpoint.end > physical {
                return Err(Error::Corrupt { offset: physical });
            }
            // Verify the exact protected prefix in one pass. Its digest is
            // also checked when the prefix ends on a valid frame boundary.
            store.replay(checkpoint.end, true)?;
            if store.end != checkpoint.end
                || store.digest.finalize().as_bytes() != &checkpoint.digest
            {
                return Err(Error::Corrupt { offset: store.end });
            }
            store.checkpoint_end = Some(checkpoint.end);
        }
        store.replay(physical, false)?;
        if let Some(staged) = staged {
            #[cfg(unix)]
            {
                drop(staged);
                fs::unlinkat(dir, STAGED, AtFlags::empty())?;
            }
            #[cfg(windows)]
            {
                let identity = staged.file.identity();
                drop(staged);
                remove_entry(Entry::open(dir, STAGED.as_ref(), identity)?)?;
            }
        }
        #[cfg(unix)]
        dir.sync_all()?;
        Ok(store)
    }

    /// Events in first-observation order with identical repeats collapsed.
    pub(crate) fn events(&self) -> &[Event] {
        &self.index.events
    }

    #[cfg(test)]
    pub(super) fn index_storage(&self) -> (usize, usize, u64) {
        (
            self.index.events.capacity(),
            self.index.slots.len(),
            self.index.model_bytes,
        )
    }

    pub(crate) fn get(&self, id: &Hash) -> Option<&Event> {
        self.index.get(id)
    }

    pub(crate) fn gap(&self) -> Option<Gap> {
        self.gap
    }

    /// Remove only the reported uncommitted suffix. A caller must acknowledge
    /// the exact gap before recording further events.
    pub(crate) fn repair_gap(&mut self, acknowledged: Gap) -> Result<(), Error> {
        if self.reopen_required {
            return Err(Error::ReopenRequired);
        }
        if self.gap != Some(acknowledged) {
            return Err(Error::Projection);
        }
        self.verify_names()?;
        self.reopen_required = true;
        self.log.set_len(self.end)?;
        self.seek(self.end)?;
        self.log.sync_all()?;
        self.gap = None;
        self.reopen_required = false;
        Ok(())
    }

    pub(crate) fn append(&mut self, event: Event, writes: &mut Writes) -> Result<Append, Error> {
        self.ready()?;
        event.record.validate()?;
        if let Some(prior) = self.index.get(&event.record.id) {
            return if prior == &event {
                Ok(Append::AlreadyRecorded)
            } else {
                Err(Error::Conflict)
            };
        }
        let payload = event.payload_len()?;
        let len = frame_len(payload)?;
        let end = extent(1, len, self.end)?;
        #[cfg(windows)]
        nacre_host::windows::offset::checked_end(self.end, len)
            .map_err(|_| Error::Exhausted(Resource::Disk))?;
        let disk = extent(1, self.checkpoint_bytes(), end)?;
        limit(disk, self.limits.disk_bytes, Resource::Disk)?;
        writes.check(len)?;
        let model_bytes = self
            .index
            .reserve(event.models.len() as u64, self.limits.index_bytes)?;

        let mut frame = Vec::new();
        reserve(
            &mut frame,
            usize::try_from(len).map_err(|_| Error::Overflow)?,
        )?;
        frame.extend_from_slice(MAGIC);
        VERSION.encode(&mut frame);
        payload.encode(&mut frame);
        (!payload).encode(&mut frame);
        self.previous.encode(&mut frame);
        event.record.encode(&mut frame);
        for id in event.models.iter() {
            id.encode(&mut frame);
        }
        let digest = checksum(&frame);
        frame.extend_from_slice(&digest);
        debug_assert_eq!(frame.len() as u64, len);

        #[cfg(windows)]
        let mut disk = self.reserve_growth(end)?;
        self.reopen_required = true;
        #[cfg(unix)]
        writes.write(&mut self.log, &frame)?;
        #[cfg(windows)]
        {
            let before = self.log.file.stamp()?;
            disk.account_write(|| {
                let result = writes.write_at(&self.log.file, self.end, &frame);
                let growth = self.log.file.stamp().map(|after| DiskGrowth {
                    physical_bytes: after.allocated.saturating_sub(before.allocated),
                    stream_bytes: after.length.saturating_sub(before.length),
                });
                (result, growth)
            })?;
        }
        self.log.sync_all()?;
        self.verify_names()?;
        self.end = end;
        self.previous = digest;
        self.digest.update(&frame);
        self.index.push(event, model_bytes);
        self.reopen_required = false;
        Ok(Append::Recorded)
    }

    /// Atomically protect the current complete extent without rewriting the
    /// log. An interrupted replacement leaves the old checkpoint or the new one.
    pub(crate) fn checkpoint(&mut self, writes: &mut Writes) -> Result<(), Error> {
        self.ready()?;
        if self.checkpoint_end == Some(self.end) {
            return Ok(());
        }
        let disk = extent(1, self.checkpoint_bytes(), self.end)?;
        let staged_disk = extent(1, CHECKPOINT_BYTES as u64, disk)?;
        limit(staged_disk, self.limits.disk_bytes, Resource::Disk)?;
        writes.check(CHECKPOINT_BYTES as u64)?;

        let checkpoint = Checkpoint {
            end: self.end,
            digest: *self.digest.finalize().as_bytes(),
        };
        self.reopen_required = true;
        self.log.sync_all()?;
        #[cfg(unix)]
        {
            let mut stage = file(&self.dir, STAGED, OFlags::CREATE | OFlags::EXCL)?;
            writes.write(&mut stage, &checkpoint.bytes())?;
            stage.sync_all()?;
            fs::renameat(&self.dir, STAGED, &self.dir, CHECKPOINT)?;
            self.dir.sync_all()?;
            self.checkpoint_id = Some(unix_identity(&stage)?);
        }
        #[cfg(windows)]
        {
            let bytes = checkpoint.bytes();
            let name = Name::text(STAGED)?;
            let unit = self.budget.measure()?.allocation_unit.get();
            let reservation = self
                .budget
                .try_reserve_growth(&[
                    DiskGrowth {
                        physical_bytes: unit,
                        stream_bytes: 0,
                    },
                    DiskGrowth {
                        physical_bytes: CHECKPOINT_BYTES as u64,
                        stream_bytes: CHECKPOINT_BYTES as u64,
                    },
                ])?
                .ok_or(Error::Exhausted(Resource::Disk))?;
            let stage = self.dir.create_file(&name)?;
            writes.write_at(&stage, 0, &bytes)?;
            stage.io().flush()?;
            let staged_id = stage.identity();
            drop(stage);
            drop(reservation);

            let mut journal = checkpoint_journal(&self.dir)?;
            let receipt = journal
                .commit(
                    bytes.as_slice(),
                    CHECKPOINT_BYTES as u64,
                    false,
                    |_| Ok(()),
                    &mut |_| Ok(()),
                )
                .map_err(checkpoint_error)?;
            remove_entry(Entry::open(&self.dir, STAGED.as_ref(), staged_id)?)?;
            self.checkpoint_stamp = Some(
                self.dir
                    .verify_name(&Name::text(CHECKPOINT)?, receipt.identity)?,
            );
        }
        self.checkpoint_end = Some(self.end);
        self.reopen_required = false;
        Ok(())
    }

    fn checkpoint_bytes(&self) -> u64 {
        if self.checkpoint_end.is_some() {
            CHECKPOINT_BYTES as u64
        } else {
            0
        }
    }

    fn ready(&self) -> Result<(), Error> {
        if self.reopen_required {
            return Err(Error::ReopenRequired);
        }
        if let Some(gap) = self.gap {
            return Err(Error::Gap(gap));
        }
        self.verify_names()
    }

    fn verify_names(&self) -> Result<(), Error> {
        #[cfg(unix)]
        let same = existing(&self.dir, LOG)?
            .as_ref()
            .map(unix_identity)
            .transpose()?
            == Some(unix_identity(&self.log)?)
            && existing(&self.dir, CHECKPOINT)?
                .as_ref()
                .map(unix_identity)
                .transpose()?
                == self.checkpoint_id;
        #[cfg(windows)]
        let same =
            self.dir.probe(&Name::text(LOG)?)?.is_some_and(|stamp| {
                stamp.identity == self.log.file.identity() && stamp.links == 1
            }) && self.dir.probe(&Name::text(CHECKPOINT)?)? == self.checkpoint_stamp;
        if same {
            Ok(())
        } else {
            Err(Error::Corrupt { offset: self.end })
        }
    }

    #[cfg(windows)]
    fn reserve_growth(
        &self,
        end: u64,
    ) -> Result<nacre_host::windows::capacity::DiskReservation, Error> {
        let start = self.log.file.stamp()?;
        if start.length != self.end {
            return Err(Error::Corrupt { offset: self.end });
        }
        let unit = self.budget.measure()?.allocation_unit.get();
        let physical = end
            .div_ceil(unit)
            .checked_mul(unit)
            .ok_or(Error::Overflow)?
            .saturating_sub(start.allocated);
        self.budget
            .try_reserve_growth(&[DiskGrowth {
                physical_bytes: physical,
                stream_bytes: end - start.length,
            }])?
            .ok_or(Error::Exhausted(Resource::Disk))
    }

    fn seek(&mut self, position: u64) -> Result<(), Error> {
        #[cfg(unix)]
        self.log.seek(io::SeekFrom::Start(position))?;
        #[cfg(windows)]
        {
            self.log.position = position;
        }
        Ok(())
    }

    fn replay(&mut self, bound: u64, protected: bool) -> Result<(), Error> {
        self.seek(self.end)?;
        while self.end < bound {
            if !self.replay_frame(bound)? {
                if protected || self.later_frame(bound)? {
                    return Err(Error::Corrupt { offset: self.end });
                }
                self.gap = Some(Gap {
                    offset: self.end,
                    bytes: bound - self.end,
                });
                break;
            }
        }
        Ok(())
    }

    fn read_tail(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), Error> {
        let count = buffer.len() as u64;
        limit(count, self.replay_remaining, Resource::Replay)?;
        self.replay_remaining -= count;
        #[cfg(unix)]
        self.log.read_exact_at(buffer, offset)?;
        #[cfg(windows)]
        self.log
            .file
            .io()
            .read_exact_at(offset, buffer)
            .map_err(io::Error::from)?;
        Ok(())
    }

    // Before allowing truncation, look for another complete frame in the
    // suspect suffix. Its checksum can be verified independently of the link
    // to the damaged frame. Charge every additional read, including probes
    // after apparent magic in a payload.
    fn later_frame(&mut self, bound: u64) -> Result<bool, Error> {
        let mut scan = [0; 4096];
        let mut offset = self.end + 1;
        while bound - offset >= (HEADER + DIGEST) as u64 {
            let count = (bound - offset).min(scan.len() as u64) as usize;
            self.read_tail(offset, &mut scan[..count])?;
            for (index, magic) in scan[..count].windows(MAGIC.len()).enumerate() {
                let start = offset + index as u64;
                if magic == MAGIC
                    && bound - start >= (HEADER + DIGEST) as u64
                    && self.complete_frame_at(start, bound)?
                {
                    return Ok(true);
                }
            }
            offset += (count - (MAGIC.len() - 1)) as u64;
        }
        Ok(false)
    }

    fn complete_frame_at(&mut self, start: u64, bound: u64) -> Result<bool, Error> {
        let mut header = [0; HEADER];
        self.read_tail(start, &mut header)?;
        let previous = header[HEADER - DIGEST..].try_into().expect("link width");
        let Ok(Some(payload)) = frame_envelope(&header, previous, Error::Corrupt { offset: start })
        else {
            return Ok(false);
        };
        let Ok(len) = frame_len(payload) else {
            return Ok(false);
        };
        if len > bound - start {
            return Ok(false);
        }
        let mut checksum = frame_digest();
        checksum.update(&header);
        let mut bytes = [0; 4096];
        let mut offset = start + HEADER as u64;
        let end = offset + payload;
        while offset < end {
            let count = (end - offset).min(bytes.len() as u64) as usize;
            self.read_tail(offset, &mut bytes[..count])?;
            checksum.update(&bytes[..count]);
            offset += count as u64;
        }
        let mut digest = [0; DIGEST];
        self.read_tail(end, &mut digest)?;
        if checksum.finalize().as_bytes() != &digest {
            return Ok(false);
        }
        check_version(&header)?;
        Ok(true)
    }

    fn replay_frame(&mut self, bound: u64) -> Result<bool, Error> {
        let remaining = bound - self.end;
        let corrupt = Error::Corrupt { offset: self.end };
        let mut header = [0; HEADER];
        let count = remaining.min(HEADER as u64) as usize;
        self.log.read_exact(&mut header[..count])?;
        let payload = frame_envelope(&header[..count], &self.previous, corrupt)?;
        let version = check_version(&header[..count])?;
        let Some(payload) = payload else {
            return Ok(false);
        };
        if payload < Record::<u64>::MIN_ENCODED_LEN as u64 {
            return Err(corrupt);
        }
        if count < HEADER {
            return Ok(false);
        }
        let len = frame_len(payload).map_err(|_| corrupt)?;
        if len > remaining {
            return Ok(false);
        }

        let mut projection = [0; Record::<u64>::MAX];
        let projection = &mut projection[..payload.min(Record::<u64>::MAX as u64) as usize];
        self.log.read_exact(projection)?;
        let mut input = Reader::new(projection);
        let record = if version == LEGACY_VERSION {
            Record::<u16>::decode(&mut input).map(|record| record.map_position(u64::from))
        } else {
            Record::<u64>::decode(&mut input)
        }
        .map_err(|_| Error::Projection)?;
        let consumed = projection.len() - input.remaining();
        let models_len = payload - consumed as u64;
        if !models_len.is_multiple_of(DIGEST as u64) {
            return Err(Error::Projection);
        }
        let count = models_len / DIGEST as u64;
        let mut models = Vec::new();
        let model_bytes = if let Some(prior) = self.index.get(&record.id) {
            if prior.record != record || prior.models.len() as u64 != count {
                return Err(Error::Conflict);
            }
            None
        } else {
            let bytes = self.index.reserve(count, self.limits.index_bytes)?;
            reserve(
                &mut models,
                usize::try_from(count).map_err(|_| Error::Overflow)?,
            )?;
            Some(bytes)
        };
        let prior = self.index.get(&record.id);
        let mut checksum = frame_digest();
        for bytes in [&header[..], &projection[..consumed]] {
            checksum.update(bytes);
            self.digest.update(bytes);
        }
        let mut model_input = input.remaining_bytes().chain(&mut self.log);
        for index in 0..count {
            let mut id = [0; DIGEST];
            model_input.read_exact(&mut id)?;
            if let Some(prior) = prior {
                if prior.models[index as usize] != id {
                    return Err(Error::Conflict);
                }
            } else {
                models.push(id);
            }
            checksum.update(&id);
            self.digest.update(&id);
        }
        let mut digest = [0; DIGEST];
        self.log.read_exact(&mut digest)?;
        if checksum.finalize().as_bytes() != &digest {
            return Err(corrupt);
        }
        record.validate()?;
        if let Some(bytes) = model_bytes {
            self.index.push(
                Event {
                    record,
                    models: models.into_boxed_slice(),
                },
                bytes,
            );
        }
        self.digest.update(&digest);
        self.previous = digest;
        self.end += len;
        Ok(true)
    }
}

#[cfg(unix)]
impl Drop for Store {
    fn drop(&mut self) {
        let _ = self.log.unlock();
    }
}

#[cfg(unix)]
fn file_len(file: Option<&File>) -> Result<u64, Error> {
    file.map_or(Ok(0), |file| Ok(file.metadata()?.len()))
}

#[cfg(unix)]
fn unix_identity(file: &File) -> io::Result<(u64, u64)> {
    let metadata = file.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

fn frame_len(payload: u64) -> Result<u64, Error> {
    extent(1, payload, (HEADER + DIGEST) as u64)
}

fn frame_envelope(header: &[u8], previous: &Hash, corrupt: Error) -> Result<Option<u64>, Error> {
    let magic_bytes = header.len().min(MAGIC.len());
    if header[..magic_bytes] != MAGIC[..magic_bytes] {
        return Err(corrupt);
    }
    let version_end = MAGIC.len() + size_of::<u16>();
    let length_end = version_end + size_of::<u64>();
    if header.len() < length_end {
        return Ok(None);
    }
    let payload = u64::from_le_bytes(
        header[version_end..length_end]
            .try_into()
            .expect("length width"),
    );
    let complement_end = length_end + size_of::<u64>();
    let available = header.len().min(complement_end);
    if header[length_end..available] != (!payload).to_le_bytes()[..available - length_end] {
        return Err(corrupt);
    }
    // The link detects a removed or reordered whole frame as well as damaged
    // bytes in the header. Check even the available prefix of a torn link.
    if header.len() > complement_end
        && header[complement_end..] != previous[..header.len() - complement_end]
    {
        return Err(corrupt);
    }
    Ok(Some(payload))
}

fn check_version(header: &[u8]) -> Result<u16, Error> {
    let start = MAGIC.len();
    let bytes = header.get(start..).unwrap_or_default();
    let prefix = &bytes[..bytes.len().min(size_of::<u16>())];
    [LEGACY_VERSION, VERSION]
        .into_iter()
        .find(|version| version.to_le_bytes().starts_with(prefix))
        .ok_or(Error::Version)
}

#[cfg(windows)]
fn checkpoint_journal(dir: &Directory) -> Result<Journal<'_>, Error> {
    let (journal, _) = Journal::open_with_allowance(
        dir,
        &Name::text(REDO)?,
        &Name::text(CHECKPOINT)?,
        nacre_host::publish::StorageAllowance::UNLIMITED,
        |length| {
            if length != CHECKPOINT_BYTES as u64 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(())
        },
        &mut |_| Ok(()),
    )
    .map_err(checkpoint_error)?;
    Ok(journal)
}

#[cfg(windows)]
fn checkpoint_error(error: PublishError) -> Error {
    if error.error.kind() == io::ErrorKind::InvalidData {
        Error::Corrupt { offset: 0 }
    } else {
        error.error.into()
    }
}

#[cfg(windows)]
fn existing(dir: &Directory, name: &str) -> Result<Option<Log>, Error> {
    match dir.open_read(&Name::text(name)?, ReaderShare::Pinned) {
        Ok(file) => Ok(Some(Log::new(file))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn file_len(file: Option<&Log>) -> Result<u64, Error> {
    file.map_or(Ok(0), |file| Ok(file.file.stamp()?.length))
}

#[cfg(windows)]
struct Log {
    file: PinnedFile,
    position: u64,
}

#[cfg(windows)]
impl Log {
    fn new(file: PinnedFile) -> Self {
        Self { file, position: 0 }
    }

    fn set_len(&self, length: u64) -> io::Result<()> {
        self.file.io().set_len(length)
    }

    fn sync_all(&self) -> io::Result<()> {
        self.file.io().flush()
    }
}

#[cfg(windows)]
impl Read for Log {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let available = self.file.stamp()?.length.saturating_sub(self.position);
        let count = (bytes.len() as u64).min(available) as usize;
        self.file
            .io()
            .read_exact_at(self.position, &mut bytes[..count])?;
        self.position += count as u64;
        Ok(count)
    }
}
