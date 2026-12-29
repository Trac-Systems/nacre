//! A filing authenticates one item against a mined sibling. The sibling
//! contributes no chainwork, and its actions and later edits never run.
use super::*;
use crate::{BlockVersion, HeaderEnvelope};
use body::{BodyBounds, Item};
use nacre_codec::{Error, ListProof};
use nacre_exam::{CatalogReadBudget, DRAW_ROWS, Draw};
use nacre_ledger::{
    BlockContext, BlockKind, CompactFiling, MinedSibling, SettlementParameters,
    verify_mining_score_rows,
};
use nacre_rules::grants::ScoreRows;
use nacre_rules::outcome::Band;
use scoring::Job;
use std::{
    io::{self, BufReader, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

const USAGE_FILE: &str = "dispute-usage.v1";
#[cfg(not(windows))]
const USAGE_STAGE: &str = "dispute-usage.pending";
const WINDOW_NS: u128 = Duration::from_secs(60).as_nanos();
const USAGE_HEADER: usize = size_of::<u128>() + 2 * size_of::<u64>();
const USAGE_ENTRY: usize = size_of::<Hash>() + size_of::<u128>();
const USAGE_CHECKSUM: usize = size_of::<Hash>();
const USAGE_GENERATION: usize = size_of::<u64>();
const USAGE_CHECKED_OVERHEAD: usize = USAGE_GENERATION + USAGE_CHECKSUM;
const USAGE_MEMORY: Failure = Failure::StagingCapacity("dispute usage memory");
const USAGE_DISK: Failure = Failure::StagingCapacity("dispute usage disk space");

enum Clock {
    System(Instant),
    Fixture(fn() -> u128),
    #[cfg(test)]
    TestSystem {
        wall: fn() -> u128,
        elapsed: fn() -> u128,
    },
}

impl Clock {
    fn new(fixture: Option<fn() -> u128>) -> Self {
        fixture.map_or_else(|| Self::System(Instant::now()), Self::Fixture)
    }

    fn monotonic(&self) -> u128 {
        match self {
            Self::System(opened) => opened.elapsed().as_nanos(),
            Self::Fixture(now) => now(),
            #[cfg(test)]
            Self::TestSystem { elapsed, .. } => elapsed(),
        }
    }

    fn wall(&self) -> Result<u128> {
        match self {
            Self::System(_) => SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|time| time.as_nanos())
                .map_err(|_| Failure::Invalid("dispute clock")),
            Self::Fixture(now) => Ok(now()),
            #[cfg(test)]
            Self::TestSystem { wall, .. } => Ok(wall()),
        }
    }
}

type Total = (Hash, u128);

#[derive(Clone, Copy)]
struct Deadline {
    wall: u128,
    monotonic: u128,
}

#[derive(Clone, Copy)]
struct SavedWindow {
    deadline: Deadline,
    generation: u64,
}

#[derive(Default)]
struct Window {
    saved: Option<SavedWindow>,
    peers: Vec<Total>,
    targets: Vec<Total>,
}

fn read_fixed<T: Decode, const N: usize>(
    input: &mut impl Read,
    checksum: &mut blake3::Hasher,
) -> Result<T> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    checksum.update(&bytes);
    Ok(T::decode_exact(&bytes)?)
}

fn check_usage_capacity(bytes: u128, available: u128, failure: Failure) -> Result<()> {
    if bytes > available {
        return Err(failure);
    }
    Ok(())
}

fn check_usage_memory(bytes: usize) -> Result<()> {
    let available = nacre_host::available_memory().map_err(|_| USAGE_MEMORY)?;
    check_usage_capacity(bytes as u128, u128::from(available), USAGE_MEMORY)
}

fn usage_write_error(error: io::Error) -> Failure {
    if error.kind() == io::ErrorKind::StorageFull {
        USAGE_DISK
    } else {
        error.into()
    }
}

fn snapshot_error(reason: &'static str) -> Failure {
    io::Error::new(io::ErrorKind::InvalidData, reason).into()
}

fn snapshot_size(peers: usize, targets: usize) -> Option<usize> {
    peers
        .checked_add(targets)?
        .checked_mul(USAGE_ENTRY)?
        .checked_add(USAGE_HEADER + USAGE_CHECKED_OVERHEAD)
}

fn matches_snapshot_size(bytes: u64, extra: usize) -> bool {
    let overhead = (USAGE_HEADER + extra) as u64;
    let entry = USAGE_ENTRY as u64;
    bytes >= overhead + 2 * entry && (bytes - overhead).is_multiple_of(entry)
}

fn valid_snapshot_size(bytes: u64) -> bool {
    // The Windows journal verifies the entire retained generation, including
    // older snapshots. On Unix an older snapshot has no integrity record.
    matches_snapshot_size(bytes, USAGE_CHECKED_OVERHEAD)
        || (cfg!(windows) && matches_snapshot_size(bytes, 0))
}

impl Window {
    fn active(&self, now: u128) -> Option<Deadline> {
        self.saved
            .map(|saved| saved.deadline)
            .filter(|deadline| now < deadline.monotonic)
    }

    fn read(
        file: impl Read,
        bytes: u64,
        clock: &Clock,
        known: [Option<SavedWindow>; 2],
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Self> {
        if let Some(reads) = reads {
            let capacity = Failure::StagingCapacity("dispute usage reads");
            let bytes = usize::try_from(bytes).map_err(|_| capacity)?;
            reads
                .charge(bytes)
                .map_err(|_| Failure::StagingCapacity("dispute usage reads"))?;
        }
        let mut input = BufReader::new(file);
        let mut checksum = blake3::Hasher::new();
        let wall = read_fixed::<u128, 16>(&mut input, &mut checksum)?;
        let peers = read_fixed::<u64, 8>(&mut input, &mut checksum)?;
        let targets = read_fixed::<u64, 8>(&mut input, &mut checksum)?;
        let has_checksum = matches_snapshot_size(bytes, USAGE_CHECKED_OVERHEAD);
        let extra = if has_checksum {
            USAGE_CHECKED_OVERHEAD
        } else {
            0
        };
        let rows = (bytes - (USAGE_HEADER + extra) as u64) / USAGE_ENTRY as u64;
        if peers == 0 || targets == 0 || peers.checked_add(targets) != Some(rows) {
            return Err(snapshot_error("dispute usage length"));
        }
        let generation = if has_checksum {
            let generation = read_fixed::<u64, 8>(&mut input, &mut checksum)?;
            if generation == 0 {
                return Err(snapshot_error("dispute usage generation"));
            }
            generation
        } else {
            // Only snapshots already verified by the Windows journal can use this format.
            0
        };

        // A failed publish can leave either generation visible. Reuse its
        // original monotonic deadline even if wall time has moved.
        let now = clock.monotonic();
        let deadline = match known
            .into_iter()
            .flatten()
            .find(|saved| saved.generation == generation)
        {
            Some(saved) => saved.deadline,
            None => Deadline {
                wall,
                monotonic: now.saturating_add(wall.saturating_sub(clock.wall()?)),
            },
        };
        let keep = now < deadline.monotonic;
        if keep {
            let demand = usize::try_from(rows)
                .ok()
                .and_then(|rows| rows.checked_mul(size_of::<Total>()))
                .ok_or(USAGE_MEMORY)?;
            check_usage_memory(demand)?;
        }
        let mut read_totals = |count| -> Result<Vec<Total>> {
            let mut rows = Vec::new();
            if keep {
                let count = usize::try_from(count).map_err(|_| USAGE_MEMORY)?;
                nacre_host::alloc::try_reserve_exact(&mut rows, count).map_err(|_| USAGE_MEMORY)?;
            }
            let mut previous = None;
            for _ in 0..count {
                let key = read_fixed::<Hash, 32>(&mut input, &mut checksum)?;
                let used = read_fixed::<u128, 16>(&mut input, &mut checksum)?;
                if used == 0 || previous.is_some_and(|previous| previous >= key) {
                    return Err(snapshot_error("dispute usage entry"));
                }
                previous = Some(key);
                if keep {
                    rows.push((key, used));
                }
            }
            Ok(rows)
        };
        let peers = read_totals(peers)?;
        let targets = read_totals(targets)?;
        let checksum = checksum.finalize();
        if has_checksum {
            let mut expected = [0; USAGE_CHECKSUM];
            input.read_exact(&mut expected)?;
            if checksum != expected {
                return Err(snapshot_error("dispute usage checksum"));
            }
        }
        if input.read(&mut [0])? != 0 {
            return Err(snapshot_error("dispute usage length"));
        }

        let mut window = Self {
            saved: Some(SavedWindow {
                deadline,
                generation,
            }),
            ..Self::default()
        };
        if window.active(clock.monotonic()).is_some() {
            window.peers = peers;
            window.targets = targets;
        }
        Ok(window)
    }
}

struct Debit {
    at: usize,
    key: Hash,
    present: bool,
}

impl Debit {
    fn find(rows: &[Total], key: Hash) -> Self {
        let (at, present) = match rows.binary_search_by_key(&key, |row| row.0) {
            Ok(at) => (at, true),
            Err(at) => (at, false),
        };
        Self { at, key, present }
    }

    fn used(&self, rows: &[Total]) -> u128 {
        if self.present { rows[self.at].1 } else { 0 }
    }

    fn len(&self, rows: &[Total]) -> usize {
        rows.len() + usize::from(!self.present)
    }

    fn growth(&self, rows: &Vec<Total>) -> Result<usize> {
        let len = self.len(rows);
        if len <= rows.capacity() {
            return Ok(0);
        }
        rows.capacity()
            .checked_mul(2)
            .map(|capacity| capacity.max(len))
            .ok_or(USAGE_MEMORY)
    }

    fn encode(&self, rows: &[Total], used: u128, out: &mut Vec<u8>) {
        let (before, after) = rows.split_at(self.at);
        for &(key, total) in before
            .iter()
            .chain(std::iter::once(&(self.key, used)))
            .chain(&after[usize::from(self.present)..])
        {
            key.encode(out);
            total.encode(out);
        }
    }

    fn apply(self, rows: &mut Vec<Total>, used: u128) {
        if self.present {
            rows[self.at].1 = used;
        } else {
            rows.insert(self.at, (self.key, used));
        }
    }
}

// The chain writer lease also owns this local file. A single replacement
// commits both totals before any scoring can consume the charged work.
pub(super) struct Meter {
    writer: Option<(PathBuf, Clock)>,
    window: Window,
    reload: Option<SavedWindow>,
    #[cfg(any(test, feature = "fixture-replay"))]
    interrupt_next_write: bool,
}

impl Meter {
    pub fn open(
        dir: &Path,
        fixture_clock: Option<fn() -> u128>,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Self> {
        Self::open_with_clock(dir, Clock::new(fixture_clock), reads)
    }

    fn open_with_clock(
        dir: &Path,
        clock: Clock,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Self> {
        let window = Self::load(dir, &clock, [None; 2], reads)?;
        Ok(Self {
            writer: Some((dir.to_owned(), clock)),
            window,
            reload: None,
            #[cfg(any(test, feature = "fixture-replay"))]
            interrupt_next_write: false,
        })
    }

    pub fn inspection() -> Self {
        Self {
            writer: None,
            window: Window::default(),
            reload: None,
            #[cfg(any(test, feature = "fixture-replay"))]
            interrupt_next_write: false,
        }
    }

    pub fn usage(&self, peer: Hash, target: Hash) -> Result<coordinator::DisputeUsage> {
        let (_, clock) = self.writer.as_ref().ok_or(Failure::Unsupported)?;
        if self.reload.is_some() {
            return Err(Failure::Pending);
        }
        let window = &self.window;
        if window.active(clock.monotonic()).is_none() {
            return Ok(coordinator::DisputeUsage::default());
        }
        Ok(coordinator::DisputeUsage {
            peer: Debit::find(&window.peers, peer).used(&window.peers),
            target: Debit::find(&window.targets, target).used(&window.targets),
        })
    }

    #[cfg(any(test, feature = "fixture-replay"))]
    pub fn interrupt_next_write(&mut self) {
        self.interrupt_next_write = true;
    }

    pub fn charge(&mut self, peer: Hash, target: Hash, cost: u128, limit: u128) -> Result<()> {
        let (dir, clock) = self.writer.as_ref().ok_or(Failure::Unverified)?;
        if let Some(attempted) = self.reload {
            self.window.peers = Vec::new();
            self.window.targets = Vec::new();
            self.window = Self::load(dir, clock, [Some(attempted), self.window.saved], &mut None)?;
            self.reload = None;
        }
        let window = &mut self.window;
        let now = clock.monotonic();
        let active = window.active(now);
        if active.is_none() {
            window.peers = Vec::new();
            window.targets = Vec::new();
        }
        let peer = Debit::find(&window.peers, peer);
        let target = Debit::find(&window.targets, target);
        let next = coordinator::DisputeUsage {
            peer: peer.used(&window.peers),
            target: target.used(&window.targets),
        }
        .checked_charge(cost, limit)?;
        if cost == 0 {
            return Ok(());
        }

        let deadline = match active {
            Some(deadline) => deadline,
            None => {
                let expires = |now: u128| {
                    now.checked_add(WINDOW_NS)
                        .ok_or(Failure::Invalid("dispute clock"))
                };
                Deadline {
                    wall: expires(clock.wall()?)?,
                    monotonic: expires(now)?,
                }
            }
        };
        let peers = peer.len(&window.peers);
        let targets = target.len(&window.targets);
        let bytes = snapshot_size(peers, targets).ok_or(USAGE_MEMORY)?;
        let growth = [peer.growth(&window.peers)?, target.growth(&window.targets)?];
        check_usage_memory(debit_memory(bytes, growth)?)?;
        #[cfg(not(windows))]
        Self::check_disk(dir, bytes)?;

        for (rows, capacity) in [&mut window.peers, &mut window.targets]
            .into_iter()
            .zip(growth)
        {
            nacre_host::alloc::try_reserve_exact(rows, capacity.saturating_sub(rows.len()))
                .map_err(|_| USAGE_MEMORY)?;
        }
        let mut raw = Vec::new();
        nacre_host::alloc::try_reserve_exact(&mut raw, bytes).map_err(|_| USAGE_MEMORY)?;
        let generation = window
            .saved
            .map_or(0, |saved| saved.generation)
            .checked_add(1)
            .ok_or(Failure::Invalid("dispute usage generation overflow"))?;
        deadline.wall.encode(&mut raw);
        (peers as u64).encode(&mut raw);
        (targets as u64).encode(&mut raw);
        generation.encode(&mut raw);
        peer.encode(&window.peers, next.peer, &mut raw);
        target.encode(&window.targets, next.target, &mut raw);
        raw.extend_from_slice(blake3::hash(&raw).as_bytes());
        let saved = SavedWindow {
            deadline,
            generation,
        };

        // A failed barrier can leave the replacement visible. Reconcile it
        // before admitting further work, without scoring the failed debit.
        self.reload = Some(saved);
        Self::save(dir, &raw, || {
            #[cfg(any(test, feature = "fixture-replay"))]
            if std::mem::take(&mut self.interrupt_next_write) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        })?;
        window.saved = Some(saved);
        peer.apply(&mut window.peers, next.peer);
        target.apply(&mut window.targets, next.target);
        self.reload = None;
        Ok(())
    }

    #[cfg(not(windows))]
    fn load(
        dir: &Path,
        clock: &Clock,
        known: [Option<SavedWindow>; 2],
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Window> {
        use std::fs;
        match fs::remove_file(dir.join(USAGE_STAGE)) {
            Ok(()) => fs::File::open(dir)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let file = match fs::File::open(dir.join(USAGE_FILE)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Window::default()),
            Err(error) => return Err(error.into()),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() || !valid_snapshot_size(metadata.len()) {
            return Err(snapshot_error("dispute usage file"));
        }
        Window::read(file, metadata.len(), clock, known, reads)
    }

    #[cfg(unix)]
    fn check_disk(dir: &Path, bytes: usize) -> Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let unit = {
            let directory = std::fs::File::open(dir)?;
            nacre_host::publish::allocation_unit(&directory)?.get()
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let unit = 1;
        let available = nacre_store::available_disk_bytes(dir)
            .map_err(|_| USAGE_DISK)?
            .ok_or(USAGE_DISK)?;
        check_snapshot_disk(bytes, unit, available)
    }

    #[cfg(not(any(unix, windows)))]
    fn check_disk(_: &Path, _: usize) -> Result<()> {
        Err(Failure::Unsupported)
    }

    #[cfg(not(windows))]
    fn save(dir: &Path, raw: &[u8], before_publish: impl FnOnce() -> io::Result<()>) -> Result<()> {
        use std::{fs, io::Write};

        let stage = dir.join(USAGE_STAGE);
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&stage).map_err(usage_write_error)?;
        let saved = (|| {
            file.write_all(raw)?;
            file.sync_all()?;
            before_publish()?;
            fs::rename(&stage, dir.join(USAGE_FILE))?;
            fs::File::open(dir)?.sync_all()
        })();
        if saved.is_err()
            && let Err(error) = fs::remove_file(stage)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error.into());
        }
        saved.map_err(usage_write_error)
    }

    #[cfg(windows)]
    fn load(
        dir: &Path,
        clock: &Clock,
        known: [Option<SavedWindow>; 2],
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Window> {
        use archive::windows;
        let directory = windows::Directory::open_private(&windows::absolute_path(dir)?)?;
        windows::recover_named(&directory, USAGE_FILE, valid_snapshot_size)?;
        let name = windows::Name::text(USAGE_FILE)?;
        if directory.probe(&name)?.is_none() {
            return Ok(Window::default());
        }
        let file =
            windows::open_verified_entry_metered(&directory, &name, valid_snapshot_size, reads)??;
        let bytes = file.stamp()?.length;
        Window::read(file, bytes, clock, known, reads)
    }

    #[cfg(windows)]
    fn save(dir: &Path, raw: &[u8], before_publish: impl FnOnce() -> io::Result<()>) -> Result<()> {
        use archive::windows;
        use nacre_host::windows::commit::{Barrier, Operation};
        let directory = windows::Directory::open_private(&windows::absolute_path(dir)?)?;
        let name = windows::Name::text(USAGE_FILE)?;
        let mut journal =
            windows::journal(&directory, &name, valid_snapshot_size).map_err(usage_write_error)?;
        let mut before_publish = Some(before_publish);
        journal
            .commit(raw, raw.len() as u64, false, |_| Ok(()), &mut |at| {
                if at == Barrier::Before(Operation::WriteIntent)
                    && let Some(stop) = before_publish.take()
                {
                    stop()?;
                }
                Ok(())
            })
            .map_err(|error| usage_write_error(error.into()))?;
        Ok(())
    }
}

fn debit_memory(bytes: usize, growth: [usize; 2]) -> Result<usize> {
    growth[0]
        .checked_add(growth[1])
        .and_then(|rows| rows.checked_mul(size_of::<Total>()))
        .and_then(|heap| heap.checked_add(bytes))
        .ok_or(USAGE_MEMORY)
}

#[cfg(unix)]
fn check_snapshot_disk(bytes: usize, unit: u64, available: u128) -> Result<()> {
    let unit = u128::from(unit);
    let rounded = (bytes as u128).div_ceil(unit) * unit;
    check_usage_capacity(rounded, available, USAGE_DISK)
}

#[cfg(test)]
mod usage_tests {
    use super::*;
    use std::{cell::Cell, fs};

    const PEER: Hash = [1; 32];
    const TARGET: Hash = [2; 32];
    const SECOND: u128 = Duration::from_secs(1).as_nanos();

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "nacre-dispute-usage-{}-{}",
                std::process::id(),
                nacre_crypto::private_sample_word().unwrap()
            ));
            archive::private_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    thread_local! {
        static WALL: Cell<u128> = const { Cell::new(0) };
        static ELAPSED: Cell<u128> = const { Cell::new(0) };
    }

    fn controlled_clock() -> Clock {
        Clock::TestSystem {
            wall: || WALL.get(),
            elapsed: || ELAPSED.get(),
        }
    }

    #[test]
    fn dispute_usage_starts_after_clock_correction() {
        let scratch = Scratch::new();
        WALL.set(1000 * SECOND);
        ELAPSED.set(0);
        let mut meter = Meter::open_with_clock(&scratch.0, controlled_clock(), &mut None).unwrap();
        meter.charge(PEER, TARGET, 0, 0).unwrap();
        assert!(!scratch.0.join(USAGE_FILE).try_exists().unwrap());
        ELAPSED.set(10 * SECOND);
        WALL.set(1100 * SECOND);
        meter.charge(PEER, TARGET, 3, 3).unwrap();
        drop(meter);

        for (now, expected) in [
            (1101 * SECOND, 3),
            (1160 * SECOND - 1, 3),
            (1160 * SECOND, 0),
        ] {
            WALL.set(now);
            let mut reopened = Meter::open(&scratch.0, Some(|| WALL.get()), &mut None).unwrap();
            let usage = reopened.usage(PEER, TARGET).unwrap();
            assert_eq!(
                (usage.peer, usage.target),
                (expected, expected),
                "wall time {now}"
            );
            if expected != 0 {
                for (peer, target) in [(PEER, [3; 32]), ([4; 32], TARGET)] {
                    assert!(matches!(
                        reopened.charge(peer, target, 1, 3),
                        Err(Failure::RateLimited)
                    ));
                }
            } else {
                reopened.charge(PEER, TARGET, 3, 3).unwrap();
            }
        }
    }

    #[test]
    fn dispute_usage_keeps_monotonic_deadline_through_failed_writes() {
        let scratch = Scratch::new();
        WALL.set(1000 * SECOND);
        ELAPSED.set(0);
        let mut meter = Meter::open_with_clock(&scratch.0, controlled_clock(), &mut None).unwrap();
        meter.charge(PEER, TARGET, 3, 3).unwrap();
        let file = scratch.0.join(USAGE_FILE);
        let stored = fs::read(&file).unwrap();

        WALL.set(2000 * SECOND);
        ELAPSED.set(WINDOW_NS - 1);
        let usage = meter.usage(PEER, TARGET).unwrap();
        assert_eq!((usage.peer, usage.target), (3, 3));
        meter.interrupt_next_write();
        assert!(
            matches!(meter.charge(PEER, TARGET, 1, 4), Err(Failure::Io(error)) if error.kind() == io::ErrorKind::Interrupted)
        );
        assert_eq!(fs::read(&file).unwrap(), stored);
        assert!(matches!(
            meter.charge(PEER, TARGET, 1, 3),
            Err(Failure::RateLimited)
        ));
        assert_eq!(meter.usage(PEER, TARGET).unwrap(), usage);

        // Wall time returns to the first debit's start. The next attempted
        // snapshot has the same wall deadline and totals as the old one.
        WALL.set(1000 * SECOND);
        ELAPSED.set(WINDOW_NS);
        assert_eq!(
            meter.usage(PEER, TARGET).unwrap(),
            coordinator::DisputeUsage::default()
        );
        meter.interrupt_next_write();
        assert!(
            matches!(meter.charge(PEER, TARGET, 3, 3), Err(Failure::Io(error)) if error.kind() == io::ErrorKind::Interrupted)
        );
        assert_eq!(fs::read(&file).unwrap(), stored);
        meter.charge(PEER, TARGET, 2, 3).unwrap();
        let usage = meter.usage(PEER, TARGET).unwrap();
        assert_eq!((usage.peer, usage.target), (2, 2));
    }

    #[cfg(unix)]
    #[test]
    fn dispute_usage_rejects_snapshot_bit_errors() {
        let scratch = Scratch::new();
        let mut meter = Meter::open(&scratch.0, Some(|| SECOND), &mut None).unwrap();
        meter.charge(PEER, TARGET, 3, 3).unwrap();
        drop(meter);
        let file = scratch.0.join(USAGE_FILE);
        let intact = fs::read(&file).unwrap();
        let entries = USAGE_HEADER + USAGE_GENERATION;
        for byte in [
            entries + 32,
            entries + USAGE_ENTRY + 32,
            0,
            16,
            USAGE_HEADER,
            entries,
            intact.len() - 1,
        ] {
            let mut bytes = intact.clone();
            bytes[byte] ^= 2;
            fs::write(&file, bytes).unwrap();
            for wall_time in [SECOND + 1, SECOND + WINDOW_NS + 1] {
                WALL.set(wall_time);
                let reopened = Meter::open(&scratch.0, Some(|| WALL.get()), &mut None);
                assert!(
                    matches!(reopened, Err(Failure::Io(error)) if error.kind() == io::ErrorKind::InvalidData),
                    "damaged byte {byte}, wall time {wall_time}"
                );
            }
        }
        // The previous Unix format has no checksum from which to verify its totals.
        let mut legacy = intact[..USAGE_HEADER].to_vec();
        legacy.extend_from_slice(&intact[entries..intact.len() - USAGE_CHECKSUM]);
        fs::write(&file, legacy).unwrap();
        let reopened = Meter::open(&scratch.0, Some(|| SECOND + 1), &mut None);
        assert!(
            matches!(reopened, Err(Failure::Io(error)) if error.kind() == io::ErrorKind::InvalidData)
        );

        fs::write(file, intact).unwrap();
        let reopened = Meter::open(&scratch.0, Some(|| SECOND + 1), &mut None).unwrap();
        let usage = reopened.usage(PEER, TARGET).unwrap();
        assert_eq!((usage.peer, usage.target), (3, 3));
    }

    #[cfg(windows)]
    #[test]
    fn dispute_usage_loads_legacy_verified_journal() {
        let scratch = Scratch::new();
        let mut raw = Vec::new();
        (SECOND + WINDOW_NS).encode(&mut raw);
        1u64.encode(&mut raw);
        1u64.encode(&mut raw);
        PEER.encode(&mut raw);
        3u128.encode(&mut raw);
        TARGET.encode(&mut raw);
        3u128.encode(&mut raw);
        Meter::save(&scratch.0, &raw, || Ok(())).unwrap();
        let mut reopened = Meter::open(&scratch.0, Some(|| SECOND + 1), &mut None).unwrap();
        let usage = reopened.usage(PEER, TARGET).unwrap();
        assert_eq!((usage.peer, usage.target), (3, 3));
        reopened.charge(PEER, TARGET, 1, 4).unwrap();
        drop(reopened);
        assert_eq!(
            fs::metadata(scratch.0.join(USAGE_FILE)).unwrap().len(),
            snapshot_size(1, 1).unwrap() as u64
        );
        let reopened = Meter::open(&scratch.0, Some(|| SECOND + 2), &mut None).unwrap();
        let usage = reopened.usage(PEER, TARGET).unwrap();
        assert_eq!((usage.peer, usage.target), (4, 4));
    }

    #[cfg(windows)]
    #[test]
    fn dispute_usage_windows_journal_capacity() {
        use archive::windows;
        use nacre_host::windows::commit::{CommitOptions, StorageAllowance};

        for (extra_allocation, delta, entries) in [
            (0, -1, 1),
            (0, 0, 1),
            (0, 1, 1),
            (0, 0, 0),
            (1, -1, 1),
            (1, 0, 1),
            (1, 1, 1),
        ] {
            let scratch = Scratch::new();
            let directory = windows::Directory::open_private(&scratch.0).unwrap();
            let unit = windows::disk_budget(&directory)
                .unwrap()
                .measure()
                .unwrap()
                .allocation_unit
                .get();
            let name = windows::Name::text(USAGE_FILE).unwrap();
            let mut journal = windows::journal(&directory, &name, valid_snapshot_size).unwrap();
            let targets = 1 + extra_allocation * (unit as usize).div_ceil(USAGE_ENTRY);
            let payload = vec![0; snapshot_size(1, targets).unwrap()];
            let length = payload.len() as u64;
            let redo = journal.planned_redo_size(length).unwrap();
            assert!(redo > length);
            let units = redo.div_ceil(unit) + length.div_ceil(unit);
            let bytes = (units * unit).checked_add_signed(delta).unwrap();
            let commit = journal.commit_with_allowance(
                payload.as_slice(),
                length,
                CommitOptions {
                    sealed: false,
                    allowance: StorageAllowance { bytes, entries },
                },
                |_| Ok(()),
                &mut |_| Ok(()),
            );
            if delta < 0 || entries == 0 {
                assert_eq!(commit.unwrap_err().error.kind(), io::ErrorKind::StorageFull);
                assert_eq!(journal.generation(), None);
            } else {
                let receipt = commit.unwrap();
                assert_eq!(receipt.charge.allocation_units, units);
                assert_eq!(receipt.charge.entries, 1);
                journal.validate_current().unwrap();
            }
        }
    }
}

pub(super) fn read_proof(proof: &[u8]) -> Result<(Hash, Item, ListProof)> {
    require(proof.len() <= 2648, "proof length")?;
    let mut r = Reader::new(proof);
    crate::require_version(&mut r, 2)?;
    let target = Hash::decode(&mut r)?;
    let item = Item::decode(&mut r)?;
    let path = ListProof::decode_exact(r.remaining_bytes())?;
    Ok((target, item, path))
}

/// 08 §6.5 dispatch predicates decided by the evidence alone, before any
/// target lookup: the row position and the list position it implies.
pub(super) fn evidence_bounds(item: &Item, path: &ListProof) -> bool {
    let migration = item.comparison == 0;
    crate::ComparisonShape::for_header(
        crate::BlockVersion::Prepared,
        None,
        migration,
        u64::from(!migration),
        path.count(),
    )
    .and_then(|shape| shape.locate(path.index()))
    .is_ok_and(|at| at == (item.comparison, u64::from(item.position)))
}

/// 08 §6.5 sibling form under its parent's schedule. Retention and filing
/// read the same body, limits and transactions.
pub(super) struct SiblingBody<'a> {
    pub landing: Option<(Trial, nacre_rules::admission::RegistrationStart)>,
    pub effective: nacre_rules::capacity::Exponents,
    pub promised: u128,
    pub envelope: nacre_rules::capacity::ScoreEnvelope,
    pub limits: nacre_rules::capacity::WireLimits,
    pub body: Body<'a>,
    pub body_matches: bool,
    pub comparisons: u64,
    terms: SettlementParameters,
}

impl<'a> SiblingBody<'a> {
    pub fn read<D>(
        env: &Environment,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        net: Net,
        framed: &HeaderEnvelope,
        input: &'a BlockInput,
        prepared: Option<&upgrade::Prepared<D>>,
    ) -> Result<Self> {
        use policy1::{
            landing::check_span,
            transition::{DecodePath, DecodedBody, intersect_wire},
        };

        let header = framed.fields();
        let rules = &parent.rules;
        let transition = prepared.is_some();
        let path = DecodePath::select(framed, order.active(), rules, prepared, net.fork_id())?;
        let landing = if transition || header.item_count == 0 {
            None
        } else {
            order.landing()?
        };
        let window = if framed.version() == BlockVersion::Active
            && let Some((trial, _)) = landing
        {
            Some(
                parent
                    .windows
                    .get(&trial.heights.a)
                    .ok_or(Failure::Pending)?,
            )
        } else {
            None
        };
        let schedule = window
            .map(|w| {
                w.outcome()
                    .ok_or(Failure::Invalid("active landing schedule"))
            })
            .transpose()?
            .map(|frozen| frozen.schedule());
        let shape =
            order.check_filing_target(framed, transition.then_some(&path.active), schedule)?;
        let live = parent.capacity.exponents();
        let effective = landing.map_or(live, |(_, start)| live.landing(start.frozen));
        let price = parent.parent_delivery;
        let promised = parent.ledger.ledger().promised_bounty_work(header.height)?;
        let mut envelope = nacre_rules::capacity::score_envelope(
            rules.order.capacity().score_unit,
            live,
            effective,
            price.panel,
            price.service,
            promised,
        )?;
        if let Some(window) = window {
            let manifest = env
                .store
                .read_manifest(parent.release.point.model)
                .map_err(|error| env.store_error(error))?;
            (_, envelope) = window.landing_limits(parent, &manifest, promised, envelope)?;
        }
        let starts = if transition {
            BTreeMap::new()
        } else {
            order
                .registrations()?
                .into_iter()
                .map(|(trial, terms)| (trial.heights.a, terms))
                .collect()
        };
        let mut limits = order.sibling_wire_limits(header, transition)?;
        if transition {
            limits = intersect_wire(limits, path.rules.order.capacity().wire_limits(live, []));
        }
        let bounds = BodyBounds {
            live: limits,
            landing: landing.map(|_| limits),
            max_edits: envelope.slots.min(shape.comparisons()),
            migration: path.migration,
        };
        let body_matches = header.verify_body_id(&input.body).is_ok();
        let body = if body_matches {
            require(
                input.body.len() as u128 <= limits.body,
                "sibling body bytes",
            )?;
            Body::check_copy_length(input.body.len() as u64, header, limits, framed.version())?;
            let body = match path.decode_sibling_body(&input.body, framed, &starts, bounds)? {
                DecodedBody::Framed(body) => body,
                DecodedBody::Contextual(body) => {
                    check_span(&body, schedule)?;
                    policy1::migration::split_body(body).0
                }
            };
            body.check_sibling_transactions(header, net)?;
            body
        } else {
            Body::authenticate_sibling_body_conflict(
                &input.body,
                header,
                &path.rules,
                &starts,
                &bounds,
                framed.version(),
                &input.payloads,
            )?
            .into_body(Vec::new(), 0)
        };
        Ok(Self {
            landing,
            effective,
            promised,
            envelope,
            limits,
            body,
            body_matches,
            comparisons: shape.comparisons(),
            terms: path.rules.terms,
        })
    }
}

impl policy1::filing::Target {
    /// The mined sibling header under `version`, the header version of the
    /// common parent's terms.
    fn mined_header(
        &self,
        order: &BlockHistory,
        raw: &[u8],
        count: u64,
        version: BlockVersion,
    ) -> Result<(HeaderEnvelope, Net)> {
        use crate::HeaderEnvelope;

        if h(HashContext::BlockHeader, raw) != self.block() {
            return Err(Failure::Pending);
        }
        require(
            raw.len() <= BlockHeader::MAX_ENCODED_LEN,
            "sibling header bytes",
        )?;
        let mut reader = Reader::new(raw);
        let envelope = HeaderEnvelope::read(&mut reader)?;
        require(reader.remaining() == 0, "sibling header trailing bytes")?;
        version.check(envelope.version())?;
        let header = envelope.fields();
        let height = order.height().checked_add(1).ok_or(crate::ARITHMETIC)?;
        let fork = order.fork_at(height);
        require(
            header.height == height
                && header.parent == order.tip_id()
                && header.network == order.network()
                && header.genesis == order.genesis_id()
                && header.fork == fork
                && order.rejection_at(height).is_none(),
            "sibling block domain",
        )?;
        order.check_split(height, header.parent, self.block())?;
        require(header.bond > 0 || !self.backed(), "unbacked filing")?;
        require(header.item_count == count, "filing item count")?;
        let median = u128::from(order.median_at(order.height())?);
        let time = u128::from(header.time_ms);
        require(
            time > median
                && time <= median + u128::from(order.active().parameters.get("BlockDrift")),
            "sibling median time",
        )?;
        require(header.work == order.next_work()?, "sibling difficulty")?;
        envelope.verify_work(&order.next_work_key()?)?;
        let net = Net::new(order.network(), fork)
            .map_err(|_| Failure::Invalid("sibling block domain"))?;
        Ok((envelope, net))
    }

    fn authenticate_sibling<'a, D>(
        &self,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        input: &'a BlockInput,
        envelope: HeaderEnvelope,
        net: Net,
        context: policy1::sibling::Context<'_>,
    ) -> Result<policy1::sibling::Authenticated<'a>> {
        use policy1::sibling::{Backing, Framed};

        let header = envelope.fields();
        let active = &context.path.active;
        require(
            context.path.migration == parent.upgrades.due(header.height).is_some()
                && (context.path.migration || active.rules == order.active().rules)
                && header.rules == active.rules
                && header.parameters == active.parameters.hash()
                && header.pool == active.pool
                && header.guards == active.guards
                && context.path.rules.terms.is_active()
                && order
                    .active()
                    .parameters
                    .same_work_rules(&active.parameters),
            "sibling rule domain",
        )?;
        header.validate_common(&active.parameters, false)?;

        let starts = if context.path.migration {
            BTreeMap::new()
        } else {
            order
                .registrations()?
                .into_iter()
                .map(|(trial, start)| (trial.heights.a, start))
                .collect()
        };
        let bounds = context.bounds(order, parent, header, &starts)?;
        // A BlockBody 8 may list a page whose supplement has its own live
        // PayloadBudget, added to BlockBytes (16 Coverage and availability).
        let page = if envelope.version() == BlockVersion::Founding {
            bounds.live.payload
        } else {
            0
        };
        require(
            u128::from(header.package_bytes)
                <= bounds
                    .live
                    .body
                    .saturating_add(bounds.live.payload)
                    .saturating_add(page)
                && u128::from(header.package_bytes) + header.encoded_len() as u128
                    <= bounds.live.block.saturating_add(page),
            "sibling package bounds",
        )?;
        let framed = Framed::read(
            &input.body,
            header,
            &context.path.rules,
            &starts,
            bounds,
            context.form,
            &input.payloads,
        )?;
        framed.authenticate(
            self,
            envelope,
            &input.header,
            Backing {
                net,
                ledger: &parent.ledger,
                terms: context.path.rules.terms,
                model: parent.release.point.model,
            },
            |id| input.payloads.get(id).map(Vec::as_slice),
        )
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static FAIL_NEXT_CLAIM_WORK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // Generated dispute jobs started on this thread.
    pub(super) static GENERATED_RUNS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub(super) fn compact_target<D>(
    env: &Environment,
    order: &BlockHistory,
    parent: &Snapshot<D>,
    replacement: Option<Hash>,
    filing: CompactFiling<'_>,
) -> Result<policy1::filing::Target> {
    let schedule = order
        .landing()?
        .and_then(|(trial, _)| parent.windows.get(&trial.heights.a))
        .and_then(|window| window.outcome())
        .map(|frozen| frozen.schedule());
    policy1::filing::Target::from_history(env, order, parent, replacement, schedule, filing)
}

pub(super) struct Claim {
    pub index: usize,
    budget: u128,
    models: [Manifest; 2],
    pub(super) terms: SettlementParameters,
    public_proof: Option<Vec<u8>>,
    job: ClaimJob,
}

enum ClaimJob {
    Stored(Item, Box<Job>),
    Generated {
        frozen: Arc<policy1::trial::FrozenTrial>,
        seed: Hash,
        band: Band,
        position: u64,
        ordinal: u32,
        scores: [u64; 2],
        histories: [Vec<u32>; 2],
    },
}

/// The authenticated mined header of a compact filing's sibling with its
/// input, domain and the common parent's manifest.
struct Sibling<'a> {
    input: &'a BlockInput,
    header: HeaderEnvelope,
    net: Net,
    manifest: &'a Manifest,
}

pub(super) fn stored_claim_job_memory() -> u128 {
    // The decoded stored problem and its list/container overhead.
    4 * nacre_exam::ObjectKind::Problem.max_bytes() as u128
}

impl Claim {
    #[allow(clippy::too_many_arguments)]
    pub fn read_compact<D: Clone>(
        env: &Environment,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        input: &BlockInput,
        target: policy1::filing::Target,
        path: &ListProof,
        source: &mut impl CatalogSource,
        memory: capacity::MemoryAllowance,
    ) -> Result<(Self, MinedSibling)> {
        use policy1::{sibling, transition::DecodePath};

        // A founding sibling keeps BlockHeader 8; policy 1 uses version 7.
        let founding = parent.rules.terms.safety().is_some();
        let version = if founding {
            BlockVersion::Founding
        } else {
            BlockVersion::Active
        };
        let (header, net, manifest, memory) = Self::read_mined(
            env,
            order,
            parent,
            input,
            &target,
            path.count(),
            version,
            memory,
        )?;

        // Every founding sibling, including a measured migration at
        // comparison 0, keeps BlockBody 8 and the 1552-row safety shape.
        if founding {
            let (claim, mined) = Self::read_founding(
                env,
                order,
                parent,
                Sibling {
                    input,
                    header,
                    net,
                    manifest: &manifest,
                },
                &target,
                path,
                source,
                memory,
            )?;
            return Ok((claim, mined.ok_or(Failure::Invalid("unbacked filing"))?));
        }
        if target.comparison == 0 {
            let prepared = env
                .prepare_activation(order, parent, net, source)?
                .ok_or(Failure::Invalid("filing migration schedule"))?;
            let decode = DecodePath::select(
                &header,
                order.active(),
                &parent.rules,
                Some(&prepared),
                net.fork_id(),
            )?;
            let transition = if decode.active.rules == order.active().rules {
                prepared.prior.hash()
            } else {
                prepared
                    .success()
                    .ok_or(Failure::Invalid("filing transition"))?
                    .hash()
            };
            let comparison = prepared
                .comparison
                .ok_or(Failure::Invalid("unscored migration"))?;
            let draw = comparison.draw.hash();
            let candidate = comparison.models[1].model_hash();
            let sibling = target.authenticate_sibling(
                order,
                parent,
                input,
                header,
                net,
                sibling::Context {
                    path: &decode,
                    parent_manifest: &manifest,
                    form: sibling::Form::Migration {
                        transition,
                        draw,
                        candidate,
                    },
                },
            )?;
            let job = comparison
                .jobs
                .into_iter()
                .nth(target.position as usize)
                .ok_or(Failure::Invalid("filing migration position"))?;
            let live = parent.capacity.exponents();
            let promised = parent
                .ledger
                .ledger()
                .promised_bounty_work(sibling.header.fields().height)?;
            let budget = replay::score_envelope(parent, live, live, promised)?.live;
            return Self::bind(
                &target,
                path,
                sibling,
                &comparison.draw,
                draw,
                comparison.models,
                decode.rules.terms,
                None,
                |_| Ok(job),
                env.tokenizer.as_deref(),
                memory,
                budget,
            );
        }

        let (trial, _) = order.landing()?.ok_or(Failure::Invalid("filing landing"))?;
        let window = parent
            .windows
            .get(&trial.heights.a)
            .ok_or(Failure::Pending)?;
        let frozen = window.outcome().ok_or(Failure::Pending)?;
        let schedule = frozen.schedule();
        let decode =
            DecodePath::select::<D>(&header, order.active(), &parent.rules, None, net.fork_id())?;
        let sibling = target.authenticate_sibling(
            order,
            parent,
            input,
            header,
            net,
            sibling::Context {
                path: &decode,
                parent_manifest: &manifest,
                form: sibling::Form::Regular(schedule),
            },
        )?;
        let improvement = sibling
            .prefix
            .improvement
            .as_ref()
            .ok_or(Failure::Invalid("filing improvement"))?;
        require(
            window.attempt == attempt(net, trial)
                && (
                    improvement.trial.anchor,
                    improvement.trial.start,
                    improvement.trial.trial,
                ) == (trial.anchor, trial.heights.a, trial.heights.j),
            "filing trial",
        )?;
        let view = parent
            .trial_exams
            .get(&trial.heights.a)
            .and_then(|history| history.view(exam_trial(trial)))
            .ok_or(Failure::Pending)?;
        let anchor = order.block(trial.heights.a - 1).ok_or(Failure::Pending)?;
        require(
            order.height() >= frozen.heights().buried
                && view.trial() == frozen.exam_trial()
                && view.view().base() == frozen.pool()
                && improvement.view == view.view().hash()
                && frozen.binds(anchor.active_rules().rules, anchor.active_rules().pool),
            "frozen filing View",
        )?;
        let draw_input = order.draw_input_at(trial.heights.a)?;
        require(
            (improvement.trial.draw_height, improvement.trial.draw_block)
                == (draw_input.s, draw_input.block_id),
            "filing delay input",
        )?;
        let seed = improvement
            .trial
            .delay
            .verify(&draw_input, anchor.parameters())?
            .hash();
        require(seed == improvement.trial.seed, "filing seed")?;
        let draw = view.draw_with_plan(seed, frozen.plan())?;
        let draw_id = draw.hash();
        let checked_draw = window.check_draw(order, improvement, view.view().hash(), draw_id)?;
        let height = sibling.header.fields().height;
        let live = parent.capacity.exponents();
        let promised = parent.ledger.ledger().promised_bounty_work(height)?;
        let (effective, envelope) = window.landing_limits(
            parent,
            &manifest,
            promised,
            replay::score_envelope(parent, live, live, promised)?,
        )?;
        let (opening, _) = order.opening()?;
        #[cfg(test)]
        replay::callback_tests::at_read("filing compact prefix")?;
        let mut journal = parent.ledger.begin_staggered_height_with_upgrades(
            &parent.rules.terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent: order.tip_id(),
                pool: order.active().pool,
                kind: BlockKind::Improvement {
                    attempt: window.attempt,
                    start_root: window.snapshot.root(),
                },
            },
            Some(attempt(net, opening)),
            None,
            parent.upgrades.retiring(),
        )?;
        let jobs = items::load_jobs(&draw, view, source)?;
        let mut applied = window.apply(
            regular::Landing {
                env,
                parent,
                live: &parent.live_registrations,
                input,
                improvement,
                effective,
                envelope,
                draw: checked_draw,
                through: Some(
                    usize::try_from(target.comparison)
                        .map_err(|_| Failure::Invalid("filing comparison"))?,
                ),
                signal_mask: u32::MAX,
            },
            &mut journal,
            |manifest| items::cost(manifest, &jobs),
        )?;
        envelope.check_work(applied.charge.work, 0)?;
        let after = applied
            .models
            .pop()
            .ok_or(Failure::Invalid("filing prefix"))?;
        let before = applied
            .models
            .pop()
            .ok_or(Failure::Invalid("filing prefix"))?;
        Self::bind(
            &target,
            path,
            sibling,
            &draw,
            draw_id,
            [before, after],
            parent.rules.terms,
            Some(frozen),
            |position| {
                jobs.into_iter()
                    .nth(position)
                    .ok_or(Failure::Invalid("filing position"))
            },
            env.tokenizer.as_deref(),
            memory,
            envelope.live,
        )
    }

    /// The mined sibling header of `target` under `version`, the decode
    /// reservation of its input and the common parent's manifest.
    #[allow(clippy::too_many_arguments)]
    fn read_mined<D>(
        env: &Environment,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        input: &BlockInput,
        target: &policy1::filing::Target,
        count: u64,
        version: BlockVersion,
        memory: capacity::MemoryAllowance,
    ) -> Result<(HeaderEnvelope, Net, Manifest, capacity::MemoryAllowance)> {
        let (header, net) = target.mined_header(order, &input.header, count, version)?;
        let memory = memory.reserve(capacity::sibling_decode_memory(
            input,
            header.fields(),
            version,
        ))?;
        let model = parent.release.point.model;
        memory.check(
            env.store
                .manifest_read_memory(model)
                .map_err(|e| env.store_error(e))?,
        )?;
        let manifest = env
            .store
            .read_manifest(model)
            .map_err(|e| env.store_error(e))?;
        Ok((header, net, manifest, memory))
    }

    /// Kind 70 evidence about a mined founding sibling that is retained but
    /// not staged: the public ItemDispute 4 binds the committed row of the
    /// sibling, backed or not, under the same checks as a compact filing
    /// (16 Rows and evidence: mined branch, selectors, ancestry, trial or
    /// migration, delay, View, draw, endpoints, bytes and path).
    pub fn read_safety_dispute<D: Clone>(
        env: &Environment,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        input: &BlockInput,
        proof: &[u8],
        source: &mut impl CatalogSource,
        memory: capacity::MemoryAllowance,
    ) -> Result<Self> {
        require(
            parent.rules.terms.is_active() && parent.rules.terms.safety().is_some(),
            "item dispute policy",
        )?;
        let (_, rejection) = env.domain(order, parent)?;
        require(rejection.is_none(), "unscored rejection")?;
        let height = order.height().checked_add(1).ok_or(crate::ARITHMETIC)?;
        let target = policy1::filing::Target::safety_dispute(
            proof,
            parent.rules.order.safety_rows(),
            parent.upgrades.due(height).is_some(),
        )?;
        let path = target.path().clone();
        let (header, net, manifest, memory) = Self::read_mined(
            env,
            order,
            parent,
            input,
            &target,
            path.count(),
            BlockVersion::Founding,
            memory,
        )?;
        let (claim, _) = Self::read_founding(
            env,
            order,
            parent,
            Sibling {
                input,
                header,
                net,
                manifest: &manifest,
            },
            &target,
            &path,
            source,
            memory,
        )?;
        Ok(claim)
    }

    /// Evidence against a founding sibling: at an ordinary landing the
    /// trial, delay, View and draw of the founding start without a Plan and
    /// the named prefix replayed on the common parent; at a measured
    /// migration the safety migration draw and both endpoints from
    /// preflight. The row is bound under the safety layout and version 4.
    /// The mined facts exist only for a backed sibling.
    #[allow(clippy::too_many_arguments)]
    fn read_founding<D: Clone>(
        env: &Environment,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        mined: Sibling<'_>,
        target: &policy1::filing::Target,
        path: &ListProof,
        source: &mut impl CatalogSource,
        memory: capacity::MemoryAllowance,
    ) -> Result<(Self, Option<MinedSibling>)> {
        use policy1::{sibling, transition::DecodePath};

        let Sibling {
            input,
            header,
            net,
            manifest,
        } = mined;
        if target.comparison == 0 {
            let prepared = env
                .prepare_activation(order, parent, net, source)?
                .ok_or(Failure::Invalid("filing migration schedule"))?;
            let decode = DecodePath::select(
                &header,
                order.active(),
                &parent.rules,
                Some(&prepared),
                net.fork_id(),
            )?;
            let transition = if decode.active.rules == order.active().rules {
                prepared.prior.hash()
            } else {
                prepared
                    .success()
                    .ok_or(Failure::Invalid("filing transition"))?
                    .hash()
            };
            let comparison = prepared
                .comparison
                .ok_or(Failure::Invalid("unscored migration"))?;
            require(comparison.draw.is_safety(), "founding migration draw")?;
            let draw_id = comparison.draw.hash();
            let candidate = comparison.models[1].model_hash();
            let sibling = target.authenticate_sibling(
                order,
                parent,
                input,
                header,
                net,
                sibling::Context {
                    path: &decode,
                    parent_manifest: manifest,
                    form: sibling::Form::SafetyMigration {
                        transition,
                        draw: draw_id,
                        candidate,
                    },
                },
            )?;
            let safety_jobs = Job::safety_jobs(&comparison.draw, env.tokenizer.as_deref())?;
            let live = parent.capacity.exponents();
            let promised = parent
                .ledger
                .ledger()
                .promised_bounty_work(sibling.header.fields().height)?;
            let budget = replay::score_envelope(parent, live, live, promised)?.live;
            let jobs = comparison.jobs;
            let stored = comparison.draw.items().len();
            return Self::bind_row(
                target,
                path,
                sibling,
                &comparison.draw,
                draw_id,
                comparison.models,
                decode.rules.terms,
                None,
                |position| {
                    founding_job(stored, jobs, safety_jobs, position)
                        .ok_or(Failure::Invalid("filing migration position"))
                },
                env.tokenizer.as_deref(),
                memory,
                budget,
            );
        }
        let (trial, start) = order.landing()?.ok_or(Failure::Invalid("filing landing"))?;
        let window = parent
            .windows
            .get(&trial.heights.a)
            .ok_or(Failure::Pending)?;
        require(window.outcome().is_none(), "founding filing window")?;
        let decode =
            DecodePath::select::<D>(&header, order.active(), &parent.rules, None, net.fork_id())?;
        let sibling = target.authenticate_sibling(
            order,
            parent,
            input,
            header,
            net,
            sibling::Context {
                path: &decode,
                parent_manifest: manifest,
                form: sibling::Form::Safety,
            },
        )?;
        let improvement = sibling
            .prefix
            .improvement
            .as_ref()
            .ok_or(Failure::Invalid("filing improvement"))?;
        require(
            window.attempt == attempt(net, trial)
                && (
                    improvement.trial.anchor,
                    improvement.trial.start,
                    improvement.trial.trial,
                ) == (trial.anchor, trial.heights.a, trial.heights.j),
            "filing trial",
        )?;
        let view = parent
            .trial_exams
            .get(&trial.heights.a)
            .and_then(|history| history.view(exam_trial(trial)))
            .ok_or(Failure::Pending)?;
        require(improvement.view == view.view().hash(), "frozen filing View")?;
        let anchor = order.block(trial.heights.a - 1).ok_or(Failure::Pending)?;
        let draw_input = order.draw_input_at(trial.heights.a)?;
        require(
            (improvement.trial.draw_height, improvement.trial.draw_block)
                == (draw_input.s, draw_input.block_id),
            "filing delay input",
        )?;
        let seed = improvement
            .trial
            .delay
            .verify(&draw_input, anchor.parameters())?
            .hash();
        require(seed == improvement.trial.seed, "filing seed")?;
        let draw = window.draw(view, seed)?;
        let draw_id = draw.hash();
        let checked_draw = window.check_draw(order, improvement, view.view().hash(), draw_id)?;
        let height = sibling.header.fields().height;
        let live = parent.capacity.exponents();
        let effective = live.landing(start.frozen);
        let promised = parent.ledger.ledger().promised_bounty_work(height)?;
        let envelope = replay::score_envelope(parent, live, effective, promised)?;
        let (opening, _) = order.opening()?;
        // The authenticated body selects the sibling's block kind: a
        // standalone repair verifies its repair-only opening as replay does.
        let (landing, start_root) = (window.attempt, window.snapshot.root());
        let kind = if improvement.repair {
            BlockKind::StandaloneRepair {
                attempt: landing,
                start_root,
            }
        } else {
            BlockKind::Improvement {
                attempt: landing,
                start_root,
            }
        };
        let mut journal = parent.ledger.begin_staggered_height_with_upgrades(
            &parent.rules.terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent: order.tip_id(),
                pool: order.active().pool,
                kind,
            },
            Some(attempt(net, opening)),
            None,
            parent.upgrades.retiring(),
        )?;
        let jobs = items::load_jobs(&draw, view, source)?;
        let mut applied = window.apply(
            regular::Landing {
                env,
                parent,
                live: &parent.live_registrations,
                input,
                improvement,
                effective,
                envelope,
                draw: checked_draw,
                through: Some(
                    usize::try_from(target.comparison)
                        .map_err(|_| Failure::Invalid("filing comparison"))?,
                ),
                signal_mask: u32::MAX,
            },
            &mut journal,
            |manifest| items::panel_cost(manifest, &jobs, true),
        )?;
        envelope.check_work(applied.charge.work, 0)?;
        let after = applied
            .models
            .pop()
            .ok_or(Failure::Invalid("filing prefix"))?;
        let before = applied
            .models
            .pop()
            .ok_or(Failure::Invalid("filing prefix"))?;
        let safety_jobs = Job::safety_jobs(&draw, env.tokenizer.as_deref())?;
        let stored = draw.items().len();
        Self::bind_row(
            target,
            path,
            sibling,
            &draw,
            draw_id,
            [before, after],
            parent.rules.terms,
            None,
            |position| {
                founding_job(stored, jobs, safety_jobs, position)
                    .ok_or(Failure::Invalid("filing position"))
            },
            env.tokenizer.as_deref(),
            memory,
            envelope.live,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn bind<D>(
        target: &policy1::filing::Target,
        path: &ListProof,
        sibling: policy1::sibling::Authenticated<'_>,
        draw: &Draw<D>,
        draw_id: Hash,
        models: [Manifest; 2],
        terms: SettlementParameters,
        frozen: Option<&Arc<policy1::trial::FrozenTrial>>,
        stored_job: impl FnOnce(usize) -> Result<Job>,
        tokenizer: Option<&Tokenizer>,
        memory: capacity::MemoryAllowance,
        budget: u128,
    ) -> Result<(Self, MinedSibling)> {
        let (claim, mined) = Self::bind_row(
            target, path, sibling, draw, draw_id, models, terms, frozen, stored_job, tokenizer,
            memory, budget,
        )?;
        Ok((claim, mined.ok_or(Failure::Invalid("unbacked filing"))?))
    }

    /// Bind the authenticated committed row to the independently rebuilt
    /// draw and endpoints. The mined facts exist only for a backed sibling.
    #[allow(clippy::too_many_arguments)]
    fn bind_row<D>(
        target: &policy1::filing::Target,
        path: &ListProof,
        sibling: policy1::sibling::Authenticated<'_>,
        draw: &Draw<D>,
        draw_id: Hash,
        models: [Manifest; 2],
        terms: SettlementParameters,
        frozen: Option<&Arc<policy1::trial::FrozenTrial>>,
        stored_job: impl FnOnce(usize) -> Result<Job>,
        tokenizer: Option<&Tokenizer>,
        memory: capacity::MemoryAllowance,
        budget: u128,
    ) -> Result<(Self, Option<MinedSibling>)> {
        let header = sibling.header.fields();
        let repair = sibling
            .prefix
            .improvement
            .as_ref()
            .is_some_and(|u| u.repair);
        let ordinals = draw_ordinals(draw);
        // A founding draw has no Plan: its wide rows use the safety layout
        // and the public proof is ItemDispute 4.
        let safety = draw.is_safety();
        let (layout, proof_version) = if safety {
            (
                policy1::row::RowLayout::safety(BlockVersion::Founding, &ordinals)?,
                nacre_codec::exam::SAFETY_DISPUTE_VERSION,
            )
        } else {
            let schedule = draw
                .schedule()
                .ok_or(Failure::Invalid("filing draw schedule"))?;
            (
                policy1::row::RowLayout::new(BlockVersion::Active, Some(schedule), &ordinals)?,
                3,
            )
        };
        let [before, after] = models.each_ref().map(Manifest::model_hash);
        let row = sibling
            .claim
            .bind(target, layout, draw_id, before, after, header)?;
        let proof_bytes = 34 + row.raw.len() + 19 + 32 * path.siblings().len();
        memory.check((proof_bytes + row.raw.len()) as u128)?;
        let mut proof = Vec::with_capacity(proof_bytes);
        proof_version.encode(&mut proof);
        target.block().encode(&mut proof);
        proof.extend_from_slice(row.raw);
        path.encode(&mut proof);
        let job = if row.kind == nacre_exam::families::GENERATED_KIND {
            let frozen = frozen.ok_or(Failure::Invalid("generated migration row"))?;
            let bands = draw
                .schedule()
                .ok_or(Failure::Invalid("filing draw schedule"))?
                .bands();
            let band = bands[bands.partition_point(|band| band.first() <= row.position) - 1];
            ClaimJob::Generated {
                frozen: Arc::clone(frozen),
                seed: draw.seed(),
                band,
                position: row.position,
                ordinal: row.ordinal,
                scores: row.scores.map(|score| score.value),
                histories: row.histories.map(|history| history.tokens().collect()),
            }
        } else {
            let scores = row.scores.map(|score| body::Score {
                value: score.value,
                checks: nacre_codec::List::new(score.checks().collect()).expect("checked scores"),
            });
            let [baseline, child] = scores;
            let position = row.position as u16;
            let item = Item {
                comparison: row.comparison,
                position,
                kind: row.kind,
                ordinal: row.ordinal,
                baseline,
                child,
                histories: (row.kind >= 17).then(|| {
                    row.histories.map(|history| {
                        nacre_codec::List::new(history.tokens().collect())
                            .expect("checked guard histories")
                    })
                }),
            };
            // 05 "Committed item results", 08 §6.5 steps 2-3: the named
            // guard's histories and verdict must be consistent under the
            // original vocabulary and tokenizer before it can be scored.
            let job = stored_job(usize::from(position))?;
            if !safety {
                job.validate_histories(&item, models[0].config().v, tokenizer)?;
            } else if item.kind == nacre_exam::safety::KIND {
                // Both founding safety histories replay to their stored S.
                let histories = item
                    .histories
                    .as_ref()
                    .ok_or(Failure::Invalid("missing safety histories"))?;
                for (history, score) in histories.iter().zip([&item.baseline, &item.child]) {
                    job.safety_verdict(history.as_slice(), score.value, tokenizer)?;
                }
            } else {
                job.validate_histories_for_kind(&item, models[0].config().v, tokenizer, item.kind)?;
            }
            ClaimJob::Stored(item, Box::new(job))
        };
        Ok((
            Self {
                index: usize::try_from(target.index())
                    .map_err(|_| Failure::Invalid("filing index"))?,
                budget,
                models,
                terms,
                public_proof: Some(proof),
                job,
            },
            sibling.score.map(|score| MinedSibling {
                score,
                nonce: header.nonce,
                tips: sibling.tips,
                // A standalone repair carries no improvement issuance.
                improvement: target.comparison != 0 && !repair,
                migration: target.comparison == 0,
                draw: draw_id,
                before,
                after,
            }),
        ))
    }

    pub(super) fn check_with_memory(
        &self,
        env: &Environment,
        memory: capacity::MemoryAllowance,
    ) -> Result<bool> {
        let memory = memory.reserve(self.resident_memory())?;
        #[cfg(test)]
        replay::callback_tests::at_read("filing score")?;
        match &self.job {
            ClaimJob::Stored(item, job) => {
                items::check_jobs(&self.models, &[(item, job)], env, memory)?
                    .pop()
                    .expect("one filing claim")
            }
            ClaimJob::Generated {
                frozen,
                seed,
                position,
                ordinal,
                scores,
                histories,
                ..
            } => {
                let tokenizer = env.tokenizer.as_deref().ok_or(Failure::Pending)?;
                // 08 §6.5 step 2: authenticate both endpoints before
                // either job runs, so both stay resident beside the larger
                // session, as the dispute preflight charges. The claim's own
                // bytes are reserved above.
                let memory = memory.reserve(items::dispute_models_memory(&self.models)?)?;
                let load = |side: usize| {
                    #[cfg(test)]
                    replay::callback_tests::at_read(
                        ["filing baseline endpoint", "filing child endpoint"][side],
                    )?;
                    scoring::Endpoint::load_endpoint(&env.store, &self.models[side], env.recovering)
                };
                let endpoints = [load(0)?, load(1)?];
                let replay = policy1::causal::CausalReplay::new(
                    frozen.schedule(),
                    *seed,
                    Some(tokenizer),
                    memory,
                );
                // Both jobs run even on a first-side mismatch.
                let [before, after] = [0, 1].map(|side| -> Result<bool> {
                    #[cfg(test)]
                    GENERATED_RUNS.set(GENERATED_RUNS.get() + 1);
                    match replay.generate(*position, *ordinal, &endpoints[side]) {
                        Ok(outcome) => {
                            Ok(outcome.value == scores[side] && outcome.ids == histories[side])
                        }
                        Err(Failure::Score(
                            nacre_scorer::Error::Domain(_) | nacre_scorer::Error::Overflow(_),
                        )) => Ok(false),
                        Err(error) => Err(error),
                    }
                });
                Ok(!(before? & after?))
            }
        }
    }

    fn resident_memory(&self) -> u128 {
        let histories = match &self.job {
            ClaimJob::Generated { histories, .. } => histories
                .iter()
                .map(|ids| ids.capacity() as u128 * size_of::<u32>() as u128)
                .sum(),
            ClaimJob::Stored(_, _) => stored_claim_job_memory(),
        };
        size_of::<Self>() as u128
            + self
                .models
                .iter()
                .map(capacity::manifest_memory)
                .sum::<u128>()
            + self.public_proof.as_ref().map_or(0, Vec::capacity) as u128
            + histories
    }

    pub(super) fn dispute_memory(&self) -> Result<u128> {
        Ok(self.resident_memory() + items::dispute_models_memory(&self.models)?)
    }

    pub fn read<D: Clone>(
        env: &Environment,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        input: &BlockInput,
        proof: &[u8],
        source: &mut impl CatalogSource,
        require_bond: bool,
    ) -> Result<(Self, Option<MinedSibling>)> {
        Self::read_with_memory(
            env,
            order,
            parent,
            input,
            proof,
            source,
            require_bond,
            capacity::MemoryAllowance::sample(env.capacity_source.as_ref())?,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_with_memory<D: Clone>(
        env: &Environment,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        input: &BlockInput,
        proof: &[u8],
        source: &mut impl CatalogSource,
        require_bond: bool,
        memory: capacity::MemoryAllowance,
    ) -> Result<(Self, Option<MinedSibling>)> {
        let rules = &parent.rules;
        let (net, rejection) = env.domain(order, parent)?;
        require(rejection.is_none(), "unscored rejection")?;
        let framed = HeaderEnvelope::decode_framed(&input.header)?;
        BlockVersion::Prepared.check(framed.version())?;
        let header = framed.fields();
        let (target, item, path) = read_proof(proof)?;
        require(evidence_bounds(&item, &path), "filing position")?;
        require(
            target == framed.id() && (!require_bond || header.bond > 0),
            "filing target",
        )?;
        let pos = usize::from(item.position);
        let through =
            usize::try_from(item.comparison).map_err(|_| Failure::Invalid("filing comparison"))?;
        require(pos < DRAW_ROWS, "filing position")?;
        let index =
            usize::try_from(path.index()).map_err(|_| Failure::Invalid("filing item index"))?;
        let transition = parent.upgrades.due(header.height).is_some();
        require((through == 0) == transition, "filing comparison phase")?;
        require(path.count() == header.item_count, "filing item count")?;
        memory.check(capacity::sibling_decode_memory(
            input,
            header,
            framed.version(),
        ))?;
        let prepared = if transition {
            env.prepare_activation(order, parent, net, source)?
        } else {
            None
        };
        let SiblingBody {
            landing,
            effective,
            promised,
            envelope,
            limits,
            body,
            body_matches,
            terms,
            ..
        } = SiblingBody::read(env, order, parent, net, &framed, input, prepared.as_ref())?;
        require(body_matches, "sibling body ID")?;
        let tips: Vec<_> = body.txs.iter().map(|tx| tx.tip).collect();
        let exposure = tips
            .iter()
            .try_fold(0u128, |sum, &tip| sum.checked_add(tip))
            .ok_or(Failure::Invalid("sibling tips overflow"))?;
        require(body.items.get(index) == Some(&item), "filing item")?;
        if through == 0 {
            let prepared = prepared.ok_or(Failure::Invalid("filing migration schedule"))?;
            let expected = if header.rules == order.active().rules {
                prepared.prior.hash()
            } else {
                prepared
                    .success()
                    .ok_or(Failure::Invalid("filing transition"))?
                    .hash()
            };
            require(body.transition == Some(expected), "filing transition")?;
            body.check_sibling_package(input, header, limits)?;
            let comparison = prepared
                .comparison
                .ok_or(Failure::Invalid("unscored migration"))?;
            let score = verify_filing_score(
                &parent.ledger,
                &input.header,
                net,
                header,
                terms,
                ScoreRows::MIGRATION,
                exposure,
                false,
            )?;
            item.validate(&comparison.draw, 0, pos)?;
            let draw = comparison.draw.hash();
            let models = comparison.models;
            // Rebuild every row ID from the scheduled draw and endpoints, as
            // for a regular sibling, before the one named job is scored.
            let root = nacre_codec::merkle_root_iter(
                body.items
                    .iter()
                    .map(|row| row.digest(draw, &models[0], &models[1])),
            );
            require(root == header.item_root, "sibling item root")?;
            let digest = item.digest(draw, &models[0], &models[1]);
            require(
                path.verify(
                    &digest,
                    &header.item_root,
                    index as u64,
                    header.item_count,
                    u64::MAX,
                ),
                "filing path",
            )?;
            let before = models[0].model_hash();
            let after = models[1].model_hash();
            let job = comparison
                .jobs
                .into_iter()
                .nth(pos)
                .expect("checked migration position");
            job.validate_histories(&item, models[0].config().v, env.tokenizer.as_deref())?;
            return Ok((
                Self {
                    index,
                    job: ClaimJob::Stored(item, Box::new(job)),
                    models,
                    public_proof: None,
                    terms,
                    budget: envelope.live,
                },
                score.map(|score| MinedSibling {
                    score,
                    nonce: header.nonce,
                    tips,
                    improvement: false,
                    migration: true,
                    draw,
                    before,
                    after,
                }),
            ));
        }
        let score = verify_filing_score(
            &parent.ledger,
            &input.header,
            net,
            header,
            rules.terms,
            ScoreRows::regular(
                crate::shape::STORED_ROWS,
                crate::ComparisonShape::prepared_comparisons(header.item_count)?,
            ),
            exposure,
            false,
        )?;
        let (trial, _) = landing.ok_or(Failure::Invalid("filing landing"))?;
        let improvement = body
            .improvement
            .as_ref()
            .ok_or(Failure::Invalid("filing comparison"))?;
        let claimed = std::iter::once(parent.release.point.model)
            .chain(improvement.edits.iter().map(|edit| edit.after))
            .collect::<Vec<_>>();
        let root = nacre_codec::merkle_root_iter(body.items.iter().enumerate().map(|(i, item)| {
            let pair = i / DRAW_ROWS;
            item.digest_models(improvement.draw, claimed[pair], claimed[pair + 1])
        }));
        require(root == header.item_root, "sibling item root")?;
        require(
            path.verify(
                &item.digest_models(improvement.draw, claimed[through - 1], claimed[through]),
                &header.item_root,
                index as u64,
                header.item_count,
                u64::MAX,
            ),
            "filing path",
        )?;
        body.check_sibling_package(input, header, limits)?;
        order.verify_trial(&improvement.trial)?;
        let window = parent
            .windows
            .get(&trial.heights.a)
            .ok_or(Failure::Pending)?;
        require(window.attempt == attempt(net, trial), "filing start")?;
        let view = parent
            .trial_exams
            .get(&trial.heights.a)
            .and_then(|history| history.view(exam_trial(trial)))
            .ok_or(Failure::Pending)?;
        let draw = view.draw(improvement.trial.seed)?;
        let checked_draw =
            window.check_draw(order, improvement, view.view().hash(), draw.hash())?;
        item.validate(&draw, through, pos)?;
        let (opening, _) = order.opening()?;
        let mut journal = parent.ledger.begin_staggered_height_with_upgrades(
            &rules.terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent: order.tip_id(),
                pool: order.active().pool,
                kind: BlockKind::Improvement {
                    attempt: window.attempt,
                    start_root: window.snapshot.root(),
                },
            },
            Some(attempt(net, opening)),
            None,
            parent.upgrades.retiring(),
        )?;
        let mut jobs = items::load_jobs(&draw, view, source)?;
        let mut applied = window.apply(
            regular::Landing {
                env,
                parent,
                live: &parent.live_registrations,
                input,
                improvement,
                effective,
                envelope,
                draw: checked_draw,
                through: Some(through),
                // 08 §6.5: vote eligibility is not a sibling predicate.
                signal_mask: u32::MAX,
            },
            &mut journal,
            |manifest| items::cost(manifest, &jobs),
        )?;
        if score.is_none() {
            require(
                improvement.edits.len() == 1
                    && regular::within_one_unit(
                        parent,
                        &applied,
                        improvement.wire_len + body.item_wire_len,
                        promised,
                    )?,
                "keyless filing score mode",
            )?;
        }
        let after = applied
            .models
            .pop()
            .ok_or(Failure::Invalid("filing prefix"))?;
        let before = applied
            .models
            .pop()
            .ok_or(Failure::Invalid("filing prefix"))?;
        let digest = item.digest(draw.hash(), &before, &after);
        require(
            path.verify(
                &digest,
                &header.item_root,
                index as u64,
                header.item_count,
                u64::MAX,
            ),
            "filing path",
        )?;
        let target = score.map(|score| MinedSibling {
            score,
            nonce: header.nonce,
            tips,
            improvement: true,
            migration: false,
            draw: draw.hash(),
            before: before.model_hash(),
            after: after.model_hash(),
        });
        let job = jobs.swap_remove(pos);
        job.validate_histories(&item, before.config().v, env.tokenizer.as_deref())?;
        Ok((
            Self {
                index,
                budget: envelope.live,
                job: ClaimJob::Stored(item, Box::new(job)),
                models: [before, after],
                public_proof: None,
                terms: rules.terms,
            },
            target,
        ))
    }

    pub fn charge(&self) -> Result<(u128, u128)> {
        Ok((self.work()?, self.budget))
    }

    fn work(&self) -> Result<u128> {
        #[cfg(test)]
        if FAIL_NEXT_CLAIM_WORK.replace(false) {
            return Err(nacre_scorer::Error::Overflow("fixture dispute work").into());
        }
        self.models.iter().try_fold(0u128, |total, model| {
            let work = match &self.job {
                // A founding safety row is priced as one safety job, as in
                // the panel's pair work.
                ClaimJob::Stored(item, _) if item.kind == nacre_exam::safety::KIND => {
                    policy1::price::SafetyPrice::new(model, 0)?.single_job()?
                }
                ClaimJob::Stored(_, job) => items::cost(model, std::slice::from_ref(job.as_ref()))?,
                ClaimJob::Generated { band, .. } => {
                    let cost = nacre_scorer::cost::WorkCost::new(model.config())?;
                    cost.cold(model.stats().encoded_bytes)?
                        .checked_add(cost.outcome_job(band.input_ids(), band.factor())?)
                        .ok_or(crate::ARITHMETIC)?
                }
            };
            total
                .checked_add(work)
                .ok_or(Failure::Invalid("filing work overflow"))
        })
    }

    #[cfg(test)]
    pub fn check(&self, env: &Environment) -> Result<bool> {
        self.check_with_memory(
            env,
            capacity::MemoryAllowance::sample(env.capacity_source.as_ref())?,
        )
    }

    fn check_work(&self, check_load: u128) -> Result<u128> {
        use nacre_scorer::cost::{WorkCost, packed_bytes};

        self.models.iter().try_fold(0u128, |total, model| {
            let config = model.config();
            let cost = WorkCost::new(config)?;
            let packed = packed_bytes(config)?;
            let work = match &self.job {
                // One endpoint load and the safety row's causal replay.
                ClaimJob::Stored(item, _) if item.kind == nacre_exam::safety::KIND => {
                    let price = nacre_scorer::cost::safety_price(
                        config,
                        model.stats().encoded_bytes,
                        check_load,
                    )?;
                    price
                        .packed_load
                        .checked_add(price.causal)
                        .ok_or(crate::ARITHMETIC)?
                }
                ClaimJob::Stored(_, job) => cost.check_cost(job.work(), packed, check_load)?,
                ClaimJob::Generated { band, .. } => cost
                    .outcome_causal(band.input_ids(), band.factor())?
                    .checked_add(check_load.checked_mul(packed).ok_or(crate::ARITHMETIC)?)
                    .ok_or(crate::ARITHMETIC)?,
            };
            total.checked_add(work).ok_or(crate::ARITHMETIC.into())
        })
    }
}

/// `repair` selects a standalone repair: one regular comparison and no
/// improvement subsidy in the exposure (16 Edit and repair acceptance).
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_filing_score(
    parent: &SettledLedger,
    raw: &[u8],
    net: Net,
    header: &BlockHeader,
    terms: SettlementParameters,
    rows: ScoreRows,
    tips: u128,
    repair: bool,
) -> Result<Option<nacre_ledger::ScoreAttestation>> {
    let subsidy = if rows.regular == 0 || repair {
        0
    } else {
        parent.next_improvement_subsidy()?
    };
    let required = terms
        .mining
        .required(subsidy, tips)
        .map_err(|_| Failure::Invalid("filing liability"))?;
    if header.bond == 0 {
        return Ok(None);
    }
    require(required == header.bond, "filing liability")?;
    let policy = terms.authority_policy();
    let authority = header
        .score_auth
        .as_ref()
        .ok_or(Failure::Invalid("unscored"))?;
    let ledger = parent.ledger();
    let prefix = raw
        .get(..crate::HEADER_PREFIX_BYTES)
        .ok_or(Failure::Invalid("filing header prefix"))?;
    let score = verify_mining_score_rows(
        ledger,
        ledger,
        net,
        prefix,
        authority.as_slice(),
        policy,
        rows,
    )?;
    // The signed preimage is the original header of the sibling's terms,
    // BlockHeader 8 on a founding network.
    let version = crate::BlockVersion::for_terms(&terms);
    require(
        score.block_id(header.nonce) == header.id_for(version),
        "filing authority",
    )?;
    Ok(Some(score))
}

pub(super) struct Filing<'a, D, S> {
    pub scoring_memory: capacity::MemoryAllowance,
    pub env: &'a Environment,
    pub order: &'a BlockHistory,
    pub parent: &'a Snapshot<D>,
    pub source: &'a mut S,
    pub replacement: Option<Hash>,
    pub work: u128,
    pub budget: u128,
    pub check_work: u128,
    pub claim: Option<Claim>,
    pub verdict: Option<(Hash, usize, Verdict)>,
    pub local_failure: Option<Failure>,
}

impl<D, S> Filing<'_, D, S> {
    pub fn target_terms(&self) -> Option<SettlementParameters> {
        self.claim.as_ref().map(|claim| claim.terms)
    }

    pub fn mismatch(
        &mut self,
        target: &MinedSibling,
        proof: &[u8],
        capacity_wait: &mut Option<Failure>,
    ) -> std::result::Result<bool, Error> {
        let claim = self
            .claim
            .as_mut()
            .ok_or(Error::InvalidValue("filing context"))?;
        let cost = claim
            .work()
            .map_err(|_| Error::InvalidValue("filing work"))?;
        let local = claim
            .check_work(self.parent.rules.order.value(6, "CheckLoad"))
            .map_err(|_| Error::InvalidValue("filing check work"))?;
        let work = self
            .work
            .checked_add(cost)
            .ok_or(Error::InvalidValue("work overflow"))?;
        if work > self.budget {
            return Err(Error::InvalidValue("total work"));
        }
        let upheld = claim
            .check_with_memory(self.env, self.scoring_memory)
            .map_err(|error| {
                let error = self.env.input_error(error);
                if error.is_callback_cause() {
                    *capacity_wait = Some(error);
                } else if matches!(error, Failure::Unsupported) {
                    self.local_failure = Some(error);
                }
                Error::InvalidValue("missing-data")
            })?;
        self.work = work;
        self.check_work = local;
        self.verdict = Some((
            target.score.block_id(target.nonce),
            claim.index,
            Verdict {
                proof: claim.public_proof.take().unwrap_or_else(|| proof.to_vec()),
                upheld,
                local: true,
            },
        ));
        Ok(upheld)
    }
}

/// The job at logical `position` of a founding draw with `stored` stored
/// rows (1544 under Pool policy 2, 1000 under policy 3): the stored jobs
/// first, then the generated safety jobs.
fn founding_job<T>(stored: usize, jobs: Vec<T>, safety: Vec<T>, position: usize) -> Option<T> {
    match position.checked_sub(stored) {
        None => jobs.into_iter().nth(position),
        Some(safety_position) => safety.into_iter().nth(safety_position),
    }
}

/// The stored ordinals of every row of the draw, at its Pool policy's width.
fn draw_ordinals<D>(draw: &Draw<D>) -> Vec<u32> {
    draw.items().iter().map(|item| item.ordinal).collect()
}

#[cfg(test)]
#[test]
fn founding_filing_rows_follow_the_draws_pool_policy() {
    use nacre_codec::exam::{SAFETY_POLICY, TEXT_POLICY};
    use policy1::row::RowLayout;

    for (policy, stored, rows) in [(TEXT_POLICY, 1000, 1008), (SAFETY_POLICY, 1544, 1552)] {
        let draw = nacre_exam::Catalog::indexed_fixture(policy, 3)
            .draw([7; 32])
            .unwrap();
        assert_eq!((draw.items().len(), draw.rows()), (stored, rows));
        let ordinals = draw_ordinals(&draw);
        assert_eq!(ordinals.len(), stored);
        let layout = RowLayout::safety(BlockVersion::Founding, &ordinals).unwrap();
        assert_eq!(layout.rows(), rows as u64);
        // Positions below the stored rows name stored jobs, the rest name
        // the safety jobs in order; past the last row there is no job.
        let jobs: Vec<usize> = (0..stored).collect();
        let safety: Vec<usize> = (stored..rows).collect();
        for position in [0, stored - 1, stored, rows - 1] {
            assert_eq!(
                founding_job(stored, jobs.clone(), safety.clone(), position),
                Some(position)
            );
        }
        assert_eq!(founding_job(stored, jobs, safety, rows), None);
    }
}

#[cfg(test)]
#[test]
fn dispute_usage_snapshot_capacity() {
    let single = snapshot_size(1, 1).unwrap() as u128;
    let cumulative = snapshot_size(4, 3).unwrap() as u128;
    let larger = snapshot_size(1024, 512).unwrap() as u128;
    for (failure, reason) in [
        (USAGE_MEMORY, "dispute usage memory"),
        (USAGE_DISK, "dispute usage disk space"),
    ] {
        for demand in [single, cumulative, larger] {
            assert!(matches!(
                check_usage_capacity(demand, demand - 1, Failure::StagingCapacity(reason)),
                Err(Failure::StagingCapacity(label)) if label == reason
            ));
            for available in [demand, demand + 1] {
                assert!(
                    check_usage_capacity(demand, available, Failure::StagingCapacity(reason))
                        .is_ok()
                );
            }
        }
        assert!(check_usage_capacity(larger, cumulative, failure).is_err());
    }
    assert!(!valid_snapshot_size(single as u64 - 1));
    assert!(valid_snapshot_size(single as u64));
    assert!(!valid_snapshot_size(single as u64 + 1));
    assert!(valid_snapshot_size(larger as u64));
    assert!(snapshot_size(usize::MAX, 1).is_none());
    assert!(snapshot_size(usize::MAX / USAGE_ENTRY + 1, 0).is_none());

    // At full capacity, a new key needs the entire prospective table while
    // the old allocation is still live. Updating a key adds no table growth.
    for entries in [1, 3, 512] {
        let mut rows = vec![([0; 32], 1); entries];
        for (index, (key, _)) in rows.iter_mut().enumerate() {
            key[..8].copy_from_slice(&(index as u64).to_be_bytes());
        }
        let update = Debit::find(&rows, [0; 32]);
        let insert = Debit::find(&rows, [u8::MAX; 32]);
        assert_eq!(update.growth(&rows).unwrap(), 0);
        let growth = insert.growth(&rows).unwrap();
        assert_eq!(growth, 2 * rows.capacity());
        let bytes = snapshot_size(insert.len(&rows), update.len(&rows)).unwrap();
        for (growth, table_rows) in [([growth, 0], growth), ([growth, growth], 2 * growth)] {
            let demand = debit_memory(bytes, growth).unwrap();
            assert_eq!(demand, bytes + table_rows * size_of::<Total>());
            for available in [demand - 1, demand, demand + 1] {
                let result = check_usage_capacity(demand as u128, available as u128, USAGE_MEMORY);
                assert_eq!(result.is_ok(), available >= demand);
            }
        }
    }
    assert!(matches!(
        debit_memory(1, [usize::MAX, 1]),
        Err(Failure::StagingCapacity("dispute usage memory"))
    ));
}

#[cfg(all(test, unix))]
#[test]
fn dispute_usage_unix_allocation_rounding() {
    let unit = 4096u64;
    for (bytes, rounded) in [(4095, 4096), (4096, 4096), (4097, 8192)] {
        for available in [rounded - 1, rounded, rounded + 1] {
            let result = check_snapshot_disk(bytes, unit, available);
            if available < rounded {
                assert!(matches!(
                    result,
                    Err(Failure::StagingCapacity("dispute usage disk space"))
                ));
            } else {
                result.unwrap();
            }
        }
    }
}
