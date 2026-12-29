//! Durable attempt accounting for trusted local admission.
//!
//! The caller resolves a live, authorized grant and supplies its effective
//! cumulative ceilings. This store accepts only public IDs and unit quantities.
//! A restart recovers accounting without conferring any authority to spend.
//!
//! A request counts when its complete frame becomes durable, including when
//! sync completes but reports an error. While the writer is alive, it rolls
//! back an unacknowledged append before admitting further requests. If the
//! journal reopens before that rollback is durable, replay counts any complete
//! durable frame that remains. If the rollback is durable first, replay omits it.

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    io::{self, Seek},
};

use nacre_codec::Hash;
#[cfg(unix)]
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags},
    io::Errno,
};
#[cfg(unix)]
use std::fs::{File, TryLockError};

use super::{
    roots::Root,
    units::{AssetAmount, AssetId, BaseAmount},
};

#[cfg(unix)]
use super::roots::{FILE_FLAGS, FILE_MODE, WriterLock};
#[cfg(windows)]
use nacre_host::windows::lease::Lease as WriterLock;

mod format;
pub(super) mod storage;
use storage::{Directory, PrivateFile, file_len, sync_dir};
pub(crate) mod usage;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
const LOCK: &str = "writer";
const LOG: &str = "attempts.v1";
const NEXT: &str = "attempts.next";
const USAGE: &str = "usage.v1";
#[cfg(unix)]
const USAGE_NEXT: &str = "usage.next";

/// Stable public accounting ID assigned by trusted grant provisioning.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct GrantId(pub(crate) Hash);

/// One separately authorized attempt. A retry has a fresh ID.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct AttemptId(pub(crate) Hash);

/// Public identity of the intended effect. Retries may target the same effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EffectId(pub(crate) Hash);

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Debit {
    pub(crate) fees: BaseAmount,
    pub(crate) spend: BaseAmount,
    assets: BTreeMap<AssetId, u128>,
}

impl Debit {
    pub(crate) fn asset(&self, id: AssetId) -> AssetAmount {
        id.amount(self.assets.get(&id).copied().unwrap_or_default())
    }

    pub(crate) fn set_asset(&mut self, amount: AssetAmount) {
        if amount.units() == 0 {
            self.assets.remove(&amount.asset());
        } else {
            self.assets.insert(amount.asset(), amount.units());
        }
    }

    pub(crate) fn is_zero(&self) -> bool {
        self == &Self::default()
    }

    pub(super) fn intersect(&mut self, other: &Self) {
        self.fees = self.fees.min(other.fees);
        self.spend = self.spend.min(other.spend);
        self.assets.retain(|id, amount| {
            *amount = (*amount).min(other.asset(*id).units());
            *amount != 0
        });
    }

    fn assets_within(&self, caps: &Self) -> bool {
        self.assets
            .iter()
            .all(|(&id, &used)| used <= caps.asset(id).units())
    }
}

/// The same dimensions describe effective cumulative ceilings and consumed totals.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Budget {
    pub(crate) requests: u32,
    pub(crate) amounts: Debit,
}

impl Debit {
    pub(super) fn review(&self) -> serde_json::Value {
        serde_json::json!({
            "fees": self.fees.get().to_string(),
            "spend": self.spend.get().to_string(),
            "assets": self.assets.iter().map(|(asset, amount)| serde_json::json!({
                "asset": blake3::Hash::from_bytes(asset.get()).to_hex().as_str(),
                "cap": amount.to_string(),
            })).collect::<Vec<_>>(),
        })
    }
}

impl Budget {
    pub(super) fn review(&self) -> serde_json::Value {
        serde_json::json!({
            "requests": self.requests,
            "amounts": self.amounts.review(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Reservation {
    pub(crate) effect: EffectId,
    pub(crate) debit: Debit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reserve {
    /// The caller may proceed to the next admission step only with this result.
    Recorded,
    /// The attempt was already consumed, even if its external outcome is unknown.
    AlreadyRecorded,
}

#[derive(Debug)]
pub(crate) enum Error {
    Busy,
    UnknownGrant,
    ClosedGrant,
    ConflictingAttempt,
    LimitExceeded,
    Overflow,
    Corrupt,
    ReopenRequired,
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(unix)]
impl From<Errno> for Error {
    fn from(error: Errno) -> Self {
        Self::Io(error.into())
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Default)]
struct Grant {
    used: Budget,
    attempts: BTreeMap<AttemptId, Reservation>,
    closed: bool,
}

impl Grant {
    // Compute the new totals for only the counters this reservation touches.
    fn checked_usage(&self, debit: &Debit, caps: Option<&Budget>) -> Result<Budget> {
        let requests = self.used.requests.checked_add(1).ok_or(Error::Overflow)?;
        let amounts = &self.used.amounts;
        let fees = amounts
            .fees
            .checked_add(debit.fees)
            .ok_or(Error::Overflow)?;
        let spend = amounts
            .spend
            .checked_add(debit.spend)
            .ok_or(Error::Overflow)?;
        if caps.is_some_and(|caps| {
            requests > caps.requests
                || fees > caps.amounts.fees
                || spend > caps.amounts.spend
                || !amounts.assets_within(&caps.amounts)
        }) {
            return Err(Error::LimitExceeded);
        }
        let mut assets = BTreeMap::new();
        for (&id, &units) in &debit.assets {
            let total = amounts
                .asset(id)
                .checked_add(id.amount(units))
                .ok_or(Error::Overflow)?;
            if caps.is_some_and(|caps| total.units() > caps.amounts.asset(id).units()) {
                return Err(Error::LimitExceeded);
            }
            assets.insert(id, total.units());
        }
        Ok(Budget {
            requests,
            amounts: Debit {
                fees,
                spend,
                assets,
            },
        })
    }

    fn record(&mut self, attempt: AttemptId, reservation: Reservation, used: Budget) {
        self.used.requests = used.requests;
        self.used.amounts.fees = used.amounts.fees;
        self.used.amounts.spend = used.amounts.spend;
        self.used.amounts.assets.extend(used.amounts.assets);
        self.attempts.insert(attempt, reservation);
    }
}

/// Exclusive owner of the local store. Hold one instance per daemon and
/// serialize its mutable calls. A separate lock inode survives log replacement.
pub(crate) struct Journal {
    dir: Directory,
    log: PrivateFile,
    grants: BTreeMap<GrantId, Grant>,
    metered: usage::Store,
    end: u64,
    snapshot_end: u64,
    recovery: Cell<Recovery>,
    #[cfg(all(windows, test))]
    compaction_hook: Option<fn(nacre_host::windows::commit::Barrier) -> io::Result<()>>,
    #[cfg(windows)]
    active: windows::Slot,
    /// The selected usage log slot.
    #[cfg(windows)]
    usage_active: windows::Slot,
    // Drop last so all journal files close before another writer can enter.
    _lock: WriterLock,
}

#[derive(Clone, Copy)]
enum Recovery {
    Ready,
    CheckAppend(u64),
    #[cfg(unix)]
    CheckRename,
    #[cfg(unix)]
    SyncDirectory,
    ReopenRequired,
}

impl Journal {
    #[cfg(unix)]
    pub(crate) fn open(data: &Root) -> Result<Self> {
        let dir = data.journal_dir()?;
        let lock = open_private(&dir, LOCK, OFlags::CREATE)?;
        let lock = match WriterLock::acquire(lock) {
            Ok(lock) => lock,
            Err(TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        };
        discard_staged(&dir)?;
        let log = match open_private(&dir, LOG, OFlags::empty()) {
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                let log = stage(&dir, &BTreeMap::new(), &BTreeSet::new())?;
                fs::renameat(&dir, NEXT, &dir, LOG)?;
                log
            }
            result => result?,
        };
        // Publish the lock and any new journal or recovered rename durably.
        dir.sync_all()?;
        Self::from_open_log(dir, log, lock)
    }

    fn from_open_log(
        dir: Directory,
        mut log: PrivateFile,
        lock: WriterLock,
        #[cfg(windows)] active: windows::Slot,
    ) -> Result<Self> {
        let (grants, end, snapshot_end) = format::recover(&mut log)?;
        if file_len(&log)? != end {
            log.set_len(end)?;
        }
        log.sync_all()?;
        log.seek(io::SeekFrom::Start(end))?;
        #[cfg(unix)]
        let metered = open_usage(&dir)?;
        #[cfg(windows)]
        let (metered, usage_active) = windows::open_usage(&dir)?;
        if metered.ids().any(|id| grants.contains_key(&id)) {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            dir,
            log,
            grants,
            metered,
            end,
            snapshot_end,
            recovery: Cell::new(Recovery::Ready),
            #[cfg(windows)]
            active,
            #[cfg(windows)]
            usage_active,
            #[cfg(all(windows, test))]
            compaction_hook: None,
            _lock: lock,
        })
    }

    /// Register a stable grant ID idempotently. Reattachment cannot reset usage.
    pub(crate) fn register_grant(&mut self, id: GrantId) -> Result<()> {
        self.ready()?;
        if self.metered.contains(id) {
            return Err(Error::ConflictingAttempt);
        }
        if !self.grants.contains_key(&id) {
            self.append(format::Record::Grant(id))?;
            self.grants.insert(id, Grant::default());
        }
        Ok(())
    }

    pub(crate) fn usage(&self, id: GrantId) -> Result<&Budget> {
        self.ready()?;
        match self.metered.usage(id) {
            Some(used) => Ok(used),
            None => Ok(&self.grant(id)?.used),
        }
    }

    pub(super) fn metered(&self) -> Result<&usage::Store> {
        self.ready()?;
        Ok(&self.metered)
    }

    pub(super) fn metered_mut(&mut self) -> Result<&mut usage::Store> {
        self.ready()?;
        Ok(&mut self.metered)
    }

    pub(super) fn provision_metered(
        &mut self,
        id: GrantId,
        owner: usage::Owner,
        original: usage::Ceiling,
    ) -> Result<()> {
        if self.grants.contains_key(&id) {
            return Err(Error::ConflictingAttempt);
        }
        self.metered_mut()?.provision(id, owner, original)
    }

    pub(crate) fn reservation(
        &self,
        id: GrantId,
        attempt: AttemptId,
    ) -> Result<Option<&Reservation>> {
        Ok(self.grant(id)?.attempts.get(&attempt))
    }

    /// Only permanent retirement qualifies. A temporary policy restriction,
    /// a replaceable handle, or a deadline on a reversible branch can lift.
    pub(crate) fn close_grant(&mut self, id: GrantId) -> Result<()> {
        if self.metered()?.contains(id) {
            return self.metered_mut()?.close(id);
        }
        if !self.grant(id)?.closed {
            self.append(format::Record::Close(id))?;
            self.grants.get_mut(&id).expect("registered grant").closed = true;
        }
        Ok(())
    }

    /// Recheck ceilings for an already charged attempt, without charging again.
    pub(crate) fn check_reserved(
        &self,
        id: GrantId,
        attempt: AttemptId,
        reservation: &Reservation,
        caps: &Budget,
    ) -> Result<()> {
        let grant = self.open_grant(id)?;
        if grant.attempts.get(&attempt) != Some(reservation) {
            return Err(Error::ConflictingAttempt);
        }
        let used = &grant.used;
        if used.requests > caps.requests
            || used.amounts.fees > caps.amounts.fees
            || used.amounts.spend > caps.amounts.spend
            || !used.amounts.assets_within(&caps.amounts)
        {
            return Err(Error::LimitExceeded);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn reserve(
        &mut self,
        id: GrantId,
        attempt: AttemptId,
        reservation: Reservation,
        caps: &Budget,
    ) -> Result<Reserve> {
        self.reserve_checked(id, attempt, reservation, caps, None, || Ok(()))
    }

    /// Validate the reservation against both grants and charge them in one frame.
    /// The caller can recheck its deadline just before the append begins.
    pub(super) fn reserve_checked<E: From<Error>>(
        &mut self,
        id: GrantId,
        attempt: AttemptId,
        reservation: Reservation,
        caps: &Budget,
        host: Option<(GrantId, &Budget)>,
        before_append: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<Reserve, E> {
        let host = if let Some((host, caps)) = host {
            let grant = self.open_grant(host)?;
            if host == id || grant.attempts.contains_key(&attempt) {
                return Err(Error::ConflictingAttempt.into());
            }
            Some((host, grant.checked_usage(&reservation.debit, Some(caps))?))
        } else {
            None
        };
        let grant = self.open_grant(id)?;
        if let Some(previous) = grant.attempts.get(&attempt) {
            return if *previous == reservation {
                Ok(Reserve::AlreadyRecorded)
            } else {
                Err(Error::ConflictingAttempt.into())
            };
        }
        let used = grant.checked_usage(&reservation.debit, Some(caps))?;
        before_append()?;
        let record = match &host {
            Some((host, _)) => format::Record::HostedAttempt(id, *host, attempt, &reservation),
            None => format::Record::Attempt(id, attempt, &reservation),
        };
        self.append(record)?;
        if let Some((host, used)) = host {
            self.grants
                .get_mut(&host)
                .expect("registered host grant")
                .record(attempt, reservation.clone(), used);
        }
        self.grants
            .get_mut(&id)
            .expect("the registered grant remains present during append")
            .record(attempt, reservation, used);
        Ok(Reserve::Recorded)
    }

    fn grant(&self, id: GrantId) -> Result<&Grant> {
        self.ready()?;
        self.grants.get(&id).ok_or(Error::UnknownGrant)
    }

    fn open_grant(&self, id: GrantId) -> Result<&Grant> {
        let grant = self.grant(id)?;
        if grant.closed {
            return Err(Error::ClosedGrant);
        }
        Ok(grant)
    }

    fn ready(&self) -> Result<()> {
        match self.recovery.get() {
            Recovery::Ready => return self.metered.ready(),
            Recovery::ReopenRequired => return Err(Error::ReopenRequired),
            Recovery::CheckAppend(expected_end) => {
                let log = &self.log;
                let length = file_len(log)?;
                #[cfg(unix)]
                let checked = format::recover(&mut log.try_clone()?);
                #[cfg(windows)]
                let checked = format::recover_stream(&mut log.snapshot(), length);
                let valid = match checked {
                    Ok((_, end, snapshot_end)) => {
                        (self.end..=expected_end).contains(&length)
                            && (end == self.end || end == expected_end)
                            && snapshot_end == self.snapshot_end
                    }
                    Err(Error::Corrupt) => false,
                    Err(error) => return Err(error),
                };
                #[cfg(unix)]
                let writable = fs::fcntl_getfl(log)?.contains(OFlags::RDWR);
                #[cfg(windows)]
                let writable = true; // Windows opens the log through open_mutable.
                if !valid || !writable {
                    self.recovery.set(Recovery::ReopenRequired);
                    return Err(Error::ReopenRequired);
                }
                // No effect was admitted on the failed append. Remove its
                // charge durably before accepting further requests.
                log.set_len(self.end)?;
                #[cfg(unix)]
                {
                    let mut log = log;
                    log.seek(io::SeekFrom::Start(self.end))?;
                }
                log.sync_all()?;
            }
            #[cfg(unix)]
            Recovery::CheckRename => {
                let current = fs::statat(&self.dir, LOG, AtFlags::SYMLINK_NOFOLLOW);
                let opened = fs::fstat(&self.log)?;
                match current {
                    Ok(stat) if (stat.st_dev, stat.st_ino) == (opened.st_dev, opened.st_ino) => {}
                    Ok(_) | Err(Errno::NOENT) => {
                        self.recovery.set(Recovery::ReopenRequired);
                        return Err(Error::ReopenRequired);
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            #[cfg(unix)]
            Recovery::SyncDirectory => sync_dir(&self.dir)?,
        }
        self.recovery.set(Recovery::Ready);
        self.metered.ready()
    }

    pub(super) fn flush(&self) -> Result<()> {
        self.ready()?;
        self.log.sync_all()?;
        #[cfg(unix)]
        sync_dir(&self.dir)?;
        Ok(())
    }

    fn append(&mut self, record: format::Record<'_>) -> Result<()> {
        let end = self
            .end
            .checked_add(record.frame_len()?)
            .ok_or(Error::Overflow)?;
        #[cfg(windows)]
        let _space = windows::reserve_append(&self.dir, self.log.stamp()?, end)?;
        #[cfg(unix)]
        let log = &mut self.log;
        #[cfg(windows)]
        let log = {
            let log = &mut self.log;
            log.seek(io::SeekFrom::Start(self.end))?;
            log
        };
        // Check the log under the writer lock before using the counters again.
        self.recovery.set(Recovery::CheckAppend(end));
        let append = format::append(log, record).and_then(|()| log.sync_all().map_err(Error::from));
        self.finish_append(end, append)
    }

    fn finish_append(&mut self, end: u64, append: Result<()>) -> Result<()> {
        append?;
        self.end = end;
        self.recovery.set(Recovery::Ready);
        Ok(())
    }

    #[cfg(test)]
    fn compact(&mut self) -> Result<()> {
        self.compact_ended(|_, _| false)
    }

    pub(super) fn compaction_due(&self) -> bool {
        // The admission owner applies this relative trigger before appending.
        self.end - self.snapshot_end >= self.snapshot_end || self.metered.compaction_due()
    }

    pub(super) fn compact_ended(&mut self, ended: impl Fn(GrantId, &Budget) -> bool) -> Result<()> {
        self.ready()?;
        let metered_retiring: Vec<_> = self
            .metered
            .ids()
            .filter(|&id| ended(id, self.metered.usage(id).expect("registered grant")))
            .collect();
        for id in metered_retiring {
            self.metered.close(id)?;
        }
        #[cfg(unix)]
        if self.metered.compaction_due() {
            discard(&self.dir, USAGE_NEXT)?;
            let mut next = open_private(&self.dir, USAGE_NEXT, OFlags::CREATE | OFlags::EXCL)?;
            let end = self.metered.checkpoint(&mut next)?;
            self.recovery.set(Recovery::ReopenRequired);
            fs::renameat(&self.dir, USAGE_NEXT, &self.dir, USAGE)?;
            self.dir.sync_all()?;
            self.metered.adopt_checkpoint(next, end);
            self.recovery.set(Recovery::Ready);
        }
        // The usage log uses its own pair of fixed files and selection.
        #[cfg(windows)]
        if self.metered.compaction_due() {
            self.replace_usage_checkpoint()?;
        }
        let retiring: BTreeSet<_> = self
            .grants
            .iter()
            .filter_map(|(&id, grant)| (!grant.closed && ended(id, &grant.used)).then_some(id))
            .collect();
        #[cfg(unix)]
        let (next, end) = {
            discard_staged(&self.dir)?;
            let mut next = stage(&self.dir, &self.grants, &retiring)?;
            let end = next.stream_position()?;
            self.recovery.set(Recovery::CheckRename);
            fs::renameat(&self.dir, NEXT, &self.dir, LOG)?;
            (next, end)
        };
        #[cfg(windows)]
        let (next, end) = self.replace_checkpoint(&retiring)?;
        // The rename installed the new log. Keep using that inode and require
        // the directory sync before admitting any subsequent work.
        #[cfg(unix)]
        self.recovery.set(Recovery::SyncDirectory);
        self.log = next;
        #[cfg(windows)]
        self.recovery.set(Recovery::Ready);
        self.end = end;
        self.snapshot_end = end;
        for id in retiring {
            self.grants.get_mut(&id).expect("registered grant").closed = true;
        }
        for grant in self.grants.values_mut() {
            if grant.closed {
                grant.attempts.clear();
            }
        }
        self.ready()
    }
}

#[cfg(unix)]
fn open_private(dir: &File, name: &str, extra: OFlags) -> Result<File> {
    let fd = fs::openat(dir, name, FILE_FLAGS | OFlags::RDWR | extra, FILE_MODE)?;
    let stat = fs::fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || Mode::from_raw_mode(stat.st_mode) != FILE_MODE
        || stat.st_nlink != 1
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
    }
    Ok(fd.into())
}

/// Open or create the usage log after the attempt log recovered.
#[cfg(unix)]
fn open_usage(dir: &File) -> Result<usage::Store> {
    discard(dir, USAGE_NEXT)?;
    let usage = match open_private(dir, USAGE, OFlags::empty()) {
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            let mut file = open_private(dir, USAGE_NEXT, OFlags::CREATE | OFlags::EXCL)?;
            usage::empty(&mut file)?;
            fs::renameat(dir, USAGE_NEXT, dir, USAGE)?;
            dir.sync_all()?;
            file
        }
        result => result?,
    };
    usage::Store::open(usage)
}

#[cfg(unix)]
fn discard_staged(dir: &File) -> Result<()> {
    discard(dir, NEXT)
}

#[cfg(unix)]
fn discard(dir: &File, name: &str) -> Result<()> {
    match fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn stage(
    dir: &File,
    grants: &BTreeMap<GrantId, Grant>,
    retiring: &BTreeSet<GrantId>,
) -> Result<File> {
    let mut next = open_private(dir, NEXT, OFlags::CREATE | OFlags::EXCL)?;
    format::checkpoint(&mut next, grants, retiring)?;
    next.sync_all()?;
    Ok(next)
}

#[cfg(all(test, unix))]
#[test]
fn disk_shortage_allows_the_same_journal_to_append_after_rollback() {
    use std::io::Write;

    use crate::local::roots::tests::TestTree;

    for errno in [Errno::NOSPC, Errno::DQUOT] {
        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let mut journal = Journal::open(&data).unwrap();
        let previous = GrantId([1; 32]);
        let next = GrantId([2; 32]);
        journal.register_grant(previous).unwrap();
        let end = journal.end;
        // Simulate a short write before the kernel reported a storage limit.
        journal.log.write_all(&[1, 2, 3]).unwrap();
        journal.recovery.set(Recovery::CheckAppend(end + 3));
        let error = journal
            .finish_append(end + 3, Err(errno.into()))
            .unwrap_err();
        assert!(
            matches!(error, Error::Io(error) if error.raw_os_error() == Some(errno.raw_os_error()))
        );
        journal.register_grant(next).unwrap();
        journal.flush().unwrap();
        assert_eq!(
            journal.end,
            end + format::Record::Grant(next).frame_len().unwrap()
        );
        drop(journal);
        let journal = Journal::open(&data).unwrap();
        assert!(journal.usage(previous).is_ok());
        assert!(journal.usage(next).is_ok());
    }
}

#[cfg(all(test, unix))]
mod tests;

#[cfg(all(test, unix))]
#[test]
fn inherited_descriptors_keep_a_close_only_lock() {
    use super::roots::tests::TestTree;
    use super::roots::with_child_before_exec;

    {
        let tree = TestTree::new();
        let root = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let dir = root.journal_dir().unwrap();
        let close_only = open_private(&dir, LOCK, OFlags::CREATE).unwrap();
        close_only.try_lock().unwrap();
        with_child_before_exec(|| {
            with_child_before_exec(|| {
                drop(close_only);
                assert!(matches!(Journal::open(&root), Err(Error::Busy)));
            });
            // The first child still holds the descriptor after the second
            // child has exec'd and exited.
            assert!(matches!(Journal::open(&root), Err(Error::Busy)));
        });
    }

    let tree = TestTree::new();
    let root = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let journal = Journal::open(&root).unwrap();
    with_child_before_exec(|| {
        drop(journal);
        let _owner = Journal::open(&root).unwrap();
        assert!(matches!(Journal::open(&root), Err(Error::Busy)));
    });
}
