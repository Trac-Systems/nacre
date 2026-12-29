//! Windows seen writer recovery under the directory's writer lease.

use super::{Directory, Name, POLL, deadline_remaining};
use aws_lc_rs::digest::{SHA256, digest};
use nacre_host::windows::capacity::DiskBudget;
use nacre_host::windows::files::{FileIdentity, ReaderShare, Stamp, stamp};
use nacre_host::windows::lease::Lease;
use nacre_host::windows::process::{ProcessIdentity, process_has_exited};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsHandle;
use std::thread;
use std::time::Instant;

const GENERATION_FILE: &str = ".writer-generation";
const LOCK: &str = ".writer.lock";
const OWNER: &str = "owner";
const GENERATION_BYTES: usize = 28;
const RECORD_BYTES: usize = GENERATION_BYTES + 32;
const OPEN_REPARSE_POINT: u32 = 0x00200000;
const SHARE_READ: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Generation {
    token: [u8; 16],
    process: ProcessIdentity,
}

impl Generation {
    pub(super) fn new(process: ProcessIdentity) -> io::Result<Self> {
        let mut token = [0; 16];
        getrandom::fill(&mut token).map_err(io::Error::other)?;
        Ok(Self { token, process })
    }

    fn bytes(self) -> [u8; GENERATION_BYTES] {
        let mut bytes = [0; GENERATION_BYTES];
        bytes[..16].copy_from_slice(&self.token);
        bytes[16..20].copy_from_slice(&self.process.pid.to_le_bytes());
        bytes[20..].copy_from_slice(&self.process.created.to_le_bytes());
        bytes
    }

    fn from_record(record: &[u8; RECORD_BYTES]) -> Option<Self> {
        let (bytes, checksum) = record.split_at(GENERATION_BYTES);
        if digest(&SHA256, bytes).as_ref() != checksum {
            return None;
        }
        let process = ProcessIdentity {
            pid: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            created: u64::from_le_bytes(bytes[20..].try_into().unwrap()),
        };
        if process.pid == 0 || process.created == 0 {
            return None;
        }
        Some(Self {
            token: bytes[..16].try_into().unwrap(),
            process,
        })
    }

    fn record(self) -> String {
        format!(
            r#"{{"version":2,"pid":{},"created":"{:016x}","token":"{}"}}"#,
            self.process.pid,
            self.process.created,
            hex::encode(self.token)
        )
    }

    fn leftover(self, suffix: &str) -> io::Result<Name> {
        Name::text(&format!("{LOCK}-{}.{suffix}", hex::encode(self.token)))
    }
}

fn conflict(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn retry_io<T>(deadline: Instant, mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        deadline_remaining(Instant::now(), deadline)?;
        match operation() {
            Err(error)
                if (matches!(error.raw_os_error(), Some(32 | 33))
                    || matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ))
                    && let Some(left) = deadline.checked_duration_since(Instant::now())
                    && !left.is_zero() =>
            {
                thread::sleep(POLL.min(left));
                if Instant::now() >= deadline {
                    return Err(error);
                }
            }
            result => return result,
        }
    }
}

pub(super) struct WriterState {
    pub(super) directory: Directory,
    _lease: Lease,
}

impl WriterState {
    pub(super) fn open(directory: Directory) -> io::Result<Self> {
        let lease = Lease::try_acquire_writer(&directory)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "seen writer lease held"))?;
        Ok(Self {
            directory,
            _lease: lease,
        })
    }

    fn load(&self, deadline: Instant) -> io::Result<Option<(Option<Generation>, FileIdentity)>> {
        let name = Name::text(GENERATION_FILE)?;
        let file = match retry_io(deadline, || {
            self.directory.open_read(&name, ReaderShare::Pinned)
        }) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if file.stamp()?.length != RECORD_BYTES as u64 {
            return Ok(Some((None, file.identity())));
        }
        let mut bytes = [0; RECORD_BYTES];
        retry_io(deadline, || {
            file.io()
                .read_exact_at(0, &mut bytes)
                .map_err(|error| error.error)
        })?;
        Ok(Some((Generation::from_record(&bytes), file.identity())))
    }

    // Only the lease holder calls this, after the supervised job has drained.
    // The generation record is kept until its exact leftover names are gone.
    pub(super) fn recover(&self, deadline: Instant) -> io::Result<Option<FileIdentity>> {
        let previous = self.load(deadline)?;
        let writer = Name::text(LOCK)?;
        let owned = retry_io(deadline, || self.directory.probe(&writer))?;
        let Some((Some(generation), identity)) = previous else {
            if owned.is_some() {
                return Err(conflict(
                    "seen writer has no verified supervised generation",
                ));
            }
            // An interrupted record write happened after recovery retired
            // the prior lock and before the next writer was ever resumed.
            return Ok(previous.map(|(_, identity)| identity));
        };
        let temp = generation.leftover("tmp")?;
        let stale = generation.leftover("stale")?;
        let temporary = retry_io(deadline, || self.directory.probe(&temp))?;
        let retired = retry_io(deadline, || self.directory.probe(&stale))?;
        if (owned.is_some() || temporary.is_some() || retired.is_some())
            && !process_has_exited(generation.process)?
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "seen writer is still running",
            ));
        }
        if let Some(target) = temporary {
            self.clean_lock(&temp, target, generation, deadline)?;
        }
        if let Some(target) = retired {
            self.clean_lock(&stale, target, generation, deadline)?;
        }
        if let Some(target) = owned {
            // Validate the complete current owner before the rename. Once
            // moved, a crash midway through deletion leaves an attributable name.
            let (lock, owner) = self.inspect_lock(&writer, target, generation, false, deadline)?;
            drop((lock, owner));
            retry_io(deadline, || {
                self.directory
                    .rename_matching_entry(&writer, &stale, target.identity)
            })?;
            self.clean_lock(&stale, target, generation, deadline)?;
        }
        Ok(Some(identity))
    }

    fn inspect_lock(
        &self,
        name: &Name,
        expected: Stamp,
        generation: Generation,
        allow_partial: bool,
        deadline: Instant,
    ) -> io::Result<(Directory, Option<Stamp>)> {
        let lock = retry_io(deadline, || self.directory.open_child(name))?;
        if lock.identity() != expected.identity {
            return Err(conflict("seen lock identity changed"));
        }
        let owner = Name::text(OWNER)?;
        let mut occupant = false;
        lock.entries(|entry| {
            deadline_remaining(Instant::now(), deadline)?;
            if entry.name != OWNER || occupant {
                return Err(conflict("unknown file in seen writer lock"));
            }
            occupant = true;
            Ok(())
        })?;
        let record = retry_io(deadline, || lock.probe(&owner))?;
        if let Some(record) = record {
            let expected = generation.record();
            let length = usize::try_from(record.length)
                .map_err(|_| conflict("invalid seen writer record size"))?;
            if record.directory
                || length > expected.len()
                || (!allow_partial && length != expected.len())
            {
                return Err(conflict("invalid seen writer record"));
            }
            let mut observed = vec![0; length];
            retry_io(deadline, || {
                let mut file = open_owner(&lock, &owner, record)?;
                file.read_exact(&mut observed)
            })?;
            if !expected.as_bytes().starts_with(&observed) {
                return Err(conflict(
                    "seen writer differs from the supervised generation",
                ));
            }
        } else if !allow_partial {
            return Err(conflict("seen writer record is missing"));
        }
        Ok((lock, record))
    }

    fn clean_lock(
        &self,
        name: &Name,
        expected: Stamp,
        generation: Generation,
        deadline: Instant,
    ) -> io::Result<()> {
        let (lock, record) = self.inspect_lock(name, expected, generation, true, deadline)?;
        if let Some(record) = record {
            let owner = Name::text(OWNER)?;
            retry_io(deadline, || lock.remove_matching_entry(&owner, record))?;
        }
        drop(lock);
        retry_io(deadline, || {
            self.directory.remove_matching_entry(name, expected)
        })
    }

    pub(super) fn publish(
        &self,
        generation: Generation,
        previous: Option<FileIdentity>,
    ) -> io::Result<()> {
        let name = Name::text(GENERATION_FILE)?;
        let disk = DiskBudget::new(self.directory.handle().try_clone_to_owned()?)?;
        let file = if let Some(expected) = previous {
            let file = self.directory.open_mutable(&name)?;
            if file.identity() != expected {
                return Err(conflict("seen writer generation file changed"));
            }
            file
        } else {
            let unit = disk.measure()?.allocation_unit.get();
            let _entry = disk
                .try_reserve(&[unit])?
                .ok_or(io::ErrorKind::StorageFull)?;
            self.directory.create_file(&name)?
        };
        let growth = (RECORD_BYTES as u64).saturating_sub(file.stamp()?.length);
        let _bytes = disk
            .try_reserve(&[growth])?
            .ok_or(io::ErrorKind::StorageFull)?;
        let bytes = generation.bytes();
        let mut record = [0; RECORD_BYTES];
        record[..GENERATION_BYTES].copy_from_slice(&bytes);
        record[GENERATION_BYTES..].copy_from_slice(digest(&SHA256, &bytes).as_ref());
        file.io()
            .write_all_at(0, &record)
            .map_err(|error| error.error)?;
        file.io().set_len(RECORD_BYTES as u64)?;
        file.io().flush()
    }
}

fn open_owner(directory: &Directory, name: &Name, expected: Stamp) -> io::Result<File> {
    directory.verify_name(name, expected.identity)?;
    let file = directory.with_native_path(|path| {
        OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ)
            .custom_flags(OPEN_REPARSE_POINT)
            .open(path.join(name.to_os_string()))
    })?;
    let found = stamp(file.as_handle())?.require_single_link()?;
    if found.identity != expected.identity || found.directory || found.length != expected.length {
        return Err(conflict("seen owner record changed"));
    }
    directory.verify_name(name, expected.identity)?;
    Ok(file)
}

// Bare's fs stat converts Windows file IDs to Numbers. The supervised child
// uses a private duplex pipe inherited as stdin for receipt operations. The
// native handles and IDs never travel over the network or the Start socket.
mod buckets {
    use super::*;
    use std::io::Write;

    const HEADER_BYTES: usize = 42;
    const RECEIPT_BYTES: usize = 32;

    pub(in crate::supervisor::windows) fn serve(
        writer: &WriterState,
        generation: Generation,
        memory: u64,
        mut input: impl Read,
        mut output: impl Write,
    ) -> io::Result<()> {
        let disk = DiskBudget::new(writer.directory.handle().try_clone_to_owned()?)?;
        loop {
            let mut header = [0; HEADER_BYTES];
            match input.read(&mut header[..1]) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
                    ) =>
                {
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
            input.read_exact(&mut header[1..])?;
            let [op, name_bytes] = header[..2].try_into().unwrap();
            let id = FileIdentity {
                volume_serial: u64::from_le_bytes(header[2..10].try_into().unwrap()),
                id: header[10..26].try_into().unwrap(),
            };
            let offset = u64::from_le_bytes(header[26..34].try_into().unwrap());
            let size = u64::from_le_bytes(header[34..].try_into().unwrap());
            let mut spelling = [0; u8::MAX as usize];
            let spelling = &mut spelling[..usize::from(name_bytes)];
            input.read_exact(spelling)?;

            let result = if op == b'G' && spelling.is_empty() {
                Ok(generation.bytes().into())
            } else {
                let name = bucket_name(spelling)?;
                let expected = (id.volume_serial != 0 || id.id != [0; 16]).then_some(id);
                match op {
                    b'A' if size > 0 && size.is_multiple_of(RECEIPT_BYTES as u64) => {
                        let mut bytes = match measured_buffer(size, memory) {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                output.write_all(&[status(&error)])?;
                                continue;
                            }
                        };
                        output.write_all(&[0])?;
                        input.read_exact(&mut bytes)?;
                        writer
                            .append(&disk, &name, expected, offset, &bytes)
                            .map(encode_stamp)
                    }
                    b'S' => writer
                        .directory
                        .open_read(&name, ReaderShare::Pinned)
                        .and_then(|file| file.stamp())
                        .map(encode_stamp),
                    b'R' => writer.read_bucket(&name, expected, offset, size, memory),
                    b'T' => writer
                        .truncate_bucket(&name, expected, offset)
                        .map(encode_stamp),
                    b'D' => writer
                        .remove_bucket(&name, expected, offset)
                        .map(|()| Vec::new()),
                    _ => return Err(conflict("invalid seen bucket operation")),
                }
            };
            match result {
                Ok(bytes) => {
                    output.write_all(&[0])?;
                    output.write_all(&bytes)?;
                }
                Err(error) => output.write_all(&[status(&error)])?,
            }
        }
    }

    fn status(error: &io::Error) -> u8 {
        if matches!(error.raw_os_error(), Some(32 | 33)) {
            return 2;
        }
        match error.kind() {
            io::ErrorKind::NotFound => 1,
            io::ErrorKind::WouldBlock => 2,
            io::ErrorKind::InvalidData | io::ErrorKind::AlreadyExists => 3,
            io::ErrorKind::OutOfMemory => 4,
            io::ErrorKind::StorageFull => 5,
            io::ErrorKind::PermissionDenied => 6,
            _ => 7,
        }
    }

    fn bucket_name(spelling: &[u8]) -> io::Result<Name> {
        let name =
            std::str::from_utf8(spelling).map_err(|_| conflict("invalid seen bucket name"))?;
        let hour = name
            .strip_prefix("seen-")
            .and_then(|s| s.strip_suffix(".bin"))
            .ok_or_else(|| conflict("invalid seen bucket name"))?;
        if hour.is_empty()
            || (hour.len() > 1 && hour.starts_with('0'))
            || hour.parse::<u64>().is_err()
            || !hour.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(conflict("invalid seen bucket hour"));
        }
        Name::text(name)
    }

    fn encode_stamp(stamp: Stamp) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(32);
        bytes.extend_from_slice(&stamp.identity.volume_serial.to_le_bytes());
        bytes.extend_from_slice(&stamp.identity.id);
        bytes.extend_from_slice(&stamp.length.to_le_bytes());
        bytes
    }

    fn measured_buffer(size: u64, memory: u64) -> io::Result<Vec<u8>> {
        if size > memory.min(nacre_host::available_memory()? / 4) {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "seen bucket buffer",
            ));
        }
        let size = usize::try_from(size).map_err(|_| io::ErrorKind::OutOfMemory)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        bytes.resize(size, 0);
        Ok(bytes)
    }

    fn check_stamp(stamp: Stamp, expected: Option<FileIdentity>) -> io::Result<Stamp> {
        if expected != Some(stamp.identity) {
            return Err(conflict("seen bucket identity changed"));
        }
        stamp.require_single_link()
    }

    impl WriterState {
        fn read_bucket(
            &self,
            name: &Name,
            expected: Option<FileIdentity>,
            offset: u64,
            size: u64,
            memory: u64,
        ) -> io::Result<Vec<u8>> {
            let file = self.directory.open_read(name, ReaderShare::Pinned)?;
            let stamp = check_stamp(file.stamp()?, expected)?;
            if offset
                .checked_add(size)
                .is_none_or(|end| end > stamp.length)
            {
                return Err(conflict("seen bucket shortened during read"));
            }
            let mut bytes = measured_buffer(size, memory)?;
            file.io()
                .read_exact_at(offset, &mut bytes)
                .map_err(|error| error.error)?;
            Ok(bytes)
        }

        fn append(
            &self,
            disk: &DiskBudget,
            name: &Name,
            expected: Option<FileIdentity>,
            offset: u64,
            receipts: &[u8],
        ) -> io::Result<Stamp> {
            let reserve = |allocated, end: u64| -> io::Result<_> {
                let capacity = disk.measure()?;
                let space = capacity.allocation_bytes([end])?.saturating_sub(allocated);
                let mut growth = nacre_host::windows::capacity::DiskGrowth {
                    physical_bytes: space,
                    stream_bytes: receipts.len() as u64,
                };
                if expected.is_none() {
                    growth.physical_bytes = space
                        .checked_add(capacity.allocation_unit.get())
                        .ok_or(io::ErrorKind::StorageFull)?;
                }
                disk.try_reserve_growth(&[growth])?
                    .ok_or(io::ErrorKind::StorageFull.into())
            };
            let end = offset
                .checked_add(receipts.len() as u64)
                .ok_or(io::ErrorKind::StorageFull)?;
            let (file, _space) = if expected.is_some() {
                let file = self.directory.open_mutable(name)?;
                let stamp = check_stamp(file.stamp()?, expected)?;
                if stamp.length != offset {
                    return Err(conflict("seen bucket length changed"));
                }
                (file, reserve(stamp.allocated, end)?)
            } else {
                if offset != 0 {
                    return Err(conflict("nonzero append offset for new seen bucket"));
                }
                let space = reserve(0, end)?;
                (self.directory.create_file(name)?, space)
            };
            if let Err(error) = file
                .io()
                .write_all_at(offset, receipts)
                .map_err(|error| error.error)
                .and_then(|()| file.io().flush())
            {
                file.io().set_len(offset)?;
                file.io().flush()?;
                return Err(error);
            }
            file.stamp()
        }

        fn truncate_bucket(
            &self,
            name: &Name,
            expected: Option<FileIdentity>,
            length: u64,
        ) -> io::Result<Stamp> {
            let file = self.directory.open_mutable(name)?;
            let stamp = check_stamp(file.stamp()?, expected)?;
            if length > stamp.length
                || stamp.length - length >= RECEIPT_BYTES as u64
                || !length.is_multiple_of(RECEIPT_BYTES as u64)
            {
                return Err(conflict(
                    "seen bucket has complete receipts after the requested length",
                ));
            }
            file.io().set_len(length)?;
            file.io().flush()?;
            file.stamp()
        }

        fn remove_bucket(
            &self,
            name: &Name,
            expected: Option<FileIdentity>,
            length: u64,
        ) -> io::Result<()> {
            let stamp = self.directory.probe(name)?.ok_or(io::ErrorKind::NotFound)?;
            let stamp = check_stamp(stamp, expected)?;
            if stamp.directory || stamp.length != length {
                return Err(conflict("seen cleanup target changed"));
            }
            self.directory.remove_matching_entry(name, stamp)
        }
    }
    #[test]
    fn win_seen_bucket_operations_refuse_same_size_replacement() {
        let (scratch, dir) = super::tests::Scratch::new();
        let disk = DiskBudget::new(dir.handle().try_clone_to_owned().unwrap()).unwrap();
        let writer = WriterState::open(dir).unwrap();
        let name = bucket_name(b"seen-100.bin").unwrap();
        let original = writer.append(&disk, &name, None, 0, &[7; 32]).unwrap();
        let path = scratch.0.join(name.to_os_string());
        std::fs::rename(&path, scratch.0.join("displaced")).unwrap();
        let replacement = writer.append(&disk, &name, None, 0, &[8; 32]).unwrap();
        assert_ne!(original.identity, replacement.identity);
        for refusal in [
            writer
                .append(&disk, &name, Some(original.identity), 32, &[9; 32])
                .map(drop),
            writer
                .append(&disk, &name, Some(original.identity), 32, &[9; 64])
                .map(drop),
            writer.remove_bucket(&name, Some(original.identity), 32),
        ] {
            assert_eq!(refusal.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(std::fs::read(&path).unwrap(), [8; 32]);
        assert_eq!(std::fs::read(scratch.0.join("displaced")).unwrap(), [7; 32]);
        writer
            .remove_bucket(&name, Some(replacement.identity), 32)
            .unwrap();
        assert!(!path.exists());
    }
}

pub(super) use buckets::serve;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use std::time::Duration;

    pub(super) struct Scratch(pub(super) std::path::PathBuf);

    impl Scratch {
        pub(super) fn new() -> (Self, Directory) {
            let base = std::env::var_os("NACRE_TEST_FILE_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let mut token = [0; 16];
            getrandom::fill(&mut token).unwrap();
            let name = Name::text(&format!("nacre-seen-{}", hex::encode(token))).unwrap();
            let dir = Directory::open(&base)
                .unwrap()
                .create_private_child(&name)
                .unwrap();
            (Self(base.join(name.to_os_string())), dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn win_seen_recovery_distinguishes_reuse_and_retries_reads() {
        const ROLE: &str = "NACRE_SEEN_HOLD_PID";
        if std::env::var_os(ROLE).is_some() {
            thread::sleep(Duration::from_secs(30));
            return;
        }
        let (scratch, dir) = Scratch::new();
        let writer = WriterState::open(dir.clone()).unwrap();
        let mut unrelated = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "supervisor::windows::seen::tests::win_seen_recovery_distinguishes_reuse_and_retries_reads"])
            .env(ROLE, "1")
            .spawn().unwrap();
        let live = Generation::new(ProcessIdentity::read(unrelated.as_handle()).unwrap()).unwrap();
        writer.publish(live, None).unwrap();
        let lock = Name::text(LOCK).unwrap();
        let lock_dir = dir.create_private_child(&lock).unwrap();
        let record = scratch.0.join(LOCK).join(OWNER);
        fs::write(&record, live.record()).unwrap();
        let deadline = || Instant::now() + Duration::from_secs(5);
        assert_eq!(
            writer.recover(deadline()).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read_to_string(&record).unwrap(), live.record());

        // The helper still owns this numeric PID, but the prior sidecar's
        // persisted creation time describes a different process generation.
        let retired = Generation {
            process: ProcessIdentity {
                created: live.process.created - 1,
                ..live.process
            },
            ..live
        };
        let old = writer.load(deadline()).unwrap().unwrap().1;
        writer.publish(retired, Some(old)).unwrap();
        fs::write(&record, retired.record()).unwrap();
        drop(lock_dir);

        let temp = retired.leftover("tmp").unwrap();
        drop(dir.create_private_child(&temp).unwrap());
        for seq in 0..65 {
            fs::write(scratch.0.join(format!("unrelated-{seq}")), []).unwrap();
        }
        let unknown = ".writer.lock-ffffffffffffffffffffffffffffffff.tmp";
        fs::create_dir(scratch.0.join(unknown)).unwrap();

        // Take an actual byte-range lock while allowing normal shared opens.
        let locked = fs::File::open(&record).unwrap();
        locked.lock().unwrap();
        let error = writer.recover(Instant::now() + 2 * POLL).unwrap_err();
        assert!(matches!(error.raw_os_error(), Some(32 | 33)), "{error:?}");
        assert!(dir.probe(&lock).unwrap().is_some());
        thread::scope(|scope| {
            let release = scope.spawn(move || {
                thread::sleep(2 * POLL);
                locked.unlock().unwrap();
            });
            assert!(writer.recover(deadline()).unwrap().is_some());
            release.join().unwrap();
        });
        assert!(unrelated.try_wait().unwrap().is_none());
        unrelated.kill().unwrap();
        unrelated.wait().unwrap();
        assert!(dir.probe(&lock).unwrap().is_none());
        assert!(dir.probe(&temp).unwrap().is_none());
        assert!(scratch.0.join(unknown).is_dir());
        let name = Name::text(GENERATION_FILE).unwrap();
        let manifest = dir.open_mutable(&name).unwrap();
        manifest.io().write_all_at(0, &[0; 11]).unwrap();
        manifest.io().flush().unwrap();
        let identity = manifest.identity();
        drop(manifest);
        assert!(writer.load(deadline()).unwrap().unwrap().0.is_none());
        assert_eq!(writer.recover(deadline()).unwrap(), Some(identity));

        for seq in 0..65 {
            assert!(scratch.0.join(format!("unrelated-{seq}")).is_file());
        }
    }
}
