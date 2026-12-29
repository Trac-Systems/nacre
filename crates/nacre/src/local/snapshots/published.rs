#[cfg(unix)]
use std::fs::TryLockError;
use std::{
    fs::File,
    io::{self, Read, Write},
};

use nacre_order::node::{At, ReadPin};

use crate::failure::Failure;

use super::{Code, DIRECTORY, Root, private, startup_failure};

const MAGIC: &[u8] = b"NACRE-LOCAL-SNAPSHOT-1\0";

pub(in crate::local) fn snapshot_name(at: At) -> String {
    let id = blake3::Hash::from_bytes(at.block_id);
    format!("{:020}-{id}.nbe", at.height)
}

/// Publish or reopen the snapshot of the same checked point. The caller
/// holds the node writer lease and has checked the head by genesis replay.
pub(in crate::local) fn publish(data: &Root, pin: &ReadPin<'_>) -> Result<(), Failure> {
    let dir = data.create_dir(DIRECTORY).map_err(storage)?;
    private::check_private_dir(&dir).map_err(storage)?;
    let name = snapshot_name(pin.at());
    match open_published(&dir, &name) {
        Ok(file) => verify(pin, file),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            install(&dir, &name, pin)?;
            verify(pin, open_published(&dir, &name).map_err(storage)?)
        }
        Err(error) => Err(storage(error)),
    }
}

/// Hold the returned file until the read finishes. Windows denies deletion
/// through its share mode. Unix readers hold the shared lock on the file.
fn open_published(dir: &Root, name: &str) -> io::Result<File> {
    let file = private::open(dir, name)?;
    #[cfg(unix)]
    file.try_lock_shared().map_err(lock_error)?;
    Ok(file)
}

#[cfg(unix)]
fn lock_error(error: TryLockError) -> io::Error {
    match error {
        TryLockError::WouldBlock => io::ErrorKind::WouldBlock.into(),
        TryLockError::Error(error) => error,
    }
}

pub(in crate::local) fn remove_unpinned(dir: &Root, name: &str) -> io::Result<()> {
    #[cfg(unix)]
    let _locked = match private::open(dir, name) {
        Ok(file) => match file.try_lock() {
            Ok(()) => file,
            Err(TryLockError::WouldBlock) => return Ok(()),
            Err(TryLockError::Error(error)) => return Err(error),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    match private::remove(dir, name) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::NotFound
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

/// Local container: magic, each canonical PartRef followed by its raw
/// part, then the canonical SnapshotIndex and its little-endian u16 length.
/// The part references also let a publisher derive the 12 §4.2 list paths.
fn encode(pin: &ReadPin<'_>, mut out: impl Write) -> Result<(), Failure> {
    out.write_all(MAGIC).map_err(storage)?;
    let index = pin
        .write_snapshot(|reference, part| {
            out.write_all(reference)?;
            out.write_all(part)
        })
        .map_err(|error| match error {
            nacre_order::node::Failure::Io(error)
            | nacre_order::node::Failure::Model(nacre_store::Error::Io(error)) => storage(error),
            error => startup_failure(error),
        })?;
    let len = u16::try_from(index.len()).map_err(|_| Code::Unverified)?;
    out.write_all(&index).map_err(storage)?;
    out.write_all(&len.to_le_bytes()).map_err(storage)?;
    Ok(())
}

fn verify(pin: &ReadPin<'_>, mut file: File) -> Result<(), Failure> {
    let mut buffer = [0; 8192];
    let mut compare = |mut expected: &[u8]| {
        while !expected.is_empty() {
            let len = expected.len().min(buffer.len());
            file.read_exact(&mut buffer[..len])?;
            if buffer[..len] != expected[..len] {
                return Err(io::ErrorKind::InvalidData.into());
            }
            expected = &expected[len..];
        }
        Ok(())
    };
    encode(pin, Writer(&mut compare))?;
    if file.read(&mut buffer[..1]).map_err(storage)? != 0 {
        return Err(Code::Unverified.into());
    }
    Ok(())
}

struct Writer<F>(F);

impl<F: FnMut(&[u8]) -> io::Result<()>> Write for Writer<F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
fn install(dir: &Root, name: &str, pin: &ReadPin<'_>) -> Result<(), Failure> {
    use rustix::fs::{self, Mode, RenameFlags};

    const STAGE: &str = ".snapshot.stage";
    match private::remove(dir, STAGE) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        result => result.map_err(storage)?,
    }
    let mut file = dir.create_private(STAGE).map_err(storage)?;
    let result = (|| {
        let parent = dir.launcher_dir();
        fs::fchmod(&file, Mode::RUSR | Mode::WUSR).map_err(|error| storage(error.into()))?;
        encode(pin, &mut file)?;
        file.sync_all().map_err(storage)?;
        fs::renameat_with(parent, STAGE, parent, name, RenameFlags::NOREPLACE)
            .map_err(|error| storage(error.into()))?;
        parent.sync_all().map_err(storage)
    })();
    if result.is_err() {
        let _ = private::remove(dir, STAGE);
    }
    result
}

#[cfg(windows)]
fn install(dir: &Root, name: &str, pin: &ReadPin<'_>) -> Result<(), Failure> {
    use nacre_host::windows::{commit::Stage, files::Name};

    let directory = dir.private_directory().map_err(storage)?;
    let target = Name::text(name).map_err(storage)?;
    let mut stage = Stage::create(&directory).map_err(storage)?;
    let mut offset = 0u64;
    let mut write = |bytes: &[u8]| {
        stage.write_at(offset, bytes)?;
        offset += bytes.len() as u64;
        Ok(())
    };
    encode(pin, Writer(&mut write))?;
    stage
        .publish_new(&directory, &target, &mut |_| Ok(()))
        .map_err(|error| storage(error.into()))?;
    Ok(())
}

fn storage(error: io::Error) -> Failure {
    let code = match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => Code::Unverified,
        io::ErrorKind::WouldBlock => Code::Busy,
        _ => Code::Unavailable,
    };
    Failure::startup_io(error, code.into())
}
