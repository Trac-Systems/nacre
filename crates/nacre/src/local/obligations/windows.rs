//! One redo workspace per obligation, keyed by its canonical target name.

use std::fs::File;

use nacre_host::{
    publish::StorageAllowance,
    windows::{
        commit::{Journal, visit_pending},
        files::Name,
    },
};

use super::*;
use crate::local::journal::storage::{remove_if_present, sync_dir, visit_names, writer};

const REDO: &str = "redo-";
const OWNER: &str = "obligations-writer";
const PUBLICATION_LEASE: &str = ".publish-lease";

pub(super) fn lock_and_recover(dir: &Root, step: &impl Fn(PublishStep)) -> io::Result<Lease> {
    let dir = dir.private_directory()?;
    let guard = writer(&dir, OWNER)?;
    remove_if_present(&dir, STAGING)?;
    let mut pending = Vec::new();
    visit_pending(
        &dir,
        |entry| {
            let name = entry.name.to_str().ok_or_else(invalid)?;
            name.strip_prefix(REDO)
                .map(|target| {
                    validate_target(target)?;
                    Name::text(target)
                })
                .transpose()
        },
        |workspace, target| {
            pending
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            pending.push((workspace.clone(), target.clone()));
            Ok(())
        },
    )?;
    for (workspace, target) in pending {
        let target_is_key = target.to_os_string() == KEY;
        Journal::open_with_allowance(
            &dir,
            &workspace,
            &target,
            StorageAllowance::UNLIMITED,
            |length| check_length(target_is_key, length),
            &mut |barrier| {
                step(barrier);
                Ok(())
            },
        )
        .map_err(io::Error::from)?;
    }
    sync_dir(&dir)?;
    Ok(guard)
}

pub(super) fn record_ids(dir: &Root) -> io::Result<Vec<Hash>> {
    let mut ids = Vec::new();
    visit_names(&dir.private_directory()?, |name| -> io::Result<()> {
        let name = name.ok_or_else(invalid)?;
        match name {
            KEY | OWNER | PUBLICATION_LEASE => Ok(()),
            name if name.starts_with(REDO) => validate_target(&name[REDO.len()..]).map(drop),
            name => {
                let Some(id) = validate_target(name)? else {
                    return Err(invalid());
                };
                ids.try_reserve(1).map_err(|_| io::ErrorKind::OutOfMemory)?;
                ids.push(id);
                Ok(())
            }
        }
    })?;
    Ok(ids)
}

fn validate_target(name: &str) -> io::Result<Option<Hash>> {
    if name == KEY {
        return Ok(None);
    }
    let id = name.parse::<blake3::Hash>().map_err(|_| invalid())?;
    if id.to_hex().as_str() != name {
        return Err(invalid());
    }
    Ok(Some(*id.as_bytes()))
}

pub(super) fn publish(
    dir: &Root,
    name: &str,
    parts: &[&[u8]],
    step: &impl Fn(PublishStep),
) -> io::Result<()> {
    let length = parts.iter().try_fold(0_u64, |total, part| {
        total
            .checked_add(part.len() as u64)
            .ok_or(io::ErrorKind::FileTooLarge)
    })?;
    let mut hook = |barrier| {
        step(barrier);
        Ok(())
    };
    let dir = dir.private_directory()?;
    let (mut journal, _) = Journal::open_with_allowance(
        &dir,
        &Name::text(&format!("{REDO}{name}"))?,
        &Name::text(name)?,
        StorageAllowance::UNLIMITED,
        |length| check_length(name == KEY, length),
        &mut |barrier| {
            use nacre_host::windows::commit::{Barrier, Operation};
            let op = match barrier {
                Barrier::Before(op) | Barrier::After(op) => op,
            };
            if matches!(
                op,
                Operation::AcquireLease
                    | Operation::BootstrapDirectory
                    | Operation::BootstrapSlot
                    | Operation::BootstrapFlush
            ) {
                hook(barrier)?;
            }
            Ok(())
        },
    )
    .map_err(io::Error::from)?;
    // Feed the exact format as one stream without making another plaintext or
    // ciphertext allocation. The redo workspace accounts for its own writes and the staging writes.
    let input = ChunkReader {
        remaining: parts.iter().copied(),
        current: &[],
    };
    journal
        .commit(
            input,
            length,
            false,
            |_| check_length(name == KEY, length),
            &mut hook,
        )
        .map(drop)
        .map_err(Into::into)
}

struct ChunkReader<'a> {
    remaining: std::iter::Copied<std::slice::Iter<'a, &'a [u8]>>,
    current: &'a [u8],
}

impl Read for ChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.current.is_empty() {
            let Some(next) = self.remaining.next() else {
                return Ok(0);
            };
            self.current = next;
        }
        self.current.read(buf)
    }
}

fn check_length(key: bool, length: u64) -> io::Result<()> {
    if key {
        return if length == 32 { Ok(()) } else { Err(invalid()) };
    }
    if length < (MAGIC.len() + 4 + 24 + 16) as u64 {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn read_buffers(file: &File, header: usize) -> io::Result<Vec<u8>> {
    let overhead = (MAGIC.len() + 4 + 24 + header) as u64;
    let length = file
        .metadata()?
        .len()
        .checked_sub(overhead)
        .ok_or_else(invalid)?;
    let ciphertext = usize::try_from(length).map_err(|_| io::ErrorKind::OutOfMemory)?;
    if ciphertext < 16 {
        return Err(invalid());
    }
    check_buffers(header, ciphertext)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(ciphertext)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    bytes.resize(ciphertext, 0);
    Ok(bytes)
}

pub(super) fn check_buffers(header: usize, ciphertext: usize) -> io::Result<()> {
    let available = nacre_host::available_memory()?;
    let bytes = (ciphertext as u64)
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(header as u64))
        .ok_or(io::ErrorKind::OutOfMemory)?;
    if bytes > available / 8 {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    Ok(())
}
