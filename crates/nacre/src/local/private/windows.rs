//! Private launcher state on Windows. Publication and redo use the host file APIs.

use std::{
    fs::File,
    io::{self, Read, Write},
    os::windows::io::AsHandle,
    path::{Path, PathBuf},
};

use nacre_host::{
    publish::sync_directory,
    windows::{
        commit::{Barrier, Journal, Operation, Receipt, Stage},
        files::{Directory, FileIdentity, Name, ReaderShare, Stamp, sharing_as_would_block, stamp},
        lease::{Lease, Mode},
    },
};

use super::{CONFIG_DIR, Sample, random_io, read_bytes};
use crate::local::roots::{FileAccess, GENERATION_LEASE_PREFIX, Root};

pub(super) fn account_dir() -> io::Result<PathBuf> {
    #[cfg(not(nacre_nt1_cli_test))]
    {
        nacre_host::windows::security::profile_dir()
            .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))
    }
    #[cfg(nacre_nt1_cli_test)]
    {
        std::env::var_os("NACRE_NT1_TEST_ACCOUNT_HOME")
            .map(PathBuf::from)
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
}

pub(in crate::local) fn config_dir(create: bool) -> io::Result<Root> {
    config_in(&account_dir()?, create)
}

pub(super) fn config_in(account: &Path, create: bool) -> io::Result<Root> {
    Root::open_native(account)?.private_child(CONFIG_DIR, create)
}

pub(in crate::local) fn check_config_dir(dir: &Root) -> io::Result<()> {
    check_private_dir(dir)
}

pub(in crate::local) fn check_private_dir(dir: &Root) -> io::Result<()> {
    dir.private_directory().map(drop)
}

/// Here the account's own access list covers what another program wrote.
pub(in crate::local) fn check_owned_dir(dir: &Root) -> io::Result<()> {
    check_private_dir(dir)
}

pub(in crate::local) fn open_owned(dir: &Root, name: &str) -> io::Result<File> {
    open(dir, name)
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "expected a private, single-link file",
    )
}

fn replaced() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "private file was replaced")
}

fn check_links(evidence: Stamp) -> io::Result<()> {
    if evidence.directory || evidence.links != 1 || evidence.delete_pending {
        return Err(denied());
    }
    Ok(())
}

pub(in crate::local) fn open(dir: &Root, name: &str) -> io::Result<File> {
    let directory = dir.private_directory()?;
    let name = Name::text(name)?;
    let file = dir.open_named_file(&name, FileAccess::Read)?;
    if !check_current(&directory, &name, &file)? {
        return Err(replaced());
    }
    Ok(file)
}

pub(in crate::local) fn read(dir: &Root, name: &str, max: u64) -> io::Result<Vec<u8>> {
    read_bytes(&open(dir, name)?, max).map_err(sharing_as_would_block)
}

pub(super) fn check_current_file(dir: &Root, name: &str, file: &File) -> io::Result<()> {
    if !check_current(&dir.private_directory()?, &Name::text(name)?, file)? {
        return Err(replaced());
    }
    Ok(())
}

pub(in crate::local) fn read_config(dir: &Root, name: &str, max: u64) -> io::Result<Vec<u8>> {
    read(dir, name, max)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SampleStep {
    Opened,
    Inspected,
}

pub(in crate::local) fn sample<T>(
    dir: &Root,
    name: &str,
    max: u64,
    inspect: impl FnOnce(&File) -> io::Result<T>,
) -> io::Result<Sample<T>> {
    sample_with(dir, name, max, |file, _| inspect(file), |_| {})
}

pub(super) fn sample_with<T>(
    dir: &Root,
    name: &str,
    max: u64,
    inspect: impl FnOnce(&File, &[u8]) -> io::Result<T>,
    step: impl Fn(SampleStep),
) -> io::Result<Sample<T>> {
    let directory = dir.private_directory()?;
    let name = Name::text(name)?;
    let file = match dir.open_named_file(&name, FileAccess::Replaceable) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Sample::Absent),
        Err(error) => return Err(error),
    };
    step(SampleStep::Opened);
    if !check_current(&directory, &name, &file)? {
        return Ok(Sample::Replaced);
    }
    let sampled = read_bytes(&file, max).and_then(|bytes| {
        let inspected = inspect(&file, &bytes)?;
        Ok((bytes, inspected))
    });
    step(SampleStep::Inspected);
    if !check_current(&directory, &name, &file)? {
        return Ok(Sample::Replaced);
    }
    let (bytes, inspected) = sampled.map_err(sharing_as_would_block)?;
    Ok(Sample::Checked(bytes, inspected))
}

fn check_current(directory: &Directory, name: &Name, file: &File) -> io::Result<bool> {
    let opened = stamp(file.as_handle())?;
    if opened.directory || opened.links > 1 {
        return Err(denied());
    }
    let Some(named) = directory.probe(name)? else {
        return Ok(false);
    };
    if named.identity != opened.identity {
        return Ok(false);
    }
    check_links(named)?;

    // The host file layer checks the owner and DACL on a handle. The stream
    // handle excludes writers and remains open, so a different ID can only be a
    // replacement.
    let verified = directory.open_read(name, ReaderShare::Replaceable);
    let current = match verified {
        Ok(verified) => verified.identity() == opened.identity,
        Err(error) => match directory.probe(name)? {
            Some(after) if after.identity == opened.identity => {
                check_links(after)?;
                return Err(sharing_as_would_block(error));
            }
            _ => false,
        },
    };
    Ok(current)
}

pub(in crate::local) fn scratch(dir: &Root, approved: &[&Root]) -> io::Result<File> {
    dir.check_outside(approved)?;
    check_private_dir(dir)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(random_io)?;
    let nonce = u128::from_le_bytes(nonce);
    let name = Name::text(&format!(".agent-scratch-{nonce:032x}"))?;
    let file = dir.open_named_file(&name, FileAccess::Scratch)?;
    let evidence = stamp(file.as_handle())?;
    // Delete-on-close may report DeletePending on the still-readable handle.
    if evidence.directory
        || evidence.links != 1
        || evidence.identity.volume_serial != dir.directory().identity().volume_serial
    {
        return Err(denied());
    }
    Ok(file)
}

/// Create a named, flushed stage for a caller with its own recovery policy.
pub(in crate::local) fn stage(dir: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    let directory = dir.private_directory()?;
    let name = Name::text(name)?;
    let mut file = dir.open_named_file(&name, FileAccess::Create)?;
    let evidence = stamp(file.as_handle())?;
    let result = (|| {
        check_links(directory.verify_name(&name, evidence.identity)?)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        check_links(directory.verify_name(&name, evidence.identity)?)?;
        sync_directory(&directory)
            .map(drop)
            .map_err(namespace_error)
    })();
    drop(file);
    if let Err(error) = result {
        let cleanup = directory
            .verify_name(&name, evidence.identity)
            .and_then(|current| directory.remove_matching_entry(&name, current));
        if let Err(cleanup) = cleanup {
            return Err(io::Error::new(
                error.kind(),
                format!("stage failed: {error}. Stage cleanup failed: {cleanup}"),
            ));
        }
        return Err(error);
    }
    Ok(())
}

fn namespace_error(error: io::Error) -> io::Error {
    // Invalid function/parameter and unsupported/unimplemented sync are all
    // evidence that this filesystem/API did not supply the namespace barrier.
    if matches!(error.raw_os_error(), Some(1 | 6 | 50 | 87 | 120)) {
        io::Error::new(io::ErrorKind::Unsupported, error)
    } else {
        error
    }
}

pub(in crate::local) fn replace(dir: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    let directory = dir.private_directory()?;
    publish(
        &directory,
        &directory,
        &Name::text(name)?,
        [&[], bytes],
        &mut |_| Ok(()),
    )
}

/// [`replace`], then flush the directory so the new entry is durable.
pub(in crate::local) fn replace_durable(dir: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    replace_sections(dir, name, &[bytes])
}

pub(in crate::local) fn replace_sections(
    dir: &Root,
    name: &str,
    sections: &[&[u8]],
) -> io::Result<()> {
    let directory = dir.private_directory()?;
    let name = Name::text(name)?;
    let lease = writer(&directory)?;
    let previous = directory.probe(&name)?;
    publish_with_lease(
        &directory,
        &directory,
        &name,
        sections,
        previous,
        &lease,
        &mut |_| Ok(()),
    )?;
    sync_directory(&dir.private_directory()?)
        .map(drop)
        .map_err(namespace_error)
}

/// Remove one private, single-link file and make the removal durable. An
/// absent name reports `NotFound`, as `unlinkat` does on Unix.
pub(in crate::local) fn remove(dir: &Root, name: &str) -> io::Result<()> {
    let directory = dir.private_directory()?;
    let name = Name::text(name)?;
    let evidence = directory
        .probe(&name)?
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    check_links(evidence)?;
    directory
        .remove_matching_entry(&name, evidence)
        .map_err(sharing_as_would_block)?;
    sync_directory(&directory)
        .map(drop)
        .map_err(namespace_error)
}

/// Publish a complete file under a new name in one rename that refuses an
/// existing entry. Unlike `replace`, this takes no directory writer lease and
/// leaves no `.publish-lease` entry behind. The caller serializes writers.
pub(in crate::local) fn publish_new(dir: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    let directory = dir.private_directory()?;
    let target = Name::text(name)?;
    let mut stage = Stage::create(&directory).map_err(sharing_as_would_block)?;
    stage.write_at(0, bytes).map_err(sharing_as_would_block)?;
    stage
        .publish_new(&directory, &target, &mut |_| Ok(()))
        .map(drop)
        .map_err(Into::into)
}

/// [`publish_new`], then flush the directory so the new entry is durable.
pub(in crate::local) fn publish_new_durable(
    dir: &Root,
    name: &str,
    bytes: &[u8],
) -> io::Result<()> {
    publish_new(dir, name, bytes)?;
    sync(dir)
}

/// Make the directory's current entries durable.
pub(in crate::local) fn sync(dir: &Root) -> io::Result<()> {
    sync_directory(&dir.private_directory()?)
        .map(drop)
        .map_err(namespace_error)
}

/// Stage bootstrap bytes inside the reserved grants directory on the same
/// volume before publishing the root entry.
pub(in crate::local) fn replace_bootstrap(data: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    bootstrap_with(data, name, bytes, &mut |_| Ok(()))
}

pub(super) fn bootstrap_with(
    data: &Root,
    name: &str,
    bytes: &[u8],
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> io::Result<()> {
    let directory = data.private_directory()?;
    let grants = data.storage_root("grants", true)?;
    publish(
        &directory,
        grants.directory(),
        &Name::text(name)?,
        [&[], bytes],
        hook,
    )
}

fn writer(directory: &Directory) -> io::Result<Lease> {
    Lease::try_acquire_writer(directory)
        .map_err(sharing_as_would_block)?
        .ok_or_else(|| io::ErrorKind::WouldBlock.into())
}

fn publish(
    directory: &Directory,
    staging: &Directory,
    target: &Name,
    parts: [&[u8]; 2],
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> io::Result<()> {
    let lease = writer(directory)?;
    let previous = directory.probe(target)?;
    publish_with_lease(directory, staging, target, &parts, previous, &lease, hook)
}

fn publish_with_lease(
    directory: &Directory,
    staging: &Directory,
    target: &Name,
    parts: &[&[u8]],
    previous: Option<Stamp>,
    lease: &Lease,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> io::Result<()> {
    if let Some(previous) = previous {
        check_links(previous)?;
    }
    hook(Barrier::Before(Operation::CreateStage))?;
    let mut stage = Stage::create(staging).map_err(sharing_as_would_block)?;
    hook(Barrier::After(Operation::CreateStage))?;
    hook(Barrier::Before(Operation::WriteStage))?;
    let mut offset = 0u64;
    for bytes in parts {
        let next = offset
            .checked_add(bytes.len() as u64)
            .ok_or(io::ErrorKind::FileTooLarge)?;
        stage
            .write_at(offset, bytes)
            .map_err(sharing_as_would_block)?;
        offset = next;
    }
    hook(Barrier::After(Operation::WriteStage))?;
    let result = match previous {
        Some(previous) => stage.replace(directory, target, previous.identity, lease, hook),
        None => stage.publish_new(directory, target, hook),
    };
    result.map(drop).map_err(Into::into)
}

/// Stream a recoverable record through the host file layer. The workspace name
/// belongs to this one target, and callers reopen its journal before accessing
/// it.
pub(in crate::local) fn publish_durable(
    dir: &Root,
    workspace: &str,
    name: &str,
    input: impl Read,
    length: u64,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> io::Result<Receipt> {
    let directory = dir.private_directory()?;
    let mut journal = Journal::open(
        &directory,
        &Name::text(workspace)?,
        &Name::text(name)?,
        hook,
    )?;
    journal
        .commit(input, length, false, |_| Ok(()), hook)
        .map_err(Into::into)
}

// Two persistent lease names per status record. Acquire the next slot before
// renaming and leave the old guard with the caller until the handoff succeeds.
// The immutable header binds the sampled status to its slot and full lease ID.
const GENERATION_MAGIC: &[u8; 8] = b"NACRLIV1";
const GENERATION_HEADER: usize = GENERATION_MAGIC.len() + 1 + 8 + 16;

#[derive(Clone, Copy)]
struct Binding {
    slot: u8,
    lease: FileIdentity,
}

impl Binding {
    fn encode(self) -> [u8; GENERATION_HEADER] {
        let mut bytes = [0; GENERATION_HEADER];
        bytes[..8].copy_from_slice(GENERATION_MAGIC);
        bytes[8] = self.slot;
        bytes[9..17].copy_from_slice(&self.lease.volume_serial.to_le_bytes());
        bytes[17..].copy_from_slice(&self.lease.id);
        bytes
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let Some((header, _)) = bytes.split_first_chunk::<GENERATION_HEADER>() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let slot = header[8];
        if &header[..8] != GENERATION_MAGIC || slot > 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            slot,
            lease: FileIdentity {
                volume_serial: u64::from_le_bytes(header[9..17].try_into().unwrap()),
                id: header[17..].try_into().unwrap(),
            },
        })
    }
}

fn generation_name(name: &str, slot: u8) -> io::Result<Name> {
    Name::text(&format!("{GENERATION_LEASE_PREFIX}{name}-{slot}"))
}

pub(in crate::local) fn replace_locked(dir: &Root, name: &str, bytes: &[u8]) -> io::Result<Lease> {
    replace_locked_with(dir, name, bytes, &mut |_| Ok(()))
}

pub(super) fn replace_locked_with(
    dir: &Root,
    name: &str,
    bytes: &[u8],
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> io::Result<Lease> {
    let directory = dir.private_directory()?;
    let writer = writer(&directory)?;
    let target = Name::text(name)?;
    let previous = directory.probe(&target)?;
    let slot = if let Some(previous) = previous {
        let mut file = open(dir, name)?;
        if stamp(file.as_handle())?.identity != previous.identity {
            return Err(replaced());
        }
        let mut header = [0; GENERATION_HEADER];
        file.read_exact(&mut header)?;
        1 - Binding::decode(&header)?.slot
    } else {
        0
    };
    let lease = Lease::try_acquire(&directory, &generation_name(name, slot)?, Mode::Exclusive)?
        .ok_or(io::ErrorKind::WouldBlock)?;
    let header = Binding {
        slot,
        lease: lease.identity(),
    }
    .encode();
    publish_with_lease(
        &directory,
        &directory,
        &target,
        &[&header, bytes],
        previous,
        &writer,
        hook,
    )?;
    Ok(lease)
}

pub(in crate::local) fn sample_generation(
    dir: &Root,
    name: &str,
    max: u64,
) -> io::Result<Sample<bool>> {
    let directory = dir.private_directory()?;
    let max = max.saturating_add(GENERATION_HEADER as u64);
    match sample_with(
        dir,
        name,
        max,
        |_, bytes| {
            let binding = Binding::decode(bytes)?;
            let name = generation_name(name, binding.slot)?;
            check_binding(&directory, &name, binding)?;
            let vacant = Lease::try_acquire(&directory, &name, Mode::Exclusive)?;
            check_binding(&directory, &name, binding)?;
            Ok(vacant.is_none())
        },
        |_| {},
    )? {
        Sample::Checked(mut bytes, live) => {
            bytes.drain(..GENERATION_HEADER);
            Ok(Sample::Checked(bytes, live))
        }
        Sample::Absent => Ok(Sample::Absent),
        Sample::Replaced => Ok(Sample::Replaced),
    }
}

fn check_binding(directory: &Directory, name: &Name, binding: Binding) -> io::Result<()> {
    check_links(directory.verify_name(name, binding.lease)?)
}
