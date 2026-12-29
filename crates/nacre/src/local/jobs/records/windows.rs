use nacre_host::{
    publish::StorageAllowance,
    windows::{
        commit::{Barrier, Journal, Operation, Progress, visit_pending},
        files::Name,
    },
};

use super::*;
use crate::local::journal::storage::move_file;

const REDO_PREFIX: &str = "redo-";
const PUBLISH_LEASE: &str = ".publish-lease";

fn workspace(id: Hash) -> io::Result<Name> {
    Name::text(&format!("{REDO_PREFIX}{}", hex(id)))
}

pub(super) fn is_publication_entry(name: &str) -> bool {
    name == PUBLISH_LEASE
        || name
            .strip_prefix(REDO_PREFIX)
            .and_then(decode_principal)
            .is_some()
}

pub(super) fn has_redo(dir: &Directory, id: Hash) -> io::Result<bool> {
    Ok(dir.probe(&workspace(id)?)?.is_some())
}

pub(in crate::local::jobs) fn publish(
    dir: &Directory,
    principal: Hash,
    id: Hash,
    bytes: &[u8],
    fail_after_rename: bool,
) -> std::result::Result<(), PublicationError> {
    let invalid_name = |source| PublicationError {
        source,
        uncertain: false,
    };
    let workspace = workspace(id).map_err(invalid_name)?;
    let target = Name::text(&name(principal, id)).map_err(invalid_name)?;
    let (mut journal, _) = Journal::open_with_allowance(
        dir,
        &workspace,
        &target,
        StorageAllowance::UNLIMITED,
        check_length,
        &mut |_| Ok(()),
    )
    .map_err(|error| {
        let uncertain = error.recovery_required
            || error.settlement_pending
            || error.progress == Progress::Published;
        PublicationError {
            source: error.into(),
            uncertain,
        }
    })?;
    #[cfg(test)]
    record_work(|work| work.writing += bytes.len() as u64);
    journal
        .commit(
            bytes,
            bytes.len() as u64,
            false,
            |file| check_length(file.length()?),
            &mut |barrier| {
                if barrier == Barrier::After(Operation::Rename) {
                    #[cfg(test)]
                    PUBLICATIONS.set(PUBLICATIONS.get() + 1);
                    if fail_after_rename {
                        return Err(io::Error::other("job record directory sync"));
                    }
                }
                Ok(())
            },
        )
        .map(drop)
        .map_err(|error| {
            let uncertain = error.recovery_required
                || error.settlement_pending
                || error.progress == Progress::Published;
            PublicationError {
                source: error.into(),
                uncertain,
            }
        })
}

pub(super) fn recover(
    dir: &Directory,
    principal: Hash,
    allowance: &mut Allowance,
) -> std::result::Result<(), LoadError> {
    let mut pending = Vec::new();
    let mut scan = *allowance;
    let mut resource = None;
    let mut pending_memory = allowance.memory;
    let discovery = visit_pending(
        dir,
        |entry| {
            if let Err(code) = scan.charge(1, 0) {
                resource = Some(code);
                return Err(io::ErrorKind::OutOfMemory.into());
            }
            let Some(name) = entry.name.to_str() else {
                return Ok(None);
            };
            let Some(id) = name.strip_prefix(REDO_PREFIX).and_then(decode_principal) else {
                return Ok(None);
            };
            Name::text(&super::name(principal, id)).map(Some)
        },
        |workspace, target| {
            let bytes = (size_of::<(Name, Name)>()
                + 2 * (workspace.to_os_string().len() + target.to_os_string().len()))
                as u64;
            pending_memory = pending_memory
                .checked_sub(bytes)
                .ok_or(io::ErrorKind::OutOfMemory)?;
            pending
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            pending.push((workspace.clone(), target.clone()));
            Ok(())
        },
    );
    if let Some(code) = resource {
        return Err(code.into());
    }
    if discovery
        .as_ref()
        .is_err_and(|error| error.kind() == io::ErrorKind::OutOfMemory)
    {
        return Err(Code::LimitExceeded.into());
    }
    discovery?;
    allowance.work = scan.work;
    // Discovery holds the host file lease. Replay each pending intent only after
    // that lease is released. The caller still owns the jobs/launch writer.
    for (workspace, target) in pending {
        let mut budget = *allowance;
        let mut refusal = None;
        let opened = Journal::open_with_allowance(
            dir,
            &workspace,
            &target,
            StorageAllowance::UNLIMITED,
            |length| {
                check_length(length)?;
                if let Err(code) = budget.charge(
                    publication_work(length).map_err(|_| io::ErrorKind::FileTooLarge)?,
                    0,
                ) {
                    refusal = Some(code);
                    return Err(io::ErrorKind::OutOfMemory.into());
                }
                Ok(())
            },
            &mut |_| Ok(()),
        );
        if let Some(code) = refusal {
            return Err(code.into());
        }
        opened.map_err(io::Error::from)?;
        allowance.work = budget.work;
    }
    Ok(())
}

fn check_length(length: u64) -> io::Result<()> {
    if length <= CHECK_LEN as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

pub(super) fn migrate_flat_records(
    data: &Root,
    objects: &Directory,
    dir: &Directory,
) -> std::result::Result<(), Failure> {
    let mut ledger = None;
    // Keep the enumeration stable until the full batch of names is collected.
    let mut pending = Vec::new();
    let mut allowance = Allowance::measure_checked()?;
    visit_names(objects, |file| -> std::result::Result<(), LoadError> {
        allowance.charge(1, 0)?;
        let Some(file) = file else { return Ok(()) };
        let principal = if let Some(rest) = file.strip_prefix(PREFIX) {
            rest.split_once('-').map(|(principal, _)| principal)
        } else {
            file.strip_prefix("jobs-")
                .and_then(|rest| rest.strip_suffix(".v1"))
        };
        if let Some(principal) = principal.and_then(decode_principal) {
            let charge = (file.len() + size_of::<(String, Hash)>()) as u64;
            allowance.charge(charge, charge)?;
            allowance.memory -= charge;
            pending.try_reserve(1).map_err(|_| Code::LimitExceeded)?;
            pending.push((file.to_owned(), principal));
        }
        Ok(())
    })?;
    for (file, principal) in pending {
        // The launch scan must see the record in exactly one location.
        if ledger.is_none() {
            ledger = Some(launch_job::lock_ledger(data)?);
        }
        let target = layout_dir(dir, &hex(principal))?;
        sync_dir(dir).map_err(storage_failure)?;
        let mut destination = file.clone();
        let mut collision = 0u64;
        while target
            .probe(&Name::text(&destination).map_err(storage_failure)?)
            .map_err(storage_failure)?
            .is_some()
        {
            allowance.charge(1, 0)?;
            collision = collision.checked_add(1).ok_or(Code::LimitExceeded)?;
            destination = if collision == 1 {
                format!("legacy-{file}")
            } else {
                format!("legacy-{collision}-{file}")
            };
        }
        move_file(objects, &target, &file, &destination).map_err(storage_failure)?;
        sync_dir(&target).map_err(storage_failure)?;
        sync_dir(objects).map_err(storage_failure)?;
    }
    Ok(())
}
