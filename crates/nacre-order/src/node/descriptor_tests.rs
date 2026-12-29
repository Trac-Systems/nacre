use super::{Failure, Result};
use std::{
    cell::Cell,
    fs::{self, File},
    io,
    path::Path,
    process::Command,
};

type Row = (&'static str, usize);
type SyncFailure = (&'static str, i32, bool);

thread_local! {
    static ROW: Cell<Option<Row>> = const { Cell::new(None) };
    static SYNC_FAILURE: Cell<Option<SyncFailure>> = const { Cell::new(None) };
}

pub(super) fn fail_sync<T>(
    stage: &'static str,
    errno: i32,
    complete: bool,
    run: impl FnOnce() -> T,
) -> T {
    SYNC_FAILURE.set(Some((stage, errno, complete)));
    let result = run();
    assert!(
        SYNC_FAILURE.take().is_none(),
        "{stage} sync was not reached"
    );
    result
}

pub(super) fn take_sync_failure(stage: &str) -> Option<(i32, bool)> {
    let (target, errno, complete) = SYNC_FAILURE.get()?;
    if target != stage {
        return None;
    }
    SYNC_FAILURE.set(None);
    Some((errno, complete))
}

/// Only the isolated test child changes its descriptor limit.
pub(super) fn child(test: &str) -> bool {
    if std::env::var("NACRE_ORDER_DESCRIPTOR_CHILD").as_deref() == Ok(test) {
        return true;
    }
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            "ulimit -n 64 && exec \"$@\"",
            "nacre-order-descriptor",
        ])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env("NACRE_ORDER_DESCRIPTOR_CHILD", test)
        .status()
        .unwrap();
    assert!(status.success(), "{test}: {status}");
    false
}

pub(super) fn hold(free: usize) -> Vec<File> {
    let mut held = Vec::new();
    loop {
        match File::open(".") {
            Ok(file) => held.push(file),
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(24));
                break;
            }
        }
        assert!(
            held.len() < 64,
            "descriptor test child must use soft limit 64"
        );
    }
    held.truncate(held.len().checked_sub(free).unwrap());
    held
}

pub(super) fn at<T>(stage: &'static str, free: usize, run: impl FnOnce() -> T) -> T {
    ROW.with(|row| assert!(row.replace(Some((stage, free))).is_none()));
    let result = match stage {
        "registration reserve" | "ordinary exam append" | "oversized exam append" => {
            super::archive::with_disk_sample(descriptor_sampler, run)
        }
        _ => run(),
    };
    ROW.with(|row| assert!(row.replace(None).is_none(), "{stage} was not reached"));
    result
}

pub(super) fn hold_for(stage: &str) -> Option<Vec<File>> {
    ROW.with(|row| match row.get() {
        Some((target, free)) if target == stage => {
            row.set(None);
            Some(hold(free))
        }
        _ => None,
    })
}

pub(super) fn check<T>(stage: &str, free: usize, limit: usize, result: Result<T>) -> Option<T> {
    println!("{stage}, {free} free: {:?}", result.as_ref().err());
    if free < limit {
        assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(24)));
        None
    } else {
        Some(result.unwrap())
    }
}

/// Exercise acquisition errors through a reservation even though statfs
/// ordinarily needs no free descriptors.
fn descriptor_sampler(path: &Path, _: u64) -> nacre_store::Result<u128> {
    let _directory = File::open(path)?;
    nacre_store::disk_preflight(path)
}

pub(super) const RESERVATION_DESCRIPTORS: usize = 1;

pub(super) fn replace_retained_rule(path: &Path) -> io::Result<()> {
    if ROW.with(|row| {
        row.get()
            .is_some_and(|(stage, _)| stage.starts_with("refresh "))
    }) {
        let temporary = path.with_extension("replacement");
        fs::copy(path, &temporary)?;
        fs::rename(temporary, path)?;
    }
    Ok(())
}
