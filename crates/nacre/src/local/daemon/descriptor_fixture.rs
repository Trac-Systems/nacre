//! Descriptor pressure for the debug CLI fixture and its inherited worker.

use std::os::fd::{AsFd, AsRawFd, OwnedFd};
#[cfg(nacre_nt1_cli_test)]
use std::{fs::File, io, path::Path};

use nix::sys::resource::{Resource::RLIMIT_NOFILE, getrlimit, rlim_t, setrlimit};
use rustix::io::{Errno, fcntl_dupfd_cloexec};

#[cfg(nacre_nt1_cli_test)]
use super::super::{private::RandomError, roots::Root};

#[cfg(nacre_nt1_cli_test)]
pub(super) fn row(data: &Root) -> Option<(String, usize)> {
    let text = match std::fs::read_to_string(Path::new(".test-startup-descriptors")) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        // A previous fixture stage can still be holding the descriptor table.
        Err(error) if super::ListenerCapacity::descriptors_exhausted(&error) => return None,
        Err(error) => panic!(
            "read descriptor fixture for {:?}: {error}",
            data.launcher_dir()
        ),
    };
    let (stage, free) = text.trim().split_once(' ').unwrap();
    Some((stage.into(), free.parse().unwrap()))
}

pub(crate) struct Pressure {
    restore: Option<(OwnedFd, rlim_t, rlim_t)>,
}

impl Drop for Pressure {
    fn drop(&mut self) {
        if let Some((blocker, soft, hard)) = self.restore.take() {
            drop(blocker);
            setrlimit(RLIMIT_NOFILE, soft, hard).unwrap();
        }
    }
}

/// Calibrate in a dedicated process whose other threads do not acquire files.
pub(super) fn hold_descriptors(probe: impl AsFd, free: usize) -> Pressure {
    let (soft, hard) = getrlimit(RLIMIT_NOFILE).unwrap();
    // F_DUPFD_CLOEXEC takes the lowest available number and grows the table
    // under the inherited limit. The kernel applies its own ceiling on Darwin.
    // Leave the last duplicate open and release the lower numbers as credits.
    let credits: Vec<_> = (0..free)
        .map(|_| fcntl_dupfd_cloexec(&probe, 0).expect("acquire requested descriptor credit"))
        .collect();
    let restore = match fcntl_dupfd_cloexec(&probe, 0) {
        Ok(blocker) => {
            let limit = blocker.as_raw_fd() as rlim_t + 1;
            setrlimit(RLIMIT_NOFILE, limit, hard).unwrap();
            Some((blocker, soft, hard))
        }
        Err(Errno::MFILE) => None, // The inherited limit already gives exactly this much room.
        Err(error) => panic!("calibrate descriptor pressure: {error}"),
    };
    drop(credits);
    Pressure { restore }
}

#[cfg(nacre_nt1_cli_test)]
pub(super) fn hold(data: &Root, stage: &str) -> Option<Pressure> {
    let (selected, free) = row(data)?;
    (stage == selected).then(|| hold_descriptors(data.launcher_dir(), free))
}

#[cfg(nacre_nt1_cli_test)]
pub(crate) const STARTUP_STEP: &str = "NACRE_NT1_TEST_STARTUP_STEP";

#[cfg(nacre_nt1_cli_test)]
pub(crate) fn selected() -> Option<(String, usize)> {
    let value = std::env::var(STARTUP_STEP).ok()?;
    let (stage, free) = value.split_once(':').expect("stage and free descriptors");
    Some((stage.into(), free.parse().unwrap()))
}

#[cfg(nacre_nt1_cli_test)]
pub(crate) fn hold_step(stage: &str) -> Option<Pressure> {
    let (selected, free) = selected()?;
    (stage == selected).then(|| hold_descriptors(std::io::stdin(), free))
}

#[cfg(nacre_nt1_cli_test)]
pub(crate) fn file_source<T>(stage: &str, sample: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let pressure = hold_step(stage);
    if pressure.is_some() {
        // Model the extra acquisition of a file-backed sampler on hosts
        // whose native sampler can run without opening a descriptor.
        drop(File::open("/dev/null")?);
    }
    sample()
}

#[cfg(nacre_nt1_cli_test)]
pub(in crate::local) fn random_source<T>(
    stage: &str,
    draw: impl FnOnce() -> Result<T, getrandom::Error>,
) -> Result<T, RandomError> {
    let pressure = hold_step(stage);
    if pressure.is_some() {
        // Exercise the file-backed randomness acquisition even on hosts where
        // the native draw can use an existing source.
        drop(File::open("/dev/urandom").map_err(RandomError::Injected)?);
    }
    draw().map_err(RandomError::from)
}
