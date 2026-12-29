//! Read-only verification of the on-disk genesis replay, and the trusted
//! boundary a sync request names.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use nacre_order::node::{At, Coordinator, InspectionReadBudget, Select};
use nacre_text::Tokenizer;

use crate::{failure::Failure, status::local_definition};

use super::{daemon::startup_failure, manifest::schema::Code, private, roots::Root};

mod published;
mod trust;

pub(super) use published::{publish, remove_unpinned, snapshot_name};
pub(super) use trust::check as trusted_boundary;

pub(super) const DIRECTORY: &str = "snapshots";

/// Verify against the persisted inputs using a disposable model store.
/// The live coordinator's cached block inputs cannot supply missing records.
pub(super) fn replay(
    data: &Root,
    path: &Path,
    select: Select,
    tokenizer: &Arc<Tokenizer>,
) -> Result<At, Failure> {
    inspect_with_tokenizer(data, path, Some(tokenizer), |node| {
        node.read(select).map(|pin| pin.at())
    })
}

pub(super) fn inspect<T>(
    data: &Root,
    path: &Path,
    checked: impl FnOnce(&Coordinator<crate::status::Objects>) -> nacre_order::node::Result<T>,
) -> Result<T, Failure> {
    inspect_with_tokenizer(data, path, None, checked)
}

fn inspect_with_tokenizer<T>(
    data: &Root,
    path: &Path,
    ready_tokenizer: Option<&Arc<Tokenizer>>,
    checked: impl FnOnce(&Coordinator<crate::status::Objects>) -> nacre_order::node::Result<T>,
) -> Result<T, Failure> {
    let check_path = |error| Failure::startup_io(error, Failure::DataRootDenied);
    data.check_writer_path(path).map_err(check_path)?;
    let chain = data.open_dir("chain").map_err(Failure::input_io)?;
    private::check_private_dir(&chain).map_err(Failure::input_io)?;
    let tokenizer_dir = crate::status::open_tokenizer_dir(data)?;
    let open = |file: &str| tokenizer_dir.open_read(file);
    let tokenizer_error = |error| match error {
        nacre_text::Error::Io(error) => Failure::input_io(error),
        _ => Code::Unverified.into(),
    };
    let tokenizer = match ready_tokenizer {
        Some(tokenizer) => {
            // Custody depends on the files still being present and intact.
            tokenizer.verify_files(open).map_err(tokenizer_error)?;
            Arc::clone(tokenizer)
        }
        None => Arc::new(Tokenizer::load_files(open).map_err(tokenizer_error)?),
    };
    let (bundle, table, objects, _) = local_definition(data)?;
    let scratch = Scratch::new(data)?;
    let mut budget = InspectionReadBudget::from_volume(&scratch.0).map_err(startup_failure)?;
    let result = Coordinator::inspect(
        (path, &scratch.0),
        &bundle,
        &table,
        tokenizer,
        objects,
        &mut budget,
        checked,
    )
    .map_err(startup_failure)?;
    data.check_writer_path(path).map_err(check_path)?;
    chain
        .check_writer_path(&path.join("chain"))
        .map_err(check_path)?;
    Ok(result)
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(data: &Root) -> Result<Self, Failure> {
        let unavailable = |error| Failure::startup_io(error, Code::Unavailable.into());
        #[cfg(unix)]
        let parent = std::env::temp_dir().canonicalize().map_err(unavailable)?;
        // The native spelling: a verbatim canonical path is not an approved
        // root spelling on Windows.
        #[cfg(windows)]
        let parent = std::env::temp_dir();
        Root::check_scratch_parent(&parent, &[data]).map_err(unavailable)?;
        let nonce = getrandom::u64().map_err(|error| unavailable(private::random_io(error)))?;
        let name = format!("nacre-archive-replay-{nonce:016x}");
        let path = parent.join(&name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;

            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map_err(unavailable)?;
        }
        // An owner-only DACL, as for the other private product directories.
        #[cfg(windows)]
        {
            use nacre_host::windows::files::{Directory, Name};

            Directory::open(&parent)
                .and_then(|parent| parent.create_private_child(&Name::text(&name)?))
                .map_err(unavailable)?;
        }
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Measurement: audit every score row of one recorded block in a
/// stopped node copy, with the backend named by `NACRE_SCORE_BACKEND`. This
/// is the private check a follower runs on a landing block.
#[cfg(test)]
#[test]
#[ignore = "measurement: set NACRE_AUDIT_TIMING_DATA to a stopped node copy and NACRE_AUDIT_TIMING_HEIGHT"]
fn block_score_audit_timing() {
    use std::time::Instant;

    use nacre_order::node::Check;

    let variable = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} is required"));
    let data = PathBuf::from(variable("NACRE_AUDIT_TIMING_DATA"))
        .canonicalize()
        .unwrap();
    let height = variable("NACRE_AUDIT_TIMING_HEIGHT").parse().unwrap();
    let root = Root::test_approved(&data);
    let start = Instant::now();
    let (coverage, replay, audit, status) = inspect(&root, &data, |node| {
        let at = node.read(Select::Height(height))?.at();
        let replay = start.elapsed();
        let started = Instant::now();
        let coverage = node.audit_inspected_scores(at, Check::All)?;
        Ok((coverage, replay, started.elapsed(), node.scoring_status()))
    })
    .unwrap_or_else(|error| panic!("audit failed: {error:?}"));
    eprintln!(
        "audit height {height}: {coverage:?}; replay {:.1} s, audit {:.1} s; scoring {status:?}",
        replay.as_secs_f64(),
        audit.as_secs_f64(),
    );
}
