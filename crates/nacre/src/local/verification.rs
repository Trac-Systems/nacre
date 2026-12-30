//! Audit over the approved node archive and the release fixed at admission.

use std::path::Path;

use nacre_codec::Hash;
use nacre_order::node::{At, Check, Failure, ScoreCheckCoverage, Select, TrainingResult};
use nacre_store::Release;

use super::{
    codec::Value,
    daemon::Options,
    manifest::schema::Code,
    roots::Root,
    snapshots,
    source::install::{verdict, verdict_document},
};

pub(super) const BLOCK: &str = "verify/block";
pub(super) const EDIT: &str = "verify/edit";
pub(super) const MODEL_HASH: &str = "verify/model-hash";

pub(super) fn handles(operation: &str) -> bool {
    matches!(operation, BLOCK | EDIT | MODEL_HASH)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Audit {
    Block(Check),
    Edit(Hash),
    ModelHash,
}

impl Audit {
    pub(super) fn parse(
        options: Options,
        operation: &str,
        input: &Value,
    ) -> Result<Option<Self>, Code> {
        Ok(Some(match operation {
            BLOCK => Self::Block(block_mode(
                options,
                input.get("check").and_then(Value::as_str),
            )?),
            EDIT => {
                let hex = input
                    .get("commit")
                    .and_then(Value::as_str)
                    .ok_or(Code::InvalidArgument)?;
                let commit = blake3::Hash::from_hex(hex).map_err(|_| Code::InvalidArgument)?;
                Self::Edit(*commit.as_bytes())
            }
            MODEL_HASH => Self::ModelHash,
            _ => return Ok(None),
        }))
    }

    pub(super) fn run(self, data: &Root, model: &Path, release: Release) -> Result<Vec<u8>, Code> {
        let at = At::from(release);
        let path = model
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        #[cfg(unix)]
        let path = path
            .canonicalize()
            .map_err(|error| crate::failure::Failure::input_io(error).details().1)?;
        // The approved native spelling: a canonical Windows path is verbatim
        // (`\\?\`), which the writer-path check refuses, so every replay audit
        // failed before it ran.
        #[cfg(windows)]
        let path = path.to_path_buf();
        let detail = match self {
            Self::ModelHash => return verdict(model, release),
            Self::Block(mode) => {
                // Capture a fresh archive prefix. The checked replay runs
                // the work puzzle and auxiliary checks before score auditing.
                let coverage = snapshots::inspect(data, &path, |node| {
                    let result = node.audit_inspected_scores(at, mode);
                    match result {
                        Err(Failure::Mismatch(id)) if id == at.block_id => Ok(None),
                        other => other.map(Some),
                    }
                })
                .map_err(|error| error.details().1)?;
                match coverage {
                    None => return verdict_document(release, false, "Score row mismatch"),
                    Some(ScoreCheckCoverage::NoRows) => {
                        "Checked replay verified. No score rows.".into()
                    }
                    Some(ScoreCheckCoverage::Full { rows }) => {
                        format!("Checked replay verified. All {rows} score rows checked.")
                    }
                    Some(ScoreCheckCoverage::Sampled { checked, rows }) => {
                        format!("Checked replay verified. {checked} of {rows} score rows checked.")
                    }
                    Some(ScoreCheckCoverage::Missing { .. }) => return Err(Code::Unverified),
                }
            }
            Self::Edit(commit) => {
                let checked = snapshots::inspect(data, &path, |node| {
                    let pin = node.read(Select::At(at))?;
                    let record = pin.registration(commit, &mut 1)?;
                    // The discarded replay has checked the signed opening,
                    // canonical payload, application and resulting model.
                    Ok(record.at == release
                        && record.at.point.height >= record.deadline.heights.b
                        && record.attempt == TrainingResult::Landed
                        && record.accepted.is_some())
                })
                .map_err(|error| error.details().1)?;
                if !checked {
                    return Err(Code::Unverified);
                }
                "Signed edit and its landed application verified".into()
            }
        };
        verdict_document(release, true, &detail)
    }
}

fn block_mode(options: Options, requested: Option<&str>) -> Result<Check, Code> {
    if !matches!(options.kind, "full" | "archive" | "serving") {
        return Err(Code::Unverified);
    }
    match requested {
        None => options.check.ok_or(Code::Unverified),
        Some("all") => Ok(Check::All),
        Some("sample") if options.check == Some(Check::Sample) => Ok(Check::Sample),
        Some("sample") => Err(Code::InvalidArgument),
        Some(_) => Err(Code::InvalidArgument),
    }
}

#[cfg(test)]
#[test]
fn audit_modes_refuse_nonvalidators_and_downgrade() {
    for kind in ["light", "sampler"] {
        let options = Options {
            kind,
            check: Some(Check::Sample),
            home_router: false,
            relay: false,
        };
        assert_eq!(block_mode(options, None), Err(Code::Unverified));
        assert_eq!(block_mode(options, Some("all")), Err(Code::Unverified));
    }
    let all = Options {
        kind: "full",
        check: Some(Check::All),
        home_router: false,
        relay: false,
    };
    assert_eq!(block_mode(all, None), Ok(Check::All));
    assert_eq!(block_mode(all, Some("sample")), Err(Code::InvalidArgument));
}
