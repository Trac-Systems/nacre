use std::{cell::RefCell, path::Path, sync::Arc, time::Instant};

use nacre_exam::ObjectKey;
use nacre_order::{Rejection, node::At};
use nacre_rules::{GenesisBundle, ParameterTable};
use nacre_text::Tokenizer;
use serde_json::{Value, json};

use super::{Case, Corpus, Error, Phase, Result, Trial, content_name, hash, integer};
use crate::block::follower::{self, Base, Batch, Package, PackageAllowance, Replay};

pub(super) struct Plan {
    retained: u64,
    batches: Vec<PlannedBatch>,
    splits: Vec<Rejection>,
}

struct PlannedBatch {
    packages: Vec<Package>,
    selected: At,
    undo: bool,
}

impl Plan {
    pub(super) fn parse(value: &Value) -> Result<Self> {
        let batches = value["batches"]
            .as_array()
            .ok_or(Error::Case("follow batches"))?;
        if batches.is_empty() {
            return Err(Error::Unavailable("nonempty follower replay"));
        }
        let batches = batches
            .iter()
            .map(|batch| {
                let packages = batch["packages"]
                    .as_array()
                    .ok_or(Error::Case("follow packages"))?;
                if packages.is_empty() {
                    return Err(Error::Unavailable("nonempty follower replay batch"));
                }
                let packages = packages
                    .iter()
                    .map(|package| {
                        Ok(Package {
                            parent: hash(package, "parent")?,
                            child: hash(package, "block")?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                let at = &batch["selected"];
                Ok(PlannedBatch {
                    packages,
                    selected: At {
                        network: u32::try_from(integer(at, "network")?)
                            .map_err(|_| Error::Case("network"))?,
                        fork: u32::try_from(integer(at, "fork")?)
                            .map_err(|_| Error::Case("fork"))?,
                        height: integer(at, "height")?,
                        block_id: hash(at, "block")?,
                    },
                    undo: batch["undo"].as_bool().ok_or(Error::Case("follow undo"))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let splits = value["splits"]
            .as_array()
            .ok_or(Error::Case("follow splits"))?
            .iter()
            .map(|split| {
                Ok(Rejection {
                    activation: integer(split, "activation")?,
                    parent: hash(split, "parent")?,
                    proposal: hash(split, "proposal")?,
                    artifact: (!split["artifact"].is_null())
                        .then(|| hash(split, "artifact"))
                        .transpose()?,
                    digest: hash(split, "digest")?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            retained: integer(value, "retained_bytes")?,
            batches,
            splits,
        })
    }
}

pub(super) fn run(
    root: &Path,
    scratch: &Path,
    case: &Case,
    plan: &Plan,
    trial: &mut Trial,
    (bundle, parameters, tokenizer): (GenesisBundle, ParameterTable, Arc<Tokenizer>),
) -> Result<()> {
    if case.target != case.head {
        return Err(Error::Case("follower target must be the pinned head"));
    }
    if case.head == case.genesis {
        return Err(Error::Unavailable("follower must advance beyond genesis"));
    }
    let catalog_path = root.join("copies/catalog");
    if catalog_path.canonicalize()? != catalog_path {
        return Err(Error::Case("follower catalog path"));
    }
    let corpus = Corpus::open(catalog_path)?;
    let batches = plan
        .batches
        .iter()
        .map(|batch| Batch {
            packages: &batch.packages,
            selected: batch.selected,
            undo: batch.undo,
        })
        .collect::<Vec<_>>();
    let catalog_error = RefCell::new(None);
    let catalog = |key: ObjectKey, max_bytes| {
        let name = content_name(key.kind.name(), key.id);
        let fetched = (|| {
            let length = corpus.size(&name)?;
            super::owner_length(key.kind.name(), length, 1, max_bytes as u64)?;
            corpus.read(&name, length)
        })();
        match fetched {
            Ok(raw) => Ok(Some(raw)),
            Err(error) => {
                catalog_error.replace(Some(error));
                Err(nacre_exam::Error::Missing(key))
            }
        }
    };
    trial.time(Phase::Follow, |trial| {
        let before = corpus.completed_bytes.get();
        let timed = follower::replay_loaded(
            Replay {
                archive: &scratch.join("followed"),
                copies: &root.join("copies"),
                batches: &batches,
                allowance: PackageAllowance {
                    read_bytes: case.limits.read,
                    retained_bytes: plan.retained,
                    scratch_bytes: case.limits.scratch,
                },
                expected: &case.expected,
                operation: follower::Operation::Cold,
                backend: follower::Backend::Cpu,
                timeout: trial
                    .limit
                    .saturating_sub(Instant::now().duration_since(trial.started)),
            },
            || {
                Ok((
                    Base {
                        bundle,
                        parameters,
                        tokenizer: root.join("tokenizer"),
                        catalog,
                        splits: plan.splits.clone(),
                    },
                    tokenizer,
                ))
            },
            |_| {},
        );
        trial.follower_replay = Some(json!({
            "elapsed_ns": timed.sample.elapsed.as_nanos(),
            "staged_blocks": timed.staged,
            "package_read_bytes": timed.package_read_bytes,
            "catalog_completed_bytes": corpus.completed_bytes.get() - before,
            "phases": timed.sample.intervals.iter().map(|interval| json!({
                "phase": format!("{:?}", interval.phase),
                "calls": interval.calls,
                "elapsed_ns": interval.elapsed.as_nanos(),
            })).collect::<Vec<_>>(),
        }));
        if let Some(snapshot) = timed.reopened_snapshot {
            trial.check_branch(case, snapshot)?;
        }
        if let Some(error) = catalog_error.borrow_mut().take() {
            return Err(Error::from(error));
        }
        let complete = timed.cold_pass();
        let result = timed.sample.result?;
        if !complete {
            return Err(Error::Unavailable("follower replay and verified reopen"));
        }
        trial.receipt = Some(result.receipt.clone());
        trial.observed = Some(result.receipt);
        Ok(())
    })?;
    trial.check_result(case)
}
