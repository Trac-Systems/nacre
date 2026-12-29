//! Model jobs copy checked archive content into the node's local installation.

use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use nacre_exam::Public;
use nacre_store::{Error, Manifest, PreparedVersion, Store};

use super::*;
use crate::{
    local::{
        admit::{Admission, Authorized, Check, Hosting, Identity, JobBinding, LocalJobPermit},
        auth::{Auth, Client, GrantId, Invoker},
        branch,
        codec::OperationCodec,
        compute::{self, BENCHMARK, Backend},
        daemon::{Node, object},
        head::Intent,
        jobs::{Caps, Collection, operations::local_limits},
        objects::Reference,
        registry::Start,
        verification::{self, Audit},
    },
    status::Objects,
};

#[path = "install/follow.rs"]
pub(in crate::local) mod follow;
#[path = "install/publication.rs"]
pub(in crate::local) mod publication;

pub(in crate::local) const PULL: &str = "model/pull";
pub(in crate::local) const UPDATE: &str = "model/update";
pub(in crate::local) const VERIFY: &str = "model/verify";
/// The local dry run of one released or provisioned opening.
pub(in crate::local) const CHECK_TRIAL: &str = "work/check-trial";
pub(in crate::local) const DIRECTORY: &str = "installed-model";

#[derive(Clone, PartialEq, Eq)]
pub(in crate::local) struct Plan {
    snapshot: BranchSnapshot,
    release: Release,
    operation: &'static str,
    principal: String,
    client: Client,
    handle: GrantId,
    net: Net,
    backend: Option<Backend>,
    audit: Option<Audit>,
    publication: Option<publication::Plan>,
    /// The signed opening a `work/check-trial` job checks.
    trial: Option<Reference>,
    /// The scoring backend a `work/check-trial` job names (spec 13 §2).
    scoring: Option<&'static str>,
}

impl Plan {
    pub(in crate::local) fn admit(node: &Node, check: &Check<'_, (), Intent>) -> Result<Self> {
        let Identity::Scoped { invoking, handle } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        if let Some(Intent::Model(plan)) = check.pinned
            && plan.publication.is_some()
        {
            plan.read_live(node, check)?;
            return Ok(plan.clone());
        }
        let (pin, publication) =
            if matches!(check.operation, publication::RELEASE | publication::PATCH) {
                let (pin, plan) = publication::Plan::admit(node, check, *invoking)?;
                (pin, Some(plan))
            } else {
                let field = if check.operation == UPDATE {
                    "to"
                } else {
                    "source"
                };
                let select = branch::select(check.input.get(field).ok_or(Code::InvalidArgument)?)?;
                let pin = match check.pinned {
                    Some(Intent::Model(plan)) => plan.reopen(&node.0)?,
                    _ => node
                        .0
                        .read(select)
                        .map_err(|error| branch::read_code(&error))?,
                };
                (pin, None)
            };
        let at = pin.at();
        if (at.network, at.fork) != (check.net.network_id(), check.net.fork_id()) {
            return Err(Code::WrongBranch);
        }
        // Check-trial scores an owned pin of the checked head (spec 12 §2). An
        // earlier At would score the head's model under the earlier parent and
        // could report check.exact for a parent that only predicts.
        if check.operation == CHECK_TRIAL && at != pin.snapshot().head {
            return Err(Code::StaleReference);
        }
        pin.manifest_bytes()
            .map_err(|error| branch::read_code(&error))?;
        Ok(Self {
            snapshot: pin.snapshot(),
            release: pin.release(),
            operation: check.operation,
            principal: invoking.principal.into(),
            client: invoking.client,
            handle: handle.clone(),
            net: check.net,
            backend: (check.operation == BENCHMARK)
                .then(|| Backend::parse(check.input))
                .transpose()?,
            audit: Audit::parse(node.3, check.operation, check.input)?,
            publication,
            trial: (check.operation == CHECK_TRIAL)
                .then(|| {
                    Reference::from_value(
                        check.input.get("opening").ok_or(Code::InvalidArgument)?,
                        "Reveal",
                    )
                })
                .transpose()?,
            scoring: (check.operation == CHECK_TRIAL)
                .then(|| trial_backend(check.input))
                .transpose()?
                .flatten(),
        })
    }

    pub(in crate::local) fn authorize(
        node: &Node,
        check: &Check<'_, (), Intent>,
    ) -> Result<Authorized<Intent, ()>> {
        Ok(Authorized {
            limits: local_limits(check)?,
            intent: Intent::Model(Self::admit(node, check)?),
            authority: (),
            debit: Default::default(),
        })
    }

    pub(in crate::local) fn read_live(
        &self,
        node: &Node,
        check: &Check<'_, (), Intent>,
    ) -> Result<()> {
        let Identity::Scoped { invoking, handle } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        if self.principal != invoking.principal
            || self.client != invoking.client
            || &self.handle != handle
            || self.net != check.net
            || self.operation != check.operation
        {
            return Err(Code::PermissionDenied);
        }
        if let Some(plan) = &self.publication {
            plan.check_publisher(&node.2, *invoking, self.net)?;
            plan.reopen(&node.0, self.snapshot)?;
        }
        self.reopen(&node.0).map(|_| ())
    }

    fn reopen<'a>(&self, chain: &'a Coordinator<Objects>) -> Result<ReadPin<'a, Public>> {
        let pin = chain
            .read_on(self.snapshot, Select::At(self.release.into()))
            .map_err(|error| match error {
                Failure::WrongBranch => Code::StaleReference,
                error => branch::read_code(&error),
            })?;
        if pin.release() != self.release {
            return Err(Code::Unverified);
        }
        Ok(pin)
    }
}

struct Work {
    id: Hash,
    plan: Plan,
    permit: Option<LocalJobPermit>,
}

impl Work {
    fn check<T>(
        &self,
        admission: &Admission<Node>,
        action: impl FnOnce(&mut Node) -> Result<T>,
    ) -> Result<T> {
        if let Some(permit) = &self.permit {
            return admission.execute_local_job(permit, action);
        }
        admission.update(|auth: &mut Auth, node| {
            node.6.check_open()?;
            if auth.active_net() != self.plan.net {
                return Err(Code::WrongBranch);
            }
            let invoking = Invoker {
                principal: &self.plan.principal,
                client: self.plan.client,
            };
            let expires = auth.authorize_job(&self.plan.handle, invoking, self.plan.operation)?;
            auth.check_deadline(Some(expires))?;
            action(node)
        })?
    }

    fn run(&self, admission: &Admission<Node>) -> Result<()> {
        let (stores, data) = self.check(admission, |node| {
            self.plan.reopen(&node.0)?;
            node.7.begin(&self.plan.principal, self.id)?;
            Ok((node.11.stores.clone(), node.2.clone()))
        })?;
        let release = self.plan.release;
        if let Some(plan) = &self.plan.publication {
            let result = self.check(admission, |node| {
                node.7.check_running(&self.plan.principal, self.id)?;
                plan.build(&node.0, self.plan.snapshot, release, self.plan.operation)
            })?;
            return self.check(admission, |node| {
                node.7.check_running(&self.plan.principal, self.id)?;
                self.plan.reopen(&node.0)?;
                plan.reopen(&node.0, self.plan.snapshot)?;
                plan.check_publisher(
                    &node.2,
                    Invoker {
                        principal: &self.plan.principal,
                        client: self.plan.client,
                    },
                    self.plan.net,
                )?;
                node.7.finish_publication(
                    &self.plan.principal,
                    self.id,
                    &node.0,
                    result,
                    plan.output_root(&node.2)?.as_ref(),
                )?;
                Ok(())
            });
        }
        if let Some(opening) = self.plan.trial {
            // The producer's paired test with guards on this node's head
            // (spec 13 §2, work/check-trial). Its inputs and an owned pin of
            // the head are taken under the admission lock. It scores with the
            // node released, as the miner does, and reports against the
            // current head. The job counts its scored rows for jobs/status and
            // work/release-status (spec 13 §1.1, CheckTiming), and may name
            // its own backend.
            let (pinned, progress) = self.check(admission, |node| {
                self.plan.reopen(&node.0)?;
                node.7.check_running(&self.plan.principal, self.id)?;
                let mut pinned = crate::local::training_host::pin_trial(
                    node,
                    &self.plan.principal,
                    self.plan.snapshot,
                    opening,
                )?;
                if let Some(backend) = self.plan.scoring {
                    pinned.use_backend(backend);
                }
                let progress = node.11.trials.start(
                    self.id,
                    &self.plan.principal,
                    pinned.commit(),
                    pinned.landing(),
                );
                Ok((pinned, progress))
            })?;
            let checked = pinned.score(Some(&progress));
            // The end of scoring is recorded on every exit, before
            // the final authorization check that may refuse the result.
            let ended = crate::local::training_host::clock();
            admission.update(|_, node| {
                if let Ok(now) = ended {
                    node.11.trials.finish(self.id, now);
                }
            })?;
            return self.check(admission, |node| {
                let checked = checked?;
                self.plan.reopen(&node.0)?;
                let items = crate::local::training_host::trial_rows(node, checked)?;
                node.7
                    .finish_collection(&self.plan.principal, self.id, &node.0, &items)?;
                Ok(())
            });
        }
        if let Some(backend) = self.plan.backend {
            let key = self.check(admission, |node| {
                let pin = self.plan.reopen(&node.0)?;
                Ok(compute::Scope::for_pin(&pin))
            })?;
            let measurement = compute::measure(
                backend,
                release,
                || {
                    self.check(admission, |node| {
                        self.plan.reopen(&node.0)?;
                        node.7.check_running(&self.plan.principal, self.id)
                    })
                },
                &stores.archive,
            )?;
            let items = measurement.metrics(release.into(), backend);
            return self.check(admission, |node| {
                self.plan.reopen(&node.0)?;
                node.7
                    .finish_collection(&self.plan.principal, self.id, &node.0, &items)?;
                node.11.benchmarks[backend.index()] = Some((key, measurement));
                Ok(())
            });
        }
        if self.plan.operation == VERIFY || self.plan.audit.is_some() {
            let raw = match self.plan.audit {
                Some(audit) => audit.run(&data, &stores.archive, release)?,
                None => verdict(&stores.installed, release)?,
            };
            return self.check(admission, |node| {
                self.plan.reopen(&node.0)?;
                node.7
                    .finish_verdict(&self.plan.principal, self.id, &node.0, &raw)?;
                Ok(())
            });
        }
        let installed = open(&stores.installed)?;
        let source = open(&stores.archive)?;
        let mut next_check = Instant::now();
        let prepared = prepare(&installed, &source, release, || {
            if Instant::now() >= next_check {
                self.check(admission, |node| {
                    self.plan.reopen(&node.0)?;
                    node.7.check_running(&self.plan.principal, self.id)
                })?;
                next_check = Instant::now() + Duration::from_millis(250);
            }
            Ok(())
        })?;
        self.check(admission, |node| {
            self.plan.reopen(&node.0)?;
            node.7.check_running(&self.plan.principal, self.id)?;
            if self.plan.operation == UPDATE {
                node.7.finish_model_update(
                    &self.plan.principal,
                    self.id,
                    &node.0,
                    &release,
                    prepared,
                )?;
            } else {
                node.7
                    .finish_release(&self.plan.principal, self.id, &node.0, &release)?;
            }
            Ok(())
        })
    }
}

#[derive(Clone)]
struct Stores {
    archive: PathBuf,
    installed: PathBuf,
}

pub(in crate::local) struct Models {
    stores: Stores,
    pub(in crate::local) benchmarks: [Option<(compute::Scope, compute::Measurement)>; 3],
    pending: VecDeque<Work>,
    following: Option<follow::Follower>,
    ready: Arc<tokio::sync::Notify>,
    /// Rows and timing of this process's check-trial jobs.
    pub(in crate::local) trials: crate::local::trials::timing::Runs,
}

impl Models {
    pub(in crate::local) fn new(storage: &Path) -> Self {
        Self {
            stores: Stores {
                archive: storage.join("model"),
                installed: storage.join(DIRECTORY),
            },
            benchmarks: [None; 3],
            pending: VecDeque::new(),
            following: None,
            ready: Arc::default(),
            trials: Default::default(),
        }
    }

    pub(in crate::local) fn start_worker(
        admission: &Arc<Admission<Node>>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let (ready, mut stop) =
            admission.update(|_, node| (Arc::clone(&node.11.ready), node.6.subscribe()))?;
        let admission = Arc::clone(admission);
        Ok(tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|requested| *requested) => break,
                    () = ready.notified() => {},
                    _ = tick.tick() => {},
                }
                let admission = Arc::clone(&admission);
                if tokio::task::spawn_blocking(move || {
                    Self::run_next(&admission);
                    follow::step(&admission);
                })
                .await
                .is_err()
                {
                    break;
                }
            }
        }))
    }

    pub(in crate::local) fn run_next(admission: &Admission<Node>) -> Option<Result<()>> {
        let next = admission
            .update(|_, node| {
                // A stopped worker's pause that could not be saved (spec 12 §5).
                node.7.retry_pauses();
                node.7
                    .recover_model_update(&node.11.stores.installed, Code::Unavailable)?;
                let next = node.11.pending.pop_front();
                if !node.11.pending.is_empty() {
                    node.11.ready.notify_one();
                }
                Ok(next)
            })
            .and_then(|next| next);
        let work = match next {
            Ok(next) => next?,
            Err(code) => return Some(Err(code)),
        };
        let mut result = work.run(admission);
        if let Err(code) = result {
            let settled = admission.update(|_, node| -> Result<bool> {
                if work.plan.operation == UPDATE
                    && let Some(applied) = node
                        .7
                        .recover_model_update(&node.11.stores.installed, code)?
                {
                    return Ok(applied);
                }
                node.6.check_open()?;
                if let Some(plan) = &work.plan.publication {
                    // The host may already hold the published object (spec 02
                    // Local publication).
                    return node.7.fail_publication(
                        &work.plan.principal,
                        work.id,
                        code,
                        plan.output_root(&node.2),
                    );
                }
                node.7.fail(&work.plan.principal, work.id, code)?;
                Ok(false)
            });
            if settled == Ok(Ok(true)) {
                result = Ok(());
            }
        }
        Some(result)
    }
}

pub(in crate::local) fn start(call: Start<'_>, operation: &'static str) -> Result<Value> {
    let (node, intent, control) = call.into_control::<Node>()?;
    enqueue(node, intent, control.local_job, operation, None)
}

pub(in crate::local) fn benchmark(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let collection = Collection::new(&OperationCodec::new(BENCHMARK)?, &input)?;
    enqueue(node, intent, None, BENCHMARK, Some(collection))
}

/// The optional `backend` of `work/check-trial`. The manifest admits only
/// these labels. `auto` is the CPU (spec 03 Backends and node scoring).
fn trial_backend(input: &Value) -> Result<Option<&'static str>> {
    match input.get("backend") {
        None => Ok(None),
        Some(label) => ["auto", "cpu", "metal", "cuda"]
            .into_iter()
            .find(|backend| label.as_str() == Some(backend))
            .map(Some)
            .ok_or(Code::InvalidArgument),
    }
}

pub(in crate::local) fn check_trial(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let collection = Collection::new(&OperationCodec::new(CHECK_TRIAL)?, &input)?;
    enqueue(node, intent, None, CHECK_TRIAL, Some(collection))
}

fn enqueue(
    node: &mut Node,
    intent: &Intent,
    permit: Option<LocalJobPermit>,
    operation: &'static str,
    collection: Option<Collection>,
) -> Result<Value> {
    let Intent::Model(plan) = intent else {
        return Err(Code::Internal);
    };
    if plan.operation != operation {
        return Err(Code::Internal);
    }
    let (binding, requests, bytes) = if matches!(operation, VERIFY | BENCHMARK | CHECK_TRIAL)
        || verification::handles(operation)
    {
        let mut id = [0; 32];
        getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
        (
            JobBinding {
                id,
                net: plan.net,
                grant: None,
                hosting: Hosting::Standalone,
            },
            0,
            0,
        )
    } else {
        let permit = permit.as_ref().ok_or(Code::Internal)?;
        (
            permit.binding(),
            permit.requests(),
            if operation == publication::PATCH {
                0
            } else {
                nacre_store::RELEASE_BYTES as u64
            },
        )
    };
    let pin = plan.reopen(&node.0)?;
    // A check-trial job is associated with its validated opening,
    // commitment and landing as it is queued, so release status names it
    // while it waits and after a cancellation. An opening that does not
    // validate here still fails in the worker, as before.
    let target = match plan.trial {
        Some(opening) if operation == CHECK_TRIAL => {
            crate::local::training_host::trial_target(node, plan.snapshot, opening).ok()
        }
        _ => None,
    };
    if let Some(target) = &target {
        active_backend(target.version, plan.scoring)?;
    }
    node.11
        .pending
        .try_reserve(1)
        .map_err(|_| Code::LimitExceeded)?;
    let caps = Caps {
        requests,
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };
    node.7.queue(
        (binding, plan.operation),
        &plan.principal,
        &pin,
        caps,
        bytes,
        collection,
    )?;
    node.11.pending.push_back(Work {
        id: binding.id,
        plan: plan.clone(),
        permit,
    });
    if let Some(target) = target {
        node.11
            .trials
            .queue(binding.id, &plan.principal, target.commit, target.landing);
    }
    node.11.ready.notify_one();
    Ok(job_reply(binding.id))
}

/// An active (policy 1) trial's comparison scores row by row on the CPU
/// endpoints of its private prefix and has no device path, so a check that
/// names a device backend for it is refused explicitly (spec 03 Backends and
/// node scoring).
fn active_backend(
    version: nacre_rules::trials::TrainingVersion,
    backend: Option<&str>,
) -> Result<()> {
    if version == nacre_rules::trials::TrainingVersion::Active
        && matches!(backend, Some("metal" | "cuda"))
    {
        return Err(crate::failure::Failure::Refused(
            crate::failure::RefusalReason::ActiveTrialBackend,
        )
        .request_code());
    }
    Ok(())
}

fn job_reply(id: Hash) -> Value {
    object([(
        "job_id",
        Value::String(blake3::Hash::from_bytes(id).to_hex().to_string()),
    )])
}

/// The small, atomically published pointer from model update and follow.
/// Opening this pointer avoids loading the installed store or its manifests.
pub(in crate::local) fn installed(data: &crate::local::roots::Root) -> Option<Release> {
    let pointer = data.open_dir(DIRECTORY).ok()?.open_read("current").ok()?;
    Release::read(pointer).ok()
}

pub(in crate::local) fn open(path: &Path) -> Result<Store> {
    let store = if path.is_absolute() {
        Store::open(path)
    } else {
        Store::open_in_pinned_cwd(path)
    };
    store.map_err(store_failure)
}

fn prepare(
    installed: &Store,
    source: &Store,
    release: Release,
    mut check: impl FnMut() -> Result<()>,
) -> Result<PreparedVersion> {
    check()?;
    let manifest: Manifest = source
        .read_manifest(release.point.model)
        .map_err(store_failure)?;
    let mut interrupted = None;
    let prepared = installed.prepare_release(
        release,
        &manifest,
        |digest, length| source.transfer_chunk(digest, length),
        |_| {
            check().map_err(|code| {
                interrupted = Some(code);
                Error::Io(io::ErrorKind::Interrupted.into())
            })
        },
    );
    interrupted.map_or_else(|| prepared.map_err(store_failure), Err)
}

pub(in crate::local) fn verdict(path: &Path, release: Release) -> Result<Vec<u8>> {
    let result = if path
        .try_exists()
        .map_err(|error| store_failure(error.into()))?
    {
        open(path)?.pin(&release, |_| Ok(()))
    } else {
        Err(Error::Unavailable(release.point.model))
    };
    let (valid, detail) = match result {
        Ok(_) => (true, "Canonical manifest and fields verified"),
        Err(Error::Unavailable(_) | Error::Invalid(_) | Error::Encoding(_) | Error::Model(_)) => {
            (false, "Canonical manifest or fields missing or invalid")
        }
        Err(error) => return Err(store_failure(error)),
    };
    verdict_document(release, valid, detail)
}

pub(in crate::local) use super::verdict_document;

pub(in crate::local) fn store_failure(error: Error) -> Code {
    match error {
        Error::Capacity { .. } => Code::LimitExceeded,
        Error::Io(error) if error.kind() == io::ErrorKind::StorageFull => Code::LimitExceeded,
        Error::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            Code::PermissionDenied
        }
        Error::Io(error) if error.kind() == io::ErrorKind::WouldBlock => Code::Busy,
        Error::Io(error) if error.kind() != io::ErrorKind::NotFound => Code::Unavailable,
        error => store_code(error),
    }
}

#[cfg(test)]
mod tests {
    use nacre_rules::trials::TrainingVersion;

    use super::*;

    /// A check naming a device backend for an active
    /// (policy 1) trial is refused with its own text before it is queued.
    #[test]
    fn active_trials_refuse_a_named_device_at_enqueue() {
        for backend in ["metal", "cuda"] {
            assert_eq!(
                active_backend(TrainingVersion::Active, Some(backend)),
                Err(Code::Unsupported)
            );
            assert_eq!(
                active_backend(TrainingVersion::Prepared, Some(backend)),
                Ok(())
            );
        }
        for backend in [None, Some("cpu"), Some("auto")] {
            assert_eq!(active_backend(TrainingVersion::Active, backend), Ok(()));
        }
        let refused =
            crate::failure::Failure::Refused(crate::failure::RefusalReason::ActiveTrialBackend);
        let (_, code, message, hint) = refused.details();
        assert_eq!(code, Code::Unsupported);
        assert_eq!(message, "An active trial is checked on the CPU only.");
        assert_eq!(hint, "Retry work check-trial with backend cpu or auto.");
    }
}
