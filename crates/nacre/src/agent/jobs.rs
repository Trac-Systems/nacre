//! Human agent input and the handoff from checked admission to job storage.

use std::{fs::File, io::Read};

use crate::failure::Failure;
use crate::local::{codec::check_size, manifest::schema::Code};

pub(crate) const START: &str = "work/agent-start";
pub(crate) const STATUS: &str = "work/agent-status";
pub(crate) const STOP: &str = "work/agent-stop";

#[derive(Clone, Copy)]
pub(crate) enum AgentInput<'a> {
    Inline(&'a str),
    File(&'a str),
}

impl<'a> AgentInput<'a> {
    pub(crate) fn parse(args: &[&'a str]) -> Result<Self, Failure> {
        const INVALID: Failure = Failure::Usage("Expected one --agent-file or --agent option.");
        let (flag, value) = match *args {
            [flag, value] if !value.starts_with("--") => (flag, value),
            [arg] => arg.split_once('=').ok_or(INVALID)?,
            _ => return Err(INVALID),
        };
        match flag {
            "--agent" if !value.is_empty() => Ok(Self::Inline(value)),
            "--agent-file" if is_relative_member(value) => Ok(Self::File(value)),
            _ => Err(INVALID),
        }
    }
}

fn is_relative_member(member: &str) -> bool {
    !member.contains(['\\', ':', '\0'])
        && member
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}

fn read_file(mut file: File) -> Result<Vec<u8>, Code> {
    use std::io::ErrorKind;

    let metadata = file.metadata().map_err(|_| Code::Unverified)?;
    if !metadata.is_file() {
        return Err(Code::PermissionDenied);
    }
    let bytes = usize::try_from(metadata.len()).map_err(|_| Code::TooLarge)?;
    check_size(bytes)?;
    let memory = nacre_host::available_memory().map_err(|_| Code::Unavailable)?;
    if metadata.len() > memory {
        return Err(Code::LimitExceeded);
    }
    let mut raw = Vec::new();
    raw.try_reserve_exact(bytes)
        .map_err(|_| Code::LimitExceeded)?;
    raw.resize(bytes, 0);
    file.read_exact(&mut raw).map_err(|error| {
        if error.kind() == ErrorKind::UnexpectedEof {
            Code::StaleReference
        } else {
            Code::Unverified
        }
    })?;
    if file.read(&mut [0]).map_err(|_| Code::Unverified)? != 0 {
        return Err(if check_size(bytes + 1).is_err() {
            Code::TooLarge
        } else {
            Code::StaleReference
        });
    }
    Ok(raw)
}

pub(crate) fn read_agent_file(
    root: &crate::local::roots::Root,
    member: &str,
) -> Result<Vec<u8>, Failure> {
    if !is_relative_member(member) {
        return Err(Failure::DataRootDenied);
    }
    let file = root.open_read(member).map_err(|error| {
        use std::io::ErrorKind;
        match error.kind() {
            ErrorKind::NotFound => Failure::Interface(Code::MissingData),
            _ => Failure::DataRootDenied,
        }
    })?;
    read_file(file).map_err(Failure::Interface)
}

#[allow(
    dead_code,
    reason = "A daemon host must provision reviewed grants, job storage and a confined runner"
)]
pub(crate) mod journaled {
    use std::{
        ops::Deref,
        time::{Duration, Instant},
    };

    use nacre_codec::Hash;
    use nacre_exam::CatalogSource;
    use nacre_order::node::{At, BranchSnapshot, Coordinator, ReadPin, Select};
    use nacre_store::Release;

    use crate::local::{
        admit::JobBinding,
        branch,
        codec::Value,
        jobs::{Caps, Collection, Jobs},
    };

    use super::{Code, runner::*};

    /// The caller builds this from Admission's live checked terms and the
    /// resolved source. The store saves the original binding and allowance.
    pub(crate) struct Binding<'a> {
        pub principal: &'a str,
        pub principal_id: Hash,
        pub job: JobBinding,
        pub caps: Caps,
        pub collection: Collection,
    }

    /// Keep the checked point and its lineage when admission resolves Select.
    /// Later checks reopen only that point on the original branch.
    #[derive(Clone, Copy, Eq, PartialEq)]
    pub(crate) struct PinnedSource {
        at: At,
        release: Release,
        snapshot: BranchSnapshot,
    }

    impl PinnedSource {
        pub(crate) fn at(self) -> At {
            self.at
        }

        pub(crate) fn release(self) -> Release {
            self.release
        }

        pub(crate) fn resolve<S: CatalogSource, D: Clone>(
            node: &Coordinator<S, D>,
            source: &Value,
        ) -> Result<Self, Code> {
            let pin = node
                .read(branch::select(source)?)
                .map_err(|error| branch::read_code(&error))?;
            Ok(Self::from(&pin))
        }

        pub(crate) fn reopen<'a, S: CatalogSource, D: Clone>(
            self,
            node: &'a Coordinator<S, D>,
        ) -> Result<ReadPin<'a, D>, Code> {
            let pin = node
                .read_on(self.snapshot, Select::At(self.at))
                .map_err(|error| branch::read_code(&error))?;
            if pin.release() != self.release {
                return Err(Code::StaleReference);
            }
            Ok(pin)
        }
    }

    impl<D> From<&ReadPin<'_, D>> for PinnedSource {
        fn from(pin: &ReadPin<'_, D>) -> Self {
            Self {
                at: pin.at(),
                release: pin.release(),
                snapshot: pin.snapshot(),
            }
        }
    }

    pub(crate) struct Live<A: Deref<Target: Host<()>>, C: Fn() -> Instant> {
        principal: String,
        id: Hash,
        source: PinnedSource,
        expires_at: u64,
        /// An observed expiry stays in force while its failure is being saved.
        expired: bool,
        /// The supervised tree until it reports.
        running: Option<Process<A, (), C>>,
        /// Whether the tree's hold is back, after any deferred drain.
        released: Released,
        /// A report not yet recorded.
        terminal: Option<Report>,
    }

    pub(crate) fn launch<D, A: Deref<Target: Host<()>>, C: Fn() -> Instant>(
        jobs: &mut Jobs,
        pin: &ReadPin<'_, D>,
        binding: Binding<'_>,
        supervisor: Supervisor<'_, A, C>,
        authorized: Authorized<'_>,
        request: Request,
    ) -> Result<Option<Live<A, C>>, Code> {
        let id = binding.job.id;
        let scope = request.scope;
        if scope.job != id
            || scope.principal != binding.principal_id
            || binding.job.grant.map(|grant| grant.0) != Some(scope.grant)
            || binding.job.net != authorized.domain
            || scope != authorized.scope
            || binding.caps.expiry != Some(authorized.expires_at)
            || binding.caps.requests == 0
        {
            return Err(Code::PermissionDenied);
        }
        let principal = binding.principal;
        let expires_at = authorized.expires_at;
        let mut persist_error = None;
        let mut journaled = false;
        let start = supervisor.start(pin, authorized, request, || {
            jobs.start_collection(
                binding.job,
                principal,
                pin,
                binding.caps,
                1,
                binding.collection,
            )
            .inspect_err(|&error| persist_error = Some(error))
            .map_err(|_| Refusal::Slots)?;
            journaled = true;
            Ok(())
        });
        let (running, released, terminal) = match start {
            Ok(StartResult::Running(running)) => {
                let released = running.released();
                (Some(running), released, None)
            }
            // Spawn or its immediate drain failed after the durable
            // transition. The job fails once its hold is back (spec 12 §6).
            Ok(StartResult::Finished(report, released)) if journaled => {
                (None, released, Some(report))
            }
            Err(_) if journaled => {
                let report = Report {
                    cause: Cause::StartupFailed,
                    reached: Resources::default(),
                    elapsed: Duration::ZERO,
                    cleanup_pending: false,
                };
                (None, Released::default(), Some(report))
            }
            Err(error) => return Err(persist_error.unwrap_or_else(|| refusal(error))),
            Ok(StartResult::Finished(..)) => return Err(Code::Internal),
        };
        let mut live = Live {
            principal: principal.to_owned(),
            id,
            source: PinnedSource::from(pin),
            expires_at,
            expired: false,
            running,
            released,
            terminal,
        };
        // Record a failed start now. A drain still pending or a failed
        // write keeps this owner to finish it.
        if live.running.is_none() {
            let failed = live.record(jobs, |jobs, principal, id| jobs.fail_uncoded(principal, id));
            if matches!(failed, Ok(Some(_))) {
                return Ok(None);
            }
        }
        Ok(Some(live))
    }

    pub(crate) fn refusal(error: Refusal) -> Code {
        match error {
            Refusal::Scope => Code::WrongBranch,
            Refusal::Expired => Code::Expired,
            Refusal::Profile | Refusal::Signals => Code::PermissionDenied,
            Refusal::Executable => Code::Unverified,
            Refusal::Confinement | Refusal::InheritedHandles | Refusal::Host => Code::Unavailable,
            Refusal::Limit(_) => Code::LimitExceeded,
            Refusal::Slots => Code::Busy,
        }
    }

    impl<A: Deref<Target: Host<()>>, C: Fn() -> Instant> Live<A, C> {
        /// Publish the stop before touching a live child. The operation owner
        /// supplies the principal only after admitting work/agent-stop.
        pub(crate) fn stop<S: CatalogSource, D: Clone>(
            &mut self,
            jobs: &mut Jobs,
            node: &Coordinator<S, D>,
            principal: &str,
            id: Hash,
        ) -> Result<bool, Code> {
            if self.principal != principal || self.id != id {
                return Err(Code::NotFound);
            }
            self.source.reopen(node)?;
            let accepted = jobs.cancel(principal, self.id)?;
            if let Some(mut running) = self.running.take() {
                running.poll(Control::Stop);
            }
            // A pending drain keeps its reservations until the group is empty.
            self.terminal = None;
            Ok(accepted)
        }

        pub(crate) fn principal(&self) -> &str {
            &self.principal
        }

        /// Whether the result is recorded, or the job stopped, so that the
        /// owner can forget it.
        pub(crate) fn done(&self) -> bool {
            self.running.is_none() && self.terminal.is_none()
        }

        /// Store the exact ordered Entry result supplied by the inert owner.
        /// The job store validates every row and publishes the Artifact and pages.
        /// A failed publication can retry with the same Entry result.
        /// Returns the report once it is recorded. A drain still pending
        /// leaves the job running (spec 12 §6).
        pub(crate) fn poll<S: CatalogSource, D: Clone>(
            &mut self,
            jobs: &mut Jobs,
            node: &Coordinator<S, D>,
            entries: &[Value],
        ) -> Result<Option<Report>, Code> {
            if self.done() {
                return Ok(None);
            }
            let at = if self.expired {
                Ok(())
            } else {
                self.source.reopen(node).map(drop)
            };
            if !self.expired
                && at.is_ok()
                && (self.running.is_some()
                    || self
                        .terminal
                        .is_some_and(|report| report.cause == Cause::Complete))
            {
                let head = node
                    .read(Select::Height(0))
                    .map_err(|error| branch::read_code(&error))?
                    .snapshot()
                    .head;
                self.expired = head.height >= self.expires_at;
            }
            if self.terminal.is_none()
                && let Some(running) = &mut self.running
            {
                self.terminal = running.poll(if at.is_ok() && !self.expired {
                    Control::Continue
                } else {
                    Control::ParentInterrupted
                });
                if self.terminal.is_some() {
                    self.running = None;
                }
            }
            let recorded = self.record(jobs, |jobs, principal, id| {
                at?;
                jobs.finish_collection(principal, id, node, entries)
                    .map(drop)
            })?;
            at?;
            Ok(recorded)
        }

        /// Record the settled report once the tree's hold is back: a
        /// complete run through `complete`, any other cause as a failure.
        /// A failed write keeps the report for the next call.
        fn record(
            &mut self,
            jobs: &mut Jobs,
            complete: impl FnOnce(&mut Jobs, &str, Hash) -> Result<(), Code>,
        ) -> Result<Option<Report>, Code> {
            let Some(mut report) = self.terminal else {
                return Ok(None);
            };
            // A drain past its grace period keeps the slot and both
            // reservations until the host confirms the tree empty.
            if report.cleanup_pending && !self.released.done() {
                return Ok(None);
            }
            if self.expired {
                if jobs.expire_collection(&self.principal, self.id)? {
                    report.cause = Cause::ParentInterrupted;
                }
            } else if report.cause == Cause::Complete {
                complete(jobs, &self.principal, self.id)?;
            } else {
                jobs.fail_uncoded(&self.principal, self.id)?;
            }
            self.terminal = None;
            Ok(Some(report))
        }
    }
}

/// The registered operations run only inside Admission, with a contributor
/// owner supplied by the host. Runner access and accounting authority come
/// from the reviewed contributor owner.
#[allow(
    dead_code,
    reason = "The foreground daemon has no provisioned contributor owner yet"
)]
pub(crate) mod operation {
    use std::any::Any;

    use nacre_codec::Hash;
    use nacre_crypto::Net;

    use super::{Code, START, STATUS, STOP, journaled::PinnedSource, runner};
    use crate::local::{
        admit::{Attempt, Authorized, Check, Effect, Hosting, Identity, JobBinding, Policy},
        auth::Invoker,
        cli::agent_caps,
        codec::{OperationCodec, Value},
        jobs::{Caps, Collection},
        spend::{Limits, Training},
        units::WorkHeight,
    };

    pub(crate) struct Approval {
        pub account: Hash,
        pub limits: Limits,
        pub profile: runner::Profile,
        pub resources: runner::Limits,
    }

    #[derive(Eq, PartialEq)]
    pub(crate) struct Launch {
        pub principal: String,
        pub source: PinnedSource,
        pub job: JobBinding,
        pub caps: Caps,
        pub profile: runner::Profile,
        pub request: runner::Request,
    }

    impl Launch {
        /// Use the admitted terms as the only source of the runner scope and
        /// the durable record. The backend supplies its measured accounts.
        pub(crate) fn run<S, D, A, C>(
            &self,
            node: &nacre_order::node::Coordinator<S, D>,
            jobs: &mut crate::local::jobs::Jobs,
            collection: Collection,
            supervisor: runner::Supervisor<'_, A, C>,
            grant: &runner::Allowance,
        ) -> Result<Option<super::journaled::Live<A, C>>, Code>
        where
            S: nacre_exam::CatalogSource,
            D: Clone,
            A: std::ops::Deref<Target: runner::Host<()>>,
            C: Fn() -> std::time::Instant,
        {
            let pin = self.source.reopen(node)?;
            let checked_height = node
                .read(nacre_order::node::Select::Height(0))
                .map_err(|error| crate::local::branch::read_code(&error))?
                .snapshot()
                .head
                .height;
            super::journaled::launch(
                jobs,
                &pin,
                super::journaled::Binding {
                    principal: &self.principal,
                    principal_id: self.request.scope.principal,
                    job: self.job,
                    caps: self.caps,
                    collection,
                },
                supervisor,
                runner::Authorized {
                    scope: self.request.scope,
                    domain: self.job.net,
                    profile: self.profile,
                    checked_height,
                    expires_at: self.caps.expiry.ok_or(Code::Internal)?,
                    allowance: grant,
                },
                self.request,
            )
        }
    }

    #[derive(Eq, PartialEq)]
    pub(crate) struct Job {
        pub principal: String,
        pub net: Net,
        pub id: Hash,
    }

    #[derive(Eq, PartialEq)]
    #[allow(clippy::large_enum_variant, reason = "Keep checked start terms inline")]
    pub(crate) enum Intent {
        Start(Launch),
        Status(Job),
        Stop(Job),
    }

    /// The host provides checked grants, branch access and the principal's
    /// agent jobs. Progress and cancellation must use the original job record,
    /// with its domain checked even if the host no longer has a live child.
    pub(crate) trait Backend: Any + Send {
        fn height(&self) -> Result<WorkHeight, Code>;
        fn approve(&self, who: Invoker<'_>, net: Net, label: &str) -> Result<Approval, Code>;
        fn resolve(&self, select: &Value) -> Result<PinnedSource, Code>;
        fn recheck(&self, source: PinnedSource) -> Result<(), Code>;
        fn start(&mut self, launch: &Launch, collection: Collection) -> Result<(), Code>;
        fn status(&mut self, job: &Job) -> Result<Value, Code>;
        fn authorize_stop(&self, job: &Job) -> Result<Limits, Code>;
        fn stop(&mut self, job: &Job) -> Result<bool, Code>;
    }

    pub(crate) struct Owner(pub Box<dyn Backend>);

    impl Policy for Owner {
        type Intent = Intent;
        type HumanReview = ();

        fn height(&self) -> Result<WorkHeight, Code> {
            self.0.height()
        }

        fn training(
            &self,
            check: &Check<'_, (), Intent>,
        ) -> Result<Authorized<Intent, Training>, Code> {
            if check.operation != START {
                return Err(Code::PermissionDenied);
            }
            authorize_launch(
                check,
                self.height()?,
                |who, net, label| self.0.approve(who, net, label),
                |source| self.0.resolve(source),
                |source| self.0.recheck(source),
            )
        }

        fn read(&self, check: &Check<'_, (), Intent>) -> Result<Intent, Code> {
            if check.operation != STATUS {
                return Err(Code::PermissionDenied);
            }
            target(check).map(Intent::Status)
        }

        fn read_live(&self, check: &Check<'_, (), Intent>, intent: &Intent) -> Result<(), Code> {
            if &self.read(check)? != intent {
                return Err(Code::PermissionDenied);
            }
            Ok(())
        }

        fn local(&self, check: &Check<'_, (), Intent>) -> Result<Authorized<Intent, ()>, Code> {
            if check.operation != STOP
                || !matches!(
                    check.attempt,
                    Attempt::Work {
                        kind: Effect::Local,
                        ..
                    }
                )
            {
                return Err(Code::PermissionDenied);
            }
            let job = target(check)?;
            let limits = self.0.authorize_stop(&job)?;
            Ok(Authorized {
                intent: Intent::Stop(job),
                authority: (),
                limits,
                debit: Default::default(),
            })
        }
    }

    pub(crate) fn authorize_launch<I>(
        check: &Check<'_, (), I>,
        height: WorkHeight,
        approve: impl FnOnce(Invoker<'_>, Net, &str) -> Result<Approval, Code>,
        resolve: impl FnOnce(&Value) -> Result<PinnedSource, Code>,
        recheck: impl FnOnce(PinnedSource) -> Result<(), Code>,
    ) -> Result<Authorized<Intent, Training>, Code>
    where
        I: LaunchIntent,
    {
        let who = scoped(check)?;
        let Attempt::Work {
            kind: Effect::Work,
            effect,
            ..
        } = check.attempt
        else {
            return Err(Code::PermissionDenied);
        };
        if !matches!(check.operation, START | crate::agent::build::OPERATION) {
            return Err(Code::PermissionDenied);
        }
        let agent = check.input.get("agent").ok_or(Code::InvalidArgument)?;
        let label = agent
            .get("profile")
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)?;
        let Some(Value::Integer(signals)) = agent.get("signals") else {
            return Err(Code::InvalidArgument);
        };
        let signals = u32::try_from(*signals).map_err(|_| Code::InvalidArgument)?;
        let approval = approve(who, check.net, label)?;
        if signals & !approval.profile.allowed_signals != 0 {
            return Err(Code::PermissionDenied);
        }
        let source = if let Some(pinned) = check.pinned {
            let launch = pinned.launch().ok_or(Code::Internal)?;
            recheck(launch.source)?;
            launch.source
        } else {
            resolve(agent.get("source").ok_or(Code::InvalidArgument)?)?
        };
        if (source.at().network, source.at().fork) != (check.net.network_id(), check.net.fork_id())
        {
            return Err(Code::WrongBranch);
        }
        let grant = approval.limits.grant;
        let authority = Training::WorkOnly {
            account: approval.account,
            grant: grant.0,
        };
        let (principal, caps) = agent_caps(
            who.principal,
            &approval.limits,
            authority,
            check.budget,
            height,
        )?;
        let job = JobBinding {
            id: effect.0,
            net: check.net,
            grant: Some(grant),
            hosting: Hosting::Standalone,
        };
        let request = runner::Request {
            scope: runner::Scope {
                principal,
                grant: grant.0,
                job: job.id,
                at: source.at(),
                release: source.release(),
                data: approval.profile.data,
            },
            profile: approval.profile.id,
            signals,
            limits: approval.resources,
        };
        Ok(Authorized {
            intent: Intent::Start(Launch {
                principal: who.principal.to_owned(),
                source,
                job,
                caps,
                profile: approval.profile,
                request,
            }),
            authority,
            limits: approval.limits,
            debit: Default::default(),
        })
    }

    pub(crate) trait LaunchIntent {
        fn launch(&self) -> Option<&Launch>;
    }

    impl LaunchIntent for Intent {
        fn launch(&self) -> Option<&Launch> {
            if let Self::Start(launch) = self {
                Some(launch)
            } else {
                None
            }
        }
    }

    fn scoped<'a, I>(check: &Check<'a, (), I>) -> Result<Invoker<'a>, Code> {
        match check.identity {
            Identity::Scoped { invoking, .. } => Ok(*invoking),
            _ => Err(Code::PermissionDenied),
        }
    }

    pub(crate) fn target<I>(check: &Check<'_, (), I>) -> Result<Job, Code> {
        let who = scoped(check)?;
        let id = check
            .input
            .get("job_id")
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)?;
        Ok(Job {
            principal: who.principal.to_owned(),
            net: check.net,
            id: *blake3::Hash::from_hex(id)
                .map_err(|_| Code::InvalidArgument)?
                .as_bytes(),
        })
    }

    impl Owner {
        pub(crate) fn start(&mut self, intent: &Intent, input: &Value) -> Result<Value, Code> {
            let Intent::Start(launch) = intent else {
                return Err(Code::Internal);
            };
            let collection = Collection::new(&OperationCodec::new(START)?, input)?;
            self.0.start(launch, collection)?;
            Ok(Value::Object(
                [(
                    "job_id".into(),
                    Value::String(blake3::Hash::from_bytes(launch.job.id).to_hex().to_string()),
                )]
                .into(),
            ))
        }

        pub(crate) fn status(&mut self, intent: &Intent) -> Result<Value, Code> {
            let Intent::Status(job) = intent else {
                return Err(Code::Internal);
            };
            self.0.status(job)
        }

        pub(crate) fn stop(&mut self, intent: &Intent) -> Result<Value, Code> {
            let Intent::Stop(job) = intent else {
                return Err(Code::Internal);
            };
            Ok(Value::Object(
                [("accepted".into(), Value::Bool(self.0.stop(job)?))].into(),
            ))
        }
    }
}

use crate::agent::runner;

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, File},
        io::Read,
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex,
            atomic::{AtomicU32, Ordering::Relaxed},
        },
        time::{Duration, Instant},
    };

    use nacre_codec::{Hash, Network};
    use nacre_crypto::Net;
    use nacre_exam::{CatalogSource, Fixture, ObjectKey};
    use nacre_order::node::{Coordinator, ReadPin, Select};
    use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
    use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};

    use super::*;
    use crate::{
        agent::runner::{
            Allowance, Authorized, Cause, Control, Deadline, Hold, Host, Image, Limits, Prepared,
            Profile, Refusal, Request, Resource, Resources, Sample, Scope, StartFailure, Started,
            Supervisor, Tree,
        },
        local::{
            cli::agent_request,
            codec::{OperationCodec, Value},
        },
    };

    #[cfg(unix)]
    use {
        super::{
            journaled::{self, PinnedSource},
            operation::{Approval, Backend, Job, Launch, Owner},
        },
        crate::local::{
            admit::{Admission, Attempt, Caller, Effect, Hosting},
            auth::{Client, Invoker},
            branch,
            cli::{agent_test_auth, agent_test_cli, agent_test_handle, agent_test_http},
            jobs::{Collection, Jobs, operations::Operations},
            journal::{AttemptId, Budget, Debit, EffectId, GrantId, Journal},
            spend::Limits as WorkLimits,
            units::{BudgetExpiry, WorkHeight},
        },
    };

    const JSON_BYTES: usize = 16_777_216;
    const ACCOUNT: Hash = [7; 32];
    const DEMAND: Resources = Resources([2, 1, 128, 9, 12]);
    const PROFILE: Hash = [14; 32];
    const IMAGE: &[u8] = b"inert agent job";
    const DATA: Hash = [15; 32];
    const GRANT: Hash = [16; 32];
    const LIMITS: Limits = Limits {
        resources: DEMAND,
        elapsed: Duration::from_millis(10),
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "nacre-agent-job-{}-{}",
                std::process::id(),
                blake3::hash(&random).to_hex(),
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[derive(Clone)]
    struct Source(Arc<TraceFile>);

    impl CatalogSource for Source {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            Ok(self.0.get(key.kind.name(), &key.id).map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
        }
    }

    fn fixture() -> (Source, ParameterTable, GenesisBundle) {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let objects = fixture_genesis_objects(&repo).unwrap();
        let wire = |kind, summary| {
            let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
            objects.get(kind, &id).unwrap().wire()
        };
        let pool =
            PoolCommitments::from_raw(wire("Pool", "pool"), wire("Suites", "guards")).unwrap();
        let table = ParameterTable::private_tiny()
            .with_values(&[(6, "InitialWork", 1)])
            .unwrap();
        let genesis = GenesisBundle::build(
            Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            1_800_000_000_000,
            nacre_model::Profile::NacreTiny,
            &live_documents(&repo).unwrap(),
            &table,
            pool,
        )
        .unwrap();
        (Source(Arc::new(objects)), table, genesis)
    }

    fn hex(hash: Hash) -> String {
        blake3::Hash::from_bytes(hash).to_hex().to_string()
    }

    fn input(profile: &str, requests: u64, signals: Option<u64>, expiry: u64) -> String {
        let signals = signals.map_or_else(String::new, |n| format!(",\"signals\":{n}"));
        let account = hex(ACCOUNT);
        format!(
            r#"{{"source":{{"head":true}},"profile":"{profile}","budget":{{"account":"{account}","key_id":0,"fee_cap":"0","spend_cap":"0","expiry":"{expiry}","requests":{requests}}}{signals}}}"#
        )
    }

    fn check_human_input(scratch: &Path) {
        let codec = OperationCodec::new(START).unwrap();
        let raw = input("fixture", 2, None, 20);
        let wire = agent_request(&codec, AgentInput::Inline(&raw), |_| unreachable!()).unwrap();
        let checked = codec.decode_request(&wire).unwrap();
        assert_eq!(
            checked.get("agent").unwrap().get("signals"),
            Some(&Value::Integer(0))
        );
        assert_eq!(
            codec.decode_request(format!(r#"{{"agent":{raw}}}"#).as_bytes()),
            Err(Code::InvalidArgument)
        );
        let path = scratch.join("agent.json");
        for size in [JSON_BYTES - 1, JSON_BYTES, JSON_BYTES + 1] {
            let mut padded = raw.as_bytes().to_vec();
            padded.resize(size, b' ');
            fs::write(&path, padded).unwrap();
            let request = agent_request(&codec, AgentInput::File("agent.json"), |member| {
                assert_eq!(member, "agent.json");
                read_file(File::open(&path).unwrap()).map_err(Failure::Interface)
            });
            if size > JSON_BYTES {
                assert!(matches!(request, Err(Failure::Interface(Code::TooLarge))));
            } else {
                assert_eq!(request.unwrap(), wire);
            }
        }

        for bytes in [127, 128, 129] {
            let label = format!("{}{}", "é".repeat(bytes / 2), "x".repeat(bytes % 2));
            let raw = input(&label, 1, Some(0), 20);
            assert_eq!(
                agent_request(&codec, AgentInput::Inline(&raw), |_| unreachable!()).is_ok(),
                bytes <= 128,
            );
        }
        let max = u64::from(u32::MAX);
        for n in [max - 1, max, max + 1] {
            for (requests, signals) in [(n, 0), (1, n)] {
                let raw = input("fixture", requests, Some(signals), 20);
                let body = format!(r#"{{"agent":{raw}}}"#);
                assert_eq!(codec.decode_request(body.as_bytes()).is_ok(), n <= max);
            }
        }

        let raw = input("fixture", 1, Some(0), 20);
        for tail in [
            r#""signals":0"#,
            r#""command":"program --flag""#,
            r#""secret":"private""#,
            r#""extra":true"#,
        ] {
            let value = format!("{},{tail}}}", raw.strip_suffix('}').unwrap());
            assert!(agent_request(&codec, AgentInput::Inline(&value), |_| unreachable!()).is_err());
        }
        for args in [
            &[][..],
            &["--agent-file", "agent.json", "--agent", &raw],
            &["--agent", &raw, "--agent", &raw],
            &["--agent-file", "agent.json", "--agent-file", "also.json"],
            &["--agent-file", "../agent.json"],
            &["--agent-file", "folder/../agent.json"],
            &["--agent-file", "/agent.json"],
            &["--agent-file", "C:\\agent.json"],
            &["--agent-file", "agent.json", "--secret", "private"],
            &["--command", "program --flag"],
        ] {
            assert!(AgentInput::parse(args).is_err(), "{args:?}");
        }
        assert!(matches!(
            AgentInput::parse(&["--agent-file=dir/agent.json"]),
            Ok(AgentInput::File("dir/agent.json"))
        ));
    }

    fn profile() -> Profile {
        Profile {
            id: PROFILE,
            image: Image {
                bytes: IMAGE.len() as u64,
                digest: *blake3::hash(IMAGE).as_bytes(),
            },
            data: DATA,
            allowed_signals: u32::MAX,
            drain: Duration::from_millis(2),
        }
    }

    fn request(pin: &ReadPin<'_, Fixture>, id: Hash) -> Request {
        Request {
            scope: Scope {
                principal: [13; 32],
                grant: GRANT,
                job: id,
                at: pin.at(),
                release: pin.release(),
                data: DATA,
            },
            profile: PROFILE,
            signals: 0,
            limits: LIMITS,
        }
    }

    fn authorized(request: Request, grant: &Allowance, height: u64, expiry: u64) -> Authorized<'_> {
        Authorized {
            scope: request.scope,
            domain: Net::new(request.scope.at.network, request.scope.at.fork).unwrap(),
            profile: profile(),
            checked_height: height,
            expires_at: expiry,
            allowance: grant,
        }
    }

    struct PreparedImage;

    impl Prepared for PreparedImage {
        fn image(&mut self) -> impl Read {
            IMAGE
        }

        fn unexpected_handles(&self) -> bool {
            false
        }
    }

    struct Inert {
        launches: AtomicU32,
        live: AtomicU32,
        partial_spawn: bool,
        /// The drain cannot confirm the tree empty. The host keeps each
        /// hold until the test releases it.
        late_drain: bool,
        deferred: Mutex<Vec<Hold<()>>>,
        exit: Mutex<Option<bool>>,
        before_drain: Box<dyn Fn() + Send + Sync>,
        before_start: Box<dyn Fn() + Send + Sync>,
    }

    impl Default for Inert {
        fn default() -> Self {
            Self {
                launches: AtomicU32::new(0),
                live: AtomicU32::new(0),
                partial_spawn: false,
                late_drain: false,
                deferred: Mutex::default(),
                exit: Mutex::new(Some(true)),
                before_drain: Box::new(|| {}),
                before_start: Box::new(|| {}),
            }
        }
    }

    struct InertTree(Arc<Inert>);

    impl Tree for InertTree {
        fn sample(&mut self) -> Result<Sample, ()> {
            Ok(Sample {
                reached: DEMAND,
                exit_success: *self.0.exit.lock().unwrap(),
            })
        }

        fn terminate_and_drain(&mut self, _: Instant) -> Result<Resources, ()> {
            (self.0.before_drain)();
            if self.0.late_drain {
                return Err(());
            }
            self.0.live.fetch_sub(1, Relaxed);
            Ok(DEMAND)
        }
    }

    impl Host<()> for Arc<Inert> {
        type Prepared = PreparedImage;
        type Tree = InertTree;

        fn profile(&self, id: Hash) -> Result<Profile, Refusal> {
            (id == PROFILE).then(profile).ok_or(Refusal::Profile)
        }

        fn prepare(&self, _: &Request, _: &Profile, _: Deadline) -> Result<PreparedImage, Refusal> {
            Ok(PreparedImage)
        }

        fn start(
            &self,
            _: PreparedImage,
            _: Deadline,
        ) -> Result<Self::Tree, StartFailure<Self::Tree>> {
            (self.before_start)();
            self.launches.fetch_add(1, Relaxed);
            self.live.fetch_add(1, Relaxed);
            let tree = InertTree(Arc::clone(self));
            if self.partial_spawn {
                Err(StartFailure::Started(tree))
            } else {
                Ok(tree)
            }
        }

        fn defer_cleanup(&self, _: Self::Tree, hold: Hold<()>) {
            assert!(self.late_drain, "the inert tree drains synchronously");
            self.deferred.lock().unwrap().push(hold);
        }
    }

    fn check_supervisor(pin: &ReadPin<'_, Fixture>) {
        let host = Arc::new(Inert::default());
        let capacity = Allowance::new(LIMITS);
        let request = request(pin, [11; 32]);
        let now = Instant::now();
        let start = |caps, height, expiry| {
            let allowance = Allowance::new(caps);
            Supervisor {
                host: Some(&host),
                capacity: &capacity,
                now: move || now,
            }
            .start(
                pin,
                authorized(request, &allowance, height, expiry),
                request,
                || Ok(()),
            )
        };
        let resources = [
            Resource::Processes,
            Resource::Cpus,
            Resource::Rss,
            Resource::Output,
            Resource::Scratch,
        ];
        for (index, resource) in resources.into_iter().enumerate() {
            for cap in [DEMAND.0[index] - 1, DEMAND.0[index], DEMAND.0[index] + 1] {
                let mut limits = LIMITS;
                limits.resources.0[index] = cap;
                if cap < DEMAND.0[index] {
                    assert!(
                        matches!(start(limits, 18, 19), Err(Refusal::Limit(r)) if r == resource)
                    );
                } else {
                    let Ok(Started::Running(mut run)) = start(limits, 18, 19) else {
                        panic!("grant should admit demand")
                    };
                    let report = run.poll(Control::Continue).unwrap();
                    assert_eq!(
                        (report.cause, report.reached, host.live.load(Relaxed)),
                        (Cause::Complete, DEMAND, 0)
                    );
                }
            }
        }
        for millis in [9, 10, 11] {
            let caps = Limits {
                elapsed: Duration::from_millis(millis),
                ..LIMITS
            };
            assert_eq!(
                matches!(start(caps, 18, 19), Err(Refusal::Limit(Resource::Elapsed))),
                millis < 10
            );
        }
        for height in [18, 19, 20] {
            assert_eq!(
                matches!(start(LIMITS, height, 19), Err(Refusal::Expired)),
                height >= 19
            );
        }
    }

    #[cfg(unix)]
    const ALICE: Invoker<'_> = Invoker {
        principal: "alice",
        client: Client::Cli,
    };
    #[cfg(unix)]
    const BOB: Invoker<'_> = Invoker {
        principal: "bob",
        client: Client::Cli,
    };
    #[cfg(unix)]
    const CANCEL: GrantId = GrantId([17; 32]);
    #[cfg(unix)]
    const SCOPES: &str =
        r#"["jobs/page","jobs/status","work/agent-start","work/agent-status","work/agent-stop"]"#;

    #[cfg(unix)]
    type InertJob = journaled::Live<Box<Arc<Inert>>, Box<dyn Fn() -> Instant + Send>>;

    #[cfg(unix)]
    struct TestBackend {
        node: Coordinator<Source, Fixture>,
        jobs: Mutex<Jobs>,
        // The job store's status method requires its own authenticated reader.
        // These status-only handles belong to the isolated test backend.
        readers: crate::local::auth::Auth,
        net: Net,
        alice: String,
        bob: String,
        approval: GrantId,
        host: Arc<Inert>,
        grant: Allowance,
        capacity: Allowance,
        live: std::collections::BTreeMap<Hash, InertJob>,
    }

    #[cfg(unix)]
    impl TestBackend {
        fn progress(&self, job: &Job) -> Result<Value, Code> {
            if self.net != job.net {
                return Err(Code::WrongBranch);
            }
            let (who, handle) = match job.principal.as_str() {
                "alice" => (ALICE, &self.alice),
                "bob" => (BOB, &self.bob),
                _ => return Err(Code::NotFound),
            };
            self.jobs
                .lock()
                .unwrap()
                .status(&self.readers, who, handle, &self.node, job.id)
        }
    }

    #[cfg(unix)]
    impl Backend for TestBackend {
        fn height(&self) -> Result<WorkHeight, Code> {
            Ok(WorkHeight::new(
                self.node
                    .read(Select::Height(0))
                    .unwrap()
                    .snapshot()
                    .head
                    .height,
            ))
        }

        fn approve(&self, who: Invoker<'_>, _: Net, label: &str) -> Result<Approval, Code> {
            if who.principal != ALICE.principal || label != "fixture" {
                return Err(Code::PermissionDenied);
            }
            Ok(Approval {
                account: ACCOUNT,
                limits: WorkLimits {
                    grant: self.approval,
                    caps: Budget {
                        requests: 2,
                        amounts: Debit::default(),
                    },
                    expiry: Some(BudgetExpiry(WorkHeight::new(20))),
                },
                profile: profile(),
                resources: LIMITS,
            })
        }

        fn resolve(&self, select: &Value) -> Result<PinnedSource, Code> {
            PinnedSource::resolve(&self.node, select)
        }

        fn recheck(&self, source: PinnedSource) -> Result<(), Code> {
            source.reopen(&self.node).map(|_| ())
        }

        fn start(&mut self, launch: &Launch, collection: Collection) -> Result<(), Code> {
            let now = Instant::now();
            // Use one stable sample to keep resource tests independent of disk speed.
            let clock: Box<dyn Fn() -> Instant + Send> = Box::new(move || now);
            let live = launch.run(
                &self.node,
                self.jobs.get_mut().unwrap(),
                collection,
                Supervisor {
                    host: Some(Box::new(Arc::clone(&self.host))),
                    capacity: &self.capacity,
                    now: clock,
                },
                &self.grant,
            )?;
            if let Some(live) = live {
                assert!(self.live.insert(launch.job.id, live).is_none());
            }
            Ok(())
        }

        fn status(&mut self, job: &Job) -> Result<Value, Code> {
            self.progress(job)
        }

        fn authorize_stop(&self, job: &Job) -> Result<WorkLimits, Code> {
            self.progress(job)?;
            Ok(cancel_limits())
        }

        fn stop(&mut self, job: &Job) -> Result<bool, Code> {
            self.progress(job)?;
            let jobs = self.jobs.get_mut().unwrap();
            if let Some(live) = self.live.get_mut(&job.id) {
                let accepted = live.stop(jobs, &self.node, &job.principal, job.id)?;
                self.live.remove(&job.id);
                Ok(accepted)
            } else {
                jobs.cancel(&job.principal, job.id)
            }
        }
    }

    #[cfg(unix)]
    fn backend_mut(owner: &mut Owner) -> &mut TestBackend {
        (&mut *owner.0 as &mut dyn std::any::Any)
            .downcast_mut()
            .unwrap()
    }

    #[cfg(unix)]
    const COMPLETION: GrantId = GrantId([18; 32]);

    #[cfg(unix)]
    fn cancel_limits() -> WorkLimits {
        WorkLimits {
            grant: CANCEL,
            caps: Budget {
                requests: 2,
                amounts: Debit::default(),
            },
            expiry: None,
        }
    }

    #[cfg(unix)]
    fn start_attempt(id: u8) -> Attempt {
        Attempt::Work {
            id: AttemptId([id; 32]),
            effect: EffectId([id; 32]),
            kind: Effect::Work,
        }
    }

    #[cfg(unix)]
    fn scope_policy(net: Net) -> String {
        format!(
            r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{},"fork":{},"operations":{SCOPES}}},{{"principal":"bob","client":"cli","network":{},"fork":{},"operations":{SCOPES}}}]}}"#,
            net.network_id(),
            net.fork_id(),
            net.network_id(),
            net.fork_id()
        )
    }

    #[cfg(unix)]
    fn open_backend(
        state: &Path,
        node: Coordinator<Source, Fixture>,
    ) -> (crate::local::roots::Root, Admission<Owner>) {
        let at = node.read(Select::Head).unwrap().at();
        let net = Net::new(at.network, at.fork).unwrap();
        let policy = scope_policy(net);
        let (root, auth) = agent_test_auth(
            &state.join("data"),
            &state.join("config"),
            net,
            policy.as_bytes(),
        );
        let (reader_root, mut readers) = agent_test_auth(
            &state.join("reader"),
            &state.join("config"),
            net,
            policy.as_bytes(),
        );
        let alice = agent_test_handle(&reader_root, &mut readers, ALICE, r#"["jobs/status"]"#);
        let bob = agent_test_handle(&reader_root, &mut readers, BOB, r#"["jobs/status"]"#);
        let owner = Owner(Box::new(TestBackend {
            node,
            jobs: Mutex::new(Jobs::open(&root).unwrap()),
            readers,
            net,
            alice,
            bob,
            approval: GrantId(GRANT),
            host: Arc::new(Inert::default()),
            grant: Allowance::new(LIMITS),
            capacity: Allowance::new(LIMITS),
            live: Default::default(),
        }));
        let admission = Admission::new(
            auth,
            Journal::open(&root).unwrap(),
            owner,
            Hosting::Standalone,
        );
        (root, admission)
    }

    #[cfg(unix)]
    fn job_query(id: Hash) -> String {
        format!(r#"{{"job_id":"{}"}}"#, hex(id))
    }

    #[cfg(unix)]
    fn job_id(reply: &Value) -> Hash {
        *blake3::Hash::from_hex(reply.get("job_id").unwrap().as_str().unwrap())
            .unwrap()
            .as_bytes()
    }

    #[cfg(unix)]
    fn check_durable(state: &Path, node: Coordinator<Source, Fixture>) {
        use std::os::unix::fs::DirBuilderExt;

        for dir in ["data", "config", "reader", "import"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(state.join(dir))
                .unwrap();
        }
        let at = node.read(Select::Head).unwrap().at();
        let (root, admission) = open_backend(state, node);
        for grant in [GrantId(GRANT), CANCEL, COMPLETION] {
            admission.register_grant(grant).unwrap();
        }
        let handle = |who, scopes| {
            admission
                .update(|auth, _| agent_test_handle(&root, auth, who, scopes))
                .unwrap()
        };
        let alice = handle(ALICE, SCOPES);
        let bob = handle(BOB, SCOPES);
        let caller = |invoking, secret| Caller::Bearer { invoking, secret };
        let raw = input("fixture", 2, None, 40);
        let codec = OperationCodec::new(START).unwrap();
        let import_path = state.join("import");
        fs::write(import_path.join("agent.json"), raw.as_bytes()).unwrap();
        std::os::unix::fs::symlink("agent.json", import_path.join("link.json")).unwrap();
        let import = crate::local::roots::Root::test_approved(&import_path);
        assert!(matches!(
            read_agent_file(&import, "link.json"),
            Err(Failure::DataRootDenied)
        ));
        let wire = agent_request(&codec, AgentInput::File("agent.json"), |member| {
            read_agent_file(&import, member)
        })
        .unwrap();
        assert_eq!(
            wire,
            agent_request(&codec, AgentInput::Inline(&raw), |_| unreachable!()).unwrap()
        );
        let start = |id| admission.dispatch(caller(ALICE, &alice), START, &wire, start_attempt(id));
        let status = |who, handle, id| {
            admission.dispatch(
                caller(who, handle),
                STATUS,
                job_query(id).as_bytes(),
                Attempt::Read,
            )
        };
        let state_is = |id, expected| {
            let query = job_query(id);
            let direct = status(ALICE, &alice, id).unwrap();
            assert_eq!(direct.get("state").and_then(Value::as_str), Some(expected));
            assert_eq!(
                agent_test_http(&admission, STATUS, &alice, query.as_bytes()).unwrap(),
                direct
            );
            direct
        };

        for (profile, requests, expiry, expected) in [
            ("fixture", 0, 20, Code::LimitExceeded),
            ("fixture", 2, at.height, Code::Expired),
            ("program --flag", 2, 20, Code::PermissionDenied),
        ] {
            let raw = input(profile, requests, None, expiry);
            let wire = agent_request(&codec, AgentInput::Inline(&raw), |_| unreachable!()).unwrap();
            assert_eq!(
                admission.dispatch(caller(ALICE, &alice), START, &wire, start_attempt(99)),
                Err(expected)
            );
        }
        assert_eq!(
            admission.dispatch(caller(BOB, &bob), START, &wire, start_attempt(99)),
            Err(Code::PermissionDenied)
        );

        let principal = hex(blake3::derive_key("nacre/local/job-principal/v1", b"alice"));
        let durable = state
            .join("data/local-objects/job-records")
            .join(&principal)
            .join(format!("job-{principal}-{}.v2", hex([1; 32])));
        let at_start = durable.clone();
        let host = Arc::new(Inert {
            before_start: Box::new(move || {
                let sealed = fs::read(&at_start).unwrap();
                let raw: serde_json::Value = serde_json::from_slice(&sealed[65..]).unwrap();
                assert_eq!(raw["job"]["caps"]["requests"], 2);
                assert_eq!(raw["job"]["caps"]["expiry"], 20);
                assert_eq!(raw["job"]["grant"], serde_json::json!(GRANT));
                assert_eq!(raw["job"]["at"]["height"], at.height);
                assert_eq!(raw["job"]["state"], "Running");
            }),
            before_drain: Box::new(move || {
                let sealed = fs::read(&durable).unwrap();
                let raw: serde_json::Value = serde_json::from_slice(&sealed[65..]).unwrap();
                assert!(raw["job"]["state"].get("Cancelled").is_some());
            }),
            exit: Mutex::new(None),
            ..Inert::default()
        });
        admission
            .update(|_, owner| backend_mut(owner).host = Arc::clone(&host))
            .unwrap();
        assert_eq!(job_id(&start(1).unwrap()), [1; 32]);
        assert_eq!(start(1), Err(Code::PermissionDenied));
        assert_eq!(host.launches.load(Relaxed), 1);
        state_is([1; 32], "running");
        assert_eq!(status(BOB, &bob, [1; 32]), Err(Code::NotFound));
        let read_only = handle(ALICE, r#"["jobs/status"]"#);
        let query = job_query([1; 32]);
        let stop_attempt = Attempt::Work {
            id: AttemptId([30; 32]),
            effect: EffectId([30; 32]),
            kind: Effect::Local,
        };
        for (who, secret, expected) in [
            (ALICE, &read_only, Code::PermissionDenied),
            (BOB, &bob, Code::NotFound),
        ] {
            assert_eq!(
                admission.dispatch(caller(who, secret), STOP, query.as_bytes(), stop_attempt),
                Err(expected)
            );
        }
        assert_eq!(host.live.load(Relaxed), 1);
        let stopped = agent_test_http(&admission, STOP, &alice, query.as_bytes()).unwrap();
        assert_eq!(stopped.get("accepted"), Some(&Value::Bool(true)));
        assert_eq!(host.live.load(Relaxed), 0);
        state_is([1; 32], "cancelled");

        let failed = Arc::new(Inert {
            partial_spawn: true,
            ..Inert::default()
        });
        admission
            .update(|_, owner| backend_mut(owner).host = Arc::clone(&failed))
            .unwrap();
        let reply = agent_test_cli(&admission, &alice, &raw, &wire);
        let failed_id = job_id(&reply);
        assert_eq!(
            (failed.launches.load(Relaxed), failed.live.load(Relaxed)),
            (1, 0)
        );
        state_is(failed_id, "failed");
        assert_eq!(start(3), Err(Code::LimitExceeded));

        admission
            .update(|_, owner| {
                let backend = backend_mut(owner);
                backend.approval = COMPLETION;
                backend.host = Arc::new(Inert::default());
            })
            .unwrap();
        let narrow = agent_request(
            &codec,
            AgentInput::Inline(&input("fixture", 1, None, 19)),
            |_| unreachable!(),
        )
        .unwrap();
        let admitted = admission
            .admit(caller(ALICE, &alice), START, &narrow, start_attempt(3))
            .unwrap();
        admission
            .update(|_, owner| {
                let node = &mut backend_mut(owner).node;
                node.stage_fixture_payment(at.block_id, [21; 32]).unwrap();
                node.follow([]).unwrap();
                assert_eq!(node.read(Select::Head).unwrap().at().height, at.height + 1);
            })
            .unwrap();
        // The effect below uses the same handler method reached by dispatch.
        let reply = admitted
            .execute(|owner, intent, input| owner.start(intent, &input))
            .unwrap();
        assert_eq!(job_id(&reply), [3; 32]);
        assert_eq!(
            state_is([3; 32], "running").get("at"),
            Some(&branch::at_value(at))
        );
        let entries: Vec<_> = (0..21)
            .map(|ordinal| {
                Value::Object(
                    [
                        ("at".into(), branch::at_value(at)),
                        ("id".into(), Value::String(hex([ordinal; 32]))),
                        ("kind".into(), Value::String("block-pay".into())),
                        ("account".into(), Value::String(hex(ACCOUNT))),
                        ("asset".into(), Value::String(hex([0; 32]))),
                        ("amount".into(), Value::String("0".into())),
                        ("unlock".into(), Value::Null),
                    ]
                    .into(),
                )
            })
            .collect();
        let report = admission
            .update(|_, owner| {
                let backend = backend_mut(owner);
                backend.live.remove(&[3; 32]).unwrap().poll(
                    backend.jobs.get_mut().unwrap(),
                    &backend.node,
                    &entries,
                )
            })
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(report.cause, Cause::Complete);
        let complete = state_is([3; 32], "complete");
        assert_eq!(
            admission.dispatch(caller(ALICE, &alice), START, &narrow, start_attempt(4)),
            Err(Code::LimitExceeded)
        );

        let pending = admission
            .admit(caller(ALICE, &alice), START, &wire, start_attempt(4))
            .unwrap();
        admission.close_grant(COMPLETION).unwrap();
        assert_eq!(
            pending.execute(|_, _, _| panic!("lost grant reached the effect")),
            Err::<(), _>(Code::PermissionDenied)
        );
        const REPLACED: GrantId = GrantId([19; 32]);
        admission.register_grant(REPLACED).unwrap();
        admission
            .update(|_, owner| backend_mut(owner).approval = REPLACED)
            .unwrap();
        let pending = admission
            .admit(caller(ALICE, &alice), START, &wire, start_attempt(5))
            .unwrap();
        let old_net = Net::new(at.network, at.fork).unwrap();
        admission
            .update(|auth, _| auth.set_active_net(Net::new(at.network, at.fork + 1).unwrap()))
            .unwrap();
        assert_eq!(
            pending.execute(|_, _, _| panic!("changed domain reached the effect")),
            Err::<(), _>(Code::WrongBranch)
        );
        admission
            .update(|auth, owner| {
                auth.set_active_net(old_net);
                let backend = backend_mut(owner);
                backend.host = Arc::new(Inert {
                    exit: Mutex::new(None),
                    ..Inert::default()
                });
            })
            .unwrap();
        assert_eq!(job_id(&start(6).unwrap()), [6; 32]);
        state_is([6; 32], "running");
        drop(admission);

        let complete = OperationCodec::new(STATUS)
            .unwrap()
            .encode_result(&complete)
            .unwrap();
        let complete: serde_json::Value = serde_json::from_slice(&complete).unwrap();
        let record = serde_json::json!({"failed": hex(failed_id), "complete": complete});
        fs::write(state.join("expected.json"), record.to_string()).unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "agent::jobs::tests::pilot_agent_job_lifecycle",
                "--exact",
                "--test-threads=1",
            ])
            .env("NACRE_TEST_AGENT_JOB_REOPEN", state)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}
{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed; 0 failed; 0 ignored"));
    }

    #[cfg(unix)]
    fn check_restart(state: &Path) {
        let (source, table, genesis) = fixture();
        let node = || {
            Coordinator::fixture(
                state.join("node").as_path(),
                &genesis.genesis,
                &table,
                source.clone(),
                vec![],
            )
            .unwrap()
        };
        let (root, admission) = open_backend(state, node());
        let alice = admission
            .update(|auth, _| agent_test_handle(&root, auth, ALICE, SCOPES))
            .unwrap();
        let expected: serde_json::Value =
            serde_json::from_slice(&fs::read(state.join("expected.json")).unwrap()).unwrap();
        let failed = *blake3::Hash::from_hex(expected["failed"].as_str().unwrap())
            .unwrap()
            .as_bytes();
        for (id, name) in [
            ([1; 32], "cancelled"),
            (failed, "failed"),
            ([3; 32], "complete"),
            ([6; 32], "paused"),
        ] {
            let query = job_query(id);
            let after = agent_test_http(&admission, STATUS, &alice, query.as_bytes()).unwrap();
            assert_eq!(after.get("state").and_then(Value::as_str), Some(name));
        }
        let wire = agent_request(
            &OperationCodec::new(START).unwrap(),
            AgentInput::Inline(&input("fixture", 2, None, 20)),
            |_| unreachable!(),
        )
        .unwrap();
        let caller = |secret| Caller::Bearer {
            invoking: ALICE,
            secret,
        };
        for (id, expected) in [(1, Code::PermissionDenied), (7, Code::LimitExceeded)] {
            assert_eq!(
                admission.dispatch(caller(&alice), START, &wire, start_attempt(id)),
                Err(expected)
            );
        }
        let stopped =
            agent_test_http(&admission, STOP, &alice, job_query([6; 32]).as_bytes()).unwrap();
        assert_eq!(stopped.get("accepted"), Some(&Value::Bool(true)));
        assert_eq!(
            admission
                .update(|_, owner| backend_mut(owner).host.launches.load(Relaxed))
                .unwrap(),
            0
        );
        drop(admission);

        let at = node().read(Select::Head).unwrap().at();
        let net = Net::new(at.network, at.fork).unwrap();
        let (root, auth) = agent_test_auth(
            &state.join("data"),
            &state.join("config"),
            net,
            scope_policy(net).as_bytes(),
        );
        let journal = Journal::open(&root).unwrap();
        assert_eq!(journal.usage(GrantId(GRANT)).unwrap().requests, 2);
        assert_eq!(journal.usage(CANCEL).unwrap().requests, 2);
        assert!(journal.usage(GrantId(GRANT)).unwrap().amounts.is_zero());
        let policy = Operations::hosted(Jobs::open(&root).unwrap(), node(), |_, _| {
            Ok(cancel_limits())
        })
        .unwrap();
        let admission = Admission::new(auth, journal, policy, Hosting::Standalone);
        let reopened = admission
            .update(|auth, _| agent_test_handle(&root, auth, ALICE, SCOPES))
            .unwrap();
        let complete = job_query([3; 32]);
        assert!(matches!(
            agent_test_http(&admission, "jobs/status", &alice, complete.as_bytes()),
            Err(Failure::DaemonReply {
                code: Code::Unauthenticated,
                ..
            })
        ));
        let progress =
            agent_test_http(&admission, "jobs/status", &reopened, complete.as_bytes()).unwrap();
        let progress = OperationCodec::new("jobs/status")
            .unwrap()
            .encode_result(&progress)
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&progress).unwrap(),
            expected["complete"]
        );
        let page = |query: &[u8]| {
            let direct = admission
                .dispatch(caller(&reopened), "jobs/page", query, Attempt::Read)
                .unwrap();
            assert_eq!(
                agent_test_http(&admission, "jobs/page", &reopened, query).unwrap(),
                direct
            );
            direct
        };
        let first = page(complete.as_bytes());
        let cursor = first.get("next_cursor").and_then(Value::as_str).unwrap();
        let next = format!(r#"{{"job_id":"{}","cursor":"{cursor}"}}"#, hex([3; 32]));
        let second = page(next.as_bytes());
        assert_eq!(first.get("items").unwrap().as_array().unwrap().len(), 20);
        assert_eq!(second.get("items").unwrap().as_array().unwrap().len(), 1);
        assert_eq!(second.get("next_cursor"), Some(&Value::Null));
        for (ordinal, item) in [first, second]
            .iter()
            .flat_map(|page| page.get("items").unwrap().as_array().unwrap())
            .enumerate()
        {
            assert_eq!(
                item.get("id").and_then(Value::as_str),
                Some(hex([ordinal as u8; 32]).as_str())
            );
        }

        drop(admission);
        let (root, admission) = open_backend(state, node());
        let secret = admission
            .update(|auth, _| agent_test_handle(&root, auth, ALICE, SCOPES))
            .unwrap();
        let fresh = GrantId([22; 32]);
        admission.register_grant(fresh).unwrap();
        admission
            .update(|_, owner| backend_mut(owner).approval = fresh)
            .unwrap();
        let pending = admission
            .admit(caller(&secret), START, &wire, start_attempt(8))
            .unwrap();
        admission
            .update(|_, owner| {
                let node = &mut backend_mut(owner).node;
                let genesis = node.read(Select::Height(0)).unwrap().at().block_id;
                let alternate = node.stage_fixture_payment(genesis, [23; 32]).unwrap();
                let alternate = node.stage_fixture_payment(alternate, [23; 32]).unwrap();
                node.follow([]).unwrap();
                assert_eq!(node.read(Select::Head).unwrap().at().block_id, alternate);
            })
            .unwrap();
        assert_eq!(
            pending.execute(|_, _, _| panic!("replaced source reached the effect")),
            Err::<(), _>(Code::WrongBranch)
        );
        for operation in [STATUS, STOP] {
            assert!(matches!(
                agent_test_http(&admission, operation, &secret, complete.as_bytes()),
                Err(Failure::DaemonReply {
                    code: Code::WrongBranch,
                    ..
                })
            ));
        }
    }

    /// A start whose spawn failed and whose drain outlasts its grace period
    /// still names its job (spec 12 §6). The job reads `running` and
    /// keeps its slot until the host confirms the tree empty, then fails
    /// exactly once.
    #[cfg(unix)]
    #[test]
    fn agent_job_late_drain() {
        use std::os::unix::fs::DirBuilderExt;

        let scratch = Scratch::new();
        for dir in ["data", "config", "reader"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(scratch.0.join(dir))
                .unwrap();
        }
        let (source, table, genesis) = fixture();
        let node = Coordinator::fixture(
            &scratch.0.join("node"),
            &genesis.genesis,
            &table,
            source,
            vec![],
        )
        .unwrap();
        let (root, admission) = open_backend(&scratch.0, node);
        admission.register_grant(GrantId(GRANT)).unwrap();
        let alice = admission
            .update(|auth, _| agent_test_handle(&root, auth, ALICE, SCOPES))
            .unwrap();
        let host = Arc::new(Inert {
            partial_spawn: true,
            late_drain: true,
            ..Inert::default()
        });
        admission
            .update(|_, owner| backend_mut(owner).host = Arc::clone(&host))
            .unwrap();
        let caller = || Caller::Bearer {
            invoking: ALICE,
            secret: &alice,
        };
        let wire = agent_request(
            &OperationCodec::new(START).unwrap(),
            AgentInput::Inline(&input("fixture", 2, None, 40)),
            |_| unreachable!(),
        )
        .unwrap();
        let state = |id| {
            let reply = admission
                .dispatch(caller(), STATUS, job_query(id).as_bytes(), Attempt::Read)
                .unwrap();
            reply
                .get("state")
                .and_then(Value::as_str)
                .unwrap()
                .to_owned()
        };
        let poll = || {
            admission
                .update(|_, owner| {
                    let backend = backend_mut(owner);
                    let jobs = backend.jobs.get_mut().unwrap();
                    let live = backend
                        .live
                        .get_mut(&[1; 32])
                        .expect("the start has an owner");
                    live.poll(jobs, &backend.node, &[])
                })
                .unwrap()
        };

        let started = admission.dispatch(caller(), START, &wire, start_attempt(1));
        assert_eq!(job_id(&started.unwrap()), [1; 32]);
        assert_eq!(host.deferred.lock().unwrap().len(), 1);
        for _ in 0..2 {
            assert_eq!(poll(), Ok(None));
            assert_eq!(state([1; 32]), "running");
        }

        // The host confirms the tree empty and releases the hold.
        host.deferred.lock().unwrap().clear();
        let report = poll().unwrap().expect("the drained start is recorded");
        assert_eq!(
            (report.cause, report.cleanup_pending),
            (Cause::StartupFailed, true)
        );
        assert_eq!(state([1; 32]), "failed");
        assert_eq!(poll(), Ok(None));
        assert_eq!(state([1; 32]), "failed");
    }

    #[test]
    #[cfg(unix)]
    fn agent_job_expires_on_extension() {
        use std::os::unix::fs::DirBuilderExt;

        for prepared in [false, true] {
            let scratch = Scratch::new();
            for dir in ["data", "config", "reader"] {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(scratch.0.join(dir))
                    .unwrap();
            }
            let (source, table, genesis) = fixture();
            let node = Coordinator::fixture(
                &scratch.0.join("node"),
                &genesis.genesis,
                &table,
                source,
                vec![],
            )
            .unwrap();
            let at = node.read(Select::Head).unwrap().at();
            let (root, admission) = open_backend(&scratch.0, node);
            admission.register_grant(GrantId(GRANT)).unwrap();
            let alice = admission
                .update(|auth, _| agent_test_handle(&root, auth, ALICE, SCOPES))
                .unwrap();
            let caller = || Caller::Bearer {
                invoking: ALICE,
                secret: &alice,
            };
            let wire = agent_request(
                &OperationCodec::new(START).unwrap(),
                AgentInput::Inline(&input("fixture", 1, None, at.height + 1)),
                |_| unreachable!(),
            )
            .unwrap();
            let reply = admission.dispatch(caller(), START, &wire, start_attempt(1));
            let id = job_id(&reply.unwrap());
            admission
                .update(|_, owner| {
                    let backend = backend_mut(owner);
                    let jobs = backend.jobs.get_mut().unwrap();
                    let live = backend.live.get_mut(&id).unwrap();
                    if prepared {
                        jobs.interrupt_before_complete();
                        assert_eq!(live.poll(jobs, &backend.node, &[]), Err(Code::Unavailable));
                    }
                    let source = PinnedSource::from(&backend.node.read(Select::Head).unwrap());
                    backend
                        .node
                        .stage_fixture_payment(at.block_id, [21; 32])
                        .unwrap();
                    backend.node.follow([]).unwrap();
                    assert_eq!(
                        backend.node.read(Select::Head).unwrap().at().height,
                        at.height + 1
                    );
                    assert_eq!(source.reopen(&backend.node).unwrap().at(), at);

                    if prepared {
                        assert_eq!(
                            Jobs::with_test_disk(0, 0, || live.poll(jobs, &backend.node, &[])),
                            Err(Code::LimitExceeded)
                        );
                        assert!(!live.done());
                        assert_eq!(backend.host.live.load(Relaxed), 0);
                    }
                    assert!(live.poll(jobs, &backend.node, &[]).unwrap().is_some());
                    assert!(live.done());
                    assert_eq!(backend.host.live.load(Relaxed), 0);
                    assert_eq!(live.poll(jobs, &backend.node, &[]), Ok(None));
                })
                .unwrap();
            let status = admission
                .dispatch(caller(), STATUS, job_query(id).as_bytes(), Attempt::Read)
                .unwrap();
            assert_eq!(status.get("state").and_then(Value::as_str), Some("failed"));
            assert_eq!(status.get("error").and_then(Value::as_str), Some("expired"));
            assert_eq!(status.get("result"), Some(&Value::Null));
        }
    }

    #[test]
    fn pilot_agent_job_lifecycle() {
        #[cfg(unix)]
        if let Some(state) = std::env::var_os("NACRE_TEST_AGENT_JOB_REOPEN") {
            check_restart(Path::new(&state));
            return;
        }
        let scratch = Scratch::new();
        #[cfg(unix)]
        crate::local::cli::agent_test_depth();
        check_human_input(&scratch.0);
        let (source, table, genesis) = fixture();
        let node_path = scratch.0.join("node");
        let node =
            Coordinator::fixture(&node_path, &genesis.genesis, &table, source.clone(), vec![])
                .unwrap();
        check_supervisor(&node.read(Select::Head).unwrap());

        #[cfg(unix)]
        check_durable(&scratch.0, node);

        #[cfg(not(unix))]
        assert!(matches!(
            agent_request(
                &OperationCodec::new(START).unwrap(),
                AgentInput::File("agent.json"),
                |_| Err(Failure::DaemonUnavailable),
            ),
            Err(Failure::DaemonUnavailable)
        ));
    }
}
