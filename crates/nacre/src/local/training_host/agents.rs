use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Cursor, Read, Seek, SeekFrom},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use nacre_codec::{Hash, HashContext, Hasher};
use nacre_exam::CatalogSource;
use nacre_order::node::Coordinator;
use nacre_work::{
    ScriptAllowance, ScriptObject, ScriptObjectKind, ScriptOrigin, ScriptOutput, ScriptRecord,
};

use crate::{
    agent::{
        build::{self, Build, Inputs, JobStore, Scope},
        jobs::{
            self,
            journaled::{Live, PinnedSource},
            operation::{self, Intent as AgentIntent, Launch},
        },
        runner::{self, Allowance, Host, Profile, Resources, Supervisor},
    },
    failure::{Failure, RefusalReason},
};

use super::{
    super::{
        admit::{
            Admission, Authorized, Check, Hosting,
            budget::{MeteredEffect, Opening},
        },
        branch::read_code,
        codec::{OperationCodec, Value, write_value},
        daemon::{Node, object},
        head::Intent,
        jobs::{Collection, Jobs},
        owners::api_hasher,
        registry::Start,
        spend::Training,
        units::WorkHeight,
    },
    Code, Resource, fixture, name, open_sized, prospective_edit_limits, read_exact_chunks, storage,
    teacher,
};

const IMAGE: &[u8] = b"nacre built-in inert script v1";
const ENVIRONMENT: &[u8] = b"no executable or external inputs";
const RESULT: &[u8] = b"approved edit";
const LIMITS: runner::Limits = runner::Limits {
    resources: Resources([1, 1, IMAGE.len() as u64, RESULT.len() as u64, 0]),
    elapsed: Duration::from_secs(5),
};

/// How often the daemon samples each running fixture (spec 12 §6).
const WATCH: Duration = Duration::from_millis(100);

type Clock = fn() -> Instant;
type AgentJob = Live<Box<AgentHost>, Clock>;

/// One live agent job.
struct Running {
    job: AgentJob,
    /// A fixture's process group, which the daemon watches itself (spec 12 §6).
    /// An inert job settles at its first status read.
    watched: bool,
}

pub(in crate::local) struct Agents {
    capacity: Allowance,
    /// One host account per reviewed fixture profile (spec 13 §7).
    fixtures: BTreeMap<Hash, Allowance>,
    storage: Option<fixture::Storage>,
    /// Whether a run that a previous node recorded may still have a group.
    /// No fixture starts until each is accounted for (spec 12 §6).
    unrecovered: AtomicBool,
    live: BTreeMap<Hash, Running>,
    teacher_usage: Option<(Hash, u128)>,
}

impl Agents {
    pub(super) fn new() -> Self {
        Self {
            capacity: Allowance::new(LIMITS),
            fixtures: BTreeMap::new(),
            storage: None,
            unrecovered: AtomicBool::new(false),
            live: BTreeMap::new(),
            teacher_usage: None,
        }
    }

    /// Run reviewed fixtures below `storage` after ending any group a
    /// previous node left behind (spec 12 §6). Fixture starts stay off while a
    /// recorded group is unaccounted for (spec 12 §6).
    pub(super) fn set_storage(&mut self, storage: fixture::Storage) {
        self.unrecovered = AtomicBool::new(!storage.recover());
        self.storage = Some(storage);
    }

    /// Whether every group that a previous node recorded is accounted for.
    /// Tries the remaining ones again without waiting.
    fn recovered(&self) -> bool {
        if self.unrecovered.load(Ordering::Acquire)
            && self.storage.as_ref().is_some_and(fixture::Storage::retry)
        {
            self.unrecovered.store(false, Ordering::Release);
        }
        !self.unrecovered.load(Ordering::Acquire)
    }

    /// Drive live job `id` and forget it once its result is recorded.
    fn poll<S: CatalogSource, D: Clone>(
        &mut self,
        jobs: &mut Jobs,
        node: &Coordinator<S, D>,
        id: Hash,
    ) -> Result<(), Code> {
        let Some(running) = self.live.get_mut(&id) else {
            return Ok(());
        };
        let polled = running.job.poll(jobs, node, &[]);
        if running.job.done() {
            self.live.remove(&id);
        }
        polled.map(drop)
    }

    /// Stop live job `id` of `principal` as `work/agent-stop` does: publish
    /// the cancellation, drain the group and forget the run (spec 13 §7). `None`
    /// when this node runs no such job.
    pub(in crate::local) fn cancel<S: CatalogSource, D: Clone>(
        &mut self,
        jobs: &mut Jobs,
        node: &Coordinator<S, D>,
        principal: &str,
        id: Hash,
    ) -> Option<Result<bool, Code>> {
        let running = self
            .live
            .get_mut(&id)
            .filter(|running| running.job.principal() == principal)?;
        let accepted = running.job.stop(jobs, node, principal, id);
        if running.job.done() {
            self.live.remove(&id);
        }
        Some(accepted)
    }
}

/// Sample every fixture run, record what settled, drain its group and free
/// its slot, and retry the recovery of groups a previous node left (spec 12 §6).
fn monitor(node: &mut Node) {
    let agents = &mut node.13.agents;
    agents.recovered();
    if let Some(storage) = &agents.storage {
        storage.retry_cleanup();
    }
    let watched: Vec<Hash> = agents
        .live
        .iter()
        .filter(|(_, running)| running.watched)
        .map(|(id, _)| *id)
        .collect();
    for id in watched {
        // Retry any failure to record a settled result on the next pass.
        let _ = agents.poll(&mut node.7, &node.0, id);
    }
}

/// The daemon's watcher of fixture runs, independent of any reader (spec 12 §6).
pub(in crate::local) fn start_worker(
    admission: &Arc<Admission<Node>>,
) -> Result<tokio::task::JoinHandle<()>, Code> {
    let mut stop = admission.update(|_, node| node.6.subscribe())?;
    let admission = Arc::clone(admission);
    Ok(tokio::spawn(async move {
        let mut watch = tokio::time::interval(WATCH);
        watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|requested| *requested) => break,
                _ = watch.tick() => {}
            }
            let admission = Arc::clone(&admission);
            let watched =
                tokio::task::spawn_blocking(move || admission.update(|_, node| monitor(node)));
            if watched.await.is_err() {
                break;
            }
        }
    }))
}

/// Whether `admitted` is the built-in profile, for an agent start or a build.
fn is_inert(admitted: &Profile) -> bool {
    let data = (admitted.data != [0; 32]).then_some(admitted.data);
    *admitted == profile(data)
}

fn profile(data: Option<Hash>) -> Profile {
    let digest = *blake3::hash(IMAGE).as_bytes();
    let data = data.unwrap_or_default();
    Profile {
        id: *blake3::hash(&[digest, data].concat()).as_bytes(),
        image: runner::Image {
            bytes: IMAGE.len() as u64,
            digest,
        },
        data,
        allowed_signals: 0,
        drain: Duration::from_secs(1),
    }
}

pub(in crate::local) fn profiles(call: Start<'_>) -> Result<Value, Code> {
    use super::super::{
        page::Page,
        title::{number, text},
    };
    let (node, intent, input) = call.into_parts::<Node>()?;
    let read = intent.read()?;
    let net =
        nacre_crypto::Net::new(read.at.network, read.at.fork).map_err(|_| Code::Unverified)?;
    let value = |label: &str, profile: Profile, limits: runner::Limits, jobs: u64| {
        let [processes, cpu_slots, rss, output, scratch] = limits.resources.0;
        object([
            ("label", text(label)),
            ("elapsed_ms", number(limits.elapsed.as_millis())),
            ("drain_ms", number(profile.drain.as_millis())),
            ("jobs", Value::Integer(jobs as i64)),
            ("processes", number(processes)),
            ("cpu_slots", number(cpu_slots)),
            ("rss", number(rss)),
            ("output", number(output)),
            ("scratch", number(scratch)),
            ("signals", Value::Integer(profile.allowed_signals.into())),
        ])
    };
    let mut rows = Vec::new();
    match node.13.grant(&read.principal, net) {
        Ok(grant) if grant.teacher_build.is_none() => {
            rows.push(value("inert", profile(None), LIMITS, 1));
            if cfg!(target_os = "macos")
                && node.13.agents.storage.is_some()
                && let Some(root) = &node.13.root
            {
                let mut reviewed = fixture::reviewed(root, &read.principal)?;
                reviewed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                rows.extend(reviewed.into_iter().map(|(label, approved)| {
                    value(&label, approved.profile, approved.limits, approved.jobs)
                }));
            }
        }
        Ok(_) | Err(Code::HumanActionRequired) => {}
        Err(code) => return Err(code),
    }
    let mut revision = blake3::Hasher::new();
    for row in &rows {
        write_value(&mut revision, row, 0).map_err(|_| Code::Internal)?;
    }
    node.1
        .page_slice(
            &read.principal,
            &OperationCodec::new("work/agent-profiles")?,
            &input,
            (read.branch, read.at),
            (&rows, revision.finalize()),
            |row| Ok(row.clone()),
        )
        .map(Page::into_value)
}

pub(in crate::local) fn authorize(
    node: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, Training>, Code> {
    operation::authorize_launch(
        check,
        WorkHeight::new(node.checked_head()?.height),
        |who, net, label| {
            if teacher::requested(check.input) {
                if check.operation != build::OPERATION {
                    return Err(Code::PermissionDenied);
                }
                return teacher::admit(node, who, net, label, check.input)
                    .map_err(|code| super::teacher::Verification::BuildAdmission.context(code));
            }
            if label != "inert" && check.operation != jobs::START {
                return Err(Code::PermissionDenied);
            }
            let grant = node.13.grant(who.principal, net)?;
            if grant.teacher_build.is_some() {
                return Err(Code::PermissionDenied);
            }
            let (profile, resources) = if label != "inert" {
                // Only a reviewed fixture listed for this principal (spec 13 §7),
                // once each group a previous node left is drained (spec 12 §6).
                let approved = fixture::approve(node.13.root()?, who.principal, label)?;
                if !node.13.agents.recovered() {
                    return Err(Code::Unavailable);
                }
                (approved.profile, approved.limits)
            } else if check.operation == build::OPERATION {
                let payload = grant.build_payload.ok_or(Code::HumanActionRequired)?;
                (profile(Some(payload)), LIMITS)
            } else {
                (profile(None), LIMITS)
            };
            Ok(operation::Approval {
                account: super::super::jobs::principal_key(who.principal),
                limits: grant.limits(false),
                profile,
                resources,
            })
        },
        |source| PinnedSource::resolve(&node.0, source),
        |source| source.reopen(&node.0).map(|_| ()),
    )
    .map(|allowed| allowed.map_intent(Intent::Agent))
}

pub(in crate::local) fn meter(
    node: &Node,
    launch: &Launch,
    hosting: Hosting,
) -> Result<Option<MeteredEffect>, Code> {
    if hosting != Hosting::Standalone {
        return Err(Code::PermissionDenied);
    }
    let grant = node.13.grant(&launch.principal, launch.job.net)?;
    let mut upper = super::Cost::default();
    if teacher::is_teacher(launch.profile) {
        teacher::preflight(node, launch)
            .map_err(|code| super::teacher::Verification::BuildPreflight.context(code))?;
        upper.set(
            Resource::DeviceMillis,
            launch.request.limits.elapsed.as_millis(),
        );
    } else if launch.profile.data != [0; 32] {
        if grant.build_payload != Some(launch.profile.data) || !is_inert(&launch.profile) {
            return Err(Code::PermissionDenied);
        }
        let pin = launch.source.reopen(&node.0)?;
        let limits = prospective_edit_limits(&pin)?;
        let (file, bytes) = open_inert_payload(node, launch, &limits)?;
        let reference =
            super::super::objects::Reference::declared("EditPayload", bytes, launch.profile.data)?;
        node.7
            .preflight_edit_build(launch, &pin, reference, None, (None, 0))?;
        check_inert_payload(launch.profile.data, &file, bytes, grant.device_millis)?;
        upper.set(Resource::DeviceMillis, LIMITS.elapsed.as_millis());
    } else if !is_inert(&launch.profile) {
        // A fixture run holds its whole elapsed allowance (spec 08 §11.2).
        upper.set(
            super::Resource::DeviceMillis,
            launch.request.limits.elapsed.as_millis(),
        );
    }
    Ok(Some(MeteredEffect {
        job: launch.job,
        domain: launch.source.at(),
        intent: launch.profile.id,
        live: grant.ceiling(false),
        upper,
        opening: Opening::None,
    }))
}

pub(in crate::local) fn dispatch_usage(node: &Node, launch: &Launch) -> Option<super::Cost> {
    let (_, elapsed) = node
        .13
        .agents
        .teacher_usage
        .filter(|(id, _)| *id == launch.job.id)?;
    let mut cost = super::Cost::default();
    cost.set(Resource::DeviceMillis, elapsed);
    Some(cost)
}

pub(in crate::local) fn execute(call: Start<'_>, operation: &str) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let Intent::Agent(intent) = intent else {
        return Err(Code::Internal);
    };
    match (operation, intent) {
        (build::OPERATION, AgentIntent::Start(launch)) => {
            if teacher::is_teacher(launch.profile) {
                let started = Instant::now();
                let result = teacher::execute(node, launch, started)
                    .map_err(|code| super::teacher::Verification::BuildImport.context(code));
                let measured = started.elapsed().as_nanos().div_ceil(1_000_000);
                let charged = measured.min(launch.request.limits.elapsed.as_millis());
                node.13.agents.teacher_usage = Some((launch.job.id, charged));
                result?;
            } else {
                build_edit(node, launch)?;
            }
            job_id(launch.job.id)
        }
        (jobs::START, AgentIntent::Start(launch)) => {
            let collection = Collection::new(&OperationCodec::new(jobs::START)?, &input)?;
            let allowance = Allowance::new(launch.request.limits);
            let agents = &mut node.13.agents;
            let watched = !is_inert(&launch.profile);
            let (host, capacity) = if !watched {
                (AgentHost::Inert(Inert(launch.profile)), &agents.capacity)
            } else {
                // Recheck the reviewed list at the effect.
                let root = node.13.root.as_ref().ok_or(Code::HumanActionRequired)?;
                let approved = fixture::recheck(root, &launch.principal, launch.profile.id)?;
                let id = approved.profile.id;
                agents
                    .fixtures
                    .entry(id)
                    .or_insert_with(|| Allowance::new(approved.capacity()));
                let host = fixture::Host::new(approved, agents.storage.clone());
                (AgentHost::Fixture(host), &agents.fixtures[&id])
            };
            let supervisor = Supervisor {
                host: Some(Box::new(host)),
                capacity,
                now: Instant::now as Clock,
            };
            if let Some(job) =
                launch.run(&node.0, &mut node.7, collection, supervisor, &allowance)?
            {
                let running = Running { job, watched };
                node.13.agents.live.insert(launch.job.id, running);
            }
            job_id(launch.job.id)
        }
        (jobs::STATUS, AgentIntent::Status(job)) => {
            check_target(node, job)?;
            node.13.agents.poll(&mut node.7, &node.0, job.id)?;
            node.7
                .status_bound(&job.principal, job.net, &node.0, job.id, |code| code)
        }
        (jobs::STOP, AgentIntent::Stop(job)) => {
            check_target(node, job)?;
            let agents = &mut node.13.agents;
            let accepted = match agents.cancel(&mut node.7, &node.0, &job.principal, job.id) {
                Some(accepted) => accepted?,
                None => node.7.cancel(&job.principal, job.id)?,
            };
            Ok(object([("accepted", Value::Bool(accepted))]))
        }
        _ => Err(Code::Internal),
    }
}

fn job_id(id: Hash) -> Result<Value, Code> {
    Ok(object([(
        "job_id",
        Value::String(blake3::Hash::from_bytes(id).to_hex().to_string()),
    )]))
}

pub(in crate::local) fn check_target(node: &Node, job: &operation::Job) -> Result<(), Code> {
    node.7.check_agent(&job.principal, job.net, &node.0, job.id)
}

fn supervisor(agents: &Agents, profile: Profile) -> Supervisor<'_, Box<AgentHost>, Clock> {
    Supervisor {
        host: Some(Box::new(AgentHost::Inert(Inert(profile)))),
        capacity: &agents.capacity,
        now: Instant::now as Clock,
    }
}

fn build_edit(node: &mut Node, launch: &Launch) -> Result<(), Code> {
    let pin = launch.source.reopen(&node.0)?;
    let scope = Scope::new(launch.job, launch.request.scope.principal, &pin)?;
    let grant = Allowance::new(LIMITS);
    let mut journal_error = None;
    let start = supervisor(&node.13.agents, launch.profile).start(
        &pin,
        runner::Authorized {
            scope: launch.request.scope,
            domain: launch.job.net,
            profile: launch.profile,
            checked_height: pin.snapshot().head.height,
            expires_at: launch.caps.expiry.ok_or(Code::Internal)?,
            allowance: &grant,
        },
        launch.request,
        || {
            node.7
                .start(
                    (launch.job, build::OPERATION),
                    &launch.principal,
                    &pin,
                    launch.caps,
                    1,
                )
                .map_err(|error| {
                    journal_error = Some(error);
                    runner::Refusal::Slots
                })
        },
    );
    let report = match start {
        Ok(runner::StartResult::Running(mut live)) => live
            .poll(runner::Control::Continue)
            .ok_or(Code::Unavailable),
        Ok(runner::StartResult::Finished(report, _)) => Ok(report),
        Err(error) => Err(journal_error.unwrap_or_else(|| jobs::journaled::refusal(error))),
    }?;
    if let Err(code) = publish_build(node, launch, scope, report) {
        node.7.fail(&launch.principal, launch.job.id, code)?;
        return Err(code);
    }
    Ok(())
}

fn publish_build(
    node: &mut Node,
    launch: &Launch,
    scope: Scope,
    report: runner::Report,
) -> Result<(), Code> {
    let pin = launch.source.reopen(&node.0)?;
    let grant = node.13.grant(&launch.principal, launch.job.net)?;
    if grant.build_payload != Some(launch.profile.data) {
        return Err(Code::PermissionDenied);
    }
    let limits = prospective_edit_limits(&pin)?;
    let (mut file, bytes) = open_inert_payload(node, launch, &limits)?;
    check_inert_payload(launch.profile.data, &file, bytes, grant.device_millis)?;
    file.rewind().map_err(storage)?;
    let payload =
        nacre_edit::EditPayload::read_sized(&file, bytes, &limits).map_err(super::edit_code)?;
    // A model-assisted edit records its model as the origin (spec 04
    // Recipe), and work/build takes only an unassisted script recipe.
    if !matches!(
        payload.recipe.contributor,
        nacre_edit::Origin::Script { .. }
    ) {
        return Err(Failure::Refused(RefusalReason::AssistedBuildRecipe).request_code());
    }
    if !payload.recipe.data.is_empty()
        || !payload.recipe.probes.is_empty()
        || payload.recipe.method.starts_with("log/")
    {
        return Err(Code::PermissionDenied);
    }

    let version = node.0.model_at(&pin).map_err(|error| read_code(&error))?;
    let recipe = payload.recipe;
    drop(payload.operations);
    let record = ScriptRecord {
        release: pin.release(),
        revision: pin.snapshot().revision,
        origin: ScriptOrigin::Reviewed,
        program: object_ref("ScriptProgram", IMAGE),
        environment: object_ref("ScriptEnvironment", ENVIRONMENT),
        recipe,
        data: vec![],
        probes: vec![],
        order: vec![],
    };
    let output = ScriptOutput {
        result: object_ref("ScriptResult", RESULT),
        payload: ScriptObject {
            id: launch.profile.data,
            bytes,
            origin: ScriptOrigin::Reviewed,
        },
    };
    let mut inputs = InertInputs {
        scope,
        payload: file,
        record: &record,
        output,
    };
    let bytes = [
        output.payload,
        record.program,
        record.environment,
        output.result,
    ]
    .into_iter()
    .map(|object| u128::from(object.bytes))
    .sum::<u128>();
    let mut allowance = ScriptAllowance {
        log_bytes: 0,
        storage_bytes: 0,
        reread_bytes: bytes + 4,
        hash_bytes: bytes,
        opens: 4,
    };
    Build::new(
        scope,
        &pin,
        build::Approval::Script {
            version: &version,
            program: &record,
            intended: output,
        },
    )?
    .complete(
        scope,
        build::Completion::Script {
            scope,
            report,
            record: &record,
            output,
        },
        build::Allowance::Script(&mut allowance),
        &mut JobStore {
            jobs: &mut node.7,
            node: &node.0,
            principal: &launch.principal,
            inputs: &mut inputs,
        },
    )
    .map_err(|error| match error {
        build::Error::Job(code) => code,
        build::Error::Import(nacre_work::Error::Limit(_)) => Code::LimitExceeded,
        build::Error::Import(_) => Code::Unverified,
    })
}

fn open_inert_payload(
    node: &Node,
    launch: &Launch,
    limits: &nacre_edit::Limits,
) -> Result<(File, u64), Code> {
    let root = node.13.root()?;
    open_sized(
        root,
        &name("build", launch.profile.data, "nbe"),
        limits.payload_bytes,
        None,
    )
}

fn check_inert_payload(id: Hash, file: &File, bytes: u64, device_millis: u64) -> Result<(), Code> {
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(device_millis))
        .ok_or(Code::LimitExceeded)?;
    let mut hash = Hasher::new(HashContext::EditPayload);
    read_exact_chunks(file, bytes, deadline, |chunk| hash.update(chunk))?;
    if hash.finalize() != id {
        return Err(Code::StaleReference);
    }
    Ok(())
}

fn object_ref(kind: &str, body: &[u8]) -> ScriptObject {
    let mut hash = api_hasher(kind);
    hash.update(body);
    ScriptObject {
        id: hash.finalize(),
        bytes: body.len() as u64,
        origin: ScriptOrigin::Reviewed,
    }
}

struct InertInputs<'a> {
    scope: Scope,
    payload: File,
    record: &'a ScriptRecord,
    output: ScriptOutput,
}

enum InertReader {
    Inline(Cursor<&'static [u8]>),
    Payload(File),
}

impl Read for InertReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Inline(reader) => reader.read(buf),
            Self::Payload(reader) => reader.read(buf),
        }
    }
}

impl Seek for InertReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::Inline(reader) => reader.seek(pos),
            Self::Payload(reader) => reader.seek(pos),
        }
    }
}

impl Inputs for InertInputs<'_> {
    type Reader = InertReader;

    fn check(&self, scope: Scope) -> Result<(), Code> {
        (scope == self.scope)
            .then_some(())
            .ok_or(Code::StaleReference)
    }

    fn open(
        &mut self,
        scope: Scope,
        kind: build::Object,
        id: Hash,
    ) -> nacre_work::Result<Option<Self::Reader>> {
        self.check(scope)
            .map_err(|_| nacre_work::Error::Invalid("inert scope"))?;
        let (reference, bytes) = match kind {
            build::Object::Script(ScriptObjectKind::Program) => (self.record.program, IMAGE),
            build::Object::Script(ScriptObjectKind::Environment) => {
                (self.record.environment, ENVIRONMENT)
            }
            build::Object::Script(ScriptObjectKind::Result) => (self.output.result, RESULT),
            build::Object::Script(ScriptObjectKind::Payload) if self.output.payload.id == id => {
                let mut file = self.payload.try_clone()?;
                file.rewind()?;
                return Ok(Some(InertReader::Payload(file)));
            }
            _ => return Ok(None),
        };
        Ok((reference.id == id).then(|| InertReader::Inline(Cursor::new(bytes))))
    }
}

// This profile supplies fixed bytes and never opens an executable or spawns a child.
struct Inert(Profile);
struct InertImage;
struct InertTree;

impl runner::Prepared for InertImage {
    fn image(&mut self) -> impl Read {
        IMAGE
    }
    fn unexpected_handles(&self) -> bool {
        false
    }
}

impl runner::Tree for InertTree {
    fn sample(&mut self) -> Result<runner::Sample, ()> {
        Ok(runner::Sample {
            reached: Resources::default(),
            exit_success: Some(true),
        })
    }

    fn terminate_and_drain(&mut self, _: Instant) -> Result<Resources, ()> {
        Ok(Resources::default())
    }
}

impl Host<()> for Inert {
    type Prepared = InertImage;
    type Tree = InertTree;

    fn profile(&self, id: Hash) -> Result<Profile, runner::Refusal> {
        (self.0.id == id)
            .then_some(self.0)
            .ok_or(runner::Refusal::Profile)
    }

    fn prepare(
        &self,
        _: &runner::Request,
        _: &Profile,
        _: runner::Deadline,
    ) -> Result<InertImage, runner::Refusal> {
        Ok(InertImage)
    }

    fn start(
        &self,
        _: InertImage,
        _: runner::Deadline,
    ) -> Result<InertTree, runner::StartFailure<InertTree>> {
        Ok(InertTree)
    }

    fn defer_cleanup(&self, _: InertTree, _: runner::Hold<()>) {}
}

/// The built-in inert profile or one reviewed fixture.
enum AgentHost {
    Inert(Inert),
    Fixture(fixture::Host),
}

enum AgentImage {
    Inert(InertImage),
    Fixture(fixture::Prepared),
}

enum AgentTree {
    Inert(InertTree),
    Fixture(fixture::Tree),
}

impl runner::Prepared for AgentImage {
    fn image(&mut self) -> impl Read {
        let image: Box<dyn Read + '_> = match self {
            Self::Inert(image) => Box::new(image.image()),
            Self::Fixture(image) => Box::new(image.image()),
        };
        image
    }

    fn unexpected_handles(&self) -> bool {
        match self {
            Self::Inert(image) => image.unexpected_handles(),
            Self::Fixture(image) => image.unexpected_handles(),
        }
    }
}

impl runner::Tree for AgentTree {
    fn sample(&mut self) -> Result<runner::Sample, ()> {
        match self {
            Self::Inert(tree) => tree.sample(),
            Self::Fixture(tree) => tree.sample(),
        }
    }

    fn terminate_and_drain(&mut self, deadline: Instant) -> Result<Resources, ()> {
        match self {
            Self::Inert(tree) => tree.terminate_and_drain(deadline),
            Self::Fixture(tree) => tree.terminate_and_drain(deadline),
        }
    }
}

fn started<T>(
    failure: runner::StartFailure<T>,
    tree: fn(T) -> AgentTree,
) -> runner::StartFailure<AgentTree> {
    match failure {
        runner::StartFailure::Refused(cause) => runner::StartFailure::Refused(cause),
        runner::StartFailure::Started(started) => runner::StartFailure::Started(tree(started)),
    }
}

impl Host<()> for AgentHost {
    type Prepared = AgentImage;
    type Tree = AgentTree;

    fn profile(&self, id: Hash) -> Result<Profile, runner::Refusal> {
        match self {
            Self::Inert(host) => host.profile(id),
            Self::Fixture(host) => host.profile(id),
        }
    }

    fn prepare(
        &self,
        request: &runner::Request,
        profile: &Profile,
        deadline: runner::Deadline,
    ) -> Result<AgentImage, runner::Refusal> {
        match self {
            Self::Inert(host) => host
                .prepare(request, profile, deadline)
                .map(AgentImage::Inert),
            Self::Fixture(host) => host
                .prepare(request.scope.job, deadline)
                .map(AgentImage::Fixture),
        }
    }

    fn start(
        &self,
        prepared: AgentImage,
        deadline: runner::Deadline,
    ) -> Result<AgentTree, runner::StartFailure<AgentTree>> {
        match (self, prepared) {
            (Self::Inert(host), AgentImage::Inert(image)) => host
                .start(image, deadline)
                .map(AgentTree::Inert)
                .map_err(|failure| started(failure, AgentTree::Inert)),
            (Self::Fixture(host), AgentImage::Fixture(image)) => host
                .start(image, deadline)
                .map(AgentTree::Fixture)
                .map_err(|failure| started(failure, AgentTree::Fixture)),
            _ => Err(runner::StartFailure::Refused(runner::Refusal::Host)),
        }
    }

    fn defer_cleanup(&self, tree: AgentTree, hold: runner::Hold<()>) {
        match (self, tree) {
            (Self::Fixture(host), AgentTree::Fixture(tree)) => host.defer_cleanup(tree, hold),
            // The inert tree has no process, so its hold ends here.
            (_, tree) => drop((tree, hold)),
        }
    }
}
