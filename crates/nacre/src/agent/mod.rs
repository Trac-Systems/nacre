//! Trusted, local development entry points. Consensus does not consume this
//! model list, scheduler state or publication inventories.
//!
//! The built-in model client sends work only to the models the person lists
//! in `models.json`. Without that file it is off, and the person's own agent
//! drives the node through MCP or the CLI.

mod client;
mod evidence;
mod models;
pub(in crate::local) use models::{MAX_ID_BYTES, MAX_MODELS, Models, steering, steering_choice};
mod policy;
mod provenance;
#[cfg(all(test, unix))]
pub(in crate::local) use provenance::exam_candidates;
mod scheduler;
mod storage;
#[cfg(windows)]
mod windows;

use std::{
    cell::Cell,
    collections::BTreeSet,
    ffi::OsString,
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write},
    path::Path,
    process::ExitCode,
    time::SystemTime,
};

#[cfg(unix)]
use std::{collections::BTreeMap, os::unix::fs::MetadataExt, path::PathBuf};

use nacre_codec::{Encode, Hash, HashContext, Hasher, VarU64};
use nacre_edit::{DataRef, Limits, Origin, Probe, Recipe};
use nacre_work::RunEvidence;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};

#[cfg(windows)]
use windows::{FileIdentity, fixture_tree};

use self::{
    client::{Credential, Route},
    models::Model,
    policy::{Job, Role},
    provenance::{
        Candidate, Destination, HistoryCheckpoint, HistoryRoot, Inventory, LegacyInventory,
        read_paged,
    },
    scheduler::{MAX_SHARD_REQUESTS, Scheduler, seconds},
};
use super::launcher::{Launcher, RootKind};

use super::{manifest::schema::JSON_BYTES, private, roots::Root};
use crate::failure::{Failure, Output};

const MAX_BYTES: u64 = JSON_BYTES as u64;
const MAX_IDENTIFIER_BYTES: usize = 256;
const INVENTORY: &str = "agent-inventory-v1.json";
const HISTORY_CHECKPOINT: &str = "agent-history-checkpoint-v1.json";
const FIXTURES: &str = "agent-fixtures";
const STOP: &str = "agent-stop";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Error {
    Policy,
    Credential,
    Capacity,
    /// No verified outcome: a timeout, a lost connection, a server error or
    /// an overload reply that may have been processed. The identical request
    /// may be asked again at its step, under the same idempotency key.
    Transport,
    /// A complete reply without a finished answer: a finish reason other
    /// than "stop" or no text. Nothing was recorded at its step, so the
    /// identical request may be asked again there, at most three times.
    Unfinished,
    /// A complete reply the node refuses as final: a client error or
    /// redirect status, a reply that is no text chat completion it reads,
    /// or another model's.
    Rejected,
    Provenance,
    Contamination,
    Novelty,
    Storage,
    OutputTooLarge,
    #[cfg(windows)]
    Unavailable,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        #[cfg(windows)]
        match error.kind() {
            io::ErrorKind::Unsupported => return Self::Unavailable,
            io::ErrorKind::WouldBlock
            | io::ErrorKind::ResourceBusy
            | io::ErrorKind::OutOfMemory => return Self::Capacity,
            _ => {}
        }
        let _ = error;
        Self::Storage
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        #[cfg(windows)]
        {
            use super::manifest::schema::Code;

            match error {
                Error::Unavailable => Self::Interface(Code::Unavailable),
                Error::Capacity => Self::Interface(Code::LimitExceeded),
                Error::Credential => Self::Interface(Code::PermissionDenied),
                Error::OutputTooLarge => Self::OutputTooLarge,
                _ => Self::Interface(Code::Unverified),
            }
        }
        #[cfg(unix)]
        Failure::Agent(match error {
            Error::Policy => {
                "The job names no model with the needed role in models.json, or breaks a job rule."
            }
            Error::Credential => "The key file named in models.json is unavailable or not private.",
            Error::Capacity => "Development capacity is unavailable.",
            Error::Transport => {
                "The development request has no verified outcome (a timeout, a lost connection or a \
                 server error); the same request may be asked again at this step."
            }
            Error::Unfinished => {
                "The model's reply ended without a finished answer (a finish reason other than stop, \
                 or no text); the same request may be asked again at this step, at most three times."
            }
            Error::Rejected => {
                "The endpoint refused the request (a client error or redirect status), or its reply was \
                 not a text chat completion of the requested model; the run cannot continue at this \
                 step."
            }
            Error::Provenance => "The development origin or review evidence could not be verified.",
            Error::Contamination => "The material overlaps excluded or held-out material.",
            Error::Novelty => "The material failed the novelty or family check.",
            Error::Storage => "Required development state is unavailable.",
            Error::OutputTooLarge => return Self::OutputTooLarge,
        })
    }
}

type Result<T> = std::result::Result<T, Error>;

/// What every `nacre agent OPERATION --data PATH` reads: the approved data
/// root, the scheduler configuration, every approved root and the input.
struct Context<'a> {
    data: &'a Root,
    config: &'a Root,
    approved: Vec<&'a Root>,
    input: Vec<u8>,
}

fn with_context<T>(
    args: &[OsString],
    operate: impl FnOnce(&Context<'_>) -> std::result::Result<T, Failure>,
) -> std::result::Result<T, Failure> {
    let [_, flag, path] = args else {
        return Err(Failure::Usage(
            "Expected an agent operation and --data PATH.",
        ));
    };
    if flag != "--data" {
        return Err(Failure::Usage("Expected --data PATH."));
    }
    #[cfg(unix)]
    let launcher = Launcher::for_data(Path::new(path))?;
    #[cfg(unix)]
    let (data, config) = (launcher.root(RootKind::Data)?, launcher.config());
    #[cfg(windows)]
    let (roots, config) = windows::approved_data(Path::new(path))?;
    #[cfg(windows)]
    let (data, config) = (roots[0].as_ref().ok_or(Failure::DataRootDenied)?, &config);
    let input = read_bounded(io::stdin().lock())?;
    #[cfg(unix)]
    let approved: Vec<_> = [
        RootKind::Data,
        RootKind::Import,
        RootKind::Export,
        RootKind::Backup,
    ]
    .into_iter()
    .filter_map(|kind| launcher.root(kind).ok())
    .collect();
    #[cfg(windows)]
    let approved: Vec<_> = roots.iter().flatten().collect();
    operate(&Context {
        data,
        config,
        approved,
        input,
    })
}

/// `nacre agent contributor|teacher --data PATH`: the job's request, whose
/// reply is written to standard output, whole in the `--json` envelope or as
/// it is, before its step is recorded. `None` for every other command.
pub(crate) fn reply(args: &[OsString], json: bool) -> Option<ExitCode> {
    let [command, operation, ..] = args else {
        return None;
    };
    let role = match operation.to_str() {
        Some("contributor") if command == "agent" => Role::Contributor,
        Some("teacher") if command == "agent" => Role::Teacher,
        _ => return None,
    };
    let mut json_failure = json;
    let result = with_context(&args[1..], |context| {
        let models = Models::read(context.config)?.ok_or_else(models::off)?;
        let mut reply = Reply::new(io::stdout().lock(), json);
        let result = dispatch(
            context.data,
            Scheduler(context.config),
            &context.approved,
            &models,
            role,
            &context.input,
            &mut reply,
        );
        json_failure = reply.json_failure();
        result
    });
    Some(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => failure.report(json_failure),
    })
}

pub(crate) fn run(args: &[OsString]) -> std::result::Result<String, Failure> {
    with_context(args, |context| {
        let (data, config, input) = (context.data, context.config, &context.input[..]);
        let scheduler = Scheduler(config);
        let models = || Models::read(config);
        let output = match args[0].to_str() {
            Some("models") => {
                let models = models()?;
                let steering = super::contributor::steering_in_force(data, models.as_ref())?;
                Ok(selection(models.as_ref(), &steering))
            }
            Some("recipe") => commit_recipe(data, scheduler, models()?.as_ref(), input),
            Some(operation @ ("check-post" | "check-pool")) => {
                let destination = if operation == "check-post" {
                    Destination::Post
                } else {
                    Destination::Pool
                };
                let candidates: Vec<Candidate> = decode(input)?;
                let root = crate::status::open_tokenizer_dir(data)?;
                let tokenizer = nacre_text::Tokenizer::load_files(|file| root.open_read(file))
                    .map_err(|_| Error::Provenance)?;
                let models = models()?;
                check_publication(
                    data,
                    scheduler,
                    models.as_ref(),
                    &candidates,
                    destination,
                    |text| tokenizer.encode(text).map_err(|_| Error::Provenance),
                )
            }
            Some("pack-history") => provenance::pack_history(scheduler.0, decode(input)?),
            Some("fingerprint") => {
                let candidate: Candidate = decode(input)?;
                Ok(format!("{}\n", hex(&provenance::fingerprint(&candidate)?)))
            }
            Some("confirm-cancel") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Confirmation {
                    run: String,
                    idempotency_key: String,
                }
                let confirmation: Confirmation = decode(input)?;
                scheduler.settle(|state| {
                    state.confirm_cancel(&confirmation.run, &confirmation.idempotency_key)
                })?;
                Ok("Confirmed cancellation recorded.\n".into())
            }
            _ => return Err(Failure::Usage("Unknown agent operation.")),
        }?;
        Ok(output)
    })
}

/// How `nacre agent OPERATION` prints its result. A model's reply, which
/// `reply` writes, and the model selection are documents a program reads back
/// whole: a reply comes after its request reached the model, so the generic
/// text bound would refuse a completed, paid request. Their bound is the
/// whole JSON envelope (`JSON_BYTES`, escapes and newline included). A JSON
/// reply takes at most twice its bytes there, so every reply of up to half
/// of it, less the framing, prints.
pub(crate) fn output(args: &[OsString]) -> Output {
    match args.first().and_then(|operation| operation.to_str()) {
        Some("contributor" | "teacher" | "models") => Output::Document,
        _ => Output::Text,
    }
}

/// The checked model list and the steering choice in force, for a program
/// that sends its model requests through `nacre agent`: the IDs with their
/// roles and limits, never the endpoint, the key file or a header. `planners`
/// are the models that plan unattended attempts under the choice, in order,
/// and `teachers` the ones with the teacher role.
fn selection(models: Option<&Models>, steering: &str) -> String {
    let listed = models.map_or(&[][..], Models::models);
    let planners: Vec<&str> = match (steering, models) {
        ("off", _) | (_, None) => Vec::new(),
        ("auto", Some(models)) => models.planners().map(Model::id).collect(),
        (id, Some(_)) => vec![id],
    };
    let mut output = serde_json::json!({
        "configured": models.is_some(),
        "models": listed
            .iter()
            .map(|model| {
                serde_json::json!({
                    "id": model.id(),
                    "roles": models::ModelRole::ALL
                        .into_iter()
                        .filter(|role| model.has(*role))
                        .map(models::ModelRole::name)
                        .collect::<Vec<_>>(),
                    "max_in_flight": model.max_in_flight(),
                })
            })
            .collect::<Vec<_>>(),
        "steering": steering,
        "planners": planners,
        "teachers": listed
            .iter()
            .filter(|model| model.has(models::ModelRole::Teacher))
            .map(Model::id)
            .collect::<Vec<_>>(),
    })
    .to_string();
    output.push('\n');
    output
}

fn dispatch(
    data: &Root,
    scheduler: Scheduler<'_>,
    approved_roots: &[&Root],
    models: &Models,
    role: Role,
    input: &[u8],
    reply: &mut Reply<impl Write>,
) -> std::result::Result<(), Failure> {
    let job: Job = decode(input)?;
    let model = job.identify(role, models)?;
    if role == Role::Teacher && job.step >= MAX_SHARD_REQUESTS {
        return Err(Error::Policy.into());
    }
    let _fixture_dirs = require_fixture_trees(data)?;
    require_running(data, &scheduler)?;
    let payload = client::payload(&job)?;
    let binding = request_binding(&job, &payload);
    let input_id = client::input_digest(&payload);
    let mut capture = if job.public_provenance && job.mode == policy::Mode::Batch {
        let origin = evidence_domain(data)?;
        let capture = evidence::Capture::open(&scheduler, &job, origin, binding)?;
        if let Some(response) = capture.completed(&job, role, input_id)? {
            same_list(scheduler.0, models)?;
            if !reply.fits(&response) {
                return Err(Failure::OutputTooLarge);
            }
            return reply
                .write(&response)
                .map_err(|error| Failure::startup_io(error, Failure::OutputUnavailable));
        }
        // A reply saved before it reached the caller needs no new transport,
        // so none of its checks applies.
        if let Some((key, saved)) = capture.saved(&job)? {
            // Held until the outcome is recorded, also when that fails.
            let holder = scheduler.hold()?;
            if resume_saved(
                data,
                &scheduler,
                &job,
                role,
                (binding, origin),
                &key,
                &holder,
                || {
                    same_list(scheduler.0, models)?;
                    seconds(SystemTime::now())
                },
            )? {
                let delivery = deliverable(saved, reply);
                return deliver(
                    data, &scheduler, &job, &key, input_id, delivery, false, reply,
                );
            }
        }
        Some(capture)
    } else {
        None
    };
    let credential = credential(models, &job, role, approved_roots)?;
    let route = Route::new(models, model, credential.as_ref());
    let client = client::Client::resolve()?;
    // Held until the outcome is recorded, also when that fails.
    let holder = scheduler.hold()?;
    let idempotency = reserve_dispatch(
        data,
        &scheduler,
        &job,
        role,
        model,
        models.max_in_flight(),
        binding,
        &holder,
        || {
            same_list(scheduler.0, models)?;
            seconds(SystemTime::now())
        },
    )?;
    let interrupted = Cell::new(false);
    let saved = if let Some(capture) = capture.as_mut() {
        capture.publish_request(&job, input)?;
        capture.pending(&job, &idempotency)?
    } else {
        None
    };
    let delivery = if let Some(saved) = saved {
        deliverable(saved, reply)
    } else {
        let delivery = deliverable(
            client.send(&job, &payload, &route, &idempotency, &holder, |_| {
                let stop = stopped(data);
                interrupted.set(interrupted.get() || stop);
                stop
            }),
            reply,
        );
        if let Some(capture) = capture.as_ref() {
            capture.retain(&idempotency, &delivery)?;
        }
        delivery
    };
    deliver(
        data,
        &scheduler,
        &job,
        &idempotency,
        input_id,
        delivery,
        interrupted.get(),
        reply,
    )
}

fn request_binding(job: &Job, payload: &[u8]) -> Hash {
    let mut binding = Hasher::new(HashContext::RecipeInput);
    binding.update(&[
        u8::from(job.public_provenance),
        u8::from(job.mode == policy::Mode::Batch),
    ]);
    binding.update(&job.timeout_seconds.to_le_bytes());
    binding.update(payload);
    binding.finalize()
}

/// Where `nacre agent contributor|teacher` writes a model's reply: the whole
/// `--json` envelope, bounded by `JSON_BYTES` with escapes and newline, or
/// the text as it is, bounded by `MAX_BYTES`.
struct Reply<W> {
    out: W,
    json: bool,
    delivered: bool,
}

impl<W: Write> Reply<W> {
    fn new(out: W, json: bool) -> Self {
        Self {
            out,
            json,
            delivered: false,
        }
    }

    /// Once the result is flushed, report later errors on standard error.
    fn json_failure(&self) -> bool {
        self.json && !self.delivered
    }

    fn fits(&self, text: &str) -> bool {
        if self.json {
            crate::failure::write_success_text(io::sink(), text, Output::Document).is_ok()
        } else {
            text.len() as u64 <= MAX_BYTES
        }
    }

    /// Write `text` and flush it to the caller.
    fn write(&mut self, text: &str) -> io::Result<()> {
        if self.json {
            crate::failure::write_success_text(&mut self.out, text, Output::Document)?;
        } else {
            self.out.write_all(text.as_bytes())?;
        }
        self.out.flush()?;
        self.delivered = true;
        Ok(())
    }
}

/// Record the outcome of the request `job` admitted under `key`. A reply
/// completes its step only once it was written and flushed to the caller;
/// one that was not keeps its attempt open under the same key, so the same
/// request fetches it again.
#[allow(clippy::too_many_arguments)]
fn deliver(
    data: &Root,
    scheduler: &Scheduler<'_>,
    job: &Job,
    key: &str,
    input: Hash,
    delivery: client::Delivery,
    interrupted: bool,
    reply: &mut Reply<impl Write>,
) -> std::result::Result<(), Failure> {
    let refused = refusal(&delivery.outcome, delivery.refusal);
    let observe = |state: &mut scheduler::State| {
        if interrupted || stopped(data) {
            state.observe_stop();
        }
    };
    let finish = |state: &mut scheduler::State, outcome| {
        observe(state);
        state.finish(
            job,
            key,
            outcome,
            SystemTime::now(),
            getrandom::u64().unwrap_or(0),
            input,
        )
    };
    let Some(text) = delivery.response else {
        scheduler.settle(|state| finish(state, delivery.outcome))?;
        return Err(refused.into());
    };
    if let Err(error) = reply.write(&text) {
        // Should this fail too, the reservation stays until this process
        // ends; the next admission then frees it the same way.
        let _ = scheduler.settle(|state| {
            observe(state);
            state.undelivered(job, key)
        });
        return Err(Failure::startup_io(error, Failure::OutputUnavailable));
    }
    scheduler.settle(|state| finish(state, delivery.outcome))?;
    Ok(())
}

/// Why a request gave no reply: the client's own refusal, else capacity for
/// a request the endpoint refused as busy before processing it (it is asked
/// again with the same idempotency key, as after a capacity refusal), else
/// the class of a complete reply the node did not take, else no verified
/// outcome.
fn refusal(outcome: &scheduler::Outcome, refusal: Option<Error>) -> Error {
    refusal.unwrap_or(match outcome {
        scheduler::Outcome::Retry(_) => Error::Capacity,
        scheduler::Outcome::Unfinished => Error::Unfinished,
        scheduler::Outcome::Failed | scheduler::Outcome::Conflict { completed: true } => {
            Error::Rejected
        }
        _ => Error::Transport,
    })
}

/// `delivery`, unless its reply cannot print as the command's result in the
/// output the caller chose (see `Reply`). Such a reply completes no step, so
/// a step is recorded only for a reply the caller receives; the request is
/// refused as too large.
fn deliverable<W: Write>(delivery: client::Delivery, reply: &Reply<W>) -> client::Delivery {
    match &delivery.response {
        Some(text) if !reply.fits(text) => client::Delivery::too_large(scheduler::Outcome::Failed),
        _ => delivery,
    }
}

/// The key for `job`, read for each request and only into memory: the key
/// file of the role the job needs, never the key of another role.
fn credential(
    models: &Models,
    job: &Job,
    role: Role,
    approved_roots: &[&Root],
) -> Result<Option<Credential>> {
    models
        .key_file_for(job.needs(role)?)
        .map(|path| Credential::load(path, approved_roots))
        .transpose()
}

#[allow(clippy::too_many_arguments)]
fn reserve_dispatch(
    data: &Root,
    scheduler: &Scheduler<'_>,
    job: &Job,
    role: Role,
    model: &Model,
    // The list-wide `max_in_flight`, counted over every model.
    total: Option<usize>,
    payload: Hash,
    // The caller's holder lock, kept until the outcome is recorded.
    holder: &scheduler::Holder,
    // Runs under the scheduler lock: the time, or the refusal of a job whose
    // checks no longer hold.
    clock: impl FnOnce() -> Result<u64>,
) -> Result<String> {
    require_running(data, scheduler)?;
    let origin = (job.public_provenance && job.mode == policy::Mode::Batch)
        .then(|| evidence_domain(data))
        .transpose()?;
    // A refusal still records the places it freed and the reservations it
    // first found without a holder, so their age counts from then.
    scheduler.update(|state| {
        let now = clock();
        if let Ok(now) = now {
            state.release_abandoned(holder, now)?;
        }
        if stopped(data) {
            state.observe_stop();
            return Ok(Err(Error::Capacity));
        }
        if origin.is_some() && super::contributor::training_memory(data).is_err() {
            return Ok(Err(Error::Capacity));
        }
        let now = now?;
        if total.is_some_and(|limit| state.in_flight() >= limit) {
            return Ok(Err(Error::Capacity));
        }
        Ok(state.reserve_held(job, role, model, now, (payload, origin), holder))
    })?
}

/// Take back the attempt of `job` open under `key`, whose reply was saved
/// before it reached the caller, for `holder`. Only a stop and a changed
/// list refuse it: the saved reply is delivered as it is, never sent again,
/// so it needs no free place and no running training. Gives `false` when no
/// attempt of this request is open under `key`.
#[allow(clippy::too_many_arguments)]
fn resume_saved(
    data: &Root,
    scheduler: &Scheduler<'_>,
    job: &Job,
    role: Role,
    (payload, origin): (Hash, Hash),
    key: &str,
    holder: &scheduler::Holder,
    // Runs under the scheduler lock, as for `reserve_dispatch`.
    clock: impl FnOnce() -> Result<u64>,
) -> Result<bool> {
    scheduler.update(|state| {
        let now = clock();
        if let Ok(now) = now {
            state.release_abandoned(holder, now)?;
        }
        if stopped(data) {
            state.observe_stop();
            return Ok(Err(Error::Capacity));
        }
        now?;
        Ok(state.resume_held(job, role, (payload, Some(origin)), key, holder))
    })?
}

fn evidence_domain(data: &Root) -> Result<Hash> {
    let mut hasher = blake3::Hasher::new_derive_key("nacre/local/agent-evidence-domain/v1");
    #[cfg(unix)]
    {
        let identity = data.launcher_dir().metadata()?;
        hasher.update(&identity.dev().to_le_bytes());
        hasher.update(&identity.ino().to_le_bytes());
    }
    #[cfg(windows)]
    {
        let identity = data.identity()?;
        hasher.update(&identity.volume_serial.to_le_bytes());
        hasher.update(&identity.id);
    }
    Ok(*hasher.finalize().as_bytes())
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(in crate::local) enum EvidenceRole {
    Teacher,
    Contributor,
}

impl From<EvidenceRole> for Role {
    fn from(role: EvidenceRole) -> Self {
        match role {
            EvidenceRole::Teacher => Self::Teacher,
            EvidenceRole::Contributor => Self::Contributor,
        }
    }
}

pub(in crate::local) struct EvidenceStep<'a> {
    pub ordinal: usize,
    pub request: &'a str,
    pub job: &'a [u8],
    pub reply: &'a str,
}

pub(in crate::local) struct EvidenceRun<'a> {
    pub id: &'a str,
    pub role: EvidenceRole,
    pub steps: Vec<EvidenceStep<'a>>,
}

pub(in crate::local) fn check_build_roles(
    config: &Root,
    model: &str,
    roles: &[EvidenceRole],
) -> std::result::Result<(), super::manifest::schema::Code> {
    use super::manifest::schema::Code;

    let models = Models::read(config)
        .map_err(|_| Code::PermissionDenied)?
        .ok_or(Code::PermissionDenied)?;
    let model = models.model(model).ok_or(Code::PermissionDenied)?;
    if roles.iter().all(|role| {
        model.has(match role {
            EvidenceRole::Teacher => models::ModelRole::Teacher,
            EvidenceRole::Contributor => models::ModelRole::Contributor,
        })
    }) {
        Ok(())
    } else {
        Err(Code::PermissionDenied)
    }
}

/// Check the exact transport input and reply content against the scheduler,
/// in the original run scopes, without creating or changing any run.
pub(in crate::local) fn verify_build_evidence(
    config: &Root,
    data: &Root,
    model: &str,
    runs: &[EvidenceRun<'_>],
    planning_window: Option<std::ops::RangeInclusive<u64>>,
    deadline: std::time::Instant,
) -> std::result::Result<(), super::manifest::schema::Code> {
    use super::manifest::schema::Code;

    use crate::local::Verification as Verify;

    let mut check = Verify::EvidenceFixture;
    let mut verify = || -> Result<()> {
        let models = Models::read(config)
            .map_err(|_| Error::Policy)?
            .ok_or(Error::Policy)?;
        let domain = evidence_domain(data)?;
        let mut fixture_ids = BTreeSet::new();
        let fixtures = fixture_tree(data, Some(&mut fixture_ids))?;
        let mut jobs = BTreeSet::new();
        let mut requests = BTreeSet::new();
        check = Verify::EvidenceArchive;
        Scheduler(config).update(|state| {
            same_list(config, &models)?;
            for run in runs {
                check = Verify::JobBinding;
                if !identifier(run.id) || !jobs.insert(run.id) {
                    return Err(Error::Provenance);
                }
                let role = run.role.into();
                let checked = run
                    .steps
                    .iter()
                    .map(|step| {
                        if std::time::Instant::now() >= deadline {
                            return Err(Error::Capacity);
                        }
                        let job: Job = decode(step.job)?;
                        if job.identify(role, &models)?.id() != model
                            || job.run != run.id
                            || job.step != step.ordinal
                            || job.mode != policy::Mode::Batch
                            || !job.public_provenance
                            || !identifier(step.request)
                            || !requests.insert(step.request)
                        {
                            return Err(Error::Provenance);
                        }
                        if provenance::fixture_match(step.reply, &fixture_ids)
                            || job
                                .chat
                                .message_contents()
                                .any(|text| provenance::fixture_match(text, &fixture_ids))
                        {
                            return Err(Error::Contamination);
                        }
                        Ok(scheduler::Evidence {
                            step: step.ordinal,
                            id: step.request,
                            input: client::input_digest(&client::payload(&job)?),
                            output: blob_id(step.reply.as_bytes()),
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                check = Verify::EvidenceArchive;
                state.verify_evidence(run.id, role, model, domain, &checked, deadline)?;
                if role == Role::Contributor {
                    check = Verify::PlanningRun;
                    state.check_build_run(run.id, checked.len(), planning_window.as_ref())?;
                }
            }
            check = Verify::EvidenceFixture;
            if fixture_tree(data, None)? != fixtures {
                return Err(Error::Provenance);
            }
            Ok(())
        })
    };
    verify().map_err(|error| match error {
        Error::Capacity => Code::LimitExceeded,
        Error::Policy => Code::PermissionDenied,
        Error::Contamination => Verify::FixtureOverlap.refuse(),
        _ => check.context(Code::Unverified),
    })
}

#[cfg(all(test, unix))]
pub(in crate::local) fn record_teacher_fixture(
    config: &Root,
    data: &Root,
    saved_job: &[u8],
    request: &str,
    reply: &str,
) {
    let models = Models::read(config).unwrap().unwrap();
    let job: Job = decode(saved_job).unwrap();
    let model = job.identify(Role::Teacher, &models).unwrap();
    let domain = evidence_domain(data).unwrap();
    let scheduler = Scheduler(config);
    let holder = scheduler.hold().unwrap();
    let key = scheduler
        .update(|state| {
            state.reserve_held(
                &job,
                Role::Teacher,
                model,
                1,
                ([0; 32], Some(domain)),
                &holder,
            )
        })
        .unwrap();
    scheduler
        .settle(|state| {
            state.finish(
                &job,
                &key,
                scheduler::Outcome::Completed {
                    id: request.into(),
                    output: Some(blob_id(reply.as_bytes())),
                },
                SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(2),
                0,
                client::input_digest(&client::payload(&job)?),
            )
        })
        .unwrap();
}

/// Under the scheduler lock, the list in `config` is still `models`, so a
/// lower `max_in_flight` or a removed model holds for a job checked a moment
/// earlier too.
fn same_list(config: &Root, models: &Models) -> Result<()> {
    match Models::read(config) {
        Ok(Some(current)) if current == *models => Ok(()),
        _ => Err(Error::Policy),
    }
}

fn require_running(data: &Root, scheduler: &Scheduler<'_>) -> Result<()> {
    if stopped(data) {
        scheduler.settle(|state| {
            state.observe_stop();
            Ok(())
        })?;
        return Err(Error::Capacity);
    }
    Ok(())
}

fn stopped(data: &Root) -> bool {
    !matches!(data.open_read(STOP), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

fn provenance_io(error: io::Error) -> Error {
    #[cfg(windows)]
    if matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::OutOfMemory
    ) {
        return error.into();
    }
    let _ = error;
    Error::Provenance
}

/// Open both role fixture folders. A missing folder, and a missing
/// `agent-fixtures` parent, is created empty; an entry that is not a
/// directory still fails.
fn require_fixture_trees(data: &Root) -> Result<[Root; 2]> {
    let open = |role: Role| {
        data.create_dir(role.fixtures())
            .map_err(|_| Error::Provenance)
    };
    Ok([open(Role::Contributor)?, open(Role::Teacher)?])
}

/// Check candidates for a post or a pool. Teacher material needs its model
/// in `models` with the teacher role, both now and when the result is
/// published; material from people needs no model list.
fn check_publication(
    data: &Root,
    scheduler: Scheduler<'_>,
    models: Option<&Models>,
    candidates: &[Candidate],
    destination: Destination,
    encode: impl Fn(&str) -> Result<Vec<u32>>,
) -> Result<String> {
    let open = |name| private::open(scheduler.0, name).map_err(provenance_io);
    let mut inventory_file = open(INVENTORY)?;
    let checkpoint_file = open(HISTORY_CHECKPOINT)?;
    let inventory_id = FileIdentity::read(&inventory_file)?;
    let checkpoint_id = FileIdentity::read(&checkpoint_file)?;
    #[derive(Deserialize)]
    struct InventoryVersion {
        version: u16,
    }
    let version: InventoryVersion =
        serde_json::from_reader(BufReader::new(&inventory_file)).map_err(|_| Error::Provenance)?;
    inventory_file.rewind()?;
    let checkpoint: HistoryCheckpoint =
        serde_json::from_reader(BufReader::new(&checkpoint_file)).map_err(|_| Error::Provenance)?;
    let reviews = candidates
        .iter()
        .map(|candidate| candidate.review_id())
        .collect();
    let legacy: LegacyInventory;
    let paged: Inventory<HistoryRoot>;
    let inventory = match version.version {
        2 => {
            legacy = LegacyInventory::read(scheduler.0, &inventory_file, &reviews)?;
            legacy.verify(scheduler.0, &checkpoint, &encode)?
        }
        3 => {
            paged = read_paged(&inventory_file, &reviews)?;
            paged.verify_paged(scheduler.0, &checkpoint, &encode)?
        }
        _ => return Err(Error::Provenance),
    };
    let mut fixture_ids = BTreeSet::new();
    let fixtures = fixture_tree(data, Some(&mut fixture_ids))?;
    let publication =
        provenance::prepare(inventory, candidates, destination, &fixture_ids, encode)?;
    scheduler.update(|state| {
        // The descriptors used for comparison stay open until this check.
        // Match their original identities against the current directory entries.
        if FileIdentity::read(&open(INVENTORY)?)? != inventory_id
            || FileIdentity::read(&open(HISTORY_CHECKPOINT)?)? != checkpoint_id
            || fixture_tree(data, None)? != fixtures
            || !matches!(Models::read(scheduler.0), Ok(current) if current.as_ref() == models)
        {
            return Err(Error::Provenance);
        }
        let reports = publication.reports(&fixture_ids, models, state)?;
        let mut output = serde_json::to_string(&reports).map_err(|_| Error::Storage)?;
        output.push('\n');
        Ok(output)
    })
}

#[cfg(unix)]
#[derive(PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

#[cfg(unix)]
impl FileIdentity {
    fn read(file: &File) -> Result<Self> {
        let stat = file.metadata()?;
        Ok(Self {
            device: stat.dev(),
            inode: stat.ino(),
            size: stat.size(),
            modified: (stat.mtime(), stat.mtime_nsec()),
            changed: (stat.ctime(), stat.ctime_nsec()),
        })
    }
}

#[cfg(unix)]
fn fixture_tree(
    data: &Root,
    hashes: Option<&mut BTreeSet<Hash>>,
) -> Result<BTreeMap<PathBuf, FileIdentity>> {
    require_fixture_trees(data)?;
    let root = data.open_dir(FIXTURES).map_err(|_| Error::Provenance)?;
    let mut entries = BTreeMap::new();
    collect_fixtures(&root, Path::new(""), 0, hashes, &mut entries)?;
    for role in [Role::Contributor, Role::Teacher] {
        let dir = data
            .open_dir(role.fixtures())
            .map_err(|_| Error::Provenance)?;
        let identity = FileIdentity::read(dir.launcher_dir())?;
        if !entries.values().any(|entry| *entry == identity) {
            return Err(Error::Provenance);
        }
    }
    Ok(entries)
}

#[cfg(unix)]
fn collect_fixtures(
    root: &Root,
    path: &Path,
    depth: usize,
    mut hashes: Option<&mut BTreeSet<Hash>>,
    entries: &mut BTreeMap<PathBuf, FileIdentity>,
) -> Result<()> {
    use rustix::fs::{AtFlags, Dir, FileType, statat};

    if depth > 64 {
        return Err(Error::Provenance);
    }
    entries.insert(path.to_owned(), FileIdentity::read(root.launcher_dir())?);
    for entry in Dir::read_from(root.launcher_dir()).map_err(io::Error::from)? {
        let entry = entry.map_err(io::Error::from)?;
        let name = entry.file_name().to_str().map_err(|_| Error::Provenance)?;
        if matches!(name, "." | "..") {
            continue;
        }
        let stat = statat(root.launcher_dir(), name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(io::Error::from)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => collect_fixtures(
                &root.open_dir(name)?,
                &path.join(name),
                depth + 1,
                hashes.as_deref_mut(),
                entries,
            )?,
            FileType::RegularFile => {
                let file = root.open_read(name)?;
                entries.insert(path.join(name), FileIdentity::read(&file)?);
                if let Some(hashes) = hashes.as_deref_mut() {
                    hashes.extend(fixture_ids(&file)?);
                }
            }
            _ => return Err(Error::Provenance),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn local_file_len(file: &std::fs::File) -> Result<u64> {
    let len = file.metadata()?.len();
    let space = rustix::fs::fstatvfs(file).map_err(io::Error::from)?;
    let unit = if space.f_frsize == 0 {
        space.f_bsize
    } else {
        space.f_frsize
    };
    if u128::from(len) > u128::from(space.f_blocks) * u128::from(unit) {
        return Err(Error::Storage);
    }
    Ok(len)
}

#[cfg(windows)]
fn local_file_len(file: &File) -> Result<u64> {
    let info = storage::file_stamp(file)?.require_single_link()?;
    Ok(info.length)
}

fn fixture_ids(mut file: &File) -> Result<[Hash; 2]> {
    let len = local_file_len(file)?;
    let mut pass = |mut normalized: Option<&mut Hasher>| {
        file.rewind()?;
        let mut input = (&mut file).take(len.saturating_add(1));
        let mut raw = blob_hasher(len);
        let mut normalization = provenance::Normalization::default();
        let mut size = 0u64;
        let mut buffer = [0; 32 * 1024];
        let mut clean = Vec::with_capacity(buffer.len() + 1);
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            raw.update(&buffer[..count]);
            clean.clear();
            normalization.append(&buffer[..count], &mut clean);
            size += clean.len() as u64;
            if let Some(hash) = normalized.as_mut() {
                hash.update(&clean);
            }
        }
        if input.limit() != 1 {
            return Err(Error::Storage);
        }
        Ok((raw.finalize(), size))
    };
    let (raw, size) = pass(None)?;
    let mut normalized = blob_hasher(size);
    if pass(Some(&mut normalized))? != (raw, size) {
        return Err(Error::Storage);
    }
    Ok([raw, normalized.finalize()])
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipeInput {
    run: String,
    method: String,
    optimizer: String,
    settings: Hash,
    seed: Hash,
    probes: Vec<PublicProbe>,
    data: Vec<PublicData>,
    origin: OriginInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicProbe {
    name: String,
    config: Hash,
    result: Hash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicData {
    content: Hash,
    license: String,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum OriginInput {
    Script {
        builder: String,
    },
    Model {
        model: String,
        #[serde(default, deserialize_with = "present_requests")]
        requests: Option<Vec<String>>,
    },
}

fn present_requests<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(input).map(Some)
}

fn commit_recipe(
    data: &Root,
    scheduler: Scheduler<'_>,
    models: Option<&Models>,
    input: &[u8],
) -> Result<String> {
    let input: RecipeInput = decode(input)?;
    if !identifier(&input.run) {
        return Err(Error::Provenance);
    }
    let origin = match &input.origin {
        OriginInput::Script { builder } => Origin::Script {
            builder_id: builder.clone(),
        },
        OriginInput::Model { model, requests } => Origin::Model {
            model_id: model.clone(),
            requests: requests.clone().unwrap_or_default(),
        },
    };
    let recipe = Recipe {
        method: input.method,
        optimizer: input.optimizer,
        settings: input.settings.to_vec(),
        seed: input.seed,
        contributor: origin,
        probes: input
            .probes
            .into_iter()
            .map(|probe| Probe {
                name: probe.name,
                config: probe.config.to_vec(),
                result_hash: probe.result,
            })
            .collect(),
        data: input
            .data
            .into_iter()
            .map(|data| DataRef {
                content_hash: data.content,
                license: data.license,
                locator: None,
            })
            .collect(),
    };
    let limits = Limits::default();
    scheduler.recipe(
        |state| {
            let evidence = match &input.origin {
                OriginInput::Script { builder } => {
                    if provenance::script_builder(scheduler.0, INVENTORY, &input.run)? != *builder {
                        return Err(Error::Provenance);
                    }
                    state.seal_script(&input.run, builder)?;
                    RecipeEvidence::Script(builder)
                }
                OriginInput::Model { model, requests } => {
                    // The contributor model must still be in the person's list.
                    if !models
                        .and_then(|models| models.model(model))
                        .is_some_and(Model::contributes)
                    {
                        return Err(Error::Policy);
                    }
                    state.check_recipe_scratch(&input.run, requests.is_none())?;
                    if let Some(requests) = requests {
                        let mut expected = requests.iter();
                        let actual = state.verified_run(
                            &input.run,
                            Role::Contributor,
                            Some(requests.len()),
                            |receipt| {
                                if expected.next() != Some(&receipt.id) {
                                    return Err(Error::Provenance);
                                }
                                Ok(())
                            },
                        )?;
                        if &actual != model {
                            return Err(Error::Provenance);
                        }
                        RecipeEvidence::Model(model, requests)
                    } else {
                        let mut ids = storage::scratch(scheduler.0)?;
                        let mut writer = BufWriter::new(&mut ids);
                        let mut count = 0u64;
                        let actual =
                            state.verified_run(&input.run, Role::Contributor, None, |receipt| {
                                writeln!(writer, "{}", receipt.id)?;
                                count = count.checked_add(1).ok_or(Error::Storage)?;
                                Ok(())
                            })?;
                        if &actual != model {
                            return Err(Error::Provenance);
                        }
                        writer.flush()?;
                        drop(writer);
                        RecipeEvidence::Stream { ids, count }
                    }
                }
            };
            let objects = match data.open_dir(RECIPE_OBJECTS) {
                Ok(objects) => Some(objects),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            let mut charges = None;
            let mut missing = BTreeSet::new();
            let mut log = RecipeLog {
                recipe,
                evidence,
                limits,
            };
            let recipe = log.generate(|hash, bytes| {
                if !archived_record(objects.as_ref(), hash, bytes)? && missing.insert(hash) {
                    let charge =
                        match &mut charges {
                            Some(charge) => charge,
                            None => charges.insert(state.recipe_space(
                                objects.as_ref().unwrap_or(data),
                                objects.is_none(),
                            )?),
                        };
                    charge(bytes.len())?;
                }
                Ok(())
            })?;
            let output = recipe.encode(&log.limits).map_err(|_| Error::Provenance)?;
            Ok((log, objects, missing, output))
        },
        |(mut log, objects, missing, output)| {
            if !missing.is_empty() {
                let objects = match objects {
                    Some(objects) => objects,
                    None => storage::create_private_dir(data, RECIPE_OBJECTS)?,
                };
                let mut written = BTreeSet::new();
                let result = log.generate(|hash, bytes| {
                    if missing.contains(&hash)
                        && written.insert(hash)
                        && let Err(error) = storage::publish_object(&objects, &hex(&hash), bytes)
                    {
                        written.remove(&hash);
                        return Err(error.into());
                    }
                    Ok(())
                });
                let result = result.and_then(|_| {
                    storage::sync(&objects)?;
                    storage::sync(data)?;
                    Ok(())
                });
                if result.is_err() {
                    for hash in written {
                        let _ = storage::remove_file(&objects, &hex(&hash));
                    }
                    let _ = storage::sync(&objects);
                }
                result?;
            }
            Ok(format!("{}\n", hex(&output)))
        },
    )
}

const RECIPE_OBJECTS: &str = "agent-recipe-objects";

enum RecipeEvidence<'a> {
    Script(&'a str),
    Model(&'a str, &'a [String]),
    Stream { ids: std::fs::File, count: u64 },
}

struct RecipeLog<'a> {
    recipe: Recipe,
    evidence: RecipeEvidence<'a>,
    limits: Limits,
}

impl RecipeLog<'_> {
    fn generate(&mut self, mut record: impl FnMut(Hash, &[u8]) -> Result<()>) -> Result<Recipe> {
        let mut storage_error = None;
        let archive = |hash, bytes: &[u8]| {
            record(hash, bytes).map_err(|error| {
                storage_error = Some(error);
                nacre_work::Error::Invalid("run archive storage")
            })
        };
        let recipe = self.recipe.clone();
        let result = match &mut self.evidence {
            RecipeEvidence::Script(builder_id) => nacre_work::commit_run_log(
                recipe,
                RunEvidence::Script { builder_id },
                &self.limits,
                archive,
            ),
            RecipeEvidence::Model(model_id, requests) => nacre_work::commit_run_log(
                recipe,
                RunEvidence::Model { model_id, requests },
                &self.limits,
                archive,
            ),
            RecipeEvidence::Stream { ids, count } => {
                ids.rewind()?;
                nacre_work::commit_model_run_log(
                    recipe,
                    *count,
                    BufReader::new(ids).lines(),
                    &self.limits,
                    archive,
                )
            }
        };
        result.map_err(|_| storage_error.unwrap_or(Error::Provenance))
    }
}

fn archived_record(objects: Option<&Root>, hash: Hash, bytes: &[u8]) -> Result<bool> {
    let Some(objects) = objects else {
        return Ok(false);
    };
    match private::read(objects, &hex(&hash), bytes.len() as u64) {
        Ok(existing) if existing == bytes => Ok(true),
        Ok(_) => Err(Error::Storage),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn decode<T: DeserializeOwned>(input: &[u8]) -> Result<T> {
    serde_json::from_slice(input).map_err(|_| Error::Policy)
}

fn read_bounded(input: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(Error::Storage);
    }
    Ok(bytes)
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
}

struct HashReader<R> {
    input: R,
    hash: blake3::Hasher,
}

impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let n = self.input.read(bytes)?;
        self.hash.update(&bytes[..n]);
        Ok(n)
    }
}

fn digest(bytes: &[u8]) -> Hash {
    *blake3::hash(bytes).as_bytes()
}

fn blob_id(bytes: &[u8]) -> Hash {
    let mut hash = blob_hasher(bytes.len() as u64);
    hash.update(bytes);
    hash.finalize()
}

fn blob_hasher(len: u64) -> Hasher {
    let mut hash = Hasher::new(HashContext::ExamBlob);
    hash.update(&[1, 0]);
    hash.update(&VarU64(len).encode_to_vec());
    hash
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut result = String::new();
    for byte in bytes {
        write!(result, "{byte:02x}").expect("write to string");
    }
    result
}

pub(in crate::local) fn checked_exam_post(
    launcher: &Launcher,
    candidate_id: Hash,
    base: Hash,
    salt: Hash,
) -> std::result::Result<Vec<u8>, Failure> {
    let data = launcher.root(RootKind::Data)?;
    let config = launcher.config();
    let file = format!("exam-candidate-{}.json", hex(&candidate_id));
    let bytes = private::read(config, &file, MAX_BYTES).map_err(Failure::input_io)?;
    let candidate: Candidate = decode(&bytes)?;
    if provenance::fingerprint(&candidate)? != candidate_id {
        return Err(Error::Provenance.into());
    }
    let dir = crate::status::open_tokenizer_dir(data)?;
    let tokenizer = nacre_text::Tokenizer::load_files(|file| dir.open_read(file))
        .map_err(|_| Error::Provenance)?;
    let candidates = [candidate];
    let models = Models::read(config)?;
    let reports = check_publication(
        data,
        Scheduler(config),
        models.as_ref(),
        &candidates,
        Destination::Post,
        |text| tokenizer.encode(text).map_err(|_| Error::Provenance),
    )?;
    let [report]: [serde_json::Value; 1] =
        serde_json::from_str(&reports).map_err(|_| Error::Provenance)?;
    Ok(candidates[0].post(&report, base, 0, salt)?)
}

#[cfg(test)]
mod tests;
