//! Trusted, local development entry points. Consensus does not consume this
//! model list, scheduler state or publication inventories.
//!
//! The built-in model client sends work only to the models the person lists
//! in `models.json`. Without that file it is off, and the person's own agent
//! drives the node through MCP or the CLI.

mod client;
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
    scheduler::{Scheduler, seconds},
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
    Transport,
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
            Error::Transport => "The development request did not produce a verified result.",
            Error::Provenance => "The development origin or review evidence could not be verified.",
            Error::Contamination => "The material overlaps excluded or held-out material.",
            Error::Novelty => "The material failed the novelty or family check.",
            Error::Storage => "Required development state is unavailable.",
            Error::OutputTooLarge => return Self::OutputTooLarge,
        })
    }
}

type Result<T> = std::result::Result<T, Error>;

pub(crate) fn run(args: &[OsString]) -> std::result::Result<String, Failure> {
    let [operation, flag, path] = args else {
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
    let scheduler = Scheduler(config);
    let input = read_bounded(io::stdin().lock())?;
    let models = || Models::read(config);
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
    let output = match operation.to_str() {
        Some(role @ ("contributor" | "teacher")) => {
            let role = if role == "teacher" {
                Role::Teacher
            } else {
                Role::Contributor
            };
            let models = models()?.ok_or_else(models::off)?;
            dispatch(data, scheduler, &approved, &models, role, &input)
        }
        Some("models") => {
            let models = models()?;
            let steering = super::contributor::steering_in_force(data, models.as_ref())?;
            Ok(selection(models.as_ref(), &steering))
        }
        Some("recipe") => commit_recipe(data, scheduler, models()?.as_ref(), &input),
        Some("check-post" | "check-pool") => {
            let destination = if operation == "check-post" {
                Destination::Post
            } else {
                Destination::Pool
            };
            let candidates: Vec<Candidate> = decode(&input)?;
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
        Some("pack-history") => provenance::pack_history(scheduler.0, decode(&input)?),
        Some("fingerprint") => {
            let candidate: Candidate = decode(&input)?;
            Ok(format!("{}\n", hex(&provenance::fingerprint(&candidate)?)))
        }
        Some("confirm-cancel") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Confirmation {
                run: String,
                idempotency_key: String,
            }
            let confirmation: Confirmation = decode(&input)?;
            scheduler.settle(|state| {
                state.confirm_cancel(&confirmation.run, &confirmation.idempotency_key)
            })?;
            Ok("Confirmed cancellation recorded.\n".into())
        }
        _ => return Err(Failure::Usage("Unknown agent operation.")),
    }?;
    Ok(output)
}

/// How `nacre agent OPERATION` prints its result. A model's reply and the
/// model selection are documents a program reads back whole: a reply comes
/// after its request reached the model and its step was recorded, so the
/// generic text bound would refuse a completed, paid request. Their bound is
/// the whole JSON envelope (`JSON_BYTES`, escapes and newline included). A
/// JSON reply takes at most twice its bytes there, so every reply of up to
/// half of it, less the framing, prints.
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
) -> Result<String> {
    let job: Job = decode(input)?;
    let model = job.identify(role, models)?;
    let _fixture_dirs = require_fixture_trees(data)?;
    require_running(data, &scheduler)?;
    let payload = client::payload(&job)?;
    let credential = credential(models, &job, role, approved_roots)?;
    let route = Route::new(models, model, credential.as_ref());
    let client = client::Client::resolve()?;
    let mut binding = Hasher::new(HashContext::RecipeInput);
    binding.update(&[
        u8::from(job.public_provenance),
        u8::from(job.mode == policy::Mode::Batch),
    ]);
    binding.update(&job.timeout_seconds.to_le_bytes());
    binding.update(&payload);
    // Held until the outcome is recorded, also when that fails.
    let holder = scheduler.hold()?;
    let idempotency = reserve_dispatch(
        data,
        &scheduler,
        &job,
        role,
        model,
        models.max_in_flight(),
        binding.finalize(),
        &holder,
        || {
            same_list(scheduler.0, models)?;
            seconds(SystemTime::now())
        },
    )?;
    let interrupted = Cell::new(false);
    let delivery = deliverable(client.send(&job, &payload, &route, &idempotency, |_| {
        let stop = stopped(data);
        interrupted.set(interrupted.get() || stop);
        stop
    }));
    let refused = refusal(&delivery.outcome, delivery.refusal);
    scheduler.settle(|state| {
        if interrupted.get() || stopped(data) {
            state.observe_stop();
        }
        state.finish(
            &job,
            &idempotency,
            delivery.outcome,
            SystemTime::now(),
            getrandom::u64().unwrap_or(0),
            digest(&payload),
        )
    })?;
    delivery.response.ok_or(refused)
}

/// Why a request gave no reply: the client's own refusal, else capacity for
/// a request the endpoint refused as busy before processing it (it is asked
/// again with the same idempotency key, as after a capacity refusal), else
/// no verified result.
fn refusal(outcome: &scheduler::Outcome, refusal: Option<Error>) -> Error {
    refusal.unwrap_or(match outcome {
        scheduler::Outcome::Retry(_) => Error::Capacity,
        _ => Error::Transport,
    })
}

/// `delivery`, unless its reply cannot print as the command's result: the
/// whole `--json` envelope, escapes and newline included, is bounded by
/// `JSON_BYTES`. Such a reply completes no step, so a step is recorded only
/// for a reply the caller receives; the request is refused as too large.
fn deliverable(delivery: client::Delivery) -> client::Delivery {
    let fits =
        |text: &str| crate::failure::write_success_text(io::sink(), text, Output::Document).is_ok();
    match &delivery.response {
        Some(text) if !fits(text) => client::Delivery {
            refusal: Some(Error::OutputTooLarge),
            ..client::Delivery::failed(scheduler::Outcome::Failed)
        },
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
    scheduler
        .update(|state| {
            state.release_abandoned(holder)?;
            if stopped(data) {
                state.observe_stop();
                return Ok(None);
            }
            let now = clock()?;
            if total.is_some_and(|limit| state.in_flight() >= limit) {
                return Err(Error::Capacity);
            }
            state
                .reserve_held(job, role, model, now, payload, holder)
                .map(Some)
        })?
        .ok_or(Error::Capacity)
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
