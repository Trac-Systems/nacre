use crate::local::Verification as Verify;
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read},
    rc::Rc,
    time::{Duration, Instant},
};

use nacre_codec::{Hash, HashContext, h};
use nacre_crypto::Net;
use nacre_edit::{CheckedDeclaration, EditPayload, Mode, Op, TrialContext};
use nacre_exam::CatalogSource;
use nacre_order::node::{Coordinator, ReadPin, Select};
use serde::Deserialize;

use crate::{
    agent::{
        build::{Scope, VerifiedPayload},
        jobs::operation::{Approval, Launch},
        runner::{Image, Limits, Profile, Resources},
    },
    local::{
        agent::{EvidenceRole, EvidenceRun, EvidenceStep},
        auth::Client,
        branch::read_code,
        codec::Value,
        daemon::Node,
        jobs::{BuildWorkspace, principal_key},
        objects::Reference,
    },
};

use super::super::{edit_code, open_sized, prospective_edit_limits, read_exact_chunks};
use super::{
    Code, PROFILE_PREFIX, Provision, Review, Root, Staged, hex, lower_hex, private, rules_at,
    storage,
};

mod math;
mod planning;
mod recipe;
mod records;
pub(super) use planning::{Plan, Planning};
pub(super) use records::Heldout;
pub(in super::super) use records::Transform;
pub(in crate::local) use records::{validate_fetch_pin, validate_unique_json};

const PAYLOAD_FILE: &str = "edit-payload.nbe";

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Kind {
    Tokens,
    Index,
    Jsonl,
    Provenance,
    Catalog,
    Heldout,
    HeldoutTokens,
    Job,
    Reply,
    Fetched,
    FetchedFile,
    GitObject,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Object {
    kind: Kind,
    digest: Hash,
    bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Run {
    id: String,
    role: EvidenceRole,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    ordinal: usize,
    request: String,
    job: Hash,
    reply: Hash,
}

fn profile_id(payload: Hash, review: Hash) -> Hash {
    let mut hasher = blake3::Hasher::new_derive_key("nacre/local/teacher-build-profile/v1");
    hasher.update(&payload);
    hasher.update(&review);
    *hasher.finalize().as_bytes()
}

pub(in super::super) fn is_teacher(profile: Profile) -> bool {
    profile.id == profile_id(profile.data, profile.image.digest)
}

pub(in super::super) fn admit(
    node: &Node,
    who: crate::local::auth::Invoker<'_>,
    net: Net,
    label: &str,
    input: &Value,
) -> Result<Approval, Code> {
    let payload = label
        .strip_prefix(PROFILE_PREFIX)
        .ok_or(Code::InvalidArgument)?;
    if !lower_hex(payload)
        || who.client != Client::Cli
        || !matches!(
            crate::local::branch::select(
                input
                    .get("agent")
                    .and_then(|agent| agent.get("source"))
                    .ok_or(Code::InvalidArgument)?
            )?,
            Select::Head
        )
    {
        return Err(Code::PermissionDenied);
    }
    let payload = *blake3::Hash::from_hex(payload)
        .map_err(|_| Code::InvalidArgument)?
        .as_bytes();
    node.14.check_output_root()?;
    let training = node.13.root()?;
    let current = node.2.open_dir("training").map_err(storage)?;
    if training.identity().map_err(storage)? != current.identity().map_err(storage)? {
        return Err(Code::StaleReference);
    }
    let grant = node.13.grant(who.principal, net)?;
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| Verify::BranchRead.context(read_code(&error)))?;
    let staged = Staged::read(node, who.principal, &grant, &pin, payload)?;
    recheck(node, &pin, &staged, None)?;
    let digest = staged.digest;
    let review = &staged.review;
    Ok(Approval {
        account: principal_key(who.principal),
        limits: grant.limits(false),
        profile: Profile {
            id: profile_id(payload, digest),
            image: Image { bytes: 0, digest },
            data: payload,
            allowed_signals: 0,
            drain: Duration::ZERO,
        },
        resources: Limits {
            resources: Resources([0; 5]),
            elapsed: Duration::from_millis(review.budget.device_millis),
        },
    })
}

pub(in super::super) fn preflight(node: &Node, launch: &Launch) -> Result<(), Code> {
    let pin = launch.source.reopen(&node.0)?;
    if pin.at() != node.checked_head()? {
        return Err(Code::StaleReference);
    }
    let grant = node.13.grant(&launch.principal, launch.job.net)?;
    let staged = Staged::read(node, &launch.principal, &grant, &pin, launch.profile.data)?;
    let digest = staged.digest;
    if digest != launch.profile.image.digest {
        return Err(Code::StaleReference);
    }
    let reference = staged.reference()?;
    let review = &staged.review;
    let dir = staged
        .application
        .as_ref()
        .map_or(&staged.original, |(dir, _)| dir);
    open_sized(
        dir,
        PAYLOAD_FILE,
        prospective_edit_limits(&pin)?.payload_bytes,
        Some(reference.bytes()),
    )?;
    node.7.preflight_edit_build(
        launch,
        &pin,
        reference,
        Some(digest),
        (
            Some(review.budget.memory_bytes),
            review
                .payload_bytes
                .checked_add(review.resident)
                .ok_or(Code::LimitExceeded)?,
        ),
    )
}

fn check_roles(node: &Node, review: &Review, model: &str) -> Result<(), Code> {
    let roles = review.runs.iter().map(|run| run.role).collect::<Vec<_>>();
    if match review.provision {
        Provision::Fetched => {
            roles.as_slice() != [EvidenceRole::Contributor] || review.steering.is_none()
        }
        Provision::Teacher => {
            let teachers = roles
                .iter()
                .take_while(|role| **role == EvidenceRole::Teacher)
                .count();
            teachers == 0
                || if review.steering.is_some() {
                    roles[teachers..] != [EvidenceRole::Contributor]
                } else {
                    teachers != roles.len()
                }
        }
    } {
        return Err(Verify::RunRoles.refuse());
    }
    let config = node
        .13
        .model_config
        .as_ref()
        .ok_or(Code::PermissionDenied)?;
    crate::local::agent::check_build_roles(config, model, &roles)
}

pub(in super::super) fn execute(
    node: &mut Node,
    launch: &Launch,
    started: Instant,
) -> Result<(), Code> {
    let pin = launch.source.reopen(&node.0)?;
    if pin.at() != node.checked_head()? {
        return Err(Code::StaleReference);
    }
    let grant = node.13.grant(&launch.principal, launch.job.net)?;
    node.14.check_output_root()?;
    let training = node.13.root()?;
    let current = node.2.open_dir("training").map_err(storage)?;
    if training.identity().map_err(storage)? != current.identity().map_err(storage)? {
        return Err(Code::StaleReference);
    }
    let staged = Staged::read(node, &launch.principal, &grant, &pin, launch.profile.data)?;
    let review = &staged.review;
    let digest = staged.digest;
    if launch.request.signals != 0
        || launch.profile.image.digest != digest
        || launch.request.limits.elapsed != Duration::from_millis(review.budget.device_millis)
    {
        return Err(Code::StaleReference);
    }
    let mut scope = Scope::new(launch.job, principal_key(&launch.principal), &pin)?;
    scope.teacher_review = Some(digest);
    let reference = staged.reference()?;
    review.check(
        &launch.principal,
        &grant,
        scope,
        &pin,
        Reference::declared("EditPayload", review.payload_bytes, review.payload)?,
    )?;
    let deadline = started
        .checked_add(launch.request.limits.elapsed)
        .ok_or(Code::LimitExceeded)?;
    let limits = prospective_edit_limits(&pin)?;
    staged.check_payload_files(limits.payload_bytes)?;
    let measure = measurement(reserve_verification(node, review, &limits)?)?;
    let (raw, declaration) =
        measure.run(|| verify(node, &pin, &staged, &limits, &measure, deadline))?;
    check_peak(&measure, node, review)?;
    live(deadline)?;
    let original = Reference::declared("EditPayload", review.payload_bytes, review.payload)?;
    let memory_cap = review.budget.memory_bytes;
    let retained = review
        .payload_bytes
        .checked_add(review.resident)
        .ok_or(Code::LimitExceeded)?;
    drop(staged);
    // Reopen the current publication using the same two immutable reviews.
    let current = Staged::read(node, &launch.principal, &grant, &pin, launch.profile.data)?;
    if current.digest != digest || current.reference()? != reference {
        return Err(Code::StaleReference);
    }
    verify_payload_id(&current.original, original, limits.payload_bytes, deadline)?;
    if let Some((dir, _)) = &current.application {
        verify_payload_id(dir, reference, limits.payload_bytes, deadline)?;
    }
    let payload =
        VerifiedPayload::teacher(scope, &raw).map_err(|code| Verify::BuildReceipt.context(code))?;
    if payload
        .edit_payload()
        .map_err(|code| Verify::BuildReceipt.context(code))?
        != reference
    {
        return Err(Verify::BuiltReference.refuse());
    }
    current.pin_legacy_origin(training, grant.work, pin.at())?;
    if let Some(declaration) = declaration {
        publish_declaration(training, scope, &declaration, deadline)?;
    }
    node.7.start(
        (launch.job, crate::agent::build::OPERATION),
        &launch.principal,
        &pin,
        launch.caps,
        1,
    )?;
    // Publish the exact snapshot read and verified above, from owned bytes.
    // A changed file cannot replace the snapshot during replay.
    match node.7.accept_build_with_workspace(
        &launch.principal,
        &node.0,
        &pin,
        (launch.job, &payload),
        &mut Cursor::new(raw),
        BuildWorkspace {
            memory_cap: Some(memory_cap),
            retained,
            deadline: Some(deadline),
        },
    ) {
        Ok(_) => Ok(()),
        Err(code) => {
            let code = Verify::BuildImport.context(code);
            node.7.fail(&launch.principal, launch.job.id, code)?;
            Err(code)
        }
    }
}

fn memory_limit(node: &Node, review: &Review) -> Result<u64, Code> {
    let available = nacre_host::available_memory().map_err(|_| Code::Unavailable)?;
    crate::local::contributor::edit_memory(
        &node.2,
        available / 8,
        Some(review.budget.memory_bytes),
        review.resident,
    )
}

fn reserve_verification(
    node: &Node,
    review: &Review,
    limits: &nacre_edit::Limits,
) -> Result<u64, Code> {
    let memory = memory_limit(node, review)?;
    let decode = crate::local::jobs::resources::edit_decode_memory(review.payload_bytes, limits)?;
    let buffered = review
        .objects
        .iter()
        .filter(|object| matches!(object.kind, Kind::Job | Kind::Reply))
        .try_fold(0_u64, |bytes, object| {
            bytes.checked_add(object.bytes).ok_or(Code::LimitExceeded)
        })?;
    let peak = review
        .payload_bytes
        .checked_add(decode)
        .and_then(|bytes| bytes.checked_add(buffered))
        .ok_or(Code::LimitExceeded)?;
    if peak > memory {
        return Err(Code::LimitExceeded);
    }
    Ok(memory)
}

fn measurement(memory: u64) -> Result<nacre_host::alloc::Scope, Code> {
    if !nacre_host::alloc::SUPPORTED || !nacre_host::alloc::installed() {
        return Err(Code::Unavailable);
    }
    Ok(nacre_host::alloc::Scope::new(
        usize::try_from(memory).map_err(|_| Code::LimitExceeded)?,
    ))
}

fn check_peak(
    measure: &nacre_host::alloc::Scope,
    node: &Node,
    review: &Review,
) -> Result<(), Code> {
    let cap = crate::local::contributor::training_memory(&node.2)?.unwrap_or(u64::MAX);
    if measure.peak() > measure.limit()
        || measure.peak() as u128 + u128::from(review.resident)
            > u128::from(cap.min(review.budget.memory_bytes))
    {
        return Err(Code::LimitExceeded);
    }
    Ok(())
}

fn live(deadline: Instant) -> Result<(), Code> {
    if Instant::now() >= deadline {
        return Err(Code::LimitExceeded);
    }
    Ok(())
}

fn read_payload(
    dir: &Root,
    review: &Review,
    bound: u128,
    deadline: Instant,
) -> Result<Vec<u8>, Code> {
    let (file, bytes) = open_sized(dir, PAYLOAD_FILE, bound, Some(review.payload_bytes))?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(usize::try_from(bytes).map_err(|_| Code::LimitExceeded)?)
        .map_err(|_| Code::LimitExceeded)?;
    read_exact_chunks(file, bytes, deadline, |chunk| raw.extend_from_slice(chunk))?;
    if h(HashContext::EditPayload, &raw) != review.payload {
        return Err(Verify::PayloadDigest.refuse());
    }
    Ok(raw)
}

fn verify_payload_id(
    dir: &Root,
    reference: Reference,
    bound: u128,
    deadline: Instant,
) -> Result<(), Code> {
    let (file, bytes) = open_sized(dir, PAYLOAD_FILE, bound, Some(reference.bytes()))?;
    let mut hash = nacre_codec::Hasher::new(HashContext::EditPayload);
    read_exact_chunks(file, bytes, deadline, |chunk| hash.update(chunk))?;
    if hash.finalize() != reference.id() {
        return Err(Verify::ReopenedDigest.refuse());
    }
    Ok(())
}

pub(super) fn recheck<D>(
    node: &Node,
    pin: &ReadPin<'_, D>,
    staged: &Staged,
    receipt: Option<Scope>,
) -> Result<(), Code> {
    let review = &staged.review;
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(review.budget.device_millis))
        .ok_or(Code::LimitExceeded)?;
    let limits = prospective_edit_limits(pin)?;
    staged.check_payload_files(limits.payload_bytes)?;
    let reopen_recipe = receipt.is_none() || staged.application.is_some();
    let memory = if reopen_recipe {
        reserve_verification(node, review, &limits)?
    } else {
        memory_limit(node, review)?
    };
    let measure = measurement(memory)?;
    measure.run(|| {
        let mut inventory = Inventory::new(
            &staged.original,
            review,
            limits.ref_bytes,
            (&measure, deadline),
            staged.payload_reads(1)?,
        )?;
        inventory.stop = Some(node.6.subscribe());
        let approvals = records::check_sources(&node.2, review, &mut inventory)?;
        if reopen_recipe {
            let checked = checked_payload(node, pin, staged, &limits, deadline)?;
            if let Some(scope) = receipt {
                let expected = checked
                    .declaration
                    .declaration()
                    .id(&limits)
                    .map_err(|error| Verify::DeclarationEncoding.context(edit_code(error)))?;
                let (saved, bytes) = saved_declaration(
                    node.13.root()?,
                    scope,
                    limits.declaration_bytes,
                    inventory.remaining.get(),
                    deadline,
                )?;
                if saved != expected {
                    return Err(Code::StaleReference);
                }
                let left = inventory
                    .remaining
                    .get()
                    .checked_sub(bytes)
                    .ok_or(Code::LimitExceeded)?;
                inventory.remaining.set(left);
            }
        } else {
            let reference = staged.reference()?;
            verify_payload_id(&staged.original, reference, limits.payload_bytes, deadline)?;
        }
        // A verified build is usable only while its exact evidence is available.
        for object in &review.objects {
            if !inventory.used.contains(&object.digest) {
                inventory.copy(object.kind, object.digest, |_| {})?;
            }
        }
        records::reapprove(&node.2, review, &approvals)
    })?;
    check_peak(&measure, node, review)
}

fn declaration_name(scope: Scope) -> Result<String, Code> {
    let grant = scope.job.grant.ok_or(Code::PermissionDenied)?.0;
    Ok(format!(
        "teacher-declaration-{}-{}.nbe",
        hex(grant),
        hex(scope.job.id)
    ))
}

fn saved_declaration(
    training: &Root,
    scope: Scope,
    bound: u128,
    allowance: u64,
    deadline: Instant,
) -> Result<(Hash, u64), Code> {
    let name = declaration_name(scope)?;
    let (file, bytes) = open_sized(training, &name, bound, None)?;
    if bytes > allowance {
        return Err(Code::LimitExceeded);
    }
    let mut digest = nacre_codec::Hasher::new(HashContext::EditDeclaration);
    read_exact_chunks(file, bytes, deadline, |chunk| digest.update(chunk))?;
    Ok((digest.finalize(), bytes))
}

fn publish_declaration(
    training: &Root,
    scope: Scope,
    raw: &[u8],
    deadline: Instant,
) -> Result<(), Code> {
    let name = declaration_name(scope)?;
    private::check_edit_disk(training, &[raw.len() as u64]).map_err(private::edit_io_code)?;
    match private::publish_new_durable(training, &name, raw) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let bytes = raw.len() as u64;
            let saved = saved_declaration(training, scope, u128::from(bytes), bytes, deadline)?;
            if saved != (h(HashContext::EditDeclaration, raw), bytes) {
                return Err(Code::StaleReference);
            }
            Ok(())
        }
        Err(error) => Err(storage(error)),
    }
}

impl Staged {
    fn check_payload_files(&self, bound: u128) -> Result<(), Code> {
        open_sized(
            &self.original,
            PAYLOAD_FILE,
            bound,
            Some(self.review.payload_bytes),
        )?;
        if let Some((dir, later)) = &self.application {
            open_sized(dir, PAYLOAD_FILE, bound, Some(later.payload_bytes))?;
        }
        Ok(())
    }

    fn payload_reads(&self, passes: u64) -> Result<u64, Code> {
        self.review
            .payload_bytes
            .checked_mul(passes)
            .and_then(|bytes| bytes.checked_mul(if self.application.is_some() { 2 } else { 1 }))
            .ok_or(Code::LimitExceeded)
    }
}

pub(super) fn heldout(
    node: &Node,
    dir: &Root,
    review: &Review,
    pin: &ReadPin<'_>,
) -> Result<Heldout, Code> {
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(review.budget.device_millis))
        .ok_or(Code::LimitExceeded)?;
    let measure = measurement(memory_limit(node, review)?)?;
    let heldout = measure.run(|| {
        let mut inventory = Inventory::new(
            dir,
            review,
            pin.edit_limits().ref_bytes,
            (&measure, deadline),
            0,
        )?;
        records::heldout(review, &mut inventory)
    })?;
    check_peak(&measure, node, review)?;
    Ok(heldout)
}

struct Inventory<'a> {
    root: &'a Root,
    listed: BTreeMap<Hash, &'a Object>,
    used: BTreeSet<Hash>,
    remaining: Rc<Cell<u64>>,
    memory: &'a nacre_host::alloc::Scope,
    deadline: Instant,
    stop: Option<tokio::sync::watch::Receiver<bool>>,
}

impl<'a> Inventory<'a> {
    fn remaining_memory(&self) -> usize {
        self.memory.limit().saturating_sub(self.memory.live())
    }

    fn new(
        dir: &'a Root,
        review: &'a Review,
        cap: u128,
        (memory, deadline): (&'a nacre_host::alloc::Scope, Instant),
        payload_reads: u64,
    ) -> Result<Self, Code> {
        let mut files = BTreeSet::from(["review.json".to_owned(), PAYLOAD_FILE.to_owned()]);
        let mut listed = BTreeMap::new();
        let remaining = review
            .budget
            .read_bytes
            .checked_sub(payload_reads)
            .ok_or(Code::LimitExceeded)?;
        let mut total = 0u64;
        for object in &review.objects {
            if object.bytes == 0 || u128::from(object.bytes) > cap {
                return Err(Verify::ObjectSize.refuse());
            }
            if !files.insert(hex(object.digest)) || listed.insert(object.digest, object).is_some() {
                return Err(Verify::ObjectList.refuse());
            }
            total = total.checked_add(object.bytes).ok_or(Code::LimitExceeded)?;
        }
        if total > remaining {
            return Err(Code::LimitExceeded);
        }
        let entries = files.len();
        dir.visit_regular_files(entries, |name| {
            if !files.remove(name) {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            Ok(())
        })
        .map_err(storage)?;
        if !files.is_empty() {
            return Err(Code::MissingData);
        }
        Ok(Self {
            root: dir,
            listed,
            used: BTreeSet::new(),
            remaining: Rc::new(Cell::new(remaining)),
            memory,
            deadline,
            stop: None,
        })
    }

    fn read(&mut self, kind: Kind, digest: Hash) -> Result<Vec<u8>, Code> {
        let bytes = self
            .listed
            .get(&digest)
            .ok_or_else(|| Verify::ObjectEntry.refuse())?
            .bytes;
        let bytes = usize::try_from(bytes).map_err(|_| Code::LimitExceeded)?;
        if bytes > self.remaining_memory() {
            return Err(Code::LimitExceeded);
        }
        let mut result = Vec::new();
        result
            .try_reserve_exact(bytes)
            .map_err(|_| Code::LimitExceeded)?;
        self.copy(kind, digest, |chunk| result.extend_from_slice(chunk))?;
        Ok(result)
    }

    fn copy(
        &mut self,
        kind: Kind,
        digest: Hash,
        mut use_chunk: impl FnMut(&[u8]),
    ) -> Result<(), Code> {
        let mut reader = self.reader(kind, digest)?;
        let mut buffer = [0; records::checked::BLOCK];
        loop {
            let count = reader
                .read(&mut buffer)
                .map_err(records::checked::io_code)?;
            if count == 0 {
                break;
            }
            use_chunk(&buffer[..count]);
        }
        reader.finish()?;
        Ok(())
    }

    fn reader(&mut self, kind: Kind, digest: Hash) -> Result<records::checked::Checked<'a>, Code> {
        let object = self
            .listed
            .get(&digest)
            .filter(|object| object.kind == kind)
            .ok_or_else(|| Verify::ObjectKind.refuse())?;
        let reader = records::checked::Checked::open(
            self.root,
            kind,
            digest,
            object.bytes,
            self.remaining.clone(),
            self.deadline,
            self.stop.clone(),
        )?;
        self.used.insert(digest);
        Ok(reader)
    }
}

struct CheckedPayload {
    raw: Vec<u8>,
    model: String,
    requests: Vec<String>,
    declaration: CheckedDeclaration,
}

fn checked_payload<D>(
    node: &Node,
    pin: &ReadPin<'_, D>,
    staged: &Staged,
    limits: &nacre_edit::Limits,
    deadline: Instant,
) -> Result<CheckedPayload, Code> {
    let review = &staged.review;
    let application = node
        .0
        .read_on(pin.snapshot(), Select::At(pin.at()))
        .map_err(|error| Verify::BranchRead.context(read_code(&error)))?;
    let origin = review.origin(node, &application)?;
    let origin_limits = prospective_edit_limits(&origin)?;
    let mut raw = read_payload(
        &staged.original,
        review,
        origin_limits.payload_bytes.min(limits.payload_bytes),
        deadline,
    )?;
    let mut edit = EditPayload::decode(&raw, &origin_limits)
        .map_err(|error| Verify::PayloadEncoding.context(edit_code(error)))?;
    let original = declaration(&node.0, &origin, &edit)?;
    let version = node
        .0
        .model_at(&origin)
        .map_err(|error| Verify::OriginModel.context(read_code(&error)))?;
    let (model, requests) = recipe::verify(
        review,
        &edit,
        version.manifest(),
        &original,
        origin_limits.rank,
    )?;
    check_roles(node, review, model)?;
    let model = model.to_owned();
    let requests = requests.to_vec();
    if let Some((dir, later)) = &staged.application {
        set_application_flag(&mut raw, &mut edit, later.rebase)?;
        let reference = staged.reference()?;
        if h(HashContext::EditPayload, &raw) != reference.id() {
            return Err(Verify::ApplicationDigest.refuse());
        }
        verify_payload_id(dir, reference, limits.payload_bytes, deadline)?;
    }
    let declaration = verify_path(&node.0, &origin, &application, &original, &edit, deadline)?;
    Ok(CheckedPayload {
        raw,
        model,
        requests,
        declaration,
    })
}

fn set_application_flag(raw: &mut [u8], edit: &mut EditPayload, rebase: bool) -> Result<(), Code> {
    if edit.rebase || raw.get(..2) != Some(&2u16.to_le_bytes()) || raw.get(3) != Some(&0) {
        return Err(Verify::RebaseHeader.refuse());
    }
    if rebase {
        if edit.operations.is_empty()
            || !edit
                .operations
                .iter()
                .all(|op| matches!(op, Op::Replace { .. } | Op::LowRankAdd { .. }))
        {
            return Err(Verify::RebaseOperations.refuse());
        }
        raw[3] = 1;
        edit.rebase = true;
    }
    Ok(())
}

fn verify(
    node: &Node,
    pin: &ReadPin<'_>,
    staged: &Staged,
    limits: &nacre_edit::Limits,
    measure: &nacre_host::alloc::Scope,
    deadline: Instant,
) -> Result<(Vec<u8>, Option<Vec<u8>>), Code> {
    let review = &staged.review;
    let mut inventory = Inventory::new(
        &staged.original,
        review,
        limits.ref_bytes,
        (measure, deadline),
        staged.payload_reads(2)?,
    )?;
    inventory.stop = Some(node.6.subscribe());
    let approvals = records::check_sources(&node.2, review, &mut inventory)?;
    let CheckedPayload {
        raw,
        model,
        requests,
        declaration,
    } = checked_payload(node, pin, staged, limits, deadline)?;
    let declaration = staged
        .application
        .as_ref()
        .map(|_| {
            declaration
                .declaration()
                .encode(limits)
                .map_err(|error| Verify::DeclarationEncoding.context(edit_code(error)))
        })
        .transpose()?;
    let mut backing = Vec::new();
    let mut count = 0usize;
    for run in &review.runs {
        count = count
            .checked_add(run.steps.len())
            .ok_or(Code::LimitExceeded)?;
        if count > 256 || run.steps.is_empty() {
            return Err(Verify::StepCount.refuse());
        }
        let steps = run
            .steps
            .iter()
            .map(|step| {
                let job = inventory.read(Kind::Job, step.job)?;
                let reply = String::from_utf8(inventory.read(Kind::Reply, step.reply)?)
                    .map_err(|_| Verify::ReplyUtf8.refuse())?;
                Ok((job, reply))
            })
            .collect::<Result<Vec<_>, Code>>()?;
        backing.push(steps);
    }
    let runs = review
        .runs
        .iter()
        .zip(&backing)
        .map(|(run, backing)| EvidenceRun {
            id: &run.id,
            role: run.role,
            steps: run
                .steps
                .iter()
                .zip(backing)
                .map(|(step, (job, reply))| EvidenceStep {
                    ordinal: step.ordinal,
                    request: &step.request,
                    job,
                    reply,
                })
                .collect(),
        })
        .collect::<Vec<_>>();
    if !runs
        .iter()
        .flat_map(|run| run.steps.iter().map(|step| step.request))
        .eq(requests.iter().map(String::as_str))
    {
        return Err(Verify::RequestOrder.refuse());
    }
    let config = node
        .13
        .model_config
        .as_ref()
        .ok_or(Code::PermissionDenied)?;
    let planning_window = review.planning.as_ref().map(Planning::window).transpose()?;
    crate::local::agent::verify_build_evidence(
        config,
        &node.2,
        &model,
        &runs,
        planning_window,
        deadline,
    )?;
    records::verify(node, pin, review, &mut inventory, &model, &runs)?;
    if inventory.used.len() != inventory.listed.len() {
        return Err(Verify::UnusedEvidence.refuse());
    }
    records::reapprove(&node.2, review, &approvals)?;
    live(deadline)?;
    Ok((raw, declaration))
}

fn declaration<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    pin: &ReadPin<'_, D>,
    payload: &EditPayload,
) -> Result<CheckedDeclaration, Code> {
    let start = pin.at().height.checked_add(1).ok_or(Code::LimitExceeded)?;
    let wire = pin
        .training_wire(start)
        .map_err(|error| Verify::TrialWire.context(read_code(&error)))?;
    let trial = pin
        .training_trial(start)
        .map_err(|error| Verify::TrialSchedule.context(read_code(&error)))?;
    let context = TrialContext {
        anchor: pin.release(),
        rules: rules_at(pin),
        start,
        trial: trial.heights.j,
        first_inclusion: trial.heights.b,
        last_inclusion: trial.heights.b,
    };
    let version = node
        .model_at(pin)
        .map_err(|error| Verify::OriginModel.context(read_code(&error)))?;
    payload
        .declaration(pin.at().height, &wire.edit)
        .and_then(|declaration| declaration.check(&version, context, &wire.edit))
        .map_err(|_| Verify::Declaration.refuse())
}

fn verify_path<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    origin: &ReadPin<'_, D>,
    application: &ReadPin<'_, D>,
    original: &CheckedDeclaration,
    payload: &EditPayload,
    deadline: Instant,
) -> Result<CheckedDeclaration, Code> {
    if origin.at().height > application.at().height
        || application
            .ancestor(origin.at().height)
            .map_err(|error| Verify::BranchRead.context(read_code(&error)))?
            != origin.at()
        || rules_at(origin) != rules_at(application)
    {
        return Err(Code::StaleReference);
    }
    if origin.at() != application.at()
        && origin
            .manifest()
            .map_err(|error| Verify::BranchRead.context(read_code(&error)))?
            .config()
            != application
                .manifest()
                .map_err(|error| Verify::BranchRead.context(read_code(&error)))?
                .config()
    {
        return Err(Code::StaleReference);
    }
    let current = declaration(node, application, payload)?;
    if original.accesses() != current.accesses()
        || !original.implicit_writes().eq(current.implicit_writes())
        || original.declaration().changes != current.declaration().changes
        || original.destination_cells() != current.destination_cells()
        || original.structural_cells() != current.structural_cells()
        || payload.rebase && original.implicit_writes().next().is_some()
    {
        return Err(Code::StaleReference);
    }
    let mut remaining = 16_384;
    let mut overlap = false;
    for height in (origin.at().height..application.at().height).map(|height| height + 1) {
        live(deadline)?;
        let block = application
            .activity_block(height, &mut remaining)
            .map_err(|error| Verify::BranchRead.context(read_code(&error)))?;
        if block.scheduled_transition || block.rules != rules_at(origin) {
            return Err(Code::StaleReference);
        }
        for target in block.targets {
            live(deadline)?;
            let landed = application
                .activity_terms(target.commit, Some(&target), &mut remaining)
                .map_err(|error| Verify::BranchRead.context(read_code(&error)))?;
            if !landed.changes.is_empty() {
                return Err(Code::StaleReference);
            }
            let accesses = application
                .activity_accesses(&landed, 0..landed.access_count(), &mut remaining)
                .map_err(|error| Verify::BranchRead.context(read_code(&error)))?;
            for (mode, _, binding) in &accesses {
                let binding = std::slice::from_ref(binding);
                let result = match mode {
                    Mode::Read => original.check_intervening([], [binding]),
                    Mode::Write => original.check_intervening([binding], []),
                };
                if result.is_err() {
                    if !payload.rebase || block.repair {
                        return Err(Code::StaleReference);
                    }
                    overlap = true;
                }
            }
        }
    }
    if overlap != payload.rebase {
        return Err(Code::StaleReference);
    }
    Ok(current)
}

#[cfg(all(test, unix))]
pub(super) mod tests {
    use crate::local::{
        admit::{Hosting, JobBinding},
        jobs::test_node::open_node,
        journal::GrantId,
        roots::tests::TestTree,
    };

    use super::*;

    pub(in crate::local) fn check_ordinary_overlap(node: &Node, recipe_wire: &[u8]) {
        let application = node.0.read(Select::Head).unwrap();
        let origin = node
            .0
            .read(Select::Height(application.at().height - 1))
            .unwrap();
        let mut reads = 16_384;
        let block = application
            .activity_block(application.at().height, &mut reads)
            .unwrap();
        let target = &block.targets[0];
        let edits = application
            .activity_terms(target.commit, Some(target), &mut reads)
            .unwrap();
        let accesses = application
            .activity_accesses(&edits, 0..edits.access_count(), &mut reads)
            .unwrap();
        let mut dst = accesses
            .iter()
            .find(|(mode, region, _)| *mode == Mode::Write && region.axes.len() == 2)
            .unwrap()
            .1
            .clone();
        for axis in &mut dst.axes {
            axis.hi = axis.lo + 1;
        }
        let limits = origin.edit_limits();
        let edit = EditPayload::decode(recipe_wire, &limits).unwrap();
        for op in [
            Op::Replace {
                dst: dst.clone(),
                values: vec![1f32.to_bits()],
            },
            Op::LowRankAdd {
                dst: dst.clone(),
                rank: 1,
                left: vec![1f32.to_bits()],
                right: vec![1f32.to_bits()],
                scale: 1f32.to_bits(),
            },
        ] {
            let mut candidate = EditPayload {
                kind: nacre_edit::Kind::Refine,
                rebase: false,
                operations: vec![op],
                recipe: edit.recipe.clone(),
            };
            let mut raw = candidate.encode(&limits).unwrap();
            let original = declaration(&node.0, &origin, &candidate).unwrap();
            let check = |edit: &EditPayload| {
                verify_path(
                    &node.0,
                    &origin,
                    &application,
                    &original,
                    edit,
                    Instant::now() + Duration::from_secs(30),
                )
            };
            assert!(matches!(check(&candidate), Err(Code::StaleReference)));
            set_application_flag(&mut raw, &mut candidate, true).unwrap();
            let rebased = check(&candidate).unwrap();
            assert!(rebased.declaration().rebase);
            assert_eq!(
                rebased.declaration().layout_version,
                application.at().height
            );
            assert!(
                rebased
                    .declaration()
                    .uses
                    .iter()
                    .all(|region| region.expected == application.at().height)
            );
        }
    }

    #[test]
    fn disjoint_build_keeps_payload_and_reconstructs_declaration_at_new_height() {
        let tree = TestTree::new();
        let mut node = open_node(&tree.0.join("chain"));
        let genesis = node.tip().release.block_id;
        node.stage_fixture_payment(genesis, [1; 32]).unwrap();
        node.follow([]).unwrap();
        let application = node.read(Select::Head).unwrap();
        let origin = node.read(Select::Height(0)).unwrap();
        let at = origin.at();
        let job = JobBinding {
            id: [4; 32],
            net: Net::new(at.network, at.fork).unwrap(),
            grant: Some(GrantId([5; 32])),
            hosting: Hosting::Standalone,
        };
        let scope = Scope::new(job, principal_key("local"), &origin).unwrap();
        let (_, wire) = VerifiedPayload::fixture(scope, &origin.edit_limits());
        let payload = EditPayload::decode(&wire, &origin.edit_limits()).unwrap();
        let previous = declaration(&node, &origin, &payload).unwrap();
        let current = verify_path(
            &node,
            &origin,
            &application,
            &previous,
            &payload,
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(previous.accesses(), current.accesses());
        assert_eq!(previous.declaration().layout_version, 0);
        assert!(
            previous
                .declaration()
                .uses
                .iter()
                .all(|region| region.expected == 0)
        );
        assert_eq!(current.declaration().layout_version, 1);
        assert!(
            current
                .declaration()
                .uses
                .iter()
                .all(|region| region.expected == 1)
        );
        assert_eq!(payload.encode(&application.edit_limits()).unwrap(), wire);
        let mut rebased = wire.clone();
        let mut variant = payload.clone();
        set_application_flag(&mut rebased, &mut variant, true).unwrap();
        assert_eq!(rebased.len(), wire.len());
        assert_eq!(rebased[3], 1);
        assert_eq!(&rebased[..3], &wire[..3]);
        assert_eq!(&rebased[4..], &wire[4..]);
        assert_ne!(
            h(HashContext::EditPayload, &rebased),
            h(HashContext::EditPayload, &wire)
        );
        assert_eq!(variant.encode(&application.edit_limits()).unwrap(), rebased);
        assert_eq!(
            set_application_flag(&mut rebased, &mut variant, true),
            Err(Code::Unverified)
        );
        assert!(matches!(
            verify_path(
                &node,
                &origin,
                &application,
                &previous,
                &variant,
                Instant::now() + Duration::from_secs(30),
            ),
            Err(Code::StaleReference)
        ));
    }
}
