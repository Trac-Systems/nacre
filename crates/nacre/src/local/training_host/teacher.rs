//! Private inputs of a verified teacher build.

mod build;
mod verification;
pub(crate) use verification::Verification;
pub(super) mod gate;
#[cfg(all(test, unix))]
pub(in crate::local) use build::tests::check_ordinary_overlap;
pub(super) use build::{admit, execute, is_teacher, preflight};
pub(in crate::local) use build::{validate_fetch_pin, validate_unique_json};

use std::collections::BTreeSet;

use nacre_codec::Hash;
use nacre_order::node::{At, ReadPin, Select};
use serde::Deserialize;

use crate::{
    agent::build::Scope,
    local::{
        admit::Hosting,
        codec::Value,
        daemon::Node,
        objects::Reference,
        roots::Root,
        source::check::{Input, Provenance, ReviewedInput},
    },
};

use super::{Code, FetchLimits, FilingTerms, Grant, present_fetch_limits, private, storage};

const REVIEW_BYTES: u64 = 1 << 20;
pub(super) const PROFILE_PREFIX: &str = "teacher-v1-";

pub(in crate::local) const OPERATIONS: &[&str] = &[
    "node/principal",
    "node/sync",
    "chain/head",
    "chain/trials",
    "exam/inventory",
    "compute/budget",
    "model/info",
    "model/export",
    "jobs/status",
    "jobs/read",
    crate::agent::build::OPERATION,
    "work/check-local",
    "work/commit-prepare",
    "work/commit",
    "work/reveal",
    "work/release-status",
    "work/results",
    "work/edit-activity",
    super::edit_capacity::OPERATION,
];

pub(in crate::local) fn requested(input: &Value) -> bool {
    input
        .get("agent")
        .and_then(|agent| agent.get("profile"))
        .and_then(Value::as_str)
        .is_some_and(|label| label.starts_with(PROFILE_PREFIX))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Method {
    WeightSpace,
    Gradient,
    Grow,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Provision {
    #[default]
    Teacher,
    Fetched,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::local) struct Review {
    version: u8,
    #[serde(default)]
    provision: Provision,
    author: Option<Hash>,
    principal: String,
    network: u32,
    fork: u32,
    work: Hash,
    filing: Hash,
    parent_rules: Hash,
    parent_manifest: Hash,
    origin: Option<OriginPoint>,
    payload: Hash,
    payload_bytes: u64,
    method: Method,
    budget: BuildBudget,
    seed: u32,
    tokenizer: Hash,
    catalog: Hash,
    heldout: Hash,
    transform_version: u16,
    steering: Option<serde_json::Value>,
    planning: Option<build::Planning>,
    requested_plan: Option<build::Plan>,
    fit: Option<Fit>,
    #[serde(default)]
    margins: gate::Margins,
    #[serde(default)]
    objective: Objective,
    sources: Vec<Source>,
    runs: Vec<build::Run>,
    objects: Vec<build::Object>,
    #[serde(skip)]
    resident: u64,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Objective {
    #[default]
    Improvement,
    Repair {
        open_since: u64,
    },
    Bounty {
        id: Hash,
        proxy: Hash,
    },
}

impl Objective {
    fn terms(self, manifest: Hash) -> FilingTerms {
        match self {
            Self::Improvement => FilingTerms::default(),
            Self::Repair { .. } => FilingTerms {
                repair_only: true,
                expected: Some(manifest),
                bounty: None,
            },
            Self::Bounty { id, .. } => FilingTerms {
                bounty: Some(id),
                ..FilingTerms::default()
            },
        }
    }

    fn check(&self, grant: &Grant, method: Method) -> Result<(), Code> {
        let allowed = match self {
            Self::Improvement => true,
            Self::Repair { .. } => grant.objectives.repair && method != Method::Grow,
            Self::Bounty { .. } => grant.objectives.bounties,
        };
        if !allowed {
            return Err(Code::PermissionDenied);
        }
        Ok(())
    }

    fn check_at<D>(self, pin: &ReadPin<'_, D>) -> Result<(), Code> {
        let ledger = pin.ledger().ledger();
        let eligible = match self {
            Self::Improvement => true,
            Self::Repair { open_since } => {
                ledger.safety_terms().is_some()
                    && ledger
                        .behavior()
                        .map_err(|_| Verification::Behavior.refuse())?
                        .open_since
                        == Some(open_since)
            }
            Self::Bounty { id, .. } => {
                let next = pin.next_registration().map_err(|error| {
                    Verification::BranchRead.context(crate::local::branch::read_code(&error))
                })?;
                ledger
                    .bounty(id)
                    .map_err(|_| Verification::Bounty.refuse())?
                    .is_some_and(|record| record.accepts_tag(next.trial.heights.b))
            }
        };
        if !eligible {
            return Err(Code::StaleReference);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fit {
    version: u8,
    retained: u64,
    selection: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildBudget {
    device_millis: u64,
    memory_bytes: u64,
    read_bytes: u64,
    #[serde(default, deserialize_with = "present_fetch_limits")]
    fetch_limits: Option<FetchLimits>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct OriginPoint {
    height: u64,
    block_id: Hash,
}

impl OriginPoint {
    fn at(self, domain: At) -> At {
        At {
            height: self.height,
            block_id: self.block_id,
            ..domain
        }
    }
}

impl From<At> for OriginPoint {
    fn from(at: At) -> Self {
        Self {
            height: at.height,
            block_id: at.block_id,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationReview {
    version: u8,
    network: u32,
    fork: u32,
    work: Hash,
    origin: OriginPoint,
    original_payload: Hash,
    original_payload_bytes: u64,
    original_review: Hash,
    application: OriginPoint,
    parent_rules: Hash,
    parent_manifest: Hash,
    payload: Hash,
    payload_bytes: u64,
    rebase: bool,
}

struct Staged {
    original: Root,
    review: Review,
    application: Option<(Root, ApplicationReview)>,
    digest: Hash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    id: String,
    revision: String,
    license: String,
    source_bytes: u64,
    content: Hash,
    bytes: u64,
    weight: f64,
    index: Hash,
    index_sha256: Hash,
    #[serde(default)]
    jsonl: Hash,
    #[serde(default)]
    provenance: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fetched: Option<Hash>,
    retained: Vec<usize>,
    transform: Option<build::Transform>,
}

fn hex(hash: Hash) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

fn root(training: &Root, work: Hash, payload: Hash) -> Result<Root, Code> {
    let name = format!("teacher-{}-{}", hex(work), hex(payload));
    let dir = training.open_dir(&name).map_err(storage)?;
    private::check_private_dir(&dir).map_err(storage)?;
    Ok(dir)
}

fn legacy_pin(work: Hash, payload: Hash, digest: Hash) -> String {
    format!(
        "teacher-origin-{}-{}-{}.json",
        hex(work),
        hex(payload),
        hex(digest)
    )
}

impl Staged {
    fn read<D>(
        node: &Node,
        principal: &str,
        grant: &Grant,
        pin: &ReadPin<'_, D>,
        payload: Hash,
    ) -> Result<Self, Code> {
        let training = node.13.root()?;
        let at = pin.at();
        let name = format!(
            "teacher-{}-{}-{}",
            hex(grant.work),
            hex(payload),
            hex(at.block_id)
        );
        let (original, mut review, application, digest) = match training.open_dir(&name) {
            Ok(dir) => {
                private::check_private_dir(&dir).map_err(storage)?;
                let mut files = BTreeSet::from(["edit-payload.nbe", "review.json"]);
                dir.visit_regular_files(files.len(), |name| {
                    if files.remove(name) {
                        Ok(())
                    } else {
                        Err(std::io::ErrorKind::InvalidData.into())
                    }
                })
                .map_err(storage)?;
                if !files.is_empty() {
                    return Err(Code::MissingData);
                }
                let raw = private::read(&dir, "review.json", REVIEW_BYTES).map_err(storage)?;
                let later: ApplicationReview = serde_json::from_slice(&raw)
                    .map_err(|_| Verification::ApplicationSchema.refuse())?;
                if later.version != 2
                    || (later.network, later.fork, later.work) != (at.network, at.fork, grant.work)
                    || later.application.at(at) != at
                    || later.origin.height >= at.height
                    || later.parent_rules != rules_at(pin)
                    || later.parent_manifest != pin.release().point.model
                    || later.payload != payload
                    || later.payload_bytes != later.original_payload_bytes
                    || (payload != later.original_payload) != later.rebase
                {
                    return Err(Code::StaleReference);
                }
                if later.rebase && !grant.rebase {
                    return Err(Code::PermissionDenied);
                }
                let original = root(training, grant.work, later.original_payload)?;
                let (review, digest) = Review::read(&original)?;
                if digest != later.original_review
                    || review.origin.is_some_and(|origin| origin != later.origin)
                    || (review.payload, review.payload_bytes)
                        != (later.original_payload, later.original_payload_bytes)
                {
                    return Err(Code::StaleReference);
                }
                (
                    original,
                    review,
                    Some((dir, later)),
                    *blake3::hash(&raw).as_bytes(),
                )
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let original = root(training, grant.work, payload)?;
                let (review, digest) = Review::read(&original)?;
                if review.payload != payload {
                    return Err(Code::StaleReference);
                }
                (original, review, None, digest)
            }
            Err(error) => return Err(storage(error)),
        };
        let reference = Reference::declared("EditPayload", review.payload_bytes, review.payload)?;
        let origin = if let Some((_, later)) = &application {
            review.resident = review
                .resident
                .checked_add(std::mem::size_of::<ApplicationReview>() as u64)
                .ok_or(Code::LimitExceeded)?;
            let origin = later.origin.at(at);
            if pin.ancestor(origin.height).map_err(|error| {
                Verification::BranchRead.context(crate::local::branch::read_code(&error))
            })? != origin
            {
                return Err(Code::StaleReference);
            }
            if review.origin.is_none() {
                let file = legacy_pin(grant.work, review.payload, later.original_review);
                match super::optional_json::<OriginPoint>(training, &file, 4096)? {
                    Some(saved) if saved == later.origin => {}
                    Some(_) => return Err(Code::StaleReference),
                    None => {
                        let origin_pin = node
                            .0
                            .read_on(pin.snapshot(), Select::At(origin))
                            .map_err(|error| {
                                Verification::BranchRead
                                    .context(crate::local::branch::read_code(&error))
                            })?;
                        legacy_receipt(
                            node,
                            principal,
                            grant.work,
                            &origin_pin,
                            reference,
                            later.original_review,
                        )?;
                    }
                }
                review.origin = Some(later.origin);
            }
            origin
        } else {
            if review.origin.is_none() {
                let original = super::optional_json::<OriginPoint>(
                    training,
                    &legacy_pin(grant.work, review.payload, digest),
                    4096,
                )?;
                match original {
                    Some(saved) if saved.at(at) != at => return Err(Code::StaleReference),
                    Some(_) => {}
                    None => legacy_receipt(node, principal, grant.work, pin, reference, digest)?,
                }
            }
            at
        };
        review.check_grant(principal, grant, pin, reference)?;
        review.objective.check_at(pin)?;
        if matches!(review.objective, Objective::Repair { .. })
            && application.as_ref().is_some_and(|(_, later)| later.rebase)
        {
            return Err(Code::PermissionDenied);
        }
        if review.origin(node, pin)?.at() != origin {
            return Err(Code::StaleReference);
        }
        Ok(Self {
            original,
            review,
            application,
            digest,
        })
    }

    fn reference(&self) -> Result<Reference, Code> {
        let id = self
            .application
            .as_ref()
            .map_or(self.review.payload, |(_, later)| later.payload);
        Reference::declared("EditPayload", self.review.payload_bytes, id)
    }

    fn rebase(&self) -> bool {
        self.application
            .as_ref()
            .is_some_and(|(_, later)| later.rebase)
    }

    fn original_review(&self) -> Option<Hash> {
        self.application
            .as_ref()
            .map(|(_, later)| later.original_review)
    }

    fn pin_legacy_origin(&self, training: &Root, work: Hash, at: At) -> Result<(), Code> {
        if self.review.origin.is_some() {
            return Ok(());
        }
        let file = legacy_pin(work, self.review.payload, self.digest);
        let origin = OriginPoint::from(at);
        if let Some(saved) = super::optional_json::<OriginPoint>(training, &file, 4096)? {
            return if saved == origin {
                Ok(())
            } else {
                Err(Code::StaleReference)
            };
        }
        let raw = serde_json::to_vec(&origin).map_err(|_| Code::Internal)?;
        private::publish_new_durable(training, &file, &raw).map_err(storage)
    }
}

fn legacy_receipt<D>(
    node: &Node,
    principal: &str,
    work: Hash,
    pin: &ReadPin<'_, D>,
    payload: Reference,
    digest: Hash,
) -> Result<(), Code> {
    let origin = node
        .0
        .read_on(pin.snapshot(), Select::At(pin.at()))
        .map_err(|error| {
            Verification::BranchRead.context(crate::local::branch::read_code(&error))
        })?;
    node.7
        .build_receipt_for_review(principal, &node.0, &origin, payload, (work, digest))
        .map(|_| ())
        .map_err(|code| match code {
            Code::NotFound | Code::WrongBranch => Code::StaleReference,
            other => other,
        })
}

pub(super) fn applicable_build(
    node: &Node,
    principal: &str,
    grant: &Grant,
    pin: &ReadPin<'_>,
    payload: Reference,
) -> Result<(Scope, crate::local::jobs::Caps), Code> {
    if grant.teacher_build.is_none() {
        return node.7.build_receipt(principal, &node.0, pin, payload);
    }
    let staged = Staged::read(node, principal, grant, pin, payload.id())?;
    if staged.reference()? != payload {
        return Err(Code::StaleReference);
    }
    node.7.build_receipt_for_review(
        principal,
        &node.0,
        pin,
        payload,
        (grant.work, staged.digest),
    )
}

impl Review {
    pub(in crate::local) fn bounty_id(&self) -> Option<Hash> {
        match self.objective {
            Objective::Bounty { id, .. } => Some(id),
            _ => None,
        }
    }

    pub(in crate::local) fn resident_bytes(&self) -> u64 {
        self.resident
    }

    fn read(dir: &Root) -> Result<(Self, Hash), Code> {
        let raw = private::read(dir, "review.json", REVIEW_BYTES).map_err(storage)?;
        let digest = *blake3::hash(&raw).as_bytes();
        let measure = nacre_host::alloc::Scope::new(usize::MAX);
        let mut review: Self = measure
            .run(|| serde_json::from_slice(&raw))
            .map_err(|_| Verification::ReviewSchema.refuse())?;
        review.resident = u64::try_from(measure.live()).map_err(|_| Code::LimitExceeded)?;
        Ok((review, digest))
    }

    fn check<D>(
        &self,
        principal: &str,
        grant: &Grant,
        scope: Scope,
        pin: &ReadPin<'_, D>,
        payload: Reference,
    ) -> Result<(), Code> {
        scope.check_pin(pin)?;
        if scope.principal != crate::local::jobs::principal_key(principal)
            || scope.job.hosting != Hosting::Standalone
            || scope.job.grant.map(|id| id.0) != Some(grant.work)
        {
            return Err(Code::PermissionDenied);
        }
        self.check_grant(principal, grant, pin, payload)
    }

    fn check_grant<D>(
        &self,
        principal: &str,
        grant: &Grant,
        pin: &ReadPin<'_, D>,
        payload: Reference,
    ) -> Result<(), Code> {
        self.objective.check(grant, self.method)?;
        let at = pin.at();
        if self.version != 1
            || self.principal != principal
            || (self.network, self.fork) != (at.network, at.fork)
            || (self.work, self.filing) != (grant.work, grant.filing)
            || self.provision != grant.provision_mode()
            || self.author.is_some_and(|author| author != grant.account)
            || self.provision == Provision::Fetched
                && (self.author.is_none() || self.planning.is_none() || self.origin.is_none())
            || !grant.allows_teacher(self.method)
        {
            return Err(Code::PermissionDenied);
        }
        if !matches!(self.transform_version, 1 | 2) {
            return Err(Code::Unsupported);
        }
        if !self.check_transform(grant) {
            return Err(Code::PermissionDenied);
        }
        if pin.snapshot().head.height >= grant.expiry {
            return Err(Code::Expired);
        }
        if self.parent_rules != rules_at(pin)
            || self.origin.is_none() && self.parent_manifest != pin.release().point.model
            || self.payload != payload.id()
            || self.payload_bytes != payload.bytes()
            || self.tokenizer != pin.contributor_catalog().pins().tokenizer
        {
            return Err(Code::StaleReference);
        }
        let mut contents = BTreeSet::new();
        let mut ids = BTreeSet::new();
        if !(1..=16).contains(&self.sources.len())
            || self.sources.iter().any(|source| {
                !contents.insert(source.content)
                    || !ids.insert(&source.id)
                    || !valid_source_id(&source.id)
                    || match self.provision {
                        Provision::Teacher => {
                            !lower_hex(&source.revision) || source.fetched.is_some()
                        }
                        Provision::Fetched => {
                            source.revision.is_empty()
                                || source.jsonl != [0; 32]
                                || source.provenance != [0; 32]
                                || source.transform.is_some()
                                || source.fetched.is_none()
                        }
                    }
                    || source.source_bytes == 0
                    || !(0.0 < source.weight && source.weight <= 1000.0)
                    || source.bytes == 0
                    || u128::from(source.bytes) > pin.edit_limits().ref_bytes
            })
        {
            return Err(Verification::ReviewInputs.refuse());
        }
        if self.budget.device_millis == 0
            || self.budget.device_millis > grant.device_millis
            || self.budget.memory_bytes == 0
            || self.budget.read_bytes == 0
        {
            return Err(Verification::Budget.refuse());
        }
        Ok(())
    }

    fn check_transform(&self, grant: &Grant) -> bool {
        match (
            self.provision,
            self.transform_version,
            self.budget.fetch_limits,
        ) {
            (_, 1, None) => true,
            (Provision::Fetched, 2, Some(limits)) => grant
                .fetch_limits
                .is_some_and(|approved| limits.within(approved)),
            _ => false,
        }
    }

    fn origin<'a, D>(
        &self,
        node: &'a Node,
        application: &ReadPin<'_, D>,
    ) -> Result<ReadPin<'a>, Code> {
        let at = application.at();
        let origin = self.origin.as_ref().map_or(at, |origin| At {
            height: origin.height,
            block_id: origin.block_id,
            ..at
        });
        if origin.height > at.height
            || application.ancestor(origin.height).map_err(|error| {
                Verification::BranchRead.context(crate::local::branch::read_code(&error))
            })? != origin
        {
            return Err(Code::StaleReference);
        }
        let pin = node
            .0
            .read_on(application.snapshot(), Select::At(origin))
            .map_err(|error| {
                Verification::BranchRead.context(crate::local::branch::read_code(&error))
            })?;
        if pin.release().point.model != self.parent_manifest
            || rules_at(&pin) != self.parent_rules
            || pin.contributor_catalog().pins() != application.contributor_catalog().pins()
        {
            return Err(Code::StaleReference);
        }
        Ok(pin)
    }

    fn check_teacher_sources(
        &self,
        contributor: &Root,
        entries: &[serde_json::Value],
    ) -> Result<(), Code> {
        for source in &self.sources {
            let entry = source_entry(entries, &source.id)?;
            if entry["url"] != format!("local:{}", source.id)
                || entry["origin"] != "teacher"
                || entry["revision"] != source.revision
                || entry["license"] != source.license
                || entry["size_bytes"] != source.source_bytes
            {
                return Err(Code::PermissionDenied);
            }
            check_source_policy(contributor, entry)?;
        }
        Ok(())
    }

    pub(in crate::local) fn input(&self, height: u64, input: Input) -> Option<ReviewedInput> {
        let Input::Data(digest) = input else {
            return None;
        };
        let source = self
            .sources
            .iter()
            .find(|source| source.content == digest)?;
        Some(ReviewedInput {
            provenance: Provenance::Reviewed {
                available_at: height,
            },
            bytes: Some(source.bytes),
        })
    }
}

fn rules_at<D>(pin: &ReadPin<'_, D>) -> Hash {
    pin.upgraded_rule_documents().map_or_else(
        || {
            pin.header()
                .map_or(pin.genesis().rules, |header| header.rules)
        },
        |(rules, _)| rules.hash(),
    )
}

fn source_entry<'a>(
    entries: &'a [serde_json::Value],
    id: &str,
) -> Result<&'a serde_json::Value, Code> {
    entries
        .iter()
        .find(|entry| entry["id"] == id && entry["status"] == "approved")
        .ok_or(Code::PermissionDenied)
}

fn valid_source_id(id: &str) -> bool {
    fn alnum(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }
    (1..=96).contains(&id.len())
        && id.bytes().next().is_some_and(alnum)
        && id.bytes().all(|byte| alnum(byte) || b"._-".contains(&byte))
}

fn lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_source_policy(contributor: &Root, entry: &serde_json::Value) -> Result<(), Code> {
    check_source_policy_for_size(contributor, entry, None)
}

fn check_source_policy_for_size(
    contributor: &Root,
    entry: &serde_json::Value,
    verified_bytes: Option<u64>,
) -> Result<(), Code> {
    match entry["decided_by"].as_str() {
        Some("human") => return Ok(()),
        Some("policy") => {}
        _ => return Err(Code::PermissionDenied),
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Policy {
        version: u8,
        licenses: Vec<String>,
        #[serde(default = "policy_origins")]
        origins: Vec<String>,
        max_bytes: Option<u64>,
    }
    fn policy_origins() -> Vec<String> {
        vec!["starter".into(), "proposed-by-agent".into()]
    }
    let raw = private::read(contributor, "source-policy.json", 2 << 20).map_err(storage)?;
    let policy: Policy =
        serde_json::from_slice(&raw).map_err(|_| Verification::PolicySchema.refuse())?;
    let license = entry["license"].as_str().ok_or(Code::PermissionDenied)?;
    let origin = entry["origin"].as_str().ok_or(Code::PermissionDenied)?;
    let origin_allowed = policy
        .origins
        .iter()
        .all(|origin| matches!(origin.as_str(), "teacher" | "starter" | "proposed-by-agent"))
        && policy.origins.iter().any(|allowed| allowed == origin);
    if policy.version != 1
        || !origin_allowed
        || license.trim().is_empty()
        || policy
            .licenses
            .iter()
            .any(|license| license.trim().is_empty() || license.len() > 64)
        || !policy
            .licenses
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(license))
        || policy.max_bytes.is_some_and(|max| {
            max == 0
                || verified_bytes
                    .or_else(|| entry["size_bytes"].as_u64())
                    .is_none_or(|size| size > max)
        })
    {
        return Err(Code::PermissionDenied);
    }
    Ok(())
}

/// Open the exact review the job owner recorded at this checked release.
pub(in crate::local) fn bound_review<D>(
    node: &Node,
    principal: &str,
    scope: Scope,
    pin: &ReadPin<'_, D>,
    payload: Reference,
) -> Result<Option<Review>, Code> {
    bound_staged(node, principal, scope, pin, payload)
        .map(|staged| staged.map(|staged| staged.review))
}

fn bound_staged<D>(
    node: &Node,
    principal: &str,
    scope: Scope,
    pin: &ReadPin<'_, D>,
    payload: Reference,
) -> Result<Option<Staged>, Code> {
    let Some(expected) = scope.teacher_review else {
        return Ok(None);
    };
    if node.checked_head()? != scope.at {
        return Err(Code::StaleReference);
    }
    let grant = node.13.grant(principal, scope.job.net)?;
    let staged = Staged::read(node, principal, &grant, pin, payload.id())?;
    if staged.digest != expected || staged.reference()? != payload {
        return Err(Code::StaleReference);
    }
    staged.review.check(
        principal,
        &grant,
        scope,
        pin,
        Reference::declared(
            "EditPayload",
            staged.review.payload_bytes,
            staged.review.payload,
        )?,
    )?;
    build::recheck(node, pin, &staged, Some(scope))?;
    Ok(Some(staged))
}
