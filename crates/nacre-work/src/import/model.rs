//! Contributor-side verification of model artifacts against isolated provider evidence.
//!
//! The job owner supplies the approved binding, an independently retained
//! attempt ledger, and the receipt from the isolated transport. It reviews
//! opaque recipe fields and provider IDs for private material before import.

use std::{
    collections::HashSet,
    io::{self, Read},
};

use nacre_codec::{BoundedString, Encode, Hash, HashContext, Hasher, VarU64};
use nacre_edit::{EditPayload, Limits, Origin, Recipe};

use crate::run_log::{
    metadata_hash_bytes, public_run_log_len, sized_len, var_len, verify_imported_run_log,
};
use crate::{Error, Result, RunEvidence, commit_model_run_log, script_log_extent};

use super::read_log_record;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Job {
    pub id: Hash,
    pub principal: Hash,
    pub grant: Hash,
    pub network: u32,
    pub fork: u32,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub job: Job,
    /// Exact profile selected by the operator's checked roster.
    pub model_id: &'a str,
    pub endpoint: &'a str,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Metadata {
    Fixture,
    Reviewed,
    Unreviewed,
    Private,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Outcome {
    Completed,
    ProviderFailed,
    Unresolved,
}

/// The transport's private evidence. The owner retains the original records,
/// including metering and any unresolved attempts, in its private journal.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Attempt<'a> {
    pub job: Job,
    pub number: u64,
    pub retry_of: Option<u64>,
    pub request: Hash,
    pub request_id: Option<&'a str>,
    pub response: Option<Hash>,
    pub outcome: Outcome,
}

pub struct Evidence<'a> {
    pub binding: Binding<'a>,
    pub attempts: &'a [Attempt<'a>],
    /// Review of the provider metadata, including every returned ID.
    pub metadata: Metadata,
}

pub struct Record<'a> {
    pub approved: Binding<'a>,
    pub receipt: Evidence<'a>,
    pub ledger: Evidence<'a>,
    /// Full ordered recipe before applying inline limits.
    pub recipe: &'a Recipe,
    pub metadata: Metadata,
    pub probe_bytes: &'a [u64],
    pub data_bytes: &'a [u64],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectRef {
    pub id: Hash,
    pub bytes: u64,
}

/// The job owner checks and supplies the intended output and independent
/// completion. The response hash uses the isolated provider's digest.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Artifact<'a> {
    pub binding: Binding<'a>,
    pub attempt: u64,
    pub response: Hash,
    pub payload: ObjectRef,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Object {
    Data,
    ProbeResult,
    Log,
    Payload,
}

/// Caller-local verification and archive demand. Provider call authority
/// remains with the isolated runner. Rereads reserve one EOF byte per open.
/// Hash bytes include indexed settings and probe configs, excluding framing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Allowance {
    pub records: u128,
    pub recipe_bytes: u128,
    pub storage_bytes: u128,
    pub reread_bytes: u128,
    pub hash_bytes: u128,
    pub opens: u128,
}

impl Allowance {
    fn check(&self, demand: Self) -> Result<()> {
        for (left, needed, label) in [
            (self.records, demand.records, "model records"),
            (self.recipe_bytes, demand.recipe_bytes, "model recipe bytes"),
            (
                self.storage_bytes,
                demand.storage_bytes,
                "model storage bytes",
            ),
            (self.reread_bytes, demand.reread_bytes, "model reread bytes"),
            (self.hash_bytes, demand.hash_bytes, "model hash bytes"),
            (self.opens, demand.opens, "model object opens"),
        ] {
            require(left, needed, label)?;
        }
        Ok(())
    }

    fn debit(&mut self, demand: Self) -> Result<()> {
        self.check(demand)?;
        self.records -= demand.records;
        self.recipe_bytes -= demand.recipe_bytes;
        self.storage_bytes -= demand.storage_bytes;
        self.reread_bytes -= demand.reread_bytes;
        self.hash_bytes -= demand.hash_bytes;
        self.opens -= demand.opens;
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct VerifiedModel {
    payload: ObjectRef,
    fixture: bool,
}

impl VerifiedModel {
    pub fn payload(&self) -> ObjectRef {
        self.payload
    }

    pub fn is_fixture(&self) -> bool {
        self.fixture
    }
}

/// Stage canonical log records in a caller-owned transaction. Discard its
/// staging on any error. The private attempt ledger stays with the job owner.
pub fn archive_model_recipe(
    record: &Record<'_>,
    limits: &Limits,
    allowance: &mut Allowance,
    mut stage: impl FnMut(Hash, &[u8]) -> Result<()>,
) -> Result<Recipe> {
    let Some(length) = prepare(record, limits, allowance)? else {
        return Ok(record.recipe.clone());
    };
    let (storage_bytes, _) = script_log_extent(length, limits)?;
    let stage_cost = |bytes| Allowance {
        storage_bytes: bytes,
        hash_bytes: bytes,
        ..Allowance::default()
    };
    let metadata_bytes = metadata_hash_bytes(record.recipe);
    allowance.check(Allowance {
        storage_bytes,
        hash_bytes: checked_add(storage_bytes, metadata_bytes)?,
        ..Allowance::default()
    })?;
    allowance.debit(Allowance {
        hash_bytes: metadata_bytes,
        ..Allowance::default()
    })?;

    let recipe = record.recipe;
    let input = Recipe {
        method: recipe.method.clone(),
        probes: recipe.probes.clone(),
        data: recipe.data.clone(),
        optimizer: recipe.optimizer.clone(),
        settings: recipe.settings.clone(),
        seed: recipe.seed,
        contributor: Origin::Model {
            model_id: record.approved.model_id.to_owned(),
            requests: Vec::new(),
        },
    };
    commit_model_run_log(
        input,
        record.ledger.attempts.len() as u64,
        verified_ids(record).map(|id| Ok(id.to_owned())),
        limits,
        |id, bytes| {
            allowance.debit(stage_cost(bytes.len() as u128))?;
            stage(id, bytes)
        },
    )
}

/// Verify the payload recipe and reopen all referenced immutable objects
/// in the approved job scope. The opener is scoped by the job owner.
pub fn verify_model_artifact<R: Read>(
    record: &Record<'_>,
    intended: Artifact<'_>,
    completed: Artifact<'_>,
    limits: &Limits,
    allowance: &mut Allowance,
    mut open: impl FnMut(Object, Hash) -> Result<Option<R>>,
) -> Result<VerifiedModel> {
    check_binding(record.approved, intended.binding)?;
    check_binding(record.approved, completed.binding)?;
    if intended.attempt != completed.attempt || intended.response != completed.response {
        return Err(Error::Invalid("model artifact response"));
    }
    if intended.payload != completed.payload {
        return Err(Error::Invalid("model intended payload"));
    }
    let payload = completed.payload;
    require(
        limits.payload_bytes,
        payload.bytes.into(),
        "model payload bytes",
    )?;
    let log = prepare(record, limits, allowance)?;
    let selected = completed
        .attempt
        .checked_sub(1)
        .and_then(|i| usize::try_from(i).ok())
        .and_then(|i| record.receipt.attempts.get(i));
    if !selected.is_some_and(|row| {
        row.outcome == Outcome::Completed && row.response == Some(completed.response)
    }) {
        return Err(Error::Invalid("model provider response"));
    }

    let inputs = || {
        record
            .recipe
            .data
            .iter()
            .zip(record.data_bytes)
            .map(|(r, &bytes)| {
                (
                    Object::Data,
                    ObjectRef {
                        id: r.content_hash,
                        bytes,
                    },
                )
            })
            .chain(
                record
                    .recipe
                    .probes
                    .iter()
                    .zip(record.probe_bytes)
                    .map(|(r, &bytes)| {
                        (
                            Object::ProbeResult,
                            ObjectRef {
                                id: r.result_hash,
                                bytes,
                            },
                        )
                    }),
            )
    };
    let (log_bytes, log_records, log_hash_bytes) = if let Some(length) = log {
        let (bytes, records) = script_log_extent(length, limits)?;
        // Both verification passes hash the metadata. Reopening already
        // counts each record hash in read_cost.
        let hashes = checked_add(bytes, 2 * metadata_hash_bytes(record.recipe))?;
        (bytes, records, hashes)
    } else {
        (0, 0, 0)
    };
    let (bytes, count) = inputs().try_fold(
        (
            checked_add(log_bytes, payload.bytes.into())?,
            checked_add(log_records, 1)?,
        ),
        |(bytes, count), (_, reference)| {
            Ok::<_, Error>((
                checked_add(bytes, reference.bytes.into())?,
                checked_add(count, 1)?,
            ))
        },
    )?;
    let mut demand = read_cost(bytes, count)?;
    demand.hash_bytes = checked_add(demand.hash_bytes, log_hash_bytes)?;
    allowance.check(demand)?;
    let edit = read_object(&mut open, Object::Payload, payload, allowance, |reader| {
        Ok(EditPayload::read_sized(reader, payload.bytes, limits)?)
    })?;
    let recipe_error = "model payload recipe";
    if let Some(length) = log {
        allowance.debit(Allowance {
            hash_bytes: log_hash_bytes,
            ..Allowance::default()
        })?;
        let requests: Vec<_> = verified_ids(record).map(str::to_owned).collect();
        verify_imported_run_log(
            &edit.recipe,
            record.recipe,
            RunEvidence::Model {
                model_id: record.approved.model_id,
                requests: &requests,
            },
            limits,
            length,
            recipe_error,
            |id, size| {
                allowance.debit(read_cost(size as u128, 1)?)?;
                read_log_record(
                    open(Object::Log, id)?,
                    size,
                    "missing model log record",
                    "trailing model object bytes",
                )
            },
        )?;
    } else if edit.recipe != *record.recipe {
        return Err(Error::Invalid(recipe_error));
    }
    for (kind, reference) in inputs() {
        read_object(&mut open, kind, reference, allowance, |reader| {
            io::copy(reader, &mut io::sink())?;
            Ok(())
        })?;
    }
    Ok(VerifiedModel {
        payload,
        fixture: record.metadata == Metadata::Fixture,
    })
}

fn check_binding(approved: Binding<'_>, observed: Binding<'_>) -> Result<()> {
    for (agrees, field) in [
        (approved.job == observed.job, "model job scope"),
        (approved.model_id == observed.model_id, "model profile"),
        (approved.endpoint == observed.endpoint, "model endpoint"),
    ] {
        if !agrees {
            return Err(Error::Invalid(field));
        }
    }
    Ok(())
}

fn prepare(
    record: &Record<'_>,
    limits: &Limits,
    allowance: &mut Allowance,
) -> Result<Option<u128>> {
    limits.validate()?;
    match record.metadata {
        Metadata::Fixture | Metadata::Reviewed
            if record.receipt.metadata == record.metadata
                && record.ledger.metadata == record.metadata => {}
        _ => return Err(Error::Invalid("model metadata review")),
    }
    check_binding(record.approved, record.receipt.binding)?;
    check_binding(record.approved, record.ledger.binding)?;

    let recipe = record.recipe;
    let Origin::Model { model_id, requests } = &recipe.contributor else {
        return Err(Error::Invalid("model origin"));
    };
    if model_id != record.approved.model_id {
        return Err(Error::Invalid("model profile"));
    }
    if recipe.method.starts_with("log/") {
        return Err(Error::Invalid("model method uses reserved log prefix"));
    }
    if requests.is_empty()
        || requests.len() != record.receipt.attempts.len()
        || requests.len() != record.ledger.attempts.len()
    {
        return Err(Error::Invalid("model request count"));
    }
    if recipe.data.len() != record.data_bytes.len()
        || recipe.probes.len() != record.probe_bytes.len()
    {
        return Err(Error::Invalid("model reference inventory"));
    }
    let records = [
        requests.len(),
        record.ledger.attempts.len(),
        recipe.data.len(),
        recipe.probes.len(),
    ]
    .into_iter()
    .try_fold(1, |count, n| checked_add(count, n as u128))?;
    allowance.debit(Allowance {
        records,
        ..Allowance::default()
    })?;
    allowance.debit(Allowance {
        recipe_bytes: recipe_len(recipe, model_id, requests),
        ..Allowance::default()
    })?;

    for &bytes in record.probe_bytes.iter().chain(record.data_bytes) {
        require(limits.ref_bytes, bytes.into(), "recipe reference bytes")?;
    }
    require(
        limits.text_bytes,
        model_id.len() as u128,
        "recipe text bytes",
    )?;
    let mut ids = HashSet::new();
    ids.try_reserve(requests.len())
        .map_err(|_| Error::Limit("model request allocation"))?;
    let mut previous: Option<&Attempt<'_>> = None;
    for ((attempt, saved), request) in record
        .receipt
        .attempts
        .iter()
        .zip(record.ledger.attempts)
        .zip(requests)
    {
        if attempt != saved {
            return Err(Error::Invalid("model attempt ledger"));
        }
        let number = previous.map_or(Some(1), |p| p.number.checked_add(1));
        if attempt.job != record.approved.job || Some(attempt.number) != number {
            return Err(Error::Invalid("model attempt order"));
        }
        if attempt.outcome == Outcome::Unresolved || attempt.response.is_none() {
            return Err(Error::Invalid("model unresolved attempt"));
        }
        if let Some(retry) = attempt.retry_of
            && !previous.is_some_and(|p| {
                p.number == retry
                    && p.request == attempt.request
                    && p.outcome == Outcome::ProviderFailed
            })
        {
            return Err(Error::Invalid("model retry"));
        }
        if attempt.request_id != Some(request.as_str()) || !ids.insert(request.as_str()) {
            return Err(Error::Invalid("model request ID"));
        }
        // Check each authenticated request ID under the active text rule.
        require(
            limits.text_bytes,
            request.len() as u128,
            "recipe text bytes",
        )?;
        check_text(request)?;
        previous = Some(attempt);
    }
    for value in [model_id.as_str(), &recipe.method, &recipe.optimizer]
        .into_iter()
        .chain(recipe.probes.iter().map(|p| p.name.as_str()))
        .chain(recipe.data.iter().flat_map(|d| {
            [Some(d.license.as_str()), d.locator.as_deref()]
                .into_iter()
                .flatten()
        }))
    {
        check_text(value)?;
    }

    match recipe.encode(limits) {
        Ok(_) => Ok(None),
        Err(nacre_edit::Error::Limit("count" | "string bytes" | "encoded bytes")) => {
            require(limits.settings_bytes, 32, "recipe settings bytes")?;
            Ok(Some(public_run_log_len(recipe)))
        }
        Err(error) => Err(error.into()),
    }
}

fn check_text(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::Invalid("model empty text"));
    }
    let mut copy = String::new();
    copy.try_reserve_exact(value.len())
        .map_err(|_| Error::Limit("model text allocation"))?;
    copy.push_str(value);
    BoundedString::<{ usize::MAX }>::new(copy)?;
    Ok(())
}

// Called only after prepare has matched every ledger ID to the recipe.
fn verified_ids<'a>(record: &'a Record<'_>) -> impl Iterator<Item = &'a str> {
    record
        .ledger
        .attempts
        .iter()
        .map(|attempt| attempt.request_id.expect("verified provider ID"))
}

// Charge the full recipe wire extent, including metadata omitted from the log.
fn recipe_len(recipe: &Recipe, model_id: &str, requests: &[String]) -> u128 {
    let mut length = 2 + sized_len(recipe.method.len()) + var_len(recipe.probes.len() as u64);
    for probe in &recipe.probes {
        length += sized_len(probe.name.len()) + sized_len(probe.config.len()) + 32;
    }
    length += var_len(recipe.data.len() as u64);
    for data in &recipe.data {
        length += 32 + sized_len(data.license.len()) + 1;
        if let Some(locator) = &data.locator {
            length += sized_len(locator.len());
        }
    }
    length
        + sized_len(recipe.optimizer.len())
        + sized_len(recipe.settings.len())
        + 32
        + 1
        + sized_len(model_id.len())
        + var_len(requests.len() as u64)
        + requests.iter().map(|id| sized_len(id.len())).sum::<u128>()
}

fn require(left: u128, needed: u128, label: &'static str) -> Result<()> {
    if needed > left {
        return Err(Error::Limit(label));
    }
    Ok(())
}

fn checked_add(a: u128, b: u128) -> Result<u128> {
    a.checked_add(b).ok_or(Error::Limit("model work extent"))
}

pub(super) fn read_cost(bytes: u128, count: u128) -> Result<Allowance> {
    Ok(Allowance {
        reread_bytes: checked_add(bytes, count)?,
        hash_bytes: bytes,
        opens: count,
        ..Allowance::default()
    })
}

struct HashReader<R> {
    reader: R,
    hash: Hasher,
}

impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let n = self.reader.read(output)?;
        self.hash.update(&output[..n]);
        Ok(n)
    }
}

fn read_object<R: Read, T>(
    open: &mut impl FnMut(Object, Hash) -> Result<Option<R>>,
    kind: Object,
    reference: ObjectRef,
    allowance: &mut Allowance,
    read: impl FnOnce(&mut HashReader<io::Take<&mut R>>) -> Result<T>,
) -> Result<T> {
    allowance.debit(read_cost(reference.bytes.into(), 1)?)?;
    let mut input = open(kind, reference.id)?.ok_or(Error::Invalid("missing model object"))?;
    let hash = match kind {
        Object::Data => data_hasher(reference.bytes),
        Object::ProbeResult => reference_hasher(HashContext::ProbeResult, reference.bytes),
        Object::Payload => Hasher::new(HashContext::EditPayload),
        Object::Log => unreachable!("checked by the run log verifier"),
    };
    let mut reader = HashReader {
        reader: (&mut input).take(reference.bytes),
        hash,
    };
    let value = read(&mut reader)?;
    if reader.reader.limit() != 0 {
        return Err(Error::Invalid("short model object"));
    }
    if reader.hash.finalize() != reference.id {
        return Err(Error::Invalid("model object digest"));
    }
    check_eof(input)?;
    Ok(value)
}

/// Hash the exact bytes of an inline recipe's referenced training stream.
pub fn data_hasher(bytes: u64) -> Hasher {
    reference_hasher(HashContext::RecipeInput, bytes)
}

fn reference_hasher(context: HashContext, bytes: u64) -> Hasher {
    let mut hash = Hasher::new(context);
    hash.update(&1u16.to_le_bytes());
    hash.update(&VarU64(bytes).encode_to_vec());
    hash
}

fn check_eof(mut reader: impl Read) -> Result<()> {
    match reader.read_exact(&mut [0]) {
        Ok(()) => Err(Error::Invalid("trailing model object bytes")),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
        Err(error) => Err(error.into()),
    }
}
