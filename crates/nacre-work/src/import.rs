//! Contributor-side verification of a completed, supervised script run.
//!
//! The job owner supplies the approved record and the independent observations
//! from the isolated runner. In particular it authenticates the branch revision,
//! scopes every opener to the job and reviews the origin of opaque metadata.

use std::io::{self, Read};

use nacre_codec::{BoundedString, Encode, Hash, HashContext, Hasher, VarU64};
use nacre_edit::{EditPayload, Limits, Origin, Recipe};
use nacre_store::{PinnedVersion, Release};

use crate::run_log::{metadata_hash_bytes, public_run_log_len, var_len, verify_imported_run_log};
use crate::{APPROXIMATE_OPTIMIZER, Error, ReplayMetadata, Result, RunEvidence, commit_run_log};

pub mod model;

#[cfg(test)]
#[test]
fn model_read_cost_refuses_overflow() {
    assert!(matches!(
        model::read_cost(u128::MAX, 1),
        Err(Error::Limit("model work extent"))
    ));
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScriptOrigin {
    Reviewed,
    Fixture,
    Unverified,
    ModelAssisted,
    PrivateMetadata,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScriptObject {
    pub id: Hash,
    pub bytes: u64,
    pub origin: ScriptOrigin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScriptObjectKind {
    Program,
    Environment,
    Data,
    ProbeResult,
    Result,
    Payload,
    Log,
}

impl ScriptObjectKind {
    fn hasher(self, bytes: u64) -> Hasher {
        let api = match self {
            Self::Program => "ScriptProgram",
            Self::Environment => "ScriptEnvironment",
            Self::Result => "ScriptResult",
            Self::Payload => return Hasher::new(HashContext::EditPayload),
            Self::Data | Self::Log | Self::ProbeResult => {
                let mut h = Hasher::new(if self == Self::ProbeResult {
                    HashContext::ProbeResult
                } else {
                    HashContext::RecipeInput
                });
                h.update(&1u16.to_le_bytes());
                h.update(&VarU64(bytes).encode_to_vec());
                return h;
            }
        };
        let mut h = Hasher::new(HashContext::ApiObject);
        h.update(&VarU64(api.len() as u64).encode_to_vec());
        h.update(api.as_bytes());
        h
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScriptStep {
    Data(u64),
    Probe(u64),
}

/// The complete recipe fields, before applying inline limits. The enclosing
/// origin also classifies the method, settings, probe configs and locators.
/// Each listed reference occupies one ordered position, even on repeated use
/// of the same object. The steps preserve interleaving across the two lists.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScriptRecord {
    pub release: Release,
    pub revision: u64,
    pub origin: ScriptOrigin,
    pub program: ScriptObject,
    pub environment: ScriptObject,
    pub recipe: Recipe,
    pub data: Vec<ScriptObject>,
    pub probes: Vec<ScriptObject>,
    pub order: Vec<ScriptStep>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScriptOutput {
    pub result: ScriptObject,
    pub payload: ScriptObject,
}

/// Work charged to the caller, including repeated records and failed opens.
/// Rereads reserve the declared extent plus one byte for the EOF check.
/// Hash bytes count object bytes and settings and configs fed to digests,
/// excluding framing. Log bytes count the unpartitioned public records.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScriptAllowance {
    pub log_bytes: u128,
    pub storage_bytes: u128,
    pub reread_bytes: u128,
    pub hash_bytes: u128,
    pub opens: u128,
}

#[derive(Debug, Eq, PartialEq)]
pub struct VerifiedScript {
    output: ScriptOutput,
    origin: ScriptOrigin,
}

impl VerifiedScript {
    pub fn output(&self) -> ScriptOutput {
        self.output
    }

    pub fn origin(&self) -> ScriptOrigin {
        self.origin
    }
}

/// Construct the Script recipe from a reviewed record. The callback stages
/// immutable log objects in a caller-owned transaction. Install them only
/// after success and discard staged objects on error. Reopened verification
/// checks every record regardless of how the archive deduplicates writes.
pub fn archive_script_recipe(
    record: &ScriptRecord,
    limits: &Limits,
    allowance: &mut ScriptAllowance,
    mut stage: impl FnMut(Hash, &[u8]) -> Result<()>,
) -> Result<Recipe> {
    validate_record(record, limits)?;
    let recipe = &record.recipe;
    let Some(log) = prepare_log(recipe, limits)? else {
        return Ok(recipe.clone());
    };
    allowance.check(ScriptAllowance {
        log_bytes: log.length,
        storage_bytes: log.bytes,
        hash_bytes: add(log.bytes, log.metadata_bytes)?,
        ..ScriptAllowance::default()
    })?;
    allowance.debit(ScriptAllowance {
        log_bytes: log.length,
        hash_bytes: log.metadata_bytes,
        ..ScriptAllowance::default()
    })?;
    commit_run_log(recipe.clone(), log.evidence, limits, |id, bytes| {
        allowance.debit(ScriptAllowance {
            storage_bytes: bytes.len() as u128,
            hash_bytes: bytes.len() as u128,
            ..ScriptAllowance::default()
        })?;
        stage(id, bytes)
    })
}

/// Verify the observed record against the approved record of the job owner and check
/// all immutable objects after reopening them. Pass the revision from the
/// current checked branch, including when a detach reselects an old Release.
/// The opener enforces the principal, job, type and branch scope. Output is
/// a verification receipt for that scope. Publication has its own admission.
pub fn verify_script_artifact<R: Read>(
    pin: (&PinnedVersion, u64),
    approved: (&ScriptRecord, ScriptOutput),
    completed: (&ScriptRecord, ScriptOutput),
    limits: &Limits,
    allowance: &mut ScriptAllowance,
    mut open: impl FnMut(ScriptObjectKind, Hash) -> Result<Option<R>>,
) -> Result<VerifiedScript> {
    let (version, revision) = pin;
    let (expected, intended) = approved;
    let (record, output) = completed;
    if record.release != *version.release() || expected.release != *version.release() {
        return Err(Error::Invalid("script release"));
    }
    if record.revision != revision || expected.revision != revision {
        return Err(Error::Invalid("script revision"));
    }
    check_origin(record.origin, expected.origin)?;
    if record.origin != expected.origin {
        return Err(Error::Invalid("script origin"));
    }
    validate_record(expected, limits)?;
    check_origin(output.result.origin, record.origin)?;
    check_origin(output.payload.origin, record.origin)?;
    check_agreement(expected, record)?;
    if output.result != intended.result {
        return Err(Error::Invalid("script intended result"));
    }
    if output.payload != intended.payload {
        return Err(Error::Invalid("script intended payload"));
    }
    if u128::from(output.payload.bytes) > limits.payload_bytes {
        return Err(Error::Limit("script payload bytes"));
    }

    let log = prepare_log(&expected.recipe, limits)?;
    if let Some(log) = &log {
        let metadata_bytes = mul(log.metadata_bytes, 2)?;
        // The payload provides the claimed root.
        let mut demand = read_cost(
            add(log.bytes, output.payload.bytes.into())?,
            add(log.records, 1)?,
        )?;
        demand.log_bytes = log.length;
        demand.hash_bytes = add(demand.hash_bytes, add(log.bytes, metadata_bytes)?)?;
        allowance.check(demand)?;
        allowance.debit(ScriptAllowance {
            log_bytes: log.length,
            hash_bytes: metadata_bytes,
            ..ScriptAllowance::default()
        })?;
    }
    let edit = read_object(
        &mut open,
        ScriptObjectKind::Payload,
        output.payload,
        allowance,
        |reader| {
            Ok(EditPayload::read_sized(
                reader,
                output.payload.bytes,
                limits,
            )?)
        },
    )?;
    let recipe_error = "script payload recipe";
    if let Some(log) = log {
        // Reserve the canonical rebuild hashes before constructing the index.
        allowance.debit(ScriptAllowance {
            hash_bytes: log.bytes,
            ..ScriptAllowance::default()
        })?;
        verify_imported_run_log(
            &edit.recipe,
            &expected.recipe,
            log.evidence,
            limits,
            log.length,
            recipe_error,
            |id, size| {
                allowance.debit(read_cost(size as u128, 1)?)?;
                read_log_record(
                    open(ScriptObjectKind::Log, id)?,
                    size,
                    "missing script log record",
                    "trailing script object bytes",
                )
            },
        )?;
    } else if edit.recipe != expected.recipe {
        return Err(Error::Invalid(recipe_error));
    }

    for (kind, object) in [
        (ScriptObjectKind::Program, record.program),
        (ScriptObjectKind::Environment, record.environment),
    ]
    .into_iter()
    .chain(
        record
            .data
            .iter()
            .copied()
            .map(|r| (ScriptObjectKind::Data, r)),
    )
    .chain(
        record
            .probes
            .iter()
            .copied()
            .map(|r| (ScriptObjectKind::ProbeResult, r)),
    )
    .chain([(ScriptObjectKind::Result, output.result)])
    {
        read_object(&mut open, kind, object, allowance, |reader| {
            io::copy(reader, &mut io::sink())?;
            Ok(())
        })?;
    }
    Ok(VerifiedScript {
        output,
        origin: record.origin,
    })
}

fn check_origin(origin: ScriptOrigin, run: ScriptOrigin) -> Result<()> {
    match origin {
        ScriptOrigin::Reviewed => Ok(()),
        ScriptOrigin::Fixture if run == ScriptOrigin::Fixture => Ok(()),
        ScriptOrigin::Fixture => Err(Error::Invalid("script fixture input")),
        ScriptOrigin::Unverified => Err(Error::Invalid("script unverified origin")),
        ScriptOrigin::ModelAssisted => Err(Error::Invalid("script model use")),
        ScriptOrigin::PrivateMetadata => Err(Error::Invalid("script private metadata")),
    }
}

fn check_agreement(expected: &ScriptRecord, record: &ScriptRecord) -> Result<()> {
    let a = &expected.recipe;
    let b = &record.recipe;
    for (matches, field) in [
        (a.contributor == b.contributor, "script builder"),
        (expected.program == record.program, "script program"),
        (
            expected.environment == record.environment,
            "script environment",
        ),
        (
            a.data == b.data && expected.data == record.data,
            "script data inventory",
        ),
        (
            a.probes == b.probes && expected.probes == record.probes,
            "script probes",
        ),
        (a.method == b.method, "script method"),
        (
            a.optimizer == b.optimizer && a.settings == b.settings,
            "script optimizer settings",
        ),
        (a.seed == b.seed, "script seed"),
        (expected.order == record.order, "script execution order"),
    ] {
        if !matches {
            return Err(Error::Invalid(field));
        }
    }
    Ok(())
}

fn validate_record(record: &ScriptRecord, limits: &Limits) -> Result<()> {
    limits.validate()?;
    check_origin(record.origin, record.origin)?;
    let recipe = &record.recipe;
    let Origin::Script { .. } = &recipe.contributor else {
        return Err(Error::Invalid("script model use"));
    };
    if recipe.method.starts_with("log/") {
        return Err(Error::Invalid("script method uses reserved log prefix"));
    }
    if recipe.optimizer == APPROXIMATE_OPTIMIZER
        && ReplayMetadata::decode_settings(&recipe.settings)?.seed != recipe.seed
    {
        return Err(Error::Invalid("script seed"));
    }
    check_origin(record.program.origin, record.origin)?;
    check_origin(record.environment.origin, record.origin)?;
    if recipe.data.len() != record.data.len() || recipe.probes.len() != record.probes.len() {
        return Err(Error::Invalid("script reference inventory"));
    }
    for (object, id) in record
        .data
        .iter()
        .zip(recipe.data.iter().map(|r| r.content_hash))
        .chain(
            record
                .probes
                .iter()
                .zip(recipe.probes.iter().map(|r| r.result_hash)),
        )
    {
        check_origin(object.origin, record.origin)?;
        if object.id != id {
            return Err(Error::Invalid("script reference digest"));
        }
        if u128::from(object.bytes) > limits.ref_bytes {
            return Err(Error::Limit("recipe reference bytes"));
        }
    }
    let (mut data, mut probes) = (0, 0);
    for step in &record.order {
        let (index, next, count) = match *step {
            ScriptStep::Data(i) => (i, &mut data, record.data.len()),
            ScriptStep::Probe(i) => (i, &mut probes, record.probes.len()),
        };
        if u128::from(index) >= count as u128 || index != *next {
            return Err(Error::Invalid("script execution order"));
        }
        *next += 1;
    }
    if data as u128 != record.data.len() as u128 || probes as u128 != record.probes.len() as u128 {
        return Err(Error::Invalid("script execution order"));
    }

    Ok(())
}

fn validate_log_text(recipe: &Recipe, builder_id: &str) -> Result<()> {
    for value in [builder_id, &recipe.method, &recipe.optimizer]
        .into_iter()
        .chain(recipe.probes.iter().map(|p| p.name.as_str()))
        .chain(recipe.data.iter().flat_map(|d| {
            [Some(d.license.as_str()), d.locator.as_deref()]
                .into_iter()
                .flatten()
        }))
    {
        if value.is_empty() {
            return Err(Error::Invalid("script empty text"));
        }
        // The codec owns the Unicode normalization rule. Off-chain fields
        // can exceed their inline limits, so the copy is fallible.
        let mut copy = String::new();
        copy.try_reserve_exact(value.len())
            .map_err(|_| Error::Limit("script text allocation"))?;
        copy.push_str(value);
        BoundedString::<{ usize::MAX }>::new(copy)?;
    }
    Ok(())
}

fn require(remaining: u128, demand: u128, label: &'static str) -> Result<()> {
    if demand > remaining {
        return Err(Error::Limit(label));
    }
    Ok(())
}

impl ScriptAllowance {
    fn check(&self, demand: Self) -> Result<()> {
        require(self.log_bytes, demand.log_bytes, "script log bytes")?;
        require(
            self.storage_bytes,
            demand.storage_bytes,
            "script storage bytes",
        )?;
        require(
            self.reread_bytes,
            demand.reread_bytes,
            "script reread bytes",
        )?;
        require(self.hash_bytes, demand.hash_bytes, "script hash bytes")?;
        require(self.opens, demand.opens, "script object opens")
    }

    fn debit(&mut self, demand: Self) -> Result<()> {
        self.check(demand)?;
        self.log_bytes -= demand.log_bytes;
        self.storage_bytes -= demand.storage_bytes;
        self.reread_bytes -= demand.reread_bytes;
        self.hash_bytes -= demand.hash_bytes;
        self.opens -= demand.opens;
        Ok(())
    }
}

fn read_cost(bytes: u128, records: u128) -> Result<ScriptAllowance> {
    Ok(ScriptAllowance {
        reread_bytes: add(bytes, records)?,
        hash_bytes: bytes,
        opens: records,
        ..ScriptAllowance::default()
    })
}

struct HashReader<R> {
    input: R,
    hash: Hasher,
}

impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

fn read_object<R: Read, T>(
    open: &mut impl FnMut(ScriptObjectKind, Hash) -> Result<Option<R>>,
    kind: ScriptObjectKind,
    object: ScriptObject,
    allowance: &mut ScriptAllowance,
    read: impl FnOnce(&mut HashReader<io::Take<&mut R>>) -> Result<T>,
) -> Result<T> {
    allowance.debit(read_cost(u128::from(object.bytes), 1)?)?;
    let mut input = open(kind, object.id)?.ok_or(Error::Invalid("missing script object"))?;
    let mut reader = HashReader {
        input: (&mut input).take(object.bytes),
        hash: kind.hasher(object.bytes),
    };
    let value = read(&mut reader)?;
    if reader.input.limit() != 0 {
        return Err(Error::Invalid("short script object"));
    }
    if reader.hash.finalize() != object.id {
        return Err(Error::Invalid("script object digest"));
    }
    check_eof(&mut input)?;
    Ok(value)
}

fn check_eof(mut input: impl Read) -> Result<()> {
    match input.read_exact(&mut [0]) {
        Ok(()) => return Err(Error::Invalid("trailing script object bytes")),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn read_log_record<R: Read>(
    input: Option<R>,
    size: usize,
    missing: &'static str,
    trailing: &'static str,
) -> Result<Vec<u8>> {
    let mut file = input.ok_or(Error::Invalid(missing))?;
    let mut bytes = vec![0; size];
    file.read_exact(&mut bytes)?;
    match file.read_exact(&mut [0]) {
        Ok(()) => Err(Error::Invalid(trailing)),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(bytes),
        Err(error) => Err(error.into()),
    }
}

struct ScriptLog<'a> {
    evidence: RunEvidence<'a>,
    length: u128,
    bytes: u128,
    records: u128,
    metadata_bytes: u128,
}

fn prepare_log<'a>(recipe: &'a Recipe, limits: &Limits) -> Result<Option<ScriptLog<'a>>> {
    match recipe.encode(limits) {
        Ok(_) => return Ok(None),
        Err(nacre_edit::Error::Limit("count" | "string bytes" | "encoded bytes")) => {}
        Err(error) => return Err(error.into()),
    }
    let Origin::Script { builder_id } = &recipe.contributor else {
        return Err(Error::Invalid("script model use"));
    };
    let length = public_run_log_len(recipe);
    let (bytes, records) = script_log_extent(length, limits)?;
    validate_log_text(recipe, builder_id)?;
    require(
        limits.text_bytes,
        builder_id.len() as u128,
        "recipe text bytes",
    )?;
    require(limits.settings_bytes, 32, "recipe settings bytes")?;
    Ok(Some(ScriptLog {
        evidence: RunEvidence::Script { builder_id },
        length,
        bytes,
        records,
        metadata_bytes: metadata_hash_bytes(recipe),
    }))
}

fn overflow() -> Error {
    Error::Limit("script log extent")
}

fn add(a: u128, b: u128) -> Result<u128> {
    a.checked_add(b).ok_or_else(overflow)
}

fn mul(a: u128, b: u128) -> Result<u128> {
    a.checked_mul(b).ok_or_else(overflow)
}

/// Preflight the exact raw archive demand before commit_run_log starts
/// hashing or staging. Its streaming pass emits each full fanout and its
/// final pass appends the remaining right spine in order.
///
/// Returns (stored bytes, emitted records), counting each emission before
/// archive deduplication. Use this to reserve archive space for a known
/// raw stream extent.
pub fn script_log_extent(length: u128, limits: &Limits) -> Result<(u128, u128)> {
    limits.validate()?;
    let reference = limits.ref_bytes;
    if reference < 68 {
        return Err(Error::Limit("run log index record"));
    }
    let leaf = reference.min(1 << 20) - 3;
    let fanout = ((reference - 5) / 32).clamp(2, 1024);
    let mut count = length.div_ceil(leaf);
    let mut records = count;
    let mut bytes = add(length, mul(count, 3)?)?;
    let mut carry = 0;
    let mut level = 0;
    loop {
        let full = count / fanout;
        let remaining = count % fanout + carry;
        let index_size = |n: u128| 3 + var_len(n as u64) + 32 * n;
        bytes = add(bytes, mul(full, index_size(fanout))?)?;
        records = add(records, full)?;
        let top = full == 0;
        if (remaining > 0 || top) && !(top && level > 0 && remaining == 1) {
            bytes = add(bytes, index_size(remaining))?;
            records = add(records, 1)?;
            carry = 1;
        }
        if top {
            return Ok((bytes, records));
        }
        count = full;
        level += 1;
    }
}
