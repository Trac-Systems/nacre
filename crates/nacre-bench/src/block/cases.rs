//! Read-only block case measurements for a frozen private archive.
//!
//! The version-1 case JSON pins the genesis, source revision, head, selected
//! split ID, replacement revision, block and request index. The corpus
//! contains the definition files and retained `archive/` and `tokenizer/`
//! directories. An independently supplied `expected` object describes the
//! local result. Proof service measurements remain unavailable until the
//! private service exports their counters.

use std::{
    cell::Cell,
    fs,
    io::{self, Read as _},
    num::NonZeroU64,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    sync::Arc,
    time::{Duration, Instant},
};

use nacre_codec::{Decode, Encode, Hash, HashContext, ListProof, Network, h, merkle_root_iter};
use nacre_exam::{CatalogReadBudget, ObjectKey, ObjectKind, StageUsage};
use nacre_model::Profile;
use nacre_order::{
    BlockHeader,
    node::{BranchSnapshot, Coordinator, Failure, ReadPin, ScoreSide, Select, TransactionBudget},
};
use nacre_p2p::{
    Find, Inv, Net,
    gossip::transport_hasher,
    sample::{
        ComparisonContext, SampleHeader, encode_part_prefix, part_proof_length, verify_comparison,
        verify_part,
    },
};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value, json};

use super::{
    Corpus, DefinitionFiles, Error as CorpusError, Pin, Scratch, content_name, owner_length,
    producer,
};
use crate::{Shape, emit, hex};

mod follow;
mod scored;

pub const PROOF_TARGET: Duration = Duration::from_secs(480);
pub const REACTION_TARGET: Duration = Duration::from_secs(2400);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Deadline {
    Caller,
    Proof,
    Reaction,
}

/// The proof and reaction clocks have separate origins. Reaching either
/// exclusive end is a miss even if the operation returned a result.
pub fn deadline(
    caller: Duration,
    caller_elapsed: Duration,
    proof_elapsed: Duration,
    reaction_elapsed: Duration,
) -> Option<Deadline> {
    [
        (Deadline::Reaction, reaction_elapsed, REACTION_TARGET),
        (Deadline::Proof, proof_elapsed, PROOF_TARGET),
        (Deadline::Caller, caller_elapsed, caller),
    ]
    .into_iter()
    .find_map(|(kind, elapsed, limit)| (elapsed >= limit).then_some(kind))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Role {
    Producer,
    Follower,
    Inspection,
    Item,
    Sample,
    Comparison,
    Proof,
}

impl Role {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "producer" => Self::Producer,
            "follower" => Self::Follower,
            "inspection" => Self::Inspection,
            "item" => Self::Item,
            "sample" => Self::Sample,
            "comparison" => Self::Comparison,
            "proof" => Self::Proof,
            _ => return None,
        })
    }

    fn scope(self) -> &'static str {
        match self {
            Self::Producer => "ordinary_preparation",
            Self::Follower => "isolated_follow",
            Self::Inspection => "archive_inspection",
            Self::Item => "local_item_check",
            Self::Sample => "local_part_membership",
            Self::Comparison => "local_comparison_construction",
            Self::Proof => "private_proof_service",
        }
    }
}

#[derive(Debug)]
enum Error {
    Case(&'static str),
    Unavailable(&'static str),
    Timeout(Deadline),
    ByteBudget {
        resource: &'static str,
        required: u64,
        available: u64,
    },
    ResultMismatch(String),
    Producer(producer::Error),
    Follower(super::follower::Error),
    Owner(Failure),
    Corpus(CorpusError),
    Io(io::Error),
    Json(serde_json::Error),
}

impl Error {
    fn code(&self) -> &'static str {
        match self {
            Self::Case(_) => "invalid_case",
            Self::Unavailable(_) => "unavailable",
            Self::Timeout(_) => "timeout",
            Self::ByteBudget { .. } => "byte_budget",
            Self::ResultMismatch(_) => "result_mismatch",
            Self::Producer(producer::Error::Interrupted(producer::Interruption::Deadline)) => {
                "timeout"
            }
            Self::Producer(producer::Error::InputSizeOverflow)
            | Self::Corpus(CorpusError::Overflow) => "size_overflow",
            Self::Producer(_) => "producer_failure",
            Self::Follower(error) => {
                use super::follower::Error as FollowError;
                match error {
                    FollowError::Unavailable(_) => "unavailable",
                    FollowError::Deadline { .. } => "timeout",
                    FollowError::OwnerResource(_) | FollowError::Resource { .. } => "owner_budget",
                    FollowError::Missing(_) | FollowError::OwnerPending(_) => "missing_data",
                    FollowError::Receipt(_) => "result_mismatch",
                    _ => "follower_failure",
                }
            }
            Self::Owner(Failure::StagingCapacity(_)) => "owner_budget",
            Self::Owner(Failure::NotFound) => "not_found",
            Self::Owner(Failure::MissingData | Failure::Pending) => "missing_data",
            Self::Owner(Failure::WrongBranch) => "wrong_branch",
            Self::Owner(_) => "owner_failure",
            Self::Corpus(_) => "corpus_failure",
            Self::Io(_) => "io_failure",
            Self::Json(_) => "invalid_json",
        }
    }

    fn record(&self) -> Value {
        let detail = match self {
            Self::Case(reason) | Self::Unavailable(reason) => json!(reason),
            Self::Timeout(clock) => json!(format!("{clock:?}")),
            Self::ByteBudget {
                resource,
                required,
                available,
            } => {
                json!({"resource": resource, "required": required, "available": available})
            }
            Self::ResultMismatch(field) => json!({"field": field}),
            Self::Producer(error) => json!(error.to_string()),
            Self::Follower(error) => json!(error.to_string()),
            Self::Owner(error) => json!(error.to_string()),
            Self::Corpus(error) => json!(error.to_string()),
            Self::Io(error) => {
                json!({"kind": format!("{:?}", error.kind()), "os_error": error.raw_os_error()})
            }
            Self::Json(error) => json!({"line": error.line(), "column": error.column()}),
        };
        json!({"code": self.code(), "detail": detail})
    }

    fn into_report(self) -> crate::Error {
        format!("block case {} ({})", self.code(), self.record()["detail"]).into()
    }
}

macro_rules! from_error {
    ($type:ty, $variant:ident) => {
        impl From<$type> for Error {
            fn from(error: $type) -> Self {
                Self::$variant(error)
            }
        }
    };
}
from_error!(io::Error, Io);
from_error!(serde_json::Error, Json);
impl From<CorpusError> for Error {
    fn from(error: CorpusError) -> Self {
        match error {
            CorpusError::Io(error) => Self::Io(error),
            CorpusError::FileIdentity => Self::Unavailable("corpus member identity or link count"),
            CorpusError::Unmeasured(reason) => Self::Unavailable(reason),
            error => Self::Corpus(error),
        }
    }
}
from_error!(Failure, Owner);
from_error!(super::follower::Error, Follower);
impl From<nacre_codec::Error> for Error {
    fn from(error: nacre_codec::Error) -> Self {
        Self::Owner(error.into())
    }
}
impl From<nacre_text::Error> for Error {
    fn from(error: nacre_text::Error) -> Self {
        match error {
            nacre_text::Error::Io(error) => Self::Io(error),
            error => Self::Owner(Failure::Exam(error.into())),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy)]
struct Limits {
    definition: u64,
    archive_read: u64,
    read: u64,
    work: u128,
    response: u64,
    scratch: u64,
    elapsed: Duration,
}

struct Case {
    digest: Hash,
    role: Role,
    private_service: bool,
    genesis: Hash,
    source_revision: Hash,
    head: Hash,
    split_id: Hash,
    revision: u64,
    target: Hash,
    index: u64,
    limits: Limits,
    ordinary: Option<OrdinaryCase>,
    scored: Option<scored::Plan>,
    follow: Option<follow::Plan>,
    expected: Value,
}

struct OrdinaryCase {
    payout: Hash,
    time_ms: u64,
    registrations: Vec<Pin>,
    transactions: Vec<Pin>,
    registration_budget: TransactionBudget,
    transaction_budget: TransactionBudget,
}

impl OrdinaryCase {
    fn parse(value: &Value) -> Result<Self> {
        let budget = |name| -> Result<_> {
            let budget = &value[name];
            let sized =
                |field| usize::try_from(integer(budget, field)?).map_err(|_| Error::Case(field));
            Ok(TransactionBudget {
                entries: sized("entries")?,
                bytes: sized("bytes")?,
            })
        };
        Ok(Self {
            payout: hash(value, "payout")?,
            time_ms: integer(value, "time_ms")?,
            registrations: pins(value, "registrations")?,
            transactions: pins(value, "transactions")?,
            registration_budget: budget("registration_budget")?,
            transaction_budget: budget("transaction_budget")?,
        })
    }
}

fn input_pin(value: &Value) -> Result<Pin> {
    Ok(Pin {
        id: hash(value, "digest")?,
        bytes: integer(value, "bytes")?,
    })
}

fn pins(value: &Value, name: &'static str) -> Result<Vec<Pin>> {
    value[name]
        .as_array()
        .ok_or(Error::Case(name))?
        .iter()
        .map(input_pin)
        .collect()
}

fn integer(value: &Value, name: &'static str) -> Result<u64> {
    value[name].as_u64().ok_or(Error::Case(name))
}

fn hash(value: &Value, name: &'static str) -> Result<Hash> {
    let raw = value[name]
        .as_str()
        .filter(|text| text.len() == 64 && text.is_ascii())
        .ok_or(Error::Case(name))?;
    let mut id = [0; 32];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).map_err(|_| Error::Case(name))?;
    }
    if hex(&id) != raw {
        return Err(Error::Case(name));
    }
    Ok(id)
}

// Value's standard deserializer keeps the last value for a repeated key.
// Check each object while it still has access to every member.
struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        struct ObjectVisitor;

        impl<'de> de::Visitor<'de> for ObjectVisitor {
            type Value = UniqueValue;

            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("a JSON value with unique object members")
            }

            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut input: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = Map::new();
                while let Some(key) = input.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(de::Error::custom("duplicate case member"));
                    }
                    values.insert(key, input.next_value::<UniqueValue>()?.0);
                }
                Ok(UniqueValue(Value::Object(values)))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut input: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = input.next_element::<UniqueValue>()? {
                    values.push(value.0);
                }
                Ok(UniqueValue(Value::Array(values)))
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(value.into()))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(value.into()))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(value.into()))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(value.into()))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(value.into()))
            }

            fn visit_string<E: de::Error>(
                self,
                value: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(value.into()))
            }

            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
        }

        input.deserialize_any(ObjectVisitor)
    }
}

fn open_case(path: &Path) -> Result<fs::File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(Error::Case("regular case file required"));
    }
    let file = super::open_regular_member(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::Case("regular case file required"));
    }
    Ok(file)
}

impl Case {
    fn parse(mut value: Value) -> Result<Self> {
        let digest = h(HashContext::MerkleLeaf, &serde_json::to_vec(&value)?);
        if integer(&value, "version")? != 1 {
            return Err(Error::Case("case version"));
        }
        let role = value["role"]
            .as_str()
            .and_then(Role::parse)
            .ok_or(Error::Case("role"))?;
        let index = integer(&value, "index")?;
        if index != 0 && matches!(role, Role::Producer | Role::Follower | Role::Inspection) {
            return Err(Error::Case("index must be zero for this role"));
        }
        let private_service = match value["transport"].as_str() {
            Some("local") => false,
            Some("private_service") => true,
            _ => return Err(Error::Case("transport")),
        };
        let limits = &value["limits"];
        let work = limits["work"]
            .as_str()
            .and_then(|work| work.parse().ok())
            .ok_or(Error::Case("work"))?;
        let limits = Limits {
            definition: integer(limits, "definition_bytes")?,
            archive_read: if limits.get("archive_read_bytes").is_none() {
                u64::MAX
            } else {
                integer(limits, "archive_read_bytes")?
            },
            read: integer(limits, "read_bytes")?,
            work,
            response: integer(limits, "response_bytes")?,
            scratch: integer(limits, "scratch_bytes")?,
            elapsed: Duration::from_nanos(integer(limits, "elapsed_ns")?),
        };
        let expected = value["expected"].take();
        if !expected.is_object() {
            return Err(Error::Case("expected"));
        }
        let (ordinary, scored) = if role == Role::Producer && !private_service {
            match (value.get("ordinary"), value.get("scored")) {
                (Some(ordinary), None) => (Some(OrdinaryCase::parse(ordinary)?), None),
                (None, Some(scored)) => (None, Some(scored::Plan::parse(scored)?)),
                _ => return Err(Error::Case("one producer preparation required")),
            }
        } else {
            (None, None)
        };
        let follow = if role == Role::Follower && !private_service {
            value.get("follow").map(follow::Plan::parse).transpose()?
        } else {
            None
        };
        Ok(Self {
            digest,
            role,
            private_service,
            genesis: hash(&value, "genesis")?,
            source_revision: hash(&value, "source_revision")?,
            head: hash(&value, "head")?,
            split_id: hash(&value, "split_id")?,
            revision: integer(&value, "revision")?,
            target: hash(&value, "block")?,
            index,
            limits,
            ordinary,
            scored,
            follow,
            expected,
        })
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Admission,
    Definition,
    OpenArchive,
    Receipt,
    ReadInputs,
    Preparation,
    Lookup,
    Construction,
    Membership,
    VerifyBaseline,
    VerifyChild,
    EncodeResult,
    Result,
    Follow,
    Cleanup,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Admission => "admission",
            Self::Definition => "definition",
            Self::OpenArchive => "open_archive",
            Self::Receipt => "receipt",
            Self::ReadInputs => "read_inputs",
            Self::Preparation => "preparation",
            Self::Lookup => "lookup",
            Self::Construction => "construction",
            Self::Membership => "membership",
            Self::VerifyBaseline => "verify_baseline",
            Self::VerifyChild => "verify_child",
            Self::EncodeResult => "encode_result",
            Self::Result => "result",
            Self::Follow => "follower_replay",
            Self::Cleanup => "cleanup",
        }
    }
}

struct Interval {
    phase: Phase,
    started: Duration,
    elapsed: Duration,
    failure: Option<Value>,
    expired: Option<Deadline>,
    counters: Value,
}

struct Trial {
    started: Instant,
    proof_started: Option<Instant>,
    limit: Duration,
    intervals: Vec<Interval>,
    receipt: Option<Value>,
    observed: Option<Value>,
    branch_snapshot: Option<Value>,
    archive_extent: Option<Value>,
    archive_counters: Option<Value>,
    archive_metered_read_bytes: Option<u64>,
    follower_replay: Option<Value>,
    definition_admitted_bytes: Option<u64>,
    definition_completed_bytes: Option<u64>,
    read_bytes: Option<u64>,
    work: Option<u128>,
    producer_input_bytes: Option<u128>,
    producer_read_bytes: Option<u64>,
    producer_elapsed: Option<Duration>,
    producer_interruption: Option<producer::Interruption>,
    producer_discarded: Option<bool>,
    producer_unavailable: Vec<String>,
    producer_scoring: Option<Value>,
    response_bytes: Option<u64>,
    response_written_bytes: Option<u64>,
    part_content_bytes: Option<u64>,
    part_path_bytes: Option<u64>,
    part_prefix_bytes: Option<u64>,
    proof_scratch_bytes: Option<u64>,
}

impl Trial {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            proof_started: None,
            limit: REACTION_TARGET,
            intervals: Vec::new(),
            receipt: None,
            observed: None,
            branch_snapshot: None,
            archive_extent: None,
            archive_counters: None,
            archive_metered_read_bytes: None,
            follower_replay: None,
            definition_admitted_bytes: None,
            definition_completed_bytes: None,
            read_bytes: None,
            work: None,
            producer_input_bytes: None,
            producer_read_bytes: None,
            producer_elapsed: None,
            producer_interruption: None,
            producer_discarded: None,
            producer_unavailable: Vec::new(),
            producer_scoring: None,
            response_bytes: None,
            response_written_bytes: None,
            part_content_bytes: None,
            part_path_bytes: None,
            part_prefix_bytes: None,
            proof_scratch_bytes: None,
        }
    }

    fn clock(&self, now: Instant) -> Option<Deadline> {
        let elapsed = now.duration_since(self.started);
        deadline(
            self.limit,
            elapsed,
            self.proof_started
                .map_or(Duration::ZERO, |start| now.duration_since(start)),
            elapsed,
        )
    }

    fn time<T>(&mut self, phase: Phase, run: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let start = Instant::now();
        let before = self.clock(start);
        let result = if let Some(clock) = before {
            if !matches!(phase, Phase::Cleanup) {
                Err(Error::Timeout(clock))
            } else {
                run(self)
            }
        } else {
            run(self)
        };
        self.finish_phase(phase, start, result)
    }

    fn finish_phase<T>(&mut self, phase: Phase, start: Instant, result: Result<T>) -> Result<T> {
        let end = Instant::now();
        let expired = self.clock(end);
        self.intervals.push(Interval {
            phase,
            started: start.duration_since(self.started),
            elapsed: end.duration_since(start),
            failure: result.as_ref().err().map(Error::record),
            expired,
            counters: self.counters(),
        });
        if let Some(clock) = expired {
            return Err(Error::Timeout(clock));
        }
        result
    }

    fn response(&mut self, required: u64, available: u64) -> Result<()> {
        self.response_bytes = Some(required);
        if required > available {
            return Err(Error::ByteBudget {
                resource: "response_bytes",
                required,
                available,
            });
        }
        Ok(())
    }

    fn record_preparation<T>(&mut self, measured: &producer::Measurement<T>) {
        self.producer_elapsed = measured.elapsed;
        self.producer_input_bytes = measured.input_bytes;
        self.producer_interruption = measured.interruption;
        self.producer_discarded = Some(measured.discarded);
        self.producer_unavailable = measured
            .unavailable
            .iter()
            .map(|phase| format!("{phase:?}"))
            .collect();
    }

    fn preparation_deadline(&self, now: Instant) -> Instant {
        now + self
            .limit
            .saturating_sub(now.duration_since(self.started))
            .min(PROOF_TARGET)
    }

    fn check_branch(&mut self, case: &Case, snapshot: BranchSnapshot) -> Result<()> {
        self.branch_snapshot = Some(json!({
            "head": hex(&snapshot.head.block_id),
            "split_id": hex(&snapshot.split_id),
            "revision": snapshot.revision,
        }));
        if snapshot.head.block_id != case.head
            || snapshot.split_id != case.split_id
            || snapshot.revision != case.revision
        {
            return Err(Failure::WrongBranch.into());
        }
        Ok(())
    }

    fn check_result(&mut self, case: &Case) -> Result<()> {
        self.time(Phase::Result, |trial| {
            let actual = trial
                .observed
                .as_ref()
                .and_then(Value::as_object)
                .ok_or(Error::Case("local result"))?;
            let expected = case
                .expected
                .as_object()
                .ok_or(Error::Case("expected result"))?;
            if let Some(key) = actual
                .keys()
                .chain(expected.keys())
                .find(|key| actual.get(*key) != expected.get(*key))
            {
                return Err(Error::ResultMismatch(key.clone()));
            }
            Ok(())
        })
    }

    fn counters(&self) -> Value {
        json!({
            "definition_admitted_bytes": self.definition_admitted_bytes,
            "definition_completed_bytes": self.definition_completed_bytes,
            "archive_metered_read_bytes": self.archive_metered_read_bytes,
            "proof_read_bytes": self.read_bytes,
            "metered_proof_work": self.work.map(|work| work.to_string()),
            "response_bytes_needed": self.response_bytes,
            "response_bytes_written": self.response_written_bytes,
            "part_content_bytes_written": self.part_content_bytes,
            "part_path_bytes_written": self.part_path_bytes,
            "part_prefix_bytes_written": self.part_prefix_bytes,
            "proof_scratch_bytes_needed": self.proof_scratch_bytes,
            "producer_input_bytes": self.producer_input_bytes.map(|bytes| bytes.to_string()),
            "producer_read_bytes": self.producer_read_bytes,
            "producer_elapsed_ns": self.producer_elapsed.map(|elapsed| elapsed.as_nanos()),
            "producer_interruption": self.producer_interruption.map(|reason| format!("{reason:?}")),
            "producer_discarded": self.producer_discarded,
        })
    }
}

fn definition(
    corpus: &Corpus,
    profile: Profile,
    case: &Case,
    trial: &mut Trial,
) -> Result<(
    nacre_rules::GenesisBundle,
    nacre_rules::ParameterTable,
    nacre_rules::Formats,
)> {
    let genesis = Pin {
        id: case.genesis,
        bytes: nacre_rules::GENESIS_BYTES as u64,
    };
    if genesis.bytes > case.limits.definition {
        return Err(Error::ByteBudget {
            resource: "definition_bytes",
            required: genesis.bytes,
            available: case.limits.definition,
        });
    }
    let raw = corpus.typed("Genesis", HashContext::Genesis, genesis)?;
    let parsed = nacre_rules::Genesis::decode_exact(&raw)?;
    if !matches!(parsed.network, Network::Private(_)) {
        return Err(Error::Case("private genesis required"));
    }
    let document = |name| {
        let size = corpus.size(name)?;
        owner_length(
            "definition document",
            size,
            1,
            nacre_rules::MAX_DOCUMENT_BYTES as u64,
        )?;
        Ok::<_, CorpusError>(size)
    };
    let spec_bytes = document("README.md")?;
    let mut definition_bytes = [0; nacre_rules::DEFINITION_FILES.len()];
    for (length, name) in definition_bytes
        .iter_mut()
        .zip(nacre_rules::DEFINITION_FILES)
    {
        *length = document(name)?;
    }
    let parameters = Pin {
        id: parsed.parameters,
        bytes: corpus.size("ParameterTable")?,
    };
    owner_length(
        "parameters",
        parameters.bytes,
        1,
        nacre_rules::MAX_TABLE_BYTES as u64,
    )?;
    let mut catalog = [
        (ObjectKey::new(ObjectKind::Pool, parsed.pool), 0),
        (ObjectKey::new(ObjectKind::Suites, parsed.guards), 0),
    ];
    for (key, bytes) in &mut catalog {
        *bytes = corpus.size(&content_name(key.kind.name(), key.id))?;
        owner_length(key.kind.name(), *bytes, 1, key.kind.max_bytes() as u64)?;
    }
    catalog.sort_unstable_by_key(|(key, _)| *key);
    let (reward_bytes, coefficients_bytes, inverse_root_bytes) =
        super::scorer_table_lengths(profile);
    let mut closure = StageUsage::default();
    for bytes in [
        genesis.bytes,
        spec_bytes,
        parameters.bytes,
        reward_bytes,
        coefficients_bytes,
        inverse_root_bytes,
    ]
    .into_iter()
    .chain(definition_bytes)
    .chain(catalog.map(|(_, bytes)| bytes))
    .chain(nacre_text::ARTIFACTS.map(|artifact| artifact.length))
    {
        super::charge_stage(&mut closure, bytes)?;
    }
    let required = super::add(genesis.bytes, closure.bytes)?;
    trial.definition_admitted_bytes = Some(required);
    if required > case.limits.definition {
        return Err(Error::ByteBudget {
            resource: "definition_bytes",
            required,
            available: case.limits.definition,
        });
    }
    let checked = super::read_definition(
        corpus,
        &DefinitionFiles {
            genesis,
            source_revision: case.source_revision,
            spec_bytes,
            definition_bytes,
            parameters,
            reward_bytes,
            coefficients_bytes,
            inverse_root_bytes,
            pool: parsed.pool,
            suites: parsed.guards,
            profile,
            catalog: &catalog,
        },
        closure,
    )?;
    Ok(checked)
}

fn membership_header<D>(pin: &nacre_order::node::ReadPin<'_, D>) -> Result<SampleHeader> {
    let at = pin.at();
    let header = pin.header().ok_or(Failure::NotFound)?;
    Ok(SampleHeader {
        net: Net {
            network: at.network,
            fork: at.fork,
        },
        block: at.block_id,
        package_bytes: header.package_bytes,
        part_root: header.part_root,
        item_count: header.item_count,
        item_root: header.item_root,
    })
}

fn local_offer(header: &SampleHeader, kind: u8, index: u64, bytes: &[u8]) -> Result<(Find, Inv)> {
    let mut digest = transport_hasher(kind).ok_or(Failure::Invalid("local proof kind"))?;
    digest.update(bytes);
    Ok((
        Find {
            request: 0,
            kind,
            anchor: header.block,
            key: [0; 32],
            index,
        },
        Inv {
            net: header.net,
            kind,
            id: digest.finalize(),
            length: bytes.len() as u64,
        },
    ))
}

fn part<D>(
    pin: &nacre_order::node::ReadPin<'_, D>,
    case: &Case,
    trial: &mut Trial,
) -> Result<Value> {
    let (length, siblings) = trial.time(Phase::Lookup, |trial| {
        trial.proof_scratch_bytes = pin.package_part_scratch_bytes(case.index);
        Ok(pin
            .package_part_shape(case.index)
            .ok_or(Failure::NotFound)?)
    })?;
    let path_bytes = ListProof::MIN_ENCODED_LEN + size_of::<Hash>() * siblings;
    let encoded = part_proof_length(length, siblings)?;
    let (bytes, prefix, path) = trial.time(Phase::Construction, |trial| {
        trial.response(encoded as u64, case.limits.response)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(encoded)
            .map_err(|_| Failure::StagingCapacity("package part response allocation"))?;
        encode_part_prefix(pin.at().block_id, length, &mut bytes);
        let prefix = bytes.len();
        trial.part_prefix_bytes = Some(prefix as u64);
        let mut read = case.limits.read;
        let mut work = case.limits.work;
        let path = pin.write_package_part(
            case.index,
            &mut bytes,
            &mut read,
            &mut work,
            case.limits.scratch,
        );
        trial.read_bytes = Some(case.limits.read - read);
        trial.work = Some(case.limits.work - work);
        trial.part_content_bytes = Some((bytes.len() - prefix) as u64);
        trial.response_written_bytes = Some(bytes.len() as u64);
        let path = path?;
        let end = bytes.len();
        path.encode(&mut bytes);
        trial.part_path_bytes = Some((bytes.len() - end) as u64);
        trial.response_written_bytes = Some(bytes.len() as u64);
        if bytes.len() != encoded || end - prefix != length {
            return Err(Failure::Invalid("local package part response length").into());
        }
        Ok((bytes, prefix, path))
    })?;
    let count = trial.time(Phase::Membership, |trial| {
        let header = membership_header(pin)?;
        let demand = 2 * bytes.len() as u128 + length as u128 + 64 * siblings as u128;
        charge_work(trial, case.limits.work, demand)?;
        let (query, inv) = local_offer(&header, 71, case.index, &bytes)?;
        verify_part(&header, query, inv, &bytes)?;
        Ok(header.package_bytes.div_ceil(super::PART_BYTES as u64))
    })?;
    trial.time(Phase::EncodeResult, |trial| {
        charge_work(trial, case.limits.work, length as u128)?;
        Ok(json!({
            "part_digest": hex(&h(HashContext::MerkleLeaf, &bytes[prefix..prefix + length])),
            "part_bytes": length,
            "path_bytes": path_bytes,
            "count": count,
            "siblings": path.siblings().iter().map(hex).collect::<Vec<_>>(),
        }))
    })
}

fn charge_work(trial: &mut Trial, limit: u128, demand: u128) -> Result<()> {
    let required = trial
        .work
        .unwrap_or_default()
        .checked_add(demand)
        .ok_or(CorpusError::Overflow)?;
    if required > limit {
        return Err(Failure::StagingCapacity("local proof verification work").into());
    }
    trial.work = Some(required);
    Ok(())
}

fn comparison<D>(
    pin: &nacre_order::node::ReadPin<'_, D>,
    case: &Case,
    trial: &mut Trial,
) -> Result<Value> {
    let mut work = case.limits.work;
    let context = trial.time(Phase::Lookup, |trial| {
        let context = pin.comparison(case.index, &mut work);
        trial.work = Some(case.limits.work - work);
        Ok(context?)
    })?;
    let bytes = trial.time(Phase::Construction, |trial| {
        let proof = context.plan(&mut work, u128::from(case.limits.scratch));
        trial.work = Some(case.limits.work - work);
        let proof = proof?;
        trial.proof_scratch_bytes =
            Some(u64::try_from(proof.scratch_bytes()).map_err(|_| CorpusError::Overflow)?);
        trial.response(proof.length() as u64, case.limits.response)?;
        let bytes = proof.encode(&mut work);
        trial.work = Some(case.limits.work - work);
        let bytes = bytes?;
        trial.response_written_bytes = Some(bytes.len() as u64);
        Ok(bytes)
    })?;
    trial.time(Phase::Membership, |trial| {
        let header = membership_header(pin)?;
        let depth = u64::BITS - (header.item_count - 1).leading_zeros();
        let demand = 2 * bytes.len() as u128
            + context.entries().len() as u128 * (98 + 32 + 64 * u128::from(depth));
        charge_work(trial, case.limits.work, demand)?;
        let (query, inv) = local_offer(&header, 72, case.index, &bytes)?;
        let [_, _, draw, before, after] = context.binding();
        verify_comparison(
            &header,
            query,
            inv,
            &bytes,
            &ComparisonContext {
                draw,
                before,
                after,
                migration: context.migration(),
                entries: context.entries(),
            },
        )?;
        Ok(())
    })?;
    trial.time(Phase::EncodeResult, |trial| {
        charge_work(trial, case.limits.work, bytes.len() as u128)?;
        Ok(json!({
            "binding": context.binding().iter().map(hex).collect::<Vec<_>>(),
            "migration": context.migration(),
            "rows": context.entries().len(),
            "encoded_digest": hex(&h(HashContext::MerkleLeaf, &bytes)),
            "encoded_bytes": bytes.len(),
        }))
    })
}

fn item<S: nacre_exam::CatalogSource>(
    node: &Coordinator<S>,
    pin: &ReadPin<'_>,
    case: &Case,
    trial: &mut Trial,
) -> Result<Value> {
    let plan = trial.time(Phase::Lookup, |_| Ok(pin.item_proof(case.index)?))?;
    let mut work = case.limits.work;
    let bytes = trial.time(Phase::Construction, |trial| {
        trial.response(plan.length() as u64, case.limits.response)?;
        trial.proof_scratch_bytes =
            Some(u64::try_from(plan.scratch_bytes()).map_err(|_| CorpusError::Overflow)?);
        let encoded = plan.encode(&mut work, u128::from(case.limits.scratch));
        trial.work = Some(case.limits.work - work);
        let bytes = encoded?;
        trial.response_written_bytes = Some(bytes.len() as u64);
        Ok(bytes)
    })?;
    let check = trial.time(Phase::Membership, |trial| {
        let check =
            node.check_retained_item(pin.snapshot(), pin.at(), case.index, &bytes, &mut work);
        trial.work = Some(case.limits.work - work);
        Ok(check?)
    })?;
    let baseline = trial.time(Phase::VerifyBaseline, |_| {
        Ok(check.verify(ScoreSide::Baseline)?)
    })?;
    let child = trial.time(Phase::VerifyChild, |_| Ok(check.verify(ScoreSide::Child)?))?;
    trial.time(Phase::EncodeResult, |trial| {
        charge_work(trial, case.limits.work, bytes.len() as u128)?;
        Ok(json!({
            "encoded_digest": hex(&h(HashContext::MerkleLeaf, &bytes)),
            "encoded_bytes": bytes.len(),
            "baseline_match": baseline,
            "child_match": child,
        }))
    })
}

fn ordinary<S: nacre_exam::CatalogSource>(
    node: &Coordinator<S>,
    corpus: &Corpus,
    parent: BranchSnapshot,
    case: &Case,
    trial: &mut Trial,
) -> Result<Value> {
    let ordinary = case
        .ordinary
        .as_ref()
        .ok_or(Error::Case("ordinary producer case"))?;
    let (registrations, transactions) = trial.time(Phase::ReadInputs, |trial| {
        producer::input_bytes(
            ordinary
                .registrations
                .iter()
                .chain(&ordinary.transactions)
                .map(|pin| u128::from(pin.bytes)),
            u128::from(case.limits.read),
        )
        .map_err(Error::Producer)?;
        let records = |pins: &[Pin], budget: TransactionBudget| -> Result<_> {
            if pins.len() > budget.entries {
                return Err(Failure::StagingCapacity("producer input entries").into());
            }
            producer::input_bytes(
                pins.iter().map(|pin| u128::from(pin.bytes)),
                budget.bytes as u128,
            )
            .map_err(Error::Producer)
        };
        records(&ordinary.registrations, ordinary.registration_budget)?;
        records(&ordinary.transactions, ordinary.transaction_budget)?;
        let read = |pins: &[Pin]| {
            pins.iter()
                .map(|&pin| {
                    corpus.typed(&content_name("Input", pin.id), HashContext::MerkleLeaf, pin)
                })
                .collect::<super::Result<Vec<_>>>()
        };
        let before = corpus.completed_bytes.get();
        let result = read(&ordinary.registrations)
            .and_then(|registrations| Ok((registrations, read(&ordinary.transactions)?)));
        trial.producer_read_bytes = Some(corpus.completed_bytes.get() - before);
        Ok(result?)
    })?;
    let registrations = registrations.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let transactions = transactions.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let template = trial.time(Phase::Preparation, |trial| {
        let now = Instant::now();
        let measured = producer::ordinary(
            node,
            producer::Child {
                parent,
                payout: ordinary.payout,
                time_ms: ordinary.time_ms,
            },
            producer::Ordinary {
                registrations: &registrations,
                transactions: &transactions,
                registration_budget: ordinary.registration_budget,
                transaction_budget: ordinary.transaction_budget,
            },
            &producer::Control::new(
                trial.preparation_deadline(now),
                u128::from(case.limits.read),
            ),
            Instant::now,
        );
        trial.record_preparation(&measured);
        measured.result.map_err(Error::Producer)
    })?;
    trial.time(Phase::EncodeResult, |_| {
        let header = BlockHeader::decode_exact(&template.input.header)?;
        let transactions = &template.transactions;
        Ok(json!({
            "template_id": hex(&header.id()),
            "body": hex(&header.body_id),
            "state": hex(&header.state),
            "model": hex(&header.model),
            "registrations": template.registered.iter().map(hex).collect::<Vec<_>>(),
            "included": transactions.included.iter().map(hex).collect::<Vec<_>>(),
            "omitted": transactions.omitted.iter().map(|(index, reason)| json!([index, format!("{reason:?}")])).collect::<Vec<_>>(),
            "receipts": hex(&merkle_root_iter(transactions.receipts.iter().map(Encode::encode_to_vec))),
            "units": transactions.units.to_string(),
            "tips": transactions.tips.to_string(),
        }))
    })
}

fn inspected<S: nacre_exam::CatalogSource>(
    node: &Coordinator<S>,
    corpus: &Corpus,
    definition: (&nacre_rules::RuleSet, &nacre_rules::Formats),
    backend: &str,
    case: &Case,
    trial: &mut Trial,
) -> Result<()> {
    let snapshot = trial.time(Phase::Receipt, |trial| {
        let head = node.read(Select::Head)?;
        let snapshot = head.snapshot();
        let (height, block) = node.checkpoint();
        let tip = node.tip();
        trial.receipt = Some(json!({
            "network": head.at().network,
            "fork": head.at().fork,
            "head": hex(&head.at().block_id),
            "height": head.at().height,
            "checkpoint": [json!(height), json!(hex(&block))],
            "chainwork": tip.chainwork.to_string(),
            "state": hex(&tip.ledger.state().hash()),
            "model": hex(&head.release().point.model),
        }));
        trial.check_branch(case, snapshot)?;
        Ok(snapshot)
    })?;
    if matches!(case.role, Role::Producer | Role::Inspection) {
        if case.head != case.target {
            return Err(Error::Case("local block target must be the pinned head"));
        }
        trial.observed = if let Some(plan) = &case.scored {
            Some(scored::run(
                node, corpus, case, plan, snapshot, definition, backend, trial,
            )?)
        } else if case.role == Role::Producer {
            Some(ordinary(node, corpus, snapshot, case, trial)?)
        } else {
            trial.receipt.clone()
        };
    } else {
        trial.proof_started = Some(Instant::now());
        let pin = trial.time(Phase::Lookup, |_| match case.role {
            Role::Sample => Ok(node.read_package_block(case.target)?),
            Role::Item | Role::Comparison => Ok(node.read_comparison_block(case.target)?),
            _ => Err(Error::Case("read-only role")),
        })?;
        let view = pin.at();
        let head = pin.snapshot().head;
        let descendants = head
            .height
            .checked_sub(view.height)
            .ok_or(Failure::WrongBranch)?;
        let pin_height = node.checkpoint().0;
        if let Some(receipt) = &mut trial.receipt {
            receipt["block"] = json!(hex(&view.block_id));
            receipt["block_height"] = json!(view.height);
            receipt["descendants"] = json!(descendants);
            receipt["pinned"] = json!(view.height <= pin_height);
        }
        trial.observed = Some(match case.role {
            Role::Sample => part(&pin, case, trial)?,
            Role::Item => item(node, &pin, case, trial)?,
            Role::Comparison => comparison(&pin, case, trial)?,
            _ => return Err(Error::Case("read-only role")),
        });
    }
    trial.check_result(case)
}

fn absent_catalog(_: ObjectKey, _: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
    Ok(None)
}

struct ArchiveReads<'a>(&'a Cell<u64>);

impl CatalogReadBudget for ArchiveReads<'_> {
    fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
        Ok(max_bytes.min(usize::try_from(self.0.get()).unwrap_or(usize::MAX)))
    }

    fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
        let left = self
            .0
            .get()
            .checked_sub(bytes as u64)
            .ok_or_else(|| self.exhausted())?;
        self.0.set(left);
        Ok(())
    }

    fn settle(&mut self, reserved: usize, consumed: usize) {
        self.0.set(self.0.get() + (reserved - consumed) as u64);
    }

    fn exhausted(&mut self) -> nacre_exam::Error {
        nacre_exam::Error::Limit("archive startup read bytes")
    }
}

fn local(
    root: &Path,
    profile: Profile,
    backend: &str,
    case: &Case,
    trial: &mut Trial,
) -> Result<()> {
    let (root, corpus, scratch) = trial.time(Phase::Admission, |_| {
        let root = root.canonicalize()?;
        let inputs = root.join(if case.role == Role::Follower {
            "copies"
        } else {
            "archive"
        });
        let scratch_parent = std::env::temp_dir().canonicalize()?;
        if scratch_parent.starts_with(&root) || inputs.canonicalize()? != inputs {
            return Err(Error::Case("corpus input and scratch paths"));
        }
        let corpus = Corpus::open(root.clone())?;
        let scratch = Scratch::create(&scratch_parent)?;
        Ok((root, corpus, scratch))
    })?;
    let result = (|| {
        let tokenizer_path = root.join("tokenizer");
        let ((bundle, table, formats), tokenizer) = trial.time(Phase::Definition, |trial| {
            load_definition(&corpus, &tokenizer_path, profile, case, trial)
        })?;
        if let Some(plan) = &case.follow {
            return follow::run(
                &root,
                &scratch.0,
                case,
                plan,
                trial,
                (bundle, table, tokenizer),
            );
        }
        let reads = Cell::new(case.limits.archive_read);
        let before = crate::process_usage();
        let started = Instant::now();
        let record_open = |trial: &mut Trial| {
            trial.archive_metered_read_bytes = Some(case.limits.archive_read - reads.get());
            trial.archive_counters =
                Some(json!({"before": before, "after": crate::process_usage()}));
        };
        let mut sample = None;
        let reopened = Coordinator::inspect(
            (&root.join("archive"), &scratch.0),
            &bundle,
            &table,
            tokenizer,
            absent_catalog,
            &mut ArchiveReads(&reads),
            |node| {
                record_open(trial);
                trial.archive_extent = node.inspection_extent().map(|extent| {
                    json!({
                        "last_record": extent.last_record,
                        "decoded_records": extent.decoded_records,
                        "decoded_bytes": extent.decoded_bytes,
                    })
                });
                sample = Some(
                    trial
                        .finish_phase(Phase::OpenArchive, started, Ok(()))
                        .and_then(|()| {
                            inspected(
                                node,
                                &corpus,
                                (&bundle.rules, &formats),
                                backend,
                                case,
                                trial,
                            )
                        }),
                );
                Ok(())
            },
        );
        match sample {
            Some(sample) => sample,
            None => {
                record_open(trial);
                trial.finish_phase(Phase::OpenArchive, started, reopened.map_err(Error::from))
            }
        }
    })();
    trial.proof_started = None;
    let cleanup = trial.time(Phase::Cleanup, |_| Ok(scratch.finish()?));
    result.and(cleanup)
}

type Definition = (
    nacre_rules::GenesisBundle,
    nacre_rules::ParameterTable,
    nacre_rules::Formats,
);

fn load_definition(
    corpus: &Corpus,
    tokenizer_path: &Path,
    profile: Profile,
    case: &Case,
    trial: &mut Trial,
) -> Result<(Definition, Arc<nacre_text::Tokenizer>)> {
    let mut tokenizer_bytes = 0;
    let result = (|| {
        let definition = definition(corpus, profile, case, trial)?;
        let tokenizer = Corpus::open(tokenizer_path.to_path_buf())?;
        let encoder = nacre_text::Tokenizer::load_artifacts(|pin| -> Result<_> {
            let result = tokenizer.read(pin.name, pin.length);
            tokenizer_bytes = tokenizer.completed_bytes.get();
            Ok(result?)
        })?;
        Ok((definition, Arc::new(encoder)))
    })();
    trial.definition_completed_bytes =
        Some(super::add(corpus.completed_bytes.get(), tokenizer_bytes)?);
    result
}

/// The three block-only options are parsed by the command owner in main.
pub struct Invocation {
    pub corpus: PathBuf,
    pub case: PathBuf,
    pub fresh_trials: NonZeroU64,
    pub shape: Shape,
    pub backend: &'static str,
}

impl Invocation {
    fn shape_name(&self) -> &'static str {
        match self.shape {
            Shape::Tiny => "tiny",
            Shape::Launch => "launch",
            Shape::TenB => "10b",
        }
    }

    fn trial(&self) -> crate::Result<()> {
        let counters_before = crate::process_usage();
        let mut trial = Trial::new();
        let mut role = None;
        let mut scope = None;
        let mut transport = None;
        let mut target = None;
        let mut genesis = None;
        let mut index = None;
        let mut digest = None;
        let result = trial
            .time(Phase::Admission, |_| {
                let file = open_case(&self.case)?;
                let UniqueValue(value) = serde_json::from_reader(io::BufReader::new(file))
                    .map_err(|error: serde_json::Error| {
                        if error.is_data() {
                            Error::Case("duplicate case member")
                        } else {
                            Error::Json(error)
                        }
                    })?;
                Case::parse(value)
            })
            .and_then(|case| {
                role = Some(format!("{:?}", case.role).to_ascii_lowercase());
                scope = Some(if case.private_service {
                    Role::Proof.scope()
                } else if case.scored.is_some() {
                    "scored_preparation"
                } else {
                    case.role.scope()
                });
                transport = Some(if case.private_service {
                    "private_service"
                } else {
                    "local"
                });
                target = Some(hex(&case.target));
                genesis = Some(hex(&case.genesis));
                index = Some(case.index);
                digest = Some(hex(&case.digest));
                trial.limit = case.limits.elapsed;
                trial.time(Phase::Admission, |_| {
                    if case.private_service || case.role == Role::Proof {
                        return Err(Error::Unavailable(
                            "private proof service and phase counters",
                        ));
                    }
                    if self.backend != "cpu"
                        && !(self.backend == "metal"
                            && cfg!(target_os = "macos")
                            && case.scored.is_some())
                    {
                        return Err(Error::Unavailable("block device completion counters"));
                    }
                    if case.role == Role::Follower && case.follow.is_none() {
                        return Err(Error::Unavailable("isolated follower replay inputs"));
                    }
                    Ok(())
                })?;
                let profile = match self.shape {
                    Shape::Tiny => Profile::NacreTiny,
                    Shape::Launch => Profile::Nacre,
                    Shape::TenB => return Err(Error::Unavailable("10b archive profile")),
                };
                local(&self.corpus, profile, self.backend, &case, &mut trial)
            });
        let elapsed = trial.started.elapsed();
        let counters_after = crate::process_usage();
        let unavailable_phases =
            if role.as_deref() == Some("item") && trial.archive_extent.is_some() {
                &[
                    "network_receipt",
                    "transfer",
                    "verdict",
                    "reversal",
                    "collection",
                ][..]
            } else {
                &[
                    "network_receipt",
                    "transfer",
                    "verify_baseline",
                    "verify_child",
                    "verdict",
                    "reversal",
                    "collection",
                ][..]
            };
        emit(&json!({
            "stage": "block_case",
            "version": 1,
            "pid": std::process::id(),
            "shape": self.shape_name(),
            "backend": self.backend,
            "role": role,
            "scope": scope,
            "transport": transport,
            "case_digest": digest,
            "genesis": genesis,
            "block": target,
            "index": index,
            "elapsed_ns": elapsed.as_nanos(),
            "status": result.as_ref().map_or_else(|error| error.code(), |()| "local_match"),
            "failure": result.as_ref().err().map(Error::record),
            "receipt": trial.receipt,
            "branch_snapshot": trial.branch_snapshot,
            "archive_extent": trial.archive_extent,
            "archive_process_usage": trial.archive_counters,
            "follower_replay": trial.follower_replay,
            "result": trial.observed,
            "proof_service_complete": false,
            "trial_counters": {"before": counters_before, "after": counters_after},
            "owner_counters": trial.counters(),
            "phases": trial.intervals.iter().map(|interval| json!({
                "phase": interval.phase.name(),
                "start_ns": interval.started.as_nanos(),
                "elapsed_ns": interval.elapsed.as_nanos(),
                "failure": interval.failure,
                "deadline": interval.expired.map(|clock| format!("{clock:?}")),
                "owner_counters": interval.counters,
            })).collect::<Vec<_>>(),
            "unavailable_phases": unavailable_phases,
            "producer_unavailable": trial.producer_unavailable,
            "producer_scoring": trial.producer_scoring,
        }))?;
        result.map_err(Error::into_report)
    }

    /// Run exactly the configured number of fresh processes. Each child streams
    /// its own measurements before the parent records the actual exit status.
    pub fn run(&self) -> crate::Result<()> {
        if self.fresh_trials.get() == 1 {
            return self.trial();
        }
        let (program, frozen, case) = match self.prepare_trials() {
            Ok(prepared) => prepared,
            Err(error) => {
                let fresh_trials = self.fresh_trials.get();
                emit(&json!({
                    "stage": "block_trial_setup",
                    "status": error.code(),
                    "failure": error.record(),
                    "fresh_trials": fresh_trials,
                    "unstarted_trials": {"first": 1, "last": fresh_trials},
                }))?;
                return Err(error.into_report());
            }
        };
        let mut failed = false;
        for trial in 1..=self.fresh_trials.get() {
            emit(
                &json!({"stage": "block_trial_start", "trial": trial, "fresh_trials": self.fresh_trials.get()}),
            )?;
            let start = Instant::now();
            let result = Command::new(&program)
                .env("TMPDIR", &frozen.0)
                .env("TEMP", &frozen.0)
                .env("TMP", &frozen.0)
                .args([
                    "block",
                    "--shape",
                    self.shape_name(),
                    "--backend",
                    self.backend,
                ])
                .arg("--corpus")
                .arg(&self.corpus)
                .arg("--case")
                .arg(&case)
                .args(["--fresh-trials", "1"])
                .status();
            failed |= !result.as_ref().is_ok_and(ExitStatus::success);
            let exit = match result {
                Ok(status) => {
                    #[cfg(unix)]
                    let signal = std::os::unix::process::ExitStatusExt::signal(&status);
                    #[cfg(not(unix))]
                    let signal: Option<i32> = None;
                    json!({"success": status.success(), "code": status.code(), "signal": signal})
                }
                Err(error) => json!({
                    "success": false,
                    "started": false,
                    "failure": Error::Io(error).record(),
                }),
            };
            emit(
                &json!({"stage": "block_trial_exit", "trial": trial, "elapsed_ns": start.elapsed().as_nanos(), "exit": exit}),
            )?;
        }
        if let Err(error) = frozen.finish() {
            let error = Error::from(error);
            emit(&json!({
                "stage": "block_trial_cleanup",
                "status": error.code(),
                "failure": error.record(),
                "fresh_trials": self.fresh_trials.get(),
            }))?;
            return Err(error.into_report());
        }
        if failed {
            return Err("one or more block trials failed".into());
        }
        Ok(())
    }

    fn prepare_trials(&self) -> Result<(PathBuf, Scratch, PathBuf)> {
        let program = std::env::current_exe()?;
        let parent = std::env::temp_dir().canonicalize()?;
        if self
            .corpus
            .canonicalize()
            .is_ok_and(|root| parent.starts_with(root))
        {
            return Err(Error::Case(
                "block trial scratch must be outside the corpus",
            ));
        }
        let mut source = open_case(&self.case)?;
        let before = source.metadata()?;
        let frozen = Scratch::create(&parent)?;
        let case = frozen.0.join("case.json");
        let copied = io::copy(
            &mut (&mut source).take(before.len()),
            &mut fs::File::create_new(&case)?,
        )?;
        let after = source.metadata()?;
        if copied != before.len()
            || before.len() != after.len()
            || before.modified()? != after.modified()?
        {
            return Err(Error::Case("case file changed while copied"));
        }
        Ok((program, frozen, case))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_work_charges_accumulate_and_preserve_usage_on_refusal() {
        let mut trial = Trial::new();
        charge_work(&mut trial, 16, 5).unwrap();
        charge_work(&mut trial, 16, 11).unwrap();
        assert_eq!(trial.work, Some(16));
        assert_eq!(
            charge_work(&mut trial, 16, 1).unwrap_err().code(),
            "owner_budget"
        );
        assert_eq!(trial.work, Some(16));

        trial.work = Some(u128::MAX - 1);
        assert_eq!(
            charge_work(&mut trial, u128::MAX, 2).unwrap_err().code(),
            "size_overflow"
        );
        assert_eq!(trial.work, Some(u128::MAX - 1));
        charge_work(&mut trial, u128::MAX, 1).unwrap();
        assert_eq!(trial.work, Some(u128::MAX));
        assert!(matches!(
            producer::input_bytes([u128::MAX, 1], u128::MAX),
            Err(producer::Error::InputSizeOverflow)
        ));
    }
}
