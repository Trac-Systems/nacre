//! Import the completed output of an admitted contributor job.

use std::{io::Read, mem::size_of};

use nacre_codec::Hash;
use nacre_edit::Limits;
use nacre_order::node::{At, BranchSnapshot, ReadPin};
use nacre_store::{PinnedVersion, Release};
use nacre_work::{
    Error as ImportError, ScriptAllowance, ScriptObjectKind, ScriptOutput, ScriptRecord, model,
    verify_script_artifact,
};

use super::{provider, runner};
use crate::local::{admit::JobBinding, manifest::schema::Code};

pub(crate) const OPERATION: &str = "work/build";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Scope {
    pub(crate) job: JobBinding,
    pub(crate) principal: Hash,
    pub(crate) at: At,
    genesis: Hash,
    release: Release,
    snapshot: BranchSnapshot,
    pub(crate) teacher_review: Option<Hash>,
}

impl Scope {
    pub(crate) fn new<D>(
        job: JobBinding,
        principal: Hash,
        pin: &ReadPin<'_, D>,
    ) -> Result<Self, Code> {
        let at = pin.at();
        if (at.network, at.fork) != (job.net.network_id(), job.net.fork_id()) {
            return Err(Code::WrongBranch);
        }
        Ok(Self {
            job,
            principal,
            at,
            genesis: pin.genesis().hash(),
            release: pin.release(),
            snapshot: pin.snapshot(),
            teacher_review: None,
        })
    }

    /// The owner reopens the saved snapshot against the live coordinator.
    pub(crate) fn check_pin<D>(&self, pin: &ReadPin<'_, D>) -> Result<(), Code> {
        if self.snapshot != pin.snapshot()
            || self.at != pin.at()
            || self.release != pin.release()
            || self.genesis != pin.genesis().hash()
        {
            return Err(Code::StaleReference);
        }
        Ok(())
    }

    pub(crate) fn snapshot(self) -> BranchSnapshot {
        self.snapshot
    }

    fn model_job(self) -> Result<model::Job, Code> {
        Ok(model::Job {
            id: self.job.id,
            principal: self.principal,
            grant: self.job.grant.ok_or(Code::PermissionDenied)?.0,
            network: self.at.network,
            fork: self.at.fork,
        })
    }
}

/// Approved independently of the reported output. The program and its
/// environment are part of the immutable Script record.
pub(crate) enum Approval<'a> {
    Script {
        version: &'a PinnedVersion,
        program: &'a ScriptRecord,
        intended: ScriptOutput,
    },
    Model {
        profile: provider::Profile<'a>,
        intended: model::Artifact<'a>,
        metadata: model::Metadata,
    },
}

pub(crate) enum Completion<'a> {
    Script {
        scope: Scope,
        report: runner::Report,
        record: &'a ScriptRecord,
        output: ScriptOutput,
    },
    Model {
        lineage: &'a provider::Lineage<'a>,
        ledger: model::Evidence<'a>,
        recipe: &'a nacre_edit::Recipe,
        probe_bytes: &'a [u64],
        data_bytes: &'a [u64],
        output: model::Artifact<'a>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Object {
    Script(ScriptObjectKind),
    Model(model::Object),
}

#[derive(Debug)]
pub(crate) enum Error {
    Job(Code),
    Import(ImportError),
}

impl From<Code> for Error {
    fn from(error: Code) -> Self {
        Self::Job(error)
    }
}

impl From<ImportError> for Error {
    fn from(error: ImportError) -> Self {
        Self::Import(error)
    }
}

/// The isolated owner supplies the exact job's object reader. Its live check
/// covers the original grant, cancellation, expiry, and the checked source.
/// Publication repeats that check in the transaction that completes the job.
pub(crate) trait Inputs {
    type Reader: Read;

    fn check(&self, scope: Scope) -> Result<(), Code>;
    fn open(
        &mut self,
        scope: Scope,
        kind: Object,
        id: Hash,
    ) -> nacre_work::Result<Option<Self::Reader>>;
}

pub(crate) trait Store: Inputs {
    fn publish(&mut self, payload: VerifiedPayload) -> Result<(), Code>;
}

/// Only an importer can construct this receipt. The publisher uses the
/// EditPayload owner codec and the original job scope for the Artifact.
pub(crate) struct VerifiedPayload {
    scope: Scope,
    reference: model::ObjectRef,
    source: Object,
}

/// Routes the reviewed inputs and verified result through the original job.
pub(crate) struct JobStore<'a, S, D, T> {
    pub(crate) jobs: &'a mut crate::local::jobs::Jobs,
    pub(crate) node: &'a nacre_order::node::Coordinator<S, D>,
    pub(crate) principal: &'a str,
    pub(crate) inputs: &'a mut T,
}

impl<S, D, T: Inputs> Inputs for JobStore<'_, S, D, T> {
    type Reader = T::Reader;

    fn check(&self, scope: Scope) -> Result<(), Code> {
        self.inputs.check(scope)
    }

    fn open(
        &mut self,
        scope: Scope,
        kind: Object,
        id: Hash,
    ) -> nacre_work::Result<Option<Self::Reader>> {
        self.inputs.open(scope, kind, id)
    }
}

impl<S: nacre_exam::CatalogSource, D: Clone, T: Inputs<Reader: std::io::Seek>> Store
    for JobStore<'_, S, D, T>
{
    fn publish(&mut self, payload: VerifiedPayload) -> Result<(), Code> {
        let scope = payload.scope();
        let pin = self
            .node
            .read_on(scope.snapshot(), nacre_order::node::Select::At(scope.at))
            .map_err(|error| crate::local::branch::read_code(&error))?;
        scope.check_pin(&pin)?;
        let mut source = self
            .inputs
            .open(scope, payload.source, payload.reference().id)
            .map_err(|error| match error {
                ImportError::Limit(_) => Code::LimitExceeded,
                ImportError::Io(_) | ImportError::Store(_) => Code::Unavailable,
                _ => Code::Unverified,
            })?
            .ok_or(Code::MissingData)?;
        // Opening the exact source may discover a cancellation or stale input.
        self.check(scope)?;
        self.jobs.accept_build(
            self.principal,
            scope.job,
            self.node,
            &pin,
            &payload,
            &mut source,
        )?;
        Ok(())
    }
}

impl VerifiedPayload {
    /// Publish bytes already verified by the local multi-run review owner.
    /// The job store independently checks the exact encoded payload on import.
    pub(crate) fn teacher(scope: Scope, raw: &[u8]) -> Result<Self, Code> {
        if scope.teacher_review.is_none() {
            return Err(Code::PermissionDenied);
        }
        Ok(Self {
            scope,
            reference: model::ObjectRef {
                id: nacre_codec::h(nacre_codec::HashContext::EditPayload, raw),
                bytes: raw.len() as u64,
            },
            source: Object::Model(model::Object::Payload),
        })
    }

    pub(crate) fn scope(&self) -> Scope {
        self.scope
    }

    pub(crate) fn reference(&self) -> model::ObjectRef {
        self.reference
    }

    pub(crate) fn edit_payload(&self) -> Result<crate::local::objects::Reference, Code> {
        crate::local::objects::Reference::declared(
            "EditPayload",
            self.reference.bytes,
            self.reference.id,
        )
    }

    #[cfg(all(unix, test))]
    pub(crate) fn fixture(scope: Scope, limits: &Limits) -> (Self, Vec<u8>) {
        let raw = tests::payload(
            tests::recipe(nacre_edit::Origin::Script {
                builder_id: format!("fixture-{}", scope.job.id[0]),
            }),
            limits,
        );
        let bytes = raw.len() as u64;
        nacre_edit::EditPayload::read_sized(&mut raw.as_slice(), bytes, limits).unwrap();
        (
            Self {
                scope,
                reference: model::ObjectRef {
                    id: nacre_codec::h(nacre_codec::HashContext::EditPayload, &raw),
                    bytes,
                },
                source: Object::Script(ScriptObjectKind::Payload),
            },
            raw,
        )
    }
}

pub(crate) struct Build<'a> {
    scope: Scope,
    limits: Limits,
    approval: Option<Approval<'a>>,
}

pub(crate) enum Allowance<'a> {
    Script(&'a mut ScriptAllowance),
    Model {
        /// Work spent projecting the transport receipt into importer rows.
        /// The row buffer must also fit the caller's available workspace.
        rows: &'a mut u128,
        workspace: u128,
        verify: &'a mut model::Allowance,
    },
}

impl<'a> Build<'a> {
    pub(crate) fn new<D>(
        scope: Scope,
        pin: &ReadPin<'_, D>,
        approval: Approval<'a>,
    ) -> Result<Self, Code> {
        scope.check_pin(pin)?;
        scope.job.grant.ok_or(Code::PermissionDenied)?;
        Ok(Self {
            scope,
            limits: pin.edit_limits(),
            approval: Some(approval),
        })
    }

    pub(crate) fn complete(
        &mut self,
        caller: Scope,
        completion: Completion<'_>,
        allowance: Allowance<'_>,
        store: &mut impl Store,
    ) -> Result<(), Error> {
        if caller.job != self.scope.job || caller.principal != self.scope.principal {
            return Err(Code::PermissionDenied.into());
        }
        if caller != self.scope {
            return Err(Code::StaleReference.into());
        }
        let approval = self.approval.as_ref().ok_or(Code::StaleReference)?;
        store.check(self.scope)?;
        let (reference, source) = match (approval, completion, allowance) {
            (
                Approval::Script {
                    version,
                    program,
                    intended,
                },
                Completion::Script {
                    scope,
                    report,
                    record,
                    output,
                },
                Allowance::Script(allowance),
            ) => {
                if scope != self.scope {
                    return Err(Code::PermissionDenied.into());
                }
                if report.cause != runner::Cause::Complete || report.cleanup_pending {
                    return Err(Code::Unverified.into());
                }
                if *version.release() != self.scope.release {
                    return Err(Code::StaleReference.into());
                }
                let verified = verify_script_artifact(
                    (version, self.scope.snapshot.revision),
                    (program, *intended),
                    (record, output),
                    &self.limits,
                    allowance,
                    |kind, id| store.open(self.scope, Object::Script(kind), id),
                )?;
                let output = verified.output().payload;
                (
                    model::ObjectRef {
                        id: output.id,
                        bytes: output.bytes,
                    },
                    Object::Script(ScriptObjectKind::Payload),
                )
            }
            (
                Approval::Model {
                    profile,
                    intended,
                    metadata,
                },
                Completion::Model {
                    lineage,
                    ledger,
                    recipe,
                    probe_bytes,
                    data_bytes,
                    output,
                },
                Allowance::Model {
                    rows,
                    workspace,
                    verify,
                },
            ) => {
                let binding = lineage.binding();
                let observed = model_binding(binding);
                let job = self.scope.model_job()?;
                if observed.job != job || binding.profile != *profile {
                    return Err(Code::PermissionDenied.into());
                }
                let attempts = map_attempts(lineage, rows, workspace)?;
                let record = model::Record {
                    approved: model::Binding {
                        job,
                        model_id: profile.model_id,
                        endpoint: profile.endpoint,
                    },
                    receipt: model::Evidence {
                        binding: observed,
                        attempts: &attempts,
                        metadata: *metadata,
                    },
                    ledger,
                    recipe,
                    metadata: *metadata,
                    probe_bytes,
                    data_bytes,
                };
                let payload = model::verify_model_artifact(
                    &record,
                    *intended,
                    output,
                    &self.limits,
                    verify,
                    |kind, id| store.open(self.scope, Object::Model(kind), id),
                )?
                .payload();
                (payload, Object::Model(model::Object::Payload))
            }
            _ => return Err(Code::PermissionDenied.into()),
        };
        store.check(self.scope)?;
        store.publish(VerifiedPayload {
            scope: self.scope,
            reference,
            source,
        })?;
        self.approval = None;
        Ok(())
    }
}

fn model_job(job: provider::Job) -> model::Job {
    model::Job {
        id: job.id,
        principal: job.principal,
        grant: job.grant,
        network: job.net.network_id(),
        fork: job.net.fork_id(),
    }
}

fn model_binding(binding: provider::Binding<'_>) -> model::Binding<'_> {
    model::Binding {
        job: model_job(binding.job),
        model_id: binding.profile.model_id,
        endpoint: binding.profile.endpoint,
    }
}

fn map_attempts<'a>(
    lineage: &'a provider::Lineage<'_>,
    remaining: &mut u128,
    workspace: u128,
) -> Result<Vec<model::Attempt<'a>>, ImportError> {
    let source = lineage.attempts();
    let count = source.len() as u128;
    count
        .checked_mul(size_of::<model::Attempt<'_>>() as u128)
        .filter(|&bytes| bytes <= workspace)
        .ok_or(ImportError::Limit("build receipt workspace"))?;
    let left = remaining
        .checked_sub(count)
        .ok_or(ImportError::Limit("build receipt rows"))?;
    let mut mapped = Vec::new();
    mapped
        .try_reserve_exact(source.len())
        .map_err(|_| ImportError::Limit("build receipt workspace"))?;
    *remaining = left;
    for row in source {
        mapped.push(model::Attempt {
            job: model_job(row.attempt.job),
            number: row.attempt.number,
            retry_of: row.attempt.retry_of,
            request: row.request_hash,
            request_id: row.request_id.as_deref(),
            response: row.response_hash,
            outcome: match row.result {
                Ok(()) => model::Outcome::Completed,
                Err(provider::Error::ProviderFailed) => model::Outcome::ProviderFailed,
                Err(_) => model::Outcome::Unresolved,
            },
        });
    }
    Ok(mapped)
}

pub(crate) mod operation {
    use super::*;
    use crate::local::{
        admit::{Attempt, Authorized, Check, Effect, Identity, Policy, budget},
        codec::Value,
        spend::Training,
        units::WorkHeight,
    };

    #[derive(Eq, PartialEq)]
    pub(crate) struct Intent {
        pub(crate) scope: Scope,
        pub(crate) principal: String,
        /// Identity of the reviewed immutable profile and its program.
        pub(crate) program: Hash,
    }

    /// Provisioned by the trusted contributor owner. The reviewed source
    /// and admission terms must come from its checked state. On a live
    /// recheck it uses the saved intent and reopens that exact source.
    pub(crate) trait Jobs: Send {
        fn height(&self) -> Result<WorkHeight, Code>;
        fn review(
            &self,
            check: &Check<'_, (), Intent>,
        ) -> Result<Authorized<Intent, Training>, Code>;
        fn enqueue(&mut self, intent: &Intent) -> Result<(), Code>;

        fn metered(
            &self,
            _check: &Check<'_, (), Intent>,
            _intent: &Intent,
            _hosting: crate::local::admit::Hosting,
        ) -> Result<Option<budget::MeteredEffect>, Code> {
            Ok(None)
        }

        fn meter_clock(&self) -> Result<u64, Code> {
            Err(Code::Unavailable)
        }
    }

    pub(crate) struct Owner(pub(crate) Box<dyn Jobs>);

    impl Policy for Owner {
        type Intent = Intent;
        type HumanReview = ();

        fn height(&self) -> Result<WorkHeight, Code> {
            self.0.height()
        }

        fn metered(
            &self,
            check: &Check<'_, (), Intent>,
            intent: &Intent,
            hosting: crate::local::admit::Hosting,
        ) -> Result<Option<budget::MeteredEffect>, Code> {
            let plan = self.0.metered(check, intent, hosting)?;
            if let Some(plan) = &plan {
                if plan.job != intent.scope.job {
                    return Err(Code::PermissionDenied);
                }
                if plan.domain != intent.scope.at {
                    return Err(Code::WrongBranch);
                }
            }
            Ok(plan)
        }

        fn meter_clock(&self) -> Result<u64, Code> {
            self.0.meter_clock()
        }

        fn dispatch_usage(
            &self,
            operation: &str,
            _intent: &Intent,
            _outcome: &Result<Value, Code>,
        ) -> Option<budget::Cost> {
            // The registered start only queues a local job. Subsequent
            // effects must carry their own reviewed cost and measurement.
            (operation == OPERATION).then(budget::Cost::default)
        }

        fn training(
            &self,
            check: &Check<'_, (), Intent>,
        ) -> Result<Authorized<Intent, Training>, Code> {
            if check.operation != OPERATION
                || !matches!(
                    check.attempt,
                    Attempt::Work {
                        kind: Effect::Work,
                        ..
                    }
                )
            {
                return Err(Code::PermissionDenied);
            }
            let (invoking, job) = match check.identity {
                Identity::Scoped { invoking, .. } => (invoking, None),
                Identity::Job {
                    invoking, binding, ..
                } => (invoking, Some(*binding)),
                Identity::Human(_) => return Err(Code::PermissionDenied),
            };
            let allowed = self.0.review(check)?;
            let intent = &allowed.intent;
            if intent.principal != invoking.principal
                || intent.scope.job.net != check.net
                || intent.scope.job.grant != Some(allowed.limits.grant)
                || job.is_some_and(|job| job != intent.scope.job)
            {
                return Err(Code::PermissionDenied);
            }
            Ok(allowed)
        }
    }

    impl Owner {
        pub(crate) fn start_queued(&mut self, intent: &Intent) -> Result<Value, Code> {
            self.0.enqueue(intent)?;
            Ok(Value::Object(
                [(
                    "job_id".into(),
                    Value::String(
                        blake3::Hash::from_bytes(intent.scope.job.id)
                            .to_hex()
                            .to_string(),
                    ),
                )]
                .into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::Cursor,
        num::NonZeroUsize,
        path::{Path, PathBuf},
        sync::Arc,
        time::Duration,
    };

    use nacre_codec::{Encode, HashContext, Hasher, Network, VarU64, h};
    use nacre_crypto::Net;
    use nacre_edit::{
        DataRef, EditPayload, Kind, Op, Origin, Probe, Recipe, Region, Span, probe_result_hash,
        recipe_input_hash,
    };
    use nacre_exam::{CatalogSource, Fixture, ObjectKey};
    use nacre_order::node::{Coordinator, Select};
    use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
    use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};
    use nacre_store::Manifest;
    use nacre_work::{ScriptObject, ScriptOrigin};

    use super::*;
    use crate::local::{admit::Hosting, journal::GrantId};

    const PRINCIPAL: Hash = [2; 32];
    const BUILDER: &str = "builder";
    const GRANT: GrantId = GrantId([3; 32]);
    const ACCOUNT: Hash = [4; 32];
    const ACTUAL: provider::Demand = provider::Demand {
        response_bytes: 3,
        input_tokens: 2,
        output_tokens: 3,
        millis: 7,
        money: 11,
    };
    const RESPONSE: &[u8] = b"out";

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let path = std::env::temp_dir().join(format!(
                "nacre-build-{}-{}",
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
    struct Catalog(Arc<TraceFile>);

    impl CatalogSource for Catalog {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            Ok(self.0.get(key.kind.name(), &key.id).map(|object| {
                assert!(object.wire().len() <= max);
                object.wire().to_vec()
            }))
        }
    }

    fn node(path: &Path) -> Coordinator<Catalog, Fixture> {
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
        Coordinator::fixture(
            path,
            &genesis.genesis,
            &table,
            Catalog(Arc::new(objects)),
            vec![],
        )
        .unwrap()
    }

    type Pin<'a> = ReadPin<'a, Fixture>;

    fn binding(pin: &Pin<'_>, id: u8) -> JobBinding {
        JobBinding {
            id: [id; 32],
            net: Net::new(pin.at().network, pin.at().fork).unwrap(),
            grant: Some(GRANT),
            hosting: Hosting::Standalone,
        }
    }

    struct ImportStore<'a> {
        node: &'a Coordinator<Catalog, Fixture>,
        scope: Scope,
        objects: Vec<(Object, Hash, Vec<u8>)>,
        opens: usize,
        on_open: Option<Code>,
        refused: Option<Code>,
        published: Option<model::ObjectRef>,
    }

    impl<'a> ImportStore<'a> {
        fn new(node: &'a Coordinator<Catalog, Fixture>, scope: Scope) -> Self {
            Self {
                node,
                scope,
                objects: vec![],
                opens: 0,
                on_open: None,
                refused: None,
                published: None,
            }
        }
    }

    impl Inputs for ImportStore<'_> {
        type Reader = Cursor<Vec<u8>>;

        fn check(&self, scope: Scope) -> Result<(), Code> {
            if scope != self.scope {
                return Err(Code::PermissionDenied);
            }
            if let Some(code) = self.refused {
                return Err(code);
            }
            if self.published.is_some() {
                return Err(Code::StaleReference);
            }
            let pin = self
                .node
                .read_on(scope.snapshot(), Select::At(scope.at))
                .map_err(|_| Code::StaleReference)?;
            scope.check_pin(&pin)
        }

        fn open(
            &mut self,
            scope: Scope,
            kind: Object,
            id: Hash,
        ) -> nacre_work::Result<Option<Self::Reader>> {
            assert!(scope == self.scope);
            self.opens += 1;
            if let Some(code) = self.on_open.take() {
                self.refused = Some(code);
            }
            Ok(self.objects.iter().find_map(|(k, object, raw)| {
                (*k == kind && *object == id).then(|| Cursor::new(raw.clone()))
            }))
        }
    }

    impl Store for ImportStore<'_> {
        fn publish(&mut self, payload: VerifiedPayload) -> Result<(), Code> {
            self.check(payload.scope())?;
            let reference = payload.reference();
            #[cfg(unix)]
            {
                let typed = payload.edit_payload()?;
                assert_eq!((typed.id(), typed.bytes()), (reference.id, reference.bytes));
            }
            let raw = self
                .objects
                .iter()
                .find_map(|(kind, id, raw)| {
                    (*kind == payload.source && *id == reference.id).then_some(raw)
                })
                .ok_or(Code::MissingData)?;
            if raw.len() as u64 != reference.bytes
                || h(HashContext::EditPayload, raw) != reference.id
            {
                return Err(Code::Unverified);
            }
            self.published = Some(reference);
            Ok(())
        }
    }

    pub(super) fn recipe(contributor: Origin) -> Recipe {
        Recipe {
            method: "fixture-v1".into(),
            optimizer: "none".into(),
            settings: vec![],
            seed: [0; 32],
            contributor,
            probes: vec![],
            data: vec![],
        }
    }

    pub(super) fn payload(recipe: Recipe, limits: &Limits) -> Vec<u8> {
        EditPayload {
            kind: Kind::Replace,
            rebase: false,
            operations: vec![Op::Replace {
                dst: Region {
                    tensor_id: 0,
                    slot: None,
                    axes: vec![Span { lo: 0, hi: 1 }; 2],
                },
                values: vec![1.0f32.to_bits()],
            }],
            recipe,
        }
        .encode(limits)
        .unwrap()
    }

    fn script_object(
        store: &mut ImportStore<'_>,
        kind: ScriptObjectKind,
        raw: &[u8],
    ) -> ScriptObject {
        let id = match kind {
            ScriptObjectKind::Payload => h(HashContext::EditPayload, raw),
            kind => {
                let label = match kind {
                    ScriptObjectKind::Program => "ScriptProgram",
                    ScriptObjectKind::Environment => "ScriptEnvironment",
                    ScriptObjectKind::Result => "ScriptResult",
                    _ => unreachable!(),
                };
                let mut hasher = Hasher::new(HashContext::ApiObject);
                hasher.update(&VarU64(label.len() as u64).encode_to_vec());
                hasher.update(label.as_bytes());
                hasher.update(raw);
                hasher.finalize()
            }
        };
        store.objects.push((Object::Script(kind), id, raw.to_vec()));
        ScriptObject {
            id,
            bytes: raw.len() as u64,
            origin: ScriptOrigin::Fixture,
        }
    }

    fn script_allowance() -> ScriptAllowance {
        ScriptAllowance {
            log_bytes: u128::MAX,
            storage_bytes: u128::MAX,
            reread_bytes: u128::MAX,
            hash_bytes: u128::MAX,
            opens: u128::MAX,
        }
    }

    fn model_allowance() -> model::Allowance {
        model::Allowance {
            records: u128::MAX,
            recipe_bytes: u128::MAX,
            storage_bytes: u128::MAX,
            reread_bytes: u128::MAX,
            hash_bytes: u128::MAX,
            opens: u128::MAX,
        }
    }

    fn assert_job_error(result: Result<(), Error>, code: Code) {
        assert!(
            matches!(result, Err(Error::Job(error)) if error == code),
            "{result:?}"
        );
    }

    fn assert_invalid(result: Result<(), Error>, reason: &'static str) {
        assert!(
            matches!(result, Err(Error::Import(ImportError::Invalid(error))) if error == reason),
            "{result:?}",
        );
    }

    fn assert_limit(result: Result<(), Error>, reason: &'static str) {
        assert!(
            matches!(result, Err(Error::Import(ImportError::Limit(error))) if error == reason),
            "{result:?}",
        );
    }

    fn script_fixture(
        root: &Path,
        pin: &Pin<'_>,
        store: &mut ImportStore<'_>,
    ) -> (PinnedVersion, ScriptRecord, ScriptOutput) {
        use ScriptObjectKind::{Environment, Payload, Program, Result as ScriptResult};

        let scope = store.scope;
        let manifest = Manifest::zero(nacre_model::Config::nacre_tiny()).unwrap();
        let model_store = nacre_store::Store::open(root).unwrap();
        model_store
            .publish(&scope.release, &manifest, |_| Ok(()))
            .unwrap();
        let version = model_store.pin(&scope.release, |_| Ok(())).unwrap();
        let limits = pin.edit_limits();
        let record = ScriptRecord {
            release: scope.release,
            revision: scope.snapshot.revision,
            origin: ScriptOrigin::Fixture,
            program: script_object(store, Program, b"fixture program"),
            environment: script_object(store, Environment, b"fixture environment"),
            recipe: recipe(Origin::Script {
                builder_id: "fixture-script".into(),
            }),
            data: vec![],
            probes: vec![],
            order: vec![],
        };
        let output = ScriptOutput {
            result: script_object(store, ScriptResult, b"inert output"),
            payload: script_object(store, Payload, &payload(record.recipe.clone(), &limits)),
        };
        (version, record, output)
    }

    fn script_receipt(scope: Scope, record: &ScriptRecord, output: ScriptOutput) -> Completion<'_> {
        Completion::Script {
            scope,
            record,
            output,
            report: runner::Report {
                cause: runner::Cause::Complete,
                reached: runner::Resources::default(),
                elapsed: Duration::ZERO,
                cleanup_pending: false,
            },
        }
    }

    fn verify_script(root: &Path, node: &Coordinator<Catalog, Fixture>, pin: &Pin<'_>) {
        let scope = Scope::new(binding(pin, 8), PRINCIPAL, pin).unwrap();
        let mut store = ImportStore::new(node, scope);
        let (version, record, output) = script_fixture(&root.join("model"), pin, &mut store);
        let approve = || Approval::Script {
            version: &version,
            program: &record,
            intended: output,
        };
        let receipt = |scope, record| script_receipt(scope, record, output);
        let mut build = Build::new(scope, pin, approve()).unwrap();
        let complete = |build: &mut Build<'_>, store: &mut ImportStore<'_>, caller, receipt| {
            build.complete(
                caller,
                receipt,
                Allowance::Script(&mut script_allowance()),
                store,
            )
        };

        // Script completion has no provider input or transport. A second
        // principal cannot open even the first object of the same job.
        let foreign = Scope {
            principal: [13; 32],
            ..scope
        };
        assert_job_error(
            complete(&mut build, &mut store, foreign, receipt(scope, &record)),
            Code::PermissionDenied,
        );
        assert_job_error(
            complete(&mut build, &mut store, scope, receipt(foreign, &record)),
            Code::PermissionDenied,
        );
        assert_eq!(store.opens, 0);

        let mut changed = record.clone();
        changed.environment.id = [0; 32];
        assert!(matches!(
            complete(&mut build, &mut store, scope, receipt(scope, &changed)),
            Err(Error::Import(ImportError::Invalid(_)))
        ));
        assert_eq!(store.opens, 0);

        let mut stopped = receipt(scope, &record);
        if let Completion::Script { report, .. } = &mut stopped {
            report.cause = runner::Cause::Stopped;
        }
        assert_job_error(
            complete(&mut build, &mut store, scope, stopped),
            Code::Unverified,
        );
        assert_eq!(store.opens, 0);

        for code in [Code::Cancelled, Code::StaleReference] {
            store.on_open = Some(code);
            assert_job_error(
                complete(&mut build, &mut store, scope, receipt(scope, &record)),
                code,
            );
            assert_eq!(store.published, None);
            store.refused = None;
        }
        let object = store.objects.remove(0);
        assert_invalid(
            complete(&mut build, &mut store, scope, receipt(scope, &record)),
            "missing script object",
        );
        assert_eq!(store.published, None);
        store.objects.insert(0, object);

        let payload_entry = store.objects.last_mut().unwrap();
        let tail = payload_entry.2.pop().unwrap();
        assert!(complete(&mut build, &mut store, scope, receipt(scope, &record)).is_err());
        assert_eq!(store.published, None);
        store.objects.last_mut().unwrap().2.push(tail);

        let demand = u128::from(output.payload.bytes);
        for cap in [demand - 1, demand, demand + 1] {
            let mut build = Build::new(scope, pin, approve()).unwrap();
            build.limits.payload_bytes = cap;
            let result = complete(&mut build, &mut store, scope, receipt(scope, &record));
            if cap < demand {
                assert_limit(result, "script payload bytes");
                assert_eq!(store.published, None);
            } else {
                result.unwrap();
                assert_eq!(
                    store.published,
                    Some(model::ObjectRef {
                        id: output.payload.id,
                        bytes: output.payload.bytes,
                    })
                );
                let opens = store.opens;
                assert_job_error(
                    complete(&mut build, &mut store, scope, receipt(scope, &record)),
                    Code::StaleReference,
                );
                assert_eq!(store.opens, opens);
                store.published = None;
            }
        }
        complete(&mut build, &mut store, scope, receipt(scope, &record)).unwrap();
    }

    struct Transport {
        calls: usize,
        ledger: Vec<model::Attempt<'static>>,
        ids: &'static [&'static str],
        profile: provider::Profile<'static>,
        fail_first: bool,
    }

    impl provider::Transport for Transport {
        type Permit = provider::Attempt;

        fn route(&self, profile: provider::Profile<'_>) -> provider::Route {
            assert!(self.profile == profile);
            provider::Route::Direct
        }

        fn reserve(
            &mut self,
            attempt: provider::Attempt,
            binding: provider::Binding<'_>,
            _: provider::Payment,
            _: provider::Budget,
        ) -> Result<Self::Permit, provider::Error> {
            assert!(binding.job == attempt.job);
            Ok(attempt)
        }

        fn exchange(
            &mut self,
            permit: Self::Permit,
            exchange: provider::Exchange<'_>,
        ) -> Option<provider::Reply<'_>> {
            assert!(permit == exchange.attempt);
            let request_id = self.ids.get(self.calls).copied();
            let completed = !self.fail_first || self.calls != 0;
            self.calls += 1;
            self.ledger.push(model::Attempt {
                job: model_job(permit.job),
                number: permit.number,
                retry_of: permit.retry_of,
                request: *blake3::hash(exchange.request).as_bytes(),
                request_id,
                response: Some(*blake3::hash(RESPONSE).as_bytes()),
                outcome: if completed {
                    model::Outcome::Completed
                } else {
                    model::Outcome::ProviderFailed
                },
            });
            Some(provider::Reply {
                profile: self.profile,
                route: provider::Route::Direct,
                attempt: permit,
                request_id,
                body: RESPONSE,
                reached: ACTUAL,
                completed,
            })
        }
    }

    const IDS: [&str; 2] = ["fixture-first", "fixture-retry"];
    const PROFILE_NAMES: [&str; 4] = ["fixture-a", "fixture-b", "fixture-c", "fixture-d"];

    fn profiles() -> [provider::Profile<'static>; 4] {
        PROFILE_NAMES.map(|model_id| provider::Profile {
            vendor: provider::Vendor::Approved,
            model_id,
            endpoint: "https://provider.invalid/in-process",
        })
    }

    fn provider_job(scope: Scope) -> provider::Job {
        provider::Job {
            id: scope.job.id,
            principal: scope.principal,
            grant: GRANT.0,
            net: scope.job.net,
        }
    }

    fn provider_approval(
        job: provider::Job,
        profile: provider::Profile<'static>,
        ceiling: provider::Budget,
        expiry: u64,
    ) -> (provider::Payment, provider::Approval<'static>) {
        let binding = provider::Binding { job, profile };
        let payment = provider::Payment {
            account: ACCOUNT,
            key_id: 0,
            currency: [7; 32],
        };
        (
            payment,
            provider::Approval {
                consent: Some(provider::Consent {
                    binding,
                    expires_ms: expiry,
                }),
                cost: Some(provider::CostAuthority {
                    binding,
                    payment,
                    expires_ms: expiry,
                    ceiling,
                }),
            },
        )
    }

    fn verify_model(
        node: &Coordinator<Catalog, Fixture>,
        pin: &Pin<'_>,
        scope: Scope,
        roster: &provider::Roster<'_>,
        profile: provider::Profile<'static>,
    ) {
        let job = provider_job(scope);
        let (payment, approval) =
            provider_approval(job, profile, provider::Budget([2, 6, 6, 10, 14, 22]), 15);
        let mut run = provider::Run::open(
            Some(roster),
            job,
            provider::Program::Model(profile),
            payment,
            approval,
            0,
        )
        .unwrap();
        let mut transport = Transport {
            calls: 0,
            ledger: vec![],
            ids: &IDS,
            profile,
            fail_first: true,
        };
        assert_eq!(
            run.attempt(&mut transport, approval, 0, false, ACTUAL, b"req"),
            Err(provider::Error::ProviderFailed)
        );
        assert_eq!(
            run.attempt(&mut transport, approval, 7, true, ACTUAL, b"req"),
            Ok(RESPONSE)
        );
        assert_eq!(transport.calls, 2);
        let model_binding = model::Binding {
            job: scope.model_job().unwrap(),
            model_id: profile.model_id,
            endpoint: profile.endpoint,
        };
        let recipe = recipe(Origin::Model {
            model_id: profile.model_id.into(),
            requests: IDS.map(str::to_owned).into(),
        });
        let mut store = ImportStore::new(node, scope);
        let raw = payload(recipe.clone(), &pin.edit_limits());
        let reference = model::ObjectRef {
            id: h(HashContext::EditPayload, &raw),
            bytes: raw.len() as u64,
        };
        store
            .objects
            .push((Object::Model(model::Object::Payload), reference.id, raw));
        let metadata = model::Metadata::Fixture;
        let output = model::Artifact {
            binding: model_binding,
            attempt: 2,
            response: *blake3::hash(RESPONSE).as_bytes(),
            payload: reference,
        };
        let approve = || Approval::Model {
            profile,
            intended: output,
            metadata,
        };
        let mut build = Build::new(scope, pin, approve()).unwrap();
        let lineage = run.lineage().unwrap();
        let receipt = |ledger, output| Completion::Model {
            lineage: &lineage,
            ledger: model::Evidence {
                binding: model_binding,
                attempts: ledger,
                metadata,
            },
            recipe: &recipe,
            data_bytes: &[],
            probe_bytes: &[],
            output,
        };
        let complete = |build: &mut Build<'_>,
                        store: &mut ImportStore<'_>,
                        receipt,
                        rows: &mut u128,
                        workspace| {
            build.complete(
                scope,
                receipt,
                Allowance::Model {
                    rows,
                    workspace,
                    verify: &mut model_allowance(),
                },
                store,
            )
        };
        let demand = (transport.ledger.len() * size_of::<model::Attempt<'_>>()) as u128;
        let valid = || receipt(transport.ledger.as_slice(), output);
        assert_job_error(
            build.complete(
                Scope {
                    principal: [13; 32],
                    ..scope
                },
                valid(),
                Allowance::Model {
                    rows: &mut 2,
                    workspace: demand,
                    verify: &mut model_allowance(),
                },
                &mut store,
            ),
            Code::PermissionDenied,
        );
        let invalid = receipt(&transport.ledger[..1], output);
        assert_invalid(
            complete(&mut build, &mut store, invalid, &mut 2, demand),
            "model request count",
        );
        let substituted = model::Artifact {
            attempt: 1,
            ..output
        };
        assert_invalid(
            complete(
                &mut build,
                &mut store,
                receipt(&transport.ledger, substituted),
                &mut 2,
                demand,
            ),
            "model artifact response",
        );
        assert_eq!(store.opens, 0);

        for cap in [demand - 1, demand, demand + 1] {
            let mut build = Build::new(scope, pin, approve()).unwrap();
            let mut rows = 2;
            let result = complete(&mut build, &mut store, valid(), &mut rows, cap);
            if cap < demand {
                assert_limit(result, "build receipt workspace");
                assert_eq!(rows, 2);
            } else {
                result.unwrap();
                assert_eq!(rows, 0);
                assert_eq!(store.published.take(), Some(reference));
            }
        }
        for cap in [1, 2, 3] {
            let mut build = Build::new(scope, pin, approve()).unwrap();
            let mut rows = cap;
            let result = complete(&mut build, &mut store, valid(), &mut rows, demand);
            if cap < 2 {
                assert_limit(result, "build receipt rows");
                assert_eq!(rows, cap);
            } else {
                result.unwrap();
                assert_eq!(rows, cap - 2);
                assert_eq!(store.published.take(), Some(reference));
            }
        }

        let bytes = u128::from(reference.bytes);
        for cap in [bytes - 1, bytes, bytes + 1] {
            let mut build = Build::new(scope, pin, approve()).unwrap();
            build.limits.payload_bytes = cap;
            let result = complete(&mut build, &mut store, valid(), &mut 2, demand);
            if cap < bytes {
                assert_limit(result, "model payload bytes");
                assert_eq!(store.published, None);
            } else {
                result.unwrap();
                assert_eq!(store.published.take(), Some(reference));
            }
        }

        let object = store.objects.pop().unwrap();
        assert_invalid(
            complete(&mut build, &mut store, valid(), &mut 2, demand),
            "missing model object",
        );
        assert_eq!(store.published, None);
        store.objects.push(object);
        for code in [Code::Cancelled, Code::StaleReference] {
            store.on_open = Some(code);
            assert_job_error(
                complete(&mut build, &mut store, valid(), &mut 2, demand),
                code,
            );
            assert_eq!(store.published, None);
            store.refused = None;
        }
        let last = store.objects.last_mut().unwrap().2.pop().unwrap();
        assert!(complete(&mut build, &mut store, valid(), &mut 2, demand).is_err());
        assert_eq!(store.published, None);
        store.objects.last_mut().unwrap().2.push(last);
        #[cfg(unix)]
        verify_model_job(&mut build, &mut store, pin, valid(), demand);
        #[cfg(not(unix))]
        {
            complete(&mut build, &mut store, valid(), &mut 2, demand).unwrap();
            assert_eq!(store.published, Some(reference));
        }
        assert_eq!(transport.calls, 2);
        assert_job_error(
            complete(&mut build, &mut store, valid(), &mut 2, demand),
            Code::StaleReference,
        );
        if profile.model_id == PROFILE_NAMES[0] {
            model_fields(&mut store, pin, &run, &transport.ledger, profile, output);
        }
    }

    #[cfg(unix)]
    fn verify_model_job(
        build: &mut Build<'_>,
        inputs: &mut ImportStore<'_>,
        pin: &Pin<'_>,
        receipt: Completion<'_>,
        workspace: u128,
    ) {
        use crate::local::{
            auth::{Client, Invoker},
            cli::{agent_test_auth, agent_test_handle},
            jobs::{Caps, Jobs},
            objects::Reference,
            roots::tests::TestTree,
        };

        const ACTOR: Invoker<'_> = Invoker {
            principal: BUILDER,
            client: Client::Cli,
        };
        const OPS: &str = r#"["jobs/read","jobs/status"]"#;
        let scope = inputs.scope;
        let node = inputs.node;
        let data = TestTree::new();
        let config = TestTree::new();
        let permissions = format!(
            r#"{{"version":1,"grants":[{{"principal":"{BUILDER}","client":"cli","network":{},"fork":{},"operations":{OPS}}}]}}"#,
            scope.at.network, scope.at.fork,
        );
        let (root, mut auth) =
            agent_test_auth(&data.0, &config.0, scope.job.net, permissions.as_bytes());
        let handle = agent_test_handle(&root, &mut auth, ACTOR, OPS);
        let mut jobs = Jobs::open(&root).unwrap();
        let caps = Caps {
            requests: 2,
            fee_cap: 0,
            spend_cap: 0,
            expiry: Some(20),
        };
        jobs.queue(scope.job, BUILDER, pin, caps, 1, None).unwrap();
        jobs.begin(BUILDER, scope.job.id).unwrap();
        build
            .complete(
                scope,
                receipt,
                Allowance::Model {
                    rows: &mut 2,
                    workspace,
                    verify: &mut model_allowance(),
                },
                &mut JobStore {
                    jobs: &mut jobs,
                    node,
                    principal: BUILDER,
                    inputs,
                },
            )
            .unwrap();
        drop(jobs);
        let mut jobs = Jobs::open(&root).unwrap();
        let status = jobs
            .status(&auth, ACTOR, &handle, node, scope.job.id)
            .unwrap();
        let artifact = Reference::from_value(status.get("result").unwrap(), "Artifact").unwrap();
        let descriptor = jobs
            .read(&auth, ACTOR, &handle, node, artifact.id(), (0, 4096))
            .unwrap();
        let descriptor: serde_json::Value = serde_json::from_slice(&descriptor).unwrap();
        let (_, digest, raw) = inputs.objects.last().unwrap();
        assert_eq!(descriptor["kind"], "EditPayload");
        assert_eq!(
            descriptor["digest"],
            blake3::Hash::from_bytes(*digest).to_hex().as_str()
        );
        assert_eq!(
            jobs.read(&auth, ACTOR, &handle, node, *digest, (0, 4096))
                .unwrap(),
            *raw
        );
    }

    fn model_fields(
        store: &mut ImportStore<'_>,
        pin: &Pin<'_>,
        run: &provider::Run<'_>,
        ledger: &[model::Attempt<'_>],
        profile: provider::Profile<'_>,
        output: model::Artifact<'_>,
    ) {
        let limits = pin.edit_limits();
        let metadata = model::Metadata::Fixture;
        let scope = store.scope;
        let raw = [42; 96];
        let data = recipe_input_hash(&raw, &limits).unwrap();
        let probe = probe_result_hash(&raw, &limits).unwrap();
        let mut recipe = recipe(Origin::Model {
            model_id: profile.model_id.into(),
            requests: IDS.map(str::to_owned).into(),
        });
        recipe.method = "fixture-method".repeat(3);
        recipe.settings = vec![0; 40];
        recipe.data = vec![
            DataRef {
                content_hash: data,
                license: "CC0-1.0".into(),
                locator: Some("example".repeat(128)),
            };
            2
        ];
        recipe.probes = vec![
            Probe {
                name: "fixture-probe".into(),
                config: vec![0; 40],
                result_hash: probe,
            };
            2
        ];
        let lengths = [raw.len() as u64; 2];
        let rows = ledger.len() as u128;
        let workspace = rows * size_of::<model::Attempt<'_>>() as u128;
        let make_evidence = |attempts| model::Evidence {
            binding: output.binding,
            attempts,
            metadata,
        };
        let lineage = run.lineage().unwrap();
        let mut available_rows = rows;
        let mapped = map_attempts(&lineage, &mut available_rows, workspace).unwrap();
        let record = model::Record {
            approved: output.binding,
            receipt: make_evidence(&mapped),
            ledger: make_evidence(ledger),
            recipe: &recipe,
            metadata,
            probe_bytes: &lengths,
            data_bytes: &lengths,
        };

        type Bound = (fn(&mut Limits) -> &mut u128, u128);
        let bounds: [Bound; 9] = [
            (
                |limits| &mut limits.recipe_bytes,
                recipe.encode(&limits).unwrap().len() as u128,
            ),
            (|limits| &mut limits.data, recipe.data.len() as u128),
            (|limits| &mut limits.probes, recipe.probes.len() as u128),
            (|limits| &mut limits.requests, rows),
            (|limits| &mut limits.text_bytes, recipe.method.len() as u128),
            (
                |limits| &mut limits.locator_bytes,
                recipe.data[0].locator.as_ref().unwrap().len() as u128,
            ),
            (
                |limits| &mut limits.config_bytes,
                recipe.probes[0].config.len() as u128,
            ),
            (
                |limits| &mut limits.settings_bytes,
                recipe.settings.len() as u128,
            ),
            (|limits| &mut limits.ref_bytes, raw.len() as u128),
        ];
        let complete = |store: &mut ImportStore<'_>, limits, output: model::Artifact<'_>| {
            let mut build = Build::new(
                scope,
                pin,
                Approval::Model {
                    profile,
                    intended: output,
                    metadata,
                },
            )
            .unwrap();
            build.limits = limits;
            let mut available_rows = rows;
            build.complete(
                scope,
                Completion::Model {
                    lineage: &lineage,
                    ledger: make_evidence(ledger),
                    recipe: &recipe,
                    probe_bytes: &lengths,
                    data_bytes: &lengths,
                    output,
                },
                Allowance::Model {
                    rows: &mut available_rows,
                    workspace,
                    verify: &mut model_allowance(),
                },
                store,
            )
        };
        for (index, (bound, demand)) in bounds.into_iter().enumerate() {
            for value in [demand - 1, demand, demand + 1] {
                let mut adjusted = limits;
                *bound(&mut adjusted) = value;
                store.published = None;
                store.objects.clear();
                if index == bounds.len() - 1 && value < demand {
                    let opens = store.opens;
                    assert_limit(complete(store, adjusted, output), "recipe reference bytes");
                    assert_eq!(store.opens, opens);
                    continue;
                }
                let projected = model::archive_model_recipe(
                    &record,
                    &adjusted,
                    &mut model_allowance(),
                    |id, bytes| {
                        store
                            .objects
                            .push((Object::Model(model::Object::Log), id, bytes.to_vec()));
                        Ok(())
                    },
                );
                if recipe.method.len() as u128 > adjusted.text_bytes {
                    assert!(matches!(
                        projected,
                        Err(nacre_work::Error::Invalid("public run metadata"))
                    ));
                    assert!(store.objects.is_empty());
                    continue;
                }
                let projected = projected.unwrap();
                assert_eq!(projected.method.starts_with("log/"), value < demand);
                let bytes = payload(projected, &adjusted);
                let reference = model::ObjectRef {
                    id: h(HashContext::EditPayload, &bytes),
                    bytes: bytes.len() as u64,
                };
                store.objects.extend([
                    (Object::Model(model::Object::Data), data, raw.to_vec()),
                    (
                        Object::Model(model::Object::ProbeResult),
                        probe,
                        raw.to_vec(),
                    ),
                    (Object::Model(model::Object::Payload), reference.id, bytes),
                ]);
                let output = model::Artifact {
                    payload: reference,
                    ..output
                };
                if index == 0 && value == demand {
                    let data = store.objects.remove(store.objects.len() - 3);
                    assert_invalid(complete(store, adjusted, output), "missing model object");
                    assert_eq!(store.published, None);
                    store.objects.push(data);
                }
                complete(store, adjusted, output).unwrap();
                assert_eq!(store.published, Some(reference));
            }
        }
    }

    fn provider_limits(scope: Scope, limits: Limits) {
        let profile = profiles()[0];
        let job = provider_job(scope);
        let expected = NonZeroUsize::new(4).unwrap();
        let roster = provider::Roster::review(expected, &profiles(), limits).unwrap();
        let ceiling = provider::Budget([2, 6, 6, 10, 14, 22]);
        let (payment, approval) = provider_approval(job, profile, ceiling, 15);
        assert!(matches!(
            provider::Run::open(
                None,
                job,
                provider::Program::Model(profile),
                payment,
                approval,
                0
            ),
            Err(provider::Error::Unavailable)
        ));
        assert!(matches!(
            provider::Run::open(
                Some(&roster),
                job,
                provider::Program::Script,
                payment,
                approval,
                0
            ),
            Err(provider::Error::Script)
        ));
        assert!(matches!(
            provider::Roster::review(expected, &profiles()[..3], limits),
            Err(provider::Error::RosterSize)
        ));

        let resources = [
            provider::Resource::Requests,
            provider::Resource::RequestBytes,
            provider::Resource::ResponseBytes,
            provider::Resource::Tokens,
            provider::Resource::Millis,
            provider::Resource::Money,
        ];
        for (index, resource) in resources.into_iter().enumerate() {
            for cap in [ceiling.0[index] - 1, ceiling.0[index], ceiling.0[index] + 1] {
                let mut bounded = ceiling;
                bounded.0[index] = cap;
                let (payment, approval) = provider_approval(job, profile, bounded, 15);
                let mut run = provider::Run::open(
                    Some(&roster),
                    job,
                    provider::Program::Model(profile),
                    payment,
                    approval,
                    0,
                )
                .unwrap();
                let mut transport = Transport {
                    calls: 0,
                    ledger: vec![],
                    ids: &IDS,
                    profile,
                    fail_first: false,
                };
                assert_eq!(
                    run.attempt(&mut transport, approval, 0, false, ACTUAL, b"req"),
                    Ok(RESPONSE)
                );
                let next = run.attempt(&mut transport, approval, 7, false, ACTUAL, b"req");
                if cap < ceiling.0[index] {
                    assert_eq!(next, Err(provider::Error::Budget(resource)));
                    assert_eq!(transport.calls, 1);
                } else {
                    assert_eq!(next, Ok(RESPONSE));
                    assert_eq!(transport.calls, 2);
                    assert_eq!(run.used(), ceiling);
                }
            }
        }
        for expiry in [13, 14, 15] {
            let (payment, approval) = provider_approval(job, profile, ceiling, expiry);
            let mut run = provider::Run::open(
                Some(&roster),
                job,
                provider::Program::Model(profile),
                payment,
                approval,
                0,
            )
            .unwrap();
            let mut transport = Transport {
                calls: 0,
                ledger: vec![],
                ids: &IDS,
                profile,
                fail_first: false,
            };
            assert_eq!(
                run.attempt(&mut transport, approval, 0, false, ACTUAL, b"req"),
                Ok(RESPONSE)
            );
            let next = run.attempt(&mut transport, approval, 7, false, ACTUAL, b"req");
            assert_eq!(
                next,
                if expiry > 14 {
                    Ok(RESPONSE)
                } else {
                    Err(provider::Error::Expired)
                }
            );
        }

        for (ids, expected) in [
            (&IDS[..1], provider::Error::MissingRequestId),
            (&[IDS[0], IDS[0]][..], provider::Error::DuplicateRequestId),
        ] {
            let mut run = provider::Run::open(
                Some(&roster),
                job,
                provider::Program::Model(profile),
                payment,
                approval,
                0,
            )
            .unwrap();
            let mut transport = Transport {
                calls: 0,
                ledger: vec![],
                ids,
                profile,
                fail_first: true,
            };
            assert_eq!(
                run.attempt(&mut transport, approval, 0, false, ACTUAL, b"req"),
                Err(provider::Error::ProviderFailed)
            );
            assert_eq!(
                run.attempt(&mut transport, approval, 7, true, ACTUAL, b"req"),
                Err(expected)
            );
            assert!(matches!(run.lineage(), Err(provider::Error::Lineage)));
        }
    }

    #[cfg(unix)]
    fn admitted_job(path: &Path, metered: bool) {
        use std::sync::Mutex;

        use super::operation::{Intent, Jobs as BuildJobs, Owner};
        use crate::local::{
            admit::{Admission, Attempt, Authorized, Caller, Check, Effect, budget},
            auth::{Client, Invoker},
            cli::{agent_test_auth, agent_test_handle},
            jobs::{Caps, Jobs},
            journal::{AttemptId, Budget, Debit, EffectId, Journal},
            roots::tests::TestTree,
            spend::{Limits as WorkLimits, Training},
            units::{BudgetExpiry, WorkHeight},
        };

        const ACTOR: Invoker<'_> = Invoker {
            principal: BUILDER,
            client: Client::Cli,
        };
        const SCOPES: &str = r#"["jobs/read","jobs/status","work/build"]"#;
        const PROGRAM: Hash = [43; 32];
        const DEVICE_MILLIS: u128 = 10;
        const CAPS: Caps = Caps {
            requests: 2,
            fee_cap: 0,
            spend_cap: 0,
            expiry: Some(20),
        };

        struct Queue {
            jobs: Arc<Mutex<Jobs>>,
            node: Arc<Coordinator<Catalog, Fixture>>,
            metered: bool,
        }

        fn device_limit() -> budget::Ceiling {
            let mut cost = budget::Cost::default();
            cost.set(budget::Resource::Requests, CAPS.requests.into());
            cost.set(budget::Resource::DeviceMillis, DEVICE_MILLIS);
            budget::Ceiling {
                expiry: CAPS.expiry.unwrap(),
                cost,
            }
        }

        fn job_scope(pin: &Pin<'_>, id: u8) -> Scope {
            let principal =
                blake3::derive_key("nacre/local/job-principal/v1", ACTOR.principal.as_bytes());
            Scope::new(binding(pin, id), principal, pin).unwrap()
        }

        impl BuildJobs for Queue {
            fn height(&self) -> Result<WorkHeight, Code> {
                Ok(WorkHeight::new(
                    self.node.read(Select::Head).unwrap().at().height,
                ))
            }

            fn review(
                &self,
                check: &Check<'_, (), Intent>,
            ) -> Result<Authorized<Intent, Training>, Code> {
                let agent = check.input.get("agent").ok_or(Code::InvalidArgument)?;
                let Attempt::Work { effect, .. } = check.attempt else {
                    return Err(Code::PermissionDenied);
                };
                if agent
                    .get("profile")
                    .and_then(crate::local::codec::Value::as_str)
                    != Some("fixture-script")
                {
                    return Err(Code::Unavailable);
                }
                let selected = crate::local::branch::select(
                    agent.get("source").ok_or(Code::InvalidArgument)?,
                )?;
                let pin = if let Some(pinned) = check.pinned {
                    self.node
                        .read_on(pinned.scope.snapshot(), Select::At(pinned.scope.at))
                } else {
                    self.node.read(selected)
                }
                .map_err(|_| Code::StaleReference)?;
                Ok(Authorized {
                    intent: Intent {
                        scope: job_scope(&pin, effect.0[0]),
                        principal: ACTOR.principal.into(),
                        program: PROGRAM,
                    },
                    authority: Training::WorkOnly {
                        account: ACCOUNT,
                        grant: GRANT.0,
                    },
                    limits: WorkLimits {
                        grant: GRANT,
                        caps: Budget {
                            requests: CAPS.requests,
                            amounts: Debit::default(),
                        },
                        expiry: CAPS
                            .expiry
                            .map(|height| BudgetExpiry(WorkHeight::new(height))),
                    },
                    debit: Debit::default(),
                })
            }

            fn metered(
                &self,
                _: &Check<'_, (), Intent>,
                intent: &Intent,
                _: Hosting,
            ) -> Result<Option<budget::MeteredEffect>, Code> {
                if !self.metered {
                    return Ok(None);
                }
                let mut job = intent.scope.job;
                if job.id == [46; 32] {
                    job.id = [45; 32];
                }
                let mut upper = budget::Cost::default();
                let millis = match job.id[0] {
                    47 => DEVICE_MILLIS + 1,
                    49 => DEVICE_MILLIS - 1,
                    _ => DEVICE_MILLIS,
                };
                upper.set(budget::Resource::DeviceMillis, millis);
                Ok(Some(budget::MeteredEffect {
                    job,
                    domain: intent.scope.at,
                    intent: intent.program,
                    live: device_limit(),
                    upper,
                    opening: budget::Opening::None,
                }))
            }

            fn meter_clock(&self) -> Result<u64, Code> {
                Ok(100)
            }

            fn enqueue(&mut self, intent: &Intent) -> Result<(), Code> {
                let pin = self
                    .node
                    .read_on(intent.scope.snapshot(), Select::At(intent.scope.at))
                    .map_err(|_| Code::StaleReference)?;
                intent.scope.check_pin(&pin)?;
                self.jobs.lock().map_err(|_| Code::Internal)?.queue(
                    intent.scope.job,
                    &intent.principal,
                    &pin,
                    CAPS,
                    1,
                    None,
                )
            }
        }

        let chain = if metered {
            "metered-chain"
        } else {
            "admission-chain"
        };
        let node = Arc::new(node(&path.join(chain)));
        let pin = node.read(Select::Head).unwrap();
        let scope = job_scope(&pin, 48);
        let data = TestTree::new();
        let config = TestTree::new();
        let permissions = format!(
            r#"{{"version":1,"grants":[{{"principal":"builder","client":"cli","network":{},"fork":{},"operations":{SCOPES}}}]}}"#,
            scope.at.network, scope.at.fork,
        );
        let (root, mut auth) =
            agent_test_auth(&data.0, &config.0, scope.job.net, permissions.as_bytes());
        if metered {
            object_and_page_bounds(&root, &pin);
        }
        let handle = agent_test_handle(&root, &mut auth, ACTOR, SCOPES);
        let queue = |jobs| {
            Owner(Box::new(Queue {
                jobs,
                node: Arc::clone(&node),
                metered,
            }))
        };
        let jobs = Arc::new(Mutex::new(Jobs::open(&root).unwrap()));
        let admission = Admission::new(
            auth,
            Journal::open(&root).unwrap(),
            queue(Arc::clone(&jobs)),
            Hosting::Standalone,
        );
        if metered {
            admission
                .register_metered_grant(
                    GRANT,
                    budget::Owner {
                        principal: ACTOR.principal.into(),
                        account: ACCOUNT,
                        key_id: 0,
                        network: scope.at.network,
                        fork: scope.at.fork,
                    },
                    device_limit(),
                )
                .unwrap();
        } else {
            admission.register_grant(GRANT).unwrap();
        }
        let input = |profile: &str| {
            format!(
                r#"{{"agent":{{"source":{{"head":true}},"profile":"{profile}","budget":{{"account":"{}","key_id":0,"fee_cap":"0","spend_cap":"0","expiry":"20","requests":2}},"signals":0}}}}"#,
                blake3::Hash::from_bytes(ACCOUNT).to_hex(),
            )
        };
        let dispatch = |profile, attempt| {
            admission.dispatch(
                Caller::Bearer {
                    invoking: ACTOR,
                    secret: &handle,
                },
                OPERATION,
                input(profile).as_bytes(),
                Attempt::Work {
                    id: AttemptId([attempt; 32]),
                    effect: EffectId([attempt; 32]),
                    kind: Effect::Work,
                },
            )
        };
        assert_eq!(dispatch("unreviewed", 48), Err(Code::Unavailable));
        if metered {
            assert_eq!(dispatch("fixture-script", 46), Err(Code::PermissionDenied));
            assert_eq!(dispatch("fixture-script", 47), Err(Code::LimitExceeded));
        }
        let reply = dispatch("fixture-script", 48).unwrap();
        assert_eq!(reply.as_object().unwrap().len(), 1);
        assert_eq!(
            reply.get("job_id").unwrap().as_str(),
            Some(blake3::Hash::from_bytes(scope.job.id).to_hex().as_str()),
        );
        let codec = crate::local::codec::OperationCodec::new(OPERATION).unwrap();
        assert_eq!(
            codec
                .decode_response(&codec.encode_result(&reply).unwrap())
                .unwrap()
                .get("data"),
            Some(&reply)
        );
        assert_eq!(dispatch("fixture-script", 48), Err(Code::PermissionDenied));
        if metered {
            dispatch("fixture-script", 49).unwrap();
            assert_eq!(dispatch("fixture-script", 50), Err(Code::LimitExceeded));
        }

        let mut inputs = ImportStore::new(&node, scope);
        let output = metered.then(|| {
            let (version, record, output) =
                script_fixture(&path.join("admitted-model"), &pin, &mut inputs);
            let mut build = Build::new(
                scope,
                &pin,
                Approval::Script {
                    version: &version,
                    program: &record,
                    intended: output,
                },
            )
            .unwrap();
            admission
                .update(|auth, _| {
                    let mut jobs = jobs.lock().unwrap();
                    let queued = jobs
                        .status(auth, ACTOR, &handle, &node, scope.job.id)
                        .unwrap();
                    assert_eq!(
                        queued.get("result"),
                        Some(&crate::local::codec::Value::Null)
                    );
                    assert_eq!(queued.get("state").unwrap().as_str(), Some("queued"));
                    jobs.begin(ACTOR.principal, scope.job.id).unwrap();
                    build
                        .complete(
                            scope,
                            script_receipt(scope, &record, output),
                            Allowance::Script(&mut script_allowance()),
                            &mut JobStore {
                                jobs: &mut jobs,
                                node: &*node,
                                principal: ACTOR.principal,
                                inputs: &mut inputs,
                            },
                        )
                        .unwrap();
                })
                .unwrap();
            output
        });
        drop(admission);
        drop(jobs);
        assert_eq!(
            Journal::open(&root).unwrap().usage(GRANT).unwrap().requests,
            if metered { 2 } else { 1 }
        );
        let Some(output) = output else {
            return;
        };

        let (_, mut auth) =
            agent_test_auth(&data.0, &config.0, scope.job.net, permissions.as_bytes());
        let handle = agent_test_handle(&root, &mut auth, ACTOR, SCOPES);
        let jobs = Arc::new(Mutex::new(Jobs::open(&root).unwrap()));
        let admission = Admission::new(
            auth,
            Journal::open(&root).unwrap(),
            queue(Arc::clone(&jobs)),
            Hosting::Standalone,
        );
        for id in [48, 49] {
            let receipt = admission
                .recover_usage_receipt(binding(&pin, id), AttemptId([id; 32]), EffectId([id; 32]))
                .unwrap();
            let mut different = budget::Cost::default();
            different.set(budget::Resource::DeviceMillis, 1);
            assert_eq!(
                admission.settle_usage(receipt, different),
                Err(Code::PermissionDenied)
            );
        }
        for id in [46, 47, 50] {
            assert!(
                admission
                    .recover_usage_receipt(
                        binding(&pin, id),
                        AttemptId([id; 32]),
                        EffectId([id; 32]),
                    )
                    .is_err()
            );
        }
        admission
            .update(|auth, _| {
                let mut jobs = jobs.lock().unwrap();
                let complete = jobs
                    .status(auth, ACTOR, &handle, &node, scope.job.id)
                    .unwrap();
                assert_eq!(complete.get("state").unwrap().as_str(), Some("complete"));
                let artifact = crate::local::objects::Reference::from_value(
                    complete.get("result").unwrap(),
                    "Artifact",
                )
                .unwrap();
                let descriptor = jobs
                    .read(auth, ACTOR, &handle, &node, artifact.id(), (0, 4096))
                    .unwrap();
                let descriptor: serde_json::Value = serde_json::from_slice(&descriptor).unwrap();
                assert_eq!(
                    descriptor.get("kind").unwrap().as_str(),
                    Some("EditPayload")
                );
                assert_eq!(
                    descriptor.get("digest").unwrap().as_str(),
                    Some(
                        blake3::Hash::from_bytes(output.payload.id)
                            .to_hex()
                            .as_str()
                    )
                );
                assert_eq!(
                    jobs.read(auth, ACTOR, &handle, &node, output.payload.id, (0, 4096))
                        .unwrap(),
                    inputs.objects.last().unwrap().2
                );
            })
            .unwrap();
    }

    #[cfg(unix)]
    fn object_and_page_bounds(root: &crate::local::roots::Root, pin: &Pin<'_>) {
        use crate::local::{
            codec::OperationCodec,
            jobs::Collection,
            objects::{ObjectStore, Reference},
        };

        let mut objects = ObjectStore::open(root).unwrap();
        let bytes = payload(
            recipe(Origin::Script {
                builder_id: "fixture".into(),
            }),
            &pin.edit_limits(),
        );
        let id = h(HashContext::EditPayload, &bytes);
        let length = bytes.len() as u64;
        let reference = Reference::declared("EditPayload", length, id).unwrap();
        let mut scoped = objects.scoped("builder", pin, None);
        for declared in [length - 1, length, length + 1] {
            let expected = Reference::declared("EditPayload", declared, id).unwrap();
            let result = scoped.import(expected, &mut bytes.as_slice());
            if declared == length {
                assert_eq!(result, Ok(reference));
            } else {
                assert!(result.is_err());
            }
        }
        let object = scoped.resolve("EditPayload", reference).unwrap();
        for size in [0, 1, 2, 1_048_575, 1_048_576, 1_048_577] {
            let out = object.read(0, size);
            if (1..=1_048_576).contains(&size) {
                assert_eq!(out.unwrap(), bytes[..bytes.len().min(size as usize)]);
            } else {
                assert_eq!(out, Err(Code::InvalidArgument));
            }
        }
        for offset in [length - 1, length, length + 1] {
            let out = object.read(offset, 1);
            if offset <= length {
                assert_eq!(out.unwrap(), bytes[offset as usize..]);
            } else {
                assert_eq!(out, Err(Code::InvalidArgument));
            }
        }
        let wrong = objects.scoped("other-builder", pin, None);
        assert!(matches!(
            wrong.resolve("EditPayload", reference),
            Err(Code::NotFound)
        ));

        let page_codec = OperationCodec::new("compute/benchmark").unwrap();
        for count in [0, 1, 2, 99, 100, 101] {
            let request =
                format!(r#"{{"source":{{"head":true}},"backend":"cpu","limit":{count}}}"#);
            let result = page_codec
                .decode_request(request.as_bytes())
                .and_then(|input| Collection::new(&page_codec, &input));
            if (1..=100).contains(&count) {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Code::InvalidArgument)));
            }
        }
    }

    #[test]
    fn pilot_recipe_bound_build() {
        let root = Scratch::new();
        let node = node(&root.0.join("chain"));
        let pin = node.read(Select::Head).unwrap();
        verify_script(&root.0, &node, &pin);
        let profiles = profiles();
        let roster = provider::Roster::review(
            NonZeroUsize::new(profiles.len()).unwrap(),
            &profiles,
            pin.edit_limits(),
        )
        .unwrap();
        for (index, profile) in profiles.into_iter().enumerate() {
            let principal = blake3::derive_key("nacre/local/job-principal/v1", BUILDER.as_bytes());
            let scope = Scope::new(binding(&pin, 20 + index as u8), principal, &pin).unwrap();
            verify_model(&node, &pin, scope, &roster, profile);
        }
        let scope = Scope::new(binding(&pin, 8), PRINCIPAL, &pin).unwrap();
        provider_limits(scope, pin.edit_limits());
        #[cfg(unix)]
        {
            admitted_job(&root.0, false);
            admitted_job(&root.0, true);
        }
    }
}
