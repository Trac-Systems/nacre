//! Contributor diagnostics over one approved input set and checked Release.

use std::{any::Any, collections::BTreeMap};

use nacre_codec::{Decode, HashContext, h};
use nacre_scorer::{
    Answer, Case, Scorer, Vector,
    cost::{WorkCost, WorkItem},
    vector::MAX_PROBES,
};
use nacre_store::{Manifest, Region};

use super::check::{Input as RecipeInput, Provenance, ReviewedInput};
use super::*;
use crate::local::{
    admit::{Admission, Check, Hosting, Identity, JobBinding, Policy},
    auth::{Auth, Client, GrantId, Invoker},
    branch,
    codec::OperationCodec,
    jobs::{Caps, Collection, Jobs},
    objects::{ObjectStore, Reference},
    page::Pager,
    registry::Start,
    units::WorkHeight,
};

#[path = "diagnostics/node.rs"]
pub(in crate::local) mod node;

const REGIONS: &str = "work/regions";
const PROBES: &str = "work/probes";
const LOSS: &str = "work/loss-map";
const BEHAVIOR: &str = "work/behavior-map";

#[derive(Clone, Copy, Eq, PartialEq)]
struct Selection {
    snapshot: BranchSnapshot,
    release: Release,
    genesis: Hash,
}

impl Selection {
    fn new<D>(pin: &ReadPin<'_, D>) -> Self {
        Self {
            snapshot: pin.snapshot(),
            release: pin.release(),
            genesis: pin.genesis().hash(),
        }
    }

    fn check_net(self, net: Net) -> Result<()> {
        let head = self.snapshot.head;
        if (head.network, head.fork) != (net.network_id(), net.fork_id()) {
            return Err(Code::WrongBranch);
        }
        Ok(())
    }

    fn reopen<'a, S: CatalogSource, D: Clone>(
        self,
        node: &'a Coordinator<S, D>,
    ) -> Result<ReadPin<'a, D>> {
        let pin = node
            .read_on(self.snapshot, Select::At(self.release.into()))
            .map_err(|error| match error {
                Failure::WrongBranch => Code::StaleReference,
                error => read_code(error),
            })?;
        if pin.release() != self.release || pin.genesis().hash() != self.genesis {
            return Err(Code::StaleReference);
        }
        Ok(pin)
    }
}

impl Provenance {
    fn check(self, release: Release) -> Result<()> {
        match self {
            Self::Reviewed { available_at } if available_at <= release.point.height => Ok(()),
            _ => Err(Code::PermissionDenied),
        }
    }
}

#[derive(Clone, Copy)]
struct ApprovedVector {
    reference: Reference,
    /// Host-provided bound for CPU verification scratch on this exact Vector
    /// and model. The checked model cache has a separate owner reservation.
    workspace: u64,
}

/// Exact extent and availability observed by the review owner for one object.
#[derive(Clone, Copy)]
pub(crate) struct RecipeObject {
    pub bytes: u64,
    pub available_at: Option<u64>,
}

struct ApprovedRecipe {
    object: RecipeObject,
    // Keep the reviewed order. An index can name a previously reviewed log,
    // so the BTreeMap records shared children without copying their subtrees.
    _children: Vec<RecipeInput>,
    largest_bytes: u64,
    available_at: Option<u64>,
}

/// Built by the trusted review owner at a checked endpoint. Map entries
/// retain only the approved integers, in the owner's published order.
pub(crate) struct ReviewedInputs {
    selection: Selection,
    regions: Vec<Region>,
    vectors: BTreeMap<Hash, ApprovedVector>,
    recipe: BTreeMap<RecipeInput, ApprovedRecipe>,
    loss: Vec<i128>,
    behavior: Vec<i128>,
}

impl ReviewedInputs {
    pub(crate) fn new<D>(pin: &ReadPin<'_, D>) -> Self {
        Self {
            selection: Selection::new(pin),
            regions: Vec::new(),
            vectors: BTreeMap::new(),
            recipe: BTreeMap::new(),
            loss: Vec::new(),
            behavior: Vec::new(),
        }
    }

    pub(crate) fn region(&mut self, provenance: Provenance, region: Region) -> Result<()> {
        provenance.check(self.selection.release)?;
        self.regions
            .try_reserve(1)
            .map_err(|_| Code::LimitExceeded)?;
        self.regions.push(region);
        Ok(())
    }

    pub(crate) fn vector(
        &mut self,
        provenance: Provenance,
        reference: Reference,
        workspace: u64,
    ) -> Result<()> {
        provenance.check(self.selection.release)?;
        if Reference::declared("Vector", reference.bytes(), reference.id())? != reference {
            return Err(Code::InvalidArgument);
        }
        vector_extent(reference.bytes())?;
        if workspace == 0 || self.vectors.contains_key(&reference.id()) {
            return Err(Code::InvalidArgument);
        }
        self.vectors.insert(
            reference.id(),
            ApprovedVector {
                reference,
                workspace,
            },
        );
        Ok(())
    }

    pub(crate) fn map(
        &mut self,
        provenance: Provenance,
        operation: &str,
        value: i128,
    ) -> Result<()> {
        provenance.check(self.selection.release)?;
        let rows = match operation {
            LOSS => &mut self.loss,
            BEHAVIOR => &mut self.behavior,
            _ => return Err(Code::InvalidArgument),
        };
        rows.try_reserve(1).map_err(|_| Code::LimitExceeded)?;
        rows.push(value);
        Ok(())
    }

    /// Accept a recipe object from the custodian. Install log children before
    /// their parent so every edge stays within this reviewed endpoint and the
    /// completed index can answer availability without walking the log again.
    pub(crate) fn recipe(
        &mut self,
        provenance: Provenance,
        input: RecipeInput,
        object: RecipeObject,
        children: &[RecipeInput],
    ) -> Result<()> {
        provenance.check(self.selection.release)?;
        if self.recipe.contains_key(&input)
            || (!children.is_empty() && !matches!(input, RecipeInput::RecipeLog(_)))
        {
            return Err(Code::InvalidArgument);
        }
        let mut largest_bytes = object.bytes;
        let mut available_at = object.available_at;
        for child in children {
            if matches!(child, RecipeInput::Probe(_)) {
                return Err(Code::InvalidArgument);
            }
            let child = self.recipe.get(child).ok_or(Code::PermissionDenied)?;
            largest_bytes = largest_bytes.max(child.largest_bytes);
            available_at = available_at.zip(child.available_at).map(|(a, b)| a.max(b));
        }
        let mut ordered = buffer(children.len())?;
        ordered.extend_from_slice(children);
        self.recipe.insert(
            input,
            ApprovedRecipe {
                object,
                _children: ordered,
                largest_bytes,
                available_at,
            },
        );
        Ok(())
    }

    fn approved_vector(&self, reference: Reference) -> Result<ApprovedVector> {
        self.vectors
            .get(&reference.id())
            .copied()
            .filter(|approved| approved.reference == reference)
            .ok_or(Code::PermissionDenied)
    }
}

type Endpoint = ([u8; nacre_store::RELEASE_BYTES], Hash, Hash, u64, u32, u32);

fn endpoint(selection: Selection) -> Endpoint {
    (
        selection.release.encode(),
        selection.genesis,
        selection.snapshot.split_id,
        selection.snapshot.revision,
        selection.snapshot.head.network,
        selection.snapshot.head.fork,
    )
}

#[derive(Default)]
pub(crate) struct Approvals(BTreeMap<Box<str>, BTreeMap<Endpoint, ReviewedInputs>>);

impl Approvals {
    /// An installed set is immutable for the life of its cursors. Replacing
    /// reviewed inputs requires a new pager, so offsets cannot change meaning.
    pub(crate) fn install(&mut self, principal: &str, inputs: ReviewedInputs) -> Result<()> {
        let releases = self.0.entry(principal.into()).or_default();
        let std::collections::btree_map::Entry::Vacant(slot) =
            releases.entry(endpoint(inputs.selection))
        else {
            return Err(Code::InvalidArgument);
        };
        slot.insert(inputs);
        Ok(())
    }

    fn get(&self, principal: &str, selection: Selection) -> Result<&ReviewedInputs> {
        self.0
            .get(principal)
            .and_then(|releases| releases.get(&endpoint(selection)))
            .ok_or(Code::PermissionDenied)
    }

    pub(crate) fn recipe(&self, binding: &Binding, input: RecipeInput) -> Option<ReviewedInput> {
        let selection = Selection {
            snapshot: binding.snapshot,
            release: binding.release,
            genesis: binding.genesis,
        };
        selection.check_net(binding.net).ok()?;
        let entry = self
            .get(&binding.principal, selection)
            .ok()?
            .recipe
            .get(&input)?;
        let available = |height| height <= binding.release.point.height;
        Some(ReviewedInput {
            provenance: Provenance::Reviewed {
                available_at: entry.object.available_at.unwrap_or_default(),
            },
            bytes: entry
                .available_at
                .filter(|&height| available(height))
                .map(|_| entry.largest_bytes),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Resources {
    pub work: u128,
    pub reads: u64,
    pub memory: u64,
}

impl Resources {
    fn debit(&mut self, work: u128, reads: u64, memory: u64) -> Result<()> {
        let work = self.work.checked_sub(work).ok_or(Code::LimitExceeded)?;
        let reads = self.reads.checked_sub(reads).ok_or(Code::LimitExceeded)?;
        if memory > self.memory {
            return Err(Code::LimitExceeded);
        }
        self.work = work;
        self.reads = reads;
        Ok(())
    }
}

pub(crate) struct Limits {
    pub source: Allowance,
    pub resources: Resources,
}

fn pending_memory(principal_bytes: usize) -> Result<u64> {
    let principal_bytes = u64::try_from(principal_bytes).map_err(|_| Code::LimitExceeded)?;
    let entry = (size_of::<Queued>() + 2 * size_of::<Hash>()) as u64;
    entry
        .checked_add(principal_bytes)
        .ok_or(Code::LimitExceeded)
}

fn vector_extent(bytes: u64) -> Result<usize> {
    let len = usize::try_from(bytes).map_err(|_| Code::TooLarge)?;
    match len {
        ..Vector::MIN_ENCODED_LEN => Err(Code::InvalidArgument),
        Vector::MIN_ENCODED_LEN..=Vector::MAX_ENCODED_LEN => Ok(len),
        _ => Err(Code::TooLarge),
    }
}

fn vector_work(bytes: u64) -> u128 {
    // Owner verification, copy, and a digest over the exact bytes used.
    3 * u128::from(bytes)
}

fn decode_vector(raw: &[u8], reference: Reference) -> Result<Vector> {
    if raw.len() as u64 != reference.bytes() || h(HashContext::ScoreVector, raw) != reference.id() {
        return Err(Code::Unverified);
    }
    Vector::decode_exact(raw).map_err(|error| score_code(error.into()))
}

// One owner verification pass and one copy/decode pass. The raw bytes and
// the owner parser's lists can coexist. Each list item has a wire record,
// which also bounds the number of heap-backed fields.
fn vector_memory(bytes: u64) -> Result<u64> {
    let max_probes = (bytes / nacre_scorer::Probe::MIN_ENCODED_LEN as u64).min(MAX_PROBES as u64);
    let probe_overhead = (size_of::<nacre_scorer::Probe>() as u64)
        .checked_mul(max_probes)
        .ok_or(Code::LimitExceeded)?;
    bytes
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(probe_overhead))
        .and_then(|bytes| bytes.checked_add(8192 + size_of::<Vector>() as u64))
        .ok_or(Code::LimitExceeded)
}

// Each output has fixed shape and bounded decimal labels. Account for the
// map entries, strings and page framing along with the Vec of values.
fn output_memory(count: usize) -> Result<u64> {
    let item = 32 * size_of::<(String, Value)>() + 512;
    let framing = 8192;
    u64::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(item as u64))
        .and_then(|bytes| bytes.checked_add(framing))
        .ok_or(Code::LimitExceeded)
}

fn buffer<T>(count: usize) -> Result<Vec<T>> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(count)
        .map_err(|_| Code::LimitExceeded)?;
    Ok(result)
}

fn score_work(vector: &Vector, manifest: &Manifest) -> Result<u128> {
    if vector.answer == Answer::Failure(nacre_scorer::Failure::MalformedInput) {
        return Ok(0);
    }
    let item = match &vector.job {
        Case::Sequence(sequence) => WorkItem::Loss {
            length: sequence.ids.len(),
        },
        Case::Choices { prefix, .. } => WorkItem::Choice {
            length: prefix.len(),
        },
        Case::Generate { prompt, limit, .. } => WorkItem::Generation {
            input_allowance: prompt.len(),
            output_allowance: *limit as usize,
        },
    };
    let config = manifest.config();
    let cost = WorkCost::new(config).map_err(score_code)?;
    let forward = cost.item(item).map_err(score_code)?;
    // Vector verification also replays the main and draft states for MTP taps.
    let draft = vector
        .probes
        .iter()
        .filter(|probe| probe.layer as usize == config.n)
        .map(|probe| probe.position as usize + 1)
        .max()
        .map(|length| cost.prefix(length))
        .transpose()
        .map_err(score_code)?
        .unwrap_or(0);
    forward
        .checked_add(draft.checked_mul(2).ok_or(Code::LimitExceeded)?)
        .and_then(|work| work.checked_add(vector.probes.len() as u128))
        .ok_or(Code::LimitExceeded)
}

fn score_code(error: nacre_scorer::Error) -> Code {
    use nacre_scorer::Error;
    match error {
        Error::Allocation(_) | Error::Encoding(nacre_codec::Error::AllocationFailed) => {
            Code::LimitExceeded
        }
        Error::Projection(_) => Code::Unavailable,
        Error::InvalidInput(_) | Error::Encoding(_) => Code::InvalidArgument,
        _ => Code::Unverified,
    }
}

fn probe_value(probe: &nacre_scorer::Probe) -> Result<i128> {
    let magnitude = probe.magnitude;
    let value = if probe.negative {
        i128::try_from(magnitude.checked_sub(1).ok_or(Code::Unverified)?).map(|value| -value - 1)
    } else {
        i128::try_from(magnitude)
    };
    value.map_err(|_| Code::Unverified)
}

fn metric(at: At, name: String, value: i128, unit: &str) -> Value {
    Value::Object(
        [
            ("at".into(), branch::at_value(at)),
            ("name".into(), Value::String(name)),
            ("value".into(), Value::String(value.to_string())),
            ("unit".into(), Value::String(unit.into())),
        ]
        .into(),
    )
}

fn output_range(len: usize, offset: u64, count: usize) -> Result<std::ops::Range<usize>> {
    let start = usize::try_from(offset).map_err(|_| Code::StaleCursor)?;
    if start > len {
        return Err(Code::StaleCursor);
    }
    Ok(start..start + (len - start).min(count))
}

type ModelLookup = dyn Fn(&Release) -> Result<Option<Arc<PinnedVersion>>> + Send;
type ScorerLookup = dyn Fn(&Release) -> Result<Option<Arc<Scorer>>> + Send;
type Allow = dyn Fn(Access<'_>) -> Result<Limits> + Send;

/// The host provides only resident checked pins/scorers. Loading these from
/// cold storage and accounting for the retained caches belongs to that owner.
pub(crate) struct Diagnostics {
    host: Box<dyn Host>,
}

struct Store<S, D> {
    node: Coordinator<S, D>,
    pool: Pool,
    jobs: Jobs,
    objects: ObjectStore,
    pager: Pager,
    approvals: Arc<Approvals>,
    model: Box<ModelLookup>,
    scorer: Box<ScorerLookup>,
    limits: Box<Allow>,
    queued: BTreeMap<Hash, Queued>,
    #[cfg(test)]
    vector_opens: u64,
}

pub(crate) struct Inputs {
    pub pool: Pool,
    pub jobs: Jobs,
    /// Separate approved diagnostic input/output domain from the job spool.
    pub objects: ObjectStore,
    pub approvals: Arc<Approvals>,
}

impl Diagnostics {
    pub(crate) fn new<S, D>(
        node: Coordinator<S, D>,
        inputs: Inputs,
        model: impl Fn(&Release) -> Result<Option<Arc<PinnedVersion>>> + Send + 'static,
        scorer: impl Fn(&Release) -> Result<Option<Arc<Scorer>>> + Send + 'static,
        limits: impl Fn(Access<'_>) -> Result<Limits> + Send + 'static,
    ) -> Result<Self>
    where
        S: CatalogSource + Send + 'static,
        D: Clone + Send + Sync + 'static,
    {
        Ok(Self {
            host: Box::new(Store {
                node,
                pool: inputs.pool,
                jobs: inputs.jobs,
                objects: inputs.objects,
                pager: Pager::new().map_err(|_| Code::Unavailable)?,
                approvals: inputs.approvals,
                model: Box::new(model),
                scorer: Box::new(scorer),
                limits: Box::new(limits),
                queued: BTreeMap::new(),
                #[cfg(test)]
                vector_opens: 0,
            }),
        })
    }

    /// The daemon orders branch changes, job controls and reference reads
    /// against publication through the admission lock.
    pub(crate) fn stores_mut<S: 'static, D: 'static>(
        &mut self,
    ) -> Result<(&mut Coordinator<S, D>, &mut Jobs, &mut ObjectStore)> {
        let host = (&mut *self.host as &mut dyn Any)
            .downcast_mut::<Store<S, D>>()
            .ok_or(Code::Internal)?;
        Ok((&mut host.node, &mut host.jobs, &mut host.objects))
    }

    /// Run one queued probe on a host worker. The scheduler calls this after
    /// the Job reply. All work outside the admission lock is reversible.
    pub(crate) fn run(admission: &Admission<Self>, id: Hash) -> Result<()> {
        Self::run_with(admission, id, || {})
    }

    fn run_with(
        admission: &Admission<Self>,
        id: Hash,
        before_publish: impl FnOnce(),
    ) -> Result<()> {
        let (queued, evaluation) = admission.update(|auth, owner| owner.host.take(auth, id))??;
        let items = evaluation.evaluate(queued.plan.selection.release.into(), before_publish);
        admission.update(|auth, owner| {
            let result = items.and_then(|items| owner.host.finish(auth, &queued, &items));
            if result.is_err() {
                owner.host.fail(&queued);
            }
            result
        })?
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Intent {
    principal: Box<str>,
    client: Client,
    handle: GrantId,
    operation: &'static str,
    net: Net,
    selection: Selection,
    reference: Option<Reference>,
    continuation: bool,
}

impl Intent {
    fn access(&self, job: Option<Hash>) -> Access<'_> {
        Access {
            principal: &self.principal,
            operation: self.operation,
            net: self.net,
            job,
        }
    }

    fn live(&self, auth: &Auth) -> Result<()> {
        let invoking = Invoker {
            principal: &self.principal,
            client: self.client,
        };
        let deadline = auth.authorize_job(&self.handle, invoking, self.operation)?;
        auth.check_deadline(Some(deadline))
    }
}

struct Queued {
    id: Hash,
    plan: Intent,
    limits: Limits,
    _memory: Reservation,
}

struct Evaluation {
    vector: Vector,
    scorer: Arc<Scorer>,
    _source: Source,
    _vector_memory: Reservation,
    _workspace: Reservation,
}

impl Evaluation {
    fn evaluate(&self, at: At, before_final_item: impl FnOnce()) -> Result<Vec<Value>> {
        self.vector.verify(&self.scorer).map_err(score_code)?;
        let mut items = buffer(self.vector.probes.len())?;
        let mut before_final_item = Some(before_final_item);
        for (index, probe) in self.vector.probes.iter().enumerate() {
            if index + 1 == self.vector.probes.len()
                && let Some(checkpoint) = before_final_item.take()
            {
                checkpoint();
            }
            // Ordinals preserve the approved Vector's order, even for
            // duplicate taps. No request text or token arrays are returned.
            items.push(metric(
                at,
                format!("probe.{index}"),
                probe_value(probe)?,
                "raw",
            ));
        }
        if let Some(checkpoint) = before_final_item {
            checkpoint();
        }
        Ok(items)
    }
}

trait Host: Any + Send {
    fn point(&self, select: Select) -> Result<Selection>;
    fn check_probe(
        &self,
        selection: Selection,
        principal: &str,
        reference: Reference,
    ) -> Result<()>;
    fn recheck(&self, plan: &Intent) -> Result<()>;
    fn page(&mut self, plan: &Intent, input: &Value) -> Result<Value>;
    fn queue(&mut self, plan: &Intent, input: &Value) -> Result<Value>;
    fn take(&mut self, auth: &Auth, id: Hash) -> Result<(Queued, Evaluation)>;
    fn finish(&mut self, auth: &Auth, job: &Queued, items: &[Value]) -> Result<()>;
    fn fail(&mut self, job: &Queued);
}

impl Policy for Diagnostics {
    type Intent = Intent;
    type HumanReview = ();

    fn height(&self) -> Result<WorkHeight> {
        Ok(WorkHeight::new(
            self.host.point(Select::Height(0))?.snapshot.head.height,
        ))
    }

    fn read(&self, check: &Check<'_, (), Intent>) -> Result<Intent> {
        if !matches!(check.operation, REGIONS | PROBES | LOSS | BEHAVIOR) {
            return Err(Code::PermissionDenied);
        }
        let Identity::Scoped { invoking, handle } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        let continuation = check.input.get("cursor").is_some();
        let selector = if continuation {
            // Pager authenticates the cursor before opening its saved selection.
            Select::Height(0)
        } else {
            select(check.input.get("source").ok_or(Code::InvalidArgument)?)?
        };
        let selection = self.host.point(selector)?;
        selection.check_net(check.net)?;
        let reference = if check.operation == PROBES {
            // The job store persists jobs in the domain of their selected At.
            let at = At::from(selection.release);
            if (at.network, at.fork) != (check.net.network_id(), check.net.fork_id()) {
                return Err(Code::WrongBranch);
            }
            let reference = Reference::from_value(
                check.input.get("probe").ok_or(Code::InvalidArgument)?,
                "Vector",
            )?;
            self.host
                .check_probe(selection, invoking.principal, reference)?;
            Some(reference)
        } else {
            None
        };
        Ok(Intent {
            principal: invoking.principal.into(),
            client: invoking.client,
            handle: handle.clone(),
            operation: check.operation,
            net: check.net,
            selection,
            reference,
            continuation,
        })
    }

    fn read_live(&self, check: &Check<'_, (), Intent>, plan: &Intent) -> Result<()> {
        let Identity::Scoped { invoking, handle } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        if plan.principal.as_ref() != invoking.principal
            || plan.client != invoking.client
            || &plan.handle != handle
            || plan.operation != check.operation
            || plan.net != check.net
        {
            return Err(Code::PermissionDenied);
        }
        if !plan.continuation {
            self.host.recheck(plan)?;
        }
        Ok(())
    }
}

pub(in crate::local) fn execute(start: Start<'_>, operation: &'static str) -> Result<Value> {
    let (owner, plan, input) = start.into_owner::<Diagnostics, Intent>()?;
    if plan.operation != operation {
        return Err(Code::PermissionDenied);
    }
    if operation == PROBES {
        owner.host.queue(plan, &input)
    } else {
        owner.host.page(plan, &input)
    }
}

impl<S: CatalogSource + Send + 'static, D: Clone + Send + Sync + 'static> Host for Store<S, D> {
    fn point(&self, select: Select) -> Result<Selection> {
        self.node
            .read(select)
            .map(|pin| Selection::new(&pin))
            .map_err(read_code)
    }

    fn check_probe(
        &self,
        selection: Selection,
        principal: &str,
        reference: Reference,
    ) -> Result<()> {
        self.approvals
            .get(principal, selection)?
            .approved_vector(reference)?;
        Ok(())
    }

    fn recheck(&self, plan: &Intent) -> Result<()> {
        plan.selection.reopen(&self.node)?;
        let approved = self.approvals.get(&plan.principal, plan.selection)?;
        if let Some(reference) = plan.reference {
            approved.approved_vector(reference)?;
        }
        Ok(())
    }

    fn page(&mut self, plan: &Intent, input: &Value) -> Result<Value> {
        let codec = OperationCodec::new(plan.operation)?;
        let point = (plan.selection.snapshot, plan.selection.release.into());
        self.pager
            .page_admitted(
                &plan.principal,
                &codec,
                input,
                &self.node,
                point,
                |pin, offset, count| {
                    let selection = Selection::new(pin);
                    selection.check_net(plan.net).map_err(|code| {
                        if plan.continuation {
                            Code::StaleCursor
                        } else {
                            code
                        }
                    })?;
                    let approved = self.approvals.get(&plan.principal, selection)?;
                    let access = plan.access(None);
                    let mut limits = (self.limits)(access)?;
                    let len = match plan.operation {
                        REGIONS => approved.regions.len(),
                        LOSS => approved.loss.len(),
                        BEHAVIOR => approved.behavior.len(),
                        _ => return Err(Code::Internal),
                    };
                    let requested = output_range(len, offset, count)?;
                    let more = requested.len() == count;
                    let rows = requested.start..requested.end - usize::from(more);
                    let memory = output_memory(requested.len())?;
                    limits
                        .resources
                        .debit(rows.len() as u128, rows.len() as u64, memory)?;
                    if plan.operation == REGIONS {
                        let source =
                            self.pool
                                .hold(pin, access, None, &mut limits.source, &self.model)?;
                        let manifest = source.0.version.manifest();
                        let _memory = reserve(&self.pool.host, memory)?;
                        let mut scope = self.objects.scoped(&plan.principal, pin, Some(manifest));
                        let regions = &approved.regions[rows];
                        let mut items = buffer(requested.len())?;
                        // Check the whole page before publishing any references.
                        for region in regions {
                            region.resolve(manifest).map_err(store_code)?;
                        }
                        for region in regions {
                            let bytes = region.encode().map_err(store_code)?;
                            let reference =
                                scope.publish("Region", bytes.len() as u64, &mut &bytes[..])?;
                            items.push(reference.into_value());
                        }
                        if more {
                            items.push(Value::Null);
                        }
                        return Ok(items);
                    }
                    let _memory = reserve(&self.pool.host, memory)?;
                    let (name, unit, metrics) = match plan.operation {
                        LOSS => ("loss", "ticks", &approved.loss),
                        BEHAVIOR => ("behavior", "raw", &approved.behavior),
                        _ => return Err(Code::Internal),
                    };
                    let mut items = buffer(requested.len())?;
                    for index in rows {
                        items.push(metric(
                            pin.at(),
                            format!("{name}.{index}"),
                            metrics[index],
                            unit,
                        ));
                    }
                    if more {
                        items.push(Value::Null);
                    }
                    Ok(items)
                },
            )
            .map(|page| page.into_value())
    }

    fn queue(&mut self, plan: &Intent, input: &Value) -> Result<Value> {
        let pin = plan.selection.reopen(&self.node)?;
        let mut id = [0; 32];
        getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
        if self.queued.contains_key(&id) {
            return Err(Code::Busy);
        }
        let limits = (self.limits)(plan.access(Some(id)))?;
        let memory = pending_memory(plan.principal.len())?;
        let reference = plan.reference.ok_or(Code::Internal)?;
        let required = vector_memory(reference.bytes())?
            .checked_add(binding_bytes(plan.principal.len())?)
            .and_then(|bytes| bytes.checked_add(memory))
            .ok_or(Code::LimitExceeded)?;
        let mut resources = limits.resources;
        resources.debit(vector_work(reference.bytes()), 2, required)?;
        let mut reservation = reserve(&self.pool.host, memory)?;
        let collection = Collection::new(&OperationCodec::new(PROBES)?, input)?;
        let binding = JobBinding {
            id,
            net: plan.net,
            grant: None,
            hosting: Hosting::Standalone,
        };
        let caps = Caps {
            requests: 0,
            fee_cap: 0,
            spend_cap: 0,
            expiry: None,
        };
        self.jobs.queue(
            (binding, PROBES),
            &plan.principal,
            &pin,
            caps,
            1,
            Some(collection),
        )?;
        self.queued.insert(
            id,
            Queued {
                id,
                plan: plan.clone(),
                limits,
                _memory: reservation.split(memory, 0),
            },
        );
        Ok(Value::Object(
            [(
                "job_id".into(),
                Value::String(blake3::Hash::from_bytes(id).to_hex().to_string()),
            )]
            .into(),
        ))
    }

    fn take(&mut self, auth: &Auth, id: Hash) -> Result<(Queued, Evaluation)> {
        let mut job = self.queued.remove(&id).ok_or(Code::NotFound)?;
        let result = self.prepare(auth, &mut job);
        match result {
            Ok(evaluation) => Ok((job, evaluation)),
            Err(code) => {
                self.fail(&job);
                Err(code)
            }
        }
    }

    fn finish(&mut self, auth: &Auth, job: &Queued, items: &[Value]) -> Result<()> {
        job.plan.live(auth)?;
        self.recheck(&job.plan)?;
        self.jobs
            .finish_collection(&job.plan.principal, job.id, &self.node, items)?;
        Ok(())
    }

    fn fail(&mut self, job: &Queued) {
        // A cancelled or replaced job can no longer be marked failed.
        let _ = self.jobs.fail_uncoded(&job.plan.principal, job.id);
    }
}

impl<S: CatalogSource, D: Clone> Store<S, D> {
    fn prepare(&mut self, auth: &Auth, job: &mut Queued) -> Result<Evaluation> {
        job.plan.live(auth)?;
        let pin = job.plan.selection.reopen(&self.node)?;
        let reference = job.plan.reference.ok_or(Code::Internal)?;
        let approved = self
            .approvals
            .get(&job.plan.principal, job.plan.selection)?
            .approved_vector(reference)?;
        let count = vector_extent(reference.bytes())?;
        let memory = vector_memory(reference.bytes())?;
        let resident = job
            ._memory
            .bytes()
            .checked_add(binding_bytes(job.plan.principal.len())?)
            .and_then(|bytes| bytes.checked_add(memory))
            .ok_or(Code::LimitExceeded)?;
        job.limits
            .resources
            .debit(vector_work(reference.bytes()), 2, resident)?;

        // The job store checks the queued state, including cancellation, before
        // owner I/O.
        self.jobs.begin(&job.plan.principal, job.id)?;
        let source = self.pool.hold(
            &pin,
            job.plan.access(Some(job.id)),
            None,
            &mut job.limits.source,
            &self.model,
        )?;
        let manifest = source.0.version.manifest();
        let mut reservation = reserve(&self.pool.host, memory)?;
        let vector = {
            #[cfg(test)]
            {
                self.vector_opens += 1;
            }
            let scope = self
                .objects
                .scoped(&job.plan.principal, &pin, Some(manifest));
            let object = scope
                .resolve("Vector", reference)
                .map_err(|code| match code {
                    Code::NotFound => Code::MissingData,
                    code => code,
                })?;
            let mut raw = buffer(count)?;
            object.copy_to(&mut raw)?;
            decode_vector(&raw, reference)?
        };
        if vector.manifest != source.binding().release.point.model {
            return Err(Code::StaleReference);
        }
        vector
            .validate_for_config(manifest.config())
            .map_err(score_code)?;
        if vector.answer == Answer::Failure(nacre_scorer::Failure::InvalidWeight) {
            return Err(Code::Unverified);
        }
        for probe in &vector.probes {
            probe_value(probe)?;
        }
        let work = score_work(&vector, manifest)?;
        let workspace = approved
            .workspace
            .checked_add(output_memory(vector.probes.len())?)
            .ok_or(Code::LimitExceeded)?;
        let peak = resident.checked_add(workspace).ok_or(Code::LimitExceeded)?;
        job.limits.resources.debit(work, 0, peak)?;
        let _vector_memory = reservation.split(memory, 0);
        drop(reservation);
        let _workspace = reserve(&self.pool.host, workspace)?;
        let scorer = (self.scorer)(&pin.release())?.ok_or(Code::MissingData)?;
        if scorer.quantized_weights().model_hash() != vector.manifest
            || scorer.config() != manifest.config()
        {
            return Err(Code::Unverified);
        }
        Ok(Evaluation {
            vector,
            scorer,
            _source: source,
            _vector_memory,
            _workspace,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use nacre_codec::Encode;
    use nacre_scorer::{
        Generation, Mode, P, Probe, Reason, Sequence, T, V,
        vector::{MAX_VECTOR_BYTES, MODEL_WIDE},
    };
    use nacre_store::Span;

    use super::*;
    use crate::local::{
        admit::{Attempt, Caller},
        cli::{agent_test_auth, agent_test_handle},
        codec::write_value,
        journal::Journal,
        roots::Root,
        source::tests::{Catalog, Scratch, allowance, node, pinned, pool},
    };

    const ALICE: Invoker<'_> = Invoker {
        principal: "alice",
        client: Client::Cli,
    };
    const BOB: Invoker<'_> = Invoker {
        principal: "bob",
        client: Client::Cli,
    };
    const REVIEWED: Provenance = Provenance::Reviewed { available_at: 0 };
    const WORKSPACE: u64 = 16 * 1024 * 1024;
    const ORACLE: [i128; 3] = [0, P as i128, 0];
    const OPS: &str = r#"["jobs/page","jobs/read","jobs/status","work/behavior-map","work/loss-map","work/probes","work/regions"]"#;
    const FREE: Resources = Resources {
        work: u128::MAX,
        reads: u64::MAX,
        memory: u64::MAX,
    };

    #[track_caller]
    fn reject<T>(result: Result<T>, code: Code) {
        assert_eq!(result.err(), Some(code));
    }

    fn tap(position: u32, path: &str, coordinate: u32) -> Probe {
        Probe {
            position,
            layer: MODEL_WIDE,
            path: path.into(),
            coordinates: vec![coordinate],
            negative: false,
            magnitude: 0,
        }
    }

    fn choice(model: Hash, length: usize, probes: Vec<Probe>) -> Vector {
        Vector {
            manifest: model,
            job: Case::Choices {
                prefix: vec![0; length],
                alternatives: vec![1, 0],
            },
            probes,
            answer: Answer::Choices {
                masses: vec![P as u32; 2],
                sum: 2 * P as u64,
            },
        }
    }

    fn regions(manifest: &Manifest) -> Vec<Region> {
        (1..=3)
            .map(|rank| {
                manifest
                    .tensors()
                    .iter()
                    .enumerate()
                    .find_map(|(ordinal, tensor)| {
                        if tensor.shape().len() != rank {
                            return None;
                        }
                        let region = Region {
                            tensor_id: ordinal as u64,
                            slot: None,
                            axes: tensor
                                .shape()
                                .iter()
                                .map(|&dim| Span {
                                    lo: 0,
                                    hi: dim as u32,
                                })
                                .collect(),
                        };
                        region.resolve(manifest).ok().map(|_| region)
                    })
                    .unwrap()
            })
            .collect()
    }

    fn vectors_at_bounds(manifest: &Manifest) {
        let model = manifest.model_hash();
        for n in [MAX_PROBES - 1, MAX_PROBES, MAX_PROBES + 1] {
            let vector = choice(model, 1, vec![tap(0, "hidden", 0); n]);
            let raw = vector.encode_to_vec();
            assert_eq!(Vector::decode_exact(&raw).is_ok(), n <= MAX_PROBES);
        }
        // The wire accepts up to 32 bytes and four coordinates, subject to
        // the smaller address grammar for each known path.
        for n in [31, 32, 33] {
            let probe = tap(0, &"x".repeat(n), 0);
            let error = Probe::decode_exact(&probe.encode_to_vec()).unwrap_err();
            if n <= 32 {
                assert!(matches!(error, nacre_codec::Error::InvalidValue("probe")));
            } else {
                assert!(matches!(error, nacre_codec::Error::LengthLimit { .. }));
            }
        }
        for n in [3, 4, 5] {
            let probe = Probe {
                layer: 0,
                coordinates: vec![0; n],
                ..tap(0, "kda.state", 0)
            };
            let decoded = Probe::decode_exact(&probe.encode_to_vec());
            match n {
                3 => assert_eq!(decoded.unwrap(), probe),
                4 => assert!(matches!(
                    decoded,
                    Err(nacre_codec::Error::InvalidValue("probe"))
                )),
                _ => assert!(matches!(
                    decoded,
                    Err(nacre_codec::Error::LengthLimit { .. })
                )),
            }
        }
        for bytes in [MAX_VECTOR_BYTES - 1, MAX_VECTOR_BYTES, MAX_VECTOR_BYTES + 1] {
            if bytes > MAX_VECTOR_BYTES {
                reject(vector_extent(bytes as u64), Code::TooLarge);
            } else {
                assert_eq!(vector_extent(bytes as u64), Ok(bytes));
            }
        }
        // Structurally oversized combined prompt/answer is refused before
        // allocation even when each list by itself fits.
        let large = Vector {
            manifest: model,
            job: Case::Generate {
                prompt: vec![0; T],
                limit: (T - 1) as u32,
                mode: Mode::Greedy,
            },
            probes: vec![],
            answer: Answer::Generation(Generation {
                ids: vec![0; T - 1],
                reason: Reason::Length,
            }),
        };
        let raw = large.encode_to_vec();
        assert_eq!(
            Vector::decode_exact(&raw).unwrap_err().to_string(),
            nacre_codec::Error::LengthLimit {
                length: raw.len() as u64,
                max: MAX_VECTOR_BYTES
            }
            .to_string()
        );
        for pos in [u32::MAX, 0, 1, 2, 3] {
            let vector = choice(model, 3, vec![tap(pos, "hidden", 0)]);
            assert_eq!(
                vector.validate_for_config(manifest.config()).is_ok(),
                pos < 3
            );
        }
        for position in [T - 1, T, T + 1] {
            assert_eq!(
                tap(position as u32, "hidden", 0).validate().is_ok(),
                position < T
            );
        }
        for n in [T - 1, T, T + 1] {
            let vector = Vector {
                manifest: model,
                job: Case::Sequence(Sequence {
                    ids: vec![0; n],
                    first: 1,
                }),
                probes: vec![],
                answer: Answer::Loss { loss: 0 },
            };
            assert_eq!(
                vector.validate_for_config(manifest.config()).is_ok(),
                n <= T
            );
            assert_eq!(choice(model, n, vec![]).validate().is_ok(), n < T);
        }
        for id in [V - 1, V, V + 1] {
            let mut vector = choice(model, 1, vec![tap(0, "logit", id as u32)]);
            assert_eq!(vector.validate().is_ok(), id < V);
            vector.probes.clear();
            let Case::Choices { prefix, .. } = &mut vector.job else {
                unreachable!()
            };
            prefix[0] = id as u32;
            assert_eq!(vector.validate().is_ok(), id < V);
        }
    }

    fn region_bounds(manifest: &Manifest, regions: &[Region]) {
        for region in regions {
            let rank = region.axes.len();
            for axes in [rank - 1, rank, rank + 1] {
                let mut candidate = region.clone();
                candidate.axes.resize(axes, Span { lo: 0, hi: 1 });
                assert_eq!(candidate.resolve(manifest).is_ok(), axes == rank);
            }
            for (index, span) in region.axes.iter().enumerate() {
                let mut candidate = region.clone();
                for hi in [0, 1, 2, span.hi - 1, span.hi, span.hi + 1] {
                    candidate.axes[index] = Span { lo: 0, hi };
                    assert_eq!(
                        candidate.resolve(manifest).is_ok(),
                        (1..=span.hi).contains(&hi)
                    );
                }
                for lo in [0, 1, span.hi - 1, span.hi, span.hi + 1, u32::MAX] {
                    candidate.axes[index] = Span { lo, hi: span.hi };
                    assert_eq!(candidate.resolve(manifest).is_ok(), lo < span.hi);
                }
            }
        }
    }

    fn request(reference: Reference, limit: u32) -> Vec<u8> {
        let mut raw = Vec::new();
        write_value(
            &mut raw,
            &Value::Object(
                [
                    (
                        "source".into(),
                        Value::Object([("head".into(), Value::Bool(true))].into()),
                    ),
                    ("probe".into(), reference.into_value()),
                    ("limit".into(), Value::Integer(limit.into())),
                ]
                .into(),
            ),
            0,
        )
        .unwrap();
        raw
    }

    fn job_id(progress: &Value) -> Hash {
        *blake3::Hash::from_hex(progress.get("job_id").unwrap().as_str().unwrap())
            .unwrap()
            .as_bytes()
    }

    fn provision() -> Fixture {
        let scratch = Scratch::new();
        let data = scratch.0.join("data");
        let config = scratch.0.join("config");
        let diag = scratch.0.join("diag");
        for path in [&data, &config, &diag] {
            #[cfg(unix)]
            rustix::fs::mkdir(path, rustix::fs::Mode::RWXU).unwrap();
            // An owner-only DACL, as the product requires of approved roots.
            #[cfg(windows)]
            nacre_host::windows::files::Directory::open(path.parent().unwrap())
                .unwrap()
                .create_private_child(
                    &nacre_host::windows::files::Name::native(path.file_name().unwrap()).unwrap(),
                )
                .unwrap();
        }
        let catalog = Catalog(Arc::default());
        let node = node(&scratch.0.join("node"), catalog.clone());
        let store = nacre_store::Store::open(scratch.0.join("node").join("model")).unwrap();
        let pin = node.read(Select::Head).unwrap();
        let release = pin.release();
        let net = Net::new(release.network.id(), release.fork).unwrap();
        let version = pinned(&store, release);
        let manifest = version.manifest();
        let scorer = Arc::new(Scorer::from_pinned(&version).unwrap());
        let regions = regions(manifest);
        region_bounds(manifest, &regions);
        vectors_at_bounds(manifest);

        let (data, mut auth) = agent_test_auth(&data, &config, net,
            format!(
                r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{0},"fork":{1},"operations":{OPS}}},{{"principal":"bob","client":"cli","network":{0},"fork":{1},"operations":{OPS}}}]}}"#,
                net.network_id(), net.fork_id()
            ).as_bytes()
        );
        let time = Arc::new(AtomicU64::new(1000));
        let now = Arc::clone(&time);
        auth.set_test_clock(move || now.load(Ordering::Relaxed));
        let alice = agent_test_handle(&data, &mut auth, ALICE, OPS);
        let bob = agent_test_handle(&data, &mut auth, BOB, OPS);
        let object_root = Root::approve_data(diag.to_str().unwrap()).unwrap();
        let mut objects = ObjectStore::open(&object_root).unwrap();
        let jobs = Jobs::open(&data).unwrap();
        let model = manifest.model_hash();
        let primary = choice(
            model,
            3,
            vec![
                tap(2, "hidden", 0),
                Probe {
                    magnitude: P as u128,
                    ..tap(2, "mass", 1)
                },
                tap(0, "hidden", 2),
            ],
        );
        let larger = choice(model, 4, vec![tap(3, "logit", 0); 5]);
        let max_probes = choice(model, 1, vec![tap(0, "hidden", 0); MAX_PROBES]);
        let empty = choice(model, 1, vec![]);
        let mut mismatch = primary.clone();
        mismatch.probes[0].magnitude = 1;
        let mut stale = primary.clone();
        stale.manifest = [9; 32];
        let raw = primary.encode_checked().unwrap();
        let correct =
            Reference::declared("Vector", raw.len() as u64, primary.id().unwrap()).unwrap();
        assert_eq!(decode_vector(&raw, correct).unwrap(), primary);
        let replacement = stale.encode_checked().unwrap();
        assert_eq!(replacement.len(), raw.len());
        reject(decode_vector(&replacement, correct), Code::Unverified);
        let mut unexpected = primary.clone();
        unexpected.probes[0].coordinates[0] = manifest.config().h as u32;
        let hidden = choice(model, 2, vec![tap(1, "hidden", 0)]);
        let future = choice(model, 2, vec![tap(0, "logit", 0)]);
        let mut installed = ReviewedInputs::new(&pin);
        for region in &regions {
            installed.region(REVIEWED, region.clone()).unwrap();
        }
        let (approved, other, mismatch, stale, unexpected, hidden, future, max_probes, empty) = {
            let mut scope = objects.scoped("alice", &pin, Some(manifest));
            let mut publish = |vector: &Vector| {
                let wire = vector.encode_checked().unwrap();
                scope
                    .publish("Vector", wire.len() as u64, &mut &wire[..])
                    .unwrap()
            };
            (
                publish(&primary),
                publish(&larger),
                publish(&mismatch),
                publish(&stale),
                publish(&unexpected),
                publish(&hidden),
                publish(&future),
                publish(&max_probes),
                publish(&empty),
            )
        };
        for reference in [
            approved, other, mismatch, stale, unexpected, max_probes, empty,
        ] {
            installed.vector(REVIEWED, reference, WORKSPACE).unwrap();
        }
        reject(
            installed.vector(Provenance::UnseenAudit, hidden, WORKSPACE),
            Code::PermissionDenied,
        );
        reject(
            installed.vector(Provenance::Reviewed { available_at: 1 }, future, WORKSPACE),
            Code::PermissionDenied,
        );
        reject(
            installed.region(Provenance::Unreviewed, regions[0].clone()),
            Code::PermissionDenied,
        );
        let mut oracle = [vec![], vec![]];
        for i in 0..101 {
            for (index, (operation, multiplier)) in
                [(LOSS, -1), (BEHAVIOR, 7)].into_iter().enumerate()
            {
                let value = i128::from(i * multiplier);
                installed.map(REVIEWED, operation, value).unwrap();
                oracle[index].push(value);
            }
        }
        reject(
            installed.map(Provenance::UnseenAudit, LOSS, i128::MIN),
            Code::PermissionDenied,
        );
        reject(
            installed.map(
                Provenance::Reviewed { available_at: 1 },
                BEHAVIOR,
                i128::MAX,
            ),
            Code::PermissionDenied,
        );
        let mut approvals = Approvals::default();
        approvals.install("alice", installed).unwrap();
        let model_reads = Arc::new(AtomicU64::new(0));
        let score_reads = Arc::new(AtomicU64::new(0));
        let resources = Arc::new(Mutex::new(FREE));
        let admit = Diagnostics::new(
            node,
            Inputs {
                pool: pool(2, u64::MAX),
                jobs,
                objects,
                approvals: Arc::new(approvals),
            },
            {
                let reads = Arc::clone(&model_reads);
                let version = Arc::clone(&version);
                move |release| {
                    reads.fetch_add(1, Ordering::Relaxed);
                    Ok((release == version.release()).then(|| Arc::clone(&version)))
                }
            },
            {
                let reads = Arc::clone(&score_reads);
                move |wanted| {
                    reads.fetch_add(1, Ordering::Relaxed);
                    Ok((release == *wanted).then(|| Arc::clone(&scorer)))
                }
            },
            {
                let resources = Arc::clone(&resources);
                move |_| {
                    Ok(Limits {
                        source: allowance(),
                        resources: *resources.lock().unwrap(),
                    })
                }
            },
        )
        .unwrap();
        Fixture {
            admission: Admission::new(
                auth,
                Journal::open(&data).unwrap(),
                admit,
                Hosting::Standalone,
            ),
            alice,
            bob,
            approved,
            other,
            mismatch,
            stale,
            unexpected,
            hidden,
            future,
            max_probes,
            empty,
            release,
            version,
            regions,
            oracle,
            resources,
            time,
            model_reads,
            score_reads,
            catalog,
            _scratch: scratch,
        }
    }

    struct Fixture {
        admission: Admission<Diagnostics>,
        alice: String,
        bob: String,
        approved: Reference,
        other: Reference,
        mismatch: Reference,
        stale: Reference,
        unexpected: Reference,
        hidden: Reference,
        future: Reference,
        max_probes: Reference,
        empty: Reference,
        release: Release,
        version: Arc<PinnedVersion>,
        regions: Vec<Region>,
        oracle: [Vec<i128>; 2],
        resources: Arc<Mutex<Resources>>,
        time: Arc<AtomicU64>,
        model_reads: Arc<AtomicU64>,
        score_reads: Arc<AtomicU64>,
        catalog: Catalog,
        _scratch: Scratch,
    }

    impl Fixture {
        fn dispatch(&self, user: Invoker<'_>, operation: &str, raw: &[u8]) -> Result<Value> {
            let secret = if user.principal == "alice" {
                &self.alice
            } else {
                &self.bob
            };
            self.admission.dispatch(
                Caller::Bearer {
                    invoking: user,
                    secret,
                },
                operation,
                raw,
                Attempt::Read,
            )
        }

        fn start(&self, vector: Reference, limit: u32) -> Result<Hash> {
            let progress = self.dispatch(ALICE, PROBES, &request(vector, limit))?;
            OperationCodec::new(PROBES)?.encode_result(&progress)?;
            Ok(job_id(&progress))
        }

        fn stored_page(&self, user: Invoker<'_>, job: Hash, cursor: Option<&str>) -> Result<Value> {
            let mut input = BTreeMap::from([(
                "job_id".into(),
                Value::String(blake3::Hash::from_bytes(job).to_hex().to_string()),
            )]);
            if let Some(cursor) = cursor {
                input.insert("cursor".into(), Value::String(cursor.into()));
            }
            self.admission.update(|auth, owner| {
                let (node, jobs, _) = owner.stores_mut::<Catalog, nacre_exam::Fixture>()?;
                let secret = if user.principal == "alice" {
                    &self.alice
                } else {
                    &self.bob
                };
                jobs.page(auth, user, secret, node, &Value::Object(input))
            })?
        }

        fn status(&self, job: Hash) -> Result<Value> {
            self.admission.update(|auth, owner| {
                let (node, jobs, _) = owner.stores_mut::<Catalog, nacre_exam::Fixture>()?;
                jobs.status(auth, ALICE, &self.alice, node, job)
            })?
        }

        fn observations(&self) -> [u64; 4] {
            let vector_opens = self
                .admission
                .update(|_, owner| {
                    (&mut *owner.host as &mut dyn Any)
                        .downcast_mut::<Store<Catalog, nacre_exam::Fixture>>()
                        .unwrap()
                        .vector_opens
                })
                .unwrap();
            [
                self.model_reads.load(Ordering::Relaxed),
                self.score_reads.load(Ordering::Relaxed),
                self.catalog.0.load(Ordering::Relaxed),
                vector_opens,
            ]
        }
    }

    fn forbidden(fixture: &Fixture) {
        let before = fixture.observations();
        let missing = Reference::declared("Vector", fixture.hidden.bytes(), [22; 32]).unwrap();
        let wrong_len = Reference::declared(
            "Vector",
            fixture.approved.bytes() + 1,
            fixture.approved.id(),
        )
        .unwrap();
        for reference in [fixture.hidden, fixture.future, missing, wrong_len] {
            reject(
                fixture.dispatch(ALICE, PROBES, &request(reference, 20)),
                Code::PermissionDenied,
            );
        }
        // A 04 recipe probe may be named as a Vector in caller JSON. Its
        // bytes and recipe commitment have no approval as a 03 input.
        let private = b"private recipe content";
        let recipe = nacre_edit::Probe {
            name: "private recipe name".to_owned(),
            config: private.to_vec(),
            result_hash: [1; 32],
        };
        let mut recipe_wire = Vec::new();
        for field in [recipe.name.as_bytes(), recipe.config.as_slice()] {
            nacre_codec::VarU64(field.len() as u64).encode(&mut recipe_wire);
            recipe_wire.extend_from_slice(field);
        }
        recipe.result_hash.encode(&mut recipe_wire);
        let digest = h(HashContext::ScoreVector, &recipe_wire);
        let fake = Reference::declared("Vector", recipe_wire.len() as u64, digest).unwrap();
        fixture
            .admission
            .update(|_, owner| {
                let (node, _, objects) =
                    owner.stores_mut::<Catalog, nacre_exam::Fixture>().unwrap();
                let pin = node.read(Select::Head).unwrap();
                let mut scope = objects.scoped("alice", &pin, Some(fixture.version.manifest()));
                reject(
                    scope.import(fake, &mut recipe_wire.as_slice()),
                    Code::InvalidArgument,
                );
            })
            .unwrap();
        reject(
            fixture.dispatch(ALICE, PROBES, &request(fake, 20)),
            Code::PermissionDenied,
        );
        let fake_type = String::from_utf8(request(fake, 20))
            .unwrap()
            .replace(r#""Vector""#, r#""Probe""#);
        reject(
            fixture.dispatch(ALICE, PROBES, fake_type.as_bytes()),
            Code::InvalidArgument,
        );
        reject(
            fixture.dispatch(BOB, PROBES, &request(fixture.approved, 20)),
            Code::PermissionDenied,
        );
        let at = At::from(fixture.release);
        let competing = format!(
            r#"{{"source":{{"at":{{"network":{},"fork":{},"height":"{}","block_id":"{}"}}}}}}"#,
            at.network,
            at.fork + 1,
            at.height,
            blake3::Hash::from_bytes(at.block_id).to_hex()
        );
        reject(
            fixture.dispatch(ALICE, REGIONS, competing.as_bytes()),
            Code::WrongBranch,
        );
        for operation in [REGIONS, LOSS, BEHAVIOR] {
            reject(
                fixture.dispatch(BOB, operation, br#"{"source":{"head":true}}"#),
                Code::PermissionDenied,
            );
        }
        assert_eq!(fixture.observations(), before);
    }

    fn immediate(fixture: &Fixture) -> String {
        for (index, operation) in [LOSS, BEHAVIOR].into_iter().enumerate() {
            let mut expected = fixture.oracle[index].iter();
            let mut cursor = None::<String>;
            loop {
                let raw = match &cursor {
                    None => r#"{"source":{"head":true},"limit":20}"#.to_owned(),
                    Some(cursor) => {
                        format!(r#"{{"source":{{"head":true}},"limit":20,"cursor":"{cursor}"}}"#)
                    }
                };
                let page = fixture.dispatch(ALICE, operation, raw.as_bytes()).unwrap();
                OperationCodec::new(operation)
                    .unwrap()
                    .encode_result(&page)
                    .unwrap();
                for item in page.get("items").unwrap().as_array().unwrap() {
                    assert_eq!(
                        item.get("value")
                            .unwrap()
                            .as_str()
                            .unwrap()
                            .parse::<i128>()
                            .unwrap(),
                        *expected.next().unwrap()
                    );
                    assert_eq!(
                        item.get("at"),
                        Some(&branch::at_value(fixture.release.into()))
                    );
                }
                cursor = page.get("next_cursor").unwrap().as_str().map(str::to_owned);
                if cursor.is_none() {
                    break;
                }
            }
            assert!(expected.next().is_none());
        }

        let first = fixture
            .dispatch(ALICE, REGIONS, br#"{"source":{"head":true},"limit":1}"#)
            .unwrap();
        let cursor = first
            .get("next_cursor")
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        let mut next = None::<String>;
        for expected in &fixture.regions {
            let raw = match &next {
                None => r#"{"source":{"head":true},"limit":1}"#.to_owned(),
                Some(cursor) => {
                    format!(r#"{{"source":{{"head":true}},"limit":1,"cursor":"{cursor}"}}"#)
                }
            };
            let page = fixture.dispatch(ALICE, REGIONS, raw.as_bytes()).unwrap();
            OperationCodec::new(REGIONS)
                .unwrap()
                .encode_result(&page)
                .unwrap();
            let refs = page.get("items").unwrap().as_array().unwrap();
            assert_eq!(refs.len(), 1);
            let reference = Reference::from_value(&refs[0], "Region").unwrap();
            fixture
                .admission
                .update(|_, owner| {
                    let (node, _, objects) =
                        owner.stores_mut::<Catalog, nacre_exam::Fixture>().unwrap();
                    let pin = node.read(Select::Head).unwrap();
                    let scope = objects.scoped("alice", &pin, None);
                    let object = scope.resolve("Region", reference).unwrap();
                    let raw = object.read(0, reference.bytes() as u32).unwrap();
                    assert_eq!(&Region::decode(&raw).unwrap(), expected);
                    let foreign = objects.scoped("bob", &pin, None);
                    reject(foreign.resolve("Region", reference), Code::NotFound);
                })
                .unwrap();
            next = page.get("next_cursor").unwrap().as_str().map(str::to_owned);
        }
        assert!(next.is_none());
        let raw = format!(r#"{{"source":{{"head":true}},"limit":1,"cursor":"{cursor}"}}"#);
        reject(
            fixture.dispatch(BOB, REGIONS, raw.as_bytes()),
            Code::StaleCursor,
        );
        reject(
            fixture.dispatch(ALICE, LOSS, raw.as_bytes()),
            Code::StaleCursor,
        );
        cursor
    }

    fn run_ok(fixture: &Fixture, job: Hash, expected: &[i128]) {
        Diagnostics::run(&fixture.admission, job).unwrap();
        assert_eq!(
            fixture.status(job).unwrap().get("state").unwrap().as_str(),
            Some("complete")
        );
        let mut next = None::<String>;
        let mut values = Vec::new();
        loop {
            let page = fixture.stored_page(ALICE, job, next.as_deref()).unwrap();
            for item in page.get("items").unwrap().as_array().unwrap() {
                assert_eq!(
                    item.get("name").unwrap().as_str(),
                    Some(format!("probe.{}", values.len()).as_str())
                );
                assert_eq!(
                    item.get("at"),
                    Some(&branch::at_value(fixture.release.into()))
                );
                values.push(
                    item.get("value")
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .parse::<i128>()
                        .unwrap(),
                );
            }
            let mut bytes = Vec::new();
            write_value(&mut bytes, &page, 0).unwrap();
            assert!(!String::from_utf8(bytes).unwrap().contains("private recipe"));
            next = page.get("next_cursor").unwrap().as_str().map(str::to_owned);
            if next.is_none() {
                break;
            }
        }
        assert_eq!(values, expected);
    }

    fn demand(fixture: &Fixture, reference: Reference) -> Resources {
        let id = fixture.start(reference, 20).unwrap();
        let (queued, evaluation, reads) = fixture
            .admission
            .update(|auth, owner| {
                let store = (&mut *owner.host as &mut dyn Any)
                    .downcast_mut::<Store<Catalog, nacre_exam::Fixture>>()
                    .unwrap();
                let opens = store.vector_opens;
                let (queued, evaluation) = store.take(auth, id).unwrap();
                (queued, evaluation, 2 * (store.vector_opens - opens))
            })
            .unwrap();
        let resources = Resources {
            work: FREE.work - queued.limits.resources.work,
            reads,
            memory: queued._memory.bytes()
                + evaluation._source.0.binding_bytes
                + evaluation._vector_memory.bytes()
                + evaluation._workspace.bytes(),
        };
        assert_eq!(resources.reads, FREE.reads - queued.limits.resources.reads);
        let items = evaluation.evaluate(fixture.release.into(), || {}).unwrap();
        fixture
            .admission
            .update(|auth, owner| owner.host.finish(auth, &queued, &items))
            .unwrap()
            .unwrap();
        resources
    }

    fn budgets(fixture: &Fixture) {
        let smaller = demand(fixture, fixture.approved);
        let larger = demand(fixture, fixture.other);
        assert!(larger.work > smaller.work && larger.memory > smaller.memory);
        for resource in 0..3 {
            for (under, over) in [(true, false), (false, false), (false, true)] {
                let mut cap = FREE;
                let bound = |count: u128| count - u128::from(under) + u128::from(over);
                match resource {
                    0 => cap.work = bound(smaller.work),
                    1 => cap.reads = bound(u128::from(smaller.reads)) as u64,
                    _ => cap.memory = bound(u128::from(smaller.memory)) as u64,
                }
                *fixture.resources.lock().unwrap() = cap;
                let reads = fixture.score_reads.load(Ordering::Relaxed);
                let start = fixture.start(fixture.approved, 2);
                if under {
                    if resource == 1 {
                        reject(start, Code::LimitExceeded);
                    } else {
                        reject(
                            Diagnostics::run(&fixture.admission, start.unwrap()),
                            Code::LimitExceeded,
                        );
                    }
                    assert_eq!(fixture.score_reads.load(Ordering::Relaxed), reads);
                } else {
                    run_ok(fixture, start.unwrap(), &ORACLE);
                }
            }
        }
        *fixture.resources.lock().unwrap() = smaller;
        let job = fixture.start(fixture.other, 2).unwrap();
        reject(
            Diagnostics::run(&fixture.admission, job),
            Code::LimitExceeded,
        );
        *fixture.resources.lock().unwrap() = larger;
        run_ok(fixture, fixture.start(fixture.other, 2).unwrap(), &[0; 5]);
        *fixture.resources.lock().unwrap() = FREE;
        reject(vector_memory(u64::MAX), Code::LimitExceeded);
        reject(output_memory(usize::MAX), Code::LimitExceeded);
        let mut cumulative = Resources {
            work: 2,
            reads: 2,
            memory: 1,
        };
        for _ in 0..2 {
            cumulative.debit(1, 1, 1).unwrap();
        }
        reject(cumulative.debit(1, 0, 1), Code::LimitExceeded);
        reject(cumulative.debit(0, 1, 1), Code::LimitExceeded);
        reject(cumulative.debit(0, 0, 2), Code::LimitExceeded);
        assert_eq!(cumulative.debit(0, 0, 1), Ok(()));
    }

    fn result_stream(fixture: &Fixture, job: Hash) {
        use crate::local::manifest::schema::READ_BYTES;

        let status = fixture.status(job).unwrap();
        let artifact = Reference::from_value(status.get("result").unwrap(), "Artifact").unwrap();
        let read = |id, range| {
            fixture
                .admission
                .update(|auth, owner| {
                    let (node, jobs, _) = owner.stores_mut::<Catalog, nacre_exam::Fixture>()?;
                    jobs.read(auth, ALICE, &fixture.alice, node, id, range)
                })
                .unwrap()
        };
        let mut cursor = None::<String>;
        let mut oracle = Vec::new();
        for expected_count in [2, 1] {
            let page = fixture.stored_page(ALICE, job, cursor.as_deref()).unwrap();
            assert_eq!(
                page.get("items").unwrap().as_array().unwrap().len(),
                expected_count
            );
            let mut bytes = Vec::new();
            write_value(&mut bytes, &page, 0).unwrap();
            oracle.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            oracle.extend_from_slice(&bytes);
            cursor = page.get("next_cursor").unwrap().as_str().map(str::to_owned);
        }
        assert!(cursor.is_none());
        let descriptor = read(artifact.id(), (0, READ_BYTES as u32)).unwrap();
        let descriptor: serde_json::Value = serde_json::from_slice(&descriptor).unwrap();
        assert_eq!(descriptor["kind"], "Page<Metric>");
        assert_eq!(descriptor["parts"], "2");
        assert_eq!(descriptor["bytes"], oracle.len().to_string());
        let digest = *blake3::Hash::from_hex(descriptor["digest"].as_str().unwrap())
            .unwrap()
            .as_bytes();
        let mut hash = crate::local::owners::api_hasher("Page<Metric>");
        hash.update(&oracle);
        assert_eq!(digest, hash.finalize());

        for length in [0, 1, 2, READ_BYTES - 1, READ_BYTES, READ_BYTES + 1] {
            let bytes = read(digest, (0, length as u32));
            if (1..=READ_BYTES).contains(&length) {
                assert_eq!(bytes.unwrap(), oracle[..length.min(oracle.len())]);
            } else {
                reject(bytes, Code::InvalidArgument);
            }
        }
        let eof = oracle.len() as u64;
        assert_eq!(
            read(digest, (eof - 1, 2)).unwrap(),
            oracle[oracle.len() - 1..]
        );
        assert!(read(digest, (eof, 1)).unwrap().is_empty());
        reject(read(digest, (eof + 1, 1)), Code::InvalidArgument);
        reject(read(digest, (u64::MAX, 2)), Code::InvalidArgument);
    }

    fn enclosing_limits(fixture: &Fixture) {
        use crate::local::manifest::schema::{JSON_BYTES, TEXT_BYTES};

        for bytes in [JSON_BYTES - 1, JSON_BYTES, JSON_BYTES + 1] {
            let result = crate::local::codec::check_size(bytes);
            if bytes <= JSON_BYTES {
                result.unwrap();
            } else {
                reject(result, Code::TooLarge);
            }
        }
        let codec = OperationCodec::new("jobs/page").unwrap();
        let job = fixture.start(fixture.max_probes, 100).unwrap();
        run_ok(fixture, job, &vec![0; MAX_PROBES]);
        let first = fixture.stored_page(ALICE, job, None).unwrap();
        assert_eq!(first.get("items").unwrap().as_array().unwrap().len(), 100);
        for size in [TEXT_BYTES - 1, TEXT_BYTES, TEXT_BYTES + 1] {
            let cursor = "x".repeat(size);
            let request = format!(
                r#"{{"job_id":"{}","cursor":"{cursor}"}}"#,
                blake3::Hash::from_bytes(job).to_hex()
            );
            let decoded = codec.decode_request(request.as_bytes());
            if size <= TEXT_BYTES {
                decoded.unwrap();
                reject(
                    fixture.stored_page(ALICE, job, Some(&cursor)),
                    Code::StaleCursor,
                );
            } else {
                reject(decoded, Code::TooLarge);
            }
        }
        let empty = fixture.start(fixture.empty, 20).unwrap();
        run_ok(fixture, empty, &[]);
        let page = fixture.stored_page(ALICE, empty, None).unwrap();
        assert_eq!(page.get("next_cursor"), Some(&Value::Null));
        assert!(page.get("items").unwrap().as_array().unwrap().is_empty());
    }

    fn active_jobs(fixture: &Fixture) {
        use crate::local::manifest::schema::ACTIVE_JOBS;
        let before = fixture.observations();
        let mut queued = Vec::new();
        for _ in 0..ACTIVE_JOBS {
            queued.push(fixture.start(fixture.approved, 20).unwrap());
        }
        reject(fixture.start(fixture.approved, 20), Code::Busy);
        for id in queued {
            fixture
                .admission
                .update(|_, owner| {
                    let (_, jobs, _) = owner.stores_mut::<Catalog, nacre_exam::Fixture>().unwrap();
                    assert!(jobs.cancel("alice", id).unwrap());
                })
                .unwrap();
            // The cancelled job still owns its pending reservation until its
            // queue entry is drained. No Vector or model may open on drain.
            reject(
                Diagnostics::run(&fixture.admission, id),
                Code::StaleReference,
            );
        }
        assert_eq!(fixture.observations(), before);
    }

    fn retained_jobs(fixture: &Fixture) {
        use crate::local::manifest::schema::RETAINED_JOBS;
        fixture
            .admission
            .update(|_, owner| {
                let (node, jobs, _) = owner.stores_mut::<Catalog, nacre_exam::Fixture>().unwrap();
                let pin = node.read(Select::Head).unwrap();
                let net = Net::new(pin.at().network, pin.at().fork).unwrap();
                let codec = OperationCodec::new(PROBES).unwrap();
                let input = codec
                    .decode_request(&request(fixture.approved, 20))
                    .unwrap();
                let collection = Collection::new(&codec, &input).unwrap();
                let caps = Caps {
                    requests: 0,
                    fee_cap: 0,
                    spend_cap: 0,
                    expiry: None,
                };
                for count in 1..=RETAINED_JOBS + 1 {
                    let mut id = [0; 32];
                    id[..8].copy_from_slice(&(count as u64).to_le_bytes());
                    let binding = JobBinding {
                        id,
                        net,
                        grant: None,
                        hosting: Hosting::Standalone,
                    };
                    let result = jobs.queue(
                        binding,
                        "retention-fixture",
                        &pin,
                        caps,
                        1,
                        Some(collection),
                    );
                    if count <= RETAINED_JOBS {
                        result.unwrap();
                        assert!(jobs.cancel("retention-fixture", id).unwrap());
                    } else {
                        reject(result, Code::Busy);
                    }
                }
            })
            .unwrap();
    }

    #[test]
    fn pilot_local_allowed_diagnostics() {
        let fixture = provision();
        let initial_catalog_reads = fixture.catalog.0.load(Ordering::Relaxed);
        forbidden(&fixture);
        let cursor = immediate(&fixture);
        for (reference, code) in [
            (fixture.mismatch, Code::Unverified),
            (fixture.stale, Code::StaleReference),
            (fixture.unexpected, Code::InvalidArgument),
        ] {
            let before = fixture.score_reads.load(Ordering::Relaxed);
            let job = fixture.start(reference, 20).unwrap();
            assert_eq!(
                fixture.status(job).unwrap().get("state").unwrap().as_str(),
                Some("queued")
            );
            reject(Diagnostics::run(&fixture.admission, job), code);
            assert_eq!(
                fixture.status(job).unwrap().get("state").unwrap().as_str(),
                Some("failed")
            );
            assert_eq!(
                fixture.score_reads.load(Ordering::Relaxed) - before,
                u64::from(reference == fixture.mismatch)
            );
        }

        for limit in [0, 1, 2, 19, 20, 21, 99, 100, 101] {
            let start = fixture.start(fixture.approved, limit);
            if limit == 0 || limit == 101 {
                reject(start, Code::InvalidArgument);
            } else {
                run_ok(&fixture, start.unwrap(), &ORACLE);
            }
        }
        let raw = String::from_utf8(request(fixture.approved, 2))
            .unwrap()
            .replace(r#""limit":2"#, r#""limit":2,"cursor":"foreign""#);
        reject(
            fixture.dispatch(ALICE, PROBES, raw.as_bytes()),
            Code::InvalidArgument,
        );
        budgets(&fixture);

        for limit in [1, 2] {
            let job = fixture.start(fixture.approved, limit).unwrap();
            reject(
                Diagnostics::run_with(&fixture.admission, job, || {
                    fixture
                        .admission
                        .update(|_, owner| {
                            let (_, jobs, _) =
                                owner.stores_mut::<Catalog, nacre_exam::Fixture>().unwrap();
                            assert!(jobs.cancel("alice", job).unwrap());
                        })
                        .unwrap();
                }),
                Code::Cancelled,
            );
            assert_eq!(
                fixture.status(job).unwrap().get("state").unwrap().as_str(),
                Some("cancelled")
            );
            assert!(fixture.stored_page(ALICE, job, None).is_err());
        }
        let job = fixture.start(fixture.approved, 2).unwrap();
        run_ok(&fixture, job, &ORACLE);
        result_stream(&fixture, job);
        let first = fixture.stored_page(ALICE, job, None).unwrap();
        let stored_cursor = first.get("next_cursor").unwrap().as_str().unwrap();
        reject(
            fixture.stored_page(BOB, job, Some(stored_cursor)),
            Code::NotFound,
        );
        reject(
            fixture.stored_page(ALICE, job, Some("invalid")),
            Code::StaleCursor,
        );
        let other = fixture.start(fixture.approved, 2).unwrap();
        run_ok(&fixture, other, &ORACLE);
        reject(
            fixture.stored_page(ALICE, other, Some(stored_cursor)),
            Code::StaleCursor,
        );
        assert_eq!(fixture.stored_page(ALICE, job, None).unwrap(), first);

        enclosing_limits(&fixture);
        active_jobs(&fixture);
        retained_jobs(&fixture);
        let expired = fixture.start(fixture.approved, 20).unwrap();
        fixture.time.store(60_999, Ordering::Relaxed);
        assert!(fixture.status(expired).is_ok());

        let queued = fixture.start(fixture.approved, 2).unwrap();
        let (head, sibling) = fixture
            .admission
            .update(|_, owner| {
                let (node, _, _) = owner.stores_mut::<Catalog, nacre_exam::Fixture>().unwrap();
                let genesis = fixture.release.block_id;
                let head = node.stage_fixture_payment(genesis, [1; 32]).unwrap();
                node.follow([]).unwrap();
                let sibling = node.stage_fixture_payment(genesis, [2; 32]).unwrap();
                (head, sibling)
            })
            .unwrap();
        let raw = format!(r#"{{"source":{{"head":true}},"limit":1,"cursor":"{cursor}"}}"#);
        assert!(fixture.dispatch(ALICE, REGIONS, raw.as_bytes()).is_ok());
        reject(fixture.start(fixture.approved, 20), Code::PermissionDenied);
        reject(
            Diagnostics::run_with(&fixture.admission, queued, || {
                fixture
                    .admission
                    .update(|_, owner| {
                        let (node, _, _) =
                            owner.stores_mut::<Catalog, nacre_exam::Fixture>().unwrap();
                        let child = node.stage_fixture_payment(sibling, [2; 32]).unwrap();
                        let tip = node.stage_fixture_payment(child, [2; 32]).unwrap();
                        node.follow([]).unwrap();
                        assert_ne!(tip, head);
                        assert_eq!(node.read(Select::Head).unwrap().at().block_id, tip);
                    })
                    .unwrap();
            }),
            Code::StaleReference,
        );
        reject(
            fixture.dispatch(ALICE, REGIONS, raw.as_bytes()),
            Code::StaleCursor,
        );
        fixture.time.store(61_000, Ordering::Relaxed);
        let counted = fixture.observations();
        reject(
            Diagnostics::run(&fixture.admission, expired),
            Code::Unauthenticated,
        );
        fixture.time.store(61_001, Ordering::Relaxed);
        reject(fixture.start(fixture.approved, 20), Code::Unauthenticated);
        assert_eq!(fixture.observations(), counted);
        assert_eq!(
            fixture.catalog.0.load(Ordering::Relaxed),
            initial_catalog_reads
        );
    }
}
