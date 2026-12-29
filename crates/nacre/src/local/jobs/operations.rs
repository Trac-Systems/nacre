//! Admission plans and borrowed execution for principal-scoped jobs.

use std::{collections::VecDeque, sync::Arc};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_exam::Public;

use super::*;
use crate::local::follow::Follow;
use crate::{
    local::{
        admit::{Admission, Attempt, Authorized, Check, Effect, Identity, LocalJobPermit},
        codec::OperationCodec,
        daemon::Node,
        head,
        journal::{Budget, Debit},
        page::Pager,
        registry::Start,
        spend::Limits,
    },
    status::Objects,
};

#[derive(Eq, PartialEq)]
enum Target {
    Status(Hash),
    List(Option<BranchSnapshot>),
    Page(Hash),
    Read(Hash, (u64, u32)),
    Cancel(Hash),
}

#[derive(Eq, PartialEq)]
pub(crate) struct Intent {
    principal: String,
    net: Net,
    operation: &'static str,
    target: Target,
}

fn scoped<'a, H, I>(check: &Check<'a, H, I>) -> Result<Invoker<'a>> {
    match check.identity {
        Identity::Scoped { invoking, .. } => Ok(*invoking),
        _ => Err(Code::PermissionDenied),
    }
}

impl Intent {
    pub(in crate::local) fn read<H, I, S: CatalogSource, D: Clone>(
        check: &Check<'_, H, I>,
        node: &Coordinator<S, D>,
    ) -> Result<Self> {
        let invoking = scoped(check)?;
        let input = check.input;
        let target = match check.operation {
            "jobs/status" => Target::Status(hash(input, "job_id")?),
            "jobs/list" => {
                // Execution rebuilds the principal's membership before opening
                // a continuation. A first page keeps the admitted publication.
                let snapshot = if input.get("cursor").is_none() {
                    let pin = node
                        .read(Select::Head)
                        .map_err(|error| branch::read_code(&error))?;
                    check_domain(check.net, pin.at())?;
                    Some(pin.snapshot())
                } else {
                    None
                };
                Target::List(snapshot)
            }
            "jobs/page" => Target::Page(hash(input, "job_id")?),
            "jobs/read" => Target::Read(
                hash(input, "id")?,
                (
                    input
                        .get("offset")
                        .and_then(Value::as_str)
                        .and_then(|offset| offset.parse().ok())
                        .ok_or(Code::InvalidArgument)?,
                    input
                        .get("length")
                        .and_then(Value::as_u32)
                        .ok_or(Code::InvalidArgument)?,
                ),
            ),
            _ => return Err(Code::PermissionDenied),
        };
        Ok(Self {
            principal: invoking.principal.to_owned(),
            net: check.net,
            operation: check.operation,
            target,
        })
    }

    pub(in crate::local) fn read_live<H, I, S: CatalogSource, D: Clone>(
        &self,
        check: &Check<'_, H, I>,
        node: &Coordinator<S, D>,
    ) -> Result<()> {
        if scoped(check)?.principal != self.principal
            || check.net != self.net
            || check.operation != self.operation
        {
            return Err(Code::PermissionDenied);
        }
        if let Target::List(Some(snapshot)) = self.target {
            node.read_on(snapshot, Select::Head)
                .map_err(|error| branch::read_code(&error))?;
        }
        Ok(())
    }

    /// Cancel the daemon follow job, which lives outside the job index.
    /// The caller has checked that this principal owns the named job.
    pub(in crate::local) fn follow_cancel<H, I>(check: &Check<'_, H, I>) -> Result<Self> {
        if check.operation != "jobs/cancel"
            || !matches!(
                check.attempt,
                Attempt::Work {
                    kind: Effect::Local,
                    ..
                }
            )
        {
            return Err(Code::PermissionDenied);
        }
        let invoking = scoped(check)?;
        Ok(Self {
            principal: invoking.principal.to_owned(),
            net: check.net,
            operation: check.operation,
            target: Target::Cancel(hash(check.input, "job_id")?),
        })
    }

    pub(in crate::local) fn authorize_cancel<H, I, S: CatalogSource, D: Clone>(
        check: &Check<'_, H, I>,
        jobs: &Jobs,
        node: &Coordinator<S, D>,
        limits: impl FnOnce(Invoker<'_>, Net) -> Result<Limits>,
    ) -> Result<Authorized<Self, ()>> {
        if check.operation != "jobs/cancel"
            || !matches!(
                check.attempt,
                Attempt::Work {
                    kind: Effect::Local,
                    ..
                }
            )
        {
            return Err(Code::PermissionDenied);
        }
        let invoking = scoped(check)?;
        let id = hash(check.input, "job_id")?;
        let limits = limits(invoking, check.net)?;
        let principal = principal_key(invoking.principal);
        let scoped = if jobs.scoped_reopen {
            Some(jobs.load_index(Some(principal), &mut jobs.allowance()?)?)
        } else {
            None
        };
        let index = scoped.as_ref().unwrap_or(&jobs.index);
        let job = &index.entry((principal, id))?.record;
        let binding = job.binding()?;
        if binding.net != check.net {
            return Err(Code::WrongBranch);
        }
        job.pin(node).map_err(|code| {
            if code == Code::WrongBranch {
                Code::StaleReference
            } else {
                code
            }
        })?;
        // A provisioned cancellation grant is independent of the job's original grant.
        if binding.grant == Some(limits.grant) {
            return Err(Code::PermissionDenied);
        }
        Ok(Authorized {
            intent: Self {
                principal: invoking.principal.to_owned(),
                net: check.net,
                operation: check.operation,
                target: Target::Cancel(id),
            },
            authority: (),
            limits,
            debit: Debit::default(),
        })
    }
}

#[derive(Eq, PartialEq)]
pub(in crate::local) struct ImportIntent {
    request: import::Request,
    branch: BranchSnapshot,
}

#[derive(Default)]
pub(in crate::local) struct Imports {
    root: Option<Root>,
    pending: VecDeque<(LocalJobPermit, import::Source)>,
    ready: Arc<tokio::sync::Notify>,
}

impl Imports {
    pub(in crate::local) fn new(root: Option<Root>) -> Self {
        Self {
            root,
            ..Self::default()
        }
    }

    /// Release every queued import's source at an accepted stop. The job
    /// records stay durable and read as paused after a restart. Returns the
    /// number of released transfers.
    pub(in crate::local) fn drain(&mut self) -> usize {
        let released = self.pending.len();
        self.pending.clear();
        self.ready.notify_one();
        released
    }

    #[cfg(test)]
    pub(in crate::local) fn queued(&self) -> usize {
        self.pending.len()
    }

    /// Run the next queued import as the worker does.
    #[cfg(all(test, unix))]
    pub(in crate::local) fn run_queued(admission: &Admission<Node>) {
        Self::run_next(admission);
    }

    /// Run the next queued import, calling `staged` between its staging and
    /// completion sections.
    #[cfg(all(test, unix))]
    pub(in crate::local) fn run_queued_staged(admission: &Admission<Node>, staged: impl FnOnce()) {
        Self::run_next_staged(admission, staged);
    }

    pub(in crate::local) fn authorize(
        &self,
        check: &Check<'_, (), head::Intent>,
        node: &Coordinator<Objects>,
    ) -> Result<Authorized<ImportIntent, ()>> {
        let limits = local_limits(check)?;
        let request = import::Request::parse(check.input, hash(check.input, "digest")?)?;
        let pin = match check.pinned {
            Some(head::Intent::Import(intent)) => node.read_on(intent.branch, Select::Head),
            _ => node.read(Select::Head),
        }
        .map_err(|error| branch::read_code(&error))?;
        check_domain(check.net, pin.at())?;
        request.check(&pin)?;
        // Validate the approved path before recording the attempt. The
        // admitted start opens and retains its own checked descriptor.
        import::Source::open(self.root.as_ref().ok_or(Code::PermissionDenied)?, &request)?;
        Ok(Authorized {
            intent: ImportIntent {
                request,
                branch: pin.snapshot(),
            },
            authority: (),
            limits,
            debit: Debit::default(),
        })
    }

    pub(in crate::local) fn queue(
        &mut self,
        intent: &ImportIntent,
        permit: LocalJobPermit,
        node: &Coordinator<Objects>,
        jobs: &mut Jobs,
    ) -> Result<Value> {
        self.pending
            .try_reserve(1)
            .map_err(|_| Code::LimitExceeded)?;
        let pin = node
            .read_on(intent.branch, Select::Head)
            .map_err(|error| branch::read_code(&error))?;
        let caps = Caps {
            requests: permit.requests(),
            fee_cap: 0,
            spend_cap: 0,
            expiry: None,
        };
        let (reply, source) = jobs.queue_import(
            permit.binding(),
            permit.principal(),
            &pin,
            caps,
            self.root.as_ref().ok_or(Code::PermissionDenied)?,
            &intent.request,
        )?;
        self.pending.push_back((permit, source));
        self.ready.notify_one();
        Ok(reply)
    }

    pub(in crate::local) fn start_worker(
        admission: &Arc<Admission<Node>>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let (ready, mut stop) =
            admission.update(|_, node| (Arc::clone(&node.8.ready), node.6.subscribe()))?;
        let admission = Arc::clone(admission);
        Ok(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|requested| *requested) => break,
                    () = ready.notified() => {}
                }
                let admission = Arc::clone(&admission);
                if tokio::task::spawn_blocking(move || Imports::run_next(&admission))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }))
    }

    fn run_next(admission: &Admission<Node>) {
        Self::run_next_staged(admission, || {});
    }

    fn run_next_staged(admission: &Admission<Node>, staged: impl FnOnce()) {
        let Ok(Some((permit, mut source))) = admission.update(|_, node| {
            let item = node.8.pending.pop_front();
            if !node.8.pending.is_empty() {
                node.8.ready.notify_one();
            }
            item
        }) else {
            return;
        };
        let principal = permit.principal();
        let binding = permit.binding();
        let result = admission
            .execute_local_job(&permit, |node| {
                node.7
                    .stage_import(principal, binding, &node.0, Some(&mut source))
            })
            .and_then(|()| {
                staged();
                admission.execute_local_job(&permit, |node| {
                    node.7.complete_import(principal, binding, &node.0)
                })
            });
        if let Err(code) = result {
            let _ = admission.update(|_, node| {
                node.6.check_open()?;
                node.7.interrupt_import(principal, binding.id, code)
            });
        }
    }
}

pub(in crate::local) fn local_limits<H, I>(check: &Check<'_, H, I>) -> Result<Limits> {
    let invoking = scoped(check)?;
    let Attempt::Work {
        id,
        effect,
        kind: Effect::Local,
    } = check.attempt
    else {
        return Err(Code::PermissionDenied);
    };
    let mut grant = blake3::Hasher::new_derive_key("nacre/local/job-attempt-grant/v1");
    grant.update(&principal_key(invoking.principal));
    grant.update(&check.net.network_id().to_le_bytes());
    grant.update(&check.net.fork_id().to_le_bytes());
    grant.update(&id.0);
    grant.update(&effect.0);
    grant.update(check.operation.as_bytes());
    Ok(Limits {
        grant: GrantId(*grant.finalize().as_bytes()),
        caps: Budget {
            requests: 1,
            amounts: Debit::default(),
        },
        expiry: None,
    })
}

/// The daemon lends its existing coordinator, pager and writer under admission.
pub(in crate::local) struct Store<'a, S, D = Public> {
    pub(in crate::local) node: &'a Coordinator<S, D>,
    pub(in crate::local) pager: &'a Pager,
    pub(in crate::local) jobs: &'a mut Jobs,
    /// The daemon's follow job, reported and cancelled through the same reads.
    pub(in crate::local) follow: Option<&'a mut Follow>,
    /// The timing of running check-trial jobs (spec 13 §1.1, CheckTiming).
    pub(in crate::local) trials: Option<&'a crate::local::trials::timing::Runs>,
    /// The daemon's live agent jobs, which a cancellation stops (spec 13 §7).
    pub(in crate::local) agents: Option<&'a mut crate::local::training_host::agents::Agents>,
}

/// The `job_id` of a jobs request, when present and well formed.
pub(in crate::local) fn job_id(input: &Value) -> Option<Hash> {
    hash(input, "job_id").ok()
}

type BorrowStore =
    for<'a> fn(&'a mut Node, &'a head::Intent) -> Result<(&'a Intent, Store<'a, Objects>)>;

pub(in crate::local) fn start(
    call: Start<'_>,
    operation: &'static str,
    borrow: BorrowStore,
) -> Result<Value> {
    #[cfg(all(test, unix))]
    if call.is_policy::<Operations>() {
        let (policy, intent, input) = call.into_parts::<Operations>()?;
        return policy.execute(intent, operation, &input);
    }

    let (node, intent, input) = call.into_parts::<Node>()?;
    let (intent, store) = borrow(node, intent)?;
    store.execute(intent, operation, &input)
}

impl<S: CatalogSource, D: Clone> Store<'_, S, D> {
    fn execute(self, intent: &Intent, operation: &str, input: &Value) -> Result<Value> {
        if intent.operation != operation {
            return Err(Code::Internal);
        }
        let principal = intent.principal.as_str();
        let net = intent.net;
        let Self {
            jobs,
            node,
            pager,
            follow,
            trials,
            agents,
        } = self;
        match intent.target {
            Target::Status(id) => {
                if let Some(follow) = &follow
                    && follow.owns(principal, net, id)
                {
                    let at = node
                        .read(Select::Head)
                        .map_err(|error| branch::read_code(&error))?
                        .at();
                    return follow.status(principal, net, id, at).ok_or(Code::NotFound);
                }
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut progress = jobs.status_bound(principal, net, node, id, missing_object)?;
                // A check-trial job's release deadline and rows (spec 13 §1.1).
                if let Some(run) = trials.and_then(|trials| trials.job(principal, id)) {
                    let head = node
                        .read(Select::Head)
                        .map_err(|error| branch::read_code(&error))?;
                    let state = progress
                        .get("state")
                        .and_then(Value::as_str)
                        .ok_or(Code::Internal)?
                        .to_owned();
                    let timing = run.value(
                        id,
                        &state,
                        node,
                        &head,
                        crate::local::trials::timing::clock()?,
                    )?;
                    if let Value::Object(fields) = &mut progress {
                        fields.insert("check".into(), timing);
                    }
                }
                Ok(progress)
            }
            Target::List(snapshot) => jobs.list(pager, node, intent, input, snapshot),
            Target::Page(id) => {
                let cursor = input.get("cursor").map(pages::cursor_text).transpose()?;
                jobs.page_bound(principal, net, node, id, cursor, missing_object)
            }
            Target::Read(id, range) => {
                let (bytes, mut allowance) =
                    jobs.read_bound(principal, net, node, id, range, missing_object)?;
                let encoded = base64::encoded_len(bytes.len(), false).ok_or(Code::LimitExceeded)?;
                let demand = bytes
                    .len()
                    .checked_add(encoded)
                    .ok_or(Code::LimitExceeded)? as u64;
                allowance.charge(demand, demand)?;
                Ok(Value::String(URL_SAFE_NO_PAD.encode(bytes)))
            }
            Target::Cancel(id) => {
                let followed = follow.and_then(|follow| follow.cancel(principal, net, id));
                // A live agent job stops as work/agent-stop stops it (spec 13 §7).
                let live = || agents?.cancel(jobs, node, principal, id);
                let accepted = match followed.or_else(live) {
                    Some(accepted) => accepted?,
                    None => jobs.cancel(principal, id)?,
                };
                Ok(object([("accepted", Value::Bool(accepted))]))
            }
        }
    }
}

fn check_domain(net: Net, at: At) -> Result<()> {
    if (at.network, at.fork) != (net.network_id(), net.fork_id()) {
        return Err(Code::WrongBranch);
    }
    Ok(())
}

fn hash(input: &Value, name: &str) -> Result<Hash> {
    let text = input
        .get(name)
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    Ok(*blake3::Hash::from_hex(text)
        .map_err(|_| Code::InvalidArgument)?
        .as_bytes())
}

impl Jobs {
    fn list<S: CatalogSource, D: Clone>(
        &mut self,
        pager: &Pager,
        node: &Coordinator<S, D>,
        plan: &Intent,
        input: &Value,
        snapshot: Option<BranchSnapshot>,
    ) -> Result<Value> {
        let principal = principal_key(&plan.principal);
        let mut allowance = self.allowance()?;
        let scoped = self.scoped_index(principal, &mut allowance)?;
        let index = scoped.as_ref().unwrap_or(&self.index);
        let entries = index.principal_entries(principal);
        let launches = launch_job::LaunchJobs::open(&self.data)?;
        let mut launch_ids = match &launches {
            Some(launches) => launches.ids(&plan.principal, &mut allowance)?,
            None => Vec::new(),
        };
        launch_ids.retain(|id| index.entry((principal, *id)).is_err());
        let query_bytes = input
            .get("cursor")
            .and_then(Value::as_str)
            .map_or(0, str::len) as u64
            + (4 * size_of::<(String, Value)>()) as u64;
        allowance.charge(query_bytes, query_bytes)?;
        allowance.memory -= query_bytes;
        let mut query = input.as_object().ok_or(Code::InvalidArgument)?.clone();
        // Membership only grows on this store. Bind the count to the cursor
        // so an insertion among earlier IDs cannot shift an existing offset.
        let retained = entries
            .len()
            .checked_add(launch_ids.len())
            .ok_or(Code::LimitExceeded)?;
        let retained = i64::try_from(retained).map_err(|_| Code::LimitExceeded)?;
        query.insert("retained".into(), Value::Integer(retained));
        let codec = OperationCodec::new(plan.operation)?;
        let query = Value::Object(query);
        enum Row<'a, D> {
            Stored(&'a Entry, ReadPin<'a, D>),
            Launch(Hash, At, launch_job::Progress),
        }
        let read = |pin: &ReadPin<'_, D>, offset: u64, count| {
            check_domain(plan.net, pin.at())?;
            let mut skip = offset;
            let mut items = Vec::new();
            let mut entries = entries.iter().peekable();
            let mut ids = launch_ids.into_iter().peekable();
            while entries.peek().is_some() || ids.peek().is_some() {
                allowance.charge(1, 0)?;
                let job = match (entries.peek(), ids.peek()) {
                    (Some(((_, job_id), _)), Some(launch_id)) if launch_id < job_id => None,
                    _ => entries.next().map(|(_, entry)| entry),
                };
                let row = if let Some(entry) = job {
                    if entry.record.head.height > pin.snapshot().head.height {
                        continue;
                    }
                    let planned = match checked_pin(plan.net, node, &entry.record) {
                        Ok(job_pin) => job_pin,
                        Err(Code::WrongBranch) => continue,
                        Err(code) => return Err(code),
                    };
                    Row::Stored(entry, planned)
                } else {
                    let id = ids.next().ok_or(Code::Internal)?;
                    let launches = launches.as_ref().ok_or(Code::Internal)?;
                    let progress = match launches.progress(id, &plan.principal, &mut allowance) {
                        Ok(progress) => progress,
                        Err(Code::NotFound) => continue,
                        Err(code) => return Err(code),
                    };
                    let at = match launch_at(node, plan.net, pin, &progress) {
                        Ok(at) => at,
                        Err(Code::WrongBranch) => continue,
                        Err(code) => return Err(code),
                    };
                    Row::Launch(id, at, progress)
                };
                if let Some(remaining) = skip.checked_sub(1) {
                    skip = remaining;
                    continue;
                }
                if items.len() + 1 == count {
                    // The pager drops the placeholder and issues a cursor.
                    let bytes = size_of::<Value>() as u64;
                    allowance.charge(bytes, bytes)?;
                    items
                        .try_reserve_exact(1)
                        .map_err(|_| Code::LimitExceeded)?;
                    items.push(Value::Null);
                    break;
                }
                // Account for progress fields, their nested At and Ref,
                // and space for the result vector before retaining a row.
                const PROGRESS_BYTES: u64 = (24 * size_of::<(String, Value)>() + 1024) as u64;
                allowance.charge(PROGRESS_BYTES, PROGRESS_BYTES)?;
                items
                    .try_reserve_exact(1)
                    .map_err(|_| Code::LimitExceeded)?;
                allowance.memory -= PROGRESS_BYTES;
                let progress = match row {
                    Row::Launch(id, at, progress) => progress_value(
                        (id, Some("node/start")),
                        at,
                        progress.state,
                        progress.done,
                        1,
                        Value::Null,
                        progress.error,
                    ),
                    Row::Stored(entry, planned) => self.progress(
                        principal,
                        entry,
                        &planned,
                        pin.snapshot().head.height,
                        &mut allowance,
                        missing_object,
                    )?,
                };
                items.push(progress);
            }
            Ok(items)
        };
        match snapshot {
            Some(snapshot) => pager.page_admitted(
                &plan.principal,
                &codec,
                &query,
                node,
                (snapshot, snapshot.head),
                read,
            ),
            None => pager.page(&plan.principal, &codec, &query, node, read),
        }
        .map(|page| page.into_value())
    }
}

/// A standalone test owner for the job operations. It keeps the caller's
/// catalog and data types behind one concrete policy type, so the registry's
/// job owners can recognize it whatever coordinator a test opened.
#[cfg(all(test, unix))]
pub(crate) struct Operations {
    host: Box<dyn TestHost>,
    pager: Pager,
    cancel_limits: Box<TestCancelLimits>,
}

#[cfg(all(test, unix))]
type TestCancelLimits = dyn Fn(Invoker<'_>, Net) -> Result<Limits> + Send;

#[cfg(all(test, unix))]
impl Operations {
    fn new(jobs: Jobs, node: tests::Node) -> io::Result<Self> {
        Self::hosted(jobs, node, |_, _| {
            Ok(Limits {
                grant: tests::CANCEL,
                caps: crate::local::journal::Budget {
                    requests: 32,
                    amounts: Debit::default(),
                },
                expiry: None,
            })
        })
    }

    /// Host the job store over any coordinator a test opened, with the given
    /// provisioned cancellation grant.
    pub(crate) fn hosted<S, D>(
        jobs: Jobs,
        node: Coordinator<S, D>,
        cancel_limits: impl Fn(Invoker<'_>, Net) -> Result<Limits> + Send + 'static,
    ) -> io::Result<Self>
    where
        S: CatalogSource + 'static,
        D: Clone + 'static,
    {
        Ok(Self {
            host: Box::new(Hosted { jobs, node }),
            pager: Pager::new()?,
            cancel_limits: Box::new(cancel_limits),
        })
    }

    /// The job store and coordinator by the types the test opened them with.
    pub(crate) fn stores_mut<S: 'static, D: 'static>(
        &mut self,
    ) -> (&mut Jobs, &mut Coordinator<S, D>) {
        let hosted = (self.host.as_mut() as &mut dyn std::any::Any)
            .downcast_mut::<Hosted<S, D>>()
            .expect("test job store types");
        (&mut hosted.jobs, &mut hosted.node)
    }

    fn execute(&mut self, intent: &Intent, operation: &str, input: &Value) -> Result<Value> {
        self.host.execute(&self.pager, intent, operation, input)
    }
}

#[cfg(all(test, unix))]
struct Hosted<S, D> {
    jobs: Jobs,
    node: Coordinator<S, D>,
}

#[cfg(all(test, unix))]
trait TestHost: std::any::Any {
    fn height(&self) -> Result<crate::local::units::WorkHeight>;
    fn read(&self, check: &Check<'_, (), Intent>) -> Result<Intent>;
    fn read_live(&self, check: &Check<'_, (), Intent>, intent: &Intent) -> Result<()>;
    fn authorize_cancel(
        &self,
        check: &Check<'_, (), Intent>,
        limits: &TestCancelLimits,
    ) -> Result<Authorized<Intent, ()>>;
    fn execute(
        &mut self,
        pager: &Pager,
        intent: &Intent,
        operation: &str,
        input: &Value,
    ) -> Result<Value>;
}

#[cfg(all(test, unix))]
impl<S: CatalogSource + 'static, D: Clone + 'static> TestHost for Hosted<S, D> {
    fn height(&self) -> Result<crate::local::units::WorkHeight> {
        let pin = self
            .node
            .read(Select::Height(0))
            .map_err(|error| branch::read_code(&error))?;
        Ok(crate::local::units::WorkHeight::new(
            pin.snapshot().head.height,
        ))
    }

    fn read(&self, check: &Check<'_, (), Intent>) -> Result<Intent> {
        Intent::read(check, &self.node)
    }

    fn read_live(&self, check: &Check<'_, (), Intent>, intent: &Intent) -> Result<()> {
        intent.read_live(check, &self.node)
    }

    fn authorize_cancel(
        &self,
        check: &Check<'_, (), Intent>,
        limits: &TestCancelLimits,
    ) -> Result<Authorized<Intent, ()>> {
        Intent::authorize_cancel(check, &self.jobs, &self.node, limits)
    }

    fn execute(
        &mut self,
        pager: &Pager,
        intent: &Intent,
        operation: &str,
        input: &Value,
    ) -> Result<Value> {
        Store {
            jobs: &mut self.jobs,
            node: &self.node,
            pager,
            follow: None,
            trials: None,
            agents: None,
        }
        .execute(intent, operation, input)
    }
}

#[cfg(all(test, unix))]
impl crate::local::admit::Policy for Operations {
    type Intent = Intent;
    type HumanReview = ();

    fn height(&self) -> Result<crate::local::units::WorkHeight> {
        self.host.height()
    }

    fn read(&self, check: &Check<'_, (), Intent>) -> Result<Intent> {
        self.host.read(check)
    }

    fn read_live(&self, check: &Check<'_, (), Intent>, intent: &Intent) -> Result<()> {
        self.host.read_live(check, intent)
    }

    fn local(&self, check: &Check<'_, (), Intent>) -> Result<Authorized<Intent, ()>> {
        if check.operation == import::OPERATION
            && matches!(
                check.attempt,
                Attempt::Work {
                    kind: Effect::Local,
                    ..
                }
            )
        {
            scoped(check)?;
            import::Request::parse(check.input, hash(check.input, "digest")?)?;
            // Import publication requires a live reservation after staging.
            return Err(Code::Unavailable);
        }
        self.host.authorize_cancel(check, &*self.cancel_limits)
    }
}

#[cfg(all(test, unix))]
pub(super) mod tests {
    use std::{
        fs::{self, DirBuilder},
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::{Path, PathBuf},
        sync::{
            Arc, OnceLock,
            atomic::{AtomicU64, Ordering},
        },
    };

    use hyper::{HeaderMap, Method, header};
    use nacre_codec::Network;
    use nacre_exam::{Fixture as CatalogFixture, ObjectKey};
    use nacre_model::Profile;
    use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
    use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};

    use super::*;
    use crate::local::{
        admit::{Admission, Caller},
        auth::{Client, Peer},
        bindings::Binding,
        codec::ControlCodec,
        grants::POLICY_FILE,
        http,
        journal::{AttemptId, Budget, EffectId, Journal, Reservation, Reserve},
        manifest::{
            entries::CONTROLS,
            schema::{PAGE_DEFAULT, PAGE_MAX, TEXT_BYTES},
        },
        private,
        roots::tests::TestTree,
        units::BaseAmount,
    };

    const OPS: &str = r#"["jobs/cancel","jobs/list","jobs/page","jobs/read","jobs/status"]"#;
    const ROWS: &[&str] = &[
        "jobs/status",
        "jobs/list",
        "jobs/page",
        "jobs/read",
        "jobs/cancel",
    ];
    pub(in crate::local::jobs) const ALICE: Invoker<'_> = Invoker {
        principal: "alice",
        client: Client::Cli,
    };
    pub(in crate::local::jobs) const BOB: Invoker<'_> = Invoker {
        principal: "bob",
        client: Client::Cli,
    };
    const ORIGINAL: GrantId = GrantId([7; 32]);
    pub(super) const CANCEL: GrantId = GrantId([8; 32]);
    const CAPS: Caps = Caps {
        requests: 1,
        fee_cap: 9,
        spend_cap: 11,
        expiry: None,
    };
    const PAGE: &[u8] = br#"{"items":[],"next_cursor":null}"#;
    const STREAM: &[u8] = b"\x1f\0\0\0{\"items\":[],\"next_cursor\":null}";
    const METRICS: Hash = [6; 32];

    #[derive(Clone, Copy)]
    pub(in crate::local::jobs) struct Source;
    pub(in crate::local::jobs) type Node = Coordinator<Source, CatalogFixture>;

    fn repository() -> &'static Path {
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
    }

    fn objects() -> &'static TraceFile {
        static OBJECTS: OnceLock<TraceFile> = OnceLock::new();
        OBJECTS.get_or_init(|| fixture_genesis_objects(repository()).unwrap())
    }

    impl CatalogSource for Source {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            Ok(objects().get(key.kind.name(), &key.id).map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
        }
    }

    fn open_node(path: &Path) -> Node {
        let wire = |kind, summary| {
            let id = parse_hash(objects().summary(summary).unwrap().as_str().unwrap()).unwrap();
            objects().get(kind, &id).unwrap().wire()
        };
        let table = ParameterTable::private_tiny()
            .with_values(&[(6, "InitialWork", 1)])
            .unwrap();
        let genesis = GenesisBundle::build(
            Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            1_800_000_000_000,
            Profile::NacreTiny,
            &live_documents(repository()).unwrap(),
            &table,
            PoolCommitments::from_raw(wire("Pool", "pool"), wire("Suites", "guards")).unwrap(),
        )
        .unwrap()
        .genesis;
        Coordinator::fixture(path, &genesis, &table, Source, vec![]).unwrap()
    }

    pub(in crate::local::jobs) struct Fixture {
        pub(in crate::local::jobs) tree: TestTree,
        data: Root,
        config: Root,
        clock: Arc<AtomicU64>,
        pub(in crate::local::jobs) at: At,
    }

    impl Fixture {
        pub(in crate::local::jobs) fn new() -> (Self, Admission<Operations>) {
            let tree = TestTree::new();
            for name in ["data", "config"] {
                DirBuilder::new()
                    .mode(0o700)
                    .create(tree.0.join(name))
                    .unwrap();
            }
            let chain = tree.0.join("chain");
            let mut node = open_node(&chain);
            let genesis = node.tip().release.block_id;
            node.stage_fixture_payment(genesis, [1; 32]).unwrap();
            node.follow([]).unwrap();
            let at = node.read(Select::Head).unwrap().at();
            let data = Root::approve_data(tree.0.join("data").to_str().unwrap()).unwrap();
            let config = Root::test_approved(&tree.0.join("config"));
            private::replace(&config, POLICY_FILE, format!(
                r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{network},"fork":{fork},"operations":["jobs/cancel","jobs/import","jobs/list","jobs/page","jobs/read","jobs/status"]}},{{"principal":"bob","client":"cli","network":{network},"fork":{fork},"operations":{OPS}}}]}}"#,
                network = at.network,
                fork = at.fork,
            ).as_bytes()).unwrap();
            let fixture = Self {
                tree,
                data,
                config,
                clock: Arc::new(AtomicU64::new(1000)),
                at,
            };
            let mut journal = Journal::open(&fixture.data).unwrap();
            journal.register_grant(ORIGINAL).unwrap();
            journal.register_grant(CANCEL).unwrap();
            let mut debit = Debit::default();
            debit.fees = BaseAmount::new(9);
            debit.spend = BaseAmount::new(11);
            let original = Budget {
                requests: 1,
                amounts: debit.clone(),
            };
            assert_eq!(
                journal
                    .reserve(
                        ORIGINAL,
                        AttemptId([0; 32]),
                        Reservation {
                            effect: EffectId(METRICS),
                            debit,
                        },
                        &original
                    )
                    .unwrap(),
                Reserve::Recorded
            );
            let admission = fixture.admission(node, journal);
            (fixture, admission)
        }

        fn admission(&self, node: Node, journal: Journal) -> Admission<Operations> {
            let mut auth = Auth::start(&self.data, self.config.clone(), self.net()).unwrap();
            let clock = Arc::clone(&self.clock);
            auth.set_test_clock(move || clock.load(Ordering::Relaxed));
            let policy = Operations::new(open_jobs(&self.data), node).unwrap();
            Admission::new(auth, journal, policy, Hosting::Standalone)
        }

        fn net(&self) -> Net {
            Net::new(self.at.network, self.at.fork).unwrap()
        }

        pub(in crate::local::jobs) fn binding(&self, id: Hash) -> JobBinding {
            JobBinding {
                id,
                net: self.net(),
                grant: Some(ORIGINAL),
                hosting: Hosting::Standalone,
            }
        }

        pub(in crate::local::jobs) fn attach(
            &self,
            admission: &Admission<Operations>,
            who: Invoker<'_>,
            ops: &str,
        ) -> (String, String) {
            let body = format!(
                r#"{{"principal":"{}","client":"cli","network":{},"fork":{},"operations":{ops},"seconds":60}}"#,
                who.principal, self.at.network, self.at.fork,
            );
            let value = admission
                .update(|auth, _| {
                    control(
                        auth,
                        0,
                        who,
                        &Auth::read_bootstrap(&self.data).unwrap(),
                        &body,
                    )
                })
                .unwrap();
            let data = value.get("data").unwrap();
            (text(data, "id").into(), text(data, "handle").into())
        }

        pub(in crate::local::jobs) fn reopen(&self) -> Admission<Operations> {
            let node = open_node(&self.tree.0.join("chain"));
            self.admission(node, Journal::open(&self.data).unwrap())
        }

        pub(in crate::local::jobs) fn journal_bytes(&self) -> Vec<u8> {
            let dir = self.data.journal_dir().unwrap();
            let fd = rustix::fs::openat(
                &dir,
                "attempts.v1",
                rustix::fs::OFlags::RDONLY,
                rustix::fs::Mode::empty(),
            )
            .unwrap();
            let mut bytes = Vec::new();
            File::from(fd).read_to_end(&mut bytes).unwrap();
            bytes
        }

        pub(in crate::local::jobs) fn object_file(
            &self,
            scope: Hash,
            kind: &str,
            id: Hash,
        ) -> PathBuf {
            self.tree.0.join("data/local-objects").join(format!(
                "{}-{kind}-{}",
                hex(scope),
                hex(id)
            ))
        }
    }

    fn open_jobs(data: &Root) -> Jobs {
        // A subprocess elsewhere in the package tests may briefly inherit
        // an fd before exec closes it. Keep the fixture on the real lock.
        for _ in 0..100 {
            match Jobs::open(data) {
                Ok(jobs) => return jobs,
                Err(Code::Busy) => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(code) => panic!("open job fixture: {code:?}"),
            }
        }
        panic!("job fixture writer stayed busy")
    }

    fn control(auth: &mut Auth, index: usize, who: Invoker<'_>, bearer: &str, raw: &str) -> Value {
        let entry = &CONTROLS[index];
        let response = auth
            .dispatch(
                entry.path,
                raw.as_bytes(),
                Peer::test_launcher(who),
                Some(bearer),
            )
            .unwrap();
        ControlCodec(entry).decode_response(&response).unwrap()
    }

    pub(in crate::local::jobs) fn store<T>(
        admission: &Admission<Operations>,
        update: impl FnOnce(&mut Jobs, &mut Node) -> T,
    ) -> T {
        admission
            .update(|_, policy| {
                let (jobs, node) = policy.stores_mut::<Source, CatalogFixture>();
                update(jobs, node)
            })
            .unwrap()
    }

    pub(in crate::local::jobs) fn text<'a>(value: &'a Value, key: &str) -> &'a str {
        value.get(key).unwrap().as_str().unwrap()
    }

    fn items(page: &Value) -> &[Value] {
        page.get("items").unwrap().as_array().unwrap()
    }

    pub(in crate::local::jobs) fn request(id: Hash) -> String {
        format!(r#"{{"job_id":"{}"}}"#, hex(id))
    }

    fn range(id: Hash, offset: u64, length: u32) -> String {
        format!(
            r#"{{"id":"{}","offset":"{offset}","length":{length}}}"#,
            hex(id)
        )
    }

    pub(in crate::local::jobs) fn dispatch(
        admission: &Admission<Operations>,
        caller: Caller<'_, '_, ()>,
        operation: &str,
        raw: &[u8],
        attempt: Attempt,
    ) -> Result<Value> {
        dispatch_diagnosed(admission, caller, operation, raw, attempt).map_err(|error| error.code)
    }

    fn dispatch_diagnosed(
        admission: &Admission<Operations>,
        caller: Caller<'_, '_, ()>,
        operation: &str,
        raw: &[u8],
        attempt: Attempt,
    ) -> std::result::Result<Value, crate::local::diagnostic::Error> {
        if crate::local::registry::has_owner(operation) {
            return admission.dispatch_diagnosed(caller, operation, raw, attempt);
        }
        admission
            .admit_diagnosed(caller, operation, raw, attempt)?
            .execute_operation(|policy, intent, input, _, _| {
                policy.execute(intent, operation, &input)
            })
    }

    pub(in crate::local::jobs) fn call(
        admission: &Admission<Operations>,
        who: Invoker<'_>,
        secret: &str,
        operation: &str,
        raw: &str,
    ) -> Result<Value> {
        let value = dispatch(
            admission,
            Caller::Bearer {
                invoking: who,
                secret,
            },
            operation,
            raw.as_bytes(),
            Attempt::Read,
        )?;
        let codec = OperationCodec::new(operation).unwrap();
        let raw = codec.encode_result(&value).unwrap();
        assert_eq!(
            codec.decode_response(&raw).unwrap().get("data"),
            Some(&value)
        );
        Ok(value)
    }

    pub(in crate::local::jobs) fn cancel(
        admission: &Admission<Operations>,
        secret: &str,
        id: Hash,
        attempt: u8,
    ) -> Result<Value> {
        dispatch(
            admission,
            Caller::Bearer {
                invoking: ALICE,
                secret,
            },
            "jobs/cancel",
            request(id).as_bytes(),
            Attempt::Work {
                id: AttemptId([attempt; 32]),
                effect: EffectId(id),
                kind: Effect::Local,
            },
        )
    }

    fn wire(admission: &Admission<Operations>, secret: &str, operation: &str, raw: &str) -> Value {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "127.0.0.1:1".parse().unwrap());
        headers.insert(header::ACCEPT, http::JSON.parse().unwrap());
        headers.insert(header::CONTENT_TYPE, http::JSON.parse().unwrap());
        headers.insert(
            header::CONTENT_LENGTH,
            raw.len().to_string().parse().unwrap(),
        );
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {secret}").parse().unwrap(),
        );
        let target = format!("/v1/{operation}");
        let request =
            http::Request::validate(&Method::POST, "HTTP/1.1", &target, &headers, "127.0.0.1:1")
                .unwrap();
        let codec = OperationCodec::new(operation).unwrap();
        if crate::local::registry::has_owner(operation) {
            let reply = request.dispatch(admission, None, raw.as_bytes());
            return codec.decode_response(&reply.body).unwrap();
        }

        let attempt = if operation == "jobs/cancel" {
            Attempt::Work {
                id: AttemptId([0; 32]),
                effect: EffectId([0; 32]),
                kind: Effect::Local,
            }
        } else {
            Attempt::Read
        };
        let reply = admission
            .update(|auth, _| auth.bearer_invoker(secret))
            .unwrap()
            .map_err(crate::local::diagnostic::Error::from)
            .and_then(|(principal, client)| {
                dispatch_diagnosed(
                    admission,
                    Caller::Bearer {
                        invoking: Invoker {
                            principal: &principal,
                            client,
                        },
                        secret,
                    },
                    request.path.strip_prefix("/v1/").unwrap(),
                    raw.as_bytes(),
                    attempt,
                )
            });
        let body = match reply {
            Ok(value) => codec.encode_result(&value).unwrap(),
            Err(error) => error.encode().unwrap(),
        };
        codec.decode_response(&body).unwrap()
    }

    fn expect_wire_error(reply: &Value, code: Code) {
        assert_eq!(reply.get("ok"), Some(&Value::Bool(false)));
        assert_eq!(text(reply.get("error").unwrap(), "code"), code.as_str());
        assert_eq!(reply.get("data"), None);
    }

    fn collection(kind: &str, limit: u32) -> Result<Collection> {
        let (operation, query) = if kind == OUTPUT {
            (
                "compute/benchmark",
                r#""source":{"head":true},"backend":"cpu""#,
            )
        } else {
            ("model/diff", r#""from":{"height":"0"},"to":{"head":true}"#)
        };
        let codec = OperationCodec::new(operation)?;
        Collection::new(
            &codec,
            &codec.decode_request(format!(r#"{{{query},"limit":{limit}}}"#).as_bytes())?,
        )
    }

    fn contents(at: At, kind: &str, count: u32) -> Vec<Value> {
        (0..count)
            .map(|index| {
                if kind == OUTPUT {
                    object([
                        ("at", branch::at_value(at)),
                        ("name", Value::String("fixture".into())),
                        ("unit", Value::String("count".into())),
                        ("value", Value::String(index.to_string())),
                    ])
                } else {
                    object([
                        ("at", branch::at_value(at)),
                        ("id", Value::String(hex([0; 32]))),
                        ("kind", Value::String("fixture".into())),
                        ("account", Value::String(hex([1; 32]))),
                        ("asset", Value::String(hex([2; 32]))),
                        ("amount", Value::String(index.to_string())),
                        ("unlock", Value::Null),
                    ])
                }
            })
            .collect()
    }

    fn states(fixture: &Fixture, admission: &Admission<Operations>, alice: &str) -> Output {
        let (expected, output) = store(admission, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            for id in [[1; 32], [2; 32], [3; 32], [4; 32]] {
                let caps = if id == [4; 32] {
                    Caps {
                        expiry: Some(fixture.at.height),
                        ..CAPS
                    }
                } else {
                    CAPS
                };
                jobs.queue(fixture.binding(id), ALICE.principal, &pin, caps, 2, None)
                    .unwrap();
            }
            jobs.begin(ALICE.principal, [2; 32]).unwrap();
            jobs.advance(ALICE.principal, [2; 32], node, 1).unwrap();
            jobs.fail(ALICE.principal, [3; 32], Code::Unverified)
                .unwrap();
            assert!(jobs.cancel(ALICE.principal, [1; 32]).unwrap());
            jobs.queue(
                fixture.binding([5; 32]),
                ALICE.principal,
                &pin,
                CAPS,
                2,
                None,
            )
            .unwrap();
            let expected = [
                ([1; 32], "cancelled", Some("cancelled")),
                ([2; 32], "running", None),
                ([3; 32], "failed", Some("unverified")),
                ([4; 32], "paused", None),
                ([5; 32], "queued", None),
            ];
            jobs.start_collection(
                fixture.binding(METRICS),
                ALICE.principal,
                &pin,
                CAPS,
                41,
                collection(OUTPUT, 20).unwrap(),
            )
            .unwrap();
            jobs.finish_collection(
                ALICE.principal,
                METRICS,
                node,
                &contents(pin.at(), OUTPUT, 41),
            )
            .unwrap();
            let output = jobs
                .entry((principal_key(ALICE.principal), METRICS))
                .unwrap()
                .record
                .state
                .output()
                .unwrap();
            (expected, output)
        });
        for (id, state, error) in expected {
            let progress = call(admission, ALICE, alice, "jobs/status", &request(id)).unwrap();
            assert_eq!(text(&progress, "job_id"), hex(id));
            assert_eq!(text(&progress, "state"), state);
            assert_eq!(progress.get("result"), Some(&Value::Null));
            assert_eq!(progress.get("error").unwrap().as_str(), error);
        }
        let progress = call(admission, ALICE, alice, "jobs/status", &request(METRICS)).unwrap();
        assert_eq!(text(&progress, "state"), "complete");
        assert_eq!(text(&progress, "done"), "41");
        assert_eq!(
            progress.get("result"),
            Some(&output.descriptor.typed(ARTIFACT).unwrap().into_value())
        );
        output
    }

    pub(in crate::local::jobs) fn read(
        admission: &Admission<Operations>,
        who: Invoker<'_>,
        secret: &str,
        id: Hash,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>> {
        let bytes = call(
            admission,
            who,
            secret,
            "jobs/read",
            &range(id, offset, length),
        )?;
        Ok(URL_SAFE_NO_PAD.decode(bytes.as_str().unwrap()).unwrap())
    }

    fn reads(admission: &Admission<Operations>, alice: &str, bob: &str, output: Output) -> Vec<u8> {
        let mut stream = Vec::new();
        for object in [output.descriptor, output.page] {
            let fetch = |offset, len| read(admission, ALICE, alice, object.id, offset, len);
            for (length, expected) in [(0, None), (1, Some(1)), (2, Some(2))] {
                assert_eq!(
                    fetch(0, length).map(|bytes| bytes.len()),
                    expected.ok_or(Code::InvalidArgument)
                );
            }
            let full = fetch(0, READ_BYTES as u32).unwrap();
            assert_eq!(full.len() as u64, object.bytes);
            for length in [READ_BYTES - 1, READ_BYTES, READ_BYTES + 1] {
                assert_eq!(
                    fetch(object.bytes - 1, length as u32),
                    if length <= READ_BYTES {
                        Ok(full[full.len() - 1..].to_vec())
                    } else {
                        Err(Code::InvalidArgument)
                    },
                );
            }
            assert_eq!(fetch(object.bytes - 1, 1).unwrap(), full[full.len() - 1..]);
            assert_eq!(fetch(object.bytes, 1).unwrap(), b"");
            assert_eq!(fetch(object.bytes + 1, 1), Err(Code::InvalidArgument));
            assert_eq!(fetch(u64::MAX, 2), Err(Code::InvalidArgument));
            assert_eq!(
                read(admission, BOB, bob, object.id, 0, 1),
                Err(Code::NotFound)
            );
            assert_eq!(
                read(admission, BOB, alice, object.id, 0, 1),
                Err(Code::PermissionDenied)
            );
            if object.id == output.page.id {
                stream = full;
            } else {
                let descriptor = decode_document(&full, ARTIFACT).unwrap();
                assert_eq!(text(&descriptor, "parts"), "3");
                assert_eq!(text(&descriptor, "digest"), hex(output.page.id));
                assert_eq!(text(&descriptor, "bytes"), output.page.bytes.to_string());
            }
        }
        assert_eq!(read_length(u64::MAX, u64::MAX - 1, 2), Ok(1));
        assert_eq!(read_length(u64::MAX, u64::MAX, 2), Ok(0));
        stream
    }

    fn list(
        admission: &Admission<Operations>,
        who: Invoker<'_>,
        secret: &str,
        limit: u32,
        cursor: Option<&str>,
    ) -> Result<Value> {
        let cursor = cursor.map_or(String::new(), |text| format!(r#","cursor":"{text}""#));
        call(
            admission,
            who,
            secret,
            "jobs/list",
            &format!(r#"{{"limit":{limit}{cursor}}}"#),
        )
    }

    fn lists(fixture: &Fixture, admission: &Admission<Operations>, alice: &str, bob: &str) {
        let first = list(admission, ALICE, alice, 2, None).unwrap();
        let cursor = text(&first, "next_cursor").to_owned();
        // The pilot token predates the sequence field in the released pager.
        // Its serialized length must be rejected before the offset is used.
        let legacy = URL_SAFE_NO_PAD.encode([0; 2 * (4 + 4 + 8 + 32) + 32 + 2 * 8 + 32]);
        assert_eq!(
            list(admission, ALICE, alice, 2, Some(&legacy)),
            Err(Code::StaleCursor)
        );
        assert_eq!(
            items(&first)
                .iter()
                .map(|item| text(item, "job_id"))
                .collect::<Vec<_>>(),
            [hex([1; 32]), hex([2; 32])]
        );
        store(admission, |jobs, node| {
            let at = node.read(Select::Head).unwrap();
            jobs.start(fixture.binding([1; 32]), BOB.principal, &at, CAPS, 1)
                .unwrap();
        });
        let second = list(admission, ALICE, alice, 2, Some(&cursor)).unwrap();
        assert_eq!(
            items(&second)
                .iter()
                .map(|item| text(item, "job_id"))
                .collect::<Vec<_>>(),
            [hex([3; 32]), hex([4; 32])]
        );
        let last = list(
            admission,
            ALICE,
            alice,
            2,
            Some(text(&second, "next_cursor")),
        )
        .unwrap();
        assert_eq!(
            items(&last)
                .iter()
                .map(|item| text(item, "job_id"))
                .collect::<Vec<_>>(),
            [hex([5; 32]), hex(METRICS)]
        );
        assert_eq!(last.get("next_cursor"), Some(&Value::Null));
        assert_eq!(
            list(admission, BOB, bob, 2, Some(&cursor)),
            Err(Code::StaleCursor)
        );
        assert_eq!(
            list(admission, BOB, bob, 2, None).map(|p| items(&p).len()),
            Ok(1)
        );

        store(admission, |jobs, node| {
            let at = node.read(Select::Head).unwrap();
            jobs.start(fixture.binding([0; 32]), ALICE.principal, &at, CAPS, 1)
                .unwrap();
        });
        assert_eq!(
            list(admission, ALICE, alice, 2, Some(&cursor)),
            Err(Code::StaleCursor)
        );

        for limit in [
            0,
            1,
            2,
            PAGE_DEFAULT - 1,
            PAGE_DEFAULT,
            PAGE_DEFAULT + 1,
            PAGE_MAX - 1,
            PAGE_MAX,
            PAGE_MAX + 1,
        ] {
            let result = list(admission, ALICE, alice, limit as u32, None);
            if (1..=PAGE_MAX).contains(&limit) {
                assert_eq!(items(&result.unwrap()).len(), limit.min(7));
                assert!(collection(OUTPUT, limit as u32).is_ok());
            } else {
                assert_eq!(result, Err(Code::InvalidArgument));
                assert!(matches!(
                    collection(OUTPUT, limit as u32),
                    Err(Code::InvalidArgument)
                ));
            }
        }
        let default = call(admission, ALICE, alice, "jobs/list", "{}").unwrap();
        assert_eq!(
            default,
            list(admission, ALICE, alice, PAGE_DEFAULT as u32, None).unwrap()
        );

        for length in [TEXT_BYTES - 1, TEXT_BYTES, TEXT_BYTES + 1] {
            let result = list(admission, ALICE, alice, 2, Some(&"x".repeat(length)));
            assert_eq!(
                result,
                Err(if length > TEXT_BYTES {
                    Code::TooLarge
                } else {
                    Code::StaleCursor
                })
            );
        }
    }

    fn malformed(admission: &Admission<Operations>, alice: &str, output: Output) {
        let registered = crate::local::registry::has_owner("jobs/status");
        for binding in [Binding::Cli, Binding::Http, Binding::Mcp] {
            for name in ROWS {
                assert_eq!(
                    binding
                        .operations()
                        .filter(|(_, row)| row.name == *name)
                        .count(),
                    1
                );
                if registered {
                    assert!(crate::local::registry::has_owner(name));
                }
            }
        }
        let job = hex(METRICS);
        let result_id = hex(output.page.id);
        for (operation, raw) in [
            ("jobs/status", r#"{"job_id":null}"#.to_owned()),
            (
                "jobs/status",
                format!(r#"{{"job_id":"{job}","job_id":"{job}"}}"#),
            ),
            ("jobs/list", r#"{"source":{"head":true}}"#.to_owned()),
            ("jobs/list", r#"{"cursor":null}"#.to_owned()),
            (
                "jobs/page",
                format!(r#"{{"job_id":"{job}","cursor":null}}"#),
            ),
            ("jobs/page", format!(r#"{{"job_id":"{job}","limit":20}}"#)),
            (
                "jobs/cancel",
                format!(r#"{{"job_id":"{job}","force":true}}"#),
            ),
            (
                "jobs/read",
                format!(r#"{{"id":"{result_id}","offset":0,"length":1}}"#),
            ),
            (
                "jobs/read",
                format!(r#"{{"id":"{result_id}","offset":"0","length":"1"}}"#),
            ),
        ] {
            expect_wire_error(
                &wire(admission, alice, operation, &raw),
                Code::InvalidArgument,
            );
        }

        // READ_BYTES is the tighter length bound. Exercise the U primitive
        // independently as well as demonstrating all these sizes are refused
        // by the normal jobs/read route.
        for value in [
            u64::from(u32::MAX) - 1,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
        ] {
            assert_eq!(
                decode_document(value.to_string().as_bytes(), "U").is_ok(),
                value <= u64::from(u32::MAX)
            );
            expect_wire_error(
                &wire(
                    admission,
                    alice,
                    "jobs/read",
                    &format!(r#"{{"id":"{result_id}","offset":"0","length":{value}}}"#),
                ),
                Code::InvalidArgument,
            );
        }
        for (value, valid) in [
            ("0", true),
            ("1", true),
            ("18446744073709551614", true),
            ("18446744073709551615", true),
            ("18446744073709551616", false),
            ("-0", false),
            ("+1", false),
            ("01", false),
            (" 1", false),
        ] {
            assert_eq!(
                decode_document(format!(r#""{value}""#).as_bytes(), "N").is_ok(),
                valid
            );
        }
        for (value, valid) in [
            ("0", true),
            ("1", true),
            ("340282366920938463463374607431768211454", true),
            ("340282366920938463463374607431768211455", true),
            ("340282366920938463463374607431768211456", false),
            ("-1", false),
            ("01", false),
        ] {
            assert_eq!(
                decode_document(format!(r#""{value}""#).as_bytes(), "A").is_ok(),
                valid
            );
        }
        let status = call(admission, ALICE, alice, "jobs/status", &request(METRICS)).unwrap();
        assert_eq!(
            wire(admission, alice, "jobs/status", &request(METRICS)).get("data"),
            Some(&status)
        );
    }

    fn scopes(fixture: &Fixture, admission: &Admission<Operations>, bob: &str, output: Output) {
        let (_, limited) = fixture.attach(admission, ALICE, r#"["jobs/status"]"#);
        expect_wire_error(
            &wire(
                admission,
                &limited,
                "jobs/read",
                &range(output.page.id, 0, 1),
            ),
            Code::PermissionDenied,
        );
        expect_wire_error(
            &wire(admission, &limited, "jobs/list", "{}"),
            Code::PermissionDenied,
        );
        assert_eq!(
            cancel(admission, &limited, METRICS, 10),
            Err(Code::PermissionDenied)
        );
        assert_eq!(
            call(admission, BOB, bob, "jobs/status", &request(METRICS)),
            Err(Code::NotFound)
        );
        expect_wire_error(
            &wire(admission, bob, "jobs/cancel", &request(METRICS)),
            Code::NotFound,
        );

        let (id, value) = fixture.attach(admission, ALICE, OPS);
        let revoked = admission
            .update(|auth, _| control(auth, 1, ALICE, &value, &format!(r#"{{"id":"{id}"}}"#)))
            .unwrap();
        assert_eq!(revoked.get("ok"), Some(&Value::Bool(true)));
        for operation in ROWS {
            let body = match *operation {
                "jobs/list" => "{}".to_owned(),
                "jobs/read" => range(output.page.id, 0, 1),
                _ => request(METRICS),
            };
            expect_wire_error(
                &wire(admission, &value, operation, &body),
                Code::Unauthenticated,
            );
        }
    }

    fn expiry(fixture: &Fixture, admission: &Admission<Operations>, alice: &str, output: Output) {
        for now in [60999, 61000, 61001] {
            fixture.clock.store(now, Ordering::Relaxed);
            let result = wire(admission, alice, "jobs/status", &request(METRICS));
            if now == 60999 {
                assert_eq!(result.get("ok"), Some(&Value::Bool(true)));
            } else {
                expect_wire_error(&result, Code::Unauthenticated);
                expect_wire_error(
                    &wire(
                        admission,
                        alice,
                        "jobs/read",
                        &range(output.descriptor.id, 0, 1),
                    ),
                    Code::Unauthenticated,
                );
                expect_wire_error(
                    &wire(admission, alice, "jobs/page", &request(METRICS)),
                    Code::Unauthenticated,
                );
            }
        }
    }

    fn read_budgets(admission: &Admission<Operations>, alice: &str, output: Output) {
        let baseline = read(admission, ALICE, alice, output.page.id, 0, 2).unwrap();
        // Warm indexed pairs charge the fixed header read, then two passes
        // over the selected bytes and exactly their unpadded encoded length.
        let resident = store(admission, |jobs, _| jobs.index.usage().resident().unwrap());
        for len in [2_u32, 100] {
            store(admission, |jobs, _| jobs.test_allowance = None);
            let expected = read(admission, ALICE, alice, output.page.id, 0, len).unwrap();
            let encoded = u64::from((len * 4).div_ceil(3));
            let work = 2 * 96 + 3 * u64::from(len) + encoded;
            let memory = resident + 96.max(u64::from(len) + encoded);
            for (work_delta, memory_delta) in [(-1, 0), (0, 0), (1, 0), (0, -1), (0, 1)] {
                store(admission, |jobs, _| jobs.test_allowance = None);
                assert_eq!(
                    read(admission, ALICE, alice, output.page.id, 0, len),
                    Ok(expected.clone()),
                );
                store(admission, |jobs, _| {
                    jobs.test_allowance = Some(Allowance {
                        work: work.checked_add_signed(work_delta).unwrap(),
                        memory: memory.checked_add_signed(memory_delta).unwrap(),
                    })
                });
                assert_eq!(
                    read(admission, ALICE, alice, output.page.id, 0, len),
                    if work_delta < 0 || memory_delta < 0 {
                        Err(Code::LimitExceeded)
                    } else {
                        Ok(expected.clone())
                    },
                    "read length {len}, work delta {work_delta}, memory delta {memory_delta}"
                );
            }
        }
        store(admission, |jobs, _| jobs.test_allowance = None);
        assert_eq!(
            read(admission, ALICE, alice, output.page.id, 0, 2),
            Ok(baseline)
        );
        let overflow = Output {
            page: ObjectRef {
                bytes: u64::MAX,
                ..output.page
            },
            ..output
        };
        assert!(matches!(
            ReadCost::checked(overflow, false, 1),
            Err(Code::LimitExceeded)
        ));
    }

    fn corruption(
        fixture: &Fixture,
        admission: &Admission<Operations>,
        alice: &str,
        output: Output,
        stream: &[u8],
    ) {
        let scope = store(admission, |jobs, _| {
            jobs.entry((principal_key(ALICE.principal), METRICS))
                .unwrap()
                .record
                .scope(principal_key(ALICE.principal))
        });
        let path = fixture.object_file(scope, OUTPUT, output.page.id);
        let moved = path.with_extension("hidden");
        fs::rename(&path, &moved).unwrap();
        assert_eq!(
            call(admission, ALICE, alice, "jobs/status", &request(METRICS)),
            Err(Code::MissingData)
        );
        assert_eq!(
            frozen_page(admission, ALICE, alice, METRICS, None),
            Err(Code::MissingData)
        );
        for id in [output.descriptor.id, output.page.id] {
            assert_eq!(
                read(admission, ALICE, alice, id, 0, 1),
                Err(Code::MissingData)
            );
        }
        fs::rename(moved, &path).unwrap();
        let mut corrupt = stream.to_vec();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, corrupt).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            call(admission, ALICE, alice, "jobs/status", &request(METRICS)),
            Err(Code::Unverified)
        );
        assert_eq!(
            frozen_page(admission, ALICE, alice, METRICS, None),
            Err(Code::Unverified)
        );
        for id in [output.descriptor.id, output.page.id] {
            assert_eq!(
                read(admission, ALICE, alice, id, 0, 1),
                Err(Code::Unverified)
            );
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, stream).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    }

    fn frozen_page(
        admission: &Admission<Operations>,
        who: Invoker<'_>,
        secret: &str,
        id: Hash,
        cursor: Option<&str>,
    ) -> Result<Value> {
        let suffix = cursor.map_or(String::new(), |text| format!(r#","cursor":"{text}""#));
        let raw = format!(r#"{{"job_id":"{}"{suffix}}}"#, hex(id));
        call(admission, who, secret, "jobs/page", &raw)
    }

    fn frozen_pages(
        fixture: &Fixture,
        admission: &Admission<Operations>,
        alice: &str,
        bob: &str,
        stream: &[u8],
    ) -> String {
        let mut bytes = stream;
        let mut cursor = None;
        let mut first_cursor = None;
        for count in [20, 20, 1] {
            let size = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
            let (raw, rest) = bytes[4..].split_at(size);
            bytes = rest;
            let page = frozen_page(admission, ALICE, alice, METRICS, cursor.as_deref()).unwrap();
            assert_eq!(items(&page).len(), count);
            assert_eq!(encode_document(&page, OUTPUT).unwrap(), raw);
            cursor = page.get("next_cursor").unwrap().as_str().map(str::to_owned);
            if first_cursor.is_none() {
                first_cursor.clone_from(&cursor);
            }
        }
        assert!(bytes.is_empty());
        assert_eq!(cursor, None);
        let cursor = first_cursor.unwrap();

        let entry = [11; 32];
        store(admission, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            jobs.start_collection(
                fixture.binding(entry),
                ALICE.principal,
                &pin,
                CAPS,
                1,
                collection("Page<Entry>", 1).unwrap(),
            )
            .unwrap();
            jobs.finish_collection(
                ALICE.principal,
                entry,
                node,
                &contents(pin.at(), "Page<Entry>", 1),
            )
            .unwrap();
        });
        let result = frozen_page(admission, ALICE, alice, entry, None).unwrap();
        assert_eq!(items(&result), contents(fixture.at, "Page<Entry>", 1));
        assert_eq!(
            wire(admission, alice, "jobs/page", &request(entry)).get("data"),
            Some(&result)
        );
        assert_eq!(
            frozen_page(admission, ALICE, alice, entry, Some(&cursor)),
            Err(Code::StaleCursor)
        );
        assert_eq!(
            frozen_page(admission, BOB, bob, METRICS, Some(&cursor)),
            Err(Code::NotFound)
        );
        assert_eq!(
            frozen_page(admission, ALICE, alice, [2; 32], None),
            Err(Code::MissingData)
        );
        for length in [TEXT_BYTES - 1, TEXT_BYTES, TEXT_BYTES + 1] {
            assert_eq!(
                frozen_page(admission, ALICE, alice, METRICS, Some(&"x".repeat(length))),
                Err(if length > TEXT_BYTES {
                    Code::TooLarge
                } else {
                    Code::StaleCursor
                })
            );
        }
        cursor
    }

    #[test]
    fn scoped_page_uses_one_work_allowance() {
        let (fixture, admission) = Fixture::new();
        let (_, alice) = fixture.attach(&admission, ALICE, OPS);
        let job = [9; 32];
        let (load, page) = store(&admission, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            jobs.start(fixture.binding(job), ALICE.principal, &pin, CAPS, 1)
                .unwrap();
            jobs.finish(ALICE.principal, job, node, PAGE).unwrap();
            let out = jobs
                .entry((principal_key(ALICE.principal), job))
                .unwrap()
                .record
                .state
                .output()
                .unwrap();
            let demand = jobs.index.usage().needed().unwrap().work;
            let page = ReadCost::checked(out, false, out.page.bytes as usize)
                .unwrap()
                .work;
            jobs.enter_scoped_mode();
            (demand, page)
        });
        println!(
            "single_load={load} cold_page={page} two_loads_plus_page={}",
            2 * load + page
        );
        for work in [load + page - 1, load + page, load + page + 1] {
            store(&admission, |jobs, _| {
                jobs.test_allowance = Some(Allowance {
                    work,
                    memory: 1 << 22,
                })
            });
            records::VISITS.set(0);
            let got = call(&admission, ALICE, &alice, "jobs/page", &request(job));
            assert_eq!(records::VISITS.get(), 1);
            let got = got.map(|_| ());
            println!("work={work} visits=1 result={got:?}");
            assert_eq!(
                got,
                if work < load + page {
                    Err(Code::LimitExceeded)
                } else {
                    Ok(())
                }
            );
        }
        store(&admission, |jobs, _| jobs.test_allowance = None);
        records::VISITS.set(0);
        assert_eq!(
            list(&admission, ALICE, &alice, 1, None).map(|p| items(&p).len()),
            Ok(1)
        );
        assert_eq!(records::VISITS.get(), 1);
    }

    fn page_bounds() {
        use crate::local::{
            codec::write_value,
            manifest::schema::{JSON_BYTES, JSON_DEPTH},
        };

        // Well-typed Metric and Entry pages cannot reach the envelope and
        // nesting maxima. Check the same counters used to write the pages.
        for envelope in [JSON_BYTES - 1, JSON_BYTES, JSON_BYTES + 1] {
            let body = envelope - br#"{"ok":true,"data":}"#.len();
            assert_eq!(
                pages::page_size(body as u64),
                if envelope <= JSON_BYTES {
                    Ok(body as u32)
                } else {
                    Err(Code::TooLarge)
                }
            );
        }
        for depth in [JSON_DEPTH - 1, JSON_DEPTH, JSON_DEPTH + 1] {
            let value = (3..depth).fold(Value::Null, |v, _| Value::Array(vec![v]));
            assert_eq!(
                write_value(&mut io::sink(), &value, 3).is_ok(),
                depth <= JSON_DEPTH
            );
        }
        for (start, expected) in [
            (u64::MAX - 36, Ok(u64::MAX - 1)),
            (u64::MAX - 35, Ok(u64::MAX)),
            (u64::MAX - 34, Err(Code::LimitExceeded)),
        ] {
            assert_eq!(pages::frame_end(start, 31), expected);
        }
        for (ordinal, range) in [
            (0, Ok(96..176)),
            (1, Ok(176..256)),
            (2, Ok(256..336)),
            (3, Err(Code::StaleCursor)),
            (4, Err(Code::StaleCursor)),
        ] {
            assert_eq!(pages::slot_range(ordinal, 3), range);
        }
        let max_parts = (u64::MAX - 96) / 80;
        assert_eq!(
            pages::index_len(max_parts - 1),
            Ok(96 + 80 * (max_parts - 1))
        );
        assert_eq!(pages::index_len(max_parts), Ok(96 + 80 * max_parts));
        assert_eq!(pages::index_len(max_parts + 1), Err(Code::LimitExceeded));
    }

    fn frozen_page_budget(
        admission: &Admission<Operations>,
        alice: &str,
        output: Output,
        stream: &[u8],
    ) {
        let framed = 4 + u64::from(u32::from_le_bytes(stream[..4].try_into().unwrap()));
        let work = 2 * (96 + 80) + 4 * framed + 2 * output.descriptor.bytes;
        let scratch = 32 * framed + 32_768;
        let resident = store(admission, |jobs, _| jobs.index.usage().resident().unwrap());
        let expected = frozen_page(admission, ALICE, alice, METRICS, None).unwrap();
        for (delta_work, delta_memory) in [(-1, 0), (0, 0), (1, 0), (0, -1), (0, 1)] {
            store(admission, |jobs, _| {
                jobs.test_allowance = Some(Allowance {
                    work: work.checked_add_signed(delta_work).unwrap(),
                    memory: resident + scratch.checked_add_signed(delta_memory).unwrap(),
                })
            });
            assert_eq!(
                frozen_page(admission, ALICE, alice, METRICS, None),
                if delta_work < 0 || delta_memory < 0 {
                    Err(Code::LimitExceeded)
                } else {
                    Ok(expected.clone())
                }
            );
        }
        store(admission, |jobs, _| jobs.test_allowance = None);
    }

    fn disk_bounds(admission: &Admission<Operations>, output: Output) {
        store(admission, |jobs, _| {
            let metadata = jobs
                .entry((principal_key(ALICE.principal), METRICS))
                .unwrap()
                .bytes;
            let lengths = [output.page.bytes, output.descriptor.bytes, metadata];
            let blocks = lengths
                .iter()
                .map(|len| len.div_ceil(4096) + 1)
                .sum::<u64>();
            let inodes = lengths.len() as u64;
            for (blocks_delta, inodes_delta) in [(-1, 0), (0, 0), (1, 0), (0, -1), (0, 1)] {
                resources::TEST_DISK.set(Some((
                    blocks.checked_add_signed(blocks_delta).unwrap(),
                    inodes.checked_add_signed(inodes_delta).unwrap(),
                )));
                let result = reserve_disk(&jobs.dir, &lengths);
                resources::TEST_DISK.set(None);
                assert_eq!(
                    result,
                    if blocks_delta < 0 || inodes_delta < 0 {
                        Err(Code::LimitExceeded)
                    } else {
                        Ok(())
                    },
                );
            }
        });
    }

    fn cancel_prepared(
        fixture: &Fixture,
        admission: &Admission<Operations>,
        alice: &str,
    ) -> (Hash, Output) {
        let first = [7; 32];
        let last = [8; 32];
        let (scope, output) = store(admission, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            for id in [first, last] {
                jobs.start(fixture.binding(id), ALICE.principal, &pin, CAPS, 2)
                    .unwrap();
                jobs.fail_before_complete = true;
                assert_eq!(
                    jobs.finish(ALICE.principal, id, node, PAGE),
                    Err(Code::Unavailable)
                );
            }
            let principal = principal_key(ALICE.principal);
            let record = jobs.entry((principal, last)).unwrap().record;
            let output = record.state.live_output().unwrap();
            assert_eq!(
                hex(output.page.id),
                "969b3862953a44550f6f51ecf122654620e1d4fe7b3431b4ffc8914702b55a36"
            );
            assert_eq!(output.page.bytes, STREAM.len() as u64);
            let mut general = jobs.objects.scoped(ALICE.principal, &pin, None);
            assert_eq!(
                general
                    .publish(OUTPUT, STREAM.len() as u64, &mut &STREAM[..])
                    .unwrap(),
                output.page.typed(OUTPUT).unwrap()
            );
            (record.scope(principal), output)
        });
        assert_eq!(
            read(admission, ALICE, alice, output.page.id, 0, 1),
            Err(Code::NotFound)
        );
        let ack = cancel(admission, alice, first, 1).unwrap();
        assert_eq!(ack.get("accepted"), Some(&Value::Bool(true)));
        let after = fixture.journal_bytes();
        assert_eq!(
            cancel(admission, alice, first, 1),
            Err(Code::PermissionDenied)
        );
        assert_eq!(fixture.journal_bytes(), after);
        for (kind, id) in [(ARTIFACT, output.descriptor.id), (OUTPUT, output.page.id)] {
            assert!(fixture.object_file(scope, kind, id).is_file());
        }
        store(admission, |jobs, _| jobs.fail_after_first_unlink.set(true));
        assert_eq!(cancel(admission, alice, last, 2), Err(Code::Unavailable));
        let persisted = call(admission, ALICE, alice, "jobs/status", &request(last)).unwrap();
        assert_eq!(text(&persisted, "state"), "cancelled");
        assert!(
            !fixture
                .object_file(scope, ARTIFACT, output.descriptor.id)
                .exists()
        );
        assert!(fixture.object_file(scope, OUTPUT, output.page.id).is_file());
        (scope, output)
    }

    fn numbered(n: usize) -> Hash {
        let mut id = [0xfe; 32];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        id
    }

    fn slots(
        fixture: &Fixture,
        admission: &Admission<Operations>,
        alice: &str,
        bob: &str,
        output: Output,
    ) {
        store(admission, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            for owner in [ALICE, BOB] {
                // All pre-existing active records in this fixture are
                // unprepared. Retain their terminal records for the next cap.
                let ids: Vec<_> = jobs
                    .index
                    .principal_entries(principal_key(owner.principal))
                    .iter()
                    .filter_map(|((_, id), entry)| entry.record.state.active().then_some(*id))
                    .collect();
                for id in ids {
                    assert!(jobs.cancel(owner.principal, id).unwrap());
                }
            }
            for n in 0..=ACTIVE_JOBS {
                for owner in [ALICE, BOB] {
                    assert_eq!(
                        jobs.start(fixture.binding(numbered(n)), owner.principal, &pin, CAPS, 1),
                        if n < ACTIVE_JOBS {
                            Ok(())
                        } else {
                            Err(Code::Busy)
                        },
                        "{} active {}",
                        owner.principal,
                        n + 1,
                    );
                }
            }
            for owner in [ALICE, BOB] {
                for n in 0..ACTIVE_JOBS {
                    assert!(jobs.cancel(owner.principal, numbered(n)).unwrap());
                }
            }
        });
        for owner in [ALICE, BOB] {
            let secret = if owner.principal == ALICE.principal {
                alice
            } else {
                bob
            };
            for retained in [RETAINED_JOBS - 1, RETAINED_JOBS] {
                store(admission, |jobs, node| {
                    let pin = node.read(Select::Head).unwrap();
                    let count = jobs
                        .index
                        .principal_entries(principal_key(owner.principal))
                        .len();
                    for n in count..retained {
                        let id = numbered(RETAINED_JOBS + n);
                        jobs.start(fixture.binding(id), owner.principal, &pin, CAPS, 1)
                            .unwrap();
                        assert!(jobs.cancel(owner.principal, id).unwrap());
                    }
                    assert_eq!(
                        jobs.index
                            .principal_entries(principal_key(owner.principal))
                            .len(),
                        retained
                    );
                });
                let visits = records::VISITS.get();
                let expected = read(admission, ALICE, alice, output.page.id, 0, 1).unwrap();
                store(admission, |jobs, _| {
                    jobs.test_allowance = Some(Allowance {
                        work: 2 * 96 + 3 + 2,
                        memory: jobs.index.usage().resident().unwrap() + 96,
                    })
                });
                assert_eq!(
                    read(admission, ALICE, alice, output.page.id, 0, 1),
                    Ok(expected)
                );
                store(admission, |jobs, _| jobs.test_allowance = None);
                for limit in [PAGE_MAX - 1, PAGE_MAX] {
                    assert_eq!(
                        list(admission, owner, secret, limit as u32, None).map(|p| items(&p).len()),
                        Ok(limit)
                    );
                }
                assert_eq!(records::VISITS.get(), visits, "retained {retained}");
            }
            store(admission, |jobs, node| {
                let pin = node.read(Select::Head).unwrap();
                assert_eq!(
                    jobs.start(fixture.binding([0xef; 32]), owner.principal, &pin, CAPS, 1),
                    Err(Code::Busy)
                );
            });
        }
    }

    fn replacement(
        admission: &Admission<Operations>,
        alice: &str,
        output: Output,
        page_cursor: &str,
    ) {
        let first = list(admission, ALICE, alice, 2, None).unwrap();
        let cursor = text(&first, "next_cursor");
        let expected = list(admission, ALICE, alice, 2, Some(cursor)).unwrap();
        store(admission, |_, node| {
            let head = node.read(Select::Head).unwrap().at().block_id;
            let appended = node.stage_fixture_payment(head, [1; 32]).unwrap();
            node.follow([]).unwrap();
            assert_eq!(node.read(Select::Head).unwrap().at().block_id, appended);
        });
        assert_eq!(list(admission, ALICE, alice, 2, Some(cursor)), Ok(expected));
        store(admission, |_, node| {
            let genesis = node.read(Select::Height(0)).unwrap().at().block_id;
            let alternate = node.stage_fixture_payment(genesis, [2; 32]).unwrap();
            let alternate = node.stage_fixture_payment(alternate, [2; 32]).unwrap();
            let alternate = node.stage_fixture_payment(alternate, [2; 32]).unwrap();
            node.follow([]).unwrap();
            assert_eq!(node.read(Select::Head).unwrap().at().block_id, alternate);
        });
        assert_eq!(
            list(admission, ALICE, alice, 2, Some(cursor)),
            Err(Code::StaleCursor)
        );
        assert!(items(&list(admission, ALICE, alice, 2, None).unwrap()).is_empty());
        assert_eq!(
            call(admission, ALICE, alice, "jobs/status", &request(METRICS)),
            Err(Code::WrongBranch)
        );
        for id in [output.descriptor.id, output.page.id] {
            assert_eq!(
                read(admission, ALICE, alice, id, 0, 1),
                Err(Code::WrongBranch)
            );
        }
        assert_eq!(
            cancel(admission, alice, METRICS, 3),
            Err(Code::StaleReference)
        );
        assert_eq!(
            frozen_page(admission, ALICE, alice, METRICS, Some(page_cursor)),
            Err(Code::StaleCursor)
        );
        assert_eq!(
            frozen_page(admission, ALICE, alice, METRICS, None),
            Err(Code::WrongBranch)
        );
    }

    #[test]
    fn list_checks_only_outputs_on_the_requested_page() {
        let (fixture, admission) = Fixture::new();
        let (_, alice) = fixture.attach(&admission, ALICE, OPS);
        let output = states(&fixture, &admission, &alice);
        let path = store(&admission, |jobs, _| {
            let principal = principal_key(ALICE.principal);
            let record = jobs.entry((principal, METRICS)).unwrap().record;
            fixture.object_file(record.scope(principal), OUTPUT, output.page.id)
        });
        fs::rename(&path, path.with_extension("hidden")).unwrap();

        let page = list(&admission, ALICE, &alice, 5, None).unwrap();
        assert_eq!(
            items(&page)
                .iter()
                .map(|row| text(row, "job_id"))
                .collect::<Vec<_>>(),
            (1..=5).map(|id| hex([id; 32])).collect::<Vec<_>>()
        );
        let cursor = text(&page, "next_cursor");
        assert_eq!(
            list(&admission, ALICE, &alice, 5, Some(cursor)),
            Err(Code::MissingData)
        );
    }

    #[test]
    fn shared_collection_read_uses_the_valid_jobs_index() {
        let (fixture, admission) = Fixture::new();
        let first = [1; 32];
        let second = [2; 32];
        let (stream, descriptor) = store(&admission, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            let collection = collection(OUTPUT, 1).unwrap();
            jobs.start_collection(
                fixture.binding(first),
                ALICE.principal,
                &pin,
                CAPS,
                1,
                collection,
            )
            .unwrap();
            let descriptor = jobs
                .finish_collection(ALICE.principal, first, node, &[])
                .unwrap();
            let principal = principal_key(ALICE.principal);
            let record = jobs.entry((principal, first)).unwrap().record;
            let stream = record.state.output().unwrap().page;
            assert_eq!(stream.bytes, 35);
            assert_eq!(
                hex(stream.id),
                "969b3862953a44550f6f51ecf122654620e1d4fe7b3431b4ffc8914702b55a36"
            );

            let path = fixture.object_file(record.scope(principal), OUTPUT, stream.id);
            let replacement = path.with_extension("replacement");
            fs::write(&replacement, fs::read(&path).unwrap()).unwrap();
            fs::set_permissions(&replacement, fs::Permissions::from_mode(0o400)).unwrap();
            fs::rename(replacement, &path).unwrap();
            jobs.start_collection(
                fixture.binding(second),
                ALICE.principal,
                &pin,
                CAPS,
                1,
                collection,
            )
            .unwrap();
            assert_eq!(
                jobs.finish_collection(ALICE.principal, second, node, &[]),
                Ok(descriptor)
            );
            (stream, descriptor)
        });

        let verify = |admission: &Admission<Operations>| {
            let (_, alice) = fixture.attach(admission, ALICE, OPS);
            for operation in ["jobs/status", "jobs/page"] {
                assert_eq!(
                    call(admission, ALICE, &alice, operation, &request(first)),
                    Err(Code::Unverified)
                );
            }
            let status = call(admission, ALICE, &alice, "jobs/status", &request(second)).unwrap();
            assert_eq!(status.get("result"), Some(&descriptor.into_value()));
            let page = call(admission, ALICE, &alice, "jobs/page", &request(second)).unwrap();
            assert!(items(&page).is_empty());
            for (id, expected) in [(stream.id, "Hw"), (descriptor.id(), "ew")] {
                assert_eq!(
                    call(admission, ALICE, &alice, "jobs/read", &range(id, 0, 1)),
                    Ok(Value::String(expected.into()))
                );
            }
        };
        verify(&admission);
        drop(admission);
        verify(&fixture.reopen());
    }

    #[test]
    fn launch_job_is_visible_in_principal_status_and_ordered_pages() {
        let (fixture, admission) = Fixture::new();
        let launches = fixture.data.launch_jobs().unwrap();
        let launch_id = [2; 32];
        let id = hex(launch_id);
        private::replace(
            &launches,
            &format!("{id}.json"),
            br#"{"version":1,"principal":"alice","pid":42,"exit":null}"#,
        )
        .unwrap();
        store(&admission, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            for id in [[1; 32], [3; 32]] {
                jobs.start(fixture.binding(id), ALICE.principal, &pin, CAPS, 1)
                    .unwrap();
            }
        });
        let check = |admission: &Admission<Operations>, state: &str| {
            let (_, alice) = fixture.attach(admission, ALICE, OPS);
            let (_, bob) = fixture.attach(admission, BOB, OPS);
            let status =
                call(admission, ALICE, &alice, "jobs/status", &request(launch_id)).unwrap();
            assert_eq!(text(&status, "job_id"), id);
            assert_eq!(text(&status, "state"), state);
            assert_eq!(
                call(admission, BOB, &bob, "jobs/status", &request(launch_id)),
                Err(Code::NotFound)
            );
            let first = list(admission, ALICE, &alice, 2, None).unwrap();
            assert_eq!(text(&items(&first)[0], "job_id"), hex([1; 32]));
            assert_eq!(items(&first)[1], status);
            let second = list(
                admission,
                ALICE,
                &alice,
                2,
                Some(text(&first, "next_cursor")),
            )
            .unwrap();
            assert_eq!(text(&items(&second)[0], "job_id"), hex([3; 32]));
            assert!(items(&list(admission, BOB, &bob, 2, None).unwrap()).is_empty());
        };
        check(&admission, "running");
        private::replace(
            &launches,
            &format!("{id}.json"),
            br#"{"version":1,"principal":"alice","pid":42,"exit":{"code":0,"signal":null}}"#,
        )
        .unwrap();
        drop(admission);
        check(&fixture.reopen(), "complete");
    }

    #[test]
    fn pilot_handles_job_operations() {
        let (fixture, admission) = Fixture::new();
        let (_, alice) = fixture.attach(&admission, ALICE, OPS);
        let (_, bob) = fixture.attach(&admission, BOB, OPS);
        let original = fixture.journal_bytes();
        let output = states(&fixture, &admission, &alice);
        let stream = reads(&admission, &alice, &bob, output);
        lists(&fixture, &admission, &alice, &bob);
        let page_cursor = frozen_pages(&fixture, &admission, &alice, &bob, &stream);
        assert_eq!(
            wire(&admission, &alice, "jobs/page", &request(METRICS)).get("data"),
            Some(&frozen_page(&admission, ALICE, &alice, METRICS, None).unwrap())
        );
        malformed(&admission, &alice, output);
        scopes(&fixture, &admission, &bob, output);
        read_budgets(&admission, &alice, output);
        page_bounds();
        frozen_page_budget(&admission, &alice, output, &stream);
        disk_bounds(&admission, output);
        assert_eq!(fixture.journal_bytes(), original);

        let (scope, cancelled) = cancel_prepared(&fixture, &admission, &alice);
        expiry(&fixture, &admission, &alice, output);
        let journal = fixture.journal_bytes();
        drop(admission);
        let reopened = Journal::open(&fixture.data).unwrap();
        let original = reopened.usage(ORIGINAL).unwrap().clone();
        assert_eq!(original.requests, 1);
        assert_eq!(original.amounts.fees, BaseAmount::new(9));
        assert_eq!(original.amounts.spend, BaseAmount::new(11));
        let cancellation = reopened.usage(CANCEL).unwrap().clone();
        assert_eq!(cancellation.requests, 2);
        drop(reopened);

        let admission = fixture.reopen();
        assert_eq!(fixture.journal_bytes(), journal);
        assert_eq!(
            call(&admission, ALICE, &alice, "jobs/status", &request(METRICS)),
            Err(Code::Unauthenticated)
        );
        let (_, alice) = fixture.attach(&admission, ALICE, OPS);
        let (_, bob) = fixture.attach(&admission, BOB, OPS);
        assert_eq!(
            cancel(&admission, &alice, [8; 32], 2),
            Err(Code::PermissionDenied)
        );
        // The admission path may compact before rejecting a duplicate.
        // Compare the recovered reservations and cumulative debits below.
        let journal = fixture.journal_bytes();
        assert_eq!(
            text(
                &call(&admission, ALICE, &alice, "jobs/status", &request([2; 32])).unwrap(),
                "state"
            ),
            "paused"
        );
        assert_eq!(
            text(
                &call(&admission, ALICE, &alice, "jobs/status", &request([8; 32])).unwrap(),
                "state"
            ),
            "cancelled"
        );
        assert!(
            !fixture
                .object_file(scope, OUTPUT, cancelled.page.id)
                .exists()
        );
        store(&admission, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            let general = jobs.objects.scoped(ALICE.principal, &pin, None);
            assert!(
                general
                    .resolve(OUTPUT, cancelled.page.typed(OUTPUT).unwrap())
                    .is_ok()
            );
        });
        assert_eq!(
            items(&frozen_page(&admission, ALICE, &alice, METRICS, Some(&page_cursor)).unwrap())
                .len(),
            20
        );
        assert_eq!(
            read(
                &admission,
                ALICE,
                &alice,
                output.page.id,
                0,
                READ_BYTES as u32
            ),
            Ok(stream.clone())
        );
        slots(&fixture, &admission, &alice, &bob, output);
        corruption(&fixture, &admission, &alice, output, &stream);
        replacement(&admission, &alice, output, &page_cursor);
        assert_eq!(fixture.journal_bytes(), journal);
        drop(admission);
        let reopened = Journal::open(&fixture.data).unwrap();
        assert_eq!(reopened.usage(ORIGINAL).unwrap(), &original);
        assert_eq!(reopened.usage(CANCEL).unwrap(), &cancellation);
        for id in [1, 2] {
            let reservation = reopened
                .reservation(CANCEL, AttemptId([id; 32]))
                .unwrap()
                .unwrap();
            assert!(reservation.effect == EffectId([id + 6; 32]));
            assert_eq!(reservation.debit, Debit::default());
        }
    }
}
