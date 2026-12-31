//! work/check-local on the daemon's own Node (spec 13 §2).
//!
//! The Node checks a payload only when it is the verified build result of
//! the same principal in the daemon's job store, at the selected point. The
//! check is admitted under that build job's work-only grant and request
//! ceiling, with no debit. The worker resolves recipe inputs from the
//! private review bound to the verified build. It is prepared and stored
//! under the admission lock, verified with the node released, and publishes
//! only the Verdict. Its detail never carries recipe settings, locators or
//! payload bytes.

use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroUsize,
    path::PathBuf,
};

use nacre_host::Capacity;

use super::*;
use crate::local::{
    admit::{
        Admission, Attempt, Authorized, Check as AdmissionCheck, Effect, Hosting, Identity,
        JobBinding,
    },
    auth::{Auth, Client, GrantId as HandleId, Invoker},
    daemon::Node,
    head::Intent as NodeRead,
    jobs::{Caps, CheckInput},
    journal::{Budget as GrantBudget, Debit},
    private,
    registry::Start,
    spend::{Limits as GrantLimits, Training},
    telemetry::TransportEvent,
    training_host::{check_payload_bytes, payload_bound, teacher},
    units::{BudgetExpiry, WorkHeight},
};

/// One admitted check of one build result.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::local) struct CheckIntent {
    pub(in crate::local) principal: Box<str>,
    client: Client,
    handle: HandleId,
    pub(in crate::local) binding: JobBinding,
    pub(in crate::local) at: At,
    snapshot: BranchSnapshot,
    pub(in crate::local) reference: Reference,
    build: build::Scope,
    proposed_tips: u128,
    caps: Caps,
}

impl CheckIntent {
    pub(in crate::local) fn has_teacher_review(&self) -> bool {
        self.build.teacher_review.is_some()
    }

    fn live(&self, auth: &Auth) -> Result<()> {
        let invoking = Invoker {
            principal: &self.principal,
            client: self.client,
        };
        let deadline = auth.authorize_job(&self.handle, invoking, WORK_CHECK_LOCAL)?;
        auth.check_deadline(Some(deadline))
    }
}

/// Pending checks for the worker, with the rule preimages and model store
/// the check needs on this node.
pub(in crate::local) struct Checks {
    model: PathBuf,
    rules: RuleSet,
    formats: Formats,
    pool: Pool,
    pending: VecDeque<(Hash, CheckIntent)>,
    ready: Arc<tokio::sync::Notify>,
}

impl Checks {
    pub(in crate::local) fn new(model: PathBuf, rules: RuleSet, formats: Formats) -> Self {
        let host = Budget::new(|| {
            Ok(Capacity {
                parallelism: NonZeroUsize::MIN,
                available_bytes: nacre_host::available_memory()?,
                byte_limit: u64::MAX,
            })
        });
        Self {
            model,
            rules,
            formats,
            pool: Pool::new(host, 2),
            pending: VecDeque::new(),
            ready: Arc::default(),
        }
    }

    fn version(&self, release: &Release) -> Result<Option<Arc<PinnedVersion>>> {
        let store = nacre_store::Store::open(&self.model).map_err(store_code)?;
        let version = store.pin(release, |_| Ok(())).map_err(store_code)?;
        Ok(Some(Arc::new(version)))
    }

    pub(in crate::local) fn start_worker(
        admission: &Arc<Admission<Node>>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let (ready, mut stop) =
            admission.update(|_, node| (Arc::clone(&node.10.ready), node.6.subscribe()))?;
        let admission = Arc::clone(admission);
        Ok(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|requested| *requested) => break,
                    () = ready.notified() => {}
                }
                let admission = Arc::clone(&admission);
                match tokio::task::spawn_blocking(move || Self::run_next(&admission)).await {
                    Ok(Some(Err(_))) => {
                        // Failed journal writes leave the check queued for retry.
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }))
    }

    /// Run the oldest queued check, if any. A refusal fails the job with
    /// its code. An invalid edit completes it with an invalid Verdict.
    pub(in crate::local) fn run_next(admission: &Admission<Node>) -> Option<Result<()>> {
        let (id, plan) = admission
            .update(|_, node| node.10.pending.pop_front())
            .ok()
            .flatten()?;
        // The worker has no enclosing connection. Keep its reason scoped to
        // this job until the terminal state has been journaled.
        crate::failure::with_request_refusal(|| {
            let result = check(admission, id, &plan);
            admission
                .update(|_, node| {
                    let mut result = result;
                    match result {
                        Err(Code::Cancelled) => {
                            if let Err(error) = node.7.cancel(&plan.principal, id) {
                                node.10.pending.push_back((id, plan));
                                result = Err(error);
                            }
                        }
                        Err(code) => {
                            let _ = node.7.fail(&plan.principal, id, code);
                        }
                        Ok(()) => {}
                    }
                    if !node.10.pending.is_empty() {
                        node.10.ready.notify_one();
                    }
                    Some(result)
                })
                .ok()
                .flatten()
        })
        .0
    }
}

/// Admit a check of the caller's own verified build result.
pub(in crate::local) fn authorize(
    node: &Node,
    check: &AdmissionCheck<'_, (), NodeRead>,
) -> Result<Authorized<NodeRead, Training>> {
    if check.operation != WORK_CHECK_LOCAL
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
    let Identity::Scoped { invoking, handle } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    let selector = select(check.input.get("source").ok_or(Code::InvalidArgument)?)?;
    let reference = Reference::from_value(
        check.input.get("payload").ok_or(Code::InvalidArgument)?,
        "EditPayload",
    )?;
    let proposed_tips = proposed_tips(check.input)?;
    let pinned = match check.pinned {
        Some(NodeRead::Check(plan)) => Some(plan),
        Some(_) => return Err(Code::Internal),
        None => None,
    };
    let pin = match pinned {
        Some(plan) => node.0.read_on(plan.snapshot, Select::At(plan.at)),
        None => node.0.read(selector),
    }
    .map_err(read_code)?;
    let (at, snapshot) = (pin.at(), pin.snapshot());
    let domain = (check.net.network_id(), check.net.fork_id());
    if (at.network, at.fork) != domain || (snapshot.head.network, snapshot.head.fork) != domain {
        return Err(Code::WrongBranch);
    }
    let (receipt, build) = if let Some(plan) = pinned {
        node.7.build_receipt_for(
            invoking.principal,
            &node.0,
            &pin,
            reference,
            Some(plan.build.job.id),
        )?
    } else {
        crate::local::training_host::applicable_build(
            node,
            invoking.principal,
            check.net,
            &pin,
            reference,
        )?
    };
    let grant = receipt.job.grant.ok_or(Code::PermissionDenied)?;
    if receipt.teacher_review.is_some() {
        if invoking.client != Client::Cli || !matches!(selector, Select::Head) || proposed_tips != 0
        {
            return Err(Code::PermissionDenied);
        }
        if at != node.checked_head()? {
            return Err(Code::StaleReference);
        }
    }
    if pinned.is_some_and(|plan| plan.build != receipt) {
        return Err(Code::StaleReference);
    }
    check_size_at(&node.0, &pin, reference)?;
    let id = match pinned {
        Some(plan) => plan.binding.id,
        None => {
            let mut id = [0; 32];
            getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
            id
        }
    };
    let caps = Caps {
        requests: build.requests,
        fee_cap: 0,
        spend_cap: 0,
        expiry: build.expiry,
    };
    let intent = CheckIntent {
        principal: invoking.principal.into(),
        client: invoking.client,
        handle: handle.clone(),
        binding: JobBinding {
            id,
            net: check.net,
            grant: Some(grant),
            hosting: Hosting::Standalone,
        },
        at,
        snapshot,
        reference,
        build: receipt,
        proposed_tips,
        caps,
    };
    Ok(Authorized {
        intent: NodeRead::Check(intent),
        // The check is local work for the same build. It has no payer, and
        // the build's principal key partitions its requests (spec 13 §2).
        authority: Training::WorkOnly {
            account: receipt.principal,
            grant: grant.0,
        },
        limits: GrantLimits {
            grant,
            caps: GrantBudget {
                requests: caps.requests,
                amounts: Debit::default(),
            },
            expiry: caps.expiry.map(|end| BudgetExpiry(WorkHeight::new(end))),
        },
        debit: Debit::default(),
    })
}

/// Queue the admitted check and return its job ID.
pub(in crate::local) fn execute(call: Start<'_>) -> Result<Value> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let NodeRead::Check(plan) = intent else {
        return Err(Code::Internal);
    };
    let pin = node
        .0
        .read_on(plan.snapshot, Select::At(plan.at))
        .map_err(read_code)?;
    let (build, _) = node.7.build_receipt_for(
        &plan.principal,
        &node.0,
        &pin,
        plan.reference,
        Some(plan.build.job.id),
    )?;
    if build != plan.build {
        return Err(Code::StaleReference);
    }
    check_size_at(&node.0, &pin, plan.reference)?;
    node.10
        .pending
        .try_reserve(1)
        .map_err(|_| Code::LimitExceeded)?;
    node.7.queue_check_for(
        (plan.binding, crate::local::source::WORK_CHECK_LOCAL),
        &plan.principal,
        &pin,
        plan.caps,
        CheckInput {
            payload: plan.reference,
            proposed_tips: plan.proposed_tips,
        },
        plan.has_teacher_review().then_some(plan.build),
    )?;
    node.10.pending.push_back((plan.binding.id, plan.clone()));
    node.10.ready.notify_one();
    Ok(Value::Object(BTreeMap::from([(
        "job_id".into(),
        Value::String(
            blake3::Hash::from_bytes(plan.binding.id)
                .to_hex()
                .to_string(),
        ),
    )])))
}

fn check_size_at<S: CatalogSource, D: Clone>(
    chain: &Coordinator<S, D>,
    pin: &ReadPin<'_, D>,
    reference: Reference,
) -> Result<Limits> {
    let start = pin.at().height.checked_add(1).ok_or(Code::LimitExceeded)?;
    let wire = pin.training_wire(start).map_err(read_code)?;
    let head = chain.read(Select::Head).map_err(read_code)?;
    let landing = head.training_landing(start).map_err(read_code)?;
    check_payload_bytes(
        reference.bytes(),
        payload_bound(&wire.edit, &landing.limits),
    )?;
    Ok(wire.edit)
}

/// The check on the Node's own coordinator, job store and objects. The
/// node is held only to prepare the check on its pinned head and to store
/// the result. The edit is verified, and its local panel scored, with the
/// node released, so the node keeps answering meanwhile (spec 13 §2).
fn check(admission: &Admission<Node>, id: Hash, plan: &CheckIntent) -> Result<()> {
    // The edit headroom stays reserved until the Verdict is stored.
    let (live, review, mut allowance, _reservation) = admission
        .update(|auth, node| prepare(auth, node, id, plan))?
        .map_err(|code| Verify::CheckPrepare.context(code))?;
    let height = plan.build.at.height;
    let verdict = live.finish(&mut allowance, |input| {
        review.as_ref()?.input(height, input)
    });
    admission.update(|auth, node| {
        record_shortfall(node, plan, allowance.shortfall.take());
        let verdict = verdict.map_err(|code| Verify::CheckFinish.context(code))?;
        store(auth, node, id, plan, (verdict, review), &allowance)
            .map_err(|code| Verify::CheckStore.context(code))
    })?
}

/// A prepared check, its bound review, its allowance and the edit headroom
/// reserved for it.
type Prepared = (
    LiveCheck<Pinned<crate::status::Objects, nacre_exam::Public>>,
    Option<teacher::Review>,
    Allowance,
    private::EditMemory,
);

/// A known workspace or payload read shortfall, in the originating
/// principal's log.
fn record_shortfall(node: &mut Node, plan: &CheckIntent, shortfall: Option<Shortfall>) {
    if let Some(shortfall) = shortfall {
        node.16.record(TransportEvent::LocalCheckShortfall {
            principal: plan.build.principal,
            at: plan.at,
            payload_bytes: plan.reference.bytes(),
            resource: shortfall.resource,
            required: shortfall.required,
            available: shortfall.available,
        });
    }
}

/// The check's pin, reservations and payload, taken under the node lock.
/// The job is running from here on.
fn prepare(auth: &Auth, node: &mut Node, id: Hash, plan: &CheckIntent) -> Result<Prepared> {
    plan.live(auth)?;
    let pin = node
        .0
        .read_on(plan.snapshot, Select::At(plan.at))
        .map_err(read_code)?;
    let limits = check_size_at(&node.0, &pin, plan.reference)?;
    let review = teacher::bound_review(node, &plan.principal, plan.build, &pin, plan.reference)?;
    let operator_cap = crate::local::contributor::training_memory(&node.2)?;
    let review_bytes = review.as_ref().map_or(0, teacher::Review::resident_bytes);
    let reservation =
        private::reserve_edit_headroom(operator_cap.map(|cap| cap.saturating_sub(review_bytes)))
            .map_err(|error| {
                crate::failure::Failure::startup_io(
                    error,
                    crate::failure::Failure::Refused(
                        crate::failure::RefusalReason::MeasurementUnavailable,
                    ),
                )
                .request_code()
            })?;
    let workspace = reservation.bytes();
    let decode =
        crate::local::jobs::resources::edit_decode_memory(plan.reference.bytes(), &limits)?;
    let chain = &node.0;
    let jobs = &mut node.7;
    let checks = &node.10;
    let access = Access {
        principal: &plan.principal,
        operation: WORK_CHECK_LOCAL,
        job: Some(id),
        net: plan.binding.net,
    };
    let mut source = super::super::Allowance {
        metadata: workspace,
        reads: 0,
        bytes: 0,
        memory: workspace,
    };
    let mut allowance = Allowance {
        read_bytes: u128::from(workspace),
        lookups: u64::try_from(
            limits
                .data
                .checked_add(limits.probes)
                .and_then(|refs| refs.checked_add(1))
                .ok_or(Code::LimitExceeded)?,
        )
        .map_err(|_| Code::LimitExceeded)?,
        workspace,
        // The codec measures the whole result before reserving its buffer.
        verdict_bytes: workspace,
        shortfall: None,
    };
    let lookup = |release: &Release| checks.version(release);
    let bounty = review.as_ref().and_then(teacher::Review::bounty_id);
    let live = (|| {
        allowance.fit(u128::from(plan.reference.bytes()) + u128::from(decode))?;
        jobs.check_build(&plan.principal, id, plan.build)?;
        jobs.begin_check(&plan.principal, id)?;
        jobs.with_build_receipt_for(
            &plan.principal,
            chain,
            &pin,
            plan.reference,
            Some(plan.build.job.id),
            |scope, objects| {
                if scope != plan.build {
                    return Err(Code::StaleReference);
                }
                let held = checks.pool.hold(&pin, access, None, &mut source, lookup)?;
                let run = Check::from_receipt(
                    chain,
                    &held,
                    access,
                    (scope, plan.reference),
                    pin.upgraded_rule_documents()
                        .unwrap_or((&checks.rules, &checks.formats)),
                )?;
                run.prepare_live(
                    chain,
                    access,
                    objects,
                    (&mut allowance, plan.proposed_tips),
                    lookup,
                    |head| Pinned::new(chain, head, bounty),
                )
            },
        )
    })();
    record_shortfall(node, plan, allowance.shortfall.take());
    Ok((live?, review, allowance, reservation))
}

/// Store the Verdict, the teacher check record and the job's final state.
/// A grant that ended, or a head that changed, while the check ran is
/// refused as before; a job cancelled meanwhile stays cancelled.
fn store(
    auth: &Auth,
    node: &mut Node,
    id: Hash,
    plan: &CheckIntent,
    (verdict, review): (PendingVerdict, Option<teacher::Review>),
    allowance: &Allowance,
) -> Result<()> {
    plan.live(auth)?;
    let chain = &node.0;
    let jobs = &mut node.7;
    let access = Access {
        principal: &plan.principal,
        operation: WORK_CHECK_LOCAL,
        job: Some(id),
        net: plan.binding.net,
    };
    let teacher = match (&verdict.verdict, review) {
        (Verdict::Valid(charge), Some(_))
            if plan.proposed_tips == 0
                && charge
                    .evidence
                    .is_some_and(|evidence| evidence.safety.allows_filing()) =>
        {
            Some(crate::local::jobs::TeacherCheck::verified(
                plan.build,
                plan.reference,
                charge.price,
            )?)
        }
        _ => None,
    };
    let encoded = verdict.encode(chain, access, allowance)?;
    jobs.store_scheduled_verdict(
        &plan.principal,
        id,
        chain,
        encoded.bytes,
        &encoded.raw,
        teacher,
    )?;
    Ok(())
}
