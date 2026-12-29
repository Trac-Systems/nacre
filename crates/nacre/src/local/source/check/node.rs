//! work/check-local on the daemon's own Node (spec 13 §2).
//!
//! The Node checks a payload only when it is the verified build result of
//! the same principal in the daemon's job store, at the selected point. The
//! check is admitted under that build job's work-only grant and request
//! ceiling, with no debit. A standalone node has no review owner, so a recipe
//! that names probe results, data or a run log is refused as a missing
//! private input. The worker runs the check under the admission lock and
//! publishes only the Verdict, whose detail never carries recipe settings,
//! locators or payload bytes.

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
    registry::Start,
    spend::{Limits as GrantLimits, Training},
    units::{BudgetExpiry, WorkHeight},
};

/// Verdict bytes the Node accepts. A verdict detail is a fixed reason or
/// the resource summary, well below this.
const VERDICT_BYTES: u64 = 4096;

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
    proposed_tips: u128,
    caps: Caps,
}

impl CheckIntent {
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
                if tokio::task::spawn_blocking(move || Self::run_next(&admission))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }))
    }

    /// Run the oldest queued check, if any. A refusal fails the job with
    /// its code. An invalid edit completes it with an invalid Verdict.
    pub(in crate::local) fn run_next(admission: &Admission<Node>) -> Option<Result<()>> {
        let (id, plan) = admission
            .update(|_, node| {
                let next = node.10.pending.pop_front();
                if !node.10.pending.is_empty() {
                    node.10.ready.notify_one();
                }
                next
            })
            .ok()??;
        let result = admission
            .update(|auth, node| check(auth, node, id, &plan))
            .and_then(|result| result);
        if let Err(code) = result {
            let _ = admission.update(|_, node| match code {
                Code::Cancelled => Ok(()),
                code => node.7.fail(&plan.principal, id, code),
            });
        }
        Some(result)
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
    let (receipt, build) = node
        .7
        .build_receipt(invoking.principal, &node.0, &pin, reference)?;
    let grant = receipt.job.grant.ok_or(Code::PermissionDenied)?;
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
    node.7
        .build_receipt(&plan.principal, &node.0, &pin, plan.reference)?;
    node.10
        .pending
        .try_reserve(1)
        .map_err(|_| Code::LimitExceeded)?;
    node.7.queue_check(
        (plan.binding, crate::local::source::WORK_CHECK_LOCAL),
        &plan.principal,
        &pin,
        plan.caps,
        CheckInput {
            payload: plan.reference,
            proposed_tips: plan.proposed_tips,
        },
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

/// The check on the Node's own coordinator, job store and objects.
fn check(auth: &Auth, node: &mut Node, id: Hash, plan: &CheckIntent) -> Result<()> {
    plan.live(auth)?;
    let Node(chain, _, _, _, _, _, _, jobs, _, _, checks, ..) = node;
    jobs.begin_check(&plan.principal, id)?;
    let pin = chain
        .read_on(plan.snapshot, Select::At(plan.at))
        .map_err(read_code)?;
    let access = Access {
        principal: &plan.principal,
        operation: WORK_CHECK_LOCAL,
        job: Some(id),
        net: plan.binding.net,
    };
    let mut source = super::super::Allowance {
        metadata: u64::MAX,
        reads: u64::MAX,
        bytes: u64::MAX,
        memory: u64::MAX,
    };
    let available = nacre_host::available_memory().map_err(|_| Code::Unavailable)?;
    let mut allowance = Allowance {
        read_bytes: u128::MAX,
        lookups: u64::MAX,
        // Share the measured headroom with the job spool and other owners.
        workspace: available / 8,
        verdict_bytes: VERDICT_BYTES,
    };
    let checks = &*checks;
    let lookup = |release: &Release| checks.version(release);
    let verdict = jobs.with_build_receipt(
        &plan.principal,
        chain,
        &pin,
        plan.reference,
        |scope, objects| {
            let held = checks.pool.hold(&pin, access, None, &mut source, lookup)?;
            let run = Check::from_receipt(
                chain,
                &held,
                access,
                (scope, plan.reference),
                pin.upgraded_rule_documents()
                    .unwrap_or((&checks.rules, &checks.formats)),
            )?;
            // No review owner: every recipe input is a missing private input.
            run.run_live(
                chain,
                access,
                objects,
                (&mut allowance, plan.proposed_tips),
                lookup,
                |_| None,
            )
        },
    )?;
    let encoded = verdict.encode(chain, access, &allowance)?;
    jobs.finish_scheduled_verdict(&plan.principal, id, chain, encoded.bytes, &encoded.raw)?;
    Ok(())
}
