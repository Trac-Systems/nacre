//! The four contributor diagnostics on the daemon's own Node (spec 13 §2).
//!
//! A standalone node has no review owner. Its approved input set for a
//! principal at one checked Release is public or the principal's own:
//! whole-tensor regions of that exact manifest, and Vectors the same
//! principal imported at that point. It installs no loss or behavior rows,
//! so those pages are empty rather than drawn from unseen tests or from the
//! node's private sample positions. A probe job scores its Vector on a
//! worker outside the admission lock and publishes only `probe.N` values.

use std::{collections::VecDeque, path::PathBuf};

use super::*;
use crate::local::{daemon::Node, head::Intent as NodeRead};

/// One admitted diagnostic read on the Node.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::local) struct NodeIntent {
    principal: Box<str>,
    client: Client,
    handle: GrantId,
    operation: &'static str,
    net: Net,
    selection: Selection,
    reference: Option<Reference>,
    continuation: bool,
}

impl NodeIntent {
    pub(in crate::local) fn is_diagnostic(operation: &str) -> bool {
        matches!(operation, REGIONS | PROBES | LOSS | BEHAVIOR)
    }

    pub(in crate::local) fn read(node: &Node, check: &Check<'_, (), NodeRead>) -> Result<Self> {
        let Identity::Scoped { invoking, handle } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        let operation = match check.operation {
            REGIONS => REGIONS,
            PROBES => PROBES,
            LOSS => LOSS,
            BEHAVIOR => BEHAVIOR,
            _ => return Err(Code::PermissionDenied),
        };
        let codec = OperationCodec::new(operation)?;
        // A stored probe result pages through jobs/page, not a cursor here.
        let saved = if operation == PROBES {
            None
        } else {
            node.1
                .continuation(invoking.principal, &codec, check.input)?
        };
        let pin = match saved {
            Some((snapshot, at)) => {
                node.0
                    .read_on(snapshot, Select::At(at))
                    .map_err(|error| match error {
                        Failure::WrongBranch => Code::StaleCursor,
                        error => read_code(error),
                    })?
            }
            None => {
                let selector = select(check.input.get("source").ok_or(Code::InvalidArgument)?)?;
                node.0.read(selector).map_err(read_code)?
            }
        };
        let selection = Selection::new(&pin);
        selection.check_net(check.net)?;
        let reference = if operation == PROBES {
            let reference = Reference::from_value(
                check.input.get("probe").ok_or(Code::InvalidArgument)?,
                "Vector",
            )?;
            vector_extent(reference.bytes())?;
            // Only the caller's own import at this point is approved. A
            // missing object and another principal's object look the same.
            node.7
                .publisher()
                .resolve_published(invoking.principal, &pin, reference)
                .map_err(hidden)?;
            Some(reference)
        } else {
            None
        };
        Ok(Self {
            principal: invoking.principal.into(),
            client: invoking.client,
            handle: handle.clone(),
            operation,
            net: check.net,
            selection,
            reference,
            continuation: saved.is_some(),
        })
    }

    pub(in crate::local) fn read_live(
        &self,
        node: &Node,
        check: &Check<'_, (), NodeRead>,
    ) -> Result<()> {
        let Identity::Scoped { invoking, handle } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        if self.principal.as_ref() != invoking.principal
            || self.client != invoking.client
            || &self.handle != handle
            || self.operation != check.operation
            || self.net != check.net
        {
            return Err(Code::PermissionDenied);
        }
        if !self.continuation {
            self.selection.reopen(&node.0)?;
        }
        Ok(())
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

fn hidden(code: Code) -> Code {
    match code {
        Code::NotFound | Code::MissingData => Code::PermissionDenied,
        code => code,
    }
}

/// Whole-tensor regions of the exact manifest, in tensor order. Each one
/// resolves against that manifest's geometry before it is offered.
fn regions(manifest: &Manifest) -> Result<Vec<Region>> {
    let mut regions = Vec::new();
    for (ordinal, tensor) in manifest.tensors().iter().enumerate() {
        if !(1..=3).contains(&tensor.shape().len()) {
            continue;
        }
        let mut axes = buffer(tensor.shape().len())?;
        for &dim in tensor.shape() {
            let hi = u32::try_from(dim).map_err(|_| Code::LimitExceeded)?;
            axes.push(nacre_store::Span { lo: 0, hi });
        }
        let region = Region {
            tensor_id: ordinal as u64,
            slot: None,
            axes,
        };
        if region.resolve(manifest).is_ok() {
            regions.try_reserve(1).map_err(|_| Code::LimitExceeded)?;
            regions.push(region);
        }
    }
    Ok(regions)
}

pub(in crate::local) fn execute(call: Start<'_>, operation: &'static str) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let NodeRead::Diagnostics(plan) = intent else {
        return Err(Code::Internal);
    };
    if plan.operation != operation {
        return Err(Code::PermissionDenied);
    }
    if operation == PROBES {
        queue(node, plan, &input)
    } else {
        page(node, plan, &input)
    }
}

fn page(node: &mut Node, plan: &NodeIntent, input: &Value) -> Result<Value> {
    let Node(chain, pager, _, _, _, _, _, jobs, ..) = node;
    let codec = OperationCodec::new(plan.operation)?;
    let point = (plan.selection.snapshot, plan.selection.release.into());
    pager
        .page_admitted(
            &plan.principal,
            &codec,
            input,
            chain,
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
                if plan.operation != REGIONS {
                    // No reviewed loss or behavior rows on a standalone node.
                    output_range(0, offset, count)?;
                    return Ok(Vec::new());
                }
                let manifest = pin.manifest().map_err(read_code)?;
                if manifest.model_hash() != selection.release.point.model {
                    return Err(Code::Unverified);
                }
                let regions = regions(&manifest)?;
                let requested = output_range(regions.len(), offset, count)?;
                let more = requested.len() == count;
                let rows = &regions[requested.start..requested.end - usize::from(more)];
                let mut scope = jobs
                    .publisher_mut()
                    .scoped(&plan.principal, pin, Some(&manifest));
                let mut items = buffer(requested.len())?;
                for region in rows {
                    let bytes = region.encode().map_err(store_code)?;
                    let reference = scope.publish("Region", bytes.len() as u64, &mut &bytes[..])?;
                    items.push(reference.into_value());
                }
                if more {
                    items.push(Value::Null);
                }
                Ok(items)
            },
        )
        .map(|page| page.into_value())
}

/// Pending probe jobs for the worker, with the approved model store.
pub(in crate::local) struct Probes {
    model: PathBuf,
    pending: VecDeque<(Hash, NodeIntent)>,
    ready: Arc<tokio::sync::Notify>,
}

impl Probes {
    pub(in crate::local) fn new(model: PathBuf) -> Self {
        Self {
            model,
            pending: VecDeque::new(),
            ready: Arc::default(),
        }
    }

    pub(in crate::local) fn start_worker(
        admission: &Arc<Admission<Node>>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let (ready, mut stop) =
            admission.update(|_, node| (Arc::clone(&node.9.ready), node.6.subscribe()))?;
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

    /// Run the oldest queued probe, if any. Only the copy of the approved
    /// Vector and the final publication hold the admission lock.
    pub(in crate::local) fn run_next(admission: &Admission<Node>) -> Option<Result<()>> {
        let (id, plan) = admission
            .update(|_, node| {
                let next = node.9.pending.pop_front();
                if !node.9.pending.is_empty() {
                    node.9.ready.notify_one();
                }
                next
            })
            .ok()??;
        let result = admission
            .update(|auth, node| take(auth, node, id, &plan))
            .and_then(|taken| taken)
            .and_then(|(raw, model)| score(&raw, &plan, &model))
            .and_then(|items| {
                admission.update(|auth, node| {
                    plan.live(auth)?;
                    plan.selection.reopen(&node.0)?;
                    node.7
                        .finish_collection(&plan.principal, id, &node.0, &items)
                        .map(|_| ())
                })?
            });
        if let Err(code) = result {
            let _ = admission.update(|_, node| match code {
                Code::Cancelled => Ok(()),
                code => node.7.fail(&plan.principal, id, code),
            });
        }
        Some(result)
    }
}

fn queue(node: &mut Node, plan: &NodeIntent, input: &Value) -> Result<Value> {
    let pin = plan.selection.reopen(&node.0)?;
    node.9
        .pending
        .try_reserve(1)
        .map_err(|_| Code::LimitExceeded)?;
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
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
    node.7.queue(
        (binding, PROBES),
        &plan.principal,
        &pin,
        caps,
        1,
        Some(collection),
    )?;
    node.9.pending.push_back((id, plan.clone()));
    node.9.ready.notify_one();
    Ok(Value::Object(
        [(
            "job_id".into(),
            Value::String(blake3::Hash::from_bytes(id).to_hex().to_string()),
        )]
        .into(),
    ))
}

/// Begin the job and copy the exact approved Vector bytes.
fn take(auth: &Auth, node: &mut Node, id: Hash, plan: &NodeIntent) -> Result<(Vec<u8>, PathBuf)> {
    plan.live(auth)?;
    let pin = plan.selection.reopen(&node.0)?;
    let reference = plan.reference.ok_or(Code::Internal)?;
    node.7.begin(&plan.principal, id)?;
    let mut raw = buffer(vector_extent(reference.bytes())?)?;
    node.7
        .publisher_mut()
        .scoped(&plan.principal, &pin, None)
        .resolve("Vector", reference)
        .map_err(hidden)?
        .copy_to(&mut raw)?;
    Ok((raw, node.9.model.clone()))
}

/// Check the Vector against the exact checked model and its geometry,
/// then replay it on the CPU scorer.
fn score(raw: &[u8], plan: &NodeIntent, model: &std::path::Path) -> Result<Vec<Value>> {
    let reference = plan.reference.ok_or(Code::Internal)?;
    let vector = decode_vector(raw, reference)?;
    let release = plan.selection.release;
    if vector.manifest != release.point.model {
        return Err(Code::StaleReference);
    }
    let store = nacre_store::Store::open(model).map_err(store_code)?;
    let version = store.pin(&release, |_| Ok(())).map_err(store_code)?;
    let manifest = version.manifest();
    if manifest.model_hash() != release.point.model {
        return Err(Code::Unverified);
    }
    vector
        .validate_for_config(manifest.config())
        .map_err(score_code)?;
    if vector.answer == Answer::Failure(nacre_scorer::Failure::InvalidWeight) {
        return Err(Code::Unverified);
    }
    let scorer = Scorer::from_pinned(&version).map_err(score_code)?;
    vector.verify(&scorer).map_err(score_code)?;
    let at = At::from(release);
    let mut items = buffer(vector.probes.len())?;
    for (index, probe) in vector.probes.iter().enumerate() {
        // Ordinals keep the Vector's order. No positions, tokens or
        // request text leave the job.
        items.push(metric(
            at,
            format!("probe.{index}"),
            probe_value(probe)?,
            "raw",
        ));
    }
    Ok(items)
}
