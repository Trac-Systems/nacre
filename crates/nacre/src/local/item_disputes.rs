use std::{collections::VecDeque, sync::Arc, time::Duration};

use nacre_codec::Hash;
use nacre_crypto::Net;
use nacre_order::node::{At, BranchSnapshot, Failure, Select};

use super::{
    admit::{Admission, Check, Hosting, Identity, JobBinding, LocalJobPermit},
    auth::Auth,
    branch::read_code,
    codec::{Value, encode_document},
    daemon::{Node, object},
    head::Intent,
    jobs::Caps,
    journal::Journal,
    manifest::schema::Code,
    network::hex,
    objects::{ITEM_DISPUTE, Reference},
    registry::Start,
};

pub(super) const VERIFY: &str = "verify/dispute";
pub(super) const RELAY: &str = "chain/relay-dispute";

#[derive(PartialEq, Eq)]
pub(super) struct Request {
    principal: String,
    net: Net,
    reference: Reference,
    relay: bool,
}

impl Request {
    pub(super) fn admit(check: &Check<'_, (), Intent>) -> Result<Intent, Code> {
        let Identity::Scoped { invoking, .. } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        Ok(Intent::ItemDispute(Self {
            principal: invoking.principal.to_owned(),
            net: check.net,
            reference: Reference::from_value(
                check.input.get("proof").ok_or(Code::InvalidArgument)?,
                ITEM_DISPUTE,
            )?,
            relay: check.operation == RELAY,
        }))
    }
}

struct Pending {
    id: Hash,
    principal: String,
    at: At,
    branch: BranchSnapshot,
    permit: Option<LocalJobPermit>,
    proof: Vec<u8>,
}

/// Admitted jobs in order, and the relays taken for adjudication whose
/// batch has not yet reached its one reselection.
#[derive(Default)]
pub(super) struct Queue {
    jobs: VecDeque<Pending>,
    judging: usize,
}

impl Queue {
    /// Whether an admitted relay still waits for adjudication, or for the
    /// reselection after its batch. Every path that can move the checkpoint
    /// waits for it, so every admitted proof is processed first (spec 06
    /// Finality and recovery; spec 11 §6.3).
    pub(super) fn holds_checkpoint(&self) -> bool {
        self.judging != 0 || self.jobs.iter().any(|job| job.permit.is_some())
    }

    fn take(&mut self) -> Option<Pending> {
        let job = self.jobs.pop_front()?;
        if job.permit.is_some() {
            self.judging += 1;
        }
        Some(job)
    }

    /// The first queued relay. A verify job ahead of it keeps its place.
    fn take_relay(&mut self) -> Option<Pending> {
        let index = self.jobs.iter().position(|job| job.permit.is_some())?;
        self.judging += 1;
        self.jobs.remove(index)
    }

    fn judged(&mut self, relays: usize) {
        self.judging = self.judging.saturating_sub(relays);
    }

    /// Hold the checkpoint as a relay taken for adjudication does, or
    /// release that hold.
    #[cfg(all(test, unix))]
    pub(super) fn test_hold(&mut self, hold: bool) {
        self.judging = usize::from(hold);
    }
}

pub(super) fn start(call: Start<'_>) -> Result<Value, Code> {
    let (node, Intent::ItemDispute(request), control) = call.into_control::<Node>()? else {
        return Err(Code::Internal);
    };
    if node.21.jobs.len() >= 64 {
        return Err(Code::Busy);
    }
    let head = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    let at = head.at();
    if (at.network, at.fork) != (request.net.network_id(), request.net.fork_id()) {
        return Err(Code::WrongBranch);
    }
    let proof =
        node.7
            .publisher()
            .read_item_dispute(&request.principal, &head, request.reference)?;
    let branch = head.snapshot();
    let permit = control.local_job;
    let (binding, requests) = match &permit {
        Some(permit) if request.relay => (permit.binding(), permit.requests()),
        None if !request.relay => {
            let mut id = [0; 32];
            getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
            (
                JobBinding {
                    id,
                    net: request.net,
                    grant: None,
                    hosting: Hosting::Standalone,
                },
                0,
            )
        }
        _ => return Err(Code::Internal),
    };
    let id = binding.id;
    let caps = Caps {
        requests,
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };
    node.7.queue(
        (binding, if request.relay { RELAY } else { VERIFY }),
        &request.principal,
        &head,
        caps,
        0,
        None,
    )?;
    node.21.jobs.push_back(Pending {
        id,
        principal: request.principal.clone(),
        at,
        branch,
        permit,
        proof,
    });
    Ok(object([("job_id", Value::String(hex(&id)))]))
}

pub(super) fn worker(admission: Arc<Admission<Node>>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match admission.update(|_, node| {
                node.6.check_open()?;
                Ok::<_, Code>(node.21.take())
            }) {
                Ok(Ok(Some(job))) => {
                    let admission = Arc::clone(&admission);
                    if tokio::task::spawn_blocking(move || run_job(&admission, job))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(Ok(None)) => tokio::time::sleep(Duration::from_millis(50)).await,
                _ => break,
            }
        }
    })
}

/// The worker's release once a batch has no relay left, for a batch whose
/// proofs a fixture already applied.
#[cfg(all(test, unix))]
pub(super) fn test_release(admission: &Admission<Node>) {
    admission
        .update_publishing(|auth, journal, node| release(node, auth, journal, &mut []))
        .unwrap();
}

/// Run the next admitted job as the worker does. Returns whether one ran.
#[cfg(all(test, unix))]
pub(super) fn run_next(admission: &Admission<Node>) -> bool {
    let Ok(Some(job)) = admission.update(|_, node| node.21.take()) else {
        return false;
    };
    run_job(admission, job);
    true
}

fn run_job(admission: &Admission<Node>, job: Pending) {
    if job.permit.is_some() {
        relays(admission, job);
    } else {
        let result = admission.update(|_, node| check(node, &job)).flatten();
        fail(admission, &job, result);
    }
}

fn fail(admission: &Admission<Node>, job: &Pending, result: Result<(), Code>) {
    if let Err(error) = result {
        // A failure after the job entered Prepared fails it and reclaims
        // that result, like any other unprepared failure (spec 13 §1.1). A
        // dispute job has no host publication point (spec 02 Local publication).
        let _ = admission.update(|_, node| {
            node.7
                .fail_publication(&job.principal, job.id, error, Ok(None))
        });
    }
}

/// Adjudicate the taken relay and then every relay still queued, each under
/// its own admitted scope recheck, before one reselection releases the hold.
/// Only then is the transport asked for each in turn (spec 11 §6.3).
fn relays(admission: &Admission<Node>, first: Pending) {
    let mut batch = Vec::new();
    let mut next = Some(first);
    while let Some(job) = next {
        // Recheck the admitted scope immediately before releasing evidence.
        // A relay whose scope ended is not adjudicated, and fails below.
        let adjudicated = match &job.permit {
            Some(permit) => admission.execute_local_job(permit, |node| check(node, &job)),
            None => Err(Code::Internal),
        };
        batch.push((job, adjudicated));
        next = admission
            .update_publishing(|auth, journal, node| {
                let next = node.21.take_relay();
                if next.is_none() {
                    release(node, auth, journal, &mut batch);
                }
                next
            })
            .ok()
            .flatten();
    }
    for (job, adjudicated) in batch {
        let result = adjudicated.and_then(|()| acknowledge(admission, &job));
        fail(admission, &job, result);
    }
}

/// With no relay left to adjudicate, replace a tip the batch excluded once,
/// then move each job to the checked head it leaves (spec 11 §6.3) and release
/// the hold. A failed replacement fails every job of the batch. A replacement
/// in another domain registers that domain's grants first (spec 08 §11.1).
fn release(
    node: &mut Node,
    auth: &mut Auth,
    journal: &mut Journal,
    batch: &mut [(Pending, Result<(), Code>)],
) {
    let reselected = node.6.check_open().and_then(|()| {
        node.0
            .reselect_excluded()
            .map(drop)
            .map_err(|error| read_code(&error))
    });
    let _ = node.refresh_domain(auth, journal);
    for (job, result) in batch.iter_mut() {
        let rebound = node.7.rebind_relay(&job.principal, job.id, &node.0);
        *result = result.and(reselected).and(rebound);
    }
    node.21.judged(batch.len());
}

/// Ask the transport to acknowledge one adjudicated relay. It holds
/// nothing, and a missing sidecar fails only this job (spec 11 §6.3).
fn acknowledge(admission: &Admission<Node>, job: &Pending) -> Result<(), Code> {
    let permit = job.permit.as_ref().ok_or(Code::Internal)?;
    let network = admission.execute_local_job(permit, |node| {
        node.7.check_running(&job.principal, job.id)?;
        Ok(node.16.clone())
    })?;
    let id = network.relay_dispute(&job.proof)?;
    let raw = encode_document(&object([("id", Value::String(hex(&id)))]), "Id")?;
    admission.update(|_, node| node.7.finish_id(&job.principal, job.id, &node.0, &raw))??;
    Ok(())
}

fn check(node: &mut Node, job: &Pending) -> Result<(), Code> {
    node.6.check_open()?;
    node.7.begin(&job.principal, job.id)?;
    // The local work meter has its own identity, separate from transport
    // peers and from any wallet used by the same principal.
    let principal =
        blake3::derive_key("nacre/local/item-dispute-work/v1", job.principal.as_bytes());
    if job.permit.is_some() {
        // An earlier relay of this batch can have excluded the selected tip.
        // Until the batch's one replacement, readiness is read from the
        // published state; stop, conflict and scope still refuse (spec 11 §6.3).
        node.check_relay_writable()?;
        // The transport is asked only after adjudication, so a relay
        // without a sidecar is processed before the hold ends (spec 11 §6.3).
        let upheld = node
            .0
            .submit_item_dispute(principal, &job.proof)
            .map_err(dispute_error)?;
        if !upheld {
            return Err(Code::InvalidArgument);
        }
    } else {
        let pin = node
            .0
            .read_on(job.branch, Select::At(job.at))
            .map_err(|error| read_code(&error))?;
        let release = pin.release();
        let valid = node
            .0
            .verify_item_dispute(principal, &job.proof)
            .map_err(dispute_error)?;
        let detail = if valid {
            "item-mismatch"
        } else {
            "item-correct"
        };
        let raw = super::source::verdict_document(release, valid, detail)?;
        node.7
            .finish_verdict(&job.principal, job.id, &node.0, &raw)?;
    }
    Ok(())
}

fn dispute_error(error: Failure) -> Code {
    match error {
        Failure::Invalid(_) | Failure::Encoding(_) => Code::InvalidArgument,
        _ => read_code(&error),
    }
}
