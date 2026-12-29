//! Upgrade proposals on the checked branch of the foreground node.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

use nacre_codec::{Encode, Hash, HashContext, h};
use nacre_crypto::Net;
use nacre_order::{
    Rejection,
    node::{BranchSnapshot, Coordinator, ReadPin, Select, SignalWindowOutcome, UpgradeStatus},
};
use nacre_rules::ProposalStatus;

use crate::{failure::Failure, status::Objects};

use super::{
    admit::{Check, Identity},
    branch::{hash, read_code},
    codec::{OperationCodec, Value},
    daemon::{Node, object},
    head::{Intent, ReadIntent},
    jobs::Jobs,
    manifest::schema::Code,
    objects::Reference,
    private,
    registry::Start,
    roots::Root,
};

type Result<T> = std::result::Result<T, Code>;

pub(super) const PROPOSALS: &str = "upgrade/proposals";
pub(super) const SHOW: &str = "upgrade/show";
pub(super) const SIGNAL_WINDOW: &str = "upgrade/signal-window";

fn reopen<'a>(node: &'a Coordinator<Objects>, intent: &ReadIntent) -> Result<ReadPin<'a>> {
    node.read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))
}

/// Retain the exact stored Proposal for the caller at the read point.
fn retain(
    jobs: &mut Jobs,
    principal: &str,
    pin: &ReadPin<'_>,
    proposal: &nacre_rules::Proposal,
) -> Result<Value> {
    let bytes = proposal.encode_to_vec();
    let reference = Reference::declared("Proposal", bytes.len() as u64, proposal.hash())?;
    jobs.publisher_mut()
        .retain_published(principal, pin, reference, &mut bytes.as_slice())
        .map(Reference::into_value)
}

/// Live proposals at the selected point in increasing bit order.
pub(super) fn proposals(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let page = node.1.page_admitted(
        &intent.principal,
        &OperationCodec::new(PROPOSALS)?,
        &input,
        &node.0,
        (intent.branch, intent.at),
        |pin, offset, count| {
            let start = usize::try_from(offset).map_err(|_| Code::StaleCursor)?;
            let live = pin.upgrade_proposals().map_err(|e| read_code(&e))?;
            Ok(live
                .into_iter()
                .skip(start)
                .take(count)
                .map(|row| row.entry.proposal.hash())
                .collect::<Vec<Hash>>())
        },
    )?;
    let mut items = Vec::with_capacity(page.items.len());
    let pin = reopen(&node.0, intent)?;
    for id in page.items {
        let (entry, _) = pin
            .upgrade_proposal(id)
            .map_err(|e| read_code(&e))?
            .ok_or(Code::StaleReference)?;
        items.push(retain(
            &mut node.7,
            &intent.principal,
            &pin,
            &entry.proposal,
        )?);
    }
    Ok(super::page::Page {
        items,
        next_cursor: page.next_cursor,
    }
    .into_value())
}

/// One proposal still retained on the checked head, live or retiring.
pub(super) fn show(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let id = hash(&input, "id")?;
    let pin = reopen(&node.0, intent)?;
    let (entry, _) = pin
        .upgrade_proposal(id)
        .map_err(|e| read_code(&e))?
        .ok_or(Code::NotFound)?;
    retain(&mut node.7, &intent.principal, &pin, &entry.proposal)
}

/// Read gain and actual outcomes at the selected branch point.
pub(super) fn signal_window(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let pin = reopen(&node.0, intent.read()?)?;
    let id = hash(&input, "id")?;
    let window = pin.upgrade_signal_window(id).ok_or(Code::NotFound)?;
    let live = window.live.map_or(Value::Null, |row| {
        object([
            (
                "status",
                label(match row.status {
                    ProposalStatus::Defined => "defined",
                    ProposalStatus::Started => "started",
                    ProposalStatus::LockedIn => "locked-in",
                }),
            ),
            ("window_start", decimal(row.window_start)),
            ("yes", decimal(row.yes)),
            ("total", decimal(row.total)),
            ("refunded", Value::Bool(row.refunded)),
            ("lock", row.lock.map_or(Value::Null, decimal)),
            ("activation", row.activation.map_or(Value::Null, decimal)),
        ])
    });
    let last_closed = window.last_closed.map_or(Value::Null, |closed| {
        object([
            ("start", decimal(closed.start)),
            ("end", decimal(closed.end)),
            ("yes", decimal(closed.yes)),
            ("total", decimal(closed.total)),
            (
                "outcome",
                label(match closed.outcome {
                    SignalWindowOutcome::Continued => "continued",
                    SignalWindowOutcome::LockedIn => "locked-in",
                    SignalWindowOutcome::TimedOut => "timed-out",
                    SignalWindowOutcome::Superseded => "superseded",
                }),
            ),
            (
                "principal",
                match closed.refund {
                    Some(true) => label("refund"),
                    Some(false) => label("burn"),
                    None => Value::Null,
                },
            ),
        ])
    });
    let receipt = if let Some(receipt) = window.receipt {
        let outcome = match receipt.outcome {
            0 => "active",
            1 if window
                .last_closed
                .is_some_and(|window| window.outcome == SignalWindowOutcome::TimedOut) =>
            {
                "timed-out"
            }
            1 => "failed",
            2 => "superseded",
            3 => "rejected",
            _ => return Err(Code::Internal),
        };
        object([
            ("height", decimal(receipt.height)),
            ("outcome", label(outcome)),
            ("refunded", Value::Bool(receipt.refunded)),
        ])
    } else {
        Value::Null
    };
    Ok(object([
        ("at", super::branch::at_value(pin.at())),
        ("id", label(hex(id))),
        ("bit", Value::Integer(window.bit.into())),
        ("live", live),
        ("last_closed", last_closed),
        ("receipt", receipt),
    ]))
}

fn label(text: impl Into<String>) -> Value {
    Value::String(text.into())
}

fn decimal(value: impl ToString) -> Value {
    Value::String(value.to_string())
}

pub(super) const MY_SIGNALS: &str = "upgrade/my-signals";
pub(super) const SET_SIGNALS: &str = "upgrade/set-signals";
const DIRECTORY: &str = "governance";
const SIGNALS_FILE: &str = "signals.json";
const SIGNALS_BYTES: u64 = 1 << 20;
const SIGNAL_ROWS: usize = 4096;

/// A principal's preference for one account, bound to the exact proposal
/// IDs that held each set bit at the checked point where it was chosen.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
struct Preference {
    principal: String,
    account: String,
    signals: u32,
    at: Point,
    ids: Vec<(u8, String)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
struct Point {
    network: u32,
    fork: u32,
    height: u64,
    block_id: Hash,
}

#[derive(Default, serde::Deserialize, serde::Serialize)]
struct SignalFile {
    version: u8,
    rows: Vec<Preference>,
}

/// Local upgrade state owned by the foreground node: signal preferences
/// and the human split decisions under `governance/` in the data root.
pub(super) struct Governance {
    data: Root,
}

impl Governance {
    pub(super) fn open(data: &Root) -> Result<Self> {
        match data.open_dir(DIRECTORY) {
            Ok(dir) => private::check_private_dir(&dir).map_err(storage)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(storage(error)),
        }
        let governance = Self { data: data.clone() };
        governance.signal_file()?;
        Ok(governance)
    }

    pub(super) fn dir(&self, create: bool) -> Result<Option<Root>> {
        let opened = if create {
            self.data.create_dir(DIRECTORY)
        } else {
            self.data.open_dir(DIRECTORY)
        };
        match opened {
            Ok(dir) => {
                private::check_private_dir(&dir).map_err(storage)?;
                Ok(Some(dir))
            }
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(storage(error)),
        }
    }

    fn signal_file(&self) -> Result<SignalFile> {
        let Some(dir) = self.dir(false)? else {
            return Ok(SignalFile::default());
        };
        let raw = match private::read(&dir, SIGNALS_FILE, SIGNALS_BYTES) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(SignalFile::default());
            }
            Err(error) => return Err(storage(error)),
        };
        let file: SignalFile = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
        if file.version != 1 || file.rows.len() > SIGNAL_ROWS {
            return Err(Code::Unverified);
        }
        Ok(file)
    }

    fn preference(&self, principal: &str, account: Hash) -> Result<Option<Preference>> {
        let account = hex(account);
        Ok(self
            .signal_file()?
            .rows
            .into_iter()
            .find(|row| row.principal == principal && row.account == account))
    }

    fn record(&self, row: Preference) -> Result<()> {
        let mut file = self.signal_file()?;
        file.version = 1;
        file.rows
            .retain(|old| (old.principal.as_str(), &old.account) != (&row.principal, &row.account));
        if row.signals != 0 {
            file.rows.push(row);
        }
        if file.rows.len() > SIGNAL_ROWS {
            return Err(Code::LimitExceeded);
        }
        let raw = serde_json::to_vec(&file).map_err(|_| Code::Internal)?;
        let dir = self.dir(true)?.ok_or(Code::Internal)?;
        private::replace(&dir, SIGNALS_FILE, &raw).map_err(storage)
    }

    /// The preferred bits still naming the same live, votable proposals at
    /// `pin`. A bit reused by a different proposal ID is never carried over.
    pub(super) fn effective(
        &self,
        principal: &str,
        account: Hash,
        pin: &ReadPin<'_>,
    ) -> Result<u32> {
        let Some(row) = self.preference(principal, account)? else {
            return Ok(0);
        };
        Ok(effective_mask(&row, &votable(pin)?))
    }
}

/// Keep a preferred bit only while the same proposal ID still holds it.
fn effective_mask(row: &Preference, live: &BTreeMap<u8, Hash>) -> u32 {
    row.ids
        .iter()
        .filter(|(bit, id)| {
            *bit < 32
                && row.signals & (1 << bit) != 0
                && live.get(bit).is_some_and(|live| hex(*live) == *id)
        })
        .fold(0, |mask, (bit, _)| mask | 1 << bit)
}

/// Bind each set bit to the proposal chosen at the point, refusing a bit
/// with no votable proposal there or one now held by a different ID.
fn chosen_ids(
    signals: u32,
    chosen: &BTreeMap<u8, Hash>,
    current: &BTreeMap<u8, Hash>,
) -> Result<Vec<(u8, String)>> {
    let mut ids = Vec::new();
    for bit in (0..32u8).filter(|bit| signals & (1 << bit) != 0) {
        let id = *chosen.get(&bit).ok_or(Code::InvalidArgument)?;
        if current.get(&bit) != Some(&id) {
            return Err(Code::StaleReference);
        }
        ids.push((bit, hex(id)));
    }
    Ok(ids)
}

/// Defined and Started proposals by bit. A locked proposal no longer votes.
fn votable(pin: &ReadPin<'_>) -> Result<BTreeMap<u8, Hash>> {
    Ok(pin
        .upgrade_proposals()
        .map_err(|e| read_code(&e))?
        .into_iter()
        .filter(|row| row.state.status != ProposalStatus::LockedIn)
        .map(|row| (row.state.bit, row.state.id))
        .collect())
}

/// Admitted local intent for a preference change on the pinned head.
#[derive(PartialEq, Eq)]
pub(super) struct SignalIntent {
    principal: String,
    branch: BranchSnapshot,
}

pub(super) fn admit_local(node: &Node, check: &Check<'_, (), Intent>) -> Result<Option<Intent>> {
    if check.operation != SET_SIGNALS {
        return Ok(None);
    }
    let Identity::Scoped { invoking, .. } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    let pin = node.0.read(Select::Head).map_err(|e| read_code(&e))?;
    Ok(Some(Intent::Signals(SignalIntent {
        principal: invoking.principal.to_owned(),
        branch: pin.snapshot(),
    })))
}

/// Change the local preference at a checked point. Each set bit must name a
/// live, votable proposal there, and the same proposal ID must still hold
/// that bit on the head. Zero clears the preference. No vote is cast here.
pub(super) fn set_signals(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let Intent::Signals(local) = intent else {
        return Err(Code::Internal);
    };
    let account = hash(&input, "account")?;
    let signals = match input.get("signals") {
        Some(Value::Integer(signals)) => {
            u32::try_from(*signals).map_err(|_| Code::InvalidArgument)?
        }
        _ => return Err(Code::InvalidArgument),
    };
    let at = super::branch::at(input.get("at").ok_or(Code::InvalidArgument)?)?;
    node.check_writable()?;
    let point = node
        .0
        .read_on(local.branch, Select::At(at))
        .map_err(|e| read_code(&e))?;
    let chosen = votable(&point)?;
    let head = node
        .0
        .read_on(local.branch, Select::At(local.branch.head))
        .map_err(|e| read_code(&e))?;
    let ids = chosen_ids(signals, &chosen, &votable(&head)?)?;
    node.18.record(Preference {
        principal: local.principal.clone(),
        account: hex(account),
        signals,
        at: Point {
            network: at.network,
            fork: at.fork,
            height: at.height,
            block_id: at.block_id,
        },
        ids,
    })?;
    Ok(super::daemon::object([("accepted", Value::Bool(true))]))
}

fn hex(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

fn storage(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::NotFound => Code::MissingData,
        io::ErrorKind::FileTooLarge => Code::TooLarge,
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        _ => Code::Unavailable,
    }
}

/// The caller's effective preference for an account at the checked head.
pub(super) fn my_signals(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let account = hash(&input, "account")?;
    let pin = reopen(&node.0, intent)?;
    let mask = node.18.effective(&intent.principal, account, &pin)?;
    Ok(Value::Integer(mask.into()))
}

/// Status warning for a locked successor. At lock, missing support for any
/// selected parameter is reported at once. With the tip at the activation
/// parent and support still missing, the node stops before the block and
/// serves its last checked state read-only. A configured rejection names
/// the selected domain instead.
pub(super) fn alert(status: Option<&UpgradeStatus>) -> Option<String> {
    let status = status?;
    let id = hex(status.proposal);
    let short = &id[..8];
    let activation = status.activation;
    if status.rejecting_split {
        return Some(format!(
            "Upgrade {short} is rejected locally at {activation}. This node follows the split domain from that height."
        ));
    }
    if status.supported {
        return Some(format!(
            "Upgrade {short} is locked in. Activation at {activation}."
        ));
    }
    let missing = status
        .unsupported_parameters
        .iter()
        .take(8)
        .map(|(file, name)| format!("{file}:{name}"))
        .collect::<Vec<_>>()
        .join(", ");
    let more = status.unsupported_parameters.len().saturating_sub(8);
    let more = if more > 0 {
        format!(" +{more} more")
    } else {
        String::new()
    };
    let missing = if missing.is_empty() {
        "the successor definition"
    } else {
        &missing
    };
    if status.missing_rules {
        Some(format!(
            "Stopped before activation {activation}: missing rules for upgrade {short} ({missing}{more}). \
            Serving the last checked state read-only until this software supports them, \
            or record a rejection with nacre upgrade reject {id}."
        ))
    } else {
        Some(format!(
            "Upgrade {short} is locked in for activation at {activation}, but this software lacks \
            support for {missing}{more}. Upgrade before {activation} or decide on rejection."
        ))
    }
}

impl Node {
    /// Missing rules at the activation parent leave only reads and stop.
    pub(super) fn check_writable(&self) -> Result<()> {
        writable(
            self.0
                .upgrade_status()
                .map_err(|error| read_code(&error))?
                .as_ref(),
        )
    }

    /// [`Self::check_writable`] for a relay of a dispute batch. An earlier
    /// relay can exclude the selected tip, and its replacement waits for the
    /// whole batch, so readiness is read from the published state
    /// (spec 11 §6.3).
    pub(super) fn check_relay_writable(&self) -> Result<()> {
        writable(
            self.0
                .published_upgrade_status()
                .map_err(|error| read_code(&error))?
                .as_ref(),
        )
    }
}

pub(super) fn writable(status: Option<&UpgradeStatus>) -> Result<()> {
    match status {
        Some(status) if status.missing_rules => Err(Code::Unsupported),
        _ => Ok(()),
    }
}

/// The split digest under spec 10 §5 for a rejection at `activation`:
/// the least counter from zero whose wire fork is nonzero and unused.
pub(crate) fn split_digest(
    network: u32,
    old_fork: u32,
    activation: u64,
    proposal: Hash,
    used: &BTreeSet<u32>,
) -> Option<Hash> {
    let mut prefix = 1u16.encode_to_vec();
    network.encode(&mut prefix);
    old_fork.encode(&mut prefix);
    activation.encode(&mut prefix);
    proposal.encode(&mut prefix);
    (0..=u32::MAX).find_map(|counter| {
        let mut wire = prefix.clone();
        counter.encode(&mut wire);
        let digest = h(HashContext::ForkId, &wire);
        let fork = wire_fork(digest);
        (fork != 0 && !used.contains(&fork)).then_some(digest)
    })
}

pub(crate) fn wire_fork(digest: Hash) -> u32 {
    u32::from_le_bytes(digest[..4].try_into().expect("digest prefix"))
}

/// A rejection is confirmed only by the complete lowercase split digest.
/// A prefix, the wire fork or another digest is refused.
pub(crate) fn check_typed_digest(typed: &str, digest: Hash) -> Result<()> {
    if typed.trim_end_matches(['\r', '\n']) == hex(digest) {
        Ok(())
    } else {
        Err(Code::Cancelled)
    }
}

/// An off-chain total signed in another domain never authorizes the
/// selected one. After a split each open total needs a fresh signature.
pub(crate) fn check_total_domain(selected: Net, signed: Net) -> Result<()> {
    if selected == signed {
        Ok(())
    } else {
        Err(Code::StaleReference)
    }
}

const SPLITS_FILE: &str = "splits.json";
const SPLITS_BYTES: u64 = 1 << 20;
pub(super) const QUEUED_PREFIX: &str = "queued-";

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
struct SplitRecord {
    activation: u64,
    parent: Hash,
    proposal: Hash,
    artifact: Option<Hash>,
    digest: Hash,
}

#[derive(Default, serde::Deserialize, serde::Serialize)]
struct SplitFile {
    version: u8,
    splits: Vec<SplitRecord>,
}

impl From<&Rejection> for SplitRecord {
    fn from(split: &Rejection) -> Self {
        Self {
            activation: split.activation,
            parent: split.parent,
            proposal: split.proposal,
            artifact: split.artifact,
            digest: split.digest,
        }
    }
}

impl From<SplitRecord> for Rejection {
    fn from(split: SplitRecord) -> Self {
        Self {
            activation: split.activation,
            parent: split.parent,
            proposal: split.proposal,
            artifact: split.artifact,
            digest: split.digest,
        }
    }
}

impl Governance {
    /// Human rejections pinned in this data root, in activation order.
    pub(super) fn decisions(&self) -> Result<Vec<Rejection>> {
        let Some(dir) = self.dir(false)? else {
            return Ok(Vec::new());
        };
        let raw = match private::read(&dir, SPLITS_FILE, SPLITS_BYTES) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(storage(error)),
        };
        let file: SplitFile = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
        if file.version != 1
            || file
                .splits
                .windows(2)
                .any(|pair| pair[0].activation >= pair[1].activation)
        {
            return Err(Code::Unverified);
        }
        Ok(file.splits.into_iter().map(Rejection::from).collect())
    }

    /// Pin one confirmed rejection, the last of `selection`, with the archive's
    /// earlier splits before it, and discard the queued old-domain submissions
    /// in this data root. A fresh replay derives every digest from fork zero,
    /// so the file holds the complete selection (spec 10 §5, Local rejection).
    /// A saved file must be a prefix of it. The same selection again finishes
    /// an interrupted cleanup.
    pub(super) fn record_rejection(&self, selection: &[Rejection]) -> Result<usize> {
        let recorded = self.decisions()?;
        if selection.is_empty()
            || !selection.starts_with(&recorded)
            || selection
                .windows(2)
                .any(|pair| pair[0].activation >= pair[1].activation)
        {
            return Err(Code::StaleReference);
        }
        let splits = selection.iter().map(SplitRecord::from).collect();
        let raw =
            serde_json::to_vec(&SplitFile { version: 1, splits }).map_err(|_| Code::Internal)?;
        let dir = self.dir(true)?.ok_or(Code::Internal)?;
        private::replace_durable(&dir, SPLITS_FILE, &raw).map_err(storage)?;
        Ok(self.discard_queued()? + super::human_tx::discard_pending(&self.data)?)
    }

    /// Remove queued submissions signed for the domain being left.
    fn discard_queued(&self) -> Result<usize> {
        let Some(dir) = self.dir(false)? else {
            return Ok(0);
        };
        let mut names = Vec::new();
        dir.visit_regular_files(SIGNAL_ROWS, |name| {
            if name.starts_with(QUEUED_PREFIX) {
                names.push(name.to_owned());
            }
            Ok(())
        })
        .map_err(storage)?;
        for name in &names {
            private::remove(&dir, name).map_err(storage)?;
        }
        Ok(names.len())
    }
}

/// The split selection to open. A new archive adopts the pinned decisions.
/// An existing archive must already carry exactly those decisions, since a
/// selection covers the whole history from genesis. Old-domain records in
/// a differing data directory are never resumed.
pub(super) fn startup_splits(
    archived: Vec<Rejection>,
    decided: Vec<Rejection>,
    established: bool,
) -> std::result::Result<Vec<Rejection>, Failure> {
    if !established && archived.is_empty() {
        return Ok(decided);
    }
    if decided.is_empty() || decided == archived {
        return Ok(archived);
    }
    Err(Failure::StatusRead {
        code: Code::WrongBranch,
        message: "A recorded split decision differs from this archive's selected history.",
        hint: "Approve a fresh data directory with the same genesis inputs and the recorded governance/splits.json, then replay from genesis with nacre node start --data PATH.".into(),
    })
}

const STAGE_DIR: &str = "stage";
const STAGE_INPUT_BYTES: u64 = 64 << 20;
const STAGE_INPUTS: usize = 4096;
const QUEUED_BYTES: u64 = 1 << 20;

impl Governance {
    fn stage_dir(&self) -> Result<Option<Root>> {
        let Some(dir) = self.dir(false)? else {
            return Ok(None);
        };
        match dir.open_dir(STAGE_DIR) {
            Ok(stage) => {
                private::check_private_dir(&stage).map_err(storage)?;
                Ok(Some(stage))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(storage(error)),
        }
    }

    /// Move provisioned proposal inputs `governance/stage/<kind>-<id>.nbe`
    /// into the coordinator's checked staging store. Each object must match
    /// its typed digest. The store keeps verified bytes across restarts. A
    /// rejected input stays in place and its proposal reports missing data.
    pub(super) fn stage_inputs(&self, node: &Coordinator<Objects>) -> Result<(usize, usize)> {
        let Some(stage) = self.stage_dir()? else {
            return Ok((0, 0));
        };
        let mut names = Vec::new();
        stage
            .visit_regular_files(STAGE_INPUTS, |name| {
                names.push(name.to_owned());
                Ok(())
            })
            .map_err(storage)?;
        let (mut staged, mut refused) = (0, 0);
        for name in names {
            let Some((kind, id)) = stage_name(&name) else {
                refused += 1;
                continue;
            };
            let raw = private::read(&stage, &name, STAGE_INPUT_BYTES).map_err(storage)?;
            match node.stage_upgrade_object(kind, id, &raw) {
                Ok(()) => {
                    private::remove(&stage, &name).map_err(storage)?;
                    staged += 1;
                }
                Err(nacre_order::node::Failure::Pending) => refused += 1,
                Err(error) => return Err(read_code(&error)),
            }
        }
        Ok((staged, refused))
    }

    /// Queue one reviewed, signed tag 50 submission for the local producer.
    pub(super) fn queue(&self, id: Hash, wire: &[u8]) -> Result<()> {
        let dir = self.dir(true)?.ok_or(Code::Internal)?;
        private::replace(&dir, &format!("{QUEUED_PREFIX}{}.nbe", hex(id)), wire).map_err(storage)
    }

    /// Queued submissions in name order, with their transaction IDs.
    pub(super) fn queued(&self) -> Result<Vec<(Hash, Vec<u8>)>> {
        let Some(dir) = self.dir(false)? else {
            return Ok(Vec::new());
        };
        let mut names = Vec::new();
        dir.visit_regular_files(STAGE_INPUTS, |name| {
            if name.starts_with(QUEUED_PREFIX) {
                names.push(name.to_owned());
            }
            Ok(())
        })
        .map_err(storage)?;
        names.sort();
        let mut queued = Vec::with_capacity(names.len());
        for name in names {
            let id = name
                .strip_prefix(QUEUED_PREFIX)
                .and_then(|rest| rest.strip_suffix(".nbe"))
                .and_then(|hex| blake3::Hash::from_hex(hex).ok())
                .ok_or(Code::Unverified)?;
            let wire = private::read(&dir, &name, QUEUED_BYTES).map_err(storage)?;
            queued.push((*id.as_bytes(), wire));
        }
        Ok(queued)
    }

    /// Drop a queued submission once it is on the selected branch.
    pub(super) fn dequeue(&self, id: Hash) -> Result<()> {
        let Some(dir) = self.dir(false)? else {
            return Ok(());
        };
        match private::remove(&dir, &format!("{QUEUED_PREFIX}{}.nbe", hex(id))) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(storage(error)),
            _ => Ok(()),
        }
    }
}

/// Canonical `<kind>-<lowercase hex id>.nbe` staging input names only.
fn stage_name(name: &str) -> Option<(u8, Hash)> {
    let (text, rest) = name.strip_suffix(".nbe")?.split_once('-')?;
    let kind = text
        .parse::<u8>()
        .ok()
        .filter(|kind| kind.to_string() == text)?;
    let id = *blake3::Hash::from_hex(rest).ok()?.as_bytes();
    (hex(id) == rest).then_some((kind, id))
}

/// Local tag 50 admission on the published tip, mapped to interface codes.
pub(crate) fn stage_code(error: &nacre_order::node::Failure) -> Code {
    use nacre_order::node::Failure;
    match error {
        Failure::Pending | Failure::MissingData => Code::MissingData,
        Failure::Invalid("repeated proposal") => Code::StaleReference,
        Failure::Invalid("proposal principal") => Code::InsufficientFunds,
        Failure::Invalid("proposal bit in use" | "locked successor" | "proposal posting") => {
            Code::InvalidArgument
        }
        other => read_code(other),
    }
}

#[cfg(test)]
mod tests;
