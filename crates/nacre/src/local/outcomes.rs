//! Trial deadlines and participant outcomes from the checked publication.

use std::any::Any;

use nacre_codec::Hash;
use nacre_crypto::Net;
use nacre_exam::CatalogSource;
use nacre_ledger::WalletKind;
use nacre_order::{
    Trial,
    node::{
        At, BranchSnapshot, Coordinator, Failure, ParentStatus, ReadPin, Select, TrainingResult,
    },
};

use super::{
    admit::{Check, Identity, Policy},
    auth::GrantId,
    branch,
    codec::{OperationCodec, Value, write_value},
    daemon::Node,
    manifest::schema::{Code, PAGE_MAX},
    measured,
    obligations::{EditOutcome, HistoryEntry, MeasuredOutcome},
    page::{Page, Pager},
    registry::Start,
    units::WorkHeight,
    wallet_reads,
};

type Result<T> = std::result::Result<T, Code>;
type Selection = (BranchSnapshot, At);
type LookupAllowance = dyn Fn(&str) -> Result<u64> + Send;
type AccountAccess = dyn Fn(&str, Net, Hash) -> Result<bool> + Send;
type AttemptHistory =
    dyn Fn(&str, BranchSnapshot, Hash) -> Result<Option<AttemptObservation>> + Send;
const TRIALS: &str = "chain/trials";
const PARENT: &str = "work/parent-status";
const RESULTS: &str = "work/results";
const EDITS: &str = "work/my-edits";

pub(crate) struct Outcomes {
    host: Box<dyn Host>,
    pager: Pager,
    allowance: Box<LookupAllowance>,
    owns_account: Box<AccountAccess>,
    attempt_history: Option<Box<AttemptHistory>>,
}

/// Independently recorded facts about one signed ID. The host supplies these
/// from reconciled participant history, including the block where an omission
/// was observed and the previously checked block displaced by a reversal.
#[derive(Clone, Copy)]
pub(crate) struct AttemptObservation {
    pub(crate) author: Hash,
    pub(crate) payer: Hash,
    pub(crate) omitted_at: Option<At>,
    pub(crate) reversed_at: Option<At>,
}

impl Outcomes {
    /// The host supplies the checked lookup allowance and account ownership
    /// for the authenticated principal. The allowance includes lookahead.
    pub(crate) fn new<S, D>(
        node: Coordinator<S, D>,
        allowance: impl Fn(&str) -> Result<u64> + Send + 'static,
        owns_account: impl Fn(&str, Net, Hash) -> Result<bool> + Send + 'static,
    ) -> Result<Self>
    where
        S: CatalogSource + Send + 'static,
        D: Clone + Send + Sync + 'static,
    {
        Ok(Self {
            host: Box::new(node),
            pager: Pager::new().map_err(|_| Code::Unavailable)?,
            allowance: Box::new(allowance),
            owns_account: Box::new(owns_account),
            attempt_history: None,
        })
    }

    /// Supply one bounded lookup by principal, checked snapshot and signed
    /// ID. Its answer must be frozen for that snapshot across all pages.
    /// `None` means the reconciled history has no observation for the ID.
    pub(crate) fn with_attempt_history(
        mut self,
        lookup: impl Fn(&str, BranchSnapshot, Hash) -> Result<Option<AttemptObservation>>
        + Send
        + 'static,
    ) -> Self {
        self.attempt_history = Some(Box::new(lookup));
        self
    }

    fn authorize_accounts(&self, plan: &Intent, author: Hash, payer: Hash) -> Result<()> {
        let owns = |account| (self.owns_account)(&plan.principal, plan.net, account);
        if !owns(author)? && (author == payer || !owns(payer)?) {
            return Err(Code::PermissionDenied);
        }
        Ok(())
    }

    pub(crate) fn coordinator_mut<S: 'static, D: 'static>(
        &mut self,
    ) -> Result<&mut Coordinator<S, D>> {
        (&mut *self.host as &mut dyn Any)
            .downcast_mut()
            .ok_or(Code::Internal)
    }
}

#[derive(Eq, PartialEq)]
pub(crate) struct Intent {
    principal: Box<str>,
    handle: GrantId,
    operation: &'static str,
    net: Net,
    // Continuations recover their selection from the authenticated job cursor.
    selection: Option<Selection>,
}

impl Policy for Outcomes {
    type Intent = Intent;
    type HumanReview = ();

    fn height(&self) -> Result<WorkHeight> {
        Ok(WorkHeight::new(
            self.host.point(Select::Height(0))?.0.head.height,
        ))
    }

    /// A review binds the checked head these reads answer at.
    fn approval_point(&self) -> Result<At> {
        Ok(self.host.point(Select::Head)?.1)
    }

    fn read(&self, check: &Check<'_, (), Intent>) -> Result<Intent> {
        let Identity::Scoped { invoking, handle } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        let selection = match check.operation {
            TRIALS | RESULTS | EDITS if check.input.get("cursor").is_some() => None,
            TRIALS | PARENT => {
                let source = check.input.get("source").ok_or(Code::InvalidArgument)?;
                let point = self.host.point(branch::select(source)?)?;
                check_network(point.0, check.net, Code::WrongBranch)?;
                Some(point)
            }
            RESULTS | EDITS => {
                let point = self.host.point(Select::Head)?;
                check_network(point.0, check.net, Code::WrongBranch)?;
                Some(point)
            }
            _ => return Err(Code::PermissionDenied),
        };
        Ok(Intent {
            principal: invoking.principal.into(),
            handle: handle.clone(),
            operation: check.operation,
            net: check.net,
            selection,
        })
    }

    fn read_live(&self, check: &Check<'_, (), Intent>, plan: &Intent) -> Result<()> {
        let Identity::Scoped { invoking, handle } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        if invoking.principal != plan.principal.as_ref()
            || handle != &plan.handle
            || check.operation != plan.operation
            || check.net != plan.net
        {
            return Err(Code::PermissionDenied);
        }
        // The handler reopens the admitted pin while this lock is still held.
        Ok(())
    }
}

pub(super) fn execute(start: Start<'_>, operation: &'static str) -> Result<Value> {
    if !start.is_policy::<Outcomes>() {
        return Err(Code::Unavailable);
    }
    let (owner, plan, input) = start.into_owner::<Outcomes, Intent>()?;
    if plan.operation != operation {
        return Err(Code::PermissionDenied);
    }
    match operation {
        TRIALS | RESULTS | EDITS => owner.host.page(owner, plan, &input),
        PARENT => owner.host.parent(
            plan.selection.ok_or(Code::Internal)?,
            query_hash(&input, "commit")?,
            &mut (owner.allowance)(&plan.principal)?,
        ),
        _ => Err(Code::PermissionDenied),
    }
}

fn owns_edit_account(
    training: &super::training_host::TrainingHost,
    data: &super::roots::Root,
    principal: &str,
    net: Net,
    accounts: &[Hash],
) -> Result<bool> {
    Ok(training.owns_any_account(principal, net, accounts)?
        || wallet_reads::owns_one(data, net, accounts)?)
}

pub(super) fn dispatch(start: Start<'_>, operation: &'static str) -> Result<Value> {
    if start.is_policy::<Outcomes>() {
        return execute(start, operation);
    }
    if !start.is_policy::<Node>() {
        return Err(Code::Unavailable);
    }
    let (node, intent, input) = start.into_parts::<Node>()?;
    let intent = intent.read()?;
    let point = (intent.branch, intent.at);
    let net = Net::new(intent.at.network, intent.at.fork).map_err(|_| Code::Unverified)?;
    let codec = OperationCodec::new(operation)?;
    let page = if operation == EDITS {
        let account = query_hash(&input, "account")?;
        if !owns_edit_account(&node.13, &node.2, &intent.principal, net, &[account])? {
            return Err(Code::PermissionDenied);
        }
        node.1.page_admitted(
            &intent.principal,
            &codec,
            &input,
            &node.0,
            point,
            |pin, offset, count| edit_page(pin, account, offset, count, &mut (PAGE_MAX as u64 + 2)),
        )?
    } else {
        let commit = query_hash(&input, "commit")?;
        let pin = node
            .0
            .read_on(intent.branch, Select::At(intent.at))
            .map_err(|error| intent.execution_error(&error))?;
        let mut remaining = u64::MAX; // One signed ID and a fixed set of metrics.
        let checked = checked_registration(&pin, commit, &mut remaining)?;
        let private = node.5.edit_outcome(&intent.principal, commit).map(|row| {
            row.filter(|(history, _)| history.enrollment.at.network == intent.at.network)
        });
        if let Some(status) = checked {
            let reg = status.registration;
            if !matches!(private, Ok(Some(_)))
                && !owns_edit_account(
                    &node.13,
                    &node.2,
                    &intent.principal,
                    net,
                    &[reg.author, reg.payer],
                )?
            {
                return Err(Code::PermissionDenied);
            }
        } else if private.as_ref().map_err(|code| *code)?.is_none() {
            return Err(Code::NotFound);
        }
        let evidence = private.ok().flatten().map_or_else(
            || Ok(Evidence::default()),
            |(history, outcome)| recorded_evidence(&pin, history, outcome),
        )?;
        let metrics = result_metrics(&pin, commit, checked, evidence, &mut remaining)?
            .into_iter()
            .map(measured::metric_value)
            .collect();
        page_results(&node.1, &intent.principal, &codec, &input, point, metrics)?
    };
    Ok(page.into_value())
}

fn page_results(
    pager: &Pager,
    principal: &str,
    codec: &OperationCodec,
    input: &Value,
    point: Selection,
    metrics: Vec<Value>,
) -> Result<Page<Value>> {
    // Private evidence can arrive while a reader is paging the same tip.
    // Bind the cursor to the visible rows as well as the checked branch.
    let metrics = Value::Array(metrics);
    let mut bytes = Vec::new();
    write_value(&mut bytes, &metrics, 0).map_err(|_| Code::Internal)?;
    let digest = blake3::hash(&bytes);
    let version = u64::from_le_bytes(digest.as_bytes()[..8].try_into().expect("eight bytes"));
    let metrics = metrics.as_array().ok_or(Code::Internal)?;
    pager.page_keyed(principal, codec, input, point, |limit, after| {
        let start = match after {
            None => 0,
            Some((offset, saved)) if saved == version => {
                usize::try_from(offset).map_err(|_| Code::StaleCursor)?
            }
            Some(_) => return Err(Code::StaleCursor),
        };
        let end = metrics.len().min(start.saturating_add(limit as usize));
        let items = metrics.get(start..end).ok_or(Code::StaleCursor)?.to_vec();
        Ok((
            items,
            (end < metrics.len()).then_some((end as u64, version)),
        ))
    })
}

trait Host: Any + Send {
    fn point(&self, select: Select) -> Result<Selection>;
    fn page(&self, owner: &Outcomes, plan: &Intent, input: &Value) -> Result<Value>;
    fn parent(&self, point: Selection, commit: Hash, remaining: &mut u64) -> Result<Value>;
}

impl<S, D> Host for Coordinator<S, D>
where
    S: CatalogSource + Send + 'static,
    D: Clone + Send + Sync + 'static,
{
    fn point(&self, select: Select) -> Result<Selection> {
        let pin = self
            .read(select)
            .map_err(|error| branch::read_code(&error))?;
        Ok((pin.snapshot(), pin.at()))
    }

    fn page(&self, owner: &Outcomes, plan: &Intent, input: &Value) -> Result<Value> {
        let codec = OperationCodec::new(plan.operation)?;
        let read = |pin: &ReadPin<'_, D>, offset, count| {
            let failure = if plan.selection.is_some() {
                Code::WrongBranch
            } else {
                Code::StaleCursor
            };
            check_network(pin.snapshot(), plan.net, failure)?;
            let mut remaining = (owner.allowance)(&plan.principal)?;
            match plan.operation {
                TRIALS => trial_page(pin, offset, count, &mut remaining),
                EDITS => {
                    let account = query_hash(input, "account")?;
                    if !(owner.owns_account)(&plan.principal, plan.net, account)? {
                        return Err(Code::PermissionDenied);
                    }
                    edit_page(pin, account, offset, count, &mut remaining)
                }
                RESULTS => result_page(
                    pin,
                    owner,
                    plan,
                    query_hash(input, "commit")?,
                    offset,
                    count,
                    &mut remaining,
                ),
                _ => Err(Code::Internal),
            }
        };
        let page = match plan.selection {
            Some(point) => {
                owner
                    .pager
                    .page_admitted(&plan.principal, &codec, input, self, point, read)
            }
            None => owner.pager.page(&plan.principal, &codec, input, self, read),
        }?;
        Ok(page.into_value())
    }

    fn parent(
        &self,
        (snapshot, at): Selection,
        commit: Hash,
        remaining: &mut u64,
    ) -> Result<Value> {
        let pin = self
            .read_on(snapshot, Select::At(at))
            .map_err(|error| branch::read_code(&error))?;
        let status = pin
            .registration(commit, remaining)
            .map_err(|error| branch::read_code(&error))?;
        Ok(parent_value(status))
    }
}

fn query_hash(input: &Value, field: &str) -> Result<Hash> {
    let text = input
        .get(field)
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    Ok(*blake3::Hash::from_hex(text)
        .map_err(|_| Code::InvalidArgument)?
        .as_bytes())
}

fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn label(value: &str) -> Value {
    Value::String(value.to_owned())
}

fn decimal(value: impl ToString) -> Value {
    Value::String(value.to_string())
}

fn hash(id: Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(id).to_hex().to_string())
}

fn attempt_name(attempt: TrainingResult) -> &'static str {
    match attempt {
        TrainingResult::Live => "live",
        TrainingResult::Landed => "landed",
        TrainingResult::Forfeited => "forfeited",
        TrainingResult::Cancelled => "cancelled",
    }
}

fn parent_value(status: ParentStatus) -> Value {
    let reg = status.registration;
    object([
        ("at", branch::at_value(status.at.into())),
        ("commit", hash(reg.id)),
        ("deadline", deadline(status.deadline)),
        ("author", hash(reg.author)),
        ("payer", hash(reg.payer)),
        ("burn", decimal(reg.fee)),
        ("registered", decimal(reg.height)),
        ("expected", reg.expected.map_or(Value::Null, hash)),
        ("due", status.due.map_or(Value::Null, decimal)),
        (
            "observed",
            status
                .observed
                .map_or(Value::Null, |at| branch::at_value(at.into())),
        ),
        (
            "actual",
            status
                .observed
                .map_or(Value::Null, |at| hash(at.point.model)),
        ),
        ("link", label(status.link())),
        ("attempt", label(attempt_name(status.attempt))),
        ("occupied", Value::Bool(status.occupied())),
    ])
}

fn edit_page<D>(
    pin: &ReadPin<'_, D>,
    account: Hash,
    offset: u64,
    count: usize,
    remaining: &mut u64,
) -> Result<Vec<Value>> {
    let registrations = pin
        .account_registrations(account, offset, count, remaining)
        .map_err(|error| branch::read_code(&error))?;
    let mut items = Vec::new();
    items
        .try_reserve_exact(registrations.len())
        .map_err(|_| Code::LimitExceeded)?;
    for status in registrations {
        let reg = status.registration;
        // A sponsor's burn belongs to the payer's history. The author still
        // has an enrollment entry when their own debit was zero.
        let burn = if reg.payer == account { reg.fee } else { 0 };
        items.push(object([
            ("at", branch::at_value(status.registered_at.into())),
            ("id", hash(reg.id)),
            ("kind", label(attempt_name(status.attempt))),
            ("account", hash(account)),
            ("asset", hash([0; 32])),
            ("amount", decimal(burn)),
            ("unlock", Value::Null),
        ]));
    }
    Ok(items)
}

fn result_page<D>(
    pin: &ReadPin<'_, D>,
    owner: &Outcomes,
    plan: &Intent,
    commit: Hash,
    offset: u64,
    count: usize,
    remaining: &mut u64,
) -> Result<Vec<Value>> {
    let status = checked_registration(pin, commit, remaining)?;
    if let Some(status) = status {
        owner.authorize_accounts(plan, status.registration.author, status.registration.payer)?;
    }
    let (observed, available) = match &owner.attempt_history {
        Some(lookup) => {
            charge(remaining, 1)?;
            match lookup(&plan.principal, pin.snapshot(), commit) {
                Ok(observed) => (observed, true),
                Err(Code::Unavailable) => (None, false),
                Err(error) => return Err(error),
            }
        }
        None => (None, false),
    };
    if let Some(record) = observed {
        owner.authorize_accounts(plan, record.author, record.payer)?;
        if status.is_some_and(|checked| {
            (record.author, record.payer)
                != (checked.registration.author, checked.registration.payer)
        }) {
            return Err(Code::Unverified);
        }
        check_observation(pin, record, remaining)?;
    } else if status.is_none() {
        return Err(if available {
            Code::NotFound
        } else {
            Code::Unavailable
        });
    }

    let metrics = result_metrics(
        pin,
        commit,
        status,
        Evidence {
            omission_available: available,
            reversal_available: available,
            omitted_at: observed.and_then(|row| row.omitted_at),
            reversed_at: observed.and_then(|row| row.reversed_at),
            measured: None,
        },
        remaining,
    )?;
    let offset = usize::try_from(offset).map_err(|_| Code::StaleCursor)?;
    let count = metrics
        .len()
        .checked_sub(offset)
        .ok_or(Code::StaleCursor)?
        .min(count);
    charge(remaining, count)?;
    Ok(metrics
        .into_iter()
        .skip(offset)
        .take(count)
        .map(measured::metric_value)
        .collect())
}

fn checked_registration<D>(
    pin: &ReadPin<'_, D>,
    commit: Hash,
    remaining: &mut u64,
) -> Result<Option<ParentStatus>> {
    match pin.registration(commit, remaining) {
        Ok(status) => Ok(Some(status)),
        Err(Failure::NotFound) => Ok(None),
        Err(error) => Err(branch::read_code(&error)),
    }
}

#[derive(Default)]
struct Evidence {
    omission_available: bool,
    reversal_available: bool,
    omitted_at: Option<At>,
    reversed_at: Option<At>,
    measured: Option<MeasuredOutcome>,
}

fn recorded_evidence<D>(
    pin: &ReadPin<'_, D>,
    history: &HistoryEntry,
    outcome: Option<&EditOutcome>,
) -> Result<Evidence> {
    let on_branch = |at: At| {
        if at.network != pin.at().network || at.height > pin.at().height {
            return Ok(false);
        }
        pin.ancestor(at.height)
            .map(|selected| selected == at)
            .map_err(|error| branch::read_code(&error))
    };
    let inclusion = history
        .inclusion
        .filter(|at| at.network == pin.at().network);
    let mut evidence = Evidence {
        reversal_available: inclusion.is_some(),
        ..Evidence::default()
    };
    if let Some(at) = inclusion
        && !on_branch(at)?
    {
        evidence.reversed_at = Some(at);
    }
    if let Some(outcome) = outcome {
        if let Some(at) = outcome.omitted_at
            && on_branch(at)?
        {
            evidence.omission_available = true;
            evidence.omitted_at = Some(at);
        }
        if let Some(measured) = &outcome.measured
            && on_branch(measured.at)?
        {
            evidence.measured = Some(measured.clone());
        }
    }
    Ok(evidence)
}

fn result_metrics<D>(
    pin: &ReadPin<'_, D>,
    commit: Hash,
    status: Option<ParentStatus>,
    evidence: Evidence,
    remaining: &mut u64,
) -> Result<Vec<measured::Metric>> {
    let at = pin.at();
    let mut metrics = Vec::new();
    let omitted_at = evidence.omitted_at.filter(|_| status.is_none());
    if let Some(status) = status {
        metrics.extend(
            checked_metrics(pin, status, remaining)?
                .into_iter()
                .flatten(),
        );
        if let Some(row) = status.accepted {
            charge(remaining, 1)?;
            let (landed, events) = pin
                .wallet_events(row.height)
                .map_err(|error| branch::read_code(&error))?;
            metrics.push((landed, "public.gain", row.gain.into(), "score"));
            payment_metrics(
                &mut metrics,
                landed,
                events,
                status.registration.id,
                row.author,
            )?;
        }
    }
    let omission_available = evidence.omission_available
        || status.is_some_and(|status| status.attempt == TrainingResult::Forfeited);
    metrics.extend([
        (
            at,
            "private-attempt-evidence-available",
            i128::from(evidence.omission_available || evidence.reversal_available),
            "boolean",
        ),
        (
            at,
            "omission-evidence-available",
            i128::from(omission_available),
            "boolean",
        ),
        (
            at,
            "reversal-evidence-available",
            i128::from(evidence.reversal_available),
            "boolean",
        ),
        (
            at,
            "measured.available",
            i128::from(evidence.measured.is_some()),
            "boolean",
        ),
    ]);
    metrics.extend(omitted_at.map(|at| (at, "omitted", 1, "boolean")));
    metrics.extend(
        evidence
            .reversed_at
            .map(|at| (at, "reversed", 1, "boolean")),
    );
    if let Some(row) = &evidence.measured {
        let at = row.at;
        metrics.extend([
            (at, "measured.gain", row.gain.into(), "score"),
            (at, "measured.wins", row.wins.into(), "rows"),
            (at, "measured.losses", row.losses.into(), "rows"),
            (at, "measured.ties", row.ties.into(), "rows"),
        ]);
        if let Some(se) = row.standard_error {
            metrics.push((at, "measured.standard-error", se.into(), "score"));
        }
    }
    let mut rows: Vec<measured::Metric> = metrics
        .into_iter()
        .map(|(at, name, value, unit)| (at, name.to_owned(), value, unit))
        .collect();
    // The producer's own decision behind the measurement (spec 05 Private
    // measurements).
    if let Some(row) = &evidence.measured
        && let Some(decision) = measured::decision(commit, row)
    {
        rows.extend(measured::metrics(
            "measured",
            &decision,
            measured::repair_only(row),
        ));
    }
    Ok(rows)
}

fn payment_metrics(
    metrics: &mut Vec<Metric>,
    at: At,
    events: &[nacre_ledger::WalletEvent],
    commit: Hash,
    author: Hash,
) -> Result<()> {
    // One Author event per award, or one per locked part of a vested award
    // (at most seven at distinct heights). The payment is the whole
    // award and its unlock the first part's height.
    let mut amount = 0u128;
    let (mut first, mut last) = (None::<u64>, None::<u64>);
    let mut parts = 0usize;
    for row in events
        .iter()
        .filter(|row| row.kind == WalletKind::Author && row.id == Some(commit))
    {
        let unlock = row
            .unlock
            .filter(|height| *height > at.height)
            .ok_or(Code::Unverified)?;
        parts += 1;
        if row.account != author
            || row.asset != [0; 32]
            || parts > nacre_ledger::VEST_PARTS
            || last.is_some_and(|previous| unlock <= previous)
        {
            return Err(Code::Unverified);
        }
        first.get_or_insert(unlock);
        last = Some(unlock);
        amount = amount.checked_add(row.amount).ok_or(Code::Unverified)?;
    }
    if let Some(unlock) = first {
        metrics.push((at, "public.payment-unlock", unlock.into(), "height"));
    }
    match i128::try_from(amount) {
        Ok(amount) => metrics.push((at, "public.payment", amount, "base-units")),
        Err(_) => metrics.extend([
            (
                at,
                "public.payment.high64",
                i128::from((amount >> 64) as u64),
                "base-units",
            ),
            (
                at,
                "public.payment.low64",
                i128::from(amount as u64),
                "base-units",
            ),
        ]),
    }
    Ok(())
}

type Metric = (At, &'static str, i128, &'static str);

fn checked_metrics<D>(
    pin: &ReadPin<'_, D>,
    status: ParentStatus,
    remaining: &mut u64,
) -> Result<[Option<Metric>; 10]> {
    let at = pin.at();
    let reg = status.registration;
    let burn = i128::try_from(reg.fee).map_err(|_| Code::LimitExceeded)?;
    // Finality is fixed across all active profiles. Bound the recorded pin
    // by the original snapshot so later appends cannot alter a continuation.
    let depth = pin
        .parameters()
        .value(6, "Finality")
        .ok_or(Code::Unverified)?;
    let depth = u64::try_from(depth).map_err(|_| Code::Unverified)?;
    let height = status
        .pinned
        .min(pin.snapshot().head.height.saturating_sub(depth));
    charge(remaining, 1)?;
    let finalized = pin
        .ancestor(height)
        .map_err(|error| branch::read_code(&error))?;
    let disposition = match status.attempt {
        TrainingResult::Live => at,
        TrainingResult::Landed | TrainingResult::Forfeited => {
            charge(remaining, 1)?;
            pin.ancestor(reg.landing)
                .map_err(|error| branch::read_code(&error))?
        }
        TrainingResult::Cancelled => {
            charge(remaining, 1)?;
            let cancelled = pin
                .training_cancellation_height(reg.height, reg.landing)
                .ok_or(Code::Unverified)?;
            pin.ancestor(cancelled)
                .map_err(|error| branch::read_code(&error))?
        }
    };
    Ok([
        Some((at, "registered", i128::from(reg.height), "height")),
        Some((at, "deadline", i128::from(reg.landing), "height")),
        Some((at, "registration-burn", burn, "base-units")),
        Some((at, "occupied", i128::from(status.occupied()), "boolean")),
        Some((disposition, attempt_name(status.attempt), 1, "boolean")),
        (status.attempt == TrainingResult::Forfeited).then_some((
            disposition,
            "omitted",
            1,
            "boolean",
        )),
        status
            .due
            .map(|height| (at, "parent-due", i128::from(height), "height")),
        status
            .due
            .filter(|_| status.attempt != TrainingResult::Cancelled)
            .map(|_| (at, status.link(), 1, "boolean")),
        status
            .accepted
            .map(|row| (at, "gain", i128::from(row.gain), "score")),
        Some((finalized, "finalized-height", i128::from(height), "height")),
    ])
}

fn check_observation<D>(
    pin: &ReadPin<'_, D>,
    observation: AttemptObservation,
    remaining: &mut u64,
) -> Result<()> {
    for (fact, selected) in [
        (observation.omitted_at, true),
        (observation.reversed_at, false),
    ] {
        let Some(at) = fact else { continue };
        if at.height == 0 || at.network != pin.at().network {
            return Err(Code::Unverified);
        }
        if at.height > pin.at().height {
            if selected {
                return Err(Code::Unverified);
            }
            // A heavier replacement can have fewer blocks. The host already
            // authenticated the old block, which is above the selected head.
            continue;
        }
        charge(remaining, 1)?;
        let ancestor = pin
            .ancestor(at.height)
            .map_err(|error| branch::read_code(&error))?;
        if (selected && ancestor != at) || (!selected && ancestor.block_id == at.block_id) {
            return Err(Code::Unverified);
        }
    }
    Ok(())
}

fn charge(remaining: &mut u64, demand: usize) -> Result<()> {
    let demand = u64::try_from(demand).map_err(|_| Code::LimitExceeded)?;
    *remaining = remaining.checked_sub(demand).ok_or(Code::LimitExceeded)?;
    Ok(())
}

fn check_network(snapshot: BranchSnapshot, net: Net, failure: Code) -> Result<()> {
    let head = snapshot.head;
    if (head.network, head.fork) != (net.network_id(), net.fork_id()) {
        return Err(failure);
    }
    Ok(())
}

fn trial_page<D>(
    pin: &ReadPin<'_, D>,
    offset: u64,
    count: usize,
    remaining: &mut u64,
) -> Result<Vec<Value>> {
    let starts = pin.trial_starts();
    let first = *starts.start();
    let len = if starts.is_empty() {
        0
    } else {
        starts.end() - first + 1
    };
    let available = len.checked_sub(offset).ok_or(Code::StaleCursor)?;
    let count = available.min(u64::try_from(count).map_err(|_| Code::LimitExceeded)?);
    if count > *remaining {
        return Err(Code::LimitExceeded);
    }
    let mut items = Vec::new();
    items
        .try_reserve_exact(usize::try_from(count).map_err(|_| Code::LimitExceeded)?)
        .map_err(|_| Code::LimitExceeded)?;
    for delta in 0..count {
        *remaining -= 1;
        // The offset and this page's length were both bounded by the range.
        let trial = pin
            .trial(first + offset + delta)
            .map_err(|error| branch::read_code(&error))?;
        items.push(deadline(trial));
    }
    Ok(items)
}

fn deadline(trial: Trial) -> Value {
    let heights = trial.heights;
    let number = |n: u64| Value::String(n.to_string());
    Value::Object(
        [
            (
                "anchor",
                Value::String(blake3::Hash::from_bytes(trial.anchor).to_hex().to_string()),
            ),
            ("start", number(heights.a)),
            ("trial", number(heights.j)),
            ("seal", number(heights.c)),
            ("draw_height", number(heights.s)),
            ("first", number(heights.f)),
            ("last", number(heights.b)),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect(),
    )
}

#[cfg(test)]
mod tests {
    use std::{
        path::Path,
        sync::{
            Arc, OnceLock,
            atomic::{AtomicU64, Ordering},
        },
    };

    use nacre_codec::{Decode, Encode, HashContext, Network, h};
    use nacre_crypto::{HybridSecretKey, SigningPurpose};
    use nacre_edit::{
        AdmissionLocks, EditPayload, Kind, Op, Origin, Prefix, Recipe, Region, Span, TrialContext,
    };
    use nacre_exam::{Catalog, CatalogPins, ExamHistory, ExamTrial, Fixture, ObjectKey, Public};
    use nacre_ledger::{AuthRule, AuthorityContent, Proof, Signer, SigningContext};
    use nacre_model::Profile;
    use nacre_order::{BlockHeader, DelayProof, DrawInput, OrderParameters, TrialProof};
    use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
    use nacre_rules::{
        GenesisBundle, ParameterTable, PoolCommitments,
        trials::{RevealCore, TrainingContext},
    };
    use nacre_store::{Manifest, Point, Release};

    use super::*;
    use crate::{
        failure::Failure as CliFailure,
        local::{
            admit::{Admission, Attempt, Caller, Hosting},
            auth::{Client, Invoker},
            cli::{agent_test_auth, agent_test_handle, agent_test_http},
            codec::check_size,
            journal::Journal,
            manifest::schema::{JSON_BYTES, PAGE_MAX, PAGE_MIN, TEXT_BYTES},
            roots::tests::TestTree,
        },
    };

    const READS: &str = r#"["chain/trials","work/my-edits","work/parent-status","work/results"]"#;
    const HEAD: &str = r#"{"head":true}"#;
    type Node = Coordinator<Source, Fixture>;

    #[derive(Clone, Copy)]
    struct Source(bool);

    fn repository() -> &'static Path {
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
    }

    fn objects() -> &'static TraceFile {
        static OBJECTS: OnceLock<TraceFile> = OnceLock::new();
        OBJECTS.get_or_init(|| fixture_genesis_objects(repository()).unwrap())
    }

    impl CatalogSource for Source {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            assert!(self.0, "archive reopen requested external object {key:?}");
            Ok(objects().get(key.kind.name(), &key.id).map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
        }
    }

    fn node(path: &Path, source: Source) -> Node {
        let table = ParameterTable::private_tiny()
            .with_values(&[(6, "InitialWork", 1)])
            .unwrap();
        node_with_table(path, source, &table)
    }

    fn node_with_table(path: &Path, source: Source, table: &ParameterTable) -> Node {
        Coordinator::fixture(path, &bundle(table).genesis, table, source, vec![]).unwrap()
    }

    fn bundle(table: &ParameterTable) -> GenesisBundle {
        let object = |kind, summary| {
            let id = parse_hash(objects().summary(summary).unwrap().as_str().unwrap()).unwrap();
            objects().get(kind, &id).unwrap().wire()
        };
        GenesisBundle::build(
            Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            1_800_000_000_000,
            Profile::NacreTiny,
            &live_documents(repository()).unwrap(),
            table,
            PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap(),
        )
        .unwrap()
    }

    fn stage_to<D: Clone>(
        node: &mut Coordinator<Source, D>,
        mut parent: Hash,
        producer: Hash,
        count: u64,
    ) -> Hash {
        for _ in 0..count {
            parent = node.stage_fixture_payment(parent, producer).unwrap();
        }
        parent
    }

    fn request(source: &str, limit: usize, cursor: Option<&str>) -> String {
        let cursor = cursor.map_or(String::new(), |token| format!(r#", "cursor":"{token}""#));
        format!(r#"{{"source":{source},"limit":{limit}{cursor}}}"#)
    }

    fn items(page: &Value) -> &[Value] {
        page.get("items").and_then(Value::as_array).unwrap()
    }

    fn start(item: &Value) -> u64 {
        item.get("start")
            .unwrap()
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    fn expect(reply: std::result::Result<Value, CliFailure>, code: Code) {
        #[cfg(unix)]
        let refused =
            matches!(reply, Err(CliFailure::DaemonReply { code: actual, .. }) if actual == code);
        // A Windows client reports a daemon refusal by its code.
        #[cfg(windows)]
        let refused = matches!(reply, Err(CliFailure::Interface(actual)) if actual == code);
        assert!(refused, "expected {code:?}, got {reply:?}");
    }

    fn check_deadlines(node: &Node, page: &Value, height: u64, first: u64) {
        let pin = node.read(Select::Height(height)).unwrap();
        assert_eq!(
            items(page).iter().map(start).collect::<Vec<_>>(),
            (first..=height).collect::<Vec<_>>()
        );
        for item in items(page) {
            let a = start(item);
            assert_eq!(
                item,
                &Value::Object(
                    [
                        (
                            "anchor",
                            blake3::Hash::from_bytes(pin.ancestor(a - 1).unwrap().block_id)
                                .to_hex()
                                .to_string()
                        ),
                        ("start", a.to_string()),
                        ("trial", ((a - 1) / 18).to_string()),
                        ("seal", (a + 1).to_string()),
                        ("draw_height", (a + 4).to_string()),
                        ("first", (a + 7).to_string()),
                        ("last", (a + 17).to_string()),
                    ]
                    .into_iter()
                    .map(|(key, value)| (key.to_owned(), Value::String(value)))
                    .collect(),
                )
            );
        }
    }

    fn read_budgets(node: &Node) -> u64 {
        let pin = node.read(Select::Height(17)).unwrap();
        let mut meter = u64::MAX;
        let expected = trial_page(&pin, 0, 3, &mut meter).unwrap();
        let demand = u64::MAX - meter;
        assert_eq!(demand, 3);
        for allowance in [demand - 1, demand, demand + 1] {
            let mut remaining = allowance;
            let read = trial_page(&pin, 0, 3, &mut remaining);
            if allowance < demand {
                assert_eq!(read, Err(Code::LimitExceeded));
                assert_eq!(remaining, allowance);
            } else {
                assert_eq!(read.unwrap(), expected);
                assert_eq!(remaining, allowance - demand);
            }
        }
        let mut remaining = demand;
        for (index, row) in expected.iter().enumerate() {
            assert_eq!(
                trial_page(&pin, index as u64, 1, &mut remaining).unwrap(),
                std::slice::from_ref(row)
            );
        }
        assert_eq!(
            trial_page(&pin, 3, 1, &mut remaining),
            Err(Code::LimitExceeded)
        );
        assert_eq!(
            trial_page(&pin, u64::MAX, 1, &mut remaining),
            Err(Code::StaleCursor)
        );
        assert!(trial_page(&pin, 17, 1, &mut remaining).unwrap().is_empty());
        assert_eq!(
            trial_page(&pin, 0, PAGE_MAX, &mut { demand }),
            Err(Code::LimitExceeded)
        );
        assert_eq!(trial_page(&pin, 0, PAGE_MAX, &mut 17).unwrap().len(), 17);
        demand
    }

    fn authority(key: &HybridSecretKey) -> AuthRule {
        AuthRule::Single(Box::new(key.public_key().unwrap()))
    }

    fn account(key: &HybridSecretKey) -> Hash {
        h(HashContext::Account, &authority(key).encode_to_vec())
    }

    fn fixture_edit(model: &Manifest, tensors: &[&str], channel: u32, rebase: bool) -> EditPayload {
        EditPayload {
            kind: Kind::Replace,
            rebase,
            operations: tensors
                .iter()
                .map(|&name| {
                    let (tensor_id, tensor) = model
                        .tensors()
                        .iter()
                        .enumerate()
                        .find(|(_, tensor)| tensor.name() == name)
                        .unwrap();
                    Op::Replace {
                        dst: Region {
                            tensor_id: tensor_id as u64,
                            slot: None,
                            axes: vec![
                                Span {
                                    lo: channel,
                                    hi: channel + 1
                                };
                                tensor.shape().len()
                            ],
                        },
                        values: vec![1.0_f32.to_bits()],
                    }
                })
                .collect(),
            recipe: Recipe {
                method: "test".into(),
                probes: vec![],
                data: vec![],
                optimizer: "none".into(),
                settings: vec![],
                seed: [0; 32],
                contributor: Origin::Script {
                    builder_id: "fixture".into(),
                },
            },
        }
    }

    struct SignedRegistration {
        signed: Vec<u8>,
        core_id: Hash,
        opening: RevealCore,
        payload: Vec<u8>,
        initial: bool,
    }

    fn sign_registration<D: Clone>(
        node: &Coordinator<Source, D>,
        start: u64,
        key: &HybridSecretKey,
        expected: Option<Hash>,
        sponsor: &HybridSecretKey,
        edit: &EditPayload,
    ) -> SignedRegistration {
        use nacre_ledger::AccountSigningContext;
        use nacre_rules::{
            admission::{CommitmentCore, RegistrationParameters, stamp_passes},
            trials::hiding_preimage,
        };

        let pin = node.read(Select::Head).unwrap();
        let training = pin.training_wire(start).unwrap();
        let attempt = training.attempt;
        let context = TrainingContext {
            net: (attempt.net.network_id(), attempt.net.fork_id()),
            anchor: attempt.anchor,
            start: attempt.start,
            trial: attempt.trial,
        };
        let author = account(key);
        let declared = edit.declaration(start - 1, &training.edit).unwrap();
        let declaration = declared.encode(&training.edit).unwrap();
        let payload = edit.encode(&training.edit).unwrap();
        let payload_id = h(HashContext::EditPayload, &payload);
        let salt = [9; 32];
        let table = pin.parameters();
        let registrations = RegistrationParameters {
            maturity: table.value(7, "Maturity").unwrap() as u64,
            free_trial: table.value(7, "FreeTrial").unwrap() as u64,
            stamp_bits: table.value(6, "StampBits").unwrap() as u32,
            free_bits: table.value(6, "FreeBits").unwrap() as u32,
            ..RegistrationParameters::default()
        };
        let (fee, bits) = registrations
            .terms(
                context,
                declared.uses.len() as u128,
                !declared.changes.is_empty(),
            )
            .unwrap();
        let payer = if fee == 0 { author } else { account(sponsor) };
        let mut core = CommitmentCore {
            context,
            rules: pin.genesis().rules,
            pool: pin.genesis().pool,
            author,
            payer,
            hidden: h(
                HashContext::CommitHide,
                &hiding_preimage(context, author, salt, payload_id),
            ),
            bounty: None,
            expected,
            declaration: &declaration,
            fee,
            stamp: 0,
        };
        let mut signed = (0..1 << 16)
            .find_map(|stamp| {
                core.stamp = stamp;
                let wire = core.wire();
                stamp_passes(&wire, bits).then_some(wire)
            })
            .unwrap();
        let core_id = h(HashContext::CommitCore, &signed);
        let initial = pin
            .ledger()
            .ledger()
            .account(author)
            .unwrap()
            .and_then(|row| row.auth)
            .is_none();
        let proof = sign_authority(
            key,
            attempt.net,
            SigningPurpose::CommitSign,
            &signed,
            initial,
        );
        let sponsor_proof = (payer != author).then(|| {
            let purpose = SigningPurpose::CommitPay;
            let signing = AccountSigningContext::from_core(
                attempt.net,
                purpose,
                purpose.signer_role(),
                payer,
                &signed,
            )
            .unwrap();
            AuthorityContent {
                signer: Signer::Master,
                initial: Some(authority(sponsor)),
                proof: Proof::new(vec![sponsor.sign(signing.message()).unwrap()]).unwrap(),
            }
        });
        signed.extend(proof.to_nbe(training.authority.caps).unwrap());
        sponsor_proof.is_some().encode(&mut signed);
        if let Some(proof) = sponsor_proof {
            signed.extend(proof.to_nbe(training.authority.caps).unwrap());
        }
        SignedRegistration {
            opening: RevealCore {
                context,
                commit: h(HashContext::Commit, &signed),
                author,
                draw: [0; 32],
                salt,
                payload: payload_id,
                length: payload.len() as u64,
                signals: 0,
            },
            core_id,
            signed,
            payload,
            initial,
        }
    }

    fn sign_authority(
        key: &HybridSecretKey,
        net: Net,
        purpose: SigningPurpose,
        wire: &[u8],
        initial: bool,
    ) -> AuthorityContent {
        let signing = SigningContext::from_core(net, purpose, purpose.signer_role(), wire).unwrap();
        AuthorityContent {
            signer: Signer::Master,
            initial: initial.then(|| authority(key)),
            proof: Proof::new(vec![key.sign(signing.message()).unwrap()]).unwrap(),
        }
    }

    fn stage_registrations<D: Clone>(
        node: &mut Coordinator<Source, D>,
        producer: Hash,
        rows: &[&SignedRegistration],
    ) -> Hash {
        let pin = node.read(Select::Head).unwrap();
        let height = pin.at().height + 1;
        let (block, _, _, enrolled) = node
            .prepare_registration_block_with_budget(
                pin.snapshot(),
                producer,
                1_800_000_000_000 + 600_000 * height,
                rows.iter().map(|row| row.signed.as_slice()),
                rows.len(),
                rows.iter().map(|row| row.signed.len()).sum(),
            )
            .unwrap();
        assert_eq!(enrolled.len(), rows.len());
        assert!(
            rows.iter()
                .all(|row| enrolled.contains(&row.opening.commit))
        );
        assert_eq!(BlockHeader::decode_exact(&block.header).unwrap().work, 1);
        node.stage(block).unwrap()
    }

    fn stage_registration(
        node: &mut Node,
        key: &HybridSecretKey,
        expected: Option<Hash>,
        sponsor: &HybridSecretKey,
    ) -> (Hash, Hash, Hash) {
        let height = node.read(Select::Head).unwrap().at().height + 1;
        let edit = fixture_edit(
            node.model().unwrap().manifest(),
            &["norm.weight"],
            0,
            expected.is_some(),
        );
        let row = sign_registration(node, height, key, expected, sponsor, &edit);
        let block = stage_registrations(node, account(sponsor), &[&row]);
        (block, row.opening.commit, row.opening.author)
    }

    fn hex(id: Hash) -> String {
        blake3::Hash::from_bytes(id).to_hex().to_string()
    }

    fn cursor(page: &Value) -> &str {
        page.get("next_cursor").and_then(Value::as_str).unwrap()
    }

    fn predict_model(
        node: &Coordinator<Source>,
        start: u64,
        edit: &EditPayload,
        parent_model: Hash,
    ) -> Hash {
        let pin = node.read(Select::Head).unwrap();
        let opening = pin.training_wire(start).unwrap();
        let anchor = pin.ancestor_release(start - 1).unwrap();
        let model = node.model().unwrap();
        let store = model.store();
        let anchor = store.pin(&anchor, |_| Ok(())).unwrap();
        let landing =
            start + u64::try_from(pin.parameters().value(6, "TrialBlocks").unwrap()).unwrap() - 1;
        let context = TrialContext {
            anchor: *anchor.release(),
            rules: pin.genesis().rules,
            start,
            trial: opening.attempt.trial,
            first_inclusion: landing,
            last_inclusion: landing,
        };
        let checked = edit
            .declaration(start - 1, &opening.edit)
            .unwrap()
            .check(&anchor, context, &opening.edit)
            .unwrap();
        let admitted = AdmissionLocks::new(context, opening.edit)
            .unwrap()
            .admit(checked)
            .unwrap()
            .unwrap();
        let minimum = anchor.manifest().stats().parameters;
        let parent = Release::new(
            context.anchor.network.id(),
            context.anchor.fork,
            [0x99; 32],
            Point {
                height: landing - 1,
                model: parent_model,
            },
        )
        .unwrap();
        let parent = store.pin(&parent, |_| Ok(())).unwrap();
        let prefix = Prefix::from_live_parent(
            &anchor,
            &parent,
            context,
            opening.edit,
            minimum,
            false,
            vec![],
        )
        .unwrap();
        let candidate = prefix.apply(&admitted, edit).unwrap();
        for (&id, bytes) in candidate.fields() {
            assert_eq!(store.put_field(bytes).unwrap(), id);
        }
        store.put_manifest(candidate.manifest()).unwrap()
    }

    struct ScoredOpening {
        proof: TrialProof,
        signed: Vec<u8>,
    }

    fn scored_opening(
        node: &Coordinator<Source>,
        row: &SignedRegistration,
        key: &HybridSecretKey,
        exams: &ExamHistory<Public>,
    ) -> ScoredOpening {
        let pin = node.read(Select::Head).unwrap();
        let start = row.opening.context.start;
        let trial = pin.trial(start).unwrap();
        assert_eq!(pin.at().height + 1, trial.heights.b);
        let draw_at = pin.ancestor(trial.heights.s).unwrap();
        let (delay, seed) = DelayProof::generate(
            &DrawInput {
                network: draw_at.network,
                fork: draw_at.fork,
                s: draw_at.height,
                block_id: draw_at.block_id,
            },
            &OrderParameters::from_table(pin.parameters()).unwrap(),
        )
        .unwrap();
        let proof = TrialProof {
            anchor: trial.anchor,
            start,
            trial: trial.heights.j,
            draw_height: draw_at.height,
            draw_block: draw_at.block_id,
            seed: seed.hash(),
            delay,
        };
        let mut exams = exams.clone();
        let view = exams
            .record_view(
                ExamTrial {
                    anchor: proof.anchor,
                    start,
                    trial: proof.trial,
                    draw_height: proof.draw_height,
                },
                &[],
                |_| Ok(None),
            )
            .unwrap();
        let mut opening = row.opening;
        opening.draw = view.draw(proof.seed).unwrap().hash();
        let mut signed = opening.wire();
        let wire = pin.training_wire(start).unwrap();
        let authority = sign_authority(
            key,
            wire.attempt.net,
            SigningPurpose::RevealSign,
            &signed,
            row.initial,
        );
        signed.extend(authority.to_nbe(wire.authority.caps).unwrap());
        ScoredOpening { proof, signed }
    }

    fn scored_input(
        node: &Coordinator<Source>,
        row: &SignedRegistration,
        opening: &ScoredOpening,
        producer: Hash,
    ) -> nacre_order::node::BlockInput {
        let pin = node.read(Select::Head).unwrap();
        let height = pin.at().height + 1;
        let start = opening.proof.start;
        let (input, _, _) = node
            .prepare_scored_block(
                pin.snapshot(),
                producer,
                1_800_000_000_000 + height * 600_000,
                &opening.proof,
                &[&opening.signed],
                &[(row.opening.payload, row.payload.clone())].into(),
            )
            .unwrap_or_else(|error| panic!("prepare scored start {start} at {height}: {error:?}"))
            .unwrap_or_else(|| panic!("no scored improvement for start {start} at {height}"));
        let header = BlockHeader::decode_exact(&input.header).unwrap();
        assert_eq!(header.item_count as usize, nacre_exam::DRAW_ROWS);
        assert_eq!(header.work, 1);
        input
    }

    fn stage_checked(node: &mut Coordinator<Source>, input: nacre_order::node::BlockInput) -> Hash {
        let id = node.stage(input).unwrap();
        node.follow([]).unwrap();
        assert_eq!(node.tip().release.block_id, id);
        id
    }

    fn checked_parent<D: Clone>(
        node: &Coordinator<Source, D>,
        height: u64,
        row: &SignedRegistration,
    ) -> ParentStatus {
        node.read(Select::Height(height))
            .unwrap()
            .registration(row.opening.commit, &mut 1)
            .unwrap()
    }

    fn replay_prefix<D: Clone, E: Clone>(
        from: &Coordinator<Source, D>,
        to: &mut Coordinator<Source, E>,
        last: u64,
    ) {
        for height in 1..=last {
            let pin = from.read(Select::Height(height)).unwrap();
            assert_eq!(
                to.stage(pin.inputs().unwrap().clone()).unwrap(),
                pin.at().block_id
            );
        }
        to.follow([]).unwrap();
    }

    fn check_cancellation_value(waiting: ParentStatus) {
        let before = parent_value(waiting);
        let cancelled = parent_value(ParentStatus {
            attempt: TrainingResult::Cancelled,
            ..waiting
        });
        assert_eq!(cancelled.get("attempt"), Some(&label("cancelled")));
        assert_eq!(cancelled.get("link"), Some(&label("cancelled")));
        assert_eq!(cancelled.get("occupied"), Some(&Value::Bool(false)));
        assert_eq!(cancelled.get("observed"), Some(&Value::Null));
        assert_eq!(cancelled.get("actual"), Some(&Value::Null));
        assert_eq!(cancelled.get("due"), before.get("due"));
        assert_eq!(cancelled.get("deadline"), before.get("deadline"));
    }

    fn check_inspection_gaps(
        archives: &Path,
        a: &Coordinator<Source>,
        bundle: &GenesisBundle,
        table: &ParameterTable,
        tokenizer: &Arc<nacre_text::Tokenizer>,
        registration: Hash,
    ) {
        let data = archives.join("inspection-data");
        let mut archive = Coordinator::open(
            &data,
            bundle,
            table,
            Arc::clone(tokenizer),
            Source(true),
            vec![],
            nacre_order::node::Check::All,
        )
        .unwrap();
        for height in 1..=3 {
            let pin = a.read(Select::Height(height)).unwrap();
            assert_eq!(
                stage_checked(&mut archive, pin.inputs().unwrap().clone()),
                pin.at().block_id
            );
        }
        let known = archive.read(Select::Height(2)).unwrap().at();
        drop(archive);
        let last = std::fs::read_dir(data.join("chain"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_stem()
                    .and_then(|stem| stem.to_str())
                    .is_some_and(|stem| {
                        stem.len() == 20 && stem.bytes().all(|byte| byte.is_ascii_digit())
                    })
            })
            .max()
            .unwrap();
        let original = std::fs::read(&last).unwrap();
        assert_eq!(original[0], 3, "final checked Head record");
        // A committed record that does not match its inventory row or
        // seal is damage, repairable from a trusted copy, so the recorded
        // Head is missing-data for a corrupt record too (the legacy layout
        // reported unverified). The earlier checked point still serves.
        for (bytes, code) in [
            (&original[..1], Code::MissingData),
            (&[0xff][..], Code::MissingData),
        ] {
            std::fs::write(&last, bytes).unwrap();
            let scratch = TestTree::new();
            let mut reads = nacre_order::node::InspectionReadBudget::from_volume(&data).unwrap();
            Coordinator::inspect(
                (&data, &scratch.0),
                bundle,
                table,
                Arc::clone(tokenizer),
                Source(false),
                &mut reads,
                |inspected| {
                    assert_eq!(Host::point(inspected, Select::Head), Err(code));
                    let (snapshot, at) = Host::point(inspected, Select::At(known)).unwrap();
                    let status =
                        Host::parent(inspected, (snapshot, at), registration, &mut 1).unwrap();
                    assert_eq!(status.get("commit"), Some(&hash(registration)));
                    assert_eq!(status.get("attempt"), Some(&label("live")));
                    Ok(())
                },
            )
            .unwrap();
        }
        std::fs::write(last, original).unwrap();
    }

    fn check_chained_landings() {
        let archives = TestTree::new();
        let a_path = archives.0.join("chained-a");
        let b_path = archives.0.join("chained-b");
        let table = ParameterTable::private_tiny()
            .with_values(&[(6, "InitialWork", 1)])
            .unwrap();
        let bundle = bundle(&table);
        let genesis = &bundle.genesis;
        let tokenizer = Arc::new(
            nacre_text::Tokenizer::load(
                std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
                    .expect("pinned profile 0 tokenizer directory"),
            )
            .expect("pinned profile 0 tokenizer bundle"),
        );
        let open = |path, source| {
            Coordinator::open(
                path,
                &bundle,
                &table,
                tokenizer.clone(),
                source,
                vec![],
                nacre_order::node::Check::All,
            )
            .unwrap()
        };
        let catalog = Catalog::stage(
            CatalogPins {
                pool: genesis.pool,
                suites: genesis.guards,
                tokenizer: genesis.tokenizer,
            },
            &tokenizer,
            &mut Source(true),
        )
        .unwrap();
        let exams = ExamHistory::new(catalog);
        let mut a = open(&a_path, Source(true));
        let [u_key, v_key, w_key, u2_key, alternative_key] = [31_u8, 41, 51, 61, 81]
            .map(|seed| HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap());
        let payout = [0x81; 32];
        let manifest = a.model().unwrap().manifest().clone();
        let tensors = ["embed_tokens.weight", "norm.weight", "lm_head.weight"];
        let u_edit = fixture_edit(&manifest, &tensors, 0, false);
        let mut alternative_edit = u_edit.clone();
        alternative_edit
            .operations
            .extend(fixture_edit(&manifest, &["lm_head.weight"], 3, false).operations);
        let v_edit = fixture_edit(&manifest, &tensors, 1, true);
        let w_edit = fixture_edit(&manifest, &tensors, 2, true);
        let x = predict_model(&a, 1, &u_edit, genesis.zero_model);
        let u = sign_registration(&a, 1, &u_key, None, &u_key, &u_edit);
        stage_registrations(&mut a, payout, &[&u]);
        a.follow([]).unwrap();
        let y = predict_model(&a, 2, &v_edit, x);
        let u2 = sign_registration(&a, 1, &u2_key, None, &u2_key, &u_edit);
        let alternative = sign_registration(
            &a,
            1,
            &alternative_key,
            None,
            &alternative_key,
            &alternative_edit,
        );
        let v = sign_registration(&a, 2, &v_key, Some(x), &v_key, &v_edit);
        stage_registrations(&mut a, payout, &[&v, &u2, &alternative]);
        a.follow([]).unwrap();
        let z = predict_model(&a, 3, &w_edit, y);
        let w = sign_registration(&a, 3, &w_key, Some(y), &w_key, &w_edit);
        let third = stage_registrations(&mut a, payout, &[&w]);
        let seventeen = stage_to(&mut a, third, payout, 14);
        a.follow([]).unwrap();
        assert_eq!(a.tip().release.block_id, seventeen);
        let pin = a.read(Select::Head).unwrap();
        assert!(matches!(
            pin.registration(u.core_id, &mut 1),
            Err(Failure::NotFound)
        ));
        assert_eq!(checked_parent(&a, 17, &u).attempt, TrainingResult::Live);
        assert_eq!(checked_parent(&a, 17, &u).link(), "independent");
        assert_eq!(checked_parent(&a, 17, &v).link(), "waiting");
        check_cancellation_value(checked_parent(&a, 17, &v));
        check_inspection_gaps(
            &archives.0,
            &a,
            &bundle,
            &table,
            &tokenizer,
            u.opening.commit,
        );
        let mut b = open(&b_path, Source(true));
        replay_prefix(&a, &mut b, 17);

        let alternative_opening = scored_opening(&a, &alternative, &alternative_key, &exams);
        let alternative_input = scored_input(&a, &alternative, &alternative_opening, [0x83; 32]);
        let alternative_model = BlockHeader::decode_exact(&alternative_input.header)
            .unwrap()
            .model;
        assert_ne!(alternative_model, x);
        assert_ne!(alternative_model, genesis.zero_model);
        let u_input = scored_input(&a, &u, &scored_opening(&a, &u, &u_key, &exams), payout);
        let landed_u = stage_checked(&mut a, u_input);
        assert_eq!(a.tip().release.point.model, x);
        let at_due = checked_parent(&a, 18, &v);
        assert_eq!(
            (at_due.link(), at_due.attempt, at_due.due),
            ("matched", TrainingResult::Live, Some(18))
        );
        assert_eq!(at_due.observed.unwrap().block_id, landed_u);
        assert_eq!(checked_parent(&a, 18, &u).attempt, TrainingResult::Landed);
        assert_eq!(checked_parent(&a, 18, &w).link(), "waiting");
        let v_opening = scored_opening(&a, &v, &v_key, &exams);
        let v_input = scored_input(&a, &v, &v_opening, payout);
        stage_checked(&mut a, v_input);
        assert_eq!(a.tip().release.point.model, y);
        assert_eq!(checked_parent(&a, 19, &u).attempt, TrainingResult::Landed);
        assert_eq!(checked_parent(&a, 19, &v).attempt, TrainingResult::Landed);
        assert_eq!(checked_parent(&a, 19, &v).observed, at_due.observed);
        let public_v = |node: &Coordinator<Source>| {
            let pin = node.read(Select::Head).unwrap();
            let status = checked_registration(&pin, v.opening.commit, &mut 1).unwrap();
            result_metrics(&pin, v.opening.commit, status, Evidence::default(), &mut 3).unwrap()
        };
        let first = public_v(&a);
        let first_payment = first.iter().find(|row| row.1 == "public.payment").unwrap();
        assert_eq!(first_payment.0.height, 19);
        assert_eq!(checked_parent(&a, 19, &w).link(), "matched");
        let w_opening = scored_opening(&a, &w, &w_key, &exams);
        let w_input = scored_input(&a, &w, &w_opening, payout);
        stage_checked(&mut a, w_input);
        assert_eq!(a.tip().release.point.model, z);
        assert_eq!(checked_parent(&a, 20, &w).attempt, TrainingResult::Landed);

        let u2_input = scored_input(
            &b,
            &u2,
            &scored_opening(&b, &u2, &u2_key, &exams),
            [0x82; 32],
        );
        let landed_u2 = stage_checked(&mut b, u2_input.clone());
        a.stage(u2_input).unwrap();
        assert_ne!(landed_u, landed_u2);
        assert_ne!(u.opening.commit, u2.opening.commit);
        assert_eq!(b.tip().release.point.model, x);
        let v2_input = scored_input(&b, &v, &v_opening, payout);
        stage_checked(&mut b, v2_input.clone());
        a.stage(v2_input).unwrap();
        let w2_input = scored_input(&b, &w, &w_opening, payout);
        let w2_block = stage_checked(&mut b, w2_input.clone());
        a.stage(w2_input).unwrap();
        let same_model = stage_to(&mut a, w2_block, payout, 1);
        a.follow([]).unwrap();
        assert_eq!(a.tip().release.block_id, same_model);
        let same = checked_parent(&a, 21, &v);
        assert_eq!(same.link(), "matched");
        assert_eq!(same.observed.unwrap().block_id, landed_u2);
        assert_eq!(same.registration, at_due.registration);
        let replacement = public_v(&a);
        let replacement_payment = replacement
            .iter()
            .find(|row| row.1 == "public.payment")
            .unwrap();
        assert_eq!(replacement_payment.0.height, 19);
        assert_ne!(replacement_payment.0.block_id, first_payment.0.block_id);

        let alternative_block = a.stage(alternative_input).unwrap();
        let other_model = stage_to(&mut a, alternative_block, [0x83; 32], 4);
        a.follow([]).unwrap();
        assert_eq!(a.tip().release.block_id, other_model);
        let different = checked_parent(&a, 18, &v);
        assert_eq!(different.link(), "parent-result");
        assert_eq!(different.observed.unwrap().point.model, alternative_model);
        assert_eq!(different.registration, at_due.registration);
        assert_eq!(
            parent_value(different).get("actual"),
            Some(&hash(alternative_model))
        );
        assert_eq!(
            checked_parent(&a, 19, &v).attempt,
            TrainingResult::Forfeited
        );
        assert!(!public_v(&a).iter().any(|row| row.1.starts_with("public.")));
        assert_eq!(
            checked_parent(&a, 20, &v).attempt,
            TrainingResult::Forfeited
        );
        assert_eq!(
            checked_parent(&a, 20, &w).attempt,
            TrainingResult::Forfeited
        );
        assert_eq!(checked_parent(&a, 18, &w).link(), "waiting");

        let end = stage_to(&mut a, same_model, payout, 3);
        a.follow([]).unwrap();
        assert_eq!(a.tip().release.block_id, end);
        assert_eq!(stage_to(&mut b, w2_block, payout, 4), end);
        b.follow([]).unwrap();
        drop(a);
        drop(b);
        let reopened = |path| {
            let node = open(path, Source(false));
            assert_eq!(node.tip().release.point.model, z);
            let pin = node.read(Select::Head).unwrap();
            (
                node.tip().release,
                node.checkpoint(),
                pin.ledger().state().hash(),
                [&u, &v, &w, &u2].map(|row| {
                    let status = checked_parent(&node, 24, row);
                    (
                        parent_value(status),
                        checked_metrics(&pin, status, &mut 2).unwrap(),
                        edit_page(&pin, status.registration.author, 0, 1, &mut 2).unwrap(),
                    )
                }),
            )
        };
        assert_eq!(reopened(&a_path), reopened(&b_path));
    }

    fn metric<'a>(page: &'a Value, name: &str) -> &'a Value {
        items(page)
            .iter()
            .find(|metric| metric.get("name").and_then(Value::as_str) == Some(name))
            .unwrap_or_else(|| panic!("missing metric {name}: {page:?}"))
    }

    #[test]
    fn edit_outcomes() {
        use super::super::obligations::{Enrollment, Kind, Progress};

        let archives = TestTree::new();
        let mut node = node(&archives.0.join("edit-outcomes"), Source(true));
        let genesis = node.read(Select::Head).unwrap().at();
        let first = stage_to(&mut node, genesis.block_id, [1; 32], 1);
        node.follow([]).unwrap();
        let pin = node.read(Select::Head).unwrap();
        let at = pin.at();
        assert_eq!(at.block_id, first);
        let history = HistoryEntry {
            enrollment: Enrollment {
                id: [2; 32],
                submission: [3; 32],
                kind: Kind::Edit,
                at: genesis,
            },
            assignment: None,
            progress: Progress::Included,
            inclusion: Some(at),
            settlement: None,
        };
        let outcome = EditOutcome {
            omitted_at: Some(at),
            measured: Some(MeasuredOutcome {
                at,
                gain: -3,
                standard_error: None,
                wins: 0,
                losses: 2,
                ties: 1,
                decision: None,
            }),
        };
        let evidence = recorded_evidence(&pin, &history, Some(&outcome)).unwrap();
        let rows = result_metrics(&pin, history.enrollment.id, None, evidence, &mut 1).unwrap();
        let rows: Vec<_> = rows
            .iter()
            .map(|(at, name, value, unit)| (*at, name.as_str(), *value, *unit))
            .collect();
        assert!(rows.contains(&(at, "measured.gain", -3, "score")));
        assert!(rows.contains(&(at, "measured.wins", 0, "rows")));
        assert!(rows.contains(&(at, "omitted", 1, "boolean")));
        assert!(!rows.iter().any(|row| row.1.starts_with("public.")));
        assert!(!rows.iter().any(|row| row.1 == "measured.standard-error"));

        let award = nacre_ledger::WalletEvent {
            kind: WalletKind::Author,
            id: Some(history.enrollment.id),
            account: [4; 32],
            asset: [0; 32],
            amount: 25,
            unlock: Some(26),
        };
        let mut payment = Vec::new();
        payment_metrics(
            &mut payment,
            at,
            &[award],
            history.enrollment.id,
            award.account,
        )
        .unwrap();
        assert!(payment.contains(&(at, "public.payment", 25, "base-units")));
        assert!(payment.contains(&(at, "public.payment-unlock", 26, "height")));
        assert_eq!(
            payment_metrics(
                &mut payment,
                at,
                &[award, award],
                history.enrollment.id,
                award.account
            ),
            Err(Code::Unverified)
        );
        // A vested award is one event per part at increasing heights.
        let parts: Vec<_> = [6, 3, 3, 3, 3, 3, 4]
            .into_iter()
            .zip(0..)
            .map(|(amount, step)| nacre_ledger::WalletEvent {
                amount,
                unlock: Some(26 + 2016 + step * 4383),
                ..award
            })
            .collect();
        assert_eq!(parts.len(), 7);
        let mut payment = Vec::new();
        payment_metrics(
            &mut payment,
            at,
            &parts,
            history.enrollment.id,
            award.account,
        )
        .unwrap();
        assert!(payment.contains(&(at, "public.payment", 25, "base-units")));
        assert!(payment.contains(&(at, "public.payment-unlock", 26 + 2016, "height")));
        let mut reversed = parts.clone();
        reversed.reverse();
        let mut eight = parts.clone();
        eight.push(nacre_ledger::WalletEvent {
            unlock: Some(u64::MAX),
            ..award
        });
        let mut other = parts.clone();
        other[3].account = [5; 32];
        for events in [reversed, eight, other] {
            assert_eq!(
                payment_metrics(
                    &mut Vec::new(),
                    at,
                    &events,
                    history.enrollment.id,
                    award.account
                ),
                Err(Code::Unverified)
            );
        }

        stage_to(&mut node, genesis.block_id, [5; 32], 2);
        node.follow([]).unwrap();
        let pin = node.read(Select::Head).unwrap();
        let evidence = recorded_evidence(&pin, &history, Some(&outcome)).unwrap();
        let rows = result_metrics(&pin, history.enrollment.id, None, evidence, &mut 1).unwrap();
        let rows: Vec<_> = rows
            .iter()
            .map(|(at, name, value, unit)| (*at, name.as_str(), *value, *unit))
            .collect();
        assert!(rows.contains(&(pin.at(), "measured.available", 0, "boolean")));
        assert!(rows.contains(&(at, "reversed", 1, "boolean")));
        assert!(
            !rows
                .iter()
                .any(|row| row.1 == "omitted" || row.1 == "measured.gain")
        );
    }

    fn check_attempt_history() {
        let archives = TestTree::new();
        let mut node = node(&archives.0.join("attempt-history"), Source(true));
        let key = HybridSecretKey::from_seeds(&[71; 32], &[72; 32]).unwrap();
        let author = account(&key);
        let genesis = node.tip().release;
        let model = node.model().unwrap();
        let edit = fixture_edit(model.manifest(), &["norm.weight"], 0, false);
        let expected = fixture_edit(model.manifest(), &["norm.weight"], 0, true);
        let registration = sign_registration(&node, 1, &key, None, &key, &edit);
        let omitted = sign_registration(&node, 1, &key, Some(genesis.point.model), &key, &expected);
        let reversed = registration.opening.commit;
        let omitted = omitted.opening.commit;
        stage_registrations(&mut node, author, &[&registration]);
        node.follow([]).unwrap();
        let old = node.read(Select::Head).unwrap().at();
        assert_eq!(
            node.read(Select::Head)
                .unwrap()
                .registration(reversed, &mut 1)
                .unwrap()
                .attempt,
            TrainingResult::Live
        );
        stage_to(&mut node, genesis.block_id, [0x72; 32], 2);
        node.follow([]).unwrap();
        let at = node.read(Select::Head).unwrap().at();
        let selected = node.read(Select::Height(1)).unwrap().at();
        assert_ne!(selected, old);
        let observation = AttemptObservation {
            author,
            payer: author,
            omitted_at: Some(selected),
            reversed_at: None,
        };
        let pin = node.read(Select::Head).unwrap();
        assert_eq!(
            check_observation(
                &pin,
                AttemptObservation {
                    omitted_at: Some(old),
                    ..observation
                },
                &mut 1,
            ),
            Err(Code::Unverified)
        );
        assert_eq!(
            check_observation(
                &pin,
                AttemptObservation {
                    omitted_at: None,
                    reversed_at: Some(At {
                        height: at.height + 1,
                        ..old
                    }),
                    ..observation
                },
                &mut 0,
            ),
            Ok(())
        );
        assert_eq!(
            check_observation(
                &pin,
                AttemptObservation {
                    reversed_at: Some(selected),
                    ..observation
                },
                &mut 2,
            ),
            Err(Code::Unverified)
        );

        let data = TestTree::new();
        let config = TestTree::new();
        let policy = format!(
            r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{},"fork":{},"operations":{READS}}},{{"principal":"bob","client":"cli","network":{},"fork":{},"operations":{READS}}}]}}"#,
            at.network, at.fork, at.network, at.fork,
        );
        let net = Net::new(at.network, at.fork).unwrap();
        let (root, mut auth) = agent_test_auth(&data.0, &config.0, net, policy.as_bytes());
        auth.set_test_clock(|| 1_000);
        let [alice, bob] = ["alice", "bob"].map(|principal| {
            agent_test_handle(
                &root,
                &mut auth,
                Invoker {
                    principal,
                    client: Client::Cli,
                },
                READS,
            )
        });
        let allowance = Arc::new(AtomicU64::new(u64::MAX));
        let owner = Outcomes::new(
            node,
            {
                let allowance = allowance.clone();
                move |_| Ok(allowance.load(Ordering::Relaxed))
            },
            move |principal, domain, account| {
                Ok(principal == "alice" && domain == net && account == author)
            },
        )
        .unwrap()
        .with_attempt_history(move |_, snapshot, commit| {
            if snapshot.head != at {
                return Err(Code::Unavailable);
            }
            if commit == omitted {
                Ok(Some(observation))
            } else if commit == reversed {
                Ok(Some(AttemptObservation {
                    omitted_at: None,
                    reversed_at: Some(old),
                    ..observation
                }))
            } else {
                Ok(None)
            }
        });
        let admission = Admission::new(
            auth,
            Journal::open(&root).unwrap(),
            owner,
            Hosting::Standalone,
        );
        let call =
            |op, bearer, query: &str| agent_test_http(&admission, op, bearer, query.as_bytes());
        let query = |id, limit, token: Option<&str>| {
            let token = token.map_or(String::new(), |token| format!(r#", "cursor":"{token}""#));
            format!(r#"{{"commit":"{}","limit":{limit}{token}}}"#, hex(id))
        };
        let parent = |id| {
            call(
                PARENT,
                &alice,
                &format!(r#"{{"commit":"{}","source":{HEAD}}}"#, hex(id)),
            )
        };
        expect(parent(omitted), Code::NotFound);
        expect(parent(reversed), Code::NotFound);
        expect(
            call(RESULTS, &alice, &query([0xee; 32], 1, None)),
            Code::NotFound,
        );
        expect(
            call(RESULTS, &bob, &query(reversed, 1, None)),
            Code::PermissionDenied,
        );
        for (id, name, witness) in [(omitted, "omitted", selected), (reversed, "reversed", old)] {
            let page = call(RESULTS, &alice, &query(id, PAGE_MAX, None)).unwrap();
            assert_eq!(items(&page).len(), 5);
            assert_eq!(
                metric(&page, name).get("at"),
                Some(&branch::at_value(witness))
            );
            assert_eq!(metric(&page, name).get("value"), Some(&decimal(1)));
            assert_eq!(
                metric(&page, "private-attempt-evidence-available").get("value"),
                Some(&decimal(1))
            );
        }
        let first = query(reversed, 1, None);
        // Two indexed lookups, one ancestry check and two metric rows.
        allowance.store(4, Ordering::Relaxed);
        expect(call(RESULTS, &alice, &first), Code::LimitExceeded);
        allowance.store(5, Ordering::Relaxed);
        let page = call(RESULTS, &alice, &first).unwrap();
        allowance.store(6, Ordering::Relaxed);
        assert_eq!(call(RESULTS, &alice, &first).unwrap(), page);
        allowance.store(u64::MAX, Ordering::Relaxed);
        let continuation = query(reversed, PAGE_MAX, Some(cursor(&page)));
        let remaining = call(RESULTS, &alice, &continuation).unwrap();
        expect(call(RESULTS, &bob, &continuation), Code::StaleCursor);
        admission
            .update(|_, owner| {
                let node: &mut Node = owner.coordinator_mut().unwrap();
                stage_to(node, at.block_id, [0x72; 32], 1);
                node.follow([]).unwrap();
            })
            .unwrap();
        assert_eq!(call(RESULTS, &alice, &continuation).unwrap(), remaining);
        expect(call(RESULTS, &alice, &first), Code::Unavailable);
    }

    #[test]
    fn pilot_checked_participant_reads() {
        let archives = TestTree::new();
        let path = archives.0.join("participants");
        use nacre_codec::{Encode, HashContext, h};
        use nacre_ledger::AuthRule;

        let table = ParameterTable::private_tiny()
            .with_values(&[(6, "InitialWork", 1), (7, "Maturity", 25)])
            .unwrap();
        let mut node = node_with_table(&path, Source(true), &table);
        let key = nacre_crypto::HybridSecretKey::from_seeds(&[19; 32], &[20; 32]).unwrap();
        let sponsor_key = nacre_crypto::HybridSecretKey::from_seeds(&[21; 32], &[22; 32]).unwrap();
        let sponsor = h(
            HashContext::Account,
            &AuthRule::Single(Box::new(sponsor_key.public_key().unwrap())).encode_to_vec(),
        );
        let (one, first, author) = stage_registration(&mut node, &key, None, &sponsor_key);
        assert!(matches!(
            node.parent_status(first, None),
            Err(Failure::NotFound)
        ));
        node.follow([]).unwrap();

        let at = node.read(Select::Head).unwrap().at();
        let data = TestTree::new();
        let config = TestTree::new();
        let policy = format!(
            r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{},"fork":{},"operations":{READS}}},{{"principal":"bob","client":"cli","network":{},"fork":{},"operations":{READS}}}]}}"#,
            at.network, at.fork, at.network, at.fork,
        );
        let net = Net::new(at.network, at.fork).unwrap();
        let (root, mut auth) = agent_test_auth(&data.0, &config.0, net, policy.as_bytes());
        auth.set_test_clock(|| 1_000);
        let alice = agent_test_handle(
            &root,
            &mut auth,
            Invoker {
                principal: "alice",
                client: Client::Cli,
            },
            READS,
        );
        let bob = agent_test_handle(
            &root,
            &mut auth,
            Invoker {
                principal: "bob",
                client: Client::Cli,
            },
            READS,
        );
        let allowance = Arc::new(AtomicU64::new(u64::MAX));
        let owner = Outcomes::new(
            node,
            {
                let allowance = allowance.clone();
                move |_| Ok(allowance.load(Ordering::Relaxed))
            },
            move |principal, domain, account| {
                Ok(domain == net
                    && ((principal == "alice" && account == author)
                        || (principal == "bob" && account == sponsor)))
            },
        )
        .unwrap();
        let admission = Admission::new(
            auth,
            Journal::open(&root).unwrap(),
            owner,
            Hosting::Standalone,
        );
        let call =
            |op, bearer, json: &str| agent_test_http(&admission, op, bearer, json.as_bytes());
        let parent = |id, source: &str| {
            call(
                PARENT,
                &alice,
                &format!(r#"{{"commit":"{}","source":{source}}}"#, hex(id)),
            )
        };
        let query = |field, id, limit, token: Option<&str>| {
            let token = token.map_or(String::new(), |token| format!(r#", "cursor":"{token}""#));
            format!(r#"{{"{field}":"{}","limit":{limit}{token}}}"#, hex(id))
        };

        let live = parent(first, HEAD).unwrap();
        assert_eq!(live.get("author"), Some(&hash(author)));
        assert_eq!(live.get("payer"), Some(&hash(author)));
        assert_eq!(live.get("burn"), Some(&decimal(0)));
        assert_eq!(live.get("registered"), Some(&decimal(1)));
        assert_eq!(live.get("attempt"), Some(&label("live")));
        assert_eq!(live.get("occupied"), Some(&Value::Bool(true)));
        assert_eq!(live.get("link"), Some(&label("independent")));
        assert_eq!(live.get("observed"), Some(&Value::Null));
        for n in [0, 1, 2] {
            allowance.store(n, Ordering::Relaxed);
            if n == 0 {
                expect(parent(first, HEAD), Code::LimitExceeded);
            } else {
                assert_eq!(parent(first, HEAD).unwrap(), live);
            }
        }
        allowance.store(u64::MAX, Ordering::Relaxed);

        let (twenty_five, second_block, second) = admission
            .update(|_, owner| {
                let node: &mut Node = owner.coordinator_mut().unwrap();
                let twenty_five = stage_to(node, one, sponsor, 24);
                node.follow([]).unwrap();
                let (second_block, second, same) = stage_registration(
                    node,
                    &key,
                    Some(node.tip().release.point.model),
                    &sponsor_key,
                );
                assert_eq!(same, author);
                (twenty_five, second_block, second)
            })
            .unwrap();
        assert_eq!(
            parent(first, HEAD).unwrap().get("attempt"),
            Some(&label("forfeited"))
        );
        expect(parent(second, HEAD), Code::NotFound);
        admission
            .update(|_, owner| {
                owner
                    .coordinator_mut::<Source, Fixture>()
                    .unwrap()
                    .follow([])
                    .unwrap();
            })
            .unwrap();
        let conditional = parent(second, HEAD).unwrap();
        assert_eq!(conditional.get("link"), Some(&label("waiting")));
        assert_eq!(conditional.get("due"), Some(&decimal(42)));

        assert_eq!(conditional.get("payer"), Some(&hash(sponsor)));
        assert_eq!(conditional.get("burn"), Some(&decimal(1100)));
        assert_eq!(conditional.get("registered"), Some(&decimal(26)));
        let sponsor_edits = call(EDITS, &bob, &query("account", sponsor, 1, None)).unwrap();
        assert_eq!(items(&sponsor_edits)[0].get("amount"), Some(&decimal(1100)));
        assert_eq!(items(&sponsor_edits)[0].get("id"), Some(&hash(second)));
        let sponsor_results =
            call(RESULTS, &bob, &query("commit", second, PAGE_MAX, None)).unwrap();
        assert!(items(&sponsor_results).iter().any(|metric| {
            metric.get("name") == Some(&label("registration-burn"))
                && metric.get("value") == Some(&decimal(1100))
        }));

        let edit_query = query("account", author, 1, None);
        let result_query = query("commit", first, 1, None);
        for (op, input, demand) in [(EDITS, &edit_query, 3), (RESULTS, &result_query, 5)] {
            expect(call(op, &bob, input), Code::PermissionDenied);
            allowance.store(demand - 1, Ordering::Relaxed);
            expect(call(op, &alice, input), Code::LimitExceeded);
            allowance.store(demand, Ordering::Relaxed);
            let page = call(op, &alice, input).unwrap();
            allowance.store(demand + 1, Ordering::Relaxed);
            assert_eq!(call(op, &alice, input).unwrap(), page);
        }
        allowance.store(u64::MAX, Ordering::Relaxed);
        let edits = call(EDITS, &alice, &edit_query).unwrap();
        assert_eq!(items(&edits)[0].get("id"), Some(&hash(first)));
        assert_eq!(items(&edits)[0].get("kind"), Some(&label("forfeited")));
        let edit_next = query("account", author, 1, Some(cursor(&edits)));
        let results = call(RESULTS, &alice, &result_query).unwrap();
        let result_next = query("commit", first, PAGE_MAX, Some(cursor(&results)));
        let next_edits = call(EDITS, &alice, &edit_next).unwrap();
        assert_eq!(items(&next_edits)[0].get("id"), Some(&hash(second)));
        let next_results = call(RESULTS, &alice, &result_next).unwrap();
        let finalized = metric(&next_results, "finalized-height");
        assert_eq!(finalized.get("value"), Some(&decimal(2)));
        assert_eq!(
            finalized.get("at").and_then(|at| at.get("height")),
            Some(&decimal(2))
        );
        assert_eq!(
            metric(&next_results, "omission-evidence-available").get("value"),
            Some(&decimal(1))
        );
        assert_eq!(
            metric(&next_results, "omitted")
                .get("at")
                .and_then(|at| at.get("height")),
            Some(&decimal(18))
        );
        expect(call(EDITS, &bob, &edit_next), Code::StaleCursor);
        expect(call(RESULTS, &bob, &result_next), Code::StaleCursor);
        expect(
            call(
                RESULTS,
                &alice,
                &query("commit", second, 1, Some(cursor(&results))),
            ),
            Code::StaleCursor,
        );
        admission
            .update(|_, owner| {
                let node = owner.coordinator_mut::<Source, Fixture>().unwrap();
                stage_to(node, second_block, [1; 32], 1);
                node.follow([]).unwrap();
            })
            .unwrap();
        assert_eq!(call(EDITS, &alice, &edit_next).unwrap(), next_edits);
        assert_eq!(call(RESULTS, &alice, &result_next).unwrap(), next_results);

        admission
            .update(|_, owner| {
                let node = owner.coordinator_mut::<Source, Fixture>().unwrap();
                stage_to(node, twenty_five, [2; 32], 3);
                node.follow([]).unwrap();
            })
            .unwrap();
        expect(parent(second, HEAD), Code::NotFound);
        expect(call(EDITS, &alice, &edit_next), Code::StaleCursor);
        expect(call(RESULTS, &alice, &result_next), Code::StaleCursor);
        assert_eq!(items(&call(EDITS, &alice, &edit_query).unwrap()).len(), 1);
        admission
            .update(|_, owner| {
                let node = owner.coordinator_mut::<Source, Fixture>().unwrap();
                stage_to(node, second_block, [1; 32], 17);
                node.follow([]).unwrap();
            })
            .unwrap();
        assert_eq!(
            parent(second, r#"{"height":"41"}"#).unwrap().get("link"),
            Some(&label("waiting"))
        );
        assert_eq!(
            parent(second, r#"{"height":"42"}"#).unwrap().get("link"),
            Some(&label("matched"))
        );
        assert_eq!(
            parent(second, HEAD).unwrap().get("attempt"),
            Some(&label("forfeited"))
        );
        let expected = parent(second, HEAD).unwrap();
        drop(admission);
        let reopened = node_with_table(&path, Source(false), &table);
        let pin = reopened.read(Select::Head).unwrap();
        assert_eq!(
            parent_value(pin.registration(second, &mut 1).unwrap()),
            expected
        );
        let rows = pin.account_registrations(author, 0, 2, &mut 3).unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| row.registration.id)
                .collect::<Vec<_>>(),
            [first, second]
        );
    }

    #[test]
    fn pilot_metrics_checked_outcomes() {
        check_attempt_history();
        pilot_checked_participant_reads();
        check_chained_landings();
        let archives = TestTree::new();
        let a_path = archives.0.join("a");
        let b_path = archives.0.join("b");
        let mut a = node(&a_path, Source(true));
        let genesis = a.tip().release.block_id;
        let seventeen = stage_to(&mut a, genesis, [1; 32], 17);
        a.follow([]).unwrap();
        let demand = read_budgets(&a);

        let at = a.read(Select::Head).unwrap().at();
        let data = TestTree::new();
        let config = TestTree::new();
        let policy = format!(
            r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{},"fork":{},"operations":{READS}}},{{"principal":"bob","client":"cli","network":{},"fork":{},"operations":["chain/trials"]}}]}}"#,
            at.network, at.fork, at.network, at.fork
        );
        let (root, mut auth) = agent_test_auth(
            &data.0,
            &config.0,
            Net::new(at.network, at.fork).unwrap(),
            policy.as_bytes(),
        );
        auth.set_test_clock(|| 1_000);
        let handle = |auth: &mut _, principal, reads| {
            agent_test_handle(
                &root,
                auth,
                Invoker {
                    principal,
                    client: Client::Cli,
                },
                reads,
            )
        };
        let alice = handle(&mut auth, "alice", READS);
        let bob = handle(&mut auth, "bob", r#"["chain/trials"]"#);
        let allowance = Arc::new(AtomicU64::new(u64::MAX));
        let owner = Outcomes::new(
            a,
            {
                let allowance = allowance.clone();
                move |_| Ok(allowance.load(Ordering::Relaxed))
            },
            |principal, _, account| Ok(principal == "alice" && account == [0xab; 32]),
        )
        .unwrap();
        let admission = Admission::new(
            auth,
            Journal::open(&root).unwrap(),
            owner,
            Hosting::Standalone,
        );
        let call =
            |op, bearer, json: &str| agent_test_http(&admission, op, bearer, json.as_bytes());
        let trials = |query: &str| call(TRIALS, &alice, query);
        let update = |work: fn(&mut Node)| {
            admission
                .update(|_, owner| work(owner.coordinator_mut().unwrap()))
                .unwrap();
        };

        let codec = OperationCodec::new(TRIALS).unwrap();
        for (limit, passes) in [
            (PAGE_MIN - 1, false),
            (PAGE_MIN, true),
            (PAGE_MIN + 1, true),
            (PAGE_MAX - 1, true),
            (PAGE_MAX, true),
            (PAGE_MAX + 1, false),
        ] {
            let query = request(HEAD, limit, None);
            if passes {
                assert_eq!(items(&trials(&query).unwrap()).len(), limit.min(17));
            } else {
                expect(trials(&query), Code::InvalidArgument);
            }
        }
        for (bytes, result) in [
            (JSON_BYTES - 1, Ok(())),
            (JSON_BYTES, Ok(())),
            (JSON_BYTES + 1, Err(Code::TooLarge)),
        ] {
            assert_eq!(check_size(bytes), result);
        }
        assert!(items(&trials(&request(r#"{"height":"0"}"#, 1, None)).unwrap()).is_empty());
        let short = request(HEAD, 2, None);
        allowance.store(demand - 1, Ordering::Relaxed);
        expect(trials(&short), Code::LimitExceeded);
        allowance.store(demand, Ordering::Relaxed);
        let first = trials(&short).unwrap();
        allowance.store(demand + 1, Ordering::Relaxed);
        assert_eq!(trials(&short).unwrap(), first);
        allowance.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(items(&first).iter().map(start).collect::<Vec<_>>(), [1, 2]);
        let cursor = first.get("next_cursor").unwrap().as_str().unwrap();
        let continuation = request(HEAD, PAGE_MAX, Some(cursor));
        expect(call(TRIALS, &bob, &continuation), Code::StaleCursor);
        for token in [&cursor[..cursor.len() - 1], &format!("{cursor}a")] {
            expect(
                trials(&request(HEAD, PAGE_MAX, Some(token))),
                Code::StaleCursor,
            );
        }
        for len in [TEXT_BYTES - 1, TEXT_BYTES, TEXT_BYTES + 1] {
            let query = request(HEAD, PAGE_MAX, Some(&"a".repeat(len)));
            if len > TEXT_BYTES {
                assert_eq!(codec.decode_request(query.as_bytes()), Err(Code::TooLarge));
            } else {
                codec.decode_request(query.as_bytes()).unwrap();
                expect(trials(&query), Code::StaleCursor);
            }
        }
        expect(
            trials(&request(r#"{"height":"16"}"#, 1, Some(cursor))),
            Code::StaleCursor,
        );

        let id = "ab".repeat(32);
        let result_query = format!(r#"{{"commit":"{id}"}}"#);
        let edits_query = format!(r#"{{"account":"{id}"}}"#);
        let parent_query = format!(r#"{{"commit":"{id}","source":{HEAD}}}"#);
        expect(call(PARENT, &alice, &parent_query), Code::NotFound);
        expect(
            call(
                PARENT,
                &alice,
                &parent_query.replace(HEAD, r#"{"height":"0"}"#),
            ),
            Code::NotFound,
        );
        expect(
            call(
                PARENT,
                &alice,
                &parent_query.replace(HEAD, r#"{"height":"18"}"#),
            ),
            Code::NotFound,
        );
        expect(
            call(PARENT, &alice, &parent_query.replace(&id, "ab")),
            Code::InvalidArgument,
        );
        expect(call(RESULTS, &alice, &result_query), Code::Unavailable);
        assert!(items(&call(EDITS, &alice, &edits_query).unwrap()).is_empty());
        expect(call(RESULTS, &bob, &result_query), Code::PermissionDenied);
        expect(call(EDITS, &bob, &edits_query), Code::PermissionDenied);

        // A staged block and an append both preserve earlier pages.
        let eighteen = admission
            .update(|_, owner| {
                let a: &mut Node = owner.coordinator_mut().unwrap();
                a.stage_fixture_payment(seventeen, [1; 32]).unwrap()
            })
            .unwrap();
        assert_eq!(trials(&short).unwrap(), first);
        let all_trials = request(HEAD, PAGE_MAX, None);
        let admitted = admission
            .admit(
                Caller::Bearer {
                    invoking: Invoker {
                        principal: "alice",
                        client: Client::Cli,
                    },
                    secret: &alice,
                },
                TRIALS,
                all_trials.as_bytes(),
                Attempt::Read,
            )
            .unwrap();
        update(|a| {
            a.follow([]).unwrap();
        });
        let before_append = admitted
            .execute(|owner, plan, input| owner.host.page(owner, plan, &input))
            .unwrap();
        assert_eq!(items(&before_append).first().map(start), Some(1));
        assert_eq!(
            items(&trials(&all_trials).unwrap()).first().map(start),
            Some(2)
        );
        for height in [17, 18, 19] {
            if height == 19 {
                update(|a| {
                    let parent = a.tip().release.block_id;
                    stage_to(a, parent, [1; 32], 1);
                    a.follow([]).unwrap();
                });
            }
            let query = request(&format!(r#"{{"height":"{height}"}}"#), PAGE_MAX, None);
            let page = trials(&query).unwrap();
            admission
                .update(|_, owner| {
                    check_deadlines(
                        owner.coordinator_mut().unwrap(),
                        &page,
                        height,
                        (height - 16).max(1),
                    )
                })
                .unwrap();
        }
        let rest = trials(&continuation).unwrap();
        assert_eq!(
            items(&rest).iter().map(start).collect::<Vec<_>>(),
            (3..=17).collect::<Vec<_>>()
        );
        assert_eq!(rest.get("next_cursor"), Some(&Value::Null));

        // Replacing a checked suffix expires the cursor and selects new anchors.
        admission
            .update(|_, owner| {
                let a: &mut Node = owner.coordinator_mut().unwrap();
                let common = a.read(Select::Height(16)).unwrap().at().block_id;
                let replacement = stage_to(a, common, [2; 32], 4);
                a.follow([]).unwrap();
                assert_eq!(a.tip().release.block_id, replacement);
                assert_ne!(a.read(Select::Height(18)).unwrap().at().block_id, eighteen);
            })
            .unwrap();
        expect(trials(&continuation), Code::StaleCursor);

        // The authoritative pin moves only at the 24th checked descendant.
        admission
            .update(|_, owner| {
                let a: &mut Node = owner.coordinator_mut().unwrap();
                let parent = a.tip().release.block_id;
                stage_to(a, parent, [2; 32], 21);
                a.follow([]).unwrap();
                for (height, pinned) in [(41, 17), (42, 18), (43, 19)] {
                    if height != 41 {
                        let parent = a.tip().release.block_id;
                        stage_to(a, parent, [2; 32], 1);
                        a.follow([]).unwrap();
                    }
                    assert_eq!(a.tip().release.point.height, height);
                    let origin = a.read(Select::Height(pinned)).unwrap().at().block_id;
                    assert_eq!(a.checkpoint(), (pinned, origin));
                }
            })
            .unwrap();

        let last = trials(&request(HEAD, PAGE_MAX, None)).unwrap();
        let mut b = node(&b_path, Source(true));
        admission
            .update(|_, owner| {
                let a: &mut Node = owner.coordinator_mut().unwrap();
                replay_prefix(a, &mut b, 43);
            })
            .unwrap();
        drop(b);
        drop(admission);

        let pager = Pager::new().unwrap();
        let query = codec
            .decode_request(request(HEAD, PAGE_MAX, None).as_bytes())
            .unwrap();
        let reopened = |path| {
            let node = node(path, Source(false));
            let page = pager
                .page("alice", &codec, &query, &node, |pin, offset, count| {
                    trial_page(pin, offset, count, &mut { u64::MAX })
                })
                .unwrap()
                .into_value();
            check_deadlines(&node, &page, 43, 27);
            let tip = node.tip();
            (
                tip.release,
                page,
                node.checkpoint(),
                tip.ledger.state().hash(),
            )
        };
        let a = reopened(&a_path);
        let b = reopened(&b_path);
        assert_eq!(a, b);
        assert_eq!(a.1, last);
    }
}
