//! Provider lifecycle, repricing and request consent
//! (13:348-354, 14 §§1-3).
//!
//! While 09 §5 disables `nacre-infer/1`, shared admission refuses
//! serve/start, serve/set-price and serve/request with unsupported before
//! any of these checks. Only a fixture that simulates the enabled
//! profile reaches them. Prices need the host's exact consent.
//! A request needs a tab grant, the quote's prices within the
//! request maxima, a worst bill that fits the tab, the grant and the caller's
//! Budget, and explicit opt-in when 14 §3 protection is unavailable.
//! No owner here sends anything: a consented request stops at the absent
//! private transport. serve/stop releases the service and its model
//! store pin and keeps every obligation.
//!
//! Protection uses the shared band and deadline resolver. Under the founding
//! safety profile a default purchase is anchored at the checked tip and names
//! exactly the stable release of the configured wait, which the quote must
//! list. A recent release needs an explicit selection that this operation
//! does not carry, so it is refused rather than served by default.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Hash, List, Reader};
use nacre_crypto::Net;
use nacre_ledger::{
    AuthorityPolicy, DisputeFilingPlan, DisputeFilingPreview, Ledger, LedgerKey, LedgerLeaf,
    announcement_view, service_cost,
};
use nacre_order::node::{At, BranchSnapshot, Failure, ReadPin, Select, ServiceBand as Band};
use nacre_store::Release;

use super::{Provider, Running, Started};
use crate::local::{
    admit::{Authorized, Check, Hosting, Identity, JobBinding},
    branch::{hash, read_code},
    codec::Value,
    daemon::{Node, object},
    fees,
    head::Intent,
    jobs::Caps,
    journal::{Budget, Debit, GrantId},
    manifest::schema::Code,
    objects::Reference,
    registry::Start,
    serve_reads::{Dropped, check_quote, service_value},
    service_dispute::{anchor, checked_band},
    source::install,
    spend::{Limits, Service},
    stable, tabs,
    units::{BaseAmount, BudgetExpiry, WorkHeight},
};

#[cfg(test)]
use super::super::stable::Profile;

type Result<T> = std::result::Result<T, Code>;

pub(in crate::local) const START: &str = "serve/start";
pub(in crate::local) const STOP: &str = "serve/stop";
pub(in crate::local) const PRICE: &str = "serve/set-price";
pub(in crate::local) const REQUEST: &str = "serve/request";

/// Prompt plus requested output that a v1 positional proof can cover
/// (14 §3).
pub(in crate::local) const PROTECTED_IDS: usize = 32_768;

/// The admitted terms of one provider control or request.
#[derive(Debug, Eq, PartialEq)]
pub(in crate::local) enum Plan {
    Start {
        principal: String,
        account: Hash,
        release: Release,
        prices: [u128; 2],
        at: At,
        branch: BranchSnapshot,
    },
    Price {
        prices: [u128; 2],
    },
    Request {
        tab: Hash,
        seq: u64,
        request: Hash,
        quote: Hash,
        at: At,
        worst: u128,
        protected: bool,
        /// The requested Release and its service anchor S.
        release: Release,
        anchor: At,
        /// The protection band and the last filing height it allows.
        band: Option<Band>,
        deadline: Option<u64>,
        filing: Option<DisputeFilingPreview>,
    },
    /// An external check by the one consented checker.
    Check {
        checker: Hash,
        evidence: Hash,
        /// The checker payment's transaction ID for serve/paid-check.
        payment: Option<Hash>,
        at: At,
    },
}

/// The Request fields consent checks need, read with the object codec's
/// bounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::local) struct RequestView {
    pub(in crate::local) net: Net,
    pub(in crate::local) tab: Hash,
    pub(in crate::local) seq: u64,
    pub(in crate::local) owner: Hash,
    pub(in crate::local) epoch: u64,
    pub(in crate::local) anchor: Hash,
    pub(in crate::local) release: Release,
    pub(in crate::local) quote: Hash,
    pub(in crate::local) prompt: usize,
    pub(in crate::local) limit: usize,
    pub(in crate::local) maxima: [u128; 2],
}

fn invalid<E>(_: E) -> Code {
    Code::InvalidArgument
}

/// Read a complete 14 §3 Request. Every prompt ID must be in the 01
/// vocabulary and the prompt plus max_tokens must fit the context.
pub(in crate::local) fn read_request(bytes: &[u8]) -> Result<RequestView> {
    let mut r = Reader::new(bytes);
    if u16::decode(&mut r).map_err(invalid)? != 1 {
        return Err(Code::InvalidArgument);
    }
    let net = Net::new(
        u32::decode(&mut r).map_err(invalid)?,
        u32::decode(&mut r).map_err(invalid)?,
    )
    .map_err(invalid)?;
    let tab = Hash::decode(&mut r).map_err(invalid)?;
    let seq = u64::decode(&mut r).map_err(invalid)?;
    let owner = Hash::decode(&mut r).map_err(invalid)?;
    let epoch = u64::decode(&mut r).map_err(invalid)?;
    let anchor = Hash::decode(&mut r).map_err(invalid)?;
    let release = Release::decode_from(&mut r).map_err(invalid)?;
    let quote = Hash::decode(&mut r).map_err(invalid)?;
    let prompt = List::<u32, { nacre_scorer::T }>::decode(&mut r).map_err(invalid)?;
    Option::<Hash>::decode(&mut r).map_err(invalid)?;
    let limit = u32::decode(&mut r).map_err(invalid)? as usize;
    let maxima = [
        u128::decode(&mut r).map_err(invalid)?,
        u128::decode(&mut r).map_err(invalid)?,
    ];
    let prompt = prompt.as_slice();
    if r.remaining() != 0
        || seq == 0
        || prompt.is_empty()
        || limit == 0
        || prompt.len() + limit > nacre_scorer::T
        || prompt.iter().any(|&id| id as usize >= nacre_scorer::V)
    {
        return Err(Code::InvalidArgument);
    }
    Ok(RequestView {
        net,
        tab,
        seq,
        owner,
        epoch,
        anchor,
        release,
        quote,
        prompt: prompt.len(),
        limit,
        maxima,
    })
}

/// 14 §3 protection for a request served at anchor height `anchor` while
/// this node's head is `head`, on earlier networks: every quoted Release R
/// has R ≤ S < R + 16, a filing after the head can still land by R + 16 for
/// the requested Release, and the prompt plus max_tokens is at most 32768
/// IDs.
#[cfg(test)]
pub(in crate::local) fn protected(
    releases: &[Release],
    requested: &Release,
    anchor: u64,
    head: u64,
    span: usize,
) -> bool {
    let all = stable::Eligible::through(anchor);
    let market = Market {
        profile: Profile::Legacy,
        eligible: &all,
        wait: stable::Wait::DEFAULT,
    };
    market
        .protection(releases, requested, anchor, head, span)
        .protected
}

/// The protection of one request: the band and deadline of the requested
/// Release at S, and whether every listed Release is in a band.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::local) struct Protection {
    pub(in crate::local) band: Option<Band>,
    pub(in crate::local) deadline: Option<u64>,
    pub(in crate::local) protected: bool,
}

fn protection(
    releases: &[Release],
    requested: &Release,
    head: u64,
    span: usize,
    resolve: impl Fn(&Release) -> Result<Option<(Band, u64)>>,
) -> Result<Protection> {
    let mut listed = true;
    let mut selected = None;
    for release in releases {
        let band = resolve(release)?;
        listed &= band.is_some();
        if release == requested {
            selected = band;
        }
    }
    let (band, deadline) = selected.unzip();
    Ok(Protection {
        band,
        deadline,
        protected: span <= PROTECTED_IDS && listed && deadline.is_some_and(|last| head < last),
    })
}

/// The service rules a request is reviewed under: the network's bands,
/// eligibility as known at the anchor and the client's configured wait.
#[cfg(test)]
pub(in crate::local) struct Market<'a> {
    pub(in crate::local) profile: Profile,
    pub(in crate::local) eligible: &'a stable::Eligible,
    pub(in crate::local) wait: stable::Wait,
}

#[cfg(test)]
impl Market<'_> {
    /// The one band and deadline resolver applied to a quote and request
    /// at service anchor `anchor`, with the next filing after `head`.
    pub(in crate::local) fn protection(
        &self,
        releases: &[Release],
        requested: &Release,
        anchor: u64,
        head: u64,
        span: usize,
    ) -> Protection {
        protection(releases, requested, head, span, |release| {
            let r = release.point.height;
            Ok(stable::band(self.profile, self.eligible, anchor, r)
                .and_then(|band| stable::deadline(band, anchor, r).map(|height| (band, height))))
        })
        .unwrap()
    }

    /// The consent decision for a new purchase. Under the founding profile
    /// it is anchored at the checked tip and names exactly the stable
    /// release of the configured wait; any other choice needs an explicit
    /// selection this operation does not carry. Failed protection needs the
    /// separate explicit unprotected consent and never changes the Release.
    pub(in crate::local) fn decide(
        &self,
        releases: &[Release],
        requested: &Release,
        anchor: At,
        head: At,
        span: usize,
        unprotected: bool,
    ) -> Result<Protection> {
        if self.profile == Profile::Founding {
            if anchor != head {
                return Err(Code::StaleReference);
            }
            let selected = stable::stable_height(self.eligible, anchor.height, self.wait)
                .map_err(|unavailable| unavailable.reason.code())?;
            if requested.point.height != selected {
                return Err(Code::InvalidArgument);
            }
        }
        let protection = self.protection(releases, requested, anchor.height, head.height, span);
        if !protection.protected && !unprotected {
            return Err(Code::InvalidArgument);
        }
        Ok(protection)
    }
}

/// Each check of a quote that checked discovery would drop, as a refusal.
fn dropped(reason: Dropped) -> Code {
    match reason {
        Dropped::Malformed => Code::InvalidArgument,
        Dropped::Domain => Code::WrongBranch,
        Dropped::Inactive | Dropped::Signature => Code::Unverified,
        Dropped::StaleEpoch | Dropped::Branch => Code::StaleReference,
        Dropped::Expired => Code::Expired,
    }
}

fn signature_bytes(pin: &ReadPin<'_>) -> Result<usize> {
    Ok(AuthorityPolicy::from_table(pin.parameters())
        .map_err(|_| Code::Unverified)?
        .caps
        .sig_bytes)
}

pub(super) fn release_at(pin: &ReadPin<'_>, height: u64) -> std::result::Result<Release, Failure> {
    if height == pin.at().height {
        Ok(pin.release())
    } else {
        pin.ancestor_release(height)
    }
}

pub(super) fn branch_error(error: &Failure) -> Code {
    match error {
        Failure::WrongBranch | Failure::NotFound => Code::StaleReference,
        error => read_code(error),
    }
}

fn price_input(input: &Value) -> Result<[u128; 2]> {
    let price = input.get("price").ok_or(Code::InvalidArgument)?;
    let amount = |field| {
        price
            .get(field)
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)?
            .parse::<u128>()
            .map_err(invalid)
    };
    Ok([amount("price_in")?, amount("price_out")?])
}

/// A fixed provider or tab key has no session: Budget.key_id must be the
/// unused zero and Budget.account the delegated account.
fn fixed_key(budget: &Value, account: Hash) -> Result<()> {
    if !matches!(budget.get("key_id"), Some(Value::Integer(0)))
        || hash(budget, "account")? != account
    {
        return Err(Code::PermissionDenied);
    }
    Ok(())
}

fn spend_cap(budget: &Value) -> Result<u128> {
    budget
        .get("spend_cap")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?
        .parse()
        .map_err(invalid)
}

/// The exact Release on the selected branch at or below the head. A
/// release keeps the fork of its own height across a later split, so it is
/// compared with its exact checked ancestor rather than the head's domain.
fn checked_release(node: &Node, pin: &ReadPin<'_>, release: Release) -> Result<()> {
    let at = At::from(release);
    let head = pin.at();
    if at.network != head.network {
        return Err(Code::WrongBranch);
    }
    if at.height > head.height {
        return Err(Code::StaleReference);
    }
    let found = node
        .0
        .read_on(pin.snapshot(), Select::At(at))
        .map_err(|error| branch_error(&error))?;
    if found.release() != release {
        return Err(Code::StaleReference);
    }
    Ok(())
}

/// Check the exact provider or tab delegation and the consent of one
/// serve/start, serve/set-price or serve/request.
pub(in crate::local) fn authorize(
    node: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, Service>> {
    let Identity::Scoped { invoking, .. } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    match check.operation {
        START | PRICE => provider(node, check, invoking.principal),
        REQUEST => client(node, check, invoking.principal),
        _ => Err(Code::HumanActionRequired),
    }
}

fn provider(
    node: &Node,
    check: &Check<'_, (), Intent>,
    principal: &str,
) -> Result<Authorized<Intent, Service>> {
    let host = &node.19;
    let provider = host.provider()?.ok_or(Code::HumanActionRequired)?;
    let grant = host.operator_grant(principal, check.net)?;
    if hash(check.input, "account")? != provider.account {
        return Err(Code::PermissionDenied);
    }
    if let Some(budget) = check.input.get("budget") {
        fixed_key(budget, provider.account)?;
    }
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    let height = pin.at().height;
    if height >= grant.expiry {
        return Err(Code::Expired);
    }
    // Only an active record can quote or serve (14 §1). Registering is a
    // human action.
    if pin
        .ledger()
        .ledger()
        .active_provider(provider.account, height)
        .map_err(|_| Code::Unverified)?
        .is_none()
    {
        return Err(Code::HumanActionRequired);
    }
    // The host consents to the exact prices.
    let prices = price_input(check.input)?;
    if prices != provider.prices {
        return Err(Code::HumanActionRequired);
    }
    let plan = if check.operation == START {
        if host.running.as_ref().is_some_and(|running| {
            running.started.account == provider.account
                && authorized_state(node, &pin, &running.started).is_ok()
        }) {
            return Err(Code::Busy);
        }
        let reference = Reference::from_value(
            check.input.get("release").ok_or(Code::InvalidArgument)?,
            "Release",
        )?;
        let bytes = fees::imported(node.7.publisher(), principal, &pin, reference)?;
        let release = Release::decode(&bytes).map_err(invalid)?;
        checked_release(node, &pin, release)?;
        Plan::Start {
            principal: principal.to_owned(),
            account: provider.account,
            release,
            prices,
            at: pin.at(),
            branch: pin.snapshot(),
        }
    } else {
        // Only the running service of this provider account reprices.
        if !host.running.as_ref().is_some_and(|running| {
            running.started.account == provider.account
                && authorized_state(node, &pin, &running.started).is_ok()
        }) {
            return Err(Code::NotFound);
        }
        Plan::Price { prices }
    };
    Ok(Authorized {
        intent: Intent::Service(Box::new(plan)),
        authority: Service::Provider {
            account: provider.account,
            provider: grant.grant,
        },
        limits: Limits {
            grant: GrantId(grant.grant),
            caps: Budget {
                requests: grant.requests,
                amounts: Debit::default(),
            },
            expiry: Some(BudgetExpiry(WorkHeight::new(grant.expiry))),
        },
        debit: Debit::default(),
    })
}

/// The tab at `height` must be this provider's, unexpired and able to hold
/// `owed`.
fn tab_funds(ledger: &Ledger, tab: Hash, provider: Hash, height: u64, owed: u128) -> Result<()> {
    let Some(LedgerLeaf::Tab(open)) = ledger
        .get(&LedgerKey::Tab(tab))
        .map_err(|_| Code::Unverified)?
    else {
        return Err(Code::NotFound);
    };
    if open.body.provider != provider {
        return Err(Code::InvalidArgument);
    }
    if height >= open.body.expiry {
        return Err(Code::Expired);
    }
    if owed > open.body.deposit {
        return Err(Code::InsufficientFunds);
    }
    Ok(())
}

fn client(
    node: &Node,
    check: &Check<'_, (), Intent>,
    principal: &str,
) -> Result<Authorized<Intent, Service>> {
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    let head = pin.at();
    let request_ref = Reference::from_value(
        check.input.get("request").ok_or(Code::InvalidArgument)?,
        "Request",
    )?;
    let request_bytes = fees::imported(node.7.publisher(), principal, &pin, request_ref)?;
    let request = read_request(&request_bytes)?;
    let budget = check.input.get("budget").ok_or(Code::InvalidArgument)?;
    if !matches!(budget.get("key_id"), Some(Value::Integer(0))) {
        return Err(Code::PermissionDenied);
    }
    // The host's tab grant is the only delegation for this tab.
    let grant = node.19.tab_grant(principal, check.net, request.tab)?;
    fixed_key(budget, grant.account)?;
    tabs::consent(&grant, head.height)?;
    if request.net != check.net {
        return Err(Code::WrongBranch);
    }
    // One outstanding response per tab, at the next sequence (14 §2).
    let state = tabs::load(&node.19.tabs_dir()?, request.tab)?;
    if state.pending() {
        return Err(Code::Busy);
    }
    if Some(request.seq) != state.seq.checked_add(1) {
        return Err(Code::StaleReference);
    }

    let quote_ref = Reference::from_value(
        check.input.get("quote").ok_or(Code::InvalidArgument)?,
        "Announcement",
    )?;
    let service = anchor(&node.0, &pin, request.anchor, request.net)?;
    let at = service.at();
    let quote_bytes = fees::imported(node.7.publisher(), principal, &pin, quote_ref)?;
    let signature = signature_bytes(&service)?;
    let quote = announcement_view(&quote_bytes, signature).map_err(invalid)?;
    if quote.id() != request.quote
        || quote.owner != request.owner
        || quote.epoch != request.epoch
        || !quote.releases.contains(&request.release)
    {
        return Err(Code::InvalidArgument);
    }
    if let Err(reason) = check_quote(
        &quote_bytes,
        signature,
        service.ledger().ledger(),
        at,
        |height| release_at(&service, height),
    )? {
        return Err(dropped(reason));
    }
    if request.limit > quote.max_output as usize
        || request.prompt + request.limit > quote.max_context as usize
    {
        return Err(Code::InvalidArgument);
    }
    // Price consent: the quote never exceeds the request's own maxima.
    if quote
        .prices
        .iter()
        .zip(request.maxima)
        .any(|(&price, maximum)| price > maximum)
    {
        return Err(Code::LimitExceeded);
    }
    // The worst bill bills max_tokens of output, rounded up once.
    let worst =
        service_cost(quote.prices, request.prompt, request.limit).ok_or(Code::LimitExceeded)?;
    let owed = state
        .total()?
        .checked_add(worst)
        .ok_or(Code::InsufficientFunds)?;
    tab_funds(
        service.ledger().ledger(),
        request.tab,
        request.owner,
        at.height,
        owed,
    )?;
    tab_funds(
        pin.ledger().ledger(),
        request.tab,
        request.owner,
        head.height,
        owed,
    )?;
    if owed > grant.spend || worst > spend_cap(budget)? {
        return Err(Code::LimitExceeded);
    }
    if service.protects_stable_service() {
        if at != head {
            return Err(Code::StaleReference);
        }
        let selected = stable::checked_stable_release(&node.0, &service, node.15.wait())
            .map_err(stable::Refusal::request_code)?;
        if request.release != selected {
            return Err(Code::InvalidArgument);
        }
    }
    let protection = protection(
        &quote.releases,
        &request.release,
        head.height,
        request.prompt + request.limit,
        |release| checked_band(&service, release),
    )?;
    if !protection.protected && check.input.get("unprotected") != Some(&Value::Bool(true)) {
        return Err(Code::InvalidArgument);
    }
    let filing = if protection.protected {
        if check.input.get("filing_reporter").is_none() {
            return Err(Code::HumanActionRequired);
        }
        let reporter = hash(check.input, "filing_reporter")?;
        let fee_cap = budget
            .get("fee_cap")
            .and_then(Value::as_str)
            .and_then(|amount| amount.parse().ok())
            .ok_or(Code::InvalidArgument)?;
        let filing = DisputeFilingPlan {
            reporter,
            provider: request.owner,
            epoch: request.epoch,
            request_bytes: request_bytes.len(),
            quote_bytes: quote_bytes.len(),
            output_limit: request.limit,
            fee_cap,
        };
        Some(
            pin.preview_service_filing(
                &service,
                filing,
                &quote.releases,
                request.release,
                request.prompt + request.limit,
                protection.deadline.ok_or(Code::Internal)?,
            )
            .map_err(filing_error)?,
        )
    } else {
        None
    };
    let mut caps = Debit::default();
    caps.spend = BaseAmount::new(grant.spend);
    Ok(Authorized {
        intent: Intent::Service(Box::new(Plan::Request {
            tab: request.tab,
            seq: request.seq,
            request: request_ref.id(),
            quote: quote_ref.id(),
            at: head,
            worst,
            protected: protection.protected,
            release: request.release,
            anchor: at,
            band: protection.band,
            deadline: protection.deadline,
            filing,
        })),
        authority: Service::Tab {
            account: grant.account,
            tab: request.tab,
        },
        limits: Limits {
            grant: GrantId(grant.grant),
            caps: Budget {
                requests: grant.requests,
                amounts: caps,
            },
            expiry: Some(BudgetExpiry(WorkHeight::new(grant.expiry))),
        },
        // The later tab total debits the actual bill.
        debit: Debit::default(),
    })
}

fn plan(intent: &Intent) -> Result<&Plan> {
    match intent {
        Intent::Service(plan) => Ok(plan),
        _ => Err(Code::Internal),
    }
}

pub(super) fn filing_error(error: Failure) -> Code {
    use nacre_codec::Error::InvalidValue;
    match error {
        Failure::Encoding(InvalidValue("dispute filing funds")) => Code::InsufficientFunds,
        Failure::Encoding(InvalidValue("dispute filing authority")) => Code::PermissionDenied,
        Failure::Encoding(InvalidValue("missing-data")) => Code::MissingData,
        Failure::Encoding(InvalidValue(
            "dispute filing fee cap"
            | "dispute filing bytes"
            | "dispute filing units"
            | "dispute filing signature bytes",
        ))
        | Failure::Invalid("dispute filing envelope" | "dispute filing score capacity") => {
            Code::LimitExceeded
        }
        Failure::Invalid("dispute filing window") => Code::Expired,
        Failure::Invalid("dispute filing branch") => Code::StaleReference,
        error => read_code(&error),
    }
}

fn hex(id: Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(id).to_hex().to_string())
}

fn authorized_state(node: &Node, pin: &ReadPin<'_>, started: &Started) -> Result<()> {
    let at = pin.at();
    if node.0.conflict().is_some() || (at.network, at.fork) != (started.network, started.fork) {
        return Err(Code::WrongBranch);
    }
    let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
    let grant = node.19.operator_grant(&started.principal, net)?;
    if grant.grant != started.grant || at.height >= grant.expiry {
        return Err(Code::PermissionDenied);
    }
    let provider = pin
        .ledger()
        .ledger()
        .active_provider(started.account, at.height)
        .map_err(|_| Code::Unverified)?;
    if provider.is_none_or(|(provider, _)| provider.body.epoch != started.epoch) {
        return Err(Code::StaleReference);
    }
    checked_release(node, pin, started.release()?)
}

pub(in crate::local) fn advertised(
    node: &Node,
    pin: &ReadPin<'_>,
) -> Result<(Option<Provider>, bool)> {
    let provider = node.19.provider()?;
    if node.19.profile_open()
        && let (Some(provider), Some(running)) = (provider, &node.19.running)
        && provider.account == running.started.account
        && authorized_state(node, pin, &running.started).is_ok()
    {
        return Ok((
            Some(Provider {
                prices: running.started.prices,
                ..provider
            }),
            true,
        ));
    }
    Ok((provider, false))
}

/// Reacquire the stored Release under the same live operator and provider.
pub(in crate::local) fn resume(node: &mut Node) -> Result<()> {
    if !node.19.profile_open() || node.19.running.is_some() {
        return Ok(());
    }
    let Some(started) = node.19.load_started()? else {
        return Ok(());
    };
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    let provider = node.19.provider()?.ok_or(Code::HumanActionRequired)?;
    if provider.account != started.account || provider.prices != started.prices {
        return Err(Code::HumanActionRequired);
    }
    authorized_state(node, &pin, &started)?;
    let version = install::open(&node.15.engine().model)?
        .pin(&started.release()?, |_| Ok(()))
        .map_err(install::store_failure)?;
    node.19.running = Some(Running {
        started,
        _pin: version,
    });
    Ok(())
}

pub(in crate::local) fn refresh(node: &mut Node) {
    if let Some(running) = &node.19.running {
        let valid = node.0.read(Select::Head).is_ok_and(|pin| {
            authorized_state(node, &pin, &running.started).is_ok()
                && node
                    .19
                    .provider()
                    .ok()
                    .flatten()
                    .is_some_and(|provider| provider.account == running.started.account)
        });
        if !valid {
            node.19.running = None;
        }
    }
}

/// serve/start: pin the exact Release in the local model store, start the
/// service with its consented prices and complete the job with Service.
pub(in crate::local) fn start(call: Start<'_>) -> Result<Value> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let Plan::Start {
        principal,
        account,
        release,
        prices,
        at,
        branch,
    } = plan(intent)?
    else {
        return Err(Code::Internal);
    };
    refresh(node);
    let pin = node
        .0
        .read_on(*branch, Select::At(*at))
        .map_err(|error| branch_error(&error))?;
    let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
    let grant = node.19.operator_grant(principal, net)?;
    let (provider, _) = pin
        .ledger()
        .ledger()
        .active_provider(*account, at.height)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::HumanActionRequired)?;
    let started = Started {
        principal: principal.clone(),
        grant: grant.grant,
        account: *account,
        network: at.network,
        fork: at.fork,
        epoch: provider.body.epoch,
        prices: *prices,
        release: URL_SAFE_NO_PAD.encode(release.encode()),
    };
    authorized_state(node, &pin, &started)?;
    let version = install::open(&node.15.engine().model)?
        .pin(release, |_| Ok(()))
        .map_err(install::store_failure)?;
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
    let binding = JobBinding {
        id,
        net,
        grant: None,
        hosting: Hosting::Standalone,
    };
    let caps = Caps {
        requests: 0,
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };
    node.7.queue(binding, principal, &pin, caps, 0, None)?;
    let service = service_value(
        pin.ledger().ledger(),
        Some(Provider {
            account: *account,
            prices: *prices,
        }),
        true,
    )?;
    let raw = crate::local::codec::encode_document(&service, "Service")?;
    let finished = node.7.begin(principal, id).and_then(|()| {
        node.19.save_started(Some(&started))?;
        node.19.running = Some(Running {
            started,
            _pin: version,
        });
        node.7
            .finish_publication(principal, id, &node.0, ("Service", raw), None)
            .map(drop)
    });
    if let Err(code) = finished {
        if node.19.running.take().is_some() {
            node.19.save_started(None)?;
        }
        let _ = node.7.fail(principal, id, code);
        return Err(code);
    }
    Ok(object([("job_id", hex(id))]))
}

/// serve/set-price: apply the consented prices to the running service.
/// Quotes, tabs and totals already signed keep theirs.
pub(in crate::local) fn price(call: Start<'_>) -> Result<Value> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let Plan::Price { prices } = plan(intent)? else {
        return Err(Code::Internal);
    };
    let running = node.19.running.as_ref().ok_or(Code::NotFound)?;
    let mut started = running.started.clone();
    let accepted = started.prices != *prices;
    if accepted {
        started.prices = *prices;
        node.19.save_started(Some(&started))?;
        node.19.running.as_mut().ok_or(Code::Internal)?.started = started;
    }
    Ok(object([("accepted", Value::Bool(accepted))]))
}

/// serve/request after consent: the Release is rechecked on the checked
/// branch first. 09 §5 provides no `nacre-infer/1` transport, so the request
/// is then neither recorded as pending nor sent.
pub(in crate::local) fn request(call: Start<'_>) -> Result<Value> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let Plan::Request {
        at,
        release,
        anchor,
        band,
        filing,
        ..
    } = plan(intent)?
    else {
        return Err(Code::Internal);
    };
    if filing.is_some() && node.checked_head()? != *at {
        return Err(Code::StaleReference);
    }
    recheck(node, *release, *anchor, *band)?;
    // The private session gate refuses before any byte is sent.
    nacre_p2p::private::definition().map_err(|_| Code::Unsupported)?;
    Err(Code::Unsupported)
}

/// Before sending: the anchor and Release are still on the checked branch
/// and the Release keeps its band at S.
fn recheck(node: &Node, release: Release, anchor: At, band: Option<Band>) -> Result<()> {
    let current = node
        .0
        .read(Select::At(anchor))
        .map_err(|error| branch_error(&error))?;
    if release_at(&current, release.point.height).map_err(|error| branch_error(&error))? != release
    {
        return Err(Code::StaleReference);
    }
    if band.is_some() && checked_band(&current, &release)?.map(|(band, _)| band) != band {
        return Err(Code::StaleReference);
    }
    Ok(())
}

/// serve/stop: stop serving, drop the service's model store pin and keep
/// every tab record, held total, key and ledger obligation. `accepted`
/// tells whether a running service stopped.
pub(in crate::local) fn stop(call: Start<'_>) -> Result<Value> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    if !matches!(intent, Intent::ServiceStop) {
        return Err(Code::Internal);
    }
    let accepted = node.19.running.is_some() || node.19.load_started()?.is_some();
    if accepted {
        node.19.save_started(None)?;
        node.19.running = None;
    }
    Ok(object([("accepted", Value::Bool(accepted))]))
}
