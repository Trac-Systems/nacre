//! Client-side tab serialization and the next signed cumulative
//! total (14 §§2–3).
//!
//! Each tab keeps one durable record in `service/tabs/`. A request is saved
//! as pending before it is sent. Only a response that exactly answers the
//! pending sequence can advance the total, once, after a private check of
//! its signed receipt. A retry must repeat the accepted response exactly. A
//! pending request found after a restart pauses new requests until the same
//! response is checked.

use std::io;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedBytes, Decode, Encode, Hash, HashContext, List, Reader, h};
use nacre_crypto::{HybridSecretKey, Net, PublicKey, SigningMessage, SigningPurpose, Witness};
use nacre_ledger::{
    AuthorityPolicy, Ledger, LedgerKey, LedgerLeaf, Provider, Stored, announcement_view,
    service_cost,
};
use nacre_order::node::{At, BranchSnapshot, HistoryKind, ReadPin, Select};
use nacre_store::Release;
use serde::{Deserialize, Serialize};

use super::{
    admit::{Authorized, Check, Identity},
    branch::{hash, read_code},
    codec::Value,
    daemon::Node,
    head::Intent,
    journal::{Budget, Debit, GrantId},
    manifest::schema::Code,
    objects::Reference,
    private,
    registry::Start,
    roots::Root,
    serve_reads::SignedTotal,
    service_host::TabGrant,
    spend::{Limits, Service},
    units::{BaseAmount, BudgetExpiry, WorkHeight},
    upgrades::check_total_domain,
};

const STATE_BYTES: u64 = 4 * 1024 * 1024;
/// ReceiptCore: v, Net, provider, epoch, anchor, Release, tab, seq, both
/// hashes, both counts, both prices and cost.
const RECEIPT: usize = 2 + 8 + 32 + 8 + 32 + nacre_store::RELEASE_BYTES + 32 + 8 + 64 + 8 + 48;

#[derive(Clone, Default, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    seq: u64,
    request: String,
    quote: String,
}

/// The durable client record of one tab.
#[derive(Clone, Default, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientTab {
    pub(super) seq: u64,
    pub(super) total: String,
    /// The accepted Response ID and its signed total for an exact retry.
    response: Option<String>,
    signed: Option<String>,
    pending: Option<Pending>,
}

impl ClientTab {
    pub(super) fn total(&self) -> Result<u128, Code> {
        if self.total.is_empty() {
            return Ok(0);
        }
        self.total.parse().map_err(|_| Code::Unverified)
    }

    pub(super) fn pending(&self) -> bool {
        self.pending.is_some()
    }
}

fn name(tab: Hash) -> String {
    format!("{}.json", blake3::Hash::from_bytes(tab).to_hex())
}

fn storage(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::NotFound => Code::MissingData,
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        _ => Code::Unavailable,
    }
}

fn decode(text: &str) -> Result<Vec<u8>, Code> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| Code::Unverified)
}

pub(super) fn load(dir: &Root, tab: Hash) -> Result<ClientTab, Code> {
    match private::read(dir, &name(tab), STATE_BYTES) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| Code::Unverified),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(ClientTab::default()),
        Err(error) => Err(storage(error)),
    }
}

fn store(dir: &Root, tab: Hash, state: &ClientTab) -> Result<(), Code> {
    let bytes = serde_json::to_vec(state).map_err(|_| Code::Internal)?;
    #[cfg(unix)]
    {
        private::replace(dir, &name(tab), &bytes).map_err(storage)?;
        dir.launcher_dir().sync_all().map_err(storage)
    }
    #[cfg(windows)]
    private::replace_durable(dir, &name(tab), &bytes).map_err(storage)
}

/// Persist an outgoing request before transmission. Only one response per
/// tab can be outstanding, and its sequence follows the last acknowledgment.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "serve/request calls this once 09 §5 enables private transport"
    )
)]
pub(super) fn begin(
    dir: &Root,
    selected: Net,
    tab: Hash,
    request: &[u8],
    quote: &[u8],
) -> Result<(), Code> {
    let mut state = load(dir, tab)?;
    let parsed = Request::read(request)?;
    check_total_domain(selected, parsed.net)?;
    if let Some(pending) = &state.pending
        && Request::read(&decode(&pending.request)?)?.net == selected
    {
        return Err(Code::Busy);
    }
    if parsed.tab != tab || Some(parsed.seq) != state.seq.checked_add(1) {
        return Err(Code::StaleReference);
    }
    state.pending = Some(Pending {
        seq: parsed.seq,
        request: URL_SAFE_NO_PAD.encode(request),
        quote: URL_SAFE_NO_PAD.encode(quote),
    });
    store(dir, tab, &state)
}

struct Request {
    net: Net,
    tab: Hash,
    seq: u64,
    owner: Hash,
    epoch: u64,
    anchor: Hash,
    release: Release,
    quote: Hash,
    prompt: usize,
    limit: usize,
    maxima: [u128; 2],
}

fn invalid(_: nacre_codec::Error) -> Code {
    Code::InvalidArgument
}

fn net(r: &mut Reader<'_>) -> Result<Net, Code> {
    if u16::decode(r).map_err(invalid)? != 1 {
        return Err(Code::InvalidArgument);
    }
    Net::new(
        u32::decode(r).map_err(invalid)?,
        u32::decode(r).map_err(invalid)?,
    )
    .map_err(|_| Code::InvalidArgument)
}

impl Request {
    fn read(bytes: &[u8]) -> Result<Self, Code> {
        let mut r = Reader::new(bytes);
        let request = Self {
            net: net(&mut r)?,
            tab: Hash::decode(&mut r).map_err(invalid)?,
            seq: u64::decode(&mut r).map_err(invalid)?,
            owner: Hash::decode(&mut r).map_err(invalid)?,
            epoch: u64::decode(&mut r).map_err(invalid)?,
            anchor: Hash::decode(&mut r).map_err(invalid)?,
            release: Release::decode_from(&mut r).map_err(|_| Code::InvalidArgument)?,
            quote: Hash::decode(&mut r).map_err(invalid)?,
            prompt: List::<u32, { nacre_scorer::T }>::decode(&mut r)
                .map_err(invalid)?
                .as_slice()
                .len(),
            limit: {
                Option::<Hash>::decode(&mut r).map_err(invalid)?;
                u32::decode(&mut r).map_err(invalid)? as usize
            },
            maxima: [
                u128::decode(&mut r).map_err(invalid)?,
                u128::decode(&mut r).map_err(invalid)?,
            ],
        };
        if r.remaining() != 0 || request.seq == 0 || request.prompt == 0 || request.limit == 0 {
            return Err(Code::InvalidArgument);
        }
        Ok(request)
    }
}

/// A response that passed the private check, and the total it authorizes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Checked {
    pub(super) tab: Hash,
    pub(super) net: Net,
    pub(super) seq: u64,
    pub(super) cost: u128,
    pub(super) total: u128,
    pub(super) response: Hash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Next {
    Sign(Checked),
    /// The signed total already saved for an exact retry of this response.
    Retry(Vec<u8>),
}

/// Check `response` against the pending request at checked `height` with
/// that block's ledger. This reads no network and discloses nothing.
pub(super) fn check(
    state: &ClientTab,
    tab: Hash,
    (response_id, response): (Hash, &[u8]),
    (selected, ledger, height): (Net, &Ledger, u64),
    signature_bytes: usize,
    provider_at: impl FnOnce(Hash, Net, Hash) -> Result<Option<Stored<Provider>>, Code>,
) -> Result<Next, Code> {
    let Some(pending) = &state.pending else {
        // An exact retry of the acknowledged response returns the same total.
        // Any other response for an acknowledged sequence is refused.
        let accepted = state.response.as_deref().map(decode).transpose()?;
        if accepted.as_deref() == Some(&response_id[..]) {
            let signed = decode(state.signed.as_deref().ok_or(Code::Unverified)?)?;
            let total = SignedTotal::read(&signed).map_err(|_| Code::Unverified)?;
            check_total_domain(selected, total.net)?;
            return Ok(Next::Retry(signed));
        }
        return Err(Code::StaleReference);
    };
    let request_bytes = decode(&pending.request)?;
    let request = Request::read(&request_bytes)?;
    check_total_domain(selected, request.net)?;
    let quote_bytes = decode(&pending.quote)?;
    let quote = announcement_view(&quote_bytes, signature_bytes).map_err(|_| Code::Unverified)?;
    if request.tab != tab
        || request.seq != pending.seq
        || quote.id() != request.quote
        || quote.net != request.net
    {
        return Err(Code::Unverified);
    }

    let mut r = Reader::new(response);
    if u16::decode(&mut r).map_err(invalid)? != 1 {
        return Err(Code::InvalidArgument);
    }
    let start = r.remaining_bytes();
    let ids = List::<u32, { nacre_scorer::T }>::decode(&mut r).map_err(invalid)?;
    let reason = u8::decode(&mut r).map_err(invalid)?;
    let generation = &start[..start.len() - r.remaining()];
    let receipt = r.take(RECEIPT).map_err(invalid)?;
    let witness = BoundedBytes::<8192>::decode(&mut r).map_err(invalid)?;
    if r.remaining() != 0 {
        return Err(Code::InvalidArgument);
    }
    let ids = ids.as_slice();

    // Duplicated fields must equal the pending request exactly.
    let mut expected = request_bytes[..10].to_vec();
    request.owner.encode(&mut expected);
    request.epoch.encode(&mut expected);
    request.anchor.encode(&mut expected);
    expected.extend_from_slice(&request.release.encode());
    request.tab.encode(&mut expected);
    request.seq.encode(&mut expected);
    h(HashContext::InferRequest, &request_bytes).encode(&mut expected);
    h(HashContext::InferOutput, generation).encode(&mut expected);
    (request.prompt as u32).encode(&mut expected);
    // Counts include every stop, thinking and tool ID before filtering.
    (ids.len() as u32).encode(&mut expected);
    for price in quote.prices {
        price.encode(&mut expected);
    }
    // Round upward once over both counts.
    let cost = service_cost(quote.prices, request.prompt, ids.len()).ok_or(Code::Unverified)?;
    cost.encode(&mut expected);
    if receipt != expected.as_slice() {
        return Err(Code::Unverified);
    }
    if quote
        .prices
        .iter()
        .zip(request.maxima)
        .any(|(&price, max)| price > max)
    {
        return Err(Code::Unverified);
    }
    let Some((&last, rest)) = ids.split_last() else {
        return Err(Code::Unverified);
    };
    let stops = nacre_scorer::jobs::STOPS;
    let framed = ids.len() <= request.limit
        && rest.iter().all(|id| !stops.contains(id))
        && if stops.contains(&last) {
            reason == 0
        } else {
            reason == 1 && ids.len() == request.limit
        };
    if !framed {
        return Err(Code::Unverified);
    }

    // The receipt binds the provider's key for the request's epoch.
    let record =
        provider_at(request.anchor, request.net, request.owner)?.ok_or(Code::Unverified)?;
    if record.body.epoch != request.epoch {
        return Err(Code::Unverified);
    }
    let key = PublicKey::from_nbe(record.body.signing.as_slice()).map_err(|_| Code::Unverified)?;
    let message = SigningMessage::from_core(request.net, SigningPurpose::ProviderResponse, receipt)
        .map_err(|_| Code::Unverified)?;
    let witness = Witness::from_nbe(witness.as_slice()).map_err(|_| Code::Unverified)?;
    key.verify(&message, &witness)
        .map_err(|_| Code::Unverified)?;

    let Some(LedgerLeaf::Tab(open)) = ledger
        .get(&LedgerKey::Tab(tab))
        .map_err(|_| Code::Unverified)?
    else {
        return Err(Code::NotFound);
    };
    if open.body.provider != request.owner {
        return Err(Code::Unverified);
    }
    if height >= open.body.expiry {
        return Err(Code::Expired);
    }
    let total = state
        .total()?
        .checked_add(cost)
        .filter(|&total| total <= open.body.deposit)
        .ok_or(Code::InsufficientFunds)?;
    Ok(Next::Sign(Checked {
        tab,
        net: request.net,
        seq: request.seq,
        cost,
        total,
        response: response_id,
    }))
}

/// Sign the 09 tab-total under the tab's fixed key.
pub(super) fn sign(checked: &Checked, key: &HybridSecretKey) -> Result<Vec<u8>, Code> {
    let mut core = 1u16.encode_to_vec();
    checked.net.network_id().encode(&mut core);
    checked.net.fork_id().encode(&mut core);
    checked.tab.encode(&mut core);
    checked.seq.encode(&mut core);
    checked.total.encode(&mut core);
    let message = SigningMessage::from_core(checked.net, SigningPurpose::TabTotal, &core)
        .map_err(|_| Code::Internal)?;
    let witness = key
        .sign(&message)
        .and_then(|witness| witness.to_nbe())
        .map_err(|_| Code::Unavailable)?;
    BoundedBytes::<8192>::new(witness)
        .map_err(|_| Code::Internal)?
        .encode(&mut core);
    Ok(core)
}

/// Save the acknowledged sequence, its total and the signed bytes before
/// the total leaves this node.
pub(super) fn commit(
    dir: &Root,
    state: &ClientTab,
    checked: &Checked,
    signed: &[u8],
) -> Result<(), Code> {
    let next = ClientTab {
        seq: checked.seq,
        total: checked.total.to_string(),
        response: Some(URL_SAFE_NO_PAD.encode(checked.response)),
        signed: Some(URL_SAFE_NO_PAD.encode(signed)),
        pending: None,
    };
    if state.pending.as_ref().map(|pending| pending.seq) != Some(checked.seq) {
        return Err(Code::StaleReference);
    }
    store(dir, checked.tab, &next)
}

pub(super) const TOTAL: &str = "serve/tab-total";
pub(super) const CHECK: &str = "serve/check";

/// The admitted terms of one serve/tab-total call.
#[derive(Eq, PartialEq)]
pub(super) struct Plan {
    principal: String,
    tab: Hash,
    at: At,
    branch: BranchSnapshot,
    response: Reference,
    next: Next,
}

/// Consent ends at the grant's expiry height.
pub(super) fn consent(grant: &TabGrant, height: u64) -> Result<(), Code> {
    if height >= grant.expiry {
        return Err(Code::Expired);
    }
    Ok(())
}

fn signature_bytes(pin: &ReadPin<'_>) -> Result<usize, Code> {
    Ok(AuthorityPolicy::from_table(pin.parameters())
        .map_err(|_| Code::Unverified)?
        .caps
        .sig_bytes)
}

fn plan_next(node: &Node, plan: (&str, Hash, Reference), pin: &ReadPin<'_>) -> Result<Next, Code> {
    let (principal, tab, response) = plan;
    let bytes = super::fees::imported(node.7.publisher(), principal, pin, response)?;
    let state = load(&node.19.tabs_dir()?, tab)?;
    let at = pin.at();
    let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
    check(
        &state,
        tab,
        (response.id(), &bytes),
        (net, pin.ledger().ledger(), at.height),
        signature_bytes(pin)?,
        |id, net, owner| {
            let height = pin
                .history_matches(id)
                .iter()
                .find(|found| found.kind == HistoryKind::Block)
                .ok_or(Code::Unverified)?
                .height;
            let at = At {
                network: net.network_id(),
                fork: net.fork_id(),
                height,
                block_id: id,
            };
            let anchor = node
                .0
                .read_on(pin.snapshot(), Select::At(at))
                .map_err(|error| read_code(&error))?;
            anchor
                .ledger()
                .ledger()
                .provider(owner)
                .map_err(|_| Code::Unverified)
        },
    )
}

/// Check the exact tab delegation and response, and debit only the
/// increase of the signed obligation against the grant.
pub(super) fn authorize(
    node: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, Service>, Code> {
    let Identity::Scoped { invoking, .. } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    let tab = hash(check.input, "tab")?;
    let budget = check.input.get("budget").ok_or(Code::InvalidArgument)?;
    // A fixed tab key has no session: key_id must be the unused zero.
    if !matches!(budget.get("key_id"), Some(Value::Integer(0))) {
        return Err(Code::PermissionDenied);
    }
    let grant = node.19.tab_grant(invoking.principal, check.net, tab)?;
    if hash(budget, "account")? != grant.account {
        return Err(Code::PermissionDenied);
    }
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    consent(&grant, pin.at().height)?;
    let response = Reference::from_value(
        check.input.get("response").ok_or(Code::InvalidArgument)?,
        "Response",
    )?;
    let next = plan_next(node, (invoking.principal, tab, response), &pin)?;
    let mut debit = Debit::default();
    if let Next::Sign(checked) = &next {
        debit.spend = BaseAmount::new(checked.cost);
    }
    let mut caps = Debit::default();
    caps.spend = BaseAmount::new(grant.spend);
    Ok(Authorized {
        intent: Intent::TabTotal(Box::new(Plan {
            principal: invoking.principal.to_owned(),
            tab,
            at: pin.at(),
            branch: pin.snapshot(),
            response,
            next,
        })),
        authority: Service::Tab {
            account: grant.account,
            tab,
        },
        limits: Limits {
            grant: GrantId(grant.grant),
            caps: Budget {
                requests: grant.requests,
                amounts: caps,
            },
            expiry: Some(BudgetExpiry(WorkHeight::new(grant.expiry))),
        },
        debit,
    })
}

/// Sign and save the admitted next total, or return the saved one for an
/// exact retry. The result is a principal-scoped SignedTotal reference.
pub(super) fn total(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let Intent::TabTotal(plan) = intent else {
        return Err(Code::Internal);
    };
    let pin = node
        .0
        .read_on(plan.branch, Select::At(plan.at))
        .map_err(|error| read_code(&error))?;
    let next = plan_next(node, (&plan.principal, plan.tab, plan.response), &pin)?;
    if next != plan.next {
        return Err(Code::StaleReference);
    }
    let signed = match next {
        Next::Retry(signed) => signed,
        Next::Sign(checked) => {
            let Some(LedgerLeaf::Tab(open)) = pin
                .ledger()
                .ledger()
                .get(&LedgerKey::Tab(plan.tab))
                .map_err(|_| Code::Unverified)?
            else {
                return Err(Code::NotFound);
            };
            let key = node.19.tab_key(open.body.total_key.as_slice())?;
            let signed = sign(&checked, &key)?;
            let dir = node.19.tabs_dir()?;
            commit(&dir, &load(&dir, plan.tab)?, &checked, &signed)?;
            signed
        }
    };
    let mut hasher = super::owners::api_hasher("SignedTotal");
    hasher.update(&signed);
    let reference = Reference::declared("SignedTotal", signed.len() as u64, hasher.finalize())?;
    let retained = node
        .7
        .publisher_mut()
        .scoped(&plan.principal, &pin, None)
        .retain_checked(reference, &mut signed.as_slice())?;
    Ok(retained.into_value())
}

#[cfg(test)]
#[path = "../tabs/tests.rs"]
mod tests;
