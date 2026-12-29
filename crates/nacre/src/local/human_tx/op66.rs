//! Provider and tab reads on the checked branch (14 §§1–2, 13 serve rows).
//!
//! Discovery is advisory. A quote is listed only after its provider record,
//! epoch, expiry, Release ancestry and signature check at the selected
//! block. A quote that needs history this node lacks makes the page
//! ambiguous, never verified. Signed totals the provider holds stay apart
//! from income a checked tag 38 redemption actually paid.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedBytes, Decode, Encode, Hash, Reader};
use nacre_crypto::{Net, PublicKey, SigningMessage, SigningPurpose, Witness};
use nacre_ledger::{
    AnnouncementView, AuthorityPolicy, Ledger, LedgerKey, LedgerLeaf, Outcome, STAKE_EXIT,
    SignedTx, UnsignedTx, announcement_view,
};
use nacre_order::node::{At, Failure, ReadPin, Select};
use nacre_store::Release;

use super::{
    branch::{at_value, hash},
    codec::{OperationCodec, Value},
    daemon::Node,
    manifest::schema::Code,
    objects::Reference,
    page::Page,
    registry::Start,
};

type Result<T> = std::result::Result<T, Code>;

pub(super) const PROVIDERS: &str = "serve/providers";
pub(super) const STATUS: &str = "serve/status";
pub(super) const EARNINGS: &str = "serve/earnings";
pub(super) const TABS: &str = "serve/tabs";
const NACRE: Hash = [0; 32];
/// 11 kind of a provider Announcement transport object.
const ANNOUNCEMENT: u8 = 58;

pub(super) fn is_read(operation: &str) -> bool {
    matches!(operation, PROVIDERS | STATUS | EARNINGS | TABS)
}

/// Why a candidate quote is left out of checked discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Dropped {
    Malformed,
    Domain,
    Inactive,
    StaleEpoch,
    Expired,
    Branch,
    Signature,
}

/// Check one announcement at checked block `at` with that block's ledger.
/// `release_at` resolves an ancestor Release on the same branch.
pub(super) fn check_quote<'a>(
    bytes: &'a [u8],
    signature_bytes: usize,
    ledger: &Ledger,
    at: At,
    release_at: impl Fn(u64) -> std::result::Result<Release, Failure>,
) -> Result<std::result::Result<AnnouncementView<'a>, Dropped>> {
    let Ok(quote) = announcement_view(bytes, signature_bytes) else {
        return Ok(Err(Dropped::Malformed));
    };
    if (quote.net.network_id(), quote.net.fork_id()) != (at.network, at.fork) {
        return Ok(Err(Dropped::Domain));
    }
    let Some((record, _)) = ledger
        .active_provider(quote.owner, at.height)
        .map_err(|_| Code::Unverified)?
    else {
        return Ok(Err(Dropped::Inactive));
    };
    if record.body.epoch != quote.epoch || record.body.peer != quote.peer {
        return Ok(Err(Dropped::StaleEpoch));
    }
    if at.height > quote.valid_until || at.height >= STAKE_EXIT {
        return Ok(Err(Dropped::Expired));
    }
    for release in &quote.releases {
        if release.point.height > at.height {
            return Ok(Err(Dropped::Branch));
        }
        match release_at(release.point.height) {
            Ok(checked) if checked == *release => {}
            Ok(_) | Err(Failure::NotFound | Failure::WrongBranch) => {
                return Ok(Err(Dropped::Branch));
            }
            Err(_) => return Err(Code::MissingData),
        }
    }
    if quote.verify(record.body.signing.as_slice()).is_err() {
        return Ok(Err(Dropped::Signature));
    }
    Ok(Ok(quote))
}

fn signature_bytes(pin: &ReadPin<'_>) -> Result<usize> {
    Ok(AuthorityPolicy::from_table(pin.parameters())
        .map_err(|_| Code::Unverified)?
        .caps
        .sig_bytes)
}

fn release_at(pin: &ReadPin<'_>, height: u64) -> std::result::Result<Release, Failure> {
    if height == pin.at().height {
        Ok(pin.release())
    } else {
        pin.ancestor_release(height)
    }
}

pub(super) fn providers(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let candidates = node.19.quotes()?;
    let codec = OperationCodec::new(PROVIDERS)?;
    let (coordinator, pager, objects) = (&node.0, &node.1, node.7.publisher_mut());
    pager
        .page_admitted(
            &intent.principal,
            &codec,
            &input,
            coordinator,
            (intent.branch, intent.at),
            |pin, offset, count| {
                let sig = signature_bytes(pin)?;
                let mut checked = Vec::new();
                for bytes in &candidates {
                    if check_quote(bytes, sig, pin.ledger().ledger(), pin.at(), |height| {
                        release_at(pin, height)
                    })?
                    .is_ok()
                    {
                        checked.push(bytes.as_slice());
                    }
                }
                let mut items = Vec::new();
                for bytes in checked.into_iter().skip(offset as usize).take(count) {
                    let mut hasher =
                        nacre_p2p::gossip::transport_hasher(ANNOUNCEMENT).ok_or(Code::Internal)?;
                    hasher.update(bytes);
                    let reference =
                        Reference::declared("Announcement", bytes.len() as u64, hasher.finalize())?;
                    let retained = objects.retain_published(
                        &intent.principal,
                        pin,
                        reference,
                        &mut &bytes[..],
                    )?;
                    items.push(retained.into_value());
                }
                Ok(items)
            },
        )
        .map(Page::into_value)
}

fn hex(id: Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(id).to_hex().to_string())
}

fn decimal(amount: u128) -> Value {
    Value::String(amount.to_string())
}

/// Live funded tabs where the account is client or provider, in ID order.
pub(super) fn tab_rows(ledger: &Ledger, at: At, account: Hash) -> Result<Vec<Value>> {
    let mut rows = BTreeMap::new();
    for tab in ledger.tabs() {
        let (id, tab) = tab.map_err(|_| Code::Unverified)?;
        let body = tab.body;
        if body.client != account && body.provider != account {
            continue;
        }
        let mut terms = Vec::new();
        body.provider.encode(&mut terms);
        body.deposit.encode(&mut terms);
        body.expiry.encode(&mut terms);
        body.total_key.encode(&mut terms);
        rows.insert(
            id,
            Value::Object(
                [
                    ("at".into(), at_value(at)),
                    ("tab_id".into(), hex(id)),
                    ("client".into(), hex(body.client)),
                    ("terms".into(), Value::String(URL_SAFE_NO_PAD.encode(terms))),
                ]
                .into(),
            ),
        );
    }
    Ok(rows.into_values().collect())
}

pub(super) fn tabs(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let account = hash(&input, "account")?;
    let codec = OperationCodec::new(TABS)?;
    node.1
        .page_admitted(
            &intent.principal,
            &codec,
            &input,
            &node.0,
            (intent.branch, intent.at),
            |pin, offset, count| {
                Ok(tab_rows(pin.ledger().ledger(), pin.at(), account)?
                    .into_iter()
                    .skip(offset as usize)
                    .take(count)
                    .collect())
            },
        )
        .map(Page::into_value)
}

/// A complete SignedTotal: the authenticated TabTotal core and its witness.
pub(super) struct SignedTotal<'a> {
    pub(super) core: &'a [u8],
    pub(super) net: Net,
    pub(super) tab: Hash,
    pub(super) total: u128,
    witness: BoundedBytes<8192>,
}

impl<'a> SignedTotal<'a> {
    pub(super) fn read(bytes: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let invalid = |_| Code::InvalidArgument;
        if u16::decode(&mut r).map_err(invalid)? != 1 {
            return Err(Code::InvalidArgument);
        }
        let net = Net::new(
            u32::decode(&mut r).map_err(invalid)?,
            u32::decode(&mut r).map_err(invalid)?,
        )
        .map_err(|_| Code::InvalidArgument)?;
        let tab = Hash::decode(&mut r).map_err(invalid)?;
        let seq = u64::decode(&mut r).map_err(invalid)?;
        let total = u128::decode(&mut r).map_err(invalid)?;
        let core = &bytes[..bytes.len() - r.remaining()];
        let witness = BoundedBytes::decode(&mut r).map_err(invalid)?;
        if r.remaining() != 0 || seq == 0 {
            return Err(Code::InvalidArgument);
        }
        Ok(Self {
            core,
            net,
            tab,
            total,
            witness,
        })
    }

    /// Verify 09 tab-total under the tab's fixed client-selected key.
    pub(super) fn verify(&self, total_key: &[u8]) -> Result<()> {
        let key = PublicKey::from_nbe(total_key).map_err(|_| Code::Unverified)?;
        let message = SigningMessage::from_core(self.net, SigningPurpose::TabTotal, self.core)
            .map_err(|_| Code::Unverified)?;
        let witness =
            Witness::from_nbe(self.witness.as_slice()).map_err(|_| Code::InvalidArgument)?;
        key.verify(&message, &witness).map_err(|_| Code::Unverified)
    }
}

fn entry(at: At, id: Hash, kind: &str, account: Hash, amount: u128) -> Value {
    Value::Object(
        [
            ("at".into(), at_value(at)),
            ("id".into(), hex(id)),
            ("kind".into(), Value::String(kind.into())),
            ("account".into(), hex(account)),
            ("asset".into(), hex(NACRE)),
            ("amount".into(), decimal(amount)),
            ("unlock".into(), Value::Null),
        ]
        .into(),
    )
}

/// The greatest verified signed total held for each open tab of this
/// provider. These are claims and not income until a redemption lands.
pub(super) fn held_rows(
    ledger: &Ledger,
    at: At,
    account: Hash,
    held: &[Vec<u8>],
) -> Result<Vec<Value>> {
    let mut best = BTreeMap::<Hash, u128>::new();
    for bytes in held {
        let Ok(total) = SignedTotal::read(bytes) else {
            continue;
        };
        if (total.net.network_id(), total.net.fork_id()) != (at.network, at.fork) {
            continue;
        }
        let Some(LedgerLeaf::Tab(tab)) = ledger
            .get(&LedgerKey::Tab(total.tab))
            .map_err(|_| Code::Unverified)?
        else {
            continue;
        };
        if tab.body.provider != account
            || total.total == 0
            || total.total > tab.body.deposit
            || total.verify(tab.body.total_key.as_slice()).is_err()
        {
            continue;
        }
        let slot = best.entry(total.tab).or_default();
        *slot = (*slot).max(total.total);
    }
    Ok(best
        .into_iter()
        .map(|(tab, total)| entry(at, tab, "tab-signed", account, total))
        .collect())
}

/// Tab IDs and totals redeemed by the tag 38 actions of one signed Tx.
pub(super) fn redemptions(signed: &[u8], policy: AuthorityPolicy) -> Result<Vec<(Hash, u128)>> {
    let signed = SignedTx::read(&mut Reader::new(signed), policy).map_err(|_| Code::Unverified)?;
    let unsigned = UnsignedTx::read(signed.core, policy).map_err(|_| Code::Unverified)?;
    let mut ordinary = unsigned.ordinary();
    let mut paid = Vec::new();
    for &tag in unsigned.tags() {
        if matches!(tag, 0..=8 | 22..=24 | 42..=43 | 50 | 55..=57) {
            continue;
        }
        let fields = ordinary.next().ok_or(Code::Unverified)?;
        if tag == 38 {
            let total = SignedTotal::read(fields).map_err(|_| Code::Unverified)?;
            paid.push((total.tab, total.total));
        }
    }
    Ok(paid)
}

/// Successful tag 38 redemptions by this provider, newest first. History
/// this node does not retain makes the result ambiguous.
pub(super) fn redeemed_rows(pin: &ReadPin<'_>, account: Hash) -> Result<Vec<Value>> {
    let mut rows = Vec::new();
    for height in (1..=pin.at().height).rev() {
        let table = pin
            .transaction_parameters_at(height)
            .map_err(|error| crate::local::branch::read_code(&error))?;
        let policy = AuthorityPolicy::from_table(table).map_err(|_| Code::Unverified)?;
        for index in 0.. {
            let tx = match pin.history_transaction(height, index) {
                Ok(tx) => tx,
                Err(Failure::NotFound) => break,
                Err(Failure::MissingData) => return Err(Code::MissingData),
                Err(_) => return Err(Code::Unverified),
            };
            if tx.sender != account || tx.receipt.outcome != Outcome::Success {
                continue;
            }
            let signed = tx
                .signed()
                .map_err(|error| crate::local::branch::read_code(&error))?;
            for (tab, total) in redemptions(&signed, policy)? {
                rows.push(entry(tx.at, tab, "tab-redeemed", account, total));
            }
        }
    }
    Ok(rows)
}

pub(super) fn earnings(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let account = hash(&input, "account")?;
    let held = node.19.held_totals()?;
    let codec = OperationCodec::new(EARNINGS)?;
    node.1
        .page_admitted(
            &intent.principal,
            &codec,
            &input,
            &node.0,
            (intent.branch, intent.at),
            |pin, offset, count| {
                let mut rows = held_rows(pin.ledger().ledger(), pin.at(), account, &held)?;
                rows.extend(redeemed_rows(pin, account)?);
                Ok(rows.into_iter().skip(offset as usize).take(count).collect())
            },
        )
        .map(Page::into_value)
}

/// The local provider's enablement, epoch, prices and open tab count.
pub(super) fn service_value(
    ledger: &Ledger,
    provider: Option<super::service_host::Provider>,
    enabled: bool,
) -> Result<Value> {
    let provider = provider.ok_or(Code::NotFound)?;
    let record = ledger
        .provider(provider.account)
        .map_err(|_| Code::Unverified)?;
    let mut open = 0u64;
    for tab in ledger.tabs() {
        let (_, tab) = tab.map_err(|_| Code::Unverified)?;
        if tab.body.provider == provider.account {
            open += 1;
        }
    }
    Ok(Value::Object(
        [
            // 09 §5 keeps private service disabled on every network. Only
            // a fixture that simulates the enabled profile starts it.
            ("enabled".into(), Value::Bool(enabled)),
            ("account".into(), hex(provider.account)),
            (
                "epoch".into(),
                Value::String(record.map_or(0, |record| record.body.epoch).to_string()),
            ),
            ("price_in".into(), decimal(provider.prices[0])),
            ("price_out".into(), decimal(provider.prices[1])),
            ("tabs".into(), Value::String(open.to_string())),
        ]
        .into(),
    ))
}

pub(super) fn status(call: Start<'_>) -> Result<Value> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let (provider, enabled) = crate::local::service_host::advertised(node, &pin)?;
    service_value(pin.ledger().ledger(), provider, enabled)
}

#[cfg(test)]
#[path = "../serve_reads/tests.rs"]
pub(in crate::local) mod tests;
