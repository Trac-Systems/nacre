//! Scoped review of ownership transactions. The signer and relay stay outside
//! this read, and the reply carries no transaction or witness bytes.
//!
//! The human sign, sponsor and submit path reviews the same generic
//! stake, name and asset actions (tags 25–35) locally. Each check names its
//! refusal before the shared ledger quote and any signature. Provider stakes
//! use the provider-stake review.

use std::fmt::{Display, Write as _};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedString, Decode, Hash, Reader};
use nacre_ledger::{
    AssetEntry, AssetKind, LedgerKey, LedgerLeaf, NAME_GRACE, NAME_YEAR, NameEntry, Outcome,
    OwnershipReview, STAKE_DELAY, STAKE_EXIT, SignedTxFrame, Stored,
};
use nacre_order::node::{At, Failure};

use super::{Context, hex};
use crate::local::{
    branch::{at, at_value, read_code},
    codec::Value,
    daemon::Node,
    manifest::schema::Code,
    registry::Start,
    title::{change, hash, number, object, text},
};

pub(in crate::local) const REVIEW: &str = "wallet/review-ownership";

pub(in crate::local) fn review(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let expected = at(input.get("at").ok_or(Code::InvalidArgument)?)?;
    let head = intent.read()?.at;
    if (expected.network, expected.fork) != (head.network, head.fork) {
        return Err(Code::WrongBranch);
    }
    if expected != head {
        return Err(Code::StaleReference);
    }
    let signed = input
        .get("signed")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(signed)
        .map_err(|_| Code::InvalidArgument)?;
    let (frame, reviewed) =
        node.0
            .review_ownership(expected, &bytes)
            .map_err(|error| match error {
                Failure::Invalid("ownership transaction") => Code::InvalidArgument,
                Failure::Invalid("ownership transaction expired") => Code::Expired,
                _ => read_code(&error),
            })?;
    review_value(expected, frame, reviewed)
}

fn review_value(at: At, frame: SignedTxFrame, reviewed: OwnershipReview) -> Result<Value, Code> {
    let outcome = match reviewed.receipt.outcome {
        Outcome::Success => "success",
        Outcome::Reverted(_) => "reverted",
        Outcome::Exhausted(_) => "exhausted",
        Outcome::Opened(_) => return Err(Code::Unverified),
    };
    let changes = reviewed
        .changes
        .into_iter()
        .map(change)
        .collect::<Result<_, _>>()?;
    Ok(object([
        ("at", at_value(at)),
        ("height", number(at.height + 1)),
        ("id", hash(reviewed.receipt.tx_id)),
        ("witness_id", hash(frame.witness)),
        ("tag", Value::Integer(reviewed.tag.into())),
        ("sender", hash(reviewed.sender)),
        ("payer", hash(reviewed.payer)),
        ("lane", Value::Integer(frame.lane.into())),
        ("nonce", number(frame.nonce)),
        ("valid_until", number(frame.valid_until)),
        ("outcome", text(outcome)),
        ("base_rate", number(reviewed.base_rate)),
        ("max_base_fee", number(reviewed.max_base_fee)),
        ("units", number(reviewed.receipt.units)),
        ("unit_limit", number(reviewed.unit_limit)),
        ("fee_burned", number(reviewed.receipt.fee_burned)),
        ("tip", number(reviewed.receipt.tip)),
        ("reserve", number(reviewed.reserve)),
        ("action_burn", number(reviewed.burn)),
        ("changes", Value::Array(changes)),
    ]))
}

/// The owner actions that the human path reviews here.
pub(super) const TAGS: &[u8] = &[25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35];

/// 08 §10 NamePrice3, NamePrice4, NamePrice5 and NamePrice6Plus.
const NAME_PRICES: [u128; 4] = [1_000_000_000, 100_000_000, 10_000_000, 1_000_000];

fn invalid(_: nacre_codec::Error) -> Code {
    Code::InvalidArgument
}

fn unverified<E>(_: E) -> Code {
    Code::Unverified
}

/// The private review lines of one owner action at the inclusion height.
pub(super) fn owner_review(context: &Context<'_>, tag: u8, fields: &[u8]) -> Result<String, Code> {
    if provider_stake(context, tag, fields)? {
        return super::op67::review(context, tag, fields);
    }
    let mut r = Reader::new(fields);
    let mut text = String::new();
    match tag {
        25..=27 => stake(context, tag, &mut r, &mut text)?,
        28..=31 => name(context, tag, &mut r, &mut text)?,
        32..=35 => asset(context, tag, &mut r, &mut text)?,
        _ => return Err(Code::Internal),
    }
    if r.remaining() != 0 {
        return Err(Code::InvalidArgument);
    }
    Ok(text)
}

/// Purpose 1 and every action on a provider stake use the provider-stake review.
fn provider_stake(context: &Context<'_>, tag: u8, fields: &[u8]) -> Result<bool, Code> {
    let mut r = Reader::new(fields);
    match tag {
        25 => bool::decode(&mut r).map_err(invalid),
        26 | 27 => {
            let id = Hash::decode(&mut r).map_err(invalid)?;
            let stake = context.ledger.stake(id).map_err(unverified)?;
            Ok(stake.is_some_and(|stake| stake.body.provider))
        }
        _ => Ok(false),
    }
}

/// The ID of an object that the sole action creates in `space`.
fn created(context: &Context<'_>, space: u8) -> String {
    hex(nacre_state::object_id(&context.id, 0, 0, space))
}

fn limit(cap: Option<impl Display>) -> String {
    cap.map_or_else(|| "unlimited".to_owned(), |cap| cap.to_string())
}

fn exists(context: &Context<'_>, account: Hash) -> Result<(), Code> {
    match context.ledger.account(account).map_err(unverified)? {
        Some(_) => Ok(()),
        None => Err(Code::NotFound),
    }
}

fn stake(
    context: &Context<'_>,
    tag: u8,
    r: &mut Reader<'_>,
    text: &mut String,
) -> Result<(), Code> {
    let h = context.height;
    let sender = context.sender;
    if tag == 25 {
        bool::decode(r).map_err(invalid)?;
        let amount = u128::decode(r).map_err(invalid)?;
        let delay = u64::decode(r).map_err(invalid)?;
        if amount == 0 || !(1..=STAKE_DELAY).contains(&delay) {
            return Err(Code::InvalidArgument);
        }
        if h >= STAKE_EXIT {
            return Err(Code::Expired);
        }
        let _ = writeln!(
            text,
            "Lock generic stake {amount} as stake {}\nOwner {}, purpose 0 (generic)\n\
             Exit delay {delay} blocks: after an unstake at height u, withdraw from height u + {delay}",
            created(context, 8),
            hex(sender)
        );
        return Ok(());
    }
    let id = Hash::decode(r).map_err(invalid)?;
    let stake = context
        .ledger
        .stake(id)
        .map_err(unverified)?
        .ok_or(Code::NotFound)?;
    if stake.body.owner != sender {
        return Err(Code::PermissionDenied);
    }
    let amount = stake.body.amount;
    if tag == 26 {
        // An exiting stake, which includes every stake from height E on,
        // takes no second exit request.
        if stake.body.release.is_some() || h >= STAKE_EXIT {
            return Err(Code::InvalidArgument);
        }
        let release = h
            .checked_add(stake.body.delay)
            .ok_or(Code::InvalidArgument)?;
        let _ = writeln!(
            text,
            "Unstake generic stake {} amount {amount}\nRelease at height {release}, withdraw from then",
            hex(id)
        );
    } else {
        // An early withdrawal waits for the stored or derived release.
        let due = stake.body.withdrawal_height();
        if h < due {
            return Err(Code::Busy);
        }
        let _ = writeln!(
            text,
            "Withdraw generic stake {} released at height {due}\nReturn {amount} to {}\n\
             Return deposit {} to {}",
            hex(id),
            hex(sender),
            stake.deposit,
            hex(stake.depositor)
        );
    }
    Ok(())
}

fn name(context: &Context<'_>, tag: u8, r: &mut Reader<'_>, text: &mut String) -> Result<(), Code> {
    let h = context.height;
    let sender = context.sender;
    let name = BoundedString::<63>::decode(r).map_err(invalid)?;
    if !NameEntry::valid(&name) {
        return Err(Code::InvalidArgument);
    }
    let key = NameEntry::key(&name);
    let old = match context.ledger.get(&key).map_err(unverified)? {
        Some(LedgerLeaf::Name(entry)) if entry.body.name == name => Some(*entry),
        None => None,
        Some(_) => return Err(Code::Unverified),
    };
    let label = name.as_str();
    if tag == 28 {
        let years = u8::decode(r).map_err(invalid)?;
        // A live name and its grace period stay reserved for the owner.
        if let Some(old) = &old
            && h < grace_end(old)?
        {
            return Err(Code::Busy);
        }
        let expiry = expiry(h, h, years)?;
        let _ = writeln!(
            text,
            "Register name {label} for {}\nOwner and target {}",
            years_text(years),
            hex(sender)
        );
        rent(text, label, years, expiry);
        if let Some(old) = old {
            let _ = writeln!(
                text,
                "Replaces the lapsed registration of {}, return deposit {} to {}",
                hex(old.body.owner),
                old.deposit,
                hex(old.depositor)
            );
        }
        return Ok(());
    }
    let old = old.ok_or(Code::NotFound)?;
    if old.body.owner != sender {
        return Err(Code::PermissionDenied);
    }
    let lapse = old.body.expiry;
    if tag == 29 {
        let years = u8::decode(r).map_err(invalid)?;
        // From expiry through the grace end only the owner's renewal remains.
        let end = grace_end(&old)?;
        if h >= end {
            return Err(Code::Expired);
        }
        let next = expiry(h, lapse, years)?;
        if h >= lapse {
            let _ = writeln!(
                text,
                "Name {label} expired at height {lapse}, grace renewal through height {}",
                end - 1
            );
        }
        let _ = writeln!(
            text,
            "Renew name {label} for {} from height {}\nOwner stays {}, target stays {}",
            years_text(years),
            lapse.max(h),
            hex(old.body.owner),
            hex(old.body.target)
        );
        rent(text, label, years, next);
        return Ok(());
    }
    // A transfer or a new target needs a live name and an existing account.
    if h >= lapse {
        return Err(Code::Expired);
    }
    let to = Hash::decode(r).map_err(invalid)?;
    exists(context, to)?;
    if tag == 30 {
        let _ = writeln!(
            text,
            "Transfer name {label} to owner {}\nTarget stays {}\n\
             Deposit {} stays with {}\nExpiry stays at height {lapse}",
            hex(to),
            hex(old.body.target),
            old.deposit,
            hex(old.depositor)
        );
    } else {
        let _ = writeln!(
            text,
            "Set name {label} target to {} (was {})\nOwner stays {}\nExpiry stays at height {lapse}",
            hex(to),
            hex(old.body.target),
            hex(old.body.owner)
        );
    }
    Ok(())
}

fn grace_end(entry: &Stored<NameEntry>) -> Result<u64, Code> {
    entry
        .body
        .expiry
        .checked_add(NAME_GRACE)
        .ok_or(Code::Unverified)
}

/// The expiry after `years` from max(h, from), at most ten years ahead and
/// with a representable grace end.
fn expiry(h: u64, from: u64, years: u8) -> Result<u64, Code> {
    let years = u64::from(years);
    if !(1..=10).contains(&years) {
        return Err(Code::InvalidArgument);
    }
    let expiry = from
        .max(h)
        .checked_add(years * NAME_YEAR)
        .ok_or(Code::LimitExceeded)?;
    if expiry - h > 10 * NAME_YEAR || expiry.checked_add(NAME_GRACE).is_none() {
        return Err(Code::LimitExceeded);
    }
    Ok(expiry)
}

fn years_text(years: u8) -> String {
    if years == 1 {
        "1 year".to_owned()
    } else {
        format!("{years} years")
    }
}

fn rent(text: &mut String, name: &str, years: u8, expiry: u64) {
    let price = NAME_PRICES[name.len().clamp(3, 6) - 3];
    let _ = writeln!(
        text,
        "Burn {} for {} at {price} per year ({} bytes)\n\
         Live through height {}, owner renewal only through height {}",
        u128::from(years) * price,
        years_text(years),
        name.len(),
        expiry - 1,
        expiry + NAME_GRACE - 1
    );
}

fn asset(
    context: &Context<'_>,
    tag: u8,
    r: &mut Reader<'_>,
    text: &mut String,
) -> Result<(), Code> {
    let sender = context.sender;
    if tag == 32 {
        let kind = AssetKind::decode(r).map_err(invalid)?;
        let authority = Option::<Hash>::decode(r).map_err(invalid)?;
        let metadata = Hash::decode(r).map_err(invalid)?;
        let id = created(context, 10);
        match kind {
            AssetKind::Fungible { decimals, cap } => {
                if decimals > 18 {
                    return Err(Code::InvalidArgument);
                }
                let _ = writeln!(
                    text,
                    "Create fungible asset {id} with {decimals} decimals\nMaximum supply {}",
                    limit(cap)
                );
            }
            AssetKind::Unique { cap } => {
                let _ = writeln!(
                    text,
                    "Create unique asset {id}\nMaximum items {}",
                    limit(cap)
                );
            }
        }
        let _ = writeln!(text, "Metadata {}", hex(metadata));
        match authority {
            Some(owner) => {
                exists(context, owner)?;
                let _ = writeln!(text, "Mint authority {}", hex(owner));
            }
            None => {
                let _ = writeln!(text, "No mint authority: nothing can ever be issued");
            }
        }
        return Ok(());
    }
    let id = Hash::decode(r).map_err(invalid)?;
    let entry = match context
        .ledger
        .get(&LedgerKey::Asset(id))
        .map_err(unverified)?
    {
        Some(LedgerLeaf::Asset(entry)) => entry.body,
        None => return Err(Code::NotFound),
        Some(_) => return Err(Code::Unverified),
    };
    // Only the current authority mints or moves it. A removed authority
    // ends both for good.
    if tag != 34 && entry.authority != Some(sender) {
        return Err(Code::PermissionDenied);
    }
    match tag {
        33 => mint(context, id, &entry, r, text),
        34 => burn(context, id, &entry, r, text),
        _ => {
            let next = Option::<Hash>::decode(r).map_err(invalid)?;
            match next {
                Some(next) => {
                    exists(context, next)?;
                    let _ = writeln!(
                        text,
                        "Move the mint authority of asset {} from {} to {}",
                        hex(id),
                        hex(sender),
                        hex(next)
                    );
                }
                None => {
                    let _ = writeln!(
                        text,
                        "Remove the mint authority of asset {}\n\
                         Issuance and authority changes end permanently",
                        hex(id)
                    );
                }
            }
            Ok(())
        }
    }
}

fn mint(
    context: &Context<'_>,
    id: Hash,
    entry: &AssetEntry,
    r: &mut Reader<'_>,
    text: &mut String,
) -> Result<(), Code> {
    let to = Hash::decode(r).map_err(invalid)?;
    let quantity = u128::decode(r).map_err(invalid)?;
    let metadata = Option::<Hash>::decode(r).map_err(invalid)?;
    if quantity == 0 {
        return Err(Code::InvalidArgument);
    }
    exists(context, to)?;
    match entry.kind {
        AssetKind::Fungible { cap, .. } => {
            if metadata.is_some() {
                return Err(Code::InvalidArgument);
            }
            let next = entry
                .outstanding
                .checked_add(quantity)
                .ok_or(Code::LimitExceeded)?;
            if cap.is_some_and(|cap| next > cap) {
                return Err(Code::LimitExceeded);
            }
            let _ = writeln!(
                text,
                "Mint {quantity} units of asset {} to {}\nOutstanding {} to {next}, maximum supply {}",
                hex(id),
                hex(to),
                entry.outstanding,
                limit(cap)
            );
        }
        AssetKind::Unique { cap } => {
            // The next consecutive item, within the item limit, with metadata.
            let item = u64::try_from(quantity).map_err(|_| Code::InvalidArgument)?;
            if entry.issued.checked_add(1) != Some(item) {
                return Err(Code::InvalidArgument);
            }
            if cap.is_some_and(|cap| item > cap) {
                return Err(Code::LimitExceeded);
            }
            let metadata = metadata.ok_or(Code::InvalidArgument)?;
            let _ = writeln!(
                text,
                "Mint item {item} of asset {} to {}\nItem metadata {}\n\
                 Issued items {} to {item}, maximum items {}",
                hex(id),
                hex(to),
                hex(metadata),
                entry.issued,
                limit(cap)
            );
        }
    }
    let _ = writeln!(text, "Mint authority {}", hex(context.sender));
    Ok(())
}

fn burn(
    context: &Context<'_>,
    id: Hash,
    entry: &AssetEntry,
    r: &mut Reader<'_>,
    text: &mut String,
) -> Result<(), Code> {
    let sender = context.sender;
    let quantity = u128::decode(r).map_err(invalid)?;
    if quantity == 0 {
        return Err(Code::InvalidArgument);
    }
    let ledger = context.ledger;
    let burned = match entry.kind {
        AssetKind::Fungible { .. } => {
            let key = LedgerKey::AssetBalance {
                account: sender,
                asset: id,
            };
            let held = match ledger.get(&key).map_err(unverified)? {
                Some(LedgerLeaf::AssetBalance(held)) => held.body,
                None => 0,
                Some(_) => return Err(Code::Unverified),
            };
            if held < quantity {
                return Err(Code::InsufficientFunds);
            }
            let _ = writeln!(
                text,
                "Burn {quantity} of {held} units of asset {} held by {}",
                hex(id),
                hex(sender)
            );
            quantity
        }
        AssetKind::Unique { .. } => {
            let item = u64::try_from(quantity).map_err(|_| Code::InvalidArgument)?;
            let key = LedgerKey::UniqueItem { asset: id, item };
            let value = match ledger.get(&key).map_err(unverified)? {
                Some(LedgerLeaf::UniqueItem(value)) => value,
                None => return Err(Code::NotFound),
                Some(_) => return Err(Code::Unverified),
            };
            if value.body.owner != sender {
                return Err(Code::PermissionDenied);
            }
            let _ = writeln!(
                text,
                "Burn item {item} of asset {} owned by {}\nReturn deposit {} to {}",
                hex(id),
                hex(sender),
                value.deposit,
                hex(value.depositor)
            );
            1
        }
    };
    let rest = entry
        .outstanding
        .checked_sub(burned)
        .ok_or(Code::Unverified)?;
    let _ = writeln!(
        text,
        "Outstanding {} to {rest}\nAn asset burn never destroys NACRE",
        entry.outstanding
    );
    Ok(())
}

#[cfg(test)]
mod tests;
