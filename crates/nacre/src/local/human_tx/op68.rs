//! Fixed-key tab settlement (tags 36–39) through the human path.
//! The review shows the tab's fixed total key and every deadline, and
//! verifies a redeemed total under that stored key before signing.

use std::fmt::Write as _;

use nacre_codec::{BoundedBytes, Decode, Hash, Reader};
use nacre_crypto::PublicKey;
use nacre_ledger::{LedgerKey, LedgerLeaf, Stored, TAB_GRACE, Tab};

use super::{Context, hex};
use crate::local::{manifest::schema::Code, serve_reads::SignedTotal};

pub(super) const TAGS: &[u8] = &[36, 37, 38, 39];

fn invalid(_: nacre_codec::Error) -> Code {
    Code::InvalidArgument
}

fn tab(context: &Context<'_>, id: Hash) -> Result<Stored<Tab>, Code> {
    match context
        .ledger
        .get(&LedgerKey::Tab(id))
        .map_err(|_| Code::Unverified)?
    {
        Some(LedgerLeaf::Tab(tab)) => Ok(*tab),
        None => Err(Code::NotFound),
        Some(_) => Err(Code::Unverified),
    }
}

/// The last funding height, last redemption height and first close height.
pub(in crate::local) fn deadlines(expiry: u64) -> Option<(u64, u64, u64)> {
    let close = expiry.checked_add(TAB_GRACE)?;
    Some((expiry.checked_sub(1)?, close - 1, close))
}

fn key_digest(key: &[u8]) -> String {
    blake3::hash(key).to_hex().to_string()
}

pub(super) fn review(context: &Context<'_>, tag: u8, fields: &[u8]) -> Result<String, Code> {
    let h = context.height;
    let mut text = String::new();
    if tag == 38 {
        let total = SignedTotal::read(fields)?;
        let tab = tab(context, total.tab)?;
        let body = &tab.body;
        if context.sender != body.provider {
            return Err(Code::PermissionDenied);
        }
        let (_, last, _) = deadlines(body.expiry).ok_or(Code::InvalidArgument)?;
        if h > last {
            return Err(Code::Expired);
        }
        if total.total == 0 || total.total > body.deposit {
            return Err(Code::InsufficientFunds);
        }
        // The fixed client-selected key, unchanged by any account rotation.
        total.verify(body.total_key.as_slice())?;
        let _ = writeln!(
            text,
            "Redeem tab {} once with total {}\nPay {} to provider {} and {} to client {}\n\
             Signed under the tab's fixed total key {}\nRedemption allowed through height {last}",
            hex(total.tab),
            total.total,
            total.total,
            hex(body.provider),
            body.deposit - total.total,
            hex(body.client),
            key_digest(body.total_key.as_slice()),
        );
        return Ok(text);
    }
    let mut r = Reader::new(fields);
    match tag {
        36 => {
            let provider = Hash::decode(&mut r).map_err(invalid)?;
            let deposit = u128::decode(&mut r).map_err(invalid)?;
            let expiry = u64::decode(&mut r).map_err(invalid)?;
            let key = BoundedBytes::<4096>::decode(&mut r).map_err(invalid)?;
            if deposit == 0
                || !matches!(
                    PublicKey::from_nbe(key.as_slice()),
                    Ok(PublicKey::Hybrid { .. } | PublicKey::HybridSlh { .. })
                )
            {
                return Err(Code::InvalidArgument);
            }
            if h >= expiry {
                return Err(Code::Expired);
            }
            let (funding, last, close) = deadlines(expiry).ok_or(Code::InvalidArgument)?;
            let (record, _) = context
                .ledger
                .active_provider(provider, h)
                .map_err(|_| Code::Unverified)?
                .ok_or(Code::Unavailable)?;
            let _ = writeln!(
                text,
                "Open tab with provider {} at epoch {}\nDeposit {deposit}, expiry height {expiry}\n\
                 Fixed total key {}: it signs cumulative totals for this tab only and stays\n\
                 valid through account rotation and session revocation until the tab is consumed\n\
                 Last funding and service height {funding}\nProvider can redeem once through height {last}\n\
                 An unredeemed deposit closes back to the client from height {close}",
                hex(provider),
                record.body.epoch,
                key_digest(key.as_slice()),
            );
        }
        37 | 39 => {
            let id = Hash::decode(&mut r).map_err(invalid)?;
            let tab = tab(context, id)?;
            let body = &tab.body;
            let (funding, last, close) = deadlines(body.expiry).ok_or(Code::Unverified)?;
            if tag == 37 {
                let amount = u128::decode(&mut r).map_err(invalid)?;
                if context.sender != body.client {
                    return Err(Code::PermissionDenied);
                }
                if h > funding {
                    return Err(Code::Expired);
                }
                let total = body
                    .deposit
                    .checked_add(amount)
                    .filter(|_| amount > 0)
                    .ok_or(Code::InvalidArgument)?;
                let _ = writeln!(
                    text,
                    "Top up tab {} by {amount}: deposit {} becomes {total}\n\
                     Provider {}, expiry height {} and total key {} stay fixed\n\
                     Last funding height {funding}",
                    hex(id),
                    body.deposit,
                    hex(body.provider),
                    body.expiry,
                    key_digest(body.total_key.as_slice()),
                );
            } else {
                if h < close {
                    return Err(Code::Busy);
                }
                let _ = writeln!(
                    text,
                    "Close unredeemed tab {}: return {} to client {}\n\
                     The provider's redemption window ended at height {last}",
                    hex(id),
                    body.deposit,
                    hex(body.client),
                );
            }
        }
        _ => return Err(Code::Internal),
    }
    if r.remaining() != 0 {
        return Err(Code::InvalidArgument);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use nacre_codec::Encode;
    use nacre_ledger::Outcome;

    use super::super::op67::tests::review;
    use crate::local::{
        manifest::schema::Code,
        serve_reads::tests::{registered, signed_total, tab_open},
        service_fixture::{Market, provider_fields},
    };

    fn tab_action(tag: u8, id: nacre_codec::Hash, amount: Option<u128>) -> Vec<u8> {
        let mut action = vec![tag];
        id.encode(&mut action);
        if let Some(amount) = amount {
            amount.encode(&mut action);
        }
        action
    }

    fn balance(market: &Market, account: nacre_codec::Hash) -> u128 {
        market.ledger.account(account).unwrap().unwrap().balance
    }

    #[test]
    fn tab_12100() {
        let mut market = Market::new();
        let (owner, client) = (market.owner.account, market.client.account);
        let (a, _) = registered(&mut market);
        let open = tab_open(owner, 5_000_000, 12100, 13);
        let text = review(&market, true, 12090, &open).unwrap();
        let digest = blake3::hash(&open[1 + 32 + 16 + 8 + 2..]).to_hex();
        for line in [
            "Last funding and service height 12099",
            "redeem once through height 12243",
            "closes back to the client from height 12244",
            digest.as_str(),
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
        let tab = market.created(true, &open, 12090, 12);
        assert_eq!(market.apply(12090, true, &open), Outcome::Success);
        let second = tab_open(owner, 3_000_000, 12100, 13);
        let other = market.created(true, &second, 12091, 12);
        assert_eq!(market.apply(12091, true, &second), Outcome::Success);
        assert_eq!(
            review(&market, true, 12100, &tab_open(owner, 1, 12100, 13)),
            Err(Code::Expired)
        );
        assert_eq!(
            review(&market, true, 12095, &tab_open([7; 32], 1, 12100, 13)),
            Err(Code::Unavailable)
        );

        // The provider rotates its signing key and the client its Master.
        // Neither changes the tab's fixed total key.
        assert_eq!(
            market.apply(12092, false, &provider_fields(52, 3, 7, a)),
            Outcome::Success
        );
        assert_eq!(market.rotate(12093, true, 15), Outcome::Success);

        // Top-up cutoff: the last funding height is 12099.
        let top_up = tab_action(37, tab, Some(1_000_000));
        assert_eq!(
            review(&market, false, 12095, &top_up),
            Err(Code::PermissionDenied)
        );
        let text = review(&market, true, 12099, &top_up).unwrap();
        assert!(text.contains("deposit 5000000 becomes 6000000"), "{text}");
        assert!(text.contains("Last funding height 12099"));
        let mut late = Market::new();
        late.ledger = market.ledger.clone();
        late.client.nonce = market.client.nonce;
        late.rotate_secret(true, 15);
        assert_eq!(review(&late, true, 12100, &top_up), Err(Code::Expired));
        assert_ne!(late.apply(12100, true, &top_up), Outcome::Success);
        assert_eq!(market.apply(12099, true, &top_up), Outcome::Success);

        // One redemption through 12243 under the fixed key K(13).
        let total = signed_total(&market, tab, 3, 2_500_000, 13);
        let redeem = [&[38u8][..], &total].concat();
        assert_eq!(review(&market, false, 12244, &redeem), Err(Code::Expired));
        assert_eq!(
            review(&market, true, 12243, &redeem),
            Err(Code::PermissionDenied)
        );
        let forged = [&[38u8][..], &signed_total(&market, tab, 3, 2_500_000, 15)].concat();
        assert_eq!(
            review(&market, false, 12243, &forged),
            Err(Code::Unverified)
        );
        let over = [&[38u8][..], &signed_total(&market, tab, 4, 6_000_001, 13)].concat();
        assert_eq!(
            review(&market, false, 12243, &over),
            Err(Code::InsufficientFunds)
        );
        let text = review(&market, false, 12243, &redeem).unwrap();
        assert!(text.contains("Pay 2500000 to provider"), "{text}");
        assert!(text.contains("and 3500000 to client"));
        assert!(text.contains("Redemption allowed through height 12243"));
        let before = balance(&market, client);
        assert_eq!(market.apply(12243, false, &redeem), Outcome::Success);
        assert!(balance(&market, client) > before + 3_500_000);
        let again = [&[38u8][..], &signed_total(&market, tab, 4, 3_000_000, 13)].concat();
        assert_eq!(review(&market, false, 12243, &again), Err(Code::NotFound));

        // The unredeemed tab refunds from 12244, to the client, by anyone.
        let close = tab_action(39, other, None);
        assert_eq!(review(&market, true, 12243, &close), Err(Code::Busy));
        let text = review(&market, false, 12244, &close).unwrap();
        assert!(text.contains("return 3000000 to client"), "{text}");
        let before = balance(&market, client);
        assert_eq!(market.apply(12244, false, &close), Outcome::Success);
        assert!(balance(&market, client) > before + 3_000_000);
        assert_eq!(review(&market, true, 12244, &close), Err(Code::NotFound));
    }
}
