//! Provider keys, the exclusive provider stake and exit (tags 25–27
//! on provider stakes, 51 and 52). The ledger simulation in the shared
//! review is authoritative. These checks name the refusal before signing
//! and show the liability that each change keeps.

use std::fmt::Write as _;

use nacre_codec::{BoundedBytes, Decode, Hash, Reader};
use nacre_ledger::{DISPUTE_WINDOW, PROVIDER_BOND};

use super::{Context, hex};
use crate::local::manifest::schema::Code;

pub(super) const TAGS: &[u8] = &[25, 26, 27, 51, 52];

fn invalid(_: nacre_codec::Error) -> Code {
    Code::InvalidArgument
}

pub(super) fn review(context: &Context<'_>, tag: u8, fields: &[u8]) -> Result<String, Code> {
    let mut r = Reader::new(fields);
    let mut text = String::new();
    let ledger = context.ledger;
    let h = context.height;
    let unverified = |_| Code::Unverified;
    match tag {
        25 => {
            let provider = bool::decode(&mut r).map_err(invalid)?;
            let amount = u128::decode(&mut r).map_err(invalid)?;
            let delay = u64::decode(&mut r).map_err(invalid)?;
            // Generic stakes belong to the owner-action review.
            if !provider {
                return Err(Code::Unsupported);
            }
            if amount < PROVIDER_BOND {
                return Err(Code::InsufficientFunds);
            }
            let _ = writeln!(
                text,
                "Lock exclusive provider stake {amount} (minimum bond {PROVIDER_BOND})\n\
                 Exit delay {delay} blocks, at least {DISPUTE_WINDOW} for service liability"
            );
        }
        26 | 27 => {
            let id = Hash::decode(&mut r).map_err(invalid)?;
            let stake = ledger
                .stake(id)
                .map_err(unverified)?
                .ok_or(Code::NotFound)?;
            if !stake.body.provider {
                return Err(Code::Unsupported);
            }
            if stake.body.owner != context.sender {
                return Err(Code::PermissionDenied);
            }
            let amount = stake.body.amount;
            if tag == 26 {
                if stake.body.release.is_some() {
                    return Err(Code::InvalidArgument);
                }
                let release = h
                    .checked_add(stake.body.delay.max(DISPUTE_WINDOW))
                    .ok_or(Code::InvalidArgument)?;
                let _ = writeln!(
                    text,
                    "Unstake provider stake {} amount {amount}\nRelease at height {release}\n\
                     Last service height {}, evidence can be filed through height {}",
                    hex(id),
                    h - 1,
                    h - 1 + DISPUTE_WINDOW
                );
                if let Some(record) = ledger.provider(context.sender).map_err(unverified)?
                    && record.body.stake == id
                    && record.body.status == 0
                {
                    let _ = writeln!(text, "Disables current provider service now");
                }
            } else {
                // Only a due, unslashed stake can be withdrawn.
                let release = stake.body.release.ok_or(Code::Busy)?;
                if h < release {
                    return Err(Code::Busy);
                }
                let _ = writeln!(
                    text,
                    "Withdraw provider stake {} released at height {release}\nReturn {amount} to {}",
                    hex(id),
                    hex(context.sender)
                );
            }
        }
        51 | 52 => {
            let peer = Hash::decode(&mut r).map_err(invalid)?;
            let kem = <[u8; 1216]>::decode(&mut r).map_err(invalid)?;
            let signing = BoundedBytes::<4096>::decode(&mut r).map_err(invalid)?;
            let id = Hash::decode(&mut r).map_err(invalid)?;
            let old = ledger.provider(context.sender).map_err(unverified)?;
            if (tag == 52) != old.is_some() {
                return Err(Code::InvalidArgument);
            }
            match ledger.stake(id).map_err(unverified)? {
                None => return Err(Code::NotFound),
                Some(stake) if stake.body.owner != context.sender || !stake.body.provider => {
                    return Err(Code::PermissionDenied);
                }
                Some(stake) if stake.body.amount < PROVIDER_BOND => {
                    return Err(Code::InsufficientFunds);
                }
                Some(stake) if stake.body.release.is_some() => return Err(Code::InvalidArgument),
                Some(_) => {}
            }
            let epoch = match &old {
                Some(old) => {
                    if h < old.body.frozen {
                        return Err(Code::Busy);
                    }
                    if old.body.status != 0 && old.body.stake == id {
                        return Err(Code::InvalidArgument);
                    }
                    old.body.epoch.checked_add(1).ok_or(Code::InvalidArgument)?
                }
                None => 0,
            };
            let action = if tag == 51 { "Register" } else { "Update" };
            let _ = writeln!(
                text,
                "{action} provider {} at epoch {epoch}\nPeer key {}\nX25519 key {}\n\
                 ML-KEM key digest {}\nSigning key digest {}\nBond stake {}",
                hex(context.sender),
                hex(peer),
                hex(kem[..32].try_into().map_err(|_| Code::Internal)?),
                blake3::hash(&kem[32..]).to_hex(),
                blake3::hash(signing.as_slice()).to_hex(),
                hex(id)
            );
            if let Some(old) = &old {
                let _ = writeln!(
                    text,
                    "Quotes for epoch {} and earlier stop at this height. Retired components can never return",
                    old.body.epoch
                );
                if old.body.status == 0 && old.body.stake != id {
                    let prior = ledger
                        .stake(old.body.stake)
                        .map_err(unverified)?
                        .ok_or(Code::Unverified)?;
                    let release = h
                        .checked_add(prior.body.delay.max(DISPUTE_WINDOW))
                        .ok_or(Code::InvalidArgument)?;
                    let _ = writeln!(
                        text,
                        "Old stake {} starts exit, release at height {release}\n\
                         It stays liable for service through height {} and evidence through height {}",
                        hex(old.body.stake),
                        h - 1,
                        h - 1 + DISPUTE_WINDOW
                    );
                }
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
pub(in crate::local) mod tests {
    use nacre_codec::Encode;
    use nacre_ledger::{Outcome, PROVIDER_BOND};
    use nacre_order::node::At;

    use super::super::{Operation, Review};
    use crate::local::{
        manifest::schema::Code,
        service_fixture::{Market, provider_fields, stake_action},
    };

    /// Review a client or owner action for inclusion at `height`.
    pub(in crate::local) fn review(
        market: &Market,
        client: bool,
        height: u64,
        action: &[u8],
    ) -> Result<String, Code> {
        review_with(market, client, height, action, &|_| Err(Code::MissingData))
    }

    /// The same review with settled ancestors for history-bound actions.
    pub(in crate::local) fn review_with(
        market: &Market,
        client: bool,
        height: u64,
        action: &[u8],
        history: crate::local::service_dispute::History<'_>,
    ) -> Result<String, Code> {
        let core = market.core(client, action, height + 10);
        let (opening, at_height) = market.parent(height).transaction_opening().unwrap();
        assert_eq!(at_height, height);
        let at = At {
            network: market.net.network_id(),
            fork: market.net.fork_id(),
            height: height - 1,
            block_id: [0; 32],
        };
        Review::at(
            &opening,
            height,
            1,
            at,
            market.policy,
            Operation::Sign,
            &core,
            history,
        )
        .map(|review| review.describe())
    }

    fn stake_id(action: u8, id: nacre_codec::Hash) -> Vec<u8> {
        let mut fields = vec![action];
        id.encode(&mut fields);
        fields
    }

    /// Review, then settle the same bytes through consensus.
    fn reviewed(market: &mut Market, height: u64, action: &[u8]) -> String {
        let text = review(market, false, height, action).unwrap();
        assert_eq!(market.apply(height, false, action), Outcome::Success);
        text
    }

    #[test]
    fn provider_epochs() {
        let mut market = Market::new();
        let bond = stake_action(PROVIDER_BOND, 20);
        // A short provider stake is refused before signing.
        assert_eq!(
            review(&market, false, 12079, &stake_action(PROVIDER_BOND - 1, 20)),
            Err(Code::InsufficientFunds)
        );
        let mut generic = stake_action(PROVIDER_BOND, 20);
        generic[1] = 0;
        // A generic stake takes the owner-action review.
        let text = review(&market, false, 12079, &generic).unwrap();
        assert!(text.contains("Lock generic stake") && !text.contains("bond"));
        let a = market.created(false, &bond, 12080, 8);
        assert!(reviewed(&mut market, 12080, &bond).contains("minimum bond 100000000000"));
        let b = market.created(false, &bond, 12081, 8);
        reviewed(&mut market, 12081, &bond);
        // A short stake created outside review still cannot back a record.
        let short = stake_action(PROVIDER_BOND - 1, 20);
        let s = market.created(false, &short, 12082, 8);
        assert_eq!(market.apply(12082, false, &short), Outcome::Success);
        assert_eq!(
            review(&market, false, 12087, &provider_fields(51, 3, 5, s)),
            Err(Code::InsufficientFunds)
        );
        assert_eq!(
            review(&market, false, 12087, &provider_fields(52, 3, 5, a)),
            Err(Code::InvalidArgument)
        );

        // 14 §1 vector: register at 12087, key-only rotation at 12088.
        let text = reviewed(&mut market, 12087, &provider_fields(51, 3, 5, a));
        assert!(text.contains("Register provider") && text.contains("at epoch 0"));
        assert_eq!(
            review(&market, false, 12088, &provider_fields(51, 3, 7, a)),
            Err(Code::InvalidArgument)
        );
        let text = reviewed(&mut market, 12088, &provider_fields(52, 3, 7, a));
        assert!(text.contains("at epoch 1") && text.contains("Quotes for epoch 0"));
        assert!(!text.contains("starts exit"));

        // Reused keys are refused: a retired signing key, the account's own
        // key as peer and an unchanged update.
        for refused in [
            provider_fields(52, 3, 5, b),
            provider_fields(52, 1, 7, b),
            provider_fields(52, 3, 7, a),
        ] {
            assert!(review(&market, false, 12089, &refused).is_err());
        }
        // Stake-only rotation to B at 12089 starts A's exit, release 12109.
        let text = reviewed(&mut market, 12089, &provider_fields(52, 3, 7, b));
        assert!(text.contains("at epoch 2"), "{text}");
        assert!(text.contains("release at height 12109"), "{text}");
        assert!(text.contains("service through height 12088 and evidence through height 12104"));
        let record = market
            .ledger
            .provider(market.owner.account)
            .unwrap()
            .unwrap();
        assert_eq!((record.body.epoch, record.body.stake), (2, b));
        let old = market.ledger.stake(a).unwrap().unwrap();
        assert_eq!(
            (old.body.amount, old.body.release),
            (PROVIDER_BOND, Some(12109))
        );
        // A reactivation or rebinding can never reuse the exiting stake.
        assert_eq!(
            review(&market, false, 12090, &provider_fields(52, 3, 9, a)),
            Err(Code::InvalidArgument)
        );
        // A violation verdict at 12097 freezes the record through 16128 and
        // the current stake B starts exit with release 12117.
        market
            .ledger
            .freeze_provider_fixture(market.owner.account, 12097 + 4032)
            .unwrap();
        let text = reviewed(&mut market, 12097, &stake_id(26, b));
        assert!(text.contains("Release at height 12117"), "{text}");
        assert!(!text.contains("Disables current provider service"));
        let c = market.created(false, &bond, 12098, 8);
        reviewed(&mut market, 12098, &bond);
        // Frozen reactivation is refused even with a fresh stake.
        assert_eq!(
            review(&market, false, 12100, &provider_fields(52, 3, 9, c)),
            Err(Code::Busy)
        );
        // The old stake keeps its liability until release.
        assert_eq!(
            review(&market, false, 12108, &stake_id(27, a)),
            Err(Code::Busy)
        );
        let text = reviewed(&mut market, 12109, &stake_id(27, a));
        assert!(text.contains("Return 100000000000"));
        assert!(market.ledger.stake(a).unwrap().is_none());
        assert_eq!(
            review(&market, false, 12116, &stake_id(27, b)),
            Err(Code::Busy)
        );
        assert_eq!(
            review(&market, false, 12116, &provider_fields(52, 3, 9, b)),
            Err(Code::InvalidArgument)
        );
        reviewed(&mut market, 12117, &stake_id(27, b));
        assert_eq!(
            review(&market, false, 16128, &provider_fields(52, 3, 9, c)),
            Err(Code::Busy)
        );
        let text = reviewed(&mut market, 16129, &provider_fields(52, 3, 9, c));
        assert!(text.contains("at epoch 3"));
        let record = market
            .ledger
            .provider(market.owner.account)
            .unwrap()
            .unwrap();
        assert_eq!((record.body.status, record.body.stake), (0, c));
    }
}
