//! The human provider dispute (tag 53). Public disclosure has its
//! own approval before the transaction review, on sign and on submit.

use std::fmt::Write as _;

use nacre_crypto::Net;
use nacre_ledger::{
    AuthorityPolicy, CHALLENGE_ESCROW, Ledger, SignedTx, TransactionQuote, UnsignedTx, dispute_view,
};

use super::{Context, hex};
use crate::local::{manifest::schema::Code, service_dispute};

pub(super) const TAG: u8 = 53;

/// The disclosure prompt and the transaction lines of one filing.
pub(super) fn review(
    context: &Context<'_>,
    fields: &[u8],
    reserve: u128,
) -> Result<(String, String), Code> {
    let view = dispute_view(fields).map_err(|_| Code::InvalidArgument)?;
    let outcome = service_dispute::review(
        &view,
        context.height,
        context.valid_until,
        context.ledger,
        context.history,
        context.sender,
        reserve,
    )?;
    let disclosure = format!(
        "Public disclosure for a provider dispute\n\
         Filing publishes on chain permanently the complete prompt ({} IDs), the output\n\
         ({} IDs) including any tool calls, request {}, signed quote {} and the provider's\n\
         signed receipt for tab {} sequence {}\nApprove this public disclosure separately.\n",
        view.prompt,
        view.output,
        hex(view.request_hash),
        hex(view.quote),
        hex(view.tab),
        view.sequence,
    );
    let mut text = String::new();
    let _ = writeln!(
        text,
        "Dispute provider {} epoch {} at output position {}\n\
         Service at height {} on Release height {}; filing allowed through height {}\n\
         Challenge escrow {CHALLENGE_ESCROW} from reporter {}\n\
         If the provider conformed: the escrow goes to the provider and nothing is slashed\n\
         If a violation is proven: historical stake {} ({}) is consumed once, the reporter\n\
         receives {} and {} is burned, its storage deposit {} returns to {}\n\
         The provider record is frozen (status 1) until height {}; reactivation needs a fresh stake",
        hex(outcome.provider),
        view.epoch,
        view.position,
        outcome.service,
        view.release.point.height,
        outcome.deadline,
        hex(context.sender),
        hex(outcome.stake),
        outcome.amount,
        outcome.reward,
        outcome.burn,
        outcome.refund,
        hex(outcome.depositor),
        outcome.frozen_until,
    );
    if let Some((stake, release)) = outcome.exit {
        let _ = writeln!(
            text,
            "Current stake {} starts exit with release at height {release}",
            hex(stake)
        );
    }
    let _ = writeln!(
        text,
        "Either verdict is final once included and expires at height {}",
        outcome.expiry
    );
    Ok((disclosure, text))
}

/// Fee terms for a sole tag 53, which the generic simulation cannot settle
/// without history. A signed filing must also verify its proofs.
#[allow(clippy::too_many_arguments)]
pub(super) fn quote(
    opening: &Ledger,
    net: Net,
    height: u64,
    base_rate: u128,
    policy: AuthorityPolicy,
    tx: &UnsignedTx<'_>,
    signed: Option<&SignedTx<'_>>,
    length: usize,
) -> Result<TransactionQuote, Code> {
    if tx.net() != (net.network_id(), net.fork_id()) {
        return Err(Code::WrongBranch);
    }
    if height > tx.valid_until() {
        return Err(Code::Expired);
    }
    if base_rate == 0 || tx.max_base_fee() < base_rate {
        return Err(Code::InvalidArgument);
    }
    if let Some(signed) = signed {
        signed
            .request(net, base_rate)
            .prepare_inclusion(opening, height, policy)
            .map_err(|_| Code::Unverified)?;
    }
    let reserve = base_rate
        .checked_mul(tx.unit_limit().into())
        .and_then(|fee| fee.checked_add(tx.tip()))
        .ok_or(Code::InvalidArgument)?;
    Ok(TransactionQuote {
        payer: tx
            .sponsor()
            .map_or(tx.sender().participant.account, |sponsor| sponsor.account),
        base_rate,
        units: 2000 + 16 * length as u64,
        tip: tx.tip(),
        reserve,
        deposits: 0,
        burn: 0,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use nacre_codec::Hash;
    use nacre_ledger::{Account, DisputeView, Ledger, PROVIDER_BOND};
    use nacre_order::node::At;

    use super::super::{Operation, Review};
    use crate::local::{
        manifest::schema::Code,
        serve_reads::tests::registered,
        service_dispute::ServiceAnchor,
        service_fixture::{Market, Service, provider_fields},
    };

    fn block(height: u64) -> Hash {
        let mut id = [0x42; 32];
        id[..8].copy_from_slice(&height.to_le_bytes());
        id
    }

    /// Signed ProviderDispute fields for service at `anchor` under K(7).
    fn evidence(market: &Market, epoch: u64, anchor: u64, output: &[u32]) -> Vec<u8> {
        Service::new(
            market.net,
            market.owner.account,
            epoch,
            block(anchor),
            [0x7a; 32],
            3,
            output,
            1,
            7,
            [3_000_000, 9_000_000],
            None,
        )
        .dispute(0)
    }

    fn resolve(view: &DisputeView, books: &BTreeMap<u64, Ledger>) -> Result<ServiceAnchor, Code> {
        let height = u64::from_le_bytes(view.anchor[..8].try_into().unwrap());
        if view.anchor != block(height) {
            return Err(Code::InvalidArgument);
        }
        let (_, ledger) = books
            .range(..=height)
            .next_back()
            .ok_or(Code::MissingData)?;
        let release = view.release.point.height;
        let deadline = release
            .checked_add(nacre_ledger::DISPUTE_WINDOW)
            .filter(|&deadline| (release..deadline).contains(&height))
            .ok_or(Code::InvalidArgument)?;
        let at = At {
            network: view.net.network_id(),
            fork: view.net.fork_id(),
            height,
            block_id: view.anchor,
        };
        Ok(ServiceAnchor {
            at,
            ledger: ledger.clone(),
            deadline,
        })
    }

    struct Filing {
        disclosure: Option<String>,
        text: String,
    }

    fn file(
        market: &Market,
        operation: Operation,
        height: u64,
        valid_until: u64,
        fields: &[u8],
        books: &BTreeMap<u64, Ledger>,
    ) -> Result<Filing, Code> {
        let action = [&[53u8][..], fields].concat();
        let core = market.core(true, &action, valid_until);
        let bytes = if operation == Operation::Submit {
            market.sign(true, &core)
        } else {
            core
        };
        let (opening, _) = market.parent(height).transaction_opening().unwrap();
        let at = At {
            network: market.net.network_id(),
            fork: market.net.fork_id(),
            height: height - 1,
            block_id: block(height - 1),
        };
        let history = |view: DisputeView| resolve(&view, books);
        let review = Review::at(
            &opening,
            height,
            1,
            at,
            market.policy,
            operation,
            &bytes,
            &history,
        )?;
        Ok(Filing {
            disclosure: review.disclosure.clone(),
            text: review.describe(),
        })
    }

    #[test]
    fn service_12087() {
        let mut market = Market::new();
        let mut books = BTreeMap::new();
        let (a, b) = registered(&mut market);
        books.insert(12087, market.ledger.clone());
        // Epoch 1 at 12088 serves on stake A, then A is replaced by B.
        market.apply(12088, false, &provider_fields(52, 3, 7, a));
        books.insert(12088, market.ledger.clone());
        market.apply(12089, false, &provider_fields(52, 3, 7, b));
        books.insert(12089, market.ledger.clone());
        let fields = evidence(&market, 1, 12088, &[11, 12]);

        // Filing for Release 12087 is accepted from 12088 through 12103 only.
        for (height, accepted) in [
            (12087, false),
            (12088, false),
            (12103, true),
            (12104, false),
        ] {
            let filing = file(&market, Operation::Sign, height, 12103, &fields, &books);
            match (height, filing) {
                (_, Ok(_)) => assert!(accepted, "{height}"),
                // 12088 is the service block itself: no later anchor exists yet.
                (12088, Err(code)) => assert_eq!(code, Code::InvalidArgument),
                (_, Err(code)) => assert_eq!(code, Code::Expired, "{height}"),
            }
        }
        assert_eq!(
            file(&market, Operation::Sign, 12097, 12104, &fields, &books).err(),
            Some(Code::InvalidArgument)
        );
        // Empty or positionless evidence is refused before any disclosure.
        let empty = evidence(&market, 1, 12088, &[]);
        assert_eq!(
            file(&market, Operation::Sign, 12097, 12103, &empty, &books).err(),
            Some(Code::InvalidArgument)
        );
        // Stale epoch evidence and an unknown anchor are refused.
        for stale in [
            evidence(&market, 0, 12088, &[11]),
            evidence(&market, 1, 12095, &[11]),
        ] {
            assert_eq!(
                file(&market, Operation::Sign, 12097, 12103, &stale, &books).err(),
                Some(Code::InvalidArgument)
            );
        }

        // Both outcomes at 12097: the historical stake A is the one at risk,
        // the current stake B starts exit and the record freezes.
        let filing = file(&market, Operation::Sign, 12097, 12103, &fields, &books).unwrap();
        let hex = |id: Hash| blake3::Hash::from_bytes(id).to_hex().to_string();
        for line in [
            "the escrow goes to the provider and nothing is slashed".to_owned(),
            format!(
                "historical stake {} ({PROVIDER_BOND}) is consumed once",
                hex(a)
            ),
            format!(
                "receives {} and {} is burned",
                PROVIDER_BOND / 2,
                PROVIDER_BOND / 2
            ),
            "frozen (status 1) until height 16129".to_owned(),
            format!(
                "Current stake {} starts exit with release at height 12117",
                hex(b)
            ),
            "expires at height 12114".to_owned(),
            "filing allowed through height 12103".to_owned(),
            "Challenge escrow 1000000".to_owned(),
        ] {
            assert!(filing.text.contains(&line), "{line}\n{}", filing.text);
        }
        let disclosure = filing.disclosure.unwrap();
        assert!(
            disclosure.contains("complete prompt (1 IDs)"),
            "{disclosure}"
        );
        assert!(disclosure.contains("output\n(2 IDs)"), "{disclosure}");
        assert!(!filing.text.contains("Public disclosure"));

        // The reporter needs the escrow on top of its fee reserve.
        let mut poor = Market::new();
        poor.ledger = market.ledger.clone();
        poor.ledger
            .update_account(poor.client.account, Account::with_balance(8_999_999))
            .unwrap();
        assert_eq!(
            file(&poor, Operation::Sign, 12097, 12103, &fields, &books).err(),
            Some(Code::InsufficientFunds)
        );

        // Disclosure is approved separately and first, on sign and on submit.
        for operation in [Operation::Sign, Operation::Submit] {
            let action = [&[53u8][..], &fields].concat();
            let core = market.core(true, &action, 12103);
            let bytes = if operation == Operation::Submit {
                market.sign(true, &core)
            } else {
                core
            };
            let (opening, _) = market.parent(12097).transaction_opening().unwrap();
            let at = At {
                network: market.net.network_id(),
                fork: market.net.fork_id(),
                height: 12096,
                block_id: block(12096),
            };
            let history = |view: DisputeView| resolve(&view, &books);
            let review = Review::at(
                &opening,
                12097,
                1,
                at,
                market.policy,
                operation,
                &bytes,
                &history,
            )
            .unwrap();
            let mut shown = Vec::new();
            let declined = review
                .authorize(
                    |text| {
                        shown.push(text.to_owned());
                        Err(Code::Cancelled.into())
                    },
                    || panic!("declined disclosure reached the live check"),
                    || -> Result<(), crate::failure::Failure> {
                        panic!("declined disclosure reached signing")
                    },
                )
                .unwrap_err();
            assert_eq!(declined.request_code(), Code::Cancelled);
            assert_eq!(shown.len(), 1);
            assert!(shown[0].starts_with("Public disclosure"));
            let mut shown = Vec::new();
            review
                .authorize(
                    |text| {
                        shown.push(text.to_owned());
                        Ok(())
                    },
                    || Ok(()),
                    || Ok(()),
                )
                .unwrap();
            assert_eq!(shown.len(), 2);
            assert!(shown[1].contains("Dispute provider"));
        }
    }
}
