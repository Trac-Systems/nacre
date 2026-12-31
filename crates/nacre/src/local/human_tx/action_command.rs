//! Assemble, review, sign and queue a single action in the private terminal.

use super::*;
use crate::local::{
    manifest::{Operation as Row, Role},
    spend::check_human_spend,
};

/// Other human commands have their own flows. Contracts stay disabled.
pub(in crate::local) fn tag(row: &Row) -> Option<u8> {
    row.tag().filter(|tag| {
        matches!(row.role, Role::H)
            && matches!(*tag, 2..=8 | 25..=35 | 38 | 51..=53 | safety::COMMIT | safety::OPEN)
    })
}

pub(in crate::local) fn run(
    data: Option<&Path>,
    tag: u8,
    input: &Value,
    json: bool,
) -> Result<ExitCode, Failure> {
    let fields = Submission::read(input)?;
    if fields.action.first() != Some(&tag) {
        return Err(Code::InvalidArgument.into());
    }
    if tag == safety::OPEN && input.get("disclose") != Some(&Value::Bool(true)) {
        return Err(Code::HumanActionRequired.into());
    }
    let mut terminal = human_terminal()?;
    let launcher = approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let subject = crate::local::grants::access::prepare(&launcher, &mut terminal)?;
    let id = with_wallet_archive(&launcher, |node, same_archive| {
        if node.conflict().is_some() {
            return Err(Code::Unverified.into());
        }
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        let at = pin.at();
        let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
        if net != subject.net || (fields.at.network, fields.at.fork) != (at.network, at.fork) {
            return Err(Code::WrongBranch.into());
        }
        if fields.at != at {
            return Err(Code::StaleReference.into());
        }
        let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
        let (opening, height) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
        let body = opening
            .account(fields.account)
            .map_err(fees::quote_error)?
            .ok_or(Code::NotFound)?;
        let role = if tag == 5 {
            Signer::Recovery
        } else {
            Signer::Master
        };
        let custody_account = match body.auth.as_ref() {
            Some(rule) => {
                let key = rule_key(rule, &role)?;
                h(
                    HashContext::Account,
                    &AuthRule::Single(Box::new(key)).encode_to_vec(),
                )
            }
            None if role == Signer::Master => fields.account,
            None => return Err(Code::PermissionDenied.into()),
        };
        let history = |view: nacre_ledger::DisputeView| {
            let anchor = crate::local::service_dispute::anchor(node, &pin, view.anchor, view.net)?;
            crate::local::service_dispute::resolve_service(&view, &anchor)
        };
        let custody = wallet_custody(root, false)?;
        let wallet = LockedWallet::open_at(&custody, WALLET_FILE).map_err(wallet_failure)?;
        let mut available = wallet_allowance(&mut terminal)?;
        wallet
            .with_transaction_primary(
                Account {
                    id: custody_account,
                    net,
                },
                crate::local::cli::signing_net(root)?,
                &mut available,
                &mut terminal,
                |primary, terminal| {
                    let key = primary.public_key().map_err(wallet_failure)?;
                    let initial = body
                        .auth
                        .is_none()
                        .then(|| AuthRule::Single(Box::new(key.clone())));
                    let core = fields.core(net, role, initial, policy)?;
                    let review = Review::new(&pin, Operation::Sign, &core, &history)?.check_safety(node, &pin)?;
                    let scheduled = safety::schedule(root, &subject.principal, &pin, &review)?;
                    let (_, expected, message) = review.signer(&pin)?;
                    if key != expected {
                        return Err(Code::PermissionDenied.into());
                    }
                    fields.verify_sponsor(&opening, net, &core, policy)?;
                    let spend = spend_bound(&fields, tag, &opening, &review.quote)?;
                    check_human_spend(input, fields.account, height, review.quote.reserve, spend)?;
                    if let Some((_, opening, _)) = &scheduled {
                        opening.check_budget(input, &review, spend)?;
                    }
                    let queued = queued_copy(root, review.id)?;
                    if queued.is_none() {
                        check_queue_room(root, review.id)?;
                    }
                    same_archive()?;
                    if let Some(disclosure) = &review.disclosure {
                        terminal.approve(disclosure).map_err(wallet_failure)?;
                    }
                    let description = match &scheduled {
                        Some((_, _, disclosure)) => format!("{}\n{disclosure}\nApprove signing and queueing the reservation for the local producer.", review.describe()),
                        None => format!("{}\nApprove signing and queueing this transaction for the local producer.", review.describe()),
                    };
                    terminal.approve(&description).map_err(wallet_failure)?;
                    terminal.check_foreground().map_err(wallet_failure)?;
                    same_archive()?;
                    let (witness, opening_witness) = primary.sign_with_opening(
                        &message, scheduled.as_ref().map(|(_, opening, _)| opening.message())
                    ).map_err(wallet_failure)?;
                    let bytes = match queued {
                        Some(bytes) => {
                            let queued = QueuedTx::read(&bytes, &hex(review.id), policy)?;
                            let bytes = queued.raw.to_vec();
                            let signed = signed_tx(&bytes, policy)?;
                            let proof = signed.request(net, review.quote.base_rate).sender_proof;
                            if fields.signed(&core, &proof.encode_to_vec(), policy)? != bytes {
                                return Err(Code::StaleReference.into());
                            }
                            bytes
                        }
                        None => {
                            let proof =
                                Proof::new(vec![witness])
                                    .map_err(fees::quote_error)?;
                            fields.signed(&core, &proof.encode_to_vec(), policy)?
                        }
                    };
                    let submit = Review::new(&pin, Operation::Submit, &bytes, &history)?.check_safety(node, &pin)?;
                    same_archive()?;
                    if let Some((id, opening, _)) = &scheduled {
                        opening.retain(root, &subject.principal, &pin, *id, opening_witness)?;
                    }
                    safety::record_submission(root, &subject.principal, &pin, &submit)?;
                    submit.enqueue(root, || terminal.check_foreground().map_err(wallet_failure))
                },
            )
            .map_err(wallet_failure)?
    })?;
    report(
        &Value::Object([("id".into(), Value::String(hex(id)))].into()),
        "Id",
        json,
    )
}

pub(in crate::local) fn spend_bound(
    fields: &Submission,
    tag: u8,
    opening: &Ledger,
    quote: &TransactionQuote,
) -> Result<u128, Code> {
    let principal = match tag {
        8 => {
            // A self-paid close uses the fixed-width local hybrid proof.
            // Its unused reserve follows the rest of the swept balance.
            let balance = opening
                .spendable(fields.account)
                .map_err(fees::quote_error)?;
            let fee = if quote.payer == fields.account {
                quote
                    .base_rate
                    .checked_mul(quote.units.into())
                    .and_then(|base| base.checked_add(quote.tip))
                    .ok_or(Code::LimitExceeded)?
            } else {
                0
            };
            balance.checked_sub(fee).ok_or(Code::InsufficientFunds)?
        }
        25 => {
            let amount = fields.action.get(2..).ok_or(Code::InvalidArgument)?;
            u128::decode(&mut Reader::new(amount)).map_err(fees::quote_error)?
        }
        53 => nacre_ledger::CHALLENGE_ESCROW,
        safety::COMMIT => {
            opening
                .safety_terms()
                .ok_or(Code::Unsupported)?
                .reporter_principal
        }
        _ => 0,
    };
    principal
        .checked_add(quote.burn)
        .and_then(|total| total.checked_add(quote.deposits))
        .ok_or(Code::LimitExceeded)
}
