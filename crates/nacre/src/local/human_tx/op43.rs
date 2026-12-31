//! Recurring payments on the checked opening ledger.

use nacre_ledger::{LedgerKey, LedgerLeaf, Principal};

use super::*;

pub(super) const CANCEL_TAGS: [u8; 2] = [18, 21];

pub(in crate::local) fn cancel_tag(name: &str) -> Option<u8> {
    match name {
        "wallet/stream-cancel" => Some(18),
        "wallet/schedule-cancel" => Some(21),
        _ => None,
    }
}

struct Payment {
    creator: Hash,
    principal: Principal,
    depositor: Hash,
    deposit: u128,
    due: u128,
    unearned: u128,
}

fn payment(ledger: &Ledger, height: u64, tag: u8, id: Hash) -> Result<Payment, Code> {
    let key = match tag {
        17 | 18 => LedgerKey::Stream(id),
        20 | 21 => LedgerKey::Schedule(id),
        _ => return Err(Code::Internal),
    };
    let (creator, principal, depositor, deposit, total, accrued, paid) =
        match ledger.get(&key).map_err(|_| Code::Unverified)? {
            Some(LedgerLeaf::Stream(entry)) => {
                let body = &entry.body;
                (
                    body.creator,
                    body.principal,
                    entry.depositor,
                    entry.deposit,
                    body.principal.amount,
                    body.accrued(height),
                    body.paid,
                )
            }
            Some(LedgerLeaf::Schedule(entry)) => {
                let body = &entry.body;
                let total = body
                    .principal
                    .amount
                    .checked_mul(u128::from(body.count))
                    .ok_or(Code::Unverified)?;
                (
                    body.creator,
                    body.principal,
                    entry.depositor,
                    entry.deposit,
                    total,
                    body.accrued(height),
                    body.paid,
                )
            }
            None => return Err(Code::NotFound),
            _ => return Err(Code::Unverified),
        };
    Ok(Payment {
        creator,
        principal,
        depositor,
        deposit,
        due: accrued.checked_sub(paid).ok_or(Code::Unverified)?,
        unearned: total.checked_sub(accrued).ok_or(Code::Unverified)?,
    })
}

pub(super) fn check_claim(
    ledger: &Ledger,
    height: u64,
    sender: Hash,
    tag: u8,
    fields: &[u8],
    sole_action: bool,
) -> Result<(), Code> {
    let id = Hash::decode_exact(fields).map_err(fees::quote_error)?;
    let payment = payment(ledger, height, tag, id)?;
    // Settlement checks the beneficiary and accrual in order for a batch.
    if sole_action {
        if sender != payment.principal.to {
            return Err(Code::PermissionDenied);
        }
        if payment.due == 0 {
            return Err(Code::InvalidArgument);
        }
    }
    Ok(())
}

pub(super) fn review(context: &Context<'_>, tag: u8, fields: &[u8]) -> Result<String, Code> {
    let id = Hash::decode_exact(fields).map_err(fees::quote_error)?;
    let next = payment(context.ledger, context.height, tag, id)?;
    if context.sender != next.creator {
        return Err(Code::PermissionDenied);
    }
    let kind = if tag == 18 { "stream" } else { "schedule" };
    let mut text = format!(
        "Cancel {kind} {}\nAsset {}\nAt inclusion height {}\nAccrued unpaid {} to beneficiary {}\n\
         Unearned remainder {} to creator {}\nStorage deposit return {} NACRE to {}\n",
        hex(id),
        hex(next.principal.asset),
        context.height,
        next.due,
        hex(next.principal.to),
        next.unearned,
        hex(next.creator),
        next.deposit,
        hex(next.depositor),
    );
    if context.valid_until > context.height {
        let deadline = payment(context.ledger, context.valid_until, tag, id)?;
        let _ = writeln!(
            text,
            "At the signed deadline, up to {} to the beneficiary and {} unearned to the creator.",
            deadline.due, deadline.unearned
        );
    }
    text.push_str("Intervening claims reduce the unpaid amount at inclusion.\n");
    Ok(text)
}

pub(in crate::local) fn run(
    data: Option<&Path>,
    tag: u8,
    input: &Value,
    json: bool,
) -> Result<ExitCode, Failure> {
    let submission = Submission::read(input)?;
    if submission.action.first() != Some(&tag) {
        return Err(Code::InvalidArgument.into());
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
        if pin.at() != submission.at {
            return Err(Code::StaleReference.into());
        }
        let net = Net::new(pin.at().network, pin.at().fork).map_err(|_| Code::Unverified)?;
        if net != subject.net {
            return Err(Code::WrongBranch.into());
        }
        let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
        let (opening, height) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
        let account = Account {
            id: submission.account,
            net,
        };
        let body = opening
            .account(account.id)
            .map_err(fees::quote_error)?
            .ok_or(Code::InsufficientFunds)?;
        let custody = wallet_custody(root, false)?;
        let wallet = LockedWallet::open_at(&custody, WALLET_FILE).map_err(wallet_failure)?;
        let mut available = wallet_allowance(&mut terminal)?;
        wallet
            .with_transaction_primary(
                account,
                crate::local::cli::signing_net(root)?,
                &mut available,
                &mut terminal,
                |primary, terminal| {
                    let key = primary.public_key().map_err(wallet_failure)?;
                    let initial = body
                        .auth
                        .is_none()
                        .then(|| AuthRule::Single(Box::new(key.clone())));
                    let core = submission.core(net, Signer::Master, initial, policy)?;
                    let history = |_| Err(Code::MissingData);
                    let review = Review::new(&pin, Operation::Sign, &core, &history)?;
                    let (_, expected, message) = review.signer(&pin)?;
                    if key != expected {
                        return Err(Code::PermissionDenied.into());
                    }
                    super::super::spend::check_human_budget(
                        input,
                        account.id,
                        height,
                        &review.quote,
                    )?;
                    check_queue_room(root, review.id)?;
                    let prompt = format!(
                        "Queue cancellation for principal {}\n{}",
                        subject.principal,
                        review.describe()
                    );
                    same_archive()?;
                    terminal.approve(&prompt).map_err(wallet_failure)?;
                    terminal.check_foreground().map_err(wallet_failure)?;
                    same_archive()?;
                    let proof = Proof::new(vec![primary.sign(&message).map_err(wallet_failure)?])
                        .map_err(fees::quote_error)?;
                    let bytes = submission.signed(&core, &proof.encode_to_vec(), policy)?;
                    let checked = Review::new(&pin, Operation::Submit, &bytes, &history)?;
                    same_archive()?;
                    checked.enqueue(root, || terminal.check_foreground().map_err(wallet_failure))
                },
            )
            .map_err(wallet_failure)?
    })?;
    report(
        &super::super::daemon::object([("id", Value::String(hex(id)))]),
        "Id",
        json,
    )
}
