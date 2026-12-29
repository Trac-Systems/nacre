//! Private transaction review and submission for escrow release and refund.

use std::{path::Path, process::ExitCode};

use nacre_codec::{Decode, Encode, Hash};
use nacre_ledger::{AuthRule, AuthorityPolicy, LedgerKey, LedgerLeaf, Proof, Signer};
use nacre_order::node::Select;

use super::{Context, Operation, Review, Submission, hex, queued_copy, report};
use crate::{
    failure::Failure,
    local::{
        cli::{
            WALLET_FILE, human_terminal, wallet_allowance, wallet_custody, wallet_failure,
            with_wallet_archive,
        },
        codec::Value,
        daemon::startup_failure,
        fees,
        grants::Client,
        launcher::{Launcher, RootKind, approved},
        manifest::schema::Code,
        spend::check_human_budget,
    },
    wallet::{Account, LockedWallet},
};

pub(super) fn review(context: &Context<'_>, tag: u8, fields: &[u8]) -> Result<String, Code> {
    let id = Hash::decode_exact(fields).map_err(|_| Code::InvalidArgument)?;
    let Some(LedgerLeaf::Escrow(entry)) = context
        .ledger
        .get(&LedgerKey::Escrow(id))
        .map_err(|_| Code::Unverified)?
    else {
        return Err(Code::NotFound);
    };
    let escrow = entry.body;
    let before_deadline = context.height < escrow.deadline;
    let (verb, recipient) = if tag == 14 {
        if !before_deadline {
            return Err(Code::Expired);
        }
        if ![escrow.creator, escrow.arbiter].contains(&context.sender) {
            return Err(Code::PermissionDenied);
        }
        ("Release", escrow.principal.to)
    } else {
        if before_deadline && ![escrow.principal.to, escrow.arbiter].contains(&context.sender) {
            return Err(Code::PermissionDenied);
        }
        ("Refund", escrow.creator)
    };
    Ok(format!(
        "{verb} escrow {} at work height {} (deadline {})\n\
         Pay {} of asset {} to {}\nCreator {}, payee {}, arbiter {}\n\
         Return storage deposit {} to {}\n",
        hex(id),
        context.height,
        escrow.deadline,
        escrow.principal.amount,
        hex(escrow.principal.asset),
        hex(recipient),
        hex(escrow.creator),
        hex(escrow.principal.to),
        hex(escrow.arbiter),
        entry.deposit,
        hex(entry.depositor),
    ))
}

pub(in crate::local) fn run(
    data: Option<&Path>,
    tag: u8,
    input: &Value,
    json: bool,
) -> Result<ExitCode, Failure> {
    let mut terminal = human_terminal()?;
    let fields = Submission::read(input)?;
    let action_id = match fields.action.split_first() {
        Some((&actual, id)) if tag == actual && id.len() == 32 => id,
        _ => return Err(Code::InvalidArgument.into()),
    };
    let launcher = approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let subject = Launcher::subject(launcher.config(), Client::Cli)?;
    let id = with_wallet_archive(&launcher, |node, same_archive| {
        if node.conflict().is_some() {
            return Err(Code::Unverified.into());
        }
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        let at = pin.at();
        if at != fields.at {
            return Err(Code::StaleReference.into());
        }
        if (at.network, at.fork) != (subject.net.network_id(), subject.net.fork_id()) {
            return Err(Code::WrongBranch.into());
        }
        let (ledger, height) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
        let history = |_| Err(Code::MissingData);
        // Check the escrow's public role and deadline before unlocking custody.
        review(
            &Context {
                ledger: &ledger,
                height,
                sender: fields.account,
                valid_until: height,
                history: &history,
                // Release and refund create no object, and no core exists yet.
                id: [0; 32],
            },
            tag,
            action_id,
        )?;
        let account = ledger
            .account(fields.account)
            .map_err(|_| Code::Unverified)?
            .ok_or(Code::NotFound)?;
        let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
        let custody = wallet_custody(root, false)?;
        let wallet = LockedWallet::open_at(&custody, WALLET_FILE).map_err(wallet_failure)?;
        let mut available = wallet_allowance(&mut terminal)?;
        wallet
            .with_transaction_primary(
                Account {
                    id: fields.account,
                    net: subject.net,
                },
                crate::local::cli::signing_net(root)?,
                &mut available,
                &mut terminal,
                |primary, terminal| {
                    let key = primary.public_key().map_err(wallet_failure)?;
                    let initial = account
                        .auth
                        .is_none()
                        .then(|| AuthRule::Single(Box::new(key.clone())));
                    let core = fields.core(subject.net, Signer::Master, initial, policy)?;
                    let review = Review::new(&pin, Operation::Sign, &core, &history)?;
                    check_human_budget(input, fields.account, at.height, &review.quote)?;
                    let (_, expected, message) = review.signer(&pin)?;
                    if key != expected {
                        return Err(Code::PermissionDenied.into());
                    }
                    review.authorize(
                        |text| {
                            terminal
                                .approve(&format!(
                                    "{text}Approve signing and queueing this escrow transaction."
                                ))
                                .map_err(wallet_failure)?;
                            terminal.check_foreground().map_err(wallet_failure)
                        },
                        same_archive,
                        || Ok(()),
                    )?;
                    let signed = match queued_copy(root, review.id)? {
                        Some(bytes) => {
                            let queued = super::signed_tx(&bytes, policy)?;
                            let proof = queued
                                .request(subject.net, review.quote.base_rate)
                                .sender_proof;
                            if fields.signed(&core, &proof.encode_to_vec(), policy)? != bytes {
                                return Err(Code::StaleReference.into());
                            }
                            bytes
                        }
                        None => {
                            let witness = primary.sign(&message).map_err(wallet_failure)?;
                            let proof = Proof::new(vec![witness]).map_err(|_| Code::Unverified)?;
                            fields.signed(&core, &proof.encode_to_vec(), policy)?
                        }
                    };
                    let submit = Review::new(&pin, Operation::Submit, &signed, &history)?;
                    same_archive()?;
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
