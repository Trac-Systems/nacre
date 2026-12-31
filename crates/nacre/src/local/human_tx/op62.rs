use std::{path::Path, process::ExitCode};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::Hash;
use nacre_ledger::{AuthRule, AuthorityPolicy, EXAM_DELAY, ExamOpen, ExamSeal, Signer};
use nacre_order::node::{Coordinator, ReadPin, Select};

use crate::{
    local::{
        codec::Value,
        exam_post,
        launcher::{Launcher, RootKind, approved},
        roots::Root,
        spend::check_human_budget,
        wallet_reads::hash,
    },
    status::Objects,
    wallet::{Account, ConsoleTerminal, LockedWallet},
};

use super::{
    Code, Failure, Operation, Review, Submission, WALLET_FILE, enqueue, fees, hex, human_terminal,
    op60, op61, openings::Opening, proof_wire, report, startup_failure, wallet_allowance,
    wallet_custody, wallet_failure, with_wallet_archive,
};

pub(super) fn is_exam(tags: &[u8]) -> bool {
    matches!(tags, [56 | 57])
}

pub(super) struct ExamReview {
    terms: ExamSeal,
    action: Vec<u8>,
    disclosure: String,
    open: bool,
    /// The last height whose block can include this filing.
    until: u64,
}

impl ExamReview {
    pub(super) fn load(
        launcher: &Launcher,
        pin: &ReadPin<'_>,
        review: &Review<'_>,
        input: &Value,
    ) -> Result<Option<Self>, Failure> {
        if !is_exam(review.tx.tags()) {
            return Ok(None);
        }
        check_disclosure(input)?;
        if let Some(terms) = review.tx.exam_seal() {
            let action = op60::draft(launcher, pin, terms)?;
            let post = ExamOpen::from_action(&action).map_err(crate::local::fees::quote_error)?;
            let disclosure = format!(
                "{}\n{}",
                op60::describe(terms, action.len()),
                post.disclosure()
            );
            return Ok(Some(Self {
                terms,
                action,
                disclosure,
                open: false,
                until: review.tx.valid_until(),
            }));
        }
        let open = review.tx.exam_open().ok_or(Code::Internal)?;
        let (seal, last) = op61::window_until(pin, open, review.tx.sender().participant.account)?;
        let terms = open.terms();
        let action = exam_post::draft(launcher, terms, open.seal)?;
        if !open.exact_action(&action) {
            return Err(Code::StaleReference.into());
        }
        Ok(Some(Self {
            terms,
            action,
            disclosure: op61::describe(open, seal),
            open: true,
            until: last.min(review.tx.valid_until()),
        }))
    }

    pub(super) fn disclosure(&self) -> &str {
        &self.disclosure
    }

    pub(super) fn recheck(
        &self,
        launcher: &Launcher,
        node: &Coordinator<Objects>,
        pin: &ReadPin<'_>,
    ) -> Result<(), Failure> {
        exam_post::recheck_draft(launcher, node, pin, self.terms, &self.action, self.open)
    }

    pub(super) fn opening(
        &self,
        pin: &ReadPin<'_>,
        review: &Review<'_>,
    ) -> Result<Option<Opening>, Code> {
        if self.open {
            return Ok(None);
        }
        let register_blocks: u64 = pin
            .parameters()
            .value(6, "RegisterBlocks")
            .and_then(|n| n.try_into().ok())
            .ok_or(Code::Unverified)?;
        let first = pin
            .at()
            .height
            .checked_add(register_blocks)
            .and_then(|close| close.checked_add(2))
            .ok_or(Code::LimitExceeded)?;
        let last = first
            .checked_add(EXAM_DELAY as u64 - 1)
            .ok_or(Code::LimitExceeded)?;
        let mut action = self.action.clone();
        action[1..33].copy_from_slice(&review.id);
        Opening::new(pin, review, action, first, last, review.quote.deposits).map(Some)
    }

    pub(super) fn retain_signed(
        &self,
        root: &Root,
        principal: &str,
        pin: &ReadPin<'_>,
        review: &Review<'_>,
        wire: &str,
    ) -> Result<(), Failure> {
        if !self.open && review.operation == Operation::Sign {
            let mut retained = review.bytes.to_vec();
            let proof = URL_SAFE_NO_PAD.decode(wire).map_err(|_| Code::Internal)?;
            retained.extend_from_slice(&proof);
            op60::retain(root, principal, pin, review, &retained, &self.action, false)?;
        }
        Ok(())
    }

    pub(super) fn enqueue(
        &self,
        data: &Root,
        principal: &str,
        pin: &ReadPin<'_>,
        review: &Review<'_>,
        foreground: impl Fn() -> Result<(), Failure>,
    ) -> Result<Hash, Failure> {
        if !self.open {
            foreground()?;
            op60::retain(
                data,
                principal,
                pin,
                review,
                review.bytes,
                &self.action,
                true,
            )?;
        }
        let bytes = super::anchored(review.at, self.until, review.bytes);
        enqueue(data, review.id, &bytes, foreground)
    }
}

fn check_disclosure(input: &Value) -> Result<(), Code> {
    if input.get("disclose") == Some(&Value::Bool(true)) {
        Ok(())
    } else {
        Err(Code::HumanActionRequired)
    }
}

pub(super) fn approve(
    terminal: &mut ConsoleTerminal,
    description: &str,
    heading: &str,
    disclosure: Option<&str>,
) -> Result<(), Failure> {
    if let Some(disclosure) = disclosure {
        let mut text = description.to_owned();
        if !heading.is_empty() {
            text.push_str(heading);
            text.push('\n');
        }
        text.push_str(disclosure);
        terminal.approve(&text).map_err(wallet_failure)?;
    } else {
        terminal.approve(description).map_err(wallet_failure)?;
    }
    Ok(())
}

/// The existing seal an opening command names, for the pause refusal.
fn paused_seal(operation: Operation, input: &Value) -> Option<Hash> {
    match operation {
        Operation::OpenSeal => hash(input, "seal").ok(),
        Operation::Open => {
            let fields = Submission::read(input).ok()?;
            match fields.action.as_slice() {
                [57, rest @ ..] => rest.get(..32)?.try_into().ok(),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn run(
    data: Option<&Path>,
    operation: Operation,
    input: &Value,
    json: bool,
) -> Result<ExitCode, Failure> {
    crate::local::exam_pause::check(
        crate::local::exam_pause::paused(),
        paused_seal(operation, input),
    )?;
    let mut terminal = human_terminal()?;
    let launcher = approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let subject = crate::local::grants::access::prepare(&launcher, &mut terminal)?;
    let id = with_wallet_archive(&launcher, |node, same_archive| {
        if node.conflict().is_some() {
            return Err(Code::Unverified.into());
        }
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
        check_disclosure(input)?;
        let fields = if operation == Operation::OpenSeal {
            let id = hash(input, "seal")?;
            let seal = pin.ledger().ledger().seal(&id).ok_or(Code::NotFound)?;
            Submission::with_action(input, exam_post::draft(&launcher, seal.terms, id)?)?
        } else {
            Submission::read(input)?
        };
        let expected = if operation == Operation::Post { 56 } else { 57 };
        if fields.at != pin.at() || fields.action.first() != Some(&expected) {
            return Err(Code::StaleReference.into());
        }
        let account = Account {
            id: fields.account,
            net: subject.net,
        };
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
                    let (ledger, _) = pin
                        .ledger()
                        .transaction_opening()
                        .map_err(|_| Code::Unverified)?;
                    let initial = ledger
                        .account(fields.account)
                        .map_err(|_| Code::Unverified)?
                        .ok_or(Code::NotFound)?
                        .auth
                        .is_none()
                        .then(|| AuthRule::Single(Box::new(key.clone())));
                    let core = fields.core(subject.net, Signer::Master, initial, policy)?;
                    let review =
                        Review::new(&pin, Operation::Sign, &core, &|_| Err(Code::MissingData))?;
                    check_human_budget(input, fields.account, pin.at().height, &review.quote)?;
                    if review.net != subject.net {
                        return Err(Code::WrongBranch.into());
                    }
                    let exam =
                        ExamReview::load(&launcher, &pin, &review, input)?.ok_or(Code::Internal)?;
                    let opening = exam.opening(&pin, &review)?;
                    let disclosure = match &opening {
                        Some(opening) => {
                            opening.check_budget(input, &review, review.quote.deposits)?;
                            format!("{}\n{}", exam.disclosure(), opening.describe())
                        }
                        None => exam.disclosure().to_owned(),
                    };
                    let current = || -> Result<(), Failure> {
                        same_archive()?;
                        exam.recheck(&launcher, node, &pin)?;
                        same_archive()
                    };
                    current()?;
                    let (_, expected, message) = review.signer(&pin)?;
                    if key != expected {
                        return Err(Code::PermissionDenied.into());
                    }

                    let confirm =
                        |review: &Review<'_>, terminal: &mut ConsoleTerminal, heading: &str| {
                            review.authorize(
                                |description| {
                                    approve(terminal, description, heading, Some(&disclosure))?;
                                    terminal.check_foreground().map_err(wallet_failure)
                                },
                                current,
                                || Ok(()),
                            )
                        };
                    confirm(&review, terminal, "")?;
                    let (witness, opening_witness) = primary
                        .sign_with_opening(&message, opening.as_ref().map(Opening::message))
                        .map_err(wallet_failure)?;
                    let wire = proof_wire(witness)?;
                    terminal.check_foreground().map_err(wallet_failure)?;
                    current()?;
                    exam.retain_signed(root, &subject.principal, &pin, &review, &wire)?;
                    if let Some(opening) = &opening {
                        opening.retain(
                            root,
                            &subject.principal,
                            &pin,
                            review.id,
                            opening_witness,
                        )?;
                    }

                    let proof = URL_SAFE_NO_PAD.decode(&wire).map_err(|_| Code::Internal)?;
                    let signed = fields.signed(&core, &proof, policy)?;
                    let submit = Review::new(&pin, Operation::Submit, &signed, &|_| {
                        Err(Code::MissingData)
                    })?;
                    if opening.is_none() {
                        confirm(
                            &submit,
                            terminal,
                            "Submit these exact signed bytes to the local producer",
                        )?;
                    }
                    exam.enqueue(root, &subject.principal, &pin, &submit, || {
                        terminal.check_foreground().map_err(wallet_failure)
                    })
                },
            )
            .map_err(wallet_failure)?
    })?;
    let result = Value::Object([("id".into(), Value::String(hex(id)))].into());
    report(&result, "Id", json)
}
