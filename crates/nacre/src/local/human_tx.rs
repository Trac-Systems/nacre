//! Private terminal review for exact imported transaction bytes.

use std::{
    fmt::Write as _,
    io::{self, Write as _},
    path::Path,
    process::ExitCode,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, Hash, HashContext, Reader, h};
use nacre_crypto::{Net, PublicKey, SigningMessage, SigningPurpose, Witness};
use nacre_ledger::{
    AuthRule, AuthorityPolicy, Ledger, Proof, SignedTx, Signer, TransactionQuote, TxParticipant,
    UnsignedTx,
};
use nacre_order::node::{At, ReadPin, Select};
#[cfg(unix)]
use rustix::fs::{AtFlags, unlinkat};

use super::{
    cli::{
        WALLET_FILE, human_terminal, wallet_allowance, wallet_custody, wallet_failure,
        with_wallet_archive,
    },
    codec::{Value, encode_document},
    daemon::startup_failure,
    fees,
    grants::Client,
    launcher::{Launcher, RootKind, approved},
    manifest::schema::Code,
    objects::{ObjectStore, Reference},
    private,
    roots::Root,
};
use crate::{
    failure::{self, Failure},
    wallet::{Account, LockedWallet},
};

pub(super) mod op39;
#[cfg(all(test, unix))]
pub(super) use op39::tests as transaction_fixture;
pub(super) use op39::{recovery, session_keys};
pub(super) mod action_command;
pub(super) mod op40;
pub(super) mod op41;
pub(super) mod op42;
pub(super) mod op43;
// Scoped ownership review for operation 44 is in `human_tx/op44.rs`.
mod op44;
pub(in crate::local) use op44::{REVIEW, review};
pub(super) mod op55;
mod op60;
mod op61;
mod op62;
pub(super) mod op63;
pub(super) mod op65;
mod op67;
mod op68;
mod op70;
pub(in crate::local) mod openings;
pub(super) mod safety;
mod submission;
pub(super) use submission::{Submission, wire};
pub(super) mod training_policy;

const MAX_PENDING: usize = 64;
#[cfg(unix)]
const STAGING: &str = "staging";
/// A Windows publication stages under a random nacre-host name in the queue
/// directory (`Stage::create`), never a queued transaction ID.
#[cfg(windows)]
const WINDOWS_STAGE: &str = "stage-";

/// The checked opening a reviewed action executes against.
pub(super) struct Context<'a> {
    pub(super) ledger: &'a Ledger,
    /// Height of the block that would include the transaction.
    pub(super) height: u64,
    pub(super) sender: Hash,
    pub(super) valid_until: u64,
    /// Settled ancestors on the reviewed branch.
    pub(super) history: super::service_dispute::History<'a>,
    /// ID of the reviewed core, which names the objects it creates.
    pub(super) id: Hash,
}

/// Whether the human path reviews these action tags. Transfers may be
/// batched. Every later action is reviewed as the sole action.
fn reviewed(tags: &[u8]) -> bool {
    op39::queued(tags)
        || matches!(tags, [safety::COMMIT | safety::OPEN])
        || matches!(tags, [14 | 15])
        || matches!(tags, [tag] if op67::TAGS.contains(tag)
            || op44::TAGS.contains(tag)
            || op68::TAGS.contains(tag)
            || op43::CANCEL_TAGS.contains(tag)
            || *tag == op70::TAG)
}

/// Action-specific checks and lines for the private review, with a
/// separate public disclosure prompt where the action requires one.
fn action_review(
    context: &Context<'_>,
    tx: &UnsignedTx<'_>,
    quote: Option<&TransactionQuote>,
) -> Result<(Option<String>, String), Code> {
    let tags = tx.tags();
    if op39::queued(tags) || op62::is_exam(tags) {
        return Ok((None, String::new()));
    }
    if !reviewed(tags) {
        return Err(Code::Unsupported);
    }
    let fields = tx.ordinary().next().ok_or(Code::Internal)?;
    match tags[0] {
        tag @ (14 | 15) => Ok((None, op42::review(context, tag, fields)?)),
        op70::TAG => {
            // The reporter also reserves fees unless a sponsor pays them.
            let quote = quote.ok_or(Code::Internal)?;
            let reserve = if quote.payer == context.sender {
                quote.reserve
            } else {
                0
            };
            op70::review(context, fields, reserve)
                .map(|(disclosure, text)| (Some(disclosure), text))
        }
        tag if op68::TAGS.contains(&tag) => Ok((None, op68::review(context, tag, fields)?)),
        tag if op44::TAGS.contains(&tag) => Ok((None, op44::owner_review(context, tag, fields)?)),
        tag if op43::CANCEL_TAGS.contains(&tag) => Ok((None, op43::review(context, tag, fields)?)),
        tag => Ok((None, op67::review(context, tag, fields)?)),
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Operation {
    Sign,
    Sponsor,
    Submit,
    Post,
    Open,
    OpenSeal,
}

impl Operation {
    pub(super) fn cli(name: &str) -> Option<Self> {
        match name {
            "wallet/sponsor-sign" => Some(Self::Sponsor),
            "wallet/submit" => Some(Self::Submit),
            "exam/post" => Some(Self::Post),
            "exam/open" => Some(Self::Open),
            _ => None,
        }
    }

    fn check_before_return(
        self,
        foreground: impl FnOnce() -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        match self {
            Self::Submit | Self::Post | Self::Open | Self::OpenSeal => Ok(()),
            Self::Sign | Self::Sponsor => foreground(),
        }
    }

    fn reference(self, input: &Value) -> Result<Reference, Code> {
        let (field, kind) = match self {
            Self::Sign | Self::Sponsor => ("tx", "Tx"),
            Self::Submit => ("signed", "SignedTx"),
            Self::Post | Self::Open | Self::OpenSeal => return Err(Code::Internal),
        };
        Reference::from_value(input.get(field).ok_or(Code::InvalidArgument)?, kind)
    }
}

pub(super) fn run(
    data: Option<&Path>,
    operation: Operation,
    input: &Value,
    json: bool,
) -> Result<ExitCode, Failure> {
    if matches!(
        operation,
        Operation::Post | Operation::Open | Operation::OpenSeal
    ) {
        return op62::run(data, operation, input, json);
    }
    let reference = operation.reference(input)?;
    let mut terminal = human_terminal()?;
    let launcher = approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let subject = crate::local::grants::access::prepare(&launcher, &mut terminal)?;
    let (result, shape) = with_wallet_archive(&launcher, |node, same_archive| {
        if node.conflict().is_some() {
            return Err(Code::Unverified.into());
        }
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        let objects = ObjectStore::open(root)?;
        let bytes = fees::imported(&objects, &subject.principal, &pin, reference)?;
        let history = |view: nacre_ledger::DisputeView| {
            let anchor = super::service_dispute::anchor(node, &pin, view.anchor, view.net)?;
            super::service_dispute::resolve_service(&view, &anchor)
        };
        let review = Review::new(&pin, operation, &bytes, &history)?.check_safety(node, &pin)?;
        if review.net != subject.net {
            return Err(Code::WrongBranch.into());
        }
        if review.tx.tags() == [safety::OPEN] && input.get("disclose") != Some(&Value::Bool(true)) {
            return Err(Code::HumanActionRequired.into());
        }
        if operation == Operation::Submit {
            safety::check_material(root, &subject.principal, &review)?;
        }
        let exam = op62::ExamReview::load(&launcher, &pin, &review, input)?;
        let current = || -> Result<(), Failure> {
            same_archive()?;
            let current = fees::imported(&objects, &subject.principal, &pin, reference)
                .map_err(|_| Code::StaleReference)?;
            review.check_bytes(&current)?;
            if let Some(exam) = &exam {
                exam.recheck(&launcher, node, &pin)?;
            }
            same_archive()
        };
        if exam.is_some() {
            current()?;
        }
        let scheduled_safety = if operation == Operation::Sign {
            safety::schedule(root, &subject.principal, &pin, &review)?
        } else {
            None
        };
        let scheduled_exam = exam
            .as_ref()
            .filter(|_| operation == Operation::Sign)
            .map(|exam| exam.opening(&pin, &review))
            .transpose()?
            .flatten();
        let opening = scheduled_safety
            .as_ref()
            .map(|(id, opening, _)| (*id, opening))
            .or_else(|| scheduled_exam.as_ref().map(|opening| (review.id, opening)));
        let disclosure = if let Some((_, _, text)) = &scheduled_safety {
            Some(text.clone())
        } else {
            exam.as_ref().map(|exam| {
                let disclosure = exam.disclosure();
                match &scheduled_exam {
                    Some(opening) => format!("{disclosure}\n{}", opening.describe()),
                    None => disclosure.to_owned(),
                }
            })
        };
        let disclosure = disclosure.as_deref();
        match operation {
            Operation::Sign | Operation::Sponsor => {
                let (account, key, message) = review.signer(&pin)?;
                let custody = wallet_custody(root, false)?;
                let wallet =
                    LockedWallet::open_at(&custody, WALLET_FILE).map_err(wallet_failure)?;
                let mut available = wallet_allowance(&mut terminal)?;
                let wire = wallet
                    .with_transaction_primary(
                        account,
                        super::cli::signing_net(root)?,
                        &mut available,
                        &mut terminal,
                        |primary, terminal| {
                            if primary.public_key().map_err(wallet_failure)? != key {
                                return Err(Code::PermissionDenied.into());
                            }
                            review
                                .authorize(
                                    |text| {
                                        op62::approve(terminal, text, "", disclosure)?;
                                        terminal.check_foreground().map_err(wallet_failure)
                                    },
                                    current,
                                    || {
                                        primary
                                            .sign_with_opening(
                                                &message,
                                                opening.map(|(_, opening)| opening.message()),
                                            )
                                            .map_err(wallet_failure)
                                    },
                                )
                                .and_then(|(witness, opening_witness)| {
                                    terminal.check_foreground().map_err(wallet_failure)?;
                                    current()?;
                                    let wire = proof_wire(witness)?;
                                    if let Some(exam) = &exam {
                                        exam.retain_signed(
                                            root,
                                            &subject.principal,
                                            &pin,
                                            &review,
                                            &wire,
                                        )?;
                                    }
                                    if let Some((id, opening)) = opening {
                                        opening.retain(
                                            root,
                                            &subject.principal,
                                            &pin,
                                            id,
                                            opening_witness,
                                        )?;
                                    }
                                    Ok(wire)
                                })
                        },
                    )
                    .map_err(wallet_failure)??;
                Ok((Value::String(wire), "Wire<Proof>"))
            }
            Operation::Submit => {
                wallet_allowance(&mut terminal)?;
                if let Some(disclosure) = &review.disclosure {
                    op62::approve(&mut terminal, disclosure, "", None)?;
                }
                op62::approve(&mut terminal, &review.describe(), "", disclosure)?;
                current()?;
                let foreground = || terminal.check_foreground().map_err(wallet_failure);
                let id = match &exam {
                    Some(exam) => exam.enqueue(root, &subject.principal, &pin, &review, foreground),
                    None => {
                        foreground()?;
                        safety::record_submission(root, &subject.principal, &pin, &review)?;
                        review.enqueue(root, foreground)
                    }
                }?;
                Ok((
                    Value::Object([("id".into(), Value::String(hex(id)))].into()),
                    "Id",
                ))
            }
            Operation::Post | Operation::Open | Operation::OpenSeal => Err(Code::Internal.into()),
        }
    })?;
    operation.check_before_return(|| terminal.check_foreground().map_err(wallet_failure))?;
    report(&result, shape, json)
}

pub(super) fn report(result: &Value, shape: &str, json: bool) -> Result<ExitCode, Failure> {
    let data = encode_document(result, shape)?;
    let data = std::str::from_utf8(&data).map_err(|_| Code::Internal)?;
    if json {
        Ok(failure::success_json(data))
    } else {
        Ok(failure::success(
            &format!("{}\n", result.as_str().unwrap_or(data)),
            false,
        ))
    }
}

fn proof_wire(witness: Witness) -> Result<String, Code> {
    let proof = Proof::new(vec![witness]).map_err(|_| Code::Unverified)?;
    Ok(URL_SAFE_NO_PAD.encode(proof.encode_to_vec()))
}

struct Review<'a> {
    operation: Operation,
    at: At,
    net: Net,
    bytes: &'a [u8],
    tx: UnsignedTx<'a>,
    version: u16,
    id: Hash,
    quote: TransactionQuote,
    role: Signer,
    action: String,
    disclosure: Option<String>,
}

impl<'a> Review<'a> {
    fn new(
        pin: &ReadPin<'_>,
        operation: Operation,
        bytes: &'a [u8],
        history: super::service_dispute::History<'_>,
    ) -> Result<Self, Code> {
        let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
        let (opening, height) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
        Self::at(
            &opening,
            height,
            pin.ledger().state().base_rate,
            pin.at(),
            policy,
            operation,
            bytes,
            history,
        )
    }

    /// Review against an explicit opening ledger at the inclusion height.
    #[allow(clippy::too_many_arguments)]
    fn at(
        opening: &Ledger,
        height: u64,
        base_rate: u128,
        at: At,
        policy: AuthorityPolicy,
        operation: Operation,
        bytes: &'a [u8],
        history: super::service_dispute::History<'_>,
    ) -> Result<Self, Code> {
        let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
        let signed = if operation == Operation::Submit {
            Some(signed_tx(bytes, policy)?)
        } else {
            None
        };
        let core = signed.as_ref().map_or(bytes, |tx| tx.core);
        let tx = UnsignedTx::read(core, policy).map_err(fees::quote_error)?;
        let role = op39::role(&tx)?;
        if operation == Operation::Sponsor && tx.sponsor().is_none() {
            return Err(Code::InvalidArgument);
        }
        let context = Context {
            ledger: opening,
            height,
            sender: tx.sender().participant.account,
            valid_until: tx.valid_until(),
            history,
            id: h(HashContext::Tx, core),
        };
        // Each action card registers its own semantics and review here. The
        // card's checks name a refusal before the ledger simulation runs.
        let (quote, (disclosure, action)) = if tx.safety_action().is_some() {
            let quote = safety::quote(
                opening,
                net,
                height,
                base_rate,
                policy,
                &tx,
                signed.as_ref(),
                core.len(),
            )?;
            (quote, (None, String::new()))
        } else if tx.tags() == [op70::TAG] {
            let quote = op70::quote(
                opening,
                net,
                height,
                base_rate,
                policy,
                &tx,
                signed.as_ref(),
                bytes.len(),
            )?;
            let review = action_review(&context, &tx, Some(&quote))?;
            (quote, review)
        } else {
            let review = action_review(&context, &tx, None)?;
            let quote = match signed {
                Some(signed) => signed.quote(opening, net, height, base_rate, policy),
                None => tx.quote(opening, net, height, base_rate, policy),
            }
            .map_err(fees::quote_error)?;
            (quote, review)
        };
        let action = match tx.authority_action() {
            Some(authority) => op39::details(&context, authority, &quote)?,
            None => action,
        };
        Ok(Self {
            operation,
            at,
            net,
            bytes,
            tx,
            version: policy.transaction_version(),
            id: h(HashContext::Tx, core),
            quote,
            role,
            action,
            disclosure,
        })
    }

    fn check_safety(
        mut self,
        node: &nacre_order::node::Coordinator<crate::status::Objects>,
        pin: &ReadPin<'_>,
    ) -> Result<Self, Code> {
        if let Some(action) = self.tx.safety_action() {
            let filing = safety::check_filing(
                node,
                pin,
                self.tx.sender().participant.account,
                self.tx.valid_until(),
                action,
            )?;
            if self.tx.tags() == [safety::OPEN] {
                self.disclosure = Some(filing.text);
            } else {
                self.action = filing.text;
            }
        }
        Ok(self)
    }

    fn signer(&self, pin: &ReadPin<'_>) -> Result<(Account, PublicKey, SigningMessage), Code> {
        let (party, purpose, role) = match self.operation {
            Operation::Sign => (
                &self.tx.sender().participant,
                SigningPurpose::Tx,
                &self.role,
            ),
            Operation::Sponsor => (
                self.tx.sponsor().ok_or(Code::InvalidArgument)?,
                SigningPurpose::TxSponsor,
                &Signer::Master,
            ),
            _ => return Err(Code::Internal),
        };
        let expected = signing_key(pin, party, role)?;
        let message =
            SigningMessage::from_core_version(self.net, purpose, self.version, self.bytes)
                .map_err(|_| Code::Unverified)?;
        // The recovery child signs from its own wallet account.
        let id = match role {
            Signer::Recovery => h(
                HashContext::Account,
                &AuthRule::Single(Box::new(expected.clone())).encode_to_vec(),
            ),
            _ => party.account,
        };
        Ok((Account { id, net: self.net }, expected, message))
    }

    fn describe(&self) -> String {
        let purpose = match self.operation {
            Operation::Sign => "Sign as sender",
            Operation::Sponsor => "Sign as sponsor",
            Operation::Submit => "Submit complete signed transaction to the local producer queue",
            _ => unreachable!("CLI action is normalized before review"),
        };
        let mut text = format!(
            "{purpose}\nTransaction {}\nNetwork {}, fork {}, checked parent {} at height {}\n",
            hex(self.id),
            self.at.network,
            self.at.fork,
            hex(self.at.block_id),
            self.at.height
        );
        if self.operation == Operation::Submit {
            let mut hasher =
                nacre_p2p::gossip::transport_hasher(13).expect("SignedTx transport kind");
            hasher.update(self.bytes);
            let _ = writeln!(text, "Signed bytes {}", hex(hasher.finalize()));
        }
        let sender = &self.tx.sender().participant;
        let _ = writeln!(
            text,
            "Sender {} lane {} nonce {} as {}",
            hex(sender.account),
            sender.lane,
            sender.nonce,
            if self.role == Signer::Recovery {
                "Recovery"
            } else {
                "Master"
            }
        );
        if let Some(sponsor) = self.tx.sponsor() {
            let _ = writeln!(
                text,
                "Sponsor {} lane {} nonce {}",
                hex(sponsor.account),
                sponsor.lane,
                sponsor.nonce
            );
        }
        let q = self.quote;
        let units_label = if self.tx.safety_action().is_some() {
            "Maximum units"
        } else {
            "Estimated units"
        };
        let _ = writeln!(
            text,
            "Fee payer {}\nCurrent base rate {}, maximum {}, total tip {}\n{units_label} {}, unit limit {}, current reserve {}\nNew deposits {}, action burns {}\nValid through height {}",
            hex(q.payer),
            q.base_rate,
            self.tx.max_base_fee(),
            q.tip,
            q.units,
            self.tx.unit_limit(),
            q.reserve,
            q.deposits,
            q.burn,
            self.tx.valid_until()
        );
        for (asset, outputs) in self.tx.transfers() {
            for &(recipient, amount) in outputs {
                let _ = writeln!(
                    text,
                    "Recipient {}, asset {}, amount or item number {}",
                    hex(recipient),
                    hex(asset),
                    amount
                );
            }
        }
        if !self.tx.memo().is_empty() {
            let _ = writeln!(
                text,
                "Memo bytes (base64url) {}",
                URL_SAFE_NO_PAD.encode(self.tx.memo())
            );
        }
        text.push_str(&self.action);
        text
    }

    fn check_bytes(&self, current: &[u8]) -> Result<(), Code> {
        if current == self.bytes {
            Ok(())
        } else {
            Err(Code::StaleReference)
        }
    }

    fn authorize<T>(
        &self,
        mut approve: impl FnMut(&str) -> Result<(), Failure>,
        fresh: impl FnOnce() -> Result<(), Failure>,
        perform: impl FnOnce() -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        // Public disclosure is approved on its own, before the transaction.
        if let Some(disclosure) = &self.disclosure {
            approve(disclosure)?;
        }
        approve(&self.describe())?;
        fresh()?;
        perform()
    }

    fn enqueue(
        &self,
        data: &Root,
        foreground: impl FnOnce() -> Result<(), Failure>,
    ) -> Result<Hash, Failure> {
        if self.operation != Operation::Submit {
            return Err(Code::Internal.into());
        }
        if self.tx.safety_action().is_some() {
            if self.action.is_empty() && self.disclosure.is_none() {
                return Err(Code::Unverified.into());
            }
            let anchored = anchored(self.at, self.tx.valid_until(), self.bytes);
            if let Some(previous) = queued_copy(data, self.id)?
                && previous
                    .get(..ANCHORED)
                    .is_some_and(|header| header[0] == 0 && header != &anchored[..ANCHORED])
                && previous.get(ANCHORED..) == Some(self.bytes)
            {
                let queue = data.wallet_pending(false).map_err(queue_io)?;
                let _lock = lock_queue(data, &queue)?;
                foreground()?;
                private::replace_durable(&queue, &hex(self.id), &anchored).map_err(queue_io)?;
                return Ok(self.id);
            }
            return enqueue(data, self.id, &anchored, foreground);
        }
        enqueue(data, self.id, self.bytes, foreground)
    }
}

/// Header length of a window-bound queue entry: a zero tag, the reviewed
/// parent and the last height at which the filing may still be included.
const ANCHORED: usize = 41;

/// A window-bound filing stays queued across new parents and restarts until
/// it is included at a final height or `until` passes. The reviewed parent
/// is kept for the record; each candidate parent is checked again.
fn anchored(at: At, until: u64, bytes: &[u8]) -> Vec<u8> {
    let mut anchored = vec![0];
    at.block_id.encode(&mut anchored);
    until.encode(&mut anchored);
    anchored.extend_from_slice(bytes);
    anchored
}

/// The queued signed copy of a Tx ID, if any. Signing is randomized, so a
/// repeated node-signed request reuses this copy instead of a new signature.
pub(super) fn queued_copy(data: &Root, id: Hash) -> Result<Option<Vec<u8>>, Code> {
    let queue = match data.wallet_pending(false) {
        Ok(queue) => queue,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(queue_io(error)),
    };
    match private::read(
        &queue,
        &hex(id),
        AuthorityPolicy::default().large_tx_bytes as u64,
    ) {
        Ok(raw) => Ok(Some(raw)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(queue_io(error)),
    }
}

pub(super) fn check_queue_room(data: &Root, id: Hash) -> Result<(), Code> {
    let queue = match data.wallet_pending(false) {
        Ok(queue) => queue,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(queue_io(error)),
    };
    let names = queue_names(&queue)?;
    if names.binary_search(&hex(id)).is_ok() {
        return Err(Code::Busy);
    }
    if names.len() >= MAX_PENDING {
        return Err(Code::LimitExceeded);
    }
    Ok(())
}

/// A confirmed split retires the stopped archive's publication queue.
pub(super) fn discard_pending(data: &Root) -> Result<usize, Code> {
    let queue = match data.wallet_pending(false) {
        Ok(queue) => queue,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(queue_io(error)),
    };
    let _lock = lock_queue(data, &queue)?;
    remove_staging(&queue)?;
    let names = queue_names(&queue)?;
    for name in &names {
        remove(&queue, name)?;
    }
    sync_queue(&queue).map_err(queue_io)?;
    Ok(names.len())
}

pub(super) fn enqueue(
    data: &Root,
    id: Hash,
    bytes: &[u8],
    foreground: impl FnOnce() -> Result<(), Failure>,
) -> Result<Hash, Failure> {
    let queue = data.wallet_pending(true).map_err(queue_io)?;
    let _lock = lock_queue(data, &queue)?;
    let name = hex(id);
    match private::read(&queue, &name, bytes.len() as u64) {
        Ok(raw) => {
            if raw != bytes {
                return Err(Code::StaleReference.into());
            }
            sync_queue(&queue).map_err(queue_io)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // The CLI and the running node's producer share the queue lock.
            remove_staging(&queue)?;
            if queue_names(&queue)?.len() >= MAX_PENDING {
                return Err(Code::LimitExceeded.into());
            }
            foreground()?;
            publish(&queue, &name, bytes).map_err(queue_io)?;
        }
        Err(error) => return Err(queue_io(error).into()),
    }
    Ok(id)
}

fn signing_key(pin: &ReadPin<'_>, party: &TxParticipant, role: &Signer) -> Result<PublicKey, Code> {
    let (opening, _) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
    let account = opening
        .account(party.account)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::Unverified)?;
    let rule = account
        .auth
        .as_ref()
        .or(party.initial.as_ref())
        .ok_or(Code::Unverified)?;
    rule_key(rule, role)
}

pub(super) fn rule_key(rule: &AuthRule, role: &Signer) -> Result<PublicKey, Code> {
    let primary = match (rule, role) {
        (AuthRule::Recovery { primary, .. }, Signer::Master) => primary.as_ref(),
        (AuthRule::Recovery { recovery, .. }, Signer::Recovery) => recovery.as_ref(),
        (other, Signer::Master) => other,
        _ => return Err(Code::PermissionDenied),
    };
    match primary {
        AuthRule::Single(key) if matches!(key.as_ref(), PublicKey::Hybrid { .. }) => {
            Ok(*key.clone())
        }
        _ => Err(Code::Unsupported),
    }
}

pub(super) fn hex(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

pub(super) fn signed_tx(bytes: &[u8], policy: AuthorityPolicy) -> Result<SignedTx<'_>, Code> {
    let mut reader = Reader::new(bytes);
    let tx = SignedTx::read(&mut reader, policy).map_err(fees::quote_error)?;
    if reader.remaining() != 0 {
        return Err(Code::InvalidArgument);
    }
    tx.framed_domain().map_err(fees::quote_error)?;
    Ok(tx)
}

fn queue_io(error: io::Error) -> Code {
    Failure::input_io(error).request_code()
}

fn queue_names(queue: &Root) -> Result<Vec<String>, Code> {
    let mut names = Vec::new();
    queue
        .visit_regular_files(MAX_PENDING + 1, |name| {
            if !is_staging(name) {
                names.push(name.to_owned());
            }
            Ok(())
        })
        .map_err(queue_io)?;
    names.sort_unstable();
    Ok(names)
}

/// How long one queue update waits for another process's update.
const QUEUE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(windows)]
const QUEUE_LEASE: &str = "wallet-queue.lease";

/// Excludes other queue writers while one update runs. The CLI publishes
/// main-key actions into the queue while the running node's producer reads
/// and prunes it, so each holds this only for its own short update.
struct QueueLock(
    #[cfg(unix)]
    #[allow(dead_code, reason = "Held for its flock")]
    rustix::fd::OwnedFd,
    #[cfg(windows)]
    #[allow(dead_code, reason = "Held for its lease")]
    nacre_host::windows::lease::Lease,
);

fn lock_queue(data: &Root, queue: &Root) -> Result<QueueLock, Code> {
    let deadline = std::time::Instant::now() + QUEUE_WAIT;
    loop {
        if let Some(lock) = try_lock_queue(data, queue).map_err(queue_io)? {
            return Ok(lock);
        }
        if std::time::Instant::now() >= deadline {
            return Err(Code::Busy);
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[cfg(unix)]
fn try_lock_queue(_: &Root, queue: &Root) -> io::Result<Option<QueueLock>> {
    use rustix::fs::{self, FlockOperation, Mode, OFlags};

    let dir = fs::openat(
        queue.launcher_dir(),
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    match fs::flock(&dir, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(QueueLock(dir))),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The lease lives beside the data lease, outside the queue's own entries.
#[cfg(windows)]
fn try_lock_queue(data: &Root, _: &Root) -> io::Result<Option<QueueLock>> {
    use nacre_host::windows::{
        files::Name,
        lease::{Lease, Mode},
    };

    let grants = data.storage_root("grants", true)?;
    Ok(Lease::try_acquire(
        grants.directory(),
        &Name::text(QUEUE_LEASE)?,
        Mode::Exclusive,
    )?
    .map(QueueLock))
}

/// The publication's own staging entry, which is never a queued transaction.
fn is_staging(name: &str) -> bool {
    #[cfg(unix)]
    {
        name == STAGING
    }
    #[cfg(windows)]
    {
        name.starts_with(WINDOWS_STAGE)
    }
}

#[cfg(unix)]
fn remove(queue: &Root, name: &str) -> Result<(), Code> {
    match unlinkat(queue.launcher_dir(), name, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(error) => Err(queue_io(error.into())),
    }
}

/// Remove one queue entry through its directory handle. The removal refuses
/// a directory or a multi-link entry and is durable; an absent entry is done.
#[cfg(windows)]
fn remove(queue: &Root, name: &str) -> Result<(), Code> {
    match private::remove(queue, name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(queue_io(error)),
    }
}

/// Remove an interrupted publication's staging entry before the next one.
#[cfg(unix)]
fn remove_staging(queue: &Root) -> Result<(), Code> {
    remove(queue, STAGING)
}

#[cfg(windows)]
fn remove_staging(queue: &Root) -> Result<(), Code> {
    let mut stages = Vec::new();
    queue
        .visit_regular_files(MAX_PENDING + 1, |name| {
            if is_staging(name) {
                stages.push(name.to_owned());
            }
            Ok(())
        })
        .map_err(queue_io)?;
    stages.iter().try_for_each(|name| remove(queue, name))
}

/// Publish the exact bytes under their new ID name; the entry is durable.
#[cfg(unix)]
fn publish(queue: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    private::publish_durable(
        queue,
        STAGING,
        name,
        |file| io::Write::write_all(file, bytes),
        |_| {},
    )
}

#[cfg(windows)]
fn publish(queue: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    private::publish_new_durable(queue, name, bytes)
}

/// Make an entry another writer published durable before it is reported.
fn sync_queue(queue: &Root) -> io::Result<()> {
    #[cfg(unix)]
    {
        queue.launcher_dir().sync_all()
    }
    #[cfg(windows)]
    {
        private::sync(queue)
    }
}

#[derive(Default)]
pub(super) struct Pending {
    pub(super) claim: Option<Vec<u8>>,
    pub(super) payments: Vec<Vec<u8>>,
    pub(super) exams: Vec<Vec<u8>>,
}

pub(super) fn check_filing_slot(data: &Root, pin: &ReadPin<'_>) -> Result<(), Code> {
    if pending_at(data, pin, false)?.claim.is_some() {
        return Err(Code::Busy);
    }
    Ok(())
}

/// Read the exact reviewed bytes for the checked foreground block producer.
pub(super) fn pending(data: &Root, pin: &ReadPin<'_>) -> Result<Pending, Code> {
    pending_at(data, pin, true)
}

/// The public terms of one transaction that waits for a block here.
pub(super) struct Waiting {
    pub(super) id: Hash,
    pub(super) sender: Hash,
    pub(super) tags: Vec<u8>,
    pub(super) bytes: u64,
    pub(super) units: u64,
    pub(super) max_base_fee: u128,
    pub(super) tip: u128,
    pub(super) valid_until: u64,
    /// Recipient, asset and amount of a transaction that is one plain transfer.
    pub(super) transfer: Option<(Hash, Hash, u128)>,
}

/// Queued payments by ID, preserving session-change nonce order. Exam openings and score reports
/// stay private until a block carries them, so they are not listed. The queue
/// itself is not pruned here.
pub(super) fn waiting(data: &Root, pin: &ReadPin<'_>) -> Result<Vec<Waiting>, Code> {
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
    pending_at(data, pin, false)?
        .payments
        .iter()
        .map(|raw| {
            let signed = signed_tx(raw, policy)?;
            let tx = UnsignedTx::read(signed.core, policy).map_err(fees::quote_error)?;
            let transfer = match tx.transfers().collect::<Vec<_>>()[..] {
                [(asset, [(to, amount)])] if tx.tags().len() == 1 => Some((*to, asset, *amount)),
                _ => None,
            };
            Ok(Waiting {
                id: signed.identity().0,
                sender: tx.sender().participant.account,
                tags: tx.tags().to_vec(),
                bytes: raw.len() as u64,
                units: tx.unit_limit(),
                max_base_fee: tx.max_base_fee(),
                tip: tx.tip(),
                valid_until: tx.valid_until(),
                transfer,
            })
        })
        .collect()
}

/// Every queued signed transaction that is current on `pin`, for the relay
/// to announce (11 §2.2). Reading the queue here prunes nothing.
pub(super) fn relayable(data: &Root, pin: &ReadPin<'_>) -> Result<Vec<Vec<u8>>, Code> {
    // A filing carries no review anchor: its stored copy is the signed bytes.
    let pending = pending_at(data, pin, false)?;
    Ok(pending
        .claim
        .into_iter()
        .chain(pending.exams)
        .chain(pending.payments)
        .collect())
}

/// Where the producer places one signed transaction (11 §2.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TxClass {
    /// A sole tag 55 filing, kept only for the height its validity ends.
    Claim,
    Exam,
    Payment,
}

/// The facts the relay reads from one signed transaction under the branch
/// policy: its ID, producer class, tip and inclusive validity height.
#[derive(Clone, Copy, Debug)]
pub(super) struct TxFacts {
    pub(super) id: Hash,
    pub(super) class: TxClass,
    pub(super) tip: u128,
    pub(super) valid_until: u64,
    pub(super) domain: (u32, u32),
}

/// Read a relayed signed transaction exactly, without any queue or review
/// rule: any consensus-valid transaction may travel between nodes.
pub(super) fn tx_facts(raw: &[u8], pin: &ReadPin<'_>) -> Result<TxFacts, Code> {
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
    let signed = signed_tx(raw, policy)?;
    let (id, _) = signed.identity();
    let tags = signed.tags();
    let unsigned = UnsignedTx::read(signed.core, policy).map_err(fees::quote_error)?;
    let class = if tags == [55] {
        TxClass::Claim
    } else if op62::is_exam(tags) {
        TxClass::Exam
    } else {
        TxClass::Payment
    };
    Ok(TxFacts {
        id,
        class,
        tip: unsigned.tip(),
        valid_until: unsigned.valid_until(),
        domain: signed.framed_domain().map_err(fees::quote_error)?,
    })
}

/// Next contiguous numbers after the checked nonces and queued payments.
/// Reading the queue here has no pruning or reservation effects.
pub(super) fn payment_lanes(
    data: &Root,
    pin: &ReadPin<'_>,
    account: Hash,
    mut lanes: [u64; 16],
) -> Result<[u64; 16], Code> {
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
    let mut queued = std::collections::BTreeSet::new();
    for payment in pending_at(data, pin, false)?.payments {
        let signed = signed_tx(&payment, policy)?;
        let tx = UnsignedTx::read(signed.core, policy).map_err(fees::quote_error)?;
        for participant in std::iter::once(&tx.sender().participant).chain(tx.sponsor()) {
            if participant.account == account {
                queued.insert((participant.lane, participant.nonce));
            }
        }
    }
    for (lane, nonce) in lanes.iter_mut().enumerate() {
        while queued.contains(&(lane as u16, *nonce)) {
            *nonce = nonce.checked_add(1).ok_or(Code::LimitExceeded)?;
        }
    }
    Ok(lanes)
}

fn pending_at(data: &Root, pin: &ReadPin<'_>, prune: bool) -> Result<Pending, Code> {
    let queue = match data.wallet_pending(false) {
        Ok(queue) => queue,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Pending::default()),
        Err(error) => return Err(queue_io(error)),
    };
    // Pruning removes entries, so it excludes a concurrent publication.
    let _lock = prune.then(|| lock_queue(data, &queue)).transpose()?;
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
    let at = pin.at();
    let finalized = pin.finalized().map_or(0, |point| point.height);
    let mut available = Pending::default();
    let mut reviews = std::collections::BTreeMap::<_, Vec<_>>::new();
    for name in queue_names(&queue)? {
        let stored = match private::read(
            &queue,
            &name,
            policy.large_tx_bytes as u64 + ANCHORED as u64,
        ) {
            Ok(stored) => stored,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) if error.kind() == io::ErrorKind::FileTooLarge => {
                if prune {
                    discard_damaged(&queue, &name);
                }
                continue;
            }
            Err(_) => {
                let _ = writeln!(io::stderr().lock(), "Could not read a pending transaction.");
                continue;
            }
        };
        let Ok(tx) = QueuedTx::read(&stored, &name, policy) else {
            if prune {
                discard_damaged(&queue, &name);
            }
            continue;
        };
        let expiry = tx.unsigned.valid_until().min(tx.until.unwrap_or(u64::MAX));
        let included = pin.history_matches(tx.id);
        // A window-bound filing included above the final height stays queued:
        // a reorg can drop that block while its window is still open.
        let settled = tx.until.is_none() || included.iter().any(|row| row.height <= finalized);
        if expiry <= at.height || (!included.is_empty() && settled) {
            if prune {
                remove(&queue, &name)?;
            }
        } else if !included.is_empty() || (tx.until.is_some() && !still_open(pin, &tx.unsigned)) {
            continue;
        } else if tx.domain == (at.network, at.fork) {
            if tx.unsigned.tags() == [55] {
                if at.height.checked_add(1) == Some(expiry)
                    && available.claim.replace(stored).is_some()
                {
                    return Err(Code::Unverified);
                }
            } else if op62::is_exam(tx.unsigned.tags()) {
                available.exams.push(tx.raw.to_vec());
            } else {
                if matches!(tx.unsigned.tags(), [3 | 4])
                    && tx.unsigned.sender().signer == Signer::Master
                {
                    let sender = &tx.unsigned.sender().participant;
                    reviews
                        .entry((sender.account, sender.lane))
                        .or_default()
                        .push((sender.nonce, available.payments.len()));
                }
                available.payments.push(tx.raw.to_vec());
            }
        }
    }
    // A list approved together can use consecutive nonces. Preserve ID
    // order for unrelated queue entries and ties on the same nonce.
    for changes in reviews.values_mut().filter(|v| v.len() > 1) {
        let slots = changes.iter().map(|&(_, slot)| slot).collect::<Vec<_>>();
        changes.sort_unstable();
        let ordered = changes
            .iter()
            .map(|&(_, slot)| std::mem::take(&mut available.payments[slot]))
            .collect::<Vec<_>>();
        for (slot, raw) in slots.into_iter().zip(ordered) {
            available.payments[slot] = raw;
        }
    }
    Ok(available)
}

/// Recheck a window-bound filing at the candidate parent: an exam opening
/// only inside its opening window and a safety filing only while its checked
/// reservation predicates hold. A closed check skips the copy without
/// removing it, so a reorg back into the window can still include it.
fn still_open(pin: &ReadPin<'_>, tx: &UnsignedTx<'_>) -> bool {
    let sender = tx.sender().participant.account;
    if let Some(open) = tx.exam_open() {
        return op61::window(pin, open, sender).is_ok();
    }
    if let Some(action) = tx.safety_action() {
        return safety::still_open(pin, sender, tx.valid_until(), action);
    }
    true
}

struct QueuedTx<'a> {
    id: Hash,
    domain: (u32, u32),
    raw: &'a [u8],
    until: Option<u64>,
    unsigned: UnsignedTx<'a>,
}

impl<'a> QueuedTx<'a> {
    fn read(stored: &'a [u8], name: &str, policy: AuthorityPolicy) -> Result<Self, Code> {
        let (raw, until) = if let Some(payload) = stored.strip_prefix(&[0]) {
            let mut reader = Reader::new(payload);
            Hash::decode(&mut reader).map_err(fees::quote_error)?;
            let until = u64::decode(&mut reader).map_err(fees::quote_error)?;
            (reader.remaining_bytes(), Some(until))
        } else {
            (stored, None)
        };
        let signed = signed_tx(raw, policy)?;
        let (id, _) = signed.identity();
        let tags = signed.tags();
        let unsigned = UnsignedTx::read(signed.core, policy).map_err(fees::quote_error)?;
        let session = matches!(unsigned.sender().signer, Signer::Session { .. })
            && (op40::relays(tags) || op40::founding_claim(policy, tags));
        let filing = tags == [55];
        let exam = op62::is_exam(tags);
        let safety = unsigned.safety_action().is_some();
        // The mining grant command reviews its own 42 setup and 43 close.
        let grant = matches!(tags, [42 | 43]);
        if hex(id) != name
            || (!filing
                && !exam
                && !session
                && !grant
                && !matches!(tags, [22..=24])
                && !reviewed(tags))
            || until.is_some() != (exam || safety)
        {
            return Err(Code::Unverified);
        }
        Ok(Self {
            id,
            domain: signed.framed_domain().map_err(fees::quote_error)?,
            raw,
            until,
            unsigned,
        })
    }
}

fn discard_damaged(queue: &Root, name: &str) {
    // The archive writer lock serializes this scan with queue publication.
    let message = if remove(queue, name).is_ok() {
        "Discarded a malformed pending transaction."
    } else {
        "Could not discard a malformed pending transaction."
    };
    let _ = writeln!(io::stderr().lock(), "{message}");
}

/// Serialize a reviewed sequence against every local queue writer. Recheck
/// competing senders and sponsors under the same lock used for publication.
pub(super) fn with_session_queue<T>(
    data: &Root,
    pin: &ReadPin<'_>,
    author: Hash,
    count: usize,
    run: impl FnOnce(&mut dyn FnMut(Hash, &[u8]) -> Result<(), Code>) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let queue = data.wallet_pending(true).map_err(queue_io)?;
    let _guard = lock_queue(data, &queue)?;
    remove_staging(&queue)?;
    let names = queue_names(&queue)?;
    if names.len().saturating_add(count) > MAX_PENDING {
        return Err(Code::LimitExceeded.into());
    }
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
    for name in names {
        let bytes = private::read(
            &queue,
            &name,
            policy.large_tx_bytes as u64 + ANCHORED as u64,
        )
        .map_err(queue_io)?;
        let tx = QueuedTx::read(&bytes, &name, policy)?;
        if tx.domain != (pin.at().network, pin.at().fork)
            || tx.unsigned.valid_until() <= pin.at().height
            || !pin.history_matches(tx.id).is_empty()
        {
            continue;
        }
        if std::iter::once(&tx.unsigned.sender().participant)
            .chain(tx.unsigned.sponsor())
            .any(|p| p.account == author)
            || matches!(
                tx.unsigned.authority_action(),
                Some(nacre_ledger::AuthorityAction::RevokeSessionKey { account, .. }
                    | nacre_ledger::AuthorityAction::FinishRecovery { account }) if *account == author
            )
        {
            return Err(Code::Busy.into());
        }
    }
    run(&mut |id, bytes| {
        let name = hex(id);
        if QueuedTx::read(bytes, &name, policy)?
            .unsigned
            .sender()
            .participant
            .account
            != author
        {
            return Err(Code::PermissionDenied);
        }
        publish(&queue, &name, bytes).map_err(queue_io)
    })
}

#[cfg(test)]
mod tests {
    use hyper::{HeaderMap, Method, header};
    use nacre_codec::Decode;
    use serde_json::json;

    use super::*;
    use crate::local::{
        admit::{Admission, Hosting},
        auth::{Auth, Invoker},
        cli::agent_test_handle,
        daemon::tests::payment::{Funded, core, funded, transfer},
        grants::Client,
        http,
        journal::Journal,
    };

    #[test]
    fn sponsored_tx_three_transfer_reaches_review_and_queue() {
        let net = Net::new(1, 0).unwrap();
        let at = At {
            network: 1,
            fork: 0,
            height: 10,
            block_id: [8; 32],
        };
        let policy = AuthorityPolicy {
            safety: true,
            ..AuthorityPolicy::default()
        };
        let mut opening = Ledger::new();
        let mut participant = |seed| {
            let key = crate::local::service_fixture::key(seed);
            let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
            let account = h(HashContext::Account, &rule.encode_to_vec());
            opening
                .insert(
                    nacre_ledger::LedgerKey::Account(account),
                    nacre_ledger::LedgerLeaf::Account(Box::new(
                        nacre_ledger::Account::with_balance(100_000_000),
                    )),
                )
                .unwrap();
            (
                key,
                TxParticipant {
                    account,
                    lane: 0,
                    nonce: 0,
                    initial: Some(rule),
                },
            )
        };
        let (sender_key, sender) = participant(1);
        let (sponsor_key, sponsor) = participant(2);
        let mut tx = policy.transaction_version().encode_to_vec();
        // Both parties reveal their initial rules. Size the review against
        // both maximum proofs instead of the single-party fixture budget.
        let legacy = crate::local::daemon::tests::payment::core_with_limit(
            net,
            sender,
            Some(sponsor.clone()),
            &transfer(),
            nacre_ledger::TX_UNITS,
        );
        tx.extend_from_slice(&legacy[2..]);
        let history = |_| panic!("a transfer needs no dispute history");
        let make_review =
            |operation, bytes| Review::at(&opening, 11, 1, at, policy, operation, bytes, &history);
        let sponsor_review = make_review(Operation::Sponsor, &tx).unwrap();
        assert_eq!(sponsor_review.quote.payer, sponsor.account);
        assert!(sponsor_review.describe().contains("200000"));
        assert!(sponsor_review.disclosure.is_none());

        let proof = |key: &nacre_crypto::HybridSecretKey, purpose| {
            let message = SigningMessage::from_core_version(net, purpose, 3, &tx).unwrap();
            Proof::new(vec![key.sign(&message).unwrap()]).unwrap()
        };
        let mut signed = 3u16.encode_to_vec();
        signed.extend_from_slice(&tx);
        proof(&sender_key, SigningPurpose::Tx).encode(&mut signed);
        Some(proof(&sponsor_key, SigningPurpose::TxSponsor)).encode(&mut signed);
        let submit = make_review(Operation::Submit, &signed).unwrap();
        assert_eq!(submit.id, sponsor_review.id);
        let tree = crate::local::roots::tests::TestTree::new();
        let root = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        assert_eq!(submit.enqueue(&root, || Ok(())).unwrap(), submit.id);
        assert_eq!(queued_copy(&root, submit.id).unwrap(), Some(signed));
    }

    /// The Windows queue publishes each ID once under its own name, skips an
    /// interrupted publication's stage and removes it before the next one, as
    /// Unix does with its fixed staging name.
    #[cfg(windows)]
    #[test]
    fn windows_queue_publishes_once_and_clears_interrupted_stages() {
        let tree = crate::local::roots::tests::TestTree::new();
        // The queue and session directories are data-root storage names.
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        assert!(matches!(
            data.wallet_sessions(),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        ));
        assert!(check_queue_room(&data, [7; 32]).is_ok());
        let queue = data.wallet_pending(true).unwrap();
        let stage = format!("{WINDOWS_STAGE}{}", "0".repeat(32));
        private::stage(&queue, &stage, b"interrupted").unwrap();
        assert!(queue_names(&queue).unwrap().is_empty());

        let id = [7; 32];
        let cancelled = || Err(Code::Cancelled.into());
        assert_eq!(
            enqueue(&data, id, b"exact", cancelled)
                .unwrap_err()
                .request_code(),
            Code::Cancelled
        );
        assert_eq!(enqueue(&data, id, b"exact", || Ok(())).unwrap(), id);
        let mut entries = Vec::new();
        queue
            .visit_regular_files(8, |name| {
                entries.push(name.to_owned());
                Ok(())
            })
            .unwrap();
        assert_eq!(entries, [hex(id)]);
        assert_eq!(queued_copy(&data, id).unwrap().unwrap(), b"exact");
        // A repeat is the committed result; other bytes are stale.
        assert_eq!(enqueue(&data, id, b"exact", cancelled).unwrap(), id);
        assert_eq!(
            enqueue(&data, id, b"other", || Ok(()))
                .unwrap_err()
                .request_code(),
            Code::StaleReference
        );
        assert_eq!(check_queue_room(&data, id), Err(Code::Busy));
        remove(&queue, &hex(id)).unwrap();
        remove(&queue, &hex(id)).unwrap();
        assert!(queue_names(&queue).unwrap().is_empty());
        assert!(data.exam_drafts().is_ok());
    }

    #[test]
    fn background_after_enqueue_preserves_the_committed_result() {
        let background = || Err(Code::Cancelled.into());
        assert!(Operation::Submit.check_before_return(background).is_ok());
        for operation in [Operation::Sign, Operation::Sponsor] {
            assert_eq!(
                operation
                    .check_before_return(background)
                    .unwrap_err()
                    .request_code(),
                Code::Cancelled,
            );
        }
    }

    #[tokio::test]
    async fn human_only() {
        let Funded {
            _tree,
            launcher,
            node,
            lock,
            net,
            sender,
            sponsor,
        } = funded();
        let data = launcher.root(RootKind::Data).unwrap();
        let pin = node.0.read(Select::Head).unwrap();
        let no_history = |_| Err(Code::MissingData);
        let ledger_root = pin.ledger().ledger().root();
        let tx = core(net, sender.1.clone(), Some(sponsor.1.clone()), &transfer());
        let mut signed = 1u16.encode_to_vec();
        signed.extend_from_slice(&tx);

        for (operation, (secret, party), purpose) in [
            (Operation::Sign, &sender, SigningPurpose::Tx),
            (Operation::Sponsor, &sponsor, SigningPurpose::TxSponsor),
        ] {
            let review = Review::new(&pin, operation, &tx, &no_history).unwrap();
            let (who, key, message) = review.signer(&pin).unwrap();
            assert_eq!(who.id, party.account);
            assert_eq!(key, secret.public_key().unwrap());
            assert_eq!(message.purpose(), purpose);
            let mut changed_action = transfer();
            changed_action[1] ^= 1;
            let changed = core(
                net,
                sender.1.clone(),
                Some(sponsor.1.clone()),
                &changed_action,
            );
            let denied = review
                .authorize(
                    |_| Ok(()),
                    || review.check_bytes(&changed).map_err(Failure::from),
                    || -> Result<(), Failure> { panic!("changed recipient reached signing") },
                )
                .unwrap_err();
            assert_eq!(denied.request_code(), Code::StaleReference);
            let witness = review
                .authorize(
                    |text| {
                        assert!(text.contains(&hex(sender.1.account)));
                        assert!(text.contains(&hex(sponsor.1.account)));
                        assert!(text.contains(&hex([11; 32])));
                        assert!(text.contains("current reserve 500007"));
                        Ok(())
                    },
                    || Ok(review.check_bytes(&tx)?),
                    || secret.sign(&message).map_err(|_| Code::Unverified.into()),
                )
                .unwrap();
            let wire = proof_wire(witness).unwrap();
            let proof = Proof::decode_exact(&URL_SAFE_NO_PAD.decode(wire).unwrap()).unwrap();
            if operation == Operation::Sponsor {
                signed.push(1);
            }
            proof.encode(&mut signed);
        }
        // Owner actions 25–35 have their own review. A hash-lock
        // refund (tag 12) still has none.
        let mut unsupported = vec![12];
        [9u8; 32].encode(&mut unsupported);
        let unsupported = core(net, sender.1.clone(), None, &unsupported);
        assert!(matches!(
            Review::new(&pin, Operation::Sign, &unsupported, &no_history),
            Err(Code::Unsupported)
        ));
        let mut changed_proof = signed.clone();
        let last = changed_proof.len() - 1;
        changed_proof[last] ^= 1;
        assert!(matches!(
            Review::new(&pin, Operation::Submit, &changed_proof, &no_history),
            Err(Code::Unverified)
        ));
        let submit = Review::new(&pin, Operation::Submit, &signed, &no_history).unwrap();
        let cancelled = submit
            .authorize(
                |_| Err(Code::Cancelled.into()),
                || panic!("cancelled review reached the live check"),
                || -> Result<Hash, Failure> { panic!("cancelled review reached submission") },
            )
            .unwrap_err();
        assert_eq!(cancelled.request_code(), Code::Cancelled);
        assert!(pending(data, &pin).unwrap().payments.is_empty());
        let background = || Err(Code::Cancelled.into());
        assert_eq!(
            submit.enqueue(data, background).unwrap_err().request_code(),
            Code::Cancelled,
        );
        assert!(pending(data, &pin).unwrap().payments.is_empty());
        let id = submit
            .authorize(
                |text| {
                    assert!(text.contains("Signed bytes "));
                    assert!(text.contains(&hex(submit.id)));
                    Ok(())
                },
                || Ok(submit.check_bytes(&signed)?),
                || submit.enqueue(data, || Ok(())),
            )
            .unwrap();
        assert_eq!(submit.enqueue(data, background).unwrap(), id);
        let queued = pending(data, &pin).unwrap().payments;
        assert_eq!(queued, [signed.clone()]);
        let independent = core(net, sponsor.1.clone(), None, &transfer());
        let review = Review::new(&pin, Operation::Sign, &independent, &no_history).unwrap();
        let (_, _, message) = review.signer(&pin).unwrap();
        let mut independent_signed = 1u16.encode_to_vec();
        independent_signed.extend_from_slice(&independent);
        Proof::new(vec![sponsor.0.sign(&message).unwrap()])
            .unwrap()
            .encode(&mut independent_signed);
        Option::<Proof>::None.encode(&mut independent_signed);
        let independent_review =
            Review::new(&pin, Operation::Submit, &independent_signed, &no_history).unwrap();
        let independent_id = independent_review.enqueue(data, || Ok(())).unwrap();
        assert_eq!(pending(data, &pin).unwrap().payments.len(), 2);

        let queue = data.wallet_pending(false).unwrap();
        private::replace(&queue, &hex(independent_id), &independent_signed[..1]).unwrap();
        assert_eq!(pending(data, &pin).unwrap().payments, [signed.clone()]);
        assert_eq!(queue_names(&queue).unwrap(), [hex(id)]);
        assert_eq!(pin.ledger().ledger().root(), ledger_root);
        let template = node
            .0
            .prepare_transaction_block(
                pin.snapshot(),
                sender.1.account,
                pin.next_training_block_time().unwrap(),
                [],
                queued.iter().map(Vec::as_slice),
            )
            .unwrap();
        assert_eq!(template.transactions.included, [id]);
        assert_eq!(
            template.transactions.receipts[0].outcome,
            nacre_ledger::Outcome::Success
        );
        assert!(
            template
                .input
                .body
                .windows(signed.len())
                .any(|bytes| bytes == signed)
        );

        let mut auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
        let handle = agent_test_handle(
            data,
            &mut auth,
            Invoker {
                principal: "operator",
                client: Client::Cli,
            },
            r#"["chain/head"]"#,
        );
        let admission = Admission::new(
            auth,
            Journal::open(data).unwrap(),
            node,
            Hosting::Standalone,
        );
        for (name, field, kind, size, id) in [
            ("sponsor-sign", "tx", "Tx", tx.len(), hex(id)),
            ("submit", "signed", "SignedTx", signed.len(), hex(id)),
        ] {
            let body = json!({field: {"type":kind, "bytes":size.to_string(), "id":id}});
            let path = format!("/v1/wallet/{name}");
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, "localhost".parse().unwrap());
            headers.insert(header::ACCEPT, http::JSON.parse().unwrap());
            headers.insert(header::CONTENT_TYPE, http::JSON.parse().unwrap());
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {handle}").parse().unwrap(),
            );
            let bytes = body.to_string();
            headers.insert(
                header::CONTENT_LENGTH,
                bytes.len().to_string().parse().unwrap(),
            );
            let request =
                http::Request::validate(&Method::POST, "HTTP/1.1", &path, &headers, "localhost")
                    .unwrap();
            let reply: serde_json::Value =
                serde_json::from_slice(&request.dispatch(&admission, None, bytes.as_bytes()).body)
                    .unwrap();
            assert_eq!(reply["error"]["code"], "human-action-required");
            headers.insert(header::ORIGIN, "http://localhost".parse().unwrap());
            assert!(
                http::Request::validate(&Method::POST, "HTTP/1.1", &path, &headers, "localhost")
                    .is_err()
            );
            // The MCP half drives the launcher's Unix socket test streams.
            #[cfg(unix)]
            {
                let mcp = Launcher::from_config(launcher.config(), launcher.data_path()).unwrap();
                let tool = format!("nacre_wallet_{}", name.replace('-', "_"));
                let reply = super::super::mcp::call_once(mcp, &tool, body).await;
                assert_eq!(
                    reply["structuredContent"]["error"]["code"],
                    "human-action-required"
                );
            }
        }
    }
}
