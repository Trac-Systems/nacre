//! Single-use approvals issued from the host console and claimed by admission.

use std::{io, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};

use super::{Client, grants, unix_ms};
use crate::{
    failure::Failure,
    local::{
        admit::Attempt,
        codec::{self, OperationCodec, Value},
        journal::{AttemptId, EffectId},
        launcher,
        manifest::schema::{Code, JSON_BYTES, TICKET_SECONDS},
        private,
        roots::Root,
    },
};

const FILE: &str = "operation-decisions.json";
/// Issued decisions and waiting dashboard reviews each stay within this bound.
pub(super) const MAX_PENDING: usize = 64;
const FILE_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::local) enum Header<'a> {
    Review(&'a str),
    Use(&'a str),
    Unattended,
}

impl<'a> Header<'a> {
    pub(in crate::local) fn wire(self) -> (&'static str, &'a str) {
        match self {
            Self::Review(key) => ("X-Nacre-Review", key),
            Self::Use(id) => ("X-Nacre-Decision", id),
            Self::Unattended => ("X-Nacre-Unattended", "1"),
        }
    }
}

#[derive(Deserialize, Serialize)]
pub(in crate::local) struct Review {
    actor: Json,
    terms: Json,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::local) struct Binding {
    actor: blake3::Hash,
    terms: blake3::Hash,
    attempt: Option<Reviewed>,
}

/// The attempt a review was computed for. Redemption starts this attempt, so
/// an accounting grant or job identity derived from it is the reviewed one.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Reviewed {
    id: AttemptId,
    effect: EffectId,
}

impl Reviewed {
    fn encode(self) -> String {
        let mut text = blake3::Hash::from_bytes(self.id.0).to_hex().to_string();
        text.push_str(blake3::Hash::from_bytes(self.effect.0).to_hex().as_str());
        text
    }

    fn decode(text: &str) -> Result<Self, Code> {
        let hash = |part: Option<&str>| {
            part.and_then(|hex| blake3::Hash::from_hex(hex).ok())
                .map(|hash| *hash.as_bytes())
                .ok_or(Code::Internal)
        };
        if text.len() != 128 {
            return Err(Code::Internal);
        }
        Ok(Self {
            id: AttemptId(hash(text.get(..64))?),
            effect: EffectId(hash(text.get(64..))?),
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    id: String,
    actor: String,
    terms: String,
    expires_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attempt: Option<String>,
}

impl Review {
    pub(in crate::local) fn new(
        data: &Root,
        subject: &grants::Subject,
        operation: &str,
        canonical: &[u8],
        checked: Json,
    ) -> Result<Self, Code> {
        let root = launcher::root_identity(data).map_err(io_code)?;
        Ok(Self {
            actor: json!({
                "root": root.as_str().ok_or(Code::Internal)?,
                "principal": subject.principal,
                "client": subject.client.as_str(),
                "network": subject.net.network_id(),
                "fork": subject.net.fork_id(),
            }),
            terms: json!({
                "operation": operation,
                "arguments_digest": blake3::hash(canonical).to_hex().as_str(),
                "checked": checked,
            }),
        })
    }

    /// Bind the review to the work attempt it was computed for. The terms
    /// digest covers the attempt, and the decision carries it to redemption.
    pub(in crate::local) fn for_attempt(mut self, attempt: Attempt) -> Self {
        if let (Attempt::Work { id, effect, .. }, Some(terms)) =
            (attempt, self.terms.as_object_mut())
        {
            terms.insert(
                "attempt".into(),
                json!({
                    "id": blake3::Hash::from_bytes(id.0).to_hex().as_str(),
                    "effect": blake3::Hash::from_bytes(effect.0).to_hex().as_str(),
                }),
            );
        }
        self
    }

    fn attempt(&self) -> Result<Option<Reviewed>, Code> {
        let Some(attempt) = self.terms.get("attempt") else {
            return Ok(None);
        };
        let field = |name| attempt.get(name).and_then(Json::as_str).unwrap_or_default();
        let mut text = field("id").to_owned();
        text.push_str(field("effect"));
        Reviewed::decode(&text).map(Some)
    }

    pub(in crate::local) fn binding(&self) -> Result<Binding, Code> {
        fn digest(value: &Json, context: &str) -> Result<blake3::Hash, Code> {
            let bytes = serde_json::to_vec(value).map_err(|_| Code::Internal)?;
            Ok(blake3::Hash::from_bytes(blake3::derive_key(
                context, &bytes,
            )))
        }
        Ok(Binding {
            actor: digest(&self.actor, "nacre local approval actor v1")?,
            terms: digest(&self.terms, "nacre local approval terms v1")?,
            attempt: self.attempt()?,
        })
    }

    pub(in crate::local) fn encode(&self) -> Result<Vec<u8>, Code> {
        serde_json::to_vec(self).map_err(|_| Code::Internal)
    }

    /// Bind the review to one daemon instance. A restart draws a new instance,
    /// so a decision issued before it matches no request afterwards.
    pub(super) fn bound_to(mut self, instance: &str) -> Self {
        self.actor["instance"] = json!(instance);
        self
    }

    pub(super) fn actor(&self) -> &Json {
        &self.actor
    }

    pub(super) fn terms(&self) -> &Json {
        &self.terms
    }
}

impl Binding {
    pub(super) fn terms_hex(&self) -> String {
        self.terms.to_hex().to_string()
    }
}

pub(in crate::local) fn point(at: nacre_order::node::At) -> Json {
    json!({
        "network": at.network,
        "fork": at.fork,
        "height": at.height.to_string(),
        "block_id": blake3::Hash::from_bytes(at.block_id).to_hex().as_str(),
    })
}

/// Render transaction consequences from checked bytes and ledger state.
pub(in crate::local) fn transaction(
    tx: &nacre_ledger::UnsignedTx<'_>,
    core: &[u8],
    ledger: &nacre_ledger::Ledger,
) -> Result<Json, Code> {
    use nacre_codec::{Decode, Hash, Reader};
    use nacre_ledger::{LedgerKey, LedgerLeaf, LockKind, Principal};

    let hex = |id| blake3::Hash::from_bytes(id).to_hex().to_string();
    let principal = |value: Principal| {
        json!({
            "recipient": hex(value.to),
            "asset": hex(value.asset),
            "amount": value.amount.to_string(),
        })
    };
    let transfers: Vec<_> = tx
        .transfers()
        .flat_map(|(asset, outputs)| {
            outputs
                .iter()
                .map(move |&(to, amount)| principal(Principal { asset, amount, to }))
        })
        .collect();
    let mut actions = Vec::new();
    for (&tag, fields) in tx.tags().iter().filter(|&&tag| tag > 1).zip(tx.ordinary()) {
        let mut reader = Reader::new(fields);
        let mut action = json!({
            "tag": tag,
            "arguments_digest": blake3::hash(fields).to_hex().as_str(),
        });
        match tag {
            9 | 10 | 13 | 16 | 19 => {
                let value = Principal::decode(&mut reader).map_err(|_| Code::InvalidArgument)?;
                action["principal"] = principal(value);
            }
            36 => {
                let provider = Hash::decode(&mut reader).map_err(|_| Code::InvalidArgument)?;
                let deposit = u128::decode(&mut reader).map_err(|_| Code::InvalidArgument)?;
                action["provider"] = json!(hex(provider));
                action["deposit"] = json!(deposit.to_string());
            }
            11 | 12 | 17 | 20 | 23 | 24 | 37 | 39 => {
                let id = Hash::decode(&mut reader).map_err(|_| Code::InvalidArgument)?;
                action["target"] = json!(hex(id));
                let key = match tag {
                    11 | 12 => LedgerKey::Lock(id),
                    17 => LedgerKey::Stream(id),
                    20 => LedgerKey::Schedule(id),
                    23 | 24 => LedgerKey::Bounty(id),
                    _ => LedgerKey::Tab(id),
                };
                match ledger.get(&key).map_err(|_| Code::Unverified)? {
                    Some(LedgerLeaf::Lock(lock)) => {
                        let value = match lock.body.kind {
                            LockKind::Time { principal, .. } | LockKind::Hash { principal, .. } => {
                                principal
                            }
                        };
                        action["principal"] = principal(value);
                        action["creator"] = json!(hex(lock.body.creator));
                    }
                    Some(LedgerLeaf::Stream(stream)) => {
                        action["principal"] = principal(stream.body.principal)
                    }
                    Some(LedgerLeaf::Schedule(schedule)) => {
                        action["principal"] = principal(schedule.body.principal)
                    }
                    Some(LedgerLeaf::Tab(tab)) => {
                        action["provider"] = json!(hex(tab.body.provider))
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        actions.push(action);
    }
    Ok(json!({
        "transaction": hex(nacre_codec::h(nacre_codec::HashContext::Tx, core)),
        "sender": hex(tx.sender().participant.account),
        "sponsor": tx.sponsor().map(|payer| hex(payer.account)),
        "fee_rate_cap": tx.max_base_fee().to_string(),
        "tip": tx.tip().to_string(),
        "unit_cap": tx.unit_limit().to_string(),
        "valid_through_height": tx.valid_until().to_string(),
        "transfers": transfers,
        "actions": actions,
    }))
}

pub(in crate::local) fn id(text: &str) -> Result<&str, Code> {
    (text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(text)
    .ok_or(Code::InvalidArgument)
}

fn io_code(error: io::Error) -> Code {
    grants::host_io(error, Code::Internal).request_code()
}

#[cfg(unix)]
fn lock(config: &Root) -> io::Result<std::fs::File> {
    use rustix::fs::{self, FlockOperation, Mode, OFlags};

    let fd = fs::openat(
        config.launcher_dir(),
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    fs::flock(&fd, FlockOperation::LockExclusive)?;
    Ok(fd.into())
}

#[cfg(windows)]
fn lock(config: &Root) -> io::Result<nacre_host::windows::lease::Lease> {
    use nacre_host::windows::{
        files::Name,
        lease::{Lease, Mode},
    };

    let directory = config.private_directory()?;
    Lease::try_acquire(
        &directory,
        &Name::text(".nacre-operation-decisions-writer")?,
        Mode::Exclusive,
    )?
    .ok_or_else(|| io::ErrorKind::WouldBlock.into())
}

fn load(config: &Root) -> Result<Vec<Decision>, Code> {
    let pending: Vec<Decision> = match private::read_config(config, FILE, FILE_BYTES) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| Code::Internal)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(io_code(error)),
    };
    if pending.len() > MAX_PENDING {
        return Err(Code::Internal);
    }
    Ok(pending)
}

fn update<T>(
    config: &Root,
    change: impl FnOnce(&mut Vec<Decision>) -> Result<T, Code>,
) -> Result<T, Code> {
    private::check_config_dir(config).map_err(io_code)?;
    let _lock = lock(config).map_err(io_code)?;
    let mut pending = load(config)?;
    let outcome = change(&mut pending)?;
    let bytes = serde_json::to_vec(&pending).map_err(|_| Code::Internal)?;
    private::replace_durable(config, FILE, &bytes).map_err(io_code)?;
    Ok(outcome)
}

/// The IDs of the issued decisions that nobody has used or cancelled yet.
pub(super) fn issued(config: &Root) -> Result<Vec<String>, Code> {
    private::check_config_dir(config).map_err(io_code)?;
    let pending: Vec<Decision> = match private::read_config(config, FILE, FILE_BYTES) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| Code::Internal)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(io_code(error)),
    };
    Ok(pending.into_iter().map(|decision| decision.id).collect())
}

pub(in crate::local) fn expires(now: u64) -> Result<u64, Code> {
    now.checked_add(1000 * TICKET_SECONDS as u64)
        .ok_or(Code::Internal)
}

pub(in crate::local) fn issue(
    config: &Root,
    binding: Binding,
    deadline: u64,
    now: impl FnOnce() -> Result<u64, Code>,
) -> Result<String, Code> {
    let nonce = grants::random_secret().map_err(io_code)?;
    // The returned ID is an opaque reference. Execution separately requires
    // authentication as the subject bound into the decision.
    let id = grants::fingerprint(&nonce)?.to_hex().to_string();
    update(config, |pending| {
        let now = now()?;
        if now >= deadline || deadline > expires(now)? {
            return Err(Code::StaleReference);
        }
        pending.retain(|decision| now < decision.expires_ms);
        if pending.len() >= MAX_PENDING || pending.iter().any(|d| d.id == id) {
            return Err(Code::LimitExceeded);
        }
        pending.push(Decision {
            id: id.clone(),
            actor: binding.actor.to_hex().to_string(),
            terms: binding.terms.to_hex().to_string(),
            expires_ms: deadline,
            attempt: binding.attempt.map(Reviewed::encode),
        });
        Ok(id)
    })
}

/// The attempt a pending decision covers, read without consuming it. A
/// decision for work redeems only as that attempt. Admission recomputes the
/// complete review with the returned attempt and then consumes the decision,
/// so an unknown reference or a different kind of attempt stays stale there.
pub(in crate::local) fn reviewed_attempt(
    config: &Root,
    reference: &str,
    fresh: Attempt,
) -> Result<Attempt, Code> {
    id(reference)?;
    let stored = {
        private::check_config_dir(config).map_err(io_code)?;
        let _lock = lock(config).map_err(io_code)?;
        load(config)?
            .into_iter()
            .find(|decision| decision.id == reference)
            .and_then(|decision| decision.attempt)
    };
    match (stored, fresh) {
        (Some(stored), Attempt::Work { kind, .. }) => {
            let reviewed = Reviewed::decode(&stored)?;
            Ok(Attempt::Work {
                id: reviewed.id,
                effect: reviewed.effect,
                kind,
            })
        }
        _ => Ok(fresh),
    }
}

pub(in crate::local) fn take(
    config: &Root,
    reference: &str,
    binding: Binding,
    now: impl FnOnce() -> Result<u64, Code>,
) -> Result<u64, Code> {
    id(reference)?;
    update(config, |pending| {
        let index = pending
            .iter()
            .position(|d| d.id == reference && d.actor == binding.actor.to_hex().as_str())
            .ok_or(Code::StaleReference)?;
        let decision = pending.swap_remove(index);
        let valid = now()? < decision.expires_ms
            && decision.terms == binding.terms.to_hex().as_str()
            && decision.attempt == binding.attempt.map(Reviewed::encode);
        Ok(valid.then_some(decision.expires_ms))
    })?
    .ok_or(Code::StaleReference)
}

pub(in crate::local) fn cancel(config: &Root, reference: &str) -> Result<(), Code> {
    id(reference)?;
    update(config, |pending| {
        let index = pending
            .iter()
            .position(|d| d.id == reference)
            .ok_or(Code::StaleReference)?;
        pending.swap_remove(index);
        Ok(())
    })
}

pub(in crate::local) fn run(
    data: Option<&Path>,
    fields: &Value,
    cancelling: bool,
    json_output: bool,
) -> Result<(), Failure> {
    use io::{Read, Write};

    let launcher = launcher::approved_for_start(data)?;
    if cancelling {
        let reference = grants::text(fields, "id")?;
        launcher::confirm(&format!(
            "Cancel operation approval {reference:?}? Type yes to confirm. "
        ))?;
        cancel(launcher.config(), reference)?;
        if json_output {
            approval_output(json!({"accepted": true}))?;
        }
        return Ok(());
    }
    let operation = grants::text(fields, "operation")?;
    let client = match fields
        .get("client")
        .and_then(Value::as_str)
        .unwrap_or("mcp")
    {
        "mcp" => Client::Mcp,
        "cli" => Client::Cli,
        "dashboard" => Client::Dashboard,
        _ => return Err(Code::InvalidArgument.into()),
    };
    let request = grants::text(fields, "request")?;
    let mut bytes = Vec::new();
    std::fs::File::open(request)
        .and_then(|file| file.take(JSON_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(Failure::input_io)?;
    codec::check_size(bytes.len())?;
    let (review, input) = review_request(&launcher, client, operation, &bytes)?;
    let deadline = expires(unix_ms()?)?;
    let rendered = serde_json::to_string_pretty(&review).map_err(|_| Code::Internal)?;
    let visible = visible_arguments(input);
    let mut body = Vec::new();
    codec::write_value(&mut body, &visible, 0).map_err(Failure::input_io)?;
    // Debug-escape all argument text to protect the console from control
    // characters and leave the human-provided input distinguishable.
    let arguments = std::str::from_utf8(&body).map_err(|_| Code::Internal)?;
    launcher::confirm(&format!(
        "Review one local operation\n{rendered}\nArguments {arguments:?}\nApproval expires at {deadline} Unix milliseconds. Type yes to confirm. "
    ))?;
    let reference = issue(launcher.config(), review.binding()?, deadline, unix_ms)?;
    if json_output {
        approval_output(json!({"id": reference}))?;
    } else {
        writeln!(io::stdout().lock(), "{reference}").map_err(Failure::input_io)?;
    }
    Ok(())
}

fn approval_output(data: Json) -> Result<(), Failure> {
    let envelope =
        serde_json::to_vec(&json!({"ok": true, "data": data})).map_err(|_| Code::Internal)?;
    crate::failure::write_json_envelope(io::stdout().lock(), &envelope).map_err(Failure::input_io)
}

fn review_request(
    launcher: &launcher::Launcher,
    client: Client,
    operation: &str,
    bytes: &[u8],
) -> Result<(Review, Value), Failure> {
    if operation == crate::local::launch_job::START_OPERATION {
        if client != Client::Mcp {
            return Err(Code::PermissionDenied.into());
        }
        let fields = crate::local::mcp::prepare_start(bytes, |name| std::env::var_os(name))?;
        let review = crate::local::launch_job::review(launcher, &fields)?;
        return Ok((review, fields));
    }
    let codec = OperationCodec::new(operation)?;
    let input = codec.decode_request(bytes)?;
    let body = codec.encode_request(&input)?;
    let review =
        crate::local::daemon::runtime()?.block_on(launcher.review(&codec, &body, client))?;
    Ok((review, input))
}

pub(super) fn visible_arguments(input: Value) -> Value {
    // Opaque payloads and private material stay in the host's input file.
    match input {
        Value::Object(mut fields) => {
            for (name, value) in &mut fields {
                *value = match name.as_str() {
                    "payload" | "prompt" | "messages" | "seed" | "secret" | "salt" | "preimage"
                    | "opening" | "content" | "text" | "arguments" | "call_data" | "action"
                    | "actions" | "memo" | "sender_proof" | "proof" => {
                        Value::String("[bound by the arguments digest]".into())
                    }
                    _ => visible_arguments(std::mem::replace(value, Value::Null)),
                };
            }
            Value::Object(fields)
        }
        Value::Array(values) => Value::Array(values.into_iter().map(visible_arguments).collect()),
        value => value,
    }
}
