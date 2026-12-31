//! Browser proposals, private terminal enrollment and checked local installation.
//! Only the public join record crosses machines.
use super::{
    branch::{self, read_code},
    codec::{OperationCodec, Value},
    daemon::{Node, object},
    grants::{self, Client, Subject},
    launcher::{self, Launcher},
    manifest::schema::Code,
    private,
    registry::Start,
    roots::Root,
    title::{hash, number, text},
    wallet_reads::Local,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use nacre_codec::{BoundedString, Decode, Encode, Hash, List, Reader, SortedSet};
use nacre_crypto::{Net, PublicKey};
use nacre_ledger::{AssetLimit, AuthorityPolicy, Ledger, SessionGrant};
use nacre_order::node::{At, ReadPin, Select};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{File, TryLockError},
    io,
    time::{SystemTime, UNIX_EPOCH},
};

mod status;
pub(super) use status::machines;
pub(super) mod install;
pub(super) use install::reconcile;
pub(super) mod review;

pub(super) const MACHINES: &str = "wallet/training-machines";
pub(super) const REQUEST: &str = "wallet/training-request";
pub(super) const JOIN: &str = "wallet/training-join";
pub(super) const CANCEL: &str = "wallet/training-cancel";
const TRAINING: u64 = (1 << 48) | (1 << 49);
const PLEDGED: u64 = TRAINING | (1 << 47);
const SEND: u64 = 1;
const WINDOW: u64 = 900_000;
const WEEK: u64 = 7 * 86_400_000;
const MAX_RECORD: u64 = 2 << 20;

type Result<T> = std::result::Result<T, Code>;
pub(super) fn confirms(name: &str) -> bool {
    matches!(name, REQUEST | JOIN | CANCEL)
}
pub(super) fn is_route(name: &str) -> bool {
    name == MACHINES || confirms(name)
}
fn hex(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}
fn digest(bytes: &[u8]) -> Hash {
    *blake3::hash(bytes).as_bytes()
}
fn random() -> Result<Hash> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Code::Unavailable)?;
    Ok(bytes)
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Code::Unavailable)?
        .as_millis()
        .try_into()
        .map_err(|_| Code::LimitExceeded)
}
fn storage(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::AlreadyExists | io::ErrorKind::WouldBlock => Code::Busy,
        io::ErrorKind::NotFound => Code::NotFound,
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        _ => Code::Unavailable,
    }
}
fn pending(data: &Root, create: bool) -> Result<Root> {
    let dir = if create {
        data.create_wallet_sessions()
            .and_then(|root| root.create_dir("pending"))
    } else {
        data.wallet_sessions()
            .and_then(|root| root.open_dir("pending"))
    }
    .map_err(storage)?;
    private::check_private_dir(&dir).map_err(storage)?;
    Ok(dir)
}
fn read(dir: &Root, name: &str) -> Result<Option<Vec<u8>>> {
    match private::read(dir, name, MAX_RECORD) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(storage(error)),
    }
}
fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Code::Internal)
}
fn load<T: serde::de::DeserializeOwned>(dir: &Root, name: &str) -> Result<T> {
    serde_json::from_slice(&read(dir, name)?.ok_or(Code::NotFound)?).map_err(|_| Code::Unverified)
}
fn save(dir: &Root, name: &str, value: &impl Serialize) -> Result<()> {
    let bytes = encode(value)?;
    if bytes.len() as u64 > MAX_RECORD {
        return Err(Code::TooLarge);
    }
    private::publish_new_durable(dir, name, &bytes).map_err(storage)
}
fn lock(dir: &Root) -> Result<File> {
    let name = "changes.lock";
    match private::publish_new_durable(dir, name, b"") {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(storage(error)),
    }
    let file = private::open(dir, name).map_err(storage)?;
    file.try_lock().map_err(|_| Code::Busy)?;
    Ok(file)
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Browser {
    pub session: Hash,
    pub expires: u64,
}
impl Browser {
    fn name(self) -> String {
        format!("browser-{}", hex(self.session))
    }
    pub(super) fn hold(self, data: &Root) -> Result<File> {
        let dir = pending(data, true)?;
        private::publish_new_durable(&dir, &self.name(), b"").map_err(storage)?;
        let file = private::open(&dir, &self.name()).map_err(storage)?;
        file.try_lock().map_err(|_| Code::Busy)?;
        Ok(file)
    }
    fn live(self, dir: &Root) -> Result<()> {
        if now()? >= self.expires {
            return Err(Code::Expired);
        }
        let lease = private::open(dir, &self.name()).map_err(storage)?;
        match lease.try_lock() {
            Err(TryLockError::WouldBlock) => Ok(()),
            _ => Err(Code::Unauthenticated),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    genesis: Hash,
    network: u32,
    fork: u32,
    rules: Hash,
    height: u64,
    block: Hash,
    author: Hash,
    epoch: u64,
}
impl Origin {
    fn at(&self) -> At {
        At {
            network: self.network,
            fork: self.fork,
            height: self.height,
            block_id: self.block,
        }
    }
    fn net(&self) -> Result<Net> {
        Net::new(self.network, self.fork).map_err(|_| Code::WrongBranch)
    }
    fn checked(pin: &ReadPin<'_>, author: Hash) -> Result<Self> {
        let at = pin.at();
        if pin.published_head() != at {
            return Err(Code::StaleReference);
        }
        let body = pin
            .ledger()
            .ledger()
            .account(author)
            .map_err(|_| Code::Unverified)?
            .ok_or(Code::NotFound)?;
        let rules = pin.header().map_or(pin.genesis().rules, |h| h.rules);
        Ok(Self {
            genesis: pin.ancestor(0).map_err(|e| read_code(&e))?.block_id,
            network: at.network,
            fork: at.fork,
            rules,
            height: at.height,
            block: at.block_id,
            author,
            epoch: body.auth_epoch,
        })
    }
    fn check(&self, pin: &ReadPin<'_>, author: Hash) -> Result<()> {
        let current = Self::checked(pin, author)?;
        if self.author != author
            || self.epoch != current.epoch
            || self.genesis != current.genesis
            || self.rules != current.rules
            || self.net()? != current.net()?
            || self.height > current.height
            || pin.ancestor(self.height).map_err(|e| read_code(&e))? != self.at()
        {
            return Err(Code::WrongBranch);
        }
        Ok(())
    }
}

struct Prices {
    interval: u64,
    through: u64,
    fee: u128,
    pledge: u128,
    actions: u64,
}
impl Prices {
    fn new(pin: &ReadPin<'_>) -> Result<Self> {
        let interval = pin
            .parameters()
            .value(6, "BlockMillis")
            .and_then(|v| u64::try_from(v).ok())
            .filter(|v| *v > 0)
            .ok_or(Code::Unverified)?;
        let next = pin.next_registration().map_err(|e| read_code(&e))?;
        let fee = next
            .parameters
            .terms(next.start.context, 1, false)
            .map_err(|_| Code::Unverified)?
            .0;
        let pledged = next.wire.authority.safety;
        Ok(Self {
            interval,
            through: next.trial.heights.b,
            fee,
            pledge: if pledged {
                pin.ledger()
                    .ledger()
                    .safety_terms()
                    .ok_or(Code::Unverified)?
                    .author_pledge
            } else {
                0
            },
            actions: if pledged { PLEDGED } else { TRAINING },
        })
    }
    fn expiry(&self, at: At, created: u64, end: u64, payment: bool) -> Result<u64> {
        let blocks = end.checked_sub(created).ok_or(Code::Expired)? / self.interval;
        let height = at.height.checked_add(blocks).ok_or(Code::LimitExceeded)?;
        self.check(height, at, payment)?;
        Ok(height)
    }
    fn check(&self, height: u64, at: At, payment: bool) -> Result<()> {
        if height <= at.height.checked_add(1).ok_or(Code::LimitExceeded)?
            || (!payment && height <= self.through)
        {
            return Err(Code::Expired);
        }
        Ok(())
    }
}

/// Public record only. The optional recipient suffix is local to payments.
/// No service settings, credentials or filesystem names appear on the wire.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    nonce: Hash,
    origin: Origin,
    public: Vec<u8>,
    label: String,
    service: String,
    actions: u64,
    limit: u128,
    expiry: u64,
    end_ms: u64,
    replace: Option<Hash>,
    plan: Hash,
    deadline: u64,
    recipients: Option<Vec<Hash>>,
}
impl Record {
    fn bytes(&self) -> Result<Vec<u8>> {
        let mut out = 1u16.encode_to_vec();
        let o = &self.origin;
        self.nonce.encode(&mut out);
        o.genesis.encode(&mut out);
        o.network.encode(&mut out);
        o.fork.encode(&mut out);
        o.rules.encode(&mut out);
        o.network.encode(&mut out);
        o.fork.encode(&mut out);
        o.height.encode(&mut out);
        o.block.encode(&mut out);
        o.author.encode(&mut out);
        o.epoch.encode(&mut out);
        out.extend_from_slice(&self.public);
        for value in [&self.label, &self.service] {
            BoundedString::<128>::new(value.clone())
                .map_err(|_| Code::InvalidArgument)?
                .encode(&mut out);
        }
        self.actions.encode(&mut out);
        self.limit.encode(&mut out);
        self.expiry.encode(&mut out);
        self.end_ms.encode(&mut out);
        self.replace.encode(&mut out);
        self.plan.encode(&mut out);
        self.deadline.encode(&mut out);
        if self.actions == SEND {
            self.recipient_set()?.encode(&mut out);
        }
        Ok(out)
    }
    fn comparison(&self) -> Result<Hash> {
        Ok(blake3::derive_key(
            "nacre/local/training-join/v1",
            &self.bytes()?,
        ))
    }
    fn fingerprint(&self) -> Hash {
        digest(&self.public)
    }
    fn recipient_set(&self) -> Result<Option<SortedSet<Hash, 64>>> {
        self.recipients
            .clone()
            .map(SortedSet::new)
            .transpose()
            .map_err(|_| Code::InvalidArgument)
    }
    fn grant(&self, lane: u16) -> Result<SessionGrant> {
        let key = PublicKey::from_nbe(&self.public).map_err(|_| Code::InvalidArgument)?;
        if !matches!(key, PublicKey::Hybrid { .. })
            || self.limit == 0
            || self.label.trim().is_empty()
            || self.service.trim().is_empty()
            || !matches!(self.actions, TRAINING | PLEDGED | SEND)
            || (self.actions != SEND && self.recipients.as_deref() != Some(&[]))
            || (self.actions == SEND && self.recipients.as_ref().is_some_and(Vec::is_empty))
        {
            return Err(Code::InvalidArgument);
        }
        key.validate().map_err(|_| Code::InvalidArgument)?;
        Ok(SessionGrant {
            key: Box::new(key),
            co_key: None,
            expiry_height: self.expiry,
            actions: self.actions,
            lane,
            recipients: self.recipient_set()?,
            calls: SortedSet::new(vec![]).map_err(|_| Code::Internal)?,
            max_per_day: List::new(vec![AssetLimit {
                asset: [0; 32],
                limit: self.limit,
            }])
            .map_err(|_| Code::Internal)?,
        })
    }
    fn import(file: &[u8]) -> Result<Self> {
        if file.len() > 16384 {
            return Err(Code::TooLarge);
        }
        let mut r = Reader::new(file);
        macro_rules! field {
            ($ty:ty) => {
                <$ty>::decode(&mut r).map_err(|_| Code::InvalidArgument)?
            };
        }
        if field!(u16) != 1 {
            return Err(Code::Unsupported);
        }
        let nonce = field!(Hash);
        let genesis = field!(Hash);
        let network = field!(u32);
        let fork = field!(u32);
        let rules = field!(Hash);
        if field!(u32) != network || field!(u32) != fork {
            return Err(Code::WrongBranch);
        }
        let origin = Origin {
            genesis,
            network,
            fork,
            rules,
            height: field!(u64),
            block: field!(Hash),
            author: field!(Hash),
            epoch: field!(u64),
        };
        let record = Self {
            nonce,
            origin,
            public: r.take(1985).map_err(|_| Code::InvalidArgument)?.to_vec(),
            label: field!(BoundedString<128>).as_str().into(),
            service: field!(BoundedString<128>).as_str().into(),
            actions: field!(u64),
            limit: field!(u128),
            expiry: field!(u64),
            end_ms: field!(u64),
            replace: field!(Option<Hash>),
            plan: field!(Hash),
            deadline: field!(u64),
            recipients: Some(vec![]),
        };
        if r.remaining() != 0 || record.actions == SEND || record.bytes()? != file {
            return Err(Code::InvalidArgument);
        }
        record.grant(1)?;
        Ok(record)
    }
    fn check(&self, pin: &ReadPin<'_>, author: Hash, price: &Prices, time: u64) -> Result<()> {
        self.origin.check(pin, author)?;
        if time >= self.deadline || self.deadline - time > WINDOW || self.end_ms <= time {
            return Err(Code::Expired);
        }
        let intervals = self
            .expiry
            .checked_sub(self.origin.height)
            .ok_or(Code::Expired)?;
        let duration = intervals
            .checked_mul(price.interval)
            .ok_or(Code::LimitExceeded)?;
        let created = self
            .end_ms
            .checked_sub(duration)
            .ok_or(Code::InvalidArgument)?;
        if created < self.deadline.saturating_sub(WINDOW)
            || created >= self.deadline.saturating_add(price.interval)
        {
            return Err(Code::InvalidArgument);
        }
        if self.actions != SEND && self.actions != price.actions {
            return Err(Code::WrongBranch);
        }
        price.check(self.expiry, pin.at(), self.actions == SEND)?;
        self.grant(1)?
            .validate(
                pin.at().height + 1,
                AuthorityPolicy::from_table(pin.parameters()).map_err(|_| Code::Unverified)?,
            )
            .map_err(|_| Code::InvalidArgument)
    }
}

#[derive(Clone, Serialize, Deserialize)]
enum Change {
    Add { record: Box<Record>, local: bool },
    Revoke(Hash),
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    id: Hash,
    owner: String,
    browser: Browser,
    root: String,
    origin: Origin,
    created: u64,
    deadline: u64,
    join: bool,
    changes: Vec<Change>,
}
fn identity(data: &Root) -> Result<String> {
    launcher::root_identity(data)
        .map_err(storage)?
        .as_str()
        .map(String::from)
        .ok_or(Code::Internal)
}
fn name(id: Hash, suffix: &str) -> String {
    format!("{}.{suffix}", hex(id))
}
fn account_keys(ledger: &Ledger, author: Hash) -> Result<Vec<(u32, nacre_ledger::SessionEntry)>> {
    let Some(body) = ledger.account(author).map_err(|_| Code::Unverified)? else {
        return Ok(vec![]);
    };
    let mut rows = vec![];
    for id in (0..body.session_key_next_id).rev() {
        if rows.len() == usize::from(body.session_count) {
            break;
        }
        if let Some(entry) = ledger.session(author, id).map_err(|_| Code::Unverified)?
            && entry.epoch == body.auth_epoch
        {
            rows.push((id, entry));
        }
    }
    if rows.len() != usize::from(body.session_count) {
        return Err(Code::Unverified);
    }
    Ok(rows)
}
fn resolve(ledger: &Ledger, author: Hash, fp: Hash) -> Result<(u32, nacre_ledger::SessionEntry)> {
    let mut found = account_keys(ledger, author)?
        .into_iter()
        .filter(|(_, key)| digest(&key.grant.key.to_nbe()) == fp);
    let entry = found.next().ok_or(Code::NotFound)?;
    if found.next().is_some() {
        return Err(Code::InvalidArgument);
    }
    Ok(entry)
}

impl Draft {
    fn build(
        node: &Node,
        pin: &ReadPin<'_>,
        local: &Local,
        input: &Value,
        browser: Browser,
    ) -> Result<Self> {
        let at = branch::at(input.get("at").ok_or(Code::InvalidArgument)?)?;
        node.check_writable()?;
        if node.0.conflict().is_some()
            || at != pin.at()
            || at != local.at
            || pin.snapshot() != local.branch
        {
            return Err(Code::StaleReference);
        }
        let author = branch::hash(input, "account")?;
        let origin = Origin::checked(pin, author)?;
        let net = origin.net()?;
        let price = Prices::new(pin)?;
        let items = input
            .get("items")
            .and_then(Value::as_array)
            .filter(|v| !v.is_empty() && v.len() <= 16)
            .ok_or(Code::InvalidArgument)?;
        let created = now()?;
        let mut deadline = created
            .checked_add(WINDOW)
            .ok_or(Code::LimitExceeded)?
            .min(browser.expires);
        if deadline <= created {
            return Err(Code::Expired);
        }
        let mut targets = BTreeSet::new();
        let mut local_purposes = BTreeSet::new();
        let mut changes = Vec::new();
        let mut join = false;
        for item in items {
            let kind = grants::text(item, "kind")?;
            if kind == "revoke" {
                let target = branch::hash(item, "fingerprint")?;
                if !targets.insert(target) {
                    return Err(Code::InvalidArgument);
                }
                resolve(pin.ledger().ledger(), author, target)?;
                changes.push(Change::Revoke(target));
                continue;
            }
            let record = if kind == "import" {
                let file = BASE64
                    .decode(grants::text(item, "file")?)
                    .map_err(|_| Code::InvalidArgument)?;
                let record = Record::import(&file)?;
                record.check(pin, author, &price, created)?;
                deadline = deadline.min(record.deadline);
                if !targets.insert(record.fingerprint())
                    || account_keys(pin.ledger().ledger(), author)?
                        .iter()
                        .any(|(_, entry)| entry.grant.key.to_nbe() == record.public)
                {
                    return Err(Code::Busy);
                }
                record
            } else {
                if kind == "join" {
                    if items.len() != 1 {
                        return Err(Code::InvalidArgument);
                    }
                    join = true;
                }
                let payment = kind == "payments";
                if !local_purposes.insert(payment) {
                    return Err(Code::InvalidArgument);
                }
                let end_ms = branch::decimal_field(item, "end_ms")?;
                let expiry = price.expiry(at, created, end_ms, payment)?;
                let limit = grants::text(item, "limit")?
                    .parse::<u128>()
                    .map_err(|_| Code::InvalidArgument)?;
                let label = grants::text(item, "label")?.to_owned();
                if limit == 0 || label.trim().is_empty() {
                    return Err(Code::InvalidArgument);
                }
                let recipients = match item.get("recipients") {
                    Some(Value::Null) if payment => None,
                    Some(Value::Array(rows)) if payment && !rows.is_empty() => {
                        let mut ids = rows
                            .iter()
                            .map(|value| {
                                value
                                    .as_str()
                                    .and_then(|s| blake3::Hash::from_hex(s).ok())
                                    .map(|v| *v.as_bytes())
                                    .ok_or(Code::InvalidArgument)
                            })
                            .collect::<Result<Vec<_>>>()?;
                        ids.sort_unstable();
                        if ids.windows(2).any(|p| p[0] == p[1]) {
                            return Err(Code::InvalidArgument);
                        }
                        Some(ids)
                    }
                    None if matches!(kind, "local" | "join") => Some(vec![]),
                    _ => return Err(Code::InvalidArgument),
                };
                let service = if payment {
                    local.principal.clone()
                } else {
                    super::training_host::service_for(&node.2, net, author)?
                };
                Record {
                    nonce: random()?,
                    origin: origin.clone(),
                    public: vec![],
                    label,
                    service,
                    actions: if payment { SEND } else { price.actions },
                    limit,
                    expiry,
                    end_ms,
                    replace: item
                        .get("replace")
                        .map(|_| branch::hash(item, "replace"))
                        .transpose()?,
                    plan: [0; 32],
                    deadline,
                    recipients,
                }
            };
            if let Some(fp) = record.replace {
                if !targets.insert(fp) {
                    return Err(Code::InvalidArgument);
                }
                let (_, old) = resolve(pin.ledger().ledger(), author, fp)?;
                if old.grant.actions != record.actions {
                    return Err(Code::InvalidArgument);
                }
                if record.actions != SEND {
                    if pin.training_turn_occupied(&author) {
                        return Err(Code::Busy);
                    }
                    if node.13.configured()
                        && super::training_host::enrollment::pending_debits(
                            node,
                            pin,
                            author,
                            price.pledge,
                        )? != (0, 0)
                    {
                        return Err(Code::Busy);
                    }
                }
            }
            changes.push(Change::Add {
                record: Box::new(record),
                local: kind != "import",
            });
        }
        Ok(Self {
            id: random()?,
            owner: local.principal.clone(),
            browser,
            root: identity(&node.2)?,
            origin,
            created,
            deadline,
            join,
            changes,
        })
    }
    fn check(&self, data: &Root, dir: &Root) -> Result<()> {
        if identity(data)? != self.root || identity(&pending(data, false)?)? != identity(dir)? {
            return Err(Code::WrongBranch);
        }
        if now()? >= self.deadline {
            return Err(Code::Expired);
        }
        self.browser.live(dir)?;
        if read(dir, &name(self.id, "withdrawn"))?.is_some() {
            return Err(Code::Cancelled);
        }
        Ok(())
    }
}
pub(super) fn validate(node: &Node, pin: &ReadPin<'_>, local: &Local, input: &Value) -> Result<()> {
    Draft::build(
        node,
        pin,
        local,
        input,
        Browser {
            session: [0; 32],
            expires: u64::MAX,
        },
    )
    .map(drop)
}
pub(super) fn request(call: Start<'_>) -> Result<Value> {
    let (node, intent, input, control) = call.into_parts_with_control::<Node>()?;
    let local = intent.wallet()?;
    let browser = control.browser.ok_or(Code::PermissionDenied)?;
    let pin = node.0.read(Select::Head).map_err(|e| read_code(&e))?;
    let draft = Draft::build(node, &pin, local, &input, browser)?;
    let dir = pending(&node.2, false)?;
    draft.check(&node.2, &dir)?;
    for change in &draft.changes {
        if let Change::Add {
            record,
            local: false,
        } = change
            && read(&dir, &name(record.fingerprint(), "imported"))?.is_some()
        {
            return Err(Code::Busy);
        }
    }
    save(&dir, &name(draft.id, "draft"), &draft)?;
    Ok(object([
        ("id", hash(draft.id)),
        ("expires_ms", number(draft.deadline)),
    ]))
}

fn owned(dir: &Root, input: &Value, local: &Local) -> Result<Draft> {
    let id = branch::hash(input, "id")?;
    let draft: Draft = load(dir, &name(id, "draft"))?;
    if draft.id != id
        || draft.owner != local.principal
        || (draft.origin.network, draft.origin.fork) != (local.at.network, local.at.fork)
    {
        return Err(Code::PermissionDenied);
    }
    Ok(draft)
}
pub(super) fn join(call: Start<'_>) -> Result<Value> {
    let (node, intent, input, control) = call.into_parts_with_control::<Node>()?;
    let dir = pending(&node.2, false)?;
    let draft = owned(&dir, &input, intent.wallet()?)?;
    node.check_writable()?;
    if node.0.conflict().is_some() {
        return Err(Code::Unverified);
    }
    if !draft.join
        || draft.browser.session != control.browser.ok_or(Code::PermissionDenied)?.session
    {
        return Err(Code::PermissionDenied);
    }
    draft.check(&node.2, &dir)?;
    let approved: Approval = load(&dir, &name(draft.id, "approved"))?;
    let [
        Member {
            change: Change::Add {
                record,
                local: true,
            },
            ..
        },
    ] = approved.members.as_slice()
    else {
        return Err(Code::Unverified);
    };
    let pin = node.0.read(Select::Head).map_err(|e| read_code(&e))?;
    record.check(&pin, draft.origin.author, &Prices::new(&pin)?, now()?)?;
    if record.actions == SEND {
        return Err(Code::PermissionDenied);
    }
    verify_seed(&dir, record)?;
    Ok(object([
        ("file", text(&BASE64.encode(record.bytes()?))),
        ("fingerprint", hash(record.comparison()?)),
    ]))
}
pub(super) fn cancel(call: Start<'_>) -> Result<Value> {
    let (node, intent, input, control) = call.into_parts_with_control::<Node>()?;
    let dir = pending(&node.2, false)?;
    let _lock = lock(&dir)?;
    let draft = owned(&dir, &input, intent.wallet()?)?;
    if draft.root != identity(&node.2)? {
        return Err(Code::WrongBranch);
    }
    if read(&dir, &name(draft.id, "approved"))?.is_none() {
        if control.browser.ok_or(Code::PermissionDenied)?.session != draft.browser.session {
            return Err(Code::PermissionDenied);
        }
        draft.check(&node.2, &dir)?;
    }
    save(&dir, &name(draft.id, "withdrawn"), &true)?;
    Ok(object([("accepted", Value::Bool(true))]))
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    change: Change,
    plan: Option<install::Plan>,
    tx: Option<Hash>,
    revoke_tx: Option<Hash>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    id: Hash,
    owner: String,
    root: String,
    origin: Origin,
    members: Vec<Member>,
}
fn approvals(dir: &Root) -> Result<Vec<Approval>> {
    let mut ids = vec![];
    dir.visit_regular_files(65536, |file| {
        if let Some(id) = file.strip_suffix(".approved")
            && let Ok(id) = blake3::Hash::from_hex(id)
        {
            ids.push(*id.as_bytes());
        }
        Ok(())
    })
    .map_err(storage)?;
    ids.sort_unstable();
    ids.into_iter()
        .map(|id| {
            let approval: Approval = load(dir, &name(id, "approved"))?;
            if approval.id != id {
                return Err(Code::Unverified);
            }
            Ok(approval)
        })
        .collect()
}
fn verify_seed(dir: &Root, record: &Record) -> Result<nacre_crypto::Secret<Vec<u8>>> {
    let seed = nacre_crypto::Secret::from_owned(
        private::read(dir, &name(record.nonce, "seed"), 64).map_err(storage)?,
    );
    if super::session_key::public(seed.expose())? != record.public {
        return Err(Code::Unverified);
    }
    Ok(seed)
}
