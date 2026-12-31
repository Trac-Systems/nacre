//! Receipt-driven local installation. A durable intent reserves the actual
//! on-chain identifier. A separate final marker enables the signer.
use super::*;
use crate::local::{human_tx, journal::Journal, session::Addition, training_host::ServicePlan};
use nacre_ledger::{AuthorityAction, Outcome, Signer, UnsignedTx};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub session: Addition,
    pub service: Option<ServicePlan>,
    sessions_before: Option<Hash>,
    training_before: Option<Hash>,
}
fn policy(dir: &Root) -> Result<Option<Vec<u8>>> {
    read(dir, "policy.json")
}
fn version(bytes: &Option<Vec<u8>>) -> Option<Hash> {
    bytes.as_deref().map(digest)
}
fn training(data: &Root) -> Result<Option<Root>> {
    match data.open_dir("training") {
        Ok(dir) => {
            private::check_private_dir(&dir).map_err(storage)?;
            Ok(Some(dir))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(storage(e)),
    }
}
fn training_policy(data: &Root) -> Result<Option<Vec<u8>>> {
    training(data)?
        .as_ref()
        .map(policy)
        .transpose()
        .map(Option::flatten)
}
impl Plan {
    pub(super) fn new(data: &Root, record: &Record, prices: &Prices) -> Result<Self> {
        let origin = &record.origin;
        let blocks = record
            .expiry
            .checked_sub(origin.height)
            .ok_or(Code::Expired)?;
        let total = record.limit.saturating_mul(blocks.div_ceil(144).into());
        let requests = u32::try_from(blocks.saturating_mul(2)).unwrap_or(u32::MAX);
        let mut session = Addition {
            principal: record.service.clone(),
            account: origin.author,
            network: origin.network,
            fork: origin.fork,
            grant: random()?,
            fees: total,
            spend: total,
            expiry: record.expiry,
            requests,
        };
        let service = if record.actions == SEND {
            None
        } else {
            let service = ServicePlan::build(
                data,
                &session,
                prices.interval,
                blocks,
                [random()?, random()?],
                renewable_service(data, record)?,
            )?;
            session.expiry = session.expiry.min(service.expiry());
            if session.expiry <= prices.through {
                return Err(Code::Expired);
            }
            Some(service)
        };
        let sessions_before = version(&policy(&data.wallet_sessions().map_err(storage)?)?);
        let training_before = if service.is_some() {
            version(&training_policy(data)?)
        } else {
            None
        };
        Ok(Self {
            session,
            service,
            sessions_before,
            training_before,
        })
    }
    pub(super) fn check(&self, data: &Root) -> Result<()> {
        if version(&policy(&data.wallet_sessions().map_err(storage)?)?) != self.sessions_before
            || self.service.is_some() && version(&training_policy(data)?) != self.training_before
        {
            return Err(Code::StaleReference);
        }
        Ok(())
    }
    pub(super) fn describe(&self) -> String {
        let row = &self.session;
        format!(
            "Add local session approval for {}. Up to {} requests, {} in fees and {} in spending total, first invalid block {}. {}",
            row.principal.escape_default(),
            row.requests,
            super::review::money(row.fees),
            super::review::money(row.spend),
            row.expiry,
            self.service
                .as_ref()
                .map_or_else(String::new, ServicePlan::describe)
        )
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    request: Hash,
    fingerprint: Hash,
    id: u32,
    height: u64,
    block: Hash,
    tx: Hash,
    lane: u16,
}
fn marker(author: Hash, id: u32) -> String {
    format!("managed-{}-{id}", hex(author))
}
fn once(dir: &Root, name: &str, bytes: &[u8]) -> Result<()> {
    if let Some(old) = read(dir, name)? {
        return if old == bytes {
            Ok(())
        } else {
            Err(Code::Busy)
        };
    }
    private::publish_new_durable(dir, name, bytes).map_err(storage)
}
// Only renew a service created by this flow and still bound to the
// machine being replaced. Independently installed caps are never widened.
fn renewable_service(data: &Root, record: &Record) -> Result<Option<Hash>> {
    let Some(fp) = record.replace else {
        return Ok(None);
    };
    let author = record.origin.author;
    let Some(sessions) = sessions(data)? else {
        return Ok(None);
    };
    let Some(raw) = read(&sessions, &selected(author))? else {
        return Ok(None);
    };
    let binding: Binding = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
    if binding.fingerprint != fp {
        return Err(Code::PermissionDenied);
    }
    let dir = pending(data, false)?;
    if read(&dir, &name(fp, "active"))?.as_ref() != Some(&raw) {
        return Err(Code::Unverified);
    }
    let approved: Approval = load(&dir, &name(binding.request, "approved"))?;
    if approved.root != identity(data)?
        || approved.id != binding.request
        || approved.origin.author != author
    {
        return Err(Code::PermissionDenied);
    }
    for member in approved.members {
        if let Change::Add {
            record: prior,
            local: true,
        } = member.change
            && prior.fingerprint() == fp
        {
            let plan = member.plan.ok_or(Code::Unverified)?;
            if prior.plan != digest(&encode(&plan)?) || prior.service != record.service {
                return Err(Code::PermissionDenied);
            }
            return plan.service.ok_or(Code::Unverified)?.renewable();
        }
    }
    Err(Code::PermissionDenied)
}
fn selected(author: Hash) -> String {
    format!("training-{}", hex(author))
}

/// Read only successful tag 3 transitions. Count successful additions in
/// execution order from the parent's counter, including unrelated changes.
fn locate(
    node: &Node,
    pin: &ReadPin<'_>,
    record: &Record,
    request: Hash,
    tx: Option<Hash>,
) -> Result<Binding> {
    let author = record.origin.author;
    record.origin.check(pin, author)?;
    let (id, entry) = resolve(pin.ledger().ledger(), author, record.fingerprint())?;
    if entry.grant != record.grant(entry.grant.lane)? || entry.epoch != record.origin.epoch {
        return Err(Code::Unverified);
    }
    let memo = record.comparison()?;
    let first = record
        .origin
        .height
        .checked_add(1)
        .ok_or(Code::LimitExceeded)?;
    let range = if let Some(tx) = tx {
        let location = pin
            .history_matches(tx)
            .iter()
            .find(|row| matches!(row.kind, nacre_order::node::HistoryKind::Tx))
            .ok_or(Code::NotFound)?;
        if location.height < first {
            return Err(Code::WrongBranch);
        }
        location.height..=location.height
    } else {
        first..=pin.at().height
    };
    for height in range {
        let mut position = 0;
        let mut next = None;
        loop {
            let item = match pin.history_transaction(height, position) {
                Ok(item) => item,
                Err(nacre_order::node::Failure::NotFound) => break,
                Err(error) => return Err(read_code(&error)),
            };
            position += 1;
            if item.sender != author || item.receipt.outcome != Outcome::Success {
                continue;
            }
            let policy = AuthorityPolicy::from_table(
                pin.transaction_parameters_at(height)
                    .map_err(|e| read_code(&e))?,
            )
            .map_err(|_| Code::Unverified)?;
            let raw = item.signed().map_err(|e| read_code(&e))?;
            let signed = human_tx::signed_tx(&raw, policy)?;
            let unsigned = UnsignedTx::read(signed.core, policy).map_err(|_| Code::Unverified)?;
            let Some(AuthorityAction::AddSessionKey(grant)) = unsigned.authority_action() else {
                continue;
            };
            let actual = match next {
                Some(next) => next,
                None => {
                    node.0
                        .read_on(pin.snapshot(), Select::Height(height - 1))
                        .map_err(|e| read_code(&e))?
                        .ledger()
                        .ledger()
                        .account(author)
                        .map_err(|_| Code::Unverified)?
                        .ok_or(Code::NotFound)?
                        .session_key_next_id
                }
            };
            next = Some(actual.checked_add(1).ok_or(Code::LimitExceeded)?);
            if actual != id {
                continue;
            }
            if signed.identity().0 != item.receipt.tx_id
                || tx.is_some_and(|expected| item.receipt.tx_id != expected)
                || unsigned.sender().signer != Signer::Master
                || unsigned.sender().participant.account != author
                || unsigned.memo() != memo
                || **grant != entry.grant
                || unsigned.tags() != [3]
                || unsigned.sponsor().is_some()
                || unsigned.tip() != 0
                || unsigned.valid_until() != height
            {
                return Err(Code::Unverified);
            }
            return Ok(Binding {
                request,
                fingerprint: record.fingerprint(),
                id,
                height,
                block: item.at.block_id,
                tx: item.receipt.tx_id,
                lane: grant.lane,
            });
        }
    }
    Err(Code::NotFound)
}

fn update_policy(dir: &Root, prior: Option<Hash>, next: &[u8]) -> Result<()> {
    let old = policy(dir)?;
    if old.as_deref() == Some(next) {
        return Ok(());
    }
    if version(&old) != prior {
        return Err(Code::StaleReference);
    }
    if prior.is_some() {
        private::replace_durable(dir, "policy.json", next).map_err(storage)
    } else {
        private::publish_new_durable(dir, "policy.json", next).map_err(storage)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    binding: Binding,
    prior: Option<Hash>,
    session: Vec<u8>,
    training: Option<Vec<u8>>,
}

fn activate(
    node: &mut Node,
    journal: &mut Journal,
    dir: &Root,
    approved: &Approval,
    member: &Member,
) -> Result<()> {
    let Change::Add {
        record,
        local: true,
    } = &member.change
    else {
        return Ok(());
    };
    node.check_writable()?;
    let plan = member.plan.as_ref().ok_or(Code::Unverified)?;
    let fp = record.fingerprint();
    let data = &node.2;
    if approved.root != identity(data)?
        || digest(&encode(plan)?) != record.plan
        || node.0.conflict().is_some()
        || read(dir, &name(approved.id, "withdrawn"))?.is_some()
    {
        return Err(Code::PermissionDenied);
    }
    let pin = node.0.read(Select::Head).map_err(|e| read_code(&e))?;
    let at = pin.at();
    if at.height.saturating_add(1) >= plan.session.expiry {
        return Err(Code::Expired);
    }
    let net = record.origin.net()?;
    let author = record.origin.author;
    let active = name(fp, "active");
    if let Some(bytes) = read(dir, &active)? {
        let binding: Binding = serde_json::from_slice(&bytes).map_err(|_| Code::Unverified)?;
        if binding.request != approved.id {
            return Err(Code::Busy);
        }
        return Ok(());
    }
    let binding = locate(node, &pin, record, approved.id, member.tx)?;
    let sessions = data.wallet_sessions().map_err(storage)?;
    let seed = verify_seed(dir, record)?;
    let target = super::super::session_key::seed_name(author, binding.id);
    let intent_name = name(fp, "install");
    let intent: Intent = if read(dir, &intent_name)?.is_some() {
        load(dir, &intent_name)?
    } else {
        let current = policy(&sessions)?;
        let prior = version(&current);
        if prior != plan.sessions_before {
            // A sibling in this exact review may already have landed.
            // Accept only its byte-for-byte, durably journaled output.
            let mut sibling = false;
            for other in &approved.members {
                if let Change::Add {
                    record: added,
                    local: true,
                } = &other.change
                    && added.fingerprint() != fp
                    && let Some(raw) = read(dir, &name(added.fingerprint(), "install"))?
                {
                    let done: Intent =
                        serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
                    sibling |= done.binding.request == approved.id
                        && current.as_deref() == Some(done.session.as_slice());
                }
            }
            if !sibling {
                return Err(Code::StaleReference);
            }
        }
        if plan.service.is_some() && version(&training_policy(data)?) != plan.training_before {
            return Err(Code::StaleReference);
        }
        match private::open(&sessions, &target) {
            Ok(_) => return Err(Code::Busy),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(storage(error)),
        }
        let intent = Intent {
            binding,
            prior,
            session: plan.session.include(current.as_deref(), binding.id)?,
            training: plan
                .service
                .as_ref()
                .map(|svc| svc.include(training_policy(data)?.as_deref()))
                .transpose()?,
        };
        save(dir, &intent_name, &intent)?;
        intent
    };
    if intent.binding != binding {
        return Err(Code::StaleReference);
    }
    let raw = encode(&binding)?;
    once(&sessions, &marker(author, binding.id), &raw)?;
    if let Some(bytes) = intent.training {
        let root = data.create_dir("training").map_err(storage)?;
        private::check_private_dir(&root).map_err(storage)?;
        update_policy(&root, plan.training_before, &bytes)?;
        node.13.open_if_created(data)?;
        node.13.provision_at(journal, net, at.height)?;
        if node.13.binding(&record.service, net)?
            != plan.service.as_ref().ok_or(Code::Internal)?.binding()?
        {
            return Err(Code::PermissionDenied);
        }
    }
    update_policy(&sessions, intent.prior, &intent.session)?;
    node.20.provision(journal, net)?;
    plan.session.check(&node.20, binding.id)?;
    if !node.0.is_published(pin.snapshot()) {
        return Err(Code::StaleReference);
    }
    // The marker makes even a crash between these two writes fail closed.
    if plan.service.is_some() {
        private::replace_durable(&sessions, &selected(author), &raw).map_err(storage)?;
    }
    match private::publish_new_durable(&sessions, &target, seed.expose()) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let existing = nacre_crypto::Secret::from_owned(
                private::read(&sessions, &target, 64).map_err(storage)?,
            );
            if super::super::session_key::public(existing.expose())? != record.public {
                return Err(Code::Busy);
            }
        }
        Err(e) => return Err(storage(e)),
    }
    once(dir, &active, &raw)
}

pub(in crate::local) fn reconcile(node: &mut Node, journal: &mut Journal) -> Result<()> {
    let dir = match pending(&node.2, false) {
        Ok(dir) => dir,
        Err(Code::NotFound) => return Ok(()),
        Err(code) => return Err(code),
    };
    let _guard = lock(&dir)?;
    let mut result = Ok(());
    for approved in approvals(&dir)? {
        for member in &approved.members {
            if let Err(code) = activate(node, journal, &dir, &approved, member)
                && !matches!(code, Code::NotFound | Code::Expired | Code::Cancelled)
            {
                result = Err(code);
            }
        }
    }
    result
}

pub(super) fn installed_transaction(dir: &Root, fp: Hash) -> Result<Option<Hash>> {
    let Some(raw) = read(dir, &name(fp, "active"))? else {
        return Ok(None);
    };
    let binding: Binding = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
    Ok(Some(binding.tx))
}

fn sessions(data: &Root) -> Result<Option<Root>> {
    match data.wallet_sessions() {
        Ok(dir) => Ok(Some(dir)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(storage(e)),
    }
}
pub(in crate::local) fn is_managed(data: &Root, author: Hash, id: u32) -> Result<bool> {
    let Some(dir) = sessions(data)? else {
        return Ok(false);
    };
    Ok(read(&dir, &marker(author, id))?.is_some())
}

pub(in crate::local) fn training_id(data: &Root, author: Hash) -> Result<Option<u32>> {
    let Some(dir) = sessions(data)? else {
        return Ok(None);
    };
    let Some(raw) = read(&dir, &selected(author))? else {
        return Ok(None);
    };
    let binding: Binding = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
    if read(&dir, &marker(author, binding.id))?.as_ref() != Some(&raw) {
        return Err(Code::PermissionDenied);
    }
    Ok(Some(binding.id))
}

/// Every use rechecks the original receipt's ancestry, full key and exact
/// local grants. An interrupted or displaced installation has no fallback.
pub(in crate::local) fn managed(
    node: &Node,
    pin: &ReadPin<'_>,
    principal: &str,
    account: Hash,
    id: u32,
    payment: bool,
) -> Result<Option<Addition>> {
    let Some(sessions) = sessions(&node.2)? else {
        return Ok(None);
    };
    let Some(raw) = read(&sessions, &marker(account, id))? else {
        return Ok(None);
    };
    node.check_writable()?;
    let b: Binding = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
    let dir = pending(&node.2, false)?;
    if b.id != id
        || b.height > pin.at().height
        || pin.ancestor(b.height).map_err(|e| read_code(&e))?.block_id != b.block
        || read(&dir, &name(b.request, "withdrawn"))?.is_some()
        || read(&dir, &name(b.fingerprint, "active"))?.as_ref() != Some(&raw)
        || node.0.conflict().is_some()
    {
        return Err(Code::PermissionDenied);
    }
    let approved: Approval = load(&dir, &name(b.request, "approved"))?;
    if approved.root != identity(&node.2)? || approved.id != b.request {
        return Err(Code::WrongBranch);
    }
    for member in approved.members {
        if let Change::Add {
            record,
            local: true,
        } = member.change
            && record.fingerprint() == b.fingerprint
        {
            let plan = member.plan.ok_or(Code::PermissionDenied)?;
            let net = record.origin.net()?;
            if record.service != principal
                || payment != (record.actions == SEND)
                || payment != plan.service.is_none()
                || digest(&encode(&plan)?) != record.plan
                || record.origin.author != account
                || plan.session.expiry <= pin.at().height.saturating_add(1)
                || locate(node, pin, &record, b.request, Some(b.tx))? != b
            {
                return Err(Code::PermissionDenied);
            }
            if let Some(service) = plan.service
                && (node.13.binding(principal, net)? != service.binding()?
                    || training_id(&node.2, account)? != Some(id))
            {
                return Err(Code::PermissionDenied);
            }
            plan.session.check(&node.20, id)?;
            // Status and unsigned previews only inspect custody metadata.
            // The signing path derives and checks the full public key.
            let file = private::open(
                &sessions,
                &super::super::session_key::seed_name(account, id),
            )
            .map_err(storage)?;
            if file.metadata().map_err(storage)?.len() != 64 {
                return Err(Code::PermissionDenied);
            }
            return Ok(Some(plan.session));
        }
    }
    Err(Code::PermissionDenied)
}
