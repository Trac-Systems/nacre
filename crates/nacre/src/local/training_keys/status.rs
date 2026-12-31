use super::*;
use crate::local::{
    human_tx,
    journal::{GrantId, Journal},
    training_host,
};

fn prerequisites(node: &Node, owner: &str, net: Net, author: Hash) -> Result<Value> {
    let mut missing = BTreeSet::new();
    let selected = training_host::service_for(&node.2, net, author)?;
    if let Ok(config) = node.22.config_root() {
        let page = Subject {
            principal: owner.into(),
            client: Client::Dashboard,
            net,
        };
        missing.extend(grants::access::missing(
            &config,
            &page,
            grants::access::PAGE,
        )?);
        if let Ok(cli) = Launcher::subject(&config, Client::Cli) {
            missing.extend(grants::access::missing(
                &config,
                &cli,
                grants::access::WALLET,
            )?);
        } else {
            missing.insert("cli");
        }
        let service = Subject {
            principal: selected.clone(),
            client: Client::Cli,
            net,
        };
        missing.extend(grants::access::missing(
            &config,
            &service,
            training_host::teacher::OPERATIONS,
        )?);
    } else {
        missing.insert("training-access");
    }
    if !training_host::services(&node.2, net)?
        .iter()
        .any(|(name, _)| name == &selected)
    {
        missing.insert("service-setup");
    }
    Ok(Value::Array(missing.into_iter().map(text).collect()))
}

struct Row<'a> {
    label: Option<&'a str>,
    local: bool,
    fp: Hash,
    actions: u64,
    recipients: Option<&'a [Hash]>,
    limit: u128,
    remaining: u128,
    local_remaining: Option<u128>,
    expiry: u64,
    end: u64,
    state: &'static str,
    tx: Option<Hash>,
    blocker: Option<&'a str>,
    id: Option<Hash>,
    comparison: Option<Hash>,
}
impl Row<'_> {
    fn value(&self) -> Value {
        let kind = match self.actions {
            TRAINING | PLEDGED => "training",
            SEND => "payments",
            _ => "other",
        };
        object([
            ("label", self.label.map_or(Value::Null, text)),
            ("local", Value::Bool(self.local)),
            ("fingerprint", hash(self.fp)),
            ("kind", text(kind)),
            ("actions", number(self.actions)),
            (
                "recipients",
                self.recipients.map_or(Value::Null, |ids| {
                    Value::Array(ids.iter().copied().map(hash).collect())
                }),
            ),
            ("limit", number(self.limit)),
            ("used", number(self.limit.saturating_sub(self.remaining))),
            ("remaining", number(self.remaining)),
            (
                "local_remaining",
                self.local_remaining.map_or(Value::Null, number),
            ),
            ("expiry", number(self.expiry)),
            ("end_ms", number(self.end)),
            ("state", text(self.state)),
            ("tx", self.tx.map_or(Value::Null, hash)),
            ("blocker", self.blocker.map_or(Value::Null, text)),
            ("id", self.id.map_or(Value::Null, hash)),
            ("comparison", self.comparison.map_or(Value::Null, hash)),
        ])
    }
}

fn left(journal: &Journal, session: &super::super::session::Addition) -> Option<u128> {
    let used = journal.usage(GrantId(session.grant)).ok()?;
    Some(if used.requests >= session.requests {
        0
    } else {
        session
            .spend
            .saturating_sub(used.amounts.spend.get())
            .min(session.fees.saturating_sub(used.amounts.fees.get()))
    })
}
pub(in crate::local) fn machines(call: Start<'_>) -> Result<Value> {
    let (node, intent, input, control) = call.into_parts_with_control::<Node>()?;
    let read_intent = intent.read()?;
    let pin = node
        .0
        .read_on(read_intent.branch, Select::At(read_intent.at))
        .map_err(|e| read_code(&e))?;
    let at = pin.at();
    if at != pin.published_head() || node.0.conflict().is_some() {
        return Err(Code::StaleReference);
    }
    let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
    let author = branch::hash(&input, "account")?;
    let owner = &read_intent.principal;
    let prices = Prices::new(&pin)?;
    let (ledger, next) = pin.transaction_opening().map_err(|e| read_code(&e))?;
    let spendable = if ledger
        .account(author)
        .map_err(|_| Code::Unverified)?
        .is_some()
    {
        ledger.spendable(author).map_err(|_| Code::Unverified)?
    } else {
        0
    };
    let time = now()?;
    let estimate = |expiry: u64| {
        if expiry >= at.height {
            time.saturating_add((expiry - at.height).saturating_mul(prices.interval))
        } else {
            time.saturating_sub((at.height - expiry).saturating_mul(prices.interval))
        }
    };
    let minimum = estimate(prices.through.checked_add(1).ok_or(Code::LimitExceeded)?);
    let suggested = prices
        .pledge
        .checked_add(prices.fee)
        .ok_or(Code::LimitExceeded)?
        .max(1);
    let mut combined = 0u128;
    let mut pending_exposure = 0u128;
    if node.13.configured() {
        let (fees, pledges) =
            training_host::enrollment::pending_debits(node, &pin, author, prices.pledge)?;
        pending_exposure = fees.saturating_add(pledges);
    }
    let mut waiting = BTreeSet::new();
    for tx in human_tx::waiting(&node.2, &pin)?
        .into_iter()
        .filter(|tx| tx.sender == author)
    {
        waiting.insert(tx.id);
        if let Some((_, asset, amount)) = tx.transfer
            && asset == [0; 32]
        {
            let fee = nacre_ledger::base_fee(tx.max_base_fee, tx.units)
                .map_err(|_| Code::LimitExceeded)?;
            pending_exposure = pending_exposure
                .saturating_add(amount)
                .saturating_add(fee)
                .saturating_add(tx.tip);
        }
    }
    let mut rows = vec![];
    let mut seen = BTreeSet::new();
    let mut approved = vec![];
    match pending(&node.2, false) {
        Ok(dir) => {
            for approval in approvals(&dir)? {
                if approval.owner == *owner
                    && approval.origin.author == author
                    && approval.origin.net()? == net
                    && approval.root == identity(&node.2)?
                    && read(&dir, &name(approval.id, "withdrawn"))?.is_none()
                {
                    approved.push(approval);
                }
            }
        }
        Err(Code::NotFound) => {}
        Err(code) => return Err(code),
    }
    let changes = approved
        .iter()
        .flat_map(|approval| {
            approval
                .members
                .iter()
                .map(move |member| (approval.id, member))
        })
        .collect::<Vec<_>>();
    let queued = |tx: Option<Hash>| tx.is_some_and(|id| waiting.contains(&id));
    let keys = account_keys(&ledger, author)?;
    let mut distinct = BTreeSet::new();
    let ambiguous = keys
        .iter()
        .map(|(_, entry)| digest(&entry.grant.key.to_nbe()))
        .filter(|fp| !distinct.insert(*fp))
        .collect::<BTreeSet<_>>();
    for (id, entry) in keys {
        let grant = &entry.grant;
        let fp = digest(&grant.key.to_nbe());
        let limit = grant
            .max_per_day
            .as_slice()
            .iter()
            .find(|row| row.asset == [0; 32])
            .map_or(0, |row| row.limit);
        let remaining = if limit == 0 {
            0
        } else {
            entry
                .remaining(next, [0; 32])
                .map_err(|_| Code::Unverified)?
        };
        if next < grant.expiry_height {
            combined = combined.saturating_add(limit);
        }
        let mut row = Row {
            label: None,
            local: false,
            fp,
            actions: grant.actions,
            recipients: grant.recipients.as_ref().map(SortedSet::as_slice),
            limit,
            remaining,
            local_remaining: None,
            expiry: grant.expiry_height,
            end: estimate(grant.expiry_height),
            state: "active",
            tx: None,
            blocker: None,
            id: None,
            comparison: None,
        };
        for &(request, member) in &changes {
            match &member.change {
                Change::Add { record, local } if record.public == grant.key.to_nbe() => {
                    row.label = Some(&record.label);
                    row.local = *local;
                    row.comparison = Some(record.comparison()?);
                    if record.grant(grant.lane)? != *grant {
                        row.state = "incomplete";
                        row.blocker = Some("The live permissions differ from the approved key.");
                    }
                    if *local {
                        row.id = Some(request);
                        match install::managed(
                            node,
                            &pin,
                            &record.service,
                            author,
                            id,
                            record.actions == SEND,
                        ) {
                            Ok(Some(session)) => {
                                row.local_remaining = left(control.journal, &session);
                            }
                            _ => {
                                row.state = "incomplete";
                                row.blocker = Some(
                                    "Local installation is disabled. Check the original approval or revoke this key.",
                                );
                            }
                        }
                    }
                }
                Change::Revoke(key) if *key == fp && queued(member.tx) => {
                    row.state = "revoking";
                    row.tx = member.tx;
                }
                Change::Add { record, .. }
                    if record.replace == Some(fp) && queued(member.revoke_tx) =>
                {
                    row.state = "revoking";
                    row.tx = member.revoke_tx;
                }
                _ => {}
            }
        }
        if next >= grant.expiry_height {
            row.state = "expired";
        } else if row.state == "active" {
            if ambiguous.contains(&fp) {
                row.state = "incomplete";
                row.blocker = Some("Multiple entries use this public key.");
            } else if grant.permits(48) && grant.expiry_height <= prices.through {
                row.state = "expiring";
            } else if remaining == 0
                || row.local_remaining == Some(0)
                || (grant.permits(48) && remaining < suggested)
            {
                row.state = "limit-reached";
            } else if row.local && grant.permits(48) && pin.training_turn_occupied(&author) {
                row.blocker = Some("Another computer is filing for this account.");
            }
        }
        seen.insert(fp);
        rows.push(row.value());
    }
    for (id, member) in changes {
        let Change::Add { record, local } = &member.change else {
            continue;
        };
        let fp = record.fingerprint();
        if seen.contains(&fp) {
            continue;
        }
        let installed = if *local {
            install::installed_transaction(&pending(&node.2, false)?, fp)?
        } else {
            None
        };
        let tx = member.tx.or(installed);
        let receipt = tx
            .and_then(|id| {
                pin.history_matches(id)
                    .iter()
                    .find(|row| matches!(row.kind, nacre_order::node::HistoryKind::Tx))
            })
            .map(|location| {
                pin.history_transaction(location.height, location.index)
                    .map_err(|e| read_code(&e))
            })
            .transpose()?;
        let state = if queued(tx) {
            "queued"
        } else if let Some(item) = &receipt {
            if item.receipt.outcome != nacre_ledger::Outcome::Success {
                "incomplete"
            } else if record.origin.check(&pin, author).is_err() {
                "displaced"
            } else {
                "revoked"
            }
        } else if installed.is_some() || record.origin.check(&pin, author).is_err() {
            "displaced"
        } else if tx.is_some() || time >= record.deadline {
            "incomplete"
        } else {
            "waiting"
        };
        let failure = receipt.as_ref().map(|item| {
            format!(
                "The change failed. Fee paid in base units was {}.",
                item.receipt.fee_burned
            )
        });
        if matches!(state, "queued" | "waiting") {
            pending_exposure = pending_exposure.saturating_add(record.limit);
        }
        rows.push(
            Row {
                label: Some(&record.label),
                local: *local,
                fp,
                actions: record.actions,
                recipients: record.recipients.as_deref(),
                limit: record.limit,
                remaining: record.limit,
                local_remaining: None,
                expiry: record.expiry,
                end: record.end_ms,
                state,
                tx,
                blocker: (state == "incomplete").then_some(
                    failure
                        .as_deref()
                        .unwrap_or("No matching live key. Check the transaction outcome."),
                ),
                id: Some(id),
                comparison: Some(record.comparison()?),
            }
            .value(),
        );
    }
    let mut binding = blake3::Hasher::new();
    for row in &rows {
        for field in ["fingerprint", "state", "id", "tx"] {
            binding.update(
                row.get(field)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .as_bytes(),
            );
        }
    }
    let page = node.1.page_slice(
        owner,
        &OperationCodec::new(MACHINES)?,
        &input,
        (read_intent.branch, at),
        (&rows, binding.finalize()),
        |row| Ok(row.clone()),
    )?;
    Ok(object([
        ("at", branch::at_value(at)),
        ("author", hash(author)),
        ("spendable", number(spendable)),
        ("pledge", number(prices.pledge)),
        ("registration_fee", number(prices.fee)),
        ("suggested_limit", number(suggested)),
        (
            "suggested_end_ms",
            number(minimum.max(time.checked_add(WEEK).ok_or(Code::LimitExceeded)?)),
        ),
        ("minimum_end_ms", number(minimum)),
        ("prerequisites", prerequisites(node, owner, net, author)?),
        ("combined_limit", number(combined)),
        ("pending_exposure", number(pending_exposure)),
        ("items", Value::Array(page.items)),
        (
            "next_cursor",
            page.next_cursor.map_or(Value::Null, Value::String),
        ),
    ]))
}
