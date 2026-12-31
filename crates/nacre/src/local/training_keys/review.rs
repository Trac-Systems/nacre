//! Human-only request approval. The page supplies no transaction fields.
use super::*;
use crate::{
    failure::{self, Failure},
    local::{
        cli::{self, RunningNode, wallet_failure},
        daemon::startup_failure,
        fees,
        human_tx::{self, Submission},
        launcher::RootKind,
        spend::RequestedBudget,
    },
    wallet::{self, Account, ConsoleTerminal, LockedWallet, PrivateTerminal, SessionPrimary},
};
use nacre_codec::{HashContext, h};
use nacre_crypto::Secret;
use nacre_ledger::{AuthRule, AuthorityAction, Proof, Signer, TransactionQuote, UnsignedTx};
use std::{path::Path, process::ExitCode};
type Cli<T> = std::result::Result<T, Failure>;

pub(in crate::local) fn money(value: u128) -> String {
    format!("{}.{:08} NACRE", value / 100_000_000, value % 100_000_000)
}
pub(in crate::local) fn address(net: Net, id: Hash) -> Result<String> {
    wallet::public_address(Account { net, id }).map_err(|_| Code::WrongBranch)
}
fn comparison(digest: Hash) -> String {
    let hex = hex(digest);
    (0..5)
        .map(|i| &hex[i * 4..(i + 1) * 4])
        .collect::<Vec<_>>()
        .join("-")
}
fn terms(record: &Record, prices: &Prices) -> Result<String> {
    let recipients = match &record.recipients {
        None => "anyone".to_owned(),
        Some(ids) if ids.is_empty() => "none".to_owned(),
        Some(ids) => ids
            .iter()
            .map(|id| address(record.origin.net()?, *id))
            .collect::<Result<Vec<_>>>()?
            .join(", "),
    };
    let powers = match record.actions {
        SEND => "Send payments from this page only. No training.".to_owned(),
        TRAINING => {
            "Register training edits and publish openings. No payments or pledges.".to_owned()
        }
        PLEDGED => format!(
            "Pledge {}, register training edits and publish openings. No payments. A fault can cost the pledge. Estimated registration fee {}.",
            money(prices.pledge),
            money(prices.fee)
        ),
        _ => return Err(Code::PermissionDenied),
    };
    let end = if record.end_ms < 253_402_300_800_000 {
        httpdate::fmt_http_date(
            std::time::UNIX_EPOCH + std::time::Duration::from_millis(record.end_ms),
        )
    } else {
        format!("{} milliseconds since the Unix epoch", record.end_ms)
    };
    Ok(format!(
        "{} on service {}\nKey {}\n{} Recipients {}.\nLimit {} per 144 blocks including fees and session pledges. Refunds do not reset it.\nRequested end {} (UTC, approximate). First invalid block {}.\nComparison code {}. The full request digest {} will be public in the transaction memo.\n",
        record.label.escape_default(),
        record.service.escape_default(),
        hex(record.fingerprint()),
        powers,
        recipients,
        money(record.limit),
        end,
        record.expiry,
        comparison(record.comparison()?),
        hex(record.comparison()?)
    ))
}

struct Prepared {
    member: Member,
    seed: Option<Secret<Vec<u8>>>,
}
fn prepare(data: &Root, draft: &Draft, prices: &Prices) -> Result<Vec<Prepared>> {
    let mut result = vec![];
    let mut services = BTreeSet::new();
    for change in &draft.changes {
        let mut change = change.clone();
        let mut plan = None;
        let mut seed = None;
        if let Change::Add {
            record,
            local: true,
        } = &mut change
        {
            if !services.insert((record.service.clone(), record.actions)) {
                return Err(Code::InvalidArgument);
            }
            let mut raw = vec![0; 64];
            getrandom::fill(&mut raw).map_err(|_| Code::Unavailable)?;
            let secret = Secret::from_owned(raw);
            record.public = super::super::session_key::public(secret.expose())?;
            let local = install::Plan::new(data, record, prices)?;
            record.plan = digest(&encode(&local)?);
            plan = Some(local);
            seed = Some(secret);
        }
        result.push(Prepared {
            member: Member {
                change,
                plan,
                tx: None,
                revoke_tx: None,
            },
            seed,
        });
    }
    Ok(result)
}

struct Step {
    submission: Submission,
    core: Vec<u8>,
    quote: TransactionQuote,
    budget: RequestedBudget,
    member: usize,
    description: String,
    revoke: bool,
}
impl Step {
    fn id(&self) -> Hash {
        h(HashContext::Tx, &self.core)
    }
}

struct Preview {
    at: At,
    author: Hash,
    net: Net,
    policy: AuthorityPolicy,
    rate: u128,
    height: u64,
    ledger: Ledger,
    steps: Vec<Step>,
    key: PublicKey,
    lane: u16,
}
impl Preview {
    fn new(pin: &ReadPin<'_>, author: Hash, key: PublicKey) -> Result<Self> {
        let at = pin.at();
        let net = Net::new(at.network, at.fork).map_err(|_| Code::WrongBranch)?;
        let policy =
            AuthorityPolicy::from_table(pin.transaction_parameters().map_err(|e| read_code(&e))?)
                .map_err(fees::quote_error)?;
        let (ledger, height) = pin.transaction_opening().map_err(|e| read_code(&e))?;
        let body = ledger
            .account(author)
            .map_err(fees::quote_error)?
            .ok_or(Code::NotFound)?;
        let parent = pin
            .ledger()
            .ledger()
            .account(author)
            .map_err(fees::quote_error)?
            .ok_or(Code::NotFound)?;
        if body.auth_epoch != parent.auth_epoch
            || body.auth != parent.auth
            || body.pending_recovery.is_some()
        {
            return Err(Code::StaleReference);
        }
        match &body.auth {
            Some(rule) if human_tx::rule_key(rule, &Signer::Master)? != key => {
                return Err(Code::PermissionDenied);
            }
            None if account(&key) != author => return Err(Code::PermissionDenied),
            _ => {}
        }
        let lane = body
            .lanes
            .iter()
            .position(|v| *v != u64::MAX)
            .ok_or(Code::LimitExceeded)? as u16;
        Ok(Self {
            at,
            author,
            net,
            policy,
            rate: pin.ledger().state().base_rate,
            height,
            ledger,
            steps: vec![],
            key,
            lane,
        })
    }
    fn push(
        &mut self,
        member: usize,
        action: AuthorityAction,
        memo: Option<Hash>,
        description: String,
        refund: u128,
    ) -> Result<()> {
        let body = self
            .ledger
            .account(self.author)
            .map_err(fees::quote_error)?
            .ok_or(Code::NotFound)?;
        let initial = body
            .auth
            .is_none()
            .then(|| AuthRule::Single(Box::new(self.key.clone())));
        let mut submission = Submission::sole(
            self.at,
            self.author,
            self.lane,
            body.lanes[usize::from(self.lane)],
            self.rate,
            nacre_ledger::TX_UNITS,
            self.height,
            action.encode_to_vec(),
        )
        .with_memo(memo);
        let build = |s: &Submission| s.core(self.net, Signer::Master, initial.clone(), self.policy);
        let sizing = build(&submission)?;
        submission.unit_limit = UnsignedTx::read(&sizing, self.policy)
            .map_err(fees::quote_error)?
            .session_change_units(&self.ledger, self.height, self.rate, self.policy)
            .map_err(fees::quote_error)?;
        let core = build(&submission)?;
        let tx = UnsignedTx::read(&core, self.policy).map_err(fees::quote_error)?;
        if tx.authority_action() != Some(&action)
            || tx.memo() != memo.as_ref().map_or(&[][..], Hash::as_slice)
        {
            return Err(Code::Unverified);
        }
        let (quote, after) = tx
            .preview_session_change(&self.ledger, self.net, self.height, self.rate, self.policy)
            .map_err(fees::quote_error)?;
        if quote.units != submission.unit_limit {
            return Err(Code::Unverified);
        }
        let budget = RequestedBudget::direct(self.author, self.height, &quote)?;
        let description = format!(
            "{description}Maximum fee {}, refundable deposits {}, returns {}.\n",
            money(quote.reserve),
            money(quote.deposits),
            money(refund)
        );
        self.steps.push(Step {
            submission,
            core,
            quote,
            budget,
            member,
            description,
            revoke: matches!(action, AuthorityAction::RevokeSessionKey { .. }),
        });
        self.ledger = after;
        Ok(())
    }
    fn revoke(&mut self, index: usize, fp: Hash) -> Result<()> {
        let (key_id, entry) = resolve(&self.ledger, self.author, fp)?;
        let grant = &entry.grant;
        let powers = match grant.actions {
            SEND => "payments",
            PLEDGED => "training including pledges",
            TRAINING => "training",
            _ => "other session permissions",
        };
        let recipients = match grant.recipients.as_ref().map(SortedSet::as_slice) {
            None => "anyone".to_owned(),
            Some([]) => "none".to_owned(),
            Some(ids) => ids
                .iter()
                .map(|id| address(self.net, *id))
                .collect::<Result<Vec<_>>>()?
                .join(", "),
        };
        let limit = grant
            .max_per_day
            .as_slice()
            .iter()
            .find(|row| row.asset == [0; 32])
            .map_or(0, |row| row.limit);
        self.push(
            index,
            AuthorityAction::RevokeSessionKey {
                account: self.author,
                key_id,
            },
            None,
            format!(
                "Revoke key {} for {}. Recipients {}. Native limit {} per 144 blocks. First invalid block {}. Unfinished training may lose its landing.\n",
                hex(fp),powers,recipients,money(limit),grant.expiry_height
            ),
            entry.deposit,
        )
    }
    fn changes(&mut self, pin: &ReadPin<'_>, prepared: &[Prepared], prices: &Prices) -> Result<()> {
        for (index, item) in prepared.iter().enumerate() {
            match &item.member.change {
                Change::Revoke(fp) => self.revoke(index, *fp)?,
                Change::Add { record, local } => {
                    record.check(pin, self.author, prices, now()?)?;
                    if let Some(fp) = record.replace {
                        if record.actions != SEND && pin.training_turn_occupied(&self.author) {
                            return Err(Code::Busy);
                        }
                        self.revoke(index, fp)?;
                    }
                    let entries = account_keys(&self.ledger, self.author)?;
                    if entries.len() >= 16
                        || entries
                            .iter()
                            .any(|(_, e)| e.grant.key.to_nbe() == record.public)
                    {
                        return Err(Code::Busy);
                    }
                    let lane = (1..16)
                        .chain([0])
                        .find(|lane| entries.iter().all(|(_, e)| e.grant.lane != *lane))
                        .ok_or(Code::LimitExceeded)?;
                    let mut description = terms(record, prices)?;
                    if let Some(plan) = &item.member.plan {
                        if plan.session.expiry
                            <= if record.actions == SEND {
                                self.height
                            } else {
                                prices.through
                            }
                        {
                            return Err(Code::Expired);
                        }
                        description.push_str(&format!("{}\n", plan.describe()));
                    }
                    if !local {
                        description.push_str("Remote machine. Compare this code directly with its terminal. Stop on any difference.\n");
                    }
                    self.push(
                        index,
                        AuthorityAction::AddSessionKey(Box::new(record.grant(lane)?)),
                        Some(record.comparison()?),
                        description,
                        0,
                    )?;
                }
            }
        }
        let units = self
            .steps
            .iter()
            .map(|step| u128::from(step.quote.units))
            .sum::<u128>();
        if units
            > pin
                .parameters()
                .value(7, "FeeLimit")
                .ok_or(Code::Unverified)?
            || self.steps.len() as u128
                > pin
                    .parameters()
                    .value(6, "BlockTx")
                    .ok_or(Code::Unverified)?
        {
            return Err(Code::LimitExceeded);
        }
        Ok(())
    }
    // Recheck the finished, signed bytes in order against a fresh copy.
    fn verify(
        &self,
        step: &Step,
        ledger: &Ledger,
        witness: nacre_crypto::Witness,
    ) -> Result<(Vec<u8>, Ledger)> {
        let proof = Proof::new(vec![witness]).map_err(fees::quote_error)?;
        let raw = step
            .submission
            .signed(&step.core, &proof.encode_to_vec(), self.policy)?;
        let tx = human_tx::signed_tx(&raw, self.policy)?;
        let quote = tx
            .quote(ledger, self.net, self.height, self.rate, self.policy)
            .map_err(fees::quote_error)?;
        if tx.core != step.core || quote != step.quote {
            return Err(Code::Unverified);
        }
        step.budget.check_direct(
            self.author,
            self.height,
            quote.reserve,
            quote
                .deposits
                .checked_add(quote.burn)
                .ok_or(Code::LimitExceeded)?,
        )?;
        let after = UnsignedTx::read(tx.core, self.policy)
            .map_err(fees::quote_error)?
            .preview_session_change(ledger, self.net, self.height, self.rate, self.policy)
            .map_err(fees::quote_error)?
            .1;
        Ok((raw, after))
    }

    fn describe(&self) -> Result<String> {
        let mut summary = heading(self.at, self.author)?;
        if self.steps.iter().any(|step| step.revoke) && self.steps.iter().any(|step| !step.revoke) {
            summary.push_str("Partial approval can interrupt service or leave both keys active with combined limits.\n");
        }
        let mut total = 0u128;
        for (i, step) in self.steps.iter().enumerate() {
            summary.push_str(&format!("{}. {}", i + 1, step.description));
            total = total
                .checked_add(step.quote.reserve)
                .and_then(|v| v.checked_add(step.quote.deposits))
                .and_then(|v| v.checked_add(step.quote.burn))
                .ok_or(Code::LimitExceeded)?;
        }
        summary.push_str(&format!("Maximum total {} before returns. Valid only in block {}. Each change is signed separately and may succeed alone. A failed change can still cost its fee.\nSign and queue this exact list?",money(total),self.height));
        Ok(summary)
    }
}
fn account(key: &PublicKey) -> Hash {
    h(
        HashContext::Account,
        &AuthRule::Single(Box::new(key.clone())).encode_to_vec(),
    )
}
fn heading(at: At, author: Hash) -> Result<String> {
    Ok(format!(
        "Account {}\nNetwork {}, fork {}, parent {} at block {}.\n",
        address(
            Net::new(at.network, at.fork).map_err(|_| Code::WrongBranch)?,
            author
        )?,
        at.network,
        at.fork,
        hex(at.block_id),
        at.height
    ))
}

struct Interaction<'a> {
    launcher: &'a Launcher,
    data: &'a Root,
    dir: &'a Root,
    draft: &'a Draft,
    cli: Subject,
    original: Hash,
}
impl Interaction<'_> {
    fn check(&self) -> Cli<()> {
        let config = self.launcher.config();
        self.draft.check(self.data, self.dir)?;
        self.data
            .check_writer_path(self.launcher.data_path())
            .map_err(Failure::input_io)?;
        if read(self.dir, &name(self.draft.id, "draft"))?
            .as_deref()
            .map(digest)
            != Some(self.original)
        {
            return Err(Code::StaleReference.into());
        }
        let page = Launcher::subject(config, Client::Dashboard)?;
        let net = self.draft.origin.net()?;
        if self.cli != Launcher::subject(config, Client::Cli)?
            || page.principal != self.draft.owner
            || page.net != net
            || self.cli.net != net
        {
            return Err(Code::PermissionDenied.into());
        }
        grants::access::preflight(config, &self.cli, grants::access::WALLET)?;
        let required: &[&str] = if self.draft.join {
            &[REQUEST, MACHINES, CANCEL, JOIN]
        } else {
            &[REQUEST, MACHINES, CANCEL]
        };
        grants::access::preflight(config, &page, required)?;
        for change in &self.draft.changes {
            if let Change::Add {
                record,
                local: true,
            } = change
            {
                if record.actions == SEND {
                    if record.service != page.principal {
                        return Err(Code::PermissionDenied.into());
                    }
                    grants::access::preflight(
                        config,
                        &page,
                        &["wallet/send", "wallet/session-status", "wallet/balance"],
                    )?;
                } else {
                    grants::access::preflight(
                        config,
                        &Subject {
                            principal: record.service.clone(),
                            client: Client::Cli,
                            net,
                        },
                        super::super::training_host::teacher::OPERATIONS,
                    )?;
                }
            }
        }
        Ok(())
    }
    fn live(
        &self,
        terminal: &mut ConsoleTerminal,
        at: At,
        same: &dyn Fn() -> Cli<()>,
        prepared: &[Prepared],
    ) -> Cli<bool> {
        terminal.discard_early_input().map_err(wallet_failure)?;
        self.check()?;
        for item in prepared {
            if let Some(plan) = &item.member.plan {
                plan.check(self.data)?;
                if item.seed.is_none()
                    && let Change::Add {
                        record,
                        local: true,
                    } = &item.member.change
                {
                    verify_seed(self.dir, record)?;
                }
            }
        }
        same()?;
        let head = cli::endpoint(self.launcher)
            .head()?
            .ok_or(Code::Unavailable)?;
        terminal.discard_early_input().map_err(wallet_failure)?;
        self.draft.check(self.data, self.dir)?;
        Ok(head == at)
    }
    fn stage(&self, prepared: &mut [Prepared]) -> Result<()> {
        for item in prepared {
            if let (
                Change::Add {
                    record,
                    local: true,
                },
                Some(seed),
            ) = (&item.member.change, item.seed.take())
            {
                private::publish_new_durable(self.dir, &name(record.nonce, "seed"), seed.expose())
                    .map_err(storage)?;
                verify_seed(self.dir, record)?;
            }
        }
        Ok(())
    }
    fn store(&self, prepared: &[Prepared]) -> Result<()> {
        let members = prepared.iter().map(|p| p.member.clone()).collect();
        let approval = Approval {
            id: self.draft.id,
            owner: self.draft.owner.clone(),
            root: self.draft.root.clone(),
            origin: self.draft.origin.clone(),
            members,
        };
        save(self.dir, &name(approval.id, "approved"), &approval)
    }
    fn join(
        &self,
        pin: &ReadPin<'_>,
        same: &dyn Fn() -> Cli<()>,
        terminal: &mut ConsoleTerminal,
    ) -> Cli<bool> {
        let prices = Prices::new(pin)?;
        let mut prepared = prepare(self.data, self.draft, &prices)?;
        let [
            Prepared {
                member:
                    Member {
                        change:
                            Change::Add {
                                record,
                                local: true,
                            },
                        plan: Some(plan),
                        ..
                    },
                ..
            },
        ] = prepared.as_slice()
        else {
            return Err(Code::InvalidArgument.into());
        };
        record.check(pin, self.draft.origin.author, &prices, now()?)?;
        let code = comparison(record.comparison()?);
        let summary = format!(
            "{}{}{}\nCreate this machine's private key and install only after a matching wallet approval?",
            heading(pin.at(), record.origin.author)?,
            terms(record, &prices)?,
            plan.describe()
        );
        terminal.reserve_confirmation();
        terminal.approve(&summary).map_err(wallet_failure)?;
        let _lock = lock(self.dir)?;
        if !self.live(terminal, pin.at(), same, &prepared)? {
            return Ok(false);
        }
        self.stage(&mut prepared)?;
        self.store(&prepared)?;
        terminal.warn(&format!("Comparison code {code}. Compare with the wallet terminal before approval. Save the join file on the original page.")).map_err(wallet_failure)?;
        Ok(true)
    }
    fn approve(
        &self,
        primary: SessionPrimary<'_>,
        terminal: &mut ConsoleTerminal,
        first: &ReadPin<'_>,
        same_archive: &dyn Fn() -> Cli<()>,
    ) -> Cli<()> {
        let author = self.draft.origin.author;
        let key = primary.public_key().map_err(wallet_failure)?;
        let mut staged = false;
        let mut prepared: Option<Vec<Prepared>> = None;
        let mut attempt = |pin: &ReadPin<'_>, same: &dyn Fn() -> Cli<()>| -> Cli<bool> {
            self.check()?;
            if prepared.is_some() {
                terminal
                    .warn("The checked head moved. Review the refreshed list before signing.")
                    .map_err(wallet_failure)?;
            }
            let at = pin.at();
            self.draft.origin.check(pin, author)?;
            let prices = Prices::new(pin)?;
            let mut items = match prepared.take() {
                Some(mut items) => {
                    for item in &mut items {
                        item.member.tx = None;
                        item.member.revoke_tx = None;
                    }
                    items
                }
                None => prepare(self.data, self.draft, &prices)?,
            };
            let mut preview = Preview::new(pin, author, key.clone())?;
            preview.changes(pin, &items, &prices)?;
            human_tx::with_session_queue(self.data, pin, author, preview.steps.len(), |_| Ok(()))?;
            if !self.live(terminal, at, same, &items)? {
                prepared = Some(items);
                return Ok(false);
            }
            terminal
                .approve(&preview.describe()?)
                .map_err(wallet_failure)?;
            let _guard = lock(self.dir)?;
            let signed =
                human_tx::with_session_queue(self.data, pin, author, preview.steps.len(), |_| {
                    if !self.live(terminal, at, same, &items)? {
                        return Ok(None);
                    }
                    if !staged {
                        self.stage(&mut items)?;
                        staged = true;
                    }
                    for item in &items {
                        if let Change::Add {
                            record,
                            local: false,
                        } = &item.member.change
                            && read(self.dir, &name(record.fingerprint(), "imported"))?.is_some()
                        {
                            return Err(Code::Busy.into());
                        }
                    }
                    let ids = preview.steps.iter().map(Step::id).collect::<Vec<_>>();
                    save(self.dir, &name(random()?, "review"), &(self.draft.id, &ids))?;
                    let (mut ledger, _) = pin.transaction_opening().map_err(|e| read_code(&e))?;
                    let mut signed = vec![];
                    for step in &preview.steps {
                        if !self.live(terminal, at, same, &items)? {
                            return Ok(None);
                        }
                        let witness = primary
                            .sign_change(&step.core, preview.policy)
                            .map_err(wallet_failure)?;
                        let (raw, after) = preview.verify(step, &ledger, witness)?;
                        ledger = after;
                        let member = &mut items[step.member].member;
                        if step.revoke {
                            member.revoke_tx = Some(step.id());
                        }
                        member.tx = Some(step.id());
                        signed.push((step.id(), raw));
                    }
                    Ok(Some(signed))
                })?;
            let Some(signed) = signed else {
                prepared = Some(items);
                return Ok(false);
            };
            human_tx::with_session_queue(self.data, pin, author, signed.len(), |publish| {
                if !self.live(terminal, at, same, &items)? {
                    prepared = Some(items);
                    return Ok(false);
                }
                for item in &items {
                    if let Change::Add {
                        record,
                        local: false,
                    } = &item.member.change
                    {
                        save(
                            self.dir,
                            &name(record.fingerprint(), "imported"),
                            &self.draft.id,
                        )?;
                    }
                }
                self.store(&items)?;
                for (index, (id, raw)) in signed.into_iter().enumerate() {
                    if !self.live(terminal, at, same, &items)? {
                        // No queue write has even been attempted. The
                        // install lock still excludes all reconcilers.
                        if index == 0 {
                            private::remove(self.dir, &name(self.draft.id, "approved"))
                                .map_err(storage)?;
                            for item in &items {
                                if let Change::Add {
                                    record,
                                    local: false,
                                } = &item.member.change
                                {
                                    private::remove(
                                        self.dir,
                                        &name(record.fingerprint(), "imported"),
                                    )
                                    .map_err(storage)?;
                                }
                            }
                            prepared = Some(items);
                            return Ok(false);
                        }
                        return Err(Code::StaleReference.into());
                    }
                    publish(id, &raw)?;
                }
                Ok(true)
            })
        };
        if attempt(first, same_archive)? {
            return Ok(());
        }
        loop {
            if cli::with_wallet_archive(self.launcher, |node, same| {
                if node.conflict().is_some() {
                    return Err(Code::Unverified.into());
                }
                let pin = node.read(Select::Head).map_err(startup_failure)?;
                attempt(&pin, same)
            })? {
                return Ok(());
            }
        }
    }
}

pub(in crate::local) fn run(
    data: Option<&Path>,
    input: &Value,
    join: bool,
    json: bool,
) -> Cli<ExitCode> {
    let mut terminal = cli::human_terminal()?;
    let id = branch::hash(input, "id")?;
    if grants::text(input, "id")? != hex(id) {
        return Err(Code::InvalidArgument.into());
    }
    let launcher = launcher::approved(data)?;
    let data = launcher.root(RootKind::Data)?;
    let dir = pending(data, false)?;
    let raw = read(&dir, &name(id, "draft"))?.ok_or(Code::NotFound)?;
    let draft: Draft = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
    if draft.id != id || draft.join != join {
        return Err(Code::InvalidArgument.into());
    }
    terminal.shorten_interaction(std::time::Duration::from_millis(
        draft.deadline.saturating_sub(now()?).min(WINDOW),
    ));
    let cli = grants::access::wallet_subject(&launcher)?;
    let interaction = Interaction {
        launcher: &launcher,
        data,
        dir: &dir,
        draft: &draft,
        cli,
        original: digest(&raw),
    };
    interaction.check()?;
    save(&dir, &name(id, "claimed"), &interaction.original)?;
    if join {
        terminal
            .warn("Preparing the checked training request. No wallet password is needed.")
            .map_err(wallet_failure)?;
    } else {
        grants::access::prepare(&launcher, &mut terminal)?;
    }
    let author = draft.origin.author;
    loop {
        if cli::with_wallet_archive(&launcher, |node, same| {
            if node.conflict().is_some() {
                return Err(Code::Unverified.into());
            }
            let pin = node.read(Select::Head).map_err(startup_failure)?;
            draft.origin.check(&pin, author)?;
            if join {
                return interaction.join(&pin, same, &mut terminal);
            }
            let (opening, _) = pin.transaction_opening().map_err(|e| read_code(&e))?;
            let body = opening
                .account(author)
                .map_err(fees::quote_error)?
                .ok_or(Code::NotFound)?;
            let id = match &body.auth {
                None => author,
                Some(rule) => account(&human_tx::rule_key(rule, &Signer::Master)?),
            };
            let count = draft.changes.len()
                + draft
                    .changes
                    .iter()
                    .filter(|c| matches!(c,Change::Add{record,..} if record.replace.is_some()))
                    .count();
            human_tx::with_session_queue(data, &pin, author, count, |_| Ok(()))?;
            same()?;
            let known = Account {
                net: draft.origin.net()?,
                id,
            };
            interaction.check()?;
            let custody = cli::wallet_custody(data, false)?;
            let wallet =
                LockedWallet::open_at(&custody, cli::WALLET_FILE).map_err(wallet_failure)?;
            let mut available = cli::wallet_allowance(&mut terminal)?;
            wallet
                .with_session_primary(
                    known,
                    cli::signing_net(data)?,
                    &mut available,
                    &mut terminal,
                    author,
                    |primary, terminal| interaction.approve(primary, terminal, &pin, same),
                )
                .map_err(wallet_failure)??;
            Ok(true)
        })? {
            break;
        }
        interaction.check()?;
        terminal
            .warn("The checked head moved. Review the refreshed join request.")
            .map_err(wallet_failure)?;
    }
    Ok(if json {
        failure::success_json(r#"{"accepted":true}"#)
    } else if join {
        failure::success("Join file ready on this dashboard.\n", false)
    } else {
        failure::success("Queued. Check each outcome on the dashboard.\n", false)
    })
}

#[cfg(all(test, unix))]
mod tests;
