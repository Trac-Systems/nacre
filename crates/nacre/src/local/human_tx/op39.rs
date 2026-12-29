//! Account rules, session grants and recovery (tags 2–8).
//!
//! Each authority action stands alone in its transaction. The private
//! terminal shows the checked effect and the ledger quote before any
//! signature. Recovery signs only tag 5. The two reads expose the
//! installed session records and any pending recovery on the foreground
//! node.

use std::fmt::Write as _;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash, HashContext, h};
use nacre_ledger::{
    AuthRule, AuthorityAction, LedgerKey, SessionGrant, Signer, TransactionQuote, UnsignedTx,
};
use nacre_order::node::{ReadPin, Select};

use super::hex;
use crate::local::{
    codec::{OperationCodec, Value},
    daemon::Node,
    manifest::schema::Code,
    objects::Reference,
    page::Page,
    registry::Start,
    wallet_reads::hash,
};

const SESSION_KEYS: &str = "wallet/session-keys";

/// The sole authority action can select Recovery. Other reviews use Master.
pub(super) fn role(tx: &UnsignedTx<'_>) -> Result<Signer, Code> {
    let role = tx
        .authority_action()
        .map_or(Signer::Master, AuthorityAction::role);
    if tx.sender().signer != role {
        return Err(Code::Unsupported);
    }
    Ok(role)
}

/// Queued human submissions: transfers, transfer batches and one sole
/// authority action.
pub(super) fn queued(tags: &[u8]) -> bool {
    tags.iter().all(|&tag| tag <= 1) || matches!(tags, [2..=8])
}

/// The checked effect of a sole authority action at the next height. The
/// quote has already run the same transition and rejected any failure.
pub(super) fn details(
    context: &super::Context<'_>,
    action: &AuthorityAction,
    quote: &TransactionQuote,
) -> Result<String, Code> {
    let ledger = context.ledger;
    let height = context.height;
    let account = |id: Hash| {
        ledger
            .account(id)
            .map_err(|_| Code::Unverified)?
            .ok_or(Code::NotFound)
    };
    let sender = context.sender;
    let mut text = String::new();
    match action {
        AuthorityAction::SetAuth(new) => {
            let _ = writeln!(
                text,
                "Action 2 set authority to {}\nStarts a new authority epoch: every current session key stops working and any pending recovery is cancelled",
                rule(new)
            );
        }
        AuthorityAction::AddSessionKey(grant) => {
            let body = account(sender)?;
            let _ = write!(
                text,
                "Action 3 add session key {} at authority epoch {}\n{}",
                body.session_key_next_id,
                body.auth_epoch,
                session(grant)
            );
        }
        AuthorityAction::RevokeSessionKey {
            account: owner,
            key_id,
        } => {
            let entry = ledger
                .session(*owner, *key_id)
                .map_err(|_| Code::Unverified)?
                .ok_or(Code::NotFound)?;
            let current = account(*owner)?.auth_epoch == entry.epoch;
            let _ = writeln!(
                text,
                "Action 4 revoke session key {key_id} of {} ({} epoch {})\nReturn deposit {} to {}",
                hex(*owner),
                if current { "current" } else { "old" },
                entry.epoch,
                entry.deposit,
                hex(entry.depositor)
            );
        }
        AuthorityAction::StartRecovery(new) => {
            let Some(AuthRule::Recovery { delay, .. }) = account(sender)?.auth else {
                return Err(Code::InvalidArgument);
            };
            let _ = writeln!(
                text,
                "Action 5 start recovery to {}\nThe current primary can cancel until height {}; a paying Master can finish from that height",
                rule(new),
                height + u64::from(delay)
            );
        }
        AuthorityAction::CancelRecovery => {
            let body = account(sender)?;
            let pending = body.pending_recovery.ok_or(Code::NotFound)?;
            let _ = writeln!(
                text,
                "Action 6 cancel the pending recovery to {} due at height {}\nReturn pending deposit {}",
                rule(&pending.new_auth),
                pending.finish,
                body.pending_deposit
            );
        }
        AuthorityAction::FinishRecovery { account: target } => {
            let body = account(*target)?;
            let pending = body.pending_recovery.ok_or(Code::NotFound)?;
            let _ = writeln!(
                text,
                "Action 7 finish the recovery of {} due at height {}\nInstall {}; authority epoch {} and its sessions stop working",
                hex(*target),
                pending.finish,
                rule(&pending.new_auth),
                body.auth_epoch
            );
        }
        AuthorityAction::CloseAccount { to } => {
            // Inclusion withholds the reserve first; its unused part follows.
            let mut balance = ledger.spendable(sender).map_err(|_| Code::Unverified)?;
            if quote.payer == sender {
                balance = balance.saturating_sub(quote.reserve);
            }
            let _ = writeln!(
                text,
                "Action 8 close the account\nSweep spendable balance {balance} and any unused fee reserve to {}",
                hex(*to)
            );
        }
    }
    Ok(text)
}

fn rule(rule: &AuthRule) -> String {
    match rule {
        AuthRule::Single(key) => format!("single key {}", fingerprint(&key.to_nbe())),
        AuthRule::Threshold { threshold, keys } => {
            let mut text = format!("threshold {threshold} of");
            for entry in keys.as_slice() {
                let _ = write!(
                    text,
                    " key {} weight {}",
                    fingerprint(&entry.key.to_nbe()),
                    entry.weight
                );
            }
            text
        }
        AuthRule::Recovery {
            primary,
            recovery,
            delay,
        } => format!(
            "primary {}, recovery child {}, recovery delay {delay} blocks",
            self::rule(primary),
            self::rule(recovery)
        ),
    }
}

fn session(grant: &SessionGrant) -> String {
    let mut text = format!(
        "Session key {}, lane {}, valid before height {}\n",
        fingerprint(&grant.key.to_nbe()),
        grant.lane,
        grant.expiry_height
    );
    if let Some(co_key) = &grant.co_key {
        let _ = writeln!(text, "Co-key {}", fingerprint(&co_key.to_nbe()));
    }
    let tags: Vec<String> = (0..64u8)
        .filter(|&tag| grant.permits(tag))
        .map(|tag| tag.to_string())
        .collect();
    let _ = writeln!(text, "Permitted action tags {}", tags.join(", "));
    let training: Vec<&str> = [
        (nacre_ledger::TRAINING_PLEDGE, "pledge the author deposit"),
        (48, "sign commitments"),
        (49, "sign openings"),
    ]
    .into_iter()
    .filter(|&(bit, _)| grant.permits(bit))
    .map(|(_, what)| what)
    .collect();
    if !training.is_empty() {
        let _ = writeln!(
            text,
            "Training authority for this account, used without further approval: {}",
            training.join(", ")
        );
    }
    if grant.permits(nacre_ledger::TRAINING_PLEDGE) {
        text.push_str(
            "Each pledge locks the full author pledge of this account and counts against the daily NACRE limit below. A proven fault can take it\n",
        );
    }
    match &grant.recipients {
        None => text.push_str("Any recipient\n"),
        Some(list) if list.as_slice().is_empty() => {
            text.push_str("No third-party recipients\n");
        }
        Some(list) => {
            for recipient in list.as_slice() {
                let _ = writeln!(text, "Permitted recipient {}", hex(*recipient));
            }
        }
    }
    for limit in grant.max_per_day.as_slice() {
        let _ = writeln!(
            text,
            "Asset {} gross spend at most {} per 144 blocks",
            hex(limit.asset),
            limit.limit
        );
    }
    text.push_str("Every other asset allows zero\n");
    text
}

fn fingerprint(bytes: &[u8]) -> String {
    hex(*blake3::hash(bytes).as_bytes())
}

fn pinned<'a>(node: &'a Node, intent: &crate::local::head::Intent) -> Result<ReadPin<'a>, Code> {
    let intent = intent.read()?;
    node.0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))
}

/// `wallet/recovery`: the pending rule and completion height, or null.
pub(in crate::local) fn recovery(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let pin = pinned(node, intent)?;
    let body = pin
        .ledger()
        .ledger()
        .account(hash(&input, "account")?)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::NotFound)?;
    Ok(body.pending_recovery.map_or(Value::Null, |pending| {
        Value::String(URL_SAFE_NO_PAD.encode(pending.encode_to_vec()))
    }))
}

/// `wallet/session-keys`: the full space 3 records of the account in key ID
/// order, each retained as a principal-scoped SessionRecord.
pub(in crate::local) fn session_keys(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let read = intent.read()?;
    let owner = hash(&input, "account")?;
    let codec = OperationCodec::new(SESSION_KEYS)?;
    let objects = node.7.publisher_mut();
    node.1
        .page_admitted(
            &read.principal,
            &codec,
            &input,
            &node.0,
            (read.branch, read.at),
            |pin, offset, count| {
                let ledger = pin.ledger().ledger();
                let body = ledger
                    .account(owner)
                    .map_err(|_| Code::Unverified)?
                    .ok_or(Code::NotFound)?;
                let mut skip = offset;
                let mut items = Vec::new();
                for key_id in 0..body.session_key_next_id {
                    if items.len() == count {
                        break;
                    }
                    let key = LedgerKey::Session {
                        account: owner,
                        key_id,
                    };
                    let Some(leaf) = ledger.get(&key).map_err(|_| Code::Unverified)? else {
                        continue;
                    };
                    if skip > 0 {
                        skip -= 1;
                        continue;
                    }
                    let bytes = leaf.encode_to_vec();
                    let reference = Reference::declared(
                        "SessionRecord",
                        bytes.len() as u64,
                        h(HashContext::StateValue, &bytes),
                    )?;
                    let retained = objects.retain_published(
                        &read.principal,
                        pin,
                        reference,
                        &mut bytes.as_slice(),
                    )?;
                    items.push(retained.into_value());
                }
                Ok(items)
            },
        )
        .map(Page::into_value)
}

/// Shared fixtures for cards 39–41: the funded foreground node, private
/// terminal review and the three client bindings on one data root.
#[cfg(test)]
pub(in crate::local) mod tests {
    use hyper::{HeaderMap, Method, header};
    use nacre_codec::{Decode, List, SortedSet, VarU64};
    use nacre_crypto::{HybridSecretKey, Net};
    use nacre_ledger::{
        Account, AuthorityPolicy, PendingRecovery, Proof, Receipt, TxParticipant, TxSender,
    };
    use serde_json::json;
    #[cfg(unix)]
    use tokio::net::UnixStream;

    use super::super::{Operation, Review, pending};
    use super::*;
    use crate::{
        failure::Failure,
        local::{
            admit::{Admission, Hosting},
            auth::{Auth, DataLock, Invoker, Peer},
            codec::ControlCodec,
            daemon::tests::payment::{Funded, funded},
            grants::Client,
            http,
            journal::Journal,
            launcher::{Launcher, RootKind},
            manifest::entries::CONTROLS,
            private,
            roots::Root,
        },
    };

    pub(in crate::local) const UNITS: u64 = 500_000;

    pub(in crate::local) fn key(seed: u8) -> HybridSecretKey {
        HybridSecretKey::from_seeds(&[seed; 32], &[2; 32]).unwrap()
    }

    pub(in crate::local) fn single(secret: &HybridSecretKey) -> AuthRule {
        AuthRule::Single(Box::new(secret.public_key().unwrap()))
    }

    /// A transaction participant whose nonce and first-use rule track landing.
    pub(in crate::local) struct Party {
        pub(in crate::local) secret: HybridSecretKey,
        pub(in crate::local) account: Hash,
        pub(in crate::local) lane: u16,
        pub(in crate::local) nonce: u64,
        pub(in crate::local) initial: Option<AuthRule>,
    }

    impl Party {
        pub(in crate::local) fn new(secret: HybridSecretKey) -> Self {
            let rule = single(&secret);
            Self {
                account: h(HashContext::Account, &rule.encode_to_vec()),
                secret,
                lane: 0,
                nonce: 0,
                initial: Some(rule),
            }
        }

        pub(in crate::local) fn from_funded(funded: (HybridSecretKey, TxParticipant)) -> Self {
            let (secret, party) = funded;
            Self {
                secret,
                account: party.account,
                lane: party.lane,
                nonce: party.nonce,
                initial: party.initial,
            }
        }

        pub(in crate::local) fn participant(&self) -> TxParticipant {
            TxParticipant {
                account: self.account,
                lane: self.lane,
                nonce: self.nonce,
                initial: self.initial.clone(),
            }
        }

        pub(in crate::local) fn landed(&mut self) {
            self.nonce += 1;
            self.initial = None;
        }
    }

    pub(in crate::local) fn tx(
        net: Net,
        sender: TxParticipant,
        signer: Signer,
        sponsor: Option<TxParticipant>,
        actions: &[Vec<u8>],
        valid_until: u64,
    ) -> Vec<u8> {
        tx_units(net, sender, signer, sponsor, actions, valid_until, UNITS)
    }

    /// A transaction core with an explicit unit limit, at base rate one.
    pub(in crate::local) fn tx_units(
        net: Net,
        sender: TxParticipant,
        signer: Signer,
        sponsor: Option<TxParticipant>,
        actions: &[Vec<u8>],
        valid_until: u64,
        units: u64,
    ) -> Vec<u8> {
        let policy = AuthorityPolicy::default();
        let mut tx = 1u16.encode_to_vec();
        net.network_id().encode(&mut tx);
        net.fork_id().encode(&mut tx);
        TxSender {
            participant: sender,
            signer,
        }
        .encode_with_caps(policy.caps, &mut tx)
        .unwrap();
        1u128.encode(&mut tx);
        0u128.encode(&mut tx);
        units.encode(&mut tx);
        valid_until.encode(&mut tx);
        sponsor.encode(&mut tx);
        VarU64(actions.len() as u64).encode(&mut tx);
        for action in actions {
            tx.extend_from_slice(action);
        }
        tx.push(0);
        tx
    }

    pub(in crate::local) fn transfer(to: Hash, asset: Hash, amount: u128) -> Vec<u8> {
        let mut action = vec![0];
        to.encode(&mut action);
        asset.encode(&mut action);
        amount.encode(&mut action);
        action
    }

    /// Review and sign as sender through the private terminal review,
    /// returning the reviewed text and the unsponsored SignedTx.
    pub(in crate::local) fn sign(
        pin: &ReadPin<'_>,
        core: &[u8],
        secret: &HybridSecretKey,
    ) -> Result<(String, Vec<u8>), Code> {
        let review = Review::new(pin, Operation::Sign, core, &|_| Err(Code::MissingData))?;
        let (_, expected, message) = review.signer(pin)?;
        if expected != secret.public_key().unwrap() {
            return Err(Code::PermissionDenied);
        }
        let mut shown = String::new();
        let witness = review
            .authorize(
                |text| {
                    shown = text.to_owned();
                    Ok(())
                },
                || Ok(review.check_bytes(core)?),
                || secret.sign(&message).map_err(|_| Code::Unverified.into()),
            )
            .map_err(|error: Failure| error.request_code())?;
        Ok((shown, signed(core, witness)))
    }

    pub(in crate::local) fn signed(core: &[u8], witness: nacre_crypto::Witness) -> Vec<u8> {
        let mut signed = 1u16.encode_to_vec();
        signed.extend_from_slice(core);
        Proof::new(vec![witness]).unwrap().encode(&mut signed);
        signed.push(0);
        signed
    }

    pub(in crate::local) fn head(node: &Node) -> nacre_order::node::At {
        node.0.read(Select::Head).unwrap().at()
    }

    pub(in crate::local) fn account(node: &Node, id: Hash) -> Account {
        let pin = node.0.read(Select::Head).unwrap();
        pin.ledger().ledger().account(id).unwrap().unwrap()
    }

    pub(in crate::local) fn empty_block(node: &mut Node, payout: Hash) {
        let parent = head(node).block_id;
        node.0.stage_fixture_payment(parent, payout).unwrap();
        node.0.follow([]).unwrap();
    }

    /// Stage block-pay blocks to `account` until its spendable balance
    /// reaches `target`, including the maturity delay.
    pub(in crate::local) fn fund(node: &mut Node, account: Hash, target: u128) {
        loop {
            let spendable = {
                let pin = node.0.read(Select::Head).unwrap();
                pin.ledger().ledger().spendable(account).unwrap()
            };
            if spendable >= target {
                return;
            }
            empty_block(node, account);
        }
    }

    /// Land queued bytes in the next block after the production preview.
    pub(in crate::local) fn land_queued(
        node: &mut Node,
        data: &Root,
        payout: Hash,
    ) -> Vec<Receipt> {
        let (queued, receipts, parent) = {
            let pin = node.0.read(Select::Head).unwrap();
            let queued = pending(data, &pin).unwrap().payments;
            let template = node
                .0
                .prepare_transaction_block(
                    pin.snapshot(),
                    payout,
                    pin.next_training_block_time().unwrap(),
                    [],
                    queued.iter().map(Vec::as_slice),
                )
                .unwrap();
            (queued, template.transactions.receipts, pin.at().block_id)
        };
        assert!(!queued.is_empty());
        let block = node.0.fixture_payment(parent, payout, &queued).unwrap();
        node.0.stage(block).unwrap();
        node.0.follow([]).unwrap();
        let pin = node.0.read(Select::Head).unwrap();
        assert!(
            pending(data, &pin).unwrap().payments.is_empty(),
            "included copies drop"
        );
        receipts
    }

    /// Human submission of complete bytes, then the producer's next block.
    pub(in crate::local) fn submit(
        node: &mut Node,
        data: &Root,
        signed: &[u8],
        payout: Hash,
    ) -> Receipt {
        {
            let pin = node.0.read(Select::Head).unwrap();
            let review =
                Review::new(&pin, Operation::Submit, signed, &|_| Err(Code::MissingData)).unwrap();
            review
                .authorize(
                    |text| {
                        assert!(text.contains("Signed bytes "));
                        Ok(())
                    },
                    || Ok(review.check_bytes(signed)?),
                    || review.enqueue(data, || Ok(())),
                )
                .unwrap();
        }
        let mut receipts = land_queued(node, data, payout);
        assert_eq!(receipts.len(), 1);
        receipts.remove(0)
    }

    #[test]
    fn session_review_names_the_training_authority() {
        let key = HybridSecretKey::from_seeds(&[31; 32], &[32; 32]).unwrap();
        let grant = |actions: u64| SessionGrant {
            key: Box::new(key.public_key().unwrap()),
            co_key: None,
            expiry_height: 10_000,
            max_per_day: List::new(Vec::new()).unwrap(),
            recipients: None,
            actions,
            lane: 1,
            calls: SortedSet::new(Vec::new()).unwrap(),
        };
        let automation = session(&grant((1 << 47) | (1 << 48) | (1 << 49)));
        assert!(automation.contains("Permitted action tags 47, 48, 49\n"));
        assert!(automation.contains(
            "Training authority for this account, used without further approval: pledge the author deposit, sign commitments, sign openings\n"
        ));
        assert!(automation.contains("Each pledge locks the full author pledge"));
        let reveal = session(&grant(1 << 49));
        assert!(reveal.contains("used without further approval: sign openings\n"));
        assert!(!reveal.contains("Each pledge"));
        assert!(!session(&grant(1)).contains("Training authority"));
    }

    /// The daemon HTTP binding with allowed and denied handles, the CLI
    /// client and the real MCP stdio server on one approved data root.
    pub(in crate::local) struct Bindings {
        pub(in crate::local) admission: Admission<Node>,
        pub(in crate::local) launcher: Launcher,
        allowed: String,
        denied: String,
    }

    fn attach(data: &Root, auth: &mut Auth, operations: &[&str], client: Client) -> String {
        let entry = &CONTROLS[0];
        let net = auth.active_net();
        let raw = json!({"principal":"operator","client":client.as_str(),"network":net.network_id(),
            "fork":net.fork_id(),"operations":operations,"seconds":3600});
        let invoking = Invoker {
            principal: "operator",
            client,
        };
        let response = auth
            .dispatch(
                entry.path,
                raw.to_string().as_bytes(),
                Peer::test_launcher(invoking),
                Some(&Auth::read_bootstrap(data).unwrap()),
            )
            .unwrap();
        let reply = ControlCodec(entry).decode_response(&response).unwrap();
        let handle = reply.get("data").and_then(|data| data.get("handle"));
        handle.and_then(Value::as_str).unwrap().into()
    }

    impl Bindings {
        /// The requests of one successful `call` that charge the "operator"
        /// grant: the daemon and CLI requests. A Windows run sends the daemon
        /// request alone (the MCP request charges "assistant").
        pub(in crate::local) const OPERATOR_REQUESTS: u32 = if cfg!(unix) { 2 } else { 1 };

        pub(in crate::local) fn open(
            launcher: Launcher,
            node: Node,
            lock: DataLock,
            net: Net,
            operations: &[&str],
        ) -> Self {
            let mut scope: Vec<&str> = operations.iter().copied().chain(["chain/head"]).collect();
            scope.sort_unstable();
            scope.dedup();
            let grants = [
                ("cli", "operator"),
                ("dashboard", "operator"),
                ("mcp", "assistant"),
            ]
            .map(|(client, principal)| {
                json!({"client":client,"principal":principal,"network":net.network_id(),
                    "fork":net.fork_id(),"operations":scope})
            });
            private::replace(
                launcher.config(),
                "grants.json",
                json!({"version":1,"grants":grants}).to_string().as_bytes(),
            )
            .unwrap();
            let data = launcher.root(RootKind::Data).unwrap();
            let mut auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
            let allowed = attach(data, &mut auth, &scope, Client::Cli);
            let denied = attach(data, &mut auth, &["chain/head"], Client::Cli);
            // Startup reads the approved session policy and provisions it.
            let mut node = node;
            node.20 = crate::local::session::Sessions::open(data).unwrap();
            let mut journal = Journal::open(data).unwrap();
            node.20.provision(&mut journal, net).unwrap();
            let admission = Admission::new(auth, journal, node, Hosting::Standalone);
            Self {
                admission,
                launcher,
                allowed,
                denied,
            }
        }

        pub(in crate::local) fn node<T>(&self, update: impl FnOnce(&mut Node, &Root) -> T) -> T {
            let data = self.launcher.root(RootKind::Data).unwrap();
            self.admission.update(|_, node| update(node, data)).unwrap()
        }

        /// The allowed handle on the daemon HTTP binding alone.
        pub(in crate::local) fn http_call(
            &self,
            operation: &str,
            input: &serde_json::Value,
        ) -> serde_json::Value {
            self.http(&self.allowed, operation, &input.to_string())
        }

        pub(in crate::local) fn browser(&self, operations: &[&str]) -> (String, String) {
            let data = self.launcher.root(RootKind::Data).unwrap();
            let mut scope = operations.to_vec();
            scope.sort_unstable();
            self.admission
                .update(|auth, _| {
                    let secret = attach(data, auth, &scope, Client::Dashboard);
                    let origin = "http://127.0.0.1:1234";
                    let ticket = auth.issue_ticket(&secret, origin).unwrap();
                    let (session, csrf) = auth.exchange_ticket(&ticket.secret, origin).unwrap();
                    (session.secret, csrf)
                })
                .unwrap()
        }

        pub(in crate::local) fn browser_call(
            &self,
            browser: &(String, String),
            operation: &str,
            input: &serde_json::Value,
            consent: Option<&str>,
        ) -> http::Reply {
            let path = format!("/v1/{operation}");
            let body = input.to_string();
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, "127.0.0.1:1234".parse().unwrap());
            headers.insert(header::ORIGIN, "http://127.0.0.1:1234".parse().unwrap());
            headers.insert(header::ACCEPT, http::JSON.parse().unwrap());
            headers.insert(header::CONTENT_TYPE, http::JSON.parse().unwrap());
            headers.insert(
                header::CONTENT_LENGTH,
                body.len().to_string().parse().unwrap(),
            );
            headers.insert(
                header::COOKIE,
                format!("nacre_session={}", browser.0).parse().unwrap(),
            );
            headers.insert("x-nacre-csrf", browser.1.parse().unwrap());
            if let Some(consent) = consent {
                headers.insert("x-nacre-consent", consent.parse().unwrap());
            }
            http::Request::validate_with_origin(
                &Method::POST,
                "HTTP/1.1",
                &path,
                &headers,
                "127.0.0.1:1234",
                Some("http://127.0.0.1:1234"),
            )
            .unwrap()
            .dispatch(&self.admission, None, body.as_bytes())
        }

        fn http(&self, handle: &str, operation: &str, body: &str) -> serde_json::Value {
            let path = format!("/v1/{operation}");
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, "localhost".parse().unwrap());
            headers.insert(header::ACCEPT, http::JSON.parse().unwrap());
            headers.insert(header::CONTENT_TYPE, http::JSON.parse().unwrap());
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {handle}").parse().unwrap(),
            );
            headers.insert(
                header::CONTENT_LENGTH,
                body.len().to_string().parse().unwrap(),
            );
            #[cfg(unix)]
            let request =
                http::Request::validate(&Method::POST, "HTTP/1.1", &path, &headers, "localhost");
            // A Windows request without a browser origin.
            #[cfg(windows)]
            let request = http::Request::validate_with_origin(
                &Method::POST,
                "HTTP/1.1",
                &path,
                &headers,
                "localhost",
                None,
            );
            let reply = request
                .unwrap()
                .dispatch(&self.admission, None, body.as_bytes());
            serde_json::from_slice(&reply.body).unwrap()
        }

        /// Serve the attach and request connections of one client call.
        #[cfg(unix)]
        async fn serve(admission: &Admission<Node>, streams: [UnixStream; 2]) {
            let one = |stream| async {
                let peer = Peer::from_host_unix(&stream).unwrap();
                crate::local::connection::serve_one(admission, stream, "localhost", Some(peer))
                    .await;
            };
            let [first, second] = streams;
            tokio::join!(one(first), one(second));
        }

        #[cfg(unix)]
        fn pairs() -> ([UnixStream; 2], [UnixStream; 2]) {
            let (attach, first) = UnixStream::pair().unwrap();
            let (request, second) = UnixStream::pair().unwrap();
            ([attach, request], [first, second])
        }

        /// Compare the daemon and local CLI, and check the MCP approval policy.
        /// The denied handle is refused before any effect.
        /// The CLI and MCP halves drive the launcher's Unix socket test
        /// streams; a Windows run checks the daemon binding alone.
        #[cfg_attr(windows, allow(clippy::unused_async))]
        pub(in crate::local) async fn call(
            &mut self,
            operation: &str,
            input: serde_json::Value,
        ) -> serde_json::Value {
            let body = input.to_string();
            let reply = self.http(&self.allowed, operation, &body);
            let denied = self.http(&self.denied, operation, &body);
            // The request schema runs first, so a malformed request returns
            // the same refusal on any handle. Otherwise scope comes first.
            if denied["error"]["code"] != "permission-denied" {
                assert!(
                    matches!(
                        reply["error"]["code"].as_str(),
                        Some("invalid-argument" | "too-large")
                    ) && denied == reply,
                    "{operation} outside the handle scope: {denied}"
                );
            }
            #[cfg(unix)]
            {
                let codec = OperationCodec::new(operation).unwrap();
                let (client, server) = Self::pairs();
                self.launcher.use_test_streams(client);
                let (cli, ()) = tokio::join!(
                    self.launcher.request(&codec, body.as_bytes(), Client::Cli),
                    Self::serve(&self.admission, server)
                );
                let cli: serde_json::Value =
                    serde_json::from_slice(&cli.unwrap().into_safe_bytes().unwrap()).unwrap();
                assert_eq!(cli, reply, "CLI {operation}");
                let mut mcp =
                    Launcher::from_config(self.launcher.config(), self.launcher.data_path())
                        .unwrap();
                let (client, server) = Self::pairs();
                mcp.use_test_streams(client);
                let tool = format!("nacre_{}", operation.replace(['/', '-'], "_"));
                let (mcp, ()) = tokio::join!(
                    crate::local::mcp::call_once(mcp, &tool, input),
                    Self::serve(&self.admission, server)
                );
                let mcp_reply = &mcp["structuredContent"];
                if codec.operation().unattended_read()
                    || codec.decode_request(body.as_bytes()).is_err()
                {
                    assert_eq!(*mcp_reply, reply, "MCP {operation}");
                } else {
                    assert_eq!(
                        mcp_reply["error"]["code"], "human-action-required",
                        "MCP {operation}"
                    );
                }
            }
            #[cfg(windows)]
            let _ = input;
            reply
        }
    }

    fn rule_with_recovery(primary: &HybridSecretKey, recovery: &HybridSecretKey) -> AuthRule {
        AuthRule::Recovery {
            primary: Box::new(single(primary)),
            recovery: Box::new(single(recovery)),
            delay: DELAY,
        }
    }

    const DELAY: u32 = 3;

    fn action(action: AuthorityAction) -> Vec<u8> {
        action.encode_to_vec()
    }

    /// A running node that reports `head` and serves only `serves`.
    struct Running {
        head: nacre_order::node::At,
        serves: nacre_order::node::At,
    }

    impl crate::local::cli::RunningNode for Running {
        fn head(&self) -> Result<Option<nacre_order::node::At>, Failure> {
            Ok(Some(self.head))
        }

        fn serves(&self, at: nacre_order::node::At) -> Result<bool, Failure> {
            Ok(at == self.serves)
        }

        fn includes(&self, _: Hash) -> Result<bool, Failure> {
            Ok(false)
        }
    }

    /// A main-key transfer while the node runs and mines: the review reads
    /// the archive beside the running writer at a head the node serves, the
    /// signed bytes go to the node's own queue, and its producer lands
    /// them in the next block. The node keeps its writer lock throughout;
    /// only a history choice still needs it stopped.
    #[test]
    fn a_main_key_transfer_queues_while_the_node_runs() {
        use crate::local::{
            cli::{open_archive, with_stopped_archive},
            daemon::startup_failure,
        };

        let Funded {
            _tree,
            launcher,
            mut node,
            lock,
            net,
            sender,
            sponsor,
        } = funded();
        let owner = Party::from_funded(sender);
        let payee = Party::from_funded(sponsor).account;
        let data = launcher.root(RootKind::Data).unwrap();
        let running = head(&node);
        let core = tx(
            net,
            owner.participant(),
            Signer::Master,
            None,
            &[transfer(payee, [0; 32], 1_000)],
            running.height + 100,
        );
        let refusal = |result: Result<(), Failure>| result.err().map(|error| error.details().1);

        // The node mines on while the person reviews: it reports a later
        // head and still serves the inspected one on its branch.
        let moved = nacre_order::node::At {
            height: running.height + 1,
            block_id: [9; 32],
            ..running
        };
        let mining = Running {
            head: moved,
            serves: running,
        };
        let id = open_archive(&launcher, true, Some(&mining), |archive, same_archive| {
            same_archive()?;
            let pin = archive.read(Select::Head).map_err(startup_failure)?;
            assert_eq!(pin.at(), running, "the review pins the served head");
            let (shown, signed) = sign(&pin, &core, &owner.secret)?;
            assert!(shown.contains(&hex(payee)));
            let review = Review::new(&pin, Operation::Submit, &signed, &|_| {
                Err(Code::MissingData)
            })?;
            review.enqueue(data, || Ok(()))
        })
        .unwrap();
        assert_eq!(id, h(HashContext::Tx, &core));

        // The running node still holds its writer lock.
        assert_eq!(
            refusal(with_stopped_archive(&launcher, false, |_, _| Ok(()))),
            Some(Code::Busy)
        );
        // A node that left the inspected head's branch refuses the review
        // instead of pinning a head it does not serve.
        let elsewhere = Running {
            head: moved,
            serves: moved,
        };
        assert_eq!(
            refusal(open_archive(&launcher, false, Some(&elsewhere), |_, _| {
                panic!("no review on an unserved head")
            })),
            Some(Code::StaleReference)
        );

        // The running node's producer lands the queued transfer.
        let receipts = land_queued(&mut node, data, payee);
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].tx_id, id);
        assert_eq!(receipts[0].outcome, nacre_ledger::Outcome::Success);
        drop(lock);
    }

    /// The grant command's signed 42 setup goes through the reviewed queue:
    /// the queue keeps it for the producer, which includes it in the next
    /// block, so the grant command can confirm inclusion.
    #[test]
    fn a_queued_mining_grant_reaches_the_producer() {
        use crate::local::daemon::tests::payment::funded_with_price;

        let Funded {
            _tree,
            launcher,
            mut node,
            lock,
            net,
            sender,
            ..
        } = funded_with_price(true);
        let owner = Party::from_funded(sender);
        let data = launcher.root(RootKind::Data).unwrap();
        let miner = HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap();
        let mut setup = vec![42];
        setup.extend(miner.public_key().unwrap().to_nbe());
        100_000u128.encode(&mut setup);
        let at = head(&node);
        let core = tx(
            net,
            owner.participant(),
            Signer::Master,
            None,
            &[setup],
            at.height + 100,
        );
        let message =
            nacre_crypto::SigningMessage::from_core(net, nacre_crypto::SigningPurpose::Tx, &core)
                .unwrap();
        let wire = signed(&core, owner.secret.sign(&message).unwrap());
        let id = h(HashContext::Tx, &core);
        assert_eq!(
            super::super::enqueue(data, id, &wire, || Ok(())).unwrap(),
            id
        );
        {
            let pin = node.0.read(Select::Head).unwrap();
            assert_eq!(
                pending(data, &pin).unwrap().payments,
                vec![wire.clone()],
                "the queue keeps a grant setup"
            );
        }
        let receipts = land_queued(&mut node, data, owner.account);
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].tx_id, id);
        assert_eq!(receipts[0].outcome, nacre_ledger::Outcome::Success);
        let pin = node.0.read(Select::Head).unwrap();
        let grant = pin.ledger().ledger().mining_grant(owner.account).unwrap();
        assert!(grant.is_some_and(|grant| grant.limit == 100_000));
        drop(lock);
    }

    #[tokio::test]
    async fn auth_lifecycle() {
        let Funded {
            _tree,
            launcher,
            node,
            lock,
            net,
            sender,
            sponsor,
        } = funded();
        let mut owner = Party::from_funded(sender);
        let mut payer = Party::from_funded(sponsor);
        let payout = payer.account;
        let recovery_key = key(21);
        let replacement = key(22);
        let session_key = key(23);
        let mut bindings = Bindings::open(
            launcher,
            node,
            lock,
            net,
            &[
                "wallet/estimate-fee",
                "wallet/recovery",
                "wallet/session-keys",
            ],
        );
        // Deposits cost 1000 per byte: fund both payers from block pay.
        bindings.node(|node, _| fund(node, owner.account, 6_500_000));
        let query = json!({"account": hex(owner.account)});
        assert_eq!(
            bindings.call("wallet/recovery", query.clone()).await,
            json!({"ok":true,"data":null})
        );
        let none = bindings.call("wallet/session-keys", query.clone()).await;
        assert_eq!(none["data"], json!({"items":[],"next_cursor":null}));

        // Sole actions: no authority action may share a transaction.
        let grant = SessionGrant {
            key: Box::new(session_key.public_key().unwrap()),
            co_key: None,
            expiry_height: 10_000,
            max_per_day: List::new(Vec::new()).unwrap(),
            recipients: Some(SortedSet::new(vec![payer.account]).unwrap()),
            actions: 1,
            lane: 1,
            calls: SortedSet::new(Vec::new()).unwrap(),
        };
        let add = action(AuthorityAction::AddSessionKey(Box::new(grant.clone())));
        bindings.node(|node, _| {
            let pin = node.0.read(Select::Head).unwrap();
            let batch = tx(
                net,
                owner.participant(),
                Signer::Master,
                None,
                &[add.clone(), transfer(payer.account, [0; 32], 1)],
                1_000,
            );
            assert!(matches!(
                Review::new(&pin, Operation::Sign, &batch, &|_| Err(Code::MissingData)),
                Err(Code::InvalidArgument)
            ));
            let recovery_role = tx(
                net,
                owner.participant(),
                Signer::Recovery,
                None,
                std::slice::from_ref(&add),
                1_000,
            );
            assert!(
                Review::new(&pin, Operation::Sign, &recovery_role, &|_| Err(
                    Code::MissingData
                ))
                .is_err()
            );
        });

        // Tag 3 installs a scoped key at epoch 0 and locks its deposit.
        let before = bindings.node(|node, _| account(node, owner.account));
        let (receipt, quote) = bindings.node(|node, data| {
            let core = tx(
                net,
                owner.participant(),
                Signer::Master,
                None,
                &[add],
                1_000,
            );
            let pin = node.0.read(Select::Head).unwrap();
            let quote = fees_quote(&pin, &core);
            let (text, signed) = sign(&pin, &core, &owner.secret).unwrap();
            assert!(text.contains("Action 3 add session key 0 at authority epoch 0"));
            assert!(text.contains(&format!("Permitted recipient {}", hex(payer.account))));
            assert!(text.contains("Permitted action tags 0\n"));
            assert!(text.contains("Every other asset allows zero"));
            (submit(node, data, &signed, payout), quote)
        });
        owner.landed();
        assert_eq!(receipt.outcome, nacre_ledger::Outcome::Success);
        assert_eq!(
            receipt.units, quote.units,
            "the quote meters the exact writes"
        );
        let installed = bindings.node(|node, _| account(node, owner.account));
        let entry = bindings.node(|node, _| {
            let pin = node.0.read(Select::Head).unwrap();
            pin.ledger()
                .ledger()
                .session(owner.account, 0)
                .unwrap()
                .unwrap()
        });
        assert_eq!(entry.epoch, 0);
        assert_eq!(quote.deposits, entry.deposit);
        assert_eq!(
            installed.locked_deposit,
            before.locked_deposit + entry.deposit
        );
        let record = |bindings: &Bindings, key_id: u32| {
            bindings.node(|node, _| {
                let pin = node.0.read(Select::Head).unwrap();
                let leaf = pin
                    .ledger()
                    .ledger()
                    .get(&LedgerKey::Session {
                        account: owner.account,
                        key_id,
                    })
                    .unwrap()
                    .unwrap()
                    .encode_to_vec();
                json!({"type":"SessionRecord","bytes":leaf.len().to_string(),
                    "id":hex(h(HashContext::StateValue, &leaf))})
            })
        };
        let listed = bindings.call("wallet/session-keys", query.clone()).await;
        assert_eq!(listed["data"]["items"], json!([record(&bindings, 0)]));

        // Tag 2 adds a recovery child, starts epoch 1 and strands the session.
        let rule = rule_with_recovery(&owner.secret, &recovery_key);
        let receipt = bindings.node(|node, data| {
            let core = tx(
                net,
                owner.participant(),
                Signer::Master,
                None,
                &[action(AuthorityAction::SetAuth(rule.clone()))],
                1_000,
            );
            let pin = node.0.read(Select::Head).unwrap();
            let (text, signed) = sign(&pin, &core, &owner.secret).unwrap();
            assert!(text.contains("Action 2 set authority to primary single key"));
            assert!(text.contains("recovery delay 3 blocks"));
            assert!(text.contains("every current session key stops working"));
            submit(node, data, &signed, payout)
        });
        owner.landed();
        assert_eq!(receipt.outcome, nacre_ledger::Outcome::Success);
        let rotated = bindings.node(|node, _| account(node, owner.account));
        assert_eq!(rotated.auth.as_ref(), Some(&rule));
        assert_eq!(rotated.auth_epoch, 1);
        assert_eq!(rotated.session_count, 0);

        // Old epoch denial: the stranded key cannot authorize a transfer.
        bindings.node(|node, _| {
            let core = tx(
                net,
                TxParticipant {
                    lane: 1,
                    nonce: 0,
                    initial: None,
                    ..owner.participant()
                },
                Signer::Session { key_id: 0 },
                None,
                &[transfer(payer.account, [0; 32], 10)],
                1_000,
            );
            let message = nacre_crypto::SigningMessage::from_core(
                net,
                nacre_crypto::SigningPurpose::Tx,
                &core,
            )
            .unwrap();
            let stale = signed(&core, session_key.sign(&message).unwrap());
            let parent = head(node).block_id;
            assert!(node.0.fixture_payment(parent, payout, &[stale]).is_err());
        });

        // Tag 4 deletes the old-epoch record and refunds its deposit.
        let before = bindings.node(|node, _| account(node, owner.account));
        let receipt = bindings.node(|node, data| {
            let core = tx(
                net,
                owner.participant(),
                Signer::Master,
                None,
                &[action(AuthorityAction::RevokeSessionKey {
                    account: owner.account,
                    key_id: 0,
                })],
                1_000,
            );
            let pin = node.0.read(Select::Head).unwrap();
            let (text, signed) = sign(&pin, &core, &owner.secret).unwrap();
            assert!(text.contains("Action 4 revoke session key 0"));
            assert!(text.contains("(old epoch 0)"));
            assert!(text.contains(&format!(
                "Return deposit {} to {}",
                entry.deposit,
                hex(owner.account)
            )));
            submit(node, data, &signed, payout)
        });
        owner.landed();
        assert_eq!(receipt.outcome, nacre_ledger::Outcome::Success);
        let revoked = bindings.node(|node, _| account(node, owner.account));
        assert_eq!(
            revoked.locked_deposit,
            before.locked_deposit - entry.deposit
        );
        // Earlier block pay can mature in the same block, so the refund is
        // a lower bound on the balance change.
        let fee = receipt_fee(&bindings, &receipt);
        assert!(revoked.balance >= before.balance + entry.deposit - fee);
        let listed = bindings.call("wallet/session-keys", query.clone()).await;
        assert_eq!(listed["data"]["items"], json!([]));

        // Tag 5 by the recovery child only; tag 6 by the primary cancels.
        let start = action(AuthorityAction::StartRecovery(single(&replacement)));
        let core = |owner: &Party, signer| {
            tx(
                net,
                owner.participant(),
                signer,
                None,
                std::slice::from_ref(&start),
                1_000,
            )
        };
        bindings.node(|node, _| {
            let pin = node.0.read(Select::Head).unwrap();
            // Framing binds Recovery to the sole tag 5 in both directions.
            assert!(matches!(
                Review::new(
                    &pin,
                    Operation::Sign,
                    &core(&owner, Signer::Master),
                    &|_| Err(Code::MissingData)
                ),
                Err(Code::InvalidArgument)
            ));
            assert!(matches!(
                sign(&pin, &core(&owner, Signer::Recovery), &owner.secret),
                Err(Code::PermissionDenied)
            ));
            let recovery = core(&owner, Signer::Recovery);
            let review = Review::new(&pin, Operation::Sign, &recovery, &|_| {
                Err(Code::MissingData)
            })
            .unwrap();
            let (who, _, _) = review.signer(&pin).unwrap();
            assert_eq!(
                who.id,
                h(HashContext::Account, &single(&recovery_key).encode_to_vec())
            );
            let cancelled = review
                .authorize(
                    |_| Err(Code::Cancelled.into()),
                    || panic!("a cancelled review reached the live check"),
                    || -> Result<(), Failure> { panic!("a cancelled review signed") },
                )
                .unwrap_err();
            assert_eq!(cancelled.request_code(), Code::Cancelled);
        });
        let start_recovery = |bindings: &Bindings, owner: &Party| {
            bindings.node(|node, data| {
                let pin = node.0.read(Select::Head).unwrap();
                let finish = pin.at().height + 1 + u64::from(DELAY);
                let (text, signed) =
                    sign(&pin, &core(owner, Signer::Recovery), &recovery_key).unwrap();
                assert!(text.contains("as Recovery"));
                assert!(text.contains(&format!("cancel until height {finish}")));
                (submit(node, data, &signed, payout), finish)
            })
        };
        let (receipt, finish) = start_recovery(&bindings, &owner);
        owner.landed();
        assert_eq!(receipt.outcome, nacre_ledger::Outcome::Success);
        let started = bindings.node(|node, _| account(node, owner.account));
        let pending_rule = PendingRecovery {
            new_auth: single(&replacement),
            finish,
        };
        assert_eq!(started.pending_recovery.as_ref(), Some(&pending_rule));
        assert!(started.pending_deposit > 0);
        let shown = bindings.call("wallet/recovery", query.clone()).await;
        let wire = URL_SAFE_NO_PAD
            .decode(shown["data"].as_str().unwrap())
            .unwrap();
        assert_eq!(PendingRecovery::decode_exact(&wire).unwrap(), pending_rule);

        // Blocked close: a pending recovery holds the account open.
        bindings.node(|node, _| {
            let pin = node.0.read(Select::Head).unwrap();
            let close = tx(
                net,
                owner.participant(),
                Signer::Master,
                None,
                &[action(AuthorityAction::CloseAccount { to: payer.account })],
                1_000,
            );
            assert!(matches!(
                Review::new(&pin, Operation::Sign, &close, &|_| Err(Code::MissingData)),
                Err(Code::Busy)
            ));
        });

        let receipt = bindings.node(|node, data| {
            let core = tx(
                net,
                owner.participant(),
                Signer::Master,
                None,
                &[action(AuthorityAction::CancelRecovery)],
                1_000,
            );
            let pin = node.0.read(Select::Head).unwrap();
            let (text, signed) = sign(&pin, &core, &owner.secret).unwrap();
            assert!(text.contains(&format!(
                "Return pending deposit {}",
                started.pending_deposit
            )));
            submit(node, data, &signed, payout)
        });
        owner.landed();
        assert_eq!(receipt.outcome, nacre_ledger::Outcome::Success);
        let cancelled = bindings.node(|node, _| account(node, owner.account));
        assert_eq!(cancelled.pending_recovery, None);
        assert_eq!(cancelled.pending_deposit, 0);
        assert_eq!(
            cancelled.locked_deposit,
            started.locked_deposit - started.pending_deposit
        );
        assert!(
            cancelled.balance
                >= started.balance + started.pending_deposit - receipt_fee(&bindings, &receipt)
        );
        assert_eq!(
            bindings.call("wallet/recovery", query.clone()).await,
            json!({"ok":true,"data":null})
        );

        // Tag 7 by a separate paying Master: refused before the delay, then
        // lands at exactly the finish height and starts epoch 2.
        let (_, finish) = start_recovery(&bindings, &owner);
        owner.landed();
        let finish_core = |payer: &Party| {
            tx(
                net,
                payer.participant(),
                Signer::Master,
                None,
                &[action(AuthorityAction::FinishRecovery {
                    account: owner.account,
                })],
                1_000,
            )
        };
        loop {
            let next = bindings.node(|node, _| head(node).height + 1);
            if next == finish {
                break;
            }
            bindings.node(|node, _| {
                let pin = node.0.read(Select::Head).unwrap();
                assert!(matches!(
                    Review::new(&pin, Operation::Sign, &finish_core(&payer), &|_| Err(
                        Code::MissingData
                    )),
                    Err(Code::Busy)
                ));
                empty_block(node, payout);
            });
        }
        let receipt = bindings.node(|node, data| {
            let pin = node.0.read(Select::Head).unwrap();
            let (text, signed) = sign(&pin, &finish_core(&payer), &payer.secret).unwrap();
            assert!(text.contains(&format!(
                "Action 7 finish the recovery of {}",
                hex(owner.account)
            )));
            assert!(text.contains("authority epoch 1 and its sessions stop working"));
            submit(node, data, &signed, payout)
        });
        payer.landed();
        assert_eq!(receipt.outcome, nacre_ledger::Outcome::Success);
        let recovered = bindings.node(|node, _| account(node, owner.account));
        assert_eq!(recovered.auth, Some(single(&replacement)));
        assert_eq!(recovered.auth_epoch, 2);
        assert_eq!(recovered.pending_recovery, None);
        assert_eq!(recovered.locked_deposit, recovered.auth_deposit);

        // Old epoch denial for the replaced primary: review names the new
        // key and the old signature is refused on submission.
        bindings.node(|node, _| {
            let pin = node.0.read(Select::Head).unwrap();
            let core = tx(
                net,
                owner.participant(),
                Signer::Master,
                None,
                &[transfer(payer.account, [0; 32], 10)],
                1_000,
            );
            assert!(matches!(
                sign(&pin, &core, &owner.secret),
                Err(Code::PermissionDenied)
            ));
            let message = nacre_crypto::SigningMessage::from_core(
                net,
                nacre_crypto::SigningPurpose::Tx,
                &core,
            )
            .unwrap();
            let old = signed(&core, owner.secret.sign(&message).unwrap());
            assert!(matches!(
                Review::new(&pin, Operation::Submit, &old, &|_| Err(Code::MissingData)),
                Err(Code::Unverified)
            ));
        });
        owner.secret = replacement;

        // Tag 8 closes an account without obligations and sweeps it.
        let mut fresh = Party::new(key(24));
        let receipt = bindings.node(|node, data| {
            let core = tx(
                net,
                payer.participant(),
                Signer::Master,
                None,
                &[transfer(fresh.account, [0; 32], 1_000_000)],
                1_000,
            );
            let pin = node.0.read(Select::Head).unwrap();
            let (_, signed) = sign(&pin, &core, &payer.secret).unwrap();
            submit(node, data, &signed, payout)
        });
        payer.landed();
        assert_eq!(receipt.outcome, nacre_ledger::Outcome::Success);
        let funded_fresh = bindings.node(|node, _| account(node, fresh.account));
        let before = bindings.node(|node, _| account(node, payer.account));
        let close = tx(
            net,
            fresh.participant(),
            Signer::Master,
            None,
            &[action(AuthorityAction::CloseAccount { to: payer.account })],
            1_000,
        );
        let estimate = import(&bindings, &["operator", "assistant"], "Tx", &close).unwrap();
        let estimate = bindings
            .call("wallet/estimate-fee", json!({ "tx": estimate }))
            .await;
        assert_eq!(estimate["ok"], true, "{estimate}");
        let receipt = bindings.node(|node, data| {
            let core = tx(
                net,
                fresh.participant(),
                Signer::Master,
                None,
                &[action(AuthorityAction::CloseAccount { to: payer.account })],
                1_000,
            );
            let pin = node.0.read(Select::Head).unwrap();
            let (text, signed) = sign(&pin, &core, &fresh.secret).unwrap();
            assert!(text.contains(&format!(
                "Sweep spendable balance {} and any unused fee reserve to {}",
                funded_fresh.balance - u128::from(UNITS),
                hex(payer.account)
            )));
            submit(node, data, &signed, payout)
        });
        fresh.landed();
        assert_eq!(receipt.outcome, nacre_ledger::Outcome::Success);
        assert_eq!(
            estimate["data"]["units"],
            receipt.units.to_string(),
            "the read quote meters the close"
        );
        let swept = bindings.node(|node, _| {
            let pin = node.0.read(Select::Head).unwrap();
            pin.ledger().ledger().spendable(fresh.account).unwrap()
        });
        assert_eq!(swept, 0);
        let after = bindings.node(|node, _| account(node, payer.account));
        let fee = receipt_fee(&bindings, &receipt);
        assert!(after.balance >= before.balance + funded_fresh.balance - fee);
    }

    /// Publish exact Tx bytes as a principal-scoped import for each named
    /// principal, as `jobs/import` would, and return the shared Ref.
    pub(in crate::local) fn import(
        bindings: &Bindings,
        principals: &[&str],
        kind: &str,
        bytes: &[u8],
    ) -> Result<serde_json::Value, Code> {
        bindings.node(|node, _| {
            let pin = node.0.read(Select::Head).unwrap();
            let mut reference = None;
            for principal in principals {
                reference = Some(
                    node.7
                        .publisher_mut()
                        .scoped(principal, &pin, None)
                        .publish(kind, bytes.len() as u64, &mut &bytes[..])?,
                );
            }
            let reference = reference.unwrap();
            Ok(json!({"type":kind,"bytes":reference.bytes().to_string(),"id":hex(reference.id())}))
        })
    }

    fn fees_quote(pin: &ReadPin<'_>, core: &[u8]) -> nacre_ledger::TransactionQuote {
        let policy = AuthorityPolicy::from_table(pin.parameters()).unwrap();
        let tx = UnsignedTx::read(core, policy).unwrap();
        crate::local::fees::quote(pin, &tx, policy).unwrap()
    }

    /// The actual fee from the receipt at the parent's base rate.
    fn receipt_fee(bindings: &Bindings, receipt: &Receipt) -> u128 {
        bindings.node(|node, _| {
            let pin = node.0.read(Select::Head).unwrap();
            let parent = node
                .0
                .read(Select::Height(pin.at().height - 1))
                .unwrap()
                .ledger()
                .state()
                .base_rate;
            parent * u128::from(receipt.units) + receipt.tip
        })
    }
}
