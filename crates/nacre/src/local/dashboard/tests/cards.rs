//! Cards 08 and 09 through a browser session on a funded node.

use nacre_codec::{Hash, List};
use nacre_crypto::{HybridSecretKey, Net};
use nacre_ledger::{
    Account, AssetLimit, AuthorityPolicy, DISPUTE_WINDOW, LedgerKey, Outcome, PROVIDER_BOND,
    SessionGrant, Signer, UnsignedTx,
};
use nacre_order::node::Select;

use super::*;
use crate::local::{
    daemon::tests::payment::{Funded, funded_with_price},
    fees,
    human_tx::{
        Submission, action_command,
        op39::tests::{
            Bindings, Party, empty_block, fund, head, key, land_queued, sign, submit, transfer,
            tx_units,
        },
        op40::tests::{Agent, approve, at_json, budget, hex, install, write_session_file},
    },
    jobs::operations::Imports,
    obligations::{Assignment, Enrollment, Kind, Observation},
    service_fixture::{provider_fields, stake_action},
    spend::{check_human_budget, check_human_spend},
    trials::deadline_value,
};

const NACRE: Hash = [0; 32];
const SEND: &str = "wallet/send";
const BOTH: [&str; 2] = ["operator", "assistant"];
const ASSISTANT: Invoker<'static> = Invoker {
    principal: "assistant",
    client: Client::Dashboard,
};

/// A node whose dashboard principals may pay with one session key of a funded
/// account. The key's daily limit is 40% of one NACRE.
pub(super) struct Paying {
    pub(super) rig: Rig,
    pub(super) agent: Agent,
    /// The main key of the agent's account.
    owner: HybridSecretKey,
    payee: Hash,
    payout: Hash,
}

impl Paying {
    pub(super) fn new(principals: &[&str], operations: &[&str], requests: [u32; 2]) -> Self {
        let Funded {
            _tree: tree,
            launcher,
            node,
            lock,
            net,
            sender,
            sponsor,
            // A low storage price, so the account can pay for its session key
            // without a hundred more blocks.
        } = funded_with_price(true);
        let mut owner = Party::from_funded(sender);
        let payout = Party::from_funded(sponsor).account;
        approve(&launcher, net, owner.account, 0, requests);
        let seeds = [[62; 32], [2; 32]].concat();
        let name = format!("key-{}-0.seed", hex(owner.account));
        write_session_file(&launcher, &name, &seeds, false);
        let bindings = Bindings::open(launcher, node, lock, net, &[SEND, "wallet/batch-send"]);
        bindings.node(|node, _| fund(node, owner.account, 3_000_000));
        let grant = SessionGrant {
            key: Box::new(key(62).public_key().unwrap()),
            co_key: None,
            expiry_height: 10_000,
            max_per_day: List::new(vec![AssetLimit {
                asset: NACRE,
                limit: 40_000_000,
            }])
            .unwrap(),
            recipients: None,
            actions: [
                0, 1, 9, 10, 11, 12, 13, 16, 17, 19, 20, 22, 23, 24, 36, 37, 39,
            ]
            .iter()
            .fold(0, |all, tag| all | (1 << tag)),
            lane: 1,
            calls: nacre_codec::SortedSet::new(Vec::new()).unwrap(),
        };
        let agent = install(&bindings, net, &mut owner, payout, grant, key(62));
        let at = bindings.node(|node, _| head(node));
        let Bindings { admission, .. } = bindings;
        let rig = Rig {
            tree,
            admission: Arc::new(admission),
            at,
        };
        let row = |principal: &str| {
            json!({"principal":principal,"client":"dashboard","network":at.network,
                   "fork":at.fork,"operations":operations})
        };
        let rows: Vec<_> = principals.iter().map(|principal| row(principal)).collect();
        let policy = json!({"version":1,"grants":rows});
        rig.admission
            .replace_grant_policy(policy.to_string().as_bytes())
            .unwrap();
        Self {
            rig,
            agent,
            owner: owner.secret,
            payee: Party::new(key(61)).account,
            payout,
        }
    }

    /// The node's checked head, which moves when a block lands.
    pub(super) fn head(&self) -> At {
        self.rig.admission.update(|_, node| head(node)).unwrap()
    }

    pub(super) fn payment(&self, to: Hash, amount: u128) -> Value {
        // Allow one million work for a new recipient in addition to the transfer work.
        json!({"submit":{
            "at":at_json(self.head()),"sender":hex(self.agent.account),"lane":self.agent.lane,
            "nonce":self.agent.nonce.to_string(),"max_base_fee":"1","tip":"0",
            "unit_limit":"1600000","valid_until":"10000","sponsor":null,"payer_proof":null,
            "memo":"","budget":budget(self.agent.account, self.agent.key_id, 10_000)},
            "action":URL_SAFE_NO_PAD.encode(transfer(to, NACRE, amount))})
    }

    /// Produce the next block with whatever payments wait for it.
    pub(super) fn mine(&self) {
        let waiting = self.queued() > 0;
        self.rig
            .admission
            .update(|_, node| {
                if waiting {
                    let data = node.2.clone();
                    land_queued(node, &data, self.payout);
                } else {
                    empty_block(node, self.payout);
                }
            })
            .unwrap();
    }

    /// Approve an import folder after the node opened and read files from it.
    pub(super) fn import_from(&self, folder: &std::path::Path) -> tokio::task::JoinHandle<()> {
        let folder = Root::test_approved(folder);
        self.rig
            .admission
            .update(|_, node| node.8 = Imports::new(Some(folder)))
            .unwrap();
        Imports::start_worker(&self.rig.admission).unwrap()
    }

    /// Proof files about an older block that has a transaction.
    pub(super) fn write_proofs(&self, folder: &std::path::Path) {
        self.rig
            .admission
            .update(|_, node| {
                let top = head(node).height;
                let pin = (1..top)
                    .rev()
                    .map(|height| node.0.read(Select::Height(height)).unwrap())
                    .find(|pin| !pin.receipts().is_empty())
                    .unwrap();
                let (transaction, receipt) = pin.settlement_proofs(0).unwrap();
                let payout = LedgerKey::Account(self.payout);
                let start = pin.ancestor(pin.at().height - 5).unwrap();
                for (name, raw) in [
                    ("older-balance.nbe", pin.balance_proof(&payout).unwrap()),
                    ("older-transaction.nbe", transaction),
                    ("older-receipt.nbe", receipt),
                    ("older-blocks.nbe", pin.ancestry_page(start).unwrap()),
                ] {
                    fs::write(folder.join(name), raw).unwrap();
                }
            })
            .unwrap();
    }

    /// Run a command the page printed, as a person does in the private
    /// terminal: the node's own review, the main key, then one block.
    pub(super) fn terminal(&self, name: &str, input: &Value) -> Value {
        let shape = "{submit:Submit,action:Wire<Action>}";
        let input = codec::decode_document(input.to_string().as_bytes(), shape).unwrap();
        let operation = name.replacen(' ', "/", 1);
        let row = OPERATIONS.iter().find(|row| row.name == operation).unwrap();
        self.rig
            .admission
            .update(|_, node| {
                let data = node.2.clone();
                let pin = node.0.read(Select::Head).unwrap();
                let submission = Submission::read(&input).unwrap();
                assert_eq!(submission.at, pin.at());
                let policy = AuthorityPolicy::from_table(pin.parameters()).unwrap();
                let net = Net::new(pin.at().network, pin.at().fork).unwrap();
                let core = submission.core(net, Signer::Master, None, policy).unwrap();
                let tx = UnsignedTx::read(&core, policy).unwrap();
                let quote = fees::quote(&pin, &tx, policy).unwrap();
                let (account, next) = (submission.account, pin.at().height + 1);
                match action_command::tag(row) {
                    // The commands for one main-key action, with the cap they put on it.
                    Some(tag) => {
                        assert_eq!(submission.action[0], tag);
                        let (opening, _) = pin.transaction_opening().unwrap();
                        let spend = action_command::spend_bound(&submission, tag, &opening, &quote)
                            .unwrap();
                        check_human_spend(&input, account, next, quote.reserve, spend).unwrap();
                    }
                    None => {
                        assert!(crate::local::cli::terminal(row.name), "{name}");
                        check_human_budget(&input, account, next, &quote).unwrap();
                    }
                }
                let (shown, signed) = sign(&pin, &core, &self.owner).unwrap();
                let receipt = submit(node, &data, &signed, self.payout);
                json!({"shown":shown,"worked":receipt.outcome == Outcome::Success,
                       "deposits":quote.deposits.to_string()})
            })
            .unwrap()
    }

    /// Register a provider, so the page can open a tab with it. It also sends
    /// the paying account enough for the fees of one.
    pub(super) fn provider(&self) -> Hash {
        let mut party = Party::new(key(31));
        let account = party.account;
        let net = Net::new(self.rig.at.network, self.rig.at.fork).unwrap();
        let mut post = |node: &mut Node, action: Vec<u8>| {
            let pin = node.0.read(Select::Head).unwrap();
            let height = pin.at().height + 1;
            let sender = party.participant();
            let core = tx_units(
                net,
                sender,
                Signer::Master,
                None,
                &[action],
                height,
                2_000_000,
            );
            let signed = sign(&pin, &core, &party.secret).unwrap().1;
            let data = node.2.clone();
            let receipt = submit(node, &data, &signed, account);
            assert_eq!(receipt.outcome, Outcome::Success);
            party.landed();
            receipt.tx_id
        };
        self.rig
            .admission
            .update(|_, node| {
                node.0
                    .fixture_fund_published_accounts([(
                        account,
                        Account::with_balance(10 * PROVIDER_BOND),
                    )])
                    .unwrap();
                let stake = post(node, stake_action(PROVIDER_BOND, DISPUTE_WINDOW));
                let stake = nacre_state::object_id(&stake, 0, 0, 8);
                post(node, provider_fields(51, 2, 6, stake));
                post(node, transfer(self.agent.account, NACRE, 50_000_000));
            })
            .unwrap();
        account
    }

    /// Signed payments that wait for the next block.
    pub(super) fn queued(&self) -> usize {
        self.rig
            .admission
            .update(|_, node| {
                let pin = node.0.read(Select::Head).unwrap();
                let pending = crate::local::human_tx::pending(&node.2, &pin).unwrap();
                pending.payments.len()
            })
            .unwrap()
    }

    pub(super) fn balance(&self, account: Hash) -> Option<u128> {
        self.rig
            .admission
            .update(|_, node| {
                let pin = node.0.read(Select::Head).unwrap();
                pin.ledger()
                    .ledger()
                    .account(account)
                    .unwrap()
                    .map(|row| row.balance)
            })
            .unwrap()
    }

    pub(super) fn land_first_payment(&self, account: Hash) -> u128 {
        assert_eq!(self.balance(account), None);
        let reserve = self
            .rig
            .admission
            .update(|_, node| {
                let pin = node.0.read(Select::Head).unwrap();
                let queued = crate::local::human_tx::pending(&node.2, &pin)
                    .unwrap()
                    .payments;
                let [payment] = queued.as_slice() else {
                    panic!("expected one queued payment")
                };
                let at = pin.at();
                let net = Net::new(at.network, at.fork).unwrap();
                let checked =
                    crate::local::human_tx::op40::check_signed(node, &pin, net, payment).unwrap();
                assert_eq!(checked.debit.spend.get(), 200_000);
                checked.debit.fees.get()
            })
            .unwrap();
        self.mine();
        assert_eq!(self.balance(account), Some(200_000));
        self.rig
            .admission
            .update(|_, node| {
                let pin = node.0.read(Select::Head).unwrap();
                assert_eq!(pin.receipts().len(), 1);
                assert_eq!(pin.receipts()[0].outcome, Outcome::Success);
            })
            .unwrap();
        reserve
    }
}

/// Ask for a review. Returns the consent the node handed out.
async fn review(rig: &Rig, session: &Browser, operation: &str, body: &str) -> String {
    let reply = rig
        .send(&browser(&format!("/v1/{operation}"), session, body))
        .await;
    refused(&reply, 403, "human-action-required");
    consent_of(&reply).expect("a consent for the reviewed request")
}

fn consent_of(reply: &str) -> Option<String> {
    head_of(reply)
        .lines()
        .find_map(|line| line.strip_prefix("X-Nacre-Consent: "))
        .map(str::to_owned)
}

fn approved(operation: &str, session: &Browser, consent: &str, body: &str) -> String {
    browser(&format!("/v1/{operation}"), session, body).replace(
        "X-Nacre-CSRF:",
        &format!("X-Nacre-Consent: {consent}\r\nX-Nacre-CSRF:"),
    )
}

/// One approval covers one exact request of one browser session.
#[tokio::test]
async fn consent_exact() {
    // The host grant allows each principal a single counted request, so any
    // review or refusal that cost one would make the last payment fail.
    let paying = Paying::new(&BOTH, &["chain/head", SEND], [1, 1]);
    let rig = &paying.rig;
    let time = rig.clock(1_000);
    let session = rig.sign_in_as(OPERATOR, &["chain/head", SEND]).await;
    let other = rig.sign_in_as(ASSISTANT, &["chain/head", SEND]).await;
    let payment = paying.payment(paying.payee, 200_000);
    let body = payment.to_string();

    // Cancelling is not sending. Reviews queue nothing.
    let unused = review(rig, &session, SEND, &body).await;
    let consent = review(rig, &session, SEND, &body).await;
    assert_ne!(unused, consent);
    assert_eq!(paying.queued(), 0);
    // The newer review replaced the older one.
    let old = approved(SEND, &session, &unused, &body);
    refused(&rig.send(&old).await, 409, "stale-reference");

    // Another principal cannot use it, and it stays usable for its owner.
    let foreign = approved(SEND, &other, &consent, &body);
    refused(&rig.send(&foreign).await, 409, "stale-reference");
    let foreign_review = review(rig, &other, SEND, &body).await;
    let swapped = approved(SEND, &session, &foreign_review, &body);
    refused(&rig.send(&swapped).await, 409, "stale-reference");

    // Any changed term is another request, and it spends the consent.
    let change = |edit: &dyn Fn(&mut Value)| {
        let mut changed = payment.clone();
        edit(&mut changed);
        changed.to_string()
    };
    let parent = json!({"network":rig.at.network,"fork":rig.at.fork,"height":"1","block_id":"11".repeat(32)});
    for changed in [
        change(&|p| p["action"] = paying.payment(paying.payout, 200_000)["action"].clone()),
        change(&|p| p["action"] = paying.payment(paying.payee, 200_001)["action"].clone()),
        change(&|p| p["submit"]["max_base_fee"] = json!("2")),
        change(&|p| p["submit"]["tip"] = json!("1")),
        change(&|p| p["submit"]["sender"] = json!(hex(paying.payee))),
        change(&|p| p["submit"]["at"] = parent.clone()),
        change(&|p| p["submit"]["budget"]["spend_cap"] = json!("10000001")),
    ] {
        let consent = review(rig, &session, SEND, &body).await;
        let sent = approved(SEND, &session, &consent, &changed);
        refused(&rig.send(&sent).await, 409, "stale-reference");
        let spent = approved(SEND, &session, &consent, &body);
        refused(&rig.send(&spent).await, 409, "stale-reference");
    }
    // Nor does it carry over to another operation.
    let consent = review(rig, &session, SEND, &body).await;
    let read = approved("chain/head", &session, &consent, "{}");
    refused(&rig.send(&read).await, 400, "invalid-argument");

    // A review ends after 120 seconds.
    let consent = review(rig, &session, SEND, &body).await;
    time.store(121_000, Ordering::Relaxed);
    let late = approved(SEND, &session, &consent, &body);
    refused(&rig.send(&late).await, 409, "stale-reference");
    assert_eq!(paying.queued(), 0, "nothing above reached the wallet");

    // A request the node would refuse gets no consent to approve.
    let mut poor = payment.clone();
    poor["submit"]["budget"]["key_id"] = json!(7);
    let reply = rig
        .send(&browser("/v1/wallet/send", &session, &poor.to_string()))
        .await;
    refused(&reply, 403, "human-action-required");
    assert_eq!(consent_of(&reply), None);

    // Approved once, sent once.
    let consent = review(rig, &session, SEND, &body).await;
    let wire = approved(SEND, &session, &consent, &body);
    let sent = accepted(&rig.send(&wire).await);
    assert_eq!(sent["id"].as_str().unwrap().len(), 64);
    assert_eq!(paying.queued(), 1);
    refused(&rig.send(&wire).await, 409, "stale-reference");
    assert_eq!(paying.queued(), 1);
    paying.mine();
    assert_eq!(paying.queued(), 0, "the payment landed");

    // The chain moved on. The same request names an old block and a used number.
    let reply = rig.send(&browser("/v1/wallet/send", &other, &body)).await;
    refused(&reply, 409, "stale-reference");
    assert_eq!(consent_of(&reply), None);

    // Signing out ends an open review with its session.
    let mut next = paying.payment(paying.payee, 200_000);
    next["submit"]["nonce"] = json!("1");
    let body = next.to_string();
    let reply = rig.send(&browser("/v1/wallet/send", &other, &body)).await;
    let Some(consent) = consent_of(&reply) else {
        panic!("{reply}");
    };
    let sign_out = json!({ "id": other.id }).to_string();
    accepted(
        &rig.send(&browser("/v1/auth/revoke", &other, &sign_out))
            .await,
    );
    let gone = approved(SEND, &other, &consent, &body);
    refused(&rig.send(&gone).await, 401, "unauthenticated");

    // A bearer client has its own limits and never carries a consent.
    let handle = rig.attach(OPERATOR, &["chain/head"]);
    let bearer = format!("Authorization: Bearer {handle}\r\nX-Nacre-Consent: {consent}\r\n");
    let reply = rig.send(&post("/v1/chain/head", &bearer, "{}")).await;
    refused(&reply, 400, "invalid-argument");
}

/// The explorer draws the next block from this list.
#[tokio::test]
async fn a_waiting_payment_is_listed_until_a_block_takes_it() {
    const PENDING: &str = "chain/pending";
    let paying = Paying::new(&["operator"], &[PENDING, SEND], [2, 1]);
    let rig = &paying.rig;
    let session = rig.sign_in_as(OPERATOR, &[PENDING, SEND]).await;
    let list = async |session: &Browser| {
        let wire = browser("/v1/chain/pending", session, "{}");
        accepted(&rig.send(&wire).await)
    };
    assert_eq!(
        list(&session).await,
        json!({"items": [], "next_cursor": null})
    );

    let body = paying.payment(paying.payee, 200_000).to_string();
    let consent = review(rig, &session, SEND, &body).await;
    assert_eq!(
        list(&session).await["items"],
        json!([]),
        "a review sends nothing"
    );
    let sent = accepted(&rig.send(&approved(SEND, &session, &consent, &body)).await);
    let page = list(&session).await;
    let row = &page["items"][0];
    let bytes: u64 = row["bytes"].as_str().unwrap().parse().unwrap();
    assert!((3_000..10_000).contains(&bytes), "{bytes}");
    assert_eq!(
        *row,
        json!({"at":at_json(paying.head()),"id":sent["id"],"account":hex(paying.agent.account),
               "tags":[0],"bytes":bytes.to_string(),"units":"1600000","max_base_fee":"1","tip":"0",
               "valid_until":"10000","to":hex(paying.payee),"asset":"0".repeat(64),
               "amount":"200000"})
    );
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    // Reading the list neither sends nor drops anything.
    assert_eq!(paying.queued(), 1);

    paying.mine();
    assert_eq!(list(&session).await["items"], json!([]));

    // The grant decides, as for every other read.
    let narrow = rig.sign_in_as(OPERATOR, &[SEND]).await;
    let wire = browser("/v1/chain/pending", &narrow, "{}");
    refused(&rig.send(&wire).await, 403, "permission-denied");
}

/// The page has no control that needs the main key. It starts and stops the
/// host miner only through its own routes, each with the page's confirmation.
#[tokio::test]
async fn consent_exact_has_no_master_or_miner_control() {
    let human: Vec<_> = OPERATIONS
        .iter()
        .filter(|row| row.role.human_guarded())
        .map(|row| row.name)
        .collect();
    let rig = Rig::new(&["node/status"]).await;
    let session = rig.sign_in_as(OPERATOR, &["node/status"]).await;
    for name in &human {
        let reply = rig
            .send(&browser(&format!("/v1/{name}"), &session, "{}"))
            .await;
        refused(&reply, 403, "human-action-required");
        assert_eq!(consent_of(&reply), None, "{name} cannot be approved here");
    }
    // No page file asks the node for one. They appear only as terminal text.
    for asset in ASSETS.iter().filter(|asset| asset.mime == JS) {
        let text = std::str::from_utf8(asset.body).unwrap();
        for name in &human {
            for call in ["call('", "start('", "operation: '", "propose('"] {
                assert!(
                    !text.contains(&format!("{call}{name}'")),
                    "{} asks for {name}",
                    asset.path
                );
            }
        }
    }
    assert!(OPERATIONS.iter().all(|row| row.name != "mining/run"));
    // No remote mining row exists. The page's own routes take its confirmation.
    assert!(
        OPERATIONS
            .iter()
            .all(|row| !row.name.starts_with("mining/"))
    );
    for name in [
        "work/mining-start",
        "work/mining-stop",
        "wallet/new-account",
    ] {
        assert!(crate::local::page_actions::confirms(name), "{name}");
        let row = OPERATIONS.iter().find(|row| row.name == name).unwrap();
        assert!(!row.role.human_guarded(), "{name}");
    }
}

/// What Home, Settings and Jobs show, read through a browser.
#[tokio::test]
async fn home_truth() {
    let scope = [
        "chain/blocks",
        "jobs/list",
        "jobs/page",
        "jobs/read",
        "model/diff",
        "node/start-info",
        "node/status",
        "node/stop",
        "wallet/session-keys",
    ];
    let paying = Paying::new(&BOTH, &scope, [1, 1]);
    let rig = &paying.rig;
    let session = rig.sign_in_as(OPERATOR, &scope).await;
    let other = rig.sign_in_as(ASSISTANT, &scope).await;
    let call = async |by: &Browser, operation: &str, body: Value| {
        rig.send(&browser(&format!("/v1/{operation}"), by, &body.to_string()))
            .await
    };

    // Both counters, both work totals and every trust field.
    let status = accepted(&call(&session, "node/status", json!({})).await);
    let top = paying.head();
    assert_eq!(status["head"]["height"], top.height.to_string());
    assert_eq!(status["improvements"], "0");
    assert_ne!(status["head"]["height"], status["improvements"]);
    assert_eq!(status["claimed_work"], status["verified_work"]);
    assert_eq!(status["checkpoint"], Value::Null);
    assert_eq!(status["skipped"], json!(["all-item-score-audit"]));
    for field in ["mode", "trust", "prepared", "key_height"] {
        assert!(status["work"].get(field).is_some(), "work.{field}");
    }
    assert!(status["scoring"]["backend"].is_string(), "{status}");
    assert_eq!(status["sources"], json!([]));
    let start = accepted(&call(&session, "node/start-info", json!({})).await);
    assert_eq!(start["kind"], status["kind"]);

    // A record handed out by reference can be read back while its block is
    // reversible, and only by the principal that asked for it.
    let account = json!({ "account": hex(paying.agent.account) });
    let keys = accepted(&call(&session, "wallet/session-keys", account).await);
    let key = keys["items"][0].clone();
    assert_eq!(key["type"], "SessionRecord");
    let length: u32 = key["bytes"].as_str().unwrap().parse().unwrap();
    let read = json!({"id":key["id"],"offset":"0","length":length});
    for blocks in [0, 24] {
        for _ in 0..blocks {
            paying.mine();
        }
        let raw = accepted(&call(&session, "jobs/read", read.clone()).await);
        let raw = URL_SAFE_NO_PAD.decode(raw.as_str().unwrap()).unwrap();
        assert_eq!(raw.len(), length as usize);
        let id = nacre_codec::h(nacre_codec::HashContext::StateValue, &raw);
        assert_eq!(key["id"], hex(id));
    }
    refused(
        &call(&other, "jobs/read", read.clone()).await,
        404,
        "not-found",
    );
    paying.mine();
    refused(&call(&session, "jobs/read", read).await, 404, "not-found");
    let top = paying.head();

    // 39 blocks, the changed fields and one history row are 41 rows.
    let diff = json!({"from":{"height":"1"},"to":{"height":"40"}});
    let job = accepted(&call(&session, "model/diff", diff.clone()).await);
    let page = |cursor: &Value| match cursor {
        Value::Null => json!({ "job_id": job["job_id"] }),
        cursor => json!({"job_id":job["job_id"],"cursor":cursor}),
    };
    let mut sizes = Vec::new();
    let mut cursors = vec![Value::Null];
    loop {
        let rows = accepted(&call(&session, "jobs/page", page(cursors.last().unwrap())).await);
        sizes.push(rows["items"].as_array().unwrap().len());
        if rows["next_cursor"].is_null() {
            break;
        }
        cursors.push(rows["next_cursor"].clone());
    }
    assert_eq!(sizes, [20, 20, 1]);

    // Another principal sees neither the job nor its cursor.
    let list = accepted(&call(&other, "jobs/list", json!({})).await);
    assert_eq!(list["items"], json!([]));
    let foreign = call(&other, "jobs/page", page(&cursors[1])).await;
    refused(&foreign, 404, "not-found");
    let own = accepted(&call(&other, "model/diff", diff).await);
    let mixed = json!({"job_id":own["job_id"],"cursor":cursors[1]});
    refused(&call(&other, "jobs/page", mixed).await, 409, "stale-cursor");

    // A cursor into a replaced branch is stale, and the first page still loads.
    let newest = json!({"source":{"head":true}});
    let first = accepted(&call(&session, "chain/blocks", newest.clone()).await);
    rig.admission
        .update(|_, node| {
            let fork = {
                let pin = node.0.read(Select::Head).unwrap();
                pin.ancestor(top.height - 2).unwrap().block_id
            };
            let mut parent = fork;
            for _ in 0..4 {
                parent = node.0.stage_fixture_payment(parent, paying.payee).unwrap();
            }
            node.0.follow([]).unwrap();
            assert_eq!(head(node).block_id, parent);
        })
        .unwrap();
    let next = json!({"source":{"head":true},"cursor":first["next_cursor"]});
    refused(
        &call(&session, "chain/blocks", next).await,
        409,
        "stale-cursor",
    );
    accepted(&call(&session, "chain/blocks", newest).await);

    // Stopping over open work is busy, first without a deadline, then with it.
    let id = [1; 32];
    rig.admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let exam = Enrollment {
                id,
                submission: [11; 32],
                kind: Kind::Exam,
                at: pin.at(),
            };
            node.5
                .prepare("operator", &pin, exam, None, b"private exam opening")
                .unwrap();
        })
        .unwrap();
    let busy = |reply: &str| {
        refused(reply, 409, "busy");
        let body: Value = serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap();
        body["error"]["deadline"].clone()
    };
    let deadline = busy(&call(&session, "node/stop", json!({})).await);
    assert_eq!(deadline, Value::Null);
    let status = accepted(&call(&session, "node/status", json!({})).await);
    assert_eq!(status["pending"], Value::Null);
    assert!(
        status["warning"]
            .as_str()
            .unwrap()
            .contains("Protected work remains pending")
    );
    let assigned = rig
        .admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let window = Assignment {
                at: pin.at(),
                deadline: pin.trial(pin.at().height).unwrap(),
            };
            node.5
                .observe("operator", &pin, id, Observation::Assigned(window))
                .unwrap();
            let value = codec::encode_error(Code::Busy, Some(&deadline_value(window.deadline)));
            serde_json::from_slice::<Value>(&value.unwrap()).unwrap()["error"]["deadline"].clone()
        })
        .unwrap();
    assert!(assigned["last"].is_string(), "{assigned}");
    let deadline = busy(&call(&session, "node/stop", json!({})).await);
    assert_eq!(deadline, assigned);
    let status = accepted(&call(&session, "node/status", json!({})).await);
    assert_eq!(status["pending"], assigned);
}
