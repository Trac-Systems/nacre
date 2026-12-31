//! The page's own actions: a new account and the host miner. Each answers
//! only the dashboard's own session and takes the page's confirmation.

use std::sync::mpsc::Receiver;

use super::*;
use crate::local::miner::{self, Order, Setup};

const NEW: &str = "/v1/wallet/new-account";
const START: &str = "/v1/work/mining-start";
const STOP: &str = "/v1/work/mining-stop";
const SETUP: &str = "/v1/work/mining-setup";
const PAGE: &[&str] = &[
    "wallet/accounts",
    "wallet/new-account",
    "wallet/watch-add",
    "work/mining-setup",
    "work/mining-start",
    "work/mining-stop",
];

fn confirmation(reply: &str) -> String {
    reply
        .split_once("\r\n\r\n")
        .unwrap()
        .0
        .lines()
        .find_map(|line| line.strip_prefix("X-Nacre-Consent: "))
        .expect("a confirmation")
        .to_owned()
}

fn confirmed(path: &str, session: &Browser, consent: &str, body: &str) -> String {
    browser(path, session, body).replace(
        "X-Nacre-CSRF:",
        &format!("X-Nacre-Consent: {consent}\r\nX-Nacre-CSRF:"),
    )
}

fn bearer(path: &str, handle: &str, body: &str) -> String {
    post(path, &format!("Authorization: Bearer {handle}\r\n"), body)
}

impl Rig {
    /// Both steps: the first only checks the request and hands out the
    /// confirmation, the second runs it.
    async fn confirm(&self, session: &Browser, path: &str, body: &str) -> Value {
        let reply = self.send(&browser(path, session, body)).await;
        refused(&reply, 403, "human-action-required");
        let consent = confirmation(&reply);
        accepted(&self.send(&confirmed(path, session, &consent, body)).await)
    }

    /// Page orders on the fixture's config root for the data directory
    /// [`DATA`], read here instead of starting a miner.
    fn orders(&self) -> (Root, Receiver<Order>) {
        let config = Root::test_approved(&self.tree.0.join("config"));
        let orders = self
            .admission
            .update(|_, node| node.22.take_orders(config.clone(), DATA))
            .unwrap();
        (config, orders)
    }
}

/// The data directory identity the page's orders are bound to here.
const DATA: [u8; 32] = [4; 32];

fn no_confirmation(reply: &str) {
    let head = reply.split_once("\r\n\r\n").unwrap().0;
    assert!(!head.contains("X-Nacre-Consent"), "{reply}");
}

fn hex(hash: [u8; 32]) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

/// A bearer caller, MCP and the CLI included, cannot tell that the routes
/// exist, even with them in its grant. A session without them in its own
/// grant is refused, and a forged session is not one.
#[tokio::test]
async fn the_page_actions_answer_only_the_page_session() {
    let rig = Rig::new(PAGE).await;
    let grant = |client: &str| {
        json!({"principal":"operator","client":client,"network":rig.at.network,
               "fork":rig.at.fork,"operations":PAGE})
    };
    let policy = json!({"version":1,"grants":[grant("dashboard"), grant("cli"), grant("mcp")]});
    rig.admission
        .replace_grant_policy(policy.to_string().as_bytes())
        .unwrap();
    let body = json!({"payout": hex([5; 32]), "threads": 1}).to_string();
    for client in [Client::Cli, Client::Mcp, Client::Dashboard] {
        let handle = rig.attach(
            Invoker {
                principal: "operator",
                client,
            },
            PAGE,
        );
        for (path, body) in [
            (START, body.as_str()),
            (STOP, "{}"),
            (SETUP, "{}"),
            (NEW, r#"{"password":"x"}"#),
        ] {
            refused(
                &rig.send(&bearer(path, &handle, body)).await,
                404,
                "not-found",
            );
        }
    }
    let narrow = rig.sign_in_as(OPERATOR, &["wallet/accounts"]).await;
    for (path, body) in [(START, body.as_str()), (NEW, r#"{"password":"x"}"#)] {
        let reply = rig.send(&browser(path, &narrow, body)).await;
        refused(&reply, 403, "permission-denied");
    }
    let forged = Browser {
        id: narrow.id.clone(),
        cookie: "0".repeat(narrow.cookie.len()),
        csrf: narrow.csrf.clone(),
    };
    refused(
        &rig.send(&browser(START, &forged, &body)).await,
        401,
        "unauthenticated",
    );
}

/// Start and stop persist in the host mining file and reach the miner's
/// control. Bad threads and an account the node does not list are refused
/// before the page asks for a confirmation.
#[tokio::test]
async fn mining_starts_and_stops_from_the_page() {
    let rig = Rig::new(PAGE).await;
    let session = rig.sign_in_as(OPERATOR, PAGE).await;
    let (config, orders) = rig.orders();
    let payout = hex([5; 32]);
    let start = |threads: u64| json!({"payout": payout, "threads": threads}).to_string();

    // Nothing set yet.
    let shown = accepted(&rig.send(&browser(SETUP, &session, "{}")).await);
    assert_eq!(
        (
            &shown["payout"],
            &shown["start"],
            &shown["running"],
            &shown["available"]
        ),
        (&Value::Null, &json!(false), &json!(false), &json!(true))
    );
    let cores = shown["cores"].as_u64().unwrap();
    assert_eq!(cores, u64::try_from(miner::workers().get()).unwrap());
    assert_eq!(shown["default_threads"], json!((cores / 2).max(1)));

    // The payout must be an account this node lists.
    let reply = rig.send(&browser(START, &session, &start(1))).await;
    refused(&reply, 404, "not-found");
    let watched = json!({"account": payout, "label": "Miner"}).to_string();
    accepted(
        &rig.send(&browser("/v1/wallet/watch-add", &session, &watched))
            .await,
    );
    // Zero threads and more than the cores are refused without a confirmation.
    for threads in [0, cores + 1] {
        let reply = rig.send(&browser(START, &session, &start(threads))).await;
        refused(&reply, 409, "limit-exceeded");
    }
    assert!(orders.try_recv().is_err());
    assert!(Setup::read(&config).unwrap().is_none());

    // Without the confirmation nothing changes.
    let reply = rig.send(&browser(START, &session, &start(1))).await;
    refused(&reply, 403, "human-action-required");
    assert!(orders.try_recv().is_err());
    assert!(Setup::read(&config).unwrap().is_none());
    let consent = confirmation(&reply);
    // A changed request does not take the confirmation.
    let changed = rig
        .send(&confirmed(START, &session, &consent, &start(cores)))
        .await;
    refused(&changed, 409, "stale-reference");
    assert!(orders.try_recv().is_err());

    assert_eq!(
        rig.confirm(&session, START, &start(1)).await["accepted"],
        true
    );
    let Ok(Order::Start(chosen, threads)) = orders.try_recv() else {
        panic!("a start order");
    };
    assert_eq!(
        (chosen.payout, chosen.grant, threads.get()),
        ([5; 32], None, 1)
    );
    // The file a restart reads, in the shape `mining run` reads.
    let saved = Setup::read(&config).unwrap().unwrap();
    assert_eq!(
        (saved.payout, saved.threads, saved.start, saved.data),
        ([5; 32], Some(1), true, Some(DATA))
    );
    let shown = accepted(&rig.send(&browser(SETUP, &session, "{}")).await);
    assert_eq!(
        (&shown["payout"], &shown["threads"]),
        (&json!(payout), &json!(1))
    );
    assert_eq!(shown["start"], true);

    rig.confirm(&session, STOP, "{}").await;
    assert!(matches!(orders.try_recv(), Ok(Order::Stop)));
    let saved = Setup::read(&config).unwrap().unwrap();
    assert_eq!(
        (saved.payout, saved.threads, saved.start, saved.data),
        ([5; 32], Some(1), false, Some(DATA))
    );
}

/// A node with a training payout mines from the page too: the setup read
/// offers the start, the start reaches the miner's control, and the page
/// then shows the saved start as starting. The training producer waits
/// while that miner runs.
#[tokio::test]
async fn a_node_with_a_training_payout_starts_its_miner_from_the_page() {
    let rig = Rig::new(PAGE).await;
    rig.admission
        .update(|_, node| node.13.set_payout(Some([9; 32])))
        .unwrap();
    let session = rig.sign_in_as(OPERATOR, PAGE).await;
    let setup = || async { accepted(&rig.send(&browser(SETUP, &session, "{}")).await) };
    // Without page control, as under a foreground `mining run`, the page
    // has no start to offer and says why.
    let shown = setup().await;
    assert_eq!(
        (&shown["available"], &shown["state"]),
        (&json!(false), &json!("mining-run"))
    );
    let (config, orders) = rig.orders();
    let shown = setup().await;
    assert_eq!(
        (&shown["available"], &shown["state"], &shown["running"]),
        (&json!(true), &json!("startable"), &json!(false))
    );
    let payout = hex([5; 32]);
    let watched = json!({"account": payout, "label": "Miner"}).to_string();
    accepted(
        &rig.send(&browser("/v1/wallet/watch-add", &session, &watched))
            .await,
    );
    let body = json!({"payout": payout, "threads": 1}).to_string();
    assert_eq!(rig.confirm(&session, START, &body).await["accepted"], true);
    let Ok(Order::Start(chosen, threads)) = orders.try_recv() else {
        panic!("a start order");
    };
    // The miner mines for its own payout, not the training payout.
    assert_eq!((chosen.payout, threads.get()), ([5; 32], 1));
    assert!(Setup::read(&config).unwrap().unwrap().start);
    let shown = setup().await;
    assert_eq!(
        (&shown["start"], &shown["state"], &shown["payout"]),
        (&json!(true), &json!("starting"), &json!(payout))
    );
    rig.confirm(&session, STOP, "{}").await;
    assert!(matches!(orders.try_recv(), Ok(Order::Stop)));
    assert_eq!(setup().await["state"], "startable");
}

/// A host mining file that cannot be read as written refuses every start,
/// so the page offers none: the setup read keeps the error as its problem
/// and shows the miner stopped. A start is refused the same way.
#[tokio::test]
async fn an_invalid_mining_file_offers_no_start() {
    let rig = Rig::new(PAGE).await;
    let session = rig.sign_in_as(OPERATOR, PAGE).await;
    let (config, orders) = rig.orders();
    let payout = hex([5; 32]);
    let watched = json!({"account": payout, "label": "Miner"}).to_string();
    accepted(
        &rig.send(&browser("/v1/wallet/watch-add", &session, &watched))
            .await,
    );
    // Otherwise valid, with zero search threads.
    let zero = json!({"version":1,"payout":payout,"threads":0,"start":false,"data":hex(DATA)});
    crate::local::private::replace_durable(&config, miner::CONFIG, zero.to_string().as_bytes())
        .unwrap();
    let shown = accepted(&rig.send(&browser(SETUP, &session, "{}")).await);
    assert_eq!(
        (
            &shown["available"],
            &shown["state"],
            &shown["problem"],
            &shown["blocked"],
            &shown["running"]
        ),
        (
            &json!(true),
            &json!("stopped"),
            &json!("permission-denied"),
            &json!(true),
            &json!(false)
        )
    );
    let body = json!({"payout": payout, "threads": 1}).to_string();
    let reply = rig.send(&browser(START, &session, &body)).await;
    no_confirmation(&reply);
    refused(&reply, 403, "permission-denied");
    assert!(orders.try_recv().is_err());

    // A valid file offers the start again.
    let one = json!({"version":1,"payout":payout,"threads":1,"start":false,"data":hex(DATA)});
    crate::local::private::replace_durable(&config, miner::CONFIG, one.to_string().as_bytes())
        .unwrap();
    let shown = accepted(&rig.send(&browser(SETUP, &session, "{}")).await);
    assert_eq!(
        (&shown["state"], &shown["problem"], &shown["blocked"]),
        (&json!("startable"), &Value::Null, &json!(false))
    );
}

/// A start saved for another data directory under the same home is not a
/// start of this node: the page shows mining off until a new start here.
#[tokio::test]
async fn a_start_saved_for_another_data_directory_shows_off() {
    let rig = Rig::new(PAGE).await;
    let session = rig.sign_in_as(OPERATOR, PAGE).await;
    let (config, orders) = rig.orders();
    let elsewhere = Setup {
        payout: [5; 32],
        grant: None,
        isolated: false,
        threads: Some(1),
        start: true,
        data: Some([8; 32]),
    };
    crate::local::private::replace_durable(&config, miner::CONFIG, &elsewhere.encode().unwrap())
        .unwrap();
    let shown = accepted(&rig.send(&browser(SETUP, &session, "{}")).await);
    assert_eq!(
        (&shown["payout"], &shown["start"]),
        (&json!(hex([5; 32])), &json!(false))
    );
    // A confirmed start here binds the file to this directory.
    let watched = json!({"account": hex([5; 32]), "label": "Miner"}).to_string();
    accepted(
        &rig.send(&browser("/v1/wallet/watch-add", &session, &watched))
            .await,
    );
    let body = json!({"payout": hex([5; 32]), "threads": 1}).to_string();
    rig.confirm(&session, START, &body).await;
    assert!(matches!(orders.try_recv(), Ok(Order::Start(..))));
    assert_eq!(Setup::read(&config).unwrap().unwrap().data, Some(DATA));
    let shown = accepted(&rig.send(&browser(SETUP, &session, "{}")).await);
    assert_eq!(shown["start"], true);
}

/// A file that mines without peers is a private network's. The fixture is
/// one, so a page start there keeps that choice through the same network
/// check that refuses it on a public network.
#[tokio::test]
async fn a_private_node_keeps_a_start_without_peers() {
    let rig = Rig::new(PAGE).await;
    assert!(
        rig.at.network >= 4,
        "the fixture network {}",
        rig.at.network
    );
    let session = rig.sign_in_as(OPERATOR, PAGE).await;
    let (config, orders) = rig.orders();
    let private = Setup {
        payout: [6; 32],
        grant: None,
        isolated: true,
        threads: None,
        start: false,
        data: None,
    };
    let bytes = private.encode().unwrap();
    crate::local::private::replace_durable(&config, miner::CONFIG, &bytes).unwrap();
    let watched = json!({"account": hex([5; 32]), "label": "Miner"}).to_string();
    accepted(
        &rig.send(&browser("/v1/wallet/watch-add", &session, &watched))
            .await,
    );
    let body = json!({"payout": hex([5; 32]), "threads": 1}).to_string();
    rig.confirm(&session, START, &body).await;
    let Ok(Order::Start(chosen, _)) = orders.try_recv() else {
        panic!("a start order");
    };
    assert!(chosen.isolated);
    let saved = Setup::read(&config).unwrap().unwrap();
    assert_eq!(
        (saved.payout, saved.isolated, saved.start),
        ([5; 32], true, true)
    );
}

/// Stop and the setup read pin no chain state, so they hold while
/// finality is stopped and the head cannot be read.
#[tokio::test]
async fn stop_and_setup_read_no_chain_state() {
    use crate::local::{
        admit::{Attempt, Check, Identity, Policy},
        grants::GrantId,
        head::Intent,
    };

    let rig = Rig::new(PAGE).await;
    let identity = Identity::<()>::Scoped {
        invoking: Invoker {
            principal: "operator",
            client: Client::Dashboard,
        },
        handle: GrantId::from_wire("page"),
    };
    let input = crate::local::codec::Value::Object(Default::default());
    let net = nacre_crypto::Net::new(rig.at.network, rig.at.fork).unwrap();
    let intent = |operation: &'static str| {
        rig.admission
            .update(|_, node| {
                let check = Check::<(), Intent> {
                    browser: true,
                    identity: &identity,
                    operation,
                    action_tag: None,
                    training_tag: None,
                    net,
                    input: &input,
                    attempt: Attempt::Read,
                    budget: None,
                    pinned: None,
                };
                if operation == "work/mining-stop" {
                    node.local_control(&check)
                } else {
                    node.read(&check).map(Some)
                }
            })
            .unwrap()
    };
    assert!(matches!(intent("work/mining-stop"), Ok(Some(Intent::Page))));
    assert!(matches!(
        intent("work/mining-setup"),
        Ok(Some(Intent::Page))
    ));
}

/// The node makes the account in its own keys directory. The page gets the
/// recovery phrase of a new wallet once, then lists the account. A second
/// account comes from the same wallet and brings no phrase.
#[tokio::test]
async fn an_account_is_made_on_the_page() {
    let rig = Rig::new(PAGE).await;
    let session = rig.sign_in_as(OPERATOR, PAGE).await;
    let accounts = || async {
        let page = accepted(
            &rig.send(&browser("/v1/wallet/accounts", &session, "{}"))
                .await,
        );
        page["items"].as_array().unwrap().clone()
    };
    assert!(accounts().await.is_empty());
    let reply = rig
        .send(&browser(NEW, &session, r#"{"password":""}"#))
        .await;
    refused(&reply, 400, "invalid-argument");
    // A new wallet's password the terminal cannot type is refused before
    // the confirmation, and no wallet is made.
    for typed in ["with\ttab", "with\u{7f}del", "with\u{1b}escape"] {
        let body = json!({"password": typed}).to_string();
        let reply = rig.send(&browser(NEW, &session, &body)).await;
        refused(&reply, 400, "invalid-argument");
        no_confirmation(&reply);
    }
    assert!(!rig.tree.0.join("data/keys/wallet.nbe").exists());

    let body = json!({"label": "Savings", "password": "a long page password"}).to_string();
    let made = rig.confirm(&session, NEW, &body).await;
    let words = made["phrase"].as_str().unwrap().split(' ').count();
    assert!(words >= 12, "{words} words");
    let account = made["account"]["account"].as_str().unwrap().to_owned();
    assert_eq!(made["account"]["watch_only"], false);
    assert_eq!(made["account"]["label"], "Savings");
    let listed = accounts().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["account"], account);
    assert_eq!(listed[0]["watch_only"], false);
    // The wallet file is in the private keys directory, owner only.
    let keys = rig.tree.0.join("data/keys");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&keys).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }
    assert!(keys.join("wallet.nbe").is_file());

    // The next account needs the same password and shows no phrase.
    let wrong = json!({"label": "Other", "password": "not it"}).to_string();
    let reply = rig.send(&browser(NEW, &session, &wrong)).await;
    let consent = confirmation(&reply);
    let reply = rig.send(&confirmed(NEW, &session, &consent, &wrong)).await;
    assert!(!reply.starts_with("HTTP/1.1 200 "), "{reply}");
    let body = json!({"label": "Second", "password": "a long page password"}).to_string();
    let second = rig.confirm(&session, NEW, &body).await;
    assert_eq!(second["phrase"], Value::Null);
    assert_ne!(second["account"]["account"], json!(account));
    assert_eq!(accounts().await.len(), 2);
}

/// The control thread runs a real host miner beside the node and stops it
/// again. Without a transport the miner waits instead of searching.
#[tokio::test]
async fn the_control_thread_starts_and_stops_the_miner() {
    use std::{num::NonZeroUsize, thread::sleep, time::Duration};

    let rig = Rig::new(PAGE).await;
    let config = Root::test_approved(&rig.tree.0.join("config"));
    let control = miner::Controller::start(&rig.admission, None, config, (DATA, DATA), 64).unwrap();
    let state = || rig.admission.update(|_, node| node.22.running()).unwrap();
    let wait = |running: bool| {
        for _ in 0..600 {
            let (now, failure) = state();
            assert_eq!(failure, None, "the miner failed");
            if now == running {
                return;
            }
            sleep(Duration::from_millis(50));
        }
        panic!(
            "the miner is not {}",
            if running { "running" } else { "stopped" }
        );
    };
    assert_eq!(state(), (false, None));
    let setup = Setup {
        payout: [5; 32],
        grant: None,
        isolated: false,
        threads: Some(1),
        start: true,
        data: Some(DATA),
    };
    control.order(Order::Start(setup.config(), NonZeroUsize::MIN));
    wait(true);
    // A second start replaces the first one.
    control.order(Order::Start(setup.config(), NonZeroUsize::MIN));
    sleep(Duration::from_millis(200));
    wait(true);
    control.order(Order::Stop);
    wait(false);
    control.finish();
    assert_eq!(state(), (false, None));
}

/// The pickers read the whole account list, so the saved owned payout and a
/// new account past the first page stay selectable. A miner this page
/// started is stopped by its own switch, which also clears its restart: the
/// card offers the node stop only for a miner that is one program with it.
#[test]
fn the_page_lists_every_account_and_stops_its_miner_on_its_card() {
    let mining = include_str!("../views/mining.js");
    let wallet = include_str!("../views/wallet.js");
    for view in [mining, wallet, include_str!("../state.js")] {
        assert!(!view.contains("collect('wallet/accounts'"));
        assert!(view.contains("everything('wallet/accounts')"));
    }
    let lines: Vec<_> = mining
        .lines()
        .filter(|line| line.contains("stopNode"))
        .filter(|line| !line.trim_start().starts_with("import "))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert!(lines[0].contains("!status.paged"), "{}", lines[0]);
    assert!(mining.contains("paged: setup?.available === true"));
}
