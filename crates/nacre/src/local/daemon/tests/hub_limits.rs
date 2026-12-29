//! A restartable wallet session behind the real node policy for the hosted
//! limits matrix. The first launch funds a client, installs one
//! session key for a single recipient and approves it for both principals.
//! A relaunch on the same root reopens that chain, session and journal.

use nacre_codec::{Encode, List, SortedSet};
use nacre_ledger::{AssetLimit, AuthorityAction, Outcome, SessionGrant, Signer};
use tokio::io::AsyncBufReadExt;

use super::*;
use crate::local::{
    fixture_daemon::event,
    human_tx::{
        op40::tests::{at_json, hex, write_session_file},
        pending,
        transaction_fixture::{Party, head, key, sign, submit, tx_units},
    },
};

const READY: &str = "hub-limits.ready";
const CLIENT: u8 = 40;
const RECIPIENT: u8 = 41;
const SESSION: u8 = 42;
/// The session key's gross native allowance per 144 blocks.
const RING: u128 = 50_000_000;
const PAID_BLOCKS: u32 = 64;

fn install(node: &mut Node, data: &Root, net: Net, client: &mut Party, recipient: Hash) {
    // Durable block pay, unlike the in-memory funding fixture, so a relaunch
    // replays the same chain. Both accounts mature after 25 blocks. Progress
    // events keep a loaded machine inside the launcher's readiness wait.
    let mut parent = head(node).block_id;
    for height in 0..PAID_BLOCKS {
        let payout = if height % 2 == 0 {
            client.account
        } else {
            recipient
        };
        parent = node.0.stage_fixture_payment(parent, payout).unwrap();
        if height % 8 == 7 {
            event(format_args!("staged {}", height + 1));
        }
    }
    node.0.follow([]).unwrap();
    let grant = SessionGrant {
        key: Box::new(key(SESSION).public_key().unwrap()),
        co_key: None,
        expiry_height: 10_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: RING,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(vec![recipient]).unwrap()),
        // Transfers (tag 0) only.
        actions: 1,
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    };
    let signed = {
        let pin = node.0.read(Select::Head).unwrap();
        let core = tx_units(
            net,
            client.participant(),
            Signer::Master,
            None,
            &[AuthorityAction::AddSessionKey(Box::new(grant)).encode_to_vec()],
            pin.at().height + 1,
            1_000_000,
        );
        sign(&pin, &core, &client.secret).unwrap().1
    };
    let receipt = submit(node, data, &signed, client.account);
    assert_eq!(receipt.outcome, Outcome::Success);
    client.landed();
}

pub(in crate::local) fn serve(root: &Path, principals: [Invoker<'_>; 3]) {
    let path = root.join("data");
    let config = Root::test_approved(&root.join("account/.nacre"));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    // A small storage deposit lets block pay fund the session key.
    let genesis =
        super::grant_fixture::short_definition_with(&path, &[(8, "state_deposit_per_byte", 1)])
            .0
            .genesis;
    let net = Net::new(genesis.network.id(), 0).unwrap();
    let mut client = Party::new(key(CLIENT));
    let recipient = Party::new(key(RECIPIENT)).account;
    let fresh = !root.join(READY).exists();
    if fresh {
        let grants = principals
            .iter()
            .zip([50u8, 60, 70])
            .map(|(invoker, grant)| {
                let grant = [grant; 32];
                json!({"principal":invoker.principal,"network":net.network_id(),
                    "fork":net.fork_id(),"account":client.account,"key_id":0,"grant":grant,
                    "requests":40,"fees":100_000_000u64,"spend":100_000_000u64,"expiry":10_000})
            })
            .collect::<Vec<_>>();
        let policy = json!({"version":1,"grants":grants}).to_string();
        write_session_file(&launcher, "policy.json", policy.as_bytes(), true);
        let name = format!("key-{}-0.seed", hex(client.account));
        write_session_file(&launcher, &name, &[[SESSION; 32], [2; 32]].concat(), false);
    }
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    if fresh {
        install(&mut node, data, net, &mut client, recipient);
        std::fs::write(root.join(READY), b"").unwrap();
    }
    let auth = Auth::start_locked(data, config, net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.20.provision(&mut journal, net).unwrap();
    let at = head(&node);
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    runtime().unwrap().block_on(async {
        let listeners = Listeners::bind(0, data, &path, &path).await.unwrap();
        event(
            json!({"tcp":listeners.tcp_addr().to_string(),"at":at_json(at),
            "client":hex(client.account),"recipient":hex(recipient),"ring":RING.to_string()}),
        );
        let commands = async {
            let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
            while let Some(command) = lines.next_line().await.unwrap() {
                assert_eq!(command, "queued", "unknown hub fixture command");
                let queued = admission
                    .update(|_, node| {
                        let pin = node.0.read(Select::Head).unwrap();
                        pending(data, &pin).unwrap().payments.len()
                    })
                    .unwrap();
                event(queued);
            }
        };
        let limit = listeners.connection_limit(None).unwrap();
        // The host peer path lets the real CLI and MCP select their grants.
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let serve = listeners.serve_host(limit, Arc::clone(&admission), shutdown);
        let (result, ()) = tokio::join!(serve, async {
            commands.await;
            stop.send(true).unwrap();
        });
        result.unwrap();
    });
}

const REVIEWED_READ: &str = "/v1/node/peers";
const READ_BODY: &[u8] = br#"{"limit":1}"#;

fn consent(launcher: &Launcher, net: Net, requests: u32) {
    crate::local::private::replace(
        launcher.config(),
        "hub.json",
        json!({"version":1,"consents":[{
            "client":"cli","principal":"operator","network":net.network_id(),"fork":net.fork_id(),
            "consent":"ab".repeat(32),"permissions":["localhost"],"requests":requests,
            "fees":0,"spend":0,"expiry":1000
        }]})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
}

async fn decision_request(
    admission: &Admission<Node>,
    bearer: &str,
    body: &[u8],
    decision: crate::local::auth::decision::Header<'_>,
    private: bool,
) -> serde_json::Value {
    let (client, server) = UnixStream::pair().unwrap();
    let peer = private.then(|| crate::local::auth::Peer::from_host_unix(&server).unwrap());
    let (reply, ()) = tokio::join!(
        connection::exchange_with_decision(
            client,
            "localhost",
            REVIEWED_READ,
            bearer,
            body,
            Some(decision),
        ),
        connection::serve_one(admission, server, "localhost", peer),
    );
    serde_json::from_slice(&reply.unwrap().body).unwrap()
}

async fn approve(
    admission: &Admission<Node>,
    launcher: &Launcher,
    bearer: &str,
    body: &[u8],
    deadline: u64,
) -> String {
    use crate::local::auth::{decision, unix_ms};

    let bootstrap = launcher.bootstrap_token().unwrap();
    let reply = decision_request(
        admission,
        bearer,
        body,
        decision::Header::Review(&bootstrap),
        true,
    )
    .await;
    let review: decision::Review = serde_json::from_value(reply).unwrap();
    decision::issue(
        launcher.config(),
        review.binding().unwrap(),
        deadline,
        unix_ms,
    )
    .unwrap()
}

#[tokio::test]
async fn decision_rejects_changed_body_or_consent() {
    use crate::local::auth::{
        decision::{self, Header},
        unix_ms,
    };

    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let scope = ["node/peers"];
    let admission = harness::daemon(&launcher, &scope);
    let net = admission.update(|auth, _| auth.active_net()).unwrap();
    consent(&launcher, net, 4);
    let bearer = harness::attach(&admission, &launcher, &scope).await;
    let deadline = || decision::expires(unix_ms().unwrap()).unwrap();

    let denied = request(&admission, REVIEWED_READ, &bearer, READ_BODY).await;
    assert_eq!(denied["error"]["code"], "human-action-required");
    let fake_review = decision_request(
        &admission,
        &bearer,
        READ_BODY,
        Header::Review(&bearer),
        true,
    )
    .await;
    assert_eq!(fake_review["error"]["code"], "unauthenticated");
    let bootstrap = launcher.bootstrap_token().unwrap();
    let public_review = decision_request(
        &admission,
        &bearer,
        READ_BODY,
        Header::Review(&bootstrap),
        false,
    )
    .await;
    assert_eq!(public_review["error"]["code"], "unauthenticated");

    let edited = approve(&admission, &launcher, &bearer, READ_BODY, deadline()).await;
    for body in [br#"{"limit":2}"#.as_slice(), READ_BODY] {
        let reply = decision_request(&admission, &bearer, body, Header::Use(&edited), true).await;
        assert_eq!(reply["error"]["code"], "stale-reference");
    }

    let narrowed = approve(&admission, &launcher, &bearer, READ_BODY, deadline()).await;
    consent(&launcher, net, 3);
    let reply =
        decision_request(&admission, &bearer, READ_BODY, Header::Use(&narrowed), true).await;
    assert_eq!(reply["error"]["code"], "stale-reference");
    consent(&launcher, net, 4);
    let reply =
        decision_request(&admission, &bearer, READ_BODY, Header::Use(&narrowed), true).await;
    assert_eq!(reply["error"]["code"], "stale-reference");

    let cancelled = approve(&admission, &launcher, &bearer, READ_BODY, deadline()).await;
    decision::cancel(launcher.config(), &cancelled).unwrap();
    let reply = decision_request(
        &admission,
        &bearer,
        READ_BODY,
        Header::Use(&cancelled),
        true,
    )
    .await;
    assert_eq!(reply["error"]["code"], "stale-reference");

    let expires = deadline();
    let expired = approve(&admission, &launcher, &bearer, READ_BODY, expires).await;
    admission
        .auth_control(|auth| auth.set_test_clock(move || expires))
        .unwrap();
    let bearer = harness::attach(&admission, &launcher, &scope).await;
    let reply = decision_request(&admission, &bearer, READ_BODY, Header::Use(&expired), true).await;
    assert_eq!(reply["error"]["code"], "stale-reference");
}

#[tokio::test]
async fn approval_cannot_replay_after_restart() {
    use crate::local::auth::{
        decision::{self, Header},
        unix_ms,
    };

    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let scope = ["node/peers"];
    let admission = harness::daemon(&launcher, &scope);
    let net = admission.update(|auth, _| auth.active_net()).unwrap();
    consent(&launcher, net, 4);
    let bearer = harness::attach(&admission, &launcher, &scope).await;
    let deadline = decision::expires(unix_ms().unwrap()).unwrap();
    let used = approve(&admission, &launcher, &bearer, READ_BODY, deadline).await;
    let raced = approve(&admission, &launcher, &bearer, READ_BODY, deadline).await;
    let pending = approve(&admission, &launcher, &bearer, READ_BODY, deadline).await;

    let reattached = harness::attach(&admission, &launcher, &scope).await;
    let outcome = decision_request(
        &admission,
        &reattached,
        br#"{ "limit": 1 }"#,
        Header::Use(&used),
        false,
    )
    .await;
    assert_eq!(outcome["ok"], true);
    // Two concurrent uses of one decision run once.
    let (first, second) = tokio::join!(
        decision_request(
            &admission,
            &reattached,
            READ_BODY,
            Header::Use(&raced),
            true
        ),
        decision_request(
            &admission,
            &reattached,
            READ_BODY,
            Header::Use(&raced),
            true
        ),
    );
    let (allowed, refused) = if first["ok"] == true {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(allowed["ok"], true);
    assert_eq!(refused["error"]["code"], "stale-reference");
    drop(admission);

    // A restart invalidates the used decisions and the unused one alike.
    let admission = harness::daemon(&launcher, &scope);
    let fresh = harness::attach(&admission, &launcher, &scope).await;
    for reference in [&used, &raced, &pending] {
        let replay =
            decision_request(&admission, &fresh, READ_BODY, Header::Use(reference), true).await;
        assert_eq!(replay["error"]["code"], "stale-reference");
    }
    // The same request needs a fresh review on the new instance.
    let renewed = approve(&admission, &launcher, &fresh, READ_BODY, deadline).await;
    let outcome =
        decision_request(&admission, &fresh, READ_BODY, Header::Use(&renewed), true).await;
    assert_eq!(outcome["ok"], true);
}
