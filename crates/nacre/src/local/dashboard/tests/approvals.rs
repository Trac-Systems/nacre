//! Waiting reviews of agent requests, decided once through the dashboard's
//! own browser session (spec 16, admission and the browser review).

use super::{cards::Paying, *};
use crate::local::{
    daemon::tests::{fixture, reopen_daemon},
    fixture_daemon::fixture::{copy_node_catalog, copy_tokenizer},
    human_tx::op39::tests::{Party, key},
};

const AGENT: Invoker<'static> = Invoker {
    principal: "agent",
    client: Client::Mcp,
};
const READ: &str = "/v1/node/peers";
/// The page's grant: the four routes and one read. Its roles are R and L.
const PAGE: [&str; 5] = [
    "approval/approve",
    "approval/deny",
    "approval/list",
    "approval/show",
    "node/status",
];
const ROUTES: [&str; 4] = [
    "approval/approve",
    "approval/deny",
    "approval/list",
    "approval/show",
];

fn limit(count: u32) -> String {
    json!({ "limit": count }).to_string()
}

impl Rig {
    /// A dashboard grant for `operator` and an MCP grant for one agent.
    fn approve_agent(&self, page: &[&str], principal: &str, agent: &[&str]) {
        let grant = |principal: &str, client: &str, operations: &[&str]| {
            json!({"principal":principal,"client":client,"network":self.at.network,
                   "fork":self.at.fork,"operations":operations})
        };
        let policy = json!({"version":1,"grants":[
            grant("operator", "dashboard", page), grant(principal, "mcp", agent),
        ]});
        self.admission
            .replace_grant_policy(policy.to_string().as_bytes())
            .unwrap();
    }

    async fn reviews(&self, session: &Browser) -> Vec<Value> {
        let page = accepted(
            &self
                .send(&browser("/v1/approval/list", session, &limit(100)))
                .await,
        );
        assert_eq!(page["next_cursor"], Value::Null);
        page["items"].as_array().unwrap().clone()
    }

    /// The one review the page sees in `state`.
    async fn only(&self, session: &Browser, state: &str) -> Value {
        let items: Vec<_> = self
            .reviews(session)
            .await
            .into_iter()
            .filter(|item| item["state"] == state)
            .collect();
        assert_eq!(items.len(), 1, "{items:?}");
        items[0].clone()
    }

    /// Both steps of a decision: the first only checks it and hands out the
    /// confirmation, the second sends it.
    async fn decide(&self, session: &Browser, operation: &str, body: &str) -> Value {
        let path = format!("/v1/{operation}");
        let reply = self.send(&browser(&path, session, body)).await;
        refused(&reply, 403, "human-action-required");
        let consent = confirmation(&reply).expect("a confirmation for the decision");
        accepted(&self.send(&confirmed(&path, session, &consent, body)).await)
    }

    async fn approve_review(&self, session: &Browser, id: &str) -> String {
        let shown = self.show(session, id).await;
        let body = json!({ "id": id, "terms": shown["terms"] }).to_string();
        let decision = self.decide(session, "approval/approve", &body).await;
        decision["id"].as_str().unwrap().to_owned()
    }

    async fn show(&self, session: &Browser, id: &str) -> Value {
        let body = json!({ "id": id }).to_string();
        accepted(
            &self
                .send(&browser("/v1/approval/show", session, &body))
                .await,
        )
    }
}

fn confirmation(reply: &str) -> Option<String> {
    head_of(reply)
        .lines()
        .find_map(|line| line.strip_prefix("X-Nacre-Consent: "))
        .map(str::to_owned)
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

fn decided(path: &str, handle: &str, reference: &str, body: &str) -> String {
    post(
        path,
        &format!("Authorization: Bearer {handle}\r\nX-Nacre-Decision: {reference}\r\n"),
        body,
    )
}

fn id_of(item: &Value) -> &str {
    item["id"].as_str().unwrap()
}

/// A node on the launcher's data directory, opened again after a stop.
fn reopened(tree: TempTree, launcher: &Launcher) -> Rig {
    let admission = reopen_daemon(launcher, &[]);
    let at = admission
        .update(|_, node| node.checked_head().unwrap())
        .unwrap();
    let rig = Rig {
        tree,
        admission: Arc::new(admission),
        at,
    };
    rig.approve_agent(&PAGE, "agent", &["node/peers"]);
    rig
}

fn restartable() -> (TempTree, Launcher) {
    let (tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    (tree, launcher)
}

/// A refused agent request waits on the page. One approval lets exactly that
/// request through once. A changed request spends it, and a denial ends it.
#[tokio::test]
async fn an_agent_request_waits_and_is_approved_once() {
    let rig = Rig::new(SCOPE).await;
    rig.approve_agent(&PAGE, "agent", &["node/peers", "wallet/stake"]);
    let session = rig.sign_in_as(OPERATOR, &PAGE).await;
    let (agent, _) = rig.attach_for(AGENT, &["node/peers", "wallet/stake"], 600);
    assert!(rig.reviews(&session).await.is_empty());

    // Unattended, the agent's read is refused and its review waits.
    let ask = bearer(READ, &agent, &limit(1));
    refused(&rig.send(&ask).await, 403, "human-action-required");
    let item = rig.only(&session, "pending").await;
    for (field, value) in [
        ("operation", json!("node/peers")),
        ("principal", json!("agent")),
        ("client", json!("mcp")),
        ("hosted", json!(false)),
        ("role", json!("R")),
        ("console", json!(false)),
        ("effect", json!("protected read")),
        ("amount", Value::Null),
    ] {
        assert_eq!(item[field], value, "{field}");
    }
    // Asking again keeps the same review, also on a fresh handle, as an MCP
    // client attaches one for each call.
    refused(&rig.send(&ask).await, 403, "human-action-required");
    assert_eq!(id_of(&rig.only(&session, "pending").await), id_of(&item));
    let (call, _) = rig.attach_for(AGENT, &["node/peers", "wallet/stake"], 60);
    let reply = rig.send(&bearer(READ, &call, &limit(1))).await;
    refused(&reply, 403, "human-action-required");
    assert_eq!(id_of(&rig.only(&session, "pending").await), id_of(&item));

    // The page reads the exact terms the node checked.
    let shown = rig.show(&session, id_of(&item)).await;
    assert_eq!(shown["review"]["actor"]["principal"], "agent");
    assert_eq!(shown["review"]["actor"]["client"], "mcp");
    assert_eq!(shown["review"]["terms"]["operation"], "node/peers");
    assert_eq!(shown["review"]["arguments"], json!({"limit": 1}));
    assert_eq!(shown["terms"].as_str().unwrap().len(), 64);
    assert_eq!(shown["console"], false);

    // Approving takes the page's confirmation, and other terms get none.
    let wrong = json!({ "id": id_of(&item), "terms": "ab".repeat(32) }).to_string();
    let reply = rig
        .send(&browser("/v1/approval/approve", &session, &wrong))
        .await;
    refused(&reply, 409, "stale-reference");
    assert_eq!(confirmation(&reply), None);
    let body = json!({ "id": id_of(&item), "terms": shown["terms"] }).to_string();
    let reply = rig
        .send(&browser("/v1/approval/approve", &session, &body))
        .await;
    let consent = confirmation(&reply).unwrap();
    // Without the confirmation nothing is approved.
    assert_eq!(rig.only(&session, "pending").await["id"], item["id"]);
    let decision = accepted(
        &rig.send(&confirmed(
            "/v1/approval/approve",
            &session,
            &consent,
            &body,
        ))
        .await,
    );
    let reference = decision["id"].as_str().unwrap();
    assert_eq!(rig.only(&session, "approved").await["id"], item["id"]);
    // The decision cannot be taken twice.
    let again = rig
        .send(&confirmed(
            "/v1/approval/approve",
            &session,
            &consent,
            &body,
        ))
        .await;
    refused(&again, 409, "stale-reference");

    // The exact retry runs once. A second one is refused.
    let retry = decided(READ, &agent, reference, &limit(1));
    accepted(&rig.send(&retry).await);
    refused(&rig.send(&retry).await, 409, "stale-reference");
    assert_eq!(rig.only(&session, "used").await["id"], item["id"]);

    // A changed field spends the approval and runs nothing.
    refused(
        &rig.send(&bearer(READ, &agent, &limit(2))).await,
        403,
        "human-action-required",
    );
    let changed = rig.only(&session, "pending").await;
    let reference = rig.approve_review(&session, id_of(&changed)).await;
    for body in [limit(3), limit(2)] {
        let reply = rig.send(&decided(READ, &agent, &reference, &body)).await;
        refused(&reply, 409, "stale-reference");
    }
    let spent = rig.only(&session, "stale").await;
    assert_eq!(
        (&spent["id"], &spent["reason"]),
        (&changed["id"], &json!("changed"))
    );

    // A denial ends the request. Its exact retry is cancelled, and the denial
    // also takes the page's confirmation.
    let ask = bearer(READ, &agent, &limit(4));
    refused(&rig.send(&ask).await, 403, "human-action-required");
    let denied = rig.only(&session, "pending").await;
    let body = json!({ "id": id_of(&denied) }).to_string();
    let decision = rig.decide(&session, "approval/deny", &body).await;
    assert_eq!(decision, json!({"accepted": true}));
    refused(&rig.send(&ask).await, 409, "cancelled");
    let (call, _) = rig.attach_for(AGENT, &["node/peers", "wallet/stake"], 60);
    let reply = rig.send(&bearer(READ, &call, &limit(4))).await;
    refused(&reply, 409, "cancelled");
    assert!(
        rig.reviews(&session)
            .await
            .iter()
            .all(|item| item["state"] != "pending")
    );
    refused(
        &rig.send(&browser("/v1/approval/show", &session, &body))
            .await,
        409,
        "stale-reference",
    );

    // A newer request of the same caller replaces its older review.
    refused(
        &rig.send(&bearer(READ, &agent, &limit(5))).await,
        403,
        "human-action-required",
    );
    let older = rig.only(&session, "pending").await;
    refused(
        &rig.send(&bearer(READ, &agent, &limit(6))).await,
        403,
        "human-action-required",
    );
    let newer = rig.only(&session, "pending").await;
    assert_ne!(older["id"], newer["id"]);
    let replaced = rig
        .reviews(&session)
        .await
        .into_iter()
        .find(|item| item["id"] == older["id"])
        .unwrap();
    assert_eq!(
        (&replaced["state"], &replaced["reason"]),
        (&json!("stale"), &json!("superseded"))
    );

    // A main-key operation never waits for the page: nothing can approve it here.
    let stake = json!({"submit": {}, "action": ""}).to_string();
    let reply = rig.send(&bearer("/v1/wallet/stake", &agent, &stake)).await;
    refused(&reply, 403, "human-action-required");
    assert_eq!(rig.only(&session, "pending").await["id"], newer["id"]);

    // Revoking the handle that asked ends its request, and any decision on it.
    let (revoked, revoked_id) = rig.attach_for(AGENT, &["node/peers"], 600);
    refused(
        &rig.send(&bearer(READ, &revoked, &limit(7))).await,
        403,
        "human-action-required",
    );
    let asked = rig.only(&session, "pending").await;
    assert_ne!(
        asked["id"], newer["id"],
        "the newer request replaced the older"
    );
    let reference = rig.approve_review(&session, id_of(&asked)).await;
    rig.control("/v1/auth/revoke", AGENT, &json!({ "id": revoked_id }));
    let ended: Vec<_> = rig
        .reviews(&session)
        .await
        .into_iter()
        .filter(|item| item["id"] == asked["id"])
        .collect();
    assert_eq!(
        (&ended[0]["state"], &ended[0]["reason"]),
        (&json!("stale"), &json!("changed-limits"))
    );
    let reply = rig
        .send(&decided(READ, &agent, &reference, &limit(7)))
        .await;
    refused(&reply, 409, "stale-reference");
}

/// Only the dashboard's own session reaches the routes. A bearer handle of
/// the page itself, an MCP handle granted them and a hosted session do not.
#[tokio::test]
async fn bearer_mcp_and_hosted_callers_cannot_decide() {
    let (tree, launcher) = restartable();
    let rig = reopened(tree, &launcher);
    let mut agent_scope = ROUTES.to_vec();
    agent_scope.push("node/peers");
    rig.approve_agent(&PAGE, "agent", &agent_scope);
    let session = rig.sign_in_as(OPERATOR, &PAGE).await;
    let (agent, _) = rig.attach_for(AGENT, &agent_scope, 600);
    refused(
        &rig.send(&bearer(READ, &agent, &limit(1))).await,
        403,
        "human-action-required",
    );
    let item = rig.only(&session, "pending").await;
    let shown = rig.show(&session, id_of(&item)).await;
    let page_bearer = rig.attach(OPERATOR, &PAGE);
    let bodies = [
        ("approval/list", limit(10)),
        ("approval/show", json!({ "id": id_of(&item) }).to_string()),
        (
            "approval/approve",
            json!({ "id": id_of(&item), "terms": shown["terms"] }).to_string(),
        ),
        ("approval/deny", json!({ "id": id_of(&item) }).to_string()),
    ];
    for handle in [&page_bearer, &agent] {
        for (operation, body) in &bodies {
            let path = format!("/v1/{operation}");
            refused(
                &rig.send(&bearer(&path, handle, body)).await,
                404,
                "not-found",
            );
            // A decision header changes nothing: the request cannot approve itself.
            let reply = rig
                .send(&decided(&path, handle, &"cd".repeat(32), body))
                .await;
            refused(&reply, 404, "not-found");
        }
    }
    // A handle without the routes in its grant is refused before that.
    let (narrow, _) = rig.attach_for(AGENT, &["node/peers"], 600);
    for (operation, body) in &bodies {
        let reply = rig
            .send(&bearer(&format!("/v1/{operation}"), &narrow, body))
            .await;
        refused(&reply, 403, "permission-denied");
    }
    assert_eq!(rig.only(&session, "pending").await["id"], item["id"]);

    // A session of the page under a host consent is hosted, so it cannot
    // decide or even list.
    crate::local::private::replace(
        launcher.config(),
        "hub.json",
        json!({"version":1,"consents":[{
            "client":"dashboard","principal":"operator","network":rig.at.network,"fork":rig.at.fork,
            "consent":"ab".repeat(32),"permissions":["localhost"],"requests":4,
            "fees":0,"spend":0,"expiry":1000
        }]})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let hosted = rig.sign_in_as(OPERATOR, &PAGE).await;
    for (operation, body) in &bodies {
        let reply = rig
            .send(&browser(&format!("/v1/{operation}"), &hosted, body))
            .await;
        refused(&reply, 403, "permission-denied");
        assert_eq!(confirmation(&reply), None);
    }
}

/// Reviews end with their two minutes, and a restart forgets every review
/// and every decision nobody used.
#[tokio::test]
async fn expiry_and_restart_end_reviews_and_decisions() {
    let (tree, launcher) = restartable();
    let rig = reopened(tree, &launcher);
    let time = rig.clock(1_000);
    let session = rig.sign_in_as(OPERATOR, &PAGE).await;
    let (agent, _) = rig.attach_for(AGENT, &["node/peers"], 600);

    // A request outlives the 60 second handle of the MCP call that carried
    // it, and the caller's next handle redeems the approval.
    let (call, _) = rig.attach_for(AGENT, &["node/peers"], 60);
    refused(
        &rig.send(&bearer(READ, &call, &limit(9))).await,
        403,
        "human-action-required",
    );
    let short = rig.only(&session, "pending").await;
    time.store(62_000, Ordering::Relaxed);
    assert_eq!(rig.only(&session, "pending").await["id"], short["id"]);
    let reference = rig.approve_review(&session, id_of(&short)).await;
    let (next, _) = rig.attach_for(AGENT, &["node/peers"], 60);
    accepted(&rig.send(&decided(READ, &next, &reference, &limit(9))).await);

    refused(
        &rig.send(&bearer(READ, &agent, &limit(1))).await,
        403,
        "human-action-required",
    );
    let item = rig.only(&session, "pending").await;
    assert_eq!(item["created_ms"], "62000");
    assert_eq!(item["expires_ms"], "182000");

    // After two minutes it cannot be approved.
    time.store(182_000, Ordering::Relaxed);
    assert_eq!(rig.only(&session, "expired").await["id"], item["id"]);
    let body = json!({ "id": id_of(&item), "terms": "ab".repeat(32) }).to_string();
    let reply = rig
        .send(&browser("/v1/approval/approve", &session, &body))
        .await;
    refused(&reply, 409, "stale-reference");
    assert_eq!(confirmation(&reply), None);

    // An approved decision ends at the same time.
    refused(
        &rig.send(&bearer(READ, &agent, &limit(2))).await,
        403,
        "human-action-required",
    );
    let late = rig.only(&session, "pending").await;
    let reference = rig.approve_review(&session, id_of(&late)).await;
    time.store(302_000, Ordering::Relaxed);
    let reply = rig
        .send(&decided(READ, &agent, &reference, &limit(2)))
        .await;
    refused(&reply, 409, "stale-reference");
    let ended = rig
        .reviews(&session)
        .await
        .into_iter()
        .find(|entry| entry["id"] == late["id"])
        .unwrap();
    assert_eq!(ended["state"], "expired");

    // A decision approved before a restart conveys nothing after it.
    time.store(303_000, Ordering::Relaxed);
    refused(
        &rig.send(&bearer(READ, &agent, &limit(3))).await,
        403,
        "human-action-required",
    );
    let before = rig.only(&session, "pending").await;
    let reference = rig.approve_review(&session, id_of(&before)).await;
    let (other, _) = rig.attach_for(AGENT, &["node/peers"], 600);
    refused(
        &rig.send(&bearer(READ, &other, &limit(4))).await,
        403,
        "human-action-required",
    );
    let Rig {
        tree, admission, ..
    } = rig;
    drop(admission);

    let rig = reopened(tree, &launcher);
    let session = rig.sign_in_as(OPERATOR, &PAGE).await;
    assert!(
        rig.reviews(&session).await.is_empty(),
        "a restart forgets every review"
    );
    let (agent, _) = rig.attach_for(AGENT, &["node/peers"], 600);
    let reply = rig
        .send(&decided(READ, &agent, &reference, &limit(3)))
        .await;
    refused(&reply, 409, "stale-reference");
    // The same request asks again, as a new review.
    refused(
        &rig.send(&bearer(READ, &agent, &limit(3))).await,
        403,
        "human-action-required",
    );
    assert_ne!(rig.only(&session, "pending").await["id"], before["id"]);
}

/// The page approves only what its own grant could do. A payment of an
/// agent needs the session role S: without it the page lists the request
/// with a note for the host console and cannot approve it.
#[tokio::test]
async fn a_request_above_the_page_role_needs_the_console() {
    const SEND: &str = "wallet/send";
    let paying = Paying::new(&["operator"], &PAGE, [1, 1]);
    let rig = &paying.rig;
    let mut page = PAGE.to_vec();
    page.push(SEND);
    page.sort_unstable();
    rig.approve_agent(&page, "assistant", &[SEND]);
    let narrow = rig.sign_in_as(OPERATOR, &PAGE).await;
    let paying_page = rig.sign_in_as(OPERATOR, &page).await;
    let assistant = Invoker {
        principal: "assistant",
        client: Client::Mcp,
    };
    let (agent, _) = rig.attach_for(assistant, &[SEND], 600);
    let payee = Party::new(key(61)).account;
    let body = paying.payment(payee, 200_000).to_string();
    let path = format!("/v1/{SEND}");
    refused(
        &rig.send(&bearer(&path, &agent, &body)).await,
        403,
        "human-action-required",
    );
    assert_eq!(paying.queued(), 0);

    let item = rig.only(&narrow, "pending").await;
    assert_eq!(
        (&item["role"], &item["console"]),
        (&json!("S"), &json!(true))
    );
    assert_eq!(item["effect"], "sign or queue a session transaction");
    let shown = rig.show(&narrow, id_of(&item)).await;
    assert_eq!(shown["console"], true);
    let approve = json!({ "id": id_of(&item), "terms": shown["terms"] }).to_string();
    let reply = rig
        .send(&browser("/v1/approval/approve", &narrow, &approve))
        .await;
    refused(&reply, 403, "permission-denied");
    assert_eq!(confirmation(&reply), None);
    assert_eq!(rig.only(&narrow, "pending").await["id"], item["id"]);

    // A session whose grant holds the payment role may approve it once.
    let listed = rig.only(&paying_page, "pending").await;
    assert_eq!(listed["console"], false);
    let reference = rig.approve_review(&paying_page, id_of(&item)).await;
    accepted(&rig.send(&decided(&path, &agent, &reference, &body)).await);
    assert_eq!(paying.queued(), 1);
    refused(
        &rig.send(&decided(&path, &agent, &reference, &body)).await,
        409,
        "stale-reference",
    );
    assert_eq!(paying.queued(), 1);

    // A request the node would refuse waits too, since nothing is reviewed
    // before a person looks. Its review then refuses it and ends it.
    let mut unknown = paying.payment(payee, 200_000);
    unknown["submit"]["budget"]["key_id"] = json!(7);
    let unknown = unknown.to_string();
    refused(
        &rig.send(&bearer(&path, &agent, &unknown)).await,
        403,
        "human-action-required",
    );
    let item = rig.only(&paying_page, "pending").await;
    let reply = rig
        .send(&browser(
            "/v1/approval/show",
            &paying_page,
            &json!({ "id": id_of(&item) }).to_string(),
        ))
        .await;
    assert!(!reply.contains("\"ok\":true"), "{reply}");
    let ended: Vec<_> = rig
        .reviews(&paying_page)
        .await
        .into_iter()
        .filter(|entry| entry["id"] == item["id"])
        .collect();
    assert_eq!(
        (&ended[0]["state"], &ended[0]["reason"]),
        (&json!("stale"), &json!("not-allowed"))
    );
    assert_eq!(paying.queued(), 1);
}

mod boundary;
