use super::*;
use crate::local::{
    admit::{Attempt, Effect},
    auth::approvals::{self, Asked},
    codec::OperationCodec,
    human_tx::op40::tests::batch,
    journal::{AttemptId, EffectId},
    mcp,
};

const SEND: &str = "/v1/wallet/send";
const APPROVE: &str = "/v1/approval/approve";
const PAYING_PAGE: &[&str] = &[
    "approval/approve",
    "approval/deny",
    "approval/list",
    "approval/show",
    "wallet/send",
];

async fn cli_first_payment(command: &str, action: Option<Vec<u8>>) {
    let paying = Paying::new(&["operator"], PAYING_PAGE, [1, 1]);
    let rig = &paying.rig;
    let operation = format!("wallet/{command}");
    let at = paying.head();
    let policy = json!({"version":1,"grants":[{
        "principal":"operator","client":"cli","network":at.network,"fork":at.fork,
        "operations":[operation],
    }]});
    rig.admission
        .replace_grant_policy(policy.to_string().as_bytes())
        .unwrap();

    let recipient = Party::new(key(61)).account;
    assert_eq!(paying.balance(recipient), None);
    let mut input = paying.payment(recipient, 200_000);
    if let Some(action) = action {
        input["action"] = json!(URL_SAFE_NO_PAD.encode(action));
    }
    input["submit"]
        .as_object_mut()
        .unwrap()
        .remove("unit_limit");
    serve_node(rig, async |launcher, _| {
        if command == "send" {
            let mut low = input.clone();
            low["submit"]["unit_limit"] = json!("600000");
            let codec = OperationCodec::new(&operation).unwrap();
            let response = launcher
                .request(&codec, low.to_string().as_bytes(), Client::Cli)
                .await
                .unwrap();
            let raw = response.into_safe_bytes().unwrap();
            let reply: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(reply["error"]["code"], "limit-exceeded");
            assert_eq!(
                reply["error"]["message"],
                "The transaction work limit is too low."
            );
            assert_eq!(paying.queued(), 0);
        }
        let submit = input["submit"].to_string();
        let action = input["action"].as_str().unwrap().to_owned();
        let command = command.to_owned();
        let exit = tokio::task::spawn_blocking(move || {
            let runtime = crate::local::cli::daemon_runtime().unwrap();
            crate::local::cli::invoke_test(
                &["wallet", &command, "--submit", &submit, "--action", &action],
                |_, codec, body| runtime.block_on(launcher.request(codec, body, Client::Cli)),
            )
            .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(exit, std::process::ExitCode::SUCCESS);
    })
    .await
    .expect("loopback fixture");
    assert_eq!(paying.land_first_payment(recipient), 2);
}

#[tokio::test]
async fn cli_send_defaults_fund_a_new_account() {
    cli_first_payment("send", None).await;
}

#[tokio::test]
async fn batch_send_defaults_fund_a_new_account() {
    let recipient = Party::new(key(61)).account;
    cli_first_payment("batch-send", Some(batch([0; 32], &[(recipient, 200_000)]))).await;
}

#[tokio::test]
async fn mcp_send_defaults_fund_a_new_account() {
    let paying = Paying::new(&["operator"], PAYING_PAGE, [1, 1]);
    let rig = &paying.rig;
    rig.approve_agent(PAYING_PAGE, "assistant", &["wallet/send"]);
    let recipient = Party::new(key(61)).account;
    assert_eq!(paying.balance(recipient), None);
    let mut input = paying.payment(recipient, 200_000);
    input["submit"]
        .as_object_mut()
        .unwrap()
        .remove("unit_limit");
    serve_node(rig, async |launcher, _| {
        let reply = mcp::call_approved(launcher, "nacre_wallet_send", input).await;
        assert_eq!(reply["structuredContent"]["ok"], true);
    })
    .await
    .expect("loopback fixture");
    assert_eq!(paying.land_first_payment(recipient), 2);
}

#[tokio::test]
async fn stdio_payment_waits_for_an_independent_dashboard_approval() {
    let paying = Paying::new(&["operator"], PAYING_PAGE, [1, 1]);
    let rig = &paying.rig;
    rig.approve_agent(PAYING_PAGE, "assistant", PAYING_PAGE);
    let session = rig.sign_in_as(OPERATOR, PAYING_PAGE).await;
    let input = paying.payment(Party::new(key(61)).account, 200_000);
    let body = input.to_string();

    serve_node(rig, async |launcher, _| {
        let client = || Launcher::from_config(launcher.config(), launcher.data_path()).unwrap();
        let reply = mcp::call_once(client(), "nacre_wallet_send", input).await;
        assert_eq!(reply["isError"], true);
        assert_eq!(
            reply["structuredContent"]["error"]["code"],
            "human-action-required"
        );
        assert_eq!(paying.queued(), 0);
        let item = rig.only(&session, "pending").await;
        assert_eq!(item["operation"], "wallet/send");
        let id = id_of(&item);
        let shown = rig.show(&session, id).await;
        let terms = json!({"id":id, "terms":shown["terms"]});
        let reply = mcp::call_once(client(), "nacre_approval_approve", terms).await;
        assert_eq!(reply["structuredContent"]["error"]["code"], "not-found");
        assert_eq!(rig.only(&session, "pending").await["id"], item["id"]);
        assert_eq!(paying.queued(), 0);

        let reference = rig.approve_review(&session, id).await;
        assert_eq!(paying.queued(), 0);
        let agent = Invoker {
            principal: "assistant",
            client: Client::Mcp,
        };
        let handle = rig.attach(agent, &["wallet/send"]);
        let retry = decided(SEND, &handle, &reference, &body);
        accepted(&rig.send(&retry).await);
        assert_eq!(paying.queued(), 1);
        refused(&rig.send(&retry).await, 409, "stale-reference");
        assert_eq!(paying.queued(), 1);
    })
    .await
    .expect("loopback fixture");
}

#[tokio::test]
async fn standalone_bearer_payment_requires_approval_before_queueing() {
    let paying = Paying::new(&["operator"], PAYING_PAGE, [1, 1]);
    let rig = &paying.rig;
    let handle = rig.attach(OPERATOR, PAYING_PAGE);
    let payment = paying
        .payment(Party::new(key(61)).account, 200_000)
        .to_string();
    let reply = rig.send(&bearer(SEND, &handle, &payment)).await;
    let (_, body) = reply.split_once("\r\n\r\n").unwrap();
    let envelope: Value = serde_json::from_str(body).unwrap();
    assert_eq!(
        (envelope["error"]["code"].as_str(), paying.queued()),
        (Some("human-action-required"), 0)
    );
    refused(&reply, 403, "human-action-required");
    assert!(confirmation(&reply).is_none());
}

/// The same request on the launcher's own private socket.
async fn send_private(rig: &Rig, wire: &str) -> String {
    let wire = wire.replace(&format!("Host: {HOST}"), "Host: localhost");
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let exchange = async {
        client.write_all(wire.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        String::from_utf8(reply).unwrap()
    };
    let peer = Some(Peer::test_launcher(OPERATOR));
    let serve = connection::serve_one(&rig.admission, server, "localhost", peer);
    tokio::join!(exchange, serve).0
}

/// A dashboard launcher bearer pays on neither listener. Its request waits
/// for an independent session of the page, and the decision it gets lets
/// exactly that payment through once.
#[tokio::test]
async fn dashboard_bearer_payment_waits_on_both_listeners_and_runs_once_after_approval() {
    let paying = Paying::new(&["operator"], PAYING_PAGE, [1, 1]);
    let rig = &paying.rig;
    let session = rig.sign_in_as(OPERATOR, PAYING_PAGE).await;
    let handle = rig.attach(OPERATOR, PAYING_PAGE);
    let body = paying
        .payment(Party::new(key(61)).account, 200_000)
        .to_string();
    let wire = bearer(SEND, &handle, &body);
    for reply in [rig.send(&wire).await, send_private(rig, &wire).await] {
        refused(&reply, 403, "human-action-required");
        assert!(confirmation(&reply).is_none());
        assert_eq!(paying.queued(), 0);
    }
    let item = rig.only(&session, "pending").await;
    assert_eq!(item["operation"], "wallet/send");
    let reference = rig.approve_review(&session, id_of(&item)).await;
    assert_eq!(paying.queued(), 0);

    let retry = decided(SEND, &handle, &reference, &body);
    accepted(&rig.send(&retry).await);
    assert_eq!(paying.queued(), 1);
    refused(&rig.send(&retry).await, 409, "stale-reference");
    refused(
        &send_private(rig, &wire).await,
        403,
        "human-action-required",
    );
    assert_eq!(paying.queued(), 1);
}

#[tokio::test]
async fn every_approval_route_requires_the_exchanged_session_origin_and_csrf() {
    let rig = Rig::new(&PAGE).await;
    let mut scope = ROUTES.to_vec();
    scope.push("node/peers");
    rig.approve_agent(&PAGE, "agent", &scope);
    let launcher = rig.attach(OPERATOR, &PAGE);
    let ticket = rig.ticket_from(&launcher);
    let other_origin = "http://127.0.0.1:49158";
    refused(
        &rig.send(&exchange(&ticket).replace(HOME, other_origin))
            .await,
        400,
        "invalid-argument",
    );
    let session = rig.redeem(&ticket, 60).await;
    refused(&rig.send(&exchange(&ticket)).await, 401, "unauthenticated");
    let other = rig.sign_in_as(OPERATOR, &PAGE).await;
    let agent = rig.attach(AGENT, &scope);
    refused(
        &rig.send(&bearer(READ, &agent, &limit(1))).await,
        403,
        "human-action-required",
    );
    let item = rig.only(&session, "pending").await;
    let id = id_of(&item);
    let shown = rig.show(&session, id).await;
    for (path, body) in [
        ("/v1/approval/list", limit(1)),
        ("/v1/approval/show", json!({"id":id}).to_string()),
        (APPROVE, json!({"id":id,"terms":shown["terms"]}).to_string()),
        ("/v1/approval/deny", json!({"id":id}).to_string()),
    ] {
        let good = browser(path, &session, &body);
        for bad in [
            good.replace(HOME, other_origin),
            good.replace(&format!("Host: {HOST}"), "Host: localhost"),
            good.replace(
                "Origin:",
                &format!("Authorization: Bearer {launcher}\r\nOrigin:"),
            ),
        ] {
            refused(&rig.send(&bad).await, 400, "invalid-argument");
        }
        for bad in [
            good.replace("X-Nacre-CSRF:", "Absent:"),
            good.replace(&session.csrf, &other.csrf),
            good.replace(&session.cookie, &ticket),
            good.replace("Cookie:", "Absent:"),
        ] {
            let reply = rig.send(&bad).await;
            refused(&reply, 401, "unauthenticated");
            assert!(confirmation(&reply).is_none());
        }
        for handle in [&launcher, &agent] {
            refused(
                &rig.send(&bearer(path, handle, &body)).await,
                404,
                "not-found",
            );
        }
        assert_eq!(rig.only(&session, "pending").await["id"], item["id"]);
    }
    rig.decide(&session, "approval/deny", &json!({"id":id}).to_string())
        .await;
    assert_eq!(rig.only(&session, "denied").await["id"], item["id"]);
}

// Exercise the decision check independently of which requests currently
// reach the waiting list through HTTP.
fn waiting(rig: &Rig, handle: &str, operation: &str, body: &str) {
    let codec = OperationCodec::new(operation).unwrap();
    let input = codec.decode_request(body.as_bytes()).unwrap();
    rig.admission
        .update(|auth, _| {
            let handle = auth.resolve_handle(handle).unwrap();
            let (attempt, effect) = if codec.operation().money_sensitive {
                (
                    Attempt::Work {
                        id: AttemptId([1; 32]),
                        effect: EffectId([2; 32]),
                        kind: Effect::Signature,
                    },
                    "sign a transaction",
                )
            } else {
                (Attempt::Read, "protected read")
            };
            let result = auth.wait_for_review(Asked {
                handle: &handle,
                row: codec.operation(),
                input: &input,
                body: codec.encode_request(&input).unwrap(),
                attempt,
                hosted: false,
                effect,
            });
            assert_eq!(result, Code::HumanActionRequired);
        })
        .unwrap();
}

#[tokio::test]
async fn a_dashboard_session_cannot_approve_its_parent_request() {
    let mut page = ROUTES.to_vec();
    page.push("node/peers");
    let rig = Rig::new(&page).await;
    let handle = rig.attach(OPERATOR, &page);
    let session = rig.redeem(&rig.ticket_from(&handle), 60).await;
    let independent = rig.sign_in_as(OPERATOR, &page).await;
    waiting(&rig, &handle, "node/peers", &limit(1));
    let item = rig.only(&session, "pending").await;
    let id = id_of(&item);
    let shown = rig.show(&session, id).await;
    let body = json!({"id":id, "terms":shown["terms"]}).to_string();
    let reply = rig.send(&browser(APPROVE, &session, &body)).await;
    refused(&reply, 403, "permission-denied");
    assert!(confirmation(&reply).is_none());
    assert_eq!(rig.only(&session, "pending").await["id"], item["id"]);
    rig.decide(&independent, approvals::APPROVE, &body).await;
    assert_eq!(rig.only(&session, "approved").await["id"], item["id"]);
}

#[tokio::test]
async fn dashboard_cannot_confirm_or_run_a_master_transaction() {
    const STAKE: &str = "wallet/stake";
    let mut page = PAYING_PAGE.to_vec();
    page.push(STAKE);
    let paying = Paying::new(&["operator"], &page, [1, 1]);
    let rig = &paying.rig;
    rig.approve_agent(&page, "agent", &[STAKE]);
    let session = rig.sign_in_as(OPERATOR, &page).await;
    let handle = rig.attach(AGENT, &[STAKE]);
    let mut input = paying.payment(Party::new(key(61)).account, 200_000);
    input["submit"]["lane"] = json!(0);
    input["action"] = json!(URL_SAFE_NO_PAD.encode(service_fixture::stake_action(
        200_000,
        nacre_ledger::DISPUTE_WINDOW,
    )));
    let body = input.to_string();
    for wire in [
        browser("/v1/wallet/stake", &session, &body),
        bearer("/v1/wallet/stake", &handle, &body),
    ] {
        let reply = rig.send(&wire).await;
        refused(&reply, 403, "human-action-required");
        assert!(confirmation(&reply).is_none());
    }
    assert!(rig.reviews(&session).await.is_empty());

    // Even an already waiting transaction with this role cannot obtain
    // consent from a session whose scope includes the operation by name.
    waiting(rig, &handle, STAKE, &body);
    let item = rig.only(&session, "pending").await;
    assert_eq!(item["role"], "H");
    assert_eq!(item["console"], true);
    let approval = json!({"id":id_of(&item), "terms":"ab".repeat(32)}).to_string();
    let reply = rig.send(&browser(APPROVE, &session, &approval)).await;
    refused(&reply, 403, "permission-denied");
    assert!(confirmation(&reply).is_none());
    assert_eq!(rig.only(&session, "pending").await["id"], item["id"]);
    assert_eq!(paying.queued(), 0);
}
