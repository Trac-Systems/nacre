use std::{
    collections::BTreeSet,
    fs,
    net::SocketAddrV4,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::header::HeaderValue;
use nacre_order::node::At;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::{
    failure::Failure,
    local::{
        admit::Admission,
        auth::{Auth, Client, GrantId, Invoker, Peer},
        codec,
        connection::{self, Listeners, bind_denied},
        daemon::{Node, tests::descriptor_budget_fixture},
        fixture_daemon::fixture::TempTree,
        launcher::Launcher,
        manifest::{entries::LOCAL_ENTRIES, schema::Code},
        registry,
        roots::Root,
        service_fixture,
    },
};

mod approvals;
mod cards;
mod page_actions;
mod records;
mod safety_reads;
mod training;

const HOST: &str = "127.0.0.1:49157";
const HOME: &str = "http://127.0.0.1:49157";
const OPERATOR: Invoker<'static> = Invoker {
    principal: "operator",
    client: Client::Dashboard,
};
const SCOPE: &[&str] = &[
    "chain/head",
    "chain/trials",
    "compute/budget",
    "node/peers",
    "node/status",
    "wallet/set-auth",
];

/// A real node admission with one approved dashboard principal.
struct Rig {
    tree: TempTree,
    admission: Arc<Admission<Node>>,
    at: At,
}

struct Browser {
    id: String,
    cookie: String,
    csrf: String,
}

impl Rig {
    async fn new(operations: &[&str]) -> Self {
        let (tree, admission, _) = descriptor_budget_fixture().await;
        let at = admission
            .update(|_, node| node.checked_head().unwrap())
            .unwrap();
        let rig = Self {
            tree,
            admission: Arc::new(admission),
            at,
        };
        rig.approve(operations);
        rig
    }

    fn approve(&self, operations: &[&str]) {
        let grant = |client: &str, operations: &[&str]| {
            json!({"principal":"operator","client":client,"network":self.at.network,
                   "fork":self.at.fork,"operations":operations})
        };
        let policy = json!({"version":1,"grants":[
            grant("dashboard", operations), grant("cli", &["node/status"]),
        ]});
        self.admission
            .replace_grant_policy(policy.to_string().as_bytes())
            .unwrap();
    }

    /// Attach through the launcher. Returns the handle and its ID.
    fn attach_for(
        &self,
        invoking: Invoker<'_>,
        operations: &[&str],
        seconds: u32,
    ) -> (String, String) {
        let body = json!({"principal":invoking.principal,"client":invoking.client.as_str(),
                          "network":self.at.network,"fork":self.at.fork,
                          "operations":operations,"seconds":seconds});
        let reply = self.control("/v1/auth/attach", invoking, &body);
        let field = |name: &str| reply["data"][name].as_str().expect(name).to_owned();
        (field("handle"), field("id"))
    }

    fn attach(&self, invoking: Invoker<'_>, operations: &[&str]) -> String {
        self.attach_for(invoking, operations, 60).0
    }

    /// One bootstrap control from the launcher's own peer.
    fn control(&self, path: &str, invoking: Invoker<'_>, body: &Value) -> Value {
        let reply = self
            .admission
            .update(|auth, node| {
                let bootstrap = Auth::read_bootstrap(&node.2).unwrap();
                let peer = Peer::test_launcher(invoking);
                auth.dispatch(path, body.to_string().as_bytes(), peer, Some(&bootstrap))
            })
            .unwrap()
            .unwrap();
        serde_json::from_slice(&reply).unwrap()
    }

    fn ticket_from(&self, handle: &str) -> String {
        self.admission
            .update(|auth, _| auth.issue_ticket(handle, HOME).unwrap().secret)
            .unwrap()
    }

    fn ticket(&self) -> String {
        self.ticket_from(&self.attach(OPERATOR, SCOPE))
    }

    /// Drive the daemon clock from here on.
    fn clock(&self, start: u64) -> Arc<AtomicU64> {
        let time = Arc::new(AtomicU64::new(start));
        let source = Arc::clone(&time);
        self.admission
            .update(|auth, _| auth.set_test_clock(move || source.load(Ordering::Relaxed)))
            .unwrap();
        time
    }

    async fn send(&self, wire: &str) -> String {
        send(&self.admission, wire).await
    }
}

async fn send(admission: &Admission<Node>, wire: &str) -> String {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let exchange = async {
        client.write_all(wire.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        // Fonts are binary. The heads and JSON checked here are not.
        String::from_utf8_lossy(&reply).into_owned()
    };
    tokio::join!(
        exchange,
        connection::serve_one(admission, server, HOST, None)
    )
    .0
}

impl Rig {
    async fn sign_in(&self) -> Browser {
        self.redeem(&self.ticket(), 60).await
    }

    /// An eight hour session of one dashboard principal.
    async fn sign_in_as(&self, invoking: Invoker<'_>, operations: &[&str]) -> Browser {
        let (handle, _) = self.attach_for(invoking, operations, 28_800);
        self.redeem(&self.ticket_from(&handle), 28_800).await
    }

    /// Exchange a ticket for a session of at most `seconds`.
    async fn redeem(&self, ticket: &str, seconds: u64) -> Browser {
        let reply = self.send(&exchange(ticket)).await;
        let (head, body) = reply.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        let cookie = head
            .lines()
            .find_map(|line| line.strip_prefix("Set-Cookie: nacre_session="))
            .expect("session cookie");
        let (cookie, attributes) = cookie.split_once("; ").unwrap();
        let age = attributes
            .strip_prefix("Path=/v1/; HttpOnly; SameSite=Strict; Max-Age=")
            .expect("cookie attributes");
        // The cookie ends with its launcher handle.
        assert!((1..=seconds).contains(&age.parse::<u64>().unwrap()));
        assert!(!body.contains(cookie), "the page can read the cookie");
        let data: Value = serde_json::from_str(body).unwrap();
        let field = |name: &str| data["data"][name].as_str().unwrap().to_owned();
        Browser {
            id: field("id"),
            csrf: field("csrf"),
            cookie: cookie.to_owned(),
        }
    }
}

fn post(path: &str, headers: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {HOST}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
}

fn exchange(ticket: &str) -> String {
    post(
        "/v1/auth/exchange",
        &format!("Origin: {HOME}\r\nSec-Fetch-Site: same-origin\r\n"),
        &json!({ "ticket": ticket }).to_string(),
    )
}

fn browser(path: &str, session: &Browser, body: &str) -> String {
    post(
        path,
        &format!(
            "Origin: {HOME}\r\nCookie: theme=dark; nacre_session={}; other=1\r\nX-Nacre-CSRF: {}\r\n",
            session.cookie, session.csrf
        ),
        body,
    )
}

#[track_caller]
fn refused(reply: &str, status: u16, code: &str) {
    let (head, body) = reply.split_once("\r\n\r\n").expect("HTTP reply");
    assert!(
        head.starts_with(&format!("HTTP/1.1 {status} ")),
        "{head}\n{body}"
    );
    assert!(!head.contains("Set-Cookie"));
    let body: Value = serde_json::from_str(body).unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], code);
}

#[track_caller]
fn accepted(reply: &str) -> Value {
    let (head, body) = reply.split_once("\r\n\r\n").expect("HTTP reply");
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}\n{body}");
    let body: Value = serde_json::from_str(body).unwrap();
    assert_eq!(body["ok"], true);
    body["data"].clone()
}

#[tokio::test]
async fn browser_wallet_safety_uses_a_checked_source_and_an_immediate_result() {
    let ops = &["wallet/safety"];
    let rig = Rig::new(ops).await;
    let session = rig.sign_in_as(OPERATOR, ops).await;
    let account = blake3::Hash::from_bytes([3; 32]).to_hex().to_string();
    let request = json!({"account": account, "source": {"head": true}});
    let reply = rig
        .send(&browser(
            "/v1/wallet/safety",
            &session,
            &request.to_string(),
        ))
        .await;
    let status = accepted(&reply);
    assert_eq!(status["account"], account);
    assert_eq!(status["at"]["height"], rig.at.height.to_string());
    assert_eq!(status["checked_safety"], false);
    assert_eq!(status["holdings"], json!([]));
    assert_eq!(status["obligations"], json!([]));
}

/// Opening a real node is slow, so its scenarios share one. The last two change
/// the host policy.
#[tokio::test]
async fn browser_contract_on_a_real_node() {
    let rig = Rig::new(SCOPE).await;
    browser_reads_with_a_cookie_and_csrf_only(&rig).await;
    tickets_work_once_and_only_from_the_page(&rig).await;
    a_browser_can_end_its_own_session_only(&rig).await;
    only_a_dashboard_handle_issues_a_ticket(&rig).await;
    every_file_has_the_security_headers(&rig).await;
    a_browser_never_gains_authority(&rig).await;
    rig.approve(SCOPE);
    the_launcher_opens_a_session_on_bound_sockets(&rig).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ticket_once() {
    let rig = Rig::new(SCOPE).await;
    let time = rig.clock(1_000);
    let status = |session: &Browser| browser("/v1/node/status", session, "{}");

    // One exchange wins a race. The rest see an unknown ticket.
    let good = exchange(&rig.ticket());
    let mut racers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (admission, good) = (Arc::clone(&rig.admission), good.clone());
        racers.spawn(async move { send(&admission, &good).await });
    }
    let replies = racers.join_all().await;
    let won = replies.iter().filter(|reply| reply.contains("Set-Cookie:"));
    assert_eq!(won.count(), 1);
    for lost in replies
        .iter()
        .filter(|reply| !reply.contains("Set-Cookie:"))
    {
        refused(lost, 401, "unauthenticated");
    }

    // A ticket issued at 1000 works at 120999 and fails at 121000.
    let (handle, _) = rig.attach_for(OPERATOR, SCOPE, 28_800);
    let (early, late) = (rig.ticket_from(&handle), rig.ticket_from(&handle));
    time.store(120_999, Ordering::Relaxed);
    let session = rig.redeem(&early, 28_800).await;
    time.store(121_000, Ordering::Relaxed);
    refused(&rig.send(&exchange(&late)).await, 401, "unauthenticated");

    // The session ends with its eight hour parent, to the millisecond.
    time.store(28_800_999, Ordering::Relaxed);
    accepted(&rig.send(&status(&session)).await);
    time.store(28_801_000, Ordering::Relaxed);
    refused(&rig.send(&status(&session)).await, 401, "unauthenticated");

    // Losing the parent ends its sessions and its unused tickets.
    let (handle, id) = rig.attach_for(OPERATOR, SCOPE, 28_800);
    let session = rig.redeem(&rig.ticket_from(&handle), 28_800).await;
    let unused = rig.ticket_from(&handle);
    accepted(&rig.send(&status(&session)).await);
    let reply = rig.control("/v1/auth/revoke", OPERATOR, &json!({ "id": id }));
    assert_eq!(reply["data"]["accepted"], true);
    refused(&rig.send(&status(&session)).await, 401, "unauthenticated");
    refused(&rig.send(&exchange(&unused)).await, 401, "unauthenticated");

    // Signing out ends the session and everything derived from it, and leaves
    // a second browser of the same launcher alone.
    let (handle, _) = rig.attach_for(OPERATOR, SCOPE, 28_800);
    let session = rig.redeem(&rig.ticket_from(&handle), 28_800).await;
    let other = rig.redeem(&rig.ticket_from(&handle), 28_800).await;
    let child = rig
        .admission
        .update(|auth, _| auth.derive_id(&GrantId::from_wire(&session.id)).unwrap())
        .unwrap();
    let live = |id: &GrantId| {
        rig.admission
            .update(|auth, _| auth.authorize_job(id, OPERATOR, "node/status").is_ok())
            .unwrap()
    };
    assert!(live(&child));
    let sign_out = json!({ "id": session.id }).to_string();
    let reply = rig
        .send(&browser("/v1/auth/revoke", &session, &sign_out))
        .await;
    accepted(&reply);
    assert!(reply.contains("Set-Cookie: nacre_session=; "));
    assert!(reply.contains("Max-Age=0\r\n"));
    assert!(!live(&child));
    refused(&rig.send(&status(&session)).await, 401, "unauthenticated");
    accepted(&rig.send(&status(&other)).await);
}

async fn browser_reads_with_a_cookie_and_csrf_only(rig: &Rig) {
    let session = rig.sign_in().await;
    let status = accepted(&rig.send(&browser("/v1/node/status", &session, "{}")).await);
    assert_eq!(status["head"]["height"], rig.at.height.to_string());
    let page = accepted(
        &rig.send(&browser(
            "/v1/compute/budget",
            &session,
            r#"{"source":{"head":true},"limit":2}"#,
        ))
        .await,
    );
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    assert!(page["next_cursor"].is_string());

    let good = browser("/v1/node/status", &session, "{}");
    let origin = format!("Origin: {HOME}\r\n");
    let csrf = format!("X-Nacre-CSRF: {}\r\n", session.csrf);
    let cookie = format!("nacre_session={}", session.cookie);
    for (bad, status, code) in [
        // Origin and Host.
        (good.replace(&origin, ""), 400, "invalid-argument"),
        (
            good.replace(&origin, "Origin: null\r\n"),
            400,
            "invalid-argument",
        ),
        (
            good.replace(&origin, "Origin: http://127.0.0.1:4317\r\n"),
            400,
            "invalid-argument",
        ),
        (
            good.replace(&origin, "Origin: http://localhost:49157\r\n"),
            400,
            "invalid-argument",
        ),
        (
            good.replace(&origin, "Origin: https://127.0.0.1:49157\r\n"),
            400,
            "invalid-argument",
        ),
        (
            good.replace(&origin, &origin.repeat(2)),
            400,
            "invalid-argument",
        ),
        (
            good.replace(&format!("Host: {HOST}"), "Host: rebind.invalid:49157"),
            400,
            "invalid-argument",
        ),
        (
            good.replace(&origin, &format!("{origin}Sec-Fetch-Site: same-site\r\n")),
            400,
            "invalid-argument",
        ),
        // CSRF and cookie.
        (good.replace(&csrf, ""), 401, "unauthenticated"),
        (
            good.replace(&session.csrf, &session.cookie),
            401,
            "unauthenticated",
        ),
        (good.replace(&csrf, &csrf.repeat(2)), 401, "unauthenticated"),
        (good.replace(&cookie, "x=1"), 401, "unauthenticated"),
        (
            good.replace(&cookie, &format!("{cookie}; {cookie}")),
            401,
            "unauthenticated",
        ),
        (
            good.replace(&session.cookie, &session.csrf),
            401,
            "unauthenticated",
        ),
        // Mixed credentials.
        (
            good.replace(
                &origin,
                &format!("{origin}Authorization: Bearer {}\r\n", session.cookie),
            ),
            400,
            "invalid-argument",
        ),
        // A cookie value is not a bearer handle.
        (
            post(
                "/v1/node/status",
                &format!("Authorization: Bearer {}\r\n", session.cookie),
                "{}",
            ),
            401,
            "unauthenticated",
        ),
    ] {
        let reply = rig.send(&bad).await;
        refused(&reply, status, code);
        assert!(!reply.contains(&session.cookie) && !reply.contains(&session.csrf));
    }
    accepted(&rig.send(&good).await);
}

async fn a_browser_never_gains_authority(rig: &Rig) {
    let session = rig.sign_in().await;
    // Not in the dashboard grant.
    refused(
        &rig.send(&browser("/v1/node/stop", &session, "{}")).await,
        403,
        "permission-denied",
    );
    // Granted by name and still reserved for the human CLI.
    refused(
        &rig.send(&browser("/v1/wallet/set-auth", &session, "{}"))
            .await,
        403,
        "human-action-required",
    );
    for path in ["/v1/auth/attach", "/v1/auth/ticket"] {
        refused(
            &rig.send(&browser(path, &session, "{}")).await,
            401,
            "unauthenticated",
        );
    }
    refused(
        &rig.send(&browser("/v1/auth/exchange", &session, r#"{"ticket":"x"}"#))
            .await,
        400,
        "invalid-argument",
    );

    // Narrowing the host policy ends the session at its next request.
    rig.approve(&["node/status"]);
    refused(
        &rig.send(&browser("/v1/node/status", &session, "{}")).await,
        403,
        "permission-denied",
    );
}

async fn tickets_work_once_and_only_from_the_page(rig: &Rig) {
    let ticket = rig.ticket();
    let good = exchange(&ticket);
    // Without an Origin this is a nonbrowser request with no bearer secret.
    let no_origin = good.replace(&format!("Origin: {HOME}\r\n"), "");
    refused(&rig.send(&no_origin).await, 401, "unauthenticated");
    for bad in [
        good.replace(HOME, "http://127.0.0.1:4317"),
        good.replace(&format!("Host: {HOST}"), "Host: localhost:49157"),
        good.replace("Origin:", "X-Nacre-CSRF: x\r\nOrigin:"),
        good.replace(
            "Origin:",
            &format!("Authorization: Bearer {ticket}\r\nOrigin:"),
        ),
        good.replace("POST ", "GET "),
        good.replace("/exchange", "/exchange?ticket=1"),
    ] {
        refused(&rig.send(&bad).await, 400, "invalid-argument");
    }
    refused(
        &rig.send(&exchange("not-a-ticket")).await,
        401,
        "unauthenticated",
    );
    // The refusals above came before redemption, so the ticket still works.
    // An old session cookie rides along and is ignored.
    let with_old_cookie = good.replace("Origin:", "Cookie: nacre_session=old\r\nOrigin:");
    accepted(&rig.send(&with_old_cookie).await);
    refused(&rig.send(&good).await, 401, "unauthenticated");
    // A ticket is not a bearer handle either.
    let ticket = rig.ticket();
    refused(
        &rig.send(&post(
            "/v1/node/status",
            &format!("Authorization: Bearer {ticket}\r\n"),
            "{}",
        ))
        .await,
        401,
        "unauthenticated",
    );
}

async fn a_browser_can_end_its_own_session_only(rig: &Rig) {
    let (first, second) = (rig.sign_in().await, rig.sign_in().await);
    let revoke =
        |by: &Browser, id: &str| browser("/v1/auth/revoke", by, &json!({ "id": id }).to_string());
    refused(
        &rig.send(&revoke(&first, &second.id)).await,
        403,
        "permission-denied",
    );
    accepted(&rig.send(&revoke(&first, &first.id)).await);
    refused(
        &rig.send(&browser("/v1/node/status", &first, "{}")).await,
        401,
        "unauthenticated",
    );
    accepted(&rig.send(&browser("/v1/node/status", &second, "{}")).await);
}

async fn only_a_dashboard_handle_issues_a_ticket(rig: &Rig) {
    let ask = |handle: &str, origin: &str| {
        post(
            "/v1/auth/ticket",
            &format!("Authorization: Bearer {handle}\r\n"),
            &json!({ "origin": origin }).to_string(),
        )
    };
    let cli = Invoker {
        client: Client::Cli,
        ..OPERATOR
    };
    let handle = rig.attach(cli, &["node/status"]);
    refused(
        &rig.send(&ask(&handle, HOME)).await,
        403,
        "permission-denied",
    );
    let handle = rig.attach(OPERATOR, SCOPE);
    for origin in [
        "http://127.0.0.1:1",
        "http://localhost:49157",
        "http://127.0.0.1:49157/",
        "",
    ] {
        refused(
            &rig.send(&ask(&handle, origin)).await,
            403,
            "permission-denied",
        );
    }
    let issued = accepted(&rig.send(&ask(&handle, HOME)).await);
    assert_eq!(issued["ticket"].as_str().unwrap().len(), 43);
}

fn head_of(reply: &str) -> &str {
    reply.split_once("\r\n\r\n").expect("HTTP reply").0
}

async fn every_file_has_the_security_headers(rig: &Rig) {
    for path in ASSETS.iter().map(|asset| asset.path).chain([MANIFEST, "/"]) {
        let get = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
        let reply = rig.send(&get).await;
        let head = head_of(&reply);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{path}: {head}");
        for line in [
            "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'; frame-ancestors 'none'",
            "X-Frame-Options: DENY",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: no-referrer",
            "Cache-Control: no-store",
        ] {
            assert!(head.lines().any(|found| found == line), "{path}: {line}");
        }
        assert!(!head.contains("Set-Cookie") && !head.contains("Access-Control"));

        let probe = rig.send(&get.replace("GET ", "HEAD ")).await;
        assert_eq!(probe, format!("{head}\r\n\r\n"), "{path}");
        for bad in [
            get.replace(&format!("Host: {HOST}"), "Host: rebind.invalid"),
            get.replace(&format!("Host: {HOST}\r\n"), ""),
            get.replace(" HTTP/1.1", "?x=1 HTTP/1.1"),
            get.replace("GET ", "PUT "),
            get.replace("\r\n\r\n", "\r\nAuthorization: Bearer x\r\n\r\n"),
        ] {
            refused(&rig.send(&bad).await, 400, "invalid-argument");
        }
    }
    let unknown = format!("GET /../api.token HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    refused(&rig.send(&unknown).await, 400, "invalid-argument");
}

#[test]
fn the_unix_socket_serves_no_page() {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static(HOST));
    assert!(serve(&Method::GET, "HTTP/1.1", "/", &headers, HOST).is_some());
    assert!(serve(&Method::GET, "HTTP/1.1", "/", &headers, "localhost").is_none());
    assert!(serve(&Method::GET, "HTTP/1.0", "/", &headers, HOST).is_none());
    assert!(serve(&Method::POST, "HTTP/1.1", "/", &headers, HOST).is_none());
}

#[test]
fn only_one_exact_hub_origin_may_frame_the_page() {
    for (origin, valid) in [
        ("http://127.0.0.1:4317", true),
        ("http://127.0.0.1:65535", true),
        ("http://127.0.0.1:65536", false),
        ("http://127.0.0.1:0", false),
        ("http://127.0.0.1:04317", false),
        ("http://127.0.0.1:", false),
        ("http://localhost:4317", false),
        ("https://127.0.0.1:4317", false),
        ("http://127.0.0.1:4317; script-src *", false),
        ("http://127.0.0.1:4317\r\nX: y", false),
        ("http://127.0.0.1:4317/", false),
    ] {
        assert_eq!(loopback_origin(origin), valid, "{origin}");
    }
    let framed = head(HTML, 1, Some("http://127.0.0.1:4317"));
    assert!(framed.contains("; frame-ancestors 'self' http://127.0.0.1:4317\r\n"));
    assert!(!framed.contains("X-Frame-Options"));
}

/// The policy blocks these at run time. Keep them out of the source as well.
#[test]
fn files_use_no_remote_or_inline_code() {
    for asset in ASSETS {
        let Ok(text) = std::str::from_utf8(asset.body) else {
            continue;
        };
        if asset.path.ends_with(".txt") {
            continue;
        }
        for banned in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "localStorage",
            "console.log",
            "https://",
            "@import",
        ] {
            assert!(!text.contains(banned), "{} uses {banned}", asset.path);
        }
        if asset.path == "/" {
            assert!(!text.contains("style=") && !text.contains(" onclick"));
            assert_eq!(text.matches("<script").count(), 1);
            assert!(text.contains(r#"<script type="module" src="/app.js"></script>"#));
        }
        // Every module import names a file that is embedded here.
        for line in text.lines().filter(|line| line.contains("from '")) {
            let Some(path) = line
                .split("from '")
                .nth(1)
                .and_then(|rest| rest.split('\'').next())
            else {
                continue;
            };
            assert!(
                ASSETS.iter().any(|asset| asset.path == path),
                "{} imports {path}",
                asset.path
            );
        }
    }
}

/// The page trusts this list to decide which controls to show.
#[test]
fn the_page_lists_what_this_build_runs() {
    let manifest: Value = serde_json::from_slice(manifest()).unwrap();
    let rows = manifest["operations"].as_object().unwrap();
    assert_eq!(rows.len(), OPERATIONS.len());
    let source = include_str!("../cli.rs");
    for row in OPERATIONS {
        let shown = &rows[row.name];
        assert_eq!(
            shown["served"],
            registry::has_owner(row.name),
            "{}",
            row.name
        );
        assert_eq!(shown["role"], row.role.code(), "{}", row.name);
        if shown["terminal"] == true {
            assert!(row.role.human_guarded(), "{}", row.name);
            // A human operation is never served, so the page names a command.
            assert_eq!(shown["served"], false, "{}", row.name);
        }
    }
    // Every declared terminal entry has its own arm, so the page can name any.
    for entry in LOCAL_ENTRIES {
        assert!(
            source.contains(&format!("\"{}\"", entry.command)),
            "{}",
            entry.command
        );
    }
}

/// The commands of `training-keys.js`, as that file writes them.
const COMMANDS: [&str; 3] = [
    "approve: id => `nacre wallet approve-request --id ${id}`,",
    "join: id => `nacre wallet join-request --id ${id}`,",
    "access: () => 'nacre wallet training-access',",
];

/// A person on this page sees no other command and no file to edit. What the
/// page can do has a control, and what it cannot do is left out.
#[test]
fn the_page_shows_no_command() {
    let groups: BTreeSet<_> = OPERATIONS
        .iter()
        .map(|row| row.name)
        .chain(LOCAL_ENTRIES.iter().map(|entry| entry.command))
        .filter_map(|name| name.split(['/', ' ']).next())
        .collect();
    assert!(groups.contains("wallet") && groups.contains("mining"));
    for asset in ASSETS
        .iter()
        .filter(|asset| asset.mime == JS || asset.mime == HTML)
    {
        let text = std::str::from_utf8(asset.body).unwrap();
        // A person approves a key outside of the page with one of these three
        // fixed commands. Only a checked ID goes into one.
        let mut fixed = 0;
        // One more place names a command. It recognizes a sentence of the
        // node, so that the page can say it in other words.
        for line in text
            .lines()
            .filter(|line| !line.contains("/Stopped before activation"))
        {
            if asset.path == "/training-keys.js" && COMMANDS.contains(&line.trim()) {
                fixed += 1;
                continue;
            }
            for group in &groups {
                assert!(
                    !line.contains(&format!("nacre {group} ")),
                    "{}: {line}",
                    asset.path
                );
            }
            for file in [
                "nacre dashboard",
                "grants.json",
                "policy.json",
                "mining.json",
                "limits.json",
                ".nacre/",
            ] {
                assert!(!line.contains(file), "{}: {line}", asset.path);
            }
        }
        let expected = if asset.path == "/training-keys.js" {
            COMMANDS.len()
        } else {
            0
        };
        assert_eq!(fixed, expected, "{}", asset.path);
    }
}

/// `PROBES` in service.js: whichever of these a page may ask tells it whether
/// paid answers are open. Neither answer starts anything.
#[tokio::test]
async fn the_page_can_tell_whether_paid_answers_are_open() {
    let zero = "0".repeat(64);
    let object = |kind: &str| json!({"id":zero,"bytes":"1","type":kind});
    let price = json!({"price_in":"0","price_out":"0"});
    let budget = json!({"account":zero,"key_id":0,"fee_cap":"0","spend_cap":"0",
                        "expiry":"1","requests":1});
    let probes = [
        (
            "serve/request",
            json!({"request":object("Request"),"quote":object("Announcement"),
                   "unprotected":false,"budget":budget}),
            (404, "not-found"),
        ),
        (
            "serve/set-price",
            json!({"account":zero,"price":price}),
            (403, "human-action-required"),
        ),
        (
            "serve/start",
            json!({"account":zero,"release":object("Release"),"price":price,"budget":budget}),
            (403, "human-action-required"),
        ),
    ];
    let operations = probes.each_ref().map(|(name, ..)| *name);
    let rig = Rig::new(&operations).await;
    let session = rig.sign_in_as(OPERATOR, &operations).await;
    for open in [false, true] {
        if open {
            rig.admission
                .update(|_, node| node.19.open_profile())
                .unwrap();
        }
        for (name, body, answer) in &probes {
            let wire = browser(&format!("/v1/{name}"), &session, &body.to_string());
            let reply = rig.send(&wire).await;
            let (status, code) = if open { *answer } else { (409, "unsupported") };
            refused(&reply, status, code);
            assert!(!reply.to_lowercase().contains("x-nacre-consent"), "{name}");
        }
    }
}

#[test]
fn a_link_keeps_the_ticket_in_the_fragment() {
    let ticket = "A".repeat(43);
    let url = format!("{HOME}/#ticket={ticket}");
    let link = json!({"url":url,"expiresIn":120});
    let print = |json, hub| {
        let mut out = Vec::new();
        open::write(&link, &mut out, json, hub).unwrap();
        String::from_utf8(out).unwrap()
    };
    // The manifest's `dashboard.ticket` command reads these two fields.
    assert_eq!(
        serde_json::from_str::<Value>(&print(true, true)).unwrap(),
        json!({"url":url,"expiresIn":120})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&print(true, false)).unwrap(),
        json!({"ok":true,"data":{"url":url,"expiresIn":120}})
    );
    assert_eq!(print(false, false).lines().next(), Some(url.as_str()));
}

/// Serve the fixture node on real sockets until `stop` finishes.
async fn serve_node<T>(
    rig: &Rig,
    use_node: impl AsyncFnOnce(Launcher, SocketAddrV4) -> T,
) -> Option<T> {
    let data_path = rig.tree.0.join("data");
    let data = Root::approve_data(data_path.to_str().unwrap()).unwrap();
    let listeners = match Listeners::bind(0, &data, &data_path, &data_path).await {
        Ok(listeners) => listeners,
        Err(error) if bind_denied(&error) => return None,
        Err(error) => panic!("bind local listeners: {error}"),
    };
    let address = listeners.tcp_addr();
    // The foreground daemon publishes its port the same way.
    crate::local::private::replace(&data, "api.port", address.port().to_string().as_bytes())
        .unwrap();
    let limit = listeners.connection_limit(None).unwrap();
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let service = tokio::spawn(listeners.serve_host(limit, Arc::clone(&rig.admission), shutdown));
    let config = Root::test_approved(&rig.tree.0.join("config"));
    let result = use_node(Launcher::from_config(&config, &data_path).unwrap(), address).await;
    stop.send(true).unwrap();
    service.await.unwrap().unwrap();
    Some(result)
}

async fn the_launcher_opens_a_session_on_bound_sockets(rig: &Rig) {
    serve_node(rig, async |launcher, address| {
        let link = launcher.dashboard_ticket().await.unwrap();
        assert!((1..=120).contains(&link["expiresIn"].as_u64().unwrap()));
        let ticket = link["url"].as_str().unwrap();
        let ticket = ticket
            .strip_prefix(&format!("http://{address}/#ticket="))
            .unwrap();
        let wire = exchange(ticket).replace(HOST, &address.to_string());
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(wire.as_bytes()).await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("\r\nSet-Cookie: nacre_session="));
        accepted(&text);

        // Without an approved dashboard grant the command says what to add.
        rig.admission
            .replace_grant_policy(br#"{"version":1,"grants":[]}"#)
            .unwrap();
        let Err(Failure::StatusRead { code, hint, .. }) = launcher.dashboard_ticket().await else {
            panic!("expected a refusal");
        };
        assert_eq!(code, Code::PermissionDenied);
        assert!(hint.contains("grants.json"));
    })
    .await;
}

/// Hold a paying node open for a browser. `tools/dashboard/live.mjs` and
/// `locks.mjs` run this and read the link and account from the named file. A
/// block lands every three seconds unless `<file>.hold` exists. A command from
/// the page in `<file>.run` runs with the main key and answers in `<file>.ran`.
/// `agent` sends a request as the MCP client `assistant` instead, and
/// `payment` builds the body of a session-key payment for it. `<file>.stop`
/// ends it.
#[tokio::test]
#[ignore = "waits for a browser script"]
async fn hold_a_node_for_a_browser() {
    let link = std::env::var("NACRE_DASHBOARD_LINK").expect("link file");
    let served: Vec<_> = OPERATIONS
        .iter()
        .map(|row| row.name)
        .filter(|name| registry::has_owner(name))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let paying = cards::Paying::new(&["operator"], &served, [1_000, 1]);
    // An agent whose requests wait for the page (`tools/dashboard/approvals.mjs`).
    let agent_scope = ["node/peers", "wallet/send"];
    let at = paying.rig.at;
    let grant = |principal: &str, client: &str, operations: &[&str]| {
        json!({"principal":principal,"client":client,"network":at.network,"fork":at.fork,
               "operations":operations})
    };
    let policy = json!({"version":1,"grants":[
        grant("operator", "dashboard", &served), grant("assistant", "mcp", &agent_scope),
    ]});
    paying
        .rig
        .admission
        .replace_grant_policy(policy.to_string().as_bytes())
        .unwrap();
    let assistant = Invoker {
        principal: "assistant",
        client: Client::Mcp,
    };
    let folder = paying.rig.tree.0.join("import");
    fs::create_dir(&folder).unwrap();
    let imports = paying.import_from(&folder);
    let hex = |id| blake3::Hash::from_bytes(id).to_hex().to_string();
    let provider = hex(paying.provider());
    let tab_key = URL_SAFE_NO_PAD.encode(service_fixture::public(13).to_nbe());
    paying.mine();
    paying.write_proofs(&folder);
    serve_node(&paying.rig, async |launcher, _| {
        let ticket = launcher.dashboard_ticket().await.unwrap();
        let ready = json!({"url":ticket["url"],"account":hex(paying.agent.account),
                           "provider":provider,"tab_key":tab_key,"import":folder,
                           "data":paying.rig.tree.0.join("data")});
        fs::write(&link, ready.to_string()).unwrap();
        let [stop, hold, run, ran] =
            ["stop", "hold", "run", "ran"].map(|end| format!("{link}.{end}"));
        for turn in 1..=1_200 {
            if fs::exists(&stop).unwrap() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            if let Ok(command) = fs::read(&run) {
                fs::remove_file(&run).unwrap();
                let command: Value = serde_json::from_slice(&command).unwrap();
                let input = &command["input"];
                // `mine` adds blocks at once, for dates that are far away.
                let reply = if command["name"] == "mine" {
                    (0..input["blocks"].as_u64().unwrap()).for_each(|_| paying.mine());
                    json!({ "mined": input["blocks"] })
                } else if command["name"] == "land-payment" {
                    let to = blake3::Hash::from_hex(input["to"].as_str().unwrap()).unwrap();
                    json!({"reserve": paying.land_first_payment(*to.as_bytes()).to_string()})
                } else if command["name"] == "payment" {
                    let to = blake3::Hash::from_hex(input["to"].as_str().unwrap()).unwrap();
                    let amount = input["amount"].as_str().unwrap().parse().unwrap();
                    paying.payment(*to.as_bytes(), amount)
                } else if command["name"] == "agent" {
                    // A fresh handle each time, as an MCP client attaches.
                    let (handle, _) = paying.rig.attach_for(assistant, &agent_scope, 600);
                    let decision = input["decision"]
                        .as_str()
                        .map(|id| format!("X-Nacre-Decision: {id}\r\n"))
                        .unwrap_or_default();
                    let headers = format!("Authorization: Bearer {handle}\r\n{decision}");
                    let wire = post(
                        input["path"].as_str().unwrap(),
                        &headers,
                        input["body"].as_str().unwrap(),
                    );
                    let reply = paying.rig.send(&wire).await;
                    let (_, body) = reply.split_once("\r\n\r\n").unwrap();
                    serde_json::from_str(body).unwrap()
                } else {
                    paying.terminal(command["name"].as_str().unwrap(), input)
                };
                fs::write(&ran, reply.to_string()).unwrap();
            }
            if turn % 15 == 0 && !fs::exists(&hold).unwrap() {
                paying.mine();
            }
        }
    })
    .await;
    imports.abort();
}

/// The approval in the manual covers each operation the page asks for, and
/// nothing this build does not run.
#[test]
fn the_manual_approves_what_the_page_uses() {
    let manual = include_str!("../../../../../docs/manual.md");
    let grant = manual
        .split("```json\n")
        .filter_map(|part| serde_json::from_str::<Value>(part.split("\n```").next()?).ok())
        .find(|block| block["client"] == "dashboard")
        .expect("the dashboard grant");
    let listed: Vec<_> = grant["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    assert!(listed.is_sorted_by(|left, right| left < right));
    // The shipped owners. A test build registers a few more.
    let shipped: BTreeSet<_> = include_str!("../../../tests/ops_matrix/production_routes.tsv")
        .lines()
        .filter_map(|line| line.split('\t').next())
        .collect();
    for name in &listed {
        assert!(shipped.contains(name), "{name} is not in this build");
    }
    // The page only names what these did, for example in a list of tasks.
    let by_hand = ["wallet/batch-send", "work/build", "work/check-trial"];
    for asset in ASSETS.iter().filter(|asset| asset.mime == JS) {
        let text = std::str::from_utf8(asset.body).unwrap();
        for name in shipped.iter().filter(|name| !by_hand.contains(name)) {
            assert!(
                !text.contains(&format!("'{name}'")) || listed.contains(name),
                "{} uses {name}",
                asset.path
            );
        }
    }
}

/// The page, the browser tab and AgentHub show one icon.
#[test]
fn the_logo_is_the_app_icon() {
    let logo = ASSETS
        .iter()
        .find(|asset| asset.path == "/logo.svg")
        .unwrap();
    assert_eq!(logo.body, include_bytes!("../../../../../assets/icon.svg"));
}

/// Every reason a running miner holds its work has its own words on the page.
/// Any other one would read as a miner that is off.
#[test]
fn the_page_explains_every_miner_warning() {
    use crate::local::host_state::Warning;

    let page = include_str!("state.js");
    let rows = |start: &str| -> BTreeSet<String> {
        page.split_once(start)
            .unwrap()
            .1
            .split_once("\n};")
            .unwrap()
            .0
            .lines()
            .filter_map(|line| line.trim().split_once(": ['"))
            .map(|(label, _)| label.trim_matches('\'').to_owned())
            .collect()
    };
    let (waits, works): (BTreeSet<_>, BTreeSet<_>) =
        Warning::labels().map(str::to_owned).partition(|label| {
            serde_json::from_value::<Warning>(json!(label))
                .unwrap()
                .waits()
        });
    assert_eq!(rows("const WAITS = {"), waits);
    assert_eq!(rows("const MINER = {"), works);
}

/// The page works out the ID of a file it hands over, so its table of kinds
/// and its hash context have to match the node's.
#[test]
fn the_page_knows_the_file_kinds() {
    use nacre_codec::HashContext;

    use crate::local::owners;

    let page = include_str!("files.js");
    let context = HashContext::TransportObject.derive_key_context();
    assert!(page.contains(&format!("'{context}'")));
    assert!(page.contains("all.set([1, 0, FILES[type][1]])"));
    let mut here = nacre_codec::Hasher::new(HashContext::TransportObject);
    here.update(&[1, 0, 54]);
    let node = nacre_p2p::gossip::transport_hasher(54).unwrap();
    assert_eq!(here.finalize(), node.finalize());
    let rows: Vec<_> = page
        .split_once("export const FILES = {")
        .unwrap()
        .1
        .split_once("};")
        .unwrap()
        .0
        .lines()
        .filter_map(|line| line.trim().split_once(": ["))
        .collect();
    assert_eq!(rows.len(), 7);
    // A question to a provider goes by its own hash.
    let own = HashContext::InferRequest.derive_key_context();
    let quote = HashContext::ProviderQuote.derive_key_context();
    let hashes = include_str!("hash.js");
    assert!(hashes.contains(&format!("'{own}'")) && hashes.contains(&format!("'{quote}'")));
    for (kind, row) in rows {
        let [_, tag, operation] = row
            .trim_end_matches("],")
            .split(", ")
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert_eq!(
            owners::codec(kind).unwrap().transport_kind(),
            Some(tag.parse().unwrap()),
            "{kind}"
        );
        assert!(registry::has_owner(operation.trim_matches('\'')), "{kind}");
    }
}

/// The export form names the empty settings record by its fixed ID.
#[test]
fn the_page_knows_the_empty_settings_id() {
    let id = nacre_codec::h(nacre_codec::HashContext::ApiObject, b"\x08Settings");
    let id = blake3::Hash::from_bytes(id).to_hex().to_string();
    assert!(include_str!("views/model.js").contains(&id), "{id}");
}
