use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use super::*;
use crate::{
    failure::JsonString,
    local::{
        codec::{Value, decode_document},
        launcher::Launcher,
        manifest::entries::CONTROLS,
        roots::tests::TestTree,
    },
};

const NET: (u32, u32) = (7, 42);
const READER: Invoker<'static> = Invoker {
    principal: "operator",
    client: Client::Cli,
};
const OTHER: Invoker<'static> = Invoker {
    principal: "operator",
    client: Client::Mcp,
};
const POLICY: &[u8] = br#"{"version":1,"grants":[
    {"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/status","wallet/sponsor-sign"]},
    {"principal":"operator","client":"mcp","network":7,"fork":42,"operations":["node/status"]}
]}"#;

struct Fixture {
    tree: TestTree,
    config: Root,
    launcher: Launcher,
    auth: Auth,
    bootstrap: String,
    time: Arc<AtomicU64>,
}

impl Fixture {
    fn new() -> Self {
        let tree = TestTree::new();
        let data = tree.0.join("data");
        let config_path = tree.0.join("config");
        for directory in [&data, &config_path] {
            fs::create_dir(directory).unwrap();
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config = Root::test_approved(&config_path);
        private::replace(&config, grants::POLICY_FILE, POLICY).unwrap();
        private::replace(
            &config,
            "approvals.json",
            format!(
                r#"{{"version":1,"data":{}}}"#,
                JsonString(data.to_str().unwrap())
            )
            .as_bytes(),
        )
        .unwrap();
        let launcher = Launcher::from_config(&config, &data).ok().unwrap();
        let mut auth = launcher
            .start_auth(Net::new(NET.0, NET.1).unwrap())
            .unwrap();
        let bootstrap = launcher.bootstrap_token().unwrap();
        let time = Arc::new(AtomicU64::new(1_000));
        let clock = Arc::clone(&time);
        auth.set_test_clock(move || clock.load(Ordering::Relaxed));
        Self {
            tree,
            config,
            launcher,
            auth,
            bootstrap,
            time,
        }
    }

    fn attach(&mut self, seconds: u32) -> Value {
        self.attach_raw(&attach_body(
            "operator",
            "cli",
            NET,
            r#"["node/status"]"#,
            seconds,
        ))
    }

    fn attach_raw(&mut self, body: &str) -> Value {
        control(&mut self.auth, 0, launcher(READER), &self.bootstrap, body)
    }

    fn revoke(&mut self, peer: Peer<'_>, secret: &str, id: &str) -> Value {
        control(
            &mut self.auth,
            1,
            peer,
            secret,
            &format!(r#"{{"id":{}}}"#, JsonString(id)),
        )
    }
}

fn launcher(invoking: Invoker<'_>) -> Peer<'_> {
    Peer::test_launcher(invoking)
}

fn attach_body(
    principal: &str,
    client: &str,
    net: (u32, u32),
    scopes: &str,
    seconds: u32,
) -> String {
    format!(
        r#"{{"principal":{},"client":"{client}","network":{},"fork":{},"operations":{scopes},"seconds":{seconds}}}"#,
        JsonString(principal),
        net.0,
        net.1,
    )
}

fn control(auth: &mut Auth, index: usize, peer: Peer<'_>, bearer: &str, body: &str) -> Value {
    let control = &CONTROLS[index];
    let response = auth
        .dispatch(control.path, body.as_bytes(), peer, Some(bearer))
        .unwrap();
    crate::local::codec::ControlCodec(control)
        .decode_response(&response)
        .unwrap()
}

fn data(reply: &Value) -> &Value {
    assert_eq!(
        reply.get("ok").and_then(Value::as_bool),
        Some(true),
        "{reply:?}"
    );
    reply.get("data").unwrap()
}

fn error(reply: &Value, expected: Code) {
    assert_eq!(reply.get("ok").and_then(Value::as_bool), Some(false));
    let error = reply.get("error").unwrap();
    assert_eq!(
        error.get("code").and_then(Value::as_str),
        Some(expected.as_str())
    );
    assert_eq!(error.get("deadline"), Some(&Value::Null));
}

fn field<'a>(reply: &'a Value, name: &str) -> &'a str {
    data(reply).get(name).and_then(Value::as_str).unwrap()
}

#[test]
fn bootstrap_file_is_private_exact_and_reserved() {
    let fixture = Fixture::new();
    let path = fixture.tree.0.join("data").join(TOKEN_FILE);
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.len(), TOKEN_BYTES as usize);
    assert_eq!(bytes, fixture.bootstrap.as_bytes());
    assert!(
        bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert!(
        fixture
            .launcher
            .root(crate::local::launcher::RootKind::Data)
            .ok()
            .unwrap()
            .open_read(TOKEN_FILE)
            .is_err()
    );
    assert!(matches!(
        fixture.launcher.start_auth(Net::new(NET.0, NET.1).unwrap()),
        Err(Code::Busy)
    ));
    fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(
        fixture.launcher.bootstrap_token(),
        Err(Code::Unauthenticated)
    ));
}

#[test]
fn attach_requires_the_unix_launcher_and_matches_invoker_and_net() {
    let mut fixture = Fixture::new();
    let body = attach_body(READER.principal, "cli", NET, r#"["node/status"]"#, 60);
    for peer in [
        Peer::Scoped(READER),
        Peer::UnixLauncher(UnixLauncher {
            uid: Uid::from_raw(Uid::effective().as_raw() ^ 1),
            invoking: READER,
        }),
    ] {
        error(
            &control(&mut fixture.auth, 0, peer, &fixture.bootstrap, &body),
            Code::Unauthenticated,
        );
    }
    error(
        &fixture.attach_raw(&attach_body(
            "operator",
            "mcp",
            NET,
            r#"["node/status"]"#,
            60,
        )),
        Code::PermissionDenied,
    );
    error(
        &fixture.attach_raw(&attach_body(
            "different",
            "cli",
            NET,
            r#"["node/status"]"#,
            60,
        )),
        Code::PermissionDenied,
    );
    error(
        &fixture.attach_raw(&attach_body(
            "operator",
            "cli",
            (NET.0, NET.1 + 1),
            r#"["node/status"]"#,
            60,
        )),
        Code::WrongBranch,
    );
    error(
        &fixture.attach_raw(&attach_body(
            "operator",
            "unknown",
            NET,
            r#"["node/status"]"#,
            60,
        )),
        Code::InvalidArgument,
    );
    error(
        &fixture.attach_raw(&attach_body("", "cli", NET, r#"["node/status"]"#, 60)),
        Code::InvalidArgument,
    );
    let issued = fixture.attach(60);
    let handle = field(&issued, "handle");
    error(
        &control(&mut fixture.auth, 0, launcher(READER), handle, &body),
        Code::Unauthenticated,
    );
    assert!(matches!(
        fixture
            .auth
            .authorize_operation(READER, &fixture.bootstrap, "node/status"),
        Err(Code::Unauthenticated)
    ));
    assert!(matches!(
        fixture
            .auth
            .authorize_operation(OTHER, handle, "node/status"),
        Err(Code::PermissionDenied)
    ));
    fixture
        .auth
        .set_active_net(Net::new(NET.0, NET.1 + 1).unwrap());
    assert!(matches!(
        fixture
            .auth
            .authorize_operation(READER, handle, "node/status"),
        Err(Code::WrongBranch)
    ));
}

#[test]
fn archive_read_grant_survives_expiry_and_restart_until_revoked() {
    use crate::local::retention::CHECK;

    let mut fixture = Fixture::new();
    let policy = br#"{"version":1,"grants":[
        {"principal":"operator","client":"cli","network":7,"fork":42,"operations":["archive/check","node/status"]}
    ]}"#;
    fixture.auth.replace_grant_policy(policy).unwrap();
    let scope = attach_body("operator", "cli", NET, r#"["archive/check"]"#, 0);
    let issued = fixture.attach_raw(&scope);
    let bearer = field(&issued, "handle");
    let id = field(&issued, "id");
    let ephemeral = fixture.attach(28_800);
    let ephemeral = field(&ephemeral, "handle");
    fixture.time.store(30_000_000, Ordering::Relaxed);
    assert!(
        fixture
            .auth
            .authorize_operation(READER, bearer, CHECK)
            .is_ok()
    );
    assert!(matches!(
        fixture
            .auth
            .authorize_operation(READER, ephemeral, "node/status"),
        Err(Code::Unauthenticated)
    ));
    error(
        &fixture.attach_raw(&attach_body(
            "operator",
            "cli",
            NET,
            r#"["archive/check","node/status"]"#,
            0,
        )),
        Code::InvalidArgument,
    );

    let Fixture {
        tree: _tree,
        launcher,
        auth,
        ..
    } = fixture;
    drop(auth);
    let net = Net::new(NET.0, NET.1).unwrap();
    let mut auth = launcher.start_auth(net).unwrap();
    assert!(auth.authorize_operation(READER, bearer, CHECK).is_ok());
    assert!(matches!(
        auth.authorize_operation(READER, bearer, "node/status"),
        Err(Code::PermissionDenied)
    ));
    assert!(matches!(
        auth.authorize_operation(OTHER, bearer, CHECK),
        Err(Code::PermissionDenied)
    ));
    auth.replace_grant_policy(POLICY).unwrap();
    assert!(matches!(
        auth.authorize_operation(READER, bearer, CHECK),
        Err(Code::PermissionDenied)
    ));
    auth.replace_grant_policy(policy).unwrap();

    let bootstrap = launcher.bootstrap_token().unwrap();
    let reply = control(
        &mut auth,
        1,
        Peer::test_launcher(READER),
        &bootstrap,
        &format!(r#"{{"id":{}}}"#, JsonString(id)),
    );
    assert_eq!(data(&reply).get("accepted"), Some(&Value::Bool(true)));
    assert!(matches!(
        auth.authorize_operation(READER, bearer, CHECK),
        Err(Code::Unauthenticated)
    ));
    drop(auth);
    let auth = launcher.start_auth(net).unwrap();
    assert!(matches!(
        auth.authorize_operation(READER, bearer, CHECK),
        Err(Code::Unauthenticated)
    ));
}

#[test]
fn validates_lifetimes_and_expires_at_the_exact_millisecond() {
    let mut fixture = Fixture::new();
    error(&fixture.attach(0), Code::InvalidArgument);
    assert_eq!(field(&fixture.attach(1), "expires_ms"), "2000");
    assert_eq!(field(&fixture.attach(28_800), "expires_ms"), "28801000");
    error(&fixture.attach(28_801), Code::InvalidArgument);
    let issued = fixture.attach(60);
    assert_eq!(field(&issued, "expires_ms"), "61000");
    let handle = field(&issued, "handle");
    fixture.time.store(60_999, Ordering::Relaxed);
    let id = fixture
        .auth
        .authorize_operation(READER, handle, "node/status")
        .unwrap();
    assert!(
        fixture
            .auth
            .authorize_job(&id, READER, "node/status")
            .is_ok()
    );
    fixture.time.store(61_000, Ordering::Relaxed);
    assert!(matches!(
        fixture
            .auth
            .authorize_operation(READER, handle, "node/status"),
        Err(Code::Unauthenticated)
    ));
    assert_eq!(
        fixture.auth.authorize_job(&id, READER, "node/status"),
        Err(Code::Unauthenticated)
    );
    error(
        &fixture.revoke(Peer::Scoped(READER), handle, id.as_str()),
        Code::Unauthenticated,
    );
}

#[test]
fn scopes_are_exact_sorted_bounded_and_live_without_human_authority() {
    let mut fixture = Fixture::new();
    for scopes in [
        "[]",
        r#"["node/status","node/status"]"#,
        r#"["wallet/sponsor-sign","node/status"]"#,
        r#"["nacre_node_status"]"#,
        r#"["nödé/status"]"#,
        r#"["auth/attach"]"#,
    ] {
        error(
            &fixture.attach_raw(&attach_body("operator", "cli", NET, scopes, 60)),
            Code::InvalidArgument,
        );
    }
    let too_many = format!("[{}]", [r#""node/status""#; 257].join(","));
    error(
        &fixture.attach_raw(&attach_body("operator", "cli", NET, &too_many, 60)),
        Code::TooLarge,
    );
    error(
        &fixture.attach_raw(&attach_body("operator", "cli", NET, r#"["node/stop"]"#, 60)),
        Code::PermissionDenied,
    );

    let issued = fixture.attach_raw(&attach_body(
        "operator",
        "cli",
        NET,
        r#"["node/status","wallet/sponsor-sign"]"#,
        60,
    ));
    let handle = field(&issued, "handle");
    let id = fixture
        .auth
        .authorize_operation(READER, handle, "node/status")
        .unwrap();
    assert!(matches!(
        fixture
            .auth
            .authorize_operation(READER, handle, "wallet/sponsor-sign"),
        Err(Code::HumanActionRequired)
    ));
    assert_eq!(
        fixture
            .auth
            .authorize_job(&id, READER, "wallet/sponsor-sign"),
        Err(Code::HumanActionRequired)
    );
    assert!(matches!(
        fixture
            .auth
            .authorize_operation(READER, handle, "wallet/submit"),
        Err(Code::PermissionDenied)
    ));

    let file = fixture.tree.0.join("config").join(grants::POLICY_FILE);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        fixture.auth.authorize_job(&id, READER, "node/status"),
        Err(Code::PermissionDenied)
    );
    fs::remove_file(file).unwrap();
    assert!(matches!(
        fixture
            .auth
            .authorize_operation(READER, handle, "node/status"),
        Err(Code::PermissionDenied)
    ));
    private::replace(&fixture.config, grants::POLICY_FILE,
        br#"{"version":1,"grants":[{"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/status"]}]}"#,
    ).unwrap();
    assert_eq!(
        fixture.auth.authorize_job(&id, READER, "node/status"),
        Err(Code::PermissionDenied)
    );
    data(&fixture.attach(60));
}

#[test]
fn self_revocation_and_bootstrap_revocation_cannot_cross_as_a_handle() {
    let mut fixture = Fixture::new();
    let first = fixture.attach(60);
    let second = fixture.attach(60);
    let (own, handle) = (field(&first, "id"), field(&first, "handle"));
    let (other, other_handle) = (field(&second, "id"), field(&second, "handle"));
    assert_ne!(own, other);
    assert_ne!(handle, other_handle);
    let bootstrap = fixture.bootstrap.clone();
    error(
        &fixture.revoke(Peer::Scoped(READER), handle, other),
        Code::PermissionDenied,
    );
    error(
        &fixture.revoke(Peer::Scoped(OTHER), handle, own),
        Code::PermissionDenied,
    );
    error(
        &fixture.revoke(Peer::Scoped(READER), &bootstrap, other),
        Code::Unauthenticated,
    );
    assert_eq!(
        data(&fixture.revoke(Peer::Scoped(READER), handle, own)).get("accepted"),
        Some(&Value::Bool(true))
    );
    error(
        &fixture.revoke(Peer::Scoped(READER), handle, own),
        Code::Unauthenticated,
    );
    assert!(
        fixture
            .auth
            .authorize_operation(READER, other_handle, "node/status")
            .is_ok()
    );
    data(&fixture.revoke(launcher(READER), &bootstrap, other));
    assert!(matches!(
        fixture
            .auth
            .authorize_operation(READER, other_handle, "node/status"),
        Err(Code::Unauthenticated)
    ));
}

#[test]
fn an_oversized_host_policy_uses_a_policy_specific_error() {
    let mut fixture = Fixture::new();
    let names = [r#""node/status""#; 257].join(",");
    let policy = format!(
        r#"{{"version":1,"grants":[{{"principal":"operator","client":"cli","network":7,"fork":42,"operations":[{names}]}}]}}"#
    );
    private::replace(&fixture.config, grants::POLICY_FILE, policy.as_bytes()).unwrap();

    let reply = fixture.attach(60);
    error(&reply, Code::TooLarge);
    let error = reply.get("error").unwrap();
    assert_eq!(
        error.get("message").and_then(Value::as_str),
        Some("The host grant policy exceeds a processing limit.")
    );
    assert!(
        error
            .get("hint")
            .and_then(Value::as_str)
            .unwrap()
            .contains("available host memory")
    );
}

#[test]
fn revocation_walks_descendants_and_keeps_unrelated_grants() {
    let mut fixture = Fixture::new();
    let parent = fixture.attach(60);
    let unrelated = fixture.attach(60);
    let parent_handle = field(&parent, "handle");
    let child = fixture.auth.derive(READER, parent_handle).unwrap();
    let grandchild = fixture.auth.derive(READER, &child.secret).unwrap();
    let sibling = fixture.auth.derive(READER, parent_handle).unwrap();
    assert_eq!(grandchild.expires_ms, 61_000);
    assert!(
        fixture
            .auth
            .authorize_job(&grandchild.id, READER, "node/status")
            .is_ok()
    );

    data(&fixture.revoke(Peer::Scoped(READER), &child.secret, child.id.as_str()));
    assert!(
        fixture
            .auth
            .authorize_operation(READER, parent_handle, "node/status")
            .is_ok()
    );
    assert_eq!(
        fixture
            .auth
            .authorize_job(&grandchild.id, READER, "node/status"),
        Err(Code::Unauthenticated)
    );
    assert!(
        fixture
            .auth
            .authorize_operation(READER, &sibling.secret, "node/status")
            .is_ok()
    );

    data(&fixture.revoke(Peer::Scoped(READER), parent_handle, field(&parent, "id")));
    assert!(matches!(
        fixture
            .auth
            .authorize_operation(READER, &sibling.secret, "node/status"),
        Err(Code::Unauthenticated)
    ));
    assert!(
        fixture
            .auth
            .authorize_operation(READER, field(&unrelated, "handle"), "node/status")
            .is_ok()
    );
}

#[test]
fn a_single_root_revocation_invalidates_an_intact_three_generation_tree() {
    let mut fixture = Fixture::new();
    let root = fixture.attach(60);
    let unrelated = fixture.attach(60);
    let root_handle = field(&root, "handle");
    let child = fixture.auth.derive(READER, root_handle).unwrap();
    let grandchild = fixture.auth.derive(READER, &child.secret).unwrap();
    let sibling = fixture.auth.derive(READER, root_handle).unwrap();
    let subtree = [
        (root_handle, GrantId::from_wire(field(&root, "id"))),
        (&child.secret, child.id),
        (&grandchild.secret, grandchild.id),
        (&sibling.secret, sibling.id),
    ];
    for (handle, id) in &subtree {
        assert!(
            fixture
                .auth
                .authorize_operation(READER, handle, "node/status")
                .is_ok_and(|authorized| authorized == *id)
        );
        assert!(
            fixture
                .auth
                .authorize_job(id, READER, "node/status")
                .is_ok()
        );
    }

    data(&fixture.revoke(Peer::Scoped(READER), root_handle, field(&root, "id")));

    for (handle, id) in subtree {
        assert!(matches!(
            fixture
                .auth
                .authorize_operation(READER, handle, "node/status"),
            Err(Code::Unauthenticated)
        ));
        assert_eq!(
            fixture.auth.authorize_job(&id, READER, "node/status"),
            Err(Code::Unauthenticated)
        );
    }
    let unrelated = fixture
        .auth
        .authorize_operation(READER, field(&unrelated, "handle"), "node/status")
        .unwrap();
    assert!(
        fixture
            .auth
            .authorize_job(&unrelated, READER, "node/status")
            .is_ok()
    );
}

#[test]
fn restart_replaces_bootstrap_and_drops_all_issued_credentials() {
    let mut fixture = Fixture::new();
    let issued = fixture.attach(60);
    let handle = field(&issued, "handle");
    let child = fixture.auth.derive(READER, handle).unwrap();
    let id = fixture
        .auth
        .authorize_operation(READER, handle, "node/status")
        .unwrap();
    drop(fixture.auth);
    let mut restarted = fixture
        .launcher
        .start_auth(Net::new(NET.0, NET.1).unwrap())
        .unwrap();
    let clock = fixture.time;
    restarted.clock = Box::new(move || Ok(clock.load(Ordering::Relaxed)));
    let bootstrap = fixture.launcher.bootstrap_token().unwrap();
    assert_ne!(bootstrap, fixture.bootstrap);
    let body = attach_body("operator", "cli", NET, r#"["node/status"]"#, 60);
    error(
        &control(
            &mut restarted,
            0,
            launcher(READER),
            &fixture.bootstrap,
            &body,
        ),
        Code::Unauthenticated,
    );
    assert!(matches!(
        restarted.authorize_operation(READER, handle, "node/status"),
        Err(Code::Unauthenticated)
    ));
    assert!(matches!(
        restarted.authorize_operation(READER, &child.secret, "node/status"),
        Err(Code::Unauthenticated)
    ));
    assert_eq!(
        restarted.authorize_job(&id, READER, "node/status"),
        Err(Code::Unauthenticated)
    );
    data(&control(
        &mut restarted,
        0,
        launcher(READER),
        &bootstrap,
        &body,
    ));
}

#[test]
fn requests_cannot_change_host_approvals() {
    let mut fixture = Fixture::new();
    let approvals = fixture.tree.0.join("config/approvals.json");
    let original = fs::read(&approvals).unwrap();
    let response = fixture
        .auth
        .dispatch(
            "/v1/approve-dir",
            br#"{"data":"/"}"#,
            launcher(READER),
            Some(&fixture.bootstrap),
        )
        .unwrap();
    error(
        &decode_document(
            &response,
            r#"{ok:false,error:{code:Code,message:Text,hint:Text,deadline:null}}"#,
        )
        .unwrap(),
        Code::NotFound,
    );
    let body = attach_body("operator", "cli", NET, r#"["node/status"]"#, 60);
    let injected = format!(r#"{{"data":"/",{}"#, &body[1..]);
    error(&fixture.attach_raw(&injected), Code::InvalidArgument);
    assert_eq!(fs::read(approvals).unwrap(), original);
    assert_eq!(
        private::read(&fixture.config, grants::POLICY_FILE, 2048).unwrap(),
        POLICY
    );
}

#[test]
fn dashboard_ticket_and_session_use_exclusive_parent_bounded_deadlines() {
    const ORIGIN: &str = "http://127.0.0.1:8080";
    let mut fixture = Fixture::new();
    fixture.auth.replace_grant_policy(br#"{"version":1,"grants":[{"principal":"operator","client":"dashboard","network":7,"fork":42,"operations":["node/status"]}]}"#).unwrap();
    let subject = Invoker {
        principal: "operator",
        client: Client::Dashboard,
    };
    let attach = |fixture: &mut Fixture, seconds| {
        let input = attach_body("operator", "dashboard", NET, r#"["node/status"]"#, seconds);
        let reply = control(
            &mut fixture.auth,
            0,
            launcher(subject),
            &fixture.bootstrap,
            &input,
        );
        (
            field(&reply, "id").to_owned(),
            field(&reply, "handle").to_owned(),
        )
    };

    let (parent, bearer) = attach(&mut fixture, 28_800);
    let expired = fixture.auth.issue_ticket(&bearer, ORIGIN).unwrap();
    assert_eq!(expired.expires_ms, 121_000);
    fixture.time.store(121_000, Ordering::Relaxed);
    assert!(matches!(
        fixture.auth.exchange_ticket(&expired.secret, ORIGIN),
        Err(Code::Unauthenticated)
    ));

    let ticket = fixture.auth.issue_ticket(&bearer, ORIGIN).unwrap();
    fixture.time.store(ticket.expires_ms - 1, Ordering::Relaxed);
    assert!(matches!(
        fixture
            .auth
            .exchange_ticket(&ticket.secret, "http://127.0.0.1:8081"),
        Err(Code::Unauthenticated)
    ));
    let (session, csrf) = fixture
        .auth
        .exchange_ticket(&ticket.secret, ORIGIN)
        .unwrap();
    assert_eq!(session.expires_ms, 28_801_000);
    assert!(matches!(
        fixture.auth.exchange_ticket(&ticket.secret, ORIGIN),
        Err(Code::Unauthenticated)
    ));
    assert!(matches!(
        fixture.auth.resolve_handle(&session.secret),
        Err(Code::Unauthenticated)
    ));
    assert!(matches!(
        fixture
            .auth
            .resolve_session(&session.secret, &session.secret),
        Err(Code::Unauthenticated)
    ));
    assert!(fixture.auth.resolve_session(&session.secret, &csrf).is_ok());

    let pending = fixture.auth.issue_ticket(&bearer, ORIGIN).unwrap();
    let bootstrap = fixture.bootstrap.clone();
    let reply = fixture.revoke(launcher(subject), &bootstrap, &parent);
    assert_eq!(
        data(&reply).get("accepted").and_then(Value::as_bool),
        Some(true)
    );
    assert!(matches!(
        fixture.auth.resolve_session(&session.secret, &csrf),
        Err(Code::Unauthenticated)
    ));
    assert!(matches!(
        fixture.auth.exchange_ticket(&pending.secret, ORIGIN),
        Err(Code::Unauthenticated)
    ));

    let (_, bearer) = attach(&mut fixture, 1);
    let ticket = fixture.auth.issue_ticket(&bearer, ORIGIN).unwrap();
    let now = fixture.time.load(Ordering::Relaxed);
    assert_eq!(ticket.expires_ms, now + 1_000);
    let (session, csrf) = fixture
        .auth
        .exchange_ticket(&ticket.secret, ORIGIN)
        .unwrap();
    assert_eq!(session.expires_ms, ticket.expires_ms);
    fixture
        .time
        .store(session.expires_ms - 1, Ordering::Relaxed);
    assert!(fixture.auth.resolve_session(&session.secret, &csrf).is_ok());
    fixture.time.store(session.expires_ms, Ordering::Relaxed);
    assert!(matches!(
        fixture.auth.resolve_session(&session.secret, &csrf),
        Err(Code::Unauthenticated)
    ));
}

#[test]
fn dashboard_ticket_expires_during_the_policy_read() {
    const ORIGIN: &str = "http://127.0.0.1:8080";
    let mut fixture = Fixture::new();
    fixture.auth.replace_grant_policy(br#"{"version":1,"grants":[{"principal":"operator","client":"dashboard","network":7,"fork":42,"operations":["node/status"]}]}"#).unwrap();
    let subject = Invoker {
        principal: "operator",
        client: Client::Dashboard,
    };
    let input = attach_body("operator", "dashboard", NET, r#"["node/status"]"#, 28_800);
    let attached = control(
        &mut fixture.auth,
        0,
        launcher(subject),
        &fixture.bootstrap,
        &input,
    );
    let ticket = fixture
        .auth
        .issue_ticket(field(&attached, "handle"), ORIGIN)
        .unwrap();
    let deadline = ticket.expires_ms;
    let reads = AtomicU64::new(0);
    fixture.auth.set_test_clock(move || {
        if reads.fetch_add(1, Ordering::Relaxed) < 2 {
            deadline - 1
        } else {
            deadline
        }
    });

    assert!(matches!(
        fixture.auth.exchange_ticket(&ticket.secret, ORIGIN),
        Err(Code::Unauthenticated)
    ));
}

#[test]
fn browser_consent_is_bound_to_one_session_and_exact_request_bytes() {
    const ORIGIN: &str = "http://127.0.0.1:8080";
    const OP: &str = "approval/deny";
    let mut fixture = Fixture::new();
    let auth = &mut fixture.auth;
    auth.replace_grant_policy(br#"{"version":1,"grants":[{"principal":"operator","client":"dashboard","network":7,"fork":42,"operations":["approval/deny"]}]}"#).unwrap();
    let page = Invoker {
        client: Client::Dashboard,
        ..READER
    };
    let body = attach_body("operator", "dashboard", NET, r#"["approval/deny"]"#, 600);
    let attached = control(auth, 0, launcher(page), &fixture.bootstrap, &body);
    let mut session = || {
        let ticket = auth
            .issue_ticket(field(&attached, "handle"), ORIGIN)
            .unwrap();
        auth.exchange_ticket(&ticket.secret, ORIGIN).unwrap().0.id
    };
    let first = session();
    let second = session();
    let body = format!(r#"{{"id":"{}"}}"#, "ab".repeat(32));
    let raw = body.as_bytes();
    let consent = auth.open_review(&first, OP, raw).unwrap();
    let stale = Err(Code::StaleReference);
    assert_eq!(auth.take_consent(&second, OP, raw, &consent), stale);
    assert_eq!(auth.take_consent(&first, OP, raw, &consent), Ok(()));
    assert_eq!(auth.take_consent(&first, OP, raw, &consent), stale);

    let replaced = auth.open_review(&first, OP, raw).unwrap();
    let current = auth.open_review(&first, OP, raw).unwrap();
    assert_eq!(auth.take_consent(&first, OP, raw, &replaced), stale);
    let changed = format!(" {body}");
    assert_eq!(
        auth.take_consent(&first, OP, changed.as_bytes(), &current),
        stale
    );
    assert_eq!(auth.take_consent(&first, OP, raw, &current), stale);

    let expiring = auth.open_review(&first, OP, raw).unwrap();
    fixture.time.store(121_000, Ordering::Relaxed);
    assert_eq!(auth.take_consent(&first, OP, raw, &expiring), stale);
}
