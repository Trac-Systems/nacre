use std::{
    fs,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use nacre_exam::ObjectKey;
use nacre_order::node::{At, BranchSnapshot, Check, Coordinator, Select};
use nacre_replay::Stage;
use nacre_rules::{Genesis, ParameterTable};
use serde_json::{Value, json};

use super::{Case, Key};
use super::{
    Outcome, array,
    c22::{Foreground, bind_denied, endpoints, foreground, provision, publish_first},
    checked_archive,
    clients::{
        Endpoints, Fixture, Identity,
        Transport::{Tcp, Unix},
        private_dirs,
    },
    daemon_process::STARTUP_WAIT,
    error,
    fixture::{atomic_write, hash_text},
    mcp::Session,
    text,
};

const STATUS: &str = "jobs/status";
const LIST: &str = "jobs/list";
const CANCEL: &str = "jobs/cancel";
const OPERATIONS: &[&str] = &[CANCEL, LIST, STATUS];
const OPERATOR: &[&str] = &[CANCEL, LIST, STATUS, "node/stop"];
const COVERAGE: &[Key<'static>] = &[
    Key::Operation(STATUS),
    Key::Operation(LIST),
    Key::Operation(CANCEL),
];

pub(super) const CASES: &[Case] = &[
    Case {
        name: "job_owners",
        covers: COVERAGE,
        run: job_owners,
    },
    Case {
        name: "retained_jobs",
        covers: COVERAGE,
        run: retained_jobs,
    },
];

fn job_owners(_: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    for (binding, prefix, separator) in [
        ("cli", "nacre ", " "),
        ("mcp", "nacre_", "_"),
        ("http", "/v1/", "/"),
    ] {
        let registry = &inventory["data"]["registries"][binding];
        for operation in OPERATIONS {
            let row = array(&registry["operations"])
                .iter()
                .find(|row| row["name"] == *operation)
                .unwrap();
            assert_eq!(row["handler_registered"], true, "{binding} {operation}");
            assert_eq!(
                row["spelling"],
                format!("{prefix}{}", operation.replace('/', separator))
            );
        }
    }
    Outcome::Passed
}

pub(super) fn checked_snapshot(fixture: &Fixture<'_>, genesis: &Genesis, at: At) -> BranchSnapshot {
    let data = fixture.data();
    let scratch = fixture.root().join("job-snapshot");
    fs::create_dir(&scratch).unwrap();
    let tokenizer = nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap();
    let mut reads = nacre_order::node::InspectionReadBudget::from_volume(&data).unwrap();
    Coordinator::inspect(
        (&data, &scratch),
        &checked_archive::bundle(genesis),
        &ParameterTable::private_tiny(),
        tokenizer.into(),
        |key: ObjectKey, _| {
            Ok(checked_archive::traces()
                .get(Stage::Genesis, key.kind.name(), &key.id)
                .ok()
                .map(|record| record.wire().to_vec()))
        },
        &mut reads,
        |node| {
            let pin = node.read(Select::Head)?;
            assert_eq!(pin.at(), at);
            Ok(pin.snapshot())
        },
    )
    .unwrap()
}

// Production job creation waits for combined ledger accounting. Write previous-session
// records while the daemon is stopped so it loads them through normal recovery.
fn seed(
    data: &Path,
    principal: &str,
    snapshot: BranchSnapshot,
    genesis: [u8; 32],
    id: u8,
    cancelled: bool,
) -> PathBuf {
    let principal = blake3::derive_key("nacre/local/job-principal/v1", principal.as_bytes());
    let owner = hash_text(principal);
    let id = [id; 32];
    let path = data.join("local-objects").join("job-records").join(&owner);
    private_dirs(&path);
    let path = path.join(format!("job-{owner}-{}.v2", hash_text(id)));
    assert!(!path.exists());
    let at = snapshot.head;
    let point =
        json!({"network":at.network,"fork":at.fork,"height":at.height,"block_id":at.block_id});
    let original_grant = [42u8; 32];
    let body = json!({"principal":principal,"job":{
        "id":id,"grant":original_grant,"hosted":false,"at":point,"genesis":genesis,
        "head":point,"split_id":snapshot.split_id,"revision":snapshot.revision,
        "caps":{"requests":1,"fee_cap":0,"spend_cap":0,"expiry":null},
        "done":0,"total":1,"state":if cancelled { json!({"Cancelled":null}) } else { json!("Queued") }
    }}).to_string();
    let seal = hash_text(blake3::derive_key(
        "nacre/local/job-record/v2",
        body.as_bytes(),
    ));
    atomic_write(&path, format!("{seal}\n{body}").as_bytes()).unwrap();
    path
}

fn progress(at: At, id: &str, state: &str, job_error: Value) -> Value {
    json!({
        "job_id":id,"state":state,"done":"0","total":"1",
        "at":{"network":at.network,"fork":at.fork,"height":at.height.to_string(),
            "block_id":hash_text(at.block_id)},
        "result":null,"error":job_error,"operation":null
    })
}

fn ok(data: &Value) -> Value {
    json!({"ok":true,"data":data})
}

fn page(items: &[&Value]) -> Value {
    ok(&json!({"items":items,"next_cursor":null}))
}

fn stale_cursor() -> Value {
    json!({"ok":false,"error":{
        "code":"stale-cursor","message":"The cursor has expired or changed.","hint":"","deadline":null
    }})
}

#[derive(Clone, Copy)]
enum Request<'a> {
    Status(&'a str),
    List(Option<&'a str>),
    Cancel(&'a str),
}

impl Request<'_> {
    fn name(self) -> &'static str {
        match self {
            Self::Status(_) => "status",
            Self::List(_) => "list",
            Self::Cancel(_) => "cancel",
        }
    }

    fn body(self) -> String {
        match self {
            Self::Status(id) | Self::Cancel(id) => json!({"job_id":id}),
            Self::List(None) => json!({"limit":1}),
            Self::List(Some(cursor)) => json!({"limit":1,"cursor":cursor}),
        }
        .to_string()
    }

    fn cli(self, fixture: &Fixture<'_>, exit: i32) -> Value {
        let mut args = vec!["jobs", self.name()];
        match self {
            Self::Status(id) | Self::Cancel(id) => args.extend(["--job-id", id]),
            Self::List(cursor) => {
                args.extend(["--limit", "1"]);
                if let Some(cursor) = cursor {
                    args.extend(["--cursor", cursor]);
                }
            }
        }
        fixture.cli_json(&args, exit)
    }

    fn mcp(self, mcp: &mut Session) -> Value {
        let reply = mcp.call(&format!("nacre_jobs_{}", self.name()), &self.body());
        Self::mcp_envelope(reply)
    }

    fn approved_mcp(self, fixture: &Fixture<'_>, mcp: &mut Session) -> Value {
        let operation = format!("jobs/{}", self.name());
        match fixture.reviewed_tool(mcp, &operation, &self.body()) {
            Ok(reply) => Self::mcp_envelope(reply),
            Err(refusal) => refusal,
        }
    }

    fn mcp_envelope(reply: Value) -> Value {
        let envelope = &reply["structuredContent"];
        assert_eq!(reply["isError"] == true, envelope["ok"] == false, "{reply}");
        envelope.clone()
    }

    fn http(self, endpoints: &Endpoints, handle: &str, status: u16, expected: &Value) {
        let path = format!("/v1/jobs/{}", self.name());
        for transport in [Unix, Tcp] {
            assert_eq!(
                endpoints.post(transport, &path, handle, &self.body(), status),
                *expected,
                "{path}"
            );
        }
    }
}

pub(super) fn attach(fixture: &Fixture<'_>, endpoints: &Endpoints, operations: &[&str]) -> Value {
    let mut body = fixture.attach_body(Identity::Cli, operations);
    body["seconds"] = json!(60);
    endpoints.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &body.to_string(),
        200,
    )["data"]
        .clone()
}

pub(super) fn stop(fixture: &Fixture<'_>, mut child: Foreground) {
    assert_eq!(
        fixture.cli_json(&["node", "stop"], 0),
        ok(&json!({"accepted":true}))
    );
    let deadline = Instant::now() + STARTUP_WAIT;
    loop {
        if let Some(exit) = child.0.try_wait().unwrap() {
            assert!(exit.success(), "{exit}");
            break;
        }
        assert!(Instant::now() < deadline, "node did not stop");
        thread::sleep(Duration::from_millis(20));
    }
    Endpoints::assert_closed(&fixture.data());
}

fn saved_files(data: &Path, records: &[PathBuf]) -> Vec<Vec<u8>> {
    records
        .iter()
        .cloned()
        .chain([data.join("journal/attempts.v1")])
        .map(|path| fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display())))
        .collect()
}

fn retained_jobs(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    let at = publish_first(&data, &genesis, Check::Sample);
    let snapshot = checked_snapshot(fixture, &genesis, at);
    let operator_scope = fixture.attach_body(Identity::Cli, OPERATOR);
    let mcp_scope = fixture.attach_body(Identity::Mcp, OPERATIONS);
    let operator_principal = text(&operator_scope["principal"]);
    let mcp_principal = text(&mcp_scope["principal"]);
    let records = [
        seed(
            &data,
            operator_principal,
            snapshot,
            genesis.hash(),
            2,
            false,
        ),
        seed(&data, operator_principal, snapshot, genesis.hash(), 3, true),
        seed(&data, mcp_principal, snapshot, genesis.hash(), 4, false),
        seed(&data, mcp_principal, snapshot, genesis.hash(), 5, true),
    ];
    fixture.grants(OPERATOR, OPERATIONS);
    let operator_id = hash_text([2; 32]);
    let assistant_id = hash_text([4; 32]);
    let status = Request::Status(&operator_id);
    let first = Request::List(None);
    let cancel = Request::Cancel(&operator_id);
    let mut mcp = fixture.mcp();
    for request in [status, first, cancel] {
        assert_eq!(request.cli(fixture, 2), error("unavailable"));
        assert_eq!(request.mcp(&mut mcp), error("unavailable"));
    }
    mcp.close();

    let (child, started) = foreground(fixture, &[]);
    if bind_denied(&started) {
        let mut child = child;
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        return Outcome::BindSkipped;
    }

    let operator = progress(at, &operator_id, "paused", Value::Null);
    let operator_last = progress(at, &hash_text([3; 32]), "cancelled", json!("cancelled"));
    let assistant = progress(at, &assistant_id, "paused", Value::Null);
    let assistant_last = progress(at, &hash_text([5; 32]), "cancelled", json!("cancelled"));
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["data"]["head"], operator["at"]);
    let bound = endpoints(&data);
    let scope = attach(fixture, &bound, OPERATOR);
    let handle = text(&scope["handle"]);
    let mut mcp = fixture.mcp();

    assert_eq!(status.cli(fixture, 0), ok(&operator));
    status.http(&bound, handle, 200, &ok(&operator));
    assert_eq!(Request::Status(&assistant_id).approved_mcp(fixture, &mut mcp), ok(&assistant));
    let foreign = Request::Status(&assistant_id);
    assert_eq!(foreign.cli(fixture, 3), error("not-found"));
    foreign.http(&bound, handle, 404, &error("not-found"));
    assert_eq!(status.approved_mcp(fixture, &mut mcp), error("not-found"));

    let first_cli = first.cli(fixture, 0);
    let first_mcp = first.approved_mcp(fixture, &mut mcp);
    let cursor = text(&first_cli["data"]["next_cursor"]);
    let mcp_cursor = text(&first_mcp["data"]["next_cursor"]);
    assert_eq!(
        first_cli,
        ok(&json!({"items":[operator],"next_cursor":cursor}))
    );
    assert_eq!(
        first_mcp,
        ok(&json!({"items":[assistant],"next_cursor":mcp_cursor}))
    );
    first.http(&bound, handle, 200, &first_cli);

    let continuation = Request::List(Some(cursor));
    let mcp_continuation = Request::List(Some(mcp_cursor));
    let last = page(&[&operator_last]);
    let mcp_last = page(&[&assistant_last]);
    assert_eq!(continuation.cli(fixture, 0), last);
    continuation.http(&bound, handle, 200, &last);
    assert_eq!(mcp_continuation.approved_mcp(fixture, &mut mcp), mcp_last);
    assert_eq!(mcp_continuation.cli(fixture, 3), stale_cursor());
    mcp_continuation.http(&bound, handle, 409, &stale_cursor());
    assert_eq!(continuation.approved_mcp(fixture, &mut mcp), stale_cursor());

    let saved = saved_files(&data, &records);
    let denied = error("permission-denied");
    let foreign_cancel = Request::Cancel(&assistant_id);
    assert_eq!(foreign_cancel.cli(fixture, 3), error("not-found"));
    foreign_cancel.http(&bound, handle, 404, &error("not-found"));
    assert_eq!(cancel.approved_mcp(fixture, &mut mcp), error("not-found"));
    assert_eq!(
        mcp.call("nacre_node_stop", "{}")["structuredContent"],
        denied
    );
    assert_eq!(status.cli(fixture, 0), ok(&operator));
    assert_eq!(continuation.cli(fixture, 0), last);
    assert_eq!(mcp_continuation.approved_mcp(fixture, &mut mcp), mcp_last);
    assert_eq!(saved_files(&data, &records), saved);

    // Check both a live handle whose host approval was withdrawn and a handle
    // explicitly revoked through the private control route.
    fixture.grants(&["node/stop"], &[]);
    for (request, mcp_request) in [
        (status, Request::Status(&assistant_id)),
        (first, first),
        (continuation, mcp_continuation),
        (cancel, Request::Cancel(&assistant_id)),
    ] {
        assert_eq!(request.cli(fixture, 3), denied);
        assert_eq!(mcp_request.mcp(&mut mcp), denied);
        request.http(&bound, handle, 403, &denied);
    }
    fixture.grants(OPERATOR, OPERATIONS);
    let revoke = json!({"id":scope["id"]}).to_string();
    assert_eq!(
        bound.post(Unix, "/v1/auth/revoke", handle, &revoke, 200),
        ok(&json!({"accepted":true}))
    );
    for request in [status, first, continuation, cancel] {
        request.http(&bound, handle, 401, &error("unauthenticated"));
    }
    let restart_scope = attach(fixture, &bound, OPERATOR);
    let restart_handle = text(&restart_scope["handle"]);
    status.http(&bound, restart_handle, 200, &ok(&operator));
    assert_eq!(saved_files(&data, &records), saved);
    let cancel_body = cancel.body();
    let accepted = ok(&json!({"accepted":true}));
    assert_eq!(
        bound.post(Unix, "/v1/jobs/cancel", restart_handle, &cancel_body, 200),
        accepted
    );
    assert_eq!(Request::Cancel(&assistant_id).approved_mcp(fixture, &mut mcp), accepted);
    let operator = progress(at, &operator_id, "cancelled", json!("cancelled"));
    let assistant = progress(at, &assistant_id, "cancelled", json!("cancelled"));
    status.http(&bound, restart_handle, 200, &ok(&operator));
    let saved = saved_files(&data, &records);
    mcp.close();
    stop(fixture, child);

    // Restart over a changed retained set. The earlier IDs and the unrelated
    // principal remain intact, and the old session's cursor and handle fail.
    seed(
        &data,
        operator_principal,
        snapshot,
        genesis.hash(),
        1,
        false,
    );
    let (child, started) = foreground(fixture, &[]);
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["data"]["head"], operator["at"]);
    let restarted = endpoints(&data);
    status.http(&restarted, restart_handle, 401, &error("unauthenticated"));
    let scope = attach(fixture, &restarted, OPERATOR);
    let handle = text(&scope["handle"]);
    assert_eq!(status.cli(fixture, 0), ok(&operator));
    status.http(&restarted, handle, 200, &ok(&operator));
    assert_eq!(continuation.cli(fixture, 3), stale_cursor());
    continuation.http(&restarted, handle, 409, &stale_cursor());

    let new = progress(at, &hash_text([1; 32]), "paused", Value::Null);
    let mut cursor = None;
    for (item, more) in [(&new, true), (&operator, true), (&operator_last, false)] {
        let request = Request::List(cursor.as_deref());
        let reply = request.cli(fixture, 0);
        let next = &reply["data"]["next_cursor"];
        assert_eq!(reply, ok(&json!({"items":[item],"next_cursor":next})));
        request.http(&restarted, handle, 200, &reply);
        if more {
            cursor = Some(text(next).to_owned());
        } else {
            assert!(next.is_null());
        }
    }

    let mut mcp = fixture.mcp();
    assert_eq!(Request::Status(&assistant_id).approved_mcp(fixture, &mut mcp), ok(&assistant));
    assert_eq!(mcp_continuation.approved_mcp(fixture, &mut mcp), stale_cursor());
    let reply = first.approved_mcp(fixture, &mut mcp);
    let cursor = text(&reply["data"]["next_cursor"]);
    assert_eq!(
        reply,
        ok(&json!({"items":[assistant],"next_cursor":cursor}))
    );
    assert_eq!(Request::List(Some(cursor)).approved_mcp(fixture, &mut mcp), mcp_last);
    assert_eq!(saved_files(&data, &records), saved);
    cancel.http(&restarted, handle, 200, &ok(&json!({"accepted":false})));
    mcp.close();
    stop(fixture, child);
    Outcome::Passed
}
