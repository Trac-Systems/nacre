//! Run the compiled shared inventory against the foreground node.
//! Check registered routes on both listeners and the CLI, and exercise the
//! approval boundary over MCP stdio.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::{fs::DirBuilderExt, process::CommandExt},
    path::Path,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, HashContext, Hasher, VarU64};
use nacre_order::node::At;
use nacre_replay::Stage;
use nacre_scorer::{
    Scorer, Vector,
    vector::{Answer, Case},
};
use serde_json::{Value, json};

use super::{
    binaries, checked_archive,
    clients::{Endpoints, Fixture, Identity, Transport},
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start_with},
    matrix::settle,
    mcp, trainhost,
};

use super::action_wire;

const OUTCOMES: &str = include_str!("production_routes.tsv");
const ABSENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// Rows that a closed profile refuses before their owners.
const CLOSED: [&str; 6] = [
    "serve/check-external",
    "serve/paid-check",
    "serve/request",
    "serve/set-price",
    "serve/start",
    "wallet/contract-call",
];

#[derive(Clone, Copy, Debug)]
enum Surface {
    Unix,
    Tcp,
    Cli,
}

impl Surface {
    const LOCAL: [Self; 3] = [Self::Unix, Self::Tcp, Self::Cli];

    fn key(self) -> &'static str {
        match self {
            Self::Unix => "http",
            Self::Tcp => "http",
            Self::Cli => "cli",
        }
    }

    fn destination(self) -> &'static str {
        match self {
            Self::Unix => "unix",
            Self::Tcp => "tcp",
            Self::Cli => "cli",
        }
    }
}

fn reads_private_input(name: &str) -> bool {
    matches!(
        name,
        "safety/preview" | "safety/prepare" | "work/pledge" | "work/repair-submit"
    )
}

struct Routes {
    registries: Value,
    owners: BTreeMap<&'static str, &'static str>,
}

impl Routes {
    fn load(fixture: &Fixture<'_>) -> Self {
        let output = fixture.cli(&["interface", "inventory", "--json"]);
        assert!(output.status.success(), "interface inventory failed");
        let inventory: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(inventory["ok"], true);
        let registries = inventory["data"]["registries"].clone();
        let mut owners = BTreeMap::new();
        let mut rows = BTreeSet::new();
        for line in OUTCOMES.lines() {
            assert!(rows.insert(line), "duplicate route row: {line}");
            let (name, outcome) = line.split_once('\t').unwrap();
            // The first row is the current baseline. Later rows can retain
            // an older result from a merged branch.
            owners.entry(name).or_insert(outcome);
        }
        let names = |row: &Value| text(row, "name").to_owned();
        let cli = registries["cli"]["operations"].as_array().unwrap();
        let declared: BTreeSet<_> = cli.iter().map(names).collect();
        assert_eq!(declared.len(), cli.len(), "duplicate CLI operation");
        for binding in ["http", "cli", "mcp"] {
            let operations = registries[binding]["operations"].as_array().unwrap();
            let registered: BTreeSet<_> = operations
                .iter()
                .filter(|row| row["handler_registered"] == true)
                .map(|row| text(row, "name"))
                .collect();
            // A join that registers or removes an owner updates the
            // expectations: name the rows to add or drop.
            let recorded: BTreeSet<_> = owners.keys().copied().collect();
            assert_eq!(
                registered,
                recorded,
                "{binding}: owners without an expectation {:?}, expectations without an owner {:?}",
                registered.difference(&recorded).collect::<Vec<_>>(),
                recorded.difference(&registered).collect::<Vec<_>>()
            );
            assert_eq!(operations.len(), declared.len(), "{binding}");
            assert_eq!(
                operations.iter().map(names).collect::<BTreeSet<_>>(),
                declared,
                "{binding}"
            );
        }
        Self { registries, owners }
    }

    fn row(&self, binding: &str, operation: &str) -> &Value {
        self.registries[binding]["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == operation)
            .unwrap_or_else(|| panic!("missing {binding} operation {operation}"))
    }

    fn expected(&self, surface: Surface, row: &Value) -> &'static str {
        let name = text(row, "name");
        if matches!(surface, Surface::Cli) && reads_private_input(name) {
            return "missing-data";
        }
        if row["human_guarded"] == true {
            return "human-action-required";
        }
        if name == "archive/check" && matches!(surface, Surface::Tcp) {
            return "permission-denied";
        }
        // Closed profiles refuse an approved principal (`op45.rs`).
        if CLOSED.contains(&name) {
            return "unsupported";
        }
        // Registered owners use explicit baseline outcomes. The registry
        // returns not-found for the remaining rows after dispatch.
        self.owners.get(name).copied().unwrap_or("not-found")
    }

    fn names(&self) -> impl Iterator<Item = &str> {
        self.registries["cli"]["operations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| text(row, "name"))
    }
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("missing {field}"))
}

fn reference(kind: &str, id: &str, bytes: usize) -> Value {
    json!({"type":kind,"id":id,"bytes":bytes.to_string()})
}

struct Samples {
    at: Value,
    genesis: String,
    landed: &'static str,
    probe: Value,
    account: String,
}

impl Samples {
    fn request(&self, row: &Value) -> Value {
        let name = text(row, "name");
        if name == "model/follow" {
            return json!({"head":true});
        }
        let select = json!({"head":true});
        let genesis = json!({"height":"0"});
        let budget = json!({
            "account":self.account,"key_id":0,"fee_cap":"0","spend_cap":"0","expiry":"25","requests":1
        });
        let input = |field: &Value| {
            let key = text(field, "name");
            let shape = text(field, "schema");
            match (key, shape) {
                ("action", "Wire<Action>") => json!(action_wire::action(
                    u8::try_from(row["action_tag"].as_u64().unwrap()).unwrap()
                )),
                ("actions", "[Wire<Action>,64]") => json!([action_wire::action(0)]),
                ("backend", _) => json!("cpu"),
                ("key", "H") if name == "node/peer-add" => json!(hash_text([0; 32])),
                ("mode", "U") if name == "node/relay-set" => json!(1),
                ("source", "Select") if matches!(name, "exam/plan" | "exam/plan-view") => {
                    json!({"height":"1"})
                }
                ("start", "N") if matches!(name, "exam/plan" | "exam/plan-view") => json!("1"),
                ("draw_height", "N") if name == "exam/view" => json!("5"),
                ("comparison", "N") => json!("1"),
                ("position", "N") => json!("4294967296"),
                ("at", "At")
                    if matches!(name, "chain/dispute-review" | "wallet/review-ownership") =>
                {
                    let mut stale = self.at.clone();
                    stale["block_id"] = json!(ABSENT);
                    stale
                }
                ("length", "U") => json!(16),
                ("source", "Select") if name == "verify/block" => json!({"height":"1"}),
                ("from", "Select") => json!({"height":"1"}),
                ("to", "Select") if name == "model/diff" => json!({"height":"2"}),
                ("id", "H") if name == "chain/search" => self.at["block_id"].clone(),
                ("genesis", "H") => json!(self.genesis),
                ("commit", "H") => json!(self.landed),
                ("account" | "payout", "H") => json!(self.account),
                ("probe", _) => self.probe.clone(),
                (_, "H") => json!(ABSENT),
                (_, "H|null") => Value::Null,
                (_, "true") => json!(true),
                (_, "B") => json!(false),
                (_, "U") => json!(0),
                (_, "A" | "N") => json!("0"),
                (_, "Wire<Proof>" | "bytes<65536>") => json!("AA"),
                (_, "Text" | "Text<1024>" | "Text<16384>" | "Label") => json!("routes"),
                (_, "At") => self.at.clone(),
                (_, "Select") => select.clone(),
                (_, "Budget") => budget.clone(),
                (_, "TrainingRoom") => json!({
                    "memory_bytes":"1","storage_bytes":"1","device_millis":"1","evaluation_millis":"0"
                }),
                (_, "Price") => json!({"price_in":"0","price_out":"0"}),
                (_, "Submit" | "TransferSubmit") => {
                    let valid_until = if name == "chain/dispute" {
                        // The CLI validates the filing deadline before its terminal guard.
                        (text(&self.at, "height").parse::<u64>().unwrap() + 1).to_string()
                    } else {
                        "25".to_owned()
                    };
                    json!({
                        "at":self.at,"sender":self.account,"lane":0,"nonce":"0","max_base_fee":"1","tip":"0",
                        "unit_limit":"500000","valid_until":valid_until,"sponsor":null,"payer_proof":null,
                        "memo":"","budget":budget
                    })
                }
                (_, "[H,128]" | "[PredictedLink,128]") => json!([]),
                (_, "[TrainingKeyItem,16]") => json!([{"kind":"revoke","fingerprint":ABSENT}]),
                (_, "Agent") => {
                    json!({"source":select,"profile":"inert","budget":budget,"signals":0})
                }
                (_, "Payment") => json!({
                    "network":self.at["network"],"fork":self.at["fork"],"to":self.account,
                    "asset":ABSENT,"amount":"1","valid_until":"25","memo":"routes"
                }),
                (_, "Chat") => json!({
                    "source":{"latest":true},"messages":[{"role":"user","content":"routes"}],
                    "tools":[],"mode":"AA","max_tokens":1
                }),
                (_, "Export") => {
                    let mut hasher = Hasher::new(HashContext::ApiObject);
                    hasher.update(&VarU64(8).encode_to_vec());
                    hasher.update(b"Settings");
                    json!({
                        "source":genesis,"codec":"safetensors","settings":reference("Settings",&hash_text(hasher.finalize()),0),
                        "slice":"AA","score":false,"path":"routes"
                    })
                }
                (_, kind) if kind.starts_with("Ref<") => {
                    reference(&kind[4..kind.len() - 1], ABSENT, 1)
                }
                _ => panic!("missing sample for {name} field {key} ({shape})"),
            }
        };
        Value::Object(
            row["input"]["fields"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|field| field["required"] == true)
                .map(|field| (text(field, "name").to_owned(), input(field)))
                .collect(),
        )
    }
}

fn cli(fixture: &Fixture<'_>, row: &Value, spelling: &str, input: &Value, exit: i32) -> Value {
    let output = fixture
        .cli_command()
        .args(["--json", "--data"])
        .arg(fixture.data())
        .args(spelling.strip_prefix("nacre ").unwrap().split_whitespace())
        .args(
            row["input"]["fields"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|field| {
                    let value = input.get(text(field, "name"))?;
                    let argument = match value.as_str() {
                        Some(string) => string.to_owned(),
                        None => value.to_string(),
                    };
                    Some(format!("{}={argument}", text(field, "cli_flag")))
                }),
        )
        .process_group(0)
        .output()
        .unwrap();
    let reply: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("missing JSON envelope for {spelling}"));
    assert_eq!(output.status.code(), Some(exit), "{spelling}: {reply}");
    assert!(output.stderr.is_empty(), "{spelling} produced stderr");
    reply
}

/// An expected outcome whose immediate reply is a success. `job:<code>`
/// declares a job that starts and then fails with that code, so a job
/// that reaches only a guard is never counted as a success.
fn succeeds(expected: &str) -> bool {
    matches!(expected, "ok" | "job" | "follow") || expected.starts_with("job:")
}

fn assert_reply(context: &str, reply: &Value, expected: &str) {
    if succeeds(expected) {
        assert_eq!(reply["ok"], true, "{context}: {reply}");
        assert!(reply.get("data").is_some(), "{context}: {reply}");
        assert_eq!(reply.as_object().unwrap().len(), 2, "{context}: {reply}");
    } else {
        assert_eq!(reply["ok"], false, "{context}: {reply}");
        assert_eq!(reply["error"]["code"], expected, "{context}: {reply}");
        assert_eq!(reply.as_object().unwrap().len(), 2, "{context}: {reply}");
        let error = reply["error"].as_object().unwrap();
        assert_eq!(error.len(), 4, "{context}: {reply}");
        assert!(error["message"].is_string() && error["hint"].is_string());
        assert!(error.contains_key("deadline"));
    }
}

fn tool(session: &mut mcp::Session, spelling: &str, input: &Value, expected: &str) -> Value {
    let reply = session.call(spelling, &input.to_string());
    let result = &reply["structuredContent"];
    assert_reply(spelling, result, expected);
    assert_eq!(
        reply["isError"].as_bool().unwrap_or(false),
        result["ok"] == false,
        "{spelling}"
    );
    result.clone()
}

struct Runner<'a, 'b> {
    fixture: &'a Fixture<'b>,
    routes: &'a Routes,
    endpoints: Endpoints,
    surface: Surface,
    handle: String,
}

impl<'a, 'b> Runner<'a, 'b> {
    fn new(
        fixture: &'a Fixture<'b>,
        routes: &'a Routes,
        endpoints: Endpoints,
        surface: Surface,
        scope: &[&str],
    ) -> Self {
        let grant = attach(fixture, &endpoints, scope);
        Self {
            fixture,
            routes,
            endpoints,
            surface,
            handle: text(&grant, "handle").to_owned(),
        }
    }

    fn call(&mut self, operation: &str, input: &Value, expected: &str) -> Value {
        self.reply(operation, input, expected)["data"].clone()
    }

    /// The whole envelope of one call on this runner's surface.
    fn reply(&mut self, operation: &str, input: &Value, expected: &str) -> Value {
        let row = self.routes.row(self.surface.key(), operation);
        let spelling = text(row, "spelling");
        let success = succeeds(expected);
        let context = format!("{:?} {operation}", self.surface);
        let reply = match self.surface {
            Surface::Unix | Surface::Tcp => {
                let transport = match self.surface {
                    Surface::Unix => Transport::Unix,
                    _ => Transport::Tcp,
                };
                let status = match expected {
                    _ if success => 200,
                    "invalid-argument" => 400,
                    "not-found" => 404,
                    "human-action-required" | "permission-denied" => 403,
                    "filing-in-progress" | "missing-data" | "stale-reference" | "unsupported" => {
                        409
                    }
                    _ => panic!("missing HTTP status for {expected}"),
                };
                self.endpoints.post(
                    transport,
                    spelling,
                    &self.handle,
                    &input.to_string(),
                    status,
                )
            }
            Surface::Cli => cli(
                self.fixture,
                row,
                spelling,
                input,
                if success { 0 } else { 3 },
            ),
        };
        assert_reply(&context, &reply, expected);
        reply
    }

    fn settled(&mut self, operation: &str, id: &Value) -> Value {
        assert_eq!(id.as_str().map(str::len), Some(64), "{operation} job ID");
        let status =
            settle(|| json!({"data":self.call("jobs/status", &json!({"job_id":id}), "ok")}));
        assert_eq!(status["data"]["job_id"], *id, "{operation}: {status}");
        status["data"].clone()
    }

    fn completed(&mut self, operation: &str, id: &Value) -> Value {
        let status = self.settled(operation, id);
        assert_eq!(status["operation"], operation, "{status}");
        assert_eq!(status["state"], "complete", "{operation}: {status}");
        assert_eq!(
            status["result"]["type"], "Artifact",
            "{operation}: {status}"
        );
        status["result"]["id"].clone()
    }

    /// One call whose envelope is kept for the comparison across surfaces.
    fn logged(
        &mut self,
        log: &mut Observed,
        operation: &str,
        input: &Value,
        expected: &str,
    ) -> Value {
        let reply = self.reply(operation, input, expected);
        let data = reply["data"].clone();
        log.replies
            .insert(format!("{:02} {operation}", log.replies.len()), reply);
        data
    }

    /// A completed job whose final status is kept for the comparison.
    fn finished(&mut self, log: &mut Observed, operation: &str, id: &Value) -> Value {
        let artifact = self.completed(operation, id);
        let status = self.call("jobs/status", &json!({"job_id":id}), "ok");
        log.settled
            .insert(format!("{:02} {operation}", log.settled.len()), status);
        artifact
    }

    fn verify_verdict(&mut self, artifact_id: &Value) {
        let mut read = |id: &Value| {
            let encoded = self.call(
                "jobs/read",
                &json!({"id":id,"offset":"0","length":4096}),
                "ok",
            );
            let bytes = URL_SAFE_NO_PAD.decode(encoded.as_str().unwrap()).unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()
        };
        let artifact = read(artifact_id);
        assert_eq!(artifact["kind"], "Verdict", "{artifact}");
        let verdict = read(&artifact["digest"]);
        assert_eq!(verdict["valid"], true, "{verdict}");
    }
}

fn attach(fixture: &Fixture<'_>, endpoints: &Endpoints, scope: &[&str]) -> Value {
    let mut args = fixture.attach_body(Identity::Cli, scope);
    args["seconds"] = json!(1800);
    let response = endpoints.post(
        Transport::Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &args.to_string(),
        200,
    );
    assert_eq!(response["ok"], true);
    response["data"].clone()
}

fn check_controls(fixture: &Fixture<'_>, endpoints: &Endpoints, port: u16) {
    let subject = fixture.attach_body(Identity::Cli, &["chain/head"]);
    let reply = endpoints.post(
        Transport::Tcp,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &subject.to_string(),
        401,
    );
    assert_reply("TCP bootstrap attach", &reply, "unauthenticated");
    let grant = attach(fixture, endpoints, &["chain/head"]);
    let handle = text(&grant, "handle");
    // The ticket route answers on both transports, but only for a
    // dashboard attachment; a bearer exchange stays unsupported.
    for (path, body, status, code) in [
        (
            "/v1/auth/ticket",
            json!({"origin": format!("http://127.0.0.1:{port}")}),
            403,
            "permission-denied",
        ),
        (
            "/v1/auth/exchange",
            json!({"ticket":"routes"}),
            409,
            "unsupported",
        ),
    ] {
        for transport in [Transport::Unix, Transport::Tcp] {
            let reply = endpoints.post(transport, path, handle, &body.to_string(), status);
            assert_reply(path, &reply, code);
        }
    }
    let reply = endpoints.post(
        Transport::Tcp,
        "/v1/auth/revoke",
        handle,
        &json!({"id":grant["id"]}).to_string(),
        200,
    );
    assert_eq!(reply, json!({"ok":true,"data":{"accepted":true}}));
    let reply = endpoints.post(Transport::Unix, "/v1/chain/head", handle, "{}", 401);
    assert_reply("revoked handle", &reply, "unauthenticated");
}

fn local_node_only(fixture: &Fixture<'_>) {
    let command = fixture.cli_command();
    assert!(
        !Path::new(command.get_program())
            .with_file_name("sidecar")
            .exists(),
        "the route matrix requires a build directory without a sidecar bundle"
    );
}

fn archive_node() -> (Fixture<'static>, At, String) {
    let fixture = Fixture::new(binaries());
    local_node_only(&fixture);
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    copy_node_catalog(&data);
    let head = checked_archive::publish(
        &data,
        &checked_archive::bundle(&genesis),
        Stage::MainOne,
        1..=1,
    );
    fixture.grants(ARCHIVE_SCOPE, ARCHIVE_SCOPE);
    (fixture, head, hash_text(genesis.hash()))
}

const ARCHIVE_SCOPE: &[&str] = &["archive/check", "node/status", "node/stop"];

fn exercise_archive(
    (fixture, head, genesis): &(Fixture<'_>, At, String),
    routes: &Routes,
    surface: Surface,
) -> Option<Value> {
    // Archive custody replays synchronously under the client's reply deadline.
    // Use one checked block here and leave landed-edit audits to worker jobs.
    let (node, endpoints) = start_with(fixture, *head, &["--kind", "archive"])?;
    let mut runner = Runner::new(fixture, routes, endpoints, surface, ARCHIVE_SCOPE);
    let at = point(head.network, head.height, head.block_id);
    let status = runner.call("node/status", &json!({}), "ok");
    assert_eq!(status["kind"], "archive");
    assert_eq!(status["verified"], at);
    let input = json!({"challenge":ABSENT,"genesis":genesis,"split":null,"at":at});
    let expected = routes.expected(surface, routes.row(surface.key(), "archive/check"));
    let reply = runner.reply("archive/check", &input, expected);
    let result = &reply["data"];
    if expected == "ok" {
        assert_eq!(result["at"], at);
        assert_eq!(result["challenge"], ABSENT);
        assert_eq!(result["checked"], true);
        assert_eq!(result["custody"], true);
    }
    assert_eq!(runner.call("node/stop", &json!({}), "ok")["accepted"], true);
    node.wait();
    Some(reply)
}

fn exercise_training(routes: &Routes, surface: Surface) -> Observed {
    // Each filing gets its own genesis and producer. Reusing the same signed
    // commitment after publication would only test a duplicate or late filing.
    let fixture = Fixture::new(binaries());
    let genesis = write_node_definition(&fixture.data());
    copy_tokenizer(&fixture.data());
    copy_node_catalog(&fixture.data());
    let terms = trainhost::write(
        &fixture.data(),
        trainhost::archive(genesis.hash()),
        Identity::Cli.principal(),
        genesis.network.id(),
    );
    let scope = [
        "jobs/read",
        "jobs/status",
        "node/status",
        "work/agent-start",
        "work/agent-status",
        "work/agent-stop",
        "work/build",
        "work/check-local",
        "work/check-trial",
        "work/commit",
        "work/my-edits",
        "work/results",
        "work/reveal",
    ];
    fixture.grants(&scope, &scope);
    local_node_only(&fixture);
    let head = At {
        network: genesis.network.id(),
        fork: 0,
        height: 0,
        block_id: genesis.hash(),
    };
    let (node, endpoints) =
        start_with(&fixture, head, &[]).expect("listeners were available for the baseline");
    let mut runner = Runner::new(&fixture, routes, endpoints, surface, &scope);
    let mut log = Observed::default();
    let agent = json!({"agent":trainhost::agent(terms.work_account)});
    let first = runner.logged(&mut log, "work/agent-start", &agent, "job");
    let status = runner.logged(&mut log, "work/agent-status", &first, "ok");
    assert_eq!(status["operation"], "work/agent-start");
    assert_eq!(status["state"], "complete", "{status}");
    let second = runner.logged(&mut log, "work/agent-start", &agent, "job");
    let stopped = runner.logged(&mut log, "work/agent-stop", &second, "ok");
    assert_eq!(stopped["accepted"], true);
    assert_eq!(
        runner.logged(&mut log, "work/agent-status", &second, "ok")["state"],
        "cancelled"
    );
    let built = runner.logged(&mut log, "work/build", &agent, "job");
    runner.finished(&mut log, "work/build", &built["job_id"]);
    let checked = runner.logged(
        &mut log,
        "work/check-local",
        &json!({"source":{"head":true},"payload":terms.payload}),
        "job",
    );
    runner.finished(&mut log, "work/check-local", &checked["job_id"]);
    let commit = hash_text(terms.commitment);
    let receipt = runner.logged(&mut log, "work/commit", &terms.commit, "ok");
    assert_eq!(receipt["id"], commit);
    assert_eq!(receipt["burn_if_registered"], "0");
    assert_eq!(receipt["burn_if_skipped"], "0");
    assert_eq!(receipt["refund_on_omission"], "0");
    assert_eq!(receipt["burn_at_parent"], "0");
    let deadline = Instant::now() + Duration::from_secs(60);
    while runner.call("node/status", &json!({}), "ok")["head"]["height"] != "1" {
        assert!(
            Instant::now() < deadline,
            "commit was never published on {surface:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    runner.logged(&mut log, "work/commit", &terms.commit, "filing-in-progress");
    let edits = runner.logged(
        &mut log,
        "work/my-edits",
        &json!({"account":hash_text(terms.account)}),
        "ok",
    );
    assert_eq!(edits["items"][0]["id"], commit);
    let results = runner.logged(&mut log, "work/results", &json!({"commit":commit}), "ok");
    assert!(
        results["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["name"] == "measured.available")
    );
    runner.logged(&mut log, "work/reveal", &terms.reveal, "missing-data");

    // The signed opening was made on the fixture branch's draw. Its landing
    // parent registers the same commitment. The committed edit holds the
    // guarded stop, so end the node without a drain and adopt that branch.
    drop(node);
    let parent = checked_archive::publish(
        &fixture.data(),
        &checked_archive::bundle(&genesis),
        Stage::MainOne,
        1..=17,
    );
    let (_node, endpoints) =
        start_with(&fixture, parent, &[]).expect("listeners were available for the baseline");
    let mut runner = Runner::new(&fixture, routes, endpoints, surface, &scope);
    // The edit's paired test on the landing parent. The baseline has no
    // training host, so there the same job reaches only the human guard.
    let trial = json!({"opening":terms.reveal["opening"],"source":{"head":true}});
    let trial = runner.logged(&mut log, "work/check-trial", &trial, "job");
    runner.finished(&mut log, "work/check-trial", &trial["job_id"]);
    log
}

/// One surface's envelopes: each row's immediate reply and, for a job,
/// its final status.
#[derive(Default)]
struct Observed {
    replies: BTreeMap<String, Value>,
    settled: BTreeMap<String, Value>,
}

// Dependencies are real results from earlier operations on this surface.
fn exercise(runner: &mut Runner<'_, '_>, samples: &Samples, probe_bytes: usize) -> Observed {
    let ordered = [
        "jobs/import",
        "model/diff",
        "model/export",
        "model/update",
        "model/follow",
        "jobs/cancel",
        "wallet/watch-add",
        "wallet/accounts",
        "wallet/watch-remove",
    ];
    let tail: Vec<_> = runner
        .routes
        .names()
        .filter(|name| !ordered.contains(name) && !matches!(*name, "archive/check" | "node/stop"))
        .collect();
    let mut diff = Value::Null;
    let mut artifact = Value::Null;
    let mut follower = Value::Null;
    let mut export_path = String::new();
    let mut export_index = Value::Null;
    let mut observed = Observed::default();
    for name in ordered.into_iter().chain(tail) {
        let row = runner.routes.row(runner.surface.key(), name);
        let expected = runner.routes.expected(runner.surface, row);
        let mut input = samples.request(row);
        match name {
            "jobs/import" => {
                input = json!({
                    "path":"probe.nbe","type":"Vector","bytes":probe_bytes.to_string(),
                    "digest":samples.probe["id"]
                })
            }
            // An unnamed checkpoint requires human action before
            // a sync job can consult peers. The baseline has no sidecar.
            "node/sync" => {
                input["checkpoint"] = reference("Checkpoint", ABSENT, 1);
            }
            "model/update" => input["to"] = json!({"height":"0"}),
            "jobs/cancel" => input["job_id"] = follower.clone(),
            "jobs/status" | "jobs/page" => input["job_id"] = diff.clone(),
            "jobs/read" => input["id"] = artifact.clone(),
            "model/export" => input["export"]["path"] = json!(runner.surface.destination()),
            "verify/export-file" => input = json!({"index":export_index,"path":export_path}),
            _ => {}
        }
        let reply = runner.reply(name, &input, expected);
        let result = reply["data"].clone();
        observed.replies.insert(name.to_owned(), reply);
        if let Some(code) = expected.strip_prefix("job:") {
            let status = runner.settled(name, &result["job_id"]);
            assert_eq!(status["state"], "failed", "{name}: {status}");
            assert_eq!(status["error"], code, "{name}: {status}");
            observed.settled.insert(name.to_owned(), status);
            continue;
        }
        if expected == "job" {
            let id = &result["job_id"];
            let completed = runner.completed(name, id);
            let status = runner.call("jobs/status", &json!({"job_id":id}), "ok");
            observed.settled.insert(name.to_owned(), status);
            match name {
                "model/diff" => {
                    diff = id.clone();
                    artifact = completed;
                }
                "model/export" => {
                    let folder = runner.surface.destination();
                    let root = runner.fixture.root().join("export").join(folder);
                    let raw = fs::read(root.join(nacre_export::INDEX_FILE)).unwrap();
                    let index = nacre_export::ExportIndex::decode_exact_with(
                        &raw,
                        nacre_export::ObjectLimit::INITIAL,
                    )
                    .unwrap();
                    export_index = reference("ExportIndex", &hash_text(index.id()), raw.len());
                    export_path = format!("{folder}/{}", index.files.as_slice()[0].path.as_str());
                }
                "verify/block" | "verify/edit" | "verify/export-file" | "verify/model-hash"
                | "model/verify" => runner.verify_verdict(&completed),
                _ => {}
            }
        }
        match name {
            "model/follow" => {
                follower = result["job_id"].clone();
                let deadline = Instant::now() + Duration::from_secs(60);
                while runner.call("node/status", &json!({}), "ok")["installed_at"] != samples.at {
                    let status = runner.call("jobs/status", &json!({"job_id":follower}), "ok");
                    assert_eq!(status["state"], "running", "{status}");
                    assert!(
                        Instant::now() < deadline,
                        "model/follow did not install head"
                    );
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            "jobs/cancel" => {
                assert_eq!(result["accepted"], true);
                let status = runner.call("jobs/status", &json!({"job_id":follower}), "ok");
                assert_eq!(status["state"], "cancelled");
            }
            "jobs/status" => assert_eq!(result["state"], "complete"),
            "jobs/page" => assert!(!result["items"].as_array().unwrap().is_empty()),
            "jobs/read" => assert!(!result.as_str().unwrap().is_empty()),
            "chain/head" => assert_eq!(result, samples.at),
            "exam/plan" => {
                assert_eq!(result["at"]["height"], "1");
                assert_eq!(result["deadline"]["start"], "1");
                assert_eq!(result["deadline"]["anchor"], samples.genesis);
                assert_eq!(result["enabled"], false);
                assert_eq!(result["rows"], "1544");
            }
            // Policy 0 has the plan header only, with no family rows.
            "exam/plan-view" => {
                let rows: Vec<_> = result["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| {
                        assert_eq!(row["at"]["height"], "1");
                        (text(row, "name"), text(row, "value"), text(row, "unit"))
                    })
                    .collect();
                assert_eq!(
                    rows,
                    [
                        ("plan/anchor", "0", "height"),
                        ("plan/start", "1", "height"),
                        ("plan/scale", "0", "scale"),
                        ("plan/rows", "1544", "rows"),
                        ("plan/families", "0", "families"),
                        ("plan/enabled", "0", "families"),
                        ("plan/next_update", "-1", "height"),
                    ]
                );
                assert_eq!(result["next_cursor"], Value::Null);
            }
            "upgrade/set-signals" => assert_eq!(result["accepted"], true),
            "upgrade/my-signals" => assert_eq!(result, 0),
            "node/status" | "node/start-info" => assert_eq!(result["head"], samples.at),
            "node/principal" => {
                let principal = Identity::Cli.principal();
                assert_eq!(result["principal"], principal);
                assert_eq!(
                    result["work_account"],
                    hash_text(blake3::derive_key(
                        "nacre/local/job-principal/v1",
                        principal.as_bytes()
                    ))
                );
            }
            "serve/tab-key-create" => check_tab_key(&result),
            "serve/tab-keys" => {
                let items = result["items"].as_array().unwrap();
                assert!(items.contains(&observed.replies["serve/tab-key-create"]["data"]));
                for key in items {
                    check_tab_key(key);
                }
            }
            "wallet/session-status" => {
                let grant = &result["grant"];
                assert!(
                    grant["operations"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(name))
                );
                assert!(text(grant, "expires_ms").parse::<u64>().unwrap() > 0);
            }
            "consent/status" => {
                let mut scope = if matches!(runner.surface, Surface::Cli) {
                    vec![name]
                } else {
                    runner.routes.names().collect()
                };
                scope.sort_unstable();
                assert_eq!(result["operations"], json!(scope));
                assert!(text(&result, "expires_ms").parse::<u64>().unwrap() > 0);
                assert_eq!(result["host"], Value::Null);
            }
            "wallet/accounts" => assert_eq!(result["items"][0]["account"], samples.account),
            "wallet/watch-remove" => assert_eq!(result["accepted"], true),
            _ => {}
        }
    }
    observed
}

fn check_tab_key(key: &Value) {
    let public = URL_SAFE_NO_PAD.decode(text(key, "key")).unwrap();
    assert!(matches!(
        nacre_crypto::PublicKey::from_nbe(&public).unwrap(),
        nacre_crypto::PublicKey::Hybrid { .. }
    ));
    assert_eq!(key["digest"], blake3::hash(&public).to_hex().as_str());
}

fn check_aliases(fixture: &Fixture<'_>, routes: &Routes, samples: &Samples, bound: bool) {
    let aliases = routes.registries["cli"]["aliases"].as_array().unwrap();
    for alias in aliases {
        let name = text(alias, "operation");
        let row = routes.row("cli", name);
        let input = samples.request(row);
        let (exit, expected) = if bound {
            (3, routes.expected(Surface::Cli, row))
        } else {
            (2, "unavailable")
        };
        let canonical = cli(fixture, row, text(row, "spelling"), &input, exit);
        assert_reply(name, &canonical, expected);
        let spelling = text(alias, "spelling");
        assert_eq!(
            cli(fixture, row, spelling, &input, exit),
            canonical,
            "{spelling}"
        );
    }
}

/// Every row under principals granted every other operation. Both listeners
/// answer a handle scoped to the other operations and the runner's full
/// handle once the live grant no longer names the row. The CLI and the MCP
/// tool attach under the same narrowed grant, as does each CLI alias. All
/// of them refuse with one envelope before any effect: the human guard for
/// H rows, otherwise permission-denied.
fn check_denied(runner: &mut Runner<'_, '_>, samples: &Samples, scope: &[&str]) {
    let (fixture, routes) = (runner.fixture, runner.routes);
    let jobs = runner.call("jobs/list", &json!({}), "ok");
    let aliases = routes.registries["cli"]["aliases"].as_array().unwrap();
    let mut mcp = fixture.mcp();
    for operation in routes.names() {
        let others: Vec<_> = scope
            .iter()
            .copied()
            .filter(|name| *name != operation)
            .collect();
        let narrow = attach(fixture, &runner.endpoints, &others);
        fixture.grants(&others, &others);
        let row = routes.row("cli", operation);
        let input = samples.request(row);
        let expected = if row["human_guarded"] == true {
            "human-action-required"
        } else {
            "permission-denied"
        };
        let path = text(routes.row("http", operation), "spelling");
        let mut replies = Vec::new();
        for transport in [Transport::Unix, Transport::Tcp] {
            for handle in [text(&narrow, "handle"), runner.handle.as_str()] {
                let body = input.to_string();
                replies.push(runner.endpoints.post(transport, path, handle, &body, 403));
            }
        }
        let local = cli(fixture, row, text(row, "spelling"), &input, 3);
        if reads_private_input(operation) {
            assert_reply(operation, &local, "missing-data");
        } else {
            replies.push(local);
        }
        for alias in aliases
            .iter()
            .filter(|alias| alias["operation"] == operation)
        {
            replies.push(cli(fixture, row, text(alias, "spelling"), &input, 3));
        }
        let spelling = text(routes.row("mcp", operation), "spelling");
        replies.push(tool(&mut mcp, spelling, &input, expected));
        assert_reply(operation, &replies[0], expected);
        if expected == "permission-denied" {
            assert_eq!(replies[0], super::error(expected), "{operation}");
        }
        for (index, reply) in replies.iter().enumerate() {
            assert_eq!(reply, &replies[0], "{operation} denied reply {index}");
        }
        fixture.grants(scope, scope);
        let revoke = json!({"id":narrow["id"]}).to_string();
        let bootstrap = fixture.bootstrap();
        let reply =
            runner
                .endpoints
                .post(Transport::Unix, "/v1/auth/revoke", &bootstrap, &revoke, 200);
        assert_eq!(reply, json!({"ok":true,"data":{"accepted":true}}));
    }
    mcp.close();
    // Nothing started, stopped or changed: the same jobs, and the full
    // handle still reads once the grant names every row again.
    assert_eq!(runner.call("jobs/list", &json!({}), "ok"), jobs);
    assert_eq!(runner.call("chain/head", &json!({}), "ok"), samples.at);
}

/// Mask what differs between surfaces by construction: a job ID is random
/// per request; a page cursor is bound to the daemon run, which a restart
/// expires, and to the job; a job's stored result binds the job's own page
/// cursors; `finish_ms` and `time_ms` reflect when a check or log event
/// occurred; `resources` is the host's live memory and disk use at each
/// call; `expires_ms` is each surface's own attachment; a created
/// tab key (`{key, digest}`) is fresh per request. Every other field must
/// match.
fn comparable(value: &Value) -> Value {
    match value {
        Value::Object(fields)
            if fields.len() == 2 && fields.contains_key("key") && fields.contains_key("digest") =>
        {
            json!({"key":"tab key","digest":"tab key"})
        }
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, field)| {
                    let masked = match (key.as_str(), field) {
                        ("job_id", Value::String(id)) if id.len() == 64 => json!("job"),
                        ("resources", Value::Object(_)) => json!("resources"),
                        ("expires_ms", Value::String(_)) => json!("expires"),
                        ("next_cursor", Value::String(_)) => json!("cursor"),
                        ("finish_ms" | "time_ms", Value::String(_)) => json!("time"),
                        ("result", Value::Object(result)) if result.contains_key("id") => {
                            let mut result = result.clone();
                            result.insert("id".into(), json!("result"));
                            Value::Object(result)
                        }
                        _ => comparable(field),
                    };
                    (key.clone(), masked)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(comparable).collect()),
        _ => value.clone(),
    }
}

/// Compare each row across surfaces after checking the fields that vary
/// with the calling principal, issued handle or earlier calls.
fn differences(pass: &str, observed: &[(Surface, Observed)]) -> Vec<String> {
    let (first, base) = &observed[0];
    let mut differences = Vec::new();
    for (surface, other) in &observed[1..] {
        assert_eq!(
            other.replies.keys().collect::<Vec<_>>(),
            base.replies.keys().collect::<Vec<_>>(),
            "{surface:?} {pass} rows"
        );
        for (kind, left, right) in [
            ("reply", &base.replies, &other.replies),
            ("job status", &base.settled, &other.settled),
        ] {
            for (name, value) in left {
                if matches!(surface, Surface::Cli) && reads_private_input(name) {
                    continue;
                }
                let (mut value, mut theirs) = (comparable(value), comparable(&right[name]));
                for reply in [&mut value, &mut theirs] {
                    match name.as_str() {
                        "jobs/list" => reply["data"] = json!("retained jobs"),
                        "node/principal" => {
                            reply["data"]["principal"] = json!("caller");
                            reply["data"]["work_account"] = json!("caller's work account");
                        }
                        "node/status" | "node/start-info" => {
                            reply["data"]["resources"] = json!("live resource sample");
                        }
                        "serve/tab-key-create" => reply["data"] = json!("new public key"),
                        "serve/tab-keys" => reply["data"]["items"] = json!("unused public keys"),
                        "wallet/session-status" => reply["data"]["grant"] = json!("live handle"),
                        "consent/status" => reply["data"]["operations"] = json!("live scope"),
                        _ => {}
                    }
                }
                if value != theirs {
                    differences.push(format!(
                        "{pass} {name} {kind}: {first:?} {value} != {surface:?} {theirs}"
                    ));
                }
            }
        }
    }
    differences
}

fn check_mcp_tools(routes: &Routes, session: &mut mcp::Session) {
    let list = session.request("tools/list", "{}");
    let tools = list["tools"].as_array().unwrap();
    let expected: BTreeSet<_> = routes
        .names()
        .map(|name| text(routes.row("mcp", name), "spelling"))
        .chain(
            routes.registries["mcp"]["launchers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| text(row, "spelling")),
        )
        .collect();
    assert_eq!(tools.len(), expected.len());
    assert_eq!(
        tools
            .iter()
            .map(|row| text(row, "name"))
            .collect::<BTreeSet<_>>(),
        expected
    );
}

fn check_mcp_without_decisions(
    fixture: &Fixture<'_>,
    routes: &Routes,
    samples: &Samples,
) -> BTreeMap<String, Value> {
    let mut mcp = fixture.mcp();
    check_mcp_tools(routes, &mut mcp);
    let mut unattended = BTreeMap::new();
    for name in routes.names() {
        let row = routes.row("mcp", name);
        let input = samples.request(row);
        let expected = match name {
            "chain/head" | "model/info" | "model/versions" => routes.expected(Surface::Unix, row),
            "work/edit-capacity" => "permission-denied",
            // These answer only the dashboard's own browser session.
            "approval/list" | "approval/show" | "approval/approve" | "approval/deny" => "not-found",
            "wallet/new-account" | "work/mining-setup" | "work/mining-start"
            | "work/mining-stop" => "not-found",
            "wallet/training-machines"
            | "wallet/training-request"
            | "wallet/training-join"
            | "wallet/training-cancel" => "not-found",
            _ if CLOSED.contains(&name) => "unsupported",
            _ if row["human_guarded"] == true || row["handler_registered"] == true => {
                "human-action-required"
            }
            _ => "not-found",
        };
        let reply = tool(&mut mcp, text(row, "spelling"), &input, expected);
        if matches!(name, "chain/head" | "model/info" | "model/versions") {
            unattended.insert(name.to_owned(), reply);
        }
    }
    mcp.close();
    unattended
}

fn check_detached_arguments(fixture: &Fixture<'_>, routes: &Routes, samples: &Samples) {
    let mut mcp = fixture.mcp();
    check_mcp_tools(routes, &mut mcp);
    for operation in routes.names() {
        let row = routes.row("cli", operation);
        let input = samples.request(row);
        let (exit, expected) = if row["human_guarded"] == true {
            (3, "human-action-required")
        } else {
            (2, "unavailable")
        };
        let (local_exit, local_expected) = if reads_private_input(operation) {
            (3, "permission-denied")
        } else {
            (exit, expected)
        };
        let reply = cli(fixture, row, text(row, "spelling"), &input, local_exit);
        assert_reply(operation, &reply, local_expected);
        tool(
            &mut mcp,
            text(routes.row("mcp", operation), "spelling"),
            &input,
            expected,
        );
    }
    mcp.close();
    check_aliases(fixture, routes, samples, false);
}

pub(super) fn run() {
    let archive = archive_node();
    let routes = Routes::load(&archive.0);
    let operation_count = routes.names().count();
    let alias_count = routes.registries["cli"]["aliases"]
        .as_array()
        .unwrap()
        .len();
    let Some(custody) = exercise_archive(&archive, &routes, Surface::Unix) else {
        println!("production_routes skipped foreground calls: local listener bind denied");
        let (_, head, genesis) = &archive;
        let samples = Samples {
            at: point(head.network, head.height, head.block_id),
            genesis: genesis.clone(),
            landed: ABSENT,
            probe: reference("Vector", ABSENT, 1),
            account: hash_text([0x42; 32]),
        };
        check_detached_arguments(&archive.0, &routes, &samples);
        println!(
            "production_routes checked detached CLI and MCP arguments for {operation_count} rows and {alias_count} CLI aliases"
        );
        return;
    };

    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    copy_node_catalog(&data);
    let head: At = checked_archive::publish(
        &data,
        &checked_archive::bundle(&genesis),
        Stage::MainOne,
        1..=18,
    );
    let (_, landed) = checked_archive::first_trial_commitments();
    let header = nacre_order::BlockHeader::decode_exact(
        checked_archive::traces()
            .get(Stage::MainOne, "BlockHeader", &head.block_id)
            .unwrap()
            .wire(),
    )
    .unwrap();
    let store = nacre_store::Store::open(data.join("model")).unwrap();
    let manifest = store.read_manifest(header.model).unwrap();
    let scorer = Scorer::from_store(&store, &manifest).unwrap();
    let (prefix, alternatives) = (vec![0; 3], vec![1, 0]);
    let choices = scorer.choices(&prefix, &alternatives).unwrap();
    let vector = Vector {
        manifest: header.model,
        job: Case::Choices {
            prefix,
            alternatives,
        },
        answer: Answer::Choices {
            masses: choices.masses,
            sum: choices.sum,
        },
        probes: vec![],
    };
    let raw = vector.encode_checked().unwrap();
    let probe = reference("Vector", &hash_text(vector.id().unwrap()), raw.len());
    let samples = Samples {
        at: point(head.network, head.height, head.block_id),
        genesis: hash_text(genesis.hash()),
        landed,
        probe,
        account: hash_text([0x42; 32]),
    };
    let import = fixture.root().join("import");
    let export = fixture.root().join("export");
    for path in [&import, &export] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    fs::write(import.join("probe.nbe"), &raw).unwrap();
    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":import,"export":export})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let mut scope: Vec<_> = routes.names().collect();
    scope.sort_unstable();
    fixture.grants(&scope, &scope);
    local_node_only(&fixture);
    let (mut observed, mut training) = (Vec::new(), Vec::new());
    for surface in Surface::LOCAL {
        let (node, endpoints) =
            start_with(&fixture, head, &[]).expect("listeners were available for the archive node");
        let unattended = if matches!(surface, Surface::Unix) {
            check_controls(&fixture, &endpoints, endpoints.tcp.port());
            check_mcp_without_decisions(&fixture, &routes, &samples)
        } else {
            BTreeMap::new()
        };
        let mut runner = Runner::new(&fixture, &routes, endpoints, surface, &scope);
        let replies = exercise(&mut runner, &samples, raw.len());
        for (name, reply) in unattended {
            assert_eq!(
                comparable(&replies.replies[&name]),
                comparable(&reply),
                "MCP {name}"
            );
        }
        observed.push((surface, replies));
        if matches!(surface, Surface::Cli) {
            check_aliases(&fixture, &routes, &samples, true);
        }
        if matches!(surface, Surface::Unix) {
            check_denied(&mut runner, &samples, &scope);
        }
        let result = runner.call("node/stop", &json!({}), "ok");
        assert_eq!(result["accepted"], true);
        node.wait();
        if !matches!(surface, Surface::Unix) {
            let reply = exercise_archive(&archive, &routes, surface)
                .expect("listeners were available for the archive node");
            // The custody claim answers only the launcher's own peer.
            if matches!(surface, Surface::Tcp) {
                assert_eq!(reply, super::error("permission-denied"));
            } else {
                assert_eq!(reply, custody, "{surface:?} archive/check");
            }
        }
        training.push((surface, exercise_training(&routes, surface)));
    }
    let mut found = differences("routes", &observed);
    found.extend(differences("training", &training));
    assert!(
        found.is_empty(),
        "{} differences across surfaces:\n{}",
        found.len(),
        found.join("\n")
    );
    println!(
        "production_routes checked {operation_count} operation rows on both HTTP listeners, CLI and MCP for allowed and denied principals, and {alias_count} CLI aliases"
    );
}
