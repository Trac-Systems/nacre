use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode};
use nacre_ledger::BountyTest;
use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    Case, Fixture, Key, Outcome,
    checked_archive::{bundle, publish},
    clients::{Identity, Transport},
    error,
    fixture::{copy_tokenizer, hash_text, write_node_definition},
    foreground::start,
    matrix::Clients,
    text,
};

const TOKENIZE: &str = "bounty/tokenize";
const ROUTE: &str = "/v1/bounty/tokenize";
const SCOPE: &[&str] = &[
    TOKENIZE,
    "chain/head",
    "jobs/list",
    "jobs/read",
    "jobs/status",
];

pub(super) const CASES: &[Case] = &[Case {
    name: "bounty_tokenize",
    covers: &[Key::Operation(TOKENIZE)],
    run: bounty_tokenize,
}];

fn request(text: &str, store: bool) -> Value {
    json!({"text": text, "store": store})
}

fn read_input(id: &str) -> Value {
    json!({"id": id, "offset": "0", "length": 16600})
}

fn read_args(id: &str) -> [&str; 6] {
    ["--id", id, "--offset", "0", "--length", "16600"]
}

fn check_artifact(reply: &Value, read: Value, ids: &[u32]) {
    assert_eq!(reply["data"]["ids"], json!(ids));
    let raw = URL_SAFE_NO_PAD.decode(text(&read["data"])).unwrap();
    let test = BountyTest::decode_exact(&raw).unwrap();
    assert!(test.valid_lengths());
    assert_eq!(test.encode_to_vec(), raw);
    let [sequence] = test.0.as_slice() else {
        panic!("one sequence per input");
    };
    assert_eq!(sequence.ids.as_slice(), ids);
    assert_eq!(sequence.first as usize, ids.len() - 128);
    assert_eq!(
        reply["data"]["artifact"],
        json!({"id":hash_text(test.hash()), "type":"BountyTest", "bytes":raw.len().to_string()})
    );
}

fn bounty_tokenize(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let head = publish(&data, &bundle(&genesis), Stage::MainOne, 1..=1);
    let denied_scope = &["chain/head"];
    fixture.grants_for([
        (Identity::Cli, SCOPE),
        (Identity::Mcp, SCOPE),
        (Identity::Dashboard, denied_scope.as_slice()),
    ]);
    let Some((_node, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, SCOPE);
    let listed = clients.mcp.request("tools/list", "{}");
    let tool = listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "nacre_bounty_tokenize")
        .unwrap();
    assert_eq!(
        tool["inputSchema"]["properties"]["text"]["x-nacre-maxUtf8Bytes"],
        16384
    );
    assert_eq!(
        tool["outputSchema"]["anyOf"][0]["properties"]["data"]["properties"]["ids"]["maxItems"],
        4096
    );
    let tokenizer = nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap();
    let sample = "  Café 🦪\n雪";
    let ids = tokenizer.encode(sample).unwrap();
    let sample_flag = format!("--text:={}", json!(sample));
    let read = clients.same(TOKENIZE, &[&sample_flag], json!({"text": sample}));
    assert_eq!(
        read["data"],
        json!({"ids":ids, "job_id":null, "artifact":null})
    );

    let too_many = " a".repeat(4097);
    assert_eq!(tokenizer.encode(&too_many).unwrap().len(), 4097);
    let over_bytes = "é".repeat(8193);
    let short = " a".repeat(128);
    assert_eq!(tokenizer.encode(&short).unwrap().len(), 128);
    for (input, status, code) in [
        (short.as_str(), 400, "invalid-argument"),
        (&too_many, 413, "too-large"),
        (&over_bytes, 413, "too-large"),
    ] {
        let body = request(input, true);
        let actual = clients.endpoints.post(
            Transport::Tcp,
            ROUTE,
            &clients.allowed,
            &body.to_string(),
            status,
        );
        assert_eq!(actual["error"]["code"], code);
        assert_eq!(
            clients.cli(TOKENIZE, &["--text", input, "--store"], 3),
            actual
        );
        assert_eq!(clients.tool(TOKENIZE, &body), actual);
    }
    let jobs = clients.same("jobs/list", &[], json!({}));
    assert_eq!(jobs["data"], json!({"items":[], "next_cursor":null}));

    let max = " a".repeat(4096);
    let ids = tokenizer.encode(&max).unwrap();
    assert_eq!(ids.len(), 4096);
    let body = request(&max, true);
    let http = clients.endpoints.post(
        Transport::Unix,
        ROUTE,
        &clients.allowed,
        &body.to_string(),
        200,
    );
    let id = text(&http["data"]["artifact"]["id"]);
    check_artifact(&http, clients.http("jobs/read", &read_input(id), 200), &ids);
    assert_eq!(
        clients.tool("jobs/read", &read_input(id)),
        error("not-found")
    );
    let job = text(&http["data"]["job_id"]);
    assert_eq!(clients.http_status(job)["data"]["state"], "complete");

    let cli = clients.cli(TOKENIZE, &["--text", &max, "--store"], 0);
    assert_eq!(cli["data"]["artifact"], http["data"]["artifact"]);
    check_artifact(&cli, clients.cli("jobs/read", &read_args(id), 0), &ids);
    let cli_job = text(&cli["data"]["job_id"]);
    assert_eq!(clients.cli_status(cli_job)["data"]["state"], "complete");

    let mcp = clients.tool(TOKENIZE, &body);
    assert_eq!(mcp["data"]["artifact"], http["data"]["artifact"]);
    check_artifact(&mcp, clients.tool("jobs/read", &read_input(id)), &ids);
    let mcp_job = text(&mcp["data"]["job_id"]);
    assert_eq!(clients.mcp_status(mcp_job)["data"]["state"], "complete");

    let minimum = " a".repeat(129);
    let ids = tokenizer.encode(&minimum).unwrap();
    assert_eq!(ids.len(), 129);
    let mcp = clients.tool(TOKENIZE, &request(&minimum, true));
    let mcp_id = text(&mcp["data"]["artifact"]["id"]);
    check_artifact(&mcp, clients.tool("jobs/read", &read_input(mcp_id)), &ids);
    assert_eq!(
        clients.cli("jobs/read", &read_args(mcp_id), 3),
        error("not-found")
    );
    assert_eq!(
        clients.http("jobs/read", &read_input(mcp_id), 404),
        error("not-found")
    );

    let mut attach = fixture.attach_body(Identity::Dashboard, denied_scope);
    attach["seconds"] = json!(600);
    let reply = clients.endpoints.post(
        Transport::Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &attach.to_string(),
        200,
    );
    let denied = error("permission-denied");
    for store in [false, true] {
        assert_eq!(
            clients.endpoints.post(
                Transport::Tcp,
                ROUTE,
                text(&reply["data"]["handle"]),
                &request(sample, store).to_string(),
                403,
            ),
            denied
        );
    }
    fixture.grants(denied_scope, denied_scope);
    for (store, flag) in [(false, "false"), (true, "true")] {
        assert_eq!(
            clients.cli(TOKENIZE, &["--text", sample, "--store", flag], 3),
            denied
        );
        assert_eq!(clients.tool(TOKENIZE, &request(sample, store)), denied);
    }
    Outcome::Passed
}
