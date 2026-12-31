use std::process::Command;

use serde_json::{Value, json};

#[path = "mcp/guarded.rs"]
mod guarded;
#[path = "mcp/schema.rs"]
mod schema;

const NACRE: &str = env!("CARGO_BIN_EXE_nacre");

#[path = "support/mcp.rs"]
mod client;
use client::Session;

fn session(name: &str) -> Session {
    let mut command = Command::new(NACRE);
    // A shipping client must refuse a data path pointing at the executable.
    command.args(["--data", NACRE]);
    Session::open(command, name)
}

#[test]
fn stdio_lists_manifest_tools_with_input_output_and_authority_metadata() {
    let output = Command::new(NACRE)
        .args(["interface", "inventory", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let inventory: Value = serde_json::from_slice(&output.stdout).unwrap();
    let inventory = &inventory["data"];
    let registry = &inventory["registries"]["mcp"];
    let mut session = session("operator");
    let list = session.request("tools/list", "{}");
    let tools = list["tools"].as_array().unwrap();
    let rows = registry["operations"].as_array().unwrap();
    let launchers = registry["launchers"].as_array().unwrap();
    assert_eq!(tools.len(), rows.len() + launchers.len());
    for (row, tool) in rows.iter().zip(tools) {
        let name = row["spelling"].as_str().unwrap();
        assert_eq!(tool["name"], name);
        assert_eq!(tool["inputSchema"]["type"], "object", "{name}");
        assert_eq!(tool["outputSchema"]["type"], "object", "{name}");
        assert_eq!(
            tool["outputSchema"]["anyOf"][1]["properties"]["error"]["properties"]["code"]["enum"],
            row["errors"],
            "{name}"
        );
        for (export, schema) in [
            ("role", "role"),
            ("money_sensitive", "moneySensitive"),
            ("human_guarded", "humanGuarded"),
            ("guard_error", "guardError"),
            ("job", "job"),
            ("job_result", "jobResult"),
            ("action_tag", "actionTag"),
            ("training_action_tag", "trainingActionTag"),
            ("disclosure_tags", "disclosureTags"),
            ("errors", "errors"),
        ] {
            assert_eq!(row[export], tool["_meta"]["nacre"][schema], "{name}");
        }
        assert_eq!(
            tool["_meta"]["nacre"]["approvalRequired"],
            !matches!(
                name,
                "nacre_chain_head" | "nacre_model_info" | "nacre_model_versions"
            ),
            "{name}"
        );
        let fields = row["input"]["fields"].as_array().unwrap();
        let input = &tool["inputSchema"];
        if name == "nacre_model_follow" {
            let variants = input["anyOf"].as_array().unwrap();
            assert_eq!(variants.len(), fields.len());
            assert!(variants.iter().all(|variant| {
                variant["additionalProperties"] == false
                    && variant["required"].as_array().unwrap().len() == 1
            }));
        } else {
            assert_eq!(input["additionalProperties"], false);
            let properties = input["properties"].as_object().unwrap();
            assert_eq!(properties.len(), fields.len());
            for field in fields {
                let key = field["name"].as_str().unwrap();
                assert!(properties.contains_key(key), "{name}.{key}");
                schema::assert_shape(
                    field["schema"].as_str().unwrap(),
                    &properties[key],
                    inventory,
                    "",
                );
                assert_eq!(
                    input["required"]
                        .as_array()
                        .unwrap()
                        .contains(&field["name"]),
                    field["required"] == true
                );
            }
        }
        if let Some(tag) = row["action_tag"].as_u64() {
            assert_eq!(input["properties"]["action"]["x-nacre-actionTag"], tag);
        }
        let result = row["result"].as_str().unwrap();
        let response_shape = if name == "nacre_node_relay_status" {
            assert_eq!(result, "Page<Peer>");
            "{items:[Peer,100],next_cursor:Text|null,relaying?:Relaying}"
        } else {
            result
        };
        let response = inventory["response_envelope"]
            .as_str()
            .unwrap()
            .replace("Result", response_shape);
        schema::assert_shape(&response, &tool["outputSchema"], inventory, "");
    }
    let start = tools.last().unwrap();
    assert_eq!(start["name"], launchers[0]["spelling"]);
    assert_eq!(
        start["inputSchema"]["properties"]["home_router"]["type"],
        "boolean"
    );
    assert_eq!(start["inputSchema"]["required"], json!([]));
    assert_eq!(
        start["outputSchema"]["anyOf"][0]["properties"]["data"]["required"],
        json!(["job_id"])
    );
    assert_eq!(start["_meta"]["nacre"]["authority"], "host-permitted");
    assert_eq!(start["_meta"]["nacre"]["available"], true);
    assert_eq!(start["_meta"]["nacre"]["approvalRequired"], true);

    let named = |name| tools.iter().find(|row| row["name"] == name).unwrap();
    assert_eq!(
        named("nacre_node_peers")["inputSchema"]["properties"]["limit"]["maximum"],
        100
    );
    assert_eq!(
        named("nacre_jobs_read")["inputSchema"]["properties"]["length"]["maximum"],
        1048576
    );
    assert_eq!(
        named("nacre_work_parent_status")["inputSchema"]["properties"]["commit"]["pattern"],
        "^[0-9a-f]{64}$"
    );
    assert_eq!(
        named("nacre_node_stop")["outputSchema"]["anyOf"][0]["properties"]["data"]["properties"]["accepted"]
            ["type"],
        "boolean"
    );
    session.close();
}

fn assert_tool_error(result: &Value, code: &str) {
    assert_eq!(result["isError"], true, "{result}");
    assert_eq!(result["structuredContent"]["ok"], false, "{result}");
    assert_eq!(
        result["structuredContent"]["error"]["code"], code,
        "{result}"
    );
    assert_eq!(result["content"].as_array().unwrap().len(), 1);
    let error = &result["structuredContent"]["error"];
    let message = error["message"].as_str().unwrap();
    // Refusals with a known remedy show it to the agent as well.
    let summary = match code {
        "permission-denied" => {
            // These sessions run without any host approval.
            let hint = "Ask the host user to approve the data directory, then retry.";
            assert_eq!(error["hint"], hint);
            format!("{message}\n{hint}")
        }
        _ => message.to_owned(),
    };
    assert_eq!(result["content"][0]["text"], summary);
}

fn at() -> Value {
    json!({"network":1,"fork":0,"height":"0","block_id":"a".repeat(64)})
}

fn submit(sponsor: Option<String>, payer_proof: Option<&str>) -> Value {
    let hash = "a".repeat(64);
    json!({
        "at":at(),"sender":hash,"lane":0,"nonce":"0","max_base_fee":"0","tip":"0",
        "unit_limit":"0","valid_until":"0","sponsor":sponsor,"payer_proof":payer_proof,"memo":"",
        "budget":{"account":hash,"key_id":0,"fee_cap":"0","spend_cap":"0","expiry":"0","requests":1}
    })
}

#[test]
fn published_submit_schema_and_codec_require_matching_sponsor_presence() {
    let mut session = session("submit-schema");
    let list = session.request("tools/list", "{}");
    let tool = list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "nacre_exam_post")
        .unwrap();
    let submit_schema = &tool["inputSchema"]["properties"]["submit"];
    assert_eq!(
        submit_schema["if"],
        json!({"properties":{"sponsor":{"type":"null"}}})
    );
    assert_eq!(
        submit_schema["then"],
        json!({"properties":{"payer_proof":{"type":"null"}}})
    );
    assert_eq!(
        submit_schema["else"],
        json!({"properties":{"payer_proof":{"not":{"type":"null"}}}})
    );
    for (sponsor, proof) in [(false, false), (false, true), (true, false), (true, true)] {
        let request = json!({
            "submit": submit(sponsor.then(|| "A".repeat(58)), proof.then_some("AA")),
            "action":format!("OA{}", "A".repeat(108)), "disclose":true
        });
        let expected = if sponsor == proof {
            "human-action-required"
        } else {
            "invalid-argument"
        };
        assert_tool_error(
            &session.call("nacre_exam_post", &request.to_string()),
            expected,
        );
    }
    session.close();
}

#[test]
fn published_chat_schema_includes_embedded_argument_bounds() {
    let mut session = session("chat-schema");
    let list = session.request("tools/list", "{}");
    let tool = list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "nacre_chat_complete")
        .unwrap();
    let chat = &tool["inputSchema"]["properties"]["chat"]["properties"];
    let arguments = &chat["messages"]["items"]["properties"]["tool_calls"]["items"]["properties"]["function"]
        ["properties"]["arguments"];
    let parameters = &chat["tools"]["items"]["properties"]["function"]["properties"]["parameters"];
    assert_eq!(arguments["x-nacre-maxUtf8Bytes"], 4096);
    assert_eq!(arguments["x-nacre-maxArguments"], 128);
    assert_eq!(arguments["x-nacre-maxDepth"], 17);
    assert_eq!(arguments["x-nacre-maxFanout"], 4096);
    assert_eq!(
        arguments["x-nacre-maxDepth"],
        parameters["x-nacre-maxDepth"]
    );
    assert_eq!(
        arguments["x-nacre-maxFanout"],
        parameters["x-nacre-maxFanout"]
    );
    session.close();
}

#[test]
fn published_block_check_and_export_codec_list_named_choices() {
    let mut session = session("named-choices");
    let list = session.request("tools/list", "{}");
    let tools = list["tools"].as_array().unwrap();
    let input = |name| &tools.iter().find(|row| row["name"] == name).unwrap()["inputSchema"];
    let block = input("nacre_verify_block");
    assert_eq!(
        block["properties"]["check"]["enum"],
        json!(["sample", "all"])
    );
    assert_eq!(block["required"], json!(["source"]));
    for name in ["nacre_model_export", "nacre_model_slices_preview"] {
        let export = &input(name)["properties"]["export"]["properties"]["codec"];
        assert_eq!(export["enum"], json!(["safetensors", "gguf", "fp8"]));
    }
    session.close();
}

#[test]
fn stdio_rejects_duplicate_fields_invalid_numbers_and_local_only_tools() {
    let mut session = session("validation");
    for raw in [
        r#"{"limit":1,"limit":2}"#,
        r#"{"limit":1,"l\u0069mit":2}"#,
        r#"{"limit":1e0}"#,
        r#"{"limit":1.0}"#,
        r#"{"limit":-0}"#,
        r#"{"limit":4294967296}"#,
        r#"{"limit":"1"}"#,
        r#"{"limit":0}"#,
        r#"{"limit":101}"#,
        r#"{"limit":1,"private-marker":true}"#,
        "null",
    ] {
        let result = session.call("nacre_node_logs", raw);
        assert_tool_error(&result, "invalid-argument");
        assert!(!result.to_string().contains("private-marker"));
    }
    let result = session.request(
        "tools/call",
        r#"{"name":"nacre_node_logs","arguments":{},"arguments":{"limit":1}}"#,
    );
    assert_tool_error(&result, "invalid-argument");
    let hash = "a".repeat(64);
    let valid = format!(r#"{{"signed":{{"type":"SignedTx","id":"{hash}","bytes":"1"}}}}"#);
    assert_tool_error(
        &session.call("nacre_wallet_submit", &valid),
        "human-action-required",
    );
    let duplicate = valid.replace(r#""bytes":"1""#, r#""bytes":"2","bytes":"1""#);
    assert_tool_error(
        &session.call("nacre_wallet_submit", &duplicate),
        "invalid-argument",
    );
    assert_tool_error(
        &session.call(
            "nacre_wallet_submit",
            &valid.replace(r#""bytes":"1""#, r#""bytes":"01""#),
        ),
        "invalid-argument",
    );
    for name in [
        "nacre_mcp",
        "nacre_dashboard",
        "nacre_auth_attach",
        "nacre_auth_ticket",
        "nacre_auth_exchange",
        "nacre_auth_revoke",
        "nacre_agent",
        "nacre_wallet_create",
        "nacre_wallet_create_account",
        "nacre_wallet_restore",
        "nacre_wallet_backup",
        "nacre_wallet_export_key",
        "nacre_wallet_unlock",
        "nacre_wallet_sign",
        "nacre_wallet_training_grant",
        "nacre_mining_key_create",
        "nacre_mining_run",
    ] {
        assert_tool_error(&session.call(name, "{}"), "not-found");
    }
    assert_tool_error(
        &session.call("nacre_node_start", r#"{"home_router":true}"#),
        "permission-denied",
    );
    assert_tool_error(
        &session.call("nacre_node_start", r#"{"home_router":"true"}"#),
        "invalid-argument",
    );
    assert_tool_error(
        &session.call("nacre_node_start", r#"{"kind":"light","check":"all"}"#),
        "invalid-argument",
    );
    assert_tool_error(
        &session.call("nacre_node_start", r#"{"path":"/private/path"}"#),
        "invalid-argument",
    );
    session.close();
}

#[test]
fn stdio_serves_the_same_embedded_manuals_for_each_client() {
    let mut first = session("contributor-one");
    let mut second = session("contributor-two");
    let resources = first.request("resources/list", "{}");
    let uris: Vec<_> = resources["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["uri"].as_str().unwrap())
        .collect();
    assert_eq!(
        uris,
        [
            "nacre://manual",
            "nacre://contributor-manual",
            "nacre://status"
        ]
    );
    for (uri, text) in [
        ("nacre://manual", include_str!("../../../docs/manual.md")),
        (
            "nacre://contributor-manual",
            include_str!("../../../docs/contributor-manual.md"),
        ),
    ] {
        let params = json!({"uri": uri}).to_string();
        let a = first.request("resources/read", &params);
        let b = second.request("resources/read", &params);
        assert_eq!(a, b);
        assert_eq!(a["contents"][0]["uri"], uri);
        assert_eq!(a["contents"][0]["mimeType"], "text/markdown");
        assert_eq!(a["contents"][0]["text"], text);
        assert!(!text.is_empty());
    }
    first.close();
    second.close();
}

#[test]
fn mcp_usage_errors_leave_stdout_empty() {
    for args in [
        &["mcp", "--json", "--ticket"][..],
        &["--json", "mcp", "--json"][..],
    ] {
        let output = Command::new(NACRE).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn redirected_eof_before_initialization_leaves_stdout_empty() {
    let output = Command::new(NACRE)
        .args(["--data", NACRE, "mcp"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "Invalid operation arguments.\nCheck the declared request fields and value formats.\n"
    );
}
