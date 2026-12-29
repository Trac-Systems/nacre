use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, Reader, VarU64};
use nacre_scorer::{Generation, Mode, Scorer};
use nacre_store::{Release, Store};
use serde_json::{Value, json};

use super::{
    Clients, binaries,
    checked_archive::{bundle, publish},
    clients::Fixture,
    fixture::{copy_tokenizer, write_node_definition},
    foreground::start,
};

const SCOPE: &[&str] = &["chat/complete", "jobs/read", "jobs/status", "model/info"];

fn read_args(id: &Value) -> Value {
    json!({"id":id,"offset":"0","length":1048576})
}

fn bytes(reply: &Value) -> Vec<u8> {
    assert_eq!(reply["ok"], true, "{reply}");
    URL_SAFE_NO_PAD
        .decode(reply["data"].as_str().unwrap())
        .unwrap()
}

fn prompt(raw: &[u8]) -> Vec<u32> {
    let mut reader = Reader::new(raw);
    let count = VarU64::decode(&mut reader).unwrap().0;
    let ids = (0..count)
        .map(|_| u32::decode(&mut reader).unwrap())
        .collect();
    assert_eq!(reader.remaining(), 0);
    ids
}

#[test]
fn local_tools_foreground_cli_mcp() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let head = publish(
        &data,
        &bundle(&genesis),
        nacre_replay::Stage::MainOne,
        1..=1,
    );
    let cli = [
        "chain/head",
        "chat/complete",
        "jobs/read",
        "jobs/status",
        "model/info",
    ];
    fixture.grants(&cli, SCOPE);
    let Some((_node, endpoints)) = start(&fixture, head) else {
        eprintln!(
            "local_tools_foreground_cli_mcp skipped: the operating system denied a local listener bind"
        );
        return;
    };
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let release = clients.same(
        "model/info",
        &["--source", "head"],
        json!({"source":{"head":true}}),
    );
    let release = Release::decode(&bytes(&release)).unwrap();
    let store = Store::open(data.join("model")).unwrap();
    let version = store.pin(&release, |_| Ok(())).unwrap();
    let scorer = Scorer::from_pinned(&version).unwrap();
    let tokenizer = nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap();
    let messages = json!([{"role":"user","content":"Fixture question"}]);
    let tools = json!([{"type":"function","function":{
        "name":"nacre_node_stop","description":"An inert fixture tool",
        "parameters":{"type":"object","properties":{"count":{"type":"integer"}},"required":["count"]}
    }}]);
    let rendered = tokenizer
        .encode_chat_json(
            json!({
                "messages":messages,"tools":tools,"add_generation_prompt":true
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
    for (index, mode) in [Mode::Greedy, Mode::Seeded([7; 32])]
        .into_iter()
        .enumerate()
    {
        let expected = scorer.generate(&rendered, 1, mode).unwrap();
        let input = json!({"chat":{
            "source":{"latest":true},"messages":messages,"tools":tools,
            "mode":URL_SAFE_NO_PAD.encode(mode.encode_to_vec()),"max_tokens":1
        }});
        let mcp = clients.tool("chat/complete", &input);
        let mcp_id = &mcp["data"]["job_id"];
        let status = clients.mcp_status(mcp_id.as_str().unwrap());
        let (completion, generation) = check_result(mcp_id, status, &rendered, &expected, |id| {
            bytes(&clients.tool("jobs/read", &read_args(id)))
        });
        // A digest may later name the CLI principal's own identical output.
        // Check the two content references before the first CLI or HTTP job.
        let foreign = if index == 0 {
            vec![mcp_id, &completion, &generation]
        } else {
            vec![mcp_id]
        };
        for id in foreign {
            assert_eq!(
                clients.http("jobs/read", &read_args(id), 404)["error"]["code"],
                "not-found"
            );
        }

        let chat = input["chat"].to_string();
        let cli = clients.cli("chat/complete", &["--chat", &chat], 0);
        let cli_id = &cli["data"]["job_id"];
        let status = clients.cli_status(cli_id.as_str().unwrap());
        check_result(cli_id, status, &rendered, &expected, |id| {
            bytes(&clients.cli(
                "jobs/read",
                &[
                    "--id",
                    id.as_str().unwrap(),
                    "--offset",
                    "0",
                    "--length",
                    "1048576",
                ],
                0,
            ))
        });

        let http = clients.http_jobs("chat/complete", &input);
        for id in http {
            let status = clients.http_status(&id);
            check_result(&json!(id), status, &rendered, &expected, |id| {
                bytes(&clients.http("jobs/read", &read_args(id), 200))
            });
        }
    }

    let invalid = json!({"chat":{
        "source":{"latest":true},"messages":[{
            "role":"assistant","content":"","tool_calls":[{
                "id":"call","type":"function","function":{"name":"nacre_node_stop","arguments":"{\"count\":1,\"count\":2}"}
            }]
        }],"tools":tools,"mode":"AA","max_tokens":1
    }});
    let chat = invalid["chat"].to_string();
    assert_eq!(
        clients.http("chat/complete", &invalid, 400)["error"]["code"],
        "invalid-argument"
    );
    // The CLI rejects malformed JSON flags as usage errors before daemon attachment.
    assert_eq!(
        clients.cli("chat/complete", &["--chat", &chat], 1)["error"]["code"],
        "invalid-argument"
    );
    assert_eq!(
        clients.tool("chat/complete", &invalid)["error"]["code"],
        "invalid-argument"
    );
}

fn check_result(
    job: &Value,
    status: Value,
    expected_prompt: &[u32],
    expected_generation: &Generation,
    mut read: impl FnMut(&Value) -> Vec<u8>,
) -> (Value, Value) {
    assert_eq!(status["data"]["state"], "complete", "{status}");
    let artifact: Value = serde_json::from_slice(&read(&status["data"]["result"]["id"])).unwrap();
    assert_eq!(artifact["kind"], "Completion");
    let completion: Value = serde_json::from_slice(&read(&artifact["digest"])).unwrap();
    assert_eq!(completion["at"], status["data"]["at"]);
    assert_eq!(completion["message"]["role"], "assistant");
    let raw = read(&completion["generation"]["id"]);
    assert_eq!(
        Generation::decode_exact(&raw).unwrap(),
        *expected_generation
    );
    assert_eq!(prompt(&read(job)), expected_prompt);
    (
        artifact["digest"].clone(),
        completion["generation"]["id"].clone(),
    )
}
