use serde_json::json;

use super::{assert_tool_error, at, session, submit};

#[path = "../support/action_wire.rs"]
mod action_wire;
use action_wire::action;

#[test]
fn stdio_guards_every_human_operation_after_argument_validation() {
    let mut session = session("human-guards");
    let list = session.request("tools/list", "{}");
    let guarded: Vec<_> = list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|tool| tool["_meta"]["nacre"]["role"] == "H")
        .collect();
    assert!(!guarded.is_empty());
    for tool in guarded {
        let name = tool["name"].as_str().unwrap();
        let mut args = match name {
            "nacre_wallet_sponsor_sign" => {
                json!({"tx":{"id":"a".repeat(64),"type":"Tx","bytes":"1"}})
            }
            "nacre_wallet_submit" => {
                json!({"signed":{"id":"a".repeat(64),"type":"SignedTx","bytes":"1"}})
            }
            "nacre_node_finality_recover" => json!({"history":at()}),
            "nacre_upgrade_reject" => json!({"proposal":"a".repeat(64),"at":at()}),
            "nacre_safety_prepare"
            | "nacre_safety_preview"
            | "nacre_work_pledge"
            | "nacre_work_repair_submit" => json!({"path":"request.json"}),
            _ => {
                let tag = tool["_meta"]["nacre"]["actionTag"].as_u64().unwrap() as u8;
                let mut args = json!({"submit":submit(None, None),"action":action(tag)});
                if matches!(tag, 53 | 56 | 57 | 59) {
                    args["disclose"] = json!(true);
                }
                args
            }
        };
        let result = session.call(name, &args.to_string());
        assert_eq!(
            result["structuredContent"]["error"]["code"], "human-action-required",
            "{name}: {result}"
        );
        assert_tool_error(&result, "human-action-required");
        args["extra"] = json!(true);
        assert_tool_error(&session.call(name, &args.to_string()), "invalid-argument");
    }
    session.close();
}
