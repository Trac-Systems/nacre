//! Main-key commands are terminal-only even with a grant for the action.

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Fixture, Key, Outcome, array,
    c22::{provision, publish_first},
    clients::{Endpoints, Identity, Transport},
    error,
    foreground::{point, start},
    text,
};

use super::action_wire;

pub(super) const CASES: &[Case] = &[Case {
    name: "private_action_boundary",
    covers: &[
        Key::Operation("serve/dispute"),
        Key::Operation("serve/provider-register"),
        Key::Operation("serve/provider-update"),
        Key::Operation("wallet/asset-burn"),
        Key::Operation("wallet/asset-create"),
        Key::Operation("wallet/asset-mint"),
        Key::Operation("wallet/asset-set-authority"),
        Key::Operation("wallet/close-account"),
        Key::Operation("wallet/name-register"),
        Key::Operation("wallet/name-renew"),
        Key::Operation("wallet/name-set-target"),
        Key::Operation("wallet/name-transfer"),
        Key::Operation("wallet/recovery-cancel"),
        Key::Operation("wallet/recovery-finish"),
        Key::Operation("wallet/recovery-start"),
        Key::Operation("wallet/session-key-add"),
        Key::Operation("wallet/session-key-revoke"),
        Key::Operation("wallet/set-auth"),
        Key::Operation("wallet/stake"),
        Key::Operation("wallet/tab-redeem"),
        Key::Operation("wallet/unstake"),
        Key::Operation("wallet/withdraw"),
    ],
    run: private_action_boundary,
}];

fn attach(
    fixture: &Fixture<'_>,
    endpoints: &Endpoints,
    identity: Identity,
    scope: &[&str],
) -> String {
    let mut args = fixture.attach_body(identity, scope);
    args["seconds"] = json!(600);
    let reply = endpoints.post(
        Transport::Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &args.to_string(),
        200,
    );
    text(&reply["data"]["handle"]).to_owned()
}

fn detached(fixture: &Fixture<'_>, operation: &str, input: &Value) -> Value {
    let mut command = fixture.cli_command();
    command
        .args(["--json", "--data"])
        .arg(fixture.data())
        .args(operation.split('/'))
        .args(["--submit", &input["submit"].to_string()])
        .args(["--action", text(&input["action"])]);
    if input["disclose"] == true {
        command.arg("--disclose");
    }
    // A shell may itself have a controlling terminal.
    #[cfg(unix)]
    command.process_group(0);
    let reply = command.output().unwrap();
    assert_eq!(reply.status.code(), Some(3), "{operation}");
    assert!(reply.stderr.is_empty(), "{operation}");
    serde_json::from_slice(&reply.stdout).unwrap()
}

fn private_action_boundary(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    let at = publish_first(&data, &genesis, Check::Sample);
    let entries = array(&inventory["data"]["registries"]["cli"]["operations"]);
    let account = "01".repeat(32);
    let submit = json!({
        "at":point(at.network, at.height, at.block_id), "sender":account,
        "lane":0, "nonce":"0", "max_base_fee":"1", "tip":"0",
        "unit_limit":"300000", "valid_until":"2", "sponsor":null,
        "payer_proof":null, "memo":"",
        "budget":{"account":account,"key_id":0,"fee_cap":"300000",
            "spend_cap":"1000000000","expiry":"3","requests":1}
    });
    let calls: Vec<_> = CASES[0]
        .covers
        .iter()
        .map(|&key| {
            let Key::Operation(name) = key else { unreachable!() };
            let entry = entries.iter().find(|row| row["name"] == name).unwrap();
            assert_eq!(entry["private_terminal"], true, "{name}");
            assert_eq!(entry["handler_registered"], false, "{name}");
            let tag = u8::try_from(entry["action_tag"].as_u64().unwrap()).unwrap();
            let mut input = json!({"submit":submit,"action":action_wire::action(tag)});
            if tag == 53 {
                input["disclose"] = json!(true);
            }
            (name, input)
        })
        .collect();
    let mut scope = vec!["chain/head"];
    scope.extend(calls.iter().map(|(name, _)| *name));
    fixture.grants(&scope, &["chain/head"]);
    let Some((_daemon, endpoints)) = start(fixture, at) else {
        return Outcome::BindSkipped;
    };
    let allowed = attach(fixture, &endpoints, Identity::Cli, &scope);
    let denied = attach(fixture, &endpoints, Identity::Mcp, &["chain/head"]);
    let refusal = error("human-action-required");
    for (name, input) in &calls {
        let path = format!("/v1/{name}");
        for transport in [Transport::Unix, Transport::Tcp] {
            for handle in [&allowed, &denied] {
                assert_eq!(
                    endpoints.post(transport, &path, handle, &input.to_string(), 403),
                    refusal,
                    "{name}"
                );
            }
        }
    }
    for scope in [&scope[..], &["chain/head"][..]] {
        fixture.grants(scope, scope);
        let mut mcp = fixture.mcp();
        for (name, input) in &calls {
            let tool = format!("nacre_{}", name.replace(['/', '-'], "_"));
            assert_eq!(mcp.call(&tool, &input.to_string())["structuredContent"], refusal, "{name}");
            assert_eq!(detached(fixture, name, input), refusal, "{name}");
        }
        mcp.close();
    }
    assert!(!data.join("wallet-pending").exists());
    Outcome::Passed
}
