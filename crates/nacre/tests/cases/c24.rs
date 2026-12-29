use std::{
    fs,
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddrV4},
    process::{Child, Stdio},
    sync::Arc,
    thread,
    time::Duration,
};

use nacre_codec::Encode;
use nacre_exam::ObjectKey;
use nacre_order::node::{At, Check, Coordinator, Select};
use serde_json::{Value, json};

use super::{Case, Key};
use super::{
    Outcome,
    c30::Call,
    clients::{
        Endpoints, Fixture, Identity,
        Transport::{Tcp, Unix},
    },
    error,
    fixture::{copy_tokenizer, hash_text, traces, write_node_definition},
};

#[path = "../support/c24.rs"]
mod grant_fixture;

const STATUS: &str = "work/mining-status";
const EXPOSURE: &str = "work/mining-exposure";

const ROWS: &[Key<'static>] = &[Key::Operation(STATUS), Key::Operation(EXPOSURE)];
const HISTORY: &[&str] = &["chain/blocks", "chain/receipts", "chain/search", "chain/tx"];

pub(super) const CASES: &[Case] = &[
    Case {
        name: "closed_mining_requests",
        covers: ROWS,
        run: closed_mining_requests,
    },
    Case {
        name: "mining_reads_and_companion",
        covers: &[
            Key::Operation(STATUS),
            Key::Operation(EXPOSURE),
            Key::Operation("chain/blocks"),
            Key::Operation("chain/receipts"),
            Key::Operation("chain/search"),
            Key::Operation("chain/tx"),
        ],
        run: mining_reads_and_companion,
    },
];

struct Foreground(Child);

impl Drop for Foreground {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn point(at: At) -> Value {
    json!({"network":at.network,"fork":at.fork,"height":at.height.to_string(),
        "block_id":hash_text(at.block_id)})
}

fn start(fixture: &Fixture<'_>, at: At) -> Option<(Foreground, Endpoints)> {
    let mut node = Foreground(
        fixture
            .cli_command()
            .args(["node", "start", "--json", "--data"])
            .arg(fixture.data())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = node.0.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        let _ = send.send(line);
    });
    let started: Value =
        serde_json::from_str(&receive.recv_timeout(Duration::from_secs(240)).unwrap()).unwrap();
    if started["error"]["message"] == "The operating system denied a local listener bind." {
        assert_eq!(
            std::env::var("NACRE_TEST_ALLOW_BIND_SKIP").as_deref(),
            Ok("1")
        );
        assert_eq!(node.0.wait().unwrap().code(), Some(3));
        return None;
    }
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["data"]["head"], point(at));
    let port = fs::read_to_string(fixture.data().join("api.port"))
        .unwrap()
        .parse()
        .unwrap();
    Some((
        node,
        Endpoints {
            tcp: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            unix: Endpoints::private_path(&fixture.data()),
        },
    ))
}

fn closed_mining_requests(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    for name in [EXPOSURE, STATUS] {
        let rows = inventory["data"]["registries"]["http"]["operations"]
            .as_array()
            .unwrap();
        let row = rows.iter().find(|row| row["name"] == name).unwrap();
        assert_eq!(row["handler_registered"], true, "{name}");
    }

    let payout = "a".repeat(64);
    for args in [
        vec!["work", "mining-status", &payout, "--configured", &payout],
        vec!["work", "mining-status", &payout, "--source", "head"],
        vec!["work", "mining-exposure", &payout],
        vec![
            "work",
            "mining-exposure",
            &payout,
            "--source",
            "head",
            "--current",
            &payout,
        ],
    ] {
        assert_eq!(
            fixture.cli_json(&args, 1)["error"]["code"],
            "invalid-argument"
        );
    }
    for args in [
        vec!["work", "mining-status", &payout],
        vec!["work", "mining-exposure", &payout, "--source", "head"],
    ] {
        assert_eq!(fixture.cli_json(&args, 2), error("unavailable"));
    }
    let mut mcp = fixture.mcp();
    for body in [
        json!({"payout":payout,"configured":payout}),
        json!({"payout":payout,"source":{"head":true}}),
    ] {
        assert_eq!(
            mcp.call("nacre_work_mining_status", &body.to_string())["structuredContent"],
            error("invalid-argument"),
        );
    }
    assert_eq!(
        mcp.call(
            "nacre_work_mining_exposure",
            &json!({"payout":payout}).to_string()
        )["structuredContent"],
        error("invalid-argument"),
    );
    assert_eq!(
        mcp.call(
            "nacre_work_mining_exposure",
            &json!({"payout":payout,"source":{"head":true},"current":payout}).to_string()
        )["structuredContent"],
        error("invalid-argument"),
    );
    mcp.close();
    Outcome::Passed
}

fn mining_reads_and_companion(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    write_node_definition(&data);
    copy_tokenizer(&data);
    let (bundle, table) = grant_fixture::short_definition(&data);
    let source = |key: ObjectKey, _| {
        Ok(traces()
            .get(nacre_replay::Stage::Genesis, key.kind.name(), &key.id)
            .ok()
            .map(|record| record.wire().to_vec()))
    };
    let open = || {
        Coordinator::open(
            &data,
            &bundle,
            &table,
            Arc::new(nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap()),
            source,
            vec![],
            Check::Sample,
        )
        .unwrap()
    };
    let origin = open().read(Select::Head).unwrap().at();
    // Try the production listeners before seeding the longer paid history.
    let Some((probe, _)) = start(fixture, origin) else {
        return Outcome::BindSkipped;
    };
    drop(probe);

    let mut archive = open();
    let grants = grant_fixture::seed(&mut archive);
    let first = archive.read(Select::Height(1)).unwrap().at();
    let pin = archive.read(Select::Head).unwrap();
    let settled = pin.history_transaction(grants.tip.height, 0).unwrap();
    assert_eq!(settled.receipt.tx_id, *grants.ids.last().unwrap());
    let receipt_id = hash_text(settled.receipt_id);
    let signed_id = hash_text(settled.signed_id);
    let receipt = json!({"type":"Receipt","id":receipt_id,
        "bytes":settled.receipt.encode_to_vec().len().to_string()});
    let signed = json!({"type":"SignedTx","id":signed_id,
        "bytes":settled.signed().unwrap().len().to_string()});
    drop(archive);
    let payout = hash_text(grants.payout);
    let configured = hash_text(grants.ids[20]);
    let at = point(grants.tip);
    let status_input = json!({"payout":payout});
    let status_args = ["work", "mining-status", &payout];
    assert_eq!(fixture.cli_json(&status_args, 2), error("unavailable"));

    // A previous host process configured this grant. A stopped display uses
    // this projection even when there is no wallet or signer on disk.
    assert!(!data.join("mining-host").exists());
    fixture.publish_mining_status(grants.payout, grants.ids[20]);

    let scope = [HISTORY, &[EXPOSURE, STATUS]].concat();
    fixture.grants(&scope, &scope);
    let exposure_input = json!({"payout":payout,"source":{"at":at},"limit":100});
    let Some((node, _)) = start(fixture, grants.tip) else {
        return Outcome::BindSkipped;
    };
    let mut mcp = fixture.mcp();
    for (operation, input) in [(STATUS, &status_input), (EXPOSURE, &exposure_input)] {
        assert_eq!(
            Call::new(operation, input.clone()).mcp(&mut mcp),
            error("human-action-required"),
            "MCP {operation} without an allowlist entry"
        );
    }
    mcp.close();
    drop(node);
    fixture.agent_reads(&[STATUS, EXPOSURE]);
    let Some((node, endpoints)) = start(fixture, grants.tip) else {
        return Outcome::BindSkipped;
    };
    let bootstrap = fixture.bootstrap();
    let attach = |operations: &[&str]| {
        let mut body = fixture.attach_body(Identity::Cli, operations);
        body["seconds"] = json!(60);
        endpoints.post(Unix, "/v1/auth/attach", &bootstrap, &body.to_string(), 200)
            ["data"]["handle"].as_str().unwrap().to_owned()
    };
    let status_scope = attach(&[STATUS]);
    let exposure_scope = attach(&[EXPOSURE]);

    let status = fixture.cli_json(&status_args, 0);
    assert_eq!(status["data"]["at"], at);
    assert_eq!(status["data"]["configured"], configured);
    assert_eq!(status["data"]["grant"], configured);
    assert_eq!(status["data"]["limit"], grant_fixture::LIMIT.to_string());
    assert_eq!(
        status["data"]["remaining_risk"],
        grant_fixture::LIMIT.to_string()
    );
    let closed = &status["data"]["last_closed"];
    assert_eq!(closed["at"], at);
    assert_eq!(closed["grant"], hash_text(grants.ids[19]));
    assert_eq!(closed["returned"], grant_fixture::LIMIT.to_string());
    assert_eq!(status["data"]["active"], false);
    assert_eq!(status["data"]["mode"], "idle");
    for amount in ["required", "bond", "usable_bond"] {
        assert_eq!(status["data"][amount], "0");
    }
    for field in ["template", "return_height"] {
        assert!(status["data"][field].is_null());
    }

    let at_text = at.to_string();
    let exposure_args = ["work", "mining-exposure", &payout, "--at", &at_text];
    let full_args = [exposure_args.as_slice(), &["--limit", "100"]].concat();
    let exposure = fixture.cli_json(&full_args, 0);
    let items = exposure["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 21);
    for (row, id) in items.iter().zip(&grants.ids) {
        assert_eq!(row["grant"], hash_text(*id));
        assert_eq!(row["at"], at);
    }
    assert_eq!(&items[19], closed);
    assert!(exposure["data"]["next_cursor"].is_null());
    for (name, body, expected, allowed, denied) in [
        (
            STATUS,
            &status_input,
            &status,
            &status_scope,
            &exposure_scope,
        ),
        (
            EXPOSURE,
            &exposure_input,
            &exposure,
            &exposure_scope,
            &status_scope,
        ),
    ] {
        let path = format!("/v1/{name}");
        for transport in [Unix, Tcp] {
            assert_eq!(
                endpoints.post(transport, &path, allowed, &body.to_string(), 200),
                *expected
            );
            assert_eq!(
                endpoints.post(transport, &path, denied, &body.to_string(), 403),
                error("permission-denied")
            );
        }
    }

    let page = fixture.cli_json(&exposure_args, 0);
    assert_eq!(page["data"]["items"], json!(items[..20]));
    let cursor = page["data"]["next_cursor"].as_str().unwrap();
    let continuation = [
        exposure_args.as_slice(),
        &["--limit", "1", "--cursor", cursor],
    ]
    .concat();
    let last = fixture.cli_json(&continuation, 0);
    assert_eq!(last["data"]["items"], json!([items[20]]));
    assert!(last["data"]["next_cursor"].is_null());

    let mut mcp = fixture.mcp();
    let history_scope = attach(HISTORY);
    let mut query = |operation, input, data| {
        let call = Call::new(operation, input);
        let expected = json!({"ok":true,"data":data});
        assert_eq!(call.cli(fixture, 0), expected, "{operation}");
        assert_eq!(call.approved_mcp(fixture, &mut mcp), expected, "{operation}");
        call.http(&endpoints, &history_scope, 200, &expected);
    };
    query(
        "chain/blocks",
        json!({"source":{"height":"1"}}),
        json!({"items":[point(first),point(origin)],"next_cursor":null}),
    );
    query(
        "chain/receipts",
        json!({"source":{"head":true}}),
        json!({"items":[receipt],"next_cursor":null}),
    );
    let tx_id = hash_text(*grants.ids.last().unwrap());
    query("chain/tx", json!({"id":tx_id}), signed);
    let entry = |id, kind| {
        json!({"at":at,"id":id,"kind":kind,"account":payout,
            "asset":hash_text([0; 32]),"amount":"0","unlock":null})
    };
    query(
        "chain/search",
        json!({"id":tx_id}),
        json!({"items":[entry(tx_id,"tx"),entry(receipt_id,"receipt")],"next_cursor":null}),
    );
    let call_status = "nacre_work_mining_status";
    let call_exposure = "nacre_work_mining_exposure";
    let displayed = mcp.call(call_status, &status_input.to_string());
    assert_eq!(displayed["structuredContent"], status);
    assert!(
        displayed["content"][1]["text"]
            .as_str()
            .unwrap()
            .contains(at["block_id"].as_str().unwrap())
    );
    assert_eq!(
        mcp.call(call_exposure, &exposure_input.to_string())["structuredContent"],
        exposure
    );
    let display = || {
        let output = fixture
            .cli_command()
            .arg("--data")
            .arg(&data)
            .args(status_args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let expected_amounts = format!(
        "current amount {}, rollback risk {}",
        status["data"]["remaining_risk"].as_str().unwrap(),
        items[20]["rollback_risk"].as_str().unwrap()
    );
    let summary = displayed["content"][1]["text"].as_str().unwrap();
    assert!(summary.contains(&expected_amounts));
    assert!(summary.lines().count() <= 3);
    let human = display();
    assert!(human.contains(&expected_amounts));
    assert!(human.contains("Mining exposure\nitems: "));
    for row in &items[..20] {
        let expected = format!(r#""grant":{}"#, row["grant"]);
        assert!(human.contains(&expected), "{expected}");
    }
    for key in ["configured", "source"] {
        let mut body = status_input.clone();
        body[key] = if key == "source" {
            json!({"head":true})
        } else {
            json!(configured)
        };
        let cli = [
            status_args.as_slice(),
            &[
                if key == "source" {
                    "--source"
                } else {
                    "--configured"
                },
                if key == "source" { "head" } else { &configured },
            ],
        ]
        .concat();
        assert_eq!(
            fixture.cli_json(&cli, 1)["error"]["code"],
            "invalid-argument"
        );
        for transport in [Unix, Tcp] {
            assert_eq!(
                endpoints.post(
                    transport,
                    "/v1/work/mining-status",
                    &status_scope,
                    &body.to_string(),
                    400
                ),
                error("invalid-argument")
            );
        }
        assert_eq!(
            mcp.call(call_status, &body.to_string())["structuredContent"],
            error("invalid-argument")
        );
    }

    fixture.grants(&[STATUS], &[STATUS]);
    let denied = error("permission-denied");
    assert_eq!(fixture.cli_json(&exposure_args, 3), denied);
    assert_eq!(
        mcp.call(call_exposure, &exposure_input.to_string())["structuredContent"],
        denied
    );
    let display_only = mcp.call(call_status, &status_input.to_string());
    assert_eq!(display_only["structuredContent"], status);
    let denied_display = "Mining exposure unavailable (permission-denied).";
    assert!(
        display_only["content"][1]["text"]
            .as_str()
            .unwrap()
            .contains(denied_display)
    );
    assert!(display().contains(denied_display));
    fixture.grants(&[EXPOSURE], &[EXPOSURE]);
    assert_eq!(fixture.cli_json(&status_args, 3), denied);
    assert_eq!(
        mcp.call(call_status, &status_input.to_string())["structuredContent"],
        denied
    );
    mcp.close();
    drop(node);

    let replacement = grant_fixture::replace(&mut open(), &grants);
    fixture.grants(&[EXPOSURE, STATUS], &[EXPOSURE, STATUS]);
    let Some((_node, endpoints)) = start(fixture, replacement) else {
        return Outcome::BindSkipped;
    };
    let updated = fixture.cli_json(&status_args, 0);
    assert_eq!(updated["data"]["at"], point(replacement));
    assert_eq!(updated["data"]["configured"], configured);
    assert_eq!(updated["data"]["grant"], hash_text(grants.ids[18]));
    assert_eq!(
        updated["data"]["last_closed"]["grant"],
        hash_text(grants.ids[17])
    );
    let wrong = fixture.cli_json(&exposure_args, 3);
    assert_eq!(wrong["error"]["code"], "wrong-branch");
    let bootstrap = fixture.bootstrap();
    let handle = endpoints.post(
        Unix,
        "/v1/auth/attach",
        &bootstrap,
        &fixture.attach_body(Identity::Cli, &[EXPOSURE]).to_string(),
        200,
    );
    for transport in [Unix, Tcp] {
        assert_eq!(
            endpoints.post(
                transport,
                "/v1/work/mining-exposure",
                handle["data"]["handle"].as_str().unwrap(),
                &exposure_input.to_string(),
                409
            ),
            wrong
        );
    }
    let mut mcp = fixture.mcp();
    assert_eq!(
        mcp.call(call_exposure, &exposure_input.to_string())["structuredContent"],
        wrong
    );
    mcp.close();
    Outcome::Passed
}
