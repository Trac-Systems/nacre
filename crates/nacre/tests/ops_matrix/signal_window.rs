//! Signal-window behavior through both daemon listeners, CLI JSON and MCP stdio.

use std::path::Path;

use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::Endpoints,
    daemon_process::{ChildMode, DaemonProcess},
    error,
    fixture::{copy_node_catalog, copy_tokenizer, write_node_definition},
};

const MY: &str = "upgrade/my-signals";
const SET: &str = "upgrade/set-signals";
const WINDOW: &str = "upgrade/signal-window";
const SCOPE: &[&str] = &["chain/head", MY, SET, WINDOW];

fn point(child: &mut DaemonProcess, command: &str, height: u64) -> Value {
    let at: Value = serde_json::from_str(&child.control(command)).unwrap();
    assert_eq!(at["height"], height.to_string());
    at
}

fn preference(clients: &mut Clients<'_, '_>, account: &str) -> Value {
    clients.same(MY, &["--account", account], json!({"account":account}))["data"].clone()
}

fn show(clients: &mut Clients<'_, '_>, id: &str, at: Option<&Value>) -> Value {
    let (source, cli) = match at {
        Some(at) => (json!({"at":at}), json!({"at":at}).to_string()),
        None => (json!({"head":true}), "head".to_owned()),
    };
    clients.same(
        WINDOW,
        &["--id", id, "--source", &cli],
        json!({"id":id,"source":source}),
    )["data"]
        .clone()
}

fn set(clients: &mut Clients<'_, '_>, account: &str, signals: u32, at: &Value) {
    let args = [
        "--account",
        account,
        "--signals",
        &signals.to_string(),
        "--at",
        &at.to_string(),
    ];
    let reply = clients.same(
        SET,
        &args,
        json!({"account":account,"signals":signals,"at":at}),
    );
    assert_eq!(reply["data"], json!({"accepted":true}));
}

#[test]
fn signal_window() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    fixture.grants(SCOPE, SCOPE);
    let daemon = fixture.test_command();
    let mut child = DaemonProcess::launch(
        Path::new(daemon.get_program()),
        fixture.root(),
        ChildMode::SignalWindow,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let account = ready["account"].as_str().unwrap();
    let expired = ready["expired"].as_str().unwrap();
    let refund = ready["refund"].as_str().unwrap();
    let lock = ready["lock"].as_str().unwrap();
    assert_ne!(expired, lock);
    let posted = &ready["at"];

    let source = json!({"head":true});
    let missing = json!({"id":lock,"source":source});
    assert_eq!(clients.http(WINDOW, &missing, 404), error("not-found"));
    assert_eq!(
        clients.cli(WINDOW, &["--id", lock, "--source", "head"], 3),
        error("not-found")
    );
    assert_eq!(clients.tool(WINDOW, &missing), error("not-found"));

    assert_eq!(preference(&mut clients, account), 0);
    let before = show(&mut clients, expired, None);
    set(&mut clients, account, 1, posted);
    assert_eq!(preference(&mut clients, account), 1);
    assert_eq!(show(&mut clients, expired, None), before);
    assert_eq!(before["live"]["status"], "defined");
    assert_eq!(before["live"]["total"], "0");

    let closed = point(&mut child, "timeout", 3);
    let empty = show(&mut clients, expired, None);
    assert_eq!(empty["at"], closed);
    assert_eq!(
        empty["last_closed"],
        json!({"start":"4033","end":"6049","yes":"0",
        "total":"0","outcome":"timed-out","principal":"burn"})
    );
    assert_eq!(
        empty["receipt"],
        json!({"height":"6048","outcome":"timed-out","refunded":false})
    );
    assert!(empty["live"].is_null());

    let reused = point(&mut child, "reuse", 4);
    assert_eq!(preference(&mut clients, account), 0);
    assert_eq!(show(&mut clients, lock, None)["bit"], empty["bit"]);
    assert_eq!(show(&mut clients, expired, Some(posted)), before);
    assert_eq!(
        show(&mut clients, expired, None)["receipt"],
        empty["receipt"]
    );
    let stale = json!({"account":account,"signals":1,"at":posted});
    let refused = clients.http(SET, &stale, 409);
    assert_eq!(refused["error"]["code"], "stale-reference");
    assert_eq!(
        clients.cli(
            SET,
            &[
                "--account",
                account,
                "--signals",
                "1",
                "--at",
                &posted.to_string()
            ],
            3
        ),
        refused
    );
    assert_eq!(clients.tool(SET, &stale), refused);
    assert_eq!(preference(&mut clients, account), 0);

    set(&mut clients, account, 1, &reused);
    assert_eq!(preference(&mut clients, account), 1);
    point(&mut child, "refund-gain", 5);
    let tally = show(&mut clients, refund, None);
    assert_eq!(tally["live"]["yes"], "10000");
    assert_eq!(tally["live"]["total"], "100000");
    assert!(tally["last_closed"].is_null());
    assert_eq!(preference(&mut clients, account), 1);
    point(&mut child, "refund-close", 6);
    let refunded = show(&mut clients, refund, None);
    assert_eq!(
        refunded["last_closed"],
        json!({"start":"6049","end":"8065","yes":"10000",
        "total":"100000","outcome":"timed-out","principal":"refund"})
    );
    assert_eq!(
        refunded["receipt"],
        json!({"height":"8064","outcome":"timed-out","refunded":true})
    );
    assert!(refunded["live"].is_null());

    point(&mut child, "lock-close", 7);
    let locked = show(&mut clients, lock, None);
    assert_eq!(
        locked["last_closed"],
        json!({"start":"8065","end":"10081","yes":"90000",
        "total":"100000","outcome":"locked-in","principal":"refund"})
    );
    assert_eq!(
        locked["live"],
        json!({"status":"locked-in","window_start":"8065","yes":"0","total":"0",
        "refunded":true,"lock":"10081","activation":"12097"})
    );
    assert!(locked["receipt"].is_null());
    assert_eq!(preference(&mut clients, account), 0);

    let expected = error("permission-denied");
    fixture.grants(&["chain/head"], &["chain/head"]);
    let at = &locked["at"];
    for (op, args, input) in [
        (MY, vec!["--account", account], json!({"account":account})),
        (
            SET,
            vec![
                "--account",
                account,
                "--signals",
                "0",
                "--at",
                &at.to_string(),
            ],
            json!({"account":account,"signals":0,"at":at}),
        ),
        (
            WINDOW,
            vec!["--id", lock, "--source", "head"],
            json!({"id":lock,"source":{"head":true}}),
        ),
    ] {
        assert_eq!(clients.cli(op, &args, 3), expected);
        assert_eq!(clients.tool(op, &input), expected);
    }
    drop(clients);
    child.stop();
}
