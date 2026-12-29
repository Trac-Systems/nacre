use std::{
    fs,
    path::{Path, PathBuf},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::{Endpoints, private_dirs},
    daemon_process::{ChildMode, DaemonProcess},
    error,
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, write_node_definition},
};

const EARNINGS: &str = "serve/earnings";
const PROVIDERS: &str = "serve/providers";
const STATUS: &str = "serve/status";
const TABS: &str = "serve/tabs";
const SCOPE: &[&str] = &["chain/head", EARNINGS, PROVIDERS, STATUS, TABS];

fn control(child: &mut DaemonProcess, command: &str) -> Value {
    serde_json::from_str(&child.control(command)).unwrap()
}

fn quote(child: &mut DaemonProcess, directory: &Path, name: &str, command: &str) -> Value {
    let response = control(child, command);
    let bytes = URL_SAFE_NO_PAD.decode(response.as_str().unwrap()).unwrap();
    atomic_write(&directory.join(name), &bytes).unwrap();
    let mut hasher = nacre_p2p::gossip::transport_hasher(58).unwrap();
    hasher.update(&bytes);
    let id = blake3::Hash::from_bytes(hasher.finalize()).to_hex();
    json!({"type":"Announcement","id":id.as_str(),"bytes":bytes.len().to_string()})
}

fn page(items: Value) -> Value {
    json!({"ok":true,"data":{"items":items,"next_cursor":null}})
}

fn journal_records(chain: &Path) -> Vec<PathBuf> {
    let mut records: Vec<_> = fs::read_dir(chain)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "nbe")
                && path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .is_some_and(|stem| {
                        stem.len() == 20 && stem.bytes().all(|byte| byte.is_ascii_digit())
                    })
        })
        .collect();
    records.sort_unstable();
    records
}

fn refusal(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    args: &[&str],
    input: &Value,
    code: &str,
) {
    let http = clients.http(operation, input, 409);
    assert_eq!(http["error"]["code"], code, "{operation}: {http}");
    assert_eq!(clients.cli(operation, args, 3), http, "CLI {operation}");
    // The read is outside the agents' allowlist: its review on the host's
    // terminal answers the same refusal.
    assert_eq!(
        clients.agent(operation, input)["error"]["code"],
        code,
        "MCP {operation}"
    );
}

#[test]
fn checked_quotes() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    let quotes = data.join("quotes");
    let service = data.join("service");
    private_dirs(&quotes);
    private_dirs(&service);
    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    fixture.grants(SCOPE, SCOPE);
    let daemon = fixture.test_command();
    let mut child = DaemonProcess::launch(
        Path::new(daemon.get_program()),
        fixture.root(),
        ChildMode::TabSettlement,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    assert_eq!(ready["at"]["height"], "4");
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let provider = ready["provider"].as_str().unwrap();
    let client = ready["client"].as_str().unwrap();
    atomic_write(
        &service.join("policy.json"),
        json!({"version":1,"provider":{"account":provider,"price_in":"3","price_out":"9"}})
            .to_string()
            .as_bytes(),
    )
    .unwrap();

    let discover = json!({"source":{"head":true}});
    let discover_args = ["--source", "head"];
    let long = quote(&mut child, &quotes, "a.nbe", "quote 0 50");
    let short = quote(&mut child, &quotes, "b.nbe", "quote 0 4");
    assert_eq!(
        clients.same(PROVIDERS, &discover_args, discover.clone()),
        page(json!([long, short]))
    );
    control(&mut child, "advance 5");
    assert_eq!(
        clients.same(PROVIDERS, &discover_args, discover.clone()),
        page(json!([long]))
    );
    control(&mut child, "rotate-provider");
    let current = quote(&mut child, &quotes, "c.nbe", "quote 1 50");
    assert_eq!(
        clients.same(PROVIDERS, &discover_args, discover.clone()),
        page(json!([current]))
    );

    let paid_tab = control(&mut child, "open-read-tab 2500000");
    let open_tab = control(&mut child, "open-read-tab 3500000");
    let account = json!({"account":provider});
    let account_args = ["--account", provider];
    let tabs = clients.same(TABS, &account_args, account.clone());
    assert_eq!(
        tabs,
        clients.same(TABS, &["--account", client], json!({"account":client}))
    );
    let items = tabs["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    for tab in [&paid_tab, &open_tab] {
        assert!(items.iter().any(|row| row["tab_id"] == *tab));
    }

    let status = |tabs: &str| {
        json!({"ok":true,"data":{"enabled":false,"account":provider,"epoch":"1",
            "price_in":"3","price_out":"9","tabs":tabs}})
    };
    assert_eq!(clients.same(STATUS, &[], json!({})), status("2"));
    let entry = |at: &Value, id: &Value, kind: &str, amount: &str| {
        json!({"at":at,"id":id,"kind":kind,"account":provider,
            "asset":"0".repeat(64),"amount":amount,"unlock":null})
    };
    let mut held = [
        entry(&items[0]["at"], &paid_tab, "tab-signed", "2500000"),
        entry(&items[0]["at"], &open_tab, "tab-signed", "3500000"),
    ];
    held.sort_by(|first, second| first["id"].as_str().cmp(&second["id"].as_str()));
    assert_eq!(
        clients.same(EARNINGS, &account_args, account.clone()),
        page(json!(held))
    );

    // Locate the new checked block journal record containing the redeemed tab ID.
    let chain = data.join("chain");
    let previous = journal_records(&chain).len();
    let paid_id = paid_tab.as_str().unwrap();
    let redeemed_at = control(&mut child, &format!("redeem {paid_id}"));
    let id = blake3::Hash::from_hex(paid_id).unwrap();
    let record = journal_records(&chain)
        .into_iter()
        .skip(previous)
        .find(|path| {
            fs::read(path)
                .unwrap()
                .windows(32)
                .any(|part| part == id.as_bytes())
        })
        .expect("checked redemption journal record");
    let earned = page(json!([
        entry(&redeemed_at, &open_tab, "tab-signed", "3500000"),
        entry(&redeemed_at, &paid_tab, "tab-redeemed", "2500000")
    ]));
    assert_eq!(
        clients.same(EARNINGS, &account_args, account.clone()),
        earned
    );
    let live = clients.same(TABS, &account_args, account.clone());
    let live_items = live["data"]["items"].as_array().unwrap();
    assert_eq!(live_items.len(), 1);
    assert_eq!(live_items[0]["tab_id"], open_tab);
    assert_eq!(clients.same(STATUS, &[], json!({})), status("1"));

    let withheld = fixture.root().join("withheld-redemption.nbe");
    fs::rename(&record, &withheld).unwrap();
    refusal(
        &mut clients,
        EARNINGS,
        &account_args,
        &account,
        "missing-data",
    );
    assert_eq!(clients.same(TABS, &account_args, account.clone()), live);
    fs::rename(withheld, record).unwrap();
    assert_eq!(
        clients.same(EARNINGS, &account_args, account.clone()),
        earned
    );

    control(&mut child, "advance 32");
    assert_eq!(
        clients.same(PROVIDERS, &discover_args, discover.clone()),
        page(json!([current]))
    );
    control(&mut child, "stop-finality");
    let cases: [(&str, &[&str], Value); 4] = [
        (EARNINGS, &account_args, account.clone()),
        (PROVIDERS, &discover_args, discover),
        (STATUS, &[], json!({})),
        (TABS, &account_args, account),
    ];
    for (operation, args, input) in &cases {
        refusal(&mut clients, operation, args, input, "unverified");
    }
    fixture.grants(&["chain/head"], &["chain/head"]);
    for (operation, args, input) in cases {
        let denied = error("permission-denied");
        assert_eq!(clients.cli(operation, args, 3), denied, "CLI {operation}");
        assert_eq!(clients.tool(operation, &input), denied, "MCP {operation}");
    }
    drop(clients);
    child.stop();
}
