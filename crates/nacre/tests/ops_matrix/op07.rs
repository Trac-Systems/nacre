//! 07 Ticket launcher and embedded shell. The shipping `nacre dashboard`
//! opens one browser session on the foreground node.

use std::{
    collections::BTreeSet,
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

use nacre_ledger::LedgerKey;
use nacre_order::node::Select;
use nacre_replay::{Stage, parse_hash};
use nacre_rules::ParameterTable;
use serde_json::{Value, json};

use super::{
    binaries, checked_archive,
    clients::{Endpoints, Fixture, Identity},
    daemon_process::ChildMode,
    edit_outcomes,
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, hash_text, write_node_definition},
    foreground,
    keyless::{Shipping, private_file},
    relay_mismatch, trainhost,
};

const SCOPE: [&str; 2] = ["chain/head", "node/status"];
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; \
     img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
     require-trusted-types-for 'script'; trusted-types 'none'; frame-ancestors 'none'";

/// One request on the loopback listener, as a browser sends it.
fn send(endpoints: &Endpoints, wire: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(endpoints.tcp).unwrap();
    stream.write_all(wire.as_bytes()).unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).unwrap();
    let end = reply.windows(4).position(|part| part == b"\r\n\r\n");
    let body = reply.split_off(end.expect("HTTP reply") + 4);
    (String::from_utf8(reply).unwrap(), body)
}

fn get(endpoints: &Endpoints, path: &str) -> (String, String) {
    let host = endpoints.tcp;
    let (head, body) = send(
        endpoints,
        &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{path}: {head}");
    (head, String::from_utf8_lossy(&body).into_owned())
}

fn post(endpoints: &Endpoints, path: &str, headers: &str, body: &Value) -> (String, Value) {
    let (host, body) = (endpoints.tcp, body.to_string());
    let (head, reply) = send(
        endpoints,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\
             Sec-Fetch-Site: same-origin\r\nAccept: application/json\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            body.len()
        ),
    );
    (head, serde_json::from_slice(&reply).unwrap())
}

/// The ticket of one printed link, after checking where it points.
fn ticket(endpoints: &Endpoints, url: &str) -> String {
    let ticket = url
        .strip_prefix(&format!(
            "http://127.0.0.1:{}/#ticket=",
            endpoints.tcp.port()
        ))
        .unwrap_or_else(|| panic!("the link leaves the loopback listener"));
    assert_eq!(ticket.len(), 43);
    ticket.to_owned()
}

#[test]
fn ticket_launch() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let bundle = checked_archive::bundle(&genesis);
    let head = checked_archive::publish(&data, &bundle, Stage::MainOne, 1..=2);
    fixture.grants_for([
        (Identity::Cli, SCOPE.as_slice()),
        (Identity::Mcp, SCOPE.as_slice()),
    ]);
    // Without a running node the command says so and prints no link.
    let off = fixture.cli(&["dashboard", "--ticket", "--json"]);
    assert_eq!(off.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&off.stdout).contains("ticket="));

    let Some((_node, endpoints)) = foreground::start(&fixture, head) else {
        return;
    };
    // The host approves the dashboard on its own. CLI and MCP grants do not.
    let denied = fixture.cli_json(&["dashboard"], 3);
    assert_eq!(denied["error"]["code"], "permission-denied");
    assert!(
        denied["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("grants.json")
    );
    fixture.grants_for([
        (Identity::Cli, SCOPE.as_slice()),
        (Identity::Mcp, SCOPE.as_slice()),
        (Identity::Dashboard, SCOPE.as_slice()),
    ]);

    // AgentHub's `dashboard.ticket` prints exactly these two fields.
    let output = fixture.cli(&["dashboard", "--ticket", "--json"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let hub: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(hub.as_object().unwrap().len(), 2);
    assert!((1..=120).contains(&hub["expiresIn"].as_u64().unwrap()));
    let first = ticket(&endpoints, hub["url"].as_str().unwrap());
    let envelope = fixture.cli_json(&["dashboard"], 0);
    let second = ticket(&endpoints, envelope["data"]["url"].as_str().unwrap());
    let plain = fixture.cli(&["dashboard"]);
    let text = String::from_utf8(plain.stdout).unwrap();
    let third = ticket(&endpoints, text.lines().next().unwrap());
    assert_eq!(BTreeSet::from([&first, &second, &third]).len(), 3);

    // The shell and every file it names come from this listener alone.
    let (headers, page) = get(&endpoints, "/");
    let mut queue: Vec<String> = quoted(&page);
    let mut seen = BTreeSet::new();
    for line in [
        format!("Content-Security-Policy: {POLICY}"),
        "X-Frame-Options: DENY".into(),
        "Referrer-Policy: no-referrer".into(),
        "Cache-Control: no-store".into(),
    ] {
        assert!(headers.lines().any(|found| found == line), "{line}");
    }
    while let Some(path) = queue.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let (headers, body) = get(&endpoints, &path);
        assert!(headers.contains(POLICY), "{path}");
        for remote in ["http://", "https://", "//cdn", "ws://", "wss://"] {
            // The SVG namespace is a name, not an address.
            let text = body.replace("http://www.w3.org/2000/svg", "");
            assert!(
                !text.contains(remote) || path.ends_with(".txt"),
                "{path} names {remote}"
            );
        }
        queue.extend(quoted(&body));
    }
    assert!(seen.contains("/app.js") && seen.contains("/views/wallet.js"));

    // The page takes the ticket out of the address before it does anything.
    let (_, script) = get(&endpoints, "/api.js");
    let cleared = script
        .find("history.replaceState(null, '', '/#/home')")
        .unwrap();
    assert!(cleared < script.find("fetch('/operations.json'").unwrap());
    assert!(cleared < script.find("post('auth/exchange'").unwrap());

    // Redeem it as the page does. It works once.
    let exchange = json!({ "ticket": first });
    let (reply, session) = post(&endpoints, "/v1/auth/exchange", "", &exchange);
    assert_eq!(session["ok"], true, "{session}");
    let cookie = reply
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .expect("a session cookie");
    let (cookie, attributes) = cookie.split_once("; ").unwrap();
    assert!(attributes.starts_with("Path=/v1/; HttpOnly; SameSite=Strict; Max-Age="));
    let (_, again) = post(&endpoints, "/v1/auth/exchange", "", &exchange);
    assert_eq!(again["error"]["code"], "unauthenticated");
    let csrf = session["data"]["csrf"].as_str().unwrap();
    let signed_in = format!("Cookie: {cookie}\r\nX-Nacre-CSRF: {csrf}\r\n");
    let (_, status) = post(&endpoints, "/v1/node/status", &signed_in, &json!({}));
    assert_eq!(status["data"]["head"]["height"], head.height.to_string());

    // An agent cannot get a ticket, and no file keeps one.
    let mut agent = fixture.mcp();
    let tools = agent.request("tools/list", "{}");
    let tools = tools["tools"].as_array().unwrap();
    assert!(!tools.is_empty());
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(
            !name.contains("dashboard") && !name.contains("ticket"),
            "{name}"
        );
    }
    let secrets = [
        first.as_str(),
        &second,
        &third,
        cookie.strip_prefix("nacre_session=").unwrap(),
        csrf,
    ];
    let files = scan(fixture.root(), &secrets);
    assert!(files > 0, "the node wrote files to look at");
}

/// Hold a shipping node open for a browser. `tools/dashboard/checks.mjs` runs
/// this, reads the link and creates `<file>.stop`. The dashboard gets exactly
/// the approval the manual shows. The import folder has three proof files.
#[test]
#[ignore = "waits for a browser script"]
fn hold_a_node_for_a_browser() {
    let link = std::env::var("NACRE_DASHBOARD_LINK").expect("link file");
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let (stage, traces) = (Stage::MainOne, checked_archive::traces());
    let bundle = checked_archive::bundle(&genesis);
    let mut chain = checked_archive::open(&data, &bundle, &ParameterTable::private_tiny());
    let landing = traces.height(stage);
    for height in 1..=landing {
        chain.stage(relay_mismatch::input(height, None)).unwrap();
    }
    // A sibling of the last block that carries one wrong score.
    let wrong = &traces.block(stage, landing).unwrap().summary["negative"][5];
    let id = |name: &str| parse_hash(wrong[name].as_str().unwrap()).unwrap();
    let sibling = relay_mismatch::input(landing, Some(id("block")));
    chain.retain_sibling(sibling).unwrap();
    chain.follow([]).unwrap();
    let pin = chain.read(Select::Head).unwrap();
    let (head, finalized) = (pin.at(), pin.finalized().unwrap().height);
    let absent = pin.balance_proof(&LedgerKey::Account([0xa3; 32])).unwrap();
    let ancestry = pin.ancestry_page(pin.ancestor(0).unwrap()).unwrap();
    let report = traces.get(stage, "ItemDispute", &id("proof")).unwrap();
    for (name, bytes) in [
        ("state.nbe", absent.as_slice()),
        ("ancestry.nbe", &ancestry),
        ("report.nbe", report.wire()),
    ] {
        atomic_write(&data.join(name), bytes).unwrap();
    }
    drop(chain);

    let grant = manual_grant();
    let approved: Vec<_> = grant["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    fixture.grants_for([
        (Identity::Cli, SCOPE.as_slice()),
        (Identity::Mcp, SCOPE.as_slice()),
        (Identity::Dashboard, approved.as_slice()),
    ]);
    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let publisher = json!({"version":1,"publishers":[{
        "principal":Identity::Dashboard.principal(),"client":"dashboard",
        "network":head.network,"fork":head.fork}]});
    let publishers = data.join("model-publishers.json");

    let (_node, _) = foreground::start_finalized(&fixture, head, finalized).expect("listeners");
    let ticket = fixture.cli_json(&["dashboard"], 0);
    let ready = json!({"url":ticket["data"]["url"],"data":data,"height":head.height,
        "publishers":publishers,"policy":publisher.to_string()});
    hold(&link, &ready);
}

/// Hold a shipping node with one edit open for `tools/dashboard/edits.mjs`.
/// Stage `build` has a finished build that grows the model on block 2. Stage
/// `landed` has the same chain after its first edit landed.
#[test]
#[ignore = "waits for a browser script"]
fn hold_an_edit_for_a_browser() {
    let link = std::env::var("NACRE_DASHBOARD_LINK").expect("link file");
    let landed = std::env::var("NACRE_DASHBOARD_STAGE").expect("stage") == "landed";
    let fixture = Fixture::new(binaries());
    let genesis = edit_outcomes::prepare(&fixture);
    let data = fixture.data();
    let bundle = checked_archive::bundle(&genesis);
    let commit = checked_archive::first_trial_commitments().1;
    let mut head = checked_archive::publish(&data, &bundle, Stage::MainOne, 1..=2);
    let author = {
        let chain = checked_archive::open(&data, &bundle, &ParameterTable::private_tiny());
        let pin = chain.read(Select::Head).unwrap();
        pin.registration(parse_hash(commit).unwrap(), &mut 1)
            .unwrap()
            .registration
            .author
    };
    let (payload, raw) = edit_outcomes::growth_payload();
    edit_outcomes::training(&data, head, author, payload);
    if landed {
        head = checked_archive::publish(&data, &bundle, Stage::MainOne, 3..=18);
        assert_eq!(fixture.child_event(ChildMode::EditOutcomes), "measured");
    } else {
        let name = format!("build-{}.nbe", hash_text(payload));
        atomic_write(&data.join("training").join(name), &raw).unwrap();
        agent_profiles(&data.join("training"));
    }

    let grant = |client: &str, operations: &Value| {
        json!({"principal":edit_outcomes::PRINCIPAL,"client":client,"network":head.network,
               "fork":head.fork,"operations":operations})
    };
    let policy = json!({"version":1,"grants":[
        grant("cli", &json!(["jobs/status", "work/build"])),
        grant("dashboard", &manual_grant()["operations"]),
    ]});
    let config = fixture.config();
    atomic_write(&config.join("grants.json"), policy.to_string().as_bytes()).unwrap();

    let (_node, _) = foreground::start(&fixture, head).expect("listeners");
    if !landed {
        let worker = blake3::derive_key(
            "nacre/local/job-principal/v1",
            edit_outcomes::PRINCIPAL.as_bytes(),
        );
        let agent = trainhost::agent(worker).to_string();
        let job = fixture.cli_json(&["work", "build", "--agent", &agent], 0);
        let job = job["data"]["job_id"].as_str().unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let status = fixture.cli_json(&["jobs", "status", "--job-id", job], 0);
            if status["data"]["state"] == "complete" {
                break;
            }
            assert!(Instant::now() < deadline, "{status}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let ticket = fixture.cli_json(&["dashboard"], 0);
    let ready = json!({"url":ticket["data"]["url"],"account":hash_text(author),
        "commit":commit,"payload":hash_text(payload),"height":head.height,
        "principal":edit_outcomes::PRINCIPAL});
    hold(&link, &ready);
}

/// Two reviewed profiles for the principal of the training policy: `waiting`
/// runs until someone stops it, `quick` ends by itself.
fn agent_profiles(training: &std::path::Path) {
    const ELAPSED_MS: u64 = 300_000;
    let profiles: Vec<_> = [
        ("waiting", b"#!/bin/sh\nsleep 300\n".as_slice()),
        ("quick", b"#!/bin/sh\nexit 0\n".as_slice()),
    ]
    .into_iter()
    .map(|(label, image)| {
        let digest = *blake3::hash(image).as_bytes();
        let name = format!("profile-{}.bin", hash_text(digest));
        atomic_write(&training.join(name), image).unwrap();
        json!({"label":label,"principals":[edit_outcomes::PRINCIPAL],"image":digest,
               "bytes":image.len(),"elapsed_ms":ELAPSED_MS,"drain_ms":2_000,"jobs":2,
               "processes":4,"rss":1u64 << 30,"scratch":65_536})
    })
    .collect();
    let list = json!({"version":1,"profiles":profiles}).to_string();
    atomic_write(&training.join("profiles.json"), list.as_bytes()).unwrap();
    // Each run holds its whole time, so the fixture's ten seconds are too few.
    let policy = training.join("policy.json");
    let mut grants: Value = serde_json::from_slice(&std::fs::read(&policy).unwrap()).unwrap();
    grants["grants"][0]["device_millis"] = json!(4 * ELAPSED_MS);
    atomic_write(&policy, grants.to_string().as_bytes()).unwrap();
}

/// The approval the manual shows.
fn manual_grant() -> Value {
    let manual = include_str!("../../../../docs/manual.md");
    manual
        .split("```json\n")
        .filter_map(|part| serde_json::from_str(part.split("\n```").next()?).ok())
        .find(|block: &Value| block["client"] == "dashboard")
        .expect("the dashboard grant")
}

/// Tell the browser script where to look and wait until it is done.
fn hold(link: &str, ready: &Value) {
    std::fs::write(link, ready.to_string()).unwrap();
    let stop = format!("{link}.stop");
    // A busy computer can need 20 minutes for the first mined block.
    for _ in 0..5_000 {
        if std::fs::exists(&stop).unwrap() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Hold a shipping `mining run` open for `tools/dashboard/mining.mjs`. The
/// miner serves the dashboard itself.
#[test]
#[ignore = "waits for a browser script"]
fn hold_a_miner_for_a_browser() {
    let link = std::env::var("NACRE_DASHBOARD_LINK").expect("link file");
    let host = Shipping::new();
    let genesis = write_node_definition(&host.data);
    copy_node_catalog(&host.data);
    copy_tokenizer(&host.data);
    let mut grant = manual_grant();
    grant["network"] = genesis.network.id().into();
    private_file(
        &host.config.join("grants.json"),
        &json!({"version":1,"grants":[grant]}),
    );
    host.configure(super::keyless::PAYOUT, None);
    let (miner, _) = host.start();
    let ticket = host.cli(&["dashboard"]);
    let ready = json!({"url":ticket["data"]["url"],"config":host.config.join("mining.json")});
    hold(&link, &ready);
    drop(miner);
}

/// Absolute paths in quotes: module imports, links and font addresses.
fn quoted(text: &str) -> Vec<String> {
    text.split(['"', '\'', '(', ')'])
        .filter(|part| {
            part.starts_with('/')
                && part.len() > 1
                && [".js", ".css", ".svg", ".woff2", ".json"]
                    .iter()
                    .any(|end| part.ends_with(end))
        })
        .map(str::to_owned)
        .collect()
}

/// Read every file below `root`. None may hold a ticket, cookie or CSRF value.
fn scan(root: &std::path::Path, secrets: &[&str]) -> usize {
    let mut files = 0;
    for entry in std::fs::read_dir(root).unwrap().flatten() {
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files += scan(&entry.path(), secrets);
        } else if kind.is_file()
            && let Ok(bytes) = std::fs::read(entry.path())
        {
            files += 1;
            for secret in secrets {
                assert!(
                    !bytes
                        .windows(secret.len())
                        .any(|part| part == secret.as_bytes()),
                    "{} holds a browser secret",
                    entry.path().display()
                );
            }
        }
    }
    files
}
