//! Discovery, benchmark jobs and keyed budget observations through
//! both daemon listeners, the JSON CLI and the stdio MCP adapter.

use std::path::Path;

use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::{Endpoints, Transport},
    daemon_process::{ChildMode, DaemonProcess},
    error,
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, write_node_definition},
};

const DISCOVERY: &str = "compute/scorer-backends";
const BENCHMARK: &str = "compute/benchmark";
const BUDGET: &str = "compute/budget";
const SCOPE: &[&str] = &[
    BENCHMARK,
    BUDGET,
    DISCOVERY,
    "jobs/page",
    "jobs/status",
    "node/stop",
];

fn metric<'a>(rows: &'a [Value], name: &str) -> &'a Value {
    rows.iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("missing metric {name}"))
}

fn budget(clients: &mut Clients<'_, '_>) -> Vec<Value> {
    let rows = |get: &mut dyn FnMut(&Value, &[&str]) -> Value| {
        let mut rows = Vec::new();
        let mut cursor = Value::Null;
        for _ in 0..10 {
            let mut input = json!({"source":{"head":true},"limit":100});
            let mut args = vec!["--source", "head", "--limit", "100"];
            if let Some(cursor) = cursor.as_str() {
                input["cursor"] = json!(cursor);
                args.extend(["--cursor", cursor]);
            }
            let reply = get(&input, &args);
            assert_eq!(reply["ok"], true, "{reply}");
            rows.extend(reply["data"]["items"].as_array().unwrap().iter().cloned());
            cursor = reply["data"]["next_cursor"].clone();
            if cursor.is_null() {
                return rows;
            }
        }
        panic!("fixture budget exceeded ten pages");
    };
    let http = rows(&mut |input, _| clients.http(BUDGET, input, 200));
    assert_eq!(rows(&mut |_, args| clients.cli(BUDGET, args, 0)), http);
    assert_eq!(rows(&mut |input, _| clients.tool(BUDGET, input)), http);
    http
}

fn job_id(reply: &Value) -> &str {
    assert_eq!(reply["ok"], true, "{reply}");
    let id = reply["data"]["job_id"].as_str().unwrap();
    assert_eq!(id.len(), 64);
    id
}

fn benchmark(clients: &mut Clients<'_, '_>, backend: &str) -> Vec<Value> {
    let input = json!({"source":{"head":true},"backend":backend});
    let http = clients.http_jobs(BENCHMARK, &input);
    let cli = clients.cli(BENCHMARK, &["--source", "head", "--backend", backend], 0);
    let mcp = clients.tool(BENCHMARK, &input);
    let cli = job_id(&cli);
    let mcp = job_id(&mcp);
    let ids = [http[0].as_str(), http[1].as_str(), cli, mcp];
    for (index, id) in ids.iter().enumerate() {
        assert!(!ids[..index].contains(id));
    }
    for status in [
        clients.http_status(ids[0]),
        clients.http_status(ids[1]),
        clients.cli_status(cli),
        clients.mcp_status(mcp),
    ] {
        assert_eq!(status["data"]["state"], "complete", "{status}");
    }

    let page = |reply: Value| {
        assert_eq!(reply["ok"], true, "{reply}");
        assert!(reply["data"]["next_cursor"].is_null());
        reply["data"]["items"].as_array().unwrap().clone()
    };
    let comparable = |mut rows: Vec<Value>| {
        if let Some(elapsed) = rows
            .iter()
            .position(|row| row["name"] == format!("{backend}.elapsed"))
        {
            let ns: u128 = rows[elapsed]["value"].as_str().unwrap().parse().unwrap();
            assert_eq!(rows[elapsed]["unit"], "ns");
            let parity = &metric(&rows, &format!("{backend}.cpu-parity"))["value"];
            if let Some(rate) = 1_000_000_000u128.checked_div(ns).filter(|_| parity == "1") {
                let throughput = rows
                    .iter_mut()
                    .find(|row| row["name"] == format!("{backend}.throughput"))
                    .unwrap();
                assert_eq!(throughput["unit"], "scored-tokens-per-second");
                assert_eq!(throughput["value"], rate.to_string());
                throughput["value"] = Value::Null;
            } else {
                assert_eq!(
                    metric(&rows, &format!("{backend}.throughput.unmeasured"))["value"],
                    "1"
                );
            }
            rows[elapsed]["value"] = Value::Null;
        }
        rows
    };
    let http = http.map(|id| page(clients.http("jobs/page", &json!({"job_id":id}), 200)));
    let expected = comparable(http[0].clone());
    for rows in [
        http[1].clone(),
        page(clients.cli("jobs/page", &["--job-id", cli], 0)),
        page(clients.tool("jobs/page", &json!({"job_id":mcp}))),
    ] {
        assert_eq!(comparable(rows), expected, "{backend} benchmark metrics");
    }
    http[0].clone()
}

#[test]
fn measured_backend() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    let grant = [&["chain/head"][..], SCOPE].concat();
    fixture.grants(&grant, &grant);
    let daemon = fixture.test_command();
    let mut child = DaemonProcess::launch(
        Path::new(daemon.get_program()),
        fixture.root(),
        ChildMode::MeasuredBackend,
    );
    let endpoints = Endpoints {
        tcp: child.event().parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);

    let listed = clients.same(DISCOVERY, &[], json!({}));
    let listed = listed["data"]["items"].as_array().unwrap();
    assert!(listed.contains(&json!("cpu")));
    let initial = budget(&mut clients);
    assert_eq!(
        metric(&initial, "scorer.cpu.throughput.unmeasured")["value"],
        "1"
    );
    assert_eq!(
        metric(&initial, "audit.proof-failures.unmeasured")["value"],
        "1"
    );
    let cpu = benchmark(&mut clients, "cpu");
    assert_eq!(metric(&cpu, "cpu.cpu-parity")["value"], "1");
    assert_eq!(
        metric(&cpu, "cpu.throughput")["unit"],
        "scored-tokens-per-second"
    );
    let missing = if cfg!(target_os = "macos") {
        "cuda"
    } else {
        "metal"
    };
    assert!(!listed.contains(&json!(missing)));
    let absent = benchmark(&mut clients, missing);
    assert_eq!(metric(&absent, &format!("{missing}.missing"))["value"], "1");
    assert_eq!(
        metric(&absent, &format!("{missing}.throughput.unmeasured"))["value"],
        "1"
    );
    println!("CPU parity and missing {missing} agree across the clients");
    for device in ["metal", "cuda"]
        .into_iter()
        .filter(|device| listed.contains(&json!(device)))
    {
        let rows = benchmark(&mut clients, device);
        assert_eq!(metric(&rows, &format!("{device}.cpu-parity"))["value"], "1");
        println!("{device} matched the CPU loss and saturation counts across the clients");
    }

    assert_eq!(child.control("slow-sample"), "slow-sample");
    let old = budget(&mut clients);
    assert_eq!(metric(&old, "randomx.next-key-height")["value"], "0");
    assert_eq!(metric(&old, "scorer.cpu.throughput")["value"], "0");
    assert_eq!(metric(&old, "audit.proofs-checked")["value"], "1");
    assert_eq!(metric(&old, "audit.proof-failures")["value"], "1");
    println!("The first key reports a measured zero rate and one failed proof");

    assert_eq!(child.control("rotate"), "rotate");
    let rotated = budget(&mut clients);
    assert_eq!(metric(&rotated, "randomx.next-key-height")["value"], "1");
    assert_eq!(
        metric(&rotated, "scorer.cpu.throughput.unmeasured")["value"],
        "1"
    );
    assert_eq!(
        metric(&rotated, "scorer.hardware-throughput.unmeasured")["value"],
        "1"
    );
    assert_eq!(
        metric(&rotated, "audit.proof-failures.unmeasured")["value"],
        "1"
    );
    assert_eq!(child.control("check-proof"), "check-proof");
    let cpu = benchmark(&mut clients, "cpu");
    assert_eq!(metric(&cpu, "cpu.cpu-parity")["at"]["height"], "1");
    let refreshed = budget(&mut clients);
    assert_eq!(metric(&refreshed, "audit.proofs-checked")["value"], "1");
    assert_eq!(metric(&refreshed, "audit.proof-failures")["value"], "0");
    assert_eq!(
        metric(&refreshed, "scorer.cpu.throughput")["unit"],
        "scored-tokens-per-second"
    );
    println!("The new key starts unmeasured and reports its own benchmark and proof check");

    let at = fixture.head();
    let denied_grants =
        [("cli", "denied-operator"), ("mcp", "denied-assistant")].map(|(client, principal)| {
            json!({"client":client,"principal":principal,"network":at.network,"fork":at.fork,
                "operations":["chain/head"]})
        });
    atomic_write(
        &fixture.config().join("grants.json"),
        json!({"version":1,"grants":denied_grants})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let attach = json!({"principal":"denied-operator","client":"cli","network":at.network,
        "fork":at.fork,"operations":["chain/head"],"seconds":60});
    let refused = clients.endpoints.post(
        Transport::Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &attach.to_string(),
        200,
    );
    let handle = refused["data"]["handle"]
        .as_str()
        .expect("attach denied principal");
    for (operation, args, input) in [
        (DISCOVERY, &[][..], json!({})),
        (
            BENCHMARK,
            &["--source", "head", "--backend", "cpu"],
            json!({"source":{"head":true},"backend":"cpu"}),
        ),
        (
            BUDGET,
            &["--source", "head"],
            json!({"source":{"head":true}}),
        ),
    ] {
        let denied = error("permission-denied");
        for transport in [Transport::Unix, Transport::Tcp] {
            assert_eq!(
                clients.endpoints.post(
                    transport,
                    &format!("/v1/{operation}"),
                    handle,
                    &input.to_string(),
                    403,
                ),
                denied
            );
        }
        assert_eq!(clients.cli(operation, args, 3), denied);
        let tool = format!("nacre_{}", operation.replace(['/', '-'], "_"));
        let reply = clients.mcp.call(&tool, &input.to_string());
        assert_eq!(reply["isError"], true);
        assert_eq!(reply["structuredContent"], denied);
    }
    println!("All three compute operations refuse the denied principals");
    fixture.grants(&grant, &grant);
    assert_eq!(clients.cli("node/stop", &[], 0)["ok"], true);
    drop(clients);
    child.stop();
}
