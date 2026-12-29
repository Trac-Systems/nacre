use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::Endpoints,
    daemon_process::{ChildMode, DaemonProcess},
    error,
    fixture::{copy_node_catalog, copy_tokenizer, write_node_definition},
};

const PLAN: &str = "exam/plan";
const ROSTER: &str = "exam/plan-view";
const COSTS: &str = "compute/budget";
const SCOPE: &[&str] = &["chain/head", "chain/trials", COSTS, PLAN, ROSTER];

fn roster(clients: &mut Clients<'_, '_>, at: &Value) -> Vec<Value> {
    let at_arg = at.to_string();
    let mut cursors = [Value::Null, Value::Null, Value::Null];
    let mut rows = Vec::new();
    for _ in 0..4 {
        let query = |index: usize| {
            let mut input = json!({"source":{"at":at},"start":"2","limit":100});
            if !cursors[index].is_null() {
                input["cursor"] = cursors[index].clone();
            }
            input
        };
        let mut args = vec!["--at", &at_arg, "--start", "2", "--limit", "100"];
        let cursor_arg;
        if let Some(cursor) = cursors[1].as_str() {
            cursor_arg = format!("--cursor={cursor}");
            args.push(&cursor_arg);
        }
        let [mut http, mut cli, mut mcp] = [
            clients.http(ROSTER, &query(0), 200),
            clients.cli(ROSTER, &args, 0),
            clients.tool(ROSTER, &query(2)),
        ];
        // The continuations are scoped to their principals, so each client
        // uses its own token. The remainder of each envelope must match.
        for (envelope, cursor) in [&mut http, &mut cli, &mut mcp]
            .into_iter()
            .zip(&mut cursors)
        {
            *cursor = envelope["data"]["next_cursor"].take();
        }
        assert_eq!(cli, http);
        assert_eq!(mcp, http);
        rows.extend(http["data"]["items"].as_array().unwrap().iter().cloned());
        assert!(
            cursors
                .iter()
                .all(|cursor| cursor.is_null() == cursors[0].is_null())
        );
        if cursors[0].is_null() {
            return rows;
        }
    }
    panic!("expected the complete frozen roster in four pages");
}

fn expected_roster(at: &Value) -> Vec<Value> {
    let row = |name: &str, value: u64, unit: &str| json!({"at":at,"name":name,"value":value.to_string(),"unit":unit});
    let mut rows = [
        ("plan/anchor", 1, "height"),
        ("plan/start", 2, "height"),
        ("plan/scale", 0, "scale"),
        ("plan/rows", 1544, "rows"),
        ("plan/families", 32, "families"),
        ("plan/enabled", 31, "families"),
        ("plan/next_update", 168, "height"),
    ]
    .map(|(name, value, unit)| row(name, value, unit))
    .to_vec();
    for id in 0..32 {
        let enabled = id != 7;
        let retrieval = id == 3;
        let (level, factor) = match id {
            3 => (2, 4),
            7 => (5, 32),
            _ => (0, 1),
        };
        for (name, value, unit) in [
            ("enabled", u64::from(enabled), "flag"),
            ("generator", 1, "version"),
            ("class", u64::from(retrieval), "class"),
            ("weight_numerator", u64::from(enabled), "weight"),
            (
                "weight_denominator",
                if enabled { 496 } else { 1 },
                "weight",
            ),
            ("level", level, "level"),
            ("factor", factor, "factor"),
            ("rows", 0, "rows"),
            ("quota", 0, "jobs"),
            (
                "input_ids",
                if retrieval { 8192 } else { 512 } * factor,
                "ids",
            ),
            ("generation_ids", 128 * factor, "ids"),
        ] {
            rows.push(row(&format!("family/{id}/{name}"), value, unit));
        }
    }
    rows
}

#[test]
fn prepared_plan() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    fixture.grants(SCOPE, SCOPE);
    let daemon = fixture.test_command();
    let child = DaemonProcess::launch(
        Path::new(daemon.get_program()),
        fixture.root(),
        ChildMode::PreparedPlan,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let mut plan_wire = vec![2, 0, 0, 0, 0, 0, 32];
    plan_wire.resize(39, 0);
    plan_wire[7 + 3] = 2;
    plan_wire[7 + 7] = 5;
    let encoded = URL_SAFE_NO_PAD.encode(plan_wire);
    let mut registration = Value::Null;
    for (phase, height) in [("anchor", "1"), ("opening", "8")] {
        let at = &ready[phase];
        assert_eq!(at["height"], height);
        let args = ["--at", &at.to_string(), "--start", "2"];
        let input = json!({"source":{"at":at},"start":"2"});
        let mut plan = clients.same(PLAN, &args, input.clone())["data"].clone();
        assert_eq!(plan["at"].take(), *at);
        assert_eq!(plan["enabled"], true);
        assert_eq!(plan["plan"], encoded);
        assert_eq!(plan["rows"], "1544");
        assert_eq!(plan["deadline"]["anchor"], ready["anchor"]["block_id"]);
        assert_eq!(plan["deadline"]["first"], "9");
        assert!(plan["draw"].is_null());
        assert_ne!(plan["pool"], super::fixture::hash_text(genesis.pool));
        if phase == "anchor" {
            registration = plan;
        } else {
            assert_eq!(plan, registration);
        }
        assert_eq!(roster(&mut clients, at), expected_roster(at));

        let metric = |name: &str, value: &str, unit: &str| json!({"at":at,"name":name,"value":value,"unit":unit});
        let mut costs = vec![metric("workload.parent-height", height, "work-height")];
        for class in ["short", "retrieval"] {
            for (name, unit) in [
                ("construction", "raw-work"),
                ("production", "raw-work"),
                ("checker", "check-work"),
                ("sampled-causal", "check-work"),
            ] {
                costs.push(metric(&format!("workload.class.{class}.{name}"), "0", unit));
            }
        }
        assert_eq!(
            clients.same(COSTS, &args, input)["data"],
            json!({"items":costs,"next_cursor":null})
        );

        let output = fixture
            .cli_command()
            .args(["exam", "plan", "--data"])
            .arg(&data)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let display = String::from_utf8(output.stdout).unwrap();
        let status = if phase == "anchor" {
            "Trial: registration upcoming"
        } else {
            "Trial: awaiting draw release"
        };
        for text in [
            status,
            "Generated answer credit: off",
            "scale 0, rows 1544, families 32 (31 enabled), next update 168",
            "Family 3: enabled, generator 1, class retrieval, weight 1/496, level 2, factor 4, rows 0, quota 0 jobs, input IDs 32768, generation IDs 512",
            "Family 7: disabled, generator 1, class short, weight 0/1, level 5, factor 32, rows 0, quota 0 jobs, input IDs 16384, generation IDs 4096",
            "short: construction 0, production 0, checker 0, sampled causal 0",
            "retrieval: construction 0, production 0, checker 0, sampled causal 0",
        ] {
            assert!(display.contains(text), "missing {text:?}\n{display}");
        }
    }

    fixture.grants(&["chain/head"], &["chain/head"]);
    for at in [&ready["anchor"], &ready["opening"]] {
        let args = ["--at", &at.to_string(), "--start", "2"];
        let input = json!({"source":{"at":at},"start":"2"});
        for operation in [PLAN, ROSTER, COSTS] {
            let denied = error("permission-denied");
            assert_eq!(clients.cli(operation, &args, 3), denied);
            assert_eq!(clients.tool(operation, &input), denied);
        }
    }
    clients.mcp.close();
    child.stop();
}
