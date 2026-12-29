use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{Case, Key};
use super::{
    Outcome,
    c30::Call,
    clients::{
        Fixture, Identity,
        Transport::{Tcp, Unix},
    },
    error,
    fixture::{copy_tokenizer, write_node_definition},
};

use super::checked_archive as archive;
use super::foreground;

const BUDGET: &str = "compute/budget";
const PATH: &str = "/v1/compute/budget";

pub(super) const CASES: &[Case] = &[Case {
    name: "checked_budget",
    covers: &[Key::Operation(BUDGET)],
    run: checked_budget,
}];

fn checked_budget(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let path = fixture.data();
    let genesis = write_node_definition(&path);
    copy_tokenizer(&path);
    let at = archive::publish(&path, &archive::bundle(&genesis), Stage::MainOne, 1..=18);
    let (_, commit) = archive::first_trial_commitments();
    // The full approved archive exists even though there is no daemon.
    for command in [
        &["compute", "budget", "--source", "head"][..],
        &["work", "parent-status", commit, "--source", "head"],
        &["work", "mining-status", commit],
        &["work", "mining-exposure", commit, "--source", "head"],
    ] {
        assert_eq!(
            fixture.cli_json(command, 2),
            error("unavailable"),
            "{command:?}"
        );
    }

    fixture.grants(&["chain/head", BUDGET], &[BUDGET]);
    let Some((_daemon, endpoints)) = foreground::start(fixture, at) else {
        return Outcome::BindSkipped;
    };
    let attach = |operations: &[&str]| {
        let mut input = fixture.attach_body(Identity::Cli, operations);
        input["seconds"] = json!(60);
        endpoints.post(
            Unix,
            "/v1/auth/attach",
            &fixture.bootstrap(),
            &input.to_string(),
            200,
        )["data"]["handle"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let allowed = attach(&[BUDGET]);
    let denied = attach(&["chain/head"]);

    let point = foreground::point(at.network, at.height, at.block_id);
    let source = json!({"at": point});
    let source_cli = point.to_string();
    let input = |limit| json!({"source": source, "limit": limit});
    let mut mcp = fixture.mcp();
    let first = fixture.cli_json(
        &["compute", "budget", "--source", &source_cli, "--limit", "1"],
        0,
    );
    for transport in [Unix, Tcp] {
        assert_eq!(
            endpoints.post(transport, PATH, &allowed, &input(1).to_string(), 200),
            first
        );
        assert_eq!(
            endpoints.post(transport, PATH, &denied, &input(1).to_string(), 403),
            error("permission-denied")
        );
        assert_eq!(
            endpoints.post(transport, PATH, &allowed, &input(0).to_string(), 400),
            error("invalid-argument")
        );
    }
    let first_mcp = Call::new(BUDGET, input(1)).approved_mcp(fixture, &mut mcp);
    assert_eq!(first_mcp["ok"], true, "{first_mcp}");
    assert_eq!(first_mcp["data"]["items"], first["data"]["items"]);
    assert!(first_mcp["data"]["next_cursor"].is_string());

    let request = |limit, cursor: Option<&str>| {
        let mut request = input(limit);
        if let Some(cursor) = cursor {
            request["cursor"] = json!(cursor);
        }
        request
    };
    let all = collect(100, |cursor| {
        endpoints.post(Unix, PATH, &allowed, &request(100, cursor).to_string(), 200)
    });
    assert_eq!(
        collect(1, |cursor| endpoints.post(
            Unix,
            PATH,
            &allowed,
            &request(1, cursor).to_string(),
            200
        )),
        all
    );
    assert_eq!(
        collect(100, |cursor| endpoints.post(
            Tcp,
            PATH,
            &allowed,
            &request(100, cursor).to_string(),
            200
        )),
        all
    );
    assert_eq!(
        collect(100, |cursor| {
            let mut args = vec![
                "compute",
                "budget",
                "--source",
                &source_cli,
                "--limit",
                "100",
            ];
            let attached;
            if let Some(cursor) = cursor {
                attached = format!("--cursor={cursor}");
                args.push(&attached);
            }
            fixture.cli_json(&args, 0)
        }),
        all
    );
    assert_eq!(
        collect(100, |cursor| {
            Call::new(BUDGET, request(100, cursor)).approved_mcp(fixture, &mut mcp)
        }),
        all
    );
    assert!(all.iter().all(|metric| metric["at"] == point));
    assert_eq!(all[0]["name"], "work.production.actual");
    let metric = |name| all.iter().find(|row| row["name"] == name).unwrap();
    let value = |name| {
        metric(name)["value"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap()
    };
    assert_eq!(
        value("work.production.actual") + value("work.headroom"),
        value("work.live-budget")
    );
    assert_eq!(
        value("work.endpoint.0.actual") + value("work.endpoint.1.actual"),
        value("work.regular")
    );
    assert!(value("work.endpoint.0.reserved") >= value("work.endpoint.0.actual"));
    assert!(value("checks.reserved") >= value("checks.actual"));
    assert_eq!(metric("block.raw-bytes")["unit"], "bytes");
    assert_eq!(value("block.positions"), 3);
    assert_eq!(value("delivery.positions"), 3);
    assert_eq!(value("delivery.productive-destination-addresses"), 3);
    assert_eq!(value("delivery.mode.full"), 1);
    assert_eq!(value("scorer.hardware-throughput.unmeasured"), 1);

    let cursor = &first["data"]["next_cursor"];
    let stale = json!({"ok":false,"error":{"code":"stale-cursor","message":"The cursor has expired or changed.","hint":"","deadline":null}});
    let mismatched = json!({"source":{"height":"17"}, "cursor": cursor});
    assert_eq!(
        endpoints.post(Unix, PATH, &allowed, &mismatched.to_string(), 409),
        stale
    );
    let continuation = json!({"source": source, "limit":1, "cursor": cursor});
    assert_eq!(
        Call::new(BUDGET, continuation.clone()).approved_mcp(fixture, &mut mcp),
        stale
    );
    assert_eq!(
        endpoints.post(Tcp, PATH, &allowed, &continuation.to_string(), 200)["data"]["items"],
        json!(all[1..2])
    );

    fixture.grants(&["chain/head"], &["chain/head"]);
    assert_eq!(
        fixture.cli_json(&["compute", "budget", "--source", "head"], 3),
        error("permission-denied")
    );
    assert_eq!(
        mcp.call("nacre_compute_budget", &input(1).to_string())["structuredContent"],
        error("permission-denied")
    );
    mcp.close();
    Outcome::Passed
}

fn collect(limit: usize, mut page: impl FnMut(Option<&str>) -> Value) -> Vec<Value> {
    let mut items = Vec::new();
    let mut cursor = None::<String>;
    loop {
        let reply = page(cursor.as_deref());
        assert_eq!(reply["ok"], true, "{reply}");
        let records = reply["data"]["items"].as_array().unwrap();
        assert!(!records.is_empty() && records.len() <= limit);
        items.extend_from_slice(records);
        let next = &reply["data"]["next_cursor"];
        if next.is_null() {
            return items;
        }
        let next = next.as_str().unwrap();
        assert_ne!(cursor.as_deref(), Some(next));
        cursor = Some(next.to_owned());
    }
}
