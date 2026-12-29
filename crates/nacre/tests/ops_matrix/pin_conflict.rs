//! The order layer's queue test exercises timely and late proofs.
//! This case drives the later contradiction through the live follower and
//! reads its durable results on every binding. The operator then chooses the
//! alternative on the stopped node's terminal.

use std::{fs, io::Write, net::SocketAddrV4, os::unix::fs::OpenOptionsExt};

use nacre_codec::Encode;
use nacre_order::node::{Failure, Select};
use nacre_rules::ParameterTable;
use serde_json::{Value, json};

use super::{
    checked_archive::{bundle, open},
    clients::{Endpoints, Transport},
    error,
    fixture::{TempTree, hash_text},
    foreground::point,
    matrix::stable,
    op33::Terminal,
    support::{
        CLI, Chain, Home, Install, Producer, Publisher, Seed, directory, eventually, mined,
        preflight, tool,
    },
};

const READS: &[&str] = &["node/start-info", "node/status"];
const OPERATOR: &[&str] = &["node/start-info", "node/status", "node/stop", "node/sync"];

/// A status reply without its live resource sample. Memory and volume use
/// move between two reads on a shared host, so bindings compare the rest.
fn steady(mut reply: Value) -> Value {
    let resources = reply["data"]
        .as_object_mut()
        .and_then(|data| data.remove("resources"));
    assert!(
        resources.is_some_and(|sample| sample.is_object()),
        "{reply}"
    );
    reply
}

fn check_clients(home: &Home, install: &Install, conflict: &Value) {
    let endpoints = Endpoints {
        tcp: SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            fs::read_to_string(home.data.join("api.port"))
                .unwrap()
                .parse()
                .unwrap(),
        ),
        unix: Endpoints::private_endpoint(&home.data),
    };
    let token = fs::read_to_string(home.data.join("api.token")).unwrap();
    let (network, fork) = home.net();
    let attach = |operations: &[&str]| {
        let attached = endpoints.post(
            Transport::Unix,
            "/v1/auth/attach",
            &token,
            &json!({"principal":CLI,"client":"cli","network":network,"fork":fork,
                "operations":operations,"seconds":60})
            .to_string(),
            200,
        );
        attached["data"]["handle"]
            .as_str()
            .expect("attached handle")
            .to_owned()
    };
    let allowed = attach(READS);
    let denied = attach(&["node/stop"]);
    let mut mcp = home.mcp(install);
    for method in ["status", "start-info"] {
        let path = format!("/v1/node/{method}");
        let expected = steady(endpoints.post(Transport::Unix, &path, &allowed, "{}", 200));
        assert_eq!(expected["data"]["finality_conflict"], *conflict);
        let expected = stable(&expected);
        assert_eq!(
            stable(&endpoints.post(Transport::Tcp, &path, &allowed, "{}", 200)),
            expected
        );
        assert_eq!(stable(&home.cli(install, &["node", method], 0)), expected);
        // Without a decision the stdio call is refused.
        let name = format!("nacre_node_{}", method.replace('-', "_"));
        let refused = mcp.call(&name, "{}");
        assert_eq!(
            tool(&refused)["error"]["code"],
            "human-action-required",
            "{refused}"
        );
        let operation = format!("node/{method}");
        if conflict.is_null() {
            // After the recovery the checked head exists again, and the
            // approved stdio read matches both listeners and the CLI.
            let reply = home
                .approved_tool(install, &mut mcp, &operation, "{}")
                .unwrap();
            assert_eq!(stable(tool(&reply)), expected);
        } else {
            // The finality stop leaves no checked point to bind a review
            // to, so the person's review of the stdio read declines with
            // unverified (spec 16, Admission and launch: decline when inputs
            // are unavailable).
            let review = home.review(install, &operation, "{}").unwrap_err();
            assert_eq!(review["error"]["code"], "unverified", "{review}");
        }
        for transport in [Transport::Unix, Transport::Tcp] {
            assert_eq!(
                endpoints.post(transport, &path, &denied, "{}", 403),
                error("permission-denied")
            );
        }
    }
    home.grants(&["node/stop"], &["chain/head"]);
    for (method, name) in [
        ("status", "nacre_node_status"),
        ("start-info", "nacre_node_start_info"),
    ] {
        assert_eq!(
            home.cli(install, &["node", method], 3),
            error("permission-denied")
        );
        let reply = mcp.call(name, "{}");
        assert_eq!(reply["isError"], true);
        assert_eq!(tool(&reply), &error("permission-denied"));
    }
    mcp.close();
    home.grants(OPERATOR, READS);
}

#[test]
fn pin_conflict() {
    let tree = TempTree::new();
    preflight(&tree.0);
    let install = Install::new(&tree.0);
    let home = Home::new(&tree.0, "home");
    home.grants(OPERATOR, READS);
    let genesis = home.genesis.hash();
    let (network, _) = home.net();
    let lists = mined("pin-conflict-v1", &home, || {
        let mut selected = Producer::open(&home, &directory(&tree.0, "selected"));
        let mut alternative = Producer::open(&home, &directory(&tree.0, "alternative"));
        for height in 1..=26 {
            let time = home.genesis.time_ms + height * 600_000;
            if height <= 25 {
                selected.extend([0x61; 32], time);
            }
            alternative.extend([0x62; 32], time);
        }
        vec![selected.blocks, alternative.blocks]
    });
    let [selected_blocks, alternative_blocks] = lists.as_slice() else {
        panic!("expected two fixture histories");
    };
    let selected = Chain::from_inputs(genesis, selected_blocks);
    let alternative = Chain::from_inputs(genesis, alternative_blocks);
    let bundle = bundle(&home.genesis);
    let table = ParameterTable::private_tiny();
    let mut archive = open(&home.data, &bundle, &table);
    // The follower can assemble a child of a checked staging leaf. Retain
    // one before pinning so the simulated peer can deliver its continuation.
    archive.stage(alternative_blocks[0].clone()).unwrap();
    for block in selected_blocks {
        archive.stage(block.clone()).unwrap();
    }
    archive.follow([]).unwrap();
    archive.flush().unwrap();
    drop(archive);

    let peer = directory(&tree.0, "peer");
    let seed = Seed::start(&install, &[&home.sidecar(), &peer]);
    let daemon = home.start(&install);
    let initial = home.read(&install, &["node", "status"]);
    let pin = point(network, 1, selected.ids[1]);
    assert_eq!(initial["data"]["finalized"], pin);
    assert_eq!(initial["data"].get("finality_conflict"), Some(&Value::Null));

    let _publisher = Publisher::start(
        &install,
        &peer,
        &seed,
        home.hello(vec![5, 6]),
        alternative.clone(),
    );
    home.cli(&install, &["node", "sync"], 0);
    let conflict = json!({
        "kind":"superior-history",
        "selected":point(network, 25, selected.tip()),
        "alternative":point(network, 26, alternative.tip()),
        "common_ancestor":point(network, 0, genesis),
        "fault":null,
    });
    let stopped = eventually("finality stop", || {
        let status = home.read(&install, &["node", "status"]);
        (!status["data"]["finality_conflict"].is_null()).then_some(status)
    });
    assert_eq!(stopped["data"]["finality_conflict"], conflict);
    assert_eq!(stopped["data"]["head"], conflict["selected"]);
    assert_eq!(stopped["data"]["verified"], conflict["selected"]);
    assert_eq!(stopped["data"]["finalized"], pin);
    assert!(
        stopped["data"]["warning"]
            .as_str()
            .unwrap()
            .contains("pending explicit recovery")
    );
    check_clients(&home, &install, &conflict);

    daemon.kill();
    let staging = directory(&directory(&home.data, "governance"), "stage");
    let rules_id = blake3::Hash::from_bytes(bundle.rules.hash());
    let pending = staging.join(format!("41-{rules_id}.nbe"));
    let rules = bundle.rules.encode_to_vec();
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&pending)
        .unwrap()
        .write_all(&rules)
        .unwrap();
    let restarted = home.start_with(&install, &["--kind", "archive"]);
    let status = home.read(&install, &["node", "status"]);
    assert_eq!(status["data"]["kind"], "archive");
    assert_eq!(status["data"]["head"], conflict["selected"]);
    assert_eq!(status["data"]["finalized"], pin);
    check_clients(&home, &install, &conflict);
    assert_eq!(fs::read(&pending).unwrap(), rules);
    restarted.stop(&home, &install);

    let mut archive = open(&home.data, &bundle, &table);
    for id in selected.ids.iter().chain(&alternative.ids) {
        assert!(
            archive.staged(*id),
            "both checked histories survived restart"
        );
    }
    assert!(matches!(archive.follow([]), Err(Failure::Conflict(_))));
    assert!(matches!(
        archive.read(Select::Head),
        Err(Failure::Conflict(_))
    ));
    drop(archive);

    recover(&home, &install, &conflict, &selected, &alternative);
    let mut archive = open(&home.data, &bundle, &table);
    assert_eq!(archive.conflict(), None);
    assert_eq!(
        archive.read(Select::Head).unwrap().at().block_id,
        alternative.tip()
    );
    for id in &selected.ids[1..] {
        assert!(archive.excluded(*id) && archive.staged(*id));
    }
    archive.follow([]).unwrap();
}

/// The stopped node's terminal shows both histories, refuses a tip of
/// neither and a wrong confirmation, and records the confirmed choice. The
/// next start follows only that history on every binding.
fn recover(
    home: &Home,
    install: &Install,
    conflict: &Value,
    selected: &Chain,
    alternative: &Chain,
) {
    const CONFIRM: &str = "Type the full value to confirm. ";
    let (network, _) = home.net();
    let terminal = |args: &[&str]| {
        let mut command = home.command(install);
        command
            .args(["--json", "--data"])
            .arg(&home.data)
            .args(args);
        Terminal::spawn(command)
    };
    let tip = conflict["alternative"].to_string();
    let args = ["node", "finality-recover", "--history", tip.as_str()];
    let decision = home.data.join("governance").join("finality.json");
    let code = |reply: &Value| reply["error"]["code"].as_str().unwrap().to_owned();
    assert_eq!(code(&home.cli(install, &args, 3)), "human-action-required");
    let other = point(network, 26, [0x77; 32]).to_string();
    let stale = terminal(&["node", "finality-recover", "--history", &other])
        .finish()
        .envelope(3, &[]);
    assert_eq!(code(&stale), "stale-reference");

    let mut wrong = terminal(&args);
    wrong.expect("reverses 25 block(s) of the selected history, 1 of them pinned");
    wrong.answer(CONFIRM, &hash_text(selected.tip()));
    assert_eq!(code(&wrong.finish().envelope(3, &[])), "cancelled");
    assert!(!decision.exists());

    let mut confirm = terminal(&args);
    confirm.expect(&format!(
        "Selected history: tip height 25, block {}",
        hash_text(selected.tip())
    ));
    confirm.expect(&format!(
        "Alternative history: tip height 26, block {}",
        hash_text(alternative.tip())
    ));
    confirm.answer(CONFIRM, &hash_text(alternative.tip()));
    assert_eq!(
        confirm.finish().envelope(0, &[]),
        json!({"ok":true,"data":{"accepted":true}})
    );
    assert!(decision.exists());

    for _ in 0..2 {
        let daemon = home.start_with(install, &["--kind", "archive"]);
        assert!(!decision.exists());
        let status = home.read(install, &["node", "status"]);
        assert_eq!(status["data"]["head"], conflict["alternative"]);
        assert_eq!(status["data"]["verified"], conflict["alternative"]);
        assert_eq!(
            status["data"]["finalized"],
            point(network, 2, alternative.ids[2])
        );
        assert!(
            !status["data"]["warning"]
                .as_str()
                .unwrap()
                .contains("pending explicit recovery")
        );
        check_clients(home, install, &Value::Null);
        daemon.stop(home, install);
    }
    // The stop is resolved, so there is nothing left to choose.
    assert_eq!(
        terminal(&args).finish().envelope(3, &[]),
        error("not-found")
    );
}
