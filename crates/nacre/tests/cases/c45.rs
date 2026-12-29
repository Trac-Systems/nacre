use std::{fs, path::Path};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedBytes, Decode, Encode, Hash, HashContext, ListProof, Reader, h};
use nacre_crypto::HybridSecretKey;
use nacre_ledger::AuthRule;
use nacre_order::{
    BlockHeader,
    node::{BlockInput, Check, Select},
};
use nacre_replay::{Stage, parse_hash};
use nacre_rules::ParameterTable;
use nacre_store::{Patch, Release};
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{provision, publish_first},
    c30::check_owners,
    checked_archive::{bundle, open, publish, traces},
    clients::{Binaries, Fixture, Identity},
    fixture::{atomic_write, copy_node_catalog, hash_text},
    foreground::{point, start},
    matrix::Clients,
    text,
};

#[path = "../support/c24.rs"]
#[allow(
    dead_code,
    clippy::duplicate_mod,
    reason = "The proof-path fixture uses the short definition without the mining grants."
)]
mod payments;

#[cfg(unix)]
use super::{fixture, mcp};
#[cfg(unix)]
#[path = "../ops_matrix/support.rs"]
#[allow(
    dead_code,
    reason = "The dispute case uses the loopback transport from the matrix."
)]
mod loopback;

const RELEASE: &str = "model/release";
const PATCH: &str = "model/patch";
const OPEN: &str = "wallet/tab-open";
const TOP_UP: &str = "wallet/tab-top-up";
const CLOSE: &str = "wallet/tab-close";
const RELAY: &str = "chain/relay-dispute";
const DISPUTE: &str = "verify/dispute";

pub(super) const CASES: &[Case] = &[
    Case {
        name: "named_publishers",
        covers: &[Key::Operation(RELEASE), Key::Operation(PATCH)],
        run: named_publishers,
    },
    Case {
        name: "tab_submissions",
        covers: &[
            Key::Operation(OPEN),
            Key::Operation(TOP_UP),
            Key::Operation(CLOSE),
        ],
        run: tab_submissions,
    },
    Case {
        name: "dispute_relay",
        covers: &[Key::Operation(DISPUTE), Key::Operation(RELAY)],
        run: dispute_relay,
    },
];

#[test]
#[ignore = "The interface coverage runner executes these cases by default"]
fn round_one_real_daemon() {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("interface");
    let binaries = Binaries::build_in(&target);
    let inventory = super::inventory();
    for case in CASES {
        let mut fixture = Fixture::new(&binaries);
        match (case.run)(&mut fixture, &inventory) {
            Outcome::Passed => {}
            Outcome::BindSkipped => println!("Bind unavailable for c45/{}", case.name),
            Outcome::Failed => panic!("c45/{} failed", case.name),
        }
    }
}

fn grant(fixture: &Fixture<'_>, scope: &[&str]) {
    let cli: Vec<_> = ["chain/head"]
        .into_iter()
        .chain(scope.iter().copied())
        .collect();
    fixture.grants(&cli, scope);
}

fn refused(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    args: &[&str],
    input: &Value,
    status: u16,
    code: &str,
) {
    let response = clients.http(operation, input, status);
    assert_eq!(response["ok"], false, "{operation}: {response}");
    assert_eq!(response["error"]["code"], code, "{operation}: {response}");
    assert_eq!(clients.cli(operation, args, 3), response, "CLI {operation}");
    // MCP needs the person's approval first. The review on the host's
    // terminal refuses the request as the daemon does.
    assert_eq!(
        clients.agent(operation, input)["error"]["code"],
        code,
        "MCP {operation}"
    );
}

/// Compare jobs started on both listeners, through the CLI and through an
/// approved MCP call.
fn job_statuses(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    args: &[&str],
    input: &Value,
) -> [Value; 4] {
    let [unix, tcp] = clients.http_jobs(operation, input);
    let cli = clients.cli(operation, args, 0);
    let mcp = clients.agent(operation, input);
    assert_eq!(mcp["ok"], true, "{operation}: {mcp}");
    let mcp_id = text(&mcp["data"]["job_id"]);
    assert!(![unix.as_str(), tcp.as_str(), text(&cli["data"]["job_id"])].contains(&mcp_id));
    let statuses = [
        clients.http_status(&unix),
        clients.http_status(&tcp),
        clients.cli_status(text(&cli["data"]["job_id"])),
        clients.mcp_status(mcp_id),
    ]
    .map(|status| {
        assert_eq!(status["ok"], true, "{operation}: {status}");
        assert_eq!(status["data"]["operation"], operation);
        status["data"].clone()
    });
    for status in &statuses[1..] {
        for field in ["state", "result", "error"] {
            assert_eq!(status[field], statuses[0][field], "{operation}: {field}");
        }
    }
    statuses
}

fn artifact(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    args: &[&str],
    input: &Value,
    kind: &str,
) -> Vec<u8> {
    let statuses = job_statuses(clients, operation, args, input);
    let first = &statuses[0];
    assert_eq!(first["state"], "complete", "{operation}: {first}");
    assert_eq!(first["result"]["type"], "Artifact");
    // The artifact belongs to the principal whose job made it.
    let read = |id: &str| {
        let reply = clients.http(
            "jobs/read",
            &json!({"id":id,"length":1048576,"offset":"0"}),
            200,
        );
        assert_eq!(
            clients.cli(
                "jobs/read",
                &["--id", id, "--length", "1048576", "--offset", "0"],
                0
            ),
            reply,
            "CLI jobs/read"
        );
        URL_SAFE_NO_PAD.decode(text(&reply["data"])).unwrap()
    };
    let descriptor: Value = serde_json::from_slice(&read(text(&first["result"]["id"]))).unwrap();
    assert_eq!(descriptor["kind"], kind);
    let raw = read(text(&descriptor["digest"]));
    assert_eq!(descriptor["bytes"], raw.len().to_string());

    let mut read_mcp = |id: &str| {
        let reply = clients.agent("jobs/read", &json!({"id":id,"length":1048576,"offset":"0"}));
        assert_eq!(reply["ok"], true, "MCP jobs/read: {reply}");
        URL_SAFE_NO_PAD.decode(text(&reply["data"])).unwrap()
    };
    let mcp = &statuses[3];
    let mcp_descriptor: Value =
        serde_json::from_slice(&read_mcp(text(&mcp["result"]["id"]))).unwrap();
    assert_eq!(mcp_descriptor, descriptor);
    assert_eq!(read_mcp(text(&mcp_descriptor["digest"])), raw);
    raw
}

fn named_publishers(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, &[PATCH, RELEASE], true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish(&data, &bundle(&genesis), Stage::MainOne, 1..=2);
    let scope = &["jobs/read", "jobs/status", PATCH, RELEASE];
    grant(fixture, scope);
    let Some((_daemon, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, scope);
    let release = json!({"source":{"height":"2"},"previous":{"height":"1"},"publish":true});
    let patch = json!({"from":{"height":"1"},"to":{"height":"2"},"publish":true});
    let requests: [(&str, &[&str], Value); 2] = [
        (
            RELEASE,
            &["--source", "2", "--previous", "1", "--publish", "true"],
            release,
        ),
        (
            PATCH,
            &["--from", "1", "--to", "2", "--publish", "true"],
            patch,
        ),
    ];
    let publications = data.join("model-publications");
    for (operation, args, input) in &requests {
        refused(
            &mut clients,
            operation,
            args,
            input,
            403,
            "permission-denied",
        );
    }
    let draft = artifact(
        &mut clients,
        RELEASE,
        &["--source", "1", "--publish", "false"],
        &json!({"source":{"height":"1"},"publish":false}),
        "Release",
    );
    let draft = Release::decode(&draft).unwrap();
    assert_eq!(draft.point.height, 1);
    assert!(!publications.exists());

    let policy = json!({"version":1,"publishers":[
        {"principal":Identity::Cli.principal(),"client":"cli","network":head.network,"fork":head.fork},
        {"principal":Identity::Mcp.principal(),"client":"mcp","network":head.network,"fork":head.fork}
    ]});
    atomic_write(
        &data.join("model-publishers.json"),
        policy.to_string().as_bytes(),
    )
    .unwrap();
    refused(
        &mut clients,
        RELEASE,
        &["--source", "3", "--previous", "1", "--publish", "true"],
        &json!({"source":{"height":"3"},"previous":{"height":"1"},"publish":true}),
        404,
        "not-found",
    );
    refused(
        &mut clients,
        PATCH,
        &["--from", "1", "--to", "3", "--publish", "true"],
        &json!({"from":{"height":"1"},"to":{"height":"3"},"publish":true}),
        404,
        "not-found",
    );

    let (_, args, input) = &requests[0];
    let raw = artifact(&mut clients, RELEASE, args, input, "Release");
    let release = Release::decode(&raw).unwrap();
    assert_eq!(release.point.height, 2);
    assert_eq!(release.block_id, head.block_id);
    assert_eq!(
        fs::read(publications.join(hash_text(release.id()))).unwrap(),
        raw
    );

    let (_, args, input) = &requests[1];
    let raw = artifact(&mut clients, PATCH, args, input, "Patch");
    let patch = Patch::decode(&raw).unwrap();
    assert_eq!(patch.source().id(), draft.id());
    assert_eq!(patch.target().id(), release.id());
    assert_eq!(
        fs::read(publications.join(hash_text(patch.id()))).unwrap(),
        raw
    );
    assert_eq!(fs::read_dir(publications).unwrap().count(), 2);
    clients.refused(&requests);
    Outcome::Passed
}

fn tab_account(seed: u8) -> Hash {
    let key = HybridSecretKey::from_seeds(&[seed; 32], &[2; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    h(HashContext::Account, &rule.encode_to_vec())
}

fn tab_submissions(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    let scope = &[CLOSE, OPEN, TOP_UP];
    check_owners(inventory, scope, true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, Check::Sample);
    grant(fixture, scope);
    let Some((_daemon, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, scope);

    // The settlement fixture's client, provider and total key. This node has no approved
    // session grant, so valid actions reach the human signing handoff.
    let account = hash_text(tab_account(30));
    let provider = tab_account(31);
    let total_key = BoundedBytes::<4096>::new(
        HybridSecretKey::from_seeds(&[13; 32], &[14; 32])
            .unwrap()
            .public_key()
            .unwrap()
            .to_nbe(),
    )
    .unwrap();
    let mut open = vec![36];
    provider.encode(&mut open);
    5_000_000u128.encode(&mut open);
    11u64.encode(&mut open);
    total_key.encode(&mut open);

    let mut top_up = vec![37];
    let mut close = vec![39];
    [0u8; 32].encode(&mut top_up);
    1_000_000u128.encode(&mut top_up);
    [0u8; 32].encode(&mut close);

    let at = point(head.network, head.height, head.block_id);
    let submit = json!({"at":at,"sender":account,"lane":1,"nonce":"0",
        "max_base_fee":"1","tip":"0","unit_limit":"1500000",
        "valid_until":(head.height + 1).to_string(),"sponsor":null,"payer_proof":null,"memo":"",
        "budget":{"account":account,"key_id":0,"fee_cap":"100000000",
            "spend_cap":"100000000","expiry":"10000","requests":40}});
    let submit_arg = submit.to_string();
    let mut invalid = submit.clone();
    invalid["lane"] = json!(16);
    let invalid_arg = invalid.to_string();
    let actions = [open, top_up, close].map(|wire| URL_SAFE_NO_PAD.encode(wire));
    let args = |action| ["--submit", submit_arg.as_str(), "--action", action];
    let mut allowed = Vec::new();
    for (index, operation) in [OPEN, TOP_UP, CLOSE].into_iter().enumerate() {
        let action = actions[index].as_str();
        let invalid_input = json!({"submit":invalid,"action":action});
        // The CLI reports invalid arguments through its usage exit.
        for reply in [
            clients.http(operation, &invalid_input, 400),
            clients.cli(
                operation,
                &["--submit", &invalid_arg, "--action", action],
                1,
            ),
            clients.tool(operation, &invalid_input),
        ] {
            assert_eq!(
                reply["error"]["code"], "invalid-argument",
                "{operation}: {reply}"
            );
        }
        let input = json!({"submit":submit,"action":action});
        refused(
            &mut clients,
            operation,
            &args(action),
            &input,
            403,
            "human-action-required",
        );
        allowed.push((operation, args(action), input));
    }
    let allowed: Vec<_> = allowed
        .iter()
        .map(|(op, args, input)| (*op, args.as_slice(), input.clone()))
        .collect();
    clients.refused(&allowed);
    Outcome::Passed
}

fn allow_import(fixture: &Fixture<'_>, data: &Path) {
    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
}

fn import(
    clients: &mut Clients<'_, '_>,
    data: &Path,
    name: &str,
    (kind, tag): (&str, u8),
    raw: &[u8],
) -> Value {
    atomic_write(&data.join(name), raw).unwrap();
    let mut hasher = nacre_p2p::gossip::transport_hasher(tag).unwrap();
    hasher.update(raw);
    let id = hash_text(hasher.finalize());
    let bytes = raw.len().to_string();
    let input = json!({"path":name,"type":kind,"bytes":bytes,"digest":id});
    let args = [
        "--path", name, "--type", kind, "--bytes", &bytes, "--digest", &id,
    ];
    for status in job_statuses(clients, "jobs/import", &args, &input) {
        assert_eq!(status["state"], "complete", "{name}: {status}");
    }
    json!({"type":kind,"bytes":bytes,"id":id})
}

fn dispute_block(height: u64, alternate: Option<Hash>) -> BlockInput {
    let stage = Stage::MainOne;
    let block = traces().block(stage, height).unwrap();
    let wire = |kind, id| traces().get(stage, kind, &id).unwrap().wire().to_vec();
    let header = wire("BlockHeader", alternate.unwrap_or(block.id));
    let body = wire(
        "BlockBody",
        BlockHeader::decode_exact(&header).unwrap().body_id,
    );
    let payloads = block.summary["inputs"]["payloads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| {
            let id = parse_hash(text(id)).unwrap();
            (id, wire("EditPayload", id))
        })
        .collect();
    BlockInput {
        header,
        body,
        payloads,
    }
}

fn dispute_relay(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, &[RELAY, DISPUTE], true);
    let scope = &[RELAY, "jobs/import", "jobs/read", "jobs/status", DISPUTE];
    let data = fixture.data();
    let genesis = provision(&data);
    copy_node_catalog(&data);
    allow_import(fixture, &data);
    let mut chain = open(&data, &bundle(&genesis), &ParameterTable::private_tiny());
    let stage = Stage::MainOne;
    let landing = traces().height(stage);
    for height in 1..=landing {
        chain.stage(dispute_block(height, None)).unwrap();
    }
    let complaint = &traces().block(stage, landing).unwrap().summary["negative"][5];
    let id = |field: &str| parse_hash(text(&complaint[field])).unwrap();
    let mismatch = traces()
        .get(stage, "ItemDispute", &id("proof"))
        .unwrap()
        .wire();
    chain
        .retain_sibling(dispute_block(landing, Some(id("block"))))
        .unwrap();
    chain.follow([]).unwrap();
    let head = chain.read(Select::Head).unwrap().at();
    drop(chain);

    grant(fixture, scope);
    #[cfg(unix)]
    let (_seed, _daemon, endpoints) = {
        use std::process::{Command, Stdio};

        use super::{
            c22::{bind_denied, endpoints},
            foreground::Foreground,
        };

        loopback::preflight(fixture.root());
        let install = loopback::Install::new(fixture.root());
        let seed = loopback::Seed::start(&install, &[]);
        let mut command = Command::new(&install.nacre);
        command
            .env_clear()
            .env("HOME", fixture.root().join("account"))
            .env("TMPDIR", fixture.root())
            .current_dir(fixture.root())
            .args(["node", "start", "--json", "--data"])
            .arg(&data)
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        let mut daemon = Foreground::spawn(command);
        let started: Value = serde_json::from_str(&daemon.startup_line()).unwrap();
        if bind_denied(&started) {
            return Outcome::BindSkipped;
        }
        assert_eq!(started["ok"], true, "{started}");
        assert_eq!(
            started["data"]["head"],
            point(head.network, head.height, head.block_id)
        );
        (seed, daemon, endpoints(&data))
    };
    #[cfg(windows)]
    let Some((_daemon, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, scope);

    // The dispute fixture retains a sibling and an archived mismatch, with the same wrong
    // row index for the invalid proof.
    let (_, _, _, _, path) = nacre_ledger::read_item_dispute(&mut Reader::new(mismatch)).unwrap();
    assert_eq!(path.index(), 0);
    let wrong = [
        &mismatch[..mismatch.len() - path.encode_to_vec().len()],
        &ListProof::new(1, path.count(), path.siblings().to_vec())
            .unwrap()
            .encode_to_vec(),
    ]
    .concat();
    let kind = ("ItemDispute", 70);
    let invalid = import(&mut clients, &data, "wrong-index.nbe", kind, &wrong);
    let proof = import(&mut clients, &data, "mismatch.nbe", kind, mismatch);
    let bad = json!({"proof":invalid});
    let bad_arg = invalid.to_string();
    for operation in [DISPUTE, RELAY] {
        for status in job_statuses(&mut clients, operation, &["--proof", &bad_arg], &bad) {
            assert_eq!(status["state"], "failed", "{operation}: {status}");
            assert_eq!(status["error"], "invalid-argument", "{operation}: {status}");
        }
    }

    let input = json!({"proof":proof});
    let arg = proof.to_string();
    let args = ["--proof", &arg];
    let verdict = artifact(&mut clients, DISPUTE, &args, &input, "Verdict");
    assert_eq!(
        serde_json::from_slice::<Value>(&verdict).unwrap(),
        json!({"at":point(head.network, head.height, head.block_id),
            "valid":true,"detail":"item-mismatch"})
    );
    let relayed = artifact(&mut clients, RELAY, &args, &input, "Id");
    assert_eq!(
        serde_json::from_slice::<Value>(&relayed).unwrap(),
        json!({"id":proof["id"]})
    );
    clients.refused(&[(DISPUTE, &args, input.clone()), (RELAY, &args, input)]);
    Outcome::Passed
}
