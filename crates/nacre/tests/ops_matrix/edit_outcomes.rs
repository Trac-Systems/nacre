//! Chart inputs and approval arithmetic through the real foreground node.

use std::{fs, path::Path};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Hash, HashContext, h};
use nacre_edit::{EditPayload, Kind, LayerRef, Limits, Op, Origin, Recipe, Region, Span};
use nacre_order::node::{At, Select};
use nacre_replay::{Stage, parse_hash};
use nacre_rules::{Genesis, ParameterTable};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries, checked_archive,
    clients::{
        Endpoints,
        Transport::{Tcp, Unix},
    },
    daemon_process::ChildMode,
    error,
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::start,
    trainhost,
};

pub(super) const PRINCIPAL: &str = "fixture-operator";
const DENIED: &str = "fixture-denied";
const EDITS: &str = "work/my-edits";
const RESULTS: &str = "work/results";
const CHECK: &str = "work/check-local";
const READS: &[&str] = &[EDITS, RESULTS];
const PREVIEW: &[&str] = &["jobs/read", "jobs/status", "work/build", CHECK];

#[test]
fn edit_outcomes() {
    let fixture = Fixture::new(binaries());
    let genesis = prepare(&fixture);
    let data = fixture.data();
    let bundle = checked_archive::bundle(&genesis);
    let traces = checked_archive::traces();
    let (_, winner) = checked_archive::first_trial_commitments();
    let id = parse_hash(winner).unwrap();
    let head = checked_archive::publish(&data, &bundle, Stage::MainOne, 1..=2);
    let account = {
        let archive = checked_archive::open(&data, &bundle, &ParameterTable::private_tiny());
        let reg = archive
            .read(Select::Head)
            .unwrap()
            .registration(id, &mut 1)
            .unwrap();
        reg.registration.author
    };
    let account_text = hash_text(account);
    let payload = growth_payload();
    training(&data, head, account, payload.0);
    grants(&fixture, head, PREVIEW);
    {
        let (_node, endpoints) = start(&fixture, head).expect("loopback listeners");
        let mut clients = Clients::new(&fixture, endpoints, PREVIEW);
        growth(&mut clients, &fixture, head, &payload);
        clients.mcp.close();
    }

    let landed = checked_archive::publish(&data, &bundle, Stage::MainOne, 3..=18);
    assert_eq!(fixture.child_event(ChildMode::EditOutcomes), "measured");
    grants(&fixture, landed, READS);
    {
        let (_node, endpoints) = start(&fixture, landed).expect("loopback listeners");
        let mut clients = Clients::new(&fixture, endpoints, READS);
        chart(&mut clients, &account_text, winner, "landed");
        let result = results(&mut clients, winner);
        assert_eq!(metric(&result, "measured.available")["value"], "1");
        assert_eq!(metric(&result, "measured.gain")["value"], "-3");
        assert_eq!(metric(&result, "measured.gain")["at"]["height"], "17");
        assert_eq!(metric(&result, "measured.losses")["value"], "2");
        assert!(amount(&metric(&result, "public.gain")["value"]) > 0);
        let paid = metric(&result, "public.payment");
        assert!(amount(&paid["value"]) > 0);
        assert_eq!(paid["at"]["block_id"], hash_text(landed.block_id));
        assert_eq!(metric(&result, "public.payment-unlock")["value"], "118");
        assert!(find_metric(&result, "omitted").is_none());
        clients.mcp.close();
    }

    // Publish the checked heavier sibling of the landing on the same data
    // root and reopen it through the normal daemon lifecycle.
    let retry = checked_archive::publish(&data, &bundle, Stage::Retry, 18..=20);
    assert_ne!(traces.block(Stage::Retry, 18).unwrap().id, landed.block_id);
    {
        let (_node, endpoints) = start(&fixture, retry).expect("loopback listeners");
        let mut clients = Clients::new(&fixture, endpoints, READS);
        chart(&mut clients, &account_text, winner, "forfeited");
        let result = results(&mut clients, winner);
        let omitted = metric(&result, "omitted");
        assert_eq!(omitted["at"]["height"], "18");
        assert_eq!(
            omitted["at"]["block_id"],
            hash_text(traces.block(Stage::Retry, 18).unwrap().id)
        );
        assert_eq!(metric(&result, "omission-evidence-available")["value"], "1");
        assert_eq!(metric(&result, "measured.available")["value"], "1");
        assert_eq!(metric(&result, "measured.gain")["value"], "-3");
        for name in ["public.payment", "public.payment-unlock", "public.gain"] {
            assert!(find_metric(&result, name).is_none(), "{name}");
        }
        refused(
            &fixture,
            retry,
            &mut clients,
            &[
                (
                    EDITS,
                    &["--account", &account_text],
                    json!({"account":account_text}),
                ),
                (RESULTS, &["--commit", winner], json!({"commit":winner})),
            ],
        );
        clients.mcp.close();
    }
}

#[test]
fn edit_outcomes_cancellation() {
    // A checked interrupting transition during the same trial gives a
    // cancellation, even though its original landing height is still ahead.
    let fixture = Fixture::new(binaries());
    let child = fixture.child(ChildMode::CancelledEdit);
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_path(&fixture.data()),
    };
    let cancelled = At {
        network: ready["network"].as_u64().unwrap().try_into().unwrap(),
        fork: ready["fork"].as_u64().unwrap().try_into().unwrap(),
        height: ready["height"].as_u64().unwrap(),
        block_id: parse_hash(ready["block_id"].as_str().unwrap()).unwrap(),
    };
    assert_eq!(cancelled.height, 3);
    assert_ne!(cancelled.fork, 0);
    let account = ready["account"].as_str().unwrap();
    let winner = ready["commit"].as_str().unwrap();
    grants(&fixture, cancelled, READS);
    let mut clients = Clients::at(&fixture, endpoints, READS, cancelled.fork);
    chart(&mut clients, account, winner, "cancelled");
    let result = results(&mut clients, winner);
    let cancellation = metric(&result, "cancelled");
    assert_eq!(cancellation["value"], "1");
    assert_eq!(cancellation["at"]["height"], "2");
    assert_eq!(metric(&result, "deadline")["value"], "18");
    assert_eq!(metric(&result, "occupied")["value"], "0");
    assert!(find_metric(&result, "omitted").is_none());
    assert!(find_metric(&result, "public.payment").is_none());
    refused(
        &fixture,
        cancelled,
        &mut clients,
        &[
            (EDITS, &["--account", account], json!({"account":account})),
            (RESULTS, &["--commit", winner], json!({"commit":winner})),
        ],
    );
    clients.mcp.close();
    child.stop();
}

pub(super) fn prepare(fixture: &Fixture<'_>) -> Genesis {
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    genesis
}

fn grants(fixture: &Fixture<'_>, at: At, operations: &[&str]) {
    let principal = if operations.is_empty() {
        DENIED
    } else {
        PRINCIPAL
    };
    let mut operations = operations.to_vec();
    operations.push("chain/head");
    let grants = ["cli", "mcp"].map(|client| {
        json!({
            "client":client,"principal":principal,"network":at.network,"fork":at.fork,
            "operations":operations,
        })
    });
    atomic_write(
        &fixture.config().join("grants.json"),
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
}

pub(super) fn training(data: &Path, at: At, account: Hash, payload: Hash) {
    let directory = data.join("training");
    std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
        .create(&directory)
        .unwrap();
    atomic_write(
        &directory.join("policy.json"),
        json!({"version":1,"payout":null,"grants":[{
            "principal":PRINCIPAL,"network":at.network,"fork":at.fork,"account":account,
            "work":([1u8;32]),"filing":([2u8;32]),"requests":30,"expiry":25,
            "fees":0,"device_millis":10000,"build_payload":payload
        }]})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
}

pub(super) fn growth_payload() -> (Hash, Vec<u8>) {
    let config = checked_archive::traces()
        .manifest_at(Stage::MainOne, 2)
        .unwrap()
        .config();
    let nacre_model::FeedForward::Dense { width } = config.layers[0].feed_forward else {
        panic!("the tiny fixture has a dense first layer");
    };
    let payload = EditPayload {
        kind: Kind::Add,
        rebase: false,
        operations: vec![
            Op::Widen {
                layer: LayerRef::Main(0),
                new_intermediate: width as u32 + 16,
            },
            Op::Replace {
                dst: Region {
                    tensor_id: 0,
                    slot: None,
                    axes: vec![Span { lo: 0, hi: 1 }; 2],
                },
                values: vec![1.0f32.to_bits()],
            },
        ],
        recipe: Recipe {
            method: "fixture-v1".into(),
            optimizer: "none".into(),
            settings: vec![],
            seed: [0; 32],
            contributor: Origin::Script {
                builder_id: "fixture-script".into(),
            },
            probes: vec![],
            data: vec![],
        },
    };
    let raw = payload.encode(&Limits::default()).unwrap();
    let id = h(HashContext::EditPayload, &raw);
    (id, raw)
}

fn growth(
    clients: &mut Clients<'_, '_>,
    fixture: &Fixture<'_>,
    at: At,
    (id, raw): &(Hash, Vec<u8>),
) {
    let payload_id = hash_text(*id);
    atomic_write(
        &fixture
            .data()
            .join("training")
            .join(format!("build-{payload_id}.nbe")),
        raw,
    )
    .unwrap();
    let agent = trainhost::agent(blake3::derive_key(
        "nacre/local/job-principal/v1",
        PRINCIPAL.as_bytes(),
    ));
    let built = clients.cli("work/build", &["--agent", &agent.to_string()], 0);
    let built = clients.cli_status(built["data"]["job_id"].as_str().unwrap());
    assert_eq!(built["data"]["state"], "complete", "{built}");
    let payload = json!({"type":"EditPayload","id":payload_id,"bytes":raw.len().to_string()});
    let tips = "10000000";
    let input = json!({"source":{"head":true},"payload":payload,"proposed_tips":tips});
    let payload_text = payload.to_string();
    let args = [
        "--source",
        "head",
        "--payload",
        &payload_text,
        "--proposed-tips",
        tips,
    ];
    let http = clients.http_jobs(CHECK, &input);
    let cli = clients.cli(CHECK, &args, 0);
    let mcp = clients.agent(CHECK, &input);
    let statuses = [
        clients.http_status(&http[0]),
        clients.http_status(&http[1]),
        clients.cli_status(cli["data"]["job_id"].as_str().unwrap()),
        clients.mcp_status(mcp["data"]["job_id"].as_str().unwrap()),
    ];
    let read = |id: &str| json!({"id":id,"offset":"0","length":4096});
    let verdicts = [
        verdict(&statuses[0], |id| clients.http("jobs/read", &read(id), 200)),
        verdict(&statuses[1], |id| clients.http("jobs/read", &read(id), 200)),
        verdict(&statuses[2], |id| {
            clients.cli(
                "jobs/read",
                &["--id", id, "--offset", "0", "--length", "4096"],
                0,
            )
        }),
        verdict(&statuses[3], |id| clients.agent("jobs/read", &read(id))),
    ];
    assert!(
        verdicts.iter().all(|other| other == &verdicts[0]),
        "{verdicts:?}"
    );
    assert_eq!(verdicts[0]["valid"], true, "{}", verdicts[0]);
    let view = &verdicts[0]["growth"];
    assert_eq!(view["arithmetic_only"], true);
    assert_eq!(view["at"]["height"], "2");
    assert_eq!(view["next_ordinal"], "1");
    assert_eq!(view["proposed_tips"], tips);
    assert!(amount(&view["grant_proposed_tips"]) > amount(&view["grant_zero_tips"]));
    assert!(amount(&view["load_after"]) > amount(&view["load_before"]));
    assert!(amount(&view["panel_after"]) > amount(&view["panel_before"]));
    assert_eq!(
        amount(&view["post_decay_work"]),
        2 * amount(&view["panel_after"]) + amount(&view["service_after"]) + (1 << 30)
    );
    assert!(amount(&view["dense_payload_bytes"]) > 4 * amount(&view["dense_cells"]));
    assert_eq!(
        amount(&view["dense_position_bytes"]),
        8 * amount(&view["dense_cells"])
    );
    assert!(amount(&view["dense_positions"]) > 0);
    assert!(view["small_panel_keyless"].is_boolean());
    assert_eq!(
        view["post_decay_small_panel_keyless"],
        amount(&view["post_decay_pair_work"]) <= amount(&view["unbonded_work_limit"])
    );
    refused(fixture, at, clients, &[(CHECK, &args, input)]);
}

fn verdict(status: &Value, mut read: impl FnMut(&str) -> Value) -> Value {
    assert_eq!(status["data"]["state"], "complete", "{status}");
    let mut decode = |id: &str| -> Value {
        let reply = read(id);
        let bytes = URL_SAFE_NO_PAD
            .decode(reply["data"].as_str().unwrap())
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    };
    let artifact = decode(status["data"]["result"]["id"].as_str().unwrap());
    assert_eq!(artifact["kind"], "Verdict");
    decode(artifact["digest"].as_str().unwrap())
}

fn chart(clients: &mut Clients<'_, '_>, account: &str, commit: &str, kind: &str) {
    let page = clients.same(EDITS, &["--account", account], json!({"account":account}));
    let item = page["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == commit)
        .unwrap();
    assert_eq!(item["kind"], kind);
    assert_eq!(item["at"]["height"], "1");
}

fn results(clients: &mut Clients<'_, '_>, commit: &str) -> Value {
    clients.same(
        RESULTS,
        &["--commit", commit, "--limit", "100"],
        json!({"commit":commit,"limit":100}),
    )["data"]
        .clone()
}

fn find_metric<'a>(page: &'a Value, name: &str) -> Option<&'a Value> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
}

fn metric<'a>(page: &'a Value, name: &str) -> &'a Value {
    find_metric(page, name).unwrap_or_else(|| panic!("missing {name} in {page}"))
}

fn amount(value: &Value) -> u128 {
    value.as_str().unwrap().parse().unwrap()
}

fn refused(
    fixture: &Fixture<'_>,
    at: At,
    clients: &mut Clients<'_, '_>,
    cases: &[(&str, &[&str], Value)],
) {
    grants(fixture, at, &[]);
    let denied = error("permission-denied");
    let attached = clients.endpoints.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &json!({
            "principal":DENIED,"client":"cli","network":at.network,"fork":at.fork,
            "operations":["chain/head"],"seconds":600
        })
        .to_string(),
        200,
    );
    let bearer = attached["data"]["handle"]
        .as_str()
        .expect("attach denied principal");
    for (operation, args, input) in cases {
        for transport in [Unix, Tcp] {
            assert_eq!(
                clients.endpoints.post(
                    transport,
                    &format!("/v1/{operation}"),
                    bearer,
                    &input.to_string(),
                    403,
                ),
                denied
            );
        }
        assert_eq!(clients.cli(operation, args, 3), denied);
        assert_eq!(clients.tool(operation, input), denied);
    }
}
