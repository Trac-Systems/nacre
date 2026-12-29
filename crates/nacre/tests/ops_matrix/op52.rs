//! Checked diagnostics: regions, probes and both maps run through the
//! foreground daemon's Node on the standalone approved set. A recipe
//! probe is refused as a Vector, a Vector must fit the exact geometry, and
//! no unseen test row or private position reaches a result.

use std::fs;

use nacre_codec::{Decode, Hash};
use nacre_replay::Stage;
use nacre_scorer::{Answer, Case, P, Probe, Vector, vector::MODEL_WIDE};
use serde_json::{Value, json};

use super::{
    Clients, Fixture,
    checked_archive::{bundle, publish, traces},
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::start,
};

const SCOPE: &[&str] = &[
    "jobs/import",
    "jobs/page",
    "jobs/status",
    "work/behavior-map",
    "work/loss-map",
    "work/probes",
    "work/regions",
];
const CLI_GRANT: &[&str] = &[
    "chain/head",
    "jobs/import",
    "jobs/page",
    "jobs/status",
    "work/behavior-map",
    "work/loss-map",
    "work/probes",
    "work/regions",
];

fn tap(position: u32, path: &str, coordinate: u32) -> Probe {
    Probe {
        position,
        layer: MODEL_WIDE,
        path: path.into(),
        coordinates: vec![coordinate],
        negative: false,
        magnitude: 0,
    }
}

/// Three taps on a choice job. The test network genesis model is the zero model and
/// stays unchanged through height 17, so the expected values are exact.
fn vector(model: Hash) -> Vector {
    Vector {
        manifest: model,
        job: Case::Choices {
            prefix: vec![0; 3],
            alternatives: vec![1, 0],
        },
        probes: vec![
            tap(2, "hidden", 0),
            Probe {
                magnitude: P as u128,
                ..tap(2, "mass", 1)
            },
            tap(0, "hidden", 2),
        ],
        answer: Answer::Choices {
            masses: vec![P as u32; 2],
            sum: 2 * P as u64,
        },
    }
}

fn reference(kind: &str, raw: &[u8], id: Hash) -> Value {
    json!({"type":kind,"bytes":raw.len().to_string(),"id":hash_text(id)})
}

fn import_input(name: &str, kind: &str, raw: &[u8], id: Hash) -> Value {
    json!({"path":name,"type":kind,"bytes":raw.len().to_string(),"digest":hash_text(id)})
}

pub(crate) fn checked_diagnostics(fixture: &Fixture<'_>) -> bool {
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let head = publish(&data, &bundle(&genesis), Stage::MainOne, 1..=2);
    let header = traces().block(Stage::MainOne, 2).unwrap();
    let header = nacre_order::BlockHeader::decode_exact(
        traces()
            .get(Stage::MainOne, "BlockHeader", &header.id)
            .unwrap()
            .wire(),
    )
    .unwrap();
    let model = header.model;
    let manifest = nacre_store::Store::open(data.join("model"))
        .unwrap()
        .read_manifest(model)
        .unwrap();
    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    fixture.grants(CLI_GRANT, SCOPE);
    let Some((_node, endpoints)) = start(fixture, head) else {
        return false;
    };
    let mut clients = Clients::new(fixture, endpoints, SCOPE);

    // Regions: content-addressed references, the same for every principal.
    // The CLI and HTTP principal share a cursor. The MCP principal has its own.
    // The editor publishes each region in the caller's own scope. Bound
    // the writes per request so a cold page fits the CLI/MCP response timeout.
    let limit = 10;
    let input = json!({"source":{"head":true},"limit":limit});
    let first = clients.http("work/regions", &input, 200);
    assert_eq!(
        clients.cli(
            "work/regions",
            &["--source", "head", "--limit", &limit.to_string()],
            0
        ),
        first
    );
    let own = clients.tool("work/regions", &input);
    assert_eq!(own["ok"], true, "{own}");
    assert_eq!(own["data"]["items"], first["data"]["items"]);
    let mut items = first["data"]["items"].as_array().unwrap().clone();
    let mut cursor = first["data"]["next_cursor"].clone();
    while !cursor.is_null() {
        let next = json!({"source":{"head":true},"limit":limit,"cursor":cursor});
        let page = clients.http("work/regions", &next, 200);
        items.extend(page["data"]["items"].as_array().unwrap().iter().cloned());
        cursor = page["data"]["next_cursor"].clone();
    }
    let ranked = manifest
        .tensors()
        .iter()
        .filter(|tensor| (1..=3).contains(&tensor.shape().len()))
        .count();
    assert!(
        !items.is_empty() && items.len() <= ranked,
        "{} regions",
        items.len()
    );
    assert!(items.iter().all(|item| item["type"] == "Region"));
    let mut ids: Vec<_> = items.iter().map(|item| item["id"].clone()).collect();
    ids.sort_by_key(|id| id.to_string());
    ids.dedup();
    assert_eq!(ids.len(), items.len());
    let single = clients.http(
        "work/regions",
        &json!({"source":{"head":true},"limit":1}),
        200,
    );
    assert_eq!(single["data"]["items"][0], items[0]);
    assert!(single["data"]["next_cursor"].is_string());

    // Maps: no reviewed rows on a standalone node, so nothing unseen.
    for operation in ["work/loss-map", "work/behavior-map"] {
        let empty = clients.same(
            operation,
            &["--source", "head"],
            json!({"source":{"head":true}}),
        );
        assert_eq!(empty["data"], json!({"items":[],"next_cursor":null}));
    }

    // Each principal imports its own Vector from the approved root.
    let approved = vector(model);
    let raw = approved.encode_checked().unwrap();
    let id = approved.id().unwrap();
    fs::write(data.join("vector"), &raw).unwrap();
    let import = import_input("vector", "Vector", &raw, id);
    for job in clients.http_jobs("jobs/import", &import) {
        assert_eq!(clients.http_status(&job)["data"]["state"], "complete");
    }
    let job = clients.tool("jobs/import", &import)["data"]["job_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(clients.mcp_status(&job)["data"]["state"], "complete");

    let probe = reference("Vector", &raw, id);
    let probe_text = probe.to_string();
    let input = json!({"source":{"head":true},"probe":probe,"limit":2});
    let [http, cli, mcp] = clients.job_pages(
        "work/probes",
        &["--source", "head", "--probe", &probe_text, "--limit", "2"],
        input,
    );
    let at = &http[0]["at"];
    assert_eq!(at["height"], "2");
    let expected: Vec<_> = [0, P as i128, 0]
        .iter()
        .enumerate()
        .map(|(index, value)| {
            json!({"at":at,"name":format!("probe.{index}"),"value":value.to_string(),"unit":"raw"})
        })
        .collect();
    assert_eq!(http, expected);
    assert_eq!(cli, expected);
    assert_eq!(mcp, expected);

    // A recipe probe is not a Vector by type, and its bytes do not import
    // as one. A reference to it then names nothing the caller holds.
    let recipe_raw = nacre_edit::Recipe {
        method: "fixture-v1".into(),
        optimizer: "none".into(),
        settings: vec![],
        seed: [0; 32],
        contributor: nacre_edit::Origin::Script {
            builder_id: "fixture".into(),
        },
        probes: vec![nacre_edit::Probe {
            name: "hidden".into(),
            config: vec![1, 2, 3],
            result_hash: [3; 32],
        }],
        data: vec![],
    }
    .encode(&nacre_edit::Limits::default())
    .unwrap();
    let recipe_id = nacre_codec::h(nacre_codec::HashContext::ScoreVector, &recipe_raw);
    let typed = json!({"source":{"head":true},
        "probe":reference("Probe", &recipe_raw, recipe_id)});
    assert_eq!(
        clients.http("work/probes", &typed, 400)["error"]["code"],
        "invalid-argument"
    );
    assert_eq!(
        clients.tool("work/probes", &typed)["error"]["code"],
        "invalid-argument"
    );
    fs::write(data.join("recipe"), &recipe_raw).unwrap();
    let wrong = import_input("recipe", "Vector", &recipe_raw, recipe_id);
    for job in clients.http_jobs("jobs/import", &wrong) {
        let failed = clients.http_status(&job);
        assert_eq!(failed["data"]["state"], "failed", "{failed}");
    }
    let named = json!({"source":{"head":true},
        "probe":reference("Vector", &recipe_raw, recipe_id)});
    let hidden = clients.http("work/probes", &named, 403);
    assert_eq!(hidden["error"]["code"], "permission-denied");

    // Exact geometry: a coordinate at the model width fails the job. Only
    // the CLI principal imported it, so the MCP principal is refused in the
    // same way as for a reference that names nothing.
    let mut outside = vector(model);
    outside.probes[0].coordinates[0] = manifest.config().h as u32;
    let outside_raw = outside.encode_checked().unwrap();
    let outside_id = outside.id().unwrap();
    fs::write(data.join("outside"), &outside_raw).unwrap();
    let import = import_input("outside", "Vector", &outside_raw, outside_id);
    for job in clients.http_jobs("jobs/import", &import) {
        assert_eq!(clients.http_status(&job)["data"]["state"], "complete");
    }
    let outside = json!({"source":{"head":true},
        "probe":reference("Vector", &outside_raw, outside_id)});
    for job in clients.http_jobs("work/probes", &outside) {
        let failed = clients.http_status(&job);
        assert_eq!(failed["data"]["state"], "failed", "{failed}");
        assert_eq!(failed["data"]["error"], "invalid-argument", "{failed}");
    }
    assert_eq!(clients.tool("work/probes", &outside), hidden);
    assert_eq!(clients.tool("work/probes", &named), hidden);

    clients.refused(&[
        (
            "work/regions",
            &["--source", "head"],
            json!({"source":{"head":true}}),
        ),
        (
            "work/loss-map",
            &["--source", "head"],
            json!({"source":{"head":true}}),
        ),
        (
            "work/behavior-map",
            &["--source", "head"],
            json!({"source":{"head":true}}),
        ),
        (
            "work/probes",
            &["--source", "head", "--probe", &probe_text],
            json!({"source":{"head":true},"probe":probe}),
        ),
    ]);
    true
}
