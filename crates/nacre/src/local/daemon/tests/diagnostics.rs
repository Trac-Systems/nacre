//! The four contributor diagnostics through the daemon's Node.

use nacre_codec::Hash;
use nacre_scorer::{Answer, Case, P, Probe, Vector, vector::MODEL_WIDE};
use nacre_store::Region;

use super::release::{Reads, serve};
use super::*;
use crate::local::{
    jobs::operations::Imports, objects::Reference, source::diagnostics::node::Probes,
};

// Grant scopes list operations in strictly ascending order.
const SCOPE: &[&str] = &[
    "jobs/import",
    "jobs/page",
    "jobs/status",
    "work/behavior-map",
    "work/loss-map",
    "work/probes",
    "work/regions",
];
const ORACLE: [i128; 3] = [0, P as i128, 0];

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

/// A choice job on the tiny zero model with three taps. The genesis model
/// of the test network branch is unchanged through height 17.
fn primary(model: Hash) -> Vector {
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

fn reference(kind: &str, raw: &[u8], id: Hash) -> serde_json::Value {
    json!({"type":kind,"bytes":raw.len().to_string(),"id":blake3::Hash::from_bytes(id).to_hex().to_string()})
}

async fn wait_complete(reads: &Reads, handle: &str, job: &str) -> serde_json::Value {
    let until = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let status = reads
            .post_as(handle, "jobs/status", json!({"job_id":job}))
            .await;
        let state = status["data"]["state"].as_str().unwrap_or("").to_owned();
        if !matches!(state.as_str(), "queued" | "running") || std::time::Instant::now() > until {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Import exact bytes as the given type from the approved import root.
async fn import(
    reads: &Reads,
    handle: &str,
    name: &str,
    kind: &str,
    raw: &[u8],
    id: Hash,
) -> serde_json::Value {
    fs::write(reads.data.join(name), raw).unwrap();
    let input = json!({"path":name,"type":kind,"bytes":raw.len().to_string(),
        "digest":blake3::Hash::from_bytes(id).to_hex().to_string()});
    let reply = reads.post_as(handle, "jobs/import", input).await;
    if reply["ok"] != true {
        return reply;
    }
    wait_complete(reads, handle, reply["data"]["job_id"].as_str().unwrap()).await
}

async fn probe(reads: &Reads, handle: &str, vector: serde_json::Value) -> serde_json::Value {
    let input = json!({"source":{"head":true},"probe":vector,"limit":2});
    let reply = reads.post_as(handle, "work/probes", input).await;
    if reply["ok"] != true {
        return reply;
    }
    let job = reply["data"]["job_id"].as_str().unwrap().to_owned();
    let queued = reads
        .post_as(handle, "jobs/status", json!({"job_id":job}))
        .await;
    assert_eq!(queued["data"]["state"], "queued", "{queued}");
    let admission = Arc::clone(&reads.admission);
    // A refused Vector fails its job. The status below reports the code.
    let _ = tokio::task::spawn_blocking(move || Probes::run_next(&admission))
        .await
        .unwrap()
        .expect("one queued probe");
    let status = reads
        .post_as(handle, "jobs/status", json!({"job_id":job}))
        .await;
    json!({"job":job,"status":status["data"]})
}

#[tokio::test]
async fn node_runs_the_four_diagnostics() {
    let reads = serve(
        2,
        &[
            ("operator", "cli", SCOPE),
            ("assistant", "mcp", &["chain/head"]),
            ("reviewer", "mcp", SCOPE),
        ],
        true,
    )
    .await;
    let (alice, denied, bob) = (&reads.handles[0], &reads.handles[1], &reads.handles[2]);
    let imports = Imports::start_worker(&reads.admission).unwrap();
    let (release, manifest) = reads
        .admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            (pin.release(), pin.manifest().unwrap())
        })
        .unwrap();
    let model = release.point.model;
    let config = manifest.config().clone();

    // Regions: whole tensors of the exact manifest as scoped references.
    let mut published = Vec::new();
    let mut cursor = serde_json::Value::Null;
    loop {
        let mut input = json!({"source":{"head":true},"limit":1});
        if !cursor.is_null() {
            input["cursor"] = cursor.clone();
        }
        let page = reads.post_as(alice, "work/regions", input).await;
        assert_eq!(page["ok"], true, "{page}");
        published.extend(page["data"]["items"].as_array().unwrap().iter().cloned());
        cursor = page["data"]["next_cursor"].clone();
        if cursor.is_null() {
            break;
        }
    }
    let ranked = manifest
        .tensors()
        .iter()
        .filter(|tensor| (1..=3).contains(&tensor.shape().len()))
        .count();
    assert!(!published.is_empty() && published.len() <= ranked);
    let geometry = reads
        .admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            published
                .iter()
                .map(|item| {
                    let reference = Reference::from_value(&codec_value(item), "Region").unwrap();
                    let mut raw = Vec::new();
                    node.7
                        .publisher()
                        .resolve_published("operator", &pin, reference)
                        .unwrap()
                        .copy_to(&mut raw)
                        .unwrap();
                    Region::decode(&raw).unwrap()
                })
                .collect::<Vec<_>>()
        })
        .unwrap();
    for region in &geometry {
        let tensor = &manifest.tensors()[region.tensor_id as usize];
        assert_eq!(region.slot, None);
        let spans: Vec<_> = region
            .axes
            .iter()
            .map(|span| (span.lo, span.hi as usize))
            .collect();
        let shape: Vec<_> = tensor.shape().iter().map(|&dim| (0, dim)).collect();
        assert_eq!(spans, shape);
        region.resolve(&manifest).unwrap();
    }

    // Maps: a standalone node installs no reviewed rows.
    for operation in ["work/loss-map", "work/behavior-map"] {
        let page = reads
            .post_as(alice, operation, json!({"source":{"head":true}}))
            .await;
        assert_eq!(
            page,
            json!({"ok":true,"data":{"items":[],"next_cursor":null}})
        );
    }

    // Probes: the caller's own imported Vector, replayed on the exact model.
    let vector = primary(model);
    let raw = vector.encode_checked().unwrap();
    let id = vector.id().unwrap();
    let imported = import(&reads, alice, "vector", "Vector", &raw, id).await;
    assert_eq!(imported["data"]["state"], "complete", "{imported}");
    let approved = reference("Vector", &raw, id);
    let ran = probe(&reads, alice, approved.clone()).await;
    assert_eq!(ran["status"]["state"], "complete", "{ran}");
    let job = ran["job"].as_str().unwrap();
    let first = reads
        .post_as(alice, "jobs/page", json!({"job_id":job}))
        .await;
    let items = first["data"]["items"].as_array().unwrap().clone();
    let rest = reads
        .post_as(
            alice,
            "jobs/page",
            json!({"job_id":job,"cursor":first["data"]["next_cursor"]}),
        )
        .await;
    let mut metrics = items;
    metrics.extend(rest["data"]["items"].as_array().unwrap().iter().cloned());
    assert_eq!(rest["data"]["next_cursor"], serde_json::Value::Null);
    let at = super::release::point(nacre_order::node::At::from(release));
    let expected: Vec<_> = ORACLE
        .iter()
        .enumerate()
        .map(|(index, value)| {
            json!({"at":at,"name":format!("probe.{index}"),"value":value.to_string(),"unit":"raw"})
        })
        .collect();
    assert_eq!(metrics, expected);

    // A recipe probe is not a Vector, by type or by bytes.
    let recipe_raw = recipe_probe();
    let recipe_id = nacre_codec::h(nacre_codec::HashContext::ScoreVector, &recipe_raw);
    let as_probe = probe(&reads, alice, reference("Probe", &recipe_raw, recipe_id)).await;
    assert_eq!(as_probe["error"]["code"], "invalid-argument", "{as_probe}");
    let as_vector = import(&reads, alice, "recipe", "Vector", &recipe_raw, recipe_id).await;
    assert_ne!(as_vector["data"]["state"], "complete", "{as_vector}");
    let missing = probe(&reads, alice, reference("Vector", &recipe_raw, recipe_id)).await;
    assert_eq!(missing["error"]["code"], "permission-denied", "{missing}");

    // Hidden membership: another principal's Vector looks like a missing one,
    // also after the person approves the other principal's MCP request
    // (spec 16, Admission and launch).
    let input = json!({"source":{"head":true},"probe":approved.clone(),"limit":2});
    let foreign = super::harness::request_as_mcp(
        &reads.admission,
        "/v1/work/probes",
        bob,
        input.to_string().as_bytes(),
    )
    .await;
    assert_eq!(foreign, missing);

    // Exact geometry and model: each refusal fails the job, not the reader.
    let mut unexpected = primary(model);
    unexpected.probes[0].coordinates[0] = config.h as u32;
    let mut stale = primary(model);
    stale.manifest = [9; 32];
    let mut mismatch = primary(model);
    mismatch.probes[0].magnitude = 1;
    for (name, vector, code) in [
        ("unexpected", unexpected, "invalid-argument"),
        ("stale", stale, "stale-reference"),
        ("mismatch", mismatch, "unverified"),
    ] {
        let raw = vector.encode_checked().unwrap();
        let id = vector.id().unwrap();
        let imported = import(&reads, alice, name, "Vector", &raw, id).await;
        assert_eq!(imported["data"]["state"], "complete", "{name}: {imported}");
        let ran = probe(&reads, alice, reference("Vector", &raw, id)).await;
        assert_eq!(ran["status"]["state"], "failed", "{name}: {ran}");
        assert_eq!(ran["status"]["error"], code, "{name}: {ran}");
        let page = reads
            .post_as(alice, "jobs/page", json!({"job_id":ran["job"]}))
            .await;
        assert_eq!(page["ok"], false, "{name}: {page}");
    }

    for (operation, input) in [
        ("work/regions", json!({"source":{"head":true}})),
        ("work/loss-map", json!({"source":{"head":true}})),
        ("work/behavior-map", json!({"source":{"head":true}})),
        (
            "work/probes",
            json!({"source":{"head":true},"probe":approved}),
        ),
    ] {
        let reply = reads.post_as(denied, operation, input).await;
        assert_eq!(reply["error"]["code"], "permission-denied", "{operation}");
    }
    // The worker holds the admission, and with it the open stores, until it
    // is dropped. Windows cannot remove the fixture tree while they are open.
    imports.abort();
    let _ = imports.await;
}

/// A 04 recipe carrying one probe record, as a contributor would hold it.
pub(super) fn recipe_probe() -> Vec<u8> {
    nacre_edit::Recipe {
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
    .unwrap()
}

fn codec_value(value: &serde_json::Value) -> crate::local::codec::Value {
    crate::local::codec::decode_document(value.to_string().as_bytes(), "Ref<Region>").unwrap()
}
