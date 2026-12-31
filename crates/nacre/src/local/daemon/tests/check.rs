//! A scoped synthetic build result handed straight to work/check-local on
//! the daemon's Node.

use std::{io::Cursor, path::Path, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Hash, HashContext, h};
use nacre_edit::{DataRef, EditPayload, Kind, Op, Origin, Recipe, Region as EditRegion, Span};
use nacre_order::node::ReadPin;
use nacre_work::{
    ScriptAllowance, ScriptObject, ScriptObjectKind, ScriptOrigin, ScriptOutput, ScriptRecord,
    ScriptStep,
};

use super::release::{Reads, serve};
use super::*;
use crate::{
    agent::{build, runner},
    local::{admit::JobBinding, jobs::Caps, journal::GrantId, source::check::node::Checks},
};

// Grant scopes list operations in strictly ascending order.
const SCOPE: &[&str] = &["jobs/read", "jobs/status", "work/check-local"];
const GRANT: GrantId = GrantId([0x54; 32]);
const CEILING: GrantId = GrantId([0x55; 32]);
/// Private builder text in the recorded run. No result may carry it.
const BUILDER: &str = "fixture-private-builder";
const LOCATOR: &str = "file:///private/fixture-corpus.jsonl";

fn hex(bytes: Hash) -> String {
    blake3::Hash::from_bytes(bytes).to_hex().to_string()
}

/// The approved run's objects, opened by kind and ID for the importer.
struct Objects<'a> {
    pin: &'a ReadPin<'a>,
    objects: Vec<(build::Object, ScriptObject, Vec<u8>)>,
}

impl Objects<'_> {
    fn insert(&mut self, kind: ScriptObjectKind, raw: &[u8]) -> ScriptObject {
        let id = if kind == ScriptObjectKind::Payload {
            h(HashContext::EditPayload, raw)
        } else if kind == ScriptObjectKind::Data {
            nacre_edit::recipe_input_hash(raw, &self.pin.edit_limits()).unwrap()
        } else {
            let label = match kind {
                ScriptObjectKind::Program => "ScriptProgram",
                ScriptObjectKind::Result => "ScriptResult",
                ScriptObjectKind::Environment => "ScriptEnvironment",
                _ => unreachable!("no probe objects in these runs"),
            };
            let mut hasher = crate::local::owners::api_hasher(label);
            hasher.update(raw);
            hasher.finalize()
        };
        let object = ScriptObject {
            id,
            bytes: raw.len() as u64,
            origin: ScriptOrigin::Fixture,
        };
        self.objects
            .push((build::Object::Script(kind), object, raw.to_vec()));
        object
    }
}

impl build::Inputs for Objects<'_> {
    type Reader = Cursor<Vec<u8>>;

    fn check(&self, scope: build::Scope) -> Result<(), Code> {
        scope.check_pin(self.pin)
    }

    fn open(
        &mut self,
        _scope: build::Scope,
        kind: build::Object,
        id: Hash,
    ) -> nacre_work::Result<Option<Self::Reader>> {
        Ok(self.objects.iter().find_map(|(found, object, raw)| {
            (*found == kind && object.id == id).then(|| Cursor::new(raw.clone()))
        }))
    }
}

fn recipe() -> Recipe {
    Recipe {
        method: "fixture-v1".into(),
        optimizer: "none".into(),
        settings: vec![],
        seed: [0; 32],
        contributor: Origin::Script {
            builder_id: BUILDER.into(),
        },
        probes: vec![],
        data: vec![],
    }
}

fn replace(tensor: u64, axes: Vec<Span>, recipe: Recipe) -> EditPayload {
    let cells = axes
        .iter()
        .map(|span| (span.hi - span.lo) as usize)
        .product();
    EditPayload {
        kind: Kind::Replace,
        rebase: false,
        operations: vec![Op::Replace {
            dst: EditRegion {
                tensor_id: tensor,
                slot: None,
                axes,
            },
            values: vec![1.0f32.to_bits(); cells],
        }],
        recipe,
    }
}

/// Complete one script build through the daemon's own job store, as the
/// isolated contributor owner does when its approved run finishes. The
/// recorded recipe is the public run record.
struct Run<'a> {
    byte: u8,
    grant: GrantId,
    requests: u32,
    payload: &'a EditPayload,
    recorded: Recipe,
    data: Option<&'a [u8]>,
}

fn build(reads: &Reads, principal: &str, run: Run<'_>) -> Result<serde_json::Value, String> {
    let model = reads.data.join("model");
    reads
        .admission
        .update(|_, node| build_on(node, &model, principal, run))
        .unwrap()
}

/// The same import on a Node opened without a listener, before a daemon
/// takes the writer lock.
fn build_on(
    node: &mut Node,
    model: &Path,
    principal: &str,
    run: Run<'_>,
) -> Result<serde_json::Value, String> {
    let Run {
        byte,
        grant,
        requests,
        payload,
        recorded,
        data,
    } = run;
    let Node(chain, _, _, _, _, _, _, jobs, ..) = node;
    let pin = chain.read(Select::Head).unwrap();
    let release = pin.release();
    let version = nacre_store::Store::open(model)
        .unwrap()
        .pin(&release, |_| Ok(()))
        .unwrap();
    let raw = payload
        .encode(&pin.edit_limits())
        .map_err(|error| format!("{error:?}"))?;
    let at = pin.at();
    let binding = JobBinding {
        id: [byte; 32],
        net: Net::new(at.network, at.fork).unwrap(),
        grant: Some(grant),
        hosting: Hosting::Standalone,
    };
    let caps = Caps {
        requests,
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };
    jobs.start(binding, principal, &pin, caps, raw.len() as u64)
        .unwrap();
    let key = blake3::derive_key("nacre/local/job-principal/v1", principal.as_bytes());
    let scope = build::Scope::new(binding, key, &pin).unwrap();
    let mut inputs = Objects {
        pin: &pin,
        objects: Vec::new(),
    };
    let data: Vec<_> = data
        .into_iter()
        .map(|raw| inputs.insert(ScriptObjectKind::Data, raw))
        .collect();
    let order = (0..data.len() as u64).map(ScriptStep::Data).collect();
    let program = ScriptRecord {
        release,
        revision: pin.snapshot().revision,
        origin: ScriptOrigin::Fixture,
        program: inputs.insert(ScriptObjectKind::Program, b"inert program"),
        environment: inputs.insert(ScriptObjectKind::Environment, b"inert environment"),
        recipe: recorded,
        data,
        probes: Vec::new(),
        order,
    };
    let output = ScriptOutput {
        result: inputs.insert(ScriptObjectKind::Result, b"inert result"),
        payload: inputs.insert(ScriptObjectKind::Payload, &raw),
    };
    let mut importer = build::Build::new(
        scope,
        &pin,
        build::Approval::Script {
            version: &version,
            program: &program,
            intended: output,
        },
    )
    .map_err(|code| code.as_str().to_owned())?;
    let mut store = build::JobStore {
        jobs,
        node: chain,
        principal,
        inputs: &mut inputs,
    };
    importer
        .complete(
            scope,
            build::Completion::Script {
                scope,
                report: runner::Report {
                    cause: runner::Cause::Complete,
                    reached: runner::Resources::default(),
                    elapsed: Duration::ZERO,
                    cleanup_pending: false,
                },
                record: &program,
                output,
            },
            build::Allowance::Script(&mut ScriptAllowance {
                log_bytes: u128::MAX,
                storage_bytes: u128::MAX,
                reread_bytes: u128::MAX,
                hash_bytes: u128::MAX,
                opens: u128::MAX,
            }),
            &mut store,
        )
        .map_err(|error| format!("{error:?}"))?;
    Ok(json!({"type":"EditPayload","bytes":raw.len().to_string(),
              "id":hex(h(HashContext::EditPayload, &raw))}))
}

/// Admit a check, run the worker once and return the job's final status.
async fn check(reads: &Reads, handle: &str, payload: &serde_json::Value) -> serde_json::Value {
    let input = json!({"source":{"head":true},"payload":payload});
    let reply = reads.post_as(handle, "work/check-local", input).await;
    if reply["ok"] != true {
        return reply;
    }
    let job = reply["data"]["job_id"].as_str().unwrap().to_owned();
    let queued = reads
        .post_as(handle, "jobs/status", json!({"job_id":job}))
        .await;
    assert_eq!(queued["data"]["state"], "queued", "{queued}");
    let admission = Arc::clone(&reads.admission);
    // A refused check fails its job. The status below reports the code.
    let _ = tokio::task::spawn_blocking(move || Checks::run_next(&admission))
        .await
        .unwrap()
        .expect("one queued check");
    let status = reads
        .post_as(handle, "jobs/status", json!({"job_id":job}))
        .await;
    json!({"job":job,"status":status["data"]})
}

/// Read the Verdict behind a completed check through jobs/read.
async fn verdict(reads: &Reads, handle: &str, status: &serde_json::Value) -> serde_json::Value {
    let read = |id: String| async move {
        let reply = reads
            .post_as(
                handle,
                "jobs/read",
                json!({"id":id,"offset":"0","length":4096}),
            )
            .await;
        URL_SAFE_NO_PAD
            .decode(reply["data"].as_str().unwrap_or_else(|| panic!("{reply}")))
            .unwrap()
    };
    let artifact = read(status["result"]["id"].as_str().unwrap().to_owned()).await;
    let artifact: serde_json::Value = serde_json::from_slice(&artifact).unwrap();
    assert_eq!(artifact["kind"], "Verdict", "{artifact}");
    let raw = read(artifact["digest"].as_str().unwrap().to_owned()).await;
    serde_json::from_slice(&raw).unwrap()
}

/// Stage verified build results in a test network fixture root before its daemon
/// starts. Each principal gets the same one-cell edit. The first also gets a
/// region one row over and an edit of a tensor past this layout. The
/// reference of an edit whose run record disagrees with its recipe has no
/// build result anywhere.
pub(in crate::local) fn stage(root: &Path, principals: &[&str]) -> serde_json::Value {
    let data = root.join("data");
    let config = Root::test_approved(&root.join("account").join(".nacre"));
    let launcher = Launcher::from_config(&config, &data).unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, _lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let mut journal = Journal::open(launcher.root(RootKind::Data).unwrap()).unwrap();
    journal.register_grant(GRANT).unwrap();
    let (manifest, limits) = {
        let pin = node.0.read(Select::Head).unwrap();
        (pin.manifest().unwrap(), pin.edit_limits())
    };
    let (tensor, rows) = manifest
        .tensors()
        .iter()
        .enumerate()
        .find(|(_, tensor)| tensor.shape().len() == 2)
        .map(|(ordinal, tensor)| (ordinal as u64, u32::try_from(tensor.shape()[0]).unwrap()))
        .unwrap();
    let model = data.join("model");
    let cell = replace(tensor, vec![Span { lo: 0, hi: 1 }; 2], recipe());
    let mut valid = serde_json::Value::Null;
    for (index, principal) in principals.iter().enumerate() {
        let staged = Run {
            requests: 64,
            ..run(10 + index as u8, &cell)
        };
        valid = build_on(&mut node, &model, principal, staged).unwrap();
    }
    let over = replace(
        tensor,
        vec![
            Span {
                lo: 0,
                hi: rows + 1,
            },
            Span { lo: 0, hi: 1 },
        ],
        recipe(),
    );
    let over = build_on(&mut node, &model, principals[0], run(20, &over)).unwrap();
    let stale = replace(
        manifest.tensors().len() as u64,
        vec![Span { lo: 0, hi: 1 }; 2],
        recipe(),
    );
    let stale = build_on(&mut node, &model, principals[0], run(22, &stale)).unwrap();
    let mut recorded = recipe();
    recorded.optimizer = "sgd".into();
    let edit = replace(
        tensor,
        vec![Span { lo: 1, hi: 2 }, Span { lo: 0, hi: 1 }],
        recipe(),
    );
    let refused = Run {
        recorded,
        ..run(21, &edit)
    };
    let refused = build_on(&mut node, &model, principals[0], refused).unwrap_err();
    assert!(refused.contains("script payload recipe"), "{refused}");
    let raw = edit.encode(&limits).unwrap();
    let unbuilt = json!({"type":"EditPayload","bytes":raw.len().to_string(),
                         "id":hex(h(HashContext::EditPayload, &raw))});
    json!({"valid":valid,"over":over,"stale":stale,"unbuilt":unbuilt})
}

fn run(byte: u8, payload: &EditPayload) -> Run<'_> {
    Run {
        byte,
        grant: GRANT,
        requests: 8,
        payload,
        recorded: recipe(),
        data: None,
    }
}

fn private_text(value: &serde_json::Value) {
    let text = value.to_string();
    for private in [
        BUILDER,
        LOCATOR,
        "fixture-v1",
        "inert program",
        "inert result",
    ] {
        assert!(!text.contains(private), "{private} in {text}");
    }
}

#[tokio::test]
async fn cancelled_local_check_exits_before_reading_model() {
    cancelled_local_check(false).await;
}

#[tokio::test]
async fn paused_local_check_persists_cancellation() {
    cancelled_local_check(true).await;
}

async fn cancelled_local_check(pause_training: bool) {
    let reads = serve(
        2,
        &[
            (
                "operator",
                "cli",
                &["jobs/cancel", "jobs/status", "work/check-local"],
            ),
            ("assistant", "mcp", &["chain/head"]),
        ],
        false,
    )
    .await;
    reads.admission.register_grant(GRANT).unwrap();
    let (release, tensor) = reads
        .admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let ordinal = pin
                .manifest()
                .unwrap()
                .tensors()
                .iter()
                .position(|tensor| tensor.shape().len() == 2)
                .unwrap();
            (pin.release(), ordinal as u64)
        })
        .unwrap();
    let edit = replace(tensor, vec![Span { lo: 0, hi: 1 }; 2], recipe());
    let payload = build(&reads, "operator", run(1, &edit)).unwrap();
    let queued = reads
        .data(
            "work/check-local",
            json!({"source":{"head":true},"payload":payload}),
        )
        .await;
    let id = &queued["job_id"];
    if pause_training {
        reads
            .admission
            .update(|_, node| {
                let contributor = node.2.create_dir("contributor").unwrap();
                private::replace(&contributor, "control.json", br#"{"run":false}"#).unwrap();
            })
            .unwrap();
    } else {
        assert_eq!(
            reads.data("jobs/cancel", json!({"job_id":id})).await["accepted"],
            true
        );
    }
    let store = nacre_store::Store::open(reads.data.join("model")).unwrap();
    fs::remove_file(store.manifest_path(release.point.model)).unwrap();

    assert_eq!(
        Checks::run_next(&reads.admission),
        Some(Err(Code::Cancelled))
    );
    let status = reads.data("jobs/status", json!({"job_id":id})).await;
    assert_eq!(status["state"], "cancelled");
    if pause_training {
        reads
            .admission
            .update(|_, node| {
                let contributor = node.2.open_dir("contributor").unwrap();
                private::replace(&contributor, "control.json", br#"{"run":true}"#).unwrap();
            })
            .unwrap();
        assert!(Checks::run_next(&reads.admission).is_none());
        let status = reads.data("jobs/status", json!({"job_id":id})).await;
        assert_eq!(status["state"], "cancelled");
    }
}

#[tokio::test]
async fn node_checks_its_own_build_result() {
    let reads = serve(
        2,
        &[
            ("operator", "cli", SCOPE),
            ("assistant", "mcp", &["chain/head"]),
            ("reviewer", "mcp", SCOPE),
        ],
        false,
    )
    .await;
    let (alice, denied, bob) = (&reads.handles[0], &reads.handles[1], &reads.handles[2]);
    for grant in [GRANT, CEILING] {
        reads.admission.register_grant(grant).unwrap();
    }
    let (manifest, limits) = reads
        .admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            (pin.manifest().unwrap(), pin.edit_limits())
        })
        .unwrap();
    let (tensor, shape) = manifest
        .tensors()
        .iter()
        .enumerate()
        .find(|(_, tensor)| tensor.shape().len() == 2)
        .map(|(ordinal, tensor)| (ordinal as u64, tensor.shape().to_vec()))
        .unwrap();
    let row = |lo| vec![Span { lo, hi: lo + 1 }, Span { lo: 0, hi: 1 }];
    let start = |payload: &serde_json::Value| json!({"source":{"head":true},"payload":payload});

    // The verified build result goes straight to the check on this node.
    let edit = replace(tensor, row(0), recipe());
    let payload = build(&reads, "operator", run(1, &edit)).unwrap();
    reads
        .admission
        .update(|_, node| {
            let contributor = node.2.create_dir("contributor").unwrap();
            private::replace(
                &contributor,
                "control.json",
                br#"{"max_memory_gb":0.000001}"#,
            )
            .unwrap();
        })
        .unwrap();
    let short = check(&reads, alice, &payload).await;
    assert_eq!(short["status"]["state"], "failed", "{short}");
    assert_eq!(short["status"]["error"], "limit-exceeded", "{short}");
    assert!(short["status"]["result"].is_null(), "{short}");
    let bytes = payload["bytes"].as_str().unwrap().parse::<u64>().unwrap();
    let decode = crate::local::jobs::resources::edit_decode_memory(bytes, &limits).unwrap();
    reads
        .admission
        .update(|_, node| {
            let expected = format!("requires {} bytes of workspace", bytes + decode);
            let sees_shortfall = |principal| {
                let (logs, _) = node.16.logs(Some(principal), 32, None).unwrap();
                logs.iter().any(|entry| {
                    entry
                        .get("text")
                        .and_then(Value::as_str)
                        .is_some_and(|text| text.contains(&expected))
                })
            };
            assert!(sees_shortfall(crate::local::jobs::principal_key(
                "operator"
            )));
            assert!(!sees_shortfall(crate::local::jobs::principal_key(
                "reviewer"
            )));
            let contributor = node.2.open_dir("contributor").unwrap();
            private::replace(&contributor, "control.json", b"{}").unwrap();
        })
        .unwrap();
    let ran = check(&reads, alice, &payload).await;
    assert_eq!(ran["status"]["state"], "complete", "{ran}");
    assert_eq!(ran["status"]["result"]["type"], "Artifact");
    let checked = verdict(&reads, alice, &ran["status"]).await;
    assert_eq!(checked["valid"], true, "{checked}");
    assert_eq!(checked["at"], ran["status"]["at"]);
    let detail = checked["detail"].as_str().unwrap();
    assert!(detail.starts_with("Private application verified. Payload bytes "));
    assert_eq!(
        checked.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["at", "detail", "valid"]
    );
    private_text(&ran);
    private_text(&checked);

    // Only the build's own principal can hand it to a check, also after the
    // person approves the other principal's MCP request (spec 16, Admission
    // and launch).
    let foreign = super::harness::request_as_mcp(
        &reads.admission,
        "/v1/work/check-local",
        bob,
        start(&payload).to_string().as_bytes(),
    )
    .await;
    assert_eq!(foreign["error"]["code"], "not-found", "{foreign}");
    let outside = reads
        .post_as(denied, "work/check-local", start(&payload))
        .await;
    assert_eq!(outside["error"]["code"], "permission-denied", "{outside}");

    // Stale layout and one unit over: the build imports, the check refuses.
    let stale = replace(manifest.tensors().len() as u64, row(0), recipe());
    let rows = u32::try_from(shape[0]).unwrap();
    let over = replace(
        tensor,
        vec![
            Span {
                lo: 0,
                hi: rows + 1,
            },
            Span { lo: 0, hi: 1 },
        ],
        recipe(),
    );
    for (byte, edit, detail) in [(2, &stale, "tensor ordinal"), (3, &over, "region shape")] {
        let payload = build(&reads, "operator", run(byte, edit)).unwrap();
        let ran = check(&reads, alice, &payload).await;
        assert_eq!(ran["status"]["state"], "complete", "{detail}: {ran}");
        let refused = verdict(&reads, alice, &ran["status"]).await;
        assert_eq!(refused["valid"], false, "{refused}");
        assert_eq!(refused["detail"], detail);
        private_text(&refused);
    }

    // One request over the build grant's ceiling.
    let edit = replace(tensor, row(1), recipe());
    let ceiling = Run {
        grant: CEILING,
        requests: 1,
        ..run(4, &edit)
    };
    let payload = build(&reads, "operator", ceiling).unwrap();
    let ran = check(&reads, alice, &payload).await;
    assert_eq!(ran["status"]["state"], "complete", "{ran}");
    let again = check(&reads, alice, &payload).await;
    assert_eq!(again["error"]["code"], "limit-exceeded", "{again}");

    // Inconsistent public run record evidence: the recorded run is not the payload recipe.
    // The importer refuses, so the check finds no build result.
    let mut recorded = recipe();
    recorded.optimizer = "sgd".into();
    let edit = replace(tensor, row(2), recipe());
    let inconsistent = Run {
        recorded,
        ..run(5, &edit)
    };
    let refused = build(&reads, "operator", inconsistent).unwrap_err();
    assert!(refused.contains("script payload recipe"), "{refused}");
    let raw = edit.encode(&limits).unwrap();
    let named = json!({"type":"EditPayload","bytes":raw.len().to_string(),
                       "id":hex(h(HashContext::EditPayload, &raw))});
    let unbuilt = reads
        .post_as(alice, "work/check-local", start(&named))
        .await;
    assert_eq!(unbuilt["error"]["code"], "not-found", "{unbuilt}");

    // A recipe data input needs a review owner. The standalone node refuses
    // it as a missing private input, and its locator never leaves the run.
    let corpus = b"private fixture corpus";
    let mut private = recipe();
    private.data = vec![DataRef {
        content_hash: nacre_edit::recipe_input_hash(corpus, &limits).unwrap(),
        license: "CC0-1.0".into(),
        locator: Some(LOCATOR.into()),
    }];
    let edit = replace(tensor, row(3), private.clone());
    let with_data = Run {
        recorded: private,
        data: Some(corpus),
        ..run(6, &edit)
    };
    let payload = build(&reads, "operator", with_data).unwrap();
    let ran = check(&reads, alice, &payload).await;
    assert_eq!(ran["status"]["state"], "failed", "{ran}");
    assert_eq!(ran["status"]["error"], "permission-denied", "{ran}");
    private_text(&ran);
}
