use super::*;
use crate::local::source::install::{DIRECTORY, Models};
use nacre_store::{Release, Store};

const OPERATIONS: [&str; 6] = [
    "jobs/cancel",
    "jobs/read",
    "jobs/status",
    "model/pull",
    "model/update",
    "model/verify",
];

pub(super) async fn fixture_with_model_grants(
    operations: &[&str],
) -> (TempTree, Admission<Node>, String, String, Release) {
    let (tree, mut launcher) = fixture();
    if operations.contains(&"model/export") {
        let export = tree.0.join("export");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;

            fs::DirBuilder::new().mode(0o700).create(&export).unwrap();
        }
        #[cfg(windows)]
        nacre_host::windows::files::Directory::open(&tree.0)
            .unwrap()
            .create_private_child(&nacre_host::windows::files::Name::text("export").unwrap())
            .unwrap();
        private::replace(
            launcher.config(),
            "approvals.json",
            json!({"version":1,"data":launcher.data_path(),"export":export})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        launcher = Launcher::from_config(launcher.config(), launcher.data_path()).unwrap();
    }

    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    let config = launcher.config();
    let data = launcher.root(RootKind::Data).unwrap();
    let (definition, ..) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&definition.genesis);
    let at = trial_archive::publish(path, &bundle, nacre_replay::Stage::MainOne, 1..=1);
    let grants = ["cli", "mcp"].map(|client| {
        json!({"principal":"model-operator","client":client,"network":at.network,
               "fork":at.fork,"operations":operations})
    });
    private::replace(
        config,
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    let (admission, cli, mcp, release) = model_admission(&launcher, operations, at).await;
    (tree, admission, cli, mcp, release)
}

fn reopen(tree: &TempTree) -> Launcher {
    Launcher::from_config(
        &Root::test_approved(&tree.0.join("config")),
        &tree.0.join("data"),
    )
    .unwrap()
}

async fn model_admission(
    launcher: &Launcher,
    operations: &[&str],
    at: At,
) -> (Admission<Node>, String, String, Release) {
    let data = launcher.root(RootKind::Data).unwrap();
    let config = launcher.config();
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(launcher, &options, &Headroom(u128::MAX)).unwrap();
    let release = node.0.read(Select::Head).unwrap().release();
    let net = Net::new(at.network, at.fork).unwrap();
    let auth = Auth::start_locked(data, config.clone(), net, lock).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let bootstrap = launcher.bootstrap_token().unwrap();
    let mut handles = Vec::new();
    for client in ["cli", "mcp"] {
        let reply = request(
            &admission,
            "/v1/auth/attach",
            &bootstrap,
            json!({
                "principal":"model-operator","client":client,"network":at.network,
                "fork":at.fork,"operations":operations,"seconds":3600
            })
            .to_string()
            .as_bytes(),
        )
        .await;
        handles.push(
            reply["data"]["handle"]
                .as_str()
                .expect("scoped model handle")
                .to_owned(),
        );
    }
    let mcp = handles.pop().unwrap();
    (admission, handles.pop().unwrap(), mcp, release)
}

/// A request with `handle`. Each request of the MCP handle is refused first
/// and then carries the person's one-use decision for exactly that request:
/// MCP needs one outside the unattended read allowlist (spec 16, Admission
/// and launch).
async fn call(
    admission: &Admission<Node>,
    handle: &str,
    operation: &str,
    body: serde_json::Value,
) -> serde_json::Value {
    let path = format!("/v1/{operation}");
    let body = body.to_string();
    let client = admission
        .update(|auth, _| auth.bearer_invoker(handle).map(|(_, client)| client))
        .unwrap();
    if client == Ok(Client::Mcp) {
        super::harness::request_as_mcp(admission, &path, handle, body.as_bytes()).await
    } else {
        request(admission, &path, handle, body.as_bytes()).await
    }
}

async fn result(
    admission: &Admission<Node>,
    handle: &str,
    job: serde_json::Value,
    kind: &str,
) -> Vec<u8> {
    assert_eq!(job["ok"], true, "{job}");
    assert_eq!(Models::run_next(admission), Some(Ok(())));
    finished_result(admission, handle, &job, kind).await
}

async fn finished_result(
    admission: &Admission<Node>,
    handle: &str,
    job: &serde_json::Value,
    kind: &str,
) -> Vec<u8> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let id = &job["data"]["job_id"];
    let status = call(admission, handle, "jobs/status", json!({"job_id":id})).await;
    assert_eq!(status["data"]["state"], "complete", "{status}");
    let descriptor = &status["data"]["result"];
    assert_eq!(descriptor["type"], "Artifact");
    let raw = call(
        admission,
        handle,
        "jobs/read",
        json!({
            "id":descriptor["id"],"offset":"0","length":4096
        }),
    )
    .await;
    let raw = URL_SAFE_NO_PAD
        .decode(raw["data"].as_str().unwrap())
        .unwrap();
    let descriptor: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(descriptor["kind"], kind);
    let bytes = descriptor["bytes"]
        .as_str()
        .unwrap()
        .parse::<u32>()
        .unwrap();
    let raw = call(
        admission,
        handle,
        "jobs/read",
        json!({
            "id":descriptor["digest"],"offset":"0","length":bytes
        }),
    )
    .await;
    let raw = URL_SAFE_NO_PAD
        .decode(raw["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(descriptor["bytes"], raw.len().to_string());
    raw
}

#[tokio::test]
async fn atomic_model() {
    let (tree, admission, cli, mcp, expected) = fixture_with_model_grants(&OPERATIONS).await;
    let path = tree.0.join("data").join(DIRECTORY);
    let source = json!({"source":{"head":true}});

    let verify = call(&admission, &mcp, "model/verify", source.clone()).await;
    let raw = result(&admission, &mcp, verify, "Verdict").await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["valid"],
        false
    );

    let pull = call(&admission, &cli, "model/pull", source.clone()).await;
    let raw = result(&admission, &cli, pull, "Release").await;
    assert_eq!(Release::decode(&raw).unwrap(), expected);
    assert_eq!(Store::open(&path).unwrap().current().unwrap(), None);

    let verify = call(&admission, &mcp, "model/verify", source).await;
    let raw = result(&admission, &mcp, verify, "Verdict").await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["valid"],
        true
    );

    // A model update is a local change. Through MCP it is refused without
    // the person's one-use decision and installs nothing. The approved
    // request runs as the attempt the person reviewed.
    let to = json!({"to":{"head":true}}).to_string();
    let refused = request(&admission, "/v1/model/update", &mcp, to.as_bytes()).await;
    assert_eq!(refused["error"]["code"], "human-action-required");
    assert_eq!(Store::open(&path).unwrap().current().unwrap(), None);
    let update =
        super::harness::approved(&admission, "/v1/model/update", &mcp, to.as_bytes()).await;
    let raw = result(&admission, &mcp, update, "Release").await;
    assert_eq!(Release::decode(&raw).unwrap(), expected);
    assert_eq!(
        Store::open(path).unwrap().current().unwrap(),
        Some(expected)
    );
}

#[tokio::test]
async fn model_update_reserves_output_before_switch_and_recovers_published_pointer() {
    let (tree, admission, cli, _, old) = fixture_with_model_grants(&OPERATIONS).await;
    let path = tree.0.join("data");
    let store = Store::open(path.join(DIRECTORY)).unwrap();
    let update = || json!({"to":{"head":true}});
    let installed = call(&admission, &cli, "model/update", update()).await;
    result(&admission, &cli, installed, "Release").await;
    assert_eq!(store.current().unwrap(), Some(old));

    let target = publish_next(&admission, nacre_replay::Stage::MainOne, 2..=2);
    assert_ne!(target, old);
    let refused = call(&admission, &cli, "model/update", update()).await;
    let id = &refused["data"]["job_id"];
    assert_eq!(
        Jobs::with_test_disk(2, 1, || Models::run_next(&admission)),
        Some(Err(Code::LimitExceeded))
    );
    let failed = call(&admission, &cli, "jobs/status", json!({"job_id":id})).await;
    assert_eq!(failed["data"]["state"], "failed", "{failed}");
    assert_eq!(store.current().unwrap(), Some(old));

    let queued = call(&admission, &cli, "model/update", update()).await;
    let id = &queued["data"]["job_id"];
    let job = *blake3::Hash::from_hex(id.as_str().unwrap())
        .unwrap()
        .as_bytes();
    let source = Store::open(path.join("model")).unwrap();
    let manifest = source.read_manifest(target.point.model).unwrap();
    let prepared = store
        .prepare_release(
            target,
            &manifest,
            |digest, length| source.transfer_chunk(digest, length),
            |_| Ok(()),
        )
        .unwrap();
    let actor = "model-operator";
    admission
        .update(|_, node| {
            node.7.begin(actor, job).unwrap();
            node.7.interrupt_model_update = true;
            assert_eq!(
                node.7
                    .finish_model_update(actor, job, &node.0, &target, prepared),
                Err(Code::Unavailable)
            );
            assert_eq!(node.7.cancel(actor, job), Ok(false));
        })
        .unwrap();
    assert_eq!(store.current().unwrap(), Some(target));
    drop(admission);

    let (reopened, cli, _, _) = model_admission(&reopen(&tree), &OPERATIONS, target.into()).await;
    let raw = finished_result(&reopened, &cli, &queued, "Release").await;
    assert_eq!(Release::decode(&raw).unwrap(), target);
    assert_eq!(store.current().unwrap(), Some(target));
}

/// The release reaches the host publication point, then saving
/// Complete fails. The worker finds the published object by its ID and
/// completes the job with its result kept, instead of failing it.
#[tokio::test]
async fn publication_after_a_failed_complete_keeps_its_result() {
    let operations = ["jobs/read", "jobs/status", "model/release"];
    let (tree, admission, cli, _, expected) = fixture_with_model_grants(&operations).await;
    admission
        .update(|_, node| {
            allow_publisher(node);
            node.7.fail_after_publication = true;
        })
        .unwrap();
    let job = call(
        &admission,
        &cli,
        "model/release",
        json!({"source":{"head":true},"publish":true}),
    )
    .await;
    assert_eq!(job["ok"], true, "{job}");
    let ran = Models::run_next(&admission);

    // The host can already consume the release under its object ID. Names
    // that start with `.` are writer state, such as the Windows writer lease.
    let publications = tree.0.join("data").join("model-publications");
    let objects = || {
        fs::read_dir(&publications)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
            .map(|entry| entry.path())
            .collect::<Vec<_>>()
    };
    let published: Vec<_> = objects()
        .iter()
        .map(|path| fs::read(path).unwrap())
        .collect();
    let [published] = published.as_slice() else {
        panic!("expected one publication");
    };
    let release = Release::decode(published).unwrap();
    assert_eq!(release, expected);
    assert!(
        publications
            .join(blake3::Hash::from_bytes(release.id()).to_hex().as_str())
            .exists()
    );
    // The job reports the same bytes as its kept result.
    assert_eq!(
        &finished_result(&admission, &cli, &job, "Release").await,
        published
    );
    assert_eq!(ran, Some(Ok(())));

    // A job that fails before its own host write leaves no object there,
    // so it fails as before.
    let next = publish_next(&admission, nacre_replay::Stage::MainOne, 2..=2);
    let job = call(
        &admission,
        &cli,
        "model/release",
        json!({"source":{"head":true},"publish":true}),
    )
    .await;
    assert_eq!(job["ok"], true, "{job}");
    admission
        .update(|_, node| node.7.interrupt_before_complete())
        .unwrap();
    assert_eq!(Models::run_next(&admission), Some(Err(Code::Unavailable)));
    let status = call(
        &admission,
        &cli,
        "jobs/status",
        json!({"job_id":job["data"]["job_id"]}),
    )
    .await;
    assert_eq!(status["data"]["state"], "failed", "{status}");
    assert!(
        !publications
            .join(blake3::Hash::from_bytes(next.id()).to_hex().as_str())
            .exists()
    );
    assert_eq!(objects().len(), 1);
}

/// Let the fixture principal publish releases on the head's network.
fn allow_publisher(node: &Node) {
    let at = node.checked_head().unwrap();
    let policy = json!({"version":1,"publishers":[{"principal":"model-operator",
        "client":"cli","network":at.network,"fork":at.fork}]});
    private::replace(
        &node.2,
        "model-publishers.json",
        policy.to_string().as_bytes(),
    )
    .unwrap();
}

async fn publish_release(admission: &Admission<Node>, cli: &str) -> serde_json::Value {
    let job = call(
        admission,
        cli,
        "model/release",
        json!({"source":{"head":true},"publish":true}),
    )
    .await;
    assert_eq!(job["ok"], true, "{job}");
    job
}

async fn job_state(
    admission: &Admission<Node>,
    cli: &str,
    job: &serde_json::Value,
) -> serde_json::Value {
    let status = call(
        admission,
        cli,
        "jobs/status",
        json!({"job_id":job["data"]["job_id"]}),
    )
    .await;
    status["data"]["state"].clone()
}

fn job_id(job: &serde_json::Value) -> Hash {
    let id = job["data"]["job_id"].as_str().unwrap();
    *blake3::Hash::from_hex(id).unwrap().as_bytes()
}

/// Another publisher already installed the same release at the host
/// publication point, and this job's descriptor install fails after its
/// Prepared record. The host is checked on its own, so the job keeps that
/// record and its page and pauses instead of failing.
#[tokio::test]
async fn publication_missing_its_descriptor_pauses_when_the_host_holds_it() {
    let operations = ["jobs/read", "jobs/status", "model/release"];
    let (tree, admission, cli, _, expected) = fixture_with_model_grants(&operations).await;
    let name = blake3::Hash::from_bytes(expected.id()).to_hex();
    admission
        .update(|_, node| {
            allow_publisher(node);
            let host = node.2.model_publications().unwrap();
            private::replace(&host, name.as_str(), &expected.encode()).unwrap();
            node.7.fail_before_descriptor = true;
        })
        .unwrap();
    let job = publish_release(&admission, &cli).await;
    assert_eq!(Models::run_next(&admission), Some(Err(Code::Unavailable)));

    assert_eq!(job_state(&admission, &cli, &job).await, "paused");
    let copies = admission
        .update(|_, node| node.7.prepared_copies("model-operator", job_id(&job)))
        .unwrap();
    assert_eq!(copies, Some([true, false]));
    let host = tree
        .0
        .join("data")
        .join("model-publications")
        .join(name.as_str());
    assert_eq!(fs::read(host).unwrap(), expected.encode());
}

/// The volume fills once the release reached the host, so
/// neither Complete nor the pause can be saved and the worker exits. The
/// job is still reported paused, also after its index is reloaded. Worker
/// passes retry the pause with doubling gaps and save it once space returns.
#[tokio::test]
async fn publication_stays_paused_when_the_volume_fills_after_the_host_write() {
    let operations = ["jobs/read", "jobs/status", "model/release"];
    let (tree, admission, cli, _, expected) = fixture_with_model_grants(&operations).await;
    admission
        .update(|_, node| {
            allow_publisher(node);
            node.7.fill_after_publication = true;
        })
        .unwrap();
    let job = publish_release(&admission, &cli).await;
    assert_eq!(Models::run_next(&admission), Some(Err(Code::LimitExceeded)));
    let name = blake3::Hash::from_bytes(expected.id()).to_hex();
    assert!(
        tree.0
            .join("data")
            .join("model-publications")
            .join(name.as_str())
            .exists()
    );
    let attempts = || admission.update(|_, node| node.7.pause_attempts()).unwrap();
    let reload = || admission.update(|_, node| node.7.drop_index()).unwrap();

    assert_eq!(job_state(&admission, &cli, &job).await, "paused");
    assert_eq!(attempts(), [1]);
    // The reloaded Prepared record still names this session.
    reload();
    assert_eq!(job_state(&admission, &cli, &job).await, "paused");

    // While the volume stays full, passes 1 and 3 retry and fail.
    for expected in [2, 2, 3] {
        assert_eq!(Models::run_next(&admission), None);
        assert_eq!(attempts(), [expected]);
    }
    reload();
    assert_eq!(job_state(&admission, &cli, &job).await, "paused");

    // Space returns. The next retry, four passes later, saves the pause.
    Jobs::free_test_disk();
    for _ in 0..3 {
        assert_eq!(Models::run_next(&admission), None);
        assert_eq!(attempts(), [3]);
    }
    assert_eq!(Models::run_next(&admission), None);
    assert!(attempts().is_empty());
    reload();
    assert_eq!(job_state(&admission, &cli, &job).await, "paused");
    let copies = admission
        .update(|_, node| node.7.prepared_copies("model-operator", job_id(&job)))
        .unwrap();
    assert_eq!(copies, Some([true, true]));
}

#[tokio::test]
async fn follow_repairs_missing_current_manifest_after_restart() {
    use crate::local::source::install::follow;

    let operations = [
        "jobs/read",
        "jobs/status",
        "model/follow",
        "model/update",
        "model/verify",
    ];
    let (tree, admission, cli, _, release) = fixture_with_model_grants(&operations).await;
    let update = call(
        &admission,
        &cli,
        "model/update",
        json!({"to":{"head":true}}),
    )
    .await;
    result(&admission, &cli, update, "Release").await;
    drop(admission);

    let store = Store::open(tree.0.join("data").join(DIRECTORY)).unwrap();
    fs::remove_file(store.manifest_path(release.point.model)).unwrap();
    assert_eq!(store.current().unwrap(), Some(release));
    assert!(store.pin(&release, |_| Ok(())).is_err());
    let (admission, cli, _, _) = model_admission(&reopen(&tree), &operations, release.into()).await;

    let job = call(&admission, &cli, "model/follow", json!({"head":true})).await;
    assert_eq!(job["ok"], true, "{job}");
    assert_eq!(follow::step(&admission), Some(Ok(())));
    assert_eq!(*store.pin(&release, |_| Ok(())).unwrap().release(), release);
    assert_eq!(store.current().unwrap(), Some(release));
}

pub(super) fn publish_next(
    admission: &Admission<Node>,
    stage: nacre_replay::Stage,
    heights: std::ops::RangeInclusive<u64>,
) -> Release {
    use nacre_order::node::BlockInput;

    let traces = trial_archive::traces();
    let bytes = |kind, id| traces.get(stage, kind, &id).unwrap().wire().to_vec();
    admission
        .update(|_, node| {
            for height in heights {
                let block = traces.block(stage, height).unwrap();
                let payloads = block.summary["inputs"]["payloads"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|id| {
                        let id = nacre_replay::parse_hash(id.as_str().unwrap()).unwrap();
                        (id, bytes("EditPayload", id))
                    })
                    .collect();
                assert_eq!(
                    node.0
                        .stage(BlockInput {
                            header: bytes("BlockHeader", block.id),
                            body: bytes("BlockBody", block.body),
                            payloads,
                        })
                        .unwrap(),
                    block.id
                );
            }
            node.0.follow([]).unwrap();
            node.0.read(Select::Head).unwrap().release()
        })
        .unwrap()
}

#[tokio::test]
async fn follow_reorg() {
    use crate::local::source::install::follow;
    use nacre_replay::Stage;

    let operations = [
        "jobs/cancel",
        "jobs/read",
        "jobs/status",
        "model/follow",
        "model/pull",
        "model/update",
        "model/verify",
    ];
    let (tree, admission, cli, mcp, first) = fixture_with_model_grants(&operations).await;
    let path = tree.0.join("data").join(DIRECTORY);
    for invalid in [
        json!({}),
        json!({"head":false}),
        json!({"every":"0"}),
        json!({"gain":"0"}),
        json!({"gain":"1","every":"1"}),
        json!({"head":true,"every":"1"}),
    ] {
        let reply = call(&admission, &cli, "model/follow", invalid).await;
        assert_eq!(reply["error"]["code"], "invalid-argument");
    }

    let job = call(&admission, &cli, "model/follow", json!({"gain":"1"})).await;
    assert_eq!(job["ok"], true, "{}", job["error"]["code"]);
    let id = &job["data"]["job_id"];
    assert_eq!(follow::step(&admission), Some(Ok(())));
    let store = Store::open(path).unwrap();
    let genesis = store.current().unwrap().unwrap();
    assert_eq!(genesis.point.height, 0);
    assert_eq!(first.point.model, genesis.point.model);

    let old = publish_next(&admission, Stage::MainOne, 2..=18);
    assert_ne!(old.point.model, genesis.point.model);
    assert_eq!(follow::step(&admission), Some(Ok(())));
    assert_eq!(store.current().unwrap(), Some(old));
    let reader = store.pin(&old, |_| Ok(())).unwrap();
    let base = store.pin(&genesis, |_| Ok(())).unwrap();
    let (&digest, &elements) = reader
        .manifest()
        .fields()
        .iter()
        .find(|(digest, _)| !base.manifest().fields().contains_key(*digest))
        .unwrap();
    let before = reader.store().read_field(digest, elements).unwrap();

    let replacement = publish_next(&admission, Stage::Retry, 18..=20);
    assert_ne!(replacement, old);
    assert_eq!(follow::step(&admission), Some(Ok(())));
    let ancestor = admission
        .update(|_, node| {
            node.0
                .read(Select::Head)
                .unwrap()
                .common_release(old)
                .unwrap()
        })
        .unwrap();
    assert_eq!(ancestor.point.height, 17);
    assert_eq!(store.current().unwrap(), Some(ancestor));
    assert_eq!(*reader.release(), old);
    assert_eq!(reader.store().read_field(digest, elements).unwrap(), before);
    let status = call(&admission, &mcp, "jobs/status", json!({"job_id":id})).await;
    assert_eq!(status["data"]["state"], "running");
    // Cancelling and starting a follow job are local changes. Through MCP
    // `call` shows the refusal without the person's one-use decision, then
    // runs each approved request as the attempt the person reviewed.
    let cancelled = call(&admission, &mcp, "jobs/cancel", json!({"job_id":id})).await;
    assert_eq!(cancelled["data"]["accepted"], true, "{cancelled}");
    let status = call(&admission, &cli, "jobs/status", json!({"job_id":id})).await;
    assert_eq!(status["data"]["state"], "cancelled");

    let appended = publish_next(&admission, Stage::Retry, 21..=21);
    assert_eq!(follow::step(&admission), Some(Err(Code::Cancelled)));
    assert_eq!(store.current().unwrap(), Some(ancestor));
    assert_eq!(follow::step(&admission), None);

    let every = call(&admission, &mcp, "model/follow", json!({"every":"4"})).await;
    assert_eq!(every["ok"], true, "{}", every["error"]["code"]);
    assert_eq!(follow::step(&admission), Some(Ok(())));
    assert_eq!(store.current().unwrap(), Some(appended));
}

#[tokio::test]
async fn f32_roundtrip() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nacre_codec::Encode;
    use nacre_export::{ObjectLimit, Slice, read_index};
    use std::io::{Read, Seek, SeekFrom, Write};
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    let operations = [
        "jobs/page",
        "jobs/read",
        "jobs/status",
        "model/export",
        "model/slices-preview",
        "verify/export-file",
    ];
    let (tree, admission, cli, mcp, release) = fixture_with_model_grants(&operations).await;
    let root = tree.0.join("export");
    let settings = crate::local::owners::api_hasher("Settings").finalize();
    let options = |codec, slice: Slice, path| {
        json!({"export":{
            "source":{"head":true}, "codec":codec,
            "settings":{"id":blake3::Hash::from_bytes(settings).to_hex().to_string(), "bytes":"0", "type":"Settings"},
            "slice":URL_SAFE_NO_PAD.encode(slice.encode_to_vec()), "score":false, "path":path
        }})
    };
    for codec in ["fp8", "gguf"] {
        let reply = call(
            &admission,
            &mcp,
            "model/slices-preview",
            options(codec, Slice::Full, ""),
        )
        .await;
        assert_eq!(reply["error"]["code"], "unsupported", "{reply}");
    }
    let sliced = Slice::Experts { count: 8 };
    let preview = call(
        &admission,
        &mcp,
        "model/slices-preview",
        options("safetensors", sliced.clone(), ""),
    )
    .await;
    assert_eq!(preview["ok"], true, "{preview}");
    let page = call(
        &admission,
        &mcp,
        "jobs/page",
        json!({"job_id":preview["data"]["job_id"]}),
    )
    .await;
    assert!(
        page["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|metric| metric["name"] == "export.weight-memory")
    );
    let denied = call(
        &admission,
        &cli,
        "model/export",
        options("safetensors", Slice::Full, "../escape"),
    )
    .await;
    assert_eq!(denied["error"]["code"], "invalid-argument", "{denied}");
    for (slice, name) in [(Slice::Full, "full"), (sliced, "compact")] {
        let job = call(
            &admission,
            &cli,
            "model/export",
            options("safetensors", slice.clone(), name),
        )
        .await;
        assert_eq!(job["ok"], true, "{job}");
        assert_eq!(Exports::run_next(&admission), Some(Ok(())));
        let index = read_index(root.join(name)).unwrap();
        assert_eq!(index.release, release);
        assert_eq!(index.slice, slice);
        if slice != Slice::Full {
            assert_eq!(
                index
                    .mapping
                    .as_slice()
                    .last()
                    .unwrap()
                    .rows
                    .as_slice()
                    .len(),
                8
            );
        }
        let raw = finished_result(&admission, &mcp, &job, "ExportIndex").await;
        assert_eq!(raw, index.encode_to_vec());
        let index_ref = json!({
            "type":"ExportIndex",
            "bytes":raw.len().to_string(),
            "id":blake3::Hash::from_bytes(index.id()).to_hex().to_string()
        });
        let shard = index
            .files
            .as_slice()
            .iter()
            .find(|f| f.path.as_str().ends_with(".safetensors"))
            .unwrap();
        let path = format!("{name}/{}", shard.path.as_str());
        let verify = |path: &str| json!({"index":index_ref, "path":path});
        let job = call(&admission, &mcp, "verify/export-file", verify(&path)).await;
        assert_eq!(job["ok"], true, "{job}");
        assert_eq!(Exports::run_next(&admission), Some(Ok(())));
        let raw = finished_result(&admission, &mcp, &job, "Verdict").await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["valid"],
            true
        );
        if slice == Slice::Full {
            let store = Store::open(tree.0.join("inverse")).unwrap();
            let inverse = nacre_export::import_f32(
                root.join(name),
                &store,
                &release,
                ObjectLimit::INITIAL,
                |_| Ok(()),
            )
            .unwrap();
            assert_eq!(inverse, index);
        }
        // A file symlink needs SeCreateSymbolicLinkPrivilege on Windows.
        #[cfg(unix)]
        {
            let real = root.join(name).join("renamed-shard");
            fs::rename(root.join(&path), &real).unwrap();
            symlink("renamed-shard", root.join(&path)).unwrap();
            let job = call(&admission, &mcp, "verify/export-file", verify(&path)).await;
            assert_eq!(job["ok"], true, "{job}");
            assert_eq!(
                Exports::run_next(&admission),
                Some(Err(Code::InvalidArgument))
            );
            let status = call(
                &admission,
                &mcp,
                "jobs/status",
                json!({"job_id":job["data"]["job_id"]}),
            )
            .await;
            assert_eq!(status["data"]["error"], "invalid-argument", "{status}");
            fs::remove_file(root.join(&path)).unwrap();
            fs::rename(real, root.join(&path)).unwrap();
        }

        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join(&path))
            .unwrap();
        file.seek(SeekFrom::End(-1)).unwrap();
        let mut byte = [0];
        file.read_exact(&mut byte).unwrap();
        file.seek(SeekFrom::End(-1)).unwrap();
        file.write_all(&[byte[0] ^ 1]).unwrap();
        drop(file);
        let job = call(&admission, &mcp, "verify/export-file", verify(&path)).await;
        assert_eq!(Exports::run_next(&admission), Some(Ok(())));
        let raw = finished_result(&admission, &mcp, &job, "Verdict").await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["valid"],
            false
        );
    }
}

#[tokio::test]
async fn local_tools_daemon_generation() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nacre_codec::{Decode, Encode, Reader, VarU64};
    use nacre_scorer::{Generation, Mode, Scorer};

    let (tree, admission, cli, _, release) =
        fixture_with_model_grants(&["chat/complete", "jobs/read", "jobs/status"]).await;
    let data = tree.0.join("data");
    let tokenizer = nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap();
    let store = Store::open(data.join("model")).unwrap();
    let version = store.pin(&release, |_| Ok(())).unwrap();
    let scorer = Scorer::from_pinned(&version).unwrap();
    let messages = json!([{"role":"user","content":"Check this."}]);
    let tools = json!([{"type":"function","function":{
        "name":"nacre_node_stop","description":"An inert fixture tool","parameters":{}
    }}]);
    let prompt = tokenizer
        .encode_chat_json(
            json!({
                "messages":messages,"tools":tools,"add_generation_prompt":true
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
    let read = async |id: &serde_json::Value| {
        let reply = call(
            &admission,
            &cli,
            "jobs/read",
            json!({
                "id":id,"offset":"0","length":4096
            }),
        )
        .await;
        assert_eq!(reply["ok"], true, "{reply}");
        URL_SAFE_NO_PAD
            .decode(reply["data"].as_str().unwrap())
            .unwrap()
    };
    for mode in [Mode::Greedy, Mode::Seeded([7; 32])] {
        let started = call(
            &admission,
            &cli,
            "chat/complete",
            json!({"chat":{
                "source":{"latest":true},"messages":messages,"tools":tools,
                "mode":URL_SAFE_NO_PAD.encode(mode.encode_to_vec()),"max_tokens":1,
            }}),
        )
        .await;
        assert_eq!(started["ok"], true, "{started}");
        let id = &started["data"]["job_id"];
        assert_eq!(crate::local::chat::Chat::run_next(&admission), Some(Ok(())));
        let status = call(&admission, &cli, "jobs/status", json!({"job_id":id})).await;
        assert_eq!(status["data"]["state"], "complete", "{status}");
        let artifact: serde_json::Value =
            serde_json::from_slice(&read(&status["data"]["result"]["id"]).await).unwrap();
        assert_eq!(artifact["kind"], "Completion");
        let completion: serde_json::Value =
            serde_json::from_slice(&read(&artifact["digest"]).await).unwrap();
        assert_eq!(completion["at"], status["data"]["at"]);
        let expected = scorer.generate(&prompt, 1, mode).unwrap();
        let raw = read(&completion["generation"]["id"]).await;
        assert_eq!(Generation::decode_exact(&raw).unwrap(), expected);
        let raw = read(id).await;
        let mut reader = Reader::new(&raw);
        assert_eq!(VarU64::decode(&mut reader).unwrap().0, prompt.len() as u64);
        for id in &prompt {
            assert_eq!(u32::decode(&mut reader).unwrap(), *id);
        }
        assert_eq!(reader.remaining(), 0);
    }
}
