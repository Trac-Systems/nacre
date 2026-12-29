use std::{sync::mpsc, thread, time::Duration};

use nacre_order::node::{At, BranchSnapshot};
use nacre_replay::Stage;

use super::*;
use crate::local::{
    admit::Effect,
    journal::{AttemptId, EffectId},
    obligations::{Assignment, Enrollment, Kind, Observation, Progress},
    private::PublishStep,
    trials::deadline_value,
};

const OPENING: &[u8] = b"private exam opening";
const EXAM: [u8; 32] = [1; 32];
const EDIT: [u8; 32] = [2; 32];
const STOP_OPERATIONS: &[&str] = &["node/status", "node/stop"];

fn enrollment(id: [u8; 32], kind: Kind, at: At) -> Enrollment {
    Enrollment {
        id,
        // Distinct from `id` for any first byte, including trace commitments.
        submission: [id[0].wrapping_add(10); 32],
        kind,
        at,
    }
}

pub(super) use super::harness::{attach, daemon};

fn seed_interrupted_jobs(
    path: &Path,
    snapshot: BranchSnapshot,
    queued: Hash,
    prepared: (Hash, Hash, u64),
    grant: Hash,
) {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    use crate::local::{codec::encode_document, owners::api_hasher};

    // Seed v2 records from an earlier session to exercise interruption and
    // recovery with the publisher held by the daemon.
    let at = snapshot.head;
    assert_eq!(at.height, 0);
    let (prepared, page_id, page_bytes) = prepared;
    let hex = |id| blake3::Hash::from_bytes(id).to_hex().to_string();
    let descriptor = encode_document(
        &object([
            ("kind", Value::String("Page<Metric>".into())),
            ("at", at_value(at)),
            ("parts", Value::String("1".into())),
            ("bytes", Value::String(page_bytes.to_string())),
            ("digest", Value::String(hex(page_id))),
        ]),
        "Artifact",
    )
    .unwrap();
    let mut hash = api_hasher("Artifact");
    hash.update(&descriptor);
    let prepared_state = json!({"Prepared":{
        "descriptor":{"id":hash.finalize(),"bytes":descriptor.len()},
        "page":{"id":page_id,"bytes":page_bytes}
    }});
    let point =
        json!({"network":at.network,"fork":at.fork,"height":at.height,"block_id":at.block_id});
    let principal = blake3::derive_key("nacre/local/job-principal/v1", b"operator");
    let principal_name = hex(principal);
    let dir = path.join("local-objects/job-records").join(&principal_name);
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    for (id, state) in [(prepared, prepared_state), (queued, json!("Queued"))] {
        let body = serde_json::to_vec(&json!({
            "principal":principal, "job":{
                "id":id,"grant":grant,"hosted":false,"at":point,"genesis":at.block_id,
                "head":point,"split_id":snapshot.split_id,"revision":snapshot.revision,
                "caps":{"requests":1,"fee_cap":0,"spend_cap":0,"expiry":null},
                "done":0,"total":1,"state":state
            }
        }))
        .unwrap();
        let seal = hex(blake3::derive_key("nacre/local/job-record/v2", &body));
        let mut file = fs::OpenOptions::new()
            .mode(0o600)
            .write(true)
            .create_new(true)
            .open(dir.join(format!("job-{principal_name}-{}.v2", hex(id))))
            .unwrap();
        writeln!(file, "{seal}").unwrap();
        file.write_all(&body).unwrap();
    }
}

#[tokio::test]
async fn daemon_imports_genesis_and_reads_both_ids_after_restart() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nacre_codec::Encode;

    let (_tree, launcher) = fixture();
    let data = launcher.data_path();
    copy_node_catalog(data);
    copy_tokenizer(data);
    private::replace(
        launcher.config(),
        "approvals.json",
        json!({"version":1,"data":data,"import":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let launcher = Launcher::from_config(launcher.config(), data).unwrap();
    let ops = ["jobs/import", "jobs/read", "jobs/status", "node/stop"];
    let mut admission = Arc::new(daemon(&launcher, &ops));
    let mut handle = attach(&admission, &launcher, &ops).await;
    let (raw, digest) = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Height(0)).unwrap();
            (pin.genesis().encode_to_vec(), pin.genesis().hash())
        })
        .unwrap();
    let digest = blake3::Hash::from_bytes(digest).to_hex().to_string();
    let name = "import-fixture-genesis";
    fs::write(data.join(name), &raw).unwrap();
    let input = json!({"path":name,"type":"Genesis","bytes":raw.len().to_string(),"digest":digest});
    let reply = request(
        &admission,
        "/v1/jobs/import",
        &handle,
        input.to_string().as_bytes(),
    )
    .await;
    assert_eq!(reply["ok"], true, "{reply}");
    let status_input = json!({"job_id":reply["data"]["job_id"]}).to_string();
    let queued = request(
        &admission,
        "/v1/jobs/status",
        &handle,
        status_input.as_bytes(),
    )
    .await;
    assert_eq!(queued["data"]["state"], "queued", "{queued}");
    let revoked = attach(&admission, &launcher, &["jobs/import"]).await;
    let reply = request(
        &admission,
        "/v1/jobs/import",
        &revoked,
        input.to_string().as_bytes(),
    )
    .await;
    assert_eq!(reply["ok"], true, "{reply}");
    let revoked_job = json!({"job_id":reply["data"]["job_id"]}).to_string();
    let revoke = admission
        .update(|auth, _| {
            json!({"id": auth.resolve_handle(&revoked).unwrap().as_str()}).to_string()
        })
        .unwrap();
    assert_eq!(
        request(
            &admission,
            "/v1/auth/revoke",
            &launcher.bootstrap_token().unwrap(),
            revoke.as_bytes()
        )
        .await,
        json!({"ok":true,"data":{"accepted":true}})
    );
    let mut imports = Some(Imports::start_worker(&admission).unwrap());

    for run in 0..2 {
        let until = Instant::now() + Duration::from_secs(10);
        let progress = loop {
            let progress = request(
                &admission,
                "/v1/jobs/status",
                &handle,
                status_input.as_bytes(),
            )
            .await;
            match progress["data"]["state"].as_str() {
                Some("complete") => break progress,
                Some("queued" | "running") if Instant::now() < until => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                _ => panic!("expected completed import: {progress}"),
            }
        };
        loop {
            let progress = request(
                &admission,
                "/v1/jobs/status",
                &handle,
                revoked_job.as_bytes(),
            )
            .await;
            match progress["data"]["state"].as_str() {
                Some("paused") => {
                    assert_eq!(progress["data"]["done"], "0");
                    assert!(progress["data"]["result"].is_null());
                    break;
                }
                Some("queued") if Instant::now() < until => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                _ => panic!("expected revoked import to pause: {progress}"),
            }
        }
        let result = &progress["data"]["result"];
        assert_eq!(result["type"], "Artifact");
        let read = |id: &str| json!({"id":id,"offset":"0","length":4096}).to_string();
        let reply = request(
            &admission,
            "/v1/jobs/read",
            &handle,
            read(result["id"].as_str().unwrap()).as_bytes(),
        )
        .await;
        let descriptor = URL_SAFE_NO_PAD
            .decode(reply["data"].as_str().unwrap())
            .unwrap();
        let descriptor: serde_json::Value = serde_json::from_slice(&descriptor).unwrap();
        assert_eq!(descriptor["kind"], "Genesis");
        assert_eq!(descriptor["bytes"], raw.len().to_string());
        assert_eq!(descriptor["digest"], digest);
        let reply = request(
            &admission,
            "/v1/jobs/read",
            &handle,
            read(&digest).as_bytes(),
        )
        .await;
        assert_eq!(
            reply,
            json!({"ok":true,"data":URL_SAFE_NO_PAD.encode(&raw)})
        );

        if run == 0 {
            assert_eq!(
                request(&admission, "/v1/node/stop", &handle, b"{}").await,
                json!({"ok":true,"data":{"accepted":true}})
            );
            imports.take().unwrap().await.unwrap();
            drop(admission);
            fs::remove_file(data.join(name)).unwrap();
            admission = Arc::new(daemon(&launcher, &ops));
            handle = attach(&admission, &launcher, &ops).await;
        }
    }
}

#[tokio::test]
async fn daemon_reads_published_genesis_range_after_restart() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nacre_codec::Encode;

    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let ops = ["chain/block", "jobs/read"];
    let mut admission = daemon(&launcher, &ops);
    let mut handle = attach(&admission, &launcher, &ops).await;
    let block = request(
        &admission,
        "/v1/chain/block",
        &handle,
        br#"{"source":{"height":"0"}}"#,
    )
    .await;
    assert_eq!(block["ok"], true, "{block}");
    let byte = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Height(0)).unwrap();
            pin.genesis().encode_to_vec()[0]
        })
        .unwrap();
    let read = json!({"id":block["data"]["id"],"offset":"0","length":1}).to_string();
    for run in 0..2 {
        assert_eq!(
            request(&admission, "/v1/jobs/read", &handle, read.as_bytes()).await,
            json!({"ok":true,"data":URL_SAFE_NO_PAD.encode([byte])})
        );
        if run == 0 {
            drop(admission);
            admission = daemon(&launcher, &ops);
            handle = attach(&admission, &launcher, &ops).await;
        }
    }
}

#[tokio::test]
async fn daemon_owner_cancels_paused_job_across_restart() {
    use crate::local::journal::GrantId;

    const JOB: Hash = [2; 32];
    const ORIGINAL: GrantId = GrantId([8; 32]);
    let (_tree, launcher) = fixture();
    let data = launcher.data_path();
    copy_node_catalog(data);
    copy_tokenizer(data);
    let ops = ["jobs/cancel", "jobs/status", "node/stop"];
    let initial = daemon(&launcher, &ops);
    let snapshot = initial
        .update(|_, node| node.0.read(Select::Head).unwrap().snapshot())
        .unwrap();
    initial.register_grant(ORIGINAL).unwrap();
    drop(initial);
    seed_interrupted_jobs(data, snapshot, JOB, ([6; 32], [7; 32], 4), ORIGINAL.0);

    let admission = daemon(&launcher, &ops);
    let handle = attach(&admission, &launcher, &ops).await;
    let input = json!({"job_id":blake3::Hash::from_bytes(JOB).to_hex().as_str()}).to_string();
    let status = request(&admission, "/v1/jobs/status", &handle, input.as_bytes()).await;
    assert_eq!(status["data"]["state"], "paused", "{status}");
    assert_eq!(
        request(&admission, "/v1/jobs/cancel", &handle, input.as_bytes()).await,
        json!({"ok":true,"data":{"accepted":true}})
    );
    let cancelled = request(&admission, "/v1/jobs/status", &handle, input.as_bytes()).await;
    assert_eq!(cancelled["data"]["state"], "cancelled", "{cancelled}");
    assert_eq!(
        request(&admission, "/v1/node/stop", &handle, b"{}").await,
        json!({"ok":true,"data":{"accepted":true}})
    );
    drop(admission);

    {
        let journal = Journal::open(launcher.root(RootKind::Data).unwrap()).unwrap();
        assert_eq!(journal.usage(ORIGINAL).unwrap().requests, 0);
    }
    let admission = daemon(&launcher, &ops);
    let handle = attach(&admission, &launcher, &ops).await;
    assert_eq!(
        request(&admission, "/v1/jobs/status", &handle, input.as_bytes()).await,
        cancelled
    );
}

#[tokio::test]
async fn block_and_job_publications_share_the_writer_across_restart() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nacre_codec::Encode;

    use crate::local::{journal::GrantId, objects::Reference, owners::api_hasher};

    const COMPLETE: [u8; 32] = [6; 32];
    const QUEUED: [u8; 32] = [7; 32];
    const GRANT: GrantId = GrantId([8; 32]);
    const PAGE: &[u8] = br#"{"items":[],"next_cursor":null}"#;
    const BLOCK: &[u8] = br#"{"source":{"height":"0"}}"#;

    let (_tree, launcher) = fixture();
    let data = launcher.data_path();
    copy_node_catalog(data);
    copy_tokenizer(data);
    let operations = [
        "chain/block",
        "jobs/cancel",
        "jobs/read",
        "jobs/status",
        "node/stop",
    ];
    let mut page = (PAGE.len() as u32).to_le_bytes().to_vec();
    page.extend_from_slice(PAGE);
    let mut hash = api_hasher("Page<Metric>");
    hash.update(&page);
    let page_id = hash.finalize();
    let initial = daemon(&launcher, &operations);
    let snapshot = initial
        .update(|_, node| node.0.read(Select::Head).unwrap().snapshot())
        .unwrap();
    initial.register_grant(GRANT).unwrap();
    drop(initial);
    seed_interrupted_jobs(
        data,
        snapshot,
        QUEUED,
        (COMPLETE, page_id, page.len() as u64),
        GRANT.0,
    );

    let admission = daemon(&launcher, &operations);
    let handle = attach(&admission, &launcher, &operations).await;
    let block = request(&admission, "/v1/chain/block", &handle, BLOCK).await;
    assert_eq!(block["ok"], true, "{block}");
    let block_reply = OperationCodec::new("chain/block")
        .unwrap()
        .decode_response(&serde_json::to_vec(&block).unwrap())
        .unwrap();
    let block_ref = Reference::from_value(block_reply.get("data").unwrap(), "Genesis").unwrap();
    let writer_path = data.join("local-objects/writer");
    let writer = fs::File::open(&writer_path).unwrap();
    assert!(matches!(
        writer.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    drop(writer);

    let (result, genesis) = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Height(0)).unwrap();
            let result = node.7.finish("operator", COMPLETE, &node.0, PAGE).unwrap();
            (result, pin.genesis().encode_to_vec())
        })
        .unwrap();
    let status_input =
        json!({"job_id": blake3::Hash::from_bytes(COMPLETE).to_hex().as_str()}).to_string();
    let cancel_input =
        json!({"job_id": blake3::Hash::from_bytes(QUEUED).to_hex().as_str()}).to_string();
    let read_input = json!({
        "id": blake3::Hash::from_bytes(page_id).to_hex().as_str(),
        "offset": "0",
        "length": page.len()
    })
    .to_string();
    let expected_result = json!({
        "type": "Artifact",
        "bytes": result.bytes().to_string(),
        "id": blake3::Hash::from_bytes(result.id()).to_hex().as_str()
    });
    let mut admission = admission;
    let mut handle = handle;
    for run in 0..2 {
        let progress = request(
            &admission,
            "/v1/jobs/status",
            &handle,
            status_input.as_bytes(),
        )
        .await;
        assert_eq!(progress["data"]["state"], "complete", "{progress}");
        assert_eq!(progress["data"]["result"], expected_result);
        let reply = request(&admission, "/v1/jobs/read", &handle, read_input.as_bytes()).await;
        assert_eq!(
            reply,
            json!({"ok":true,"data":URL_SAFE_NO_PAD.encode(&page)})
        );
        let progress = request(
            &admission,
            "/v1/jobs/status",
            &handle,
            cancel_input.as_bytes(),
        )
        .await;
        assert_eq!(
            progress["data"]["state"],
            if run == 0 { "paused" } else { "cancelled" }
        );
        assert_eq!(
            request(
                &admission,
                "/v1/jobs/cancel",
                &handle,
                cancel_input.as_bytes()
            )
            .await,
            json!({"ok":true,"data":{"accepted":run == 0}})
        );
        assert_eq!(
            request(&admission, "/v1/jobs/read", &handle, read_input.as_bytes()).await,
            reply
        );
        admission
            .update(|_, node| {
                let pin = node.0.read(Select::Height(0)).unwrap();
                let scope = node.7.publisher_mut().scoped("operator", &pin, None);
                assert_eq!(
                    scope
                        .resolve("Genesis", block_ref)
                        .unwrap()
                        .read(0, 4096)
                        .unwrap(),
                    genesis
                );
            })
            .unwrap();
        assert_eq!(
            request(&admission, "/v1/chain/block", &handle, BLOCK).await,
            block
        );

        if run == 0 {
            assert_eq!(
                request(&admission, "/v1/node/stop", &handle, b"{}").await,
                json!({"ok":true,"data":{"accepted":true}})
            );
            drop(admission);
            admission = daemon(&launcher, &operations);
            handle = attach(&admission, &launcher, &operations).await;
        }
    }
}

#[tokio::test]
async fn denied_stop_flush_keeps_the_node_running_and_the_handle_can_retry() {
    use std::os::unix::fs::PermissionsExt;

    if nix::unistd::Uid::effective().is_root() {
        return;
    }

    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let admission = daemon(&launcher, STOP_OPERATIONS);
    let handle = attach(&admission, &launcher, STOP_OPERATIONS).await;
    let shutdown = admission.update(|_, node| node.6.subscribe()).unwrap();
    let marker = launcher.data_path().join("exam/length.v1");
    let mode = fs::metadata(&marker).unwrap().permissions();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::File::open(&marker).unwrap_err();
    assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    let reply = request(&admission, "/v1/node/stop", &handle, b"{}").await;
    let status = request(&admission, "/v1/node/status", &handle, b"{}").await;
    fs::set_permissions(&marker, mode).unwrap();
    assert_eq!(
        reply,
        json!({"ok":false,"error":{
            "code":"permission-denied",
            "message":"Permission denied.",
            "hint":"Check host file access and permissions.",
            "deadline":null
        }})
    );
    assert!(!*shutdown.borrow());
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(
        request(&admission, "/v1/node/stop", &handle, b"{}").await,
        json!({"ok":true,"data":{"accepted":true}})
    );
    assert!(*shutdown.borrow());
}

#[tokio::test]
async fn stop_closes_listeners_and_drains_an_accepted_connection() {
    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    let admission = Arc::new(daemon(&launcher, STOP_OPERATIONS));
    let handle = attach(&admission, &launcher, STOP_OPERATIONS).await;
    let data = launcher.root(RootKind::Data).unwrap();
    let listeners = match Listeners::bind(0, data, path, path).await {
        Ok(listeners) => listeners,
        Err(error) if connection::bind_denied(&error) => return,
        Err(error) => panic!("bind drain test listeners: {error}"),
    };
    let socket = path.join("api.sock");
    let shutdown = admission.update(|_, node| node.6.subscribe()).unwrap();
    let service = tokio::spawn(listeners.serve_host(2, Arc::clone(&admission), shutdown));
    let held = UnixStream::connect(&socket).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        // The listener's connection task holds the third admission reference.
        while Arc::strong_count(&admission) != 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("listener accepted the held connection");
    let stop = UnixStream::connect(&socket).await.unwrap();
    let reply = connection::exchange(stop, "/v1/node/stop", &handle, b"{}")
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap(),
        json!({"ok":true,"data":{"accepted":true}})
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while socket.exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("shutdown closed listener paths");
    assert!(UnixStream::connect(&socket).await.is_err());
    assert!(!service.is_finished());
    drop(admission);
    let writer = fs::File::open(path.join("local-objects/writer")).unwrap();
    assert!(matches!(
        writer.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    let reply = connection::exchange(held, "/v1/node/status", &handle, b"{}")
        .await
        .unwrap();
    let reply: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(reply["error"]["code"], "busy", "{reply}");
    tokio::time::timeout(Duration::from_secs(3), service)
        .await
        .expect("service drained")
        .unwrap()
        .unwrap();
    writer.try_lock().expect("drain released the writer");
}

#[tokio::test]
async fn budget_and_mining_reads_are_blocked_after_stop_is_accepted() {
    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let operations = [
        "compute/budget",
        "node/stop",
        "work/mining-exposure",
        "work/mining-status",
    ];
    let admission = daemon(&launcher, &operations);
    let handle = attach(&admission, &launcher, &operations).await;
    let budget = json!({"source":{"head":true},"limit":1}).to_string();
    let payout = "01".repeat(32);
    let status = json!({"payout":payout}).to_string();
    let exposure = json!({"payout":payout,"source":{"head":true}}).to_string();
    let reads = [
        ("/v1/compute/budget", budget.as_bytes()),
        ("/v1/work/mining-status", status.as_bytes()),
        ("/v1/work/mining-exposure", exposure.as_bytes()),
    ];
    for (path, body) in reads {
        let reply = request(&admission, path, &handle, body).await;
        assert_eq!(reply["ok"], true, "{path}: {reply}");
    }

    let permit = admission
        .admit(
            Caller::Bearer {
                invoking: Invoker {
                    principal: "operator",
                    client: Client::Cli,
                },
                secret: &handle,
            },
            "compute/budget",
            budget.as_bytes(),
            Attempt::Read,
        )
        .unwrap();
    assert_eq!(
        request(&admission, "/v1/node/stop", &handle, b"{}").await,
        json!({"ok":true,"data":{"accepted":true}})
    );
    assert_eq!(
        permit.execute::<()>(|_, _, _| panic!("a read started after stop")),
        Err(Code::Busy)
    );
    for (path, body) in reads {
        let reply = request(&admission, path, &handle, body).await;
        assert_eq!(reply["error"]["code"], "busy", "{path}: {reply}");
    }
}

/// Light status reports the nearest assigned duty from the store its
/// stop decides on, so a stop guard on `pending` agrees with stop.
#[test]
fn light_stop_reads_durable_duties_and_fails_closed() {
    use crate::local::{
        cli::agent_test_handle,
        diagnostic::{OBLIGATIONS_PENDING, OBLIGATIONS_REOPEN},
        light::Light,
        registry,
    };
    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    grant_fixture::short_definition(launcher.data_path());
    let data = launcher.root(RootKind::Data).unwrap();
    let full = daemon(&launcher, STOP_OPERATIONS);
    let (net, deadline) = full
        .update(|_, node| {
            let parent = node.0.tip().release.block_id;
            node.0.stage_fixture_payment(parent, [77; 32]).unwrap();
            node.0.follow([]).unwrap();
            let pin = node.0.read(Select::Head).unwrap();
            let at = pin.at();
            let deadline = pin.trial(1).unwrap();
            node.5
                .prepare(
                    "operator",
                    &pin,
                    enrollment(EDIT, Kind::Edit, at),
                    Some(Assignment { at, deadline }),
                    b"fixture edit",
                )
                .unwrap();
            (Net::new(at.network, at.fork).unwrap(), deadline)
        })
        .unwrap();
    drop(full);

    let invoking = Invoker {
        principal: "operator",
        client: Client::Cli,
    };
    let mut auth = Auth::start(data, launcher.config().clone(), net).unwrap();
    let secret = agent_test_handle(data, &mut auth, invoking, r#"["node/status","node/stop"]"#);
    let light = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        Light::open(data, false).unwrap(),
        Hosting::Standalone,
    );
    let stop = |attempt| {
        registry::dispatch::operation(
            &light,
            Caller::Bearer {
                invoking,
                secret: &secret,
            },
            "node/stop",
            b"{}",
            Attempt::Work {
                id: AttemptId([attempt; 32]),
                effect: EffectId([0; 32]),
                kind: Effect::Local,
            },
        )
        .unwrap_err()
    };
    let status = || {
        let status = registry::dispatch::operation(
            &light,
            Caller::Bearer {
                invoking,
                secret: &secret,
            },
            "node/status",
            b"{}",
            Attempt::Read,
        )
        .unwrap();
        let warning = status.get("warning").and_then(Value::as_str).unwrap();
        let alerts = [OBLIGATIONS_PENDING, OBLIGATIONS_REOPEN].map(|alert| warning.contains(alert));
        (status.get("pending").cloned(), alerts)
    };
    assert_eq!(
        status(),
        (Some(deadline_value(deadline)), [true, false]),
        "the guard sees the duty stop refuses on"
    );
    let busy = stop(1);
    assert_eq!(busy.code, Code::Busy);
    assert_eq!(busy.deadline, Some(deadline_value(deadline)));

    private::replace(&data.open_obligations().unwrap(), "damaged", b"fixture").unwrap();
    let unavailable = stop(2);
    assert_eq!(unavailable.code, Code::Unavailable);
    assert!(unavailable.deadline.is_none());
    assert_eq!(status(), (Some(Value::Null), [false, true]));
}

#[tokio::test]
async fn stop_waits_for_enrollment_and_preserves_pending_work_until_it_is_settled() {
    let (_tree, launcher) = fixture();
    copy_tokenizer(launcher.data_path());
    let data = launcher.root(RootKind::Data).unwrap();
    let (bundle, _, _, _) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&bundle.genesis);
    trial_archive::publish(launcher.data_path(), &bundle, Stage::MainOne, 1..=2);
    let admission = daemon(&launcher, STOP_OPERATIONS);
    let allowed = attach(&admission, &launcher, &["node/status", "node/stop"]).await;
    let denied = attach(&admission, &launcher, &["node/status"]).await;
    let reply = request(&admission, "/v1/node/stop", &denied, b"{}").await;
    assert_eq!(reply["error"]["code"], "permission-denied");

    thread::scope(|scope| {
        let (entered, enroll_entered) = mpsc::channel();
        let (release, enroll_release) = mpsc::channel();
        let node_admission = &admission;
        let enroll = scope.spawn(move || {
            node_admission
                .update(|_, node| {
                    let pin = node.0.read(Select::Head).unwrap();
                    node.5.publish_hook = Some(Box::new(move |step| {
                        if step == PublishStep::FileSynced {
                            entered.send(()).unwrap();
                            enroll_release.recv().unwrap();
                        }
                    }));
                    let result = node.5.prepare(
                        "operator",
                        &pin,
                        enrollment(EXAM, Kind::Exam, pin.at()),
                        None,
                        OPENING,
                    );
                    node.5.publish_hook = None;
                    result
                })
                .unwrap()
        });
        enroll_entered.recv().unwrap();
        let (started, stopping) = mpsc::channel();
        let (finished, stopped) = mpsc::channel();
        let credential = allowed.as_str();
        let stop = scope.spawn(move || {
            started.send(()).unwrap();
            let result = node_admission.dispatch(
                Caller::Bearer {
                    invoking: Invoker {
                        principal: "operator",
                        client: Client::Cli,
                    },
                    secret: credential,
                },
                "node/stop",
                b"{}",
                Attempt::Work {
                    id: AttemptId([3; 32]),
                    effect: EffectId([4; 32]),
                    kind: Effect::Local,
                },
            );
            finished.send(result).unwrap();
        });
        stopping.recv().unwrap();
        let early = stopped.recv_timeout(Duration::from_millis(100));
        release.send(()).unwrap();
        assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
        enroll.join().unwrap().unwrap();
        assert_eq!(stopped.recv().unwrap(), Err(Code::Busy));
        stop.join().unwrap();
    });

    let busy = request(&admission, "/v1/node/stop", &allowed, b"{}").await;
    assert_eq!(busy["error"]["code"], "busy");
    assert!(busy["error"]["deadline"].is_null());
    let status = request(&admission, "/v1/node/status", &allowed, b"{}").await;
    assert!(status["data"]["pending"].is_null());
    assert!(
        status["data"]["warning"]
            .as_str()
            .unwrap()
            .contains("Protected work remains pending")
    );

    let nearest = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let window = Assignment {
                at: pin.at(),
                deadline: pin.trial(1).unwrap(),
            };
            node.5
                .prepare(
                    "operator",
                    &pin,
                    enrollment(EDIT, Kind::Edit, pin.at()),
                    Some(window),
                    b"private edit",
                )
                .unwrap();
            let exam = Assignment {
                at: pin.at(),
                deadline: pin.trial(2).unwrap(),
            };
            node.5
                .observe("operator", &pin, EXAM, Observation::Assigned(exam))
                .unwrap();
            // The exam opening closes before the edit's landing, even though its
            // assigned trial has a later final height.
            deadline_value(exam.deadline)
        })
        .unwrap();
    let nearest = serde_json::from_slice::<serde_json::Value>(
        &crate::local::codec::encode_error(Code::Busy, Some(&nearest)).unwrap(),
    )
    .unwrap();
    assert_eq!(
        request(&admission, "/v1/node/stop", &allowed, b"{}").await,
        nearest
    );
    let status = request(&admission, "/v1/node/status", &allowed, b"{}").await;
    assert_eq!(status["data"]["pending"], nearest["error"]["deadline"]);

    drop(admission);
    let admission = daemon(&launcher, STOP_OPERATIONS);
    let allowed = attach(&admission, &launcher, &["node/status", "node/stop"]).await;
    assert_eq!(
        request(&admission, "/v1/node/stop", &allowed, b"{}").await,
        nearest
    );
    admission
        .update(|_, node| {
            let pin = node.0.read_status().unwrap();
            let startup = status::local(node, &pin).unwrap();
            assert_eq!(
                startup.get("pending"),
                Some(&deadline_value(node.5.nearest().unwrap()))
            );
            assert!(
                startup
                    .get("warning")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .contains("Protected work")
            );
            node.5.cancel("operator", EXAM).unwrap();
        })
        .unwrap();
    assert_eq!(
        request(&admission, "/v1/node/stop", &allowed, b"{}").await,
        nearest
    );
    let mut shutdown = admission
        .update(|_, node| {
            node.5.discard_unsent("operator", EDIT).unwrap();
            node.5.discard_unsent("operator", EXAM).unwrap();
            node.6.subscribe()
        })
        .unwrap();
    assert_eq!(
        request(&admission, "/v1/node/stop", &allowed, b"{}").await,
        json!({"ok":true,"data":{"accepted":true}})
    );
    assert!(*shutdown.wait_for(|requested| *requested).await.unwrap());
    admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            assert_eq!(
                node.5.prepare(
                    "operator",
                    &pin,
                    enrollment([9; 32], Kind::Edit, pin.at()),
                    None,
                    OPENING
                ),
                Err(Code::Busy)
            );
        })
        .unwrap();
    drop(admission);
    let restarted = daemon(&launcher, STOP_OPERATIONS);
    restarted
        .update(|_, node| {
            assert!(!node.5.has_pending());
            assert_eq!(node.5.history("operator").count(), 2);
        })
        .unwrap();
}

/// Once the checked branch finalizes an included edit's landing,
/// status stops reporting its deadline, so a stop guard on `pending`
/// passes. Stop settles the edit from the same proof and is accepted.
#[tokio::test]
async fn final_landing_clears_the_stop_guard_and_stop_settles_it() {
    let (_tree, launcher) = fixture();
    copy_tokenizer(launcher.data_path());
    let data = launcher.root(RootKind::Data).unwrap();
    let (bundle, _, _, _) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&bundle.genesis);
    // The trace's first trial lands its admitted edit at height 18.
    let landing = trial_archive::publish(launcher.data_path(), &bundle, Stage::MainOne, 1..=18);
    let (_, admitted) = trial_archive::first_trial_commitments();
    let id = *blake3::Hash::from_hex(admitted).unwrap().as_bytes();
    let admission = daemon(&launcher, STOP_OPERATIONS);
    // Staging the blocks below outlasts the default 60 s handle.
    let handle = super::harness::attach_for(&admission, &launcher, STOP_OPERATIONS, 3600).await;
    let deadline = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let registered = pin.ancestor(1).unwrap();
            let deadline = node
                .0
                .read_on(pin.snapshot(), Select::Height(1))
                .unwrap()
                .trial(1)
                .unwrap();
            assert_eq!(deadline.heights.b, landing.height);
            node.5
                .prepare(
                    "operator",
                    &pin,
                    enrollment(id, Kind::Edit, registered),
                    Some(Assignment {
                        at: pin.at(),
                        deadline,
                    }),
                    b"sent edit",
                )
                .unwrap();
            node.5
                .transmit("operator", &pin, id, |_| Ok(()), |_| Ok(()))
                .unwrap();
            node.5
                .observe("operator", &pin, id, Observation::Included(registered))
                .unwrap();
            deadline
        })
        .unwrap();
    let encoded = crate::local::codec::encode_error(Code::Busy, Some(&deadline_value(deadline)));
    let busy = serde_json::from_slice::<serde_json::Value>(&encoded.unwrap()).unwrap();
    let status = request(&admission, "/v1/node/status", &handle, b"{}").await;
    assert_eq!(status["data"]["pending"], busy["error"]["deadline"]);
    assert_eq!(
        request(&admission, "/v1/node/stop", &handle, b"{}").await,
        busy
    );

    // Finalize the landing: the head moves 24 blocks past it.
    admission
        .update(|_, node| {
            let mut parent = node.checked_head().unwrap().block_id;
            for _ in 0..24 {
                parent = node.0.stage_fixture_payment(parent, [77; 32]).unwrap();
            }
            node.0.follow([]).unwrap();
            let pin = node.0.read_status().unwrap();
            assert_eq!(pin.finalized().unwrap(), landing);
            // Nothing settled the record yet.
            assert!(node.5.has_pending());
        })
        .unwrap();
    let status = request(&admission, "/v1/node/status", &handle, b"{}").await;
    assert_eq!(status["ok"], true, "{status}");
    assert!(status["data"]["pending"].is_null(), "{status}");
    assert!(
        !status["data"]["warning"]
            .as_str()
            .unwrap()
            .contains("Protected work"),
        "{status}"
    );
    let mut shutdown = admission.update(|_, node| node.6.subscribe()).unwrap();
    assert_eq!(
        request(&admission, "/v1/node/stop", &handle, b"{}").await,
        json!({"ok":true,"data":{"accepted":true}})
    );
    assert!(*shutdown.wait_for(|requested| *requested).await.unwrap());
    admission
        .update(|_, node| {
            let history = node.5.history("operator").next().unwrap();
            assert!(history.progress == Progress::Settled);
            assert_eq!(history.settlement, Some(landing));
        })
        .unwrap();
}

#[test]
fn send_is_recorded_before_effect_and_never_automatically_restarted_after_cancel_or_reorg() {
    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_tokenizer(path);
    let data = launcher.root(RootKind::Data).unwrap();
    let (bundle, _, _, _) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&bundle.genesis);
    trial_archive::publish(path, &bundle, Stage::MainOne, 1..=18);
    let old = trial_archive::publish(path, &bundle, Stage::MainTwo, 19..=19);
    let admission = daemon(&launcher, STOP_OPERATIONS);
    let window = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let window = Assignment {
                at: old,
                deadline: pin.trial(19).unwrap(),
            };
            node.5
                .prepare(
                    "assistant",
                    &pin,
                    enrollment(EXAM, Kind::Exam, old),
                    None,
                    OPENING,
                )
                .unwrap();
            node.5
                .prepare(
                    "operator",
                    &pin,
                    enrollment(EDIT, Kind::Edit, old),
                    Some(window),
                    OPENING,
                )
                .unwrap();
            window
        })
        .unwrap();
    drop(admission);

    let admission = daemon(&launcher, STOP_OPERATIONS);
    admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let refused = node.5.transmit(
                "operator",
                &pin,
                EDIT,
                |_| Err(Code::PermissionDenied),
                |_| panic!("failed authority must prevent transmission"),
            );
            assert_eq!(refused, Err::<(), _>(Code::PermissionDenied));
            let sent = node.5.transmit(
                "operator",
                &pin,
                EDIT,
                |history| {
                    assert!(history.progress == Progress::Prepared);
                    assert!(history.assignment == Some(window));
                    Ok(())
                },
                |material| {
                    assert_eq!(material, OPENING);
                    let reopened = Obligations::open(data).unwrap();
                    assert!(
                        reopened.history("operator").next().unwrap().progress
                            == Progress::TransmissionUncertain
                    );
                    Err::<(), _>(Code::Unavailable)
                },
            );
            assert_eq!(sent, Err(Code::Unavailable));
            assert_eq!(
                node.5.transmit(
                    "operator",
                    &pin,
                    EDIT,
                    |_| Ok(()),
                    |_| panic!("duplicate submission")
                ),
                Err::<(), _>(Code::Busy)
            );
            node.5
                .observe("operator", &pin, EDIT, Observation::Included(old))
                .unwrap();
            assert_eq!(
                node.5
                    .observe("operator", &pin, EDIT, Observation::Settled(old)),
                Err(Code::StaleReference)
            );
            node.5.cancel("operator", EDIT).unwrap();
            assert_eq!(node.5.discard_unsent("operator", EDIT), Err(Code::Busy));
        })
        .unwrap();
    drop(admission);

    let replacement = trial_archive::publish(path, &bundle, Stage::Retry, 18..=20);
    assert_ne!(replacement.block_id, old.block_id);
    let admission = daemon(&launcher, STOP_OPERATIONS);
    admission
        .update(|_, node| {
            let pin = node.0.read_status().unwrap();
            assert_eq!(pin.at(), replacement);
            assert_eq!(
                node.5.transmit(
                    "assistant",
                    &pin,
                    EXAM,
                    |_| panic!("detached enrollment must be rejected before recheck"),
                    |_| panic!("detached enrollment must not transmit")
                ),
                Err::<(), _>(Code::StaleReference)
            );
            let status = status::local(node, &pin).unwrap();
            assert!(
                status
                    .get("warning")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .contains("branch change")
            );
            node.5
                .observe("operator", &pin, EDIT, Observation::Reorganized)
                .unwrap();
            assert_eq!(
                node.5.transmit(
                    "operator",
                    &pin,
                    EDIT,
                    |_| Ok(()),
                    |_| panic!("automatic disclosure")
                ),
                Err::<(), _>(Code::Busy)
            );
            assert!(node.5.has_pending());
            assert_eq!(
                node.5
                    .review("assistant", EDIT, |_, _| panic!("foreign material")),
                Err::<(), _>(Code::NotFound)
            );
            node.5
                .review("operator", EDIT, |history, material| {
                    assert_eq!(material, OPENING);
                    assert!(history.progress == Progress::Reorganized);
                    assert!(history.assignment == Some(window));
                    assert_eq!(history.inclusion, Some(old));
                    Ok(())
                })
                .unwrap();
        })
        .unwrap();
}

include!("stop_fixture.rs");

#[tokio::test]
async fn accepted_stop_releases_queued_imports_which_read_as_paused_after_restart() {
    use nacre_codec::Encode;

    let (_tree, launcher) = fixture();
    let data = launcher.data_path();
    copy_node_catalog(data);
    copy_tokenizer(data);
    private::replace(
        launcher.config(),
        "approvals.json",
        json!({"version":1,"data":data,"import":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let launcher = Launcher::from_config(launcher.config(), data).unwrap();
    let ops = ["jobs/import", "jobs/status", "node/stop"];
    let admission = daemon(&launcher, &ops);
    let handle = attach(&admission, &launcher, &ops).await;
    let (raw, digest) = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Height(0)).unwrap();
            (pin.genesis().encode_to_vec(), pin.genesis().hash())
        })
        .unwrap();
    let digest = blake3::Hash::from_bytes(digest).to_hex().to_string();
    let name = "import-drain-genesis";
    fs::write(data.join(name), &raw).unwrap();
    let input = json!({"path":name,"type":"Genesis","bytes":raw.len().to_string(),"digest":digest});
    // No worker runs, so both imports stay queued with open sources.
    let mut jobs = Vec::new();
    for _ in 0..2 {
        let reply = request(
            &admission,
            "/v1/jobs/import",
            &handle,
            input.to_string().as_bytes(),
        )
        .await;
        assert_eq!(reply["ok"], true, "{reply}");
        jobs.push(json!({"job_id":reply["data"]["job_id"]}).to_string());
    }
    assert_eq!(admission.update(|_, node| node.8.queued()).unwrap(), 2);
    assert_eq!(
        request(&admission, "/v1/node/stop", &handle, b"{}").await,
        json!({"ok":true,"data":{"accepted":true}})
    );
    // The accepted stop released both transfers under the admission lock,
    // and no new import is admitted.
    assert_eq!(admission.update(|_, node| node.8.queued()).unwrap(), 0);
    let refused = request(
        &admission,
        "/v1/jobs/import",
        &handle,
        input.to_string().as_bytes(),
    )
    .await;
    assert_eq!(refused["error"]["code"], "busy", "{refused}");
    drop(admission);

    // Both records survive the stop and read as paused, not lost and not
    // silently restarted.
    let admission = daemon(&launcher, &ops);
    let handle = attach(&admission, &launcher, &ops).await;
    for job in &jobs {
        let status = request(&admission, "/v1/jobs/status", &handle, job.as_bytes()).await;
        assert_eq!(status["data"]["state"], "paused", "{status}");
    }
    assert_eq!(admission.update(|_, node| node.8.queued()).unwrap(), 0);
}
