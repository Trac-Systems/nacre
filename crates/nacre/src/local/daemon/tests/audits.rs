use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_order::node::ScoreCheckCoverage;

use super::{
    release::{Reads, reads},
    *,
};

const OPERATIONS: &[&str] = &[
    "jobs/read",
    "jobs/status",
    "verify/block",
    "verify/edit",
    "verify/model-hash",
];

async fn audit(reads: &Reads, operation: &str, input: serde_json::Value) -> serde_json::Value {
    let job = reads.data(operation, input).await;
    let id = &job["job_id"];
    let admission = Arc::clone(&reads.admission);
    let result = tokio::task::spawn_blocking(move || Models::run_next(&admission))
        .await
        .unwrap()
        .expect("an admitted audit");
    let status = reads.data("jobs/status", json!({"job_id":id})).await;
    assert_eq!(result, Ok(()), "{operation}: {status}");
    assert_eq!(status["state"], "complete", "{status}");
    let read = async |id: &serde_json::Value| {
        let raw = reads
            .data("jobs/read", json!({"id":id,"length":4096,"offset":"0"}))
            .await;
        serde_json::from_slice::<serde_json::Value>(
            &URL_SAFE_NO_PAD.decode(raw.as_str().unwrap()).unwrap(),
        )
        .unwrap()
    };
    let artifact = read(&status["result"]["id"]).await;
    assert_eq!(artifact["kind"], "Verdict");
    let verdict = read(&artifact["digest"]).await;
    assert_eq!(verdict["at"], status["at"]);
    verdict
}

#[tokio::test]
async fn audit_modes() {
    let reads = reads(18, OPERATIONS).await;
    let source = json!({"head":true});
    let (release, genesis, rows) = reads
        .admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let header = pin.header().unwrap();
            assert_eq!(header.bond, 0);
            assert!(header.item_count > 0);
            assert_eq!(
                pin.score_check_coverage().unwrap(),
                ScoreCheckCoverage::Full {
                    rows: header.item_count
                }
            );
            (
                pin.release(),
                pin.ancestor_release(0).unwrap(),
                header.item_count,
            )
        })
        .unwrap();

    // Default sample mode still reruns every zero-bond row.
    let block = audit(&reads, "verify/block", json!({"source":source})).await;
    assert_eq!(block["valid"], true);
    assert_eq!(
        block["detail"],
        format!("Checked replay verified. All {rows} score rows checked.")
    );

    let (_, landed) = trial_archive::first_trial_commitments();
    let edit = audit(
        &reads,
        "verify/edit",
        json!({"source":source, "commit":landed}),
    )
    .await;
    assert_eq!(edit["valid"], true);

    let model = audit(&reads, "verify/model-hash", json!({"source":source})).await;
    assert_eq!(model["valid"], true);
    let store = nacre_store::Store::open(reads.data.join("model")).unwrap();
    let target = store.manifest_path(release.point.model);
    let prior = store.manifest_path(genesis.point.model);
    assert_ne!(target, prior);
    let correct = fs::read(&target).unwrap();
    fs::copy(prior, &target).unwrap();
    let wrong = audit(&reads, "verify/model-hash", json!({"source":source})).await;
    assert_eq!(wrong["valid"], false);
    fs::write(target, correct).unwrap();
    drop(store);

    // The writer must recover the private plan before reopening the publication.
    let plan = reads.data.join("chain").join(format!(
        "{}.sample",
        blake3::Hash::from_bytes(reads.head.block_id).to_hex()
    ));
    let saved = fs::read(&plan).unwrap();
    // Drop the previous writer and API authentication lock before reopening.
    let Reads {
        admission,
        head,
        data: path,
        _tree,
        ..
    } = reads;
    drop(admission);
    fs::remove_file(&plan).unwrap();
    let config = Root::test_approved(&_tree.0.join("config"));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    assert_eq!(
        node.0
            .read(Select::Head)
            .unwrap()
            .score_check_coverage()
            .unwrap(),
        ScoreCheckCoverage::Full { rows },
    );
    assert_eq!(fs::read(&plan).unwrap(), saved);
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = Auth::start_locked(
        data,
        config,
        Net::new(head.network, head.fork).unwrap(),
        lock,
    )
    .unwrap();
    let admission = Arc::new(Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    ));
    let allowed = super::harness::attach(&admission, &launcher, OPERATIONS).await;
    let reads = Reads {
        admission,
        allowed,
        denied: String::new(),
        handles: Vec::new(),
        head,
        data: path,
        _tree,
    };

    let all = audit(
        &reads,
        "verify/block",
        json!({"source":source, "check":"all"}),
    )
    .await;
    assert_eq!(all, block);
    assert_eq!(fs::read(plan).unwrap(), saved);
    // Windows roots hold their directories open without delete sharing.
    // Close the node, then the launcher's roots, before removing the fixture.
    let Reads {
        admission, _tree, ..
    } = reads;
    drop(admission);
    drop(launcher);
    drop(_tree);
}
