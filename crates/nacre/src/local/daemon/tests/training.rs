use std::collections::BTreeMap;

use super::*;
use crate::local::{auth::Peer, client::Response, connection, http::Request};
use hyper::http::{HeaderMap, Method, header};

#[tokio::test]
async fn foreground_training_owner() {
    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    let scope = [
        "jobs/page",
        "jobs/status",
        "node/status",
        "work/agent-start",
        "work/agent-status",
        "work/agent-stop",
        "work/build",
        "work/check-local",
        "work/check-trial",
        "work/commit",
        "work/my-edits",
        "work/release-status",
        "work/results",
        "work/reveal",
    ];
    let (admission, bearer, terms, traces) = training_daemon(&launcher, &scope);
    let bearer = bearer.as_str();
    let post =
        |operation: &str, input: serde_json::Value| dispatch(&admission, bearer, operation, input);

    let agent = training_input::agent(terms.work_account);
    let built = post("work/build", json!({"agent":agent}));
    assert_eq!(built["ok"], true, "{built}");
    let id = built["data"]["job_id"].as_str().unwrap();
    assert_eq!(
        post("jobs/status", json!({"job_id":id}))["data"]["state"],
        "complete"
    );
    let checked = post(
        "work/check-local",
        json!({"source":{"head":true},"payload":terms.payload}),
    );
    assert_eq!(checked["ok"], true, "{checked}");
    assert!(Checks::run_next(&admission).unwrap().is_ok());

    let started = post("work/agent-start", json!({"agent":agent}));
    assert_eq!(started["ok"], true, "{started}");
    let id = &started["data"]["job_id"];
    let stopped = post("work/agent-stop", json!({"job_id":id}));
    assert_eq!(stopped["data"]["accepted"], true, "{stopped}");
    assert_eq!(
        post("work/agent-status", json!({"job_id":id}))["data"]["state"],
        "cancelled"
    );

    let submitted =
        slow_filing_and_retry(&admission, bearer, "work/commit", terms.commit.clone()).await;
    assert_eq!(submitted["ok"], true, "{submitted}");
    let worker = crate::local::training_host::start_worker(&admission);
    tokio::time::timeout(Duration::from_secs(60), async {
        while admission
            .update(|_, node| node.checked_head().unwrap().height)
            .unwrap()
            == 0
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("producer published the commitment");
    worker.abort();
    let _ = worker.await;

    let registered_retry = post("work/commit", terms.commit);
    assert_eq!(
        registered_retry["error"]["code"], "filing-in-progress",
        "{registered_retry}"
    );
    let edits = post(
        "work/my-edits",
        json!({"account": training_input::hex(terms.account)}),
    );
    assert_eq!(
        edits["data"]["items"][0]["id"],
        training_input::hex(terms.commitment),
        "{edits}"
    );
    let results = post(
        "work/results",
        json!({"commit":training_input::hex(terms.commitment)}),
    );
    assert_eq!(results["ok"], true, "{results}");
    let early = post("work/reveal", terms.reveal.clone());
    assert_eq!(early["error"]["code"], "missing-data", "{early}");

    // Replay the fixture's branch through the first landing parent. Its
    // earlier draw differs from the locally produced sibling. The exact
    // checked draw, human review and original budget hold are required.
    admission
        .update(|_, node| {
            use nacre_replay::Stage;
            let stage = Stage::MainOne;
            let bytes = |kind, id| traces.get(stage, kind, &id).unwrap().wire().to_vec();
            for height in 1..=17 {
                let block = traces.block(stage, height).unwrap();
                node.0
                    .stage(nacre_order::node::BlockInput {
                        header: bytes("BlockHeader", block.id),
                        body: bytes("BlockBody", block.body),
                        payloads: Default::default(),
                    })
                    .unwrap();
            }
            node.0.follow([]).unwrap();
            assert_eq!(node.checked_head().unwrap().height, 17);
        })
        .unwrap();

    // The dry run on the landing parent, before the opening is filed.
    // It runs the producer's own paired test with guards on the trial's
    // current draw and discloses nothing.
    let commit = training_input::hex(terms.commitment);
    let release_status = |post: &dyn Fn(&str, serde_json::Value) -> serde_json::Value| {
        post(
            "work/release-status",
            json!({"commit":commit, "source":{"head":true}}),
        )
    };
    assert_eq!(release_status(&post)["data"]["measured"], json!(null));
    // The job scores the live head only. An earlier checked
    // height is refused before queueing instead of scoring the head's model.
    for source in [json!({"height":"16"}), json!({"height":"10"})] {
        let refused = post(
            "work/check-trial",
            json!({"opening":terms.reveal["opening"], "source":source, "limit":100}),
        );
        assert_eq!(refused["error"]["code"], "stale-reference", "{refused}");
    }
    // The dry run may name its scoring backend.
    let refused = post(
        "work/check-trial",
        json!({"opening":terms.reveal["opening"], "source":{"head":true}, "limit":100,
            "backend":"gpu"}),
    );
    assert_eq!(refused["error"]["code"], "invalid-argument", "{refused}");
    let job = post(
        "work/check-trial",
        json!({"opening":terms.reveal["opening"], "source":{"head":true}, "limit":100,
            "backend":"cpu"}),
    );
    assert_eq!(job["ok"], true, "{job}");
    let id = job["data"]["job_id"].clone();
    // The job scores on its own pin of the head with the node
    // released, so the node keeps answering reads while it scores.
    let _guard = crate::local::training_host::trial_hold::TESTS.lock().await;
    let (scoring, resume) = crate::local::training_host::trial_hold::next();
    let worker = Arc::clone(&admission);
    let ran = tokio::task::spawn_blocking(move || Models::run_next(&worker));
    let limit = Duration::from_secs(60);
    let held = tokio::task::spawn_blocking(move || scoring.recv_timeout(limit))
        .await
        .unwrap();
    let reads = {
        let node = Arc::clone(&admission);
        let bearer = bearer.to_owned();
        let id = id.clone();
        tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || {
                let status = dispatch(&node, &bearer, "node/status", json!({}));
                let job = dispatch(&node, &bearer, "jobs/status", json!({"job_id":id}));
                (status, job)
            }),
        )
        .await
    };
    // Release the job before any assertion, so a failure cannot hang the runtime.
    resume.send(()).unwrap();
    held.expect("the check-trial job started scoring");
    let (status, scoring) = reads
        .expect("the node answered while the check-trial job was scoring")
        .unwrap();
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["data"]["head"]["height"], "17", "{status}");
    assert_eq!(scoring["data"]["state"], "running", "{scoring}");
    // The running job shows the release deadline. On the
    // landing parent 17 no block is left, and no row has scored yet.
    let timing = &scoring["data"]["check"];
    assert_eq!(timing["job_id"], id, "{scoring}");
    assert_eq!(timing["state"], "running");
    assert_eq!(timing["release_by"], "17");
    assert_eq!(timing["blocks_left"], "0");
    assert_eq!(
        (&timing["rows_scored"], &timing["rows_total"]),
        (&json!("0"), &json!("0"))
    );
    assert_eq!(timing["finish_ms"], json!(null));
    let ran = ran.await.unwrap().expect("an admitted check-trial job");
    let status = post("jobs/status", json!({"job_id":id}));
    assert_eq!(ran, Ok(()), "{status}");
    assert_eq!(status["data"]["state"], "complete", "{status}");
    // Both columns of the comparison scored, every row counted once.
    let timing = &status["data"]["check"];
    assert_eq!(timing["state"], "complete", "{status}");
    assert_eq!(timing["rows_scored"], timing["rows_total"], "{status}");
    assert_eq!(
        timing["rows_total"],
        (2 * nacre_exam::DRAW_ROWS).to_string()
    );
    assert!(timing["finish_ms"].as_str().is_some(), "{status}");
    let shown = release_status(&post);
    assert_eq!(shown["data"]["check"]["job_id"], id, "{shown}");
    assert_eq!(shown["data"]["check"]["rows_scored"], timing["rows_scored"]);
    let paged = |operation: &str, input: serde_json::Value| {
        let mut rows = BTreeMap::new();
        let mut input = input;
        loop {
            let page = post(operation, input.clone());
            assert_eq!(page["ok"], true, "{page}");
            for row in page["data"]["items"].as_array().unwrap() {
                let name = row["name"].as_str().unwrap().to_owned();
                rows.insert(name, (row["value"].clone(), row["at"].clone()));
            }
            match &page["data"]["next_cursor"] {
                serde_json::Value::Null => return rows,
                cursor => input["cursor"] = cursor.clone(),
            }
        }
    };
    let checked = paged("jobs/page", json!({"job_id":id}));
    let value = |rows: &BTreeMap<String, (serde_json::Value, serde_json::Value)>, name: &str| {
        rows.get(name)
            .unwrap_or_else(|| panic!("missing {name}: {rows:?}"))
            .0
            .clone()
    };
    assert_eq!(value(&checked, "check.exact"), "1", "{checked:?}");
    assert_eq!(value(&checked, "check.landing"), "18");
    assert_eq!(value(&checked, "check.accepted"), "1", "{checked:?}");
    assert_eq!(value(&checked, "check.guards-pass"), "1");
    assert_eq!(value(&checked, "check.failed-guards"), "0");
    assert_eq!(value(&checked, "check.z-score"), "8");
    assert!(
        checked
            .keys()
            .any(|name| name == "check.guard.generation.kind-24.pass")
    );
    assert!(
        !checked
            .keys()
            .any(|name| name.starts_with("check.refused."))
    );

    // The signed opening is staged before its decision. A failed
    // stage, as after a crash before the file is installed, records nothing,
    // so the next reveal is still a first attempt.
    let opening = terms.reveal["opening"]["id"].as_str().unwrap();
    let released = path
        .join("training")
        .join(format!("released-{opening}.nbe"));
    std::fs::create_dir(&released).unwrap();
    let failed = post("work/reveal", terms.reveal.clone());
    assert_eq!(failed["error"]["code"], "unavailable", "{failed}");
    std::fs::remove_dir(&released).unwrap();
    let undecided = release_status(&post);
    assert_eq!(undecided["data"]["disclosures"], "0", "{undecided}");

    let opened =
        slow_filing_and_retry(&admission, bearer, "work/reveal", terms.reveal.clone()).await;
    assert_eq!(
        opened["data"]["id"], terms.reveal["opening"]["id"],
        "{opened}"
    );
    // A recorded decision whose staged bytes are gone keeps its attempt and
    // waits for the operator. The retry never restages the secret.
    assert_eq!(release_status(&post)["data"]["phase"], "landing-parent");
    let aside = released.with_extension("aside");
    std::fs::rename(&released, &aside).unwrap();
    let missing = release_status(&post);
    assert_eq!(missing["data"]["phase"], "opening-missing", "{missing}");
    assert_eq!(missing["data"]["disclosures"], "1", "{missing}");
    let retry = post("work/reveal", terms.reveal.clone());
    assert_eq!(retry["error"]["code"], "filing-in-progress", "{retry}");
    assert!(!released.exists());
    std::fs::rename(&aside, &released).unwrap();
    assert_eq!(release_status(&post)["data"]["phase"], "landing-parent");

    // The producer lands the released edit and keeps its own decision as
    // the contributor's private measurement.
    let worker = crate::local::training_host::start_worker(&admission);
    tokio::time::timeout(Duration::from_secs(1_800), async {
        while admission
            .update(|_, node| node.checked_head().unwrap().height)
            .unwrap()
            < 18
        {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("producer published the landing");
    worker.abort();
    let _ = worker.await;
    let results = paged("work/results", json!({"commit":commit, "limit":100}));
    assert_eq!(value(&results, "measured.available"), "1", "{results:?}");
    assert_eq!(value(&results, "measured.accepted"), "1", "{results:?}");
    assert_eq!(value(&results, "measured.failed-guards"), "0");
    let public = value(&results, "public.gain");
    assert_eq!(value(&results, "measured.accepted-gain"), public);
    // The producer and the dry run decided the same on the same parent.
    let measured: BTreeMap<_, _> = results
        .iter()
        .filter_map(|(name, row)| Some((name.strip_prefix("measured.")?, row)))
        .filter(|(name, _)| *name != "available")
        .collect();
    let dry: BTreeMap<_, _> = checked
        .iter()
        .filter_map(|(name, row)| Some((name.strip_prefix("check.")?, row)))
        .filter(|(name, _)| !matches!(*name, "exact" | "landing"))
        .collect();
    assert_eq!(measured, dry);
    let released = release_status(&post);
    assert_eq!(released["data"]["disclosures"], "1", "{released}");
    let measured = &released["data"]["measured"];
    assert_eq!(measured["accepted"], true, "{released}");
    assert_eq!(measured["refusal"], json!(null));
    assert_eq!(measured["at"]["height"], "17");
    assert_eq!(measured["guards"].as_array().unwrap().len(), 29);
    assert!(
        measured["guards"]
            .as_array()
            .unwrap()
            .iter()
            .all(|guard| guard["pass"] == true)
    );
    assert_eq!(
        measured["accepted_gain"].as_str(),
        public.as_str(),
        "{released}"
    );
}

/// A training daemon on `launcher`'s fixture with the trace's training
/// files for `operator`, attached with `scope`.
pub(super) fn training_daemon(
    launcher: &Launcher,
    scope: &[&str],
) -> (
    Arc<Admission<Node>>,
    String,
    training_input::TrainingFixture,
    &'static nacre_replay::Traces,
) {
    training_daemon_with(launcher, scope, |_| {})
}

/// [`training_daemon`] after `prepare` adds to the training directory.
pub(super) fn training_daemon_with(
    launcher: &Launcher,
    scope: &[&str],
    prepare: impl FnOnce(&Path),
) -> (
    Arc<Admission<Node>>,
    String,
    training_input::TrainingFixture,
    &'static nacre_replay::Traces,
) {
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    let data = launcher.root(RootKind::Data).unwrap();
    let (definition, ..) = local_definition(data).unwrap();
    let network = definition.genesis.network.id();
    let net = Net::new(network, 0).unwrap();
    let traces = training_input::archive(definition.genesis.hash());
    let terms = training_input::write(path, traces, "operator", network);
    prepare(&path.join("training"));
    let grant = json!({"version":1,"grants":[{"principal":"operator","client":"cli",
        "network":network,"fork":0,"operations":scope}]});
    private::replace(
        launcher.config(),
        "grants.json",
        grant.to_string().as_bytes(),
    )
    .unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(launcher, &options, &Headroom(u128::MAX)).unwrap();
    let auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.13.provision(&mut journal, net).unwrap();
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    let bearer = attach(&admission, launcher, network, scope);
    (admission, bearer, terms, traces)
}

/// A fresh handle for `operator` with `scope`, valid for 600 s on the
/// daemon's clock.
fn attach(
    admission: &Admission<Node>,
    launcher: &Launcher,
    network: u32,
    scope: &[&str],
) -> String {
    let invoking = Invoker {
        principal: "operator",
        client: Client::Cli,
    };
    let token = launcher.bootstrap_token().unwrap();
    let request = json!({"principal":"operator","client":"cli","network":network,"fork":0,
        "operations":scope,"seconds":600});
    let handle = admission
        .update(|auth, _| {
            auth.dispatch(
                "/v1/auth/attach",
                request.to_string().as_bytes(),
                Peer::test_launcher(invoking),
                Some(&token),
            )
        })
        .unwrap()
        .unwrap();
    let attached: serde_json::Value = serde_json::from_slice(&handle).unwrap();
    attached["data"]["handle"]
        .as_str()
        .expect("attach training grant")
        .to_owned()
}

/// Run the training host's foreground producer until `done`.
async fn produce_until(
    admission: &Arc<Admission<Node>>,
    limit: Duration,
    done: impl Fn(u64) -> bool,
) {
    let worker = crate::local::training_host::start_worker(admission);
    tokio::time::timeout(limit, async {
        while !done(
            admission
                .update(|_, node| node.checked_head().unwrap().height)
                .unwrap(),
        ) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the foreground producer reached the expected head");
    worker.abort();
    let _ = worker.await;
}

/// The foreground producer of the training host scores its
/// landing comparison on an owned pin and stages its block in two passes,
/// so every scoring call of the landing runs with the admission lock
/// released. Each call is held in turn while `node/status` must answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_landing_answers_status_while_each_scoring_call_is_held() {
    use std::sync::mpsc;

    let (_tree, launcher) = fixture();
    let scope = ["node/status", "work/commit", "work/reveal"];
    let (admission, bearer, terms, traces) = training_daemon(&launcher, &scope);
    let post =
        |operation: &str, input: serde_json::Value| dispatch(&admission, &bearer, operation, input);
    let submitted = post("work/commit", terms.commit.clone());
    assert_eq!(submitted["ok"], true, "{submitted}");
    produce_until(&admission, Duration::from_secs(60), |height| height > 0).await;
    // The fixture's branch through the first landing parent, as above.
    admission
        .update(|_, node| {
            use nacre_replay::Stage;
            let stage = Stage::MainOne;
            let bytes = |kind, id| traces.get(stage, kind, &id).unwrap().wire().to_vec();
            for height in 1..=17 {
                let block = traces.block(stage, height).unwrap();
                node.0
                    .stage(nacre_order::node::BlockInput {
                        header: bytes("BlockHeader", block.id),
                        body: bytes("BlockBody", block.body),
                        payloads: Default::default(),
                    })
                    .unwrap();
            }
            node.0.follow([]).unwrap();
            assert_eq!(node.checked_head().unwrap().height, 17);
        })
        .unwrap();
    let opened = post("work/reveal", terms.reveal.clone());
    assert_eq!(opened["ok"], true, "{opened}");

    let worker = crate::local::training_host::start_worker(&admission);
    // The head is watched on its own thread: with the old producer a read
    // waits on the lock that the held scorer keeps, and must not stall the
    // loop that releases it.
    let (landed, published) = mpsc::channel();
    let watched = Arc::clone(&admission);
    std::thread::spawn(move || {
        while watched
            .update(|_, node| node.checked_head().unwrap().height)
            .is_ok_and(|height| height < 18)
        {
            std::thread::sleep(Duration::from_millis(250));
        }
        let _ = landed.send(());
    });
    let published = Arc::new(std::sync::Mutex::new(published));
    let mut held = 0;
    let reach = Duration::from_secs(1_800);
    loop {
        let (scoring, resume) = admission
            .update(|_, node| node.0.hold_next_score())
            .unwrap();
        let published = Arc::clone(&published);
        // A scoring call holds, or the producer publishes the landing.
        let reached = tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + reach;
            loop {
                match scoring.recv_timeout(Duration::from_millis(200)) {
                    Ok(()) => return Some(true),
                    Err(mpsc::RecvTimeoutError::Disconnected) => return None,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
                if published.lock().unwrap().try_recv().is_ok()
                    || std::time::Instant::now() >= deadline
                {
                    return Some(false);
                }
            }
        })
        .await
        .unwrap();
        if reached != Some(true) {
            drop(resume);
            break;
        }
        held += 1;
        // The request runs on its own thread and runtime, so a reply that
        // waits on the admission lock cannot stall this test's timers.
        let node = Arc::clone(&admission);
        let token = bearer.clone();
        let (answer, answered) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = answer.send(dispatch(&node, &token, "node/status", json!({})));
        });
        let status =
            tokio::task::spawn_blocking(move || answered.recv_timeout(Duration::from_secs(30)))
                .await
                .unwrap();
        // Release the scorer before any assertion, so a failure cannot hang.
        resume.send(()).unwrap();
        let status = status.expect("node/status answered while a landing scoring call was held");
        assert_eq!(status["data"]["head"]["height"], "17", "{status}");
    }
    eprintln!("node/status answered during {held} held scoring calls");
    tokio::time::timeout(Duration::from_secs(1_800), async {
        while admission
            .update(|_, node| node.checked_head().unwrap().height)
            .unwrap()
            < 18
        {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("producer published the landing");
    worker.abort();
    let _ = worker.await;
    // The comparison scores the parent and child columns, and the block's
    // private check scores at least once more while staging.
    assert!(held >= 3, "only {held} scoring calls were held");
}

/// The tests' isolated signer: the genesis test-only key of the trace's author, held
/// outside the node. It signs exactly the core the node prepared and
/// returns the signed record's reference and the authority that follows
/// the core.
fn sign_prepared(prepared: &serde_json::Value) -> (serde_json::Value, String, Hash) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nacre_codec::{Encode, HashContext, h};
    use nacre_crypto::{HybridSecretKey, SigningPurpose};
    use nacre_ledger::{
        AuthRule, AuthorityContent, AuthorityPolicy, Proof, Signer, SigningContext,
    };

    // Either genesis test author can land the trace's improvement; regenerated
    // traces may pick the other one, so sign with whichever key the node names.
    let (key, rule) = [([1; 32], [2; 32]), ([3; 32], [4; 32])]
        .into_iter()
        .map(|(ml, ed)| {
            let key = HybridSecretKey::from_seeds(&ml, &ed).unwrap();
            let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
            (key, rule)
        })
        .find(|(_, rule)| {
            prepared["author"]
                == training_input::hex(h(HashContext::Account, &rule.encode_to_vec()))
        })
        .expect("the prepared author is a genesis test author");
    let core = URL_SAFE_NO_PAD
        .decode(prepared["core"].as_str().unwrap())
        .unwrap();
    let at = &prepared["at"];
    let net = Net::new(
        at["network"].as_u64().unwrap() as u32,
        at["fork"].as_u64().unwrap() as u32,
    )
    .unwrap();
    let purpose = SigningPurpose::CommitSign;
    let signing = SigningContext::from_core(net, purpose, purpose.signer_role(), &core).unwrap();
    let authority = AuthorityContent {
        signer: Signer::Master,
        initial: prepared["initial"].as_bool().unwrap().then(|| rule.clone()),
        proof: Proof::new(vec![key.sign(signing.message()).unwrap()]).unwrap(),
    };
    let mut tail = authority.to_nbe(AuthorityPolicy::default().caps).unwrap();
    false.encode(&mut tail); // No sponsor.
    let signed = [core.as_slice(), &tail].concat();
    let id = h(HashContext::Commit, &signed);
    (
        json!({"type":"Commitment","id":training_input::hex(id),"bytes":signed.len().to_string()}),
        URL_SAFE_NO_PAD.encode(&tail),
        id,
    )
}

/// The protected salt, length and payload of the principal's prepared
/// record: its last bytes, after the review and the returned core.
fn prepared_opening(launcher: &Launcher, prepared: &serde_json::Value) -> Vec<u8> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let key = crate::local::jobs::principal_key("operator");
    let record = std::fs::read(
        launcher
            .data_path()
            .join("training")
            .join(format!("prepared-record-{}.nbe", training_input::hex(key))),
    )
    .unwrap();
    assert_eq!(&record[..8], b"NACPRP01");
    let review = u32::from_le_bytes(record[8..12].try_into().unwrap()) as usize;
    let core = URL_SAFE_NO_PAD
        .decode(prepared["core"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        &record[12 + review..12 + review + core.len()],
        core.as_slice()
    );
    record[12 + review + core.len()..].to_vec()
}

/// The envelope of one request over the local connection, with the
/// refusal text a CLI or MCP client receives.
async fn exchange(
    admission: &Arc<Admission<Node>>,
    bearer: &str,
    operation: &str,
    input: &serde_json::Value,
) -> serde_json::Value {
    let (client, server) = tokio::io::duplex(1 << 16);
    let node = Arc::clone(admission);
    let runtime = tokio::runtime::Handle::current();
    let task = tokio::task::spawn_blocking(move || {
        runtime.block_on(connection::serve_one(&node, server, "localhost", None));
    });
    let path = format!("/v1/{operation}");
    let body = input.to_string();
    let reply = connection::exchange_at(client, "localhost", &path, bearer, body.as_bytes())
        .await
        .unwrap();
    task.await.unwrap();
    serde_json::from_slice(&reply.body).unwrap()
}

const PREPARE_SCOPE: [&str; 6] = [
    "jobs/status",
    "node/status",
    "work/build",
    "work/commit",
    "work/commit-prepare",
    "work/my-edits",
];

/// A training daemon with the principal's verified build of the trace's
/// payload, as `work/commit-prepare` reads it.
fn built(
    launcher: &Launcher,
) -> (
    Arc<Admission<Node>>,
    String,
    training_input::TrainingFixture,
    &'static nacre_replay::Traces,
) {
    let (admission, bearer, terms, traces) = training_daemon(launcher, &PREPARE_SCOPE);
    let agent = training_input::agent(terms.work_account);
    let built = dispatch(&admission, &bearer, "work/build", json!({"agent":agent}));
    assert_eq!(built["ok"], true, "{built}");
    (admission, bearer, terms, traces)
}

/// The running node prepares the commitment at its head
/// with a fresh salt stored with the payload, the isolated signer signs the
/// returned core and the node files it on the same head. No archive copy or
/// stopped node is involved, and the producer registers it in the next
/// block.
#[tokio::test]
async fn prepare_sign_and_file_on_one_head() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, _) = built(&launcher);
    let post =
        |operation: &str, input: serde_json::Value| dispatch(&admission, &bearer, operation, input);
    let head = || {
        admission
            .update(|_, node| node.checked_head().unwrap())
            .unwrap()
    };
    let at = head();
    let started = std::time::Instant::now();
    let prepared = post("work/commit-prepare", json!({"payload":terms.payload}));
    let prepare_time = started.elapsed();
    assert_eq!(prepared["ok"], true, "{prepared}");
    let data = &prepared["data"];
    assert_eq!(data["at"]["height"], "0", "{prepared}");
    assert_eq!(data["deadline"]["start"], "1");
    assert_eq!(data["register_by"], data["deadline"]["seal"]);
    assert_eq!(data["author"], training_input::hex(terms.account));
    assert_eq!(data["payer"], data["author"]);
    assert_eq!(data["payload"], terms.payload["id"]);
    assert_eq!(data["payload_bytes"], terms.payload["bytes"]);
    assert_eq!(data["fee"], "0");
    // Salt and payload are stored together before the core leaves the node,
    // in the one prepared record with the core.
    let name = |prefix: &str, id: Hash, extension: &str| {
        launcher
            .data_path()
            .join("training")
            .join(format!("{prefix}-{}.{extension}", training_input::hex(id)))
    };
    let length: u64 = terms.payload["bytes"].as_str().unwrap().parse().unwrap();
    let protected = prepared_opening(&launcher, data);
    assert_eq!(protected.len() as u64, length + 40);
    assert_eq!(&protected[32..40], &length.to_le_bytes());

    let started = std::time::Instant::now();
    let (commit, authority, id) = sign_prepared(data);
    let sign_time = started.elapsed();
    let filing = json!({"commit":commit,"budget":terms.commit["budget"],
        "prepared":data["prepared"],"authority":authority});
    // The reference must name exactly the prepared core with this authority.
    let mut other = filing.clone();
    other["commit"]["bytes"] =
        json!((commit["bytes"].as_str().unwrap().parse::<u64>().unwrap() + 1).to_string());
    let refused = post("work/commit", other);
    assert_eq!(refused["error"]["code"], "stale-reference", "{refused}");
    let mut half = filing.clone();
    half.as_object_mut().unwrap().remove("authority");
    let refused = post("work/commit", half);
    assert_eq!(refused["error"]["code"], "invalid-argument", "{refused}");

    let started = std::time::Instant::now();
    let filed = post("work/commit", filing.clone());
    let file_time = started.elapsed();
    eprintln!(
        "prepare {prepare_time:?}, sign {sign_time:?}, file {file_time:?} on head {}",
        at.height
    );
    assert_eq!(filed["ok"], true, "{filed}");
    assert_eq!(filed["data"]["id"], commit["id"]);
    assert_eq!(filed["data"]["register_by"], data["register_by"]);
    // Prepared, signed and filed on the same head.
    assert_eq!(head(), at);
    assert_eq!(
        std::fs::read(name("protected", id, "nbe")).unwrap(),
        protected
    );

    produce_until(&admission, Duration::from_secs(60), |height| height > 0).await;
    let registered = admission
        .update(|_, node| {
            node.0
                .read(nacre_order::node::Select::Head)
                .unwrap()
                .registration(id, &mut 1)
                .ok()
                .map(|status| status.registration.height)
        })
        .unwrap();
    assert_eq!(registered, Some(1));
    let edits = post(
        "work/my-edits",
        json!({"account": training_input::hex(terms.account)}),
    );
    assert_eq!(edits["data"]["items"][0]["id"], commit["id"], "{edits}");
    let retry = post("work/commit", filing);
    assert_eq!(retry["error"]["code"], "filing-in-progress", "{retry}");
    // The author's turn is now occupied, so nothing more is prepared.
    let busy = post("work/commit-prepare", json!({"payload":terms.payload}));
    assert_eq!(busy["error"]["code"], "busy", "{busy}");
}

/// An explicit predicted parent is checked before anything is stamped and
/// signed into the prepared core; a repair cannot be prepared without one.
#[tokio::test]
async fn prepare_binds_an_explicit_predicted_parent() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, _) = built(&launcher);
    let post =
        |operation: &str, input: serde_json::Value| dispatch(&admission, &bearer, operation, input);
    let model = admission
        .update(|_, node| {
            let pin = node.0.read(nacre_order::node::Select::Head).unwrap();
            pin.header()
                .map_or(pin.genesis().zero_model, |header| header.model)
        })
        .unwrap();
    let stale = post(
        "work/commit-prepare",
        json!({"payload":terms.payload,"expected":training_input::hex([9; 32])}),
    );
    assert_eq!(stale["error"]["code"], "stale-reference", "{stale}");
    let malformed = post(
        "work/commit-prepare",
        json!({"payload":terms.payload,"expected":"zz"}),
    );
    assert_eq!(malformed["ok"], false, "{malformed}");
    let prepared = post(
        "work/commit-prepare",
        json!({"payload":terms.payload,"expected":training_input::hex(model)}),
    );
    assert_eq!(prepared["ok"], true, "{prepared}");
    use base64::Engine as _;
    let core = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(prepared["data"]["core"].as_str().unwrap())
        .unwrap();
    assert!(
        core.windows(33)
            .any(|window| window[0] == 1 && window[1..] == model),
        "the core carries Some(expected)"
    );
}

/// A commitment whose registration window has passed is
/// refused before anything is written, with a message that says so. A
/// newer preparation replaces an unsigned one.
#[tokio::test]
async fn commit_refuses_early_once_its_window_has_passed() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, traces) = built(&launcher);
    let post =
        |operation: &str, input: serde_json::Value| dispatch(&admission, &bearer, operation, input);
    let first = post("work/commit-prepare", json!({"payload":terms.payload}));
    let second = post("work/commit-prepare", json!({"payload":terms.payload}));
    assert_eq!(second["ok"], true, "{second}");
    assert_ne!(first["data"]["prepared"], second["data"]["prepared"]);
    assert_ne!(first["data"]["core"], second["data"]["core"]);
    let filing = |prepared: &serde_json::Value| {
        let (commit, authority, id) = sign_prepared(&prepared["data"]);
        (
            json!({"commit":commit,"budget":terms.commit["budget"],
                "prepared":prepared["data"]["prepared"],"authority":authority}),
            id,
        )
    };
    let (replaced, _) = filing(&first);
    let stale = post("work/commit", replaced);
    assert_eq!(stale["error"]["code"], "stale-reference", "{stale}");

    let register_by: u64 = second["data"]["register_by"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    admission
        .update(|_, node| {
            use nacre_replay::Stage;
            let stage = Stage::MainOne;
            let bytes = |kind, id| traces.get(stage, kind, &id).unwrap().wire().to_vec();
            for height in 1..=register_by {
                let block = traces.block(stage, height).unwrap();
                node.0
                    .stage(nacre_order::node::BlockInput {
                        header: bytes("BlockHeader", block.id),
                        body: bytes("BlockBody", block.body),
                        payloads: Default::default(),
                    })
                    .unwrap();
            }
            node.0.follow([]).unwrap();
            assert_eq!(node.checked_head().unwrap().height, register_by);
        })
        .unwrap();
    let (late, id) = filing(&second);
    let refused = exchange(&admission, &bearer, "work/commit", &late).await;
    assert_eq!(
        refused,
        json!({"ok":false,"error":{"code":"expired",
            "message":"The commitment's registration window has passed.",
            "hint":"Prepare a new commitment on the current head with work commit-prepare.",
            "deadline":null}})
    );
    let rendered = crate::local::mcp::tool_result(refused.to_string().as_bytes()).unwrap();
    assert!(
        serde_json::to_value(rendered).unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("work commit-prepare")
    );
    // Nothing was written or queued for the late commitment.
    for prefix in ["signed", "protected", "queued"] {
        let path = launcher
            .data_path()
            .join("training")
            .join(format!("{prefix}-{}.nbe", training_input::hex(id)));
        assert!(!path.exists(), "{prefix}");
    }
}

async fn slow_filing_and_retry(
    admission: &Arc<Admission<Node>>,
    bearer: &str,
    operation: &str,
    input: serde_json::Value,
) -> serde_json::Value {
    use std::{process::ExitCode, sync::Mutex};

    let (started, processing) = tokio::sync::oneshot::channel();
    let started = Mutex::new(Some(started));
    admission
        .update(|_, node| {
            node.5.publish_hook = Some(Box::new(move |_| {
                if let Some(started) = started.lock().unwrap().take() {
                    let _ = started.send(());
                    std::thread::sleep(Duration::from_secs(6));
                }
            }));
        })
        .unwrap();

    let codec = OperationCodec::new(operation).unwrap();
    let path = format!("/v1/{operation}");
    let body = input.to_string();
    let start_binding = || {
        let (client, server) = tokio::io::duplex(8192);
        let admission = Arc::clone(admission);
        let runtime = tokio::runtime::Handle::current();
        let task = tokio::task::spawn_blocking(move || {
            runtime.block_on(connection::serve_one(&admission, server, "localhost", None));
        });
        (client, task)
    };
    let (client, first_server) = start_binding();
    let first = connection::exchange_at(client, "localhost", &path, bearer, body.as_bytes());
    tokio::pin!(first);
    tokio::select! {
        biased;
        started = processing => started.expect("the first filing reached publication"),
        response = &mut first => {
            let response = response.expect("the first filing answered before publication");
            let envelope: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            panic!("the first {operation} answered before publication: {envelope}");
        }
    }
    let retry = async {
        let (client, server) = start_binding();
        let reply =
            connection::exchange_at(client, "localhost", &path, bearer, body.as_bytes()).await;
        server.await.unwrap();
        reply
    };
    let (first, retry) = tokio::join!(first, retry);
    first_server.await.unwrap();
    admission
        .update(|_, node| node.5.publish_hook = None)
        .unwrap();

    let decode = |raw: &[u8]| codec.decode_response(raw);
    let reply = first.unwrap();
    assert_eq!(reply.status.as_u16(), 200);
    let first = Response::decode(reply, decode).unwrap();
    let mut output = Vec::new();
    assert_eq!(
        first.write_output(true, &mut output).unwrap(),
        ExitCode::SUCCESS
    );
    let accepted: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        accepted["data"]["id"],
        input[if operation == "work/commit" {
            "commit"
        } else {
            "opening"
        }]["id"]
    );

    let reply = retry.unwrap();
    assert_eq!(reply.status.as_u16(), 409);
    let retry = Response::decode(reply, decode).unwrap();
    let mut output = Vec::new();
    assert_eq!(
        retry.write_output(true, &mut output).unwrap(),
        ExitCode::from(3)
    );
    let refused: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(refused["error"]["code"], "filing-in-progress");
    assert_eq!(
        refused["error"]["message"],
        "This filing is already in progress."
    );
    assert!(
        refused["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("work release-status")
    );
    // The MCP adapter forwards this same decoded envelope after sanitizing it.
    let mcp = crate::local::mcp::tool_result(&retry.into_safe_bytes().unwrap()).unwrap();
    assert_eq!(mcp.structured_content.as_ref(), Some(&refused));
    let mcp = serde_json::to_value(mcp).unwrap();
    assert!(
        mcp["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("work release-status")
    );
    accepted
}

pub(super) fn dispatch(
    admission: &Admission<Node>,
    bearer: &str,
    operation: &str,
    input: serde_json::Value,
) -> serde_json::Value {
    let path = format!("/v1/{operation}");
    let raw = input.to_string();
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, "localhost".parse().unwrap());
    headers.insert(header::ACCEPT, "application/json".parse().unwrap());
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    headers.insert(
        header::CONTENT_LENGTH,
        raw.len().to_string().parse().unwrap(),
    );
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {bearer}").parse().unwrap(),
    );
    #[cfg(unix)]
    let request = Request::validate(&Method::POST, "HTTP/1.1", &path, &headers, "localhost");
    // A Windows request without a browser origin.
    #[cfg(windows)]
    let request = Request::validate_with_origin(
        &Method::POST,
        "HTTP/1.1",
        &path,
        &headers,
        "localhost",
        None,
    );
    let reply = request.unwrap().dispatch(admission, None, raw.as_bytes());
    serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()
}

/// The fixture's filing grant (`training_input::write`).
const FILING: Hash = [9; 32];

/// Stage `stage`'s trace blocks `heights` and follow them.
pub(super) fn stage_trace(
    admission: &Admission<Node>,
    traces: &'static nacre_replay::Traces,
    stage: nacre_replay::Stage,
    heights: std::ops::RangeInclusive<u64>,
) {
    admission
        .update(|_, node| {
            let bytes = |kind, id| traces.get(stage, kind, &id).unwrap().wire().to_vec();
            for height in heights {
                let block = traces.block(stage, height).unwrap();
                node.0
                    .stage(nacre_order::node::BlockInput {
                        header: bytes("BlockHeader", block.id),
                        body: bytes("BlockBody", block.body),
                        payloads: Default::default(),
                    })
                    .unwrap();
            }
            node.0.follow([]).unwrap();
        })
        .unwrap();
}

/// The fixture commitment's registration close `c` on the head.
fn register_by(admission: &Admission<Node>) -> u64 {
    admission
        .update(|_, node| {
            node.0
                .read(nacre_order::node::Select::Head)
                .unwrap()
                .training_trial(1)
                .unwrap()
                .heights
                .c
        })
        .unwrap()
}

/// Charge `millis` of device time to the filing grant, as a finished
/// opening of an earlier commitment would.
fn charge_device(admission: &Admission<Node>, millis: u128, seed: u8) {
    use crate::local::{
        admit::budget::{Ceiling, Cost, Resource},
        journal::{
            AttemptId, Error, GrantId,
            usage::{AdmissionCheck, Intent as UsageIntent, Opening},
        },
    };

    admission
        .update_journal(|node, journal| {
            let at = node.checked_head().unwrap();
            let mut upper = Cost::default();
            upper.set(Resource::Requests, 1);
            upper.set(Resource::DeviceMillis, millis);
            let mut cap = Cost::default();
            cap.set(Resource::Requests, 20);
            cap.set(Resource::DeviceMillis, 30_000);
            let clock = crate::local::training_host::clock().unwrap();
            let usage = journal.metered_mut().unwrap();
            let (grant, attempt) = (GrantId(FILING), AttemptId([seed; 32]));
            usage
                .reserve_checked::<Error>(
                    grant,
                    attempt,
                    AdmissionCheck {
                        intent: UsageIntent {
                            job: [seed; 32],
                            domain: at.into(),
                            effect: [seed; 32],
                            operation: "work/reveal".into(),
                            kind: 4,
                            checked_intent: [seed; 32],
                            upper: upper.clone(),
                            opening: Opening::None,
                        },
                        ceiling: Ceiling {
                            expiry: 25,
                            cost: cap,
                        },
                        live_grant: None,
                        height: at.height,
                        clock,
                    },
                    || Ok(()),
                )
                .unwrap();
            let receipt = usage.start(grant, attempt, clock).unwrap();
            let mut measured = Cost::default();
            measured.set(Resource::DeviceMillis, millis);
            usage.settle(receipt, measured).unwrap();
        })
        .unwrap();
}

/// The device time the filing grant's opening hold for `commit` still
/// protects, and the grant's total held device time.
fn opening_hold(admission: &Admission<Node>, commit: Hash) -> (Option<u128>, u128) {
    use crate::local::{
        admit::budget::Resource,
        journal::{EffectId, GrantId},
    };

    admission
        .update_journal(|_, journal| {
            let usage = journal.metered().unwrap();
            let grant = GrantId(FILING);
            (
                usage
                    .opening(grant, commit, EffectId(commit))
                    .unwrap()
                    .map(|(_, cost)| cost.get(Resource::DeviceMillis)),
                usage.held(grant).unwrap().get(Resource::DeviceMillis),
            )
        })
        .unwrap()
}

/// A prepared commitment's `work/commit` input with the test signer's
/// authority, and its signed ID.
fn prepared_filing(
    terms: &training_input::TrainingFixture,
    prepared: &serde_json::Value,
) -> (serde_json::Value, Hash) {
    assert_eq!(prepared["ok"], true, "{prepared}");
    let (commit, authority, id) = sign_prepared(&prepared["data"]);
    (
        json!({"commit":commit,"budget":terms.commit["budget"],
            "prepared":prepared["data"]["prepared"],"authority":authority}),
        id,
    )
}

fn training_file(
    launcher: &Launcher,
    prefix: &str,
    id: Hash,
    extension: &str,
) -> std::path::PathBuf {
    launcher
        .data_path()
        .join("training")
        .join(format!("{prefix}-{}.{extension}", training_input::hex(id)))
}

/// A prepared filing reserves the configured per-opening
/// allowance (policy `opening_millis`, 5,000 ms here), not the grant's
/// whole lifetime allowance (30,000 ms), so an earlier opening's use does
/// not block it. A preparation the remaining time cannot cover is refused.
#[tokio::test]
async fn prepared_filing_reserves_the_reviewed_opening_allowance() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, _) = built(&launcher);
    let post =
        |operation: &str, input: serde_json::Value| dispatch(&admission, &bearer, operation, input);
    // An earlier commitment's opening used 10,000 ms; 20,000 ms remain.
    charge_device(&admission, 10_000, 31);
    let prepared = post("work/commit-prepare", json!({"payload":terms.payload}));
    let (filing, id) = prepared_filing(&terms, &prepared);
    let filed = post("work/commit", filing);
    assert_eq!(filed["ok"], true, "{filed}");
    assert_eq!(opening_hold(&admission, id), (Some(5_000), 5_000));
    // 22,000 ms used and 5,000 held leave 3,000, too little for an opening.
    charge_device(&admission, 12_000, 32);
    let refused = post("work/commit-prepare", json!({"payload":terms.payload}));
    assert_eq!(refused["error"]["code"], "limit-exceeded", "{refused}");
}

/// Finding 2, first half: a preparation completed between a filing's
/// admission and its start no longer strands the admitted filing. Its
/// execution recheck reads the record its admission wrote for that ID.
#[tokio::test]
async fn a_preparation_between_admission_and_start_keeps_the_filing() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, _) = built(&launcher);
    let prepared = dispatch(
        &admission,
        &bearer,
        "work/commit-prepare",
        json!({"payload":terms.payload}),
    );
    let (filing, id) = prepared_filing(&terms, &prepared);
    let (node, token, payload) = (
        Arc::clone(&admission),
        bearer.clone(),
        terms.payload.clone(),
    );
    let newer = Arc::new(std::sync::Mutex::new(None));
    let seen = Arc::clone(&newer);
    crate::local::registry::dispatch::between_admission_and_start(move || {
        let reply = dispatch(
            &node,
            &token,
            "work/commit-prepare",
            json!({"payload":payload}),
        );
        *seen.lock().unwrap() = Some(reply);
    });
    let filed = dispatch(&admission, &bearer, "work/commit", filing);
    let newer = newer
        .lock()
        .unwrap()
        .take()
        .expect("prepared between admission and start");
    assert_eq!(newer["ok"], true, "{newer}");
    assert_eq!(filed["ok"], true, "{filed}");
    assert_eq!(filed["data"]["id"], training_input::hex(id));
    assert_eq!(opening_hold(&admission, id).0, Some(5_000));
}

/// Finding 2, second half: a filing whose start fails after admission
/// (here its window passes in between) releases the opening hold it alone
/// created, and reopening releases such a hold left by an earlier process
/// while keeping one an outstanding attempt still needs.
#[tokio::test]
async fn a_failed_filing_start_releases_its_new_hold() {
    use crate::local::{
        admit::budget::{Ceiling, Cost, Resource},
        journal::{
            AttemptId, EffectId, Error, GrantId,
            usage::{AdmissionCheck, Intent as UsageIntent, Opening},
        },
    };

    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, traces) = built(&launcher);
    let prepared = dispatch(
        &admission,
        &bearer,
        "work/commit-prepare",
        json!({"payload":terms.payload}),
    );
    let (filing, id) = prepared_filing(&terms, &prepared);
    let close = register_by(&admission);
    let node = Arc::clone(&admission);
    crate::local::registry::dispatch::between_admission_and_start(move || {
        stage_trace(&node, traces, nacre_replay::Stage::MainOne, 1..=close);
    });
    let late = dispatch(&admission, &bearer, "work/commit", filing);
    assert_eq!(late["error"]["code"], "expired", "{late}");
    assert_eq!(opening_hold(&admission, id), (None, 0));

    // Two holds left by an earlier process: one whose only attempt was
    // abandoned, and one an admitted attempt still needs.
    let hold = |journal: &mut crate::local::journal::Journal, seed: u8, abandon: bool| {
        let usage = journal.metered_mut().unwrap();
        let owner = usage.owner(GrantId(FILING)).unwrap();
        let at = nacre_order::node::At {
            network: owner.network,
            fork: owner.fork,
            height: 0,
            block_id: [0; 32],
        };
        let mut upper = Cost::default();
        upper.set(Resource::Requests, 1);
        let mut opening = upper.clone();
        opening.set(Resource::DeviceMillis, 5_000);
        let mut cap = Cost::default();
        cap.set(Resource::Requests, 20);
        cap.set(Resource::DeviceMillis, 30_000);
        let attempt = AttemptId([seed; 32]);
        usage
            .reserve_checked::<Error>(
                GrantId(FILING),
                attempt,
                AdmissionCheck {
                    intent: UsageIntent {
                        job: [seed; 32],
                        domain: at.into(),
                        effect: [seed; 32],
                        operation: "work/commit".into(),
                        kind: 4,
                        checked_intent: [seed; 32],
                        upper,
                        opening: Opening::Protect {
                            id: [seed; 32],
                            through: 18,
                            cost: opening,
                        },
                    },
                    ceiling: Ceiling {
                        expiry: 25,
                        cost: cap,
                    },
                    live_grant: None,
                    height: 0,
                    clock: crate::local::training_host::clock().unwrap(),
                },
                || Ok(()),
            )
            .unwrap();
        if abandon {
            usage.abandon(GrantId(FILING), attempt).unwrap();
        }
    };
    let held = |journal: &crate::local::journal::Journal, seed: u8| {
        journal
            .metered()
            .unwrap()
            .opening(GrantId(FILING), [seed; 32], EffectId([seed; 32]))
            .unwrap()
            .is_some()
    };
    let kept = admission
        .update_journal(|node, journal| {
            hold(journal, 41, true);
            hold(journal, 42, false);
            assert!(held(journal, 41) && held(journal, 42));
            node.13.release_settled_openings(&node.5, journal).unwrap();
            (held(journal, 41), held(journal, 42))
        })
        .unwrap();
    assert_eq!(kept, (false, true));
}

/// Finding 3, prepared path: a replacement interrupted after its first
/// durable publication leaves one whole preparation. The earlier record's
/// filing is refused as stale before anything is reserved or copied, never
/// filed with the newer opening. A fresh preparation then files.
#[tokio::test]
async fn an_interrupted_replacement_never_mixes_two_preparations() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, _) = built(&launcher);
    let post =
        |operation: &str, input: serde_json::Value| dispatch(&admission, &bearer, operation, input);
    let first = post("work/commit-prepare", json!({"payload":terms.payload}));
    let (filing, id) = prepared_filing(&terms, &first);
    // Interrupted before its first publication, nothing changes.
    crate::local::training_host::prepare::tests::interrupt_after(0);
    let refused = post("work/commit-prepare", json!({"payload":terms.payload}));
    assert_eq!(refused["error"]["code"], "unavailable", "{refused}");
    // Interrupted after it: the client never sees this reply.
    crate::local::training_host::prepare::tests::interrupt_after(1);
    let _ = post("work/commit-prepare", json!({"payload":terms.payload}));
    crate::local::training_host::prepare::tests::resume();
    let filed = post("work/commit", filing);
    assert_eq!(filed["error"]["code"], "stale-reference", "{filed}");
    assert_eq!(opening_hold(&admission, id), (None, 0));
    assert!(!training_file(&launcher, "protected", id, "nbe").exists());
    let fresh = post("work/commit-prepare", json!({"payload":terms.payload}));
    let (filing, id) = prepared_filing(&terms, &fresh);
    let filed = post("work/commit", filing);
    assert_eq!(filed["ok"], true, "{filed}");
    assert_eq!(opening_hold(&admission, id).0, Some(5_000));
}

/// Finding 3, provisioned path: an opening that does not open the signed
/// core is refused before the opening hold is reserved. Restored, the same
/// commitment files.
#[tokio::test]
async fn a_mismatched_opening_is_refused_before_any_reservation() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, _) = training_daemon(&launcher, &PREPARE_SCOPE);
    let protected = training_file(&launcher, "protected", terms.commitment, "nbe");
    let original = std::fs::read(&protected).unwrap();
    let mut wrong = original.clone();
    wrong[0] ^= 1; // Another salt.
    std::fs::write(&protected, &wrong).unwrap();
    let refused = dispatch(&admission, &bearer, "work/commit", terms.commit.clone());
    assert_eq!(refused["error"]["code"], "unverified", "{refused}");
    assert_eq!(opening_hold(&admission, terms.commitment), (None, 0));
    std::fs::write(&protected, &original).unwrap();
    let filed = dispatch(&admission, &bearer, "work/commit", terms.commit);
    assert_eq!(filed["ok"], true, "{filed}");
    assert_eq!(opening_hold(&admission, terms.commitment).0, Some(5_000));
}

/// Finding 5: a queued filing this node holds occupies the author's turn,
/// so a new preparation is refused and the queued filing's retry still
/// finds its own preparation.
#[tokio::test]
async fn a_queued_filing_keeps_its_turn_from_a_new_preparation() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, _) = built(&launcher);
    let post =
        |operation: &str, input: serde_json::Value| dispatch(&admission, &bearer, operation, input);
    let prepared = post("work/commit-prepare", json!({"payload":terms.payload}));
    let (filing, _) = prepared_filing(&terms, &prepared);
    let filed = post("work/commit", filing.clone());
    assert_eq!(filed["ok"], true, "{filed}");
    let busy = post("work/commit-prepare", json!({"payload":terms.payload}));
    assert_eq!(busy["error"]["code"], "busy", "{busy}");
    let retry = post("work/commit", filing);
    assert_eq!(retry["error"]["code"], "filing-in-progress", "{retry}");
}

/// Finding 6: a commitment for a start beyond the next height is not
/// reported as a passed window. The trial lookup's own error is kept.
#[tokio::test]
async fn a_future_start_is_not_reported_as_passed() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, _) = training_daemon(&launcher, &PREPARE_SCOPE);
    let review = training_file(&launcher, "commit", terms.commitment, "json");
    let mut approval: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&review).unwrap()).unwrap();
    approval["start"] = json!(5);
    std::fs::write(&review, approval.to_string()).unwrap();
    let refused = exchange(&admission, &bearer, "work/commit", &terms.commit).await;
    assert_eq!(refused["error"]["code"], "not-found", "{refused}");
    assert!(!training_file(&launcher, "queued", terms.commitment, "nbe").exists());
}

/// Finding 7: a late filing is refused as a passed window from its review
/// alone, before its signed record is read: a missing record changes
/// nothing.
#[tokio::test]
async fn a_late_filing_is_refused_before_its_record_is_read() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, traces) = training_daemon(&launcher, &PREPARE_SCOPE);
    std::fs::remove_file(training_file(&launcher, "signed", terms.commitment, "nbe")).unwrap();
    std::fs::remove_file(training_file(
        &launcher,
        "protected",
        terms.commitment,
        "nbe",
    ))
    .unwrap();
    let close = register_by(&admission);
    stage_trace(&admission, traces, nacre_replay::Stage::MainOne, 1..=close);
    let refused = exchange(&admission, &bearer, "work/commit", &terms.commit).await;
    assert_eq!(
        refused,
        json!({"ok":false,"error":{"code":"expired",
            "message":"The commitment's registration window has passed.",
            "hint":"Prepare a new commitment on the current head with work commit-prepare.",
            "deadline":null}})
    );
}

const CHECK_SCOPE: [&str; 6] = [
    "jobs/cancel",
    "jobs/status",
    "node/status",
    "work/check-trial",
    "work/commit",
    "work/release-status",
];

/// A training daemon that filed the fixture commitment, on the trace's
/// branch through the landing parent 17.
fn checking(
    launcher: &Launcher,
) -> (
    Arc<Admission<Node>>,
    String,
    training_input::TrainingFixture,
    &'static nacre_replay::Traces,
) {
    let (admission, bearer, terms, traces) = training_daemon(launcher, &CHECK_SCOPE);
    let filed = dispatch(&admission, &bearer, "work/commit", terms.commit.clone());
    assert_eq!(filed["ok"], true, "{filed}");
    stage_trace(&admission, traces, nacre_replay::Stage::MainOne, 1..=17);
    (admission, bearer, terms, traces)
}

/// Finding 4: release status survives a check whose own snapshot left the
/// branch while the registration did not. The timing of that check is
/// dropped; a direct jobs/status read keeps its branch check.
#[tokio::test]
async fn release_status_survives_a_detached_check() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, traces) = training_daemon(&launcher, &CHECK_SCOPE);
    let post =
        |operation: &str, input: serde_json::Value| dispatch(&admission, &bearer, operation, input);
    let filed = post("work/commit", terms.commit.clone());
    assert_eq!(filed["ok"], true, "{filed}");
    // The node's own block 1 registers it; the check runs on that head.
    produce_until(&admission, Duration::from_secs(60), |height| height > 0).await;
    let job = post(
        "work/check-trial",
        json!({"opening":terms.reveal["opening"], "source":{"head":true}, "backend":"cpu"}),
    );
    assert_eq!(job["ok"], true, "{job}");
    let id = job["data"]["job_id"].clone();
    let _guard = crate::local::training_host::trial_hold::TESTS.lock().await;
    let _ = Models::run_next(&admission);
    // The trace's branch replaces that block and registers the same
    // commitment in its own block 1.
    stage_trace(&admission, traces, nacre_replay::Stage::MainOne, 1..=17);
    let status = post(
        "work/release-status",
        json!({"commit":training_input::hex(terms.commitment), "source":{"head":true}}),
    );
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(
        status["data"]["registration"]["registered"], "1",
        "{status}"
    );
    assert!(status["data"].get("check").is_none(), "{status}");
    let direct = post("jobs/status", json!({"job_id":id}));
    assert_eq!(direct["error"]["code"], "wrong-branch", "{direct}");
}

/// Finding 10: release status names the latest check from the moment it
/// is queued, and still after it is cancelled in the queue, instead of an
/// older finished check.
#[tokio::test]
async fn release_status_names_a_queued_and_a_cancelled_check() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, _) = checking(&launcher);
    let post =
        |operation: &str, input: serde_json::Value| dispatch(&admission, &bearer, operation, input);
    let check = || {
        let job = post(
            "work/check-trial",
            json!({"opening":terms.reveal["opening"], "source":{"head":true}, "backend":"cpu"}),
        );
        assert_eq!(job["ok"], true, "{job}");
        job["data"]["job_id"].clone()
    };
    let latest = || {
        let status = post(
            "work/release-status",
            json!({"commit":training_input::hex(terms.commitment), "source":{"head":true}}),
        );
        assert_eq!(status["ok"], true, "{status}");
        status["data"]["check"].clone()
    };
    let first = check();
    let _guard = crate::local::training_host::trial_hold::TESTS.lock().await;
    assert_eq!(Models::run_next(&admission), Some(Ok(())));
    assert_eq!(latest()["job_id"], first);
    assert_eq!(latest()["state"], "complete");
    let second = check();
    let queued = latest();
    assert_eq!(
        (&queued["job_id"], &queued["state"]),
        (&second, &json!("queued")),
        "{queued}"
    );
    assert_eq!(queued["rows_total"], "0");
    let cancelled = post("jobs/cancel", json!({"job_id":second}));
    assert_eq!(cancelled["data"]["accepted"], true, "{cancelled}");
    let shown = latest();
    assert_eq!(
        (&shown["job_id"], &shown["state"]),
        (&second, &json!("cancelled")),
        "{shown}"
    );
    assert_eq!(shown["finish_ms"], json!(null));
}

/// Finding 11: a check whose final authorization fails after scoring (its
/// handle expired meanwhile) records the end of scoring, so its finish
/// time stays put on every later poll instead of following the clock.
#[tokio::test]
async fn a_check_failed_after_scoring_keeps_its_finish_time() {
    let (_tree, launcher) = fixture();
    let (admission, bearer, terms, _) = checking(&launcher);
    let job = dispatch(
        &admission,
        &bearer,
        "work/check-trial",
        json!({"opening":terms.reveal["opening"], "source":{"head":true}, "backend":"cpu"}),
    );
    assert_eq!(job["ok"], true, "{job}");
    let id = job["data"]["job_id"].clone();
    let _guard = crate::local::training_host::trial_hold::TESTS.lock().await;
    let (scoring, resume) = crate::local::training_host::trial_hold::next();
    let worker = Arc::clone(&admission);
    let ran = tokio::task::spawn_blocking(move || Models::run_next(&worker));
    let limit = Duration::from_secs(60);
    let held = tokio::task::spawn_blocking(move || scoring.recv_timeout(limit))
        .await
        .unwrap();
    // The job's handle expires while it scores.
    let later = crate::local::training_host::clock().unwrap() + 3_600_000;
    admission
        .update(|auth, _| auth.set_test_clock(move || later))
        .unwrap();
    resume.send(()).unwrap();
    held.expect("the check-trial job started scoring");
    let ran = ran.await.unwrap().expect("an admitted check-trial job");
    assert!(ran.is_err(), "{ran:?}");
    let network = admission
        .update(|_, node| node.checked_head().unwrap().network)
        .unwrap();
    let fresh = attach(&admission, &launcher, network, &CHECK_SCOPE);
    let poll = || {
        let status = dispatch(&admission, &fresh, "jobs/status", json!({"job_id":id}));
        assert_eq!(status["data"]["state"], "failed", "{status}");
        status["data"]["check"].clone()
    };
    let first = poll();
    std::thread::sleep(Duration::from_millis(20));
    let second = poll();
    assert_eq!(first["rows_scored"], first["rows_total"], "{first}");
    assert_eq!(first["rows_total"], (2 * nacre_exam::DRAW_ROWS).to_string());
    assert!(first["finish_ms"].as_str().is_some(), "{first}");
    assert_eq!(first["finish_ms"], second["finish_ms"]);
}
