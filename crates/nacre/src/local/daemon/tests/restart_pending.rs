//! Obligation recovery through the daemon's own Unix
//! and TCP listeners, the CLI's host path and the MCP tool. Two child
//! processes crash around the send: one inside the live recheck before any
//! byte leaves, one right after the bytes escaped and before any reply.

use std::{
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    process::Command,
    sync::Arc,
};

use nacre_order::node::At;
use nacre_replay::Stage;

use super::*;
use crate::local::{
    connection,
    obligations::{Assignment, Enrollment, Kind, Observation},
    trials::deadline_value,
};

const SENT: [u8; 32] = [0x0a; 32];
const UNSENT: [u8; 32] = [0x0b; 32];
const POST: [u8; 32] = [0x0c; 32];
const SENT_OPENING: &[u8] = b"protected edit opening, sent before the crash";
const UNSENT_OPENING: &[u8] = b"protected edit opening, never sent";
const POST_OPENING: &[u8] = b"protected exam post opening";
const OPERATIONS: &[&str] = &["node/status", "node/stop"];
const CHILD: &str = "local::daemon::tests::restart_pending::restart_pending_child";
const BEFORE_SEND: i32 = 41;
const AFTER_SEND: i32 = 42;

fn label(id: [u8; 32]) -> String {
    blake3::Hash::from_bytes(id).to_hex()[..8].to_owned()
}

fn enrollment(id: [u8; 32], kind: Kind, at: At) -> Enrollment {
    Enrollment {
        id,
        submission: [id[0] ^ 0x80; 32],
        kind,
        at,
    }
}

/// Both principals may read status and request stop. The operator uses
/// the CLI binding, the assistant the MCP binding.
fn grant_both(launcher: &Launcher, at: At) {
    let grants = [("cli", "operator"), ("mcp", "assistant")].map(|(client, principal)| {
        json!({"client":client,"principal":principal,"network":at.network,"fork":at.fork,
            "operations":OPERATIONS})
    });
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
}

fn admission(launcher: &Launcher) -> Arc<Admission<Node>> {
    let (node, lock) = open(
        launcher,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let at = node.checked_head().unwrap();
    grant_both(launcher, at);
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = Auth::start_locked(
        data,
        launcher.config().clone(),
        Net::new(at.network, at.fork).unwrap(),
        lock,
    )
    .unwrap();
    Arc::new(Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    ))
}

/// One served daemon on real loopback TCP and Unix listeners.
struct Served {
    admission: Arc<Admission<Node>>,
    service: tokio::task::JoinHandle<io::Result<()>>,
    tcp: std::net::SocketAddrV4,
    unix: PathBuf,
    handle: String,
}

impl Served {
    async fn start(launcher: &Launcher) -> Self {
        let admission = admission(launcher);
        let path = launcher.data_path();
        let data = launcher.root(RootKind::Data).unwrap();
        // Live socket test: run under the loopback-only sandbox. A bind
        // refusal is a failure here, never a skip.
        let listeners = Listeners::bind(0, data, path, path)
            .await
            .unwrap_or_else(|error| panic!("bind the restart_pending listeners: {error}"));
        let tcp = listeners.tcp_addr();
        let unix = listeners.unix_path().to_owned();
        let shutdown = admission.update(|_, node| node.6.subscribe()).unwrap();
        let service = tokio::spawn(listeners.serve_host(8, Arc::clone(&admission), shutdown));
        let handle = super::stop::attach(&admission, launcher, OPERATIONS).await;
        Self {
            admission,
            service,
            tcp,
            unix,
            handle,
        }
    }

    async fn unix(&self, operation: &str) -> serde_json::Value {
        let stream = tokio::net::UnixStream::connect(&self.unix).await.unwrap();
        let reply = connection::exchange(stream, &format!("/v1/{operation}"), &self.handle, b"{}")
            .await
            .unwrap();
        serde_json::from_slice(&reply.body).unwrap()
    }

    async fn tcp(&self, operation: &str) -> serde_json::Value {
        let stream = tokio::net::TcpStream::connect(self.tcp).await.unwrap();
        let reply = connection::exchange_at(
            stream,
            &self.tcp.to_string(),
            &format!("/v1/{operation}"),
            &self.handle,
            b"{}",
        )
        .await
        .unwrap();
        serde_json::from_slice(&reply.body).unwrap()
    }

    /// Forced interruption: end the server without the guarded owner and
    /// release the writer once every connection task let go.
    async fn interrupt(self) {
        self.service.abort();
        let _ = self.service.await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while Arc::strong_count(&self.admission) > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("connection tasks released the admission");
        drop(self.admission);
    }
}

/// The CLI's own host path: select, attach and request over the approved
/// Unix socket as `nacre --json node <method>` does.
async fn cli(launcher: &Launcher, operation: &str) -> serde_json::Value {
    let codec = OperationCodec::new(operation).unwrap();
    let response = launcher.request(&codec, b"{}", Client::Cli).await.unwrap();
    serde_json::from_slice(&response.into_safe_bytes().unwrap()).unwrap()
}

/// The MCP tool's structured envelope for the assistant's grant.
async fn mcp(launcher: &Launcher, tool: &str) -> serde_json::Value {
    let config = launcher.config().clone();
    let launcher = Launcher::from_config(&config, launcher.data_path()).unwrap();
    crate::local::mcp::call_once(launcher, tool, json!({})).await["structuredContent"].clone()
}

/// `mcp` after the person approved exactly this request on the host console.
async fn mcp_approved(launcher: &Launcher, tool: &str) -> serde_json::Value {
    let config = launcher.config().clone();
    let launcher = Launcher::from_config(&config, launcher.data_path()).unwrap();
    crate::local::mcp::call_approved(launcher, tool, json!({})).await["structuredContent"].clone()
}

fn busy(deadline: &serde_json::Value) -> serde_json::Value {
    json!({"ok":false,"error":{
        "code":"busy","message":"The operation is busy.","hint":"","deadline":deadline
    }})
}

fn warning(status: &serde_json::Value) -> &str {
    assert_eq!(status["ok"], true, "{status}");
    status["data"]["warning"].as_str().unwrap()
}

/// The obligation part of a warning, from the pending alert through the
/// owned trailer. Live telemetry before or after it varies between reads.
fn obligations(warning: &str) -> &str {
    use crate::local::diagnostic::OWNED_REVIEW;

    let start = warning
        .find("Protected work")
        .unwrap_or_else(|| panic!("no obligation alert: {warning}"));
    let end = warning
        .find(OWNED_REVIEW)
        .map_or(warning.len(), |at| at + OWNED_REVIEW.len());
    &warning[start..end]
}

fn escaped(root: &Path) -> Vec<String> {
    match fs::read_to_string(root.join("escaped")) {
        Ok(text) => text.lines().map(str::to_owned).collect(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("read the escape log: {error}"),
    }
}

/// Run one crashing child against the same data root. The parent holds no
/// writer while it runs.
fn crash(root: &Path, phase: &str, expected: i32) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([CHILD, "--exact", "--ignored", "--test-threads=1"])
        .env("NACRE_O50_TREE", root)
        .env("NACRE_O50_PHASE", phase)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{phase}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The owner's view through every client, for both principals. Returns the
/// operator's `pending` and warning.
async fn views(
    served: &Served,
    launcher: &Launcher,
    deadline: &serde_json::Value,
) -> (serde_json::Value, String) {
    let unix = served.unix("node/status").await;
    let tcp = served.tcp("node/status").await;
    let cli_status = cli(launcher, "node/status").await;
    // node/status is outside the unattended read allowlist: the assistant's
    // MCP client reads it only with the person's one-use decision (spec 16,
    // Admission and launch).
    assert_eq!(
        mcp(launcher, "nacre_node_status").await["error"]["code"],
        "human-action-required"
    );
    let assistant = mcp_approved(launcher, "nacre_node_status").await;
    for status in [&unix, &tcp, &cli_status, &assistant] {
        assert_eq!(&status["data"]["pending"], deadline, "{status}");
    }
    let operator = obligations(warning(&unix));
    assert_eq!(operator, obligations(warning(&tcp)));
    assert_eq!(operator, obligations(warning(&cli_status)));
    // Only owned obligations are listed for each principal.
    assert!(
        operator.contains("Protected work remains pending"),
        "{operator}"
    );
    assert!(operator.contains("Yours: 2 pending."), "{operator}");
    assert!(!operator.contains(&label(POST)), "{operator}");
    let assistant = obligations(warning(&assistant));
    assert!(assistant.contains("Yours: 1 pending."), "{assistant}");
    assert!(
        assistant.contains(&format!(
            "exam {} prepared, not sent, unassigned",
            label(POST)
        )),
        "{assistant}"
    );
    for id in [SENT, UNSENT] {
        assert!(!assistant.contains(&label(id)), "{assistant}");
    }
    // Both sockets and the local CLI report the busy stop to the operator.
    let expected = busy(deadline);
    assert_eq!(served.unix("node/stop").await, expected);
    assert_eq!(served.tcp("node/stop").await, expected);
    assert_eq!(cli(launcher, "node/stop").await, expected);
    assert_eq!(
        mcp(launcher, "nacre_node_stop").await["error"]["code"],
        "human-action-required"
    );
    assert!(
        served
            .admission
            .update(|_, node| node.6.check_open())
            .unwrap()
            .is_ok()
    );
    (unix["data"]["pending"].clone(), operator.to_owned())
}

/// Protected bytes and file protection survive each crash and restart, and
/// a consumed send can never be repeated.
fn preserved(served: &Served, data: &Path) {
    served
        .admission
        .update(|_, node| {
            for (principal, id, material) in [
                ("operator", SENT, SENT_OPENING),
                ("operator", UNSENT, UNSENT_OPENING),
                ("assistant", POST, POST_OPENING),
            ] {
                node.5
                    .review(principal, id, |_, bytes| {
                        assert_eq!(bytes, material);
                        Ok(())
                    })
                    .unwrap();
            }
            assert_eq!(
                node.5.review("assistant", SENT, |_, _| Ok(())),
                Err(Code::NotFound)
            );
            let pin = node.0.read_status().unwrap();
            assert_eq!(
                node.5.transmit(
                    "operator",
                    &pin,
                    SENT,
                    |_| panic!("a consumed send is never rechecked again"),
                    |_| -> Result<(), Code> { panic!("automatic resend") }
                ),
                Err(Code::Busy)
            );
        })
        .unwrap();
    for entry in fs::read_dir(data.join("obligations")).unwrap() {
        let mode = entry.unwrap().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "obligation files stay private");
    }
}

/// The production adapters on the archive itself: the recovered duties,
/// the exam source, the landed-opening lookup and the retry recheck.
fn adapters(served: &Served, trial: nacre_order::Trial) {
    use crate::{
        local::recovered,
        training::{
            Allowance,
            recovery::{self, Kind as Duty, State},
            reveal::{Review, tests::approved},
        },
    };

    served
        .admission
        .update(|_, node| {
            let pin = node.0.read_status().unwrap();
            let branch = recovered::Checked::new(&node.0, &pin).unwrap();
            let duties = recovered::duties(&node.5, &branch).unwrap();
            let states: Vec<_> = duties
                .iter()
                .map(|duty| (duty.id, duty.kind, duty.state, duty.exposed, duty.trial))
                .collect();
            assert_eq!(
                states,
                [
                    (SENT, Duty::Edit, State::Uncertain, true, Some(trial)),
                    (UNSENT, Duty::Edit, State::Unsent, false, Some(trial)),
                    // The seal is not escrowed on this archive, so the
                    // production exam source keeps the post pending.
                    (POST, Duty::Exam, State::Enrolled, false, None),
                ]
            );
            assert_eq!(recovery::guard(&duties), recovery::Guard::Busy(Some(trial)));
            // Nothing on this branch is final: no record settles.
            assert!(
                recovered::settle_final(&mut node.5, &branch)
                    .unwrap()
                    .is_empty()
            );

            // The landed-opening lookup by opening ID: before b, and for a
            // registration this branch never indexed, nothing landed.
            let review = Review {
                commit: SENT,
                opening: [0x5e; 32],
                author: [1; 32],
                seed: [2; 32],
                view: [3; 32],
                draw: [4; 32],
                input: [5; 32],
                payload: [6; 32],
                length: 1,
                signed_length: 300,
                signals: 0,
                landing: trial.heights.b,
                expected: None,
                rebase: false,
            };
            let mut lookups = 8;
            for landing in [pin.at().height + 1, pin.at().height] {
                let review = Review { landing, ..review };
                assert!(matches!(
                    recovered::landed_opening(&node.0, &pin, &review, &mut lookups),
                    Ok(None)
                ));
            }

            // A retry is rechecked on the live branch and sends nothing.
            let recheck = |review: Review| recovery::Recheck {
                review,
                prepared_at: (pin.at().height, pin.at().block_id),
                approval: approved(review),
                authority: true,
                remaining: Allowance {
                    work: 1,
                    scratch: 1,
                },
                demand: Allowance {
                    work: 1,
                    scratch: 1,
                },
            };
            for (principal, id, expected) in [
                ("assistant", SENT, Code::NotFound),
                ("operator", [0x0d; 32], Code::NotFound),
                // Neither edit is enrolled on this branch.
                ("operator", SENT, Code::StaleReference),
                ("operator", UNSENT, Code::StaleReference),
            ] {
                let review = Review {
                    commit: id,
                    ..review
                };
                assert_eq!(
                    recovered::retry(&node.5, &node.0, principal, id, recheck(review)),
                    Err(expected),
                    "{principal}"
                );
            }
            // An approval for a different review is refused first.
            let mut stale = recheck(Review {
                commit: SENT,
                ..review
            });
            stale.approval = approved(Review {
                draw: [9; 32],
                ..stale.review
            });
            assert_eq!(
                recovered::retry(&node.5, &node.0, "operator", SENT, stale),
                Err(Code::HumanActionRequired)
            );
        })
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_pending() {
    let (tree, launcher) = fixture();
    let root = tree.0.clone();
    let path = launcher.data_path().to_owned();
    copy_tokenizer(&path);
    let data = launcher.root(RootKind::Data).unwrap();
    let (bundle, _, _, _) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&bundle.genesis);
    trial_archive::publish(&path, &bundle, Stage::MainOne, 1..=2);

    // Crash before the send, inside the live recheck: the record is
    // durable, nothing left the node. Then crash after the bytes escaped
    // and before any acknowledgment.
    crash(&root, "before", BEFORE_SEND);
    crash(&root, "after", AFTER_SEND);
    assert_eq!(
        escaped(&root),
        vec![blake3::hash(SENT_OPENING).to_hex().to_string()]
    );

    let started = std::time::Instant::now();
    let served = Served::start(&launcher).await;
    println!("restart after the crashes took {:?}", started.elapsed());
    let trial = served
        .admission
        .update(|_, node| node.0.read_status().unwrap().trial(1).unwrap())
        .unwrap();
    let encoded =
        crate::local::codec::encode_error(Code::Busy, Some(&deadline_value(trial))).unwrap();
    let deadline =
        serde_json::from_slice::<serde_json::Value>(&encoded).unwrap()["error"]["deadline"].clone();
    let (pending, first) = views(&served, &launcher, &deadline).await;
    assert_eq!(pending, deadline);
    assert!(
        first.contains(&format!(
            "edit {} sent, unconfirmed, last {}",
            label(SENT),
            trial.heights.b
        )),
        "{first}"
    );
    assert!(
        first.contains(&format!(
            "edit {} prepared, not sent, last {}",
            label(UNSENT),
            trial.heights.b
        )),
        "{first}"
    );
    preserved(&served, &path);
    adapters(&served, trial);
    served.interrupt().await;

    // Restart twice with the tip at the landing b: a timeout never settles
    // a duty, the history and the owner's view are identical, and nothing
    // is published.
    trial_archive::publish(&path, &bundle, Stage::MainOne, 3..=trial.heights.b);
    let mut seen = Vec::new();
    for _ in 0..2 {
        let served = Served::start(&launcher).await;
        seen.push(views(&served, &launcher, &deadline).await);
        preserved(&served, &path);
        served.interrupt().await;
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[0].1, first);
    assert_eq!(escaped(&root).len(), 1, "restart published nothing");

    // The owner cancels the sent edit. The cancellation keeps the duty
    // pending and the stop busy, and restart publishes nothing.
    let served = Served::start(&launcher).await;
    served
        .admission
        .update(|_, node| node.5.cancel("operator", SENT).unwrap())
        .unwrap();
    let (_, cancelled) = views(&served, &launcher, &deadline).await;
    assert!(
        cancelled.contains(&format!("edit {} cancelled, still occupied", label(SENT))),
        "{cancelled}"
    );
    served.interrupt().await;
    let served = Served::start(&launcher).await;
    assert_eq!(views(&served, &launcher, &deadline).await.1, cancelled);
    preserved(&served, &path);
    assert_eq!(escaped(&root).len(), 1, "cancellation published nothing");

    // Resolve: the never-sent records close by their owners; the sent one
    // only by the owner's checked terminal observation at a finalized
    // point. Until the last closes, stop stays busy with the nearest.
    served
        .admission
        .update(|_, node| {
            node.5.discard_unsent("assistant", POST).unwrap();
            node.5.discard_unsent("operator", UNSENT).unwrap();
            assert_eq!(node.5.discard_unsent("operator", SENT), Err(Code::Busy));
        })
        .unwrap();
    assert_eq!(served.tcp("node/stop").await, busy(&deadline));
    let mut shutdown = served
        .admission
        .update(|_, node| {
            let pin = node.0.read_status().unwrap();
            let finalized = pin.finalized().unwrap();
            node.5
                .observe("operator", &pin, SENT, Observation::Settled(finalized))
                .unwrap();
            node.6.subscribe()
        })
        .unwrap();
    assert_eq!(
        cli(&launcher, "node/stop").await,
        json!({"ok":true,"data":{"accepted":true}})
    );
    assert!(*shutdown.wait_for(|requested| *requested).await.unwrap());
    served
        .admission
        .update(|_, node| assert_eq!(node.8.queued(), 0, "stop drained queued transfers"))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while served.unix.exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the accepted stop closed the listeners");
    served.interrupt().await;

    // A clean restart: nothing pending, every record kept in history.
    let served = Served::start(&launcher).await;
    let status = served.unix("node/status").await;
    assert!(!warning(&status).contains("Protected work"), "{status}");
    assert!(!warning(&status).contains("Yours"), "{status}");
    served
        .admission
        .update(|_, node| {
            assert!(!node.5.has_pending());
            assert_eq!(node.5.history("operator").count(), 2);
            assert_eq!(node.5.history("assistant").count(), 1);
        })
        .unwrap();
    assert_eq!(
        served.unix("node/stop").await,
        json!({"ok":true,"data":{"accepted":true}})
    );
    served.interrupt().await;
    assert_eq!(escaped(&root).len(), 1);
}

#[test]
#[ignore = "restart_pending subprocess entry point"]
fn restart_pending_child() {
    let root = PathBuf::from(std::env::var_os("NACRE_O50_TREE").unwrap());
    let config = Root::test_approved(&root.join("config"));
    let launcher = Launcher::from_config(&config, &root.join("data")).unwrap();
    let (mut node, _lock) = open(
        &launcher,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    let genesis = pin.ancestor(0).unwrap();
    let window = Assignment {
        at: pin.at(),
        deadline: pin.trial(1).unwrap(),
    };
    match std::env::var("NACRE_O50_PHASE").unwrap().as_str() {
        "before" => {
            node.5
                .prepare(
                    "assistant",
                    &pin,
                    enrollment(POST, Kind::Exam, genesis),
                    None,
                    POST_OPENING,
                )
                .unwrap();
            node.5
                .prepare(
                    "operator",
                    &pin,
                    enrollment(UNSENT, Kind::Edit, genesis),
                    Some(window),
                    UNSENT_OPENING,
                )
                .unwrap();
            let _ = node.5.transmit(
                "operator",
                &pin,
                UNSENT,
                // The process dies during the live recheck, before the
                // send is marked and before any byte leaves.
                |_| std::process::exit(BEFORE_SEND),
                |_| -> Result<(), Code> { unreachable!("no send before the recheck") },
            );
        }
        "after" => {
            node.5
                .prepare(
                    "operator",
                    &pin,
                    enrollment(SENT, Kind::Edit, genesis),
                    Some(window),
                    SENT_OPENING,
                )
                .unwrap();
            let _ = node.5.transmit(
                "operator",
                &pin,
                SENT,
                |_| Ok(()),
                |material| -> Result<(), Code> {
                    // The bytes escape, then the process dies before any
                    // acknowledgment or inclusion is observed.
                    let mut log = fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .mode(0o600)
                        .open(root.join("escaped"))
                        .unwrap();
                    writeln!(log, "{}", blake3::hash(material).to_hex()).unwrap();
                    log.sync_all().unwrap();
                    std::process::exit(AFTER_SEND)
                },
            );
        }
        phase => panic!("unknown restart_pending phase {phase}"),
    }
    unreachable!("the child crashes around the send");
}
