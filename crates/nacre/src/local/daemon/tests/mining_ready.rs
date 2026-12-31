//! Unattended mining waits for a running transport, a running sync job and a
//! checked head that a complete follow round found current. It holds work
//! again when any of them lapses, never publishes a block found meanwhile,
//! and reports a failed mining thread or a resource overrun through the
//! guarded stop and the exit status.

use std::{
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use nacre_codec::{Encode, Hash};
use nacre_host::service::Usage;
use nacre_order::node::{At, BlockInput, Select};
use nacre_p2p::{Control, Get, Hello, Locate, SidecarMessage};

use super::{staging::Served, *};
use crate::{
    local::{
        follow, host_state::Warning, launcher::RootKind, limits, manifest::schema::Code, miner,
        serve::Owner,
    },
    mining::host::{Host, Mined, stage_found},
    proofs::sync,
};

const OPERATIONS: &[&str] = &["node/status"];
const PAYOUT: Hash = [0x73; 32];
const PEER: Hash = [0x71; 32];
const SECOND: Hash = [0x74; 32];
/// The training policy's own payout, which `node start` serves.
const TRAINING: Hash = [0x61; 32];
const JOB: Hash = [0x5a; 32];

fn hex(hash: Hash) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

/// A node on the short private definition.
fn node_tree() -> (TempTree, Launcher) {
    let (tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    grant_fixture::short_definition(path);
    (tree, launcher)
}

/// The mining host for `PAYOUT`, as `mining run` starts it.
fn start_miner(
    admission: &Arc<Admission<Node>>,
    launcher: &Launcher,
    isolated: bool,
) -> (miner::Miner, miner::Halt) {
    private::replace(
        launcher.config(),
        miner::CONFIG,
        json!({"version":1,"payout":hex(PAYOUT),"isolated":isolated})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let config = miner::MiningConfig {
        payout: PAYOUT,
        grant: None,
        isolated: false,
    }
    .check(launcher.config())
    .unwrap();
    assert_eq!(config.isolated, isolated);
    miner::start(admission, config, NonZeroUsize::MIN, &[0; 32]).unwrap()
}

/// What a page start on this node's data directory is saved with.
fn start_identity(launcher: &Launcher) -> Hash {
    let data = launcher.root(RootKind::Data).unwrap();
    miner::start_identity(launcher.data_path(), data).unwrap()
}

fn head(admission: &Admission<Node>) -> At {
    admission
        .update(|_, node| node.0.read(Select::Head).unwrap().snapshot().head)
        .unwrap()
}

fn readiness(admission: &Admission<Node>) -> Result<(), Warning> {
    admission
        .update(|_, node| miner::readiness(node).map(drop))
        .unwrap()
}

/// The answer of `work/mining-status` for `PAYOUT` at the head.
fn status(admission: &Admission<Node>) -> Value {
    admission
        .update(|_, node| {
            let head = node.0.read(Select::Head).unwrap().snapshot();
            crate::local::mining_reads::status_at(node, head, head.head, PAYOUT).unwrap()
        })
        .unwrap()
}

/// `active` and `warning` of `work/mining-status` for `PAYOUT` at the head,
/// and whether it shows a template.
fn mining_status(admission: &Admission<Node>) -> (bool, String, bool) {
    let status = status(admission);
    let active = status.get("active") == Some(&Value::Bool(true));
    let warning = status
        .get("warning")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let template = status.get("template") != Some(&Value::Null);
    (active, warning, template)
}

/// Every `node/logs` text so far.
fn logs(admission: &Admission<Node>) -> Vec<String> {
    let (entries, _) = admission
        .update(|_, node| node.16.logs(None, 1024, None).unwrap())
        .unwrap();
    entries
        .iter()
        .map(|entry| {
            entry
                .get("text")
                .and_then(Value::as_str)
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// A child of the head that the miner could have found.
fn found(admission: &Admission<Node>) -> BlockInput {
    admission
        .update(|_, node| {
            let parent = node.0.read(Select::Head).unwrap().at().block_id;
            node.0.fixture_payment(parent, PAYOUT, &[]).unwrap()
        })
        .unwrap()
}

/// A peer node `blocks` ahead of genesis on the same definition, serving its
/// checked branch as the follower's only source.
fn peer(blocks: usize) -> (TempTree, Served, Hello) {
    let (tree, launcher) = node_tree();
    let (mut node, _lock) = open(
        &launcher,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let genesis = node.0.read(Select::Height(0)).unwrap().at().block_id;
    let mut tip = genesis;
    for _ in 0..blocks {
        tip = node.0.stage_fixture_payment(tip, [0x61; 32]).unwrap();
        node.0.follow([]).unwrap();
    }
    let at = node.0.read(Select::Head).unwrap().at();
    assert_eq!(at.block_id, tip);
    let hello = checked_domain(at, genesis, nacre_p2p::DataProtocol::Origin, &[]).unwrap();
    let served = Served {
        owner: Owner::new(hello.route),
        node,
        route: hello.route,
        key: PEER,
        asking: [0x72; 32],
    };
    (tree, served, hello)
}

/// The daemon's transport with `hello` from the connected peer, and its
/// saved sync job, as a restarted node finds them before its first round.
fn connect(admission: &Admission<Node>, hello: &Hello) {
    admission
        .update(|_, node| {
            let at = node.0.read(Select::Head).unwrap().at();
            node.16.test_source(hello.clone(), PEER, hello.clone());
            node.16.test_running();
            let net = nacre_crypto::Net::new(at.network, at.fork).unwrap();
            node.17.start("operator", net, JOB).unwrap();
        })
        .unwrap();
}

fn worker_round(
    admission: &Admission<Node>,
    session: &mut follow::Session,
    hello: &Hello,
    wire: &mut impl sync::Wire,
) -> bool {
    let remote = hello.encode_to_vec();
    follow::test_worker_round(admission, session, &[(PEER, &remote)], wire).unwrap()
}

/// `blocks_won` is the number of blocks in the chain that paid `PAYOUT`,
/// whether or not a miner runs. A restart keeps it and a longer branch
/// without one of the blocks lowers it.
#[test]
fn blocks_won_counts_the_chain_and_not_the_mining_run() {
    let won = |admission: &Admission<Node>| {
        let status = status(admission);
        let won = status.get("blocks_won").and_then(Value::as_str).unwrap();
        won.parse::<u64>().unwrap()
    };
    let stage = |admission: &Admission<Node>, mut parent: Hash, payouts: &[Hash]| {
        admission
            .update(|_, node| {
                for &payout in payouts {
                    parent = node.0.stage_fixture_payment(parent, payout).unwrap();
                }
                node.0.follow([]).unwrap();
                assert_eq!(node.0.read(Select::Head).unwrap().at().block_id, parent);
                parent
            })
            .unwrap()
    };
    let other = [0x61; 32];

    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let genesis = head(&admission).block_id;
    assert_eq!(won(&admission), 0);
    let first = stage(&admission, genesis, &[PAYOUT]);
    stage(&admission, first, &[other, PAYOUT]);
    assert_eq!(won(&admission), 2);
    drop(admission);

    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    assert_eq!(won(&admission), 2, "no miner has started since");
    let (miner, halt) = start_miner(&admission, &launcher, true);
    assert_eq!(won(&admission), 2, "a new mining run starts no new count");
    halt.request();
    miner.drain().map(drop).unwrap();

    stage(&admission, first, &[other; 3]);
    assert_eq!(won(&admission), 1, "the undone block still counts");
}

/// On a node with a training payout a saved page start for this data
/// directory resumes at node start and holds production before the
/// training producer's first step. That producer makes no block while the
/// page's miner runs, and stopping the miner returns production to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_page_start_holds_the_training_producer_until_it_stops() {
    let (_tree, launcher) = node_tree();
    let training = launcher
        .root(RootKind::Data)
        .unwrap()
        .create_dir("training")
        .unwrap();
    let policy = json!({"version":1,"payout":TRAINING,"grants":[]});
    private::replace(&training, "policy.json", policy.to_string().as_bytes()).unwrap();
    // Without peers the page's miner waits for a transport and finds
    // nothing, so only the turn tells the producers apart.
    let setup = miner::Setup {
        payout: PAYOUT,
        grant: None,
        isolated: false,
        threads: Some(1),
        start: true,
        data: Some(start_identity(&launcher)),
    };
    private::replace(launcher.config(), miner::CONFIG, &setup.encode().unwrap()).unwrap();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let payout = admission.update(|_, node| node.13.payout()).unwrap();
    assert_eq!(payout, Ok(TRAINING));

    let (producer, control) =
        crate::local::daemon::start_producers(&admission, &launcher, None).unwrap();
    let turn = admission.update(|_, node| node.13.turn()).unwrap();
    let running = || admission.update(|_, node| node.22.running()).unwrap();
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let end = Instant::now() + Duration::from_secs(60);
        while !done() {
            assert!(Instant::now() < end, "{what}");
            thread::sleep(Duration::from_millis(50));
        }
    };
    until("the saved start runs the page's miner", &|| running().0);
    assert_eq!(running(), (true, None));
    assert_eq!(turn.seen(), (true, 0), "the producer stepped first");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        turn.seen(),
        (true, 0),
        "the producer stepped beside the miner"
    );

    admission
        .update(|_, node| node.22.send(miner::Order::Stop))
        .unwrap()
        .unwrap();
    until("the producer steps again", &|| {
        let (held, steps) = turn.seen();
        !held && steps > 0
    });
    assert_eq!(running(), (false, None));
    control.finish();
    producer.abort();
    let _ = producer.await;
}

/// A page start saved for the data directory's path alone does not
/// resume at node start: it waits for a new confirmation on the
/// directory the node opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_saved_for_the_path_alone_does_not_resume() {
    let (_tree, launcher) = node_tree();
    let setup = miner::Setup {
        payout: PAYOUT,
        grant: None,
        isolated: false,
        threads: Some(1),
        start: true,
        data: Some(miner::data_identity(launcher.data_path())),
    };
    private::replace(launcher.config(), miner::CONFIG, &setup.encode().unwrap()).unwrap();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let (producer, control) =
        crate::local::daemon::start_producers(&admission, &launcher, None).unwrap();
    // A resumed start holds production before the producers return.
    let turn = admission.update(|_, node| node.13.turn()).unwrap();
    assert!(!turn.seen().0, "a start bound to the path alone resumed");
    let running = admission.update(|_, node| node.22.running()).unwrap();
    assert_eq!(running, (false, None));
    control.finish();
    producer.abort();
    let _ = producer.await;
}

/// A stop accepted after the producers start but before the training
/// producer first runs ends that producer, on the daemon's one-thread
/// runtime as well.
#[tokio::test]
async fn a_stop_before_the_first_producer_poll_ends_the_producer() {
    let (_tree, launcher) = node_tree();
    let training = launcher
        .root(RootKind::Data)
        .unwrap()
        .create_dir("training")
        .unwrap();
    let policy = json!({"version":1,"payout":TRAINING,"grants":[]});
    private::replace(&training, "policy.json", policy.to_string().as_bytes()).unwrap();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let (producer, control) =
        crate::local::daemon::start_producers(&admission, &launcher, None).unwrap();
    // Nothing has yielded to the spawned producer yet.
    admission.update(|_, node| node.6.accept()).unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(10), producer).await;
    assert!(
        ended.is_ok_and(|joined| joined.is_ok()),
        "the producer missed the stop"
    );
    control.finish();
}

/// The page's miner mines a transfer queued on a node with a training
/// payout, as the host runner of `mining run` does: in the first block
/// it finds, for the miner's own payout. The training producer never
/// steps meanwhile.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_page_miner_mines_a_queued_transfer_for_its_own_payout() {
    use super::payment::Funded;

    let Funded {
        _tree,
        launcher,
        mut node,
        lock,
        net,
        sender,
        ..
    } = super::payment::funded();
    node.13.set_payout(Some(TRAINING));
    let data = launcher.root(RootKind::Data).unwrap().clone();
    let (id, signed) = super::relay::signed_transfer(net, &sender, 0);
    crate::local::human_tx::enqueue(&data, id, &signed, || Ok(())).unwrap();
    let auth = Auth::start_locked(&data, launcher.config().clone(), net, lock).unwrap();
    let admission = Arc::new(Admission::new(
        auth,
        Journal::open(&data).unwrap(),
        node,
        Hosting::Standalone,
    ));
    // The private fixture network mines without peers.
    let setup = miner::Setup {
        payout: PAYOUT,
        grant: None,
        isolated: true,
        threads: Some(1),
        start: true,
        data: Some(start_identity(&launcher)),
    };
    private::replace(launcher.config(), miner::CONFIG, &setup.encode().unwrap()).unwrap();
    let start = head(&admission);
    let included = || {
        admission
            .update(|_, node| {
                !node
                    .0
                    .read(Select::Head)
                    .unwrap()
                    .history_matches(id)
                    .is_empty()
            })
            .unwrap()
    };
    assert!(!included());

    let started = Instant::now();
    let (producer, control) =
        crate::local::daemon::start_producers(&admission, &launcher, None).unwrap();
    let turn = admission.update(|_, node| node.13.turn()).unwrap();
    while !included() {
        let (_, failure) = admission.update(|_, node| node.22.running()).unwrap();
        assert_eq!(failure, None, "the page's miner failed");
        assert!(
            started.elapsed() < Duration::from_secs(900),
            "the transfer was not mined"
        );
        thread::sleep(Duration::from_millis(200));
    }
    println!(
        "the page's miner mined the transfer after {:?}",
        started.elapsed()
    );
    assert_eq!(turn.seen(), (true, 0), "the training producer stepped");
    // The first block since the start carries the transfer, and every
    // block since is the page miner's, paid to its payout.
    let (first, paid) = admission
        .update(|_, node| {
            let first = node.0.read(Select::Height(start.height + 1)).unwrap();
            let first = !first.history_matches(id).is_empty();
            let top = node.0.read(Select::Head).unwrap().at().height;
            let paid = ((start.height + 1)..=top)
                .map(|height| {
                    let pin = node.0.read(Select::Height(height)).unwrap();
                    pin.header().unwrap().producer
                })
                .collect::<Vec<_>>();
            (first, paid)
        })
        .unwrap();
    assert!(first, "an empty block went before the queued transfer");
    assert!(
        !paid.is_empty() && paid.iter().all(|producer| *producer == PAYOUT),
        "{paid:?}"
    );
    control.finish();
    assert!(!turn.seen().0, "a stopped miner keeps production");
    producer.abort();
    let _ = producer.await;
}

/// A foreground miner has a payout but no dashboard start or stop control.
/// The last payout on disk must not identify a miner that has stopped.
#[test]
fn dashboard_follows_the_foreground_payout_only_while_live() {
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let setup = || {
        admission
            .update(|_, node| crate::local::page_actions::setup_reply(node))
            .unwrap()
            .unwrap()
    };
    assert_eq!(setup().get("payout"), Some(&Value::Null));

    let (miner, halt) = start_miner(&admission, &launcher, true);
    let shown = setup();
    assert_eq!(shown.get("payout"), Some(&Value::String(hex(PAYOUT))));
    assert_eq!(shown.get("available"), Some(&Value::Bool(false)));
    assert_eq!(shown.get("running"), Some(&Value::Bool(false)));
    assert_eq!(
        shown.get("state").and_then(Value::as_str),
        Some("mining-run")
    );

    halt.request();
    miner.drain().map(drop).unwrap();
    assert_eq!(setup().get("payout"), Some(&Value::Null));
}

/// A miner started with a running transport and no peer issues no
/// template, produces no block and reports why it waits.
#[test]
fn start_without_a_peer_issues_no_work() {
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let genesis = head(&admission);
    let hello = admission
        .update(|_, node| {
            let id = node.0.read(Select::Height(0)).unwrap().at().block_id;
            checked_domain(genesis, id, nacre_p2p::DataProtocol::Origin, &[]).unwrap()
        })
        .unwrap();
    admission
        .update(|_, node| {
            node.16.test_local(hello.clone());
            node.16.test_running();
        })
        .unwrap();
    assert_eq!(readiness(&admission), Err(Warning::NoPeer));
    let (mut miner, halt) = start_miner(&admission, &launcher, false);
    let mining = thread::spawn(move || {
        let result = miner.run(miner::host_time, 4096, |_| false);
        let waiting = miner.host().waiting();
        (result, waiting, miner.drain().map(drop))
    });
    thread::sleep(Duration::from_secs(2));
    assert_eq!(mining_status(&admission), (false, "no-peer".into(), false));
    halt.request();
    let (result, waiting, drained) = mining.join().unwrap();
    assert_eq!(result, Ok(()));
    assert_eq!(drained, Ok(()));
    assert_eq!(waiting, Some(Warning::NoPeer));
    assert_eq!(head(&admission), genesis, "an isolated miner produced");
    let data = launcher.root(RootKind::Data).unwrap();
    assert!(
        crate::local::host_state::history(data).unwrap().is_empty(),
        "a template was issued without a peer"
    );
    assert!(
        logs(&admission)
            .iter()
            .any(|text| text == "Mining waits: no usable peer."),
        "{:?}",
        logs(&admission)
    );
}

/// A restarted node behind its peer waits through its saved sync
/// job's catch-up. Only a complete round that finds nothing new makes the
/// head current, and a block found before that is never published.
#[test]
fn stale_restart_waits_for_a_current_checked_parent() {
    let (_peer_tree, mut wire, hello) = peer(3);
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let start = head(&admission);
    assert_eq!(start.height, 0);
    connect(&admission, &hello);
    // The saved job has not yet run in this process.
    assert_eq!(readiness(&admission), Err(Warning::NotFollowing));
    let (mut miner, _halt) = start_miner(&admission, &launcher, false);
    assert_eq!(miner.host_mut().ready(), Ok(false));
    assert_eq!(miner.host().waiting(), Some(Warning::NotFollowing));
    let stale = found(&admission);
    assert_eq!(
        stage_found(miner.host(), &[], None, |_| Ok(Some(stale))),
        Ok(Mined::Stale)
    );
    assert_eq!(head(&admission), start, "a stale miner published");

    let storage = launcher.data_path().to_owned();
    let mut session = follow::Session::open(&storage, hello.clone()).unwrap();
    // The first round fetches the peer's history: still catching up.
    assert!(worker_round(&admission, &mut session, &hello, &mut wire));
    assert_eq!(head(&admission).height, 3);
    assert_eq!(readiness(&admission), Err(Warning::CatchingUp));
    assert_eq!(miner.host_mut().ready(), Ok(false));
    assert_eq!(miner.host().waiting(), Some(Warning::CatchingUp));
    // A round with nothing new: the head is current.
    assert!(!worker_round(&admission, &mut session, &hello, &mut wire));
    assert_eq!(readiness(&admission), Ok(()));
    assert_eq!(miner.host_mut().ready(), Ok(true));
    assert_eq!(miner.host().waiting(), None);

    // Its own child of the current head is published and stays current.
    let current = head(&admission);
    let child = found(&admission);
    let Ok(Mined::Staged(at)) = stage_found(miner.host(), &[], None, |_| Ok(Some(child))) else {
        panic!("the ready miner's block was not published");
    };
    assert_eq!(at.height, current.height + 1);
    assert_eq!(readiness(&admission), Ok(()));
    let texts = logs(&admission);
    assert!(
        texts
            .iter()
            .any(|text| text == "Mining waits: the sync job is not running.")
            && texts
                .iter()
                .any(|text| text == "Mining resumed on a current checked parent."),
        "{texts:?}"
    );
}

/// A halted miner publishes no block it found, as when the page replaces
/// it while its check runs with the lock released. The staging never
/// runs, so the parent stays open for the miner that replaces it.
#[test]
fn a_halted_miner_publishes_no_found_block() {
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let before = head(&admission);
    // Isolated, so only the halt keeps the block back.
    let (miner, halt) = start_miner(&admission, &launcher, true);
    halt.request();
    let block = found(&admission);
    let completed = std::cell::Cell::new(false);
    let staged = stage_found(miner.host(), &[], None, |_| {
        completed.set(true);
        Ok(Some(block))
    });
    assert_eq!(staged, Ok(Mined::Stale));
    assert!(!completed.get(), "a halted miner completed its block");
    assert_eq!(head(&admission), before, "a halted miner published");
}

/// A lost link holds work and refuses a found block. The reconnected
/// peer makes the head current again only after a complete round.
#[test]
fn lost_link_pauses_and_resumes_after_a_round() {
    let (_peer_tree, mut wire, hello) = peer(1);
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    connect(&admission, &hello);
    let storage = launcher.data_path().to_owned();
    let mut session = follow::Session::open(&storage, hello.clone()).unwrap();
    assert!(worker_round(&admission, &mut session, &hello, &mut wire));
    assert!(!worker_round(&admission, &mut session, &hello, &mut wire));
    assert_eq!(readiness(&admission), Ok(()));
    let (mut miner, _halt) = start_miner(&admission, &launcher, false);
    assert_eq!(miner.host_mut().ready(), Ok(true));

    // The only peer disconnects.
    admission
        .update(|_, node| node.16.test_peer(PEER, None))
        .unwrap();
    assert_eq!(readiness(&admission), Err(Warning::NoPeer));
    assert_eq!(miner.host_mut().ready(), Ok(false));
    assert_eq!(mining_status(&admission), (false, "no-peer".into(), false));
    let before = head(&admission);
    let block = found(&admission);
    assert_eq!(
        stage_found(miner.host(), &[], None, |_| Ok(Some(block))),
        Ok(Mined::Stale)
    );
    assert_eq!(
        head(&admission),
        before,
        "a block was published without a peer"
    );

    // It returns: a new link, which no round has confirmed yet.
    admission
        .update(|_, node| node.16.test_peer(PEER, Some(hello.clone())))
        .unwrap();
    assert_eq!(readiness(&admission), Err(Warning::CatchingUp));
    assert_eq!(miner.host_mut().ready(), Ok(false));
    assert!(!worker_round(&admission, &mut session, &hello, &mut wire));
    assert_eq!(readiness(&admission), Ok(()));
    assert_eq!(miner.host_mut().ready(), Ok(true));
    assert_eq!(mining_status(&admission).1, "");
}

/// A transport that stays down ends the miner with an error after a
/// bounded wait, and isolated mining needs an explicit private choice.
#[test]
fn missing_transport_ends_the_miner_after_its_bound() {
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    assert_eq!(readiness(&admission), Err(Warning::NoTransport));
    let (mut miner, _halt) = start_miner(&admission, &launcher, false);
    assert_eq!(miner.host_mut().ready(), Ok(false));
    assert_eq!(miner.host().waiting(), Some(Warning::NoTransport));
    miner
        .host_mut()
        .test_transport_absent_since(Instant::now() - miner::TRANSPORT_LOSS);
    assert_eq!(miner.host_mut().ready(), Err(Code::Unavailable));
    drop(miner);

    // The private network's isolated choice mines without a transport.
    let (mut isolated, _halt) = start_miner(&admission, &launcher, true);
    assert_eq!(isolated.host_mut().ready(), Ok(true));
    let child = found(&admission);
    assert!(matches!(
        stage_found(isolated.host(), &[], None, |_| Ok(Some(child))),
        Ok(Mined::Staged(_))
    ));
    // A malformed choice permits no mining.
    private::replace(
        launcher.config(),
        miner::CONFIG,
        json!({"version":1,"payout":hex(PAYOUT),"isolated":"yes"})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    assert!(
        miner::MiningConfig {
            payout: PAYOUT,
            grant: None,
            isolated: false,
        }
        .check(launcher.config())
        .is_err()
    );
}

/// A mining thread that ends before the node stops, also by a panic,
/// is reported: the supervision stops the node through the guarded stop and
/// the run's exit status carries the failure.
#[test]
fn lost_mining_thread_stops_the_node_with_a_failure() {
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let ended = Arc::new(AtomicBool::new(false));
    let outcome = limits::Outcome::default();
    let mut next = None;
    let now = Instant::now();
    // A running miner: nothing to report.
    assert!(!limits::step(
        &admission,
        None,
        Some(&ended),
        &outcome,
        &mut next,
        now
    ));
    assert_eq!(outcome.failure(), None);

    // The thread unwinds: its guard still marks it ended.
    let flag = Arc::clone(&ended);
    let panicked = thread::spawn(move || {
        let _ended = Ended(Some(flag));
        panic!("mining worker lost");
    })
    .join();
    assert!(panicked.is_err());
    assert!(ended.load(Ordering::Acquire));
    assert!(limits::step(
        &admission,
        None,
        Some(&ended),
        &outcome,
        &mut next,
        now
    ));
    assert_eq!(outcome.failure(), Some(Code::Internal));
    assert!(
        admission
            .update(|_, node| node.6.check_open().is_err())
            .unwrap(),
        "the node did not stop"
    );
    assert!(
        logs(&admission)
            .iter()
            .any(|text| text
                == "Mining stopped after a failure. The node stops once its duties allow."),
        "{:?}",
        logs(&admission)
    );
    // A stopped node is not stopped again.
    assert!(!limits::step(
        &admission,
        None,
        Some(&ended),
        &outcome,
        &mut next,
        now
    ));

    // The exit status: the thread's error, a panic, else the failure.
    let status = |mined| exit_status(mined, &outcome).map_err(|failure| failure.details().0);
    assert_eq!(status(Some(Ok(Err(Code::Unavailable)))), Err(3));
    assert_eq!(status(Some(Err(Box::new(())))), Err(3));
    assert_eq!(status(Some(Ok(Ok(())))), Err(3));
    assert!(exit_status(Some(Ok(Ok(()))), &limits::Outcome::default()).is_ok());
}

/// At its memory ceiling the service holds mining work and sheds
/// the running search. Staying above it past the grace stops the node with
/// a failure, so the overrun is bounded.
#[test]
fn resource_overrun_holds_work_then_stops_the_node() {
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let monitor = Arc::new(limits::Monitor::new(limits::Applied {
        threads: NonZeroUsize::MIN,
        memory_bytes: Some(1 << 30),
        gpu_headroom_bytes: None,
    }));
    let (mut miner, _halt) = start_miner(&admission, &launcher, true);
    miner.host_mut().supervise(Arc::clone(&monitor));
    assert_eq!(miner.host_mut().ready(), Ok(true));
    assert!(!miner.host().shed());

    let reading = |resident_bytes| nacre_host::service::Usage {
        resident_bytes,
        cpu_nanos: 0,
        processes: 2,
    };
    let start = Instant::now();
    monitor.observe(start, reading(1 << 30));
    assert!(miner.host().shed(), "the running search keeps its memory");
    assert_eq!(miner.host_mut().ready(), Ok(false));
    assert_eq!(miner.host().waiting(), Some(Warning::ResourceLimit));
    assert_eq!(
        mining_status(&admission),
        (false, "resource-limit".into(), false)
    );
    let outcome = limits::Outcome::default();
    let mut next = None;
    assert!(!limits::step(
        &admission,
        Some(&monitor),
        None,
        &outcome,
        &mut next,
        start
    ));

    monitor.observe(start + limits::OVERRUN_GRACE, reading(1 << 30));
    assert!(monitor.overrun());
    assert!(limits::step(
        &admission,
        Some(&monitor),
        None,
        &outcome,
        &mut next,
        start + limits::OVERRUN_GRACE
    ));
    assert_eq!(outcome.failure(), Some(Code::LimitExceeded));
    assert!(
        admission
            .update(|_, node| node.6.check_open().is_err())
            .unwrap()
    );
    assert!(
        logs(&admission).iter().any(|text| text
            == "The service stayed above its memory ceiling. The node stops once its duties allow."),
        "{:?}",
        logs(&admission)
    );
}

/// A peer with no selected history to advertise, as in a finality stop:
/// its serving owner answers every discovery query with an empty page that
/// shares no point.
struct Unshared(Served);

impl sync::Wire for Unshared {
    fn generation(&self) -> u64 {
        1
    }

    fn locate(&mut self, _: sync::Peer, query: &Locate) -> Result<SidecarMessage, sync::Error> {
        let page = query.reply(self.0.route, |_| None).unwrap();
        assert!(page.common.is_none() && page.entries.as_slice().is_empty());
        Ok(SidecarMessage::ReceiveControl {
            route: self.0.route,
            peer: self.0.key,
            packet: Control::Page(page),
        })
    }

    fn fetch(&mut self, peer: sync::Peer, get: Get) -> Result<SidecarMessage, sync::Error> {
        sync::Wire::fetch(&mut self.0, peer, get)
    }

    fn invalid_copy(&mut self, _: sync::Peer) {
        panic!("the peer served an invalid copy");
    }
}

/// A restarted node on a stale tip whose only peer answers with an
/// empty page that shares no point has no evidence that its head is
/// current. The round confirms nothing and the miner keeps waiting.
#[test]
fn a_page_without_a_shared_point_confirms_nothing() {
    let (_peer_tree, served, hello) = peer(3);
    let mut wire = Unshared(served);
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let start = head(&admission);
    connect(&admission, &hello);
    let storage = launcher.data_path().to_owned();
    let mut session = follow::Session::open(&storage, hello.clone()).unwrap();
    let (mut miner, _halt) = start_miner(&admission, &launcher, false);
    for _ in 0..2 {
        assert!(!worker_round(&admission, &mut session, &hello, &mut wire));
        assert_eq!(head(&admission), start);
        assert_eq!(readiness(&admission), Err(Warning::CatchingUp));
        assert_eq!(miner.host_mut().ready(), Ok(false));
        assert_eq!(miner.host().waiting(), Some(Warning::CatchingUp));
    }
    let block = found(&admission);
    assert_eq!(
        stage_found(miner.host(), &[], None, |_| Ok(Some(block))),
        Ok(Mined::Stale)
    );
    assert_eq!(head(&admission), start, "a stale miner published");
}

/// Two peers on one wire. While the second peer's discovery query runs,
/// with the writer released, it records whether the miner may publish.
struct Watched {
    served: Served,
    admission: Arc<Admission<Node>>,
    seen: Vec<Result<(), Warning>>,
}

impl sync::Wire for Watched {
    fn generation(&self) -> u64 {
        1
    }

    fn locate(&mut self, peer: sync::Peer, query: &Locate) -> Result<SidecarMessage, sync::Error> {
        if peer.key() == SECOND {
            self.seen.push(readiness(&self.admission));
        }
        let packet = self
            .served
            .owner
            .locate(&self.served.node, query)
            .ok_or(sync::Error::Missing)?;
        Ok(SidecarMessage::ReceiveControl {
            route: self.served.route,
            peer: peer.key(),
            packet,
        })
    }

    fn fetch(&mut self, peer: sync::Peer, get: Get) -> Result<SidecarMessage, sync::Error> {
        let data = self
            .served
            .owner
            .get(&self.served.node, self.served.asking, 1, get);
        Ok(SidecarMessage::FetchResult {
            route: self.served.route,
            peer: peer.key(),
            data,
        })
    }

    fn invalid_copy(&mut self, _: sync::Peer) {
        panic!("the producer served an invalid copy");
    }
}

/// Once a round records a new child of the confirmed head, the
/// confirmation ends under the same writer section. While the round goes
/// on with the writer released, the miner can publish nothing, and only a
/// later round that settles the queue confirms the new head.
#[test]
fn a_pending_child_ends_the_confirmation_at_once() {
    let (_peer_tree, served, hello) = peer(1);
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    connect(&admission, &hello);
    let storage = launcher.data_path().to_owned();
    let mut session = follow::Session::open(&storage, hello.clone()).unwrap();
    let mut wire = Watched {
        served,
        admission: Arc::clone(&admission),
        seen: Vec::new(),
    };
    assert!(worker_round(&admission, &mut session, &hello, &mut wire));
    assert!(!worker_round(&admission, &mut session, &hello, &mut wire));
    let confirmed = head(&admission);
    assert_eq!(confirmed.height, 1);
    assert_eq!(readiness(&admission), Ok(()));

    // The peer extends the confirmed head.
    let tip = wire.served.node.0.read(Select::Head).unwrap().at().block_id;
    wire.served
        .node
        .0
        .stage_fixture_payment(tip, [0x61; 32])
        .unwrap();
    wire.served.node.0.follow([]).unwrap();
    let remote = hello.encode_to_vec();
    let peers = [(PEER, remote.as_slice()), (SECOND, remote.as_slice())];
    assert!(follow::test_worker_round(&admission, &mut session, &peers, &mut wire).unwrap());
    assert_eq!(
        wire.seen,
        [Err(Warning::CatchingUp)],
        "the old confirmation stayed live while a child was pending"
    );
    assert_eq!(head(&admission).height, 2);
    assert_eq!(readiness(&admission), Err(Warning::CatchingUp));
    assert!(!worker_round(&admission, &mut session, &hello, &mut wire));
    assert_eq!(readiness(&admission), Ok(()));
}

/// A node without a miner whose process tree, its own work and its
/// transport child, stays above the CPU bound stops through the guarded
/// stop with a failure once the grace has passed.
#[test]
fn cpu_overrun_stops_a_node_without_a_miner() {
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let monitor = limits::Monitor::new(limits::Applied {
        threads: NonZeroUsize::MIN,
        memory_bytes: None,
        gpu_headroom_bytes: None,
    });
    let outcome = limits::Outcome::default();
    let mut next = None;
    let start = Instant::now();
    // About one core each for the node and its child: two of the one and
    // a half the bound allows.
    let core_seconds = 1_000_000_000;
    let mut stopped_at = None;
    for second in 0..=40u64 {
        let at = start + Duration::from_secs(second);
        monitor.observe(
            at,
            Usage {
                resident_bytes: 0,
                cpu_nanos: second * 2 * core_seconds,
                processes: 2,
            },
        );
        if limits::step(&admission, Some(&monitor), None, &outcome, &mut next, at) {
            stopped_at = Some(Duration::from_secs(second));
            break;
        }
        assert_eq!(outcome.failure(), None, "at {second} s");
    }
    // The rate needs two readings, then the grace runs.
    assert_eq!(
        stopped_at,
        Some(Duration::from_secs(1) + limits::OVERRUN_GRACE)
    );
    assert!(!monitor.overrun(), "memory has no ceiling here");
    assert_eq!(outcome.failure(), Some(Code::LimitExceeded));
    assert!(
        admission
            .update(|_, node| node.6.check_open().is_err())
            .unwrap(),
        "the node did not stop"
    );
    assert!(
        logs(&admission).iter().any(|text| text
            == "The service stayed above its CPU cap. The node stops once its duties allow."),
        "{:?}",
        logs(&admission)
    );
    let status = exit_status(None, &outcome).map_err(|failure| failure.details().0);
    assert_eq!(status, Err(3));
}

/// A resource hold does not reset the transport-loss bound. A held
/// miner whose transport stays down for two minutes ends, and only a
/// returned transport clears the bound.
#[test]
fn resource_hold_keeps_the_transport_loss_bound() {
    let (_tree, launcher) = node_tree();
    let admission = Arc::new(reopen_daemon(&launcher, OPERATIONS));
    let ceiling = 1u64 << 30;
    let monitor = Arc::new(limits::Monitor::new(limits::Applied {
        threads: NonZeroUsize::MIN,
        memory_bytes: Some(ceiling),
        gpu_headroom_bytes: None,
    }));
    // 92 percent of the ceiling holds work and never overruns.
    let start = Instant::now();
    for at in [start, start + limits::OVERRUN_GRACE] {
        monitor.observe(
            at,
            Usage {
                resident_bytes: ceiling / 100 * 92,
                cpu_nanos: 0,
                processes: 2,
            },
        );
    }
    assert!(monitor.holds_work() && !monitor.overrun());

    let (mut miner, _halt) = start_miner(&admission, &launcher, false);
    miner.host_mut().supervise(Arc::clone(&monitor));
    assert_eq!(readiness(&admission), Err(Warning::NoTransport));
    assert_eq!(miner.host_mut().ready(), Ok(false));
    assert_eq!(miner.host().waiting(), Some(Warning::ResourceLimit));
    // The transport has been away for the whole bound.
    miner
        .host_mut()
        .test_transport_absent_since(Instant::now() - miner::TRANSPORT_LOSS);
    assert_eq!(miner.host_mut().ready(), Err(Code::Unavailable));
    drop(miner);

    // With the transport back, the hold alone keeps the miner waiting.
    let (mut miner, _halt) = start_miner(&admission, &launcher, false);
    miner.host_mut().supervise(Arc::clone(&monitor));
    miner
        .host_mut()
        .test_transport_absent_since(Instant::now() - miner::TRANSPORT_LOSS);
    admission.update(|_, node| node.16.test_running()).unwrap();
    assert_eq!(miner.host_mut().ready(), Ok(false));
    assert_eq!(miner.host().waiting(), Some(Warning::ResourceLimit));
}
