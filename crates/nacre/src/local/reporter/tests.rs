//! The reporter's follower owner on a checked fixture node: one cycle per
//! checked head on the reporter's own network, its published items offered
//! by the relay as local class 0 items, the stop control and the checks
//! that keep its data root its own. Disposable roots and throwaway keys.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use nacre_codec::Encode;
use nacre_crypto::{Net, SigningMessage, SigningPurpose};
use nacre_ledger::{Proof, TxParticipant};
use nacre_reporter::{
    accounting::Common,
    filing::pending_item,
    settings::{Authority, FeeTerms, Resources, SETTINGS_FILE, Scan, Settings},
    signer::MasterSigner,
    store,
};

use super::*;
use crate::local::{
    admit::Hosting,
    auth::Auth,
    daemon::tests::payment::{Funded, core, funded, transfer},
    journal::Journal,
    launcher::RootKind,
};

const SEEDS: [u8; 64] = [0x5a; 64];
const EXECUTABLE: Hash = [0xee; 32];
const PAYOUT: Hash = [0x5b; 32];

/// Owner-only scratch directories under /private/tmp, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).unwrap();
        let path = Path::new("/private/tmp")
            .join(format!("nacre-reporter-{:016x}", u64::from_ne_bytes(nonce)));
        store::ensure_private_dir(&path).unwrap();
        Self(path)
    }

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        store::ensure_private_dir(&path).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The checked head's network, fork and genesis.
fn branch(node: &Node) -> (u32, u32, Hash) {
    let pin = node.0.read(Select::Head).unwrap();
    let at = pin.at();
    (at.network, at.fork, pin.genesis().hash())
}

/// A disposable reporter for `branch` with a throwaway key. `edit` changes
/// the settings before they are written.
fn reporter(
    scratch: &Scratch,
    branch: (u32, u32, Hash),
    edit: impl FnOnce(&mut Settings),
) -> (PathBuf, Settings, MasterSigner) {
    let (network, fork, genesis) = branch;
    let state = scratch.dir("state");
    let shared = scratch.dir("shared");
    let mut settings = Settings {
        version: 1,
        authority: Authority {
            id: [0x11; 32],
            account: [0; 32],
            executable: EXECUTABLE,
            lane: 3,
            expiry: 100_000,
            requests: 4,
            fees: 10_000_000,
            principal_limit: 2_000_000,
        },
        network,
        fork,
        genesis,
        data_root: scratch.dir("chain"),
        policy: shared.join("policy.json"),
        node_account: [0x22; 32],
        key_name: [0x33; 32],
        budget_lock: shared.join("budget.lock"),
        common_allowance: shared.join("common.json"),
        stop: shared.join("stop"),
        publish_synthetic_evidence: true,
        resources: Resources {
            lookups: 64,
            work: 1_000_000,
        },
        fee_terms: FeeTerms {
            max_base_fee: 2,
            tip: 5,
            commit_units: 40_000,
            open_units: 120_000,
        },
        scan: Scan::default(),
    };
    let signer = MasterSigner::from_seeds(&SEEDS, runner::binding(&settings).unwrap()).unwrap();
    settings.authority.account = signer.account();
    edit(&mut settings);
    store::replace_durable(
        &state,
        SETTINGS_FILE,
        &serde_json::to_vec(&settings).unwrap(),
    )
    .unwrap();
    let policy = serde_json::json!({
        "version": 1,
        "grants": [{"principal": "trainer", "reporter": settings.authority}],
    });
    store::replace_durable(
        &shared,
        "policy.json",
        &serde_json::to_vec(&policy).unwrap(),
    )
    .unwrap();
    let common = Common {
        version: 1,
        requests: 100,
        fees: 1_000_000_000,
        work: 10_000_000,
        reporter_last: None,
        other: BTreeMap::new(),
    };
    store::replace_durable(
        &shared,
        "common.json",
        &serde_json::to_vec(&common).unwrap(),
    )
    .unwrap();
    (state, settings, signer)
}

fn run_for(state: &Path, settings: Settings, signer: MasterSigner) -> Run {
    let runner = Runner::with_signer(state, settings, EXECUTABLE, signer).unwrap();
    Run::new(runner).unwrap()
}

/// Add one fixture block on the selected head.
fn advance(node: &mut Node) {
    let head = node.0.read(Select::Head).unwrap().at().block_id;
    node.0.stage_fixture_payment(head, PAYOUT).unwrap();
    node.0.follow([]).unwrap();
}

/// A signed transfer from a fixture's funded sender at `nonce`.
fn signed_transfer(
    net: Net,
    (key, sender): &(nacre_crypto::HybridSecretKey, TxParticipant),
    nonce: u64,
) -> Vec<u8> {
    let participant = TxParticipant {
        nonce,
        initial: (nonce == 0).then(|| sender.initial.clone()).flatten(),
        ..sender.clone()
    };
    let tx = core(net, participant, None, &transfer());
    let mut signed = 1u16.encode_to_vec();
    signed.extend_from_slice(&tx);
    let message = SigningMessage::from_core(net, SigningPurpose::Tx, &tx).unwrap();
    Proof::new(vec![key.sign(&message).unwrap()])
        .unwrap()
        .encode(&mut signed);
    signed.push(0);
    signed
}

#[test]
fn one_cycle_runs_per_checked_head_on_the_reporters_own_network() {
    let mut funded = funded();
    let scratch = Scratch::new();
    let (state, settings, signer) = reporter(&scratch, branch(&funded.node), |_| {});
    let mut run = run_for(&state, settings, signer);
    let mut last = None;

    let first = pass(&funded.node, &mut run, &mut last, false)
        .expect("a cycle on the first checked head")
        .unwrap();
    assert!(first.events.is_empty());
    assert!(!first.scans.is_empty());
    assert!(state.join("status.jsonl").exists());
    // The same head runs no second cycle unless one is forced.
    assert!(pass(&funded.node, &mut run, &mut last, false).is_none());
    assert!(pass(&funded.node, &mut run, &mut last, true).is_some());

    // A new checked head runs the next cycle, which resumes the journaled
    // scan cursor.
    advance(&mut funded.node);
    let next = pass(&funded.node, &mut run, &mut last, false)
        .expect("a cycle on the new head")
        .unwrap();
    assert!(next.events.is_empty());
    assert!(pass(&funded.node, &mut run, &mut last, false).is_none());

    // A reporter bound to another genesis runs nothing on this chain.
    let other = Scratch::new();
    let (state, settings, signer) = reporter(&other, branch(&funded.node), |settings| {
        settings.genesis = [0x09; 32];
    });
    let mut run = run_for(&state, settings, signer);
    let refused = pass(&funded.node, &mut run, &mut None, false).unwrap();
    assert!(
        matches!(
            refused,
            Err(Error::Unauthorized(
                "the checked chain is not the reporter's network"
            ))
        ),
        "{refused:?}"
    );
}

#[test]
fn a_revoked_grant_still_reconciles_and_refreshes_status() {
    let funded = funded();
    let scratch = Scratch::new();
    let (state, settings, signer) = reporter(&scratch, branch(&funded.node), |_| {});
    let policy = settings.policy.clone();
    let mut run = run_for(&state, settings, signer);
    store::replace_durable(
        policy.parent().unwrap(),
        "policy.json",
        br#"{"version":1,"grants":[]}"#,
    )
    .unwrap();
    let refused = pass(&funded.node, &mut run, &mut None, false).unwrap();
    assert!(
        matches!(
            refused,
            Err(Error::Unauthorized("no matching reporter authority"))
        ),
        "{refused:?}"
    );
    assert!(state.join("status.jsonl").exists());
}

#[test]
fn published_items_are_offered_as_local_class_0_items() {
    let funded = funded();
    let node = &funded.node;
    let scratch = Scratch::new();
    let (state, settings, signer) = reporter(&scratch, branch(node), |_| {});
    let mut run = run_for(&state, settings, signer);

    // What a cycle publishes is stored once in the outbox under its
    // locator and kept for the relay.
    let signed = signed_transfer(funded.net, &funded.sender, 0);
    let (locator, item) = pending_item(&signed).unwrap();
    let mut outbox = Outbox {
        spool: &mut run.outbox,
        items: Vec::new(),
    };
    outbox.publish(locator, &item).unwrap();
    outbox.publish(locator, &item).unwrap();
    assert_eq!(outbox.items, vec![item.clone(), item.clone()]);
    assert!(outbox.publish([0; 32], &item).is_err());
    let items = outbox.items;
    assert_eq!(run.outbox.item(&locator).unwrap(), Some(item.clone()));
    assert_eq!(relay::locator(&item), locator);

    // The relay checks the item on the head and stages it as a local
    // item, under the same locator the reporter stored.
    relay::originate(&node.16, items).unwrap();
    relay::refresh(node, &node.16, true);
    assert!(node.16.relay_pool().contains(&locator));

    // Only class 0 signed transactions are originated.
    let commitment = relay::Item::Commitment(vec![1; 64]).encode().unwrap();
    assert_eq!(
        relay::originate(&node.16, vec![commitment]),
        Err(Code::InvalidArgument)
    );
    assert!(node.16.relay_pool().contains(&locator));

    // An item the reporter no longer publishes leaves the pool.
    relay::originate(&node.16, Vec::new()).unwrap();
    relay::refresh(node, &node.16, true);
    assert!(!node.16.relay_pool().contains(&locator));
}

#[test]
fn the_stop_control_ends_the_run_after_a_reconciling_cycle() {
    let Funded {
        _tree,
        launcher,
        node,
        lock,
        net,
        ..
    } = funded();
    let scratch = Scratch::new();
    let (state, settings, signer) = reporter(&scratch, branch(&node), |_| {});
    let stop = settings.stop.clone();
    let run = run_for(&state, settings, signer);
    let data = launcher.root(RootKind::Data).unwrap().clone();
    let auth = Auth::start_locked(&data, launcher.config().clone(), net, lock).unwrap();
    let admission = Arc::new(Admission::new(
        auth,
        Journal::open(&data).unwrap(),
        node,
        Hosting::Standalone,
    ));
    let worker = Worker::start(&admission, run).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !state.join("status.jsonl").exists() {
        assert!(Instant::now() < deadline, "no first cycle");
        std::thread::sleep(Duration::from_millis(50));
    }
    let opened = |admission: &Admission<Node>| {
        admission
            .update(|_, node| node.6.check_open().is_ok())
            .unwrap()
    };
    assert!(opened(&admission));
    fs::remove_file(state.join("status.jsonl")).unwrap();
    runner::stop(&state).unwrap();
    assert!(stop.exists());
    let thread = worker.thread.as_ref().unwrap();
    while !thread.is_finished() {
        assert!(Instant::now() < deadline, "the run did not stop");
        std::thread::sleep(Duration::from_millis(50));
    }
    // The last cycle ran on the same head, and the node stops with it.
    assert!(state.join("status.jsonl").exists());
    assert!(!opened(&admission));
    worker.stop();
}

#[test]
fn the_data_root_must_be_the_reporters_own() {
    let scratch = Scratch::new();
    let branch = (9, 0, [0x01; 32]);
    let (_, settings, _) = reporter(&scratch, branch, |_| {});
    check_own_root(&settings).unwrap();

    // A root that holds a wallet is a node's, never the reporter's.
    fs::write(settings.data_root.join(WALLET_FILE), b"").unwrap();
    assert!(check_own_root(&settings).is_err());
    fs::remove_file(settings.data_root.join(WALLET_FILE)).unwrap();

    // The operator node's root holds the grant's training policy.
    let operator = scratch.dir("operator");
    let training = operator.join("training");
    store::ensure_private_dir(&training).unwrap();
    store::replace_durable(&training, "policy.json", b"{}").unwrap();
    for root in [operator.clone(), operator.join("training")] {
        let shared = Settings {
            data_root: root,
            policy: training.join("policy.json"),
            ..settings.clone()
        };
        assert!(check_own_root(&shared).is_err());
    }
    let inside = Settings {
        policy: training.join("policy.json"),
        ..settings.clone()
    };
    check_own_root(&inside).unwrap();
}

#[test]
fn only_the_reporters_own_commands_are_dispatched() {
    let args = |words: &[&str]| -> Vec<OsString> { words.iter().map(OsString::from).collect() };
    assert!(command(&args(&["relay", "status", "--data", "/x"]), false).is_none());
    for refused in [
        &["reporter", "sign", "--state", "/private/tmp/none"][..],
        &["reporter", "export-key", "--state", "/private/tmp/none"],
        &["reporter", "status", "--data", "/private/tmp/none"],
        &["reporter", "status", "--state", "--proof"],
        &[
            "reporter",
            "status",
            "--state",
            "/private/tmp/none",
            "--tx",
            "00",
        ],
        &["reporter", "run"],
    ] {
        let usage = Failure::Usage(USAGE).report(true);
        assert_eq!(command(&args(refused), true), Some(usage), "{refused:?}");
    }
}

/// One funded checked node under its admission. A following node owns
/// its follow job.
struct Side {
    _tree: crate::local::fixture_daemon::fixture::TempTree,
    launcher: crate::local::launcher::Launcher,
    admission: Arc<Admission<Node>>,
    funded_sender: (nacre_crypto::HybridSecretKey, TxParticipant),
    net: Net,
}

fn side(funded: Funded, follows: bool) -> Side {
    let Funded {
        _tree,
        launcher,
        mut node,
        lock,
        net,
        sender,
        ..
    } = funded;
    if follows {
        node.17.start("operator", net, [0x4f; 32]).unwrap();
    }
    let data = launcher.root(RootKind::Data).unwrap().clone();
    let auth = Auth::start_locked(&data, launcher.config().clone(), net, lock).unwrap();
    let admission = Arc::new(Admission::new(
        auth,
        Journal::open(&data).unwrap(),
        node,
        Hosting::Standalone,
    ));
    Side {
        _tree,
        launcher,
        admission,
        funded_sender: sender,
        net,
    }
}

fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}");
}

fn head_of(admission: &Admission<Node>) -> nacre_order::node::At {
    admission
        .update(|_, node| node.0.read(Select::Head).unwrap().at())
        .unwrap()
}

/// The status rows file each cycle replaces, by inode: a new inode means
/// another cycle ran.
fn written(state: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(state.join("status.jsonl"))
        .ok()
        .map(|metadata| metadata.ino())
}

/// Two checked nodes on a private loopback DHT, each with its own Bare
/// sidecar, serving and relay owners. The reporter's node only follows: it
/// syncs the producer's blocks through the follow worker, checks each one
/// and runs one reporter cycle per new checked head, resuming its
/// journaled scan. An item in the reporter's outbox travels over the
/// follower's relay as kind 74 class 0, the producer checks it on its own
/// branch and includes it, and the follower sees it included once it
/// syncs that block. The stop control then ends the reporter's node.
/// Needs `NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f macos-loopback-only.sb`.
#[test]
#[ignore = "requires the loopback sandbox and the pinned Bare runtime"]
fn the_reporters_follower_syncs_cycles_and_relays_to_a_peer() {
    use crate::local::{
        daemon::tests::relay::{attach, domain, testnet},
        follow,
        training_host::produce_once,
    };
    let (_helper, bootstrap) = testnet();
    let producer = side(funded(), false);
    let follower = side(funded(), true);
    let (a, b) = (&producer.admission, &follower.admission);
    assert_eq!(head_of(a), head_of(b));

    let scratch = Scratch::new();
    let fixture_branch = b.update(|_, node| branch(node)).unwrap();
    let (state, settings, signer) = reporter(&scratch, fixture_branch, |_| {});
    let run = run_for(&state, settings, signer);
    let hello = b.update(|_, node| domain(node)).unwrap();
    let session = follow::Session::open(follower.launcher.data_path(), hello).unwrap();
    let ta = attach(a, &bootstrap);
    let tb = attach(b, &bootstrap);
    let follow_worker = follow::Worker::start(b, Some(Ok(session))).unwrap();
    let reporter_worker = Worker::start(b, run).unwrap();
    eventually("a usable peer", || {
        b.update(|_, node| !node.16.usable().is_empty()).unwrap()
    });
    eventually("the first cycle", || written(&state).is_some());
    let first = written(&state);

    // The producer extends its branch; the reporter's node syncs and
    // checks it, and the reporter runs its next cycle there.
    let tip = a
        .update(|_, node| {
            let head = node.0.read(Select::Head).unwrap().at().block_id;
            let tip = node.0.stage_fixture_payment(head, PAYOUT).unwrap();
            node.0.follow([]).unwrap();
            tip
        })
        .unwrap();
    eventually("the synced head", || head_of(b).block_id == tip);
    eventually("a cycle on the synced head", || written(&state) != first);

    // The outbox hands its item to the follower's relay as one cycle does.
    let signed = signed_transfer(follower.net, &follower.funded_sender, 0);
    let (locator, item) = pending_item(&signed).unwrap();
    b.update(|_, node| {
        let mut outbox = Spool::open(&state.join(runner::OUTBOX)).unwrap();
        let mut published = Outbox {
            spool: &mut outbox,
            items: Vec::new(),
        };
        published.publish(locator, &item).unwrap();
        relay::originate(&node.16, published.items).unwrap();
        relay::refresh(node, &node.16, true);
        assert!(node.16.relay_pool().contains(&locator));
    })
    .unwrap();
    eventually("the producer stages the reporter's item", || {
        a.update(|_, node| node.16.relay_pool().contains(&locator))
            .unwrap()
    });
    let block = produce_once(a, PAYOUT).unwrap().expect("a produced block");
    eventually("the follower syncs the block", || {
        head_of(b).block_id == block
    });
    let id = b
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            crate::local::human_tx::tx_facts(&signed, &pin).unwrap().id
        })
        .unwrap();
    assert!(
        b.update(|_, node| !node
            .0
            .read(Select::Head)
            .unwrap()
            .history_matches(id)
            .is_empty())
            .unwrap(),
        "the reporter's item landed"
    );
    eventually("the follower counts it included", || {
        b.update(|_, node| node.16.relay_counts().unwrap().included == 1)
            .unwrap()
    });

    // The stop control ends the reporter's node after a last cycle.
    runner::stop(&state).unwrap();
    eventually("the reporter's node stops", || {
        b.update(|_, node| node.6.check_open().is_err()).unwrap()
    });
    reporter_worker.stop();
    follow_worker.stop();
    drop((ta, tb));
}
