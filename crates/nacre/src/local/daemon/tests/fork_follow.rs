//! A follower takes a heavier checked branch that forks below its tip (06
//! Finality and recovery: a fork may replace all descendants of the
//! checkpoint; 12 §3 Follow). Two checked nodes run on a private loopback
//! DHT, each with its own supervised Bare sidecar and serving owner. Only
//! the follower runs the follow worker. The producer's branch forks 1, 2
//! and 5 blocks below the follower's tip, first lighter, then heavier.
//! They need the loopback sandbox and the pinned Bare runtime:
//! `NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f macos-loopback-only.sb`.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use nacre_order::node::{At, Select};

use super::{
    relay::{attach, domain, testnet},
    *,
};
use crate::local::{diagnostic::PEER_FORK, follow};

const WAIT: Duration = Duration::from_secs(120);
const JOB: Hash = [0x4f; 32];

/// One checked node on the short fixture definition under its admission.
struct Side {
    _tree: TempTree,
    launcher: Launcher,
    admission: Arc<Admission<Node>>,
}

fn side(follows: bool) -> Side {
    let (tree, launcher) = fixture();
    let path = launcher.data_path().to_owned();
    copy_node_catalog(&path);
    copy_tokenizer(&path);
    super::grant_fixture::short_definition(&path);
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let at = node.0.read(Select::Head).unwrap().at();
    let net = Net::new(at.network, at.fork).unwrap();
    if follows {
        node.17.start("operator", net, JOB).unwrap();
    }
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.13.provision(&mut journal, net).unwrap();
    node.19.provision(&mut journal, net).unwrap();
    node.20.provision(&mut journal, net).unwrap();
    Side {
        _tree: tree,
        launcher,
        admission: Arc::new(Admission::new(auth, journal, node, Hosting::Standalone)),
    }
}

fn head(side: &Side) -> At {
    side.admission
        .update(|_, node| node.0.read(Select::Head).unwrap().at())
        .unwrap()
}

fn chainwork(side: &Side) -> u128 {
    side.admission
        .update(|_, node| node.0.tip().chainwork)
        .unwrap()
}

/// Stage `count` empty blocks on `from` and select the heaviest tip.
fn extend(side: &Side, from: Hash, count: usize, payout: u8) -> Vec<Hash> {
    side.admission
        .update(|_, node| {
            let mut tip = from;
            let ids = (0..count)
                .map(|_| {
                    tip = node.0.stage_fixture_payment(tip, [payout; 32]).unwrap();
                    tip
                })
                .collect();
            node.0.follow([]).unwrap();
            ids
        })
        .unwrap()
}

/// The follower's status warning and its follow job's dropped forks.
fn warning(side: &Side) -> (String, u64) {
    side.admission
        .update(|_, node| {
            let pin = node.0.read_status().unwrap();
            let status = crate::local::status::local(node, &pin).unwrap();
            let warning = status
                .get("warning")
                .and_then(crate::local::codec::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            (warning, node.17.live().unwrap().unassembled)
        })
        .unwrap()
}

/// Wait for `done` on the follower, reporting its head and warning.
fn eventually(side: &Side, what: &str, mut done: impl FnMut(&Node) -> bool) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if side.admission.update(|_, node| done(node)).unwrap() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let (warning, unassembled) = warning(side);
    panic!(
        "timed out waiting for {what}: head {:?}, dropped forks {unassembled}, warning {warning:?}",
        head(side)
    );
}

/// A complete follow round found `tip` current: no candidate is left.
fn settled(node: &Node, tip: At) -> bool {
    node.17.current().is_some_and(|current| current.head == tip)
}

#[test]
#[ignore = "requires the loopback sandbox and the pinned Bare runtime"]
fn a_heavier_branch_forking_below_the_tip_replaces_it() {
    let (_helper, bootstrap) = testnet();
    let producer = side(false);
    let follower = side(true);
    let (a, b) = (&follower, &producer);
    assert_eq!(head(a), head(b));
    let hello = a.admission.update(|_, node| domain(node)).unwrap();
    let session = follow::Session::open(a.launcher.data_path(), hello).unwrap();
    let ta = attach(&a.admission, &bootstrap);
    let tb = attach(&b.admission, &bootstrap);
    let worker = follow::Worker::start(&a.admission, Some(Ok(session))).unwrap();
    eventually(a, "a usable peer", |node| !node.16.usable().is_empty());

    // The follower syncs a shared prefix of two blocks.
    let genesis = head(b).block_id;
    let prefix = extend(b, genesis, 2, 0x41);
    eventually(a, "the shared prefix", |node| {
        node.0.read(Select::Head).unwrap().at().block_id == prefix[1]
    });

    for depth in [1usize, 2, 5] {
        let fork = head(a);
        assert_eq!(fork, head(b));
        // The follower's own tip, `depth` blocks above the fork point.
        let own = extend(a, fork.block_id, depth, 0x70 + depth as u8);
        let tip = head(a);
        assert_eq!(tip.block_id, own[depth - 1]);
        assert_eq!(tip.height, fork.height + depth as u64);
        let work = chainwork(a);
        if depth > 1 {
            // A lighter branch from the fork point, as a stale block that
            // lost a race: checked, kept unselected and without a warning.
            let lighter = extend(b, fork.block_id, depth - 1, 0x60 + depth as u8);
            eventually(a, "the lighter branch checked", |node| {
                lighter.iter().all(|&id| node.0.staged(id)) && settled(node, tip)
            });
            assert_eq!(head(a), tip);
            let (text, unassembled) = warning(a);
            assert!(!text.contains(PEER_FORK), "{text}");
            assert_eq!(unassembled, 0);
        }
        // The heavier branch from the same fork point replaces the tip.
        let heavier = extend(b, fork.block_id, depth + 1, 0x50 + depth as u8);
        let target = head(b);
        assert_eq!(target.block_id, heavier[depth]);
        eventually(
            a,
            &format!("the branch forking {depth} below the tip"),
            |node| node.0.read(Select::Head).unwrap().at() == target,
        );
        assert!(chainwork(a) > work);
        assert_eq!(chainwork(a), chainwork(b));
        a.admission
            .update(|_, node| {
                // The replaced suffix stays checked and unselected.
                assert!(own.iter().all(|&id| node.0.staged(id)));
                assert!(!own.iter().any(|&id| node.0.excluded(id)));
            })
            .unwrap();
        eventually(a, "a settled round", |node| settled(node, target));
        let (text, unassembled) = warning(a);
        assert!(!text.contains(PEER_FORK), "{text}");
        assert_eq!(unassembled, 0);
        println!(
            "Fork {depth} below the tip at {}: switched to the heavier branch at {}",
            tip.height, target.height
        );
    }
    worker.stop();
    drop((ta, tb));
}
