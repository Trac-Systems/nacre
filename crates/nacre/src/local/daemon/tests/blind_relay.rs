//! Two checked nodes without a direct path sync through a third node that
//! acts as a blind relay (11 §7). Each end runs the production sidecar
//! behind a NAT that cannot be hole punched (`sidecar/test/nat-fixture.js`):
//! its DHT stays firewalled and it refuses every hole punch, so the two can
//! reach each other only through the relay. The relay node runs the
//! transport in mode 2 with no chain domain, so it is no follow source.
//! They need the loopback sandbox and the pinned Bare runtime:
//! `NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f macos-loopback-only.sb`.

use std::{
    os::unix::fs::DirBuilderExt,
    sync::Arc,
    time::{Duration, Instant},
};

use nacre_order::node::{At, Select};
use nacre_p2p::{RelayMode, Sidecar, SidecarConfig};

use super::{
    relay::{Store, attach_with, bare, domain, sidecar_source, started, testnet},
    *,
};
use crate::local::{follow, network::Relaying};

const WAIT: Duration = Duration::from_secs(180);
const JOB: Hash = [0x4e; 32];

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

/// Stage `count` empty blocks on the tip and select the heaviest tip.
fn extend(side: &Side, count: usize) -> Hash {
    side.admission
        .update(|_, node| {
            let mut tip = node.0.read(Select::Head).unwrap().at().block_id;
            for _ in 0..count {
                tip = node.0.stage_fixture_payment(tip, [0x41; 32]).unwrap();
            }
            node.0.follow([]).unwrap();
            tip
        })
        .unwrap()
}

fn eventually(side: &Side, what: &str, mut done: impl FnMut(&Node) -> bool) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if side.admission.update(|_, node| done(node)).unwrap() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let peers = side.admission.update(|_, node| node.16.peers().1).unwrap();
    panic!(
        "timed out waiting for {what}: head {:?}, peers {peers:?}",
        head(side)
    );
}

/// The relay node: the transport in mode 2 on the loopback DHT, with no
/// chain domain and no relay list of its own.
fn relay_node(bootstrap: &[String]) -> (Sidecar, Store) {
    let store = Store::new();
    let mut config = SidecarConfig::new(
        bare(),
        sidecar_source().join("main.js"),
        store.0.join("sidecar"),
    );
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&config.data_dir)
        .unwrap();
    config.local_only = true;
    config.bootstrap = Some(bootstrap.to_vec());
    config.relay_mode = RelayMode::Serve;
    (started(Sidecar::spawn(config).unwrap()), store)
}

#[test]
#[ignore = "requires the loopback sandbox and the pinned Bare runtime"]
fn nodes_without_a_direct_path_sync_through_a_relay() {
    relayed_sync("test/nat-fixture.js");
}

/// The direct path opens but never carries a Hello (`half-open-fixture.js`):
/// each dialler gives up on it and the two still sync through the relay.
#[test]
#[ignore = "requires the loopback sandbox and the pinned Bare runtime"]
fn a_half_open_direct_path_still_ends_in_a_relayed_sync() {
    relayed_sync("test/half-open-fixture.js");
}

/// Two checked nodes, each running the sidecar `fixture`, sync through a
/// relay node.
fn relayed_sync(fixture: &str) {
    let (_helper, bootstrap) = testnet();
    let (relay, _relay_store) = relay_node(&bootstrap);
    let relay_key = relay.swarm_key().unwrap();
    let producer = side(false);
    let follower = side(true);
    assert_eq!(head(&follower), head(&producer));
    let hello = follower.admission.update(|_, node| domain(node)).unwrap();
    let session = follow::Session::open(follower.launcher.data_path(), hello).unwrap();
    let behind_nat = |config: &mut SidecarConfig| {
        config.script = sidecar_source().join(fixture);
        config.relay_mode = RelayMode::Client;
        config.relays = vec![relay_key];
    };
    let started = Instant::now();
    let follower_transport = attach_with(&follower.admission, &bootstrap, behind_nat);
    let producer_transport = attach_with(&producer.admission, &bootstrap, behind_nat);
    let setting = crate::local::network::RelaySetting {
        mode: RelayMode::Client,
        keys: vec![relay_key],
    };
    for transport in [&follower_transport, &producer_transport] {
        transport.network.use_relay(setting.clone());
    }
    let producer_key = producer_transport.network.local_view().key.unwrap();
    let follower_key = follower_transport.network.local_view().key.unwrap();
    let worker = follow::Worker::start(&follower.admission, Some(Ok(session))).unwrap();

    // The only path between the two runs through the relay.
    eventually(&follower, "the producer as a usable relayed peer", |node| {
        node.16
            .peers()
            .1
            .iter()
            .any(|peer| peer.key == producer_key && peer.up && peer.via_relay && peer.usable)
    });
    println!("Relayed connection after {:?}", started.elapsed());

    let tip = extend(&producer, 3);
    eventually(&follower, "the producer's blocks", |node| {
        node.0.read(Select::Head).unwrap().at().block_id == tip
    });
    assert_eq!(head(&follower), head(&producer));
    println!(
        "Follower synced {} blocks through the relay after {:?}",
        head(&follower).height,
        started.elapsed()
    );

    // Each end lists the other as connected through the relay, and the
    // relay counts report it.
    let relayed = |network: &crate::local::network::Network, key: Hash| {
        network
            .connections()
            .1
            .iter()
            .any(|peer| peer.key == key && peer.via_relay)
    };
    assert!(relayed(&follower_transport.network, producer_key));
    assert!(relayed(&producer_transport.network, follower_key));
    let builtin = crate::default_relays::keys().len();
    for transport in [&follower_transport, &producer_transport] {
        let relaying = transport.network.relaying();
        assert_eq!(
            Relaying {
                relayed: 0,
                ..relaying
            },
            Relaying {
                mode: 1,
                relays: builtin + 1,
                relayed: 0,
            }
        );
        assert!(relaying.relayed >= 1, "{relaying:?}");
    }
    worker.stop();
    drop((follower_transport, producer_transport));
    relay.shutdown().unwrap();
}
