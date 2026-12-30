//! 13 Serve packages and proofs: two shipping daemons follow each other.
//!
//! A producer peer serves a short chain. Daemon A (the replica) follows it.
//! Daemon B then follows while the producer withholds the later headers,
//! and the producer is dropped: B finishes from A alone. A probe peer
//! checks both daemons' advertised kinds, A's Locate page, an authenticated
//! part proof from A against the header the probe holds, and that neither
//! daemon offers a comparison path or a part for history it does not hold.
//! The probe advertises no kinds: B lists it, but once A stops B has no
//! usable source (a missing capability is no source).

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use nacre_codec::{Decode, Hash};
use nacre_order::{BlockHeader, node::BlockInput};
use nacre_p2p::{
    AckStatus, Control, CoreMessage, Data, Find, Get, Hello, Locate, Message, PeerHints, Point,
    Points, Route, Sidecar, SidecarConfig, SidecarMessage,
    sample::{SampleHeader, verify_part},
};
use serde_json::Value;

use crate::fixture::TempTree;

use super::support::{
    Chain, Fault, Home, Install, Producer, Publisher, Seed, WAIT, cached, directory, eventually,
    hex, mined, preflight,
};

/// Blocks in the fixture chain. The producer serves headers below WITHHELD.
const BLOCKS: u64 = 8;
const WITHHELD: u64 = 4;
/// The kinds a daemon serves: owner copies, part and comparison proofs.
const SERVED: [u8; 6] = [5, 6, 20, 70, 71, 72];
const SEED_LOSS: &str = "No usable direct peer";
const CLI_OPERATIONS: [&str; 5] = [
    "jobs/status",
    "node/peers",
    "node/status",
    "node/stop",
    "node/sync",
];

fn data(reply: Value) -> Value {
    assert_eq!(reply["ok"], true, "{reply}");
    reply["data"].clone()
}

fn status(home: &Home, install: &Install) -> Value {
    data(home.read(install, &["node", "status"]))
}

/// Wait until the daemon's checked head is the chain tip with no lag.
fn caught_up(home: &Home, install: &Install, chain: &Chain, what: &str) -> Value {
    eventually(what, || {
        let status = status(home, install);
        (status["head"]["block_id"] == hex(chain.tip()) && status["lag"] == "0").then_some(status)
    })
}

/// The fixture chain: a prefix of the cached follow fixture's slow chain,
/// at target spacing, when present, otherwise mined here once and cached.
fn blocks(home: &Home, tree: &std::path::Path) -> Vec<BlockInput> {
    if let Some(lists) = cached("resume-follow-v3", home)
        && lists[1].len() as u64 >= BLOCKS
    {
        return lists[1][..BLOCKS as usize].to_vec();
    }
    let time = home.genesis.time_ms;
    mined("resumable-parts-v2", home, || {
        let mut producer = Producer::open(home, &directory(tree, "producer-archive"));
        for height in 1..=BLOCKS {
            producer.extend([0x51; 32], time + height * 600_000);
        }
        vec![producer.blocks]
    })
    .remove(0)
}

/// A bare peer on the seed with its own Hello. It drives Locate, Find and
/// Get itself and serves nothing.
struct Probe {
    sidecar: Sidecar,
    route: Route,
    request: u64,
    /// Each peer's negotiated Hello, recorded as it passes.
    hellos: HashMap<Hash, Hello>,
}

impl Probe {
    fn start(install: &Install, store: &std::path::Path, seed: &Seed, hello: Hello) -> Self {
        let mut config = SidecarConfig::new(
            install.bare.clone(),
            install.script.clone(),
            store.to_owned(),
        );
        config.bootstrap = Some(seed.endpoints.clone());
        config.local_only = true;
        config.domains = vec![hello.clone()];
        Self {
            sidecar: Sidecar::spawn(config).expect("probe sidecar"),
            route: hello.route,
            request: 0,
            hellos: HashMap::new(),
        }
    }

    fn next(&mut self) -> u64 {
        self.request += 1;
        self.request
    }

    /// The next wanted control packet and its sender. Hellos are recorded
    /// and other traffic is skipped.
    fn receive(&mut self, mut wanted: impl FnMut(Hash, &Control) -> bool) -> (Hash, Control) {
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < WAIT, "probe reply deadline");
            let Ok(SidecarMessage::ReceiveControl {
                route,
                peer,
                packet,
            }) = self.sidecar.receive_timeout(Duration::from_millis(50))
            else {
                continue;
            };
            if route != self.route {
                continue;
            }
            if let Control::Hello(hello) = &packet {
                self.hellos.insert(peer, hello.clone());
            }
            if wanted(peer, &packet) {
                return (peer, packet);
            }
        }
    }

    /// The Hello that `key` negotiated on the domain.
    fn hello(&mut self, key: Hash) -> Hello {
        if let Some(hello) = self.hellos.get(&key) {
            return hello.clone();
        }
        let (_, Control::Hello(hello)) =
            self.receive(|peer, packet| peer == key && matches!(packet, Control::Hello(_)))
        else {
            unreachable!()
        };
        hello
    }

    /// One request and its echoed answer with the answering peer. A refused
    /// send is retried: the connection may still be draining. The supervisor
    /// asks every other peer advertising a Find's kind before it reports
    /// absence, under the last peer it asked.
    fn ask(&mut self, key: Hash, packet: Control) -> (Hash, Control) {
        let start = Instant::now();
        loop {
            let pending = self
                .sidecar
                .send(CoreMessage::SendControl {
                    route: self.route,
                    peer: key,
                    packet: packet.clone(),
                })
                .unwrap();
            match pending.receive_timeout(WAIT) {
                Ok(Ok(Message {
                    message:
                        SidecarMessage::Ack {
                            status: AckStatus::Queued,
                        },
                    ..
                })) => break,
                other => {
                    assert!(start.elapsed() < WAIT, "probe send: {other:?}");
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        let request = match &packet {
            Control::Locate(query) => query.request,
            Control::Find(query) => query.request,
            other => panic!("not a request: {other:?}"),
        };
        self.receive(|peer, reply| match reply {
            Control::Page(page) => peer == key && page.request == request,
            Control::Found { query, .. } => query.request == request,
            _ => false,
        })
    }

    /// One part fetched from `key` alone.
    fn fetch(&mut self, key: Hash, get: Get) -> Data {
        let pending = self
            .sidecar
            .send(CoreMessage::Fetch {
                route: self.route,
                get,
                peers_hint: PeerHints::new(vec![key]).unwrap(),
            })
            .unwrap();
        match pending.receive_timeout(WAIT) {
            Ok(Ok(Message {
                message: SidecarMessage::FetchResult { data, .. },
                ..
            })) => data,
            other => panic!("probe fetch {get:?}: {other:?}"),
        }
    }

    /// A Find answered by `key` and every part of its offered bytes.
    fn proof(&mut self, key: Hash, query: Find) -> (Control, Vec<u8>) {
        let (peer, found) = self.ask(key, Control::Find(query));
        let Control::Found {
            item: Some(inv), ..
        } = found
        else {
            panic!("proof offered: {found:?}")
        };
        assert_eq!(peer, key, "offered by the asked peer");
        let mut bytes = Vec::new();
        while (bytes.len() as u64) < inv.length {
            let request = self.next();
            let get = Get::from_inventory(request, inv, bytes.len() as u64).unwrap();
            let part = self.fetch(key, get);
            let content = part.content.expect("offered part served");
            bytes.extend_from_slice(content.as_slice());
        }
        (found, bytes)
    }

    /// No peer advertising this Find's kind offers it.
    fn absent(&mut self, key: Hash, query: Find) {
        let (_, found) = self.ask(key, Control::Find(query));
        assert_eq!(found, Control::Found { query, item: None });
    }

    fn shutdown(self) {
        let _ = self.sidecar.shutdown();
    }
}

#[test]
fn resumable_parts() {
    let tree = TempTree::new();
    preflight(&tree.0);
    let install = Install::new(&tree.0);
    let replica = Home::new(&tree.0, "replica");
    let follower = Home::new(&tree.0, "follower");
    let stores = [directory(&tree.0, "producer"), directory(&tree.0, "probe")];
    let seed = Seed::start(
        &install,
        &[
            &replica.sidecar(),
            &follower.sidecar(),
            &stores[0],
            &stores[1],
        ],
    );
    let (replica_key, follower_key, probe_key) = (seed.keys[0], seed.keys[1], seed.keys[3]);
    for home in [&replica, &follower] {
        home.grants(&CLI_OPERATIONS, &["node/status"]);
    }
    let genesis = replica.genesis.hash();
    let inputs = blocks(&replica, &tree.0);
    let chain = Chain::from_inputs(genesis, &inputs);
    assert_eq!(chain.height(), BLOCKS);

    // The producer serves the chain. The replica follows it.
    let producer = Publisher::start(
        &install,
        &stores[0],
        &seed,
        replica.hello(vec![5, 6]),
        chain.clone(),
    );
    let a = replica.start(&install);
    data(replica.cli(&install, &["node", "sync"], 0));
    let a_head = caught_up(&replica, &install, &chain, "replica caught up");
    assert_eq!(a_head["verified"], a_head["head"]);

    // The producer now withholds every later header. The follower gets
    // the rest from the replica, and the producer is dropped mid-way.
    let withheld: Vec<Hash> = (WITHHELD..=BLOCKS).map(|h| chain.objects(h).0).collect();
    for &id in &withheld {
        producer.fault(Fault::Withhold { kind: 5, id });
    }
    let b = follower.start(&install);
    let job = data(follower.cli(&install, &["node", "sync"], 0));
    let job = job["job_id"].as_str().unwrap().to_owned();
    eventually("follower progressed", || {
        let height: u64 = status(&follower, &install)["head"]["height"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        (height >= 1).then_some(())
    });
    let asked: Vec<u32> = withheld.iter().map(|&id| producer.served(5, id)).collect();
    producer.shutdown();
    let b_head = caught_up(
        &follower,
        &install,
        &chain,
        "follower caught up from the replica",
    );
    assert_eq!(b_head["verified"], b_head["head"]);
    assert_eq!(b_head["verified_work"], a_head["verified_work"]);
    println!("producer header requests for withheld heights before it left: {asked:?}");

    // The probe sees what the replica advertises and checks it.
    let route = replica.hello(Vec::new()).route;
    let mut probe = Probe::start(&install, &stores[1], &seed, replica.hello(Vec::new()));
    let hello = probe.hello(replica_key);
    assert_eq!(hello.kinds.as_slice(), SERVED, "replica capabilities");
    assert_eq!(hello.route, route);
    let request = probe.next();
    let (_, Control::Page(page)) = probe.ask(
        replica_key,
        Control::Locate(Locate {
            request,
            anchors: Points::new(vec![Point {
                index: 0,
                id: genesis,
            }])
            .unwrap(),
            limit: 128,
        }),
    ) else {
        panic!("Locate answered by a page")
    };
    let listed: Vec<Hash> = page
        .entries
        .as_slice()
        .iter()
        .map(|point| point.id)
        .collect();
    assert_eq!(listed, chain.ids[1..], "the replica's checked branch");
    assert!(!page.more);

    // A part proof of the tip, authenticated against the probe's header.
    let header = BlockHeader::decode_exact(&inputs[BLOCKS as usize - 1].header).unwrap();
    let sample = SampleHeader {
        net: route.net,
        block: chain.tip(),
        package_bytes: header.package_bytes,
        part_root: header.part_root,
        item_count: header.item_count,
        item_root: header.item_root,
    };
    let query = Find {
        request: probe.next(),
        kind: 71,
        anchor: chain.tip(),
        key: [0; 32],
        index: 0,
    };
    let (found, bytes) = probe.proof(replica_key, query);
    let Control::Found {
        item: Some(inv), ..
    } = found
    else {
        unreachable!()
    };
    verify_part(&sample, query, inv, &bytes).expect("authenticated part");
    // The follower advertises the same capabilities.
    assert_eq!(probe.hello(follower_key).kinds.as_slice(), SERVED);
    // Empty fixture blocks carry no comparison, and neither daemon offers a
    // part of a block it does not hold, or one past the package.
    for (kind, anchor, index) in [
        (72, chain.tip(), 0),
        (71, [0x5a; 32], 0),
        (71, chain.tip(), 1 << 20),
    ] {
        let query = Find {
            request: probe.next(),
            kind,
            anchor,
            key: [0; 32],
            index,
        };
        probe.absent(replica_key, query);
    }

    // The probe advertises nothing. The follower lists it but cannot
    // follow it: with the replica gone it reports no usable peer.
    a.stop(&replica, &install);
    let lost = eventually("no usable source left", || {
        let status = status(&follower, &install);
        status["warning"]
            .as_str()
            .unwrap()
            .contains(SEED_LOSS)
            .then_some(status)
    });
    assert_eq!(lost["head"], b_head["head"]);
    let peers = data(follower.read(&install, &["node", "peers"]));
    let rows = peers["items"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|row| row["key"] == hex(probe_key) && row["up"] == true),
        "{peers}"
    );
    eventually("follow job paused", || {
        let job = data(follower.read(&install, &["jobs", "status", "--job-id", &job]));
        (job["state"] == "paused").then_some(())
    });
    probe.shutdown();
    b.stop(&follower, &install);
}
