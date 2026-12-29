#[cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt};

use nacre_codec::List;
use nacre_p2p::{Net, Page, Point, Points, Route};

use super::*;
use crate::local::roots::tests::TestTree;

fn root(tree: &TestTree) -> Root {
    let path = tree.0.join("data");
    #[cfg(unix)]
    {
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    // An owner-only DACL, as the product requires of a data root.
    #[cfg(windows)]
    tree.root().private_child("data", true).unwrap();
    Root::approve_data(path.to_str().unwrap()).unwrap()
}

fn open(data: &Root) -> io::Result<Network> {
    let network = Network::open(data.clone());
    network.load()?;
    Ok(network)
}

fn hello(genesis: u8) -> Hello {
    Hello {
        protocol: nacre_p2p::DataProtocol::Origin,
        route: Route {
            net: Net {
                network: 4,
                fork: 0,
            },
            genesis: [genesis; 32],
        },
        split: None,
        kinds: List::new(Vec::new()).unwrap(),
    }
}

/// A peer Hello that advertises the owner copies a follower fetches.
fn source(genesis: u8) -> Hello {
    Hello {
        kinds: List::new(vec![5, 6, 20]).unwrap(),
        ..hello(genesis)
    }
}

#[cfg(unix)]
#[test]
fn founding_status_tracks_authenticated_hello() {
    let tree = TestTree::new();
    let network = open(&root(&tree)).unwrap();
    assert!(network.local_view().domain.is_none());
    let hello = Hello {
        protocol: DataProtocol::Founding,
        ..source(1)
    };
    let peer = [7; 32];
    network.test_source(hello.clone(), peer, hello);
    assert_eq!(
        network.local_view().domain.unwrap().protocol.name(),
        "nacre-data/8"
    );
    let remote = network.peers().1[0];
    assert!(remote.usable);
    assert_eq!(remote.domain.unwrap().protocol.name(), "nacre-data/8");
    network.test_peer(peer, None);
    assert!(network.peers().1[0].domain.is_none());
}

#[test]
fn direct_peers_offline_controls() {
    let tree = TestTree::new();
    let data = root(&tree);
    let network = open(&data).unwrap();
    assert_eq!(network.peers().1, Vec::new());
    assert_eq!(network.summary(), Summary::default());
    // Without a transport every effect is unavailable and nothing is saved.
    assert_eq!(network.add_peer([3; 32]), Err(Code::Unavailable));
    assert_eq!(network.add_peer([0; 32]), Err(Code::InvalidArgument));
    assert_eq!(network.set_relay(0, Vec::new()), Err(Code::Unavailable));
    for mode in [1, 2] {
        assert_eq!(network.set_relay(mode, Vec::new()), Err(Code::Unsupported));
    }
    assert_eq!(network.set_relay(3, Vec::new()), Err(Code::InvalidArgument));
    assert!(!tree.0.join("data/follow/peers.json").exists());
    assert!(network.usable().is_empty());

    // Saved manual keys are listed as disconnected on the next open.
    let saved = Saved {
        version: 1,
        peers: vec![hex(&[9; 32]), hex(&[8; 32])],
    };
    let follow = data.follow().unwrap();
    private::replace(&follow, PEERS_FILE, &serde_json::to_vec(&saved).unwrap()).unwrap();
    let reopened = open(&data).unwrap();
    let (_, peers) = reopened.peers();
    assert_eq!(
        peers,
        [8, 9].map(|byte| PeerView {
            key: [byte; 32],
            up: false,
            via_relay: false,
            domain: None,
            usable: false,
        })
    );
    // No transport: no local key, no offered domain.
    assert_eq!(
        reopened.local_view(),
        LocalView {
            running: false,
            key: None,
            domain: None,
        }
    );
    assert_eq!(reopened.connections().1, Vec::new());
    for damaged in [
        r#"{"version":2,"peers":[]}"#.to_owned(),
        r#"{"version":1,"peers":["07"]}"#.to_owned(),
        r#"{"version":1,"peers":[],"extra":1}"#.to_owned(),
        serde_json::to_string(&Saved {
            version: 1,
            peers: (0..=MANUAL_PEERS).map(|i| hex(&[i as u8; 32])).collect(),
        })
        .unwrap(),
    ] {
        private::replace(&follow, PEERS_FILE, damaged.as_bytes()).unwrap();
        let error = open(&data).err().expect(&damaged);
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{damaged}");
    }
}

#[test]
fn direct_peers_events_report_loss_and_route_replies() {
    let tree = TestTree::new();
    let network = open(&root(&tree)).unwrap();
    let local = hello(1);
    *lock(&network.0.local) = Some(local.clone());
    network.0.generation.store(1, Ordering::Release);
    let shared = &network.0;
    let peer = [5; 32];
    observe(
        shared,
        1,
        SidecarMessage::PeerEvent {
            peer,
            up: true,
            via_relay: false,
        },
    );
    let (first, peers) = network.peers();
    let row = |domain: Option<Domain>, usable| PeerView {
        key: peer,
        up: true,
        via_relay: false,
        domain,
        usable,
    };
    assert_eq!(peers, [row(None, false)]);
    let offered = Domain {
        protocol: local.protocol,
        route: local.route,
        split: None,
    };
    assert_eq!(
        network.local_view(),
        LocalView {
            running: false,
            key: None,
            domain: Some(offered),
        }
    );
    // Connected but not yet authenticated on the checked domain.
    assert!(network.usable().is_empty());
    assert_eq!(network.summary().usable, 0);
    // A Hello on another genesis never makes the peer usable.
    observe(
        shared,
        1,
        SidecarMessage::ReceiveControl {
            route: hello(2).route,
            peer,
            packet: Control::Hello(hello(2)),
        },
    );
    assert!(network.usable().is_empty());
    // A Hello without headers and bodies authenticates the peer, but a
    // missing capability is no follow source.
    observe(
        shared,
        1,
        SidecarMessage::ReceiveControl {
            route: local.route,
            peer,
            packet: Control::Hello(local.clone()),
        },
    );
    assert!(network.usable().is_empty());
    assert_eq!(network.summary().usable, 0);
    assert_eq!(network.connections().1.len(), 1);
    // The authenticated Hello pins the domain; it is not a source yet.
    assert_eq!(network.peers().1, [row(Some(offered), false)]);
    observe(
        shared,
        1,
        SidecarMessage::ReceiveControl {
            route: local.route,
            peer,
            packet: Control::Hello(source(1)),
        },
    );
    let usable = network.usable();
    assert_eq!(usable.len(), 1);
    assert_eq!(network.summary().usable, 1);
    assert_eq!((usable[0].key(), usable[0].generation()), (peer, 1));
    assert_eq!(network.peers().1, [row(Some(offered), true)]);
    assert_eq!(network.connections().1, [row(Some(offered), true)]);
    // A replacement child must authenticate the peer again: until its next
    // Hello the row has no domain and is not usable.
    network.0.generation.store(2, Ordering::Release);
    assert!(network.usable().is_empty());
    assert_eq!(network.peers().1, [row(None, false)]);
    network.0.generation.store(1, Ordering::Release);

    // A routed Page reaches its waiter once. A stray reply is dropped.
    let (send, receive) = mpsc::sync_channel(1);
    lock(&shared.state).replies.insert((peer, 7), send);
    let page = |request| Page {
        request,
        common: None,
        entries: nacre_p2p::Points::new(Vec::new()).unwrap(),
        more: false,
    };
    for request in [8, 7, 7] {
        observe(
            shared,
            1,
            SidecarMessage::ReceiveControl {
                route: local.route,
                peer,
                packet: Control::Page(page(request)),
            },
        );
    }
    assert_eq!(receive.try_recv().unwrap(), Control::Page(page(7)));
    assert!(receive.try_recv().is_err());

    // Loss keeps the key, reports it down and clears its Hello.
    let (send, _pending) = mpsc::sync_channel(1);
    lock(&shared.state).replies.insert((peer, 9), send);
    observe(
        shared,
        1,
        SidecarMessage::PeerEvent {
            peer,
            up: false,
            via_relay: false,
        },
    );
    let (second, peers) = network.peers();
    assert_ne!(first, second);
    assert_eq!(
        peers,
        [PeerView {
            key: peer,
            up: false,
            via_relay: false,
            domain: None,
            usable: false,
        }]
    );
    assert!(network.connections().1.is_empty());
    assert!(network.usable().is_empty());
    assert!(lock(&shared.state).replies.is_empty());
    let summary = network.summary();
    assert_eq!((summary.known, summary.up, summary.losses), (1, 0, 1));

    // Observed disconnected keys stay bounded. Manual keys are kept.
    let mut state = lock(&shared.state);
    state.entry([200; 32]).manual = true;
    for i in 0..KNOWN_PEERS as u32 + 4 {
        let mut key = [1; 32];
        key[..4].copy_from_slice(&i.to_be_bytes());
        state.entry(key);
    }
    assert_eq!(state.peers.len(), KNOWN_PEERS);
    assert!(state.peers[&[200; 32]].manual);
}

#[test]
fn serving_requests_reach_the_owner_from_authenticated_peers() {
    let tree = TestTree::new();
    let network = open(&root(&tree)).unwrap();
    let local = hello(1);
    *lock(&network.0.local) = Some(local.clone());
    network.0.generation.store(1, Ordering::Release);
    let shared = &network.0;
    let (peer, other) = ([5; 32], [6; 32]);
    let locate = Locate {
        request: 3,
        anchors: Points::new(vec![Point {
            index: 0,
            id: [1; 32],
        }])
        .unwrap(),
        limit: 16,
    };
    let find = Find {
        request: 4,
        kind: 71,
        anchor: [1; 32],
        key: [0; 32],
        index: 0,
    };
    let get = Get {
        request: 5,
        kind: 5,
        id: [7; 32],
        offset: 0,
        length: 1024,
    };
    let requests = |from, route: Route| {
        [
            SidecarMessage::ReceiveControl {
                route,
                peer: from,
                packet: Control::Locate(locate.clone()),
            },
            SidecarMessage::ReceiveControl {
                route,
                peer: from,
                packet: Control::Find(find),
            },
            SidecarMessage::ServeRequest {
                handle: 11,
                route,
                peer: from,
                get,
            },
        ]
    };
    // Before the owner runs, requests are dropped.
    for request in requests(peer, local.route) {
        observe(shared, 1, request);
    }
    let inbound = network.inbound();
    // A connected peer without an authenticated Hello is not answered.
    observe(
        shared,
        1,
        SidecarMessage::PeerEvent {
            peer,
            up: true,
            via_relay: false,
        },
    );
    for request in requests(peer, local.route) {
        observe(shared, 1, request);
    }
    assert!(inbound.try_recv().is_err());
    // A Hello authenticates the domain. Serving does not require the peer
    // to serve anything itself.
    observe(
        shared,
        1,
        SidecarMessage::ReceiveControl {
            route: local.route,
            peer,
            packet: Control::Hello(local.clone()),
        },
    );
    for request in requests(peer, local.route)
        .into_iter()
        .chain(requests(other, local.route))
        .chain(requests(peer, hello(2).route))
    {
        observe(shared, 1, request);
    }
    match inbound.try_recv().unwrap() {
        Inbound::Locate {
            generation,
            peer: from,
            query,
        } => assert_eq!((generation, from, query), (1, peer, locate.clone())),
        _ => panic!("expected Locate"),
    }
    match inbound.try_recv().unwrap() {
        Inbound::Find {
            generation,
            peer: from,
            query,
        } => assert_eq!((generation, from, query), (1, peer, find)),
        _ => panic!("expected Find"),
    }
    match inbound.try_recv().unwrap() {
        Inbound::Get {
            generation,
            peer: from,
            get: asked,
            request,
        } => {
            assert_eq!((generation, from, asked), (1, peer, get));
            assert!(matches!(
                request,
                SidecarMessage::ServeRequest { handle: 11, .. }
            ));
        }
        _ => panic!("expected Get"),
    }
    // Another peer's and another domain's requests were dropped.
    assert!(inbound.try_recv().is_err());
    // A replacement child must authenticate the peer again.
    for request in requests(peer, local.route) {
        observe(shared, 2, request);
    }
    assert!(inbound.try_recv().is_err());
    // A full queue drops further requests.
    for _ in 0..INBOUND + 8 {
        observe(shared, 1, requests(peer, local.route)[0].clone());
    }
    assert_eq!(inbound.try_iter().count(), INBOUND);
    // Shutdown closes the queue.
    network.shutdown();
    assert!(matches!(
        inbound.recv_timeout(Duration::from_millis(10)),
        Err(RecvTimeoutError::Disconnected)
    ));
}
