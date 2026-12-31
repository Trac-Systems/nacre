//! Pending signed items between nodes (11 §2.2).
//!
//! The loopback cases run two checked nodes, each with its own supervised
//! Bare sidecar on a private loopback DHT, the serving owner and the relay
//! owner of the daemon. A follower that produces nothing queues a signed
//! payment or releases a training opening. Its relay announces it, the
//! producing node fetches and checks it against its own selected branch,
//! and that node's producer includes it. They need the loopback sandbox
//! and the pinned Bare runtime:
//! `NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f macos-loopback-only.sb`.

use std::{
    io::{BufRead, BufReader},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use nacre_codec::{Encode, HashContext, h};
use nacre_crypto::{HybridSecretKey, SigningMessage, SigningPurpose};
use nacre_ledger::{Proof, TxParticipant};
use nacre_order::node::{BlockInput, Select};
use nacre_p2p::{DataProtocol, Hello, Sidecar, SidecarConfig};

use super::{
    payment::{Funded, core, funded, transfer},
    *,
};
use crate::local::{
    human_tx,
    relay::{self, Item, Meta, Verdict},
    serve,
    training_host::produce_once,
};

const WAIT: Duration = Duration::from_secs(90);
const PAYOUT: Hash = [0x5a; 32];

pub(super) fn sidecar_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar")
}

pub(super) fn bare() -> PathBuf {
    PathBuf::from(std::env::var_os("NACRE_TEST_BARE").expect("pinned Bare executable required"))
}

pub(in crate::local) struct Helper(Child);

impl Drop for Helper {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A private loopback HyperDHT bootstrap.
pub(in crate::local) fn testnet() -> (Helper, Vec<String>) {
    assert!(
        std::env::var_os("NACRE_TEST_OUTBOUND_SANDBOX").is_some(),
        "loopback sandbox required"
    );
    let mut helper = Helper(
        Command::new(bare())
            .arg(sidecar_source().join("test/testnet.js"))
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start the loopback bootstrap"),
    );
    let stdout = helper.0.stdout.take().unwrap();
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = send.send(BufReader::new(stdout).read_line(&mut line).map(|_| line));
    });
    let line = receive.recv_timeout(WAIT).unwrap().unwrap();
    let bootstrap: Vec<String> = line.trim().split(',').map(str::to_owned).collect();
    for endpoint in &bootstrap {
        let address: std::net::SocketAddrV4 = endpoint.parse().unwrap();
        assert_eq!(address.ip().octets(), [127, 0, 0, 1]);
    }
    (helper, bootstrap)
}

/// A short private directory for one sidecar store and its sockets.
pub(in crate::local) struct Store(pub(super) PathBuf);

impl Store {
    pub(super) fn new() -> Self {
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).unwrap();
        let path = Path::new("/tmp").join(format!("nacre-rl-{:016x}", u64::from_ne_bytes(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One node's transport: its sidecar store, the serving owner and the
/// relay owner, as the daemon starts them.
pub(in crate::local) struct Transport {
    pub(super) network: crate::local::network::Network,
    server: Option<serve::Worker>,
    relay: Option<relay::Worker>,
    _store: Store,
}

impl Drop for Transport {
    fn drop(&mut self) {
        if let Some(relay) = self.relay.take() {
            relay.stop();
        }
        self.network.shutdown();
        if let Some(server) = self.server.take() {
            server.stop();
        }
    }
}

/// The Hello the daemon offers for its checked head.
pub(in crate::local) fn domain(node: &Node) -> Hello {
    let pin = node.0.read_status().unwrap();
    let protocol = DataProtocol::for_parameters(pin.parameters());
    super::super::checked_domain(pin.snapshot().head, pin.genesis().hash(), protocol, &[]).unwrap()
}

pub(in crate::local) fn attach(
    admission: &Arc<Admission<Node>>,
    bootstrap: &[String],
) -> Transport {
    attach_with(admission, bootstrap, |_| {})
}

/// As [`attach`], after `configure` adjusts the sidecar, for example its
/// entry script or relay mode.
pub(super) fn attach_with(
    admission: &Arc<Admission<Node>>,
    bootstrap: &[String],
    configure: impl FnOnce(&mut SidecarConfig),
) -> Transport {
    let store = Store::new();
    let (network, hello) = admission
        .update(|_, node| (node.16.clone(), domain(node)))
        .unwrap();
    assert!(hello.kinds.as_slice().contains(&relay::KIND), "{hello:?}");
    let mut config = SidecarConfig::new(
        bare(),
        sidecar_source().join("main.js"),
        store.0.join("sidecar"),
    );
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&config.data_dir)
        .unwrap();
    config.domains = vec![hello.clone()];
    config.local_only = true;
    config.bootstrap = Some(bootstrap.to_vec());
    configure(&mut config);
    let sidecar = started(Sidecar::spawn(config).unwrap());
    network.attach(sidecar, hello.clone()).unwrap();
    let server = serve::Worker::start(admission, &network, hello.route).unwrap();
    let relay = relay::Worker::start(admission, &network).unwrap();
    Transport {
        network,
        server: Some(server),
        relay: Some(relay),
        _store: store,
    }
}

/// The sidecar once its child created the transport identity, as the
/// daemon waits for the transport before it attaches it.
pub(super) fn started(sidecar: Sidecar) -> Sidecar {
    eventually("the transport identity", || sidecar.swarm_key().is_ok());
    sidecar
}

fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}");
}

/// Wait until each node sees the other as a relay peer.
fn connect(a: &Transport, b: &Transport) {
    eventually("relay peers", || {
        !a.network.relay_peers().1.is_empty() && !b.network.relay_peers().1.is_empty()
    });
}

/// One funded node under its admission, with the fixture's sender key.
struct Side {
    _tree: TempTree,
    launcher: Launcher,
    admission: Arc<Admission<Node>>,
    net: Net,
    sender: (HybridSecretKey, TxParticipant),
    sponsor: TxParticipant,
}

fn side(funded: Funded) -> Side {
    let Funded {
        _tree,
        launcher,
        node,
        lock,
        net,
        sender,
        sponsor,
    } = funded;
    let data = launcher.root(RootKind::Data).unwrap().clone();
    let auth = Auth::start_locked(&data, launcher.config().clone(), net, lock).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(&data).unwrap(),
        node,
        Hosting::Standalone,
    );
    Side {
        _tree,
        launcher,
        admission: Arc::new(admission),
        net,
        sender,
        sponsor: sponsor.1,
    }
}

/// A signed transfer from `sender` at its next nonce.
pub(super) fn signed_transfer(
    net: Net,
    (key, sender): &(HybridSecretKey, TxParticipant),
    nonce: u64,
) -> (Hash, Vec<u8>) {
    let participant = TxParticipant {
        nonce,
        initial: (nonce == 0).then(|| sender.initial.clone()).flatten(),
        ..sender.clone()
    };
    let tx = core(net, participant, None, &transfer());
    let id = h(HashContext::Tx, &tx);
    let mut signed = 1u16.encode_to_vec();
    signed.extend_from_slice(&tx);
    let message = SigningMessage::from_core(net, SigningPurpose::Tx, &tx).unwrap();
    Proof::new(vec![key.sign(&message).unwrap()])
        .unwrap()
        .encode(&mut signed);
    signed.push(0);
    (id, signed)
}

fn head(admission: &Admission<Node>) -> nacre_order::node::At {
    admission
        .update(|_, node| node.0.read(Select::Head).unwrap().at())
        .unwrap()
}

fn included(admission: &Admission<Node>, id: Hash) -> bool {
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
}

/// The selected head's block input, as a follower fetches it.
fn head_input(admission: &Admission<Node>) -> BlockInput {
    admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            node.0
                .read_on(pin.snapshot(), Select::At(pin.at()))
                .unwrap()
                .inputs()
                .unwrap()
        })
        .unwrap()
}

fn stage(admission: &Admission<Node>, input: BlockInput) {
    admission
        .update(|_, node| {
            node.0.stage(input).unwrap();
            node.0.follow([]).unwrap();
        })
        .unwrap();
}

fn counts(admission: &Admission<Node>) -> relay::Counts {
    admission
        .update(|_, node| node.16.relay_counts().unwrap())
        .unwrap()
}

/// A follower that produces nothing queues a signed payment. Its relay
/// announces it, the producing node fetches it, checks it against its own
/// branch and includes it in its next block. The follower reports it as
/// sent to peers, then as included once it holds that block. An item that
/// fails the producer's check is neither kept nor forwarded, and its
/// malformed twin scores its sender down.
#[test]
#[ignore = "requires the loopback sandbox and the pinned Bare runtime"]
fn relayed_payment_reaches_the_producer_and_lands() {
    let (_helper, bootstrap) = testnet();
    let producer = side(funded());
    let follower = side(funded());
    let (a, b, net) = (&producer.admission, &follower.admission, follower.net);
    // Both fixtures build the same checked history.
    assert_eq!(head(a), head(b));
    let height = head(a).height;

    let (id, signed) = signed_transfer(net, &follower.sender, 0);
    let data_b = follower.launcher.root(RootKind::Data).unwrap().clone();
    human_tx::enqueue(&data_b, id, &signed, || Ok(())).unwrap();

    let ta = attach(a, &bootstrap);
    let tb = attach(b, &bootstrap);
    connect(&ta, &tb);
    eventually("the follower announces its payment", || counts(b).sent == 1);
    eventually("the producer stages the relayed payment", || {
        counts(a).relayed == 1
    });

    // A well-framed payment from an account that cannot pay, and bytes that
    // frame as no item at all, as a third peer could have relayed them to
    // the follower after its pool was checked on this head. The follower
    // forwards both and the producer fetches and refuses both.
    let (_, unfunded) = signed_transfer(
        net,
        &(
            HybridSecretKey::from_seeds(&[0x44; 32], &[2; 32]).unwrap(),
            TxParticipant {
                account: [0x44; 32],
                ..follower.sponsor.clone()
            },
        ),
        5,
    );
    let refused = Item::Tx(unfunded).encode().unwrap();
    let rejected = [relay::locator(&[1, 0, 9]), relay::locator(&refused)];
    b.update(|_, node| {
        let mut pool = node.16.relay_pool();
        let fake = |seed: u8| {
            (
                [seed; 32],
                Meta::Tx {
                    class: human_tx::TxClass::Payment,
                    valid_until: 100,
                },
                0,
            )
        };
        let third = Some([0x33; 32]);
        pool.insert(refused.clone(), fake(0x61), third).unwrap();
        pool.insert(vec![1, 0, 9], fake(0x62), third).unwrap();
    })
    .unwrap();
    eventually("the producer refuses both", || {
        a.update(|_, node| {
            let pool = node.16.relay_pool();
            rejected
                .iter()
                .all(|locator| pool.known(locator) && !pool.contains(locator))
        })
        .unwrap()
    });
    // Only the valid payment is staged on the producer, so nothing else is
    // forwarded to its peers.
    a.update(|_, node| {
        let mut pool = node.16.relay_pool();
        assert_eq!(pool.len(), 1);
        assert!(pool.contains(&relay::locator(&Item::Tx(signed.clone()).encode().unwrap())));
        let announced = pool.announce([0x99; 32], 8);
        assert_eq!(announced.len(), 1);
        assert!(rejected.iter().all(|locator| announced[0].0 != *locator));
    })
    .unwrap();

    let block = produce_once(a, PAYOUT).unwrap().expect("a produced block");
    assert_eq!(head(a).height, height + 1);
    assert_eq!(head(a).block_id, block);
    assert!(included(a, id), "the relayed payment landed");
    eventually("the producer drops the included item", || {
        counts(a).relayed == 0
    });

    // The follower holds the block: its payment leaves the pool as included
    // and the refused items leave with the new head.
    assert_eq!(counts(b).included, 0);
    stage(b, head_input(a));
    assert!(included(b, id));
    eventually("the follower reports the payment as included", || {
        counts(b)
            == relay::Counts {
                sent: 0,
                included: 1,
                relayed: 0,
            }
    });
    drop((ta, tb));
}

/// A restarted node keeps nothing it staged: relayed items are gone and a
/// local item that was included meanwhile is not staged again. A local
/// item still pending is read again from its queue and checked anew.
#[test]
fn restart_keeps_nothing_stale() {
    let Funded {
        _tree,
        launcher,
        mut node,
        lock,
        net,
        sender,
        ..
    } = funded();
    let data = launcher.root(RootKind::Data).unwrap().clone();
    let (first, signed) = signed_transfer(net, &sender, 0);
    let (second, later) = signed_transfer(net, &sender, 1);
    human_tx::enqueue(&data, first, &signed, || Ok(())).unwrap();
    {
        let mut pool = node.16.relay_pool();
        pool.insert(
            vec![1, 0, 9],
            (
                [0x61; 32],
                Meta::Tx {
                    class: human_tx::TxClass::Payment,
                    valid_until: 100,
                },
                0,
            ),
            Some([0x71; 32]),
        )
        .unwrap();
    }
    relay::refresh(&node, &node.16, true);
    let staged = relay::locator(&Item::Tx(signed.clone()).encode().unwrap());
    assert!(node.16.relay_pool().contains(&staged));

    // The first payment lands and the second is queued before the restart.
    let head = node.0.read(Select::Head).unwrap().at();
    let input = node
        .0
        .fixture_payment(head.block_id, PAYOUT, std::slice::from_ref(&signed))
        .unwrap();
    node.0.stage(input).unwrap();
    node.0.follow([]).unwrap();
    assert!(
        !node
            .0
            .read(Select::Head)
            .unwrap()
            .history_matches(first)
            .is_empty()
    );
    human_tx::enqueue(&data, second, &later, || Ok(())).unwrap();
    drop(node);
    drop(lock);

    let options = Options::from_fields(&object([])).unwrap();
    let (node, _lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    assert_eq!(node.16.relay_pool().len(), 0);
    relay::refresh(&node, &node.16, true);
    let pool = node.16.relay_pool();
    assert!(
        !pool.contains(&staged),
        "an included item is not staged again"
    );
    assert!(pool.contains(&relay::locator(&Item::Tx(later).encode().unwrap())));
    assert_eq!(pool.len(), 1);
    drop(pool);

    // The branch check refuses bytes that frame as no transaction and keeps
    // a payment no block can include out of the pool.
    let pin = node.0.read(Select::Head).unwrap();
    assert_eq!(
        relay::check(&node, &pin, &Item::Tx(vec![1, 0, 9]), &[]),
        Verdict::Invalid
    );
    let (_, again) = signed_transfer(net, &sender, 0);
    assert_eq!(
        relay::check(&node, &pin, &Item::Tx(again), &[]),
        Verdict::Drop
    );
}

/// A trainer that produces nothing releases its opening on the landing
/// parent. Its relay sends the signed opening with its trial proof and
/// edit payload, the producing node checks it against its own branch, and
/// its producer scores and lands the edit at the trial's landing height.
/// The trainer's queued commitment reaches the producer the same way.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires the loopback sandbox and the pinned Bare runtime"]
async fn relayed_opening_reaches_the_producer_and_lands() {
    use super::training::{dispatch, stage_trace, training_daemon};

    let (_helper, bootstrap) = testnet();
    let (_tree_a, launcher_a) = fixture();
    let (_tree_b, launcher_b) = fixture();
    let scope = ["node/status", "work/commit", "work/reveal"];
    let (a, _, _, traces) = training_daemon(&launcher_a, &scope);
    let (b, bearer, terms, _) = training_daemon(&launcher_b, &scope);
    let post = |operation: &str, input: serde_json::Value| dispatch(&b, &bearer, operation, input);
    let ta = attach(&a, &bootstrap);
    let tb = attach(&b, &bootstrap);
    connect(&ta, &tb);

    let committed = post("work/commit", terms.commit.clone());
    assert_eq!(committed["ok"], true, "{committed}");
    eventually("the producer stages the relayed commitment", || {
        counts(&a).relayed == 1
    });
    // The trainer records its own registration, then both nodes hold the
    // fixture's branch through the landing parent.
    produce_once(&b, PAYOUT)
        .unwrap()
        .expect("the trainer's block");
    stage_trace(&a, traces, nacre_replay::Stage::MainOne, 1..=17);
    stage_trace(&b, traces, nacre_replay::Stage::MainOne, 1..=17);
    assert_eq!(head(&a), head(&b));
    assert_eq!(head(&a).height, 17);

    let opened = post("work/reveal", terms.reveal.clone());
    assert_eq!(opened["ok"], true, "{opened}");
    let opening = relay::locator(
        &b.update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let mut landings = crate::local::training_host::local_landings(node, 18).unwrap();
            assert_eq!(landings.len(), 1);
            let landing = landings.remove(0);
            assert_eq!(
                relay::check(
                    node,
                    &pin,
                    &Item::Opening {
                        reveal: landing.signed.clone(),
                        proof: landing.proof.clone(),
                        payload: landing.payloads.values().next().unwrap().clone(),
                    },
                    &[]
                ),
                Verdict::Keep {
                    owner: h(HashContext::Reveal, &landing.signed),
                    meta: Meta::Opening { landing: 18 },
                    tip: 0,
                }
            );
            Item::Opening {
                reveal: landing.signed,
                proof: landing.proof,
                payload: landing.payloads.into_values().next().unwrap(),
            }
            .encode()
            .unwrap()
        })
        .unwrap(),
    );
    eventually("the producer stages the relayed opening", || {
        a.update(|_, node| node.16.relay_pool().contains(&opening))
            .unwrap()
    });

    let improvements = |admission: &Admission<Node>| {
        admission
            .update(|_, node| {
                node.0
                    .read(Select::Head)
                    .unwrap()
                    .head_counters()
                    .unwrap()
                    .1
            })
            .unwrap()
    };
    let before = improvements(&a);
    // Scoring the landing runs with the node released.
    let producer = Arc::clone(&a);
    let block = tokio::task::spawn_blocking(move || produce_once(&producer, PAYOUT))
        .await
        .unwrap()
        .unwrap()
        .expect("the landing block");
    let at = head(&a);
    assert_eq!((at.height, at.block_id), (18, block));
    assert_eq!(improvements(&a), before + 1, "the relayed edit landed");
    eventually("the producer drops the landed opening", || {
        !a.update(|_, node| node.16.relay_pool().contains(&opening))
            .unwrap()
    });
    drop((ta, tb));
}
