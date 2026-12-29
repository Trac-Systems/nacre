//! Exercise the item relay through a private, supervised Bare pair.

#[path = "../src/node.rs"]
mod node;
#[path = "../src/proofs.rs"]
#[allow(
    dead_code,
    reason = "The socket-pair gate drives the other relay entry points"
)]
mod proofs;
#[path = "pilot_search/scratch.rs"]
mod scratch;

use std::{path::Path, time::Instant};

use nacre_codec::{Decode, Encode, Hash, List, VarU64};
use nacre_exam::{CatalogSource, Fixture, ObjectKey};
use nacre_host::publish::{Directory, StorageCharge, allocation_unit};
use nacre_order::{
    BlockHeader, BlockHistory, OrderParameters,
    node::{BlockInput, Coordinator, Failure},
};
use nacre_p2p::{CoreMessage, Find, SidecarMessage, message::MAX_BODY};
use nacre_replay::{Stage, Traces, parse_hash};
use nacre_rules::{Genesis, ParameterTable};
use proofs::{Batch, Disputes, ItemLocation};
use scratch::Scratch;

const STAGE: Stage = Stage::MainOne;
const PRINCIPALS: [Hash; 2] = [[21; 32], [22; 32]];

#[derive(Clone, Copy, serde::Deserialize)]
struct Identity {
    noise: Hash,
    intercom: Hash,
}

#[derive(Clone, Copy)]
struct Source<'a>(&'a Traces);

impl CatalogSource for Source<'_> {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .file(Stage::Genesis)
            .get(key.kind.name(), &key.id)
            .map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
    }
}

struct RelayFixture {
    traces: Traces,
    genesis: Genesis,
    parameters: ParameterTable,
    proof: Vec<u8>,
    location: ItemLocation,
    landing: u64,
}

impl RelayFixture {
    fn load(repository: &Path) -> Self {
        let traces = Traces::load(repository).unwrap();
        let genesis = traces.genesis().unwrap();
        let landing = traces.height(STAGE);
        let row = traces.block(STAGE, landing).unwrap();
        let difference = &row.summary["negative"][5];
        let id = |field| parse_hash(difference[field].as_str().unwrap()).unwrap();
        let location = ItemLocation {
            block: id("block"),
            index: 0,
        };
        let proof = traces
            .get(STAGE, "ItemDispute", &id("proof"))
            .unwrap()
            .wire()
            .to_vec();
        Self {
            traces,
            genesis,
            parameters: ParameterTable::private_tiny(),
            proof,
            location,
            landing,
        }
    }

    fn input(&self, height: u64, alternate: Option<Hash>) -> BlockInput {
        let row = self.traces.block(STAGE, height).unwrap();
        let wire = |kind, id| self.traces.get(STAGE, kind, &id).unwrap().wire().to_vec();
        let header = wire("BlockHeader", alternate.unwrap_or(row.id));
        let body = wire(
            "BlockBody",
            BlockHeader::decode_exact(&header).unwrap().body_id,
        );
        let payloads = row.summary["inputs"]["payloads"]
            .as_array()
            .unwrap()
            .iter()
            .map(|payload| {
                let id = parse_hash(payload.as_str().unwrap()).unwrap();
                (id, wire("EditPayload", id))
            })
            .collect();
        BlockInput {
            header,
            body,
            payloads,
        }
    }

    fn open(&self, path: &Path) -> Coordinator<Source<'_>, Fixture> {
        Coordinator::fixture(
            path,
            &self.genesis,
            &self.parameters,
            Source(&self.traces),
            vec![],
        )
        .unwrap()
    }

    fn count_outcomes(&self, archive: &Path) -> usize {
        let mut record = vec![2, 1, 0];
        VarU64(self.proof.len() as u64).encode(&mut record);
        record.extend_from_slice(&self.proof);
        std::fs::read_dir(archive.join("chain"))
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| {
                let name = entry.file_name();
                name.to_str()
                    .and_then(|name| name.strip_suffix(".nbe"))
                    .is_some_and(|number| {
                        number.len() == 20 && number.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    // Each journal record ends with its 32-byte seal.
                    && entry.metadata().unwrap().len() == record.len() as u64 + 32
                    && std::fs::read(entry.path()).unwrap().starts_with(&record)
            })
            .count()
    }

    fn exchange(
        &self,
        paths: [&Path; 2],
        relay: &Disputes,
        peers: [Hash; 2],
        mut send: impl FnMut(usize, CoreMessage) -> SidecarMessage,
    ) {
        let query = Find {
            request: 1,
            kind: 70,
            anchor: self.location.block,
            key: [0; 32],
            index: self.location.index,
        };
        let tokenizer =
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 directory required");
        nacre_text::Tokenizer::load(tokenizer).expect("all three profile 0 artifacts");
        let mut expected = None;
        for reopening in [false, true] {
            let mut owners = paths.map(|path| self.open(path));
            if !reopening {
                for owner in &mut owners {
                    for height in 1..self.landing {
                        owner.stage(self.input(height, None)).unwrap();
                    }
                    owner.follow([]).unwrap();
                    owner
                        .retain_sibling(self.input(self.landing, Some(self.location.block)))
                        .unwrap();
                }
                expected = Some((
                    owners[0].tip().release,
                    owners[0].tip().ledger.state().supply,
                ));
                assert!(owners[0].dispute(peers[1], &self.proof).unwrap());
            }
            assert_eq!(self.count_outcomes(paths[0]), 1);
            assert_eq!(self.count_outcomes(paths[1]), usize::from(reopening));

            for (delivery, sender) in [0, 1, 0, 1].into_iter().enumerate() {
                let recipient = 1 - sender;
                let start = Instant::now();
                let (inventory, bytes) = relay
                    .retained(&owners[sender], query)
                    .unwrap()
                    .expect("serve retained outcome");
                let lookup = start.elapsed();
                let start = Instant::now();
                let message = relay.reply(inventory, bytes, MAX_BODY, MAX_BODY).unwrap();
                let construction = start.elapsed();
                let start = Instant::now();
                let message = send(sender, message);
                let transfer = start.elapsed();
                let start = Instant::now();
                let (peer, received) = relay.receive_delivery(message, MAX_BODY).unwrap();
                let receipt = start.elapsed();
                assert_eq!(peer, peers[sender]);
                assert_eq!(received.location().unwrap(), Some(self.location));

                let mut batch = Batch::new(relay, self.proof.len());
                batch.push(peer, &received).unwrap();
                let start = Instant::now();
                let result = batch.follow(&mut owners[recipient]).unwrap();
                let admission_and_selection = start.elapsed();
                let selection = result.selection.unwrap();
                assert!(selection.detach.is_empty() && selection.attach.is_empty());
                if !reopening && delivery == 0 {
                    assert_eq!(result.upheld, [self.location]);
                } else {
                    assert!(
                        result.upheld.is_empty(),
                        "duplicate prompted an announcement"
                    );
                }
                println!(
                    "{}",
                    serde_json::json!({
                        "stage": "item_relay_sample",
                        "transport": if cfg!(unix) { "private_loopback" } else { "in_process" },
                        "reopening": reopening,
                        "delivery": delivery,
                        "proof_bytes": inventory.length,
                        "lookup_ns": lookup.as_nanos(),
                        "construction_ns": construction.as_nanos(),
                        "transfer_ns": cfg!(unix).then(|| transfer.as_nanos()),
                        "receipt_ns": receipt.as_nanos(),
                        "admission_and_selection_ns": admission_and_selection.as_nanos(),
                        "new_upheld": result.upheld.len(),
                        "detached": selection.detach.len(),
                        "attached": selection.attach.len(),
                    })
                );
            }

            for (owner, path) in owners.iter_mut().zip(paths) {
                let tip = owner.tip();
                assert_eq!(Some((tip.release, tip.ledger.state().supply)), expected);
                assert_eq!(
                    owner.evidence().collect::<Vec<_>>(),
                    [self.proof.as_slice()]
                );
                assert_eq!(self.count_outcomes(path), 1);
                assert!(matches!(
                    owner.stage(self.input(self.landing, Some(self.location.block))),
                    Err(Failure::Mismatch(id)) if id == self.location.block
                ));
            }
        }
    }
}

#[test]
fn pilot_proofs_item_relay_live() {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let scratch = Scratch::new();
    #[cfg(unix)]
    if let Err(error) = unix::preflight(&scratch.0) {
        if error.kind() == std::io::ErrorKind::PermissionDenied
            && std::env::var("NACRE_TEST_ALLOW_BIND_SKIP").as_deref() == Ok("1")
        {
            println!(
                "{}",
                serde_json::json!({
                    "stage": "item_relay_sample",
                    "status": "unavailable",
                    "failure": {"code": "listener_unavailable", "os_error": error.raw_os_error()},
                })
            );
            return;
        }
        panic!("private relay listener: {error}");
    }

    let fixture = RelayFixture::load(&repository);
    let order = BlockHistory::new(
        &fixture.genesis,
        &OrderParameters::from_table(&fixture.parameters).unwrap(),
    )
    .unwrap();
    let domain =
        node::CheckedDomain::from_definition(&fixture.genesis, &order, node::Split::Accept)
            .unwrap();
    let roots: [Scratch; 4] = std::array::from_fn(|_| Scratch::new());
    let stores: [node::Store; 4] = std::array::from_fn(|i| {
        let role = [node::StoreRole::Sidecar, node::StoreRole::Archive][i % 2];
        node::Store::pin(&roots[i].0, PRINCIPALS[i / 2], role).unwrap()
    });

    #[cfg(unix)]
    let (bare, script, mut seed, identities, bootstrap) = unix::stage(
        &scratch.0,
        &repository.join("sidecar"),
        [stores[0].path(), stores[2].path()],
    );
    #[cfg(windows)]
    let (bare, script, identities, bootstrap) = (
        scratch.0.join("bare.exe"),
        scratch.0.join("main.js"),
        [
            Identity {
                noise: [1; 32],
                intercom: [3; 32],
            },
            Identity {
                noise: [2; 32],
                intercom: [4; 32],
            },
        ],
        vec!["127.0.0.1:1".to_owned()],
    );

    let charge = |store: &node::Store| StorageCharge {
        allocation_unit: allocation_unit(&Directory::open(store.path()).unwrap()).unwrap(),
        allocation_units: 256,
        entries: 32,
    };
    let pending_bytes = 4 * MAX_BODY as u64;
    let pair = node::Pair {
        definition: &domain,
        bare: &bare,
        script: &script,
        hosts: std::array::from_fn(|i| node::Host {
            principal: PRINCIPALS[i],
            sidecar: &stores[2 * i],
            archive: &stores[2 * i + 1],
            noise: identities[i].noise,
            intercom: identities[i].intercom,
            remote_noise: &identities[1 - i].noise,
            bootstrap: Some(bootstrap.clone()),
            kinds: List::new(vec![5, 6, 20, 70]).unwrap(),
            throughput: u32::try_from(pending_bytes).unwrap(),
            pending_bytes,
            sidecar_space: charge(&stores[2 * i]),
            archive_space: charge(&stores[2 * i + 1]),
        }),
    }
    .bind()
    .unwrap();
    let capacity = node::Capacity::new(node::Resources {
        processes: 2,
        pending_bytes: 2 * pending_bytes,
        storage_bytes: u64::MAX,
        storage_entries: u64::MAX,
    });
    let plan = pair.prepare(&capacity).unwrap();
    let paths = [stores[1].path(), stores[3].path()];
    assert_eq!(plan.archives(), paths);
    let hello = plan.sidecars()[0].domains[0].clone();
    assert_eq!(plan.sidecars()[1].domains, std::slice::from_ref(&hello));
    let relay = Disputes::new(hello.route).unwrap();
    let peers = identities.map(|id| id.noise);

    #[cfg(unix)]
    {
        let running = plan.launch().expect("launch two supervised Bare children");
        let [a, b] = running.sidecars();
        let sidecars = [a, b];
        unix::connect(sidecars, peers, &hello, &relay);
        let generations = sidecars.map(|sidecar| sidecar.generation());
        fixture.exchange(paths, &relay, peers, |sender, message| {
            assert_eq!(sidecars.map(|sidecar| sidecar.generation()), generations);
            let delivery = unix::deliver(sidecars[sender], sidecars[1 - sender], message);
            assert_eq!(sidecars.map(|sidecar| sidecar.generation()), generations);
            delivery
        });
        running.shutdown().expect("reap both Bare supervisors");
        seed.stop();
    }

    #[cfg(windows)]
    {
        assert!(matches!(
            plan.launch(),
            Err(node::Error::Unavailable(
                "private loopback pair requires Unix"
            ))
        ));
        fixture.exchange(paths, &relay, peers, |sender, message| {
            let CoreMessage::Publish { channel, payload } = message else {
                panic!("expected dispute publication");
            };
            SidecarMessage::Deliver {
                channel,
                payload,
                from_peer: peers[sender],
            }
        });
    }

    assert_eq!(capacity.used(), node::Resources::default());
}

#[cfg(unix)]
mod unix {
    use super::{Disputes, Identity};
    use nacre_codec::Hash;
    use nacre_p2p::{AckStatus, Control, CoreMessage, Hello, Sidecar, SidecarMessage};
    use std::{
        env, fs, io,
        net::UdpSocket,
        os::unix::{fs::symlink, net::UnixListener},
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::mpsc::RecvTimeoutError,
        thread,
        time::{Duration, Instant},
    };

    const WAIT: Duration = Duration::from_secs(20);
    const RETRY: Duration = Duration::from_secs(1);

    pub(super) fn preflight(root: &Path) -> io::Result<()> {
        UdpSocket::bind("127.0.0.1:0")?;
        let probe = root.join("probe.sock");
        drop(UnixListener::bind(&probe)?);
        fs::remove_file(probe).unwrap();

        #[cfg(target_os = "linux")]
        {
            let interfaces =
                fs::read_to_string("/proc/net/dev").expect("private network namespace");
            let devices: Vec<_> = interfaces
                .lines()
                .skip(2)
                .map(|line| line.split_once(':').unwrap().0.trim())
                .collect();
            assert_eq!(devices, ["lo"], "run in a loopback-only network namespace");
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                env::var("NACRE_TEST_OUTBOUND_SANDBOX").as_deref(),
                Ok("1"),
                "run in the loopback sandbox"
            );
            for (bind, target) in [
                ("127.0.0.1:0", "192.0.2.1:9"),
                ("[::1]:0", "[2001:db8::1]:9"),
            ] {
                let socket = UdpSocket::bind(bind).expect("loopback UDP bind");
                assert!(socket.send_to(b"x", target).is_err(), "non-loopback UDP");
                assert!(
                    std::net::TcpStream::connect_timeout(
                        &target.parse().unwrap(),
                        Duration::from_secs(2)
                    )
                    .is_err(),
                    "non-loopback TCP"
                );
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        panic!("loopback isolation check unavailable on this Unix");

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok(())
    }

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let destination = to.join(entry.file_name());
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                copy_tree(&entry.path(), &destination);
            } else {
                assert!(kind.is_file());
                fs::copy(entry.path(), destination).unwrap();
            }
        }
    }

    pub(super) fn stage(
        root: &Path,
        sidecar: &Path,
        stores: [&Path; 2],
    ) -> (PathBuf, PathBuf, Seed, [Identity; 2], Vec<String>) {
        let deps = env::var_os("NACRE_TEST_SIDECAR_DEPS")
            .map_or_else(|| sidecar.to_path_buf(), PathBuf::from);
        let lock = fs::read(sidecar.join("package-lock.json")).unwrap();
        assert_eq!(fs::read(deps.join("package-lock.json")).unwrap(), lock);
        let lock: serde_json::Value = serde_json::from_slice(&lock).unwrap();
        let version = lock["packages"]["node_modules/bare-runtime"]["version"]
            .as_str()
            .unwrap();
        let bare = PathBuf::from(env::var_os("NACRE_TEST_BARE").expect("pinned Bare executable"))
            .canonicalize()
            .unwrap();
        let runtime = root.join("js");
        fs::create_dir(&runtime).unwrap();
        symlink(
            deps.join("node_modules").canonicalize().unwrap(),
            runtime.join("node_modules"),
        )
        .unwrap();
        for file in ["main.js", "package.json"] {
            fs::copy(sidecar.join(file), runtime.join(file)).unwrap();
        }
        for directory in ["src", "vendor"] {
            copy_tree(&sidecar.join(directory), &runtime.join(directory));
        }
        fs::write(runtime.join("runtime-version"), version).unwrap();
        fs::write(runtime.join("seed.mjs"), SEED).unwrap();

        let mut seed = Seed(
            Command::new(&bare)
                .arg(runtime.join("seed.mjs"))
                .env_clear()
                .env(
                    "NACRE_RELAY_STORES",
                    serde_json::to_string(&stores).unwrap(),
                )
                .stdin(Stdio::piped())
                .spawn()
                .expect("start loopback seed service"),
        );
        let until = Instant::now() + WAIT;
        let (identities, bootstrap): ([Identity; 2], Vec<String>) = loop {
            assert!(
                seed.0.try_wait().unwrap().is_none(),
                "seed exited before readiness"
            );
            match fs::read(runtime.join("seed-ready.json")) {
                Ok(raw) => break serde_json::from_slice(&raw).unwrap(),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => panic!("read seed readiness: {error}"),
            }
            assert!(
                Instant::now() < until,
                "timed out waiting for loopback seeds"
            );
            thread::sleep(Duration::from_millis(25));
        };
        assert!(!bootstrap.is_empty());
        for endpoint in &bootstrap {
            let endpoint: std::net::SocketAddrV4 = endpoint.parse().unwrap();
            assert_eq!(endpoint.ip().octets(), [127, 0, 0, 1]);
            assert_ne!(endpoint.port(), 0);
        }
        (bare, runtime.join("main.js"), seed, identities, bootstrap)
    }

    pub(super) struct Seed(Child);

    impl Seed {
        pub(super) fn stop(&mut self) {
            drop(self.0.stdin.take());
            let until = Instant::now() + WAIT;
            loop {
                if let Some(status) = self.0.try_wait().unwrap() {
                    assert!(status.success(), "loopback seed shutdown: {status}");
                    return;
                }
                assert!(Instant::now() < until, "loopback seed shutdown deadline");
                thread::sleep(Duration::from_millis(25));
            }
        }
    }

    impl Drop for Seed {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    const SEED: &str = r#"
import fs from 'bare-fs';
import process from 'bare-process';
import createTestnet from 'hyperdht/testnet.js';
import { loadTransportKeys } from './src/keys.js';

const version = fs.readFileSync(new URL('./runtime-version', import.meta.url), 'utf8');
if (Bare.versions.bare !== version) throw new Error('Unpinned Bare runtime');
const identities = JSON.parse(process.env.NACRE_RELAY_STORES).map(directory => {
  const keys = loadTransportKeys(directory);
  const identity = { noise: Array.from(keys.swarm.publicKey), intercom: Array.from(keys.peer.publicKey) };
  keys.swarm.secretKey.fill(0);
  keys.peer.secretKey.fill(0);
  return identity;
});
const network = await createTestnet(3, { host: '127.0.0.1' });
const endpoints = network.bootstrap.map(({ host, port }) => host + ':' + port);
const temporary = new URL('./seed-ready.tmp', import.meta.url);
fs.writeFileSync(temporary, JSON.stringify([identities, endpoints]));
fs.renameSync(temporary, new URL('./seed-ready.json', import.meta.url));
process.stdin.resume();
process.stdin.once('end', async () => {
  await network.destroy();
  process.exit(0);
});
"#;

    fn ack(sidecar: &Sidecar, message: CoreMessage, timeout: Duration) {
        let reply = sidecar
            .send(message)
            .unwrap()
            .receive_timeout(timeout)
            .unwrap()
            .unwrap();
        assert_eq!(
            reply.message,
            SidecarMessage::Ack {
                status: AckStatus::Queued
            }
        );
    }

    fn await_hello(sidecar: &Sidecar, expected: Hash, hello: &Hello) {
        let until = Instant::now() + WAIT;
        loop {
            match sidecar
                .receive_timeout(until.saturating_duration_since(Instant::now()))
                .expect("authenticated Hello event")
            {
                SidecarMessage::ReceiveControl {
                    route,
                    peer,
                    packet: Control::Hello(received),
                } => {
                    assert_eq!((route, peer, &received), (hello.route, expected, hello));
                    return;
                }
                SidecarMessage::PeerEvent { .. } | SidecarMessage::Log { .. } => {}
                unexpected => panic!("expected authenticated Hello, received {unexpected:?}"),
            }
        }
    }

    pub(super) fn connect(
        sidecars: [&Sidecar; 2],
        peers: [Hash; 2],
        hello: &Hello,
        relay: &Disputes,
    ) {
        for sidecar in sidecars {
            ack(
                sidecar,
                CoreMessage::Join {
                    channel: relay.channel().clone(),
                },
                WAIT,
            );
        }
        ack(sidecars[1], CoreMessage::AddPeer { key: peers[0] }, WAIT);
        await_hello(sidecars[1], peers[0], hello);
        await_hello(sidecars[0], peers[1], hello);
    }

    pub(super) fn deliver(
        sender: &Sidecar,
        receiver: &Sidecar,
        message: CoreMessage,
    ) -> SidecarMessage {
        let until = Instant::now() + WAIT;
        loop {
            let remaining = until.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for item dispute delivery"
            );
            // A queued publish can precede channel readiness. A repeat can
            // also land inside the sidecar's one-second inventory window.
            ack(sender, message.clone(), remaining);
            let retry = until.min(Instant::now() + RETRY);
            loop {
                match receiver.receive_timeout(retry.saturating_duration_since(Instant::now())) {
                    Ok(delivery @ SidecarMessage::Deliver { .. }) => return delivery,
                    Ok(SidecarMessage::PeerEvent { .. } | SidecarMessage::Log { .. }) => {}
                    Err(RecvTimeoutError::Timeout) => break,
                    unexpected => panic!("expected item dispute delivery, received {unexpected:?}"),
                }
            }
        }
    }
}
