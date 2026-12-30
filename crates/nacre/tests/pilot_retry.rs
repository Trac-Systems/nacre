//! Cold retry from a replacement private archive.

#[path = "../src/sync.rs"]
#[allow(
    dead_code,
    reason = "The synchronization tests exercise complementary archive paths"
)]
mod sync;

#[cfg(windows)]
#[test]
fn pilot_sync_retry_by_id() {
    use nacre_codec::{Encode, List};
    use nacre_p2p::{Hello, Net, Route};

    let hello = Hello {
        protocol: nacre_p2p::DataProtocol::Origin,
        route: Route {
            net: Net {
                network: 4,
                fork: 0,
            },
            genesis: [1; 32],
        },
        split: None,
        kinds: List::new(vec![5, 6, 20]).unwrap(),
    };
    sync::Peer::new(&hello, &hello.encode_to_vec(), [2; 32], 1).unwrap();
    let limits = sync::retry::Limits {
        record_bytes: 0,
        waiters: 0,
        distinct_objects: 0,
        cached_objects: 0,
        cached_bytes: 0,
    };
    // The retry store opens on Windows too; a missing store is an I/O error.
    assert!(matches!(
        sync::retry::Retry::open(std::path::Path::new("unused"), hello, limits),
        Err(sync::Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
    ));
}

#[cfg(unix)]
#[path = "support/pilot_definition.rs"]
#[allow(dead_code, reason = "This test uses the tiny private definition")]
mod definition;
#[cfg(unix)]
#[path = "../src/genesis.rs"]
mod genesis;
#[cfg(unix)]
#[path = "../src/node.rs"]
mod node;

#[cfg(unix)]
#[test]
fn pilot_sync_retry_by_id() {
    unix::run();
}

#[cfg(unix)]
mod unix {
    use super::{definition, genesis, node, sync};
    use nacre_codec::{Decode, Encode, Hash, HashContext, List, h};
    use nacre_exam::{CatalogSource, ObjectKey};
    use nacre_host::publish::{StorageAllowance, StorageCharge};
    use nacre_order::{
        BlockHeader, Conflict, WORK_UNAVAILABLE,
        node::{BlockInput, Check, Coordinator, Failure, Select},
    };
    use nacre_p2p::{
        AckStatus, Control, CoreMessage, Data, Find, Get, Hello, Inv, Locate, Net, Part, Point,
        Route, Sidecar, SidecarMessage, StagingQuota, transfer::PART_BYTES,
    };
    use nacre_text::Tokenizer;
    use std::{
        collections::BTreeMap,
        env, fs, io,
        net::UdpSocket,
        num::NonZeroUsize,
        os::unix::{
            fs::{DirBuilderExt, symlink},
            net::UnixListener,
        },
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::Arc,
        thread,
        time::{Duration, Instant},
    };
    use sync::retry::{Attempt, Catalog, Limits, Retry};
    use sync::{Archive, Budget, Copies, Error, FetchBudget, Peer, SidecarWire, Wire};

    const WAIT: Duration = Duration::from_secs(20);
    const UNLIMITED: StorageAllowance = StorageAllowance::UNLIMITED;

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let mut id = [0; 8];
            getrandom::fill(&mut id).unwrap();
            let path =
                Path::new("/tmp").join(format!("nacre-b27b-{:016x}", u64::from_le_bytes(id)));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0) {
                if thread::panicking() {
                    eprintln!("remove disposable sync stores: {error}");
                } else {
                    panic!("remove disposable sync stores: {error}");
                }
            }
        }
    }

    #[derive(Clone, Copy)]
    struct Source<'a>(Option<&'a nacre_replay::TraceFile>);

    impl CatalogSource for Source<'_> {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            let Some(record) = self
                .0
                .and_then(|objects| objects.get(key.kind.name(), &key.id))
            else {
                return Ok(None);
            };
            assert!(
                record.wire().len() <= max,
                "catalog owner length for {key:?}"
            );
            Ok(Some(record.wire().to_vec()))
        }
    }

    struct Definition {
        checked: genesis::Checked,
        tokenizer: Arc<Tokenizer>,
        objects: nacre_replay::TraceFile,
    }

    impl Definition {
        fn load(repository: &Path) -> Self {
            let directory =
                env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 directory required");
            let directory = Path::new(&directory);
            let tokenizer =
                Arc::new(Tokenizer::load(directory).expect("all three profile 0 artifacts"));
            let objects = nacre_replay::fixture_genesis_objects(repository).unwrap();
            let raw = |kind, summary| {
                let id =
                    nacre_replay::parse_hash(objects.summary(summary).unwrap().as_str().unwrap())
                        .unwrap();
                objects.get(kind, &id).unwrap().wire()
            };
            let fixture = definition::Fixture::with_catalog(
                nacre_model::Profile::NacreTiny,
                raw("Pool", "pool"),
                raw("Suites", "guards"),
            );
            let reference = fixture.reference(definition::NETWORK, definition::TIME);
            let files = definition::files();
            let checked = genesis::verify(
                &definition::definition(fixture.profile, &files),
                Some(&reference.pins(fixture.profile)),
                |name| {
                    let bytes = fixture.raw.get(name).ok_or(io::ErrorKind::NotFound)?;
                    Ok((bytes.len() as u64, bytes.as_slice()))
                },
                directory,
                genesis::Bytes {
                    input: u64::MAX,
                    scratch: u64::MAX,
                    output: u64::MAX,
                },
                &nacre_host::Budget::new(|| {
                    Ok(nacre_host::Capacity {
                        parallelism: NonZeroUsize::MIN,
                        available_bytes: nacre_host::available_memory()?,
                        byte_limit: u64::MAX,
                    })
                }),
            )
            .expect("checked public-format tiny definition");
            assert_eq!(checked.bundle.genesis.network.id(), definition::NETWORK);
            Self {
                checked,
                tokenizer,
                objects,
            }
        }

        fn hello(&self) -> Hello {
            Hello {
                protocol: nacre_p2p::DataProtocol::Origin,
                route: Route {
                    net: Net {
                        network: definition::NETWORK,
                        fork: 0,
                    },
                    genesis: self.checked.bundle.genesis.hash(),
                },
                split: None,
                kinds: List::new(vec![5, 6, 20]).unwrap(),
            }
        }

        fn publisher(&self, path: &Path) -> Coordinator<Source<'_>> {
            Coordinator::open(
                path,
                &self.checked.bundle,
                &self.checked.parameters,
                self.tokenizer.clone(),
                Source(Some(&self.objects)),
                vec![],
                Check::All,
            )
            .unwrap()
        }

        fn follower(&self, path: &Path, retry: &Retry, cold: bool) -> Archive<Catalog<Source<'_>>> {
            Archive::open(
                path,
                &self.checked.bundle,
                &self.checked.parameters,
                self.tokenizer.clone(),
                retry.catalog(Source((!cold).then_some(&self.objects))),
                vec![],
                UNLIMITED,
                UNLIMITED,
            )
            .unwrap()
        }
    }

    struct Owners {
        ids: Vec<Hash>,
        raw: BTreeMap<(u8, Hash), Vec<u8>>,
    }

    impl Owners {
        fn new(genesis: Hash) -> Self {
            Self {
                ids: vec![genesis],
                raw: BTreeMap::new(),
            }
        }

        fn append(&mut self, input: &BlockInput) {
            let header = BlockHeader::decode_exact(&input.header).unwrap();
            let id = header.id();
            assert_eq!(self.ids.last(), Some(&header.parent));
            assert_eq!(self.ids.len() as u64, header.height);
            self.ids.push(id);
            self.raw.insert((5, id), input.header.clone());
            self.raw.insert((6, header.body_id), input.body.clone());
            for (&id, bytes) in &input.payloads {
                self.raw.insert((20, id), bytes.clone());
            }
        }

        fn id_at(&self, height: u64) -> Option<Hash> {
            self.ids.get(usize::try_from(height).ok()?).copied()
        }

        fn data(&self, get: Get, missing: Option<u8>) -> Data {
            let absent = Data {
                get,
                total: 0,
                content: None,
            };
            if missing == Some(get.kind) {
                return absent;
            }
            let Some(raw) = self.raw.get(&(get.kind, get.id)) else {
                return absent;
            };
            let start = usize::try_from(get.offset).unwrap();
            let Some(rest) = raw.get(start..) else {
                return absent;
            };
            let data = Data {
                get,
                total: raw.len() as u64,
                content: Some(
                    Part::new(rest[..rest.len().min(get.length as usize)].to_vec()).unwrap(),
                ),
            };
            data.check().unwrap();
            data
        }
    }

    fn extend<S: CatalogSource>(
        publisher: &mut Coordinator<S>,
        payout: Hash,
        time_ms: u64,
    ) -> BlockInput {
        let before = publisher.read(Select::Head).unwrap().snapshot();
        let (mut input, parent, key) = publisher
            .prepare_empty_block(before, payout, time_ms)
            .unwrap();
        assert_eq!(parent, before);
        let mut header = BlockHeader::decode_exact(&input.header).unwrap();
        assert_eq!(input.body, [6, 0, 0, 0, 0, 0, 0]);
        assert_eq!(input.header.len(), 591);
        assert!(input.payloads.is_empty());
        // Ordinary block preparation and the pinned light verifier produce
        // small prechecked inputs. Search is exclusively for this test chain.
        for nonce in 0..4096 {
            header.nonce = nonce;
            match header.verify_work(&key) {
                Ok(()) => {
                    input.header = header.encode_to_vec();
                    assert_eq!(publisher.stage(input.clone()).unwrap(), header.id());
                    publisher.follow([]).unwrap();
                    let read = publisher.read(Select::Head).unwrap();
                    let owner = read.inputs().unwrap();
                    assert_eq!(owner.header, input.header);
                    assert_eq!(owner.body, input.body);
                    return owner.clone();
                }
                Err(nacre_codec::Error::InvalidValue("block puzzle")) => {}
                Err(WORK_UNAVAILABLE) => panic!("reference light work unavailable"),
                Err(error) => panic!("rowless work verification: {error}"),
            }
        }
        panic!("test nonce allowance exhausted at height {}", header.height);
    }

    fn ample() -> Budget {
        Budget {
            anchors: usize::MAX,
            blocks: u64::MAX,
            read_bytes: u64::MAX,
            retained_bytes: u64::MAX,
            scratch_bytes: u64::MAX,
            fetch: FetchBudget {
                parts: u64::MAX,
                requested_bytes: u64::MAX,
                pending_bytes: u64::MAX,
                owner_bytes: u64::MAX,
            },
        }
    }

    fn compare<S: CatalogSource, T: CatalogSource>(
        actual: &Coordinator<S>,
        expected: &Coordinator<T>,
    ) {
        let actual_tip = actual.tip();
        let expected_tip = expected.tip();
        assert_eq!(actual_tip.release, expected_tip.release);
        assert_eq!(actual_tip.chainwork, expected_tip.chainwork);
        assert_eq!(actual_tip.score_work, expected_tip.score_work);
        assert_eq!(actual_tip.delivery, expected_tip.delivery);
        assert_eq!(
            actual_tip.ledger.improvements(),
            expected_tip.ledger.improvements()
        );
        let actual_model = actual.model().unwrap();
        let expected_model = expected.model().unwrap();
        assert_eq!(actual_model.release(), expected_model.release());
        assert_eq!(
            actual_model.manifest().encode().unwrap(),
            expected_model.manifest().encode().unwrap()
        );
        assert_eq!(
            actual_tip.capacity.exponents(),
            expected_tip.capacity.exponents()
        );
        assert_eq!(actual.checkpoint(), expected.checkpoint());
        assert_eq!(
            actual.export_checkpoint().unwrap().encode_to_vec(),
            expected.export_checkpoint().unwrap().encode_to_vec()
        );
        for height in 0..=expected_tip.release.point.height {
            let a = actual.read(Select::Height(height)).unwrap();
            let b = expected.read(Select::Height(height)).unwrap();
            assert_eq!(a.release(), b.release(), "release at {height}");
            assert_eq!(a.header(), b.header(), "all header roots at {height}");
            assert_eq!(
                a.ledger().state(),
                b.ledger().state(),
                "settled state at {height}"
            );
            assert_eq!(a.receipts(), b.receipts(), "ordered receipts at {height}");
            assert_eq!(a.trial_starts(), b.trial_starts());
            for start in a.trial_starts() {
                let trial = a.trial(start).unwrap();
                assert_eq!(trial, b.trial(start).unwrap());
                let exam = nacre_exam::ExamTrial {
                    anchor: trial.anchor,
                    start,
                    trial: trial.heights.j,
                    draw_height: trial.heights.s,
                };
                assert_eq!(
                    actual_tip
                        .exams
                        .view(exam)
                        .map(|view| view.view().encode_to_vec()),
                    expected_tip
                        .exams
                        .view(exam)
                        .map(|view| view.view().encode_to_vec()),
                    "checked View for start {start} on selected height {height}"
                );
            }
            if height != 0 {
                let a = a.inputs().unwrap();
                let b = b.inputs().unwrap();
                assert_eq!(a.header, b.header);
                assert_eq!(a.body, b.body);
                assert_eq!(a.payloads, b.payloads);
            }
            let a_budget = actual.budget_status(Some(a.at().block_id)).unwrap();
            let b_budget = expected.budget_status(Some(b.at().block_id)).unwrap();
            assert_eq!(
                a_budget.manifest.encode().unwrap(),
                b_budget.manifest.encode().unwrap()
            );
            assert_eq!(
                a_budget.available_package_parts,
                b_budget.available_package_parts
            );
            assert_eq!(a_budget.exponents, b_budget.exponents);
            assert_eq!(a_budget.delivery, b_budget.delivery);
            assert_eq!(a_budget.window_points, b_budget.window_points);
            assert_eq!(
                a_budget.previous_window_points,
                b_budget.previous_window_points
            );
            assert!(a_budget.operation_delivery.is_empty());
            assert!(b_budget.operation_delivery.is_empty());
        }
    }

    fn storage_charge(store: &node::Store) -> StorageCharge {
        let directory = nacre_host::publish::Directory::open(store.path()).unwrap();
        StorageCharge {
            allocation_unit: nacre_host::publish::allocation_unit(&directory).unwrap(),
            allocation_units: 256,
            entries: 32,
        }
    }

    fn ack(sidecar: &Sidecar, message: CoreMessage) {
        let reply = sidecar
            .send(message)
            .unwrap()
            .receive_timeout(WAIT)
            .unwrap()
            .unwrap();
        assert_eq!(
            reply.message,
            SidecarMessage::Ack {
                status: AckStatus::Queued
            }
        );
    }

    fn await_hello(sidecar: &Sidecar, expected: Hash, route: Route) -> Hello {
        let start = Instant::now();
        loop {
            let remaining = WAIT.saturating_sub(start.elapsed());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for authenticated Hello"
            );
            match sidecar
                .receive_timeout(remaining)
                .expect("authenticated Hello event")
            {
                SidecarMessage::ReceiveControl {
                    route: received,
                    peer,
                    packet: Control::Hello(hello),
                } => {
                    assert_eq!((received, peer), (route, expected));
                    return hello;
                }
                SidecarMessage::PeerEvent { .. } | SidecarMessage::Log { .. } => {}
                unexpected => panic!("expected authenticated Hello, received {unexpected:?}"),
            }
        }
    }

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let destination = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &destination);
            } else {
                assert!(entry.file_type().unwrap().is_file());
                fs::copy(entry.path(), destination).unwrap();
            }
        }
    }

    fn stage_runtime(root: &Path, sidecar: &Path) -> (PathBuf, PathBuf) {
        let deps = env::var_os("NACRE_TEST_SIDECAR_DEPS")
            .map_or_else(|| sidecar.to_path_buf(), PathBuf::from);
        let lock = fs::read(sidecar.join("package-lock.json")).unwrap();
        assert_eq!(fs::read(deps.join("package-lock.json")).unwrap(), lock);
        let lock: serde_json::Value = serde_json::from_slice(&lock).unwrap();
        let version = lock["packages"]["node_modules/bare-runtime"]["version"]
            .as_str()
            .unwrap();
        let bare =
            PathBuf::from(env::var_os("NACRE_TEST_BARE").expect("pinned Bare executable required"))
                .canonicalize()
                .unwrap();
        let directory = root.join("js");
        fs::create_dir(&directory).unwrap();
        symlink(
            deps.join("node_modules").canonicalize().unwrap(),
            directory.join("node_modules"),
        )
        .unwrap();
        for file in ["main.js", "package.json"] {
            fs::copy(sidecar.join(file), directory.join(file)).unwrap();
        }
        for name in ["src", "vendor"] {
            copy_tree(&sidecar.join(name), &directory.join(name));
        }
        fs::write(directory.join("runtime-version"), version).unwrap();
        fs::write(directory.join("seed.mjs"), SEED).unwrap();
        (bare, directory.join("main.js"))
    }

    #[derive(serde::Deserialize)]
    struct Identity {
        noise: Hash,
        intercom: Hash,
    }

    struct Seed(Child);

    impl Seed {
        fn start(
            bare: &Path,
            directory: &Path,
            stores: [&Path; 2],
        ) -> (Self, [Identity; 2], Vec<String>) {
            let mut child = Self(
                Command::new(bare)
                    .arg(directory.join("seed.mjs"))
                    .env_clear()
                    .env("NACRE_SYNC_STORES", serde_json::to_string(&stores).unwrap())
                    .stdin(Stdio::piped())
                    .spawn()
                    .expect("start loopback seed service"),
            );
            let start = Instant::now();
            let ([a, b], bootstrap): ([Identity; 2], Vec<String>) = loop {
                assert!(
                    child.0.try_wait().unwrap().is_none(),
                    "isolated seed exited before readiness"
                );
                match fs::read(directory.join("seed-ready.json")) {
                    Ok(raw) => break serde_json::from_slice(&raw).unwrap(),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => panic!("read seed readiness: {error}"),
                }
                assert!(
                    start.elapsed() < WAIT,
                    "timed out waiting for loopback seeds"
                );
                thread::sleep(Duration::from_millis(25));
            };
            assert!(!bootstrap.is_empty());
            for endpoint in &bootstrap {
                let address: std::net::SocketAddrV4 = endpoint.parse().unwrap();
                assert_eq!(address.ip().octets(), [127, 0, 0, 1]);
                assert_ne!(address.port(), 0);
            }
            (child, [a, b], bootstrap)
        }

        fn stop(&mut self) {
            drop(self.0.stdin.take());
            let start = Instant::now();
            loop {
                if let Some(status) = self.0.try_wait().unwrap() {
                    assert!(status.success(), "loopback seed shutdown: {status}");
                    return;
                }
                assert!(start.elapsed() < WAIT, "loopback seed shutdown deadline");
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
import b4a from 'b4a';
import fs from 'bare-fs';
import process from 'bare-process';
import createTestnet from 'hyperdht/testnet.js';
import { loadTransportKeys } from './src/keys.js';

const version = fs.readFileSync(new URL('./runtime-version', import.meta.url), 'utf8');
if (Bare.versions.bare !== version) throw new Error('Unpinned Bare runtime');
const ids = JSON.parse(process.env.NACRE_SYNC_STORES).map(directory => {
  const keys = loadTransportKeys(directory);
  const identity = { noise: Array.from(keys.swarm.publicKey), intercom: Array.from(keys.peer.publicKey) };
  keys.swarm.secretKey.fill(0);
  keys.peer.secretKey.fill(0);
  return identity;
});
const network = await createTestnet(3, { host: '127.0.0.1' });
const endpoints = network.bootstrap.map(({ host, port }) => host + ':' + port);
const temporary = new URL('./seed-ready.tmp', import.meta.url);
fs.writeFileSync(temporary, JSON.stringify([ids, endpoints]));
fs.renameSync(temporary, new URL('./seed-ready.json', import.meta.url));
process.stdin.resume();
process.stdin.once('end', async () => {
  await network.destroy();
  process.exit(0);
});
"#;

    fn preflight(root: &Path) {
        UdpSocket::bind("127.0.0.1:0").expect("private sync loopback UDP bind");
        let probe = root.join("probe.sock");
        drop(UnixListener::bind(&probe).expect("private sync Unix IPC bind"));
        fs::remove_file(probe).unwrap();

        #[cfg(target_os = "linux")]
        {
            let interfaces = fs::read_to_string("/proc/net/dev").expect("test network namespace");
            let devices: Vec<_> = interfaces
                .lines()
                .skip(2)
                .map(|line| line.split_once(':').unwrap().0.trim())
                .collect();
            assert_eq!(
                devices,
                ["lo"],
                "run in a network namespace with only loopback"
            );
        }
        #[cfg(target_os = "macos")]
        {
            assert!(
                env::var_os("NACRE_TEST_OUTBOUND_SANDBOX").is_some(),
                "loopback sandbox required"
            );
            for (bind, target) in [
                ("127.0.0.1:0", "192.0.2.1:9"),
                ("[::1]:0", "[2001:db8::1]:9"),
            ] {
                let socket = UdpSocket::bind(bind).expect("loopback UDP bind");
                assert!(
                    socket.send_to(b"x", target).is_err(),
                    "non-loopback UDP send to {target}"
                );
                assert!(
                    std::net::TcpStream::connect_timeout(
                        &target.parse().unwrap(),
                        Duration::from_secs(2)
                    )
                    .is_err(),
                    "non-loopback TCP connect to {target}"
                );
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        panic!("loopback isolation check unavailable on this Unix");
    }

    const LIMITS: Limits = Limits {
        record_bytes: 64 * 1024,
        waiters: 64,
        distinct_objects: 64,
        cached_objects: 128,
        cached_bytes: 16 * 1024 * 1024,
    };

    fn subdir(root: &Path, name: &str) -> PathBuf {
        let path = root.join(name);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }

    fn copies(path: &Path) -> Copies<'_> {
        Copies {
            quota: Arc::new(
                StagingQuota::new_recovery(
                    path.to_path_buf(),
                    16 * PART_BYTES as u64,
                    64 * 1024,
                    32,
                    4,
                    PART_BYTES as u64,
                )
                .unwrap(),
            ),
            directory: path,
            owner_length: &|_, _| None,
        }
    }

    fn owner_bytes<S: CatalogSource>(archive: &Coordinator<S>) -> Owners {
        let mut owners = Owners::new(archive.read(Select::Height(0)).unwrap().at().block_id);
        for height in 1..=archive.tip().release.point.height {
            owners.append(
                &archive
                    .read(Select::Height(height))
                    .unwrap()
                    .inputs()
                    .unwrap(),
            );
        }
        owners
    }

    #[derive(Clone, Copy)]
    enum Fault {
        Good,
        Missing(u8, Hash, u64),
        Wrong(u8, Hash),
        Timeout(u8, Hash),
        Stale(u8, Hash),
        Total(u8, Hash),
    }

    struct Direct<'a> {
        hello: &'a Hello,
        owners: &'a Owners,
        key: Hash,
        generation: u64,
        faults: Fault,
        requests: Vec<u64>,
        gets: Vec<Get>,
        invalid: u64,
        found: Option<Inv>,
        wrong_selector: bool,
        wrong_route: bool,
    }

    impl<'a> Direct<'a> {
        fn new(hello: &'a Hello, owners: &'a Owners, tag: u8) -> Self {
            Self {
                hello,
                owners,
                key: [tag; 32],
                generation: 1,
                faults: Fault::Good,
                requests: Vec::new(),
                gets: Vec::new(),
                invalid: 0,
                found: None,
                wrong_selector: false,
                wrong_route: false,
            }
        }

        fn pin(&self) -> Peer {
            Peer::new(
                self.hello,
                &self.hello.encode_to_vec(),
                self.key,
                self.generation,
            )
            .unwrap()
        }

        fn record(&mut self, number: u64) {
            assert!(
                number > self.requests.last().copied().unwrap_or(0),
                "request number reused: {number}"
            );
            self.requests.push(number);
        }
    }

    impl Wire for Direct<'_> {
        fn generation(&self) -> u64 {
            self.generation
        }

        fn locate(&mut self, _: Peer, query: &Locate) -> Result<SidecarMessage, Error> {
            self.record(query.request);
            let route = self.hello.route;
            let page = query
                .reply(route, |height| self.owners.id_at(height))
                .unwrap();
            Ok(SidecarMessage::ReceiveControl {
                route,
                peer: self.key,
                packet: Control::Page(page),
            })
        }

        fn find(&mut self, _: Peer, mut query: Find) -> Result<SidecarMessage, Error> {
            self.record(query.request);
            if self.wrong_selector {
                query.anchor[0] ^= 1;
            }
            Ok(SidecarMessage::ReceiveControl {
                route: self.hello.route,
                peer: self.key,
                packet: Control::Found {
                    query,
                    item: self.found,
                },
            })
        }

        fn fetch(&mut self, _: Peer, get: Get) -> Result<SidecarMessage, Error> {
            self.record(get.request);
            self.gets.push(get);
            let same = |kind, id| (kind, id) == (get.kind, get.id);
            let mut data = self.owners.data(
                get,
                match self.faults {
                    Fault::Missing(kind, id, offset) if same(kind, id) && get.offset == offset => {
                        Some(kind)
                    }
                    _ => None,
                },
            );
            match self.faults {
                Fault::Wrong(kind, id) if same(kind, id) => {
                    let mut raw = data.content.take().unwrap().into_inner();
                    *raw.last_mut().unwrap() ^= 1;
                    data.content = Some(Part::new(raw).unwrap());
                }
                Fault::Timeout(kind, id) if same(kind, id) => return Err(Error::Missing),
                Fault::Stale(kind, id) if same(kind, id) => data.get.request -= 1,
                Fault::Total(kind, id) if same(kind, id) => data.total += 1,
                _ => {}
            }
            let mut route = self.hello.route;
            if self.wrong_route {
                route.net.fork ^= 1;
            }
            Ok(SidecarMessage::FetchResult {
                route,
                peer: self.key,
                data,
            })
        }

        fn invalid_copy(&mut self, _: Peer) {
            self.invalid += 1;
        }
    }

    fn with_attempt<W: Wire, T>(
        peer: Peer,
        wire: &mut W,
        copies: &Copies<'_>,
        budget: &mut Budget,
        run: impl FnOnce(&mut Attempt<'_, W>) -> T,
    ) -> T {
        run(&mut Attempt {
            peer,
            wire,
            copies,
            budget,
            ancestry: &mut ample().fetch,
            deadline: Instant::now() + WAIT,
            verification_left: &mut { u64::MAX },
            trusted_range: &mut |_, _, _| Ok(None),
            owner_length: &|_, _, _, _| None,
        })
    }

    fn replay<S: CatalogSource>(archive: &mut Coordinator<S>, input: BlockInput) {
        let header = BlockHeader::decode_exact(&input.header).unwrap();
        assert_eq!(archive.stage(input).unwrap(), header.id());
        archive.follow([]).unwrap();
    }

    fn first_process(definition: &Definition, root: &Path) {
        let hello = definition.hello();
        let publisher = definition.publisher(&root.join("publisher-a"));
        let old = definition.publisher(&root.join("old-history"));
        let owners = owner_bytes(&publisher);
        let old_owners = owner_bytes(&old);
        let mut retry = Retry::open(&root.join("requests"), hello.clone(), LIMITS).unwrap();
        let mut follower = definition.follower(&root.join("follower"), &retry, false);
        let staging = root.join("staging");
        let copies = copies(&staging);
        let mut source = Direct::new(&hello, &owners, 11);
        let peer = source.pin();
        let mut budget = ample();
        let job = with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
            retry.discover(&follower, 8, attempt).unwrap().unwrap()
        });
        let duplicate = with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
            retry.discover(&follower, 8, attempt).unwrap().unwrap()
        });
        assert_eq!(job, duplicate);
        let shorter = Owners {
            ids: owners.ids[..=2].to_vec(),
            raw: BTreeMap::new(),
        };
        let mut short_source = Direct::new(&hello, &shorter, 14);
        let short_peer = short_source.pin();
        let short_job = with_attempt(
            short_peer,
            &mut short_source,
            &copies,
            &mut budget,
            |attempt| retry.discover(&follower, 8, attempt).unwrap().unwrap(),
        );
        assert_ne!(job, short_job);
        assert!(matches!(
            with_attempt(
                short_peer,
                &mut short_source,
                &copies,
                &mut budget,
                |attempt| { retry.advance(&mut follower, short_job, 8, attempt) }
            ),
            Err(Error::Missing)
        ));

        assert!(
            with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                retry.advance(&mut follower, job, 8, attempt)
            })
            .unwrap()
        );

        let mut unavailable = Direct::new(&hello, &old_owners, 15);
        unavailable.faults = Fault::Missing(5, old_owners.ids[1], 0);
        let unavailable_peer = unavailable.pin();
        with_attempt(
            unavailable_peer,
            &mut unavailable,
            &copies,
            &mut budget,
            |attempt| {
                let job = retry.discover(&follower, 8, attempt).unwrap().unwrap();
                assert!(matches!(
                    retry.advance(&mut follower, job, 8, attempt),
                    Err(Error::Missing)
                ));
            },
        );
        let mut old_wire = Direct::new(&hello, &old_owners, 13);
        let mut old_branch = follower.branch(old_wire.pin()).unwrap();
        let mut old_requests = 0;
        let mut old_budget = ample();
        // The selected old history gives the cold retry a reversible
        // suffix to replace. The candidate's first block was checked earlier.
        while follower
            .stage_page(
                &mut old_branch,
                &mut old_requests,
                8,
                &mut old_wire,
                &copies,
                &mut old_budget,
            )
            .unwrap()
        {}
        follower.follow(&[&old_branch], []).unwrap();
        compare(follower.owner(), &old);
        let withheld = owners.ids[2];
        for fault in [
            Fault::Wrong(5, withheld),
            Fault::Timeout(5, withheld),
            Fault::Missing(5, withheld, 0),
        ] {
            source.faults = fault;
            let observed = with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                retry.advance(&mut follower, job, 8, attempt)
            });
            assert!(
                matches!(observed, Err(Error::Missing | Error::WrongCopy { .. })),
                "withheld ancestor: {observed:?}"
            );
            let waiters: Vec<_> = retry.waiters().collect();
            assert_eq!(waiters.len(), 3);
            assert_eq!(
                (waiters[0].parent, waiters[0].child, waiters[0].object.id),
                (owners.ids[1], withheld, withheld)
            );
        }
        assert_eq!(source.invalid, 1);
        assert_eq!(follower.owner().tip().release.block_id, old_owners.ids[2]);
        assert!(matches!(
            retry.follow(&mut follower, []),
            Err(Error::Incomplete)
        ));
        fs::write(
            root.join("ready-to-kill"),
            source.gets.last().unwrap().request.to_le_bytes(),
        )
        .unwrap();
        loop {
            thread::park();
        }
    }

    fn kill_follower(root: &Path, mode: &str) -> u64 {
        let mut child = Seed(
            Command::new(env::current_exe().unwrap())
                .args(["pilot_sync_retry_by_id", "--exact", "--test-threads=1"])
                .env(mode, root)
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        let last = loop {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "follower exited before durable wait"
            );
            if let Ok(raw) = fs::read(root.join("ready-to-kill"))
                && let Ok(raw) = <[u8; 8]>::try_from(raw)
            {
                break u64::from_le_bytes(raw);
            }
            assert!(
                start.elapsed() < Duration::from_secs(180),
                "persisting first follower"
            );
            thread::sleep(Duration::from_millis(25));
        };
        child.0.kill().unwrap();
        assert!(!child.0.wait().unwrap().success());
        last
    }

    fn cold_retry(definition: &Definition, root: &Path) {
        let hello = definition.hello();
        for name in [
            "requests",
            "staging",
            "follower",
            "old-history",
            "publisher-a",
            "publisher-b",
        ] {
            subdir(root, name);
        }
        let mut a = definition.publisher(&root.join("publisher-a"));
        let mut b = definition.publisher(&root.join("publisher-b"));
        let mut old = definition.publisher(&root.join("old-history"));
        for offset in 1..=4 {
            let input = extend(&mut a, [21; 32], definition::TIME + offset * 600_000);
            replay(&mut b, input);
        }
        for offset in 1..=2 {
            extend(&mut old, [22; 32], definition::TIME + offset * 600_000);
        }
        let old_tip = old.tip().release.block_id;
        compare(&a, &b);
        drop((a, old));

        let last = kill_follower(root, "NACRE_B27B_CRASH_CHILD");
        fs::remove_dir_all(root.join("publisher-a")).unwrap();

        let mut retry = Retry::open(&root.join("requests"), hello.clone(), LIMITS).unwrap();
        let mut follower = definition.follower(&root.join("follower"), &retry, true);
        assert_eq!(follower.owner().tip().release.block_id, old_tip);
        let jobs: Vec<_> = retry.jobs().collect();
        assert_eq!(jobs.len(), 3);
        let job = jobs[0];
        let missing: Vec<_> = retry.waiters().collect();
        assert_eq!(missing.len(), 3);
        let staging = root.join("staging");
        let copies = copies(&staging);
        assert!(copies.quota.reserved() > 0);
        let owners = owner_bytes(&b);
        let mut source = Direct::new(&hello, &owners, 12);
        let peer = source.pin();
        let mut budget = ample();
        let missing_header = owners.ids[2];
        for fault in [
            Fault::Stale(5, missing_header),
            Fault::Total(5, missing_header),
            Fault::Good,
        ] {
            source.faults = fault;
            if matches!(fault, Fault::Good) {
                source.wrong_route = true;
            }
            let result = with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                retry.advance(&mut follower, job, 8, attempt)
            });
            assert!(
                matches!(result, Err(Error::Reply | Error::Protocol(_))),
                "old number, total or route: {result:?}"
            );
            assert_eq!(follower.owner().tip().release.block_id, old_tip);
            assert_eq!(retry.waiters().collect::<Vec<_>>(), missing);
        }
        source.wrong_route = false;
        source.generation += 1;
        assert!(matches!(
            with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                retry.advance(&mut follower, job, 8, attempt)
            }),
            Err(Error::Generation)
        ));
        let peer = source.pin();
        while with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
            retry.advance(&mut follower, job, 8, attempt)
        })
        .unwrap()
        {}
        let issued = source.gets.len();
        for &waiting in &jobs[1..] {
            while with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                retry.advance(&mut follower, waiting, 8, attempt)
            })
            .unwrap()
            {}
        }
        assert_eq!(
            source.gets.len(),
            issued,
            "both waiting suffixes used the checked shared ancestors"
        );
        assert!(retry.waiters().next().is_none());
        assert!(source.requests[0] > last);
        assert_eq!(
            (
                source.gets[0].kind,
                source.gets[0].id,
                source.gets[0].offset
            ),
            (5, missing_header, 0)
        );
        assert_eq!(
            source.requests.len(),
            source.gets.len(),
            "only Get after replacing A"
        );
        assert_eq!(follower.owner().tip().release.block_id, old_tip);
        let observed_requests = source
            .gets
            .iter()
            .filter(|get| get.kind != 5)
            .map(|get| u64::from(get.length))
            .sum::<u64>();
        assert_eq!(u64::MAX - budget.fetch.requested_bytes, observed_requests);
        let change = retry.follow(&mut follower, []).unwrap();
        assert_eq!(change.common_height, 0);
        assert_eq!(change.detach.len(), 2);
        assert_eq!(change.attach, owners.ids[1..]);
        assert_eq!(u64::MAX - budget.fetch.requested_bytes, observed_requests);
        compare(follower.owner(), &b);
        assert_eq!(copies.quota.reserved(), 0);
        drop((follower, retry));
        let retry = Retry::open(&root.join("requests"), hello, LIMITS).unwrap();
        assert!(retry.jobs().next().is_none());
        compare(
            definition
                .follower(&root.join("follower"), &retry, true)
                .owner(),
            &b,
        );
        println!(
            "Cold follower recovered {} descendants by ID and replaced {} blocks",
            change.attach.len() - 1,
            change.detach.len()
        );
    }

    fn multipart(definition: &Definition, root: &Path) {
        let hello = definition.hello();
        let path = subdir(root, "malformed-publisher");
        let mut publisher = definition.publisher(&path);
        let input = extend(&mut publisher, [23; 32], definition::TIME + 600_000);
        let mut header = BlockHeader::decode_exact(&input.header).unwrap();
        let mut body = vec![0; 2 * PART_BYTES + 17];
        body[PART_BYTES] = 4;
        body[2 * PART_BYTES] = 7;
        header.body_id = h(HashContext::BlockBody, &body);
        let mut owners = Owners::new(hello.route.genesis);
        let malformed = BlockInput {
            header: header.encode_to_vec(),
            body,
            payloads: BTreeMap::new(),
        };
        owners.append(&malformed);
        let records = subdir(root, "malformed-records");
        let archive = subdir(root, "malformed-follower");
        let staging = subdir(root, "malformed-staging");
        let mut retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
        let mut follower = definition.follower(&archive, &retry, false);
        let stage = copies(&staging);
        let mut source = Direct::new(&hello, &owners, 22);
        let peer = source.pin();
        source.faults = Fault::Missing(6, header.body_id, PART_BYTES as u64);
        let mut budget = ample();
        let job = with_attempt(peer, &mut source, &stage, &mut budget, |attempt| {
            retry.discover(&follower, 3, attempt).unwrap().unwrap()
        });
        let scope = hello.route.genesis;
        let mut trust = |anchor: Point, get: Get, total: u64| {
            assert_eq!(anchor.id, scope);
            // SHA-256 of the fixture's first 1 MiB, which is all zero bytes.
            const FIRST_RANGE: Hash = [
                48, 225, 73, 85, 235, 241, 53, 34, 102, 220, 47, 248, 6, 126, 104, 16, 70, 7, 231,
                80, 171, 185, 211, 179, 101, 130, 184, 175, 144, 159, 203, 88,
            ];
            Ok((get.kind == 6
                && get.id == header.body_id
                && get.offset == 0
                && get.length as usize == PART_BYTES
                && total == malformed.body.len() as u64)
                .then_some(FIRST_RANGE))
        };
        let mut advance = |retry: &mut Retry,
                           follower: &mut Archive<Catalog<Source<'_>>>,
                           source: &mut Direct<'_>,
                           stage: &Copies<'_>,
                           verification: &mut u64| {
            retry.advance(
                follower,
                job,
                3,
                &mut Attempt {
                    peer: source.pin(),
                    wire: source,
                    copies: stage,
                    budget: &mut budget,
                    ancestry: &mut ample().fetch,
                    deadline: Instant::now() + WAIT,
                    verification_left: verification,
                    trusted_range: &mut trust,
                    owner_length: &|_, _, _, _| None,
                },
            )
        };
        assert!(matches!(
            advance(&mut retry, &mut follower, &mut source, &stage, &mut {
                u64::MAX
            }),
            Err(Error::Missing)
        ));
        assert_eq!(source.gets.last().unwrap().offset, PART_BYTES as u64);
        let retained = stage.quota.reserved();
        assert_eq!(retained, PART_BYTES as u64 + 226 + 52);
        drop((stage, retry, follower));
        let stage = copies(&staging);
        assert_eq!(stage.quota.reserved(), retained);
        let mut retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
        let mut follower = definition.follower(&archive, &retry, true);
        let demand = malformed.header.len() as u64 + PART_BYTES as u64;
        for allowance in [demand - 1, demand, demand + 1] {
            let mut left = allowance;
            let issued = source.gets.len();
            let result = advance(&mut retry, &mut follower, &mut source, &stage, &mut left);
            if allowance < demand {
                assert!(
                    matches!(result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::WouldBlock)
                );
                assert_eq!(source.gets.len(), issued);
            } else {
                assert!(matches!(result, Err(Error::Missing)));
                assert_eq!(source.gets.len(), issued + 1);
                assert_eq!(left, allowance - demand);
            }
        }
        assert_eq!(
            source.gets.last().unwrap().offset,
            PART_BYTES as u64,
            "same peer reopened at authenticated hole"
        );
        let mut replacement = Direct::new(&hello, &owners, 23);
        let result = advance(&mut retry, &mut follower, &mut replacement, &stage, &mut {
            u64::MAX
        });
        assert!(
            matches!(
                result,
                Err(Error::Archive(Failure::Invalid(_) | Failure::Encoding(_)))
            ),
            "authenticated malformed body owner: {result:?}"
        );
        assert_eq!(
            replacement
                .gets
                .iter()
                .map(|get| get.offset)
                .collect::<Vec<_>>(),
            [0, PART_BYTES as u64, 2 * PART_BYTES as u64]
        );
        assert_eq!(follower.owner().tip().chainwork, 0);
        assert!(retry.waiters().next().is_none());
        retry.follow(&mut follower, []).unwrap();
        assert_eq!(stage.quota.reserved(), 0);
        println!(
            "Middle range resumed on A and restarted on B. The owner rejected the authenticated malformed body"
        );
    }

    fn bounds(definition: &Definition, root: &Path) {
        let hello = definition.hello();
        let mut owners = Owners::new(hello.route.genesis);
        owners.ids.extend((1..=25).map(|height| [height; 32]));
        let staging = subdir(root, "bounds-staging");
        let copies = copies(&staging);
        for count in [23, 24, 25] {
            let records = subdir(root, &format!("bounds-records-{count}"));
            let archive = subdir(root, &format!("bounds-archive-{count}"));
            let mut retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
            let follower = definition.follower(&archive, &retry, false);
            let mut source = Direct::new(&hello, &owners, 31);
            let peer = source.pin();
            let mut budget = Budget {
                anchors: 24,
                ..ample()
            };
            let result = with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                retry.discover(&follower, count, attempt)
            });
            if count == 25 {
                assert!(matches!(result, Err(Error::Capacity("retry descendants"))));
            } else {
                let job = result.unwrap().unwrap();
                let size = fs::metadata(records.join("queue")).unwrap().len();
                drop(retry);
                for cap in [size - 1, size, size + 1] {
                    let observed = Retry::open(
                        &records,
                        hello.clone(),
                        Limits {
                            record_bytes: cap,
                            ..LIMITS
                        },
                    );
                    assert_eq!(
                        observed.is_ok(),
                        cap >= size,
                        "retry queue bytes {cap}/{size}"
                    );
                    if cap < size {
                        assert!(matches!(
                            observed,
                            Err(Error::Capacity("retry record bytes"))
                        ));
                    }
                }
                let mut retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
                let last = *source.requests.last().unwrap();
                let duplicate = with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                    retry.discover(&follower, count, attempt).unwrap().unwrap()
                });
                assert_eq!(job, duplicate);
                assert_eq!(retry.jobs().collect::<Vec<_>>(), [job]);
                assert!(source.requests.last().unwrap() > &last);
            }
        }
        for (same, kind) in [(true, "waiters"), (false, "distinct objects")] {
            for allowance in [1, 2, 3] {
                let records = subdir(root, &format!("{kind}-{allowance}-records"));
                let archive = subdir(root, &format!("{kind}-{allowance}-archive"));
                let limits = if same {
                    Limits {
                        waiters: allowance,
                        distinct_objects: 1,
                        ..LIMITS
                    }
                } else {
                    Limits {
                        distinct_objects: allowance,
                        ..LIMITS
                    }
                };
                let mut retry = Retry::open(&records, hello.clone(), limits).unwrap();
                let mut follower = definition.follower(&archive, &retry, false);
                for branch in [1, 2] {
                    let mut owners = Owners::new(hello.route.genesis);
                    owners
                        .ids
                        .extend([[if same { 1 } else { branch }; 32], [branch + 2; 32]]);
                    let mut source = Direct::new(&hello, &owners, 31 + branch);
                    let peer = source.pin();
                    let mut budget = ample();
                    let length = if branch == 1 { 591 } else { 3_997 };
                    let attempt = &mut Attempt {
                        peer,
                        wire: &mut source,
                        copies: &copies,
                        budget: &mut budget,
                        ancestry: &mut ample().fetch,
                        deadline: Instant::now() + WAIT,
                        verification_left: &mut { u64::MAX },
                        trusted_range: &mut |_, _, _| Ok(None),
                        owner_length: &|_, _, kind, _| {
                            (kind == HashContext::BlockHeader).then_some(length)
                        },
                    };
                    let job = retry.discover(&follower, 2, attempt).unwrap().unwrap();
                    let result = retry.advance(&mut follower, job, 2, attempt);
                    if branch == 1 || allowance > 1 {
                        assert!(matches!(result, Err(Error::Missing)));
                    } else {
                        assert!(matches!(
                            (same, result),
                            (true, Err(Error::Capacity("retry waiters")))
                                | (false, Err(Error::Capacity("retry distinct objects")))
                        ));
                        assert!(source.gets.is_empty());
                    }
                }
                let expected = 1 + usize::from(allowance > 1);
                assert_eq!(retry.waiters().count(), expected);
                assert_eq!(
                    retry
                        .waiters()
                        .map(|waiter| waiter.length.unwrap())
                        .collect::<Vec<_>>(),
                    [591, 3_997][..expected],
                );
                drop(retry);
                assert_eq!(
                    Retry::open(&records, hello.clone(), limits)
                        .unwrap()
                        .waiters()
                        .count(),
                    expected
                );
            }
        }
        let records = subdir(root, "rollover-records");
        let archive = subdir(root, "rollover-archive");
        let retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
        let follower = definition.follower(&archive, &retry, false);
        drop(retry);
        fs::write(records.join("requests"), (u64::MAX - 2).to_le_bytes()).unwrap();
        let mut source = Direct::new(&hello, &owners, 31);
        let mut budget = ample();
        for remaining in [u64::MAX - 1, u64::MAX, 0] {
            let mut retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
            let result = with_attempt(source.pin(), &mut source, &copies, &mut budget, |attempt| {
                retry.discover(&follower, 1, attempt)
            });
            if remaining == 0 {
                assert!(matches!(result, Err(Error::Capacity("request numbers"))));
            } else {
                assert_eq!(source.requests.last().copied(), Some(remaining));
            }
        }
        assert_eq!(source.requests, [u64::MAX - 1, u64::MAX]);
        let mut retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
        let end = Instant::now();
        let tick = Duration::from_nanos(1);
        assert!(sync::retry::check_deadline(end - tick, end).is_ok());
        assert!(matches!(
            sync::retry::check_deadline(end, end),
            Err(Error::Deadline)
        ));
        assert!(matches!(
            sync::retry::check_deadline(end + tick, end),
            Err(Error::Deadline)
        ));
        let attempt = &mut Attempt {
            peer: source.pin(),
            wire: &mut source,
            copies: &copies,
            budget: &mut budget,
            ancestry: &mut ample().fetch,
            deadline: end,
            verification_left: &mut 0,
            trusted_range: &mut |_, _, _| Ok(None),
            owner_length: &|_, _, _, _| None,
        };
        assert!(matches!(
            retry.discover(&follower, 1, attempt),
            Err(Error::Deadline)
        ));
        println!("Descendant, record, waiter, distinct-object and request-number bounds passed");
    }

    fn transport_locator(definition: &Definition, root: &Path) {
        let hello = definition.hello();
        let records = subdir(root, "locator-records");
        let staging = subdir(root, "locator-staging");
        let mut retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
        let mut follower = definition.follower(&subdir(root, "locator-follower"), &retry, false);
        let copies = copies(&staging);
        let raw = [1, 2, 3, 4];
        let mut hasher = nacre_p2p::gossip::transport_hasher(70).unwrap();
        hasher.update(&raw);
        let id = hasher.finalize();
        let mut owners = Owners::new(hello.route.genesis);
        owners.raw.insert((70, id), raw.to_vec());
        let mut source = Direct::new(&hello, &owners, 32);
        let peer = source.pin();
        let query = Find {
            request: 0,
            kind: 70,
            anchor: [33; 32],
            key: [0; 32],
            index: 1,
        };
        let mut budget = ample().fetch;
        let mut find = |source: &mut Direct<'_>| {
            retry.locate_copy(
                peer,
                source,
                query,
                &copies,
                &mut budget,
                Instant::now() + WAIT,
            )
        };
        assert!(matches!(find(&mut source), Err(Error::Missing)));
        source.found = Some(Inv {
            net: hello.route.net,
            kind: 70,
            id,
            length: raw.len() as u64,
        });
        source.wrong_selector = true;
        assert!(matches!(find(&mut source), Err(Error::Reply)));
        assert!(source.gets.is_empty());
        source.wrong_selector = false;
        let mut file = find(&mut source).unwrap();
        let mut bytes = Vec::new();
        io::Read::read_to_end(&mut file, &mut bytes).unwrap();
        assert_eq!(bytes, raw);
        assert_eq!(source.gets.len(), 1);
        assert_eq!(source.gets[0].length, raw.len() as u32);
        assert!(matches!(
            retry.dispute(&mut follower, peer, &bytes),
            Err(Error::Archive(Failure::Encoding(_) | Failure::Invalid(_)))
        ));
        assert!(follower.owner().evidence().next().is_none());
        assert_eq!(copies.quota.reserved(), 0);
        println!("Found selector and exact proof transfer length checked");
    }

    fn catalog_retry(definition: &Definition, root: &Path) {
        let hello = definition.hello();
        let bundle = &definition.checked.bundle;
        let key = ObjectKey::new(nacre_exam::ObjectKind::Pool, bundle.rules.pool);
        let catalog = definition
            .objects
            .get(key.kind.name(), &key.id)
            .unwrap()
            .wire();
        let mut inventory = Owners::new(hello.route.genesis);
        inventory
            .raw
            .insert((key.kind as u8, key.id), catalog.to_vec());
        let records = subdir(root, "catalog-records");
        let archive = subdir(root, "catalog-follower");
        let staging = subdir(root, "catalog-staging");
        let stage = copies(&staging);
        let open = |retry: &Retry| {
            let withheld = |requested: ObjectKey, max| {
                if requested == key {
                    return Ok(None);
                }
                Source(Some(&definition.objects)).fetch(requested, max)
            };
            Archive::open(
                &archive,
                bundle,
                &definition.checked.parameters,
                definition.tokenizer.clone(),
                retry.catalog(withheld),
                vec![],
                UNLIMITED,
                UNLIMITED,
            )
        };
        let mut retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
        assert!(matches!(
            open(&retry),
            Err(Error::Archive(Failure::Pending))
        ));
        let mut first = Direct::new(&hello, &inventory, 43);
        first.faults = Fault::Missing(key.kind as u8, key.id, 0);
        let mut budget = ample();
        assert!(matches!(
            with_attempt(first.pin(), &mut first, &stage, &mut budget, |attempt| {
                retry.fetch_genesis_catalog(bundle, key, attempt)
            }),
            Err(Error::Missing)
        ));
        assert_eq!(retry.waiters().count(), 1);
        let first_number = first.gets[0].request;
        drop(retry);
        let mut retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
        assert_eq!(retry.waiters().next().unwrap().object.id, key.id);
        let mut replacement = Direct::new(&hello, &inventory, 44);
        with_attempt(
            replacement.pin(),
            &mut replacement,
            &stage,
            &mut budget,
            |attempt| retry.fetch_genesis_catalog(bundle, key, attempt),
        )
        .unwrap();
        assert!(replacement.requests[0] > first_number);
        assert!(
            replacement
                .gets
                .iter()
                .all(|get| (get.kind, get.id) == (key.kind as u8, key.id))
        );
        assert!(retry.waiters().next().is_none());
        let mut follower = open(&retry).unwrap();
        let before = follower.owner().tip().release;
        assert_eq!(before.block_id, hello.route.genesis);
        retry.follow(&mut follower, []).unwrap();
        drop((follower, retry));
        let retry = Retry::open(&records, hello, LIMITS).unwrap();
        let follower = definition.follower(&archive, &retry, true);
        assert_eq!(follower.owner().tip().release, before);
        assert_eq!(stage.quota.reserved(), 0);
        println!(
            "Independently acquired the withheld genesis Pool by owner ID and reopened the checked catalog"
        );
    }

    fn cache_bounds(definition: &Definition, root: &Path) {
        let hello = definition.hello();
        let path = subdir(root, "bounded-publisher");
        let mut publisher = definition.publisher(&path);
        let input = extend(&mut publisher, [24; 32], definition::TIME + 600_000);
        let demand = (input.header.len() + input.body.len()) as u64;
        let owners = owner_bytes(&publisher);
        let staging = subdir(root, "bounded-staging");
        let copies = copies(&staging);
        for available in [demand - 1, demand, demand + 1] {
            let records = subdir(root, &format!("bounded-records-{available}"));
            let archive = subdir(root, &format!("bounded-follower-{available}"));
            let mut retry = Retry::open(
                &records,
                hello.clone(),
                Limits {
                    cached_bytes: available,
                    ..LIMITS
                },
            )
            .unwrap();
            let mut follower = definition.follower(&archive, &retry, false);
            let mut source = Direct::new(&hello, &owners, 41);
            let peer = source.pin();
            let mut budget = ample();
            let job = with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                retry.discover(&follower, 1, attempt).unwrap().unwrap()
            });
            if available == demand {
                budget.fetch.parts = 0;
                let result = with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                    retry.advance(&mut follower, job, 1, attempt)
                });
                assert!(matches!(result, Err(Error::Capacity("fetch parts"))));
                assert_eq!(
                    source.gets.iter().map(|get| get.kind).collect::<Vec<_>>(),
                    [5]
                );
                budget.fetch.parts = u64::MAX;
            }
            let result = with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                retry.advance(&mut follower, job, 1, attempt)
            });
            if available == demand - 1 {
                assert!(matches!(result, Err(Error::Capacity("owner copy bytes"))));
                assert_eq!(follower.owner().tip().chainwork, 0);
                assert!(matches!(
                    retry.follow(&mut follower, []),
                    Err(Error::Incomplete)
                ));
                drop((follower, retry));
                retry = Retry::open(
                    &records,
                    hello.clone(),
                    Limits {
                        cached_bytes: demand,
                        ..LIMITS
                    },
                )
                .unwrap();
                follower = definition.follower(&archive, &retry, true);
                assert!(
                    !with_attempt(peer, &mut source, &copies, &mut budget, |attempt| {
                        retry.advance(&mut follower, job, 1, attempt)
                    })
                    .unwrap()
                );
                assert_eq!(source.gets.iter().filter(|get| get.kind == 5).count(), 1);
            } else {
                assert!(!result.unwrap());
            }
            retry.follow(&mut follower, []).unwrap();
            compare(follower.owner(), &publisher);
            assert_eq!(copies.quota.reserved(), 0);
        }
        println!(
            "Retained copy demand {demand} bytes: below refused, at and above matched clean replay"
        );
    }

    fn finality_and_retention(definition: &Definition, root: &Path) {
        let hello = definition.hello();
        let leader_path = subdir(root, "pinned-leader");
        let late_path = subdir(root, "late-publisher");
        let follower_path = subdir(root, "pinned-follower");
        let records = subdir(root, "pinned-records");
        let staging = subdir(root, "pinned-staging");
        let mut leader = definition.publisher(&leader_path);
        let table = definition.checked.parameters.clone();
        let value = |file, name| u64::try_from(table.value(file, name).unwrap()).unwrap();
        let finality = value(6, "Finality");
        let retained = value(6, "Retain")
            .max(value(7, "Maturity"))
            .max(finality + 1)
            .max(value(6, "TrialBlocks") + finality);
        // The work check needs the parent and max(Median,4) timestamps
        // through it, well inside the separate retained depth below.
        let work_duty = value(6, "Median").max(4);
        assert_eq!(finality, 24);
        assert!(work_duty < finality && work_duty < retained);
        let mut late = definition.publisher(&late_path);
        let time = definition.checked.bundle.genesis.time_ms;
        let at = Select::Height(1);
        for height in 1..=finality + 2 {
            extend(&mut leader, [45; 32], time + height * 600_000);
            extend(&mut late, [46; 32], time + height * 600_000);
            if [finality, finality + 1, finality + 2].contains(&height) {
                assert_eq!(leader.checkpoint().0, height - finality);
                assert_eq!(
                    leader.read(at).unwrap().ancestor(0).unwrap().block_id,
                    hello.route.genesis
                );
            }
        }
        extend(&mut late, [46; 32], time + (finality + 3) * 600_000);
        let older = owner_bytes(&leader);
        let later = owner_bytes(&late);
        let mut retry = Retry::open(&records, hello.clone(), LIMITS).unwrap();
        let mut follower = definition.follower(&follower_path, &retry, false);
        let stage = copies(&staging);
        let mut late_source = Direct::new(&hello, &later, 51);
        let peer = late_source.pin();
        let mut budget = ample();
        let job = with_attempt(peer, &mut late_source, &stage, &mut budget, |attempt| {
            let job = retry.discover(&follower, 64, attempt).unwrap().unwrap();
            assert!(retry.advance(&mut follower, job, 64, attempt).unwrap());
            job
        });
        late_source.faults = Fault::Missing(5, later.ids[2], 0);
        assert!(matches!(
            with_attempt(peer, &mut late_source, &stage, &mut budget, |attempt| {
                retry.advance(&mut follower, job, 64, attempt)
            }),
            Err(Error::Missing)
        ));
        let mut early_source = Direct::new(&hello, &older, 52);
        let mut branch = follower.branch(early_source.pin()).unwrap();
        let mut requests = 0;
        while follower
            .stage_page(
                &mut branch,
                &mut requests,
                64,
                &mut early_source,
                &stage,
                &mut ample(),
            )
            .unwrap()
        {}
        follower.follow(&[&branch], []).unwrap();
        let checkpoint = follower.owner().checkpoint();
        assert_eq!(checkpoint, (2, older.ids[2]));
        let previous = follower.owner().tip().release;
        late_source.faults = Fault::Good;
        while with_attempt(peer, &mut late_source, &stage, &mut budget, |attempt| {
            retry.advance(&mut follower, job, 64, attempt)
        })
        .unwrap()
        {}
        let conflict = Conflict::SuperiorHistory {
            checkpoint: checkpoint.1,
            candidate: *later.ids.last().unwrap(),
            common_height: 0,
        };
        assert!(
            matches!(retry.follow(&mut follower, []), Err(Error::Archive(Failure::Conflict(actual))) if actual == conflict)
        );
        assert_eq!(follower.owner().tip().release, previous);
        assert_eq!(follower.owner().checkpoint(), checkpoint);
        drop((follower, retry));
        let mut retry = Retry::open(&records, hello, LIMITS).unwrap();
        let mut follower = definition.follower(&follower_path, &retry, true);
        assert_eq!(follower.owner().conflict(), Some(conflict));
        assert_eq!(follower.owner().tip().release, previous);
        assert!(
            matches!(retry.follow(&mut follower, []), Err(Error::Archive(Failure::Conflict(actual))) if actual == conflict)
        );
        assert_eq!(stage.quota.reserved(), 0);

        let input = leader.read(at).unwrap().inputs().unwrap().clone();
        for height in (finality + 3)..=(retained + 2) {
            extend(&mut leader, [45; 32], time + height * 600_000);
            if [retained - 1, retained, retained + 1].contains(&(height - 1)) {
                let read = leader.read(at).unwrap();
                assert_eq!(read.inputs().unwrap().header, input.header);
                assert_eq!(read.inputs().unwrap().body, input.body);
                assert_eq!(read.release().block_id, older.ids[1]);
            }
        }
        let tip = leader.tip().release;
        drop(leader);
        let reopened = definition.publisher(&leader_path);
        assert_eq!(reopened.tip().release, tip);
        assert_eq!(
            reopened.read(at).unwrap().inputs().unwrap().body,
            input.body
        );
        println!(
            "Finality at {finality} descendants, pinned conflict retained, archive inputs retained through {retained} descendants beyond the {work_duty} work timestamps"
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn live_pair<T>(
        repository: &Path,
        definition: &Definition,
        root: &Path,
        source_archive: &Path,
        target_archive: &Path,
        owners: &Owners,
        withheld: Option<Hash>,
        use_pair: impl FnOnce(Peer, &mut SidecarWire<'_>) -> T,
    ) -> T {
        let hello = definition.hello();
        let (bare, script) = stage_runtime(root, &repository.join("sidecar"));
        let source_sidecar = subdir(root, "sa");
        let target_sidecar = subdir(root, "sb");
        let (mut seed, [source, target], bootstrap) = Seed::start(
            &bare,
            script.parent().unwrap(),
            [&source_sidecar, &target_sidecar],
        );
        let principals = [[21; 32], [22; 32]];
        let stores = [
            (
                source_sidecar.as_path(),
                principals[0],
                node::StoreRole::Sidecar,
            ),
            (source_archive, principals[0], node::StoreRole::Archive),
            (
                target_sidecar.as_path(),
                principals[1],
                node::StoreRole::Sidecar,
            ),
            (target_archive, principals[1], node::StoreRole::Archive),
        ]
        .map(|(path, principal, role)| node::Store::pin(path, principal, role).unwrap());
        let domain = node::CheckedDomain::from_definition(
            &definition.checked.bundle.genesis,
            &definition.checked.history,
            node::Split::Accept,
        )
        .unwrap();
        let pair = node::Pair {
            definition: &domain,
            bare: &bare,
            script: &script,
            hosts: std::array::from_fn(|i| {
                let identity = [&source, &target][i];
                let other = [&target, &source][i];
                node::Host {
                    principal: principals[i],
                    sidecar: &stores[i * 2],
                    archive: &stores[i * 2 + 1],
                    noise: identity.noise,
                    intercom: identity.intercom,
                    remote_noise: &other.noise,
                    bootstrap: Some(bootstrap.clone()),
                    kinds: hello.kinds.clone(),
                    throughput: 16 * 1024 * 1024,
                    pending_bytes: 64 * 1024 * 1024,
                    sidecar_space: storage_charge(&stores[i * 2]),
                    archive_space: storage_charge(&stores[i * 2 + 1]),
                }
            }),
        }
        .bind()
        .unwrap();
        let capacity = node::Capacity::new(node::Resources {
            processes: 2,
            pending_bytes: 128 * 1024 * 1024,
            storage_bytes: u64::MAX,
            storage_entries: u64::MAX,
        });
        let running = pair.prepare(&capacity).unwrap().launch().unwrap();
        let [source_car, target_car] = running.sidecars();
        ack(target_car, CoreMessage::AddPeer { key: source.noise });
        let remote = await_hello(target_car, source.noise, hello.route);
        assert_eq!(remote, hello);
        assert_eq!(await_hello(source_car, target.noise, hello.route), hello);
        let peer = Peer::new(
            &hello,
            &remote.encode_to_vec(),
            source.noise,
            target_car.generation(),
        )
        .unwrap();
        let mut pump = || {
            let Ok(received) = source_car.try_receive() else {
                return Ok(());
            };
            match received {
                SidecarMessage::ReceiveControl {
                    route,
                    peer,
                    packet: Control::Locate(query),
                } => {
                    assert_eq!((route, peer), (hello.route, target.noise));
                    assert!(withheld.is_some(), "B is contacted by ID only");
                    let packet = Control::Page(query.reply(route, |height| owners.id_at(height))?);
                    ack(
                        source_car,
                        CoreMessage::SendControl {
                            route,
                            peer,
                            packet,
                        },
                    );
                }
                SidecarMessage::ServeRequest {
                    route, peer, get, ..
                } => {
                    assert_eq!((route, peer), (hello.route, target.noise));
                    source_car.serve(
                        &received,
                        owners.data(get, withheld.filter(|&id| id == get.id).map(|_| get.kind)),
                    )?;
                }
                SidecarMessage::PeerEvent { .. } | SidecarMessage::Log { .. } => {}
                unexpected => panic!("unexpected publisher event {unexpected:?}"),
            }
            Ok(())
        };
        let result = use_pair(
            peer,
            &mut SidecarWire {
                sidecar: target_car,
                timeout: WAIT,
                pump: Some(&mut pump),
            },
        );
        running.shutdown().unwrap();
        assert_eq!(capacity.used(), node::Resources::default());
        seed.stop();
        result
    }

    fn live_first_process(repository: &Path, definition: &Definition, root: &Path) {
        let hello = definition.hello();
        let path_a = root.join("live-a");
        let target = root.join("live-follower");
        let a = definition.publisher(&path_a);
        let owners = owner_bytes(&a);
        let mut retry = Retry::open(&root.join("live-records"), hello, LIMITS).unwrap();
        let mut follower = definition.follower(&target, &retry, false);
        let staging = root.join("live-staging");
        let stage = copies(&staging);
        let mut budget = ample();
        let first = subdir(root, "first-pair");
        let missing = owners.ids[2];
        live_pair(
            repository,
            definition,
            &first,
            &path_a,
            &target,
            &owners,
            Some(missing),
            |peer, wire| {
                with_attempt(peer, wire, &stage, &mut budget, |attempt| {
                    let job = retry.discover(&follower, 8, attempt).unwrap().unwrap();
                    assert!(retry.advance(&mut follower, job, 8, attempt).unwrap());
                    assert!(matches!(
                        retry.advance(&mut follower, job, 8, attempt),
                        Err(Error::Missing)
                    ));
                    assert_eq!(retry.waiters().next().unwrap().object.id, missing);
                    assert_eq!(follower.owner().tip().chainwork, 0);
                });
            },
        );
        // Both children have stopped. Keep this archive open until it is killed.
        fs::write(root.join("ready-to-kill"), [0; 8]).unwrap();
        loop {
            thread::park();
        }
    }

    fn live_retry(repository: &Path, definition: &Definition, root: &Path) {
        preflight(root);
        let hello = definition.hello();
        let path_a = subdir(root, "live-a");
        let path_b = subdir(root, "live-b");
        let target = subdir(root, "live-follower");
        let records = subdir(root, "live-records");
        let staging = subdir(root, "live-staging");
        let mut a = definition.publisher(&path_a);
        let mut b = definition.publisher(&path_b);
        for offset in 1..=3 {
            let input = extend(&mut a, [23; 32], definition::TIME + offset * 600_000);
            replay(&mut b, input);
        }
        drop(a);
        kill_follower(root, "NACRE_B27B_LIVE_CHILD");
        fs::remove_dir_all(&path_a).unwrap();
        let mut retry = Retry::open(&records, hello, LIMITS).unwrap();
        let mut follower = definition.follower(&target, &retry, true);
        let stage = copies(&staging);
        let owners = owner_bytes(&b);
        let mut budget = ample();
        let job = retry.jobs().next().unwrap();
        let second = subdir(root, "second-pair");
        live_pair(
            repository,
            definition,
            &second,
            &path_b,
            &target,
            &owners,
            None,
            |peer, wire| {
                with_attempt(peer, wire, &stage, &mut budget, |attempt| {
                    while retry.advance(&mut follower, job, 8, attempt).unwrap() {}
                });
            },
        );
        assert_eq!(follower.owner().tip().chainwork, 0);
        retry.follow(&mut follower, []).unwrap();
        compare(follower.owner(), &b);
        assert_eq!(stage.quota.reserved(), 0);
        println!(
            "Independent archive recovered the missing ancestor over the replacement private pair"
        );
    }

    pub(super) fn run() {
        let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap();
        let definition = Definition::load(repository);
        if let Some(root) = env::var_os("NACRE_B27B_CRASH_CHILD") {
            return first_process(&definition, Path::new(&root));
        }
        if let Some(root) = env::var_os("NACRE_B27B_LIVE_CHILD") {
            return live_first_process(repository, &definition, Path::new(&root));
        }
        let root = Directory::new();
        cold_retry(&definition, &root.0);
        multipart(&definition, &root.0);
        bounds(&definition, &root.0);
        transport_locator(&definition, &root.0);
        cache_bounds(&definition, &root.0);
        catalog_retry(&definition, &root.0);
        finality_and_retention(&definition, &root.0);
        live_retry(repository, &definition, &subdir(&root.0, "live"));
    }
}
