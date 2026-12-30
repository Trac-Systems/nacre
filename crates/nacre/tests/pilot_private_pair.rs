//! Single-host private-pair gate. Requires local socket access and pinned Bare.
#![cfg(unix)]

#[path = "../src/node.rs"]
mod node;

#[allow(dead_code, reason = "Shared reference definition fixture")]
#[path = "support/pilot_definition.rs"]
mod definition;
#[path = "../src/genesis.rs"]
mod genesis;

#[test]
fn pilot_private_pair_seed_loss() {
    unix::run();
}

mod unix {
    use std::{
        env, fs,
        io::{self, Cursor},
        net::UdpSocket,
        os::unix::{
            fs::{DirBuilderExt, symlink},
            net::UnixListener,
        },
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::mpsc::RecvTimeoutError,
        thread,
        time::{Duration, Instant},
    };

    use nacre_codec::{Decode, Encode, Hash, HashContext, List, VarU64, h};
    use nacre_exam::ObjectKey;
    use nacre_host::publish::StorageCharge;
    use nacre_order::{
        Rejection,
        node::{Coordinator, Select},
    };
    use nacre_p2p::{
        AckStatus, Control, CoreMessage, Data, Get, Hello, Locate, Page, PeerHints, Point,
        RelayMode, Route, Sidecar, SidecarMessage, StatsReply,
        framing::{read_frame, write_frame},
        locator::Points,
        message::{MAX_FRAME, decode_core, encode_core},
    };
    use nacre_rules::Genesis;
    use serde_json::Value;

    use super::{definition, genesis, node};
    use node::{Capacity, CheckedDomain, Error, Host, Pair, Resources, Split, Store, StoreRole};

    const WAIT: Duration = Duration::from_secs(60);
    const TICK: Duration = Duration::from_millis(25);
    const THROUGHPUT: u32 = 65_536;
    const HEADER_BYTES: u32 = 591;
    const PENDING: u64 = HEADER_BYTES as u64 * 2;
    const PRINCIPALS: [Hash; 2] = [[1; 32], [2; 32]];
    const SLACK: Resources = Resources {
        processes: 4,
        pending_bytes: u64::MAX,
        storage_bytes: u64::MAX,
        storage_entries: u64::MAX,
    };

    struct Root(PathBuf);

    impl Root {
        fn new() -> Self {
            loop {
                let mut nonce = [0; 8];
                getrandom::fill(&mut nonce).unwrap();
                // Keep the sidecar socket within the Unix path limit.
                let path = Path::new("/tmp")
                    .join(format!("nacre-b25b-{:016x}", u64::from_ne_bytes(nonce)));
                match fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => return Self(path.canonicalize().unwrap()),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => panic!("create private fixture root: {error}"),
                }
            }
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0) {
                if thread::panicking() {
                    eprintln!("remove private fixture root: {error}");
                } else {
                    panic!("remove private fixture root: {error}");
                }
            }
        }
    }

    fn eventually<T>(label: &str, check: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + WAIT;
        let mut check = check;
        loop {
            if let Some(value) = check() {
                return value;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {label}");
            thread::sleep(TICK);
        }
    }

    fn preflight(root: &Path) {
        // This gate has no bind-skip path. Probe only disposable local endpoints
        // before requiring the operator's outbound isolation and launching Bare.
        UdpSocket::bind("127.0.0.1:0").expect("private pair loopback UDP bind");
        let probe = root.join("probe.sock");
        drop(UnixListener::bind(&probe).expect("private pair Unix IPC bind"));
        fs::remove_file(probe).unwrap();
        assert_loopback_only();
    }

    #[cfg(target_os = "linux")]
    fn assert_loopback_only() {
        let devices = fs::read_to_string("/proc/net/dev").expect("read test network namespace");
        let interfaces: Vec<_> = devices
            .lines()
            .skip(2)
            .map(|line| {
                line.split_once(':')
                    .expect("network interface row")
                    .0
                    .trim()
            })
            .collect();
        assert_eq!(
            interfaces,
            ["lo"],
            "run in an isolated Linux network namespace with only loopback"
        );
    }

    #[cfg(target_os = "macos")]
    fn assert_loopback_only() {
        // A host-enforced sandbox may isolate the test instead of downed
        // interfaces. Prove it: non-loopback sends must be refused.
        if std::env::var_os("NACRE_TEST_OUTBOUND_SANDBOX").is_some() {
            for target in ["192.0.2.1:9", "[2001:db8::1]:9"] {
                let bind = if target.starts_with('[') {
                    "[::1]:0"
                } else {
                    "127.0.0.1:0"
                };
                let socket = std::net::UdpSocket::bind(bind).expect("loopback UDP bind");
                let refused = socket.send_to(b"x", target).is_err()
                    && std::net::TcpStream::connect_timeout(
                        &target.parse().unwrap(),
                        std::time::Duration::from_secs(2),
                    )
                    .is_err();
                assert!(
                    refused,
                    "outbound traffic to {target} is not refused; isolate the test host"
                );
            }
            return;
        }
        let output = Command::new("/sbin/ifconfig")
            .arg("-a")
            .output()
            .expect("list test interfaces");
        assert!(output.status.success());
        let interfaces = std::str::from_utf8(&output.stdout).unwrap();
        let mut loopback = false;
        for line in interfaces.lines().filter(|line| {
            line.as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
        }) {
            let (name, rest) = line.split_once(':').expect("network interface row");
            let flags = rest
                .split_once('<')
                .and_then(|(_, rest)| rest.split_once('>'))
                .expect("network interface flags")
                .0;
            let up = flags.split(',').any(|flag| flag == "UP");
            let local = flags.split(',').any(|flag| flag == "LOOPBACK");
            assert!(
                !up || local,
                "non-loopback interface {name} is up; isolate the test host"
            );
            loopback |= up && local;
        }
        assert!(
            loopback,
            "loopback must be available on the isolated test host"
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn assert_loopback_only() {
        panic!("private pair host isolation check is unavailable on this Unix platform");
    }

    fn checked_definition(objects: &nacre_replay::TraceFile) -> (genesis::Checked, Rejection) {
        let tokenizer =
            env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 directory required");
        let tokenizer = Path::new(&tokenizer);
        nacre_text::Tokenizer::load(tokenizer).expect("all three profile 0 artifacts must load");

        let object = |kind, summary| {
            let id = nacre_replay::parse_hash(objects.summary(summary).unwrap().as_str().unwrap())
                .unwrap();
            objects.get(kind, &id).unwrap().wire()
        };
        let fixture = definition::Fixture::with_catalog(
            nacre_model::Profile::NacreTiny,
            object("Pool", "pool"),
            object("Suites", "guards"),
        );
        let reference = fixture.reference(definition::NETWORK, definition::TIME);
        let genesis = Genesis::decode_exact(&reference.genesis).unwrap();
        let activation = 10081u64;
        let proposal = [1; 32];
        let mut wire = 1u16.encode_to_vec();
        genesis.network.id().encode(&mut wire);
        0u32.encode(&mut wire);
        activation.encode(&mut wire);
        proposal.encode(&mut wire);
        0u32.encode(&mut wire);
        let split = Rejection {
            activation,
            parent: [2; 32],
            proposal,
            artifact: None,
            digest: h(HashContext::ForkId, &wire),
        };
        let splits = [split.clone()];
        let files = definition::files();
        let mut input = definition::definition(fixture.profile, &files);
        input.splits = Some(&splits);
        let mut pins = reference.pins(fixture.profile);
        pins.splits = &splits;
        let checked = genesis::verify(
            &input,
            Some(&pins),
            |name| {
                let data = fixture.raw.get(name).ok_or(io::ErrorKind::NotFound)?;
                Ok((data.len() as u64, data.as_slice()))
            },
            tokenizer,
            genesis::Bytes {
                input: u64::MAX,
                scratch: u64::MAX,
                output: u64::MAX,
            },
            &nacre_host::Budget::new(|| {
                Ok(nacre_host::Capacity {
                    parallelism: std::num::NonZeroUsize::MIN,
                    available_bytes: nacre_host::available_memory()?,
                    byte_limit: u64::MAX,
                })
            }),
        )
        .expect("verified private definition");
        assert_eq!(checked.bundle.genesis, genesis);
        (checked, split)
    }

    fn open_archive<'a>(
        path: &Path,
        checked: &genesis::Checked,
        objects: &'a nacre_replay::TraceFile,
        split: &Rejection,
    ) -> Coordinator<impl nacre_exam::CatalogSource + 'a, nacre_exam::Fixture> {
        Coordinator::fixture(
            path,
            &checked.bundle.genesis,
            &checked.parameters,
            move |key: ObjectKey, max| {
                Ok(objects.get(key.kind.name(), &key.id).map(|object| {
                    let bytes = object.wire();
                    assert!(bytes.len() <= max);
                    bytes.to_vec()
                }))
            },
            vec![split.clone()],
        )
        .expect("open a checked tiny archive")
    }

    fn wire_bounds(hello: &Hello) {
        let route = hello.route;
        let locate = Locate::from_history(1, 0, 1, |_| Some(route.genesis)).unwrap();
        let page = locate
            .reply(route, |ix| (ix == 0).then_some(route.genesis))
            .unwrap();
        fn version<T: Encode + Decode + PartialEq + std::fmt::Debug>(record: &T, expected: u16) {
            let bytes = record.encode_to_vec();
            for candidate in [expected - 1, expected, expected + 1] {
                let mut changed = bytes.clone();
                changed[..2].copy_from_slice(&candidate.to_le_bytes());
                let result = T::decode_exact(&changed);
                if candidate == expected {
                    assert_eq!(result.unwrap(), *record);
                } else {
                    assert_eq!(
                        result.unwrap_err(),
                        nacre_codec::Error::UnsupportedVersion {
                            expected,
                            actual: candidate,
                        }
                    );
                }
            }
        }
        // 11 §2: Hello 7 on a prepared network, which a new genesis is.
        // Hello 8 is the founding network's Hello: it decodes, and this
        // domain refuses it before any other packet.
        assert_eq!(hello.protocol, nacre_p2p::DataProtocol::Origin);
        let wire = hello.encode_to_vec();
        assert_eq!(Hello::decode_exact(&wire).unwrap(), *hello);
        let mut older = wire.clone();
        older[..2].copy_from_slice(&6u16.to_le_bytes());
        assert_eq!(
            Hello::decode_exact(&older).unwrap_err(),
            nacre_codec::Error::UnsupportedVersion {
                expected: 7,
                actual: 6,
            }
        );
        let mut founding = wire;
        founding[..2].copy_from_slice(&8u16.to_le_bytes());
        let founding = Hello::decode_exact(&founding).unwrap();
        assert_eq!(founding.protocol, nacre_p2p::DataProtocol::Founding);
        assert!(hello.check_peer(&founding).is_err());
        version(&locate, 2);
        version::<Page>(&page, 2);
        for count in [0, 1, 2, 127, 128, 129] {
            let mut raw = 2u16.encode_to_vec();
            1u64.encode(&mut raw);
            VarU64(count).encode(&mut raw);
            for index in (0..count).rev() {
                Point {
                    index,
                    id: route.genesis,
                }
                .encode(&mut raw);
            }
            1u16.encode(&mut raw);
            let result = Locate::decode_exact(&raw);
            match count {
                0 => assert_eq!(
                    result.unwrap_err(),
                    nacre_codec::Error::InvalidValue("locator anchors")
                ),
                129 => assert_eq!(
                    result.unwrap_err(),
                    nacre_codec::Error::LengthLimit {
                        length: count,
                        max: 128
                    }
                ),
                _ => assert_eq!(result.unwrap().anchors.as_slice().len() as u64, count),
            }
        }
        for limit in [0, 1, 2, 127, 128, 129] {
            let mut query = locate.clone();
            query.limit = limit;
            let ids = |index| (index < 130).then_some(route.genesis);
            let result = query.reply(route, ids);
            if (1..=128).contains(&limit) {
                let reply = result.unwrap();
                assert_eq!(reply.entries.as_slice().len(), usize::from(limit));
                assert!(reply.more);
                assert!(reply.check_for(route, &query).is_ok());
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    nacre_codec::Error::InvalidValue("locator limit")
                );
            }
        }
        for count in [127, 128, 129] {
            assert_eq!(List::<u8, 128>::new(vec![0; count]).is_ok(), count <= 128);
            let mut raw = 7u16.encode_to_vec();
            route.encode(&mut raw);
            hello.split.encode(&mut raw);
            VarU64(count as u64).encode(&mut raw);
            raw.extend(vec![0; count]);
            let expected = if count <= 128 {
                nacre_codec::Error::InvalidValue("hello kinds")
            } else {
                nacre_codec::Error::LengthLimit {
                    length: count as u64,
                    max: 128,
                }
            };
            assert_eq!(Hello::decode_exact(&raw).unwrap_err(), expected);
        }
        let prefix = format!("nacre/{}/{}/", route.net.network, route.net.fork);
        for length in [127, 128, 129] {
            let result =
                nacre_p2p::Channel::new(format!("{prefix}{}", "a".repeat(length - prefix.len())));
            let error = if length <= 128 {
                nacre_codec::Error::InvalidValue("channel")
            } else {
                nacre_codec::Error::LengthLimit {
                    length: length as u64,
                    max: 128,
                }
            };
            assert_eq!(result.unwrap_err(), error);
        }

        assert_eq!(MAX_FRAME, 8_388_608);
        for total in [MAX_FRAME - 1, MAX_FRAME, MAX_FRAME + 1] {
            let body = vec![7; total - 4];
            let mut wire = Vec::new();
            let result = write_frame(&mut wire, &body);
            if total <= MAX_FRAME {
                result.unwrap();
                assert_eq!(wire.len(), total);
                assert_eq!(read_frame(&mut Cursor::new(wire)).unwrap(), body);
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert!(wire.is_empty());
                let mut prefix = Cursor::new(((total - 4) as u32).to_le_bytes());
                assert_eq!(
                    read_frame(&mut prefix).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(prefix.position(), 4);
            }
        }
        for handle in [0, 1, 2, u64::MAX - 1, u64::MAX] {
            let frame = encode_core(handle, &CoreMessage::Stats);
            if handle == 0 {
                assert!(frame.is_err());
            } else {
                let request = decode_core(&frame.unwrap()).unwrap();
                assert_eq!(request.request, handle);
                assert!(matches!(request.message, CoreMessage::Stats));
            }
        }
    }

    fn pin(dir: &Path, principal: Hash, role: StoreRole) -> Store {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        Store::pin(dir, principal, role).unwrap()
    }

    fn charge(store: &Store) -> StorageCharge {
        let directory = nacre_host::publish::Directory::open(store.path()).unwrap();
        StorageCharge {
            allocation_unit: nacre_host::publish::allocation_unit(&directory).unwrap(),
            allocation_units: 256,
            entries: 32,
        }
    }

    #[derive(serde::Deserialize)]
    struct Identity {
        noise: Hash,
        intercom: Hash,
    }

    struct Runtime {
        bare: PathBuf,
        script: PathBuf,
        events: PathBuf,
        ports: PathBuf,
    }

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let path = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &path);
            } else {
                assert!(entry.file_type().unwrap().is_file());
                fs::copy(entry.path(), path).unwrap();
            }
        }
    }

    impl Runtime {
        fn stage(root: &Path, sidecar: &Path) -> Self {
            let staged = env::var_os("NACRE_TEST_SIDECAR_DEPS")
                .map_or_else(|| sidecar.to_path_buf(), PathBuf::from);
            let lock = fs::read(sidecar.join("package-lock.json")).unwrap();
            assert_eq!(
                fs::read(staged.join("package-lock.json")).expect("staged sidecar lock"),
                lock,
                "staged dependency lock differs from the checkout"
            );
            let lock: Value = serde_json::from_slice(&lock).unwrap();
            let version = lock["packages"]["node_modules/bare-runtime"]["version"]
                .as_str()
                .expect("lock must pin the Bare runtime");
            let bare = PathBuf::from(
                env::var_os("NACRE_TEST_BARE").expect("pinned Bare executable required"),
            )
            .canonicalize()
            .unwrap();
            let directory = root.join("js");
            fs::create_dir(&directory).unwrap();
            let modules = staged
                .join("node_modules")
                .canonicalize()
                .expect("pinned sidecar dependency tree");
            symlink(modules, directory.join("node_modules")).unwrap();
            fs::copy(sidecar.join("main.js"), directory.join("main.js")).unwrap();
            // The sidecar sources are ES modules; Bare reads the type from package.json.
            fs::copy(sidecar.join("package.json"), directory.join("package.json")).unwrap();
            for name in ["src", "vendor"] {
                copy_tree(&sidecar.join(name), &directory.join(name));
            }
            let ports = directory.join("ports");
            fs::create_dir(&ports).unwrap();
            fs::write(directory.join("runtime-version"), version).unwrap();
            let script = directory.join("observe.mjs");
            fs::write(&script, OBSERVER).unwrap();
            let events = directory.join("events.jsonl");
            fs::File::create_new(&events).unwrap();
            Self {
                bare,
                script,
                events,
                ports,
            }
        }

        fn seed(&self, stores: &[Store; 4], spare: &Path) -> (Seed, [Identity; 3], Vec<String>) {
            let directory = self.script.parent().unwrap();
            let ready = directory.join("seed-ready.json");
            let mut seed = Seed(Some(
                Command::new(&self.bare)
                    .arg(&self.script)
                    .env_clear()
                    .env(
                        "NACRE_TEST_SEED_ROOTS",
                        serde_json::to_string(&[stores[0].path(), stores[2].path(), spare])
                            .unwrap(),
                    )
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .expect("start isolated seed service"),
            ));
            let (identities, endpoints): ([Identity; 3], Vec<String>) =
                eventually("isolated seed endpoints", || {
                    if let Some(status) = seed.0.as_mut().unwrap().try_wait().unwrap() {
                        panic!("isolated seed exited before readiness: {status}");
                    }
                    fs::read(&ready)
                        .ok()
                        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
                });
            assert!(!endpoints.is_empty());
            for endpoint in &endpoints {
                let address: std::net::SocketAddrV4 = endpoint.parse().unwrap();
                assert_eq!(address.ip().octets(), [127, 0, 0, 1]);
                assert_ne!(address.port(), 0);
            }
            (seed, identities, endpoints)
        }

        fn events(&self) -> Vec<Event> {
            let raw = fs::read_to_string(&self.events).unwrap();
            raw.split_inclusive('\n')
                .filter(|line| line.ends_with('\n'))
                .map(|line| serde_json::from_str(line).expect("sanitized observer event"))
                .collect()
        }

        fn wait_event(&self, kind: &str, predicate: impl Fn(&Event) -> bool) -> Event {
            eventually(kind, || {
                let events = self.events();
                assert_no_violations(&events);
                events
                    .into_iter()
                    .find(|event| event.kind == kind && predicate(event))
            })
        }

        fn mark_seed_loss(&self, endpoints: &[String]) -> Vec<UdpSocket> {
            fs::remove_dir_all(&self.ports).unwrap();
            fs::create_dir(&self.ports).unwrap();
            endpoints
                .iter()
                .map(|endpoint| {
                    let socket = UdpSocket::bind(endpoint)
                        .expect("reserve an unanswered loopback seed endpoint");
                    fs::write(
                        self.ports
                            .join(socket.local_addr().unwrap().port().to_string()),
                        b"seed",
                    )
                    .unwrap();
                    socket
                })
                .collect()
        }
    }

    struct Seed(Option<Child>);

    impl Seed {
        fn stop(&mut self) -> std::process::ExitStatus {
            let mut child = self.0.take().unwrap();
            drop(child.stdin.take());
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(status)) => return status,
                    Ok(None) => thread::sleep(TICK),
                    Err(_) => break,
                }
            }
            let _ = child.kill();
            child.wait().expect("reap isolated seed")
        }
    }

    impl Drop for Seed {
        fn drop(&mut self) {
            if self.0.is_some() {
                self.stop();
            }
        }
    }

    #[derive(Debug, serde::Deserialize)]
    struct Event {
        pid: u32,
        kind: String,
        value: Value,
    }

    fn assert_no_violations(events: &[Event]) {
        assert!(
            events
                .iter()
                .all(|event| !matches!(event.kind.as_str(), "violation" | "fault")),
            "observer rejected or failed: {:?}",
            events
                .iter()
                .filter(|event| matches!(event.kind.as_str(), "violation" | "fault"))
                .collect::<Vec<_>>()
        );
    }

    fn settings<'a>(
        runtime: &'a Runtime,
        checked: &'a CheckedDomain,
        stores: &'a [Store; 4],
        ids: &'a [Identity; 3],
        bootstrap: &[String],
    ) -> Pair<'a> {
        Pair {
            definition: checked,
            bare: &runtime.bare,
            script: &runtime.script,
            hosts: std::array::from_fn(|i| Host {
                principal: PRINCIPALS[i],
                sidecar: &stores[i * 2],
                archive: &stores[i * 2 + 1],
                noise: ids[i].noise,
                intercom: ids[i].intercom,
                remote_noise: &ids[1 - i].noise,
                bootstrap: Some(bootstrap.to_vec()),
                kinds: List::new(vec![5, 6]).unwrap(),
                throughput: THROUGHPUT,
                pending_bytes: PENDING,
                sidecar_space: charge(&stores[i * 2]),
                archive_space: charge(&stores[i * 2 + 1]),
            }),
        }
    }

    fn startup_bounds(
        runtime: &Runtime,
        domain: &CheckedDomain,
        stores: &[Store; 4],
        ids: &[Identity; 3],
        endpoints: &[String],
    ) {
        let input = || settings(runtime, domain, stores, ids, endpoints);
        let pin = [ids[1].noise, ids[0].noise].concat();
        for count in [0, 31, 32, 33, 64] {
            let mut pair = input();
            pair.hosts[0].remote_noise = &pin[..count];
            match pair.bind() {
                Ok(_) => assert_eq!(count, 32),
                Err(Error::RemotePin) => assert_ne!(count, 32),
                Err(error) => panic!("remote pin length {count}: {error:?}"),
            }
        }
        let mut pair = input();
        pair.hosts[0].bootstrap = None;
        assert!(matches!(pair.bind(), Err(Error::MissingSeeds)));
        for count in [0, 1, 2, 63, 64, 65] {
            let mut pair = input();
            pair.hosts[0].bootstrap = Some(vec![endpoints[0].clone(); count]);
            match pair.bind() {
                Ok(_) => assert!((1..=64).contains(&count)),
                Err(Error::Sidecar(error)) => {
                    assert!(count == 0 || count == 65);
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                }
                Err(error) => panic!("bootstrap count {count}: {error:?}"),
            }
        }
        for (port, valid) in [
            ("", false),
            ("0", false),
            ("1", true),
            ("2", true),
            ("01", true),
            ("0000", false),
            ("0001", true),
            ("00001", true),
            ("000001", false),
            ("65534", true),
            ("65535", true),
            ("65536", false),
        ] {
            let mut pair = input();
            pair.hosts[0].bootstrap = Some(vec![endpoints[0].clone(), format!("127.0.0.1:{port}")]);
            match pair.bind() {
                Ok(_) => assert!(valid, "seed port {port:?}"),
                Err(Error::Sidecar(error)) => {
                    assert!(!valid, "seed port {port:?}");
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                }
                Err(error) => panic!("seed port {port:?}: {error:?}"),
            }
        }
        for amount in [0, 1, 2] {
            let mut pair = input();
            pair.hosts[0].throughput = amount;
            match pair.bind() {
                Ok(_) => assert_ne!(amount, 0),
                Err(Error::Throughput) => assert_eq!(amount, 0),
                Err(error) => panic!("throughput {amount}: {error:?}"),
            }
            let mut pair = input();
            pair.hosts[0].pending_bytes = u64::from(amount);
            match pair.bind() {
                Ok(_) => assert_ne!(amount, 0),
                Err(Error::Capacity("pending bytes")) => assert_eq!(amount, 0),
                Err(error) => panic!("pending bytes {amount}: {error:?}"),
            }
            let mut pair = input();
            pair.hosts[0].archive_space.entries = u64::from(amount);
            match pair.bind() {
                Ok(_) => assert_ne!(amount, 0),
                Err(Error::Capacity("store reservation")) => assert_eq!(amount, 0),
                Err(error) => panic!("store entries {amount}: {error:?}"),
            }
        }
        let pair = input().bind().unwrap();
        let ample = Capacity::new(SLACK);
        let mut demand = pair.prepare(&ample).unwrap().reserved();
        assert_eq!(ample.used(), Resources::default());
        type Field = fn(&mut Resources) -> &mut u64;
        for (field, label) in [
            (|r: &mut Resources| &mut r.processes, "launched processes"),
            (|r: &mut Resources| &mut r.pending_bytes, "pending bytes"),
            (
                |r: &mut Resources| &mut r.storage_bytes,
                "store reservation",
            ),
            (
                |r: &mut Resources| &mut r.storage_entries,
                "store reservation",
            ),
        ] as [(Field, &str); 4]
        {
            let count = *field(&mut demand);
            for previous in [0, count] {
                for available in [count + previous - 1, count + previous, count + previous + 1] {
                    let mut limits = SLACK;
                    *field(&mut limits) = available;
                    let capacity = Capacity::new(limits);
                    let first = (previous != 0).then(|| pair.prepare(&capacity).unwrap());
                    let result = pair.prepare(&capacity);
                    if available < count + previous {
                        assert!(matches!(result, Err(Error::Capacity(reason)) if reason == label));
                    } else {
                        assert_eq!(result.unwrap().reserved(), demand);
                    }
                    drop(first);
                    assert_eq!(capacity.used(), Resources::default());
                }
            }
        }
        let plan = pair.prepare(&ample).unwrap();
        let config = &plan.sidecars()[0];
        let absent = stores[0].path().join("no-executable");
        let probe = |change: fn(&mut nacre_p2p::SidecarConfig), expected| {
            let mut config = config.clone();
            config.bare_binary = absent.clone();
            change(&mut config);
            assert_eq!(Sidecar::spawn(config).err().unwrap().kind(), expected);
        };
        use io::ErrorKind::{InvalidInput, NotFound};
        probe(|c| c.domains.clear(), InvalidInput);
        probe(|_| {}, NotFound);
        probe(
            |c| {
                let mut other = c.domains[0].clone();
                other.route.net.network += 1;
                c.domains.push(other);
            },
            InvalidInput,
        );
        probe(|c| c.domains[0].route.net.network = 3, InvalidInput);
        probe(|c| c.domains[0].route.net.network = 4, NotFound);
        probe(|c| c.domains[0].route.net.network = 5, NotFound);
        probe(|c| c.local_only = false, InvalidInput);
        probe(
            |c| c.bootstrap = Some(vec!["127.0.0.2:1".into()]),
            InvalidInput,
        );
        probe(
            |c| c.relay_mode = nacre_p2p::RelayMode::Serve,
            io::ErrorKind::Unsupported,
        );
        probe(
            |c| c.domains[0].kinds = List::new(vec![6, 5]).unwrap(),
            InvalidInput,
        );
        for size in [0, 1, 2, 252, 253, 254] {
            let mut config = nacre_p2p::SidecarConfig::new(
                absent.clone(),
                absent.clone(),
                stores[0].path().into(),
            );
            config.bootstrap = Some(vec![format!("{}:1", "a".repeat(size))]);
            let expected = if (1..=253).contains(&size) {
                NotFound
            } else {
                InvalidInput
            };
            assert_eq!(Sidecar::spawn(config).err().unwrap().kind(), expected);
        }
        wire_bounds(&config.domains[0]);
        drop(plan);

        for (first, second) in [(0, 2), (1, 3)] {
            let a = stores[first].path();
            let b = stores[second].path();
            let temporary = a.with_file_name("swapped-store");
            let swap = || {
                fs::rename(a, &temporary).unwrap();
                fs::rename(b, a).unwrap();
                fs::rename(&temporary, b).unwrap();
            };
            let plan = pair.prepare(&ample).unwrap();
            swap();
            let refusal = plan.launch();
            swap();
            assert!(matches!(refusal, Err(Error::StoreChanged(path)) if path == a));
            assert_eq!(ample.used(), Resources::default());
            pair.prepare(&ample).unwrap().check_stores().unwrap();
        }
    }

    fn ack(sidecar: &Sidecar, message: CoreMessage) -> AckStatus {
        let reply = sidecar
            .send(message)
            .unwrap()
            .receive_timeout(WAIT)
            .unwrap()
            .unwrap();
        assert_ne!(reply.request, 0);
        match reply.message {
            SidecarMessage::Ack { status } => status,
            other => panic!("expected command Ack, got {other:?}"),
        }
    }

    fn stats(sidecar: &Sidecar) -> StatsReply {
        let reply = sidecar
            .send(CoreMessage::Stats)
            .unwrap()
            .receive_timeout(WAIT)
            .unwrap()
            .unwrap();
        assert_ne!(reply.request, 0);
        let SidecarMessage::StatsReply(stats) = reply.message else {
            panic!("expected StatsReply, got {:?}", reply.message);
        };
        stats
    }

    fn next_event(
        sidecar: &Sidecar,
        label: &str,
        check: impl Fn(&SidecarMessage) -> bool,
    ) -> SidecarMessage {
        let deadline = Instant::now() + WAIT;
        loop {
            let event = sidecar
                .receive_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|error| panic!("waiting for {label}: {error}"));
            if check(&event) {
                return event;
            }
        }
    }

    fn expect_control(sidecar: &Sidecar, remote: Hash, route: Route, expected: Control) {
        let event = next_event(sidecar, "private control", |event| {
            let SidecarMessage::ReceiveControl {
                peer,
                route: actual_route,
                packet,
            } = event
            else {
                return false;
            };
            assert_eq!(*peer, remote);
            assert_eq!(*actual_route, route);
            // The other supervisor can finish a reconnect concurrently and
            // deliver another matching Hello before the requested record.
            !matches!(packet, Control::Hello(_)) || matches!(expected, Control::Hello(_))
        });
        let SidecarMessage::ReceiveControl { packet, .. } = event else {
            unreachable!();
        };
        assert_eq!(packet, expected);
    }

    fn no_traffic(sidecar: &Sidecar, seconds: u64, transport_down: bool) {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        loop {
            let event = sidecar.receive_timeout(deadline.saturating_duration_since(Instant::now()));
            match event {
                Ok(SidecarMessage::ReceiveControl { .. } | SidecarMessage::Deliver { .. }) => {
                    panic!("unexpected admitted traffic: {event:?}")
                }
                Ok(SidecarMessage::PeerEvent { up: true, .. }) if transport_down => {
                    panic!("unexpected authenticated transport: {event:?}")
                }
                Ok(_) => assert!(
                    Instant::now() < deadline,
                    "unexpected continuous sidecar events"
                ),
                Err(RecvTimeoutError::Timeout) => break,
                Err(error) => panic!("unexpected sidecar stream termination: {error}"),
            }
        }
        assert_eq!(sidecar.dropped_events(), 0);
    }

    fn control(route: Route, peer: Hash, packet: Control) -> CoreMessage {
        CoreMessage::SendControl {
            route,
            peer,
            packet,
        }
    }

    fn poll_generation(sidecar: &Sidecar, expected: u64) {
        eventually("authenticated replacement generation", || {
            let found = sidecar.generation();
            assert!(
                found <= expected,
                "expected generation {expected}, observed {found}"
            );
            (found == expected).then_some(())
        });
    }

    // Read the parent from the kernel. A sandboxed test host may refuse to
    // start the setuid /bin/ps.
    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    fn ps_parent(pid: u32) -> Option<u32> {
        use nix::libc::{ESRCH, PROC_PIDTBSDINFO, proc_bsdinfo, proc_pidinfo};
        let mut info = std::mem::MaybeUninit::<proc_bsdinfo>::uninit();
        let size = i32::try_from(size_of::<proc_bsdinfo>()).unwrap();
        let pid = i32::try_from(pid).unwrap();
        // SAFETY: The buffer has the size and alignment of proc_bsdinfo.
        let written =
            unsafe { proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, info.as_mut_ptr().cast(), size) };
        if written <= 0 {
            let error = std::io::Error::last_os_error();
            assert_eq!(
                error.raw_os_error(),
                Some(ESRCH),
                "inspect disposable child: {error}"
            );
            return None;
        }
        assert_eq!(written, size, "complete process record");
        // SAFETY: proc_pidinfo wrote a complete proc_bsdinfo.
        Some(unsafe { info.assume_init() }.pbi_ppid)
    }

    #[cfg(not(target_os = "macos"))]
    fn ps_parent(pid: u32) -> Option<u32> {
        let output = Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "ppid="])
            .output()
            .expect("inspect disposable child");
        if !output.status.success() {
            assert_eq!(output.status.code(), Some(1));
            return None;
        }
        Some(
            std::str::from_utf8(&output.stdout)
                .unwrap()
                .trim()
                .parse()
                .unwrap(),
        )
    }

    fn kill(pid: u32) {
        assert!(pid > 1);
        assert_eq!(
            ps_parent(pid),
            Some(std::process::id()),
            "kill only the current test's direct child"
        );
        assert!(
            Command::new("/bin/kill")
                .args(["-KILL", &pid.to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    fn reaped(pid: u32) {
        assert_eq!(
            ps_parent(pid),
            None,
            "child {pid} must be reaped, including zombie state"
        );
    }

    fn launched(runtime: &Runtime, store: &Store, after: usize) -> Event {
        let path = store.path().to_str().unwrap();
        let launch = eventually("child launch observation", || {
            let events = runtime.events();
            assert_no_violations(&events);
            events
                .into_iter()
                .skip(after)
                .find(|e| e.kind == "launch" && e.value == path)
        });
        assert_eq!(ps_parent(launch.pid), Some(std::process::id()));
        launch
    }

    fn accepted(runtime: &Runtime, pid: u32) -> Value {
        let auth = runtime
            .wait_event("authenticated", |event| event.pid == pid)
            .value;
        assert_eq!(auth["start"], 2);
        assert_eq!(auth["length"], 32);
        assert_eq!(auth["fresh"], true);
        assert_eq!(auth["unset"], true);
        assert_eq!(auth["ready"], 2);
        let config = runtime
            .wait_event("settings", |event| event.pid == pid)
            .value;
        assert_eq!(config["localOnly"], true);
        assert_eq!(config["throughput"], THROUGHPUT);
        assert_eq!(config["nodes"], 0);
        assert_eq!(config["relay"], false);
        config
    }

    fn transfer(
        a: &Sidecar,
        b: &Sidecar,
        ids: &[Identity; 3],
        hello: &Hello,
        request: u64,
        a_id_at: impl Fn(u64) -> Option<Hash>,
        b_id_at: impl Fn(u64) -> Option<Hash>,
    ) {
        let route = hello.route;
        let query = Locate::from_history(request, 0, 1, &a_id_at).unwrap();
        assert_eq!(
            ack(
                a,
                control(route, ids[1].noise, Control::Locate(query.clone()))
            ),
            AckStatus::Queued
        );
        expect_control(b, ids[0].noise, route, Control::Locate(query.clone()));
        let page = query.reply(route, &b_id_at).unwrap();
        assert_eq!(
            page.common,
            Some(Point {
                index: 0,
                id: route.genesis
            })
        );
        assert_eq!(page.entries, Points::new(vec![]).unwrap());
        assert!(!page.more);
        assert_eq!(
            ack(b, control(route, ids[0].noise, Control::Page(page.clone()))),
            AckStatus::Queued
        );
        expect_control(a, ids[1].noise, route, Control::Page(page.clone()));
        assert_eq!(page.check_for(route, &query).unwrap(), None);
    }

    fn pending_budget(a: &Sidecar, b: &Sidecar, domain: &Hello, a_key: Hash, b_key: Hash) {
        let fetch = |index, bytes| CoreMessage::Fetch {
            route: domain.route,
            get: Get {
                request: 1,
                kind: 5,
                id: [index; 32],
                offset: 0,
                length: bytes,
            },
            peers_hint: PeerHints::new(vec![b_key]).unwrap(),
        };
        let request = |index, bytes| {
            let pending = a.fetch_checked_ancestry(fetch(index, bytes)).unwrap();
            let serve = next_event(b, "admitted fetch", |record| {
                matches!(record, SidecarMessage::ServeRequest { .. })
            });
            let SidecarMessage::ServeRequest {
                route, peer, get, ..
            } = &serve
            else {
                unreachable!();
            };
            assert_eq!((*route, *peer), (domain.route, a_key));
            assert_eq!((get.id, get.length), ([index; 32], bytes));
            (pending, serve)
        };
        let complete = |pending: nacre_p2p::PendingRequest, serve: SidecarMessage| {
            let SidecarMessage::ServeRequest { get, .. } = serve else {
                unreachable!();
            };
            let absent = Data {
                get,
                total: 0,
                content: None,
            };
            b.serve(&serve, absent.clone()).unwrap();
            let response = pending.receive_timeout(WAIT).unwrap().unwrap();
            let SidecarMessage::FetchResult { route, peer, data } = response.message else {
                panic!("expected correlated FetchResult");
            };
            assert_eq!(
                (response.request, route, peer, data),
                (get.request, domain.route, b_key, absent)
            );
        };

        // Hold one header request. With the other limits slack, the remaining
        // allowance admits C-1 and C bytes, and refuses C+1 before dispatch.
        let (held, serve_held) = request(42, HEADER_BYTES);
        for (index, amount) in [(43, HEADER_BYTES - 1), (44, HEADER_BYTES)] {
            let (pending, serve) = request(index, amount);
            complete(pending, serve);
        }
        let excess = a
            .fetch_checked_ancestry(fetch(45, HEADER_BYTES + 1))
            .unwrap()
            .receive_timeout(WAIT)
            .unwrap()
            .unwrap_err();
        assert_eq!(excess.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(excess.to_string(), "pending part quota");
        complete(held, serve_held);
        let (retry, serve) = request(45, HEADER_BYTES + 1);
        complete(retry, serve);
        println!("private pair enforced {PENDING} pending bytes and readmitted after completion");
    }

    fn deny(
        runtime: &Runtime,
        plan: &node::Plan<'_>,
        ids: &[Identity; 3],
        wrong: Hello,
        case: &str,
        other_store: Option<&Path>,
    ) {
        let [a_config, mut b_config] = plan.sidecars().clone();
        let hello = a_config.domains[0].clone();
        b_config.domains = vec![wrong.clone()];
        if let Some(path) = other_store {
            b_config.data_dir = path.into();
        }
        let before = runtime.events().len();
        let a = Sidecar::spawn(a_config).expect("start checked endpoint");
        let b = Sidecar::spawn(b_config).expect("start disposable denial fixture");
        let events = runtime.events();
        let pid_a = events[before..]
            .iter()
            .find(|e| e.kind == "launch")
            .unwrap()
            .pid;
        let pid_b = events[before..]
            .iter()
            .filter(|e| e.kind == "launch")
            .nth(1)
            .unwrap()
            .pid;
        accepted(runtime, pid_a);
        accepted(runtime, pid_b);
        assert_eq!(
            ack(&b, CoreMessage::AddPeer { key: ids[0].noise }),
            AckStatus::Queued
        );
        if other_store.is_some() {
            assert!(
                matches!(a.send(CoreMessage::AddPeer { key: ids[2].noise }), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
            );
            runtime.wait_event("firewall", |event| {
                event.pid == pid_a
                    && event.value["peer"] == definition::hex_id(ids[2].noise)
                    && event.value["incoming"] == true
            });
        } else {
            for (endpoint, key) in [(&a, ids[1].noise), (&b, ids[0].noise)] {
                next_event(
                    endpoint,
                    "pinned Noise connection before domain denial",
                    |event| match event {
                        SidecarMessage::PeerEvent {
                            peer,
                            up: true,
                            via_relay: false,
                        } => *peer == key,
                        SidecarMessage::ReceiveControl { .. } => {
                            panic!("{case}: domain unexpectedly admitted")
                        }
                        _ => false,
                    },
                );
            }
        }
        let route = hello.route;
        let query = Locate::from_history(1, 0, 1, |_| Some(route.genesis)).unwrap();
        let failure = a
            .send(control(route, ids[1].noise, Control::Locate(query)))
            .unwrap()
            .receive_timeout(WAIT)
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::NotConnected, "{case}");
        no_traffic(&a, 2, other_store.is_some());
        no_traffic(&b, 2, other_store.is_some());
        let a_end = a.shutdown();
        let b_end = b.shutdown();
        a_end.unwrap();
        b_end.unwrap();
        assert!(
            runtime.events()[before..]
                .iter()
                .all(|event| event.kind != "negotiated" || ![pid_a, pid_b].contains(&event.pid)),
            "{case}: Bare negotiated a domain before the supervisor could refuse it"
        );
        for pid in [pid_a, pid_b] {
            reaped(pid);
        }
        println!("private pair denied {case}");
    }

    fn relay_off() -> CoreMessage {
        CoreMessage::SetRelay {
            mode: RelayMode::Direct,
            list: List::new(vec![]).unwrap(),
        }
    }

    fn restarts(
        runtime: &Runtime,
        [a, b]: [&Sidecar; 2],
        store: &Store,
        first: u32,
        ids: &[Identity; 3],
        hello: &Hello,
    ) -> u32 {
        let expect_reconnect = |generation| {
            // The surviving supervisor clears its domain context on peer-down.
            // Observe that event and both new Hellos for each replacement
            // before retiring another child or sending control traffic.
            next_event(b, "restarted private peer down", |event| {
                matches!(
                    event,
                    SidecarMessage::PeerEvent { peer, up: false, via_relay: false }
                        if *peer == ids[0].noise
                )
            });
            expect_control(a, ids[1].noise, hello.route, Control::Hello(hello.clone()));
            expect_control(b, ids[0].noise, hello.route, Control::Hello(hello.clone()));
            assert_eq!(a.generation(), generation);
        };
        let path = store.path();
        let initial = accepted(runtime, first);
        fs::write(path.join("hold-reply"), []).unwrap();
        let pending = a.send(relay_off()).unwrap();
        let old = runtime.wait_event("held", |event| event.pid == first);
        assert!(
            pending.try_receive().is_err(),
            "held reply must still be pending"
        );
        let before = runtime.events().len();
        kill(first);
        let cancelled = pending.receive_timeout(WAIT).unwrap().unwrap_err();
        assert_eq!(cancelled.kind(), io::ErrorKind::NotConnected);
        let second = launched(runtime, store, before).pid;
        assert_ne!(second, first);
        assert_eq!(accepted(runtime, second), initial);
        expect_reconnect(2);
        reaped(first);
        assert_eq!(stats(a).relayed, 0);

        fs::write(path.join("replay-reply"), []).unwrap();
        let before = runtime.events().len();
        let pending = a.send(relay_off()).unwrap();
        let stale = runtime.wait_event("replayed", |event| event.pid == second);
        assert_eq!(stale.value["old"], old.value);
        assert_ne!(stale.value["old"], stale.value["current"]);
        let refused = pending.receive_timeout(WAIT).unwrap().unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        let third = launched(runtime, store, before).pid;
        assert_ne!(third, second);
        assert_eq!(accepted(runtime, third), initial);
        expect_reconnect(3);
        reaped(second);
        println!(
            "private supervisor child {first} -> {second} -> {third}; cancelled work and refused stale reply"
        );
        third
    }

    fn assert_seed_only(runtime: &Runtime, pid: u32, seeds: &[String]) {
        eventually("seedless child issuing retries to approved seeds", || {
            let events = runtime.events();
            assert_no_violations(&events);
            let attempts: Vec<_> = events
                .iter()
                .filter(|e| e.pid == pid && e.kind == "udp")
                .collect();
            for attempt in &attempts {
                let destination = attempt.value.as_str().unwrap();
                // HyperDHT probes its own sockets as part of local interface
                // discovery. A probe cannot reach another participant here.
                assert!(
                    seeds.iter().any(|seed| seed == destination)
                        || events
                            .iter()
                            .any(|e| e.pid == pid && e.kind == "bind" && e.value == destination),
                    "seedless child {pid} sent to a different participant: {destination}"
                );
            }
            assert!(
                events
                    .iter()
                    .all(|e| e.pid != pid || !matches!(e.kind.as_str(), "dial" | "stream"))
            );
            (attempts
                .iter()
                .filter(|e| seeds.iter().any(|seed| e.value == *seed))
                .count()
                >= 2)
                .then_some(())
        });
    }

    fn refused_start(runtime: &Runtime, plan: &node::Plan<'_>, mode: &str) {
        let config = plan.sidecars()[0].clone();
        let before = runtime.events().len();
        let marker = config.data_dir.join("auth-test");
        fs::write(&marker, mode).unwrap();
        let error = Sidecar::spawn(config)
            .err()
            .expect("invalid IPC startup must fail");
        fs::remove_file(marker).unwrap();
        assert_eq!(
            error.kind(),
            io::ErrorKind::PermissionDenied,
            "{mode}: {error}"
        );
        let events = runtime.events();
        let launch = events[before..]
            .iter()
            .find(|e| e.kind == "launch")
            .unwrap();
        assert!(
            events[before..]
                .iter()
                .all(|e| !matches!(e.kind.as_str(), "authenticated" | "settings"))
        );
        reaped(launch.pid);
    }

    pub(super) fn run() {
        let root = Root::new();
        let repository = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .canonicalize()
            .unwrap();
        let objects = nacre_replay::fixture_genesis_objects(&repository).unwrap();
        let (checked, split) = checked_definition(&objects);
        let domain = CheckedDomain::from_definition(
            &checked.bundle.genesis,
            &checked.history,
            Split::Reject {
                activation: split.activation,
                digest: split.digest,
            },
        )
        .unwrap();

        let stores = [
            pin(&root.0.join("a"), PRINCIPALS[0], StoreRole::Sidecar),
            pin(&root.0.join("aa"), PRINCIPALS[0], StoreRole::Archive),
            pin(&root.0.join("b"), PRINCIPALS[1], StoreRole::Sidecar),
            pin(&root.0.join("ba"), PRINCIPALS[1], StoreRole::Archive),
        ];
        let a_archive = open_archive(stores[1].path(), &checked, &objects, &split);
        let b_archive = open_archive(stores[3].path(), &checked, &objects, &split);
        let a_read = a_archive.read(Select::Head).unwrap();
        let b_read = b_archive.read(Select::Head).unwrap();
        assert_eq!(a_read.at().height, 0);
        assert_eq!(a_read.at(), b_read.at());
        assert_eq!(a_read.at().block_id, checked.history.genesis_id());
        let a_id = |height| a_read.ancestor(height).ok().map(|one| one.block_id);
        let b_id = |height| b_read.ancestor(height).ok().map(|one| one.block_id);
        println!(
            "private pair sidecar and archive roots {:?}",
            stores.each_ref().map(Store::path)
        );
        let spare = root.0.join("unknown");
        fs::DirBuilder::new().mode(0o700).create(&spare).unwrap();
        let validation = Runtime {
            bare: root.0.join("no-executable"),
            script: root.0.join("no-script"),
            events: root.0.join("no-events"),
            ports: root.0.join("no-ports"),
        };
        let disposable = std::array::from_fn(|i| Identity {
            noise: [11 + i as u8; 32],
            intercom: [21 + i as u8; 32],
        });
        startup_bounds(
            &validation,
            &domain,
            &stores,
            &disposable,
            &["127.0.0.1:49153".into()],
        );
        println!("private pair checked startup and wire boundaries");
        preflight(&root.0);
        let runtime = Runtime::stage(&root.0, &repository.join("sidecar"));
        let (mut seed, ids, endpoints) = runtime.seed(&stores, &spare);

        let bound = settings(&runtime, &domain, &stores, &ids, &endpoints)
            .bind()
            .unwrap();
        let capacity = Capacity::new(SLACK);
        let plan = bound.prepare(&capacity).unwrap();
        assert_eq!(plan.archives(), [stores[1].path(), stores[3].path()]);
        let demand = plan.reserved();
        let hello = plan.sidecars()[0].domains[0].clone();
        let mut wrong = hello.clone();
        wrong.route.genesis[0] ^= 1;
        deny(&runtime, &plan, &ids, wrong, "wrong genesis", None);
        let mut wrong = hello.clone();
        wrong.route.net.fork = if hello.route.net.fork == 1 { 2 } else { 1 };
        wrong.split.as_mut().unwrap()[..4].copy_from_slice(&wrong.route.net.fork.to_le_bytes());
        deny(&runtime, &plan, &ids, wrong, "wrong fork", None);
        let mut wrong = hello.clone();
        wrong.split.as_mut().unwrap()[31] ^= 1;
        deny(&runtime, &plan, &ids, wrong, "wrong full split", None);
        deny(
            &runtime,
            &plan,
            &ids,
            hello.clone(),
            "unknown Noise key",
            Some(&spare),
        );

        for mode in [
            "short-secret",
            "long-secret",
            "old-start",
            "future-start",
            "pre-auth",
            "reuse-start",
        ] {
            refused_start(&runtime, &plan, mode);
        }
        let blocked_socket = stores[2].path().join("sidecar.sock");
        fs::File::create_new(&blocked_socket).unwrap();
        let before = runtime.events().len();
        assert!(
            matches!(plan.launch(), Err(Error::Sidecar(error)) if error.kind() == io::ErrorKind::AlreadyExists)
        );
        fs::remove_file(blocked_socket).unwrap();
        let launch = runtime
            .events()
            .into_iter()
            .skip(before)
            .find(|e| e.kind == "launch")
            .unwrap();
        reaped(launch.pid);
        assert_eq!(capacity.used(), Resources::default());

        let before = runtime.events().len();
        let running = bound
            .prepare(&capacity)
            .unwrap()
            .launch()
            .expect("launch checked private pair");
        assert_eq!(capacity.used(), demand);
        let [a, b] = running.sidecars();
        assert_eq!([a.generation(), b.generation()], [1, 1]);
        let first = launched(&runtime, &stores[0], before).pid;
        let mut second = launched(&runtime, &stores[2], before).pid;
        assert_ne!(first, second);
        for (index, pid) in [first, second].into_iter().enumerate() {
            let config = accepted(&runtime, pid);
            assert_eq!(config["bootstrap"], serde_json::json!(endpoints));
            assert_eq!(config["pin"], definition::hex_id(ids[1 - index].noise));
            assert_eq!(config["noise"], definition::hex_id(ids[index].noise));
            assert_eq!(config["intercom"], definition::hex_id(ids[index].intercom));
            assert_eq!(
                config["domain"],
                serde_json::json!([
                    hello.route.net.network,
                    hello.route.net.fork,
                    definition::hex_id(hello.route.genesis),
                    definition::hex_id(hello.split.unwrap()),
                    [5, 6]
                ])
            );
        }
        let route = hello.route;
        assert_eq!(
            ack(a, CoreMessage::AddPeer { key: ids[1].noise }),
            AckStatus::Queued
        );
        expect_control(a, ids[1].noise, route, Control::Hello(hello.clone()));
        expect_control(b, ids[0].noise, route, Control::Hello(hello.clone()));
        for (index, pid) in [first, second].into_iter().enumerate() {
            let event = runtime.wait_event("negotiated", |event| event.pid == pid);
            assert_eq!(
                event.value["peer"],
                definition::hex_id(ids[1 - index].noise)
            );
            assert_eq!(event.value["domain"], accepted(&runtime, pid)["domain"]);
        }
        println!(
            "private pair negotiated {:?}, full split {}, pins {} and {}",
            route,
            definition::hex_id(hello.split.unwrap()),
            definition::hex_id(ids[0].noise),
            definition::hex_id(ids[1].noise)
        );
        transfer(a, b, &ids, &hello, 1, a_id, b_id);
        pending_budget(a, b, &hello, ids[0].noise, ids[1].noise);
        let last = restarts(&runtime, [a, b], &stores[0], first, &ids, &hello);
        transfer(a, b, &ids, &hello, 2, a_id, b_id);
        for child in [a, b] {
            let state = stats(child);
            assert_eq!((state.relayed, state.in_flight), (0, 0));
        }
        let settings = [accepted(&runtime, last), accepted(&runtime, second)];
        let before_shutdown = runtime.events().len();
        fs::write(stores[0].path().join("hold-reply"), []).unwrap();
        let pending = a.send(relay_off()).unwrap();
        eventually("request outstanding during shutdown", || {
            runtime
                .events()
                .into_iter()
                .skip(before_shutdown)
                .find(|event| event.kind == "held" && event.pid == last)
        });
        running.shutdown().unwrap();
        assert_eq!(
            pending.receive_timeout(WAIT).unwrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        reaped(last);
        reaped(second);
        assert_eq!(capacity.used(), Resources::default());

        assert!(seed.stop().success(), "seed must shut down and be reaped");
        let _silent_seeds = runtime.mark_seed_loss(&endpoints);
        let mut before = runtime.events().len();
        let cold = bound
            .prepare(&capacity)
            .unwrap()
            .launch()
            .expect("cold start with only the dead seeds");
        let [a, b] = cold.sidecars();
        for generation in 1..=3 {
            let first = launched(&runtime, &stores[0], before).pid;
            second = launched(&runtime, &stores[2], before).pid;
            for (index, (pid, child)) in [(first, a), (second, b)].into_iter().enumerate() {
                assert_eq!(child.generation(), generation);
                assert_eq!(accepted(&runtime, pid), settings[index]);
                assert_seed_only(&runtime, pid, &endpoints);
                no_traffic(child, 1, true);
                let state = stats(child);
                assert_eq!(
                    (state.peers, state.outbound, state.relayed, state.in_flight),
                    (0, 0, 0, 0)
                );
            }
            println!(
                "seed loss generation {generation}: children {first}, {second} retried only approved seeds"
            );
            if generation < 3 {
                before = runtime.events().len();
                kill(first);
                kill(second);
                poll_generation(a, generation + 1);
                poll_generation(b, generation + 1);
            }
            if generation == 3 {
                cold.shutdown().unwrap();
                for pid in [first, second] {
                    reaped(pid);
                    assert_seed_only(&runtime, pid, &endpoints);
                }
                break;
            }
            for pid in [first, second] {
                reaped(pid);
                assert_seed_only(&runtime, pid, &endpoints);
            }
        }
        assert_eq!(capacity.used(), Resources::default());
        for store in [&stores[0], &stores[2]] {
            assert!(!store.path().join("sidecar.sock").exists());
            let lock = fs::File::options()
                .write(true)
                .open(store.path().join("supervisor.lock"))
                .unwrap();
            lock.try_lock()
                .expect("supervisor released the store lease");
        }
        let events = runtime.events();
        assert_no_violations(&events);
        for event in events
            .iter()
            .filter(|event| matches!(event.kind.as_str(), "udp" | "dial" | "advertise" | "stream"))
        {
            println!(
                "private observer pid {} {} {}",
                event.pid, event.kind, event.value
            );
        }
        for event in events.iter().filter(|event| event.kind == "launch") {
            reaped(event.pid);
        }
    }

    // The pinned dependencies are loaded by the production sidecar. Observe
    // endpoints at the UDX boundary as well as key/topic selection above it.
    // Unknown destinations are recorded and stopped before the native call.
    const OBSERVER: &str = r#"
import b4a from 'b4a';
import crypto from 'bare-crypto';
import fs from 'bare-fs';
import path from 'bare-path';
import Pipe from 'bare-pipe';
import process from 'bare-process';
import DHT from 'hyperdht';
import createTestnet from 'hyperdht/testnet.js';
import Hyperswarm from 'hyperswarm';
import UDX from 'udx-native';
import { startSidecar } from './main.js';
import { loadTransportKeys } from './src/keys.js';
import { FrameDecoder, decodeCore, decodeReady, decodeSidecar, decodeStart, encodeCore, frame } from './src/nbe.js';
import { runtimeSupported } from './src/runtime.js';
import { Transport } from './src/transport.js';

const root = path.dirname(process.argv[1]);
const ports = path.join(root, 'ports');
const events = path.join(root, 'events.jsonl');
const env = process.env;
const dir = env.NACRE_SIDECAR_DATA_DIR;
const seed = env.NACRE_TEST_SEED_ROOTS !== undefined;
const hex = data => b4a.toString(data, 'hex');
const record = (kind, value) => fs.appendFileSync(events, JSON.stringify({ pid: process.pid, kind, value }) + '\n');

function refuse(label) {
  record('violation', label);
  throw new Error('Unapproved fixture network operation');
}

function destination(kind, host, port) {
  if (host !== '127.0.0.1' || !Number.isInteger(port) || port < 1 || port > 65535 ||
      !fs.existsSync(path.join(ports, String(port)))) refuse(kind);
  record(kind, host + ':' + port);
}

function wrap(owner, name, inspect) {
  const original = owner[name];
  if (typeof original !== 'function') throw new Error('Observer hook missing');
  owner[name] = function (...args) { return inspect.call(this, original, args); };
}

wrap(UDX.prototype, 'lookup', () => refuse('DNS'));
wrap(UDX.prototype, 'createSocket', function (original, args) {
  const socket = original.apply(this, args);
  wrap(socket, 'bind', function (bind, args) {
    if (args[1] !== '127.0.0.1') refuse('non-loopback bind');
    const result = bind.apply(this, args);
    const { host, port } = this.address();
    fs.writeFileSync(path.join(ports, String(port)), String(process.pid));
    record('bind', host + ':' + port);
    return result;
  });
  for (const name of ['trySend', 'send']) {
    wrap(socket, name, function (send, args) {
      destination('udp', args[2], args[1]);
      return send.apply(this, args);
    });
  }
  return socket;
});
wrap(UDX.prototype, 'createStream', function (original, args) {
  const stream = original.apply(this, args);
  for (const name of ['connect', 'changeRemote']) {
    wrap(stream, name, function (connect, args) {
      destination('stream', args[3], args[2]);
      return connect.apply(this, args);
    });
  }
  return stream;
});

let topic;
wrap(Hyperswarm.prototype, 'join', function (original, args) {
  if (!topic || !b4a.equals(args[0], topic)) refuse('unapproved discovery topic');
  return original.apply(this, args);
});
wrap(Hyperswarm.prototype, '_handleFirewall', function (original, args) {
  const result = original.apply(this, args);
  if (result && args[0].length === 32 && hex(args[0]) !== env.NACRE_SIDECAR_PRIVATE_PEER) {
    record('firewall', { peer: hex(args[0]), incoming: args[1] !== null });
  }
  return result;
});
wrap(DHT.prototype, 'connect', function (original, [key, options]) {
  if (seed || options?.relayThrough || hex(key) !== env.NACRE_SIDECAR_PRIVATE_PEER) refuse('unapproved key or relay dial');
  record('dial', hex(key));
  return original.call(this, key, options);
});
wrap(DHT.prototype, 'announce', function (original, args) {
  if (!topic || !b4a.equals(args[0], topic)) refuse('unapproved advertisement');
  record('advertise', hex(topic));
  return original.apply(this, args);
});

function checkRuntime() {
  const version = fs.readFileSync(path.join(root, 'runtime-version'), 'utf8');
  if (Bare.versions.bare !== version || !runtimeSupported(Bare.versions)) {
    record('fault', 'unsupported or unpinned runtime');
    process.exit(1);
  }
}
function readyFile(name, value) {
  const location = path.join(root, name);
  fs.writeFileSync(location + '.tmp', JSON.stringify(value));
  fs.renameSync(location + '.tmp', location);
}

function domainValue(domain) {
  return [
    domain.route.network, domain.route.fork, hex(domain.route.genesis),
    domain.split ? hex(domain.split) : null, domain.kinds,
  ];
}

if (seed) {
  try {
    checkRuntime();
    const identities = JSON.parse(env.NACRE_TEST_SEED_ROOTS).map(directory => {
      const keys = loadTransportKeys(directory);
      const identity = { noise: Array.from(keys.swarm.publicKey), intercom: Array.from(keys.peer.publicKey) };
      keys.swarm.secretKey.fill(0);
      keys.peer.secretKey.fill(0);
      return identity;
    });
    const network = await createTestnet(3, { host: '127.0.0.1' });
    readyFile('seed-ready.json', [identities, network.bootstrap.map(({ host, port }) => host + ':' + port)]);
    process.stdin.resume();
    process.stdin.once('end', async () => {
      await network.destroy();
      process.exit(0);
    });
  } catch (error) {
    const code = error?.code;
    record('fault', 'seed startup');
    if (typeof code === 'string' && /^[A-Z0-9_]+$/.test(code)) console.error('Local seed: ' + code);
    process.exit(1);
  }
} else {
  try {
    checkRuntime();
    record('launch', dir);
    let auth;
    let ready;
    const modeFile = path.join(dir, 'auth-test');
    const mode = fs.existsSync(modeFile) ? fs.readFileSync(modeFile, 'utf8') : '';
    startSidecar({
      connect(socketPath) {
        const pipe = Pipe.createConnection(socketPath);
        const decoder = new FrameDecoder(3);
        let replyToProbe;
        pipe.on('data', bytes => decoder.push(bytes, body => {
          if (ready === undefined) {
            ready = decodeReady(body) ? 2 : 0;
            decoder.expectedBody = null;
          } else {
            const command = decodeCore(body);
            if (command.type === 'SetRelay' && command.mode === 0) replyToProbe = command.request;
          }
        }));
        wrap(pipe, 'write', function (write, [bytes, done]) {
          if (!auth) {
            const secret = decodeStart(bytes.subarray(4));
            const commitment = hex(crypto.createHash('sha256').update(secret).digest());
            let fresh = true;
            try {
              fs.writeFileSync(path.join(root, 'credential-' + commitment), '', { flag: 'wx', mode: 0o600 });
            } catch (error) {
              if (error.code !== 'EEXIST') throw error;
              fresh = false;
            }
            auth = { start: bytes.readUInt16LE(4), length: secret.length, fresh };
            if (mode) {
              let altered;
              if (mode === 'short-secret' || mode === 'long-secret') {
                const delta = mode === 'short-secret' ? -1 : 1;
                altered = b4a.alloc(bytes.length + delta);
                bytes.copy(altered, 0, 0, Math.min(bytes.length, altered.length));
                altered.writeUInt32LE(altered.length - 4, 0);
              } else if (mode === 'old-start' || mode === 'future-start') {
                altered = b4a.from(bytes);
                altered.writeUInt16LE(mode === 'old-start' ? 1 : 3, 4);
              } else {
                const stats = frame(encodeCore({ type: 'Stats', request: 1n }));
                altered = b4a.concat(mode === 'reuse-start' ? [bytes, bytes] : [stats, bytes]);
              }
              return write.call(this, altered, error => { altered.fill(0); done(error); });
            }
          } else {
            const reply = decodeSidecar(bytes.subarray(4));
            if (reply.type === 'Ack' && reply.request === replyToProbe) {
              replyToProbe = undefined;
              const hold = path.join(dir, 'hold-reply');
              const replay = path.join(dir, 'replay-reply');
              const saved = path.join(dir, 'old-reply');
              if (fs.existsSync(hold)) {
                fs.unlinkSync(hold);
                fs.writeFileSync(saved, bytes);
                record('held', String(reply.request));
                done();
                return true;
              }
              if (fs.existsSync(replay)) {
                fs.unlinkSync(replay);
                const old = fs.readFileSync(saved);
                record('replayed', { old: String(decodeSidecar(old.subarray(4)).request), current: String(reply.request) });
                return write.call(this, old, done);
              }
            }
          }
          return write.call(this, bytes, done);
        });
        return pipe;
      },
      createTransport(config, emit) {
        const domain = config.domains[0];
        if (!config.localOnly || !config.bootstrap?.length || config.domains.length !== 1 ||
            !/^[0-9a-f]{64}$/.test(config.privatePeer ?? '')) refuse('private configuration');
        for (const entry of config.bootstrap) {
          const match = /^127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(entry);
          if (!match || !fs.existsSync(path.join(ports, match[1]))) refuse('unapproved bootstrap entry');
        }
        record('authenticated', { ...auth, ready, unset: env.NACRE_SIDECAR_SECRET === undefined });
        const transport = new Transport(config, message => {
          if (message.type === 'ReceiveControl' && message.packet.type === 'Hello') {
            record('negotiated', { peer: hex(message.peer), domain: domainValue(message.packet) });
          }
          emit(message);
        });
        topic = transport.domains.values().next().value.topic;
        const actual = transport.swarm.dht;
        const bootstrap = actual.bootstrapNodes.map(({ host, port }) => host + ':' + port);
        if (JSON.stringify(bootstrap) !== JSON.stringify(config.bootstrap) ||
            actual.nodes.length !== 0 || transport.swarm.relayThrough) refuse('DHT defaults or relay');
        record('settings', {
          localOnly: config.localOnly,
          throughput: Number(env.NACRE_SIDECAR_THROUGHPUT),
          nodes: actual.nodes.length,
          relay: Boolean(transport.swarm.relayThrough),
          bootstrap,
          pin: config.privatePeer,
          noise: hex(transport.keys.swarm.publicKey),
          intercom: hex(transport.keys.peer.publicKey),
          domain: domainValue(domain),
        });
        return transport;
      },
    });
  } catch {
    record('fault', 'child startup');
    process.exit(1);
  }
}
"#;
}
