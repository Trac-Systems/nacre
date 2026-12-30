#[allow(
    dead_code,
    reason = "This test only uses the public-format reference builder"
)]
#[path = "support/pilot_definition.rs"]
mod definition;
#[path = "../src/genesis.rs"]
mod genesis;
#[path = "../src/node.rs"]
mod node;
#[path = "pilot_search/scratch.rs"]
mod scratch;

use std::{
    env::current_exe,
    fs::{self, File},
    io,
    num::{NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

use nacre_codec::{Decode, Encode, Hash, HashContext, List, VarU64, h};
use nacre_host::publish::StorageCharge;
use nacre_model::Profile;
use nacre_order::{BlockHistory, OrderParameters, Rejection};
use nacre_p2p::{Channel, Control, Exchange, Hello, Locate, Packet, Page, Sidecar, SidecarConfig};
use nacre_rules::{Genesis, ParameterTable};

use definition::{Fixture, NETWORK, TIME, TINY_TABLE};
use node::tests::StoreApproval;
use node::{Capacity, CheckedDomain, Error, Host, Pair, Plan, Resources, Split, Store, StoreRole};
use scratch::Scratch;

const PRINCIPALS: [Hash; 2] = [[1; 32], [2; 32]];
const NOISE: [Hash; 2] = [[11; 32], [12; 32]];
const SEED: &str = "127.0.0.1:49153";
const SLACK: Resources = Resources {
    processes: 64,
    pending_bytes: u64::MAX,
    storage_bytes: u64::MAX,
    storage_entries: u64::MAX,
};

fn error<T>(result: Result<T, Error>) -> Error {
    result.err().expect("private preparation must refuse")
}

fn make_dir(path: &Path, principal: Hash, role: StoreRole) -> Store {
    fs::create_dir(path).unwrap();
    Store::pin(path, principal, role).unwrap()
}

fn stores(root: &Path, names: [&str; 4]) -> [Store; 4] {
    std::array::from_fn(|i| {
        let role = [StoreRole::Sidecar, StoreRole::Archive][i % 2];
        make_dir(&root.join(names[i]), PRINCIPALS[i / 2], role)
    })
}

fn space(units: u64, entries: u64) -> StorageCharge {
    StorageCharge {
        allocation_unit: NonZeroU64::new(4096).unwrap(),
        allocation_units: units,
        entries,
    }
}

fn input<'a>(stores: &'a [Store; 4], definition: &'a CheckedDomain) -> Pair<'a> {
    Pair {
        definition,
        bare: Path::new("unused-bare"),
        script: Path::new("unused-sidecar.js"),
        hosts: std::array::from_fn(|i| Host {
            principal: PRINCIPALS[i],
            sidecar: &stores[2 * i],
            archive: &stores[2 * i + 1],
            noise: NOISE[i],
            intercom: [21 + i as u8; 32],
            remote_noise: &NOISE[1 - i],
            bootstrap: Some(vec![SEED.into()]),
            kinds: List::new(vec![5, 6]).unwrap(),
            throughput: 2048,
            pending_bytes: 4096,
            sidecar_space: space(2, 1),
            archive_space: space(5, 3),
        }),
    }
}

fn history(genesis: &Genesis) -> BlockHistory {
    let table = ParameterTable::decode_exact(TINY_TABLE).unwrap();
    BlockHistory::new(genesis, &OrderParameters::from_table(&table).unwrap()).unwrap()
}

fn rejection(genesis: &Genesis) -> Rejection {
    // At genesis the operator's reviewed choice refers to a future activation.
    let activation = 10081u64;
    let proposal = [1; 32];
    let mut wire = 1u16.encode_to_vec();
    genesis.network.id().encode(&mut wire);
    0u32.encode(&mut wire);
    activation.encode(&mut wire);
    proposal.encode(&mut wire);
    0u32.encode(&mut wire);
    let digest = h(HashContext::ForkId, &wire);
    assert_ne!(digest[..4], [0; 4]);
    Rejection {
        activation,
        parent: [2; 32],
        proposal,
        artifact: None,
        digest,
    }
}

fn verify_definition(
    fixture: &Fixture,
    reference: &definition::Reference,
    split: Rejection,
    tokenizer: &Path,
) -> genesis::Checked {
    let files = definition::files();
    let mut definition = definition::definition(fixture.profile, &files);
    let mut pins = reference.pins(fixture.profile);
    let splits = [split];
    definition.splits = Some(&splits);
    pins.splits = &splits;
    genesis::verify(
        &definition,
        Some(&pins),
        |name| {
            let bytes = fixture.raw.get(name).ok_or(io::ErrorKind::NotFound)?;
            Ok((bytes.len() as u64, bytes.as_slice()))
        },
        tokenizer,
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
    .unwrap()
}

fn config(plan: &Plan<'_>, stores: &[Store; 4], route: &Hello) {
    assert_eq!(plan.archives(), [stores[1].path(), stores[3].path()]);
    for (i, sidecar) in plan.sidecars().iter().enumerate() {
        assert_eq!(sidecar.bare_binary, Path::new("unused-bare"));
        assert_eq!(sidecar.script, Path::new("unused-sidecar.js"));
        assert_eq!(sidecar.data_dir, stores[2 * i].path());
        assert_eq!(sidecar.bootstrap.as_deref().unwrap(), [SEED]);
        assert!(sidecar.local_only);
        assert_eq!(sidecar.domains.as_slice(), std::slice::from_ref(route));
        assert_eq!(sidecar.throughput, 2048);
        assert_eq!(sidecar.pending_bytes, 4096);
        assert!(sidecar.relay_mode == nacre_p2p::RelayMode::Direct && sidecar.relays.is_empty());
    }
}

fn approvals(stores: &[Store; 4], nested: &Store, domain: &CheckedDomain) {
    let mut pair = input(stores, domain);
    pair.hosts[1].principal = pair.hosts[0].principal;
    assert!(matches!(error(pair.bind()), Error::Principal));

    let mut pair = input(stores, domain);
    pair.hosts[1].noise = pair.hosts[0].noise;
    assert!(matches!(error(pair.bind()), Error::Identity));
    let mut pair = input(stores, domain);
    pair.hosts[1].intercom = pair.hosts[0].noise;
    assert!(matches!(error(pair.bind()), Error::Identity));
    let mut pair = input(stores, domain);
    pair.hosts[0].intercom = [0; 32];
    assert!(matches!(error(pair.bind()), Error::Identity));

    for archive in [&stores[0], &stores[1], &stores[2], nested] {
        let mut pair = input(stores, domain);
        pair.hosts[1].archive = archive;
        assert!(matches!(error(pair.bind()), Error::StoreAlias));
    }
    let alias = Store::pin(stores[0].path(), PRINCIPALS[1], StoreRole::Sidecar).unwrap();
    let mut pair = input(stores, domain);
    pair.hosts[1].sidecar = &alias;
    assert!(matches!(error(pair.bind()), Error::StoreAlias));

    for (a, b) in [(0, 1), (0, 2), (1, 3)] {
        let mut pair = input(stores, domain);
        let mut reordered = [&stores[0], &stores[1], &stores[2], &stores[3]];
        reordered.swap(a, b);
        [
            pair.hosts[0].sidecar,
            pair.hosts[0].archive,
            pair.hosts[1].sidecar,
            pair.hosts[1].archive,
        ] = reordered;
        assert!(matches!(error(pair.bind()), Error::StoreApproval));
    }

    let two_keys = [NOISE[1], NOISE[0]].concat();
    for pin in [
        &two_keys[..0],
        &two_keys[..31],
        &two_keys[..32],
        &two_keys[..33],
        two_keys.as_slice(),
        &[0; 32],
        &NOISE[0],
        &[99; 32],
    ] {
        let mut pair = input(stores, domain);
        pair.hosts[0].remote_noise = pin;
        let result = pair.bind();
        if pin == NOISE[1] {
            assert!(result.is_ok());
        } else {
            assert!(matches!(error(result), Error::RemotePin));
        }
    }
}

fn bootstrap(stores: &[Store; 4], domain: &CheckedDomain) {
    let mut pair = input(stores, domain);
    pair.hosts[0].bootstrap = None;
    assert!(matches!(error(pair.bind()), Error::MissingSeeds));
    for count in [0, 1, 2, 63, 64, 65] {
        let mut pair = input(stores, domain);
        pair.hosts[0].bootstrap = Some((1..=count).map(|p| format!("127.0.0.1:{p}")).collect());
        assert_eq!(
            pair.bind().is_ok(),
            (1..=64).contains(&count),
            "seeds {count}"
        );
    }
    for (entry, good) in [
        (":1", false),
        ("x:1", false),
        ("127.0.0.2:1", false),
        ("0.0.0.0:1", false),
        ("192.0.2.1:1", false),
        ("127.0.0.1", false),
        ("127.0.0.1:", false),
        ("127.0.0.1:0", false),
        ("127.0.0.1:1", true),
        ("127.0.0.1:2", true),
        ("127.0.0.1:0001", true),
        ("127.0.0.1:00001", true),
        ("127.0.0.1:000001", false),
        ("127.0.0.1:65534", true),
        ("127.0.0.1:65535", true),
        ("127.0.0.1:65536", false),
        ("127.0.0.1:+1", false),
        ("127.0.0.1:１", false),
        ("127.0.0.1:1 ", false),
        ("127.0.0.1:1\n", false),
        ("127.0.0.1:1:2", false),
        ("127.0.0.1:1,127.0.0.1:2", false),
        ("127_0_0_1:1", false),
        ("é:1", false),
    ] {
        let mut pair = input(stores, domain);
        // Keep a valid seed in the list to exercise refusal of a bad last seed.
        pair.hosts[1].bootstrap = Some(vec![SEED.into(), entry.into()]);
        let bound = pair.bind();
        if good {
            assert!(bound.is_ok(), "{entry:?}");
        } else {
            assert!(
                matches!(error(bound), Error::Sidecar(e) if e.kind() == io::ErrorKind::InvalidInput),
                "{entry:?}"
            );
        }
    }
    // Private mode only allows the specific loopback literal even if the
    // hostname also satisfies the generic bootstrap syntax.
    for length in [252, 253, 254] {
        let mut pair = input(stores, domain);
        pair.hosts[0].bootstrap = Some(vec![format!("{}:1", "a".repeat(length))]);
        assert!(
            matches!(error(pair.bind()), Error::Sidecar(_)),
            "host {length}"
        );
    }

    // Exercise generic host syntax with the loopback condition slack. Both
    // supervisor implementations resolve the executable immediately after
    // validation. A missing executable in the test store prevents any launch.
    let absent = stores[0].path().join("absent-validator-executable");
    assert!(!absent.try_exists().unwrap());
    for (host, valid) in [
        (String::new(), false),
        ("a".into(), true),
        ("ab".into(), true),
        ("a-b.example".into(), true),
        ("a_b".into(), false),
        ("é".into(), false),
        ("a".repeat(252), true),
        ("a".repeat(253), true),
        ("a".repeat(254), false),
    ] {
        let mut config =
            SidecarConfig::new(absent.clone(), absent.clone(), stores[0].path().into());
        config.bootstrap = Some(vec![format!("{host}:1")]);
        let error = Sidecar::spawn(config)
            .err()
            .expect("no executable can launch");
        if valid {
            assert_eq!(error.kind(), io::ErrorKind::NotFound, "host {host:?}");
        } else {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "host {host:?}");
            assert_eq!(error.to_string(), "invalid sidecar configuration");
        }
    }
}

fn refuses_before_spawn(mut config: SidecarConfig, kind: io::ErrorKind, message: &str) {
    // The supervisor's first operation is validation. An invalid config must
    // report that refusal before accessing the missing executable or IPC.
    config.bare_binary = config.data_dir.join("absent-validator-executable");
    assert!(!config.bare_binary.try_exists().unwrap());
    let failure = Sidecar::spawn(config)
        .err()
        .expect("invalid sidecar settings");
    assert_eq!(failure.kind(), kind);
    assert_eq!(failure.to_string(), message);
}

fn version<T: Encode + Decode + std::fmt::Debug + PartialEq>(record: &T, expected: u16) {
    let raw = record.encode_to_vec();
    assert_eq!(&raw[..2], &expected.to_le_bytes());
    for candidate in [expected - 1, expected, expected + 1] {
        let mut changed = raw.clone();
        changed[..2].copy_from_slice(&candidate.to_le_bytes());
        let decoded = T::decode_exact(&changed);
        if candidate == expected {
            assert_eq!(decoded.as_ref().unwrap(), record);
        } else {
            assert_eq!(
                decoded,
                Err(nacre_codec::Error::UnsupportedVersion {
                    expected,
                    actual: candidate,
                })
            );
        }
    }
}

fn wire(plan: &Plan<'_>) {
    let config = &plan.sidecars()[0];
    let hello = &config.domains[0];
    let route = hello.route;
    let locate =
        Locate::from_history(1, 0, 1, |height| (height == 0).then_some(route.genesis)).unwrap();
    let page = locate
        .reply(route, |height| (height == 0).then_some(route.genesis))
        .unwrap();
    // A prepared genesis is a 10 prepared network: 11 §2 selects
    // nacre-data/7 and Hello 7 there. Data 6 and Hello 6 are original-only.
    // Hello 8 belongs to a founding network: it decodes as that protocol's
    // Hello, and this domain refuses it.
    assert_eq!(hello.protocol, nacre_p2p::DataProtocol::Origin);
    let raw = hello.encode_to_vec();
    assert_eq!(&raw[..2], &7u16.to_le_bytes());
    assert_eq!(Hello::decode_exact(&raw).as_ref(), Ok(hello));
    let mut older = raw.clone();
    older[..2].copy_from_slice(&6u16.to_le_bytes());
    assert_eq!(
        Hello::decode_exact(&older),
        Err(nacre_codec::Error::UnsupportedVersion {
            expected: 7,
            actual: 6,
        })
    );
    let mut founding = raw;
    founding[..2].copy_from_slice(&8u16.to_le_bytes());
    let founding = Hello::decode_exact(&founding).unwrap();
    assert_eq!(founding.protocol, nacre_p2p::DataProtocol::Founding);
    assert!(hello.check_peer(&founding).is_err());
    version(&locate, 2);
    version::<Page>(&page, 2);
    assert_eq!(nacre_p2p::locator::PROTOCOL, "nacre-data/7");

    let prefix = format!("nacre/{}/{}/", route.net.network, route.net.fork);
    assert!(Channel::new(format!("{prefix}headers")).is_ok());
    for count in [127, 128, 129] {
        assert_eq!(List::<u8, 128>::new(vec![0; count]).is_ok(), count <= 128);
        let mut kinds = 7u16.encode_to_vec();
        route.encode(&mut kinds);
        hello.split.encode(&mut kinds);
        VarU64(count as u64).encode(&mut kinds);
        kinds.extend(vec![0; count]);
        let name = format!("{prefix}{}", "a".repeat(count - prefix.len()));
        let hello_error = Hello::decode_exact(&kinds).unwrap_err();
        let channel_error = Channel::new(name).unwrap_err();
        if count <= 128 {
            assert_eq!(hello_error, nacre_codec::Error::InvalidValue("hello kinds"));
            assert_eq!(channel_error, nacre_codec::Error::InvalidValue("channel"));
        } else {
            let exceeds = nacre_codec::Error::LengthLimit {
                length: count as u64,
                max: 128,
            };
            assert_eq!(hello_error, exceeds);
            assert_eq!(channel_error, exceeds);
        }
    }

    let query = Control::Locate(locate);
    let first = Control::Hello(hello.clone());
    let first_wire = first.encode_packet(route).unwrap();
    let now = Instant::now();
    for version in [6u16, 7, 8] {
        let mut raw = first_wire.clone();
        raw[3..5].copy_from_slice(&version.to_le_bytes());
        let decoded = Packet::decode(route, &raw);
        assert_eq!(decoded.is_ok(), version != 6);
        // Hello 8 frames a founding network's Hello. This exchange refuses
        // it and then still accepts its own Hello 7.
        if let Ok(Packet::Control(packet)) = decoded {
            let mut exchange = Exchange::new(hello.clone()).unwrap();
            if version == 7 {
                exchange.receive(&packet, now).unwrap();
            } else {
                assert!(exchange.receive(&packet, now).is_err());
                exchange.receive(&first, now).unwrap();
            }
        }
    }
    let mut wrong_split = hello.clone();
    wrong_split.split.as_mut().unwrap()[31] ^= 1;
    assert_eq!(wrong_split.split.unwrap()[..4], hello.split.unwrap()[..4]);
    wrong_split.check().unwrap();
    let mut wrong_genesis = hello.clone();
    wrong_genesis.route.genesis[0] ^= 1;
    let mut wrong_net = hello.clone();
    wrong_net.route.net.network += 1;
    let mut unordered = hello.clone();
    unordered.kinds = List::new(vec![6, 5]).unwrap();
    let mut repeated = hello.clone();
    repeated.kinds = List::new(vec![5, 5]).unwrap();
    for wrong in [wrong_split, wrong_genesis, wrong_net, unordered, repeated] {
        let mut exchange = Exchange::new(hello.clone()).unwrap();
        assert!(exchange.receive(&query, now).is_err());
        assert!(exchange.receive(&Control::Hello(wrong), now).is_err());
        assert!(exchange.receive(&query, now).is_err());
        exchange.receive(&first, now).unwrap();
        exchange.receive(&query, now).unwrap();
        exchange.send(&Control::Page(page.clone()), now).unwrap();
    }

    for count in [0, 2] {
        let mut invalid = config.clone();
        // Keep domain entries distinct so the private singleton gate is reached.
        let mut other = hello.clone();
        other.route.net.network += 1;
        invalid.domains = [hello.clone(), other][..count].to_vec();
        refuses_before_spawn(
            invalid,
            io::ErrorKind::InvalidInput,
            "invalid sidecar configuration",
        );
    }
    // A private pair is pinned to one direct peer and never relays.
    let mut invalid = config.clone();
    invalid.relay_mode = nacre_p2p::RelayMode::Serve;
    refuses_before_spawn(
        invalid,
        io::ErrorKind::Unsupported,
        "a private pair is direct only",
    );
    let mut invalid = config.clone();
    invalid.relays.push([99; 32]);
    refuses_before_spawn(
        invalid,
        io::ErrorKind::Unsupported,
        "a private pair is direct only",
    );
}

fn capacity(stores: &[Store; 4], other: &[Store; 4], domain: &CheckedDomain) {
    let pair = input(stores, domain).bind().unwrap();
    let ample = Capacity::new(SLACK);
    let measured = pair.prepare(&ample).unwrap().reserved();
    let expected = Resources {
        processes: 2,
        pending_bytes: 2 * 4096,
        storage_bytes: 2 * (2 + 5) * 4096,
        storage_entries: 2 * (1 + 3),
    };
    assert_eq!(measured, expected);

    let second = input(other, domain).bind().unwrap();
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
        let mut exact = expected;
        let demand = *field(&mut exact);
        for previous in [0, demand] {
            let cumulative = previous + demand;
            for left in [cumulative - 1, cumulative, cumulative + 1] {
                let mut limits = SLACK;
                *field(&mut limits) = left;
                let local = Capacity::new(limits);
                let first = (previous != 0).then(|| pair.prepare(&local).unwrap());
                let attempted = second.prepare(&local);
                if left < cumulative {
                    assert!(matches!(error(attempted), Error::Capacity(kind) if kind == label));
                } else {
                    assert_eq!(attempted.unwrap().reserved(), expected);
                }
                drop(first);
                if left >= demand {
                    assert_eq!(second.prepare(&local).unwrap().reserved(), expected);
                }
            }
        }
        let mut zero = SLACK;
        *field(&mut zero) = 0;
        assert!(
            matches!(error(pair.prepare(&Capacity::new(zero))), Error::Capacity(kind) if kind == label)
        );
    }

    for value in [0, 1, 2, u32::MAX] {
        let mut pair = input(stores, domain);
        pair.hosts[0].throughput = value;
        match pair.bind() {
            Err(Error::Throughput) => assert_eq!(value, 0),
            result => {
                let bound = result.unwrap();
                assert_ne!(value, 0);
                assert_eq!(
                    bound.prepare(&ample).unwrap().sidecars()[0].throughput,
                    value
                );
            }
        }
    }
    for value in [0, 1, 2, 1 << 40] {
        let mut pair = input(stores, domain);
        pair.hosts[0].pending_bytes = value;
        match pair.bind() {
            Err(Error::Capacity("pending bytes")) => assert_eq!(value, 0),
            result => {
                let bound = result.unwrap();
                assert_ne!(value, 0);
                assert_eq!(
                    bound.prepare(&ample).unwrap().sidecars()[0].pending_bytes,
                    value
                );
            }
        }
    }
    for value in [0, 1, 2, 1 << 32] {
        for charge in [space(value, 1), space(1, value)] {
            let mut pair = input(stores, domain);
            pair.hosts[0].archive_space = charge;
            let bound = pair.bind();
            if value == 0 {
                assert!(matches!(error(bound), Error::Capacity("store reservation")));
            } else {
                let bound = bound.unwrap();
                assert!(bound.prepare(&ample).is_ok());
                if value > 2 {
                    assert!(matches!(
                        error(bound.prepare(&Capacity::new(expected))),
                        Error::Capacity("store reservation")
                    ));
                }
            }
        }
    }

    let mut pair = input(stores, domain);
    pair.hosts[0].sidecar_space = space(u64::MAX, 1);
    assert!(matches!(error(pair.bind()), Error::Overflow));
    let mut pair = input(stores, domain);
    pair.hosts[0].archive_space.entries = u64::MAX;
    assert!(matches!(error(pair.bind()), Error::Overflow));
    let mut pair = input(stores, domain);
    pair.hosts[0].pending_bytes = u64::MAX - pair.hosts[1].pending_bytes;
    let huge = pair.bind().unwrap();
    let last = huge.prepare(&ample).unwrap();
    assert!(matches!(error(second.prepare(&ample)), Error::Overflow));
    drop(last);
    assert_eq!(second.prepare(&ample).unwrap().reserved(), expected);
}

fn exchange_stores(parent: &Path, a: &Path, b: &Path) {
    let scratch = parent.join("store-move");
    fs::rename(a, &scratch).unwrap();
    fs::rename(b, a).unwrap();
    fs::rename(&scratch, b).unwrap();
}

fn restart(stores: &[Store; 4], domain: &CheckedDomain, hello: &Hello, parent: &Path) {
    let capacity = Capacity::new(SLACK);
    let pair = input(stores, domain).bind().unwrap();
    let before = pair.prepare(&capacity).unwrap();
    config(&before, stores, hello);
    before.check_stores().unwrap();
    let admitted = before.reserved();
    drop(before);

    let rebuilt = input(stores, domain).bind().unwrap();
    let after = rebuilt.prepare(&capacity).unwrap();
    config(&after, stores, hello);
    assert_eq!(after.reserved(), admitted);
    for (left, right) in [(0, 2), (1, 3)] {
        let a = stores[left].path();
        let b = stores[right].path();
        exchange_stores(parent, a, b);
        // The plan already passed both bind and prepare before the exchange.
        assert!(matches!(error(after.check_stores()), Error::StoreChanged(path) if path == a));
        assert!(matches!(error(pair.prepare(&capacity)), Error::StoreChanged(path) if path == a));
        assert!(
            matches!(error(input(stores, domain).bind()), Error::StoreChanged(path) if path == a)
        );
        exchange_stores(parent, a, b);
        after.check_stores().unwrap();
        config(&pair.prepare(&capacity).unwrap(), stores, hello);
    }
}

const RESTART_ROOT: &str = "NACRE_TEST_PRIVATE_RESTART_ROOT";

fn read_approvals(root: &Path) -> [StoreApproval; 4] {
    serde_json::from_reader(File::open(root.join("store-approvals.json")).unwrap()).unwrap()
}

fn restart_store_owner(stores: &[Store; 4], root: &Path) {
    let approvals = stores
        .each_ref()
        .map(|store| StoreApproval::capture(store).unwrap());
    let file = File::create_new(root.join("store-approvals.json")).unwrap();
    serde_json::to_writer(&file, &approvals).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let child = Command::new(current_exe().unwrap())
        .args(["--ignored", "--exact", "private_store_restore_child"])
        .env(RESTART_ROOT, root)
        .output()
        .unwrap();
    let output = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success()
            && output.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
        "{output}\n{}",
        String::from_utf8_lossy(&child.stderr)
    );
}

#[test]
#[ignore = "launched by pilot_private_checked_hosts"]
fn private_store_restore_child() {
    let root = PathBuf::from(std::env::var_os(RESTART_ROOT).unwrap());
    let stores = read_approvals(&root).map(|approval| approval.restore().unwrap());
    let fixture = Fixture::new(Profile::NacreTiny);
    let reference = fixture.reference(NETWORK, TIME);
    let genesis = Genesis::decode_exact(&reference.genesis).unwrap();
    let split = rejection(&genesis);
    let digest = split.digest;
    let choice = Split::Reject {
        activation: split.activation,
        digest,
    };
    let tokenizer = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let verified = verify_definition(&fixture, &reference, split, &tokenizer);
    let domain =
        CheckedDomain::from_definition(&verified.bundle.genesis, &verified.history, choice)
            .unwrap();
    let pair = input(&stores, &domain).bind().unwrap();
    let capacity = Capacity::new(SLACK);
    let plan = pair.prepare(&capacity).unwrap();
    plan.check_stores().unwrap();
    let hello = &plan.sidecars()[0].domains[0];
    assert_eq!(hello.route.genesis, genesis.hash());
    assert_eq!(hello.split, Some(digest));
    config(&plan, &stores, hello);

    for (left, right) in [(0, 2), (1, 3)] {
        let a = stores[left].path();
        let b = stores[right].path();
        exchange_stores(&root, a, b);
        let results = read_approvals(&root).map(StoreApproval::restore);
        exchange_stores(&root, a, b);
        for (i, result) in results.into_iter().enumerate() {
            if i == left || i == right {
                assert!(
                    matches!(error(result), Error::StoreChanged(path) if path == stores[i].path())
                );
            } else {
                assert_eq!(result.unwrap().path(), stores[i].path());
            }
        }
    }
}

#[test]
fn pilot_private_checked_hosts() {
    let tokenizer =
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 directory required");
    let tokenizer = Path::new(&tokenizer);
    nacre_text::Tokenizer::load(tokenizer).expect("all three profile 0 artifacts must load");

    let root = Scratch::new();
    let more = stores(
        &root.0,
        ["c-sidecar", "c-archive", "d-sidecar", "d-archive"],
    );
    let stores = stores(
        &root.0,
        ["a-sidecar", "a-archive", "b-sidecar", "b-archive"],
    );
    let nested = make_dir(
        &stores[0].path().join("nested"),
        PRINCIPALS[1],
        StoreRole::Archive,
    );
    assert!(Store::pin(Path::new("relative"), PRINCIPALS[0], StoreRole::Sidecar).is_err());
    let fixture = Fixture::new(Profile::NacreTiny);
    for network in [3, NETWORK, 5] {
        let reference = fixture.reference(network, TIME);
        let genesis = Genesis::decode_exact(&reference.genesis).unwrap();
        let unsplit =
            CheckedDomain::from_definition(&genesis, &history(&genesis), Split::Accept).unwrap();
        let prepared = input(&stores, &unsplit).bind();
        if network < NETWORK {
            assert!(matches!(error(prepared), Error::Sidecar(_)));
        } else {
            let bound = prepared.unwrap();
            let limits = Capacity::new(SLACK);
            let plan = bound.prepare(&limits).unwrap();
            let hello = &plan.sidecars()[0].domains[0];
            assert_eq!(hello.route.net.network, network);
            assert_eq!(hello.route.net.fork, 0);
            assert_eq!(hello.split, None);
            assert_eq!(
                hello.route.genesis,
                h(HashContext::Genesis, &reference.genesis)
            );
        }
    }

    let reference = fixture.reference(NETWORK, TIME);
    let genesis = Genesis::decode_exact(&reference.genesis).unwrap();
    let split = rejection(&genesis);
    let Rejection {
        activation, digest, ..
    } = split;
    let choice = Split::Reject { activation, digest };
    let verified = verify_definition(&fixture, &reference, split, tokenizer);
    assert_eq!(verified.bundle.genesis, genesis);
    let history = &verified.history;
    let checked =
        CheckedDomain::from_definition(&verified.bundle.genesis, history, choice).unwrap();
    assert!(matches!(
        error(CheckedDomain::from_definition(
            &genesis,
            history,
            Split::Accept
        )),
        Error::Definition("checked split differs")
    ));
    let mut wrong = digest;
    wrong[31] ^= 1;
    assert!(matches!(
        error(CheckedDomain::from_definition(
            &genesis,
            history,
            Split::Reject {
                activation,
                digest: wrong
            }
        )),
        Error::Definition("checked split differs")
    ));
    let wrong = Genesis::decode_exact(&fixture.reference(NETWORK, TIME + 1).genesis).unwrap();
    assert!(matches!(
        error(CheckedDomain::from_definition(&wrong, history, choice)),
        Error::Definition("checked genesis and history differ")
    ));

    let pair = input(&stores, &checked).bind().unwrap();
    let limits = Capacity::new(SLACK);
    let plan = pair.prepare(&limits).unwrap();
    let hello = plan.sidecars()[0].domains[0].clone();
    assert_eq!(
        hello.route.genesis,
        h(HashContext::Genesis, &reference.genesis)
    );
    assert_eq!(hello.route.net.network, NETWORK);
    assert_eq!(hello.route.net.fork.to_le_bytes(), digest[..4]);
    assert_eq!(hello.split, Some(digest));
    assert_eq!(hello.kinds.as_slice(), [5, 6]);
    config(&plan, &stores, &hello);
    wire(&plan);
    drop(plan);

    approvals(&stores, &nested, &checked);
    bootstrap(&stores, &checked);
    capacity(&stores, &more, &checked);
    restart(&stores, &checked, &hello, &root.0);
    restart_store_owner(&stores, &root.0);

    for store in stores.iter().chain(&more).skip(1) {
        assert_eq!(fs::read_dir(store.path()).unwrap().count(), 0);
    }
    assert_eq!(fs::read_dir(stores[0].path()).unwrap().count(), 1);
    assert_eq!(fs::read_dir(nested.path()).unwrap().count(), 0);
}
