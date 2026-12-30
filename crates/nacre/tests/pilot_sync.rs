//! Checked first sync. The final case requires a loopback-only host and Bare.

#[path = "../src/sync.rs"]
#[cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "The Windows test checks the transport pin; the catch-up pilot is Unix"
    )
)]
mod sync;

/// The transport pin a Windows follower checks before any catch-up. The
/// checked catch-up itself is the Unix pilot below: it drives a Unix-socket
/// sidecar fixture.
#[cfg(windows)]
#[test]
fn pilot_sync_windows_transport_pin() {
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
        kinds: List::new(vec![5, 6]).unwrap(),
    };
    let peer = sync::Peer::new(&hello, &hello.encode_to_vec(), [2; 32], 1).unwrap();
    assert_eq!(peer.key(), [2; 32]);
    assert_eq!(peer.generation(), 1);
    assert!(peer.route() == hello.route);
    assert!(matches!(
        sync::Peer::new(&hello, &hello.encode_to_vec(), [0; 32], 1),
        Err(sync::Error::Domain)
    ));
    assert!(matches!(
        sync::Peer::new(&hello, &hello.encode_to_vec(), [2; 32], 0),
        Err(sync::Error::Generation)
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
fn pilot_sync_checked_archives() {
    unix::run();
}

#[cfg(unix)]
mod unix {
    use super::{definition, genesis, node, sync};
    use nacre_codec::{Decode, Encode, Hash, HashContext, List};
    use nacre_exam::{CatalogSource, ObjectKey};
    use nacre_host::publish::{StorageAllowance, StorageCharge};
    use nacre_order::{
        BlockHeader, WORK_UNAVAILABLE,
        node::{BlockInput, Check, Coordinator, Failure, Select},
    };
    use nacre_p2p::{
        AckStatus, Control, CoreMessage, Data, Get, Hello, Inv, Locate, Net, Page, Part, Point,
        Route, Sidecar, SidecarMessage, StagingQuota, locator::Points, transfer::PART_BYTES,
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
    use sync::{Archive, Budget, Copies, Error, FetchBudget, Peer, SidecarWire, Wire};

    const WAIT: Duration = Duration::from_secs(20);
    const UNLIMITED: StorageAllowance = StorageAllowance::UNLIMITED;

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let mut id = [0; 8];
            getrandom::fill(&mut id).unwrap();
            let path =
                Path::new("/tmp").join(format!("nacre-sync-{:016x}", u64::from_le_bytes(id)));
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

        fn follower(&self, path: &Path, cold: bool) -> Archive<Source<'_>> {
            Archive::open(
                path,
                &self.checked.bundle,
                &self.checked.parameters,
                self.tokenizer.clone(),
                Source((!cold).then_some(&self.objects)),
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

        fn length(&self, context: HashContext, id: Hash) -> Option<u64> {
            let kind = match context {
                HashContext::BlockHeader => 5,
                HashContext::BlockBody => 6,
                HashContext::EditPayload => 20,
                _ => return None,
            };
            self.raw.get(&(kind, id)).map(|bytes| bytes.len() as u64)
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

    struct Direct<'a> {
        hello: &'a Hello,
        owner: &'a Owners,
        key: Hash,
        generation: u64,
        missing: Option<u8>,
        missing_offset: Option<u64>,
        stale_fetch: bool,
        visible_height: u64,
        bad_copy: bool,
        advance_generation: bool,
        page: Option<Page>,
        page_anchors: Vec<Point>,
        fetches: usize,
        wrong_copies: usize,
    }

    impl<'a> Direct<'a> {
        fn new(hello: &'a Hello, owner: &'a Owners, key: Hash) -> Self {
            Self {
                hello,
                owner,
                key,
                generation: 1,
                missing: None,
                missing_offset: None,
                stale_fetch: false,
                visible_height: u64::MAX,
                bad_copy: false,
                advance_generation: false,
                page: None,
                page_anchors: Vec::new(),
                fetches: 0,
                wrong_copies: 0,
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
    }

    impl Wire for Direct<'_> {
        fn generation(&self) -> u64 {
            self.generation
        }

        fn locate(&mut self, _: Peer, query: &Locate) -> Result<SidecarMessage, Error> {
            self.page_anchors.push(query.anchors.as_slice()[0]);
            let page = match self.page.take() {
                Some(page) => page,
                None => query
                    .reply(self.hello.route, |h| {
                        if h <= self.visible_height {
                            self.owner.id_at(h)
                        } else {
                            None
                        }
                    })
                    .unwrap(),
            };
            if self.advance_generation {
                self.generation += 1;
            }
            Ok(SidecarMessage::ReceiveControl {
                route: self.hello.route,
                peer: self.key,
                packet: Control::Page(page),
            })
        }

        fn fetch(&mut self, _: Peer, get: Get) -> Result<SidecarMessage, Error> {
            self.fetches += 1;
            let missing = if self.missing_offset == Some(get.offset) {
                Some(get.kind)
            } else {
                self.missing
            };
            let mut data = self.owner.data(get, missing);
            if self.stale_fetch {
                data.get.request -= 1;
            }
            if self.bad_copy && get.kind == 5 {
                let mut bytes = data.content.take().unwrap().into_inner();
                *bytes.last_mut().unwrap() ^= 1;
                data.content = Some(Part::new(bytes).unwrap());
            }
            Ok(SidecarMessage::FetchResult {
                route: self.hello.route,
                peer: self.key,
                data,
            })
        }

        fn invalid_copy(&mut self, _: Peer) {
            self.wrong_copies += 1;
        }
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

    fn locator_bounds(hello: &Hello) {
        use nacre_p2p::{PeerHints, message::LogText};

        let route = hello.route;
        let genesis = route.genesis;
        let id = |height: u64| {
            let mut id = [1; 32];
            id[..8].copy_from_slice(&height.to_le_bytes());
            if height == 0 { genesis } else { id }
        };
        for limit in [0, 1, 2, 127, 128, 129] {
            let query = Locate::from_history(1, 0, limit, |h| Some(id(h)));
            assert_eq!(
                query.is_ok(),
                (1..=128).contains(&limit),
                "locator limit {limit}"
            );
            if let Ok(query) = query {
                for tip in [0, 1, 2, 127, 128, 129] {
                    let page = query.reply(route, |h| (h <= tip).then(|| id(h))).unwrap();
                    assert_eq!(
                        page.entries.as_slice().len(),
                        usize::from(limit).min(tip as usize)
                    );
                    let resume = page.check_for(route, &query).unwrap();
                    assert_eq!(
                        resume.map(|p| p.index),
                        (tip > u64::from(limit)).then_some(u64::from(limit))
                    );
                }
            }
        }
        for n in [0, 1, 2, 127, 128, 129] {
            let anchors = (0..n)
                .rev()
                .map(|index| Point {
                    index,
                    id: id(index),
                })
                .collect();
            let entries = (1..=n)
                .map(|index| Point {
                    index,
                    id: id(index),
                })
                .collect();
            let anchors = Points::new(anchors);
            let entries = Points::new(entries);
            assert_eq!(entries.is_ok(), n <= 128);
            assert_eq!(anchors.is_ok(), n <= 128);
            if let Ok(anchors) = anchors {
                let query = Locate {
                    request: 1,
                    anchors,
                    limit: 128,
                };
                assert_eq!(
                    Control::decode_packet(
                        route,
                        &Control::Locate(query.clone())
                            .encode_packet(route)
                            .unwrap_or_default()
                    )
                    .is_ok(),
                    n != 0
                );
                if let Ok(entries) = entries {
                    let page = Page {
                        request: 1,
                        common: Some(Point {
                            index: 0,
                            id: genesis,
                        }),
                        entries,
                        more: false,
                    };
                    assert_eq!(page.check_for(route, &query).is_ok(), n != 0);
                }
            }
        }

        let query = Locate::from_history(2, 129, 128, |h| Some(id(h))).unwrap();
        assert_eq!(
            query.anchors.as_slice().last(),
            Some(&Point {
                index: 0,
                id: genesis
            })
        );
        let none = query.reply(route, |_| None).unwrap();
        assert!(none.common.is_none());
        assert!(none.entries.as_slice().is_empty());
        assert!(!none.more);
        assert_eq!(none.check_for(route, &query), Ok(None));
        let bad = Page { more: true, ..none };
        assert!(bad.check_for(route, &query).is_err());
        let common = Point {
            index: 0,
            id: genesis,
        };
        let skipped = Page {
            request: 2,
            common: Some(common),
            entries: Points::new(vec![Point {
                index: 2,
                id: id(2),
            }])
            .unwrap(),
            more: false,
        };
        assert!(skipped.check_for(route, &query).is_err());

        let biggest = Page {
            request: 2,
            common: Some(common),
            entries: Points::new(
                (1..=128)
                    .map(|index| Point {
                        index,
                        id: id(index),
                    })
                    .collect(),
            )
            .unwrap(),
            more: true,
        };
        let wire = Control::Page(biggest.clone()).encode_packet(route).unwrap();
        assert_eq!(wire.len(), 5177);
        assert!(Control::decode_packet(route, &wire[..5176]).is_err());
        assert_eq!(
            Control::decode_packet(route, &wire),
            Ok(Control::Page(biggest))
        );
        let mut extra = wire;
        extra.push(0);
        assert!(Control::decode_packet(route, &extra).is_err());
        for n in [15, 16, 17] {
            assert_eq!(PeerHints::new(vec![[1; 32]; n]).is_ok(), n <= 16);
        }
        for n in [4095, 4096, 4097] {
            assert_eq!(LogText::new("x".repeat(n)).is_ok(), n <= 4096);
        }

        let mut old = hello.encode_to_vec();
        old[0] = 5;
        assert!(matches!(
            Peer::new(hello, &old, [2; 32], 1),
            Err(Error::Protocol(_))
        ));
        let mut far = hello.clone();
        far.route.net.network += 1;
        assert!(matches!(
            Peer::new(hello, &far.encode_to_vec(), [2; 32], 1),
            Err(Error::Protocol(_))
        ));
        let mut local = hello.clone();
        local.route.net.fork = 1;
        let mut split = [0; 32];
        split[0] = 1;
        local.split = Some(split);
        let mut far = local.clone();
        split[31] = 2;
        far.split = Some(split);
        assert!(matches!(
            Peer::new(&local, &far.encode_to_vec(), [2; 32], 1),
            Err(Error::Protocol(_))
        ));

        for h in [1983, 1984, 1985] {
            assert_eq!(nacre_rules::preparation_height(h), h == 1984);
        }
        for (height, expected) in [(1, 0), (2048, 0), (2049, 1984), (2050, 1984)] {
            let mut reached = None;
            let key = nacre_order::WorkDatasetKey::for_child([4; 32], height, |k| {
                reached = Some(k);
                Some(id(k))
            })
            .unwrap();
            assert_eq!(reached, Some(expected));
            assert_eq!(key.ancestor_id(), id(expected));
        }
        assert!(nacre_order::work_key_height(0).is_err());
        assert_eq!(
            nacre_order::WorkDatasetKey::for_child([4; 32], 2049, |_| None),
            Err(WORK_UNAVAILABLE)
        );
    }

    fn exchange_bounds(hello: &Hello) {
        use nacre_p2p::exchange::Exchange;

        let mut hello = hello.clone();
        hello.kinds = List::new(vec![5, 6, 20, 70]).unwrap();
        let now = Instant::now();
        let get = |kind, request| Get {
            request,
            kind,
            id: [2; 32],
            offset: 0,
            length: 591,
        };
        let open = || {
            let mut exchange = Exchange::new(hello.clone()).unwrap();
            exchange
                .receive(&Control::Hello(hello.clone()), now)
                .unwrap();
            exchange
        };
        let mut exchange = open();
        for n in 1..=15 {
            assert_eq!(
                exchange.send_get(get(5, n), now).is_ok(),
                n <= 14,
                "ordinary slot {n}"
            );
        }
        for n in 15..=17 {
            assert_eq!(
                exchange.send_get(get(70, n), now).is_ok(),
                n <= 16,
                "evidence slot {n}"
            );
        }
        // Opposite requests are correlated independently. The supervisor
        // separately shares its per-peer byte account across directions.
        exchange.receive_get(get(5, 1), now).unwrap();
        exchange.cancel(1);
        assert!(exchange.send_get(get(5, 17), now).is_ok());
        let reply = Data {
            get: get(5, 17),
            total: 0,
            content: None,
        };
        assert_eq!(exchange.receive_data(&reply, now), Ok(()));
        assert!(exchange.receive_data(&reply, now).is_err());
        for (elapsed, live) in [
            (WAIT - Duration::from_nanos(1), true),
            (WAIT, false),
            (WAIT + Duration::from_nanos(1), false),
        ] {
            let mut exchange = open();
            exchange.send_get(get(5, 17), now).unwrap();
            assert_eq!(exchange.receive_data(&reply, now + elapsed).is_ok(), live);
        }
    }

    fn multipart(hello: &Hello, directory: &Path) {
        use std::io::Read;

        let quota = Arc::new(
            StagingQuota::new(directory.to_path_buf(), (2 * PART_BYTES + 1) as u64).unwrap(),
        );
        for size in [
            PART_BYTES - 1,
            PART_BYTES,
            PART_BYTES + 1,
            2 * PART_BYTES + 1,
        ] {
            let raw = vec![0x42; size];
            let id = nacre_codec::h(HashContext::EditPayload, &raw);
            let mut owner = Owners::new(hello.route.genesis);
            owner.raw.insert((20, id), raw);
            let mut wire = Direct::new(hello, &owner, [31; 32]);
            let peer = wire.pin();
            let copies = Copies {
                quota: quota.clone(),
                directory,
                owner_length: &|c, id| owner.length(c, id),
            };
            let mut budget = ample().fetch;
            let mut requests = 0;
            if size > PART_BYTES {
                wire.missing_offset = Some(PART_BYTES as u64);
                let stopped = copies.open(
                    &mut wire,
                    peer,
                    &mut requests,
                    &mut budget,
                    HashContext::EditPayload,
                    id,
                );
                assert!(matches!(stopped, Err(Error::Missing)));
                assert_eq!(wire.fetches, 2);
                assert_eq!(wire.wrong_copies, 0);
                assert_eq!(quota.reserved(), 0);
                wire.missing_offset = None;
            }
            wire.stale_fetch = true;
            let stale = copies.open(
                &mut wire,
                peer,
                &mut requests,
                &mut budget,
                HashContext::EditPayload,
                id,
            );
            assert!(matches!(stale, Err(Error::Reply)));
            assert_eq!(quota.reserved(), 0);
            wire.stale_fetch = false;
            let before = wire.fetches;
            let mut copy = copies
                .open(
                    &mut wire,
                    peer,
                    &mut requests,
                    &mut budget,
                    HashContext::EditPayload,
                    id,
                )
                .unwrap();
            assert_eq!(wire.fetches - before, size.div_ceil(PART_BYTES));
            let mut reached = Vec::new();
            copy.read_to_end(&mut reached).unwrap();
            assert_eq!(reached, owner.raw[&(20, id)]);
            assert_eq!(quota.reserved(), 0);
        }

        // A seven-byte owner length accepts only that exact total.
        let raw = [0x11; 7];
        let id = nacre_codec::h(HashContext::BlockBody, &raw);
        let remote = [31; 32];
        for size in [6usize, 7, 8] {
            let mut download = nacre_p2p::StagedDownload::new(
                quota.clone(),
                hello.route,
                remote,
                6,
                id,
                Some(7),
                8,
            )
            .unwrap();
            let get = download.get(1, 0).unwrap();
            let data = Data {
                get,
                total: size as u64,
                content: Some(Part::new(vec![0x11; size]).unwrap()),
            };
            let result = download.accept(
                get,
                SidecarMessage::FetchResult {
                    route: hello.route,
                    peer: remote,
                    data,
                },
                |_, _, _| Ok(false),
            );
            if size == 7 {
                result.unwrap();
                let destination = directory.join("owner-body");
                download
                    .install(&destination, |reader| {
                        nacre_codec::h_reader(HashContext::BlockBody, reader).map(|(id, _)| id)
                    })
                    .unwrap();
                assert_eq!(fs::read(&destination).unwrap(), raw);
                fs::remove_file(destination).unwrap();
            } else {
                assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
                drop(download);
            }
            assert_eq!(quota.reserved(), 0);
        }
        assert_eq!(
            fs::read_dir(directory).unwrap().count(),
            1,
            "only the staging lock remains"
        );
    }

    fn resume_and_disagree(
        definition: &Definition,
        hello: &Hello,
        root: &Path,
        directory: &Path,
        main: &Owners,
        alternate: &Owners,
    ) {
        let path = root.join("resume");
        let mut follower = definition.follower(&path, false);
        let quota =
            Arc::new(StagingQuota::new(directory.to_path_buf(), PART_BYTES as u64).unwrap());
        let copies = Copies {
            quota: quota.clone(),
            directory,
            owner_length: &|_, _| None,
        };
        let mut wire = Direct::new(hello, main, [19; 32]);
        let mut branch = follower.branch(wire.pin()).unwrap();
        let mut requests = 0;
        let mut budget = ample();
        assert!(
            follower
                .stage_page(
                    &mut branch,
                    &mut requests,
                    1,
                    &mut wire,
                    &copies,
                    &mut budget
                )
                .unwrap()
        );
        wire.missing = Some(6);
        let checks = budget.blocks;
        assert!(matches!(
            follower.stage_page(
                &mut branch,
                &mut requests,
                1,
                &mut wire,
                &copies,
                &mut budget
            ),
            Err(Error::Missing)
        ));
        assert_eq!(checks, budget.blocks);
        assert_eq!(
            wire.page_anchors[1],
            Point {
                index: 1,
                id: main.ids[1]
            }
        );
        assert!(matches!(follower.follow(&[], []), Err(Error::Incomplete)));
        assert_eq!(follower.owner().checkpoint(), (0, hello.route.genesis));
        assert_eq!(quota.reserved(), 0);
        wire.missing = None;
        wire.owner = alternate;
        wire.visible_height = 1;
        assert!(matches!(
            branch.reconnect(wire.pin()),
            Err(Error::Generation)
        ));
        wire.generation += 1;
        branch.reconnect(wire.pin()).unwrap();
        assert!(
            !follower
                .stage_page(
                    &mut branch,
                    &mut requests,
                    1,
                    &mut wire,
                    &copies,
                    &mut budget
                )
                .unwrap()
        );
        assert_eq!(
            wire.page_anchors[2],
            Point {
                index: 1,
                id: main.ids[1]
            }
        );
        // The new reply selected the genesis anchor before replaying another
        // checked first child. Both checked prefixes remain eligible.
        assert_eq!(follower.owner().tip().chainwork, 0);
        follower.follow(&[&branch], []).unwrap();
        assert_eq!(
            follower.owner().tip().release.block_id,
            main.ids[1].min(alternate.ids[1])
        );
        assert_eq!(quota.reserved(), 0);
    }

    fn retarget_and_finality(
        repository: &Path,
        definition: &Definition,
        root: &Path,
        directory: &Path,
    ) {
        // Use low initial work for this socket-free test. The loopback pair
        // uses the pinned definition.
        let parameters = definition
            .checked
            .parameters
            .with_values(&[(6, "InitialWork", 2)])
            .unwrap();
        let reference = &definition.checked.bundle.genesis;
        let pool = definition
            .objects
            .get("Pool", &reference.pool)
            .unwrap()
            .wire();
        let suites = definition
            .objects
            .get("Suites", &reference.guards)
            .unwrap()
            .wire();
        let bundle = nacre_rules::GenesisBundle::build(
            reference.network,
            reference.time_ms,
            nacre_model::Profile::NacreTiny,
            &nacre_replay::live_documents(repository).unwrap(),
            &parameters,
            nacre_rules::PoolCommitments::from_raw(pool, suites).unwrap(),
        )
        .unwrap();
        let mut hello = definition.hello();
        hello.route.genesis = bundle.genesis.hash();
        hello.kinds = List::new(vec![5, 6, 20, 70]).unwrap();
        let open = |name| {
            Coordinator::open(
                &root.join(name),
                &bundle,
                &parameters,
                definition.tokenizer.clone(),
                Source(Some(&definition.objects)),
                vec![],
                Check::All,
            )
            .unwrap()
        };
        let archive = |name, cold| {
            Archive::open(
                &root.join(name),
                &bundle,
                &parameters,
                definition.tokenizer.clone(),
                Source(if cold {
                    None
                } else {
                    Some(&definition.objects)
                }),
                vec![],
                UNLIMITED,
                UNLIMITED,
            )
            .unwrap()
        };
        let mut slow = open("slow");
        let mut fast = open("fast");
        let mut slow_owners = Owners::new(hello.route.genesis);
        let mut fast_owners = Owners::new(hello.route.genesis);
        // Target spacing holds W=2 through a common run of 24 blocks. Only
        // a short suffix varies: per block the fast branch rises 2,3,4,5
        // and the slow one falls 2,1,1,1,1,1.
        let common = 24;
        let time = |height: u64, spacing: u64| {
            reference.time_ms
                + height.min(common) * 600_000
                + height.saturating_sub(common) * spacing
        };
        for height in 1..=30 {
            slow_owners.append(&extend(&mut slow, [5; 32], time(height, 1_200_000)));
            if height <= 28 {
                fast_owners.append(&extend(&mut fast, [6; 32], time(height, 300_000)));
            }
        }
        assert_eq!(slow.tip().chainwork, 55);
        assert_eq!(fast.tip().chainwork, 62);
        assert_eq!(slow.tip().release.point.height, 30);
        assert_eq!(fast.tip().release.point.height, 28);
        let quota =
            Arc::new(StagingQuota::new(directory.to_path_buf(), (2 * PART_BYTES) as u64).unwrap());
        let metadata = |context, id| {
            slow_owners
                .length(context, id)
                .or_else(|| fast_owners.length(context, id))
        };
        let copies = Copies {
            quota: quota.clone(),
            directory,
            owner_length: &metadata,
        };
        let mut follower = archive("heavier", false);
        let mut less = Direct::new(&hello, &slow_owners, [27; 32]);
        let mut more = Direct::new(&hello, &fast_owners, [28; 32]);
        let mut less_branch = follower.branch(less.pin()).unwrap();
        let mut more_branch = follower.branch(more.pin()).unwrap();
        let mut last_request = 0;
        let mut budget = ample();
        assert!(
            follower
                .stage_page(
                    &mut less_branch,
                    &mut last_request,
                    27,
                    &mut less,
                    &copies,
                    &mut budget
                )
                .unwrap()
        );
        assert!(
            !follower
                .stage_page(
                    &mut less_branch,
                    &mut last_request,
                    27,
                    &mut less,
                    &copies,
                    &mut budget
                )
                .unwrap()
        );
        assert!(
            follower
                .stage_page(
                    &mut more_branch,
                    &mut last_request,
                    26,
                    &mut more,
                    &copies,
                    &mut budget
                )
                .unwrap()
        );
        assert_eq!(follower.owner().checkpoint(), (0, hello.route.genesis));
        assert!(matches!(
            follower.follow(&[&less_branch], []),
            Err(Error::Incomplete)
        ));
        more.missing = Some(6);
        let checks = budget.blocks;
        assert!(matches!(
            follower.stage_page(
                &mut more_branch,
                &mut last_request,
                26,
                &mut more,
                &copies,
                &mut budget
            ),
            Err(Error::Missing)
        ));
        assert_eq!(budget.blocks, checks);
        assert_eq!(follower.owner().tip().chainwork, 0);
        assert_eq!(follower.owner().checkpoint(), (0, hello.route.genesis));
        more.missing = None;
        assert!(
            !follower
                .stage_page(
                    &mut more_branch,
                    &mut last_request,
                    26,
                    &mut more,
                    &copies,
                    &mut budget
                )
                .unwrap()
        );
        assert_eq!(less.page_anchors[1].index, 27);
        assert_eq!(more.page_anchors[1].index, 26);
        assert_eq!(follower.owner().tip().chainwork, 0);
        follower.follow(&[&less_branch, &more_branch], []).unwrap();
        compare(follower.owner(), &fast);
        drop(follower);
        compare(archive("heavier", true).owner(), &fast);
        assert_eq!(quota.reserved(), 0);
        println!("Checked work 62 at height 28 selected over work 55 at height 30");

        let mut follower = archive("finality", false);
        let mut wire = Direct::new(&hello, &fast_owners, [28; 32]);
        let mut evidence_owner = Owners::new(hello.route.genesis);
        let proof = [2, 0]; // A transport-authenticated incomplete filing.
        let mut hasher = nacre_p2p::gossip::transport_hasher(70).unwrap();
        hasher.update(&proof);
        let id = hasher.finalize();
        evidence_owner.raw.insert((70, id), proof.to_vec());
        let inv = Inv {
            net: hello.route.net,
            kind: 70,
            id,
            length: proof.len() as u64,
        };
        let mut evidence_wire = Direct::new(&hello, &evidence_owner, [28; 32]);
        let peer = evidence_wire.pin();
        let mut proof_budget = ample().fetch;
        for (height, pinned) in [(24, 0), (25, 1), (26, 2)] {
            wire.visible_height = height;
            let mut branch = follower.branch(wire.pin()).unwrap();
            assert!(
                !follower
                    .stage_page(
                        &mut branch,
                        &mut last_request,
                        128,
                        &mut wire,
                        &copies,
                        &mut budget
                    )
                    .unwrap()
            );
            if height == 25 {
                let proof = copies
                    .evidence(
                        &mut evidence_wire,
                        peer,
                        &mut last_request,
                        &mut proof_budget,
                        inv,
                    )
                    .unwrap();
                assert!(matches!(
                    follower.follow(&[&branch], [proof.filing()]),
                    Err(Error::Archive(Failure::Encoding(_)))
                ));
                assert_eq!(follower.owner().checkpoint(), (0, hello.route.genesis));
                assert_eq!(follower.owner().tip().release.point.height, 24);
            }
            follower.follow(&[&branch], []).unwrap();
            assert_eq!(
                follower.owner().checkpoint(),
                (pinned, fast_owners.ids[pinned as usize])
            );
            assert_eq!(follower.owner().tip().release.point.height, height);
        }
        println!("Finality h+23/24/25 pinned heights 0/1/2");

        // A peer branch forking at the published interior block 24 is
        // assembled from that block's prefix and compared by work: a fork
        // may replace all descendants of the checkpoint. Each one comes
        // from its own publisher of the shared prefix.
        let fork_at_24 = |name, payout: Hash, blocks: u64| {
            let mut publisher = open(name);
            for &id in &fast_owners.ids[1..=24] {
                let header = BlockHeader::decode_exact(&fast_owners.raw[&(5, id)]).unwrap();
                publisher
                    .stage(BlockInput {
                        header: fast_owners.raw[&(5, id)].clone(),
                        body: fast_owners.raw[&(6, header.body_id)].clone(),
                        payloads: BTreeMap::new(),
                    })
                    .unwrap();
            }
            publisher.follow([]).unwrap();
            let mut owners = Owners {
                ids: fast_owners.ids[..=24].to_vec(),
                raw: BTreeMap::new(),
            };
            for height in 25..25 + blocks {
                owners.append(&extend(&mut publisher, payout, time(height, 300_000)));
            }
            owners
        };
        let lighter = fork_at_24("lighter", [34; 32], 1);
        let heavier = fork_at_24("interior", [33; 32], 3);
        let fork_lengths = |context, id| {
            lighter
                .length(context, id)
                .or_else(|| heavier.length(context, id))
        };
        let fork_copies = Copies {
            quota: quota.clone(),
            directory,
            owner_length: &fork_lengths,
        };
        let mut stage_fork = |owners: &Owners, key: u8| {
            let mut wire = Direct::new(&hello, owners, [key; 32]);
            let mut branch = follower.branch(wire.pin()).unwrap();
            let more = follower
                .stage_page(
                    &mut branch,
                    &mut last_request,
                    128,
                    &mut wire,
                    &fork_copies,
                    &mut budget,
                )
                .unwrap();
            assert!(!more);
            assert!(wire.fetches > 0);
            let switch = follower.follow(&[&branch], []).unwrap();
            let owner = follower.owner();
            assert!(owners.ids[25..].iter().all(|&id| owner.staged(id)));
            (switch, owner.tip().release, owner.checkpoint())
        };
        // One block at 25 weighs less than the selected 25 and 26: checked
        // and kept, not selected.
        let (_, tip, checkpoint) = stage_fork(&lighter, 34);
        assert_eq!(tip.block_id, fast_owners.ids[26]);
        assert_eq!(checkpoint, (2, fast_owners.ids[2]));
        // Three blocks from 24 replace 25 and 26.
        let (switch, tip, checkpoint) = stage_fork(&heavier, 33);
        assert_eq!(switch.common_height, 24);
        // Detached from the old tip down.
        assert_eq!(switch.detach, [fast_owners.ids[26], fast_owners.ids[25]]);
        assert_eq!(switch.attach, heavier.ids[25..=27]);
        assert_eq!(tip.block_id, heavier.ids[27]);
        assert_eq!(tip.point.height, 27);
        assert_eq!(checkpoint, (3, fast_owners.ids[3]));
        println!("Interior parent at height 24: lighter fork kept, heavier fork selected at 27");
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

    fn probe_budgets(
        archive: &mut Archive<Source<'_>>,
        hello: &Hello,
        owner: &Owners,
        directory: &Path,
    ) {
        let quota = Arc::new(StagingQuota::new(directory.to_path_buf(), 591).unwrap());
        let copies = Copies {
            quota: quota.clone(),
            directory,
            owner_length: &|c, id| owner.length(c, id),
        };
        let mut requests = 0;
        for (resource, demand) in [
            ("anchors", 1),
            ("block checks", 1),
            ("package read bytes", 600),
            ("package retained bytes", 598),
            ("package scratch bytes", 7),
            ("fetch parts", 2),
            ("requested bytes", 598),
            ("pending part bytes", 591),
            ("owner copy bytes", 591),
        ] {
            for available in [demand - 1, demand, demand + 1] {
                let mut wire = Direct::new(hello, owner, [17; 32]);
                let mut branch = archive.branch(wire.pin()).unwrap();
                let mut budget = ample();
                match resource {
                    "anchors" => budget.anchors = available as usize,
                    "block checks" => budget.blocks = available,
                    "package read bytes" => budget.read_bytes = available,
                    "package retained bytes" => budget.retained_bytes = available,
                    "package scratch bytes" => budget.scratch_bytes = available,
                    "fetch parts" => budget.fetch.parts = available,
                    "requested bytes" => budget.fetch.requested_bytes = available,
                    "pending part bytes" => budget.fetch.pending_bytes = available,
                    "owner copy bytes" => budget.fetch.owner_bytes = available,
                    _ => unreachable!(),
                }
                let outcome = archive.stage_page(
                    &mut branch,
                    &mut requests,
                    1,
                    &mut wire,
                    &copies,
                    &mut budget,
                );
                if available < demand {
                    match outcome {
                        Err(Error::Capacity(observed)) => {
                            assert_eq!(
                                observed,
                                if resource == "anchors" {
                                    "checked anchors"
                                } else {
                                    resource
                                }
                            );
                        }
                        Err(Error::Archive(Failure::StagingCapacity(observed))) => {
                            assert_eq!(observed, resource)
                        }
                        _ => panic!(
                            "{resource} allowance {available}, expected capacity: {outcome:?}"
                        ),
                    }
                } else {
                    assert!(
                        matches!(outcome, Ok(false)),
                        "{resource} allowance {available}: {outcome:?}"
                    );
                    assert_eq!(wire.fetches, 2);
                }
                assert_eq!(quota.reserved(), 0);
                assert_eq!(archive.owner().checkpoint(), (0, hello.route.genesis));
            }
        }
        drop(copies);
        drop(quota);
        for bytes in [590, 591, 592] {
            let quota = Arc::new(StagingQuota::new(directory.to_path_buf(), bytes).unwrap());
            let copies = Copies {
                quota: quota.clone(),
                directory,
                owner_length: &|c, id| owner.length(c, id),
            };
            let mut wire = Direct::new(hello, owner, [17; 32]);
            let mut branch = archive.branch(wire.pin()).unwrap();
            let outcome = archive.stage_page(
                &mut branch,
                &mut requests,
                1,
                &mut wire,
                &copies,
                &mut ample(),
            );
            if bytes == 590 {
                assert!(
                    matches!(outcome, Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock)
                );
                assert_eq!(wire.fetches, 0);
            } else {
                assert!(matches!(outcome, Ok(false)));
            }
            assert_eq!(quota.reserved(), 0);
        }
    }

    pub(super) fn run() {
        let repository = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let definition = Definition::load(repository);
        let hello = definition.hello();
        locator_bounds(&hello);
        exchange_bounds(&hello);
        let root = Directory::new();
        let mut a = definition.publisher(&root.0.join("publisher-a"));
        let mut b = definition.publisher(&root.0.join("publisher-b"));
        let first = definition.checked.bundle.genesis.time_ms + 600_000;
        let a_input = extend(&mut a, [23; 32], first);
        let b_input = extend(&mut b, [24; 32], first);
        let mut a_wire = Owners::new(hello.route.genesis);
        let mut b_wire = Owners::new(hello.route.genesis);
        a_wire.append(&a_input);
        b_wire.append(&b_input);
        let staging = root.0.join("staging");
        fs::DirBuilder::new().mode(0o700).create(&staging).unwrap();
        exercise_publication(
            &definition,
            &hello,
            &root.0,
            &staging,
            &mut a,
            &mut b,
            &mut a_wire,
            &mut b_wire,
        );
        multipart(&hello, &staging);
        if a.tip().release.point.height == 1 {
            a_wire.append(&extend(&mut a, [23; 32], first + 600_000));
        }
        resume_and_disagree(&definition, &hello, &root.0, &staging, &a_wire, &b_wire);
        retarget_and_finality(repository, &definition, &root.0, &staging);
        eprintln!("Local replay, budgets, locator and cold archive checks passed");
        live_pair(repository, &definition, &hello, &root.0, &a, &a_wire);
    }

    #[allow(clippy::too_many_arguments)]
    fn exercise_publication<'a>(
        definition: &Definition,
        hello: &Hello,
        root: &Path,
        directory: &Path,
        a: &mut Coordinator<Source<'a>>,
        b: &mut Coordinator<Source<'a>>,
        a_wire: &mut Owners,
        b_wire: &mut Owners,
    ) {
        let path = root.join("follower");
        let mut follower = definition.follower(&path, false);
        probe_budgets(&mut follower, hello, a_wire, directory);

        let quota =
            Arc::new(StagingQuota::new(directory.to_path_buf(), PART_BYTES as u64).unwrap());
        let copies = Copies {
            quota: quota.clone(),
            directory,
            owner_length: &|_, _| None,
        };
        let mut budget = ample();
        let mut first = Direct::new(hello, a_wire, [17; 32]);
        let mut second = Direct::new(hello, b_wire, [18; 32]);
        let mut current = follower.branch(first.pin()).unwrap();
        let mut alternate = follower.branch(second.pin()).unwrap();
        let mut requests = 0;
        first.advance_generation = true;
        assert!(matches!(
            follower.stage_page(
                &mut current,
                &mut requests,
                1,
                &mut first,
                &copies,
                &mut budget
            ),
            Err(Error::Generation)
        ));
        assert_eq!(first.fetches, 0);
        first.advance_generation = false;
        current = follower.branch(first.pin()).unwrap();

        // A stale request and a no-common reply cannot schedule work.
        first.page = Some(Page {
            request: requests,
            common: None,
            entries: Points::new(vec![]).unwrap(),
            more: false,
        });
        assert!(matches!(
            follower.stage_page(
                &mut current,
                &mut requests,
                1,
                &mut first,
                &copies,
                &mut budget
            ),
            Err(Error::Protocol(_))
        ));
        first.page = Some(Page {
            request: requests + 1,
            common: None,
            entries: Points::new(vec![]).unwrap(),
            more: false,
        });
        assert!(matches!(
            follower.stage_page(
                &mut current,
                &mut requests,
                1,
                &mut first,
                &copies,
                &mut budget
            ),
            Err(Error::Missing)
        ));
        assert_eq!(first.fetches, 0);
        let mut exhausted = u64::MAX;
        assert!(matches!(
            follower.stage_page(
                &mut current,
                &mut exhausted,
                1,
                &mut first,
                &copies,
                &mut budget
            ),
            Err(Error::Capacity("request numbers"))
        ));

        let mut bad = Owners::new(hello.route.genesis);
        let mut bad_input = a.read(Select::Head).unwrap().inputs().unwrap().clone();
        let mut bad_header = BlockHeader::decode_exact(&bad_input.header).unwrap();
        bad_header.work += 1;
        bad_input.header = bad_header.encode_to_vec();
        bad.append(&bad_input);
        let mut bad_wire = Direct::new(hello, &bad, [19; 32]);
        let mut rejected = follower.branch(bad_wire.pin()).unwrap();
        bad_wire.missing = Some(6);
        let checks = budget.blocks;
        assert!(matches!(
            follower.stage_page(
                &mut rejected,
                &mut requests,
                1,
                &mut bad_wire,
                &copies,
                &mut budget
            ),
            Err(Error::Missing)
        ));
        assert_eq!(budget.blocks, checks);
        bad_wire.missing = None;
        bad_wire.bad_copy = true;
        assert!(
            matches!(follower.stage_page(&mut rejected, &mut requests, 1, &mut bad_wire, &copies, &mut budget), Err(Error::WrongCopy { kind: 5, id }) if id == bad_header.id())
        );
        assert_eq!(bad_wire.wrong_copies, 1);
        assert_eq!(budget.blocks, checks);
        bad_wire.bad_copy = false;
        let invalid = follower.stage_page(
            &mut rejected,
            &mut requests,
            1,
            &mut bad_wire,
            &copies,
            &mut budget,
        );
        assert!(
            matches!(
                invalid,
                Err(Error::Archive(Failure::Encoding(
                    nacre_codec::Error::InvalidValue("block difficulty")
                )))
            ),
            "authenticated wrong expected work: {invalid:?}"
        );
        assert_eq!(bad_wire.wrong_copies, 1);

        assert!(
            !follower
                .stage_page(
                    &mut current,
                    &mut requests,
                    1,
                    &mut first,
                    &copies,
                    &mut budget
                )
                .unwrap()
        );
        assert!(
            !follower
                .stage_page(
                    &mut alternate,
                    &mut requests,
                    1,
                    &mut second,
                    &copies,
                    &mut budget
                )
                .unwrap()
        );
        assert_eq!(follower.owner().tip().chainwork, 0);
        assert_eq!(follower.owner().checkpoint(), (0, hello.route.genesis));
        assert_eq!(quota.reserved(), 0);
        follower
            .follow(&[&current, &alternate, &rejected], [])
            .unwrap();
        assert_eq!(a.tip().chainwork, b.tip().chainwork);
        let a_wins = a.tip().release.block_id < b.tip().release.block_id;
        compare(follower.owner(), if a_wins { a } else { b });
        let checkpoint = follower.owner().export_checkpoint().unwrap();
        assert_eq!((checkpoint.height, checkpoint.lookback_start), (0, 0));
        let old_tip = follower.owner().tip().release.block_id;

        let generation = if a_wins {
            second.generation
        } else {
            first.generation
        };
        let (replacement, owners, candidate, payout, remote) = if a_wins {
            (b, b_wire, &mut alternate, [24; 32], [18; 32])
        } else {
            (a, a_wire, &mut current, [23; 32], [17; 32])
        };
        let next = definition.checked.bundle.genesis.time_ms + 1_200_000;
        owners.append(&extend(replacement, payout, next));
        let mut wire = Direct::new(hello, owners, remote);
        wire.generation = generation;
        follower.resume(candidate).unwrap();
        assert!(
            !follower
                .stage_page(candidate, &mut requests, 1, &mut wire, &copies, &mut budget)
                .unwrap()
        );
        assert_eq!(wire.page_anchors[0].index, 1);
        assert_eq!(follower.owner().tip().release.block_id, old_tip);
        let switched = follower.follow(&[candidate], []).unwrap();
        assert_eq!(switched.common_height, 0);
        assert_eq!(switched.detach, [old_tip]);
        assert_eq!(switched.attach, owners.ids[1..]);
        compare(follower.owner(), replacement);
        assert!(matches!(
            follower.resume(candidate),
            Err(Error::Archive(Failure::WrongBranch))
        ));
        drop(follower);
        compare(definition.follower(&path, true).owner(), replacement);
    }

    fn live_pair(
        repository: &Path,
        definition: &Definition,
        hello: &Hello,
        root: &Path,
        publisher: &Coordinator<Source<'_>>,
        owners: &Owners,
    ) {
        if let Err(error) = preflight(root) {
            if error.kind() == io::ErrorKind::PermissionDenied
                && env::var_os("NACRE_TEST_ALLOW_BIND_SKIP").is_some_and(|value| value == "1")
            {
                eprintln!("Live private pair unavailable: {error}");
                return;
            }
            panic!("Private pair preflight failed: {error}");
        }
        let sidecar = repository.join("sidecar");
        let (bare, script) = stage_runtime(root, &sidecar);
        let [source_sidecar, target_sidecar, target_archive, staging] =
            ["sa", "sb", "live-follower", "live-staging"].map(|name| {
                let path = root.join(name);
                fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
                path
            });
        let (mut seed, [a, b], bootstrap) = Seed::start(
            &bare,
            script.parent().unwrap(),
            [&source_sidecar, &target_sidecar],
        );
        let principals = [[21; 32], [22; 32]];
        let stores = [
            (&source_sidecar, principals[0], node::StoreRole::Sidecar),
            (
                &root.join("publisher-a"),
                principals[0],
                node::StoreRole::Archive,
            ),
            (&target_sidecar, principals[1], node::StoreRole::Sidecar),
            (&target_archive, principals[1], node::StoreRole::Archive),
        ]
        .map(|(path, principal, role)| node::Store::pin(path, principal, role).unwrap());
        let domain = node::CheckedDomain::from_definition(
            &definition.checked.bundle.genesis,
            &definition.checked.history,
            node::Split::Accept,
        )
        .unwrap();
        let mut follower = definition.follower(&target_archive, false);
        assert_eq!(follower.owner().tip().release.point.height, 0);
        let [source, target] = [&a, &b];
        let pair = node::Pair {
            definition: &domain,
            bare: &bare,
            script: &script,
            hosts: std::array::from_fn(|i| {
                let identity = [source, target][i];
                let remote = [target, source][i];
                node::Host {
                    principal: principals[i],
                    sidecar: &stores[i * 2],
                    archive: &stores[i * 2 + 1],
                    noise: identity.noise,
                    intercom: identity.intercom,
                    remote_noise: &remote.noise,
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
        let plan = pair.prepare(&capacity).unwrap();
        assert_eq!(plan.archives(), [stores[1].path(), stores[3].path()]);
        assert_eq!(&plan.sidecars()[0].domains, std::slice::from_ref(hello));
        let running = plan.launch().expect("launch two supervised Bare children");
        let [source_car, target_car] = running.sidecars();
        ack(target_car, CoreMessage::AddPeer { key: source.noise });
        let remote = await_hello(target_car, source.noise, hello.route);
        assert_eq!(&remote, hello);
        assert_eq!(&await_hello(source_car, target.noise, hello.route), hello);
        let peer = Peer::new(
            hello,
            &remote.encode_to_vec(),
            source.noise,
            target_car.generation(),
        )
        .unwrap();
        let quota = Arc::new(StagingQuota::new(staging.clone(), PART_BYTES as u64).unwrap());
        let copies = Copies {
            quota: quota.clone(),
            directory: &staging,
            owner_length: &|_, _| None,
        };
        let mut budget = ample();
        let mut branch = follower.branch(peer).unwrap();
        let mut requests = 0;
        let read = publisher.read(Select::Head).unwrap();
        let blocks = owners.ids.len();
        // Every empty block has the same body bytes and so the same body ID.
        // The assembler requests a body right after its block's header, so a
        // body request belongs to the most recently requested header.
        let bodies = (1..blocks as u64)
            .map(|height| {
                let pin = publisher.read(Select::Height(height)).unwrap();
                pin.header().unwrap().body_id
            })
            .collect::<Vec<_>>();
        let generation = source_car.generation();
        // Header and body requests served for each height.
        let served = std::cell::RefCell::new(vec![[0; 2]; blocks]);
        let mut header_height = None;
        let mut pump = || {
            assert_eq!(generation, source_car.generation(), "publisher generation");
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
                    let page = sync::reply(&read, route, &query)?;
                    ack(
                        source_car,
                        CoreMessage::SendControl {
                            route,
                            peer,
                            packet: Control::Page(page),
                        },
                    );
                }
                SidecarMessage::ServeRequest {
                    route, peer, get, ..
                } => {
                    assert_eq!((route, peer), (hello.route, target.noise));
                    assert_eq!(get.offset, 0);
                    let mut served = served.borrow_mut();
                    let mut withhold = None;
                    match get.kind {
                        5 => {
                            let height = owners.ids.iter().position(|id| *id == get.id);
                            let height = height.expect("published header");
                            header_height = Some(height);
                            served[height][0] += 1;
                        }
                        6 => {
                            let height = header_height.expect("body after its header");
                            assert_eq!(get.id, bodies[height - 1]);
                            served[height][1] += 1;
                            // Withhold only the first request for the oldest body.
                            if height == 1 && served[1][1] == 1 {
                                withhold = Some(get.kind);
                            }
                        }
                        kind => panic!("unexpected owner copy kind {kind}"),
                    }
                    source_car.serve(&received, owners.data(get, withhold))?;
                }
                SidecarMessage::PeerEvent { .. } | SidecarMessage::Log { .. } => {}
                unexpected => panic!("unexpected publisher event {unexpected:?}"),
            }
            Ok(())
        };
        let mut wire = SidecarWire {
            sidecar: target_car,
            timeout: WAIT,
            pump: Some(&mut pump),
        };
        let first = Instant::now();
        let admitted = budget.blocks;
        assert!(matches!(
            follower.stage_page(
                &mut branch,
                &mut requests,
                1,
                &mut wire,
                &copies,
                &mut budget
            ),
            Err(Error::Missing)
        ));
        let missing_elapsed = first.elapsed();
        let mut expected = vec![[0; 2]; blocks];
        expected[1] = [1, 1];
        assert_eq!(*served.borrow(), expected, "stops at the oldest body");
        assert_eq!(budget.blocks, admitted);
        assert_eq!(follower.owner().checkpoint(), (0, hello.route.genesis));
        assert_eq!(follower.owner().tip().chainwork, 0);
        assert_eq!(quota.reserved(), 0);
        let retry = Instant::now();
        while follower
            .stage_page(
                &mut branch,
                &mut requests,
                1,
                &mut wire,
                &copies,
                &mut budget,
            )
            .expect("checked archive transferred over the live pair")
        {}
        let retry_elapsed = retry.elapsed();
        // The retry requests the oldest header and body once more, and each
        // later block's header and body once.
        expected.fill([1, 1]);
        expected[0] = [0, 0];
        expected[1] = [2, 2];
        assert_eq!(*served.borrow(), expected, "requests by height");

        assert_eq!(follower.owner().tip().chainwork, 0);
        assert_eq!(follower.owner().checkpoint(), (0, hello.route.genesis));
        let publish = Instant::now();
        follower.follow(&[&branch], []).unwrap();
        let publish_elapsed = publish.elapsed();
        compare(follower.owner(), publisher);
        assert_eq!(quota.reserved(), 0);
        running.shutdown().expect("reap both Bare supervisors");
        assert_eq!(capacity.used(), node::Resources::default());
        seed.stop();
        drop(follower);
        let reopen = Instant::now();
        compare(
            definition.follower(&target_archive, true).owner(),
            publisher,
        );
        println!(
            "Private pair missing oldest range {missing_elapsed:?}, retry {retry_elapsed:?}, publication {publish_elapsed:?}, reopened comparison {:?}",
            reopen.elapsed()
        );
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

    fn preflight(root: &Path) -> io::Result<()> {
        UdpSocket::bind("127.0.0.1:0").map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("private sync loopback UDP bind: {error}"),
            )
        })?;
        let probe = root.join("probe.sock");
        drop(UnixListener::bind(&probe).map_err(|error| {
            io::Error::new(error.kind(), format!("private sync Unix IPC bind: {error}"))
        })?);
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
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "loopback isolation check unavailable on this Unix",
        ));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok(())
    }
}
