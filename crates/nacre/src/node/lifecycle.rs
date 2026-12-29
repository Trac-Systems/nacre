//! Private foreground archive start and status on the joined definition.
//!
//! The typed `node start` arm, the raw definition loader and the typed
//! inventory open one checked archive on an approved root. The startup
//! envelope and the authorized listener reads must agree over real loopback
//! TCP and Unix listeners. Launch stays inside this harness. Home router mode
//! (spec 11 §7) is deferred.

#[path = ""]
pub(crate) mod tests {
    use std::{
        ffi::OsString,
        fs::{self, DirBuilder, OpenOptions},
        io::{self, Write},
        num::{NonZeroU64, NonZeroUsize},
        os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt},
        path::{Path, PathBuf},
        process::ExitCode,
        time::{Duration, Instant},
    };

    use nacre_codec::{Decode, Encode, List};
    use nacre_exam::{ObjectKey, ObjectKind};
    use nacre_host::{Budget, Capacity, publish::StorageCharge};
    use nacre_order::{BlockHistory, OrderParameters, node::Check};
    use nacre_rules::{ARTIFACTS, FORMAT_VERSIONS, Genesis, ParameterTable};
    use nacre_text::Tokenizer;

    use crate::{
        failure::Failure,
        genesis,
        local::{
            cli::private_archive as cli,
            manifest::schema::Code,
            objects::DiskCatalog,
            roots::{Root, tests::TestTree},
        },
        node::{self, CheckedDomain, Host, Pair, Resources, Split, Store, StoreRole},
        sync::{Error as SyncError, Peer},
    };

    #[allow(
        dead_code,
        reason = "The shared reference fixture supplies additional profiles"
    )]
    #[allow(
        clippy::duplicate_mod,
        reason = "The cold archive's copy is private and the shared fixture owns no tests"
    )]
    #[path = "../../tests/support/pilot_definition.rs"]
    mod definition_fixture;

    // Disposable public-format catalog. The cold archive owns the
    // review cases. These copies only build the staged inventory here.
    #[allow(dead_code, reason = "Only the packed catalog builder is used here")]
    #[allow(clippy::duplicate_mod, reason = "The cold archive's copy is private")]
    #[path = "../catalog/build.rs"]
    mod build;
    #[allow(dead_code, reason = "Only the packed catalog builder is used here")]
    #[allow(clippy::duplicate_mod, reason = "The cold archive's copy is private")]
    #[path = "../catalog.rs"]
    mod catalog;
    #[allow(dead_code, reason = "Only the packed catalog builder is used here")]
    #[allow(clippy::duplicate_mod, reason = "The cold archive's copy is private")]
    #[path = "../../tests/support/pilot_catalog.rs"]
    mod catalog_fixture;
    #[allow(dead_code, reason = "Only the packed catalog builder is used here")]
    #[allow(clippy::duplicate_mod, reason = "The cold archive's copy is private")]
    #[path = "../catalog/prefixes.rs"]
    mod prefixes;

    /// Fixture block times advance 600 s per height from this genesis time.
    pub(crate) const GENESIS_TIME_MS: u64 = definition_fixture::TIME;

    /// The catalog builder's own spill cases expect this helper beside it.
    struct Scratch(
        PathBuf,
        #[allow(dead_code, reason = "Removes the tree")] TestTree,
    );

    impl Scratch {
        fn new() -> Self {
            let tree = TestTree::new();
            Self(tree.0.clone(), tree)
        }

        fn file(&self, name: &str) -> fs::File {
            fs::File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(self.0.join(name))
                .unwrap()
        }
    }

    /// Raw definition members and the typed inventory objects to stage.
    pub(crate) struct Inputs {
        fixture: definition_fixture::Fixture,
        objects: Vec<(ObjectKey, Vec<u8>)>,
    }

    impl Inputs {
        /// The public-format catalog under the definition that pins it.
        pub(crate) fn public(d3: &Path) -> Self {
            let tokenizer = Tokenizer::load(d3).unwrap();
            let catalog = catalog_fixture::packed(&tokenizer, None);
            let key = |kind, id| ObjectKey::new(kind, id);
            let pool = key(ObjectKind::Pool, catalog.commitments.pool());
            let suites = key(ObjectKind::Suites, catalog.commitments.guards());
            let fixture = definition_fixture::Fixture::with_catalog(
                nacre_model::Profile::NacreTiny,
                &catalog.objects[&pool],
                &catalog.objects[&suites],
            );
            Self {
                fixture,
                objects: catalog.objects.into_iter().collect(),
            }
        }

        /// The replay convention: the trace genesis catalog, whose Sources
        /// all use `urn:t1:` and `t1-symbols-v1`, under the default pins.
        fn replay() -> Self {
            let fixture = definition_fixture::Fixture::new(nacre_model::Profile::NacreTiny);
            let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let traces = nacre_replay::fixture_genesis_objects(repo).unwrap();
            let mut objects = Vec::new();
            for record in traces.records() {
                let kind = match record.kind() {
                    "Blob" => ObjectKind::Blob,
                    "Source" => ObjectKind::Source,
                    "Document" => ObjectKind::Document,
                    "Problem" => ObjectKind::Problem,
                    "Shard" => ObjectKind::Shard,
                    "Suites" => ObjectKind::Suites,
                    "Pool" => ObjectKind::Pool,
                    _ => continue,
                };
                let key = ObjectKey::from_wire(kind, record.wire());
                assert_eq!(key.id, record.id());
                objects.push((key, record.wire().to_vec()));
            }
            Self { fixture, objects }
        }

        fn wire(&self, kind: ObjectKind) -> &[u8] {
            let mut matches = self.objects.iter().filter(|(key, _)| key.kind == kind);
            let (_, wire) = matches.next().unwrap();
            assert!(matches.next().is_none());
            wire
        }
    }

    pub(crate) struct Approved {
        pub(crate) path: PathBuf,
        pub(crate) config: Root,
        pub(crate) config_path: PathBuf,
        pub(crate) tree: TestTree,
    }

    impl Approved {
        pub(crate) fn new() -> Self {
            let tree = TestTree::new();
            let path = directory(&tree.0, "data");
            let config_path = directory(&tree.0, "config");
            let policy = serde_json::json!({"version":1,"data":path});
            private_file(&config_path.join("approvals.json"), &policy);
            Self {
                path,
                config: Root::test_approved(&config_path),
                config_path,
                tree,
            }
        }

        pub(crate) fn preflight(
            &self,
            options: &[&str],
            open: impl FnOnce(cli::Approved<'_>) -> Result<(), Failure>,
        ) -> Result<ExitCode, Failure> {
            let mut args = ["node", "start", "--data"].map(OsString::from).to_vec();
            args.push(self.path.as_os_str().to_owned());
            args.extend(options.iter().map(OsString::from));
            cli::preflight(&args, &self.config, open)
        }

        /// Check the staged raw definition with the raw loader, then open the
        /// archive under the writer lock that the typed arm took.
        pub(crate) fn open(
            &self,
            options: &[&str],
            inputs: &Inputs,
        ) -> Result<cli::Opened, Failure> {
            let mut opened = None;
            self.preflight(options, |approved| {
                assert_eq!(approved.path, self.path);
                let checked = check_definition(approved.path, approved.data, inputs)
                    .expect("definition must pass before private startup");
                assert_eq!(
                    checked.bundle.genesis.network.id(),
                    definition_fixture::NETWORK
                );
                opened = Some(cli::open(approved, &checked)?);
                Ok(())
            })?;
            Ok(opened.expect("the start arm ran its callback"))
        }

        /// Local admission reads the grants for the checked domain first, then
        /// one on another network that the node must not serve.
        pub(crate) fn grant(&self, at: nacre_order::node::At, operations: &[&str]) {
            let grants = [at.network, at.network + 1].map(|network| {
                serde_json::json!({
                    "client":"cli","principal":"operator","network":network,
                    "fork":at.fork,"operations":operations,
                })
            });
            let grants = serde_json::json!({"version":1,"grants":grants});
            private_file(
                &self.config_path.join("cli.json"),
                &serde_json::json!({
                    "version":1,"principal":"operator","network":at.network,"fork":at.fork,
                }),
            );
            private_file(&self.config_path.join("grants.json"), &grants);
        }
    }

    pub(crate) fn private_file(path: &Path, value: &serde_json::Value) {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(&serde_json::to_vec(value).unwrap())
            .unwrap();
    }

    pub(crate) fn directory(parent: &Path, name: &str) -> PathBuf {
        let path = parent.join(name);
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }

    fn preflight_controls(approved: &Approved) {
        for (options, kind, check) in [
            (&[][..], "full", Check::Sample),
            (&["--kind", "archive"][..], "archive", Check::Sample),
            (
                &["--kind", "archive", "--check", "all"][..],
                "archive",
                Check::All,
            ),
        ] {
            let exit = approved
                .preflight(options, |selected| {
                    assert_eq!(selected.path, approved.path);
                    assert_eq!(selected.kind, kind);
                    assert!(selected.check == check);
                    let busy = approved
                        .preflight(options, |_| {
                            panic!("second writer reached the private opener")
                        })
                        .unwrap_err();
                    assert_eq!(busy.details().1, Code::Busy);
                    Ok(())
                })
                .unwrap();
            assert_eq!(exit, ExitCode::SUCCESS);
        }
        let path = approved.path.to_str().unwrap();
        let cases = [
            (
                &["--kind", "archive", "--kind", "archive"][..],
                Code::InvalidArgument,
            ),
            (
                &["--check", "all", "--check", "all"][..],
                Code::InvalidArgument,
            ),
            (&["--data", path][..], Code::InvalidArgument),
            (&["--unknown"][..], Code::InvalidArgument),
            (&["--kind", "unknown"][..], Code::InvalidArgument),
            (
                &["--kind", "sampler", "--check", "all"][..],
                Code::InvalidArgument,
            ),
            (&["--kind", "light"][..], Code::Unsupported),
            (&["--kind", "sampler"][..], Code::Unsupported),
            (&["--relay"][..], Code::Unsupported),
            (&["--home-router"][..], Code::Unsupported),
        ];
        for (options, expected) in cases {
            let error = approved
                .preflight(options, |_| {
                    panic!("refused flags reached the private opener")
                })
                .unwrap_err();
            assert_eq!(error.details().1, expected, "{options:?}");
        }
        assert!(!approved.path.join("chain").exists());
    }

    fn host_allowances(root: &Path) -> u16 {
        let fixture = definition_fixture::Fixture::new(nacre_model::Profile::NacreTiny);
        let reference = fixture.reference(definition_fixture::NETWORK, definition_fixture::TIME);
        let genesis = Genesis::decode_exact(&reference.genesis).unwrap();
        let history = BlockHistory::new(&genesis, &OrderParameters::private_tiny()).unwrap();
        let domain = CheckedDomain::from_definition(&genesis, &history, Split::Accept).unwrap();
        let stores = [
            ("seed-sidecar", [1; 32], StoreRole::Sidecar),
            ("seed-archive", [1; 32], StoreRole::Archive),
            ("node-sidecar", [2; 32], StoreRole::Sidecar),
            ("node-archive", [2; 32], StoreRole::Archive),
        ]
        .map(|(name, principal, role)| {
            Store::pin(&directory(root, name), principal, role).unwrap()
        });
        let bare = root.join("missing-bare");
        let script = root.join("missing-sidecar");
        let charge = StorageCharge {
            allocation_unit: NonZeroU64::new(4_096).unwrap(),
            allocation_units: 1,
            entries: 1,
        };
        let pair = || Pair {
            definition: &domain,
            bare: &bare,
            script: &script,
            hosts: std::array::from_fn(|i| Host {
                principal: [i as u8 + 1; 32],
                sidecar: &stores[i * 2],
                archive: &stores[i * 2 + 1],
                noise: [3 + i as u8; 32],
                intercom: [5 + i as u8; 32],
                remote_noise: if i == 0 { &[4; 32] } else { &[3; 32] },
                bootstrap: Some(vec!["127.0.0.1:49157".to_owned()]),
                kinds: List::new(Vec::new()).unwrap(),
                throughput: 1,
                pending_bytes: 1,
                sidecar_space: charge,
                archive_space: charge,
            }),
        };
        let slack = Resources {
            processes: u64::MAX,
            pending_bytes: u64::MAX,
            storage_bytes: u64::MAX,
            storage_entries: u64::MAX,
        };
        let ample = node::Capacity::new(slack);
        let bound = pair().bind().unwrap();
        let plan = bound.prepare(&ample).unwrap();
        let hello = &plan.sidecars()[0].domains[0];
        let raw = hello.encode_to_vec();
        let version = u16::from_le_bytes(raw[..2].try_into().unwrap());
        for generation in 0..=2 {
            let peer = Peer::new(hello, &raw, [4; 32], generation);
            assert_eq!(peer.is_ok(), generation != 0);
            if generation == 0 {
                assert!(matches!(peer, Err(SyncError::Generation)));
            }
        }
        let mut wrong = hello.clone();
        wrong.route.genesis[0] ^= 1;
        assert!(matches!(
            Peer::new(hello, &wrong.encode_to_vec(), [4; 32], 1),
            Err(SyncError::Protocol(_))
        ));
        let demand = plan.reserved();
        drop(plan);
        assert_eq!(demand.processes, 2);
        assert_eq!(demand.storage_bytes, 4 * charge.allocation_unit.get());
        assert_eq!(demand.storage_entries, 4);
        assert_eq!(ample.used(), Resources::default());
        let fields: [fn(&mut Resources) -> &mut u64; 4] = [
            |r| &mut r.processes,
            |r| &mut r.pending_bytes,
            |r| &mut r.storage_bytes,
            |r| &mut r.storage_entries,
        ];
        for field in fields {
            let required = *field(&mut { demand });
            for existing in [false, true] {
                for available in [required - 1, required, required + 1] {
                    let mut limits = slack;
                    *field(&mut limits) = available + if existing { required } else { 0 };
                    let capacity = node::Capacity::new(limits);
                    let first = existing.then(|| bound.prepare(&capacity).unwrap());
                    let second = bound.prepare(&capacity);
                    if available < required {
                        assert!(matches!(second, Err(node::Error::Capacity(_))));
                    } else {
                        assert_eq!(second.unwrap().reserved(), demand);
                    }
                    drop(first);
                    assert_eq!(capacity.used(), Resources::default());
                }
            }
        }
        let mut overflow = pair();
        overflow.hosts[0].archive_space.allocation_units = u64::MAX;
        assert!(matches!(overflow.bind(), Err(node::Error::Overflow)));
        let refused = bound.prepare(&ample).unwrap().launch();
        assert!(
            matches!(refused, Err(node::Error::Sidecar(error)) if error.kind() == io::ErrorKind::NotFound)
        );
        assert_eq!(ample.used(), Resources::default());
        version
    }

    /// Stage the raw definition members, the typed inventory and profile 0
    /// under the approved data root.
    pub(crate) fn stage(path: &Path, d3: &Path, inputs: &Inputs) {
        let raw = directory(path, "raw");
        let objects = directory(path, "objects");
        let tokenizer = directory(path, "tokenizer");
        for (&name, bytes) in &inputs.fixture.raw {
            match name {
                "pool.nbe" | "suites.nbe" => {
                    assert_eq!(bytes.as_slice(), inputs.wire(object_kind(name)));
                }
                _ => fs::write(raw.join(name), bytes).unwrap(),
            }
        }
        assert!(inputs.objects.len() > 2);
        for (key, wire) in &inputs.objects {
            assert_eq!(ObjectKey::from_wire(key.kind, wire), *key);
            fs::write(objects.join(DiskCatalog::relative_path(*key)), wire).unwrap();
        }
        for pin in ARTIFACTS {
            assert_eq!(
                fs::copy(d3.join(pin.name), tokenizer.join(pin.name)).unwrap(),
                pin.length
            );
        }
    }

    fn object_kind(name: &str) -> ObjectKind {
        if name == "pool.nbe" {
            ObjectKind::Pool
        } else {
            ObjectKind::Suites
        }
    }

    fn check_definition(
        path: &Path,
        data: &Root,
        inputs: &Inputs,
    ) -> Result<genesis::Checked, genesis::Error> {
        let fixture = &inputs.fixture;
        let reference = fixture.reference(definition_fixture::NETWORK, definition_fixture::TIME);
        let pins = reference.pins(fixture.profile);
        let documents = definition_fixture::files();
        let definition = definition_fixture::definition(fixture.profile, &documents);
        let raw = data.open_dir("raw")?;
        let objects = data.open_dir("objects")?;
        let [pool, suites] = ["pool.nbe", "suites.nbe"].map(|name| {
            DiskCatalog::relative_path(ObjectKey::from_wire(object_kind(name), &fixture.raw[name]))
        });
        let table = ParameterTable::private_tiny();
        assert_eq!(documents[0].version, FORMAT_VERSIONS[0]);
        assert_eq!(fixture.raw["parameters.nbe"], table.encode_to_vec());
        let host = Budget::new(|| {
            let available_bytes = nacre_host::available_memory()?;
            Ok(Capacity {
                parallelism: NonZeroUsize::MIN,
                available_bytes,
                byte_limit: available_bytes,
            })
        });
        let available = nacre_host::available_memory()?;
        genesis::verify(
            &definition,
            Some(&pins),
            |name| -> io::Result<_> {
                let file = match name {
                    "pool.nbe" => objects.open_read(&pool)?,
                    "suites.nbe" => objects.open_read(&suites)?,
                    _ => raw.open_read(name)?,
                };
                Ok((file.metadata()?.len(), file))
            },
            &path.join("tokenizer"),
            genesis::Bytes {
                input: available,
                scratch: available,
                output: available,
            },
            &host,
        )
    }

    /// Work VM readiness is live telemetry. Prepare the next key within a
    /// bound, then take the startup envelope that every reader must match.
    pub(crate) fn settle(opened: &mut cli::Opened) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(600);
        loop {
            opened.refresh().unwrap();
            let status: serde_json::Value = serde_json::from_slice(&opened.envelope).unwrap();
            if status["data"]["work"]["prepared"] == true || Instant::now() >= deadline {
                assert_eq!(status["data"]["work"]["prepared"], true, "{status}");
                return status;
            }
            let key = status["data"]["work"]["key"]
                .as_str()
                .expect("next work key");
            let key = blake3::Hash::from_hex(key).unwrap();
            nacre_rules::prepare_work(key.as_bytes());
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// One status read with the next key's light VM ready, as `settle`
    /// leaves it. Readiness is live telemetry of the process-wide light
    /// pool, and dataset work elsewhere in this process can evict the idle
    /// VM between two reads. Prepare the key again and reread within the
    /// same bound, so readiness never differs from the settled status.
    pub(crate) async fn ready<F>(mut read: impl FnMut() -> F) -> serde_json::Value
    where
        F: std::future::Future<Output = serde_json::Value>,
    {
        let deadline = Instant::now() + Duration::from_secs(600);
        loop {
            let status = read().await;
            let work = &status["data"]["work"];
            if work["prepared"] != false || Instant::now() >= deadline {
                return status;
            }
            let key = work["key"].as_str().expect("next work key");
            let key = blake3::Hash::from_hex(key).unwrap();
            nacre_rules::prepare_work(key.as_bytes());
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    pub(crate) fn hex(id: &[u8; 32]) -> String {
        blake3::Hash::from_bytes(*id).to_hex().to_string()
    }

    /// The checked genesis tip on a fresh archive: claimed, checked and
    /// finalized points are the same exact At, with no pending reason.
    fn assert_genesis(status: &serde_json::Value, opened: &cli::Opened, kind: &str, check: &str) {
        let data = &status["data"];
        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(opened.at.height, 0);
        assert_eq!(opened.at.block_id, opened.genesis);
        assert_eq!(opened.at.network, definition_fixture::NETWORK);
        let at = serde_json::json!({
            "network": opened.at.network,
            "fork": opened.at.fork,
            "height": "0",
            "block_id": hex(&opened.genesis),
        });
        for field in ["head", "verified", "finalized"] {
            for (name, value) in at.as_object().unwrap() {
                assert_eq!(data[field][name], *value, "{field}.{name}: {status}");
            }
        }
        assert_eq!(data["kind"], kind);
        assert_eq!(data["check"], check);
        assert_eq!(data["sync"], "genesis");
        assert_eq!(data["lag"], "0");
        assert_eq!(data["claimed_work"], data["verified_work"]);
        assert_eq!(data["improvements"], "0");
        assert_eq!(data["checkpoint"], serde_json::Value::Null);
        let skipped: &[&str] = if check == "sample" {
            &["all-item-score-audit"]
        } else {
            &[]
        };
        assert_eq!(data["skipped"], serde_json::json!(skipped));
        assert_eq!(data["work"]["key_height"], "0");
        assert_eq!(data["work"]["key"], hex(&opened.genesis));
        assert_eq!(data["work"]["trust"], "local replay");
        assert_eq!(data["sources"], serde_json::json!([]));
    }

    pub(crate) fn reply(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes).unwrap()
    }

    #[tokio::test]
    async fn private_start_requires_approval_and_single_writer() {
        let approved = Approved::new();
        preflight_controls(&approved);
        host_allowances(&approved.tree.0);
        assert!(matches!(
            cli::request(&approved.config, &approved.path).await,
            Err(Failure::DaemonUnavailable)
        ));
        let mut unapproved = Approved::new();
        unapproved.path = directory(&unapproved.tree.0, "different");
        let error = unapproved
            .preflight(&[], |_| panic!("unapproved root reached the opener"))
            .unwrap_err();
        assert_eq!(error.details().1, Code::PermissionDenied);
    }

    #[tokio::test]
    async fn pilot_lifecycle_checked_status() {
        let approved = Approved::new();
        preflight_controls(&approved);
        // 11 §2: a new genesis is a 10 prepared network, on Hello 7.
        assert_eq!(host_allowances(&approved.tree.0), 7);
        let d3 = PathBuf::from(
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned profile 0 directory"),
        );
        assert_eq!(Tokenizer::load(&d3).unwrap().id(), nacre_text::TOKENIZER_ID);
        let inputs = Inputs::public(&d3);
        stage(&approved.path, &d3, &inputs);

        // One writer from approval through the opened node.
        let archive = ["--kind", "archive", "--check", "all"];
        let mut opened = approved.open(&archive, &inputs).unwrap();
        let busy = approved
            .preflight(&archive, |_| {
                panic!("second writer reached the private opener")
            })
            .unwrap_err();
        assert_eq!(busy.details().1, Code::Busy);
        let status = settle(&mut opened);
        assert_genesis(&status, &opened, "archive", "all");
        let at = opened.at;
        approved.grant(at, &["node/start-info", "node/status"]);

        // Checked descendants around the pin: 23, 24 and 25 blocks. The
        // finalized point stays at genesis through the pin and then moves
        // to height 1. Every point is the checked tip, never a claim.
        let mut status = status;
        let mut work = Vec::new();
        for (count, height, finalized) in [(23, 23, 0), (1, 24, 0), (1, 25, 1)] {
            opened.extend(count, [0x73; 32]).unwrap();
            let next = settle(&mut opened);
            let data = &next["data"];
            for field in ["head", "verified"] {
                assert_eq!(data[field]["height"], height.to_string(), "{next}");
                assert_eq!(data[field]["network"], at.network);
                assert_eq!(data[field]["fork"], at.fork);
            }
            assert_eq!(data["head"], data["verified"]);
            assert_ne!(data["head"]["block_id"], hex(&at.block_id));
            assert_eq!(data["finalized"]["height"], finalized.to_string(), "{next}");
            if finalized == 0 {
                assert_eq!(data["finalized"]["block_id"], hex(&at.block_id));
            }
            assert_eq!(data["lag"], "0");
            assert_eq!(data["claimed_work"], data["verified_work"]);
            assert_eq!(data["kind"], "archive");
            assert_eq!(data["check"], "all");
            assert_eq!(data["skipped"], serde_json::json!([]));
            // The tiny profile keeps difficulty 8 through height 25.
            assert_eq!(data["work"]["difficulty"], "8");
            let claimed: u128 = data["claimed_work"].as_str().unwrap().parse().unwrap();
            work.push(claimed);
            status = next;
        }
        assert_eq!(work, [184, 192, 200]);

        // Real loopback TCP and Unix listeners through local admission.
        let serving = opened.serve().await.unwrap();
        assert!(serving.tcp_addr().ip().is_loopback());
        assert_ne!(serving.tcp_addr().port(), 0);
        assert_eq!(serving.unix(), approved.path.join("api.sock"));
        assert!(
            fs::symlink_metadata(serving.unix())
                .unwrap()
                .file_type()
                .is_socket()
        );
        let host = &serving;
        let read = |operation| async move { reply(&host.cli(operation).await.unwrap()) };
        let stable = crate::status::without_live_resources;
        assert_eq!(
            stable(&ready(|| read("node/status")).await),
            stable(&status)
        );
        assert_eq!(
            stable(&ready(|| read("node/start-info")).await),
            stable(&status)
        );
        let attach = serving.attach(&["node/status"], 60, |_| ()).await.unwrap();
        let handle = attach["data"]["handle"].as_str().unwrap();
        let tcp = |handle| async move { host.tcp(handle, "node/status").await.unwrap() };
        assert_eq!(stable(&ready(|| tcp(handle)).await), stable(&status));
        let denied = serving.tcp(handle, "node/start-info").await.unwrap();
        assert_eq!(denied["error"]["code"], "permission-denied");
        // Each host attach is bound to the host-selected subject, and that
        // subject to the checked domain. Another domain in the request is
        // not permitted. A selection on the other granted network is the
        // wrong branch.
        for (field, value) in [("network", at.network + 1), ("fork", at.fork + 1)] {
            let wrong = serving
                .attach(&["node/status"], 60, |body| body[field] = value.into())
                .await
                .unwrap();
            assert_eq!(
                wrong["error"]["code"], "permission-denied",
                "{field}: {wrong}"
            );
            assert!(wrong["data"]["handle"].is_null());
        }
        let selection = approved.config_path.join("cli.json");
        let selected = fs::read(&selection).unwrap();
        let mut other: serde_json::Value = serde_json::from_slice(&selected).unwrap();
        other["network"] = (at.network + 1).into();
        fs::write(&selection, serde_json::to_vec(&other).unwrap()).unwrap();
        let wrong = serving.attach(&["node/status"], 60, |_| ()).await.unwrap();
        assert_eq!(wrong["error"]["code"], "wrong-branch", "{wrong}");
        fs::write(&selection, selected).unwrap();
        // A one-second attachment is live, then expired at and after its end.
        let short = serving.attach(&["node/status"], 1, |_| ()).await.unwrap();
        let short = short["data"]["handle"].as_str().unwrap().to_owned();
        assert_eq!(
            stable(&ready(|| tcp(short.as_str())).await),
            stable(&status)
        );
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        for _ in 0..2 {
            let expired = serving.tcp(&short, "node/status").await.unwrap();
            assert_eq!(expired["error"]["code"], "unauthenticated", "{expired}");
        }
        assert_eq!(stable(&ready(|| tcp(handle)).await), stable(&status));
        let busy = approved
            .preflight(&archive, |_| panic!("second writer reached a served root"))
            .unwrap_err();
        assert_eq!(busy.details().1, Code::Busy);
        serving.stop().await.unwrap();
        assert!(matches!(
            cli::request(&approved.config, &approved.path).await,
            Err(Failure::DaemonUnavailable)
        ));

        // Restart on the recorded archive reproduces the checked status.
        let mut reopened = approved.open(&archive, &inputs).unwrap();
        assert_eq!(reopened.at.height, 25);
        assert_eq!(stable(&settle(&mut reopened)), stable(&status));
        drop(reopened);
        // The recorded check mode is never reported as another mode, and
        // the refusals leave the archive intact for the recorded mode.
        for options in [&[][..], &["--kind", "archive"][..]] {
            let Err(error) = approved.open(options, &inputs) else {
                panic!("{options:?} reopened an all-check archive");
            };
            assert_eq!(error.details().1, Code::Unverified, "{options:?}");
        }
        let mut reopened = approved.open(&archive, &inputs).unwrap();
        assert_eq!(stable(&settle(&mut reopened)), stable(&status));
        drop(reopened);

        // A fresh approved root opens with the full/sample defaults.
        let defaults = Approved::new();
        stage(&defaults.path, &d3, &inputs);
        let mut opened = defaults.open(&[], &inputs).unwrap();
        let status = settle(&mut opened);
        assert_genesis(&status, &opened, "full", "sample");
        assert_eq!(opened.at, at);
        drop(opened);

        // A fixture launch stops before any status: the replay catalog
        // passes the raw loader, but the opener refuses its Sources.
        let replay = Inputs::replay();
        let fixture = Approved::new();
        stage(&fixture.path, &d3, &replay);
        let Err(error) = fixture.open(&[], &replay) else {
            panic!("the replay catalog launched");
        };
        assert_eq!(error.details().1, Code::Unverified);
        assert!(!fixture.path.join("api.sock").exists());
    }
}
