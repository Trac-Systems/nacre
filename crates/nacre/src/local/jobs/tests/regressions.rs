use super::*;

struct FixtureRoot {
    _tree: TestTree,
    chain: PathBuf,
    data_path: PathBuf,
    data: Root,
    config: Root,
    net: Net,
    first: Hash,
    genesis: Hash,
}

impl FixtureRoot {
    fn open() -> (Self, Node) {
        let tree = TestTree::new();
        let chain = tree.0.join("chain");
        let mut node = open_node(&chain);
        let genesis = node.tip().release.block_id;
        let first = node.stage_fixture_payment(genesis, [1; 32]).unwrap();
        node.follow([]).unwrap();
        let at = node.read(Select::Head).unwrap().at();
        let net = Net::new(at.network, at.fork).unwrap();
        let data_path = tree.0.join("data");
        let config_path = tree.0.join("config");
        for path in [&data_path, &config_path] {
            DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let data = Root::approve_data(data_path.to_str().unwrap()).unwrap();
        let config = Root::test_approved(&config_path);
        private::replace(&config, POLICY_FILE, format!(
            r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{network},"fork":{fork},"operations":{ALICE_OPS}}},{{"principal":"bob","client":"cli","network":{network},"fork":{fork},"operations":{BOB_OPS}}}]}}"#,
            network = at.network,
            fork = at.fork,
        ).as_bytes()).unwrap();
        (
            Self {
                _tree: tree,
                chain,
                data_path,
                data,
                config,
                net,
                first,
                genesis,
            },
            node,
        )
    }

    fn auth(&self, node: &Node) -> (Auth, HandleId, String) {
        let at = node.read(Select::Head).unwrap().at();
        let mut auth = Auth::start(&self.data, self.config.clone(), self.net).unwrap();
        auth.set_test_clock(|| 1_000);
        let (handle, bearer) = attach(&mut auth, &self.data, at, ALICE, ALICE_OPS);
        (auth, handle, bearer)
    }

    fn binding(&self, id: Hash) -> JobBinding {
        JobBinding {
            id,
            net: self.net,
            grant: Some(GRANT),
            hosting: Hosting::Standalone,
        }
    }

    fn start(&self, jobs: &mut Jobs, node: &Node, id: Hash) {
        jobs.start(
            self.binding(id),
            ALICE.principal,
            &node.read(Select::Head).unwrap(),
            CAPS,
            2,
        )
        .unwrap();
    }

    fn dir(&self) -> PathBuf {
        self.data_path.join("local-objects")
    }

    fn record_dir(&self, principal: &str) -> PathBuf {
        self.dir()
            .join(records::DIRECTORY)
            .join(hex(principal_key(principal)))
    }

    fn record_path(&self, id: Hash) -> PathBuf {
        self.record_dir(ALICE.principal)
            .join(records::name(principal_key(ALICE.principal), id))
    }
}

fn lookup(jobs: &Jobs, id: Hash) -> Result<&Entry> {
    jobs.entry((principal_key(ALICE.principal), id))
}

fn prepared(jobs: &Jobs, id: Hash) -> Output {
    let State::Prepared(output) = lookup(jobs, id).unwrap().record.state else {
        panic!("missing prepared result");
    };
    output
}

fn sealed(raw: &[u8]) -> Vec<u8> {
    let seal = blake3::Hash::from_bytes(blake3::derive_key("nacre/local/job-record/v2", raw));
    [seal.to_hex().as_bytes(), b"\n", raw].concat()
}

#[test]
fn direct_import_keeps_verified_bytes_hidden_until_complete() {
    use std::io::Write;

    use nacre_codec::{HashContext, h};

    let (root, node) = FixtureRoot::open();
    let path = root._tree.0.join("imports");
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    let imports = Root::test_approved(&path);
    let bytes = b"the exact imported bytes\n";
    let digest = h(HashContext::ExportFile, bytes);
    for name in ["source", "different-inode"] {
        imports
            .create_private(name)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }
    let request = |path| {
        let wire = serde_json::json!({
            "path": path,
            "type": "ExportFile",
            "bytes": bytes.len().to_string(),
            "digest": hex(digest),
        });
        let codec = OperationCodec::new(import::OPERATION).unwrap();
        let value = codec.decode_request(wire.to_string().as_bytes()).unwrap();
        import::Request::parse(&value, digest).unwrap()
    };
    let input = request("source");
    let binding = root.binding(JOB);
    let principal = ALICE.principal;
    let pin = node.read(Select::Head).unwrap();
    let mut jobs = Jobs::open(&root.data).unwrap();
    let (queued, mut source) = jobs
        .queue_import(binding, principal, &pin, CAPS, &imports, &input)
        .unwrap();
    assert_eq!(queued.get("job_id"), Some(&Value::String(hex(JOB))));

    let pending = fs::read(root.record_path(JOB)).unwrap();
    resources::TEST_DISK.set(Some((0, 0)));
    let without_space = jobs.stage_import(principal, binding, &node, Some(&mut source));
    resources::TEST_DISK.set(None);
    assert_eq!(without_space, Err(Code::LimitExceeded));
    assert_eq!(fs::read(root.record_path(JOB)).unwrap(), pending);

    jobs.fail_import_copy_at = Some(bytes.len() as u64 - 1);
    assert_eq!(
        jobs.stage_import(principal, binding, &node, Some(&mut source)),
        Err(Code::InvalidArgument)
    );
    let output = prepared(&jobs, JOB);
    let read = |jobs: &mut Jobs, principal, id, range| {
        jobs.read_bound(principal, root.net, &node, id, range, |code| code)
            .map(|(bytes, _)| bytes)
    };
    for id in [output.page.id, output.descriptor.id] {
        assert_eq!(read(&mut jobs, principal, id, (0, 1)), Err(Code::NotFound));
    }
    assert_eq!(
        jobs.complete_import(principal, binding, &node),
        Err(Code::MissingData)
    );
    println!("direct import: short copy retained prepared intent and hid both objects");
    drop(source);
    drop(jobs);

    let mut jobs = Jobs::open(&root.data).unwrap();
    let mut other = import::Source::open(&imports, &request("different-inode")).unwrap();
    assert_eq!(
        jobs.stage_import(principal, binding, &node, Some(&mut other)),
        Err(Code::Unverified)
    );
    let mut source = import::Source::open(&imports, &input).unwrap();
    jobs.fail_import_after_copy = true;
    assert_eq!(
        jobs.stage_import(principal, binding, &node, Some(&mut source)),
        Err(Code::Unavailable)
    );
    assert_eq!(
        read(&mut jobs, principal, digest, (0, 1)),
        Err(Code::NotFound)
    );
    drop(source);
    drop(jobs);

    let mut jobs = Jobs::open(&root.data).unwrap();
    assert_eq!(
        jobs.complete_import(principal, binding, &node),
        Err(Code::MissingData)
    );
    jobs.stage_import(principal, binding, &node, None).unwrap();
    assert_eq!(
        read(&mut jobs, principal, output.descriptor.id, (0, 1)),
        Err(Code::NotFound)
    );
    let wrong = JobBinding {
        grant: Some(GrantId([19; 32])),
        ..binding
    };
    assert_eq!(
        jobs.complete_import(principal, wrong, &node),
        Err(Code::PermissionDenied)
    );
    let descriptor = jobs.complete_import(principal, binding, &node).unwrap();
    assert_eq!(descriptor.id(), output.descriptor.id);
    drop(jobs);

    let mut jobs = Jobs::open(&root.data).unwrap();
    assert_eq!(
        read(&mut jobs, principal, digest, (0, READ_BYTES as u32)),
        Ok(bytes.to_vec())
    );
    assert_eq!(
        read(&mut jobs, principal, digest, (bytes.len() as u64, 1)),
        Ok(Vec::new())
    );
    assert_eq!(
        read(&mut jobs, principal, digest, (bytes.len() as u64 + 1, 1)),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        read(&mut jobs, BOB.principal, digest, (0, 1)),
        Err(Code::NotFound)
    );
    println!(
        "direct import: restart reused the verified copy and published {} exact bytes",
        bytes.len()
    );
}

pub(super) fn recovery() {
    let (root, node) = FixtureRoot::open();
    let (auth, _, bearer) = root.auth(&node);
    let mut jobs = Jobs::open(&root.data).unwrap();
    root.start(&mut jobs, &node, JOB);
    jobs.advance(ALICE.principal, JOB, &node, 1).unwrap();
    jobs.fail_before_complete = true;
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, PAGE),
        Err(Code::Unavailable)
    );
    let output = prepared(&jobs, JOB);
    let status = |jobs: &mut Jobs| jobs.status(&auth, ALICE, &bearer, &node, JOB);
    let record_path = root.record_path(JOB);
    let pending = fs::read(&record_path).unwrap();
    let descriptor_path = object_path(&root.data_path, ARTIFACT, output.descriptor.id);
    let page_path = object_path(&root.data_path, OUTPUT, output.page.id);

    drop(jobs);
    fs::remove_file(&descriptor_path).unwrap();
    fs::write(
        root.record_dir(ALICE.principal).join(STAGED),
        &pending[..100],
    )
    .unwrap();
    let mut jobs = Jobs::open(&root.data).unwrap();
    assert!(!root.record_dir(ALICE.principal).join(STAGED).exists());
    assert_progress(&mut jobs, &auth, &node, &bearer, JOB, ("paused", 1, None));
    for id in [output.descriptor.id, output.page.id] {
        assert_eq!(
            jobs.read(&auth, ALICE, &bearer, &node, id, (0, 1)),
            Err(Code::NotFound)
        );
    }
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, OTHER_PAGE),
        Err(Code::StaleReference)
    );
    let reference = jobs.finish(ALICE.principal, JOB, &node, PAGE).unwrap();
    assert_eq!(reference.id(), output.descriptor.id);
    let complete = status(&mut jobs).unwrap();
    let mut second = JOB;
    second[0] = 0;
    root.start(&mut jobs, &node, second);
    assert!(jobs.cancel(ALICE.principal, second).unwrap());
    drop(jobs);
    let committed = fs::read(&record_path).unwrap();
    println!(
        "recovery: partial stage removed, missing prepared object restored on identical retry"
    );

    for path in [&page_path, &descriptor_path] {
        let saved = fs::read(path).unwrap();
        replace_bytes(path, &saved[..saved.len() - 1]);
        let mut jobs = Jobs::open(&root.data).unwrap();
        assert_eq!(status(&mut jobs), Err(Code::Unverified));
        for id in [output.descriptor.id, output.page.id] {
            assert_eq!(
                jobs.read(&auth, ALICE, &bearer, &node, id, (0, 1)),
                Err(Code::Unverified)
            );
        }
        replace_bytes(path, &saved);
        assert_eq!(status(&mut jobs), Ok(complete.clone()));
        println!(
            "recovery: short {} after restart refused by status and both reads",
            if path == &page_path { OUTPUT } else { ARTIFACT }
        );
    }
    let pending = String::from_utf8(pending).unwrap();
    let swapped = pending.replace("Prepared", "Complete");
    let committed_text = std::str::from_utf8(&committed).unwrap();
    let changed = committed_text.replacen(r#""id":[1,"#, r#""id":[0,"#, 1);
    assert_eq!(
        committed
            .iter()
            .zip(changed.bytes())
            .filter(|(left, right)| **left != *right)
            .count(),
        1
    );
    for (tag, damaged) in [
        ("one changed ID digit", changed.as_bytes().to_vec()),
        ("Prepared to Complete tag", swapped.as_bytes().to_vec()),
        (
            "truncated record",
            committed[..committed.len() - 1].to_vec(),
        ),
        (
            "resealed impossible progress",
            sealed(&swapped.as_bytes()[65..]),
        ),
        ("resealed duplicate ID", sealed(&changed.as_bytes()[65..])),
    ] {
        fs::write(&record_path, damaged).unwrap();
        let mut jobs = Jobs::open(&root.data).unwrap();
        assert_eq!(status(&mut jobs), Err(Code::Unverified), "{tag}");
        println!("recovery: {tag} refused in the affected principal");
    }
    fs::write(record_path, committed).unwrap();
    let mut jobs = Jobs::open(&root.data).unwrap();
    assert_eq!(status(&mut jobs), Ok(complete));
    assert_progress(
        &mut jobs,
        &auth,
        &node,
        &bearer,
        second,
        ("cancelled", 0, None),
    );
    println!("recovery: intact records returned identical results");
}

pub(super) fn limits() {
    let (root, node) = FixtureRoot::open();
    let (auth, _, bearer) = root.auth(&node);
    let pin = node.read(Select::Head).unwrap();
    let mut jobs = Jobs::open(&root.data).unwrap();
    let active = "active-slots";
    let id_for = |n: usize| {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(n as u64).to_le_bytes());
        id
    };
    for n in 1..=ACTIVE_JOBS + 1 {
        let result = jobs.start(root.binding(id_for(n)), active, &pin, CAPS, 2);
        assert_eq!(
            result,
            if n > ACTIVE_JOBS {
                Err(Code::Busy)
            } else {
                Ok(())
            }
        );
        if n >= ACTIVE_JOBS - 1 {
            println!("limits: active {n}: {result:?}");
        }
    }

    for done in 1..=3 {
        let id = id_for(done as usize);
        assert_eq!(
            jobs.advance(active, id, &node, done),
            if done <= 2 {
                Ok(())
            } else {
                Err(Code::InvalidArgument)
            }
        );
        println!("limits: progress {done}/2 checked");
    }
    assert_eq!(
        jobs.advance(active, id_for(1), &node, 0),
        Err(Code::InvalidArgument)
    );

    root.start(&mut jobs, &node, JOB);
    let reference = jobs.finish(ALICE.principal, JOB, &node, PAGE).unwrap();
    let record = lookup(&jobs, JOB).unwrap().record;
    let original = fs::read(root.record_path(JOB)).unwrap();
    let mut retained = 1;
    for count in [1, 16, 128, RETAINED_JOBS - 1, RETAINED_JOBS] {
        while retained < count {
            let id = id_for(retained);
            root.start(&mut jobs, &node, id);
            jobs.cancel(ALICE.principal, id).unwrap();
            retained += 1;
        }
        drop(jobs);
        jobs = Jobs::open(&root.data).unwrap();
        assert_progress(
            &mut jobs,
            &auth,
            &node,
            &bearer,
            JOB,
            ("complete", 2, Some(reference)),
        );
        // A warmed one-byte range has only two units of work and one byte
        // of buffer regardless of retained history.
        jobs.test_allowance = Some(Allowance {
            work: 2,
            memory: jobs.index.usage().resident().unwrap() + 1,
        });
        assert_eq!(
            jobs.read(&auth, ALICE, &bearer, &node, reference.id(), (0, 1)),
            Ok(vec![b'{'])
        );
        jobs.test_allowance = None;
        assert_eq!(fs::read(root.record_path(JOB)).unwrap(), original);
        println!("limits: {count} retained, status and one-byte read passed");
    }
    assert_eq!(
        jobs.start(
            root.binding(id_for(RETAINED_JOBS)),
            ALICE.principal,
            &pin,
            CAPS,
            2
        ),
        Err(Code::Busy)
    );
    println!("limits: {} retained refused", RETAINED_JOBS + 1);
    drop(jobs);

    // Check over-count recovery with a correctly sealed extra record.
    let id = id_for(RETAINED_JOBS);
    let principal = principal_key(ALICE.principal);
    let extra = Record {
        id,
        state: State::Cancelled(None),
        ..record
    };
    let extra = records::encode(
        principal,
        extra,
        records::size(principal, extra, None).unwrap(),
        None,
        &mut Allowance::measure().unwrap(),
    )
    .unwrap();
    let extra_path = root.record_path(id);
    fs::write(&extra_path, extra).unwrap();
    fs::set_permissions(&extra_path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut jobs = Jobs::open(&root.data).unwrap();
    assert_eq!(
        jobs.status(&auth, ALICE, &bearer, &node, JOB),
        Err(Code::Unverified)
    );
    drop(jobs);
    fs::remove_file(extra_path).unwrap();

    // Exercise the file length boundary with one job and a measured budget.
    // The limit comes from the allowance supplied to the reader.
    let space_root = root.data_path.join("metadata-boundary");
    DirBuilder::new().mode(0o700).create(&space_root).unwrap();
    let dir = File::open(&space_root).unwrap();
    let principal = principal_key(ALICE.principal);
    let scope = space_root.join(hex(principal));
    DirBuilder::new().mode(0o700).create(&scope).unwrap();
    let file = scope.join(records::name(principal, JOB));
    let byte_limit = 4 * 1024 * 1024 + 128;
    for len in [byte_limit - 1, byte_limit, byte_limit + 1] {
        let mut raw = original[65..].to_vec();
        raw.resize(len - 65, b' ');
        fs::write(&file, sealed(&raw)).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let read = records::load(
            &dir,
            &dir,
            Some(principal),
            "",
            &mut Allowance {
                work: u64::MAX,
                memory: index::ENTRY_BYTES + byte_limit as u64,
            },
        );
        assert_eq!(
            read.as_ref().map(|_| ()).map_err(|code| *code),
            if len > byte_limit {
                Err(Code::LimitExceeded)
            } else {
                Ok(())
            }
        );
        println!("limits: metadata {len} bytes: {:?}", read.map(|_| ()));
    }

    let metric = format!(
        r#"{{"at":{{"network":{},"fork":{},"height":"1","block_id":"{}"}},"name":"m","value":"1","unit":"u"}}"#,
        pin.at().network,
        pin.at().fork,
        hex(root.first)
    );
    let allowance = Allowance {
        work: u64::MAX,
        memory: u64::MAX,
    };
    for n in [99, 100, 101] {
        let json = format!(
            r#"{{"items":[{}],"next_cursor":null}}"#,
            vec![metric.as_str(); n].join(",")
        );
        let result = prepare(pin.at(), json.as_bytes(), allowance).map(|_| ());
        if n <= 100 {
            assert_eq!(result, Ok(()));
        } else {
            assert!(result.is_err());
        }
        println!("limits: page with {n} entries: {result:?}");
    }
    for len in [
        STORED_PAGE_BYTES - 1,
        STORED_PAGE_BYTES,
        STORED_PAGE_BYTES + 1,
    ] {
        let page = page_with_internal_whitespace(PAGE, len);
        let result = prepare(pin.at(), &page, allowance).map(|_| ());
        assert_eq!(
            result,
            if len > STORED_PAGE_BYTES {
                Err(Code::TooLarge)
            } else {
                Ok(())
            }
        );
        println!("limits: page {len} JSON bytes: {result:?}");
    }
}

pub(super) fn storage() {
    let (root, node) = FixtureRoot::open();
    let (auth, _, bearer) = root.auth(&node);
    let mut jobs = Jobs::open(&root.data).unwrap();
    let objects = || {
        fs::read_dir(root.dir())
            .unwrap()
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                let name = name.to_str().unwrap();
                name.contains("-Page<Metric>-") || name.contains("-Artifact-")
            })
            .count()
    };
    for n in 1..=4 {
        let id = [n; 32];
        root.start(&mut jobs, &node, id);
        let bytes = page_with_internal_whitespace(PAGE, 262_144 + usize::from(n));
        jobs.fail_before_complete = true;
        assert_eq!(
            jobs.finish(ALICE.principal, id, &node, &bytes),
            Err(Code::Unavailable)
        );
        assert_eq!(objects(), 2);
        if n == 4 {
            jobs.fail_after_rename = true;
            assert_eq!(jobs.cancel(ALICE.principal, id), Err(Code::Unavailable));
            assert_eq!(objects(), 2);
        } else {
            assert!(jobs.cancel(ALICE.principal, id).unwrap());
        }
        drop(jobs);
        jobs = Jobs::open(&root.data).unwrap();
        assert_eq!(objects(), 0);
        assert_progress(&mut jobs, &auth, &node, &bearer, id, ("cancelled", 0, None));
        println!(
            "storage: {n} cancelled prepared jobs after reopen, {} result files",
            objects()
        );
    }

    root.start(&mut jobs, &node, [9; 32]);
    let shared = jobs.finish(ALICE.principal, [9; 32], &node, PAGE).unwrap();
    root.start(&mut jobs, &node, [8; 32]);
    jobs.fail_before_complete = true;
    assert_eq!(
        jobs.finish(ALICE.principal, [8; 32], &node, PAGE),
        Err(Code::Unavailable)
    );
    assert!(jobs.cancel(ALICE.principal, [8; 32]).unwrap());
    assert_eq!(objects(), 2);
    drop(jobs);
    jobs = Jobs::open(&root.data).unwrap();
    check_reads(&mut jobs, &auth, &node, &bearer, shared);
    println!("storage: shared page and descriptor survived cancellation and reopen");

    for (n, size) in [31, 262_144, 1_048_576].into_iter().enumerate() {
        let id = [n as u8 + 10; 32];
        let bytes = page_with_internal_whitespace(OTHER_PAGE, size);
        root.start(&mut jobs, &node, id);
        let reference = jobs.finish(ALICE.principal, id, &node, &bytes).unwrap();
        let State::Complete(output) = lookup(&jobs, id).unwrap().record.state else {
            panic!("missing completed result")
        };
        let stream = size as u64 + 4;
        let descriptor = reference.bytes();
        let len = stream.min(1_048_576);
        let chunk = descriptor.max(stream).min(8_192);
        let status_work = 2 * (descriptor + stream);
        let read_work = 2 * (descriptor + stream + len);
        let read_buffer = chunk.max(len);
        if size == 31 {
            assert_eq!(
                (descriptor, stream, len, read_work, read_buffer),
                (249, 35, 35, 638, 249)
            );
        }

        for (request, work, memory) in [
            ("cold status", status_work, chunk),
            ("cold range", read_work, read_buffer),
            ("warm range", 2, 1),
        ] {
            for (work_delta, memory_delta) in [(-1, 0), (0, 0), (1, 0), (0, -1), (0, 1)] {
                if request == "warm range" {
                    jobs.test_allowance = None;
                    jobs.status(&auth, ALICE, &bearer, &node, id).unwrap();
                } else {
                    lookup(&jobs, id).unwrap().verified.set(None);
                }
                jobs.test_allowance = Some(Allowance {
                    work: work.checked_add_signed(work_delta).unwrap(),
                    memory: jobs.index.usage().resident().unwrap()
                        + memory.checked_add_signed(memory_delta).unwrap(),
                });
                let result = match request {
                    "cold status" => jobs.status(&auth, ALICE, &bearer, &node, id).map(|_| ()),
                    "cold range" => jobs
                        .read(
                            &auth,
                            ALICE,
                            &bearer,
                            &node,
                            output.page.id,
                            (0, len as u32),
                        )
                        .map(|raw| assert_eq!(raw.len(), len as usize)),
                    _ => jobs
                        .read(&auth, ALICE, &bearer, &node, reference.id(), (0, 1))
                        .map(|raw| assert_eq!(raw, b"{")),
                };
                assert_eq!(
                    result,
                    if work_delta < 0 || memory_delta < 0 {
                        Err(Code::LimitExceeded)
                    } else {
                        Ok(())
                    },
                    "{request} at work {work}{work_delta:+} / memory {memory}{memory_delta:+}",
                );
            }
        }
        lookup(&jobs, id).unwrap().verified.set(None);
        jobs.test_allowance = Some(Allowance {
            work: status_work,
            memory: jobs.index.usage().resident().unwrap() + chunk,
        });
        assert_eq!(
            jobs.read(
                &auth,
                ALICE,
                &bearer,
                &node,
                reference.id(),
                (descriptor, 1)
            ),
            Ok(Vec::new())
        );
        jobs.test_allowance = None;
        println!(
            "storage: page {size}, cold status {status_work}/{chunk}, cold read {read_work}/{read_buffer}, warm 2/1, both triples OK"
        );
    }
}

pub(super) fn capacity() {
    let (root, node) = FixtureRoot::open();
    let (mut auth, _, bearer) = root.auth(&node);
    let allowance = Allowance {
        work: 524_288,
        // Keep the ceiling between the six- and seven-entry charges as the
        // resident record layout changes.
        memory: 6 * index::ENTRY_BYTES + index::ENTRY_BYTES / 2,
    };
    let open = |allowance| {
        let mut jobs = Jobs::open_with(&root.data, allowance).unwrap();
        jobs.test_allowance = Some(allowance);
        jobs
    };
    let mut jobs = open(allowance);
    let pin = node.read(Select::Head).unwrap();
    let check_reopen = |jobs: &Jobs, count| {
        assert_eq!(
            records::load(
                &jobs.dir,
                jobs.objects.directory(),
                None,
                &jobs.session,
                &mut { allowance }
            )
            .unwrap()
            .entries()
            .count(),
            count
        );
    };
    for n in 1..=6 {
        let id = [n as u8; 32];
        root.start(&mut jobs, &node, id);
        check_reopen(&jobs, n);
        if n == 1 {
            jobs.finish(ALICE.principal, id, &node, PAGE).unwrap();
        } else {
            let path = root.record_path(id);
            let len = fs::metadata(&path).unwrap().len();
            let exact = records::usage(&jobs.dir).unwrap().needed().unwrap();
            jobs.test_allowance = Some(exact);
            assert!(jobs.cancel(ALICE.principal, id).unwrap());
            assert_eq!(fs::metadata(path).unwrap().len(), len);
            assert_eq!(
                records::load(
                    &jobs.dir,
                    jobs.objects.directory(),
                    None,
                    &jobs.session,
                    &mut { exact }
                )
                .unwrap()
                .entries()
                .count(),
                n
            );
            jobs.test_allowance = Some(allowance);
        }
        check_reopen(&jobs, n);
        drop(jobs);
        jobs = open(allowance);
        assert!(jobs.reopen_requirement().unwrap().is_none());
    }
    assert_eq!(
        jobs.start(root.binding([7; 32]), ALICE.principal, &pin, CAPS, 2),
        Err(Code::LimitExceeded)
    );
    assert!(!root.record_path([7; 32]).exists());
    check_reopen(&jobs, 6);
    println!("headroom: six acknowledged jobs reopened, seventh refused");

    // Measure the exact projected reopen requirement from files and the
    // prospective record independently of Usage::needed.
    let principal = principal_key(ALICE.principal);
    let other = principal_key(BOB.principal);
    drop(jobs);
    let slack = Allowance {
        work: 524_288,
        memory: 128 * 1024,
    };
    jobs = open(slack);
    jobs.start(root.binding([7; 32]), BOB.principal, &pin, CAPS, 2)
        .unwrap();
    let bob = jobs.entry((other, [7; 32])).unwrap();
    let alice_lengths: Vec<_> = (1..=6)
        .map(|n| fs::metadata(root.record_path([n; 32])).unwrap().len())
        .collect();
    let expected_work = 2 * (alice_lengths.iter().sum::<u64>() + bob.bytes) + 7;
    let expected_memory =
        7 * index::ENTRY_BYTES + (*alice_lengths.iter().max().unwrap()).max(bob.bytes);
    drop(jobs);

    for (work_delta, memory_delta) in [(-1, 0), (0, 0), (1, 0), (0, -1), (0, 1)] {
        let jobs = open(Allowance {
            work: expected_work.checked_add_signed(work_delta).unwrap(),
            memory: expected_memory.checked_add_signed(memory_delta).unwrap(),
        });
        assert_eq!(
            jobs.reopen_requirement().unwrap(),
            if work_delta < 0 || memory_delta < 0 {
                Some((expected_work, expected_memory))
            } else {
                None
            },
        );
    }
    let mut jobs = open(Allowance {
        work: 524_288,
        memory: 16_384,
    });
    assert!(matches!(
        jobs.scoped_index(principal, &mut jobs.allowance().unwrap()),
        Err(Code::LimitExceeded)
    ));
    let (_, bob_bearer) = attach(&mut auth, &root.data, pin.at(), BOB, BOB_OPS);
    let bob_status = |jobs: &mut Jobs| {
        jobs.status(&auth, BOB, &bob_bearer, &node, [7; 32])
            .unwrap()
            .get("state")
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(bob_status(&mut jobs), "paused");
    assert!(jobs.cancel(BOB.principal, [7; 32]).unwrap());
    assert!(!jobs.cancel(BOB.principal, [7; 32]).unwrap());
    assert_eq!(bob_status(&mut jobs), "cancelled");
    assert_eq!(
        jobs.status(&auth, ALICE, &bearer, &node, [1; 32]),
        Err(Code::LimitExceeded)
    );
    println!(
        "headroom: full reopen needs work {expected_work} and memory {expected_memory}; Bob still cancels under 16384 memory"
    );
    drop(jobs);

    // Make completion's record growth the limiting resource, after start.
    let mut jobs = open(slack);
    let id = [8; 32];
    jobs.start(root.binding(id), ALICE.principal, &pin, CAPS, u64::MAX)
        .unwrap();
    let running = lookup(&jobs, id).unwrap().record;
    let (output, ..) = prepare(pin.at(), PAGE, slack).unwrap();
    let complete = Record {
        done: running.total,
        state: State::Complete(output),
        ..running
    };
    let complete_size = records::size(principal, complete, Some(&jobs.session)).unwrap();
    let prepared_size = records::size(
        principal,
        Record {
            state: State::Prepared(output),
            ..running
        },
        Some(&jobs.session),
    )
    .unwrap();
    assert!(complete_size > prepared_size);
    let previous_lengths: Vec<_> = jobs
        .index
        .entries()
        .filter(|(key, _)| **key != (principal, id))
        .map(|(_, entry)| entry.bytes)
        .collect();
    let needed =
        8 * index::ENTRY_BYTES + complete_size.max(*previous_lengths.iter().max().unwrap());
    jobs.test_allowance = Some(Allowance {
        memory: needed - 1,
        ..slack
    });
    assert_eq!(
        jobs.finish(ALICE.principal, id, &node, PAGE),
        Err(Code::LimitExceeded)
    );
    assert!(matches!(
        lookup(&jobs, id).unwrap().record.state,
        State::Running
    ));
    jobs.test_allowance = Some(Allowance {
        memory: needed,
        ..slack
    });
    jobs.finish(ALICE.principal, id, &node, PAGE).unwrap();
    drop(jobs);
    for memory in [needed, needed + 1] {
        assert!(
            open(Allowance { memory, ..slack })
                .reopen_requirement()
                .unwrap()
                .is_none()
        );
    }
    println!(
        "headroom: completion rejected at memory {}, persisted and reopened at {needed} and {}",
        needed - 1,
        needed + 1
    );
}

pub(super) fn candidates() {
    let (root, mut node) = FixtureRoot::open();
    let (auth, _, bearer) = root.auth(&node);
    let mut jobs = Jobs::open(&root.data).unwrap();
    root.start(&mut jobs, &node, JOB);
    let old = jobs.finish(ALICE.principal, JOB, &node, PAGE).unwrap();
    root.start(&mut jobs, &node, CANCELLED);
    assert_eq!(
        jobs.finish(ALICE.principal, CANCELLED, &node, PAGE),
        Ok(old)
    );
    let old_path = object_path(&root.data_path, ARTIFACT, old.id());
    node.stage_fixture_payment(root.first, [1; 32]).unwrap();
    node.follow([]).unwrap();
    root.start(&mut jobs, &node, INTERRUPTED);
    let new = jobs
        .finish(ALICE.principal, INTERRUPTED, &node, PAGE)
        .unwrap();
    assert_ne!(old, new);
    drop(jobs);
    let bytes = fs::read(&old_path).unwrap();
    replace_bytes(&old_path, &bytes[..bytes.len() - 1]);
    let mut jobs = Jobs::open(&root.data).unwrap();
    let page = parse_hash(DIGEST).unwrap();
    let work = 2_u64 * ((249 + 35) + (249 + 35 + 1));
    let resident = jobs.index.usage().resident().unwrap();
    for (work_delta, buffer_delta) in [(-1, 0), (0, 0), (1, 0), (0, -1), (0, 1)] {
        lookup(&jobs, INTERRUPTED).unwrap().verified.set(None);
        let available = work.checked_add_signed(work_delta).unwrap();
        let buffer = 249_u64.checked_add_signed(buffer_delta).unwrap();
        jobs.test_allowance = Some(Allowance {
            work: available,
            memory: resident + buffer,
        });
        let result = jobs.read(&auth, ALICE, &bearer, &node, page, (0, 1));
        assert_eq!(
            result,
            if available < work || buffer < 249 {
                Err(Code::LimitExceeded)
            } else {
                Ok(vec![31])
            },
        );
        println!("duplicate: work {available}, buffer {buffer}, {result:?}");
    }
    jobs.test_allowance = None;
    assert_progress(
        &mut jobs,
        &auth,
        &node,
        &bearer,
        INTERRUPTED,
        ("complete", 2, Some(new)),
    );
    assert_eq!(
        jobs.read(&auth, ALICE, &bearer, &node, new.id(), (0, 1)),
        Ok(vec![b'{'])
    );
    assert_eq!(
        jobs.read(&auth, ALICE, &bearer, &node, old.id(), (0, 1)),
        Err(Code::Unverified)
    );
    replace_bytes(&old_path, &bytes);
    assert_progress(
        &mut jobs,
        &auth,
        &node,
        &bearer,
        JOB,
        ("complete", 2, Some(old)),
    );
    for reference in [old, new] {
        assert_eq!(
            jobs.read(&auth, ALICE, &bearer, &node, reference.id(), (0, 1)),
            Ok(vec![b'{'])
        );
    }
    assert_eq!(
        jobs.read(&auth, ALICE, &bearer, &node, page, (0, 35)),
        Ok(STREAM.to_vec())
    );
    println!(
        "shared: newer result survived a short older descriptor; fallback work {work}; both scoped IDs readable after restoration"
    );
}

#[test]
fn single_page_rejects_padding_before_publication() {
    let (root, node) = FixtureRoot::open();
    let mut jobs = Jobs::open(&root.data).unwrap();
    root.start(&mut jobs, &node, JOB);
    let mut padded = PAGE.to_vec();
    padded.push(b' ');
    records::PUBLICATIONS.set(0);
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, &padded),
        Err(Code::InvalidArgument)
    );
    assert_eq!(records::PUBLICATIONS.get(), 0);

    let reference = jobs.finish(ALICE.principal, JOB, &node, PAGE).unwrap();
    let output = lookup(&jobs, JOB).unwrap().record.state.output().unwrap();
    assert_eq!(output.descriptor.id, reference.id());
    let wire = fs::read(object_path(&root.data_path, OUTPUT, output.page.id)).unwrap();
    assert_eq!(wire, STREAM);
}

#[test]
fn prepared_completion_recovers_from_short_startup_index_allowance() {
    let (root, node) = FixtureRoot::open();
    let mut jobs = Jobs::open(&root.data).unwrap();
    root.start(&mut jobs, &node, JOB);
    jobs.fail_before_complete = true;
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, PAGE),
        Err(Code::Unavailable)
    );
    drop(jobs);

    let short = Allowance { work: 0, memory: 0 };
    let mut jobs = Jobs::open_with(&root.data, short).unwrap();
    assert!(jobs.scoped_reopen);
    assert!(jobs.full_usage.is_none());
    jobs.test_allowance = Some(short);
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, PAGE),
        Err(Code::LimitExceeded)
    );
    jobs.test_allowance = None;
    jobs.finish(ALICE.principal, JOB, &node, PAGE).unwrap();
    assert!(!jobs.scoped_reopen);
}

/// A worker that exited before its pause was saved is reported
/// paused, also after an index reload. Its pause is retried with doubling
/// gaps and at most `PAUSE_ATTEMPTS` failed saves in all. With space, one
/// retry saves the pause and clears the mark.
#[test]
fn stopped_worker_pause_retries_back_off_and_end() {
    let (root, node) = FixtureRoot::open();
    let mut jobs = Jobs::open(&root.data).unwrap();
    root.start(&mut jobs, &node, JOB);
    root.start(&mut jobs, &node, INTERRUPTED);
    let principal = principal_key(ALICE.principal);
    jobs.stop_worker((principal, JOB));
    assert!(!lookup(&jobs, JOB).unwrap().running);
    jobs.drop_index();
    assert_eq!(
        jobs.check_running(ALICE.principal, JOB),
        Err(Code::StaleReference)
    );
    jobs.check_running(ALICE.principal, INTERRUPTED).unwrap();

    let mut retried = Vec::new();
    Jobs::with_test_disk(0, 0, || {
        for pass in 1..=4096_u32 {
            let before = jobs.pause_attempts();
            jobs.retry_pauses();
            if jobs.pause_attempts() != before {
                retried.push(pass);
            }
        }
    });
    let expected: Vec<u32> = (1..PAUSE_ATTEMPTS).map(|n| (1 << n) - 1).collect();
    assert_eq!(retried, expected);
    assert_eq!(jobs.pause_attempts(), [PAUSE_ATTEMPTS]);
    // The bound holds with space too, and the job stays paused.
    jobs.retry_pauses();
    assert_eq!(jobs.pause_attempts(), [PAUSE_ATTEMPTS]);
    jobs.drop_index();
    assert_eq!(
        jobs.check_running(ALICE.principal, JOB),
        Err(Code::StaleReference)
    );

    jobs.stop_worker((principal, INTERRUPTED));
    assert_eq!(jobs.pause_attempts(), [PAUSE_ATTEMPTS, 1]);
    jobs.retry_pauses();
    assert_eq!(jobs.pause_attempts(), [PAUSE_ATTEMPTS]);
    // Without its mark, the saved record alone reports the job paused.
    jobs.drop_index();
    assert_eq!(
        jobs.check_running(ALICE.principal, INTERRUPTED),
        Err(Code::StaleReference)
    );
}

fn page_with_internal_whitespace(page: &[u8], len: usize) -> Vec<u8> {
    let mut json = page[..page.len() - 1].to_vec();
    json.resize(len - 1, b' ');
    json.push(b'}');
    json
}

pub(super) fn publications_and_disk() {
    let (root, node) = FixtureRoot::open();
    let mut jobs = Jobs::open(&root.data).unwrap();
    for (i, (blocks, inodes)) in [(7, 4), (8, 4), (9, 4), (8, 3), (8, 5)]
        .into_iter()
        .enumerate()
    {
        let id = [i as u8 + 40; 32];
        root.start(&mut jobs, &node, id);
        let bytes = page_with_internal_whitespace(PAGE, PAGE.len() + i);
        records::PUBLICATIONS.set(0);
        resources::TEST_DISK.set(Some((blocks, inodes)));
        let result = jobs.finish(ALICE.principal, id, &node, &bytes);
        resources::TEST_DISK.set(None);
        if blocks < 8 || inodes < 4 {
            assert_eq!(result, Err(Code::LimitExceeded));
            assert_eq!(records::PUBLICATIONS.get(), 0);
            assert!(matches!(
                lookup(&jobs, id).unwrap().record.state,
                State::Running
            ));
        } else {
            let reference = result.unwrap();
            assert_eq!(records::PUBLICATIONS.replace(0), 2);
            assert_eq!(
                jobs.finish(ALICE.principal, id, &node, &bytes),
                Ok(reference)
            );
            assert_eq!(records::PUBLICATIONS.get(), 0);
        }
        println!(
            "disk: blocks {blocks}, inodes {inodes}: {:?}",
            result.map(|_| ())
        );
    }

    root.start(&mut jobs, &node, INTERRUPTED);
    jobs.fail_before_complete = true;
    assert_eq!(
        jobs.finish(ALICE.principal, INTERRUPTED, &node, OTHER_PAGE),
        Err(Code::Unavailable)
    );
    let pair = prepared(&jobs, INTERRUPTED);
    let descriptor = object_path(&root.data_path, ARTIFACT, pair.descriptor.id);
    let page = object_path(&root.data_path, OUTPUT, pair.page.id);
    jobs.fail_after_first_unlink.set(true);
    assert_eq!(
        jobs.cancel(ALICE.principal, INTERRUPTED),
        Err(Code::Unavailable)
    );
    assert!(!descriptor.exists() && page.exists());
    drop(jobs);
    let jobs = Jobs::open(&root.data).unwrap();
    assert!(!descriptor.exists() && !page.exists());
    assert!(matches!(
        lookup(&jobs, INTERRUPTED).unwrap().record.state,
        State::Cancelled(Some(_))
    ));
    println!(
        "publications: fresh finish 2, identical retry 0; reopen completed interrupted reclamation"
    );
}

pub(super) fn access() {
    let (root, node) = FixtureRoot::open();
    let (auth, handle, bearer) = root.auth(&node);
    let at = node.read(Select::Head).unwrap().at();
    let admission = Admission::new(
        auth,
        Journal::open(&root.data).unwrap(),
        JobPolicy(at),
        Hosting::Standalone,
    );
    admission.register_grant(GRANT).unwrap();
    let mut jobs = Jobs::open(&root.data).unwrap();
    jobs.start(
        root.binding(JOB),
        BOB.principal,
        &node.read(Select::Head).unwrap(),
        CAPS,
        2,
    )
    .unwrap();
    root.start(&mut jobs, &node, JOB);
    jobs.fail_before_complete = true;
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, PAGE),
        Err(Code::Unavailable)
    );
    let path = root.record_path(JOB);
    let before = File::open(&path).unwrap();
    fs::write(root.record_dir(ALICE.principal).join(STAGED), b"{").unwrap();
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, PAGE),
        Err(Code::Unavailable)
    );
    assert!(jobs.cancel(BOB.principal, JOB).unwrap());
    admission
        .update(|auth, _| {
            assert_progress(&mut jobs, auth, &node, &bearer, JOB, ("running", 0, None));
        })
        .unwrap();
    drop(jobs);

    let mut jobs = Jobs::open(&root.data).unwrap();
    let output = prepared(&jobs, JOB);
    println!("access: Bob cancelled across Alice's stage collision, reopen found Prepared");
    jobs.fail_after_rename = true;
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, PAGE),
        Err(Code::Unavailable)
    );
    let reference = output.descriptor.typed(ARTIFACT).unwrap();
    admission
        .update(|auth, _| {
            assert_progress(
                &mut jobs,
                auth,
                &node,
                &bearer,
                JOB,
                ("complete", 2, Some(reference)),
            );
        })
        .unwrap();
    drop(jobs);

    let mut jobs = Jobs::open(&root.data).unwrap();
    let after = File::open(&path).unwrap();
    assert!(matches!(
        lookup(&jobs, JOB).unwrap().record.state,
        State::Complete(_)
    ));
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, PAGE),
        Ok(reference)
    );
    assert_ne!(
        before.metadata().unwrap().ino(),
        after.metadata().unwrap().ino()
    );
    assert_eq!(
        after.metadata().unwrap().ino(),
        fs::metadata(path).unwrap().ino()
    );
    println!(
        "access: scoped recovery synced the post-rename failure, retry kept the Complete inode"
    );

    let mut check = |tag: &str, auth: &Auth, token: &str, status, read| {
        assert_eq!(
            jobs.status(auth, ALICE, token, &node, JOB).map(|_| ()),
            status
        );
        for id in [output.descriptor.id, output.page.id] {
            assert_eq!(
                jobs.read(auth, ALICE, token, &node, id, (0, 1)).map(|_| ()),
                read
            );
        }
        println!("access: {tag}, status {status:?}, both reads {read:?}");
    };
    admission
        .update(|auth, _| {
            let (_, only_status) = attach(auth, &root.data, at, ALICE, r#"["jobs/status"]"#);
            let (_, only_read) = attach(auth, &root.data, at, ALICE, r#"["jobs/read"]"#);
            check(
                "status only",
                auth,
                &only_status,
                Ok(()),
                Err(Code::PermissionDenied),
            );
            check(
                "read only",
                auth,
                &only_read,
                Err(Code::PermissionDenied),
                Ok(()),
            );
            auth.set_active_net(Net::new(at.network, at.fork + 1).unwrap());
            check(
                "changed domain",
                auth,
                &bearer,
                Err(Code::WrongBranch),
                Err(Code::WrongBranch),
            );
            auth.set_active_net(root.net);
            for ms in [60_999, 61_000, 61_001] {
                auth.set_test_clock(move || ms);
                let result = if ms < 61_000 {
                    Ok(())
                } else {
                    Err(Code::Unauthenticated)
                };
                check(&format!("clock {ms} ms"), auth, &bearer, result, result);
            }
            auth.set_test_clock(|| 1_000);
        })
        .unwrap();
    let policy = private::read(&root.config, POLICY_FILE, 4096).unwrap();
    admission
        .replace_grant_policy(br#"{"version":1,"grants":[]}"#)
        .unwrap();
    admission
        .update(|auth, _| {
            check(
                "withdrawn policy",
                auth,
                &bearer,
                Err(Code::PermissionDenied),
                Err(Code::PermissionDenied),
            )
        })
        .unwrap();
    admission.replace_grant_policy(&policy).unwrap();
    admission.close_grant(GRANT).unwrap();
    admission
        .update(|auth, _| check("retired accounting grant", auth, &bearer, Ok(()), Ok(())))
        .unwrap();
    assert_eq!(
        admit_work(&admission, &handle, root.binding(JOB), [3; 32]).err(),
        Some(Code::PermissionDenied)
    );
}

pub(super) fn follower() {
    let run = |index| {
        let (root, mut node) = FixtureRoot::open();
        let (auth, _, bearer) = root.auth(&node);
        let mut jobs = Jobs::open(&root.data).unwrap();
        root.start(&mut jobs, &node, JOB);
        let reference = jobs.finish(ALICE.principal, JOB, &node, PAGE).unwrap();
        let digest = parse_hash(DIGEST).unwrap();
        let view = |jobs: &mut Jobs, auth: &Auth, bearer: &str, node: &Node| {
            let progress = jobs.status(auth, ALICE, bearer, node, JOB).unwrap();
            let progress = OperationCodec::new("jobs/status")
                .unwrap()
                .encode_result(&progress)
                .unwrap();
            let descriptor = jobs
                .read(
                    auth,
                    ALICE,
                    bearer,
                    node,
                    reference.id(),
                    (0, READ_BYTES as u32),
                )
                .unwrap();
            let stream = jobs
                .read(auth, ALICE, bearer, node, digest, (0, READ_BYTES as u32))
                .unwrap();
            assert_eq!(stream, STREAM);
            let past = jobs
                .read(auth, ALICE, bearer, node, digest, (36, 1))
                .unwrap_err();
            (progress, descriptor, stream, past)
        };
        let baseline = view(&mut jobs, &auth, &bearer, &node);
        drop(jobs);
        drop(node);
        drop(auth);
        node = open_node(&root.chain);
        let (auth, _, bearer) = root.auth(&node);
        jobs = Jobs::open(&root.data).unwrap();
        assert_eq!(view(&mut jobs, &auth, &bearer, &node), baseline);
        println!(
            "follower: root {index}, block {}, descriptor {}, page {} bytes, past EOF {:?}, full restart equal",
            hex(root.first),
            hex(reference.id()),
            baseline.2.len(),
            baseline.3
        );
        let mut tip = root.genesis;
        for _ in 0..2 {
            tip = node.stage_fixture_payment(tip, [2; 32]).unwrap();
        }
        node.follow([]).unwrap();
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, tip);
        let stale = |jobs: &mut Jobs, node: &Node| {
            assert_eq!(
                jobs.status(&auth, ALICE, &bearer, node, JOB),
                Err(Code::WrongBranch)
            );
            assert_eq!(
                jobs.read(&auth, ALICE, &bearer, node, reference.id(), (0, 1)),
                Err(Code::WrongBranch)
            );
        };
        stale(&mut jobs, &node);
        assert_eq!(
            jobs.read(&auth, ALICE, &bearer, &node, digest, (0, 1)),
            Err(Code::WrongBranch)
        );
        root.start(&mut jobs, &node, INTERRUPTED);
        let new_reference = jobs
            .finish(ALICE.principal, INTERRUPTED, &node, PAGE)
            .unwrap();
        assert_ne!(reference, new_reference);
        drop(node);
        drop(jobs);
        node = open_node(&root.chain);
        jobs = Jobs::open(&root.data).unwrap();
        stale(&mut jobs, &node);
        let new_descriptor = jobs
            .read(
                &auth,
                ALICE,
                &bearer,
                &node,
                new_reference.id(),
                (0, READ_BYTES as u32),
            )
            .unwrap();
        assert_eq!(
            jobs.read(&auth, ALICE, &bearer, &node, digest, (0, READ_BYTES as u32))
                .unwrap(),
            STREAM
        );
        println!(
            "follower: replacement {index}, revision {}, old result WrongBranch, new descriptor {}, shared digest readable",
            node.read(Select::Head).unwrap().snapshot().revision,
            hex(new_reference.id())
        );
        (baseline, tip, new_descriptor)
    };
    assert_eq!(run(1), run(2));
    println!(
        "follower: independent roots returned identical progress, descriptors, stream, tips and verdicts"
    );
}

#[test]
fn legacy_records_without_a_canonical_owner_stay_in_place() {
    let (root, node) = FixtureRoot::open();
    let (mut auth, _, alice_bearer) = root.auth(&node);
    let pin = node.read(Select::Head).unwrap();
    let (_, bob_bearer) = attach(&mut auth, &root.data, pin.at(), BOB, BOB_OPS);
    let mut jobs = Jobs::open(&root.data).unwrap();
    root.start(&mut jobs, &node, JOB);
    jobs.start(root.binding(JOB), BOB.principal, &pin, CAPS, 2)
        .unwrap();
    drop(jobs);

    let objects = root.dir();
    for invoker in [ALICE, BOB] {
        let name = records::name(principal_key(invoker.principal), JOB);
        fs::rename(
            root.record_dir(invoker.principal).join(&name),
            objects.join(&name),
        )
        .unwrap();
    }
    let uppercase_owner = hex(principal_key(ALICE.principal)).to_ascii_uppercase();
    let stray_files = [
        (objects.join("job-zz"), "missing separator"),
        (
            objects.join(format!("job-{uppercase_owner}-{}.v2", hex(INTERRUPTED))),
            "uppercase record owner",
        ),
        (
            objects.join(format!("jobs-{uppercase_owner}.v1")),
            "uppercase store owner",
        ),
    ];
    for (path, contents) in &stray_files {
        fs::write(path, contents).unwrap();
    }

    for _ in 0..2 {
        let mut jobs = Jobs::open(&root.data).unwrap();
        for (invoker, bearer) in [(ALICE, &alice_bearer), (BOB, &bob_bearer)] {
            let progress = jobs.status(&auth, invoker, bearer, &node, JOB).unwrap();
            assert_eq!(
                progress.get("state").and_then(Value::as_str),
                Some("paused")
            );
            let name = records::name(principal_key(invoker.principal), JOB);
            assert!(!objects.join(&name).exists());
            assert!(root.record_dir(invoker.principal).join(name).is_file());
        }
        for (path, contents) in &stray_files {
            assert_eq!(fs::read(path).unwrap(), contents.as_bytes());
        }
    }
}

#[test]
fn third_legacy_record_invalidates_only_its_principal() {
    let (root, node) = FixtureRoot::open();
    let (mut auth, _, alice_bearer) = root.auth(&node);
    let pin = node.read(Select::Head).unwrap();
    let (_, bob_bearer) = attach(&mut auth, &root.data, pin.at(), BOB, BOB_OPS);
    let mut jobs = Jobs::open(&root.data).unwrap();
    root.start(&mut jobs, &node, JOB);
    jobs.start(root.binding(JOB), BOB.principal, &pin, CAPS, 2)
        .unwrap();
    drop(jobs);

    let name = records::name(principal_key(ALICE.principal), JOB);
    let alice_dir = root.record_dir(ALICE.principal);
    let original = alice_dir.join(&name);
    let first_copy = alice_dir.join(format!("legacy-{name}"));
    let flat = root.dir().join(&name);
    let contents = fs::read(&original).unwrap();
    fs::copy(&original, &first_copy).unwrap();
    fs::copy(&original, &flat).unwrap();

    let mut jobs = Jobs::open(&root.data).unwrap();
    assert_eq!(
        jobs.status(&auth, ALICE, &alice_bearer, &node, JOB),
        Err(Code::Unverified)
    );
    let progress = jobs.status(&auth, BOB, &bob_bearer, &node, JOB).unwrap();
    assert_eq!(
        progress.get("state").and_then(Value::as_str),
        Some("paused")
    );
    assert!(!flat.exists());
    for path in [
        original,
        first_copy,
        alice_dir.join(format!("legacy-2-{name}")),
    ] {
        assert_eq!(fs::read(path).unwrap(), contents);
    }
}

#[test]
fn scoped_cancellation_after_memory_drop() {
    let (root, node) = FixtureRoot::open();
    let (auth, _, bearer) = root.auth(&node);
    let pin = node.read(Select::Head).unwrap();
    let alice = principal_key(ALICE.principal);
    let bob = principal_key(BOB.principal);
    for (memory, reopen) in [
        (75_461, false),
        (16_384, false),
        (75_461, true),
        (16_384, true),
    ] {
        let path = root.data_path.join(format!("shrink-{memory}-{reopen}"));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let data = Root::approve_data(path.to_str().unwrap()).unwrap();
        let mut jobs = Jobs::open(&data).unwrap();
        jobs.start(root.binding(JOB), BOB.principal, &pin, CAPS, 2)
            .unwrap();
        for n in 2..=7 {
            root.start(&mut jobs, &node, [n; 32]);
        }
        let alice_dir = path
            .join("local-objects")
            .join(records::DIRECTORY)
            .join(hex(alice));
        let damaged = alice_dir.join(records::name(alice, [2; 32]));
        let allowance = Allowance {
            work: 8 * memory,
            memory,
        };
        if reopen {
            let job = jobs.entry((bob, JOB)).unwrap().record;
            drop(jobs);
            let name = records::name(bob, JOB);
            let original = path
                .join("local-objects")
                .join(records::DIRECTORY)
                .join(hex(bob))
                .join(&name);
            let flat = path.join("local-objects").join(name);
            fs::rename(original, &flat).unwrap();
            let legacy = records::encode(
                bob,
                job,
                records::size(bob, job, None).unwrap(),
                None,
                &mut Allowance::measure().unwrap(),
            )
            .unwrap();
            fs::write(&flat, legacy).unwrap();
            if memory == 16_384 {
                let raw = fs::read(&damaged).unwrap();
                // Exercise flat-layout migration even when that record is corrupt.
                let legacy_path = path
                    .join("local-objects")
                    .join(records::name(alice, [2; 32]));
                fs::rename(&damaged, &legacy_path).unwrap();
                fs::write(legacy_path, &raw[..65]).unwrap();
            }
            jobs = Jobs::open_with(&data, allowance).unwrap();
        }
        jobs.test_allowance = Some(allowance);
        assert!(jobs.cancel(BOB.principal, JOB).unwrap());
        assert!(jobs.scoped_reopen);
        assert!(!jobs.cancel(BOB.principal, JOB).unwrap());
        println!("shrink: memory {memory}, reopened {reopen}, Bob cancelled");
        jobs.test_allowance = None;
        if reopen && memory == 16_384 {
            assert_eq!(fs::metadata(damaged).unwrap().len(), 65);
            assert_eq!(
                jobs.status(&auth, ALICE, &bearer, &node, [2; 32]),
                Err(Code::Unverified)
            );
            println!("shrink: migrated 65-byte Alice record refused only Alice");
        }
        if !reopen {
            assert_progress(
                &mut jobs,
                &auth,
                &node,
                &bearer,
                [3; 32],
                ("running", 0, None),
            );
            jobs.advance(ALICE.principal, [3; 32], &node, 1).unwrap();
            assert_progress(
                &mut jobs,
                &auth,
                &node,
                &bearer,
                [3; 32],
                ("running", 1, None),
            );
            let complete = jobs.finish(ALICE.principal, [3; 32], &node, PAGE).unwrap();
            jobs.fail_before_complete = true;
            assert_eq!(
                jobs.finish(ALICE.principal, [4; 32], &node, PAGE),
                Err(Code::Unavailable)
            );
            assert!(jobs.cancel(ALICE.principal, [4; 32]).unwrap());
            assert_progress(
                &mut jobs,
                &auth,
                &node,
                &bearer,
                [3; 32],
                ("complete", 2, Some(complete)),
            );
            println!("shrink: Running advanced and finished, shared pair survived cancellation");

            // Check the combined cost of loading Bob and publishing a
            // cancellation using an independent measurement of the file.
            jobs.start(root.binding([9; 32]), BOB.principal, &pin, CAPS, 2)
                .unwrap();
            let bob_dir = path
                .join("local-objects")
                .join(records::DIRECTORY)
                .join(hex(bob));
            let cancelled_len = fs::metadata(bob_dir.join(records::name(bob, JOB)))
                .unwrap()
                .len();
            let running_len = fs::metadata(bob_dir.join(records::name(bob, [9; 32])))
                .unwrap()
                .len();
            let work = 2 * cancelled_len + 5 * running_len + 2;
            let peak = 2 * index::ENTRY_BYTES + cancelled_len.max(running_len);
            for (work_delta, memory_delta) in [(-1, 0), (0, -1), (0, 0), (1, 0), (0, 1)] {
                let allowance = Allowance {
                    work: work.checked_add_signed(work_delta).unwrap(),
                    memory: peak.checked_add_signed(memory_delta).unwrap(),
                };
                // Restore the same sealed Running record for each boundary.
                let record_path = bob_dir.join(records::name(bob, [9; 32]));
                let raw = fs::read(&record_path).unwrap();
                jobs.test_allowance = Some(allowance);
                let result = jobs.cancel(BOB.principal, [9; 32]);
                assert_eq!(
                    result,
                    if work_delta < 0 || memory_delta < 0 {
                        Err(Code::LimitExceeded)
                    } else {
                        Ok(true)
                    }
                );
                if result == Ok(true) {
                    fs::write(record_path, raw).unwrap();
                }
                println!(
                    "scoped cancel: {}/{} -> {result:?}",
                    allowance.work, allowance.memory
                );
            }
        }
    }
}

#[test]
fn scoped_read_cost_is_independent_of_other_principals() {
    let (root, node) = FixtureRoot::open();
    let (auth, _, bearer) = root.auth(&node);
    let pin = node.read(Select::Head).unwrap();
    let mut jobs = Jobs::open(&root.data).unwrap();
    root.start(&mut jobs, &node, JOB);
    let page = page_with_internal_whitespace(PAGE, 65_536 - 252 - 1 - 4);
    let reference = jobs.finish(ALICE.principal, JOB, &node, &page).unwrap();
    let len = fs::metadata(root.record_path(JOB)).unwrap().len();
    let read_work = 2 * (reference.bytes() + page.len() as u64 + 4 + 1);
    let allowance = Allowance {
        work: 131_072,
        memory: 16_384,
    };
    let check = |jobs: &mut Jobs, other, records: u64, recovered_work: u64, load_peak: u64| {
        let work = recovered_work + read_work;
        let memory = records * index::ENTRY_BYTES + load_peak.max(8192);
        for (work_delta, memory_delta) in [(-1, 0), (0, -1), (0, 0), (1, 0), (0, 1)] {
            let allowance = Allowance {
                work: work.checked_add_signed(work_delta).unwrap(),
                memory: memory.checked_add_signed(memory_delta).unwrap(),
            };
            jobs.test_allowance = Some(allowance);
            records::VISITS.set(0);
            let result = jobs.read(&auth, ALICE, &bearer, &node, reference.id(), (0, 1));
            assert_eq!(records::VISITS.get(), records as usize);
            assert_eq!(
                result,
                if work_delta < 0 || memory_delta < 0 {
                    Err(Code::LimitExceeded)
                } else {
                    Ok(vec![b'{'])
                }
            );
            println!(
                "scoped read: other {other}, visits {records}, {}/{} -> {result:?}",
                allowance.work, allowance.memory
            );
        }
    };
    for (lo, hi) in [(1, 1), (2, 16), (17, 64)] {
        for n in lo..=hi {
            let id = [n; 32];
            jobs.start(root.binding(id), BOB.principal, &pin, CAPS, 2)
                .unwrap();
            jobs.cancel(BOB.principal, id).unwrap();
        }
        drop(jobs);
        jobs = Jobs::open_with(&root.data, allowance).unwrap();
        assert!(jobs.scoped_reopen);
        jobs.test_allowance = Some(allowance);
        for _ in 0..2 {
            records::VISITS.set(0);
            assert_eq!(
                jobs.read(&auth, ALICE, &bearer, &node, reference.id(), (0, 1)),
                Err(Code::LimitExceeded)
            );
            assert_eq!(records::VISITS.get(), 1);
        }
        check(&mut jobs, hi, 1, 2 * len + 1, len);
        drop(jobs);
        jobs = Jobs::open(&root.data).unwrap();
    }

    // One interrupted cancellation leaves a page for scoped recovery.
    root.start(&mut jobs, &node, INTERRUPTED);
    jobs.fail_before_complete = true;
    assert_eq!(
        jobs.finish(ALICE.principal, INTERRUPTED, &node, OTHER_PAGE),
        Err(Code::Unavailable)
    );
    let pair = prepared(&jobs, INTERRUPTED);
    let page = object_path(&root.data_path, OUTPUT, pair.page.id);
    jobs.fail_after_first_unlink.set(true);
    assert_eq!(
        jobs.cancel(ALICE.principal, INTERRUPTED),
        Err(Code::Unavailable)
    );
    assert!(page.exists());
    let cancelled_len = fs::metadata(root.record_path(INTERRUPTED)).unwrap().len();
    drop(jobs);
    jobs = Jobs::open_with(&root.data, allowance).unwrap();
    assert!(page.exists());
    let record_path = root.record_path(JOB);
    let sealed = fs::read(&record_path).unwrap();
    fs::write(&record_path, &sealed[..65]).unwrap();
    assert_eq!(
        jobs.status(&auth, ALICE, &bearer, &node, JOB),
        Err(Code::Unverified)
    );
    assert!(page.exists());
    fs::write(record_path, sealed).unwrap();
    check(
        &mut jobs,
        64,
        2,
        2 * (len + cancelled_len) + 2 + 3,
        len.max(cancelled_len),
    );
    assert!(!page.exists());
}
