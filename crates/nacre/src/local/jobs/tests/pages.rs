use super::super::pages::{
    check_cursor_binding, cursor_text, frame_end, index_len, page_size, slot_range,
};
use super::*;
use crate::local::{
    codec::write_value,
    manifest::schema::{JSON_BYTES, JSON_DEPTH, PAGE_DEFAULT, TEXT_BYTES},
};

const METRIC: &str = "Page<Metric>";
const ENTRY: &str = "Page<Entry>";
const OPS: &str = r#"["jobs/page","jobs/read","jobs/status"]"#;

struct Fixture {
    tree: TestTree,
    node: Node,
    data: Root,
    auth: Auth,
    alice: String,
    bob: String,
    at: At,
    genesis: Hash,
    head_record: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tree = TestTree::new();
        let chain = tree.0.join("chain");
        let mut node = open_node(&chain);
        let genesis = node.tip().release.block_id;
        node.stage_fixture_payment(genesis, [1; 32]).unwrap();
        node.follow([]).unwrap();
        let at = node.read(Select::Head).unwrap().at();
        let head_record = fs::read_dir(chain.join("chain"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "nbe"))
            .max()
            .unwrap();
        let head = fs::read(&head_record).unwrap();
        assert_eq!(head[0], 3);
        assert_eq!(head[1..33], at.block_id);

        let data = data_root(&tree.0, "data");
        let config_path = tree.0.join("config");
        DirBuilder::new().mode(0o700).create(&config_path).unwrap();
        let config = Root::test_approved(&config_path);
        let policy = format!(
            r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{network},"fork":{fork},"operations":{OPS}}},{{"principal":"bob","client":"cli","network":{network},"fork":{fork},"operations":{OPS}}}]}}"#,
            network = at.network,
            fork = at.fork,
        );
        private::replace(&config, POLICY_FILE, policy.as_bytes()).unwrap();
        let mut auth = Auth::start(&data, config, Net::new(at.network, at.fork).unwrap()).unwrap();
        auth.set_test_clock(|| 1_000);
        let (_, alice) = attach(&mut auth, &data, at, ALICE, OPS);
        let (_, bob) = attach(&mut auth, &data, at, BOB, OPS);
        Self {
            tree,
            node,
            data,
            auth,
            alice,
            bob,
            at,
            genesis,
            head_record,
        }
    }

    fn start(&self, jobs: &mut Jobs, principal: Invoker<'_>, id: Hash, collection: Collection) {
        jobs.start_collection(
            self.binding(id),
            principal.principal,
            &self.node.read(Select::Head).unwrap(),
            CAPS,
            2,
            collection,
        )
        .unwrap();
    }

    fn binding(&self, id: Hash) -> JobBinding {
        JobBinding {
            id,
            net: Net::new(self.at.network, self.at.fork).unwrap(),
            grant: Some(GRANT),
            hosting: Hosting::Standalone,
        }
    }

    fn page(&self, jobs: &mut Jobs, id: Hash, cursor: Option<&str>) -> Result<Value> {
        jobs.page(
            &self.auth,
            ALICE,
            &self.alice,
            &self.node,
            &request(id, cursor),
        )
    }

    fn finish(&self, jobs: &mut Jobs, id: Hash, items: &[Value]) -> Result<Reference> {
        jobs.finish_collection(ALICE.principal, id, &self.node, items)
    }

    fn record_path(&self, store: &str, id: Hash) -> PathBuf {
        let principal = principal_key(ALICE.principal);
        self.tree
            .0
            .join(store)
            .join("local-objects")
            .join(records::DIRECTORY)
            .join(hex(principal))
            .join(records::name(principal, id))
    }
}

fn open_jobs(data: &Root) -> Jobs {
    // Concurrent subprocess fixtures can briefly inherit the old file
    // description between fork and exec. Wait only for that lock release.
    let start = std::time::Instant::now();
    loop {
        match Jobs::open(data) {
            Ok(jobs) => return jobs,
            Err(Code::Busy) if start.elapsed() < std::time::Duration::from_secs(2) => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => panic!("open job fixture: {error:?}"),
        }
    }
}

fn data_root(parent: &Path, name: &str) -> Root {
    let path = parent.join(name);
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    Root::approve_data(path.to_str().unwrap()).unwrap()
}

fn initial(kind: &str, limit: Option<u32>, extra: &str) -> Result<Collection> {
    let (name, query) = if kind == METRIC {
        (
            "compute/benchmark",
            r#""source":{"head":true},"backend":"cpu""#,
        )
    } else {
        ("model/diff", r#""from":{"height":"0"},"to":{"head":true}"#)
    };
    let codec = OperationCodec::new(name)?;
    let limit = limit.map_or(String::new(), |limit| format!(r#","limit":{limit}"#));
    let input = codec.decode_request(format!("{{{query}{limit}{extra}}}").as_bytes())?;
    Collection::new(&codec, &input)
}

fn request(id: Hash, cursor: Option<&str>) -> Value {
    let mut fields = std::collections::BTreeMap::from([("job_id".into(), Value::String(hex(id)))]);
    if let Some(cursor) = cursor {
        fields.insert("cursor".into(), Value::String(cursor.into()));
    }
    Value::Object(fields)
}

fn items(at: At, kind: &str, count: u32) -> Vec<Value> {
    (0..count)
        .map(|n| {
            if kind == METRIC {
                object([
                    ("at", branch::at_value(at)),
                    ("name", Value::String("fixture".into())),
                    ("unit", Value::String("count".into())),
                    ("value", Value::String(n.to_string())),
                ])
            } else {
                object([
                    ("at", branch::at_value(at)),
                    ("id", Value::String(hex([0; 32]))),
                    ("kind", Value::String("fixture".into())),
                    ("account", Value::String(hex([1; 32]))),
                    ("asset", Value::String(hex([2; 32]))),
                    ("amount", Value::String(n.to_string())),
                    ("unlock", Value::Null),
                ])
            }
        })
        .collect()
}

fn record(jobs: &Jobs, id: Hash) -> Record {
    jobs.entry((principal_key(ALICE.principal), id))
        .unwrap()
        .record
}

fn result(jobs: &Jobs, id: Hash) -> Output {
    let State::Complete(output) = record(jobs, id).state else {
        panic!("job must be complete")
    };
    output
}

#[test]
fn collection_producer_cannot_advance_or_publish_at_expiry() {
    let mut fixture = Fixture::new();
    let mut jobs = open_jobs(&fixture.data);
    let id = [1; 32];
    jobs.start_collection(
        fixture.binding(id),
        ALICE.principal,
        &fixture.node.read(Select::Head).unwrap(),
        Caps {
            expiry: Some(fixture.at.height + 1),
            ..CAPS
        },
        1,
        initial(METRIC, Some(1), "").unwrap(),
    )
    .unwrap();
    fixture
        .node
        .stage_fixture_payment(fixture.at.block_id, [1; 32])
        .unwrap();
    fixture.node.follow([]).unwrap();

    let status = |jobs: &mut Jobs| {
        jobs.status(&fixture.auth, ALICE, &fixture.alice, &fixture.node, id)
            .unwrap()
    };
    let before = status(&mut jobs);
    assert_eq!(before.get("state").unwrap().as_str(), Some("paused"));
    let advance = jobs.advance(ALICE.principal, id, &fixture.node, 1);
    let finish = fixture.finish(&mut jobs, id, &items(fixture.at, METRIC, 1));
    assert_eq!((advance, finish), (Err(Code::Expired), Err(Code::Expired)));
    assert_eq!(status(&mut jobs), before);
}

fn grammar() {
    for limit in [0, 1, 2, 19, 20, 21, 99, 100, 101] {
        for kind in [METRIC, ENTRY] {
            let actual = initial(kind, Some(limit), "");
            if (1..=100).contains(&limit) {
                assert!(actual.is_ok(), "{kind} limit {limit}");
            } else {
                assert!(
                    matches!(actual, Err(Code::InvalidArgument)),
                    "{kind} limit {limit}"
                );
            }
        }
    }
    for extra in [r#","cursor":null"#, r#","cursor":"first""#] {
        assert!(matches!(
            initial(METRIC, None, extra),
            Err(Code::InvalidArgument)
        ));
    }
    let scalar = OperationCodec::new("jobs/status").unwrap();
    assert!(matches!(
        Collection::new(&scalar, &request(JOB, None)),
        Err(Code::InvalidArgument)
    ));

    let frame = OperationCodec::new("jobs/page").unwrap();
    for invalid in [r#","cursor":null"#, r#","limit":20"#] {
        let raw = format!(r#"{{"job_id":"{}"{invalid}}}"#, hex(JOB));
        assert_eq!(
            frame.decode_request(raw.as_bytes()),
            Err(Code::InvalidArgument)
        );
    }
    for len in [TEXT_BYTES - 1, TEXT_BYTES, TEXT_BYTES + 1] {
        let value = Value::String("x".repeat(len));
        assert_eq!(
            cursor_text(&value),
            if len <= TEXT_BYTES {
                Ok(value.as_str().unwrap())
            } else {
                Err(Code::TooLarge)
            }
        );
    }
    assert_eq!(cursor_text(&Value::Null), Err(Code::InvalidArgument));

    // No well-typed Page<Metric> or Page<Entry> can approach these two
    // envelope limits. Drive the production length and depth checks directly.
    for envelope in [JSON_BYTES - 1, JSON_BYTES, JSON_BYTES + 1] {
        let body = envelope - br#"{"ok":true,"data":}"#.len();
        assert_eq!(
            page_size(body as u64),
            if envelope <= JSON_BYTES {
                Ok(body as u32)
            } else {
                Err(Code::TooLarge)
            }
        );
    }
    for depth in [JSON_DEPTH - 1, JSON_DEPTH, JSON_DEPTH + 1] {
        let value = (3..depth).fold(Value::Null, |value, _| Value::Array(vec![value]));
        let result = write_value(&mut io::sink(), &value, 3);
        assert_eq!(
            result.map_err(|error| error.kind()),
            if depth <= JSON_DEPTH {
                Ok(())
            } else {
                Err(io::ErrorKind::FileTooLarge)
            }
        );
    }
    assert_eq!(frame_end(u64::MAX - 36, 31), Ok(u64::MAX - 1));
    assert_eq!(frame_end(u64::MAX - 35, 31), Ok(u64::MAX));
    assert_eq!(frame_end(u64::MAX - 34, 31), Err(Code::LimitExceeded));
    assert_eq!(slot_range(0, 0), Err(Code::StaleCursor));
    assert_eq!(slot_range(0, 1), Ok(96..176));
    assert_eq!(slot_range(1, 3), Ok(176..256));
    assert_eq!(slot_range(2, 3), Ok(256..336));
    assert_eq!(slot_range(3, 3), Err(Code::StaleCursor));
    let upper = (u64::MAX - 96) / 80;
    assert_eq!(index_len(upper - 1), Ok(96 + (upper - 1) * 80));
    assert_eq!(index_len(upper), Ok(96 + upper * 80));
    assert_eq!(index_len(upper + 1), Err(Code::LimitExceeded));
}

fn legacy_records(fixture: &Fixture) {
    let store = "legacy";
    let data = data_root(&fixture.tree.0, store);
    let mut jobs = Jobs::open(&data).unwrap();
    let pin = fixture.node.read(Select::Head).unwrap();
    jobs.start(fixture.binding(JOB), ALICE.principal, &pin, CAPS, 2)
        .unwrap();
    jobs.finish(ALICE.principal, JOB, &fixture.node, PAGE)
        .unwrap();
    drop(jobs);
    let mut jobs = Jobs::open(&data).unwrap();
    assert_eq!(
        fixture.page(&mut jobs, JOB, None),
        Ok(decode_document(PAGE, METRIC).unwrap())
    );
    drop(jobs);

    let path = fixture.record_path(store, JOB);
    let sealed = fs::read(&path).unwrap();
    let old_name = format!("jobs-{}.v1", hex(principal_key(ALICE.principal)));
    fs::remove_file(path).unwrap();
    fs::write(
        fixture
            .tree
            .0
            .join(store)
            .join("local-objects")
            .join(old_name),
        &sealed[65..],
    )
    .unwrap();
    let mut jobs = Jobs::open(&data).unwrap();
    assert_eq!(fixture.page(&mut jobs, JOB, None), Err(Code::Unverified));
}

fn streams(fixture: &Fixture) {
    let mut jobs = open_jobs(&fixture.data);
    let mut serial = 10_u8;
    for kind in [METRIC, ENTRY] {
        for (limit, multiple) in [(1, 2), (2, 2), (19, 2), (20, 2), (21, 2), (99, 2), (100, 2)] {
            let center = multiple * limit;
            for count in [0, 1, center - 1, center, center + 1] {
                let id = [serial; 32];
                serial += 1;
                let collection =
                    initial(kind, (limit != PAGE_DEFAULT as u32).then_some(limit), "").unwrap();
                fixture.start(&mut jobs, ALICE, id, collection);
                let items = items(fixture.at, kind, count);
                let descriptor = fixture.finish(&mut jobs, id, &items).unwrap();
                let output = result(&jobs, id);
                let parts = count.div_ceil(limit).max(1);
                assert_eq!(output.parts.map(NonZeroU64::get), Some(u64::from(parts)));
                let raw_descriptor = jobs
                    .read(
                        &fixture.auth,
                        ALICE,
                        &fixture.alice,
                        &fixture.node,
                        descriptor.id(),
                        (0, 4096),
                    )
                    .unwrap();
                let artifact = decode_document(&raw_descriptor, ARTIFACT).unwrap();
                assert_eq!(artifact.get("kind").unwrap().as_str(), Some(kind));
                assert_eq!(artifact.get("at"), Some(&branch::at_value(fixture.at)));
                assert_eq!(
                    artifact.get("parts").unwrap().as_str(),
                    Some(parts.to_string().as_str())
                );
                assert_eq!(
                    artifact.get("digest").unwrap().as_str(),
                    Some(hex(output.page.id).as_str())
                );
                let raw = jobs
                    .read(
                        &fixture.auth,
                        ALICE,
                        &fixture.alice,
                        &fixture.node,
                        output.page.id,
                        (0, 1_048_576),
                    )
                    .unwrap();
                assert_eq!(raw.len() as u64, output.page.bytes);
                assert_eq!(
                    artifact.get("bytes").unwrap().as_str(),
                    Some(raw.len().to_string().as_str())
                );
                let mut expected = api_hasher(kind);
                expected.update(&raw);
                assert_eq!(expected.finalize(), output.page.id);
                if count == 0 && kind == METRIC {
                    assert_eq!(raw, STREAM);
                    assert_eq!(hex(output.page.id), DIGEST);
                }
                let mut cursor = None::<String>;
                let mut rest = raw.as_slice();
                for ordinal in 0..parts {
                    if count == 41 && limit == 20 {
                        // Each individual ordinal opens cold using the
                        // previous token produced before the process restart.
                        drop(jobs);
                        jobs = open_jobs(&fixture.data);
                    }
                    let actual = fixture.page(&mut jobs, id, cursor.as_deref()).unwrap();
                    let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
                    let expected = decode_document(&rest[4..4 + len], kind).unwrap();
                    assert_eq!(actual, expected);
                    let start = (ordinal * limit) as usize;
                    let end = (start + limit as usize).min(items.len());
                    assert_eq!(
                        actual.get("items").unwrap().as_array(),
                        Some(&items[start..end])
                    );
                    cursor = actual
                        .get("next_cursor")
                        .unwrap()
                        .as_str()
                        .map(str::to_owned);
                    assert_eq!(cursor.is_none(), ordinal + 1 == parts);
                    rest = &rest[4 + len..];
                }
                assert!(rest.is_empty());
            }
        }
    }
}

fn retry_and_corruption(fixture: &Fixture) -> (Hash, String) {
    let id = JOB;
    let mut jobs = open_jobs(&fixture.data);
    let collection = initial(METRIC, Some(1), "").unwrap();
    fixture.start(&mut jobs, ALICE, id, collection);
    let codec = OperationCodec::new("compute/benchmark").unwrap();
    let first = codec
        .decode_request(br#"{"source":{"head":true},"backend":"cpu","limit":1}"#)
        .unwrap();
    let changed = codec
        .decode_request(br#"{"source":{"head":true},"backend":"other","limit":1}"#)
        .unwrap();
    check_cursor_binding(
        principal_key(ALICE.principal),
        record(&jobs, id),
        &codec,
        &first,
        &changed,
    );
    let initial = items(fixture.at, METRIC, 3);
    assert_eq!(
        jobs.finish(ALICE.principal, id, &fixture.node, PAGE),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        fixture.finish(&mut jobs, id, &items(fixture.at, ENTRY, 3)),
        Err(Code::InvalidArgument)
    );
    jobs.fail_before_complete = true;
    assert_eq!(
        fixture.finish(&mut jobs, id, &initial),
        Err(Code::Unavailable)
    );
    assert_eq!(fixture.page(&mut jobs, id, None), Err(Code::MissingData));
    drop(jobs);
    let mut jobs = open_jobs(&fixture.data);
    assert_eq!(fixture.page(&mut jobs, id, None), Err(Code::MissingData));
    assert_eq!(
        fixture.finish(&mut jobs, id, &initial[..2]),
        Err(Code::StaleReference)
    );
    let mut changed = initial.clone();
    changed.swap(0, 1);
    assert_eq!(
        fixture.finish(&mut jobs, id, &changed),
        Err(Code::StaleReference)
    );
    let descriptor = fixture.finish(&mut jobs, id, &initial).unwrap();
    let path = fixture.record_path("data", id);
    let published = records::PUBLICATIONS.get();
    let stamp = fs::metadata(&path).unwrap();
    let sealed = fs::read(&path).unwrap();
    assert_eq!(fixture.finish(&mut jobs, id, &initial), Ok(descriptor));
    assert_eq!(records::PUBLICATIONS.get(), published);
    assert_eq!(fs::metadata(&path).unwrap().ino(), stamp.ino());
    assert_eq!(fs::read(&path).unwrap(), sealed);
    let page = fixture.page(&mut jobs, id, None).unwrap();
    let cursor = page
        .get("next_cursor")
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();

    let mut forged = cursor.as_bytes().to_vec();
    forged[0] = if forged[0] == b'A' { b'B' } else { b'A' };
    let forged = std::str::from_utf8(&forged).unwrap();
    assert_eq!(
        fixture.page(&mut jobs, id, Some(forged)),
        Err(Code::StaleCursor)
    );
    for size in [TEXT_BYTES - 1, TEXT_BYTES, TEXT_BYTES + 1] {
        let text = "x".repeat(size);
        assert_eq!(
            fixture.page(&mut jobs, id, Some(&text)),
            Err(if size <= TEXT_BYTES {
                Code::StaleCursor
            } else {
                Code::TooLarge
            })
        );
    }
    fixture.start(&mut jobs, ALICE, INTERRUPTED, collection);
    fixture.finish(&mut jobs, INTERRUPTED, &initial).unwrap();
    assert_eq!(
        fixture.page(&mut jobs, INTERRUPTED, Some(&cursor)),
        Err(Code::StaleCursor)
    );
    assert_eq!(
        jobs.page(
            &fixture.auth,
            BOB,
            &fixture.bob,
            &fixture.node,
            &request(id, Some(&cursor))
        ),
        Err(Code::NotFound)
    );
    fixture.start(&mut jobs, BOB, id, collection);
    jobs.finish_collection(BOB.principal, id, &fixture.node, &initial)
        .unwrap();
    assert_eq!(
        jobs.page(
            &fixture.auth,
            BOB,
            &fixture.bob,
            &fixture.node,
            &request(id, Some(&cursor))
        ),
        Err(Code::StaleCursor)
    );

    // Replace the record while its original entry is still in memory.
    // Each slot is intact but belongs to the other ordinal.
    let tail = sealed.len() - index_len(3).unwrap() as usize;
    let second = slot_range(1, 3).unwrap();
    let third = slot_range(2, 3).unwrap();
    let second = tail + second.start as usize..tail + second.end as usize;
    let third = tail + third.start as usize..tail + third.end as usize;
    let mut swapped = sealed.clone();
    swapped[second.clone()].copy_from_slice(&sealed[third.clone()]);
    swapped[third].copy_from_slice(&sealed[second]);
    let replacement = path.with_extension("replacement");
    fs::copy(&path, &replacement).unwrap();
    fs::write(&replacement, swapped).unwrap();
    fs::rename(&replacement, &path).unwrap();
    assert_eq!(
        fixture.page(&mut jobs, id, Some(&cursor)),
        Err(Code::Unverified)
    );
    assert!(fixture.page(&mut jobs, id, None).is_ok());
    println!("replaced index: swapped intact slots refused for the stored ordinal");

    // Slot tampering is refused even by a process that already loaded the
    // sealed record. A cold open also checks the enclosing record seal.
    let mut edited = sealed.clone();
    edited[tail + 176] ^= 1;
    fs::write(&path, edited).unwrap();
    assert_eq!(
        fixture.page(&mut jobs, id, Some(&cursor)),
        Err(Code::Unverified)
    );
    drop(jobs);
    let mut jobs = open_jobs(&fixture.data);
    assert_eq!(fixture.page(&mut jobs, id, None), Err(Code::Unverified));
    fs::write(&path, sealed).unwrap();
    drop(jobs);
    let mut jobs = open_jobs(&fixture.data);

    // Use a different job for each immutable-copy failure so the directory
    // stamps for the branch check below still describe its actual files.
    for (n, kind) in [METRIC, ARTIFACT, METRIC, ARTIFACT].into_iter().enumerate() {
        let damaged = [n as u8 + 90; 32];
        fixture.start(&mut jobs, ALICE, damaged, collection);
        fixture.finish(&mut jobs, damaged, &initial).unwrap();
        let output = result(&jobs, damaged);
        let object = if kind == METRIC {
            output.page
        } else {
            output.descriptor
        };
        let path = object_path(&fixture.tree.0.join("data"), kind, object.id);
        let mut bytes = fs::read(&path).unwrap();
        if n < 2 {
            // Damage the last page while requesting page zero.
            *bytes.last_mut().unwrap() ^= 1;
        } else {
            bytes.pop();
        }
        replace_bytes(&path, &bytes);
        drop(jobs);
        jobs = open_jobs(&fixture.data);
        assert_eq!(
            fixture.page(&mut jobs, damaged, None),
            Err(Code::Unverified)
        );
        assert_eq!(
            jobs.status(&fixture.auth, ALICE, &fixture.alice, &fixture.node, damaged),
            Err(Code::Unverified)
        );
        assert_eq!(
            fixture.finish(&mut jobs, damaged, &initial),
            Err(Code::Unverified)
        );
    }
    (id, cursor)
}

fn page_budget(fixture: &Fixture) {
    let id = [99; 32];
    let mut jobs = open_jobs(&fixture.data);
    let collection = initial(ENTRY, Some(20), "").unwrap();
    fixture.start(&mut jobs, ALICE, id, collection);
    let items = items(fixture.at, ENTRY, 601);
    let reference = fixture.finish(&mut jobs, id, &items).unwrap();
    let output = result(&jobs, id);
    let raw = fs::read(object_path(
        &fixture.tree.0.join("data"),
        ENTRY,
        output.page.id,
    ))
    .unwrap();
    let framed = 4 + u64::from(u32::from_le_bytes(raw[..4].try_into().unwrap()));
    let work = 2 * (96 + 80) + 4 * framed + 2 * reference.bytes();
    let scratch = 32 * framed + 32_768;
    assert!(work < raw.len() as u64);
    drop(jobs);
    let mut jobs = open_jobs(&fixture.data);
    let resident = jobs.index.usage().resident().unwrap();
    let expected = fixture.page(&mut jobs, id, None).unwrap();
    for (work_delta, memory_delta) in [(-1, 0), (0, 0), (1, 0), (0, -1), (0, 1)] {
        jobs.test_allowance = Some(Allowance {
            work: work.checked_add_signed(work_delta).unwrap(),
            memory: resident + scratch.checked_add_signed(memory_delta).unwrap(),
        });
        assert_eq!(
            fixture.page(&mut jobs, id, None),
            if work_delta < 0 || memory_delta < 0 {
                Err(Code::LimitExceeded)
            } else {
                Ok(expected.clone())
            }
        );
    }
}

#[test]
fn scoped_page_uses_one_work_allowance() {
    let fixture = Fixture::new();
    let mut jobs = open_jobs(&fixture.data);
    let id = JOB;
    let principal = ALICE.principal;
    let caps = Caps {
        requests: 1,
        fee_cap: 9,
        spend_cap: 11,
        expiry: None,
    };
    jobs.start(
        fixture.binding(id),
        principal,
        &fixture.node.read(Select::Head).unwrap(),
        caps,
        1,
    )
    .unwrap();
    jobs.finish(principal, id, &fixture.node, PAGE).unwrap();
    let output = result(&jobs, id);
    let load = jobs.index.usage().needed().unwrap().work;
    let page = ReadCost::checked(output, false, output.page.bytes as usize)
        .unwrap()
        .work;
    println!(
        "single_load={load} cold_page={page} two_loads_plus_page={}",
        2 * load + page
    );
    assert_eq!(page, 638);
    jobs.enter_scoped_mode();
    for work in [load + page - 1, load + page, load + page + 1] {
        jobs.test_allowance = Some(Allowance {
            work,
            memory: 1 << 22,
        });
        records::VISITS.set(0);
        let result = fixture.page(&mut jobs, id, None).map(|_| ());
        let visits = records::VISITS.get();
        println!("work={work} visits={visits} result={result:?}");
        assert_eq!(visits, 1);
        assert_eq!(
            result,
            if work < load + page {
                Err(Code::LimitExceeded)
            } else {
                Ok(())
            }
        );
    }
}

#[test]
fn collection_requires_running_before_preparing_output() {
    let fixture = Fixture::new();
    let mut jobs = open_jobs(&fixture.data);
    let collection = initial(METRIC, Some(1), "").unwrap();
    jobs.queue(
        fixture.binding(JOB),
        ALICE.principal,
        &fixture.node.read(Select::Head).unwrap(),
        CAPS,
        1,
        Some(collection),
    )
    .unwrap();
    let objects = fixture.tree.0.join("data/local-objects");
    let files_before = fs::read_dir(&objects).unwrap().count();
    let path = fixture.record_path("data", JOB);
    let queued = fs::read(&path).unwrap();
    let items = items(fixture.at, METRIC, 1);
    assert_eq!(
        fixture.finish(&mut jobs, JOB, &items),
        Err(Code::StaleReference)
    );
    assert_eq!(fs::read(&path).unwrap(), queued);
    jobs.fail(ALICE.principal, JOB, Code::Internal).unwrap();
    let failed = fs::read(&path).unwrap();
    assert_eq!(
        fixture.finish(&mut jobs, JOB, &items),
        Err(Code::StaleReference)
    );
    assert_eq!(fs::read(&path).unwrap(), failed);
    assert_eq!(fs::read_dir(&objects).unwrap().count(), files_before);
}

fn file_budget(fixture: &Fixture) {
    let id = [4; 32];
    let collection = initial(METRIC, Some(2), "").unwrap();
    let items = items(fixture.at, METRIC, 41);
    let probe = data_root(&fixture.tree.0, "probe");
    let mut jobs = Jobs::open(&probe).unwrap();
    fixture.start(&mut jobs, ALICE, id, collection);
    jobs.fail_before_complete = true;
    assert_eq!(
        fixture.finish(&mut jobs, id, &items),
        Err(Code::Unavailable)
    );
    let intent = fs::metadata(fixture.record_path("probe", id))
        .unwrap()
        .len();
    let descriptor = fixture.finish(&mut jobs, id, &items).unwrap();
    let complete = fs::metadata(fixture.record_path("probe", id))
        .unwrap()
        .len();
    let output = result(&jobs, id);
    let bytes = fs::read(object_path(
        &fixture.tree.0.join("probe"),
        METRIC,
        output.page.id,
    ))
    .unwrap();
    let mut pages = bytes.as_slice();
    let mut peak = 0;
    while !pages.is_empty() {
        let framed = 4 + u32::from_le_bytes(pages[..4].try_into().unwrap()) as u64;
        peak = peak.max(framed);
        pages = &pages[framed as usize..];
    }
    let trailer = 96 + 21 * 80;
    let work = 2 * trailer + bytes.len() as u64 - 4 * 21
        + 4 * bytes.len() as u64
        + 16 * (bytes.len() as u64 + descriptor.bytes())
        + 3 * (intent + complete);
    let memory =
        index::ENTRY_BYTES + trailer + descriptor.bytes() + (32 * peak + 32_768).max(complete);
    let files = [bytes.len() as u64, descriptor.bytes(), intent, complete];
    let blocks: u64 = files.into_iter().map(|size| size.div_ceil(4096) + 1).sum();
    let inodes = files.len() as u64;
    for (n, (work_delta, memory_delta, blocks_delta, inodes_delta)) in [
        (-1, 0, 0, 0),
        (0, 0, 0, 0),
        (1, 0, 0, 0),
        (0, -1, 0, 0),
        (0, 1, 0, 0),
        (0, 0, -1, 0),
        (0, 0, 1, 0),
        (0, 0, 0, -1),
        (0, 0, 0, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("allowance-{n}");
        let data = data_root(&fixture.tree.0, &name);
        let mut jobs = Jobs::open(&data).unwrap();
        fixture.start(&mut jobs, ALICE, id, collection);
        jobs.test_allowance = Some(Allowance {
            work: work.checked_add_signed(work_delta).unwrap(),
            memory: memory.checked_add_signed(memory_delta).unwrap(),
        });
        resources::TEST_DISK.set(Some((
            blocks.checked_add_signed(blocks_delta).unwrap(),
            inodes.checked_add_signed(inodes_delta).unwrap(),
        )));
        let publications = records::PUBLICATIONS.get();
        let actual = fixture.finish(&mut jobs, id, &items);
        resources::TEST_DISK.set(None);
        if [work_delta, memory_delta, blocks_delta, inodes_delta]
            .into_iter()
            .any(|delta| delta < 0)
        {
            assert_eq!(actual, Err(Code::LimitExceeded), "{name}");
            assert_eq!(records::PUBLICATIONS.get(), publications);
            assert!(matches!(record(&jobs, id).state, State::Running));
            jobs.test_allowance = None;
            assert_eq!(fixture.finish(&mut jobs, id, &items), Ok(descriptor));
        } else {
            assert_eq!(actual, Ok(descriptor), "{name}");
        }
    }
}

fn retained_intent(fixture: &Fixture) {
    let data = data_root(&fixture.tree.0, "retained");
    let mut jobs = Jobs::open(&data).unwrap();
    let id = [1; 32];
    let collection = initial(ENTRY, Some(1), "").unwrap();
    fixture.start(&mut jobs, ALICE, id, collection);
    jobs.fail_before_complete = true;
    let items = items(fixture.at, ENTRY, 2);
    assert_eq!(
        fixture.finish(&mut jobs, id, &items),
        Err(Code::Unavailable)
    );
    let original = record(&jobs, id);
    let path = fixture.record_path("retained", id);
    let bytes = fs::read(&path).unwrap();

    // Populate retained slots through the production index admission and
    // accounting functions without creating a thousand unrelated disk files.
    let principal = principal_key(ALICE.principal);
    let settled = Record {
        state: State::Cancelled(None),
        ..original
    };
    for n in 2..=RETAINED_JOBS {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(n as u64).to_le_bytes());
        let job = Record { id, ..settled };
        let key = (principal, id);
        jobs.index.check_start(key).unwrap();
        let size = records::size(principal, job, None).unwrap();
        let usage = jobs.index.usage_after(key, size).unwrap();
        jobs.index.reserve(principal, job).unwrap();
        jobs.index.apply(key, job, false, size, usage);
    }
    let next = jobs.start_collection(
        fixture.binding([255; 32]),
        ALICE.principal,
        &fixture.node.read(Select::Head).unwrap(),
        CAPS,
        2,
        collection,
    );
    assert_eq!(next, Err(Code::Busy));
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert_eq!(
        record(&jobs, id).state.live_output().unwrap().page.id,
        original.state.live_output().unwrap().page.id
    );
}

fn branch_replay(mut fixture: Fixture, id: Hash, cursor: &str) {
    let mut jobs = open_jobs(&fixture.data);
    let original = fixture.node.read(Select::Head).unwrap().snapshot();
    let alternate = fixture
        .node
        .stage_fixture_payment(fixture.genesis, [2; 32])
        .unwrap();
    let alternate = fixture
        .node
        .stage_fixture_payment(alternate, [2; 32])
        .unwrap();
    fixture.node.follow([]).unwrap();
    assert_eq!(
        fixture.node.read(Select::Head).unwrap().at().block_id,
        alternate
    );
    assert_eq!(
        fixture.page(&mut jobs, id, Some(cursor)),
        Err(Code::StaleCursor)
    );

    // Replay the original publication after the real alternative branch.
    // The coordinator validates every Head and reconstructs its revision.
    // Records past the commit inventory's end are an uncommitted
    // suffix and a sealed record is bound to its slot, so the saved Head can
    // no longer be appended as a raw copy. The writer publishes the original
    // tip again, which journals the same Head (tag and block ID).
    let chain = fixture.tree.0.join("chain");
    let journal = chain.join("chain");
    drop(jobs);
    fixture.node.fixture_select(original.head.block_id).unwrap();
    drop(fixture.node);
    let last = fs::read_dir(&journal)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| stem.parse::<u64>().is_ok())
        })
        .max()
        .unwrap();
    assert_eq!(
        fs::read(last).unwrap()[..33],
        fs::read(&fixture.head_record).unwrap()[..33]
    );
    fixture.node = open_node(&chain);
    let replayed = fixture.node.read(Select::Head).unwrap().snapshot();
    assert_eq!(replayed.head, original.head);
    assert_eq!(replayed.split_id, original.split_id);
    assert!(replayed.revision > original.revision);
    let mut jobs = open_jobs(&fixture.data);
    assert_eq!(
        fixture.page(&mut jobs, id, Some(cursor)),
        Err(Code::StaleCursor)
    );
    assert_eq!(fixture.page(&mut jobs, id, None), Err(Code::WrongBranch));
}

#[test]
fn pilot_handles_frozen_pages() {
    grammar();
    let fixture = Fixture::new();
    legacy_records(&fixture);
    streams(&fixture);
    let (id, cursor) = retry_and_corruption(&fixture);
    page_budget(&fixture);
    file_budget(&fixture);
    retained_intent(&fixture);
    branch_replay(fixture, id, &cursor);
}
