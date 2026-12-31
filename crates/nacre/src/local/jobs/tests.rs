use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};

use nacre_codec::Encode;
use nacre_replay::parse_hash;

use rustix::io::Errno;

use super::{
    test_node::{Node, open_node},
    *,
};

#[path = "tests/pages.rs"]
mod pages;
mod regressions;
use crate::local::{
    admit::{Admission, Attempt, Authorized, Caller, Check, Effect, EffectPermit, Policy},
    auth::{Client, GrantId as HandleId, Peer},
    codec::{ControlCodec, OperationCodec},
    grants::POLICY_FILE,
    journal::{AttemptId, Budget, Debit, EffectId, Journal},
    manifest::entries::CONTROLS,
    private,
    roots::tests::TestTree,
    spend::{Limits, Training},
    units::{BudgetExpiry, WorkHeight},
};

const ALICE: Invoker<'_> = Invoker {
    principal: "alice",
    client: Client::Cli,
};
const BOB: Invoker<'_> = Invoker {
    principal: "bob",
    client: Client::Cli,
};
const GRANT: GrantId = GrantId([7; 32]);
const ACCOUNT: Hash = [6; 32];
const JOB: Hash = [1; 32];
const INTERRUPTED: Hash = [2; 32];
const CANCELLED: Hash = [3; 32];
const CAPS: Caps = Caps {
    requests: 1,
    fee_cap: 0,
    spend_cap: 0,
    expiry: Some(20),
};
const PAGE: &[u8] = br#"{"items":[],"next_cursor":null}"#;
const OTHER_PAGE: &[u8] = br#"{"next_cursor":null,"items":[]}"#;
const STREAM: &[u8; 35] = b"\x1f\0\0\0{\"items\":[],\"next_cursor\":null}";
const DIGEST: &str = "969b3862953a44550f6f51ecf122654620e1d4fe7b3431b4ffc8914702b55a36";
const ALICE_OPS: &str = r#"["jobs/read","jobs/status","work/build"]"#;
const BOB_OPS: &str = r#"["jobs/read","jobs/status"]"#;

fn control(auth: &mut Auth, index: usize, who: Invoker<'_>, bearer: &str, body: &str) -> Value {
    let entry = &CONTROLS[index];
    let raw = auth
        .dispatch(
            entry.path,
            body.as_bytes(),
            Peer::test_launcher(who),
            Some(bearer),
        )
        .unwrap();
    ControlCodec(entry).decode_response(&raw).unwrap()
}

fn attach(auth: &mut Auth, data: &Root, at: At, who: Invoker<'_>, ops: &str) -> (HandleId, String) {
    let body = format!(
        r#"{{"principal":"{}","client":"cli","network":{},"fork":{},"operations":{ops},"seconds":60}}"#,
        who.principal, at.network, at.fork,
    );
    let response = control(auth, 0, who, &Auth::read_bootstrap(data).unwrap(), &body);
    assert_eq!(response.get("ok"), Some(&Value::Bool(true)));
    let fields = response.get("data").unwrap();
    let field = |key| fields.get(key).unwrap().as_str().unwrap();
    (HandleId::from_wire(field("id")), field("handle").into())
}

struct JobPolicy(At);

impl Policy for JobPolicy {
    type Intent = At;
    type HumanReview = ();

    fn height(&self) -> Result<WorkHeight> {
        Ok(WorkHeight::new(self.0.height))
    }

    fn anchor(&self, _: &Check<'_, (), At>, intent: &At) -> Result<Option<At>> {
        assert_eq!(*intent, self.0);
        Ok(Some(self.0))
    }

    fn training(&self, check: &Check<'_, (), At>) -> Result<Authorized<At, Training>> {
        assert_eq!(check.operation, "work/build");
        Ok(Authorized {
            authority: Training::WorkOnly {
                account: ACCOUNT,
                grant: [8; 32],
            },
            intent: self.0,
            limits: Limits {
                grant: GRANT,
                caps: Budget {
                    requests: CAPS.requests,
                    amounts: Debit::default(),
                },
                expiry: CAPS
                    .expiry
                    .map(|height| BudgetExpiry(WorkHeight::new(height))),
            },
            debit: Debit::default(),
        })
    }
}

fn admit_work<'a>(
    admission: &'a Admission<JobPolicy>,
    handle: &HandleId,
    binding: JobBinding,
    id: Hash,
) -> Result<EffectPermit<'a, JobPolicy>> {
    admission.admit(
            Caller::Job { invoking: ALICE, handle, binding },
            "work/build",
            format!(
                r#"{{"agent":{{"source":{{"head":true}},"profile":"fixture","budget":{{"account":"{}","key_id":0,"fee_cap":"0","spend_cap":"0","expiry":"20","requests":1}},"signals":0}}}}"#,
                hex(ACCOUNT),
            ).as_bytes(),
            Attempt::Work { id: AttemptId(id), effect: EffectId(JOB), kind: Effect::Work },
        )
}

fn check_reads(jobs: &mut Jobs, auth: &Auth, node: &Node, bearer: &str, descriptor: Reference) {
    let mut read = |id, range| jobs.read(auth, ALICE, bearer, node, id, range);
    let digest = parse_hash(DIGEST).unwrap();
    let raw = read(descriptor.id(), (0, READ_BYTES as u32)).unwrap();
    assert_eq!(raw.len() as u64, descriptor.bytes());
    let artifact = decode_document(&raw, ARTIFACT).unwrap();
    let field = |key| artifact.get(key).unwrap().as_str().unwrap();
    assert_eq!(field("kind"), OUTPUT);
    assert_eq!(
        artifact.get("at"),
        Some(&branch::at_value(
            node.read(Select::Height(1)).unwrap().at()
        ))
    );
    assert_eq!(field("parts"), "1");
    assert_eq!(field("bytes"), "35");
    assert_eq!(field("digest"), DIGEST);
    assert_eq!(read(digest, (0, READ_BYTES as u32)).unwrap(), STREAM);
    assert_eq!(read(digest, (1, 3)).unwrap(), STREAM[1..4]);
    assert_eq!(read(digest, (34, 8)).unwrap(), STREAM[34..]);
    for (id, bytes) in [(digest, 35), (descriptor.id(), descriptor.bytes())] {
        for len in [0, 1, 2, READ_BYTES - 1, READ_BYTES, READ_BYTES + 1] {
            let actual = read(id, (0, len as u32)).map(|raw| raw.len());
            let expected = if (1..=READ_BYTES).contains(&len) {
                Ok(len.min(bytes as usize))
            } else {
                Err(Code::InvalidArgument)
            };
            assert_eq!(actual, expected);
        }
        assert_eq!(read(id, (bytes - 1, 1)).unwrap().len(), 1);
        assert_eq!(read(id, (bytes, 1)).unwrap(), b"");
        assert_eq!(read(id, (bytes + 1, 1)), Err(Code::InvalidArgument));
    }
}

fn assert_progress(
    jobs: &mut Jobs,
    auth: &Auth,
    node: &Node,
    bearer: &str,
    id: Hash,
    expected: (&str, u64, Option<Reference>),
) {
    let (state, done, result) = expected;
    let progress = jobs.status(auth, ALICE, bearer, node, id).unwrap();
    OperationCodec::new("jobs/status")
        .unwrap()
        .encode_result(&progress)
        .unwrap();
    assert_eq!(progress.get("state").and_then(Value::as_str), Some(state));
    assert_eq!(progress.get("job_id"), Some(&Value::String(hex(id))));
    assert_eq!(progress.get("done"), Some(&Value::String(done.to_string())));
    assert_eq!(progress.get("total").and_then(Value::as_str), Some("2"));
    assert_eq!(
        progress.get("result"),
        Some(&result.map_or(Value::Null, Reference::into_value))
    );
}

fn object_path(data: &Path, kind: &str, id: Hash) -> PathBuf {
    let suffix = format!("-{kind}-{}", hex(id));
    let matches: Vec<_> = fs::read_dir(data.join("local-objects"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .ends_with(&suffix)
        })
        .collect();
    assert_eq!(matches.len(), 1);
    matches[0].clone()
}

fn replace_bytes(path: &Path, bytes: &[u8]) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
}

#[test]
fn startup_preserves_layout_and_session_failures() {
    let tree = TestTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let objects = tree.0.join("local-objects");
    let layout = objects.join(records::DIRECTORY);
    drop(ObjectStore::open(&data).unwrap());

    for (blocks, inodes, fits) in [(1, 1, false), (2, 0, false), (2, 1, true), (3, 2, true)] {
        resources::TEST_DISK.set(Some((blocks, inodes)));
        let opened = Jobs::open_checked(&data);
        resources::TEST_DISK.set(None);
        if fits {
            drop(opened.unwrap());
            fs::remove_dir(&layout).unwrap();
        } else {
            assert!(matches!(opened, Err(Failure::StorageShort)));
            assert!(!layout.exists());
        }
        println!("job layout: {blocks} blocks, {inodes} inodes, fits={fits}");
    }

    fs::write(&layout, b"not a directory").unwrap();
    assert!(matches!(
        Jobs::open_checked(&data),
        Err(Failure::Interface(Code::Unavailable))
    ));
    assert_eq!(fs::read(&layout).unwrap(), b"not a directory");
    fs::remove_file(&layout).unwrap();

    let allowance = Allowance {
        work: 4096,
        memory: 4096,
    };
    let cases = [
        (
            Errno::MFILE,
            Code::LimitExceeded,
            Some(RefusalReason::DescriptorShortage),
        ),
        (
            Errno::NFILE,
            Code::LimitExceeded,
            Some(RefusalReason::DescriptorShortage),
        ),
        (
            Errno::NOSPC,
            Code::LimitExceeded,
            Some(RefusalReason::StorageShort),
        ),
        (
            Errno::DQUOT,
            Code::LimitExceeded,
            Some(RefusalReason::StorageShort),
        ),
        (
            Errno::ACCESS,
            Code::PermissionDenied,
            Some(RefusalReason::HostAccessDenied),
        ),
        (Errno::IO, Code::Unavailable, None),
    ];
    for (errno, code, reason) in cases {
        let failure = Jobs::open_measured(&data, allowance, |_| Err(errno.into()))
            .err()
            .unwrap();
        let (exit, actual_code, message, hint) = failure.details();
        assert_eq!((exit, actual_code), (3, code));
        assert_eq!(failure.reason(), reason);
        if let Some(reason) = reason {
            assert_eq!((message, hint), reason.text());
        }
        let mut envelope = Vec::new();
        failure.write_json_failure(&mut envelope).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&envelope).unwrap(),
            serde_json::json!({"ok": false, "error": {
                "code": code.as_str(), "message": message, "hint": hint, "deadline": null
            }})
        );
        println!(
            "job session: errno {}, {code:?}, {reason:?}",
            errno.raw_os_error()
        );
        drop(Jobs::open_checked(&data).unwrap());
    }

    let jobs = Jobs::open_checked(&data).unwrap();
    assert!(matches!(
        Jobs::open_checked(&data),
        Err(Failure::Interface(Code::Busy))
    ));
    let owner = principal_key(ALICE.principal);
    let scope = layout.join(hex(owner));
    DirBuilder::new().mode(0o700).create(&scope).unwrap();
    let record = scope.join(records::name(owner, JOB));
    std::os::unix::fs::symlink(&record, &record).unwrap();
    let error = records::load_checked(
        &jobs.dir,
        jobs.objects.directory(),
        None,
        &jobs.session,
        &mut { allowance },
    );
    assert!(
        matches!(error, Err(records::LoadError::Io(error)) if error.raw_os_error() == Some(Errno::LOOP.raw_os_error()))
    );
    drop(jobs);
    assert!(matches!(
        Jobs::open_checked(&data),
        Err(Failure::Interface(Code::Unavailable))
    ));

    // An isolated short record switches to scoped recovery and leaves other principals usable.
    fs::remove_file(&record).unwrap();
    fs::write(&record, b"short").unwrap();
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
    let mut jobs = Jobs::open_checked(&data).unwrap();
    assert!(jobs.scoped_reopen);
    assert!(matches!(
        jobs.scoped_index(owner, &mut { allowance }),
        Err(Code::Unverified)
    ));
    assert!(
        jobs.scoped_index(principal_key(BOB.principal), &mut { allowance })
            .unwrap()
            .unwrap()
            .entries()
            .next()
            .is_none()
    );
}

#[test]
fn reviewed_check_recovers_the_exact_build_binding() {
    let tree = TestTree::new();
    let node = open_node(&tree.0.join("chain"));
    let data_path = tree.0.join("data");
    DirBuilder::new().mode(0o700).create(&data_path).unwrap();
    let data = Root::approve_data(data_path.to_str().unwrap()).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let net = Net::new(pin.at().network, pin.at().fork).unwrap();
    let binding = JobBinding {
        id: JOB,
        net,
        grant: Some(GRANT),
        hosting: Hosting::Standalone,
    };
    let mut build = crate::agent::build::Scope::new(
        JobBinding {
            id: [4; 32],
            ..binding
        },
        principal_key(ALICE.principal),
        &pin,
    )
    .unwrap();
    build.teacher_review = Some([5; 32]);
    let reference = Reference::declared("EditPayload", 20, [6; 32]).unwrap();
    {
        let mut jobs = Jobs::open(&data).unwrap();
        jobs.queue_check_for(
            (binding, super::super::source::WORK_CHECK_LOCAL),
            ALICE.principal,
            &pin,
            CAPS,
            CheckInput {
                payload: reference,
                proposed_tips: 0,
            },
            Some(build),
        )
        .unwrap();
        assert!(jobs.check_build(ALICE.principal, JOB, build).is_ok());
    }
    let mut jobs = Jobs::open(&data).unwrap();
    assert!(jobs.check_build(ALICE.principal, JOB, build).is_ok());
    let mut other = build;
    other.job.id = [8; 32];
    assert_eq!(
        jobs.check_build(ALICE.principal, JOB, other),
        Err(Code::StaleReference)
    );
    let (_, _, saved, input) = jobs.check_input(ALICE.principal, JOB, &node).unwrap();
    assert_eq!(saved.at(), pin.at());
    assert_eq!(input.payload, reference);
    let reopened = jobs
        .status_bound(ALICE.principal, net, &node, JOB, |code| code)
        .unwrap();
    assert_eq!(
        reopened.get("state").and_then(Value::as_str),
        Some("failed")
    );
    assert_eq!(
        reopened.get("error").and_then(Value::as_str),
        Some("stale-reference")
    );
}

#[test]
fn pilot_handles_job_result_reopen() {
    let tree = TestTree::new();
    let chain = tree.0.join("chain");
    let mut node = open_node(&chain);
    let genesis = node.tip().release.block_id;
    let first = node.stage_fixture_payment(genesis, [1; 32]).unwrap();
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let at = pin.at();
    assert_eq!(at.height, 1);
    let net = Net::new(at.network, at.fork).unwrap();

    let data_path = tree.0.join("data");
    let config_path = tree.0.join("config");
    for path in [&data_path, &config_path] {
        DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let data = Root::approve_data(data_path.to_str().unwrap()).unwrap();
    let binding = |id| JobBinding {
        id,
        net,
        grant: Some(GRANT),
        hosting: Hosting::Standalone,
    };
    let mut service = Jobs::open_checked(&data).unwrap();
    assert!(
        !data_path
            .join("local-objects")
            .join(records::DIRECTORY)
            .join(hex(principal_key(ALICE.principal)))
            .exists()
    );
    let header = pin.header().unwrap();
    let block_bytes = header.encode_to_vec();
    let block = Reference::declared("BlockHeader", block_bytes.len() as u64, header.id()).unwrap();
    service
        .publisher_mut()
        .scoped(ALICE.principal, &pin, None)
        .retain_checked(block, &mut block_bytes.as_slice())
        .unwrap();
    let check_block = |jobs: &mut Jobs, node: &Node| {
        let pin = node.read(Select::At(at)).unwrap();
        let scope = jobs.publisher_mut().scoped(ALICE.principal, &pin, None);
        let opened = scope.resolve("BlockHeader", block).unwrap();
        assert_eq!(
            opened.read(0, block_bytes.len() as u32).unwrap(),
            block_bytes
        );
    };
    let config = Root::test_approved(&config_path);
    private::replace(&config, POLICY_FILE, format!(
        r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{network},"fork":{fork},"operations":{ALICE_OPS}}},{{"principal":"bob","client":"cli","network":{network},"fork":{fork},"operations":{BOB_OPS}}}]}}"#,
        network = at.network,
        fork = at.fork,
    ).as_bytes()).unwrap();
    let start_auth = || {
        let mut auth = Auth::start(&data, config.clone(), net).unwrap();
        auth.set_test_clock(|| 1_000);
        auth
    };

    let mut jobs = service;
    assert!(matches!(Jobs::open(&data), Err(Code::Busy)));
    let mut auth = start_auth();
    let (alice_handle, alice) = attach(&mut auth, &data, at, ALICE, ALICE_OPS);
    let admission = Admission::new(
        auth,
        Journal::open(&data).unwrap(),
        JobPolicy(at),
        Hosting::Standalone,
    );
    admission.register_grant(GRANT).unwrap();
    admit_work(&admission, &alice_handle, binding(JOB), [1; 32])
        .unwrap()
        .execute(|_, checked, _| {
            assert_eq!(*checked, pin.at());
            jobs.start(binding(JOB), ALICE.principal, &pin, CAPS, 2)
        })
        .unwrap();
    jobs.advance(ALICE.principal, JOB, &node, 1).unwrap();
    assert_eq!(
        jobs.advance(ALICE.principal, JOB, &node, 3),
        Err(Code::InvalidArgument)
    );

    // The injected error leaves both objects installed and only a private
    // prepared record. Neither ID is readable yet.
    jobs.fail_before_complete = true;
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, PAGE),
        Err(Code::Unavailable)
    );
    let pending = jobs.entry((principal_key(ALICE.principal), JOB)).unwrap();
    let State::Prepared(output) = pending.record.state else {
        panic!("missing prepared result")
    };
    let digest = parse_hash(DIGEST).unwrap();
    assert_eq!(output.page.id, digest);
    assert_eq!(
        fs::read(object_path(&data_path, OUTPUT, digest)).unwrap(),
        STREAM
    );
    let descriptor = output.descriptor.typed(ARTIFACT).unwrap();
    assert!(object_path(&data_path, ARTIFACT, descriptor.id()).is_file());
    admission
        .update(|auth, _| {
            assert_progress(&mut jobs, auth, &node, &alice, JOB, ("running", 1, None));
            for id in [descriptor.id(), digest] {
                assert_eq!(
                    jobs.read(auth, ALICE, &alice, &node, id, (0, 1)),
                    Err(Code::NotFound)
                );
            }
        })
        .unwrap();

    let completed = [4; 32];
    jobs.start(
        JobBinding {
            grant: None,
            ..binding(completed)
        },
        ALICE.principal,
        &pin,
        CAPS,
        1,
    )
    .unwrap();
    let completed = jobs
        .finish(
            ALICE.principal,
            completed,
            &node,
            br#"{ "items":[],"next_cursor":null}"#,
        )
        .unwrap();
    admission
        .update(|auth, _| {
            assert_eq!(
                jobs.read(auth, ALICE, &alice, &node, completed.id(), (0, 1)),
                Ok(vec![b'{'])
            );
        })
        .unwrap();

    // Two other admitted records model interruption before preparation and
    // cancellation after preparation. Their effects are inert fixtures.
    for id in [INTERRUPTED, CANCELLED] {
        jobs.start(
            JobBinding {
                grant: None,
                ..binding(id)
            },
            ALICE.principal,
            &pin,
            CAPS,
            2,
        )
        .unwrap();
    }
    jobs.fail_before_complete = true;
    assert_eq!(
        jobs.finish(ALICE.principal, CANCELLED, &node, OTHER_PAGE),
        Err(Code::Unavailable)
    );
    assert!(jobs.cancel(ALICE.principal, CANCELLED).unwrap());
    assert!(!jobs.cancel(ALICE.principal, CANCELLED).unwrap());
    check_block(&mut jobs, &node);

    // Restart the job store, the authority and the branch archive.
    drop(jobs);
    drop(admission);
    drop(node);
    let node = open_node(&chain);
    let mut jobs = Jobs::open(&data).unwrap();
    check_block(&mut jobs, &node);
    let journal = Journal::open(&data).unwrap();
    assert_eq!(journal.usage(GRANT).unwrap().requests, 1);
    assert_eq!(
        fs::metadata(
            data_path
                .join("local-objects")
                .join(records::DIRECTORY)
                .join(hex(principal_key(ALICE.principal)))
                .join(records::name(principal_key(ALICE.principal), JOB))
        )
        .unwrap()
        .permissions()
        .mode()
            & 0o777,
        0o600
    );
    let record = jobs
        .entry((principal_key(ALICE.principal), JOB))
        .unwrap()
        .record;
    let saved = record.binding().unwrap();
    assert_eq!(saved.id, JOB);
    assert_eq!(saved.net, net);
    assert_eq!(saved.grant, Some(GRANT));
    assert!(saved.hosting == Hosting::Standalone);
    assert_eq!(At::from(record.at), at);
    assert_eq!(record.caps, CAPS);

    let mut auth = start_auth();
    assert_eq!(
        jobs.status(&auth, ALICE, &alice, &node, JOB),
        Err(Code::Unauthenticated)
    );
    let (alice_handle, alice) = attach(&mut auth, &data, at, ALICE, ALICE_OPS);
    let admission = Admission::new(auth, journal, JobPolicy(at), Hosting::Standalone);
    admission.register_grant(GRANT).unwrap();
    assert!(matches!(
        admit_work(&admission, &alice_handle, binding(JOB), [2; 32]),
        Err(Code::LimitExceeded)
    ));
    admission
        .update(|auth, _| {
            assert_progress(&mut jobs, auth, &node, &alice, JOB, ("paused", 1, None));
            assert_progress(
                &mut jobs,
                auth,
                &node,
                &alice,
                INTERRUPTED,
                ("paused", 0, None),
            );
            assert_progress(
                &mut jobs,
                auth,
                &node,
                &alice,
                CANCELLED,
                ("cancelled", 0, None),
            );
            for id in [descriptor.id(), digest] {
                assert_eq!(
                    jobs.read(auth, ALICE, &alice, &node, id, (0, 1)),
                    Err(Code::NotFound)
                );
            }
        })
        .unwrap();
    assert_eq!(
        jobs.finish(ALICE.principal, INTERRUPTED, &node, PAGE),
        Err(Code::StaleReference)
    );
    assert_eq!(
        jobs.finish(ALICE.principal, CANCELLED, &node, OTHER_PAGE),
        Err(Code::Cancelled)
    );
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, OTHER_PAGE),
        Err(Code::StaleReference)
    );
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, PAGE),
        Ok(descriptor)
    );
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, PAGE),
        Ok(descriptor)
    );
    assert_eq!(
        jobs.finish(ALICE.principal, JOB, &node, OTHER_PAGE),
        Err(Code::StaleReference)
    );
    assert!(!jobs.cancel(ALICE.principal, JOB).unwrap());
    admission
        .update(|auth, _| {
            assert_progress(
                &mut jobs,
                auth,
                &node,
                &alice,
                JOB,
                ("complete", 2, Some(descriptor)),
            );
            check_reads(&mut jobs, auth, &node, &alice, descriptor);
        })
        .unwrap();

    // Reopen a committed result after an ordinary restart and after append.
    drop(jobs);
    drop(admission);
    drop(node);
    let mut node = open_node(&chain);
    let mut jobs = Jobs::open(&data).unwrap();
    let mut auth = start_auth();
    let (alice_handle, alice) = attach(&mut auth, &data, at, ALICE, ALICE_OPS);
    let (_, bob) = attach(&mut auth, &data, at, BOB, BOB_OPS);
    assert_progress(
        &mut jobs,
        &auth,
        &node,
        &alice,
        JOB,
        ("complete", 2, Some(descriptor)),
    );
    let bob_status = jobs.status(&auth, BOB, &bob, &node, JOB);
    assert_eq!(bob_status, Err(Code::NotFound));
    node.stage_fixture_payment(first, [1; 32]).unwrap();
    node.follow([]).unwrap();
    check_reads(&mut jobs, &auth, &node, &alice, descriptor);
    for id in [descriptor.id(), digest] {
        assert_eq!(
            jobs.read(&auth, BOB, &bob, &node, id, (0, 1)),
            Err(Code::NotFound)
        );
        assert_eq!(
            jobs.read(&auth, BOB, &alice, &node, id, (0, 1)),
            Err(Code::PermissionDenied)
        );
    }

    let revoked = control(
        &mut auth,
        1,
        ALICE,
        &alice,
        &format!(r#"{{"id":"{}"}}"#, alice_handle.as_str()),
    );
    assert_eq!(revoked.get("ok"), Some(&Value::Bool(true)));
    for id in [descriptor.id(), digest] {
        assert_eq!(
            jobs.read(&auth, ALICE, &alice, &node, id, (0, 1)),
            Err(Code::Unauthenticated)
        );
    }
    let (_, alice) = attach(&mut auth, &data, at, ALICE, ALICE_OPS);

    // Check both the typed name and the exact installed bytes.
    let bytes = object_path(&data_path, OUTPUT, digest);
    let changed = bytes.with_file_name(
        bytes
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace(OUTPUT, "Page<Entry>"),
    );
    fs::rename(&bytes, &changed).unwrap();
    for id in [descriptor.id(), digest] {
        assert_eq!(
            jobs.read(&auth, ALICE, &alice, &node, id, (0, 1)),
            Err(Code::NotFound)
        );
    }
    fs::rename(changed, &bytes).unwrap();
    replace_bytes(&bytes, &STREAM[..34]);
    for id in [descriptor.id(), digest] {
        assert_eq!(
            jobs.read(&auth, ALICE, &alice, &node, id, (0, 1)),
            Err(Code::Unverified)
        );
    }
    let mut corrupt = *STREAM;
    corrupt[4..].copy_from_slice(OTHER_PAGE);
    replace_bytes(&bytes, &corrupt);
    assert_eq!(
        jobs.read(&auth, ALICE, &alice, &node, digest, (0, 1)),
        Err(Code::Unverified)
    );
    replace_bytes(&bytes, STREAM);
    let artifact = object_path(&data_path, ARTIFACT, descriptor.id());
    let original = fs::read(&artifact).unwrap();
    let mut corrupt = original.clone();
    corrupt[0] = b'[';
    replace_bytes(&artifact, &corrupt);
    assert_eq!(
        jobs.read(&auth, ALICE, &alice, &node, descriptor.id(), (0, 1)),
        Err(Code::Unverified)
    );
    replace_bytes(&artifact, &original);
    check_reads(&mut jobs, &auth, &node, &alice, descriptor);

    let mut replacement = genesis;
    for _ in 0..3 {
        replacement = node.stage_fixture_payment(replacement, [2; 32]).unwrap();
    }
    node.follow([]).unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, replacement);
    for id in [descriptor.id(), digest] {
        assert_eq!(
            jobs.read(&auth, ALICE, &alice, &node, id, (0, 1)),
            Err(Code::WrongBranch)
        );
    }
    assert_eq!(
        jobs.status(&auth, ALICE, &alice, &node, JOB),
        Err(Code::WrongBranch)
    );

    regressions::recovery();
    regressions::limits();
    regressions::storage();
    regressions::capacity();
    regressions::candidates();
    regressions::publications_and_disk();
    regressions::access();
    regressions::follower();
}
