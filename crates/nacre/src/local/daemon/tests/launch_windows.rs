use super::*;
use crate::local::roots::tests::TestTree;

fn data(tree: &TestTree) -> Root {
    Root::approve_data(tree.0.to_str().unwrap()).unwrap()
}

fn record(data: &Root, observer: Generation, worker: Generation) -> Record {
    Record {
        version: RECORD_VERSION,
        principal: "assistant".into(),
        pid: Some(worker.pid),
        exit: None,
        directory: Some(Directory::native(data.directory().identity())),
        cancelled: false,
        observation_lost: false,
        retention_time: None,
        native: Some(NativeRecord {
            observer: Some(observer),
            worker: Some(worker),
            released: true,
            ready: None,
            failure: None,
        }),
    }
}

#[test]
fn launch_arguments_keep_the_relay_option() {
    for relay in [false, true] {
        let fields = daemon::object([
            ("kind", Value::String("full".into())),
            ("relay", Value::Bool(relay)),
        ]);
        let started = Options::from_fields(&fields).unwrap();
        let worker = options(
            OsStr::new(started.kind),
            OsStr::new(started.check_label()),
            OsStr::new(home_router_arg(started)),
            OsStr::new(relay_arg(started)),
        )
        .unwrap();
        let worker = Options::from_fields(&worker).unwrap();
        assert_eq!((worker.relay, worker.home_router), (relay, false));
    }
    assert!(
        options(
            OsStr::new("full"),
            OsStr::new("sample"),
            OsStr::new("0"),
            OsStr::new("2")
        )
        .is_err()
    );
}

#[test]
fn ready_pipe_distinguishes_one_extra_missing_and_closed() {
    for frame in [&[READY][..], &[0], &[READY, READY]] {
        let (mut reader, mut writer) = sidecar_storage_pair().unwrap();
        writer.write_all(frame).unwrap();
        let result = receive_ready(&mut reader, Instant::now() + HANDOFF);
        assert_eq!(
            result.map_err(|error| error.kind()),
            if frame == [READY] {
                Ok(())
            } else {
                Err(io::ErrorKind::InvalidData)
            }
        );
    }
    let (mut reader, writer) = sidecar_storage_pair().unwrap();
    assert_eq!(
        receive_ready(&mut reader, Instant::now())
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    drop(writer);
    assert!(receive_ready(&mut reader, Instant::now() + HANDOFF).is_err());
    await_handoff_close(&reader, Instant::now() + HANDOFF).unwrap();
}

#[test]
fn launch_intent_publication_is_atomic_and_reclaims_an_abandoned_stage() {
    use nacre_host::windows::commit::Operation;

    let tree = TestTree::new();
    let data = data(&tree);
    let jobs = data.launch_jobs().unwrap();
    let _ledger = try_lock(&jobs).unwrap();
    let principal = crate::local::jobs::principal_key("assistant");
    let me = native::generation().unwrap();
    let mut intent = record(&data, me, me);
    intent.pid = None;
    intent.native = Some(NativeRecord::default());
    let name = progress_name(&"13".repeat(32));
    let target = Name::text(&name).unwrap();

    for (barrier, visible) in [
        (Barrier::Before(Operation::Rename), false),
        (Barrier::After(Operation::Rename), true),
    ] {
        let failed = install_intent(&jobs, &target, &intent, &mut |point| {
            if point == barrier {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(())
            }
        });
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(Record::read(&jobs, &name).is_ok(), visible);
        if visible {
            intent.principal = "replacement".into();
            assert_eq!(
                install_intent(&jobs, &target, &intent, &mut |_| Ok(()))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(Record::read(&jobs, &name).unwrap().principal, "assistant");
        }
    }

    let stage = Stage::create(jobs.directory())
        .unwrap()
        .name()
        .to_os_string();
    let stage = stage.to_str().unwrap();
    private::stage(&jobs, stage, br#"{"version":"#).unwrap();
    let recovered = scan_records(&jobs, principal).unwrap();
    assert_eq!((recovered.active, recovered.retained), (0, 0));
    assert!(jobs.directory().probe(&target).unwrap().is_none());
    assert!(
        jobs.directory()
            .probe(&Name::text(stage).unwrap())
            .unwrap()
            .is_none()
    );
}

#[test]
fn reading_launch_progress_does_not_block_exit_publication() {
    let tree = TestTree::new();
    let data = data(&tree);
    let jobs = data.launch_jobs().unwrap();
    let _ledger = try_lock(&jobs).unwrap();
    let id = "18".repeat(32);
    let name = progress_name(&id);
    let me = native::generation().unwrap();
    let mut launch = record(&data, me, me);
    launch.publish(&jobs, &name).unwrap();
    let reading = open_record_sample(&jobs, &Name::text(&name).unwrap()).unwrap();

    settle(&jobs, &id, &mut launch, outcome(3)).unwrap();
    let mut allowance = Allowance::measure_checked().unwrap();
    let snapshot = read_sample(&reading, RECORD_BYTES, &mut allowance).unwrap();
    assert!(Record::decode(&snapshot).unwrap().exit.is_none());
    assert_eq!(
        Record::read(&jobs, &name).unwrap().exit.unwrap().code,
        Some(3)
    );
}

#[test]
fn dead_generations_wait_for_the_launch_lease_and_keep_full_exit_dword() {
    let tree = TestTree::new();
    let data = data(&tree);
    let id = "21".repeat(32);
    let name = progress_name(&id);
    let principal = crate::local::jobs::principal_key("assistant");
    let jobs = data.launch_jobs().unwrap();
    let ledger = try_lock(&jobs).unwrap();
    assert_eq!(lock_ledger(&data).err().unwrap().details().1, Code::Busy);
    assert_eq!(
        lock_until(&jobs, Instant::now()).err().unwrap().kind(),
        io::ErrorKind::TimedOut
    );

    let live = native::generation().unwrap();
    let stale = Generation {
        created: live.created ^ 1,
        ..live
    };
    assert!(!live.exited().unwrap());
    assert!(stale.exited().unwrap());
    let saved = record(&data, stale, stale);
    saved.publish(&jobs, &name).unwrap();
    let launch = acquire_launch_lease(&jobs, &id).unwrap();
    reserve_exit(&jobs, &id).unwrap();
    assert_eq!(scan_records(&jobs, principal).unwrap().active, 1);
    assert!(Record::read(&jobs, &name).unwrap().exit.is_none());
    drop(launch);

    let recovered = scan_records(&jobs, principal).unwrap();
    assert_eq!((recovered.active, recovered.retained), (0, 1));
    let mut saved = Record::read(&jobs, &name).unwrap();
    assert!(saved.observation_lost);
    assert!(saved.exit.is_some());
    assert!(
        jobs.directory()
            .probe(&lease_name(&id).unwrap())
            .unwrap()
            .is_none()
    );

    settle(&jobs, &id, &mut saved, outcome(0xc000_013a)).unwrap();
    drop((ledger, jobs, data));
    let reopened = super::tests::data(&tree).open_launch_jobs().unwrap();
    let exit = Record::read(&reopened, &name).unwrap().exit.unwrap();
    assert_eq!(exit.code.unwrap() as u32, 0xc000_013a);
    assert_eq!(exit.signal, None);
    assert!(lock_until(&reopened, Instant::now() + CLEANUP).is_ok());
}

#[test]
fn ready_status_refuses_missing_same_file_edits_and_replacement() {
    let tree = TestTree::new();
    let data = data(&tree);
    let jobs = data.launch_jobs().unwrap();
    let me = native::generation().unwrap();
    let id = "42".repeat(32);
    let name = status_name(&id);
    let status = Name::text(&name).unwrap();
    let record_name = progress_name(&id);
    let sample = b"checked startup";
    let view = LaunchJobs(jobs.clone());
    let mut remaining = Allowance::measure_checked().unwrap();

    for change in ["edited", "replaced", "missing"] {
        record(&data, me, me).publish(&jobs, &record_name).unwrap();
        write_status(&data, &id, sample).unwrap();
        let saved = Record::read(&jobs, &record_name).unwrap();
        assert_eq!(
            read_progress(&view, &id, &saved, &mut remaining).unwrap(),
            (Some(sample.to_vec()), None)
        );
        match change {
            "edited" => {
                let file = jobs.directory().open_mutable(&status).unwrap();
                file.io().write_all_at(0, b"Checked startup").unwrap();
                file.io().flush().unwrap();
            }
            "replaced" => private::replace(&jobs, &name, sample).unwrap(),
            "missing" => remove(&jobs, &status).unwrap(),
            _ => unreachable!(),
        }
        assert_eq!(
            read_progress(&view, &id, &saved, &mut remaining),
            Err(Code::Unverified),
            "{change}"
        );
    }
}

/// A worker that exits before READY leaves its reason only in its exit.
/// Settlement publishes that failure as the status a client polls for, and
/// the job's progress reads the same failure from it. A worker's published
/// status stays as it was.
#[test]
fn a_worker_exit_before_ready_is_published_as_its_status() {
    let tree = TestTree::new();
    let data = data(&tree);
    let jobs = data.launch_jobs().unwrap();
    let me = native::generation().unwrap();
    let view = LaunchJobs(jobs.clone());
    let mut allowance = Allowance::measure_checked().unwrap();
    // A permission-denied interface response exits with status 3.
    let refused = worker_exit(&Failure::from(Code::PermissionDenied));
    assert_eq!(refused, 211);
    let busy = worker_exit(&Failure::from(Code::Busy));
    let cases = [
        (
            "51",
            outcome(u32::from(refused)),
            None,
            Code::PermissionDenied,
        ),
        ("52", aborted(), Some(busy), Code::Busy),
        ("53", aborted(), None, Code::Unavailable),
    ];
    for (byte, raw, saved_failure, code) in cases {
        let id = byte.repeat(32);
        let name = progress_name(&id);
        let mut launch = record(&data, me, me);
        launch.publish(&jobs, &name).unwrap();
        launch.native.as_mut().unwrap().failure = saved_failure;
        settle(&jobs, &id, &mut launch, raw).unwrap();

        let bytes = private::read(&jobs, &status_name(&id), JSON_BYTES as u64).unwrap();
        let status: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status["ok"], false, "{status}");
        assert_eq!(status["error"]["code"], code.as_str(), "{status}");
        let saved = Record::read(&jobs, &name).unwrap();
        assert_eq!(
            read_progress(&view, &id, &saved, &mut allowance).unwrap().0,
            Some(bytes)
        );
        let hash = *blake3::Hash::from_hex(&id).unwrap().as_bytes();
        let progress = view.progress(hash, "assistant", &mut allowance).unwrap();
        assert_eq!((progress.state, progress.error), ("failed", Some(code)));
    }

    let id = "54".repeat(32);
    let name = progress_name(&id);
    record(&data, me, me).publish(&jobs, &name).unwrap();
    write_status(&data, &id, b"checked startup").unwrap();
    let mut started = Record::read(&jobs, &name).unwrap();
    settle(&jobs, &id, &mut started, outcome(u32::from(refused))).unwrap();
    assert_eq!(
        private::read(&jobs, &status_name(&id), JSON_BYTES as u64).unwrap(),
        b"checked startup"
    );
}

/// The observer and the worker get this process's temporary directory as
/// TEMP and TMP, spelled without the one separator `GetTempPath2W` appends.
#[test]
fn launched_processes_get_the_temporary_directory_as_a_variable_spells_it() {
    let temporary = std::path::PathBuf::from(temporary_directory());
    assert!(
        temporary.is_absolute() && temporary.is_dir(),
        "{temporary:?}"
    );
    // Only a volume root keeps its separator.
    assert!(
        temporary.parent().is_none() || !temporary.as_os_str().to_string_lossy().ends_with('\\'),
        "{temporary:?}"
    );
    assert_eq!(temporary.join(""), std::env::temp_dir());
}
