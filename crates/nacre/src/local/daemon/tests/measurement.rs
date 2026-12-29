use rustix::io::Errno;

use super::*;

#[test]
fn startup_reports_an_absent_measurement_with_a_measured_shortfall() {
    use nacre_order::node::capacity::{Filesystem, Report};

    for (memory, disk) in [(None, Some(0)), (Some(0), None)] {
        let report = Report {
            categories: Default::default(),
            filesystems: vec![Filesystem::bytes_only(".".into(), 0, 1, Some(0), 1, disk)],
            retained_memory: 0,
            additional_memory: 1,
            available_memory: memory,
            memory_shortfall: memory.map(|_| 1),
            inventory_complete: true,
        };
        assert_eq!(report.fit(), Fit::Short);
        let failure = startup_failure(report.admit().unwrap_err());
        assert_eq!(
            (failure.details().0, failure.details().1),
            (3, Code::Unavailable)
        );
    }
}

const CAPACITY_MESSAGE: &str = "The local node requires more capacity.";
const CAPACITY_HINT: &str = "Check available storage and memory, then retry.";
const STORAGE_MESSAGE: &str = "The local node requires more storage.";
const STORAGE_HINT: &str = "Check available storage and disk quotas.";

struct Samples {
    disk: Result<Option<u128>, Errno>,
    memory: Result<Option<u128>, Errno>,
}

impl Source for Samples {
    fn disk(&self, path: &Path) -> Option<u128> {
        self.try_disk(path).unwrap()
    }

    fn memory(&self) -> Option<u128> {
        self.try_memory().unwrap()
    }

    fn try_disk(&self, _: &Path) -> io::Result<Option<u128>> {
        self.disk.map_err(Into::into)
    }

    fn try_memory(&self) -> io::Result<Option<u128>> {
        self.memory.map_err(Into::into)
    }
}

#[test]
fn startup_requires_disk_and_memory_measurements_at_entry() {
    fn check(
        launcher: &Launcher,
        disk: Result<Option<u128>, Errno>,
        memory: Result<Option<u128>, Errno>,
        expected: (Code, &str, &str),
    ) {
        let data = launcher.data_path();
        let options = Options::from_fields(&object([])).unwrap();
        let result = open(launcher, &options, &Samples { disk, memory });
        let error = result
            .err()
            .expect("unusable measurement must stop startup");
        let (exit, code, message, hint) = error.details();
        assert_eq!(exit, 3, "disk={disk:?} memory={memory:?}");
        assert_eq!(
            (code, message, hint),
            expected,
            "disk={disk:?} memory={memory:?}"
        );
        for path in [
            "chain/writer",
            "chain/00000000000000000000.nbe",
            "exam/length.v1",
            "obligations",
            "local-objects",
            "api.port",
        ] {
            assert!(!data.join(path).exists(), "{path} published after {code:?}");
        }
    }
    let (_tree, launcher) = fixture();
    // The startup preflight measures the genesis catalog from the
    // node's local inputs; without them it stops there as missing data.
    copy_node_catalog(launcher.data_path());
    let ample = Ok(Some(u128::MAX));
    let unavailable = (
        Code::Unavailable,
        "The local node could not measure available capacity.",
        "Check that the host can report available storage, memory and file descriptors.",
    );
    let capacity = (Code::LimitExceeded, CAPACITY_MESSAGE, CAPACITY_HINT);
    check(&launcher, Ok(None), ample, unavailable);
    check(&launcher, ample, Ok(None), unavailable);
    check(&launcher, Ok(Some(0)), ample, capacity);
    check(&launcher, ample, Ok(Some(0)), capacity);
    let descriptors = (Code::LimitExceeded, DESCRIPTOR_MESSAGE, DESCRIPTOR_HINT);
    let storage = (Code::LimitExceeded, STORAGE_MESSAGE, STORAGE_HINT);
    for (errno, expected) in [
        (
            Errno::NOENT,
            (Code::MissingData, "Required data is missing.", ""),
        ),
        (
            Errno::IO,
            (
                Code::Unverified,
                "The operation could not verify the required data.",
                "",
            ),
        ),
        (
            Errno::ACCESS,
            (
                Code::PermissionDenied,
                "Permission denied.",
                "Check host file access and permissions.",
            ),
        ),
        (Errno::NFILE, descriptors),
        (Errno::MFILE, descriptors),
        (Errno::NOSPC, storage),
        (Errno::DQUOT, storage),
    ] {
        check(&launcher, Err(errno), ample, expected);
        check(&launcher, ample, Err(errno), expected);
    }

    let data = launcher.data_path();
    copy_tokenizer(data);
    copy_node_catalog(data);
    let options = Options::from_fields(&object([])).unwrap();
    open(
        &launcher,
        &options,
        &Samples {
            disk: ample,
            memory: ample,
        },
    )
    .unwrap();
    assert!(data.join("chain/00000000000000000000.nbe").is_file());
    assert!(data.join("exam/length.v1").is_file());
    assert!(data.join("local-objects/job-records").is_dir());
}

#[cfg(target_os = "macos")]
#[test]
fn startup_jobs_are_in_the_listener_baseline() {
    if !super::descriptor_shortage::descriptor_child(
        "local::daemon::tests::measurement::startup_jobs_are_in_the_listener_baseline",
        "NACRE_TEST_STARTUP_JOBS_DESCRIPTOR_CHILD",
    ) {
        return;
    }

    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_tokenizer(path);
    copy_node_catalog(path);
    let options = Options::from_fields(&object([])).unwrap();
    let (node, _auth_lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let jobs = node.7;
    let data = launcher.root(RootKind::Data).unwrap();
    let measure = || available_descriptors(data.launcher_dir());
    let needed = Sidecar::RELAUNCH_DESCRIPTORS + 5;

    for free in [needed - 1, needed, needed + 1] {
        let _pressure = descriptor_fixture::hold_descriptors(data.launcher_dir(), free);
        let result = measure().and_then(|baseline| {
            assert_eq!(baseline, free as u128);
            sidecar_listener_allowance(Some(baseline))
        });
        if free < needed {
            assert!(matches!(
                result,
                Err(ListenerCapacity::DescriptorIo(error))
                    if error.raw_os_error() == Some(Errno::MFILE.raw_os_error())
            ));
        } else {
            assert_eq!(
                result.unwrap(),
                (free - Sidecar::RELAUNCH_DESCRIPTORS) as u128
            );
        }
        println!(
            "Jobs open, free={free}, sidecar listener fits={}",
            free >= needed
        );
    }

    let _pressure = descriptor_fixture::hold_descriptors(data.launcher_dir(), needed);
    let with_jobs = measure().unwrap();
    drop(jobs);
    let without_jobs = measure().unwrap();
    assert!(without_jobs > with_jobs);
    let _jobs = Jobs::open_checked(data).unwrap();
    assert_eq!(measure().unwrap(), with_jobs);
    println!(
        "listener baseline with Jobs={with_jobs}, after close={without_jobs}, reopened={with_jobs}"
    );
}

#[test]
fn startup_reports_a_reservation_shortage_with_the_entry_capacity_message() {
    use nacre_order::node::Failure as NodeFailure;

    let shortage = || NodeFailure::DiskShortage {
        required: 2,
        available: 1,
    };
    for error in [
        shortage(),
        NodeFailure::from(nacre_exam::Error::Text(nacre_text::Error::Io(
            io::Error::other(shortage()),
        ))),
        NodeFailure::Io(io::Error::other(shortage())),
    ] {
        assert_eq!(
            startup_failure(error).details(),
            (3, Code::LimitExceeded, CAPACITY_MESSAGE, CAPACITY_HINT)
        );
    }
    for (errno, code) in [
        (Errno::NOENT, Code::MissingData),
        (Errno::IO, Code::Unverified),
        (Errno::ACCESS, Code::PermissionDenied),
        (Errno::NFILE, Code::LimitExceeded),
        (Errno::MFILE, Code::LimitExceeded),
    ] {
        let error = || io::Error::from(errno);
        for cause in [
            NodeFailure::Io(error()),
            NodeFailure::Exam(nacre_exam::Error::Text(nacre_text::Error::Io(error()))),
        ] {
            let failure = startup_failure(cause);
            assert_eq!((failure.details().0, failure.details().1), (3, code));
            if code == Code::LimitExceeded {
                assert_eq!(
                    (failure.details().2, failure.details().3),
                    (DESCRIPTOR_MESSAGE, DESCRIPTOR_HINT)
                );
            }
        }
    }
}

#[test]
fn native_storage_errors_take_precedence_at_startup() {
    use nacre_order::node::Failure as NodeFailure;

    let expected = (3, Code::LimitExceeded, STORAGE_MESSAGE, STORAGE_HINT);
    for errno in [Errno::NOSPC, Errno::DQUOT] {
        let error = || io::Error::from_raw_os_error(errno.raw_os_error());
        for failure in [
            startup_failure(NodeFailure::Io(error())),
            startup_failure(NodeFailure::Exam(nacre_exam::Error::Text(
                nacre_text::Error::Io(error()),
            ))),
            super::super::journal_startup_failure(error().into()),
            super::super::unavailable_io(error()),
            Failure::startup_io(error(), Code::Internal.into()),
        ] {
            assert_eq!(failure.details(), expected);
        }
    }
}

#[test]
fn running_node_and_accounting_keep_io_error_codes() {
    use nacre_order::node::Failure as NodeFailure;

    for (errno, code) in [
        (Errno::NOENT, "missing-data"),
        (Errno::ACCESS, "permission-denied"),
        (Errno::MFILE, "limit-exceeded"),
        (Errno::NFILE, "limit-exceeded"),
        (Errno::NOSPC, "limit-exceeded"),
        (Errno::DQUOT, "limit-exceeded"),
    ] {
        let error = || io::Error::from_raw_os_error(errno.raw_os_error());
        for cause in [
            NodeFailure::Io(error()),
            NodeFailure::Exam(nacre_exam::Error::Text(nacre_text::Error::Io(error()))),
            NodeFailure::Io(io::Error::other(NodeFailure::Io(error()))),
        ] {
            assert_eq!(read_code(&cause).as_str(), code);
        }
        assert_eq!(journal_error(error().into()).as_str(), code);
    }
}
