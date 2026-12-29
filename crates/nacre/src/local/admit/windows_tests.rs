use std::{
    ffi::OsStr,
    fs::OpenOptions,
    num::NonZeroUsize,
    os::windows::{fs::OpenOptionsExt, io::AsHandle},
    time::{Duration, Instant},
};

use nacre_crypto::Net;
use nacre_host::{
    Request,
    windows::{
        files::Name,
        process::{InheritedHandle, Launch, job_budget},
    },
};

use crate::local::{
    auth::{Auth, DATA_LEASE},
    manifest::schema::Code,
    private,
    roots::{Root, tests::TestTree},
};

#[test]
fn win_paused_create_process_does_not_inherit_the_data_lease() {
    let tree = TestTree::new();
    let base = tree.root();
    let config = base.private_child("config", true).unwrap();
    base.private_child("data", true).unwrap();
    let data = Root::approve_data(tree.0.join("data").to_str().unwrap()).unwrap();
    let auth = Auth::start(&data, config.clone(), Net::new(7, 42).unwrap()).unwrap();
    assert!(matches!(Auth::lock_data(&data, &config), Err(Code::Busy)));

    let grants = data.storage_root("grants", false).unwrap();
    let directory = grants.directory();
    let name = Name::text(DATA_LEASE).unwrap();
    let original = directory.probe(&name).unwrap().unwrap();

    // Explicitly inherit a different file opened without sharing. Its
    // sharing failure while suspended proves that inheritance was enabled.
    private::replace(&config, "child-control", b"fixture").unwrap();
    let sentinel_path = tree.0.join("config").join("child-control");
    let exclusive = || {
        OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&sentinel_path)
    };
    let sentinel = exclusive().unwrap();
    let inherited = InheritedHandle::duplicate(sentinel.as_handle()).unwrap();
    let executable = std::env::current_exe().unwrap();
    let mut launch = Launch::new(&executable);
    let arguments = [OsStr::new("--list")];
    let handles = [&inherited];
    let null = OpenOptions::new()
        .read(true)
        .write(true)
        .open("NUL")
        .unwrap();
    let standard = InheritedHandle::duplicate(null.as_handle()).unwrap();
    launch.arguments = &arguments;
    launch.extra_handles = &handles;
    launch.standard = Some([&standard, &standard, &standard]);
    let account = job_budget(u64::MAX);
    let suspended = launch
        .create(
            &account,
            &Request {
                fixed_bytes: 64 * 1024 * 1024,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            },
        )
        .unwrap();
    drop((inherited, sentinel));

    assert_eq!(exclusive().unwrap_err().raw_os_error(), Some(32));
    drop(auth);
    let reopened = Auth::lock_data(&data, &config).unwrap();
    assert_eq!(reopened.identity(), original.identity);
    drop(reopened);
    directory.remove_matching_entry(&name, original).unwrap();

    let child = suspended.resume().unwrap();
    assert_eq!(
        child
            .wait(Instant::now() + Duration::from_secs(20), None)
            .unwrap(),
        0
    );
    assert!(exclusive().is_ok());
}
