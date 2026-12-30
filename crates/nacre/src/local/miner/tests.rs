use super::*;

#[cfg(unix)]
const PAYOUT: Hash = [7; 32];

#[cfg(unix)]
fn page_setup(data: Option<Hash>, threads: Option<u32>) -> Setup {
    Setup {
        payout: PAYOUT,
        grant: None,
        isolated: false,
        threads,
        start: true,
        data,
    }
}

/// A config root with `setup` as its host mining file.
#[cfg(unix)]
fn config_with(setup: &Setup) -> (super::super::roots::tests::TestTree, Root) {
    let tree = super::super::roots::tests::TestTree::new();
    let config = Root::test_approved(&tree.0);
    private::replace_durable(&config, CONFIG, &setup.encode().unwrap()).unwrap();
    (tree, config)
}

#[test]
fn only_a_private_network_mines_without_peers() {
    for public in 0..PRIVATE_NETWORKS {
        assert_eq!(check_isolated(true, public), Err(Code::PermissionDenied));
        assert_eq!(check_isolated(false, public), Ok(()));
    }
    assert_eq!(check_isolated(true, PRIVATE_NETWORKS), Ok(()));
}

/// A saved start is bound to the directory the node opened as well as its
/// path: another directory moved to the same path, or a start bound to the
/// path alone, does not resume it.
#[cfg(unix)]
#[test]
fn a_saved_start_is_bound_to_the_opened_directory() {
    use std::os::unix::fs::DirBuilderExt;
    let tree = super::super::roots::tests::TestTree::new();
    let path = tree.0.join("data");
    let create = || {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap()
    };
    let identity = || start_identity(&path, &Root::test_approved(&path)).unwrap();
    create();
    let first = identity();
    assert_eq!(identity(), first, "the same directory");
    assert_ne!(first, data_identity(&path), "the path alone");
    std::fs::rename(&path, tree.0.join("aside")).unwrap();
    create();
    let second = identity();
    assert_ne!(first, second, "another directory at the same path");
    let (_tree, config) = config_with(&page_setup(Some(first), Some(1)));
    assert!(autostart(&config, &first).is_some());
    assert_eq!(autostart(&config, &second), None);
    assert_eq!(autostart(&config, &data_identity(&path)), None);
}

/// A saved start resumes only for the data directory it was confirmed for.
#[cfg(unix)]
#[test]
fn a_saved_start_resumes_only_for_its_own_data_directory() {
    let here = data_identity(std::path::Path::new("/home/a/.nacre/data"));
    let other = data_identity(std::path::Path::new("/home/a/.nacre/other"));
    assert_ne!(here, other);
    let (_tree, config) = config_with(&page_setup(Some(here), Some(1)));
    assert_eq!(
        autostart(&config, &here),
        Some(page_setup(Some(here), Some(1)))
    );
    assert_eq!(autostart(&config, &other), None);
    // A start without a bound directory, or a stopped one, resumes nowhere.
    let (_tree, config) = config_with(&page_setup(None, Some(1)));
    assert_eq!(autostart(&config, &here), None);
    let stopped = Setup {
        start: false,
        ..page_setup(Some(here), None)
    };
    let (_tree, config) = config_with(&stopped);
    assert_eq!(autostart(&config, &here), None);
    // The binding reads back as written.
    let bytes = page_setup(Some(here), None).encode().unwrap();
    assert_eq!(Setup::parse(&bytes), Some(page_setup(Some(here), None)));
}

/// `mining run` uses the threads the file asks for, within the cap.
#[cfg(unix)]
#[test]
fn the_terminal_miner_keeps_the_saved_thread_count() {
    let (_tree, config) = config_with(&page_setup(None, Some(1)));
    let asked = MiningConfig {
        payout: PAYOUT,
        grant: None,
        isolated: false,
    };
    let (checked, threads) = asked.checked(&config).unwrap();
    assert_eq!((checked.payout, threads.get()), (PAYOUT, 1));
    let (_tree, config) = config_with(&page_setup(None, None));
    assert_eq!(asked.checked(&config).unwrap().1, workers());
    let other = MiningConfig {
        payout: [8; 32],
        ..asked
    };
    assert!(other.checked(&config).is_err());
}
