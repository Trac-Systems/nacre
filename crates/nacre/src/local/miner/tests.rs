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

/// The page's control thread never waits for a typed password: a pinned
/// grant there mines without its signer, as for a key that does not open.
#[test]
fn only_the_terminal_start_asks_for_the_stake_password() {
    let mut asked = false;
    let opened = signer(Some([3; 32]), Unlock::Never, |_| {
        asked = true;
        Some(())
    });
    assert_eq!((opened, asked), (None, false));
    let opened = signer(Some([3; 32]), Unlock::Terminal, |grant| {
        asked = true;
        Some(grant)
    });
    assert_eq!((opened, asked), (Some([3; 32]), true));
    assert_eq!(signer(None, Unlock::Terminal, |_| Some(())), None);
}

#[test]
fn only_a_private_network_mines_without_peers() {
    for public in 0..PRIVATE_NETWORKS {
        assert_eq!(check_isolated(true, public), Err(Code::PermissionDenied));
        assert_eq!(check_isolated(false, public), Ok(()));
    }
    assert_eq!(check_isolated(true, PRIVATE_NETWORKS), Ok(()));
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
