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

/// The speed of the search that runs now, with a controlled clock.
#[test]
fn a_new_search_takes_no_speed_from_the_one_before() {
    use crate::mining::host::Sample;

    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let statistics = Statistics::default();
    let rate = |now| statistics.values(now).0;
    let mut sample = Sample::default();
    let mut completed = |now| {
        if let Some(rate) = sample.completed(now) {
            statistics.measured(now, Some(rate));
        }
    };

    // The first nonce only starts the clock, however long the setup took.
    completed(at(9_000));
    assert_eq!(rate(at(9_000)), None, "one nonce is no sample");
    for step in 1..=100 {
        completed(at(9_000 + step * 10));
    }
    assert_eq!(rate(at(10_000)), Some(100));

    // The parent changes while that rate is fresh. The next search drops it
    // before its template shows, prepares for longer than a rate lasts and
    // then completes its first nonce.
    assert_eq!(rate(at(10_050)), Some(100), "between the two searches");
    statistics.measured(at(10_100), None);
    assert_eq!(rate(at(10_100)), None, "the old rate on a new search");
    let mut sample = Sample::default();
    sample.range();
    assert_eq!(sample.completed(at(16_500)), None, "setup is no hashing");
    assert_eq!(rate(at(16_500)), None, "no zero for a first nonce");
    let measured = sample.completed(at(17_500));
    assert_eq!(measured, Some(1));
    statistics.measured(at(17_500), measured);
    assert_eq!(rate(at(22_499)), Some(1));
    assert_eq!(rate(at(22_500)), None, "an old sample is not a zero");
}

/// Less than one nonce a second is still not nothing, and neither setup nor
/// the pause between two ranges on one parent lowers a rate.
#[test]
fn a_sample_counts_only_the_time_spent_hashing() {
    use crate::mining::host::Sample;

    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let mut slow = Sample::default();
    assert_eq!(slow.completed(at(0)), None);
    assert_eq!(slow.completed(at(4_000)), Some(1));

    // Two ranges of 600 ms each with a pause of a minute between them.
    let mut short = Sample::default();
    let mut rates = Vec::new();
    for first in [0, 60_000] {
        short.range();
        rates.extend((0..=60).filter_map(|step| short.completed(at(first + step * 10))));
    }
    assert_eq!(rates, [100]);
    assert_eq!(short.short(), None, "a full sample stands");
}

/// A search that finds its block within a second still has a speed.
#[test]
fn a_short_search_has_a_rate_once_it_ends() {
    use crate::mining::host::Sample;

    let start = Instant::now();
    let mut sample = Sample::default();
    assert_eq!(sample.short(), None, "nothing completed");
    assert_eq!(sample.completed(start), None);
    assert_eq!(sample.short(), None, "one nonce is no sample");
    for step in 1..=30u64 {
        let now = start + Duration::from_millis(step * 10);
        assert_eq!(sample.completed(now), None);
    }
    assert_eq!(sample.short(), Some(100));
}
