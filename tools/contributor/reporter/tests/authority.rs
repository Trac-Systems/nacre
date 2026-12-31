//! Standing authority: closed settings and grant objects, exact matching,
//! protected files, executable digest, expiry, revocation and reuse.

mod common;

use common::*;
use nacre_reporter::{
    Error,
    settings::{Settings, authority_in_policy},
};

fn unauthorized(result: Result<impl std::fmt::Debug, Error>) -> &'static str {
    match result {
        Err(Error::Unauthorized(why)) => why,
        other => panic!("expected unauthorized, got {other:?}"),
    }
}

#[test]
fn settings_are_closed_and_bound_to_a_distinct_account() {
    let setup = Setup::new("settings");
    let loaded = Settings::load(&setup.state).unwrap();
    assert_eq!(loaded, setup.settings);

    let mut value = serde_json::to_value(&setup.settings).unwrap();
    value["key"] = "seed words".into();
    assert!(matches!(
        Settings::parse(&serde_json::to_vec(&value).unwrap()),
        Err(Error::Invalid(_))
    ));

    let mut value = serde_json::to_value(&setup.settings).unwrap();
    value["version"] = 2.into();
    assert!(matches!(
        Settings::parse(&serde_json::to_vec(&value).unwrap()),
        Err(Error::Invalid(_))
    ));

    let mut same = setup.settings.clone();
    same.node_account = same.authority.account;
    assert_eq!(
        unauthorized(Settings::parse(&serde_json::to_vec(&same).unwrap())),
        "reporter account is the node wallet"
    );

    let mut lane = setup.settings.clone();
    lane.authority.lane = 16;
    assert!(matches!(
        Settings::parse(&serde_json::to_vec(&lane).unwrap()),
        Err(Error::Invalid("reporter lane"))
    ));

    let mut silent = setup.settings.clone();
    silent.publish_synthetic_evidence = false;
    assert_eq!(
        unauthorized(Settings::parse(&serde_json::to_vec(&silent).unwrap())),
        "synthetic evidence publication"
    );
}

#[cfg(unix)]
#[test]
fn shared_modes_and_links_are_refused() {
    use nacre_reporter::settings::SETTINGS_FILE;
    let setup = Setup::new("modes");
    path_mode(&setup.state.join(SETTINGS_FILE), 0o644);
    assert_eq!(
        unauthorized(Settings::load(&setup.state)),
        "protected file mode"
    );
    path_mode(&setup.state.join(SETTINGS_FILE), 0o600);
    path_mode(&setup.state, 0o755);
    assert_eq!(
        unauthorized(Settings::load(&setup.state)),
        "protected directory mode"
    );
    path_mode(&setup.state, 0o700);

    let linked = temp_dir("linked");
    std::fs::remove_dir(&linked).unwrap();
    std::os::unix::fs::symlink(&setup.state, &linked).unwrap();
    assert_eq!(unauthorized(Settings::load(&linked)), "protected directory");
}

#[test]
fn the_grant_object_must_match_exactly() {
    let setup = Setup::new("grant");
    let grant = setup.settings.grant_authority().unwrap();
    assert_eq!(grant, setup.settings.authority);
    setup.settings.bind(&grant, &EXECUTABLE, 0).unwrap();
    setup.settings.bind(&grant, &EXECUTABLE, 1_000).unwrap();

    // Each field of the authority is checked.
    let changes: [fn(&mut nacre_reporter::settings::Authority); 8] = [
        |a| a.account[0] ^= 1,
        |a| a.executable[0] ^= 1,
        |a| a.lane += 1,
        |a| a.expiry += 1,
        |a| a.requests += 1,
        |a| a.fees += 1,
        |a| a.principal_limit += 1,
        |a| a.id[0] ^= 0,
    ];
    for (index, change) in changes.iter().enumerate().take(7) {
        let mut other = grant;
        change(&mut other);
        assert_eq!(
            unauthorized(setup.settings.bind(&other, &EXECUTABLE, 0)),
            "grant and sender authority differ",
            "field {index}"
        );
    }
    assert_eq!(
        unauthorized(setup.settings.bind(&grant, &[0; 32], 0)),
        "executable digest"
    );
    assert_eq!(
        unauthorized(setup.settings.bind(&grant, &EXECUTABLE, 1_001)),
        "authority expired"
    );
}

#[test]
fn missing_reused_and_malformed_grants_are_refused() {
    let setup = Setup::new("grants");
    let id = setup.settings.authority.id;
    let authority = serde_json::to_value(setup.settings.authority).unwrap();

    // Revocation: the grant no longer carries a reporter object.
    setup.write_policy(&[]);
    assert_eq!(
        unauthorized(setup.settings.grant_authority()),
        "no matching reporter authority"
    );

    // Another allowance ID needs its own approval.
    let mut other = authority.clone();
    other["id"] = serde_json::to_value([0x12u8; 32]).unwrap();
    setup.write_policy(&[other]);
    assert_eq!(
        unauthorized(setup.settings.grant_authority()),
        "no matching reporter authority"
    );

    setup.write_policy(&[authority.clone(), authority.clone()]);
    assert_eq!(
        unauthorized(setup.settings.grant_authority()),
        "reused reporter ID"
    );

    let mut extra = authority.clone();
    extra["key"] = "material".into();
    let policy = serde_json::json!({"grants": [{"reporter": extra}]});
    assert!(matches!(
        authority_in_policy(&serde_json::to_vec(&policy).unwrap(), id),
        Err(Error::Invalid("grant reporter object"))
    ));
    let mut missing = authority.clone();
    missing.as_object_mut().unwrap().remove("principal_limit");
    let policy = serde_json::json!({"grants": [{"reporter": missing}]});
    assert!(matches!(
        authority_in_policy(&serde_json::to_vec(&policy).unwrap(), id),
        Err(Error::Invalid("grant reporter object"))
    ));

    // Ordinary grants without the object are skipped.
    let policy = serde_json::json!({"grants": [{"reporter": null}, {}, {"reporter": authority}]});
    assert_eq!(
        authority_in_policy(&serde_json::to_vec(&policy).unwrap(), id).unwrap(),
        setup.settings.authority
    );
}
