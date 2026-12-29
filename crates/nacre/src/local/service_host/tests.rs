use nacre_codec::Encode;
use nacre_store::{Point, Release};
use serde_json::json;

use super::{
    control::{PROTECTED_IDS, protected, read_request},
    *,
};
use crate::local::fixture_daemon::fixture::TempTree;

fn open(tree: &TempTree, policy: &serde_json::Value) -> Result<ServiceHost, Code> {
    // A data root on both platforms (Windows checks its private files).
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let service = data.create_dir("service").unwrap();
    private::replace(&service, "policy.json", policy.to_string().as_bytes()).unwrap();
    ServiceHost::open(&data, None)
}

fn hex(byte: u8) -> String {
    blake3::Hash::from_bytes([byte; 32]).to_hex().to_string()
}

fn operator(principal: &str, grant: u8) -> serde_json::Value {
    json!({"principal":principal,"network":4,"fork":0,"grant":hex(grant),"requests":2,"expiry":30})
}

fn tab(principal: &str, grant: u8) -> serde_json::Value {
    json!({"principal":principal,"network":4,"fork":0,"account":hex(1),"tab":hex(2),
        "grant":hex(grant),"requests":2,"spend":"10","expiry":30})
}

fn provider() -> serde_json::Value {
    json!({"account":hex(9),"price_in":"3","price_out":"9"})
}

#[test]
fn service_start_state_survives_reopen_until_stopped() {
    let tree = TempTree::new();
    let host = open(&tree, &json!({"version":1,"provider":provider()})).unwrap();
    let release = Release::new(
        4,
        0,
        [8; 32],
        Point {
            height: 12,
            model: [7; 32],
        },
    )
    .unwrap();
    let started = Started {
        principal: "operator".into(),
        grant: [3; 32],
        account: [9; 32],
        network: 4,
        fork: 0,
        epoch: 5,
        prices: [3, 9],
        release: URL_SAFE_NO_PAD.encode(release.encode()),
    };
    host.save_started(Some(&started)).unwrap();
    drop(host);
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let reopened = ServiceHost::open(&data, None).unwrap();
    assert!(!reopened.profile_open());
    assert_eq!(reopened.pinned(), None);
    let saved = reopened.load_started().unwrap().unwrap();
    assert_eq!(saved, started);
    assert_eq!(saved.release().unwrap(), release);
    reopened.save_started(None).unwrap();
    drop(reopened);
    assert!(
        ServiceHost::open(&data, None)
            .unwrap()
            .load_started()
            .unwrap()
            .is_none()
    );
}

/// Operator grants need a configured provider and grant IDs that no
/// other operator or tab grant uses.
#[test]
fn service_offline_operator_grants_are_exact() {
    let net = Net::new(4, 0).unwrap();
    let tree = TempTree::new();
    let host = open(
        &tree,
        &json!({"version":1,"provider":provider(),
            "operators":[operator("operator",3)],"tabs":[tab("operator",4)]}),
    )
    .unwrap();
    let grant = host.operator_grant("operator", net).unwrap();
    assert_eq!(
        (grant.grant, grant.requests, grant.expiry),
        ([3; 32], 2, 30)
    );
    // Another principal or network has no delegation.
    assert_eq!(
        host.operator_grant("assistant", net),
        Err(Code::HumanActionRequired)
    );
    assert_eq!(
        host.operator_grant("operator", Net::new(4, 1).unwrap()),
        Err(Code::HumanActionRequired)
    );
    // Stopped: the consented prices, not serving.
    assert_eq!(
        host.provider().unwrap(),
        Some(Provider {
            account: [9; 32],
            prices: [3, 9]
        })
    );
    assert_eq!(host.pinned(), None);
    // Only a fixture opens the 09 §5 profile.
    let mut host = host;
    assert!(!host.profile_open());
    host.open_profile();
    assert!(host.profile_open());

    for policy in [
        // No provider to operate.
        json!({"version":1,"operators":[operator("operator",3)]}),
        // One budget shared by two delegations.
        json!({"version":1,"provider":provider(),
            "operators":[operator("operator",3)],"tabs":[tab("operator",3)]}),
        json!({"version":1,"provider":provider(),
            "operators":[operator("operator",3),operator("operator",5)]}),
        json!({"version":1,"provider":provider(),
            "operators":[{"principal":"operator","network":4,"fork":0,"grant":hex(3),
                "requests":0,"expiry":30}]}),
        json!({"version":1,"provider":provider(),
            "operators":[{"principal":"operator","network":4,"fork":0,"grant":hex(3),
                "requests":2,"expiry":30,"price_in":"1"}]}),
    ] {
        let tree = TempTree::new();
        assert_eq!(
            open(&tree, &policy).err(),
            Some(Code::Unverified),
            "{policy}"
        );
    }
}

fn release(height: u64) -> Release {
    Release::new(
        4,
        0,
        [height as u8; 32],
        Point {
            height,
            model: [0x5a; 32],
        },
    )
    .unwrap()
}

/// Protection needs every quoted Release within 16 blocks of the
/// anchor, an open filing window after the head and at most 32768 IDs.
#[test]
fn service_offline_protection_window() {
    let r = release(10);
    let releases = [r];
    assert!(protected(&releases, &r, 10, 10, PROTECTED_IDS));
    assert!(protected(&releases, &r, 25, 25, 2));
    // The anchor at R + 16 or a head that leaves no filing height.
    assert!(!protected(&releases, &r, 26, 26, 2));
    assert!(!protected(&releases, &r, 12, 26, 2));
    // An anchor before the Release, or one more ID than a proof covers.
    assert!(!protected(&releases, &r, 9, 10, 2));
    assert!(!protected(&releases, &r, 10, 10, PROTECTED_IDS + 1));
    // Every listed Release must be in range, not only the requested one.
    let older = release(2);
    assert!(!protected(&[older, r], &r, 20, 20, 2));
}

fn request(seq: u64, prompt: &[u32], limit: u32) -> Vec<u8> {
    let mut bytes = 1u16.encode_to_vec();
    4u32.encode(&mut bytes);
    0u32.encode(&mut bytes);
    [2u8; 32].encode(&mut bytes);
    seq.encode(&mut bytes);
    [9u8; 32].encode(&mut bytes);
    0u64.encode(&mut bytes);
    [10u8; 32].encode(&mut bytes);
    bytes.extend_from_slice(&release(10).encode());
    [7u8; 32].encode(&mut bytes);
    nacre_codec::List::<u32, { nacre_scorer::T }>::new(prompt.to_vec())
        .unwrap()
        .encode(&mut bytes);
    None::<Hash>.encode(&mut bytes);
    limit.encode(&mut bytes);
    5u128.encode(&mut bytes);
    6u128.encode(&mut bytes);
    bytes
}

#[test]
fn service_offline_request_bounds() {
    let view = read_request(&request(1, &[7, 8], 4)).unwrap();
    assert_eq!(
        (view.tab, view.seq, view.owner, view.anchor, view.quote),
        ([2; 32], 1, [9; 32], [10; 32], [7; 32])
    );
    assert_eq!((view.prompt, view.limit, view.maxima), (2, 4, [5, 6]));
    assert_eq!(view.release, release(10));
    let vocabulary = nacre_scorer::V as u32;
    for bytes in [
        request(0, &[7], 4),
        request(1, &[], 4),
        request(1, &[7], 0),
        request(1, &[vocabulary], 4),
        [request(1, &[7], 4), vec![0]].concat(),
    ] {
        assert_eq!(read_request(&bytes), Err(Code::InvalidArgument));
    }
}

fn checker(
    principal: &str,
    checker: u8,
    grant: u8,
    payment: serde_json::Value,
) -> serde_json::Value {
    json!({"principal":principal,"network":4,"fork":0,"checker":hex(checker),"disclose":true,
        "payment":payment,"grant":hex(grant),"requests":2,"expiry":30})
}

/// The host consents to one exact checker per principal and network,
/// with disclosure and payment as separate approvals and a grant that no
/// other delegation shares.
#[test]
fn checker_choice_consent_rows() {
    let net = Net::new(4, 0).unwrap();
    let payment = json!({"account":hex(1),"fees":"0","spend":"5"});
    let tree = TempTree::new();
    let host = open(
        &tree,
        &json!({"version":1,"tabs":[tab("operator",4)],"checkers":[
            checker("operator",7,5,json!(null)),
            checker("operator",8,6,payment),
            {"principal":"assistant","network":4,"fork":0,"checker":hex(7),"disclose":false,
                "grant":hex(9),"requests":1,"expiry":30},
        ]}),
    )
    .unwrap();
    let grant = host.checker_grant("operator", net, [7; 32]).unwrap();
    assert_eq!(
        (grant.disclose, grant.payment, grant.grant, grant.requests),
        (true, None, [5; 32], 2)
    );
    let paid = host.checker_grant("operator", net, [8; 32]).unwrap();
    assert_eq!(
        paid.payment,
        Some(CheckerPayment {
            account: [1; 32],
            fees: 0,
            spend: 5
        })
    );
    assert!(
        !host
            .checker_grant("assistant", net, [7; 32])
            .unwrap()
            .disclose
    );
    // A substituted checker, another principal or network has no consent.
    for (principal, net, checker) in [
        ("operator", net, [9; 32]),
        ("assistant", net, [8; 32]),
        ("operator", Net::new(4, 1).unwrap(), [7; 32]),
    ] {
        assert_eq!(
            host.checker_grant(principal, net, checker),
            Err(Code::HumanActionRequired)
        );
    }

    let free = json!(null);
    for policy in [
        // One budget shared with a tab grant or another checker.
        json!({"version":1,"tabs":[tab("operator",5)],
            "checkers":[checker("operator",7,5,free.clone())]}),
        json!({"version":1,"checkers":[checker("operator",7,5,free.clone()),
            checker("operator",8,5,free.clone())]}),
        // Two consents to one checker.
        json!({"version":1,"checkers":[checker("operator",7,5,free.clone()),
            checker("operator",7,6,free.clone())]}),
        // An approved payment of nothing, or a malformed payer.
        json!({"version":1,"checkers":[checker("operator",7,5,
            json!({"account":hex(1),"fees":"0","spend":"0"}))]}),
        json!({"version":1,"checkers":[checker("operator",7,5,
            json!({"account":"01","fees":"0","spend":"5"}))]}),
        json!({"version":1,"checkers":[{"principal":"operator","network":4,"fork":0,
            "checker":hex(7),"disclose":true,"grant":hex(5),"requests":0,"expiry":30}]}),
        json!({"version":1,"checkers":[{"principal":"operator","network":4,"fork":0,
            "checker":hex(7),"grant":hex(5),"requests":2,"expiry":30}]}),
        json!({"version":1,"checkers":[{"principal":"operator","network":4,"fork":0,
            "checker":hex(7),"disclose":true,"grant":hex(5),"requests":2,"expiry":30,
            "price":"1"}]}),
    ] {
        let tree = TempTree::new();
        assert_eq!(
            open(&tree, &policy).err(),
            Some(Code::Unverified),
            "{policy}"
        );
    }
}

fn at(height: u64) -> nacre_order::node::At {
    nacre_order::node::At {
        network: 4,
        fork: 0,
        height,
        block_id: [height as u8; 32],
    }
}

fn founding(eligible: &crate::local::stable::Eligible) -> Market<'_> {
    Market {
        profile: crate::local::stable::Profile::Founding,
        eligible,
        wait: crate::local::stable::Wait::DEFAULT,
    }
}

#[test]
fn protected_purchase_requires_filing_escrow_apart_from_the_fee() {
    use crate::local::service_fixture::{Market as Fixture, provider_fields, stake_action};

    let all = crate::local::stable::Eligible::through(6000);
    let market = founding(&all);
    let selected = release(3984);
    let quote = [selected, release(5990)];
    let plan = market
        .decide(&quote, &selected, at(6000), at(6000), 2, false)
        .unwrap();
    assert!(plan.protected);

    let mut fixture = Fixture::new();
    let stake = stake_action(nacre_ledger::PROVIDER_BOND, 20);
    let id = fixture.created(false, &stake, 5998, 8);
    assert_eq!(
        fixture.apply(5998, false, &stake),
        nacre_ledger::Outcome::Success
    );
    assert_eq!(
        fixture.apply(5999, false, &provider_fields(51, 3, 7, id)),
        nacre_ledger::Outcome::Success
    );
    let owner = fixture.owner.account;
    let reporter = fixture.client.account;
    let anchor = nacre_ledger::ServiceBlock {
        release: release(6000),
        ledger: &fixture.ledger,
        score_budget: u128::MAX,
        check_load: 1,
        test_reserve: 0,
    };
    let filing = nacre_ledger::DisputeFilingPlan {
        reporter,
        provider: owner,
        epoch: 0,
        request_bytes: 215,
        quote_bytes: 4000,
        output_limit: 1,
        fee_cap: u128::from(nacre_ledger::TX_UNITS),
    };
    let preview = |funds| {
        let mut opening = fixture.ledger.clone();
        let mut body = opening.account(reporter).unwrap().unwrap();
        body.balance = funds;
        body.auth = Some(fixture.client.rule.clone());
        opening.update_account(reporter, body).unwrap();
        filing
            .preview(&anchor, &opening, 6001, 1, fixture.policy)
            .map_err(|error| super::control::filing_error(error.into()))
    };
    assert_eq!(preview(999_999), Err(Code::InsufficientFunds));
    let needed = nacre_ledger::CHALLENGE_ESCROW + u128::from(nacre_ledger::TX_UNITS);
    assert_eq!(preview(needed - 1), Err(Code::InsufficientFunds));
    let result = preview(needed).unwrap();
    assert_eq!(result.reporter, reporter);
    assert_eq!(result.fee_reserve, u128::from(nacre_ledger::TX_UNITS));
    assert!(result.verdict_units[0] > 2000 + 16 * result.signed_bytes as u64);
    assert!(result.verdict_units[1] > result.verdict_units[0]);
}

/// The stable and recent bands at S = 6000 with no findings, their filing
/// deadlines and the fallback below a persistent exclusion.
#[test]
fn stable_anchor_sixteen_then_expired() {
    use crate::local::stable::{Band, Eligible, Profile, band, deadline};

    let all = Eligible::through(6000);
    let banded = |r| band(Profile::Founding, &all, 6000, r);
    for r in [1968, 3000, 3984] {
        assert_eq!(banded(r), Some(Band::Stable), "{r}");
    }
    for r in [1967, 3985, 5984] {
        assert_eq!(banded(r), None, "{r}");
    }
    for r in [5985, 5990, 6000] {
        assert_eq!(banded(r), Some(Band::Recent), "{r}");
    }
    assert_eq!(banded(6001), None);
    // Earlier networks keep the recent band alone.
    assert_eq!(band(Profile::Legacy, &all, 6000, 3984), None);
    // Stable filings land in 6001..=6016, recent ones by R + 16.
    assert_eq!(deadline(Band::Stable, 6000, 3984), Some(6016));
    assert_eq!(deadline(Band::Recent, 6000, 5990), Some(6006));

    let market = founding(&all);
    let stable = release(3984);
    let recent = release(5990);
    // A filing after head 6015 can land at 6016; after 6016 none can.
    let reviewed = |head| market.protection(&[stable, recent], &stable, 6000, head, 2);
    assert_eq!(
        reviewed(6015),
        Protection {
            band: Some(Band::Stable),
            deadline: Some(6016),
            protected: true,
        }
    );
    assert!(!reviewed(6016).protected);
    // Quoting the two together changes neither deadline.
    let recent_only = market.protection(&[stable, recent], &recent, 6000, 6005, 2);
    assert_eq!(
        (recent_only.deadline, recent_only.protected),
        (Some(6006), true)
    );
    assert!(
        !market
            .protection(&[stable, recent], &recent, 6000, 6006, 2)
            .protected
    );

    // S = 2016 with no cuts includes genesis.
    let early = Eligible::through(2016);
    assert_eq!(band(Profile::Founding, &early, 2016, 0), Some(Band::Stable));
    // A persistent exclusion from 200: the fallback 199 at S = 9000.
    let mut cut = Eligible::through(199);
    cut.truncate(200);
    assert_eq!(band(Profile::Founding, &cut, 9000, 199), Some(Band::Stable));
    assert_eq!(band(Profile::Founding, &cut, 9000, 198), None);
}

/// A default purchase names exactly the stable release at the checked tip.
/// Recent or other releases, unavailable selections and failed protection
/// are refused; only the separate unprotected consent serves without
/// protection, on the same Release.
#[test]
fn no_silent_unprotected_fallback() {
    use crate::local::stable::Eligible;

    let all = Eligible::through(6000);
    let market = founding(&all);
    let (stable, recent) = (release(3984), release(5990));
    let quote = [stable, recent];
    let decide = |requested: &Release, anchor, head, span, unprotected| {
        market.decide(&quote, requested, at(anchor), at(head), span, unprotected)
    };
    assert!(decide(&stable, 6000, 6000, 2, false).unwrap().protected);
    // Recent needs an explicit selection, unprotected consent or not.
    for unprotected in [false, true] {
        assert_eq!(
            decide(&recent, 6000, 6000, 2, unprotected),
            Err(Code::InvalidArgument)
        );
        // Another wait's stable release is no default either.
        assert_eq!(
            decide(&release(3000), 6000, 6000, 2, unprotected),
            Err(Code::InvalidArgument)
        );
        // A new default purchase is anchored at the checked tip.
        assert_eq!(
            decide(&stable, 6000, 6001, 2, unprotected),
            Err(Code::StaleReference)
        );
    }
    // Before the wait there is no default release at all.
    let early = Eligible::through(2015);
    let waiting = founding(&early);
    assert_eq!(
        waiting.decide(&[release(0)], &release(0), at(2015), at(2015), 2, true),
        Err(Code::Unavailable)
    );
    // Failed protection is refused without its own consent.
    let span = PROTECTED_IDS + 1;
    assert_eq!(
        decide(&stable, 6000, 6000, span, false),
        Err(Code::InvalidArgument)
    );
    assert!(!decide(&stable, 6000, 6000, span, true).unwrap().protected);
    // Earlier networks keep recent-only protection.
    let legacy = Market {
        profile: crate::local::stable::Profile::Legacy,
        eligible: &all,
        wait: crate::local::stable::Wait::DEFAULT,
    };
    assert!(
        legacy
            .decide(&[recent], &recent, at(6000), at(6000), 2, false)
            .unwrap()
            .protected
    );
    assert_eq!(
        legacy.decide(&quote, &stable, at(6000), at(6000), 2, false),
        Err(Code::InvalidArgument)
    );
}
