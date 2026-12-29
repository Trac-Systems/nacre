#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use nacre_ledger::Outcome;

use super::*;
use crate::local::{
    serve_reads::{
        SignedTotal,
        tests::{registered, tab_open},
    },
    service_dispute::verdict,
    service_fixture::{Market, Service, key, provider_fields, public},
};

struct Temp(std::path::PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn private_root() -> (Temp, Root) {
    let path = std::env::temp_dir().join(format!(
        "nacre-tabs-{}-{}",
        std::process::id(),
        nacre_crypto::private_sample_word().unwrap()
    ));
    #[cfg(unix)]
    std::fs::create_dir(&path).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A Windows data root is a directory with a protected owner-only DACL.
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};

        Directory::open(path.parent().unwrap())
            .unwrap()
            .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
            .unwrap();
    }
    // Approved roots refuse symlinked components such as macOS's /var.
    #[cfg(unix)]
    let path = std::fs::canonicalize(path).unwrap();
    let root = Root::test_approved(&path);
    (Temp(path), root)
}

const PRICES: [u128; 2] = [1_000_001, 1_000_001];
const STOP: u32 = nacre_scorer::jobs::STOPS[0];

#[allow(clippy::too_many_arguments)]
fn service(
    market: &Market,
    tab: Hash,
    seq: u64,
    output: &[u32],
    reason: u8,
    signing: u8,
    billed: Option<u128>,
) -> Service {
    Service::new(
        market.net,
        market.owner.account,
        1,
        [0x21; 32],
        tab,
        seq,
        output,
        reason,
        signing,
        PRICES,
        billed,
    )
}

fn response_id(response: &[u8]) -> Hash {
    let mut hasher = crate::local::owners::api_hasher("Response");
    hasher.update(response);
    hasher.finalize()
}

#[test]
fn one_response() {
    let mut market = Market::new();
    let (a, _) = registered(&mut market);
    // Epoch 1 under K(7) serves the requests below.
    assert_eq!(
        market.apply(12088, false, &provider_fields(52, 3, 7, a)),
        Outcome::Success
    );
    let open = tab_open(market.owner.account, 10, 12100, 13);
    let tab = market.created(true, &open, 12090, 12);
    assert_eq!(market.apply(12090, true, &open), Outcome::Success);
    let (_temp, dir) = private_root();
    let sig = market.policy.caps.sig_bytes;
    let at = |state: &ClientTab, svc: &Service, height| {
        let response = svc.response();
        check(
            state,
            tab,
            (response_id(&response), &response),
            (market.net, &market.ledger, height),
            sig,
            |_, _, owner| market.ledger.provider(owner).map_err(|_| Code::Unverified),
        )
    };

    // One outstanding response per tab, persisted before transmission.
    let first = service(&market, tab, 1, &[11, STOP], 0, 7, None);
    begin(&dir, market.net, tab, &first.request, &first.quote).unwrap();
    assert_eq!(
        begin(&dir, market.net, tab, &first.request, &first.quote),
        Err(Code::Busy)
    );
    let state = load(&dir, tab).unwrap();
    assert!(state.pending());

    // A changed bill, wrong framing or the retired epoch key is refused.
    for refused in [
        service(&market, tab, 1, &[11, STOP], 0, 7, Some(3)),
        service(&market, tab, 1, &[11, STOP], 1, 7, None),
        service(&market, tab, 1, &[STOP, 11], 1, 7, None),
        service(&market, tab, 1, &[11, STOP], 0, 5, None),
    ] {
        assert_eq!(at(&state, &refused, 12095), Err(Code::Unverified));
    }
    // A response after the tab's last service height is refused.
    assert_eq!(at(&state, &first, 12100), Err(Code::Expired));

    // Both counts include the stop and the bill rounds up once:
    // (1000001 × 1 + 1000001 × 2) / 1000000 rounds to 4, not 2 + 3.
    let Next::Sign(checked) = at(&state, &first, 12095).unwrap() else {
        panic!("first response signs");
    };
    assert_eq!((checked.seq, checked.cost, checked.total), (1, 4, 4));
    let signed = sign(&checked, &key(13)).unwrap();
    let total = SignedTotal::read(&signed).unwrap();
    assert_eq!((total.tab, total.total), (tab, 4));
    total.verify(&public(13).to_nbe()).unwrap();
    commit(&dir, &state, &checked, &signed).unwrap();

    // An exact retry returns the saved total. A changed retry is refused.
    let state = load(&dir, tab).unwrap();
    assert!(!state.pending());
    assert_eq!(at(&state, &first, 12095), Ok(Next::Retry(signed.clone())));
    let changed = service(&market, tab, 1, &[12, STOP], 0, 7, None);
    assert_eq!(at(&state, &changed, 12095), Err(Code::StaleReference));
    assert_eq!(
        commit(&dir, &state, &checked, &signed),
        Err(Code::StaleReference)
    );

    // A request saved before a restart pauses the tab until that exact
    // sequence is reconciled.
    let second = service(&market, tab, 2, &[13, 14, 15, 16], 1, 7, None);
    let skipped = service(&market, tab, 3, &[13, STOP], 0, 7, None);
    assert_eq!(
        begin(&dir, market.net, tab, &skipped.request, &skipped.quote),
        Err(Code::StaleReference)
    );
    begin(&dir, market.net, tab, &second.request, &second.quote).unwrap();
    let restarted = load(&dir, tab).unwrap();
    assert!(restarted.pending());
    assert_eq!(
        begin(&dir, market.net, tab, &skipped.request, &skipped.quote),
        Err(Code::Busy)
    );
    assert_eq!(at(&restarted, &first, 12095), Err(Code::Unverified));
    let Next::Sign(checked) = at(&restarted, &second, 12095).unwrap() else {
        panic!("reconciled response signs");
    };
    // 1000001 + 4 × 1000001 rounds once to 6, for a total of 10.
    assert_eq!((checked.seq, checked.cost, checked.total), (2, 6, 10));
    let signed = sign(&checked, &key(13)).unwrap();
    commit(&dir, &restarted, &checked, &signed).unwrap();

    // The next response would overfund the deposit of 10.
    let third = service(&market, tab, 3, &[STOP], 0, 7, None);
    begin(&dir, market.net, tab, &third.request, &third.quote).unwrap();
    assert_eq!(
        at(&load(&dir, tab).unwrap(), &third, 12095),
        Err(Code::InsufficientFunds)
    );

    // Consent ends at the grant's expiry height.
    let grant = TabGrant {
        principal: "buyer".into(),
        net: market.net,
        account: market.client.account,
        tab,
        grant: [3; 32],
        requests: 4,
        spend: 10,
        expiry: 12096,
    };
    assert_eq!(consent(&grant, 12095), Ok(()));
    assert_eq!(consent(&grant, 12096), Err(Code::Expired));

    // The provider redeems the latest saved total through consensus.
    let client = market
        .ledger
        .account(market.client.account)
        .unwrap()
        .unwrap()
        .balance;
    assert_eq!(
        market.apply(12110, false, &[&[38u8][..], &signed].concat()),
        Outcome::Success
    );
    assert!(
        market
            .ledger
            .account(market.client.account)
            .unwrap()
            .unwrap()
            .balance
            >= client
    );

    // Imported evidence is checked privately under the anchor's key.
    let epoch_key = public(7).to_nbe();
    assert!(verdict(&first.dispute(0), Some(&epoch_key)).unwrap().0);
    let (valid, detail) = verdict(
        &service(&market, tab, 1, &[11, STOP], 0, 7, Some(3)).dispute(0),
        Some(&epoch_key),
    )
    .unwrap();
    assert!(!valid && detail.contains("contradicts"), "{detail}");
    let (valid, detail) = verdict(&first.dispute(0), Some(&public(5).to_nbe())).unwrap();
    assert!(!valid && detail.contains("not authentic"), "{detail}");
    assert!(!verdict(&first.dispute(0), None).unwrap().0);
}

#[test]
fn saved_response_survives_provider_rotation() {
    let mut market = Market::new();
    let (a, _) = registered(&mut market);
    assert_eq!(
        market.apply(12088, false, &provider_fields(52, 3, 7, a)),
        Outcome::Success
    );
    let open = tab_open(market.owner.account, 10, 12100, 13);
    let tab = market.created(true, &open, 12090, 12);
    assert_eq!(market.apply(12090, true, &open), Outcome::Success);
    let anchor = market.ledger.clone();
    let (_temp, dir) = private_root();
    let pending = service(&market, tab, 1, &[11, STOP], 0, 7, None);
    begin(&dir, market.net, tab, &pending.request, &pending.quote).unwrap();
    assert_eq!(
        market.apply(12091, false, &provider_fields(52, 3, 9, a)),
        Outcome::Success
    );
    let state = load(&dir, tab).unwrap();
    let response = pending.response();
    let verify = |height| {
        check(
            &state,
            tab,
            (response_id(&response), &response),
            (market.net, &market.ledger, height),
            market.policy.caps.sig_bytes,
            |block, net, owner| {
                assert_eq!((block, net), ([0x21; 32], market.net));
                anchor.provider(owner).map_err(|_| Code::Unverified)
            },
        )
    };
    let Next::Sign(checked) = verify(12091).unwrap() else {
        panic!("response should sign")
    };
    assert_eq!(checked.total, 4);
    assert_eq!(verify(12100), Err(Code::Expired));
}

#[test]
fn activation_10081_requires_fresh_tab_totals() {
    let mut market = Market::new();
    let (a, _) = registered(&mut market);
    assert_eq!(
        market.apply(12088, false, &provider_fields(52, 3, 7, a)),
        Outcome::Success
    );
    let open = tab_open(market.owner.account, 20, 12100, 13);
    let tab = market.created(true, &open, 12090, 12);
    assert_eq!(market.apply(12090, true, &open), Outcome::Success);
    let (_temp, dir) = private_root();
    let selected = Net::new(market.net.network_id(), 0x2f18_a6b6).unwrap();
    let check_response = |state: &ClientTab, net, svc: &Service| {
        let response = svc.response();
        check(
            state,
            tab,
            (response_id(&response), &response),
            (net, &market.ledger, 12095),
            market.policy.caps.sig_bytes,
            |_, origin, owner| {
                assert_eq!(origin, net);
                market.ledger.provider(owner).map_err(|_| Code::Unverified)
            },
        )
    };
    let old = service(&market, tab, 1, &[11, STOP], 0, 7, None);
    begin(&dir, market.net, tab, &old.request, &old.quote).unwrap();
    let pending = load(&dir, tab).unwrap();
    assert_eq!(
        check_response(&pending, selected, &old),
        Err(Code::StaleReference)
    );
    let Next::Sign(checked) = check_response(&pending, market.net, &old).unwrap() else {
        panic!("the origin domain still authorizes a total");
    };
    let key = key(13);
    let signed = sign(&checked, &key).unwrap();
    commit(&dir, &pending, &checked, &signed).unwrap();
    let saved = load(&dir, tab).unwrap();
    assert_eq!(
        check_response(&saved, selected, &old),
        Err(Code::StaleReference)
    );
    assert_eq!(
        check_response(&saved, market.net, &old),
        Ok(Next::Retry(signed.clone()))
    );

    let old_pending = service(&market, tab, 2, &[11, STOP], 0, 7, None);
    begin(
        &dir,
        market.net,
        tab,
        &old_pending.request,
        &old_pending.quote,
    )
    .unwrap();
    let fresh = Service::new(
        selected,
        market.owner.account,
        1,
        [0x21; 32],
        tab,
        2,
        &[11, STOP],
        0,
        7,
        PRICES,
        None,
    );
    begin(&dir, selected, tab, &fresh.request, &fresh.quote).unwrap();
    let pending = load(&dir, tab).unwrap();
    let Next::Sign(checked) = check_response(&pending, selected, &fresh).unwrap() else {
        panic!("the selected domain requires a new signature");
    };
    assert_eq!((checked.net, checked.seq, checked.total), (selected, 2, 8));
    let fresh_signed = sign(&checked, &key).unwrap();
    assert_ne!(fresh_signed, signed);
    let total = SignedTotal::read(&fresh_signed).unwrap();
    assert_eq!(total.net, selected);
    total.verify(&public(13).to_nbe()).unwrap();
    commit(&dir, &pending, &checked, &fresh_signed).unwrap();
    assert_eq!(
        check_response(&load(&dir, tab).unwrap(), selected, &fresh),
        Ok(Next::Retry(fresh_signed))
    );
}
