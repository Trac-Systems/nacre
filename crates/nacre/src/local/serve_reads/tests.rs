use nacre_codec::{BoundedBytes, Encode, VarU64};
use nacre_crypto::{SigningMessage, SigningPurpose};
use nacre_ledger::{Outcome, PROVIDER_BOND};
use nacre_order::node::{At, Failure};

use super::*;
use crate::local::service_fixture::{
    Market, announcement, ed_part, key, provider_fields, public, release, stake_action,
};

/// A signed 14 §2 TabTotal under K(signing) in the market's domain.
pub(in crate::local) fn signed_total(
    market: &Market,
    tab: Hash,
    seq: u64,
    total: u128,
    signing: u8,
) -> Vec<u8> {
    signed_total_on(market.net, tab, seq, total, signing)
}

pub(in crate::local) fn signed_total_on(
    net: nacre_crypto::Net,
    tab: Hash,
    seq: u64,
    total: u128,
    signing: u8,
) -> Vec<u8> {
    let mut core = 1u16.encode_to_vec();
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    tab.encode(&mut core);
    seq.encode(&mut core);
    total.encode(&mut core);
    let message = SigningMessage::from_core(net, SigningPurpose::TabTotal, &core).unwrap();
    let witness = key(signing).sign(&message).unwrap().to_nbe().unwrap();
    VarU64(witness.len() as u64).encode(&mut core);
    core.extend_from_slice(&witness);
    core
}

pub(in crate::local) fn tab_open(provider: Hash, deposit: u128, expiry: u64, key: u8) -> Vec<u8> {
    let mut action = vec![36];
    provider.encode(&mut action);
    deposit.encode(&mut action);
    expiry.encode(&mut action);
    BoundedBytes::<4096>::new(public(key).to_nbe())
        .unwrap()
        .encode(&mut action);
    action
}

fn at(net: nacre_crypto::Net, height: u64) -> At {
    At {
        network: net.network_id(),
        fork: net.fork_id(),
        height,
        block_id: [height as u8; 32],
    }
}

/// Registration vector of 14 §1: register at 12087, rotate the signing key at
/// 12088 and the stake at 12089. Returns stakes A and B.
pub(in crate::local) fn registered(market: &mut Market) -> (Hash, Hash) {
    let a = market.created(false, &stake_action(PROVIDER_BOND, 20), 12080, 8);
    assert_eq!(
        market.apply(12080, false, &stake_action(PROVIDER_BOND, 20)),
        Outcome::Success
    );
    let b = market.created(false, &stake_action(PROVIDER_BOND, 20), 12081, 8);
    assert_eq!(
        market.apply(12081, false, &stake_action(PROVIDER_BOND, 20)),
        Outcome::Success
    );
    let register = provider_fields(51, 3, 5, a);
    assert_eq!(register.len(), 3268);
    assert_eq!(
        blake3::Hash::from_bytes(ed_part(3)).to_hex().as_str(),
        "ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c"
    );
    assert_eq!(market.apply(12087, false, &register), Outcome::Success);
    (a, b)
}

#[test]
fn checked_quotes() {
    let mut market = Market::new();
    let (net, owner, client) = (market.net, market.owner.account, market.client.account);
    let (_, b) = registered(&mut market);
    let sig = market.policy.caps.sig_bytes;
    let r = release(net, 12087);
    let history = move |height: u64| -> std::result::Result<Release, Failure> {
        match height {
            12087 => Ok(r),
            12080 => Ok(release(net, 12080)),
            _ => Err(Failure::MissingData),
        }
    };
    let quote = |epoch, releases: &[Release], until, signing| {
        let mut releases = releases.to_vec();
        releases.sort_by_key(Release::encode);
        announcement(
            net,
            owner,
            epoch,
            ed_part(3),
            &releases,
            [3_000_000, 9_000_000],
            until,
            signing,
        )
    };
    let check = |bytes: &[u8], ledger: &Ledger, height| {
        check_quote(bytes, sig, ledger, at(net, height), history)
            .map(|checked| checked.map(|view| (view.epoch, view.id())))
    };

    // Epoch 0 at its registration height is checked and binds the unsigned ID.
    let first = quote(0, &[r], 12090, 5);
    let (epoch, id) = check(&first, &market.ledger, 12087).unwrap().unwrap();
    assert_eq!(epoch, 0);
    let view = announcement_view(&first, sig).unwrap();
    assert_eq!(
        id,
        nacre_codec::h(nacre_codec::HashContext::ProviderQuote, view.core)
    );
    // Expired, wrong signer, wrong domain and wrong branch quotes are dropped.
    for (bytes, dropped) in [
        (quote(0, &[r], 12086, 5), Dropped::Expired),
        (quote(0, &[r], 12090, 7), Dropped::Signature),
        (
            announcement(
                nacre_crypto::Net::new(net.network_id() + 1, 0).unwrap(),
                owner,
                0,
                ed_part(3),
                &[r],
                [1, 1],
                12090,
                5,
            ),
            Dropped::Domain,
        ),
        (
            quote(
                0,
                &[Release {
                    block_id: [0xee; 32],
                    ..r
                }],
                12090,
                5,
            ),
            Dropped::Branch,
        ),
        (quote(0, &[release(net, 12088)], 12090, 5), Dropped::Branch),
        (first[..first.len() - 1].to_vec(), Dropped::Malformed),
    ] {
        assert_eq!(check(&bytes, &market.ledger, 12087).unwrap(), Err(dropped));
    }
    // A Release this node cannot resolve leaves the page ambiguous.
    assert_eq!(
        check(
            &quote(0, &[release(net, 12083)], 12090, 5),
            &market.ledger,
            12087
        ),
        Err(Code::MissingData)
    );

    // Rotating the signing key to K(7) at 12088 makes epoch 0 stale.
    let stake = market_stake(&market);
    assert_eq!(
        market.apply(12088, false, &provider_fields(52, 3, 7, stake)),
        Outcome::Success
    );
    assert_eq!(
        check(&first, &market.ledger, 12088).unwrap(),
        Err(Dropped::StaleEpoch)
    );
    assert_eq!(
        check(&quote(1, &[r], 12090, 5), &market.ledger, 12088).unwrap(),
        Err(Dropped::Signature)
    );
    assert_eq!(
        check(&quote(1, &[r], 12090, 7), &market.ledger, 12088)
            .unwrap()
            .unwrap()
            .0,
        1
    );
    // The stake-only rotation at 12089 (epoch 2) invalidates epoch 1 quotes.
    assert_eq!(
        market.apply(12089, false, &provider_fields(52, 3, 7, b)),
        Outcome::Success
    );
    assert_eq!(
        check(&quote(1, &[r], 12090, 7), &market.ledger, 12089).unwrap(),
        Err(Dropped::StaleEpoch)
    );
    let current = quote(2, &[r, release(net, 12080)], 12095, 7);
    assert_eq!(
        check(&current, &market.ledger, 12089).unwrap().unwrap().0,
        2
    );

    // Unstaking the current stake ends active service, so its quotes drop.
    let mut exit = vec![26];
    b.encode(&mut exit);
    let mut probe = Market::new();
    probe.ledger = market.ledger.clone();
    probe.owner.nonce = market.owner.nonce;
    assert_eq!(probe.apply(12090, false, &exit), Outcome::Success);
    assert_eq!(
        check(&current, &probe.ledger, 12090).unwrap(),
        Err(Dropped::Inactive)
    );

    // Tabs: a client opens one with a fixed total key K(13).
    let deposit = 5_000_000;
    let open = tab_open(owner, deposit, 12100, 13);
    let tab = market.created(true, &open, 12090, 12);
    assert_eq!(market.apply(12090, true, &open), Outcome::Success);
    let rows = tab_rows(&market.ledger, at(net, 12090), client).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        tab_rows(&market.ledger, at(net, 12090), owner).unwrap(),
        rows
    );
    assert!(
        tab_rows(&market.ledger, at(net, 12090), [9; 32])
            .unwrap()
            .is_empty()
    );
    assert_eq!(rows[0].get("tab_id"), Some(&hex(tab)));
    let terms = URL_SAFE_NO_PAD
        .decode(rows[0].get("terms").unwrap().as_str().unwrap())
        .unwrap();
    assert_eq!(terms, open[1..]);

    // Held signed totals are claims: the greatest valid one per tab.
    let held = [
        signed_total(&market, tab, 1, 500_000, 13),
        signed_total(&market, tab, 2, 700_000, 13),
        signed_total(&market, tab, 3, 900_000, 5),
        signed_total(&market, tab, 4, deposit + 1, 13),
        vec![1, 2, 3],
    ];
    let claims = held_rows(&market.ledger, at(net, 12090), owner, &held).unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(
        claims[0].get("kind"),
        Some(&Value::String("tab-signed".into()))
    );
    assert_eq!(claims[0].get("amount"), Some(&decimal(700_000)));
    assert!(
        held_rows(&market.ledger, at(net, 12090), client, &held)
            .unwrap()
            .is_empty()
    );

    // Redemption pays exactly the submitted total and consumes the tab, so
    // the claim leaves the signed rows and appears only as redeemed income.
    let client_before = market.ledger.account(client).unwrap().unwrap().balance;
    let Some(LedgerLeaf::Tab(stored)) = market.ledger.get(&LedgerKey::Tab(tab)).unwrap() else {
        panic!("open tab");
    };
    let mut redeem = vec![38];
    redeem.extend_from_slice(&held[1]);
    let signed = market.sign(false, &market.core(false, &redeem, 12095));
    assert_eq!(market.apply(12095, false, &redeem), Outcome::Success);
    let client_after = market.ledger.account(client).unwrap().unwrap().balance;
    // The client gets the residual and the tab's storage deposit back.
    assert_eq!(
        client_after - client_before,
        deposit - 700_000 + stored.deposit
    );
    assert_eq!(
        redemptions(&signed, market.policy).unwrap(),
        [(tab, 700_000)]
    );
    assert!(
        held_rows(&market.ledger, at(net, 12095), owner, &held)
            .unwrap()
            .is_empty()
    );
    assert!(
        tab_rows(&market.ledger, at(net, 12095), client)
            .unwrap()
            .is_empty()
    );

    // Status needs the configured provider and reports private service off.
    assert_eq!(
        service_value(&market.ledger, None, false),
        Err(Code::NotFound)
    );
    let status = service_value(
        &market.ledger,
        Some(crate::local::service_host::Provider {
            account: owner,
            prices: [3, 9],
        }),
        false,
    )
    .unwrap();
    assert_eq!(status.get("enabled"), Some(&Value::Bool(false)));
    assert_eq!(status.get("epoch"), Some(&Value::String("2".into())));
    assert_eq!(status.get("tabs"), Some(&Value::String("0".into())));
}

fn market_stake(market: &Market) -> Hash {
    market
        .ledger
        .provider(market.owner.account)
        .unwrap()
        .unwrap()
        .body
        .stake
}

#[test]
fn authority_action_does_not_hide_tab_redemptions() {
    use nacre_codec::{List, SortedSet};
    use nacre_ledger::{AssetLimit, AuthorityAction, SessionGrant};

    let mut market = Market::new();
    registered(&mut market);
    let open = tab_open(market.owner.account, 500_000, 12100, 13);
    let tab = market.created(true, &open, 12090, 12);
    assert_eq!(market.apply(12090, true, &open), Outcome::Success);
    let total = signed_total(&market, tab, 1, 200_000, 13);
    let redeem = [&[38][..], &total].concat();
    let signed = market.sign(false, &market.core(false, &redeem, 12091));
    assert_eq!(market.apply(12091, false, &redeem), Outcome::Success);
    let grant = SessionGrant {
        key: Box::new(public(15)),
        co_key: None,
        expiry_height: 12100,
        max_per_day: List::new(vec![AssetLimit {
            asset: NACRE,
            limit: 1_000,
        }])
        .unwrap(),
        recipients: None,
        actions: 1,
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    };
    let grant = AuthorityAction::AddSessionKey(Box::new(grant)).encode_to_vec();
    let authority = market.sign(false, &market.core(false, &grant, 12092));
    assert_eq!(market.apply(12092, false, &grant), Outcome::Success);
    assert_eq!(
        redemptions(&signed, market.policy),
        Ok(vec![(tab, 200_000)])
    );
    assert_eq!(redemptions(&authority, market.policy), Ok(vec![]));

    // A separately decoded bounty action and another ordinary action
    // precede the redemption in the same list.
    let actions = [&[24][..], &[9; 32], &[39], &tab, &redeem].concat();
    let mut mixed = market.core(false, &actions, 12093);
    let count = mixed.len() - actions.len() - 2;
    mixed[count] = 3;
    assert_eq!(
        redemptions(&market.sign(false, &mixed), market.policy),
        Ok(vec![(tab, 200_000)])
    );
}
