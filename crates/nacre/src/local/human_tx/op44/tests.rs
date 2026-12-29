//! `owner_actions`: generic stakes, names and assets (tags 25–35)
//! through the human review, the scoped ownership read on the daemon, CLI
//! and MCP, the local producer queue and consensus.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedString, Encode, Hash};
use nacre_crypto::{Net, SigningMessage, SigningPurpose};
use nacre_ledger::{
    AssetKind, LedgerKey, LedgerLeaf, NAME_GRACE, NAME_YEAR, NameEntry, Outcome, PROVIDER_BOND,
    STAKE_DELAY, Signer,
};
use nacre_order::node::{At, Select};
use serde_json::{Value, json};

use super::super::{
    Operation, Review, hex,
    op39::tests::{Bindings, Party, empty_block, fund, head, sign, signed as proved, submit, tx},
    op67::tests::review,
    pending,
};
use super::REVIEW;
use crate::local::{
    daemon::{
        Node,
        tests::payment::{Funded, funded},
    },
    manifest::schema::Code,
    service_fixture::{Market, stake_action},
};

const OWNER: bool = false;
const CLIENT: bool = true;

fn generic_stake(amount: u128, delay: u64) -> Vec<u8> {
    let mut action = vec![25];
    false.encode(&mut action);
    amount.encode(&mut action);
    delay.encode(&mut action);
    action
}

fn on_stake(tag: u8, id: Hash) -> Vec<u8> {
    let mut action = vec![tag];
    id.encode(&mut action);
    action
}

fn name(tag: u8, label: &str) -> Vec<u8> {
    let mut action = vec![tag];
    BoundedString::<63>::new(label.into())
        .unwrap()
        .encode(&mut action);
    action
}

/// Tag 28 or 29 for `years`.
fn rent(tag: u8, label: &str, years: u8) -> Vec<u8> {
    let mut action = name(tag, label);
    action.push(years);
    action
}

/// Tag 30 or 31 toward `to`.
fn point(tag: u8, label: &str, to: Hash) -> Vec<u8> {
    let mut action = name(tag, label);
    to.encode(&mut action);
    action
}

fn create(kind: AssetKind, authority: Option<Hash>) -> Vec<u8> {
    let mut action = vec![32];
    kind.encode(&mut action);
    authority.encode(&mut action);
    [7u8; 32].encode(&mut action);
    action
}

fn mint(asset: Hash, to: Hash, quantity: u128, metadata: Option<Hash>) -> Vec<u8> {
    let mut action = vec![33];
    asset.encode(&mut action);
    to.encode(&mut action);
    quantity.encode(&mut action);
    metadata.encode(&mut action);
    action
}

fn burn(asset: Hash, quantity: u128) -> Vec<u8> {
    let mut action = vec![34];
    asset.encode(&mut action);
    quantity.encode(&mut action);
    action
}

fn authority(asset: Hash, next: Option<Hash>) -> Vec<u8> {
    let mut action = vec![35];
    asset.encode(&mut action);
    next.encode(&mut action);
    action
}

fn name_entry(market: &Market, label: &str) -> NameEntry {
    let key = NameEntry::key(&BoundedString::new(label.into()).unwrap());
    match market.ledger.get(&key).unwrap() {
        Some(LedgerLeaf::Name(entry)) => entry.body,
        other => panic!("{other:?}"),
    }
}

/// Review at `height`, settle the same action there and require success.
fn settled(market: &mut Market, client: bool, height: u64, action: &[u8]) -> String {
    let text = review(market, client, height, action).unwrap();
    assert_eq!(market.apply(height, client, action), Outcome::Success);
    text
}

/// A refused review whose bytes consensus also reverts at `height`.
fn reverted(market: &mut Market, client: bool, height: u64, action: &[u8], code: Code) {
    assert_eq!(review(market, client, height, action), Err(code));
    assert!(matches!(
        market.apply(height, client, action),
        Outcome::Reverted(_)
    ));
}

/// Release, grace and supply boundaries at chosen heights. Every review is
/// the human sign review, and every settled or reverted case runs the same
/// action through consensus.
#[test]
fn owner_actions_heights() {
    let mut market = Market::new();
    let owner = market.owner.account;
    let client = market.client.account;

    // A provider stake uses the provider-stake review.
    let text = review(&market, OWNER, 100, &stake_action(PROVIDER_BOND, 20)).unwrap();
    assert!(text.contains("Lock exclusive provider stake"), "{text}");

    // Generic stake: no early withdrawal before the release.
    for bad in [
        generic_stake(0, 100),
        generic_stake(1_000, 0),
        generic_stake(1_000, STAKE_DELAY + 1),
    ] {
        assert_eq!(
            review(&market, OWNER, 200, &bad),
            Err(Code::InvalidArgument)
        );
    }
    let lock = generic_stake(1_000, 100);
    let id = market.created(OWNER, &lock, 200, 8);
    let text = settled(&mut market, OWNER, 200, &lock);
    assert!(text.contains("Lock generic stake 1000 as stake "), "{text}");
    assert!(text.contains("withdraw from height u + 100"), "{text}");
    reverted(&mut market, OWNER, 201, &on_stake(27, id), Code::Busy);
    assert_eq!(
        review(&market, CLIENT, 201, &on_stake(26, id)),
        Err(Code::PermissionDenied)
    );
    assert_eq!(
        review(&market, OWNER, 201, &on_stake(26, [9; 32])),
        Err(Code::NotFound)
    );
    let text = settled(&mut market, OWNER, 210, &on_stake(26, id));
    assert!(text.contains("Release at height 310"), "{text}");
    assert_eq!(
        market.ledger.stake(id).unwrap().unwrap().body.release,
        Some(310)
    );
    reverted(
        &mut market,
        OWNER,
        211,
        &on_stake(26, id),
        Code::InvalidArgument,
    );
    reverted(&mut market, OWNER, 309, &on_stake(27, id), Code::Busy);
    let text = settled(&mut market, OWNER, 310, &on_stake(27, id));
    assert!(
        text.contains(&format!("Return 1000 to {}", hex(owner))),
        "{text}"
    );
    assert!(market.ledger.stake(id).unwrap().is_none());

    // Names: register at 1000, expiry 53560, grace through 57879.
    for bad in [rent(28, "Owner", 1), rent(28, "-ab", 1), rent(28, "ab", 1)] {
        assert_eq!(
            review(&market, OWNER, 1000, &bad),
            Err(Code::InvalidArgument)
        );
    }
    for years in [0, 11] {
        assert_eq!(
            review(&market, OWNER, 1000, &rent(28, "owner", years)),
            Err(Code::InvalidArgument)
        );
    }
    let text = settled(&mut market, OWNER, 1000, &rent(28, "owner", 1));
    assert!(
        text.contains("Burn 10000000 for 1 year at 10000000 per year (5 bytes)"),
        "{text}"
    );
    assert!(text.contains("action burns 10000000"), "{text}");
    assert!(
        text.contains("Live through height 53559, owner renewal only through height 57879"),
        "{text}"
    );
    let text = settled(&mut market, OWNER, 1001, &rent(28, "lapse", 1));
    assert!(text.contains("action burns 10000000"), "{text}");
    let lapse = name_entry(&market, "lapse").expiry;
    assert_eq!(lapse, 1001 + NAME_YEAR);
    assert_eq!(name_entry(&market, "owner").expiry, 1000 + NAME_YEAR);
    // Renewal stays within ten years ahead.
    assert_eq!(
        review(&market, OWNER, 1002, &rent(29, "owner", 10)),
        Err(Code::LimitExceeded)
    );
    reverted(&mut market, CLIENT, 2000, &rent(28, "owner", 1), Code::Busy);
    reverted(
        &mut market,
        CLIENT,
        2000,
        &point(31, "owner", client),
        Code::PermissionDenied,
    );
    assert_eq!(
        review(&market, OWNER, 2000, &point(30, "owner", [9; 32])),
        Err(Code::NotFound)
    );

    // From expiry through the grace end only the owner's renewal remains.
    let expiry = 1000 + NAME_YEAR;
    reverted(
        &mut market,
        OWNER,
        expiry,
        &point(30, "owner", client),
        Code::Expired,
    );
    reverted(
        &mut market,
        OWNER,
        expiry,
        &point(31, "owner", client),
        Code::Expired,
    );
    reverted(
        &mut market,
        CLIENT,
        expiry,
        &rent(28, "owner", 1),
        Code::Busy,
    );
    let last = expiry + NAME_GRACE - 1;
    reverted(&mut market, CLIENT, last, &rent(28, "owner", 1), Code::Busy);
    let text = settled(&mut market, OWNER, last, &rent(29, "owner", 1));
    assert!(
        text.contains(&format!(
            "Name owner expired at height {expiry}, grace renewal through height {last}"
        )),
        "{text}"
    );
    assert!(text.contains(&format!("from height {last}")), "{text}");
    assert!(text.contains("action burns 10000000"), "{text}");
    let renewed = name_entry(&market, "owner");
    assert_eq!(renewed.expiry, last + NAME_YEAR);
    assert_eq!((renewed.owner, renewed.target), (owner, owner));

    // At the grace end renewal is over and a new registration replaces.
    let end = lapse + NAME_GRACE;
    reverted(
        &mut market,
        OWNER,
        end,
        &rent(29, "lapse", 1),
        Code::Expired,
    );
    let deposit = match market
        .ledger
        .get(&NameEntry::key(
            &BoundedString::new("lapse".into()).unwrap(),
        ))
        .unwrap()
    {
        Some(LedgerLeaf::Name(entry)) => entry.deposit,
        other => panic!("{other:?}"),
    };
    let text = settled(&mut market, CLIENT, end, &rent(28, "lapse", 1));
    assert!(
        text.contains(&format!(
            "Replaces the lapsed registration of {}, return deposit {deposit} to {}",
            hex(owner),
            hex(owner)
        )),
        "{text}"
    );
    let replaced = name_entry(&market, "lapse");
    assert_eq!((replaced.owner, replaced.target), (client, client));

    // A transfer keeps the target with the old owner.
    let text = settled(&mut market, OWNER, 60_000, &point(30, "owner", client));
    assert!(
        text.contains(&format!("Target stays {}", hex(owner))),
        "{text}"
    );
    let moved = name_entry(&market, "owner");
    assert_eq!((moved.owner, moved.target), (client, owner));
    assert_eq!(moved.expiry, renewed.expiry);
    reverted(
        &mut market,
        OWNER,
        60_001,
        &point(31, "owner", owner),
        Code::PermissionDenied,
    );
    settled(&mut market, CLIENT, 60_001, &point(31, "owner", client));
    assert_eq!(name_entry(&market, "owner").target, client);

    // Fungible asset with a 1000-unit cap and the owner as authority.
    assert_eq!(
        review(
            &market,
            OWNER,
            70_000,
            &create(
                AssetKind::Fungible {
                    decimals: 19,
                    cap: None
                },
                Some(owner)
            )
        ),
        Err(Code::InvalidArgument)
    );
    let fungible = create(
        AssetKind::Fungible {
            decimals: 2,
            cap: Some(1000),
        },
        Some(owner),
    );
    let asset = market.created(OWNER, &fungible, 70_000, 10);
    let text = settled(&mut market, OWNER, 70_000, &fungible);
    assert!(
        text.contains("with 2 decimals\nMaximum supply 1000"),
        "{text}"
    );
    assert!(
        text.contains(&format!("Mint authority {}", hex(owner))),
        "{text}"
    );
    for (action, code) in [
        (mint(asset, [9; 32], 1, None), Code::NotFound),
        (mint(asset, client, 0, None), Code::InvalidArgument),
        (mint(asset, client, 1, Some([1; 32])), Code::InvalidArgument),
        (mint(asset, client, 1001, None), Code::LimitExceeded),
        (mint([9; 32], client, 1, None), Code::NotFound),
    ] {
        assert_eq!(review(&market, OWNER, 70_001, &action), Err(code));
    }
    reverted(
        &mut market,
        CLIENT,
        70_001,
        &mint(asset, client, 1, None),
        Code::PermissionDenied,
    );
    let text = settled(&mut market, OWNER, 70_001, &mint(asset, client, 600, None));
    assert!(
        text.contains("Outstanding 0 to 600, maximum supply 1000"),
        "{text}"
    );
    reverted(
        &mut market,
        OWNER,
        70_002,
        &mint(asset, client, 401, None),
        Code::LimitExceeded,
    );
    reverted(
        &mut market,
        OWNER,
        70_002,
        &burn(asset, 1),
        Code::InsufficientFunds,
    );
    reverted(
        &mut market,
        CLIENT,
        70_002,
        &burn(asset, 601),
        Code::InsufficientFunds,
    );
    let text = settled(&mut market, CLIENT, 70_002, &burn(asset, 100));
    assert!(text.contains("Burn 100 of 600 units"), "{text}");
    assert!(text.contains("Outstanding 600 to 500"), "{text}");
    let text = settled(&mut market, OWNER, 70_003, &authority(asset, Some(client)));
    assert!(
        text.contains(&format!("from {} to {}", hex(owner), hex(client))),
        "{text}"
    );
    reverted(
        &mut market,
        OWNER,
        70_004,
        &mint(asset, owner, 1, None),
        Code::PermissionDenied,
    );
    settled(&mut market, CLIENT, 70_004, &mint(asset, owner, 10, None));

    // Removing the authority ends issuance and authority changes for good.
    let text = settled(&mut market, CLIENT, 70_005, &authority(asset, None));
    assert!(
        text.contains("Issuance and authority changes end permanently"),
        "{text}"
    );
    for client_side in [CLIENT, OWNER] {
        let to = if client_side { client } else { owner };
        reverted(
            &mut market,
            client_side,
            70_006,
            &mint(asset, to, 1, None),
            Code::PermissionDenied,
        );
        reverted(
            &mut market,
            client_side,
            70_006,
            &authority(asset, Some(to)),
            Code::PermissionDenied,
        );
    }
    match market.ledger.get(&LedgerKey::Asset(asset)).unwrap() {
        Some(LedgerLeaf::Asset(entry)) => {
            assert_eq!((entry.body.authority, entry.body.outstanding), (None, 510));
        }
        other => panic!("{other:?}"),
    }

    // Unique items: consecutive IDs with metadata, within the item limit.
    let unique = create(AssetKind::Unique { cap: Some(2) }, Some(owner));
    let items = market.created(OWNER, &unique, 80_000, 10);
    let text = settled(&mut market, OWNER, 80_000, &unique);
    assert!(text.contains("Maximum items 2"), "{text}");
    for action in [
        mint(items, client, 2, Some([1; 32])),
        mint(items, client, 1, None),
    ] {
        assert_eq!(
            review(&market, OWNER, 80_001, &action),
            Err(Code::InvalidArgument)
        );
    }
    let text = settled(
        &mut market,
        OWNER,
        80_001,
        &mint(items, client, 1, Some([1; 32])),
    );
    assert!(text.contains("Mint item 1 of asset"), "{text}");
    settled(
        &mut market,
        OWNER,
        80_002,
        &mint(items, owner, 2, Some([2; 32])),
    );
    reverted(
        &mut market,
        OWNER,
        80_003,
        &mint(items, owner, 3, Some([3; 32])),
        Code::LimitExceeded,
    );
    reverted(
        &mut market,
        OWNER,
        80_003,
        &burn(items, 1),
        Code::PermissionDenied,
    );
    let text = settled(&mut market, CLIENT, 80_003, &burn(items, 1));
    assert!(text.contains("Return deposit "), "{text}");
    assert!(text.contains("Outstanding 2 to 1"), "{text}");
    reverted(&mut market, CLIENT, 80_004, &burn(items, 1), Code::NotFound);
}

fn at_json(at: At) -> Value {
    json!({"network":at.network,"fork":at.fork,"height":at.height.to_string(),
        "block_id":hex(at.block_id)})
}

fn id(text: &Value) -> Hash {
    *blake3::Hash::from_hex(text.as_str().unwrap())
        .unwrap()
        .as_bytes()
}

fn core(net: Net, party: &Party, action: &[u8]) -> Vec<u8> {
    tx(
        net,
        party.participant(),
        Signer::Master,
        None,
        &[action.to_vec()],
        1_000,
    )
}

fn read_input(at: At, signed: &[u8]) -> Value {
    json!({"at": at_json(at), "signed": URL_SAFE_NO_PAD.encode(signed)})
}

/// One owner action through the private terminal review, the scoped
/// ownership read on the daemon, CLI and MCP with allowed and denied
/// handles, then human submission to the local producer queue and the next
/// block. The read predicts the landed receipt.
async fn approve(
    bindings: &mut Bindings,
    net: Net,
    party: &mut Party,
    action: &[u8],
    payout: Hash,
) -> (String, Value) {
    let (text, signed, at) = bindings.node(|node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        let (text, signed) = sign(&pin, &core(net, party, action), &party.secret).unwrap();
        (text, signed, pin.at())
    });
    let read = bindings.call(REVIEW, read_input(at, &signed)).await;
    let read = read["data"].clone();
    assert_eq!(read["outcome"], "success", "{read}");
    assert_eq!(read["tag"], action[0]);
    let receipt = bindings.node(|node, data| submit(node, data, &signed, payout));
    assert_eq!(receipt.outcome, Outcome::Success);
    assert_eq!(read["id"], hex(receipt.tx_id));
    assert_eq!(read["units"], receipt.units.to_string());
    assert_eq!(read["fee_burned"], receipt.fee_burned.to_string());
    party.landed();
    (text, read)
}

/// The private review refuses with `code` before any signature. The same
/// complete signed bytes are refused for submission, nothing is queued and
/// the scoped read simulates a reverted action.
async fn refused(bindings: &mut Bindings, net: Net, party: &Party, action: &[u8], code: Code) {
    let (signed, at) = bindings.node(|node, data| {
        let pin = node.0.read(Select::Head).unwrap();
        let core = core(net, party, action);
        assert_eq!(sign(&pin, &core, &party.secret).err(), Some(code));
        let message = SigningMessage::from_core(net, SigningPurpose::Tx, &core).unwrap();
        let signed = proved(&core, party.secret.sign(&message).unwrap());
        let no_history = |_| Err(Code::MissingData);
        assert_eq!(
            Review::new(&pin, Operation::Submit, &signed, &no_history).err(),
            Some(code)
        );
        assert!(pending(data, &pin).unwrap().payments.is_empty());
        (signed, pin.at())
    });
    let read = bindings.call(REVIEW, read_input(at, &signed)).await;
    assert_eq!(read["data"]["outcome"], "reverted", "{read}");
}

fn ledger_entry(bindings: &Bindings, key: LedgerKey) -> Option<LedgerLeaf> {
    bindings.node(|node: &mut Node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        pin.ledger().ledger().get(&key).unwrap()
    })
}

/// Every tag 25–35 through local approval on the checked node: early
/// withdrawal refused, burns as read and landed, the name target kept on
/// transfer and minting denied after authority removal.
#[tokio::test]
async fn owner_actions() {
    let Funded {
        _tree,
        launcher,
        node,
        lock,
        net,
        sender,
        sponsor,
    } = funded();
    let mut owner = Party::from_funded(sender);
    let mut other = Party::from_funded(sponsor);
    let (owner_id, other_id) = (owner.account, other.account);
    let payout = other_id;
    let mut bindings = Bindings::open(launcher, node, lock, net, &[REVIEW]);
    bindings.node(|node, _| {
        fund(node, owner_id, 4_000_000);
        fund(node, other_id, 3_000_000);
    });
    let next = |bindings: &Bindings| bindings.node(|node, _| head(node).height + 1);

    // 25 locks a generic stake with no release.
    let (text, read) = approve(
        &mut bindings,
        net,
        &mut owner,
        &generic_stake(100_000, 2),
        payout,
    )
    .await;
    let stake = &read["changes"][0];
    assert_eq!(
        (&stake["kind"], &stake["before"]),
        (&json!("stake"), &Value::Null)
    );
    assert_eq!(stake["after"]["record"]["release"], Value::Null);
    assert!(
        text.contains(&format!(
            "Lock generic stake 100000 as stake {}",
            stake["id"].as_str().unwrap()
        )),
        "{text}"
    );
    let stake = id(&stake["id"]);

    // 27 before the release is an early withdrawal, before and after 26.
    refused(&mut bindings, net, &owner, &on_stake(27, stake), Code::Busy).await;
    let release = next(&bindings) + 2;
    let (text, read) = approve(&mut bindings, net, &mut owner, &on_stake(26, stake), payout).await;
    assert!(
        text.contains(&format!("Release at height {release}")),
        "{text}"
    );
    assert_eq!(
        read["changes"][0]["after"]["record"]["release"],
        release.to_string()
    );
    assert_eq!(next(&bindings), release - 1);
    refused(&mut bindings, net, &owner, &on_stake(27, stake), Code::Busy).await;
    bindings.node(|node, _| empty_block(node, payout));
    let (text, read) = approve(&mut bindings, net, &mut owner, &on_stake(27, stake), payout).await;
    assert!(
        text.contains(&format!("Return 100000 to {}", hex(owner_id))),
        "{text}"
    );
    assert_eq!(read["changes"][0]["after"], Value::Null);
    assert!(ledger_entry(&bindings, LedgerKey::Stake(stake)).is_none());

    // 28 registers a name and burns the price of a name of six bytes or more.
    let label = "owner-actions";
    let expiry = next(&bindings) + NAME_YEAR;
    let (text, read) = approve(&mut bindings, net, &mut owner, &rent(28, label, 1), payout).await;
    assert!(
        text.contains("Burn 1000000 for 1 year at 1000000 per year (13 bytes)"),
        "{text}"
    );
    assert!(text.contains("action burns 1000000"), "{text}");
    assert_eq!(read["action_burn"], "1000000");
    let record = &read["changes"][0]["after"]["record"];
    assert_eq!(record["owner"], hex(owner_id));
    assert_eq!(record["target"], hex(owner_id));
    assert_eq!(record["expiry"], expiry.to_string());
    assert_eq!(record["grace_end"], (expiry + NAME_GRACE).to_string());

    // The live name is reserved and only its owner can change it.
    refused(&mut bindings, net, &other, &rent(28, label, 1), Code::Busy).await;
    refused(
        &mut bindings,
        net,
        &other,
        &point(31, label, other_id),
        Code::PermissionDenied,
    )
    .await;

    // 30 moves ownership. The target stays with the old owner.
    let (text, read) = approve(
        &mut bindings,
        net,
        &mut owner,
        &point(30, label, other_id),
        payout,
    )
    .await;
    assert!(
        text.contains(&format!("Target stays {}", hex(owner_id))),
        "{text}"
    );
    let record = &read["changes"][0]["after"]["record"];
    assert_eq!(record["owner"], hex(other_id));
    assert_eq!(record["target"], hex(owner_id));
    let key = NameEntry::key(&BoundedString::new(label.into()).unwrap());
    let Some(LedgerLeaf::Name(entry)) = ledger_entry(&bindings, key) else {
        panic!("name record")
    };
    assert_eq!(
        (entry.body.owner, entry.body.target, entry.body.expiry),
        (other_id, owner_id, expiry)
    );
    for action in [rent(29, label, 1), point(31, label, owner_id)] {
        refused(&mut bindings, net, &owner, &action, Code::PermissionDenied).await;
    }

    // 29 renews for the new owner with the same burn. 31 retargets.
    let (text, read) = approve(&mut bindings, net, &mut other, &rent(29, label, 1), payout).await;
    assert!(text.contains("action burns 1000000"), "{text}");
    assert_eq!(read["action_burn"], "1000000");
    assert_eq!(
        read["changes"][0]["after"]["record"]["expiry"],
        (expiry + NAME_YEAR).to_string()
    );
    let (text, read) = approve(
        &mut bindings,
        net,
        &mut other,
        &point(31, label, other_id),
        payout,
    )
    .await;
    assert!(
        text.contains(&format!(
            "target to {} (was {})",
            hex(other_id),
            hex(owner_id)
        )),
        "{text}"
    );
    assert_eq!(
        read["changes"][0]["after"]["record"]["target"],
        hex(other_id)
    );

    // 32 creates a fungible asset with a cap of 1000 and the owner as authority.
    let kind = AssetKind::Fungible {
        decimals: 2,
        cap: Some(1000),
    };
    let (text, read) = approve(
        &mut bindings,
        net,
        &mut owner,
        &create(kind, Some(owner_id)),
        payout,
    )
    .await;
    let asset = &read["changes"][0];
    assert!(
        text.contains(&format!(
            "Create fungible asset {} with 2 decimals",
            asset["id"].as_str().unwrap()
        )),
        "{text}"
    );
    assert_eq!(asset["after"]["record"]["cap"], "1000");
    let asset = id(&asset["id"]);

    // 33 mints within the cap. The rest of the cap is the limit.
    let (text, read) = approve(
        &mut bindings,
        net,
        &mut owner,
        &mint(asset, other_id, 600, None),
        payout,
    )
    .await;
    assert!(
        text.contains("Outstanding 0 to 600, maximum supply 1000"),
        "{text}"
    );
    assert_eq!(read["changes"][1]["after"]["record"]["amount"], "600");
    refused(
        &mut bindings,
        net,
        &owner,
        &mint(asset, other_id, 401, None),
        Code::LimitExceeded,
    )
    .await;

    // 34 burns a held balance only, and never NACRE.
    refused(
        &mut bindings,
        net,
        &owner,
        &burn(asset, 1),
        Code::InsufficientFunds,
    )
    .await;
    let (text, read) = approve(&mut bindings, net, &mut other, &burn(asset, 100), payout).await;
    assert!(text.contains("Burn 100 of 600 units"), "{text}");
    assert_eq!(read["action_burn"], "0");
    assert_eq!(read["changes"][0]["after"]["record"]["outstanding"], "500");

    // 35 removes the authority. Minting and authority changes stay denied.
    let (text, read) = approve(
        &mut bindings,
        net,
        &mut owner,
        &authority(asset, None),
        payout,
    )
    .await;
    assert!(
        text.contains("Issuance and authority changes end permanently"),
        "{text}"
    );
    assert_eq!(
        read["changes"][0]["after"]["record"]["authority"],
        Value::Null
    );
    refused(
        &mut bindings,
        net,
        &owner,
        &mint(asset, owner_id, 1, None),
        Code::PermissionDenied,
    )
    .await;
    refused(
        &mut bindings,
        net,
        &owner,
        &authority(asset, Some(owner_id)),
        Code::PermissionDenied,
    )
    .await;
    let Some(LedgerLeaf::Asset(entry)) = ledger_entry(&bindings, LedgerKey::Asset(asset)) else {
        panic!("asset record")
    };
    assert_eq!((entry.body.authority, entry.body.outstanding), (None, 500));
}
