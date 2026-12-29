#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use nacre_codec::{BoundedBytes, Encode, List, Reader, SortedSet};
use nacre_crypto::{SigningMessage, SigningPurpose};
use nacre_ledger::{
    AssetLimit, BlockContext, BlockKind, Outcome, Proof, Ring, SessionEntry, SessionGrant,
    SignedTx, Signer, TrainingAttempt,
};

use super::*;
use crate::local::{
    serve_reads::tests::{registered, tab_open},
    service_fixture::{Market, key},
};

struct Temp(std::path::PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn private_root() -> (Temp, Root) {
    let path = std::env::temp_dir().join(format!(
        "nacre-redeem-{}-{}",
        std::process::id(),
        nacre_crypto::private_sample_word().unwrap()
    ));
    #[cfg(unix)]
    std::fs::create_dir(&path).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};

        Directory::open(path.parent().unwrap())
            .unwrap()
            .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
            .unwrap();
    }
    #[cfg(unix)]
    let path = std::fs::canonicalize(path).unwrap();
    let root = Root::test_approved(&path);
    (Temp(path), root)
}

const DEPOSIT: u128 = 50_000_000;
const EXPIRY: u64 = 12_100;
const TOTAL_KEY: u8 = 21;
const SESSION_KEY: u8 = 41;
const LANE: u16 = 1;
const EARNED: u128 = 20_000_000;

fn at(market: &Market, height: u64) -> At {
    At {
        network: market.net.network_id(),
        fork: market.net.fork_id(),
        height,
        block_id: [height as u8; 32],
    }
}

/// A registered provider (the owner) with one client tab expiring at EXPIRY.
fn market(founding: bool) -> (Market, Hash) {
    let mut market = if founding {
        Market::founding()
    } else {
        Market::new()
    };
    registered(&mut market);
    let open = tab_open(market.owner.account, DEPOSIT, EXPIRY, TOTAL_KEY);
    let tab = market.created(true, &open, 12_090, 12);
    assert_eq!(market.apply(12_090, true, &open), Outcome::Success);
    (market, tab)
}

/// A SignedTotal for `tab` under K(`signer`).
fn total(net: Net, tab: Hash, seq: u64, amount: u128, signer: u8) -> Vec<u8> {
    let mut core = 1u16.encode_to_vec();
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    tab.encode(&mut core);
    seq.encode(&mut core);
    amount.encode(&mut core);
    let message = SigningMessage::from_core(net, SigningPurpose::TabTotal, &core).unwrap();
    let witness = key(signer).sign(&message).unwrap().to_nbe().unwrap();
    BoundedBytes::<8192>::new(witness)
        .unwrap()
        .encode(&mut core);
    core
}

#[test]
fn journal_keeps_the_greatest_verified_total_across_reopen() {
    let (market, tab) = market(false);
    let provider = market.owner.account;
    let (_temp, dir) = private_root();
    let book = Book::new(dir.clone());
    let now = at(&market, 12_095);
    let other = Net::new(market.net.network_id() + 1, 0).unwrap();
    let held = [
        total(market.net, tab, 1, 5_000, TOTAL_KEY),
        total(market.net, tab, 2, 9_000, TOTAL_KEY),
        // Another signer, more than the deposit, another domain and zero.
        total(market.net, tab, 3, 12_000, TOTAL_KEY + 2),
        total(market.net, tab, 3, DEPOSIT + 1, TOTAL_KEY),
        total(other, tab, 3, 13_000, TOTAL_KEY),
        total(market.net, tab, 3, 0, TOTAL_KEY),
    ];
    assert_eq!(book.observe(&market.ledger, now, provider, &held), Ok(2));
    let entries = book.entries().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!((entries[&tab].total, entries[&tab].expiry), (9_000, EXPIRY));
    // Another provider's view journals nothing.
    let (_other_temp, other_dir) = private_root();
    assert_eq!(
        Book::new(other_dir).observe(&market.ledger, now, market.client.account, &held),
        Ok(0)
    );
    // A lower total later in service/totals never replaces the journaled one.
    let lower = [total(market.net, tab, 4, 7_000, TOTAL_KEY)];
    assert_eq!(book.observe(&market.ledger, now, provider, &lower), Ok(0));
    let higher = [total(market.net, tab, 5, 11_000, TOTAL_KEY)];
    assert_eq!(book.observe(&market.ledger, now, provider, &higher), Ok(1));
    // Restart: a new journal over the same directory reads the same entry.
    let reopened = Book::new(dir).entries().unwrap();
    assert_eq!(reopened[&tab].total, 11_000);
    assert_eq!(reopened[&tab].signed, higher[0]);
    // Kept through the grace and another 144 heights, then dropped.
    let late = at(&market, EXPIRY + 2 * TAB_GRACE - 1);
    book.observe(&market.ledger, late, provider, &[]).unwrap();
    assert_eq!(book.entries().unwrap().len(), 1);
    let gone = at(&market, EXPIRY + 2 * TAB_GRACE);
    book.observe(&market.ledger, gone, provider, &[]).unwrap();
    assert!(book.entries().unwrap().is_empty());
}

#[test]
fn a_full_journal_takes_no_new_tab() {
    let (market, tab) = market(false);
    let (_temp, dir) = private_root();
    let filler = Entry {
        tab: [0; 32],
        expiry: EXPIRY,
        total: 1,
        signed: Vec::new(),
    };
    for i in 0..MAX_TOTALS {
        let mut id = [0xee; 32];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let entry = Entry {
            tab: id,
            signed: total(market.net, id, 1, 1, TOTAL_KEY),
            ..filler.clone()
        };
        private::publish_new_durable(&dir, &name(id), &entry.bytes()).unwrap();
    }
    let book = Book::new(dir);
    assert_eq!(book.entries().unwrap().len(), MAX_TOTALS);
    let held = [total(market.net, tab, 1, 9_000, TOTAL_KEY)];
    let now = at(&market, 12_095);
    assert_eq!(
        book.observe(&market.ledger, now, market.owner.account, &held),
        Ok(0)
    );
    assert!(!book.entries().unwrap().contains_key(&tab));
}

#[test]
fn due_from_expiry_through_the_last_redemption_height() {
    let (market, tab) = market(false);
    let provider = market.owner.account;
    let entry = Entry {
        tab,
        expiry: EXPIRY,
        total: 9_000,
        signed: total(market.net, tab, 2, 9_000, TOTAL_KEY),
    };
    let due_at = |height, provider| {
        due([&entry], &market.ledger, height, provider)
            .unwrap()
            .len()
    };
    // Service runs through expiry−1; redemption closes after expiry+143.
    assert_eq!(due_at(EXPIRY - 1, provider), 0);
    assert_eq!(due_at(EXPIRY, provider), 1);
    assert_eq!(due_at(EXPIRY + 143, provider), 1);
    assert_eq!(due_at(EXPIRY + 144, provider), 0);
    assert_eq!(due_at(EXPIRY, market.client.account), 0);
    // An attempt never outlives the last redemption height.
    let late = submission(
        at(&market, EXPIRY + 130),
        provider,
        (LANE, 0),
        1,
        EXPIRY + 131,
        &entry,
    )
    .unwrap();
    assert_eq!(late.valid_until(), EXPIRY + 143);
    let early = submission(
        at(&market, EXPIRY),
        provider,
        (LANE, 0),
        1,
        EXPIRY + 1,
        &entry,
    )
    .unwrap();
    assert_eq!(early.valid_until(), EXPIRY + ATTEMPT_BLOCKS);
    // A consumed or unknown tab is not due.
    let missing = Entry {
        tab: [9; 32],
        ..entry.clone()
    };
    assert!(
        due([&missing], &market.ledger, EXPIRY, provider)
            .unwrap()
            .is_empty()
    );
}

/// Install the provider's session key K(41) with bit 38 on LANE.
fn install_session(market: &mut Market, actions: u64) {
    let provider = market.owner.account;
    let grant = SessionGrant {
        key: Box::new(key(SESSION_KEY).public_key().unwrap()),
        co_key: None,
        expiry_height: EXPIRY + 1_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: 10_000_000_000,
        }])
        .unwrap(),
        recipients: None,
        actions,
        lane: LANE,
        calls: SortedSet::new(vec![]).unwrap(),
    };
    let draft = SessionEntry {
        depositor: provider,
        rate: market.terms.deposit_rate(),
        deposit: 0,
        epoch: 0,
        grant,
        spent: List::new(vec![Ring::default()]).unwrap(),
    };
    let entry = SessionEntry {
        deposit: draft.required_deposit().unwrap(),
        ..draft
    };
    let mut body = market.ledger.account(provider).unwrap().unwrap();
    body.session_key_next_id = 1;
    body.session_count = 1;
    body.balance -= entry.deposit;
    body.locked_deposit += entry.deposit;
    market.ledger.update_account(provider, body).unwrap();
    market
        .ledger
        .fixture_write_session(provider, 0, entry)
        .unwrap();
}

/// Sign `submission` with the session key and settle it at `height`.
fn settle(market: &mut Market, height: u64, submission: &Submission) -> Result<Outcome, Code> {
    let policy = market.policy;
    let core = submission
        .core(market.net, Signer::Session { key_id: 0 }, None, policy)
        .unwrap();
    let message = SigningMessage::from_core_version(
        market.net,
        SigningPurpose::Tx,
        policy.transaction_version(),
        &core,
    )
    .unwrap();
    let witness = key(SESSION_KEY).sign(&message).unwrap();
    let proof = Proof::new(vec![witness]).unwrap().encode_to_vec();
    let signed = submission.signed(&core, &proof, policy).unwrap();
    let parent = market.parent(height);
    let context = BlockContext {
        net: market.net,
        genesis: [0; 32],
        parent: [0; 32],
        pool: [0; 32],
        kind: BlockKind::Ordinary(TrainingAttempt {
            net: market.net,
            anchor: [0; 32],
            start: height,
            trial: 0,
        }),
    };
    let mut journal = parent.begin_height(&market.terms, context).unwrap();
    let tx = SignedTx::read(&mut Reader::new(&signed), policy).unwrap();
    journal
        .include_transaction(&tx.request(market.net, 1))
        .map_err(|_| Code::PermissionDenied)?;
    journal.execute_actions().unwrap();
    let outcome = journal.receipts().last().unwrap().outcome;
    market.ledger = journal.ledger().clone();
    Ok(outcome)
}

#[test]
fn the_scheduled_session_redemption_pays_the_provider_once() {
    let (mut market, tab) = market(true);
    assert!(market.policy.safety);
    let provider = market.owner.account;
    install_session(&mut market, 1 << TAB_REDEEM);
    let (_temp, dir) = private_root();
    let book = Book::new(dir);
    let held = [total(market.net, tab, 3, EARNED, TOTAL_KEY)];
    assert_eq!(
        book.observe(&market.ledger, at(&market, 12_095), provider, &held),
        Ok(1)
    );
    let entries = book.entries().unwrap();
    assert!(
        due(entries.values(), &market.ledger, EXPIRY - 1, provider)
            .unwrap()
            .is_empty()
    );
    let height = EXPIRY + 2;
    let [entry] = due(entries.values(), &market.ledger, height, provider).unwrap()[..] else {
        panic!("one due tab");
    };
    let (key_id, lane) = redeemer(&market.ledger, provider, height, [0])
        .unwrap()
        .unwrap();
    assert_eq!((key_id, lane), (0, LANE));
    let nonce = market.ledger.account(provider).unwrap().unwrap().lanes[usize::from(lane)];
    let attempt = submission(
        at(&market, height - 1),
        provider,
        (lane, nonce),
        1,
        height,
        entry,
    )
    .unwrap();
    let before = market.ledger.clone();
    let provider_funds = market.ledger.spendable(provider).unwrap();
    let client_funds = market.ledger.spendable(market.client.account).unwrap();
    assert_eq!(settle(&mut market, height, &attempt), Ok(Outcome::Success));
    // Exactly the journaled total to the provider, less only its fee; the
    // remainder returns to the client.
    let earned = market.ledger.spendable(provider).unwrap() - provider_funds;
    assert!(earned > EARNED - u128::from(REDEEM_UNITS) && earned < EARNED);
    assert!(
        market.ledger.spendable(market.client.account).unwrap() >= client_funds + DEPOSIT - EARNED
    );
    assert!(
        due(entries.values(), &market.ledger, height + 1, provider)
            .unwrap()
            .is_empty()
    );
    // A replay of the same attempt does not pay again.
    let replay = settle(&mut market, height + 1, &attempt);
    assert_ne!(replay, Ok(Outcome::Success));
    // On a branch without the landed redemption the tab is due again.
    assert_eq!(
        due(entries.values(), &before, height + 1, provider)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_session_without_bit_38_cannot_redeem() {
    let (mut market, _) = market(true);
    install_session(&mut market, 1 << 39);
    let provider = market.owner.account;
    assert_eq!(redeemer(&market.ledger, provider, EXPIRY, [0]), Ok(None));
    // An unknown key ID or another account has no redeemer either.
    assert_eq!(redeemer(&market.ledger, provider, EXPIRY, [7]), Ok(None));
    assert_eq!(
        redeemer(&market.ledger, market.client.account, EXPIRY, [0]),
        Ok(None)
    );
}
