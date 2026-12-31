//! Commit, open and settle one staged finding on a scripted checked branch:
//! the 58 lands at c, the 59 is released inside c+1..=c+32 only with the
//! matching live reservation, and actual charges reconcile once.

mod common;

use common::*;
use nacre_codec::Reader;
use nacre_ledger::{SignedTx, UnsignedTx, evidence::SafetyAction};
use nacre_reporter::{
    accounting::HoldState,
    filing::{Event, pending_item},
    journal::Tag,
    status,
};

const COMMIT: [u8; 32] = [0x03; 32];

fn max_fee(units: u64) -> u128 {
    let terms = fee_terms();
    nacre_ledger::base_fee(terms.max_base_fee, units).unwrap() + terms.tip
}

fn max_fees() -> u128 {
    let terms = fee_terms();
    max_fee(terms.commit_units) + max_fee(terms.open_units)
}

/// Actual fees below each maximum.
fn commit_fee() -> u128 {
    max_fee(fee_terms().commit_units) / 2
}

fn open_fee() -> u128 {
    max_fee(fee_terms().open_units) / 3
}

#[test]
fn a_staged_finding_is_committed_opened_and_accepted() {
    let setup = Setup::new("accepted");
    let signer = signer(1_000);
    let account = signer.account();
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();

    // Head 10: plan c = 11, reserve and send 58 only.
    let events = step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert!(events.contains(&Event::Planned { pair, c: 11 }));
    assert_eq!(outbox.0.len(), 1);
    let plan = journal.pair(&pair).unwrap().plan.clone().unwrap();
    assert_eq!((plan.c, plan.open_valid_until), (11, 43));
    let (locator, item) = &outbox.0[0];
    let signed = signed_of(item);
    assert_eq!(pending_item(&signed).unwrap().0, *locator);
    let tx = SignedTx::read(&mut Reader::new(&signed), policy()).unwrap();
    assert_eq!(tx.identity(), (plan.commit_id, account));
    assert_eq!(tx.tags(), [58]);
    let core = UnsignedTx::read(tx.core, policy()).unwrap();
    assert_eq!(core.valid_until(), 11);
    assert!(core.sponsor().is_none());
    let salt: [u8; 32] = plan.salt.decode().unwrap().try_into().unwrap();
    let Some(SafetyAction::Commit(commit)) = core.safety_action() else {
        panic!("58")
    };
    assert_eq!(commit.target.commit, COMMIT);
    assert_eq!(commit.hidden, proof(COMMIT).seal(account, salt));
    // The rule is revealed with the account's first transaction.
    assert!(core.sender().participant.initial.is_some());

    let usage = setup.accounts().usage().unwrap();
    let hold = usage.hold(&pair).unwrap();
    assert_eq!(hold.state, HoldState::Reserved);
    assert_eq!(hold.reserved.requests, 2);
    assert_eq!(hold.reserved.principal, PRINCIPAL);
    assert_eq!(hold.reserved.fees, max_fees());

    // The 59 stays private while 58 is not yet on the branch.
    let events = step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(
        events,
        [Event::Resent {
            pair,
            tag: Tag::Commit,
            id: plan.commit_id
        }]
    );
    assert_eq!(outbox.0[1], outbox.0[0]);

    // Head 11: 58 succeeded at c with the matching live reservation.
    chain.include(plan.commit_id, 11, 0, None, commit_fee());
    chain
        .reservations
        .borrow_mut()
        .insert((account, COMMIT), plan.commit_id);
    *chain.nonce.borrow_mut() = 1;
    chain.set_head(11);
    let events = step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert!(events.contains(&Event::Included {
        pair,
        tag: Tag::Commit
    }));
    let (_, item) = outbox.0.last().unwrap();
    let signed = signed_of(item);
    let tx = SignedTx::read(&mut Reader::new(&signed), policy()).unwrap();
    assert_eq!(tx.identity(), (plan.open_id, account));
    let core = UnsignedTx::read(tx.core, policy()).unwrap();
    assert!((12..=43).contains(&core.valid_until()));
    let Some(SafetyAction::Open(open)) = core.safety_action() else {
        panic!("59")
    };
    assert_eq!((open.reservation, open.salt), (plan.commit_id, salt));
    assert_eq!(open.proof, proof(COMMIT));
    assert!(core.sender().participant.initial.is_none());

    // Head 12: a first win.
    chain.include(plan.open_id, 12, 0, Some(1), open_fee());
    chain.set_head(12);
    let common_before = setup.common().fees;
    let sent = outbox.0.len();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), sent);
    let usage = setup.accounts().usage().unwrap();
    let hold = usage.hold(&pair).unwrap();
    assert_eq!(hold.state, HoldState::Settled);
    let actual = commit_fee() + open_fee();
    assert_eq!(hold.actual_fees, Some(actual));
    assert_eq!(setup.common().fees, common_before + max_fees() - actual);

    // What a person sees: reported, at stake, earned. No private material.
    let rows = status::rows(NETWORK, FORK, &journal, &usage).unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["route"], "independent");
    assert_eq!(row["state"], "settled");
    assert_eq!(row["disposition"], "first-win");
    assert_eq!(row["outcome"], 1);
    assert_eq!(row["fees"], actual.to_string());
    assert_eq!(row["principal"], PRINCIPAL.to_string());
    assert_eq!(row["reservation"], nacre_reporter::hex(&plan.commit_id));
    assert_eq!(row["filing"], nacre_reporter::hex(&plan.open_id));
    let text = row.to_string();
    assert!(!text.contains(&nacre_reporter::hex(&salt)));
    assert!(!text.contains("proof"));
    status::write(&setup.state, &rows).unwrap();

    // Later heads change nothing.
    chain.set_head(60);
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), sent);
}

#[test]
fn reported_or_unfunded_targets_are_not_filed() {
    // Already collected: retired before any reservation.
    let setup = Setup::new("collected");
    let signer = signer(1_000);
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    *chain.collected.borrow_mut() = true;
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert!(outbox.0.is_empty());
    assert!(journal.pair(&pair).unwrap().retired.is_some());
    assert!(setup.accounts().usage().unwrap().holds.is_empty());

    // Already in the roster.
    let setup = Setup::new("recorded");
    let mut journal = setup.journal();
    stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    *chain.recorded.borrow_mut() = true;
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert!(outbox.0.is_empty());

    // Funding required: waits without reserving, files once funded.
    let setup = Setup::new("unfunded");
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    *chain.spendable.borrow_mut() = PRINCIPAL + max_fees() - 1;
    let events = step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(
        events,
        [Event::Waiting {
            pair,
            reason: "reporter funding required"
        }]
    );
    assert!(setup.accounts().usage().unwrap().holds.is_empty());
    *chain.spendable.borrow_mut() = PRINCIPAL + max_fees();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), 1);
}

#[test]
fn a_failed_or_late_reservation_never_opens() {
    let signer = signer(1_000);
    let account = signer.account();
    // Status 1: a failed 58 creates no reservation.
    let setup = Setup::new("failed");
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    let plan = journal.pair(&pair).unwrap().plan.clone().unwrap();
    chain.include(plan.commit_id, 11, 1, None, commit_fee());
    chain.set_head(11);
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), 1);
    assert_eq!(
        journal.pair(&pair).unwrap().retired.as_deref(),
        Some("the reservation failed")
    );
    // The fee of the failed 58 is reconciled after c+33.
    chain.set_head(11 + 34);
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    let hold = setup
        .accounts()
        .usage()
        .unwrap()
        .hold(&pair)
        .cloned()
        .unwrap();
    assert_eq!(hold.actual_fees, Some(commit_fee()));
    assert!(commit_fee() > 0);

    // Not included at c: retired without a replacement pair.
    let setup = Setup::new("late");
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    chain.set_head(11);
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), 1);
    assert_eq!(
        journal.pair(&pair).unwrap().retired.as_deref(),
        Some("the reservation was not included at c")
    );
    assert_eq!(journal.state.pairs.len(), 1);

    // Detached reservation: no 59 until the live reservation matches; the
    // window closes at c+32.
    let setup = Setup::new("detached");
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    let plan = journal.pair(&pair).unwrap().plan.clone().unwrap();
    chain.include(plan.commit_id, 11, 0, None, commit_fee());
    chain.set_head(11);
    let events = step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert!(events.contains(&Event::Waiting {
        pair,
        reason: "no matching live reservation"
    }));
    chain
        .reservations
        .borrow_mut()
        .insert((account, COMMIT), [0x55; 32]);
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), 1);
    chain
        .reservations
        .borrow_mut()
        .insert((account, COMMIT), plan.commit_id);
    // Next height c+33 is outside the window.
    chain.set_head(11 + 32);
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), 1);
    assert_eq!(
        journal.pair(&pair).unwrap().retired.as_deref(),
        Some("the opening window closed")
    );
}

#[test]
fn the_last_height_of_the_window_still_opens() {
    let setup = Setup::new("window");
    let signer = signer(1_000);
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    let plan = journal.pair(&pair).unwrap().plan.clone().unwrap();
    chain.include(plan.commit_id, 11, 0, None, commit_fee());
    chain
        .reservations
        .borrow_mut()
        .insert((signer.account(), COMMIT), plan.commit_id);
    // Next height c+32.
    chain.set_head(11 + 31);
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), 2);
    let signed = signed_of(&outbox.0[1].1);
    let tx = SignedTx::read(&mut Reader::new(&signed), policy()).unwrap();
    assert_eq!(tx.tags(), [59]);
}

#[test]
fn another_report_winning_keeps_the_opening_private() {
    let setup = Setup::new("lost");
    let signer = signer(1_000);
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    let plan = journal.pair(&pair).unwrap().plan.clone().unwrap();
    chain.include(plan.commit_id, 11, 0, None, commit_fee());
    chain
        .reservations
        .borrow_mut()
        .insert((signer.account(), COMMIT), plan.commit_id);
    *chain.collected.borrow_mut() = true;
    chain.set_head(11);
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), 1);
    let state = journal.pair(&pair).unwrap();
    assert!(state.step(Tag::Open).signed.is_none());
    assert_eq!(
        state.retired.as_deref(),
        Some("another report won; watching for the refund")
    );
    let usage = setup.accounts().usage().unwrap();
    let rows = status::rows(NETWORK, FORK, &journal, &usage).unwrap();
    let row = &rows[0];
    assert_eq!(row["state"], "retired");
    assert_eq!(row["next"], "watch");
}

#[test]
fn a_reversal_restores_the_obligation() {
    let setup = Setup::new("reversal");
    let signer = signer(1_000);
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    let plan = journal.pair(&pair).unwrap().plan.clone().unwrap();
    chain.include(plan.commit_id, 11, 0, None, commit_fee());
    chain.set_head(10);
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert!(
        journal
            .pair(&pair)
            .unwrap()
            .step(Tag::Commit)
            .included
            .is_some()
    );
    chain.inclusions.borrow_mut().clear();
    let events = step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert!(events.contains(&Event::Reverted {
        pair,
        tag: Tag::Commit
    }));
    assert!(
        journal
            .pair(&pair)
            .unwrap()
            .step(Tag::Commit)
            .included
            .is_none()
    );
    // Still before c: the identical bytes go out again.
    assert_eq!(outbox.0.last(), outbox.0.first());
}
