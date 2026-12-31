//! Restart safety: stored bytes are the only bytes ever sent again, an
//! uncertain signature retires its attempt, a torn journal tail is dropped
//! and a changed pair is never signed.

mod common;

use common::*;
use nacre_reporter::{
    Error, Result,
    accounting::Amounts,
    filing::{Event, Publish},
    journal::{JOURNAL_FILE, Journal, Record, Tag},
    store,
};

const COMMIT: [u8; 32] = [0x03; 32];

/// A transport that fails after the exposure record.
struct Down;

impl Publish for Down {
    fn publish(&mut self, _locator: [u8; 32], _item: &[u8]) -> Result<()> {
        Err(Error::Storage(std::io::ErrorKind::BrokenPipe.into()))
    }
}

#[test]
fn a_restart_resends_the_identical_stored_bytes() {
    let setup = Setup::new("restart");
    let signer = signer(1_000);
    let chain = MockChain::at(10);
    let pair = {
        let mut journal = setup.journal();
        let pair = stage(&mut journal, COMMIT);
        // The send fails after possible exposure.
        let grant = setup.settings.grant_authority().unwrap();
        let failed = nacre_reporter::filing::Reporter {
            settings: &setup.settings,
            accounts: setup.accounts(),
            signer: &signer,
            journal: &mut journal,
            chain: &chain,
            publish: &mut Down,
        }
        .step(&grant, &EXECUTABLE);
        assert!(matches!(failed, Err(Error::Storage(_))));
        let state = journal.pair(&pair).unwrap();
        assert!(state.step(Tag::Commit).exposed);
        pair
    };
    let stored = setup
        .journal()
        .pair(&pair)
        .unwrap()
        .step(Tag::Commit)
        .signed;
    let (stored, id) = stored.unwrap();

    // A new process: same journal, same head. No new intent or signature.
    let mut journal = setup.journal();
    let records = journal.state.records;
    let mut outbox = Outbox::default();
    let events = step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(
        events,
        [Event::Resent {
            pair,
            tag: Tag::Commit,
            id
        }]
    );
    assert_eq!(journal.state.records, records);
    assert_eq!(signed_of(&outbox.0[0].1), stored);
    // The reservation was not counted twice.
    let usage = setup.accounts().usage().unwrap();
    assert_eq!(usage.holds.len(), 1);
    assert_eq!(usage.charged().unwrap().requests, 2);
}

#[test]
fn intent_without_stored_bytes_retires_without_a_second_signature() {
    let setup = Setup::new("uncertain");
    let signer = signer(1_000);
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    let plan = journal.pair(&pair).unwrap().plan.clone().unwrap();
    // The process stopped between the 59 intent and its stored bytes.
    journal
        .append(Record::Intent {
            pair,
            tag: Tag::Open,
        })
        .unwrap();
    drop(journal);

    let mut journal = setup.journal();
    chain.include(plan.commit_id, 11, 0, None, 1);
    chain
        .reservations
        .borrow_mut()
        .insert((signer.account(), COMMIT), plan.commit_id);
    chain.set_head(11);
    let events = step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert!(events.contains(&Event::Retired {
        pair,
        reason: "uncertain signing outcome".into()
    }));
    assert_eq!(outbox.0.len(), 1);
    assert!(
        journal
            .pair(&pair)
            .unwrap()
            .step(Tag::Open)
            .signed
            .is_none()
    );
    // Watching continues: the 58 receipt is still reconciled.
    chain.inclusions.borrow_mut().clear();
    let events = step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert!(events.contains(&Event::Reverted {
        pair,
        tag: Tag::Commit
    }));
    assert_eq!(outbox.0.len(), 1);
}

#[test]
fn a_changed_pair_or_record_order_is_refused() {
    let setup = Setup::new("changed");
    let signer = signer(1_000);
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    let plan = journal.pair(&pair).unwrap().plan.clone().unwrap();

    // A second plan (new salt, fee or nonce) for the same pair.
    let mut other = plan.clone();
    other.c += 1;
    assert!(matches!(
        journal.append(Record::Plan(Box::new(other))),
        Err(Error::Invalid("second plan for a pair"))
    ));
    // A second signature for the same tag.
    assert!(matches!(
        journal.append(Record::Signed {
            pair,
            tag: Tag::Commit,
            signed: nacre_reporter::journal::Bytes::new(b"other bytes"),
            id: plan.commit_id,
        }),
        Err(Error::Invalid(_))
    ));
    // Exposure of bytes that were never signed.
    assert!(matches!(
        journal.append(Record::Exposed {
            pair,
            tag: Tag::Open,
            id: plan.open_id,
        }),
        Err(Error::Invalid(_))
    ));
    // An inclusion naming another ID.
    assert!(matches!(
        journal.append(Record::Included {
            pair,
            tag: Tag::Commit,
            id: [0x66; 32],
            inclusion: nacre_reporter::journal::Inclusion {
                at: nacre_reporter::journal::Point::default(),
                status: 0,
                outcome: None,
                fee: 0,
            },
        }),
        Err(Error::Invalid(_))
    ));
    // A changed candidate for the same pair ID.
    assert!(
        journal
            .append(Record::Scan {
                cursor: nacre_reporter::journal::Bytes::new(b"cursor"),
                candidate: Some({
                    let mut candidate = journal.pair(&pair).unwrap().candidate.clone().unwrap();
                    candidate.test = [0x45; 32];
                    candidate
                }),
            })
            .is_err()
    );
    // None of the refused records reached the file.
    let reopened = setup.journal();
    assert_eq!(reopened.state.records, journal.state.records);
}

#[test]
fn a_torn_tail_is_dropped_and_a_damaged_record_disables() {
    let setup = Setup::new("torn");
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let records = journal.state.records;
    drop(journal);
    let path = setup.state.join(JOURNAL_FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    let complete = bytes.len();
    bytes.extend(b"{\"Intent\":{\"pair\":");
    store::replace_durable(&setup.state, JOURNAL_FILE, &bytes).unwrap();
    let journal = Journal::open(&setup.state).unwrap();
    assert_eq!(journal.state.records, records);
    assert!(journal.pair(&pair).is_some());
    assert_eq!(std::fs::read(&path).unwrap().len(), complete);

    bytes.truncate(complete);
    bytes.extend(b"not a record\n");
    store::replace_durable(&setup.state, JOURNAL_FILE, &bytes).unwrap();
    assert!(matches!(
        Journal::open(&setup.state),
        Err(Error::Invalid("journal record"))
    ));
}

#[test]
fn a_crash_after_reserving_reuses_the_same_hold() {
    let setup = Setup::new("replan");
    let signer = signer(1_000);
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let terms = fee_terms();
    let fees: u128 = [terms.commit_units, terms.open_units]
        .into_iter()
        .map(|units| nacre_ledger::base_fee(terms.max_base_fee, units).unwrap() + terms.tip)
        .sum();
    // The previous process reserved, then stopped before journaling a plan.
    setup
        .accounts()
        .reserve(
            pair,
            Amounts {
                requests: 2,
                fees,
                principal: PRINCIPAL,
                work: 0,
            },
        )
        .unwrap();
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), 1);
    let usage = setup.accounts().usage().unwrap();
    assert_eq!(usage.holds.len(), 1);
    assert_eq!(setup.common().requests, 98);
}

#[test]
fn stop_and_revocation_halt_sends_but_not_reconciliation() {
    let setup = Setup::new("halt");
    let signer = signer(1_000);
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    let plan = journal.pair(&pair).unwrap().plan.clone().unwrap();
    chain.include(plan.commit_id, 11, 0, None, 1);
    chain
        .reservations
        .borrow_mut()
        .insert((signer.account(), COMMIT), plan.commit_id);
    chain.set_head(11);

    setup.stop();
    let events = step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(
        events,
        [Event::Included {
            pair,
            tag: Tag::Commit
        }]
    );
    assert_eq!(outbox.0.len(), 1);
    std::fs::remove_file(&setup.settings.stop).unwrap();

    // Revocation: the grant no longer names the reporter.
    setup.write_policy(&[]);
    assert!(matches!(
        step(&setup, &mut journal, &chain, &mut outbox, &signer),
        Err(Error::Unauthorized(_))
    ));
    assert_eq!(outbox.0.len(), 1);
    // A narrowed grant is a different authority.
    let mut narrowed = setup.settings.authority;
    narrowed.principal_limit -= 1;
    setup.write_policy(&[serde_json::to_value(narrowed).unwrap()]);
    assert!(matches!(
        step(&setup, &mut journal, &chain, &mut outbox, &signer),
        Err(Error::Unauthorized(_))
    ));
    assert_eq!(outbox.0.len(), 1);

    // Restored authority: the 59 is released.
    setup.write_policy(&[serde_json::to_value(setup.settings.authority).unwrap()]);
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), 2);
}

#[test]
fn an_orphaned_landing_or_a_replaced_rule_stops_new_sends() {
    // The landing leaves the selected branch after the 58 was sent.
    let setup = Setup::new("orphan");
    let signer = signer(1_000);
    let mut journal = setup.journal();
    let pair = stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    let plan = journal.pair(&pair).unwrap().plan.clone().unwrap();
    chain.include(plan.commit_id, 11, 0, None, 1);
    chain
        .reservations
        .borrow_mut()
        .insert((signer.account(), COMMIT), plan.commit_id);
    chain.set_head(11);
    chain
        .orphaned
        .borrow_mut()
        .push(nacre_reporter::journal::Point {
            height: 10,
            block: [0x02; 32],
        });
    step(&setup, &mut journal, &chain, &mut outbox, &signer).unwrap();
    assert_eq!(outbox.0.len(), 1);
    assert_eq!(
        journal.pair(&pair).unwrap().retired.as_deref(),
        Some("the landing left the selected branch")
    );

    // The account's rule was replaced: the key no longer controls it.
    let setup = Setup::new("rotated");
    let mut journal = setup.journal();
    stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    *chain.rule.borrow_mut() = Some([0x99; 32]);
    let mut outbox = Outbox::default();
    assert!(matches!(
        step(&setup, &mut journal, &chain, &mut outbox, &signer),
        Err(Error::Unauthorized(_))
    ));
    assert!(outbox.0.is_empty());
    assert!(setup.accounts().usage().unwrap().holds.is_empty());
}

#[test]
fn an_expiring_authority_reserves_nothing() {
    // Expiry at c leaves no room for the opening.
    let setup = Setup::with("expiring", |settings| settings.authority.expiry = 11);
    let signer = signer(11);
    let mut journal = setup.journal();
    stage(&mut journal, COMMIT);
    let chain = MockChain::at(10);
    let mut outbox = Outbox::default();
    assert!(matches!(
        step(&setup, &mut journal, &chain, &mut outbox, &signer),
        Err(Error::Unauthorized("authority expires before the opening"))
    ));
    assert!(outbox.0.is_empty());
    assert!(setup.accounts().usage().unwrap().holds.is_empty());
}

#[test]
fn the_spool_keeps_one_item_per_locator() {
    use nacre_reporter::{filing::pending_item, spool::Spool};

    let setup = Setup::new("spool");
    let mut spool = Spool::open(&setup.state.join("outbox")).unwrap();
    let (locator, item) = pending_item(b"signed bytes").unwrap();
    spool.publish(locator, &item).unwrap();
    spool.publish(locator, &item).unwrap();
    assert_eq!(spool.item(&locator).unwrap().unwrap(), item);
    // Bytes that do not hash to the locator are refused.
    let (_, other) = pending_item(b"other bytes").unwrap();
    assert!(matches!(
        spool.publish(locator, &other),
        Err(Error::Refused(_))
    ));
    assert_eq!(
        std::fs::read_dir(setup.state.join("outbox"))
            .unwrap()
            .count(),
        1
    );
}
