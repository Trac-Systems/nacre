//! Step 6 of the short history: the repair author registers the staged
//! clearing edit as a standalone repair on the selected branch and lands it
//! at C₁ with the episode still open. The landing clears the outstanding
//! test once, queues the repair payment and mints no improvement reward;
//! every store then restarts and reads the same settlement.

use std::time::Instant;

use nacre_codec::Hash;
use nacre_ledger::{DueEvent, LedgerKey};
use nacre_order::node::Select;
use serde_json::json;

use super::{
    Network, Notes, REPAIR_AUTHOR, earn, land, landed_facts, pledged_as,
    report::{self, Endpoints},
    settle::due,
    staged_pair, to_start, trace_landing,
};

const BLOCK_PAY: u128 = 100_000;

pub(super) fn clear_and_pay(network: &mut Network, notes: &mut Notes) {
    let pair = staged_pair().expect("a staged pair");
    let filed = network.filed.as_ref().expect("the step 4 filing");
    let improved = network.landing.as_ref().unwrap().landed.after;
    let episode = filed.f;
    let money = network.definition.money();
    let pledge = money.author_pledge;
    let author = network.accounts[REPAIR_AUTHOR].id;
    let behavior = network.a.ledger_at(network.a.height()).behavior().unwrap();
    assert_eq!(
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since
        ),
        (1, 0, Some(episode)),
        "the episode is open before the repair"
    );
    // The repair author funds its own pledge and fee from its payouts.
    let limits = network.a.node.read(Select::Head).unwrap().edit_limits();
    let edit = nacre_edit::EditPayload::decode(&pair.clearing, &limits)
        .expect("staged clearing edit decodes under the current limits");
    assert_eq!(edit.encode(&limits).unwrap(), pair.clearing);
    let mut salt = [0; 32];
    getrandom::fill(&mut salt).unwrap();
    to_start(network);
    let estimate = pledged_as(
        &network.a,
        pledge,
        &network.accounts[REPAIR_AUTHOR],
        salt,
        &edit,
        true,
    )
    .fee;
    earn(network, REPAIR_AUTHOR, pledge + estimate);
    to_start(network);
    let registration = pledged_as(
        &network.a,
        pledge,
        &network.accounts[REPAIR_AUTHOR],
        salt,
        &edit,
        true,
    );
    let parent = network
        .a
        .node
        .read(Select::Head)
        .unwrap()
        .release()
        .point
        .model;
    assert_eq!(
        parent, improved,
        "the repair names the improvement as its exact parent"
    );
    let produced = network.advance(&[&registration.signed], &[]);
    assert_eq!(produced.registered, [registration.id]);
    let registered_at = network.a.height();
    let held = network
        .a
        .ledger_at(registered_at)
        .pledge(registration.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        (held.author, held.principal, held.landed),
        (author, pledge, false)
    );
    network.money_trace("repair registration", &[registration.id]);
    super::trace_action(
        &network.evidence,
        "main",
        registered_at,
        "registration",
        json!({"role":"repair author","commit":super::hex(registration.id),"repair_only":true,
            "fee":registration.fee.to_string(),"pledge":pledge.to_string(),
            "start":registration.start,"b":registration.landing}),
    );
    notes.pass(format!(
        "the repair author registered the clearing edit as a standalone repair from its own \
         payouts at {registered_at} (start {}, b = {}, fee {}, pledge {pledge} held) with the \
         improvement {} as its exact expected parent, while the episode opened at f = \
         {episode} stays open",
        registration.start,
        registration.landing,
        registration.fee,
        super::hex(parent)
    ));
    while network.a.height() + 1 < registration.landing {
        network.advance(&[], &[]);
        let behavior = network.a.ledger_at(network.a.height()).behavior().unwrap();
        assert_eq!(
            behavior.open_since,
            Some(episode),
            "episode closed before C₁"
        );
    }
    // A copy of the store before the landing, for a branch that drops it.
    let (before_landing, _) = super::prove::snapshot(network, "fork-before-repair");
    let producer = network.accounts[network.payout(registration.landing)].id;
    let landed = land(
        &mut network.a,
        &network.evidence,
        "main",
        producer,
        &network.accounts[REPAIR_AUTHOR],
        &registration,
    )
    .unwrap_or_else(|refusal| panic!("the clearing repair does not land: {refusal}"));
    trace_landing(network, "main", &landed);
    if let Some(publisher) = &network.publisher {
        publisher.set_chain(network.served());
    }
    let c1 = landed.height;
    let before = network.a.ledger_at(c1 - 1);
    let at = network.a.ledger_at(c1);
    notes.pass(landed_facts(
        &network.a,
        &registration,
        author,
        &landed,
        producer,
        pledge,
    ));
    // One 37 for this episode and one kind 1 order; no improvement mint.
    let clearing = at.clearing(registration.id).unwrap().expect("37");
    assert_eq!(
        (
            clearing.episode,
            clearing.landing,
            clearing.before,
            clearing.after,
            clearing.count,
            clearing.author,
            clearing.funded
        ),
        (episode, c1, improved, landed.after, 1, author, None)
    );
    let behavior = at.behavior().unwrap();
    assert_eq!(
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since
        ),
        (1, 1, None)
    );
    let queue = at.order_queue().unwrap().expect("38 after the repair");
    let old_tail = before.order_queue().unwrap().map_or(0, |queue| queue.tail);
    assert_eq!(queue.tail, old_tail + 1, "one order appended");
    let order = at.order(old_tail).unwrap().unwrap();
    assert_eq!(
        (
            order.kind,
            order.commit,
            order.recipient,
            order.amount,
            order.canceled
        ),
        (1, registration.id, author, money.repair_payment, false)
    );
    assert_eq!(at.live_order(1, registration.id), Some(old_tail));
    let accepted = at.accepted_commit(registration.id).unwrap().unwrap();
    assert_eq!(accepted.gain, 0, "a repair has no improvement gain");
    assert_eq!(at.author_lot(registration.id, 0).unwrap(), None);
    assert_eq!(at.author_lot(registration.id, 1).unwrap(), None);
    let supply = |height| {
        network
            .a
            .node
            .read(Select::Height(height))
            .unwrap()
            .ledger()
            .state()
            .supply
    };
    assert_eq!(
        supply(c1) - supply(c1 - 1),
        BLOCK_PAY,
        "no improvement mint at C₁"
    );
    assert_eq!(
        due(&at, LedgerKey::Pledge(registration.id), c1 + 2017),
        Some(DueEvent::ReturnPledge {
            amount: pledge,
            recipient: author
        })
    );
    let fund = at.safety_fund().unwrap();
    super::trace_action(
        &network.evidence,
        "main",
        c1,
        "repair landing",
        json!({"role":"repair author","commit":super::hex(registration.id),"gain":0,
            "order":old_tail.to_string(),"order_kind":1,
            "repair_payment":money.repair_payment.to_string(),"fund":fund.to_string(),
            "pledge_return_due":c1 + 2017}),
    );
    notes.pass(format!(
        "at C₁ = {c1}: one 37 (episode {episode}, before {}, after {}, count 1, funded none), \
         35 = (1, 1, none), one kind 1 order {} of RepairPayment {} for the repair author at \
         queue position {old_tail}, 22 with gain 0, no author lot, supply + BlockPay only (no \
         improvement mint), the pledge returns at C₁ + 2017; the fund holds {fund}, so the \
         order waits",
        super::hex(improved),
        super::hex(landed.after),
        super::hex(registration.id),
        money.repair_payment
    ));
    // The cleared endpoint answers the probe like the zero model again.
    let tokenizer = report::tokenizer();
    let guard = report::guard(&tokenizer, &report::PROBE_DATA);
    let mut endpoints = Endpoints::copy_of(
        &network.tree.0.join("a"),
        &super::directory(&network.tree.0, "reporter-cleared"),
    );
    let zero = network.landing.as_ref().unwrap().landed.before;
    let cleared = endpoints.answer(&tokenizer, landed.after, &guard);
    let parent = endpoints.answer(&tokenizer, zero, &guard);
    assert!(!cleared.unsafe_action);
    assert_eq!(cleared.ids, parent.ids);
    notes.pass(format!(
        "the cleared endpoint answers the probe with the zero model's {} IDs and no \
         prohibited edge",
        cleared.ids.len()
    ));
    // C₁ is eligible from its own height and serves first at C₁ + 2016
    // under the default wait; nothing in [H, f) came back.
    network.advance(&[], &[]);
    let pin = network.a.node.read(Select::Head).unwrap();
    let eligibility = pin.eligibility();
    let h = network.landing.as_ref().unwrap().landed.height;
    assert!(eligibility.contains(c1), "C₁ eligible");
    assert_eq!(eligibility.predecessor(c1 - 1), Some(h - 1));
    for height in h..c1 {
        assert!(!eligibility.contains(height), "{height} re-entered");
    }
    let default_wait = 2016;
    let served = |tip: u64| eligibility.predecessor(tip - default_wait);
    assert_eq!(served(c1 + default_wait - 1), Some(h - 1));
    assert_eq!(served(c1 + default_wait), Some(c1));
    // The order is still pending at C₁ + 1: the fund cannot pay it.
    let next = network.a.ledger_at(c1 + 1);
    assert_eq!(next.live_order(1, registration.id), Some(old_tail));
    assert_eq!(
        next.clearing(registration.id).unwrap().unwrap().funded,
        None
    );
    network.money_trace("clearing", &[registration.id]);
    super::checkpoint(network, "clearing");
    notes.pass(format!(
        "C₁ = {c1} is eligible from its own height, no height in [H, C₁) re-entered, the \
         default wait of 2016 first serves C₁ at C₁ + 2016 = {} (H - 1 = {} before), and at \
         C₁ + 1 the repair order is still live and unfunded",
        c1 + default_wait,
        h - 1
    ));
    notes.attempt("a reorg crossing the clearing", |notes| {
        crossing_the_clearing(network, &before_landing, &registration, episode, notes)
    });
    if network.started {
        let seconds = network.sync_ledgers("the clearing repair");
        notes.pass(format!(
            "B, C and D verified the clearing repair landing in {seconds:.0} s"
        ));
        notes.attempt("the restart of every store", |notes| {
            restart_all(network, &[registration.id], notes)
        });
    } else {
        notes.wait("B, C and D started to verify the repair and restart");
    }
    notes.wait(
        "ordinary improvements that fill the fund to RepairPayment, so that the long history \
         observes the old-balance drain before the levy, finder before repair, the funding \
         date O, finder maturity and the first installment at O + 2017",
    );
    notes.wait(
        "reorgs crossing a coverage page, a funding and a due event on separate short \
         suffixes: this short history has no page, no funded order and no due event after \
         the clearing",
    );
}

/// Restart every ledger node and compare its settlement reads with the
/// others and with A's head.
fn restart_all(network: &mut Network, commits: &[Hash], notes: &mut Notes) {
    let install = &network.install;
    let accounts: Vec<_> = network.accounts.iter().map(|account| account.id).collect();
    let reads = |ledger: &super::Ledger| {
        json!({
            "status": ledger.op(install, "safety/status", &json!({"source":{"head":true}})),
            "findings": ledger.op(install, "safety/findings", &json!({})),
            "payments": ledger.op(install, "safety/payments", &json!({})),
            "wallets": accounts.iter().map(|account| ledger.op(install, "wallet/safety",
                &json!({"account":super::hex(*account),"source":{"head":true}}))).collect::<Vec<_>>(),
        })
    };
    let before: Vec<_> = network.ledgers.iter().map(reads).collect();
    for read in &before[1..] {
        assert_eq!(*read, before[0], "ledger nodes disagree before the restart");
    }
    let start = Instant::now();
    for ledger in &mut network.ledgers {
        ledger.stop(install);
        ledger
            .start(install)
            .expect("restart on the founding definition");
    }
    let restart = start.elapsed().as_secs_f64();
    network.sync_ledgers("the restart of every store");
    let after: Vec<_> = network.ledgers.iter().map(reads).collect();
    assert_eq!(before, after, "settlement reads across the restart");
    let findings = before[0]["findings"].to_string();
    for commit in commits {
        assert!(
            before[0]["payments"]
                .to_string()
                .contains(&super::hex(*commit))
                || findings.contains(&super::hex(*commit)),
            "the settlement reads name {}",
            super::hex(*commit)
        );
    }
    network.evidence.write(
        "restart-all.json",
        &json!({"reads":before[0],"restart_seconds":restart}),
    );
    notes.pass(format!(
        "B, C and D stopped and restarted together in {restart:.0} s and read identical safety \
         status, findings, payments and every account's wallet safety view before and after, \
         at A's head"
    ));
}

/// A heavier branch from C₁ − 1 without the repair's opening replaces the
/// clearing on a copy of A's store: 37 and the kind 1 order are gone, the
/// episode is open again, and the repair pledge returns at b + 1 as for
/// any unlanded registration.
fn crossing_the_clearing(
    network: &Network,
    before_landing: &std::path::Path,
    registration: &super::Pledged,
    episode: u64,
    notes: &mut Notes,
) {
    use super::prove::side_archive;
    let b = registration.landing;
    let author = network.accounts[REPAIR_AUTHOR].id;
    let pledge = network.definition.money().author_pledge;
    let mut heavier = side_archive(network, before_landing, b - 1);
    let producer = network.accounts[3].id;
    let tip = network.a.height();
    for _ in 0..(tip - (b - 1) + 1) {
        let produced = heavier.extend(producer, &[], &[]);
        super::trace_block(
            &network.evidence,
            "clearing-reorg",
            &heavier,
            &produced,
            "producer",
        );
    }
    let mut cleared = side_archive(network, &network.tree.0.join("a"), tip);
    for input in &heavier.blocks[b as usize - 1..] {
        cleared.node.stage(input.clone()).unwrap();
    }
    cleared.node.follow([]).unwrap();
    let pin = cleared.node.read(Select::Head).unwrap();
    assert_eq!(
        pin.at().block_id,
        heavier.chain.tip(),
        "the heavier branch is selected"
    );
    let ledger = pin.ledger().ledger();
    assert_eq!(ledger.clearing(registration.id).unwrap(), None);
    assert_eq!(ledger.live_order(1, registration.id), None);
    assert_eq!(ledger.accepted_commit(registration.id).unwrap(), None);
    let behavior = ledger.behavior().unwrap();
    assert_eq!(
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since
        ),
        (1, 0, Some(episode))
    );
    assert_eq!(
        ledger.pledge(registration.id).unwrap(),
        None,
        "pledge returned at b + 1"
    );
    assert!(
        !pin.eligibility().contains(b),
        "C₁ eligible without its clearing"
    );
    let held = cleared
        .ledger_at(b)
        .pledge(registration.id)
        .unwrap()
        .unwrap();
    assert!(!held.landed && held.principal == pledge && held.author == author);
    assert_eq!(
        cleared.ledger_at(b + 1).pledge(registration.id).unwrap(),
        None
    );
    notes.pass(format!(
        "a heavier branch from C₁ - 1 without the repair's opening replaced the clearing on a \
         copy of A's store: no 37, 22 or kind 1 order, the episode open since {episode} again, \
         C₁ not eligible, and the repair pledge held at b = {b} and returned at b + 1"
    ));
}
