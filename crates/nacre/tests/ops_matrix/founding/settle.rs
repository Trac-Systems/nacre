//! Registration, landing, filing and settlement checks of the founding
//! rehearsal on the main history and its isolated controls.

use std::time::Instant;

use nacre_codec::Decode;
use nacre_ledger::{DueEvent, LedgerKey, LedgerLeaf};
use nacre_order::node::Select;
use serde_json::json;

use super::{AUTHOR, Network, Notes, hex, maturing, trace_block};

/// The due event `subject` schedules at `due`, if any.
pub(super) fn due(ledger: &nacre_ledger::Ledger, subject: LedgerKey, due: u64) -> Option<DueEvent> {
    match ledger.get(&subject.due_key(due).unwrap()).unwrap() {
        Some(LedgerLeaf::Due(event)) => Some(event),
        None => None,
        Some(other) => panic!("due index holds {other:?}"),
    }
}

/// floor(x × b / 10000).
pub(super) fn bp(x: u128, b: u128) -> u128 {
    x * b / 10_000
}

/// Step 3 on the main history: the registration at a, the trial heights,
/// and the facts at H = b of the step 2 landing.
pub(super) fn registration_and_landing(network: &Network, notes: &mut Notes) {
    let main = network.landing.as_ref().unwrap();
    let registration = &main.registration;
    let money = network.definition.money();
    let pledge = money.author_pledge;
    let author = network.accounts[AUTHOR].id;
    let a = registration.start;
    let b = registration.landing;
    assert_eq!(
        main.registered_at, a,
        "the registration is carried at its start"
    );
    assert_eq!(b, a + 17, "tiny landing b = a + 17");
    // At a: 29 holds the full pledge, not landed, and event 6 returns it
    // at b + 1. The author paid exactly the pledge and the fee.
    let at_a = network.a.ledger_at(a);
    let held = at_a.pledge(registration.id).unwrap().unwrap();
    assert_eq!(
        (held.author, held.landing, held.principal, held.landed),
        (author, b, pledge, false)
    );
    assert_eq!(
        due(&at_a, LedgerKey::Pledge(registration.id), b + 1),
        Some(DueEvent::ReturnPledge {
            amount: pledge,
            recipient: author
        })
    );
    let after = network.a.spendable(a, author);
    assert_eq!(
        main.spendable_before + main.matured - after,
        pledge + registration.fee,
        "registration debit"
    );
    notes.pass(format!(
        "registered at a = {a}: 29 holds principal {pledge} with landed false and b = {b}, \
         event 6 returns it at b + 1 = {}, and the author paid exactly pledge plus fee {}",
        b + 1,
        registration.fee
    ));
    // The draw at s = a + 4, its delay proof, and the opening carried in
    // the landing block at b, no earlier than a + 7.
    let head = network.a.node.read(Select::Height(b - 1)).unwrap();
    let trial = head.trial(a).unwrap();
    assert_eq!(trial.heights.s, a + 4, "draw height");
    assert_eq!(trial.heights.b, b);
    let landed = &main.landed;
    assert_eq!(landed.proof.draw_height, a + 4);
    assert_eq!(landed.proof.start, a);
    assert_eq!(
        landed.proof.draw_block,
        head.ancestor(a + 4).unwrap().block_id
    );
    let landing = &network.a.blocks[b as usize - 1];
    assert!(
        contains(&landing.body, &landed.reveal),
        "the opening is in the landing block"
    );
    assert!(b >= a + 7);
    notes.pass(format!(
        "draw at s = a + 4 = {} (block {}), delay proof checked at b - 1, opening signed and \
         carried in the landing block at b = a + 17 = {b} (no earlier than a + 7)",
        a + 4,
        hex(landed.proof.draw_block)
    ));
    // At H = b.
    let h = landed.height;
    assert_eq!(h, b);
    let before = network.a.ledger_at(h - 1);
    let at_h = network.a.ledger_at(h);
    let accepted = at_h.accepted_commit(registration.id).unwrap().unwrap();
    assert_eq!(
        (accepted.height, accepted.accepted_position, accepted.author),
        (h, 0, author)
    );
    assert!(accepted.gain > 0);
    assert_eq!(Some(accepted.gain), landed.decision.accepted_gain);
    let Some(LedgerLeaf::BlockFact(fact)) = at_h.get(&LedgerKey::BlockFact { height: h }).unwrap()
    else {
        panic!("no block fact 23 at H");
    };
    assert_eq!((fact.gain, fact.model), (accepted.gain, landed.after));
    let held = at_h.pledge(registration.id).unwrap().unwrap();
    assert!(held.landed && held.principal == pledge && held.landing == b);
    assert_eq!(due(&at_h, LedgerKey::Pledge(registration.id), b + 1), None);
    assert_eq!(
        due(&at_h, LedgerKey::Pledge(registration.id), h + 2017),
        Some(DueEvent::ReturnPledge {
            amount: pledge,
            recipient: author
        })
    );
    let lot = at_h.author_lot(registration.id, 0).unwrap().unwrap();
    assert_eq!(
        (lot.author, lot.landing, lot.origin, lot.unpaid, lot.next),
        (author, h, h, lot.amount, 0)
    );
    assert!(lot.amount > 0);
    assert_eq!(
        due(
            &at_h,
            LedgerKey::AuthorLot {
                commit: registration.id,
                kind: 0
            },
            h + 2017
        ),
        Some(DueEvent::Installment {
            amount: lot.amount / 4,
            recipient: author
        })
    );
    // R = cut + d + authors. The landing block burns no fee, so the
    // supply grows by BlockPay + R.
    let block_pay = 100_000;
    let fund = at_h.safety_fund().unwrap() - before.safety_fund().unwrap();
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
    let reward = supply(h) - supply(h - 1) - block_pay;
    let fund_bps = money.fund_bps;
    assert_eq!(fund, bp(reward, fund_bps), "d = bp(R, F)");
    let cut = reward - fund - lot.amount;
    let producer = at_h.immature_credits(main.producer).unwrap();
    assert_eq!(
        producer.get(&(h + 100)).copied(),
        Some(block_pay + cut),
        "producer 17 at H + 100"
    );
    super::trace_action(
        &network.evidence,
        "main",
        h,
        "landing",
        json!({"role":"author","commit":hex(registration.id),"gain":accepted.gain,
            "reward":reward.to_string(),"fund":fund.to_string(),"lot":lot.amount.to_string(),
            "producer_cut":cut.to_string(),"pledge_return_due":h + 2017,
            "first_installment_due":h + 2017}),
    );
    notes.pass(format!(
        "at H = {h}: 22 accepted at position 0 with gain {} (required {}), 23 gain and model \
         {}, 29 landed with event 6 moved to H + 2017 = {}, 27 kind 0 lot p = {} with O = H \
         and its first part {} due at H + 2017, R = {reward}: fund d = bp(R, {fund_bps}) = \
         {fund}, producer 17 of BlockPay + cut = {} due at H + 100",
        accepted.gain,
        landed.decision.required_gain,
        hex(fact.model),
        h + 2017,
        lot.amount,
        lot.amount / 4,
        block_pay + cut,
    ));
}

/// Whether `haystack` contains `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// A parallel control history that omits the opening: a side archive
/// replays the main blocks through b − 1 and mines b and b + 1 without
/// it. The principal stays held at b and returns at b + 1 only.
pub(super) fn omitted_control(network: &Network, notes: &mut Notes) {
    let main = network.landing.as_ref().unwrap();
    let registration = &main.registration;
    let author = network.accounts[AUTHOR].id;
    let pledge = network.definition.money().author_pledge;
    let b = registration.landing;
    let start = Instant::now();
    let mut control = super::prove::side_archive(network, &main.before_landing, b - 1);
    let replayed = start.elapsed();
    let producer = network.accounts[3].id;
    for _ in 0..2 {
        let produced = control.extend(producer, &[], &[]);
        trace_block(
            &network.evidence,
            "omission-control",
            &control,
            &produced,
            "producer",
        );
    }
    let at_b = control.ledger_at(b);
    let held = at_b.pledge(registration.id).unwrap().unwrap();
    assert!(!held.landed && held.principal == pledge);
    assert_eq!(at_b.accepted_commit(registration.id).unwrap(), None);
    let at_next = control.ledger_at(b + 1);
    assert_eq!(at_next.pledge(registration.id).unwrap(), None);
    let matured = maturing(&control, author, b + 1);
    assert_eq!(
        control.spendable(b + 1, author) - control.spendable(b, author),
        pledge + matured,
        "principal returned at b + 1"
    );
    for height in registration.start..b {
        assert!(
            control
                .ledger_at(height)
                .pledge(registration.id)
                .unwrap()
                .is_some(),
            "principal released early at {height}"
        );
    }
    notes.pass(format!(
        "parallel control history without the opening (a copy of A's store at b - 1 = {}, \
         opened in {:.0} s): the principal {pledge} stays held from a through b = {b} and \
         returns to the author at b + 1 only, with no 22",
        b - 1,
        replayed.as_secs_f64()
    ));
}

/// The landing as each archive B, C and D saved it: the signed landing
/// block, its row 0 with the path, and both original endpoints.
pub(super) fn saved_landing(network: &Network, notes: &mut Notes) {
    let main = network.landing.as_ref().unwrap();
    let landed = &main.landed;
    let seconds = network.sync_ledgers("the landing");
    let h = landed.height;
    let pin = network.a.node.read(Select::Height(h)).unwrap();
    let proof = pin.exam_item_proof(1, 0).unwrap();
    let dispute = nacre_codec::exam::SafetyDispute::decode_exact(&proof).unwrap();
    assert_eq!(dispute.block, landed.block);
    let at = network.at(h);
    let mut saved = Vec::new();
    for ledger in &network.ledgers {
        let block = ledger.op(
            &network.install,
            "chain/block",
            &json!({"source": h.to_string()}),
        );
        let row = ledger.op(
            &network.install,
            "chain/item-proof",
            &json!({"at": at, "comparison": "1", "position": "0"}),
        );
        assert_eq!(
            row["bytes"],
            proof.len().to_string().as_str(),
            "{}: {row}",
            ledger.name
        );
        let endpoints: Vec<_> = [h - 1, h]
            .into_iter()
            .map(|height| {
                ledger.op(
                    &network.install,
                    "model/info",
                    &json!({"source": height.to_string()}),
                )
            })
            .collect();
        // Each read is the Wire<Release> of its height: the archive holds
        // the parent endpoint at H - 1 and the landed one at H.
        for ((model, height), info) in [(landed.before, h - 1), (landed.after, h)]
            .into_iter()
            .zip(&endpoints)
        {
            use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
            let wire = URL_SAFE_NO_PAD
                .decode(info.as_str().unwrap_or_default())
                .unwrap_or_else(|error| panic!("{}: model/info {info}: {error}", ledger.name));
            let release = nacre_store::Release::decode(&wire).unwrap();
            let expected = network.a.node.read(Select::Height(height)).unwrap().at();
            assert_eq!(
                (release.block_id, release.point.height, release.point.model),
                (expected.block_id, height, model),
                "{}: model/info at {height}",
                ledger.name
            );
        }
        saved.push((ledger.name, block, row, endpoints));
    }
    for (name, block, row, endpoints) in &saved[1..] {
        assert_eq!(*block, saved[0].1, "{name}: landing block");
        assert_eq!(*row, saved[0].2, "{name}: row and path");
        assert_eq!(*endpoints, saved[0].3, "{name}: endpoints");
    }
    network.evidence.write(
        "landing-archives.json",
        &json!({"height": h, "block": hex(landed.block), "before": hex(landed.before),
            "after": hex(landed.after), "row_proof_bytes": proof.len(),
            "archives": saved.iter().map(|(name, block, row, endpoints)| json!({"archive": name,
                "block": block, "row": row, "endpoints": endpoints})).collect::<Vec<_>>(),
            "sync_seconds": seconds}),
    );
    notes.pass(format!(
        "B, C and D each verified the landing and A's tip in {seconds:.0} s and saved the same \
         signed landing block {}, row 0 with its path ({} proof bytes, reference {}) and both \
         original endpoints {} and {}",
        hex(landed.block),
        proof.len(),
        saved[0].2["id"],
        hex(landed.before),
        hex(landed.after)
    ));
}
