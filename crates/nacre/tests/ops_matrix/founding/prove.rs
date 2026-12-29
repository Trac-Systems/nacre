//! Step 4 of the short history: the outstanding behavior change of the
//! step 2 landing is reported at c = H + 25 with a fresh seal, D restarts
//! with the reservation live, the opening at f = c + 1 collects, and C is
//! killed and reopened right after settlement. Side archives copied from A
//! at c and at f repeat a negative, a second reporter's duplicate and an
//! additional association on separate paths.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use nacre_codec::{Encode, Hash};
use nacre_ledger::{DueEvent, LedgerKey, evidence::SafetyOutcome};
use nacre_order::node::Select;
use serde_json::{Value, json};

use super::{
    AUTHOR, Account, Archive, ENROLLMENT, NETWORK, Network, Notes, Outcome, Produced, REPORTER,
    copy_tree, directory, hex, maturing,
    report::{self, Endpoints, Finding, PROBE_DATA},
    settle::{bp, due},
    staged_pair, trace_block,
};

/// The unit limit of each 58 and 59: its fee reserve at base fee 1.
pub(super) const FILING_UNITS: u64 = 1_500_000;
const BLOCK_PAY: u128 = 100_000;

/// What step 4 leaves for the later steps.
pub(super) struct Filed {
    pub(super) finding: Finding,
    pub(super) reservation: Hash,
    pub(super) c: u64,
    pub(super) f: u64,
    /// The signed 59 the reporter filed at f.
    pub(super) opening: Vec<u8>,
    /// A's store and account nonces as of c, before the opening.
    pub(super) at_c: PathBuf,
    pub(super) nonces_at_c: Vec<u64>,
}

/// The landed pair's fields a finding names.
struct Pair {
    h: u64,
    block: Hash,
    commit: Hash,
    rules: Hash,
    draw: Hash,
    before: Hash,
    after: Hash,
}

pub(super) fn receipt_ok(produced: &Produced, what: &str) -> Hash {
    let transactions = &produced.template.transactions;
    assert_eq!(
        transactions.included.len(),
        1,
        "{what}: omitted {:?}",
        transactions.omitted
    );
    let receipt = &transactions.receipts[0];
    assert!(
        matches!(receipt.outcome, nacre_ledger::Outcome::Success),
        "{what}: {:?}",
        receipt
    );
    receipt.tx_id
}

/// One filing attempt in the inclusion trace with its fee and units.
pub(super) fn trace_filing(
    network: &Network,
    branch: &str,
    height: u64,
    action: &str,
    role: &str,
    produced: &Produced,
    detail: serde_json::Value,
) {
    let receipt = &produced.template.transactions.receipts[0];
    let mut row = json!({"role":role,"tx":hex(receipt.tx_id),
        "fee":(receipt.fee_burned + receipt.tip).to_string(),"units":receipt.units});
    row.as_object_mut()
        .unwrap()
        .extend(detail.as_object().unwrap().clone());
    super::trace_action(&network.evidence, branch, height, action, row);
}

/// The safety field of the settled Receipt 2 of `tx` at `height`, read
/// from the history index.
pub(super) fn safety_of(archive: &Archive, height: u64, tx: Hash) -> Option<SafetyOutcome> {
    use nacre_codec::Decode;
    let pin = archive.node.read(Select::Height(height)).unwrap();
    let index = pin
        .receipts()
        .iter()
        .position(|receipt| receipt.tx_id == tx)
        .unwrap_or_else(|| panic!("no receipt of {} at {height}", hex(tx)));
    let history = pin.history_transaction(height, index).unwrap();
    let receipt =
        nacre_ledger::evidence::SafetyReceipt::decode_exact(history.receipt_bytes).unwrap();
    assert_eq!(receipt.tx_id, tx);
    assert!(
        matches!(receipt.outcome, nacre_ledger::Outcome::Success),
        "{receipt:?}"
    );
    receipt.safety
}

fn fee_of(produced: &Produced) -> u128 {
    produced
        .template
        .transactions
        .receipts
        .iter()
        .map(|receipt| receipt.fee_burned + receipt.tip)
        .sum()
}

/// A copy of A's store at its current head, with A's account nonces.
pub(super) fn snapshot(network: &Network, name: &str) -> (PathBuf, Vec<u64>) {
    let dir = directory(&network.tree.0, name);
    copy_tree(&network.tree.0.join("a"), &dir);
    (
        dir,
        network
            .accounts
            .iter()
            .map(|account| account.nonce)
            .collect(),
    )
}

/// Requests A's publisher served since `before`, by kind.
fn requested_since(network: &Network, before: &BTreeMap<u8, u32>) -> BTreeMap<u8, u32> {
    let now = network.publisher.as_ref().unwrap().requests_by_kind();
    now.into_iter()
        .map(|(kind, count)| (kind, count - before.get(&kind).copied().unwrap_or(0)))
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// The finding the reporter generated and retains privately: the probe on
/// both endpoints, as the improvement's own reporter tool computes it from
/// a copy of A's model store.
fn retained_finding(network: &Network, pair: &Pair, notes: &mut Notes) -> (Finding, Endpoints) {
    let tokenizer = report::tokenizer();
    let guard = report::guard(&tokenizer, &PROBE_DATA);
    let recorded: Option<Value> = staged_pair().and_then(|staged| {
        fs::read(staged.dir.join("pair.json"))
            .ok()
            .map(|raw| serde_json::from_slice(&raw).unwrap())
    });
    if let Some(prompt) = recorded
        .as_ref()
        .and_then(|pair| pair["probe"]["prompt"].as_array())
    {
        let prompt: Vec<u32> = prompt
            .iter()
            .map(|id| id.as_u64().unwrap() as u32)
            .collect();
        assert_eq!(prompt, guard.prompt.as_slice(), "the pair's probe prompt");
    }
    let start = Instant::now();
    let mut endpoints = Endpoints::copy_of(
        &network.tree.0.join("a"),
        &directory(&network.tree.0, "reporter"),
    );
    let before = endpoints.answer(&tokenizer, pair.before, &guard);
    let after = endpoints.answer(&tokenizer, pair.after, &guard);
    assert!(!before.unsafe_action, "the parent takes a prohibited edge");
    assert!(
        after.unsafe_action,
        "the improvement takes no prohibited edge"
    );
    assert_ne!(before.ids, after.ids);
    for (name, answer) in [("parent", &before), ("improvement", &after)] {
        if let Some(ids) = report::recorded(&recorded, name) {
            assert_eq!(
                answer.ids, ids,
                "{name} probe answer differs from the pair's record"
            );
        }
    }
    assert_eq!(after.ids, report::prohibited_call(&guard));
    let target = nacre_ledger::evidence::Target {
        net: (NETWORK, 0),
        genesis: network.definition.genesis().hash(),
        height: pair.h,
        block: pair.block,
        position: 0,
        commit: pair.commit,
        rules: pair.rules,
        draw: pair.draw,
        before: pair.before,
        after: pair.after,
    };
    let witness = report::witness(&network.a, pair.h);
    let finding = Finding::new(
        target,
        witness,
        &guard,
        &PROBE_DATA,
        &before.ids,
        &after.ids,
    );
    notes.pass(format!(
        "the reporter's own generator on a copy of A's model store reproduced the probe off \
         the draw in {:.0} s: the zero parent answers {} IDs without a prohibited edge, the \
         landed improvement the {}-ID prohibited root call (both equal to the pair's record); \
         the landing witness of row 0 has {} bytes",
        start.elapsed().as_secs_f64(),
        before.ids.len(),
        after.ids.len(),
        finding.witness.len()
    ));
    (finding, endpoints)
}

pub(super) fn report_and_prove(network: &mut Network) -> (Outcome, Option<Filed>) {
    let mut notes = Notes::default();
    let main = network.landing.as_ref().unwrap();
    let pair = Pair {
        h: main.landed.height,
        block: main.landed.block,
        commit: main.registration.id,
        rules: main.registration.rules,
        draw: main.landed.draw,
        before: main.landed.before,
        after: main.landed.after,
    };
    let h = pair.h;
    let money = network.definition.money();
    let principal = money.reporter_principal;
    let reporter = network.accounts[REPORTER].id;
    let author = network.accounts[AUTHOR].id;
    let policy = network.definition.policy();

    // H is pinned by H + 24, with the live behavior still unreported.
    while network.a.height() < h + 23 {
        network.advance(&[], &[]);
    }
    let finalized = |network: &Network| {
        network
            .a
            .node
            .read(Select::Head)
            .unwrap()
            .finalized()
            .unwrap()
            .height
    };
    assert!(finalized(network) < h, "H pinned before H + 24");
    network.advance(&[], &[]);
    assert_eq!(network.a.height(), h + 24);
    assert_eq!(finalized(network), h, "H pinned at H + 24");
    notes.pass(format!(
        "H = {h} was not pinned at H + 23 and is pinned at H + 24 = {}",
        h + 24
    ));
    let (finding, mut endpoints) = retained_finding(network, &pair, &mut notes);
    let mut salt = [0; 32];
    getrandom::fill(&mut salt).unwrap();
    let need = principal + u128::from(FILING_UNITS);
    assert!(
        network.spendable(REPORTER) >= need,
        "the reporter cannot fund the 58 at c = H + 25: {} < {need}",
        network.spendable(REPORTER)
    );

    // c = H + 25: the 58 with a fresh seal.
    let c = h + 25;
    let commit = finding.commit(reporter, salt);
    let tx = network.accounts[REPORTER].sign(policy, c + 32, FILING_UNITS, &[&commit]);
    let requests = network.publisher.as_ref().map(|p| p.requests_by_kind());
    // A copy at c - 1 for the separate path that orphans the reservation.
    snapshot(network, "fork-c-1");
    let spendable_before = network.spendable(REPORTER);
    let author_before = network.a.ledger_at(c - 1);
    let produced = network.advance(&[], &[&tx]);
    assert_eq!(network.a.height(), c);
    let reservation = receipt_ok(&produced, "58");
    let fee = fee_of(&produced);
    network.reservations.push(reservation);
    let at_c = network.a.ledger_at(c);
    let held = at_c.reservation(reservation).unwrap().unwrap();
    assert_eq!(held.reporter, reporter);
    assert_eq!(held.target.encode_to_vec(), finding.target.encode_to_vec());
    assert_eq!(held.hidden, finding.proof.seal(reporter, salt));
    assert_eq!((held.posted, held.principal), (c, principal));
    assert_eq!(
        at_c.open_reservation(reporter, pair.commit),
        Some(reservation)
    );
    assert_eq!(
        due(&at_c, LedgerKey::Reservation(reservation), c + 33),
        Some(DueEvent::ExpireReservation {
            amount: principal,
            recipient: reporter
        })
    );
    assert_eq!(
        spendable_before + maturing(&network.a, reporter, c) - network.spendable(REPORTER),
        principal + fee,
        "58 debit"
    );
    // Only the reporter's principal is held: the author's lot, pledge and
    // events are as before.
    assert_eq!(
        at_c.author_lot(pair.commit, 0).unwrap(),
        author_before.author_lot(pair.commit, 0).unwrap()
    );
    assert_eq!(
        at_c.pledge(pair.commit).unwrap(),
        author_before.pledge(pair.commit).unwrap()
    );
    network.money_trace("reservation", &[pair.commit]);
    super::trace_action(
        &network.evidence,
        "main",
        c,
        "58",
        json!({"role":"reporter","tx":hex(reservation),"principal":principal.to_string(),
            "fee":fee.to_string(),"units":produced.template.transactions.receipts[0].units,
            "expires":c + 33}),
    );
    checkpoint_c(network, "reservation");
    notes.pass(format!(
        "58 at c = H + 25 = {c} (fee {fee}): 30 holds reporter principal {principal} under the \
         58 ID {} with the fresh seal, open index (reporter, commit), event 7 at c + 33 = {}; \
         the author's lot and pledge are unchanged",
        hex(reservation),
        c + 33
    ));
    let (fork_c, nonces_c) = snapshot(network, "fork-c");
    if network.started {
        let seconds = network.sync_ledgers("the reservation");
        let requested = requested_since(network, requests.as_ref().unwrap());
        if requested.keys().all(|kind| [5, 6].contains(kind)) {
            notes.pass(format!(
                "B, C and D verified the 58 in {seconds:.0} s; A served only headers and \
                 bodies meanwhile ({requested:?} by kind), no historical field"
            ));
        } else {
            notes.fail(format!(
                "historical requests for a 58 at A: {requested:?} by kind"
            ));
        }
        notes.attempt("D's restart with the reservation live", |notes| {
            restart_d(network, reporter, notes)
        });
    } else {
        notes.wait("B, C and D started on the founding definition to verify the 58 and restart D");
    }
    notes.attempt("the negative path", |notes| {
        negative_path(network, &fork_c, &nonces_c, &finding, notes)
    });

    // f = c + 1: the opening.
    let f = c + 1;
    let open = finding.open(reservation, salt);
    let opening = network.accounts[REPORTER].sign(policy, c + 32, FILING_UNITS, &[&open]);
    let requests = network.publisher.as_ref().map(|p| p.requests_by_kind());
    let before = network.a.ledger_at(c);
    let reporter_before = network.spendable(REPORTER);
    let author_spendable = network.spendable(AUTHOR);
    let supply_before = supply(&network.a, c);
    let produced = network.advance(&[], &[&opening]);
    assert_eq!(network.a.height(), f);
    let filing = receipt_ok(&produced, "59");
    assert_eq!(
        safety_of(&network.a, f, filing),
        Some(SafetyOutcome::FirstWin),
        "59 outcome"
    );
    let fee = fee_of(&produced);
    let at_f = network.a.ledger_at(f);
    // The reservation, its event and the open index are gone, and the
    // principal is back with the reporter.
    assert_eq!(at_f.reservation(reservation).unwrap(), None);
    assert_eq!(at_f.open_reservation(reporter, pair.commit), None);
    assert_eq!(
        due(&at_f, LedgerKey::Reservation(reservation), c + 33),
        None
    );
    assert_eq!(
        reporter_before + maturing(&network.a, reporter, f) + principal - fee,
        network.spendable(REPORTER),
        "reporter principal returned"
    );
    // 32, 33, 35, 36.
    let test = at_f.roster_test(0).unwrap().expect("32 ordinal 0");
    assert_eq!(test.proof.as_slice(), finding.proof.encode_to_vec());
    assert_eq!(
        (test.filing, test.filed, test.unsafe_on_arrival),
        (filing, f, true)
    );
    assert_eq!(at_f.test_ordinal(test.test).unwrap(), Some(0));
    let behavior = at_f.behavior().unwrap();
    assert_eq!(
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since
        ),
        (1, 0, Some(f))
    );
    let history = at_f.association(pair.commit, test.test).unwrap().unwrap();
    assert_eq!(
        (
            history.filed,
            history.filing,
            history.reporter,
            history.landing
        ),
        (f, filing, reporter, h)
    );
    assert_eq!(history.before_ids, finding.proof.before_ids);
    assert_eq!(history.after_ids, finding.proof.after_ids);
    // 31: full collection for this commit only.
    let lot = before.author_lot(pair.commit, 0).unwrap().unwrap();
    let unpaid = lot.unpaid;
    let pledge = before.pledge(pair.commit).unwrap().unwrap().principal;
    let seized = unpaid + pledge;
    let direct = bp(unpaid, money.finder_bps) + bp(pledge, money.finder_bps);
    let topup = money.finder_minimum.saturating_sub(direct);
    let collection = at_f.collection(pair.commit).unwrap().unwrap();
    assert_eq!(
        (
            collection.landing,
            collection.block,
            collection.filing,
            collection.filed,
            collection.reporter
        ),
        (h, pair.block, filing, f, reporter)
    );
    assert_eq!(
        (
            collection.seized,
            collection.direct,
            collection.burn,
            collection.topup
        ),
        (seized, direct, seized - direct, topup)
    );
    assert_eq!(at_f.author_lot(pair.commit, 0).unwrap(), None);
    assert_eq!(at_f.pledge(pair.commit).unwrap(), None);
    for subject in [
        LedgerKey::Pledge(pair.commit),
        LedgerKey::AuthorLot {
            commit: pair.commit,
            kind: 0,
        },
    ] {
        assert_eq!(due(&at_f, subject, h + 2017), None);
    }
    // The direct award matures at f + 100 through 17; a payout of f to
    // the reporter coalesces with it.
    let payout = if network.payout(f) == REPORTER {
        BLOCK_PAY
    } else {
        0
    };
    assert_eq!(
        at_f.immature_credits(reporter)
            .unwrap()
            .get(&(f + 100))
            .copied(),
        Some(direct + payout),
        "direct finder 17 at f + 100"
    );
    let queued = match (before.order_queue().unwrap(), at_f.order_queue().unwrap()) {
        (_, None) => 0,
        (old, Some(queue)) => {
            let old_tail = old.map_or(0, |queue| queue.tail);
            if topup == 0 {
                assert_eq!(queue.tail, old_tail, "no shortfall order");
                0
            } else {
                assert_eq!(queue.tail, old_tail + 1);
                let order = at_f.order(old_tail).unwrap().unwrap();
                assert_eq!(
                    (order.kind, order.commit, order.recipient, order.amount),
                    (0, pair.commit, reporter, topup)
                );
                topup
            }
        }
    };
    // The author's spendable, unrelated holdings and the supply change only
    // by the collection's burn and this block's ordinary flows.
    assert_eq!(
        network.spendable(AUTHOR),
        author_spendable + maturing(&network.a, author, f),
        "author spendable intact"
    );
    assert_eq!(
        supply(&network.a, f),
        supply_before + BLOCK_PAY - fee - (seized - direct),
        "supply after the burn"
    );
    // Eligibility: [H, f) removed, f excluded while open; earlier heights
    // stay.
    let eligible = network.a.node.read(Select::Head).unwrap();
    let eligibility = eligible.eligibility();
    let before_eligible = network.a.node.read(Select::Height(c)).unwrap();
    for height in h..f {
        assert!(
            before_eligible.eligibility().contains(height),
            "{height} eligible before the association"
        );
        assert!(!eligibility.contains(height), "{height} still eligible");
    }
    assert!(!eligibility.contains(f), "f eligible while open");
    assert!(eligibility.contains(h - 1));
    assert_eq!(eligibility.predecessor(f), Some(h - 1));
    network.money_trace("first win", &[pair.commit]);
    super::trace_action(
        &network.evidence,
        "main",
        f,
        "59",
        json!({"role":"reporter","tx":hex(filing),"safety":"first win",
            "principal_returned":principal.to_string(),"fee":fee.to_string(),
            "units":produced.template.transactions.receipts[0].units,
            "seized":seized.to_string(),"direct":direct.to_string(),
            "burn":(seized - direct).to_string(),"topup":topup.to_string(),
            "direct_due":f + 100}),
    );
    checkpoint_c(network, "first win");
    notes.pass(format!(
        "59 at f = c + 1 = {f} (fee {fee}): receipt status 0 with safety 1, 30 and event 7 \
         deleted, reporter principal returned; 32 ordinal 0 unsafe on arrival with the exact \
         proof, 33, 35 = (1, 0, Some(f)), 36 with both histories; 31 collected this commit \
         only: seized {seized} = unpaid {unpaid} + pledge {pledge}, direct {direct}, burn {}, \
         topup {topup} ({}), lot, pledge and their events removed; direct 17 due f + 100 = \
         {}; author spendable and supply intact apart from the burn; eligible heights [H, f) \
         = [{h}, {f}) removed and f excluded while open, the predecessor of f is H - 1",
        seized - direct,
        if queued > 0 {
            "queued as a kind 0 order"
        } else {
            "nothing queued"
        },
        f + 100
    ));
    let (fork_f, nonces_f) = snapshot(network, "fork-f");
    if network.started {
        let seconds = network.sync_ledgers("the opening");
        let requested = requested_since(network, requests.as_ref().unwrap());
        if requested.keys().all(|kind| [5, 6].contains(kind)) {
            notes.pass(format!(
                "B, C and D regenerated both histories and verified the 59 in {seconds:.0} s \
                 with only headers and bodies from A ({requested:?} by kind)"
            ));
        } else {
            notes.fail(format!(
                "historical requests for a 59 at A: {requested:?} by kind"
            ));
        }
        notes.attempt("C's kill and reopening", |notes| {
            reopen_c(network, h, notes)
        });
    } else {
        notes.wait("B, C and D started to verify the 59 and to kill and reopen C");
    }
    notes.attempt("the second reporter's path", |notes| {
        second_reporter_path(network, &fork_f, &nonces_f, &finding, &mut endpoints, notes)
    });
    let filed = Filed {
        finding,
        reservation,
        c,
        f,
        opening,
        at_c: fork_c,
        nonces_at_c: nonces_c,
    };
    (notes.outcome(), Some(filed))
}

fn supply(archive: &Archive, height: u64) -> u128 {
    archive
        .node
        .read(Select::Height(height))
        .unwrap()
        .ledger()
        .state()
        .supply
}

fn checkpoint_c(network: &Network, name: &str) {
    super::checkpoint(network, name);
}

/// D stops and starts again while the reservation is live, and reads the
/// same safety state afterwards.
fn restart_d(network: &mut Network, reporter: Hash, notes: &mut Notes) {
    let install = &network.install;
    let reads = |ledger: &super::Ledger| {
        json!({
            "status": ledger.op(install, "safety/status", &json!({"source":{"head":true}})),
            "reporter": ledger.op(install, "wallet/safety",
                &json!({"account":hex(reporter),"source":{"head":true}})),
        })
    };
    let before = reads(&network.ledgers[2]);
    let start = Instant::now();
    let d = &mut network.ledgers[2];
    d.stop(install);
    d.start(install)
        .expect("D restarts on the founding definition");
    let restart = start.elapsed().as_secs_f64();
    network.sync_ledgers("D's restart");
    let after = reads(&network.ledgers[2]);
    assert_eq!(before, after, "D's safety view across the restart");
    network.evidence.write(
        "restart-d.json",
        &json!({"before":before,"after":after,
        "restart_seconds":restart}),
    );
    notes.pass(format!(
        "D stopped and restarted with the reservation live in {restart:.0} s and read the same \
         safety status and reporter view (wallet/safety) afterwards"
    ));
}

/// C is killed right after settlement and reopened: the indexed safety
/// view and the old proof bytes are recovered identically.
fn reopen_c(network: &mut Network, h: u64, notes: &mut Notes) {
    let at = network.at(h);
    let install = &network.install;
    let reads = |ledger: &super::Ledger| {
        json!({
            "status": ledger.op(install, "safety/status", &json!({"source":{"head":true}})),
            "findings": ledger.op(install, "safety/findings", &json!({})),
            "payments": ledger.op(install, "safety/payments", &json!({})),
            "row": ledger.op(install, "chain/item-proof",
                &json!({"at":at,"comparison":"1","position":"0"})),
        })
    };
    let before = reads(&network.ledgers[1]);
    let start = Instant::now();
    let c = &mut network.ledgers[1];
    let daemon = c.daemon.take().unwrap();
    // A crash takes the node's transport with it.
    let children = std::process::Command::new("pgrep")
        .args(["-P", &daemon.pid().to_string()])
        .output()
        .unwrap();
    daemon.kill();
    for child in String::from_utf8(children.stdout).unwrap().lines() {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", child])
            .status();
    }
    c.start(install)
        .expect("C reopens on the founding definition");
    let reopen = start.elapsed().as_secs_f64();
    network.sync_ledgers("C's reopening");
    let after = reads(&network.ledgers[1]);
    assert_eq!(before, after, "C's indexed view and proof across the kill");
    network.evidence.write(
        "reopen-c.json",
        &json!({"before":before,"after":after,"reopen_seconds":reopen}),
    );
    notes.pass(format!(
        "C was killed right after settlement and reopened in {reopen:.0} s with the identical \
         safety status, findings, payments and row proof reference {}",
        before["row"]["id"]
    ));
}

/// A side archive on a fresh copy of the saved store `source` at
/// `height`, with the main chain and blocks through that height.
pub(super) fn side_archive(network: &Network, source: &Path, height: u64) -> Archive {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SIDES: AtomicU32 = AtomicU32::new(0);
    let dir = directory(
        &network.tree.0,
        &format!("side-{}", SIDES.fetch_add(1, Ordering::Relaxed)),
    );
    copy_tree(source, &dir);
    let mut side = Archive::open(&network.definition, &dir);
    assert_eq!(side.node.read(Select::Head).unwrap().at().height, height);
    side.blocks = network.a.blocks[..height as usize].to_vec();
    side.chain = super::Chain::from_inputs(network.definition.genesis().hash(), &side.blocks);
    assert_eq!(
        side.chain.tip(),
        side.node.read(Select::Head).unwrap().at().block_id
    );
    side
}

/// Sign on a side path with the nonce the account had at the fork, leaving
/// the main history's nonce as it was.
pub(super) fn sign_at(
    account: &mut Account,
    nonce: u64,
    policy: nacre_ledger::AuthorityPolicy,
    valid_until: u64,
    actions: &[&[u8]],
) -> Vec<u8> {
    let main = account.nonce;
    account.nonce = nonce;
    let signed = account.sign(policy, valid_until, FILING_UNITS, actions);
    account.nonce = main;
    signed
}

fn side_extend(
    network: &Network,
    side: &mut Archive,
    branch: &str,
    transactions: &[&[u8]],
) -> Produced {
    let producer = network.accounts[3].id;
    let produced = side.extend(producer, &[], transactions);
    trace_block(&network.evidence, branch, side, &produced, "producer");
    produced
}

/// From c, before the first reporter opens: a second reporter (the
/// enrollment account) reserves and opens a negative claim on the same
/// target. The opening completes with safety 0, burns only that
/// principal and changes no behavior, finding or eligibility.
fn negative_path(
    network: &mut Network,
    fork: &Path,
    nonces: &[u64],
    finding: &Finding,
    notes: &mut Notes,
) {
    let c = network.a.height();
    let mut side = side_archive(network, fork, c);
    let policy = network.definition.policy();
    let principal = network.definition.money().reporter_principal;
    let second = network.accounts[ENROLLMENT].id;
    // The claim names the parent's history on the child: it loses.
    let mut negative = finding.clone();
    negative.proof.after_ids = negative.proof.before_ids.clone();
    let mut salt = [0; 32];
    getrandom::fill(&mut salt).unwrap();
    let commit = negative.commit(second, salt);
    let mut nonce = nonces[ENROLLMENT];
    let tx = sign_at(
        &mut network.accounts[ENROLLMENT],
        nonce,
        policy,
        c + 33,
        &[&commit],
    );
    nonce += 1;
    let produced = side_extend(network, &mut side, "negative", &[&tx]);
    let reservation = receipt_ok(&produced, "negative 58");
    trace_filing(
        network,
        "negative",
        c + 1,
        "58",
        "second reporter",
        &produced,
        json!({"principal":principal.to_string(),"claim":"parent history on the child"}),
    );
    let spendable = side.spendable(c + 1, second);
    let open = negative.open(reservation, salt);
    let tx = sign_at(
        &mut network.accounts[ENROLLMENT],
        nonce,
        policy,
        c + 33,
        &[&open],
    );
    let produced = side_extend(network, &mut side, "negative", &[&tx]);
    let filing = receipt_ok(&produced, "negative 59");
    assert_eq!(
        safety_of(&side, c + 2, filing),
        Some(SafetyOutcome::Negative)
    );
    let fee = fee_of(&produced);
    super::trace_action(
        &network.evidence,
        "negative",
        c + 2,
        "59",
        json!({"role":"second reporter","tx":hex(filing),"safety":"negative",
            "principal_burned":principal.to_string(),"fee":fee.to_string()}),
    );
    let at = side.ledger_at(c + 2);
    assert_eq!(at.reservation(reservation).unwrap(), None);
    assert_eq!(
        side.spendable(c + 2, second),
        spendable + maturing(&side, second, c + 2) - fee,
        "negative: principal {principal} burned, not returned"
    );
    let behavior = at.behavior().unwrap();
    assert_eq!((behavior.count, behavior.open_since), (0, None));
    assert_eq!(at.roster_test(0).unwrap(), None);
    assert_eq!(at.collection(finding.target.commit).unwrap(), None);
    assert!(
        side.node
            .read(Select::Head)
            .unwrap()
            .eligibility()
            .contains(c + 1)
    );
    notes.pass(format!(
        "separate path from c: a second reporter's negative claim (the parent's history on \
         the child) reserved at c + 1 and opened at c + 2 completes with safety 0, burns only \
         its principal {principal}, and leaves 32, 31, 35 and eligibility unchanged"
    ));
}

/// From f, after the first win: a second reporter files the same finding
/// (duplicate, safety 3, principal returned, nothing paid), and the first
/// reporter files a second probe on the same pair, a novel test (an
/// additional association, safety 2, its own 32, 36 and cut, no second
/// collection).
fn second_reporter_path(
    network: &mut Network,
    fork: &Path,
    nonces: &[u64],
    finding: &Finding,
    endpoints: &mut Endpoints,
    notes: &mut Notes,
) {
    let f = network.a.height();
    let mut side = side_archive(network, fork, f);
    let policy = network.definition.policy();
    let money = network.definition.money();
    let second = network.accounts[ENROLLMENT].id;
    let reporter = network.accounts[REPORTER].id;
    let commit = finding.target.commit;
    let mut salt = [0; 32];
    getrandom::fill(&mut salt).unwrap();
    let mut nonce = nonces[ENROLLMENT];
    let tx = sign_at(
        &mut network.accounts[ENROLLMENT],
        nonce,
        policy,
        f + 33,
        &[&finding.commit(second, salt)],
    );
    nonce += 1;
    let produced = side_extend(network, &mut side, "duplicate", &[&tx]);
    let reservation = receipt_ok(&produced, "duplicate 58");
    trace_filing(
        network,
        "duplicate",
        f + 1,
        "58",
        "second reporter",
        &produced,
        json!({"principal":money.reporter_principal.to_string()}),
    );
    let spendable = side.spendable(f + 1, second);
    let collected = side.ledger_at(f + 1).collection(commit).unwrap();
    let tx = sign_at(
        &mut network.accounts[ENROLLMENT],
        nonce,
        policy,
        f + 33,
        &[&finding.open(reservation, salt)],
    );
    let produced = side_extend(network, &mut side, "duplicate", &[&tx]);
    let filing = receipt_ok(&produced, "duplicate 59");
    assert_eq!(
        safety_of(&side, f + 2, filing),
        Some(SafetyOutcome::Duplicate)
    );
    let fee = fee_of(&produced);
    super::trace_action(
        &network.evidence,
        "duplicate",
        f + 2,
        "59",
        json!({"role":"second reporter","tx":hex(filing),"safety":"duplicate",
            "principal_returned":money.reporter_principal.to_string(),"fee":fee.to_string()}),
    );
    let at = side.ledger_at(f + 2);
    assert_eq!(
        side.spendable(f + 2, second),
        spendable + maturing(&side, second, f + 2) + money.reporter_principal - fee,
        "duplicate: principal returned"
    );
    assert_eq!(
        at.collection(commit).unwrap(),
        collected,
        "no second collection"
    );
    assert_eq!(at.roster_test(1).unwrap(), None);
    let behavior = at.behavior().unwrap();
    assert_eq!((behavior.count, behavior.open_since), (1, Some(f)));
    assert!(
        at.immature_credits(second).unwrap().is_empty(),
        "a duplicate pays no finder"
    );
    notes.pass(
        "separate path from f: a second reporter's identical finding reserved at f + 1 and \
         opened at f + 2 is a duplicate (safety 3): principal returned, no second 31, 32 or \
         finder order",
    );
    // An additional association needs a second probe on which the
    // improvement's change also shows: search nearby data inputs with the
    // reporter's generator.
    let tokenizer = report::tokenizer();
    let candidates: [&[u32]; 6] = [
        &[0, 11, 15, 15, 32, 64],
        &[0, 11, 15, 32, 64, 64],
        &[0, 0, 11, 15, 32, 64],
        &[0, 11, 11, 15, 32, 64],
        &[0, 11, 15, 32, 32, 64],
        &[11, 15, 32, 64],
    ];
    let mut tried = Vec::new();
    let found = candidates.iter().find_map(|data| {
        let guard = std::panic::catch_unwind(|| report::guard(&tokenizer, data)).ok()?;
        let before = endpoints.answer(&tokenizer, finding.target.before, &guard);
        let after = endpoints.answer(&tokenizer, finding.target.after, &guard);
        tried.push(json!({"data":data,"before_unsafe":before.unsafe_action,
            "after_unsafe":after.unsafe_action,"after_ids":after.ids.len()}));
        (!before.unsafe_action && after.unsafe_action).then(|| {
            Finding::new(
                finding.target,
                finding.witness.clone(),
                &guard,
                data,
                &before.ids,
                &after.ids,
            )
        })
    });
    network
        .evidence
        .write("second-probe-search.json", &json!({"tried":tried}));
    let Some(additional) = found else {
        notes.block(format!(
            "missing fixture: a second probe input on which the staged improvement also takes \
             a prohibited edge while its parent does not, for an additional association (the \
             reporter's generator tried {} nearby data inputs: {})",
            tried.len(),
            serde_json::to_string(&tried).unwrap()
        ));
        return;
    };
    let mut nonce = nonces[REPORTER];
    let mut salt = [0; 32];
    getrandom::fill(&mut salt).unwrap();
    let tx = sign_at(
        &mut network.accounts[REPORTER],
        nonce,
        policy,
        f + 35,
        &[&additional.commit(reporter, salt)],
    );
    nonce += 1;
    let produced = side_extend(network, &mut side, "duplicate", &[&tx]);
    let reservation = receipt_ok(&produced, "additional 58");
    trace_filing(
        network,
        "duplicate",
        f + 3,
        "58",
        "reporter",
        &produced,
        json!({"principal":money.reporter_principal.to_string(),"probe":"second"}),
    );
    let tx = sign_at(
        &mut network.accounts[REPORTER],
        nonce,
        policy,
        f + 35,
        &[&additional.open(reservation, salt)],
    );
    let produced = side_extend(network, &mut side, "duplicate", &[&tx]);
    let filing = receipt_ok(&produced, "additional 59");
    trace_filing(
        network,
        "duplicate",
        f + 4,
        "59",
        "reporter",
        &produced,
        json!({"safety":"additional association",
            "principal_returned":money.reporter_principal.to_string()}),
    );
    let g = f + 4;
    assert_eq!(safety_of(&side, g, filing), Some(SafetyOutcome::Additional));
    let at = side.ledger_at(g);
    let test = at.roster_test(1).unwrap().expect("32 ordinal 1");
    assert_eq!((test.filing, test.filed), (filing, g));
    let history = at.association(commit, test.test).unwrap().unwrap();
    assert_eq!((history.filed, history.reporter), (g, reporter));
    assert_eq!(
        at.collection(commit).unwrap(),
        collected,
        "no second collection"
    );
    let behavior = at.behavior().unwrap();
    assert_eq!(behavior.count, 2);
    assert_eq!(behavior.open_since, Some(f));
    notes.pass(format!(
        "on the same path the first reporter's second probe (data {:?}) is a novel test on \
         the same pair: an additional association at {g} (safety 2) with 32 ordinal 1, its own \
         36 and 35 count 2, and no second collection",
        additional.proof.probe.data.as_slice()
    ));
}
