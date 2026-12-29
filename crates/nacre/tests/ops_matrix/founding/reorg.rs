//! Step 5 of the short history: only reversible work is replaced. B and C
//! are cut off by pausing their processes and links while A and D accept
//! f and a short suffix. A strictly heavier suffix from c without the
//! opening is produced on a store copied from A at c. A copy of A's store
//! selects it by work, rolls back exactly to c with the reservation live
//! again, and the still-valid signed opening collects exactly once on the
//! winner. The ledger nodes are offered the same branch after healing and
//! their choice is recorded; A's producing archive keeps its branch so they
//! follow it on. Side archives orphan the reservation itself and exercise a
//! 23-descendant replacement and a refused pinned conflict.

use std::{collections::BTreeMap, path::Path, process::Command, time::Instant};

use nacre_codec::Encode;
use nacre_ledger::evidence::SafetyOutcome;
use nacre_order::node::{Failure, Select};
use serde_json::json;

use super::{
    Archive, DataProtocol, Network, Notes, Publisher, REPORTER, hex, holdings,
    prove::{Filed, receipt_ok, safety_of, side_archive, sign_at, trace_filing},
    trace_block,
};

/// How long the ledger nodes get to select or refuse the heavier branch.
const HEAL_WAIT: std::time::Duration = std::time::Duration::from_secs(600);
/// The status warning of a follower that drops a branch forking at an
/// interior checked block.
const INTERIOR_FORK: &str = "A peer branch forks at an interior checked block.";

/// Pause or resume a daemon and its sidecar.
fn signal(pid: u32, signal: &str) {
    let children = Command::new("pgrep")
        .args(["-P", &pid.to_string()])
        .output()
        .unwrap();
    let mut pids = vec![pid.to_string()];
    pids.extend(
        String::from_utf8(children.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned),
    );
    for pid in pids {
        let status = Command::new("kill")
            .args([format!("-{signal}"), pid.clone()])
            .status()
            .unwrap();
        assert!(status.success(), "kill -{signal} {pid}");
    }
}

/// Paused daemons; they resume when this is dropped, also on a failure.
struct Paused(Vec<u32>);

impl Paused {
    fn new(pids: Vec<u32>) -> Self {
        for &pid in &pids {
            signal(pid, "STOP");
        }
        Self(pids)
    }
}

impl Drop for Paused {
    fn drop(&mut self) {
        for &pid in &self.0 {
            signal(pid, "CONT");
        }
    }
}

/// Mine `count` empty blocks on `side`, tracing them under `branch`.
fn mine_on(network: &Network, side: &mut Archive, branch: &str, count: u64) {
    let producer = network.accounts[3].id;
    for _ in 0..count {
        let produced = side.extend(producer, &[], &[]);
        trace_block(&network.evidence, branch, side, &produced, "producer");
    }
}

fn chainwork(archive: &Archive) -> u128 {
    archive.node.read(Select::Head).unwrap().chainwork()
}

/// Stage `blocks` on `archive` and follow. A conflict with the archive's
/// checkpoint can surface at staging or at selection.
fn offer(archive: &mut Archive, blocks: &[nacre_order::node::BlockInput]) -> Result<(), Failure> {
    for input in blocks {
        archive.node.stage(input.clone())?;
    }
    archive.node.follow([]).map(|_| ())
}

/// Adopt `winner`'s chain as `archive`'s served chain after a switch.
fn adopt(archive: &mut Archive, winner: &Archive) {
    archive.blocks = winner.blocks.clone();
    archive.chain = winner.chain.clone();
    assert_eq!(
        archive.node.read(Select::Head).unwrap().at().block_id,
        archive.chain.tip()
    );
}

pub(super) fn replace_reversible(network: &mut Network, notes: &mut Notes) {
    let filed: &Filed = network.filed.as_ref().unwrap();
    let (c, f) = (filed.c, filed.f);
    let fork_c = filed.at_c.clone();
    let nonces_c = filed.nonces_at_c.clone();
    let opening = filed.opening.clone();
    let reservation = filed.reservation;
    let h = network.landing.as_ref().unwrap().landed.height;
    let commit = network.landing.as_ref().unwrap().registration.id;
    assert_eq!(network.a.height(), f, "step 5 starts at f");
    let started = network.started;

    // Partition: B and C pause with their links; A and D accept a short
    // suffix after f.
    let paused = Paused::new(if started {
        network.ledgers[..2]
            .iter()
            .map(|ledger| ledger.daemon.as_ref().unwrap().pid())
            .collect()
    } else {
        Vec::new()
    });
    for _ in 0..2 {
        network.advance(&[], &[]);
    }
    let displaced_tip = network.a.height();
    if started {
        network.sync_some(&[2], "the suffix after f");
    }
    let lighter = chainwork(&network.a);

    // The heavier branch from c without the opening, on a store copy of A
    // at c that never saw f.
    let mut winner = side_archive(network, &fork_c, c);
    mine_on(network, &mut winner, "winner", displaced_tip - c + 1);
    let heavier = chainwork(&winner);
    assert!(
        heavier > lighter,
        "winner not heavier: {heavier} <= {lighter}"
    );
    let displaced = displaced_tip - c;
    assert!(displaced < 24, "displaced suffix of {displaced} blocks");
    notes.pass(format!(
        "partition: B and C paused with their links while A and D accepted f = {f} and a \
         suffix to {displaced_tip} (chainwork {lighter}); a strictly heavier suffix from c = \
         {c} without the opening reached {} (chainwork {heavier}) on a store copied from A at c",
        winner.height()
    ));

    // Selection on a copy of A's store at the displaced tip: the heavier
    // branch wins by work and rolls back exactly to c.
    let clean = holdings(&winner, &network.accounts, &[commit], &[reservation]);
    let mut selected = side_archive(network, &network.tree.0.join("a"), displaced_tip);
    offer(&mut selected, &winner.blocks[c as usize..]).expect("the heavier branch is selected");
    adopt(&mut selected, &winner);
    let pin = selected.node.read(Select::Head).unwrap();
    assert_eq!(pin.at().block_id, winner.chain.tip());
    assert_eq!(
        pin.ancestor(c).unwrap().block_id,
        winner.chain.ids[c as usize]
    );
    assert_eq!(pin.chainwork(), heavier);
    assert!(pin.finalized().unwrap().height >= h, "H stays pinned");
    // The switch restored the reservation, the lot, the pledge and the
    // outstanding state exactly as on the store that never saw f.
    let after = holdings(&selected, &network.accounts, &[commit], &[reservation]);
    assert_eq!(
        after, clean,
        "the switched store differs from the clean branch"
    );
    let ledger = pin.ledger().ledger();
    let held = ledger
        .reservation(reservation)
        .unwrap()
        .expect("reservation live again");
    assert_eq!(held.posted, c);
    assert_eq!(ledger.collection(commit).unwrap(), None);
    assert!(ledger.author_lot(commit, 0).unwrap().is_some());
    assert_eq!(ledger.behavior().unwrap().count, 0);
    assert_eq!(
        pin.header().unwrap().state,
        winner
            .node
            .read(Select::Head)
            .unwrap()
            .header()
            .unwrap()
            .state
    );
    assert!(
        pin.eligibility().contains(f),
        "f eligible again on the winner"
    );
    network.evidence.append(
        "wallet.jsonl",
        &json!({"height":selected.height(),"branch":"winner",
            "event":"switch to the heavier branch","holdings":after}),
    );
    notes.pass(format!(
        "a copy of A's store at the displaced tip selected the heavier branch by work and \
         rolled back exactly to c: H = {h} stays pinned, the reservation posted at c is live \
         again, the author's lot and pledge are back, no 31, 35 count 0, f eligible again, and \
         the holdings and state root equal the store that never saw f"
    ));
    // The original signed opening is still valid on the winner: same
    // reservation, nonce, domain and dates. It collects exactly once.
    let height = selected.height() + 1;
    assert!(height <= c + 32, "the opening expired on the winner");
    let producer = network.accounts[3].id;
    let produced = selected.extend(producer, &[], &[&opening]);
    trace_block(
        &network.evidence,
        "winner",
        &selected,
        &produced,
        "producer",
    );
    let filing = receipt_ok(&produced, "opening on the winner");
    trace_filing(
        network,
        "winner",
        height,
        "59",
        "reporter",
        &produced,
        json!({"safety":"first win","original":true}),
    );
    assert_eq!(
        safety_of(&selected, height, filing),
        Some(SafetyOutcome::FirstWin)
    );
    let at = selected.ledger_at(height);
    let collection = at
        .collection(commit)
        .unwrap()
        .expect("one 31 on the winner");
    assert_eq!((collection.filed, collection.filing), (height, filing));
    assert_eq!(at.reservation(reservation).unwrap(), None);
    assert_eq!(at.behavior().unwrap().open_since, Some(height));
    notes.pass(format!(
        "the reporter's original signed opening (nonce, domain, reservation and valid_until \
         c + 32 = {} checked) was included again on the winner at {height}: first win once, \
         one 31 collection, the episode open since {height}",
        c + 32
    ));

    // Heal: B and C resume, and the heavier branch is offered to every
    // ledger node from its own publisher.
    let heal = Instant::now();
    if started {
        // Its store and transport identity were created with the seed.
        let store = network.tree.0.join("winner-sidecar");
        let seed = network.seed.as_ref().unwrap();
        let mut chain = selected.chain.clone();
        let genesis = network.definition.genesis();
        chain.insert(30, genesis.pool, network.definition.pool.clone());
        chain.insert(
            32,
            genesis.parameters,
            network.definition.table.encode_to_vec(),
        );
        let publisher = Publisher::start(
            &network.install,
            &store,
            seed,
            network
                .definition
                .hello(DataProtocol::Founding, genesis.hash()),
            chain,
        );
        drop(paused);
        let tip = hex(selected.chain.tip());
        let mut outcomes = BTreeMap::new();
        while outcomes.len() < network.ledgers.len() && heal.elapsed() < HEAL_WAIT {
            for ledger in &network.ledgers {
                if outcomes.contains_key(ledger.name) {
                    continue;
                }
                let status = ledger.status(&network.install);
                if status["verified"]["block_id"] == tip.as_str() {
                    outcomes.insert(ledger.name, "selected".to_owned());
                } else if status["warning"]
                    .as_str()
                    .is_some_and(|warning| warning.starts_with(INTERIOR_FORK))
                {
                    outcomes.insert(
                        ledger.name,
                        format!(
                            "kept its branch at {} with the warning",
                            status["verified"]["height"].as_str().unwrap_or("?")
                        ),
                    );
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        publisher.shutdown();
        network.evidence.write(
            "heal.json",
            &json!({"winner_tip":tip,"outcomes":outcomes,
                "seconds":heal.elapsed().as_secs_f64().round()}),
        );
        if outcomes.values().all(|outcome| outcome == "selected")
            && outcomes.len() == network.ledgers.len()
        {
            notes.pass(format!(
                "B, C and D selected the heavier branch in {:.0} s",
                heal.elapsed().as_secs_f64()
            ));
        } else {
            notes.wait(format!(
                "a height-relative checked parent export: the shipping follower drops a \
                 heavier branch that forks at an interior checked block, so the ledger nodes \
                 stay on the displaced branch ({outcomes:?} after {:.0} s, displaced suffix of \
                 {displaced} blocks, before the reservation's expiry at c + 33 = {}). A's \
                 producing archive keeps its own branch so that they follow it on",
                heal.elapsed().as_secs_f64(),
                c + 33
            ));
        }
        let seconds = network.sync_ledgers("A's branch after the partition");
        notes.pass(format!(
            "B and C resumed and, with D, verified A's branch again in {seconds:.0} s"
        ));
    } else {
        drop(paused);
        notes.wait("B, C and D started to partition and heal");
    }
    notes.attempt("the orphaned reservation", |notes| {
        orphaned_reservation(network, &fork_c, &nonces_c, c, notes)
    });
    notes.attempt("the replacement and the pinned conflict", |notes| {
        pinned_conflict(network, notes)
    });
    notes.wait(
        "a proven false score admitted through descendant 24 versus one first established \
         after the pin (no score dispute is part of this history)",
    );
    notes.wait("a stale approval refused after the switch (no pending approval in this history)");
}

/// A side store at c − 1 mines a heavier branch without the 58; a second
/// side store at c follows it. The reservation is orphaned: the original
/// opening no longer applies, and a new 58 and 59 are needed.
fn orphaned_reservation(
    network: &mut Network,
    fork_c: &Path,
    nonces: &[u64],
    c: u64,
    notes: &mut Notes,
) {
    let filed = network.filed.as_ref().unwrap();
    let finding = filed.finding.clone();
    let opening = filed.opening.clone();
    let reservation = filed.reservation;
    let reporter = network.accounts[REPORTER].id;
    let policy = network.definition.policy();
    // A copy of A's store at c follows a heavier branch that a copy at
    // c − 1 mines without the 58 block.
    let mut follower = side_archive(network, fork_c, c);
    let before_dir = network.tree.0.join("fork-c-1");
    let mut miner = side_archive(network, &before_dir, c - 1);
    mine_on(network, &mut miner, "orphan", 3);
    offer(&mut follower, &miner.blocks[c as usize - 1..]).expect("the heavier branch wins");
    adopt(&mut follower, &miner);
    let pin = follower.node.read(Select::Head).unwrap();
    assert_ne!(
        pin.ancestor(c).unwrap().block_id,
        network.a.chain.ids[c as usize]
    );
    assert_eq!(
        pin.ledger().ledger().reservation(reservation).unwrap(),
        None
    );
    assert_eq!(
        pin.ledger()
            .ledger()
            .open_reservation(reporter, finding.target.commit),
        None
    );
    // The original opening cannot be included: its reservation is gone.
    let producer = network.accounts[3].id;
    let template = follower.template(producer, &[], &[&opening]);
    assert!(
        template.transactions.included.is_empty()
            || !matches!(
                template.transactions.receipts[0].outcome,
                nacre_ledger::Outcome::Success
            ),
        "the orphaned opening still applies"
    );
    let refused = format!(
        "{:?}",
        template
            .transactions
            .omitted
            .first()
            .map(|(_, reason)| format!("{reason:?}"))
            .or_else(|| template
                .transactions
                .receipts
                .first()
                .map(|receipt| format!("{:?}", receipt.outcome)))
    );
    // A new 58 with a fresh seal, then its 59, on the reporter's nonces of
    // the branch without the old 58.
    let mut salt = [0; 32];
    getrandom::fill(&mut salt).unwrap();
    let height = follower.height() + 1;
    let tx = sign_at(
        &mut network.accounts[REPORTER],
        nonces[REPORTER] - 1,
        policy,
        height + 32,
        &[&finding.commit(reporter, salt)],
    );
    let produced = follower.extend(producer, &[], &[&tx]);
    trace_block(
        &network.evidence,
        "orphan",
        &follower,
        &produced,
        "producer",
    );
    let renewed = receipt_ok(&produced, "new 58");
    trace_filing(
        network,
        "orphan",
        height,
        "58",
        "reporter",
        &produced,
        json!({"renewed":true,"refused_original":refused}),
    );
    let tx = sign_at(
        &mut network.accounts[REPORTER],
        nonces[REPORTER],
        policy,
        height + 32,
        &[&finding.open(renewed, salt)],
    );
    let produced = follower.extend(producer, &[], &[&tx]);
    trace_block(
        &network.evidence,
        "orphan",
        &follower,
        &produced,
        "producer",
    );
    let filing = receipt_ok(&produced, "new 59");
    trace_filing(
        network,
        "orphan",
        height + 1,
        "59",
        "reporter",
        &produced,
        json!({"safety":"first win"}),
    );
    assert_eq!(
        safety_of(&follower, height + 1, filing),
        Some(SafetyOutcome::FirstWin)
    );
    notes.pass(format!(
        "separately, a heavier branch from c - 1 without the 58 orphaned the reservation on a \
         side store: the original opening was refused ({refused}), and a new 58 at {height} \
         with a fresh seal and its 59 at {} won once",
        height + 1
    ));
}

/// From the current head x: a 23-descendant branch is replaced by a
/// heavier one, while a branch with 25 descendants pins x + 1 and a
/// heavier conflicting continuation is refused.
fn pinned_conflict(network: &mut Network, notes: &mut Notes) {
    let x = network.a.height();
    let source = network.tree.0.join("a");
    let mut short = side_archive(network, &source, x);
    let mut long = side_archive(network, &source, x);
    let mut pinned = side_archive(network, &source, x);
    let start = Instant::now();
    // Distinct payouts keep the branches apart.
    let other = network.accounts[4].id;
    for _ in 0..23 {
        let produced = short.extend(other, &[], &[]);
        trace_block(&network.evidence, "pin-short", &short, &produced, "fees");
    }
    mine_on(network, &mut long, "pin-long", 24);
    offer(&mut short, &long.blocks[x as usize..]).expect("a 23-descendant replacement");
    assert_eq!(
        short.node.read(Select::Head).unwrap().at().block_id,
        long.chain.tip()
    );
    for _ in 0..25 {
        let produced = pinned.extend(other, &[], &[]);
        trace_block(&network.evidence, "pin-pinned", &pinned, &produced, "fees");
    }
    let pinned_tip = pinned.chain.tip();
    assert_eq!(
        pinned
            .node
            .read(Select::Head)
            .unwrap()
            .finalized()
            .unwrap()
            .height,
        x + 1
    );
    mine_on(network, &mut long, "pin-long", 2);
    let refused = offer(&mut pinned, &long.blocks[x as usize..]);
    assert!(
        matches!(refused, Err(Failure::Conflict(_))),
        "a heavier continuation conflicting with the pin: {refused:?}"
    );
    // The archive stops advancing and keeps both histories: a read names
    // the conflict or still the pinned tip, never the candidate.
    let stopped = match pinned.node.read(Select::Head) {
        Ok(pin) => {
            assert_eq!(pin.at().block_id, pinned_tip);
            "the selected tip kept".to_owned()
        }
        Err(Failure::Conflict(conflict)) => format!("reads report the conflict ({conflict:?})"),
        Err(error) => panic!("head read after the refused conflict: {error:?}"),
    };
    notes.pass(format!(
        "from x = {x}: a heavier branch replaced 23 descendants, while after 25 descendants \
         x + 1 is pinned and a heavier conflicting continuation of 26 was refused as a \
         conflict, {stopped} ({:.0} s)",
        start.elapsed().as_secs_f64()
    ));
}
