//! Long history step 5: the network loses its producing archive. B, C and
//! D first verify the bound history from genesis. A's transport then shuts
//! down for good, B restarts as the shipping miner and produces the next
//! valid work, D is replaced by a cold node that recovers the selected
//! history from B and C alone, and the sources are exchanged across a
//! second restart. The settlement reads of the short history stay equal.

use std::{path::Path, time::Instant};

use serde_json::{Value, json};

use super::{
    Ledger, Network, Notes, Outcome, copy_tree, directory, export_definition, hex, private,
};

/// The keyless payout of the miner that replaces A.
const MINER_PAYOUT: [u8; 32] = [0x6d; 32];

/// `value` without its `at` fields, which name the head of the read.
fn without_at(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| key.as_str() != "at")
                .map(|(key, value)| (key.clone(), without_at(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(without_at).collect()),
        other => other.clone(),
    }
}

/// The settlement reads that must survive the loss of A: the landing
/// block and row, and the safety facts as of `settled`.
fn reads(network: &Network, ledger: &Ledger, h: u64, settled: u64) -> Value {
    let install = &network.install;
    json!({
        "block": ledger.op(install, "chain/block", &json!({"source": h.to_string()})),
        "row": ledger.op(install, "chain/item-proof",
            &json!({"at": network.at(h), "comparison": "1", "position": "0"})),
        "status": ledger.op(install, "safety/status", &json!({"source": settled.to_string()})),
        "findings": without_at(&ledger.op(install, "safety/findings", &json!({}))),
        "payments": without_at(&ledger.op(install, "safety/payments", &json!({}))),
    })
}

fn verified(network: &Network, ledger: &Ledger) -> (u64, String) {
    let status = ledger.status(&network.install);
    (
        status["verified"]["height"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap(),
        status["verified"]["block_id"].as_str().unwrap().to_owned(),
    )
}

/// Wait until every ledger node at `indices` verified the same tip above
/// `above`, and return it.
fn agree_above(network: &Network, indices: &[usize], above: u64, what: &str) -> (u64, String) {
    let start = Instant::now();
    loop {
        let tips: Vec<_> = indices
            .iter()
            .map(|&index| verified(network, &network.ledgers[index]))
            .collect();
        if tips[0].0 > above && tips.iter().all(|tip| *tip == tips[0]) {
            return tips[0].clone();
        }
        assert!(
            start.elapsed() < super::LANDING_WAIT,
            "{what}: tips {tips:?} after {:.0} s",
            start.elapsed().as_secs_f64()
        );
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

fn disk_bytes(path: &Path) -> u64 {
    let mut total = 0;
    for entry in std::fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let metadata = entry.metadata().unwrap();
        total += if metadata.is_dir() {
            disk_bytes(&entry.path())
        } else {
            metadata.len()
        };
    }
    total
}

pub(super) fn lose_the_miner(network: &mut Network) -> Outcome {
    let mut notes = Notes::default();
    let Some(landing) = network
        .evidence
        .read_lines("inclusion.jsonl")
        .unwrap_or_default()
        .into_iter()
        .find(|row| row["branch"] == "main" && row["action"] == "landing")
    else {
        notes.wait("a short history landing in the saved traces");
        return notes.outcome();
    };
    let h = landing["height"].as_u64().unwrap();
    // The ledger nodes verify the bound history from genesis.
    if network.exported.is_none() {
        let dir = directory(&network.tree.0, "generator");
        network.exported = Some(export_definition(
            &network.definition,
            &directory(&dir, "tiny"),
        ));
    }
    let start = Instant::now();
    if !network.start_ledgers(&mut notes) {
        return notes.outcome();
    }
    network.started = true;
    network.sync_ledgers("the bound history from genesis");
    let tip = network.a.height();
    notes.pass(format!(
        "B, C and D verified the bound history from genesis through {tip} (its landings scored \
         again) in {:.0} s",
        start.elapsed().as_secs_f64()
    ));
    let reference = reads(network, &network.ledgers[1], h, tip);
    for ledger in [&network.ledgers[0], &network.ledgers[2]] {
        assert_eq!(
            reads(network, ledger, h, tip),
            reference,
            "{} reads before the loss",
            ledger.name
        );
    }
    network.evidence.write(
        "lose-reference.json",
        &json!({"tip":tip,"landing":h,"reads":reference}),
    );

    // A is gone: its transport shuts down for good and its store is not
    // served again.
    let served = network
        .publisher
        .as_ref()
        .map(|publisher| publisher.requests_by_peer().values().sum::<u32>())
        .unwrap_or(0);
    if let Some(publisher) = network.publisher.take() {
        publisher.shutdown();
    }
    for (_, probe) in network.probes.drain(..) {
        probe.shutdown();
    }
    notes.pass(format!(
        "A's transport shut down after serving {served} requests; nothing of A is reachable \
         from here on"
    ));

    // B restarts as the shipping miner on its own checked history.
    let b = &mut network.ledgers[0];
    b.stop(&network.install);
    private(
        &b.home.config.join("mining.json"),
        &json!({"version":1,"payout":hex(MINER_PAYOUT)}),
    );
    private(
        &b.home.config.join("limits.json"),
        &json!({"version":1,"threads":4,"memory_mib":8192}),
    );
    let mining = ["--json", "mining", "run", "--payout", &hex(MINER_PAYOUT)];
    b.start_as(&network.install, &mining)
        .expect("B starts mining on the founding definition");
    let mined = Instant::now();
    let (height, block) = agree_above(network, &[0, 1, 2], tip, "a block mined by B");
    notes.pass(format!(
        "B restarted as the shipping miner and produced valid work at {height} ({block}) in \
         {:.0} s; C and D verified it with A gone",
        mined.elapsed().as_secs_f64()
    ));

    // D restarts cold: a fresh home recovers the history from B and C.
    let cold = Instant::now();
    network.ledgers[2].stop(&network.install);
    let root = directory(&network.tree.0, "cold");
    let exported = network.exported.as_ref().unwrap().bundle.clone();
    let mut d = Ledger::with_bundle(
        &root,
        "d-cold",
        network.definition.genesis().clone(),
        |dir| copy_tree(&exported, dir),
    );
    d.provision(&network.install)
        .expect("the cold node provisions the founding definition");
    directory(&d.home.data, "sidecar");
    d.home.grants(&super::LEDGER_OPERATIONS, &["node/status"]);
    // The cold node's transport identity is its own, created on start.
    d.start(&network.install)
        .expect("the cold node starts on the founding definition");
    let reply = d.home.cli(&network.install, &["node", "sync"], 0);
    assert_eq!(reply["ok"], true, "{reply}");
    drop(std::mem::replace(&mut network.ledgers[2], d));
    let (height, block) = agree_above(network, &[0, 1, 2], tip, "the cold node");
    let seconds = cold.elapsed().as_secs_f64();
    let status = network.ledgers[2].status(&network.install);
    let disk = disk_bytes(&network.ledgers[2].home.data);
    let recovered = reads(network, &network.ledgers[2], h, tip);
    assert_eq!(recovered, reference, "the cold node's reads");
    network.evidence.append(
        "resources.jsonl",
        &json!({"branch":"main","height":height,"event":"cold recovery without A",
            "seconds":seconds,"data_bytes":disk,"resident_bytes":status["resources"]["resident_bytes"],
            "sources":["b","c"]}),
    );
    notes.pass(format!(
        "D was replaced by a cold node that recovered the selected history to {height} ({block}) \
         from B and C alone in {seconds:.0} s ({disk} data bytes, {} resident bytes), with the \
         landing block, its row proof, the safety status at {tip}, findings and payments equal \
         to the reads before the loss",
        status["resources"]["resident_bytes"]
    ));

    // Exchange the sources: without C the cold node restarts on B's
    // copies, then C returns, B stops, and the cold node restarts again.
    network.ledgers[1].stop(&network.install);
    network.ledgers[2].stop(&network.install);
    network.ledgers[2]
        .start(&network.install)
        .expect("the cold node restarts");
    let (height, _) = agree_above(network, &[0, 2], height, "the cold node with B only");
    network.ledgers[1]
        .start(&network.install)
        .expect("C restarts");
    network.ledgers[0].stop(&network.install);
    network.ledgers[2].stop(&network.install);
    network.ledgers[2]
        .start(&network.install)
        .expect("the cold node restarts again");
    let settled = Instant::now();
    loop {
        let tips = [
            verified(network, &network.ledgers[1]),
            verified(network, &network.ledgers[2]),
        ];
        if tips[0] == tips[1] && tips[0].0 >= height {
            break;
        }
        assert!(
            settled.elapsed() < super::LANDING_WAIT,
            "C and the cold node after the exchange: {tips:?}"
        );
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    let again = reads(network, &network.ledgers[2], h, tip);
    assert_eq!(
        again, reference,
        "the cold node's reads after the second restart"
    );
    notes.pass(format!(
        "sources exchanged: with C stopped the cold node restarted and followed B's mined \
         block {height}; with B stopped and C back it restarted again on C alone and read the \
         same landing, row and safety facts"
    ));
    notes.wait(
        "128-header pages with 129 refused, a 4033-change reconstruction from a nearer \
         verified base, and copies removed one chunk at a time with corruption retried at \
         another peer: this history is far shorter than 4033 changes and serves whole objects",
    );
    notes.outcome()
}
