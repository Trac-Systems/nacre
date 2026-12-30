//! 12 Sync and follow: `node/sync` runs as a daemon job. It retries a bad
//! copy, waits for missing bytes, resumes after a crash, selects a shorter
//! heavier chain and breaks equal work by least tip ID. The same run feeds
//! live peer progress, an excluded branch and seed loss into checked status.

use serde_json::Value;

use crate::fixture::TempTree;

use super::support::{
    BUSY_READS, Chain, Fault, Home, Install, Producer, Publisher, Seed, cached, directory,
    eventually, hex, id, mined, preflight, tool,
};

const BAD_COPY: &str = "failed its digest";
const WAITING: &str = "Waiting for data";
const CLAIMS: &str = "Peers advertise descendants";
const SEED_LOSS: &str = "No usable direct peer";
const REJECTED: &str = "failed its checks and was excluded";
/// Blocks at target spacing on both chains before their short divergence.
const COMMON: u64 = 128;
const SLOW: u64 = COMMON + 9;
const FAST: u64 = COMMON + 8;

fn data(reply: Value) -> Value {
    assert_eq!(reply["ok"], true, "{reply}");
    reply["data"].clone()
}

fn job(home: &Home, install: &Install, job: &str) -> Value {
    data(home.read(install, &["jobs", "status", "--job-id", job]))
}

fn status(home: &Home, install: &Install) -> Value {
    data(home.read(install, &["node", "status"]))
}

fn number(value: &Value) -> u64 {
    value.as_str().unwrap().parse().unwrap()
}

fn warns(status: &Value, text: &str) -> bool {
    status["warning"].as_str().unwrap().contains(text)
}

#[test]
fn resume_follow() {
    let tree = TempTree::new();
    preflight(&tree.0);
    let install = Install::new(&tree.0);
    let home = Home::new(&tree.0, "home");
    let stores = [directory(&tree.0, "peer-a"), directory(&tree.0, "peer-b")];
    let seed = Seed::start(&install, &[&home.sidecar(), &stores[0], &stores[1]]);
    let hello = home.hello(vec![5, 6]);
    home.grants(
        &[
            "jobs/cancel",
            "jobs/status",
            "node/peers",
            "node/status",
            "node/stop",
            "node/sync",
        ],
        &["jobs/status", "node/status"],
    );

    // Fixture chains on the test network definition. Both keep the initial
    // work at target spacing for COMMON blocks, enough for a full locator
    // page. Then work moves on every parent: nine slow blocks fall
    // 8,7,6,5,4,3,2,1,1 and eight fast ones rise 8 through 15, so the
    // shorter fast chain is heavier. One genesis child fails work. Two
    // equal-work children of the fast tip break the tie.
    let start = home.genesis.time_ms;
    let time = |height: u64, spacing: u64| {
        start + height.min(COMMON) * 600_000 + height.saturating_sub(COMMON) * spacing
    };
    // The resumable-parts fixture caches the first blocks of this slow chain.
    let prefix =
        cached("resumable-parts-v2", &home).map_or_else(Vec::new, |mut lists| lists.remove(0));
    let lists = mined("resume-follow-v3", &home, || {
        // Two light VMs: mine both branches at once.
        std::thread::scope(|scope| {
            let slow = scope.spawn(|| {
                let mut slow = Producer::open(&home, &directory(&tree.0, "slow"));
                let invalid = slow.invalid([0x53; 32], start + 300_000);
                for height in 1..=SLOW {
                    match prefix.get(height as usize - 1) {
                        Some(block) => slow.replay(block),
                        None => slow.extend([0x51; 32], time(height, 1_200_000)),
                    }
                }
                (invalid, slow.blocks)
            });
            let fast = scope.spawn(|| {
                let mut fast = Producer::open(&home, &directory(&tree.0, "fast"));
                for height in 1..=FAST {
                    fast.extend([0x52; 32], time(height, 300_000));
                }
                let next = time(FAST + 1, 300_000);
                let left = fast.sibling([0x61; 32], next);
                let right = fast.sibling([0x62; 32], next);
                (fast.blocks, left, right)
            });
            let (invalid, slow) = slow.join().unwrap();
            let (fast, left, right) = fast.join().unwrap();
            vec![vec![invalid], slow, fast, vec![left, right]]
        })
    });
    let genesis = home.genesis.hash();
    let invalid_chain = Chain::from_inputs(genesis, &lists[0]);
    let slow = Chain::from_inputs(genesis, &lists[1]);
    let fast = Chain::from_inputs(genesis, &lists[2]);
    let (left, right) = (&lists[3][0], &lists[3][1]);
    let (slow_work, fast_work) = (slow.work(), fast.work());
    let common = u128::from(COMMON) * 8;
    assert_eq!((slow_work, fast_work), (common + 37, common + 92));
    assert!(fast.height() < slow.height());
    println!(
        "fixture chains: slow height {} work {slow_work}, fast height {} work {fast_work}",
        slow.height(),
        fast.height()
    );

    // Publisher A serves the slow chain. Its first body copy is corrupt and
    // the header at height 40 is withheld.
    let a = Publisher::start(&install, &stores[0], &seed, hello.clone(), slow.clone());
    let (withheld, body) = slow.objects(40);
    a.fault(Fault::Wrong {
        kind: 6,
        id: body,
        count: 1,
    });
    a.fault(Fault::Withhold {
        kind: 5,
        id: withheld,
    });

    let daemon = home.start(&install);
    let mut mcp = home.mcp(&install);
    // Only the CLI principal may start following. A job is principal-scoped.
    let denied = mcp.call("nacre_node_sync", "{}");
    assert_eq!(
        tool(&denied)["error"]["code"],
        "permission-denied",
        "{denied}"
    );
    let started = data(home.cli(&install, &["node", "sync"], 0));
    let id_text = started["job_id"].as_str().unwrap().to_owned();
    let again = data(home.cli(&install, &["node", "sync"], 0));
    assert_eq!(
        again["job_id"],
        id_text.as_str(),
        "one follow job per daemon"
    );
    let checkpoint = format!(
        r#"{{"type":"Checkpoint","id":"{}","bytes":"100"}}"#,
        hex([9; 32])
    );
    let trusted = home.cli(&install, &["node", "sync", "--checkpoint", &checkpoint], 3);
    // No trusted local owner named a checkpoint.
    assert_eq!(
        trusted["error"]["code"], "human-action-required",
        "{trusted}"
    );
    let foreign = home.approved_tool(
        &install,
        &mut mcp,
        "jobs/status",
        &format!(r#"{{"job_id":"{id_text}"}}"#),
    );
    let foreign = match foreign {
        Ok(reply) => reply["structuredContent"].clone(),
        Err(refusal) => refusal,
    };
    assert_eq!(foreign["error"]["code"], "not-found", "{foreign}");

    // Retry a bad copy, then wait for the withheld header. Nothing is
    // published: the checked tip stays at genesis while peers advertise more.
    eventually("bad copy retried and header 40 requested", || {
        (a.served(6, body) >= 2 && a.served(5, withheld) >= 1).then_some(())
    });
    let waiting = eventually("claims and wait in status", || {
        let status = status(&home, &install);
        (warns(&status, WAITING) && warns(&status, CLAIMS) && warns(&status, BAD_COPY))
            .then_some(status)
    });
    assert_eq!(waiting["verified"]["height"], "0", "{waiting}");
    assert_eq!(waiting["head"]["height"], "0");
    assert_eq!(waiting["verified_work"], "0");
    let progress = job(&home, &install, &id_text);
    assert_eq!(progress["state"], "running", "{progress}");
    assert_eq!(progress["done"], "0");
    let claimed = number(&progress["total"]);
    assert!(claimed >= 128, "{progress}");
    assert_eq!(number(&waiting["lag"]), claimed);

    // Publisher B first offers a genesis child with failing work. The
    // owner excludes it: a proof result in checked status.
    let b = Publisher::start(&install, &stores[1], &seed, hello.clone(), invalid_chain);
    eventually("invalid branch excluded", || {
        warns(&status(&home, &install), REJECTED).then_some(())
    });
    assert!(a.served(5, withheld) >= 1);

    // Crash while waiting. The job and saved locators resume without a new
    // request, and the checked prefix is not fetched again.
    let fetched: Vec<u32> = (1..40).map(|h| a.served(5, slow.objects(h).0)).collect();
    assert!(fetched.iter().all(|&count| count == 1), "{fetched:?}");
    let asked = a.served(5, withheld);
    daemon.kill();
    let daemon = home.start(&install);
    eventually("resumed request for header 40", || {
        (a.served(5, withheld) > asked).then_some(())
    });
    let resumed = job(&home, &install, &id_text);
    assert_eq!(resumed["state"], "running", "{resumed}");
    assert_eq!(resumed["done"], "0");
    let refetched: Vec<u32> = (1..40).map(|h| a.served(5, slow.objects(h).0)).collect();
    assert_eq!(
        refetched, fetched,
        "checked prefix fetched again after restart"
    );

    // B now serves the shorter heavier chain while A still withholds. Once A
    // supplies the missing header, every candidate is checked and the owner
    // selects greatest checked work: the shorter chain.
    b.set_chain(fast.clone());
    eventually("fast tip requested", || {
        (b.served(5, fast.tip()) >= 1).then_some(())
    });
    assert_eq!(status(&home, &install)["verified"]["height"], "0");
    a.clear_faults();
    let heavier = eventually("heavier branch selected", || {
        let status = status(&home, &install);
        (status["head"]["block_id"] == hex(fast.tip()) && status["lag"] == "0").then_some(status)
    });
    assert_eq!(heavier["verified"], heavier["head"]);
    assert_eq!(heavier["head"]["height"], fast.height().to_string());
    assert_eq!(heavier["verified_work"], fast_work.to_string());
    assert!(a.served(5, slow.tip()) >= 1, "the slow tip was checked too");
    let caught_up = eventually("job caught up", || {
        let progress = job(&home, &install, &id_text);
        (number(&progress["done"]) == fast.height() && progress["done"] == progress["total"])
            .then_some(progress)
    });
    assert_eq!(caught_up["state"], "running");
    assert_eq!(caught_up["at"], heavier["head"]);
    let via_mcp = home
        .approved_tool(&install, &mut mcp, "node/status", "{}")
        .unwrap();
    assert_eq!(tool(&via_mcp)["data"]["head"], heavier["head"], "{via_mcp}");
    assert_eq!(tool(&via_mcp)["data"]["verified"], heavier["verified"]);

    // Equal work: two children of the tip. Both are withheld until each
    // candidate is known, so one batch compares them. Least raw ID wins.
    let (left_id, right_id) = (id(left), id(right));
    assert_ne!(left_id, right_id);
    a.fault(Fault::Withhold {
        kind: 5,
        id: left_id,
    });
    b.fault(Fault::Withhold {
        kind: 5,
        id: right_id,
    });
    a.set_chain(fast.with(left));
    b.set_chain(fast.with(right));
    eventually("both equal-work tips requested", || {
        (a.served(5, left_id) >= 1 && b.served(5, right_id) >= 1).then_some(())
    });
    a.clear_faults();
    b.clear_faults();
    let least = left_id.min(right_id);
    let tie = eventually("least tip ID selected", || {
        let status = status(&home, &install);
        (number(&status["head"]["height"]) == fast.height() + 1 && status["lag"] == "0")
            .then_some(status)
    });
    assert_eq!(tie["head"]["block_id"], hex(least), "{tie}");
    println!(
        "equal work at height {}: selected {} over {}",
        fast.height() + 1,
        hex(least),
        hex(left_id.max(right_id))
    );

    // Seed loss: both peers leave. The job pauses and status keeps the
    // last checked tip.
    a.shutdown();
    b.shutdown();
    let lost = eventually("seed loss in status", || {
        let status = status(&home, &install);
        warns(&status, SEED_LOSS).then_some(status)
    });
    assert_eq!(lost["head"], tie["head"]);
    assert_eq!(lost["verified"], tie["verified"]);
    eventually("job paused", || {
        (job(&home, &install, &id_text)["state"] == "paused").then_some(())
    });

    // Cancel. A later request starts a new job.
    let cancelled = data(home.cli(&install, &["jobs", "cancel", "--job-id", &id_text], 0));
    assert_eq!(cancelled["accepted"], true);
    assert_eq!(job(&home, &install, &id_text)["state"], "cancelled");
    let next = data(home.cli(&install, &["node", "sync"], 0));
    assert_ne!(next["job_id"], id_text.as_str());
    mcp.close();
    daemon.stop(&home, &install);
    println!(
        "CLI reads retried after the 5 s reply-head timeout: {}",
        BUSY_READS.load(std::sync::atomic::Ordering::Relaxed)
    );
}
