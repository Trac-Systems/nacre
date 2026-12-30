//! MINEM: the shipping `mining run` mines the training producer's work,
//! and so does the host miner the dashboard page started on a plain
//! `node start`.
//!
//! A node with an inert committed edit mines the registration block, then
//! on the fixture branch through the landing parent mines the scored
//! landing that carries the released opening. `work/results` shows the
//! landed edit.

use std::time::{Duration, Instant};

use nacre_codec::Hash;
use nacre_order::node::{BlockInput, Select};
use nacre_replay::Stage;
use serde_json::Value;

use super::keyless::{Miner, PAYOUT, Shipping, error_code, hex, open_archive};
use super::{fixture, trainhost};

/// The CLI principal's operations, in ascending order.
const OPERATIONS: &[&str] = &[
    "chain/head",
    "jobs/status",
    "node/status",
    "node/stop",
    "work/build",
    "work/commit",
    "work/mining-status",
    "work/my-edits",
    "work/results",
    "work/reveal",
];
/// The fixture's first trial lands at 18. The branch through 17 carries
/// the draw the provisioned delay proof and signed opening were made on.
const LANDING: u64 = 18;
/// Startup, scoring the comparison, dataset setup and one full hit, then
/// full block replay of the scored landing, on a loaded debug host.
const LANDING_WAIT: Duration = Duration::from_secs(2_700);

fn ok(reply: &Value) -> &Value {
    assert_eq!(reply["ok"], true, "{reply}");
    &reply["data"]
}

/// How the host starts the miner that mines the training work.
#[derive(Clone, Copy, Debug)]
pub(super) enum Start {
    /// A foreground `mining run`.
    Foreground,
    /// A plain `node start` that resumes the dashboard page's saved start.
    /// The training policy's payout would let the node's training producer
    /// make blocks: the page's miner is the one producer instead.
    Page,
}

impl Start {
    /// Start the miner and wait until it mines on a head at `height`.
    fn run(self, host: &Shipping, height: u64) -> Miner {
        let (miner, report) = match self {
            Self::Foreground => host.start(),
            Self::Page => host.start_node(),
        };
        println!("{self:?} start reported {report}");
        let at = match self {
            Self::Foreground => &ok(&report)["at"],
            Self::Page => &ok(&report)["head"],
        };
        assert_eq!(at["height"], height.to_string());
        if let Self::Foreground = self {
            assert_eq!(report["data"]["active"], true);
        }
        // The page's miner starts beside the served node, once the local
        // API serves.
        let end = Instant::now() + Duration::from_secs(300);
        while host.cli(&["work", "mining-status", &hex(PAYOUT)])["data"]["active"] != true {
            assert!(Instant::now() < end, "the {self:?} miner is not active");
            std::thread::sleep(Duration::from_millis(500));
        }
        miner
    }
}

pub(super) fn mined_training_work(start: Start) {
    let host = Shipping::new();
    let genesis = fixture::write_node_definition(&host.data);
    fixture::copy_node_catalog(&host.data);
    fixture::copy_tokenizer(&host.data);
    let network = genesis.network.id();
    host.grant_operations(network, OPERATIONS);
    match start {
        Start::Foreground => host.configure(PAYOUT, None),
        Start::Page => host.save_page_start(PAYOUT, 2),
    }
    let traces = trainhost::archive(genesis.hash());
    let terms = trainhost::write(&host.data, traces, "operator", network);
    let commit = trainhost::hex(terms.commitment);
    // The training policy's own payout serves `node start`. The mining
    // run and the page's miner mine for the host-configured payout.
    assert_ne!(terms.account, PAYOUT);

    // The runner starts on genesis and begins an empty block.
    let started = Instant::now();
    let mut miner = start.run(&host, 0);

    // Build the inert edit and commit it. The queued commitment preempts
    // the empty block and the next block registers it.
    let agent = trainhost::agent(terms.work_account).to_string();
    let built = host.cli(&["work", "build", "--agent", &agent]);
    let job = ok(&built)["job_id"].as_str().unwrap().to_owned();
    let status = host.cli(&["jobs", "status", "--job-id", &job]);
    assert_eq!(ok(&status)["state"], "complete", "{status}");
    let submitted = host.cli(&[
        "work",
        "commit",
        "--commit",
        &terms.commit["commit"].to_string(),
        "--budget",
        &terms.commit["budget"].to_string(),
    ]);
    assert_eq!(ok(&submitted)["id"], commit);
    let first = host.wait_for(1, &mut miner);
    println!(
        "registration block after {:?}: {first:?}",
        started.elapsed()
    );
    let edits = host.cli(&["work", "my-edits", "--account", &hex(terms.account)]);
    assert_eq!(ok(&edits)["items"][0]["id"], commit, "{edits}");
    // The committed edit is an unsettled duty, so the guarded stop
    // refuses. End the process without a drain.
    let stop = host.cli(&["node", "stop"]);
    assert_eq!(error_code(&stop), "busy", "{stop}");
    drop(miner);

    {
        let mut node = open_archive(&host.data, &genesis);
        let registered = node.read(Select::Height(1)).unwrap();
        let header = registered.header().unwrap();
        assert_eq!(header.producer, PAYOUT);
        assert_eq!(header.bond, 0);
        assert!(header.score_auth.is_none());
        assert_eq!((header.tx_count, header.item_count, header.gain), (0, 0, 0));
        let status = node
            .read(Select::Head)
            .unwrap()
            .registration(terms.commitment, &mut 8)
            .unwrap();
        assert_eq!(status.registered_at.point.height, 1);
        assert_eq!(status.registered_at.block_id, registered.at().block_id);

        // The fixture branch through the landing parent. It registers the
        // same commitment and carries the draw the opening was made on.
        let bytes = |kind, id| {
            traces
                .get(Stage::MainOne, kind, &id)
                .unwrap()
                .wire()
                .to_vec()
        };
        for height in 1..LANDING {
            let block = traces.block(Stage::MainOne, height).unwrap();
            node.stage(BlockInput {
                header: bytes("BlockHeader", block.id),
                body: bytes("BlockBody", block.body),
                payloads: Default::default(),
            })
            .unwrap();
        }
        node.follow([]).unwrap();
        let parent = node.read(Select::Head).unwrap().at();
        assert_eq!(parent.height, LANDING - 1);
        assert_eq!(
            parent.block_id,
            traces.block(Stage::MainOne, LANDING - 1).unwrap().id
        );
    }

    // Restart on the landing parent and release the opening. The released
    // opening preempts the empty block and the runner mines the scored
    // landing for its payout.
    let restarted = Instant::now();
    let mut miner = start.run(&host, LANDING - 1);
    let opened = host.cli(&[
        "work",
        "reveal",
        "--opening",
        &terms.reveal["opening"].to_string(),
        "--payload",
        &terms.reveal["payload"].to_string(),
        "--budget",
        &terms.reveal["budget"].to_string(),
    ]);
    assert_eq!(ok(&opened)["id"], terms.reveal["opening"]["id"], "{opened}");
    let landed = host.wait_within(LANDING, &mut miner, LANDING_WAIT);
    println!("scored landing after {:?}: {landed:?}", restarted.elapsed());
    assert_eq!(landed.0, LANDING);

    // The landed edit's checked outcome: its gain at the landing block.
    let results = host.cli(&["work", "results", "--commit", &commit]);
    let items = ok(&results)["items"].as_array().unwrap();
    println!("work/results {results}");
    let gain = items
        .iter()
        .find(|row| row["name"] == "public.gain")
        .unwrap_or_else(|| panic!("no landed gain: {results}"));
    assert_eq!(gain["at"]["height"], LANDING.to_string(), "{results}");
    assert_eq!(gain["at"]["block_id"], landed.1, "{results}");
    let value: i128 = gain["value"].as_str().unwrap().parse().unwrap();
    assert!(value > 0, "{results}");
    // The miner kept its own landing decision as the contributor's
    // private measurement, with every condition it checked.
    let mut rows = Vec::new();
    let mut page = host.cli(&["work", "results", "--commit", &commit, "--limit", "100"]);
    loop {
        rows.extend(ok(&page)["items"].as_array().unwrap().iter().cloned());
        let Some(cursor) = page["data"]["next_cursor"].as_str().map(str::to_owned) else {
            break;
        };
        page = host.cli(&[
            "work", "results", "--commit", &commit, "--limit", "100", "--cursor", &cursor,
        ]);
    }
    let measured = |name: &str| {
        rows.iter()
            .find(|row| row["name"] == name)
            .unwrap_or_else(|| panic!("no {name}: {rows:?}"))["value"]
            .clone()
    };
    assert_eq!(measured("measured.available"), "1");
    assert_eq!(measured("measured.accepted"), "1");
    assert_eq!(measured("measured.guards-pass"), "1");
    assert_eq!(measured("measured.failed-guards"), "0");
    assert_eq!(measured("measured.accepted-gain"), gain["value"]);
    assert_eq!(
        measured("measured.guard.calibration-correctness.kind-15.allowance"),
        "0"
    );
    // The landing is not final yet, so the edit duty still holds the stop.
    let stop = host.cli(&["node", "stop"]);
    assert_eq!(error_code(&stop), "busy", "{stop}");
    drop(miner);

    // The archive holds the locally mined scored landing: one keyless
    // comparison for the host payout, not the fixture's own block.
    let node = open_archive(&host.data, &genesis);
    let pin = node.read(Select::Height(LANDING)).unwrap();
    let header = pin.header().unwrap();
    assert_eq!(hex(pin.at().block_id), landed.1);
    assert_ne!(
        pin.at().block_id,
        traces.block(Stage::MainOne, LANDING).unwrap().id
    );
    assert_eq!(header.producer, PAYOUT);
    assert_eq!((header.bond, header.score_auth.is_none()), (0, true));
    assert_eq!(header.item_count, 1544);
    assert!(header.gain > 0);
    let id = |reference: &Value| -> Hash {
        blake3::Hash::from_hex(reference["id"].as_str().unwrap())
            .unwrap()
            .into()
    };
    let opening = id(&terms.reveal["opening"]);
    let carried = pin.inputs().unwrap();
    assert!(
        carried.payloads.contains_key(&id(&terms.reveal["payload"])),
        "the landing carries the edit payload"
    );
    let released = traces
        .get(Stage::MainOne, "Reveal", &opening)
        .unwrap()
        .wire();
    assert!(
        carried
            .body
            .windows(released.len())
            .any(|bytes| bytes == released),
        "the landing carries the signed opening"
    );
}
