//! Dispute verification and relay on the daemon's own node.
//! The trace's first landing has a faulty sibling whose
//! row 0 carries an upheld mismatch. The node holds the trace up to the
//! landing's parent and retains that sibling. Every queued dispute or
//! import job runs when the test calls the worker's own step, so each
//! interleaving below is fixed by the test, not by timing.

use std::{fs, num::NonZeroUsize, sync::Arc};

use nacre_codec::{Decode, Encode, Hash};
use nacre_order::{
    BlockHeader,
    node::{At, BlockInput, Select, Staging},
};
use nacre_p2p::{Control, Find, Get, Hello, gossip::gossip_id};
use nacre_replay::{Stage, parse_hash};

use super::{
    staging::{Served, published},
    *,
};
use crate::{
    local::{follow, item_disputes, jobs::operations::Imports, miner, serve, training_host},
    mining::host::{Mined, stage_found},
    proofs::{ItemLocation, KIND as DISPUTE},
};

const STAGE: Stage = Stage::MainOne;
/// The first landing, whose retained sibling the mismatch proves faulty.
const LANDING: u64 = 18;
const OPERATIONS: &[&str] = &[
    "chain/item-proof",
    "chain/relay-dispute",
    "jobs/import",
    "jobs/read",
    "jobs/status",
    "verify/dispute",
];

/// A slow host can take minutes per test: take the longest handle the
/// daemon issues, so the relay's scope recheck never finds it expired.
async fn attach(admission: &Admission<Node>, launcher: &Launcher) -> String {
    super::harness::attach_for(
        admission,
        launcher,
        OPERATIONS,
        crate::local::manifest::schema::SESSION_SECONDS,
    )
    .await
}

fn hex(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

fn at_json(at: At) -> serde_json::Value {
    json!({"network":at.network,"fork":at.fork,"height":at.height.to_string(),
        "block_id":hex(at.block_id)})
}

/// The landing's sibling `target`, with the landing's own payloads.
fn sibling(target: Hash) -> BlockInput {
    let traces = trial_archive::traces();
    let block = traces.block(STAGE, LANDING).unwrap();
    let wire = |kind, id| traces.get(STAGE, kind, &id).unwrap().wire().to_vec();
    let header = wire("BlockHeader", target);
    let body = wire(
        "BlockBody",
        BlockHeader::decode_exact(&header).unwrap().body_id,
    );
    let payloads = block.summary["inputs"]["payloads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| {
            let id = parse_hash(value.as_str().unwrap()).unwrap();
            (id, wire("EditPayload", id))
        })
        .collect();
    BlockInput {
        header,
        body,
        payloads,
    }
}

struct Disputed {
    _tree: TempTree,
    launcher: Launcher,
    admission: Arc<Admission<Node>>,
    handle: String,
    hello: Hello,
    /// The retained faulty sibling, outside selection.
    target: At,
    mismatch: &'static [u8],
}

impl Disputed {
    /// The operator holds every dispute operation. With `imports` the data
    /// root is also the approved import root.
    async fn open(imports: bool) -> Self {
        let (tree, mut launcher) = published(LANDING - 1);
        if imports {
            let data = launcher.data_path().to_owned();
            let config = launcher.config().clone();
            private::replace(
                &config,
                "approvals.json",
                json!({"version":1,"data":data,"import":data})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
            launcher = Launcher::from_config(&config, &data).unwrap();
        }
        let traces = trial_archive::traces();
        let complaint = &traces.block(STAGE, LANDING).unwrap().summary["negative"][5];
        assert_eq!(complaint["reason"], "item-mismatch", "{complaint}");
        let id = |key: &str| parse_hash(complaint[key].as_str().unwrap()).unwrap();
        let mismatch = traces
            .get(STAGE, "ItemDispute", &id("proof"))
            .unwrap()
            .wire();
        let admission = Arc::new(super::stop::daemon(&launcher, OPERATIONS));
        let handle = attach(&admission, &launcher).await;
        let (target, hello) = admission
            .update(|_, node| {
                assert_eq!(
                    node.0.retain_sibling(sibling(id("block"))).unwrap(),
                    id("block")
                );
                let head = node.0.read(Select::Head).unwrap().at();
                let genesis = node.0.read(Select::Height(0)).unwrap().at().block_id;
                let target = At {
                    height: LANDING,
                    block_id: id("block"),
                    ..head
                };
                (
                    target,
                    checked_domain(head, genesis, nacre_p2p::DataProtocol::Origin, &[]).unwrap(),
                )
            })
            .unwrap();
        Self {
            _tree: tree,
            launcher,
            admission,
            handle,
            hello,
            target,
            mismatch,
        }
    }

    fn reference(&self) -> serde_json::Value {
        let id = gossip_id(self.hello.route.net, DISPUTE, self.mismatch).unwrap();
        json!({"type":"ItemDispute","bytes":self.mismatch.len().to_string(),"id":hex(id)})
    }

    /// Keep the mismatch in the operator's evidence scope, as a generated
    /// proof is kept.
    fn publish(&self) -> serde_json::Value {
        self.admission
            .update(|_, node| {
                let pin = node.0.read(Select::Head).unwrap();
                node.7
                    .publisher_mut()
                    .publish_item_proof("operator", &pin, self.mismatch)
                    .unwrap();
            })
            .unwrap();
        self.reference()
    }

    /// A transport whose child never acknowledges: a relay is adjudicated,
    /// then its kind-70 publication is unavailable.
    fn unacknowledged_transport(&self) {
        let hello = self.hello.clone();
        self.admission
            .update(|_, node| node.16.test_local(hello))
            .unwrap();
    }

    async fn call(&self, op: &str, input: serde_json::Value) -> serde_json::Value {
        call(&self.admission, &self.handle, op, input).await
    }

    async fn job(&self, op: &str, input: serde_json::Value) -> String {
        let reply = self.call(op, input).await;
        assert_eq!(reply["ok"], true, "{op}: {reply}");
        reply["data"]["job_id"].as_str().unwrap().to_owned()
    }

    async fn status(&self, id: &str) -> serde_json::Value {
        self.call("jobs/status", json!({ "job_id": id })).await
    }

    fn head(&self) -> At {
        head(&self.admission)
    }

    fn upheld(&self) -> Option<bool> {
        let index = location(self.mismatch).index as usize;
        self.admission
            .update(|_, node| {
                node.0
                    .verdict(self.target.block_id, index)
                    .map(|verdict| verdict.upheld)
            })
            .unwrap()
    }

    /// Stage the faulty sibling as a sample that missed its faulty row
    /// stages it, and select it. The selected tip then has a provable fault.
    fn select_target(&self) {
        let id = self.target.block_id;
        let head = self
            .admission
            .update(|_, node| {
                let Staging::Check(check) = node.0.stage_or_check(sibling(id)).unwrap() else {
                    panic!("the sibling stages without its private check");
                };
                let staged = node.0.stage_checked(check.fixture_unsampled()).unwrap();
                assert!(matches!(staged, Staging::Staged(staged) if staged == id));
                node.0.follow([]).unwrap();
                node.0.read(Select::Head).unwrap().at()
            })
            .unwrap();
        assert_eq!(head, self.target, "the faulty sibling is not selected");
    }

    /// An empty child of `parent` built on this node.
    fn child(&self, parent: Hash, payout: Hash) -> BlockInput {
        self.admission
            .update(|_, node| node.0.fixture_payment(parent, payout, &[]).unwrap())
            .unwrap()
    }
}

async fn call(
    admission: &Admission<Node>,
    handle: &str,
    op: &str,
    input: serde_json::Value,
) -> serde_json::Value {
    request(
        admission,
        &format!("/v1/{op}"),
        handle,
        input.to_string().as_bytes(),
    )
    .await
}

fn head(admission: &Admission<Node>) -> At {
    admission
        .update(|_, node| node.0.read(Select::Head).unwrap().at())
        .unwrap()
}

fn location(proof: &[u8]) -> ItemLocation {
    ItemLocation::read(proof).unwrap()
}

fn assert_failed(status: &serde_json::Value, error: &str) {
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["data"]["state"], "failed", "{status}");
    assert_eq!(status["data"]["error"], error, "{status}");
}

/// A relay admitted while its target is reversible
/// is adjudicated before any daemon path can move the checkpoint. With the
/// relay queued, a follow round checks the producer's next block, the
/// mining host finds one and the foreground producer finds one. None is
/// selected until the queued job has run, and the mismatch is recorded
/// before the follow round selects the block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_waits_for_an_admitted_relay() {
    let fixture = Disputed::open(false).await;
    fixture.unacknowledged_transport();
    let proof = fixture.publish();
    let start = fixture.head();
    let relay = fixture
        .job("chain/relay-dispute", json!({ "proof": proof }))
        .await;

    // The follow worker's round against a producer one block ahead.
    let (_producer_tree, producer) = published(LANDING - 1);
    let (mut producer, _lock) = open(
        &producer,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let next = producer
        .0
        .stage_fixture_payment(start.block_id, [0x41; 32])
        .unwrap();
    producer.0.follow([]).unwrap();
    let route = fixture.hello.route;
    let mut wire = Served {
        owner: serve::Owner::new(route),
        node: producer,
        route,
        key: [0x71; 32],
        asking: [0x72; 32],
    };
    let storage = fixture.launcher.data_path().to_owned();
    let remote = fixture.hello.encode_to_vec();
    let round = |wire: &mut Served| {
        follow::test_round(
            &fixture.admission,
            &storage,
            fixture.hello.clone(),
            (wire.key, &remote),
            wire,
        )
    };
    assert!(round(&mut wire).is_ok());
    assert_eq!(
        fixture.head(),
        start,
        "the follow round selected a block while a relay waited"
    );

    // The mining host's found block.
    let payout = [0x73; 32];
    private::replace(
        fixture.launcher.config(),
        miner::CONFIG,
        json!({"version":1,"payout":hex(payout),"isolated":true})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let (miner, _halt) = miner::start(
        &fixture.admission,
        miner::MiningConfig {
            payout,
            grant: None,
            isolated: false,
        }
        .check(fixture.launcher.config())
        .unwrap(),
        NonZeroUsize::MIN,
        &[0; 32],
    )
    .unwrap();
    let found = fixture.child(start.block_id, payout);
    assert_eq!(
        stage_found(miner.host(), &[], None, |_| Ok(Some(found))),
        Ok(Mined::Stale)
    );
    assert_eq!(fixture.head(), start, "the miner moved the checkpoint");

    // The foreground producer's found block.
    let parent = fixture
        .admission
        .update(|_, node| node.0.read(Select::Head).unwrap().snapshot())
        .unwrap();
    let produced = fixture.child(start.block_id, [0x75; 32]);
    assert_eq!(
        training_host::publish(&fixture.admission, produced, parent, &[], &|| false),
        Err(Code::Busy)
    );
    assert_eq!(fixture.head(), start, "the producer moved the checkpoint");

    // The worker's next step adjudicates the proof first.
    assert_eq!(fixture.upheld(), None);
    assert!(item_disputes::run_next(&fixture.admission));
    let status = fixture.status(&relay).await;
    assert_eq!(fixture.upheld(), Some(true), "{status}");
    assert_failed(&status, "unavailable");
    assert_eq!(fixture.head(), start);

    assert_eq!(round(&mut wire), Ok(true));
    assert_eq!(fixture.head().block_id, next);
}

/// An ItemDispute reference stays readable through
/// `jobs/read` after its target leaves selection, for a caller who never
/// imported it. It is verified on the checked head against the target's
/// retained header and rows, as `chain/item-proof` produces it there. A
/// retained sibling is never a staged node, so the landing itself is the
/// target: its proof is taken while it is the head, then a heavier fork from
/// its parent replaces it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn item_proof_reads_after_its_target_leaves_selection() {
    let (_tree, launcher) = published(LANDING);
    let admission = Arc::new(super::stop::daemon(&launcher, OPERATIONS));
    let handle = attach(&admission, &launcher).await;
    let landing = head(&admission);
    assert_eq!(landing.height, LANDING);
    let item = call(
        &admission,
        &handle,
        "chain/item-proof",
        json!({"at":at_json(landing),"comparison":"1","position":"0"}),
    )
    .await;
    assert_eq!(item["ok"], true, "{item}");
    assert_eq!(item["data"]["type"], "ItemDispute", "{item}");
    let read = json!({"id":item["data"]["id"],"offset":"0","length":4096});
    let selected = call(&admission, &handle, "jobs/read", read.clone()).await;
    assert_eq!(selected["ok"], true, "{selected}");

    let fork = admission
        .update(|_, node| {
            let mut id = node
                .0
                .read(Select::Height(LANDING - 1))
                .unwrap()
                .at()
                .block_id;
            for _ in 0..2 {
                id = node.0.stage_fixture_payment(id, [0x43; 32]).unwrap();
            }
            node.0.follow([]).unwrap();
            node.0.read(Select::Head).unwrap().at()
        })
        .unwrap();
    assert_eq!(fork.height, LANDING + 1, "the fork is not selected");
    let detached = call(&admission, &handle, "jobs/read", read).await;
    assert_eq!(detached["ok"], true, "{detached}");
    assert_eq!(detached["data"], selected["data"]);
}

/// A relay whose starting head left selection
/// before its acknowledgement continues on the new checked head in the same
/// domain. A transport that never acknowledges then reports `unavailable`,
/// not `wrong-branch`. An earlier relay's adjudication can detach the head
/// this way. The fixture has no selected faulty block, so a heavier fork
/// from the head's parent, published while the relay waits, stands in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_rebinds_to_the_new_head() {
    let fixture = Disputed::open(false).await;
    fixture.unacknowledged_transport();
    let proof = fixture.publish();
    let start = fixture.head();
    let relay = fixture
        .job("chain/relay-dispute", json!({ "proof": proof }))
        .await;
    let fork = fixture
        .admission
        .update(|_, node| {
            let mut id = node
                .0
                .read(Select::Height(start.height - 1))
                .unwrap()
                .at()
                .block_id;
            for _ in 0..2 {
                id = node.0.stage_fixture_payment(id, [0x42; 32]).unwrap();
            }
            node.0.follow([]).unwrap();
            node.0.read(Select::Head).unwrap().at()
        })
        .unwrap();
    assert_eq!(fork.height, start.height + 1, "the fork is not selected");

    assert!(item_disputes::run_next(&fixture.admission));
    let status = fixture.status(&relay).await;
    assert_eq!(fixture.upheld(), Some(true), "{status}");
    assert_failed(&status, "unavailable");
    assert_eq!(status["data"]["at"], at_json(fork), "{status}");
}

/// A verify job whose result write fails after it
/// entered Prepared fails with that error and leaves no running job behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verdict_write_failure_fails_the_prepared_job() {
    let fixture = Disputed::open(false).await;
    let proof = fixture.publish();
    let verify = fixture
        .job("verify/dispute", json!({ "proof": proof }))
        .await;
    fixture
        .admission
        .update(|_, node| node.7.interrupt_before_complete())
        .unwrap();
    assert!(item_disputes::run_next(&fixture.admission));
    let status = fixture.status(&verify).await;
    assert_failed(&status, "unavailable");
    assert_eq!(status["data"]["result"], serde_json::Value::Null);
}

/// The ItemDispute objects in the node's private object store.
fn item_proof_files(launcher: &Launcher) -> usize {
    fs::read_dir(launcher.data_path().join("local-objects"))
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_str()
                .is_some_and(|name| name.contains("-ItemDispute-"))
        })
        .count()
}

/// An ItemDispute import installs its own copy and
/// then the evidence copy. With room under the item-proof file bound for one, or
/// under the byte bound for one, it is refused before staging with
/// `limit-exceeded` and leaves no file. At the exact bounds it completes,
/// and a repeat that finds both copies completes there too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn item_dispute_import_reserves_both_copies() {
    let fixture = Disputed::open(true).await;
    let name = "mismatch.nbe";
    fs::write(fixture.launcher.data_path().join(name), fixture.mismatch).unwrap();
    let reference = fixture.reference();
    let input = json!({"path":name,"type":"ItemDispute","bytes":reference["bytes"],
        "digest":reference["id"]});
    let bytes = fixture.mismatch.len() as u64;
    assert_eq!(item_proof_files(&fixture.launcher), 0);
    for ((files, limit), refused) in [
        ((1, u64::MAX), true),
        ((2, 2 * bytes - 1), true),
        ((2, 2 * bytes), false),
        ((2, 2 * bytes), false),
    ] {
        fixture
            .admission
            .update(|_, node| node.7.publisher_mut().limit_item_proofs(files, limit))
            .unwrap();
        let import = fixture.job("jobs/import", input.clone()).await;
        Imports::run_queued(&fixture.admission);
        let status = fixture.status(&import).await;
        if refused {
            assert_failed(&status, "limit-exceeded");
            assert_eq!(item_proof_files(&fixture.launcher), 0, "{files} {limit}");
        } else {
            assert_eq!(status["data"]["state"], "complete", "{status}");
            assert_eq!(item_proof_files(&fixture.launcher), 2);
        }
    }
}

/// Once stop is accepted, kind-70 Find and Get
/// for an acknowledged dispute answer absent, like every other served kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_node_serves_no_dispute() {
    let fixture = Disputed::open(false).await;
    fixture.unacknowledged_transport();
    let proof = fixture.publish();
    fixture
        .job("chain/relay-dispute", json!({ "proof": proof }))
        .await;
    assert!(item_disputes::run_next(&fixture.admission));
    assert_eq!(fixture.upheld(), Some(true));
    let mismatch = fixture.mismatch;
    let id = fixture
        .admission
        .update(|_, node| node.16.test_relayed(mismatch))
        .unwrap();
    let route = fixture.hello.route;
    let at = location(mismatch);
    let find = Find {
        request: 1,
        kind: DISPUTE,
        anchor: at.block,
        key: [0; 32],
        index: at.index,
    };
    let found = |node: &Node| {
        let Control::Found { item, .. } = serve::dispute_find(node, route, find) else {
            panic!("expected a Found answer");
        };
        item
    };
    let inv = fixture
        .admission
        .update(|_, node| found(node))
        .unwrap()
        .expect("the acknowledged dispute is advertised");
    assert_eq!(inv.id, id);
    let get = Get::from_inventory(2, inv, 0).unwrap();
    let answers = || {
        fixture
            .admission
            .update(|_, node| {
                let copy = serve::dispute_copy(node, route, get).and_then(|data| data.content);
                (found(node).map(|inv| inv.id), copy.is_some())
            })
            .unwrap()
    };
    assert_eq!(answers(), (Some(id), true));
    fixture
        .admission
        .update(|_, node| {
            node.6.accept();
        })
        .unwrap();
    assert_eq!(answers(), (None, false));
}

fn holds_checkpoint(admission: &Admission<Node>) -> bool {
    admission
        .update(|_, node| node.21.holds_checkpoint())
        .unwrap()
}

/// One worker step processes every relay
/// still queued before it may replace an excluded tip, then asks the
/// transport for each in turn. A verify job queued between two
/// relays waits for the next step. The hold ends with that step.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_adjudicates_every_queued_relay_first() {
    let fixture = Disputed::open(false).await;
    fixture.unacknowledged_transport();
    let proof = fixture.publish();
    let relay = json!({ "proof": proof });
    let first = fixture.job("chain/relay-dispute", relay.clone()).await;
    let verify = fixture.job("verify/dispute", relay.clone()).await;
    let second = fixture.job("chain/relay-dispute", relay).await;
    assert!(holds_checkpoint(&fixture.admission));

    assert!(item_disputes::run_next(&fixture.admission));
    assert_eq!(fixture.upheld(), Some(true));
    for relay in [&first, &second] {
        assert_failed(&fixture.status(relay).await, "unavailable");
    }
    assert!(!holds_checkpoint(&fixture.admission));
    let waiting = fixture.status(&verify).await;
    assert_eq!(waiting["data"]["state"], "queued", "{waiting}");

    assert!(item_disputes::run_next(&fixture.admission));
    let verified = fixture.status(&verify).await;
    assert_eq!(verified["data"]["state"], "complete", "{verified}");
    assert!(!item_disputes::run_next(&fixture.admission));
}

/// A daemon without a sidecar still accepts
/// a relay. Its proof is processed on the node before the hold ends, and
/// only the transport step reports `unavailable`, so no path can pin the
/// target while the proof waits unprocessed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_without_a_sidecar_is_adjudicated_first() {
    let fixture = Disputed::open(false).await;
    let proof = fixture.publish();
    let relay = fixture
        .job("chain/relay-dispute", json!({ "proof": proof }))
        .await;
    assert!(holds_checkpoint(&fixture.admission));
    assert_eq!(fixture.upheld(), None);

    assert!(item_disputes::run_next(&fixture.admission));
    let status = fixture.status(&relay).await;
    assert_eq!(fixture.upheld(), Some(true), "{status}");
    assert_failed(&status, "unavailable");
    assert!(!holds_checkpoint(&fixture.admission));
}

/// The first relay of a batch excludes the selected tip. The next relay
/// checks upgrade readiness against the published state and is adjudicated
/// before the single reselection. Refusing the excluded tip at the readiness
/// read would leave the next relay unjudged and let reselection pin its target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_after_an_excluded_tip_is_adjudicated() {
    let fixture = Disputed::open(false).await;
    fixture.unacknowledged_transport();
    let proof = fixture.publish();
    let parent = fixture.head();
    fixture.select_target();
    let relay = json!({ "proof": proof });
    let first = fixture.job("chain/relay-dispute", relay.clone()).await;
    let second = fixture.job("chain/relay-dispute", relay).await;
    assert_eq!(fixture.upheld(), None);

    assert!(item_disputes::run_next(&fixture.admission));
    assert_eq!(fixture.upheld(), Some(true));
    for relay in [&first, &second] {
        let status = fixture.status(relay).await;
        assert_failed(&status, "unavailable");
        assert_eq!(status["data"]["at"], at_json(parent), "{status}");
    }
    assert_eq!(fixture.head(), parent);
    assert!(!holds_checkpoint(&fixture.admission));
}

/// Reclaiming an ItemDispute job copy
/// returns its item-proof charge. With room for two files an import stages its
/// copy, another principal's proof takes the second file before completion,
/// and completion refuses the evidence copy and reclaims the staged one. A
/// single new proof then fits beside the one file left on disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reclaimed_import_copy_returns_its_charge() {
    let fixture = Disputed::open(true).await;
    let name = "mismatch.nbe";
    fs::write(fixture.launcher.data_path().join(name), fixture.mismatch).unwrap();
    let reference = fixture.reference();
    let input = json!({"path":name,"type":"ItemDispute","bytes":reference["bytes"],
        "digest":reference["id"]});
    let publish = |principal: &str| {
        let mismatch = fixture.mismatch;
        fixture
            .admission
            .update(|_, node| {
                let pin = node.0.read(Select::Head).unwrap();
                node.7
                    .publisher_mut()
                    .publish_item_proof(principal, &pin, mismatch)
                    .map(|_| ())
            })
            .unwrap()
    };
    fixture
        .admission
        .update(|_, node| node.7.publisher_mut().limit_item_proofs(2, u64::MAX))
        .unwrap();
    let import = fixture.job("jobs/import", input).await;
    Imports::run_queued_staged(&fixture.admission, || {
        assert_eq!(item_proof_files(&fixture.launcher), 1);
        assert_eq!(publish("other"), Ok(()));
    });
    assert_failed(&fixture.status(&import).await, "limit-exceeded");
    assert_eq!(item_proof_files(&fixture.launcher), 1);

    assert_eq!(publish("third"), Ok(()));
    assert_eq!(item_proof_files(&fixture.launcher), 2);
}
