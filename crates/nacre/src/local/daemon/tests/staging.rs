//! A staged block's private check scores with the
//! admission lock released, so the node keeps answering while it scores.
//! The scorer is held at its first call, like a slow backend, for the
//! producer's own staging and for a follower's verification of the same
//! scored block. Each test fails if that scoring runs under the lock.

use std::{
    num::NonZeroUsize,
    sync::mpsc,
    time::{Duration, Instant},
};

use nacre_codec::{Encode, Hash};
use nacre_order::node::{BlockInput, Select};
use nacre_p2p::{Get, Locate, Route, SidecarMessage};
use nacre_replay::Stage;

use super::*;
use crate::{
    local::{follow, miner, serve::Owner},
    mining::host::{Mined, stage_found},
    proofs::sync,
};

const OPERATIONS: &[&str] = &["node/status"];
/// The trace's first scored block, an accepted landing with a panel.
const SCORED: u64 = 18;
/// Until the held scorer is reached: replay of the scored block comes first.
const REACH: Duration = Duration::from_secs(600);
/// A status reply while the scorer is held.
const ANSWER: Duration = Duration::from_secs(30);
/// Until staging finishes once the scorer goes on.
const FINISH: Duration = Duration::from_secs(1_800);

fn trace_input(height: u64) -> (Hash, BlockInput) {
    let traces = trial_archive::traces();
    let stage = Stage::MainOne;
    let block = traces.block(stage, height).unwrap();
    let bytes = |kind, id| traces.get(stage, kind, &id).unwrap().wire().to_vec();
    let payloads = block.summary["inputs"]["payloads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| {
            let id = nacre_replay::parse_hash(id.as_str().unwrap()).unwrap();
            (id, bytes("EditPayload", id))
        })
        .collect();
    let input = BlockInput {
        header: bytes("BlockHeader", block.id),
        body: bytes("BlockBody", block.body),
        payloads,
    };
    (block.id, input)
}

/// A node with the trace published through `last`.
pub(super) fn published(last: u64) -> (TempTree, Launcher) {
    let (tree, launcher) = fixture();
    let path = launcher.data_path().to_owned();
    copy_tokenizer(&path);
    let data = launcher.root(RootKind::Data).unwrap();
    let (definition, ..) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&definition.genesis);
    let at = trial_archive::publish(&path, &bundle, Stage::MainOne, 1..=last);
    assert_eq!(at.height, last);
    (tree, launcher)
}

/// Hold the node's next scoring call. Returns once it is reached.
async fn held(
    admission: &Arc<Admission<Node>>,
    run: impl FnOnce() + Send + 'static,
) -> (mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
    let (scoring, resume) = admission
        .update(|_, node| node.0.hold_next_score())
        .unwrap();
    let started = Instant::now();
    let mut worker = tokio::task::spawn_blocking(run);
    let reached = tokio::task::spawn_blocking(move || scoring.recv_timeout(REACH));
    tokio::select! {
        reached = reached => {
            if reached.unwrap().is_err() {
                drop(resume);
                let _ = tokio::time::timeout(FINISH, worker).await;
                panic!("staging never reached the private check's scorer");
            }
        }
        finished = &mut worker => {
            panic!("staging ended before its private check scored: {finished:?}");
        }
    }
    eprintln!("scorer reached after {:?}", started.elapsed());
    (resume, worker)
}

/// `node/status` while the scorer is held, then let it go on. The request
/// runs on its own thread and runtime: a reply that waits on the admission
/// lock blocks only that thread, so the deadline still fires.
async fn status_while_held(
    admission: &Arc<Admission<Node>>,
    handle: &str,
    resume: mpsc::Sender<()>,
) -> serde_json::Value {
    let node = Arc::clone(admission);
    let handle = handle.to_owned();
    let (answer, answered) = mpsc::channel();
    let asked = Instant::now();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let status = runtime.block_on(request(&node, "/v1/node/status", &handle, b"{}"));
        let _ = answer.send((status, asked.elapsed()));
    });
    let status = tokio::task::spawn_blocking(move || answered.recv_timeout(ANSWER))
        .await
        .unwrap();
    // Release the scorer before any assertion, so a failure cannot hang.
    resume.send(()).unwrap();
    let (status, answered) =
        status.expect("node/status answered while the private check was scoring");
    eprintln!("node/status answered in {answered:?} with the scorer held");
    status
}

/// Wait for the staging worker once the scorer goes on.
async fn finished(worker: tokio::task::JoinHandle<()>) {
    let released = Instant::now();
    tokio::time::timeout(FINISH, worker).await.unwrap().unwrap();
    eprintln!(
        "staging finished {:?} after the scorer went on",
        released.elapsed()
    );
}

fn assert_head(status: &serde_json::Value, height: u64) {
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(
        status["data"]["head"]["height"],
        height.to_string(),
        "{status}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn producer_staging_answers_status_while_the_private_check_scores() {
    let (_tree, launcher) = published(SCORED - 1);
    let admission = Arc::new(super::stop::daemon(&launcher, OPERATIONS));
    let handle = super::stop::attach(&admission, &launcher, OPERATIONS).await;
    let payout = [0x73; 32];
    private::replace(
        launcher.config(),
        miner::CONFIG,
        json!({
            "version": 1,
            "payout": blake3::Hash::from_bytes(payout).to_hex().as_str(),
            "isolated": true,
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let (miner, _halt) = miner::start(
        &admission,
        miner::MiningConfig {
            payout,
            grant: None,
            isolated: false,
        }
        .check(launcher.config())
        .unwrap(),
        NonZeroUsize::MIN,
        &[0; 32],
    )
    .unwrap();
    let (id, input) = trace_input(SCORED);
    let (sent, mined) = mpsc::channel();
    // The miner's own staging of a found scored block, as `mining run`
    // stages it after the nonce search.
    let (resume, worker) = held(&admission, move || {
        let staged = stage_found(miner.host(), &[], None, |_| Ok(Some(input)));
        sent.send(staged).unwrap();
    })
    .await;
    let status = status_while_held(&admission, &handle, resume).await;
    assert_head(&status, SCORED - 1);

    finished(worker).await;
    let Ok(Mined::Staged(at)) = mined.recv().unwrap() else {
        panic!("the scored block was not staged as the head");
    };
    assert_eq!((at.height, at.block_id), (SCORED, id));
    let status = request(&admission, "/v1/node/status", &handle, b"{}").await;
    assert_head(&status, SCORED);
}

/// The training host's foreground producer stages its
/// found block in the same two passes. `node/status` answers while the
/// block's private check scores, and the block is then the head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_staging_answers_status_while_the_private_check_scores() {
    let (_tree, launcher) = published(SCORED - 1);
    let admission = Arc::new(super::stop::daemon(&launcher, OPERATIONS));
    let handle = super::stop::attach(&admission, &launcher, OPERATIONS).await;
    let parent = admission
        .update(|_, node| node.0.read(Select::Head).unwrap().snapshot())
        .unwrap();
    let (id, input) = trace_input(SCORED);
    let (sent, published) = mpsc::channel();
    let owner = Arc::clone(&admission);
    let (resume, worker) = held(&admission, move || {
        let staged = crate::local::training_host::publish(&owner, input, parent, &[], &|| false);
        sent.send(staged).unwrap();
    })
    .await;
    let status = status_while_held(&admission, &handle, resume).await;
    assert_head(&status, SCORED - 1);

    finished(worker).await;
    assert_eq!(published.recv().unwrap(), Ok(()));
    let head = admission
        .update(|_, node| node.0.read(Select::Head).unwrap().at())
        .unwrap();
    assert_eq!((head.height, head.block_id), (SCORED, id));
    let status = request(&admission, "/v1/node/status", &handle, b"{}").await;
    assert_head(&status, SCORED);
}

/// The producer's serving owner as the follower's only peer.
pub(super) struct Served {
    pub(super) owner: Owner,
    pub(super) node: Node,
    pub(super) route: Route,
    pub(super) key: Hash,
    pub(super) asking: Hash,
}

impl sync::Wire for Served {
    fn generation(&self) -> u64 {
        1
    }

    fn locate(&mut self, _: sync::Peer, query: &Locate) -> Result<SidecarMessage, sync::Error> {
        let packet = self
            .owner
            .locate(&self.node, query)
            .ok_or(sync::Error::Missing)?;
        Ok(SidecarMessage::ReceiveControl {
            route: self.route,
            peer: self.key,
            packet,
        })
    }

    fn fetch(&mut self, _: sync::Peer, get: Get) -> Result<SidecarMessage, sync::Error> {
        let data = self.owner.get(&self.node, self.asking, 1, get);
        Ok(SidecarMessage::FetchResult {
            route: self.route,
            peer: self.key,
            data,
        })
    }

    fn invalid_copy(&mut self, _: sync::Peer) {
        panic!("the producer served an invalid copy");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follower_verification_answers_status_while_the_private_check_scores() {
    let (_producer_tree, producer) = published(SCORED);
    let (_tree, launcher) = published(SCORED - 1);
    let admission = Arc::new(super::stop::daemon(&launcher, OPERATIONS));
    // The last status follows the CPU check of the scored block, about ten
    // minutes on a slow host: take the longest handle the daemon issues.
    let handle = super::harness::attach_for(
        &admission,
        &launcher,
        OPERATIONS,
        crate::local::manifest::schema::SESSION_SECONDS,
    )
    .await;
    let (producer, _lock) = open(
        &producer,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let produced = producer.0.read(Select::Head).unwrap().at();
    let (id, _) = trace_input(SCORED);
    assert_eq!((produced.height, produced.block_id), (SCORED, id));
    let genesis = producer.0.read(Select::Height(0)).unwrap().at().block_id;
    let hello = checked_domain(produced, genesis, nacre_p2p::DataProtocol::Origin, &[]).unwrap();
    let mut wire = Served {
        owner: Owner::new(hello.route),
        node: producer,
        route: hello.route,
        key: [0x71; 32],
        asking: [0x72; 32],
    };
    let follower = Arc::clone(&admission);
    let storage = launcher.data_path().to_owned();
    let (sent, round) = mpsc::channel();
    // The follow worker's round: discovery, then the candidate's check.
    let (resume, worker) = held(&admission, move || {
        let remote = hello.encode_to_vec();
        let progressed =
            follow::test_round(&follower, &storage, hello, (wire.key, &remote), &mut wire);
        sent.send(progressed).unwrap();
    })
    .await;
    let status = status_while_held(&admission, &handle, resume).await;
    assert_head(&status, SCORED - 1);

    finished(worker).await;
    assert_eq!(round.recv().unwrap(), Ok(true));
    let head = admission
        .update(|_, node| node.0.read(Select::Head).unwrap().at())
        .unwrap();
    assert_eq!(head, produced);
    let status = request(&admission, "/v1/node/status", &handle, b"{}").await;
    assert_head(&status, SCORED);
}
