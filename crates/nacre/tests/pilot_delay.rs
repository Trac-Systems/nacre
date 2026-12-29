#[path = "pilot_search/scratch.rs"]
mod scratch;
use scratch::Scratch;

#[path = "../src/mining.rs"]
mod mining;

use std::{path::Path, sync::OnceLock};

use mining::{DelayJob, DelayQueue};
use nacre_codec::{Encode, Error, Hash, HashContext, Network, h};
use nacre_exam::{CatalogSource, Fixture, ObjectKey};
use nacre_model::Profile;
use nacre_order::{
    DelayProof, DrawInput, OrderParameters, Rejection, TrialProof,
    node::{At, Coordinator, Failure, Select},
};
use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};

#[derive(Clone, Copy)]
struct Source;

type Node = Coordinator<Source, Fixture>;

fn repository() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn objects() -> &'static TraceFile {
    static OBJECTS: OnceLock<TraceFile> = OnceLock::new();
    OBJECTS.get_or_init(|| fixture_genesis_objects(repository()).unwrap())
}

impl CatalogSource for Source {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(objects().get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    }
}

fn node(path: &Path, splits: Vec<Rejection>) -> Node {
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let documents = live_documents(repository()).unwrap();
    let object = |kind, summary| {
        let id = parse_hash(objects().summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects().get(kind, &id).unwrap().wire()
    };
    let pool =
        PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap();
    let bundle = GenesisBundle::build(
        Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &documents,
        &table,
        pool,
    )
    .unwrap();
    Coordinator::fixture(path, &bundle.genesis, &table, Source, splits).unwrap()
}

fn append(node: &mut Node) -> Hash {
    let parent = node.read(Select::Head).unwrap().at().block_id;
    let id = node.stage_fixture_payment(parent, [1; 32]).unwrap();
    node.follow([]).unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, id);
    id
}

fn rejection(parent: At) -> Rejection {
    let activation = parent.height + 1;
    let proposal = [1; 32];
    let mut raw = vec![1, 0];
    parent.network.encode(&mut raw);
    parent.fork.encode(&mut raw);
    activation.encode(&mut raw);
    proposal.encode(&mut raw);
    0u32.encode(&mut raw);
    Rejection {
        activation,
        parent: parent.block_id,
        proposal,
        artifact: None,
        digest: h(HashContext::ForkId, &raw),
    }
}

fn direct(node: &Node, start: u64, draw_height: u64) -> TrialProof {
    let anchor = node.read(Select::Height(start - 1)).unwrap();
    let draw = node.read(Select::Height(draw_height)).unwrap().at();
    let parameters = OrderParameters::from_table(anchor.parameters()).unwrap();
    let (delay, seed) = DelayProof::generate(
        &DrawInput {
            network: draw.network,
            fork: draw.fork,
            s: draw_height,
            block_id: draw.block_id,
        },
        &parameters,
    )
    .unwrap();
    TrialProof {
        anchor: anchor.at().block_id,
        start,
        trial: 0,
        draw_height,
        draw_block: draw.block_id,
        seed: seed.hash(),
        delay,
    }
}

fn complete(queue: &mut DelayQueue, node: &Node, job: &DelayJob) {
    queue.complete(node, job, job.generate().unwrap()).unwrap();
}

fn check_split(main: &Node, path: &Path, known: &mut DelayQueue, foreign: &DelayJob) {
    let parent = main.read(Select::Height(7)).unwrap().at();
    let mut split = node(path, vec![rejection(parent)]);
    let proof = foreign.generate().unwrap();
    for height in 1..=7 {
        split
            .stage(
                main.read(Select::Height(height))
                    .unwrap()
                    .inputs()
                    .unwrap()
                    .clone(),
            )
            .unwrap();
        if height == 4 {
            split.follow([]).unwrap();
            let pin = split.read(Select::Head).unwrap();
            assert_eq!(pin.at().height, 4);
            assert_eq!(pin.trial(foreign.start()).unwrap().heights.s, 5);
            assert!(matches!(
                known.complete(&split, foreign, proof.clone()),
                Err(Failure::NotFound)
            ));
        }
    }
    split.follow([]).unwrap();
    assert_eq!(split.read(Select::Head).unwrap().at(), parent);
    assert!(matches!(
        known.complete(&split, foreign, proof),
        Err(Failure::WrongBranch)
    ));
}

#[test]
fn pilot_miner_delay_checked_starts() {
    let scratch = Scratch::new();
    let path = scratch.0.join("main");
    let mut main = node(&path, vec![]);
    let mut queue = DelayQueue::default();
    for _ in 1..=4 {
        append(&mut main);
        assert!(queue.refresh(&main).unwrap().is_empty());
    }
    let four = main.read(Select::Head).unwrap().at().block_id;
    let five = main.stage_fixture_payment(four, [1; 32]).unwrap();
    assert!(
        queue.refresh(&main).unwrap().is_empty(),
        "unpublished draw block"
    );
    main.follow([]).unwrap();
    assert_eq!(main.read(Select::Head).unwrap().at().block_id, five);
    let [first]: [DelayJob; 1] = queue.refresh(&main).unwrap().try_into().unwrap();
    assert_eq!(first.start(), 1);
    assert!(queue.refresh(&main).unwrap().is_empty());

    let proof = first.generate().unwrap();
    let mut ends = proof.ends().to_vec();
    ends.last_mut().unwrap()[0] ^= 1;
    let parameters =
        OrderParameters::from_table(main.read(Select::Height(0)).unwrap().parameters()).unwrap();
    let changed = DelayProof::new(ends, &parameters).unwrap();
    assert!(matches!(
        queue.complete(&main, &first, changed),
        Err(Failure::Encoding(Error::InvalidValue("delay segment end")))
    ));
    queue.complete(&main, &first, proof).unwrap();
    assert!(queue.eligible(&main, 1).unwrap().is_none(), "start 1 at 5");

    append(&mut main);
    let [second]: [DelayJob; 1] = queue.refresh(&main).unwrap().try_into().unwrap();
    assert_eq!(second.start(), 2);
    assert_eq!(queue.active_jobs(), 2);
    complete(&mut queue, &main, &second);
    assert!(queue.eligible(&main, 1).unwrap().is_none(), "start 1 at 6");
    assert!(queue.eligible(&main, 2).unwrap().is_none(), "start 2 at 6");

    append(&mut main);
    assert_eq!(queue.refresh(&main).unwrap()[0].start(), 3);
    let first_result = queue.eligible(&main, 1).unwrap().unwrap().clone();
    assert_eq!(first_result, direct(&main, 1, 5));
    assert!(queue.eligible(&main, 2).unwrap().is_none(), "start 2 at 7");
    let eight = append(&mut main);
    assert_eq!(queue.refresh(&main).unwrap()[0].start(), 4);
    let second_result = queue.eligible(&main, 2).unwrap().unwrap().clone();
    assert_eq!(second_result, direct(&main, 2, 6));
    drop(queue);
    drop(main);

    let mut main = node(&path, vec![]);
    assert_eq!(main.read(Select::Head).unwrap().at().block_id, eight);
    let mut queue = DelayQueue::default();
    let jobs = queue.refresh(&main).unwrap();
    assert_eq!(
        jobs.iter().map(DelayJob::start).collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );
    for (job, before) in jobs.iter().zip([first_result, second_result]) {
        complete(&mut queue, &main, job);
        let after = queue.eligible(&main, before.start).unwrap().unwrap();
        assert_eq!(after, &before, "rebuilt start {}", before.start);
        assert_eq!(after, &direct(&main, before.start, before.draw_height));
    }
    check_split(&main, &scratch.0.join("split"), &mut queue, &jobs[0]);

    let stale = jobs[0].generate().unwrap();
    let mut replacement = four;
    for _ in 5..=9 {
        replacement = main.stage_fixture_payment(replacement, [2; 32]).unwrap();
    }
    assert_eq!(queue.eligible(&main, 1).unwrap().unwrap().draw_block, five);
    assert_eq!(main.follow([]).unwrap().common_height, 4);
    let pin = main.read(Select::Head).unwrap();
    assert_eq!(pin.at().block_id, replacement);
    assert_ne!(pin.ancestor(5).unwrap().block_id, five);
    assert!(queue.eligible(&main, 1).unwrap().is_none());
    assert!(matches!(
        queue.complete(&main, &jobs[0], stale.clone()),
        Err(Failure::WrongBranch)
    ));
    let jobs = queue.refresh(&main).unwrap();
    assert_eq!(
        jobs.iter().map(DelayJob::start).collect::<Vec<_>>(),
        [1, 2, 3, 4, 5]
    );
    assert!(matches!(
        queue.complete(&main, &jobs[0], stale),
        Err(Failure::Encoding(Error::InvalidValue("delay segment end")))
    ));
    assert!(queue.eligible(&main, 1).unwrap().is_none());
    for job in &jobs[..2] {
        complete(&mut queue, &main, job);
    }
    let first = direct(&main, 1, 5);
    let second = direct(&main, 2, 6);
    assert_eq!(queue.eligible(&main, 1).unwrap(), Some(&first));
    assert_eq!(queue.eligible(&main, 2).unwrap(), Some(&second));

    for height in 10..=19 {
        append(&mut main);
        let jobs = queue.refresh(&main).unwrap();
        assert_eq!(jobs.len(), 1, "new draw at checked height {height}");
        assert_eq!(jobs[0].start(), height - 4);
        let pin = main.read(Select::Head).unwrap();
        let expected = pin
            .trial_starts()
            .filter(|start| start + 4 <= height)
            .count();
        assert_eq!(
            queue.active_jobs(),
            expected,
            "queue at checked height {height}"
        );
        assert_eq!(
            queue.landing(&main, 1).unwrap(),
            (height + 1 == 18).then_some(&first)
        );
        assert_eq!(
            queue.landing(&main, 2).unwrap(),
            (height + 1 == 19).then_some(&second)
        );
        assert_eq!(
            queue.eligible(&main, 1).unwrap(),
            (height < 18).then_some(&first)
        );
        assert_eq!(
            queue.eligible(&main, 2).unwrap(),
            (height < 19).then_some(&second)
        );
    }
}
