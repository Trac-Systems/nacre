use super::*;
use crate::local::roots::tests::TestTree;
use nacre_codec::{Hash, HashContext, Network, h};
use nacre_exam::{Fixture, ObjectKey};
use nacre_model::Profile;
use nacre_order::Rejection;
use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};
use std::{path::Path, sync::OnceLock};

#[derive(Clone, Copy)]
struct Source;

type Node = Coordinator<Source, Fixture>;

fn objects() -> &'static TraceFile {
    static OBJECTS: OnceLock<TraceFile> = OnceLock::new();
    OBJECTS.get_or_init(|| fixture_genesis_objects(repository()).unwrap())
}

fn repository() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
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

fn query(codec: &OperationCodec, source: &str, limit: u32, cursor: Option<&str>) -> Value {
    let cursor = cursor.map_or(String::new(), |token| format!(r#", "cursor":"{token}""#));
    input(
        codec,
        &format!(r#"{{"source":{source},"limit":{limit}{cursor}}}"#),
    )
}

const HEAD_SOURCE: &str = r#"{"head":true}"#;

fn blocks(pin: &ReadPin<'_, Fixture>, offset: u64, count: usize) -> Result<Vec<Hash>> {
    (0..=pin.at().height)
        .rev()
        .skip(offset as usize)
        .take(count)
        .map(|height| {
            pin.ancestor(height)
                .map(|at| at.block_id)
                .map_err(|error| branch::read_code(&error))
        })
        .collect()
}

#[test]
fn cursor_rejects_a_different_split_even_on_shared_history() {
    let tree = TestTree::new();
    let mut original = node(&tree.0.join("original"), vec![]);
    let genesis = original.tip().release.block_id;
    let first = original.stage_fixture_payment(genesis, [1; 32]).unwrap();
    let common = original.stage_fixture_payment(first, [1; 32]).unwrap();
    original.follow([]).unwrap();
    let common_at = original.read(Select::Head).unwrap().at();

    let mut split = node(&tree.0.join("split"), vec![rejection(common_at)]);
    for height in 1..=2 {
        let pin = original.read(Select::Height(height)).unwrap();
        split.stage(pin.inputs().unwrap().clone()).unwrap();
    }
    split.follow([]).unwrap();
    assert_eq!(split.read(Select::Head).unwrap().at(), common_at);

    let pager = Pager::new().unwrap();
    let codec = OperationCodec::new("chain/blocks").unwrap();
    let page = |node: &Node, input: &Value| pager.page("alice", &codec, input, node, blocks);
    let first_page = page(&original, &query(&codec, HEAD_SOURCE, 1, None)).unwrap();
    assert_eq!(first_page.items, [common]);
    let next = query(&codec, HEAD_SOURCE, 1, first_page.next_cursor.as_deref());
    assert_eq!(page(&original, &next).unwrap().items, [first]);

    let result = page(&split, &next);
    assert!(
        matches!(result, Err(Code::StaleCursor)),
        "cursor on the other split: {result:?}"
    );
}

#[test]
fn first_page_uses_the_head_resolved_at_admission() {
    let tree = TestTree::new();
    let mut node = node(&tree.0.join("chain"), vec![]);
    let genesis = node.tip().release.block_id;
    let first = node.stage_fixture_payment(genesis, [1; 32]).unwrap();
    node.follow([]).unwrap();
    let pager = Pager::new().unwrap();
    let codec = OperationCodec::new("chain/blocks").unwrap();
    let input = query(&codec, HEAD_SOURCE, 1, None);

    let select = branch::select(input.get("source").unwrap()).unwrap();
    let pin = node.read(select).unwrap();
    let admitted = (pin.snapshot(), pin.at());
    let appended = node.stage_fixture_payment(first, [1; 32]).unwrap();
    node.follow([]).unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, appended);

    let first_page = pager
        .page_admitted(
            "alice",
            &codec,
            &input,
            &node,
            admitted,
            |pin, offset, count| {
                assert_eq!(pin.at(), admitted.1);
                assert_eq!(pin.snapshot(), admitted.0);
                blocks(pin, offset, count)
            },
        )
        .unwrap();
    assert_eq!(first_page.items, [first]);
    let next = query(&codec, HEAD_SOURCE, 1, first_page.next_cursor.as_deref());
    let last = pager.page("alice", &codec, &next, &node, blocks).unwrap();
    assert_eq!(last.items, [genesis]);
    assert!(last.next_cursor.is_none());
}

#[test]
fn continuations_keep_the_snapshot_and_offset_through_an_append() {
    let tree = TestTree::new();
    let mut node = node(&tree.0.join("chain"), vec![]);
    let genesis = node.tip().release.block_id;
    let one = node.stage_fixture_payment(genesis, [1; 32]).unwrap();
    let two = node.stage_fixture_payment(one, [1; 32]).unwrap();
    node.follow([]).unwrap();

    let pager = Pager::new().unwrap();
    let codec = OperationCodec::new("chain/blocks").unwrap();
    let page = |node: &Node, input: &Value| pager.page("alice", &codec, input, node, blocks);
    let first = page(&node, &query(&codec, HEAD_SOURCE, 1, None)).unwrap();
    assert_eq!(first.items, [two]);
    let next = query(&codec, HEAD_SOURCE, 1, first.next_cursor.as_deref());
    let height_one = r#"{"height":"1"}"#;
    let historical = page(&node, &query(&codec, height_one, 1, None)).unwrap();
    assert_eq!(historical.items, [one]);
    let historical_next = query(&codec, height_one, 1, historical.next_cursor.as_deref());

    node.stage_fixture_payment(two, [1; 32]).unwrap();
    node.follow([]).unwrap();
    let second = page(&node, &next).unwrap();
    assert_eq!(second.items, [one]);
    let last = query(
        &codec,
        r#"{"height":"2"}"#,
        100,
        second.next_cursor.as_deref(),
    );
    let end = page(&node, &last).unwrap();
    assert_eq!(end.items, [genesis]);
    assert!(end.next_cursor.is_none());
    assert_eq!(page(&node, &historical_next).unwrap().items, [genesis]);

    let mut replacement = one;
    for _ in 2..=4 {
        replacement = node.stage_fixture_payment(replacement, [2; 32]).unwrap();
    }
    node.follow([]).unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, replacement);
    assert_eq!(node.read(Select::Height(1)).unwrap().at().block_id, one);
    for request in [&next, &last, &historical_next] {
        assert!(matches!(page(&node, request), Err(Code::StaleCursor)));
    }
}
