//! What other readers take from a founding network: the startup preflight
//! of a fresh founding root, and real BlockHeader 8 and BlockBody 8 frames
//! from the founding producer, each staged and followed by the node that
//! produced it: an empty block, a block with one SignedTx 3, a Commitment 8
//! registration, the trial's Draw 3, a landing with its 1552 rows, the
//! Ancestry over them, and (from the roster tests) a standalone repair and
//! coverage pages with their supplements. With `NACRE_TEST_BARE` the sidecar
//! readers (`sidecar/test/founding-blocks.test.js`) check the same frames.
//! `NACRE_FOUNDING_FRAMES` keeps a copy of each corpus.

use super::founding_network::{
    FoundingNet, PledgedEdit, founding_table, open, produce, signed_tx3, transfer,
};
use super::*;
use crate::{BlockVersion, wire::founding::EMPTY_BODY};
use serde_json::{Value, json};

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One produced block for the sidecar readers: its frames, the SignedTx
/// records its body lists and every detached copy its input carries.
pub(super) fn block_frame(kind: &str, input: &BlockInput, transactions: &[Vec<u8>]) -> Value {
    let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
    assert_eq!(envelope.version(), BlockVersion::Founding);
    let header = envelope.fields();
    json!({
        "kind": kind,
        "height": header.height,
        "network": header.network,
        "fork": header.fork,
        "id": hex(&envelope.id()),
        "header": hex(&input.header),
        "body": hex(&input.body),
        "transactions": transactions.iter().map(|tx| hex(tx)).collect::<Vec<_>>(),
        "payloads": input
            .payloads
            .iter()
            .map(|(id, raw)| json!({"id": hex(id), "raw": hex(raw)}))
            .collect::<Vec<_>>(),
    })
}

/// The Ancestry page from `ancestor` through the head of `node`.
pub(super) fn ancestry_frame(node: &super::founding_network::FoundingNode, ancestor: u64) -> Value {
    let head = node.read(Select::Head).unwrap();
    let at = head.ancestor(ancestor).unwrap();
    json!({"ancestor": hex(&at.block_id), "bytes": hex(&head.ancestry_page(at).unwrap())})
}

/// Check `corpus` with the sidecar readers under the pinned Bare runtime.
/// `NACRE_FOUNDING_FRAMES=<path>` keeps a copy as `<path>` for the block
/// corpus and `<path>.<name>` for the others.
pub(super) fn sidecar_readers(name: &str, corpus: &Value) {
    let corpus = serde_json::to_vec(corpus).unwrap();
    if let Some(path) = std::env::var_os("NACRE_FOUNDING_FRAMES") {
        let mut path = std::path::PathBuf::from(path);
        if name != "blocks" {
            path.as_mut_os_string().push(format!(".{name}"));
        }
        std::fs::write(path, &corpus).unwrap();
    }
    let Some(bare) = std::env::var_os("NACRE_TEST_BARE") else {
        println!("NACRE_TEST_BARE unset: the sidecar readers did not run on {name}");
        return;
    };
    let file = Temp::new();
    std::fs::create_dir(&file.0).unwrap();
    let path = file.0.join(format!("founding-{name}.json"));
    std::fs::write(&path, &corpus).unwrap();
    let sidecar = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar");
    let output = std::process::Command::new(bare)
        .current_dir(&sidecar)
        .arg("test/founding-blocks.test.js")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "sidecar readers on {name}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    print!("{}", String::from_utf8_lossy(&output.stdout));
}

/// A fresh root's startup preflight walks the founding catalog from its
/// Pool 4 root with the node's own inputs as the source and finds it
/// complete; an unreachable object is missing data.
#[test]
fn founding_preflight_walks_the_pool_4_catalog() {
    let table = founding_table();
    let (bundle, mut source) = super::founding_network::founding_bundle(&table);
    let capacity = CapacityFixture {
        disk: Some(u128::MAX),
        memory: Some(u128::MAX),
    };
    let dir = Temp::new();
    std::fs::create_dir(&dir.0).unwrap();
    let report = capacity::preflight_local_with_catalog(
        &dir.0,
        &bundle.genesis,
        &table,
        &capacity,
        &mut source,
    )
    .unwrap();
    assert!(report.inventory_complete);
    report.admit().unwrap();

    struct WithoutPool(super::founding_network::FoundingSource, Hash);
    impl CatalogSource for WithoutPool {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            if key.id == self.1 {
                return Ok(None);
            }
            self.0.fetch(key, max)
        }
    }
    let mut missing = WithoutPool(source, bundle.genesis.pool);
    assert!(matches!(
        capacity::preflight_local_with_catalog(
            &dir.0,
            &bundle.genesis,
            &table,
            &capacity,
            &mut missing,
        ),
        Err(Failure::Pending)
    ));
}

#[test]
fn founding_frames_for_the_sidecar_readers() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let table = founding_table();
    let dir = Temp::new();
    let mut node = open(&dir, &table);
    let genesis = node.tip().release.block_id;
    let mut frames = Vec::new();
    for height in 1..=2u64 {
        let transactions = if height == 2 {
            let transfer = transfer([11; 32], 1_000_000);
            vec![signed_tx3(&node, 0, 80, 500_000, &[&transfer])]
        } else {
            Vec::new()
        };
        let (input, outcome) = produce(&node, [0x73; 32], &transactions);
        assert_eq!(outcome.included.len(), transactions.len());
        let id = node.stage(input.clone()).unwrap();
        node.follow([]).unwrap();
        assert_eq!(node.tip().release.block_id, id);
        let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
        assert_eq!(envelope.version(), BlockVersion::Founding);
        assert_eq!(envelope.id(), id);
        let header = envelope.fields();
        assert_eq!(header.package_bytes, input.body.len() as u64);
        assert_eq!(header.body_id, h(HashContext::BlockBody, &input.body));
        assert_eq!(input.body[..2], [8, 0]);
        let kind = if transactions.is_empty() {
            assert_eq!(input.body, EMPTY_BODY);
            "empty"
        } else {
            "transaction"
        };
        frames.push(block_frame(kind, &input, &transactions));
    }
    // The Ancestry over both headers ends in the founding head.
    let ancestry = ancestry_frame(&node, 0);
    sidecar_readers(
        "blocks",
        &json!({"genesis": hex(&genesis), "blocks": frames, "ancestry": [ancestry]}),
    );
}

/// A Commitment 8 registration, the trial's Draw 3 and the landing that
/// accepts the edit with its 1552 rows and Reveal 8 opening, from the
/// founding producer and staged on both nodes, with the Ancestry from
/// genesis through the landing.
#[test]
fn founding_landing_frames_for_the_sidecar_readers() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let mut chain = FoundingNet::new();
    chain.advance(&[]);
    let edit = PledgedEdit::new(&chain.a);
    let (registration, registered) =
        super::founding_network::produce_registering(&chain.a, &[&edit.signed], &[]);
    assert_eq!(registered, [edit.id]);
    chain.stage(registration.clone());
    let inputs = chain.landing(&edit);
    assert_eq!(h(HashContext::ExamItems, &inputs.draw_bytes), inputs.draw);
    assert_eq!(
        inputs.draw_bytes.len(),
        nacre_codec::exam::SAFETY_DRAW_BYTES
    );
    let landed = chain.land(&edit, &inputs);
    let landing = chain.a.retained_input(landed.block).unwrap();
    assert_eq!(landing.payloads.len(), 1);
    let ancestry = ancestry_frame(&chain.a, 0);
    sidecar_readers(
        "landing",
        &json!({
            "genesis": hex(&chain.genesis),
            "blocks": [
                block_frame("registration", &registration, &[]),
                block_frame("landing", &landing, &[]),
            ],
            "draws": [{"id": hex(&inputs.draw), "bytes": hex(&inputs.draw_bytes)}],
            "ancestry": [ancestry],
        }),
    );
}

/// A page supplement that adds three Chunk records to the zero tiny parent:
/// the target Manifest, then the records in increasing digest order.
fn chunked_supplement() -> (nacre_store::Manifest, crate::node::coverage::Page, Vec<u8>) {
    use nacre_store::{Chunk, Manifest, zero_hash};
    let parent = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
    let mut chunks = Vec::new();
    let target = Manifest::build(nacre_model::Config::nacre_tiny(), |_, geometry, j| {
        let elements = geometry.chunk_elements(j)?;
        if j != 0 || chunks.len() == 3 {
            return zero_hash(elements);
        }
        let value = (chunks.len() as f32 + 1.0).to_bits().to_le_bytes();
        let chunk = Chunk::new(value.repeat(elements))?;
        let digest = chunk.digest();
        chunks.push(chunk);
        Ok(digest)
    })
    .unwrap();
    chunks.sort_by_key(Chunk::digest);
    let (supplement, page) = crate::node::coverage::encode_supplement(&target, &chunks).unwrap();
    (parent, page, supplement)
}

/// A follower rebuilds a page supplement from the Manifest and Chunk owner
/// copies the serving locator finds in a retained input, against its parent
/// model. A missing or wrong copy is pending, a page that does not describe
/// its supplement is invalid and a supplement beyond the budget is a
/// staging shortage. The sidecar checks the same owner copies.
#[test]
fn page_supplement_rebuilds_from_manifest_and_chunk_copies() {
    use crate::node::coverage::{Page, assemble_supplement, supplement_copies};
    use std::collections::HashMap;
    let (parent, page, supplement) = chunked_supplement();
    assert_eq!(page.chunk_count, 3);
    let mut body = EMPTY_BODY.to_vec();
    *body.last_mut().unwrap() = 1;
    page.encode(&mut body);
    let input = BlockInput {
        header: Vec::new(),
        body: body.clone(),
        payloads: BTreeMap::from([(page.model, supplement.clone())]),
    };
    let (found, copies) = supplement_copies(&input).unwrap();
    assert_eq!(found, page);
    assert_eq!(copies.len(), 4);
    assert_eq!(
        (copies[0].context, copies[0].id, copies[0].range.clone()),
        (
            HashContext::Manifest,
            page.model,
            0..page.manifest_bytes as usize
        )
    );
    let owners: HashMap<(HashContext, Hash), Vec<u8>> = copies
        .iter()
        .map(|copy| {
            (
                (copy.context, copy.id),
                supplement[copy.range.clone()].to_vec(),
            )
        })
        .collect();
    let rebuild = |owners: &HashMap<(HashContext, Hash), Vec<u8>>, page: &Page, budget: u64| {
        assemble_supplement(page, &parent, budget, |context, id, limit| {
            let raw = owners.get(&(context, id)).ok_or(Failure::Pending)?;
            if raw.len() as u64 > limit {
                return Err(Failure::Pending);
            }
            Ok(raw.clone())
        })
    };
    assert_eq!(rebuild(&owners, &page, u64::MAX).unwrap(), supplement);
    assert_eq!(
        rebuild(&owners, &page, page.supplement_bytes().unwrap()).unwrap(),
        supplement
    );
    assert!(matches!(
        rebuild(&owners, &page, page.supplement_bytes().unwrap() - 1),
        Err(Failure::StagingCapacity(_))
    ));
    for copy in &copies {
        let mut missing = owners.clone();
        let raw = missing.remove(&(copy.context, copy.id)).unwrap();
        assert!(matches!(
            rebuild(&missing, &page, u64::MAX),
            Err(Failure::Pending)
        ));
        // Only the raw field enters a chunk digest: a changed field or an
        // unreadable record under the same ID is a bad copy.
        if copy.context == HashContext::Chunk {
            for offset in [0, raw.len() - 1] {
                let mut wrong = owners.clone();
                let mut bytes = raw.clone();
                bytes[offset] ^= 1;
                wrong.insert((copy.context, copy.id), bytes);
                assert!(matches!(
                    rebuild(&wrong, &page, u64::MAX),
                    Err(Failure::Pending)
                ));
            }
        }
    }
    for (wrong, reason) in [
        (
            Page {
                chunk_count: 2,
                ..page
            },
            "page chunk count",
        ),
        (
            Page {
                manifest_bytes: page.manifest_bytes + 1,
                chunk_bytes: page.chunk_bytes - 1,
                ..page
            },
            "page supplement length",
        ),
        (
            Page {
                chunk_bytes: page.chunk_bytes + 4,
                ..page
            },
            "page supplement length",
        ),
    ] {
        assert!(
            matches!(rebuild(&owners, &wrong, u64::MAX), Err(Failure::Invalid(r)) if r == reason),
            "{reason}"
        );
    }
    // Only a founding body that ends with the page and keeps its supplement
    // under the page model has supplement copies.
    let mut other = input.clone();
    other.body[0] = 7;
    assert!(supplement_copies(&other).is_none());
    let mut other = input.clone();
    let moved = other.payloads.remove(&page.model).unwrap();
    other.payloads.insert([0; 32], moved);
    assert!(supplement_copies(&other).is_none());
    let mut other = input.clone();
    *other.body.last_mut().unwrap() ^= 1;
    assert!(supplement_copies(&other).is_none());
    let mut other = input.clone();
    other.body = EMPTY_BODY.to_vec();
    assert!(supplement_copies(&other).is_none());

    sidecar_readers(
        "supplement",
        &json!({
            "genesis": hex(&[0x47; 32]),
            "supplements": [{
                "network": 4,
                "fork": 0,
                "model": hex(&page.model),
                "manifest_bytes": page.manifest_bytes,
                "chunk_count": page.chunk_count,
                "chunk_bytes": page.chunk_bytes,
                "bytes": hex(&supplement),
            }],
        }),
    );
}
