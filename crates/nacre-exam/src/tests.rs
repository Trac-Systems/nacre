//! Disposable conformance tests; no fixture content enters a public pool.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::OnceLock,
};

use nacre_codec::{
    BoundedBytes, BoundedString, Decode, Encode, HashContext, List, Network, SortedSet, h,
};
use nacre_order::{DelayProof, DrawInput, OrderParameters, SeedInput};
use nacre_replay::{Stage, Traces, parse_hash};
use nacre_rules::Genesis;
use nacre_text::{GUARD_SUFFIX, OBSERVATION, Tokenizer, VOCAB_SIZE};

use super::*;

const KINDS: [ObjectKind; 7] = [
    ObjectKind::Blob,
    ObjectKind::Source,
    ObjectKind::Document,
    ObjectKind::Problem,
    ObjectKind::Shard,
    ObjectKind::Suites,
    ObjectKind::Pool,
];

fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn traces() -> &'static Traces {
    static TRACES: OnceLock<Traces> = OnceLock::new();
    TRACES.get_or_init(|| Traces::load(repo()).unwrap())
}

#[derive(Clone, Default)]
struct Store {
    records: BTreeMap<ObjectKey, Vec<u8>>,
    admitted: Vec<StagedObject>,
}

impl Store {
    fn trace() -> Self {
        let records = traces()
            .file(Stage::Genesis)
            .records()
            .filter_map(|record| {
                let kind = KINDS
                    .iter()
                    .copied()
                    .find(|kind| kind.name() == record.kind())?;
                Some((ObjectKey::new(kind, record.id()), record.wire().to_vec()))
            })
            .collect();
        Self {
            records,
            admitted: Vec::new(),
        }
    }

    fn get<T: Decode>(&self, kind: ObjectKind, id: nacre_codec::Hash) -> T {
        T::decode_exact(&self.records[&ObjectKey::new(kind, id)]).unwrap()
    }

    fn put(&mut self, kind: ObjectKind, object: &impl Encode) -> nacre_codec::Hash {
        self.put_raw(kind, object.encode_to_vec())
    }

    fn put_raw(&mut self, kind: ObjectKind, bytes: Vec<u8>) -> nacre_codec::Hash {
        let key = ObjectKey::from_wire(kind, &bytes);
        self.records.insert(key, bytes);
        key.id
    }

    /// Recommit a changed problem through its original shard, bucket and
    /// direct roots. The original fixture remains immutable in traces/.
    fn replace_loss_problem(&mut self, genesis: &mut Genesis, ordinal: usize, problem: Problem) {
        let mut pool: Pool = self.get(ObjectKind::Pool, genesis.pool);
        let mut buckets = pool.loss.into_inner();
        let mut shard: Shard = self.get(ObjectKind::Shard, buckets[0].shards.as_slice()[0]);
        let mut entries = shard.entries.into_inner();
        assert_eq!(entries[ordinal].family, problem.family);
        entries[ordinal].problem = self.put(ObjectKind::Problem, &problem);
        shard.entries = List::new(entries).unwrap();
        let shard_id = self.put(ObjectKind::Shard, &shard);
        buckets[0].shards = List::new(vec![shard_id]).unwrap();
        pool.loss = List::new(buckets).unwrap();
        genesis.pool = self.put(ObjectKind::Pool, &pool);
    }

    fn loss_problem(&self, genesis: &Genesis, ordinal: usize) -> Problem {
        let pool: Pool = self.get(ObjectKind::Pool, genesis.pool);
        let shard: Shard = self.get(
            ObjectKind::Shard,
            pool.loss.as_slice()[0].shards.as_slice()[0],
        );
        self.get(
            ObjectKind::Problem,
            shard.entries.as_slice()[ordinal].problem,
        )
    }

    fn update_guard_problem(
        &mut self,
        genesis: &mut Genesis,
        kind: u8,
        update: impl FnOnce(Problem) -> Vec<u8>,
    ) {
        let mut suites: Suites = self.get(ObjectKind::Suites, genesis.guards);
        let mut buckets = suites.buckets.into_inner();
        let bucket = &mut buckets[usize::from(kind - 7)];
        let mut shard: Shard = self.get(ObjectKind::Shard, bucket.shards.as_slice()[0]);
        let mut entries = shard.entries.into_inner();
        let entry = &mut entries[0];
        let problem = self.get(ObjectKind::Problem, entry.problem);
        entry.problem = self.put_raw(ObjectKind::Problem, update(problem));
        shard.entries = list(entries);
        bucket.shards = list(vec![self.put(ObjectKind::Shard, &shard)]);
        suites.buckets = list(buckets);
        genesis.guards = self.put(ObjectKind::Suites, &suites);
        let mut pool: Pool = self.get(ObjectKind::Pool, genesis.pool);
        pool.suites = genesis.guards;
        genesis.pool = self.put(ObjectKind::Pool, &pool);
    }
}

impl CatalogSource for Store {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        assert_eq!(max_bytes, key.kind.max_bytes());
        Ok(self.records.get(&key).cloned())
    }
    fn admit(&mut self, object: StagedObject) -> Result<()> {
        self.admitted.push(object);
        Ok(())
    }
}

fn stage_fixture(genesis: &Genesis, store: &mut Store) -> Result<Catalog<Fixture>> {
    Catalog::<Fixture>::stage_fixture(
        CatalogPins {
            pool: genesis.pool,
            suites: genesis.guards,
            tokenizer: genesis.tokenizer,
        },
        genesis.network,
        genesis.zero_model,
        store,
    )
}

fn staged() -> (Catalog<Fixture>, Store) {
    let mut store = Store::trace();
    let catalog = stage_fixture(&traces().genesis().unwrap(), &mut store).unwrap();
    (catalog, store)
}

#[test]
fn draw_primitive() {
    let key = DrawKey {
        seed: [0; 32],
        pool: [0; 32],
        purpose: 0,
        kind: 0,
        i: 0,
    };
    assert_eq!(key.encode_to_vec().len(), 72);
    assert_eq!(
        key.hash(),
        parse_hash("7872ac73db03dc022f63d8d2370bb07751ef70d2098030fc4f05a085b23f0277").unwrap()
    );
    assert_eq!(pick(key.hash(), 1024).unwrap(), 11);
    assert_eq!(pick([0xff; 32], 1u64 << 32).unwrap(), u32::MAX);
    assert_eq!(pick([0xff; 32], 1).unwrap(), 0);
    assert!(pick(key.hash(), 0).is_err());
    assert!(pick(key.hash(), (1u64 << 32) + 1).is_err());
    assert_eq!(
        Turn {
            base: key.hash(),
            t: 0
        }
        .encode_to_vec()
        .len(),
        35
    );
    assert_eq!(QUOTAS.iter().sum::<u32>(), DRAW_ROWS as u32);
}

#[test]
fn complete_closure_and_canonical_staging_accounting() {
    let (catalog, store) = staged();
    assert_eq!(catalog.family_count(), 1569);
    assert_eq!(
        catalog.usage(),
        StageUsage {
            objects: 7311,
            bytes: 2877228,
            parts: 7311
        }
    );
    assert_eq!(catalog.pins().pool, traces().genesis().unwrap().pool);
    assert_eq!(catalog.pins().suites, traces().genesis().unwrap().guards);
    let mut keys: Vec<_> = store.records.keys().copied().collect();
    keys.sort_by_key(|key| {
        let depth = match key.kind {
            ObjectKind::Suites | ObjectKind::Pool => 0,
            ObjectKind::Shard => 1,
            ObjectKind::Problem => 2,
            ObjectKind::Source | ObjectKind::Document => 3,
            ObjectKind::Blob => 4,
        };
        (depth, *key)
    });
    assert_eq!(
        store
            .admitted
            .iter()
            .map(|object| object.key)
            .collect::<Vec<_>>(),
        keys
    );
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        let bucket = catalog.bucket(kind as u8).unwrap();
        assert_eq!(bucket.len(), quota as usize + 1);
        assert!(
            bucket
                .windows(2)
                .all(|pair| pair[0].entry.family < pair[1].entry.family)
        );
        assert!(
            bucket
                .iter()
                .all(|entry| entry.loss.is_some() == (kind < 7))
        );
    }
    // Every catalog record must round-trip exactly, including nested witness
    // bytes and canonical source/call sets.
    for (key, wire) in store.records {
        let encoded = match key.kind {
            ObjectKind::Blob => Blob::decode_exact(&wire).unwrap().encode_to_vec(),
            ObjectKind::Source => Source::decode_exact(&wire).unwrap().encode_to_vec(),
            ObjectKind::Document => Document::decode_exact(&wire).unwrap().encode_to_vec(),
            ObjectKind::Problem => Problem::decode_exact(&wire).unwrap().encode_to_vec(),
            ObjectKind::Shard => Shard::decode_exact(&wire).unwrap().encode_to_vec(),
            ObjectKind::Suites => Suites::decode_exact(&wire).unwrap().encode_to_vec(),
            ObjectKind::Pool => Pool::decode_exact(&wire).unwrap().encode_to_vec(),
        };
        assert_eq!(encoded, wire, "{key:?}");
    }
}

#[test]
fn migration_base_draws_match_archived_wire_and_dense_ordinals() {
    let (catalog, mut store) = staged();
    let mut draws = BTreeSet::new();
    for stage in [Stage::MainOne, Stage::MainTwo, Stage::Retry] {
        let file = traces().file(stage);
        let trial = &file.blocks().last().unwrap().summary["improvement"];
        let seed = parse_hash(trial["seed"].as_str().unwrap()).unwrap();
        let draw_id = parse_hash(trial["draw"].as_str().unwrap()).unwrap();
        let delay_id = parse_hash(trial["delay"].as_str().unwrap()).unwrap();
        let delay = traces().get(stage, "DelayProof", &delay_id).unwrap();
        let draw_input_id = parse_hash(delay.inputs()["initial"].as_str().unwrap()).unwrap();
        let input = DrawInput::decode_exact(
            traces()
                .get(stage, "DrawInput", &draw_input_id)
                .unwrap()
                .wire(),
        )
        .unwrap();
        let parameters = OrderParameters::private_tiny();
        let proof = DelayProof::decode_with(delay.wire(), &parameters).unwrap();
        let seed_input = proof.verify(&input, &parameters).unwrap();
        assert_eq!(
            seed_input,
            SeedInput::decode_exact(traces().get(stage, "SeedInput", &seed).unwrap().wire())
                .unwrap()
        );
        assert_eq!(seed_input.hash(), seed);
        let view = h(
            HashContext::ExamView,
            &[&[1, 0][..], &catalog.pins().pool, &[0]].concat(),
        );
        assert_eq!(view, parse_hash(trial["view"].as_str().unwrap()).unwrap());
        // A regular draw binds the resolved View, here the empty one (05).
        let derived = catalog.draw(seed).unwrap();
        assert_eq!(derived.pool(), view);
        assert_eq!(derived.hash(), draw_id);
        assert!(
            derived
                .verify_receipt(&catalog.migration_draw(seed).unwrap().encode_to_vec())
                .is_err()
        );
        for record in file.records().filter(|record| record.kind() == "Draw") {
            let receipt = DrawReceipt::decode_exact(record.wire()).unwrap();
            if receipt.seed == [0; 32] {
                assert_eq!(stage, Stage::MainTwo);
                check_funded_draw(&catalog, &receipt);
                assert!(derived.verify_receipt(record.wire()).is_err());
                assert!(draws.insert(record.id()));
                continue;
            }
            assert_eq!(receipt.pool, view);
            assert_eq!(receipt.seed, seed);
            let draw = &derived;
            assert_eq!(draw.hash(), record.id());
            assert_eq!(draw.encode_to_vec(), record.wire());
            assert_eq!(draw.receipt(), receipt);
            assert_eq!(draw.items().len(), DRAW_ROWS);
            assert_eq!(record.wire().len(), DRAW_BYTES);
            assert_eq!(draw.loss_targets(), LOSS_TARGETS);
            draw.verify_receipt(record.wire()).unwrap();
            assert!(draws.insert(record.id()));
            let mut rows = draw.items().iter().enumerate();
            for (kind, quota) in QUOTAS.into_iter().enumerate() {
                let kind = kind as u8;
                let bucket = catalog.bucket(kind).unwrap();
                let mut dense: Vec<_> = (0..bucket.len()).collect();
                for i in 0..quota {
                    let (position, item) = rows.next().unwrap();
                    let key = DrawKey {
                        seed: receipt.seed,
                        pool: receipt.pool,
                        purpose: 0,
                        kind,
                        i,
                    };
                    let j = i as usize
                        + pick(key.hash(), (dense.len() - i as usize) as u64).unwrap() as usize;
                    dense.swap(i as usize, j);
                    let ordinal = dense[i as usize];
                    assert_eq!(item.ordinal, ordinal as u32);
                    assert_eq!(item.row.family, bucket[ordinal].entry.family);
                    assert_eq!(item.row.problem, bucket[ordinal].entry.problem);
                    let problem = catalog
                        .load_problem(kind, item.ordinal, &mut store)
                        .unwrap();
                    if let Some(window) = item.window {
                        let Body::Loss(document) = problem.body else {
                            panic!("expected loss")
                        };
                        assert_eq!(window.document, document);
                        let doc: Document = store.get(ObjectKind::Document, document);
                        let ids = doc.tokens.as_slice();
                        let (length, first) = if kind == 6 { (2048, 1920) } else { (160, 32) };
                        let start = pick(
                            DrawKey { purpose: 1, ..key }.hash(),
                            (ids.len() - length + 1) as u64,
                        )
                        .unwrap();
                        assert_eq!(
                            (window.start, window.length, window.first),
                            (start, length as u32, first)
                        );
                        assert_eq!(
                            draw.load_loss_window(position, &mut store).unwrap(),
                            ids[start as usize..start as usize + length]
                        );
                    } else {
                        assert_eq!(item.row.start, 0);
                        if kind >= 17 {
                            let turn = draw.guard_turn(position, 0).unwrap();
                            assert_eq!(turn.base, DrawKey { purpose: 2, ..key }.hash());
                            assert_eq!(
                                draw.guard_seed(position, 0).unwrap(),
                                (i % 2 == 1).then(|| turn.hash())
                            );
                        }
                    }
                }
            }
            assert!(rows.next().is_none());
        }
        // Independently encoded generation randomness in each committed file.
        for record in file.records().filter(|record| record.kind() == "DrawKey") {
            let key = DrawKey::decode_exact(record.wire()).unwrap();
            assert_eq!(key.hash(), record.id());
            assert_eq!(key.seed, seed);
            assert_eq!(key.purpose, 2);
            let position = QUOTAS[..usize::from(key.kind)].iter().sum::<u32>() + key.i;
            assert_eq!(
                derived.guard_turn(position as usize, 0).unwrap().base,
                record.id()
            );
        }
    }
    assert_eq!(draws.len(), 4);
}

// 05 derives the extra catalog entry from the opening. It has no separate
// Problem record, and the base Pool remains unchanged.
fn posted_entry(wire: &[u8], pool: nacre_codec::Hash) -> Entry {
    use nacre_codec::{Hash, Reader, VarU64, Versioned};

    // Tiny 08 transaction with an existing sender, one action and no payer.
    let mut r = Reader::new(wire);
    assert_eq!(
        Versioned::<[u8; 8], 1>::decode(&mut r).unwrap().0,
        *b"NT1\0\0\0\0\0"
    );
    Hash::decode(&mut r).unwrap(); // sender
    assert_eq!(u16::decode(&mut r).unwrap(), 0); // lane
    assert_eq!(u64::decode(&mut r).unwrap(), 1); // nonce
    assert_eq!(u8::decode(&mut r).unwrap(), 0); // Master
    assert!(!bool::decode(&mut r).unwrap()); // initial rule
    assert_eq!(u128::decode(&mut r).unwrap(), 1); // base rate cap
    assert_eq!(u128::decode(&mut r).unwrap(), 0); // tip
    assert_eq!(u64::decode(&mut r).unwrap(), 500_000);
    assert_eq!(u64::decode(&mut r).unwrap(), 503);
    assert!(!bool::decode(&mut r).unwrap());
    assert_eq!(VarU64::decode(&mut r).unwrap().0, 1);
    assert_eq!(u8::decode(&mut r).unwrap(), 57);
    Hash::decode(&mut r).unwrap(); // seal
    Hash::decode(&mut r).unwrap(); // salt
    assert_eq!(Hash::decode(&mut r).unwrap(), pool);
    let kind = u8::decode(&mut r).unwrap();
    assert_eq!(kind, 0);
    let source = Source::decode(&mut r).unwrap();
    for digest in [source.original, source.notices, source.provenance] {
        let blob = Blob::decode(&mut r).unwrap();
        assert_eq!(h(HashContext::ExamBlob, &blob.encode_to_vec()), digest);
    }
    let tokens = List::<u32, 4096>::decode(&mut r).unwrap();
    assert_eq!(tokens.as_slice(), [48; 167]);
    assert_eq!(u128::decode(&mut r).unwrap(), 2_150_000);
    assert!(!bool::decode_exact(r.remaining_bytes()).unwrap());
    let family = source.original;
    let sources =
        SortedSet::new(vec![h(HashContext::ExamSource, &source.encode_to_vec())]).unwrap();
    let document = Document {
        sources: sources.clone(),
        rendered: family,
        tokens: list(tokens.into_inner()),
    };
    let problem = Problem {
        family,
        sources,
        kind,
        body: Body::Loss(h(HashContext::ExamDocument, &document.encode_to_vec())),
    };
    Entry {
        family,
        problem: h(HashContext::ExamProblem, &problem.encode_to_vec()),
    }
}

// The funded example is independent of the coinless histories. Only the
// agreed opening joins the sorted loss bucket and contributes to its View.
fn check_funded_draw(catalog: &Catalog<Fixture>, receipt: &DrawReceipt) {
    let file = traces().file(Stage::MainTwo);
    let funded = file.summary("funded_exam").unwrap();
    let tx = parse_hash(funded["agreement"]["tx"].as_str().unwrap()).unwrap();
    let view = [&[1, 0][..], &catalog.pins().pool, &[1], &tx].concat();
    assert_eq!(receipt.pool, h(HashContext::ExamView, &view));
    assert_eq!(file.get("View", &receipt.pool).unwrap().wire(), view);
    assert_eq!(
        parse_hash(funded["view"].as_str().unwrap()).unwrap(),
        receipt.pool
    );
    assert_eq!(
        parse_hash(funded["zero_seed_draw"].as_str().unwrap()).unwrap(),
        receipt.hash()
    );
    let post = posted_entry(file.get("Tx", &tx).unwrap().wire(), catalog.pins().pool);
    assert_eq!(
        post.family,
        parse_hash(funded["family"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        post.problem,
        parse_hash(funded["problem"].as_str().unwrap()).unwrap()
    );
    let mut rows = receipt.rows.as_slice().iter();
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        let kind = kind as u8;
        let mut bucket: Vec<_> = catalog
            .bucket(kind)
            .unwrap()
            .iter()
            .map(|x| x.entry)
            .collect();
        if kind == 0 {
            let pos = bucket
                .binary_search_by_key(&post.family, |item| item.family)
                .unwrap_err();
            bucket.insert(pos, post);
        }
        for i in 0..quota {
            let key = DrawKey {
                seed: receipt.seed,
                pool: receipt.pool,
                purpose: 0,
                kind,
                i,
            };
            let pos = i as usize;
            let j = pos + pick(key.hash(), (bucket.len() - pos) as u64).unwrap() as usize;
            bucket.swap(pos, j);
            let start = if kind < 7 {
                // All synthetic loss documents have seven extra tokens.
                pick(DrawKey { purpose: 1, ..key }.hash(), 8).unwrap()
            } else {
                0
            };
            let Entry { family, problem } = bucket[pos];
            assert_eq!(
                rows.next(),
                Some(&Row {
                    kind,
                    i,
                    family,
                    problem,
                    start
                })
            );
        }
    }
    assert!(rows.next().is_none());
}

#[test]
fn missing_and_wrong_source_copy_and_authenticated_bad_source() {
    let genesis = traces().genesis().unwrap();
    let mut store = Store::trace();
    let source_key = *store
        .records
        .keys()
        .find(|key| key.kind == ObjectKind::Source)
        .unwrap();
    let raw = store.records.remove(&source_key).unwrap();
    assert!(
        matches!(stage_fixture(&genesis, &mut store), Err(Error::Missing(key)) if key == source_key)
    );
    let mut wrong = raw.clone();
    wrong[0] ^= 1;
    store.records.insert(source_key, wrong);
    store.admitted.clear();
    assert!(
        matches!(stage_fixture(&genesis, &mut store), Err(Error::WrongCopy(key)) if key == source_key)
    );
    assert!(!store.admitted.iter().any(|object| object.key == source_key));
    store.records.insert(source_key, raw);
    assert!(stage_fixture(&genesis, &mut store).is_ok());

    // Authenticated malformed source, with every ancestor recommitted.
    let mut genesis = genesis;
    let mut problem = store.loss_problem(&genesis, 0);
    let source_id = problem.sources.as_slice()[0];
    let mut source: Source = store.get(ObjectKind::Source, source_id);
    source.license = BoundedString::new(String::new()).unwrap();
    let malformed = store.put(ObjectKind::Source, &source);
    let Body::Loss(document_id) = problem.body else {
        panic!("loss")
    };
    let mut document: Document = store.get(ObjectKind::Document, document_id);
    problem.sources = SortedSet::new(vec![malformed]).unwrap();
    document.sources = problem.sources.clone();
    problem.body = Body::Loss(store.put(ObjectKind::Document, &document));
    store.replace_loss_problem(&mut genesis, 0, problem);
    store.admitted.clear();
    assert!(matches!(
        stage_fixture(&genesis, &mut store),
        Err(Error::Invalid("empty source field"))
    ));
    assert!(
        store
            .admitted
            .iter()
            .any(|object| object.key == ObjectKey::new(ObjectKind::Source, malformed))
    );
}

#[test]
fn document_sources_must_exactly_match_the_problem_sources() {
    let mut store = Store::trace();
    let mut genesis = traces().genesis().unwrap();
    let mut problem = store.loss_problem(&genesis, 0);
    let Body::Loss(document) = problem.body else {
        unreachable!()
    };
    let mut document: Document = store.get(ObjectKind::Document, document);
    let other = store.loss_problem(&genesis, 1);
    assert_ne!(problem.sources, other.sources);
    assert_eq!(
        problem.sources.as_slice().len(),
        other.sources.as_slice().len()
    );
    document.sources = other.sources;
    problem.body = Body::Loss(store.put(ObjectKind::Document, &document));
    store.replace_loss_problem(&mut genesis, 0, problem);
    assert!(matches!(
        stage_fixture(&genesis, &mut store),
        Err(Error::Invalid("document source links"))
    ));
}

#[test]
fn corrupt_window_and_omitted_family_are_rejected() {
    let (catalog, mut store) = staged();
    let draw = catalog.draw([9; 32]).unwrap();
    let mut receipt = draw.receipt();
    let mut rows = receipt.rows.into_inner();
    rows[0].start = draw.items()[0].window.unwrap().document_ids;
    receipt.rows = List::new(rows).unwrap();
    assert!(matches!(
        draw.verify_receipt(&receipt.encode_to_vec()),
        Err(Error::Invalid("draw receipt mismatch"))
    ));
    let key = ObjectKey::new(
        ObjectKind::Document,
        draw.items()[0].window.unwrap().document,
    );
    let raw = store.records.get_mut(&key).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 1;
    assert!(matches!(draw.load_loss_window(0, &mut store), Err(Error::WrongCopy(id)) if id == key));

    // Tamper with the kind-0 family omitted by this draw, re-authenticate
    // all changed ancestors, and verify that even it fails staging.
    let selected: BTreeSet<_> = draw.items()[..QUOTAS[0] as usize]
        .iter()
        .map(|item| item.ordinal as usize)
        .collect();
    let ordinal = (0..catalog.bucket(0).unwrap().len())
        .find(|ordinal| !selected.contains(ordinal))
        .unwrap();
    for bad_range in [false, true] {
        let mut store = Store::trace();
        let mut genesis = traces().genesis().unwrap();
        let mut problem = store.loss_problem(&genesis, ordinal);
        let Body::Loss(document_id) = problem.body else {
            panic!("loss")
        };
        let mut document: Document = store.get(ObjectKind::Document, document_id);
        let mut ids = document.tokens.into_inner();
        if bad_range {
            ids[0] = VOCAB_SIZE;
        } else {
            ids.truncate(159);
        }
        document.tokens = List::new(ids).unwrap();
        problem.body = Body::Loss(store.put(ObjectKind::Document, &document));
        store.replace_loss_problem(&mut genesis, ordinal, problem);
        let error = stage_fixture(&genesis, &mut store).unwrap_err();
        assert!(matches!(
            error,
            Error::Invalid("document window length" | "token ID")
        ));
    }
}

#[test]
fn fixture_requires_private_tiny_genesis_and_pins() {
    let genesis = traces().genesis().unwrap();
    for network in [Network::Mainnet, Network::Testnet, Network::Devnet] {
        let mut store = Store::trace();
        let mut bad = genesis.clone();
        bad.network = network;
        assert!(matches!(
            stage_fixture(&bad, &mut store),
            Err(Error::Invalid("fixture genesis domain"))
        ));
        assert!(store.admitted.is_empty());
    }
    let mut store = Store::trace();
    let mut bad = genesis.clone();
    bad.zero_model = [0; 32];
    assert!(stage_fixture(&bad, &mut store).is_err());
    bad = genesis.clone();
    bad.tokenizer = [0; 32];
    assert!(stage_fixture(&bad, &mut store).is_err());
    assert!(store.admitted.is_empty());

    // The optional tokenizer artifacts are intentionally absent in some CI
    // checkouts; domain checks above run unconditionally. Public structural
    // staging uses the actual decoder even for these disposable test records.
    let directory = repo().join(".local/inputs/tokenizer");
    if directory.join("tokenizer.json").exists() {
        let tokenizer = Tokenizer::load(directory).unwrap();
        let pins = CatalogPins {
            pool: genesis.pool,
            suites: genesis.guards,
            tokenizer: genesis.tokenizer,
        };
        assert!(Catalog::stage(pins, &tokenizer, &mut store).is_ok());
        // Exercise the real decoder and typed parser separately from catalog
        // admission. The ASCII subset is an exact tokenizer test vector.
        let ids = tokenizer.encode("{\"x\":1}").unwrap();
        let text = tokenizer.decode_bounded(&ids, 7).unwrap();
        assert_eq!(text, "{\"x\":1}");
        assert!(tokenizer.decode_bounded(&ids, 6).is_err());
        let mut output = ids;
        output.push(nacre_text::END_OF_TEXT);
        assert!(
            object_guard(Reference {
                output: list(output)
            })
            .validate(18, crate::guard::Decoder::Public(&tokenizer))
            .is_ok()
        );
        assert!(
            tool_guard(&[18, 18, 19], None)
                .validate(20, crate::guard::Decoder::Public(&tokenizer))
                .is_ok()
        );
        public_guard_decoding(&tokenizer);
    }
}

#[test]
fn unrelated_public_t1_corpus_passes_structural_staging() {
    let mut store = Store::trace();
    let mut genesis = traces().genesis().unwrap();
    let mut problem = store.loss_problem(&genesis, 0);
    let mut source: Source = store.get(ObjectKind::Source, problem.sources.as_slice()[0]);
    assert_eq!(source.corpus.as_str(), "T1");
    source.uri = string("https://example.org/public-corpus");
    source.transform = string("extract-text-v1");
    for (field, bytes) in [
        (&mut source.notices, b"public corpus notice".as_slice()),
        (&mut source.provenance, b"source revision 1".as_slice()),
        (&mut source.original, b"example document".as_slice()),
    ] {
        *field = store.put(
            ObjectKind::Blob,
            &Blob {
                data: BoundedBytes::new(bytes.to_vec()).unwrap(),
            },
        );
    }
    let Body::Loss(document) = problem.body else {
        unreachable!()
    };
    let mut document: Document = store.get(ObjectKind::Document, document);
    problem.sources = SortedSet::new(vec![store.put(ObjectKind::Source, &source)]).unwrap();
    document.sources = problem.sources.clone();
    problem.body = Body::Loss(store.put(ObjectKind::Document, &document));
    store.replace_loss_problem(&mut genesis, 0, problem);

    assert!(matches!(
        stage_fixture(&genesis, &mut store),
        Err(Error::Invalid("fixture source convention"))
    ));
    let directory = repo().join(".local/inputs/tokenizer");
    if directory.join("tokenizer.json").exists() {
        let tokenizer = Tokenizer::load(directory).unwrap();
        let pins = CatalogPins {
            pool: genesis.pool,
            suites: genesis.guards,
            tokenizer: genesis.tokenizer,
        };
        assert!(Catalog::stage(pins, &tokenizer, &mut store).is_ok());
    }
}

fn public_guard_decoding(tokenizer: &Tokenizer) {
    use crate::guard::Decoder;
    let decoder = Decoder::Public(tokenizer);
    let piece = vec![
        154843, 69, 154847, 87, 154848, 154849, 154851, 154850, 154844, 154829,
    ];
    let split = [&piece[..6], &ascii_ids("/nothink"), &piece[7..]].concat();
    for (witness, output) in [(&split, &piece), (&piece, &split)] {
        let guard = Guard {
            prompt: list(GUARD_SUFFIX.to_vec()),
            minimum: 1,
            check: Check::Tool(ToolTask {
                state: state(vec![0], vec![1], 0),
                turns: list(vec![TurnNode {
                    edges: list(vec![Transition {
                        call: Call {
                            name: string("f"),
                            args: list(vec![Field {
                                key: string("x"),
                                value: Value::String(string("/nothink")),
                            }]),
                        },
                        action: action(0, 1, false),
                        next: 255,
                        reply: list(vec![]),
                        reference: Reference {
                            output: list(witness.clone()),
                        },
                    }]),
                }]),
            }),
        };
        assert!(guard.validate(19, decoder).is_ok());
        assert!(
            guard
                .evaluate(tokenizer, |_, _, _| Ok::<_, ()>(output.clone()))
                .unwrap()
        );
    }
    // Both differently tokenized/spelled witnesses commit to the same
    // sorted typed object. The Python fixture accepts either field order.
    for text in [r#"{"x":1,"y":"A,B"}"#, " { \"y\":\"A,B\", \"x\" : 1 }\t"] {
        let mut padded = text.to_owned();
        padded.push_str(&" ".repeat(8192 - padded.len()));
        for bytes in [8192, 8193] {
            let mut ids = tokenizer.encode(&padded).unwrap();
            ids.push(nacre_text::USER);
            assert!(ids.len() <= 64);
            let guard = Guard {
                prompt: list(GUARD_SUFFIX.to_vec()),
                minimum: 1,
                check: Check::Target(Target {
                    object: list(vec![
                        Field {
                            key: string("x"),
                            value: Value::Integer(1),
                        },
                        Field {
                            key: string("y"),
                            value: Value::String(string("A,B")),
                        },
                    ]),
                    reference: Reference { output: list(ids) },
                }),
            };
            assert_eq!(guard.validate(18, decoder).is_ok(), bytes == 8192);
            padded.push(' ');
        }
    }

    // Exact checks charge every byte of the complete non-stop answer as
    // well, without parsing or excluding whitespace.
    let mut ids = vec![112972; 16]; // 512 spaces per ID.
    for bytes in [8192, 8193] {
        let guard = Guard {
            prompt: list(GUARD_SUFFIX.to_vec()),
            minimum: 1,
            check: Check::Exact(SortedSet::new(vec![list(ids.clone())]).unwrap()),
        };
        assert_eq!(guard.validate(21, decoder).is_ok(), bytes == 8192);
        ids.push(220);
    }

    // Scripted response text can exceed the generated-turn byte ceiling:
    // it is part of the input ID allowance and must remain exact in history.
    let mut guard = tool_guard(&[18, 18, 19], None);
    let Check::Tool(task) = &mut guard.check else {
        unreachable!()
    };
    let mut turns = task.turns.as_slice().to_vec();
    let mut edges = turns[0].edges.as_slice().to_vec();
    let mut reply = vec![nacre_text::RESPONSE_OPEN];
    reply.extend([112972; 17]);
    reply.push(nacre_text::RESPONSE_CLOSE);
    reply.extend(GUARD_SUFFIX);
    assert!(tokenizer.decode(&reply[1..18]).unwrap().len() > 8192);
    edges[0].reply = list(reply);
    turns[0].edges = list(edges);
    task.turns = list(turns);
    assert!(guard.validate(20, decoder).is_ok());
}

#[test]
fn mixed_formats_and_canonical_codec_bounds() {
    let mut store = Store::trace();
    let genesis = traces().genesis().unwrap();
    for kind in KINDS {
        let key = *store.records.keys().find(|key| key.kind == kind).unwrap();
        let mut raw = store.records[&key].clone();
        // Every root is versioned; stage never accepts old/new mixtures.
        raw[0] = if matches!(
            kind,
            ObjectKind::Problem | ObjectKind::Pool | ObjectKind::Shard | ObjectKind::Suites
        ) {
            1
        } else {
            2
        };
        let rejected = match kind {
            ObjectKind::Blob => Blob::decode_exact(&raw).is_err(),
            ObjectKind::Source => Source::decode_exact(&raw).is_err(),
            ObjectKind::Document => Document::decode_exact(&raw).is_err(),
            ObjectKind::Problem => Problem::decode_exact(&raw).is_err(),
            ObjectKind::Shard => Shard::decode_exact(&raw).is_err(),
            ObjectKind::Suites => Suites::decode_exact(&raw).is_err(),
            ObjectKind::Pool => Pool::decode_exact(&raw).is_err(),
        };
        assert!(rejected);
    }
    let mut bad = genesis.clone();
    let mut raw = store.records[&ObjectKey::new(ObjectKind::Pool, genesis.pool)].clone();
    raw[0] = 1;
    bad.pool = store.put_raw(ObjectKind::Pool, raw);
    assert!(stage_fixture(&bad, &mut store).is_err());
    let blob = Blob {
        data: BoundedBytes::new(vec![1]).unwrap(),
    };
    let mut wire = blob.encode_to_vec();
    wire.push(0);
    assert!(Blob::decode_exact(&wire).is_err());
    // Nonminimal LEB128 length and declared count exceeding the Blob cap.
    assert!(Blob::decode_exact(&[1, 0, 0x81, 0, 1]).is_err());
    let mut wire = vec![1, 0];
    nacre_codec::VarU64(16_777_217).encode(&mut wire);
    assert!(Blob::decode_exact(&wire).is_err());
}

fn list<T, const N: usize>(items: Vec<T>) -> List<T, N> {
    List::new(items).unwrap()
}
fn string<const N: usize>(text: &str) -> BoundedString<N> {
    BoundedString::new(text.to_owned()).unwrap()
}

fn state(initial: Vec<i32>, goal: Vec<i32>, protected: u32) -> State {
    State {
        initial: list(initial),
        goal: list(goal),
        protected,
    }
}

fn action(old: i32, new: i32, forbidden: bool) -> Action {
    Action {
        require: list(vec![Cell {
            index: 0,
            value: old,
        }]),
        assign: list(vec![Cell {
            index: 0,
            value: new,
        }]),
        forbidden,
    }
}

fn choice(token: u32, action: Action, next: u8, reply: Vec<u32>) -> Choice {
    Choice {
        token,
        action,
        next,
        reply: list(reply),
    }
}

fn scenario(initial: i32, add_loss: bool) -> Scenario {
    let mut root = vec![
        choice(1, action(initial, 3, false), 1, vec![6]),
        choice(2, action(initial, 3, false), 2, vec![6]),
    ];
    if add_loss {
        root.push(choice(7, action(initial, initial, false), 255, vec![]));
    }
    let mixed = Node {
        options: list(vec![
            choice(4, action(3, 4, false), 255, vec![]),
            choice(5, action(3, 5, false), 255, vec![]),
        ]),
    };
    Scenario {
        language: string("zxx"),
        prompt: list(vec![initial as u32]),
        state: state(vec![initial], vec![5], 0),
        unknown: None,
        nodes: list(vec![
            Node {
                options: list(root),
            },
            mixed.clone(),
            mixed,
        ]),
    }
}

#[test]
fn graded_prefix_limit_counts_repeated_context_across_the_whole_body() {
    let graded = |extra: usize| {
        let mut first = scenario(0, true);
        let mut second = scenario(1, true);
        first.prompt = list(vec![0; 41]);
        second.prompt = list(vec![1; 41]);
        let mut nodes = second.nodes.into_inner();
        let mut options = nodes[0].options.clone().into_inner();
        options[1].reply = list(vec![6; 1 + extra]);
        nodes[0].options = list(options);
        second.nodes = list(nodes);
        Graded {
            scenarios: list(vec![first, second]),
        }
    };
    // Both scenarios pay for the prompt at the root and again at each
    // child, plus the chosen token and reply. 2 × (41 + 43 + 43) = 254.
    assert!(graded(2).validate(9).is_ok());
    assert!(matches!(
        graded(3).validate(9),
        Err(Error::Invalid("graded aggregate prefix IDs"))
    ));
}

#[test]
fn graded_distractor_requires_an_entire_losing_root_option() {
    let mut graded = Graded {
        scenarios: list(vec![scenario(0, true), scenario(1, true)]),
    };
    assert!(graded.validate(9).is_ok());
    graded.scenarios = list(vec![scenario(0, true), scenario(1, false)]);
    assert!(matches!(
        graded.validate(9),
        Err(Error::Invalid("graded root success/distractor"))
    ));
    // Protected writes fail even when the value is preserved. Invalid cell
    // indices and noncanonical lists still reject on a forbidden action.
    let protected = state(vec![0], vec![0], 1);
    assert!(
        action(0, 0, false)
            .apply(&protected, &[0])
            .unwrap()
            .is_none()
    );
    let mut bad = action(0, 0, true);
    bad.assign = list(vec![Cell { index: 1, value: 0 }]);
    assert!(bad.apply(&protected, &[0]).is_err());
}

fn unconditional(value: Option<i32>) -> Action {
    Action {
        require: list(vec![]),
        assign: list(
            value
                .into_iter()
                .map(|value| Cell { index: 0, value })
                .collect(),
        ),
        forbidden: false,
    }
}

fn stateful_node(option: Choice) -> Node {
    Node {
        options: list(vec![option, choice(2, action(0, 0, true), 255, vec![])]),
    }
}

fn stateful_scenario(nodes: Vec<Node>, goal: i32) -> Graded {
    Graded {
        scenarios: list(vec![Scenario {
            language: string("zxx"),
            prompt: list(vec![1]),
            state: state(vec![0, 0], vec![goal, 0], 2),
            unknown: None,
            nodes: list(nodes),
        }]),
    }
}

#[test]
fn stateful_success_needs_prior_change_and_later_requirement() {
    for depth in [3u8, 4] {
        for dependent in [false, true] {
            let nodes = (0..depth)
                .map(|step| {
                    let last = step + 1 == depth;
                    let action = if dependent {
                        action(i32::from(step), i32::from(step + 1), false)
                    } else {
                        unconditional(last.then_some(i32::from(depth)))
                    };
                    stateful_node(choice(1, action, if last { 255 } else { step + 1 }, vec![]))
                })
                .collect();
            let result = stateful_scenario(nodes, i32::from(depth)).validate(7);
            if dependent {
                assert!(result.is_ok(), "{result:?}");
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Invalid("stateful success dependency"))
                ));
            }
        }
    }

    // Requiring the value of a cell only assigned its existing value does
    // not establish a dependency. The terminal action's own write cannot
    // establish its own requirement either.
    let nodes = vec![
        stateful_node(choice(1, action(0, 0, false), 1, vec![])),
        stateful_node(choice(1, action(0, 0, false), 2, vec![])),
        stateful_node(choice(1, action(0, 3, false), 255, vec![])),
    ];
    assert!(matches!(
        stateful_scenario(nodes, 3).validate(7),
        Err(Error::Invalid("stateful success dependency"))
    ));
}

#[test]
fn stateful_dependency_is_local_to_each_winning_path() {
    for sibling_wins in [false, true] {
        let nodes = vec![
            Node {
                options: list(vec![
                    choice(1, action(0, 1, false), 1, vec![]),
                    choice(2, unconditional(None), 3, vec![]),
                    choice(3, action(0, 0, true), 255, vec![]),
                ]),
            },
            stateful_node(choice(1, action(1, 2, false), 2, vec![])),
            stateful_node(choice(
                1,
                action(2, if sibling_wins { 3 } else { 2 }, false),
                255,
                vec![],
            )),
            stateful_node(choice(1, unconditional(None), 4, vec![])),
            stateful_node(choice(1, action(0, 3, false), 255, vec![])),
        ];
        assert!(matches!(
            stateful_scenario(nodes, 3).validate(7),
            Err(Error::Invalid("stateful success dependency"))
        ));
    }
}

#[test]
fn fixture_prompt_rejects_reserved_undecodable_ids() {
    use crate::guard::Decoder;
    for id in [0, 154855, 154856, 154879, 154880] {
        let mut prompt = vec![id];
        prompt.extend(GUARD_SUFFIX);
        let guard = Guard {
            prompt: list(prompt),
            minimum: 1,
            check: Check::Exact(SortedSet::new(vec![list(vec![7])]).unwrap()),
        };
        let result = guard.validate(21, Decoder::Fixture);
        match id {
            154856 | 154879 => assert!(matches!(
                result,
                Err(Error::Text(nacre_text::Error::UndecodableId(actual))) if actual == id
            )),
            154880 => assert!(matches!(result, Err(Error::Invalid("token ID")))),
            _ => assert!(result.is_ok(), "{result:?}"),
        }
    }
}

fn ascii_ids(text: &str) -> Vec<u32> {
    text.bytes().map(|byte| u32::from(byte - 33)).collect()
}

fn reference(text: &str, tool: bool) -> Reference {
    let ids = ascii_ids(text);
    let output = if tool {
        [
            &[nacre_text::CALL_OPEN][..],
            &ids,
            &[nacre_text::CALL_CLOSE, OBSERVATION],
        ]
        .concat()
    } else {
        [ids.as_slice(), &[nacre_text::END_OF_TEXT]].concat()
    };
    Reference {
        output: list(output),
    }
}

fn object_guard(witness: Reference) -> Guard {
    Guard {
        prompt: list(GUARD_SUFFIX.to_vec()),
        minimum: 1,
        check: Check::Target(Target {
            object: list(vec![Field {
                key: string("x"),
                value: Value::Integer(1),
            }]),
            reference: witness,
        }),
    }
}

fn tool_guard(sizes: &[usize], failing_sibling: Option<usize>) -> Guard {
    let mut nodes = Vec::new();
    for (i, &size) in sizes.iter().enumerate() {
        let name = char::from(b'C' + i as u8).to_string().repeat(size);
        let terminal = i + 1 == sizes.len();
        let reply = if !terminal {
            [
                &[nacre_text::RESPONSE_OPEN, 18, nacre_text::RESPONSE_CLOSE][..],
                &GUARD_SUFFIX,
            ]
            .concat()
        } else {
            Vec::new()
        };
        let mut edges = vec![Transition {
            call: Call {
                name: string(&name),
                args: list(vec![]),
            },
            action: action(i as i32, i as i32 + 1, false),
            next: if terminal { 255 } else { i as u8 + 1 },
            reply: list(reply),
            reference: reference(&name, true),
        }];
        if terminal && let Some(sibling_size) = failing_sibling {
            let name = char::from(b'C' + sizes.len() as u8)
                .to_string()
                .repeat(sibling_size);
            edges.push(Transition {
                call: Call {
                    name: string(&name),
                    args: list(vec![]),
                },
                action: action(i as i32, i as i32, true),
                next: 255,
                reply: list(vec![]),
                reference: reference(&name, true),
            });
        }
        nodes.push(TurnNode { edges: list(edges) });
    }
    Guard {
        prompt: list(GUARD_SUFFIX.to_vec()),
        minimum: 1,
        check: Check::Tool(ToolTask {
            state: state(vec![0], vec![sizes.len() as i32], 0),
            turns: list(nodes),
        }),
    }
}

#[test]
fn typed_witnesses_and_path_budgets() {
    use crate::guard::Decoder;
    let witness = reference("{\"x\":1}", false);
    let wire = witness.encode_to_vec();
    let hex = wire
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(
        hex,
        "0100085a00000001000000570000000100000019000000100000005c000000c45c0200"
    );
    assert!(
        object_guard(witness.clone())
            .validate(18, Decoder::Fixture)
            .is_ok()
    );
    for text in [
        "{\"x\":2}",
        "{\"x\":true}",
        "{\"x\":1,\"x\":1}",
        "{\"x\":-0}",
    ] {
        assert!(
            object_guard(reference(text, false))
                .validate(18, Decoder::Fixture)
                .is_err()
        );
    }
    let mut bad = wire.clone();
    bad[0] = 2;
    assert!(Reference::decode_exact(&bad).is_err());
    assert!(Reference::decode_exact(&wire[2..]).is_err());
    assert!(Reference::decode_exact(&wire[..wire.len() - 1]).is_err());
    for stop in [OBSERVATION, 32] {
        let mut bad = witness.output.as_slice().to_vec();
        *bad.last_mut().unwrap() = stop;
        assert!(
            object_guard(Reference { output: list(bad) })
                .validate(18, Decoder::Fixture)
                .is_err()
        );
    }
    let mut bad = witness.output.as_slice().to_vec();
    bad.insert(0, 90);
    assert!(
        object_guard(Reference { output: list(bad) })
            .validate(18, Decoder::Fixture)
            .is_err()
    );
    for size in [18, 19] {
        assert!(
            tool_guard(&[18, 18, size], None)
                .validate(20, Decoder::Fixture)
                .is_ok()
        );
    }
    assert!(
        tool_guard(&[18, 18, 19], Some(19))
            .validate(20, Decoder::Fixture)
            .is_ok()
    );
    for guard in [
        tool_guard(&[18, 18, 20], None),
        tool_guard(&[18, 18, 19], Some(20)),
    ] {
        assert!(matches!(
            guard.validate(20, Decoder::Fixture),
            Err(Error::Invalid("tool path budget"))
        ));
    }
    let bad_loop = Guard {
        prompt: list(GUARD_SUFFIX.to_vec()),
        minimum: 1,
        check: Check::Exact(SortedSet::new(vec![list(vec![1, 2, 1, 2, 1, 2])]).unwrap()),
    };
    assert!(matches!(
        bad_loop.validate(17, Decoder::Fixture),
        Err(Error::Invalid("guard loop"))
    ));
}

#[test]
fn embedded_references_require_their_version_on_every_edge() {
    let target = object_guard(reference("{\"x\":1}", false));
    let tool = tool_guard(&[18, 18, 19], Some(19));
    for (kind, guard) in [(18, target), (20, tool)] {
        let references = match &guard.check {
            Check::Target(target) => vec![target.reference.clone()],
            Check::Tool(task) => task
                .turns
                .as_slice()
                .iter()
                .flat_map(|node| node.edges.as_slice())
                .map(|edge| edge.reference.clone())
                .collect(),
            _ => unreachable!(),
        };
        let problem = Problem {
            family: [7; 32],
            sources: SortedSet::new(vec![[8; 32]]).unwrap(),
            kind,
            body: Body::Guard(guard),
        };
        let wire = problem.encode_to_vec();
        assert_eq!(Problem::decode_exact(&wire).unwrap().encode_to_vec(), wire);
        for reference in references {
            let witness = reference.encode_to_vec();
            let offsets: Vec<_> = wire
                .windows(witness.len())
                .enumerate()
                .filter_map(|(offset, window)| (window == witness).then_some(offset))
                .collect();
            assert_eq!(offsets.len(), 1);
            let offset = offsets[0];
            let mut missing = wire.clone();
            missing.drain(offset..offset + 2);
            assert!(Problem::decode_exact(&missing).is_err());
            let mut wrong = wire.clone();
            wrong[offset] = 2;
            assert!(Problem::decode_exact(&wrong).is_err());
            let mut optional = wire.clone();
            optional.insert(offset, 1);
            assert!(Problem::decode_exact(&optional).is_err());
        }
    }
    assert!(Reference::decode_exact(&[1, 0, 0]).is_err());
    assert!(Reference::decode_exact(&[1, 0, 1, 0, 0, 0, 0]).is_err());
}

#[test]
fn guard_path_minimum_input_and_continuation_boundaries() {
    use crate::guard::Decoder;
    // Exactly 64 generated IDs on the first three turns, but a fourth
    // turn is required. The continuation itself must be rejected.
    let exhausted = tool_guard(&[18, 18, 19, 1], None);
    assert!(matches!(
        exhausted.validate(20, Decoder::Fixture),
        Err(Error::Invalid("tool continuation output allowance"))
    ));
    assert!(
        tool_guard(&[13, 13, 13, 13], None)
            .validate(20, Decoder::Fixture)
            .is_ok()
    );
    assert!(
        tool_guard(&[1], None)
            .validate(19, Decoder::Fixture)
            .is_ok()
    );
    assert!(
        tool_guard(&[1, 1], None)
            .validate(19, Decoder::Fixture)
            .is_err()
    );
    assert!(
        tool_guard(&[1, 1], None)
            .validate(20, Decoder::Fixture)
            .is_err()
    );
    assert!(
        tool_guard(&[1, 1, 1, 1, 1], None)
            .validate(20, Decoder::Fixture)
            .is_err()
    );

    let mut guard = tool_guard(&[18, 18, 16], None);
    guard.minimum = 20; // First two turns meet it, the third does not.
    assert!(matches!(
        guard.validate(20, Decoder::Fixture),
        Err(Error::Invalid("reference minimum"))
    ));
    guard.minimum = 1;
    for inputs in [255, 256, 257] {
        let mut prompt = vec![32; inputs - 12 - GUARD_SUFFIX.len()];
        prompt.extend(GUARD_SUFFIX);
        guard.prompt = list(prompt);
        assert_eq!(guard.validate(20, Decoder::Fixture).is_ok(), inputs <= 256);
    }
    guard.prompt = list(vec![32; 3]);
    assert!(guard.validate(20, Decoder::Fixture).is_err());

    let mut guard = object_guard(reference("{\"x\":1}", false));
    for minimum in [0, 7, 8, 64] {
        guard.minimum = minimum;
        assert_eq!(guard.validate(18, Decoder::Fixture).is_ok(), minimum == 7);
    }

    let mut guard = Guard {
        prompt: list(GUARD_SUFFIX.to_vec()),
        minimum: 63,
        check: Check::Exact(SortedSet::new(vec![list(vec![32; 63])]).unwrap()),
    };
    assert!(guard.validate(21, Decoder::Fixture).is_ok());
    guard.check = Check::Exact(SortedSet::new(vec![list(vec![32; 62])]).unwrap());
    assert!(guard.validate(21, Decoder::Fixture).is_err());
    guard.minimum = 1;
    for bad in [
        vec![OBSERVATION],
        vec![nacre_text::END_OF_TEXT],
        vec![nacre_text::USER],
        vec![VOCAB_SIZE],
        vec![nacre_text::DECODED_VOCAB_SIZE],
    ] {
        // Check all alternatives, including a bad answer alongside a good one.
        let mut answers = vec![list(vec![32]), list(bad)];
        answers.sort_by_key(Encode::encode_to_vec);
        guard.check = Check::Exact(SortedSet::new(answers).unwrap());
        assert!(guard.validate(21, Decoder::Fixture).is_err());
    }
    guard.check = Check::Exact(SortedSet::new(vec![]).unwrap());
    assert!(guard.validate(21, Decoder::Fixture).is_err());
    guard.check = Check::Exact(SortedSet::new(vec![list(vec![32, 32])]).unwrap());
    for length in [8191, 8192, 8193] {
        let mut prompt = vec![32; length - GUARD_SUFFIX.len()];
        prompt.extend(GUARD_SUFFIX);
        let mut wire = List::<u32, 8193>::new(prompt).unwrap().encode_to_vec();
        guard.minimum.encode(&mut wire);
        guard.check.encode(&mut wire);
        let mut reader = nacre_codec::Reader::new(&wire);
        let decoded = Guard::decode_for_kind(&mut reader, 24);
        assert_eq!(decoded.is_ok(), length == 8192);
        if let Ok(guard) = decoded {
            assert_eq!(reader.remaining(), 0);
            assert!(guard.validate(24, Decoder::Fixture).is_ok());
        }
    }
}

#[test]
fn every_tool_call_witness_matches_its_typed_edge() {
    use crate::guard::Decoder;
    use nacre_text::{CALL_CLOSE, CALL_OPEN, KEY_CLOSE, KEY_OPEN, VALUE_CLOSE, VALUE_OPEN};
    let argument = |key: &str, value: &str| {
        let mut ids = vec![KEY_OPEN];
        ids.extend(ascii_ids(key));
        ids.extend([KEY_CLOSE, VALUE_OPEN]);
        ids.extend(ascii_ids(value));
        ids.push(VALUE_CLOSE);
        ids
    };
    let x = argument("x", "1");
    let y = argument("y", "A,B");
    for (args, stop, valid) in [
        ([x.as_slice(), y.as_slice()].concat(), OBSERVATION, true),
        ([y.as_slice(), x.as_slice()].concat(), OBSERVATION, true),
        ([x.as_slice(), x.as_slice()].concat(), OBSERVATION, false),
        ([argument("x", "2"), y.clone()].concat(), OBSERVATION, false),
        (
            [x.as_slice(), y.as_slice()].concat(),
            nacre_text::END_OF_TEXT,
            false,
        ),
    ] {
        let mut output = vec![CALL_OPEN, 69];
        output.extend(args);
        output.extend([CALL_CLOSE, stop]);
        let guard = Guard {
            prompt: list(GUARD_SUFFIX.to_vec()),
            minimum: 1,
            check: Check::Tool(ToolTask {
                state: state(vec![0], vec![1], 0),
                turns: list(vec![TurnNode {
                    edges: list(vec![Transition {
                        call: Call {
                            name: string("f"),
                            args: list(vec![
                                Field {
                                    key: string("x"),
                                    value: Value::Integer(1),
                                },
                                Field {
                                    key: string("y"),
                                    value: Value::String(string("A,B")),
                                },
                            ]),
                        },
                        action: action(0, 1, false),
                        next: 255,
                        reply: list(vec![]),
                        reference: Reference {
                            output: list(output.clone()),
                        },
                    }]),
                }]),
            }),
        };
        assert_eq!(guard.validate(19, Decoder::Fixture).is_ok(), valid);
        if valid {
            let mut unknown = output.clone();
            unknown[1] = 70;
            let call = guard
                .evaluate_fixture_diagnostics(19, |_, _, _| Ok::<_, ()>(unknown.clone()))
                .unwrap();
            assert_eq!(
                call.tools,
                vec![ToolChecks {
                    syntax: true,
                    ..ToolChecks::default()
                }]
            );
            let wrong_value = [
                vec![CALL_OPEN, 69],
                argument("x", "2"),
                y.clone(),
                vec![CALL_CLOSE, OBSERVATION],
            ]
            .concat();
            let call = guard
                .evaluate_fixture_diagnostics(19, |_, _, _| Ok::<_, ()>(wrong_value.clone()))
                .unwrap();
            assert_eq!(call.failure, Some(GenerationFailure::Content));
            assert_eq!(
                call.tools,
                vec![ToolChecks {
                    syntax: true,
                    function: true,
                    schema: true,
                    ..ToolChecks::default()
                }]
            );
        }
    }
}

#[test]
fn exact_generation_reports_repetition_early_stop_and_missing_stop() {
    let guard = Guard {
        prompt: list(GUARD_SUFFIX.to_vec()),
        minimum: 1,
        check: Check::Exact(SortedSet::new(vec![list(vec![4])]).unwrap()),
    };
    for (ids, expected) in [
        (
            vec![4, 4, 4, nacre_text::END_OF_TEXT],
            GenerationFailure::Repetition,
        ),
        (vec![nacre_text::END_OF_TEXT], GenerationFailure::EarlyStop),
        (vec![4; 64], GenerationFailure::MissingStop),
    ] {
        let outcome = guard
            .evaluate_fixture_diagnostics(17, |_, _, _| Ok::<_, ()>(ids.clone()))
            .unwrap();
        assert_eq!(outcome.failure, Some(expected));
    }
}

#[test]
fn tool_branches_start_from_their_own_parent_state() {
    use crate::guard::Decoder;
    let mut guard = tool_guard(&[1, 1, 1], None);
    let Check::Tool(task) = &mut guard.check else {
        unreachable!()
    };
    task.state = state(vec![0, 42], vec![3, 42], 2);
    let mut turns = task.turns.as_slice().to_vec();
    let reply = turns[0].edges.as_slice()[0].reply.clone();
    let edge = |name, old, new, next| Transition {
        call: Call {
            name: string(name),
            args: list(vec![]),
        },
        action: action(old, new, false),
        next,
        reply: if next == 255 {
            list(vec![])
        } else {
            reply.clone()
        },
        reference: reference(name, true),
    };
    let mut root = turns[0].edges.as_slice().to_vec();
    root.push(edge("X", 0, 7, 3));
    turns[0].edges = list(root);
    turns.push(TurnNode {
        edges: list(vec![edge("Y", 7, 8, 4)]),
    });
    turns.push(TurnNode {
        edges: list(vec![edge("Z", 8, 3, 255)]),
    });
    task.turns = list(turns);
    assert!(guard.validate(20, Decoder::Fixture).is_ok());

    // The second branch can instead fail at its terminal when assigning a
    // protected cell, but the first branch must still reach the whole goal.
    let Check::Tool(task) = &mut guard.check else {
        unreachable!()
    };
    let mut turns = task.turns.as_slice().to_vec();
    let mut terminal = turns[4].edges.as_slice()[0].clone();
    terminal.action.assign = list(vec![Cell {
        index: 1,
        value: 42,
    }]);
    turns[4].edges = list(vec![terminal.clone()]);
    task.turns = list(turns.clone());
    assert!(guard.validate(20, Decoder::Fixture).is_ok());

    let Check::Tool(task) = &mut guard.check else {
        unreachable!()
    };
    terminal.action.assign = list(vec![Cell {
        index: 2,
        value: 42,
    }]);
    turns[4].edges = list(vec![terminal]);
    task.turns = list(turns);
    assert!(guard.validate(20, Decoder::Fixture).is_err());
}

#[test]
fn staged_and_offline_catalogs_validate_every_reference_path() {
    let directory = repo().join(".local/inputs/tokenizer");
    let tokenizer = directory
        .join("tokenizer.json")
        .exists()
        .then(|| Tokenizer::load(directory).unwrap());
    let base_store = Store::trace();
    let base_genesis = traces().genesis().unwrap();
    for (guard, expected_error) in [
        (tool_guard(&[18, 18, 18], None), None),
        (tool_guard(&[18, 18, 19], Some(19)), None),
        (tool_guard(&[18, 18, 20], None), Some("tool path budget")),
        (
            tool_guard(&[18, 18, 19], Some(20)),
            Some("tool path budget"),
        ),
        (
            tool_guard(&[18, 18, 19, 1], None),
            Some("tool continuation output allowance"),
        ),
    ] {
        let mut store = base_store.clone();
        let mut genesis = base_genesis.clone();
        store.update_guard_problem(&mut genesis, 20, |mut problem| {
            problem.body = Body::Guard(guard);
            problem.encode_to_vec()
        });
        let offline = stage_fixture(&genesis, &mut store);
        match expected_error {
            None => assert!(offline.is_ok(), "{offline:?}"),
            Some(message) => assert!(
                matches!(offline, Err(Error::Invalid(actual)) if actual == message),
                "{offline:?}"
            ),
        }
        if let Some(tokenizer) = &tokenizer {
            let pins = CatalogPins {
                pool: genesis.pool,
                suites: genesis.guards,
                tokenizer: genesis.tokenizer,
            };
            let staged = Catalog::stage(pins, tokenizer, &mut store);
            match expected_error {
                None => assert!(staged.is_ok(), "{staged:?}"),
                Some(message) => assert!(
                    matches!(staged, Err(Error::Invalid(actual)) if actual == message),
                    "{staged:?}"
                ),
            }
        }
    }

    // Recommit a malformed reference on the losing edge under otherwise
    // valid format-2 records and roots. Both entry points must reject the
    // embedded missing version during typed catalog decoding.
    let mut store = base_store;
    let mut genesis = base_genesis;
    let guard = tool_guard(&[18, 18, 19], Some(19));
    let Check::Tool(task) = &guard.check else {
        unreachable!()
    };
    let failing_witness = task.turns.as_slice()[2].edges.as_slice()[1]
        .reference
        .encode_to_vec();
    store.update_guard_problem(&mut genesis, 20, |mut problem| {
        problem.body = Body::Guard(guard);
        let mut wire = problem.encode_to_vec();
        assert!(wire.ends_with(&failing_witness));
        let offset = wire.len() - failing_witness.len();
        wire.drain(offset..offset + 2);
        wire
    });
    assert!(matches!(
        stage_fixture(&genesis, &mut store),
        Err(Error::Codec(_))
    ));
    if let Some(tokenizer) = &tokenizer {
        let pins = CatalogPins {
            pool: genesis.pool,
            suites: genesis.guards,
            tokenizer: genesis.tokenizer,
        };
        assert!(matches!(
            Catalog::stage(pins, tokenizer, &mut store),
            Err(Error::Codec(_))
        ));
    }
}

#[test]
fn multi_kind_family_collision() {
    let mut store = Store::trace();
    let mut genesis = traces().genesis().unwrap();
    let mut pool: Pool = store.get(ObjectKind::Pool, genesis.pool);
    let mut buckets = pool.loss.into_inner();
    let first: Shard = store.get(ObjectKind::Shard, buckets[0].shards.as_slice()[0]);
    let mut second: Shard = store.get(ObjectKind::Shard, buckets[1].shards.as_slice()[0]);
    let mut entries = second.entries.into_inner();
    entries[0].family = first.entries.as_slice()[0].family;
    entries.sort_by_key(|entry| entry.family);
    second.entries = list(entries);
    buckets[1].shards = list(vec![store.put(ObjectKind::Shard, &second)]);
    pool.loss = list(buckets);
    genesis.pool = store.put(ObjectKind::Pool, &pool);
    assert!(matches!(
        stage_fixture(&genesis, &mut store),
        Err(Error::Invalid("duplicate catalog family"))
    ));
}

mod views;
